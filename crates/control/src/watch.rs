//! Tells receivers about problems, and gives them the query log if they want it.
//!
//! One thread looks for problems. Each receiver has a thread with a queue of its own, so none of them
//! can hold up another one, and nothing here can hold up the DNS process: it knows no receivers.

use std::collections::{HashMap, VecDeque};
use std::process::Stdio;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use pacod_gate_config::{Receiver, Severity, Upstream, type_name};
use pacod_gate_qlog::{Cause, Record, Status};

use crate::alert::{Event, Message, Tracker};
use crate::answers::{Failure, ReceiverState, Tested, printable};
use crate::audit::{Action, Shown, summary};
use crate::detect::{Detector, Kind};
use crate::devices::{Devices, Kernel};
use crate::host::Host;
use crate::link::{Request, State};
use crate::send::Delivery;
use crate::service::{Names, RECEIVER, Service, addresses, pages};
use crate::tail::Tail;
use crate::update::{Input, now, read_json, run};

/// How often somebody looks for problems and for new lines of the query log.
const LOOK: Duration = Duration::from_secs(5);
/// Alerts that wait for one receiver. After that, the oldest are dropped.
const WAITING: usize = 200;
/// Messages of one delivery.
const ALERTS: usize = 50;
const QUERIES: usize = 500;
/// After a failure, the next attempt comes after this time; twice as long after each further one.
const RETRY: Duration = Duration::from_secs(5);
const LONGEST_RETRY: Duration = Duration::from_secs(300);
/// The same client and list lead to one alert in this time.
const AGAIN: Duration = Duration::from_secs(3600);
/// Pairs of clients and lists that are remembered. After that, clients are not told apart.
const HITS: usize = 1000;
/// Longest time in which a receiver that is not used any more gets the rest of the audit log.
const FAREWELL: Duration = Duration::from_secs(120);
/// Names under which places in the query log are written down. The first one belongs to alerts and to the
/// overview of devices.
const LISTS: &str = "log-of-lists";
const FORWARDED: &str = "log-for-";
const AUDITED: &str = "audit-for-";
/// Entries of the audit log with which a new receiver begins.
const LATEST: u64 = 10;
const KNOWN: &str = "alerts";

#[derive(Debug, Default)]
struct Queue {
    /// With increasing numbers.
    messages: VecDeque<(u64, Message)>,
    next: u64,
    /// Dropped, and not yet told.
    lost: u64,
    closed: bool,
}

#[derive(Debug, Default)]
struct Mailbox {
    queue: Mutex<Queue>,
    changed: Condvar,
}

impl Mailbox {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns how many wait, and whether one was dropped for it.
    fn add(&self, message: Message) -> (usize, bool) {
        let mut queue = self.lock();
        let full = queue.messages.len() >= WAITING;
        if full {
            queue.messages.pop_front();
            queue.lost += 1;
        }
        let number = queue.next;
        queue.next += 1;
        queue.messages.push_back((number, message));
        self.changed.notify_all();
        (queue.messages.len(), full)
    }

    fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    /// Waits until this moment, or until `ready`. Returns false if nobody needs the receiver any more.
    fn wait(&self, until: Option<Instant>, ready: impl Fn(&Queue) -> bool) -> bool {
        let mut queue = self.lock();
        loop {
            if queue.closed {
                return false;
            }
            if ready(&queue) {
                return true;
            }
            queue = match until.map(|until| until.saturating_duration_since(Instant::now())) {
                Some(Duration::ZERO) => return true,
                Some(left) => self.changed.wait_timeout(queue, left).unwrap_or_else(PoisonError::into_inner).0,
                None => self.changed.wait(queue).unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

/// A receiver that is in use.
struct Worker {
    receiver: Receiver,
    resolvers: Vec<Upstream>,
    level: Severity,
    mailbox: Arc<Mailbox>,
}

/// What of the active configuration matters here.
#[derive(Default)]
struct Wanted {
    version: Option<u64>,
    workers: Vec<Worker>,
    /// Lists whose hits are told.
    lists: HashMap<String, Severity>,
    detection: pacod_gate_config::Detection,
    /// For how many days the overview keeps devices, if there is one.
    days: Option<u32>,
    /// Devices shall get addresses.
    dhcp: bool,
    /// There shall be a URL gateway.
    gateway: bool,
}

impl Service {
    /// Watches over everything until the end of the process. Needs a thread of its own.
    pub fn watch(self: &Arc<Self>) {
        let known = self.store().root().join("control").join(format!("{KNOWN}.json"));
        let mut tracker = Tracker::new(read_json(&known));
        let mut wanted = Wanted::default();
        let mut hits = Hits::default();
        *self.devices() = Some(Devices::load(self.store()));
        loop {
            self.look_at_configuration(&mut wanted);
            if !wanted.workers.is_empty() {
                let dns = self.store().link().ask::<State>(&Request::State);
                let version = self.store().active().ok().flatten();
                let host = Host::look(self.store().root());
                let mut conditions = self.conditions(&dns, version, &self.updater().attempts(), &host, true);
                conditions.extend(addresses(wanted.dhcp, self.store().dhcp().ok().as_ref()));
                conditions.extend(pages(wanted.gateway, self.store().gateway().ok().as_ref(), now()));
                let messages = tracker.step(now(), &conditions, dns.is_ok());
                if !messages.is_empty() {
                    messages.into_iter().for_each(|message| self.tell(&wanted.workers, &message));
                    // If this fails, a restart repeats alerts. That is better than none.
                    let _ = self.store().write_json(&known, &tracker.known());
                }
            }
            hits.look(self, &wanted);
            thread::sleep(LOOK);
        }
    }

    fn devices(&self) -> MutexGuard<'_, Option<Devices>> {
        self.devices.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts and ends the threads of receivers, if there is another configuration.
    fn look_at_configuration(self: &Arc<Self>, wanted: &mut Wanted) {
        let version = self.store().active().ok().flatten();
        if version == wanted.version {
            return;
        }
        let Ok((config, _)) = self.store().load() else { return };
        let Ok(receivers) = config.receivers() else { return };
        let old = std::mem::take(wanted);
        wanted.version = version;
        let level =
            |list: &pacod_gate_config::List| Some((list.name.clone(), Severity::parse(list.alert.as_deref()?)?));
        // Without queries of single clients, there is nothing to find.
        wanted.detection = config.detection.clone();
        wanted.days = config.device_days();
        wanted.dhcp = !config.dhcp.is_empty();
        wanted.gateway = config.wants_gateway();
        wanted.lists = config.list.iter().filter_map(level).collect();
        let (mut kept, ended): (Vec<_>, Vec<_>) = old.workers.into_iter().partition(|worker| {
            let same = |receiver: &pacod_gate_config::CheckedReceiver| *receiver.settings == worker.receiver;
            worker.resolvers == config.upstream && receivers.iter().any(same)
        });
        ended.iter().for_each(|worker| worker.mailbox.close());
        let names: Vec<&str> = receivers.iter().map(|receiver| &*receiver.settings.name).collect();
        self.states().retain(|state| kept.iter().any(|worker| worker.receiver.name == state.name));
        for worker in &ended {
            if !names.contains(&&*worker.receiver.name) {
                // Added again later, it begins anew.
                for kind in [FORWARDED, AUDITED] {
                    let _ = std::fs::remove_file(Tail::note(self.store(), &format!("{kind}{}", worker.receiver.name)));
                }
            }
        }
        for receiver in &receivers {
            let settings = receiver.settings;
            if kept.iter().any(|worker| worker.receiver == *settings) {
                continue;
            }
            let mailbox = Arc::new(Mailbox::default());
            self.states().push(ReceiverState { name: settings.name.clone(), ..ReceiverState::default() });
            let work = Work {
                service: self.clone(),
                mailbox: mailbox.clone(),
                receiver: settings.clone(),
                resolvers: config.upstream.clone(),
                host: host(),
            };
            let thread = thread::Builder::new().name(format!("to {}", settings.name));
            if let Err(error) = thread.spawn(move || work.run()) {
                eprintln!("pacod-gate control: receiver {}: {error}", settings.name);
                continue;
            }
            let (receiver, resolvers, level) = (settings.clone(), config.upstream.clone(), receiver.level);
            kept.push(Worker { receiver, resolvers, level, mailbox });
        }
        wanted.workers = kept;
    }

    fn tell(&self, workers: &[Worker], message: &Message) {
        for worker in workers.iter().filter(|worker| message.level >= worker.level) {
            // It cannot be told that it does not listen.
            if message.kind == RECEIVER && message.subject == worker.receiver.name {
                continue;
            }
            let (waiting, dropped) = worker.mailbox.add(message.clone());
            self.note(&worker.receiver.name, |state| {
                state.waiting = waiting;
                state.lost += u64::from(dropped);
            });
        }
    }

    fn states(&self) -> MutexGuard<'_, Vec<ReceiverState>> {
        self.receivers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note(&self, name: &str, change: impl FnOnce(&mut ReceiverState)) {
        if let Some(state) = self.states().iter_mut().find(|state| state.name == name) {
            change(state);
        }
    }

    /// Sends a message to every receiver, and waits for the results.
    pub(crate) fn test_alert(&self) -> Result<Vec<Tested>, Failure> {
        let (config, _) = self.store().load()?;
        let message = Message {
            time: now() * 1000,
            event: Event::Test,
            level: Severity::Notice,
            kind: "test".into(),
            subject: String::new(),
            text: "this is a test message".into(),
        };
        // At the same time, so that it does not take longer with a receiver that does not answer.
        Ok(thread::scope(|scope| {
            let test = |receiver: &Receiver| {
                let delivery = Delivery {
                    receiver: receiver.clone(),
                    resolvers: config.upstream.clone(),
                    host: host(),
                    messages: vec![message.clone()],
                };
                scope
                    .spawn(move || Tested { name: delivery.receiver.name.clone(), problem: self.send(&delivery).err() })
            };
            let running: Vec<_> = config.receiver.iter().map(test).collect();
            running.into_iter().filter_map(|test| test.join().ok()).collect()
        }))
    }

    /// Sends messages with the help of a process of its own.
    fn send(&self, delivery: &Delivery) -> Result<(), String> {
        let mut delivery = delivery.clone();
        self.store().foreign(&mut delivery.receiver.token_file)?;
        self.store().foreign(&mut delivery.receiver.url_file)?;
        let order = serde_json::to_vec(&delivery).map_err(|error| error.to_string())?;
        run::<()>(self.program(), "send-messages", Input::Text(order), Stdio::null())
    }
}

/// The thread of one receiver.
struct Work {
    service: Arc<Service>,
    mailbox: Arc<Mailbox>,
    receiver: Receiver,
    resolvers: Vec<Upstream>,
    host: String,
}

impl Work {
    fn run(self) {
        let (service, name) = (&self.service, &self.receiver.name);
        let mut names = Names::new(service.store());
        let mut tail: Option<Tail> = None;
        // Read from the log, but not delivered.
        let mut queries: Vec<Message> = Vec::new();
        let mut copy = self.receiver.audit.then(|| Copy::open(service, name));
        let mut entries: Vec<Message> = Vec::new();
        let mut failures = 0;
        let mut more = false;
        loop {
            let regular = self.receiver.queries || self.receiver.audit;
            let until = regular.then(|| Instant::now() + if more { Duration::ZERO } else { LOOK });
            if !self.mailbox.wait(until, |queue| !queue.messages.is_empty()) {
                break;
            }
            if self.receiver.queries && queries.is_empty() {
                match self.read(&mut tail, &mut names) {
                    Ok(found) => queries = found,
                    Err(error) => eprintln!("pacod-gate control: receiver {name}: query log: {error}"),
                }
                more = queries.len() >= QUERIES;
            }
            if let Some(copy) = copy.as_mut().filter(|_| entries.is_empty()) {
                entries = copy.read(service);
                more |= entries.len() >= ALERTS;
            }
            let (alerts, lost) = {
                let queue = self.mailbox.lock();
                (queue.messages.iter().take(ALERTS).cloned().collect::<Vec<_>>(), queue.lost)
            };
            let last = alerts.last().map(|(number, _)| *number);
            let mut messages: Vec<Message> = alerts.into_iter().map(|(_, message)| message).collect();
            if lost > 0 {
                let text = format!("{lost} older alerts were dropped, because this receiver could not be reached");
                messages.insert(0, event("alerts-lost", Severity::Warning, String::new(), text));
            }
            messages.extend(entries.iter().chain(&queries).cloned());
            if messages.is_empty() {
                continue;
            }
            let (receiver, resolvers) = (self.receiver.clone(), self.resolvers.clone());
            match service.send(&Delivery { receiver, resolvers, host: self.host.clone(), messages }) {
                Ok(()) => {
                    if failures > 0 {
                        eprintln!("pacod-gate control: receiver {name} works again");
                    }
                    failures = 0;
                    queries.clear();
                    if let Some(copy) = copy.as_mut().filter(|_| !entries.is_empty()) {
                        copy.save(service);
                    }
                    entries.clear();
                    let waiting = {
                        let mut queue = self.mailbox.lock();
                        queue.lost -= lost;
                        while queue.messages.front().is_some_and(|(number, _)| Some(*number) <= last) {
                            queue.messages.pop_front();
                        }
                        queue.messages.len()
                    };
                    service.note(name, |state| (state.problem, state.waiting) = (None, waiting));
                    if let Some(tail) = &mut tail {
                        tail.save(service.store(), false);
                    }
                }
                Err(problem) => {
                    if failures == 0 {
                        eprintln!("pacod-gate control: attention: receiver {name}: {}", printable(&problem));
                    }
                    service.note(name, |state| state.problem = Some(problem));
                    let wait = RETRY.saturating_mul(1 << failures.min(10)).min(LONGEST_RETRY);
                    failures += 1;
                    if !self.mailbox.wait(Some(Instant::now() + wait), |_| false) {
                        break;
                    }
                }
            }
        }
        // Another configuration without this receiver, or with other settings for it. The entry about
        // that goes to the old place too: otherwise an intruder could first end the copies unnoticed.
        if let Some(mut copy) = copy {
            let end = Instant::now() + FAREWELL;
            while Instant::now() < end {
                // Read again, also after a failure: there may be more by now.
                let messages = copy.read(service);
                if messages.is_empty() {
                    return;
                }
                let (receiver, resolvers) = (self.receiver.clone(), self.resolvers.clone());
                if let Err(problem) = service.send(&Delivery { receiver, resolvers, host: self.host.clone(), messages })
                {
                    let problem = printable(&problem);
                    eprintln!(
                        "pacod-gate control: receiver {name} did not get the last entries of the audit log: {problem}"
                    );
                    return;
                }
                copy.sent = copy.read;
            }
        }
    }

    /// The next lines of the query log.
    fn read(&self, tail: &mut Option<Tail>, names: &mut Names) -> std::io::Result<Vec<Message>> {
        let store = self.service.store();
        let tail = match tail {
            Some(tail) => tail,
            None => {
                let new = Tail::open(store, &format!("{FORWARDED}{}", self.receiver.name))?;
                tail.insert(new)
            }
        };
        // If the DNS process does not run, everything is written anyway.
        let _ = store.link().ask::<()>(&Request::Flush);
        let records = tail.take(QUERIES)?;
        let mut found = Vec::with_capacity(records.len() + 1);
        if tail.has_lost() {
            let text = "a part of the query log was removed before this receiver could get it";
            found.push(event("queries-lost", Severity::Warning, String::new(), text.into()));
        }
        found.extend(records.iter().map(|record| query(record, names)));
        Ok(found)
    }
}

/// How much of the audit log a receiver has. The log itself is the memory, so a receiver that cannot be
/// reached loses nothing until old entries are removed.
struct Copy {
    note: std::path::PathBuf,
    /// The last entry that it has, and the last one that was read.
    sent: u64,
    read: u64,
}

impl Copy {
    /// A new receiver begins with the latest entries: one of them is about itself.
    fn open(service: &Service, name: &str) -> Copy {
        let note = Tail::note(service.store(), &format!("{AUDITED}{name}"));
        let last = || service.store().audit().head().map_or(0, |head| head.number.saturating_sub(LATEST));
        let sent = read_json(&note).unwrap_or_else(last);
        Copy { note, sent, read: sent }
    }

    fn read(&mut self, service: &Service) -> Vec<Message> {
        let audit = service.store().audit();
        // Without a head there is no log, or a damaged one, which is an alert of its own.
        let Some(last) = audit.head().map(|head| head.number).filter(|last| *last != self.sent) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        if last < self.sent {
            let text = format!("the audit log ends with entry {last}, but this receiver already has {}", self.sent);
            found.push(Message { event: Event::Audit, ..event("audit", Severity::Error, String::new(), text) });
            self.sent = 0;
        }
        match audit.after(self.sent, ALERTS) {
            Ok((mut entries, gap)) => {
                // One that `head` does not name yet may still be taken back.
                entries.retain(|shown| shown.entry.number <= last);
                if gap {
                    let text = format!("entries of the audit log after {} were removed or are missing", self.sent);
                    let level = Severity::Warning;
                    found.push(Message { event: Event::Audit, ..event("audit", level, String::new(), text) });
                }
                self.read = entries.last().map_or(self.sent, |last| last.entry.number);
                found.extend(entries.iter().map(entry));
            }
            Err(error) => eprintln!("pacod-gate control: audit log: {error}"),
        }
        found
    }

    fn save(&mut self, service: &Service) {
        self.sent = self.read;
        // If this fails, some entries come twice after a restart.
        let _ = service.store().write_json(&self.note, &self.sent);
    }
}

fn entry(shown: &Shown) -> Message {
    let level = if shown.entry.action == Action::Damaged { Severity::Error } else { Severity::Notice };
    Message { time: shown.entry.time, event: Event::Audit, ..event("audit", level, String::new(), summary(shown)) }
}

/// Reads the query log for everything that is made from it here: clients that asked for names on lists
/// with an alert, suspicious ones, and the overview of devices.
#[derive(Default)]
struct Hits {
    tail: Option<Tail>,
    told: HashMap<(String, String), Instant>,
    detector: Option<Detector>,
    /// The configuration of the detector.
    version: Option<u64>,
    /// There is no overview of devices, and nothing is left of an earlier one.
    forgotten: bool,
}

impl Hits {
    fn look(&mut self, service: &Service, wanted: &Wanted) {
        let store = service.store();
        if wanted.version.is_none() {
            return;
        }
        if self.version != wanted.version {
            self.version = wanted.version;
            self.detector = Some(Detector::new(&wanted.detection)).filter(Detector::is_used);
        }
        if wanted.days.is_some() {
            self.forgotten = false;
        } else if !self.forgotten {
            let result = service.devices().as_mut().map_or(Ok(()), |devices| devices.forget(store));
            self.forgotten = result.is_ok();
            if let Err(error) = result {
                eprintln!("pacod-gate control: the overview of devices cannot be removed: {error}");
            }
        }
        // Without a receiver, nobody can be told.
        let alerts = !wanted.workers.is_empty() && (!wanted.lists.is_empty() || self.detector.is_some());
        if !alerts && wanted.days.is_none() {
            if self.tail.take().is_some() {
                let _ = std::fs::remove_file(Tail::note(store, LISTS));
            }
            return;
        }
        let result = self.tail.take().map_or_else(|| Tail::open(store, LISTS), Ok).and_then(|mut tail| {
            let result = self.read(&mut tail, service, wanted, alerts);
            self.tail = Some(tail);
            result
        });
        if let Err(error) = result {
            eprintln!("pacod-gate control: query log: {error}");
        }
        // Also without any query: time goes on.
        if let (Some(days), Some(devices)) = (wanted.days, service.devices().as_mut()) {
            devices.expire(now(), days);
            devices.save(store);
        }
    }

    fn read(&mut self, tail: &mut Tail, service: &Service, wanted: &Wanted, alerts: bool) -> std::io::Result<()> {
        let store = service.store();
        if alerts {
            // The overview can wait until the DNS process writes by itself.
            let _ = store.link().ask::<()>(&Request::Flush);
        }
        let mut names = Names::new(store);
        let mut kernel = Kernel::default();
        self.told.retain(|_, since| since.elapsed() < AGAIN);
        loop {
            let records = tail.take(QUERIES)?;
            if wanted.days.is_some()
                && let Some(devices) = service.devices().as_mut()
            {
                devices.add(&records, now(), &mut kernel);
            }
            if alerts {
                records.iter().for_each(|record| self.alert(record, service, wanted, &mut names));
            }
            if records.len() < QUERIES {
                break;
            }
        }
        tail.save(store, false);
        Ok(())
    }

    fn alert(&mut self, record: &Record, service: &Service, wanted: &Wanted, names: &mut Names) {
        if let Some(finding) = self.detector.as_mut().and_then(|detector| detector.add(record)) {
            let (kind, level, about) = match finding.kind {
                Kind::Tunnel => ("tunnel", Severity::Error, format!("tunnel {}", finding.domain)),
                Kind::Generated => ("generated-domains", Severity::Warning, "generated".into()),
            };
            let subject = finding.client.to_string();
            let pair = (about, subject.clone());
            if !self.told.contains_key(&pair) {
                let message = Message { time: record.time, ..event(kind, level, subject, finding.text()) };
                service.tell(&wanted.workers, &message);
                if self.told.len() < HITS {
                    self.told.insert(pair, Instant::now());
                }
            }
        }
        if record.status != Status::Blocked || !matches!(record.cause, Cause::List(_)) {
            return;
        }
        let Some(list) = names.reason(record).text else { return };
        let Some(level) = wanted.lists.get(&list) else { return };
        let client = record.client.map_or_else(|| "a client".into(), |client| format!("client {client}"));
        // An intruder can use many addresses. The alerts must not push out all others.
        let client = if self.told.len() < HITS { client } else { "one of many clients".into() };
        let pair = (list, client);
        if self.told.contains_key(&pair) {
            return;
        }
        let (list, client) = pair.clone();
        let what = record.name.as_ref().map_or_else(|| "a name".into(), |name| name.to_string());
        let text = format!("{client} asked for {what}, which is blocked by list {list}");
        let message = Message { time: record.time, ..event("list", *level, list, text) };
        service.tell(&wanted.workers, &message);
        self.told.insert(pair, Instant::now());
    }
}

fn event(kind: &str, level: Severity, subject: String, text: String) -> Message {
    Message { time: now() * 1000, event: Event::Event, level, kind: kind.into(), subject, text }
}

/// A line of the query log. What the level of the log hides is not there.
fn query(record: &Record, names: &mut Names) -> Message {
    let hidden = |text: Option<String>| text.unwrap_or_else(|| "-".into());
    let reason = names.reason(record).to_string().replace(['"', '\\'], "'");
    let text = format!(
        "client={} name={} type={} status={} code={} reason=\"{reason}\" micros={}",
        hidden(record.client.map(|client| client.to_string())),
        hidden(record.name.as_ref().map(|name| name.to_string())),
        type_name(record.qtype),
        record.status.word(),
        record.rcode,
        record.micros
    );
    let (level, kind, subject) = (Severity::Notice, "query".into(), String::new());
    Message { time: record.time, event: Event::Query, level, kind, subject, text }
}

/// The name of this machine, if the system tells it.
fn host() -> String {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let name = read("/proc/sys/kernel/hostname").or_else(|| read("/etc/hostname")).unwrap_or_default();
    let name = name.trim();
    if name.is_empty() { "-".into() } else { name.chars().take(255).collect() }
}
