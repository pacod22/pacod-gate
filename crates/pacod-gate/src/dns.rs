//! The role `dns`: the server, and the socket through which `control` changes and questions it.

use std::cell::RefCell;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::net::UnixListener as StdListener;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pacod_gate_config::{Config, type_name};
use pacod_gate_control::{
    Access, Activated, Explained, ExplainedStep, MAX_PAUSE, MAX_REQUEST, Reason, Request, State, Store, Top,
    UpstreamState, listen, now,
};
use pacod_gate_dns::{
    Certificate, DeviceNames, Encrypted, Guard, Handle, Network, Served, Server, Settings, Specials, Step,
};
use pacod_gate_policy::{Action, Cause, Policy, Recognised, Route};
use pacod_gate_qlog::{self as qlog, Level, Log, Status};
use pacod_gate_resolver::tls::{self, Roots};
use pacod_gate_resolver::upstream::Health;
use pacod_gate_sys::sandbox::{self, Calls, Rights};
use pacod_gate_sys::signal::End;
use pacod_gate_wire::{Header, Name, Question, Records, qtype};
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::LocalSet;
use tokio::time::timeout;

use pacod_gate_commands::Finished;

use crate::names::{Leases, Wanted};
use crate::steer::{self, Reasons};

/// Connections at the same time.
const CONNECTIONS: usize = 16;
/// How long the other side may take to send its message or to take the answer.
const PATIENCE: Duration = Duration::from_secs(5);
/// How often the state of the upstream servers is looked at, for the journal.
const LOOK: Duration = Duration::from_secs(5);

/// How often the file with leases is looked at, for the names of devices.
const LEASES: Duration = Duration::from_secs(2);

/// A version of the configuration, ready for use.
struct Prepared {
    config: Config,
    settings: Settings,
    level: Level,
}

fn prepare(store: &Store, version: u64, roots: Option<Roots>) -> Result<Prepared, Box<dyn std::error::Error>> {
    let (config, policy) = store.version(version)?;
    let found = config.settings()?;
    let mut settings = Settings {
        listen: config.server.listen.clone(),
        upstream: found.upstream,
        roots,
        checks: found.checks,
        cache: config.server.cache_mb as usize * (1 << 20),
        rate: config.server.rate,
        version,
        policy: Some(Arc::new(Policy::open(&policy)?)),
        ..Settings::default()
    };
    if config.server.workers > 0 {
        settings.workers = config.server.workers as usize;
    }
    let networks = |list: &[pacod_gate_config::Network]| {
        let networks = list.iter().map(|network| Network::new(network.address, network.prefix));
        networks.collect::<Option<Vec<_>>>().ok_or("a network has a wrong prefix")
    };
    if !found.clients.is_empty() {
        settings.clients = networks(&found.clients)?;
    }
    settings.encrypted = Encrypted {
        tls: config.encrypted.tls.clone(),
        https: config.encrypted.https.clone(),
        quic: config.encrypted.quic.clone(),
        certificate: None,
        announce: found.announce,
    };
    settings.steering = steer::steering(&config);
    settings.guard = Guard {
        rebinding: config.protection.rebinding,
        private_names: found.private_names,
        networks: networks(&found.block_networks)?,
        specials: Specials {
            firefox: config.protection.firefox_canary,
            private_relay: config.protection.private_relay,
        },
    };
    Ok(Prepared { config, settings, level: found.log })
}

/// Runs until an error.
pub fn run(store: Store) -> Finished {
    let version = store.active()?.ok_or("there is no configuration yet; use: pacod-gate apply <file>")?;
    // Always, because a later version may need them, and then the sandbox does not allow it any more.
    let roots = tls::roots(None).ok();
    let Prepared { config, mut settings, level } = prepare(&store, version, roots.clone())?;
    // Before the server: a second process must not take part of the queries.
    let socket = listen(&store.dns_socket(), Access::Group)?;
    let gateway = listen(&store.steering_socket(), Access::Group)?;
    let directory = store.log();
    fs::create_dir_all(&directory)?;
    let host = fs::read_to_string("/proc/sys/kernel/hostname").ok();
    let end = End::prepare()?;
    // Before the first thread, because threads take the protection over from the one that starts
    // them. DNS without protection is better than no DNS, so what is missing only shows in `status`.
    let unprotected = sandbox::enter(&Rights {
        read: &[&store.versions_directory(), &store.tls(), &store.dhcp_directory()],
        write: &[&directory, store.dns_socket().parent().ok_or("the socket has no directory")?],
        execute: &[],
        calls: Calls::Dns,
    })?;
    for what in &unprotected {
        eprintln!("pacod-gate dns: this system lacks {what}");
    }
    let limit = u64::from(config.log.max_mb) << 20;
    let log = Arc::new(Log::start(qlog::Settings { directory, level, days: config.log.days, limit })?);
    settings.log = Some(log.clone());
    let mut leases = Leases::new(store.dhcp_directory().join("leases"));
    let wanted = Wanted::new(&config, host.as_deref())?;
    leases.look(now());
    settings.names = wanted.as_ref().map(|wanted| leases.names(wanted, now()));
    // Without a usable certificate, DNS works all the same, and encrypted DNS as soon as there is one.
    let certificate = config.encrypted.is_used().then(|| Certificate::open(&store.tls()));
    if let Some(problem) = certificate.as_ref().and_then(|certificate| certificate.problem()) {
        eprintln!("pacod-gate dns: attention: encrypted DNS: {problem}");
    }
    settings.encrypted.certificate = certificate.clone();
    let server = Server::start(&settings)?;
    for address in server.addresses() {
        eprintln!("pacod-gate dns: listening on {address}");
    }
    let encrypted = server.encrypted();
    for (kind, addresses) in [("TLS", &encrypted.tls), ("HTTPS", &encrypted.https), ("QUIC", &encrypted.quic)] {
        for address in addresses {
            eprintln!("pacod-gate dns: DNS over {kind} on {address}");
        }
    }
    let role = Role {
        store,
        handle: server.handle(),
        log,
        started: Fixed::new(&config),
        now: RefCell::new(Fixed::new(&config)),
        groups: RefCell::new(groups(&config)),
        paused: RefCell::default(),
        start: Instant::now(),
        unprotected,
        roots,
        certificate: certificate.clone(),
        host,
        names: RefCell::new(settings.names.clone()),
        served: RefCell::default(),
        reasons: RefCell::default(),
        leases: RefCell::new(leases),
        wanted: RefCell::new(wanted),
    };
    let log = role.log.clone();
    let (sender, failed) = oneshot::channel();
    std::thread::Builder::new().name("wait".into()).spawn(move || sender.send(server.wait()))?;
    let (asked, stop) = oneshot::channel();
    std::thread::Builder::new().name("end".into()).spawn(move || {
        end.wait();
        asked.send(())
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let result = LocalSet::new().block_on(&runtime, async move {
        let role = Rc::new(role);
        let (naming, steering) = (role.clone(), role.clone());
        tokio::select! {
            _ = stop => Ok(()),
            () = naming.name_devices() => Ok(()),
            result = failed => Ok(result.map_err(|_| "a thread has stopped")??),
            result = watch(role.handle.clone(), certificate) => result,
            result = serve(socket, role) => result,
            result = steer::serve(gateway, steering) => result,
        }
    });
    // The last seconds would be missing otherwise.
    log.flush(PATIENCE);
    result
}

/// What cannot change while the server runs.
#[derive(PartialEq, Eq)]
struct Fixed {
    listen: Vec<SocketAddr>,
    workers: u32,
    cache: u32,
    encrypted: [Vec<SocketAddr>; 3],
}

impl Fixed {
    fn new(config: &Config) -> Fixed {
        let server = &config.server;
        let encrypted = &config.encrypted;
        Fixed {
            listen: server.listen.clone(),
            workers: server.workers,
            cache: server.cache_mb,
            encrypted: [encrypted.tls.clone(), encrypted.https.clone(), encrypted.quic.clone()],
        }
    }

    /// The names of the settings that are different.
    fn differences(&self, other: &Fixed) -> Vec<String> {
        let same = [
            ("server.listen", self.listen == other.listen),
            ("server.workers", self.workers == other.workers),
            ("server.cache_mb", self.cache == other.cache),
            ("encrypted", self.encrypted == other.encrypted),
        ];
        same.iter().filter(|(_, same)| !same).map(|(name, _)| name.to_string()).collect()
    }
}

fn groups(config: &Config) -> Vec<String> {
    config.group_names().into_iter().map(String::from).collect()
}

pub(crate) struct Role {
    pub(crate) store: Store,
    pub(crate) handle: Handle,
    log: Arc<Log>,
    started: Fixed,
    /// The same settings in the version in use.
    now: RefCell<Fixed>,
    /// The names of the groups in the version in use, by their numbers.
    pub(crate) groups: RefCell<Vec<String>>,
    /// By name, because a group can have another number in the next version.
    paused: RefCell<Vec<(String, Instant)>>,
    start: Instant,
    /// Protections that this system lacks.
    unprotected: Vec<String>,
    /// The certificate authorities that the system trusted at the start.
    roots: Option<Roots>,
    /// For encrypted DNS.
    certificate: Option<Arc<Certificate>>,
    /// The name of this machine.
    host: Option<String>,
    /// Which names of devices are wanted, where they come from, and those in use.
    wanted: RefCell<Option<Wanted>>,
    leases: RefCell<Leases>,
    names: RefCell<Option<Arc<DeviceNames>>>,
    /// The hosts of the URL gateway, while it is there.
    served: RefCell<Option<Arc<Served>>>,
    pub(crate) reasons: RefCell<Reasons>,
}

async fn serve(socket: StdListener, role: Rc<Role>) -> Finished {
    socket.set_nonblocking(true)?;
    let listener = UnixListener::from_std(socket)?;
    let places = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let place = places.clone().acquire_owned().await?;
        let Ok((stream, _)) = listener.accept().await else {
            // For example too many open files.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let role = role.clone();
        tokio::task::spawn_local(async move {
            let _place = place;
            // Errors concern only the other side, and it notices them itself.
            let _ = role.connection(stream).await;
        });
    }
}

/// The answer to any message, or what went wrong.
fn reply(result: Result<impl Serialize, impl ToString>) -> Vec<u8> {
    let result = result.map_err(|error| error.to_string());
    serde_json::to_vec(&result).unwrap_or_default()
}

impl Role {
    async fn connection(&self, mut stream: UnixStream) -> std::io::Result<()> {
        let mut line = Vec::new();
        let limited = (&mut stream).take(MAX_REQUEST as u64 + 1);
        timeout(PATIENCE, BufReader::new(limited).read_until(b'\n', &mut line)).await??;
        let answer = match Request::parse(&line) {
            Ok(request) => self.answer(request).await,
            Err(error) => reply(Err::<(), _>(error)),
        };
        timeout(PATIENCE, stream.write_all(&answer)).await?
    }

    async fn answer(&self, request: Request) -> Vec<u8> {
        match request {
            Request::Activate { version } => reply(self.activate(version)),
            Request::Pause { group, minutes } => reply(self.pause(group, minutes)),
            Request::State => reply(Ok::<_, String>(self.state())),
            Request::Explain { name, qtype, client } => reply(self.explain(&name, qtype, client).await),
            Request::Flush => {
                let log = self.log.clone();
                let flushed = tokio::task::spawn_blocking(move || log.flush(PATIENCE));
                reply(flushed.await)
            }
            Request::Top { count } => {
                let [names, blocked, clients] = self.log.top(count.min(200));
                reply(Ok::<_, String>(Top { names, blocked, clients }))
            }
        }
    }

    /// Everything is read and checked before anything changes.
    fn activate(&self, version: u64) -> Result<Activated, Box<dyn std::error::Error>> {
        let Prepared { config, mut settings, level } = prepare(&self.store, version, self.roots.clone())?;
        let wanted = Wanted::new(&config, self.host.as_deref())?;
        settings.names = wanted.as_ref().map(|wanted| self.leases.borrow_mut().names(wanted, now()));
        let old = self.groups.replace(groups(&config));
        settings.paused = self.paused_numbers();
        settings.served = self.served.borrow().clone();
        if let Err(error) = self.handle.activate(&settings) {
            self.groups.replace(old);
            return Err(error.into());
        }
        self.names.replace(settings.names.clone());
        self.wanted.replace(wanted);
        self.log.configure(level, config.log.days, u64::from(config.log.max_mb) << 20);
        self.now.replace(Fixed::new(&config));
        look(self.certificate.as_deref());
        eprintln!("pacod-gate dns: uses version {version}");
        Ok(Activated { restart: self.restart() })
    }

    /// Keeps the names of devices up to date.
    async fn name_devices(&self) {
        loop {
            tokio::time::sleep(LEASES).await;
            let (wanted, mut leases, now) = (self.wanted.borrow(), self.leases.borrow_mut(), now());
            let Some(wanted) = &*wanted else { continue };
            if !leases.look(now) {
                continue;
            }
            let names = Some(leases.names(wanted, now));
            if names != *self.names.borrow() {
                self.handle.name_devices(names.clone());
                self.names.replace(names);
            }
        }
    }

    /// Leads clients to the gateway for these hosts, or never.
    pub(crate) fn serve(&self, served: Option<Arc<Served>>) {
        self.served.replace(served.clone());
        self.handle.serve(served);
    }

    fn restart(&self) -> Vec<String> {
        self.started.differences(&self.now.borrow())
    }

    /// The groups that are paused now, by their numbers in the version in use.
    fn paused_numbers(&self) -> Vec<(u8, Instant)> {
        let groups = self.groups.borrow();
        let mut paused = self.paused.borrow_mut();
        paused.retain(|(_, until)| *until > Instant::now());
        let number = |name: &String| groups.iter().position(|group| group == name)?.try_into().ok();
        paused.iter().filter_map(|(name, until)| Some((number(name)?, *until))).collect()
    }

    fn pause(&self, group: Option<String>, minutes: u32) -> Result<Vec<String>, String> {
        if minutes > MAX_PAUSE {
            return Err(format!("a pause lasts at most {MAX_PAUSE} minutes"));
        }
        let names: Vec<String> = match group {
            Some(group) if !self.groups.borrow().contains(&group) => {
                return Err(format!("there is no group {group:?}"));
            }
            Some(group) => vec![group],
            // What was closed on purpose is opened only by name. An end applies to all.
            None => {
                let policy = self.handle.policy();
                let strict = |number: usize| policy.as_ref().is_none_or(|policy| policy.is_strict(number as u8));
                let groups = self.groups.borrow();
                let groups = groups.iter().enumerate().filter(|(number, _)| minutes == 0 || !strict(*number));
                groups.map(|(_, name)| name.clone()).collect()
            }
        };
        let mut paused = self.paused.borrow_mut();
        paused.retain(|(name, _)| !names.contains(name));
        if minutes > 0 {
            let until = Instant::now() + Duration::from_secs(u64::from(minutes) * 60);
            paused.extend(names.iter().map(|name| (name.clone(), until)));
        }
        drop(paused);
        self.handle.pause(self.paused_numbers());
        Ok(names)
    }

    fn state(&self) -> State {
        let counters = self.log.counters();
        let checking = self.handle.checking();
        let now = Instant::now();
        let left = |until: &Instant| until.saturating_duration_since(now).as_secs();
        let paused = self.paused.borrow();
        let paused = paused.iter().filter(|(_, until)| *until > now);
        State {
            version: self.handle.version(),
            names: self.handle.policy().map_or(0, |policy| policy.names()),
            uptime: self.start.elapsed().as_secs(),
            queries: Status::ALL.iter().map(|status| status.word().to_string()).zip(counters.status).collect(),
            skipped: counters.skipped,
            failing: counters.failing,
            paused: paused.map(|(name, until)| (name.clone(), left(until))).collect(),
            restart: self.restart(),
            unprotected: self.unprotected.clone(),
            dnssec: checking.dnssec,
            bogus: checking.bogus,
            unproven: !checking.proven,
            certificate: self.certificate.as_ref().and_then(|certificate| certificate.problem()),
            upstream: self.handle.health().into_iter().map(upstream).collect(),
        }
    }

    async fn explain(
        &self,
        name: &str,
        qtype: u16,
        client: std::net::IpAddr,
    ) -> Result<Explained, Box<dyn std::error::Error>> {
        let name = Name::from_text(name).map_err(|_| "this is not a name")?;
        let found = self.handle.explain(&name, qtype, client).await?;
        // The version that the server has really used, even if there is a new one by now.
        let (config, _) = self.store.version(found.version)?;
        let group =
            config.group_names().get(usize::from(found.group)).map_or_else(String::new, |name| name.to_string());
        let by = match found.by {
            Recognised::Network => "network",
            Recognised::Interface => "interface",
            Recognised::Mac => "mac",
            Recognised::Host => "host",
            Recognised::Default => "default",
        };
        let header = Header::parse(&found.answer).ok();
        Ok(Explained {
            version: found.version,
            name: name.to_string(),
            qtype: type_name(qtype),
            client: client.to_string(),
            mac: found.mac.map(|mac| mac.map(|byte| format!("{byte:02x}")).join(":")),
            permitted: found.permitted,
            steps: found.steps.iter().map(|found| step(found, &config, &group)).collect(),
            group,
            recognised_by: by.into(),
            paused: found.paused,
            status: found.status.word().into(),
            reason: Reason::new(found.cause, Some(&config)),
            code: header.map(|header| header.rcode()),
            problem: self.handle.problem(&name).filter(|_| found.status == Status::Failed),
            answer: records(&found.answer),
        })
    }
}

fn upstream(health: Health) -> UpstreamState {
    UpstreamState {
        server: health.server,
        works: health.works,
        since: health.trouble.as_ref().map(|trouble| trouble.since.elapsed().as_secs()),
        problem: health.trouble.map(|trouble| trouble.reason),
    }
}

/// Uses new files for encrypted DNS, and tells the journal about it.
fn look(certificate: Option<&Certificate>) {
    let Some(certificate) = certificate.filter(|certificate| certificate.look()) else { return };
    match certificate.problem() {
        Some(problem) => eprintln!("pacod-gate dns: attention: encrypted DNS: {problem}"),
        None => eprintln!("pacod-gate dns: encrypted DNS uses a new certificate"),
    }
}

/// Tells the journal when an upstream server stops working and when it works again.
async fn watch(handle: Handle, certificate: Option<Arc<Certificate>>) -> Finished {
    let mut told: Vec<(String, Instant)> = Vec::new();
    loop {
        tokio::time::sleep(LOOK).await;
        look(certificate.as_deref());
        for health in handle.health() {
            let before = told.iter().position(|(server, _)| *server == health.server);
            match (health.trouble, before) {
                (Some(trouble), before) if !health.works => {
                    if before.is_none_or(|at| told[at].1 != trouble.since) {
                        eprintln!("pacod-gate dns: attention: upstream server {}: {}", health.server, trouble.reason);
                        told.retain(|(server, _)| *server != health.server);
                        told.push((health.server, trouble.since));
                    }
                }
                (_, Some(at)) => {
                    eprintln!("pacod-gate dns: upstream server {} works again", health.server);
                    told.swap_remove(at);
                }
                _ => {}
            }
        }
    }
}

fn cause(cause: Cause) -> qlog::Cause {
    match cause {
        Cause::Rule(number) => qlog::Cause::Rule(number),
        Cause::List(number) => qlog::Cause::List(number),
        Cause::Default => qlog::Cause::Default,
    }
}

fn step(step: &Step, config: &Config, group: &str) -> ExplainedStep {
    let zone = |zone: Option<u32>| zone.map_or(qlog::Cause::None, qlog::Cause::Zone);
    let mut decided = None;
    let (result, why) = match &step.route {
        Route::Missing(number) => ("missing", zone(*number)),
        Route::Local { zone: number, .. } => ("local", zone(*number)),
        Route::Device { zone, .. } => ("device", qlog::Cause::Zone(*zone)),
        Route::Forward { zone, .. } => ("forwarded", qlog::Cause::Zone(*zone)),
        Route::Redirect { number, .. } => ("redirected", qlog::Cause::Redirect(*number)),
        Route::Decided(decision) => {
            decided = Some(decision.cause);
            (if decision.action == Action::Block { "blocked" } else { "allowed" }, cause(decision.cause))
        }
    };
    let used = config.group.iter().find(|other| other.name == group).map(|group| &group.lists[..]).unwrap_or(&[]);
    let mut also = Vec::new();
    for (rule, what) in [(step.matches.allow, "allows"), (step.matches.block, "blocks")] {
        if let Some(rule) = rule.filter(|rule| decided != Some(Cause::Rule(*rule))) {
            also.push(format!("{} {what}", Reason::new(qlog::Cause::Rule(rule), Some(config))));
        }
    }
    let mut entry = None;
    for (number, name) in &step.matches.lists {
        if decided == Some(Cause::List(*number)) {
            entry = Some(name.to_string());
        } else if let Some(list) = config.list.get(*number as usize) {
            let what = if !used.contains(&list.name) {
                "is not used by this group".to_string()
            } else {
                format!("{}s", list.action)
            };
            also.push(format!("list {} contains {name} and {what}", list.name));
        }
    }
    ExplainedStep {
        name: step.name.to_string(),
        result: result.into(),
        reason: Reason::new(why, Some(config)),
        entry,
        also,
        overruled: step.overruled,
    }
}

/// The records of an answer as text.
fn records(message: &[u8]) -> Vec<String> {
    let (Ok(header), Ok(question)) = (Header::parse(message), Question::parse(message)) else { return Vec::new() };
    let records = Records::new(message, question.end, header.counts[1].into()).flatten();
    let text = |record: pacod_gate_wire::Record| {
        let data = &message[record.data.clone()];
        let text = match (record.rtype, data.len()) {
            (qtype::A, 4) => data.first_chunk::<4>().map(|data| Ipv4Addr::from(*data).to_string()),
            (qtype::AAAA, 16) => data.first_chunk::<16>().map(|data| Ipv6Addr::from(*data).to_string()),
            (qtype::CNAME | 2 | 12, _) => {
                Name::parse(message, record.data.start).ok().map(|(name, _)| name.to_string())
            }
            _ => None,
        };
        format!("{} {}", type_name(record.rtype), text.unwrap_or_else(|| format!("({} bytes)", data.len())))
    };
    records.map(text).collect()
}
