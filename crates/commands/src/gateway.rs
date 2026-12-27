//! The role `gateway`: ends TLS for the hosts with rules for addresses. It opens its sockets and the
//! connection to `dns`, gives up its rights, and then does the rest in one thread. If something changes that
//! needs another socket, or if `dns` ends, the process ends too, and the service manager starts it again.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream as StdStream;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use pacod_gate_config::{Config, Gateway as Wanted};
use pacod_gate_control::{
    Access, Answer, Found, GatewayRequest, GatewayState, Hit, HitLog, MAX_ANSWER, MAX_REQUEST, Question, Store,
    fingerprint, listen, now,
};
use pacod_gate_gateway::{Authority, Directory, Gateway, MAX_AUTHORITY, Plan, Signer, Verdict, bind};
use pacod_gate_qlog::Level;
use pacod_gate_resolver::tls;
use pacod_gate_sys::sandbox::{self, Calls, Rights};
use pacod_gate_sys::signal::End;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{LocalSet, spawn_local};
use tokio::time::timeout;

use crate::Finished;

/// How often the process looks for a new version and for a new certificate.
const LOOK: Duration = Duration::from_secs(2);
/// How long somebody may take to ask for the state.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long `dns` may take for an answer. It asks other servers more than once.
const ANSWER: Duration = Duration::from_secs(20);
const HOUR: Duration = Duration::from_secs(3600);
const NO_DNS: &str = "The DNS server of this network does not answer.";

/// The connection to `dns`.
struct Dns {
    /// Lines go through one task, because a request can end in the middle of a line.
    lines: mpsc::UnboundedSender<Vec<u8>>,
    waiting: RefCell<HashMap<u64, oneshot::Sender<Result<Found, String>>>>,
    next: Cell<u64>,
}

/// Removes a question that nobody waits for any more.
struct Asked<'a>(&'a Dns, u64);

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        self.0.waiting.borrow_mut().remove(&self.1);
    }
}

impl Dns {
    fn say(&self, question: &Question) {
        if let Ok(mut line) = serde_json::to_vec(question) {
            line.push(b'\n');
            let _ = self.lines.send(line);
        }
    }

    async fn ask(&self, question: impl FnOnce(u64) -> Question) -> Result<Found, String> {
        let id = self.next.replace(self.next.get() + 1);
        let (sender, answer) = oneshot::channel();
        self.waiting.borrow_mut().insert(id, sender);
        let _asked = Asked(self, id);
        self.say(&question(id));
        match timeout(ANSWER, answer).await {
            Ok(Ok(result)) => result,
            _ => Err(NO_DNS.into()),
        }
    }

    /// Hands out the answers until the connection ends.
    async fn read(&self, reader: OwnedReadHalf) -> io::Result<()> {
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = Vec::new();
            (&mut reader).take(MAX_ANSWER as u64 + 1).read_until(b'\n', &mut line).await?;
            if line.is_empty() {
                return Ok(());
            }
            let Answer { id, result } = serde_json::from_slice(&line)?;
            if let Some(asker) = self.waiting.borrow_mut().remove(&id) {
                let _ = asker.send(result);
            }
        }
    }
}

async fn write(mut writer: OwnedWriteHalf, mut lines: mpsc::UnboundedReceiver<Vec<u8>>) -> io::Result<()> {
    while let Some(line) = lines.recv().await {
        writer.write_all(&line).await?;
    }
    Ok(())
}

/// For the gateway, which only knows that somebody answers.
struct Names(Rc<Dns>);

impl Directory for Names {
    async fn judge(&self, client: IpAddr, host: &str) -> Result<Verdict, String> {
        match self.0.ask(|id| Question::Judge { id, client, host: host.into() }).await? {
            Found::Client { group, inspects, paused, blocked } => Ok(Verdict { group, inspects, paused, blocked }),
            Found::Addresses(_) => Err(NO_DNS.into()),
        }
    }

    async fn resolve(&self, client: IpAddr, host: &str, open: bool) -> Result<Vec<IpAddr>, String> {
        match self.0.ask(|id| Question::Resolve { id, client, host: host.into(), open }).await? {
            Found::Addresses(addresses) => Ok(addresses),
            Found::Client { .. } => Err(NO_DNS.into()),
        }
    }
}

/// The certificate, and what is wrong with it.
#[derive(Default)]
struct Certificate {
    /// Which file it was, to notice a new one.
    seen: Option<(u64, i64, i64, u64)>,
    authority: Option<Authority>,
    problem: Option<String>,
}

struct Role {
    store: Store,
    gateway: Rc<Gateway<Names>>,
    dns: Rc<Dns>,
    wanted: Wanted,
    config: RefCell<Config>,
    version: Cell<u64>,
    certificate: RefCell<Certificate>,
    log: HitLog,
    /// Why it cannot be written.
    log_problem: RefCell<Option<String>>,
    /// When old files were removed.
    cleaned: Cell<Option<Instant>>,
    /// What `dns` knows, and the hosts without a certificate.
    hosts: RefCell<Option<Vec<String>>>,
    uncovered: RefCell<Vec<String>>,
    start: Instant,
    unprotected: Vec<String>,
}

/// Runs until an error, or until the sockets are not the right ones any more. `consent`: also without the
/// protection that the system lacks.
pub fn run(store: Store, consent: bool) -> Finished {
    let (version, config, wanted) = wait(&store)?;
    let roots = tls::roots(wanted.ca_file.as_deref())?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let open = |addresses: &[SocketAddr]| {
        let _inside = runtime.enter();
        let open = |address: &SocketAddr| bind(*address).map_err(|error| format!("{address}: {error}"));
        addresses.iter().map(open).collect::<Result<Vec<_>, _>>()
    };
    let (secure, plain) = (open(&wanted.listen)?, open(&wanted.plain())?);
    let socket = listen(&store.gateway_socket(), Access::Group)?;
    let log = HitLog::open(store.hits_directory())?;
    let dns = connect(&store.steering_socket())?;
    let end = End::prepare()?;
    // Before the first thread. After this, no new connection to another process of this machine is possible.
    let unprotected = sandbox::enter(&Rights {
        read: &[&store.versions_directory(), &store.gateway_directory()],
        write: &[&store.hits_directory()],
        execute: &[],
        calls: Calls::Gateway,
    })?;
    if !unprotected.is_empty() && !consent {
        return Err(crate::lacks(&unprotected).into());
    }
    let (asked, stop) = oneshot::channel();
    std::thread::Builder::new().name("end".into()).spawn(move || {
        end.wait();
        asked.send(())
    })?;
    LocalSet::new().block_on(&runtime, async move {
        dns.set_nonblocking(true)?;
        let (reader, writer) = UnixStream::from_std(dns)?.into_split();
        let (lines, waiting) = mpsc::unbounded_channel();
        let dns = Rc::new(Dns { lines, waiting: RefCell::default(), next: Cell::default() });
        let plan = Plan::new(&config, own(&wanted))?;
        let gateway = Gateway::new(Names(dns.clone()), plan, None, roots)?;
        for listener in secure {
            eprintln!("pacod-gate gateway: listening on {}", listener.local_addr()?);
            spawn_local(gateway.clone().serve(listener));
        }
        for listener in plain {
            spawn_local(gateway.clone().serve_plain(listener));
        }
        let role = Rc::new(Role {
            store,
            gateway,
            dns: dns.clone(),
            wanted,
            config: RefCell::new(config),
            version: Cell::new(version),
            certificate: RefCell::default(),
            log,
            log_problem: RefCell::default(),
            cleaned: Cell::default(),
            hosts: RefCell::default(),
            uncovered: RefCell::default(),
            start: Instant::now(),
            unprotected,
        });
        socket.set_nonblocking(true)?;
        let socket = UnixListener::from_std(socket)?;
        let gone = |result: io::Result<()>| {
            let why = result.err().map(|error| format!(" ({error})")).unwrap_or_default();
            format!("starts again, because dns has ended{why}")
        };
        tokio::select! {
            _ = stop => {
                role.write_hits();
                Ok(())
            }
            result = role.watch() => result,
            () = role.tell(socket) => Ok(()),
            result = dns.read(reader) => Err(gone(result).into()),
            result = write(writer, waiting) => Err(gone(result).into()),
        }
    })
}

/// The service can run before anybody wants a gateway. Then this process does nothing but wait.
fn wait(store: &Store) -> Result<(u64, Config, Wanted), Box<dyn std::error::Error>> {
    let mut told = false;
    loop {
        let version = store.active()?.ok_or("there is no configuration yet; use: pacod-gate apply <file>")?;
        let (config, _) = store.version(version)?;
        if let Some(wanted) = wanted(&config) {
            return Ok((version, config, wanted));
        }
        if !told {
            eprintln!("pacod-gate gateway: waiting for [gateway] and [[url_rule]] in the configuration");
            told = true;
        }
        std::thread::sleep(LOOK);
    }
}

fn wanted(config: &Config) -> Option<Wanted> {
    config.gateway.clone().filter(|_| config.wants_gateway())
}

/// Waits until `dns` is there.
fn connect(path: &Path) -> io::Result<StdStream> {
    let mut told = false;
    loop {
        match StdStream::connect(path) {
            Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => {}
            other => return other,
        }
        if !told {
            eprintln!("pacod-gate gateway: waiting for dns");
            told = true;
        }
        std::thread::sleep(LOOK);
    }
}

fn own(wanted: &Wanted) -> Vec<IpAddr> {
    wanted.listen.iter().chain(&wanted.plain()).map(SocketAddr::ip).collect()
}

/// Takes out what this level of the query log hides.
fn hide(hits: &mut Vec<Hit>, level: &str) {
    match Level::parse(level) {
        Some(Level::Full) => {}
        Some(Level::NoClients) => hits.iter_mut().for_each(|hit| hit.client = None),
        // Without its host, an entry would say nothing.
        _ => hits.clear(),
    }
}

/// The certificate for devices, and its fingerprint.
fn root(authority: &Authority) -> Option<(String, String)> {
    let certificate = CertificateDer::from_pem_slice(authority.root.as_bytes()).ok()?;
    Some((authority.root.clone(), fingerprint(&certificate)))
}

impl Certificate {
    /// Reads the file if it is another one than before. Returns whether it was.
    fn look(&mut self, path: &Path) -> bool {
        let seen = fs::metadata(path).ok().map(|data| (data.ino(), data.mtime(), data.mtime_nsec(), data.size()));
        if seen == self.seen && (self.authority.is_some() || self.problem.is_some()) {
            return false;
        }
        let read = || {
            let mut content = Vec::new();
            File::open(path)?.take(MAX_AUTHORITY + 1).read_to_end(&mut content)?;
            Ok::<_, io::Error>(content)
        };
        let result = match read() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err("there is none yet".to_string()),
            Err(error) => Err(error.to_string()),
            Ok(content) => Authority::read(&content).map_err(|error| error.to_string()),
        };
        self.seen = seen;
        (self.authority, self.problem) = match result {
            Ok(authority) => (Some(authority), None),
            Err(problem) => (None, Some(format!("{problem}; use pacod-gate ca sign"))),
        };
        true
    }
}

impl Role {
    /// Looks for changes again and again.
    async fn watch(&self) -> Finished {
        self.settle();
        loop {
            tokio::time::sleep(LOOK).await;
            self.write_hits();
            // A version can be gone by now, if there were several changes at once: next time.
            if let Ok(Some(version)) = self.store.active()
                && version != self.version.get()
                && let Ok((config, _)) = self.store.version(version)
            {
                if wanted(&config).as_ref() != Some(&self.wanted) {
                    return Err("starts again, because [gateway] has changed".into());
                }
                self.gateway.set_plan(Plan::new(&config, own(&self.wanted))?);
                self.config.replace(config);
                self.version.set(version);
                eprintln!("pacod-gate gateway: uses version {version}");
            }
            self.settle();
        }
    }

    /// Writes which rules have decided, as far as the setting for the query log permits.
    fn write_hits(&self) {
        let mut hits = self.gateway.take_hits();
        let config = self.config.borrow();
        hide(&mut hits, &config.log.level);
        // Also without new entries, what is too old has to go.
        let is_due = self.cleaned.get().is_none_or(|last| last.elapsed() > HOUR);
        let result = match hits.is_empty() {
            true if !is_due => return,
            true => self.log.clean(now(), config.log.days),
            false => self.log.write(&hits, now(), config.log.days),
        };
        self.cleaned.set(Some(Instant::now()));
        let problem = result.err().map(|error| error.to_string());
        if let Some(problem) = problem.as_ref().filter(|problem| Some(*problem) != self.log_problem.borrow().as_ref()) {
            eprintln!("pacod-gate gateway: attention: the log of the rules cannot be written: {problem}");
        }
        self.log_problem.replace(problem);
    }

    /// Uses a new certificate, and tells `dns` for which hosts it may lead clients here.
    fn settle(&self) {
        let certificate = &mut *self.certificate.borrow_mut();
        let before = certificate.problem.clone();
        if certificate.look(&self.store.gateway_directory().join("authority")) {
            let opened = certificate.authority.as_ref().map(|authority| Signer::open(authority, SystemTime::now()));
            let signer = match opened {
                Some(Ok(signer)) => Some(signer),
                Some(Err(error)) => {
                    certificate.problem = Some(error.to_string());
                    None
                }
                None => None,
            };
            if signer.is_some() {
                eprintln!("pacod-gate gateway: uses a new certificate");
            }
            self.gateway.set_signer(signer);
        } else if let Some(authority) = &certificate.authority {
            // The time goes on, and the clock of a small machine can be wrong when it starts.
            if authority.is_valid(SystemTime::now()) != certificate.problem.is_none() {
                match Signer::open(authority, SystemTime::now()) {
                    Ok(signer) => {
                        self.gateway.set_signer(Some(signer));
                        certificate.problem = None;
                    }
                    Err(error) => certificate.problem = Some(error.to_string()),
                }
            }
        }
        if let Some(problem) = certificate.problem.as_ref().filter(|problem| before.as_ref() != Some(problem)) {
            eprintln!("pacod-gate gateway: attention: certificate: {problem}");
        }
        let usable = certificate.authority.as_ref().filter(|_| certificate.problem.is_none());
        let all = self.config.borrow().url_hosts();
        let (served, uncovered): (Vec<_>, Vec<_>) =
            all.into_iter().partition(|host| usable.is_some_and(|authority| authority.covers(host)));
        self.uncovered.replace(uncovered);
        if self.hosts.borrow().as_ref() != Some(&served) {
            self.dns.say(&Question::Hosts { hosts: served.clone() });
            self.hosts.replace(Some(served));
        }
    }

    /// Answers questions about the state.
    async fn tell(self: &Rc<Self>, socket: UnixListener) {
        loop {
            match socket.accept().await {
                Ok((stream, _)) => {
                    let role = self.clone();
                    spawn_local(async move { timeout(PATIENCE, role.answer(stream)).await });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    async fn answer(&self, mut stream: UnixStream) -> io::Result<()> {
        let mut line = Vec::new();
        BufReader::new((&mut stream).take(MAX_REQUEST as u64)).read_until(b'\n', &mut line).await?;
        let result = match serde_json::from_slice(&line) {
            Ok(GatewayRequest::State) => Ok(self.state()),
            Err(error) => Err(error.to_string()),
        };
        stream.write_all(&serde_json::to_vec(&result)?).await
    }

    fn state(&self) -> GatewayState {
        let certificate = self.certificate.borrow();
        let counters = self.gateway.counters();
        let requests = [
            ("passed", counters.passed),
            ("blocked", counters.blocked),
            ("redirected", counters.redirected),
            ("refused", counters.refused),
            ("failed", counters.failed),
        ];
        GatewayState {
            version: self.version.get(),
            uptime: self.start.elapsed().as_secs(),
            unprotected: self.unprotected.clone(),
            problem: certificate.problem.clone(),
            until: certificate.authority.as_ref().map(|authority| authority.until as i64),
            hosts: self.hosts.borrow().as_ref().map_or(0, Vec::len),
            uncovered: self.uncovered.borrow().clone(),
            unasked: counters.unasked,
            refused: self.gateway.refused(),
            root: certificate.authority.as_ref().and_then(root),
            log: self.log_problem.borrow().clone(),
            requests: requests.map(|(what, count)| (what.to_string(), count)).into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_data_does_not_reach_the_log() {
        let hit = Hit { client: Some("192.0.2.7".into()), host: "a.example".into(), ..Hit::default() };
        let left = |level: &str| {
            let mut hits = vec![hit.clone()];
            hide(&mut hits, level);
            hits
        };
        assert_eq!(left("full"), std::slice::from_ref(&hit));
        assert_eq!(left("no-clients"), [Hit { client: None, ..hit.clone() }]);
        for level in ["no-domains", "anonymous", "counters", "off", "unknown"] {
            assert_eq!(left(level), [], "{level}");
        }
    }
}
