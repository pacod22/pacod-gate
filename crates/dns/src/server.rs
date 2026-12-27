use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener as StdListener, UdpSocket as StdUdpSocket};
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{io, mem};

use pacod_gate_policy::{Action, BlockAnswer, Cause, Policy, Recognised, Route, Target};
use pacod_gate_qlog::{self as qlog, Log, Status};
use pacod_gate_resolver::checked::{Checked, Checking, Checks};
use pacod_gate_resolver::endpoint::Endpoint;
use pacod_gate_resolver::forward::Forwarder;
use pacod_gate_resolver::tls::Roots;
use pacod_gate_resolver::upstream::{Ask, Health, Reply, Upstream};
use pacod_gate_sys::neighbour::Neighbours;
use pacod_gate_sys::socket::{self, Batch, Peer, RECEIVE, SEND};
use pacod_gate_wire::{Builder, Error, HEADER, Header, MAX_CHAIN, MAX_MESSAGE, Name, Query, qtype, rcode};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::{JoinSet, LocalSet, spawn_local, yield_now};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::answer::{self, Transport};
use crate::clients::{Clients, Identity};
use crate::devices::{DeviceNames, LIFETIME};
use crate::guard::{Guard, Objection, Special};
use crate::judge::{Finding, Judge, Step};
use crate::limit::RateLimit;
use crate::network::Network;
use crate::steering::{Served, Steered, Steering};
use crate::{doh, doq, stream};
use pacod_gate_resolver::certificate::Certificate;

/// Longest answer that is stored; see the cache.
const STORED: usize = 4096;
/// Longest lifetime in an ended answer that is used because no server answers (RFC 8767).
const STALE: u32 = 30;
/// Lifetime of redirections in seconds.
const REDIRECTED: u32 = 60;
/// Most questions to other servers for one answer: more is needed only if own records, redirections
/// and zones on other servers lead to each other.
const ASKED: usize = 4;
/// Questions to upstream at the same time, for each worker and for each client.
const WAITING: usize = 2048;
const WAITING_PER_CLIENT: usize = 256;
/// TCP connections at the same time, for each worker and for each client.
const CONNECTIONS: usize = 256;
const CONNECTIONS_PER_CLIENT: usize = 16;
/// How long a TCP client may be quiet, or take to send a query or to receive an answer. With
/// encryption longer, because a new connection costs more.
const TCP_IDLE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);
/// How long a client may take to agree on the encryption.
const HANDSHAKE: Duration = Duration::from_secs(5);

/// Encrypted DNS for clients.
#[derive(Clone, Debug, Default)]
pub struct Encrypted {
    /// Addresses for DNS over TLS.
    pub tls: Vec<SocketAddr>,
    /// Addresses for DNS over HTTPS.
    pub https: Vec<SocketAddr>,
    /// Addresses for DNS over QUIC.
    pub quic: Vec<SocketAddr>,
    /// Needed for all of them.
    pub certificate: Option<Arc<Certificate>>,
    /// The name in the certificate, if clients shall be told about these addresses.
    pub announce: Option<Name>,
}

/// What the DNS process needs to know.
#[derive(Clone)]
pub struct Settings {
    /// Addresses to listen on, UDP and TCP.
    pub listen: Vec<SocketAddr>,
    /// Upstream servers in order of preference.
    pub upstream: Vec<Endpoint>,
    /// The certificate authorities that the system trusts.
    pub roots: Option<Roots>,
    /// How the answers of the upstream servers are checked.
    pub checks: Checks,
    /// Who may ask. Queries from elsewhere get no answer.
    pub clients: Vec<Network>,
    /// Memory for stored answers, in bytes.
    pub cache: usize,
    /// Queries per second for each client and worker; 0 is no limit.
    pub rate: u32,
    /// Number of threads.
    pub workers: usize,
    /// The version of the configuration that all this comes from.
    pub version: u64,
    /// What is blocked. Without a policy, nothing is.
    pub policy: Option<Arc<Policy>>,
    /// Names of devices with a lease. They must fit to the policy.
    pub names: Option<Arc<DeviceNames>>,
    /// Hosts whose clients are led to the URL gateway.
    pub steering: Option<Arc<Steering>>,
    /// The hosts that the gateway can serve. Missing while there is no gateway.
    pub served: Option<Arc<Served>>,
    /// Groups for which nothing is blocked until this moment.
    pub paused: Vec<(u8, Instant)>,
    /// Which addresses public servers may answer with.
    pub guard: Guard,
    /// Encrypted DNS. Only `announce` can change while the server runs.
    pub encrypted: Encrypted,
    /// Where queries are noted.
    pub log: Option<Arc<Log>>,
}

impl Default for Settings {
    fn default() -> Settings {
        let cores = thread::available_parallelism().map_or(1, usize::from);
        Settings {
            listen: Vec::new(),
            upstream: Vec::new(),
            roots: None,
            checks: Checks::default(),
            clients: Network::private(),
            cache: 4 << 20,
            rate: 1000,
            workers: cores.min(2),
            version: 0,
            policy: None,
            names: None,
            steering: None,
            served: None,
            paused: Vec::new(),
            guard: Guard::default(),
            encrypted: Encrypted::default(),
            log: None,
        }
    }
}

/// What can change while the server runs. It is replaced as a whole, so that no query is answered
/// with parts of two configurations.
#[derive(Clone)]
pub(crate) struct Active {
    version: u64,
    pub(crate) policy: Option<Arc<Policy>>,
    clients: Vec<Network>,
    rate: u32,
    paused: Vec<(u8, Instant)>,
    pub(crate) guard: Arc<Guard>,
    pub(crate) names: Option<Arc<DeviceNames>>,
    pub(crate) steering: Option<Arc<Steering>>,
    pub(crate) served: Option<Arc<Served>>,
    /// The data of the SVCB records that lead to the encrypted servers.
    announced: Vec<Vec<u8>>,
}

impl Active {
    fn new(settings: &Settings, encrypted: &Encrypted) -> Arc<Active> {
        Arc::new(Active {
            version: settings.version,
            policy: settings.policy.clone(),
            clients: settings.clients.clone(),
            rate: settings.rate,
            paused: settings.paused.clone(),
            guard: Arc::new(settings.guard.clone()),
            names: settings.names.clone(),
            steering: settings.steering.clone(),
            served: settings.served.clone(),
            announced: settings.encrypted.announce.map(|name| announced(&name, encrypted)).unwrap_or_default(),
        })
    }

    fn is_client(&self, address: IpAddr) -> bool {
        self.clients.iter().any(|network| network.contains(address))
    }

    /// The client as the policy sees it. Its name is looked up only if it can matter.
    fn client(&self, from: &Identity) -> pacod_gate_policy::Client<'_> {
        let uses_hosts = self.policy.as_ref().is_some_and(|policy| policy.uses_hosts());
        from.client(self.names.as_deref().filter(|_| uses_hosts))
    }

    fn is_paused(&self, group: u8) -> bool {
        self.paused.iter().any(|(paused, until)| *paused == group && Instant::now() < *until)
    }
}

/// The running DNS server. Dropping it stops all threads.
pub struct Server {
    addresses: Vec<SocketAddr>,
    encrypted: Arc<Encrypted>,
    stop: Option<watch::Sender<()>>,
    handle: Handle,
    threads: Vec<JoinHandle<io::Result<()>>>,
}

/// Changes and questions a running server, from any thread.
#[derive(Clone)]
pub struct Handle {
    active: watch::Sender<Arc<Active>>,
    forwarder: Arc<Forwarder>,
    encrypted: Arc<Encrypted>,
}

/// An answer that is on its way. In a box, because otherwise the compiler puts the whole server, with the check
/// of signatures, a second time into the crate that waits for it: 690 kB (ADR 0047).
pub type Answering<'a> = Pin<Box<dyn Future<Output = io::Result<Explanation>> + 'a>>;

/// What the gateway must know about a client and a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The version of the configuration.
    pub version: u64,
    /// The group of the client.
    pub group: u8,
    /// The gateway may look at its addresses.
    pub inspects: bool,
    /// Nothing is blocked for this group at the moment.
    pub paused: bool,
    /// Why the policy for domains blocks the host.
    pub blocked: Option<qlog::Cause>,
}

/// How the server comes to its answer for one client.
#[derive(Clone, Debug)]
pub struct Explanation {
    /// The version of the configuration.
    pub version: u64,
    /// The client may ask. Otherwise there is nothing else to say.
    pub permitted: bool,
    /// Its MAC address, if the system knows it.
    pub mac: Option<[u8; 6]>,
    /// Its group.
    pub group: u8,
    /// How it was recognised.
    pub by: Recognised,
    /// Nothing is blocked for this group at the moment.
    pub paused: bool,
    /// All names that were judged, in this order.
    pub steps: Vec<Step>,
    /// What the log would say.
    pub status: Status,
    /// The cause that the log would name.
    pub cause: qlog::Cause,
    /// The answer. Empty if there is none.
    pub answer: Vec<u8>,
}

impl Handle {
    /// Uses other settings from the next query on. Queries in progress are not disturbed. Addresses
    /// to listen on, memory and threads stay as they are, and the log too. After an error, a text for
    /// administrators, nothing has changed.
    pub fn activate(&self, settings: &Settings) -> Result<(), String> {
        self.forwarder.replace(&settings.upstream, settings.roots.as_ref(), &settings.checks)?;
        self.active.send_replace(Active::new(settings, &self.encrypted));
        Ok(())
    }

    /// How the upstream servers are doing.
    pub fn health(&self) -> Vec<Health> {
        self.forwarder.health()
    }

    /// How the checks of their answers are going.
    pub fn checking(&self) -> Checking {
        self.forwarder.checking()
    }

    /// Why the last answer for this name was not used, if its signatures were wrong.
    pub fn problem(&self, name: &Name) -> Option<String> {
        self.forwarder.problem(name)
    }

    /// Stops blocking for these groups until the given moments, and for no others.
    pub fn pause(&self, paused: Vec<(u8, Instant)>) {
        self.active.send_modify(|active| *active = Arc::new(Active { paused, ..Active::clone(active) }));
    }

    /// Uses other names of devices. They must belong to the version in use.
    pub fn name_devices(&self, names: Option<Arc<DeviceNames>>) {
        self.active.send_modify(|active| *active = Arc::new(Active { names, ..Active::clone(active) }));
    }

    /// Leads clients to the gateway for these hosts from now on, or never.
    pub fn serve(&self, served: Option<Arc<Served>>) {
        self.active.send_modify(|active| *active = Arc::new(Active { served, ..Active::clone(active) }));
    }

    /// Who a client is, and whether the policy for domains blocks a host. Asks no other server.
    pub fn judge(&self, name: &Name, client: IpAddr) -> io::Result<Verdict> {
        let worker = Worker::new(self.forwarder.clone(), self.active.subscribe(), Neighbours::open()?, None);
        let interface = worker.known.borrow_mut().lookup().interface(client).unwrap_or(0);
        let from = worker.identify(client, interface);
        let (judge, version) = worker.judge(&from);
        let permitted = judge.active.is_client(client);
        let inspects = judge.active.steering.as_ref().is_some_and(|steering| steering.inspects(judge.group));
        let route = judge.route(name, qtype::A, true);
        let blocked = matches!(&route, Route::Decided(decision) if decision.action == Action::Block);
        Ok(Verdict {
            version,
            group: judge.group,
            inspects: permitted && inspects,
            paused: judge.paused,
            blocked: blocked.then(|| Note::new(&route, version).cause),
        })
    }

    /// The version in use.
    pub fn version(&self) -> u64 {
        self.active.borrow().version
    }

    /// The policy in use.
    pub fn policy(&self) -> Option<Arc<Policy>> {
        self.active.borrow().policy.clone()
    }

    /// Answers a question exactly like one from this client, but notes every step instead of logging
    /// it. Must run inside `tokio`, with one thread.
    pub fn explain<'a>(&'a self, name: &'a Name, qtype: u16, client: IpAddr) -> Answering<'a> {
        Box::pin(self.answer(name, qtype, client, None))
    }

    /// The answer that a client would get without the gateway. `open`: a rule allows the name, whatever the
    /// policy for domains says.
    pub fn real<'a>(&'a self, name: &'a Name, qtype: u16, client: IpAddr, open: bool) -> Answering<'a> {
        Box::pin(self.answer(name, qtype, client, Some(open)))
    }

    async fn answer(&self, name: &Name, qtype: u16, client: IpAddr, direct: Option<bool>) -> io::Result<Explanation> {
        let explained = Explained { direct, ..Explained::default() };
        let worker = Worker::new(self.forwarder.clone(), self.active.subscribe(), Neighbours::open()?, None);
        let worker = Worker { explained: Some(explained), ..worker };
        let interface = worker.known.borrow_mut().lookup().interface(client).unwrap_or(0);
        let from = worker.identify(client, interface);
        let active = worker.active();
        let recognised = active.policy.as_ref().map(|policy| policy.recognise(&active.client(&from)));
        let (group, by) = recognised.unwrap_or((pacod_gate_policy::DEFAULT_GROUP, Recognised::Default));
        let mut explanation = Explanation {
            version: active.version,
            permitted: active.is_client(client),
            mac: from.mac(),
            group,
            by,
            paused: active.is_paused(group),
            steps: Vec::new(),
            status: Status::Failed,
            cause: qlog::Cause::None,
            answer: Vec::new(),
        };
        if !explanation.permitted {
            return Ok(explanation);
        }
        let mut request = [0; 512];
        let question = [name.as_bytes(), &qtype.to_be_bytes(), &[0, 1]].concat();
        let wrong = |error: Error| io::Error::other(format!("{error:?}"));
        let mut builder = Builder::new(&mut request, 0, 0x0100, &question).map_err(wrong)?;
        builder.record(3, &Name::ROOT, qtype::OPT, 1232, 0, |_| Ok(())).map_err(wrong)?;
        let length = builder.finish();
        let mut out = vec![0; MAX_MESSAGE];
        explanation.answer = match worker.handle(&request[..length], &from, Transport::Tcp, &mut out) {
            Next::Reply(length) => out[..length].to_vec(),
            Next::Ignore => Vec::new(),
            Next::Ask(ask) => worker.ask(&request[..length], &from, *ask, Transport::Tcp).await.unwrap_or_default(),
        };
        if let Some(explained) = worker.explained {
            explanation.steps = explained.steps.into_inner();
            let note = explained.note.get();
            (explanation.status, explanation.cause) = (note.status, note.cause);
        }
        Ok(explanation)
    }
}

impl Server {
    /// Opens all sockets and starts the threads.
    pub fn start(settings: &Settings) -> io::Result<Server> {
        let upstream = Upstream::new(&settings.upstream, settings.roots.as_ref()).map_err(io::Error::other)?;
        let upstream = Checked::new(upstream, &settings.checks).map_err(io::Error::other)?;
        let forwarder = Arc::new(Forwarder::new(settings.cache, upstream));
        let (stop, stopped) = watch::channel(());
        // With port 0, a free port is found first, and then all workers use the same.
        let addresses = settings.listen.iter().map(|&address| free(address)).collect::<io::Result<Vec<_>>>()?;
        let mut encrypted = settings.encrypted.clone();
        for address in encrypted.tls.iter_mut().chain(&mut encrypted.https) {
            *address = free(*address)?;
        }
        // A connection stays with one socket, so only one worker has it.
        let mut quic = Vec::new();
        for address in &mut encrypted.quic {
            *address = free(*address)?;
            quic.push(socket::bind(*address)?);
        }
        let encrypted = Arc::new(encrypted);
        let (active, _) = watch::channel(Active::new(settings, &encrypted));
        let handle = Handle { active, forwarder, encrypted: encrypted.clone() };
        let mut server = Server { addresses, encrypted, stop: Some(stop), handle, threads: Vec::new() };
        for number in 0..settings.workers.max(1) {
            let sockets =
                server.addresses.iter().map(|&address| Ok((socket::bind(address)?, socket::listen(address)?)));
            let secure = |addresses: &[SocketAddr]| {
                addresses.iter().map(|&address| socket::listen(address)).collect::<io::Result<Vec<_>>>()
            };
            let sockets = Sockets {
                plain: sockets.collect::<io::Result<_>>()?,
                tls: secure(&server.encrypted.tls)?,
                https: secure(&server.encrypted.https)?,
                quic: mem::take(&mut quic),
            };
            let (forwarder, active) = (server.handle.forwarder.clone(), server.handle.active.subscribe());
            let (neighbours, log, stopped) = (Neighbours::open()?, settings.log.clone(), stopped.clone());
            let certificate = server.encrypted.certificate.clone();
            let worker = move || Worker { certificate, ..Worker::new(forwarder, active, neighbours, log) };
            let run = move || work(sockets, worker(), stopped);
            server.threads.push(thread::Builder::new().name(format!("dns-{number}")).spawn(run)?);
        }
        Ok(server)
    }

    /// The addresses in use, with the real port where 0 was given.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// The addresses of the encrypted servers, with the real ports.
    pub fn encrypted(&self) -> &Encrypted {
        &self.encrypted
    }

    /// For changes and questions while the server runs.
    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }

    /// Waits until a thread ends, which happens only after an error.
    pub fn wait(mut self) -> io::Result<()> {
        for thread in self.threads.drain(..) {
            thread.join().map_err(|_| io::Error::other("a DNS thread has panicked"))??;
        }
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop = None;
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// The address with its port, or with one that is free for UDP and TCP if its port is 0.
fn free(address: SocketAddr) -> io::Result<SocketAddr> {
    if address.port() != 0 {
        return Ok(address);
    }
    let mut tries = 20;
    loop {
        // Not with a socket that shares its address: for those, Linux also gives out ports that another
        // process already shares, and then each of the two gets a part of the queries.
        let found = StdUdpSocket::bind(address)?.local_addr()?;
        tries -= 1;
        match StdListener::bind(found) {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && tries > 0 => {}
            result => return result.map(|_| found),
        }
    }
}

/// What one worker listens on.
struct Sockets {
    plain: Vec<(StdUdpSocket, StdListener)>,
    tls: Vec<StdListener>,
    https: Vec<StdListener>,
    quic: Vec<StdUdpSocket>,
}

/// The data of the records that lead a client from this server to the encrypted ones (RFC 9461 and
/// 9462): priority, name, then the parameters in the order of their numbers.
fn announced(name: &Name, encrypted: &Encrypted) -> Vec<Vec<u8>> {
    let kinds = [(&encrypted.quic, doq::PROTOCOL), (&encrypted.https, doh::PROTOCOL), (&encrypted.tls, DOT)];
    let kinds = kinds.iter().filter_map(|(addresses, protocol)| Some((addresses.first()?.port(), *protocol)));
    let record = |(priority, (port, protocol)): (u16, (u16, &[u8]))| {
        let mut data = [&priority.to_be_bytes(), name.as_bytes()].concat();
        let mut add = |key: u16, value: &[u8]| {
            data.extend([key.to_be_bytes(), (value.len() as u16).to_be_bytes()].concat());
            data.extend(value);
        };
        add(1, &[&[protocol.len() as u8], protocol].concat());
        add(3, &port.to_be_bytes());
        if protocol == doh::PROTOCOL {
            add(7, format!("{}{{?dns}}", doh::PATH).as_bytes());
        }
        data
    };
    (1..).zip(kinds).map(record).collect()
}

/// Runs one thread until the server is dropped.
fn work(sockets: Sockets, worker: Worker, mut stopped: watch::Receiver<()>) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let worker = Rc::new(worker);
    LocalSet::new().block_on(&runtime, async move {
        let mut loops = JoinSet::new();
        if let Some(certificate) = &worker.certificate {
            for (listeners, protocol) in [(sockets.tls, DOT), (sockets.https, doh::PROTOCOL)] {
                let tls = Arc::new(certificate.server(protocol).map_err(io::Error::other)?);
                for listener in listeners {
                    let way = Way::Encrypted(tls.clone(), protocol);
                    loops.spawn_local(worker.clone().serve_streams(TcpListener::from_std(listener)?, way));
                }
            }
            for socket in sockets.quic {
                let endpoint =
                    doq::endpoint(socket, certificate.server(doq::PROTOCOL).map_err(io::Error::other)?, IDLE)?;
                loops.spawn_local(doq::serve(worker.clone(), endpoint, HANDSHAKE));
            }
        }
        for (udp, tcp) in sockets.plain {
            loops.spawn_local(worker.clone().serve_udp(Rc::new(UdpSocket::from_std(udp)?)));
            loops.spawn_local(worker.clone().serve_streams(TcpListener::from_std(tcp)?, Way::Plain));
        }
        let mut stopped = pin!(stopped.changed());
        std::future::poll_fn(|context| {
            if stopped.as_mut().poll(context).is_ready() {
                return Poll::Ready(Ok(()));
            }
            // A loop never ends by itself. If one has panicked, the service manager must know.
            loops.poll_join_next(context).map(|_| Err(io::Error::other("a DNS listener has stopped")))
        })
        .await
    })
}

/// The name of DNS over TLS in the handshake.
const DOT: &[u8] = b"dot";

/// How a connection is used.
#[derive(Clone)]
enum Way {
    Plain,
    /// With the protocol that follows after the handshake.
    Encrypted(Arc<rustls::ServerConfig>, &'static [u8]),
}

/// Where the queries of a connection come from.
#[derive(Clone, Copy)]
pub(crate) struct Origin {
    address: IpAddr,
    interface: u32,
    encrypted: bool,
}

/// A query that must wait for another server.
pub(crate) struct Later(Identity, Box<Ask>);

pub(crate) struct Worker {
    forwarder: Arc<Forwarder>,
    changes: RefCell<watch::Receiver<Arc<Active>>>,
    active: RefCell<Arc<Active>>,
    limit: RefCell<RateLimit>,
    known: RefCell<Clients<Neighbours>>,
    /// Room for a stored answer before it is adapted to the client.
    stored: RefCell<Box<[u8; STORED]>>,
    /// Room for an answer that is put together. Memory that is never used costs nothing.
    joined: RefCell<Vec<u8>>,
    /// Room for a finished answer that is longer than a UDP packet.
    wide: RefCell<Vec<u8>>,
    /// Room for answers that had to wait for upstream.
    late: RefCell<Batch<SEND>>,
    waiting: Counter,
    connections: Counter,
    log: Option<Arc<Log>>,
    certificate: Option<Arc<Certificate>>,
    /// Only in the worker that explains an answer.
    explained: Option<Explained>,
    start: Instant,
}

#[derive(Default)]
struct Explained {
    steps: RefCell<Vec<Step>>,
    note: Cell<Note>,
    /// The gateway asks, and whether for a name that is allowed whatever the policy says.
    direct: Option<bool>,
}

/// What the log says about a query.
#[derive(Clone, Copy)]
struct Note {
    status: Status,
    cause: qlog::Cause,
    version: u64,
}

impl Default for Note {
    fn default() -> Note {
        Note::failed(0)
    }
}

impl Note {
    fn failed(version: u64) -> Note {
        Note { status: Status::Failed, cause: qlog::Cause::None, version }
    }

    fn new(route: &Route, version: u64) -> Note {
        let zone = |zone: Option<u32>| zone.map_or(qlog::Cause::None, qlog::Cause::Zone);
        let (status, cause) = match route {
            Route::Missing(number) | Route::Local { zone: number, .. } => (Status::Local, zone(*number)),
            Route::Device { zone, .. } => (Status::Local, qlog::Cause::Zone(*zone)),
            Route::Forward { zone, .. } => (Status::Forwarded, qlog::Cause::Zone(*zone)),
            Route::Redirect { number, .. } => (Status::Redirected, qlog::Cause::Redirect(*number)),
            Route::Decided(decision) => {
                let status = if decision.action == Action::Block { Status::Blocked } else { Status::Forwarded };
                (status, Note::cause(decision.cause))
            }
        };
        Note { status, cause, version }
    }

    fn cause(cause: Cause) -> qlog::Cause {
        match cause {
            Cause::Rule(number) => qlog::Cause::Rule(number),
            Cause::List(number) => qlog::Cause::List(number),
            Cause::Default => qlog::Cause::Default,
        }
    }
}

/// What to do with a message from a client.
enum Next {
    Reply(usize),
    Ignore,
    Ask(Box<Ask>),
}

impl Worker {
    fn new(
        forwarder: Arc<Forwarder>,
        mut changes: watch::Receiver<Arc<Active>>,
        neighbours: Neighbours,
        log: Option<Arc<Log>>,
    ) -> Worker {
        let active = changes.borrow_and_update().clone();
        Worker {
            forwarder,
            limit: RefCell::new(RateLimit::new(active.rate)),
            changes: RefCell::new(changes),
            active: RefCell::new(active),
            known: RefCell::new(Clients::new(neighbours)),
            stored: RefCell::new(Box::new([0; STORED])),
            joined: RefCell::new(vec![0; MAX_MESSAGE]),
            wide: RefCell::new(vec![0; MAX_MESSAGE]),
            late: RefCell::default(),
            waiting: Counter::new(WAITING, WAITING_PER_CLIENT),
            connections: Counter::new(CONNECTIONS, CONNECTIONS_PER_CLIENT),
            log,
            certificate: None,
            explained: None,
            start: Instant::now(),
        }
    }

    async fn serve_udp(self: Rc<Self>, socket: Rc<UdpSocket>) {
        let (mut requests, mut replies) = (Batch::<RECEIVE>::default(), Batch::<SEND>::default());
        loop {
            let received = match socket.readable().await {
                Ok(()) => socket.try_io(Interest::READABLE, || requests.receive(&*socket)),
                Err(error) => Err(error),
            };
            match received {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                // For example no memory: a pause instead of a busy loop.
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            }
            let active = self.active();
            for (request, peer) in requests.messages() {
                // Before anything else: strangers cause no kernel request and no place in a table.
                if !active.is_client(peer.remote.ip()) {
                    continue;
                }
                let from = self.identify(peer.remote.ip(), peer.interface);
                let mut next = Next::Ignore;
                replies.push(peer, |out| {
                    next = self.handle(request, &from, Transport::Udp, out);
                    if let Next::Reply(length) = next { Some(length) } else { None }
                });
                if let Next::Ask(ask) = next {
                    self.clone().answer_later(socket.clone(), request, peer, from, ask);
                }
            }
            replies.send(&*socket);
            // Lets waiting answers through when queries never pause.
            yield_now().await;
        }
    }

    fn answer_later(self: Rc<Self>, socket: Rc<UdpSocket>, request: &[u8], peer: Peer, from: Identity, ask: Box<Ask>) {
        let Some(place) = self.waiting.enter(from.number()) else { return };
        let request: Box<[u8]> = request.into();
        spawn_local(async move {
            let _place = place;
            let Some(answer) = self.ask(&request, &from, *ask, Transport::Udp).await else { return };
            let mut late = self.late.borrow_mut();
            late.push(peer, |buffer| {
                buffer.get_mut(..answer.len())?.copy_from_slice(&answer);
                Some(answer.len())
            });
            late.send(&*socket);
        });
    }

    /// Accepts connections for as long as the server runs.
    async fn serve_streams(self: Rc<Self>, listener: TcpListener, way: Way) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let Some(origin) = self.origin(peer.ip(), matches!(way, Way::Encrypted(..))) else { continue };
                    let Some(place) = self.connection(&origin) else { continue };
                    // Errors concern only this client, and it notices them itself.
                    let _ = stream.set_nodelay(true);
                    spawn_local(self.clone().serve_stream(stream, way.clone(), origin, place));
                }
                // For example too many open files.
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    }

    async fn serve_stream(self: Rc<Self>, stream: TcpStream, way: Way, origin: Origin, place: Place) {
        let Way::Encrypted(tls, protocol) = way else {
            let _ = stream::serve(self, stream, origin, place, TCP_IDLE).await;
            return;
        };
        let Ok(Ok(stream)) = timeout(HANDSHAKE, TlsAcceptor::from(tls).accept(stream)).await else { return };
        if protocol == DOT {
            let _ = stream::serve(self, stream, origin, place, IDLE).await;
        } else if stream.get_ref().1.alpn_protocol() == Some(protocol) {
            let _ = doh::serve(self, stream, origin, place, IDLE).await;
        }
    }

    /// Where a connection comes from, or `None` if nobody there may ask.
    ///
    /// The system does not say through which interface a connection came. The way back to the client
    /// cannot be forged: the connection exists only because of it.
    pub(crate) fn origin(&self, address: IpAddr, encrypted: bool) -> Option<Origin> {
        if !self.active().is_client(address) {
            return None;
        }
        let interface = self.known.borrow_mut().lookup().interface(address).unwrap_or(0);
        Some(Origin { address, interface, encrypted })
    }

    /// Counts a connection for as long as the place lives.
    pub(crate) fn connection(&self, origin: &Origin) -> Option<Place> {
        self.connections.enter(self.identify(origin.address, origin.interface).number())
    }

    /// Answers a query that came over a connection. `Ok(None)`: it gets no answer.
    ///
    /// The client is recognised for each query, because its group, and whether it may ask at all, can
    /// change while the connection lasts.
    pub(crate) fn at_once(&self, request: &[u8], origin: &Origin) -> Result<Option<Vec<u8>>, Later> {
        if !self.active().is_client(origin.address) {
            return Ok(None);
        }
        let from = self.identify(origin.address, origin.interface);
        let mut wide = self.wide.borrow_mut();
        match self.handle(request, &from, Transport::Tcp, &mut wide) {
            Next::Reply(length) => Ok(Some(sealed(request, &wide[..length], origin))),
            Next::Ignore => Ok(None),
            Next::Ask(ask) => Err(Later(from, ask)),
        }
    }

    /// Continues with what [`Worker::at_once`] could not answer.
    pub(crate) async fn later(&self, request: &[u8], origin: &Origin, later: Later) -> Option<Vec<u8>> {
        let Later(from, ask) = later;
        let _place = self.waiting.enter(from.number())?;
        let answer = self.ask(request, &from, *ask, Transport::Tcp).await?;
        Some(sealed(request, &answer, origin))
    }

    /// Everything that needs no waiting. Must not allocate for a stored answer.
    fn handle(&self, request: &[u8], from: &Identity, transport: Transport, out: &mut [u8]) -> Next {
        let reply = |length: Option<usize>| length.map_or(Next::Ignore, Next::Reply);
        if !self.limit.borrow_mut().permit(from.number(), self.now()) {
            return Next::Ignore;
        }
        let query = match Query::parse(request) {
            Ok(query) => query,
            Err(error) => return reply(answer::refuse(request, error, out)),
        };
        if query.edns.as_ref().is_some_and(|edns| edns.version != 0) {
            return reply(answer::bad_version(request, &query, out));
        }
        match (query.question.qclass, query.question.qtype) {
            // Transfers of zones and records that exist only inside a message.
            (1, qtype::OPT | 0 | 249..=254) => return reply(answer::empty(request, &query, rcode::NOTIMP, out)),
            (1, _) => {}
            _ => return reply(answer::empty(request, &query, rcode::REFUSED, out)),
        }
        let mut note = Note::default();
        let next = self.resolve(request, &query, from, transport, &[], &mut note, out);
        if !matches!(next, Next::Ask(_)) {
            self.log(&query, from, &note, &next, None, out);
        }
        next
    }

    /// Notes an answered query. Queries that are no proper questions, or too many, are not noted.
    fn log(&self, query: &Query, from: &Identity, note: &Note, next: &Next, start: Option<Instant>, out: &[u8]) {
        if let Some(explained) = &self.explained {
            explained.note.set(*note);
        }
        let Some(log) = &self.log else { return };
        let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_millis() as i64);
        log.add(&qlog::Entry {
            time,
            client: from.address,
            name: &query.question.name,
            qtype: query.question.qtype,
            status: note.status,
            rcode: if matches!(next, Next::Reply(_)) { out[3] & 15 } else { rcode::NOERROR },
            cause: note.cause,
            version: note.version,
            micros: start.map_or(0, |start| start.elapsed().as_micros() as u32),
        });
    }

    /// Goes from the name in the question to the answer, over own records, redirections and stored
    /// answers. Starts again from the beginning when `given` has another answer from outside, so that
    /// everything in the final answer follows from one policy. Must not allocate if nothing is asked.
    #[expect(clippy::too_many_arguments, reason = "one call for each of the two ways to an answer")]
    fn resolve(
        &self,
        request: &[u8],
        query: &Query,
        from: &Identity,
        transport: Transport,
        given: &[(Ask, Option<Arc<Reply>>)],
        note: &mut Note,
        out: &mut [u8],
    ) -> Next {
        let reply = |length: Option<usize>| length.map_or(Next::Ignore, Next::Reply);
        let failed = |out: &mut [u8]| reply(answer::empty(request, query, rcode::SERVFAIL, out));
        let (judge, version) = self.judge(from);
        if let Some(steps) = judge.steps {
            // Only the last attempt leads to the answer.
            steps.borrow_mut().clear();
        }
        let qtype = query.question.qtype;
        let mut name = query.question.name;
        let (mut stored, mut joined) = (self.stored.borrow_mut(), self.joined.borrow_mut());
        let question = &request[HEADER..query.question.end];
        let Ok(mut builder) = Builder::new(&mut joined[..], query.header.id, 0x8000, question) else {
            return failed(out);
        };
        if let Some(special) = judge.active.guard.specials.find(&name) {
            let active = self.active();
            let announced = self.certificate.as_ref().is_some_and(|certificate| certificate.is_loaded())
                && special == Special::Resolver
                && qtype == qtype::SVCB
                && name.as_bytes() == b"\x04_dns\x08resolver\x04arpa\0";
            if announced && !active.announced.is_empty() {
                *note = Note { status: Status::Local, cause: qlog::Cause::Resolver, version };
                for data in &active.announced {
                    if builder.record(1, &name, qtype, 1, REDIRECTED, |builder| builder.bytes(data)).is_err() {
                        return failed(out);
                    }
                }
                let length = builder.finish();
                return reply(answer::finish(request, query, transport, &mut joined[..length], 0, u32::MAX, out));
            }
            let (code, cause) = match special {
                Special::Firefox => (rcode::NXDOMAIN, qlog::Cause::Firefox),
                Special::PrivateRelay => (rcode::NXDOMAIN, qlog::Cause::PrivateRelay),
                Special::Resolver => (rcode::NOERROR, qlog::Cause::Resolver),
            };
            *note = Note { status: Status::Local, cause, version };
            return reply(answer::empty(request, query, code, out));
        }
        *note = Note::failed(version);
        let mut code = rcode::NOERROR;
        let mut redirected = false;
        for step in 0.. {
            // A circle, or a chain that no client would follow.
            if step == MAX_CHAIN {
                *note = Note::failed(version);
                return failed(out);
            }
            let route = judge.route(&name, qtype, !redirected);
            // The first step says why; a later one only if it blocks.
            if step == 0 {
                *note = Note::new(&route, version);
                // Only the name in the question: whoever only leads to a host with rules has none.
                if let Some(steered) = judge.steer(&name, &route) {
                    let (status, number) = match steered {
                        Steered::Gateway(number) => (Status::Redirected, number),
                        Steered::Blocked(number) => (Status::Blocked, number),
                    };
                    let addresses = judge.active.steering.as_ref().map(|steering| steering.addresses());
                    let steered_note = Note { status, cause: qlog::Cause::Url(number), version };
                    match (steered, qtype) {
                        (Steered::Blocked(_), _) => {
                            *note = steered_note;
                            return reply(answer::blocked(request, query, judge.block_answer(), out));
                        }
                        // "No data" for the last two: they would lead past the gateway (ADR 0046).
                        (_, qtype::A | qtype::AAAA | qtype::HTTPS | qtype::SVCB) => {
                            *note = steered_note;
                            let (v4, v6) = addresses.unwrap_or_default();
                            if add_target(&mut builder, &Target::Address(v4, v6), &name, qtype).is_err() {
                                return failed(out);
                            }
                            break;
                        }
                        // Mail servers, texts and so on have nothing to do with the gateway.
                        _ => {}
                    }
                }
            }
            let source = match &route {
                Route::Missing(_) => {
                    code = rcode::NXDOMAIN;
                    break;
                }
                Route::Decided(decision) if decision.action == Action::Block => {
                    // A strict group allows a name, not the one it leads to.
                    if step == 0 || decision.cause != Cause::Default {
                        *note = Note::new(&route, version);
                        return reply(answer::blocked(request, query, decision.answer, out));
                    }
                    Some(0)
                }
                Route::Decided(_) => Some(0),
                Route::Forward { server, .. } => self.forwarder.source(*server),
                Route::Local { .. } | Route::Device { .. } | Route::Redirect { .. } => None,
            };
            if qtype == qtype::ANY {
                return reply(answer::any(request, query, out));
            }
            match route {
                Route::Local { node, .. } => {
                    match self.add_records(&mut builder, &judge, node, &name, qtype) {
                        Ok(None) => break,
                        Ok(Some(target)) => name = target,
                        Err(_) => return failed(out),
                    }
                    continue;
                }
                Route::Device { target, .. } => {
                    // Another type has no data: the name exists.
                    let result = match (&target, qtype) {
                        (Target::Address(Some(address), _), qtype::A) => {
                            builder.record(1, &name, qtype, 1, LIFETIME, |builder| builder.bytes(&address.octets()))
                        }
                        (Target::Name(target), qtype::PTR) => {
                            builder.record(1, &name, qtype, 1, LIFETIME, |builder| builder.name(target))
                        }
                        _ => Ok(()),
                    };
                    if result.is_err() {
                        return failed(out);
                    }
                    break;
                }
                // An exception from a redirection of everything below: a CNAME to itself would be a circle.
                Route::Redirect { target: Target::Name(target), .. } if target == name => {
                    redirected = true;
                    continue;
                }
                Route::Redirect { target, .. } => {
                    match add_target(&mut builder, &target, &name, qtype) {
                        Ok(None) => break,
                        Ok(Some(target)) => name = target,
                        Err(_) => return failed(out),
                    }
                    // Often the target is a name below the redirected one.
                    redirected = true;
                    continue;
                }
                _ => {}
            }
            let Some(source) = source else { return failed(out) };
            let ask = Ask {
                name,
                qtype,
                dnssec_ok: query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok),
                checking_disabled: query.header.checking_disabled(),
                source,
            };
            let earlier = given.iter().find(|(asked, _)| *asked == ask).map(|(_, reply)| reply.as_deref());
            let hit = self.forwarder.stored(&ask, &mut stored[..]);
            let mut fresh: Box<[u8]>;
            let (message, age, longest) = match (earlier, hit) {
                (Some(Some(reply)), _) if matches!(reply.info.rcode, 0 | 3) => {
                    fresh = reply.message.clone();
                    (&mut fresh[..], 0, u32::MAX)
                }
                // Without an answer from there, an ended one is better than none.
                (Some(_), Some(hit)) => (&mut stored[..hit.length], 0, STALE),
                (Some(failure), None) => {
                    note.status = Status::Failed;
                    let code = failure.map_or(rcode::SERVFAIL, |reply| reply.info.rcode);
                    return reply(answer::empty(request, query, code, out));
                }
                (None, Some(hit)) if !hit.stale => (&mut stored[..hit.length], hit.age, u32::MAX),
                (None, _) => return Next::Ask(Box::new(ask)),
            };
            if given.is_empty() && note.status == Status::Forwarded {
                note.status = Status::Cached;
            }
            // The place of an answer with wrong signatures.
            if message[3] & 15 == rcode::SERVFAIL {
                note.status = Status::Failed;
            }
            match judge.examine(&name, &route, qtype, message) {
                Finding::Fine if step == 0 => {
                    return reply(answer::finish(request, query, transport, message, age, longest, out));
                }
                Finding::Fine => {
                    if builder.join(message, age, longest, None).is_err() {
                        return failed(out);
                    }
                    code = Header::parse(message).map_or(rcode::SERVFAIL, |header| header.rcode());
                    break;
                }
                Finding::Blocked(blocked) => {
                    *note = Note { status: Status::Blocked, cause: Note::cause(blocked.cause), version };
                    return reply(answer::blocked(request, query, blocked.answer, out));
                }
                Finding::Address(objection) => {
                    let (cause, answer) = match objection {
                        // Never 0.0.0.0, which leads to the own computer on many systems.
                        Objection::Private => (qlog::Cause::Private, BlockAnswer::NoData),
                        Objection::Network(number) => (qlog::Cause::Network(number), judge.block_answer()),
                    };
                    *note = Note { status: Status::Blocked, cause, version };
                    return reply(answer::blocked(request, query, answer, out));
                }
                Finding::Missing(target) => {
                    if builder.join(message, age, longest, Some(&target)).is_err() {
                        return failed(out);
                    }
                    code = rcode::NXDOMAIN;
                    break;
                }
                Finding::Continue(target) => {
                    if builder.join(message, age, longest, Some(&target)).is_err() {
                        return failed(out);
                    }
                    name = target;
                }
            }
        }
        let length = builder.finish();
        joined[3] = code;
        reply(answer::finish(request, query, transport, &mut joined[..length], 0, u32::MAX, out))
    }

    /// Adds own records of the type that was asked for, or the CNAME record in their place. Returns
    /// the name to continue with.
    fn add_records(
        &self,
        builder: &mut Builder,
        judge: &Judge,
        node: u32,
        owner: &Name,
        qtype: u16,
    ) -> Result<Option<Name>, Error> {
        let Some(policy) = &judge.active.policy else { return Ok(None) };
        for record in policy.records(node, judge.group) {
            if record.rtype == qtype || record.rtype == qtype::CNAME {
                builder.record(1, owner, record.rtype, 1, record.ttl, |builder| builder.bytes(record.data))?;
            }
            if record.rtype == qtype::CNAME && qtype != qtype::CNAME {
                return Ok(Some(Name::parse(record.data, 0)?.0));
            }
        }
        Ok(None)
    }

    /// Asks other servers until the answer is complete.
    async fn ask(&self, request: &[u8], from: &Identity, first: Ask, transport: Transport) -> Option<Vec<u8>> {
        let start = Instant::now();
        let query = Query::parse(request).ok()?;
        let mut note = Note::default();
        let mut given = Vec::new();
        let mut ask = first;
        while given.len() < ASKED {
            let reply = self.forwarder.ask(ask).await;
            given.push((ask, reply));
            let out = &mut self.wide.borrow_mut()[..];
            let next = self.resolve(request, &query, from, transport, &given, &mut note, out);
            if let Next::Ask(next) = next {
                ask = *next;
                continue;
            }
            self.log(&query, from, &note, &next, Some(start), out);
            return if let Next::Reply(length) = next { Some(out[..length].to_vec()) } else { None };
        }
        let out = &mut self.wide.borrow_mut()[..];
        let length = answer::empty(request, &query, rcode::SERVFAIL, out)?;
        self.log(&query, from, &Note::failed(note.version), &Next::Reply(length), Some(start), out);
        Some(out[..length].to_vec())
    }

    /// Milliseconds since the start, never 0.
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64 + 1
    }

    fn identify(&self, address: IpAddr, interface: u32) -> Identity {
        self.known.borrow_mut().identify(address, interface, self.now())
    }

    /// The policy for a client, and its version.
    fn judge(&self, from: &Identity) -> (Judge<'_>, u64) {
        let active = self.active();
        let group = active.policy.as_ref().map_or(0, |policy| policy.group(&active.client(from)));
        let steps = self.explained.as_ref().map(|explained| &explained.steps);
        let direct = self.explained.as_ref().and_then(|explained| explained.direct);
        let (paused, version) = (active.is_paused(group) || direct == Some(true), active.version);
        (Judge { active, group, paused, direct: direct.is_some(), steps }, version)
    }

    /// The settings in use. Without a change this is only a comparison of numbers.
    fn active(&self) -> Arc<Active> {
        let mut changes = self.changes.borrow_mut();
        if changes.has_changed().unwrap_or(false) {
            let active = changes.borrow_and_update().clone();
            self.limit.borrow_mut().set(active.rate);
            self.active.replace(active);
        }
        self.active.borrow().clone()
    }
}

/// Adds what a redirection answers. Returns the name to continue with.
fn add_target(builder: &mut Builder, target: &Target, owner: &Name, qtype: u16) -> Result<Option<Name>, Error> {
    match (target, qtype) {
        (Target::Address(Some(v4), _), qtype::A) => {
            builder.record(1, owner, qtype, 1, REDIRECTED, |builder| builder.bytes(&v4.octets()))?;
        }
        (Target::Address(_, Some(v6)), qtype::AAAA) => {
            builder.record(1, owner, qtype, 1, REDIRECTED, |builder| builder.bytes(&v6.octets()))?;
        }
        // No data, so that a client neither finds the original address in an HTTPS record nor fails.
        (Target::Address(..), _) => {}
        (Target::Name(target), _) => {
            builder.record(1, owner, qtype::CNAME, 1, REDIRECTED, |builder| builder.name(target))?;
            return Ok((qtype != qtype::CNAME).then_some(*target));
        }
    }
    Ok(None)
}

/// An answer for a connection. With encryption, its length says nothing about the name if the client
/// fills its queries up too.
fn sealed(request: &[u8], answer: &[u8], origin: &Origin) -> Vec<u8> {
    let mut answer = answer.to_vec();
    if origin.encrypted {
        answer::pad(request, &mut answer);
    }
    answer
}

/// Limits how many things run at the same time, in total and for each client.
struct Counter(Rc<Counts>);

struct Counts {
    total: Cell<usize>,
    clients: RefCell<HashMap<u128, usize>>,
    limit: usize,
    limit_per_client: usize,
}

/// Counts for as long as it lives.
pub(crate) struct Place {
    counts: Rc<Counts>,
    client: u128,
}

impl Counter {
    fn new(limit: usize, limit_per_client: usize) -> Counter {
        Counter(Rc::new(Counts { total: Cell::new(0), clients: RefCell::default(), limit, limit_per_client }))
    }

    fn enter(&self, client: u128) -> Option<Place> {
        let mut clients = self.0.clients.borrow_mut();
        let own = clients.get(&client).copied().unwrap_or(0);
        if self.0.total.get() >= self.0.limit || own >= self.0.limit_per_client {
            return None;
        }
        clients.insert(client, own + 1);
        self.0.total.update(|total| total + 1);
        Some(Place { counts: self.0.clone(), client })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut clients = self.counts.clients.borrow_mut();
        if let Some(count) = clients.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.client);
            }
        }
        self.counts.total.update(|total| total - 1);
    }
}

#[cfg(test)]
mod tests {
    use pacod_gate_sys::counting::allocations;

    use super::*;

    fn query(name: &str) -> Vec<u8> {
        let question = [Name::from_text(name).expect("valid").as_bytes(), &[0, 1, 0, 1]].concat();
        let mut message = vec![0; 512];
        let mut builder = Builder::new(&mut message, 7, 0x0100, &question).expect("room");
        builder.record(3, &Name::ROOT, qtype::OPT, 1232, 0, |_| Ok(())).expect("room");
        let length = builder.finish();
        message.truncate(length);
        message
    }

    /// A policy that blocks bad.example.
    fn policy() -> Arc<Policy> {
        use pacod_gate_policy::{BlockAnswer, Compiler, Group, Rule, Types};
        let path = std::env::temp_dir().join(format!("pacod-gate-worker-{}", std::process::id()));
        let group = Group { allow: 0, block: 1, default: Action::Allow, answer: BlockAnswer::Null };
        let mut compiler = Compiler::new(group);
        compiler.add(0, &Name::from_text("bad.example").expect("valid"), true);
        let everybody = [1, 0, 0, 0];
        let cached = Target::Name(Name::from_text("www.example.com").expect("valid"));
        compiler.add_redirect(&Name::from_text("old.example").expect("valid"), true, everybody, cached);
        let record = pacod_gate_policy::RecordData::parse("CNAME", "www.example.com").expect("valid");
        compiler.add_record(&Name::from_text("alias.example").expect("valid"), record, 60);
        let name = Name::from_text("internal").expect("valid");
        let reverse = vec![([192, 0, 2, 0].into(), 24)];
        compiler.add_zone(pacod_gate_policy::Zone { name, reverse, groups: everybody, public: false, forward: None });
        compiler.add_host(&Name::from_text("other").expect("valid"), 0).expect("a group");
        let rule = Rule { groups: everybody, action: Action::Block, answer: None };
        compiler.add_regex(r"^ads?[0-9]*\.", Types::all(), false, rule);
        compiler.write(&path).expect("written");
        let policy = Policy::open(&path).expect("sound");
        std::fs::remove_file(&path).expect("removed");
        Arc::new(policy)
    }

    /// Gate of phase 1. Upstream is a socket of this test, so a real answer goes into the cache.
    #[test]
    fn cached_and_blocked_queries_allocate_nothing() {
        let upstream = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let address = upstream.local_addr().expect("an address");
        thread::spawn(move || {
            let mut buffer = [0; 1500];
            let (_, client) = upstream.recv_from(&mut buffer).expect("a query");
            let query = Query::parse(&buffer).expect("valid");
            let mut answer = [0; 512];
            let question = &buffer[12..query.question.end];
            let mut builder = Builder::new(&mut answer, query.header.id, 0x8180, question).expect("room");
            builder.record(1, &query.question.name, 1, 1, 300, |data| data.bytes(&[192, 0, 2, 1])).expect("room");
            let length = builder.finish();
            upstream.send_to(&answer[..length], client).expect("sent");
        });
        let forwarder = Arc::new(Forwarder::new(1 << 20, Upstream::plain(address)));
        let directory = std::env::temp_dir().join("pacod-gate-log-that-does-not-exist");
        let log = Log::start(qlog::Settings { directory, level: qlog::Level::Full, days: 1, limit: 1 << 20 });
        let log = log.expect("started");
        let mut names = DeviceNames::new(0);
        names.add(Name::from_text("tv.internal").expect("valid"), [192, 0, 2, 9].into(), None);
        let names = Some(Arc::new(names));
        let settings = Settings { rate: 0, policy: Some(policy()), names, ..Settings::default() };
        let (changes, receiver) = watch::channel(Active::new(&settings, &Encrypted::default()));
        let worker = Worker::new(forwarder, receiver, Neighbours::open().expect("a connection"), Some(Arc::new(log)));
        let request = query("www.example.com");
        let blocked = [
            "www.bad.example",
            "ad7.example",
            "a.old.example",
            "alias.example",
            "x.home.arpa",
            "tv.internal",
            "9.2.0.192.in-addr.arpa",
            "x.internal",
        ]
        .map(query);
        let mut out = [0; SEND];
        let from = &worker.identify([127, 0, 0, 1].into(), 1);
        let Next::Ask(first) = worker.handle(&request, from, Transport::Udp, &mut out) else { panic!("not stored") };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let expected = runtime.block_on(worker.ask(&request, from, *first, Transport::Udp)).expect("an answer").len();
        // The states of the regular expressions are computed when a name first needs them.
        for blocked in &blocked {
            worker.handle(blocked, from, Transport::Udp, &mut out);
        }
        let count = allocations(|| {
            for _ in 0..1000 {
                let next = worker.handle(&request, from, Transport::Udp, &mut out);
                assert!(matches!(next, Next::Reply(length) if length == expected));
                for blocked in &blocked {
                    let next = worker.handle(blocked, from, Transport::Udp, &mut out);
                    assert!(matches!(next, Next::Reply(_)));
                }
            }
        });
        assert_eq!(count, 0);
        // During a pause of another group, the time is compared for each query.
        let until = Instant::now() + Duration::from_secs(600);
        changes.send_replace(Active::new(&Settings { paused: vec![(1, until)], ..settings }, &Encrypted::default()));
        worker.active();
        let count = allocations(|| {
            for request in blocked.iter().chain([&request]) {
                assert!(matches!(worker.handle(request, from, Transport::Udp, &mut out), Next::Reply(_)));
            }
        });
        assert_eq!(count, 0);
    }

    /// Two servers with the same port would share the queries without anybody noticing.
    #[test]
    fn a_free_port_belongs_to_nobody() {
        let mut held = Vec::new();
        for _ in 0..400 {
            let address = free("127.0.0.1:0".parse().expect("an address")).expect("a port");
            assert!(held.iter().all(|(other, _)| *other != address), "{address} twice");
            held.push((address, socket::bind(address).expect("still free")));
        }
    }

    #[test]
    fn places_are_counted_and_given_back() {
        let counter = Counter::new(3, 2);
        let first = counter.enter(1);
        let _second = counter.enter(1);
        assert!(first.is_some() && counter.enter(1).is_none(), "limit for one client");
        let _other = counter.enter(2);
        assert!(counter.enter(3).is_none(), "limit for all");
        drop(first);
        assert!(counter.enter(3).is_some());
    }
}
