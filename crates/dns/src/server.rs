use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener as StdListener, UdpSocket as StdUdpSocket};
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pacod_gate_policy::{Action, BlockAnswer, Cause, Policy};
use pacod_gate_resolver::forward::Forwarder;
use pacod_gate_resolver::upstream::{Ask, Upstream};
use pacod_gate_sys::neighbour::Neighbours;
use pacod_gate_sys::socket::{self, Batch, Peer, RECEIVE, SEND};
use pacod_gate_wire::{Header, MAX_MESSAGE, Name, Query, Question, Records, qtype, rcode};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::{JoinSet, LocalSet, spawn_local, yield_now};
use tokio::time::timeout;

use crate::answer::{self, Transport};
use crate::clients::{Clients, Identity};
use crate::limit::RateLimit;
use crate::network::Network;

/// Longest answer that is stored; see the cache.
const STORED: usize = 4096;
/// Longest lifetime in an ended answer that is used because no server answers (RFC 8767).
const STALE: u32 = 30;
/// Questions to upstream at the same time, for each worker and for each client.
const WAITING: usize = 2048;
const WAITING_PER_CLIENT: usize = 256;
/// TCP connections at the same time, for each worker and for each client.
const CONNECTIONS: usize = 256;
const CONNECTIONS_PER_CLIENT: usize = 16;
/// How long a TCP client may be quiet, or take to send a query or to receive an answer.
const TCP_IDLE: Duration = Duration::from_secs(10);

/// What the DNS process needs to know.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Addresses to listen on, UDP and TCP.
    pub listen: Vec<SocketAddr>,
    /// Upstream servers in order of preference.
    pub upstream: Vec<SocketAddr>,
    /// Who may ask. Queries from elsewhere get no answer.
    pub clients: Vec<Network>,
    /// Memory for stored answers, in bytes.
    pub cache: usize,
    /// Queries per second for each client and worker; 0 is no limit.
    pub rate: u32,
    /// Number of threads.
    pub workers: usize,
    /// What is blocked. Without a policy, nothing is.
    pub policy: Option<Arc<Policy>>,
}

impl Default for Settings {
    fn default() -> Settings {
        let cores = thread::available_parallelism().map_or(1, usize::from);
        Settings {
            listen: Vec::new(),
            upstream: Vec::new(),
            clients: Network::private(),
            cache: 4 << 20,
            rate: 1000,
            workers: cores.min(2),
            policy: None,
        }
    }
}

/// The running DNS server. Dropping it stops all threads.
pub struct Server {
    addresses: Vec<SocketAddr>,
    stop: Option<watch::Sender<()>>,
    policy: watch::Sender<Option<Arc<Policy>>>,
    threads: Vec<JoinHandle<io::Result<()>>>,
}

impl Server {
    /// Opens all sockets and starts the threads.
    pub fn start(settings: &Settings) -> io::Result<Server> {
        let forwarder = Arc::new(Forwarder::new(settings.cache, Upstream::new(settings.upstream.iter().copied())));
        let clients: Arc<[Network]> = settings.clients.clone().into();
        let (stop, stopped) = watch::channel(());
        let (policy, _) = watch::channel(settings.policy.clone());
        let mut server = Server { addresses: Vec::new(), stop: Some(stop), policy, threads: Vec::new() };
        // With port 0, the first worker finds a free port and the others use the same.
        for &address in &settings.listen {
            server.addresses.push(socket::bind(address)?.local_addr()?);
        }
        for number in 0..settings.workers.max(1) {
            let sockets =
                server.addresses.iter().map(|&address| Ok((socket::bind(address)?, socket::listen(address)?)));
            let sockets = sockets.collect::<io::Result<Vec<_>>>()?;
            let (forwarder, clients, stopped) = (forwarder.clone(), clients.clone(), stopped.clone());
            let (rate, policy) = (settings.rate, server.policy.subscribe());
            let neighbours = Neighbours::open()?;
            let run = move || work(sockets, Worker::new(forwarder, clients, rate, policy, neighbours), stopped);
            server.threads.push(thread::Builder::new().name(format!("dns-{number}")).spawn(run)?);
        }
        Ok(server)
    }

    /// The addresses in use, with the real port where 0 was given.
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Uses another policy from the next query on. Queries in progress are not disturbed.
    pub fn activate(&self, policy: Arc<Policy>) {
        self.policy.send_replace(Some(policy));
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

type Sockets = Vec<(StdUdpSocket, StdListener)>;

/// Runs one thread until the server is dropped.
fn work(sockets: Sockets, worker: Worker, mut stopped: watch::Receiver<()>) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let worker = Rc::new(worker);
    LocalSet::new().block_on(&runtime, async move {
        let mut loops = JoinSet::new();
        for (udp, tcp) in sockets {
            loops.spawn_local(worker.clone().serve_udp(Rc::new(UdpSocket::from_std(udp)?)));
            loops.spawn_local(worker.clone().serve_tcp(TcpListener::from_std(tcp)?));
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

struct Worker {
    forwarder: Arc<Forwarder>,
    clients: Arc<[Network]>,
    policy: RefCell<watch::Receiver<Option<Arc<Policy>>>>,
    limit: RefCell<RateLimit>,
    known: RefCell<Clients<Neighbours>>,
    /// Room for a stored answer before it is adapted to the client.
    stored: RefCell<Box<[u8; STORED]>>,
    /// Room for answers that had to wait for upstream.
    late: RefCell<Batch<SEND>>,
    waiting: Counter,
    connections: Counter,
    start: Instant,
}

/// What to do with a message from a client.
enum Next {
    Reply(usize),
    Ignore,
    Ask(Box<Query>),
}

impl Worker {
    fn new(
        forwarder: Arc<Forwarder>,
        clients: Arc<[Network]>,
        rate: u32,
        policy: watch::Receiver<Option<Arc<Policy>>>,
        neighbours: Neighbours,
    ) -> Worker {
        Worker {
            forwarder,
            clients,
            policy: RefCell::new(policy),
            limit: RefCell::new(RateLimit::new(rate)),
            known: RefCell::new(Clients::new(neighbours)),
            stored: RefCell::new(Box::new([0; STORED])),
            late: RefCell::default(),
            waiting: Counter::new(WAITING, WAITING_PER_CLIENT),
            connections: Counter::new(CONNECTIONS, CONNECTIONS_PER_CLIENT),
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
            for (request, peer) in requests.messages() {
                // Before anything else: strangers cause no kernel request and no place in a table.
                if !self.is_client(peer.remote.ip()) {
                    continue;
                }
                let from = self.identify(peer.remote.ip(), peer.interface);
                let mut next = Next::Ignore;
                replies.push(peer, |out| {
                    next = self.handle(request, &from, Transport::Udp, out);
                    if let Next::Reply(length) = next { Some(length) } else { None }
                });
                if let Next::Ask(query) = next {
                    self.clone().answer_later(socket.clone(), request, peer, from, query);
                }
            }
            replies.send(&*socket);
            // Lets waiting answers through when queries never pause.
            yield_now().await;
        }
    }

    fn answer_later(
        self: Rc<Self>,
        socket: Rc<UdpSocket>,
        request: &[u8],
        peer: Peer,
        from: Identity,
        query: Box<Query>,
    ) {
        let Some(place) = self.waiting.enter(from.number()) else { return };
        let request: Box<[u8]> = request.into();
        spawn_local(async move {
            let _place = place;
            let mut out = [0; SEND];
            let Some(length) = self.ask(&request, &from, &query, Transport::Udp, &mut out).await else {
                return;
            };
            let mut late = self.late.borrow_mut();
            late.push(peer, |buffer| {
                buffer[..length].copy_from_slice(&out[..length]);
                Some(length)
            });
            late.send(&*socket);
        });
    }

    async fn serve_tcp(self: Rc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let address = peer.ip();
                    if !self.is_client(address) {
                        continue;
                    }
                    // The system does not say through which interface a connection came. The way back
                    // to the client cannot be forged: the connection exists only because of it.
                    let interface = self.known.borrow_mut().lookup().interface(address).unwrap_or(0);
                    let from = self.identify(address, interface);
                    let Some(place) = self.connections.enter(from.number()) else { continue };
                    let worker = self.clone();
                    spawn_local(async move {
                        let _place = place;
                        // Errors concern only this client, and it notices them itself.
                        let _ = worker.serve_connection(stream, &from).await;
                    });
                }
                // For example too many open files.
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    }

    async fn serve_connection(&self, mut stream: TcpStream, from: &Identity) -> io::Result<()> {
        stream.set_nodelay(true)?;
        // Grows with the messages, so that a quiet connection costs little.
        let (mut request, mut out) = (Vec::new(), Vec::new());
        loop {
            timeout(TCP_IDLE, async {
                let length = stream.read_u16().await?;
                request.resize(length.into(), 0);
                stream.read_exact(&mut request).await
            })
            .await??;
            out.resize(2 + MAX_MESSAGE, 0);
            let length = match self.handle(&request, from, Transport::Tcp, &mut out[2..]) {
                Next::Reply(length) => length,
                Next::Ignore => return Ok(()),
                Next::Ask(query) => {
                    let Some(_place) = self.waiting.enter(from.number()) else { return Ok(()) };
                    match self.ask(&request, from, &query, Transport::Tcp, &mut out[2..]).await {
                        Some(length) => length,
                        None => return Ok(()),
                    }
                }
            };
            out[..2].copy_from_slice(&(length as u16).to_be_bytes());
            timeout(TCP_IDLE, stream.write_all(&out[..2 + length])).await??;
            out = Vec::new();
        }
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
        let judge = self.judge(from);
        if let Some(blocked) = judge.question(&query.question) {
            return reply(answer::blocked(request, &query, blocked, out));
        }
        if query.question.qtype == qtype::ANY {
            return reply(answer::any(request, &query, out));
        }
        let mut stored = self.stored.borrow_mut();
        match self.forwarder.stored(&ask(&query), &mut stored[..]) {
            Some(hit) if !hit.stale => {
                let stored = &mut stored[..hit.length];
                if let Some(blocked) = judge.answer(&query.question, stored) {
                    return reply(answer::blocked(request, &query, blocked, out));
                }
                reply(answer::finish(request, &query, transport, stored, hit.age, u32::MAX, out))
            }
            _ => Next::Ask(Box::new(query)),
        }
    }

    /// Asks upstream. Without an answer from there, an ended one is better than none.
    async fn ask(
        &self,
        request: &[u8],
        from: &Identity,
        query: &Query,
        transport: Transport,
        out: &mut [u8],
    ) -> Option<usize> {
        let ask = ask(query);
        let reply = self.forwarder.ask(ask).await;
        if let Some(reply) = reply.as_ref().filter(|reply| matches!(reply.info.rcode, 0 | 3)) {
            let mut stored = reply.message.clone();
            // With the policy of this moment, which may be newer than the question.
            if let Some(blocked) = self.judge(from).answer(&query.question, &stored) {
                return answer::blocked(request, query, blocked, out);
            }
            return answer::finish(request, query, transport, &mut stored, 0, u32::MAX, out);
        }
        let mut stored = self.stored.borrow_mut();
        if let Some(hit) = self.forwarder.stored(&ask, &mut stored[..]) {
            let stored = &mut stored[..hit.length];
            if let Some(blocked) = self.judge(from).answer(&query.question, stored) {
                return answer::blocked(request, query, blocked, out);
            }
            return answer::finish(request, query, transport, stored, 0, STALE, out);
        }
        let code = reply.map_or(rcode::SERVFAIL, |reply| reply.info.rcode);
        answer::empty(request, query, code, out)
    }

    /// Milliseconds since the start, never 0.
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64 + 1
    }

    fn identify(&self, address: IpAddr, interface: u32) -> Identity {
        self.known.borrow_mut().identify(address, interface, self.now())
    }

    fn judge(&self, from: &Identity) -> Judge {
        // Copies a pointer; the lock behind it is held only for that moment.
        let policy = self.policy.borrow().borrow().clone();
        let group = policy.as_ref().map_or(0, |policy| policy.group(&from.client()));
        Judge { policy, group }
    }

    fn is_client(&self, address: IpAddr) -> bool {
        self.clients.iter().any(|network| network.contains(address))
    }
}

/// The policy for one client.
struct Judge {
    policy: Option<Arc<Policy>>,
    group: u8,
}

impl Judge {
    /// The answer if this name is blocked.
    fn question(&self, question: &Question) -> Option<BlockAnswer> {
        let decision = self.policy.as_ref()?.decide(self.group, &question.name, question.qtype);
        (decision.action == Action::Block).then_some(decision.answer)
    }

    /// The answer if a CNAME leads to a blocked name. Whoever allows a name by an own rule or an
    /// allowing list means the page behind it, so its targets are not examined.
    fn answer(&self, asked: &Question, message: &[u8]) -> Option<BlockAnswer> {
        let policy = self.policy.as_ref()?;
        if policy.decide(self.group, &asked.name, asked.qtype).cause != Cause::Default {
            return None;
        }
        let (header, question) = (Header::parse(message).ok()?, Question::parse(message).ok()?);
        Records::new(message, question.end, header.counts[1].into())
            .flatten()
            .filter(|record| record.rtype == qtype::CNAME)
            .filter_map(|record| Name::parse(message, record.data.start).ok())
            .map(|(target, _)| policy.decide(self.group, &target, asked.qtype))
            // A strict group allows a name, not the servers it points to: only rules and lists count.
            .find(|decision| decision.action == Action::Block && decision.cause != Cause::Default)
            .map(|decision| decision.answer)
    }
}

fn ask(query: &Query) -> Ask {
    Ask {
        name: query.question.name,
        qtype: query.question.qtype,
        dnssec_ok: query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok),
        checking_disabled: query.header.checking_disabled(),
    }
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
struct Place {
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
    use pacod_gate_wire::{Builder, Name};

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
        use pacod_gate_policy::{Compiler, Group, Rule, Types};
        let path = std::env::temp_dir().join(format!("pacod-gate-worker-{}", std::process::id()));
        let group = Group { allow: 0, block: 1, default: Action::Allow, answer: BlockAnswer::Null };
        let mut compiler = Compiler::new(group);
        compiler.add(0, &Name::from_text("bad.example").expect("valid"), true);
        let rule = Rule { groups: [1, 0, 0, 0], action: Action::Block, answer: None };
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
        let forwarder = Arc::new(Forwarder::new(1 << 20, Upstream::new([address])));
        let worker = Worker::new(
            forwarder,
            Network::private().into(),
            0,
            watch::channel(Some(policy())).1,
            Neighbours::open().expect("a connection"),
        );
        let request = query("www.example.com");
        let blocked = [query("www.bad.example"), query("ad7.example")];
        let mut out = [0; SEND];
        let from = &worker.identify([127, 0, 0, 1].into(), 1);
        let Next::Ask(first) = worker.handle(&request, from, Transport::Udp, &mut out) else { panic!("not stored") };
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let expected =
            runtime.block_on(worker.ask(&request, from, &first, Transport::Udp, &mut out)).expect("an answer");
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
