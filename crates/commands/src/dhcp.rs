//! The role `dhcp`: gives addresses to devices. It opens its sockets, gives up its rights, and then does the
//! rest in one thread. If something changes that needs another socket, the process ends, and the service
//! manager starts it again.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use pacod_gate_config::{DhcpDevice, FixedAddress, Range};
use pacod_gate_control::{
    Access, DhcpLease, DhcpLeases, DhcpRequest, DhcpState, MAX_LEASES, MAX_REQUEST, RangeIpv6, RangeState, Store,
    listen, now,
};
use pacod_gate_dhcp::{Action, Client, Fixed, Kind, MAX_MESSAGE, Mac, Message, Server, Settings, Target, frame};
use pacod_gate_sys::ipv6::Addresses;
use pacod_gate_sys::packet::{Content, Interface, Interfaces, Sender, arp, receiver};
use pacod_gate_sys::sandbox::{self, Calls, Rights};
use pacod_gate_sys::signal::End;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UdpSocket, UnixListener, UnixStream};
use tokio::sync::{Notify, oneshot};
use tokio::task::LocalSet;
use tokio::time::timeout;

use crate::Finished;
use crate::dhcp6::{Six, Sockets};
use crate::leases::Leases;

/// How often the process looks for a new version and at the interfaces.
const LOOK: Duration = Duration::from_secs(2);
/// How long somebody may take to ask for the state.
const PATIENCE: Duration = Duration::from_secs(5);
/// Most messages that are answered together.
const BATCH: usize = 64;
/// How often the network is asked whether an address is free, and how long each answer may take. Devices
/// that got no offer ask again after 3 seconds or more.
const QUESTIONS: usize = 2;
const ANSWER: Duration = Duration::from_millis(250);
/// If the clock of the system differs by more seconds from the own one, somebody has changed it.
const DRIFT: i64 = 5;
const EVERYBODY: Mac = [0xff; 6];

/// One interface with its sockets.
struct Port {
    name: String,
    index: u32,
    mac: Cell<Mac>,
    receiver: UdpSocket,
    arp: UdpSocket,
    /// Who waits for the news that somebody has an address.
    questions: RefCell<HashMap<Ipv4Addr, oneshot::Sender<Mac>>>,
    /// Missing while there is nothing to give, or nobody to give it to.
    server: RefCell<Option<Server>>,
    /// The part for IPv6, or why there is none. Missing if nobody wanted it at the start.
    six: Option<Result<Six, String>>,
}

/// The time, without jumps. Many small machines do not know the time when they start.
struct Clock {
    /// Seconds since 1970 at `start`.
    base: Cell<i64>,
    start: Instant,
}

impl Clock {
    fn now(&self) -> i64 {
        self.base.get() + self.start.elapsed().as_secs() as i64
    }
}

struct Role {
    store: Store,
    clock: Clock,
    leases: RefCell<Leases>,
    /// What is to be done, with the number of the port. Many messages wait here for one write to the disk.
    queue: RefCell<Vec<(usize, Action)>>,
    work: Notify,
    interfaces: Interfaces,
    /// Missing if the system does not allow the question.
    addresses: RefCell<Option<Addresses>>,
    sender: Sender,
    ports: Vec<Port>,
    start: Instant,
    unprotected: Vec<String>,
    version: Cell<u64>,
    ranges: RefCell<Vec<Range>>,
    /// What is wrong with an interface, by its name.
    problems: RefCell<Vec<(String, String)>>,
}

/// Runs until an error, or until the sockets are not the right ones any more.
pub fn run(store: Store) -> Finished {
    let (version, ranges) = wait(&store)?;
    let interfaces = Interfaces::open()?;
    let listener = listen(&store.dhcp_socket(), Access::Group)?;
    let addresses = Addresses::open();
    let mut sockets = Vec::new();
    for range in &ranges {
        // One that is missing now is no reason to leave the others without addresses.
        if let Ok(interface) = interfaces.find(&range.interface) {
            let wrong = |error| format!("{}: port {}: {error}", range.interface, frame::SERVER_PORT);
            let socket = receiver(&range.interface, frame::SERVER_PORT).map_err(wrong)?;
            let arp = arp(interface.index).map_err(|error| format!("{}: ARP: {error}", range.interface))?;
            // A system can be without IPv6.
            let open = || match &addresses {
                Ok(_) => Sockets::open(&range.interface, interface.index).map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            sockets.push((range.interface.clone(), interface, socket, arp, range.ipv6.then(open)));
        }
    }
    let sender = Sender::open()?;
    let system = now();
    let leases = Leases::open(&store.dhcp_directory(), &store.versions_directory(), system)?;
    // Before the last lease, the clock of the system is wrong.
    let base = leases.last().map_or(system, |last| last.max(system));
    let clock = Clock { base: Cell::new(base), start: Instant::now() };
    let end = End::prepare()?;
    // Before the first thread. As for `dns`: without protection is better than no addresses.
    let unprotected = sandbox::enter(&Rights {
        read: &[&store.versions_directory()],
        write: &[&store.dhcp_directory()],
        execute: &[],
        calls: Calls::Dhcp,
    })?;
    for what in &unprotected {
        eprintln!("pacod-gate dhcp: this system lacks {what}");
    }
    let (asked, stop) = oneshot::channel();
    std::thread::Builder::new().name("end".into()).spawn(move || {
        end.wait();
        asked.send(())
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    LocalSet::new().block_on(&runtime, async move {
        let mut ports = Vec::new();
        for (name, interface, receiver, arp, six) in sockets {
            let ready = |sockets| Six::new(sockets, interface.index).map_err(|error| error.to_string());
            ports.push(Port {
                name,
                index: interface.index,
                mac: Cell::new(interface.mac),
                receiver: UdpSocket::from_std(receiver)?,
                arp: UdpSocket::from_std(arp)?,
                questions: RefCell::default(),
                server: RefCell::default(),
                six: six.map(|sockets| sockets.and_then(ready)),
            });
        }
        let role = Rc::new(Role {
            store,
            clock,
            leases: RefCell::new(leases),
            queue: RefCell::default(),
            work: Notify::new(),
            interfaces,
            addresses: RefCell::new(addresses.ok()),
            sender,
            ports,
            start: Instant::now(),
            unprotected,
            version: Cell::new(version),
            ranges: RefCell::new(ranges),
            problems: RefCell::default(),
        });
        role.settle(false)?;
        let working = role.clone();
        tokio::task::spawn_local(async move { working.work().await });
        for number in 0..role.ports.len() {
            let (serving, listening) = (role.clone(), role.clone());
            tokio::task::spawn_local(async move { serving.serve(number).await });
            tokio::task::spawn_local(async move { listening.ports[number].listen().await });
            if role.ports[number].six().is_some() {
                let (telling, answering) = (role.clone(), role.clone());
                tokio::task::spawn_local(async move {
                    if let Some(six) = telling.ports[number].six() {
                        six.advertise().await;
                    }
                });
                tokio::task::spawn_local(async move {
                    if let Some(six) = answering.ports[number].six() {
                        six.answer().await;
                    }
                });
            }
        }
        listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(listener)?;
        tokio::select! {
            _ = stop => Ok(()),
            result = role.watch() => result,
            () = role.tell(listener) => Ok(()),
        }
    })
}

/// The service can run before anybody wants addresses. Then this process does nothing but wait.
fn wait(store: &Store) -> Result<(u64, Vec<Range>), Box<dyn std::error::Error>> {
    let mut told = false;
    loop {
        let version = store.active()?.ok_or("there is no configuration yet; use: pacod-gate apply <file>")?;
        let ranges = store.version(version)?.0.dhcp()?;
        if !ranges.is_empty() {
            return Ok((version, ranges));
        }
        if !told {
            eprintln!("pacod-gate dhcp: waiting for [[dhcp]] in the configuration");
            told = true;
        }
        std::thread::sleep(LOOK);
    }
}

fn settings(range: &Range, interface: &Interface) -> Settings {
    Settings {
        server: interface.address,
        prefix: interface.prefix,
        first: range.first,
        last: range.last,
        router: range.router,
        dns: range.dns.clone().unwrap_or_else(|| vec![interface.address]),
        domain: range.domain.clone(),
        lease: range.lease,
        known_only: range.known_only,
        rapid_commit: range.rapid_commit,
        options: range.options.clone(),
        fixed: range.fixed.iter().map(fixed).collect(),
    }
}

fn fixed(entry: &FixedAddress) -> Fixed {
    let client = match &entry.device {
        DhcpDevice::Mac(mac) => Client::Mac(*mac),
        DhcpDevice::Id(id) => Client::Id(id.clone()),
    };
    Fixed { client, address: entry.address, name: entry.name.clone() }
}

fn mac(mac: &Mac) -> String {
    mac.map(|byte| format!("{byte:02x}")).join(":")
}

impl Role {
    /// Looks for changes again and again.
    async fn watch(&self) -> Finished {
        loop {
            tokio::time::sleep(LOOK).await;
            // A version can be gone by now, if there were several changes at once: next time.
            if let Ok(Some(version)) = self.store.active()
                && version != self.version.get()
                && let Ok((config, _)) = self.store.version(version)
                && let Ok(ranges) = config.dhcp()
            {
                self.version.set(version);
                self.ranges.replace(ranges);
                eprintln!("pacod-gate dhcp: uses version {version}");
            }
            let has_more = self.look();
            self.settle(has_more)?;
        }
    }

    /// Looks at the clock of the system, and for leases from a backup. Returns whether there are some.
    fn look(&self) -> bool {
        let mut leases = self.leases.borrow_mut();
        let by = now() - self.clock.now();
        if by.abs() > DRIFT {
            eprintln!("pacod-gate dhcp: the clock was changed by {by} seconds; all leases last as long as before");
            self.clock.base.set(self.clock.base.get() + by);
            leases.shift(by, self.clock.now());
            for port in &self.ports {
                if let Some(server) = &mut *port.server.borrow_mut() {
                    server.shift(by);
                }
                if let Some(six) = port.six() {
                    six.shift(by);
                }
            }
        }
        let has_more = leases.look();
        if has_more {
            eprintln!("pacod-gate dhcp: uses the leases from a backup");
            // If this fails, the state says so, and the next lease is another attempt.
            let _ = leases.renew(self.clock.now());
        }
        has_more
    }

    /// Brings every port in line with the configuration, with its interface, and with new leases from
    /// elsewhere. An error: that needs other sockets.
    fn settle(&self, has_more: bool) -> Finished {
        let ranges = self.ranges.borrow();
        let mut problems = Vec::new();
        for port in &self.ports {
            let range = ranges.iter().find(|range| range.interface == port.name);
            if range.is_none() {
                port.server.replace(None);
            }
            if let Some(six) = port.six()
                && range.is_none_or(|range| !range.ipv6)
            {
                six.stop();
            }
        }
        for range in ranges.iter() {
            let name = &range.interface;
            let port = self.ports.iter().find(|port| port.name == *name);
            let result = match (self.interfaces.find(name), port) {
                // The leases stay: an interface can lose its address for a moment.
                (Err(error), _) => Err(error.to_string()),
                (Ok(interface), Some(port)) if port.index == interface.index => {
                    port.mac.set(interface.mac);
                    if range.ipv6 {
                        let mut addresses = self.addresses.borrow_mut();
                        match (&port.six, addresses.as_mut().map(|all| all.of(port.index))) {
                            (None, _) => return Err(format!("starts again, for IPv6 on {name}").into()),
                            (Some(Ok(six)), Some(Ok(all))) => six.settle(range, interface.mac, &all, self.clock.now()),
                            // Next time, if the addresses are just changing.
                            _ => {}
                        }
                    }
                    port.settle(settings(range, &interface), &self.leases, has_more).map_err(String::from)
                }
                (Ok(_), _) => return Err(format!("starts again, because interface {name} is new").into()),
            };
            if let Err(problem) = result {
                problems.push((name.clone(), problem));
            }
        }
        for (name, problem) in problems.iter().filter(|problem| !self.problems.borrow().contains(problem)) {
            eprintln!("pacod-gate dhcp: attention: {name}: {problem}");
        }
        self.problems.replace(problems);
        Ok(())
    }

    async fn serve(self: &Rc<Self>, number: usize) {
        let port = &self.ports[number];
        // One more byte shows that a message is too long.
        let mut buffer = [0; MAX_MESSAGE + 1];
        loop {
            if port.receiver.readable().await.is_err() {
                tokio::time::sleep(LOOK).await;
                continue;
            }
            let mut actions = Vec::new();
            for _ in 0..BATCH {
                let Ok(length) = port.receiver.try_recv(&mut buffer) else { break };
                if let Some(message) = Message::parse(&buffer[..length])
                    && let Some(server) = &mut *port.server.borrow_mut()
                {
                    actions.extend(server.handle(&message, self.clock.now()));
                }
            }
            self.add(number, actions);
            // The others too, also if one network sends without end.
            tokio::task::yield_now().await;
        }
    }

    fn add(&self, number: usize, actions: Vec<Action>) {
        if !actions.is_empty() {
            self.queue.borrow_mut().extend(actions.into_iter().map(|action| (number, action)));
            self.work.notify_one();
        }
    }

    /// Does everything that has come together meanwhile. All new leases are written first, and at once.
    async fn work(self: Rc<Self>) {
        loop {
            self.work.notified().await;
            let queue = self.queue.take();
            let lease = |(_, action): &(usize, Action)| match action {
                Action::Store(lease) => Some(lease.clone()),
                _ => None,
            };
            let leases: Vec<_> = queue.iter().filter_map(lease).collect();
            let is_stored = leases.is_empty() || self.leases.borrow_mut().store(leases, self.clock.now()).is_ok();
            for (number, action) in queue {
                self.carry_out(number, action, is_stored);
            }
        }
    }

    fn carry_out(self: &Rc<Self>, number: usize, action: Action, is_stored: bool) {
        let port = &self.ports[number];
        let mut server = port.server.borrow_mut();
        let Some(server) = &mut *server else { return };
        let from = server.settings().server;
        match action {
            Action::Store(lease) => {
                if !is_stored {
                    server.not_stored(lease.address);
                }
            }
            // Its lease is not on the disk. The device asks again.
            Action::Send(_, reply) if !is_stored && reply.kind == Kind::Ack => {}
            Action::Send(target, reply) => {
                let reply = reply.write();
                // A device that gets no answer asks again.
                let _ = match target {
                    Target::Broadcast => self.send(port, EVERYBODY, from, Ipv4Addr::BROADCAST, &reply),
                    Target::Direct(mac, to) => self.send(port, mac, from, to, &reply),
                    Target::Address(to) => port.receiver.try_send_to(&reply, (to, frame::CLIENT_PORT).into()).map(drop),
                };
            }
            Action::Probe(address) => {
                let role = self.clone();
                // Meanwhile, the other devices get their answers.
                tokio::task::spawn_local(async move { role.probe(number, address).await });
            }
            Action::Conflict(address, by) => {
                let (name, by) = (&port.name, mac(&by));
                eprintln!("pacod-gate dhcp: attention: {name}: {address} is in use by {by}, which did not get it here");
            }
        }
    }

    /// Asks the network who has an address, and goes on with the result.
    async fn probe(self: Rc<Self>, number: usize, address: Ipv4Addr) {
        let port = &self.ports[number];
        let Some(from) = port.server.borrow().as_ref().map(|server| server.settings().server) else { return };
        let (tell, mut heard) = oneshot::channel();
        port.questions.borrow_mut().insert(address, tell);
        let question = frame::question(port.mac.get(), from, address);
        let mut by = None;
        for _ in 0..QUESTIONS {
            // If it cannot be sent, the device itself still looks before it uses the address.
            let _ = self.sender.send(port.index, EVERYBODY, Content::Arp, &question);
            match timeout(ANSWER, &mut heard).await {
                Ok(Ok(mac)) => {
                    by = Some(mac);
                    break;
                }
                // Somebody else asks about it now, because the settings have changed meanwhile.
                Ok(Err(_)) => return,
                Err(_) => {}
            }
        }
        port.questions.borrow_mut().remove(&address);
        let actions = port.server.borrow_mut().as_mut().map(|server| server.probed(address, by, self.clock.now()));
        self.add(number, actions.unwrap_or_default());
    }

    fn send(&self, port: &Port, mac: Mac, from: Ipv4Addr, to: Ipv4Addr, reply: &[u8]) -> std::io::Result<()> {
        match frame::packet(from, to, reply) {
            Some(packet) => self.sender.send(port.index, mac, Content::Ipv4, &packet),
            None => Ok(()),
        }
    }

    /// Answers `control`, one after another.
    async fn tell(&self, listener: UnixListener) {
        loop {
            match listener.accept().await {
                // Errors concern only the other side, and it notices them itself.
                Ok((stream, _)) => drop(timeout(PATIENCE, self.connection(stream)).await),
                Err(_) => tokio::time::sleep(LOOK).await,
            }
        }
    }

    async fn connection(&self, mut stream: UnixStream) -> std::io::Result<()> {
        let mut line = Vec::new();
        BufReader::new((&mut stream).take(MAX_REQUEST as u64)).read_until(b'\n', &mut line).await?;
        let answer = match serde_json::from_slice(&line) {
            Ok(DhcpRequest::State) => serde_json::to_vec(&Ok::<_, String>(self.state())),
            Ok(DhcpRequest::Leases) => serde_json::to_vec(&Ok::<_, String>(self.leases())),
            Err(error) => serde_json::to_vec(&Err::<(), _>(error.to_string())),
        };
        stream.write_all(&answer?).await
    }

    fn state(&self) -> DhcpState {
        let problems = self.problems.borrow();
        let now = self.clock.now();
        let range = |range: &Range| {
            let port = self.ports.iter().find(|port| port.name == range.interface);
            let server = port.map(|port| port.server.borrow());
            let server = server.as_ref().and_then(|server| server.as_ref());
            RangeState {
                interface: range.interface.clone(),
                problem: problems.iter().find(|(name, _)| *name == range.interface).map(|(_, what)| what.clone()),
                leased: server.map_or(0, |server| server.used(now)),
                size: server.map_or(0, Server::size),
                limited: server.is_some_and(|server| server.is_limited(now)),
                ipv6: port.and_then(|port| port.six.as_ref()).filter(|_| range.ipv6).map(|six| match six {
                    Ok(six) => six.state(),
                    Err(what) => RangeIpv6 { problem: Some(what.clone()), ..RangeIpv6::default() },
                }),
            }
        };
        DhcpState {
            version: self.version.get(),
            uptime: self.start.elapsed().as_secs(),
            unprotected: self.unprotected.clone(),
            problem: self.leases.borrow().problem().map(String::from),
            ranges: self.ranges.borrow().iter().map(range).collect(),
        }
    }
}

impl Role {
    /// All addresses that belong to devices, now or always.
    fn leases(&self) -> DhcpLeases {
        let now = self.clock.now();
        let mut leases = Vec::new();
        for port in &self.ports {
            let server = port.server.borrow();
            let Some(server) = &*server else { continue };
            let fixed: HashMap<_, _> = server.settings().fixed.iter().map(|fixed| (fixed.address, fixed)).collect();
            let mut present = HashSet::new();
            for lease in server.leases(now) {
                present.insert(lease.address);
                let entry = fixed.get(&lease.address);
                leases.push(DhcpLease {
                    interface: port.name.clone(),
                    address: lease.address,
                    mac: Some(mac(&lease.mac)),
                    name: entry.and_then(|entry| entry.name.clone()).or(lease.name),
                    fixed: entry.is_some(),
                    until: Some(lease.until),
                });
            }
            leases.extend(fixed.values().filter(|fixed| !present.contains(&fixed.address)).map(|fixed| DhcpLease {
                interface: port.name.clone(),
                address: fixed.address,
                mac: if let Client::Mac(address) = &fixed.client { Some(mac(address)) } else { None },
                name: fixed.name.clone(),
                fixed: true,
                until: None,
            }));
        }
        leases.sort_by_key(|lease| lease.address);
        let total = leases.len();
        leases.truncate(MAX_LEASES);
        DhcpLeases { total, leases }
    }
}

impl Port {
    fn six(&self) -> Option<&Six> {
        self.six.as_ref()?.as_ref().ok()
    }

    /// Tells those who have asked that somebody has their address.
    async fn listen(&self) {
        let mut buffer = [0; frame::ARP];
        loop {
            match self.arp.recv(&mut buffer).await {
                Ok(length) => {
                    if let Some((address, mac)) = frame::holder(&buffer[..length])
                        && let Some(asked) = self.questions.borrow_mut().remove(&address)
                    {
                        // Nobody waits any more: then the answer came too late.
                        let _ = asked.send(mac);
                    }
                }
                // For example while the interface is down.
                Err(_) => tokio::time::sleep(ANSWER).await,
            }
        }
    }

    /// Uses these settings, with the leases that fit them.
    fn settle(&self, settings: Settings, leases: &RefCell<Leases>, has_more: bool) -> Result<(), &'static str> {
        let mut server = self.server.borrow_mut();
        if !has_more && server.as_ref().is_some_and(|server| *server.settings() == settings) {
            return Ok(());
        }
        let leases = leases.borrow().all();
        let (first, last) = (settings.first, settings.last);
        // With wrong settings, nobody gets an address.
        *server = None;
        *server = Some(Server::new(settings, leases)?);
        eprintln!("pacod-gate dhcp: {}: addresses {first} to {last}", self.name);
        Ok(())
    }
}
