//! The role `dhcp`: gives addresses to devices. It opens its sockets, gives up its rights, and then does the
//! rest in one thread. If something changes that needs another socket, the process ends, and the service
//! manager starts it again.

use std::cell::{Cell, RefCell};
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use pacod_gate_config::Range;
use pacod_gate_control::{Access, DhcpRequest, DhcpState, MAX_REQUEST, RangeState, Store, listen, now};
use pacod_gate_dhcp::{Action, MAX_MESSAGE, Message, Server, Settings, Target, frame};
use pacod_gate_sys::packet::{Interface, Interfaces, Sender, receiver};
use pacod_gate_sys::sandbox::{self, Calls, Rights};
use pacod_gate_sys::signal::End;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UdpSocket, UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::LocalSet;
use tokio::time::timeout;

use crate::Finished;

/// How often the process looks for a new version and at the interfaces.
const LOOK: Duration = Duration::from_secs(2);
/// How long somebody may take to ask for the state.
const PATIENCE: Duration = Duration::from_secs(5);
/// Most messages that are answered together.
const BATCH: usize = 64;
const EVERYBODY: [u8; 6] = [0xff; 6];

/// One interface with its socket.
struct Port {
    name: String,
    index: u32,
    receiver: UdpSocket,
    /// Missing while there is nothing to give, or nobody to give it to.
    server: RefCell<Option<Server>>,
}

struct Role {
    store: Store,
    interfaces: Interfaces,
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
    let mut sockets = Vec::new();
    for range in &ranges {
        // One that is missing now is no reason to leave the others without addresses.
        if let Ok(interface) = interfaces.find(&range.interface) {
            let wrong = |error| format!("{}: port {}: {error}", range.interface, frame::SERVER_PORT);
            let socket = receiver(&range.interface, frame::SERVER_PORT).map_err(wrong)?;
            sockets.push((range.interface.clone(), interface.index, socket));
        }
    }
    let sender = Sender::open()?;
    let end = End::prepare()?;
    // Before the first thread. As for `dns`: without protection is better than no addresses.
    let unprotected = sandbox::enter(&Rights {
        read: &[&store.versions_directory()],
        write: &[store.dhcp_socket().parent().ok_or("the socket has no directory")?],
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
        for (name, index, socket) in sockets {
            ports.push(Port { name, index, receiver: UdpSocket::from_std(socket)?, server: RefCell::default() });
        }
        let role = Rc::new(Role {
            store,
            interfaces,
            sender,
            ports,
            start: Instant::now(),
            unprotected,
            version: Cell::new(version),
            ranges: RefCell::new(ranges),
            problems: RefCell::default(),
        });
        role.settle()?;
        for number in 0..role.ports.len() {
            let role = role.clone();
            tokio::task::spawn_local(async move { role.serve(number).await });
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
        dns: vec![interface.address],
        domain: None,
        lease: range.lease,
    }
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
            self.settle()?;
        }
    }

    /// Brings every port in line with the configuration and with its interface. An error: that needs other
    /// sockets.
    fn settle(&self) -> Finished {
        let ranges = self.ranges.borrow();
        let mut problems = Vec::new();
        for port in &self.ports {
            if !ranges.iter().any(|range| range.interface == port.name) {
                port.server.replace(None);
            }
        }
        for range in ranges.iter() {
            let name = &range.interface;
            let port = self.ports.iter().find(|port| port.name == *name);
            let result = match (self.interfaces.find(name), port) {
                // The leases stay: an interface can lose its address for a moment.
                (Err(error), _) => Err(error.to_string()),
                (Ok(interface), Some(port)) if port.index == interface.index => {
                    port.settle(settings(range, &interface)).map_err(String::from)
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

    async fn serve(&self, number: usize) {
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
                    actions.extend(server.handle(&message, now()));
                }
            }
            self.carry_out(port, actions);
            // The others too, also if one network sends without end.
            tokio::task::yield_now().await;
        }
    }

    fn carry_out(&self, port: &Port, actions: Vec<Action>) {
        let Some(from) = port.server.borrow().as_ref().map(|server| server.settings().server) else { return };
        for action in actions {
            let (target, reply) = match action {
                Action::Send(target, reply) => (target, reply.write()),
                // The file comes with work package 7.3.
                Action::Store(_) => continue,
            };
            // A device that gets no answer asks again.
            let _ = match target {
                Target::Broadcast => self.send(port, EVERYBODY, from, Ipv4Addr::BROADCAST, &reply),
                Target::Direct(mac, to) => self.send(port, mac, from, to, &reply),
                Target::Address(to) => port.receiver.try_send_to(&reply, (to, frame::CLIENT_PORT).into()).map(drop),
            };
        }
    }

    fn send(&self, port: &Port, mac: [u8; 6], from: Ipv4Addr, to: Ipv4Addr, reply: &[u8]) -> std::io::Result<()> {
        match frame::packet(from, to, reply) {
            Some(packet) => self.sender.send(port.index, mac, &packet),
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
        let answer = serde_json::from_slice(&line).map(|DhcpRequest::State| self.state());
        let answer = answer.map_err(|error| error.to_string());
        stream.write_all(&serde_json::to_vec(&answer)?).await
    }

    fn state(&self) -> DhcpState {
        let problems = self.problems.borrow();
        let now = now();
        let range = |range: &Range| {
            let port = self.ports.iter().find(|port| port.name == range.interface);
            let server = port.map(|port| port.server.borrow());
            let server = server.as_ref().and_then(|server| server.as_ref());
            RangeState {
                interface: range.interface.clone(),
                problem: problems.iter().find(|(name, _)| *name == range.interface).map(|(_, what)| what.clone()),
                leased: server.map_or(0, |server| server.leases(now).count() as u32),
                size: server.map_or(0, Server::size),
            }
        };
        DhcpState {
            version: self.version.get(),
            uptime: self.start.elapsed().as_secs(),
            unprotected: self.unprotected.clone(),
            ranges: self.ranges.borrow().iter().map(range).collect(),
        }
    }
}

impl Port {
    /// Uses these settings, and keeps the leases that fit them.
    fn settle(&self, settings: Settings) -> Result<(), &'static str> {
        let mut server = self.server.borrow_mut();
        if server.as_ref().is_some_and(|server| *server.settings() == settings) {
            return Ok(());
        }
        let leases: Vec<_> = server.iter().flat_map(|server| server.leases(now())).collect();
        let (first, last) = (settings.first, settings.last);
        // With wrong settings, nobody gets an address.
        *server = None;
        *server = Some(Server::new(settings, leases)?);
        eprintln!("pacod-gate dhcp: {}: addresses {first} to {last}", self.name);
        Ok(())
    }
}
