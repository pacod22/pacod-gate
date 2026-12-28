//! The program as a process that goes on running, and its DNS clients.

use std::io::{BufRead, BufReader, Read};
use std::net::UdpSocket;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::World;

/// A role that runs until the end of the test.
pub struct Role {
    pub child: Child,
    pub lines: std::sync::Mutex<std::sync::mpsc::Receiver<String>>,
}

impl Role {
    pub fn start(world: &World, args: &[&str]) -> Role {
        Role::start_at(&world.place.join("state"), args)
    }

    /// With this directory for its state.
    pub fn start_at(state: &std::path::Path, args: &[&str]) -> Role {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pacod-gate"))
            .args(args)
            .arg("--state")
            .arg(state)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program starts");
        let (sender, lines) = std::sync::mpsc::channel();
        let (stdout, stderr) = (child.stdout.take().expect("a pipe"), child.stderr.take().expect("a pipe"));
        let read = |from: Box<dyn Read + Send>, sender: std::sync::mpsc::Sender<String>| {
            std::thread::spawn(move || {
                BufReader::new(from).lines().map_while(Result::ok).try_for_each(|line| sender.send(line))
            })
        };
        read(Box::new(stdout), sender.clone());
        read(Box::new(stderr), sender);
        Role { child, lines: lines.into() }
    }

    /// The first line that contains this text.
    pub fn wait_for(&self, text: &str) -> String {
        let end = Instant::now() + Duration::from_secs(20);
        let mut seen = Vec::new();
        let lines = self.lines.lock().expect("no panic");
        while let Ok(line) = lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if line.contains(text) {
                return line;
            }
            seen.push(line);
        }
        panic!("{text:?} is missing in {seen:?}");
    }

    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts `dns` and returns its address too.
pub fn dns(world: &World) -> (Role, String) {
    let role = Role::start(world, &["dns"]);
    let line = role.wait_for("listening on");
    let address = line.rsplit(' ').next().expect("an address").to_string();
    (role, address)
}

pub fn query(labels: &[&[u8]]) -> Vec<u8> {
    let mut query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0".to_vec();
    for label in labels {
        query.push(label.len() as u8);
        query.extend(*label);
    }
    query.extend(b"\0\0\x01\0\x01");
    query
}

pub fn client(address: &str) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
    socket.set_read_timeout(Some(Duration::from_secs(5))).expect("set");
    socket.connect(address).expect("connected");
    socket
}

/// Waits for an answer. In an emulator, the end of a process of another test interrupts the call.
pub fn receive(socket: &UdpSocket, reply: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match socket.recv(reply) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// The last four bytes of the answer, which are the address.
pub fn ask(address: &str, name: &str) -> [u8; 4] {
    let socket = client(address);
    let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
    socket.send(&query(&labels)).expect("sent");
    let mut reply = [0; 600];
    let length = receive(&socket, &mut reply).expect("an answer");
    *reply[..length].last_chunk().expect("four bytes")
}

/// Only Linux can protect a process, and an emulator cannot. Whether the protection works is tested in
/// `sandbox.rs`.
pub const CONTROL: &[&str] = &["control", "--allow-missing-protection"];
pub const BLOCKED: [u8; 4] = [0; 4];
pub const OPEN: [u8; 4] = [127, 0, 0, 1];
/// The DNS servers of these tests have no signatures.
pub const SERVER: &str = "[server]\nlisten = [\"127.0.0.1:0\"]\ndnssec = false\n";
