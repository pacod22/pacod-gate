//! A fake upstream server and a client for the tests.
#![allow(dead_code, reason = "not every test program uses everything")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use pacod_gate_dns::{Server, Settings};
use pacod_gate_wire::{Builder, HEADER, Header, Name, Query, Question, Record, Records, qtype};

pub const WAIT: Duration = Duration::from_secs(4);

pub fn request(text: &str, id: u16, edns: Option<u16>) -> Vec<u8> {
    // Upper case as typed: the client must get it back.
    let mut question = Vec::new();
    for label in text.split('.') {
        question.push(label.len() as u8);
        question.extend(label.as_bytes());
    }
    question.extend([0, 0, 1, 0, 1]);
    let mut message = vec![0; 600];
    let mut builder = Builder::new(&mut message, id, 0x0100, &question).expect("room");
    if let Some(size) = edns {
        builder.record(3, &Name::ROOT, qtype::OPT, size, 0, |_| Ok(())).expect("room");
    }
    let length = builder.finish();
    message.truncate(length);
    message
}

/// An answer with `count` addresses.
pub fn answer(query: &[u8], count: usize, ttl: u32, flags: u16) -> Vec<u8> {
    let parsed = Query::parse(query).expect("a valid query");
    let mut out = vec![0; 65_535];
    let question = &query[HEADER..parsed.question.end];
    let mut builder = Builder::new(&mut out, parsed.header.id, flags, question).expect("room");
    for number in 0..count {
        let address = [192, 0, (number >> 8) as u8, number as u8];
        builder.record(1, &parsed.question.name, 1, 1, ttl, |data| data.bytes(&address)).expect("room");
    }
    let length = builder.finish();
    out.truncate(length);
    out
}

pub struct Fake {
    pub address: SocketAddr,
    pub udp: Arc<AtomicUsize>,
    pub tcp: Arc<AtomicUsize>,
    pub silent: Arc<AtomicBool>,
}

/// An upstream server. `reply` returns the messages to send for a query; the flag means TCP.
pub fn upstream(reply: impl Fn(&[u8], bool) -> Vec<Vec<u8>> + Send + Clone + 'static) -> Fake {
    // Another program may have the port for TCP.
    let same_port = || {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let listener = TcpListener::bind(socket.local_addr().expect("an address")).ok()?;
        Some((socket, listener))
    };
    let (socket, listener) = (0..50).find_map(|_| same_port()).expect("the same port for TCP");
    let address = socket.local_addr().expect("an address");
    let fake = Fake { address, udp: Arc::default(), tcp: Arc::default(), silent: Arc::default() };
    let (count, silent, over_udp) = (fake.udp.clone(), fake.silent.clone(), reply.clone());
    thread::spawn(move || {
        let mut buffer = [0; 2000];
        while let Ok((length, client)) = socket.recv_from(&mut buffer) {
            if silent.load(Ordering::SeqCst) {
                continue;
            }
            count.fetch_add(1, Ordering::SeqCst);
            for message in over_udp(&buffer[..length], false) {
                socket.send_to(&message, client).expect("sent");
            }
        }
    });
    let count = fake.tcp.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("a connection");
            count.fetch_add(1, Ordering::SeqCst);
            let query = read_tcp(&mut stream);
            for message in reply(&query, true) {
                write_tcp(&mut stream, &message);
            }
        }
    });
    fake
}

pub fn read_tcp(stream: &mut TcpStream) -> Vec<u8> {
    let mut length = [0; 2];
    stream.read_exact(&mut length).expect("a length");
    let mut message = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut message).expect("a message");
    message
}

pub fn write_tcp(stream: &mut TcpStream, message: &[u8]) {
    stream.write_all(&(message.len() as u16).to_be_bytes()).expect("sent");
    stream.write_all(message).expect("sent");
}

pub fn server(upstream: &[&Fake]) -> Server {
    Server::start(&Settings {
        listen: vec!["127.0.0.1:0".parse().expect("an address")],
        upstream: upstream.iter().map(|fake| fake.address.into()).collect(),
        rate: 0,
        ..Settings::default()
    })
    .expect("the server starts")
}

pub fn client(server: &Server) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client");
    socket.connect(server.addresses()[0]).expect("connected");
    socket.set_read_timeout(Some(WAIT)).expect("a timeout");
    socket
}

pub fn exchange(server: &Server, message: &[u8]) -> Vec<u8> {
    let socket = client(server);
    socket.send(message).expect("sent");
    let mut buffer = vec![0; 2000];
    let length = socket.recv(&mut buffer).expect("an answer");
    buffer.truncate(length);
    buffer
}

pub fn records(message: &[u8]) -> Vec<Record> {
    let (header, question) = (Header::parse(message).expect("a header"), Question::parse(message).expect("a question"));
    let records = Records::after_question(message, &header, &question);
    records.map(|record| record.expect("sound")).filter(|record| record.rtype != qtype::OPT).collect()
}
