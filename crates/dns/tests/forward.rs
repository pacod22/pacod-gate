//! The running server between real clients and upstream servers that misbehave.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use pacod_gate_dns::{Server, Settings};
use pacod_gate_wire::{Builder, HEADER, Header, Name, Query, Question, Record, Records, qtype};

const WAIT: Duration = Duration::from_secs(4);

fn request(text: &str, id: u16, edns: Option<u16>) -> Vec<u8> {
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
fn answer(query: &[u8], count: usize, ttl: u32, flags: u16) -> Vec<u8> {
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

struct Fake {
    address: SocketAddr,
    udp: Arc<AtomicUsize>,
    tcp: Arc<AtomicUsize>,
    silent: Arc<AtomicBool>,
}

/// An upstream server. `reply` returns the messages to send for a query; the flag means TCP.
fn upstream(reply: impl Fn(&[u8], bool) -> Vec<Vec<u8>> + Send + Clone + 'static) -> Fake {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
    let address = socket.local_addr().expect("an address");
    let listener = TcpListener::bind(address).expect("the same port for TCP");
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

fn read_tcp(stream: &mut TcpStream) -> Vec<u8> {
    let mut length = [0; 2];
    stream.read_exact(&mut length).expect("a length");
    let mut message = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut message).expect("a message");
    message
}

fn write_tcp(stream: &mut TcpStream, message: &[u8]) {
    stream.write_all(&(message.len() as u16).to_be_bytes()).expect("sent");
    stream.write_all(message).expect("sent");
}

fn server(upstream: &[&Fake]) -> Server {
    Server::start(&Settings {
        listen: vec!["127.0.0.1:0".parse().expect("an address")],
        upstream: upstream.iter().map(|fake| fake.address).collect(),
        rate: 0,
        ..Settings::default()
    })
    .expect("the server starts")
}

fn client(server: &Server) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a client");
    socket.connect(server.addresses()[0]).expect("connected");
    socket.set_read_timeout(Some(WAIT)).expect("a timeout");
    socket
}

fn exchange(server: &Server, message: &[u8]) -> Vec<u8> {
    let socket = client(server);
    socket.send(message).expect("sent");
    let mut buffer = vec![0; 2000];
    let length = socket.recv(&mut buffer).expect("an answer");
    buffer.truncate(length);
    buffer
}

fn records(message: &[u8]) -> Vec<Record> {
    let (header, question) = (Header::parse(message).expect("a header"), Question::parse(message).expect("a question"));
    let records = Records::after_question(message, &header, &question);
    records.map(|record| record.expect("sound")).filter(|record| record.rtype != qtype::OPT).collect()
}

#[test]
fn the_second_answer_comes_from_the_cache_and_fits_the_client() {
    let fake = upstream(|query, _| vec![answer(query, 1, 300, 0x8180)]);
    let server = server(&[&fake]);
    for (id, spelling) in [(1, "www.example.com"), (2, "WWW.Example.COM")] {
        let query = request(spelling, id, Some(1232));
        let reply = exchange(&server, &query);
        let header = Header::parse(&reply).expect("a header");
        assert_eq!((header.id, header.rcode(), header.counts), (id, 0, [1, 1, 0, 1]));
        let end = Question::parse(&reply).expect("a question").end;
        assert_eq!(reply[HEADER..end], query[HEADER..end], "the client's own spelling");
        assert!(records(&reply)[0].ttl > 295);
    }
    assert_eq!(fake.udp.load(Ordering::SeqCst), 1);
}

#[test]
fn a_hundred_clients_cause_one_upstream_query() {
    let fake = upstream(|query, _| {
        thread::sleep(Duration::from_millis(300));
        vec![answer(query, 1, 300, 0x8180)]
    });
    let server = server(&[&fake]);
    let clients: Vec<UdpSocket> = (0..100).map(|_| client(&server)).collect();
    for (id, client) in clients.iter().enumerate() {
        client.send(&request("new.example.com", id as u16, None)).expect("sent");
    }
    for (id, client) in clients.iter().enumerate() {
        let mut buffer = [0; 600];
        let length = client.recv(&mut buffer).expect("an answer");
        assert_eq!(Header::parse(&buffer[..length]).expect("a header").id, id as u16);
        assert_eq!(records(&buffer[..length]).len(), 1);
    }
    assert_eq!(fake.udp.load(Ordering::SeqCst), 1);
}

#[test]
fn forged_answers_are_ignored() {
    let fake = upstream(|query, _| {
        let sound = answer(query, 1, 300, 0x8180);
        let mut forged = answer(query, 3, 300, 0x8180);
        forged[1] ^= 1;
        let mut spelling = answer(query, 3, 300, 0x8180);
        let end = Query::parse(query).expect("valid").question.end - 4;
        spelling[HEADER..end].iter_mut().filter(|byte| byte.is_ascii_alphabetic()).for_each(|byte| *byte ^= 0x20);
        vec![forged, spelling, b"nonsense".to_vec(), sound]
    });
    let reply = exchange(&server(&[&fake]), &request("a-long-name.example.com", 1, None));
    assert_eq!(records(&reply).len(), 1);
    assert_eq!(fake.tcp.load(Ordering::SeqCst), 0);
}

#[test]
fn a_truncated_answer_is_repeated_over_tcp_and_passed_on_the_same_way() {
    let fake =
        upstream(|query, tcp| vec![if tcp { answer(query, 100, 300, 0x8180) } else { answer(query, 1, 300, 0x8380) }]);
    let server = server(&[&fake]);
    let query = request("big.example.com", 1, Some(4096));
    let reply = exchange(&server, &query);
    assert!(Header::parse(&reply).expect("a header").truncated());
    assert_eq!(records(&reply).len(), 0, "nothing incomplete");
    assert!(reply.len() <= 1232);

    let mut stream = TcpStream::connect(server.addresses()[0]).expect("connected");
    stream.set_read_timeout(Some(WAIT)).expect("a timeout");
    for _ in 0..2 {
        write_tcp(&mut stream, &query);
        assert_eq!(records(&read_tcp(&mut stream)).len(), 100);
    }
    assert_eq!((fake.udp.load(Ordering::SeqCst), fake.tcp.load(Ordering::SeqCst)), (1, 1));
}

#[test]
fn another_server_answers_when_the_first_fails() {
    let silent = upstream(|_, _| Vec::new());
    let broken = upstream(|query, _| vec![answer(query, 0, 0, 0x8182)]);
    let sound = upstream(|query, _| vec![answer(query, 1, 300, 0x8180)]);
    let server = server(&[&silent, &broken, &sound]);
    assert_eq!(records(&exchange(&server, &request("a.example.com", 1, None))).len(), 1);
    // After three failures the silent server is asked last, so answers are fast again.
    exchange(&server, &request("b.example.com", 1, None));
    exchange(&server, &request("c.example.com", 1, None));
    let start = Instant::now();
    exchange(&server, &request("d.example.com", 1, None));
    assert!(start.elapsed() < Duration::from_millis(500), "{:?}", start.elapsed());
}

#[test]
fn without_upstream_an_ended_answer_is_used_and_a_new_name_fails() {
    let fake = upstream(|query, _| vec![answer(query, 1, 1, 0x8180)]);
    let server = server(&[&fake]);
    exchange(&server, &request("old.example.com", 1, None));
    fake.silent.store(true, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(2100));
    let reply = exchange(&server, &request("old.example.com", 2, None));
    assert_eq!(records(&reply).iter().map(|record| record.ttl).collect::<Vec<_>>(), [1], "short, but not 0");
    let reply = exchange(&server, &request("new.example.com", 3, None));
    assert_eq!(Header::parse(&reply).expect("a header").rcode(), 2);
}

#[test]
fn slow_tcp_clients_do_not_delay_others() {
    let fake = upstream(|query, _| vec![answer(query, 1, 300, 0x8180)]);
    let server = server(&[&fake]);
    let slow: Vec<TcpStream> = (0..12)
        .map(|_| {
            let mut stream = TcpStream::connect(server.addresses()[0]).expect("connected");
            stream.write_all(&[0]).expect("half a length");
            stream
        })
        .collect();
    let start = Instant::now();
    exchange(&server, &request("www.example.com", 1, None));
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(slow);
}

#[test]
fn odd_queries_get_a_proper_answer_or_none() {
    let fake = upstream(|query, _| vec![answer(query, 1, 300, 0x8180)]);
    let server = server(&[&fake]);
    let code = |message: &[u8]| Header::parse(&exchange(&server, message)).expect("a header").rcode();
    let sound = request("www.example.com", 1, None);
    let changed = |at: usize, value: u8| {
        let mut message = sound.clone();
        message[at] = value;
        message
    };
    assert_eq!(code(&changed(2, 0x28)), 4, "another operation");
    assert_eq!(code(&changed(5, 2)), 1, "two questions announced");
    assert_eq!(code(&changed(sound.len() - 1, 3)), 5, "another class");
    let any = exchange(&server, &changed(sound.len() - 3, 255));
    assert_eq!(records(&any).iter().map(|record| record.rtype).collect::<Vec<_>>(), [13], "ANY");
    assert_eq!(fake.udp.load(Ordering::SeqCst), 0);

    let socket = client(&server);
    socket.set_read_timeout(Some(Duration::from_millis(300))).expect("a timeout");
    socket.send(&changed(2, 0x81)).expect("sent");
    assert!(socket.recv(&mut [0; 600]).is_err(), "an answer is not answered");
}

#[test]
fn strangers_get_no_answer_and_floods_are_limited() {
    let fake = upstream(|query, _| vec![answer(query, 1, 300, 0x8180)]);
    let settings = |clients: &str, rate| Settings {
        listen: vec!["127.0.0.1:0".parse().expect("an address")],
        upstream: vec![fake.address],
        clients: vec![clients.parse().expect("a network")],
        rate,
        workers: 1,
        ..Settings::default()
    };
    let count = |server: &Server| {
        let socket = client(server);
        socket.set_read_timeout(Some(Duration::from_millis(300))).expect("a timeout");
        for id in 0..60 {
            socket.send(&request("www.example.com", id, None)).expect("sent");
        }
        std::iter::from_fn(|| socket.recv(&mut [0; 600]).ok()).count()
    };
    assert_eq!(count(&Server::start(&settings("192.0.2.0/24", 0)).expect("starts")), 0);
    let limited = count(&Server::start(&settings("127.0.0.0/8", 20)).expect("starts"));
    assert!((20..30).contains(&limited), "{limited} answers");
}
