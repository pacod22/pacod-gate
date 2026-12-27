//! The running server between real clients and upstream servers that misbehave.
#![forbid(unsafe_code)]

mod common;

use std::io::Write;
use std::net::{TcpStream, UdpSocket};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use common::{WAIT, answer, client, exchange, read_tcp, records, request, server, upstream, write_tcp};
use pacod_gate_dns::{Server, Settings};
use pacod_gate_wire::{HEADER, Header, Query, Question};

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
        upstream: vec![fake.address.into()],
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
