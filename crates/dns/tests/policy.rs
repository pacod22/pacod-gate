//! The running server with a policy.
#![forbid(unsafe_code)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::{client, exchange, records, request, upstream};
use pacod_gate_dns::{Server, Settings};
use pacod_gate_policy::{Action, BlockAnswer, Compiler, Group, Policy, Rule};
use pacod_gate_wire::{Builder, Edns, HEADER, Header, Name, Query, Question, Records, qtype};

const OPEN: Group = Group { allow: 0, block: 1, default: Action::Allow, answer: BlockAnswer::Null };

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

fn policy(fill: impl FnOnce(&mut Compiler), group: Group) -> Arc<Policy> {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let path: PathBuf = std::env::temp_dir().join(format!("pacod-gate-dns-{}-{number}", std::process::id()));
    let mut compiler = Compiler::new(group);
    fill(&mut compiler);
    compiler.write(&path).expect("written");
    let policy = Policy::open(&path).expect("sound");
    // The mapping stays valid without the name.
    std::fs::remove_file(&path).expect("removed");
    Arc::new(policy)
}

fn start(upstream: &common::Fake, policy: Arc<Policy>) -> Server {
    Server::start(&settings(upstream, policy)).expect("the server starts")
}

fn settings(upstream: &common::Fake, policy: Arc<Policy>) -> Settings {
    Settings {
        listen: vec!["127.0.0.1:0".parse().expect("an address")],
        upstream: vec![upstream.address.into()],
        rate: 0,
        policy: Some(policy),
        ..Settings::default()
    }
}

fn addresses() -> common::Fake {
    upstream(|query, _| vec![common::answer(query, 1, 300, 0x8180)])
}

fn ask(server: &Server, text: &str, qtype: u16, edns: bool) -> Vec<u8> {
    let mut query = request(text, 1, edns.then_some(1232));
    let end = Query::parse(&query).expect("valid").question.end;
    query[end - 4..end - 2].copy_from_slice(&qtype.to_be_bytes());
    exchange(server, &query)
}

/// Response code and data of the records.
fn content(reply: &[u8]) -> (u8, Vec<Vec<u8>>) {
    let data = records(reply).into_iter().map(|record| reply[record.data].to_vec()).collect();
    (Header::parse(reply).expect("a header").rcode(), data)
}

/// Work package 2.7: every type of answer for A, AAAA, HTTPS and TXT, with and without EDNS.
#[test]
fn blocking_answers() {
    let fake = addresses();
    let (v4, v6) = ([192, 0, 2, 9], "2001:db8::9".parse::<std::net::Ipv6Addr>().expect("an address"));
    let one = |bytes: &[u8]| vec![bytes.to_vec()];
    let none = Vec::new;
    for (answer, code, a, aaaa) in [
        (BlockAnswer::Null, 0, one(&[0; 4]), one(&[0; 16])),
        (BlockAnswer::NoData, 0, none(), none()),
        (BlockAnswer::NxDomain, 3, none(), none()),
        (BlockAnswer::Address(v4.into(), v6), 0, one(&v4), one(&v6.octets())),
        (BlockAnswer::AddressV4(v4.into()), 0, one(&v4), none()),
        (BlockAnswer::Refused, 5, none(), none()),
    ] {
        let policy = policy(|compiler| compiler.add(0, &name("bad.example"), true), Group { answer, ..OPEN });
        let server = start(&fake, policy);
        for edns in [false, true] {
            for (qtype, data) in [(qtype::A, &a), (qtype::AAAA, &aaaa), (qtype::HTTPS, &none()), (qtype::TXT, &none())]
            {
                let reply = ask(&server, "www.bad.example", qtype, edns);
                assert_eq!(content(&reply), (code, data.clone()), "{answer:?}, type {qtype}, EDNS {edns}");
                assert!(records(&reply).iter().all(|record| record.ttl == 2));
                let (header, question) =
                    (Header::parse(&reply).expect("sound"), Question::parse(&reply).expect("sound"));
                let all: Vec<_> =
                    Records::after_question(&reply, &header, &question).map(|r| r.expect("sound")).collect();
                let reason = all
                    .iter()
                    .find(|record| record.rtype == qtype::OPT)
                    .map(|record| Edns::from(record).option(&reply, 15).map(<[u8]>::to_vec));
                assert_eq!(reason, edns.then(|| Some(vec![0, 15])), "the reason, if the client understands it");
            }
        }
        assert_eq!(content(&ask(&server, "good.example", qtype::A, true)).1.len(), 1);
    }
}

#[test]
fn a_dropped_query_gets_no_answer() {
    let fake = addresses();
    let rule = Rule { groups: [1, 0, 0, 0], action: Action::Block, answer: Some(BlockAnswer::Drop) };
    let policy = policy(
        |compiler| {
            compiler.add_rule(&name("bad.example"), false, rule);
        },
        OPEN,
    );
    let socket = client(&start(&fake, policy));
    socket.set_read_timeout(Some(Duration::from_millis(300))).expect("a timeout");
    socket.send(&request("bad.example", 1, None)).expect("sent");
    assert!(socket.recv(&mut [0; 600]).is_err());
}

/// An upstream server that answers with this chain of CNAMEs and an address.
fn chain(names: &'static [&'static str]) -> common::Fake {
    upstream(move |query, _| {
        let parsed = Query::parse(query).expect("valid");
        let mut out = vec![0; 1200];
        let mut builder =
            Builder::new(&mut out, parsed.header.id, 0x8180, &query[HEADER..parsed.question.end]).expect("room");
        let mut owner = parsed.question.name;
        for target in names {
            let target = name(target);
            builder.record(1, &owner, qtype::CNAME, 1, 300, |data| data.name(&target)).expect("room");
            owner = target;
        }
        builder.record(1, &owner, qtype::A, 1, 300, |data| data.bytes(&[192, 0, 2, 1])).expect("room");
        let length = builder.finish();
        out.truncate(length);
        vec![out]
    })
}

/// Work package 2.5. Each name is asked twice: the second answer comes from the cache.
#[test]
fn a_blocked_name_anywhere_in_the_chain_blocks_the_answer() {
    let fake = chain(&["one.example", "two.example", "three.example"]);
    for bad in ["one.example", "two.example", "three.example"] {
        let server = start(&fake, policy(|compiler| compiler.add(0, &name(bad), false), OPEN));
        for _ in 0..2 {
            let reply = ask(&server, "www.example", qtype::A, false);
            assert_eq!(content(&reply), (0, vec![vec![0; 4]]), "{bad}");
        }
    }
    let allow = Rule { groups: [1, 0, 0, 0], action: Action::Allow, answer: None };
    let policy = policy(
        |compiler| {
            compiler.add(0, &name("two.example"), false);
            compiler.add_rule(&name("www.example"), false, allow);
        },
        OPEN,
    );
    let server = start(&fake, policy);
    assert_eq!(records(&ask(&server, "www.example", qtype::A, false)).len(), 4, "allowed by an own rule");
}

/// Work package 2.6.
#[test]
fn a_hundred_reloads_under_load_lose_no_query() {
    let fake = addresses();
    let policies = [BlockAnswer::Null, BlockAnswer::NxDomain]
        .map(|answer| policy(|compiler| compiler.add(0, &name("bad.example"), true), Group { answer, ..OPEN }));
    let server = start(&fake, policies[0].clone());
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let clients: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    let socket = client(&server);
                    let (mut buffer, mut count) = ([0; 600], 0u32);
                    while !done.load(Ordering::SeqCst) || count < 1000 {
                        let text = if count.is_multiple_of(2) { "www.bad.example" } else { "good.example" };
                        socket.send(&request(text, count as u16, None)).expect("sent");
                        let length = socket.recv(&mut buffer).expect("no query may be lost");
                        let header = Header::parse(&buffer[..length]).expect("sound");
                        assert_eq!(header.id, count as u16);
                        let (code, data) = content(&buffer[..length]);
                        let blocked = code == 3 || data == [[0; 4]];
                        assert_eq!(blocked, count.is_multiple_of(2), "a wrong decision during a reload");
                        count += 1;
                    }
                    count
                })
            })
            .collect();
        for number in 0..100 {
            server.handle().activate(&settings(&fake, policies[(number + 1) % 2].clone())).expect("possible");
            std::thread::sleep(Duration::from_millis(5));
        }
        done.store(true, Ordering::SeqCst);
        let total: u32 = clients.into_iter().map(|client| client.join().expect("no error")).sum();
        assert!(total >= 4000, "{total} queries");
    });
    server.handle().activate(&settings(&fake, policies[1].clone())).expect("possible");
    assert_eq!(content(&ask(&server, "bad.example", qtype::A, false)).0, 3, "the last policy is in use");
}

/// Work package 2.8: a strict group for an interface holds for both transports.
#[test]
#[cfg(target_os = "linux")]
fn a_strict_interface_holds_over_udp_and_tcp() {
    let fake = addresses();
    let strict = Group { default: Action::Block, answer: BlockAnswer::NxDomain, ..OPEN };
    let with = |interface: &str| {
        policy(
            |compiler| {
                let group = compiler.add_group(strict).expect("room");
                compiler.add_interface(interface, group).expect("known");
            },
            OPEN,
        )
    };
    let codes = |interface| {
        let server = start(&fake, with(interface));
        let query = request("www.example", 1, None);
        let over_udp = exchange(&server, &query);
        let mut stream = std::net::TcpStream::connect(server.addresses()[0]).expect("connected");
        common::write_tcp(&mut stream, &query);
        [content(&over_udp).0, content(&common::read_tcp(&mut stream)).0]
    };
    assert_eq!(codes("lo"), [3, 3]);
    assert_eq!(codes("vlan30"), [0, 0]);
}
