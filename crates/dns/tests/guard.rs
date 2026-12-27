//! Addresses that must not reach a client: private ones from public servers, and blocked networks.
#![forbid(unsafe_code)]

mod common;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Fake, exchange, records, request, upstream};
use pacod_gate_dns::{Guard, Server, Settings, Specials};
use pacod_gate_policy::{Action, BlockAnswer, Compiler, Group, Policy, Rule, Zone};
use pacod_gate_wire::{Builder, HEADER, Header, Name, Query, qtype};

const ALL: [u64; 4] = [1, 0, 0, 0];

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

/// Answers with the address that the first label spells, such as `10-0-0-1` or `6-fd00--1`. For HTTPS
/// it stands in a hint. A name with `cname-` before it leads to `target.example`, which has it.
fn world() -> Fake {
    upstream(|query, _| {
        let parsed = Query::parse(query).expect("a valid query");
        let (question, qtype) = (parsed.question.name, parsed.question.qtype);
        let text = question.to_string();
        let label = text.split('.').next().expect("a label");
        let (alias, label) = label.strip_prefix("cname-").map_or((false, label), |label| (true, label));
        let address: IpAddr = match label.strip_prefix("6-") {
            Some(label) => label.replace('-', ":").parse().expect("an address"),
            None => label.replace('-', ".").parse().expect("an address"),
        };
        let mut out = vec![0; 1000];
        let mut builder =
            Builder::new(&mut out, parsed.header.id, 0x8180, &query[HEADER..parsed.question.end]).expect("room");
        let target = name("target.example");
        if alias {
            builder.record(1, &question, qtype::CNAME, 1, 300, |data| data.bytes(target.as_bytes())).expect("room");
        }
        let owner = if alias { &target } else { &question };
        let bytes = match address {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        };
        let (rtype, data) = match (qtype, bytes.len()) {
            // Priority 1, the same name, ALPN h2, and then a public address before the other one.
            (qtype::HTTPS, 4) => {
                (qtype, [&[0, 1, 0, 0, 1, 0, 3, 2, 104, 50, 0, 4, 0, 8, 9, 9, 9, 9], &bytes[..]].concat())
            }
            (qtype::HTTPS, _) => (qtype, [&[0, 1, 0, 0, 6, 0, 16], &bytes[..]].concat()),
            (_, 4) => (qtype::A, bytes),
            _ => (qtype::AAAA, bytes),
        };
        builder.record(1, owner, rtype, 1, 300, |builder| builder.bytes(&data)).expect("room");
        let length = builder.finish();
        out.truncate(length);
        vec![out]
    })
}

fn policy(number: u32, zone: &Fake) -> Arc<Policy> {
    let path: PathBuf = std::env::temp_dir().join(format!("pacod-gate-guard-{}-{number}", std::process::id()));
    let answer = BlockAnswer::NxDomain;
    let mut compiler = Compiler::new(Group { allow: 0, block: 0, default: Action::Allow, answer });
    let allowed = Rule { groups: ALL, action: Action::Allow, answer: None };
    compiler.add_rule(&name("allowed.example"), true, allowed);
    compiler.add_zone(Zone {
        name: name("own.example"),
        reverse: Vec::new(),
        groups: ALL,
        public: false,
        forward: Some(zone.address),
    });
    compiler.write(&path).expect("written");
    let policy = Policy::open(&path).expect("sound");
    std::fs::remove_file(&path).expect("removed");
    Arc::new(policy)
}

fn settings(fake: &Fake, number: u32, guard: Guard) -> Settings {
    Settings {
        listen: vec!["127.0.0.1:0".parse().expect("an address")],
        upstream: vec![fake.address.into()],
        rate: 0,
        policy: Some(policy(number, fake)),
        guard,
        ..Settings::default()
    }
}

/// Response code and number of records.
fn ask(server: &Server, text: &str, qtype: u16) -> (u8, usize) {
    let mut query = request(text, 1, Some(1232));
    let end = Query::parse(&query).expect("valid").question.end;
    query[end - 4..end - 2].copy_from_slice(&qtype.to_be_bytes());
    let reply = exchange(server, &query);
    (Header::parse(&reply).expect("a header").rcode(), records(&reply).len())
}

const EMPTY: (u8, usize) = (0, 0);

#[test]
fn private_addresses_pass_only_where_they_are_expected() {
    let fake = world();
    let guard = Guard { private_names: vec![name("listed.example")], ..Guard::default() };
    let server = Server::start(&settings(&fake, 0, guard.clone())).expect("the server starts");
    let private =
        ["192-168-1-1", "10-0-0-1", "127-0-0-1", "0-0-0-0", "169-254-169-254", "6---1", "6-fd00--1", "6-fe80--1"];
    let inside = ["6---ffff-c0a8-101", "6-64-ff9b--c0a8-101", "6-2002-c0a8-101--1", "6---7f00-1"];
    // The second time from the cache.
    for _ in 0..2 {
        for label in private.iter().chain(&inside) {
            let qtype = if label.starts_with("6-") { qtype::AAAA } else { qtype::A };
            for qtype in [qtype, qtype::HTTPS] {
                assert_eq!(ask(&server, &format!("{label}.public.example"), qtype), EMPTY, "{label} {qtype}");
                // An allow rule is about filtering, not about devices in this network.
                assert_eq!(ask(&server, &format!("{label}.allowed.example"), qtype), EMPTY, "{label} {qtype}");
                assert_eq!(ask(&server, &format!("cname-{label}.public.example"), qtype), EMPTY, "{label} {qtype}");
                assert_eq!(ask(&server, &format!("{label}.listed.example"), qtype), (0, 1), "{label} {qtype}");
                assert_eq!(ask(&server, &format!("{label}.own.example"), qtype), (0, 1), "{label} {qtype}");
            }
        }
        for (label, qtype) in [("9-9-9-9", qtype::A), ("9-9-9-9", qtype::HTTPS), ("6-2620-fe--fe", qtype::AAAA)] {
            assert_eq!(ask(&server, &format!("{label}.public.example"), qtype), (0, 1), "{label}");
        }
    }
    let mut off = settings(&fake, 1, Guard { rebinding: false, ..guard });
    off.version = 1;
    server.handle().activate(&off).expect("activated");
    assert_eq!(ask(&server, "10-0-0-1.public.example", qtype::A), (0, 1), "switched off, also for stored answers");
}

#[test]
fn blocked_networks_follow_the_rules_of_the_group() {
    let fake = world();
    let networks = vec!["203.0.113.0/24".parse().expect("a network"), "2620:fe::/48".parse().expect("a network")];
    let server = Server::start(&settings(&fake, 2, Guard { networks, ..Guard::default() })).expect("it starts");
    let blocked = (3, 0);
    for (label, qtype) in [
        ("203-0-113-7", qtype::A),
        ("203-0-113-7", qtype::HTTPS),
        ("cname-203-0-113-7", qtype::A),
        ("6-2620-fe--fe", qtype::AAAA),
        ("6-64-ff9b--cb00-7107", qtype::AAAA),
    ] {
        assert_eq!(ask(&server, &format!("{label}.public.example"), qtype), blocked, "{label}");
        assert_ne!(ask(&server, &format!("{label}.allowed.example"), qtype), blocked, "{label}: an own rule allows it");
        assert_ne!(ask(&server, &format!("{label}.own.example"), qtype), blocked, "{label}: an own zone");
    }
    assert_eq!(ask(&server, "203-0-112-7.public.example", qtype::A), (0, 1));
    server.handle().pause(vec![(0, Instant::now() + Duration::from_secs(60))]);
    assert_eq!(ask(&server, "203-0-113-7.public.example", qtype::A), (0, 1), "paused");
    assert_eq!(ask(&server, "10-0-0-1.public.example", qtype::A), EMPTY, "a pause does not open the own network");
}

/// A client might read what this program cannot.
#[test]
fn hints_that_cannot_be_read_are_refused() {
    let guard = Guard::default();
    for data in [&[0, 1, 0, 0, 4, 0, 3, 9, 9, 9][..], &[0, 1, 0, 0, 4, 0, 8, 9, 9, 9, 9], &[0, 1, 0, 0], &[0, 1]] {
        let owner = name("a.example");
        let question = [owner.as_bytes(), &[0, 65, 0, 1]].concat();
        let mut out = [0; 200];
        let mut builder = Builder::new(&mut out, 1, 0x8180, &question).expect("room");
        builder.record(1, &owner, qtype::HTTPS, 1, 60, |builder| builder.bytes(data)).expect("room");
        let length = builder.finish();
        assert!(guard.object(&owner, &out[..length], true).is_some(), "{data:?}");
    }
}

/// Work package 5.6: each special name is answered here, before everything else. The first two kinds can
/// be switched off. `resolver.arpa` never leaves this network, because another server would name itself.
#[test]
fn special_names() {
    let fake = upstream(|query, _| vec![common::answer(query, 1, 300, 0x8180)]);
    let asked = || fake.udp.load(std::sync::atomic::Ordering::SeqCst);
    let server = Server::start(&settings(&fake, 3, Guard::default())).expect("the server starts");
    server.handle().pause(vec![(0, Instant::now() + Duration::from_secs(60))]);
    let (missing, passed) = ((3, 0), (0, 1));
    let firefox = ["Use-Application-DNS.net"];
    let relay = ["mask.icloud.com", "mask-h2.icloud.com"];
    let resolver = ["resolver.arpa", "_dns.resolver.arpa"];
    let types = [qtype::A, qtype::AAAA, qtype::HTTPS, qtype::SVCB];
    for qtype in types {
        for name in firefox.iter().chain(&relay) {
            assert_eq!(ask(&server, name, qtype), missing, "{name} {qtype}");
        }
        for name in resolver {
            assert_eq!(ask(&server, name, qtype), EMPTY, "{name} {qtype}");
        }
    }
    assert_eq!(asked(), 0, "nobody else is asked");
    for name in ["www.use-application-dns.net", "icloud.com", "xresolver.arpa.example", "mask.icloud.com.example"] {
        assert_eq!(ask(&server, name, qtype::A), passed, "{name}");
    }
    for (firefox_on, relay_on) in [(true, false), (false, true), (false, false)] {
        let specials = Specials { firefox: firefox_on, private_relay: relay_on };
        server.handle().activate(&settings(&fake, 4, Guard { specials, ..Guard::default() })).expect("activated");
        for (names, on) in [(&firefox[..], firefox_on), (&relay, relay_on)] {
            for name in names {
                assert_eq!(ask(&server, name, qtype::A), if on { missing } else { passed }, "{name}");
            }
        }
        let before = asked();
        for qtype in types {
            assert_eq!(ask(&server, resolver[1], qtype), EMPTY);
        }
        assert_eq!(asked(), before, "resolver.arpa stays here");
    }
}
