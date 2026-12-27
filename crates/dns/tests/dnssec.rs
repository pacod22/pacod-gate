//! What clients see of the checks of signatures.
#![forbid(unsafe_code)]

mod common;
#[path = "../../resolver/tests/signed/mod.rs"]
mod signed;

use std::sync::atomic::Ordering;

use common::exchange;
use pacod_gate_dns::{Server, Settings};
use pacod_gate_resolver::checked::Checks;
use pacod_gate_wire::{Builder, Header, Name, Question, Records, qtype};
use signed::{World, name_of};

const AUTHENTIC: u16 = 0x20;
const CHECKING_DISABLED: u16 = 0x10;

fn start(world: &World) -> Server {
    let checks = Checks { dnssec: true, anchors: vec![world.anchor.clone()], time_servers: Vec::new() };
    Server::start(&Settings {
        listen: vec!["127.0.0.1:0".parse().expect("an address")],
        upstream: vec![world.address.into()],
        checks,
        rate: 0,
        ..Settings::default()
    })
    .expect("the server starts")
}

/// `edns`: with an EDNS record, and in it the wish for signatures.
fn query(name: &str, flags: u16, edns: Option<bool>) -> Vec<u8> {
    let question = [name_of(name).as_bytes(), &[0, 1, 0, 1]].concat();
    let mut message = vec![0; 512];
    let mut builder = Builder::new(&mut message, 7, 0x0100 | flags, &question).expect("room");
    if let Some(signed) = edns {
        builder.record(3, &Name::ROOT, qtype::OPT, 1232, u32::from(signed) << 15, |_| Ok(())).expect("room");
    }
    let length = builder.finish();
    message.truncate(length);
    message
}

/// Response code, whether the data are marked as authentic, the types of the answers, and the extended
/// error.
fn summary(message: &[u8]) -> (u8, bool, Vec<u16>, Option<u16>) {
    let (header, question) = (Header::parse(message).expect("a header"), Question::parse(message).expect("one"));
    let records: Vec<_> =
        Records::after_question(message, &header, &question).map(|record| record.expect("sound")).collect();
    let types = records.iter().take(header.counts[1].into()).map(|record| record.rtype).collect();
    let error = records.iter().find(|record| record.rtype == qtype::OPT).and_then(|record| {
        let data = &message[record.data.clone()];
        (data.len() == 6 && data[..4] == [0, 15, 0, 2]).then(|| u16::from_be_bytes([data[4], data[5]]))
    });
    (header.rcode(), header.flags & AUTHENTIC != 0, types, error)
}

#[test]
fn clients_learn_as_much_as_they_ask_for() {
    let world = World::new(0);
    let server = start(&world);
    // The second time from the cache.
    for _ in 0..2 {
        for (name, flags, edns, expected) in [
            ("www.good", 0, None, (0, false, vec![1], None)),
            ("www.good", AUTHENTIC, None, (0, true, vec![1], None)),
            ("www.good", 0, Some(false), (0, false, vec![1], None)),
            ("www.good", 0, Some(true), (0, true, vec![1, 46], None)),
            ("www.plain", AUTHENTIC, Some(true), (0, false, vec![1], None)),
            ("www.damaged", 0, None, (2, false, vec![], None)),
            ("www.damaged", 0, Some(false), (2, false, vec![], Some(6))),
            ("www.damaged", CHECKING_DISABLED, Some(false), (0, false, vec![1], None)),
        ] {
            let reply = exchange(&server, &query(name, flags, edns));
            assert_eq!(summary(&reply), expected, "{name} {flags:x} {edns:?}");
        }
    }
    assert!(server.handle().problem(&name_of("www.damaged")).is_some());
}

/// Otherwise, a broken zone would cost a lot of work again and again.
#[test]
fn wrong_signatures_are_remembered() {
    let world = World::new(0);
    let server = start(&world);
    assert_eq!(summary(&exchange(&server, &query("www.damaged", 0, None))).0, 2);
    let before = world.total.load(Ordering::SeqCst);
    for _ in 0..50 {
        assert_eq!(summary(&exchange(&server, &query("www.damaged", 0, None))).0, 2);
    }
    assert_eq!(world.total.load(Ordering::SeqCst), before);
    assert_eq!(server.handle().checking().bogus, 1);
}
