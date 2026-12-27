//! Work package 4.3: signatures are checked, and a wrong clock does not last for ever.
#![forbid(unsafe_code)]

mod signed;

use pacod_gate_resolver::checked::{Checked, Checks};
use pacod_gate_resolver::upstream::{Ask, Reply, Upstream};
use pacod_gate_wire::{Header, Question, Records};
use signed::{ADDRESS, DAY, World, name_of};

const A: u16 = 1;
const AAAA: u16 = 28;
const RRSIG: u16 = 46;
const AUTHENTIC: u16 = 0x20;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime")
}

fn checked(world: &World, dnssec: bool, time_servers: &[&str]) -> Checked {
    let time_servers = time_servers.iter().map(|name| name_of(name)).collect();
    let checks = Checks { dnssec, anchors: vec![world.anchor.clone()], time_servers };
    Checked::new(Upstream::plain(world.address), &checks).expect("possible")
}

fn ask(name: &str, qtype: u16) -> Ask {
    Ask { name: name_of(name), qtype, dnssec_ok: false, checking_disabled: false, source: 0 }
}

/// Response code, whether it is marked as authentic, and the types of the records.
fn summary(reply: Option<Reply>) -> (u8, bool, Vec<u16>) {
    let message = reply.expect("an answer").message;
    let (header, question) = (Header::parse(&message).expect("a header"), Question::parse(&message).expect("one"));
    let count = header.counts[1..].iter().map(|count| usize::from(*count)).sum();
    let types = Records::new(&message, question.end, count).map(|record| record.expect("sound").rtype).collect();
    (header.rcode(), header.flags & AUTHENTIC != 0, types)
}

#[test]
fn signatures_decide() {
    let world = World::new(0);
    let checked = checked(&world, true, &[]);
    runtime().block_on(async {
        for (name, qtype, expected) in [
            ("www.good", A, (0, true, vec![A])),
            ("alias.good", A, (0, true, vec![5, A])),
            ("www.good", AAAA, (0, true, vec![6])),
            ("nx.good", A, (3, true, vec![6])),
            ("nx", A, (3, true, vec![6])),
            // Proven to have no signatures.
            ("www.plain", A, (0, false, vec![A])),
            ("nx.plain", A, (3, false, vec![6])),
            ("cross.good", A, (0, false, vec![5, A])),
        ] {
            assert_eq!(summary(checked.ask(&ask(name, qtype)).await), expected, "{name} {qtype}");
        }
        assert_eq!((checked.checking().bogus, checked.checking().proven), (0, true));
        let broken = [
            "www.damaged",
            "www.missing",
            "www.wrongkey",
            "www.expired",
            "www.early",
            "danger.good",
            "forged.good",
            "nx.missing",
        ];
        for name in broken {
            let reply = checked.ask(&ask(name, A)).await;
            assert_eq!(reply.as_ref().and_then(|reply| reply.info.ttl), Some(5), "{name}");
            assert_eq!(summary(reply), (2, false, vec![]), "{name}");
            assert!(checked.problem(&name_of(name)).is_some_and(|reason| !reason.is_empty()), "{name}");
        }
        assert_eq!(checked.checking().bogus, broken.len() as u64);
        assert!(checked.problem(&name_of("www.good")).is_none());
    });
}

/// A limit of the validator: zones with Ed25519 count as unsigned (docs/adr/0022). When this test fails
/// after an update of the crate, the limit is gone.
#[test]
fn ed25519_is_not_checked_yet() {
    let world = World::new(0);
    let checked = checked(&world, true, &[]);
    let reply = runtime().block_on(checked.ask(&ask("www.modern", A)));
    assert_eq!(summary(reply), (0, false, vec![A]));
}

#[test]
fn clients_can_ask_for_signatures_or_check_themselves() {
    let world = World::new(0);
    let on = checked(&world, true, &[]);
    runtime().block_on(async {
        let signed = Ask { dnssec_ok: true, ..ask("www.good", A) };
        assert_eq!(summary(on.ask(&signed).await), (0, true, vec![A, RRSIG]));
        let own = Ask { checking_disabled: true, ..ask("www.damaged", A) };
        assert_eq!(summary(on.ask(&own).await), (0, false, vec![A]), "the client checks, so it gets the answer");
        // Without checks, nothing is wrong, and nothing is authentic either.
        let off = checked(&world, false, &[]);
        for name in ["www.good", "www.damaged"] {
            let reply = off.ask(&ask(name, A)).await;
            assert!(reply.as_ref().is_some_and(|reply| reply.message.ends_with(&ADDRESS)));
            assert_eq!(summary(reply), (0, false, vec![A]), "{name}");
        }
    });
}

/// "With a wrong clock after a restart, only the configured time servers are resolved without a date
/// check." A clock that is 400 days behind is the same as signatures that are made 400 days later.
#[test]
fn a_wrong_clock_only_lets_time_servers_through() {
    for later in [400 * DAY, -400 * DAY] {
        let world = World::new(later);
        let checked = checked(&world, true, &["time.good", "time.plain"]);
        runtime().block_on(async {
            assert_eq!(summary(checked.ask(&ask("www.good", A)).await).0, 2);
            for name in ["time.good", "www.time.good", "time.plain"] {
                let reply = checked.ask(&ask(name, A)).await;
                assert!(reply.as_ref().and_then(|reply| reply.info.ttl).is_some_and(|ttl| ttl <= 60), "{name}");
                assert_eq!(summary(reply), (0, false, vec![A]), "{name}: not authentic");
            }
            for name in ["www.good", "www.plain", "new.good"] {
                assert_eq!(summary(checked.ask(&ask(name, A)).await).0, 2, "{name}");
            }
        });
        let checking = checked.checking();
        assert!(!checking.proven && checking.bogus >= 4, "{checking:?}");
    }
}

/// As soon as a signature was right, the clock is right, and time servers are names like all others.
#[test]
fn the_exception_ends_with_the_first_right_signature() {
    let world = World::new(0);
    let checked = checked(&world, true, &["damaged"]);
    runtime().block_on(async {
        assert_eq!(summary(checked.ask(&ask("time.damaged", A)).await).0, 0);
        assert_eq!(summary(checked.ask(&ask("www.good", A)).await).0, 0);
        assert_eq!(summary(checked.ask(&ask("www.damaged", A)).await).0, 2);
        assert_eq!(summary(checked.ask(&ask("time.damaged", A)).await).0, 2);
    });
}

/// Keys that cannot be asked for are no proof that something is wrong.
#[test]
fn without_keys_there_is_no_verdict() {
    let world = World::new(0);
    let nobody = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
    let silent = Upstream::plain(nobody.local_addr().expect("an address"));
    let checks = Checks { dnssec: true, anchors: vec![world.anchor.clone()], time_servers: Vec::new() };
    let checked = Checked::new(silent, &checks).expect("possible");
    assert!(runtime().block_on(checked.ask(&ask("www.good", A))).is_none());
    assert_eq!(checked.checking().bogus, 0);
}

#[test]
fn lost_packets_do_not_break_a_zone() {
    let world = World::new(0);
    let checked = checked(&world, true, &[]);
    runtime().block_on(async {
        // One lost packet is not even noticed.
        *world.lost.lock().expect("no panic") = (43, 1);
        assert_eq!(summary(checked.ask(&ask("www.good", A)).await), (0, true, vec![A]));
        // The keys of the next zone cannot be asked for at all. That is no proof of a broken zone, also not
        // for the next name, for which the validator only remembers that something was wrong.
        *world.lost.lock().expect("no panic") = (43, usize::MAX);
        for name in ["www.plain", "new.plain"] {
            assert!(checked.ask(&ask(name, A)).await.is_none(), "{name}");
        }
        assert_eq!(checked.checking().bogus, 0);
        *world.lost.lock().expect("no panic") = (43, 0);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert_eq!(summary(checked.ask(&ask("www.plain", A)).await), (0, false, vec![A]));
    });
}

#[test]
fn keys_are_asked_for_once() {
    let world = World::new(0);
    let checked = checked(&world, true, &[]);
    runtime().block_on(async {
        for name in ["www.good", "time.good", "new.good", "www.time.good", "new.time.good"] {
            assert_eq!(summary(checked.ask(&ask(name, A)).await).0, 0);
        }
    });
    let asked = world.asked.lock().expect("no panic");
    for (name, qtype) in [(".", 48), ("good", 43), ("good", 48)] {
        assert_eq!(asked.get(&(name.to_string(), qtype)), Some(&1), "{name} {qtype}: {asked:?}");
    }
}

#[test]
fn wrong_anchors_are_refused() {
    let nobody = || Upstream::plain("127.0.0.1:1".parse().expect("an address"));
    for anchor in ["", "nonsense", ". IN A 192.0.2.1", ". IN DS 1 2"] {
        let checks = Checks { dnssec: true, anchors: vec![anchor.into()], time_servers: Vec::new() };
        assert!(Checked::new(nobody(), &checks).is_err(), "{anchor:?}");
    }
    let real = Checks { dnssec: true, ..Checks::default() };
    assert!(Checked::new(nobody(), &real).is_ok(), "the keys of the root zone");
}
