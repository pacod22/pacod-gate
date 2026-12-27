//! Zones, records and redirections that cannot work are refused, and host names find their group.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_policy::{
    Action, BlockAnswer, Client, CompileError, Compiler, Group, Policy, RecordData, Route, SafeSearch, Target, Zone,
};
use pacod_gate_wire::Name;

const OPEN: Group = Group { allow: 0, block: 0, default: Action::Allow, answer: BlockAnswer::Null };

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

fn compile(fill: impl FnOnce(&mut Compiler)) -> Result<Policy, CompileError> {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("pacod-gate-zones-{}-{number}", std::process::id()));
    let mut compiler = Compiler::new(OPEN);
    fill(&mut compiler);
    compiler.write(&path)?;
    let policy = Policy::open(&path).expect("sound");
    std::fs::remove_file(&path).expect("removed");
    Ok(policy)
}

fn zone(text: &str) -> Zone {
    Zone { name: name(text), reverse: Vec::new(), groups: [1, 0, 0, 0], public: false, forward: None }
}

fn data(rtype: &str, text: &str) -> RecordData {
    RecordData::parse(rtype, text).expect("valid")
}

#[test]
fn what_cannot_work_is_refused() {
    let refused = |fill: &dyn Fn(&mut Compiler)| compile(fill).map(drop).expect_err("refused").to_string();
    let network = |text: &str, prefix| (text.parse().expect("an address"), prefix);
    let one = |last| Target::Address(Some([192, 0, 2, last].into()), None);
    for (expected, fill) in [
        (
            "two zones",
            &(|c: &mut Compiler| (0..2).for_each(|_| c.add_zone(zone("a.example")))) as &dyn Fn(&mut Compiler),
        ),
        ("two zones", &|c| {
            c.add_zone(Zone { reverse: vec![network("10.0.0.0", 8)], ..zone("a.example") });
            c.add_zone(Zone { reverse: vec![network("10.0.0.0", 8)], ..zone("b.example") });
        }),
        ("prefix", &|c| c.add_zone(Zone { reverse: vec![network("10.0.0.0", 33)], ..zone("a.example") })),
        ("prefix", &|c| c.add_zone(Zone { reverse: vec![network("0.0.0.0", 0)], ..zone("a.example") })),
        ("root", &|c| c.add_zone(zone("."))),
        ("the group of a zone", &|c| c.add_zone(Zone { groups: [2, 0, 0, 0], ..zone("a.example") })),
        ("port", &|c| {
            let server = "192.0.2.1:0".parse().expect("an address");
            c.add_zone(Zone { forward: Some(server), ..zone("a.example") });
        }),
        ("next to other records", &|c| {
            c.add_record(&name("a.example"), data("CNAME", "b.example"), 1);
            c.add_record(&name("a.example"), data("A", "192.0.2.1"), 1);
        }),
        ("complete name", &|c| c.add_record(&name("*.example"), data("A", "192.0.2.1"), 1)),
        ("too many records", &|c| {
            (0..501).for_each(|n| c.add_record(&name("a.example"), data("TXT", &format!("{n}")), 1));
        }),
        ("two places", &|c| {
            c.add_redirect(&name("a.example"), true, [1, 0, 0, 0], one(1));
            c.add_redirect(&name("a.example"), true, [1, 0, 0, 0], one(2));
        }),
        ("the group of a redirection", &|c| c.add_redirect(&name("a.example"), true, [2, 0, 0, 0], one(1))),
    ] {
        let error = refused(fill);
        assert!(error.contains(expected), "{error}: {expected}");
    }
    let many = |c: &mut Compiler| (0..257).for_each(|n| c.add_zone(zone(&format!("{n}.example"))));
    assert_eq!(refused(&many), "too many zones");
}

#[test]
fn own_redirections_and_groups_choose_the_target() {
    let policy = compile(|compiler| {
        let kids = compiler.add_group(OPEN).expect("room");
        compiler.add_safe_search([0b11, 0, 0, 0], SafeSearch::YoutubeModerate);
        compiler.add_safe_search([1 << kids, 0, 0, 0], SafeSearch::YoutubeStrict);
        let own = Target::Name(name("own.example"));
        compiler.add_redirect(&name("m.youtube.com"), false, [1 << kids, 0, 0, 0], own);
    })
    .expect("possible");
    let target = |group, text: &str| match policy.route(group, &name(text), 1, true) {
        Route::Redirect { target: Target::Name(target), .. } => target.to_string(),
        other => format!("{other:?}"),
    };
    assert_eq!(target(0, "www.youtube.com"), "restrictmoderate.youtube.com");
    assert_eq!(target(0, "m.youtube.com"), "restrictmoderate.youtube.com");
    assert_eq!(target(1, "m.youtube.com"), "own.example");
}

/// Work package 2.8: host names from own records.
#[test]
fn a_host_name_finds_the_group_through_its_address_records() {
    let policy = compile(|compiler| {
        let [first, second] = [0; 2].map(|_| compiler.add_group(OPEN).expect("room"));
        compiler.add_host(&name("printer"), first).expect("known");
        compiler.add_host(&name("tv.home.arpa"), second).expect("known");
        compiler.add_record(&name("printer.home.arpa"), data("A", "192.168.1.5"), 1);
        compiler.add_record(&name("printer.home.arpa"), data("AAAA", "fd00::5"), 1);
        compiler.add_record(&name("tv.home.arpa"), data("A", "192.168.1.6"), 1);
        compiler.add_record(&name("tv.other.arpa"), data("A", "192.168.1.7"), 1);
    })
    .expect("possible");
    let group = |address: &str| policy.group(&Client::from(address.parse::<std::net::IpAddr>().expect("an address")));
    let groups = ["192.168.1.5", "fd00::5", "192.168.1.6", "192.168.1.7"].map(group);
    assert_eq!(groups, [1, 1, 2, 0]);
}
