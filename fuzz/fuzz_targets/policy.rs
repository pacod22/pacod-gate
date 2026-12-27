//! A policy file with wrong bytes. The checksum is not compared in this build.
#![no_main]

use std::fs;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use pacod_gate_policy::{
    Action, BlockAnswer, Client, Compiler, Group, Policy, RecordData, Route, Rule, SafeSearch, Target, Types, Zone,
};
use pacod_gate_wire::Name;

const NAMES: [&str; 7] = [
    "a.home.arpa",
    "home.arpa",
    "1.1.168.192.in-addr.arpa",
    "x.old.example",
    "www.google.com",
    "ads.example",
    "b.example",
];

/// The start of the tables that follow the index, which is a quarter of a megabyte of numbers.
const TABLES: usize = 128 + 65_538 * 4;

static SOUND: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let group = Group { allow: 1, block: 2, default: Action::Allow, answer: BlockAnswer::Null };
    let name = |text| Name::from_text(text).expect("a name");
    let mut compiler = Compiler::new(group);
    let all = [1, 0, 0, 0];
    compiler.add(1, &name("b.example"), true);
    compiler.add_network([10, 0, 0, 0].into(), 8, 0).expect("known");
    compiler.add_mac([2; 6], 0).expect("known");
    compiler.add_host(&name("a"), 0).expect("known");
    compiler.add_interface("eth0", 0).expect("known");
    let network = ([192, 168, 1, 0].into(), 24);
    let server = "192.0.2.1:53".parse().expect("an address");
    compiler.add_zone(Zone {
        name: name("home.arpa"),
        reverse: vec![network],
        groups: all,
        public: false,
        forward: None,
    });
    compiler.add_zone(Zone {
        name: name("b.example"),
        reverse: vec![],
        groups: all,
        public: true,
        forward: Some(server),
    });
    compiler.add_record(&name("a.home.arpa"), RecordData::parse("A", "192.168.1.1").expect("valid"), 1);
    compiler.add_redirect(&name("old.example"), true, all, Target::Address(Some([192, 0, 2, 1].into()), None));
    compiler.add_safe_search(all, SafeSearch::YoutubeStrict);
    let rule = Rule { groups: all, action: Action::Block, answer: None };
    compiler.add_rule(&name("ads.example"), true, rule);
    compiler.add_regex("^ads", Types::all(), false, rule);
    let path = std::env::temp_dir().join(format!("pacod-gate-fuzz-{}-sound", std::process::id()));
    compiler.write(&path).expect("written");
    let file = fs::read(&path).expect("read");
    fs::remove_file(&path).expect("removed");
    file
});

fuzz_target!(|changes: Vec<(bool, u16, u8)>| {
    let mut file = SOUND.clone();
    for (late, at, value) in changes {
        let at = usize::from(at) + if late { TABLES } else { 8 };
        if let Some(byte) = file.get_mut(at) {
            *byte = value;
        }
    }
    let path = std::env::temp_dir().join(format!("pacod-gate-fuzz-{}", std::process::id()));
    let _ = fs::remove_file(&path);
    fs::write(&path, &file).expect("written");
    let Ok(policy) = Policy::open(&path) else { return };
    for address in ["10.0.0.1", "192.168.1.1", "::1"] {
        let client = Client::from(address.parse::<std::net::IpAddr>().expect("an address"));
        let group = policy.group(&Client { mac: Some([2; 6]), ..client });
        for name in NAMES {
            if let Route::Local { node, .. } = policy.route(group, &Name::from_text(name).expect("a name"), 1, true) {
                policy.records(node, group).for_each(drop);
            }
        }
    }
});
