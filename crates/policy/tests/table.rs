//! Names go into a file and are found again; damaged files are refused.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_policy::{
    Action, BlockAnswer, Cause, Client, CompileError, Compiler, Decision, Error, Group, Lists, Policy, Rule,
};
use pacod_gate_wire::Name;
use proptest::prelude::*;

/// A file name that is used once. The file is removed at the end.
struct Place(PathBuf);

impl Place {
    fn new() -> Place {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let place = Place(std::env::temp_dir().join(format!("pacod-gate-{}-{number}.policy", std::process::id())));
        let _ = fs::remove_file(&place.0);
        place
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

const OPEN: Group = Group { allow: 0, block: 0, default: Action::Allow, answer: BlockAnswer::Null };

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

fn compile(entries: &[(usize, &str, bool)]) -> (Place, Policy) {
    let place = Place::new();
    let mut compiler = Compiler::new(OPEN);
    for (list, text, subdomains) in entries {
        compiler.add(*list, &name(text), *subdomains);
    }
    compiler.write(&place.0).expect("written");
    let policy = Policy::open(&place.0).expect("sound");
    (place, policy)
}

#[test]
fn a_name_and_the_names_below_it() {
    let (_place, policy) = compile(&[
        (0, "exact.example", false),
        (1, "tree.example", true),
        (63, "a.tree.example", false),
        (2, "tree.example", true),
        (2, "tree.example", true),
    ]);
    let lists = |text: &str| policy.lists(&name(text)).0;
    assert_eq!(lists("exact.example"), 1);
    assert_eq!(lists("EXACT.example"), 1);
    assert_eq!(lists("www.exact.example"), 0);
    assert_eq!(lists("tree.example"), 0b110);
    assert_eq!(lists("a.tree.example"), 1 << 63 | 0b110);
    assert_eq!(lists("b.a.tree.example"), 0b110);
    assert_eq!(lists("subtree.example"), 0);
    assert_eq!(lists("example"), 0);
    assert_eq!(policy.lists(&Name::ROOT), Lists(0));
    assert_eq!(policy.names(), 3);
}

#[test]
fn an_empty_policy_is_sound() {
    let (_place, policy) = compile(&[]);
    assert_eq!(policy.lists(&name("a.example")), Lists(0));
}

#[test]
fn a_file_is_never_overwritten() {
    let (place, _policy) = compile(&[(0, "a.example", false)]);
    let error = Compiler::new(OPEN).write(&place.0).expect_err("exists");
    assert!(matches!(error, CompileError::Io(error) if error.kind() == std::io::ErrorKind::AlreadyExists));
}

#[test]
fn damaged_files_are_refused() {
    let (place, _policy) = compile(&[(0, "a.example", false), (1, "b.example", true)]);
    let sound = fs::read(&place.0).expect("readable");
    let open = |content: &[u8]| {
        let place = Place::new();
        fs::write(&place.0, content).expect("written");
        Policy::open(&place.0)
    };
    assert!(open(&sound).is_ok());
    // Every byte of the header and the end, and some of the long index.
    let positions = (0..64).chain((64..sound.len()).step_by(9973)).chain(sound.len() - 48..sound.len());
    for at in positions {
        let mut content = sound.clone();
        content[at] ^= 0x10;
        assert!(open(&content).is_err(), "byte {at}");
    }
    for length in [0, 7, 8, 47, 48, 1000, sound.len() - 1] {
        assert!(open(&sound[..length]).is_err(), "cut at {length}");
    }
    assert!(open(&[&sound[..], &[0]].concat()).is_err(), "longer");
    let mut other = sound.clone();
    other[8] = 9;
    assert!(matches!(open(&other), Err(Error::Version(9))));
}

fn finish(compiler: Compiler) -> (Place, Policy) {
    let place = Place::new();
    compiler.write(&place.0).expect("written");
    let policy = Policy::open(&place.0).expect("sound");
    (place, policy)
}

fn rule(groups: &[u8], action: Action) -> Rule {
    let mut mask = [0; 4];
    groups.iter().for_each(|group| mask[usize::from(group / 64)] |= 1 << (group % 64));
    Rule { groups: mask, action, answer: None }
}

/// One name for every step of the order, and the conflict with each later step.
#[test]
fn the_order_of_decisions() {
    use Action::{Allow, Block};
    let mut compiler = Compiler::new(Group { allow: 1, block: 2, ..OPEN });
    let strict = Group { allow: 1, block: 2, default: Block, answer: BlockAnswer::NxDomain };
    assert_eq!(compiler.add_group(strict).expect("room"), 1);
    let both = [0, 1];
    for text in ["all.example", "rules.example", "block.example", "lists.example", "listed.example"] {
        compiler.add(1, &name(text), true);
    }
    for text in ["all.example", "block.example", "lists.example"] {
        compiler.add(0, &name(text), true);
    }
    // For www.all.example, the allow rule of the parent domain wins over its own block rule.
    let allow_all = compiler.add_rule(&name("all.example"), true, rule(&both, Allow));
    let block_www = compiler.add_rule(&name("www.all.example"), false, rule(&both, Block));
    let allow_rules = compiler.add_rule(&name("rules.example"), false, rule(&both, Allow));
    let block_block = compiler.add_rule(&name("block.example"), false, rule(&both, Block));
    let (_place, policy) = finish(compiler);

    let cases = [
        ("all.example", Allow, Cause::Rule(allow_all)),
        ("www.all.example", Allow, Cause::Rule(allow_all)),
        ("rules.example", Allow, Cause::Rule(allow_rules)),
        ("www.rules.example", Block, Cause::List(1)),
        ("block.example", Block, Cause::Rule(block_block)),
        ("www.block.example", Allow, Cause::List(0)),
        ("lists.example", Allow, Cause::List(0)),
        ("listed.example", Block, Cause::List(1)),
    ];
    assert_ne!(block_www, allow_all);
    for group in both {
        for (text, action, cause) in cases {
            let decision = policy.decide(group, &name(text), 1);
            assert_eq!((decision.action, decision.cause), (action, cause), "{text} in group {group}");
        }
    }
    assert_eq!(policy.decide(0, &name("other.example"), 1).action, Allow);
    let expected = Decision { action: Block, cause: Cause::Default, answer: BlockAnswer::NxDomain };
    assert_eq!(policy.decide(1, &name("other.example"), 1), expected);
    assert_eq!(policy.decide(1, &Name::ROOT, 1), expected);
    assert_eq!(policy.decide(9, &name("all.example"), 1).action, Block, "an unknown group opens nothing");
}

#[test]
fn a_rule_applies_to_its_groups_with_its_answer() {
    let mut compiler = Compiler::new(OPEN);
    for _ in 1..=200 {
        compiler.add_group(Group { answer: BlockAnswer::NoData, ..OPEN }).expect("room");
    }
    let own = BlockAnswer::Address([192, 0, 2, 1].into(), "2001:db8::1".parse().expect("an address"));
    let answers = [own, BlockAnswer::AddressV4([192, 0, 2, 2].into()), BlockAnswer::Refused, BlockAnswer::Drop];
    for (group, answer) in [0, 63, 64, 200].into_iter().zip(answers) {
        let rule = Rule { answer: Some(answer), ..rule(&[group], Action::Block) };
        compiler.add_rule(&name("a.example"), false, rule);
    }
    compiler.add_rule(&name("a.example"), false, rule(&[7], Action::Block));
    let (_place, policy) = finish(compiler);
    for (group, answer) in [0, 63, 64, 200].into_iter().zip(answers) {
        assert_eq!(policy.decide(group, &name("a.example"), 1).answer, answer);
    }
    assert_eq!(policy.decide(7, &name("a.example"), 1).answer, BlockAnswer::NoData, "that of the group");
    assert_eq!(policy.decide(8, &name("a.example"), 1).action, Action::Allow);
}

#[test]
fn contradictions_and_unknown_groups_are_refused() {
    let write = |rules: &[(&str, bool, Rule)]| {
        let mut compiler = Compiler::new(OPEN);
        compiler.add_group(OPEN).expect("room");
        for (text, below, rule) in rules {
            compiler.add_rule(&name(text), *below, *rule);
        }
        compiler.write(&Place::new().0)
    };
    let (allow, block) = (rule(&[0, 1], Action::Allow), rule(&[1], Action::Block));
    let contradiction = write(&[("a.example", true, allow), ("b.example", true, block), ("A.example", true, block)]);
    assert!(matches!(contradiction, Err(CompileError::Contradiction(0, 2))), "{contradiction:?}");
    assert!(write(&[("a.example", true, rule(&[0], Action::Allow)), ("a.example", true, block)]).is_ok());
    assert!(write(&[("a.example", true, allow), ("a.example", false, block)]).is_ok(), "not the same names");
    assert!(matches!(write(&[("a.example", true, rule(&[2], Action::Allow))]), Err(CompileError::Unknown(_))));
    assert!(Compiler::new(OPEN).add_network([10, 0, 0, 0].into(), 8, 1).is_err());
    assert!(Compiler::new(OPEN).add_network([10, 0, 0, 0].into(), 33, 0).is_err());
}

fn client(address: &str) -> Client<'static> {
    Client::from(address.parse::<std::net::IpAddr>().expect("an address"))
}

fn interface(name: &str) -> [u8; 16] {
    let mut padded = [0; 16];
    padded[..name.len()].copy_from_slice(name.as_bytes());
    padded
}

/// Work package 2.8: address, network, MAC address, host name, interface.
#[test]
fn the_order_of_client_recognition() {
    let (mac, laptop) = ([2, 0, 0, 0, 0, 1], name("laptop.home.arpa"));
    let mut compiler = Compiler::new(OPEN);
    let mut add = || compiler.add_group(OPEN).expect("room");
    let [by_net, by_mac, by_host, by_interface] = [add(), add(), add(), add()];
    compiler.add_network([10, 0, 0, 0].into(), 8, by_net).expect("known");
    compiler.add_mac(mac, by_mac).expect("known");
    compiler.add_host(&laptop, by_host).expect("known");
    compiler.add_interface("eth1", by_interface).expect("known");
    assert!(compiler.add_interface("a-name-with-16-b", by_interface).is_err());
    assert!(compiler.add_mac(mac, 9).is_err());
    let (_place, policy) = finish(compiler);

    let all = Client { interface: Some(interface("eth1")), mac: Some(mac), host: Some(&laptop), ..client("10.0.0.1") };
    assert_eq!(policy.group(&all), by_net);
    let elsewhere = Client { address: [192, 0, 2, 1].into(), ..all };
    assert_eq!(policy.group(&elsewhere), by_mac);
    assert_eq!(policy.group(&Client { mac: Some([2; 6]), ..elsewhere }), by_host);
    let other = name("other");
    assert_eq!(policy.group(&Client { mac: None, host: Some(&other), ..elsewhere }), by_interface);
    let unknown = Client { mac: None, host: None, interface: Some(interface("eth10")), ..elsewhere };
    assert_eq!(policy.group(&unknown), 0, "eth10 is not eth1");
    // An IPv6 device changes its address and keeps its group.
    for address in ["2001:db8::1", "2001:db8::ffff:1"] {
        assert_eq!(policy.group(&Client { mac: Some(mac), ..client(address) }), by_mac);
    }
}

/// Neither a forged MAC address or name nor an address of another group leads out of a strict group.
#[test]
fn nobody_leaves_a_strict_group() {
    let (mac, name) = ([2, 0, 0, 0, 0, 1], name("admin.home.arpa"));
    let mut compiler = Compiler::new(OPEN);
    let trusted = compiler.add_group(OPEN).expect("room");
    let strict = compiler.add_group(Group { default: Action::Block, ..OPEN }).expect("room");
    compiler.add_mac(mac, trusted).expect("known");
    compiler.add_host(&name, trusted).expect("known");
    compiler.add_network([10, 9, 0, 5].into(), 32, trusted).expect("known");
    compiler.add_network([10, 9, 0, 0].into(), 16, strict).expect("known");
    compiler.add_interface("vlan30", strict).expect("known");
    let (_place, policy) = finish(compiler);

    let trusted_client =
        Client { mac: Some(mac), host: Some(&name), interface: Some(interface("eth0")), ..client("192.0.2.1") };
    assert_eq!(policy.group(&trusted_client), trusted);
    assert_eq!(policy.group(&Client { address: [10, 9, 0, 5].into(), ..trusted_client }), strict);
    assert_eq!(policy.group(&Client { interface: Some(interface("vlan30")), ..trusted_client }), strict);
    assert_eq!(policy.group(&Client { interface: None, ..trusted_client }), strict, "unknown means strict");
}

#[test]
fn the_longest_prefix_decides() {
    let mut compiler = Compiler::new(OPEN);
    for (group, network, prefix) in
        [(1, "10.0.0.0", 8), (2, "10.1.0.0", 16), (3, "10.1.2.3", 32), (4, "fd00::", 8), (5, "fd00:0:0:1::", 64)]
    {
        assert_eq!(compiler.add_group(OPEN).expect("room"), group);
        compiler.add_network(network.parse().expect("an address"), prefix, group).expect("known");
    }
    let (_place, policy) = finish(compiler);
    for (address, group) in [
        ("10.9.9.9", 1),
        ("10.1.9.9", 2),
        ("10.1.2.3", 3),
        ("::ffff:10.1.2.3", 3),
        ("fd00:0:0:2::1", 4),
        ("fd00:0:0:1::1", 5),
        ("192.168.1.1", 0),
        ("2001:db8::1", 0),
    ] {
        assert_eq!(policy.group(&client(address)), group, "{address}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(100) })]

    /// Against a simple model with a hash map of texts.
    #[test]
    fn the_same_lists_as_a_simple_model(
        entries in proptest::collection::vec((0usize..64, "[ab]{1,2}(\\.[ab]{1,2}){0,3}", any::<bool>()), 0..60),
        asked in proptest::collection::vec("[ab]{1,2}(\\.[ab]{1,2}){0,4}", 20),
    ) {
        let mut model: HashMap<&str, [u64; 2]> = HashMap::new();
        for (list, text, subdomains) in &entries {
            model.entry(text).or_default()[usize::from(*subdomains)] |= 1 << list;
        }
        let entries: Vec<_> = entries.iter().map(|(list, text, below)| (*list, text.as_str(), *below)).collect();
        let (_place, policy) = compile(&entries);
        for text in &asked {
            let mut expected = model.get(text.as_str()).map_or(0, |set| set[0]);
            let mut rest = Some(text.as_str());
            while let Some(domain) = rest {
                expected |= model.get(domain).map_or(0, |set| set[1]);
                rest = domain.split_once('.').map(|(_, parent)| parent);
            }
            prop_assert_eq!(policy.lists(&name(text)).0, expected, "{}", text);
        }
    }
}
