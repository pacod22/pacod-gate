//! Rules with regular expressions. The examples are those of Pi-hole's documentation.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_policy::{Action, BlockAnswer, Cause, CompileError, Compiler, Group, Policy, Rule, Types};
use pacod_gate_wire::Name;

const GROUP: Group = Group { allow: 1, block: 2, default: Action::Allow, answer: BlockAnswer::Null };
const BLOCK: Rule = Rule { groups: [1, 0, 0, 0], action: Action::Block, answer: None };
const ALLOW: Rule = Rule { action: Action::Allow, ..BLOCK };
const A: u16 = 1;
const PTR: u16 = 12;
const AAAA: u16 = 28;
const ANY: u16 = 255;

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

fn compile(fill: impl FnOnce(&mut Compiler)) -> Result<Policy, CompileError> {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let path: PathBuf = std::env::temp_dir().join(format!("pacod-gate-regex-{}-{number}", std::process::id()));
    let mut compiler = Compiler::new(GROUP);
    fill(&mut compiler);
    compiler.write(&path)?;
    let policy = Policy::open(&path).expect("sound");
    std::fs::remove_file(&path).expect("removed");
    Ok(policy)
}

fn only(listed: &[u16]) -> Types {
    Types { listed: listed.to_vec(), except: false }
}

fn all_but(listed: &[u16]) -> Types {
    Types { listed: listed.to_vec(), except: true }
}

fn blocks(pattern: &str, types: Types, invert: bool, text: &str, qtype: u16) -> bool {
    let policy = compile(|compiler| {
        compiler.add_regex(pattern, types, invert, BLOCK);
    });
    policy.expect("a valid expression").decide(0, &name(text), qtype).action == Action::Block
}

#[test]
fn query_types() {
    assert!(blocks("abc", only(&[AAAA]), false, "abc", AAAA));
    assert!(!blocks("abc", only(&[AAAA]), false, "abc", A));
    assert!(blocks(".*", only(&[A, AAAA]), false, "x.example", AAAA));
    assert!(!blocks(".*", only(&[A, AAAA]), false, "x.example", PTR));
    assert!(!blocks(".*", all_but(&[A]), false, "x.example", A));
    assert!(blocks(".*", all_but(&[A]), false, "x.example", AAAA));
    assert!(!blocks(".*", all_but(&[A, AAAA]), false, "x.example", AAAA));
    assert!(blocks(".*", only(&[ANY]), false, "x.example", ANY));
}

#[test]
fn inversion_is_independent_of_the_type() {
    assert!(!blocks("^abc$", Types::all(), true, "abc", A));
    assert!(blocks("^abc$", Types::all(), true, "abcd", A));
    assert!(!blocks("^abc$", only(&[AAAA]), true, "abc", AAAA));
    assert!(blocks("^abc$", only(&[AAAA]), true, "other", AAAA));
    assert!(!blocks("^abc$", only(&[AAAA]), true, "other", A));
}

#[test]
fn syntax() {
    let matches = |pattern, text| blocks(pattern, Types::all(), false, text, A);
    assert!(matches(r"(^|\.)doubleclick\.(?#TODO: more than just .net)net$", "doubleclick.net"));
    assert!(matches(r"(^|\.)doubleclick\.net$", "ad.DoubleClick.net"));
    assert!(!matches(r"(^|\.)doubleclick\.net$", "mydoubleclick.net"));
    assert!(matches(r"^ads?[0-9]*\.", "ad12.example.com"));
    assert!(!matches(r"^ads?[0-9]*\.", "bad12.example.com"));
    assert!(matches("^[[:alpha:]]+[[:digit:]]{2}$", "abc12"));
    assert!(!matches("^[[:alpha:]]+[[:digit:]]{2}$", "abc1"));
    assert!(matches("^[]a]b$", "ab") && matches("^[^]a]b$", "cb") && !matches("^[^]a]b$", "ab"));
    assert!(matches("(?#(?#a)b", "b"));
}

#[test]
fn answers_of_single_rules() {
    let own = BlockAnswer::Address([1, 2, 3, 4].into(), "fe80::1234".parse().expect("an address"));
    for answer in [BlockAnswer::NoData, BlockAnswer::NxDomain, BlockAnswer::Refused, BlockAnswer::Drop, own] {
        let policy = compile(|compiler| {
            compiler.add_regex("myregex", Types::all(), false, Rule { answer: Some(answer), ..BLOCK });
        });
        assert_eq!(policy.expect("valid").decide(0, &name("a.myregex"), A).answer, answer);
    }
}

#[test]
fn what_is_not_supported_is_refused_with_the_reason() {
    for (pattern, reason) in [
        ("foobar{~1}", "approximate"),
        ("^a{+1-1}$", "approximate"),
        ("(ab){#2}", "approximate"),
        (r"(1234|4321)\.(foo)--\1", "back-reference"),
        ("(abc", "unclosed"),
        ("a(?#b", "comment"),
        ("a\\", "backslash"),
        ("((a{100}){100}){100}", "limit"),
    ] {
        let error = compile(|compiler| {
            compiler.add_rule(&name("a.example"), false, ALLOW);
            compiler.add_regex("fine", Types::all(), false, BLOCK);
            compiler.add_regex(pattern, Types::all(), false, BLOCK);
        });
        let Err(CompileError::Regex(2, message)) = error else { panic!("{pattern}: {error:?}") };
        assert!(message.contains(reason), "{pattern}: {message}");
    }
}

/// The place of expressions in the order: own allow, own block, lists.
#[test]
fn the_order_with_expressions() {
    let policy = compile(|compiler| {
        for list in ["shop.example", "news.example", "bad.example"] {
            compiler.add(1, &name(list), true);
        }
        compiler.add(0, &name("good.example"), true);
        compiler.add_rule(&name("ads.shop.example"), false, BLOCK);
        compiler.add_regex(r"shop\.example$", Types::all(), false, ALLOW);
        compiler.add_regex(r"^ads\.", Types::all(), false, BLOCK);
        compiler.add_rule(&name("ads.news.example"), false, ALLOW);
        compiler.add_regex("only-group-one", Types::all(), false, Rule { groups: [2, 0, 0, 0], ..BLOCK });
        compiler.add_group(GROUP).expect("room");
    })
    .expect("valid");
    let decide = |text: &str| {
        let decision = policy.decide(0, &name(text), A);
        (decision.action, decision.cause)
    };
    assert_eq!(decide("shop.example"), (Action::Allow, Cause::Rule(1)), "over the list");
    assert_eq!(decide("ads.shop.example"), (Action::Allow, Cause::Rule(1)), "over an own block rule");
    assert_eq!(decide("ads.news.example"), (Action::Allow, Cause::Rule(3)), "over a blocking expression");
    assert_eq!(decide("ads.good.example"), (Action::Block, Cause::Rule(2)), "over an allowing list");
    assert_eq!(decide("bad.example"), (Action::Block, Cause::List(1)));
    assert_eq!(decide("only-group-one.example"), (Action::Allow, Cause::Default));
    assert_eq!(policy.decide(1, &name("only-group-one.example"), A).cause, Cause::Rule(4));
}

/// An automaton with all states computed in advance needs more than 3 MB and minutes for these.
#[test]
fn many_expressions_keep_their_numbers() {
    let patterns: Vec<String> = (0..300).map(|n| format!("(^|[.-])track{n}x[a-z0-9-]*\\.(com|net|org)$")).collect();
    let policy = compile(|compiler| {
        for pattern in &patterns {
            compiler.add_regex(pattern, Types::all(), false, BLOCK);
        }
    })
    .expect("valid");
    for number in [0u32, 1, 63, 64, 149, 150, 299] {
        let decision = policy.decide(0, &name(&format!("www.track{number}xy.net")), A);
        assert_eq!(decision.cause, Cause::Rule(number));
    }
    assert_eq!(policy.decide(0, &name("www.track300x.example"), A).action, Action::Allow);
}

/// More threads than blocks of states, with new names all the time.
#[test]
fn threads_do_not_disturb_each_other() {
    let policy = compile(|compiler| {
        compiler.add_regex(r"^a[0-9]*7\.", Types::all(), false, BLOCK);
        compiler.add_regex(r"^b.*x", Types::all(), false, BLOCK);
    })
    .expect("valid");
    std::thread::scope(|scope| {
        for _ in 0..12 {
            scope.spawn(|| {
                for number in 0..3000u32 {
                    let decision = policy.decide(0, &name(&format!("a{number}.example")), A);
                    assert_eq!(decision.action == Action::Block, number % 10 == 7, "{number}");
                }
            });
        }
    });
}
