//! Compiles list files and measures the lookup:
//! `cargo run --release -p pacod-gate-policy --example measure <new policy file> <list>...`
//!
//! With `COMPILE_ONLY=1` it stops after compiling, to measure the memory of that alone.
//! `REGEX=<file>` adds regular expressions, one in each line.
#![forbid(unsafe_code)]

use std::fs::File;
use std::hint::black_box;
use std::io::BufReader;
use std::path::Path;
use std::time::Instant;

use pacod_gate_policy::{Action, BlockAnswer, Compiler, Group, Policy, Rule, Types};
use pacod_gate_wire::Name;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (target, lists) = args.split_first().ok_or("a new policy file and lists are needed")?;
    let start = Instant::now();
    let mut compiler =
        Compiler::new(Group { allow: 0, block: u64::MAX, default: Action::Allow, answer: BlockAnswer::Null });
    for (number, list) in lists.iter().enumerate() {
        pacod_gate_lists::parse(BufReader::new(File::open(list)?), 1 << 30, |entry| {
            compiler.add(number, &entry.name, entry.subdomains);
        })?;
    }
    if let Some(patterns) = std::env::var_os("REGEX") {
        let rule = Rule { groups: [1, 0, 0, 0], action: Action::Block, answer: None };
        for pattern in std::fs::read_to_string(patterns)?.lines() {
            compiler.add_regex(pattern, Types::all(), false, rule);
        }
    }
    compiler.write(Path::new(target))?;
    println!("compiled in {:?}, {} bytes", start.elapsed(), std::fs::metadata(target)?.len());

    if std::env::var_os("COMPILE_ONLY").is_some() {
        return Ok(());
    }

    let (mut listed, mut count) = (Vec::new(), 0u32);
    pacod_gate_lists::parse(BufReader::new(File::open(&lists[0])?), 1 << 30, |entry| {
        count += 1;
        if count.is_multiple_of(9) && listed.len() < 90_000 {
            listed.push(entry.name);
        }
    })?;
    let start = Instant::now();
    let policy = Policy::open(Path::new(target))?;
    println!("opened in {:?}, {} names", start.elapsed(), policy.names());

    let unlisted: Vec<Name> =
        (0..100_000).filter_map(|n| Name::from_text(&format!("host{n}.new{}.invalid", n % 977)).ok()).collect();
    for (what, names, expected) in [("listed", &listed, true), ("unlisted", &unlisted, false)] {
        let wrong = names.iter().filter(|name| (policy.decide(0, name, 1).action == Action::Block) != expected).count();
        let start = Instant::now();
        for _ in 0..10 {
            for name in names {
                black_box(policy.decide(0, name, 1));
            }
        }
        let each = start.elapsed().as_nanos() / (names.len() as u128 * 10);
        println!("{what}: {} names, {wrong} wrong, {each} ns each", names.len());
    }
    Ok(())
}
