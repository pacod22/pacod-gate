//! What the cache keeps, forgets and never mixes up.
#![forbid(unsafe_code)]

use pacod_gate_resolver::cache::{Cache, Hit, Key};
use pacod_gate_sys::counting::{Counting, allocations};
use pacod_gate_wire::Name;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const SIZE: usize = 4 << 20;

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

fn key(name: &Name) -> Key<'_> {
    Key { name, qtype: 1, qclass: 1, dnssec_ok: false, checking_disabled: false, source: 0 }
}

fn get(cache: &Cache, key: &Key, now: u32) -> Option<(Hit, Vec<u8>)> {
    let mut out = vec![0; 4096];
    let hit = cache.get(key, now, &mut out)?;
    out.truncate(hit.length);
    Some((hit, out))
}

#[test]
fn an_answer_ages_ends_and_disappears() {
    let cache = Cache::new(SIZE, 100);
    let name = name("a.example");
    cache.put(&key(&name), 1000, 60, b"answer");
    let hit = |age, stale| Some((Hit { length: 6, age, stale }, b"answer".to_vec()));
    assert_eq!(get(&cache, &key(&name), 1000), hit(0, false));
    assert_eq!(get(&cache, &key(&name), 1059), hit(59, false));
    assert_eq!(get(&cache, &key(&name), 1060), hit(60, true));
    assert_eq!(get(&cache, &key(&name), 1160), hit(160, true));
    assert_eq!(get(&cache, &key(&name), 1161), None);
}

#[test]
fn every_part_of_the_key_counts() {
    let cache = Cache::new(SIZE, 0);
    let (a, b) = (name("a.example"), name("b.example"));
    cache.put(&key(&a), 0, 60, b"answer");
    for other in [
        key(&b),
        Key { qtype: 28, ..key(&a) },
        Key { qclass: 3, ..key(&a) },
        Key { dnssec_ok: true, ..key(&a) },
        Key { checking_disabled: true, ..key(&a) },
        Key { source: 1, ..key(&a) },
    ] {
        assert_eq!(get(&cache, &other, 0), None, "{other:?}");
    }
}

#[test]
fn a_new_answer_replaces_the_old_one() {
    let cache = Cache::new(SIZE, 0);
    let name = name("a.example");
    cache.put(&key(&name), 0, 60, b"old");
    cache.put(&key(&name), 10, 60, b"newer");
    assert_eq!(get(&cache, &key(&name), 10).expect("stored").1, b"newer");
    cache.clear();
    assert_eq!(get(&cache, &key(&name), 10), None);
}

#[test]
fn a_buffer_that_is_too_small_and_a_huge_answer_do_no_harm() {
    let cache = Cache::new(SIZE, 0);
    let name = name("a.example");
    cache.put(&key(&name), 0, 60, b"answer");
    assert_eq!(cache.get(&key(&name), 0, &mut [0; 5]), None);
    cache.put(&key(&name), 0, 60, &[1; 4097]);
    assert_eq!(get(&cache, &key(&name), 0).expect("the old one").1, b"answer");
}

/// A flood of new names overwrites old entries, never mixes them up, and spares a name in use.
#[test]
fn a_flood_gives_no_wrong_answer_and_spares_a_name_in_use() {
    let cache = Cache::new(SIZE, 0);
    let popular = name("popular.example");
    cache.put(&key(&popular), 0, 60, b"popular");
    let content = |number: u32| format!("answer {number} {}", "x".repeat(number as usize % 300)).into_bytes();
    for number in 0..200_000u32 {
        let new = name(&format!("n{number}.example"));
        cache.put(&key(&new), 0, 60, &content(number));
        assert_eq!(get(&cache, &key(&new), 0).expect("just stored").1, content(number));
        if number % 500 == 0 {
            assert!(get(&cache, &key(&popular), 0).is_some(), "lost after {number}");
        }
    }
    let kept = (0..200_000u32)
        .filter(|&number| {
            let old = name(&format!("n{number}.example"));
            get(&cache, &key(&old), 0).is_some_and(|(_, answer)| {
                assert_eq!(answer, content(number));
                true
            })
        })
        .count();
    assert!((5_000..50_000).contains(&kept), "{kept} answers kept");
}

#[test]
fn nothing_is_allocated_after_the_start() {
    let cache = Cache::new(SIZE, 0);
    let names: Vec<Name> = (0..50_000).map(|number| name(&format!("n{number}.example"))).collect();
    let mut out = [0; 4096];
    assert!(allocations(|| drop(vec![1])) > 0, "the counter works");
    let count = allocations(|| {
        for name in &names {
            assert_eq!(cache.get(&key(name), 0, &mut out), None);
            cache.put(&key(name), 0, 60, &[7; 100]);
            assert!(cache.get(&key(name), 0, &mut out).is_some());
        }
    });
    assert_eq!(count, 0);
    assert!(cache.bytes() <= SIZE, "{} bytes", cache.bytes());
}

/// Work package 1.4. In a debug build it takes minutes: `cargo test --release -- --ignored`.
#[test]
#[ignore = "10 million names, needs a release build"]
fn ten_million_names_stay_within_the_limit() {
    let cache = Cache::new(SIZE, 0);
    let count = allocations(|| {
        let mut wire = *b"\x080000000a\x07example\0";
        for number in 0..10_000_000u32 {
            for (digit, place) in wire[1..9].iter_mut().rev().zip(0..) {
                *digit = b"0123456789abcdef"[(number >> (place * 4) & 15) as usize];
            }
            let name = Name::parse(&wire, 0).expect("a valid name").0;
            cache.put(&key(&name), 0, 60, &[7; 100]);
        }
    });
    assert_eq!(count, 0);
    assert!(cache.bytes() <= SIZE, "{} bytes", cache.bytes());
}
