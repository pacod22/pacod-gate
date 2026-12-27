//! Names go into a file and are found again; damaged files are refused.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_policy::{Compiler, Error, Lists, Policy};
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

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

fn compile(entries: &[(usize, &str, bool)]) -> (Place, Policy) {
    let place = Place::new();
    let mut compiler = Compiler::new();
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
    assert_eq!(Compiler::new().write(&place.0).expect_err("exists").kind(), std::io::ErrorKind::AlreadyExists);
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
    other[8] = 2;
    assert!(matches!(open(&other), Err(Error::Version(2))));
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
