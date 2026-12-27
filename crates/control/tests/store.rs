//! Versions are stored, activated and taken back; nothing wrong ever becomes active.
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_control::{Error, KEPT, Store};
use pacod_gate_policy::Policy;
use pacod_gate_wire::Name;

struct Place(PathBuf);

impl Place {
    fn new() -> Place {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("pacod-gate-store-{}-{number}", std::process::id()));
        fs::create_dir(&path).expect("a new directory");
        Place(path)
    }

    fn store(&self) -> Store {
        Store::new(&self.0)
    }

    /// The names of all files and directories in the store.
    fn versions(&self) -> Vec<String> {
        let entries = fs::read_dir(self.0.join("versions")).expect("readable").flatten();
        let mut names: Vec<_> = entries.map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A configuration that blocks one name.
fn config(name: &str) -> String {
    format!("[[upstream]]\nurl = \"udp://192.0.2.53\"\n[[rule]]\nmatch = \"{name}\"\naction = \"block\"\n")
}

fn blocks(store: &Store, name: &str) -> bool {
    let policy = Policy::open(&store.current().join("policy")).expect("sound");
    policy.decide(0, &Name::from_text(name).expect("valid"), 1).action == pacod_gate_policy::Action::Block
}

#[test]
fn versions_come_and_go() {
    let place = Place::new();
    let store = place.store();
    assert!(matches!(store.rollback(), Err(Error::NoVersion)));
    assert_eq!(store.apply(&config("one.example")).expect("applied").version, 1);
    assert!(matches!(store.rollback(), Err(Error::NoVersion)));
    assert_eq!(store.apply(&config("two.example")).expect("applied").version, 2);
    assert!(blocks(&store, "two.example") && !blocks(&store, "one.example"));
    assert_eq!(store.rollback().expect("possible"), 1);
    assert!(blocks(&store, "one.example"));
    assert_eq!(store.load().expect("sound").0.rule[0].matches, "one.example");
    // After a rollback, a new version gets a new number.
    assert_eq!(store.apply(&config("three.example")).expect("applied").version, 3);
    for number in 4..12 {
        store.apply(&config(&format!("n{number}.example"))).expect("applied");
    }
    assert_eq!(place.versions().len(), KEPT);
    assert_eq!(store.rollback().expect("possible"), 10);
}

#[test]
fn a_faulty_file_never_becomes_active() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("good.example")).expect("applied");
    let contradiction = config("a.example") + "[[rule]]\nmatch = \"a.example\"\naction = \"allow\"\n";
    let missing = config("a.example") + "[[list]]\nname = \"x\"\nurl = \"https://x.example\"\naction = \"block\"\n";
    for (text, expected) in [
        ("x = ", "line 1"),
        (&config("a..example"), "rule 1"),
        (&config("/(/"), "rule 1"),
        (&contradiction, "rule 1: it says the opposite of rule 2"),
        (&(config("a.example") + "password = \"x\""), "line 6"),
        (&missing, "list x: it is not loaded yet"),
    ] {
        let error = store.apply(text).expect_err("refused").to_string();
        assert!(error.contains(expected), "{error}");
        assert_eq!(store.active().expect("readable"), Some(1));
    }
    assert!(blocks(&store, "good.example"));
    assert_eq!(place.versions(), ["00000001"], "nothing is left behind");
    assert_eq!(store.check(&missing).expect("only a warning").warnings.len(), 2);
    assert_eq!(place.versions(), ["00000001"], "a check stores nothing");
}

#[test]
fn lists_go_into_the_policy() {
    let place = Place::new();
    let store = place.store();
    fs::create_dir(place.0.join("lists")).expect("created");
    fs::write(store.list("ads"), "||ads.example^\n").expect("written");
    let text = config("x.example")
        + "[[list]]\nname = \"ads\"\nurl = \"https://x.example\"\naction = \"block\"\n[[group]]\nname = \"default\"\nlists = [\"ads\"]\n";
    assert_eq!(store.apply(&text).expect("applied").checked.names, 2);
    assert!(blocks(&store, "a.ads.example"));
}

/// The state after a power failure at each step, and damage on the disk.
#[test]
fn an_interrupted_change_does_no_harm() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("one.example")).expect("applied");
    store.apply(&config("two.example")).expect("applied");
    // Stopped while a version was written, and before the link was replaced.
    fs::create_dir(place.0.join("versions/.new-0123")).expect("created");
    fs::write(place.0.join("versions/.new-0123/policy"), "half").expect("written");
    std::os::unix::fs::symlink("versions/00000009", place.0.join("current.new")).expect("linked");
    assert!(blocks(&store, "two.example"));
    assert_eq!(store.apply(&config("three.example")).expect("applied").version, 3);
    assert_eq!(place.versions(), ["00000001", "00000002", "00000003"]);
    // A damaged version is passed over.
    fs::write(place.0.join("versions/00000002/policy"), "damaged").expect("written");
    assert_eq!(store.rollback().expect("possible"), 1);
}

#[test]
fn only_one_change_at_a_time() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("one.example")).expect("applied");
    let lock = fs::File::create(place.0.join("lock")).expect("opened");
    lock.lock().expect("locked");
    assert!(matches!(store.apply(&config("two.example")), Err(Error::Busy)));
    assert!(matches!(store.rollback(), Err(Error::Busy)));
    lock.unlock().expect("unlocked");
    store.apply(&config("two.example")).expect("applied");
}
