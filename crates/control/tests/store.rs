//! Versions are stored, activated and taken back; nothing wrong ever becomes active.
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_control::{Access, Actor, Error, KEPT, Store};
use pacod_gate_policy::Policy;
use pacod_gate_wire::Name;

const BY: Actor = Actor::Local { uid: 0 };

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
    assert!(matches!(store.rollback(&BY), Err(Error::NoVersion)));
    assert_eq!(store.apply(&config("one.example"), &BY).expect("applied").version, 1);
    assert!(matches!(store.rollback(&BY), Err(Error::NoVersion)));
    assert_eq!(store.apply(&config("two.example"), &BY).expect("applied").version, 2);
    assert!(blocks(&store, "two.example") && !blocks(&store, "one.example"));
    assert_eq!(store.rollback(&BY).expect("possible").version, 1);
    assert!(blocks(&store, "one.example"));
    assert_eq!(store.load().expect("sound").0.rule[0].matches, "one.example");
    // After a rollback, a new version gets a new number.
    assert_eq!(store.apply(&config("three.example"), &BY).expect("applied").version, 3);
    for number in 4..12 {
        store.apply(&config(&format!("n{number}.example")), &BY).expect("applied");
    }
    assert_eq!(place.versions().len(), KEPT);
    assert_eq!(store.rollback(&BY).expect("possible").version, 10);
}

#[test]
fn a_faulty_file_never_becomes_active() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("good.example"), &BY).expect("applied");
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
        let error = store.apply(text, &BY).expect_err("refused").to_string();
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
    assert_eq!(store.apply(&text, &BY).expect("applied").checked.names, 2);
    assert!(blocks(&store, "a.ads.example"));
}

/// The state after a power failure at each step, and damage on the disk.
#[test]
fn an_interrupted_change_does_no_harm() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("one.example"), &BY).expect("applied");
    store.apply(&config("two.example"), &BY).expect("applied");
    // Stopped while a version was written, and before the link was replaced.
    fs::create_dir(place.0.join("versions/.new-0123")).expect("created");
    fs::write(place.0.join("versions/.new-0123/policy"), "half").expect("written");
    std::os::unix::fs::symlink("versions/00000009", place.0.join("current.new")).expect("linked");
    assert!(blocks(&store, "two.example"));
    assert_eq!(store.apply(&config("three.example"), &BY).expect("applied").version, 3);
    assert_eq!(place.versions(), ["00000001", "00000002", "00000003"]);
    // A damaged version is passed over.
    fs::write(place.0.join("versions/00000002/policy"), "damaged").expect("written");
    assert_eq!(store.rollback(&BY).expect("possible").version, 1);
}

#[test]
fn only_one_change_at_a_time() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("one.example"), &BY).expect("applied");
    let lock = fs::File::create(place.0.join("lock")).expect("opened");
    lock.lock().expect("locked");
    assert!(matches!(store.apply(&config("two.example"), &BY), Err(Error::Busy)));
    assert!(matches!(store.rollback(&BY), Err(Error::Busy)));
    lock.unlock().expect("unlocked");
    store.apply(&config("two.example"), &BY).expect("applied");
}

/// Something that listens in place of the DNS process, and what it was asked.
fn fake_dns(store: &Store, reply: &'static str) -> std::sync::mpsc::Receiver<String> {
    use std::io::{BufRead, BufReader, Write};
    let listener = pacod_gate_control::listen(&store.dns_socket(), Access::Group).expect("a socket");
    let (sender, asked) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("a connection");
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).expect("a line");
            stream.write_all(reply.as_bytes()).expect("sent");
            sender.send(line.trim().to_string()).expect("the test is running");
        }
    });
    asked
}

/// PLAN.md: a rejected file leaves the current one active.
#[test]
fn a_version_that_dns_refuses_never_becomes_active() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("one.example"), &BY).expect("applied");
    store.apply(&config("two.example"), &BY).expect("applied");
    let asked = fake_dns(&store, "{\"Err\":\"too tired\"}");
    let error = store.apply(&config("three.example"), &BY).expect_err("refused").to_string();
    assert_eq!(error, "the DNS process has refused: too tired; nothing was changed");
    assert_eq!(asked.recv().expect("asked"), "{\"command\":\"activate\",\"version\":3}");
    assert_eq!((store.active().expect("readable"), store.versions().expect("readable")), (Some(2), vec![1, 2]));
    assert!(store.rollback(&BY).is_err());
    assert_eq!(store.active().expect("readable"), Some(2));
    assert_eq!(asked.recv().expect("asked"), "{\"command\":\"activate\",\"version\":1}");
}

/// Without an answer, nobody knows whether the version is in use: it must not disappear.
#[test]
fn a_version_stays_if_dns_does_not_answer_properly() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("one.example"), &BY).expect("applied");
    let _asked = fake_dns(&store, "");
    assert!(matches!(store.apply(&config("two.example"), &BY), Err(Error::Dns(_))));
    assert_eq!((store.active().expect("readable"), store.versions().expect("readable")), (Some(1), vec![1, 2]));
}

#[test]
fn a_link_that_cannot_be_replaced_brings_the_old_version_back() {
    let place = Place::new();
    let store = place.store();
    store.apply(&config("one.example"), &BY).expect("applied");
    let asked = fake_dns(&store, "{\"Ok\":{\"restart\":[]}}");
    // Something in the way that is no file.
    fs::create_dir(place.0.join("current.new")).expect("created");
    assert!(matches!(store.apply(&config("two.example"), &BY), Err(Error::Io(..))));
    assert_eq!(store.active().expect("readable"), Some(1));
    for version in [2, 1] {
        let line = asked.recv().expect("asked");
        assert_eq!(line, format!("{{\"command\":\"activate\",\"version\":{version}}}"));
    }
}
