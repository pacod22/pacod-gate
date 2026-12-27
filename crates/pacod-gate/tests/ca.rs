//! Work package 8.2: the certificate authority of the URL gateway, from the command line.
#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::SystemTime;

use common::{World, text};
use pacod_gate_gateway::{Authority, Signer};

const RULES: &str = "[[url_rule]]\nhost = \"www.example.com\"\npath = \"/tools/*.exe\"\naction = \"block\"\n\
                     [[url_rule]]\nhost = \"||example.net^\"\naction = \"block\"\n";

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("a file").permissions().mode() & 0o777
}

#[test]
fn an_authority_is_made_and_signs_for_the_hosts_with_rules() {
    let world = World::new();
    let place = world.place.join("stick");
    let stick = place.to_str().expect("UTF-8");
    let right = world.file("right", "a passphrase for this test\n");
    let wrong = world.file("wrong", "another passphrase here\n");
    let short = world.file("short", "short\n");

    assert!(!world.run(&["ca", "new", stick, "--passphrase-file", &short]).status.success());
    let done = world.run(&["ca", "new", stick, "--passphrase-file", &right]);
    assert!(done.status.success(), "{}", text(&done));
    assert_eq!(mode(&place.join("root.key")), 0o600);
    let key = fs::read(place.join("root.key")).expect("the key");
    assert!(!key.windows(7).any(|part| part == b"PRIVATE"), "the key can be read without the passphrase");
    let root = fs::read_to_string(place.join("root.pem")).expect("the certificate");
    assert!(root.starts_with("-----BEGIN CERTIFICATE-----") && !root.contains("PRIVATE"));
    // Never in place of another one.
    assert!(!world.run(&["ca", "new", stick, "--passphrase-file", &right]).status.success());
    assert_eq!(fs::read(place.join("root.key")).expect("the key"), key);

    let sign = |passphrase: &str| world.run(&["ca", "sign", stick, "--passphrase-file", passphrase]);
    let done = world.apply(&[], "");
    assert!(done.status.success(), "{}", text(&done));
    let done = sign(&right);
    assert!(!done.status.success() && text(&done).contains("no [[url_rule]]"), "{}", text(&done));
    let done = world.apply(&[], RULES);
    assert!(done.status.success(), "{}", text(&done));
    let done = sign(&wrong);
    assert!(!done.status.success() && text(&done).contains("the passphrase is wrong"), "{}", text(&done));
    let directory = world.store().gateway_directory();
    assert!(!directory.join("authority").exists());

    let done = sign(&right);
    assert!(done.status.success(), "{}", text(&done));
    assert!(text(&done).contains("for example.net, www.example.com"), "{}", text(&done));
    let file = directory.join("authority");
    assert_eq!((mode(&directory), mode(&file)), (0o700, 0o600));
    let first = fs::read(&file).expect("the authority");
    let authority = Authority::read(&first).expect("the authority");
    assert_eq!(authority.root, root);
    let signer = Signer::open(&authority, SystemTime::now()).expect("a signer");
    assert!(signer.key("a.example.net", SystemTime::now()).is_ok());
    assert!(signer.key("example.com", SystemTime::now()).is_err());

    // Again: another key, and nothing else is left behind.
    assert!(sign(&right).status.success());
    assert_ne!(fs::read(&file).expect("the authority"), first);
    assert_eq!(fs::read_dir(&directory).expect("a directory").count(), 1);
    // A backup does not contain it.
    let backup = world.place.join("backup");
    let done = world.run(&["backup", backup.to_str().expect("UTF-8"), "--passphrase-file", &right]);
    assert!(done.status.success() && text(&done).contains("private keys"), "{}", text(&done));
    assert!(!text(&world.run(&["debug-report"])).contains("PRIVATE"));
}
