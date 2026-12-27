//! `pacod-gate import`, as somebody uses it who comes from another program.
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Our own small database with the tables of Pi-hole 6.
const DATABASE: &[u8] = include_bytes!("../../config/src/import/fixtures/pihole.db");
const ADGUARD: &str =
    "dns:\n  upstream_dns:\n    - 192.0.2.53\nuser_rules:\n  - '||ads.example^'\nschema_version: 35\n";

struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Self {
        let place = std::env::temp_dir().join(format!("pg-import-{name}-{}", std::process::id()));
        fs::create_dir(&place).expect("a new directory");
        Self(place)
    }

    fn write(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().expect("has one")).expect("created");
        fs::write(&path, content).expect("written");
        path
    }

    fn run(&self, words: &[&str], path: &Path) -> Output {
        let mut program = Command::new(env!("CARGO_BIN_EXE_pacod-gate"));
        program.args(words).arg(path).arg("--state").arg(self.0.join("state")).output().expect("the program starts")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn texts(output: &Output) -> (&str, &str) {
    (str::from_utf8(&output.stdout).expect("UTF-8"), str::from_utf8(&output.stderr).expect("UTF-8"))
}

#[test]
fn an_import_gives_a_configuration_that_can_be_applied_and_a_second_one_adds_to_it() {
    let place = Place::new("both");
    let file = place.write("AdGuardHome.yaml", ADGUARD.as_bytes());
    let output = place.run(&["import", "adguard"], &file);
    let (text, report) = texts(&output);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert!(report.starts_with("taken over: ") && report.contains("Nothing is active yet"), "{report}");
    assert!(!place.0.join("state/active").exists());
    let config = place.write("new.toml", text.as_bytes());
    let applied = place.run(&["apply"], &config);
    assert!(texts(&applied).0.starts_with("version 1 is active: 1 names"), "{applied:?}");

    let export = place.0.join("export");
    place.write("export/etc/pihole/pihole.toml", b"[dns]\n  upstreams = [\"192.0.2.53\"] ### CHANGED, default = []\n");
    let missing = place.run(&["import", "pihole"], &export);
    assert_eq!(missing.status.code(), Some(1));
    assert!(texts(&missing).1.contains("pihole.toml or gravity.db is missing"), "{missing:?}");

    place.write("export/etc/pihole/gravity.db", DATABASE);
    let output = place.run(&["import", "pihole"], &export);
    let (text, report) = texts(&output);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert!(report.contains("\nnot taken over ("), "{report}");
    // A line break in the name of a rule there makes no new line here.
    assert!(!report.contains("\n[[rule]]"), "{report}");
    assert!(text.contains("||ads.example^") && text.contains("both.example"), "{text}");
    let config = place.write("more.toml", text.as_bytes());
    let checked = place.run(&["check"], &config);
    assert_eq!(checked.status.code(), Some(0), "{checked:?}");
}

#[test]
fn what_cannot_be_read_gives_an_error_and_no_configuration() {
    let place = Place::new("wrong");
    let file = place.write("export.zip", b"PK\x03\x04");
    let large = place.write("large.yaml", &vec![b'#'; (8 << 20) + 1]);
    let binary = place.write("binary.yaml", &[0xff, 0xfe]);
    for (from, path, expected) in [
        ("pihole", &file, "unpack the export"),
        ("adguard", &place.0.join("none"), "there is no such file"),
        ("adguard", &large, "larger than 8 MB"),
        ("adguard", &binary, "no text in UTF-8"),
    ] {
        let output = place.run(&["import", from], path);
        assert_eq!(output.status.code(), Some(1), "{path:?}");
        assert!(texts(&output).0.is_empty() && texts(&output).1.contains(expected), "{output:?}");
    }
}
