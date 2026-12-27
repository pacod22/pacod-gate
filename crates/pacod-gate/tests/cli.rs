//! The command line of the program, as a user sees it.
#![forbid(unsafe_code)]

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pacod-gate")).args(args).output().expect("the program starts")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("UTF-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("UTF-8")
}

#[test]
fn version_names_program_and_version() {
    let output = run(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout(&output), format!("pacod-gate {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn help_lists_every_role() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    for role in ["dns", "control", "dhcp", "gateway"] {
        assert!(stdout(&output).contains(&format!("\n  {role} ")), "{role} is missing");
    }
}

#[test]
fn a_role_without_implementation_fails_and_says_so() {
    for role in ["control", "dhcp", "gateway"] {
        let output = run(&[role]);
        assert_eq!(output.status.code(), Some(1), "{role}");
        assert!(stderr(&output).contains(&format!("{role}: not implemented yet")), "{role}");
        assert!(stdout(&output).is_empty(), "{role}");
    }
}

#[test]
fn wrong_usage_exits_with_2() {
    for args in [
        &[][..],
        &["dnss"],
        &["dns", "extra"],
        &["dns"],
        &["dns", "--listen"],
        &["dns", "--listen", "x", "--upstream", "1.1.1.1:53"],
        &["dns", "--listen", "127.0.0.1:0"],
        &["--version", "extra"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(stderr(&output).contains("Usage: pacod-gate"), "{args:?}");
    }
}
