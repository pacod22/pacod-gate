//! Rules of CLAUDE.md that can be read from the sources, and the tasks that do not exist yet.
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask is in the repository").to_path_buf()
}

fn packages() -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(root().join("crates"))
        .expect("crates/")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect();
    found.push(root().join("xtask"));
    found
}

#[test]
fn the_layout_has_the_crates_of_the_plan() {
    let mut names: Vec<String> =
        packages().iter().map(|path| path.file_name().expect("name").to_string_lossy().into_owned()).collect();
    names.sort();
    let mut expected = [
        "sys",
        "wire",
        "policy",
        "lists",
        "resolver",
        "qlog",
        "config",
        "urlmatch",
        "dns",
        "dhcp",
        "gateway",
        "control",
        "pacod-gate",
        // Not in the plan: docs/adr/0009.
        "commands",
        "xtask",
    ];
    expected.sort_unstable();
    assert_eq!(names, expected);
}

#[test]
fn only_sys_may_contain_unsafe() {
    for package in packages() {
        let roots = ["src/lib.rs", "src/main.rs"].map(|file| package.join(file));
        let mut seen = 0;
        for file in roots.iter().filter(|file| file.is_file()) {
            seen += 1;
            let forbids =
                fs::read_to_string(file).expect("source").lines().any(|line| line.trim() == "#![forbid(unsafe_code)]");
            assert_eq!(forbids, !package.ends_with("crates/sys"), "{}", file.display());
        }
        assert!(seen > 0, "{} has no crate root", package.display());
    }
}

#[test]
fn nothing_can_be_published() {
    let workspace = fs::read_to_string(root().join("Cargo.toml")).expect("Cargo.toml");
    assert!(workspace.lines().any(|line| line == "publish = false"));
    for package in packages() {
        let manifest = fs::read_to_string(package.join("Cargo.toml")).expect("Cargo.toml");
        assert!(manifest.lines().any(|line| line == "publish.workspace = true"), "{}", package.display());
    }
}

/// A task that measures nothing must not look like a passed gate.
#[test]
fn bench_fails_until_it_exists() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask")).args(["bench", "1"]).output().expect("xtask starts");
    assert_eq!(output.status.code(), Some(1));
    let message = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(message.contains("available from work package 0.2"), "{message}");
    assert!(!root().join("bench/results").exists(), "bench left a result behind");
}

#[test]
fn fuzz_refuses_an_unknown_target_and_no_time() {
    for args in [["fuzz", "nothing", "1"], ["fuzz", "../wire", "1"], ["fuzz", "wire", "0"], ["fuzz", "wire", "x"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask")).args(args).output().expect("xtask starts");
        assert_eq!(output.status.code(), Some(1), "{args:?}");
    }
}

#[test]
fn an_unknown_task_or_target_is_wrong_usage() {
    for args in [&[][..], &["chekc"], &["package"], &["package", "riscv64gc-unknown-linux-musl"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask")).args(args).output().expect("xtask starts");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}
