//! Rules of CLAUDE.md that can be read from the sources, and wrong use of the tasks.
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
fn bench_refuses_a_phase_without_measurement() {
    for phase in ["1", "9", "../4", ""] {
        let output = Command::new(env!("CARGO_BIN_EXE_xtask")).args(["bench", phase]).output().expect("xtask starts");
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("there is no measurement"), "{phase}");
        assert!(!root().join(format!("bench/results/{phase}.json")).exists(), "bench left a result behind");
    }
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

/// The threats of the plan, section "Security design". The plan itself is not part of the repository.
const THREATS: &[&str] = &[
    "Memory errors",
    "Malformed DNS, DHCP, HTTP or list input",
    "Forged DNS answers",
    "Use as an open resolver or for amplification",
    "Break-in through one process",
    "Theft of the gateway key",
    "Gateway misused as a proxy",
    "Weak checks behind the gateway",
    "Manipulated list",
    "Stolen or guessed login",
    "Unnoticed changes",
    "Supply chain",
    "Privacy",
    "Attack through DHCP",
    "Exhausted address range",
    "Stolen app password",
    "Lost backup file",
    "Internal names visible to guests",
    "Misuse of firewall rights",
    "Attack through an administrator’s browser",
    "Hostile names in log and UI",
    "Disguised requests at the gateway",
    "Control process misused to reach internal systems",
];

/// Work package 0.5: every threat has a row, and the tests in it exist.
#[test]
fn the_threat_model_is_complete() {
    let read = |path: &str| fs::read_to_string(root().join(path)).unwrap_or_else(|error| panic!("{path}: {error}"));
    let model = read("docs/threat-model.md");
    let rows = |text: &str, title: &str| -> Vec<Vec<String>> {
        let part = text.split(&format!("## {title}\n")).nth(1).unwrap_or_else(|| panic!("no part {title}"));
        let lines = part.split("\n## ").next().unwrap_or_default().lines().filter(|line| line.starts_with('|'));
        let cells = |line: &str| line.trim_matches('|').split('|').map(|cell| cell.trim().to_string()).collect();
        lines.skip(2).map(cells).collect()
    };
    let known = rows(&model, "Threats, measures and tests");
    assert!(THREATS.len() > 20);
    for threat in THREATS {
        assert!(known.iter().any(|row| row[0] == *threat), "{threat} is missing");
    }
    // Where the plan is, the list above must be that of the plan.
    if root().join("PLAN.md").exists() {
        let plan = rows(&read("PLAN.md"), "Security design");
        assert_eq!(plan.iter().map(|row| row[0].as_str()).collect::<Vec<_>>(), THREATS);
    }
    let mut count = 0;
    for row in &known {
        assert!(row.len() == 4 && row.iter().all(|cell| !cell.is_empty()), "{row:?}");
        for (path, name) in row[3].split('`').filter_map(|text| text.split_once(".rs: ")) {
            let path = if path.starts_with("xtask") { format!("{path}.rs") } else { format!("crates/{path}.rs") };
            assert!(read(&path).contains(&format!("fn {name}(")), "{path} has no test {name}");
            count += 1;
        }
    }
    assert!(count > 25, "only {count} tests are named");
}

#[test]
fn ci_fuzzes_every_target() {
    let targets = fs::read_dir(root().join("fuzz/fuzz_targets")).expect("the targets are there");
    let mut targets: Vec<String> = targets
        .map(|entry| entry.expect("readable").path().file_stem().expect("a name").to_string_lossy().into_owned())
        .collect();
    targets.sort();
    let workflow = fs::read_to_string(root().join(".github/workflows/fuzz.yml")).expect("the workflow is there");
    let list = workflow.split_once("        target:\n").expect("a list").1.lines();
    let named: Vec<&str> = list.map_while(|line| line.strip_prefix("          - ")).collect();
    assert_eq!(named, targets);
    let manifest = fs::read_to_string(root().join("fuzz/Cargo.toml")).expect("the manifest is there");
    for target in targets {
        assert!(manifest.contains(&format!("name = \"{target}\"")), "{target}");
        // The task accepts its name, and refuses only the time.
        let output = Command::new(env!("CARGO_BIN_EXE_xtask")).args(["fuzz", &target, "0"]).output();
        let output = output.expect("xtask starts");
        assert!(String::from_utf8_lossy(&output.stderr).contains("not a number of minutes"), "{target}");
    }
}

#[test]
fn containers_are_built_with_the_same_compiler() {
    let read = |path: &str| fs::read_to_string(root().join(path)).expect(path);
    let toolchain = read("rust-toolchain.toml");
    let version = toolchain.split("channel = \"").nth(1).and_then(|rest| rest.split('"').next()).expect("a version");
    assert!(read("packaging/container/Dockerfile.program").contains(&format!("RUSTUP_TOOLCHAIN={version} ")));
}
