//! Development tasks: `cargo xtask <task>`.
#![forbid(unsafe_code)]

mod bench;
mod elf;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::{env, fs};

use elf::Machine;

const USAGE: &str = "\
Usage: cargo xtask <task>

  check                     format, clippy with -D warnings, tests, cargo deny
  bench <phase>             measure the gate of phase 4 (DNS) or 8 (gateway) in a container
  fuzz <target> <minutes>   fuzz one parser
  package <target>          static release program with its SHA-256 in dist/

Targets: x86_64-unknown-linux-musl, aarch64-unknown-linux-musl
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match words[..] {
        ["check"] => check(),
        ["bench", phase] => bench::bench(&root(), phase),
        ["fuzz", target, minutes] => fuzz(target, minutes),
        ["package", target @ "x86_64-unknown-linux-musl"] => package(target, Machine::X86_64),
        ["package", target @ "aarch64-unknown-linux-musl"] => package(target, Machine::Aarch64),
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Every check that needs no network service, device or special right. Stops at the first failure.
///
/// On Linux with the target of a release: the sandbox of `control` lets it start only its own program, and a
/// program that is not static also needs the loader of the system. The processes that it starts would fail.
fn check() -> Result<(), String> {
    let target = format!("--target={}-unknown-linux-musl", env::consts::ARCH);
    let target = cfg!(target_os = "linux").then_some(&*target);
    for args in [
        &["fmt", "--all", "--check"][..],
        &["clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"],
        &["test", "--workspace", "--locked"],
        &["deny", "--locked", "check"],
    ] {
        let (before, after) = args.split_at(args.iter().position(|arg| *arg == "--").unwrap_or(args.len()));
        let target = target.filter(|_| matches!(args[0], "clippy" | "test"));
        run(cargo().args(before).args(target).args(after))?;
    }
    Ok(())
}

/// Compiler for fuzzing, which needs unstable flags. Nothing that is released is built with it.
const NIGHTLY: &str = "nightly-2026-12-26";

fn fuzz(target: &str, minutes: &str) -> Result<(), String> {
    let known = target.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if !known || !root().join(format!("fuzz/fuzz_targets/{target}.rs")).is_file() {
        return Err(format!("fuzz: there is no target {target:?} in fuzz/fuzz_targets"));
    }
    let seconds =
        minutes.parse::<u32>().ok().filter(|&minutes| minutes > 0).and_then(|minutes| minutes.checked_mul(60));
    let seconds = seconds.ok_or_else(|| format!("fuzz: {minutes:?} is not a number of minutes"))?;
    // Through rustup, because the running cargo belongs to the pinned toolchain.
    run(Command::new("rustup").current_dir(root()).env_remove("RUSTUP_TOOLCHAIN").env_remove("CARGO").args([
        "run",
        NIGHTLY,
        "cargo",
        "fuzz",
        "run",
        target,
        "--",
        // The smallest database with all tables of an import has nine pages of 512 bytes.
        if target == "import" { "-max_len=16384" } else { "-max_len=4096" },
        "-timeout=10",
        &format!("-max_total_time={seconds}"),
    ]))
}

/// Builds the program so that the same sources give the same bytes in every directory.
fn package(target: &str, machine: Machine) -> Result<(), String> {
    let root = root();
    let build = env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), |dir| root.join(dir));
    // Encoded, because a path may contain spaces. Replaces RUSTFLAGS, which would change the result.
    let mut flags = OsString::from("-Ctarget-feature=+crt-static\x1f--remap-path-prefix=");
    flags.push(&root);
    flags.push("=/pacod-gate");
    if let Some(home) = env::var_os("CARGO_HOME").or_else(|| Some(env::home_dir()?.join(".cargo").into())) {
        flags.push("\x1f--remap-path-prefix=");
        flags.push(home);
        flags.push("=/cargo");
    }
    run(cargo()
        .args(["build", "--release", "--locked", "--package", "pacod-gate", "--target", target, "--target-dir"])
        .arg(&build)
        .env("CARGO_ENCODED_RUSTFLAGS", flags))?;

    let program = build.join(target).join("release/pacod-gate");
    let bytes = fs::read(&program).map_err(|error| format!("{}: {error}", program.display()))?;
    elf::check_static(&bytes, machine).map_err(|error| format!("{}: {error}", program.display()))?;
    check_size(bytes.len())?;

    let dist = root.join("dist");
    let name = format!("pacod-gate-{target}");
    fs::create_dir_all(&dist).map_err(|error| format!("{}: {error}", dist.display()))?;
    // Not fs::write: the copy keeps the right to execute.
    fs::copy(&program, dist.join(&name)).map_err(|error| format!("dist/{name}: {error}"))?;
    let line = sha256(&dist, &name)?;
    fs::write(dist.join(format!("{name}.sha256")), &line).map_err(|error| format!("dist/{name}.sha256: {error}"))?;
    println!("dist/{name}: static, {} bytes\n{}", bytes.len(), line.trim_end());
    Ok(())
}

/// Most bytes of the program with all roles, on each architecture; see docs/adr/0032.
const MAX_SIZE: usize = 10_000_000;

fn check_size(bytes: usize) -> Result<(), String> {
    if bytes <= MAX_SIZE {
        Ok(())
    } else {
        Err(format!("the program has {bytes} bytes, and at most {MAX_SIZE} are allowed"))
    }
}

/// A line in the format of `sha256sum`, from the system's own tool: Linux has the first, macOS the second.
fn sha256(directory: &Path, name: &str) -> Result<String, String> {
    for (tool, args) in [("sha256sum", &[][..]), ("shasum", &["-a", "256"])] {
        if let Ok(output) = Command::new(tool).args(args).arg(name).current_dir(directory).output()
            && output.status.success()
        {
            return String::from_utf8(output.stdout).map_err(|error| format!("{tool}: {error}"));
        }
    }
    Err("neither sha256sum nor shasum works".into())
}

fn cargo() -> Command {
    let mut command = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command.current_dir(root());
    command
}

fn run(command: &mut Command) -> Result<(), String> {
    println!("+ {}", command.get_args().map(|arg| arg.to_string_lossy()).collect::<Vec<_>>().join(" "));
    let status = command.status().map_err(|error| format!("cargo: {error}"))?;
    if status.success() { Ok(()) } else { Err(format!("failed with {status}")) }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("xtask is in the repository").to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::{MAX_SIZE, check_size};

    #[test]
    fn the_program_has_a_limit() {
        assert!(check_size(MAX_SIZE).is_ok());
        assert!(check_size(MAX_SIZE + 1).is_err());
    }
}
