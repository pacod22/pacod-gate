//! The program `pacod-gate`: every process of the gateway and its command line in one file.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use pacod_gate_dns::{Server, Settings};
use pacod_gate_policy::Policy;

const USAGE: &str = "\
Usage: pacod-gate <role> [options]

Roles, each a process of its own:
  dns      DNS server: match, cache, forward
  control  lists, configuration, API and web UI
  dhcp     DHCP server (optional)
  gateway  URL gateway (optional)

Options of dns, until the configuration file exists (work package 3.1):
  --listen <address:port>    may be repeated
  --upstream <address:port>  may be repeated, in order of preference
  --clients <network>        may be repeated; without it, private networks
  --rate <number>            queries per second for each client and thread; 0 is no limit
  --workers <number>         threads
  --policy <file>            compiled policy; without it, nothing is blocked

Options:
  -h, --help     show this text
  -V, --version  show the version
";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // An argument that is not UTF-8 becomes None and falls through to wrong usage.
    let words: Vec<_> = args.iter().map(|arg| arg.to_str()).collect();
    match words[..] {
        [Some("-h" | "--help")] => print(USAGE),
        [Some("-V" | "--version")] => print(concat!("pacod-gate ", env!("CARGO_PKG_VERSION"), "\n")),
        [Some("dns"), ref options @ ..] => match settings(options) {
            Some(settings) => dns(&settings),
            None => usage(),
        },
        [Some(role @ ("control" | "dhcp" | "gateway"))] => {
            eprintln!("pacod-gate {role}: not implemented yet");
            ExitCode::FAILURE
        }
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprint!("{USAGE}");
    ExitCode::from(2)
}

/// `None` if an option is unknown, has no proper value, or a necessary one is missing.
fn settings(options: &[Option<&str>]) -> Option<Settings> {
    let mut settings = Settings::default();
    let mut networks = Vec::new();
    let (pairs, []) = options.as_chunks::<2>() else { return None };
    for &[option, value] in pairs {
        match (option?, value?) {
            ("--listen", value) => settings.listen.push(value.parse().ok()?),
            ("--upstream", value) => settings.upstream.push(value.parse().ok()?),
            ("--clients", value) => networks.push(value.parse().ok()?),
            ("--rate", value) => settings.rate = value.parse().ok()?,
            ("--workers", value) => settings.workers = value.parse().ok().filter(|count| (1..=64).contains(count))?,
            ("--policy", value) => settings.policy = Some(open(value)?),
            _ => return None,
        }
    }
    if !networks.is_empty() {
        settings.clients = networks;
    }
    (!settings.listen.is_empty() && !settings.upstream.is_empty()).then_some(settings)
}

fn open(path: &str) -> Option<Arc<Policy>> {
    Policy::open(Path::new(path)).map(Arc::new).inspect_err(|error| eprintln!("pacod-gate: {path}: {error}")).ok()
}

fn dns(settings: &Settings) -> ExitCode {
    let run = || {
        let server = Server::start(settings)?;
        for address in server.addresses() {
            eprintln!("pacod-gate dns: listening on {address}");
        }
        server.wait()
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err::<(), io::Error>(error) => {
            eprintln!("pacod-gate dns: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Unlike `print!`, does not panic when the reader has closed the pipe.
fn print(text: &str) -> ExitCode {
    match io::stdout().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
