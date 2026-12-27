//! The program `pacod-gate`: every process of the gateway and its command line in one file.
#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::sync::Arc;

use pacod_gate_config::{MAX_CONFIG, Problem};
use pacod_gate_control::{Checked, Store};
use pacod_gate_dns::{Network, Server, Settings};
use pacod_gate_policy::Policy;

const STATE: &str = "/var/lib/pacod-gate";
const USAGE: &str = "\
Usage: pacod-gate <role or command> [options]

Roles, each a process of its own:
  dns      DNS server: match, cache, forward
  control  lists, configuration, API and web UI
  dhcp     DHCP server (optional)
  gateway  URL gateway (optional)

Commands:
  check <file>  check a configuration without activating it
  apply <file>  check a configuration and make it the active one; the last 5 versions are kept
  rollback      make the version before the active one active again

Options:
  --state <directory>  where configuration, policy and lists are kept
                       (default: /var/lib/pacod-gate)
  -h, --help           show this text
  -V, --version        show the version
";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    // An argument that is not UTF-8 becomes None and falls through to wrong usage.
    let words: Vec<_> = args.iter().map(|arg| arg.to_str()).collect();
    let (words, state) = match words[..] {
        [ref words @ .., Some("--state"), Some(state)] => (words, state),
        ref words => (words, STATE),
    };
    let store = Store::new(state);
    match *words {
        [Some("-h" | "--help")] => print(USAGE),
        [Some("-V" | "--version")] => print(concat!("pacod-gate ", env!("CARGO_PKG_VERSION"), "\n")),
        [Some("dns")] => finish("dns", dns(&store)),
        [Some(role @ ("control" | "dhcp" | "gateway"))] => {
            eprintln!("pacod-gate {role}: not implemented yet");
            ExitCode::FAILURE
        }
        [Some("check"), Some(file)] => finish("check", check(&store, file)),
        [Some("apply"), Some(file)] => finish("apply", apply(&store, file)),
        [Some("rollback")] => finish("rollback", rollback(&store)),
        _ => usage(),
    }
}

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn finish(what: &str, outcome: Outcome) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pacod-gate {what}: {error}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprint!("{USAGE}");
    ExitCode::from(2)
}

/// Reads a configuration file, or the standard input for `-`.
fn read(file: &str) -> Result<String, String> {
    let mut text = String::new();
    let limit = MAX_CONFIG as u64 + 1;
    let result = if file == "-" {
        io::stdin().take(limit).read_to_string(&mut text)
    } else {
        fs::File::open(file).and_then(|content| content.take(limit).read_to_string(&mut text))
    };
    result.map(|_| text).map_err(|error| format!("{file}: {error}"))
}

fn check(store: &Store, file: &str) -> Outcome {
    let checked = store.check(&read(file)?)?;
    report(&checked);
    println!("the configuration is correct: {} names, policy of {} KB", checked.names, checked.bytes.div_ceil(1024));
    Ok(())
}

fn apply(store: &Store, file: &str) -> Outcome {
    let applied = store.apply(&read(file)?)?;
    report(&applied.checked);
    println!("version {} is active: {} names", applied.version, applied.checked.names);
    Ok(())
}

fn rollback(store: &Store) -> Outcome {
    println!("version {} is active", store.rollback()?);
    Ok(())
}

fn report(checked: &Checked) {
    let show = |warning: &Problem| eprintln!("warning: {warning}");
    checked.warnings.iter().for_each(show);
}

fn dns(store: &Store) -> Outcome {
    let (config, policy) = store.load()?;
    let found = config.settings()?;
    let policy = Policy::open(&policy)?;
    let mut settings = Settings {
        listen: config.server.listen.clone(),
        upstream: found.upstream,
        cache: config.server.cache_mb as usize * (1 << 20),
        rate: config.server.rate,
        policy: Some(Arc::new(policy)),
        ..Settings::default()
    };
    if config.server.workers > 0 {
        settings.workers = config.server.workers as usize;
    }
    if !found.clients.is_empty() {
        let networks = found.clients.iter().map(|network| Network::new(network.address, network.prefix));
        settings.clients = networks.collect::<Option<_>>().ok_or("a network has a wrong prefix")?;
    }
    let server = Server::start(&settings)?;
    for address in server.addresses() {
        eprintln!("pacod-gate dns: listening on {address}");
    }
    Ok(server.wait()?)
}

/// Unlike `print!`, does not panic when the reader has closed the pipe.
fn print(text: &str) -> ExitCode {
    match io::stdout().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
