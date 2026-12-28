//! The command line, and the start of all processes except `dns`, which is built for speed.
#![forbid(unsafe_code)]

mod backup;
mod ca;
mod cli;
mod dhcp;
mod dhcp6;
mod firewall;
mod gateway;
mod import;
mod leases;
mod others;

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use pacod_gate_control::{
    Access, Actor, Error, Service, Store, ask_provider, fetch_list, listen, now, parse_list, send_messages, serve,
};
use pacod_gate_sys::sandbox::{self, Calls, Rights};
use pacod_gate_sys::user;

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
  apply <file>  check a configuration, load missing lists and make it the active one;
                the last 5 versions are kept
  import pihole <directory> | adguard <file>
                write a configuration with everything that can be taken over from an unpacked
                export of Pi-hole 6 or from AdGuardHome.yaml, and a report of all the rest;
                activates nothing
  backup <file> [--passphrase-file <file>]
                write configuration, lists and users to a new, encrypted file; - is standard output
  restore <file> [--passphrase-file <file>]
                use everything from a backup; replaces the users and ends all sessions;
                - is standard input. Both ask for the passphrase, or read it from the first line
                of standard input
  rollback      make the version before the active one active again
  update        load the lists now; with --confirm, also accept a change of more than half
  explain <name or URL> --client <address> [--type <type>]
                show how a query is answered, and the rule or list behind it
  pause <minutes> [--group <name>]
                stop blocking for a while, 0 ends it; strict groups only by name
  log [--client <address>] [--name <part>] [--status <status>] [--limit <number>] [--follow]
                show the latest queries; the status is forwarded, cached, blocked, local,
                redirected or failed
  url-log [--limit <number>]
                show for which requests a rule of the URL gateway has decided, without what follows
                the ? in an address
  bundle key    show the key that instances need to follow this one
  status        show processes, versions, lists, messages and the state of the machine
  debug-report  write a report for somebody who helps, without passwords, keys, names and
                addresses; it is never sent anywhere
  findings      show what looks like a tunnel or like malware in the whole query log
  devices       show the devices in the network, with first and last contact
  leases        show the addresses that the DHCP server has given, and the fixed ones
  leases import <file>
                take over the leases of Pi-hole from its file dhcp.leases, so that devices keep
                their addresses
  ca new <directory> [--passphrase-file <file>]
                create the certificate authority for the URL gateway, best on a USB stick
  ca sign <directory> [--passphrase-file <file>]
                let the gateway make certificates for the hosts that have a [[url_rule]] now,
                for 180 days
  firewall show [--format nftables|iptables|addresses]
                show the rules that keep devices from using other DNS servers; with a format,
                for a router
  firewall activate | remove
                show these rules, ask, and use them on this machine; or remove them
  user code <name> [--role viewer|operator|administrator]
                make a code with which somebody sets password and second factor in the browser;
                a new user needs a role
  user list | remove <name>
                show who can log in; or remove somebody and end the sessions
  app add <name> --role viewer|operator|administrator|instance [--days <number>]
                make a password with which a program uses the API, for 90 days unless you say
                otherwise, at most 366; it is shown only once
  app list | remove <name>
                show the app passwords; or remove one, which stops it at once
  audit [--limit <number>] [--known <number>:<hash>]
                show who changed what, and check that no entry was changed or is missing; with
                --known, compare it with an entry that you have noted elsewhere
  audit accept  note that you have seen the problems of the audit log
  test-alert    send a message to every receiver of alerts, to see whether it arrives

Commands use the control process if it is running, and do the work themselves if not.

Options:
  --allow-missing-protection
                       for control and gateway: start although the system cannot protect files or system
                       calls; status shows what is missing
  --state <directory>  where configuration, policy and lists are kept
                       (default: /var/lib/pacod-gate)
  -h, --help           show this text
  -V, --version        show the version
";

/// Does what the command line says. `dns` is the role with this name.
pub fn main(dns: fn(Store) -> Finished) -> ExitCode {
    user::share_with_group();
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
        [Some("dns")] => finish("dns", dns(store)),
        [Some("control")] => finish("control", control(store, false)),
        [Some("control"), Some("--allow-missing-protection")] => finish("control", control(store, true)),
        [Some("dhcp")] => finish("dhcp", dhcp::run(store)),
        [Some("gateway")] => finish("gateway", gateway::run(store, false)),
        [Some("gateway"), Some("--allow-missing-protection")] => finish("gateway", gateway::run(store, true)),
        // Steps of an update, each in its own process.
        [Some("fetch-list")] => child(fetch_list(io::stdin(), io::stdout())),
        [Some("parse-list")] => child(parse_list(io::stdin(), io::stdout())),
        // Alerts, each time in a process of its own.
        [Some("ask-provider")] => child(ask_provider(io::stdin())),
        [Some("send-messages")] => child(send_messages(io::stdin())),
        ref words => {
            let words = words.iter().copied().collect::<Option<Vec<&str>>>().unwrap_or_default();
            match cli::Command::parse(&words) {
                Some(command) => finish(words[0], cli::run(&command, &words, store)),
                None => usage(),
            }
        }
    }
}

/// What a command or a process says at its end.
pub type Finished = Result<(), Box<dyn std::error::Error>>;

fn finish(what: &str, outcome: Finished) -> ExitCode {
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

fn child(result: Result<String, String>) -> ExitCode {
    let (text, code) = match result {
        Ok(text) => (text, ExitCode::SUCCESS),
        Err(text) => (text, ExitCode::FAILURE),
    };
    eprintln!("{text}");
    code
}

/// Why a process does not start without consent.
fn lacks(unprotected: &[String]) -> String {
    format!("this system lacks {}; to start anyway, use --allow-missing-protection", unprotected.join(" and "))
}

/// Loads lists at the planned times and answers the API.
fn control(store: Store, consent: bool) -> Finished {
    // Also without a configuration: the first one can come through the API.
    // `dns` must not reach it: whoever can use the API can change the configuration.
    let socket = listen(&store.api_socket(), Access::Owner)?;
    let program = std::env::current_exe()?;
    // Before the first thread; see `sandbox`. Reading is not limited here: the certificates of list
    // providers can be anywhere, and the user of this process decides what it can read.
    let unprotected = sandbox::enter(&Rights {
        read: &[Path::new("/")],
        write: &[store.root(), &std::env::temp_dir(), Path::new("/dev/null")],
        execute: &[&program],
        calls: Calls::Control,
    })?;
    if !unprotected.is_empty() && !consent {
        return Err(lacks(&unprotected).into());
    }
    let service = Arc::new(Service::new(store, program).lacks(unprotected));
    let planned = service.clone();
    std::thread::Builder::new().name("lists".into()).spawn(move || update(&planned))?;
    let watching = service.clone();
    std::thread::Builder::new().name("alerts".into()).spawn(move || watching.watch())?;
    // Whatever is wrong with it, lists, alerts and the command line go on.
    let web = service.clone();
    std::thread::Builder::new().name("web".into()).spawn(move || web.serve_web())?;
    eprintln!("pacod-gate control: started");
    match serve(socket, service)? {}
}

/// Loads lists at the planned times, and corrects what an interrupted change has left.
fn update(service: &Service) {
    use std::hash::{BuildHasher, RandomState};
    use std::time::{Duration, Instant};
    const MINUTE: Duration = Duration::from_secs(60);
    let (store, updater) = (service.store(), service.updater());
    let random = RandomState::new().hash_one(0);
    let mut aligned: Option<Instant> = None;
    loop {
        if aligned.is_none_or(|last| last.elapsed() >= MINUTE) {
            aligned = Some(Instant::now());
            match store.align() {
                Ok(true) => eprintln!("pacod-gate control: dns uses the active version again"),
                // Another change is running, and brings `dns` up to date itself.
                Ok(false) | Err(Error::Busy) => {}
                Err(error) => eprintln!("pacod-gate control: {error}"),
            }
        }
        let next = match store.active() {
            Ok(None) => Ok(None),
            Ok(Some(_)) => updater.next(now(), random),
            Err(error) => Err(error),
        };
        let wait = match next {
            Ok(Some(0)) => match updater.update(false, &Actor::Schedule) {
                Ok(updated) => {
                    eprint!("{}", cli::show_updated(&updated));
                    continue;
                }
                Err(error) => {
                    eprintln!("pacod-gate control: {error}");
                    MINUTE
                }
            },
            // Looks again at least every minute: a new configuration can have another schedule.
            Ok(wait) => Duration::from_secs(wait.unwrap_or(60).clamp(1, 60) as u64),
            Err(error) => {
                eprintln!("pacod-gate control: {error}");
                MINUTE
            }
        };
        std::thread::sleep(wait);
    }
}

/// Unlike `print!`, does not panic when the reader has closed the pipe.
fn print(text: &str) -> ExitCode {
    match io::stdout().write_all(text.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
