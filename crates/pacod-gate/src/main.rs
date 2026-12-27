//! The program `pacod-gate`: every process of the gateway and its command line in one file.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "\
Usage: pacod-gate <role>

Roles, each a process of its own:
  dns      DNS server: match, cache, forward
  control  lists, configuration, API and web UI
  dhcp     DHCP server (optional)
  gateway  URL gateway (optional)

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
        [Some(role @ ("dns" | "control" | "dhcp" | "gateway"))] => {
            eprintln!("pacod-gate {role}: not implemented yet");
            ExitCode::FAILURE
        }
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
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
