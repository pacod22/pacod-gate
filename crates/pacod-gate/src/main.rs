//! The program `pacod-gate`: every process of the gateway and its command line in one file.
//!
//! Only the DNS process is here. It is built for speed; the rest is in `pacod-gate-commands`, built for
//! size. See docs/adr/0032.
#![forbid(unsafe_code)]

mod dns;
mod names;
mod steer;

use std::process::ExitCode;

fn main() -> ExitCode {
    pacod_gate_commands::main(dns::run)
}
