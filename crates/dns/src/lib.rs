//! DNS process.
#![forbid(unsafe_code)]

mod answer;
mod clients;
mod devices;
mod doh;
mod doq;
mod guard;
mod judge;
mod limit;
mod network;
mod server;
mod steering;
mod stream;

pub use devices::DeviceNames;
pub use doh::from_address;
pub use guard::{Guard, Objection, Special, Specials};
pub use judge::Step;
pub use network::Network;
pub use pacod_gate_resolver::certificate::Certificate;
pub use server::{Answering, Encrypted, Explanation, Handle, Server, Settings, Verdict};
pub use steering::{Served, Steering};

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: pacod_gate_sys::counting::Counting = pacod_gate_sys::counting::Counting;
