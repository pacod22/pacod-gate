//! DNS process.
#![forbid(unsafe_code)]

mod answer;
mod clients;
mod guard;
mod judge;
mod limit;
mod network;
mod server;

pub use guard::{Guard, Objection, Special, Specials};
pub use judge::Step;
pub use network::Network;
pub use server::{Explanation, Handle, Server, Settings};

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: pacod_gate_sys::counting::Counting = pacod_gate_sys::counting::Counting;
