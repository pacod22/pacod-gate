//! DNS process.
#![forbid(unsafe_code)]

mod answer;
mod clients;
mod judge;
mod limit;
mod network;
mod server;

pub use network::Network;
pub use server::{Server, Settings};

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: pacod_gate_sys::counting::Counting = pacod_gate_sys::counting::Counting;
