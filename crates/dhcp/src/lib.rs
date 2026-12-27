//! DHCP parser and process.
//!
//! Everything here is without sockets, files and clocks, so that it can be tested completely.
#![forbid(unsafe_code)]

pub mod frame;
mod message;
mod server;

pub use message::{Client, Kind, MAX_MESSAGE, Mac, Message, Reply, option};
pub use server::{Action, Lease, MAX_RANGE, Server, Settings, Target};
