//! DHCP parser and process.
//!
//! Everything here is without sockets, files and clocks, so that it can be tested completely.
#![forbid(unsafe_code)]

pub mod advert;
mod book;
pub mod dnsmasq;
pub mod frame;
mod message;
pub mod search;
mod server;
pub mod stateless;

pub use book::Book;
pub use message::{Client, Kind, MAX_MESSAGE, Mac, Message, Reply, is_refused, label, option};
pub use server::{Action, Fixed, Lease, MAX_RANGE, Server, Settings, Target};
