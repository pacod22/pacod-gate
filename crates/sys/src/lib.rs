//! Memory mapping, sockets, netlink and sandbox.
//!
//! The only crate that may contain `unsafe`. Each block needs a SAFETY comment and a human review.

pub mod clock;
#[cfg(feature = "counting-allocator")]
pub mod counting;
pub mod disk;
pub mod ipv6;
pub mod map;
pub mod neighbour;
pub mod packet;
pub mod sandbox;
pub mod signal;
pub mod socket;
pub mod user;
