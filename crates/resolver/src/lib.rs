//! Cache, upstream transports and DNSSEC interface.
#![forbid(unsafe_code)]

pub mod cache;
pub mod certificate;
pub mod checked;
pub mod dnssec;
mod doh;
mod doq;
mod dot;
pub mod endpoint;
pub mod forward;
mod link;
mod random;
pub mod tls;
pub mod upstream;
