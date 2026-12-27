//! URL gateway process.
//!
//! DNS leads the clients to it for the few hosts that have URL rules. It ends TLS, decides about the
//! whole address, and passes everything else on without storing it. See docs/adr/0047.
#![forbid(unsafe_code)]

mod authority;
mod plan;
mod request;
mod revocation;
mod server;
mod upstream;

pub use authority::{Authority, Error, LIFETIME, MAX_AUTHORITY, Root, Signer, sign};
pub use plan::Plan;
pub use server::{Counters, Directory, Gateway, Verdict, bind};
#[cfg(fuzzing)]
pub use server::{fuzz_certificate, fuzz_http};
