//! Policy file format, compiler, lookup and order of decisions.
#![forbid(unsafe_code)]

mod compile;
mod file;

pub use compile::Compiler;
pub use file::{Error, Lists, Policy};

/// Most lists in one policy.
pub const MAX_LISTS: usize = 64;
