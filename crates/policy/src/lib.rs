//! Policy file format, compiler, lookup and order of decisions.
#![forbid(unsafe_code)]

mod compile;
mod file;
mod model;
mod regex;

pub use compile::{CompileError, Compiler};
pub use file::{Error, Lists, Policy};
pub use model::{Action, BlockAnswer, Cause, Client, Decision, Group, Rule, Types};

/// Most lists in one policy.
pub const MAX_LISTS: usize = 64;
/// Most client groups in one policy.
pub const MAX_GROUPS: usize = 256;
/// The group of all clients that no network names. Every policy has it.
pub const DEFAULT_GROUP: u8 = 0;
