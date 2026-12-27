//! Policy file format, compiler, lookup and order of decisions.
#![forbid(unsafe_code)]

mod address;
mod compile;
mod file;
mod local;
mod model;
mod record;
mod regex;
mod safesearch;
mod zone;

pub use address::is_public;
pub use compile::{CompileError, Compiler};
pub use file::{Error, Lists, LocalRecord, Matches, Policy, Recognised};
pub use model::{Action, BlockAnswer, Cause, Client, Decision, Group, Rule, Types};
pub use record::RecordData;
pub use safesearch::SafeSearch;
pub use zone::{MAX_ZONES, Route, Target, Zone, stays_local};

/// Most lists in one policy.
pub const MAX_LISTS: usize = 64;
/// Most client groups in one policy.
pub const MAX_GROUPS: usize = 256;
/// The group of all clients that no network names. Every policy has it.
pub const DEFAULT_GROUP: u8 = 0;
