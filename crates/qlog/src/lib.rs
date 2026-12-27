//! Query log and statistics.
#![forbid(unsafe_code)]

mod format;
mod log;
mod top;

pub use format::{Cause, Reader, Record, Status, read_file};
pub use log::{Counters, Entry, Level, Log, Settings, files};
pub use top::Top;

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: pacod_gate_sys::counting::Counting = pacod_gate_sys::counting::Counting;
