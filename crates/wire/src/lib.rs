//! DNS parsing and patching for the hot path.
//!
//! Nothing here allocates. Every offset is checked, and every loop is bounded by the length of the
//! message, which is at most 65,535 bytes.
#![forbid(unsafe_code)]

mod build;
mod message;
mod name;

pub use build::{Builder, MAX_CHAIN, Rebuilt, rebuild};
pub use message::{Edns, Header, Query, Question, Record, Records, patch, qtype, rcode};
pub use name::{MAX_NAME, Name};

/// Length of the message header.
pub const HEADER: usize = 12;
/// Longest DNS message.
pub const MAX_MESSAGE: usize = 65_535;

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The message ends too early or is longer than [`MAX_MESSAGE`].
    Length,
    /// A name is too long, has an unknown label type or a pointer that does not lead backwards.
    Name,
    /// Not a query: it must be dropped, because answering answers can loop.
    NotAQuery,
    /// An operation other than a standard query.
    Opcode,
    /// The answer does not belong to the question.
    Mismatch,
    /// The output buffer is full.
    Space,
    /// The sections are not those of a query, or there is more than one EDNS record.
    Format,
}

pub(crate) fn slice(message: &[u8], at: usize, length: usize) -> Result<&[u8], Error> {
    at.checked_add(length).and_then(|end| message.get(at..end)).ok_or(Error::Length)
}

pub(crate) fn u16_at(message: &[u8], at: usize) -> Result<u16, Error> {
    let bytes = slice(message, at, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub(crate) fn u32_at(message: &[u8], at: usize) -> Result<u32, Error> {
    let bytes = slice(message, at, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}
