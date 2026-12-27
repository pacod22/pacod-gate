//! The compiled policy. All numbers are little-endian.
//!
//! | Position | Content |
//! | --- | --- |
//! | 0 | `PACODPOL` |
//! | 8 | version of the format, 4 bytes |
//! | 12 | number of list sets, 4 bytes |
//! | 16 | number of names, 8 bytes |
//! | 24 | key of the hash, 16 bytes |
//! | 40 | checksum of everything else, 8 bytes |
//! | 48 | 65,537 bucket starts of 4 bytes, then 4 bytes of zero |
//! | then | names, 8 bytes each: lower 48 bits of the hash above 16 bits of list-set number |
//! | then | list sets, 16 bytes each: lists that mean the name, lists that mean all names below it too |
//!
//! The upper 16 bits of the hash are the number of the bucket. Within a bucket, names are sorted.

use std::fmt;
use std::fs::File;
use std::hash::Hasher;
use std::io;
use std::path::Path;

use pacod_gate_sys::map::Map;
use pacod_gate_wire::Name;
use siphasher::sip::SipHasher13;

pub(crate) const MAGIC: &[u8; 8] = b"PACODPOL";
pub(crate) const VERSION: u32 = 1;
pub(crate) const CHECKSUM: usize = 40;
pub(crate) const BUCKETS: usize = 1 << 16;
pub(crate) const STARTS: usize = 48;
pub(crate) const NAMES: usize = STARTS + (BUCKETS + 2) * 4;
pub(crate) const NAME: usize = 8;
pub(crate) const SET: usize = 16;

/// A set of lists, one bit for each.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lists(pub u64);

impl Lists {
    /// The lists that are in both sets.
    pub fn and(self, other: Lists) -> Lists {
        Lists(self.0 & other.0)
    }

    /// The first list.
    pub fn first(self) -> Option<u32> {
        (self.0 != 0).then(|| self.0.trailing_zeros())
    }
}

/// Why a file is not used.
#[derive(Debug)]
pub enum Error {
    /// It cannot be read.
    Io(io::Error),
    /// It is damaged or was not made by this program.
    Damaged(&'static str),
    /// It has another version of the format.
    Version(u32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(error) => write!(f, "the policy file cannot be read: {error}"),
            Error::Damaged(what) => write!(f, "the policy file is damaged: {what}"),
            Error::Version(version) => write!(f, "the policy file has format {version}, expected {VERSION}"),
        }
    }
}

impl std::error::Error for Error {}

/// A policy that has been checked.
#[derive(Debug)]
pub struct Policy {
    map: Map,
    key: (u64, u64),
    names: usize,
    sets: usize,
}

impl Policy {
    /// Maps and checks a file. Reads it once completely.
    pub fn open(path: &Path) -> Result<Policy, Error> {
        let map = Map::open(&File::open(path).map_err(Error::Io)?).map_err(Error::Io)?;
        let damaged = Error::Damaged;
        if map.get(..8) != Some(MAGIC) {
            return Err(damaged("it is not a policy"));
        }
        let short = || damaged("it is too short");
        let version = u32_at(&map, 8).ok_or_else(short)?;
        if version != VERSION {
            return Err(Error::Version(version));
        }
        let sets = u32_at(&map, 12).ok_or_else(short)? as usize;
        let names = u64_at(&map, 16).and_then(|names| usize::try_from(names).ok()).ok_or_else(short)?;
        let key = (u64_at(&map, 24).ok_or_else(short)?, u64_at(&map, 32).ok_or_else(short)?);
        let length = names.checked_mul(NAME).and_then(|length| length.checked_add(NAMES + sets * SET));
        if length != Some(map.len()) {
            return Err(damaged("its length is wrong"));
        }
        if u64_at(&map, CHECKSUM) != Some(checksum(&map)) {
            return Err(damaged("its checksum is wrong"));
        }
        // The checksum finds accidents. These find mistakes of the compiler.
        let starts = || (0..=BUCKETS).map(|bucket| start(&map, bucket));
        let rising = starts().zip(starts().skip(1)).all(|(from, to)| from <= to);
        if !rising || start(&map, 0) != Some(0) || start(&map, BUCKETS) != Some(names) {
            return Err(damaged("its index is wrong"));
        }
        let entries = map[NAMES..NAMES + names * NAME].as_chunks::<NAME>().0;
        if entries.iter().any(|entry| usize::from(u16::from_le_bytes([entry[0], entry[1]])) >= sets) {
            return Err(damaged("a list set is missing"));
        }
        Ok(Policy { map, key, names, sets })
    }

    /// Number of different names.
    pub fn names(&self) -> usize {
        self.names
    }

    /// Every list that contains `name`, or a parent domain together with all names below it.
    ///
    /// Reads only mapped memory, and does not allocate.
    pub fn lists(&self, name: &Name) -> Lists {
        let mut found = 0;
        for (parents, suffix) in name.suffixes().enumerate() {
            if suffix[0] == 0 {
                break;
            }
            if let Some([exact, below]) = self.set(hash(self.key, suffix)) {
                found |= if parents == 0 { exact | below } else { below };
            }
        }
        Lists(found)
    }

    fn set(&self, hash: u64) -> Option<[u64; 2]> {
        let bucket = (hash >> 48) as usize;
        let (from, to) = (start(&self.map, bucket)?, start(&self.map, bucket + 1)?);
        let names = self.map.get(NAMES + from * NAME..NAMES + to * NAME)?;
        let wanted = hash << 16 >> 16;
        // About 13 names: faster one after another than with a binary search.
        let mut entry = names.as_chunks::<NAME>().0.iter().map(|entry| u64::from_le_bytes(*entry));
        let entry = entry.find(|entry| entry >> 16 >= wanted).filter(|entry| entry >> 16 == wanted)?;
        let set = (entry & 0xffff) as usize;
        if set >= self.sets {
            return None;
        }
        let at = NAMES + self.names * NAME + set * SET;
        Some([u64_at(&self.map, at)?, u64_at(&self.map, at + 8)?])
    }
}

/// The hash of a name in wire format and lower case.
pub(crate) fn hash(key: (u64, u64), name: &[u8]) -> u64 {
    SipHasher13::new_with_keys(key.0, key.1).hash(name)
}

pub(crate) fn checksum(file: &[u8]) -> u64 {
    let mut hasher = SipHasher13::new();
    hasher.write(&file[..CHECKSUM]);
    hasher.write(&file[CHECKSUM + 8..]);
    hasher.finish()
}

fn start(file: &[u8], bucket: usize) -> Option<usize> {
    u32_at(file, STARTS + bucket * 4).map(|start| start as usize)
}

fn u32_at(file: &[u8], at: usize) -> Option<u32> {
    file.get(at..)?.first_chunk().map(|bytes| u32::from_le_bytes(*bytes))
}

fn u64_at(file: &[u8], at: usize) -> Option<u64> {
    file.get(at..)?.first_chunk().map(|bytes| u64::from_le_bytes(*bytes))
}
