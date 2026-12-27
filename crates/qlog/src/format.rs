//! The log files.
//!
//! A file starts with `PACODLOG`, the version (4 bytes) and four zeros. Then blocks follow: length of
//! the content (4), checksum (4), content. All numbers are little-endian. The content is a sequence of
//!
//! | First byte | Content |
//! | --- | --- |
//! | 1 | a name: length (1), name in wire format. It gets the next number, from 1 |
//! | 2 | a client: address (16). It gets the next number, from 1 |
//! | 3 | a query: see below |
//! | 4 | queries that were not stored one by one: their number |
//! | 5 | the version of the configuration for all queries that follow; 0 before the first one |
//!
//! A query consists of numbers of variable length: milliseconds since the start of the hour, client,
//! name, type, status and response code (`status * 16 + code`), kind of the cause, number of the
//! cause if there is one, and duration in units of 0.1 milliseconds. Client and name 0 are unknown.

use std::hash::Hasher;
use std::io::{self, Read, Seek};
use std::net::{IpAddr, Ipv6Addr};

use pacod_gate_wire::Name;
use siphasher::sip::SipHasher13;

pub(crate) const MAGIC: &[u8; 8] = b"PACODLOG";
pub(crate) const VERSION: u32 = 1;
/// Longest content of a block.
pub(crate) const MAX_BLOCK: usize = 4 << 20;

/// What happened to a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// Answered by another server.
    Forwarded = 0,
    /// Answered from the cache.
    Cached = 1,
    /// Blocked by a rule, a list or the default of the group.
    Blocked = 2,
    /// Answered from own records or zones.
    Local = 3,
    /// Led somewhere else.
    Redirected = 4,
    /// No server gave a usable answer.
    Failed = 5,
}

impl Status {
    /// All of them, in the order of their numbers.
    pub const ALL: [Status; 6] =
        [Status::Forwarded, Status::Cached, Status::Blocked, Status::Local, Status::Redirected, Status::Failed];

    /// A word for people and programs.
    pub fn word(self) -> &'static str {
        ["forwarded", "cached", "blocked", "local", "redirected", "failed"][self as usize]
    }
}

/// Why it happened. The numbers are those of one version of the configuration, counted from 0.
/// Redirections after the last own one belong to the filtered search.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cause {
    /// Nothing special.
    None,
    /// An own rule.
    Rule(u32),
    /// A list.
    List(u32),
    /// The default of the group.
    Default,
    /// A local zone.
    Zone(u32),
    /// A redirection.
    Redirect(u32),
    /// A private address in the answer of a public server.
    Private,
    /// A blocked network.
    Network(u32),
    /// The special name of Firefox.
    Firefox,
    /// The special names of iCloud Private Relay.
    PrivateRelay,
    /// `resolver.arpa`.
    Resolver,
    /// A rule for addresses.
    Url(u32),
}

impl Cause {
    pub(crate) fn numbers(self) -> (u8, u32) {
        match self {
            Cause::None => (0, 0),
            Cause::Default => (1, 0),
            Cause::Rule(number) => (2, number),
            Cause::List(number) => (3, number),
            Cause::Zone(number) => (4, number),
            Cause::Redirect(number) => (5, number),
            Cause::Private => (6, 0),
            Cause::Network(number) => (7, number),
            Cause::Firefox => (8, 0),
            Cause::PrivateRelay => (9, 0),
            Cause::Resolver => (10, 0),
            Cause::Url(number) => (11, number),
        }
    }

    pub(crate) fn new(kind: u64, number: u32) -> Option<Cause> {
        Some(match kind {
            0 => Cause::None,
            1 => Cause::Default,
            2 => Cause::Rule(number),
            3 => Cause::List(number),
            4 => Cause::Zone(number),
            5 => Cause::Redirect(number),
            6 => Cause::Private,
            7 => Cause::Network(number),
            8 => Cause::Firefox,
            9 => Cause::PrivateRelay,
            10 => Cause::Resolver,
            11 => Cause::Url(number),
            _ => return None,
        })
    }
}

/// A query as read from a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Milliseconds since 1970.
    pub time: i64,
    /// Who asked, unless hidden.
    pub client: Option<IpAddr>,
    /// The name, unless hidden.
    pub name: Option<Name>,
    /// The type.
    pub qtype: u16,
    /// What happened.
    pub status: Status,
    /// The response code.
    pub rcode: u8,
    /// Why.
    pub cause: Cause,
    /// The version of the configuration that `cause` refers to.
    pub version: u64,
    /// How long it took, in microseconds.
    pub micros: u32,
}

/// Adds a number: seven bits in each byte, the highest bit says that more follow.
pub(crate) fn put(out: &mut Vec<u8>, mut number: u64) {
    while number >= 0x80 {
        out.push(number as u8 | 0x80);
        number >>= 7;
    }
    out.push(number as u8);
}

pub(crate) fn checksum(content: &[u8]) -> u32 {
    let mut hasher = SipHasher13::new();
    hasher.write(content);
    hasher.finish() as u32
}

/// The parts of a block, from its start.
struct Parts<'a>(&'a [u8]);

impl<'a> Parts<'a> {
    fn bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(part)
    }

    fn number(&mut self) -> Option<u64> {
        let mut number = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.bytes(1)?[0];
            number |= u64::from(byte & 0x7f).checked_shl(shift)?;
            if byte & 0x80 == 0 {
                return Some(number);
            }
        }
        None
    }
}

/// Reads a file that began at `hour`, in milliseconds since 1970, and calls `found` for each query
/// until it returns false. Returns how many queries were not stored one by one.
pub fn read_file(file: impl Read + Seek, hour: i64, found: impl FnMut(Record) -> bool) -> io::Result<u64> {
    let mut reader = Reader::new(file, hour)?;
    reader.read(found)?;
    Ok(reader.skipped)
}

/// Reads a file that may still grow.
///
/// A file ends with its last sound block: after a power failure, the last one can be incomplete.
pub struct Reader<F> {
    file: io::BufReader<F>,
    hour: i64,
    /// Start of the next block.
    position: u64,
    version: u64,
    names: Vec<Box<[u8]>>,
    clients: Vec<IpAddr>,
    skipped: u64,
}

impl<F: Read + Seek> Reader<F> {
    /// `hour` is when the file began, in milliseconds since 1970.
    pub fn new(file: F, hour: i64) -> io::Result<Reader<F>> {
        let mut file = io::BufReader::with_capacity(64 << 10, file);
        let mut start = [0; 16];
        file.read_exact(&mut start)?;
        if !start.starts_with(MAGIC) || start[8..12] != VERSION.to_le_bytes() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "it is not a query log of this version"));
        }
        let (names, clients) = (Vec::new(), Vec::new());
        Ok(Reader { file, hour, position: 16, version: 0, names, clients, skipped: 0 })
    }

    /// Calls `found` for each query until it returns false, and stops at the end. Can be called again
    /// when more was written, but not after `found` has returned false.
    pub fn read(&mut self, mut found: impl FnMut(Record) -> bool) -> io::Result<()> {
        self.file.seek(io::SeekFrom::Start(self.position))?;
        let mut content = Vec::new();
        while self.next_block(&mut content, &mut found)? {}
        Ok(())
    }

    /// Calls `found` for each query of the next block only. Returns false if there is none yet, or if
    /// it is damaged. For whoever cannot take a whole file at once.
    pub fn read_block(&mut self, mut found: impl FnMut(Record)) -> io::Result<bool> {
        self.file.seek(io::SeekFrom::Start(self.position))?;
        self.next_block(&mut Vec::new(), &mut |record| {
            found(record);
            true
        })
    }

    /// Returns whether to go on.
    fn next_block(&mut self, content: &mut Vec<u8>, found: &mut impl FnMut(Record) -> bool) -> io::Result<bool> {
        let mut head = [0; 8];
        if self.file.read_exact(&mut head).is_err() {
            return Ok(false);
        }
        let [a, b, c, d, sum @ ..] = head;
        let length = u32::from_le_bytes([a, b, c, d]) as usize;
        if length > MAX_BLOCK {
            return Ok(false);
        }
        content.clear();
        let read = self.file.by_ref().take(length as u64).read_to_end(content)?;
        if read != length || !cfg!(fuzzing) && checksum(content) != u32::from_le_bytes(sum) {
            return Ok(false);
        }
        self.position += 8 + length as u64;
        let mut parts = Parts(content);
        while !parts.0.is_empty() {
            match self.part(&mut parts) {
                None => return Ok(false),
                Some(Some(record)) => {
                    if !found(record) {
                        return Ok(false);
                    }
                }
                Some(None) => {}
            }
        }
        Ok(true)
    }

    /// Queries so far that were not stored one by one.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// Reads one part. `None` if it is damaged; only queries have a content for others.
    #[expect(clippy::option_option, reason = "damaged, and without a query, are different things")]
    fn part(&mut self, parts: &mut Parts) -> Option<Option<Record>> {
        match parts.bytes(1)?[0] {
            1 => {
                let length = parts.bytes(1)?[0];
                self.names.push(parts.bytes(length.into())?.into());
            }
            2 => {
                let address: [u8; 16] = parts.bytes(16)?.try_into().ok()?;
                self.clients.push(IpAddr::from(Ipv6Addr::from(address)).to_canonical());
            }
            3 => return Some(Some(query(parts, self.hour, self.version, &self.names, &self.clients)?)),
            4 => self.skipped = self.skipped.saturating_add(parts.number()?),
            5 => self.version = parts.number()?,
            _ => return None,
        }
        Some(None)
    }
}

fn query(parts: &mut Parts, hour: i64, version: u64, names: &[Box<[u8]>], clients: &[IpAddr]) -> Option<Record> {
    let time = hour.checked_add(i64::try_from(parts.number()?).ok()?)?;
    let client = parts.number()?.checked_sub(1).and_then(|index| clients.get(usize::try_from(index).ok()?)).copied();
    let name = parts.number()?.checked_sub(1).and_then(|index| names.get(usize::try_from(index).ok()?));
    let name = name.and_then(|name| Name::parse(name, 0).ok()).map(|(name, _)| name);
    let qtype = u16::try_from(parts.number()?).ok()?;
    let status = parts.number()?;
    let kind = parts.number()?;
    let number = if kind > 1 { u32::try_from(parts.number()?).ok()? } else { 0 };
    Some(Record {
        time,
        client,
        name,
        qtype,
        status: *Status::ALL.get(usize::try_from(status >> 4).ok()?)?,
        rcode: (status & 15) as u8,
        cause: Cause::new(kind, number)?,
        version,
        micros: u32::try_from(parts.number()?).ok()?.saturating_mul(100),
    })
}
