use std::ops::Range;

use crate::{Error, HEADER, MAX_MESSAGE, Name, slice, u16_at, u32_at};

/// Record types that the program treats in a special way.
pub mod qtype {
    #![allow(missing_docs)]
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const NAPTR: u16 = 35;
    pub const DNAME: u16 = 39;
    pub const OPT: u16 = 41;
    pub const RRSIG: u16 = 46;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const ANY: u16 = 255;
    pub const CAA: u16 = 257;
}

/// Response codes.
pub mod rcode {
    #![allow(missing_docs)]
    pub const NOERROR: u8 = 0;
    pub const FORMERR: u8 = 1;
    pub const SERVFAIL: u8 = 2;
    pub const NXDOMAIN: u8 = 3;
    pub const NOTIMP: u8 = 4;
    pub const REFUSED: u8 = 5;
}

/// The message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Transaction number.
    pub id: u16,
    /// All flags with operation and response code, as in the message.
    pub flags: u16,
    /// Number of questions, answers, authority and additional records.
    pub counts: [u16; 4],
}

impl Header {
    /// Reads the header.
    pub fn parse(message: &[u8]) -> Result<Header, Error> {
        if message.len() > MAX_MESSAGE {
            return Err(Error::Length);
        }
        let field = |index: usize| u16_at(message, index * 2);
        Ok(Header { id: field(0)?, flags: field(1)?, counts: [field(2)?, field(3)?, field(4)?, field(5)?] })
    }

    /// QR: the message is an answer.
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// The operation; 0 is a standard query.
    pub fn opcode(&self) -> u8 {
        (self.flags >> 11 & 0xf) as u8
    }

    /// TC: the answer did not fit.
    pub fn truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }

    /// RD: the client wants recursion.
    pub fn recursion_desired(&self) -> bool {
        self.flags & 0x0100 != 0
    }

    /// CD: the client checks DNSSEC itself.
    pub fn checking_disabled(&self) -> bool {
        self.flags & 0x0010 != 0
    }

    /// The response code, without the EDNS extension.
    pub fn rcode(&self) -> u8 {
        (self.flags & 0xf) as u8
    }
}

/// The question of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Question {
    /// The name in lower case.
    pub name: Name,
    /// The record type.
    pub qtype: u16,
    /// The class; 1 is the internet.
    pub qclass: u16,
    /// Position after the question.
    pub end: usize,
}

impl Question {
    /// Reads the question at the start of the question section.
    pub fn parse(message: &[u8]) -> Result<Question, Error> {
        let (name, at) = Name::parse(message, HEADER)?;
        Ok(Question { name, qtype: u16_at(message, at)?, qclass: u16_at(message, at + 2)?, end: at + 4 })
    }
}

/// The EDNS record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edns {
    /// Largest UDP answer the sender accepts, as sent.
    pub udp_size: u16,
    /// Upper bits of the response code.
    pub extended_rcode: u8,
    /// EDNS version; only 0 exists.
    pub version: u8,
    /// DO: the sender wants DNSSEC records.
    pub dnssec_ok: bool,
    /// Where the options are in the message.
    pub options: Range<usize>,
}

impl From<&Record> for Edns {
    /// Only for a record of type [`qtype::OPT`].
    fn from(record: &Record) -> Edns {
        let [extended_rcode, version, flags, _] = record.ttl.to_be_bytes();
        Edns {
            udp_size: record.class,
            extended_rcode,
            version,
            dnssec_ok: flags & 0x80 != 0,
            options: record.data.clone(),
        }
    }
}

impl Edns {
    /// The content of the first option with this code.
    pub fn option<'a>(&self, message: &'a [u8], code: u16) -> Option<&'a [u8]> {
        let mut rest = message.get(self.options.clone())?;
        while !rest.is_empty() {
            let length = usize::from(u16_at(rest, 2).ok()?);
            let content = slice(rest, 4, length).ok()?;
            if u16_at(rest, 0).ok()? == code {
                return Some(content);
            }
            rest = &rest[4 + length..];
        }
        None
    }
}

/// A query that a client may ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    /// The header.
    pub header: Header,
    /// The only question.
    pub question: Question,
    /// The EDNS record, if there is one.
    pub edns: Option<Edns>,
}

impl Query {
    /// Reads and checks a query.
    pub fn parse(message: &[u8]) -> Result<Query, Error> {
        let header = Header::parse(message)?;
        if header.is_response() {
            return Err(Error::NotAQuery);
        }
        if header.opcode() != 0 {
            return Err(Error::Opcode);
        }
        if header.counts[..3] != [1, 0, 0] {
            return Err(Error::Format);
        }
        let question = Question::parse(message)?;
        let mut edns = None;
        for record in Records::new(message, question.end, header.counts[3].into()) {
            let record = record?;
            if record.rtype == qtype::OPT && (record.owner != Name::ROOT || edns.replace(Edns::from(&record)).is_some())
            {
                return Err(Error::Format);
            }
        }
        Ok(Query { header, question, edns })
    }
}

/// One record. The data stays in the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Owner name in lower case.
    pub owner: Name,
    /// Where the owner name is in the message.
    pub owner_at: usize,
    /// Record type.
    pub rtype: u16,
    /// Class, or the UDP size in an EDNS record.
    pub class: u16,
    /// Lifetime in seconds, or flags in an EDNS record.
    pub ttl: u32,
    /// Where the lifetime is in the message.
    pub ttl_at: usize,
    /// Where the data is in the message.
    pub data: Range<usize>,
}

/// Reads records one after another. Ends after the first error.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    message: &'a [u8],
    at: usize,
    left: usize,
}

impl<'a> Records<'a> {
    /// Reads `count` records from position `at`.
    pub fn new(message: &'a [u8], at: usize, count: usize) -> Records<'a> {
        Records { message, at, left: count }
    }

    /// All records after the question, from the three sections.
    pub fn after_question(message: &'a [u8], header: &Header, question: &Question) -> Records<'a> {
        Records::new(message, question.end, header.counts[1..].iter().map(|&count| usize::from(count)).sum())
    }

    /// Position after the last record read.
    pub fn position(&self) -> usize {
        self.at
    }

    fn read(&mut self) -> Result<Record, Error> {
        let owner_at = self.at;
        let (owner, at) = Name::parse(self.message, owner_at)?;
        let start = at + 10;
        let length = usize::from(u16_at(self.message, at + 8)?);
        slice(self.message, start, length)?;
        self.at = start + length;
        Ok(Record {
            owner,
            owner_at,
            rtype: u16_at(self.message, at)?,
            class: u16_at(self.message, at + 2)?,
            ttl: u32_at(self.message, at + 4)?,
            ttl_at: at + 4,
            data: start..start + length,
        })
    }
}

impl Iterator for Records<'_> {
    type Item = Result<Record, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.left = self.left.checked_sub(1)?;
        let record = self.read();
        if record.is_err() {
            self.left = 0;
        }
        Some(record)
    }
}

/// Turns a stored answer into the answer for one client: its ID, its spelling of the question, and
/// lifetimes that are `age` seconds shorter, but never longer than `limit`.
///
/// `question` is the question section of the client's query. It must ask for the same name, because
/// other names in the answer can point into it. On an error the answer must not be sent.
///
/// The answer must be one that this program has built. In a foreign one, a name can point into a
/// lifetime and would then change with it, after all checks of that name.
pub fn patch(answer: &mut [u8], id: u16, question: &[u8], age: u32, limit: u32) -> Result<(), Error> {
    let header = Header::parse(answer)?;
    let stored = Question::parse(answer)?;
    let place = &mut answer[HEADER..stored.end];
    // Letter case may differ in the name only: as bytes, type 65 and type 97 are also "A" and "a".
    let name = place.len() - 4;
    if place.len() != question.len()
        || !place[..name].eq_ignore_ascii_case(&question[..name])
        || place[name..] != question[name..]
    {
        return Err(Error::Format);
    }
    place.copy_from_slice(question);
    answer[..2].copy_from_slice(&id.to_be_bytes());

    let mut at = stored.end;
    for _ in 0..header.counts[1..].iter().map(|&count| u32::from(count)).sum() {
        let mut records = Records::new(answer, at, 1);
        let Some(record) = records.next() else { break };
        let record = record?;
        at = records.position();
        if record.rtype != qtype::OPT {
            let ttl = record.ttl.saturating_sub(age).min(limit);
            answer[record.ttl_at..record.ttl_at + 4].copy_from_slice(&ttl.to_be_bytes());
        }
    }
    Ok(())
}
