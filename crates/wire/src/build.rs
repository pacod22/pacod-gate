use crate::message::{qtype, rcode};
use crate::{Error, HEADER, Header, Name, Question, Record, Records, u16_at};

/// Most names in a CNAME chain, the name of the question included.
pub const MAX_CHAIN: usize = 16;

/// How many earlier names a new name is compared with to compress it.
const REMEMBERED: usize = 24;

/// Writes a message into a buffer of the caller.
#[derive(Debug)]
pub struct Builder<'a> {
    out: &'a mut [u8],
    length: usize,
    names: [u16; REMEMBERED],
    known: usize,
}

impl<'a> Builder<'a> {
    /// Starts a message. `question` is a question section in wire format without pointers.
    pub fn new(out: &'a mut [u8], id: u16, flags: u16, question: &[u8]) -> Result<Builder<'a>, Error> {
        let mut builder = Builder { out, length: 0, names: [0; REMEMBERED], known: 0 };
        builder.bytes(&id.to_be_bytes())?;
        builder.bytes(&flags.to_be_bytes())?;
        builder.bytes(&[0, 1, 0, 0, 0, 0, 0, 0])?;
        builder.remember(HEADER);
        builder.bytes(question)?;
        Ok(builder)
    }

    /// Adds a record to a section: 1 answer, 2 authority, 3 additional. Sections must come in order.
    pub fn record(
        &mut self,
        section: usize,
        owner: &Name,
        rtype: u16,
        class: u16,
        ttl: u32,
        data: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.name(owner)?;
        self.bytes(&rtype.to_be_bytes())?;
        self.bytes(&class.to_be_bytes())?;
        self.bytes(&ttl.to_be_bytes())?;
        let start = self.length + 2;
        self.bytes(&[0, 0])?;
        data(self)?;
        let length = u16::try_from(self.length - start).map_err(|_| Error::Space)?;
        self.out[start - 2..start].copy_from_slice(&length.to_be_bytes());
        let count = u16_at(self.out, 4 + section * 2)?.checked_add(1).ok_or(Error::Space)?;
        self.out[4 + section * 2..6 + section * 2].copy_from_slice(&count.to_be_bytes());
        Ok(())
    }

    /// Adds bytes as they are.
    pub fn bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self.length + bytes.len();
        self.out.get_mut(self.length..end).ok_or(Error::Space)?.copy_from_slice(bytes);
        self.length = end;
        Ok(())
    }

    /// Adds a name. Its end is replaced by a pointer if an earlier name ends in the same way.
    pub fn name(&mut self, name: &Name) -> Result<(), Error> {
        let start = self.length;
        for suffix in name.suffixes() {
            if suffix[0] == 0 {
                break;
            }
            if let Some(at) = self.find(suffix) {
                self.bytes(&(0xc000 | at).to_be_bytes())?;
                if self.length > start + 2 {
                    self.remember(start);
                }
                return Ok(());
            }
            self.bytes(&suffix[..=usize::from(suffix[0])])?;
        }
        self.bytes(&[0])?;
        self.remember(start);
        Ok(())
    }

    /// Adds a name without a pointer, for record types in which pointers are not allowed.
    pub fn plain_name(&mut self, name: &Name) -> Result<(), Error> {
        self.bytes(name.as_bytes())
    }

    /// Adds the answers of another message that this program has built, up to the first record of
    /// `end`. Without `end`, also adds its authority section. Lifetimes become `age` seconds shorter,
    /// but never longer than `limit`.
    pub fn join(&mut self, message: &[u8], age: u32, limit: u32, end: Option<&Name>) -> Result<(), Error> {
        let (header, question) = (Header::parse(message)?, Question::parse(message)?);
        let [answers, authorities] = [header.counts[1], header.counts[2]].map(usize::from);
        let mut at = question.end;
        for (section, count) in [(1, answers), (2, authorities)] {
            let mut records = Records::new(message, at, count);
            for record in records.by_ref() {
                let mut record = record?;
                if end == Some(&record.owner) {
                    return Ok(());
                }
                record.ttl = lifetime(&record).saturating_sub(age).min(limit);
                copy(self, message, section, &record)?;
            }
            if end.is_some() {
                break;
            }
            at = records.position();
        }
        Ok(())
    }

    /// The length of the finished message.
    pub fn finish(self) -> usize {
        self.length
    }

    fn remember(&mut self, at: usize) {
        if let (Some(slot), Ok(at @ ..0x4000)) = (self.names.get_mut(self.known), u16::try_from(at)) {
            *slot = at;
            self.known += 1;
        }
    }

    /// Where a name with exactly this ending was written, in the same spelling.
    fn find(&self, wanted: &[u8]) -> Option<u16> {
        self.names[..self.known].iter().find_map(|&start| {
            let mut at = usize::from(start);
            loop {
                // Only names that this builder has written, so the pointers are sound.
                let length = usize::from(*self.out.get(at)?);
                match length {
                    0 => return None,
                    0xc0.. => at = usize::from(u16_at(self.out, at).ok()? & 0x3fff),
                    _ => {
                        let same = Name::parse_spelled(&self.out[..self.length], at).ok()?.0;
                        if same.as_bytes() == wanted {
                            return u16::try_from(at).ok().filter(|&at| at < 0x4000);
                        }
                        at += length + 1;
                    }
                }
            }
        })
    }
}

/// What [`rebuild`] has found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rebuilt {
    /// Length of the new message.
    pub length: usize,
    /// The response code.
    pub rcode: u8,
    /// How long the answer may be stored, in seconds. `None`: not at all.
    pub ttl: Option<u32>,
    /// The last name of the CNAME chain.
    pub last: Name,
    /// The chain holds a record of the type that was asked for.
    pub answered: bool,
}

/// Writes a foreign answer anew. The result contains only
/// - answers whose owner is in the CNAME chain that starts at the question,
/// - authority records (SOA and DNSSEC proofs) of a zone above the last name of the chain.
///
/// Everything else, the additional section included, is left out: it does not belong to the question.
/// All names are written by this program, so lifetimes can be changed later without touching a name.
/// Without `proofs`, signatures and DNSSEC proofs are left out too, unless they were asked for.
pub fn rebuild(answer: &[u8], question: &Question, proofs: bool, out: &mut [u8]) -> Result<Rebuilt, Error> {
    let header = Header::parse(answer)?;
    if !header.is_response() || header.opcode() != 0 || header.counts[0] != 1 {
        return Err(Error::Mismatch);
    }
    let asked = Question::parse(answer)?;
    if (asked.name, asked.qtype, asked.qclass) != (question.name, question.qtype, question.qclass) {
        return Err(Error::Mismatch);
    }
    let [answers, authorities] = [header.counts[1], header.counts[2]].map(usize::from);

    // Keeps the response code and the flags AA, TC, RD, RA, AD and CD.
    let mut builder = Builder::new(out, header.id, header.flags & 0x87bf, &answer[HEADER..asked.end])?;
    let mut chain = [Name::ROOT; MAX_CHAIN];
    chain[0] = question.name;
    let mut length = 1;
    let mut ttl = u32::MAX;
    let mut answered = false;
    let mut at = 0;
    while at < length {
        let owner = chain[at];
        at += 1;
        let mut next = None;
        for record in Records::new(answer, asked.end, answers) {
            let record = record?;
            if record.class != question.qclass || record.rtype == qtype::OPT {
                continue;
            }
            if !proofs && is_proof(record.rtype) && record.rtype != question.qtype {
                continue;
            }
            // A DNAME stands above the name it changes. The CNAME made from it follows separately.
            let rtype = covered(answer, &record).unwrap_or(record.rtype);
            let dname = rtype == qtype::DNAME && owner != record.owner && owner.is_within(&record.owner);
            if record.owner != owner && !dname {
                continue;
            }
            copy(&mut builder, answer, 1, &record)?;
            ttl = ttl.min(lifetime(&record));
            answered |= record.owner == owner && (record.rtype == question.qtype || question.qtype == qtype::ANY);
            if record.rtype == qtype::CNAME && question.qtype != qtype::CNAME && next.is_none() {
                next = Some(Name::parse(answer, record.data.start)?.0);
            }
        }
        if let Some(next) = next {
            if chain[..length].contains(&next) || length == MAX_CHAIN {
                return Err(Error::Mismatch);
            }
            chain[length] = next;
            length += 1;
        }
    }
    let last = chain[length - 1];

    let mut records = Records::new(answer, asked.end, answers);
    records.by_ref().try_for_each(|record| record.map(drop))?;
    let mut negative = None;
    for record in Records::new(answer, records.position(), authorities) {
        let record = record?;
        if record.class != question.qclass {
            continue;
        }
        match record.rtype {
            qtype::SOA if last.is_within(&record.owner) => {
                // RFC 2308: the smaller of the lifetime and the last field.
                let minimum = record.data.end.checked_sub(4).ok_or(Error::Length)?;
                negative = Some(lifetime(&record).min(crate::u32_at(answer, minimum)?));
            }
            // A proof's owner is a neighbour of the name, not above it.
            rtype if !proofs && is_proof(rtype) => continue,
            // DS, NSEC, NSEC3.
            43 | 47 | 50 => {}
            // A signature without its records would only be in the way.
            qtype::RRSIG if matches!(covered(answer, &record), Some(qtype::SOA | 43 | 47 | 50)) => {}
            _ => continue,
        }
        copy(&mut builder, answer, 2, &record)?;
        ttl = ttl.min(lifetime(&record));
    }

    let ttl = match header.rcode() {
        _ if header.truncated() => None,
        rcode::NOERROR if answered => Some(ttl),
        rcode::NOERROR | rcode::NXDOMAIN => negative.map(|negative| negative.min(ttl)),
        _ => None,
    };
    Ok(Rebuilt { length: builder.finish(), rcode: header.rcode(), ttl, last, answered })
}

/// RRSIG, NSEC and NSEC3, and DS, which stands in the authority section only as a proof.
fn is_proof(rtype: u16) -> bool {
    matches!(rtype, qtype::RRSIG | 43 | 47 | 50)
}

/// The type that a signature is for.
fn covered(message: &[u8], record: &Record) -> Option<u16> {
    let data = message.get(record.data.clone()).filter(|_| record.rtype == qtype::RRSIG)?;
    data.first_chunk().map(|bytes| u16::from_be_bytes(*bytes))
}

/// RFC 2181: a lifetime with the highest bit set counts as 0.
fn lifetime(record: &Record) -> u32 {
    if record.ttl > i32::MAX as u32 { 0 } else { record.ttl }
}

/// Copies a record. Names in its data are written anew where a server may have compressed them.
fn copy(builder: &mut Builder, message: &[u8], section: usize, record: &Record) -> Result<(), Error> {
    let owner = Name::parse_spelled(message, record.owner_at)?.0;
    builder.record(section, &owner, record.rtype, record.class, lifetime(record), |builder| {
        // (bytes before the first name, number of names, pointers allowed in the output)
        let (before, names, compress) = match record.rtype {
            qtype::NS | qtype::CNAME | qtype::PTR => (0, 1, true),
            qtype::SOA => (0, 2, true),
            qtype::MX => (2, 1, true),
            qtype::SRV => (6, 1, false),
            qtype::DNAME => (0, 1, false),
            // RP, AFSDB and RT, KX: old types that some servers compress.
            17 => (0, 2, false),
            18 | 21 | 36 => (2, 1, false),
            // NAPTR has three texts first, and no server may compress its name. All other types as well.
            _ => return builder.bytes(&message[record.data.clone()]),
        };
        let mut at = record.data.start + before;
        if at > record.data.end {
            return Err(Error::Length);
        }
        builder.bytes(&message[record.data.start..at])?;
        for _ in 0..names {
            let (name, after) = Name::parse_spelled(message, at)?;
            if compress {
                builder.name(&name)?
            } else {
                builder.plain_name(&name)?
            }
            at = after;
        }
        let rest = record.data.end.checked_sub(at).ok_or(Error::Length)?;
        // Only SOA has something after its names: five numbers.
        if rest != if record.rtype == qtype::SOA { 20 } else { 0 } {
            return Err(Error::Length);
        }
        builder.bytes(&message[at..record.data.end])
    })
}
