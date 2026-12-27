use pacod_gate_policy::BlockAnswer;
use pacod_gate_wire::{Builder, Error, HEADER, Header, MAX_MESSAGE, Query, Question, Records, patch, qtype, rcode};

/// Size of UDP answers that every client understands.
const CLASSIC: usize = 512;
/// Size of UDP answers that is announced and never exceeded.
pub(crate) const UDP: usize = pacod_gate_sys::socket::SEND;
const EDNS: usize = 11;
/// Lifetime of blocking answers in seconds, so that a change of the rules is noticed soon.
const BLOCKED: u32 = 2;
/// Extended DNS Error 15, "Blocked" (RFC 8914), as an EDNS option.
const BLOCKED_OPTION: [u8; 6] = [0, 15, 0, 2, 0, 15];

/// Extended DNS Error 6, "DNSSEC Bogus".
const BOGUS_OPTION: [u8; 6] = [0, 15, 0, 2, 0, 6];

/// The EDNS option that only fills up (RFC 7830), and the length that answers are filled up to.
const PADDING: u16 = 12;
const BLOCK: usize = 468;

/// How an answer reaches the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// Turns the stored answer in `stored` into the answer for this query, and copies it to `out`.
/// Returns its length. If it does not fit, the client is told to repeat the query over TCP.
pub(crate) fn finish(
    request: &[u8],
    query: &Query,
    transport: Transport,
    stored: &mut [u8],
    age: u32,
    longest: u32,
    out: &mut [u8],
) -> Option<usize> {
    let question = request.get(HEADER..query.question.end)?;
    patch(stored, query.header.id, question, age, longest).ok()?;
    let limit = match (transport, &query.edns) {
        (Transport::Tcp, _) => out.len(),
        (Transport::Udp, Some(edns)) => usize::from(edns.udp_size).clamp(CLASSIC, UDP).min(out.len()),
        (Transport::Udp, None) => CLASSIC.min(out.len()),
    };
    let edns = if query.edns.is_some() { EDNS } else { 0 };
    let fits = stored.len() + edns <= limit;
    let length = if fits { stored.len() } else { query.question.end };
    out.get_mut(..length)?.copy_from_slice(&stored[..length]);
    if !fits {
        out[6..HEADER].fill(0);
    }
    let code = Header::parse(stored).ok()?.rcode();
    let length = close(query, code, !fits, 0, length, out)?;
    // Only for clients that know this flag (RFC 6840).
    if fits
        && stored[3] & 0x20 != 0
        && (request[3] & 0x20 != 0 || query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok))
    {
        out[3] |= 0x20;
    }
    // Other failures are not stored.
    if code == rcode::SERVFAIL { add_option(query, &BOGUS_OPTION, length, out) } else { Some(length) }
}

/// An answer without records.
pub(crate) fn empty(request: &[u8], query: &Query, code: u8, out: &mut [u8]) -> Option<usize> {
    let end = start(request, query, out)?;
    close(query, code, false, 0, end, out)
}

/// The answer to a query with an EDNS version that does not exist: response code 16.
pub(crate) fn bad_version(request: &[u8], query: &Query, out: &mut [u8]) -> Option<usize> {
    let end = start(request, query, out)?;
    close(query, rcode::NOERROR, false, 1, end, out)
}

/// The answer to a query for any type (RFC 8482): one small record instead of everything there is.
pub(crate) fn any(request: &[u8], query: &Query, out: &mut [u8]) -> Option<usize> {
    let end = start(request, query, out)?;
    let record = b"\xc0\x0c\0\x0d\0\x01\0\0\x0e\x10\0\x09\x07RFC8482\0";
    out.get_mut(end..end + record.len())?.copy_from_slice(record);
    out[7] = 1;
    close(query, rcode::NOERROR, false, 0, end + record.len(), out)
}

/// The answer to a blocked query. `None`: no answer at all.
pub(crate) fn blocked(request: &[u8], query: &Query, answer: BlockAnswer, out: &mut [u8]) -> Option<usize> {
    let question = request.get(HEADER..query.question.end)?;
    let mut builder = Builder::new(out, query.header.id, 0, question).ok()?;
    let (v4, v6) = match answer {
        BlockAnswer::Null => (Some([0; 4]), Some([0; 16])),
        BlockAnswer::Address(v4, v6) => (Some(v4.octets()), Some(v6.octets())),
        BlockAnswer::AddressV4(v4) => (Some(v4.octets()), None),
        BlockAnswer::NoData | BlockAnswer::NxDomain | BlockAnswer::Refused => (None, None),
        BlockAnswer::Drop => return None,
    };
    let address = match query.question.qtype {
        qtype::A => v4.as_ref().map(|address| &address[..]),
        qtype::AAAA => v6.as_ref().map(|address| &address[..]),
        _ => None,
    };
    if let Some(address) = address {
        let (name, qtype) = (&query.question.name, query.question.qtype);
        builder.record(1, name, qtype, 1, BLOCKED, |data| data.bytes(address)).ok()?;
    }
    let code = match answer {
        BlockAnswer::NxDomain => rcode::NXDOMAIN,
        BlockAnswer::Refused => rcode::REFUSED,
        _ => rcode::NOERROR,
    };
    let length = close(query, code, false, 0, builder.finish(), out)?;
    add_option(query, &BLOCKED_OPTION, length, out)
}

/// Adds an option to the EDNS record, if there is one.
fn add_option(query: &Query, option: &[u8; 6], length: usize, out: &mut [u8]) -> Option<usize> {
    if query.edns.is_none() {
        return Some(length);
    }
    out.get_mut(length..length + option.len())?.copy_from_slice(option);
    // The EDNS record is the last one, and its length stands at its end.
    out[length - 1] = option.len() as u8;
    Some(length + option.len())
}

/// Fills an answer up to a multiple of 468 bytes (RFC 8467), if the client has filled up its query.
pub(crate) fn pad(request: &[u8], answer: &mut Vec<u8>) {
    let padded = |query: Query| query.edns.is_some_and(|edns| edns.option(request, PADDING).is_some());
    if !Query::parse(request).is_ok_and(padded) {
        return;
    }
    // The EDNS record is the last one. Without one, there is no place for an option.
    let (Ok(header), Ok(question)) = (Header::parse(answer), Question::parse(answer)) else { return };
    let last = Records::after_question(answer, &header, &question).flatten().last();
    let Some(record) = last.filter(|record| record.rtype == qtype::OPT) else { return };
    let start = answer.len() + 4;
    let missing = start.next_multiple_of(BLOCK).min(MAX_MESSAGE).saturating_sub(start);
    let options = record.data.len() + 4 + missing;
    if start + missing > MAX_MESSAGE {
        return;
    }
    answer.extend(PADDING.to_be_bytes());
    answer.extend((missing as u16).to_be_bytes());
    answer.resize(start + missing, 0);
    answer[record.data.start - 2..record.data.start].copy_from_slice(&(options as u16).to_be_bytes());
}

/// The answer to something that is not a proper query. `None`: no answer at all.
pub(crate) fn refuse(request: &[u8], error: Error, out: &mut [u8]) -> Option<usize> {
    let code = match error {
        // An answer to an answer could go back and forth for ever.
        Error::NotAQuery => return None,
        Error::Opcode => rcode::NOTIMP,
        _ => rcode::FORMERR,
    };
    let header = request.get(..HEADER)?;
    let out = out.get_mut(..HEADER)?;
    out.fill(0);
    out[..2].copy_from_slice(&header[..2]);
    out[2] = 0x80 | header[2] & 0x79;
    out[3] = code;
    Some(HEADER)
}

fn start(request: &[u8], query: &Query, out: &mut [u8]) -> Option<usize> {
    let end = query.question.end;
    out.get_mut(..end)?.copy_from_slice(request.get(..end)?);
    out[6..HEADER].fill(0);
    Some(end)
}

/// Sets the flags and adds the EDNS record.
fn close(query: &Query, code: u8, cut: bool, extended: u8, length: usize, out: &mut [u8]) -> Option<usize> {
    let header = query.header;
    out[2] = 0x80 | u8::from(cut) << 1 | u8::from(header.recursion_desired());
    out[3] = 0x80 | u8::from(header.checking_disabled()) << 4 | code;
    let Some(edns) = &query.edns else { return Some(length) };
    let [size_high, size_low] = (UDP as u16).to_be_bytes();
    let wants = u8::from(edns.dnssec_ok) << 7;
    let record = [0, 0, qtype::OPT as u8, size_high, size_low, extended, 0, wants, 0, 0, 0];
    out.get_mut(length..length + EDNS)?.copy_from_slice(&record);
    // The answers of this program have no other additional record.
    out[10..HEADER].copy_from_slice(&[0, 1]);
    Some(length + EDNS)
}
