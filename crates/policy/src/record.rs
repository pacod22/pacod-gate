//! The data of own records, in the notation of a zone file.

use std::net::{Ipv4Addr, Ipv6Addr};

use pacod_gate_wire::{Name, qtype};

/// Longest text of one record.
const MAX_TEXT: usize = 4096;

/// The data of a record, checked and in wire format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordData {
    pub(crate) rtype: u16,
    pub(crate) bytes: Vec<u8>,
}

impl RecordData {
    /// Reads the data of a record of type `rtype`: A, AAAA, CNAME, PTR, SRV, MX, TXT, CAA or NAPTR.
    ///
    /// Names are always complete, with or without a dot at the end.
    pub fn parse(rtype: &str, text: &str) -> Result<RecordData, &'static str> {
        if text.len() > MAX_TEXT {
            return Err("it is longer than 4096 characters");
        }
        let words = words(text)?;
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let mut bytes = Vec::new();
        let rtype = match (rtype, &words[..]) {
            ("A", [address]) => {
                bytes.extend(address.parse::<Ipv4Addr>().map_err(|_| "it is not an IPv4 address")?.octets());
                qtype::A
            }
            ("AAAA", [address]) => {
                bytes.extend(address.parse::<Ipv6Addr>().map_err(|_| "it is not an IPv6 address")?.octets());
                qtype::AAAA
            }
            ("CNAME" | "PTR", [target]) => {
                bytes.extend(name(target)?.as_bytes());
                if rtype == "PTR" { qtype::PTR } else { qtype::CNAME }
            }
            ("MX", [preference, server]) => {
                bytes.extend(number(preference)?);
                bytes.extend(name(server)?.as_bytes());
                qtype::MX
            }
            ("SRV", [priority, weight, port, server]) => {
                for value in [priority, weight, port] {
                    bytes.extend(number(value)?);
                }
                bytes.extend(name(server)?.as_bytes());
                qtype::SRV
            }
            ("TXT", [_, ..]) => {
                for text in &words {
                    string(text, &mut bytes)?;
                }
                qtype::TXT
            }
            ("CAA", [flags, tag, value]) => {
                let [0, flags] = number(flags)? else { return Err("the flags are above 255") };
                if tag.is_empty() || tag.len() > 15 || !tag.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                    return Err("the tag is not made of 1 to 15 letters and digits");
                }
                bytes.extend([flags, tag.len() as u8]);
                bytes.extend(tag.bytes());
                bytes.extend(unescape(value)?);
                qtype::CAA
            }
            ("NAPTR", [order, preference, flags, service, expression, replacement]) => {
                bytes.extend(number(order)?);
                bytes.extend(number(preference)?);
                for text in [flags, service, expression] {
                    string(text, &mut bytes)?;
                }
                bytes.extend(name(replacement)?.as_bytes());
                qtype::NAPTR
            }
            ("A" | "AAAA" | "CNAME" | "PTR" | "MX" | "SRV" | "TXT" | "CAA" | "NAPTR", _) => {
                return Err("the number of fields is wrong");
            }
            _ => return Err("this record type is not supported"),
        };
        Ok(RecordData { rtype, bytes })
    }

    /// The type.
    pub fn rtype(&self) -> u16 {
        self.rtype
    }

    /// The data in wire format, names without pointers.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The name a CNAME or PTR record points to.
    pub(crate) fn target(&self) -> Option<Name> {
        let points = matches!(self.rtype, qtype::CNAME | qtype::PTR);
        points.then(|| Name::parse(&self.bytes, 0).ok()).flatten().map(|(name, _)| name)
    }
}

/// Splits at spaces outside quotation marks. Escapes stay as they are.
fn words(text: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut rest = text.trim_matches([' ', '\t']);
    while !rest.is_empty() {
        let quoted = rest.strip_prefix('"');
        let inside = quoted.unwrap_or(rest);
        let mut escaped = false;
        let mut end = None;
        for (at, letter) in inside.char_indices() {
            match letter {
                _ if letter.is_control() && letter != '\t' => return Err("it contains a control character"),
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' if quoted.is_some() => end = Some(at),
                ' ' | '\t' if quoted.is_none() => end = Some(at),
                '"' | ';' | '(' | ')' if quoted.is_none() => {
                    return Err("quotation marks, semicolons and brackets must stand inside quotation marks");
                }
                _ => {}
            }
            if end.is_some() {
                break;
            }
        }
        if escaped || (quoted.is_some() && end.is_none()) {
            return Err("it ends inside quotation marks or after a backslash");
        }
        let end = end.unwrap_or(inside.len());
        words.push(inside[..end].into());
        rest = &inside[end..];
        if quoted.is_some() {
            rest = &rest[1..];
            if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
                return Err("a space is missing after quotation marks");
            }
        }
        rest = rest.trim_start_matches([' ', '\t']);
    }
    Ok(words)
}

fn name(text: &str) -> Result<Name, &'static str> {
    if !text.is_ascii() {
        return Err("a name with other letters must be written in its xn-- form");
    }
    Name::from_text(text).map_err(|_| "it contains a wrong name")
}

fn number(text: &str) -> Result<[u8; 2], &'static str> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    let value = digits.then(|| text.parse::<u16>().ok()).flatten();
    value.map(u16::to_be_bytes).ok_or("a number is not between 0 and 65535")
}

/// Adds a text with its length in front.
fn string(text: &str, bytes: &mut Vec<u8>) -> Result<(), &'static str> {
    let text = unescape(text)?;
    bytes.push(u8::try_from(text.len()).map_err(|_| "a text is longer than 255 characters; split it into several")?);
    bytes.extend(text);
    Ok(())
}

/// Replaces `\ddd` by the byte with this number and `\x` by x.
fn unescape(text: &str) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, after @ ..] = rest {
        (rest, _) = match (first, after) {
            (b'\\', [a @ b'0'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', after @ ..]) => {
                let value = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
                (after, bytes.push(u8::try_from(value).map_err(|_| "a number after a backslash is above 255")?))
            }
            (b'\\', [b'0'..=b'9', ..] | []) => return Err("three digits must follow a backslash and a digit"),
            (b'\\', [byte, after @ ..]) => (after, bytes.push(*byte)),
            _ => (after, bytes.push(*first)),
        };
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_becomes_wire_format() {
        for (rtype, text, expected) in [
            ("A", "192.0.2.1", &b"\xc0\0\x02\x01"[..]),
            ("AAAA", " ::1\t", b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01"),
            ("CNAME", "Www.example.", b"\x03www\x07example\0"),
            ("MX", "10 mail.example", b"\0\x0a\x04mail\x07example\0"),
            ("SRV", "0 5 389 a.example", b"\0\0\0\x05\x01\x85\x01a\x07example\0"),
            ("TXT", r#""a b" c "\"\065;" """#, b"\x03a b\x01c\x03\"A;\0"),
            ("CAA", r#"0 issue "ca.example""#, b"\0\x05issueca.example"),
            ("NAPTR", r#"1 2 "s" "SIP+D2U" "!^.*$!a\\1!" ."#, b"\0\x01\0\x02\x01s\x07SIP+D2U\x0a!^.*$!a\\1!\0"),
        ] {
            assert_eq!(RecordData::parse(rtype, text).expect("valid").bytes(), expected, "{rtype} {text}");
        }
    }

    #[test]
    fn wrong_data_is_refused() {
        let long = format!("\"{}\"", "x".repeat(256));
        let huge = "x ".repeat(3000);
        for (rtype, text) in [
            ("A", "192.0.2"),
            ("A", "192.0.2.1 192.0.2.2"),
            ("A", ""),
            ("AAAA", "192.0.2.1"),
            ("CNAME", "a..example"),
            ("CNAME", "bücher.example"),
            ("MX", "mail.example"),
            ("MX", "+1 mail.example"),
            ("SRV", "0 5 65536 a.example"),
            ("TXT", ""),
            ("TXT", "\"open"),
            ("TXT", "a\\"),
            ("TXT", "\\25"),
            ("TXT", "\\256"),
            ("TXT", "\"a\"b"),
            ("TXT", "a ; comment"),
            ("TXT", "\"a\nb\""),
            ("TXT", &long),
            ("TXT", &huge),
            ("CAA", "256 issue a"),
            ("CAA", "0 is-sue a"),
            ("NAPTR", "1 2 s t u"),
            ("SOA", "a b 1 2 3 4 5"),
            ("a", "192.0.2.1"),
        ] {
            assert!(RecordData::parse(rtype, text).is_err(), "{rtype} {text:.40}");
        }
    }
}
