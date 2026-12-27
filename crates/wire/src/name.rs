use std::fmt;
use std::hash::{Hash, Hasher};

use crate::{Error, HEADER};

/// Longest name in wire format, with all length bytes and the root.
pub const MAX_NAME: usize = 255;

/// A name in uncompressed wire format and in lower case, so that equal names have equal bytes.
#[derive(Clone, Copy)]
pub struct Name {
    length: u8,
    bytes: [u8; MAX_NAME],
}

impl Name {
    /// The root.
    pub const ROOT: Name = Name { length: 1, bytes: [0; MAX_NAME] };

    /// Reads the name at `at`. Also returns the position after it.
    ///
    /// Each pointer must lead to a place before the part that contains it, and what it leads to must
    /// end before that part. So a name can neither loop nor cover the record it belongs to.
    pub fn parse(message: &[u8], at: usize) -> Result<(Name, usize), Error> {
        let (mut name, after) = Name::parse_spelled(message, at)?;
        // A length byte is at most 63, below every letter, so it stays as it is.
        name.bytes.make_ascii_lowercase();
        Ok((name, after))
    }

    /// Like [`Name::parse`], but keeps upper case. Only for copying a name, never for comparing it.
    pub(crate) fn parse_spelled(message: &[u8], at: usize) -> Result<(Name, usize), Error> {
        let mut name = Name { length: 0, bytes: [0; MAX_NAME] };
        let mut filled = 0;
        let mut position = at;
        let mut part = at;
        let mut after = None;
        let mut limit = message.len();
        loop {
            let length = *message.get(position).ok_or(Error::Length)?;
            match length >> 6 {
                0 => {
                    let label = crate::slice(message, position, usize::from(length) + 1)?;
                    if position + label.len() > limit {
                        return Err(Error::Name);
                    }
                    let target = name.bytes.get_mut(filled..filled + label.len()).ok_or(Error::Name)?;
                    target.copy_from_slice(label);
                    filled += label.len();
                    position += label.len();
                    if length == 0 {
                        name.length = filled as u8;
                        return Ok((name, after.unwrap_or(position)));
                    }
                }
                3 => {
                    let target = usize::from(crate::u16_at(message, position)? & 0x3fff);
                    if target < HEADER || target >= part || position + 2 > limit {
                        return Err(Error::Name);
                    }
                    limit = part;
                    after.get_or_insert(position + 2);
                    position = target;
                    part = target;
                }
                _ => return Err(Error::Name),
            }
        }
    }

    /// Reads a name in text form, with or without the dot at the end. `\.` and `\ddd` are understood.
    pub fn from_text(text: &str) -> Result<Name, Error> {
        if text == "." {
            return Ok(Name::ROOT);
        }
        let text = text.as_bytes();
        let mut name = Name { length: 0, bytes: [0; MAX_NAME] };
        let (mut start, mut filled, mut at) = (0, 1, 0);
        while at < text.len() {
            let byte = match text[at] {
                b'.' => {
                    name.close_label(start, filled)?;
                    start = filled;
                    filled += 1;
                    at += 1;
                    continue;
                }
                b'\\' => {
                    let (byte, used) = unescape(&text[at + 1..])?;
                    at += used;
                    byte
                }
                byte => byte,
            };
            *name.bytes.get_mut(filled).ok_or(Error::Name)? = byte.to_ascii_lowercase();
            filled += 1;
            at += 1;
        }
        if filled == start + 1 {
            // Ended with a dot, or empty.
            if start == 0 {
                return Err(Error::Name);
            }
        } else {
            name.close_label(start, filled)?;
            start = filled;
        }
        *name.bytes.get_mut(start).ok_or(Error::Name)? = 0;
        name.length = (start + 1) as u8;
        Ok(name)
    }

    fn close_label(&mut self, start: usize, end: usize) -> Result<(), Error> {
        let length = end - start - 1;
        if length == 0 || length > 63 {
            return Err(Error::Name);
        }
        self.bytes[start] = length as u8;
        Ok(())
    }

    /// The name in wire format.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }

    /// The name itself, then each parent domain up to the root, all in wire format.
    pub fn suffixes(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = Some(self.as_bytes());
        std::iter::from_fn(move || {
            let current = rest?;
            rest = match current[0] {
                0 => None,
                length => Some(&current[usize::from(length) + 1..]),
            };
            Some(current)
        })
    }

    /// The labels from left to right, without the root.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        self.suffixes().filter(|suffix| suffix[0] != 0).map(|suffix| &suffix[1..=usize::from(suffix[0])])
    }

    /// Whether this is `domain` or a name below it.
    pub fn is_within(&self, domain: &Name) -> bool {
        self.suffixes().any(|suffix| suffix == domain.as_bytes())
    }
}

fn unescape(text: &[u8]) -> Result<(u8, usize), Error> {
    match text {
        [a @ b'0'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', ..] => {
            let value = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
            Ok((u8::try_from(value).map_err(|_| Error::Name)?, 3))
        }
        [b'0'..=b'9', ..] | [] => Err(Error::Name),
        [byte, ..] => Ok((*byte, 1)),
    }
}

/// Text form without the dot at the end. Everything outside printable ASCII is escaped, so a hostile
/// name cannot send control characters to a terminal or a log.
impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.length == 1 {
            return f.write_str(".");
        }
        for (index, label) in self.labels().enumerate() {
            if index > 0 {
                f.write_str(".")?;
            }
            for &byte in label {
                match byte {
                    b'.' | b'\\' => write!(f, "\\{}", char::from(byte))?,
                    b'!'..=b'~' => write!(f, "{}", char::from(byte))?,
                    _ => write!(f, "\\{byte:03}")?,
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}
