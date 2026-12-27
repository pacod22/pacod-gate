//! A stream that only somebody with the passphrase can read, and that nobody can change or shorten
//! without being noticed.
//!
//! The head contains the salt, so every file has a key of its own. Then come blocks, each sealed with
//! its number and with a mark on the last one. The head belongs to what every block is sealed with.

use std::io::{self, Read, Write};

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

use crate::login::{key_of, random};

const MAGIC: &[u8; 18] = b"pacod-gate backup\n";
const FORMAT: u8 = 1;
/// Memory in KB and rounds of Argon2id. More than for a login: whoever has the file can try as long as
/// they like, and nobody waits for it often.
const COST: (u32, u32) = (64 << 10, 3);
/// Magic, format, memory, rounds, salt.
const HEAD: usize = 18 + 1 + 4 + 4 + 16;
const BLOCK: usize = 64 << 10;
const TAG: usize = 16;

type Head = [u8; HEAD];

struct Sealer {
    key: LessSafeKey,
    head: Head,
    number: u32,
}

impl Sealer {
    fn new(head: Head, key: &[u8; 32]) -> Result<Sealer, String> {
        let key = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| "this key is not possible")?;
        Ok(Sealer { key: LessSafeKey::new(key), head, number: 0 })
    }

    /// Never the same twice with one key: every file has its own.
    fn nonce(&mut self, is_last: bool) -> io::Result<Nonce> {
        let mut nonce = [0; NONCE_LEN];
        nonce[..4].copy_from_slice(&self.number.to_be_bytes());
        nonce[4] = u8::from(is_last);
        self.number = self.number.checked_add(1).ok_or_else(|| io::Error::other("too many blocks"))?;
        Ok(Nonce::assume_unique_for_key(nonce))
    }
}

/// Seals what is written to it. Without [`Writer::end`], nobody accepts the result.
pub(super) struct Writer<W> {
    out: W,
    sealer: Sealer,
    block: Vec<u8>,
}

impl<W: FnMut(Vec<u8>) -> io::Result<()>> Writer<W> {
    pub(super) fn new(passphrase: &str, out: W) -> Result<Writer<W>, String> {
        let (memory, rounds) = COST;
        let salt = random::<16>()?;
        let mut head = [0; HEAD];
        head[..18].copy_from_slice(MAGIC);
        head[18] = FORMAT;
        head[19..23].copy_from_slice(&memory.to_be_bytes());
        head[23..27].copy_from_slice(&rounds.to_be_bytes());
        head[27..].copy_from_slice(&salt);
        Writer::with_key(head, &key_of(passphrase, &salt, memory, rounds)?, out)
    }

    fn with_key(head: Head, key: &[u8; 32], mut out: W) -> Result<Writer<W>, String> {
        let sealer = Sealer::new(head, key)?;
        out(head.to_vec()).map_err(|error| error.to_string())?;
        Ok(Writer { out, sealer, block: Vec::new() })
    }

    fn seal(&mut self, is_last: bool) -> io::Result<()> {
        let mut block = std::mem::take(&mut self.block);
        let (nonce, head) = (self.sealer.nonce(is_last)?, Aad::from(self.sealer.head));
        let sealed = self.sealer.key.seal_in_place_append_tag(nonce, head, &mut block);
        sealed.map_err(|_| io::Error::other("a block cannot be sealed"))?;
        (self.out)(block)
    }

    pub(super) fn end(mut self) -> io::Result<()> {
        self.seal(true)
    }
}

impl<W: FnMut(Vec<u8>) -> io::Result<()>> Write for Writer<W> {
    fn write(&mut self, content: &[u8]) -> io::Result<usize> {
        // A full block waits until more follows, because it could be the last one.
        if self.block.len() == BLOCK {
            self.seal(false)?;
        }
        if self.block.capacity() == 0 {
            self.block.reserve_exact(BLOCK + TAG);
        }
        let length = content.len().min(BLOCK - self.block.len());
        self.block.extend_from_slice(&content[..length]);
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Opens it again. Gives out only what was checked; the end is reached only if nothing is missing.
pub(super) struct Reader<R> {
    input: R,
    sealer: Sealer,
    /// Sealed blocks: the one that comes next, as far as it is read.
    next: Vec<u8>,
    block: Vec<u8>,
    done: usize,
    ended: bool,
}

impl<R: Read> Reader<R> {
    pub(super) fn new(passphrase: &str, mut input: R) -> Result<Reader<R>, String> {
        let mut head = [0; HEAD];
        if input.read_exact(&mut head).is_err() || head[..18] != *MAGIC {
            return Err("this is not a backup of pacod-gate".into());
        }
        if head[18] != FORMAT {
            return Err("this backup comes from a newer version of pacod-gate".into());
        }
        let number = |at: usize| u32::from_be_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
        let key = key_of(passphrase, &head[27..], number(19), number(23))?;
        Reader::with_key(head, &key, input)
    }

    fn with_key(head: Head, key: &[u8; 32], input: R) -> Result<Reader<R>, String> {
        let sealer = Sealer::new(head, key)?;
        let mut reader = Reader { input, sealer, next: Vec::new(), block: Vec::new(), done: 0, ended: false };
        reader.next = reader.fetch().map_err(|error| error.to_string())?;
        Ok(reader)
    }

    fn fetch(&mut self) -> io::Result<Vec<u8>> {
        let mut block = Vec::with_capacity(BLOCK + TAG);
        (&mut self.input).take((BLOCK + TAG) as u64).read_to_end(&mut block)?;
        Ok(block)
    }
}

impl<R: Read> Read for Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.done == self.block.len() {
            if self.ended {
                return Ok(0);
            }
            let after = self.fetch()?;
            let mut block = std::mem::replace(&mut self.next, after);
            self.ended = self.next.is_empty();
            let is_first = self.sealer.number == 0;
            let (nonce, head) = (self.sealer.nonce(self.ended)?, Aad::from(self.sealer.head));
            let length = self.sealer.key.open_in_place(nonce, head, &mut block).map(|content| content.len());
            let length = length.map_err(|_| {
                let first = "the passphrase is wrong, or the backup is damaged";
                io::Error::other(if is_first { first } else { "the backup is damaged or not complete" })
            })?;
            block.truncate(length);
            (self.block, self.done) = (block, 0);
        }
        let length = out.len().min(self.block.len() - self.done);
        out[..length].copy_from_slice(&self.block[self.done..self.done + length]);
        self.done += length;
        Ok(length)
    }
}

/// Any content behind a head, with a known key. The slow way to the key would leave no time for anything
/// else.
#[cfg(fuzzing)]
pub(super) fn fuzz(content: &[u8]) -> Result<(), String> {
    let mut reader = Reader::with_key([0; HEAD], &[7; 32], content)?;
    io::copy(&mut reader, &mut io::sink()).map(drop).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With a known key: the way from a passphrase to a key is slow on purpose.
    fn seal(content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let write = |part| {
            out.extend(part);
            Ok(())
        };
        let mut writer = Writer::with_key([1; HEAD], &[7; 32], write).expect("a key");
        writer.write_all(content).expect("sealed");
        writer.end().expect("sealed");
        out
    }

    fn open(sealed: &[u8]) -> Result<Vec<u8>, String> {
        let (head, rest) = sealed.split_first_chunk().ok_or("no head")?;
        let mut content = Vec::new();
        let mut reader = Reader::with_key(*head, &[7; 32], rest)?;
        reader.read_to_end(&mut content).map_err(|error| error.to_string())?;
        Ok(content)
    }

    #[test]
    fn every_length_comes_back() {
        for length in [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 3 * BLOCK] {
            let content: Vec<u8> = (0..length).map(|at| (at * 7 % 251) as u8).collect();
            let sealed = seal(&content);
            assert_eq!(sealed.len(), HEAD + length + TAG * length.div_ceil(BLOCK).max(1));
            assert_eq!(open(&sealed), Ok(content), "{length}");
        }
    }

    #[test]
    fn a_change_is_noticed() {
        let sealed = seal(&[5; 3 * BLOCK - 10]);
        let (one, two) = (HEAD + BLOCK + TAG, HEAD + 2 * (BLOCK + TAG));
        // In the head, in the first block, in the second one, in the last one, and in its mark.
        for at in [0, 30, HEAD, one + 5, two, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(open(&changed).is_err(), "byte {at}");
        }
        // Cut off, also exactly between two blocks, and with something added.
        for length in [0, 5, HEAD, HEAD + 3, one, two, sealed.len() - 1] {
            assert!(open(&sealed[..length]).is_err(), "{length} bytes");
        }
        assert!(open(&[&sealed[..], b"x"].concat()).is_err());
        let swapped = [&sealed[..HEAD], &sealed[one..two], &sealed[HEAD..one], &sealed[two..]].concat();
        assert!(open(&swapped).is_err());
    }

    #[test]
    fn only_the_passphrase_opens_it_and_every_file_has_its_own_key() {
        let seal = || {
            let mut out = Vec::new();
            let write = |part| {
                out.extend(part);
                Ok(())
            };
            Writer::new("a long passphrase", write).expect("a key").end().expect("sealed");
            out
        };
        let read = |passphrase: &str, sealed: &[u8]| {
            let mut reader = Reader::new(passphrase, sealed)?;
            io::copy(&mut reader, &mut io::sink()).map_err(|error| error.to_string())
        };
        let mut sealed = seal();
        assert_ne!(sealed, seal());
        assert_eq!(read("a long passphrase", &sealed), Ok(0));
        assert!(read("a wrong passphrase", &sealed).expect_err("wrong").contains("passphrase"));
        // A foreign head must not ask for all memory.
        sealed[19..23].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(read("a long passphrase", &sealed).expect_err("too much").contains("not possible"));
        sealed[18] = 2;
        assert!(read("a long passphrase", &sealed).expect_err("newer").contains("newer version"));
        assert!(read("a long passphrase", &[0; 500]).expect_err("something else").contains("not a backup"));
    }
}
