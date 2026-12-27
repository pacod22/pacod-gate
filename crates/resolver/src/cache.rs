//! Complete answers in wire format, in a fixed amount of memory.
//!
//! Each of the 16 parts has its own lock, a ring of bytes and an index. A new answer overwrites the
//! oldest ones; an answer that is still asked for is moved to the front before that happens. After
//! the start, nothing is allocated.

use std::hash::{BuildHasher, RandomState};
use std::sync::{Mutex, MutexGuard, PoisonError};

use pacod_gate_wire::{MAX_NAME, Name};

const PARTS: usize = 16;
/// Entries per index bucket.
const WAYS: usize = 8;
/// Bytes of ring for each index entry: a small answer with its key and header.
const BYTES_PER_ENTRY: usize = 128;
const ENTRY_HEADER: usize = 16;
const KEY_TAIL: usize = 7;
/// Answers above this size are not stored: a few of them would push out thousands of others.
const MAX_ANSWER: usize = 4096;

/// What an answer depends on.
#[derive(Clone, Copy, Debug)]
pub struct Key<'a> {
    /// Name in the question.
    pub name: &'a Name,
    /// Type in the question.
    pub qtype: u16,
    /// Class in the question.
    pub qclass: u16,
    /// The client wants DNSSEC records.
    pub dnssec_ok: bool,
    /// The client checks DNSSEC itself.
    pub checking_disabled: bool,
    /// Which upstream or zone has answered, so that an internal answer never reaches the wrong client.
    pub source: u16,
}

impl Key<'_> {
    fn write<'b>(&self, buffer: &'b mut [u8; MAX_NAME + KEY_TAIL]) -> &'b [u8] {
        let name = self.name.as_bytes();
        let ([a, b], [c, d], [e, f]) = (self.qtype.to_be_bytes(), self.qclass.to_be_bytes(), self.source.to_be_bytes());
        let flags = u8::from(self.dnssec_ok) | u8::from(self.checking_disabled) << 1;
        buffer[..name.len()].copy_from_slice(name);
        buffer[name.len()..name.len() + KEY_TAIL].copy_from_slice(&[a, b, c, d, e, f, flags]);
        &buffer[..name.len() + KEY_TAIL]
    }
}

/// An answer that was found. Its bytes are in the caller's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// Length of the answer.
    pub length: usize,
    /// Seconds since it was stored.
    pub age: u32,
    /// Its lifetime has ended. Only for use when no upstream answers.
    pub stale: bool,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    hash: u32,
    /// Position in the ring plus 1, counted from the start without wrapping. 0 is an empty slot.
    position: u64,
}

struct Part {
    ring: Box<[u8]>,
    index: Box<[[Slot; WAYS]]>,
    /// Where the next entry goes, counted without wrapping.
    head: u64,
}

struct Entry {
    stored: u32,
    ttl: u32,
    key: usize,
    answer: usize,
}

/// The cache. Times are seconds of any clock that does not run backwards.
pub struct Cache {
    parts: Box<[Mutex<Part>]>,
    hasher: RandomState,
    stale: u32,
}

impl Cache {
    /// Reserves about `bytes` bytes. Ended answers can be used for another `stale` seconds.
    pub fn new(bytes: usize, stale: u32) -> Cache {
        let entry = BYTES_PER_ENTRY + size_of::<Slot>();
        let entries = (bytes / PARTS / entry).max(WAYS * 4);
        let ring = (entries * BYTES_PER_ENTRY).max(MAX_ANSWER * 4);
        let part = || Part {
            ring: vec![0; ring].into(),
            index: vec![[Slot::default(); WAYS]; entries / WAYS].into(),
            head: 0,
        };
        let cache =
            Cache { parts: (0..PARTS).map(|_| Mutex::new(part())).collect(), hasher: RandomState::new(), stale };
        // Some systems allocate a lock when it is first used. This does it now.
        cache.clear();
        cache
    }

    /// Memory reserved for entries and index.
    pub fn bytes(&self) -> usize {
        self.parts
            .iter()
            .map(|part| lock(part))
            .map(|part| part.ring.len() + part.index.len() * size_of::<[Slot; WAYS]>())
            .sum()
    }

    /// Copies the answer for `key` into `out`.
    pub fn get(&self, key: &Key, now: u32, out: &mut [u8]) -> Option<Hit> {
        let mut buffer = [0; MAX_NAME + KEY_TAIL];
        let key = key.write(&mut buffer);
        let hash = self.hasher.hash_one(key);
        let mut part = lock(&self.parts[hash as usize % PARTS]);
        let (slot, entry) = part.find(hash, key)?;
        let age = now.saturating_sub(entry.stored);
        if age > entry.ttl.saturating_add(self.stale) {
            return None;
        }
        let start = part.index[slot.0][slot.1].position - 1;
        let answer = out.get_mut(..entry.answer)?;
        part.read(start + (ENTRY_HEADER + entry.key) as u64, answer);
        let stale = age >= entry.ttl;
        if !stale && part.is_endangered(slot.0, start) {
            part.write(slot, hash, &entry, key, answer);
        }
        Some(Hit { length: entry.answer, age, stale })
    }

    /// Stores an answer for `ttl` seconds. Too large ones are left out.
    pub fn put(&self, key: &Key, now: u32, ttl: u32, answer: &[u8]) {
        if ttl == 0 || answer.len() > MAX_ANSWER {
            return;
        }
        let mut buffer = [0; MAX_NAME + KEY_TAIL];
        let key = key.write(&mut buffer);
        let hash = self.hasher.hash_one(key);
        let mut part = lock(&self.parts[hash as usize % PARTS]);
        let slot = match part.find(hash, key) {
            Some((slot, _)) => slot,
            None => {
                let bucket = part.bucket(hash);
                let slots = part.index[bucket].iter().enumerate();
                (bucket, slots.min_by_key(|(_, slot)| slot.position).map_or(0, |(way, _)| way))
            }
        };
        part.write(slot, hash, &Entry { stored: now, ttl, key: key.len(), answer: answer.len() }, key, answer);
    }

    /// Forgets everything, for example after a change of the upstream servers.
    pub fn clear(&self) {
        for part in &self.parts {
            lock(part).index.fill([Slot::default(); WAYS]);
        }
    }
}

/// A thread that panicked cannot leave an entry that harms: every read checks position and key.
fn lock(part: &Mutex<Part>) -> MutexGuard<'_, Part> {
    part.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Part {
    fn bucket(&self, hash: u64) -> usize {
        (hash >> 4) as usize % self.index.len()
    }

    /// The place in the index and the entry, if it has not been overwritten.
    fn find(&self, hash: u64, key: &[u8]) -> Option<((usize, usize), Entry)> {
        let bucket = self.bucket(hash);
        self.index[bucket].iter().enumerate().find_map(|(way, slot)| {
            let start = slot.position.checked_sub(1)?;
            if slot.hash != (hash >> 32) as u32 || self.head - start > self.ring.len() as u64 {
                return None;
            }
            let mut header = [0; ENTRY_HEADER];
            self.read(start, &mut header);
            let [stored, ttl, key_length, answer] = *header.as_chunks::<4>().0 else { return None };
            let entry = Entry {
                stored: u32::from_le_bytes(stored),
                ttl: u32::from_le_bytes(ttl),
                key: u32::from_le_bytes(key_length) as usize,
                answer: u32::from_le_bytes(answer) as usize,
            };
            let mut stored_key = [0; MAX_NAME + KEY_TAIL];
            let stored_key = stored_key.get_mut(..entry.key)?;
            self.read(start + ENTRY_HEADER as u64, stored_key);
            (stored_key == key).then_some(((bucket, way), entry))
        })
    }

    /// Whether an entry in use should move to the front: soon the ring overwrites it, or newer
    /// entries fill its bucket. The second applies only after a quarter of the ring, so that eight
    /// popular names in one bucket do not push each other around with every query.
    fn is_endangered(&self, bucket: usize, start: u64) -> bool {
        let (passed, quarter) = (self.head - start, self.ring.len() as u64 / 4);
        let newer = self.index[bucket].iter().filter(|slot| slot.position > start + 1).count();
        passed > quarter * 3 || (passed > quarter && newer >= WAYS / 2)
    }

    fn write(&mut self, slot: (usize, usize), hash: u64, entry: &Entry, key: &[u8], answer: &[u8]) {
        let start = self.head;
        for number in [entry.stored, entry.ttl, key.len() as u32, answer.len() as u32] {
            self.append(&number.to_le_bytes());
        }
        self.append(key);
        self.append(answer);
        self.index[slot.0][slot.1] = Slot { hash: (hash >> 32) as u32, position: start + 1 };
    }

    fn append(&mut self, bytes: &[u8]) {
        let at = (self.head % self.ring.len() as u64) as usize;
        let first = bytes.len().min(self.ring.len() - at);
        self.ring[at..at + first].copy_from_slice(&bytes[..first]);
        self.ring[..bytes.len() - first].copy_from_slice(&bytes[first..]);
        self.head += bytes.len() as u64;
    }

    fn read(&self, position: u64, out: &mut [u8]) {
        let at = (position % self.ring.len() as u64) as usize;
        let first = out.len().min(self.ring.len() - at);
        let length = out.len();
        out[..first].copy_from_slice(&self.ring[at..at + first]);
        out[first..].copy_from_slice(&self.ring[..length - first]);
    }
}
