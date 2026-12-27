use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use pacod_gate_wire::Name;

use crate::format::{Cause, MAGIC, Status, VERSION, checksum, put};
use crate::top::Top;

/// Memory for queries that are not written yet. There are two of these.
const BUFFER: usize = 512 << 10;
/// Longest time until a query is on the disk.
const FLUSH: Duration = Duration::from_secs(5);
const HOUR: i64 = 3_600_000;
/// Bytes of a query in the buffer without its name.
const FIXED: usize = 46;
/// Different names and clients that one file can hold. They need memory while it is written.
const MAX_NAMES: usize = 100_000;
const MAX_CLIENTS: usize = 10_000;
/// The current hour may use this part of all the space, so that a flood cannot push out the log of
/// the last days at once.
const PART: u64 = 16;
const TOP: usize = 200;

/// How much is stored. What is hidden does not even reach the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Level {
    /// Everything.
    Full = 0,
    /// Without names.
    NoDomains = 1,
    /// Without clients.
    NoClients = 2,
    /// Without both.
    Anonymous = 3,
    /// Only how many.
    Counters = 4,
    /// Nothing.
    Off = 5,
}

impl Level {
    /// Reads the word that the configuration uses.
    pub fn parse(text: &str) -> Option<Level> {
        Some(match text {
            "full" => Level::Full,
            "no-domains" => Level::NoDomains,
            "no-clients" => Level::NoClients,
            "anonymous" => Level::Anonymous,
            "counters" => Level::Counters,
            "off" => Level::Off,
            _ => return None,
        })
    }

    fn from_number(number: u8) -> Level {
        [Level::Full, Level::NoDomains, Level::NoClients, Level::Anonymous, Level::Counters]
            .get(usize::from(number))
            .copied()
            .unwrap_or(Level::Off)
    }
}

/// Where and how much.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The directory for the files. It must exist.
    pub directory: PathBuf,
    /// How much of each query.
    pub level: Level,
    /// Files are removed after this many days.
    pub days: u32,
    /// Most bytes of all files together.
    pub limit: u64,
}

/// A query that has been answered.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// Milliseconds since 1970.
    pub time: i64,
    /// Who asked.
    pub client: IpAddr,
    /// The name.
    pub name: &'a Name,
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

/// Numbers since the start of the process. They name nobody and nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Queries by [`Status`], in the order of its numbers.
    pub status: [u64; 6],
    /// Queries that are missing in the log, because the buffer, a file or the disk was full.
    pub skipped: u64,
    /// Whether the last attempt to write has failed.
    pub failing: bool,
}

struct Shared {
    level: AtomicU8,
    days: AtomicU32,
    limit: AtomicU64,
    buffer: Mutex<Buffer>,
    wake: Condvar,
    /// Somebody waits until everything so far is in the file.
    written: Condvar,
    status: [AtomicU64; 6],
    skipped: AtomicU64,
    failing: AtomicBool,
    tops: Mutex<[Top; 3]>,
}

struct Buffer {
    bytes: Vec<u8>,
    /// Queries that found no room since the last time it was emptied.
    skipped: u64,
    stop: bool,
    flush: bool,
    /// How often the buffer was emptied, and how often its content has been dealt with completely.
    taken: u64,
    done: u64,
}

/// Collects queries and writes them with a thread of its own.
pub struct Log {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Log {
    /// Starts the thread.
    pub fn start(settings: Settings) -> io::Result<Log> {
        let shared = Arc::new(Shared {
            level: AtomicU8::new(settings.level as u8),
            days: AtomicU32::new(settings.days),
            limit: AtomicU64::new(settings.limit),
            buffer: Mutex::new(Buffer {
                bytes: Vec::with_capacity(BUFFER),
                skipped: 0,
                stop: false,
                flush: false,
                taken: 0,
                done: 0,
            }),
            wake: Condvar::new(),
            written: Condvar::new(),
            status: Default::default(),
            skipped: AtomicU64::new(0),
            failing: AtomicBool::new(false),
            tops: Mutex::new([Top::new(TOP), Top::new(TOP), Top::new(TOP)]),
        });
        let writer = shared.clone();
        let thread = thread::Builder::new().name("log".into()).spawn(move || write(&writer, settings.directory))?;
        Ok(Log { shared, thread: Some(thread) })
    }

    /// Notes a query. Does not wait for the disk and does not allocate.
    pub fn add(&self, entry: &Entry) {
        let level = Level::from_number(self.shared.level.load(Ordering::Relaxed));
        if level == Level::Off {
            return;
        }
        self.shared.status[entry.status as usize].fetch_add(1, Ordering::Relaxed);
        if level == Level::Counters {
            return;
        }
        let name = match level {
            Level::Full | Level::NoClients => entry.name.as_bytes(),
            _ => &[],
        };
        let client = match level {
            Level::Full | Level::NoDomains => number(entry.client),
            _ => 0,
        };
        let (kind, cause) = entry.cause.numbers();
        let mut fixed = [0; FIXED];
        fixed[..8].copy_from_slice(&entry.time.to_le_bytes());
        fixed[8..24].copy_from_slice(&client.to_be_bytes());
        fixed[24..26].copy_from_slice(&entry.qtype.to_le_bytes());
        fixed[26] = (entry.status as u8) << 4 | entry.rcode & 15;
        fixed[27] = kind;
        fixed[28..32].copy_from_slice(&cause.to_le_bytes());
        fixed[32..36].copy_from_slice(&entry.micros.to_le_bytes());
        // A name has at most 255 bytes. The last byte is spare.
        fixed[36] = name.len() as u8;
        fixed[38..].copy_from_slice(&entry.version.to_le_bytes());
        let mut buffer = lock(&self.shared.buffer);
        if buffer.bytes.len() + FIXED + name.len() > BUFFER {
            buffer.skipped += 1;
            return;
        }
        let before = buffer.bytes.len();
        buffer.bytes.extend_from_slice(&fixed);
        buffer.bytes.extend_from_slice(name);
        if before < BUFFER / 2 && buffer.bytes.len() >= BUFFER / 2 {
            self.shared.wake.notify_one();
        }
    }

    /// Changes how much is stored, from the next query on, and how long and how much is kept, from
    /// the next file on.
    pub fn configure(&self, level: Level, days: u32, limit: u64) {
        self.shared.level.store(level as u8, Ordering::Relaxed);
        self.shared.days.store(days, Ordering::Relaxed);
        self.shared.limit.store(limit, Ordering::Relaxed);
    }

    /// Waits until everything noted so far is in the file, but at most `longest`.
    pub fn flush(&self, longest: Duration) {
        let mut buffer = lock(&self.shared.buffer);
        buffer.flush = true;
        // What the thread is writing now was taken before.
        let wanted = buffer.taken + 1;
        self.shared.wake.notify_one();
        let wait = self.shared.written.wait_timeout_while(buffer, longest, |buffer| buffer.done < wanted);
        drop(wait);
    }

    /// The numbers so far.
    pub fn counters(&self) -> Counters {
        let failing = self.shared.failing.load(Ordering::Acquire);
        Counters {
            status: std::array::from_fn(|number| self.shared.status[number].load(Ordering::Relaxed)),
            skipped: self.shared.skipped.load(Ordering::Relaxed),
            failing,
        }
    }

    /// The most frequent names, blocked names and clients, as far as the level shows them.
    pub fn top(&self, count: usize) -> [Vec<(String, u64)>; 3] {
        let tops = lock(&self.shared.tops);
        let name = |key: &[u8]| Name::parse(key, 0).map_or_else(|_| "?".into(), |(name, _)| name.to_string());
        let client = |key: &[u8]| {
            let address = key.try_into().map(|key: [u8; 16]| IpAddr::from(Ipv6Addr::from(key)).to_canonical());
            address.map_or_else(|_| "?".into(), |address| address.to_string())
        };
        let list = |top: &Top, text: &dyn Fn(&[u8]) -> String| {
            top.first(count).into_iter().map(|(key, count)| (text(key), count)).collect()
        };
        [list(&tops[0], &name), list(&tops[1], &name), list(&tops[2], &client)]
    }
}

/// Everything that was noted is written before the thread ends.
impl Drop for Log {
    fn drop(&mut self) {
        lock(&self.shared.buffer).stop = true;
        self.shared.wake.notify_one();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 0 is nobody, so `::` cannot be told from a hidden client; it never asks.
fn number(address: IpAddr) -> u128 {
    match address.to_canonical() {
        IpAddr::V4(address) => address.to_ipv6_mapped().into(),
        IpAddr::V6(address) => address.into(),
    }
}

/// All log files in a directory with the start of their hour in milliseconds, the oldest first.
pub fn files(directory: &Path) -> io::Result<Vec<(i64, PathBuf)>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let parts = name.to_str().and_then(|name| name.strip_suffix(".log")?.split_once('-'));
        let numbers = parts.and_then(|(hour, part)| Some((hour.parse::<i64>().ok()?, part.parse::<u32>().ok()?)));
        if let Some((hour, part)) = numbers
            && (0..1 << 40).contains(&hour)
        {
            found.push((hour * HOUR, part, entry.path()));
        }
    }
    found.sort_unstable();
    Ok(found.into_iter().map(|(hour, _, path)| (hour, path)).collect())
}

/// The file of the current hour.
struct Current {
    hour: i64,
    file: File,
    size: u64,
    version: u64,
    names: HashMap<u64, u32>,
    clients: HashMap<u128, u32>,
}

struct Writer<'a> {
    shared: &'a Shared,
    directory: PathBuf,
    current: Option<Current>,
    hasher: RandomState,
    /// Queries that are missing and not noted in a file yet.
    skipped: u64,
    /// Queries that are missing and not counted for the administrator yet.
    lost: u64,
}

fn write(shared: &Shared, directory: PathBuf) {
    let mut writer = Writer { shared, directory, current: None, hasher: RandomState::new(), skipped: 0, lost: 0 };
    let mut bytes = Vec::with_capacity(BUFFER);
    // Files of the last run may have become too old in the meantime.
    let _ = writer.clean(i64::MAX);
    loop {
        let stop = {
            let mut buffer = lock(&shared.buffer);
            if !buffer.stop && !buffer.flush && buffer.bytes.len() < BUFFER / 2 {
                buffer = shared.wake.wait_timeout(buffer, FLUSH).unwrap_or_else(PoisonError::into_inner).0;
            }
            std::mem::swap(&mut buffer.bytes, &mut bytes);
            buffer.flush = false;
            buffer.taken += 1;
            writer.skipped += buffer.skipped;
            shared.skipped.fetch_add(std::mem::take(&mut buffer.skipped), Ordering::Relaxed);
            buffer.stop
        };
        count(&bytes, &shared.tops);
        let mut rest = &bytes[..];
        // Each round writes the queries of one hour.
        while !rest.is_empty() {
            let result = writer.write(&mut rest);
            if result.is_err() {
                // No room on the disk, for example. The queries are lost, the DNS server goes on.
                let lost = queries(rest).count() as u64;
                writer.skipped += lost;
                writer.lost += lost;
                writer.current = None;
                rest = &[];
            }
            shared.skipped.fetch_add(std::mem::take(&mut writer.lost), Ordering::Relaxed);
            // After the number, so that whoever sees the failure also sees what it has cost.
            shared.failing.store(result.is_err(), Ordering::Release);
        }
        bytes.clear();
        lock(&shared.buffer).done += 1;
        shared.written.notify_all();
        if stop {
            return;
        }
    }
}

/// A query in the buffer.
struct Query<'a> {
    fixed: &'a [u8; FIXED],
    name: &'a [u8],
}

fn queries(bytes: &[u8]) -> impl Iterator<Item = Query<'_>> {
    let mut rest = bytes;
    std::iter::from_fn(move || {
        let (fixed, after) = rest.split_first_chunk::<FIXED>()?;
        let (name, after) = after.split_at_checked(fixed[36].into())?;
        rest = after;
        Some(Query { fixed, name })
    })
}

fn count(bytes: &[u8], tops: &Mutex<[Top; 3]>) {
    let mut tops = lock(tops);
    for query in queries(bytes) {
        if !query.name.is_empty() {
            tops[0].add(query.name);
            if query.fixed[26] >> 4 == Status::Blocked as u8 {
                tops[1].add(query.name);
            }
        }
        if query.fixed[8..24] != [0; 16] {
            tops[2].add(&query.fixed[8..24]);
        }
    }
}

impl Writer<'_> {
    /// Writes one block with the queries of one hour and removes them from `bytes`.
    fn write(&mut self, bytes: &mut &[u8]) -> io::Result<()> {
        let time = |query: &Query| i64::from_le_bytes(*query.fixed.first_chunk().unwrap_or(&[0; 8]));
        let Some(hour) = queries(bytes).next().map(|query| time(&query).max(0) / HOUR) else { return Ok(()) };
        if self.current.as_ref().is_none_or(|current| current.hour != hour) {
            self.open(hour)?;
        }
        let limit = self.shared.limit.load(Ordering::Relaxed) / PART;
        let Some(current) = &mut self.current else { return Ok(()) };
        let mut block = vec![0; 8];
        let mut used = 0;
        let mut full = false;
        for query in queries(bytes) {
            if time(&query).max(0) / HOUR != hour {
                break;
            }
            used += FIXED + query.name.len();
            // Leaves room for the number of queries that are not stored.
            if full || current.size + block.len() as u64 + 400 > limit {
                full = true;
                self.skipped += 1;
                self.lost += 1;
                continue;
            }
            current.add(&mut block, &query, &self.hasher);
        }
        *bytes = &bytes[used..];
        // At most once in each block, and at the limit only while a little room is left.
        if self.skipped > 0 && current.size + (block.len() as u64) < limit {
            block.push(4);
            put(&mut block, std::mem::take(&mut self.skipped));
        } else if full {
            self.skipped = 0;
        }
        if block.len() == 8 {
            return Ok(());
        }
        let length = (block.len() - 8) as u32;
        let sum = checksum(&block[8..]);
        block[..4].copy_from_slice(&length.to_le_bytes());
        block[4..8].copy_from_slice(&sum.to_le_bytes());
        current.file.write_all(&block)?;
        current.size += block.len() as u64;
        Ok(())
    }

    /// Starts a file. After a restart, the same hour gets another one.
    fn open(&mut self, hour: i64) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        self.current = None;
        self.clean(hour)?;
        for part in 0..10_000 {
            let path = self.directory.join(format!("{hour}-{part}.log"));
            let mut file = match OpenOptions::new().write(true).create_new(true).mode(0o640).open(path) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                result => result?,
            };
            let mut start = [0; 16];
            start[..8].copy_from_slice(MAGIC);
            start[8..12].copy_from_slice(&VERSION.to_le_bytes());
            file.write_all(&start)?;
            let (names, clients) = (HashMap::new(), HashMap::new());
            self.current = Some(Current { hour, file, size: 16, version: 0, names, clients });
            return Ok(());
        }
        Err(io::Error::other("too many files for one hour"))
    }

    /// Removes files that are too old, and the oldest ones until one more hour has room.
    fn clean(&mut self, hour: i64) -> io::Result<()> {
        let mut files = files(&self.directory)?;
        let newest = files.last().map_or(0, |(hour, _)| *hour);
        let now = if hour == i64::MAX { newest } else { hour * HOUR };
        let oldest = now - i64::from(self.shared.days.load(Ordering::Relaxed)) * 24 * HOUR;
        let sizes = files.iter().map(|(_, path)| fs::metadata(path).map_or(0, |found| found.len()));
        let mut total: u64 = sizes.sum();
        let limit = self.shared.limit.load(Ordering::Relaxed);
        let room = limit - limit / PART;
        files.reverse();
        while let Some((start, path)) = files.pop() {
            if start >= oldest && total <= room {
                break;
            }
            total = total.saturating_sub(fs::metadata(&path).map_or(0, |found| found.len()));
            fs::remove_file(&path)?;
        }
        Ok(())
    }
}

impl Current {
    fn add(&mut self, block: &mut Vec<u8>, query: &Query, hasher: &RandomState) {
        let fixed = query.fixed;
        let number = |at: usize| u32::from_le_bytes([fixed[at], fixed[at + 1], fixed[at + 2], fixed[at + 3]]);
        let mut name = 0;
        if !query.name.is_empty() {
            let next = self.names.len() as u32 + 1;
            // With a key that nobody knows, two names never share a hash in practice.
            let hash = hasher.hash_one(query.name);
            name = match self.names.get(&hash) {
                Some(name) => *name,
                None if self.names.len() < MAX_NAMES => {
                    self.names.insert(hash, next);
                    block.extend([1, query.name.len() as u8]);
                    block.extend(query.name);
                    next
                }
                None => 0,
            };
        }
        let address: [u8; 16] = std::array::from_fn(|at| fixed[8 + at]);
        let mut client = 0;
        if address != [0; 16] {
            let next = self.clients.len() as u32 + 1;
            client = match self.clients.get(&u128::from_be_bytes(address)) {
                Some(client) => *client,
                None if self.clients.len() < MAX_CLIENTS => {
                    self.clients.insert(u128::from_be_bytes(address), next);
                    block.push(2);
                    block.extend(address);
                    next
                }
                None => 0,
            };
        }
        let long = |at: usize| i64::from_le_bytes(std::array::from_fn(|index| fixed[at + index]));
        let (time, version) = (long(0), long(38) as u64);
        if version != self.version {
            self.version = version;
            block.push(5);
            put(block, version);
        }
        block.push(3);
        put(block, (time - self.hour * HOUR).max(0) as u64);
        put(block, client.into());
        put(block, name.into());
        put(block, u16::from_le_bytes([fixed[24], fixed[25]]).into());
        put(block, fixed[26].into());
        put(block, fixed[27].into());
        if fixed[27] > 1 {
            put(block, number(28).into());
        }
        put(block, (number(32) / 100).into());
    }
}

#[cfg(test)]
mod tests {
    use pacod_gate_sys::counting::allocations;

    use super::*;

    #[test]
    fn a_query_is_noted_without_allocation() {
        let directory = std::env::temp_dir().join("pacod-gate-log-that-does-not-exist");
        let log = Log::start(Settings { directory, level: Level::Full, days: 1, limit: 1 << 20 }).expect("started");
        let name = Name::from_text("a.example").expect("valid");
        let client = [192, 0, 2, 1].into();
        let (status, cause) = (Status::Cached, Cause::None);
        let entry = Entry { time: 1, client, name: &name, qtype: 1, status, rcode: 0, cause, version: 1, micros: 1 };
        log.add(&entry);
        // Also when the buffer is full. The writer sleeps for five seconds unless it is half full.
        assert_eq!(allocations(|| (0..1000).for_each(|_| log.add(&entry))), 0);
    }
}
