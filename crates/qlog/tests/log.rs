//! What is written can be read again, stays small, and never contains what is hidden.
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use pacod_gate_qlog::{Cause, Entry, Level, Log, Reader, Record, Settings, Status, files, read_file};
use pacod_gate_wire::Name;

const HOUR: i64 = 3_600_000;
const START: i64 = 499_548 * HOUR;

struct Place(PathBuf);

impl Place {
    fn new() -> Place {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("pacod-gate-log-{}-{number}", std::process::id()));
        fs::create_dir(&path).expect("a new directory");
        Place(path)
    }

    fn log(&self, level: Level, limit: u64) -> Log {
        Log::start(Settings { directory: self.0.clone(), level, days: 7, limit }).expect("started")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn name(text: &str) -> Name {
    Name::from_text(text).expect("valid")
}

fn entry<'a>(time: i64, client: &str, name: &'a Name) -> Entry<'a> {
    Entry {
        time,
        client: client.parse().expect("an address"),
        name,
        qtype: 28,
        status: Status::Blocked,
        rcode: 3,
        cause: Cause::List(2),
        version: 7,
        micros: 1500,
    }
}

fn read(place: &Path) -> (Vec<Record>, u64) {
    let (mut records, mut skipped) = (Vec::new(), 0);
    for (hour, path) in files(place).expect("readable") {
        let add = |record| {
            records.push(record);
            true
        };
        skipped += read_file(File::open(path).expect("there"), hour, add).expect("sound");
    }
    (records, skipped)
}

fn size(place: &Path) -> u64 {
    files(place).expect("readable").iter().map(|(_, path)| fs::metadata(path).expect("there").len()).sum()
}

#[test]
fn a_query_is_stored_with_everything() {
    let place = Place::new();
    let log = place.log(Level::Full, 1 << 20);
    let (one, two) = (name("one.example"), name("two.example"));
    log.add(&entry(START + 5, "192.0.2.1", &one));
    log.add(&Entry { status: Status::Cached, rcode: 0, cause: Cause::None, ..entry(START + 6, "2001:db8::1", &two) });
    // The next hour gets its own file.
    log.add(&entry(START + HOUR, "192.0.2.1", &one));
    let top = log.top(1);
    drop(log);
    assert_eq!(files(&place.0).expect("readable").len(), 2);
    let (records, _) = read(&place.0);
    let first = Record {
        time: START + 5,
        client: Some("192.0.2.1".parse::<IpAddr>().expect("an address")),
        name: Some(one),
        qtype: 28,
        status: Status::Blocked,
        rcode: 3,
        cause: Cause::List(2),
        version: 7,
        micros: 1500,
    };
    assert_eq!(records[0], first);
    assert_eq!((records[1].status, records[1].cause, records[1].name), (Status::Cached, Cause::None, Some(two)));
    assert_eq!(records[2], Record { time: START + HOUR, ..first });
    assert!(top.iter().all(|top| top.len() <= 1));
}

/// Work package 3.3: hidden data never reaches the disk.
#[test]
fn hidden_data_is_not_in_any_file() {
    for (level, has_name, has_client) in [
        (Level::Full, true, true),
        (Level::NoDomains, false, true),
        (Level::NoClients, true, false),
        (Level::Anonymous, false, false),
    ] {
        let place = Place::new();
        let log = place.log(level, 1 << 20);
        log.add(&entry(START, "192.0.2.77", &name("secret.example")));
        drop(log);
        let path = &files(&place.0).expect("readable")[0].1;
        let bytes = fs::read(path).expect("read");
        let contains = |part: &[u8]| bytes.windows(part.len()).any(|window| window == part);
        assert_eq!((contains(b"secret"), contains(&[192, 0, 2, 77])), (has_name, has_client), "{level:?}");
        let (records, _) = read(&place.0);
        assert_eq!((records[0].name.is_some(), records[0].client.is_some()), (has_name, has_client));
    }
    for level in [Level::Counters, Level::Off] {
        let place = Place::new();
        let log = place.log(level, 1 << 20);
        log.add(&entry(START, "192.0.2.77", &name("secret.example")));
        assert_eq!(log.counters().status[2], u64::from(level == Level::Counters));
        assert!(log.top(10).iter().all(Vec::is_empty));
        drop(log);
        assert!(files(&place.0).expect("readable").is_empty());
    }
}

/// Work package 3.3: at most 40 bytes for each query, names included.
#[test]
fn a_query_needs_little_space() {
    let place = Place::new();
    let log = place.log(Level::Full, 1 << 30);
    // An hour in a small network, worse than usual: every fourth query has a new name.
    // All of them fit into the buffer, so that none is lost if the writing thread is slow.
    const QUERIES: usize = 6000;
    let names: Vec<Name> = (0..QUERIES / 4).map(|n| name(&format!("host-{n}.some-website.example.com"))).collect();
    for number in 0..QUERIES {
        let client = format!("192.168.1.{}", number % 50);
        log.add(&entry(START + number as i64 * 400, &client, &names[number * 7 % names.len()]));
    }
    drop(log);
    assert_eq!(read(&place.0).0.len(), QUERIES);
    let bytes = size(&place.0) as f64 / QUERIES as f64;
    assert!(bytes <= 40.0, "{bytes:.1} bytes");
    println!("{bytes:.1} bytes for each query");
}

/// Work package 3.3: a flood of random names does not exceed the maximum size, and does not push out
/// the hours before it.
#[test]
fn a_flood_stays_within_the_limit() {
    const LIMIT: u64 = 1 << 20;
    let place = Place::new();
    let log = place.log(Level::Full, LIMIT);
    let normal = name("before.example");
    log.add(&entry(START, "192.0.2.1", &normal));
    let mut random = 1u64;
    for number in 0..100_000 {
        random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let name = name(&format!("{random:016x}{random:016x}.example"));
        log.add(&entry(START + HOUR + number / 100, "192.0.2.66", &name));
        if number % 4000 == 0 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    let counted = log.counters();
    drop(log);
    assert_eq!(counted.status[2], 100_001);
    assert!(size(&place.0) <= LIMIT, "{}", size(&place.0));
    let (records, _) = read(&place.0);
    assert_eq!(records[0].name, Some(normal));
    // Twenty hours of flood: the oldest files make room.
    let log = place.log(Level::Full, LIMIT);
    for hour in 2..22 {
        for number in 0..3000 {
            log.add(&entry(START + hour * HOUR, "192.0.2.66", &name(&format!("{hour:032}{number:030}.example"))));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    drop(log);
    assert!(size(&place.0) <= LIMIT, "{}", size(&place.0));
}

#[test]
fn old_files_are_removed_and_others_stay() {
    let place = Place::new();
    fs::write(place.0.join("notes.txt"), "mine").expect("written");
    for hours in [0, 100, 24 * 7 + 100] {
        let log = place.log(Level::Full, 1 << 20);
        log.add(&entry(START + hours * HOUR, "192.0.2.1", &name("a.example")));
    }
    let hours: Vec<i64> = files(&place.0).expect("readable").iter().map(|(hour, _)| (hour - START) / HOUR).collect();
    assert_eq!(hours, [100, 268]);
    assert!(place.0.join("notes.txt").exists());
}

#[test]
fn a_damaged_file_is_read_up_to_the_damage() {
    let place = Place::new();
    for _ in 0..2 {
        // Two runs in the same hour.
        let log = place.log(Level::Full, 1 << 20);
        log.add(&entry(START, "192.0.2.1", &name("a.example")));
    }
    let files = files(&place.0).expect("readable");
    assert_eq!(files.len(), 2);
    let whole = fs::read(&files[0].1).expect("read");
    let count = |bytes: &[u8]| {
        let mut count = 0;
        let result = read_file(std::io::Cursor::new(bytes), START, |_| {
            count += 1;
            true
        });
        result.map(|_| count).ok()
    };
    assert_eq!(count(&whole), Some(1));
    assert_eq!(count(&[&whole[..], &whole[16..20]].concat()), Some(1), "stopped while writing");
    assert_eq!(count(&whole[..whole.len() - 1]), Some(0));
    let mut changed = whole.clone();
    *changed.last_mut().expect("not empty") ^= 1;
    assert_eq!(count(&changed), Some(0));
    assert_eq!(count(b"something else, long enough"), None);
}

#[test]
fn a_disk_that_cannot_be_written_stops_only_the_log() {
    let place = Place::new();
    let directory = place.0.join("missing");
    let settings = Settings { directory, level: Level::Full, days: 7, limit: 1 << 20 };
    let log = Log::start(settings).expect("started");
    let name = name("a.example");
    for _ in 0..30_000 {
        log.add(&entry(START, "192.0.2.1", &name));
    }
    let start = std::time::Instant::now();
    while !log.counters().failing && start.elapsed().as_secs() < 8 {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let counters = log.counters();
    assert!(counters.failing && counters.skipped > 0, "{counters:?}");
}

#[test]
fn each_query_names_the_version_of_its_configuration() {
    let place = Place::new();
    let log = place.log(Level::Full, 1 << 20);
    let name = name("a.example");
    let versions = [0, 1, 1, 2, 1, u64::MAX];
    for version in versions {
        log.add(&Entry { version, ..entry(START, "192.0.2.1", &name) });
    }
    drop(log);
    let (records, _) = read(&place.0);
    assert_eq!(records.iter().map(|record| record.version).collect::<Vec<_>>(), versions);
}

/// The live view reads a file while it grows.
#[test]
fn a_reader_continues_where_it_stopped() {
    let place = Place::new();
    let log = place.log(Level::Full, 1 << 20);
    let wait = std::time::Duration::from_secs(20);
    let mut reader = None;
    for number in 0..5 {
        for text in ["same.example".to_string(), format!("n{number}.example")] {
            log.add(&entry(START + number, "192.0.2.1", &name(&text)));
        }
        log.flush(wait);
        let reader = reader.get_or_insert_with(|| {
            let (hour, path) = files(&place.0).expect("readable").remove(0);
            Reader::new(File::open(path).expect("there"), hour).expect("sound")
        });
        let mut found = Vec::new();
        let add = |record: Record| {
            found.push(record.name.expect("a name").to_string());
            true
        };
        reader.read(add).expect("readable");
        assert_eq!(found, ["same.example".to_string(), format!("n{number}.example")]);
    }
}

#[test]
fn the_level_changes_at_once() {
    let place = Place::new();
    let log = place.log(Level::Full, 1 << 20);
    let name = name("a.example");
    log.add(&entry(START, "192.0.2.1", &name));
    log.configure(Level::Anonymous, 7, 1 << 20);
    log.add(&entry(START, "192.0.2.1", &name));
    drop(log);
    let (records, _) = read(&place.0);
    assert_eq!(records.iter().map(|record| record.name.is_some()).collect::<Vec<_>>(), [true, false]);
}

#[test]
fn every_cause_is_stored() {
    let causes = [
        Cause::None,
        Cause::Default,
        Cause::Rule(0),
        Cause::Rule(u32::MAX),
        Cause::List(63),
        Cause::Zone(255),
        Cause::Redirect(300),
        Cause::Private,
        Cause::Network(255),
        Cause::Firefox,
        Cause::PrivateRelay,
        Cause::Resolver,
    ];
    let place = Place::new();
    let log = place.log(Level::Full, 1 << 20);
    let name = name("a.example");
    for (number, cause) in (0..).zip(causes) {
        log.add(&Entry { cause, ..entry(START + number, "192.0.2.1", &name) });
    }
    drop(log);
    let (records, _) = read(&place.0);
    assert_eq!(records.iter().map(|record| record.cause).collect::<Vec<_>>(), causes);
    assert!(records.iter().all(|record| record.micros == 1500 && record.rcode == 3));
}
