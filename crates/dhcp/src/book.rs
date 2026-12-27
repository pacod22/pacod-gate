//! The content of the file with leases: what it says, and what is to be added to it. Knows no files.
//!
//! Each line has a checksum before it, so that a line that a power failure has cut or changed does not
//! count. Later lines replace earlier ones about the same address.

use std::collections::HashMap;
use std::fmt::Write;
use std::net::Ipv4Addr;

use crate::message::{Client, Mac};
use crate::server::Lease;

/// Longest line. Most of it can be the identifier of a device.
const MAX_LINE: usize = 700;
/// For how long the last address of a device stays known after its lease, in seconds: 30 days.
const REMEMBER: i64 = 30 * 86_400;
/// No lease is longer than a year.
const LONGEST: i64 = 366 * 86_400;

#[derive(Clone, Debug)]
struct Known {
    lease: Lease,
    /// When this was written, in seconds since 1970.
    written: i64,
    /// For the order.
    number: u64,
    /// The device has its name in DNS. Only one can have it, and nobody can take it away.
    is_named: bool,
}

/// All that is known about leases, also about those that are over.
#[derive(Clone, Debug, Default)]
pub struct Book {
    known: HashMap<Ipv4Addr, Known>,
    /// Which address has a name.
    names: HashMap<String, Ipv4Addr>,
    next: u64,
}

impl Book {
    /// Reads a file. The second value is the number of damaged lines. The last line does not count if it is
    /// not complete: this is what a power failure leaves behind.
    pub fn read(bytes: &[u8]) -> (Book, usize) {
        let (mut book, mut damaged) = (Book::default(), 0);
        let mut rest = bytes;
        while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
            let line = &rest[..end];
            rest = &rest[end + 1..];
            match parse(line) {
                Some((lease, written, may_have)) => drop(book.insert(lease, written, may_have)),
                // A write that has failed is followed by an empty line.
                None => damaged += usize::from(!line.is_empty()),
            }
        }
        (book, damaged)
    }

    /// Returns whether the device has its name.
    pub(crate) fn insert(&mut self, lease: Lease, written: i64, may_have: bool) -> bool {
        self.forget(lease.address);
        let mut is_named = false;
        if let Some(name) = lease.name.as_ref().filter(|_| may_have && lease.until > written) {
            let holder = self.names.get(name).and_then(|holder| self.known.get_mut(holder));
            // The name moves with the device to another address.
            is_named =
                holder.as_ref().is_none_or(|other| other.lease.until <= written || other.lease.client == lease.client);
            if is_named {
                if let Some(other) = holder {
                    other.is_named = false;
                }
                self.names.insert(name.clone(), lease.address);
            }
        }
        self.next += 1;
        self.known.insert(lease.address, Known { lease, written, number: self.next, is_named });
        is_named
    }

    /// Removes what is known about an address, and with it the name.
    fn forget(&mut self, address: Ipv4Addr) {
        if let Some(Known { lease: Lease { name: Some(name), .. }, is_named: true, .. }) = self.known.remove(&address) {
            self.names.remove(&name);
        }
    }

    /// The leases of the devices that have their name in DNS, as far as they are not over.
    pub fn named(&self, now: i64) -> impl Iterator<Item = &Lease> {
        self.known.values().filter(move |known| known.is_named && known.lease.until > now).map(|known| &known.lease)
    }

    /// Remembers a lease and returns the line for the file.
    pub fn add(&mut self, lease: Lease, now: i64) -> String {
        let is_named = self.insert(lease.clone(), now, true);
        line(&lease, now, is_named)
    }

    /// Takes over what another book knows better, for example one from a backup.
    pub fn merge(&mut self, other: &Book) {
        for Known { lease, written, is_named, .. } in other.sorted() {
            let is_newer = |known: &Known| known.written >= *written;
            if !self.known.get(&lease.address).is_some_and(is_newer) {
                self.insert(lease.clone(), *written, *is_named);
            }
        }
    }

    fn sorted(&self) -> Vec<&Known> {
        let mut all: Vec<_> = self.known.values().collect();
        all.sort_by_key(|known| known.number);
        all
    }

    /// The whole content for a new file, without what nobody needs any more.
    pub fn write(&mut self, now: i64) -> String {
        let is_old = |known: &&Known| known.lease.until <= now - REMEMBER;
        let old: Vec<_> = self.known.values().filter(is_old).map(|known| known.lease.address).collect();
        old.into_iter().for_each(|address| self.forget(address));
        self.sorted().iter().map(|known| line(&known.lease, known.written, known.is_named)).collect()
    }

    /// All leases, the latest last. Also those that are over: the same device gets the same address again.
    pub fn leases(&self) -> Vec<Lease> {
        self.sorted().into_iter().map(|known| known.lease.clone()).collect()
    }

    /// When the last line was written: it cannot be earlier now.
    pub fn last(&self) -> Option<i64> {
        self.known.values().map(|known| known.written).max()
    }

    /// The clock has been changed by so many seconds.
    pub fn shift(&mut self, by: i64) {
        for known in self.known.values_mut() {
            known.written = known.written.saturating_add(by);
            known.lease.until = known.lease.until.saturating_add(by);
        }
    }
}

/// A name that belongs to another device has a `-` before it, which no name can have itself.
fn line(lease: &Lease, written: i64, is_named: bool) -> String {
    let id = match &lease.client {
        Client::Mac(_) => "-".to_string(),
        Client::Id(id) => hex(id),
    };
    let name = lease.name.as_deref().unwrap_or("-");
    let mark = if is_named || lease.name.is_none() { "" } else { "-" };
    let text = format!("{} {} {id} {written} {} {mark}{name}", lease.address, hex(&lease.mac), lease.until);
    format!("{:08x} {text}\n", checksum(text.as_bytes()))
}

/// The lease, when it was written, and whether the name counts.
fn parse(line: &[u8]) -> Option<(Lease, i64, bool)> {
    let line = std::str::from_utf8(line).ok().filter(|line| line.len() <= MAX_LINE)?;
    let (sum, text) = line.split_once(' ')?;
    if u32::from_str_radix(sum, 16).ok()? != checksum(text.as_bytes()) {
        return None;
    }
    let mut words = text.split(' ');
    let address = words.next()?.parse().ok()?;
    let mac: Mac = bytes(words.next()?)?.try_into().ok()?;
    let client = match words.next()? {
        "-" => Client::Mac(mac),
        id => Client::Id(bytes(id).filter(|id| (2..=255).contains(&id.len()))?),
    };
    let written: i64 = words.next()?.parse().ok()?;
    let until: i64 = words.next()?.parse().ok()?;
    if !(0..=LONGEST).contains(&until.checked_sub(written)?) {
        return None;
    }
    let word = words.next()?;
    let name = word.strip_prefix('-').filter(|rest| !rest.is_empty()).unwrap_or(word);
    let is_named = name == word;
    let name = if name == "-" { None } else { Some(crate::label(name.as_bytes()).filter(|label| label == name)?) };
    words.next().is_none().then_some((Lease { address, client, mac, until, name }, written, is_named))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing into a text cannot fail.
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok()).collect()
}

/// CRC-32 as in Ethernet: finds what a power failure can do to a line, not what a person wants to hide.
fn checksum(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(u32::MAX, |sum, byte| {
        (0..8).fold(sum ^ u32::from(*byte), |sum, _| if sum & 1 == 0 { sum >> 1 } else { sum >> 1 ^ 0xedb8_8320 })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn lease(last: u8, until: i64) -> Lease {
        let mac = [2, 0, 0, 0, 0, last];
        let client = if last.is_multiple_of(2) { Client::Mac(mac) } else { Client::Id(vec![255, last]) };
        let name = (last > 2).then(|| "tv".into());
        Lease { address: [192, 0, 2, last].into(), client, mac, until, name }
    }

    #[test]
    fn what_is_written_is_read() {
        assert_eq!(checksum(b"123456789"), 0xcbf4_3926, "the example of the standard");
        let mut book = Book::default();
        let mut file = String::new();
        for last in 1..=4 {
            file += &book.add(lease(last, NOW + 100), NOW);
        }
        file += &book.add(lease(1, NOW + 200), NOW + 2);
        let (read, damaged) = Book::read(file.as_bytes());
        assert_eq!((damaged, read.last()), (0, Some(NOW + 2)));
        // The latest is the last one.
        let wanted = [lease(2, NOW + 100), lease(3, NOW + 100), lease(4, NOW + 100), lease(1, NOW + 200)];
        assert_eq!(read.leases(), wanted);

        // The short form says the same.
        let short = book.write(NOW + 2);
        assert_eq!(short.lines().count(), 4);
        assert_eq!(Book::read(short.as_bytes()).0.leases(), wanted);
        assert_eq!(book.write(NOW + 200 + REMEMBER).lines().count(), 0);
    }

    #[test]
    fn nobody_takes_a_name_away() {
        let with = |last: u8, name: &str, until| Lease { name: Some(name.into()), ..lease(last, until) };
        let names = |book: &Book, now| {
            let mut all: Vec<_> =
                book.named(now).map(|lease| (lease.name.clone(), lease.address.octets()[3])).collect();
            all.sort();
            all.into_iter().map(|(name, last)| format!("{} {last}", name.unwrap_or_default())).collect::<Vec<_>>()
        };
        let mut book = Book::default();
        let mut file = book.add(with(1, "tv", NOW + 100), NOW);
        // Another device wants the name, and the first one renews its lease. Now the line of the other one is
        // the older one, and still it does not get the name when somebody reads the file.
        file += &book.add(with(2, "tv", NOW + 300), NOW + 1);
        file += &book.add(with(1, "tv", NOW + 200), NOW + 2);
        assert_eq!(names(&book, NOW + 2), ["tv 1"]);
        for text in [file, book.write(NOW + 2)] {
            let (read, damaged) = Book::read(text.as_bytes());
            assert_eq!((names(&read, NOW + 2), damaged), (vec!["tv 1".into()], 0));
            // Both are there under the name that they gave.
            assert!(read.leases().iter().all(|lease| lease.name.as_deref() == Some("tv")));
            // After the end of the lease the name is free, but it is not given to anybody unasked.
            assert_eq!(names(&read, NOW + 200), [""; 0]);
        }
        book.add(with(2, "tv", NOW + 500), NOW + 200);
        assert_eq!(names(&book, NOW + 200), ["tv 2"]);
        // Too late for the first one.
        book.add(with(1, "tv", NOW + 500), NOW + 201);
        assert_eq!(names(&book, NOW + 201), ["tv 2"]);
        // The name goes with the device: to another address, to another name, and away.
        let moved = Lease { address: [192, 0, 2, 9].into(), ..with(2, "tv", NOW + 600) };
        book.add(moved.clone(), NOW + 202);
        assert_eq!(names(&book, NOW + 202), ["tv 9"]);
        book.add(Lease { name: Some("radio".into()), ..moved.clone() }, NOW + 203);
        assert_eq!(names(&book, NOW + 203), ["radio 9"]);
        book.add(Lease { until: NOW + 204, ..moved }, NOW + 204);
        assert_eq!(names(&book, NOW + 204), [""; 0]);
        book.add(with(1, "radio", NOW + 500), NOW + 205);
        assert_eq!(names(&book, NOW + 205), ["radio 1"]);
        // Leases of a backup take nothing from anybody.
        let mut backup = Book::default();
        backup.add(with(3, "radio", NOW + 900), NOW + 206);
        book.merge(&backup);
        assert_eq!(names(&book, NOW + 206), ["radio 1"]);
    }

    #[test]
    fn a_power_failure_costs_only_what_was_not_confirmed() {
        let mut book = Book::default();
        let confirmed: String = (1..=3).map(|last| book.add(lease(last, NOW + 100), NOW)).collect();
        let wanted = book.leases();
        let new = book.add(lease(4, NOW + 100), NOW);
        for length in 0..=new.len() {
            // The rest can be missing, or can be zeros, or something else that was there before.
            for rest in [&b""[..], &[0; 50], b"\n", &[0xff; 9], b"\0\0\n\0", new.as_bytes()] {
                let file = [confirmed.as_bytes(), &new.as_bytes()[..length], rest].concat();
                let found = Book::read(&file).0.leases();
                assert!(found == wanted || found == book.leases(), "{length} {rest:?}");
            }
        }
        // After a write that has failed, the next one begins a new line.
        let file = [confirmed.as_bytes(), &new.as_bytes()[..20], b"\n\n", new.as_bytes()].concat();
        let (found, damaged) = Book::read(&file);
        assert_eq!((found.leases(), damaged), (book.leases(), 1));
    }

    #[test]
    fn wrong_lines_do_not_count() {
        let good = line(&lease(3, NOW + 100), NOW, true);
        for place in 0..good.len() - 1 {
            let mut bad = good.clone().into_bytes();
            bad[place] ^= 1;
            assert_eq!(Book::read(&bad).0.leases(), [], "{place}");
        }
        let with_sum = |text: &str| format!("{:08x} {text}\n", checksum(text.as_bytes()));
        for (text, right) in [
            ("192.0.2.3 020000000003 ff03 100 200 tv", true),
            ("192.0.2.3 020000000003 - 100 200 -", true),
            ("192.0.2.3 020000000003 - 200 100 -", false),
            ("192.0.2.3 020000000003 - 100 99999999999 -", false),
            ("192.0.2.3 020000000003 ff 100 200 -", false),
            ("192.0.2.3 0200000003 - 100 200 -", false),
            ("192.0.2.3 020000000003 - 100 200 a.b", false),
            ("192.0.2.3 020000000003 - 100 200", false),
            ("192.0.2.3 020000000003 - 100 200 - -", false),
            ("eth0 192.0.2.3 020000000003 - 100 200 -", false),
        ] {
            assert_eq!(Book::read(with_sum(text).as_bytes()).1, usize::from(!right), "{text}");
        }
    }

    #[test]
    fn a_backup_adds_only_what_is_missing() {
        let mut book = Book::default();
        book.add(lease(1, NOW + 100), NOW);
        let mut backup = Book::default();
        backup.add(lease(1, NOW + 50), NOW - 50);
        backup.add(lease(2, NOW + 50), NOW - 50);
        book.merge(&backup);
        let wanted = [lease(1, NOW + 100), lease(2, NOW + 50)];
        assert_eq!(book.leases(), wanted);
        book.merge(&backup);
        assert_eq!(book.leases(), wanted, "again changes nothing");
    }

    #[test]
    fn a_changed_clock() {
        let mut book = Book::default();
        book.add(lease(1, NOW + 100), NOW);
        book.shift(-1000);
        assert_eq!((book.leases()[0].until, book.last()), (NOW - 900, Some(NOW - 1000)));
    }
}
