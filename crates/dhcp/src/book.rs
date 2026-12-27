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
}

/// All that is known about leases, also about those that are over.
#[derive(Clone, Debug, Default)]
pub struct Book {
    known: HashMap<Ipv4Addr, Known>,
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
                Some((lease, written)) => book.insert(lease, written),
                // A write that has failed is followed by an empty line.
                None => damaged += usize::from(!line.is_empty()),
            }
        }
        (book, damaged)
    }

    fn insert(&mut self, lease: Lease, written: i64) {
        self.next += 1;
        self.known.insert(lease.address, Known { lease, written, number: self.next });
    }

    /// Remembers a lease and returns the line for the file.
    pub fn add(&mut self, lease: Lease, now: i64) -> String {
        let line = line(&lease, now);
        self.insert(lease, now);
        line
    }

    /// Takes over what another book knows better, for example one from a backup.
    pub fn merge(&mut self, other: &Book) {
        for Known { lease, written, .. } in other.sorted() {
            let is_newer = |known: &Known| known.written >= *written;
            if !self.known.get(&lease.address).is_some_and(is_newer) {
                self.insert(lease.clone(), *written);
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
        self.known.retain(|_, known| known.lease.until > now - REMEMBER);
        self.sorted().iter().map(|known| line(&known.lease, known.written)).collect()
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

fn line(lease: &Lease, written: i64) -> String {
    let id = match &lease.client {
        Client::Mac(_) => "-".to_string(),
        Client::Id(id) => hex(id),
    };
    let name = lease.name.as_deref().unwrap_or("-");
    let text = format!("{} {} {id} {written} {} {name}", lease.address, hex(&lease.mac), lease.until);
    format!("{:08x} {text}\n", checksum(text.as_bytes()))
}

fn parse(line: &[u8]) -> Option<(Lease, i64)> {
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
    let name = words.next()?;
    let name = if name == "-" { None } else { Some(crate::label(name.as_bytes()).filter(|label| label == name)?) };
    words.next().is_none().then_some((Lease { address, client, mac, until, name }, written))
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
        let good = line(&lease(3, NOW + 100), NOW);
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
