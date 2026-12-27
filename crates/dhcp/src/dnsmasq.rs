//! Leases of the DHCP server before: the file `dhcp.leases` of Pi-hole, as dnsmasq writes it.

use std::net::Ipv4Addr;

use crate::book::Book;
use crate::message::{Client, Mac, label};
use crate::server::Lease;

/// Longest file that is read.
pub const MAX_LEASES: usize = 4 << 20;
/// Most lines that are explained.
const MAX_LEFT: usize = 100;
/// A lease without an end, or with a very late one, ends after this time: a year.
const LONGEST: i64 = 365 * 86_400;
/// Times before this one, in 2001, are no times: some versions write how long a lease lasts.
const EARLIEST: i64 = 1_000_000_000;

/// What the file contains.
#[derive(Debug, Default)]
pub struct Taken {
    /// The leases. Whatever is already known here about an address counts more.
    pub book: Book,
    /// How many of them count now.
    pub current: usize,
    /// What was not understood, and why.
    pub left: Vec<String>,
}

/// Reads the file. `now` is in seconds since 1970.
pub fn read(text: &str, now: i64) -> Result<Taken, &'static str> {
    if text.len() > MAX_LEASES {
        return Err("the file is larger than 4 MB");
    }
    let mut taken = Taken::default();
    for (number, line) in (1..).zip(text.lines()) {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with("duid ") {
            // Everything after it is about IPv6.
            if text.lines().skip(number).any(|line| !line.trim().is_empty()) {
                taken.left.push("IPv6 addresses: devices form them themselves here".into());
            }
            break;
        }
        match entry(line, now) {
            Ok(lease) => {
                taken.current += usize::from(lease.until > now);
                // So old that it never replaces what this server has written itself.
                let written = lease.until - LONGEST;
                taken.book.insert(lease, written, true);
            }
            Err(why) if taken.left.len() < MAX_LEFT => taken.left.push(format!("line {number}: {why}")),
            Err(_) => {}
        }
    }
    Ok(taken)
}

/// `1767225600 aa:bb:cc:dd:ee:ff 192.168.1.20 laptop 01:aa:bb:cc:dd:ee:ff`, with `*` for what is missing.
fn entry(line: &str, now: i64) -> Result<Lease, &'static str> {
    let mut words = line.split_ascii_whitespace();
    let mut next = || words.next().ok_or("it is not complete");
    let (until, mac, address, name, id) = (next()?, next()?, next()?, next()?, next()?);
    let until = match until.parse::<i64>().map_err(|_| "the time is no number")? {
        0 => now.saturating_add(LONGEST),
        until if until < EARLIEST => return Err("the time is not known"),
        until => until.min(now.saturating_add(LONGEST)),
    };
    let mac: Mac = bytes(mac).and_then(|mac| mac.try_into().ok()).ok_or("this is no MAC address")?;
    if mac[0] & 1 != 0 || mac == [0; 6] {
        return Err("this is no MAC address of a device");
    }
    let address: Ipv4Addr = address.parse().map_err(|_| "this is no IPv4 address")?;
    let client = match id {
        "*" => Client::Mac(mac),
        id => match bytes(id).ok_or("the identifier is not understood")? {
            id if id.len() > 255 => return Err("the identifier is too long"),
            // As in a message.
            id if id.len() < 2 => Client::Mac(mac),
            id => Client::Id(id),
        },
    };
    Ok(Lease { address, client, mac, until, name: label(name.as_bytes()) })
}

/// Pairs of digits with `:` between them.
fn bytes(text: &str) -> Option<Vec<u8>> {
    let is_pair = |part: &str| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit());
    text.split(':').map(|part| u8::from_str_radix(part, 16).ok().filter(|_| is_pair(part))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const MAC: Mac = [2, 0, 0, 0, 0, 1];

    #[test]
    fn leases_of_pihole() {
        let text = "1800003600 02:00:00:00:00:01 192.0.2.20 Laptop.lan 01:02:00:00:00:00:01\n\
            1800003600 02:00:00:00:00:02 192.0.2.21 * *\n\
            0 02:00:00:00:00:03 192.0.2.22 tv ff:12\n\
            1799999000 02:00:00:00:00:04 192.0.2.23 * 07\n\
            3600 02:00:00:00:00:05 192.0.2.24 * *\n\
            1800003600 06-02:00:00:00:00:06 192.0.2.25 * *\n\
            1800003600 02:00:00:00:00:07 192.0.2.26\n\
            1800003600 03:00:00:00:00:07 192.0.2.27 * *\n\
            nonsense\n\n\
            duid 00:01:00:01\n\
            1800003600 1 2001:db8::5 tv 00:01\n";
        let taken = read(text, NOW).expect("short");
        assert_eq!((taken.current, taken.left.len()), (3, 6), "{:?}", taken.left);
        let leases = taken.book.leases();
        let id = Client::Id(vec![1, 2, 0, 0, 0, 0, 1]);
        let first = Lease {
            address: [192, 0, 2, 20].into(),
            client: id,
            mac: MAC,
            until: 1_800_003_600,
            name: Some("laptop".into()),
        };
        assert_eq!(leases[0], first);
        assert_eq!((&leases[1].client, &leases[1].name), (&Client::Mac([2, 0, 0, 0, 0, 2]), &None));
        assert_eq!((&leases[2].client, leases[2].until), (&Client::Id(vec![255, 0x12]), NOW + LONGEST));
        // Over, but the device gets the same address again.
        assert_eq!((&leases[3].client, leases[3].until), (&Client::Mac([2, 0, 0, 0, 0, 4]), 1_799_999_000));
        assert_eq!(leases.len(), 4);
        assert!(read(&" ".repeat(MAX_LEASES + 1), NOW).is_err());
        // Without IPv6 leases, there is nothing to say about them.
        assert!(read("duid 00:01\n", NOW).expect("short").left.is_empty());
    }

    #[test]
    fn own_leases_count_more() {
        let taken =
            read("1800009999 02:00:00:00:00:01 192.0.2.20 * *\n1800009999 02:00:00:00:00:02 192.0.2.21 * *\n", NOW);
        let old = taken.expect("short").book;
        let own = Lease {
            address: [192, 0, 2, 20].into(),
            client: Client::Mac([2, 0, 0, 0, 0, 9]),
            mac: [2, 0, 0, 0, 0, 9],
            until: NOW + 100,
            name: None,
        };
        let mut book = Book::default();
        book.add(own.clone(), NOW);
        book.merge(&old);
        assert_eq!(book.leases().len(), 2);
        assert!(book.leases().contains(&own));
        // What is in the file is read again.
        let (again, damaged) = Book::read(book.write(NOW).as_bytes());
        assert_eq!((again.leases().len(), damaged), (2, 0));
    }
}
