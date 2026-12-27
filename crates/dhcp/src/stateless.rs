//! DHCPv6 without addresses (RFC 8415, 6.1): a device asks for the DNS server and gets an answer. The server
//! remembers nothing.

use std::net::Ipv6Addr;

use crate::Mac;
use crate::advert::labels;

/// Longest question that is looked at.
pub const MAX_QUESTION: usize = 1500;
/// Where the server listens, and where devices do.
pub const SERVER_PORT: u16 = 547;
/// See [`SERVER_PORT`].
pub const CLIENT_PORT: u16 = 546;
/// Longest identifier of a device.
const MAX_ID: usize = 130;
/// After how many seconds devices ask again.
const AGAIN: u32 = 1800;

const REPLY: u8 = 7;
const INFORMATION_REQUEST: u8 = 11;

mod option {
    pub(super) const CLIENT: u16 = 1;
    pub(super) const SERVER: u16 = 2;
    pub(super) const ADDRESSES: [u16; 3] = [3, 4, 25];
    pub(super) const WANTED: u16 = 6;
    pub(super) const DNS: u16 = 23;
    pub(super) const DOMAIN: u16 = 24;
    pub(super) const AGAIN: u16 = 32;
}

/// The answer to a question for settings, or `None` if it is something else or not correct.
pub fn answer(question: &[u8], mac: Mac, dns: &[Ipv6Addr], domain: Option<&str>) -> Option<Vec<u8>> {
    // Formed from the MAC address, so it is the same after every start.
    let mut own = vec![0, 3, 0, 1];
    own.extend(mac);
    if question.len() > MAX_QUESTION {
        return None;
    }
    let (&[INFORMATION_REQUEST, a, b, c], mut rest) = question.split_first_chunk()? else { return None };
    let (mut client, mut wanted) = (None, None);
    while !rest.is_empty() {
        let (&[high, low, long, short], after) = rest.split_first_chunk()?;
        let (value, after) = after.split_at_checked(usize::from(u16::from_be_bytes([long, short])))?;
        rest = after;
        match u16::from_be_bytes([high, low]) {
            option::CLIENT if client.is_none() && (3..=MAX_ID).contains(&value.len()) => client = Some(value),
            option::CLIENT => return None,
            // For another server.
            option::SERVER if value != own => return None,
            // Such a question must not ask for addresses.
            number if option::ADDRESSES.contains(&number) => return None,
            option::WANTED if value.len() % 2 == 0 => wanted = Some(value),
            option::WANTED => return None,
            _ => {}
        }
    }
    let is_wanted = |number: u16| {
        wanted.is_none_or(|wanted| wanted.as_chunks().0.iter().any(|one| u16::from_be_bytes(*one) == number))
    };
    let mut out = vec![REPLY, a, b, c];
    let mut add = |number: u16, value: &[u8]| {
        out.extend(number.to_be_bytes());
        out.extend((value.len() as u16).to_be_bytes());
        out.extend(value);
    };
    if let Some(client) = client {
        add(option::CLIENT, client);
    }
    add(option::SERVER, &own);
    if is_wanted(option::DNS) && !dns.is_empty() {
        add(option::DNS, &dns.iter().flat_map(Ipv6Addr::octets).collect::<Vec<_>>());
    }
    if let Some(domain) = domain.filter(|_| is_wanted(option::DOMAIN)) {
        add(option::DOMAIN, &labels(domain));
    }
    if is_wanted(option::AGAIN) {
        add(option::AGAIN, &AGAIN.to_be_bytes());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: Mac = [2, 0, 0, 0, 0, 1];
    const LINK: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

    fn ask(options: &[u8]) -> Option<Vec<u8>> {
        answer(&[&[11, 1, 2, 3], options].concat(), MAC, &[LINK], Some("home.arpa"))
    }

    #[test]
    fn an_answer_byte_by_byte() {
        // The device names itself and asks for the DNS server and for the domain.
        let reply = ask(&[0, 1, 0, 3, 7, 8, 9, 0, 6, 0, 4, 0, 23, 0, 24]).expect("an answer");
        let mut expected = vec![7, 1, 2, 3, 0, 1, 0, 3, 7, 8, 9, 0, 2, 0, 10, 0, 3, 0, 1, 2, 0, 0, 0, 0, 1];
        expected.extend([0, 23, 0, 16, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        expected.extend(b"\0\x18\0\x0b\x04home\x04arpa\0");
        assert_eq!(reply, expected);
    }

    #[test]
    fn only_what_is_wanted() {
        let everything = ask(&[]).expect("an answer");
        assert!(everything.ends_with(&[0, 32, 0, 4, 0, 0, 7, 8]));
        assert_eq!(ask(&[0, 6, 0, 2, 0, 32]).expect("an answer")[18..], [0, 32, 0, 4, 0, 0, 7, 8]);
        assert_eq!(ask(&[0, 6, 0, 0]).expect("an answer").len(), 18);
    }

    #[test]
    fn everything_else_gets_no_answer() {
        assert!(ask(&[0, 2, 0, 10, 0, 3, 0, 1, 2, 0, 0, 0, 0, 1]).is_some(), "for this server");
        for wrong in [
            &[0, 2, 0, 10, 0, 3, 0, 1, 2, 0, 0, 0, 0, 2][..],
            &[0, 3, 0, 0],
            &[0, 25, 0, 0],
            &[0, 1, 0, 2, 1, 1],
            &[0, 1, 0, 3, 1, 1, 1, 0, 1, 0, 3, 1, 1, 1],
            &[0, 6, 0, 1, 1],
            &[0, 6, 0],
            &[0, 6, 0, 9, 1],
        ] {
            assert_eq!(ask(wrong), None, "{wrong:?}");
        }
        for kind in (0..=255).filter(|kind| *kind != INFORMATION_REQUEST) {
            assert_eq!(answer(&[kind, 1, 2, 3], MAC, &[LINK], None), None, "{kind}");
        }
        assert_eq!(answer(&[11, 1, 2], MAC, &[LINK], None), None);
        let long = [&[11, 1, 2, 3, 0, 99, 5, 216][..], &[0; 1496]].concat();
        assert_eq!(answer(&long, MAC, &[LINK], None), None);
        assert!(answer(&[&[11, 1, 2, 3, 0, 99, 5, 212][..], &[0; 1492]].concat(), MAC, &[LINK], None).is_some());
    }
}
