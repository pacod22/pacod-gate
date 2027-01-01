//! Small notations inside the strings of the file.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use pacod_gate_policy::BlockAnswer;
use pacod_gate_wire::Name;

/// An address range such as `192.168.1.0/24`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    /// Its first address.
    pub address: IpAddr,
    /// How many bits all its addresses have in common.
    pub prefix: u8,
}

impl FromStr for Network {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Network, &'static str> {
        const WRONG: &str = "it is not a network such as 192.168.1.0/24";
        let (address, prefix) = text.split_once('/').map_or((text, None), |(address, prefix)| (address, Some(prefix)));
        let address: IpAddr = address.parse().map_err(|_| WRONG)?;
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.map_or(Ok(longest), str::parse).map_err(|_| WRONG)?;
        let network = Network { address, prefix };
        if prefix > longest {
            Err(WRONG)
        } else if network.first() != address {
            Err("the address has bits after the prefix, so it is unclear which network is meant")
        } else {
            Ok(network)
        }
    }
}

impl Network {
    fn first(&self) -> IpAddr {
        let cut = |bits: u32| bits.saturating_sub(self.prefix.into());
        match self.address {
            IpAddr::V4(address) => {
                let mask = u32::MAX.checked_shl(cut(32)).unwrap_or(0);
                Ipv4Addr::from(u32::from(address) & mask).into()
            }
            IpAddr::V6(address) => {
                let mask = u128::MAX.checked_shl(cut(128)).unwrap_or(0);
                Ipv6Addr::from(u128::from(address) & mask).into()
            }
        }
    }
}

/// Characters of the other notations. A name has them only as `\ddd`.
const OTHER: [char; 6] = ['*', '/', '^', '|', ' ', ':'];

/// A name, or a name with all names below it.
pub(crate) fn pattern(text: &str) -> Result<(Name, bool), &'static str> {
    match text.strip_prefix("||") {
        Some(rest) => Ok((name(rest.strip_suffix('^').ok_or("after || a ^ is missing at the end")?)?, true)),
        None => Ok((name(text)?, false)),
    }
}

pub(crate) fn name(text: &str) -> Result<Name, &'static str> {
    if !text.is_ascii() {
        return Err("a name with other letters must be written in its xn-- form");
    }
    // Most likely one of the other notations, which would never match.
    if text.contains(OTHER) || text.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("the name contains a character that no name has");
    }
    Name::from_text(text).map_err(|_| "it is not a valid name")
}

/// The text from which [`name`] reads this name again. Not so with the name's own text form: there, a
/// `\047` has become a slash, and the whole could be a pattern.
pub(crate) fn exactly(name: &Name) -> String {
    let mut text = String::new();
    for c in name.to_string().chars() {
        if OTHER.contains(&c) {
            text.push_str(&format!("\\{:03}", u32::from(c)));
        } else {
            text.push(c);
        }
    }
    text
}

/// An IPv4 address, an IPv6 address, or both.
pub(crate) fn addresses(text: &str) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
    let mut found = (None, None);
    for word in text.split_whitespace() {
        match word.parse().ok()? {
            IpAddr::V4(address) if found.0.is_none() => found.0 = Some(address),
            IpAddr::V6(address) if found.1.is_none() => found.1 = Some(address),
            _ => return None,
        }
    }
    (found != (None, None)).then_some(found)
}

/// The five answers that apply to a group, with the own addresses for two of them.
pub(crate) fn block_answer(text: &str, own: &[IpAddr]) -> Result<BlockAnswer, &'static str> {
    let v4 = own.iter().find_map(|address| if let IpAddr::V4(address) = address { Some(*address) } else { None });
    let v6 = own.iter().find_map(|address| if let IpAddr::V6(address) = address { Some(*address) } else { None });
    match text {
        "null" => Ok(BlockAnswer::Null),
        "nodata" => Ok(BlockAnswer::NoData),
        "nxdomain" => Ok(BlockAnswer::NxDomain),
        "address" => match (v4, v6) {
            (Some(v4), Some(v6)) => Ok(BlockAnswer::Address(v4, v6)),
            _ => Err("\"address\" needs an IPv4 and an IPv6 address in server.block_address"),
        },
        "address-v4" => v4.map(BlockAnswer::AddressV4).ok_or("\"address-v4\" needs server.block_address"),
        _ => Err("the answer must be null, nodata, nxdomain, address or address-v4"),
    }
}

pub(crate) fn mac(text: &str) -> Option<[u8; 6]> {
    let mut parts = text.split([':', '-']);
    let mut mac = [0; 6];
    for byte in &mut mac {
        let part = parts.next().filter(|part| part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

const TYPES: [(&str, u16); 21] = [
    ("A", 1),
    ("NS", 2),
    ("CNAME", 5),
    ("SOA", 6),
    ("PTR", 12),
    ("MX", 15),
    ("TXT", 16),
    ("AAAA", 28),
    ("SRV", 33),
    ("NAPTR", 35),
    ("DNAME", 39),
    ("DS", 43),
    ("SSHFP", 44),
    ("RRSIG", 46),
    ("NSEC", 47),
    ("DNSKEY", 48),
    ("TLSA", 52),
    ("SVCB", 64),
    ("HTTPS", 65),
    ("ANY", 255),
    ("CAA", 257),
];

/// The name of a query type, or for example `TYPE65`.
pub fn type_name(number: u16) -> String {
    let known = TYPES.iter().find(|(_, known)| *known == number);
    known.map_or_else(|| format!("TYPE{number}"), |(name, _)| name.to_string())
}

/// A query type by its name or as `TYPE65`.
pub fn query_type(text: &str) -> Option<u16> {
    TYPES.iter().find(|(name, _)| *name == text).map(|(_, number)| *number).or_else(|| {
        let digits = text.strip_prefix("TYPE").filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))?;
        digits.parse().ok()
    })
}

/// The server of a zone; port 53 if none is given.
pub(crate) fn server(text: &str) -> Option<SocketAddr> {
    pacod_gate_resolver::endpoint::address(text, 53)
}
