use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use pacod_gate_wire::{HEADER, Header, Name, Question, Records, qtype};

use crate::Network;

/// Which addresses may stand in answers from public servers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guard {
    /// Refuses private addresses. Otherwise a web page can lead its own name to a device in this
    /// network and read what the device answers.
    pub rebinding: bool,
    /// Names, with everything below, that may lead to private addresses.
    pub private_names: Vec<Name>,
    /// Addresses that nobody shall reach.
    pub networks: Vec<Network>,
    /// Names that are answered before everything else.
    pub specials: Specials,
}

impl Default for Guard {
    fn default() -> Guard {
        Guard { rebinding: true, private_names: Vec::new(), networks: Vec::new(), specials: Specials::default() }
    }
}

/// Names with which programs ask whether this network wants its own DNS server to be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Special {
    /// Firefox: "does not exist" keeps it from using another server without being told to.
    Firefox,
    /// iCloud Private Relay: "does not exist" switches it off in this network, and the device says so.
    PrivateRelay,
    /// `resolver.arpa`: where the encrypted server of this network is (RFC 9462). Always answered here,
    /// because another server would name itself.
    Resolver,
}

/// Which special names are answered here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Specials {
    /// [`Special::Firefox`]
    pub firefox: bool,
    /// [`Special::PrivateRelay`]
    pub private_relay: bool,
}

impl Default for Specials {
    fn default() -> Specials {
        Specials { firefox: true, private_relay: true }
    }
}

impl Specials {
    /// Whether the name is one of them.
    pub fn find(&self, name: &Name) -> Option<Special> {
        const RESOLVER: &[u8] = b"\x08resolver\x04arpa\0";
        let found = match name.as_bytes() {
            b"\x13use-application-dns\x03net\0" => (self.firefox, Special::Firefox),
            b"\x04mask\x06icloud\x03com\0" | b"\x07mask-h2\x06icloud\x03com\0" => {
                (self.private_relay, Special::PrivateRelay)
            }
            bytes if bytes.ends_with(RESOLVER) && name.suffixes().any(|suffix| suffix == RESOLVER) => {
                (true, Special::Resolver)
            }
            _ => return None,
        };
        found.0.then_some(found.1)
    }
}

/// Why an answer must not reach the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Objection {
    /// It contains a private address, or address hints that cannot be read.
    Private,
    /// It contains an address in this blocked network.
    Network(u32),
}

impl Guard {
    /// Looks at all addresses of an answer to a question for `name`. Does not allocate.
    /// `networks`: whether the blocked networks count for this client and name.
    pub fn object(&self, name: &Name, message: &[u8], networks: bool) -> Option<Objection> {
        let networks = if networks { &self.networks[..] } else { &[] };
        let rebinding = self.rebinding && !self.private_names.iter().any(|allowed| name.is_within(allowed));
        if networks.is_empty() && !rebinding {
            return None;
        }
        let mut found = None;
        let mut judge = |address: IpAddr| {
            for address in [Some(address), inside(address).map(IpAddr::V4)].into_iter().flatten() {
                if rebinding && is_private(address) {
                    found = Some(Objection::Private);
                } else if let Some(at) = networks.iter().position(|network| network.contains(address)) {
                    found = found.or(Some(Objection::Network(at as u32)));
                }
            }
        };
        if addresses(message, &mut judge).is_none() && rebinding {
            return Some(Objection::Private);
        }
        found
    }
}

/// Calls `each` for the addresses in all sections. `None` if something cannot be read.
fn addresses(message: &[u8], each: &mut impl FnMut(IpAddr)) -> Option<()> {
    let header = Header::parse(message).ok()?;
    if message.len() == HEADER || header.counts[1..] == [0, 0, 0] {
        return Some(());
    }
    let question = Question::parse(message).ok()?;
    for record in Records::after_question(message, &header, &question) {
        let record = record.ok()?;
        let data = message.get(record.data.clone())?;
        match record.rtype {
            qtype::A => each(IpAddr::from(<[u8; 4]>::try_from(data).ok()?)),
            qtype::AAAA => each(IpAddr::from(<[u8; 16]>::try_from(data).ok()?)),
            qtype::SVCB | qtype::HTTPS => hints(message, &record.data, each)?,
            _ => {}
        }
    }
    Some(())
}

/// The address hints of an HTTPS or SVCB record (RFC 9460, section 7.3).
fn hints(message: &[u8], data: &std::ops::Range<usize>, each: &mut impl FnMut(IpAddr)) -> Option<()> {
    let (_, start) = Name::parse(message, data.start + 2).ok()?;
    let mut rest = message.get(start..data.end)?;
    while !rest.is_empty() {
        let (head, after) = rest.split_first_chunk::<4>()?;
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let (value, after) = after.split_at_checked(length)?;
        match u16::from_be_bytes([head[0], head[1]]) {
            4 => {
                let (list, []) = value.as_chunks::<4>() else { return None };
                list.iter().for_each(|address| each(IpAddr::from(*address)));
            }
            6 => {
                let (list, []) = value.as_chunks::<16>() else { return None };
                list.iter().for_each(|address| each(IpAddr::from(*address)));
            }
            _ => {}
        }
        rest = after;
    }
    Some(())
}

/// The IPv4 address that an IPv6 address stands for: mapped, compatible, NAT64, 6to4 and ISATAP.
fn inside(address: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(address) = address else { return None };
    let parts = address.segments();
    let join = |high: u16, low: u16| Some(Ipv4Addr::from(u32::from(high) << 16 | u32::from(low)));
    match parts {
        [0, 0, 0, 0, 0, 0 | 0xffff, high, low]
        | [0, 0, 0, 0, 0xffff, 0, high, low]
        | [0x64, 0xff9b, 0, 0, 0, 0, high, low]
        // A NAT64 in the own network. The place of the address depends on its prefix; this is /96.
        | [0x64, 0xff9b, 1, _, _, _, high, low]
        | [_, _, _, _, 0 | 0x200, 0x5efe, high, low]
        | [0x2002, high, low, ..] => join(high, low),
        _ => None,
    }
}

/// Addresses of the own computer and of networks like this one. Other addresses without a public
/// service, such as those for documentation, lead nowhere and do no harm.
fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => matches!(
            address.octets(),
            [0 | 10 | 127, ..] | [100, 64..=127, ..] | [169, 254, ..] | [172, 16..=31, ..] | [192, 168, ..]
        ),
        // Unique local, link-local and the older site-local addresses.
        IpAddr::V6(address) => {
            address == Ipv6Addr::UNSPECIFIED
                || address == Ipv6Addr::LOCALHOST
                || matches!(address.segments()[0], 0xfc00..=0xfdff | 0xfe80..=0xfeff)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private(text: &str) -> bool {
        let address: IpAddr = text.parse().expect("an address");
        is_private(address) || inside(address).is_some_and(|address| is_private(address.into()))
    }

    #[test]
    fn private_addresses_in_all_forms() {
        for text in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.31.255.255",
            "192.168.1.1",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:0:192.168.1.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "2002:c0a8:101::1",
            "2620:fe::5efe:192.168.1.1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
        ] {
            assert!(private(text), "{text}");
        }
        for text in [
            "9.9.9.9",
            "100.128.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "::ffff:9.9.9.9",
            "64:ff9b::9.9.9.9",
            "2002:909:909::1",
            "2620:fe::fe",
            "2620:fe::c0a8:101",
        ] {
            assert!(!private(text), "{text}");
        }
    }
}
