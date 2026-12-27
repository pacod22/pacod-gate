//! Local zones, names that never leave the network, and redirections.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use pacod_gate_wire::{Name, qtype};

use crate::model::Decision;

/// Most local zones in one policy.
pub const MAX_ZONES: usize = 256;

/// A local zone.
#[derive(Clone, Debug)]
pub struct Zone {
    /// Its name. It contains this name and all names below, except those of a more specific zone.
    pub name: Name,
    /// Networks whose reverse names belong to the zone.
    pub reverse: Vec<(IpAddr, u8)>,
    /// The groups that see it, one bit for each.
    pub groups: [u64; 4],
    /// What all other groups get: the public answer, or "name does not exist".
    pub public: bool,
    /// The server that knows the zone. Without one, only own records exist.
    pub forward: Option<SocketAddr>,
}

/// Where a redirected name leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::large_enum_variant, reason = "a box would allocate for every query")]
pub enum Target {
    /// Own addresses.
    Address(Option<Ipv4Addr>, Option<Ipv6Addr>),
    /// Another name.
    Name(Name),
}

/// What happens to a query, in the order of PLAN.md.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// The name does not exist: a zone, by its number, hides it or does not have it; or, without a
    /// number, it is one of the names that never leave the network.
    ///
    /// For a client there must be no difference between these cases.
    Missing(Option<u32>),
    /// The name has own records, or exists because names below it have some.
    Local {
        /// The zone, if the name is in one.
        zone: Option<u32>,
        /// For [`Policy::records`](crate::Policy::records).
        node: u32,
    },
    /// The name, or the address in a reverse name, belongs to a device with a lease. A policy knows nothing
    /// about them: the server says this where the policy finds nothing.
    Device {
        /// The zone in which the policy has found nothing.
        zone: u32,
        /// The address, or the name for a reverse name.
        target: Target,
    },
    /// Another server knows the name.
    Forward {
        /// The zone.
        zone: u32,
        /// The server.
        server: SocketAddr,
    },
    /// The name leads somewhere else.
    Redirect {
        /// The redirection, by the order in which they were added.
        number: u32,
        /// Where it leads.
        target: Target,
    },
    /// A public name: rules and lists decide.
    Decided(Decision),
}

/// Whether redirections apply to this type: all types that are used to reach a server. Others, such
/// as MX, belong to the original name.
pub(crate) fn redirects(rtype: u16) -> bool {
    matches!(rtype, qtype::A | qtype::AAAA | qtype::CNAME | qtype::SVCB | qtype::HTTPS | qtype::ANY)
}

/// Whether a name belongs to the own network even without a zone: `home.arpa` (RFC 8375),
/// `internal`, `local` (RFC 6762), `localhost` and `invalid` (RFC 6761), `onion` (RFC 7686), reverse
/// names of private networks (RFC 6303, RFC 7793), and names without a dot.
///
/// Does not allocate.
pub fn stays_local(name: &Name, rtype: u16) -> bool {
    let Some(last) = name.labels().last() else { return false };
    match last {
        b"internal" | b"local" | b"localhost" | b"invalid" | b"onion" => true,
        b"arpa" if private(name) => true,
        // Validating clients need these about top-level domains.
        _ => name.labels().nth(1).is_none() && !matches!(rtype, qtype::NS | qtype::SOA | 43 | 48),
    }
}

/// `home.arpa` and private reverse names.
fn private(name: &Name) -> bool {
    let mut labels = [&[][..]; 128];
    let mut count = 0;
    for (place, label) in labels.iter_mut().zip(name.labels()) {
        *place = label;
        count += 1;
    }
    let labels = &mut labels[..count];
    labels.reverse();
    match labels {
        [_, b"home", ..] => true,
        [_, b"in-addr", octets @ ..] => {
            let mut octets = octets.iter().map(|label| str::from_utf8(label).ok()?.parse::<u8>().ok());
            match octets.next().flatten() {
                Some(0 | 10 | 127) => true,
                Some(100) => matches!(octets.next().flatten(), Some(64..=127)),
                Some(169) => octets.next().flatten() == Some(254),
                Some(172) => matches!(octets.next().flatten(), Some(16..=31)),
                Some(192) => octets.next().flatten() == Some(168),
                Some(255) => octets.take(3).filter(|octet| *octet == Some(255)).count() == 3,
                _ => false,
            }
        }
        [_, b"ip6", nibbles @ ..] => match nibbles {
            [b"f", b"c" | b"d", ..] | [b"f", b"e", b"8" | b"9" | b"a" | b"b", ..] => true,
            // :: and ::1
            [zeros @ .., b"0" | b"1"] => zeros.len() == 31 && zeros.iter().all(|nibble| *nibble == b"0"),
            _ => false,
        },
        _ => false,
    }
}

/// The reverse name of an address.
pub(crate) fn reverse_name(address: IpAddr) -> Name {
    let longest = if address.is_ipv4() { 32 } else { 128 };
    reverse_names(address, longest).into_iter().next().unwrap_or(Name::ROOT)
}

/// The names that together cover the reverse names of a network: one if the prefix ends at a dot of
/// the reverse name, otherwise up to 128. None if the prefix is too long.
pub(crate) fn reverse_names(address: IpAddr, prefix: u8) -> Vec<Name> {
    let (bits, longest, step, end) = match address {
        IpAddr::V4(address) => (u128::from(u32::from(address)) << 96, 32, 8, "in-addr.arpa"),
        IpAddr::V6(address) => (u128::from(address), 128, 4, "ip6.arpa"),
    };
    let prefix = u32::from(prefix);
    if prefix > longest {
        return Vec::new();
    }
    let whole = prefix.next_multiple_of(step);
    let bits = if prefix == 0 { 0 } else { bits & u128::MAX << (128 - prefix) };
    let names = (0..1u128 << (whole - prefix)).map(|number| {
        let bits = if whole == 0 { 0 } else { bits | number << (128 - whole) };
        let mut text = String::new();
        for at in (0..whole / step).rev() {
            let part = bits << (at * step) >> (128 - step);
            text += &if step == 8 { format!("{part}.") } else { format!("{part:x}.") };
        }
        Name::from_text(&(text + end)).unwrap_or(Name::ROOT)
    });
    names.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        Name::from_text(text).expect("a valid name")
    }

    #[test]
    fn names_that_never_leave_the_network() {
        for text in [
            "home.arpa",
            "a.b.home.arpa",
            "internal",
            "nas.internal",
            "printer",
            "printer.local",
            "x.localhost",
            "x.onion",
            "1.0.0.10.in-addr.arpa",
            "10.in-addr.arpa",
            "1.1.31.172.in-addr.arpa",
            "168.192.in-addr.arpa",
            "9.254.169.in-addr.arpa",
            "1.64.100.in-addr.arpa",
            "1.0.0.127.in-addr.arpa",
            "255.255.255.255.in-addr.arpa",
            "1.0.d.f.ip6.arpa",
            "0.8.e.f.ip6.arpa",
            &reverse_name("::1".parse().expect("an address")).to_string(),
        ] {
            assert!(stays_local(&name(text), qtype::PTR), "{text}");
        }
        for text in [
            "example.com",
            "arpa.example",
            "home.arpa.example",
            "8.8.8.8.in-addr.arpa",
            "172.in-addr.arpa",
            "1.32.172.in-addr.arpa",
            "192.in-addr.arpa",
            "1.255.in-addr.arpa",
            "1.0.0.2.ip6.arpa",
            "0.ip6.arpa",
            "in-addr.arpa",
            "xhome.arpa",
        ] {
            assert!(!stays_local(&name(text), qtype::PTR), "{text}");
        }
        assert!(!stays_local(&Name::ROOT, qtype::NS));
        assert!(!stays_local(&name("com"), 43), "validating clients ask for DS");
        assert!(stays_local(&name("com"), qtype::A));
    }

    #[test]
    fn reverse_names_of_networks() {
        let names = |address: &str, prefix| -> Vec<String> {
            reverse_names(address.parse().expect("an address"), prefix).iter().map(Name::to_string).collect()
        };
        assert_eq!(names("192.168.1.77", 24), ["1.168.192.in-addr.arpa"]);
        assert_eq!(names("192.168.3.0", 23), ["2.168.192.in-addr.arpa", "3.168.192.in-addr.arpa"]);
        assert_eq!(names("192.168.1.64", 31), ["64.1.168.192.in-addr.arpa", "65.1.168.192.in-addr.arpa"]);
        assert_eq!(names("0.0.0.0", 0), ["in-addr.arpa"]);
        assert_eq!(names("0.0.0.0", 1).len(), 128);
        assert_eq!(names("fd00:12::", 32), ["2.1.0.0.0.0.d.f.ip6.arpa"]);
        assert_eq!(names("fc00::", 7), ["c.f.ip6.arpa", "d.f.ip6.arpa"]);
        assert_eq!(names("192.168.1.0", 33), Vec::<String>::new());
        assert_eq!(reverse_name("192.0.2.1".parse().expect("an address")), name("1.2.0.192.in-addr.arpa"));
    }
}
