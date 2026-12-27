//! Names of devices that have their address from the DHCP server.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use pacod_gate_policy::Target;
use pacod_gate_sys::neighbour::Mac;
use pacod_gate_wire::Name;

/// How long others may keep an answer, in seconds: half of the shortest lease.
pub(crate) const LIFETIME: u32 = 60;

/// The names, for one version of the configuration. Never changed, only replaced.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeviceNames {
    /// The number of the zone that they are in.
    zone: u32,
    names: HashMap<Name, Ipv4Addr>,
    addresses: HashMap<Ipv4Addr, Name>,
    /// For devices that ask over IPv6.
    macs: HashMap<Mac, Name>,
}

impl DeviceNames {
    /// No names yet, in the zone with this number.
    pub fn new(zone: u32) -> DeviceNames {
        DeviceNames { zone, ..DeviceNames::default() }
    }

    /// Adds a device. The first one with a name or an address has it. Returns whether it was added.
    pub fn add(&mut self, name: Name, address: Ipv4Addr, mac: Option<Mac>) -> bool {
        if self.names.contains_key(&name) || self.addresses.contains_key(&address) {
            return false;
        }
        self.names.insert(name, address);
        self.addresses.insert(address, name);
        if let Some(mac) = mac {
            self.macs.entry(mac).or_insert(name);
        }
        true
    }

    /// The number of the zone.
    pub(crate) fn zone(&self) -> u32 {
        self.zone
    }

    /// What a name in the zone with this number leads to. Does not allocate.
    pub(crate) fn find(&self, name: &Name, zone: u32) -> Option<Target> {
        if zone == self.zone
            && let Some(address) = self.names.get(name)
        {
            return Some(Target::Address(Some(*address), None));
        }
        self.addresses.get(&reverse(name)?).map(|name| Target::Name(*name))
    }

    /// The name of a device that asks.
    pub(crate) fn of(&self, address: IpAddr, mac: Option<Mac>) -> Option<&Name> {
        let by_address = match address.to_canonical() {
            IpAddr::V4(address) => self.addresses.get(&address),
            IpAddr::V6(_) => None,
        };
        by_address.or_else(|| self.macs.get(&mac?))
    }
}

/// The IPv4 address in a complete reverse name.
fn reverse(name: &Name) -> Option<Ipv4Addr> {
    let mut labels = name.labels();
    let mut octets = [0; 4];
    for octet in octets.iter_mut().rev() {
        let label = labels.next()?;
        // Not `01` or `+1`, which are other names.
        if !label.iter().all(u8::is_ascii_digit) || label.len() > 1 && label[0] == b'0' {
            return None;
        }
        *octet = str::from_utf8(label).ok()?.parse().ok()?;
    }
    let is_end = labels.next() == Some(b"in-addr") && labels.next() == Some(b"arpa") && labels.next().is_none();
    is_end.then(|| octets.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        Name::from_text(text).expect("a name")
    }

    #[test]
    fn reverse_names() {
        assert_eq!(reverse(&name("9.2.0.192.in-addr.arpa")), Some([192, 0, 2, 9].into()));
        for wrong in [
            "2.0.192.in-addr.arpa",
            "1.9.2.0.192.in-addr.arpa",
            "09.2.0.192.in-addr.arpa",
            "256.2.0.192.in-addr.arpa",
            "9.2.0.192.in-addr.example",
            "9.2.0.192.in-addr.arpa.example",
            "x.2.0.192.in-addr.arpa",
        ] {
            assert_eq!(reverse(&name(wrong)), None, "{wrong}");
        }
        assert_eq!(reverse(&Name::ROOT), None);
    }

    #[test]
    fn the_first_one_has_the_name() {
        let mut names = DeviceNames::new(3);
        let (tv, radio) = (name("tv.home.arpa"), name("radio.home.arpa"));
        assert!(names.add(tv, [192, 0, 2, 1].into(), Some([2; 6])));
        assert!(!names.add(tv, [192, 0, 2, 2].into(), None) && !names.add(radio, [192, 0, 2, 1].into(), None));
        assert_eq!(names.find(&tv, 3), Some(Target::Address(Some([192, 0, 2, 1].into()), None)));
        assert_eq!(names.find(&tv, 2), None, "in another zone");
        assert_eq!(names.find(&name("1.2.0.192.in-addr.arpa"), 2), Some(Target::Name(tv)));
        assert_eq!(names.of("::ffff:192.0.2.1".parse().expect("an address"), None), Some(&tv));
        let six = "2001:db8::1".parse().expect("an address");
        assert_eq!((names.of(six, Some([2; 6])), names.of(six, None)), (Some(&tv), None));
    }
}
