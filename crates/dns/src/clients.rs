use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;

use pacod_gate_policy::Client;
use pacod_gate_sys::neighbour::{InterfaceName, Mac, Neighbours};

use crate::devices::DeviceNames;
use crate::network::client;

const SETS: usize = 512;
const WAYS: usize = 8;
/// After this many milliseconds the MAC address of a known client is looked up again: its address
/// may belong to another device by then.
const LONGEST: u64 = 600_000;
/// The first wait if there was no MAC address. It doubles with every failure. The kernel often
/// learns the address of a new device only with the first answer to it.
const SHORTEST: u64 = 1000;

/// Where a client comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) address: IpAddr,
    interface: Option<InterfaceName>,
    mac: Option<Mac>,
}

impl Identity {
    /// What limits count: the device if it is known, so that it gains nothing from more addresses.
    pub(crate) fn number(&self) -> u128 {
        match self.mac {
            // Above all IPv4 addresses and below all IPv6 networks.
            Some([a, b, c, d, e, f]) => 1 << 56 | u128::from(u64::from_be_bytes([0, 0, a, b, c, d, e, f])),
            None => client(self.address),
        }
    }

    /// The MAC address, if the system knows it.
    pub(crate) fn mac(&self) -> Option<Mac> {
        self.mac
    }

    /// The client as the policy sees it. Its name comes from the DHCP server.
    pub(crate) fn client<'a>(&self, names: Option<&'a DeviceNames>) -> Client<'a> {
        let host = names.and_then(|names| names.of(self.address, self.mac));
        Client { address: self.address, interface: self.interface, mac: self.mac, host }
    }
}

/// Who answers questions about clients: the kernel, or a test.
pub(crate) trait Lookup {
    fn mac(&mut self, address: IpAddr, interface: u32) -> Option<Mac>;
    fn name(&mut self, interface: u32) -> Option<InterfaceName>;
}

impl Lookup for Neighbours {
    fn mac(&mut self, address: IpAddr, interface: u32) -> Option<Mac> {
        Neighbours::mac(self, address, interface)
    }

    fn name(&mut self, interface: u32) -> Option<InterfaceName> {
        Neighbours::name(self, interface)
    }
}

/// The last 4,096 clients, in memory of fixed size. In a full set, the client that was quiet for
/// longest is forgotten and recognised again with its next query.
pub(crate) struct Clients<L> {
    lookup: L,
    slots: Box<[[Option<Known>; WAYS]]>,
    hasher: RandomState,
}

#[derive(Clone, Copy)]
struct Known {
    identity: Identity,
    number: u32,
    used: u64,
    /// When to ask the kernel again, and how long to wait after another failure.
    again: u64,
    wait: u64,
}

impl<L: Lookup> Clients<L> {
    pub(crate) fn new(lookup: L) -> Clients<L> {
        Clients { lookup, slots: vec![[None; WAYS]; SETS].into(), hasher: RandomState::new() }
    }

    pub(crate) fn lookup(&mut self) -> &mut L {
        &mut self.lookup
    }

    /// Recognises a client. `now` is in milliseconds. Does not wait for the network or allocate.
    pub(crate) fn identify(&mut self, address: IpAddr, interface: u32, now: u64) -> Identity {
        let set = &mut self.slots[self.hasher.hash_one((address, interface)) as usize % SETS];
        let place = set
            .iter()
            .position(|slot| slot.is_some_and(|known| known.identity.address == address && known.number == interface));
        if let Some(known) = place.and_then(|place| set[place].as_mut()) {
            known.used = now;
            if now >= known.again {
                let mac = self.lookup.mac(address, interface);
                // A device that is quiet for a while disappears from the kernel's table. It keeps
                // its MAC address here until another one takes its place.
                known.identity.mac = mac.or(known.identity.mac);
                known.wait = if mac.is_some() { LONGEST } else { (known.wait * 2).min(LONGEST) };
                known.again = now + known.wait;
            }
            return known.identity;
        }
        let mac = self.lookup.mac(address, interface);
        let identity = Identity { address, interface: self.lookup.name(interface), mac };
        let wait = if mac.is_some() { LONGEST } else { SHORTEST };
        if let Some(slot) = set.iter_mut().min_by_key(|slot| slot.map_or(0, |known| known.used + 1)) {
            *slot = Some(Known { identity, number: interface, used: now, again: now + wait, wait });
        }
        identity
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[derive(Default)]
    struct Table {
        macs: HashMap<IpAddr, Mac>,
        questions: usize,
    }

    impl Lookup for Table {
        fn mac(&mut self, address: IpAddr, _interface: u32) -> Option<Mac> {
            self.questions += 1;
            self.macs.get(&address).copied()
        }

        fn name(&mut self, interface: u32) -> Option<InterfaceName> {
            let mut name = InterfaceName::default();
            name[0] = b'0' + interface as u8;
            Some(name)
        }
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    fn clients(macs: &[(&str, Mac)]) -> Clients<Table> {
        let macs = macs.iter().map(|(text, mac)| (address(text), *mac)).collect();
        Clients::new(Table { macs, questions: 0 })
    }

    #[test]
    fn a_known_client_causes_no_kernel_request() {
        let mut clients = clients(&[("192.0.2.1", [2; 6])]);
        for now in 1..10_000 {
            assert_eq!(clients.identify(address("192.0.2.1"), 1, now).mac, Some([2; 6]));
        }
        assert_eq!(clients.lookup.questions, 1);
    }

    #[test]
    fn a_mac_address_that_is_missing_at_first_is_found_soon() {
        let mut clients = clients(&[]);
        let new = address("192.0.2.1");
        assert_eq!(clients.identify(new, 1, 1).mac, None);
        clients.lookup.macs.insert(new, [2; 6]);
        assert_eq!(clients.identify(new, 1, 900).mac, None);
        assert_eq!(clients.identify(new, 1, 1001).mac, Some([2; 6]));
        // A client behind a router never has one: about ten questions in ten minutes, not one each.
        let far = address("198.51.100.1");
        clients.lookup.questions = 0;
        for now in (1..600_000).step_by(100) {
            clients.identify(far, 1, now);
        }
        assert!(clients.lookup.questions <= 11, "{}", clients.lookup.questions);
    }

    #[test]
    fn an_address_that_changes_hands_is_noticed() {
        let mut clients = clients(&[("192.0.2.1", [2; 6])]);
        let same = address("192.0.2.1");
        clients.identify(same, 1, 1);
        clients.lookup.macs.insert(same, [4; 6]);
        assert_eq!(clients.identify(same, 1, LONGEST + 1).mac, Some([4; 6]));
        clients.lookup.macs.clear();
        assert_eq!(clients.identify(same, 1, LONGEST * 2 + 2).mac, Some([4; 6]), "quiet, not gone");
    }

    #[test]
    fn the_same_address_on_two_interfaces_is_two_clients() {
        let mut clients = clients(&[]);
        let one = clients.identify(address("fe80::1"), 1, 1);
        let two = clients.identify(address("fe80::1"), 2, 1);
        assert_ne!(one.interface, two.interface);
        assert_eq!(clients.identify(address("fe80::1"), 1, 2), one);
    }

    #[test]
    fn limits_count_devices_not_addresses() {
        let mut clients = clients(&[("2001:db8::1", [2; 6]), ("2001:db8:0:1::1", [2; 6]), ("192.0.2.1", [2; 6])]);
        let mut number = |text| clients.identify(address(text), 1, 1).number();
        assert_eq!(number("2001:db8::1"), number("2001:db8:0:1::1"));
        assert_eq!(number("2001:db8::1"), number("192.0.2.1"));
        assert_ne!(number("192.0.2.1"), number("192.0.2.2"));
        assert_ne!(number("192.0.2.2"), number("192.0.2.3"));
    }

    #[test]
    fn a_flood_of_addresses_needs_no_more_memory() {
        let mut clients = clients(&[("192.0.2.1", [2; 6])]);
        for number in 0..100_000u32 {
            clients.identify(IpAddr::V4((0x0a00_0000 + number).into()), 1, 2 + u64::from(number));
        }
        assert_eq!(clients.slots.len() * WAYS, 4096);
        assert_eq!(clients.identify(address("192.0.2.1"), 1, 200_000).mac, Some([2; 6]), "recognised again");
    }
}
