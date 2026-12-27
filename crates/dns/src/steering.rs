//! Leads clients to the URL gateway, for the few hosts that have rules for addresses.
//!
//! Hosts, groups and the addresses of the gateway come from the configuration only. The gateway merely
//! says that it is there and for which of these hosts it has a certificate. So a gateway that somebody has
//! taken over cannot lead anybody anywhere else.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use pacod_gate_wire::Name;

/// One bit for each group.
type Mask = [u64; 4];

fn has(mask: &Mask, group: u8) -> bool {
    mask[usize::from(group / 64)] & 1 << (group % 64) != 0
}

/// Rules for one host, or for a host with all names below it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Entry {
    /// The first rule, counted from 0.
    number: u32,
    /// Groups with a rule.
    groups: Mask,
    /// Groups with a rule that blocks the host where the gateway cannot look.
    blocks: Mask,
}

/// The hosts with rules for addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Steering {
    /// By the name in wire format: only for the name itself, and for the name with everything below.
    hosts: HashMap<Box<[u8]>, [Option<Entry>; 2]>,
    /// Hosts that the gateway must not look at; also for all names below?
    exceptions: HashMap<Box<[u8]>, bool>,
    /// Groups whose addresses the gateway may look at.
    inspects: Mask,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

/// What happens to a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Steered {
    /// The answer is the address of the gateway. With the number of a rule.
    Gateway(u32),
    /// The host is blocked, because the gateway cannot look.
    Blocked(u32),
}

impl Steering {
    /// `inspects` are the groups whose devices trust the certificates of the gateway.
    pub fn new(inspects: impl IntoIterator<Item = u8>, v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> Steering {
        let mut mask = Mask::default();
        inspects.into_iter().for_each(|group| mask[usize::from(group / 64)] |= 1 << (group % 64));
        Steering { hosts: HashMap::new(), exceptions: HashMap::new(), inspects: mask, v4, v6 }
    }

    /// Adds the rule with this number. `blocks`: the host is blocked for these groups where the gateway
    /// cannot look.
    pub fn add(&mut self, number: u32, host: &Name, below: bool, groups: Mask, blocks: bool) {
        let entry = self.hosts.entry(host.as_bytes().into()).or_default()[usize::from(below)]
            .get_or_insert(Entry { number, ..Entry::default() });
        entry.number = entry.number.min(number);
        for (word, more) in groups.iter().enumerate() {
            entry.groups[word] |= more;
            if blocks {
                entry.blocks[word] |= more;
            }
        }
    }

    /// Never leads anybody to the gateway for this host. The rules for it count as if the gateway could not look.
    pub fn except(&mut self, host: &Name, below: bool) {
        *self.exceptions.entry(host.as_bytes().into()).or_default() |= below;
    }

    fn is_exception(&self, name: &Name) -> bool {
        let is_own = self.exceptions.contains_key(name.as_bytes());
        is_own || name.suffixes().any(|suffix| self.exceptions.get(suffix) == Some(&true))
    }

    /// Whether the gateway may look at the addresses of this group.
    pub fn inspects(&self, group: u8) -> bool {
        has(&self.inspects, group)
    }

    /// The addresses of the gateway.
    pub(crate) fn addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        (self.v4, self.v6)
    }

    /// `served` are the hosts for which the gateway has a certificate. Without it, there is no gateway.
    pub(crate) fn find(&self, name: &Name, group: u8, served: Option<&Served>) -> Option<Steered> {
        let own = self.hosts.get(name.as_bytes()).and_then(|entries| entries[0].as_ref());
        let trees = name.suffixes().filter_map(|suffix| self.hosts.get(suffix)?[1].as_ref());
        let mut found: Option<(u32, bool)> = None;
        for entry in own.into_iter().chain(trees).filter(|entry| has(&entry.groups, group)) {
            let (number, blocks) = found.unwrap_or((entry.number, false));
            found = Some((number.min(entry.number), blocks || has(&entry.blocks, group)));
        }
        let (number, blocks) = found?;
        if self.inspects(group) && served.is_some_and(|served| served.has(name)) && !self.is_exception(name) {
            return Some(Steered::Gateway(number));
        }
        blocks.then_some(Steered::Blocked(number))
    }
}

/// The hosts for which the gateway has a certificate, with all names below them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Served(HashSet<Box<[u8]>>);

impl Served {
    /// What is not a name is left out.
    pub fn new<'a>(hosts: impl IntoIterator<Item = &'a str>) -> Served {
        Served(hosts.into_iter().filter_map(|host| Some(Name::from_text(host).ok()?.as_bytes().into())).collect())
    }

    fn has(&self, name: &Name) -> bool {
        name.suffixes().any(|suffix| self.0.contains(suffix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        Name::from_text(text).expect("a name")
    }

    #[test]
    fn who_is_led_where() {
        let mut steering = Steering::new([1], Some([192, 0, 2, 3].into()), None);
        steering.add(0, &name("www.example.com"), false, [0b111, 0, 0, 0], true);
        steering.add(1, &name("Example.net"), true, [0b011, 0, 0, 0], false);
        steering.add(2, &name("a.example.net"), false, [0b001, 0, 0, 0], true);
        let all = Served::new(["www.example.com", "example.net"]);
        let find = |host: &str, group, served| steering.find(&name(host), group, served);
        for (host, group, expected) in [
            ("WWW.example.com", 1, Some(Steered::Gateway(0))),
            ("www.example.com", 0, Some(Steered::Blocked(0))),
            ("www.example.com", 2, Some(Steered::Blocked(0))),
            ("www.example.com", 3, None),
            ("b.www.example.com", 1, None),
            ("example.com", 1, None),
            ("example.net", 1, Some(Steered::Gateway(1))),
            ("x.y.example.net", 1, Some(Steered::Gateway(1))),
            ("x.y.example.net", 0, None),
            ("a.example.net", 0, Some(Steered::Blocked(1))),
            ("example.net", 2, None),
            ("badexample.net", 1, None),
        ] {
            assert_eq!(find(host, group, Some(&all)), expected, "{host} for group {group}");
        }
        // Without the gateway, or without a certificate for this host.
        let other = Served::new(["example.net"]);
        for served in [None, Some(&other)] {
            assert_eq!(find("www.example.com", 1, served), Some(Steered::Blocked(0)));
        }
        assert_eq!(find("example.net", 1, None), None);
        // As if the gateway were not there, for these hosts only.
        steering.except(&name("www.example.com"), false);
        steering.except(&name("app.example.net"), true);
        steering.except(&name("one.example.net"), false);
        for (host, expected) in [
            ("www.example.com", Some(Steered::Blocked(0))),
            ("app.example.net", None),
            ("x.app.example.net", None),
            ("one.example.net", None),
            ("x.one.example.net", Some(Steered::Gateway(1))),
            ("example.net", Some(Steered::Gateway(1))),
        ] {
            assert_eq!(steering.find(&name(host), 1, Some(&all)), expected, "{host}");
        }
    }
}
