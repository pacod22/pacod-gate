//! Compiles zones, own records and redirections into tables.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use pacod_gate_wire::{Name, qtype};

use crate::compile::CompileError;
use crate::file::{NODE, RECORD, REDIRECT, ZONE};
use crate::record::RecordData;
use crate::zone::{MAX_ZONES, Target, Zone, reverse_name, reverse_names};

/// Most bytes and most records of one type for one name, so that every answer fits a message.
const MAX_SET: usize = 32_000;
const MAX_RECORDS: usize = 500;
/// The longest prefix difference that is written out as single names: 4,096 for all networks of a zone.
const MAX_REVERSE: usize = 4096;
const EVERYBODY: [u64; 4] = [u64::MAX; 4];

/// What the configuration says.
#[derive(Debug, Default)]
pub(crate) struct Local {
    pub(crate) zones: Vec<Zone>,
    pub(crate) records: Vec<(Name, RecordData, u32)>,
    pub(crate) redirects: Vec<Redirect>,
}

#[derive(Debug)]
pub(crate) struct Redirect {
    pub(crate) name: Name,
    pub(crate) below: bool,
    pub(crate) groups: [u64; 4],
    pub(crate) target: Target,
    /// Gives way to an own one for the same name instead of contradicting it.
    pub(crate) weak: bool,
}

/// What stands in the table of names for one name. All numbers count from 1; 0 is nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Place {
    pub(crate) zone: u32,
    pub(crate) node: u32,
    /// The first redirection for the name, and for all names below it too.
    pub(crate) redirects: [u32; 2],
}

/// The finished tables.
#[derive(Debug, Default)]
pub(crate) struct Tables {
    pub(crate) places: Vec<(Name, Place)>,
    pub(crate) zones: Vec<u8>,
    pub(crate) nodes: Vec<u8>,
    pub(crate) records: Vec<u8>,
    pub(crate) redirects: Vec<u8>,
    pub(crate) data: Vec<u8>,
}

#[derive(Default)]
struct Node<'a> {
    /// The groups for which the name exists.
    groups: [u64; 4],
    /// Data, lifetime and the zone, from 1, that must be visible too.
    records: Vec<(std::borrow::Cow<'a, RecordData>, u32, u32)>,
}

impl Local {
    pub(crate) fn compile(&self, groups: [u64; 4]) -> Result<Tables, CompileError> {
        let wrong = |name: &Name, what: &str| CompileError::Local(format!("{name}: {what}"));
        if self.zones.len() > MAX_ZONES {
            return Err(CompileError::TooMany("zones"));
        }
        let known = |mask: &[u64; 4]| mask.iter().zip(groups).all(|(mask, known)| mask & !known == 0);
        let mut tables = Tables::default();
        let mut places: HashMap<Name, Place> = HashMap::new();
        for (number, zone) in (1..).zip(&self.zones) {
            if !known(&zone.groups) {
                return Err(CompileError::Unknown("the group of a zone"));
            }
            if zone.name == Name::ROOT {
                return Err(wrong(&zone.name, "the root cannot be a local zone"));
            }
            let mut names = vec![zone.name];
            for &(address, prefix) in &zone.reverse {
                let reverse = reverse_names(address, prefix);
                if reverse.is_empty() || prefix == 0 {
                    return Err(wrong(&zone.name, "a reverse network has a wrong prefix"));
                }
                names.extend(reverse);
            }
            if names.len() > MAX_REVERSE {
                return Err(CompileError::TooMany("reverse networks in one zone"));
            }
            for name in names {
                let place = &mut places.entry(name).or_default().zone;
                if *place != 0 {
                    return Err(wrong(&name, "it belongs to two zones"));
                }
                *place = number;
            }
            tables.zones.extend(zone.groups.iter().flat_map(|word| word.to_le_bytes()));
            let (address, port) = zone
                .forward
                .map_or(([0; 16], 0), |server| (crate::model::number(server.ip()).to_le_bytes(), server.port()));
            if zone.forward.is_some() && port == 0 {
                return Err(wrong(&zone.name, "the port of its server is 0"));
            }
            tables.zones.extend([u8::from(zone.forward.is_some()), u8::from(zone.public)]);
            tables.zones.extend(port.to_le_bytes());
            tables.zones.extend([0; 12]);
            tables.zones.extend(address);
        }
        debug_assert_eq!(tables.zones.len(), self.zones.len() * ZONE);

        // Suffixes are compared as bytes, which every name can be borrowed as.
        let zones: HashMap<&[u8], u32> = places.iter().map(|(name, place)| (name.as_bytes(), place.zone)).collect();
        let zone_of = |name: &Name| name.suffixes().find_map(|suffix| zones.get(suffix).copied()).unwrap_or(0);
        let nodes = self.nodes(&zones, &zone_of)?;

        for (name, node) in &nodes {
            for of_type in node.records.iter().map(|(data, ..)| data.rtype) {
                let same = || node.records.iter().filter(|(data, ..)| data.rtype == of_type);
                if same().count() > MAX_RECORDS
                    || same().map(|(data, ..)| data.bytes.len() + 12).sum::<usize>() > MAX_SET
                {
                    return Err(wrong(name, "it has too many records of one type"));
                }
                if of_type == qtype::CNAME && node.records.len() > 1 {
                    return Err(wrong(name, "a CNAME record cannot stand next to other records"));
                }
            }
            tables.nodes.extend(node.groups.iter().flat_map(|word| word.to_le_bytes()));
            tables.nodes.extend(((tables.records.len() / RECORD) as u32).to_le_bytes());
            tables.nodes.extend((node.records.len() as u32).to_le_bytes());
            for (data, ttl, zone) in &node.records {
                tables.records.extend(data.rtype.to_le_bytes());
                tables.records.extend((data.bytes.len() as u16).to_le_bytes());
                tables.records.extend((tables.data.len() as u32).to_le_bytes());
                tables.records.extend(ttl.to_le_bytes());
                tables.records.extend(zone.to_le_bytes());
                tables.data.extend(&data.bytes);
            }
        }
        for (number, (name, _)) in (1..).zip(nodes) {
            places.entry(name).or_default().node = number;
        }
        self.redirects(known, &mut places, &mut tables)?;
        tables.places = places.into_iter().collect();
        Ok(tables)
    }

    /// Every name that exists, in a fixed order.
    fn nodes<'a>(
        &'a self,
        zones: &HashMap<&[u8], u32>,
        zone_of: &dyn Fn(&Name) -> u32,
    ) -> Result<Vec<(Name, Node<'a>)>, CompileError> {
        use std::borrow::Cow;
        let mut records: BTreeMap<Vec<u8>, (Name, Node)> = BTreeMap::new();
        let mut add = |name: Name, data: Cow<'a, RecordData>, ttl| {
            // A reverse lookup must not name something that is hidden.
            let target = if data.rtype == qtype::PTR { data.target().map_or(0, |target| zone_of(&target)) } else { 0 };
            let (_, node) = records.entry(name.as_bytes().to_vec()).or_insert_with(|| (name, Node::default()));
            if !node.records.iter().any(|(other, ..)| *other == data) {
                node.records.push((data, ttl, target));
            }
        };
        let mut explicit = Vec::new();
        for (name, data, ttl) in &self.records {
            if *name == Name::ROOT || name.labels().any(|label| label == b"*") {
                return Err(CompileError::Local(format!("{name}: a record needs a complete name")));
            }
            if data.rtype == qtype::PTR {
                explicit.push(*name);
            }
            add(*name, Cow::Borrowed(data), *ttl);
        }
        for (name, data, ttl) in &self.records {
            let Some(address) = address(data) else { continue };
            let reverse = reverse_name(address);
            let zone = zone_of(&reverse).checked_sub(1).map(|zone| &self.zones[zone as usize]);
            if zone.is_some_and(|zone| zone.forward.is_none()) && !explicit.contains(&reverse) {
                let data = RecordData { rtype: qtype::PTR, bytes: name.as_bytes().to_vec() };
                add(reverse, Cow::Owned(data), *ttl);
            }
        }

        // In a zone, a name also exists if a name below it does, but only for those who see that one.
        let groups = |zone: u32| zone.checked_sub(1).map_or(EVERYBODY, |zone| self.zones[zone as usize].groups);
        let mut exists: Vec<(Name, [u64; 4])> = Vec::new();
        for (name, node) in records.values() {
            let mut mask = [0; 4];
            for (.., zone) in &node.records {
                mask = both(mask, groups(*zone), |a, b| a | b);
            }
            exists.push((*name, both(mask, groups(zone_of(name)), |a, b| a & b)));
        }
        for (name, zone) in zones {
            if let Ok((name, _)) = Name::parse(name, 0) {
                exists.push((name, groups(*zone)));
            }
        }
        for (name, mask) in exists {
            for suffix in name.suffixes() {
                let Ok((above, _)) = Name::parse(suffix, 0) else { break };
                // Outside a zone, only the names with records are known.
                if above != name && zone_of(&above) == 0 {
                    break;
                }
                let (_, node) = records.entry(suffix.to_vec()).or_insert_with(|| (above, Node::default()));
                node.groups = both(node.groups, mask, |a, b| a | b);
            }
        }
        Ok(records.into_values().collect())
    }

    /// Links each redirection to the next one for the same name.
    fn redirects(
        &self,
        known: impl Fn(&[u64; 4]) -> bool,
        places: &mut HashMap<Name, Place>,
        tables: &mut Tables,
    ) -> Result<(), CompileError> {
        let mut next = vec![0u32; self.redirects.len()];
        // Weak ones come last, so that they are found last.
        let mut order: Vec<usize> = (0..self.redirects.len()).collect();
        order.sort_by_key(|&index| self.redirects[index].weak);
        let mut last: HashMap<(Name, bool), Vec<usize>> = HashMap::new();
        for index in order {
            let redirect = &self.redirects[index];
            if !known(&redirect.groups) {
                return Err(CompileError::Unknown("the group of a redirection"));
            }
            let earlier = last.entry((redirect.name, redirect.below)).or_default();
            let against = earlier.iter().map(|&other| &self.redirects[other]).find(|other| {
                let common = other.groups.iter().zip(redirect.groups).any(|(a, b)| a & b != 0);
                common && !redirect.weak && other.target != redirect.target
            });
            if against.is_some() {
                let text = format!("{}: it is redirected to two places for the same group", redirect.name);
                return Err(CompileError::Local(text));
            }
            match earlier.last() {
                Some(&before) => next[before] = index as u32 + 1,
                None => {
                    let place = places.entry(redirect.name).or_default();
                    place.redirects[usize::from(redirect.below)] = index as u32 + 1;
                }
            }
            earlier.push(index);
        }
        for (redirect, next) in self.redirects.iter().zip(next) {
            let at = tables.data.len() as u32;
            let kind = match &redirect.target {
                Target::Name(name) => {
                    tables.data.extend(name.as_bytes());
                    1u32
                }
                Target::Address(v4, v6) => {
                    tables.data.extend(v4.map_or([0; 4], |address| address.octets()));
                    tables.data.extend(v6.map_or([0; 16], |address| address.octets()));
                    u32::from(v4.is_some()) << 1 | u32::from(v6.is_some()) << 2
                }
            };
            tables.redirects.extend(redirect.groups.iter().flat_map(|word| word.to_le_bytes()));
            for value in [next, kind, at, tables.data.len() as u32 - at] {
                tables.redirects.extend(value.to_le_bytes());
            }
        }
        debug_assert_eq!(tables.redirects.len(), self.redirects.len() * REDIRECT);
        debug_assert_eq!(tables.nodes.len() % NODE, 0);
        Ok(())
    }

    /// The addresses of a host by its name or, if that has no dot, by its first part.
    pub(crate) fn addresses(&self, host: &Name) -> impl Iterator<Item = IpAddr> {
        let short = host.labels().nth(1).is_none();
        self.records.iter().filter_map(move |(name, data, _)| {
            let same = name == host || (short && name.labels().next() == host.labels().next());
            same.then(|| address(data)).flatten()
        })
    }
}

fn both(a: [u64; 4], b: [u64; 4], join: impl Fn(u64, u64) -> u64) -> [u64; 4] {
    std::array::from_fn(|word| join(a[word], b[word]))
}

fn address(data: &RecordData) -> Option<IpAddr> {
    match data.rtype {
        qtype::A => <[u8; 4]>::try_from(&data.bytes[..]).ok().map(IpAddr::from),
        qtype::AAAA => <[u8; 16]>::try_from(&data.bytes[..]).ok().map(IpAddr::from),
        _ => None,
    }
}
