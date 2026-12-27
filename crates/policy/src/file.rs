//! The compiled policy. All numbers are little-endian.
//!
//! | Position | Content |
//! | --- | --- |
//! | 0 | `PACODPOL` |
//! | 8 | version of the format, 4 bytes |
//! | 12 | number of list sets, 4 bytes |
//! | 16 | number of names, 8 bytes |
//! | 24 | key of the hash, 16 bytes |
//! | 40 | checksum of everything else, 8 bytes |
//! | 48 | number of rules, groups, networks, regular expressions, MAC addresses, host names, interfaces, addresses of host names, zones, nodes, records, redirections and bytes of data, 4 bytes each, then zeros |
//! | 128 | 65,537 bucket starts of 4 bytes, then 4 bytes of zero |
//! | then | names, 8 bytes each: lower 48 bits of the hash above 16 bits of list-set number |
//! | then | list sets, 40 bytes each: lists for the name, lists for all names below it too (8 bytes each), first rule for the name, first rule for all names below it too, zone, node, first redirection for the name, first redirection for all names below it too (4 bytes each) |
//! | then | rules, 64 bytes each: groups (32), next rule for the same name (4), action (4), answer (24) |
//! | then | groups, 48 bytes each: allowing lists (8), blocking lists (8), default (8), answer (24) |
//! | then | networks, 24 bytes each: address (16), length of the prefix (4), group (4); longest prefix first |
//! | then | MAC addresses, 8 bytes each: address (6), group (2); in order, each only once |
//! | then | host names, 16 bytes each: hash (8), group (8) |
//! | then | interfaces, 24 bytes each: name, filled with zeros (16), group (4), zero (4) |
//! | then | addresses of host names, 24 bytes each: address (16), group (8) |
//! | then | zones, 64 bytes each: groups that see it (32), has a server (1), others get the public answer (1), port (2), zeros (12), address of the server (16) |
//! | then | nodes, which are names that exist, 40 bytes each: groups for which it exists (32), first record, counted from 0 (4), number of records (4) |
//! | then | records, 16 bytes each: type (2), length of the data (2), position of the data (4), lifetime (4), zone that must be visible too (4) |
//! | then | redirections, 48 bytes each: groups (32), next one for the same name (4), kind (4): 1 name, 2 and 4 IPv4 and IPv6 address, position of the data (4), length of the data (4) |
//! | then | data of records and redirections |
//! | then | regular expressions, 40 bytes each: rule, counted from 0 (4), inverted (1), all types but the listed ones (1), number of types (1), zero (1), types (32) |
//! | then | text of each regular expression: length (4), content |
//!
//! Rules, zones, nodes and redirections are numbered from 1; 0 is none. The highest bit of the group of a network or an interface
//! says that the group is strict.
//!
//! The upper 16 bits of the hash are the number of the bucket. Within a bucket, names are sorted.

use std::fmt;
use std::fs::File;
use std::hash::Hasher;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;

use pacod_gate_sys::map::Map;
use pacod_gate_sys::neighbour::{InterfaceName, Mac};
use pacod_gate_wire::Name;
use siphasher::sip::SipHasher13;

use crate::model::{Action, BlockAnswer, Cause, Client, Decision, number};
use crate::regex::Expressions;
use crate::zone::{Route, Target, redirects, stays_local};

pub(crate) const MAGIC: &[u8; 8] = b"PACODPOL";
pub(crate) const VERSION: u32 = 6;
pub(crate) const CHECKSUM: usize = 40;
pub(crate) const BUCKETS: usize = 1 << 16;
pub(crate) const STARTS: usize = 128;
pub(crate) const NAMES: usize = STARTS + (BUCKETS + 2) * 4;
pub(crate) const NAME: usize = 8;
pub(crate) const SET: usize = 40;
pub(crate) const RULE: usize = 64;
pub(crate) const GROUP: usize = 48;
pub(crate) const NETWORK: usize = 24;
pub(crate) const REGEX: usize = 40;
pub(crate) const MAC: usize = 8;
pub(crate) const HOST: usize = 16;
pub(crate) const INTERFACE: usize = 24;
pub(crate) const HOST_ADDRESS: usize = 24;
pub(crate) const ZONE: usize = 64;
pub(crate) const NODE: usize = 40;
pub(crate) const RECORD: usize = 16;
pub(crate) const REDIRECT: usize = 48;
pub(crate) const STRICT: u32 = 1 << 31;

/// A set of lists, one bit for each.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lists(pub u64);

impl Lists {
    /// The lists that are in both sets.
    pub fn and(self, other: Lists) -> Lists {
        Lists(self.0 & other.0)
    }

    /// The first list.
    pub fn first(self) -> Option<u32> {
        (self.0 != 0).then(|| self.0.trailing_zeros())
    }
}

/// Why a file is not used.
#[derive(Debug)]
pub enum Error {
    /// It cannot be read.
    Io(io::Error),
    /// It is damaged or was not made by this program.
    Damaged(&'static str),
    /// It has another version of the format.
    Version(u32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(error) => write!(f, "the policy file cannot be read: {error}"),
            Error::Damaged(what) => write!(f, "the policy file is damaged: {what}"),
            Error::Version(version) => write!(f, "the policy file has format {version}, expected {VERSION}"),
        }
    }
}

impl std::error::Error for Error {}

/// A policy that has been checked.
#[derive(Debug)]
pub struct Policy {
    map: Map,
    key: (u64, u64),
    names: usize,
    sets: usize,
    rules: Table,
    groups: Table,
    networks: Table,
    macs: Table,
    hosts: Table,
    interfaces: Table,
    host_addresses: Table,
    zones: Table,
    nodes: Table,
    records: Table,
    redirects: Table,
    data: Table,
    regexes: Table,
    expressions: Expressions,
}

/// Where records of one size are in the file.
#[derive(Clone, Copy, Debug)]
struct Table {
    at: usize,
    count: usize,
}

impl Table {
    fn get<'a>(&self, file: &'a [u8], index: usize, size: usize) -> Option<&'a [u8]> {
        if index >= self.count {
            return None;
        }
        let at = self.at + index * size;
        file.get(at..at + size)
    }
}

/// What the table says about a name and its parent domains.
#[derive(Default)]
struct Found {
    lists: u64,
    /// The first matching allow rule and block rule.
    allow: Option<u32>,
    block: Option<(u32, Option<BlockAnswer>)>,
    /// The most specific zone, the node of the name itself, and the first redirection, from 1.
    zone: u32,
    node: u32,
    redirect: u32,
}

/// How a client was recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recognised {
    /// By its address.
    Network,
    /// By the interface it is reached through.
    Interface,
    /// By its MAC address.
    Mac,
    /// By its host name.
    Host,
    /// Not at all.
    Default,
}

/// Everything in the policy that applies to a public name, also what is overruled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Matches {
    /// The first own rule that allows it.
    pub allow: Option<u32>,
    /// The first own rule that blocks it.
    pub block: Option<u32>,
    /// The lists that contain it, each with the entry: the name itself or a parent domain.
    pub lists: Vec<(u32, Name)>,
}

/// An own record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalRecord<'a> {
    /// Its type.
    pub rtype: u16,
    /// Its lifetime in seconds.
    pub ttl: u32,
    /// Its data. Names are complete and in lower case.
    pub data: &'a [u8],
}

impl Policy {
    /// Maps and checks a file. Reads it once completely.
    pub fn open(path: &Path) -> Result<Policy, Error> {
        let map = Map::open(&File::open(path).map_err(Error::Io)?).map_err(Error::Io)?;
        let damaged = Error::Damaged;
        if map.get(..8) != Some(MAGIC) {
            return Err(damaged("it is not a policy"));
        }
        let short = || damaged("it is too short");
        let version = u32_at(&map, 8).ok_or_else(short)?;
        if version != VERSION {
            return Err(Error::Version(version));
        }
        let sets = u32_at(&map, 12).ok_or_else(short)? as usize;
        let names = u64_at(&map, 16).and_then(|names| usize::try_from(names).ok()).ok_or_else(short)?;
        let key = (u64_at(&map, 24).ok_or_else(short)?, u64_at(&map, 32).ok_or_else(short)?);
        let count = |at| u32_at(&map, at).map(|count| count as usize).ok_or_else(short);
        // Three numbers of 32 bits with small factors cannot overflow; the number of names could.
        let at = names.checked_mul(NAME).and_then(|length| length.checked_add(NAMES + sets * SET)).ok_or_else(short)?;
        // Every table follows the one before it.
        let mut end = at;
        let mut table = |number: usize, size: usize| {
            let table = Table { at: end, count: count(48 + number * 4)? };
            end = end.saturating_add(table.count.saturating_mul(size));
            Ok(table)
        };
        let rules = table(0, RULE)?;
        let groups = table(1, GROUP)?;
        let networks = table(2, NETWORK)?;
        let macs = table(4, MAC)?;
        let hosts = table(5, HOST)?;
        let interfaces = table(6, INTERFACE)?;
        let host_addresses = table(7, HOST_ADDRESS)?;
        let zones = table(8, ZONE)?;
        let nodes = table(9, NODE)?;
        let records = table(10, RECORD)?;
        let redirects = table(11, REDIRECT)?;
        let data = table(12, 1)?;
        let regexes = table(3, REGEX)?;
        let texts = end;
        if texts > map.len() || (regexes.count == 0 && texts != map.len()) {
            return Err(damaged("its length is wrong"));
        }
        // A fuzzer could never guess it, and would test nothing behind it.
        if !cfg!(fuzzing) && u64_at(&map, CHECKSUM) != Some(checksum(&map)) {
            return Err(damaged("its checksum is wrong"));
        }
        // The checksum finds accidents. These find mistakes of the compiler.
        let starts = || (0..=BUCKETS).map(|bucket| start(&map, bucket));
        let rising = starts().zip(starts().skip(1)).all(|(from, to)| from <= to);
        if !rising || start(&map, 0) != Some(0) || start(&map, BUCKETS) != Some(names) {
            return Err(damaged("its index is wrong"));
        }
        let entries = map[NAMES..NAMES + names * NAME].as_chunks::<NAME>().0;
        if entries.iter().any(|entry| usize::from(u16::from_le_bytes([entry[0], entry[1]])) >= sets) {
            return Err(damaged("a list set is missing"));
        }
        if groups.count == 0 {
            return Err(damaged("it has no groups"));
        }
        let expressions =
            Expressions::read(&map[texts..], regexes.count).ok_or(damaged("a regular expression is wrong"))?;
        Ok(Policy {
            map,
            key,
            names,
            sets,
            rules,
            groups,
            networks,
            macs,
            hosts,
            interfaces,
            host_addresses,
            zones,
            nodes,
            records,
            redirects,
            data,
            regexes,
            expressions,
        })
    }

    /// Number of different names.
    pub fn names(&self) -> usize {
        self.names
    }

    /// Every list that contains `name`, or a parent domain together with all names below it.
    ///
    /// Reads only mapped memory, and does not allocate.
    pub fn lists(&self, name: &Name) -> Lists {
        Lists(self.find(name, None).lists)
    }

    /// The group of a client.
    ///
    /// Networks and interfaces of strict groups come first, so that no device can leave such a group
    /// with a forged MAC address or name. Then: network with the longest prefix, MAC address, host
    /// name, interface. All others are in [`DEFAULT_GROUP`](crate::DEFAULT_GROUP).
    pub fn group(&self, client: &Client) -> u8 {
        self.recognise(client).0
    }

    /// The group of a client, and by what it was recognised.
    pub fn recognise(&self, client: &Client) -> (u8, Recognised) {
        let address = number(client.address);
        let by = |by| move |group| (group, by);
        let network = |strict| self.network(address, strict).map(by(Recognised::Network));
        let interface = |strict| self.interface(client.interface.as_ref(), strict).map(by(Recognised::Interface));
        network(true)
            .or_else(|| interface(true))
            .or_else(|| network(false))
            .or_else(|| self.mac(client.mac?).map(by(Recognised::Mac)))
            .or_else(|| self.host(client.host?).map(by(Recognised::Host)))
            .or_else(|| self.host_address(address).map(by(Recognised::Host)))
            .or_else(|| interface(false))
            .unwrap_or((crate::DEFAULT_GROUP, Recognised::Default))
    }

    /// Whether a device can be recognised by its host name.
    pub fn uses_hosts(&self) -> bool {
        self.hosts.count > 0
    }

    /// Whether a group sees the zone with this number.
    pub fn sees(&self, zone: u32, group: u8) -> bool {
        self.zones.get(&self.map, zone as usize, ZONE).is_some_and(|zone| member(zone, group))
    }

    /// Whether a group blocks everything that nothing allows.
    pub fn is_strict(&self, group: u8) -> bool {
        self.groups.get(&self.map, group.into(), GROUP).and_then(|group| u64_at(group, 16)) != Some(0)
    }

    fn network(&self, address: u128, strict: bool) -> Option<u8> {
        (0..self.networks.count).find_map(|index| {
            let network = self.networks.get(&self.map, index, NETWORK)?;
            let own = u128::from_le_bytes(*network.first_chunk()?);
            let shift = 128u32.checked_sub(u32_at(network, 16)?)?;
            let inside = (own ^ address).checked_shr(shift).unwrap_or(0) == 0;
            let group = u32_at(network, 20)?;
            (inside && (group & STRICT != 0) == strict).then_some(group as u8)
        })
    }

    /// If the interface of a client is unknown, it counts as strict as soon as one is.
    fn interface(&self, name: Option<&InterfaceName>, strict: bool) -> Option<u8> {
        (0..self.interfaces.count).find_map(|index| {
            let interface = self.interfaces.get(&self.map, index, INTERFACE)?;
            let group = u32_at(interface, 16)?;
            let same = name.map_or(strict, |name| interface.starts_with(name));
            (same && (group & STRICT != 0) == strict).then_some(group as u8)
        })
    }

    fn mac(&self, mac: Mac) -> Option<u8> {
        // They are in order: every query comes here, and there can be thousands of them.
        let (mut low, mut high) = (0, self.macs.count);
        while low < high {
            let middle = low + (high - low) / 2;
            let entry = self.macs.get(&self.map, middle, MAC)?;
            match entry[..mac.len()].cmp(&mac) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Equal => return Some(entry[6]),
                std::cmp::Ordering::Greater => high = middle,
            }
        }
        None
    }

    fn host(&self, name: &Name) -> Option<u8> {
        if self.hosts.count == 0 {
            return None;
        }
        let wanted = hash(self.key, name.as_bytes());
        // The same name without the domain is enough, as for own records.
        let mut short = [0; 65];
        let first = name.labels().next().unwrap_or_default();
        short[0] = first.len() as u8;
        short[1..=first.len()].copy_from_slice(first);
        let short = hash(self.key, &short[..first.len() + 2]);
        (0..self.hosts.count).find_map(|index| {
            let entry = self.hosts.get(&self.map, index, HOST)?;
            let own = u64_at(entry, 0)?;
            (own == wanted || own == short).then(|| entry[8])
        })
    }

    fn host_address(&self, address: u128) -> Option<u8> {
        (0..self.host_addresses.count).find_map(|index| {
            let entry = self.host_addresses.get(&self.map, index, HOST_ADDRESS)?;
            (u128::from_le_bytes(*entry.first_chunk()?) == address).then(|| entry[16])
        })
    }

    /// Goes through the order of decisions for one name: local zone, redirection, then
    /// [`decide`](Policy::decide). With `redirect` false, redirections are left out.
    ///
    /// Does not read files, and allocates no more than `decide`.
    pub fn route(&self, group: u8, name: &Name, qtype: u16, redirect: bool) -> Route {
        let found = self.find(name, Some(group));
        if let Some(number) = found.zone.checked_sub(1) {
            let Some(zone) = self.zones.get(&self.map, number as usize, ZONE) else { return Route::Missing(None) };
            if member(zone, group) {
                return self.visible(number, zone, found.node, group);
            }
            if zone[33] == 0 {
                return Route::Missing(Some(number));
            }
        } else if let Some(node) = found.node.checked_sub(1)
            && self.records(node, group).next().is_some()
        {
            return Route::Local { zone: None, node };
        }
        if redirect
            && redirects(qtype)
            && let Some((number, target)) = self.redirect(found.redirect, group)
        {
            return Route::Redirect { number, target };
        }
        if stays_local(name, qtype) {
            return Route::Missing(None);
        }
        Route::Decided(self.conclude(found, group, name, qtype))
    }

    fn visible(&self, number: u32, zone: &[u8], node: u32, group: u8) -> Route {
        let local = |node| Route::Local { zone: Some(number), node };
        let node = node.checked_sub(1);
        if let Some(node) = node.filter(|&node| self.records(node, group).next().is_some()) {
            return local(node);
        }
        if zone[32] == 1 {
            let port = u16::from_le_bytes([zone[34], zone[35]]);
            let address = zone[48..].first_chunk().map_or(0, |bytes| u128::from_le_bytes(*bytes));
            let server = SocketAddr::new(IpAddr::from(Ipv6Addr::from(address)).to_canonical(), port);
            return Route::Forward { zone: number, server };
        }
        let exists =
            |node: &u32| self.nodes.get(&self.map, *node as usize, NODE).is_some_and(|node| member(node, group));
        node.filter(exists).map_or(Route::Missing(Some(number)), local)
    }

    /// The records of a node that a group may see.
    pub fn records(&self, node: u32, group: u8) -> impl Iterator<Item = LocalRecord<'_>> {
        let node = self.nodes.get(&self.map, node as usize, NODE);
        let field = |at| node.and_then(|node| u32_at(node, at)).unwrap_or(0) as usize;
        let (first, count) = (field(32), field(36));
        (first..first.saturating_add(count).min(self.records.count)).filter_map(move |index| {
            let record = self.records.get(&self.map, index, RECORD)?;
            if let Some(zone) = u32_at(record, 12)?.checked_sub(1)
                && !member(self.zones.get(&self.map, zone as usize, ZONE)?, group)
            {
                return None;
            }
            let data = self.data(u32_at(record, 4)?, u16::from_le_bytes([record[2], record[3]]).into())?;
            Some(LocalRecord { rtype: u16::from_le_bytes([record[0], record[1]]), ttl: u32_at(record, 8)?, data })
        })
    }

    fn data(&self, at: u32, length: u32) -> Option<&[u8]> {
        let data = self.map.get(self.data.at..self.data.at + self.data.count)?;
        data.get(at as usize..(at as usize).checked_add(length as usize)?)
    }

    fn redirect(&self, found: u32, group: u8) -> Option<(u32, Target)> {
        let number = found.checked_sub(1)?;
        let redirect = self.redirects.get(&self.map, number as usize, REDIRECT)?;
        debug_assert!(member(redirect, group));
        let (kind, data) = (u32_at(redirect, 36)?, self.data(u32_at(redirect, 40)?, u32_at(redirect, 44)?)?);
        let target = if kind == 1 {
            Target::Name(Name::parse(data, 0).ok()?.0)
        } else {
            let (v4, v6): (&[u8; 4], &[u8; 16]) = (data.first_chunk()?, data.get(4..)?.first_chunk()?);
            Target::Address((kind & 2 != 0).then(|| (*v4).into()), (kind & 4 != 0).then(|| (*v6).into()))
        };
        Some((number, target))
    }

    /// The first redirection for this group in a chain.
    fn first_redirect(&self, first: Option<u32>, group: u8) -> u32 {
        let mut next = first.unwrap_or(0);
        // Weak ones are linked last, so numbers do not always rise. The count ends every loop.
        for _ in 0..self.redirects.count {
            let Some(index) = next.checked_sub(1) else { break };
            let Some(redirect) = self.redirects.get(&self.map, index as usize, REDIRECT) else { break };
            if member(redirect, group) {
                return next;
            }
            next = u32_at(redirect, 32).unwrap_or(0);
        }
        0
    }

    /// Decides about a name for a client group: own allow rule, own block rule, allowing list,
    /// blocking list, default of the group.
    ///
    /// Rules for a name are named as the cause before those with a regular expression. Does not
    /// read files, and allocates only until the regular expressions have seen some names.
    pub fn decide(&self, group: u8, name: &Name, qtype: u16) -> Decision {
        self.conclude(self.find(name, Some(group)), group, name, qtype)
    }

    /// Everything that applies to a name, for an explanation. Allocates.
    pub fn matches(&self, group: u8, name: &Name, qtype: u16) -> Matches {
        let mut found = self.find(name, Some(group));
        if self.regexes.count > 0 {
            self.find_regexes(name, qtype, group, &mut found);
        }
        let mut lists: Vec<(u32, Name)> = Vec::new();
        for (parents, suffix) in name.suffixes().enumerate().filter(|(_, suffix)| suffix[0] != 0) {
            let Some(set) = self.set(hash(self.key, suffix)) else { continue };
            let (Some(exact), Some(below), Ok((entry, _))) = (u64_at(set, 0), u64_at(set, 8), Name::parse(suffix, 0))
            else {
                continue;
            };
            let mut here = if parents == 0 { exact | below } else { below };
            while let Some(list) = Lists(here).first() {
                here &= here - 1;
                if lists.iter().all(|(known, _)| *known != list) {
                    lists.push((list, entry));
                }
            }
        }
        lists.sort_unstable_by_key(|(list, _)| *list);
        Matches { allow: found.allow, block: found.block.map(|(rule, _)| rule), lists }
    }

    /// The answer of a group to blocked queries.
    pub fn block_answer(&self, group: u8) -> BlockAnswer {
        let settings = self.groups.get(&self.map, group.into(), GROUP);
        settings.and_then(|settings| BlockAnswer::read(&settings[24..])).unwrap_or_default()
    }

    fn conclude(&self, mut found: Found, group: u8, name: &Name, qtype: u16) -> Decision {
        // Only an own allow rule cannot be overruled any more.
        if self.regexes.count > 0 && found.allow.is_none() {
            self.find_regexes(name, qtype, group, &mut found);
        }
        let block = |cause, answer| Decision { action: Action::Block, cause, answer };
        let allow = |cause| Decision { action: Action::Allow, cause, answer: BlockAnswer::Null };
        let settings = self.groups.get(&self.map, group.into(), GROUP);
        let field = |at| settings.and_then(|settings| u64_at(settings, at));
        // A group that is missing, which the compiler prevents, must not open anything.
        let (Some(allowing), Some(blocking), Some(default)) = (field(0), field(8), field(16)) else {
            return block(Cause::Default, BlockAnswer::Null);
        };
        let own = self.block_answer(group);
        if let Some(rule) = found.allow {
            return allow(Cause::Rule(rule));
        }
        if let Some((rule, answer)) = found.block {
            return block(Cause::Rule(rule), answer.unwrap_or(own));
        }
        if let Some(list) = Lists(found.lists & allowing).first() {
            return allow(Cause::List(list));
        }
        if let Some(list) = Lists(found.lists & blocking).first() {
            return block(Cause::List(list), own);
        }
        if default == 0 { allow(Cause::Default) } else { block(Cause::Default, own) }
    }

    /// Rules are read only if a group is given. The most specific name comes first.
    fn find(&self, name: &Name, group: Option<u8>) -> Found {
        let mut found = Found::default();
        for (parents, suffix) in name.suffixes().enumerate() {
            if suffix[0] == 0 {
                break;
            }
            let Some(set) = self.set(hash(self.key, suffix)) else { continue };
            let (Some(exact), Some(below)) = (u64_at(set, 0), u64_at(set, 8)) else { continue };
            found.lists |= if parents == 0 { exact | below } else { below };
            let Some(group) = group else { continue };
            if parents == 0 {
                self.follow(u32_at(set, 16), group, &mut found);
                found.node = u32_at(set, 28).unwrap_or(0);
                found.redirect = self.first_redirect(u32_at(set, 32), group);
            }
            self.follow(u32_at(set, 20), group, &mut found);
            if found.zone == 0 {
                found.zone = u32_at(set, 24).unwrap_or(0);
            }
            if found.redirect == 0 {
                found.redirect = self.first_redirect(u32_at(set, 36), group);
            }
        }
        found
    }

    fn find_regexes(&self, name: &Name, qtype: u16, group: u8, found: &mut Found) {
        let matches = self.expressions.matches(name);
        for index in 0..self.regexes.count {
            let Some(regex) = self.regexes.get(&self.map, index, REGEX) else { return };
            let listed = regex[8..].as_chunks::<2>().0.iter().take(regex[6].into());
            let listed = listed.into_iter().any(|listed| u16::from_le_bytes(*listed) == qtype);
            let matched = matches[index / 64] >> (index % 64) & 1 == 1;
            // One of the two is always set: matched or inverted, listed or excepted.
            if matched != (regex[4] == 1) && listed != (regex[5] == 1) {
                let rule = u32_at(regex, 0).unwrap_or(u32::MAX);
                if let Some(content) = self.rules.get(&self.map, rule as usize, RULE) {
                    apply(content, rule, group, found);
                }
            }
        }
    }

    /// Goes through the rules for one name.
    fn follow(&self, first: Option<u32>, group: u8, found: &mut Found) {
        let mut next = first.unwrap_or(0);
        while let Some(index) = next.checked_sub(1) {
            let Some(rule) = self.rules.get(&self.map, index as usize, RULE) else { return };
            apply(rule, index, group, found);
            // The compiler links every rule to a later one. So this ends.
            let following = u32_at(rule, 32).unwrap_or(0);
            next = if following > next { following } else { 0 };
        }
    }

    fn set(&self, hash: u64) -> Option<&[u8]> {
        let bucket = (hash >> 48) as usize;
        let (from, to) = (start(&self.map, bucket)?, start(&self.map, bucket + 1)?);
        let names = self.map.get(NAMES + from * NAME..NAMES + to * NAME)?;
        let wanted = hash << 16 >> 16;
        // About 13 names: faster one after another than with a binary search.
        let mut entry = names.as_chunks::<NAME>().0.iter().map(|entry| u64::from_le_bytes(*entry));
        let entry = entry.find(|entry| entry >> 16 >= wanted).filter(|entry| entry >> 16 == wanted)?;
        let sets = Table { at: NAMES + self.names * NAME, count: self.sets };
        sets.get(&self.map, (entry & 0xffff) as usize, SET)
    }
}

/// Whether an entry that starts with a set of groups is for this one.
fn member(entry: &[u8], group: u8) -> bool {
    entry[usize::from(group / 8)] >> (group % 8) & 1 == 1
}

/// Notes a matching rule if it is for this group. The first one of each kind counts.
fn apply(rule: &[u8], index: u32, group: u8, found: &mut Found) {
    if !member(rule, group) {
        return;
    }
    if rule[36] == 0 {
        found.allow.get_or_insert(index);
    } else {
        found.block.get_or_insert((index, BlockAnswer::read(&rule[40..])));
    }
}

/// The hash of a name in wire format and lower case.
pub(crate) fn hash(key: (u64, u64), name: &[u8]) -> u64 {
    SipHasher13::new_with_keys(key.0, key.1).hash(name)
}

pub(crate) fn checksum(file: &[u8]) -> u64 {
    let mut hasher = SipHasher13::new();
    hasher.write(&file[..CHECKSUM]);
    hasher.write(&file[CHECKSUM + 8..]);
    hasher.finish()
}

fn start(file: &[u8], bucket: usize) -> Option<usize> {
    u32_at(file, STARTS + bucket * 4).map(|start| start as usize)
}

fn u32_at(file: &[u8], at: usize) -> Option<u32> {
    file.get(at..)?.first_chunk().map(|bytes| u32::from_le_bytes(*bytes))
}

fn u64_at(file: &[u8], at: usize) -> Option<u64> {
    file.get(at..)?.first_chunk().map(|bytes| u64::from_le_bytes(*bytes))
}
