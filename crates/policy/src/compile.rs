use std::collections::HashMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::Path;

use pacod_gate_sys::neighbour::{InterfaceName, Mac};
use pacod_gate_wire::Name;

use crate::file::{
    BUCKETS, CHECKSUM, MAGIC, NAME, NAMES, NODE, RECORD, REDIRECT, REGEX, SET, STARTS, STRICT, VERSION, ZONE, checksum,
    hash,
};
use crate::local::{Local, Place, Redirect, Tables};
use crate::model::{Action, BlockAnswer, Group, Rule, Types, number};
use crate::record::RecordData;
use crate::regex::{self, MAX_REGEX};
use crate::safesearch::{self, SafeSearch};
use crate::zone::{Target, Zone};
use crate::{MAX_GROUPS, MAX_LISTS};

/// In place of a list number, for a name that no list contains. Lists end at 127.
const ONLY_RULES: u8 = u8::MAX;

/// Collects names and writes a policy file.
///
/// Needs 16 bytes for each name of each list while it collects.
#[derive(Debug)]
pub struct Compiler {
    key: (u64, u64),
    /// Hash; list number times 2, plus 1 if all names below are meant.
    names: Vec<(u64, u8)>,
    /// Hash and whether all names below are meant; nothing for a regular expression.
    rules: Vec<(Option<(u64, bool)>, Rule)>,
    regexes: Vec<Regex>,
    groups: Vec<Group>,
    networks: Vec<(u128, u32, u8)>,
    macs: Vec<(Mac, u8)>,
    hosts: Vec<(Name, u8)>,
    interfaces: Vec<(InterfaceName, u8)>,
    local: Local,
}

#[derive(Debug)]
struct Regex {
    rule: u32,
    pattern: String,
    types: Types,
    invert: bool,
}

/// Why no policy was written.
#[derive(Debug)]
pub enum CompileError {
    /// The file could not be written.
    Io(io::Error),
    /// More than the format can hold.
    TooMany(&'static str),
    /// Two rules, by their numbers, say the opposite about the same name and group.
    Contradiction(u32, u32),
    /// The regular expression of the rule with this number is not usable.
    Regex(u32, String),
    /// A list, network or rule names a group or list that does not exist.
    Unknown(&'static str),
    /// A zone, record or redirection is not possible.
    Local(String),
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileError::Io(error) => write!(f, "the policy cannot be written: {error}"),
            CompileError::TooMany(what) => write!(f, "too many {what}"),
            CompileError::Contradiction(a, b) => write!(f, "rules {a} and {b} contradict each other"),
            CompileError::Regex(rule, error) => write!(f, "the regular expression of rule {rule}: {error}"),
            CompileError::Unknown(what) => write!(f, "{what} does not exist"),
            CompileError::Local(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for CompileError {}

impl From<io::Error> for CompileError {
    fn from(error: io::Error) -> Self {
        CompileError::Io(error)
    }
}

impl Compiler {
    /// Starts with a new random key, so that nobody can prepare a name that collides with another.
    /// `default` is the group of all clients that no network names.
    pub fn new(default: Group) -> Compiler {
        let random = || RandomState::new().hash_one(0);
        Compiler {
            key: (random(), random()),
            names: Vec::new(),
            rules: Vec::new(),
            regexes: Vec::new(),
            groups: vec![default],
            networks: Vec::new(),
            macs: Vec::new(),
            hosts: Vec::new(),
            interfaces: Vec::new(),
            local: Local::default(),
        }
    }

    /// Adds a name of list number `list`, which must be below [`MAX_LISTS`].
    pub fn add(&mut self, list: usize, name: &Name, subdomains: bool) {
        assert!(list < MAX_LISTS, "list {list}");
        self.names.push((hash(self.key, name.as_bytes()), (list * 2) as u8 | u8::from(subdomains)));
    }

    /// Adds a group and returns its number.
    pub fn add_group(&mut self, group: Group) -> Result<u8, CompileError> {
        if self.groups.len() == MAX_GROUPS {
            return Err(CompileError::TooMany("groups"));
        }
        self.groups.push(group);
        Ok((self.groups.len() - 1) as u8)
    }

    /// Puts the clients of a network into a group. `prefix` counts from the start of the address as
    /// it is written: up to 32 for IPv4, up to 128 for IPv6.
    pub fn add_network(&mut self, address: IpAddr, prefix: u8, group: u8) -> Result<(), CompileError> {
        let (prefix, longest) = if address.is_ipv4() { (u32::from(prefix) + 96, 128) } else { (prefix.into(), 128) };
        if prefix > longest {
            return Err(CompileError::Unknown("a network with this prefix"));
        }
        self.known(group)?;
        self.networks.push((number(address), prefix, group));
        Ok(())
    }

    /// Puts a device into a group. Anybody can forge a MAC address.
    pub fn add_mac(&mut self, mac: Mac, group: u8) -> Result<(), CompileError> {
        self.known(group)?;
        self.macs.push((mac, group));
        Ok(())
    }

    /// Puts a device into a group by its host name. Anybody can choose a host name.
    ///
    /// Own address records with this name count as well. There, a name without a dot is enough.
    pub fn add_host(&mut self, name: &Name, group: u8) -> Result<(), CompileError> {
        self.known(group)?;
        self.hosts.push((*name, group));
        Ok(())
    }

    /// Puts all clients of a network interface into a group.
    pub fn add_interface(&mut self, name: &str, group: u8) -> Result<(), CompileError> {
        self.known(group)?;
        let mut padded = InterfaceName::default();
        // One zero must remain at the end.
        if name.is_empty() || name.len() >= padded.len() || name.contains('\0') {
            return Err(CompileError::Unknown("an interface with this name"));
        }
        padded[..name.len()].copy_from_slice(name.as_bytes());
        self.interfaces.push((padded, group));
        Ok(())
    }

    fn known(&self, group: u8) -> Result<(), CompileError> {
        let known = usize::from(group) < self.groups.len();
        known.then_some(()).ok_or(CompileError::Unknown("the group of a client"))
    }

    /// The number of a group with the mark for strict groups.
    fn marked(&self, group: u8) -> [u8; 4] {
        let strict = self.groups[usize::from(group)].default == Action::Block;
        (u32::from(group) | if strict { STRICT } else { 0 }).to_le_bytes()
    }

    /// Adds an own rule and returns its number, counted from 0.
    pub fn add_rule(&mut self, name: &Name, subdomains: bool, rule: Rule) -> u32 {
        self.rules.push((Some((hash(self.key, name.as_bytes()), subdomains)), rule));
        (self.rules.len() - 1) as u32
    }

    /// Adds an own rule with a regular expression for the name, in lower case and without a dot at
    /// the end. With `invert` it applies to all names that do not match. `types` is not inverted.
    pub fn add_regex(&mut self, pattern: &str, types: Types, invert: bool, rule: Rule) -> u32 {
        let number = self.rules.len() as u32;
        self.rules.push((None, rule));
        self.regexes.push(Regex { rule: number, pattern: pattern.into(), types, invert });
        number
    }

    /// Adds a local zone.
    pub fn add_zone(&mut self, zone: Zone) {
        self.local.zones.push(zone);
    }

    /// Adds an own record with a lifetime in seconds. It may be in a zone or not.
    ///
    /// The name is then answered here for all types. An address record in a network that a zone lists
    /// under `reverse` also creates the entry for the reverse lookup.
    pub fn add_record(&mut self, name: &Name, data: RecordData, ttl: u32) {
        self.local.records.push((*name, data, ttl));
    }

    /// Redirects a name, with `subdomains` also all names below it.
    pub fn add_redirect(&mut self, name: &Name, subdomains: bool, groups: [u64; 4], target: Target) {
        self.local.redirects.push(Redirect { name: *name, below: subdomains, groups, target, weak: false });
    }

    /// Redirects search engines to their filtered version. Own redirections come first.
    pub fn add_safe_search(&mut self, groups: [u64; 4], kind: SafeSearch) {
        for (name, target) in safesearch::names(kind) {
            let target = Target::Name(target);
            self.local.redirects.push(Redirect { name, below: false, groups, target, weak: true });
        }
    }

    /// The groups that exist, one bit for each.
    fn known_groups(&self) -> [u64; 4] {
        std::array::from_fn(|word| {
            (0..64).filter(|bit| word * 64 + bit < self.groups.len()).fold(0, |mask, bit| mask | 1 << bit)
        })
    }

    /// The table of expressions and their texts.
    fn compile_regexes(&self) -> Result<Vec<u8>, CompileError> {
        if self.regexes.len() > MAX_REGEX {
            return Err(CompileError::TooMany("regular expressions"));
        }
        let mut bytes = Vec::with_capacity(self.regexes.len() * REGEX);
        for regex in &self.regexes {
            let count = regex.types.listed.len();
            if count > 16 {
                return Err(CompileError::TooMany("query types in one rule"));
            }
            bytes.extend(regex.rule.to_le_bytes());
            bytes.extend([u8::from(regex.invert), u8::from(regex.types.except), count as u8, 0]);
            let mut types = regex.types.listed.clone();
            types.resize(16, 0);
            bytes.extend(types.iter().flat_map(|qtype| qtype.to_le_bytes()));
        }
        let patterns: Vec<String> = self.regexes.iter().map(|regex| regex.pattern.clone()).collect();
        let texts = regex::compile(&patterns)
            .map_err(|(number, error)| CompileError::Regex(self.regexes[number].rule, error))?;
        bytes.extend(texts);
        Ok(bytes)
    }

    /// The rules in the order of their numbers, each linked to the next one for the same name, and
    /// the first one for each name.
    #[expect(clippy::type_complexity)]
    fn link_rules(&self) -> Result<(Vec<u8>, HashMap<u64, [u32; 2]>), CompileError> {
        let known = self.known_groups();
        let mut next = vec![0u32; self.rules.len()];
        let mut first: HashMap<u64, [u32; 2]> = HashMap::new();
        for (index, (name, rule)) in self.rules.iter().enumerate().rev() {
            if rule.groups.iter().zip(known).any(|(groups, known)| groups & !known != 0) {
                return Err(CompileError::Unknown("the group of a rule"));
            }
            let Some((hash, below)) = name else { continue };
            let place = &mut first.entry(*hash).or_default()[usize::from(*below)];
            let mut other = *place;
            while let Some(later) = other.checked_sub(1) {
                let (_, against) = &self.rules[later as usize];
                let common = rule.groups.iter().zip(against.groups).any(|(a, b)| a & b != 0);
                if common && against.action != rule.action {
                    return Err(CompileError::Contradiction(index as u32, later));
                }
                other = next[later as usize];
            }
            next[index] = *place;
            *place = u32::try_from(index + 1).map_err(|_| CompileError::TooMany("rules"))?;
        }
        let mut bytes = Vec::with_capacity(self.rules.len() * 64);
        for ((_, rule), next) in self.rules.iter().zip(next) {
            bytes.extend(rule.groups.iter().flat_map(|groups| groups.to_le_bytes()));
            bytes.extend(next.to_le_bytes());
            bytes.extend(u32::from(rule.action == Action::Block).to_le_bytes());
            bytes.extend(BlockAnswer::write(rule.answer));
        }
        Ok((bytes, first))
    }

    /// Finds everything that `write` would refuse in rules and local names, without writing anything.
    pub fn check(self) -> Result<(), CompileError> {
        self.link_rules()?;
        self.compile_regexes()?;
        let known = self.known_groups();
        self.local.compile(known).map(drop)
    }

    /// Writes the policy to a new file and waits until it is on the disk.
    ///
    /// Fails if the file exists: a file in use must never change.
    pub fn write(mut self, path: &Path) -> Result<(), CompileError> {
        let (rules, first) = self.link_rules()?;
        let regexes = self.compile_regexes()?;
        let Tables { places, zones, nodes, records, redirects, data } = self.local.compile(self.known_groups())?;
        u32::try_from(data.len()).map_err(|_| CompileError::TooMany("records"))?;
        let places: HashMap<u64, Place> =
            places.into_iter().map(|(name, place)| (hash(self.key, name.as_bytes()), place)).collect();
        // A name that no list mentions needs a place in the table as well.
        self.names.extend(first.keys().chain(places.keys()).map(|&hash| (hash, ONLY_RULES)));
        self.names.sort_unstable();
        let count = self.names.chunk_by(|a, b| a.0 == b.0).count();
        u32::try_from(count).map_err(|_| CompileError::TooMany("names"))?;

        let mut file = vec![0; NAMES + count * NAME];
        let mut sets: Vec<[u64; 5]> = Vec::new();
        let mut numbers: HashMap<[u64; 5], u16> = HashMap::new();
        let mut sizes = vec![0u32; BUCKETS];
        for (same, place) in self.names.chunk_by(|a, b| a.0 == b.0).zip(file[NAMES..].as_chunks_mut::<NAME>().0) {
            let [exact, below] = first.get(&same[0].0).copied().unwrap_or_default();
            let local = places.get(&same[0].0).copied().unwrap_or_default();
            let pair = |low: u32, high: u32| u64::from(high) << 32 | u64::from(low);
            let mut set =
                [0, 0, pair(exact, below), pair(local.zone, local.node), pair(local.redirects[0], local.redirects[1])];
            for (_, list) in same.iter().filter(|(_, list)| *list != ONLY_RULES) {
                set[usize::from(list & 1)] |= 1 << (list >> 1);
            }
            let number = match numbers.get(&set) {
                Some(&number) => number,
                None => {
                    let number =
                        u16::try_from(sets.len()).map_err(|_| CompileError::TooMany("combinations of lists"))?;
                    sets.push(set);
                    numbers.insert(set, number);
                    number
                }
            };
            let hash = same[0].0;
            sizes[(hash >> 48) as usize] += 1;
            *place = (hash << 16 | u64::from(number)).to_le_bytes();
        }
        self.names = Vec::new();

        let mut sum = 0;
        for (bucket, size) in sizes.iter().enumerate() {
            sum += size;
            let at = STARTS + (bucket + 1) * 4;
            file[at..at + 4].copy_from_slice(&sum.to_le_bytes());
        }
        // Among equal prefixes, the network that was added first stays first.
        self.networks.sort_by_key(|&(_, prefix, _)| std::cmp::Reverse(prefix));
        file.reserve_exact(sets.len() * SET + rules.len() + self.groups.len() * 48 + self.networks.len() * 24);
        file.extend(sets.iter().flatten().flat_map(|lists| lists.to_le_bytes()));
        file.extend(&rules);
        for group in &self.groups {
            file.extend(group.allow.to_le_bytes());
            file.extend(group.block.to_le_bytes());
            file.extend(u64::from(group.default == Action::Block).to_le_bytes());
            file.extend(BlockAnswer::write(Some(group.answer)));
        }
        for (address, prefix, group) in &self.networks {
            file.extend(address.to_le_bytes());
            file.extend(prefix.to_le_bytes());
            file.extend(self.marked(*group));
        }
        // The first entry for a device counts.
        let mut macs = self.macs.clone();
        macs.sort_by_key(|(mac, _)| *mac);
        macs.dedup_by_key(|(mac, _)| *mac);
        for (mac, group) in &macs {
            file.extend(mac);
            file.extend(u16::from(*group).to_le_bytes());
        }
        for (name, group) in &self.hosts {
            file.extend(hash(self.key, name.as_bytes()).to_le_bytes());
            file.extend(u64::from(*group).to_le_bytes());
        }
        for (name, group) in &self.interfaces {
            file.extend(name);
            file.extend(self.marked(*group));
            file.extend([0; 4]);
        }
        let mut host_addresses = 0;
        for (name, group) in &self.hosts {
            for address in self.local.addresses(name) {
                file.extend(number(address).to_le_bytes());
                file.extend(u64::from(*group).to_le_bytes());
                host_addresses += 1;
            }
        }
        for table in [&zones, &nodes, &records, &redirects, &data, &regexes] {
            file.extend(table);
        }
        let counts = [
            self.rules.len(),
            self.groups.len(),
            self.networks.len(),
            self.regexes.len(),
            macs.len(),
            self.hosts.len(),
            self.interfaces.len(),
            host_addresses,
            zones.len() / ZONE,
            nodes.len() / NODE,
            records.len() / RECORD,
            redirects.len() / REDIRECT,
            data.len(),
        ];
        for (at, count) in (48..).step_by(4).zip(counts) {
            file[at..at + 4].copy_from_slice(&(count as u32).to_le_bytes());
        }
        file[..8].copy_from_slice(MAGIC);
        file[8..12].copy_from_slice(&VERSION.to_le_bytes());
        file[12..16].copy_from_slice(&(sets.len() as u32).to_le_bytes());
        file[16..24].copy_from_slice(&(count as u64).to_le_bytes());
        file[24..32].copy_from_slice(&self.key.0.to_le_bytes());
        file[32..40].copy_from_slice(&self.key.1.to_le_bytes());
        let sum = checksum(&file);
        file[CHECKSUM..CHECKSUM + 8].copy_from_slice(&sum.to_le_bytes());

        let mut target = OpenOptions::new().write(true).create_new(true).open(path)?;
        target.write_all(&file)?;
        target.sync_all()?;
        // The name of the file must be on the disk as well.
        let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}
