//! Which devices there are in the network, and when they were first and last heard of.
//!
//! Made from the query log, so it contains nothing that the level of the log hides. A device is known
//! by its MAC address. One without, for example behind another router, is known by its address.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pacod_gate_config::Config;
use pacod_gate_qlog::Record;
use pacod_gate_sys::neighbour::{Mac, Neighbours};
use serde::{Deserialize, Serialize};

use crate::link::DhcpLease;
use crate::makers::{Makers, is_local};
use crate::store::Store;

/// Most devices, and most addresses of all of them and of one.
const MAX_DEVICES: usize = 2000;
const MAX_ADDRESSES: usize = 4096;
const MAX_OWN: usize = 16;
/// Most bytes of the file. With the numbers above, it stays below 1 MB.
const MAX_FILE: u64 = 4 << 20;
/// Older queries say nothing about the device that has the address now. In seconds, like all times here.
const FRESH: i64 = 120;
/// The kernel is asked again about an address after this time, sooner if it did not know it.
const KNOWN: i64 = 600;
const UNKNOWN: i64 = 60;
/// A time before this one (June 2025) comes from a clock that was not set yet.
const EARLIEST: i64 = 1_750_000_000;
const DAY: i64 = 86_400;
/// How soon the file is written after a new device, and after anything else.
const SAVE_NEW: Duration = Duration::from_secs(30);
const SAVE: Duration = Duration::from_secs(300);
/// Most names and network interfaces that are looked at.
const MAX_NAMES: usize = 5;
const MAX_INTERFACES: usize = 64;

/// The devices in the network.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Overview {
    /// How long a device stays after its last query. `None`: there is no overview, because of
    /// `devices.days` or `log.level`.
    pub days: Option<u32>,
    /// The latest first.
    pub devices: Vec<Device>,
}

/// A device.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Device {
    /// Its MAC address, if it is in the same network.
    pub mac: Option<String>,
    /// No manufacturer has given it this MAC address. Phones choose one themselves and change it.
    pub private: bool,
    /// Who has made it, if the files of the IEEE are there.
    pub manufacturer: Option<String>,
    /// Its names in the own records, and the one that it gave to the DHCP server.
    pub names: Vec<String>,
    /// Its addresses, the latest first.
    pub addresses: Vec<DeviceAddress>,
    /// Its first query, in seconds since 1970.
    pub first: i64,
    /// Its last one.
    pub last: i64,
}

/// An address of a device.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct DeviceAddress {
    /// The address.
    pub address: IpAddr,
    /// Its first query, in seconds since 1970.
    pub first: i64,
    /// Its last one.
    pub last: i64,
}

/// Who knows the MAC address that belongs to an address now: the kernel, or a test.
pub(crate) trait Lookup {
    fn mac(&mut self, address: IpAddr) -> Option<Mac>;
}

/// The kernel. It answers from its own table and sends nothing into the network.
#[derive(Default)]
pub(crate) struct Kernel {
    neighbours: Option<Neighbours>,
    interfaces: Option<Vec<u32>>,
}

impl Lookup for Kernel {
    fn mac(&mut self, address: IpAddr) -> Option<Mac> {
        if self.neighbours.is_none() {
            self.neighbours = Neighbours::open().ok();
        }
        let neighbours = self.neighbours.as_mut()?;
        let is_used = |mac: &Mac| *mac != [0; 6];
        if !matches!(address, IpAddr::V6(address) if address.is_unicast_link_local()) {
            let interface = neighbours.interface(address)?;
            return neighbours.mac(address, interface).filter(is_used);
        }
        // Such an address counts only on one interface, and the log does not say on which.
        let interfaces = self.interfaces.get_or_insert_with(interfaces);
        let mut found = interfaces.iter().filter_map(|number| neighbours.mac(address, *number).filter(is_used));
        let mac = found.next()?;
        found.all(|other| other == mac).then_some(mac)
    }
}

fn interfaces() -> Vec<u32> {
    let Ok(directory) = std::fs::read_dir("/sys/class/net") else { return Vec::new() };
    let number = |path: PathBuf| std::fs::read_to_string(path.join("ifindex")).ok()?.trim().parse().ok();
    directory.flatten().filter_map(|entry| number(entry.path())).take(MAX_INTERFACES).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Key {
    Mac(Mac),
    Address(IpAddr),
}

/// First and last query.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
struct Contact {
    first: i64,
    last: i64,
}

impl Contact {
    fn add(&mut self, other: Contact) {
        self.first = self.first.min(other.first);
        self.last = self.last.max(other.last);
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Entry {
    mac: Option<Mac>,
    contact: Contact,
    addresses: BTreeMap<IpAddr, Contact>,
}

/// All devices, in memory of limited size.
#[derive(Debug, Default)]
pub(crate) struct Devices {
    entries: HashMap<Key, Entry>,
    /// Which device has an address.
    homes: HashMap<IpAddr, Key>,
    /// When the kernel was asked about an address, and when it is asked again.
    asked: HashMap<IpAddr, (i64, i64)>,
    changed: bool,
    has_new: bool,
    saved: Option<Instant>,
}

impl Devices {
    fn file(store: &Store) -> PathBuf {
        store.root().join("control/devices.json")
    }

    /// As they were written down. A damaged file is like none: it fills again by itself.
    pub(crate) fn load(store: &Store) -> Devices {
        let read = || -> io::Result<Vec<Entry>> {
            Ok(serde_json::from_reader(io::BufReader::new(File::open(Devices::file(store))?.take(MAX_FILE)))?)
        };
        match read() {
            Ok(entries) => Devices::from(entries),
            Err(error) => {
                if error.kind() != io::ErrorKind::NotFound {
                    eprintln!("pacod-gate control: the overview of devices begins anew: {error}");
                }
                Devices::default()
            }
        }
    }

    fn from(entries: Vec<Entry>) -> Devices {
        let mut devices = Devices::default();
        for entry in entries {
            let key = match (entry.mac, entry.addresses.keys().next()) {
                (Some(mac), _) => Key::Mac(mac),
                (None, Some(address)) => Key::Address(*address),
                (None, None) => continue,
            };
            devices.homes.extend(entry.addresses.keys().map(|address| (*address, key)));
            devices.entries.insert(key, entry);
        }
        devices
    }

    /// Removes everything, also from the disk.
    pub(crate) fn forget(&mut self, store: &Store) -> io::Result<()> {
        *self = Devices::default();
        match std::fs::remove_file(Devices::file(store)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Takes over who has asked.
    pub(crate) fn add(&mut self, records: &[Record], now: i64, lookup: &mut impl Lookup) {
        let mut seen: BTreeMap<IpAddr, Contact> = BTreeMap::new();
        for record in records {
            let time = record.time.div_euclid(1000).min(now);
            let Some(client) = record.client.filter(|_| time >= EARLIEST) else { continue };
            let contact = Contact { first: time, last: time };
            seen.entry(client.to_canonical()).or_insert(contact).add(contact);
        }
        for (address, contact) in seen {
            self.see(address, contact, now, lookup);
        }
        self.shrink();
    }

    fn see(&mut self, address: IpAddr, contact: Contact, now: i64, lookup: &mut impl Lookup) {
        // Also if the clock was set back.
        let is_due = self.asked.get(&address).is_none_or(|(at, wait)| (now - at).abs() >= *wait);
        let mut mac = None;
        if is_due && now - contact.last <= FRESH {
            mac = lookup.mac(address);
            self.asked.insert(address, (now, if mac.is_some() { KNOWN } else { UNKNOWN }));
        }
        let old = self.homes.get(&address).copied();
        // A device that is quiet for a while disappears from the kernel's table, but not from here.
        let key = mac.map(Key::Mac).or(old).unwrap_or(Key::Address(address));
        let mut contact = contact;
        if let Some(old) = old.filter(|old| *old != key) {
            match old {
                // The same device, whose MAC address was not known at first.
                Key::Address(_) => {
                    if let Some(entry) = self.entries.remove(&old) {
                        contact.add(entry.contact);
                    }
                }
                // Another device has the address now.
                Key::Mac(_) => {
                    if let Some(entry) = self.entries.get_mut(&old) {
                        entry.addresses.remove(&address);
                    }
                }
            }
        }
        self.has_new |= !self.entries.contains_key(&key);
        self.changed = true;
        self.homes.insert(address, key);
        let mac = match key {
            Key::Mac(mac) => Some(mac),
            Key::Address(_) => None,
        };
        let new = || Entry { mac, contact, addresses: BTreeMap::new() };
        let entry = self.entries.entry(key).or_insert_with(new);
        entry.contact.add(contact);
        entry.addresses.entry(address).or_insert(contact).add(contact);
        if entry.addresses.len() > MAX_OWN {
            let oldest = entry.addresses.iter().min_by_key(|(_, contact)| contact.last).map(|(address, _)| *address);
            if let Some(oldest) = oldest {
                entry.addresses.remove(&oldest);
                self.homes.remove(&oldest);
                self.asked.remove(&oldest);
            }
        }
    }

    /// Keeps the limits. Devices without a MAC address go first: with a wrong sender, anybody in the
    /// network can invent as many of them as they like.
    fn shrink(&mut self) {
        let is_full = |devices: &Devices| devices.entries.len() > MAX_DEVICES || devices.homes.len() > MAX_ADDRESSES;
        if !is_full(self) {
            return;
        }
        let mut order: Vec<_> =
            self.entries.iter().map(|(key, entry)| (entry.mac.is_some(), entry.contact.last, *key)).collect();
        order.sort_unstable_by_key(|(has_mac, last, _)| (*has_mac, *last));
        for (_, _, key) in order {
            if !is_full(self) {
                return;
            }
            self.remove(key);
        }
    }

    fn remove(&mut self, key: Key) {
        for address in self.entries.remove(&key).into_iter().flat_map(|entry| entry.addresses.into_keys()) {
            self.homes.remove(&address);
            self.asked.remove(&address);
        }
        self.changed = true;
    }

    /// Removes devices and addresses that were quiet for longer than this.
    pub(crate) fn expire(&mut self, now: i64, days: u32) {
        if now < EARLIEST {
            return;
        }
        let end = now - i64::from(days) * DAY;
        let mut gone = Vec::new();
        for (key, entry) in &mut self.entries {
            // From a time when the clock was wrong.
            entry.contact.last = entry.contact.last.min(now);
            entry.addresses.retain(|address, contact| {
                contact.last = contact.last.min(now);
                let stays = contact.last >= end;
                if !stays {
                    self.homes.remove(address);
                    self.asked.remove(address);
                    self.changed = true;
                }
                stays
            });
            if entry.contact.last < end || (entry.mac.is_none() && entry.addresses.is_empty()) {
                gone.push(*key);
            }
        }
        gone.into_iter().for_each(|key| self.remove(key));
    }

    /// Writes them down, but not each time.
    pub(crate) fn save(&mut self, store: &Store) {
        let wait = if self.has_new { SAVE_NEW } else { SAVE };
        if !self.changed || self.saved.is_some_and(|saved| saved.elapsed() < wait) {
            return;
        }
        // After a failure too: a full disk does not become better by trying all the time.
        self.saved = Some(Instant::now());
        match store.write_json(&Devices::file(store), &self.entries.values().collect::<Vec<_>>()) {
            Ok(()) => (self.changed, self.has_new) = (false, false),
            Err(error) => eprintln!("pacod-gate control: overview of devices: {error}"),
        }
    }

    /// What the API shows.
    pub(crate) fn show(
        &self,
        store: &Store,
        config: &Config,
        leases: &[DhcpLease],
        makers: &mut Makers,
        now: i64,
    ) -> Overview {
        // Without a wait for the next look: whoever forbids the overview does not want to see it.
        let Some(days) = config.device_days() else { return Overview::default() };
        let end = now - i64::from(days) * DAY;
        let macs = self.entries.values().filter_map(|entry| entry.mac);
        let makers = makers.find(&store.root().join("manufacturers"), macs);
        let mut names: HashMap<IpAddr, Vec<&str>> = HashMap::new();
        for record in &config.record {
            if let Ok(address) = record.data.parse() {
                names.entry(address).or_default().push(&record.name);
            }
        }
        // What devices call themselves comes after the own records.
        let mut own_names: HashMap<&str, &str> = HashMap::new();
        for DhcpLease { address, mac, name, .. } in leases {
            let Some(name) = name else { continue };
            names.entry(IpAddr::V4(*address)).or_default().push(name);
            if let Some(mac) = mac {
                own_names.insert(mac, name);
            }
        }
        let show = |entry: &Entry| {
            let mac = entry.mac.map(|mac| mac.map(|byte| format!("{byte:02x}")).join(":"));
            let mut addresses: Vec<_> = entry.addresses.iter().filter(|(_, contact)| contact.last >= end).collect();
            addresses.sort_by_key(|(_, contact)| std::cmp::Reverse(contact.last));
            let mut own: Vec<String> = Vec::new();
            let by_mac = mac.as_deref().and_then(|mac| own_names.get(mac));
            for name in addresses.iter().filter_map(|(address, _)| names.get(address)).flatten().chain(by_mac) {
                if own.len() < MAX_NAMES && !own.iter().any(|known| known == name) {
                    own.push((*name).into());
                }
            }
            let address = |(address, Contact { first, last }): (&IpAddr, &Contact)| DeviceAddress {
                address: *address,
                first: *first,
                last: *last,
            };
            Device {
                mac,
                private: entry.mac.is_some_and(is_local),
                manufacturer: entry.mac.and_then(|mac| makers.get(&mac).cloned().flatten()),
                names: own,
                addresses: addresses.into_iter().map(address).collect(),
                first: entry.contact.first,
                last: entry.contact.last,
            }
        };
        let mut devices: Vec<Device> =
            self.entries.values().filter(|entry| entry.contact.last >= end).map(show).collect();
        devices.sort_by(|one, two| two.last.cmp(&one.last).then_with(|| one.mac.cmp(&two.mac)));
        Overview { days: Some(days), devices }
    }
}

#[cfg(test)]
#[path = "devices_tests.rs"]
mod tests;
