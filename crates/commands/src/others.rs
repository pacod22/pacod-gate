//! Other DHCP servers in the networks of this machine. Two servers that do not know of each other can give
//! one address to two devices. So before a range is used for the first time, the network is asked. After
//! that, another server is only reported: its appearance must never leave devices without addresses.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pacod_gate_dhcp::frame::SERVER_PORT;
use pacod_gate_sys::packet::Interface;

/// Most servers that are remembered for one interface. Every device can pretend to be one.
const MOST: usize = 8;
/// Longest file with networks: there are at most 16 ranges.
const LONGEST: u64 = 1 << 12;

/// The servers of one network, and when each was heard for the last time.
#[derive(Debug, Default)]
pub(crate) struct Others(RefCell<BTreeMap<Ipv4Addr, Instant>>);

impl Others {
    /// Returns whether it is a new one.
    pub(crate) fn note(&self, server: Ipv4Addr) -> bool {
        let mut all = self.0.borrow_mut();
        let is_new = !all.contains_key(&server);
        if is_new && all.len() >= MOST {
            return false;
        }
        all.insert(server, Instant::now());
        is_new
    }

    /// Forgets those that were not heard since then.
    pub(crate) fn forget(&self, before: Instant) {
        self.0.borrow_mut().retain(|_, last| *last >= before);
    }

    pub(crate) fn all(&self) -> Vec<Ipv4Addr> {
        self.0.borrow().keys().copied().collect()
    }
}

/// Many switches pass nothing on for 30 seconds after a cable was connected or they were switched on. A
/// search in this time would find nobody.
const SWITCH: Duration = Duration::from_secs(35);

/// Whether questions already reach the network.
pub(crate) struct Connection {
    /// Since when there is a connection, as far as this counts.
    since: Option<Instant>,
    /// It was there before this process looked for the first time, on a machine that runs for longer.
    is_old: bool,
}

impl Connection {
    pub(crate) fn new(is_new: bool) -> Connection {
        Connection { since: None, is_old: !is_new }
    }

    pub(crate) fn is_open(&mut self, is_connected: bool, now: Instant) -> bool {
        if !is_connected {
            (self.since, self.is_old) = (None, false);
            return false;
        }
        let since = *self.since.get_or_insert(now);
        self.is_old || now.duration_since(since) >= SWITCH
    }
}

/// Whether this machine runs for less than two minutes. After a power failure, its switch does too.
pub(crate) fn was_just_started() -> bool {
    let text = fs::read_to_string("/proc/uptime").unwrap_or_default();
    text.split('.').next().and_then(|seconds| seconds.parse::<u64>().ok()).is_none_or(|seconds| seconds < 120)
}

/// The networks that were searched, or in which the administrator wants two servers. Remembered in a file,
/// so that devices get their addresses at once after a restart.
pub(crate) struct Searched {
    path: PathBuf,
    /// Interface and network.
    networks: BTreeSet<(String, String)>,
}

impl Searched {
    /// Without a readable file, every network is searched again.
    pub(crate) fn open(directory: &std::path::Path) -> Searched {
        let path = directory.join("searched");
        let is_short = fs::metadata(&path).is_ok_and(|about| about.len() <= LONGEST);
        let text = if is_short { fs::read_to_string(&path).unwrap_or_default() } else { String::new() };
        let entry = |line: &str| line.split_once(' ').map(|(name, network)| (name.into(), network.into()));
        Searched { path, networks: text.lines().filter_map(entry).collect() }
    }

    pub(crate) fn has(&self, name: &str, interface: &Interface) -> bool {
        self.networks.contains(&(name.into(), network(interface)))
    }

    /// An interface is in one network.
    pub(crate) fn add(&mut self, name: &str, interface: &Interface) {
        if !self.has(name, interface) {
            self.networks.retain(|(other, _)| other != name);
            self.networks.insert((name.into(), network(interface)));
            self.write();
        }
    }

    /// Whoever switches a range on again later must search again.
    pub(crate) fn keep(&mut self, is_used: impl Fn(&str) -> bool) {
        let before = self.networks.len();
        self.networks.retain(|(name, _)| is_used(name));
        if self.networks.len() != before {
            self.write();
        }
    }

    /// If this fails, the only harm is another search after the next start.
    fn write(&self) {
        let text: String = self.networks.iter().map(|(name, network)| format!("{name} {network}\n")).collect();
        let new = self.path.with_extension("new");
        let write = || {
            let mut file = fs::File::create(&new)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::rename(&new, &self.path)
        };
        if let Err(error) = write() {
            eprintln!("pacod-gate dhcp: {}: {error}", self.path.display());
        }
    }
}

fn network(interface: &Interface) -> String {
    let mask = u32::MAX.checked_shl(32 - u32::from(interface.prefix)).unwrap_or(0);
    format!("{}/{}", Ipv4Addr::from(u32::from(interface.address) & mask), interface.prefix)
}

/// Whether a program on this machine already waits for questions of devices. Questions to the network do
/// not reach it. Must be asked before the own sockets are open.
pub(crate) fn is_on_this_machine() -> bool {
    // Without this file, opening the own socket still fails in most cases.
    let read = || -> io::Result<String> { fs::read_to_string("/proc/net/udp") };
    read().is_ok_and(|table| has_server(&table))
}

/// `table` as in `/proc/net/udp`: the second word of a line is the own address and port, in hexadecimal.
fn has_server(table: &str) -> bool {
    let port = format!(":{SERVER_PORT:04X}");
    table.lines().skip(1).filter_map(|line| line.split_whitespace().nth(1)).any(|own| own.ends_with(&port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_on_this_machine() {
        let head = "  sl  local_address rem_address   st tx_queue rx_queue\n";
        let line = |port| format!("{head}  12: 00000000:{port} 00000000:0000 07 00000000:00000000 00:00000000\n");
        assert!(has_server(&line("0043")));
        // DNS, and a DHCP client.
        assert!(!has_server(&line("0035")) && !has_server(&line("0044")) && !has_server(head));
    }

    #[test]
    fn a_switch_needs_time() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let mut old = Connection::new(false);
        assert!(old.is_open(true, start));
        // Somebody pulls the cable and connects it again.
        assert!(!old.is_open(false, after(1)));
        assert!(!old.is_open(true, after(2)) && !old.is_open(true, after(36)) && old.is_open(true, after(37)));
        let mut new = Connection::new(true);
        assert!(!new.is_open(true, start) && !new.is_open(true, after(34)) && new.is_open(true, after(35)));
    }

    #[test]
    fn servers_are_forgotten() {
        let others = Others::default();
        assert!(others.note([192, 0, 2, 1].into()) && !others.note([192, 0, 2, 1].into()));
        let later = Instant::now();
        assert!(others.note([192, 0, 2, 2].into()));
        others.forget(later);
        assert_eq!(others.all(), [Ipv4Addr::from([192, 0, 2, 2])]);
        for last in 0..100 {
            others.note([192, 0, 2, last].into());
        }
        assert_eq!(others.all().len(), MOST);
    }

    #[test]
    fn a_search_counts_for_one_network() {
        let place = std::env::temp_dir().join(format!("pacod-gate-searched-{}", std::process::id()));
        fs::create_dir_all(&place).expect("a directory");
        let at = |last: u8, third: u8| Interface {
            index: 2,
            mac: [2, 0, 0, 0, 0, 1],
            address: [192, 168, third, last].into(),
            prefix: 24,
            is_connected: true,
        };
        let mut searched = Searched::open(&place);
        assert!(!searched.has("eth0", &at(2, 1)));
        searched.add("eth0", &at(2, 1));
        searched.add("eth1", &at(2, 9));
        let mut again = Searched::open(&place);
        assert!(again.has("eth0", &at(3, 1)) && again.has("eth1", &at(2, 9)));
        assert!(!again.has("eth0", &at(2, 2)) && !again.has("eth1", &at(2, 1)));
        again.add("eth0", &at(2, 2));
        again.keep(|name| name == "eth0");
        let last = Searched::open(&place);
        assert!(last.has("eth0", &at(2, 2)) && !last.has("eth0", &at(2, 1)) && !last.has("eth1", &at(2, 9)));
        fs::write(place.join("searched"), vec![b'x'; 5000]).expect("written");
        assert!(Searched::open(&place).networks.is_empty());
        fs::remove_dir_all(place).expect("removed");
    }
}
