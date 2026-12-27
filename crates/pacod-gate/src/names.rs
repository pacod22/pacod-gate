//! The names of devices from the file with leases. The DNS process only reads it, so the DHCP process has no
//! way to talk to it, and the names are there however often one of the two starts again.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;

use pacod_gate_config::{Config, DhcpDevice, Problem, Range};
use pacod_gate_control::MAX_LEASE_FILE;
use pacod_gate_dhcp::{Book, Client, is_refused};
use pacod_gate_dns::DeviceNames;
use pacod_gate_wire::Name;

/// What the configuration says about names of devices.
pub(crate) struct Wanted {
    zone: u32,
    domain: String,
    ranges: Vec<Range>,
    /// The names of this server, which no device can take.
    own: Vec<Name>,
}

impl Wanted {
    /// Nothing, if there is no zone for them. `host` is the name of this machine.
    pub(crate) fn new(config: &Config, host: Option<&str>) -> Result<Option<Wanted>, Problem> {
        let Some((zone, domain)) = config.device_zone() else { return Ok(None) };
        let host = host.and_then(|host| host.trim().split('.').next());
        let host = host.map(|host| format!("{host}.{domain}"));
        let own = config.server.api_names.iter().chain(&config.encrypted.name).chain(&host);
        let own = own.filter_map(|name| Name::from_text(name).ok()).collect();
        Ok(Some(Wanted { zone, domain: domain.into(), ranges: config.dhcp()?, own }))
    }
}

/// The file, and what it said last.
pub(crate) struct Leases {
    path: PathBuf,
    seen: Option<(u64, u64, i64, i64)>,
    book: Book,
    problem: Option<String>,
    /// When the first of the leases that are used ends.
    until: i64,
}

impl Leases {
    pub(crate) fn new(path: PathBuf) -> Leases {
        Leases { path, seen: None, book: Book::default(), problem: None, until: i64::MAX }
    }

    /// Looks whether something has changed. After an error, everything stays as it was.
    pub(crate) fn look(&mut self, now: i64) -> bool {
        let result = self.read();
        let problem = result.as_ref().err().map(io::Error::to_string);
        if problem != self.problem {
            if let Some(problem) = &problem {
                eprintln!("pacod-gate dns: attention: names of devices: {}: {problem}", self.path.display());
            }
            self.problem = problem;
        }
        result.unwrap_or(false) || now >= self.until
    }

    fn read(&mut self) -> io::Result<bool> {
        let file = match File::open(&self.path) {
            // Nobody has ever got an address here.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            file => file?,
        };
        let about = file.metadata()?;
        let seen = Some((about.ino(), about.len(), about.mtime(), about.mtime_nsec()));
        if seen == self.seen {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        file.take(MAX_LEASE_FILE + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_LEASE_FILE {
            return Err(io::Error::other("the file is too long"));
        }
        // A line that is just being written comes next time: then the length is another one.
        self.book = Book::read(&bytes).0;
        self.seen = seen;
        Ok(true)
    }

    /// The names that count now: first those of the configuration, then those that devices have chosen.
    pub(crate) fn names(&mut self, wanted: &Wanted, now: i64) -> Arc<DeviceNames> {
        let mut names = DeviceNames::new(wanted.zone);
        let complete = |label: &str| Name::from_text(&format!("{label}.{}", wanted.domain)).ok();
        let (mut macs, mut clients) = (HashMap::new(), HashMap::new());
        let leases: Vec<_> = self.book.leases().into_iter().filter(|lease| lease.until > now).collect();
        self.until = leases.iter().map(|lease| lease.until).min().unwrap_or(i64::MAX);
        for lease in &leases {
            macs.insert(lease.mac, lease.address);
            clients.insert(&lease.client, (lease.address, lease.mac));
        }
        let mut reserved: HashSet<Ipv4Addr> = HashSet::new();
        for fixed in wanted.ranges.iter().flat_map(|range| &range.fixed) {
            reserved.insert(fixed.address);
            // It can still have another address, if the entry is new.
            let (address, mac) = match &fixed.device {
                DhcpDevice::Mac(mac) => (macs.get(mac).copied(), Some(*mac)),
                DhcpDevice::Id(id) => clients.get(&Client::Id(id.clone())).copied().unzip(),
            };
            if let Some(name) = fixed.name.as_deref().and_then(complete) {
                names.add(name, address.unwrap_or(fixed.address), mac);
            }
        }
        for lease in self.book.named(now) {
            let is_in = |range: &Range| (range.first..=range.last).contains(&lease.address);
            if !reserved.contains(&lease.address) && !wanted.ranges.iter().any(is_in) {
                continue;
            }
            let label = lease.name.as_deref().filter(|label| !is_refused(label));
            if let Some(name) = label.and_then(complete).filter(|name| !wanted.own.contains(name)) {
                names.add(name, lease.address, Some(lease.mac));
            }
        }
        Arc::new(names)
    }
}

#[cfg(test)]
mod tests {
    use pacod_gate_dhcp::Lease;

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn lease(last: u8, name: &str) -> Lease {
        let mac = [2, 0, 0, 0, 0, last];
        let address = [192, 0, 2, last].into();
        Lease { address, client: Client::Mac(mac), mac, until: NOW + 100, name: Some(name.into()) }
    }

    fn expected(all: &[(&str, u8)]) -> DeviceNames {
        let mut names = DeviceNames::new(1);
        for (name, last) in all {
            // The MAC address of the camera does not say its address.
            let mac = [2, 0, 0, 0, 0, if *name == "camera" { 5 } else { *last }];
            let name = Name::from_text(&format!("{name}.home.arpa")).expect("a name");
            assert!(names.add(name, [192, 0, 2, *last].into(), Some(mac)));
        }
        names
    }

    #[test]
    fn who_gets_which_name() {
        let config = Config::parse(
            r#"
            [server]
            api_names = ["gate.home.arpa"]
            [[upstream]]
            url = "udp://192.0.2.53"
            [[zone]]
            name = "lab.internal"
            [[zone]]
            name = "home.arpa"
            dhcp = true
            [[dhcp]]
            interface = "eth0"
            range = ["192.0.2.100", "192.0.2.120"]
            [[dhcp.fixed]]
            mac = "02:00:00:00:00:05"
            address = "192.0.2.20"
            name = "camera"
            "#,
        );
        let config = config.expect("right");
        assert_eq!(config.dhcp().expect("right")[0].domain.as_deref(), Some("home.arpa"));
        let wanted = Wanted::new(&config, Some("machine.example\n")).expect("right").expect("a zone");
        let directory = std::env::temp_dir().join(format!("pacod-gate-names-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("a directory");
        let path = directory.join("leases");
        let _ = std::fs::remove_file(&path);
        let mut leases = Leases::new(path.clone());
        assert!(!leases.look(NOW), "no file yet");
        assert_eq!(*leases.names(&wanted, NOW), expected(&[("camera", 20)]));

        let mut book = Book::default();
        for (last, name) in [
            (100, "tv"),
            (101, "tv"),
            (102, "camera"),
            (103, "gate"),
            (104, "machine"),
            (105, "wpad"),
            // From a range that is not in the configuration any more.
            (99, "old"),
            (106, "radio"),
        ] {
            book.add(lease(last, name), NOW);
        }
        std::fs::write(&path, book.write(NOW)).expect("written");
        assert!(leases.look(NOW) && !leases.look(NOW));
        assert_eq!(*leases.names(&wanted, NOW), expected(&[("camera", 20), ("tv", 100), ("radio", 106)]));

        // The camera still has an address from before.
        book.add(Lease { mac: [2, 0, 0, 0, 0, 5], client: Client::Id(vec![1, 2]), ..lease(110, "x") }, NOW);
        std::fs::write(&path, book.write(NOW)).expect("written");
        assert!(leases.look(NOW));
        assert_eq!(*leases.names(&wanted, NOW), expected(&[("camera", 110), ("tv", 100), ("radio", 106)]));

        // Without the file, for example during a restore, everything stays. At the end of the leases it goes.
        std::fs::remove_dir_all(&directory).expect("removed");
        assert!(!leases.look(NOW + 99) && leases.look(NOW + 100));
        assert_eq!(*leases.names(&wanted, NOW + 100), expected(&[("camera", 20)]));
    }
}
