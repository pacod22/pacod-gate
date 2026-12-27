use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::Deserialize;

use crate::bypass::is_interface;
use crate::text::{Network, mac, name};
use crate::{Config, Problem};

/// Most entries `[[dhcp]]`.
const MAX_ENTRIES: usize = 16;
/// Most addresses in one range.
const MAX_ADDRESSES: u32 = 65_536;
/// Longest lease in seconds: a year.
const LONGEST: u32 = 365 * 86_400;
/// Most devices with a fixed address behind one interface.
const MAX_FIXED: usize = 4096;
/// Most further options.
const MAX_OPTIONS: usize = 32;
/// Most servers of one kind.
const MAX_SERVERS: usize = 8;
/// Options that the server sets itself, or that only devices send.
const OWN_OPTIONS: [u8; 24] =
    [0, 1, 3, 6, 12, 15, 28, 42, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 61, 80, 81, 82, 118, 255];

/// `[[dhcp]]`: addresses for the devices behind one interface.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Dhcp {
    /// The interface, for example `eth0`.
    pub interface: String,
    /// The first and the last address for devices.
    pub range: [Ipv4Addr; 2],
    /// The router that devices use. Without it, they reach only their own network.
    pub router: Option<Ipv4Addr>,
    /// How long an address belongs to a device, for example `30m`, `24h` or `7d`.
    #[serde(default = "day")]
    pub lease: String,
    /// Only devices with an entry in `fixed` get an address.
    #[serde(default)]
    pub known_only: bool,
    /// Devices that ask for it get their address with one question instead of two. Only for networks in
    /// which this is the only DHCP server.
    #[serde(default)]
    pub rapid_commit: bool,
    /// Gives addresses although another DHCP server answers in the same network. Without it, this one waits
    /// until the other one is gone.
    #[serde(default)]
    pub with_others: bool,
    /// Tells devices the DNS server over IPv6 too, and from which prefixes they form their own addresses.
    #[serde(default)]
    pub ipv6: bool,
    /// DNS servers for the devices. Without them: this machine.
    pub dns: Option<Vec<IpAddr>>,
    /// The domain in which devices search for short names. Without it: the zone with `dhcp = true`.
    pub domain: Option<String>,
    /// Time servers.
    #[serde(default)]
    pub ntp: Vec<Ipv4Addr>,
    /// Further options, by their number.
    #[serde(default)]
    pub option: Vec<DhcpOption>,
    /// Devices that always get the same address.
    #[serde(default)]
    pub fixed: Vec<Fixed>,
}

/// `[[dhcp.option]]`: one more setting for devices, with exactly one kind of value.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DhcpOption {
    /// The number of the option, as in the list of IANA.
    pub number: u8,
    /// A text.
    pub text: Option<String>,
    /// IPv4 addresses.
    pub addresses: Option<Vec<Ipv4Addr>>,
    /// Bytes, for example `01 04 c0a80101`.
    pub hex: Option<String>,
}

/// `[[dhcp.fixed]]`: a device that always gets the same address.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Fixed {
    /// Its MAC address.
    pub mac: Option<String>,
    /// Or the identifier that it sends, as bytes.
    pub id: Option<String>,
    /// The address. It can be outside of the range.
    pub address: Ipv4Addr,
    /// Its name.
    pub name: Option<String>,
    /// The group of the device. It counts by the MAC address, or with `id` by the address given here.
    pub group: Option<String>,
}

impl Fixed {
    /// The device as in `clients` of a group.
    pub(crate) fn client(&self) -> String {
        self.mac.as_ref().map_or_else(|| self.address.to_string(), |mac| format!("mac:{mac}"))
    }
}

fn day() -> String {
    "24h".into()
}

/// The addresses behind one interface, checked as far as it is possible without the interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    /// The name of the interface.
    pub interface: String,
    /// The first address.
    pub first: Ipv4Addr,
    /// The last one.
    pub last: Ipv4Addr,
    /// The router.
    pub router: Option<Ipv4Addr>,
    /// Lease time in seconds.
    pub lease: u32,
    /// Only devices in `fixed` get an address.
    pub known_only: bool,
    /// Addresses with one question instead of two.
    pub rapid_commit: bool,
    /// Another DHCP server in the network is no reason to wait.
    pub with_others: bool,
    /// Settings over IPv6.
    pub ipv6: bool,
    /// DNS servers, or `None` for this machine.
    pub dns: Option<Vec<Ipv4Addr>>,
    /// The same for IPv6.
    pub dns6: Option<Vec<Ipv6Addr>>,
    /// The domain.
    pub domain: Option<String>,
    /// Further options, with their bytes.
    pub options: Vec<(u8, Vec<u8>)>,
    /// Devices with a fixed address.
    pub fixed: Vec<FixedAddress>,
}

/// How a device is recognised.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DhcpDevice {
    /// By its MAC address.
    Mac([u8; 6]),
    /// By the identifier that it sends.
    Id(Vec<u8>),
}

/// A checked [`Fixed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixedAddress {
    /// The device.
    pub device: DhcpDevice,
    /// Its address.
    pub address: Ipv4Addr,
    /// Its name, in small letters.
    pub name: Option<String>,
}

impl Config {
    /// What the DHCP server does. Empty: there is none.
    pub fn dhcp(&self) -> Result<Vec<Range>, Problem> {
        if self.dhcp.len() > MAX_ENTRIES {
            return Err(Problem::new("dhcp", "at most 16 are possible"));
        }
        let mut found: Vec<Range> = Vec::new();
        for (number, entry) in (1..).zip(&self.dhcp) {
            let wrong = |what| Problem::new(format!("dhcp {number}"), what);
            if !is_interface(&entry.interface) {
                return Err(wrong("interface must be a name such as eth0 or br-lan"));
            }
            if found.iter().any(|other| other.interface == entry.interface) {
                return Err(wrong("another entry has the same interface"));
            }
            let [first, last] = entry.range;
            if first > last {
                return Err(wrong("the range ends before it begins"));
            }
            if u32::from(last) - u32::from(first) >= MAX_ADDRESSES {
                return Err(wrong("a range has at most 65536 addresses"));
            }
            if [first, last]
                .iter()
                .any(|address| address.is_loopback() || address.is_multicast() || address.octets()[0] == 0)
            {
                return Err(wrong("the range contains addresses that no device can have"));
            }
            // One device would get the address of another one.
            if found.iter().any(|other| first <= other.last && other.first <= last) {
                return Err(wrong("another entry has the same addresses"));
            }
            // The leases of all interfaces are in one file.
            let has_same =
                |fixed: &Fixed| found.iter().flat_map(|other| &other.fixed).any(|other| other.address == fixed.address);
            if entry.fixed.iter().any(has_same) {
                return Err(wrong("another entry has the same fixed address"));
            }
            let lease = duration(&entry.lease)
                .filter(|lease| (120..=LONGEST).contains(lease))
                .ok_or_else(|| wrong("lease must be between 2 minutes and a year, such as 30m, 24h or 7d"))?;
            let is_device = |address: &Ipv4Addr| !address.is_unspecified() && !address.is_multicast();
            let is_device6 =
                |address: &Ipv6Addr| !address.is_unspecified() && !address.is_multicast() && !address.is_loopback();
            let (mut dns, mut dns6) = (Vec::new(), Vec::new());
            for address in entry.dns.iter().flatten() {
                match address {
                    IpAddr::V4(address) => dns.push(*address),
                    IpAddr::V6(address) => dns6.push(*address),
                }
            }
            if [&dns, &entry.ntp].into_iter().any(|all| all.len() > MAX_SERVERS || !all.iter().all(is_device))
                || dns6.len() > MAX_SERVERS
                || !dns6.iter().all(is_device6)
            {
                return Err(wrong("dns and ntp are lists with at most 8 addresses of servers"));
            }
            if entry.dns.is_some() && dns6.is_empty() == entry.ipv6 && !(dns.is_empty() && dns6.is_empty()) {
                return Err(wrong("dns needs IPv6 addresses if ipv6 = true, and only then"));
            }
            if entry.dns.is_some() && dns.is_empty() && !dns6.is_empty() {
                return Err(wrong("dns needs an IPv4 address too"));
            }
            if entry.ipv6 && entry.dns.is_none() {
                self.answers_link_local().map_err(wrong)?;
            }
            let zone = self.zone.iter().find(|zone| zone.dhcp).map(|zone| &*zone.name);
            let domain = entry.domain.as_deref().or(zone).map(|domain| match name(domain) {
                Ok(name) if name.to_string() != "." => Ok(name.to_string().to_ascii_lowercase()),
                _ => Err(wrong("domain must be a name such as home.arpa")),
            });
            let mut options = Vec::new();
            if !entry.ntp.is_empty() {
                options.push((42, bytes(&entry.ntp)));
            }
            if entry.option.len() > MAX_OPTIONS {
                return Err(wrong("at most 32 options are possible"));
            }
            for option in &entry.option {
                let wrong = |what| Problem::new(format!("dhcp {number}, option {}", option.number), what);
                if OWN_OPTIONS.contains(&option.number) {
                    return Err(wrong("this option is set in another way, or cannot be set"));
                }
                if options.iter().any(|(other, _)| *other == option.number) {
                    return Err(wrong("it is there twice"));
                }
                let value = option.value().ok_or_else(|| wrong("it needs one value: text, addresses or hex"))?;
                if !(1..=255).contains(&value.len()) {
                    return Err(wrong("the value must have between 1 and 255 bytes"));
                }
                options.push((option.number, value));
            }
            found.push(Range {
                interface: entry.interface.clone(),
                first,
                last,
                router: entry.router,
                lease,
                known_only: entry.known_only,
                rapid_commit: entry.rapid_commit,
                with_others: entry.with_others,
                ipv6: entry.ipv6,
                dns: entry.dns.is_some().then_some(dns),
                dns6: entry.dns.is_some().then_some(dns6),
                domain: domain.transpose()?,
                options,
                fixed: entry.fixed(number, &self.group_names())?,
            });
        }
        Ok(found)
    }

    /// Over IPv6, devices are told the link-local address of this machine, because it stays the same if the
    /// provider changes the others. They also ask from such an address.
    fn answers_link_local(&self) -> Result<(), &'static str> {
        let all = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 53));
        if !self.server.listen.contains(&all) {
            return Err("ipv6 needs [::]:53 in server.listen, or own addresses in dns");
        }
        // Other mistakes in the list are found elsewhere.
        let mut clients = self.server.clients.iter().filter_map(|text| text.parse::<Network>().ok());
        let has_all = |network: Network| match network.address {
            IpAddr::V6(address) => {
                let link = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0).to_bits();
                let differ = (address.to_bits() ^ link).leading_zeros();
                network.prefix <= 10 && differ >= u32::from(network.prefix)
            }
            IpAddr::V4(_) => false,
        };
        if !self.server.clients.is_empty() && !clients.any(has_all) {
            return Err("ipv6 needs fe80::/10 in server.clients: devices ask from such addresses");
        }
        Ok(())
    }
}

impl Dhcp {
    fn fixed(&self, number: usize, groups: &[&str]) -> Result<Vec<FixedAddress>, Problem> {
        if self.fixed.len() > MAX_FIXED {
            return Err(Problem::new(format!("dhcp {number}"), "at most 4096 fixed addresses are possible"));
        }
        let (mut devices, mut addresses, mut names) = (HashSet::new(), HashSet::new(), HashSet::new());
        let mut one = |entry: &Fixed| {
            let device = match (&entry.mac, &entry.id) {
                (Some(text), None) => {
                    // The lowest bit of the first byte: for many devices at once.
                    let mac = mac(text).filter(|mac| mac[0] & 1 == 0 && *mac != [0; 6]);
                    DhcpDevice::Mac(mac.ok_or("mac must be a MAC address such as 02:00:00:00:00:01")?)
                }
                (None, Some(text)) => {
                    let id = hex(text).filter(|id| (2..=255).contains(&id.len()));
                    DhcpDevice::Id(id.ok_or("id must have between 2 and 255 bytes, such as 01020000000001")?)
                }
                _ => return Err("it needs mac or id"),
            };
            let name = entry.name.as_deref().map(|text| match name(text) {
                Ok(name) if is_label(text) => Ok(name.to_string().to_ascii_lowercase()),
                _ => Err("name must have only letters, digits and -, without the domain"),
            });
            let name = name.transpose()?;
            if entry.group.as_ref().is_some_and(|group| !groups.contains(&&**group)) {
                return Err("there is no such group");
            }
            if !devices.insert(device.clone()) {
                return Err("another entry has the same device");
            }
            if !addresses.insert(entry.address) {
                return Err("another entry has the same address");
            }
            if name.as_ref().is_some_and(|name| !names.insert(name.clone())) {
                return Err("another entry has the same name");
            }
            Ok(FixedAddress { device, address: entry.address, name })
        };
        let place = |entry: &Fixed| format!("dhcp {number}, fixed address {}", entry.address);
        self.fixed.iter().map(|entry| one(entry).map_err(|what| Problem::new(place(entry), what))).collect()
    }
}

impl DhcpOption {
    /// The bytes, if there is exactly one value.
    fn value(&self) -> Option<Vec<u8>> {
        match (&self.text, &self.addresses, &self.hex) {
            (Some(text), None, None) => Some(text.as_bytes().into()),
            (None, Some(addresses), None) => Some(bytes(addresses)),
            (None, None, Some(text)) => hex(text),
            _ => None,
        }
    }
}

fn is_label(text: &str) -> bool {
    let fits = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
    (1..=63).contains(&text.len()) && text.bytes().all(fits) && !text.starts_with('-') && !text.ends_with('-')
}

fn bytes(addresses: &[Ipv4Addr]) -> Vec<u8> {
    addresses.iter().flat_map(|address| address.octets()).collect()
}

/// Bytes from pairs of digits, with or without `:` or spaces between them.
fn hex(text: &str) -> Option<Vec<u8>> {
    let parts = text.split([':', ' ']).filter(|part| !part.is_empty());
    let mut found = Vec::new();
    for part in parts {
        if part.len() % 2 != 0 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        // Only ASCII, so every place is the border of a letter.
        found.extend((0..part.len()).step_by(2).filter_map(|at| u8::from_str_radix(&part[at..at + 2], 16).ok()));
    }
    Some(found)
}

/// Seconds.
fn duration(text: &str) -> Option<u32> {
    let (number, unit) = text.split_at_checked(text.len().checked_sub(1)?)?;
    let unit = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    let digits = !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| number.parse::<u32>().ok()?.checked_mul(unit))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(["30m", "24h", "7d"].map(duration), [Some(1800), Some(86_400), Some(604_800)]);
        for wrong in ["", "h", "24", "24H", "-1h", "+1h", "1.5h", " 1h", "99999999d", "é", "1é"] {
            assert_eq!(duration(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn entries_are_checked() {
        let read = |text: &str| Config::parse(&format!("[[upstream]]\nurl = \"udp://192.0.2.53\"\n{text}"))?.dhcp();
        let entry = |interface: &str, first: &str, last: &str, more: &str| {
            format!("[[dhcp]]\ninterface = \"{interface}\"\nrange = [\"{first}\", \"{last}\"]\n{more}\n")
        };
        let good = entry("eth0", "192.168.1.100", "192.168.1.199", "router = \"192.168.1.1\"");
        let found = read(&good).expect("right");
        assert_eq!((found[0].lease, found[0].router), (86_400, Some([192, 168, 1, 1].into())));
        assert_eq!(read("").expect("right"), []);
        for (text, what) in [
            (entry("eth 0", "10.0.0.1", "10.0.0.9", ""), "interface"),
            (entry("eth0", "10.0.0.9", "10.0.0.1", ""), "before it begins"),
            (entry("eth0", "10.0.0.0", "10.1.0.0", ""), "65536"),
            (entry("eth0", "127.0.0.1", "127.0.0.9", ""), "no device"),
            (entry("eth0", "10.0.0.1", "10.0.0.9", "lease = \"1m\""), "lease"),
            (entry("eth0", "10.0.0.1", "10.0.0.9", "leese = \"1h\""), "unknown field"),
            (entry("eth0", "10.0.0.1", "10.0.0.9", "dns = [\"0.0.0.0\"]"), "dns and ntp"),
            (entry("eth0", "10.0.0.1", "10.0.0.9", "domain = \"a b\""), "domain"),
            ([&good[..], &entry("eth0", "10.0.0.1", "10.0.0.9", "")].concat(), "same interface"),
            ([&good[..], &entry("eth1", "192.168.1.199", "192.168.1.200", "")].concat(), "same addresses"),
        ] {
            let problem = read(&text).expect_err(what).to_string();
            assert!(problem.contains(what), "{what}: {problem}");
        }
    }

    #[test]
    fn zone_and_group_of_devices() {
        let read = |zones: &str, fixed: &str| {
            let upstream = "[[upstream]]\nurl = \"udp://192.0.2.53\"\n[[group]]\nname = \"tv\"\ndefault = \"block\"";
            let dhcp = "[[dhcp]]\ninterface = \"eth0\"\nrange = [\"192.0.2.10\", \"192.0.2.20\"]";
            Config::parse(&format!("{upstream}\n{zones}\n{dhcp}\n[[dhcp.fixed]]\n{fixed}"))
        };
        let zone = |name: &str, more: &str| format!("[[zone]]\nname = \"{name}\"\n{more}\n");
        let mac = "mac = \"02:00:00:00:00:01\"\naddress = \"192.0.2.5\"\ngroup = \"tv\"";
        let zones = [zone("a.internal", ""), zone("home.arpa", "dhcp = true")].concat();
        let config = read(&zones, mac).expect("right");
        assert_eq!(config.device_zone(), Some((1, "home.arpa")));
        assert_eq!(config.dhcp().expect("right")[0].domain.as_deref(), Some("home.arpa"));
        // As with an entry in the group itself.
        let path = std::env::temp_dir().join(format!("pacod-gate-fixed-{}", std::process::id()));
        let group = |config: &Config, mac: Option<[u8; 6]>, address: [u8; 4]| {
            config.compiler().expect("right").write(&path).expect("written");
            let policy = pacod_gate_policy::Policy::open(&path).expect("sound");
            std::fs::remove_file(&path).expect("removed");
            policy.group(&pacod_gate_policy::Client { address: address.into(), interface: None, mac, host: None })
        };
        assert_eq!(group(&config, Some([2, 0, 0, 0, 0, 1]), [192, 0, 2, 99]), 1);
        assert_eq!(group(&config, Some([2, 0, 0, 0, 0, 2]), [192, 0, 2, 5]), 0);
        assert!(config.warnings().iter().any(|warning| warning.to_string().contains("another MAC address")));
        let config = read("", "id = \"0102\"\naddress = \"192.0.2.5\"\ngroup = \"tv\"").expect("right");
        assert_eq!((group(&config, None, [192, 0, 2, 5]), group(&config, None, [192, 0, 2, 6])), (1, 0));
        for (zones, what) in [
            ([zone("a.internal", "dhcp = true"), zone("home.arpa", "dhcp = true")].concat(), "another zone already"),
            (zone("home.arpa", "dhcp = true\nforward = \"192.0.2.1\""), "another server knows"),
        ] {
            let problem = read(&zones, mac).expect_err(what).to_string();
            assert!(problem.contains(what), "{what}: {problem}");
        }
    }

    #[test]
    fn ipv6() {
        let read = |server: &str, more: &str| {
            let upstream = "[[upstream]]\nurl = \"udp://192.0.2.53\"";
            let dhcp = "[[dhcp]]\ninterface = \"eth0\"\nrange = [\"192.0.2.10\", \"192.0.2.20\"]";
            Config::parse(&format!("[server]\n{server}\n{upstream}\n{dhcp}\n{more}"))?.dhcp()
        };
        let range = |server: &str, more: &str| read(server, more).expect("right").remove(0);
        assert!(!range("", "").ipv6);
        let own = range("", "ipv6 = true");
        assert_eq!((own.ipv6, own.dns, own.dns6), (true, None, None));
        for clients in ["fe80::/10", "::/0", "192.0.2.0/24\", \"fe80::/9"] {
            assert!(range(&format!("clients = [\"{clients}\"]"), "ipv6 = true").ipv6, "{clients}");
        }
        let both = "ipv6 = true\ndns = [\"192.0.2.1\", \"fd00::1\"]";
        let other = range("listen = [\"192.0.2.1:53\"]\nclients = [\"192.0.2.0/24\"]", both);
        let expected = (Some(vec![[192, 0, 2, 1].into()]), Some(vec!["fd00::1".parse().expect("an address")]));
        assert_eq!((other.dns, other.dns6), expected);
        for (server, more, what) in [
            ("listen = [\"0.0.0.0:53\"]", "ipv6 = true", "[::]:53"),
            ("listen = [\"[::]:5353\"]", "ipv6 = true", "[::]:53"),
            ("clients = [\"192.0.2.0/24\"]", "ipv6 = true", "fe80::/10"),
            ("clients = [\"fe80::/64\"]", "ipv6 = true", "fe80::/10"),
            ("", "ipv6 = true\ndns = [\"192.0.2.1\"]", "needs IPv6 addresses"),
            ("", "dns = [\"192.0.2.1\", \"fd00::1\"]", "only then"),
            ("", "ipv6 = true\ndns = [\"fd00::1\"]", "IPv4 address too"),
            ("", "ipv6 = true\ndns = [\"192.0.2.1\", \"ff02::1\"]", "dns and ntp"),
        ] {
            let problem = read(server, more).expect_err(what).to_string();
            assert!(problem.contains(what), "{what}: {problem}");
        }
    }

    #[test]
    fn options_and_fixed_addresses() {
        let read = |more: &str| {
            let text = "[[upstream]]\nurl = \"udp://192.0.2.53\"\n[[dhcp]]\ninterface = \"eth0\"\nrange = [\"192.0.2.10\", \"192.0.2.20\"]";
            Config::parse(&format!("{text}\n{more}"))?.dhcp()
        };
        let found = read(
            r#"
            known_only = true
            domain = "Home.arpa"
            ntp = ["192.0.2.4"]
            option = [
                { number = 66, text = "boot" },
                { number = 150, addresses = ["192.0.2.7", "192.0.2.8"] },
                { number = 43, hex = "01 04:c0a80101" },
            ]
            [[dhcp.fixed]]
            mac = "02-00-00-00-00-0A"
            address = "192.0.2.5"
            name = "Printer"
            [[dhcp.fixed]]
            id = "ff00aa"
            address = "192.0.2.6"
            "#,
        );
        let range = &found.expect("right")[0];
        assert_eq!((range.known_only, range.rapid_commit, range.dns.as_ref()), (true, false, None));
        assert_eq!(range.domain.as_deref(), Some("home.arpa"));
        let options: [(u8, Vec<u8>); 4] = [
            (42, vec![192, 0, 2, 4]),
            (66, b"boot".to_vec()),
            (150, vec![192, 0, 2, 7, 192, 0, 2, 8]),
            (43, vec![1, 4, 192, 168, 1, 1]),
        ];
        assert_eq!(range.options, options);
        let device = DhcpDevice::Mac([2, 0, 0, 0, 0, 10]);
        let printer = FixedAddress { device, address: [192, 0, 2, 5].into(), name: Some("printer".into()) };
        assert_eq!(range.fixed[0], printer);
        assert_eq!(range.fixed[1].device, DhcpDevice::Id(vec![255, 0, 170]));

        let fixed = |more: &str| format!("[[dhcp.fixed]]\n{more}\n");
        let good = fixed("mac = \"02:00:00:00:00:01\"\naddress = \"192.0.2.5\"\nname = \"tv\"");
        for (text, what) in [
            ("option = [{ number = 6, text = \"x\" }]".into(), "another way"),
            ("option = [{ number = 66 }]".into(), "one value"),
            ("option = [{ number = 66, text = \"x\", hex = \"00\" }]".into(), "one value"),
            ("option = [{ number = 66, hex = \"0\" }]".into(), "one value"),
            ("option = [{ number = 66, text = \"\" }]".into(), "between 1 and 255"),
            ("option = [{ number = 66, text = \"x\" }, { number = 66, text = \"y\" }]".into(), "twice"),
            (fixed("address = \"192.0.2.5\""), "mac or id"),
            (fixed("mac = \"01:00:00:00:00:01\"\naddress = \"192.0.2.5\""), "mac must"),
            (fixed("id = \"01\"\naddress = \"192.0.2.5\""), "id must"),
            (fixed("mac = \"02:00:00:00:00:01\"\naddress = \"192.0.2.5\"\nname = \"a.b\""), "name must"),
            ([&good[..], &fixed("mac = \"02:00:00:00:00:01\"\naddress = \"192.0.2.6\"")].concat(), "same device"),
            (
                [&good[..], "[[dhcp]]\ninterface = \"eth1\"\nrange = [\"10.0.0.1\", \"10.0.0.9\"]\n", &good].concat(),
                "same fixed address",
            ),
            ([&good[..], &fixed("mac = \"02:00:00:00:00:02\"\naddress = \"192.0.2.5\"")].concat(), "same address"),
            (fixed("mac = \"02:00:00:00:00:01\"\naddress = \"192.0.2.5\"\ngroup = \"x\""), "no such group"),
            ([&good[..], &fixed("id = \"0102\"\naddress = \"192.0.2.6\"\nname = \"TV\"")].concat(), "same name"),
        ] {
            let problem = read(&text).expect_err(what).to_string();
            assert!(problem.contains(what), "{what}: {problem}");
        }
    }
}
