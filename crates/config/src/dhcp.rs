use std::net::Ipv4Addr;

use serde::Deserialize;

use crate::bypass::is_interface;
use crate::{Config, Problem};

/// Most entries `[[dhcp]]`.
const MAX_ENTRIES: usize = 16;
/// Most addresses in one range.
const MAX_ADDRESSES: u32 = 65_536;
/// Longest lease in seconds: a year.
const LONGEST: u32 = 365 * 86_400;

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
            let lease = duration(&entry.lease)
                .filter(|lease| (120..=LONGEST).contains(lease))
                .ok_or_else(|| wrong("lease must be between 2 minutes and a year, such as 30m, 24h or 7d"))?;
            found.push(Range { interface: entry.interface.clone(), first, last, router: entry.router, lease });
        }
        Ok(found)
    }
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
            ([&good[..], &entry("eth0", "10.0.0.1", "10.0.0.9", "")].concat(), "same interface"),
            ([&good[..], &entry("eth1", "192.168.1.199", "192.168.1.200", "")].concat(), "same addresses"),
        ] {
            let problem = read(&text).expect_err(what).to_string();
            assert!(problem.contains(what), "{what}: {problem}");
        }
    }
}
