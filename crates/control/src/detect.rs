//! Finds clients that send data through DNS, or that look for domains which a program has invented.
//!
//! Works with the query log, so it costs the DNS process nothing. Counts in windows of ten minutes.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;

use pacod_gate_qlog::{Record, Status};
use pacod_gate_wire::Name;
use serde::{Deserialize, Serialize};

/// Length of a window in milliseconds.
const WINDOW: i64 = 600_000;
/// A tunnel needs a new name for each packet, and puts data into it. So many different names below one
/// domain, with so many bytes together, and at least this part of all queries for a name that was not
/// there before.
const TUNNEL_NAMES: usize = 200;
const TUNNEL_BYTES: usize = 5000;
const TUNNEL_NEW: f64 = 0.7;
/// Instead of the bytes: nearly all queries have a type that programs seldom use, such as NULL or TXT.
const TUNNEL_TYPES: f64 = 0.9;
/// A, AAAA, SVCB and HTTPS.
const USUAL: [u16; 4] = [1, 28, 64, 65];
/// Different domains that do not exist and look invented.
const GENERATED: usize = 30;
/// Most names that are remembered at the same time, 8 bytes each and some room.
const NAMES: usize = 50_000;

/// What looks suspicious.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A client sends data through DNS.
    Tunnel,
    /// A client looks for domains that a program has invented, as some malware does to find its server.
    Generated,
}

/// Something suspicious in the query log.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Milliseconds since 1970.
    pub time: i64,
    /// Who asked.
    pub client: IpAddr,
    /// What it looks like.
    pub kind: Kind,
    /// The domain of a tunnel, or an example of an invented domain.
    pub domain: String,
}

impl Finding {
    /// The same for people.
    pub fn text(&self) -> String {
        let (client, domain) = (self.client, &self.domain);
        match self.kind {
            Kind::Tunnel => format!("client {client} probably sends data through DNS, with names below {domain}"),
            Kind::Generated => {
                format!("client {client} looks for many domains that do not exist and look invented, such as {domain}")
            }
        }
    }
}

/// The names of one client below one domain.
#[derive(Default)]
struct Below {
    names: HashSet<u64>,
    bytes: usize,
    queries: usize,
    /// Those with an unusual type.
    unusual: usize,
    told: bool,
}

/// Counts queries.
pub(crate) struct Detector {
    tunnels: bool,
    generated: bool,
    ignore: Vec<Name>,
    hasher: RandomState,
    /// The number of the window.
    window: i64,
    /// By client and hash of the domain.
    below: HashMap<(IpAddr, u64), Below>,
    missing: HashMap<IpAddr, Below>,
    /// Names in all sets together.
    names: usize,
}

impl Detector {
    pub(crate) fn new(settings: &pacod_gate_config::Detection) -> Detector {
        Detector {
            tunnels: settings.tunnels,
            generated: settings.generated,
            ignore: settings.names(),
            hasher: RandomState::new(),
            window: 0,
            below: HashMap::new(),
            missing: HashMap::new(),
            names: 0,
        }
    }

    /// Whether it looks for anything.
    pub(crate) fn is_used(&self) -> bool {
        self.tunnels || self.generated
    }

    /// Takes the next query of the log. Returns each finding once in a window.
    pub(crate) fn add(&mut self, record: &Record) -> Option<Finding> {
        let (client, name) = (record.client?, record.name.as_ref()?);
        // Nothing of a blocked query has left the network, and own names are no secret channel.
        if !matches!(record.status, Status::Forwarded | Status::Cached | Status::Failed) {
            return None;
        }
        let window = record.time.div_euclid(WINDOW);
        // Queries that ended at the same time can be in the wrong order.
        if window > self.window || window < self.window - 1 {
            self.window = window;
            self.below.clear();
            self.missing.clear();
            self.names = 0;
        }
        let domain = domain(name)?;
        if self.ignore.iter().any(|ignored| name.is_within(ignored)) {
            return None;
        }
        let domain_hash = self.hasher.hash_one(domain.as_bytes());
        let found = |kind| Some(Finding { time: record.time, client, kind, domain: domain.to_string() });
        let hash = self.hasher.hash_one(name.as_bytes());
        if self.generated && record.rcode == 3 && looks_invented(&domain) {
            let missing = self.missing.entry(client).or_default();
            if !missing.told && self.names < NAMES && missing.names.insert(domain_hash) {
                self.names += 1;
                if missing.names.len() >= GENERATED {
                    missing.told = true;
                    return found(Kind::Generated);
                }
            }
        }
        let own = name.as_bytes().len() - domain.as_bytes().len();
        if !self.tunnels || own == 0 || self.names >= NAMES {
            return None;
        }
        let below = self.below.entry((client, domain_hash)).or_default();
        if below.told {
            return None;
        }
        below.queries += 1;
        below.unusual += usize::from(!USUAL.contains(&record.qtype));
        if below.names.insert(hash) {
            self.names += 1;
            below.bytes += own;
        }
        let part = |count: usize| count as f64 / below.queries as f64;
        let data = below.bytes >= TUNNEL_BYTES || part(below.unusual) >= TUNNEL_TYPES;
        if below.names.len() >= TUNNEL_NAMES && data && part(below.names.len()) >= TUNNEL_NEW {
            below.told = true;
            // They are not needed any more.
            self.names -= below.names.len();
            below.names = HashSet::new();
            return found(Kind::Tunnel);
        }
        None
    }
}

/// The part of a name that somebody has registered, as far as this can be known without a list of all
/// suffixes. `None` for names that nobody registers.
fn domain(name: &Name) -> Option<Name> {
    let labels: Vec<&[u8]> = name.labels().collect();
    let [.., second, top] = labels[..] else { return None };
    if top == b"arpa" {
        return None;
    }
    // Such as co.uk and com.au.
    let long = top.len() == 2 && second.len() <= 3 && labels.len() > 2;
    let suffix = name.suffixes().nth(labels.len() - if long { 3 } else { 2 })?;
    Name::parse(suffix, 0).ok().map(|(name, _)| name)
}

/// Whether the first label looks like letters by chance. Right for most of them, and wrong for a few
/// real words; so only many of them together mean something.
fn looks_invented(domain: &Name) -> bool {
    let Some(label) = domain.labels().next() else { return false };
    // A device that looks for names in other scripts.
    if label.len() < 7 || label.starts_with(b"xn--") {
        return false;
    }
    let is_vowel = |byte: &u8| matches!(byte.to_ascii_lowercase(), b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
    let letters = label.iter().filter(|byte| byte.is_ascii_alphabetic()).count();
    let vowels = label.iter().filter(|byte| is_vowel(byte)).count();
    // Changes between letters and digits.
    let changes = label.windows(2).filter(|pair| pair[0].is_ascii_digit() != pair[1].is_ascii_digit()).count();
    let consonants = |part: &[u8]| part.iter().all(|byte| byte.is_ascii_alphabetic() && !is_vowel(byte));
    vowels * 4 < letters || changes >= 3 || label.windows(5).any(consonants)
}

#[cfg(test)]
mod tests {
    use pacod_gate_config::Detection;
    use pacod_gate_qlog::Cause;

    use super::*;

    fn record(client: u8, name: &str, time: i64, rcode: u8) -> Record {
        Record {
            time,
            client: Some(IpAddr::from([192, 0, 2, client])),
            name: Some(Name::from_text(name).expect(name)),
            qtype: 1,
            status: Status::Forwarded,
            rcode,
            cause: Cause::Default,
            version: 1,
            micros: 0,
        }
    }

    fn all(records: impl IntoIterator<Item = Record>) -> Vec<Kind> {
        let mut detector = Detector::new(&Detection::default());
        records.into_iter().filter_map(|record| detector.add(&record)).map(|finding| finding.kind).collect()
    }

    fn random(seed: u64, length: usize) -> String {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let letter = |_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            char::from(b'a' + (state >> 32) as u8 % 26)
        };
        (0..length).map(letter).collect()
    }

    #[test]
    fn domains_are_cut_where_somebody_registers_them() {
        for (name, expected) in [
            ("a.b.example.com", Some("example.com")),
            ("example.com", Some("example.com")),
            ("a.b.example.co.uk", Some("example.co.uk")),
            ("co.uk", Some("co.uk")),
            ("1.2.0.192.in-addr.arpa", None),
            ("localhost", None),
            (".", None),
        ] {
            let found = domain(&Name::from_text(name).expect(name)).map(|name| name.to_string());
            assert_eq!(found.as_deref(), expected, "{name}");
        }
    }

    #[test]
    fn a_tunnel_is_found_once_in_a_window() {
        let query = |number: u64| record(1, &format!("{}.t.example.com", random(number, 30)), number as i64 * 1000, 0);
        assert_eq!(all((1..590).map(query)), [Kind::Tunnel]);
        // Slower ones do not reach the number in one window.
        let slow = |number: u64| Record { time: number as i64 * 10_000, ..query(number) };
        assert_eq!(all((1..1000).map(slow)), []);
    }

    /// Like `iodine` when nobody uses it.
    #[test]
    fn a_tunnel_without_data_has_unusual_types() {
        let query = |number: u64| record(1, &format!("{}.t.example.com", random(number, 8)), number as i64 * 1000, 0);
        assert_eq!(all((1..400).map(query)), []);
        assert_eq!(all((1..400).map(|number| Record { qtype: 10, ..query(number) })), [Kind::Tunnel]);
        // A mail server asks for addresses and texts.
        let mail = |number: u64| Record { qtype: if number % 2 == 0 { 1 } else { 16 }, ..query(number) };
        assert_eq!(all((1..400).map(mail)), []);
    }

    #[test]
    fn normal_queries_are_nothing() {
        // The same names again and again, also long ones.
        let same = |number: u64| record(1, &format!("{}.cdn.example.com", random(number % 150, 40)), number as i64, 0);
        assert_eq!(all((0..5000).map(same)), []);
        // Many different names, but each client asks for a few only.
        let many = |number: u64| record((number % 100) as u8, &format!("{}.example.com", random(number, 30)), 0, 0);
        assert_eq!(all((0..5000).map(many)), []);
        // A mail server that looks up senders.
        let sender = |number: u32| record(1, &format!("{}.7.2.10.zen.example.org", number % 256), 0, 3);
        assert_eq!(all((0..2000).map(sender)), []);
        let own = (0..2000).map(|number| Record { status: Status::Local, ..record(1, &random(number, 40), 0, 0) });
        assert_eq!(all(own), []);
    }

    #[test]
    fn invented_domains() {
        let query = |number: u64| record(1, &format!("{}.com", random(number, 14)), 0, 3);
        assert_eq!(all((1..100).map(query)), [Kind::Generated]);
        // They exist.
        assert_eq!(all((1..100).map(|number| Record { rcode: 0, ..query(number) })), []);
        let invented = |text: &str| looks_invented(&Name::from_text(text).expect(text));
        for text in ["wikipedia.org", "stackoverflow.com", "openstreetmap.org", "raspberrypi.com", "microsoft.com"] {
            assert!(!invented(text), "{text}");
        }
        for text in ["xkqjzhwvbn.com", "a8f3k2m9q1.net"] {
            assert!(invented(text), "{text}");
        }
    }

    #[test]
    fn memory_has_a_limit() {
        let mut detector = Detector::new(&Detection::default());
        for number in 0..150_000 {
            detector.add(&record(1, &format!("a.{}.com", random(number, 20)), 0, 3));
        }
        assert!(detector.names <= NAMES && detector.below.len() <= NAMES);
    }

    #[test]
    fn exceptions_count() {
        let settings = Detection { ignore: vec!["example.com".into()], ..Detection::default() };
        let mut detector = Detector::new(&settings);
        let query = |number: u64| record(1, &format!("{}.t.example.com", random(number, 30)), 0, 0);
        assert!((1..1000).all(|number| detector.add(&query(number)).is_none()));
    }
}
