//! Router advertisements (RFC 4861, 4862, 8106): they tell devices the DNS server, and from which prefixes
//! they form their own addresses. This machine is never announced as a router.

use std::net::Ipv6Addr;

use crate::Mac;

/// Longest solicitation that is looked at.
pub const MAX_SOLICITATION: usize = 1500;
/// Most prefixes that are announced, with those that are gone.
pub const MAX_PREFIXES: usize = 16;
/// Longest lifetimes of a prefix in seconds, as recommended in RFC 9096: a wrong one is forgotten soon.
const PREFERRED: u32 = 45 * 60;
const VALID: u32 = 90 * 60;
/// How long devices use the DNS server without a further advertisement: three times the longest pause.
const SERVER: u32 = 1800;
/// Milliseconds between two advertisements, at least.
const PAUSE: u64 = 3000;
/// How many follow each other soon after the start and after a change, and how soon.
const SOON: u8 = 3;
const SOON_PAUSE: u64 = 16_000;
/// Later, between two of them.
const LONG_PAUSE: std::ops::Range<u64> = 200_000..600_000;
/// Answers wait a moment, because several devices can ask at once.
const ANSWER: u64 = 500;

/// A prefix with 64 bits, and for how many seconds it counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    /// The prefix. The other bits are zero.
    pub prefix: Ipv6Addr,
    /// For new connections. 0: only those that exist go on.
    pub preferred: u32,
    /// At all.
    pub valid: u32,
}

impl Prefix {
    /// The prefix of an address, with limited lifetimes.
    pub fn of(address: Ipv6Addr, preferred: u32, valid: u32) -> Prefix {
        let prefix = Ipv6Addr::from_bits(address.to_bits() & !u128::from(u64::MAX));
        let valid = valid.min(VALID);
        Prefix { prefix, preferred: preferred.min(PREFERRED).min(valid), valid }
    }
}

/// The prefixes that devices know from here. A provider can change them at any time.
#[derive(Debug, Default)]
pub struct Prefixes(Vec<Known>);

#[derive(Debug)]
struct Known {
    prefix: Ipv6Addr,
    is_preferred: bool,
    /// Until when devices use it, in seconds.
    until: i64,
}

impl Prefixes {
    /// What is to be announced, if the interface has addresses with these prefixes. Those that are gone
    /// are announced for as long as devices would use them, so that they stop. Also returns whether
    /// devices should hear of it at once.
    pub fn update(&mut self, present: impl IntoIterator<Item = Prefix>, now: i64) -> (Vec<Prefix>, bool) {
        let mut all: Vec<Prefix> = Vec::new();
        for new in present {
            match all.iter_mut().find(|old| old.prefix == new.prefix) {
                // Several addresses with the same prefix.
                Some(old) => {
                    old.preferred = old.preferred.max(new.preferred);
                    old.valid = old.valid.max(new.valid);
                }
                None if new.valid > 0 => all.push(new),
                None => {}
            }
        }
        all.sort_by_key(|prefix| (prefix.preferred == 0, prefix.prefix));
        all.truncate(MAX_PREFIXES);
        let mut has_changed = false;
        for known in self.0.iter().filter(|known| known.until > now) {
            if all.len() < MAX_PREFIXES && !all.iter().any(|prefix| prefix.prefix == known.prefix) {
                // It was never announced for longer than `VALID`.
                all.push(Prefix { prefix: known.prefix, preferred: 0, valid: (known.until - now) as u32 });
            }
        }
        let known = |prefix: &Prefix| {
            let is_preferred = prefix.preferred > 0;
            let old = self.0.iter().find(|known| known.prefix == prefix.prefix);
            has_changed |= old.is_none_or(|old| old.is_preferred != is_preferred);
            // Devices do not follow a shorter lifetime if it is below two hours (RFC 4862, 5.5.3).
            let until = (now + i64::from(prefix.valid)).max(old.map_or(0, |old| old.until));
            Known { prefix: prefix.prefix, is_preferred, until }
        };
        self.0 = all.iter().map(known).collect();
        (all, has_changed)
    }

    /// The clock has changed by this many seconds.
    pub fn shift(&mut self, by: i64) {
        self.0.iter_mut().for_each(|known| known.until += by);
    }
}

/// What devices are told.
#[derive(Clone, Copy, Debug)]
pub struct Advert<'a> {
    /// The MAC address of the interface.
    pub mac: Mac,
    /// DNS servers. At most 8.
    pub dns: &'a [Ipv6Addr],
    /// Where devices search for short names.
    pub domain: Option<&'a str>,
    /// At most [`MAX_PREFIXES`].
    pub prefixes: &'a [Prefix],
    /// The last one: devices forget the DNS servers.
    pub is_last: bool,
}

impl Advert<'_> {
    /// The message. The kernel fills in the checksum.
    pub fn write(&self) -> Vec<u8> {
        let server = if self.is_last { 0 } else { SERVER };
        // Further settings come from the DHCP server, addresses do not. Lifetime as a router: 0.
        let mut out = vec![134, 0, 0, 0, 0, if self.is_last { 0 } else { 0x40 }, 0, 0];
        // Nothing about how to find neighbours.
        out.extend([0; 8]);
        out.extend([1, 1]);
        out.extend(self.mac);
        for prefix in self.prefixes {
            // Devices reach each other directly, and form their own addresses.
            out.extend([3, 4, 64, 0xc0]);
            out.extend(prefix.valid.to_be_bytes());
            out.extend(prefix.preferred.to_be_bytes());
            out.extend([0; 4]);
            out.extend(prefix.prefix.octets());
        }
        if !self.dns.is_empty() {
            out.extend([25, 1 + 2 * self.dns.len() as u8, 0, 0]);
            out.extend(server.to_be_bytes());
            self.dns.iter().for_each(|address| out.extend(address.octets()));
        }
        if let Some(domain) = self.domain {
            let mut name = labels(domain);
            name.resize(name.len().next_multiple_of(8), 0);
            out.extend([31, 1 + (name.len() / 8) as u8, 0, 0]);
            out.extend(server.to_be_bytes());
            out.extend(name);
        }
        out
    }
}

/// A name as in DNS messages.
pub(crate) fn labels(domain: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 2);
    for label in domain.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out
}

/// Whether a device asks for an advertisement, as RFC 4861 (6.1.1) defines it. A message from another
/// network has passed a router, and so has a smaller `hops`.
pub fn is_solicitation(message: &[u8], from: Ipv6Addr, hops: u8) -> bool {
    if hops != 255 || message.len() < 8 || message.len() > MAX_SOLICITATION || message[..2] != [133, 0] {
        return false;
    }
    let mut rest = &message[8..];
    while let [kind, length, ..] = *rest {
        // A device without an address must not name its MAC address.
        if length == 0 || kind == 1 && from.is_unspecified() {
            return false;
        }
        let Some(next) = rest.get(usize::from(length) * 8..) else { return false };
        rest = next;
    }
    rest.is_empty()
}

/// When the next advertisement is due. All times in milliseconds of a clock without jumps.
#[derive(Debug)]
pub struct Timer {
    last: Option<u64>,
    next: u64,
    soon: u8,
}

impl Timer {
    /// The first one is due at once.
    pub fn new(now: u64) -> Timer {
        Timer { last: None, next: now, soon: SOON }
    }

    /// When the next one is due.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// One was sent, or could not be sent.
    pub fn sent(&mut self, now: u64, random: u64) {
        self.last = Some(now);
        self.soon = self.soon.saturating_sub(1);
        let long = LONG_PAUSE.start + random % (LONG_PAUSE.end - LONG_PAUSE.start);
        self.next = now + if self.soon > 0 { SOON_PAUSE } else { long };
    }

    /// A device has asked. However many ask, there is one answer for all in 3 seconds.
    pub fn asked(&mut self, now: u64, random: u64) {
        self.at(now + random % ANSWER);
    }

    /// Devices must hear of a change.
    pub fn changed(&mut self, now: u64) {
        self.soon = SOON;
        self.at(now);
    }

    fn at(&mut self, time: u64) {
        self.next = self.next.min(self.last.map_or(time, |last| time.max(last + PAUSE)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    const FOREVER: u32 = u32::MAX;

    fn prefix(text: &str, preferred: u32, valid: u32) -> Prefix {
        Prefix::of(text.parse().expect("an address"), preferred, valid)
    }

    #[test]
    fn an_advertisement_byte_by_byte() {
        let advert = Advert {
            mac: [2, 0, 0, 0, 0, 1],
            dns: &[LINK],
            domain: Some("home.arpa"),
            prefixes: &[prefix("2001:db8:1:2:3:4:5:6", FOREVER, FOREVER)],
            is_last: false,
        };
        let mut expected = vec![134, 0, 0, 0, 0, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        expected.extend([1, 1, 2, 0, 0, 0, 0, 1]);
        expected.extend([3, 4, 64, 0xc0, 0, 0, 0x15, 0x18, 0, 0, 0x0a, 0x8c, 0, 0, 0, 0]);
        expected.extend([0x20, 1, 0x0d, 0xb8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend([25, 3, 0, 0, 0, 0, 7, 8, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        expected.extend([31, 3, 0, 0, 0, 0, 7, 8]);
        expected.extend(b"\x04home\x04arpa\0\0\0\0\0\0");
        assert_eq!(advert.write(), expected);
        let last = Advert { prefixes: &[], domain: None, is_last: true, ..advert }.write();
        assert_eq!((last[5], last[6], last[7]), (0, 0, 0), "no router, no further settings");
        assert_eq!(last[24..32], [25, 3, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn the_largest_one_fits_into_any_packet() {
        let domain = [["a"; 63].concat(), ["b"; 63].concat(), ["c"; 63].concat(), ["d"; 61].concat()].join(".");
        let advert = Advert {
            mac: [2; 6],
            dns: &[LINK; 8],
            domain: Some(&domain),
            prefixes: &[prefix("2001:db8::", 1, 1); MAX_PREFIXES],
            is_last: false,
        };
        let length = advert.write().len();
        assert!(length <= 1280 - 40 && length.is_multiple_of(8), "{length}");
    }

    #[test]
    fn a_changed_prefix() {
        let mut prefixes = Prefixes::default();
        let old = prefix("2001:db8:1::5", FOREVER, FOREVER);
        assert_eq!((old.preferred, old.valid), (2700, 5400));
        assert_eq!(prefixes.update([old, old], 0), (vec![old], true));
        assert_eq!(prefixes.update([old], 600), (vec![old], false));
        // The provider gives another one, and the old address is gone.
        let new = prefix("2001:db8:2::5", FOREVER, FOREVER);
        let gone = Prefix { preferred: 0, valid: 5300, ..old };
        assert_eq!(prefixes.update([new], 700), (vec![new, gone], true));
        assert_eq!(prefixes.update([new], 1700), (vec![new, Prefix { valid: 4300, ..gone }], false));
        // After a change of the clock too, no device uses it for longer.
        prefixes.shift(1_000_000);
        assert_eq!(prefixes.update([new], 1_005_999), (vec![new, Prefix { valid: 1, ..gone }], false));
        assert_eq!(prefixes.update([new], 1_006_000), (vec![new], false));
        // It comes back.
        assert_eq!(prefixes.update([new, old], 1_006_001), (vec![old, new], true));
    }

    #[test]
    fn lifetimes_follow_the_kernel() {
        let mut prefixes = Prefixes::default();
        let short = prefix("2001:db8:1::5", 100, 200);
        assert_eq!((short.preferred, short.valid), (100, 200));
        prefixes.update([short], 0);
        // The router has withdrawn it, but the address is still there.
        let withdrawn = prefix("2001:db8:1::5", 0, 190);
        assert_eq!(prefixes.update([withdrawn], 10), (vec![withdrawn], true));
        assert_eq!(prefixes.update([], 200), (vec![], false));
        assert_eq!(prefix("2001:db8::", 9, 5).preferred, 5, "never longer preferred than valid");
        // What was promised counts, not what is left.
        let long = prefix("2001:db8:2::5", 5000, 5000);
        prefixes.update([long], 200);
        prefixes.update([Prefix { preferred: 0, valid: 10, ..long }], 300);
        assert_eq!(prefixes.update([], 400).0, [Prefix { preferred: 0, valid: 4800, ..long }]);
    }

    #[test]
    fn not_more_than_fit() {
        let mut prefixes = Prefixes::default();
        for round in 0..20u16 {
            let present = (0..20).map(|at| Prefix::of([0x2001, 0xdb8, round, at, 0, 0, 0, 1].into(), 100, 100));
            assert_eq!(prefixes.update(present, 0).0.len(), MAX_PREFIXES);
        }
    }

    #[test]
    fn solicitations() {
        let with_mac = [133, 0, 1, 2, 0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 1];
        assert!(is_solicitation(&with_mac, LINK, 255) && is_solicitation(&with_mac[..8], LINK, 255));
        assert!(is_solicitation(&with_mac[..8], Ipv6Addr::UNSPECIFIED, 255));
        assert!(!is_solicitation(&with_mac, Ipv6Addr::UNSPECIFIED, 255));
        assert!(!is_solicitation(&with_mac, LINK, 254), "from another network");
        for length in (0..8).chain(9..16) {
            assert!(!is_solicitation(&with_mac[..length], LINK, 255), "{length}");
        }
        for (at, value) in [(0, 134), (1, 1), (9, 0), (9, 2)] {
            let mut wrong = with_mac;
            wrong[at] = value;
            assert!(!is_solicitation(&wrong, LINK, 255), "{at}");
        }
    }

    #[test]
    fn a_flood_of_questions_brings_one_answer_in_three_seconds() {
        let mut timer = Timer::new(0);
        let (mut sent, mut now) = (0, 0);
        while now < 60_000 {
            timer.asked(now, now);
            if timer.next() <= now {
                timer.sent(now, now);
                sent += 1;
            }
            now += 1;
        }
        assert_eq!(sent, 20);
    }

    #[test]
    fn often_after_a_change_and_seldom_later() {
        let mut timer = Timer::new(5);
        let mut times = Vec::new();
        for _ in 0..4 {
            times.push(timer.next());
            timer.sent(timer.next(), 0);
        }
        assert_eq!(times, [5, 16_005, 32_005, 232_005]);
        timer.sent(300_000, 399_999);
        assert_eq!(timer.next(), 899_999);
        timer.changed(400_000);
        assert_eq!(timer.next(), 400_000);
        timer.sent(400_000, 0);
        timer.changed(400_001);
        assert_eq!(timer.next(), 403_000);
        timer.sent(403_000, 0);
        assert_eq!(timer.next(), 419_000);
        // Whoever asks shortly before the next one gets this one.
        timer.asked(418_900, 499);
        assert_eq!(timer.next(), 419_000);
    }
}
