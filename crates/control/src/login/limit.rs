//! Slows down whoever tries passwords.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;

/// Failures that cost nothing: everybody mistypes.
const FREE: u32 = 5;
/// The wait after that, in seconds. It doubles with each failure.
const FIRST: i64 = 2;
/// Longest wait. No account is locked for good, or a stranger could lock out everybody.
const LONGEST: i64 = 300;
/// Failures are forgotten after this many seconds.
const FORGET: i64 = 3600;
/// Entries of each table.
const ENTRIES: usize = 2000;

#[derive(Clone, Copy, Debug)]
struct Failures {
    count: u32,
    last: i64,
}

impl Failures {
    fn until(self) -> i64 {
        let over = self.count.saturating_sub(FREE);
        if over == 0 { i64::MIN } else { self.last + (FIRST << (over - 1).min(16)).min(LONGEST) }
    }
}

/// Counts failures by the address they come from and by the user they are meant for.
#[derive(Debug, Default)]
pub(crate) struct Limit {
    sources: HashMap<IpAddr, Failures>,
    users: HashMap<String, Failures>,
}

impl Limit {
    /// Seconds to wait before the next attempt, in seconds of any clock that never goes back.
    pub(crate) fn wait(&self, source: IpAddr, user: Option<&str>, now: i64) -> Option<i64> {
        let source = self.sources.get(&network(source)).map_or(i64::MIN, |failures| failures.until());
        let user = user.and_then(|user| self.users.get(user)).map_or(i64::MIN, |failures| failures.until());
        let until = source.max(user);
        (until > now).then(|| until - now)
    }

    /// Notes an attempt before it is checked, so that many at the same time count too.
    pub(crate) fn begin(&mut self, source: IpAddr, user: Option<&str>, now: i64) {
        add(&mut self.sources, network(source), now);
        if let Some(user) = user {
            add(&mut self.users, user.into(), now);
        }
    }

    /// The attempt was right.
    pub(crate) fn succeeded(&mut self, source: IpAddr, user: &str) {
        self.sources.remove(&network(source));
        self.users.remove(user);
    }
}

fn add<K: Clone + Eq + Hash>(table: &mut HashMap<K, Failures>, key: K, now: i64) {
    table.retain(|_, failures| now - failures.last < FORGET);
    if table.len() >= ENTRIES
        && !table.contains_key(&key)
        && let Some(oldest) =
            table.iter().min_by_key(|(_, failures)| (failures.count, failures.last)).map(|(key, _)| key.clone())
    {
        table.remove(&oldest);
    }
    let failures = table.entry(key).or_insert(Failures { count: 0, last: now });
    *failures = Failures { count: failures.count.saturating_add(1), last: now };
}

/// One device can choose any address of its IPv6 network.
pub(crate) fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => IpAddr::V6((u128::from(address) >> 64 << 64).into()),
        address => address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempts_get_slower_but_never_impossible() {
        let mut limit = Limit::default();
        let (one, other) = (IpAddr::from([192, 0, 2, 1]), IpAddr::from([192, 0, 2, 2]));
        for _ in 0..FREE {
            assert_eq!(limit.wait(one, Some("a"), 0), None);
            limit.begin(one, Some("a"), 0);
        }
        assert_eq!(limit.wait(one, Some("a"), 0), None);
        limit.begin(one, Some("a"), 0);
        assert_eq!(limit.wait(one, Some("a"), 0), Some(2));
        // Another user from there, and the same user from elsewhere.
        assert_eq!(limit.wait(one, Some("b"), 0), Some(2));
        assert_eq!(limit.wait(other, Some("a"), 0), Some(2));
        assert_eq!(limit.wait(other, Some("b"), 0), None);
        for _ in 0..100 {
            limit.begin(one, Some("a"), 0);
        }
        assert_eq!(limit.wait(one, Some("a"), 0), Some(LONGEST));
        assert_eq!(limit.wait(one, Some("a"), LONGEST), None);
        limit.succeeded(one, "a");
        assert_eq!(limit.wait(one, Some("a"), 0), None);
    }

    #[test]
    fn many_addresses_do_not_help_and_need_no_memory() {
        let mut limit = Limit::default();
        for number in 0..10_000u128 {
            limit.begin(IpAddr::V6((0x2001_0db8 << 96 | number).into()), Some(&format!("u{number}")), 0);
        }
        assert_eq!(limit.sources.len(), 1);
        assert_eq!(limit.users.len(), ENTRIES);
    }
}
