use std::hash::{BuildHasher, RandomState};

const SETS: usize = 512;
const WAYS: usize = 8;

/// Queries per second for each client, in a table of fixed size.
///
/// Each client has a store that refills at the permitted rate and holds one second's worth.
pub(crate) struct RateLimit {
    rate: u32,
    slots: Box<[[Slot; WAYS]]>,
    hasher: RandomState,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    client: u128,
    /// Millisecond of the last query. 0 is an empty slot.
    last: u64,
    /// Thousandths of a query.
    store: u64,
}

impl RateLimit {
    /// `rate` 0 switches the limit off.
    pub(crate) fn new(rate: u32) -> RateLimit {
        RateLimit { rate, slots: vec![[Slot::default(); WAYS]; SETS].into(), hasher: RandomState::new() }
    }

    /// Changes the limit. Clients keep what they have used.
    pub(crate) fn set(&mut self, rate: u32) {
        self.rate = rate;
    }

    /// Counts a query at `now` in milliseconds, which must be above 0. Returns whether it is permitted.
    ///
    /// When a set is full, the client that was quiet for longest is forgotten: one that floods
    /// stays known.
    pub(crate) fn permit(&mut self, client: u128, now: u64) -> bool {
        if self.rate == 0 {
            return true;
        }
        let full = u64::from(self.rate) * 1000;
        let set = &mut self.slots[self.hasher.hash_one(client) as usize % SETS];
        let known = set.iter().position(|slot| slot.last != 0 && slot.client == client);
        let slot = match known {
            Some(at) => &mut set[at],
            None => {
                let Some(slot) = set.iter_mut().min_by_key(|slot| slot.last) else { return true };
                *slot = Slot { client, last: now, store: full };
                slot
            }
        };
        let gained = now.saturating_sub(slot.last).saturating_mul(self.rate.into());
        slot.store = slot.store.saturating_add(gained).min(full);
        slot.last = now;
        match slot.store.checked_sub(1000) {
            Some(rest) => {
                slot.store = rest;
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flood_is_limited_and_others_are_not() {
        let mut limit = RateLimit::new(100);
        // Ten seconds with 10,000 queries per second from one client.
        let permitted = (0..100_000u64).filter(|query| limit.permit(1, 1 + query / 10)).count();
        assert!((1_090..=1_110).contains(&permitted), "{permitted}");
        assert!(limit.permit(2, 10_001));
    }

    #[test]
    fn a_client_that_floods_is_not_forgotten() {
        let mut limit = RateLimit::new(10);
        let mut permitted = 0;
        for other in 0..100_000u128 {
            permitted += u32::from(limit.permit(1, 5));
            limit.permit(1000 + other, 4);
        }
        assert_eq!(permitted, 10);
    }

    #[test]
    fn zero_means_no_limit() {
        let mut limit = RateLimit::new(0);
        assert!((0..100_000).all(|_| limit.permit(1, 1)));
    }
}
