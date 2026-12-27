use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};

/// Numbers that nobody outside can predict: SipHash of a counter, with a key from the system.
#[derive(Debug, Default)]
pub(crate) struct Random {
    key: RandomState,
    counter: AtomicU64,
}

impl Random {
    pub(crate) fn next(&self) -> u64 {
        self.key.hash_one(self.counter.fetch_add(1, Ordering::Relaxed))
    }

    /// The same number for the same input, for as long as the program runs.
    pub(crate) fn fixed(&self, input: impl std::hash::Hash) -> u64 {
        self.key.hash_one(("fixed", input))
    }
}
