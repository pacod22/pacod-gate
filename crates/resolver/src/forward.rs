//! Cache, merging of identical queries and upstream servers together.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::sync::watch;

use crate::cache::{Cache, Hit, Key};
use crate::upstream::{Ask, Reply, Upstream};

/// Ended answers may be used for a day while no server answers (RFC 8767).
const STALE: u32 = 86_400;
/// Longest time an answer is kept, whatever its lifetime says.
const LONGEST: u32 = 86_400;

type Waiting = watch::Receiver<Option<Arc<Reply>>>;

/// Answers questions from the cache or from upstream.
pub struct Forwarder {
    cache: Cache,
    upstream: Upstream,
    running: Mutex<HashMap<Ask, Waiting>>,
    start: Instant,
}

impl Forwarder {
    /// Reserves `cache` bytes.
    pub fn new(cache: usize, upstream: Upstream) -> Forwarder {
        Forwarder {
            cache: Cache::new(cache, STALE),
            upstream,
            running: Mutex::new(HashMap::new()),
            start: Instant::now(),
        }
    }

    /// Copies a stored answer into `out`. Does not wait and does not allocate.
    ///
    /// A stale one is only for the case that [`Forwarder::ask`] has failed.
    pub fn stored(&self, ask: &Ask, out: &mut [u8]) -> Option<Hit> {
        self.cache.get(&key(ask), self.now(), out)
    }

    /// Asks upstream. Those who ask the same at the same time share one query.
    pub async fn ask(&self, ask: Ask) -> Option<Arc<Reply>> {
        let sender = {
            let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
            match running.get(&ask).filter(|waiting| waiting.has_changed().is_ok()) {
                Some(waiting) => Err(waiting.clone()),
                None => {
                    let (sender, waiting) = watch::channel(None);
                    running.insert(ask, waiting);
                    Ok(sender)
                }
            }
        };
        let sender = match sender {
            Ok(sender) => sender,
            Err(mut waiting) => {
                // An error means that the first one has given up without an answer.
                return waiting.wait_for(Option::is_some).await.ok().and_then(|reply| reply.clone());
            }
        };
        // Also when this future is dropped halfway.
        let _entry = Entry { running: &self.running, ask };
        let reply = Arc::new(self.upstream.ask(&ask).await?);
        if let Some(ttl) = reply.info.ttl {
            self.cache.put(&key(&ask), self.now(), ttl.min(LONGEST), &reply.message);
        }
        sender.send_replace(Some(reply.clone()));
        Some(reply)
    }

    fn now(&self) -> u32 {
        self.start.elapsed().as_secs() as u32
    }
}

struct Entry<'a> {
    running: &'a Mutex<HashMap<Ask, Waiting>>,
    ask: Ask,
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        self.running.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.ask);
    }
}

fn key(ask: &Ask) -> Key<'_> {
    Key {
        name: &ask.name,
        qtype: ask.qtype,
        qclass: 1,
        dnssec_ok: ask.dnssec_ok,
        checking_disabled: ask.checking_disabled,
        source: 0,
    }
}
