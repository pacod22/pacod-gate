//! Cache, merging of identical queries and upstream servers together.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Instant;

use tokio::sync::watch;

use crate::cache::{Cache, Hit, Key};
use crate::checked::{Checked, Checking, Checks};
use crate::endpoint::Endpoint;
use crate::tls::Roots;
use crate::upstream::{Ask, Health, Reply, Upstream};

/// Ended answers may be used for a day while no server answers (RFC 8767).
const STALE: u32 = 86_400;
/// Longest time an answer is kept, whatever its lifetime says.
const LONGEST: u32 = 86_400;

type Waiting = watch::Receiver<Option<Arc<Reply>>>;

/// Answers questions from the cache or from upstream.
pub struct Forwarder {
    cache: Cache,
    upstream: RwLock<Arc<Checked>>,
    /// Servers for single domains. Entries are only added, so that a number, which is also part of
    /// every key in the cache, never gets another meaning.
    others: RwLock<Vec<(SocketAddr, Arc<Upstream>)>>,
    running: Mutex<HashMap<Ask, Waiting>>,
    start: Instant,
}

impl Forwarder {
    /// Reserves `cache` bytes.
    pub fn new(cache: usize, upstream: impl Into<Checked>) -> Forwarder {
        Forwarder {
            cache: Cache::new(cache, STALE),
            upstream: RwLock::new(Arc::new(upstream.into())),
            others: RwLock::default(),
            running: Mutex::new(HashMap::new()),
            start: Instant::now(),
        }
    }

    /// Asks other upstream servers from now on. Stored answers are forgotten, because the new servers
    /// may answer differently on purpose. Does nothing if the servers are the same or cannot be used.
    pub fn replace(&self, servers: &[Endpoint], roots: Option<&Roots>, checks: &Checks) -> Result<(), String> {
        let mut upstream = self.upstream.write().unwrap_or_else(PoisonError::into_inner);
        if !upstream.upstream().servers().eq(servers) || upstream.checks() != checks {
            *upstream = Arc::new(Checked::new(Upstream::new(servers, roots)?, checks)?);
            // While nobody can store an answer; see `ask`.
            self.cache.clear();
        }
        Ok(())
    }

    /// How the upstream servers are doing.
    pub fn health(&self) -> Vec<Health> {
        self.main().upstream().health()
    }

    /// How the checks of answers are going.
    pub fn checking(&self) -> Checking {
        self.main().checking()
    }

    /// Why the last answer for this name was not used, if its signatures were wrong.
    pub fn problem(&self, name: &pacod_gate_wire::Name) -> Option<String> {
        self.main().problem(name)
    }

    fn main(&self) -> Arc<Checked> {
        self.upstream.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The number of a server for single domains. Allocates only for a new one.
    pub fn source(&self, server: SocketAddr) -> Option<u16> {
        let number = |others: &[(SocketAddr, _)]| {
            let index = others.iter().position(|(address, _)| *address == server)?;
            u16::try_from(index + 1).ok()
        };
        if let Some(number) = number(&self.others.read().unwrap_or_else(PoisonError::into_inner)) {
            return Some(number);
        }
        let mut others = self.others.write().unwrap_or_else(PoisonError::into_inner);
        if number(&others).is_none() && others.len() < usize::from(u16::MAX) {
            others.push((server, Arc::new(Upstream::plain(server))));
        }
        number(&others)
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
        let main = self.main();
        let reply = match usize::from(ask.source).checked_sub(1) {
            None => main.ask(&ask).await?,
            Some(index) => {
                let other = self.others.read().unwrap_or_else(PoisonError::into_inner).get(index)?.1.clone();
                other.ask(&ask).await?
            }
        };
        let reply = Arc::new(reply);
        if let Some(ttl) = reply.info.ttl {
            // An answer of servers that were replaced in the meantime is not kept.
            let current = self.upstream.read().unwrap_or_else(PoisonError::into_inner);
            if ask.source != 0 || Arc::ptr_eq(&main, &current) {
                self.cache.put(&key(&ask), self.now(), ttl.min(LONGEST), &reply.message);
            }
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
        source: ask.source,
    }
}
