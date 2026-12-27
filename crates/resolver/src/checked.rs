//! The upstream servers together with everything that makes their answers trustworthy.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use pacod_gate_wire::{Builder, HEADER, Name, Question, Rebuilt, rcode, rebuild};

use crate::dnssec::{BOGUS, Validator, Verdict};
use crate::upstream::{Ask, Reply, Upstream};

/// Longest lifetime of an answer that was accepted although the time may be wrong.
const UNDATED: u32 = 60;
/// The flag "authentic data" in the fourth byte of a message.
const AUTHENTIC: u8 = 0x20;

/// What is checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checks {
    /// Whether signatures are checked (DNSSEC).
    pub dnssec: bool,
    /// Other trust anchors than the keys of the root zone.
    pub anchors: Vec<String>,
    /// Names, with everything below, that a device needs to set its clock.
    pub time_servers: Vec<Name>,
}

/// How the checks are going.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checking {
    /// Whether signatures are checked.
    pub dnssec: bool,
    /// Answers with wrong or missing signatures.
    pub bogus: u64,
    /// A check that needs the right time has succeeded.
    pub proven: bool,
}

/// The upstream servers and the checks of their answers.
pub struct Checked {
    upstream: Arc<Upstream>,
    checks: Checks,
    validator: Option<Validator>,
    /// The clock is right as far as signatures need it.
    proven: AtomicBool,
    bogus: AtomicU64,
    /// The last name whose signatures were wrong, and why.
    last: Mutex<Option<(Name, String)>>,
}

impl From<Upstream> for Checked {
    /// Without any checks.
    fn from(upstream: Upstream) -> Checked {
        Checked::with(Arc::new(upstream), Checks::default(), None)
    }
}

impl Checked {
    /// An error is a text for administrators.
    pub fn new(upstream: Upstream, checks: &Checks) -> Result<Checked, String> {
        let upstream = Arc::new(upstream);
        let validator = checks.dnssec.then(|| Validator::new(&checks.anchors, upstream.clone())).transpose()?;
        Ok(Checked::with(upstream, checks.clone(), validator))
    }

    fn with(upstream: Arc<Upstream>, checks: Checks, validator: Option<Validator>) -> Checked {
        Checked {
            upstream,
            checks,
            validator,
            proven: AtomicBool::new(false),
            bogus: AtomicU64::new(0),
            last: Mutex::default(),
        }
    }

    /// The servers.
    pub fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    /// The checks.
    pub fn checks(&self) -> &Checks {
        &self.checks
    }

    /// How the checks are going.
    pub fn checking(&self) -> Checking {
        Checking {
            dnssec: self.validator.is_some(),
            bogus: self.bogus.load(Ordering::Relaxed),
            proven: self.proven.load(Ordering::Relaxed),
        }
    }

    /// Why the last answer for this name was not used.
    pub fn problem(&self, name: &Name) -> Option<String> {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.as_ref().filter(|(last, _)| last == name).map(|(_, reason)| reason.clone())
    }

    /// Asks and checks. A wrong answer becomes the response code SERVFAIL with a lifetime.
    pub async fn ask(&self, ask: &Ask) -> Option<Reply> {
        let reply = self.ask_dated(ask).await;
        let usable = reply.as_ref().is_some_and(|reply| matches!(reply.info.rcode, rcode::NOERROR | rcode::NXDOMAIN));
        if usable || self.proven.load(Ordering::Relaxed) || !self.is_time_server(&ask.name) {
            return reply;
        }
        // Perhaps the clock is wrong. Then neither certificates nor signatures can be checked, and
        // without the time servers it would stay like this.
        let mut reply = self.upstream.ask_undated(ask).await?;
        reply.info.ttl = reply.info.ttl.map(|ttl| ttl.min(UNDATED));
        Some(reply)
    }

    fn is_time_server(&self, name: &Name) -> bool {
        self.checks.time_servers.iter().any(|server| name.is_within(server))
    }

    async fn ask_dated(&self, ask: &Ask) -> Option<Reply> {
        let Some(validator) = self.validator.as_ref().filter(|_| !ask.checking_disabled) else {
            let reply = self.upstream.ask(ask).await?;
            if self.validator.is_none() && self.upstream.is_encrypted() {
                // The certificate of the server was valid.
                self.proven.store(true, Ordering::Relaxed);
            }
            return Some(reply);
        };
        // The server shall not hide what it finds wrong.
        let signed = Ask { dnssec_ok: true, checking_disabled: true, ..*ask };
        let reply = self.upstream.ask(&signed).await?;
        if !matches!(reply.info.rcode, rcode::NOERROR | rcode::NXDOMAIN) {
            return Some(reply);
        }
        let (verdict, message) = validator.check(&reply.message).await?;
        if let Verdict::Bogus(reason) = verdict {
            self.bogus.fetch_add(1, Ordering::Relaxed);
            *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some((ask.name, reason));
            return bogus(&reply);
        }
        if verdict != Verdict::Unknown {
            self.proven.store(true, Ordering::Relaxed);
        }
        let question = Question::parse(&message).ok()?;
        let mut out = vec![0; message.len().max(512)];
        let info = rebuild(&message, &question, ask.dnssec_ok, &mut out).ok()?;
        out.truncate(info.length);
        if verdict == Verdict::Secure {
            out[3] |= AUTHENTIC;
        }
        Some(Reply { message: out.into(), info })
    }
}

/// In place of an answer that must not be used.
fn bogus(reply: &Reply) -> Option<Reply> {
    let question = Question::parse(&reply.message).ok()?;
    let mut out = vec![0; question.end];
    let flags = 0x8180 | u16::from(rcode::SERVFAIL);
    let length = Builder::new(&mut out, 0, flags, &reply.message[HEADER..question.end]).ok()?.finish();
    let info = Rebuilt {
        length,
        rcode: rcode::SERVFAIL,
        ttl: Some(BOGUS.as_secs() as u32),
        last: question.name,
        answered: false,
    };
    Some(Reply { message: out.into(), info })
}
