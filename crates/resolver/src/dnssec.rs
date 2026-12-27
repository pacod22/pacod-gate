//! DNSSEC behind an own interface. The validator of the crate `domain` is marked as unstable, so nothing
//! outside of this file may know it.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use domain::base::Message;
use domain::dnssec::validator::anchor::TrustAnchors;
use domain::dnssec::validator::context::{Config, ValidationContext, ValidationState};
use domain::net::client::request::{ComposeRequest, Error, GetResponse, RequestMessage, SendRequest};
use pacod_gate_wire::Query;
use tokio::time::timeout;

use crate::upstream::{Ask, Upstream};

/// The keys of the root zone, from <https://data.iana.org/root-anchors/root-anchors.xml>, read on
/// 27 December 2026.
const ROOT: &str = "\
. IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D
. IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16";
/// How long all questions for the keys of one answer may take.
const TOTAL: Duration = Duration::from_secs(5);
/// How long the validator keeps a zone that is broken, or whose keys could not be asked for.
const BROKEN: Duration = Duration::from_secs(1);
/// For this long after keys could not be asked for, wrong signatures prove nothing: the reason can be
/// what the validator has kept.
const DOUBT: Duration = Duration::from_secs(2);
/// How long an answer with wrong signatures is remembered.
pub(crate) const BOGUS: Duration = Duration::from_secs(5);
/// Zones and signatures that are remembered.
const ZONES: u64 = 500;
const SIGNATURES: u64 = 500;
const HASHES: u64 = 100;

/// When keys could not be asked for the last time.
type Failed = Arc<Mutex<Option<Instant>>>;

/// What the signatures say about an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Signed, and everything is right.
    Secure,
    /// It is proven that the zone has no signatures.
    Insecure,
    /// No trust anchor covers the name.
    Unknown,
    /// Something is wrong, with the reason. Such an answer must not be used.
    Bogus(String),
}

/// Checks the signatures of answers.
pub struct Validator {
    context: ValidationContext<Keys>,
    failed: Failed,
}

impl Validator {
    /// `anchors` are DS or DNSKEY records as text, one in each line; without them, the keys of the
    /// root zone count. Missing keys are asked for at `upstream`. An error is a text for
    /// administrators.
    pub fn new(anchors: &[String], upstream: Arc<Upstream>) -> Result<Validator, String> {
        let text = if anchors.is_empty() { ROOT.to_string() } else { anchors.join("\n") };
        let anchors = trust_anchors(&text)?;
        let mut config = Config::new();
        config.set_max_node_cache(ZONES);
        config.set_max_isig_cache(SIGNATURES);
        config.set_max_usig_cache(SIGNATURES);
        config.set_max_nsec3_cache(HASHES);
        config.set_max_bogus_validity(BROKEN);
        let failed = Failed::default();
        let keys = Keys { upstream, failed: failed.clone() };
        Ok(Validator { context: ValidationContext::with_config(anchors, keys, config), failed })
    }

    /// Checks a whole answer. Returns the verdict and the answer, with lifetimes that do not go beyond
    /// those of the signatures. `None`: the keys could not be asked for.
    pub async fn check(&self, answer: &[u8]) -> Option<(Verdict, Vec<u8>)> {
        let mut message = Message::from_octets(answer.to_vec()).ok()?;
        // Large, and only needed for names that are not stored yet.
        let check = Box::pin(self.context.validate_msg::<Vec<u8>, Vec<u8>>(&mut message));
        let result = timeout(TOTAL, check).await.ok()?;
        let verdict = match result {
            Ok((ValidationState::Secure, _)) => Verdict::Secure,
            Ok((ValidationState::Insecure, _)) => Verdict::Insecure,
            Ok((ValidationState::Indeterminate, _)) => Verdict::Unknown,
            Ok((ValidationState::Bogus, error)) => {
                // Without an answer there is no proof of anything.
                if self.failed.lock().unwrap_or_else(PoisonError::into_inner).is_some_and(|at| at.elapsed() < DOUBT) {
                    return None;
                }
                Verdict::Bogus(error.map_or_else(|| "the signatures are wrong".into(), |error| error.to_string()))
            }
            Err(error) => Verdict::Bogus(error.to_string()),
        };
        Some((verdict, message.into_octets()))
    }
}

fn trust_anchors(text: &str) -> Result<TrustAnchors, String> {
    // An empty text has no lines, but must not switch the checks off.
    for line in if text.is_empty() { "." } else { text }.lines() {
        let is_key = line.split_whitespace().any(|word| word == "DS" || word == "DNSKEY");
        if !is_key || TrustAnchors::from_u8(line.as_bytes()).is_err() {
            return Err("a trust anchor must look like: . IN DS 38696 8 2 683D2D…".into());
        }
    }
    TrustAnchors::from_u8(text.as_bytes()).map_err(|error| error.to_string())
}

/// Checks texts for [`Validator::new`].
pub fn are_anchors(anchors: &[String]) -> Result<(), String> {
    anchors.iter().try_for_each(|anchor| trust_anchors(anchor).map(drop))
}

/// Asks the upstream servers for keys.
struct Keys {
    upstream: Arc<Upstream>,
    failed: Failed,
}

impl SendRequest<RequestMessage<Vec<u8>>> for Keys {
    fn send_request(&self, request: RequestMessage<Vec<u8>>) -> Box<dyn GetResponse + Send + Sync> {
        let message = request.to_vec().unwrap_or_default();
        let ask = Query::parse(&message).ok().map(|query| Ask {
            name: query.question.name,
            qtype: query.question.qtype,
            dnssec_ok: true,
            checking_disabled: true,
            source: 0,
        });
        Box::new(Request { ask, upstream: self.upstream.clone(), failed: self.failed.clone() })
    }
}

struct Request {
    ask: Option<Ask>,
    upstream: Arc<Upstream>,
    failed: Failed,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request").field("ask", &self.ask).finish_non_exhaustive()
    }
}

impl GetResponse for Request {
    fn get_response(&mut self) -> Pin<Box<dyn Future<Output = Result<Message<Bytes>, Error>> + Send + Sync + '_>> {
        let (ask, upstream) = (self.ask, self.upstream.clone());
        // A task, because the interface wants a future that several threads can look at.
        let task = tokio::spawn(async move { upstream.ask(&ask?).await });
        Box::pin(async move {
            let reply = task.await.ok().flatten().filter(|reply| matches!(reply.info.rcode, 0 | 3));
            let message = reply.and_then(|reply| Message::from_octets(Bytes::from(reply.message.into_vec())).ok());
            message.ok_or_else(|| {
                *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
                Error::ConnectionClosed
            })
        })
    }
}
