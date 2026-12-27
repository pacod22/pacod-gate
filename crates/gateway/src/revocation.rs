//! Asks the authority of a server whether it has revoked the certificate.
//!
//! The certificate names a list. It is loaded over HTTP, as the standard says: it has a signature of its own.
//! Only the result is kept, so the memory stays small.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::poll_fn;
use std::net::IpAddr;
use std::pin::Pin;
use std::time::{Duration, Instant};

use hyper::body::{Body, Incoming};
use hyper::client::conn::http1;
use hyper::{Request, StatusCode, Uri};
use pacod_gate_control::io::Io;
use pacod_gate_resolver::tls::{Roots, provider};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use rustls::{CertificateError, Error};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::spawn_local;
use tokio::time::timeout;

/// Largest list.
const LIST: usize = 4 << 20;
/// Most addresses of lists that are tried.
const PLACES: usize = 2;
/// How long the first connection to a server waits for the list.
const WAIT: Duration = Duration::from_secs(5);
/// How long a result counts, and how long none.
const RESULT: Duration = Duration::from_secs(6 * 3600);
const NO_RESULT: Duration = Duration::from_secs(3600);
/// Most results that are kept.
const KNOWN: usize = 1024;

/// What is known about a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Good,
    Revoked,
    /// There is no list, or it cannot be used.
    Unknown,
}

pub(crate) struct Lists {
    roots: Roots,
    known: RefCell<HashMap<CertificateDer<'static>, (Instant, State)>>,
    /// One list at a time, because each needs memory.
    loading: Mutex<()>,
}

impl Lists {
    pub(crate) fn new(roots: Roots) -> Lists {
        Lists { roots, known: RefCell::default(), loading: Mutex::default() }
    }

    /// `chain` has been checked already in every other respect. `resolve` returns only permitted addresses.
    pub(crate) async fn state(
        &self,
        chain: &[CertificateDer<'static>],
        name: &ServerName<'static>,
        resolve: &impl AsyncFn(&str) -> Vec<IpAddr>,
    ) -> State {
        let Some(own) = chain.first() else { return State::Unknown };
        let known = |known: &(Instant, State)| {
            let lasts = if known.1 == State::Unknown { NO_RESULT } else { RESULT };
            (known.0.elapsed() < lasts).then_some(known.1)
        };
        if let Some(state) = self.known.borrow().get(own).and_then(known) {
            return state;
        }
        let load = async {
            let _loading = self.loading.lock().await;
            // Somebody else may have asked while this connection was waiting.
            if let Some(state) = self.known.borrow().get(own).and_then(known) {
                return state;
            }
            for place in places(own).unwrap_or_default().iter().take(PLACES) {
                if let Some(list) = load(place, resolve).await {
                    let state = self.check(chain, name, list);
                    if state != State::Unknown {
                        return state;
                    }
                }
            }
            State::Unknown
        };
        let state = timeout(WAIT, load).await.unwrap_or(State::Unknown);
        let mut known = self.known.borrow_mut();
        if known.len() >= KNOWN {
            known.clear();
        }
        known.insert(own.clone(), (Instant::now(), state));
        state
    }

    /// The library checks the signature of the list, its time, and that it is for this certificate.
    fn check(&self, chain: &[CertificateDer], name: &ServerName, list: Vec<u8>) -> State {
        let Some((own, others)) = chain.split_first() else { return State::Unknown };
        let verifier = WebPkiServerVerifier::builder_with_provider(self.roots.clone(), provider())
            .with_crls([CertificateRevocationListDer::from(list)])
            .only_check_end_entity_revocation()
            .enforce_revocation_expiration()
            .build();
        let Ok(verifier) = verifier else { return State::Unknown };
        match verifier.verify_server_cert(own, others, name, &[], UnixTime::now()) {
            Ok(_) => State::Good,
            Err(Error::InvalidCertificate(CertificateError::Revoked)) => State::Revoked,
            Err(_) => State::Unknown,
        }
    }
}

async fn load(place: &str, resolve: &impl AsyncFn(&str) -> Vec<IpAddr>) -> Option<Vec<u8>> {
    let uri: Uri = place.parse().ok()?;
    if uri.scheme_str() != Some("http") {
        return None;
    }
    let host = uri.host()?;
    let port = uri.port_u16().unwrap_or(80);
    let addresses = resolve(host.trim_matches(['[', ']'])).await;
    let stream = TcpStream::connect((*addresses.first()?, port)).await.ok()?;
    let (mut client, connection) = http1::handshake(Io::new(stream)).await.ok()?;
    let connection = spawn_local(connection);
    let request = Request::get(uri.path_and_query()?.as_str()).header("host", uri.authority()?.as_str());
    let response = client.send_request(request.body(String::new()).ok()?).await.ok()?;
    let list = if response.status() == StatusCode::OK { read(response.into_body()).await } else { None };
    connection.abort();
    list
}

async fn read(mut body: Incoming) -> Option<Vec<u8>> {
    let mut content = Vec::new();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        if let Ok(data) = frame.ok()?.into_data() {
            if content.len() + data.len() > LIST {
                return None;
            }
            content.extend_from_slice(&data);
        }
    }
    Some(content)
}

/// One element of DER: its tag, its content, and what follows.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut length = usize::from(first);
    if first & 0x80 != 0 {
        let count = usize::from(first & 0x7f);
        // More than 16 MB is no certificate.
        if !(1..=3).contains(&count) {
            return None;
        }
        let (size, after) = rest.split_at_checked(count)?;
        length = size.iter().fold(0, |all, byte| all << 8 | usize::from(*byte));
        rest = after;
    }
    let (content, rest) = rest.split_at_checked(length)?;
    Some((tag, content, rest))
}

/// The content of the first element, if it has this tag.
fn inside(bytes: &[u8], tag: u8) -> Option<&[u8]> {
    element(bytes).filter(|(found, ..)| *found == tag).map(|(_, content, _)| content)
}

/// All elements, one after the other. Ends at the first one that is not complete.
fn elements(mut bytes: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, content, rest) = element(bytes)?;
        bytes = rest;
        Some((tag, content))
    })
}

const SEQUENCE: u8 = 0x30;
const OCTETS: u8 = 0x04;
const OID: u8 = 0x06;
/// 2.5.29.31, the places of lists (RFC 5280, 4.2.1.13).
const DISTRIBUTION: &[u8] = &[0x55, 0x1d, 0x1f];

/// The addresses of the lists that a certificate names.
pub(crate) fn places(certificate: &[u8]) -> Option<Vec<String>> {
    let body = inside(inside(certificate, SEQUENCE)?, SEQUENCE)?;
    // The part with number 3 is the only one with this tag.
    let extensions = elements(body).find(|(tag, _)| *tag == 0xa3)?.1;
    let is_wanted = |content: &&[u8]| inside(content, OID) == Some(DISTRIBUTION);
    let extension = elements(inside(extensions, SEQUENCE)?).map(|(_, content)| content).find(is_wanted)?;
    let value = elements(extension).find(|(tag, _)| *tag == OCTETS)?.1;
    let points = elements(inside(value, SEQUENCE)?).filter(|(tag, _)| *tag == SEQUENCE);
    // Name of the point [0], full name [0], address [6].
    let names = points.filter_map(|(_, point)| inside(inside(point, 0xa0)?, 0xa0)).flat_map(elements);
    Some(names.filter(|(tag, _)| *tag == 0x86).filter_map(|(_, uri)| Some(str::from_utf8(uri).ok()?.into())).collect())
}
