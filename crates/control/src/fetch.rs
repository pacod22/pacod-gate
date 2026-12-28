//! Loads one file over HTTPS. Runs in a process of its own.

use std::future::poll_fn;
use std::io::Write;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use hyper::body::Body;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri, header};
use pacod_gate_resolver::tls;
use pacod_gate_resolver::upstream::Upstream;
use serde::{Deserialize, Serialize};
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::net;

const REDIRECTS: usize = 5;
/// Longest pause between two parts of an answer, and longest time for all of it.
const PAUSE: Duration = Duration::from_secs(30);
const TOTAL: Duration = Duration::from_secs(900);
/// Longest value that is kept to ask for changes only.
const MAX_MARK: usize = 1024;
/// What to load.
#[derive(Clone, Deserialize, Serialize)]
pub struct Order {
    /// The address, starting with `https://`.
    pub url: String,
    /// The servers that know the address of the host.
    pub resolvers: Vec<pacod_gate_config::Upstream>,
    /// The certificate authorities; without it, those of the system.
    pub ca_file: Option<PathBuf>,
    /// The certificate authorities as PEM text, instead of a file.
    pub ca: Option<String>,
    /// The host may be in a private network.
    pub private: bool,
    /// From the last answer.
    pub marks: Marks,
    /// Most bytes.
    pub limit: u64,
    /// An app password for the server. Then no redirect is followed, so that nobody else gets it.
    pub token: Option<String>,
}

/// Without the app password.
impl std::fmt::Debug for Order {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Order").field("url", &self.url).field("limit", &self.limit).finish_non_exhaustive()
    }
}

/// What the server said about its version of the file.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Marks {
    /// The header `ETag`.
    pub etag: Option<String>,
    /// The header `Last-Modified`.
    pub modified: Option<String>,
}

/// What came of it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum Fetched {
    /// The file is the same as last time.
    Unchanged,
    /// The file was written.
    New(Marks),
}

/// Carries out an order and writes the file to `out`. An error is a text for administrators.
pub fn fetch(order: &Order, out: &mut impl Write) -> Result<Fetched, String> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let runtime = runtime.map_err(|error| error.to_string())?;
    let work = async { timeout(TOTAL, run(order, out)).await.map_err(|_| "it took longer than 15 minutes")? };
    runtime.block_on(work)
}

async fn run(order: &Order, out: &mut impl Write) -> Result<Fetched, String> {
    let roots = match &order.ca {
        Some(ca) => tls::authorities(ca.as_bytes()).map_err(|error| format!("ca: {error}"))?,
        None => tls::roots(order.ca_file.as_deref()).map_err(|error| format!("{error}; see updates.ca_file"))?,
    };
    let tls = TlsConnector::from(tls::client(roots.clone(), &[])?);
    let resolvers = order.resolvers.iter().map(pacod_gate_config::Upstream::endpoint).collect::<Result<Vec<_>, _>>()?;
    // An own file is only for the providers of lists.
    let system = if order.ca_file.is_some() || order.ca.is_some() { tls::roots(None).ok() } else { Some(roots) };
    let upstream = Upstream::new(&resolvers, system.as_ref())?;
    let mut uri: Uri = order.url.parse().map_err(|_| "the address is wrong")?;
    for _ in 0..=REDIRECTS {
        let mut response = request(order, &uri, &tls, &upstream).await?;
        let status = response.status();
        match status {
            StatusCode::NOT_MODIFIED if order.marks != Marks::default() => return Ok(Fetched::Unchanged),
            StatusCode::OK => {
                let marks = Marks {
                    etag: mark(response.headers(), &header::ETAG),
                    modified: mark(response.headers(), &header::LAST_MODIFIED),
                };
                if response.headers().contains_key(header::CONTENT_ENCODING) {
                    return Err("the server compressed the file, although it was asked not to".into());
                }
                if response.body().size_hint().lower() > order.limit {
                    return Err(format!("the file is larger than {} bytes", order.limit));
                }
                copy(response.body_mut(), order.limit, out).await?;
                return Ok(Fetched::New(marks));
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN if order.token.is_some() => {
                return Err("the server does not accept the app password for this".into());
            }
            _ if status.is_redirection() && order.token.is_some() => {
                return Err("the server redirects, which is not possible with an app password".into());
            }
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => {
                let target = response.headers().get(header::LOCATION).and_then(|value| value.to_str().ok());
                uri = follow(&uri, target.ok_or("the server redirects, but does not say where")?)?;
            }
            _ => return Err(format!("the server answers with status {}", status.as_u16())),
        }
    }
    Err("the server redirects too often".into())
}

/// The address a redirect leads to. `request` checks that it is still HTTPS.
fn follow(from: &Uri, target: &str) -> Result<Uri, String> {
    let wrong = "the server redirects to a wrong address";
    let absolute = if target.starts_with('/') && !target.starts_with("//") {
        format!("https://{}{target}", from.authority().ok_or(wrong)?)
    } else {
        target.to_string()
    };
    // The part after # is not for the server.
    absolute.split('#').next().unwrap_or("").parse().map_err(|_| wrong.into())
}

fn mark(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?;
    (value.len() <= MAX_MARK).then(|| value.to_string())
}

type Connected = Response<hyper::body::Incoming>;

async fn request(order: &Order, uri: &Uri, tls: &TlsConnector, upstream: &Upstream) -> Result<Connected, String> {
    let (authority, target) = net::authority(uri)?;
    let stream = net::reach_tls(upstream, target, order.private, tls).await?;
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let mut request = Request::get(path)
        .header(header::HOST, authority)
        .header(header::USER_AGENT, "pacod-gate")
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(token) = &order.token {
        let mut value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| "the app password is wrong")?;
        value.set_sensitive(true);
        request = request.header(header::AUTHORIZATION, value);
    }
    for (name, value) in
        [(header::IF_NONE_MATCH, &order.marks.etag), (header::IF_MODIFIED_SINCE, &order.marks.modified)]
    {
        if let Some(value) = value.as_ref().and_then(|value| HeaderValue::from_str(value).ok()) {
            request = request.header(name, value);
        }
    }
    net::exchange(stream, request.body(String::new()).map_err(|_| "the address is wrong")?).await
}

async fn copy(body: &mut hyper::body::Incoming, limit: u64, out: &mut impl Write) -> Result<(), String> {
    let mut left = limit;
    loop {
        let frame = poll_fn(|context| Pin::new(&mut *body).poll_frame(context));
        let frame = tokio::select! {
            frame = frame => frame,
            () = sleep(PAUSE) => return Err("the server stopped in the middle of the file".into()),
        };
        let Some(frame) = frame else { break };
        // Also if the file is shorter than announced.
        let frame = frame.map_err(|error| format!("the file is not complete: {error}"))?;
        let Ok(data) = frame.into_data() else { continue };
        left = left.checked_sub(data.len() as u64).ok_or_else(|| format!("the file is larger than {limit} bytes"))?;
        out.write_all(&data).map_err(|error| format!("the file cannot be stored: {error}"))?;
    }
    out.flush().map_err(|error| format!("the file cannot be stored: {error}"))
}
