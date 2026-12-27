//! Loads one file over HTTPS. Runs in a process of its own.

use std::future::poll_fn;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Body;
use hyper::client::conn::http1;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri, header};
use pacod_gate_policy::is_public;
use pacod_gate_resolver::upstream::{Ask, Upstream};
use pacod_gate_wire::{Header, Name, Question, Records, qtype};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::io::Io;

const REDIRECTS: usize = 5;
const CONNECT: Duration = Duration::from_secs(10);
/// Longest pause between two parts of an answer, and longest time for all of it.
const PAUSE: Duration = Duration::from_secs(30);
const TOTAL: Duration = Duration::from_secs(900);
/// Longest value that is kept to ask for changes only.
const MAX_MARK: usize = 1024;
/// Where systems keep the certificate authorities they trust.
pub(crate) const ROOTS: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// What to load.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Order {
    /// The address, starting with `https://`.
    pub url: String,
    /// The servers that know the address of the host.
    pub resolvers: Vec<SocketAddr>,
    /// The certificate authorities; without it, those of the system.
    pub ca_file: Option<PathBuf>,
    /// The host may be in a private network.
    pub private: bool,
    /// From the last answer.
    pub marks: Marks,
    /// Most bytes.
    pub limit: u64,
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
    let tls = TlsConnector::from(Arc::new(tls(order.ca_file.as_deref())?));
    let upstream = Upstream::new(order.resolvers.iter().copied());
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
    if uri.scheme_str() != Some("https") {
        return Err("only https:// is allowed, also after a redirect".into());
    }
    let authority = uri.authority().filter(|authority| !authority.as_str().contains('@'));
    let authority = authority.ok_or("the address has no proper host")?;
    let host = authority.host().trim_start_matches('[').trim_end_matches(']');
    let addresses = match host.parse::<IpAddr>() {
        Ok(address) => vec![address],
        Err(_) => resolve(upstream, host).await?,
    };
    // Checked here and not by name, so that no answer of a DNS server leads into the own network.
    let allowed: Vec<_> = addresses.iter().filter(|address| order.private || is_public(**address)).collect();
    if allowed.is_empty() {
        return Err("the host is in a private network; if that is right, set private = true".into());
    }
    let name = ServerName::try_from(host.to_string()).map_err(|_| "the address has no proper host")?;
    let mut last = String::new();
    let mut connected = None;
    for address in allowed {
        let connect = async {
            let stream = TcpStream::connect((*address, authority.port_u16().unwrap_or(443))).await?;
            tls.connect(name.clone(), stream).await
        };
        match timeout(CONNECT, connect).await {
            Ok(Ok(stream)) => {
                connected = Some(stream);
                break;
            }
            Ok(Err(error)) => last = error.to_string(),
            Err(_) => last = "no answer within 10 seconds".into(),
        }
    }
    let stream = connected.ok_or_else(|| format!("no connection: {last}"))?;
    let failed = |error: hyper::Error| format!("the connection failed: {error}");
    let (mut sender, connection) = http1::handshake::<_, String>(Io::new(stream)).await.map_err(failed)?;
    // Ends with the runtime. Its error also reaches whoever waits for the answer.
    drop(tokio::spawn(async move { drop(connection.await) }));
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let mut request = Request::get(path)
        .header(header::HOST, authority.as_str())
        .header(header::USER_AGENT, "pacod-gate")
        .header(header::ACCEPT_ENCODING, "identity");
    for (name, value) in
        [(header::IF_NONE_MATCH, &order.marks.etag), (header::IF_MODIFIED_SINCE, &order.marks.modified)]
    {
        if let Some(value) = value.as_ref().and_then(|value| HeaderValue::from_str(value).ok()) {
            request = request.header(name, value);
        }
    }
    let request = request.body(String::new()).map_err(|_| "the address is wrong")?;
    timeout(PAUSE, sender.send_request(request)).await.map_err(|_| "no answer within 30 seconds")?.map_err(failed)
}

/// Asks for both kinds of addresses at the same time. IPv4 comes first.
async fn resolve(upstream: &Upstream, host: &str) -> Result<Vec<IpAddr>, String> {
    let name = Name::from_text(host).map_err(|_| "the address has no proper host")?;
    let ask = |qtype| Ask { name, qtype, dnssec_ok: false, checking_disabled: false, source: 0 };
    let (ask_v4, ask_v6) = (ask(qtype::A), ask(qtype::AAAA));
    let (v4, v6) = tokio::join!(upstream.ask(&ask_v4), upstream.ask(&ask_v6));
    let mut addresses = Vec::new();
    for reply in [v4, v6].iter().flatten() {
        let message = &reply.message[..];
        let (Ok(header), Ok(question)) = (Header::parse(message), Question::parse(message)) else { continue };
        for record in Records::new(message, question.end, header.counts[1].into()).flatten() {
            let data = &message[record.data];
            match record.rtype {
                qtype::A => addresses.extend(<[u8; 4]>::try_from(data).map(IpAddr::from)),
                qtype::AAAA => addresses.extend(<[u8; 16]>::try_from(data).map(IpAddr::from)),
                _ => {}
            }
        }
    }
    addresses.truncate(8);
    if addresses.is_empty() { Err(format!("no DNS server knows an address of {name}")) } else { Ok(addresses) }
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

/// TLS 1.2 or 1.3; certificates are always checked.
fn tls(ca_file: Option<&Path>) -> Result<ClientConfig, String> {
    let system = || ROOTS.iter().map(Path::new).find(|path| path.exists());
    let path =
        ca_file.or_else(system).ok_or("the system has no file with certificate authorities; set updates.ca_file")?;
    let wrong = |what: String| format!("{}: {what}", path.display());
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(path).map_err(|error| wrong(error.to_string()))? {
        // The file of a system may contain some that rustls does not understand.
        roots.add_parsable_certificates([certificate.map_err(|error| wrong(error.to_string()))?]);
    }
    if roots.is_empty() {
        return Err(wrong("it contains no certificate authority".into()));
    }
    #[expect(deprecated, reason = "only for its lack of post-quantum algorithms; see docs/adr/0017")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions();
    let config = config.map_err(|error| error.to_string())?.with_root_certificates(roots);
    Ok(config.with_no_client_auth())
}
