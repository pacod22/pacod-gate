//! Accepts connections, decides about every request and passes it on.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::{Arc, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderValue};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri, Version};
use pacod_gate_control::io::{Io, Raw, Timer};
use pacod_gate_control::{Hit, RefusedHost, fingerprint, now};
use pacod_gate_resolver::tls::{Roots, provider};
use pacod_gate_urlmatch as urlmatch;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{AlertDescription, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::spawn_local;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use crate::authority::Signer;
use crate::plan::{Plan, Way, target_of};
use crate::request::{check, for_client, installation, methods, page, wants_websocket};
use crate::upstream::{Outgoing, Upstream};

/// Connections at the same time, and those of one client.
const CONNECTIONS: usize = 1024;
const EACH: usize = 128;
/// How long a client may take for TLS, and for the head of a request.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long a connection without a request stays open.
const IDLE: Duration = Duration::from_secs(120);
/// Requests at the same time in one connection.
const STREAMS: u32 = 100;
/// Largest head of a request.
const HEAD: usize = 32 << 10;
/// What a client may send ahead for one request, and for all requests of a connection.
const WINDOWS: (u32, u32) = (128 << 10, 512 << 10);
/// How long the answer about a client counts for the same connection. A pause or a new version of the
/// configuration shows after this time.
const VERDICT: Duration = Duration::from_secs(5);
/// Most requests that wait for the log.
const HITS: usize = 1000;
/// Most hosts whose certificate was refused, and most devices that are counted for each.
const REFUSED: usize = 100;
const DEVICES: usize = 32;

/// What the DNS process says about a client and a host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// The name of the group.
    pub group: String,
    /// The gateway may look at addresses of this group.
    pub inspects: bool,
    /// Nothing is blocked for this group at the moment.
    pub paused: bool,
    /// Why the policy for domains blocks the host, if it does.
    pub blocked: Option<String>,
}

/// The way to the DNS process.
pub trait Directory: 'static {
    /// Who is this, and what does the policy for domains say?
    fn judge(&self, client: IpAddr, host: &str) -> impl Future<Output = Result<Verdict, String>>;
    /// The real addresses of a host. Without steering, or the gateway would find itself. `open`: also if the
    /// policy for domains blocks it, or a name that it leads to.
    fn resolve(&self, client: IpAddr, host: &str, open: bool) -> impl Future<Output = Result<Vec<IpAddr>, String>>;
}

/// What can change while the gateway runs.
#[derive(Debug)]
struct Current {
    plan: RwLock<Arc<Plan>>,
    signer: RwLock<Option<Arc<Signer>>>,
}

impl Current {
    fn plan(&self) -> Arc<Plan> {
        self.plan.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn signer(&self) -> Option<Arc<Signer>> {
        self.signer.read().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl ResolvesServerCert for Current {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let host = urlmatch::host(hello.server_name()?)?;
        self.signer()?.key(&host, SystemTime::now()).ok()
    }
}

/// Numbers since the start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Requests that went to their server.
    pub passed: u64,
    /// Requests that got a page that says why not.
    pub blocked: u64,
    /// Requests that were sent elsewhere, visibly or not.
    pub redirected: u64,
    /// Requests that were not acceptable.
    pub refused: u64,
    /// Requests whose server could not be reached or trusted.
    pub failed: u64,
    /// Connections that ended before the first request.
    pub handshakes: u64,
    /// Connections to servers whose authority could not say whether the certificate is revoked.
    pub unasked: u64,
}

/// The gateway.
pub struct Gateway<D> {
    directory: D,
    current: Arc<Current>,
    tls: Arc<ServerConfig>,
    upstream: Upstream,
    clients: RefCell<HashMap<IpAddr, usize>>,
    counters: Cell<Counters>,
    hits: RefCell<Vec<Hit>>,
    /// By host: how many connections, and from which devices.
    refused: RefCell<BTreeMap<String, (u64, HashSet<IpAddr>)>>,
}

impl<D: Directory> Gateway<D> {
    /// `roots` are the authorities that the real servers must have their certificates from.
    pub fn new(directory: D, plan: Plan, signer: Option<Signer>, roots: Roots) -> Result<Rc<Gateway<D>>, String> {
        let current = Current { plan: RwLock::new(Arc::new(plan)), signer: RwLock::new(signer.map(Arc::new)) };
        let current = Arc::new(current);
        let config = ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions();
        let config = config.map_err(|error| error.to_string())?.with_no_client_auth();
        let mut config = config.with_cert_resolver(current.clone());
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Rc::new(Gateway {
            directory,
            current,
            tls: Arc::new(config),
            upstream: Upstream::new(roots)?,
            clients: RefCell::default(),
            counters: Cell::default(),
            hits: RefCell::default(),
            refused: RefCell::default(),
        }))
    }

    /// Uses other rules from the next request on.
    pub fn set_plan(&self, plan: Plan) {
        *self.current.plan.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(plan);
    }

    /// Uses another certificate from the next connection on.
    pub fn set_signer(&self, signer: Option<Signer>) {
        *self.current.signer.write().unwrap_or_else(PoisonError::into_inner) = signer.map(Arc::new);
    }

    /// Numbers since the start.
    pub fn counters(&self) -> Counters {
        Counters { unasked: self.upstream.unasked.get(), ..self.counters.get() }
    }

    /// Requests for which a rule has decided since the last time. If nobody asks, only the first ones are kept.
    pub fn take_hits(&self) -> Vec<Hit> {
        self.hits.take()
    }

    /// Hosts for which devices have refused the certificate since the start: either they do not have that of
    /// the root, or an app accepts only the one of its maker.
    pub fn refused(&self) -> Vec<RefusedHost> {
        let refused = self.refused.borrow();
        let host = |(host, (connections, devices)): (&String, &(u64, HashSet<IpAddr>))| RefusedHost {
            host: host.clone(),
            connections: *connections,
            devices: devices.len(),
        };
        refused.iter().map(host).collect()
    }

    fn refuse(&self, host: String, client: IpAddr) {
        let mut refused = self.refused.borrow_mut();
        if refused.len() >= REFUSED && !refused.contains_key(&host) {
            return;
        }
        let (connections, devices) = refused.entry(host).or_default();
        *connections += 1;
        if devices.len() < DEVICES {
            devices.insert(client);
        }
    }

    fn count(&self, change: impl FnOnce(&mut Counters)) {
        let mut counters = self.counters.get();
        change(&mut counters);
        self.counters.set(counters);
    }

    /// A place for a client, if it does not have too many already.
    fn place(self: &Rc<Self>, client: IpAddr) -> Option<Place<D>> {
        let mut clients = self.clients.borrow_mut();
        let all: usize = clients.values().sum();
        let own = clients.get(&client).copied().unwrap_or_default();
        if all >= CONNECTIONS || own >= EACH {
            return None;
        }
        clients.insert(client, own + 1);
        Some(Place { gateway: self.clone(), client })
    }

    /// Accepts connections until the listener is gone. Needs a [`tokio::task::LocalSet`].
    pub async fn serve(self: Rc<Self>, listener: TcpListener) {
        loop {
            let (stream, client) = accept(&listener).await;
            let Some(place) = self.place(client) else { continue };
            spawn_local(async move {
                let gateway = place.gateway.clone();
                gateway.connection(stream, client).await;
                drop(place);
            });
        }
    }

    /// Answers requests without encryption: all of them are sent to the address with encryption, because
    /// rules would mean nothing here.
    pub async fn serve_plain(self: Rc<Self>, listener: TcpListener) {
        loop {
            let (stream, client) = accept(&listener).await;
            let Some(place) = self.place(client) else { continue };
            spawn_local(async move {
                let service = service_fn(async |request: Request<Incoming>| {
                    Ok::<_, Infallible>(place.gateway.plain(&request, client).await)
                });
                let mut server = http1::Builder::new();
                server.timer(Timer).header_read_timeout(HANDSHAKE).max_buf_size(HEAD).keep_alive(false);
                let _ = timeout(IDLE, server.serve_connection(Io::new(stream), service)).await;
            });
        }
    }

    /// Without encryption: the page about the certificate at the own address, and otherwise the way to encryption.
    async fn plain(&self, request: &Request<Incoming>, client: IpAddr) -> Response<Content> {
        let named = request.headers().get(header::HOST).and_then(|value| value.to_str().ok()).unwrap_or_default();
        let address = named.parse::<SocketAddr>().map(|address| address.ip());
        let address = address.or_else(|_| named.trim_matches(['[', ']']).parse::<IpAddr>());
        if !address.is_ok_and(|address| self.current.plan().is_own(address)) {
            return self.upgrade(request);
        }
        let signer = self.current.signer();
        let root = signer.and_then(|signer| CertificateDer::from_pem_slice(signer.root().as_bytes()).ok());
        let Some(root) = root else {
            return answer(StatusCode::NOT_FOUND, "Nothing here", &["There is no certificate yet."]);
        };
        // Nobody shall install it without need. The name does not matter.
        if !matches!(self.directory.judge(client, "localhost").await, Ok(Verdict { inspects: true, .. })) {
            let lines = ["This device needs no certificate of this network, so do not install one."];
            return answer(StatusCode::FORBIDDEN, "Nothing to do", &lines);
        }
        if request.uri().path() != "/root.crt" {
            return own_page(StatusCode::OK, installation(&fingerprint(&root)));
        }
        let mut response = Response::new(Content::Own(Some(Bytes::copy_from_slice(&root))));
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-x509-ca-cert"));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    fn upgrade(&self, request: &Request<Incoming>) -> Response<Content> {
        let named = request.headers().get(header::HOST).and_then(|value| value.to_str().ok());
        let named = named.map(|name| name.strip_suffix(":80").unwrap_or(name));
        let host = named.and_then(urlmatch::host).filter(|host| self.current.plan().covers(host));
        let to = host.zip(request.uri().path_and_query()).map(|(host, target)| format!("https://{host}{target}"));
        match to.and_then(|to| HeaderValue::from_str(&to).ok()) {
            Some(to) => elsewhere(307, to),
            None => answer(StatusCode::NOT_FOUND, "Nothing here", &["There is no rule for this host."]),
        }
    }

    async fn handshake(&self, stream: TcpStream, client: IpAddr) -> Option<TlsStream<TcpStream>> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await.ok()?;
        let host = start.client_hello().server_name().and_then(urlmatch::host);
        if host.as_deref().is_some_and(|host| self.current.plan().is_exception(host)) {
            return None;
        }
        match start.into_stream(self.tls.clone()).await {
            Ok(stream) => Some(stream),
            Err(error) => {
                // Only for hosts for which there is a certificate that somebody can refuse.
                let has_one = |host: &String| {
                    self.current.signer().is_some_and(|signer| signer.key(host, SystemTime::now()).is_ok())
                };
                if let Some(host) = host.filter(|host| is_refusal(&error) && has_one(host)) {
                    self.refuse(host, client);
                }
                None
            }
        }
    }

    async fn connection(self: Rc<Self>, stream: TcpStream, client: IpAddr) {
        let _ = stream.set_nodelay(true);
        let Ok(Some(stream)) = timeout(HANDSHAKE, self.handshake(stream, client)).await else {
            self.count(|counters| counters.handshakes += 1);
            return;
        };
        let (is_two, name) = {
            let (_, tls) = stream.get_ref();
            (tls.alpn_protocol() == Some(b"h2"), tls.server_name().and_then(urlmatch::host))
        };
        if let Some(name) = name {
            self.speak(stream, is_two, name, client).await;
        }
    }

    /// HTTP with a client that has made this connection for the host `name`.
    async fn speak<S>(self: Rc<Self>, stream: S, is_two: bool, name: String, client: IpAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let session = Rc::new(Session {
            gateway: self,
            client,
            name,
            verdict: RefCell::default(),
            outgoing: Outgoing::default(),
        });
        let service = service_fn(move |request| {
            let session = session.clone();
            async move { Ok::<_, Infallible>(session.answer(request).await) }
        });
        // An error concerns only this client, and it notices by itself.
        if is_two {
            let mut server = http2::Builder::new(Local);
            server
                .timer(Timer)
                .max_concurrent_streams(STREAMS)
                .max_header_list_size(HEAD as u32)
                .initial_stream_window_size(WINDOWS.0)
                .initial_connection_window_size(WINDOWS.1)
                .max_send_buf_size(64 << 10)
                .keep_alive_interval(IDLE / 2)
                .keep_alive_timeout(HANDSHAKE);
            let _ = server.serve_connection(Io::new(stream), service).await;
        } else {
            let mut server = http1::Builder::new();
            server.timer(Timer).header_read_timeout(IDLE).max_buf_size(HEAD);
            let _ = server.serve_connection(Io::new(stream), service).with_upgrades().await;
        }
    }
}

async fn accept(listener: &TcpListener) -> (TcpStream, IpAddr) {
    loop {
        match listener.accept().await {
            Ok((stream, client)) => return (stream, client.ip().to_canonical()),
            // For example too many open files.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Whether a client has ended the connection because of the certificate. Some say so, some just go.
fn is_refusal(error: &io::Error) -> bool {
    use AlertDescription as Alert;
    if matches!(error.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset) {
        return true;
    }
    let inner = error.get_ref().and_then(|error| error.downcast_ref::<rustls::Error>());
    let Some(rustls::Error::AlertReceived(alert)) = inner else { return false };
    matches!(
        alert,
        Alert::BadCertificate
            | Alert::UnsupportedCertificate
            | Alert::CertificateRevoked
            | Alert::CertificateExpired
            | Alert::CertificateUnknown
            | Alert::UnknownCA
            | Alert::AccessDenied
    )
}

struct Place<D> {
    gateway: Rc<Gateway<D>>,
    client: IpAddr,
}

impl<D> Drop for Place<D> {
    fn drop(&mut self) {
        let mut clients = self.gateway.clients.borrow_mut();
        if let Some(count) = clients.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.client);
            }
        }
    }
}

/// Starts parts of a connection in the same thread.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Local;

impl<F: Future<Output: 'static> + 'static> hyper::rt::Executor<F> for Local {
    fn execute(&self, task: F) {
        spawn_local(task);
    }
}

/// One connection of a client. Its connections to servers belong to it alone, so nothing of one client
/// can reach another one.
struct Session<D> {
    gateway: Rc<Gateway<D>>,
    client: IpAddr,
    /// The host for which the connection was made.
    name: String,
    verdict: RefCell<Option<(Instant, Verdict)>>,
    outgoing: Outgoing,
}

impl<D: Directory> Session<D> {
    async fn verdict(&self) -> Result<Verdict, String> {
        if let Some((time, verdict)) = &*self.verdict.borrow()
            && time.elapsed() < VERDICT
        {
            return Ok(verdict.clone());
        }
        let verdict = self.gateway.directory.judge(self.client, &self.name).await?;
        self.verdict.replace(Some((Instant::now(), verdict.clone())));
        Ok(verdict)
    }

    async fn answer(&self, mut request: Request<Incoming>) -> Response<Content> {
        let gateway = &self.gateway;
        // Whoever sends the length in two ways has something in mind. The library uses the right one, and
        // this connection ends (RFC 9112, 6.1).
        let ends = request.version() == Version::HTTP_11 && request.headers().contains_key(header::TRANSFER_ENCODING);
        let mut response = match self.decide(&request).await {
            Err((status, reason)) => {
                gateway.count(|counters| counters.refused += 1);
                answer(status, "This request is not possible", &[&reason])
            }
            Ok(Way::Refused { reason }) => {
                gateway.count(|counters| counters.refused += 1);
                answer(StatusCode::BAD_REQUEST, "This request is not possible", &[reason])
            }
            Ok(Way::Blocked { reason }) => {
                gateway.count(|counters| counters.blocked += 1);
                let lines =
                    [&format!("The network does not allow this page of {}.", self.name), &*format!("Reason: {reason}")];
                answer(StatusCode::FORBIDDEN, "Blocked", &lines)
            }
            Ok(Way::Elsewhere { status, to }) => {
                gateway.count(|counters| counters.redirected += 1);
                elsewhere(status, to)
            }
            Ok(Way::Server { target, foreign, keep_login }) => {
                let without_login = foreign && !keep_login;
                let wants = wants_websocket(&(request_parts(&request)));
                let upgrade = wants.then(|| hyper::upgrade::on(&mut request));
                let plan = gateway.current.plan();
                let resolve = async |host: &str, open: bool| {
                    // Only a revocation list can be at a host without a name.
                    let addresses = match host.parse() {
                        Ok(address) => vec![address],
                        Err(_) => gateway.directory.resolve(self.client, host, open).await?,
                    };
                    // Never back to this gateway, whatever the DNS server says.
                    Ok(addresses.into_iter().filter(|address| !plan.is_own(*address)).collect())
                };
                let sent = gateway.upstream.send(&self.outgoing, &target, request, without_login, wants, resolve).await;
                match sent {
                    Ok(mut response) => {
                        gateway.count(|counters| match foreign {
                            true => counters.redirected += 1,
                            false => counters.passed += 1,
                        });
                        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
                            return switch(response, upgrade, gateway.place(self.client));
                        }
                        for_client(response.headers_mut(), without_login);
                        response.map(Content::Passed)
                    }
                    Err(problem) => {
                        gateway.count(|counters| counters.failed += 1);
                        let first = format!("{} cannot be reached safely.", target.host);
                        answer(StatusCode::BAD_GATEWAY, "No connection to the server", &[&first, &problem])
                    }
                }
            }
        };
        if ends {
            response.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        response
    }

    async fn decide(&self, request: &Request<Incoming>) -> Result<Way, (StatusCode, String)> {
        let parts = request_parts(request);
        check(&parts, &self.name).map_err(|(status, reason)| (status, reason.to_string()))?;
        let verdict = self.verdict().await.map_err(|error| (StatusCode::SERVICE_UNAVAILABLE, error))?;
        if !verdict.inspects {
            let reason = "Pages for this device do not go through the gateway.";
            return Err((StatusCode::FORBIDDEN, reason.into()));
        }
        let methods = methods(&parts);
        let request = urlmatch::Request { host: &self.name, methods: &methods, target: target_of(&parts.uri) };
        let plan = self.gateway.current.plan();
        let (way, number) = plan.decide(&request, &verdict);
        if let Some(number) = number {
            let mut hits = self.gateway.hits.borrow_mut();
            if hits.len() < HITS {
                let (action, rule) = plan.describe(number);
                hits.push(Hit {
                    time: now(),
                    client: Some(self.client.to_string()),
                    method: parts.method.to_string(),
                    host: self.name.clone(),
                    path: Hit::path(parts.uri.path()),
                    action,
                    rule,
                });
            }
        }
        Ok(way)
    }
}

/// A copy of the head, without the parts that only the library knows.
fn request_parts(request: &Request<Incoming>) -> hyper::http::request::Parts {
    let mut parts = Request::new(()).into_parts().0;
    parts.method = request.method().clone();
    parts.uri = request.uri().clone();
    parts.version = request.version();
    parts.headers = request.headers().clone();
    parts
}

/// Connects both sides, now that they no longer speak HTTP.
/// It needs a place of its own, because the connection counts as ended.
fn switch<D: Directory>(
    mut response: Response<Incoming>,
    client: Option<hyper::upgrade::OnUpgrade>,
    place: Option<Place<D>>,
) -> Response<Content> {
    let server = hyper::upgrade::on(&mut response);
    let (Some(client), Some(place)) = (client, place) else {
        return answer(StatusCode::BAD_GATEWAY, "No connection to the server", &["It has changed the protocol."]);
    };
    spawn_local(async move {
        if let (Ok(client), Ok(server)) = tokio::join!(client, server) {
            let _ = tokio::io::copy_bidirectional(&mut Raw(client), &mut Raw(server)).await;
        }
        drop(place);
    });
    response.map(|_| Content::Own(None))
}

fn answer(status: StatusCode, title: &str, lines: &[&str]) -> Response<Content> {
    own_page(status, page(title, lines))
}

fn own_page(status: StatusCode, text: String) -> Response<Content> {
    let mut response = Response::new(Content::Own(Some(text.into())));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn elsewhere(status: u16, to: HeaderValue) -> Response<Content> {
    let mut response = Response::new(Content::Own(None));
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
    response.headers_mut().insert(header::LOCATION, to);
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The content of an answer: that of the server, part by part, or a page of the gateway.
enum Content {
    Passed(Incoming),
    Own(Option<Bytes>),
}

impl Body for Content {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(self: Pin<&mut Self>, context: &mut Context) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match self.get_mut() {
            Content::Passed(body) => Pin::new(body).poll_frame(context),
            Content::Own(text) => Poll::Ready(text.take().map(|text| Ok(Frame::data(text)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Content::Passed(body) => body.is_end_stream(),
            Content::Own(text) => text.is_none(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Content::Passed(body) => body.size_hint(),
            Content::Own(text) => SizeHint::with_exact(text.as_ref().map_or(0, |text| text.len() as u64)),
        }
    }
}

/// Opens a listener for the gateway.
pub fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = if address.is_ipv4() { tokio::net::TcpSocket::new_v4() } else { tokio::net::TcpSocket::new_v6() }?;
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(1024)
}

/// The address of a request for a server that speaks HTTP/2, or HTTP/1.1.
pub(crate) fn address(uri: &Uri, host: &str, port: u16, is_two: bool) -> Option<Uri> {
    let target = uri.path_and_query()?.clone();
    if !is_two {
        return Some(Uri::from(target));
    }
    let authority = if port == 443 { host.to_string() } else { format!("{host}:{port}") };
    Uri::builder().scheme("https").authority(authority).path_and_query(target).build().ok()
}

/// Sends these bytes to the gateway, as if they came out of TLS. The first one chooses the version of HTTP.
/// Nothing leaves this process, because no host has an address.
#[cfg(fuzzing)]
pub fn fuzz_http(bytes: &[u8]) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Nobody;
    impl Directory for Nobody {
        async fn judge(&self, _: IpAddr, _: &str) -> Result<Verdict, String> {
            Ok(Verdict { group: "managed".into(), inspects: true, paused: false, blocked: None })
        }
        async fn resolve(&self, _: IpAddr, _: &str, _: bool) -> Result<Vec<IpAddr>, String> {
            Err("There is no server.".into())
        }
    }
    thread_local! {
        static WORLD: (tokio::runtime::Runtime, Rc<Gateway<Nobody>>) = {
            let text = "[[upstream]]\nurl = \"udp://192.0.2.53\"\n\
                        [[url_rule]]\nhost = \"a.b\"\npath = \"/a/**\"\naction = \"block\"\n\
                        [[url_rule]]\nhost = \"a.b\"\nmethods = [\"POST\"]\naction = \"redirect\"\nto = \"https://c.d/\"\n";
            let config = pacod_gate_config::Config::parse(text).expect("a configuration");
            let plan = Plan::new(&config, Vec::new()).expect("a plan");
            let roots = Arc::new(rustls::RootCertStore::empty());
            let gateway = Gateway::new(Nobody, plan, None, roots).expect("a gateway");
            (tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime"), gateway)
        };
    }
    let Some((version, bytes)) = bytes.split_first() else { return };
    WORLD.with(|(runtime, gateway)| {
        tokio::task::LocalSet::new().block_on(runtime, async {
            let (mut client, server) = tokio::io::duplex(64 << 10);
            let is_two = version & 1 == 1;
            let serving = gateway.clone().speak(server, is_two, "a.b".into(), IpAddr::from([192, 0, 2, 9]));
            let talking = async {
                if is_two {
                    let _ = client.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
                }
                let _ = client.write_all(bytes).await;
                let _ = client.shutdown().await;
                let _ = client.read_to_end(&mut Vec::new()).await;
            };
            // Whoever keeps the connection open waits for more; that is no finding.
            let _ = timeout(Duration::from_secs(1), async { tokio::join!(serving, talking) }).await;
        });
    });
}

/// Reads a certificate as the check for revoked ones does.
#[cfg(fuzzing)]
pub fn fuzz_certificate(bytes: &[u8]) {
    crate::revocation::places(bytes);
}
