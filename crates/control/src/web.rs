//! The API over HTTPS, for people and programs elsewhere in the network.
//!
//! In this order: address and origin of the request, then who asks, then what this user may do, and
//! only then the body. So a stranger can make this process read next to nothing.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::{self, DirBuilder, OpenOptions};
use std::future::poll_fn;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener as StdListener};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response};
use pacod_gate_config::{Oidc, Upstream};
use pacod_gate_resolver::certificate::{CERTIFICATE, Certificate, KEY};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::answers::Failure;
use crate::api::{Answer, Timer, carry_out, collect, failed, respond};
use crate::call::{Call, decode};
use crate::io::Io;
use crate::login::{Caller, Logins, Proof, Refused, Role, network};
use crate::oidc::{Endpoints, authorization, discover, identify};
use crate::service::Service;

/// Connections of all clients, and of one address. The socket for the command line has places of its
/// own, so strangers cannot lock out the administrator.
const CONNECTIONS: usize = 64;
const EACH: usize = 16;
/// Calls at the same time.
const CALLS: usize = 16;
/// Of these, live views of the query log.
const LIVE: usize = 8;
/// Logins at the same time. Only one password is calculated at once.
const LOGINS: usize = 4;
/// How long a client may take nothing of its answer.
const STUCK: Duration = Duration::from_secs(30);
/// Questions to the provider at the same time. A provider that does not answer keeps only these places.
const ASKING: usize = 4;
/// How long the addresses of the provider are remembered, and a failure to get them.
const KNOWN: Duration = Duration::from_secs(3600);
const BROKEN: Duration = Duration::from_secs(10);
/// Longest address with which a browser comes back from the provider.
const MAX_RETURN: usize = 8192;
/// Where that is. The only call that other pages may lead to.
const RETURN: &str = "/v1/oidc/callback";
/// Ties a login at the provider to one browser. It must arrive when the provider sends the browser back.
const FLOW_COOKIE: &str = "__Host-pacod-gate-login";
/// How often the configuration is looked at, and how long to wait after a problem.
const LOOK: Duration = Duration::from_secs(1);
const AGAIN: Duration = Duration::from_secs(5);
/// How long calls may still run when the settings have changed.
const FINISH: Duration = Duration::from_secs(5);
/// How long a client may take for the start of a connection, and for each request.
const PATIENCE: Duration = Duration::from_secs(10);
/// Longest body with a password.
const MAX_LOGIN: usize = 4096;
/// The header of requests that a page sends without a person doing something.
const AUTOMATIC: &str = "x-automatic";
/// The prefix makes the browser refuse a cookie that is not only for this host and HTTPS.
const COOKIE: &str = "__Host-pacod-gate";

/// The way in for people elsewhere in the network.
#[derive(Debug)]
pub(crate) struct Entrance {
    /// Names under which people reach it.
    names: Vec<String>,
    addresses: Vec<SocketAddr>,
    pub certificate: Arc<Certificate>,
    pub logins: Arc<Logins>,
    provider: Option<Provider>,
}

/// Single sign-on.
#[derive(Debug)]
struct Provider {
    settings: Oidc,
    resolvers: Vec<Upstream>,
    /// What the provider last said about itself, and when.
    known: Mutex<Option<(Instant, Result<Endpoints, String>)>>,
}

impl Provider {
    /// The addresses of the provider. May take long.
    fn endpoints(&self, service: &Service) -> Result<Endpoints, String> {
        let known = || self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((time, result)) = &*known()
            && time.elapsed() < if result.is_ok() { KNOWN } else { BROKEN }
        {
            return result.clone();
        }
        let result = discover(service, &self.settings, &self.resolvers);
        if let Err(problem) = &result {
            eprintln!("pacod-gate control: single sign-on: {problem}");
        }
        *known() = Some((Instant::now(), result.clone()));
        result
    }
}

impl Entrance {
    /// Everything that people can type into a browser.
    pub(crate) fn places(&self) -> Vec<String> {
        let mut places = Vec::new();
        for address in &self.addresses {
            let port = if address.port() == 443 { String::new() } else { format!(":{}", address.port()) };
            let own = (!address.ip().is_unspecified()).then(|| own_name(address.ip()));
            places.extend(self.names.iter().chain(&own).map(|name| format!("https://{name}{port}")));
        }
        places.sort();
        places.dedup();
        places
    }
}

/// An address as it stands in a URL.
fn own_name(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{address}]"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    user: String,
    password: String,
    /// Of the app.
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Setup {
    /// From the command line.
    code: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Start {
    /// From the command line: links the account at the provider to a user.
    code: Option<String>,
    /// The provider shall ask for the password again.
    fresh: bool,
}

#[derive(Serialize)]
struct Go {
    /// Where the page must lead the browser.
    url: String,
}

/// What strangers may know, so that the page can offer the right logins.
#[derive(Serialize)]
struct Ways {
    /// Single sign-on.
    provider: bool,
}

#[derive(Serialize)]
struct Me<'a> {
    user: &'a str,
    role: Role,
}

struct Shared {
    entrance: Arc<Entrance>,
    service: Arc<Service>,
    calls: Arc<Semaphore>,
    live: Arc<Semaphore>,
    entering: Arc<Semaphore>,
    asking: Arc<Semaphore>,
    /// Becomes true when this listener ends: calls are finished, but no new ones accepted.
    ending: watch::Sender<bool>,
    connections: Arc<Semaphore>,
    /// Connections by address.
    from: Mutex<HashMap<IpAddr, usize>>,
}

/// Counts a connection of an address for as long as it exists.
struct Place(Arc<Shared>, IpAddr);

impl Place {
    /// Devices choose their IPv6 addresses themselves, so the whole network counts as one.
    fn new(shared: &Arc<Shared>, source: IpAddr) -> Option<Place> {
        let source = network(source);
        let mut from = shared.from.lock().unwrap_or_else(PoisonError::into_inner);
        let count = from.entry(source).or_default();
        if *count >= EACH {
            return None;
        }
        *count += 1;
        Some(Place(shared.clone(), source))
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut from = self.0.from.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = from.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                from.remove(&self.1);
            }
        }
    }
}

/// The settings that this part needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Wanted {
    addresses: Vec<SocketAddr>,
    names: Vec<String>,
    provider: Option<Oidc>,
    /// Only for the provider.
    resolvers: Vec<Upstream>,
}

/// Follows the configuration in use.
#[derive(Default)]
struct Follower {
    version: Option<u64>,
    wanted: Wanted,
}

impl Follower {
    /// Whether the settings have changed.
    fn look(&mut self, service: &Service) -> bool {
        let Ok(version) = service.store().active() else { return false };
        if version == self.version {
            return false;
        }
        let Ok((config, _)) = service.store().load() else { return false };
        self.version = version;
        let resolvers = if config.oidc.is_some() { config.upstream } else { Vec::new() };
        let (addresses, names) = (config.server.api, config.server.api_names);
        let wanted = Wanted { addresses, names, provider: config.oidc, resolvers };
        std::mem::replace(&mut self.wanted, wanted) != self.wanted
    }
}

impl Service {
    /// Offers the API in the network as long as the configuration says so. If something is wrong, tries
    /// again and again: an address can come later, and a file can be repaired. Needs a thread of its own.
    pub fn serve_web(self: &Arc<Self>) -> ! {
        let mut follower = Follower::default();
        // Kept, so that a change of the address does not log anybody out.
        let mut logins = None;
        loop {
            follower.look(self);
            if follower.wanted.addresses.is_empty() {
                self.open_to(None, None);
                std::thread::sleep(LOOK);
                continue;
            }
            let problem = match self.open(&follower.wanted, &mut logins) {
                Ok((entrance, listeners)) => {
                    for address in &entrance.addresses {
                        eprintln!("pacod-gate control: API on https://{address}");
                    }
                    self.open_to(Some(entrance.clone()), None);
                    serve(listeners, entrance, self, &mut follower).err().map(|error| error.to_string())
                }
                Err(problem) => Some(problem),
            };
            let failed = problem.is_some();
            self.open_to(None, problem);
            if failed {
                std::thread::sleep(AGAIN);
            }
        }
    }

    fn open(
        &self,
        wanted: &Wanted,
        logins: &mut Option<Arc<Logins>>,
    ) -> Result<(Arc<Entrance>, Vec<StdListener>), String> {
        let certificate = certificate(&self.store().api_tls(), wanted)?;
        let logins = match logins {
            Some(logins) => logins.clone(),
            None => logins
                .insert(Arc::new(Logins::open(&self.store().root().join("control"), self.store().audit())?))
                .clone(),
        };
        let listen = |address: &SocketAddr| {
            let listener = pacod_gate_sys::socket::listen(*address);
            let listener = listener.and_then(|listener| Ok((listener.local_addr()?, listener)));
            listener.map_err(|error| format!("{address}: {error}"))
        };
        let open: Vec<_> = wanted.addresses.iter().map(listen).collect::<Result<_, _>>()?;
        let (addresses, listeners) = open.into_iter().unzip();
        logins.use_provider(wanted.provider.as_ref());
        let provider = wanted.provider.clone().map(|settings| Provider {
            settings,
            resolvers: wanted.resolvers.clone(),
            known: Mutex::default(),
        });
        Ok((Arc::new(Entrance { names: wanted.names.clone(), addresses, certificate, logins, provider }), listeners))
    }
}

/// Reads the certificate in this directory. If there is none, makes one that nobody has signed; the
/// command line shows its fingerprint for comparison.
fn certificate(directory: &Path, wanted: &Wanted) -> Result<Arc<Certificate>, String> {
    if ![CERTIFICATE, KEY].iter().any(|name| directory.join(name).exists()) {
        make_certificate(directory, wanted).map_err(|error| format!("{}: {error}", directory.display()))?;
    }
    let certificate = Certificate::open(directory);
    certificate.problem().map_or(Ok(certificate), Err)
}

fn make_certificate(directory: &Path, wanted: &Wanted) -> Result<(), Box<dyn std::error::Error>> {
    let given = wanted.addresses.iter().map(|address| address.ip()).filter(|address| !address.is_unspecified());
    let all: Vec<String> = wanted.names.iter().cloned().chain(given.map(|address| address.to_string())).collect();
    let key = rcgen::KeyPair::generate()?;
    let mut settings = rcgen::CertificateParams::new(all)?;
    settings.distinguished_name = rcgen::DistinguishedName::new();
    settings.distinguished_name.push(rcgen::DnType::CommonName, "pacod-gate");
    // Fixed, because the clock of a new device can be wrong.
    settings.not_before = rcgen::date_time_ymd(2026, 1, 1);
    settings.not_after = rcgen::date_time_ymd(2046, 1, 1);
    let certificate = settings.self_signed(&key)?;
    // Both files appear at once, or a power failure could leave a key without certificate.
    let new = directory.with_extension("new");
    match fs::remove_dir_all(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    DirBuilder::new().mode(0o700).create(&new)?;
    for (name, text) in [(KEY, key.serialize_pem()), (CERTIFICATE, certificate.pem())] {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(new.join(name))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    }
    fs::File::open(&new)?.sync_all()?;
    // Replaces an empty directory, but no other.
    fs::rename(&new, directory)?;
    fs::File::open(directory.parent().unwrap_or(Path::new("/")))?.sync_all()?;
    Ok(())
}

/// A connection that ends if the other side takes nothing for a while. Otherwise it could hold its
/// place, and the thread behind it, for ever.
struct Patient {
    stream: TcpStream,
    longest: Duration,
    waiting: Option<Pin<Box<Sleep>>>,
}

impl Patient {
    fn check<T>(&mut self, context: &mut Context, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.waiting = None;
            return result;
        }
        let longest = self.longest;
        let waiting = self.waiting.get_or_insert_with(|| Box::pin(tokio::time::sleep(longest)));
        waiting.as_mut().poll(context).map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for Patient {
    fn poll_read(mut self: Pin<&mut Self>, context: &mut Context, buffer: &mut ReadBuf) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for Patient {
    fn poll_write(mut self: Pin<&mut Self>, context: &mut Context, data: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, data);
        self.check(context, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// Answers calls until the settings change or an error of the system.
fn serve(
    listeners: Vec<StdListener>,
    entrance: Arc<Entrance>,
    service: &Arc<Service>,
    follower: &mut Follower,
) -> io::Result<()> {
    let tls = entrance.certificate.server(b"http/1.1").map_err(io::Error::other)?;
    let tls = TlsAcceptor::from(Arc::new(tls));
    let threads = CALLS + LOGINS + ASKING + 2;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(threads).build()?;
    let places = |count| Arc::new(Semaphore::new(count));
    let shared = Arc::new(Shared {
        entrance: entrance.clone(),
        service: service.clone(),
        calls: places(CALLS),
        live: places(LIVE),
        entering: places(LOGINS),
        asking: places(ASKING),
        ending: watch::Sender::new(false),
        connections: places(CONNECTIONS),
        from: Mutex::default(),
    });
    let result = runtime.block_on(async {
        let accept = accept(listeners, tls, shared.clone());
        let watch = async {
            let mut looks = 0u32;
            loop {
                tokio::time::sleep(LOOK).await;
                if follower.look(service) {
                    return Ok(());
                }
                looks += 1;
                if looks.is_multiple_of(5) && entrance.certificate.look() {
                    // The one from before stays in use.
                    service.closed_because(entrance.certificate.problem());
                }
            }
        };
        let result = tokio::select! {
            result = accept => result.map(|never| match never {}),
            result = watch => result,
        };
        // The call that has changed the settings still needs its answer.
        shared.ending.send_replace(true);
        let _ = timeout(FINISH, shared.connections.acquire_many(CONNECTIONS as u32)).await;
        result
    });
    // Calls that still run notice that nobody reads their answer.
    runtime.shutdown_background();
    result
}

async fn accept(listeners: Vec<StdListener>, tls: TlsAcceptor, shared: Arc<Shared>) -> io::Result<Infallible> {
    let mut open = Vec::new();
    for listener in listeners {
        listener.set_nonblocking(true)?;
        open.push(TcpListener::from_std(listener)?);
    }
    loop {
        let place = shared.connections.clone().acquire_owned().await.map_err(io::Error::other)?;
        let accepted = poll_fn(|context| {
            let mut ready = open.iter().map(|listener| listener.poll_accept(context));
            ready.find(Poll::is_ready).unwrap_or(Poll::Pending)
        });
        let Ok((stream, source)) = accepted.await else {
            // For example too many open files.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let source = source.ip().to_canonical();
        let (Some(own), Ok(local)) = (Place::new(&shared, source), stream.local_addr()) else { continue };
        let stream = Patient { stream, longest: STUCK, waiting: None };
        let (shared, tls, mut ending) = (shared.clone(), tls.clone(), shared.ending.subscribe());
        tokio::spawn(async move {
            let _places = (place, own);
            let Ok(Ok(stream)) = timeout(PATIENCE, tls.accept(stream)).await else { return };
            let answer = service_fn(move |request| {
                let shared = shared.clone();
                async move { Ok::<_, Infallible>(answer(&shared, source, local, request).await) }
            });
            // Errors concern only this client, and it notices them itself.
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(Timer)
                .header_read_timeout(PATIENCE)
                .max_buf_size(16 << 10)
                .serve_connection(Io::new(stream), answer);
            let mut connection = pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => return,
                _ = ending.wait_for(|ending| *ending) => {}
            }
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        });
    }
}

async fn answer(shared: &Shared, source: IpAddr, local: SocketAddr, request: Request<Incoming>) -> Response<Answer> {
    let mut response = match start(shared, source, local, request).await {
        Ok(response) => response,
        Err(failure) => {
            let mut response = failed(&failure);
            if let Some(wait) = failure.wait.and_then(|wait| HeaderValue::from_str(&wait.to_string()).ok()) {
                response.headers_mut().insert(header::RETRY_AFTER, wait);
            }
            // The rest of a body that nobody has read must not count as the next request.
            response.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
            response
        }
    };
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; frame-ancestors 'none'"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
    ] {
        headers.entry(name).or_insert(HeaderValue::from_static(value));
    }
    response
}

async fn start(
    shared: &Shared,
    source: IpAddr,
    local: SocketAddr,
    request: Request<Incoming>,
) -> Result<Response<Answer>, Failure> {
    check_address(&shared.entrance.names, local, &request)?;
    let logins = &shared.entrance.logins;
    let session = cookie(request.headers(), COOKIE);
    let path = request.uri().path().to_string();
    if request.method() == hyper::Method::GET
        && let Some(file) = crate::ui::file(&path)
    {
        return Ok(file);
    }
    if request.headers().contains_key(header::AUTHORIZATION) {
        return start_app(shared, session.is_some(), request).await;
    }
    match (request.method().as_str(), &*path) {
        ("POST", "/v1/session") => {
            let login: Login = body(request).await?;
            let secret = slow(shared, move |logins| logins.login(source, &login.user, &login.password, &login.code));
            return enter(logins, &secret.await?);
        }
        ("POST", "/v1/setup") => {
            let setup: Setup = body(request).await?;
            let (Some(password), Some(totp)) = (setup.password, setup.totp) else {
                let invitation = logins.invitation(source, &setup.code).map_err(refuse)?;
                return Ok(json(&invitation));
            };
            let secret = slow(shared, move |logins| logins.accept(source, &setup.code, &password, &totp));
            return enter(logins, &secret.await?);
        }
        ("GET", "/v1/login") => return Ok(json(&Ways { provider: shared.entrance.provider.is_some() })),
        ("POST", "/v1/oidc/start") => return start_provider(shared, source, request).await,
        ("GET", RETURN) => return Ok(finish_provider(shared, source, &request).await),
        _ => {}
    }
    let secret = session.ok_or_else(|| Failure::new(401, "a login is needed"))?;
    // The page says so itself when it asks without a person. Whoever leaves it out only uses the session.
    let used = !request.headers().contains_key(AUTOMATIC);
    let caller = logins.session(&secret, used).ok_or_else(|| Failure::new(401, "a login is needed"))?;
    match (request.method().as_str(), &*path) {
        ("GET", "/v1/session") => {
            let Caller::User { name, role, .. } = &caller else { return Err(Failure::new(500, "nobody")) };
            return Ok(json(&Me { user: name, role: *role }));
        }
        ("DELETE", "/v1/session") => {
            logins.logout(&secret);
            let mut response = json(&());
            set_cookie(&mut response, "", 0)?;
            return Ok(response);
        }
        (_, "/v1/session" | "/v1/setup" | "/v1/login" | "/v1/oidc/start" | RETURN) => {
            return Err(Failure::new(405, "this address has another method"));
        }
        _ => {}
    }
    start_call(shared, caller, Proof::Session(secret), request).await
}

/// A request with an app password. Whatever is wrong with it, a session never takes its place.
async fn start_app(
    shared: &Shared,
    has_session: bool,
    request: Request<Incoming>,
) -> Result<Response<Answer>, Failure> {
    if has_session {
        return Err(Failure::new(400, "a request has either an app password or a session"));
    }
    let password = bearer(request.headers()).map(String::from);
    let logins = &shared.entrance.logins;
    let caller = password.as_deref().and_then(|password| logins.app(password));
    let (Some(password), Some(caller)) = (password, caller) else {
        return Err(Failure::new(401, "this app password is wrong, or it has ended"));
    };
    if matches!(request.uri().path(), "/v1/session" | "/v1/setup" | "/v1/login" | "/v1/oidc/start" | RETURN) {
        return Err(Failure::new(403, "an app password is not for logins"));
    }
    start_call(shared, caller, Proof::App(password), request).await
}

/// The app password of a request. Exactly one, and in the one form that no browser sends by itself.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (kind, password) = values.next()?.to_str().ok()?.split_once(' ')?;
    (values.next().is_none() && kind.eq_ignore_ascii_case("bearer")).then(|| password.trim())
}

async fn start_call(
    shared: &Shared,
    caller: Caller,
    proof: Proof,
    request: Request<Incoming>,
) -> Result<Response<Answer>, Failure> {
    let address = request.uri().path_and_query().map_or("/", |address| address.as_str());
    let call = Call::parse(request.method().as_str(), address)?;
    // Before the body.
    call.permit(&caller)?;
    let place = shared.calls.clone().try_acquire_owned();
    let place = place.map_err(|_| Failure::new(503, "too many calls at the same time"))?;
    // A live view has no end of its own. It must not outlive the session, and not take all places.
    let live = if matches!(&call, Call::Queries(search) if search.follow) {
        let live = shared.live.clone().try_acquire_owned();
        Some(live.map_err(|_| Failure::new(503, "too many live views at the same time"))?)
    } else {
        None
    };
    let users = shared.entrance.logins.clone();
    let ending = shared.ending.subscribe();
    let goes_on = move || {
        let _held = &place;
        // Nobody waits for the end of a live view.
        users.is_valid(&proof) && !(live.is_some() && *ending.borrow())
    };
    carry_out(shared.service.clone(), caller, call, request.into_body(), goes_on).await
}

/// Only requests to this server, sent by its own pages or by no page at all. Otherwise any web page in
/// the browser of an administrator could give orders.
fn check_address<B>(names: &[String], local: SocketAddr, request: &Request<B>) -> Result<(), Failure> {
    let headers = request.headers();
    let one = |name| {
        let mut values = headers.get_all(name).iter();
        let value = values.next().and_then(|value| value.to_str().ok());
        if values.next().is_some() { None } else { value }
    };
    let refused = |what| Err(Failure::new(421, what));
    // A complete address in the first line would count more than the header.
    if request.uri().authority().is_some() {
        return refused("the address must be a path");
    }
    let Some(host) = one(header::HOST) else { return refused("exactly one header Host is needed") };
    let ip = own_name(local.ip());
    let own = names.iter().chain([&ip]).any(|name| {
        let port = host
            .len()
            .checked_sub(name.len())
            .filter(|_| host.get(..name.len()).is_some_and(|start| start.eq_ignore_ascii_case(name)));
        port.is_some_and(|_| match &host[name.len()..] {
            "" => local.port() == 443,
            port => port.strip_prefix(':') == Some(&*local.port().to_string()),
        })
    });
    if !own {
        return refused("this name is not in server.api_names");
    }
    if request.method() == hyper::Method::GET {
        // Browsers say where a request comes from. Programs do not send this header.
        return match one(HeaderName::from_static("sec-fetch-site")) {
            // The provider sends the browser back. State and cookie protect this one.
            Some("cross-site" | "same-site") if request.uri().path() == RETURN => Ok(()),
            Some("cross-site" | "same-site") if request.uri().path().starts_with("/v1/") => {
                Err(Failure::new(403, "this request comes from another page"))
            }
            _ => Ok(()),
        };
    }
    // Programs send no origin. No page can add an app password to a request without asking here first,
    // which is refused, and with one, no cookie counts.
    if !headers.contains_key(header::ORIGIN) && bearer(headers).is_some() {
        return Ok(());
    }
    match one(header::ORIGIN).and_then(|origin| origin.strip_prefix("https://")) {
        Some(origin) if origin.eq_ignore_ascii_case(host) => Ok(()),
        _ => Err(Failure::new(403, "the header Origin must name this server")),
    }
}

/// Begins a login at the provider, and says where the browser must go. The page does that itself: a
/// form would send no origin.
async fn start_provider(
    shared: &Shared,
    source: IpAddr,
    request: Request<Incoming>,
) -> Result<Response<Answer>, Failure> {
    if shared.entrance.provider.is_none() {
        return Err(Failure::new(404, "there is no single sign-on here"));
    }
    // Checked before, and exactly one.
    let host = request.headers().get(header::HOST).and_then(|host| host.to_str().ok()).unwrap_or_default();
    let redirect = format!("https://{}{RETURN}", host.to_ascii_lowercase());
    let Start { code, fresh } = body(request).await?;
    let service = shared.service.clone();
    let found = ask_provider(shared, asking(shared)?, move |provider| provider.endpoints(&service)).await?;
    let problem = "the provider of single sign-on cannot be reached; the log of control says why";
    let endpoints = found.map_err(|_| Failure::new(502, problem))?;
    let endpoint = endpoints.authorization.clone();
    let started = shared.entrance.logins.start(source, code, redirect.clone(), endpoints).map_err(refuse)?;
    let client = shared.entrance.provider.as_ref().map_or("", |provider| &provider.settings.client_id);
    let mut parameters = vec![
        ("response_type", "code"),
        ("scope", "openid"),
        ("client_id", client),
        ("redirect_uri", &redirect),
        ("state", &started.state),
        ("nonce", &started.nonce),
        ("code_challenge", &started.challenge),
        ("code_challenge_method", "S256"),
    ];
    if fresh {
        parameters.extend([("prompt", "login"), ("max_age", "0")]);
    }
    let mut response = json(&Go { url: authorization(&endpoint, &parameters) });
    add_cookie(&mut response, FLOW_COOKIE, &started.browser, 600, "Lax")?;
    Ok(response)
}

/// The browser comes back from the provider. The answer is a page and no redirect: after a redirect,
/// the browser would still count the next request as one from the provider and hold the cookie back.
async fn finish_provider(shared: &Shared, source: IpAddr, request: &Request<Incoming>) -> Response<Answer> {
    let (mut response, secret) = match finish(shared, source, request).await {
        Ok(secret) => (page(200, "You are logged in.", true), Some(secret)),
        Err(failure) => (page(failure.status, &failure.error, false), None),
    };
    // Values of our own making, which always fit into a header.
    let _ = add_cookie(&mut response, FLOW_COOKIE, "", 0, "Lax");
    if let Some(secret) = secret {
        let _ = set_cookie(&mut response, &secret, 12 * 3600);
    }
    response
}

async fn finish(shared: &Shared, source: IpAddr, request: &Request<Incoming>) -> Result<String, Failure> {
    let refused = || Failure::new(403, "This login was not begun in this browser, or it took too long. Begin again.");
    let provider = shared.entrance.provider.as_ref().ok_or_else(refused)?;
    let query = request.uri().query().unwrap_or_default();
    let (code, state) = returned(query, &provider.settings.issuer).ok_or_else(refused)?;
    let browser = cookie(request.headers(), FLOW_COOKIE).ok_or_else(refused)?;
    let place = asking(shared)?;
    let logins = shared.entrance.logins.clone();
    // From here on, this answer of the provider is used up.
    let returned = logins.returned(&browser, &state, code.unwrap_or_default()).ok_or_else(refused)?;
    if returned.exchange.code.is_empty() {
        return Err(Failure::new(403, "The provider has refused the login."));
    }
    let service = shared.service.clone();
    let exchange = returned.exchange.clone();
    let identity = move |provider: &Provider| identify(&service, &provider.settings, &provider.resolvers, exchange);
    let identity = ask_provider(shared, place, identity).await?.map_err(|problem| {
        eprintln!("pacod-gate control: single sign-on: {problem}");
        Failure::new(403, "The provider has not confirmed the login. The log of control says why.")
    })?;
    logins.enter(source, &provider.settings, &returned, identity).map_err(refuse)
}

/// Code and state from the address with which the browser comes back. A provider that refuses sends no
/// code. Unknown parameters are allowed, but none twice.
fn returned(query: &str, issuer: &str) -> Option<(Option<String>, String)> {
    if query.len() > MAX_RETURN {
        return None;
    }
    let (mut code, mut state, mut from) = (None, None, None);
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let place = match name {
            "code" => &mut code,
            "state" => &mut state,
            "iss" => &mut from,
            _ => continue,
        };
        if place.replace(decode(value)?).is_some() {
            return None;
        }
    }
    // RFC 9207: some providers say who they are.
    if from.is_some_and(|from| from != issuer) {
        return None;
    }
    Some((code, state?))
}

fn asking(shared: &Shared) -> Result<OwnedSemaphorePermit, Failure> {
    let place = shared.asking.clone().try_acquire_owned();
    place.map_err(|_| Failure::new(503, "too many logins at the provider at the same time"))
}

/// Asks the provider on another thread. These places are not those for passwords, so that people can
/// always log in without the provider.
async fn ask_provider<T: Send + 'static>(
    shared: &Shared,
    place: OwnedSemaphorePermit,
    work: impl FnOnce(&Provider) -> Result<T, String> + Send + 'static,
) -> Result<Result<T, String>, Failure> {
    let entrance = shared.entrance.clone();
    let running = tokio::task::spawn_blocking(move || {
        let _place = place;
        entrance.provider.as_ref().map(work)
    });
    match running.await {
        Ok(Some(result)) => Ok(result),
        _ => Err(Failure::new(500, "this call has failed because of an error in the program")),
    }
}

/// A page for people. With `go_on`, it leads to the start page.
fn page(status: u16, text: &str, go_on: bool) -> Response<Answer> {
    let text = text.replace('&', "&amp;").replace('<', "&lt;");
    let next = if go_on { "<meta http-equiv=\"refresh\" content=\"0;url=/\">" } else { "" };
    let page = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">{next}<title>pacod-gate</title><link rel=\"icon\" href=\"/icon.svg\"><p>{text}</p><p><a href=\"/\">Go on</a></p></html>"
    );
    let mut response = respond(status, "text/html; charset=utf-8", Answer::new(page.into_bytes()));
    // Without the icon, browsers look for another one and complain that they may not.
    let policy = HeaderValue::from_static("default-src 'none'; img-src 'self'; frame-ancestors 'none'");
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, policy);
    response
}

fn cookie(headers: &HeaderMap, wanted: &str) -> Option<String> {
    let values = headers.get_all(header::COOKIE).iter().filter_map(|value| value.to_str().ok());
    let mut found = values
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().strip_prefix(wanted)?.strip_prefix('=').map(String::from));
    // Two of them can only be an attack.
    found.next().filter(|_| found.next().is_none())
}

async fn body<T: serde::de::DeserializeOwned>(request: Request<Incoming>) -> Result<T, Failure> {
    let content = timeout(PATIENCE, collect(request.into_body(), MAX_LOGIN)).await;
    let content = content.map_err(|_| Failure::new(408, "the request did not arrive completely"))??;
    // Without details, which could quote a password.
    serde_json::from_slice(&content).map_err(|_| Failure::new(400, "the content of the request is wrong"))
}

/// Calculates a password on another thread. It has places of its own, so that no call keeps people from
/// logging in.
async fn slow(
    shared: &Shared,
    work: impl FnOnce(&Logins) -> Result<String, Refused> + Send + 'static,
) -> Result<String, Failure> {
    let place = shared.entering.clone().try_acquire_owned();
    let place = place.map_err(|_| Failure::new(503, "too many logins at the same time"))?;
    let logins = shared.entrance.logins.clone();
    let running = tokio::task::spawn_blocking(move || {
        let _place = place;
        work(&logins)
    });
    match running.await {
        Ok(result) => result.map_err(refuse),
        _ => Err(Failure::new(500, "this call has failed because of an error in the program")),
    }
}

fn refuse(refused: Refused) -> Failure {
    match refused {
        Refused::Wrong => Failure::new(401, "this is wrong"),
        Refused::Wait(wait) => {
            Failure { wait: Some(wait), ..Failure::new(429, format!("too many attempts; wait {wait} seconds")) }
        }
        Refused::Because(what) => Failure::new(422, what),
    }
}

fn enter(logins: &Logins, secret: &str) -> Result<Response<Answer>, Failure> {
    let Some(Caller::User { name, role, .. }) = logins.session(secret, true) else {
        return Err(Failure::new(401, "a login is needed"));
    };
    let mut response = json(&Me { user: &name, role });
    // The server ends it earlier if nobody uses it.
    set_cookie(&mut response, secret, 12 * 3600)?;
    Ok(response)
}

fn set_cookie(response: &mut Response<Answer>, secret: &str, seconds: u32) -> Result<(), Failure> {
    add_cookie(response, COOKIE, secret, seconds, "Strict")
}

fn add_cookie(
    response: &mut Response<Answer>,
    name: &str,
    secret: &str,
    seconds: u32,
    same_site: &str,
) -> Result<(), Failure> {
    let cookie = format!("{name}={secret}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite={same_site}");
    let mut cookie = HeaderValue::from_str(&cookie).map_err(|error| Failure::new(500, error))?;
    cookie.set_sensitive(true);
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(())
}

fn json(value: &impl Serialize) -> Response<Answer> {
    respond(200, "application/json", Answer::new(serde_json::to_vec(value).unwrap_or_default()))
}

/// Anything as headers and as the bodies that strangers can send. Returns whether the request would be
/// answered.
#[cfg(fuzzing)]
pub fn fuzz_web(host: &str, origin: &str, cookies: &str, content: &str) -> bool {
    let _ = (serde_json::from_str::<Start>(content), returned(content, "https://a"));
    let _ = (serde_json::from_str::<Login>(content), serde_json::from_str::<Setup>(content));
    let request = Request::post("/v1/session").header(header::HOST, host).header(header::ORIGIN, origin);
    let Ok(request) = request.header(header::COOKIE, cookies).body(()) else { return false };
    if let Some(secret) = cookie(request.headers(), COOKIE) {
        assert!(cookies.contains(&secret));
    }
    // With the same text as an app password, and without an origin.
    let program = Request::post("/v1/pause").header(header::HOST, "gate.test").header(header::AUTHORIZATION, cookies);
    if let Ok(program) = program.body(()) {
        let good = check_address(&["gate.test".into()], ([192, 0, 2, 1], 443).into(), &program).is_ok();
        assert_eq!(good, bearer(program.headers()).is_some());
    }
    check_address(&["gate.test".into()], ([192, 0, 2, 1], 443).into(), &request).is_ok()
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    /// Runs with a server and the address of its listener.
    fn run(work: impl AsyncFnOnce(TcpListener, SocketAddr)) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        runtime.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("a socket");
            let address = listener.local_addr().expect("an address");
            work(listener, address).await;
        });
    }

    #[test]
    fn a_client_that_takes_nothing_is_cut_off() {
        run(async |listener, address| {
            let silent = TcpStream::connect(address).await.expect("connected");
            let (stream, _) = listener.accept().await.expect("accepted");
            let mut stream = Patient { stream, longest: Duration::from_millis(300), waiting: None };
            let endless = async {
                loop {
                    if let Err(error) = stream.write_all(&[0; 10_000]).await {
                        return error.kind();
                    }
                }
            };
            let ended = timeout(Duration::from_secs(20), endless).await.expect("an end");
            assert_eq!(ended, io::ErrorKind::TimedOut);
            drop(silent);
        });
    }

    #[test]
    fn one_ipv6_network_has_the_places_of_one_address() {
        let place = std::env::temp_dir().join(format!("pacod-gate-places-{}", std::process::id()));
        std::fs::create_dir_all(place.join("control")).expect("a directory");
        let wanted = Wanted { addresses: vec![([127, 0, 0, 1], 0).into()], names: Vec::new(), ..Wanted::default() };
        let service = Arc::new(Service::new(crate::Store::new(&place), "/none".into()));
        let (entrance, _listeners) = service.open(&wanted, &mut None).expect("open");
        let count = || Arc::new(Semaphore::new(1));
        let (calls, live, entering, asking, connections) = (count(), count(), count(), count(), count());
        let ending = watch::Sender::new(false);
        let shared = Arc::new(Shared {
            entrance,
            service,
            calls,
            live,
            entering,
            asking,
            connections,
            ending,
            from: Mutex::default(),
        });
        let address = |network: u16, device: u16| IpAddr::from([0x2001, 0xdb8, 0, network, 0, 0, 0, device]);
        let held: Vec<_> = (0..EACH).map(|device| Place::new(&shared, address(1, device as u16))).collect();
        assert!(held.iter().all(Option::is_some));
        assert!(Place::new(&shared, address(1, 99)).is_none());
        assert!(Place::new(&shared, address(2, 1)).is_some());
        drop(held);
        assert!(Place::new(&shared, address(1, 99)).is_some());
        assert!(shared.from.lock().expect("no panic").is_empty());
        let _ = std::fs::remove_dir_all(place);
    }
}
