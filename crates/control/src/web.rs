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
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response};
use pacod_gate_resolver::certificate::{CERTIFICATE, Certificate, KEY};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{Sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::answers::Failure;
use crate::api::{Answer, Timer, carry_out, collect, failed, respond};
use crate::call::Call;
use crate::io::Io;
use crate::login::{Caller, Logins, Refused, Role, network};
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
/// How often the configuration is looked at, and how long to wait after a problem.
const LOOK: Duration = Duration::from_secs(1);
const AGAIN: Duration = Duration::from_secs(5);
/// How long a client may take for the start of a connection, and for each request.
const PATIENCE: Duration = Duration::from_secs(10);
/// Longest body with a password.
const MAX_LOGIN: usize = 4096;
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
        let wanted = Wanted { addresses: config.server.api, names: config.server.api_names };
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
            None => logins.insert(Arc::new(Logins::open(&self.store().root().join("control"))?)).clone(),
        };
        let listen = |address: &SocketAddr| {
            let listener = pacod_gate_sys::socket::listen(*address);
            let listener = listener.and_then(|listener| Ok((listener.local_addr()?, listener)));
            listener.map_err(|error| format!("{address}: {error}"))
        };
        let open: Vec<_> = wanted.addresses.iter().map(listen).collect::<Result<_, _>>()?;
        let (addresses, listeners) = open.into_iter().unzip();
        Ok((Arc::new(Entrance { names: wanted.names.clone(), addresses, certificate, logins }), listeners))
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
    let threads = CALLS + LOGINS + 2;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(threads).build()?;
    let places = |count| Arc::new(Semaphore::new(count));
    let shared = Arc::new(Shared {
        entrance: entrance.clone(),
        service: service.clone(),
        calls: places(CALLS),
        live: places(LIVE),
        entering: places(LOGINS),
        from: Mutex::default(),
    });
    let result = runtime.block_on(async {
        let accept = accept(listeners, tls, shared);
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
        tokio::select! {
            result = accept => result.map(|never| match never {}),
            result = watch => result,
        }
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
    let places = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let place = places.clone().acquire_owned().await.map_err(io::Error::other)?;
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
        let (shared, tls) = (shared.clone(), tls.clone());
        tokio::spawn(async move {
            let _places = (place, own);
            let Ok(Ok(stream)) = timeout(PATIENCE, tls.accept(stream)).await else { return };
            let answer = service_fn(move |request| {
                let shared = shared.clone();
                async move { Ok::<_, Infallible>(answer(&shared, source, local, request).await) }
            });
            // Errors concern only this client, and it notices them itself.
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(Timer)
                .header_read_timeout(PATIENCE)
                .max_buf_size(16 << 10)
                .serve_connection(Io::new(stream), answer)
                .await;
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
    let cookie = cookie(request.headers());
    let path = request.uri().path().to_string();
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
        _ => {}
    }
    let secret = cookie.ok_or_else(|| Failure::new(401, "a login is needed"))?;
    let caller = logins.session(&secret).ok_or_else(|| Failure::new(401, "a login is needed"))?;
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
        (_, "/v1/session" | "/v1/setup") => return Err(Failure::new(405, "this address has another method")),
        _ => {}
    }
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
    let users = logins.clone();
    let goes_on = move || {
        let _held = (&place, &live);
        users.is_valid(&secret)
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
            Some("cross-site" | "same-site") if request.uri().path().starts_with("/v1/") => {
                Err(Failure::new(403, "this request comes from another page"))
            }
            _ => Ok(()),
        };
    }
    match one(header::ORIGIN).and_then(|origin| origin.strip_prefix("https://")) {
        Some(origin) if origin.eq_ignore_ascii_case(host) => Ok(()),
        _ => Err(Failure::new(403, "the header Origin must name this server")),
    }
}

fn cookie(headers: &HeaderMap) -> Option<String> {
    let values = headers.get_all(header::COOKIE).iter().filter_map(|value| value.to_str().ok());
    let mut found = values
        .flat_map(|value| value.split(';'))
        .filter_map(|part| part.trim().strip_prefix(COOKIE)?.strip_prefix('=').map(String::from));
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
    let Some(Caller::User { name, role, .. }) = logins.session(secret) else {
        return Err(Failure::new(401, "a login is needed"));
    };
    let mut response = json(&Me { user: &name, role });
    // The server ends it earlier if nobody uses it.
    set_cookie(&mut response, secret, 12 * 3600)?;
    Ok(response)
}

fn set_cookie(response: &mut Response<Answer>, secret: &str, seconds: u32) -> Result<(), Failure> {
    let cookie = format!("{COOKIE}={secret}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Strict");
    let mut cookie = HeaderValue::from_str(&cookie).map_err(|error| Failure::new(500, error))?;
    cookie.set_sensitive(true);
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(())
}

fn json(value: &impl Serialize) -> Response<Answer> {
    respond(200, "application/json", Answer::new(serde_json::to_vec(value).unwrap_or_default()))
}

/// Anything as headers and as the bodies that strangers can send. Returns whether the request would be
/// answered.
#[cfg(fuzzing)]
pub fn fuzz_web(host: &str, origin: &str, cookies: &str, content: &str) -> bool {
    let _ = (serde_json::from_str::<Login>(content), serde_json::from_str::<Setup>(content));
    let request = Request::post("/v1/session").header(header::HOST, host).header(header::ORIGIN, origin);
    let Ok(request) = request.header(header::COOKIE, cookies).body(()) else { return false };
    if let Some(secret) = cookie(request.headers()) {
        assert!(cookies.contains(&secret));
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
        let wanted = Wanted { addresses: vec![([127, 0, 0, 1], 0).into()], names: Vec::new() };
        let service = Arc::new(Service::new(crate::Store::new(&place), "/none".into()));
        let (entrance, _listeners) = service.open(&wanted, &mut None).expect("open");
        let count = || Arc::new(Semaphore::new(1));
        let (calls, live, entering) = (count(), count(), count());
        let shared = Arc::new(Shared { entrance, service, calls, live, entering, from: Mutex::default() });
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
