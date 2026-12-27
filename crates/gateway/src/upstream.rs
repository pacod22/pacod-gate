//! Connections to the real servers.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, Version};
use pacod_gate_control::io::{Io, Timer};
use pacod_gate_policy::is_public;
use pacod_gate_resolver::tls::{self, Roots};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::spawn_local;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::plan::Target;
use crate::request::for_server;
use crate::revocation::{Lists, State};
use crate::server::{Local, address};

/// How long one address may take for the connection and TLS.
const CONNECT: Duration = Duration::from_secs(5);
/// Most addresses that are tried.
const ADDRESSES: usize = 4;
/// Longest pause until an answer starts. Some pages wait for news in this way.
const ANSWER: Duration = Duration::from_secs(300);
/// Largest head of an answer.
const HEAD: usize = 64 << 10;
/// What a server may send ahead for one answer, and for all answers of a connection.
const WINDOWS: (u32, u32) = (256 << 10, 1 << 20);
/// Connections without a request that are kept for one server.
const KEPT: usize = 8;

/// Opens connections and checks the certificates.
pub(crate) struct Upstream {
    /// For HTTP/2 or HTTP/1.1, and for HTTP/1.1 only.
    any: TlsConnector,
    one: TlsConnector,
    lists: Lists,
    /// Connections to servers whose authority could not be asked.
    pub(crate) unasked: Cell<u64>,
}

/// The connections of one client.
#[derive(Default)]
pub(crate) struct Outgoing(RefCell<HashMap<Target, Rc<Server>>>);

/// Those to one server.
#[derive(Default)]
struct Server {
    two: RefCell<Option<http2::SendRequest<Incoming>>>,
    idle: RefCell<Vec<http1::SendRequest<Incoming>>>,
    /// Only one at a time asks for a new connection: with HTTP/2, the others can use it too.
    opening: Mutex<()>,
}

enum Connection {
    One(http1::SendRequest<Incoming>),
    Two(http2::SendRequest<Incoming>),
}

impl Server {
    /// A connection that is there already.
    fn known(&self) -> Option<Connection> {
        let mut two = self.two.borrow_mut();
        if two.as_ref().is_some_and(|two| two.is_closed()) {
            *two = None;
        }
        if let Some(two) = &*two {
            return Some(Connection::Two(two.clone()));
        }
        let mut idle = self.idle.borrow_mut();
        std::iter::from_fn(|| idle.pop()).find(|one| one.is_ready()).map(Connection::One)
    }

    /// Keeps it for the next request, as soon as the answer is complete.
    fn keep(self: &Rc<Self>, mut one: http1::SendRequest<Incoming>) {
        let server = Rc::downgrade(self);
        spawn_local(async move {
            if one.ready().await.is_ok()
                && let Some(server) = server.upgrade()
                && server.idle.borrow().len() < KEPT
            {
                server.idle.borrow_mut().push(one);
            }
        });
    }
}

impl Upstream {
    pub(crate) fn new(roots: Roots) -> Result<Upstream, String> {
        let connector = |config: Arc<ClientConfig>| TlsConnector::from(config);
        Ok(Upstream {
            any: connector(tls::client(roots.clone(), &[b"h2", b"http/1.1"])?),
            one: connector(tls::client(roots.clone(), &[b"http/1.1"])?),
            lists: Lists::new(roots),
            unasked: Cell::default(),
        })
    }

    /// Sends a request and waits for the head of the answer. `resolve` finds the addresses of the server
    /// when a new connection is needed. An error is a text for the user.
    pub(crate) async fn send(
        &self,
        outgoing: &Outgoing,
        target: &Target,
        mut request: Request<Incoming>,
        without_login: bool,
        wants_websocket: bool,
        resolve: impl AsyncFn(&str, bool) -> Result<Vec<IpAddr>, String>,
    ) -> Result<Response<Incoming>, String> {
        let server = outgoing.0.borrow_mut().entry(target.clone()).or_default().clone();
        let headers = request.headers().clone();
        let mut is_first = true;
        loop {
            let known = if is_first && !wants_websocket { server.known() } else { None };
            let is_known = known.is_some();
            let connection = match known {
                Some(connection) => connection,
                None if wants_websocket => Connection::One(self.open_one(target, &resolve).await?),
                None => self.open(&server, target, &resolve).await?,
            };
            let is_two = matches!(connection, Connection::Two(_));
            // Every time from the beginning: the second connection can speak the other version.
            *request.headers_mut() = headers.clone();
            for_server(request.headers_mut(), &named(target), is_two, without_login);
            if wants_websocket {
                // Nothing else that the client has named there.
                request.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                request.headers_mut().insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            }
            *request.uri_mut() =
                address(request.uri(), &target.host, target.port, is_two).ok_or("the address is not complete")?;
            *request.version_mut() = if is_two { Version::HTTP_2 } else { Version::HTTP_11 };
            let sent = async {
                match connection {
                    Connection::Two(mut two) => two.try_send_request(request).await,
                    Connection::One(mut one) => {
                        let sent = one.try_send_request(request).await;
                        if sent.is_ok() && !wants_websocket {
                            server.keep(one);
                        }
                        sent
                    }
                }
            };
            let sent = timeout(ANSWER, sent).await.map_err(|_| "The server does not answer.")?;
            match sent {
                Ok(response) => return Ok(response),
                // The server has closed the connection meanwhile, and nothing was sent.
                Err(mut error) => match error.take_message().filter(|_| is_known) {
                    Some(same) => (request, is_first) = (same, false),
                    None => return Err(format!("The server has not answered: {}.", error.into_error())),
                },
            }
        }
    }

    async fn open(
        &self,
        server: &Rc<Server>,
        target: &Target,
        resolve: &impl AsyncFn(&str, bool) -> Result<Vec<IpAddr>, String>,
    ) -> Result<Connection, String> {
        let _opening = server.opening.lock().await;
        // Somebody else may have opened one for HTTP/2 while this request was waiting.
        let two = server.two.borrow().clone().filter(|two| !two.is_closed());
        if let Some(two) = two {
            return Ok(Connection::Two(two));
        }
        let stream = self.connect(&self.any, target, resolve).await?;
        if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
            return one(stream).await.map(Connection::One);
        }
        let mut client = http2::Builder::new(Local);
        client
            .timer(Timer)
            .initial_stream_window_size(WINDOWS.0)
            .initial_connection_window_size(WINDOWS.1)
            .max_header_list_size(HEAD as u32)
            .max_send_buf_size(64 << 10);
        let (two, connection) = client.handshake(Io::new(stream)).await.map_err(|error| error.to_string())?;
        spawn_local(connection);
        server.two.replace(Some(two.clone()));
        Ok(Connection::Two(two))
    }

    /// A connection to the right server, as far as its authority knows.
    async fn connect(
        &self,
        tls: &TlsConnector,
        target: &Target,
        resolve: &impl AsyncFn(&str, bool) -> Result<Vec<IpAddr>, String>,
    ) -> Result<TlsStream<TcpStream>, String> {
        let stream = connect(tls, target, resolve(&target.host, target.open).await?).await?;
        let chain = stream.get_ref().1.peer_certificates().unwrap_or_default();
        let name = ServerName::try_from(target.host.clone()).map_err(|error| error.to_string())?;
        let place = async |host: &str| {
            let mut all = resolve(host, true).await.unwrap_or_default();
            all.retain(|address| is_allowed(*address, target));
            all
        };
        match self.lists.state(chain, &name, &place).await {
            State::Good => {}
            // Like browsers. Otherwise a failure of an authority would close all these hosts.
            State::Unknown => self.unasked.set(self.unasked.get() + 1),
            State::Revoked => return Err("Its authority has revoked the certificate.".into()),
        }
        Ok(stream)
    }

    /// A connection for this request only.
    async fn open_one(
        &self,
        target: &Target,
        resolve: &impl AsyncFn(&str, bool) -> Result<Vec<IpAddr>, String>,
    ) -> Result<http1::SendRequest<Incoming>, String> {
        one(self.connect(&self.one, target, resolve).await?).await
    }
}

async fn one(stream: TlsStream<TcpStream>) -> Result<http1::SendRequest<Incoming>, String> {
    let mut client = http1::Builder::new();
    client.max_buf_size(HEAD);
    let (one, connection) = client.handshake(Io::new(stream)).await.map_err(|error| error.to_string())?;
    spawn_local(connection.with_upgrades());
    Ok(one)
}

/// Host and port as in a request.
fn named(target: &Target) -> String {
    if target.port == 443 { target.host.clone() } else { format!("{}:{}", target.host, target.port) }
}

/// Tries one address after the other. The certificate is always checked.
async fn connect(tls: &TlsConnector, target: &Target, all: Vec<IpAddr>) -> Result<TlsStream<TcpStream>, String> {
    // Checked here and not by name, so that no answer of a DNS server leads into the own network.
    let allowed: Vec<IpAddr> = all.iter().copied().filter(|address| is_allowed(*address, target)).collect();
    if allowed.is_empty() {
        return Err(if all.is_empty() {
            "The host has no address.".into()
        } else {
            "The host is in a private network, and no rule allows that.".to_string()
        });
    }
    let name = ServerName::try_from(target.host.clone()).map_err(|error| error.to_string())?;
    let mut last = String::new();
    for address in allowed.into_iter().take(ADDRESSES) {
        let open = async {
            let stream = TcpStream::connect((address, target.port)).await?;
            stream.set_nodelay(true)?;
            tls.connect(name.clone(), stream).await
        };
        match timeout(CONNECT, open).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last = error.to_string(),
            Err(_) => last = "no answer within 5 seconds".into(),
        }
    }
    Err(format!("The connection failed: {last}."))
}

/// Private addresses only if a rule permits them for this server.
fn is_allowed(address: IpAddr, target: &Target) -> bool {
    is_public(address) || target.private && !is_special(address)
}

/// Never the address of a server, also not in the own network.
fn is_special(address: IpAddr) -> bool {
    address.is_unspecified() || address.is_multicast()
}
