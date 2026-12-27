//! One shared connection to an encrypted server, which is opened again when it is lost.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::endpoint::{Endpoint, Transport};
use crate::tls::{self, Roots};
use crate::{doh, doq, dot};

/// How long a new connection may take. Longer than one query waits: the next one can use it.
const CONNECT: Duration = Duration::from_secs(4);
/// After a failed attempt, others who ask get the same error for this long.
const REST: Duration = Duration::from_millis(250);
/// A connection that was not used for this long is not used again. Routers forget such connections
/// without a word.
const IDLE: Duration = Duration::from_secs(30);
/// If nothing at all arrives for this long after a query, the connection counts as lost.
const SILENCE: Duration = Duration::from_secs(1);

/// Why a server gave no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// No connection.
    Unreachable(String),
    /// The certificate or the encryption is not as it must be. Perhaps somebody listens.
    Encryption(String),
    /// The connection ended before the answer.
    Lost,
    /// No answer in time.
    Silent,
    /// An answer that is of no use.
    Useless(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Unreachable(error) => write!(f, "no connection: {error}"),
            Failure::Encryption(error) => write!(f, "no safe connection: {error}"),
            Failure::Lost => f.write_str("the connection is lost again and again"),
            Failure::Silent => f.write_str("no answer in time"),
            Failure::Useless(error) => f.write_str(error),
        }
    }
}

#[derive(Clone)]
enum Connection {
    Tls(dot::Connection),
    Https(doh::Connection),
    Quic(doq::Connection),
}

impl Connection {
    /// `message` starts with its length, as DNS over TLS needs it.
    async fn exchange(&self, message: &[u8]) -> Result<Vec<u8>, Failure> {
        match self {
            Connection::Tls(connection) => connection.exchange(message).await,
            Connection::Https(connection) => connection.exchange(&message[2..]).await,
            Connection::Quic(connection) => connection.exchange(message).await,
        }
    }
}

type Opened = Result<Connection, (Failure, Instant)>;

/// A connection, or the attempt to open it.
#[derive(Clone)]
struct Slot {
    number: u64,
    used: Instant,
    /// Answers so far.
    heard: Arc<AtomicU64>,
    opened: watch::Receiver<Option<Opened>>,
}

/// What differs between the transports.
#[derive(Clone)]
enum Way {
    Tls,
    /// With the address of the service.
    Https(http::Uri),
    Quic,
}

/// The way to one encrypted server.
pub(crate) struct Link {
    address: SocketAddr,
    name: ServerName<'static>,
    way: Way,
    tls: Arc<ClientConfig>,
    slot: Mutex<Option<Slot>>,
}

impl Link {
    /// `None` for a server without encryption. With `undated`, certificates are checked by
    /// [`tls::undated`]. An error is a text for administrators.
    pub(crate) fn new(endpoint: &Endpoint, system: Option<&Roots>, undated: bool) -> Result<Option<Link>, String> {
        let (identity, way) = match &endpoint.transport {
            Transport::Plain => return Ok(None),
            Transport::Tls(identity) => (identity, Way::Tls),
            Transport::Https(identity, path) => {
                (identity, Way::Https(doh::uri(&identity.name, endpoint.address, path)?))
            }
            Transport::Quic(identity) => (identity, Way::Quic),
        };
        let roots = match &identity.ca {
            Some(ca) => tls::authorities(ca.as_bytes())?,
            None => system.cloned().ok_or("the system has no file with certificate authorities")?,
        };
        let protocols: &[&[u8]] = match way {
            Way::Tls => &[],
            Way::Https(_) => &[doh::PROTOCOL],
            Way::Quic => &[doq::PROTOCOL],
        };
        Ok(Some(Link {
            address: endpoint.address,
            name: identity.name.clone(),
            way,
            tls: if undated { tls::undated(roots, protocols)? } else { tls::client(roots, protocols)? },
            slot: Mutex::new(None),
        }))
    }

    /// Sends a query, which starts with its length, and waits for the answer. If the connection turns
    /// out to be lost, the query is sent once more over a new one.
    pub(crate) async fn exchange(&self, message: &[u8]) -> Result<Vec<u8>, Failure> {
        for last in [false, true] {
            let mut slot = self.slot();
            // A connection that was opened just now is alive, so silence means that the server thinks.
            let known = slot.opened.borrow().is_some();
            // An error of the channel: the thread that opened the connection has ended.
            let opened = slot.opened.wait_for(Option::is_some).await.ok().and_then(|opened| opened.clone());
            let connection = match opened {
                Some(Ok(connection)) => connection,
                Some(Err((failure, _))) => return Err(failure),
                None => {
                    self.forget(slot.number);
                    continue;
                }
            };
            match slot.exchange(&connection, message, known && !last).await {
                Err(Failure::Lost) => self.forget(slot.number),
                result => return result,
            }
        }
        Err(Failure::Lost)
    }

    /// The connection in use, or a new one.
    fn slot(&self) -> Slot {
        let now = Instant::now();
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = &mut *slot {
            let usable = match &*slot.opened.borrow() {
                None => slot.opened.has_changed().is_ok(),
                Some(Ok(_)) => now.duration_since(slot.used) < IDLE,
                Some(Err((_, when))) => now.duration_since(*when) < REST,
            };
            if usable {
                slot.used = now;
                return slot.clone();
            }
        }
        let (sender, opened) = watch::channel(None);
        let number = slot.as_ref().map_or(0, |slot| slot.number + 1);
        let new = Slot { number, used: now, heard: Arc::default(), opened };
        *slot = Some(new.clone());
        let (address, name, way, tls) = (self.address, self.name.clone(), self.way.clone(), self.tls.clone());
        // In a task of its own: whoever asked may give up earlier, and others wait for it too.
        tokio::spawn(async move {
            let opened = timeout(CONNECT, open(address, name, way, tls)).await;
            let opened = opened.unwrap_or_else(|_| Err(Failure::Unreachable("no reply within 4 seconds".into())));
            sender.send_replace(Some(opened.map_err(|failure| (failure, Instant::now()))));
        });
        new
    }

    /// The next query opens a new connection, unless somebody else has done so already.
    fn forget(&self, number: u64) {
        let mut slot = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = slot.as_mut().filter(|slot| slot.number == number) {
            // A closed channel without a value counts as unusable.
            slot.opened = watch::channel(None).1;
        }
    }
}

impl Slot {
    async fn exchange(&self, connection: &Connection, message: &[u8], suspicious: bool) -> Result<Vec<u8>, Failure> {
        let mut answer = pin!(connection.exchange(message));
        let mut heard = self.heard.load(Ordering::Relaxed);
        let answer = loop {
            if !suspicious {
                break answer.await;
            }
            if let Ok(answer) = timeout(SILENCE, &mut answer).await {
                break answer;
            }
            // Other answers arrive: this name only takes longer.
            let now = self.heard.load(Ordering::Relaxed);
            if now == heard {
                break Err(Failure::Lost);
            }
            heard = now;
        };
        self.heard.fetch_add(u64::from(answer.is_ok()), Ordering::Relaxed);
        answer
    }
}

async fn open(
    address: SocketAddr,
    name: ServerName<'static>,
    way: Way,
    tls: Arc<ClientConfig>,
) -> Result<Connection, Failure> {
    if matches!(way, Way::Quic) {
        return Ok(Connection::Quic(doq::Connection::open(address, &name, tls).await?));
    }
    let unreachable = |error: io::Error| Failure::Unreachable(error.to_string());
    let stream = TcpStream::connect(address).await.map_err(unreachable)?;
    stream.set_nodelay(true).map_err(unreachable)?;
    let stream = TlsConnector::from(tls).connect(name, stream).await.map_err(handshake)?;
    Ok(match way {
        Way::Https(uri) => Connection::Https(doh::Connection::new(stream, uri).await?),
        _ => Connection::Tls(dot::Connection::new(stream)),
    })
}

fn handshake(error: io::Error) -> Failure {
    let tls = error.get_ref().and_then(|error| error.downcast_ref::<rustls::Error>());
    match tls {
        Some(rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)) => doh::missing(),
        Some(error) => Failure::Encryption(error.to_string()),
        None => Failure::Unreachable(error.to_string()),
    }
}

/// A connection after the handshake.
pub(crate) type Stream = TlsStream<TcpStream>;
