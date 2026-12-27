//! Queries to other DNS servers.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use pacod_gate_wire::{Builder, Error, HEADER, Header, MAX_NAME, Name, Question, Rebuilt, Records, qtype, rebuild};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout, timeout_at};

use crate::endpoint::Endpoint;
use crate::link::{Failure, Link};
use crate::random::Random;
use crate::tls::Roots;

/// Largest answer that is asked for over UDP, so that it does not arrive in fragments.
const UDP_SIZE: u16 = 1232;
/// The same for encrypted servers, which have no such limit.
const STREAM_SIZE: u16 = 4096;
/// How long one server may take before the next one is asked.
const ATTEMPT: Duration = Duration::from_millis(1500);
/// The same for encrypted servers: a lost connection has to be noticed and opened again.
const ENCRYPTED: Duration = Duration::from_millis(2500);
/// How long all attempts together may take.
const TOTAL: Duration = Duration::from_secs(5);
/// After this many failures in a row, a server is asked last ...
const FAILURES: u32 = 3;
/// ... for this many seconds.
const PAUSE: u32 = 10;
const COOKIE: u16 = 10;
const PADDING: u16 = 12;
/// Encrypted queries are filled up to a multiple of this, so that their length says little about the
/// name (RFC 8467).
const BLOCK: usize = 128;
/// The length in front, and the longest name filled up.
const LONGEST: usize = 2 + 3 * BLOCK;
const _: () = assert!(HEADER + MAX_NAME + 4 + 23 <= 3 * BLOCK);
/// Messages that do not fit the query, after which UDP is given up: somebody is guessing.
const FOREIGN: u32 = 8;

/// What is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ask {
    /// The name.
    pub name: Name,
    /// The type.
    pub qtype: u16,
    /// Ask for DNSSEC records.
    pub dnssec_ok: bool,
    /// Ask the server not to check DNSSEC.
    pub checking_disabled: bool,
    /// Who is asked: 0 for the upstream servers, otherwise a number from
    /// [`Forwarder::source`](crate::forward::Forwarder::source).
    pub source: u16,
}

/// An answer, written anew by this program.
#[derive(Clone, Debug)]
pub struct Reply {
    /// The message.
    pub message: Box<[u8]>,
    /// What it says.
    pub info: Rebuilt,
}

struct Server {
    endpoint: Endpoint,
    /// For encrypted servers.
    link: Option<Link>,
    /// The same without regard to the time; see [`Upstream::ask_undated`]. Made when it is needed.
    undated: OnceLock<Option<Link>>,
    failures: AtomicU32,
    /// Second until which the server is asked last.
    paused_until: AtomicU32,
    /// The last problem, and whether it is over.
    trouble: Mutex<Option<(Trouble, bool)>>,
}

/// A problem with a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trouble {
    /// What is wrong.
    pub reason: String,
    /// Since when.
    pub since: Instant,
}

/// How a server is doing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    /// Its address.
    pub server: String,
    /// Whether it works, as far as anybody knows.
    pub works: bool,
    /// The last problem, also if it is over.
    pub trouble: Option<Trouble>,
}

impl Server {
    fn new(endpoint: Endpoint, link: Option<Link>) -> Server {
        Server {
            endpoint,
            link,
            undated: OnceLock::new(),
            failures: AtomicU32::new(0),
            paused_until: AtomicU32::new(0),
            trouble: Mutex::default(),
        }
    }

    fn succeeded(&self) {
        // Only the first success after a failure has something to do.
        if self.failures.load(Ordering::Relaxed) != 0 && self.failures.swap(0, Ordering::Relaxed) != 0 {
            self.paused_until.store(0, Ordering::Relaxed);
            if let Some((_, over)) = &mut *self.trouble.lock().unwrap_or_else(PoisonError::into_inner) {
                *over = true;
            }
        }
    }

    fn failed(&self, failure: &Failure, now: u32) {
        // No second try can make a wrong certificate right.
        let clear = matches!(failure, Failure::Encryption(_));
        let failures = self.failures.fetch_add(if clear { FAILURES } else { 1 }, Ordering::Relaxed);
        if !clear && failures.saturating_add(1) < FAILURES {
            return;
        }
        self.paused_until.store(now + PAUSE, Ordering::Relaxed);
        let mut trouble = self.trouble.lock().unwrap_or_else(PoisonError::into_inner);
        let reason = failure.to_string();
        match &mut *trouble {
            Some((trouble, false)) => trouble.reason = reason,
            other => *other = Some((Trouble { reason, since: Instant::now() }, false)),
        }
    }
}

/// Why such servers cannot be used together.
pub const MIXED: &str = "servers with and without encryption cannot be used together";

/// The servers, in order of preference.
pub struct Upstream {
    servers: Box<[Server]>,
    roots: Option<Roots>,
    random: Random,
    start: Instant,
}

impl Upstream {
    /// Uses these servers. `roots` are the certificate authorities of the system. An error is a text
    /// for administrators.
    ///
    /// Encrypted and other servers together are refused: whoever disturbs the encrypted ones would
    /// get to read the questions.
    pub fn new(servers: &[Endpoint], roots: Option<&Roots>) -> Result<Upstream, String> {
        if servers.iter().any(Endpoint::encrypted) && !servers.iter().all(Endpoint::encrypted) {
            return Err(MIXED.into());
        }
        let server = |endpoint: &Endpoint| {
            let link = Link::new(endpoint, roots, false).map_err(|error| format!("{endpoint}: {error}"))?;
            Ok(Server::new(endpoint.clone(), link))
        };
        Ok(Upstream::from(servers.iter().map(server).collect::<Result<_, String>>()?, roots.cloned()))
    }

    /// Uses one server without encryption.
    pub fn plain(server: SocketAddr) -> Upstream {
        Upstream::from(Box::from([Server::new(server.into(), None)]), None)
    }

    fn from(servers: Box<[Server]>, roots: Option<Roots>) -> Upstream {
        Upstream { servers, roots, random: Random::default(), start: Instant::now() }
    }

    /// The servers.
    pub fn servers(&self) -> impl Iterator<Item = &Endpoint> {
        self.servers.iter().map(|server| &server.endpoint)
    }

    /// Whether nobody on the way can read the questions.
    pub fn is_encrypted(&self) -> bool {
        self.servers.iter().any(|server| server.endpoint.encrypted())
    }

    /// How the servers are doing.
    pub fn health(&self) -> Vec<Health> {
        let health = |server: &Server| {
            let trouble = server.trouble.lock().unwrap_or_else(PoisonError::into_inner).clone();
            Health {
                server: server.endpoint.to_string(),
                works: trouble.as_ref().is_none_or(|(_, over)| *over),
                trouble: trouble.map(|(trouble, _)| trouble),
            }
        };
        self.servers.iter().map(health).collect()
    }

    /// Asks one server after another until one gives a usable answer. Those that stay silent are asked
    /// a second time, because packets get lost.
    pub async fn ask(&self, ask: &Ask) -> Option<Reply> {
        let end = tokio::time::Instant::now() + TOTAL;
        let now = self.start.elapsed().as_secs() as u32;
        let paused = |server: &&Server| server.paused_until.load(Ordering::Relaxed) > now;
        let order = self.servers.iter().filter(|server| !paused(server)).chain(self.servers.iter().filter(paused));
        let mut refused = None;
        let mut silent = Vec::new();
        for server in order {
            match timeout_at(end, self.ask_one(server, server.link.as_ref(), ask)).await {
                Ok(Ok(reply)) => {
                    server.succeeded();
                    // NOERROR and NXDOMAIN are answers; the rest is a reason to ask somebody else.
                    if matches!(reply.info.rcode, 0 | 3) {
                        return Some(reply);
                    }
                    refused.get_or_insert(reply);
                }
                Ok(Err(failure)) => {
                    server.failed(&failure, now);
                    if failure == Failure::Silent {
                        silent.push(server);
                    }
                }
                Err(_) => return refused,
            }
        }
        for server in silent.into_iter().filter(|_| refused.is_none()) {
            match timeout_at(end, self.ask_one(server, server.link.as_ref(), ask)).await {
                Ok(Ok(reply)) if matches!(reply.info.rcode, 0 | 3) => {
                    server.succeeded();
                    return Some(reply);
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        refused
    }

    /// Like [`Upstream::ask`], for devices that do not know the right time yet: a certificate only has
    /// to have been valid at some moment since the release of this program.
    pub async fn ask_undated(&self, ask: &Ask) -> Option<Reply> {
        let end = tokio::time::Instant::now() + TOTAL;
        for server in &self.servers {
            let link =
                server.undated.get_or_init(|| Link::new(&server.endpoint, self.roots.as_ref(), true).ok().flatten());
            if link.is_none() && server.endpoint.encrypted() {
                continue;
            }
            match timeout_at(end, self.ask_one(server, link.as_ref(), ask)).await {
                Ok(Ok(reply)) if matches!(reply.info.rcode, 0 | 3) => return Some(reply),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        None
    }

    async fn ask_one(&self, server: &Server, link: Option<&Link>, ask: &Ask) -> Result<Reply, Failure> {
        let useless = |error: io::Error| Failure::Useless(error.to_string());
        if let Some(link) = link {
            let query = Query::encrypted(ask).map_err(useless)?;
            let answer = timeout(ENCRYPTED, link.exchange(&query.message[..2 + query.length]));
            let answer = answer.await.map_err(|_| Failure::Silent)??;
            if Header::parse(&answer).is_ok_and(|header| header.truncated()) {
                return Err(Failure::Useless("the server cuts its answers off".into()));
            }
            return query.read(&answer, ask.dnssec_ok).map_err(useless);
        }
        self.ask_plain(server.endpoint.address, ask).await.map_err(|error| match error.kind() {
            io::ErrorKind::TimedOut => Failure::Silent,
            _ => useless(error),
        })
    }

    async fn ask_plain(&self, server: SocketAddr, ask: &Ask) -> io::Result<Reply> {
        let query = Query::new(&self.random, server, ask)?;
        match timeout(ATTEMPT, query.over_udp(server, ask.dnssec_ok)).await {
            Ok(Ok(Some(reply))) => return Ok(reply),
            // Cut off, or too many foreign messages: TCP cannot be forged from outside.
            Ok(Ok(None)) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        }
        timeout(ATTEMPT, query.over_tcp(server, ask.dnssec_ok)).await.map_err(|_| io::ErrorKind::TimedOut)?
    }
}

struct Query {
    question: Question,
    cookie: [u8; 8],
    message: [u8; LONGEST],
    /// End of the message, counted after the two length bytes for TCP.
    length: usize,
}

impl Query {
    /// With everything that makes it hard to forge an answer.
    fn new(random: &Random, server: SocketAddr, ask: &Ask) -> io::Result<Query> {
        // Random upper case, which an honest server repeats: up to one more bit to guess per letter.
        let bits = [random.next(), random.next(), random.next(), random.next()];
        // The same for one server, so that it can recognise this program, and useless elsewhere.
        let cookie = random.fixed(server.ip()).to_be_bytes();
        Query::write(ask, bits, random.next() as u16, UDP_SIZE, cookie, |builder, _| {
            builder.bytes(&COOKIE.to_be_bytes())?;
            builder.bytes(&8u16.to_be_bytes())?;
            builder.bytes(&cookie)
        })
    }

    /// Nobody can forge the answer, so there is nothing by which queries could be connected with each
    /// other. The ID is 0, so that caches between the servers work (RFC 8484).
    fn encrypted(ask: &Ask) -> io::Result<Query> {
        Query::write(ask, [0; 4], 0, STREAM_SIZE, [0; 8], |builder, before| {
            // The four bytes of the option belong to the block.
            let fill = (before + 4).next_multiple_of(BLOCK) - before - 4;
            builder.bytes(&PADDING.to_be_bytes())?;
            builder.bytes(&(fill as u16).to_be_bytes())?;
            builder.bytes(&[0; BLOCK][..fill])
        })
    }

    /// `options` writes the EDNS options and gets the length of everything before them.
    fn write(
        ask: &Ask,
        upper: [u64; 4],
        id: u16,
        size: u16,
        cookie: [u8; 8],
        options: impl Fn(&mut Builder, usize) -> Result<(), Error>,
    ) -> io::Result<Query> {
        let mut wire = [0; HEADER + MAX_NAME + 4];
        let name = ask.name.as_bytes();
        let end = HEADER + name.len();
        wire[HEADER..end].copy_from_slice(name);
        for (at, byte) in wire[HEADER..end].iter_mut().enumerate() {
            if upper[at / 64] >> (at % 64) & 1 == 1 {
                byte.make_ascii_uppercase();
            }
        }
        wire[end..end + 4].copy_from_slice(&[(ask.qtype >> 8) as u8, ask.qtype as u8, 0, 1]);
        let wrong = |error: Error| io::Error::new(io::ErrorKind::InvalidInput, format!("{error:?}"));
        let question = Question::parse(&wire[..end + 4]).map_err(wrong)?;

        let mut message = [0; LONGEST];
        let flags = 0x0100 | u16::from(ask.checking_disabled) << 4;
        let mut write = || {
            let mut builder = Builder::new(&mut message[2..], id, flags, &wire[HEADER..end + 4])?;
            let ttl = u32::from(ask.dnssec_ok) << 15;
            // The record without its options has 11 bytes.
            builder.record(3, &Name::ROOT, qtype::OPT, size, ttl, |builder| options(builder, end + 4 + 11))?;
            Ok(builder.finish())
        };
        let length = write().map_err(wrong)?;
        message[..2].copy_from_slice(&(length as u16).to_be_bytes());
        Ok(Query { question, cookie, message, length })
    }

    fn message(&self) -> &[u8] {
        &self.message[2..2 + self.length]
    }

    /// `None`: must be repeated over TCP.
    async fn over_udp(&self, server: SocketAddr, proofs: bool) -> io::Result<Option<Reply>> {
        let any: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        // A new socket has a new random port, and a connected one hears only this server.
        let socket = UdpSocket::bind((any, 0)).await?;
        socket.connect(server).await?;
        socket.send(self.message()).await?;
        let mut buffer = [0; 4096];
        for _ in 0..FOREIGN {
            let length = socket.recv(&mut buffer).await?;
            let answer = &buffer[..length];
            if self.fits(answer) {
                let cut = Header::parse(answer).is_ok_and(|header| header.truncated());
                return if cut { Ok(None) } else { self.read(answer, proofs).map(Some) };
            }
        }
        Ok(None)
    }

    async fn over_tcp(&self, server: SocketAddr, proofs: bool) -> io::Result<Reply> {
        let mut stream = TcpStream::connect(server).await?;
        stream.set_nodelay(true)?;
        stream.write_all(&self.message[..2 + self.length]).await?;
        let length = stream.read_u16().await?;
        let mut answer = vec![0; length.into()];
        stream.read_exact(&mut answer).await?;
        // No case check here: some servers change the letters, and nobody else can write into TCP.
        if answer.get(..2) != Some(&self.message()[..2]) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.read(&answer, proofs)
    }

    /// Whether an answer over UDP has the ID, the exact spelling and, if it has one, the cookie.
    fn fits(&self, answer: &[u8]) -> bool {
        let sent = self.message();
        answer.get(..2) == Some(&sent[..2])
            && answer.get(2).is_some_and(|flags| flags & 0x80 != 0)
            && answer.get(HEADER..self.question.end) == Some(&sent[HEADER..self.question.end])
            && self.cookie_fits(answer)
    }

    fn cookie_fits(&self, answer: &[u8]) -> bool {
        let Ok(header) = Header::parse(answer) else { return false };
        let mut records = Records::after_question(answer, &header, &self.question).flatten();
        let Some(edns) = records.find(|record| record.rtype == qtype::OPT) else { return true };
        match pacod_gate_wire::Edns::from(&edns).option(answer, COOKIE) {
            Some(cookie) => cookie.starts_with(&self.cookie),
            None => true,
        }
    }

    /// `proofs`: with signatures.
    fn read(&self, answer: &[u8], proofs: bool) -> io::Result<Reply> {
        // Names can become longer when pointers into dropped records are written out.
        let mut out = vec![0; (answer.len() * 4).clamp(4096, pacod_gate_wire::MAX_MESSAGE)];
        let info = rebuild(answer, &self.question, proofs, &mut out)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))?;
        out.truncate(info.length);
        // Whether the data are authentic is not for others to say.
        out[3] &= !0x20;
        Ok(Reply { message: out.into(), info })
    }
}

#[cfg(test)]
mod tests {
    use super::{Ask, BLOCK, Query};
    use pacod_gate_wire::Name;

    #[test]
    fn the_length_of_an_encrypted_query_says_little() {
        let label = "a".repeat(60);
        let long = [&label[..]; 4].join(".");
        for (name, blocks) in [("a.example", 1), ("a-longer-name.shop.example", 1), (&long, 3)] {
            let name = Name::from_text(name).expect("valid");
            let ask = Ask { name, qtype: 1, dnssec_ok: true, checking_disabled: false, source: 0 };
            assert_eq!(Query::encrypted(&ask).expect("room").length, blocks * BLOCK);
        }
    }
}
