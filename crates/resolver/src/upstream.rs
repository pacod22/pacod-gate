//! Queries to other DNS servers over UDP and TCP.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use pacod_gate_wire::{Builder, Error, HEADER, Header, MAX_NAME, Name, Question, Rebuilt, Records, qtype, rebuild};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout, timeout_at};

use crate::random::Random;

/// Largest answer that is asked for over UDP, so that it does not arrive in fragments.
const UDP_SIZE: u16 = 1232;
/// How long one server may take before the next one is asked.
const ATTEMPT: Duration = Duration::from_millis(1500);
/// How long all attempts together may take.
const TOTAL: Duration = Duration::from_secs(5);
/// After this many failures in a row, a server is asked last ...
const FAILURES: u32 = 3;
/// ... for this many seconds.
const PAUSE: u32 = 10;
const COOKIE: u16 = 10;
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
    address: SocketAddr,
    failures: AtomicU32,
    /// Second until which the server is asked last.
    paused_until: AtomicU32,
}

/// The servers, in order of preference.
pub struct Upstream {
    servers: Box<[Server]>,
    random: Random,
    start: Instant,
}

impl Upstream {
    /// Uses these servers.
    pub fn new(servers: impl IntoIterator<Item = SocketAddr>) -> Upstream {
        let server = |address| Server { address, failures: AtomicU32::new(0), paused_until: AtomicU32::new(0) };
        Upstream {
            servers: servers.into_iter().map(server).collect(),
            random: Random::default(),
            start: Instant::now(),
        }
    }

    /// The servers.
    pub fn servers(&self) -> impl Iterator<Item = SocketAddr> {
        self.servers.iter().map(|server| server.address)
    }

    /// Asks one server after another until one gives a usable answer.
    pub async fn ask(&self, ask: &Ask) -> Option<Reply> {
        let end = tokio::time::Instant::now() + TOTAL;
        let now = self.start.elapsed().as_secs() as u32;
        let paused = |server: &&Server| server.paused_until.load(Ordering::Relaxed) > now;
        let order = self.servers.iter().filter(|server| !paused(server)).chain(self.servers.iter().filter(paused));
        let mut refused = None;
        for server in order {
            match timeout_at(end, self.ask_one(server.address, ask)).await {
                Ok(Ok(reply)) => {
                    server.failures.store(0, Ordering::Relaxed);
                    server.paused_until.store(0, Ordering::Relaxed);
                    // NOERROR and NXDOMAIN are answers; the rest is a reason to ask somebody else.
                    if matches!(reply.info.rcode, 0 | 3) {
                        return Some(reply);
                    }
                    refused.get_or_insert(reply);
                }
                Ok(Err(_)) => {
                    if server.failures.fetch_add(1, Ordering::Relaxed) + 1 >= FAILURES {
                        server.paused_until.store(now + PAUSE, Ordering::Relaxed);
                    }
                }
                Err(_) => break,
            }
        }
        refused
    }

    async fn ask_one(&self, server: SocketAddr, ask: &Ask) -> io::Result<Reply> {
        let query = Query::new(&self.random, server, ask)?;
        match timeout(ATTEMPT, query.over_udp(server)).await {
            Ok(Ok(Some(reply))) => return Ok(reply),
            // Cut off, or too many foreign messages: TCP cannot be forged from outside.
            Ok(Ok(None)) => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        }
        timeout(ATTEMPT, query.over_tcp(server)).await.map_err(|_| io::ErrorKind::TimedOut)?
    }
}

struct Query {
    question: Question,
    cookie: [u8; 8],
    message: [u8; 2 + HEADER + MAX_NAME + 4 + 23],
    /// End of the message, counted after the two length bytes for TCP.
    length: usize,
}

impl Query {
    fn new(random: &Random, server: SocketAddr, ask: &Ask) -> io::Result<Query> {
        let mut wire = [0; HEADER + MAX_NAME + 4];
        let name = ask.name.as_bytes();
        let end = HEADER + name.len();
        wire[HEADER..end].copy_from_slice(name);
        // Random upper case, which an honest server repeats: up to one more bit to guess per letter.
        let bits = [random.next(), random.next(), random.next(), random.next()];
        for (at, byte) in wire[HEADER..end].iter_mut().enumerate() {
            if bits[at / 64] >> (at % 64) & 1 == 1 {
                byte.make_ascii_uppercase();
            }
        }
        wire[end..end + 4].copy_from_slice(&[(ask.qtype >> 8) as u8, ask.qtype as u8, 0, 1]);
        let wrong = |error: Error| io::Error::new(io::ErrorKind::InvalidInput, format!("{error:?}"));
        let question = Question::parse(&wire[..end + 4]).map_err(wrong)?;

        // The same for one server, so that it can recognise this program, and useless elsewhere.
        let cookie = random.fixed(server.ip()).to_be_bytes();
        let mut message = [0; 2 + HEADER + MAX_NAME + 4 + 23];
        let flags = 0x0100 | u16::from(ask.checking_disabled) << 4;
        let mut write = || {
            let id = random.next() as u16;
            let mut builder = Builder::new(&mut message[2..], id, flags, &wire[HEADER..end + 4])?;
            let ttl = u32::from(ask.dnssec_ok) << 15;
            builder.record(3, &Name::ROOT, qtype::OPT, UDP_SIZE, ttl, |builder| {
                builder.bytes(&COOKIE.to_be_bytes())?;
                builder.bytes(&8u16.to_be_bytes())?;
                builder.bytes(&cookie)
            })?;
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
    async fn over_udp(&self, server: SocketAddr) -> io::Result<Option<Reply>> {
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
                return if cut { Ok(None) } else { self.read(answer).map(Some) };
            }
        }
        Ok(None)
    }

    async fn over_tcp(&self, server: SocketAddr) -> io::Result<Reply> {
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
        self.read(&answer)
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

    fn read(&self, answer: &[u8]) -> io::Result<Reply> {
        // Names can become longer when pointers into dropped records are written out.
        let mut out = vec![0; (answer.len() * 4).clamp(4096, pacod_gate_wire::MAX_MESSAGE)];
        let info = rebuild(answer, &self.question, &mut out)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))?;
        out.truncate(info.length);
        Ok(Reply { message: out.into(), info })
    }
}
