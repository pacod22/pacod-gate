//! Work packages 4.1 and 4.2: every test runs with every encrypted transport.
#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pacod_gate_resolver::checked::{Checked, Checks};
use pacod_gate_resolver::endpoint::Endpoint;
use pacod_gate_resolver::forward::Forwarder;
use pacod_gate_resolver::upstream::{Ask, Reply, Upstream};
use pacod_gate_wire::{Builder, HEADER, Header, Name, Question};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::{Builder as Threads, Runtime};
use tokio_rustls::TlsAcceptor;

const NAME: &str = "dns.example";
const PATH: &str = "/dns-query";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Tls,
    Https,
    Quic,
}

const KINDS: [Kind; 3] = [Kind::Tls, Kind::Https, Kind::Quic];

/// What the server does with a query.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Act {
    Answer,
    /// Closes the connection after the answer.
    AnswerAndClose,
    /// Closes the connection instead of an answer.
    Close,
    /// This and all later queries of the same connection get no answer.
    Silence,
    /// Answers after so many milliseconds.
    Late(u64),
    /// Something that is not the answer.
    Nonsense,
}

/// An authority, and certificates of it.
struct Authority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl Authority {
    fn new() -> Authority {
        let mut parameters = rcgen::CertificateParams::new(Vec::new()).expect("possible");
        parameters.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("a key");
        let pem = parameters.self_signed(&key).expect("signed").pem();
        Authority { issuer: rcgen::Issuer::new(parameters, key), pem }
    }

    /// `expired`: the certificate was valid in 2020.
    fn server(&self, names: &[&str], expired: bool, protocols: &[&[u8]]) -> rustls::ServerConfig {
        self.server_of(names, if expired { Some(2020) } else { None }, protocols)
    }

    /// With a certificate that is valid only in this year.
    fn server_of(&self, names: &[&str], year: Option<i32>, protocols: &[&[u8]]) -> rustls::ServerConfig {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut leaf = rcgen::CertificateParams::new(names).expect("names");
        if let Some(year) = year {
            leaf.not_before = rcgen::date_time_ymd(year, 1, 1);
            leaf.not_after = rcgen::date_time_ymd(year + 1, 1, 1);
        }
        let key = rcgen::KeyPair::generate().expect("a key");
        let leaf = leaf.signed_by(&key, &self.issuer).expect("signed");
        #[expect(deprecated, reason = "see docs/adr/0017")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("a fitting key");
        config.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
        config
    }
}

/// What a server has seen, and what it does next.
#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    queries: AtomicUsize,
    /// Queries whose length says something about the name.
    bare: AtomicUsize,
    /// Everything that arrives without encryption.
    plain: AtomicUsize,
    script: Mutex<VecDeque<Act>>,
}

/// All QUIC servers of this program. They send late packets to clients that are gone, and the system
/// may have given the port of such a client to another server here.
static QUIC_SERVERS: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

struct Fake {
    kind: Kind,
    address: SocketAddr,
    seen: Arc<Seen>,
}

impl Fake {
    fn new(kind: Kind, authority: &Authority) -> Fake {
        Fake::with(kind, authority.server(&[NAME, "127.0.0.1"], false, protocols(kind)))
    }

    fn with(kind: Kind, tls: rustls::ServerConfig) -> Fake {
        // The same port for UDP, where a query without encryption would arrive.
        let (listener, udp) = (0..50)
            .find_map(|_| {
                let listener = TcpListener::bind("127.0.0.1:0").expect("a socket");
                let udp = UdpSocket::bind(listener.local_addr().expect("an address")).ok()?;
                Some((listener, udp))
            })
            .expect("a port that is free for both");
        let address = listener.local_addr().expect("an address");
        let seen: Arc<Seen> = Arc::default();
        if kind == Kind::Quic {
            QUIC_SERVERS.lock().expect("no panic").push(address);
            let (tcp, shared) = (seen.clone(), seen.clone());
            thread::spawn(move || {
                while listener.accept().is_ok() {
                    tcp.plain.fetch_add(1, Ordering::SeqCst);
                }
            });
            thread::spawn(move || runtime().block_on(quic_server(udp, tls, shared)));
            return Fake { kind, address, seen };
        }
        let plain = seen.clone();
        thread::spawn(move || {
            while let Ok((_, sender)) = udp.recv_from(&mut [0; 1500]) {
                if !QUIC_SERVERS.lock().expect("no panic").contains(&sender) {
                    plain.plain.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let shared = seen.clone();
        thread::spawn(move || {
            runtime().block_on(async move {
                listener.set_nonblocking(true).expect("set");
                let listener = tokio::net::TcpListener::from_std(listener).expect("a socket");
                let acceptor = TlsAcceptor::from(Arc::new(tls));
                while let Ok((stream, _)) = listener.accept().await {
                    let (acceptor, seen) = (acceptor.clone(), shared.clone());
                    seen.connections.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        // First looks for DNS over TCP: two bytes of length, then an ID.
                        let mut start = [0; 1];
                        if stream.peek(&mut start).await.is_ok_and(|length| length == 1) && start != [22] {
                            seen.plain.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let Ok(stream) = acceptor.accept(stream).await else { return };
                        match kind {
                            Kind::Tls => tls_connection(stream, &seen).await,
                            Kind::Https => https_connection(stream, &seen).await,
                            Kind::Quic => unreachable!("has no TCP"),
                        }
                    });
                }
            });
        });
        Fake { kind, address, seen }
    }

    fn script(&self, acts: &[Act]) {
        self.seen.script.lock().expect("no panic").extend(acts);
    }

    fn endpoint(&self, name: Option<&str>, authority: &Authority) -> Endpoint {
        let url = match self.kind {
            Kind::Tls => format!("tls://{}", self.address),
            Kind::Https => format!("https://{}{PATH}", self.address),
            Kind::Quic => format!("quic://{}", self.address),
        };
        Endpoint::parse(&url, name, Some(&authority.pem)).expect("correct")
    }

    fn connections(&self) -> usize {
        self.seen.connections.load(Ordering::SeqCst)
    }

    fn queries(&self) -> usize {
        self.seen.queries.load(Ordering::SeqCst)
    }

    fn assert_nothing_readable(&self) {
        assert_eq!(self.seen.plain.load(Ordering::SeqCst), 0, "a query without encryption");
        assert_eq!(self.seen.bare.load(Ordering::SeqCst), 0, "a query without padding");
    }
}

fn protocols(kind: Kind) -> &'static [&'static [u8]] {
    match kind {
        Kind::Tls => &[],
        Kind::Https => &[b"h2"],
        Kind::Quic => &[b"doq"],
    }
}

impl Seen {
    fn next(&self, query: &[u8]) -> Act {
        self.queries.fetch_add(1, Ordering::SeqCst);
        if !query.len().is_multiple_of(128) {
            self.bare.fetch_add(1, Ordering::SeqCst);
        }
        self.script.lock().expect("no panic").pop_front().unwrap_or(Act::Answer)
    }
}

fn reply(query: &[u8], act: Act) -> Vec<u8> {
    let question = Question::parse(query).expect("a question");
    let id = Header::parse(query).expect("a header").id;
    let mut asked = query[HEADER..question.end].to_vec();
    if act == Act::Nonsense {
        asked[1] ^= 1;
    }
    let mut out = [0; 600];
    let mut builder = Builder::new(&mut out, id, 0x8180, &asked).expect("room");
    let address = |data: &mut Builder| data.bytes(&[192, 0, 2, 7]);
    builder.record(1, &question.name, 1, 1, 300, address).expect("room");
    let length = builder.finish();
    out[..length].to_vec()
}

type Stream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

async fn tls_connection(stream: Stream, seen: &Seen) {
    let (mut input, output) = tokio::io::split(stream);
    let output = Arc::new(tokio::sync::Mutex::new(output));
    // Ends with the connection.
    let mut answers = tokio::task::JoinSet::new();
    let mut silent = false;
    while let Ok(length) = input.read_u16().await {
        let mut query = vec![0; length.into()];
        input.read_exact(&mut query).await.expect("a whole query");
        let act = seen.next(&query);
        silent |= act == Act::Silence;
        if silent {
            continue;
        }
        if act == Act::Close {
            return;
        }
        let output = output.clone();
        let answer = async move {
            if let Act::Late(time) = act {
                tokio::time::sleep(Duration::from_millis(time)).await;
            }
            let answer = reply(&query, act);
            let framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
            let mut output = output.lock().await;
            let _ = output.write_all(&framed).await;
            let _ = output.flush().await;
        };
        if act == Act::AnswerAndClose {
            return answer.await;
        }
        answers.spawn(answer);
    }
}

async fn https_connection(stream: Stream, seen: &Seen) {
    let Ok(mut connection) = h2::server::handshake(stream).await else { return };
    let mut silent = Vec::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        assert_eq!((request.method().as_str(), request.uri().path()), ("POST", PATH));
        assert_eq!(request.uri().host(), Some(NAME));
        assert_eq!(request.headers()["content-type"], "application/dns-message");
        let mut body = request.into_body();
        let mut query = Vec::new();
        // The connection moves only while somebody accepts, so the body is read beside it.
        let read = async {
            while let Some(Ok(data)) = body.data().await {
                query.extend_from_slice(&data);
            }
        };
        tokio::select! {
            () = read => {}
            _ = std::future::poll_fn(|context| connection.poll_closed(context)) => return,
        }
        assert_eq!(query[..2], [0, 0], "the ID");
        let act = seen.next(&query);
        if act == Act::Silence || !silent.is_empty() {
            silent.push(respond);
            continue;
        }
        if act == Act::Close {
            return;
        }
        let answer = async move {
            if let Act::Late(time) = act {
                tokio::time::sleep(Duration::from_millis(time)).await;
            }
            let response = http::Response::builder().header("content-type", "application/dns-message");
            let sent = respond.send_response(response.body(()).expect("correct"), false);
            if let Ok(mut body) = sent {
                let _ = body.send_data(reply(&query, act).into(), true);
            }
        };
        if act == Act::AnswerAndClose {
            answer.await;
            connection.graceful_shutdown();
            continue;
        }
        tokio::spawn(answer);
    }
}

async fn quic_server(udp: UdpSocket, tls: rustls::ServerConfig, seen: Arc<Seen>) {
    let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("TLS 1.3");
    let config = quinn::ServerConfig::with_crypto(Arc::new(tls));
    let runtime = Arc::new(quinn::TokioRuntime);
    let endpoint = quinn::Endpoint::new(Default::default(), Some(config), udp, runtime).expect("a server");
    while let Some(incoming) = endpoint.accept().await {
        seen.connections.fetch_add(1, Ordering::SeqCst);
        let seen = seen.clone();
        tokio::spawn(async move {
            if let Ok(connection) = incoming.await {
                quic_connection(connection, &seen).await;
            }
        });
    }
}

async fn quic_connection(connection: quinn::Connection, seen: &Seen) {
    let mut silent = Vec::new();
    while let Ok((mut send, mut receive)) = connection.accept_bi().await {
        // The client must end its side of the stream.
        let query = receive.read_to_end(1000).await.expect("a whole query");
        assert_eq!(usize::from(u16::from_be_bytes([query[0], query[1]])), query.len() - 2);
        let query = query[2..].to_vec();
        assert_eq!(query[..2], [0, 0], "the ID");
        let act = seen.next(&query);
        if act == Act::Silence || !silent.is_empty() {
            silent.push((send, receive));
            continue;
        }
        if act == Act::Close {
            return connection.close(0u32.into(), b"");
        }
        let answer = async move {
            if let Act::Late(time) = act {
                tokio::time::sleep(Duration::from_millis(time)).await;
            }
            let answer = reply(&query, act);
            let framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
            let _ = send.write_all(&framed).await;
            let _ = send.finish();
            let _ = send.stopped().await;
        };
        if act == Act::AnswerAndClose {
            answer.await;
            return connection.close(0u32.into(), b"");
        }
        tokio::spawn(answer);
    }
}

fn runtime() -> Runtime {
    Threads::new_current_thread().enable_all().build().expect("a runtime")
}

fn ask(name: &str) -> Ask {
    let name = Name::from_text(name).expect("valid");
    Ask { name, qtype: 1, dnssec_ok: false, checking_disabled: false, source: 0 }
}

fn upstream(servers: &[Endpoint]) -> Upstream {
    Upstream::new(servers, None).expect("possible")
}

fn right(reply: Option<Reply>) -> bool {
    reply.is_some_and(|reply| reply.info.rcode == 0 && reply.message.ends_with(&[192, 0, 2, 7]))
}

#[test]
fn many_queries_share_one_connection() {
    let authority = Authority::new();
    for kind in KINDS {
        let server = Fake::new(kind, &authority);
        server.script(&[Act::Late(300)]);
        let upstream = Arc::new(upstream(&[server.endpoint(Some(NAME), &authority)]));
        runtime().block_on(async {
            let mut tasks = tokio::task::JoinSet::new();
            for number in 0..100 {
                let upstream = upstream.clone();
                tasks.spawn(async move { upstream.ask(&ask(&format!("n{number}.example"))).await });
            }
            while let Some(reply) = tasks.join_next().await {
                assert!(right(reply.expect("no panic")), "{kind:?}");
            }
        });
        assert_eq!((server.connections(), server.queries()), (1, 100), "{kind:?}");
        assert!(upstream.health()[0].works);
        server.assert_nothing_readable();
    }
}

/// "Loss of a connection is hidden from the client", with only one server.
#[test]
fn the_loss_of_a_connection_is_hidden() {
    let authority = Authority::new();
    for kind in KINDS {
        for (act, longest) in [(Act::AnswerAndClose, 500), (Act::Close, 500), (Act::Silence, 1500)] {
            let server = Fake::new(kind, &authority);
            let upstream = upstream(&[server.endpoint(Some(NAME), &authority)]);
            runtime().block_on(async {
                assert!(right(upstream.ask(&ask("first.example")).await));
                server.script(&[act]);
                for name in ["second.example", "third.example"] {
                    // The end of a connection can also arrive while nobody asks.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let start = Instant::now();
                    assert!(right(upstream.ask(&ask(name)).await), "{kind:?} {act:?} {name}");
                    let time = start.elapsed();
                    assert!(time < Duration::from_millis(longest), "{kind:?} {act:?} {name}: {time:?}");
                }
            });
            assert_eq!(server.connections(), 2, "{kind:?} {act:?}");
            assert!(upstream.health()[0].trouble.is_none(), "not a problem of the server");
            server.assert_nothing_readable();
        }
    }
}

/// All queries that are open when the connection is lost get their answers.
#[test]
fn many_open_queries_survive_the_loss() {
    let authority = Authority::new();
    for kind in KINDS {
        let server = Fake::new(kind, &authority);
        let upstream = Arc::new(upstream(&[server.endpoint(Some(NAME), &authority)]));
        runtime().block_on(async {
            assert!(right(upstream.ask(&ask("first.example")).await));
            server.script(&[&[Act::Late(400); 49][..], &[Act::Close]].concat());
            let mut tasks = tokio::task::JoinSet::new();
            for number in 0..50 {
                let upstream = upstream.clone();
                tasks.spawn(async move { upstream.ask(&ask(&format!("n{number}.example"))).await });
            }
            while let Some(reply) = tasks.join_next().await {
                assert!(right(reply.expect("no panic")), "{kind:?}");
            }
        });
        assert_eq!((server.connections(), server.queries()), (2, 101), "{kind:?}");
    }
}

/// A slow name is not a lost connection, as long as others get answers.
#[test]
fn a_slow_answer_is_waited_for() {
    let authority = Authority::new();
    for kind in KINDS {
        let server = Fake::new(kind, &authority);
        let upstream = upstream(&[server.endpoint(Some(NAME), &authority)]);
        runtime().block_on(async {
            assert!(right(upstream.ask(&ask("first.example")).await));
            server.script(&[Act::Late(1700)]);
            let (slow, late) = (ask("slow.example"), ask("other.example"));
            let others = async {
                for _ in 0..8 {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    assert!(right(upstream.ask(&late).await));
                }
            };
            let (reply, ()) = tokio::join!(upstream.ask(&slow), others);
            assert!(right(reply), "{kind:?}");
        });
        assert_eq!((server.connections(), server.queries()), (1, 10), "{kind:?}");
    }
}

/// "If encryption or the certificate check fails, the next encrypted server is used, plain DNS never,
/// and an alert is raised."
#[test]
fn a_wrong_certificate_leads_to_the_next_encrypted_server() {
    let (authority, other) = (Authority::new(), Authority::new());
    for kind in KINDS {
        let wrong = [
            ("name", Fake::with(kind, authority.server(&["other.example"], false, protocols(kind))), "certificate"),
            ("time", Fake::with(kind, authority.server(&[NAME], true, protocols(kind))), "certificate"),
            ("issuer", Fake::new(kind, &other), "certificate"),
        ];
        for (what, bad, expected) in wrong {
            let good = Fake::new(kind, &authority);
            let servers = [bad.endpoint(Some(NAME), &authority), good.endpoint(Some(NAME), &authority)];
            let upstream = upstream(&servers);
            runtime().block_on(async {
                for name in ["one.example", "two.example"] {
                    assert!(right(upstream.ask(&ask(name)).await), "{kind:?} {what}");
                }
            });
            let health = upstream.health();
            assert!(!health[0].works && health[1].works, "{kind:?} {what}: {health:?}");
            let reason = &health[0].trouble.as_ref().expect("an alert").reason;
            assert!(reason.contains(expected) && reason.starts_with("no safe connection"), "{what}: {reason}");
            assert_eq!((bad.queries(), bad.connections(), good.queries()), (0, 1, 2), "{kind:?} {what}");
            bad.assert_nothing_readable();
        }
    }
}

#[test]
fn without_a_safe_server_there_is_no_answer() {
    let (authority, other) = (Authority::new(), Authority::new());
    for kind in KINDS {
        let servers = [Fake::new(kind, &other), Fake::new(kind, &other)];
        let endpoints = servers.each_ref().map(|server| server.endpoint(Some(NAME), &authority));
        let upstream = upstream(&endpoints);
        runtime().block_on(async {
            for number in 0..5 {
                assert!(upstream.ask(&ask(&format!("n{number}.example"))).await.is_none(), "{kind:?}");
            }
        });
        for server in servers {
            assert_eq!(server.queries(), 0);
            server.assert_nothing_readable();
        }
        assert!(upstream.health().iter().all(|health| !health.works));
    }
}

#[test]
fn a_server_without_encryption_is_noticed() {
    let authority = Authority::new();
    for kind in [Kind::Tls, Kind::Https] {
        // Speaks first, like a server for mail.
        let listener = TcpListener::bind("127.0.0.1:0").expect("a socket");
        let address = listener.local_addr().expect("an address");
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = std::io::Write::write_all(&mut stream, b"220 hello\r\n");
                thread::sleep(Duration::from_millis(200));
            }
        });
        let good = Fake::new(kind, &authority);
        let mut bad = good.endpoint(Some(NAME), &authority);
        bad.address = address;
        let upstream = upstream(&[bad, good.endpoint(Some(NAME), &authority)]);
        assert!(right(runtime().block_on(upstream.ask(&ask("one.example")))));
        assert!(!upstream.health()[0].works, "{kind:?}");
    }
}

/// Something that never answers takes only a part of the time that a client waits.
#[test]
fn a_dead_server_leads_to_the_next_one() {
    let authority = Authority::new();
    let (tcp, udp) = (TcpListener::bind("127.0.0.1:0").expect("a socket"), UdpSocket::bind("127.0.0.1:0"));
    let (tcp_address, udp) = (tcp.local_addr().expect("an address"), udp.expect("a socket"));
    let addresses = [tcp_address, tcp_address, udp.local_addr().expect("an address")];
    let tests = KINDS.into_iter().zip(addresses).map(|(kind, address)| {
        let good = Fake::new(kind, &authority);
        let mut dead = good.endpoint(Some(NAME), &authority);
        dead.address = address;
        let upstream = upstream(&[dead, good.endpoint(Some(NAME), &authority)]);
        thread::spawn(move || {
            let start = Instant::now();
            assert!(right(runtime().block_on(upstream.ask(&ask("one.example")))), "{kind:?}");
            assert!(start.elapsed() < Duration::from_secs(4), "{kind:?}: {:?}", start.elapsed());
        })
    });
    for test in tests.collect::<Vec<_>>() {
        test.join().expect("no panic");
    }
}

#[test]
fn the_server_must_offer_the_right_protocol() {
    let authority = Authority::new();
    for (kind, protocols, expected) in [
        (Kind::Https, &[][..], "does not offer HTTP/2"),
        (Kind::Https, &[&b"http/1.1"[..]], "does not offer HTTP/2"),
        (Kind::Quic, &[&b"h3"[..]], "does not offer DNS over QUIC"),
    ] {
        let bad = Fake::with(kind, authority.server(&[NAME], false, protocols));
        let good = Fake::new(kind, &authority);
        let upstream = upstream(&[bad.endpoint(Some(NAME), &authority), good.endpoint(Some(NAME), &authority)]);
        assert!(right(runtime().block_on(upstream.ask(&ask("one.example")))));
        let reason = upstream.health()[0].trouble.clone().expect("an alert").reason;
        assert!(reason.contains(expected), "{reason}");
    }
}

#[test]
fn an_answer_to_another_question_is_not_used() {
    let authority = Authority::new();
    for kind in KINDS {
        let (bad, good) = (Fake::new(kind, &authority), Fake::new(kind, &authority));
        bad.script(&[Act::Nonsense]);
        let upstream = upstream(&[bad.endpoint(Some(NAME), &authority), good.endpoint(Some(NAME), &authority)]);
        assert!(right(runtime().block_on(upstream.ask(&ask("one.example")))));
        assert_eq!((bad.queries(), good.queries()), (1, 1), "{kind:?}");
    }
}

/// The address can stand in the certificate instead of a name.
#[test]
fn a_server_without_a_name_is_known_by_its_address() {
    let authority = Authority::new();
    let server = Fake::new(Kind::Tls, &authority);
    let known = upstream(&[server.endpoint(None, &authority)]);
    assert!(right(runtime().block_on(known.ask(&ask("one.example")))));
    let server = Fake::with(Kind::Tls, authority.server(&[NAME], false, &[]));
    let unknown = upstream(&[server.endpoint(None, &authority)]);
    assert!(runtime().block_on(unknown.ask(&ask("one.example"))).is_none());
}

/// Threads share the connection, and one of them can end.
#[test]
fn the_end_of_the_thread_with_the_connection_is_hidden() {
    let authority = Authority::new();
    for kind in KINDS {
        let server = Fake::new(kind, &authority);
        let upstream = Arc::new(upstream(&[server.endpoint(Some(NAME), &authority)]));
        for number in 0..3 {
            let upstream = upstream.clone();
            let work = move || runtime().block_on(upstream.ask(&ask(&format!("n{number}.example"))));
            assert!(right(thread::spawn(work).join().expect("no panic")), "{kind:?}");
        }
        assert_eq!(server.connections(), 3, "{kind:?}");
        assert!(upstream.health()[0].works);
    }
}

#[test]
fn plain_servers_are_never_mixed_with_encrypted_ones() {
    let authority = Authority::new();
    let server = Fake::new(Kind::Tls, &authority);
    let mixed = [server.endpoint(Some(NAME), &authority), server.address.into()];
    assert!(Upstream::new(&mixed, None).is_err_and(|error| error.contains("without encryption")));
    let forwarder = Forwarder::new(1 << 16, upstream(&mixed[..1]));
    assert!(forwarder.replace(&mixed, None, &Default::default()).is_err());
    assert!(right(runtime().block_on(forwarder.ask(ask("one.example"))).map(|reply| Reply::clone(&reply))));
}

/// Work package 4.3: with a wrong clock, no certificate seems to be valid. Only time servers are looked
/// up anyway, and only at a server whose certificate is right except for the date.
#[test]
fn a_wrong_clock_only_lets_time_servers_through() {
    let (authority, other) = (Authority::new(), Authority::new());
    let checks = Checks { time_servers: vec![Name::from_text("time.example").expect("valid")], ..Checks::default() };
    for kind in KINDS {
        for (what, server, works) in [
            ("a later date", authority.server_of(&[NAME], Some(2035), protocols(kind)), true),
            ("ended before the release", authority.server(&[NAME], true, protocols(kind)), false),
            ("name", authority.server_of(&["other.example"], Some(2035), protocols(kind)), false),
            ("issuer", other.server_of(&[NAME], Some(2035), protocols(kind)), false),
        ] {
            let server = Fake::with(kind, server);
            let checked =
                Checked::new(upstream(&[server.endpoint(Some(NAME), &authority)]), &checks).expect("possible");
            runtime().block_on(async {
                assert!(checked.ask(&ask("www.example")).await.is_none(), "{kind:?} {what}");
                for name in ["time.example", "0.time.example"] {
                    assert_eq!(right(checked.ask(&ask(name)).await), works, "{kind:?} {what}");
                }
                assert!(checked.ask(&ask("www.example")).await.is_none(), "{kind:?} {what}");
            });
            assert!(!checked.checking().proven);
            server.assert_nothing_readable();
        }
    }
}
