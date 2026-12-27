//! Encrypted DNS for clients: DNS over TLS, HTTPS and QUIC.
#![forbid(unsafe_code)]

mod common;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Fake, exchange, records, request, upstream};
use http::{Method, Request, StatusCode};
use pacod_gate_dns::{Certificate, Encrypted, Server, Settings};
use pacod_gate_policy::{Action, BlockAnswer, Compiler, Group, Policy, Rule};
use pacod_gate_wire::{Builder, HEADER, Header, Name, Query, qtype};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const NAME: &str = "dns.home.arpa";
const SLOW: Duration = Duration::from_millis(700);
const TYPE: &str = "application/dns-message";

/// A directory with certificate and key, and the authority that has signed them.
struct Tls {
    directory: PathBuf,
    authority: String,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

impl Tls {
    fn new() -> Tls {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!("pacod-gate-tls-{}-{number}", std::process::id()));
        std::fs::create_dir(&directory).expect("a new directory");
        let mut parameters = rcgen::CertificateParams::new(Vec::new()).expect("possible");
        parameters.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().expect("a key");
        let authority = parameters.self_signed(&key).expect("signed").pem();
        let tls = Tls { directory, authority, issuer: rcgen::Issuer::new(parameters, key) };
        let (certificate, key) = tls.pair();
        tls.write("certificate.pem", &certificate);
        tls.write("key.pem", &key);
        tls
    }

    fn pair(&self) -> (String, String) {
        let key = rcgen::KeyPair::generate().expect("a key");
        let parameters = rcgen::CertificateParams::new(vec![NAME.to_string()]).expect("a name");
        (parameters.signed_by(&key, &self.issuer).expect("signed").pem(), key.serialize_pem())
    }

    fn write(&self, name: &str, content: &str) {
        // As careful programs do it: the file is never half there.
        let new = self.directory.join("new");
        std::fs::write(&new, content).expect("written");
        std::fs::rename(new, self.directory.join(name)).expect("renamed");
    }

    fn client(&self, protocol: &[u8]) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(self.authority.as_bytes()).expect("sound")).expect("usable");
        let config = ClientConfig::builder_with_provider(pacod_gate_resolver::tls::provider());
        let config = config.with_safe_default_protocol_versions().expect("versions");
        let mut config = config.with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![protocol.to_vec()];
        config
    }
}

impl Drop for Tls {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn name(text: &str) -> Name {
    Name::from_text(text).expect("a valid name")
}

/// Every name has one address. Names with `slow` in front take a while.
fn world() -> Fake {
    upstream(|query, _| {
        // The letters arrive in random case.
        if query[HEADER + 1..HEADER + 5].eq_ignore_ascii_case(b"slow") {
            thread::sleep(SLOW);
        }
        vec![common::answer(query, 1, 300, 0x8180)]
    })
}

/// `strict` belongs to a group in which `blocked.example` is blocked. `dropped.example` never gets an
/// answer.
fn policy(strict: &str) -> Arc<Policy> {
    static NUMBER: AtomicU32 = AtomicU32::new(0);
    let number = NUMBER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("pacod-gate-encrypted-{}-{number}", std::process::id()));
    let open = Group { allow: 0, block: 0, default: Action::Allow, answer: BlockAnswer::NxDomain };
    let mut compiler = Compiler::new(open);
    let group = compiler.add_group(open).expect("possible");
    let address: IpAddr = strict.parse().expect("an address");
    compiler.add_network(address, if address.is_ipv4() { 32 } else { 128 }, group).expect("possible");
    let rule = Rule { groups: [2, 0, 0, 0], action: Action::Block, answer: None };
    compiler.add_rule(&name("blocked.example"), true, rule);
    let rule = Rule { groups: [3, 0, 0, 0], action: Action::Block, answer: Some(BlockAnswer::Drop) };
    compiler.add_rule(&name("dropped.example"), true, rule);
    compiler.write(&path).expect("written");
    let policy = Policy::open(&path).expect("sound");
    std::fs::remove_file(&path).expect("removed");
    Arc::new(policy)
}

fn settings(fake: &Fake, directory: &Path, strict: &str) -> Settings {
    let both: Vec<SocketAddr> = ["127.0.0.1:0", "[::1]:0"].iter().map(|text| text.parse().expect("one")).collect();
    Settings {
        listen: vec![both[0]],
        upstream: vec![fake.address.into()],
        rate: 0,
        policy: Some(policy(strict)),
        encrypted: Encrypted {
            tls: both.clone(),
            https: both.clone(),
            quic: both,
            certificate: Some(Certificate::open(directory)),
            announce: Some(name(NAME)),
        },
        ..Settings::default()
    }
}

type Stream = StreamOwned<ClientConnection, TcpStream>;

fn dot(tls: &Tls, address: SocketAddr) -> Stream {
    let server = ServerName::try_from(NAME).expect("a name");
    let connection = ClientConnection::new(Arc::new(tls.client(b"dot")), server).expect("possible");
    let stream = TcpStream::connect(address).expect("connected");
    stream.set_read_timeout(Some(common::WAIT)).expect("set");
    StreamOwned::new(connection, stream)
}

fn send(stream: &mut impl Write, message: &[u8]) {
    let framed = [&(message.len() as u16).to_be_bytes()[..], message].concat();
    stream.write_all(&framed).expect("sent");
    stream.flush().expect("sent");
}

fn receive(stream: &mut impl Read) -> Vec<u8> {
    let mut length = [0; 2];
    stream.read_exact(&mut length).expect("a length");
    let mut message = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut message).expect("a message");
    message
}

fn code(message: &[u8]) -> (u16, u8, usize) {
    let header = Header::parse(message).expect("a header");
    (header.id, header.rcode(), records(message).len())
}

async fn doh(tls: &Tls, address: SocketAddr) -> h2::client::SendRequest<Bytes> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls.client(b"h2")));
    let stream = tokio::net::TcpStream::connect(address).await.expect("connected");
    let stream = connector.connect(ServerName::try_from(NAME).expect("a name"), stream).await.expect("trusted");
    let (sender, connection) = h2::client::handshake(stream).await.expect("HTTP/2");
    tokio::spawn(async move { drop(connection.await) });
    sender
}

/// Status, `Cache-Control` and body; an error if the server ends only this request.
async fn call(
    sender: &h2::client::SendRequest<Bytes>,
    request: Request<()>,
    body: &[u8],
) -> Result<(StatusCode, String, Vec<u8>), h2::Error> {
    let mut sender = sender.clone().ready().await.expect("the connection works");
    let (response, mut stream) = sender.send_request(request, body.is_empty())?;
    if !body.is_empty() {
        // The server may have refused already.
        let _ = stream.send_data(Bytes::copy_from_slice(body), true);
    }
    let response = response.await?;
    let cache = response.headers().get("cache-control").map(|value| value.to_str().expect("text").to_string());
    let (status, mut body, mut content) = (response.status(), response.into_body(), Vec::new());
    while let Some(data) = body.data().await {
        content.extend_from_slice(&data?);
    }
    Ok((status, cache.unwrap_or_default(), content))
}

fn post(path: &str, kind: &str) -> Request<()> {
    let request = Request::builder().method(Method::POST).uri(format!("https://{NAME}{path}"));
    request.header("content-type", kind).body(()).expect("a request")
}

async fn doq(tls: &Tls, address: SocketAddr) -> quinn::Connection {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls.client(b"doq")).expect("possible");
    let own = SocketAddr::new(address.ip(), 0);
    let endpoint = quinn::Endpoint::client(own).expect("a socket");
    let config = quinn::ClientConfig::new(Arc::new(crypto));
    endpoint.connect_with(config, address, NAME).expect("possible").await.expect("trusted")
}

/// `None` if the server ends the stream without an answer.
async fn over_quic(connection: &quinn::Connection, message: &[u8]) -> Option<Vec<u8>> {
    let (mut send, mut receive) = connection.open_bi().await.expect("a stream");
    send.write_all(&[&(message.len() as u16).to_be_bytes()[..], message].concat()).await.expect("sent");
    send.finish().expect("sent");
    let answer = receive.read_to_end(65_537).await.ok()?;
    let (length, answer) = answer.split_first_chunk::<2>()?;
    assert_eq!(usize::from(u16::from_be_bytes(*length)), answer.len());
    Some(answer.to_vec())
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime")
}

/// "Client is recognised for its group policy", for all three ways. The addresses of the server lead to
/// different addresses of the client.
#[test]
fn clients_have_the_policy_of_their_group() {
    let (fake, tls) = (world(), Tls::new());
    let server = Server::start(&settings(&fake, &tls.directory, "::1")).expect("the server starts");
    let encrypted = server.encrypted().clone();
    let blocked = request("www.blocked.example", 0, Some(1232));
    let other = request("other.example", 0, Some(1232));
    for (number, expected) in [(0, (0, 0, 1)), (1, (0, 3, 0))] {
        let mut stream = dot(&tls, encrypted.tls[number]);
        send(&mut stream, &blocked);
        assert_eq!(code(&receive(&mut stream)), expected, "TLS");
        send(&mut stream, &other);
        assert_eq!(code(&receive(&mut stream)), (0, 0, 1), "TLS");
        runtime().block_on(async {
            let sender = doh(&tls, encrypted.https[number]).await;
            let (status, cache, body) = call(&sender, post("/dns-query", TYPE), &blocked).await.expect("an answer");
            assert_eq!((status, code(&body)), (StatusCode::OK, expected), "HTTPS");
            let age: u32 = cache.strip_prefix("max-age=").expect("a lifetime").parse().expect("a number");
            assert_eq!(age > 0, expected.2 == 1, "{cache}");
            assert!(age <= 300);
            let connection = doq(&tls, encrypted.quic[number]).await;
            assert_eq!(code(&over_quic(&connection, &blocked).await.expect("an answer")), expected, "QUIC");
            assert_eq!(code(&over_quic(&connection, &other).await.expect("an answer")), (0, 0, 1), "QUIC");
        });
    }
}

/// A connection can last for days. What is changed counts for the next query.
#[test]
fn a_new_policy_counts_for_open_connections() {
    let (fake, tls) = (world(), Tls::new());
    let first = settings(&fake, &tls.directory, "::1");
    let server = Server::start(&first).expect("the server starts");
    let mut stream = dot(&tls, server.encrypted().tls[0]);
    let query = request("blocked.example", 5, Some(1232));
    send(&mut stream, &query);
    assert_eq!(code(&receive(&mut stream)), (5, 0, 1));
    server.handle().activate(&Settings { policy: Some(policy("127.0.0.1")), ..first.clone() }).expect("activated");
    send(&mut stream, &query);
    assert_eq!(code(&receive(&mut stream)), (5, 3, 0));
    let elsewhere = vec!["192.0.2.0/24".parse().expect("a network")];
    server.handle().activate(&Settings { clients: elsewhere, ..first }).expect("activated");
    send(&mut stream, &query);
    stream.sock.set_read_timeout(Some(Duration::from_millis(300))).expect("set");
    assert!(stream.read(&mut [0; 2]).is_err(), "it may not ask any more");
}

/// "New certificate without restart."
#[test]
fn the_certificate_is_replaced_while_the_server_runs() {
    let (fake, tls) = (world(), Tls::new());
    let settings = settings(&fake, &tls.directory, "::1");
    let certificate = settings.encrypted.certificate.clone().expect("one");
    let server = Server::start(&settings).expect("the server starts");
    let address = server.encrypted().tls[0];
    let query = request("a.example", 5, None);
    let ask = |stream: &mut Stream| {
        send(stream, &query);
        assert_eq!(code(&receive(stream)), (5, 0, 1));
        stream.conn.peer_certificates().expect("a certificate")[0].to_vec()
    };
    let mut before = dot(&tls, address);
    let old = ask(&mut before);
    assert!(!certificate.look(), "nothing new");

    // First only one of the two files, as it happens in between.
    let (new, key) = tls.pair();
    tls.write("certificate.pem", &new);
    assert!(certificate.look());
    assert!(certificate.problem().expect("a problem").contains("do not belong together"));
    assert!(!certificate.look(), "told only once");
    assert_eq!(ask(&mut dot(&tls, address)), old, "the old one stays");
    tls.write("key.pem", &key);
    assert!(certificate.look());
    assert_eq!(certificate.problem(), None);
    let found = ask(&mut dot(&tls, address));
    assert_eq!(found, CertificateDer::from_pem_slice(new.as_bytes()).expect("sound").to_vec());
    assert_ne!(found, old);
    assert_eq!(ask(&mut before), old, "an open connection goes on");
    runtime().block_on(async {
        let connection = doq(&tls, server.encrypted().quic[0]).await;
        let identity = connection.peer_identity().expect("one").downcast::<Vec<CertificateDer<'static>>>();
        assert_eq!(identity.expect("certificates")[0].to_vec(), found);
    });

    std::fs::remove_file(tls.directory.join("key.pem")).expect("removed");
    tls.write("certificate.pem", "nonsense");
    assert!(certificate.look() && certificate.is_loaded());
    assert_eq!(ask(&mut dot(&tls, address)), found);
}

/// Neither the first certificate nor an early mistake needs a restart.
#[test]
fn the_server_starts_without_a_certificate() {
    let (fake, tls) = (world(), Tls::new());
    let (certificate, key) = tls.pair();
    for name in ["certificate.pem", "key.pem"] {
        std::fs::remove_file(tls.directory.join(name)).expect("removed");
    }
    let settings = settings(&fake, &tls.directory, "::1");
    let loaded = settings.encrypted.certificate.clone().expect("one");
    assert!(loaded.problem().expect("a problem").contains("certificate.pem"));
    let server = Server::start(&settings).expect("the server starts");
    let announced = |server: &Server| code(&exchange(server, &svcb("_dns.resolver.arpa"))).2;
    assert_eq!(announced(&server), 0, "nobody is sent to a server without a certificate");
    let mut stream = dot(&tls, server.encrypted().tls[0]);
    assert!(stream.write_all(&[0]).and_then(|()| stream.read_exact(&mut [0])).is_err());
    tls.write("certificate.pem", &certificate);
    tls.write("key.pem", &key);
    assert!(loaded.look());
    let mut stream = dot(&tls, server.encrypted().tls[0]);
    send(&mut stream, &request("a.example", 5, None));
    assert_eq!(code(&receive(&mut stream)), (5, 0, 1));
    assert_eq!(announced(&server), 3);
}

/// One slow answer must not hold up the others, and a query without an answer must not end the
/// connection. Both for TCP and for TLS.
#[test]
fn queries_of_one_connection_do_not_wait_for_each_other() {
    fn check(stream: &mut (impl Read + Write), slow: &str) {
        let start = Instant::now();
        send(stream, &request("dropped.example", 1, None));
        send(stream, &request(slow, 2, None));
        send(stream, &request("stored.example", 3, None));
        assert_eq!(code(&receive(stream)), (3, 0, 1));
        assert!(start.elapsed() < SLOW / 2, "{:?}", start.elapsed());
        assert_eq!(code(&receive(stream)), (2, 0, 1));
        assert!(start.elapsed() >= SLOW);
    }
    let (fake, tls) = (world(), Tls::new());
    let server = Server::start(&settings(&fake, &tls.directory, "::1")).expect("the server starts");
    exchange(&server, &request("stored.example", 1, None));
    let mut plain = TcpStream::connect(server.addresses()[0]).expect("connected");
    plain.set_read_timeout(Some(common::WAIT)).expect("set");
    check(&mut plain, "slow1.example");
    check(&mut dot(&tls, server.encrypted().tls[0]), "slow2.example");

    // The client may end its side at once, and still gets its answer.
    let mut plain = TcpStream::connect(server.addresses()[0]).expect("connected");
    send(&mut plain, &request("slow3.example", 4, None));
    plain.shutdown(std::net::Shutdown::Write).expect("shut");
    assert_eq!(code(&receive(&mut plain)), (4, 0, 1));
}

#[test]
fn https_requests() {
    let (fake, tls) = (world(), Tls::new());
    let server = Server::start(&settings(&fake, &tls.directory, "::1")).expect("the server starts");
    let query = request("a.example", 0, None);
    exchange(&server, &query);
    runtime().block_on(async {
        let sender = doh(&tls, server.encrypted().https[0]).await;
        let status = async |request, body: &[u8]| call(&sender, request, body).await.expect("a status").0.as_u16();
        let get = |rest: &str| Request::get(format!("https://{NAME}/dns-query{rest}")).body(()).expect("a request");
        // The example of RFC 8484: www.example.com.
        let request_ = get("?dns=AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB");
        let (found, cache, body) = call(&sender, request_, &[]).await.expect("an answer");
        assert_eq!((found, code(&body)), (StatusCode::OK, (0, 0, 1)));
        assert!(cache.starts_with("max-age="), "{cache}");
        assert_eq!(status(get("?dns=AAA*"), &[]).await, 400);
        assert_eq!(status(get(""), &[]).await, 400);
        assert_eq!(status(post("/", TYPE), &query).await, 404);
        assert_eq!(status(post("/dns-query", "text/plain"), &query).await, 415);
        assert_eq!(status(post("/dns-query", TYPE), &[0; 4097]).await, 413);
        let put = Request::put(format!("https://{NAME}/dns-query")).body(()).expect("a request");
        assert_eq!(status(put, &[]).await, 405);
        let dropped = call(&sender, post("/dns-query", TYPE), &request("dropped.example", 0, None)).await;
        assert!(dropped.expect_err("no answer").is_reset(), "only this request ends");
        let start = Instant::now();
        let slow = request("slow.example", 0, None);
        let slow = async { (call(&sender, post("/dns-query", TYPE), &slow).await, start.elapsed()) };
        let (slow, fast) = tokio::join!(slow, async {
            let found = status(post("/dns-query", TYPE), &query).await;
            (found, start.elapsed())
        });
        assert_eq!((slow.0.expect("an answer").0.as_u16(), fast.0), (200, 200));
        assert!(fast.1 < SLOW / 2 && slow.1 >= SLOW, "{:?} {:?}", fast.1, slow.1);
    });
}

#[test]
fn quic_streams() {
    let (fake, tls) = (world(), Tls::new());
    let server = Server::start(&settings(&fake, &tls.directory, "::1")).expect("the server starts");
    let address = server.encrypted().quic[0];
    exchange(&server, &request("a.example", 0, None));
    runtime().block_on(async {
        let connection = doq(&tls, address).await;
        assert_eq!(over_quic(&connection, &request("dropped.example", 0, None)).await, None);
        let start = Instant::now();
        let (slow, fast) = (request("slow.example", 0, None), request("a.example", 0, None));
        let (slow, fast) = tokio::join!(async { (over_quic(&connection, &slow).await, start.elapsed()) }, async {
            (over_quic(&connection, &fast).await, start.elapsed())
        });
        assert_eq!((code(&slow.0.expect("one")), code(&fast.0.expect("one"))), ((0, 0, 1), (0, 0, 1)));
        assert!(fast.1 < SLOW / 2 && slow.1 >= SLOW, "{:?} {:?}", fast.1, slow.1);
        // The ID must be 0 (RFC 9250, section 4.2.1).
        assert_eq!(over_quic(&connection, &request("a.example", 7, None)).await, None);
        let quinn::ConnectionError::ApplicationClosed(close) = connection.closed().await else { panic!("not closed") };
        assert_eq!(close.error_code.into_inner(), 2);
    });
}

fn svcb(text: &str) -> Vec<u8> {
    let mut query = request(text, 1, Some(1232));
    let end = Query::parse(&query).expect("valid").question.end;
    query[end - 4..end - 2].copy_from_slice(&qtype::SVCB.to_be_bytes());
    query
}

/// Work package 5.6: "the designated resolver points to the own encrypted listener once 5.1 is active".
#[test]
fn clients_are_told_about_the_encrypted_servers() {
    let (fake, tls) = (world(), Tls::new());
    let first = settings(&fake, &tls.directory, "::1");
    let server = Server::start(&first).expect("the server starts");
    let reply = exchange(&server, &svcb("_dns.resolver.arpa"));
    let encrypted = server.encrypted();
    let target = name(NAME);
    let expected = [
        (encrypted.quic[0], &b"doq"[..], &b""[..]),
        (encrypted.https[0], b"h2", b"\0\x07\0\x10/dns-query{?dns}"),
        (encrypted.tls[0], b"dot", b""),
    ];
    let found: Vec<Vec<u8>> = records(&reply).iter().map(|record| reply[record.data.clone()].to_vec()).collect();
    let expected = (1_u16..).zip(expected).map(|(priority, (address, protocol, path))| {
        let length = protocol.len() as u8;
        let port = address.port().to_be_bytes();
        let start = [&priority.to_be_bytes(), target.as_bytes(), &[0, 1, 0, length + 1, length], protocol].concat();
        [&start, &[0, 3, 0, 2][..], &port, path].concat()
    });
    assert_eq!(found, expected.collect::<Vec<_>>());
    assert_eq!(records(&exchange(&server, &svcb("resolver.arpa"))).len(), 0);
    let mut quiet = first;
    quiet.encrypted.announce = None;
    server.handle().activate(&quiet).expect("activated");
    assert_eq!(records(&exchange(&server, &svcb("_dns.resolver.arpa"))).len(), 0);
    assert_eq!(fake.udp.load(Ordering::SeqCst), 0);
}

/// Without this, the length of an answer would tell which name was asked for.
#[test]
fn answers_are_filled_up_if_the_query_is() {
    let (fake, tls) = (world(), Tls::new());
    let server = Server::start(&settings(&fake, &tls.directory, "::1")).expect("the server starts");
    let query = |text: &str, padding: bool| {
        let question = [name(text).as_bytes(), &[0, 1, 0, 1]].concat();
        let mut message = vec![0; 600];
        let mut builder = Builder::new(&mut message, 5, 0x0100, &question).expect("room");
        let option = if padding { &[0, 12, 0, 3, 0, 0, 0][..] } else { &[] };
        builder.record(3, &Name::ROOT, qtype::OPT, 1232, 0, |builder| builder.bytes(option)).expect("room");
        let length = builder.finish();
        message.truncate(length);
        message
    };
    let mut stream = dot(&tls, server.encrypted().tls[1]);
    for text in ["a.example", "a-much-longer-name.example", "www.blocked.example"] {
        send(&mut stream, &query(text, true));
        let reply = receive(&mut stream);
        assert_eq!(reply.len(), 468, "{text}");
        // Every record can still be read, also with a second option.
        assert_eq!(code(&reply).0, 5);
        send(&mut stream, &query(text, false));
        assert!(receive(&mut stream).len() < 200);
        assert!(exchange(&server, &query(text, true)).len() < 200, "without encryption it is of no use");
    }
}
