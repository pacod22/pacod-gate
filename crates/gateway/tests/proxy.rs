//! Work packages 8.3 and 8.5: requests through the gateway to a real server.
#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::client::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Version, header};
use pacod_gate_config::Config;
use pacod_gate_control::io::{Io, Raw};
use pacod_gate_control::{RefusedHost, fingerprint};
use pacod_gate_gateway::{Directory, Gateway, Plan, Root, Signer, Verdict, bind, sign};
use pacod_gate_resolver::tls::{authorities, client, provider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{LocalSet, spawn_local};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const LOCAL: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

#[derive(Clone, Copy)]
struct Local;

impl<F: Future<Output: 'static> + 'static> hyper::rt::Executor<F> for Local {
    fn execute(&self, task: F) {
        spawn_local(task);
    }
}

/// A content of so many bytes, made while it is read.
struct Content {
    left: usize,
    text: Option<Bytes>,
    made: Rc<Cell<usize>>,
}

impl Content {
    fn text(text: impl Into<Bytes>) -> Content {
        Content { left: 0, text: Some(text.into()), made: Rc::default() }
    }
}

impl Body for Content {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if let Some(text) = self.text.take() {
            return Poll::Ready(Some(Ok(Frame::data(text))));
        }
        let part = self.left.min(16 << 10);
        self.left -= part;
        self.made.set(self.made.get() + part);
        Poll::Ready((part > 0).then(|| Ok(Frame::data(vec![b'x'; part].into()))))
    }
}

async fn all(mut body: impl Body<Data = Bytes, Error: std::fmt::Debug> + Unpin) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(frame) = std::future::poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        if let Ok(data) = frame.expect("a part").into_data() {
            out.extend(data);
        }
    }
    out
}

/// A server that tells what it was asked. Returns its port and how many connections it had.
const SERIAL: u64 = 77;

/// A list of an authority with revoked certificates.
fn revoked(authority: &rcgen::Issuer<'static, rcgen::KeyPair>, serial: u64, until: i32) -> Vec<u8> {
    let list = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2020, 1, 1),
        next_update: rcgen::date_time_ymd(until, 1, 1),
        crl_number: 1.into(),
        issuing_distribution_point: None,
        revoked_certs: vec![rcgen::RevokedCertParams {
            serial_number: serial.into(),
            revocation_time: rcgen::date_time_ymd(2020, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };
    list.signed_by(authority).expect("a list").der().to_vec()
}

/// Answers every request with the same bytes. Returns the port.
async fn lists(content: Vec<u8>, asked: Rc<Cell<usize>>) -> u16 {
    let listener = TcpListener::bind((LOCAL, 0)).await.expect("a port");
    let port = listener.local_addr().expect("an address").port();
    spawn_local(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            asked.set(asked.get() + 1);
            let _ = stream.read(&mut [0; 1000]).await;
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", content.len());
            let _ = stream.write_all(&[head.as_bytes(), &content].concat()).await;
        }
    });
    port
}

struct Origin {
    address: SocketAddr,
    connections: Rc<Cell<usize>>,
    /// Bytes made for `/big`.
    made: Rc<Cell<usize>>,
    /// Ends connections after each answer, without a word.
    rude: Rc<Cell<bool>>,
}

impl Origin {
    /// `list` is where its certificate says that the revoked ones are.
    async fn start(
        authority: &rcgen::Issuer<'static, rcgen::KeyPair>,
        names: &[&str],
        protocols: &[&[u8]],
        list: &str,
    ) -> Origin {
        let key = rcgen::KeyPair::generate().expect("a key");
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut certificate = rcgen::CertificateParams::new(names).expect("names");
        certificate.serial_number = Some(SERIAL.into());
        certificate.crl_distribution_points = vec![rcgen::CrlDistributionPoint { uris: vec![list.into()] }];
        let certificate = certificate.signed_by(&key, authority);
        let private = PrivateKeyDer::try_from(key.serialize_der()).expect("a key");
        let config = rustls::ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions();
        let mut config = config
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![certificate.expect("a certificate").der().clone()], private)
            .expect("a certificate");
        config.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
        let tls = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind((LOCAL, 0)).await.expect("a port");
        let origin = Origin {
            address: listener.local_addr().expect("an address"),
            connections: Rc::default(),
            made: Rc::default(),
            rude: Rc::default(),
        };
        let (connections, made, rude) = (origin.connections.clone(), origin.made.clone(), origin.rude.clone());
        spawn_local(async move {
            while let Ok((stream, _)) = listener.accept().await {
                connections.set(connections.get() + 1);
                let (tls, made, rude) = (tls.clone(), made.clone(), rude.clone());
                spawn_local(async move {
                    let Ok(stream) = tls.accept(stream).await else { return };
                    let is_two = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                    let answered = Rc::new(tokio::sync::Notify::new());
                    let told = answered.clone();
                    let service = service_fn(move |request| {
                        let (made, told) = (made.clone(), told.clone());
                        async move {
                            let response = tell(request, &made).await;
                            told.notify_one();
                            Ok::<_, Infallible>(response)
                        }
                    });
                    if is_two {
                        let _ = hyper::server::conn::http2::Builder::new(Local)
                            .serve_connection(Io::new(stream), service)
                            .await;
                        return;
                    }
                    let server = hyper::server::conn::http1::Builder::new();
                    let serving = server.serve_connection(Io::new(stream), service).with_upgrades();
                    let end = async {
                        loop {
                            answered.notified().await;
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            if rude.get() {
                                return;
                            }
                        }
                    };
                    tokio::select! { _ = serving => {}, () = end => {} }
                });
            }
        });
        origin
    }
}

/// Method, address and headers as text, then the content.
async fn tell(mut request: Request<Incoming>, made: &Rc<Cell<usize>>) -> Response<Content> {
    if request.uri().path() == "/big" {
        return Response::new(Content { left: 1 << 30, text: None, made: made.clone() });
    }
    if request.uri().path() == "/ws" && request.headers().contains_key(header::UPGRADE) {
        let upgrade = hyper::upgrade::on(&mut request);
        spawn_local(async move {
            let mut stream = Raw(upgrade.await.expect("another protocol"));
            let mut block = [0; 5];
            stream.read_exact(&mut block).await.expect("a message");
            block.make_ascii_uppercase();
            stream.write_all(&block).await.expect("an answer");
            stream.flush().await.expect("sent");
        });
        let response = Response::builder().status(101).header("connection", "upgrade").header("upgrade", "websocket");
        return response.body(Content::text("")).expect("a response");
    }
    let mut text = format!("{} {} {:?}\n", request.method(), request.uri(), request.version());
    for (name, value) in request.headers() {
        text += &format!("{name}: {}\n", value.to_str().unwrap_or("?"));
    }
    let content = all(request.into_body()).await;
    text += &format!("\n{}", String::from_utf8_lossy(&content));
    let response = Response::builder()
        .header("alt-svc", "h3=\":443\"")
        .header("set-cookie", "a=1")
        .header("x-other", "yes")
        .header("keep-alive", "timeout=5");
    response.body(Content::text(text)).expect("a response")
}

/// Answers for the DNS process.
struct Names {
    blocked: RefCell<BTreeMap<String, String>>,
    addresses: RefCell<BTreeMap<String, Vec<IpAddr>>>,
    group: RefCell<Option<String>>,
    paused: Cell<bool>,
    /// Hosts that lead to a blocked name.
    closed: RefCell<BTreeSet<String>>,
}

struct Shared(Rc<Names>);

impl Directory for Shared {
    async fn judge(&self, _: IpAddr, host: &str) -> Result<Verdict, String> {
        let group = self.0.group.borrow().clone();
        Ok(Verdict {
            inspects: group.is_some(),
            group: group.unwrap_or_default(),
            paused: self.0.paused.get(),
            blocked: self.0.blocked.borrow().get(host).cloned(),
        })
    }

    async fn resolve(&self, _: IpAddr, host: &str, open: bool) -> Result<Vec<IpAddr>, String> {
        if !open && self.0.closed.borrow().contains(host) {
            return Err("The network does not allow it.".into());
        }
        self.0.addresses.borrow().get(host).cloned().ok_or_else(|| "The host does not exist.".into())
    }
}

struct World {
    gateway: Rc<Gateway<Shared>>,
    address: SocketAddr,
    plain: SocketAddr,
    names: Rc<Names>,
    /// The authority of the gateway, for clients.
    root: String,
    one: Origin,
    two: Origin,
    /// How often somebody has asked for the list of revoked certificates.
    asked: Rc<Cell<usize>>,
}

/// `{one}` and `{two}` in the rules are the ports of a server with HTTP/1.1 and one with HTTP/2. The gateway
/// always uses port 443 for hosts, so here all hosts are reached through a reroute with the login.
async fn world(rules: &str) -> World {
    world_with(rules, |authority| revoked(authority, SERIAL + 1, 2090)).await
}

async fn world_with(rules: &str, list: impl FnOnce(&rcgen::Issuer<'static, rcgen::KeyPair>) -> Vec<u8>) -> World {
    let key = rcgen::KeyPair::generate().expect("a key");
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let roots = ca.self_signed(&key).expect("a certificate").pem();
    let issuer = rcgen::Issuer::new(ca, key);
    let asked: Rc<Cell<usize>> = Rc::default();
    let list = format!("http://lists.example:{}/a.crl", lists(list(&issuer), asked.clone()).await);
    let one = Origin::start(&issuer, &["one.example", "www.example.com"], &[b"http/1.1"], &list).await;
    let two = Origin::start(&issuer, &["two.example"], &[b"h2", b"http/1.1"], &list).await;
    let rules = rules
        .replace("{one}", &format!("https://one.example:{}", one.address.port()))
        .replace("{two}", &format!("https://two.example:{}", two.address.port()))
        .replace("{wrong}", &format!("https://wrong.example:{}", one.address.port()));
    let config = format!("[[upstream]]\nurl = \"udp://192.0.2.53\"\n[[group]]\nname = \"managed\"\n{rules}");
    let config = Config::parse(&config).expect("a configuration");
    let root = Root::new(SystemTime::now()).expect("a root");
    let authority = sign(&root, config.url_hosts(), SystemTime::now()).expect("an authority");
    let signer = Signer::open(&authority, SystemTime::now()).expect("a signer");
    let listener = bind((LOCAL, 0).into()).expect("a port");
    let plain = bind((LOCAL, 0).into()).expect("a port");
    let hosts = ["one.example", "two.example", "wrong.example", "www.example.com", "lists.example"];
    let names = Rc::new(Names {
        blocked: RefCell::default(),
        addresses: RefCell::new(hosts.iter().map(|host| (host.to_string(), vec![LOCAL])).collect()),
        group: RefCell::new(Some("managed".into())),
        paused: Cell::default(),
        closed: RefCell::default(),
    });
    let plan = Plan::new(&config, vec!["192.0.2.1".parse().expect("an address")]).expect("a plan");
    let roots = authorities(roots.as_bytes()).expect("roots");
    let gateway = Gateway::new(Shared(names.clone()), plan, Some(signer), roots).expect("a gateway");
    let world = World {
        gateway: gateway.clone(),
        address: listener.local_addr().expect("an address"),
        plain: plain.local_addr().expect("an address"),
        names,
        root: root.certificate,
        one,
        two,
        asked,
    };
    spawn_local(gateway.clone().serve(listener));
    spawn_local(gateway.serve_plain(plain));
    world
}

const RULES: &str = "
[[url_rule]]
host = \"www.example.com\"
path = \"/tools/*.exe\"
action = \"block\"
[[url_rule]]
host = \"www.example.com\"
path = \"/old/**\"
action = \"redirect\"
to = \"https://new.example/x?y=1\"
status = 307
[[url_rule]]
host = \"www.example.com\"
path = \"/mirror/**\"
action = \"reroute\"
to = \"{two}\"
private = true
[[url_rule]]
host = \"www.example.com\"
path = \"/public/**\"
action = \"block\"
groups = [\"default\"]
[[url_rule]]
host = \"www.example.com\"
path = \"/two/**\"
action = \"reroute\"
to = \"{two}\"
private = true
keep_login = true
[[url_rule]]
host = \"www.example.com\"
path = \"/wrong/**\"
action = \"reroute\"
to = \"{wrong}\"
private = true
[[url_rule]]
host = \"www.example.com\"
path = \"/inside/**\"
action = \"reroute\"
to = \"{one}\"
[[url_rule]]
host = \"www.example.com\"
path = \"/domain/**\"
action = \"allow\"
[[url_rule]]
host = \"www.example.com\"
action = \"reroute\"
to = \"{one}\"
private = true
keep_login = true
";

fn run(test: impl AsyncFnOnce()) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
    LocalSet::new().block_on(&runtime, async {
        timeout(Duration::from_secs(60), test()).await.expect("no end within a minute");
    });
}

impl World {
    async fn tls(&self, name: &str, protocols: &[&[u8]]) -> std::io::Result<TlsStream<TcpStream>> {
        let config = client(authorities(self.root.as_bytes()).expect("a root"), protocols).expect("a client");
        let stream = TcpStream::connect(self.address).await?;
        TlsConnector::from(config).connect(ServerName::try_from(name.to_string()).expect("a name"), stream).await
    }

    /// Sends bytes as they are and returns everything that comes back within a moment.
    async fn raw(&self, request: &[u8]) -> String {
        let mut stream = self.tls("www.example.com", &[b"http/1.1"]).await.expect("a connection");
        stream.write_all(request).await.expect("sent");
        let mut out = Vec::new();
        let _ = timeout(Duration::from_millis(400), stream.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn one(&self) -> http1::SendRequest<Content> {
        let stream = self.tls("www.example.com", &[b"http/1.1"]).await.expect("a connection");
        let (sender, connection) = http1::handshake(Io::new(stream)).await.expect("HTTP/1.1");
        spawn_local(connection.with_upgrades());
        sender
    }

    async fn two(&self) -> http2::SendRequest<Content> {
        let stream = self.tls("www.example.com", &[b"h2"]).await.expect("a connection");
        let (sender, connection) = http2::handshake(Local, Io::new(stream)).await.expect("HTTP/2");
        spawn_local(connection);
        sender
    }

    /// A request over HTTP/2: status, headers and text of the answer.
    async fn get(&self, target: &str) -> (StatusCode, hyper::HeaderMap, String) {
        let request = Request::get(format!("https://www.example.com{target}"))
            .header("cookie", "secret=1")
            .header("cookie", "more=2")
            .header("authorization", "Basic abc");
        let response = self.two().await.send_request(request.body(Content::text("")).expect("a request")).await;
        let (head, body) = response.expect("an answer").into_parts();
        (head.status, head.headers, String::from_utf8(all(body).await).expect("text"))
    }
}

#[test]
fn requests_pass_in_all_versions_of_http() {
    run(async || {
        let world = world(RULES).await;
        for (path, version) in [("/a/b?c=%20d&e", "HTTP/1.1"), ("/two/a?c=%20d&e", "HTTP/2.0")] {
            let head = |uri: String| {
                Request::post(uri)
                    .header("x-own", "1")
                    .header("x-original-url", "/tools/a.exe")
                    .header("te", "trailers, gzip")
                    .header("cookie", "a=1")
                    .header("cookie", "b=2")
            };
            let request = head(format!("https://www.example.com{path}")).body(Content::text("content")).expect("sound");
            let two = world.two().await.send_request(request).await.expect("an answer");
            let request = head(path.into())
                .header("host", "WWW.example.com:443")
                .header("connection", "keep-alive, x-hop")
                .header("x-hop", "1")
                .header("keep-alive", "timeout=5")
                .body(Content::text("content"));
            let one = world.one().await.send_request(request.expect("sound")).await.expect("an answer");
            for response in [two, one] {
                assert_eq!(response.status(), 200);
                let headers = response.headers();
                assert_eq!(headers.get("x-other").expect("a header"), "yes");
                assert!(headers.contains_key("set-cookie"));
                assert!(!headers.contains_key("alt-svc") && !headers.contains_key("keep-alive"));
                let text = String::from_utf8(all(response.into_body()).await).expect("text");
                let lines: Vec<&str> = text.lines().collect();
                let first = lines[0];
                assert!(first.starts_with("POST ") && first.ends_with(version) && first.contains(path), "{first}");
                assert!(text.ends_with("\n\ncontent") && lines.contains(&"x-own: 1"), "{text}");
                for name in ["x-original-url", "x-hop", "keep-alive", "te: trailers, gzip", "upgrade"] {
                    assert!(!text.contains(name), "{name}: {text}");
                }
                if version == "HTTP/1.1" {
                    let host = format!("host: one.example:{}", world.one.address.port());
                    assert!(lines.contains(&"cookie: a=1; b=2") && lines.contains(&&*host), "{text}");
                    assert!(!text.contains("te: "), "{text}");
                } else {
                    assert!(text.contains("cookie: a=1") && !text.contains("host: "), "{text}");
                }
            }
        }
    });
}

#[test]
fn every_action() {
    run(async || {
        let world = world(RULES).await;
        let (status, headers, text) = world.get("/tools/setup.exe?a=1").await;
        assert_eq!(status, 403);
        assert!(text.contains("url_rule 1 for www.example.com"), "{text}");
        assert!(headers["content-security-policy"].to_str().expect("text").starts_with("default-src 'none'"));
        assert_eq!(headers["cache-control"], "no-store");

        let (status, headers, _) = world.get("/old/a").await;
        assert!(status == 307 && headers["location"] == "https://new.example/x?y=1");

        // The other server sees nothing of the login and cannot set one.
        let (status, headers, text) = world.get("/mirror/a?b=1").await;
        assert_eq!(status, 200);
        assert!(text.starts_with("GET https://two.example:") && text.contains("/mirror/a?b=1 HTTP/2.0"), "{text}");
        assert!(!text.contains("cookie") && !text.contains("authorization"), "{text}");
        assert!(!headers.contains_key("set-cookie"));
        let (_, headers, text) = world.get("/two/a").await;
        assert!(text.contains("cookie: secret=1") && text.contains("authorization: Basic abc"), "{text}");
        assert!(headers.contains_key("set-cookie"));

        // Rules of other groups.
        assert_eq!(world.get("/public/a").await.0, 200);
        world.names.group.replace(Some("default".into()));
        assert_eq!(world.get("/public/a").await.0, 403);
        // A device that must not be here.
        world.names.group.replace(None);
        let (status, _, text) = world.get("/a").await;
        assert!(status == 403 && text.contains("do not go through"), "{text}");
        let counters = world.gateway.counters();
        assert_eq!((counters.blocked, counters.redirected, counters.refused), (2, 4, 1));
    });
}

/// The same address, once for each action and group. Without a rule, the domain is blocked.
#[test]
fn every_action_counts_only_for_its_groups() {
    run(async || {
        let world = world(RULES).await;
        world.names.blocked.borrow_mut().insert("www.example.com".into(), "list x".into());
        let two = format!("https://two.example:{}", world.two.address.port());
        for (action, more, expected) in [
            // Nobody listens on port 443 here, so "no connection" shows that the request would have passed.
            ("allow", String::new(), 502),
            ("block", String::new(), 403),
            ("redirect", "to = \"https://new.example/\"\n".into(), 302),
            ("reroute", format!("to = \"{two}\"\nprivate = true\n"), 200),
        ] {
            let text = format!(
                "[[upstream]]\nurl = \"udp://192.0.2.53\"\n[[group]]\nname = \"managed\"\n[[group]]\nname = \"others\"\n\
                 [[url_rule]]\nhost = \"www.example.com\"\npath = \"/a\"\ngroups = [\"managed\"]\naction = \"{action}\"\n{more}"
            );
            let config = Config::parse(&text).expect("a configuration");
            world.gateway.set_plan(Plan::new(&config, Vec::new()).expect("a plan"));
            for (group, status, reason) in [("managed", expected, "url_rule 1"), ("others", 403, "list x")] {
                world.names.group.replace(Some(group.into()));
                let (found, _, text) = world.get("/a").await;
                assert_eq!(found, status, "{action} for {group}: {text}");
                assert!(found != 403 || text.contains(reason), "{action} for {group}: {text}");
            }
        }
    });
}

#[test]
fn tricks_with_addresses_fail_here_too() {
    run(async || {
        let world = world(RULES).await;
        for target in
            ["/tools/a.exe", "/x/../tools/a.exe", "/tools/a%2eexe", "/tools/a.exe;x", "//tools/a.exe", "/Tools/a.EXE"]
        {
            assert_eq!(world.get(target).await.0, 403, "{target}");
        }
        assert_eq!(world.get("/tools/a%00.exe").await.0, 400);
        let request = "GET /x\\..\\tools\\a.exe HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
        let answer = world.raw(request.as_bytes()).await;
        assert!(answer.starts_with("HTTP/1.1 4"), "{answer}");
        assert_eq!((world.one.connections.get(), world.two.connections.get()), (0, 0));
    });
}

#[test]
fn a_blocked_domain_with_one_open_path() {
    run(async || {
        let world = world(RULES).await;
        world.names.blocked.borrow_mut().insert("www.example.com".into(), "list <script>ads".into());
        // Nobody listens on port 443 here, so "no connection" shows that the request would have passed.
        assert_eq!(world.get("/domain/a").await.0, 502);
        let open = "[[url_rule]]\nhost = \"www.example.com\"\npath = \"/domain/**\"\naction = \"allow\"\n";
        let config = format!("[[upstream]]\nurl = \"udp://192.0.2.53\"\n{open}");
        let config = Config::parse(&config).expect("a configuration");
        world.gateway.set_plan(Plan::new(&config, Vec::new()).expect("a plan"));
        assert_eq!(world.get("/domain/a").await.0, 502);
        for target in ["/", "/domain/../a", "/domain/..;/a"] {
            let (status, _, text) = world.get(target).await;
            assert!(status == 403 && text.contains("Reason: list &lt;script&gt;ads"), "{target}: {text}");
        }
        world.names.blocked.borrow_mut().clear();
        assert_eq!(world.get("/").await.0, 502);
    });
}

#[test]
fn servers_must_be_the_right_ones() {
    run(async || {
        let world = world(RULES).await;
        let (status, _, text) = world.get("/wrong/a").await;
        assert!(status == 502 && text.contains("certificate"), "{text}");
        let (status, _, text) = world.get("/inside/a").await;
        assert!(status == 502 && text.contains("private network"), "{text}");
        // An answer that leads back to the gateway.
        world.names.addresses.borrow_mut().insert("one.example".into(), vec!["192.0.2.1".parse().expect("sound")]);
        let (status, _, text) = world.get("/a").await;
        assert!(status == 502 && text.contains("no address"), "{text}");
        world.names.addresses.borrow_mut().clear();
        let (status, _, text) = world.get("/a").await;
        assert!(status == 502 && text.contains("does not exist"), "{text}");
        assert_eq!(world.gateway.counters().failed, 4);
        // Hosts without a rule have no certificate.
        assert!(world.tls("example.com", &[b"h2"]).await.is_err());
        world.gateway.set_signer(None);
        assert!(world.tls("www.example.com", &[b"h2"]).await.is_err());
    });
}

/// The server is the right one, but its authority has another opinion about it.
#[test]
fn a_revoked_certificate_is_refused() {
    run(async || {
        let world = world_with(RULES, |authority| revoked(authority, SERIAL, 2090)).await;
        for target in ["/a", "/two/a", "/a"] {
            let (status, _, text) = world.get(target).await;
            assert!(status == 502 && text.contains("revoked"), "{target}: {text}");
        }
        assert_eq!((world.one.connections.get(), world.asked.get()), (2, 2), "one question for each certificate");
    });
}

#[test]
fn a_list_that_says_nothing_closes_nothing_but_is_counted() {
    run(async || {
        // A sound list: one question for each server, however many connections there are.
        let sound = world(RULES).await;
        for target in ["/a", "/two/a", "/b"] {
            assert_eq!(sound.get(target).await.0, 200, "{target}");
        }
        assert_eq!((sound.asked.get(), sound.gateway.counters().unasked), (2, 0));

        let foreign = |_: &_| {
            let key = rcgen::KeyPair::generate().expect("a key");
            revoked(&rcgen::Issuer::new(rcgen::CertificateParams::default(), key), SERIAL, 2090)
        };
        type List = Box<dyn FnOnce(&rcgen::Issuer<'static, rcgen::KeyPair>) -> Vec<u8>>;
        let cases: [(&str, List); 4] = [
            ("of another authority", Box::new(foreign)),
            ("too old", Box::new(|authority| revoked(authority, SERIAL, 2021))),
            ("too long", Box::new(|_| vec![0; (4 << 20) + 1])),
            ("damaged", Box::new(|authority| revoked(authority, SERIAL, 2090)[1..].to_vec())),
        ];
        for (what, list) in cases {
            let world = world_with(RULES, list).await;
            assert_eq!(world.get("/a").await.0, 200, "{what}");
            assert_eq!(world.gateway.counters().unasked, 1, "{what}");
        }
    });
}

/// What is known as request smuggling: the gateway and the server must never see different requests.
#[test]
fn no_request_hides_in_another_one() {
    run(async || {
        let world = world(RULES).await;
        let head = "Host: www.example.com\r\n";
        let hidden = "GET /tools/a.exe HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
        let refused = |status: &str, answer: &str| {
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status}")) && answer.matches("HTTP/1.1 ").count() == 1,
                "{answer}"
            );
        };
        for (request, status) in [
            (format!("GET / HTTP/1.1\r\n{head}Host: other.example\r\n\r\n"), "400"),
            (format!("GET / HTTP/1.1\r\n{head}{head}\r\n"), "400"),
            ("GET / HTTP/1.1\r\n\r\n".into(), "400"),
            ("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n".into(), "421"),
            (format!("GET https://other.example/ HTTP/1.1\r\n{head}\r\n"), "421"),
            (format!("GET http://www.example.com/ HTTP/1.1\r\n{head}\r\n"), "400"),
            (format!("CONNECT www.example.com:443 HTTP/1.1\r\n{head}\r\n"), "4"),
            (format!("POST / HTTP/1.1\r\n{head}Content-Length: 5\r\nContent-Length: 6\r\n\r\n{hidden}"), "400"),
            (format!("POST / HTTP/1.1\r\n{head}Content-Length: 5, 5\r\n\r\n{hidden}"), "400"),
            (format!("POST / HTTP/1.1\r\n{head}Content-Length: +5\r\n\r\n{hidden}"), "400"),
            (format!("POST / HTTP/1.1\r\n{head}Content-Length : 5\r\n\r\n{hidden}"), "400"),
            (format!("POST / HTTP/1.1\r\n{head}Transfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n{hidden}"), "400"),
            (format!("POST / HTTP/1.1\r\n{head}Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n{hidden}"), "400"),
            (format!("POST / HTTP/1.0\r\n{head}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n{hidden}"), "400"),
            (format!("GET / HTTP/1.1\r\n{head}X: a\r\n b: c\r\n\r\n"), "400"),
            (format!("GET / HTTP/1.1\r\n{head}X\0: a\r\n\r\n"), "400"),
        ] {
            refused(status, &world.raw(request.as_bytes()).await);
        }
        assert_eq!(world.one.connections.get(), 0, "something has reached the server");

        // Two lengths: the one of the standard counts, the server gets only that, and the connection ends. So
        // what follows is no request any more.
        for lengths in [
            "Content-Length: 4\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked\r\nContent-Length: 4",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
        ] {
            let request = format!("POST /a HTTP/1.1\r\n{head}{lengths}\r\n\r\n3\r\nabc\r\n0\r\n\r\n{hidden}");
            let answer = world.raw(request.as_bytes()).await;
            assert_eq!(answer.matches("HTTP/1.1 200").count(), 1, "{lengths}: {answer}");
            assert!(!answer.contains("HTTP/1.1 403") && answer.contains("abc"), "{lengths}: {answer}");
            assert!(!answer.contains("content-length: 4"), "{lengths}: {answer}");
        }
        // Without tricks, two requests in one connection are two requests, and both are checked.
        let request = format!("POST /a HTTP/1.1\r\n{head}Content-Length: 3\r\n\r\nabc{hidden}");
        let answer = world.raw(request.as_bytes()).await;
        assert!(answer.contains("HTTP/1.1 200") && answer.contains("HTTP/1.1 403"), "{answer}");
    });
}

#[test]
fn a_large_download_waits_for_the_client() {
    run(async || {
        let world = world(&RULES.replace("/two/**", "/big2/**")).await;
        let mut one = world.one().await;
        let request = Request::get("/big").header("host", "www.example.com").body(Content::text(""));
        let response = one.send_request(request.expect("sound")).await.expect("an answer");
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        // The client reads a little and then nothing more.
        std::future::poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let before = world.one.made.get();
        // Everything between the two ends: buffers of the system, of TLS and of HTTP.
        assert!(before < 16 << 20, "{before} bytes are somewhere");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(world.one.made.get(), before, "it goes on without the client");
        for _ in 0..4000 {
            std::future::poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await;
        }
        assert!(world.one.made.get() > before, "it does not go on with the client");
    });
}

#[test]
fn websocket() {
    run(async || {
        let world = world(RULES).await;
        for (path, status) in [("/ws", 101), ("/tools/a.exe", 403)] {
            let request = Request::get(path)
                .header("host", "www.example.com")
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .body(Content::text(""));
            let mut response = world.one().await.send_request(request.expect("sound")).await.expect("an answer");
            assert_eq!(response.status(), status);
            if status == 101 {
                let mut stream = Raw(hyper::upgrade::on(&mut response).await.expect("another protocol"));
                stream.write_all(b"hello").await.expect("sent");
                let mut block = [0; 5];
                stream.read_exact(&mut block).await.expect("an answer");
                assert_eq!(&block, b"HELLO");
            }
        }
    });
}

#[test]
fn connections_are_used_again_and_replaced() {
    run(async || {
        let world = world(RULES).await;
        let ask = |path: &str| {
            let request = Request::get(path).header("host", "www.example.com").version(Version::HTTP_11);
            request.body(Content::text("")).expect("sound")
        };
        let mut one = world.one().await;
        for _ in 0..5 {
            one.ready().await.expect("open");
            let response = one.send_request(ask("/a")).await.expect("an answer");
            all(response.into_body()).await;
        }
        assert_eq!(world.one.connections.get(), 1);
        // The server ends the connection between two requests, and nobody notices.
        world.one.rude.set(true);
        for count in 1..4 {
            one.ready().await.expect("open");
            let response = one.send_request(ask("/a")).await.expect("an answer");
            assert_eq!(response.status(), 200, "request {count}");
            all(response.into_body()).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        assert!(world.one.connections.get() >= 3);
        // Many at once share one connection with HTTP/2.
        let two = world.two().await;
        let all_at_once: Vec<_> = (0..40)
            .map(|_| {
                let mut two = two.clone();
                spawn_local(async move {
                    let request = Request::get("https://www.example.com/two/x").body(Content::text(""));
                    two.send_request(request.expect("sound")).await.expect("an answer").status()
                })
            })
            .collect();
        for task in all_at_once {
            assert_eq!(task.await.expect("an end"), 200);
        }
        assert_eq!(world.two.connections.get(), 1);
    });
}

#[test]
fn without_encryption_there_is_only_a_way_to_encryption() {
    run(async || {
        let world = world(RULES).await;
        for (request, expected) in [
            (
                "GET /tools/a.exe?b HTTP/1.1\r\nHost: www.example.com\r\n\r\n",
                "location: https://www.example.com/tools/a.exe?b",
            ),
            ("GET / HTTP/1.1\r\nHost: www.example.com:80\r\n\r\n", "location: https://www.example.com/\r"),
            ("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n", "HTTP/1.1 404"),
            ("GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 404"),
        ] {
            let mut stream = TcpStream::connect(world.plain).await.expect("a connection");
            stream.write_all(request.as_bytes()).await.expect("sent");
            let mut out = String::new();
            stream.read_to_string(&mut out).await.expect("an answer");
            assert!(out.contains(expected), "{request}: {out}");
        }
    });
}

#[test]
fn one_client_cannot_take_all_places() {
    run(async || {
        let world = world(RULES).await;
        let mut open = Vec::new();
        for _ in 0..128 {
            open.push(world.tls("www.example.com", &[b"h2"]).await.expect("a place"));
        }
        assert!(world.tls("www.example.com", &[b"h2"]).await.is_err());
        open.truncate(100);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(world.tls("www.example.com", &[b"h2"]).await.is_ok());
    });
}

/// A device that shall be inspected finds the certificate at the address of the gateway. Nobody else does.
#[test]
fn the_certificate_is_there_only_for_whom_it_is_meant() {
    run(async || {
        let world = world(RULES).await;
        let get = async |path: &str, host: &str| {
            let mut stream = TcpStream::connect(world.plain).await.expect("connected");
            let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            stream.write_all(request.as_bytes()).await.expect("sent");
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.expect("an answer");
            reply
        };
        let root = CertificateDer::from_pem_slice(world.root.as_bytes()).expect("a certificate");
        for host in ["192.0.2.1", "192.0.2.1:80"] {
            let page = String::from_utf8(get("/", host).await).expect("text");
            assert!(page.starts_with("HTTP/1.1 200") && page.contains(&fingerprint(&root)), "{page}");
            assert!(page.contains("read what this device exchanges") && !page.contains("<script"), "{page}");
        }
        let file = get("/root.crt", "192.0.2.1").await;
        assert!(file.ends_with(&root), "{}", file.escape_ascii());
        assert!(!file.windows(7).any(|part| part == b"PRIVATE"));
        // The address of somebody else.
        assert!(get("/root.crt", "192.0.2.2").await.starts_with(b"HTTP/1.1 404"));
        world.names.group.replace(None);
        for path in ["/", "/root.crt"] {
            let reply = get(path, "192.0.2.1").await;
            assert!(reply.starts_with(b"HTTP/1.1 403") && !reply.ends_with(&root), "{path}");
        }
        world.gateway.set_signer(None);
        assert!(get("/root.crt", "192.0.2.1").await.starts_with(b"HTTP/1.1 404"));
    });
}

/// The certificate may still be for this host: it changes later than the configuration.
#[test]
fn nobody_looks_at_an_exception() {
    run(async || {
        let world = world(RULES).await;
        assert!(world.tls("www.example.com", &[b"h2"]).await.is_ok());
        let text = "[[upstream]]\nurl = \"udp://192.0.2.53\"\n[gateway]\nlisten = [\"192.0.2.1:443\"]\nno_inspection = [\"||example.com^\"]\n\
             [[url_rule]]\nhost = \"www.example.com\"\npath = \"/a\"\naction = \"block\"\n";
        let plan = Plan::new(&Config::parse(text).expect("a configuration"), Vec::new()).expect("a plan");
        world.gateway.set_plan(plan);
        assert!(world.tls("www.example.com", &[b"h2"]).await.is_err());
        assert_eq!(world.gateway.refused(), []);
    });
}

#[test]
fn refused_certificates_are_counted_only_for_hosts_that_have_one() {
    run(async || {
        let mut world = world(RULES).await;
        world.get("/a").await;
        assert_eq!(world.gateway.refused(), []);
        let right = std::mem::replace(&mut world.root, Root::new(SystemTime::now()).expect("a root").certificate);
        for host in ["www.example.com", "www.example.com", "other.example"] {
            assert!(world.tls(host, &[b"h2"]).await.is_err());
        }
        world.root = right;
        world.get("/a").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let expected = RefusedHost { host: "www.example.com".into(), connections: 2, devices: 1 };
        assert_eq!(world.gateway.refused(), [expected]);
    });
}
