//! Lists are loaded from a real HTTPS server, and nothing that a provider does stops the filtering.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use pacod_gate_control::{Store, Updater};
use pacod_gate_policy::{Action, Policy};
use pacod_gate_wire::{Builder, HEADER, Name, Query};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

/// Answers by path: complete HTTP answers.
type Pages = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// A DNS server that knows one address for every name, and a web server with an own authority.
struct World {
    place: PathBuf,
    dns: SocketAddr,
    web: SocketAddr,
    pages: Pages,
    requests: Arc<Mutex<Vec<String>>>,
}

impl World {
    fn new() -> World {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let place = std::env::temp_dir().join(format!("pacod-gate-update-{}-{number}", std::process::id()));
        fs::create_dir(&place).expect("a new directory");

        let mut parameters = rcgen::CertificateParams::new(Vec::new()).expect("possible");
        parameters.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().expect("a key");
        let ca = parameters.self_signed(&ca_key).expect("signed");
        fs::write(place.join("ca.pem"), ca.pem()).expect("written");
        let issuer = rcgen::Issuer::new(parameters, ca_key);
        let key = rcgen::KeyPair::generate().expect("a key");
        let leaf = rcgen::CertificateParams::new(vec!["lists.example".to_string()]).expect("a name");
        let leaf = leaf.signed_by(&key, &issuer).expect("signed");
        #[expect(deprecated, reason = "see docs/adr/0017")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)
            .expect("a fitting key");

        let listener = TcpListener::bind("127.0.0.1:0").expect("a socket");
        let web = listener.local_addr().expect("an address");
        let (pages, requests): (Pages, Arc<Mutex<Vec<String>>>) = Default::default();
        let (shown, seen, tls) = (pages.clone(), requests.clone(), Arc::new(tls));
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (shown, seen, tls) = (shown.clone(), seen.clone(), tls.clone());
                thread::spawn(move || {
                    let connection = rustls::ServerConnection::new(tls).expect("a connection");
                    let mut stream = rustls::StreamOwned::new(connection, stream);
                    let (mut request, mut buffer) = (Vec::new(), [0; 1000]);
                    while !request.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut buffer) {
                            Ok(length @ 1..) => request.extend(&buffer[..length]),
                            // A client that does not trust the certificate.
                            _ => return,
                        }
                    }
                    let request = String::from_utf8(request).expect("text");
                    let path = request.split(' ').nth(1).expect("a path").to_string();
                    seen.lock().expect("no panic").push(request);
                    let page = shown.lock().expect("no panic").get(&path).cloned();
                    let _ = stream.write_all(&page.unwrap_or_else(|| answer("404 Not Found", "", "")));
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                });
            }
        });

        let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let dns = socket.local_addr().expect("an address");
        thread::spawn(move || {
            let mut buffer = [0; 1500];
            while let Ok((length, client)) = socket.recv_from(&mut buffer) {
                let query = Query::parse(&buffer[..length]).expect("valid");
                let mut out = [0; 600];
                let question = &buffer[HEADER..query.question.end];
                let mut builder = Builder::new(&mut out, query.header.id, 0x8180, question).expect("room");
                if query.question.qtype == 1 {
                    let address = |data: &mut Builder| data.bytes(&[127, 0, 0, 1]);
                    builder.record(1, &query.question.name, 1, 1, 300, address).expect("room");
                }
                let length = builder.finish();
                socket.send_to(&out[..length], client).expect("sent");
            }
        });
        World { place, dns, web, pages, requests }
    }

    fn store(&self) -> Store {
        Store::new(self.place.join("state"))
    }

    fn page(&self, path: &str, content: Vec<u8>) {
        self.pages.lock().expect("no panic").insert(path.into(), content);
    }

    fn run(&self, args: &[&str]) -> Output {
        let state = self.place.join("state");
        let program = Command::new(env!("CARGO_BIN_EXE_pacod-gate")).args(args).arg("--state").arg(state).output();
        program.expect("the program starts")
    }

    /// Applies a configuration with these lists.
    fn apply(&self, lists: &[(&str, &str)], more: &str) -> Output {
        let mut text = format!(
            "[[upstream]]\nurl = \"udp://{}\"\n[updates]\nca_file = \"{}\"\n{more}\n",
            self.dns,
            self.place.join("ca.pem").display()
        );
        let mut names = Vec::new();
        for (name, url) in lists {
            let private = if url.contains("public") { "" } else { "private = true\n" };
            text += &format!("[[list]]\nname = \"{name}\"\naction = \"block\"\nurl = \"{url}\"\n{private}");
            names.push(format!("\"{name}\""));
        }
        text += &format!("[[group]]\nname = \"default\"\nlists = [{}]\n", names.join(", "));
        let file = self.place.join("config.toml");
        fs::write(&file, text).expect("written");
        self.run(&["apply", file.to_str().expect("UTF-8")])
    }

    fn url(&self, path: &str) -> String {
        format!("https://lists.example:{}{path}", self.web.port())
    }

    fn blocks(&self, name: &str) -> bool {
        let policy = Policy::open(&self.store().current().join("policy")).expect("sound");
        policy.decide(0, &Name::from_text(name).expect("valid"), 1).action == Action::Block
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.place);
    }
}

fn answer(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}\r\n{body}", body.len()).into_bytes()
}

fn list(names: std::ops::Range<u32>) -> String {
    names.map(|number| format!("||n{number}.example^\n")).collect()
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&[&output.stdout[..], &output.stderr[..]].concat()).into_owned()
}

#[test]
fn a_list_is_loaded_and_loaded_again_only_if_it_has_changed() {
    let world = World::new();
    world.page("/a.txt", answer("200 OK", "ETag: \"one\"\r\n", &list(0..100)));
    let output = world.apply(&[("a", &world.url("/a.txt"))], "");
    assert!(output.status.success(), "{}", text(&output));
    assert!(world.blocks("x.n7.example") && !world.blocks("n100.example"));

    world.page("/a.txt", answer("304 Not Modified", "", ""));
    let output = world.run(&["update"]);
    assert!(output.status.success() && text(&output).contains("list a: nothing new"), "{}", text(&output));
    assert!(world.requests.lock().expect("no panic")[1].to_lowercase().contains("if-none-match: \"one\""));
    assert_eq!(world.store().active().expect("readable"), Some(1), "no new version without a reason");

    world.page("/a.txt", answer("200 OK", "ETag: \"two\"\r\n", &list(10..110)));
    let output = world.run(&["update"]);
    assert!(text(&output).contains("version 2 is active: 100 names"), "{}", text(&output));
    assert!(world.blocks("n105.example") && !world.blocks("n5.example"));
}

/// Work package 3.2: the failure of a provider leaves the filtering unchanged.
#[test]
fn a_failing_provider_changes_nothing() {
    let world = World::new();
    world.page("/a.txt", answer("200 OK", "", &list(0..100)));
    world.page("/b.txt", answer("200 OK", "", &list(200..300)));
    let output = world.apply(&[("a", &world.url("/a.txt")), ("b", &world.url("/b.txt"))], "");
    assert!(output.status.success(), "{}", text(&output));
    let whole = answer("200 OK", "", &list(0..90));
    for (page, expected) in [
        (answer("500 Internal Server Error", "", ""), "status 500"),
        (answer("404 Not Found", "", ""), "status 404"),
        (whole[..whole.len() - 50].to_vec(), "not complete"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n||a.b\r\n".to_vec(), "not complete"),
        (answer("200 OK", "", "<html><body>Please log in</body></html>"), "contains no names"),
        (answer("200 OK", "", ""), "contains no names"),
        (answer("200 OK", "Content-Encoding: gzip\r\n", "x"), "compressed"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 300000000\r\n\r\n".to_vec(), "larger than"),
        (answer("302 Found", "Location: http://lists.example/a.txt\r\n", ""), "only https://"),
        (answer("302 Found", "Location: /loop.txt\r\n", ""), "too often"),
        (b"nonsense\r\n\r\n".to_vec(), "failed"),
        (Vec::new(), "failed"),
    ] {
        world.page("/a.txt", page.clone());
        world.page("/loop.txt", page);
        let output = world.run(&["update"]);
        let shown = text(&output);
        assert_eq!(output.status.code(), Some(1), "{shown}");
        assert!(shown.contains(expected), "{shown}\nexpected: {expected}");
        assert_eq!(world.store().active().expect("readable"), Some(1));
        assert!(world.blocks("n5.example") && world.blocks("n205.example"));
    }
    // The other list is still updated.
    world.page("/b.txt", answer("200 OK", "", &list(210..310)));
    assert_eq!(world.run(&["update"]).status.code(), Some(1));
    assert!(world.blocks("n5.example") && world.blocks("n305.example"));
    let store = world.store();
    assert_eq!(Updater::new(&store, "unused").attempts().failures, 13);
}

#[test]
fn a_large_change_waits_for_confirmation() {
    let world = World::new();
    world.page("/a.txt", answer("200 OK", "", &list(0..100)));
    assert!(world.apply(&[("a", &world.url("/a.txt"))], "").status.success());
    world.page("/a.txt", answer("200 OK", "", &list(0..49)));
    let output = world.run(&["update"]);
    assert!(text(&output).contains("0 added, 51 removed, 100 before"), "{}", text(&output));
    assert!(world.blocks("n70.example"));
    assert!(text(&world.run(&["update", "--confirm"])).contains("version 2 is active"));
    assert!(!world.blocks("n70.example"));
}

#[test]
fn only_trusted_public_servers_are_asked() {
    let world = World::new();
    world.page("/public.txt", answer("200 OK", "", &list(0..10)));
    world.page("/a.txt", answer("307 Temporary Redirect", "Location: /b.txt#part\r\n", ""));
    world.page("/b.txt", answer("200 OK", "", &list(0..10)));
    let output = world.apply(&[("a", &world.url("/public.txt"))], "");
    assert!(text(&output).contains("private network"), "{}", text(&output));
    assert!(world.requests.lock().expect("no panic").is_empty(), "not even a connection");
    let other = world.url("/a.txt").replace("lists.example", "other.example");
    let output = world.apply(&[("a", &other)], "");
    assert!(text(&output).contains("certificate"), "a name that is not in the certificate: {}", text(&output));
    assert!(world.store().active().expect("readable").is_none());
    assert!(world.apply(&[("a", &world.url("/a.txt"))], "").status.success(), "a proper redirect");
}

#[test]
fn a_list_cannot_block_protected_names() {
    let world = World::new();
    let content = "||lists.example^\n||example^\n||deb.debian.org^\n||own.test^\n||ads.test^\n";
    world.page("/a.txt", answer("200 OK", "", content));
    let more = "protected = [\"||own.test^\"]";
    let output = world.apply(&[("a", &world.url("/a.txt"))], more);
    assert!(text(&output).contains("4 entries would block protected names"), "{}", text(&output));
    assert!(world.blocks("ads.test"));
    for name in ["lists.example", "deb.debian.org", "a.own.test"] {
        assert!(!world.blocks(name), "{name}");
    }
}
