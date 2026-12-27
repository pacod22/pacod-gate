//! A DNS server, a web server with lists, and the program.
#![allow(dead_code, reason = "not every test program uses everything")]

pub mod gate;
pub mod role;
pub mod syslog;

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use pacod_gate_control::Store;
use pacod_gate_policy::{Action, Policy};
use pacod_gate_wire::{Builder, HEADER, Name, Query};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

/// Answers by path: complete HTTP answers.
type Pages = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// A DNS server that knows one address for every name, and a web server with an own authority.
pub struct World {
    pub place: PathBuf,
    pub dns: SocketAddr,
    web: SocketAddr,
    pages: Pages,
    pub requests: Arc<Mutex<Vec<String>>>,
    /// The part of the configuration with the upstream servers.
    pub upstream: String,
    /// The first lines. The DNS server answers with 127.0.0.1, which is refused otherwise.
    pub protection: String,
    /// The DNS server with encryption.
    secure: SocketAddr,
    /// Queries that arrived without and with encryption.
    pub asked: Arc<[AtomicU32; 2]>,
}

impl World {
    pub fn new() -> World {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let place = std::env::temp_dir().join(format!("pg-{}-{number}", std::process::id()));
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
        let secure_tls = tls.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (shown, seen, tls) = (shown.clone(), seen.clone(), tls.clone());
                thread::spawn(move || {
                    let connection = rustls::ServerConnection::new(tls).expect("a connection");
                    let mut stream = rustls::StreamOwned::new(connection, stream);
                    let (mut request, mut buffer) = (Vec::new(), [0; 1000]);
                    while !is_complete(&request) {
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

        let asked: Arc<[AtomicU32; 2]> = Arc::default();
        let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let dns = socket.local_addr().expect("an address");
        let count = asked.clone();
        thread::spawn(move || {
            let mut buffer = [0; 1500];
            while let Ok((length, client)) = socket.recv_from(&mut buffer) {
                count[0].fetch_add(1, Ordering::SeqCst);
                socket.send_to(&dns_answer(&buffer[..length]), client).expect("sent");
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").expect("a socket");
        let secure = listener.local_addr().expect("an address");
        let count = asked.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (count, tls) = (count.clone(), secure_tls.clone());
                thread::spawn(move || {
                    let connection = rustls::ServerConnection::new(tls).expect("a connection");
                    let mut stream = rustls::StreamOwned::new(connection, stream);
                    let mut length = [0; 2];
                    while stream.read_exact(&mut length).is_ok() {
                        let mut query = vec![0; u16::from_be_bytes(length).into()];
                        stream.read_exact(&mut query).expect("a whole query");
                        count[1].fetch_add(1, Ordering::SeqCst);
                        let answer = dns_answer(&query);
                        let framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
                        stream.write_all(&framed).expect("sent");
                        stream.flush().expect("sent");
                    }
                });
            }
        });
        let upstream = format!("[[upstream]]\nurl = \"udp://{dns}\"\n");
        let protection = "protection.rebinding = false\n".to_string();
        World { place, dns, web, pages, requests, upstream, protection, secure, asked }
    }

    /// An entry for the encrypted DNS server, which has a certificate for `lists.example`.
    pub fn secure(&self, name: &str) -> String {
        let ca = fs::read_to_string(self.place.join("ca.pem")).expect("text");
        format!("[[upstream]]\nurl = \"tls://{}\"\nname = \"{name}\"\nca = \"\"\"\n{ca}\"\"\"\n", self.secure)
    }

    pub fn store(&self) -> Store {
        Store::new(self.place.join("state"))
    }

    /// Writes a file and returns its path.
    pub fn file(&self, name: &str, content: &str) -> String {
        let file = self.place.join(name);
        fs::write(&file, content).expect("written");
        file.to_str().expect("UTF-8").into()
    }

    pub fn page(&self, path: &str, content: Vec<u8>) {
        self.pages.lock().expect("no panic").insert(path.into(), content);
    }

    pub fn run(&self, args: &[&str]) -> Output {
        let state = self.place.join("state");
        let program = Command::new(env!("CARGO_BIN_EXE_pacod-gate")).args(args).arg("--state").arg(state).output();
        program.expect("the program starts")
    }

    /// Applies a configuration with these lists.
    pub fn apply(&self, lists: &[(&str, &str)], more: &str) -> Output {
        let mut text = format!(
            "{}{}[updates]\nca_file = \"{}\"\n{more}\n",
            self.protection,
            self.upstream,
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

    pub fn url(&self, path: &str) -> String {
        format!("https://lists.example:{}{path}", self.web.port())
    }

    pub fn blocks(&self, name: &str) -> bool {
        let policy = Policy::open(&self.store().current().join("policy")).expect("sound");
        policy.decide(0, &Name::from_text(name).expect("valid"), 1).action == Action::Block
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.place);
    }
}

/// Whether a request is there, with its body if it has one.
fn is_complete(request: &[u8]) -> bool {
    let text = String::from_utf8_lossy(request).to_ascii_lowercase();
    let Some((head, body)) = text.split_once("\r\n\r\n") else { return false };
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap_or("0");
    body.len() >= length.parse().expect("a number")
}

/// Knows one address for every name.
fn dns_answer(message: &[u8]) -> Vec<u8> {
    let query = Query::parse(message).expect("valid");
    let mut out = [0; 600];
    let question = &message[HEADER..query.question.end];
    let mut builder = Builder::new(&mut out, query.header.id, 0x8180, question).expect("room");
    if query.question.qtype == 1 {
        let address = |data: &mut Builder| data.bytes(&[127, 0, 0, 1]);
        builder.record(1, &query.question.name, 1, 1, 300, address).expect("room");
    }
    let length = builder.finish();
    out[..length].to_vec()
}

pub fn answer(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}\r\n{body}", body.len()).into_bytes()
}

pub fn list(names: std::ops::Range<u32>) -> String {
    names.map(|number| format!("||n{number}.example^\n")).collect()
}

pub fn text(output: &Output) -> String {
    String::from_utf8_lossy(&[&output.stdout[..], &output.stderr[..]].concat()).into_owned()
}
