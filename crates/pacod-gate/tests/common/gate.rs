//! A running `control` with its API over HTTPS, and people who log in.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use super::role::{CONTROL, Role, SERVER};
use super::{World, text};

pub const NAME: &str = "gate.test";
pub const PASSWORD: &str = "correct horse battery";

/// A running `control` and its address in the network.
pub struct Gate {
    pub world: World,
    pub control: Role,
    pub port: u16,
    pub tls: Arc<ClientConfig>,
}

pub struct Reply {
    pub status: u16,
    pub head: String,
    pub body: String,
}

/// Somebody who has logged in.
pub struct Person {
    pub cookie: String,
    pub secret: String,
}

pub fn config() -> String {
    format!(
        "{SERVER}api = [\"127.0.0.1:0\"]\napi_names = [\"{NAME}\"]\n[updates]\nlists = \"off\"\n[[upstream]]\nurl = \"udp://127.0.0.1:9\"\n"
    )
}

pub fn start(world: &World) -> (Role, u16) {
    let control = Role::start(world, CONTROL);
    let line = control.wait_for("API on https://");
    let port = line.rsplit(':').next().and_then(|port| port.parse().ok()).expect("a port");
    (control, port)
}

impl Gate {
    pub fn new() -> Gate {
        Gate::with(World::new(), &config())
    }

    pub fn with(world: World, config: &str) -> Gate {
        let file = world.file("config.toml", config);
        let applied = world.run(&["apply", &file]);
        assert!(applied.status.success(), "{}", text(&applied));
        let (control, port) = start(&world);
        let certificate = world.place.join("state/control/tls/certificate.pem");
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_file(certificate).expect("a certificate")).expect("usable");
        #[expect(deprecated, reason = "see docs/adr/0017")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls =
            ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().expect("versions");
        let tls = Arc::new(tls.with_root_certificates(roots).with_no_client_auth());
        Gate { world, control, port, tls }
    }

    pub fn connect(&self) -> StreamOwned<ClientConnection, TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connected");
        stream.set_read_timeout(Some(Duration::from_secs(20))).expect("set");
        let name = ServerName::try_from(NAME).expect("a name");
        StreamOwned::new(ClientConnection::new(self.tls.clone(), name).expect("TLS"), stream)
    }

    /// Sends exactly this and reads until the end.
    pub fn raw(&self, request: &str) -> Reply {
        let mut stream = self.connect();
        stream.write_all(request.as_bytes()).expect("sent");
        let mut reply = Vec::new();
        // The server may close without saying so in TLS.
        let begun = Instant::now();
        let ended = stream.read_to_end(&mut reply);
        let reply = String::from_utf8(reply).expect("text");
        let (head, body) = reply
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("no answer to {request:?}: {reply:?}, {ended:?} after {:?}", begun.elapsed()));
        let status = head.split(' ').nth(1).and_then(|status| status.parse().ok()).expect("a status");
        Reply { status, head: head.into(), body: body.into() }
    }

    /// Only the head of the answer, whose content is no text.
    pub fn head(&self, request: &str) -> String {
        let mut stream = self.connect();
        stream.write_all(request.as_bytes()).expect("sent");
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        let end = reply.windows(4).position(|part| part == b"\r\n\r\n").expect("a head");
        String::from_utf8(reply[..end].to_vec()).expect("text")
    }

    pub fn host(&self) -> String {
        format!("{NAME}:{}", self.port)
    }

    pub fn send(&self, method: &str, path: &str, cookie: Option<&str>, body: &str) -> Reply {
        let host = self.host();
        let cookie = cookie.map_or_else(String::new, |cookie| format!("Cookie: {cookie}\r\n"));
        self.raw(&format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: https://{host}\r\n{cookie}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    }

    pub fn command(&self, words: &[&str]) -> String {
        let done = self.world.run(words);
        assert!(done.status.success(), "{words:?}: {}", text(&done));
        String::from_utf8(done.stdout).expect("text")
    }

    pub fn code(&self, name: &str, role: &str) -> String {
        let said = self.command(&["user", "code", name, "--role", role]);
        let line = said.lines().next().expect("a line");
        line.strip_prefix(&format!("code for {name}: ")).expect("the code").to_string()
    }

    pub fn person(&self, name: &str, role: &str) -> Person {
        let code = self.code(name, role);
        let shown = self.send("POST", "/v1/setup", None, &format!("{{\"code\":\"{code}\"}}"));
        assert_eq!(shown.status, 200, "{}", shown.body);
        let shown: serde_json::Value = serde_json::from_str(&shown.body).expect("JSON");
        assert_eq!((&shown["user"], &shown["role"]), (&name.into(), &role.into()));
        let secret = shown["secret"].as_str().expect("a secret").to_string();
        let body = format!("{{\"code\":\"{code}\",\"password\":\"{PASSWORD}\",\"totp\":\"{}\"}}", totp(&secret, 0));
        let entered = self.send("POST", "/v1/setup", None, &body);
        assert_eq!(entered.status, 200, "{}", entered.body);
        // The code is used up.
        assert_eq!(self.send("POST", "/v1/setup", None, &body).status, 401);
        Person { cookie: cookie(&entered), secret }
    }

    pub fn login(&self, name: &str, password: &str, code: &str) -> Reply {
        let body = format!("{{\"user\":\"{name}\",\"password\":\"{password}\",\"code\":\"{code}\"}}");
        self.send("POST", "/v1/session", None, &body)
    }
}

pub fn cookie(reply: &Reply) -> String {
    let line = reply
        .head
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: ").filter(|line| line.starts_with("__Host-pacod-gate=")))
        .expect("a cookie");
    for part in ["__Host-", "; Path=/", "; Secure", "; HttpOnly", "; SameSite=Strict"] {
        assert!(line.contains(part), "{part} is missing");
    }
    line.split(';').next().expect("a value").to_string()
}

/// The code of the app, some steps of 30 seconds from now.
pub fn totp(secret: &str, steps: i64) -> String {
    let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = secret.chars().flat_map(|letter| {
        let value = letters.find(letter).expect("a letter of base 32");
        (0..5).rev().map(move |bit| (value >> bit & 1) as u8)
    });
    let key: Vec<u8> = (0..20).map(|_| (0..8).fold(0, |byte, _| byte << 1 | bits.next().expect("160 bits"))).collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs() as i64;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let sign = ring::hmac::sign(&key, &(now / 30 + steps).to_be_bytes());
    let sign = sign.as_ref();
    let at = usize::from(sign[19] & 15);
    let number = u32::from_be_bytes(sign[at..at + 4].try_into().expect("four bytes")) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}
