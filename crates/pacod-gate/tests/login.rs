//! Work package 6.1: the API over HTTPS with login and roles, with the real process.
#![forbid(unsafe_code)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::role::{CONTROL, Role, SERVER};
use common::{World, text};
use pacod_gate_control::{Call, Caller, Role as Right, Search};
use pacod_gate_wire::Name;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const NAME: &str = "gate.test";
const PASSWORD: &str = "correct horse battery";

/// A running `control` and its address in the network.
struct Gate {
    world: World,
    control: Role,
    port: u16,
    tls: Arc<ClientConfig>,
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

/// Somebody who has logged in.
struct Person {
    cookie: String,
    secret: String,
}

fn config() -> String {
    format!(
        "{SERVER}api = [\"127.0.0.1:0\"]\napi_names = [\"{NAME}\"]\n[updates]\nlists = \"off\"\n[[upstream]]\nurl = \"udp://127.0.0.1:9\"\n"
    )
}

fn start(world: &World) -> (Role, u16) {
    let control = Role::start(world, CONTROL);
    let line = control.wait_for("API on https://");
    let port = line.rsplit(':').next().and_then(|port| port.parse().ok()).expect("a port");
    (control, port)
}

impl Gate {
    fn new() -> Gate {
        let world = World::new();
        let file = world.file("config.toml", &config());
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

    fn connect(&self) -> StreamOwned<ClientConnection, TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connected");
        stream.set_read_timeout(Some(Duration::from_secs(20))).expect("set");
        let name = ServerName::try_from(NAME).expect("a name");
        StreamOwned::new(ClientConnection::new(self.tls.clone(), name).expect("TLS"), stream)
    }

    /// Sends exactly this and reads until the end.
    fn raw(&self, request: &str) -> Reply {
        let mut stream = self.connect();
        stream.write_all(request.as_bytes()).expect("sent");
        let mut reply = Vec::new();
        // The server may close without saying so in TLS.
        let _ = stream.read_to_end(&mut reply);
        let reply = String::from_utf8(reply).expect("text");
        let (head, body) =
            reply.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no answer to {request:?}: {reply:?}"));
        let status = head.split(' ').nth(1).and_then(|status| status.parse().ok()).expect("a status");
        Reply { status, head: head.into(), body: body.into() }
    }

    fn host(&self) -> String {
        format!("{NAME}:{}", self.port)
    }

    fn send(&self, method: &str, path: &str, cookie: Option<&str>, body: &str) -> Reply {
        let host = self.host();
        let cookie = cookie.map_or_else(String::new, |cookie| format!("Cookie: {cookie}\r\n"));
        self.raw(&format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: https://{host}\r\n{cookie}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    }

    fn command(&self, words: &[&str]) -> String {
        let done = self.world.run(words);
        assert!(done.status.success(), "{words:?}: {}", text(&done));
        String::from_utf8(done.stdout).expect("text")
    }

    fn code(&self, name: &str, role: &str) -> String {
        let said = self.command(&["user", "code", name, "--role", role]);
        let line = said.lines().next().expect("a line");
        line.strip_prefix(&format!("code for {name}: ")).expect("the code").to_string()
    }

    fn person(&self, name: &str, role: &str) -> Person {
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

    fn login(&self, name: &str, password: &str, code: &str) -> Reply {
        let body = format!("{{\"user\":\"{name}\",\"password\":\"{password}\",\"code\":\"{code}\"}}");
        self.send("POST", "/v1/session", None, &body)
    }
}

fn cookie(reply: &Reply) -> String {
    let line = reply.head.lines().find_map(|line| line.strip_prefix("set-cookie: ")).expect("a cookie");
    for part in ["__Host-", "; Path=/", "; Secure", "; HttpOnly", "; SameSite=Strict"] {
        assert!(line.contains(part), "{part} is missing");
    }
    line.split(';').next().expect("a value").to_string()
}

/// The code of the app, some steps of 30 seconds from now.
fn totp(secret: &str, steps: i64) -> String {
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

/// Every call, with a body where it needs one, and who may use it. The number has no default case, so
/// that a new call cannot be forgotten here.
fn calls() -> Vec<(Call, Right)> {
    let calls = vec![
        (Call::Status, Right::Viewer),
        (Call::Statistics { count: 5 }, Right::Viewer),
        (Call::Metrics, Right::Viewer),
        (
            Call::Explain {
                name: Name::from_text("a.example").expect("a name").into(),
                qtype: 1,
                client: [127, 0, 0, 1].into(),
            },
            Right::Viewer,
        ),
        (Call::Queries(Search::default()), Right::Viewer),
        (Call::Findings, Right::Viewer),
        (Call::Pause { group: None, minutes: 0 }, Right::Operator),
        (Call::Update { confirm: false }, Right::Operator),
        (Call::TestAlert, Right::Operator),
        (Call::Config, Right::Administrator),
        (Call::Check, Right::Administrator),
        (Call::Apply, Right::Administrator),
        (Call::Rollback, Right::Administrator),
        (Call::Users, Right::Administrator),
        (Call::Invite { name: "new".into(), role: Some(Right::Viewer) }, Right::Administrator),
        (Call::RemoveUser { name: "nobody".into() }, Right::Administrator),
    ];
    let number = |call: &Call| match call {
        Call::Status => 0,
        Call::Statistics { .. } => 1,
        Call::Metrics => 2,
        Call::Explain { .. } => 3,
        Call::Queries(_) => 4,
        Call::Findings => 5,
        Call::Pause { .. } => 6,
        Call::Update { .. } => 7,
        Call::TestAlert => 8,
        Call::Config => 9,
        Call::Check => 10,
        Call::Apply => 11,
        Call::Rollback => 12,
        Call::Users => 13,
        Call::Invite { .. } => 14,
        Call::RemoveUser { .. } => 15,
    };
    assert!(calls.iter().map(|(call, _)| number(call)).eq(0..16), "a call is missing");
    calls
}

#[test]
fn every_call_with_every_role() {
    let gate = Gate::new();
    let people = [
        (Right::Viewer, gate.person("viewer", "viewer")),
        (Right::Operator, gate.person("operator", "operator")),
        (Right::Administrator, gate.person("admin", "administrator")),
    ];
    let config = config();
    for (call, needed) in calls() {
        let (method, path) = call.address();
        let body = if matches!(call, Call::Check | Call::Apply) { &config } else { "" };
        for cookie in [None, Some("__Host-pacod-gate=0123"), Some("__Host-pacod-gate=")] {
            assert_eq!(gate.send(method, &path, cookie, body).status, 401, "{method} {path} without login");
        }
        for (role, person) in &people {
            let reply = gate.send(method, &path, Some(&person.cookie), body);
            let refused = [401, 403].contains(&reply.status);
            assert_eq!(refused, *role < needed, "{method} {path} as {role:?}: {} {}", reply.status, reply.body);
            if refused {
                assert_eq!(reply.status, 403);
            }
        }
    }
    // What is no call says nothing to strangers either.
    assert_eq!(gate.send("GET", "/v1/other", None, "").status, 401);
    assert_eq!(gate.send("GET", "/v1/other", Some(&people[0].1.cookie), "").status, 404);
}

#[test]
fn requests_of_other_pages_and_for_other_names_are_refused() {
    let gate = Gate::new();
    let Person { cookie, .. } = gate.person("admin", "administrator");
    let (host, port) = (gate.host(), gate.port);
    let get = |head: &str| {
        gate.raw(&format!("GET /v1/status HTTP/1.1\r\n{head}Cookie: {cookie}\r\nConnection: close\r\n\r\n")).status
    };
    assert_eq!(get(&format!("Host: {host}\r\n")), 200);
    assert_eq!(get(&format!("Host: GATE.test:{port}\r\n")), 200);
    assert_eq!(get(&format!("Host: 127.0.0.1:{port}\r\n")), 200);
    assert_eq!(get(&format!("Host: {host}\r\nSec-Fetch-Site: same-origin\r\n")), 200);
    for wrong in [
        String::new(),
        format!("Host: other.example:{port}\r\n"),
        format!("Host: {NAME}\r\n"),
        format!("Host: {NAME}:1\r\n"),
        format!("Host: x{host}\r\n"),
        format!("Host: {NAME}.other.example:{port}\r\n"),
        format!("Host: {host}\r\nHost: {host}\r\n"),
        format!("Host: {host}\r\nHost: other.example\r\n"),
    ] {
        let status = get(&wrong);
        assert!([400, 421].contains(&status), "{wrong:?}: {status}");
    }
    assert_eq!(get(&format!("Host: {host}\r\nSec-Fetch-Site: cross-site\r\n")), 403);
    assert_eq!(get(&format!("Host: {host}\r\nCookie: {cookie}\r\n")), 401, "two cookies");
    let absolute = format!(
        "GET https://{host}/v1/status HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(gate.raw(&absolute).status, 421);

    let post = |path: &str, origin: &str| {
        let head = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n{origin}Cookie: {cookie}\r\n");
        gate.raw(&format!("{head}Connection: close\r\nContent-Length: 0\r\n\r\n")).status
    };
    let pause = "/v1/pause?minutes=0";
    assert!(![401, 403].contains(&post(pause, &format!("Origin: https://{host}\r\n"))));
    for wrong in [
        String::new(),
        "Origin: null\r\n".into(),
        "Origin: https://other.example\r\n".into(),
        format!("Origin: http://{host}\r\n"),
        format!("Origin: https://{NAME}\r\n"),
        format!("Origin: https://{host}\r\nOrigin: https://other.example\r\n"),
    ] {
        for path in [pause, "/v1/session", "/v1/setup"] {
            assert_eq!(post(path, &wrong), 403, "{path} {wrong:?}");
        }
    }
}

#[test]
fn a_login_needs_all_three_and_gets_slower() {
    let gate = Gate::new();
    // There is nobody at first, and no default password.
    assert!(gate.command(&["user", "list"]).contains("there is no user yet"));
    assert_eq!(gate.login("admin", "admin", "000000").status, 401);
    let code = gate.code("admin", "administrator");
    let short = format!("{{\"code\":\"{code}\",\"password\":\"short\",\"totp\":\"000000\"}}");
    assert_eq!(gate.send("POST", "/v1/setup", None, &short).status, 422);
    let Person { cookie: session, secret } = gate.person("admin", "administrator");
    assert_eq!(gate.command(&["user", "list"]), "admin: administrator\n");

    let users = gate.world.place.join("state/control/users.json");
    assert_eq!(users.metadata().expect("a file").permissions().mode() & 0o777, 0o600);
    assert!(!std::fs::read_to_string(&users).expect("text").contains(PASSWORD));

    // The code of the setup does not count twice, not even after a restart; the next one does.
    let mut gate = gate;
    gate.control.stop();
    (gate.control, gate.port) = start(&gate.world);
    assert_eq!(gate.send("GET", "/v1/session", Some(&session), "").status, 401, "sessions end with the process");
    assert_eq!(gate.login("admin", PASSWORD, &totp(&secret, -1)).status, 401);
    let next = totp(&secret, 1);
    assert_eq!(gate.login("admin", "wrong password", &next).status, 401);
    let entered = gate.login("admin", PASSWORD, &next);
    assert_eq!(entered.status, 200, "{}", entered.body);
    let session = cookie(&entered);
    let me = gate.send("GET", "/v1/session", Some(&session), "");
    assert_eq!(me.body, "{\"user\":\"admin\",\"role\":\"administrator\"}");
    assert_eq!(gate.login("admin", PASSWORD, &next).status, 401, "a code counts once");
    let left = gate.send("DELETE", "/v1/session", Some(&session), "");
    assert!(left.status == 200 && left.head.contains("Max-Age=0"));
    assert_eq!(gate.send("GET", "/v1/session", Some(&session), "").status, 401);

    // The same answer whether a user exists or not, and after some failures a wait.
    let wrong = [gate.login("admin", "x", "000000"), gate.login("nobody", "x", "000000")];
    assert_eq!((wrong[0].status, &wrong[0].body), (wrong[1].status, &wrong[1].body));
    let slow = (0..10).map(|_| gate.login("nobody", "x", "0")).find(|reply| reply.status == 429).expect("a wait");
    assert!(slow.head.contains("retry-after: "), "{}", slow.head);
    let huge = gate.send("POST", "/v1/session", None, &" ".repeat(5000));
    assert_eq!(huge.status, 413);
}

#[test]
fn a_live_view_ends_with_the_user_and_strangers_do_not_lock_out_the_administrator() {
    let gate = Gate::new();
    let Person { cookie, .. } = gate.person("viewer", "viewer");
    let search = Call::Queries(Search { follow: true, ..Search::default() });
    let mut live = gate.connect();
    let (method, path) = search.address();
    let head =
        format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n", gate.host());
    live.write_all(head.as_bytes()).expect("sent");
    live.flush().expect("sent");
    std::thread::sleep(Duration::from_millis(1500));
    gate.command(&["user", "remove", "viewer"]);
    // Otherwise this ends with a timeout.
    let mut rest = Vec::new();
    let ended = live.read_to_end(&mut rest);
    let timeout = [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut];
    assert!(ended.as_ref().err().is_none_or(|error| !timeout.contains(&error.kind())), "{ended:?}");
    drop(live);

    // As many connections as one address may have, all silent.
    let silent: Vec<_> = (0..20).map(|_| TcpStream::connect(("127.0.0.1", gate.port)).expect("connected")).collect();
    std::thread::sleep(Duration::from_millis(300));
    gate.command(&["user", "code", "admin", "--role", "administrator"]);
    let refused = TcpStream::connect(("127.0.0.1", gate.port)).and_then(|mut stream| {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.read(&mut [0])
    });
    assert!(!matches!(refused, Ok(1..)));
    drop(silent);
}

#[test]
fn only_a_new_login_may_change_users() {
    for (call, _) in calls() {
        let old = Caller::User { name: "admin".into(), role: Right::Administrator, recent: false };
        let changes_users = matches!(call, Call::Invite { .. } | Call::RemoveUser { .. });
        assert_eq!(call.permit(&old).err().map(|failure| failure.status), changes_users.then_some(403), "{call:?}");
        assert!(call.permit(&Caller::Local).is_ok());
    }
}

#[test]
fn another_address_needs_no_restart_and_no_new_login() {
    let mut gate = Gate::new();
    let Person { cookie, .. } = gate.person("admin", "administrator");
    let file = gate.world.file("other.toml", &config().replace(NAME, "other.test"));
    gate.command(&["apply", &file]);
    let line = gate.control.wait_for("API on https://");
    gate.port = line.rsplit(':').next().and_then(|port| port.parse().ok()).expect("a port");
    assert_eq!(gate.send("GET", "/v1/session", Some(&cookie), "").status, 421);
    let request = |host: &str| {
        let port = gate.port;
        gate.raw(&format!(
            "GET /v1/session HTTP/1.1\r\nHost: {host}:{port}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n"
        ))
    };
    assert_eq!(request("other.test").status, 200);

    // Without the setting, and without the process, there is no way in.
    let file = gate.world.file("none.toml", &config().replace("api =", "# api ="));
    gate.command(&["apply", &file]);
    std::thread::sleep(Duration::from_millis(2500));
    assert!(TcpStream::connect(("127.0.0.1", gate.port)).is_err());
    let refused = || gate.world.run(&["user", "code", "admin", "--role", "administrator"]);
    assert!(!refused().status.success() && text(&refused()).contains("server.api"));
    gate.control.stop();
    let refused = gate.world.run(&["user", "list"]);
    assert!(!refused.status.success() && text(&refused).contains("server.api"));
}

/// Waits until `status` says this, or does not say it any more.
fn status(world: &World, what: &str, there: bool) {
    for _ in 0..200 {
        let said = world.run(&["status"]);
        assert!(said.status.success(), "{}", text(&said));
        if text(&said).contains(what) == there {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("{what:?}: {}", text(&world.run(&["status"])));
}

#[test]
fn a_problem_of_the_api_stops_nothing_else_and_can_be_repaired() {
    let gate = Gate::new();
    let Gate { world, mut control, tls, .. } = gate;
    control.stop();
    let users = world.place.join("state/control/users.json");
    let tls_files = world.place.join("state/control/tls");
    let certificate = std::fs::read(tls_files.join("certificate.pem")).expect("a file");

    // A damaged file with users is not the same as no users.
    std::fs::write(&users, "[{").expect("written");
    let control = Role::start(&world, CONTROL);
    control.wait_for("users.json: it is damaged");
    status(&world, "users.json: it is damaged", true);
    assert!(!world.run(&["user", "code", "admin", "--role", "administrator"]).status.success());
    std::fs::remove_file(&users).expect("removed");
    control.wait_for("API on https://");
    status(&world, "server.api", false);

    // A new certificate counts while the process runs, and a wrong one does not replace it.
    let new = rcgen::KeyPair::generate().expect("a key");
    let other = rcgen::CertificateParams::new(vec![NAME.to_string()]).expect("a name").self_signed(&new);
    let other = other.expect("signed");
    std::fs::write(tls_files.join("certificate.pem"), other.pem()).expect("written");
    status(&world, "do not belong together", true);
    let fingerprint = |world: &World| {
        let said = text(&world.run(&["user", "code", "admin", "--role", "administrator"]));
        said.lines().last().expect("a line").to_string()
    };
    let before = fingerprint(&world);
    std::fs::write(tls_files.join("key.pem"), new.serialize_pem()).expect("written");
    status(&world, "do not belong together", false);
    assert_ne!(fingerprint(&world), before);
    drop(control);

    // Unusable from the start, until the right one is back.
    std::fs::write(tls_files.join("certificate.pem"), certificate).expect("written");
    let control = Role::start(&world, CONTROL);
    status(&world, "do not belong together", true);
    std::fs::write(tls_files.join("certificate.pem"), other.pem()).expect("written");
    control.wait_for("API on https://");
    drop(tls);

    // An address that somebody else has.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("a socket");
    let port = taken.local_addr().expect("an address").port();
    let file = world
        .file("taken.toml", &config().replace("127.0.0.1:0\"]\napi_names", &format!("127.0.0.1:{port}\"]\napi_names")));
    let applied = world.run(&["apply", &file]);
    assert!(applied.status.success(), "{}", text(&applied));
    status(&world, &format!("server.api: 127.0.0.1:{port}"), true);
    drop(taken);
    control.wait_for(&format!("API on https://127.0.0.1:{port}"));
    status(&world, "server.api", false);
}
