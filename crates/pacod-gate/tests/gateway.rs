//! Work packages 8.3 and 8.4: the URL gateway as a process of its own, together with DNS.
#![forbid(unsafe_code)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::role::{BLOCKED, OPEN, Role, SERVER, client, dns, receive};
use common::{World, answer, text};
use pacod_gate_wire::{Header, qtype};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

const GATEWAY: &[&str] = &["gateway", "--allow-missing-protection"];

struct Net {
    world: World,
    dns: Role,
    address: String,
    stick: String,
    passphrase: String,
}

/// The status of an answer, and its first address.
#[derive(Debug, PartialEq)]
enum Got {
    Address(Vec<u8>),
    Nothing,
}

fn blocked() -> Got {
    Got::Address(BLOCKED.to_vec())
}

fn real() -> Got {
    Got::Address(OPEN.to_vec())
}

fn gateway() -> Got {
    let mut address = vec![0; 16];
    address[15] = 1;
    Got::Address(address)
}

impl Net {
    fn new(rules: &str) -> Net {
        let world = World::new();
        let stick = world.place.join("stick").to_str().expect("UTF-8").to_string();
        let passphrase = world.file("passphrase", "a passphrase for this test\n");
        let done = world.run(&["ca", "new", &stick, "--passphrase-file", &passphrase]);
        assert!(done.status.success(), "{}", text(&done));
        apply(&world, rules);
        let (dns, address) = dns(&world);
        Net { world, dns, address, stick, passphrase }
    }

    fn sign(&self) {
        let done = self.world.run(&["ca", "sign", &self.stick, "--passphrase-file", &self.passphrase]);
        assert!(done.status.success(), "{}", text(&done));
    }

    /// Starts it, and waits until DNS knows its hosts. Returns its port.
    fn start(&self, hosts: usize) -> (Role, u16) {
        let role = Role::start(&self.world, GATEWAY);
        let line = role.wait_for("listening on");
        self.dns.wait_for(&format!("serves {hosts} hosts"));
        (role, line.rsplit(':').next().and_then(|port| port.parse().ok()).expect("a port"))
    }

    fn ask(&self, name: &str, qtype: u16) -> Got {
        let socket = client(&self.address);
        let mut query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0".to_vec();
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend(label.as_bytes());
        }
        query.push(0);
        query.extend(qtype.to_be_bytes());
        query.extend([0, 1]);
        socket.send(&query).expect("sent");
        let mut reply = [0; 1500];
        let length = receive(&socket, &mut reply).expect("an answer");
        let header = Header::parse(&reply[..length]).expect("a header");
        assert_eq!(header.rcode(), 0, "{name}");
        match header.counts[1] {
            0 => Got::Nothing,
            _ => {
                let size = if qtype == qtype::AAAA { 16 } else { 4 };
                Got::Address(reply[length - size..length].to_vec())
            }
        }
    }

    /// A connection of a client that trusts only the authority in this file.
    fn connect(&self, port: u16, host: &str, root: &str) -> std::io::Result<StreamOwned<ClientConnection, TcpStream>> {
        let mut roots = RootCertStore::empty();
        let root = self.world.place.join(root);
        roots.add(CertificateDer::from_pem_file(root).expect("a certificate")).expect("usable");
        #[expect(deprecated, reason = "see docs/adr/0017")]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions();
        let tls = Arc::new(tls.expect("versions").with_root_certificates(roots).with_no_client_auth());
        let stream = TcpStream::connect(("::1", port)).expect("connected");
        stream.set_read_timeout(Some(Duration::from_secs(20))).expect("set");
        let name = ServerName::try_from(host.to_string()).expect("a name");
        let mut stream = StreamOwned::new(ClientConnection::new(tls, name).expect("TLS"), stream);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        Ok(stream)
    }

    fn get(&self, port: u16, host: &str, path: &str) -> (u16, String) {
        let mut stream = self.connect(port, host, "stick/root.pem").expect("a connection");
        write!(stream, "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").expect("sent");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).expect("an answer");
        let status = reply.split(' ').nth(1).and_then(|status| status.parse().ok()).expect("a status");
        (status, reply)
    }

    fn status(&self) -> String {
        text(&self.world.run(&["status"]))
    }
}

fn apply(world: &World, rules: &str) {
    apply_with(world, rules, "plain = []\n");
}

fn apply_with(world: &World, rules: &str, settings: &str) {
    let config = format!(
        "{}{SERVER}{}[updates]\nlists = \"off\"\n[gateway]\nlisten = [\"[::1]:0\"]\n{settings}ca_file = \"{}\"\n\
         [[group]]\nname = \"managed\"\nclients = [\"127.0.0.0/8\", \"::/127\"]\nurl_inspection = true\n{rules}",
        world.protection,
        world.upstream,
        world.place.join("ca.pem").display()
    );
    let done = world.run(&["apply", &world.file("config.toml", &config)]);
    assert!(done.status.success(), "{}", text(&done));
}

/// Waits until this is so.
fn soon(what: &str, is_so: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !is_so() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn clients_are_led_to_the_gateway_only_while_it_is_there() {
    let world_rules = |port: &str| {
        format!(
            "[[rule]]\nmatch = \"closed.example\"\naction = \"block\"\n\
             [[url_rule]]\nhost = \"www.example.com\"\npath = \"/new/**\"\naction = \"reroute\"\n\
             to = \"https://lists.example:{port}\"\nprivate = true\n\
             [[url_rule]]\nhost = \"www.example.com\"\npath = \"/bad/**\"\naction = \"block\"\n\
             [[url_rule]]\nhost = \"open.example\"\npath = \"/bad\"\naction = \"block\"\nfallback = \"allow\"\n\
             [[url_rule]]\nhost = \"closed.example\"\npath = \"/tool\"\naction = \"allow\"\n"
        )
    };
    let mut net = Net::new(&world_rules("1"));
    let port = net.world.url("").rsplit(':').next().expect("a port").to_string();
    let rules = world_rules(&port);
    apply(&net.world, &rules);
    net.world.page("/new/a", answer("200 OK", "", "from the other server"));

    // No gateway: what each rule says about this case.
    assert_eq!(net.ask("www.example.com", qtype::A), blocked());
    assert_eq!(net.ask("open.example", qtype::A), real());
    assert_eq!(net.ask("closed.example", qtype::A), blocked());
    assert!(net.status().contains("the URL gateway is not running"), "{}", net.status());

    // With a gateway, but without a certificate, it is the same.
    let (mut running, _) = net.start(0);
    assert_eq!(net.ask("www.example.com", qtype::A), blocked());
    assert_eq!(net.ask("open.example", qtype::A), real());
    assert!(net.status().contains("there is none yet"), "{}", net.status());

    // It finds the new certificate itself.
    net.sign();
    net.dns.wait_for("serves 3 hosts");
    running.stop();
    net.dns.wait_for("is gone");
    let (running, port) = net.start(3);
    for host in ["www.example.com", "WWW.Example.COM", "open.example", "closed.example"] {
        assert_eq!(net.ask(host, qtype::AAAA), gateway(), "{host}");
        // The gateway has no IPv4 address here, and nothing may lead past it.
        for other in [qtype::A, qtype::HTTPS, qtype::SVCB] {
            assert_eq!(net.ask(host, other), Got::Nothing, "{host} {other}");
        }
    }
    assert_eq!(net.ask("b.www.example.com", qtype::A), real());
    let explained = text(&net.world.run(&["explain", "www.example.com", "--client", "127.0.0.1", "--type", "AAAA"]));
    assert!(explained.contains("url_rule 1"), "{explained}");

    let (status, reply) = net.get(port, "www.example.com", "/new/a");
    assert!(status == 200 && reply.ends_with("from the other server"), "{reply}");
    let (status, reply) = net.get(port, "www.example.com", "/x/..%2fbad/a?password=secret");
    assert!(status == 403 && reply.contains("url_rule 2"), "{reply}");
    // The policy for domains goes on to count for all other addresses.
    let (status, reply) = net.get(port, "closed.example", "/");
    assert!(status == 403 && reply.contains("rule 1"), "{reply}");
    // The real server of these tests is in a private network, which only a rule permits.
    assert_eq!(net.get(port, "closed.example", "/tool").0, 502);
    let shown = net.status();
    for part in ["3 hosts, 4 requests", "blocked: 2", "redirected: 1", "failed: 1", "certificate until"] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    // Which rules have decided, without what follows the `?`.
    soon("the log is not written", || text(&net.world.run(&["url-log"])).lines().count() == 3);
    let log = text(&net.world.run(&["url-log", "--limit", "9"]));
    let lines: Vec<&str> = log.lines().map(|line| line.split_once("::1 ").expect("the client").1).collect();
    let expected = [
        "GET https://www.example.com/new/a reroute by www.example.com/new/**",
        "GET https://www.example.com/x/..%2fbad/a block by www.example.com/bad/**",
        "GET https://closed.example/tool allow by closed.example/tool",
    ];
    assert_eq!(lines, expected);
    assert!(!log.contains("secret"), "{log}");
    let report = text(&net.world.run(&["debug-report"]));
    assert!(report.contains("gateway is running = true") && !report.contains("open.example"), "{report}");

    // Another version, with a host that the certificate does not know.
    apply(&net.world, &format!("{rules}[[url_rule]]\nhost = \"later.example\"\naction = \"block\"\n"));
    running.wait_for("uses version");
    assert_eq!(net.ask("www.example.com", qtype::AAAA), gateway());
    assert_eq!(net.ask("later.example", qtype::A), blocked());
    soon("nobody says that a host is missing", || net.status().contains("is not for later.example"));
    net.sign();
    net.dns.wait_for("serves 4 hosts");
    assert_eq!(net.ask("later.example", qtype::AAAA), gateway());

    // An app that accepts only the certificate of its maker.
    for _ in 0..3 {
        assert!(net.connect(port, "open.example", "ca.pem").is_err());
    }
    let status = net.status();
    assert!(status.contains("open.example: 1 devices refused the certificate 3 times"), "{status}");
    let exception = "plain = []\nno_inspection = [\"open.example\"]\n";
    apply_with(&net.world, &format!("{rules}[[url_rule]]\nhost = \"later.example\"\naction = \"block\"\n"), exception);
    assert_eq!(net.ask("open.example", qtype::A), real());
    running.wait_for("starts again");
    let (mut running, _) = net.start(3);
    assert_eq!(net.ask("open.example", qtype::A), real());
    assert_eq!(net.ask("www.example.com", qtype::AAAA), gateway());

    // A pause ends the rules.
    assert!(net.world.run(&["pause", "5", "--group", "managed"]).status.success());
    assert_eq!(net.ask("www.example.com", qtype::A), real());
    assert!(net.world.run(&["pause", "0"]).status.success());
    assert_eq!(net.ask("www.example.com", qtype::AAAA), gateway());

    // The end of the gateway, and the end of DNS.
    running.stop();
    net.dns.wait_for("is gone");
    assert_eq!(net.ask("www.example.com", qtype::A), blocked());
    assert_eq!(net.ask("open.example", qtype::A), real());
    let (running, _) = net.start(3);
    net.dns.stop();
    running.wait_for("dns has ended");
}

#[test]
fn groups_without_inspection_never_reach_the_gateway() {
    let rules = "[[group]]\nname = \"others\"\nclients = [\"127.0.0.1\", \"::1\"]\n\
                 [[url_rule]]\nhost = \"www.example.com\"\npath = \"/bad\"\naction = \"block\"\n\
                 [[url_rule]]\nhost = \"open.example\"\npath = \"/bad\"\naction = \"block\"\nfallback = \"allow\"\n";
    let net = Net::new(rules);
    net.sign();
    let (_running, port) = net.start(2);
    assert_eq!(net.ask("www.example.com", qtype::A), blocked());
    assert_eq!(net.ask("open.example", qtype::A), real());
    // Whoever knows its address: this device belongs to the other group.
    let (status, reply) = net.get(port, "www.example.com", "/");
    assert!(status == 403 && reply.contains("do not go through the gateway"), "{reply}");
}
