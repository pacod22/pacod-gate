//! Work package 3.4: all commands of release 0.1 with the real processes.
#![forbid(unsafe_code)]

mod common;
#[path = "../../resolver/tests/signed/mod.rs"]
mod signed;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::UdpSocket;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{World, answer, text};

/// A role that runs until the end of the test.
struct Role {
    child: Child,
    lines: std::sync::mpsc::Receiver<String>,
}

impl Role {
    fn start(world: &World, args: &[&str]) -> Role {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pacod-gate"))
            .args(args)
            .arg("--state")
            .arg(world.place.join("state"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program starts");
        let (sender, lines) = std::sync::mpsc::channel();
        let (stdout, stderr) = (child.stdout.take().expect("a pipe"), child.stderr.take().expect("a pipe"));
        let read = |from: Box<dyn Read + Send>, sender: std::sync::mpsc::Sender<String>| {
            std::thread::spawn(move || {
                BufReader::new(from).lines().map_while(Result::ok).try_for_each(|line| sender.send(line))
            })
        };
        read(Box::new(stdout), sender.clone());
        read(Box::new(stderr), sender);
        Role { child, lines }
    }

    /// The first line that contains this text.
    fn wait_for(&self, text: &str) -> String {
        let end = Instant::now() + Duration::from_secs(20);
        let mut seen = Vec::new();
        while let Ok(line) = self.lines.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if line.contains(text) {
                return line;
            }
            seen.push(line);
        }
        panic!("{text:?} is missing in {seen:?}");
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts `dns` and returns its address too.
fn dns(world: &World) -> (Role, String) {
    let role = Role::start(world, &["dns"]);
    let line = role.wait_for("listening on");
    let address = line.rsplit(' ').next().expect("an address").to_string();
    (role, address)
}

fn query(labels: &[&[u8]]) -> Vec<u8> {
    let mut query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0".to_vec();
    for label in labels {
        query.push(label.len() as u8);
        query.extend(*label);
    }
    query.extend(b"\0\0\x01\0\x01");
    query
}

fn client(address: &str) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a socket");
    socket.set_read_timeout(Some(Duration::from_secs(5))).expect("set");
    socket.connect(address).expect("connected");
    socket
}

/// Waits for an answer. In an emulator, the end of a process of another test interrupts the call.
fn receive(socket: &UdpSocket, reply: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match socket.recv(reply) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// The last four bytes of the answer, which are the address.
fn ask(address: &str, name: &str) -> [u8; 4] {
    let socket = client(address);
    let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
    socket.send(&query(&labels)).expect("sent");
    let mut reply = [0; 600];
    let length = receive(&socket, &mut reply).expect("an answer");
    *reply[..length].last_chunk().expect("four bytes")
}

/// Only Linux can protect a process, and an emulator cannot. Whether the protection works is tested in
/// `sandbox.rs`.
const CONTROL: &[&str] = &["control", "--allow-missing-protection"];
const BLOCKED: [u8; 4] = [0; 4];
const OPEN: [u8; 4] = [127, 0, 0, 1];
/// The DNS servers of these tests have no signatures.
const SERVER: &str = "[server]\nlisten = [\"127.0.0.1:0\"]\ndnssec = false\n";

fn http(world: &World, request: &str) -> String {
    let mut stream = UnixStream::connect(world.store().api_socket()).expect("connected");
    stream.set_read_timeout(Some(Duration::from_secs(20))).expect("set");
    stream.write_all(request.as_bytes()).expect("sent");
    let mut reply = String::new();
    stream.read_to_string(&mut reply).expect("text");
    reply
}

fn get(world: &World, address: &str) -> String {
    http(world, &format!("GET {address} HTTP/1.1\r\nHost: localhost\r\n\r\n"))
}

/// The commands do the same with and without `control`.
#[test]
fn all_commands_of_release_0_1_work() {
    let world = World::new();
    for with_control in [true, false] {
        let _ = std::fs::remove_dir_all(world.place.join("state"));
        world.page("/a.txt", answer("200 OK", "", "||listed.example^\n||second.example^\n||third.example^\n"));
        let control = with_control.then(|| {
            let role = Role::start(&world, CONTROL);
            role.wait_for("started");
            role
        });
        // The first configuration, before `dns` can run at all.
        let own = |more: &str| {
            format!(
                "{SERVER}{more}[[rule]]\nmatch = \"||ruled.example^\"\naction = \"block\"\n[[group]]\nname = \"locked\"\nclients = [\"10.9.0.0/24\"]\ndefault = \"block\"\n"
            )
        };
        let lists = [("a", &*world.url("/a.txt"))];
        let output = world.apply(&lists, &own(""));
        assert!(text(&output).contains("version 1 is active: 4 names"), "{}", text(&output));
        assert!(text(&world.run(&["status"])).contains("attention: the DNS process is not running"));
        let (_dns, address) = dns(&world);
        assert_eq!((ask(&address, "www.listed.example"), ask(&address, "www.example")), (BLOCKED, OPEN));

        // Everything takes effect without a restart.
        world.page(
            "/a.txt",
            answer("200 OK", "", "||listed.example^\n||second.example^\n||third.example^\n||new.example^\n"),
        );
        assert_eq!(ask(&address, "new.example"), OPEN);
        let output = world.run(&["update"]);
        assert!(text(&output).contains("version 2 is active: 5 names"), "{}", text(&output));
        assert_eq!(ask(&address, "new.example"), BLOCKED);
        let output = world.run(&["rollback"]);
        assert_eq!(text(&output), "version 1 is active\n");
        assert_eq!(ask(&address, "new.example"), OPEN);
        let output = world.apply(&lists, &own("cache_mb = 5\n"));
        assert!(text(&output).contains("warning: server.cache_mb is used only after a restart of dns"));
        assert_eq!(ask(&address, "new.example"), BLOCKED);

        let output = world.run(&["explain", "https://www.listed.example/x", "--client", "127.0.0.1"]);
        assert_eq!(
            text(&output),
            "client 127.0.0.1: group default, because nothing else applies\n\
             1. www.listed.example: blocked by list a, which contains listed.example\n\
             result for type A: blocked; answer: A 0.0.0.0\n"
        );
        let output = world.run(&["explain", "x.ruled.example", "--type", "aaaa", "--client", "10.9.0.1"]);
        assert!(text(&output).contains("group locked, by its network\n"), "{}", text(&output));
        assert!(text(&output).contains("blocked by rule 1 (||ruled.example^)\n"), "{}", text(&output));
        assert!(text(&world.run(&["explain", "a.example", "--client", "8.8.8.8"])).contains("it may not ask"));

        assert_eq!(text(&world.run(&["pause", "5"])), "nothing is blocked for 5 minutes for: default\n");
        assert_eq!(ask(&address, "www.listed.example"), OPEN);
        assert!(text(&world.run(&["status"])).contains("attention: nothing is blocked for group default, 5 min left"));
        assert_eq!(text(&world.run(&["pause", "0"])), "blocking is active again for: default, locked\n");
        assert_eq!(ask(&address, "www.listed.example"), BLOCKED);
        assert!(text(&world.run(&["pause", "1", "--group", "locked"])).contains("for 1 minute for: locked\n"));
        let output = world.run(&["pause", "1", "--group", "nobody"]);
        assert_eq!((output.status.code(), text(&output).contains("there is no group")), (Some(1), true));

        // Names come from devices that nobody controls.
        let socket = client(&address);
        socket.send(&query(&[b"\x1b[2J\n", b"ruled", b"example"])).expect("sent");
        receive(&socket, &mut [0; 600]).expect("an answer");
        let output = text(&world.run(&["log", "--status", "blocked", "--name", "ruled"]));
        assert!(
            output.ends_with(" 127.0.0.1 A \\027[2j\\010.ruled.example blocked by rule 1 (||ruled.example^)\n"),
            "{output:?}"
        );
        let output = text(&world.run(&["log", "--name", "www.listed", "--limit", "2"]));
        assert_eq!(output.lines().count(), 2);
        assert!(output.lines().all(|line| line.contains(" www.listed.example ")), "{output}");
        assert_eq!(text(&world.run(&["log", "--client", "10.9.0.1"])), "");

        let output = text(&world.run(&["status"]));
        assert!(output.contains("configuration: version 3 is active; kept: 1, 2, 3\n"), "{output}");
        assert!(output.contains("list a: 4 names, loaded 20"), "{output}");
        let messages =
            output.lines().filter(|line| line.starts_with("attention") && !line.contains("without protection"));
        assert_eq!(messages.count(), 2, "restart and pause: {output}");
        drop(control);
    }
}

#[test]
fn the_api_answers_over_http() {
    let world = World::new();
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let mode = |path: &std::path::Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
    let socket = world.store().api_socket();
    assert_eq!((mode(&socket), mode(socket.parent().expect("a directory"))), (0o600, 0o700), "dns has the same group");

    assert!(get(&world, "/nothing").starts_with("HTTP/1.1 404 "));
    assert!(http(&world, "DELETE /v1/config HTTP/1.1\r\nHost: localhost\r\n\r\n").starts_with("HTTP/1.1 405 "));
    assert!(get(&world, "/v1/explain?name=a.example&client=127.0.0.1").starts_with("HTTP/1.1 503 "));
    let put = |body: &str, length: usize| {
        http(&world, &format!("PUT /v1/config HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length}\r\n\r\n{body}"))
    };
    let wrong = put("nonsense", 8);
    assert!(wrong.starts_with("HTTP/1.1 422 ") && wrong.contains("{\"error\":\"line 1: "), "{wrong}");
    let config = format!("{}{SERVER}[[upstream]]\nurl = \"udp://{}\"\n", world.protection, world.dns);
    assert!(put(&config, config.len()).starts_with("HTTP/1.1 200 "));
    assert!(get(&world, "/v1/config").contains(&config));
    let (_dns, address) = dns(&world);
    ask(&address, "secret.example");

    let metrics = get(&world, "/metrics");
    assert!(metrics.contains("\npacod_gate_dns_up 1\n"), "{metrics}");
    assert!(metrics.contains("\npacod_gate_queries_total{status=\"forwarded\"} 1\n"), "{metrics}");
    assert!(!metrics.contains("secret") && !metrics.contains("127.0.0.1"), "{metrics}");
    let statistics = get(&world, "/v1/statistics");
    assert!(statistics.contains("\"names\":[]") || statistics.contains("secret.example"), "{statistics}");
    let line = get(&world, "/v1/queries");
    assert!(line.contains("\"name\":\"secret.example\",\"type\":\"A\",\"status\":\"forwarded\""), "{line}");

    // A second process does not take the socket of the first one.
    for role in [CONTROL, &["dns"]] {
        let output = world.run(role);
        assert_eq!(output.status.code(), Some(1));
        assert!(text(&output).contains("another process is running already"), "{}", text(&output));
    }
    // One that was killed does not stand in the way.
    drop(control);
    Role::start(&world, CONTROL).wait_for("started");
}

#[test]
fn the_live_view_shows_new_queries() {
    let world = World::new();
    assert!(world.apply(&[], SERVER).status.success());
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let (mut server, address) = dns(&world);
    ask(&address, "first.example");
    let mut view = Role::start(&world, &["log", "--follow", "--name", "example"]);
    view.wait_for("first.example");
    ask(&address, "second.example");
    view.wait_for("second.example");
    // Another file, because the server starts anew.
    server.stop();
    let (_server, address) = dns(&world);
    ask(&address, "third.example");
    view.wait_for("third.example");
    view.stop();
    // The places of readers that have left are free again.
    for _ in 0..20 {
        let mut stream = UnixStream::connect(world.store().api_socket()).expect("connected");
        stream.write_all(b"GET /v1/queries?follow=true HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("sent");
        let mut start = [0; 12];
        stream.read_exact(&mut start).expect("an answer");
        assert_eq!(&start, b"HTTP/1.1 200");
    }
}

/// Half of the gate of phase 3.
#[test]
fn stopping_control_under_load_loses_no_query() {
    let world = World::new();
    // All clients of this test have the same address.
    let config = format!("{SERVER}rate = 0\n");
    assert!(world.apply(&[], &config).status.success());
    assert!(world.apply(&[], &config).status.success(), "a version to go back to");
    let (_dns, address) = dns(&world);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let clients: Vec<_> = (0..4)
            .map(|number| {
                let (address, done) = (&address, &done);
                scope.spawn(move || {
                    let socket = client(address);
                    let (mut count, mut reply) = (0u32, [0; 600]);
                    while !done.load(Ordering::SeqCst) {
                        let label = format!("n{}", count % 50 + number * 50);
                        socket.send(&query(&[label.as_bytes(), b"example"])).expect("sent");
                        receive(&socket, &mut reply).expect("no query may be lost");
                        count += 1;
                    }
                    count
                })
            })
            .collect();
        for _ in 0..5 {
            let mut control = Role::start(&world, CONTROL);
            control.wait_for("started");
            // In the middle of a change.
            let mut change = Role::start(&world, &["rollback"]);
            std::thread::sleep(Duration::from_millis(50));
            control.stop();
            change.stop();
        }
        done.store(true, Ordering::SeqCst);
        let total: u32 = clients.into_iter().map(|client| client.join().expect("no query was lost")).sum();
        assert!(total > 1000, "{total} queries");
    });
}

/// The last queries are in the log although it is written only every five seconds.
#[test]
fn dns_ends_in_order() {
    let world = World::new();
    assert!(world.apply(&[], SERVER).status.success());
    let (mut server, address) = dns(&world);
    ask(&address, "last.example");
    let killed = Command::new("sh").arg("-c").arg(format!("kill {}", server.child.id())).status().expect("started");
    assert!(killed.success());
    assert_eq!(server.child.wait().expect("ended").code(), Some(0));
    assert!(text(&world.run(&["log"])).contains(" last.example "));
}

/// Work package 4.1 with the real processes and, on Linux, inside the sandbox.
#[test]
fn encrypted_servers_can_be_used_from_one_moment_to_the_next() {
    let mut world = World::new();
    assert!(world.apply(&[], SERVER).status.success());
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let (server, address) = dns(&world);
    assert_eq!(ask(&address, "one.example"), OPEN);
    let asked = |world: &World| world.asked.each_ref().map(|count| count.load(Ordering::SeqCst));
    let [plain, 0] = asked(&world) else { panic!("nothing is encrypted yet") };

    world.upstream = world.secure("lists.example");
    let output = world.apply(&[], SERVER);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(ask(&address, "one.example"), OPEN);
    assert_eq!(asked(&world), [plain, 1], "the stored answer came from the old server");

    // The address of the provider is asked for with encryption too.
    world.page("/a.txt", answer("200 OK", "", "||listed.example^\n"));
    let output = world.apply(&[("a", &world.url("/a.txt"))], SERVER);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(ask(&address, "listed.example"), BLOCKED);
    assert_eq!(asked(&world), [plain, 3]);
    assert!(!text(&world.run(&["status"])).contains("upstream server"));

    world.upstream = world.secure("other.example") + &world.secure("lists.example");
    assert!(world.apply(&[], SERVER).status.success());
    assert_eq!(ask(&address, "two.example"), OPEN, "from the second server");
    assert_eq!(asked(&world), [plain, 4]);
    let status = text(&world.run(&["status"]));
    assert!(status.contains("attention: upstream server tls://127.0.0.1:"), "{status}");
    assert!(status.contains("no safe connection: invalid peer certificate"), "{status}");
    assert!(get(&world, "/metrics").contains("\npacod_gate_upstream_up{server=\"1\"} 0\n"));
    server.wait_for("attention: upstream server tls://127.0.0.1:");

    world.upstream = world.secure("other.example");
    assert!(world.apply(&[], SERVER).status.success());
    let socket = client(&address);
    socket.send(&query(&[b"three", b"example"])).expect("sent");
    let mut reply = [0; 600];
    receive(&socket, &mut reply).expect("an answer");
    assert_eq!(reply[3] & 15, 2, "SERVFAIL, and nothing without encryption");
    assert_eq!(asked(&world), [plain, 4]);
}

/// Work package 4.3 with the real processes.
#[test]
fn wrong_signatures_are_refused_and_explained() {
    let signed = signed::World::new(0);
    let mut world = World::new();
    world.upstream = format!("[[upstream]]\nurl = \"udp://{}\"\n", signed.address);
    let config = |anchor: &str| {
        format!("[server]\nlisten = [\"127.0.0.1:0\"]\ntrust_anchors = [\"{anchor}\"]\ntime_servers = []\n")
    };
    // An anchor that fits to nothing, as with a wrong clock.
    let wrong = signed::World::new(0).anchor;
    assert!(world.apply(&[], &config(&wrong)).status.success());
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let (_server, _) = dns(&world);
    let explain = |name: &str| text(&world.run(&["explain", name, "--client", "127.0.0.1"]));
    assert!(explain("www.good").contains("answer: SERVFAIL"));
    assert!(text(&world.run(&["status"])).contains("attention: DNSSEC: no signature could be verified yet"));

    assert!(world.apply(&[], &config(&signed.anchor)).status.success());
    let good = explain("www.good");
    assert!(good.contains("answer: A 192.0.2.7") && !good.contains("DNSSEC"), "{good}");
    let damaged = explain("www.damaged");
    assert!(damaged.contains("result for type A: failed; answer: SERVFAIL"), "{damaged}");
    assert!(damaged.contains("the signatures of the answer are wrong or missing (DNSSEC): "), "{damaged}");
    assert!(!text(&world.run(&["status"])).contains("DNSSEC"), "the clock is right");
    assert!(get(&world, "/metrics").contains("\npacod_gate_dnssec_bogus_total 1\n"));
}

/// Work package 5.1 with the real processes, on Linux with all protections: the certificate is missing at
/// the start, arrives, and is replaced.
#[test]
fn a_certificate_arrives_while_dns_runs() {
    let mut world = World::new();
    world.protection += "[encrypted]\ntls = [\"127.0.0.1:0\"]\nname = \"dns.home.arpa\"\n";
    let output = world.apply(&[], SERVER);
    assert!(output.status.success());
    assert!(text(&output).contains("warning: encrypted.name: clients find the encrypted servers only if"));
    let directory = world.store().tls();
    std::fs::create_dir(&directory).expect("a new directory");
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let (server, _) = dns(&world);
    let line = server.wait_for("DNS over TLS on ");
    let address = line.rsplit(' ').next().expect("an address").trim();
    let status = || text(&world.run(&["status"]));
    assert!(status().contains("attention: the certificate for encrypted DNS cannot be used: "), "{}", status());
    for _ in 0..2 {
        let key = rcgen::KeyPair::generate().expect("a key");
        let parameters = rcgen::CertificateParams::new(vec!["dns.home.arpa".to_string()]).expect("a name");
        let certificate = parameters.self_signed(&key).expect("signed").pem();
        std::fs::write(directory.join("key.pem"), key.serialize_pem()).expect("written");
        std::fs::write(directory.join("certificate.pem"), &certificate).expect("written");
        // Every version makes the process look at the files, and so does time.
        assert!(world.apply(&[], SERVER).status.success());
        assert!(!status().contains("certificate for encrypted DNS"), "{}", status());
        // The certificate is its own authority here.
        let url = format!("tls://{address}");
        let endpoint = pacod_gate_resolver::endpoint::Endpoint::parse(&url, Some("dns.home.arpa"), Some(&certificate));
        let upstream = pacod_gate_resolver::upstream::Upstream::new(&[endpoint.expect("correct")], None);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
        let ask = pacod_gate_resolver::upstream::Ask {
            name: pacod_gate_wire::Name::from_text("a.example").expect("a name"),
            qtype: 1,
            dnssec_ok: false,
            checking_disabled: false,
            source: 0,
        };
        let reply = runtime.block_on(upstream.expect("usable").ask(&ask)).expect("an answer over TLS");
        assert_eq!(reply.message[3] & 15, 0);
    }
}

/// Work package 5.2 with the real processes. The server of the test answers every name with 127.0.0.1.
#[test]
fn refused_addresses_are_explained() {
    let mut world = World::new();
    let open = std::mem::take(&mut world.protection);
    assert!(world.apply(&[], SERVER).status.success());
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let (_server, address) = dns(&world);
    let explain = |world: &World| text(&world.run(&["explain", "a.example", "--client", "127.0.0.1"]));
    let found = explain(&world);
    assert!(found.contains("refused: private address from a public server (protection.rebinding)"), "{found}");
    assert!(found.contains("answer: no data"), "{found}");
    world.protection = format!("{open}protection.block_networks = [\"192.88.99.0/24\", \"127.0.0.0/8\"]\n");
    assert!(world.apply(&[], SERVER).status.success());
    let found = explain(&world);
    assert!(found.contains("refused: network 2 (127.0.0.0/8)"), "{found}");
    ask(&address, "a.example");
    let log = text(&world.run(&["log", "--status", "blocked"]));
    assert!(log.contains(" a.example blocked by network 2 (127.0.0.0/8)\n"), "{log}");
    ask(&address, "mask.icloud.com");
    let log = text(&world.run(&["log", "--status", "local"]));
    assert!(log.contains(" mask.icloud.com local by special name of iCloud Private Relay"), "{log}");
    world.protection = open;
    assert!(world.apply(&[], SERVER).status.success());
    assert!(explain(&world).contains("answer: A 127.0.0.1"));
}

/// Without a protection, `control` needs consent; with it, every thread of both processes has it.
#[test]
fn protection_is_complete_or_needs_consent() {
    let world = World::new();
    assert!(world.apply(&[], SERVER).status.success());
    let control = Role::start(&world, &["control"]);
    let line = control.lines.recv_timeout(Duration::from_secs(20)).expect("a line");
    let (dns, _) = dns(&world);
    let status = text(&world.run(&["status"]));
    if line.contains("started") {
        assert!(!status.contains("without protection"), "{status}");
        for role in [&control, &dns] {
            let threads = std::fs::read_dir(format!("/proc/{}/task", role.child.id())).expect("a process");
            let mut count = 0;
            for thread in threads {
                let status = std::fs::read_to_string(thread.expect("a thread").path().join("status")).expect("text");
                assert!(status.contains("\nSeccomp:\t2\n") && status.contains("\nNoNewPrivs:\t1\n"), "{status}");
                count += 1;
            }
            assert!(count >= 2, "{count} threads");
        }
    } else {
        assert!(std::env::var_os("CI").is_none() || !cfg!(target_os = "linux"), "{line}");
        assert!(line.contains("use --allow-missing-protection"), "{line}");
        assert!(status.contains("attention: dns runs without protection of files"), "{status}");
    }
}
