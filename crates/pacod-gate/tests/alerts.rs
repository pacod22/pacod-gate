//! Work package 5.5: alerts and syslog with the real processes.
#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::io::Read;
use std::net::{TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::role::{BLOCKED, CONTROL, Role, SERVER, ask, client, dns, query, receive};
use common::{World, answer, list, text};

/// A syslog server for TCP. Returns its port and what it has received.
fn syslog(listener: TcpListener) -> (u16, Arc<Mutex<Vec<String>>>) {
    let port = listener.local_addr().expect("an address").port();
    let received: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = received.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut text = String::new();
            stream.read_to_string(&mut text).expect("text");
            let mut rest = &text[..];
            // Each message has its length before it.
            while let Some((length, more)) = rest.split_once(' ') {
                let (message, more) = more.split_at(length.parse().expect("a length"));
                seen.lock().expect("no panic").push(message.to_string());
                rest = more;
            }
        }
    });
    (port, received)
}

fn local() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").expect("a socket")
}

/// Waits for a message that contains this text.
fn wait_for(received: &Mutex<Vec<String>>, what: &str, longest: u64) -> String {
    let end = Instant::now() + Duration::from_secs(longest);
    loop {
        let found = received.lock().expect("no panic").iter().find(|message| message.contains(what)).cloned();
        if let Some(found) = found {
            return found;
        }
        assert!(Instant::now() < end, "{what:?} is missing in {:?}", received.lock().expect("no panic"));
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn receiver(name: &str, url: &str, more: &str) -> String {
    format!("[[receiver]]\nname = \"{name}\"\nurl = \"{url}\"\nprivate = true\n{more}\n")
}

#[test]
fn a_problem_is_told_when_it_begins_and_when_it_ends() {
    let world = World::new();
    let (port, tcp) = syslog(local());
    let udp = UdpSocket::bind("127.0.0.1:0").expect("a socket");
    let udp_port = udp.local_addr().expect("an address").port();
    let packets: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = packets.clone();
    std::thread::spawn(move || {
        let mut buffer = [0; 3000];
        while let Ok(length) = udp.recv(&mut buffer) {
            seen.lock().expect("no panic").push(String::from_utf8_lossy(&buffer[..length]).into_owned());
        }
    });
    // The web server has a certificate of its own authority. The address is a secret.
    const SECRET: &str = "T0-very-secret-path";
    world.page(&format!("/{SECRET}"), answer("204 No Content", "", ""));
    let (address, token) = (world.place.join("address"), world.place.join("token"));
    fs::write(&address, format!("{}\n", world.url(&format!("/{SECRET}")))).expect("written");
    fs::write(&token, "hidden-token\n").expect("written");
    let ca = fs::read_to_string(world.place.join("ca.pem")).expect("text");
    let hook = format!(
        "[[receiver]]\nname = \"chat\"\nurl_file = \"{}\"\ntoken_file = \"{}\"\nprivate = true\nca = \"\"\"\n{ca}\"\"\"\n",
        address.display(),
        token.display()
    );
    let more = [
        SERVER,
        &receiver("tcp", &format!("tcp://127.0.0.1:{port}"), ""),
        &receiver("udp", &format!("udp://127.0.0.1:{udp_port}"), "level = \"error\""),
        &hook,
    ]
    .concat();
    let applied = world.apply(&[], &more);
    assert!(applied.status.success(), "{}", text(&applied));

    let tested = world.run(&["test-alert"]);
    assert!(tested.status.success(), "{}", text(&tested));
    assert!(wait_for(&tcp, "test message", 5).starts_with("<29>1 "));
    wait_for(&packets, "test message", 5);

    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let begun = " - dns-stopped - the DNS process is not running";
    let line = wait_for(&tcp, begun, 30);
    assert!(line.starts_with("<27>1 20"), "{line}");
    wait_for(&packets, begun, 10);
    let post = wait_for(&world.requests, "dns-stopped", 10);
    assert!(post.starts_with(&format!("POST /{SECRET} HTTP/1.1\r\n")), "{post}");
    assert!(post.to_ascii_lowercase().contains("\r\nauthorization: bearer hidden-token\r\n"), "{post}");
    let body: serde_json::Value = serde_json::from_str(post.split_once("\r\n\r\n").expect("a body").1).expect("JSON");
    assert_eq!(body["messages"][0]["event"], "problem");
    assert!(body["text"].as_str().is_some_and(|text| text.contains("error: the DNS process is not running")), "{body}");

    // The secret address does not work any more. Nobody can read it anywhere.
    world.page(&format!("/{SECRET}"), answer("403 Forbidden", "", ""));
    let (_dns, _) = dns(&world);
    wait_for(&tcp, "resolved: the DNS process is not running", 60);
    wait_for(&packets, "resolved: the DNS process is not running", 10);
    let said = control.wait_for("attention: receiver chat");
    let status = text(&world.run(&["status"]));
    assert!(status.contains("receiver chat: the server answers with status 403"), "{status}");
    for shown in [&said, &status] {
        assert!(!shown.contains(SECRET) && !shown.contains("hidden-token"), "{shown}");
    }
    let count = |event: &str| tcp.lock().expect("no panic").iter().filter(|line| line.contains(event)).count();
    assert_eq!((count(begun), count("resolved: the DNS")), (1, 1));
}

/// The condition of PLAN.md for this work package.
#[test]
fn receivers_that_do_not_work_hold_up_nothing() {
    let world = World::new();
    world.page("/threats", answer("200 OK", "", &list(0..400)));
    let (good, received) = syslog(local());
    // Nobody listens; accepts and never reads; accepts TLS connections and never answers.
    let refusing = local().local_addr().expect("an address").port();
    let (mute, held) = (local(), Arc::new(Mutex::new(Vec::new())));
    let mute_port = mute.local_addr().expect("an address").port();
    let hold = held.clone();
    std::thread::spawn(move || {
        for stream in mute.incoming().flatten() {
            hold.lock().expect("no panic").push(stream);
        }
    });
    let ca = format!("ca = \"\"\"\n{}\"\"\"", fs::read_to_string(world.place.join("ca.pem")).expect("text"));
    let more = [
        SERVER,
        "rate = 0\n",
        &receiver("refuses", &format!("tcp://127.0.0.1:{refusing}"), ""),
        &receiver("mute", &format!("tls://127.0.0.1:{mute_port}"), &ca),
        &receiver("silent", &format!("https://127.0.0.1:{mute_port}/x"), &ca),
        // Packets to this network go nowhere.
        &receiver("nowhere", "tcp://192.0.2.1:601", "queries = true"),
        &receiver("good", &format!("tcp://127.0.0.1:{good}"), ""),
    ]
    .concat();
    // The end of the address, then one more line.
    let url = format!("{}\"\nalert = \"error", world.url("/threats"));
    let applied = world.apply(&[("threats", &url)], &more);
    assert!(applied.status.success(), "{}", text(&applied));
    let (_dns, address) = dns(&world);
    let done = AtomicBool::new(false);
    let slowest = AtomicU32::new(0);
    std::thread::scope(|scope| {
        for number in 0..3 {
            let (address, done, slowest) = (&address, &done, &slowest);
            scope.spawn(move || {
                let socket = client(address);
                let (mut count, mut reply) = (0u32, [0; 600]);
                while !done.load(Ordering::SeqCst) {
                    let label = format!("n{}", count % 100 + number * 100);
                    let start = Instant::now();
                    socket.send(&query(&[label.as_bytes(), b"example"])).expect("sent");
                    receive(&socket, &mut reply).expect("no query may be lost");
                    slowest.fetch_max(start.elapsed().as_millis() as u32, Ordering::SeqCst);
                    count += 1;
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
        }
        let control = Role::start(&world, CONTROL);
        control.wait_for("started");
        std::thread::sleep(Duration::from_secs(8));
        // From now on: what was in the log before is old.
        assert_eq!(ask(&address, "n399.example"), BLOCKED);
        let hit = wait_for(&received, " - list - client 127.0.0.1 asked for n", 30);
        assert!(hit.starts_with("<27>1 ") && hit.ends_with(".example, which is blocked by list threats"), "{hit}");
        // Each of these is a call that works while the receivers do not.
        let start = Instant::now();
        let status = text(&world.run(&["status"]));
        assert!(status.contains("attention: receiver refuses: no connection"), "{status}");
        assert!(!status.contains("receiver good"), "{status}");
        assert!(world.apply(&[("threats", &url)], &more).status.success());
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());

        // One that works again gets what it has missed.
        let listener = TcpListener::bind(("127.0.0.1", refusing)).expect("the port is still free");
        let (_, late) = syslog(listener);
        wait_for(&late, " - list - client 127.0.0.1 asked for n", 60);
        done.store(true, Ordering::SeqCst);
    });
    assert!(slowest.load(Ordering::SeqCst) < 2000, "a query took {slowest:?} ms");
    let hits = received.lock().expect("no panic").iter().filter(|line| line.contains(" - list - ")).count();
    assert_eq!(hits, 1, "the same client and list are told once");
}

/// Data in names, as `iodine` and `dnscat2` send it. Both were also tested themselves; see
/// `docs/adr/0029`.
#[test]
fn a_tunnel_is_an_alert_and_a_finding() {
    let world = World::new();
    let (port, received) = syslog(local());
    let more = [SERVER, "rate = 0\n", &receiver("siem", &format!("tcp://127.0.0.1:{port}"), "")].concat();
    assert!(world.apply(&[], &more).status.success());
    let (_dns, address) = dns(&world);
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    std::thread::sleep(Duration::from_secs(6));
    assert!(text(&world.run(&["findings"])).contains("nothing suspicious"));
    // Twice as many as needed: a window can end in between.
    for number in 0..400u64 {
        ask(&address, &format!("{:040x}.t.example.com", u128::from(number) * 0x9e37_79b9_7f4a_7c15_f39c));
    }
    let expected = "client 127.0.0.1 probably sends data through DNS, with names below example.com";
    let line = wait_for(&received, expected, 20);
    assert!(line.starts_with("<27>1 ") && line.contains(" - tunnel - "), "{line}");
    let found = text(&world.run(&["findings"]));
    assert!(found.contains(expected), "{found}");
    // Without names and clients, "nothing" would be wrong.
    assert!(world.apply(&[], &format!("{SERVER}[log]\nlevel = \"no-domains\"")).status.success());
    let refused = world.run(&["findings"]);
    assert!(!refused.status.success() && text(&refused).contains("log.level"), "{}", text(&refused));
}

#[test]
fn the_query_log_goes_to_syslog_without_a_gap() {
    let world = World::new();
    assert!(world.apply(&[], SERVER).status.success());
    let (_dns, address) = dns(&world);
    let mut control = Role::start(&world, CONTROL);
    control.wait_for("started");
    ask(&address, "before.example");
    // Added while everything runs.
    let (port, received) = syslog(local());
    let more = [SERVER, &receiver("siem", &format!("tcp://127.0.0.1:{port}"), "queries = true")].concat();
    // The place in the log must exist before the queries that are expected.
    std::thread::sleep(Duration::from_secs(6));
    assert!(world.apply(&[], &more).status.success());
    let note = world.place.join("state/control/log-for-siem.json");
    let mut number = 0;
    let end = Instant::now() + Duration::from_secs(40);
    while received.lock().expect("no panic").is_empty() {
        assert!(Instant::now() < end, "no query arrives");
        ask(&address, &format!("first{number}.example"));
        number += 1;
        std::thread::sleep(Duration::from_millis(500));
    }
    let line = wait_for(&received, "name=first", 1);
    assert!(line.starts_with("<30>1 ") && line.contains(" - query - client=127.0.0.1 name=first"), "{line}");
    assert!(line.contains(" type=A status=forwarded code=0 reason=\"default of the group\" micros="), "{line}");

    let socket = client(&address);
    let labels: [&[u8]; 2] = [b"e\"vil\n<27>1 \xff", b"example"];
    socket.send(&query(&labels)).expect("sent");
    receive(&socket, &mut [0; 600]).expect("an answer");
    let evil = wait_for(&received, "vil\\010<27>1", 20);
    assert!(evil.bytes().all(|byte| (b' '..=b'~').contains(&byte)), "{evil}");

    // It is written down only once a minute, but at the latest after that.
    let end = Instant::now() + Duration::from_secs(80);
    while !note.exists() {
        assert!(Instant::now() < end, "the place is not written down");
        ask(&address, "waiting.example");
        std::thread::sleep(Duration::from_millis(500));
    }
    control.stop();
    for number in 0..700 {
        ask(&address, &format!("n{number}.missed.example"));
    }
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    wait_for(&received, "name=n699.missed.example", 40);
    let all = received.lock().expect("no panic").join("\n");
    for number in 0..700 {
        assert!(all.contains(&format!("name=n{number}.missed.example ")), "query {number} is missing");
    }
    assert!(!all.contains("before.example"), "it was there before the receiver");
}

/// Whoever may change the configuration must not get at passwords and keys of the gateway itself.
#[test]
fn no_file_of_the_gateway_leaves_it_as_a_token() {
    let world = World::new();
    world.page("/hook", answer("200 OK", "", ""));
    let ca = fs::read_to_string(world.place.join("ca.pem")).expect("text");
    let own = world.place.join("state/control");
    fs::create_dir_all(own.join("tls")).expect("a directory");
    fs::write(own.join("users.json"), "[{\"name\":\"admin\",\"totp\":\"7e57\"}]").expect("written");
    fs::write(own.join("tls/key.pem"), "7e57\n7e57\n").expect("written");
    let link = world.place.join("link");
    std::os::unix::fs::symlink(own.join("users.json"), &link).expect("a link");
    let lines = world.file("lines", "7e57\n7e57\n");
    let good = world.file("token", "a-token\n");
    let run = |setting: &str, path: &str| {
        let more = format!("url = \"{}\"\nca = \"\"\"\n{ca}\"\"\"\n{setting} = \"{path}\"", world.url("/hook"));
        let more = if setting == "url_file" { more.split_once('\n').expect("lines").1.to_string() } else { more };
        let entry = format!("[[receiver]]\nname = \"hook\"\nprivate = true\n{more}\n");
        let applied = world.apply(&[], &entry);
        assert!(applied.status.success(), "{}", text(&applied));
        let sent = world.run(&["test-alert"]);
        (sent.status.success(), text(&sent))
    };
    let (users, key) = (own.join("users.json"), own.join("tls/key.pem"));
    let around = world.place.join("state/control/../control/users.json");
    for path in [&users, &key, &link, &around] {
        for setting in ["token_file", "url_file"] {
            let (sent, said) = run(setting, path.to_str().expect("UTF-8"));
            assert!(!sent && said.contains("belongs to pacod-gate itself"), "{setting} {path:?}: {said}");
        }
    }
    let (sent, said) = run("token_file", &lines);
    assert!(!sent && said.contains("one line"), "{said}");
    assert!(world.requests.lock().expect("no panic").is_empty());
    assert!(run("token_file", &good).0);
    assert!(world.requests.lock().expect("no panic")[0].contains("Bearer a-token"));
}
