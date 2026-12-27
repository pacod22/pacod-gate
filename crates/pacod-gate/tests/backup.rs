//! Work package 6.8: a backup, restored on an empty system, gives the same decisions.
#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::gate::{Gate, config};
use common::role::{CONTROL, Role, SERVER, dns};
use common::{World, answer, text};
use pacod_gate_control::now;
use pacod_gate_dhcp::{Book, Client, Lease};
use pacod_gate_policy::Policy;
use pacod_gate_wire::Name;

const PASSPHRASE: &str = "correct horse battery staple";

/// Runs the program for another state directory, with this as its input.
fn run(state: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut process = Command::new(env!("CARGO_BIN_EXE_pacod-gate"));
    process.args(args).arg("--state").arg(state);
    let process = process.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let mut process = process.expect("the program starts");
    let mut stdin = process.stdin.take().expect("a pipe");
    std::thread::scope(|scope| {
        // The program may stop before it has read everything.
        scope.spawn(move || drop(stdin.write_all(input)));
        process.wait_with_output().expect("an end")
    })
}

fn back_up(world: &World) -> (PathBuf, String) {
    let file = world.place.join("backup");
    let _ = fs::remove_file(&file);
    let passphrase = world.file("passphrase", &format!("{PASSPHRASE}\n"));
    let done = world.run(&["backup", file.to_str().expect("UTF-8"), "--passphrase-file", &passphrase]);
    assert!(done.status.success(), "{}", text(&done));
    (file, text(&done))
}

fn restore(state: &Path, file: &Path) -> Output {
    run(state, &["restore", file.to_str().expect("UTF-8")], format!("{PASSPHRASE}\n").as_bytes())
}

/// Everything below a directory with its content, except logs, locks and sockets.
fn content(state: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut left = vec![state.to_path_buf()];
    while let Some(path) = left.pop() {
        for entry in fs::read_dir(&path).into_iter().flatten().flatten() {
            let kind = entry.file_type().expect("a type");
            if kind.is_dir() && entry.file_name() != "audit" {
                left.push(entry.path());
            } else if kind.is_file() && entry.file_name() != "lock" {
                found.push((entry.path(), fs::read(entry.path()).expect("readable")));
            } else if kind.is_symlink() {
                let target = fs::read_link(entry.path()).expect("a link");
                found.push((entry.path(), target.to_string_lossy().into_owned().into_bytes()));
            }
        }
    }
    found.sort();
    found
}

/// Lists, own rules, regular expressions, zones, redirections, and groups that differ in all of them.
fn rich(world: &World) {
    let list = |start: u32, end: u32| (start..end).map(|n| format!("||n{n}.example^\n")).collect::<String>();
    world.page("/ads.txt", answer("200 OK", "", &list(0, 4000)));
    world.page("/more.txt", answer("200 OK", "", &list(3000, 7000)));
    world.page("/good.txt", answer("200 OK", "", &list(3500, 3700)));
    let entry = |name: &str, action: &str| {
        let url = world.url(&format!("/{name}.txt"));
        format!("[[list]]\nname = \"{name}\"\nurl = \"{url}\"\naction = \"{action}\"\nprivate = true\n")
    };
    let text = [
        "protection.rebinding = false\n",
        SERVER,
        &format!("[updates]\nca_file = \"{}\"\n", world.place.join("ca.pem").display()),
        &world.upstream,
        &entry("ads", "block"),
        &entry("more", "block"),
        &entry("good", "allow"),
        r#"
[[group]]
name = "default"
lists = ["ads"]
[[group]]
name = "children"
clients = ["127.0.0.2"]
lists = ["ads", "more", "good"]
block_answer = "nxdomain"
[[group]]
name = "strict"
clients = ["127.0.0.3"]
lists = ["good"]
default = "block"
[[rule]]
match = "||n10.example^"
action = "allow"
[[rule]]
match = "/^n7[0-9]*5\\.example$/"
action = "block"
groups = ["children"]
[[zone]]
name = "home.arpa"
[[record]]
name = "n1.home.arpa"
type = "A"
data = "192.168.1.5"
[[redirect]]
match = "n9999.example"
to = "192.0.2.9"
"#,
    ]
    .concat();
    let applied = world.run(&["apply", &world.file("rich.toml", &text)]);
    assert!(applied.status.success(), "{}", crate::text(&applied));
}

#[test]
fn a_restored_system_gives_the_same_decisions_for_10000_names() {
    let world = World::new();
    rich(&world);
    // As the DHCP process writes them.
    let mut leases = Book::default();
    let lease = |last: u8| Lease {
        address: [192, 0, 2, last].into(),
        client: Client::Mac([2, 0, 0, 0, 0, last]),
        mac: [2, 0, 0, 0, 0, last],
        until: now() + 1000,
        name: Some("tv".into()),
    };
    let lines = leases.add(lease(1), now()) + &leases.add(lease(2), now());
    fs::create_dir_all(world.place.join("state/dhcp")).expect("a directory");
    fs::write(world.place.join("state/dhcp/leases"), &lines).expect("written");
    let (file, said) = back_up(&world);
    assert!(said.contains("version 1, 3 lists, 0 users, 2 leases; read again and complete"), "{said}");
    assert_eq!(fs::metadata(&file).expect("a file").permissions().mode() & 0o777, 0o600);
    let sealed = fs::read(&file).expect("readable");
    for secret in [&b"n1.home.arpa"[..], b"n100.example", b"127.0.0.2", PASSPHRASE.as_bytes()] {
        assert!(!sealed.windows(secret.len()).any(|part| part == secret), "it can be read");
    }

    // An empty system, and nobody who has the lists.
    for list in ["/ads.txt", "/more.txt", "/good.txt"] {
        world.page(list, answer("404 Not Found", "", ""));
    }
    let new = World::new();
    let state = new.place.join("state");
    let done = restore(&state, &file);
    assert!(done.status.success(), "{}", text(&done));
    assert!(text(&done).contains("3 lists; 2 leases; users: none\nversion 1 is active"), "{}", text(&done));
    assert_eq!(fs::read_to_string(state.join("versions/leases")).expect("for the DHCP process"), lines);

    let policies = [&world, &new].map(|world| Policy::open(&world.store().current().join("policy")).expect("sound"));
    let [old, restored] = &policies;
    let (mut compared, mut blocked) = (0, [0; 3]);
    for number in 0..10_000 {
        for ending in ["example", "home.arpa"] {
            let name = Name::from_text(&format!("n{number}.{ending}")).expect("valid");
            for group in 0..3u8 {
                let see = |policy: &Policy| {
                    let decision = policy.decide(group, &name, 1);
                    (format!("{decision:?}"), format!("{:?}", policy.route(group, &name, 1, true)))
                };
                let decision = see(old);
                assert_eq!(decision, see(restored), "{name} in group {group}");
                blocked[usize::from(group)] += usize::from(decision.0.contains("Block"));
                compared += 1;
            }
        }
    }
    // Not all the same: each group decides in its own way.
    assert_eq!(compared, 60_000);
    assert!(blocked[0] > 3000 && blocked[1] > blocked[0] && blocked[2] > blocked[1], "{blocked:?}");

    // And as the running servers see it.
    let servers = [dns(&world), dns(&new)];
    for name in ["n5.example", "n10.example", "n3600.example", "n6000.example", "n7005.example", "n1.home.arpa"] {
        for client in ["127.0.0.1", "127.0.0.2", "127.0.0.3"] {
            let [one, two] = [&world, &new].map(|world| text(&world.run(&["explain", name, "--client", client])));
            assert_eq!(one, two);
            assert!(one.contains(name), "{one}");
        }
    }
    drop(servers);
    // The next update does not take the restored lists for new ones.
    let lists = [&world, &new].map(|world| fs::read(world.store().list("ads")).expect("a list"));
    assert_eq!(lists[0], lists[1]);
}

#[test]
fn a_damaged_or_foreign_backup_changes_nothing() {
    let world = World::new();
    rich(&world);
    let (file, _) = back_up(&world);
    let sealed = fs::read(&file).expect("readable");
    // The same directory, with something else in it by now.
    assert!(world.apply(&[], "[log]\nlevel = \"off\"").status.success());
    let state = world.place.join("state");
    let before = content(&state);
    let mut changed = sealed.clone();
    changed[sealed.len() / 2] ^= 1;
    let head = 18 + 1 + 4 + 4 + 16;
    let cases = [
        ("passphrase", PASSPHRASE.to_uppercase(), sealed.clone()),
        ("12 characters", "short".into(), sealed.clone()),
        ("damaged", PASSPHRASE.into(), changed),
        ("not complete", PASSPHRASE.into(), sealed[..sealed.len() - 1].to_vec()),
        ("damaged", PASSPHRASE.into(), sealed[..head + (64 << 10) + 16].to_vec()),
        ("damaged", PASSPHRASE.into(), [&sealed[..], b"x"].concat()),
        ("not a backup", PASSPHRASE.into(), b"[server]\n".to_vec()),
        ("not a backup", PASSPHRASE.into(), Vec::new()),
    ];
    for (expected, passphrase, content_) in cases {
        let input = [passphrase.as_bytes(), b"\n", &content_].concat();
        let done = run(&state, &["restore", "-"], &input);
        assert!(!done.status.success() && text(&done).contains(expected), "{expected}: {}", text(&done));
        assert_eq!(content(&state), before, "{expected}");
    }
    // On an empty system nothing appears that would look like a configuration.
    let empty = World::new();
    assert!(!run(&empty.place.join("state"), &["restore", "-"], b"a wrong passphrase\nx").status.success());
    assert!(!empty.place.join("state/current").exists());
    // Never over another file, and nothing useless stays behind.
    let path = file.to_str().expect("UTF-8");
    let input = format!("{PASSPHRASE}\n");
    assert!(!run(&state, &["backup", path], input.as_bytes()).status.success());
    assert_eq!(fs::read(&file).expect("readable"), sealed);
    let other = world.place.join("other");
    let refused = run(&state, &["backup", other.to_str().expect("UTF-8")], b"short\n");
    assert!(!refused.status.success() && !other.exists(), "{}", text(&refused));
}

#[test]
fn if_the_dns_process_refuses_everything_is_as_before() {
    let world = World::new();
    rich(&world);
    let (file, _) = back_up(&world);
    let new = World::new();
    new.page("/ads.txt", answer("200 OK", "", "||own.example^\n"));
    assert!(new.apply(&[("ads", &new.url("/ads.txt"))], SERVER).status.success());
    // Somebody at the place of the DNS process who accepts no version.
    let socket = new.store().dns_socket();
    fs::create_dir_all(socket.parent().expect("a directory")).expect("created");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = [0; 4096];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(br#"{"Err":"not this one"}"#);
        }
    });
    let state = new.place.join("state");
    let before = content(&state);
    let done = restore(&state, &file);
    assert!(!done.status.success() && text(&done).contains("not this one"), "{}", text(&done));
    assert_eq!(content(&state), before);
}

#[test]
fn users_come_back_and_all_sessions_end() {
    let more = "[[receiver]]\nname = \"chat\"\nurl_file = \"/nowhere/url\"\n";
    let gate = Gate::with(World::new(), &format!("{}{more}", config()));
    let admin = gate.person("admin", "administrator");
    let program = gate.command(&["app", "add", "program", "--role", "viewer"]);
    let order = |rest: &str| format!("{{\"passphrase\":\"{PASSPHRASE}\"}}\n{rest}");
    // Over the network it is the same file, but this test reads only its head.
    let host = gate.host();
    let body = order("");
    let head = gate.head(&format!(
        "POST /v1/backup HTTP/1.1\r\nHost: {host}\r\nOrigin: https://{host}\r\nCookie: {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        admin.cookie,
        body.len()
    ));
    assert!(head.starts_with("HTTP/1.1 200") && head.contains("application/octet-stream"), "{head}");
    let (file, _) = back_up(&gate.world);

    let late = gate.person("late", "viewer");
    assert_eq!(gate.send("GET", "/v1/status", Some(&late.cookie), "").status, 200);
    let state = gate.world.place.join("state");
    let done = restore(&state, &file);
    assert!(done.status.success(), "{}", text(&done));
    let said = text(&done);
    assert!(said.contains("users: admin\n") && said.contains("/nowhere/url is missing"), "{said}");
    for cookie in [&admin.cookie, &late.cookie] {
        assert_eq!(gate.send("GET", "/v1/status", Some(cookie), "").status, 401, "a session goes on");
    }
    assert_eq!(gate.command(&["user", "list"]).lines().count(), 1);
    // The running process has not kept the old ones: a later change does not bring them back.
    gate.person("next", "viewer");
    let users = gate.command(&["user", "list"]);
    assert!(users.contains("admin") && users.contains("next") && !users.contains("late"), "{users}");
    // One from the command line belongs to nobody, so it stays.
    assert!(gate.command(&["app", "list"]).contains("program"), "{program}");
    // The same second factor, but never the same code twice.
    let log = gate.command(&["audit"]);
    for what in
        ["backup: of version 1, with 0 lists and 1 users", "restore: version 2 instead of 1, from a backup of 2"]
    {
        assert!(log.contains(what), "{what}: {log}");
    }
    assert!(log.contains("all users come from a backup: admin") && !log.contains(PASSPHRASE), "{log}");
}

/// Whoever restores a backup in the browser loses the session with it, but still learns what came of it.
#[test]
fn the_answer_to_a_restore_arrives() {
    let gate = Gate::new();
    let admin = gate.person("admin", "administrator");
    let host = gate.host();
    let send = |path: &str, body: &[u8]| {
        let mut stream = gate.connect();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: https://{host}\r\nCookie: {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            admin.cookie,
            body.len()
        );
        stream.write_all(&[head.as_bytes(), body].concat()).expect("sent");
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        reply
    };
    let (file, _) = back_up(&gate.world);
    let order = format!("{{\"passphrase\":\"{PASSPHRASE}\"}}\n");
    let wrong = String::from_utf8_lossy(&send("/v1/restore", &[order.as_bytes(), b"nothing"].concat())).into_owned();
    assert!(wrong.starts_with("HTTP/1.1 422") && wrong.contains("not a backup"), "{wrong}");
    let body = [order.as_bytes(), &fs::read(&file).expect("readable")].concat();
    let reply = String::from_utf8_lossy(&send("/v1/restore", &body)).into_owned();
    assert!(reply.starts_with("HTTP/1.1 200") && reply.contains("\"users\":[\"admin\"]"), "{reply}");
    assert_eq!(gate.send("GET", "/v1/session", Some(&admin.cookie), "").status, 401);
}

/// With the control process and without it, from a file and through a pipe.
#[test]
fn both_ways_give_the_same() {
    let world = World::new();
    rich(&world);
    let state = world.place.join("state");
    let input = format!("{PASSPHRASE}\n");
    let without = run(&state, &["backup", "-"], input.as_bytes());
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    let with = run(&state, &["backup", "-"], input.as_bytes());
    for made in [without, with] {
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let new = World::new();
        let done = run(&new.place.join("state"), &["restore", "-"], &[input.as_bytes(), &made.stdout].concat());
        assert!(done.status.success(), "{}", text(&done));
        assert!(new.blocks("n5.example") && !new.blocks("n10.example"));
    }
}
