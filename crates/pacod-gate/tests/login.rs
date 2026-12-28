//! Work package 6.1: the API over HTTPS with login and roles, with the real process.
#![forbid(unsafe_code)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::gate::{Gate, NAME, PASSWORD, Person, Reply, config, cookie, start, totp};
use common::role::{CONTROL, Role};
use common::{World, text};
use pacod_gate_control::{Call, Caller, Edited, Firewall, Role as Right, Search};
use pacod_gate_wire::Name;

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
        (Call::Devices, Right::Viewer),
        (Call::Leases, Right::Viewer),
        (Call::Pause { group: None, minutes: 0 }, Right::Operator),
        (Call::Update { confirm: false }, Right::Operator),
        (Call::TestAlert, Right::Operator),
        (Call::Config, Right::Administrator),
        (Call::Check, Right::Administrator),
        (Call::Apply { base: None }, Right::Administrator),
        (Call::Rollback { from: None }, Right::Administrator),
        (Call::Users, Right::Administrator),
        (Call::Invite { name: "new".into(), role: Some(Right::Viewer) }, Right::Administrator),
        (Call::RemoveUser { name: "nobody".into() }, Right::Administrator),
        (Call::Audit { before: None, limit: 5, known: None }, Right::Administrator),
        (Call::AcceptAudit, Right::Administrator),
        (Call::Settings, Right::Administrator),
        (Call::Edit { base: None }, Right::Administrator),
        (Call::Apps, Right::Administrator),
        (Call::AddApp { name: "new".into(), role: Right::Viewer, days: 1 }, Right::Administrator),
        (Call::RemoveApp { name: "nothing".into() }, Right::Administrator),
        (Call::Backup, Right::Administrator),
        (Call::Restore, Right::Administrator),
        (Call::DebugReport, Right::Administrator),
        (Call::ImportLeases, Right::Administrator),
        (Call::UrlHits { limit: 1 }, Right::Viewer),
        (Call::BundleKey, Right::Viewer),
        (Call::Bundle, Right::Administrator),
        (Call::BundleList { sha256: "0a".repeat(32) }, Right::Administrator),
    ];
    let number = |call: &Call| match call {
        Call::Status => 0,
        Call::Statistics { .. } => 1,
        Call::Metrics => 2,
        Call::Explain { .. } => 3,
        Call::Queries(_) => 4,
        Call::Findings => 5,
        Call::Devices => 6,
        Call::Leases => 7,
        Call::Pause { .. } => 8,
        Call::Update { .. } => 9,
        Call::TestAlert => 10,
        Call::Config => 11,
        Call::Check => 12,
        Call::Apply { .. } => 13,
        Call::Rollback { .. } => 14,
        Call::Users => 15,
        Call::Invite { .. } => 16,
        Call::RemoveUser { .. } => 17,
        Call::Audit { .. } => 18,
        Call::AcceptAudit => 19,
        Call::Settings => 20,
        Call::Edit { .. } => 21,
        Call::Apps => 22,
        Call::AddApp { .. } => 23,
        Call::RemoveApp { .. } => 24,
        Call::Backup => 25,
        Call::Restore => 26,
        Call::DebugReport => 27,
        Call::ImportLeases => 28,
        Call::UrlHits { .. } => 29,
        Call::BundleKey => 30,
        Call::Bundle => 31,
        Call::BundleList { .. } => 32,
        // Not even for administrators in the network; see below.
        Call::NoteFirewall(_) => unreachable!("not in the list"),
    };
    assert!(calls.iter().map(|(call, _)| number(call)).eq(0..33), "a call is missing");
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
        let body = if matches!(call, Call::Check | Call::Apply { .. }) { &config } else { "" };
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
    // Only the command line knows what happens to the firewall.
    let (method, path) = Call::NoteFirewall(Firewall::Activate).address();
    assert_eq!(gate.send(method, &path, None, "").status, 401);
    for (_, person) in &people {
        assert_eq!(gate.send(method, &path, Some(&person.cookie), "").status, 403);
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
fn only_a_new_login_may_change_users_or_have_a_backup() {
    for (call, _) in calls() {
        let old = Caller::User { name: "admin".into(), role: Right::Administrator, recent: false };
        let needs_new = matches!(
            call,
            Call::Invite { .. }
                | Call::RemoveUser { .. }
                | Call::AcceptAudit
                | Call::AddApp { .. }
                | Call::RemoveApp { .. }
                | Call::Backup
                | Call::Restore
        );
        assert_eq!(call.permit(&old).err().map(|failure| failure.status), needs_new.then_some(403), "{call:?}");
        assert!(call.permit(&Caller::Local { uid: 0 }).is_ok());
    }
}

/// Two administrators at the same time, and changes that are only small.
#[test]
fn nobody_takes_back_the_change_of_somebody_else() {
    let gate = Gate::new();
    let Person { cookie, .. } = gate.person("admin", "administrator");
    let send = |call: Call, body: &str| {
        let (method, path) = call.address();
        gate.send(method, &path, Some(&cookie), body)
    };
    // The length of each part is a line of its own.
    let content = |body: &str| body.lines().find(|line| line.starts_with('{')).expect("content").to_string();
    let edited = |body: &str| serde_json::from_str::<Edited>(&content(body)).expect("JSON");
    let shown = edited(&send(Call::Settings, "").body);
    assert_eq!(shown.text, config());
    assert_eq!(shown.settings["server"]["api_names"][0], NAME);
    let add = r#"[{"do":"add","table":"rule","entry":{"match":"a.example","action":"block"}}]"#;
    let reply = send(Call::Edit { base: Some(shown.base.clone()) }, add);
    assert_eq!(reply.status, 200, "{}", reply.body);
    let edited = edited(&reply.body);
    assert_eq!(edited.settings["rule"][0]["match"], "a.example");
    assert!(edited.text.starts_with(&config()) && edited.base == shown.base);
    // Nothing has happened until it is sent back.
    assert!(send(Call::Config, "").body.contains(&config()));
    let first = send(Call::Apply { base: Some(edited.base.clone()) }, &edited.text);
    assert_eq!(first.status, 200, "{}", first.body);
    let second = send(Call::Apply { base: Some(edited.base.clone()) }, &config());
    assert_eq!(second.status, 409, "{}", second.body);
    assert_eq!(send(Call::Edit { base: Some(edited.base) }, add).status, 409);
    assert!(send(Call::Config, "").body.contains(&edited.text));
    // Nobody takes back a version that they have not seen.
    assert_eq!(send(Call::Rollback { from: Some(1) }, "").status, 409);
    assert_eq!(send(Call::Rollback { from: Some(2) }, "").status, 200);
    assert_eq!(gate.send("POST", "/v1/config/rollback?from=x", Some(&cookie), "").status, 400);
    assert!(send(Call::Config, "").body.contains(&config()));
    // Wrong changes, and too many bytes.
    assert_eq!(send(Call::Edit { base: None }, "{}").status, 400);
    let hostile = r#"[{"do":"name","name":"/.*/","action":"allow"}]"#;
    assert_eq!(send(Call::Edit { base: None }, hostile).status, 422);
    assert_eq!(send(Call::Edit { base: None }, &" ".repeat(300 << 10)).status, 413);
}

/// The files of the web UI are for everybody, everything else needs a login.
#[test]
fn the_page_has_a_strict_policy_and_shows_nothing_by_itself() {
    let gate = Gate::new();
    let host = gate.host();
    for path in ["/app.js", "/app.css", "/icon.svg", "/"] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let head = gate.head(&request);
        assert!(head.starts_with("HTTP/1.1 200") && head.contains("content-encoding: gzip"), "{head}");
        let policy = head.lines().find_map(|line| line.strip_prefix("content-security-policy: ")).expect("a policy");
        assert!(policy.starts_with("default-src 'none'; script-src 'self';") && !policy.contains("unsafe"), "{policy}");
        assert!(head.contains("x-content-type-options: nosniff") && head.contains("cache-control: no-store"));
    }
    assert_eq!(gate.send("GET", "/v1/login", None, "").body, "{\"provider\":false}");
    for path in ["/index.html", "/app.js/", "/..%2fapp.js", "/v1/config"] {
        assert_eq!(gate.send("GET", path, None, "").status, 401, "{path}");
    }
    assert_ne!(gate.send("POST", "/", None, "").status, 200);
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

fn with_app(gate: &Gate, call: &Call, password: &str, more: &str, body: &str) -> Reply {
    let ((method, path), host, length) = (call.address(), gate.host(), body.len());
    gate.raw(&format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {password}\r\n{more}Connection: close\r\nContent-Length: {length}\r\n\r\n{body}"
    ))
}

fn app(gate: &Gate, name: &str, role: &str) -> String {
    let said = gate.command(&["app", "add", name, "--role", role]);
    let line = said.lines().next().expect("a line");
    line.strip_prefix(&format!("app password {name}: ")).expect("the password").to_string()
}

/// Work package 6.6: what a program may do, without the headers that only browsers send.
#[test]
fn every_call_with_app_passwords() {
    let gate = Gate::new();
    let (config, person) = (config(), gate.person("admin", "administrator"));
    let all =
        [Right::Viewer, Right::Operator, Right::Administrator].map(|role| (role, app(&gate, role.word(), role.word())));
    for (call, needed) in calls() {
        let body = if matches!(call, Call::Check | Call::Apply { .. }) { &config } else { "" };
        let never = matches!(
            call,
            Call::Users
                | Call::Invite { .. }
                | Call::RemoveUser { .. }
                | Call::AcceptAudit
                | Call::Apps
                | Call::Backup
                | Call::Restore
                | Call::AddApp { .. }
                | Call::RemoveApp { .. }
        );
        for (role, password) in &all {
            let reply = with_app(&gate, &call, password, "", body);
            assert_eq!(
                reply.status == 403,
                never || *role < needed,
                "{call:?} as {role:?}: {} {}",
                reply.status,
                reply.body
            );
            assert_ne!(reply.status, 401, "{call:?}");
        }
    }
    let firewall = Call::NoteFirewall(Firewall::Activate);
    assert_eq!(with_app(&gate, &firewall, &all[2].1, "", "").status, 403);

    let (pause, admin) = (Call::Pause { group: None, minutes: 0 }, &all[2].1);
    let host = gate.host();
    // Both at once, wrong ones, and other forms never become a session.
    let cookie = format!("Cookie: {}\r\n", person.cookie);
    assert_eq!(with_app(&gate, &pause, admin, &cookie, "").status, 400);
    assert_eq!(with_app(&gate, &pause, "wrong", &cookie, "").status, 400);
    for wrong in ["", "pgapp_", &admin[..admin.len() - 1], &format!("{admin}0"), "\u{fc}"] {
        assert_eq!(
            with_app(&gate, &pause, wrong, "", "").status,
            if wrong.is_ascii() && !wrong.is_empty() { 401 } else { 403 },
            "{wrong}"
        );
        assert_eq!(with_app(&gate, &Call::Status, wrong, "", "").status, 401, "{wrong}");
    }
    let twice = format!("Authorization: Bearer {admin}\r\n");
    assert_eq!(with_app(&gate, &Call::Status, admin, &twice, "").status, 401);
    let get = |head: &str| {
        gate.raw(&format!("GET /v1/status HTTP/1.1\r\nHost: {host}\r\n{head}Connection: close\r\n\r\n")).status
    };
    assert_eq!(get(&format!("Authorization: Basic {admin}\r\n")), 401);
    assert_eq!(get(&format!("Authorization: Basic {admin}\r\n{cookie}")), 400);
    assert_eq!(get(&format!("Cookie: __Host-pacod-gate={admin}\r\n")), 401);
    assert_eq!(get(&format!("authorization: bearer {admin}\r\n")), 200);
    // Pages of others, and other names.
    // Permitted, but there is no `dns` that could do it.
    assert_eq!(with_app(&gate, &pause, admin, &format!("Origin: https://{host}\r\n"), "").status, 503);
    assert_eq!(with_app(&gate, &pause, admin, "Origin: https://other.example\r\n", "").status, 403);
    let other = format!("GET /v1/status HTTP/1.1\r\nHost: other.example\r\n{twice}Connection: close\r\n\r\n");
    assert_eq!(gate.raw(&other).status, 421);
    // Without an app password, the origin is still needed.
    let (method, path) = pause.address();
    let bare =
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n{cookie}Connection: close\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(gate.raw(&bare).status, 403);
    // No login with it.
    for (method, path) in
        [("GET", "/v1/session"), ("DELETE", "/v1/session"), ("POST", "/v1/session"), ("POST", "/v1/setup")]
    {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{twice}Connection: close\r\nContent-Length: 0\r\n\r\n"
        );
        assert_eq!(gate.raw(&request).status, 403, "{method} {path}");
    }

    // Whoever chooses the provider of logins could become a user.
    let provider = format!(
        "{config}[oidc]\nissuer = \"https://login.example\"\nclient_id = \"x\"\nsecret_file = \"/etc/hosts\"\nsecond_factor = \"trust-provider\"\n"
    );
    let apply = Call::Apply { base: None };
    let refused = with_app(&gate, &apply, admin, "", &provider);
    assert!(refused.status == 403 && refused.body.contains("[oidc]"), "{}", refused.body);
    let hook =
        format!("{config}[[receiver]]\nname = \"h\"\nurl = \"https://hook.example\"\ntoken_file = \"/etc/hosts\"\n");
    assert_eq!(with_app(&gate, &apply, admin, "", &hook).status, 403);
    // The same for whoever could read what devices send, or have it sent to somebody else.
    let gateway = "[gateway]\nlisten = [\"192.0.2.3:443\"]\n";
    let bundle = "[bundle]\nserve = true\n";
    let follow = format!(
        "[follow]\nurl = \"https://other.example\"\nleader = \"{}\"\ntoken_file = \"/etc/hosts\"\n",
        "0a".repeat(32)
    );
    let inspected = "[[group]]\nname = \"managed\"\nclients = [\"192.0.2.64/27\"]\nurl_inspection = true\n";
    let rule = "[[url_rule]]\nhost = \"www.example.com\"\n";
    let reroute = format!("{rule}action = \"reroute\"\nto = \"https://other.example\"\n");
    for part in [gateway, inspected, &reroute, bundle, &follow] {
        let refused = with_app(&gate, &apply, admin, "", &format!("{config}{part}"));
        assert!(refused.status == 403 && refused.body.contains("URL inspection"), "{part}: {}", refused.body);
    }
    // What is there already hinders no other change; more devices do.
    let all = format!("{config}{gateway}{inspected}{reroute}");
    gate.command(&["apply", &gate.world.file("next.toml", &all)]);
    let other =
        format!("{all}{rule}path = \"/a\"\naction = \"block\"\n").replace("true\n", "true\nsafe_search = true\n");
    assert!(other.contains("safe_search"));
    assert_eq!(with_app(&gate, &apply, admin, "", &other).status, 200);
    assert_eq!(with_app(&gate, &apply, admin, "", &other.replace("/27", "/26")).status, 403);
    // A device that leaves another group falls into the network of the inspected one.
    let apart = format!("{other}[[group]]\nname = \"private\"\nclients = [\"192.0.2.70\", \"192.0.2.71\"]\n");
    gate.command(&["apply", &gate.world.file("next.toml", &apart)]);
    assert_eq!(with_app(&gate, &apply, admin, "", &apart).status, 200);
    for less in [apart.replace("\"192.0.2.70\", ", ""), other.clone()] {
        assert_eq!(with_app(&gate, &apply, admin, "", &less).status, 403);
    }
    for text in [&hook, &config] {
        gate.command(&["apply", &gate.world.file("next.toml", text)]);
    }
    assert_eq!(with_app(&gate, &Call::Rollback { from: None }, admin, "", "").status, 403);
    assert_eq!(with_app(&gate, &apply, admin, "", &config).status, 200);
    // The log names it, and nothing on the disk contains it.
    let log = gate.command(&["audit", "--limit", "100"]);
    assert!(log.contains("app password administrator: apply"), "{log}");
    let mut waiting = vec![gate.world.place.clone()];
    while let Some(place) = waiting.pop() {
        for entry in std::fs::read_dir(place).expect("readable").map(|entry| entry.expect("readable")) {
            match entry.file_type().expect("known") {
                kind if kind.is_dir() => waiting.push(entry.path()),
                kind if kind.is_file() => {
                    let content = std::fs::read(entry.path()).expect("readable");
                    let secret = &admin.as_bytes()["pgapp_".len()..];
                    assert!(!content.windows(secret.len()).any(|part| part == secret), "{:?}", entry.path());
                }
                _ => {}
            }
        }
    }
    let file = gate.world.place.join("state/control/apps.json");
    assert_eq!(std::fs::metadata(file).expect("there").permissions().mode() & 0o777, 0o600);
}

#[test]
fn an_app_password_ends_at_once_and_with_its_owner() {
    let mut gate = Gate::new();
    let status = |gate: &Gate, password: &str| with_app(gate, &Call::Status, password, "", "").status;
    let one = app(&gate, "one", "viewer");
    // The same connection before and after, and an answer that is still running.
    let (method, path) = Call::Queries(Search { follow: true, ..Search::default() }).address();
    let head = |method: &str, path: &str| {
        format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {one}\r\n\r\n", gate.host())
    };
    let (mut live, mut open) = (gate.connect(), gate.connect());
    live.write_all(head(method, &path).as_bytes()).expect("sent");
    live.flush().expect("sent");
    let ask = |open: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>| {
        open.write_all(head("GET", "/v1/users").as_bytes()).expect("sent");
        let mut start = [0; 12];
        open.read_exact(&mut start).expect("an answer");
        let answer = String::from_utf8_lossy(&start).to_string();
        // The rest is short and comes with the start.
        let _ = open.read(&mut [0; 4096]).expect("an answer");
        answer
    };
    let kept = head("GET", "/v1/status");
    open.write_all(kept.as_bytes()).expect("sent");
    let mut seen = Vec::new();
    while !seen.ends_with(b"}") && !seen.ends_with(b"0\r\n\r\n") {
        let mut part = [0; 4096];
        let length = open.read(&mut part).expect("an answer");
        assert!(length > 0, "the connection has ended");
        seen.extend(&part[..length]);
    }
    assert!(seen.starts_with(b"HTTP/1.1 200"));
    std::thread::sleep(Duration::from_millis(1200));
    assert!(gate.command(&["app", "list"]).starts_with("one: viewer, until 20"));
    gate.command(&["app", "remove", "one"]);
    assert_eq!(ask(&mut open), "HTTP/1.1 401");
    assert_eq!(status(&gate, &one), 401);
    let mut rest = Vec::new();
    let ended = live.read_to_end(&mut rest);
    let timeout = [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut];
    assert!(ended.as_ref().err().is_none_or(|error| !timeout.contains(&error.kind())), "{ended:?}");
    assert_eq!(gate.command(&["app", "list"]), "there is no app password\n");

    // Made by a user: never more than this one, and gone with this one.
    let owner = gate.person("owner", "administrator");
    let make = |name: &str, days: u32| {
        let (method, path) = Call::AddApp { name: name.into(), role: Right::Administrator, days }.address();
        gate.send(method, &path, Some(&owner.cookie), "")
    };
    let made = make("two", 366);
    assert_eq!(made.status, 200, "{}", made.body);
    assert_eq!(
        (make("two", 1).status, make("Three!", 1).status, make("four", 0).status, make("four", 367).status),
        (422, 422, 400, 400)
    );
    let line = made.body.lines().find(|line| line.starts_with('{')).expect("JSON");
    let two = serde_json::from_str::<pacod_gate_control::NewAppPassword>(line).expect("JSON").password;
    assert_eq!(with_app(&gate, &Call::Config, &two, "", "").status, 200);
    gate.code("owner", "viewer");
    assert_eq!((with_app(&gate, &Call::Config, &two, "", "").status, status(&gate, &two)), (403, 200));
    assert!(gate.command(&["app", "list"]).contains("two: administrator, now only viewer, until "));
    gate.command(&["user", "remove", "owner"]);
    assert_eq!(status(&gate, &two), 401);
    gate.person("owner", "administrator");
    assert_eq!(status(&gate, &two), 401, "another user with the same name");

    // It lives on after a restart, until its time is over.
    let three = app(&gate, "three", "viewer");
    let four = app(&gate, "four", "viewer");
    gate.control.stop();
    let file = gate.world.place.join("state/control/apps.json");
    let mut apps: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).expect("there")).expect("JSON");
    let entry = apps.as_array_mut().expect("a list").iter_mut().find(|app| app["name"] == "four").expect("there");
    (entry["since"], entry["until"]) = (1_700_000_000.into(), 1_700_086_400.into());
    std::fs::write(&file, apps.to_string()).expect("written");
    (gate.control, gate.port) = start(&gate.world);
    assert_eq!((status(&gate, &three), status(&gate, &four)), (200, 401));
    assert!(gate.command(&["app", "list"]).contains("four: viewer, counts no more, until 2023-11-1"));

    // Many wrong ones do not lock the people at this address out.
    for _ in 0..30 {
        assert_eq!(status(&gate, "pgapp_old"), 401);
    }
    assert_eq!(gate.login("owner", "x", "0").status, 401, "wrong, but no wait");
    // Without knowing who has a password, nobody gets in.
    gate.control.stop();
    std::fs::write(&file, "{").expect("written");
    gate.control = Role::start(&gate.world, CONTROL);
    gate.control.wait_for("apps.json: it is damaged");
}
