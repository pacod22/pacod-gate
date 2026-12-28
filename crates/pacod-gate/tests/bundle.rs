//! Work package 9.1: other instances follow a leader, and accept nothing old and nothing unsigned.
#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use common::gate::{Gate, NAME};
use common::role::{CONTROL, Role, SERVER};
use common::{World, answer, text};
use pacod_gate_policy::{Action, Policy};
use pacod_gate_wire::Name;
use ring::signature::{Ed25519KeyPair, KeyPair};

const LIST: &str = "ads.example\ntracker.example\nthird.example\n";

/// The configuration of the leader, with these further lines.
fn leader(world: &World, more: &str) -> String {
    format!(
        "{}{SERVER}api = [\"127.0.0.1:0\"]\napi_names = [\"{NAME}\"]\n[bundle]\nserve = true\n{}[updates]\nlists = \"off\"\n\
         ca_file = \"{}\"\n[[list]]\nname = \"ads\"\nurl = \"{}\"\naction = \"block\"\nprivate = true\n[[group]]\nname = \"default\"\nlists = [\"ads\"]\n{more}",
        world.protection,
        world.upstream,
        world.place.join("ca.pem").display(),
        world.url("/ads")
    )
}

/// Another instance, in the same world.
struct Follower<'a> {
    gate: &'a Gate,
    state: PathBuf,
    key: String,
    ca: PathBuf,
    url: String,
}

impl Follower<'_> {
    fn run(&self, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pacod-gate"));
        command.args(args).arg("--state").arg(&self.state).output().expect("the program starts")
    }

    fn config(&self, more: &str) -> String {
        let world = &self.gate.world;
        format!(
            "{SERVER}{}[log]\ndays = 3\n[follow]\nurl = \"{}\"\nleader = \"{}\"\ntoken_file = \"{}\"\nprivate = true\n\
             ca = \"\"\"\n{}\"\"\"\n{more}",
            world.upstream,
            self.url,
            self.key,
            world.place.join("token").display(),
            fs::read_to_string(&self.ca).expect("a certificate")
        )
    }

    fn apply(&self, text: &str) -> Output {
        self.run(&["apply", &self.gate.world.file("follower.toml", text)])
    }

    /// Asks the leader and returns what was said.
    fn update(&self) -> String {
        let done = self.run(&["update"]);
        text(&done)
    }

    fn policy(&self) -> Policy {
        Policy::open(&self.state.join("current/policy")).expect("a policy")
    }

    fn blocks(&self, name: &str) -> bool {
        blocks(&self.policy(), name)
    }

    fn active(&self) -> String {
        fs::read_to_string(self.state.join("current/config.toml")).expect("a configuration")
    }
}

fn blocks(policy: &Policy, name: &str) -> bool {
    policy.decide(0, &Name::from_text(name).expect("valid"), 1).action == Action::Block
}

fn instance() -> Gate {
    let world = World::new();
    world.page("/ads", answer("200 OK", "", LIST));
    let config = leader(&world, "[[rule]]\nmatch = \"first.example\"\naction = \"block\"\n");
    let gate = Gate::with(world, &config);
    let made = gate.command(&["app", "add", "second", "--role", "instance"]);
    let token = made.split_whitespace().find(|word| word.starts_with("pgapp_")).expect("an app password");
    gate.world.file("token", &format!("{token}\n"));
    gate
}

fn follower<'a>(gate: &'a Gate, name: &str) -> Follower<'a> {
    let key = gate.command(&["bundle", "key"]).trim().to_string();
    Follower {
        gate,
        state: gate.world.place.join(name),
        key,
        ca: gate.world.place.join("state/control/tls/certificate.pem"),
        url: format!("https://{NAME}:{}", gate.port),
    }
}

fn change(gate: &Gate, more: &str) {
    let file = gate.world.file("config.toml", &leader(&gate.world, more));
    gate.command(&["apply", &file]);
}

#[test]
fn a_follower_decides_like_its_leader() {
    let gate = instance();
    let second = follower(&gate, "second");
    let own = second.config("[[rule]]\nmatch = \"own.example\"\naction = \"block\"\n");
    assert!(second.apply(&own).status.success(), "{}", text(&second.apply(&own)));
    assert!(second.blocks("own.example"));
    let said = second.update();
    assert!(said.contains("version 2 is active"), "{said}");
    let same = || {
        let theirs = Policy::open(&gate.world.store().current().join("policy")).expect("a policy");
        for name in ["first.example", "ads.example", "tracker.example", "own.example", "new.example", "late.example"] {
            assert_eq!(second.blocks(name), blocks(&theirs, name), "{name}");
        }
    };
    same();
    assert!(second.blocks("ads.example") && !second.blocks("own.example"));
    let active = second.active();
    assert!(active.contains("days = 3") && !active.contains("serve = ") && !active.contains("api_names"), "{active}");
    // Nothing new.
    assert!(!second.update().contains("is active"));
    let status = text(&second.run(&["status"]));
    assert!(status.contains("follows https://gate.test") && status.contains("last contact"), "{status}");

    // A new rule and a new list, and then back to the version before: with its list too.
    gate.world.page("/ads", answer("200 OK", "", &format!("{LIST}late.example\n")));
    gate.command(&["update"]);
    change(&gate, "[[rule]]\nmatch = \"new.example\"\naction = \"block\"\n");
    assert!(second.update().contains("is active"));
    same();
    assert!(second.blocks("new.example") && second.blocks("late.example") && !second.blocks("first.example"));
    gate.command(&["rollback"]);
    gate.command(&["rollback"]);
    assert!(second.update().contains("is active"));
    same();
    assert!(second.blocks("first.example") && !second.blocks("late.example"));
    let log = text(&second.run(&["audit"]));
    assert!(log.contains("bundle") && log.contains("of the leader"), "{log}");
}

#[test]
fn nobody_changes_the_policy_of_a_follower_there() {
    let gate = instance();
    let second = follower(&gate, "second");
    assert!(second.apply(&second.config("")).status.success());
    assert!(second.update().contains("is active"));
    let active = second.active();
    let more = "[[rule]]\nmatch = \"x.example\"\naction = \"allow\"\n";
    let refused = second.apply(&format!("{active}{more}"));
    assert!(!refused.status.success() && text(&refused).contains("come from the leader"), "{}", text(&refused));
    // Its own part is free.
    let done = second.apply(&active.replace("days = 3", "days = 4"));
    assert!(done.status.success(), "{}", text(&done));
    assert!(!second.update().contains("is active"));
    // Only one gives addresses. A follower that becomes the leader may.
    let dhcp = "[[dhcp]]\ninterface = \"eth0\"\nrange = [\"192.0.2.100\", \"192.0.2.200\"]\n";
    let refused = text(&second.apply(&format!("{active}{dhcp}")));
    assert!(refused.contains("only one may give addresses"), "{refused}");
    let start = active.find("[follow]").expect("there");
    let end = start + active[start..].find("\n[[").expect("the next one");
    let done = second.apply(&format!("{}{}\n{dhcp}{more}", &active[..start], &active[end..]));
    assert!(done.status.success(), "{}", text(&done));

    // After a way back, the newest policy is not used again by itself.
    let third = follower(&gate, "third");
    assert!(third.apply(&third.config("")).status.success());
    assert!(third.update().contains("is active") && third.blocks("first.example"));
    assert!(third.run(&["rollback"]).status.success());
    assert!(!third.update().contains("is active") && !third.blocks("first.example"));
    change(&gate, "");
    assert!(third.update().contains("is active") && third.blocks("ads.example"));
}

/// A server that has the certificate, but not always the key of the leader.
#[test]
fn old_foreign_and_changed_bundles_are_refused() {
    let gate = instance();
    let mut second = follower(&gate, "second");
    let token = fs::read_to_string(gate.world.place.join("token")).expect("readable");
    let bundle = || {
        let host = gate.host();
        let request = format!(
            "GET /v1/bundle HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            token.trim()
        );
        let reply = gate.raw(&request);
        assert_eq!(reply.status, 200, "{}", reply.body);
        // The length of each part is a line of its own.
        let lines: Vec<&str> = reply.body.split("\r\n").collect();
        lines.iter().skip(1).step_by(2).copied().collect::<String>()
    };
    let first = bundle();
    change(&gate, "[[rule]]\nmatch = \"new.example\"\naction = \"block\"\n");
    let newer = bundle();
    second.url = gate.world.url("");
    second.ca = gate.world.place.join("ca.pem");
    let show = |bundle: &str| {
        gate.world.page("/v1/bundle", answer("200 OK", "", bundle));
        let body: serde_json::Value =
            serde_json::from_str(bundle.split_once('\n').expect("two lines").1).expect("JSON");
        let hash = body["lists"][0]["sha256"].as_str().unwrap_or("0");
        gate.world.page(&format!("/v1/bundle/list?sha256={hash}"), answer("200 OK", "", LIST));
    };
    let refused = |second: &Follower, reason: &str| {
        let before = second.active();
        let said = second.update();
        assert!(said.contains(reason), "{reason}: {said}");
        assert_eq!(second.active(), before);
        let status = text(&second.run(&["status"]));
        assert!(status.contains(reason), "{reason}: {status}");
    };

    show(&newer);
    // The list is another one.
    let path = {
        let body: serde_json::Value = serde_json::from_str(newer.split_once('\n').expect("two lines").1).expect("JSON");
        format!("/v1/bundle/list?sha256={}", body["lists"][0]["sha256"].as_str().expect("a hash"))
    };
    assert!(second.apply(&second.config("")).status.success());
    gate.world.page(&path, answer("200 OK", "", &LIST.replace("ads", "bad")));
    refused(&second, "not the one that the leader has signed");
    gate.world.page(&path, answer("200 OK", "", "x"));
    refused(&second, "not the one that the leader has signed");
    show(&newer);
    // The same number again, because it was not used.
    assert!(second.update().contains("is active") && second.blocks("new.example") && second.blocks("ads.example"));

    // Older, also after a way back, and after a restore.
    show(&first);
    refused(&second, "an older policy");
    assert!(second.run(&["rollback"]).status.success());
    refused(&second, "an older policy");
    let passphrase = gate.world.file("passphrase", "a long passphrase\n");
    let backup = gate.world.place.join("backup").display().to_string();
    for what in ["backup", "restore"] {
        let done = second.run(&[what, &backup, "--passphrase-file", &passphrase]);
        assert!(done.status.success(), "{}", text(&done));
    }
    refused(&second, "an older policy");

    // Without a signature, changed, and from somebody else.
    let (signature, body) = newer.split_once('\n').expect("two lines");
    gate.world.page("/v1/bundle", answer("200 OK", "", body));
    refused(&second, "no signature");
    gate.world.page("/v1/bundle", answer("200 OK", "", &newer.replace("new.example", "old.example")));
    refused(&second, "the signature is not from the key");
    let other = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).expect("a key");
    let other = Ed25519KeyPair::from_pkcs8(other.as_ref()).expect("sound");
    let sign = |body: &str| {
        let signature = other.sign(&[b"pacod-gate bundle 1\n", body.as_bytes()].concat());
        let hex: String = signature.as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{hex}\n{body}")
    };
    gate.world.page("/v1/bundle", answer("200 OK", "", &sign(body)));
    refused(&second, "the signature is not from the key");
    assert_eq!(signature.len(), 128);

    // Somebody with the key can still not do everything.
    second.key = other.public_key().as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    let config = second.active();
    let start = config.find("leader = \"").expect("there") + 10;
    let config = format!("{}{}{}", &config[..start], second.key, &config[start + 64..]);
    assert!(second.apply(&config).status.success());
    let mut manifest: serde_json::Value = serde_json::from_str(body).expect("JSON");
    let policy = manifest["policy"].as_str().expect("text").to_string();
    let dhcp = "[[dhcp]]\ninterface = \"eth0\"\nrange = [\"192.0.2.100\", \"192.0.2.200\"]\n";
    manifest["policy"] = format!("{policy}{dhcp}").into();
    gate.world.page("/v1/bundle", answer("200 OK", "", &sign(&manifest.to_string())));
    refused(&second, "not part of the policy");
    // The number of before, with another content.
    manifest["policy"] = policy.replace("new.example", "old.example").into();
    gate.world.page("/v1/bundle", answer("200 OK", "", &sign(&manifest.to_string())));
    refused(&second, "two different policies");
    manifest["serial"] = (manifest["serial"].as_i64().expect("a number") + 1).into();
    gate.world.page("/v1/bundle", answer("200 OK", "", &sign(&manifest.to_string())));
    assert!(second.update().contains("is active") && second.blocks("old.example"));
}

#[test]
fn only_instances_get_the_bundle_and_nothing_else() {
    let gate = instance();
    let token = fs::read_to_string(gate.world.place.join("token")).expect("readable");
    let ask = |path: &str, token: &str| {
        let host = gate.host();
        gate.raw(&format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ))
        .status
    };
    assert_eq!(ask("/v1/bundle", token.trim()), 200);
    for path in ["/v1/status", "/v1/config", "/v1/queries", "/v1/bundle/key", "/v1/users", "/metrics", "/v1/devices"] {
        assert_eq!(ask(path, token.trim()), 403, "{path}");
    }
    for path in ["..%2fconfig.toml", "config.toml", &"0".repeat(64), ""] {
        assert!(matches!(ask(&format!("/v1/bundle/list?sha256={path}"), token.trim()), 400 | 404), "{path}");
    }
    let made = gate.command(&["app", "add", "looks", "--role", "operator"]);
    let other = made.split_whitespace().find(|word| word.starts_with("pgapp_")).expect("an app password");
    assert_eq!((ask("/v1/bundle", other), ask("/v1/bundle", "pgapp_0")), (403, 401));
    let refused = gate.world.run(&["user", "code", "x", "--role", "instance"]);
    assert!(!refused.status.success() && text(&refused).contains("only for app passwords"), "{}", text(&refused));
    // Without `serve`, nobody gets it.
    let config = leader(&gate.world, "").replace("serve = true", "serve = false");
    gate.command(&["apply", &gate.world.file("config.toml", &config)]);
    assert_eq!(ask("/v1/bundle", token.trim()), 404);
}

/// `control` asks by itself, and `dns` must accept the policy first.
#[test]
fn a_running_follower_uses_a_new_policy_by_itself() {
    let gate = instance();
    let second = follower(&gate, "second");
    assert!(second.apply(&second.config("")).status.success());
    let dns = Role::start_at(&second.state, &["dns"]);
    dns.wait_for("listening on");
    let control = Role::start_at(&second.state, CONTROL);
    control.wait_for("version 2 is active");
    dns.wait_for("uses version 2");
    assert!(second.blocks("first.example"));
}

/// The process with all its protections makes further names for the lists, not copies. The way around it for
/// strange file systems would hide a missing right.
#[test]
fn versions_share_their_lists() {
    use std::os::unix::fs::MetadataExt;
    let gate = instance();
    let links = || {
        let version = gate.world.store().current();
        let kept = fs::read_dir(version).expect("a version").map(|entry| entry.expect("an entry").path());
        let lists: Vec<_> = kept.filter(|path| path.file_name().is_some_and(|name| name.len() == 64)).collect();
        assert_eq!(lists.len(), 1, "{lists:?}");
        fs::metadata(&lists[0]).expect("a list").nlink()
    };
    change(&gate, "[[rule]]\nmatch = \"new.example\"\naction = \"block\"\n");
    let before = links();
    assert!(before > 1, "it is a copy");
    change(&gate, "[[rule]]\nmatch = \"other.example\"\naction = \"block\"\n");
    assert_eq!(links(), before + 1);
}

/// The DNS process has the last word. Then the old policy stays, and the same one is loaded again later.
#[test]
fn a_policy_that_dns_refuses_is_tried_again() {
    use std::io::{BufRead, BufReader, Write};
    let gate = instance();
    let second = follower(&gate, "second");
    assert!(second.apply(&second.config("[[rule]]\nmatch = \"own.example\"\naction = \"block\"\n")).status.success());
    let before = second.active();
    let socket = second.state.join("dns/socket");
    fs::create_dir_all(socket.parent().expect("a directory")).expect("a directory");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
    let refusing = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a question");
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).expect("a line");
        assert!(line.contains("activate"), "{line}");
        stream.write_all(b"{\"Err\":\"not this one\"}").expect("written");
    });
    let said = second.update();
    refusing.join().expect("it was asked");
    assert!(said.contains("not this one"), "{said}");
    assert_eq!(second.active(), before);
    assert!(second.blocks("own.example") && !second.blocks("first.example"));
    let status = text(&second.run(&["status"]));
    assert!(status.contains("not this one"), "{status}");

    fs::remove_file(&socket).expect("removed");
    let said = second.update();
    assert!(said.contains("is active"), "{said}");
    assert!(second.blocks("first.example") && !second.blocks("own.example"));
    assert!(!text(&second.run(&["status"])).contains("not this one"));
}
