//! Work package 6.9: the debug report contains no passwords, keys or client data.
#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::time::{Duration, Instant};

use common::gate::{Gate, NAME, PASSWORD};
use common::role::{CONTROL, Role, ask, dns};
use common::{World, answer, text};

/// Part of every text that somebody could have chosen. Only letters, so that it looks like a word of this
/// program.
const MARK: &str = "zebra";

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(40), "{what} does not happen");
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// Every setting with a text has the mark, or an address that is looked for too.
fn config(world: &World, group: &str) -> String {
    let file = |name: &str| world.file(name, &format!("{MARK}content{name}\n"));
    let (hook, token, secret) = (file("zebrahook"), file("zebratoken"), file("zebrasecret"));
    let ca = fs::read_to_string(world.place.join("ca.pem")).expect("text");
    let (first, second) = (world.secure("zebraserver.example"), world.secure("lists.example"));
    let ca_file = world.place.join("ca.pem");
    let (ca_file, url) = (ca_file.display(), world.url("/zebra.txt"));
    fs::write(&hook, "https://zebrahook.example/zebrapath\n").expect("written");
    format!(
        r#"
[server]
listen = ["127.0.0.1:0"]
api = ["127.0.0.1:0"]
api_names = ["{NAME}", "zebraname.example"]
clients = ["127.0.0.0/8", "10.77.0.0/16"]
block_answer = "address"
block_address = ["10.77.0.1", "fd77::10:77"]
dnssec = false
time_servers = ["zebratime.example"]
[encrypted]
tls = ["127.0.0.1:0"]
name = "zebradoor.example"
{first}
{second}
[protection]
rebinding = false
private_names = ["zebraprivate.example"]
block_networks = ["10.77.3.0/24"]
[detection]
ignore = ["zebraignore.example"]
[bypass]
interfaces = ["zebralan"]
except = ["10.77.4.0/24"]
servers = ["10.77.5.1"]
[updates]
lists = "off"
ca_file = "{ca_file}"
protected = ["zebraprotected.example"]
[[group]]
name = "{group}"
clients = ["10.77.6.0/24", "host:zebrahost.example", "mac:28:6f:b9:77:00:01", "if:zebrawlan"]
lists = ["zebralist"]
[[list]]
name = "zebralist"
url = "{url}"
action = "block"
private = true
[[rule]]
match = "||zebrarule.example^"
action = "block"
answer = "10.77.7.1"
groups = ["{group}"]
[[zone]]
name = "zebrazone.example"
groups = ["{group}"]
hidden = "public"
forward = "10.77.8.1"
[[record]]
name = "host.zebrazone.example"
type = "TXT"
data = '"zebradata"'
[[redirect]]
match = "zebrafrom.example"
to = "zebrato.example"
groups = ["{group}"]
[[receiver]]
name = "zebrachat"
url_file = "{hook}"
token_file = "{token}"
[[receiver]]
name = "zebralog"
url = "tls://zebralog.example:6514"
ca = """
{ca}"""
[oidc]
issuer = "https://zebralogin.example"
client_id = "zebraclient"
secret_file = "{secret}"
second_factor = "zebrafactor"
ca = """
{ca}"""
"#
    )
}

/// The report, which must contain none of it.
fn report(world: &World, secrets: &[&str]) -> String {
    let done = world.run(&["debug-report"]);
    assert!(done.status.success(), "{}", text(&done));
    let report = String::from_utf8(done.stdout).expect("text");
    let small = report.to_lowercase();
    let place = world.place.display().to_string();
    let always = [MARK, "10.77", "fd77", "28:6f", "example", "127.0.0", "begin", "argon2", &place, PASSWORD, NAME];
    for secret in always.iter().chain(secrets) {
        assert!(!secret.is_empty() && !small.contains(&secret.to_lowercase()), "{secret:?} is in it:\n{report}");
    }
    for part in ["[machine]", "[processes]", "[messages]", "[lists]", "[users]", "[configuration]"] {
        assert!(report.contains(&format!("\n{part}\n")), "{part} is missing:\n{report}");
    }
    report
}

#[test]
fn a_debug_report_contains_no_passwords_keys_or_client_data() {
    let world = World::new();
    world.page("/zebra.txt", answer("200 OK", "", "||zebrablocked.example^\n"));
    let first = config(&world, "zebraold");
    let mut gate = Gate::with(world, &first);
    let (_dns, address) = dns(&gate.world);
    let person = gate.person("zebraperson", "administrator");
    let app = gate.command(&["app", "add", "zebraapp", "--role", "viewer"]);
    let app = app.lines().next().and_then(|line| line.rsplit(' ').next()).expect("a password").to_string();
    // A group that is paused, and has another name since then.
    gate.command(&["pause", "9", "--group", "zebraold"]);
    let file = gate.world.file("config.toml", &config(&gate.world, "zebranew"));
    gate.command(&["apply", &file]);
    wait("a query in the overview", || {
        ask(&address, "www.zebraquery.example");
        gate.command(&["devices"]).contains("127.0.0.1")
    });
    wait("a failure of both receivers", || {
        let status = gate.command(&["status"]);
        ["receiver zebrachat: ", "receiver zebralog: "].iter().all(|text| status.contains(text))
    });

    // All of it is there, and the status shows it to those who may see it.
    let status = gate.command(&["status"]);
    for text in ["paused", "upstream server tls://127.0.0.1", "certificate for encrypted DNS"] {
        let there =
            status.contains(text) || text == "paused" && status.contains("nothing is blocked for group zebraold");
        assert!(there, "{text}: {status}");
    }
    assert!(gate.command(&["log"]).contains("www.zebraquery.example"));

    let session = person.cookie.split('=').next_back().expect("a value");
    let secrets = [&*app, &*person.secret, session];
    let shown = report(&gate.world, &secrets);
    for line in [
        "control is running = true",
        "dns is running = true",
        "active version = 2",
        "paused groups = 1",
        "upstream 1: works = false",
        "receivers with a problem = 2 of 2",
        "notice paused",
        "error certificate",
        "list 1: 1 names, 0 lines not understood, 0 days old",
        "administrator = 1",
        "encrypted.tls = 1 entries: loopback port 0",
        "group 1.clients = 4 entries",
        "group 1.name = …",
        "rule 1.action = block",
        "zone 1.hidden = public",
        "upstream 2.url = tls://…",
    ] {
        assert!(shown.contains(line), "{line:?} is missing:\n{shown}");
    }
    assert!(
        shown.lines().any(|line| line.starts_with("upstream 1:") && line.ends_with("no safe connection")),
        "{shown}"
    );

    // The same over HTTPS, for administrators.
    let reply = gate.send("POST", "/v1/debug-report", Some(&person.cookie), "");
    assert_eq!(reply.status, 200);
    assert!(reply.head.to_lowercase().contains("content-type: text/plain; charset=utf-8"), "{}", reply.head);
    assert!(reply.body.contains("pacod-gate debug report") && !reply.body.contains(MARK), "{}", reply.body);

    // Without `control`.
    gate.control.stop();
    assert!(report(&gate.world, &secrets).contains("control is running = false"));
}

/// Then somebody needs the report most.
#[test]
fn a_report_is_possible_when_something_is_broken() {
    let world = World::new();
    assert!(report(&world, &[]).contains("notice no-configuration"));
    assert!(world.apply(&[], "[log]\nlevel = \"off\"").status.success());
    let active = world.store().current().join("config.toml");
    fs::write(&active, format!("{MARK} = [")).expect("written");
    let users = world.place.join("state/control/users.json");
    fs::write(&users, MARK).expect("written");
    let shown = report(&world, &[]);
    assert!(shown.contains("error configuration\n"), "{shown}");
    assert!(
        shown.contains("[users]\ncannot be read\n") && shown.contains("[configuration]\ncannot be read\n"),
        "{shown}"
    );
    // The process does not say more either.
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    report(&world, &[]);
}

#[test]
fn the_status_shows_the_machine() {
    let world = World::new();
    assert!(world.apply(&[], "").status.success());
    let shown = text(&world.run(&["status"]));
    assert!(shown.contains(" MB disk free") && shown.contains("control: not running"), "{shown}");
    if cfg!(target_os = "linux") {
        assert!(shown.contains("machine: load ") && shown.contains(" MB memory free, "), "{shown}");
    }
}
