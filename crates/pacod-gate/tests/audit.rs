//! Work package 6.3: every change shows who, when and what, and nobody can change that unnoticed.
#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use common::gate::{Gate, Person, config};
use common::role::{CONTROL, Role, SERVER, dns};
use common::syslog::{local, receiver, syslog, wait_for};
use common::{World, list, text};
use pacod_gate_control::{Action, Actor, Audited, Call, Entry, Firewall, Role as Right, Search, Shown};
use pacod_gate_wire::Name;

/// All entries, read by the program itself.
fn entries(world: &World) -> Vec<Entry> {
    let directory = world.place.join("state/control/audit");
    let mut files: Vec<_> = fs::read_dir(&directory).expect("a log").flatten().map(|entry| entry.path()).collect();
    files.retain(|path| path.extension().is_some_and(|end| end == "log"));
    files.sort();
    let text: String = files.iter().map(|file| fs::read_to_string(file).expect("text")).collect();
    text.lines().map(|line| serde_json::from_str(line).expect("an entry")).collect()
}

fn count(world: &World) -> usize {
    if world.place.join("state/control/audit").exists() { entries(world).len() } else { 0 }
}

/// Whether a call changes something, and so needs an entry. Without a default case, so that nobody can
/// add a call without a decision.
fn changes(call: &Call) -> Option<Action> {
    match call {
        Call::Config | Call::Check | Call::Explain { .. } | Call::Queries(_) | Call::Findings => None,
        Call::Devices
        | Call::Leases
        | Call::UrlHits { .. }
        | Call::Bundle
        | Call::BundleList { .. }
        | Call::BundleKey
        | Call::DebugReport => None,
        Call::Backup => Some(Action::Backup),
        Call::Restore => Some(Action::Restore),
        Call::ImportLeases => Some(Action::Leases),
        Call::Users | Call::Apps | Call::Audit { .. } | Call::Status | Call::Statistics { .. } | Call::Metrics => None,
        // Only shows what a change would lead to.
        Call::Settings | Call::Edit { .. } => None,
        // Sends a message, but everything stays as it is.
        Call::TestAlert => None,
        // Only if there is something to accept.
        Call::AcceptAudit => None,
        Call::Apply { .. } => Some(Action::Apply),
        Call::Rollback { .. } => Some(Action::Rollback),
        Call::Update { .. } => Some(Action::Lists),
        Call::Pause { .. } => Some(Action::Pause),
        Call::Invite { .. } | Call::RemoveUser { .. } => Some(Action::User),
        Call::AddApp { .. } | Call::RemoveApp { .. } => Some(Action::User),
        Call::NoteFirewall(_) => Some(Action::Firewall),
    }
}

fn calls() -> Vec<Call> {
    let name = Name::from_text("a.example").expect("a name").into();
    vec![
        Call::Config,
        Call::Check,
        Call::Explain { name, qtype: 1, client: [127, 0, 0, 1].into() },
        Call::Queries(Search::default()),
        Call::Findings,
        Call::Devices,
        Call::Leases,
        Call::UrlHits { limit: 1 },
        Call::BundleKey,
        Call::ImportLeases,
        Call::Users,
        Call::Audit { before: None, limit: 9, known: None },
        Call::Status,
        Call::DebugReport,
        Call::Statistics { count: 5 },
        Call::Metrics,
        Call::TestAlert,
        Call::AcceptAudit,
        Call::Apply { base: None },
        Call::Settings,
        Call::Edit { base: None },
        Call::Rollback { from: None },
        Call::Update { confirm: true },
        Call::Pause { group: None, minutes: 5 },
        Call::Invite { name: "new".into(), role: Some(Right::Viewer) },
        Call::Invite { name: "admin".into(), role: None },
        Call::RemoveUser { name: "operator".into() },
        Call::AddApp { name: "program".into(), role: Right::Viewer, days: 30 },
        Call::Apps,
        Call::RemoveApp { name: "program".into() },
    ]
}

/// Everything that somebody in the browser can do.
#[test]
fn every_change_of_a_user_has_an_entry_with_name_time_and_difference() {
    let world = World::new();
    world.page("/a.txt", common::answer("200 OK", "", &list(0..10)));
    let ca = world.place.join("ca.pem");
    let more = format!(
        "ca_file = \"{}\"\n[[list]]\nname = \"a\"\nurl = \"{}\"\naction = \"block\"\nprivate = true\n[[group]]\nname = \"default\"\nlists = [\"a\"]\n",
        ca.display(),
        world.url("/a.txt")
    );
    let config = config().replace("[[upstream]]\nurl = \"udp://127.0.0.1:9\"\n", &format!("{more}{}", world.upstream));
    let gate = Gate::with(world, &config);
    let (_dns, _) = dns(&gate.world);
    let Person { cookie, .. } = gate.person("admin", "administrator");
    gate.person("operator", "operator");
    // Whoever uses a code is known by the name in it.
    let before = entries(&gate.world);
    let admin = Actor::User { name: "admin".into() };
    let own = before.iter().find(|entry| entry.by == admin).expect("the setup");
    assert_eq!(own.about, "new user admin, role administrator, with password and second factor");

    let second = config.replace("[[upstream]]", "[[rule]]\nmatch = \"b.example\"\naction = \"block\"\n[[upstream]]");
    gate.world.page("/a.txt", common::answer("200 OK", "", &list(0..12)));
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs() as i64;
    for call in calls() {
        let (method, path) = call.address();
        let body = match call {
            Call::Check | Call::Apply { .. } => &*second,
            Call::ImportLeases => "0 02:00:00:00:00:01 192.0.2.7 tv *\n",
            _ => "",
        };
        let (before, begun) = (count(&gate.world), now());
        let reply = gate.send(method, &path, Some(&cookie), body);
        assert!(reply.status == 200 || changes(&call).is_none(), "{method} {path}: {}", reply.body);
        let new = entries(&gate.world).split_off(before);
        match changes(&call) {
            None => assert!(new.is_empty(), "{method} {path}: {new:?}"),
            Some(action) => {
                let [entry] = &new[..] else { panic!("{method} {path}: {new:?}") };
                assert_eq!((&entry.by, entry.action), (&admin, action));
                assert!((begun * 1000..=now() * 1000).contains(&entry.time), "{entry:?}");
                let expected = match call {
                    Call::Apply { .. } => ("version 2 instead of 1", "+match = \"b.example\""),
                    Call::Rollback { .. } => ("version 1 again, instead of 2", "-match = \"b.example\""),
                    Call::Update { .. } => ("version 3 instead of 1", "-list a: 10 names\n+list a: 12 names"),
                    Call::Pause { .. } => ("nothing is blocked for 5 minutes for all groups that are not strict", ""),
                    Call::Invite { role: Some(_), .. } => ("a code for the new user new, role viewer", ""),
                    Call::Invite { .. } => ("a code for user admin", ""),
                    Call::ImportLeases => ("1 current leases, 0 that are over", ""),
                    Call::AddApp { .. } => ("new app password program, role viewer, for 30 days", ""),
                    Call::RemoveApp { .. } => ("app password program was removed", ""),
                    _ => ("user operator with the role operator was removed", ""),
                };
                assert!(entry.about.contains(expected.0) && entry.difference.contains(expected.1), "{entry:?}");
            }
        }
    }
    // Another role counts at once, so it is in the entry about the code.
    gate.command(&["user", "code", "admin", "--role", "viewer"]);
    let last = entries(&gate.world).pop().expect("one");
    assert_eq!(last.about, "a code for user admin, and role viewer instead of administrator");
    assert!(matches!(last.by, Actor::Local { .. }));

    // Nothing that would let somebody in.
    let users = fs::read_to_string(gate.world.place.join("state/control/users.json")).expect("text");
    let users: serde_json::Value = serde_json::from_str(&users).expect("JSON");
    let log = format!("{:?}", entries(&gate.world));
    let secret = users[0]["totp"]["secret"].to_string();
    assert!(secret.len() > 10, "{users}");
    assert!(!log.contains(secret.trim_matches('"')) && !log.contains("argon2"));
}

/// The command line with and without the process `control`, and what the gateway does itself.
#[test]
fn the_command_line_leaves_entries_too() {
    let world = World::new();
    let me = |entry: &Entry| match entry.by {
        Actor::Local { uid } => uid,
        _ => panic!("{entry:?}"),
    };
    let owner = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&world.place).expect("a directory"));
    assert!(world.apply(&[], SERVER).status.success());
    let mut control = Role::start(&world, CONTROL);
    control.wait_for("started");
    assert!(world.apply(&[], &format!("{SERVER}[log]\nlevel = \"off\"")).status.success());
    assert!(world.run(&["rollback"]).status.success());
    // Without the DNS process, this does not work, and the log says so.
    assert!(!world.run(&["pause", "5"]).status.success());
    control.stop();
    for what in [Firewall::Activate, Firewall::Remove] {
        assert!(world.run(&["note-firewall", what.word()]).status.success());
    }
    let found = entries(&world);
    let actions: Vec<Action> = found.iter().map(|entry| entry.action).collect();
    use Action::{Apply, Failed, Firewall as Wall, Pause, Rollback};
    assert_eq!(actions, [Apply, Apply, Rollback, Pause, Failed, Wall, Wall]);
    assert!(found.iter().all(|entry| me(entry) == owner), "{found:?}");
    assert!(found[0].about.contains("the first one") && found[0].difference.contains("+[server]"));
    assert!(found[1].difference.contains("+level = \"off\"") && found[2].difference.contains("-level = \"off\""));
    assert!(found[4].about.starts_with("entry 4 did not happen: "), "{found:?}");
    assert!(found[5].about.contains("the rules of version 1"), "{found:?}");

    let shown = world.run(&["audit"]);
    assert!(shown.status.success(), "{}", text(&shown));
    let shown = text(&shown);
    assert!(shown.contains(&format!("command line (uid {owner}): rollback: version 1 again")), "{shown}");
    assert!(shown.contains("    -level = \"off\"\n"), "{shown}");
    // A wrong configuration changes nothing, so it has no entry.
    assert!(!world.apply(&[], "wrong = 1").status.success());
    assert_eq!(count(&world), 7);
    let directory = world.place.join("state/control/audit");
    assert_eq!(directory.metadata().expect("a directory").permissions().mode() & 0o777, 0o700);
    for file in fs::read_dir(directory).expect("a log").flatten() {
        assert_eq!(file.metadata().expect("a file").permissions().mode() & 0o777, 0o600, "{file:?}");
    }
}

/// Nobody has asked for a planned update, and the log says so.
#[test]
fn a_planned_update_has_an_entry() {
    let world = World::new();
    let url = world.url("/a.txt");
    world.page("/a.txt", common::answer("200 OK", "", &list(0..10)));
    // Due since more than the hour over which updates are spread.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("after 1970").as_secs() as i64;
    let due = now + pacod_gate_sys::clock::offset(now) - 2 * 3600;
    let schedule = format!("lists = \"daily {:02}:{:02}\"\n{SERVER}", due / 3600 % 24, due / 60 % 60);
    assert!(world.apply(&[("a", &url)], &schedule).status.success());
    world.page("/a.txt", common::answer("200 OK", "", &list(0..11)));
    let control = Role::start(&world, CONTROL);
    control.wait_for("version 2 is active");
    let last = entries(&world).pop().expect("one");
    assert_eq!((last.by, last.action), (Actor::Schedule, Action::Lists));
    assert_eq!(last.difference, "-list a: 10 names\n+list a: 11 names\n");
}

#[test]
fn a_changed_log_is_an_alarm_until_somebody_has_seen_it() {
    let world = World::new();
    let (port, received) = syslog(local());
    let more = [SERVER, &receiver("siem", &format!("tcp://127.0.0.1:{port}"), "")].concat();
    assert!(world.apply(&[], &more).status.success());
    assert!(world.apply(&[], &format!("{more}[log]\nlevel = \"off\"")).status.success());
    let said = text(&world.run(&["audit"]));
    let known = said.rsplit("last entry: ").next().expect("the last line").trim().to_string();
    let control = Role::start(&world, CONTROL);
    control.wait_for("started");
    assert!(!text(&world.run(&["status"])).contains("audit"));
    assert!(world.run(&["audit", "--known", &known]).status.success());

    let file = world.place.join("state/control/audit/00000000000000000001.log");
    let old = fs::read_to_string(&file).expect("text");
    fs::write(&file, old.replacen("the first one", "nothing at all", 1)).expect("written");
    let status = text(&world.run(&["status"]));
    assert!(status.contains("the audit log was changed or is damaged: entry 1 was changed"), "{status}");
    wait_for(&received, " - audit - the audit log was changed", 30);
    let audit = world.run(&["audit"]);
    assert!(!audit.status.success() && text(&audit).contains("problem: entry 1 was changed"), "{}", text(&audit));

    // The gateway stays usable, and the alarm stays.
    assert!(world.apply(&[], &more).status.success());
    assert!(text(&world.run(&["status"])).contains("entry 1 was changed"));
    let seen = world.run(&["audit", "accept"]);
    assert!(seen.status.success() && text(&seen).contains("seen: entry 1 was changed"), "{}", text(&seen));
    assert!(!text(&world.run(&["status"])).contains("entry 1 was changed"));
    assert_eq!(entries(&world).last().expect("one").action, Action::Accepted);
    assert!(world.run(&["audit", "--known", &known]).status.success());
    let (number, _) = known.split_once(':').expect("two parts");
    let other = format!("{number}:{}", "0".repeat(64));
    let wrong = world.run(&["audit", "--known", &other]);
    assert!(!wrong.status.success() && text(&wrong).contains("another hash"), "{}", text(&wrong));
}

/// The copy on another machine is what an intruder with all rights here cannot change.
#[test]
fn receivers_get_every_entry_even_the_one_that_ends_the_copy() {
    let world = World::new();
    let (port, received) = syslog(local());
    let all = |what: &str| received.lock().expect("no panic").iter().filter(|line| line.contains(what)).count();
    let copy = receiver("siem", &format!("tcp://127.0.0.1:{port}"), "audit = true\nlevel = \"error\"");
    let hidden = "https://hooks.example/T0-very-secret-path";
    let more = [SERVER, &copy, &receiver("chat", hidden, "")].concat();
    assert!(world.apply(&[], &more).status.success());
    let mut control = Role::start(&world, CONTROL);
    let first = wait_for(&received, "entry=1 ", 30);
    assert!(first.contains(" - audit - entry=1 by=\"command line (uid "), "{first}");
    assert!(first.contains(" action=apply added=") && first.contains(" about=\"version 1, the first one\""), "{first}");

    // The hash is the one that the gateway shows.
    let (method, path) = Call::Audit { before: None, limit: 1, known: None }.address();
    assert_eq!((method, &*path), ("GET", "/v1/audit?limit=1"));
    let hash = first.split("hash=").nth(1).and_then(|rest| rest.split(' ').next()).expect("a hash");
    assert!(world.run(&["audit", "--known", &format!("1:{hash}")]).status.success());

    // Killed between the delivery and the note about it, it would send the entry again: better twice than
    // never. From the note on, it must not.
    let note = world.place.join("state/control/audit-for-siem.json");
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while fs::read_to_string(&note).ok().is_none_or(|text| text.trim() != "1") {
        assert!(std::time::Instant::now() < end, "the delivery is not noted");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    // While nobody listens to changes, nothing is lost.
    control.stop();
    for _ in 0..3 {
        assert!(world.apply(&[], &more).status.success());
    }
    let control = Role::start(&world, CONTROL);
    for number in 2..=4 {
        wait_for(&received, &format!("entry={number} "), 30);
    }
    for number in 1..=4 {
        assert_eq!(all(&format!("entry={number} ")), 1, "nothing comes twice");
    }

    // Without the receiver: this very change still gets there, also behind more than one delivery.
    for _ in 0..60 {
        assert!(world.run(&["note-firewall", "remove"]).status.success());
    }
    assert!(world.apply(&[], SERVER).status.success());
    let last = wait_for(&received, "entry=65 ", 30);
    assert!(last.contains("about=\"version 5 instead of 4\""), "{last}");
    assert!(world.apply(&[], SERVER).status.success());
    std::thread::sleep(std::time::Duration::from_secs(7));
    assert_eq!(all("entry=66 "), 0);
    assert_eq!(all("very-secret"), 0, "addresses of webhooks stay here");
    drop(control);
}

/// Nothing may change without an entry.
#[test]
fn without_a_log_there_is_no_change() {
    let world = World::new();
    assert!(world.apply(&[], SERVER).status.success());
    let audit = world.place.join("state/control/audit");
    fs::remove_dir_all(&audit).expect("removed");
    fs::write(&audit, "in the way").expect("written");
    let refused = world.apply(&[], &format!("{SERVER}[log]\nlevel = \"off\""));
    assert!(!refused.status.success() && text(&refused).contains("nothing was changed"), "{}", text(&refused));
    assert_eq!(world.store().active().expect("readable"), Some(1));
    assert_eq!(world.store().versions().expect("readable"), [1]);
    assert!(!world.run(&["rollback"]).status.success());
}

/// The answer of the API: first the state, then the entries.
#[test]
fn the_api_shows_the_log_in_parts() {
    let gate = Gate::new();
    let Person { cookie, .. } = gate.person("admin", "administrator");
    let get = |before| {
        let (method, path) = Call::Audit { before, limit: 2, known: None }.address();
        let reply = gate.send(method, &path, Some(&cookie), "");
        assert_eq!(reply.status, 200, "{}", reply.body);
        // The parts of the answer have their lengths between them.
        let mut lines = reply.body.lines().filter(|line| line.starts_with('{'));
        let state: Audited = serde_json::from_str(lines.next().expect("the state")).expect("JSON");
        let entries: Vec<Shown> = lines.map(|line| serde_json::from_str(line).expect("JSON")).collect();
        (state, entries.iter().map(|shown| shown.entry.number).collect::<Vec<_>>())
    };
    let (state, numbers) = get(None);
    assert_eq!((state.number, numbers), (3, vec![2, 3]));
    assert!(state.problems.is_empty() && state.hash.len() == 64);
    assert_eq!(get(Some(2)).1, [1]);
}
