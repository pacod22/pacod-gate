//! The commands. Each one is a call of the API, carried out by `control` if it is running.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr};

use pacod_gate_config::{MAX_CONFIG, query_type};
use pacod_gate_control::{
    Account, Activated, AppPassword, Applied, Audited, Call, Caller, Checked, DhcpLeases, Explained, Failure, Finding,
    Firewall, Hit, Host, ImportedLeases, Invited, Line, MAX_ENTRIES, MAX_HITS, MAX_LINES, MAX_PAUSE, NewAppPassword,
    Outcome, Overview, Role, RolledBack, Search, Service, Shown, Status, Store, Tested, Updated, date, is_running,
    printable, request,
};
use pacod_gate_qlog as qlog;
use pacod_gate_sys::{clock, user};
use pacod_gate_wire::Name;
use serde::de::DeserializeOwned;

use crate::{Finished, backup, ca, firewall, import};

/// A command with everything it needs.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// `check <file>`
    Check(String),
    /// `apply <file>`
    Apply(String),
    /// `firewall …`
    Firewall(firewall::Action),
    /// `import pihole <directory>` or `import adguard <file>`
    Import(import::From, String),
    /// `leases import <file>`
    Leases(String),
    /// `backup <file>` or `restore <file>`, and a file with the passphrase
    Backup(backup::Action, String, Option<String>),
    /// `ca new <directory>` or `ca sign <directory>`, and a file with the passphrase
    Authority(ca::Action, String, Option<String>),
    /// Anything without a file.
    Call(Call),
}

impl Command {
    /// `None` is wrong usage.
    pub fn parse(words: &[&str]) -> Option<Command> {
        let (command, rest) = words.split_first()?;
        Some(match (*command, rest) {
            ("check", [file]) => Command::Check(file.to_string()),
            ("apply", [file]) => Command::Apply(file.to_string()),
            ("firewall", words) => Command::Firewall(firewall::Action::parse(words)?),
            ("import", ["pihole", path]) => Command::Import(import::From::PiHole, path.to_string()),
            ("import", ["adguard", path]) => Command::Import(import::From::AdGuard, path.to_string()),
            (what @ ("backup" | "restore"), [file, options @ ..]) => {
                let mut options = Options::parse(options, &[])?;
                let passphrase = options.take("--passphrase-file").map(String::from);
                let action = if what == "backup" { backup::Action::Backup } else { backup::Action::Restore };
                options.0.is_empty().then_some(Command::Backup(action, file.to_string(), passphrase))?
            }
            ("ca", [what @ ("new" | "sign"), directory, options @ ..]) => {
                let mut options = Options::parse(options, &[])?;
                let passphrase = options.take("--passphrase-file").map(String::from);
                let action = if *what == "new" { ca::Action::New } else { ca::Action::Sign };
                options.0.is_empty().then_some(Command::Authority(action, directory.to_string(), passphrase))?
            }
            ("rollback", []) => Command::Call(Call::Rollback { from: None }),
            ("update", []) => Command::Call(Call::Update { confirm: false }),
            ("update", ["--confirm"]) => Command::Call(Call::Update { confirm: true }),
            ("status", []) => Command::Call(Call::Status),
            ("debug-report", []) => Command::Call(Call::DebugReport),
            ("user", ["list"]) => Command::Call(Call::Users),
            ("user", ["remove", name]) => Command::Call(Call::RemoveUser { name: name.to_string() }),
            ("user", ["code", name, options @ ..]) => {
                let mut options = Options::parse(options, &[])?;
                let role = options.read("--role", Role::parse)?;
                options.end(Call::Invite { name: name.to_string(), role })?
            }
            ("app", ["list"]) => Command::Call(Call::Apps),
            ("app", ["remove", name]) => Command::Call(Call::RemoveApp { name: name.to_string() }),
            ("app", ["add", name, options @ ..]) => {
                let mut options = Options::parse(options, &[])?;
                let role = options.read("--role", Role::parse)??;
                let days = options.read("--days", |text| text.parse().ok())?.unwrap_or(90);
                options.end(Call::AddApp { name: name.to_string(), role, days })?
            }
            ("audit", ["accept"]) => Command::Call(Call::AcceptAudit),
            ("audit", options) => {
                let mut options = Options::parse(options, &[])?;
                let known = options.read("--known", |text| {
                    let (number, hash) = text.split_once(':')?;
                    let good = hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit());
                    good.then(|| Some((number.parse().ok()?, hash.to_ascii_lowercase())))?
                })?;
                let limit = options.read("--limit", |text| text.parse().ok().filter(|limit| *limit <= MAX_ENTRIES))?;
                options.end(Call::Audit { before: None, limit: limit.unwrap_or(20), known })?
            }
            // Only for `firewall`, which starts it.
            ("note-firewall", [what]) => Command::Call(Call::NoteFirewall(Firewall::parse(what)?)),
            ("findings", []) => Command::Call(Call::Findings),
            ("devices", []) => Command::Call(Call::Devices),
            ("leases", []) => Command::Call(Call::Leases),
            ("leases", ["import", file]) => Command::Leases(file.to_string()),
            ("test-alert", []) => Command::Call(Call::TestAlert),
            ("pause", [minutes, options @ ..]) => {
                let mut options = Options::parse(options, &[])?;
                let minutes = minutes.parse().ok().filter(|minutes| *minutes <= MAX_PAUSE)?;
                let group = options.take("--group");
                options.end(Call::Pause { group: group.map(String::from), minutes })?
            }
            ("explain", [name, options @ ..]) => {
                let mut options = Options::parse(options, &[])?;
                let client = options.take("--client")?.parse().ok()?;
                let qtype = options.read("--type", |text| query_type(&text.to_ascii_uppercase()))?.unwrap_or(1);
                options.end(Call::Explain { name: Name::from_text(host(name)).ok()?.into(), qtype, client })?
            }
            ("bundle", ["key"]) => Command::Call(Call::BundleKey),
            ("url-log", options) => {
                let mut options = Options::parse(options, &[])?;
                let limit = options.read("--limit", |text| text.parse().ok().filter(|limit| *limit <= MAX_HITS))?;
                options.end(Call::UrlHits { limit: limit.unwrap_or(100) })?
            }
            ("log", options) => {
                let mut options = Options::parse(options, &["--follow"])?;
                let all = qlog::Status::ALL;
                let search = Search {
                    client: options.read("--client", |text| text.parse::<IpAddr>().ok())?,
                    name: options.take("--name").map(str::to_ascii_lowercase),
                    status: options.read("--status", |text| all.into_iter().find(|status| status.word() == text))?,
                    limit: options
                        .read("--limit", |text| text.parse().ok().filter(|limit| *limit <= MAX_LINES))?
                        .unwrap_or(Search::default().limit),
                    follow: options.take("--follow").is_some(),
                };
                options.end(Call::Queries(search))?
            }
            _ => return None,
        })
    }
}

/// The host of a URL, or the name itself.
fn host(text: &str) -> &str {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    host.split_once(':').map_or(host, |(host, _)| host)
}

/// Options that nobody has asked for yet.
struct Options<'a>(Vec<(&'a str, &'a str)>);

impl<'a> Options<'a> {
    /// Each option has a value, except the ones in `flags`.
    fn parse(words: &[&'a str], flags: &[&str]) -> Option<Options<'a>> {
        let (mut found, mut words) = (Vec::<(&str, &str)>::new(), words.iter());
        while let Some(word) = words.next() {
            if found.iter().any(|(known, _)| known == word) {
                return None;
            }
            found.push((word, if flags.contains(word) { "" } else { words.next()? }));
        }
        Some(Options(found))
    }

    fn take(&mut self, name: &str) -> Option<&'a str> {
        let index = self.0.iter().position(|(known, _)| *known == name)?;
        Some(self.0.remove(index).1)
    }

    /// The outer `None` is a wrong value.
    #[expect(clippy::option_option, reason = "wrong and missing are different things")]
    fn read<T>(&mut self, name: &str, read: impl FnOnce(&str) -> Option<T>) -> Option<Option<T>> {
        match self.take(name) {
            Some(value) => read(value).map(Some),
            None => Some(None),
        }
    }

    fn end(self, call: Call) -> Option<Command> {
        self.0.is_empty().then_some(Command::Call(call))
    }
}

/// Reads a configuration file, or the standard input for `-`.
fn read(file: &str) -> Result<Vec<u8>, String> {
    let mut text = Vec::new();
    let limit = MAX_CONFIG as u64 + 1;
    let result = if file == "-" {
        io::stdin().take(limit).read_to_end(&mut text)
    } else {
        fs::File::open(file).and_then(|content| content.take(limit).read_to_end(&mut text))
    };
    result.map_err(|error| format!("{file}: {error}"))?;
    if text.len() > MAX_CONFIG {
        return Err(format!("{file}: the file is larger than 4 MB"));
    }
    Ok(text)
}

/// Carries out a command and writes the result for people. `words` are those it was read from.
pub fn run(command: &Command, words: &[&str], store: Store) -> Finished {
    if let Command::Firewall(action) = command
        && !matches!(action, firewall::Action::Show(_))
    {
        return firewall::change(*action, &store);
    }
    // Opens the files as the caller, and changes the user itself.
    if let Command::Backup(action, file, passphrase) = command {
        return backup::run(action, file, passphrase.as_deref(), store);
    }
    // No process of the gateway may see the key, so nobody else is asked.
    if let Command::Authority(action, directory, passphrase) = command {
        return ca::run(action, directory, passphrase.as_deref(), &store);
    }
    // Changes nothing, and only the caller can read the files.
    if let Command::Import(from, path) = command {
        return import::run(*from, path, &store);
    }
    // For the file of the configuration, it does not matter whether `control` is running.
    let reads = matches!(command, Command::Firewall(_)) && user::effective() == 0;
    if let Some(owner) = other_owner(&store, reads) {
        return run_as(owner, command, words, &store);
    }
    let service = Service::new(store, std::env::current_exe()?);
    match command {
        Command::Check(file) => {
            let checked: Checked = ask(&service, &Call::Check, read(file)?)?;
            warn(&checked);
            let size = checked.bytes.div_ceil(1024);
            say(&format!("the configuration is correct: {} names, policy of {size} KB\n", checked.names))
        }
        Command::Apply(file) => {
            let applied: Applied = ask(&service, &Call::Apply { base: None }, read(file)?)?;
            say(&show_applied(&applied))
        }
        Command::Leases(file) => {
            let ImportedLeases { current, over, left } = ask(&service, &Call::ImportLeases, read(file)?)?;
            let mut text = format!("taken over: {current} current leases, {over} that are over\n");
            text.extend(left.iter().map(|line| format!("not taken over: {}\n", printable(line))));
            say(&text)
        }
        Command::Firewall(firewall::Action::Show(format)) => say(&firewall::show(service.store(), *format)?),
        Command::Firewall(action) => firewall::change(*action, service.store()),
        Command::Import(from, path) => import::run(*from, path, service.store()),
        Command::Authority(action, directory, passphrase) => {
            ca::run(action, directory, passphrase.as_deref(), service.store())
        }
        Command::Backup(action, file, passphrase) => {
            backup::run(action, file, passphrase.as_deref(), Store::new(service.store().root()))
        }
        Command::Call(call) => show(&service, call),
    }
}

/// The user and group to whom the store belongs, if the administrator is about to change it without
/// the help of `control`. Files that belong to the administrator would be useless for both processes.
pub fn other_owner(store: &Store, always: bool) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    if user::effective() != 0 || !always && is_running(&store.api_socket()) {
        return None;
    }
    let owner = fs::metadata(store.root()).ok()?;
    (owner.uid() != 0).then(|| (owner.uid(), owner.gid()))
}

/// This program with these words as another user, without any right of this one.
pub fn as_owner((user, group): (u32, u32), words: &[&str], store: &Store) -> io::Result<std::process::Command> {
    use std::os::unix::process::CommandExt;
    let mut process = std::process::Command::new(std::env::current_exe()?);
    process.args(words).arg("--state").arg(store.root()).current_dir("/").uid(user).gid(group);
    process.env(BY, user::effective().to_string());
    Ok(process)
}

/// Starts the same command as another user.
fn run_as(owner: (u32, u32), command: &Command, words: &[&str], store: &Store) -> Finished {
    use std::process::Stdio;
    let mut words = words.to_vec();
    // The other user may not be able to read the file, so its content goes through a pipe.
    let content = match command {
        Command::Check(file) | Command::Apply(file) => {
            words[1] = "-";
            Some(read(file)?)
        }
        Command::Leases(file) => {
            words[2] = "-";
            Some(read(file)?)
        }
        Command::Call(_)
        | Command::Firewall(_)
        | Command::Import(..)
        | Command::Backup(..)
        | Command::Authority(..) => None,
    };
    let mut process = as_owner(owner, &words, store)?;
    process.stdin(if content.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut process = process.spawn()?;
    if let (Some(mut stdin), Some(content)) = (process.stdin.take(), content) {
        // An error shows in the result of the process.
        let _ = stdin.write_all(&content);
    }
    let status = process.wait()?;
    // It has said itself what went wrong.
    if status.success() { Ok(()) } else { std::process::exit(status.code().unwrap_or(1)) }
}

fn show(service: &Service, call: &Call) -> Finished {
    match call {
        Call::Rollback { .. } => {
            let back: RolledBack = ask(service, call, Vec::new())?;
            tell_restart(back.dns.as_ref());
            say(&format!("version {} is active\n", back.version))
        }
        Call::Findings => {
            let found: Vec<Finding> = ask(service, call, Vec::new())?;
            let line =
                |finding: &Finding| format!("{} {}\n", time(finding.time.div_euclid(1000)), printable(&finding.text()));
            let text: String = found.iter().map(line).collect();
            say(if found.is_empty() { "nothing suspicious in the query log\n" } else { &text })
        }
        Call::Leases => {
            let found: DhcpLeases = ask(service, call, Vec::new())?;
            say(&show_leases(&found))
        }
        Call::BundleKey => say(&format!("{}\n", ask::<String>(service, call, Vec::new())?)),
        Call::UrlHits { .. } => {
            let found: Vec<Hit> = ask(service, call, Vec::new())?;
            // The latest one last, as in the query log.
            say(&found.iter().rev().map(show_hit).collect::<String>())
        }
        Call::Devices => {
            let found: Overview = ask(service, call, Vec::new())?;
            say(&show_devices(&found))
        }
        Call::TestAlert => {
            let tested: Vec<Tested> = ask(service, call, Vec::new())?;
            if tested.is_empty() {
                return Err("there is no [[receiver]] in the configuration".into());
            }
            for Tested { name, problem } in &tested {
                let result = problem.as_deref().map_or_else(|| "sent".to_string(), printable);
                say(&format!("receiver {name}: {result}\n"))?;
            }
            let failed = tested.iter().filter(|tested| tested.problem.is_some()).count();
            if failed > 0 {
                Err(format!("{failed} of {} receivers did not get it", tested.len()).into())
            } else {
                Ok(())
            }
        }
        Call::Update { .. } => {
            let updated: Updated = ask(service, call, Vec::new())?;
            say(&show_updated(&updated))?;
            let failed = updated.lists.iter().filter(|(_, outcome)| matches!(outcome, Outcome::Failed { .. })).count();
            if failed > 0 {
                return Err(format!("{failed} lists could not be loaded; their old copies stay in use").into());
            }
            Ok(())
        }
        Call::Pause { minutes, .. } => {
            let groups: Vec<String> = ask(service, call, Vec::new())?;
            let groups = groups.join(", ");
            match (groups.is_empty(), minutes) {
                (true, _) => Err("no group was changed; name a strict group with --group".into()),
                (_, 0) => say(&format!("blocking is active again for: {groups}\n")),
                (_, 1) => say(&format!("nothing is blocked for 1 minute for: {groups}\n")),
                (..) => say(&format!("nothing is blocked for {minutes} minutes for: {groups}\n")),
            }
        }
        Call::Explain { .. } => {
            let explained: Explained = ask(service, call, Vec::new())?;
            say(&show_explained(&explained))
        }
        Call::Status => {
            let status: Status = ask(service, call, Vec::new())?;
            say(&show_status(&status))
        }
        Call::DebugReport => {
            let mut report = Vec::new();
            send(service, call, Vec::new(), &mut |part| {
                report.extend(part);
                true
            })?;
            say(&String::from_utf8(report)?)
        }
        Call::Queries(_) => show_queries(service, call),
        Call::Users => {
            let users: Vec<Account> = ask(service, call, Vec::new())?;
            let line = |user: &Account| {
                let ready = match (user.ready, user.linked) {
                    (true, false) => "",
                    (true, true) => ", also single sign-on",
                    (false, true) => ", only single sign-on",
                    (false, false) => ", without password",
                };
                format!("{}: {}{ready}\n", printable(&user.name), user.role.word())
            };
            let text: String = users.iter().map(line).collect();
            let none = "there is no user yet; use: pacod-gate user code <name> --role administrator\n";
            say(if users.is_empty() { none } else { &text })
        }
        Call::RemoveUser { name } => {
            let () = ask(service, call, Vec::new())?;
            say(&format!("user {name} is removed and logged out\n"))
        }
        Call::Invite { name, .. } => {
            let invited: Invited = ask(service, call, Vec::new())?;
            say(&format!(
                "code for {name}: {}\nIt counts once, for 15 minutes, at {}\nThe certificate must have this SHA-256 fingerprint:\n{}\n",
                invited.code,
                invited.addresses.join(" or "),
                invited.fingerprint
            ))
        }
        Call::Apps => {
            let apps: Vec<AppPassword> = ask(service, call, Vec::new())?;
            let line = |app: &AppPassword| {
                let now = match app.now {
                    None => ", counts no more".into(),
                    Some(now) if now != app.role => format!(", now only {}", now.word()),
                    Some(_) => String::new(),
                };
                let owner = app.owner.as_ref().map(|owner| format!(", of user {}", printable(owner)));
                let (name, role, until) = (printable(&app.name), app.role.word(), time(app.until));
                format!("{name}: {role}{now}, until {until}{}\n", owner.unwrap_or_default())
            };
            let text: String = apps.iter().map(line).collect();
            say(if apps.is_empty() { "there is no app password\n" } else { &text })
        }
        Call::AddApp { name, .. } => {
            let made: NewAppPassword = ask(service, call, Vec::new())?;
            say(&format!(
                "app password {name}: {}\nIt is shown only now, and counts until {}.\nPrograms send it with each request:  Authorization: Bearer <app password>\n",
                made.password,
                time(made.until)
            ))
        }
        Call::RemoveApp { name } => {
            let () = ask(service, call, Vec::new())?;
            say(&format!("app password {name} counts no more\n"))
        }
        Call::Audit { .. } => show_audit(service, call),
        Call::NoteFirewall(_) => Ok(ask(service, call, Vec::new())?),
        Call::AcceptAudit => {
            let problems: Vec<String> = ask(service, call, Vec::new())?;
            let line = |problem: &String| format!("seen: {}\n", printable(problem));
            let text: String = problems.iter().map(line).collect();
            say(if problems.is_empty() { "the audit log has no problems\n" } else { &text })
        }
        // The command line has no command for the others.
        _ => Err("this call has no command".into()),
    }
}

/// Tells a process under another user who has started it. Whoever could lie here is that user, and can
/// write the audit log anyway.
const BY: &str = "PACOD_GATE_BY";

pub fn asking() -> u32 {
    std::env::var(BY).ok().and_then(|uid| uid.parse().ok()).unwrap_or_else(user::effective)
}

/// Lets `control` carry out a call, or does it here if `control` is not running.
fn send(service: &Service, call: &Call, body: Vec<u8>, out: &mut dyn FnMut(Vec<u8>) -> bool) -> Result<(), Failure> {
    match request(&service.store().api_socket(), call, body.clone(), None, out) {
        Some(result) => result,
        None => service.call(&Caller::Local { uid: asking() }, call.clone(), &body, out),
    }
}

fn ask<T: DeserializeOwned>(service: &Service, call: &Call, body: Vec<u8>) -> Result<T, Box<dyn std::error::Error>> {
    let mut answer = Vec::new();
    send(service, call, body, &mut |part| {
        answer.extend(part);
        true
    })?;
    Ok(serde_json::from_slice(&answer)?)
}

fn show_audit(service: &Service, call: &Call) -> Finished {
    let mut answer = Vec::new();
    send(service, call, Vec::new(), &mut |part| {
        answer.extend(part);
        true
    })?;
    let mut lines = answer.split(|byte| *byte == b'\n').filter(|line| !line.is_empty());
    let state: Audited = serde_json::from_slice(lines.next().unwrap_or_default())?;
    for line in lines {
        let Shown { entry, .. } = serde_json::from_slice(line)?;
        let (at, by, about) = (time(entry.time.div_euclid(1000)), entry.by.to_string(), printable(&entry.about));
        say(&format!("{}  {at}  {}: {}: {about}\n", entry.number, printable(&by), entry.action.word()))?;
        for line in entry.difference.lines() {
            say(&format!("    {}\n", printable(line)))?;
        }
    }
    if state.number > 0 {
        say(&format!("last entry: {}:{}\n", state.number, printable(&state.hash)))?;
    } else {
        say("there is no entry yet\n")?;
    }
    for problem in &state.problems {
        eprintln!("problem: {}", printable(problem));
    }
    if state.problems.is_empty() { Ok(()) } else { Err("the audit log was changed or is damaged".into()) }
}

/// Unlike `print!`, does not panic when the reader has closed the pipe.
pub fn say(text: &str) -> Finished {
    Ok(io::stdout().write_all(text.as_bytes())?)
}

fn warn(checked: &Checked) {
    checked.warnings.iter().for_each(|warning| eprintln!("warning: {}", printable(&warning.to_string())));
}

fn tell_restart(dns: Option<&Activated>) {
    for what in dns.iter().flat_map(|dns| &dns.restart) {
        eprintln!("warning: {what} is used only after a restart of dns");
    }
}

pub fn show_applied(applied: &Applied) -> String {
    warn(&applied.checked);
    tell_restart(applied.dns.as_ref());
    format!("version {} is active: {} names\n", applied.version, applied.checked.names)
}

fn show_devices(found: &Overview) -> String {
    if found.days.is_none() {
        return "there is no overview of devices, because of devices.days or log.level\n".into();
    }
    if found.devices.is_empty() {
        return "no device has asked yet\n".into();
    }
    let mut text = String::new();
    for device in &found.devices {
        let about = match (&device.mac, &device.manufacturer) {
            (None, _) => "MAC address not known".into(),
            (Some(mac), _) if device.private => format!("{mac} (private, can change)"),
            (Some(mac), Some(maker)) => format!("{mac} ({})", printable(maker)),
            (Some(mac), None) => mac.clone(),
        };
        let names: String = device.names.iter().map(|name| format!(", {}", printable(name))).collect();
        text += &format!("{about}{names}\n  first {}, last {}\n", time(device.first), time(device.last));
        for address in &device.addresses {
            text += &format!("  {}\n", address.address);
        }
    }
    text
}

fn show_hit(hit: &Hit) -> String {
    let client = hit.client.as_deref().unwrap_or("-");
    let line = format!("{client} {} https://{}{} {} by {}", hit.method, hit.host, hit.path, hit.action, hit.rule);
    format!("{} {}\n", time(hit.time), printable(&line))
}

fn show_leases(found: &DhcpLeases) -> String {
    if found.leases.is_empty() {
        return "no device has an address\n".into();
    }
    let mut text = String::new();
    for lease in &found.leases {
        let until = match lease.until {
            Some(until) => format!("until {}", time(until)),
            None => "not in use".into(),
        };
        let mac = lease.mac.as_deref().unwrap_or("MAC address not known");
        let name = lease.name.iter().map(|name| format!(", {}", printable(name))).collect::<String>();
        let fixed = if lease.fixed { ", fixed" } else { "" };
        text += &format!("{} {mac}{name}\n  {}, {until}{fixed}\n", lease.address, lease.interface);
    }
    if found.total > found.leases.len() {
        text += &format!("and {} more\n", found.total - found.leases.len());
    }
    text
}

/// The result of an update, also for the log of `control`.
pub fn show_updated(updated: &Updated) -> String {
    let mut text = String::new();
    for (name, outcome) in &updated.lists {
        text += &match outcome {
            Outcome::Unchanged => format!("list {name}: nothing new\n"),
            Outcome::New(copy) => {
                format!("list {name}: {} names, {} lines not understood\n", copy.names, copy.ignored)
            }
            Outcome::NeedsConfirmation { names, added, removed } => format!(
                "list {name}: not used, because more than half would change ({added} added, {removed} removed, {names} before); accept it with: pacod-gate update --confirm\n"
            ),
            Outcome::Failed { error } => format!("list {name}: {}\n", printable(error)),
        };
    }
    if let Some(applied) = &updated.applied {
        text += &show_applied(applied);
    }
    text
}

fn show_explained(explained: &Explained) -> String {
    let mac = explained.mac.as_ref().map_or_else(String::new, |mac| format!(" ({mac})"));
    let client = format!("client {}{mac}", explained.client);
    if !explained.permitted {
        return format!("{client}: it may not ask, so it gets no answer; see server.clients\n");
    }
    let by = match explained.recognised_by.as_str() {
        "default" => "because nothing else applies".to_string(),
        by => format!("by its {by}"),
    };
    let mut text = format!("{client}: group {}, {by}\n", explained.group);
    if explained.paused {
        text += "blocking is paused for this group\n";
    }
    for (number, step) in (1..).zip(&explained.steps) {
        let reason = step.reason.to_string();
        let mut reason = if reason.is_empty() { reason } else { format!(" by {reason}") };
        if step.reason.kind == "none" && step.result == "missing" {
            reason = ", because such names stay in the own network".into();
        }
        let entry = step.entry.as_ref().filter(|entry| **entry != step.name);
        let entry = entry.map_or_else(String::new, |entry| format!(", which contains {entry}"));
        text += &format!("{number}. {}: {}{reason}{entry}\n", step.name, step.result);
        text.extend(step.also.iter().map(|also| format!("   also: {}\n", printable(also))));
        if step.overruled {
            text += "   this does not count, because the first name is allowed on purpose\n";
        }
    }
    let answer = match explained.code {
        None => "none".to_string(),
        Some(0) if explained.answer.is_empty() => "no data".to_string(),
        Some(0) => explained.answer.join(", "),
        Some(code) => code_name(code),
    };
    text += &format!("result for type {}: {}; answer: {answer}\n", explained.qtype, explained.status);
    // No name is the reason here, so no step mentions it.
    if matches!(explained.reason.kind.as_str(), "private-address" | "network") {
        text += &format!("the answer contains an address that is refused: {}\n", explained.reason);
    }
    if matches!(explained.reason.kind.as_str(), "firefox-canary" | "private-relay" | "designated-resolver") {
        text += &format!("this program answers the name itself: {}\n", explained.reason);
    }
    if explained.reason.kind == "url_rule" {
        text += &match explained.status.as_str() {
            "blocked" => format!("the URL gateway cannot look here, so the fallback counts: {}\n", explained.reason),
            _ => format!("the URL gateway decides about each address: {}\n", explained.reason),
        };
    }
    if let Some(problem) = &explained.problem {
        text += &format!("the signatures of the answer are wrong or missing (DNSSEC): {}\n", printable(problem));
    }
    text
}

fn code_name(code: u8) -> String {
    match code {
        0 => "NOERROR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        code => format!("code {code}"),
    }
}

/// From this number on, refused connections are more than chance.
const SUGGESTED: u64 = 3;

fn show_status(status: &Status) -> String {
    let mut text = format!("pacod-gate {}\n", status.program);
    let versions: Vec<String> = status.versions.iter().map(u64::to_string).collect();
    if let Some(version) = status.version {
        text += &format!("configuration: version {version} is active; kept: {}\n", versions.join(", "));
    }
    text += &show_host(&status.host);
    text += if status.control { "control: running\n" } else { "control: not running\n" };
    if let Some(dns) = &status.dns {
        let total: u64 = dns.queries.values().sum();
        text += &format!("dns: running for {} s, {} names, {total} queries\n", dns.uptime, dns.names);
        for (status, count) in dns.queries.iter().filter(|(_, count)| **count > 0) {
            text += &format!("  {status}: {count}\n");
        }
        if dns.skipped > 0 {
            text += &format!("  missing in the log: {}\n", dns.skipped);
        }
    }
    if let Some(dhcp) = &status.dhcp {
        text += &format!("dhcp: running for {} s\n", dhcp.uptime);
        for range in &dhcp.ranges {
            text += &format!("  {}: {} of {} addresses in use\n", range.interface, range.leased, range.size);
            if range.waits {
                text += "    waits until the search for other DHCP servers has found none\n";
            }
            if let Some(told) = range.ipv6.as_ref().filter(|told| told.problem.is_none()) {
                let list = |all: &[Ipv6Addr], end: &str| match all {
                    [] => "none".into(),
                    all => all.iter().map(|one| format!("{one}{end}")).collect::<Vec<_>>().join(", "),
                };
                let (dns, prefixes) = (list(&told.dns, ""), list(&told.prefixes, "/64"));
                text += &format!("    IPv6: DNS server {dns}; networks {prefixes}\n");
            }
        }
    }
    if let Some(gateway) = &status.gateway {
        let total: u64 = gateway.requests.values().sum();
        let (uptime, hosts) = (gateway.uptime, gateway.hosts);
        text += &format!("gateway: running for {uptime} s, {hosts} hosts, {total} requests\n");
        for (what, count) in gateway.requests.iter().filter(|(_, count)| **count > 0) {
            text += &format!("  {what}: {count}\n");
        }
        if gateway.unasked > 0 {
            text += &format!("  connections without a revocation list of the server: {}\n", gateway.unasked);
        }
        if let Some(until) = gateway.until {
            text += &format!("  certificate until {}\n", time(until));
        }
        if let Some((_, fingerprint)) = &gateway.root {
            text += &format!("  fingerprint for devices: {fingerprint}\n");
        }
        for host in gateway.refused.iter().filter(|host| host.connections >= SUGGESTED) {
            let (connections, devices) = (host.connections, host.devices);
            text += &format!(
                "  {}: {devices} devices refused the certificate {connections} times; if they have it, and an app needs this host, add it to gateway.no_inspection\n",
                printable(&host.host)
            );
        }
    }
    if let Some(leader) = &status.follow {
        text += &format!("follows {}: ", printable(&leader.url));
        text += &match (leader.contact, leader.serial) {
            (Some(contact), Some(serial)) => {
                let used = if leader.applied { "" } else { ", not used yet" };
                format!("last contact {}, policy {serial}{used}\n", time(contact))
            }
            _ => "no contact yet\n".into(),
        };
        if let Some(problem) = &leader.problem {
            text += &format!("  the last attempt failed: {}\n", printable(problem));
        }
    }
    for list in &status.lists {
        text += &match &list.copy {
            Some(copy) => format!("list {}: {} names, loaded {}\n", list.name, copy.names, time(copy.loaded)),
            None => format!("list {}: not loaded\n", list.name),
        };
    }
    text.extend(status.messages.iter().map(|message| format!("attention: {}\n", printable(message))));
    text
}

/// One line about the machine, with what the system tells.
fn show_host(host: &Host) -> String {
    let mb = |bytes: u64| bytes >> 20;
    let load = host.load.map(|load| {
        let [one, five, fifteen] = load.map(|load| format!("{}.{:02}", load / 100, load % 100));
        format!("load {one} {five} {fifteen} on {} cores", host.cores)
    });
    let of = |what: &str, value: Option<(u64, u64)>| {
        value.map(|(all, free)| format!("{} of {} MB {what} free", mb(free), mb(all)))
    };
    let degrees = host.temperature.map(|degrees| format!("{degrees} degrees Celsius"));
    let parts = [load, of("memory", host.memory), of("disk", host.disk), degrees];
    let parts: Vec<String> = parts.into_iter().flatten().collect();
    if parts.is_empty() { String::new() } else { format!("machine: {}\n", parts.join(", ")) }
}

fn show_queries(service: &Service, call: &Call) -> Finished {
    let (mut line, mut result) = (Vec::new(), Ok(()));
    send(service, call, Vec::new(), &mut |part| {
        for piece in part.split_inclusive(|byte| *byte == b'\n') {
            line.extend(piece);
            if line.ends_with(b"\n") {
                if line.len() > 1 {
                    let shown = serde_json::from_slice::<Line>(&line).map_err(Into::into);
                    result = shown.and_then(|line| say(&show_line(&line)));
                }
                line.clear();
            }
            if result.is_err() {
                return false;
            }
        }
        true
    })?;
    match result {
        // The reader has seen enough, as in `pacod-gate log | head`.
        Err(error)
            if error.downcast_ref::<io::Error>().is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe) =>
        {
            Ok(())
        }
        result => result,
    }
}

fn show_line(line: &Line) -> String {
    let hidden = |text: &Option<String>| text.as_deref().map_or_else(|| "-".to_string(), printable);
    let reason = line.reason.to_string();
    let reason = if reason.is_empty() { reason } else { format!(" by {reason}") };
    let code = if line.code == 0 { String::new() } else { format!(" {}", code_name(line.code)) };
    let (client, name) = (hidden(&line.client), hidden(&line.name));
    format!("{} {client} {} {name} {}{reason}{code}\n", time(line.time.div_euclid(1000)), line.qtype, line.status)
}

/// A moment in seconds since 1970, as local time.
pub fn time(moment: i64) -> String {
    let local = moment.saturating_add(clock::offset(moment));
    let [year, month, day, hour, minute, second] = date(local);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_leads_to_its_host() {
        for text in ["a.example", "https://a.example", "http://user@a.example:8080/x?y#z", "a.example/path"] {
            assert_eq!(host(text), "a.example", "{text}");
        }
    }

    #[test]
    fn the_firewall_needs_exact_words() {
        use pacod_gate_config::Format;
        let parse = |text: &str| Command::parse(&text.split(' ').collect::<Vec<_>>());
        let show = |format| Some(Command::Firewall(firewall::Action::Show(format)));
        assert_eq!(parse("firewall show"), show(Some(Format::Own)));
        assert_eq!(parse("firewall show --format iptables"), show(Some(Format::Iptables)));
        assert_eq!(parse("firewall activate"), Some(Command::Firewall(firewall::Action::Activate)));
        for text in ["firewall", "firewall show --format x", "firewall activate now", "firewall Remove"] {
            assert_eq!(parse(text), None, "{text}");
        }
    }

    #[test]
    fn dates_are_right() {
        for (moment, expected) in [
            (0, "1970-01-01 00:00:00"),
            (951_782_399, "2000-02-28 23:59:59"),
            (951_782_400, "2000-02-29 00:00:00"),
            (1_798_761_599, "2026-12-31 23:59:59"),
            (4_107_542_400, "2100-03-01 00:00:00"),
        ] {
            // The function shows local time.
            assert_eq!(time(moment - clock::offset(moment)), expected);
        }
    }

    #[test]
    fn nothing_from_outside_controls_the_terminal() {
        let evil = "\u{1b}[2J\r\n".to_string();
        let line = Line { client: Some(evil.clone()), name: Some(evil.clone()), ..Line::default() };
        let shown = show_line(&line);
        assert!(shown.trim_end_matches('\n').chars().all(|c| !c.is_control()), "{shown:?}");
        let updated = Updated { lists: vec![("a".into(), Outcome::Failed { error: evil })], applied: None };
        assert!(!show_updated(&updated).contains('\u{1b}'));
    }
}
