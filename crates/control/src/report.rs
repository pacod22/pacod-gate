//! A report for somebody who helps to find a problem. It is never sent anywhere by itself.
//!
//! It is built only from numbers and from words that stand in this program. A text from elsewhere is never
//! copied and never cleaned: it is compared with the words known here, and otherwise shown as `…`. So a new
//! setting or a new message cannot leak by accident.

use std::fmt::Write;
use std::net::SocketAddr;

use pacod_gate_config::{query_type, type_name};
use pacod_gate_qlog::Status as Outcome;
use serde_json::Value;

use crate::alert::Condition;
use crate::login::Role;
use crate::service::{Present, Service};

const INTRODUCTION: &str = "\
pacod-gate debug report
Without passwords, keys, names, addresses and queries: … stands for each text that was left out.
Read it before you give it to somebody.
";
/// Something that is not shown.
const HIDDEN: &str = "…";
/// Most entries that are shown of tables like `[[rule]]`.
const MOST: usize = 20;
/// Settings with a choice of fixed words, and these words. Not every word fits every setting, but none of
/// them says anything about anybody.
const CHOICES: [&str; 11] = [
    "plain",
    "action",
    "alert",
    "answer",
    "block_answer",
    "default",
    "hidden",
    "level",
    "second_factor",
    "youtube",
    "lists",
];
const WORDS: [&str; 23] = [
    "redirect",
    "address",
    "address-v4",
    "allow",
    "anonymous",
    "block",
    "counters",
    "drop",
    "error",
    "full",
    "moderate",
    "no-clients",
    "no-domains",
    "nodata",
    "notice",
    "null",
    "nxdomain",
    "off",
    "public",
    "refused",
    "strict",
    "trust-provider",
    "warning",
];
/// Settings with addresses of this machine, whose ports matter.
const OWN: [&str; 5] = ["server.listen", "server.api", "encrypted.tls", "encrypted.https", "encrypted.quic"];
/// How servers are reached.
const SCHEMES: [&str; 6] = ["udp", "tcp", "tls", "https", "quic", "http"];
/// What a message can be about, if that is a word of this program.
const SUBJECTS: [&str; 7] = [
    "server.listen",
    "server.workers",
    "server.cache_mb",
    "encrypted",
    "protection of files (Landlock)",
    "part of the protection of files (the Landlock version of this kernel is old)",
    "protection of system calls (seccomp)",
];
/// How the problems of upstream servers begin. What follows can come from the server.
const PROBLEMS: [&str; 4] =
    ["no connection", "no safe connection", "the connection is lost again and again", "no answer in time"];

/// A text of the configuration, as far as it says nothing about anybody. `place` is without numbers.
fn text(place: &str, value: &str) -> String {
    let setting = place.rsplit('.').next().unwrap_or(place);
    let known = match setting {
        // The names of lists have the same setting in a group. The time was checked with the rest.
        "lists" if place != "updates.lists" => None,
        "lists" if value != "off" => Some("at a planned time".to_string()),
        // A number with a unit, checked with the rest.
        "lease" if place == "dhcp.lease" => Some(value.to_string()),
        "type" | "types" => query_type(value).map(type_name),
        "url" | "forward" => {
            let scheme = value.split_once("://").map(|(scheme, _)| scheme);
            SCHEMES.into_iter().find(|known| Some(*known) == scheme).map(|scheme| format!("{scheme}://{HIDDEN}"))
        }
        _ if OWN.contains(&place) => value.parse::<SocketAddr>().ok().map(|address| {
            let which = match address.ip() {
                ip if ip.is_unspecified() => "all addresses",
                ip if ip.is_loopback() => "loopback",
                _ => HIDDEN,
            };
            format!("{which} port {}", address.port())
        }),
        _ if CHOICES.contains(&setting) => WORDS.into_iter().find(|word| *word == value).map(String::from),
        _ => None,
    };
    known.unwrap_or_else(|| HIDDEN.into())
}

/// One line for each setting. The names of settings are those of this program: it accepts no others.
/// `shown` is the place with the numbers of entries, `place` without them.
fn show(out: &mut String, shown: &str, place: &str, value: &Value) {
    // Writing into a text cannot fail.
    let _ = match value {
        Value::Object(entries) => {
            for (name, value) in entries {
                let inner = |outer: &str| if outer.is_empty() { name.clone() } else { format!("{outer}.{name}") };
                show(out, &inner(shown), &inner(place), value);
            }
            Ok(())
        }
        Value::Array(entries) if entries.iter().any(Value::is_object) => {
            for (number, value) in (1..=MOST).zip(entries) {
                show(out, &format!("{shown} {number}"), place, value);
            }
            match entries.len().saturating_sub(MOST) {
                0 => Ok(()),
                more => writeln!(out, "{shown}: {more} more entries"),
            }
        }
        Value::Array(entries) => {
            let texts = entries.iter().filter_map(Value::as_str).map(|value| text(place, value));
            let texts: Vec<String> = texts.filter(|text| text != HIDDEN).take(MOST).collect();
            let texts = if texts.is_empty() { texts.concat() } else { format!(": {}", texts.join(", ")) };
            writeln!(out, "{shown} = {} entries{texts}", entries.len())
        }
        Value::String(value) => writeln!(out, "{shown} = {}", text(place, value)),
        Value::Bool(value) => writeln!(out, "{shown} = {value}"),
        Value::Number(value) => writeln!(out, "{shown} = {value}"),
        Value::Null => Ok(()),
    };
}

/// One of these texts, or none of them.
fn known<'a>(all: &[&'a str], text: &str) -> &'a str {
    all.iter().find(|known| **known == text).copied().unwrap_or(HIDDEN)
}

fn problem(text: &str) -> &'static str {
    let found = PROBLEMS
        .into_iter()
        .find(|known| text.strip_prefix(known).is_some_and(|rest| rest.is_empty() || rest.starts_with(':')));
    found.unwrap_or("another problem")
}

impl Service {
    /// The whole report. What cannot be read is missing, and the report says so without the reason, which
    /// could quote something.
    pub(crate) fn report(&self) -> String {
        let now = self.present();
        let mut out = INTRODUCTION.to_string();
        // Writing into a text cannot fail.
        let _ = machine(&mut out, &now);
        let _ = processes(&mut out, &now);
        let _ = self.stored(&mut out, &now);
        out
    }

    fn stored(&self, out: &mut String, now: &Present) -> std::fmt::Result {
        out.write_str("\n[lists]\n")?;
        let lists = now.config.iter().flatten().flat_map(|config| &config.list);
        for (number, list) in (1..=MOST).zip(lists) {
            match self.store().copy(&list.name) {
                Some(copy) => {
                    let days = (crate::update::now() - copy.loaded).div_euclid(86_400);
                    let (names, ignored) = (copy.names, copy.ignored);
                    writeln!(out, "list {number}: {names} names, {ignored} lines not understood, {days} days old")?;
                }
                None => writeln!(out, "list {number}: not loaded")?,
            }
        }
        writeln!(out, "failed updates since the last success = {}", now.updates.failures)?;

        out.write_str("\n[users]\n")?;
        match self.logins().map(|logins| logins.accounts()) {
            Ok(users) => {
                for role in [Role::Viewer, Role::Operator, Role::Administrator] {
                    let count = users.iter().filter(|user| user.role == role).count();
                    writeln!(out, "{} = {count}", role.word())?;
                }
            }
            Err(_) => out.write_str("cannot be read\n")?,
        }

        out.write_str("\n[configuration]\n")?;
        if now.config.is_some() {
            let settings = self.store().text().ok().and_then(|text| pacod_gate_config::settings(&text).ok());
            match settings {
                Some(settings) => show(out, "", "", &settings),
                None => out.write_str("cannot be read\n")?,
            }
        }
        Ok(())
    }
}

fn machine(out: &mut String, now: &Present) -> std::fmt::Result {
    let host = &now.host;
    writeln!(out, "\n[machine]\nprogram = {}", env!("CARGO_PKG_VERSION"))?;
    writeln!(out, "system = {} {}\ncores = {}", std::env::consts::OS, std::env::consts::ARCH, host.cores)?;
    if let Some([one, five, fifteen]) = host.load {
        writeln!(out, "load in hundredths = {one} {five} {fifteen}")?;
    }
    for (what, value) in [("memory", host.memory), ("disk", host.disk)] {
        if let Some((all, free)) = value {
            writeln!(out, "{what} = {} of {} MB free", free >> 20, all >> 20)?;
        }
    }
    if let Some(degrees) = host.temperature {
        writeln!(out, "temperature = {degrees}")?;
    }
    if let Some(uptime) = host.uptime {
        writeln!(out, "uptime = {uptime} s")?;
    }
    Ok(())
}

fn processes(out: &mut String, now: &Present) -> std::fmt::Result {
    let version = now.version.as_ref().ok().copied().flatten().unwrap_or(0);
    writeln!(out, "\n[processes]\ncontrol is running = {}\ndns is running = {}", now.control, now.dns.is_some())?;
    writeln!(out, "active version = {version}")?;
    if let Some(dns) = &now.dns {
        writeln!(out, "version of dns = {}\nuptime of dns = {} s\nnames = {}", dns.version, dns.uptime, dns.names)?;
        for status in Outcome::ALL {
            let count = dns.queries.get(status.word()).copied().unwrap_or(0);
            writeln!(out, "queries {} = {count}", status.word())?;
        }
        writeln!(out, "missing in the log = {}\nlog cannot be written = {}", dns.skipped, dns.failing)?;
        writeln!(out, "dnssec = {}, refused = {}, unproven = {}", dns.dnssec, dns.bogus, dns.unproven)?;
        writeln!(out, "paused groups = {}", dns.paused.len())?;
        for (number, server) in (1..=MOST).zip(&dns.upstream) {
            write!(out, "upstream {number}: works = {}", server.works)?;
            if let Some(text) = &server.problem {
                write!(out, ", {} s ago: {}", server.since.unwrap_or(0), problem(text))?;
            }
            out.push('\n');
        }
    }
    writeln!(out, "dhcp is running = {}", now.dhcp.is_some())?;
    if let Some(dhcp) = &now.dhcp {
        writeln!(out, "version of dhcp = {}\nuptime of dhcp = {} s", dhcp.version, dhcp.uptime)?;
        for (number, range) in (1..=MOST).zip(&dhcp.ranges) {
            let (leased, size, works) = (range.leased, range.size, range.problem.is_none());
            writeln!(out, "dhcp {number}: works = {works}, {leased} of {size} addresses in use")?;
            let (waits, others) = (range.waits, range.others.len());
            writeln!(out, "dhcp {number}: waits = {waits}, other servers = {others}")?;
            if let Some(told) = &range.ipv6 {
                let (works, networks) = (told.problem.is_none(), told.prefixes.len());
                writeln!(out, "dhcp {number}: works over IPv6 = {works}, {networks} networks")?;
            }
        }
    }
    writeln!(out, "gateway is running = {}", now.gateway.is_some())?;
    if let Some(gateway) = &now.gateway {
        writeln!(out, "version of gateway = {}\nuptime of gateway = {} s", gateway.version, gateway.uptime)?;
        let (works, uncovered) = (gateway.problem.is_none(), gateway.uncovered.len());
        writeln!(out, "gateway: certificate works = {works}, {} hosts, {uncovered} without", gateway.hosts)?;
        for (what, count) in &gateway.requests {
            writeln!(out, "gateway: {what} = {count}")?;
        }
        writeln!(out, "gateway: servers without a revocation list = {}", gateway.unasked)?;
        writeln!(out, "gateway: hosts whose certificate was refused = {}", gateway.refused.len())?;
    }
    let failing = now.receivers.iter().filter(|receiver| receiver.problem.is_some()).count();
    writeln!(out, "receivers with a problem = {failing} of {}", now.receivers.len())?;
    out.write_str("\n[messages]\n")?;
    for Condition { kind, level, subject, .. } in &now.conditions {
        let about = match *kind {
            "restart" | "dns-unprotected" | "dhcp-unprotected" | "gateway-unprotected" | "control-unprotected" => {
                format!(": {}", known(&SUBJECTS, subject))
            }
            _ => String::new(),
        };
        writeln!(out, "{} {kind}{about}", level.word())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_words_of_this_program_are_shown() {
        for (place, value, shown) in [
            ("rule.action", "block", "block"),
            ("rule.answer", "192.0.2.1", "…"),
            ("bypass.plain", "redirect", "redirect"),
            // The same word where somebody has chosen it.
            ("group.name", "block", "…"),
            ("group.lists", "off", "…"),
            ("group.youtube", "anna", "…"),
            ("oidc.second_factor", "anna", "…"),
            ("updates.lists", "off", "off"),
            ("updates.lists", "Sun 03:00", "at a planned time"),
            ("rule.types", "aaaa", "…"),
            ("rule.types", "AAAA", "AAAA"),
            ("server.listen", "0.0.0.0:53", "all addresses port 53"),
            ("server.api", "[::1]:443", "loopback port 443"),
            ("server.listen", "192.168.1.5:53", "… port 53"),
            ("server.clients", "0.0.0.0:53", "…"),
            ("list.url", "https://user:secret@lists.example/x?token=1", "https://…"),
            ("list.url", "secret://x", "…"),
            ("a.new.setting", "anything", "…"),
        ] {
            assert_eq!(text(place, value), shown, "{place} {value}");
        }
        assert_eq!(problem("no connection: anna refused"), "no connection");
        assert_eq!(problem("no connections for anna"), "another problem");
        assert_eq!(problem("anna"), "another problem");
        assert_eq!(known(&SUBJECTS, "anna"), "…");
    }

    #[test]
    fn a_long_configuration_makes_a_short_report() {
        let rule = serde_json::json!({ "match": "anna", "action": "block" });
        let mut out = String::new();
        show(&mut out, "", "", &serde_json::json!({ "rule": vec![rule; 5000], "server": { "rate": 5 } }));
        assert_eq!(out.lines().count(), 2 * MOST + 2);
        assert!(out.contains("rule 1.action = block\n") && out.contains("rule 1.match = …\n"), "{out}");
        assert!(out.contains("rule: 4980 more entries\n") && out.contains("server.rate = 5\n"), "{out}");
    }
}
