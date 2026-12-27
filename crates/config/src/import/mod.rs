//! Import from Pi-hole and AdGuard Home: a configuration that contains what can be taken over, and a
//! report of everything else. Nothing is activated.
//!
//! A program works differently, so a wrong translation could open or block names for somebody without
//! anybody noticing. Therefore something is translated only if it means the same here. Everything that is
//! left, also what nobody has thought of, goes into the report.

pub mod adguard;
mod dhcp;
pub mod pihole;
pub mod sqlite;
pub mod yaml;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::{Map, Value as Json, json};

use crate::compile::is_label;
use crate::edit::{Change, MAX_CHANGES, edit, settings};
use crate::text::pattern;
use crate::{Config, Problem};

/// Most rules with regular expressions, as in the policy.
const MAX_REGEXES: usize = 1000;

/// What an import has found out.
#[derive(Debug, Default)]
pub struct Imported {
    /// The text of the new configuration.
    pub text: String,
    /// What was taken over, for example "12 rules".
    pub taken: Vec<String>,
    /// What was taken over but does not behave in the same way.
    pub different: Vec<String>,
    /// What was not taken over, and why.
    pub left: Vec<String>,
}

/// The address of a server for a zone, from the forms of the other programs.
fn plain_server(address: &str, port: Option<&str>) -> Option<String> {
    let address: IpAddr = address.trim_matches(['[', ']']).parse().ok()?;
    match port {
        None | Some("53") => Some(address.to_string()),
        Some(port) => {
            Some(std::net::SocketAddr::new(address, port.parse().ok().filter(|port| *port != 0)?).to_string())
        }
    }
}

/// Everything from the other program, in the words of this one. Groups are numbers; 0 is `default`.
struct Plan {
    groups: Vec<PlannedGroup>,
    lists: Vec<PlannedList>,
    rules: Vec<PlannedRule>,
    /// Entries of `zone`, `record`, `redirect` and `dhcp`, with their description.
    local: Vec<Local>,
    /// The groups for which redirections count, if not all.
    redirected: Option<BTreeSet<usize>>,
    /// `url`, and what the other program calls it.
    upstream: Vec<(Option<String>, String)>,
    different: Vec<String>,
    left: Vec<String>,
}

#[derive(Default)]
struct PlannedGroup {
    /// What it is called in the other program.
    name: String,
    /// With the text of the other program.
    clients: Vec<(String, String)>,
    /// Further settings.
    set: Map<String, Json>,
}

/// An entry of `zone`, `record`, `redirect` or `dhcp`, with its description.
type Local = (&'static str, Json, String);

struct PlannedList {
    /// From which a name is made.
    title: String,
    url: String,
    allow: bool,
    groups: BTreeSet<usize>,
}

struct PlannedRule {
    /// As in the other program.
    source: String,
    /// As in a rule.
    matches: String,
    allow: bool,
    /// `types`, `invert`, `answer`.
    more: Map<String, Json>,
    groups: BTreeSet<usize>,
}

impl Plan {
    fn new() -> Plan {
        let first = PlannedGroup { name: "default".into(), ..PlannedGroup::default() };
        Plan {
            groups: vec![first],
            lists: Vec::new(),
            rules: Vec::new(),
            local: Vec::new(),
            redirected: None,
            upstream: Vec::new(),
            different: Vec::new(),
            left: Vec::new(),
        }
    }

    fn leave(&mut self, what: impl std::fmt::Display, why: impl std::fmt::Display) {
        self.left.push(format!("{what}: {why}"));
    }

    /// Adds everything to a configuration. `fresh` says that nobody uses it yet, so that its servers can
    /// be replaced.
    fn carry_out(mut self, base: &str, fresh: bool) -> Result<Imported, Problem> {
        let known = settings(base)?;
        let mut target = Target { text: base.into(), waiting: Vec::new() };
        let mut taken = Vec::new();
        let mut count = |number: usize, one: &str, many: &str| {
            if number > 0 {
                taken.push(format!("{number} {}", if number == 1 { one } else { many }));
            }
        };

        let upstream = self.upstream(&known, fresh, &mut target)?;
        count(upstream, "upstream server", "upstream servers");

        // Lists first, because groups name them.
        let mut names = labels(&known, "list");
        let mut lists: Vec<Vec<String>> = vec![Vec::new(); self.groups.len()];
        let mut added = 0;
        for list in std::mem::take(&mut self.lists) {
            let entries = known["list"].as_array().into_iter().flatten();
            let action = if list.allow { "allow" } else { "block" };
            let mut same = entries.filter(|entry| entry["url"] == *list.url && entry["action"] == action);
            let name = match same.find_map(|entry| entry["name"].as_str()) {
                Some(name) => name.to_string(),
                None => {
                    let entry = json!({"name": label(&list.title, &names), "url": list.url, "action": action});
                    if let Err(problem) = fits("list", &entry) {
                        self.leave(format!("list {}", list.url), problem);
                        continue;
                    }
                    if names.len() >= 64 {
                        self.leave(format!("list {}", list.url), "at most 64 lists are possible");
                        continue;
                    }
                    let name = entry["name"].as_str().unwrap_or_default().to_string();
                    names.insert(name.clone());
                    target.add("list", entry)?;
                    added += 1;
                    name
                }
            };
            for group in list.groups {
                if !lists[group].contains(&name) {
                    lists[group].push(name.clone());
                }
            }
        }
        count(added, "list", "lists");

        let names = self.add_groups(&known, lists, &mut target)?;
        count(names.len() - 1, "group", "groups");
        // Groups that were there before get none of this.
        let every = names.len() == known["group"].as_array().map_or(0, Vec::len).max(1)
            || known["group"].as_array().is_none_or(|groups| groups.iter().all(|group| group["name"] == "default"));

        let rules = self.add_rules(&known, &names, every, &mut target)?;
        count(rules, "rule", "rules");
        let mut added = BTreeMap::new();
        let mut fitting = Vec::new();
        // For everybody, unless the other program leaves some devices out.
        let redirected = self.redirected.take().filter(|groups| !(every && groups.len() == names.len()));
        let redirected: Option<Vec<&String>> =
            redirected.map(|groups| groups.into_iter().map(|group| &names[group]).collect());
        self.follow();
        self.local_records(&known, redirected.is_some());
        for (table, mut entry, source) in std::mem::take(&mut self.local) {
            if let (true, Some(groups)) = (table == "redirect", &redirected) {
                entry["groups"] = json!(groups);
            }
            // Only one zone can have the names of devices.
            if table == "zone"
                && known["zone"].as_array().is_some_and(|all| all.iter().any(|zone| zone["dhcp"] == true))
            {
                entry.as_object_mut().map(|entry| entry.remove("dhcp"));
            }
            let key = match table {
                "redirect" => "match",
                "dhcp" => "interface",
                _ => "name",
            };
            let clash = |other: &Json| {
                other[key].as_str().zip(entry[key].as_str()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            };
            // A name can have several records, but only one zone and one redirection.
            if known[table].as_array().is_some_and(|all| all.contains(&entry)) {
                // The same is there already, for example from an import before.
            } else if table != "record" && known[table].as_array().is_some_and(|all| all.iter().any(clash)) {
                self.leave(source, "the configuration already contains something else for this name");
            } else if let Err(problem) = fits(table, &entry) {
                self.leave(source, problem);
            } else {
                fitting.push((table, entry, source));
            }
        }
        let (good, bad) = together(&known, fitting);
        for (source, problem) in bad {
            self.leave(source, problem);
        }
        for (table, entry, _) in good {
            target.add(table, entry)?;
            *added.entry(table).or_insert(0) += 1;
        }
        for (table, one, many) in [
            ("zone", "local zone", "local zones"),
            ("record", "record", "records"),
            ("redirect", "redirection", "redirections"),
            ("dhcp", "DHCP range", "DHCP ranges"),
        ] {
            count(added.get(table).copied().unwrap_or(0), one, many);
        }
        let text = target.finish()?;
        // Everything was checked by itself. This finds what does not fit together.
        check(&text)?;
        Ok(Imported { text, taken, different: self.different, left: self.left })
    }

    /// An alias can lead to another alias there. Here, the target of a redirection is looked up as it is,
    /// so it gets the last target.
    fn follow(&mut self) {
        let target = |entry: &Json| Some((canonical(entry["match"].as_str()?), entry["to"].as_str()?.to_string()));
        let all: BTreeMap<String, String> = self
            .local
            .iter()
            .filter(|(table, ..)| *table == "redirect")
            .filter_map(|(_, entry, _)| target(entry))
            .collect();
        let next = |name: &str| -> Option<&String> {
            let name = canonical(name);
            // `*.name` there does not count for the name itself.
            let below = name.match_indices('.').map(|(at, _)| format!("||{}", &name[at + 1..]));
            all.get(&name).or_else(|| below.into_iter().find_map(|name| all.get(&name)))
        };
        let (mut kept, mut left, mut one_kind) = (Vec::new(), Vec::new(), Vec::new());
        for (table, mut entry, source) in std::mem::take(&mut self.local) {
            let mut to = entry["to"].as_str().unwrap_or_default().to_string();
            let mut steps = 0;
            while table == "redirect"
                && steps <= 8
                && let Some(further) = next(&to)
                && !further.eq_ignore_ascii_case(&to)
            {
                to.clone_from(further);
                steps += 1;
            }
            if steps > 8 {
                left.push(format!("{source}: the aliases lead in a circle"));
                continue;
            }
            if steps > 0 {
                let addresses: Vec<IpAddr> = to.split(' ').filter_map(|one| one.parse().ok()).collect();
                if let [address] = addresses[..] {
                    one_kind.push(format!("{} with {address}", entry["match"].as_str().unwrap_or_default()));
                }
                entry["to"] = to.into();
            }
            kept.push((table, entry, source));
        }
        self.local = kept;
        self.left.extend(left);
        if !one_kind.is_empty() {
            self.different.push(format!(
                "aliases that lead to one address ({}): here, there is no other address; in the other program, one of the other kind (IPv4 or IPv6) comes from the upstream server",
                one_kind.join(", ")
            ));
        }
    }

    /// In a local zone, its own entries count and not redirections. So these become records.
    fn local_records(&mut self, known: &Json, limited: bool) {
        let chosen: Vec<_> = known["redirect"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|redirect| Some(pattern(redirect["match"].as_str()?).ok()?.0))
            .collect();
        for (table, entry, source) in std::mem::take(&mut self.local) {
            let new = crate::text::name(entry["name"].as_str().unwrap_or_default()).ok();
            let ends = |name: &_| match table {
                "zone" => new.as_ref().is_some_and(|zone| pacod_gate_wire::Name::is_within(name, zone)),
                "record" => new.as_ref() == Some(name),
                _ => false,
            };
            if chosen.iter().any(ends) {
                self.leave(source, "a redirection of the present configuration would no longer count");
            } else {
                self.local.push((table, entry, source));
            }
        }
        let planned = self.local.iter().filter(|(table, ..)| *table == "zone").map(|(_, entry, _)| entry);
        let zones: Vec<_> = planned
            .chain(known["zone"].as_array().into_iter().flatten())
            .filter_map(|zone| crate::text::name(zone["name"].as_str()?).ok())
            .collect();
        for (table, entry, source) in std::mem::take(&mut self.local) {
            let from = pattern(entry["match"].as_str().unwrap_or_default()).ok().filter(|_| table == "redirect");
            let Some((_, below)) = from.filter(|(from, _)| zones.iter().any(|zone| from.is_within(zone))) else {
                self.local.push((table, entry, source));
                continue;
            };
            if below {
                self.leave(source, "in a local zone, each name needs a [[record]] of its own");
                continue;
            }
            for data in entry["to"].as_str().unwrap_or_default().split(' ') {
                let kind = match data.parse::<IpAddr>() {
                    Ok(IpAddr::V4(_)) => "A",
                    Ok(IpAddr::V6(_)) => "AAAA",
                    Err(_) => "CNAME",
                };
                self.local.push((
                    "record",
                    json!({"name": entry["match"], "type": kind, "data": data}),
                    source.clone(),
                ));
            }
            if limited {
                self.different
                    .push(format!("{source}: here, it counts for all devices, because it is in a local zone"));
            }
        }
    }

    /// Uses the servers of the other program, if there are none that somebody has chosen here.
    fn upstream(&mut self, known: &Json, fresh: bool, target: &mut Target) -> Result<usize, Problem> {
        let servers = std::mem::take(&mut self.upstream);
        let mut usable = Vec::new();
        for (url, source) in &servers {
            match url.as_ref().map(|url| (url, fits("upstream", &json!({"url": url})))) {
                Some((url, Ok(()))) if fresh => usable.push(url),
                Some((_, Ok(()))) => self.leave(
                    format!("upstream server {source}"),
                    "the servers of the present configuration stay; change [[upstream]] if you want this one",
                ),
                Some((_, Err(problem))) => self.leave(format!("upstream server {source}"), problem),
                None => self.leave(
                    format!("upstream server {source}"),
                    "it needs an [[upstream]] with the address and the name in its certificate",
                ),
            }
        }
        let secret = |url: &&&String| !url.starts_with("udp://");
        let encrypted = usable.iter().filter(secret).count();
        if encrypted > 0 && encrypted < usable.len() {
            // Never a silent fallback to queries that everybody can read.
            for url in usable.iter().filter(|url| !secret(url)) {
                self.left
                    .push(format!("upstream server {url}: without encryption, it cannot stand beside encrypted ones"));
            }
            usable.retain(|url| secret(&url));
        }
        if usable.is_empty() {
            return Ok(0);
        }
        for url in &usable {
            target.add("upstream", json!({"url": url}))?;
        }
        // The new ones are behind the old ones.
        for _ in known["upstream"].as_array().into_iter().flatten() {
            target.change(Change::Remove { table: "upstream".into(), at: 0 })?;
        }
        Ok(usable.len())
    }

    /// Returns the names here, in the same order.
    fn add_groups(
        &mut self,
        known: &Json,
        lists: Vec<Vec<String>>,
        target: &mut Target,
    ) -> Result<Vec<String>, Problem> {
        let mut used = labels(known, "group");
        used.insert("default".into());
        let mut names: Vec<String> = Vec::new();
        let there = known["group"].as_array().cloned().unwrap_or_default();
        let mut clients: BTreeSet<String> = there
            .iter()
            .flat_map(|group| group["clients"].as_array().into_iter().flatten())
            .filter_map(|client| Some(client.as_str()?.to_ascii_lowercase()))
            .collect();
        for (group, lists) in std::mem::take(&mut self.groups).into_iter().zip(lists) {
            let mut own = Vec::new();
            for (client, source) in group.clients {
                if let Err(problem) = fits("group", &json!({"name": "x", "clients": [client]})) {
                    self.leave(format!("device {source}"), problem);
                } else if !clients.insert(client.to_ascii_lowercase()) {
                    self.leave(format!("device {source}"), "it is already in a group");
                } else {
                    own.push(client);
                }
            }
            let mut set = group.set;
            if names.is_empty() {
                // The default group may be there already, with settings that somebody has chosen.
                names.push("default".into());
                let at = there.iter().position(|group| group["name"] == "default");
                let old = at.map_or(&Json::Null, |at| &there[at]);
                for (key, new) in [("lists", lists), ("clients", own)] {
                    let mut all: Vec<Json> = old[key].as_array().cloned().unwrap_or_default();
                    let new: Vec<Json> = new.into_iter().map(Json::from).filter(|one| !all.contains(one)).collect();
                    if !new.is_empty() {
                        all.extend(new);
                        set.insert(key.into(), all.into());
                    }
                }
                set.retain(|key, value| {
                    let keeps = matches!(&**key, "lists" | "clients") || old[key].is_null();
                    if !keeps && old[key] != *value {
                        self.left.push(format!(
                            "{key} = {value} for the group default: it has another value here, which stays"
                        ));
                    }
                    keeps
                });
                if set.is_empty() {
                    continue;
                }
                match at {
                    Some(at) => target.change(Change::Change { table: "group".into(), at, set })?,
                    None => {
                        set.insert("name".into(), "default".into());
                        target.add("group", set.into())?;
                    }
                }
                continue;
            }
            let name = label(&group.name, &used);
            used.insert(name.clone());
            set.insert("name".into(), name.clone().into());
            set.insert("lists".into(), lists.into());
            set.insert("clients".into(), own.into());
            target.add("group", set.into())?;
            names.push(name);
        }
        Ok(names)
    }

    /// Own rules. In both programs, a rule that allows counts more than one that blocks, as here. But
    /// here nobody may say both about the same name for the same group.
    fn add_rules(
        &mut self,
        known: &Json,
        names: &[String],
        every: bool,
        target: &mut Target,
    ) -> Result<usize, Problem> {
        let mut rules = std::mem::take(&mut self.rules);
        rules.sort_by_key(|rule| !rule.allow);
        // What is said about a name already: for each group, whether it is allowed.
        let mut said: BTreeMap<(String, String), bool> = BTreeMap::new();
        let mut regexes = 0;
        for rule in known["rule"].as_array().into_iter().flatten() {
            let matches = rule["match"].as_str().unwrap_or_default();
            regexes += usize::from(matches.starts_with('/'));
            let groups = rule["groups"].as_array().map(|all| all.iter().filter_map(Json::as_str).collect::<Vec<_>>());
            for name in groups.unwrap_or_else(|| names.iter().map(String::as_str).collect()) {
                said.insert((canonical(matches), name.into()), rule["action"] == "allow");
            }
        }
        let mut added = 0;
        for rule in rules {
            let source = format!("rule {}", rule.source);
            let mut entry = Map::new();
            entry.insert("match".into(), rule.matches.clone().into());
            entry.insert("action".into(), if rule.allow { "allow" } else { "block" }.into());
            entry.extend(rule.more);
            if let Err(problem) = fits("rule", &entry.clone().into()) {
                self.leave(source, problem);
                continue;
            }
            let is_regex = rule.matches.starts_with('/');
            if is_regex && regexes >= MAX_REGEXES {
                self.leave(source, "there are too many regular expressions");
                continue;
            }
            let key = canonical(&rule.matches);
            let (mut wanted, mut opposite) = (Vec::new(), false);
            for group in &rule.groups {
                let name = &names[*group];
                match said.get(&(key.clone(), name.clone())) {
                    // Regular expressions are not compared by the compiler, and several answers can differ.
                    _ if is_regex => wanted.push(name.clone()),
                    None => wanted.push(name.clone()),
                    Some(allowed) => opposite |= *allowed != rule.allow,
                }
            }
            if opposite {
                self.leave(&source, "another rule for the same name says the opposite and counts more");
            }
            if wanted.is_empty() {
                continue;
            }
            for name in &wanted {
                said.insert((key.clone(), name.clone()), rule.allow);
            }
            if !(every && wanted.len() == names.len()) {
                entry.insert("groups".into(), wanted.into());
            }
            regexes += usize::from(is_regex);
            target.add("rule", entry.into())?;
            added += 1;
        }
        Ok(added)
    }
}

/// The text that is being changed, in portions.
struct Target {
    text: String,
    waiting: Vec<Change>,
}

impl Target {
    fn add(&mut self, table: &str, entry: Json) -> Result<(), Problem> {
        let Json::Object(entry) = entry else { return Ok(()) };
        self.change(Change::Add { table: table.into(), entry })
    }

    fn change(&mut self, change: Change) -> Result<(), Problem> {
        self.waiting.push(change);
        if self.waiting.len() == MAX_CHANGES { self.flush() } else { Ok(()) }
    }

    fn flush(&mut self) -> Result<(), Problem> {
        self.text = edit(&self.text, &self.waiting)?;
        self.waiting.clear();
        Ok(())
    }

    fn finish(mut self) -> Result<String, Problem> {
        self.flush()?;
        Ok(self.text)
    }
}

/// Whether an entry is possible, by itself, in the smallest configuration.
fn fits(table: &str, entry: &Json) -> Result<(), String> {
    let Json::Object(entry) = entry else { return Err("it is no entry".into()) };
    let base = if table == "upstream" { "" } else { "[[upstream]]\nurl = \"udp://192.0.2.1\"\n" };
    let mut entry = entry.clone();
    // Checked where it is known which groups there are.
    entry.remove("groups");
    if table == "group" && entry.contains_key("block_answer") {
        entry.remove("block_answer");
    }
    let text = edit(base, &[Change::Add { table: table.into(), entry }]);
    text.and_then(|text| check(&text)).map_err(|problem| problem.what)
}

/// The whole check of a text, except for the content of lists.
fn check(text: &str) -> Result<(), Problem> {
    let config = Config::parse(text)?;
    config.settings()?;
    config.compiler()?.check().map_err(|error| config.explain(&error))
}

/// Which of these entries are possible together with those that are there.
fn together(known: &Json, entries: Vec<Local>) -> (Vec<Local>, Vec<(String, String)>) {
    let mut start = Target { text: "[[upstream]]\nurl = \"udp://192.0.2.1\"\n".into(), waiting: Vec::new() };
    let without_groups = |entry: &Json| {
        let mut entry = entry.clone();
        entry.as_object_mut().map(|entry| entry.remove("groups"));
        entry
    };
    for table in ["zone", "record", "redirect", "dhcp"] {
        for entry in known[table].as_array().into_iter().flatten() {
            let _ = start.add(table, without_groups(entry));
        }
    }
    let Ok(mut text) = start.finish() else { return (Vec::new(), Vec::new()) };
    let with = |text: &str, some: &[Local]| {
        let mut target = Target { text: text.into(), waiting: Vec::new() };
        some.iter().try_for_each(|(table, entry, _)| target.add(table, without_groups(entry)))?;
        let text = target.finish()?;
        check(&text).map(|()| text)
    };
    if with(&text, &entries).is_ok() {
        return (entries, Vec::new());
    }
    // Something does not fit. One after another shows what.
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    for entry in entries {
        match with(&text, std::slice::from_ref(&entry)) {
            Ok(new) => {
                text = new;
                good.push(entry);
            }
            Err(problem) => bad.push((entry.2, problem.what)),
        }
    }
    (good, bad)
}

fn canonical(matches: &str) -> String {
    match pattern(matches) {
        Ok((name, below)) => format!("{}{name}", if below { "||" } else { "" }).to_ascii_lowercase(),
        Err(_) => matches.into(),
    }
}

fn labels(known: &Json, table: &str) -> BTreeSet<String> {
    let entries = known[table].as_array().into_iter().flatten();
    entries.filter_map(|entry| Some(entry["name"].as_str()?.to_string())).collect()
}

/// A name with the permitted characters that is not used yet.
fn label(title: &str, used: &BTreeSet<String>) -> String {
    let mut name = String::new();
    for c in title.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() || c == '_' {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
        if name.len() == 34 {
            break;
        }
    }
    let name = name.trim_end_matches('-');
    let name = if name.is_empty() { "imported" } else { name };
    let numbered = (2..).map(|number| format!("{name}-{number}"));
    let found = std::iter::once(name.to_string()).chain(numbered).find(|name| !used.contains(name));
    found.filter(|name| is_label(name)).unwrap_or_else(|| name.into())
}

/// Something readable from the address of a list, for its name.
fn title_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let last = rest.split(['?', '#']).next().unwrap_or_default().rsplit('/').find(|part| !part.is_empty());
    let last = last.filter(|last| *last != host).unwrap_or_default();
    let last = last.rsplit_once('.').map_or(last, |(before, _)| before);
    let host = host.trim_start_matches("www.");
    if last.is_empty() { host.into() } else { format!("{host}-{last}") }
}

/// Whether a setting contains something that nobody else should read.
fn is_secret(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["pass", "pwhash", "secret", "token", "private_key", "certificate_chain", "users"]
        .iter()
        .any(|word| key.contains(word))
}

/// A setting for the report: with its value only if that is short and no secret.
fn shown(key: &str, value: &Json) -> String {
    let text = value.to_string();
    if is_secret(key) || text.contains("$2") {
        return key.into();
    }
    if text.chars().count() > 100 { format!("{key} (with a long value)") } else { format!("{key} = {text}") }
}

/// All settings with their full names. Lists count as one value.
fn flatten(value: &Json, prefix: &str, into: &mut BTreeMap<String, Json>) {
    match value {
        Json::Object(map) if !map.is_empty() => {
            for (key, value) in map {
                let key = if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
                flatten(value, &key, into);
            }
        }
        _ => {
            into.insert(prefix.into(), value.clone());
        }
    }
}

#[cfg(test)]
mod tests;
