//! Pi-hole version 6: `pihole.toml` and the exported tables of `gravity.db`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::{Map, Value as Json, json};
use toml_edit::{DocumentMut, Item, TableLike};

use super::sqlite::{Cell, Database};
use super::{
    Imported, Plan, PlannedGroup, PlannedList, PlannedRule, flatten, is_secret, plain_server, shown, title_of,
};
use crate::Problem;
use crate::text::{name, pattern};

/// Largest `pihole.toml`. Its comments alone have 70 kB.
pub const MAX_SETTINGS: usize = 4 << 20;

/// The files of an export.
#[derive(Clone, Copy, Debug, Default)]
pub struct Export<'a> {
    /// `etc/pihole/pihole.toml`
    pub settings: Option<&'a str>,
    /// `etc/pihole/gravity.db`
    pub database: Option<&'a [u8]>,
    /// `etc/pihole/dhcp.leases`
    pub leases: Option<&'a str>,
}

/// Adds the content of an export to a configuration. With `fresh`, nobody uses that one yet.
pub fn import(export: Export, base: &str, fresh: bool) -> Result<Imported, Problem> {
    let wrong = |file: &str| {
        let file = file.to_string();
        move |what: String| Problem::new(file, what)
    };
    let mut plan = Plan::new();
    if let Some(database) = export.database {
        tables(&mut plan, database).map_err(|what| wrong("gravity.db")(what.into()))?;
    }
    if let Some(text) = export.settings {
        toml(&mut plan, text).map_err(wrong("pihole.toml"))?;
    }
    let leases = export.leases.map_or(0, |text| text.lines().filter(|line| !line.trim().is_empty()).count());
    if leases > 0 {
        let what = "take them over with: pacod-gate leases import <file>, before the DHCP server starts here";
        plan.leave(format!("{leases} DHCP leases"), what);
    }
    plan.carry_out(base, fresh)
}

fn tables(plan: &mut Plan, bytes: &[u8]) -> Result<(), &'static str> {
    let database = Database::open(bytes)?;
    // For each number: name, and whether it is switched on.
    let mut groups: BTreeMap<i64, (String, bool)> = BTreeMap::new();
    for [id, on, name] in database.rows("group", ["id", "enabled", "name"])? {
        groups.insert(id.number().ok_or("a group has no number")?, (name.text().into(), is_on(&on)));
    }
    let members = |table: &str, entry: &str| {
        let mut found: BTreeMap<i64, BTreeSet<i64>> = BTreeMap::new();
        for [entry, group] in database.rows(table, [entry, "group_id"])? {
            if let (Some(entry), Some(group)) = (entry.number(), group.number()) {
                found.entry(entry).or_default().insert(group);
            }
        }
        Ok::<_, &'static str>(found)
    };
    let used = |all: &BTreeMap<i64, BTreeSet<i64>>, id: i64| -> BTreeSet<i64> {
        let on = |group: &&i64| groups.get(group).is_some_and(|(_, on)| *on);
        all.get(&id).into_iter().flatten().filter(on).copied().collect()
    };
    for (_, (name, _)) in groups.iter().filter(|(_, (_, on))| !on) {
        plan.leave(format!("group {name}"), "it is switched off");
    }

    // A device there can be in several groups, here only in one. So each combination becomes a group.
    let mut combinations: Vec<BTreeSet<i64>> = vec![BTreeSet::from([0])];
    for (id, (name, on)) in &groups {
        if *id != 0 && *on {
            combinations.push(BTreeSet::from([*id]));
            plan.groups.push(PlannedGroup { name: name.clone(), ..PlannedGroup::default() });
        }
    }
    let member_of = members("client_by_group", "client_id")?;
    for [id, address] in database.rows("client", ["id", "ip"])? {
        let combination = used(&member_of, id.number().ok_or("a client has no number")?);
        let at = combinations.iter().position(|known| *known == combination).unwrap_or_else(|| {
            let names: Vec<&str> = combination.iter().map(|id| groups[id].0.as_str()).collect();
            let name = if names.is_empty() { "unfiltered".into() } else { names.join(" ") };
            combinations.push(combination);
            plan.groups.push(PlannedGroup { name, ..PlannedGroup::default() });
            combinations.len() - 1
        });
        let address = address.text();
        plan.groups[at].clients.push((client(address), address.into()));
    }
    if !groups.get(&0).is_some_and(|(_, on)| *on) {
        // Then nothing applies to devices without an entry.
        combinations[0].clear();
    }
    let planned = |groups: &BTreeSet<i64>| -> BTreeSet<usize> {
        let common = |(_, known): &(usize, &BTreeSet<i64>)| !known.is_disjoint(groups);
        combinations.iter().enumerate().filter(common).map(|(at, _)| at).collect()
    };
    let without = "it belongs to no group that is switched on";

    let member_of = members("adlist_by_group", "adlist_id")?;
    for [id, address, on, kind] in database.rows("adlist", ["id", "address", "enabled", "type"])? {
        let (id, url) = (id.number().ok_or("a list has no number")?, address.text());
        let groups = planned(&used(&member_of, id));
        if !is_on(&on) {
            plan.leave(format!("list {url}"), "it is switched off");
        } else if groups.is_empty() {
            plan.leave(format!("list {url}"), without);
        } else if !matches!(kind.number(), Some(0 | 1)) {
            plan.leave(format!("list {url}"), "its kind is unknown");
        } else {
            let allow = kind.number() == Some(1);
            plan.lists.push(PlannedList { title: title_of(url), url: url.into(), allow, groups });
        }
    }

    let member_of = members("domainlist_by_group", "domainlist_id")?;
    for [id, kind, text, on] in database.rows("domainlist", ["id", "type", "domain", "enabled"])? {
        let (id, text) = (id.number().ok_or("a rule has no number")?, text.text());
        let groups = planned(&used(&member_of, id));
        let Some(kind @ 0..=3) = kind.number() else {
            plan.leave(format!("rule {text}"), "its kind is unknown");
            continue;
        };
        if !is_on(&on) {
            plan.leave(format!("rule {text}"), "it is switched off");
            continue;
        }
        if groups.is_empty() {
            plan.leave(format!("rule {text}"), without);
            continue;
        }
        let allow = kind % 2 == 0;
        // The first two kinds are names, and no patterns, whatever they look like.
        let exact = || name(text).map(|_| (text.to_string(), Map::new())).map_err(String::from);
        let translated = if kind < 2 { exact() } else { expression(text, allow) };
        match translated {
            Ok((matches, more)) => {
                plan.rules.push(PlannedRule { source: text.into(), matches, allow, more, groups });
            }
            Err(why) => plan.leave(format!("rule {text}"), why),
        }
    }
    if plan.lists.iter().any(|list| list.allow) && plan.rules.iter().any(|rule| !rule.allow) {
        plan.different.push("a name on an allowing list stays blocked here if an own rule blocks it; in Pi-hole, the allowing list counts more than a regular expression that blocks".into());
    }
    Ok(())
}

/// `192.0.2.1#5335`, as Pi-hole writes the port.
fn split_port(text: &str) -> Option<String> {
    let (address, port) = text.split_once('#').map_or((text, None), |(address, port)| (address, Some(port)));
    plain_server(address, port)
}

fn is_on(cell: &Cell) -> bool {
    cell.number() != Some(0)
}

/// An address or network, a MAC address, `:interface`, or a host name.
fn client(text: &str) -> String {
    let text = text.trim();
    if text.parse::<crate::Network>().is_ok() {
        text.into()
    } else if crate::text::mac(text).is_some() {
        format!("mac:{}", text.to_ascii_lowercase())
    } else if let Some(interface) = text.strip_prefix(':') {
        format!("if:{interface}")
    } else {
        format!("host:{}", text.to_ascii_lowercase())
    }
}

/// A regular expression with the options that Pi-hole writes behind semicolons.
fn expression(text: &str, allow: bool) -> Result<(String, Map<String, Json>), String> {
    let mut parts = text.split(';');
    let expression = parts.next().unwrap_or_default();
    let mut more = Map::new();
    for option in parts {
        match option.split_once('=').unwrap_or((option, "")) {
            ("invert", "") => {
                more.insert("invert".into(), true.into());
            }
            ("querytype", types) if !types.starts_with('!') && !types.is_empty() => {
                more.insert("types".into(), types.split(',').map(|one| one.trim().to_ascii_uppercase()).collect());
            }
            ("reply", answer) if !allow => {
                let answer = match answer.to_ascii_uppercase().as_str() {
                    "NODATA" => "nodata".to_string(),
                    "NXDOMAIN" => "nxdomain".into(),
                    "REFUSED" => "refused".into(),
                    "NONE" => "drop".into(),
                    // An answer with only one address differs for the other type.
                    _ => return Err(format!("the option {option} has no counterpart")),
                };
                more.insert("answer".into(), answer.into());
            }
            _ => return Err(format!("the option {option} has no counterpart")),
        }
    }
    // The form for "this name and all below it" that the pages of Pi-hole make.
    if more.is_empty()
        && let Some(rest) = expression.strip_prefix("(\\.|^)").and_then(|rest| rest.strip_suffix('$'))
        && let plain = rest.replace("\\.", ".")
        && plain.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        && rest.matches('.').count() == rest.matches("\\.").count()
        && name(&plain).is_ok()
    {
        return Ok((format!("||{plain}^"), more));
    }
    Ok((format!("/{expression}/"), more))
}

fn toml(plan: &mut Plan, text: &str) -> Result<(), String> {
    if text.len() > MAX_SETTINGS {
        return Err("the file is too large".into());
    }
    let document: DocumentMut = text.parse().map_err(|error: toml_edit::TomlError| error.message().to_string())?;
    let values: Json = toml::from_str(text).map_err(|error| error.message().to_string())?;
    let mut settings = BTreeMap::new();
    flatten(&values, "", &mut settings);
    let mut changed = BTreeSet::new();
    marked(document.as_table(), "", &mut changed);
    let mut take = |key: &str| settings.remove(key).unwrap_or_default();
    let texts = |value: Json| -> Vec<String> {
        value.as_array().into_iter().flatten().filter_map(|one| Some(one.as_str()?.to_string())).collect()
    };

    for server in texts(take("dns.upstreams")) {
        let url = split_port(&server).map(|server| format!("udp://{server}"));
        plan.upstream.push((url, server));
    }
    let mut reverse = BTreeSet::new();
    for line in texts(take("dns.hosts")) {
        let line = line.split('#').next().unwrap_or_default();
        let mut words = line.split_whitespace();
        let address = words.next().unwrap_or_default().to_string();
        let kind = if address.contains(':') { "AAAA" } else { "A" };
        for name in words {
            // The first name is the one that a reverse lookup gives.
            if let Ok(address) = address.parse::<IpAddr>()
                && reverse.insert(address)
            {
                let entry = json!({"name": reverse_name(address), "type": "PTR", "data": name});
                plan.local.push(("record", entry, format!("reverse name of {address}")));
            }
            let entry = json!({"name": name, "type": kind, "data": address});
            plan.local.push(("record", entry, format!("local name {name} with {address}")));
        }
    }
    for line in texts(take("dns.cnameRecords")) {
        let mut names: Vec<&str> = line.split(',').map(str::trim).collect();
        // At the end, there can be a lifetime.
        let lifetime = names.last().and_then(|last| last.parse::<u32>().ok()).filter(|_| names.len() > 2);
        if lifetime.is_some() {
            names.pop();
        }
        let Some(target) = names.pop().filter(|_| !names.is_empty()) else {
            plan.leave(format!("alias {line}"), "it is not understood");
            continue;
        };
        for name in names {
            let mut entry = json!({"name": name, "type": "CNAME", "data": target});
            if let Some(lifetime) = lifetime {
                entry["ttl"] = lifetime.into();
            }
            plan.local.push(("record", entry, format!("alias {name} for {target}")));
        }
    }
    for line in texts(take("dns.revServers")) {
        let parts: Vec<&str> = line.split(',').map(str::trim).collect();
        let source = format!("server for local names {line}");
        match parts[..] {
            ["true", network, server, domain] if !domain.is_empty() => {
                let forward = split_port(server).unwrap_or_else(|| server.into());
                let entry = json!({"name": domain, "forward": forward, "reverse": [network]});
                plan.local.push(("zone", entry, source));
            }
            ["true", ..] => plan.leave(source, "a zone here needs a name"),
            _ => plan.leave(source, "it is switched off"),
        }
    }
    // Pi-hole never asks other servers for names in its own domain, unless one is entered for it.
    let domain = take("dns.domain.name").as_str().unwrap_or_default().to_ascii_lowercase();
    let known = plan.local.iter().any(|(table, entry, _)| *table == "zone" && entry["name"] == *domain);
    if take("dns.domain.local") == true && !domain.is_empty() && !known {
        plan.local.push(("zone", json!({"name": domain}), format!("own domain {domain}")));
    }
    let why = if settings.get("dhcp.active") == Some(&Json::Bool(true)) {
        "this setting is not taken over"
    } else {
        "the DHCP server of Pi-hole is switched off"
    };
    super::dhcp::dhcp(plan, &mut settings, &domain);
    let mut take = |key: &str| settings.remove(key).unwrap_or_default();
    local_differences(plan, &domain);
    match take("dns.blocking.mode").as_str() {
        None | Some("NULL") => {}
        Some(mode) => match mode {
            "NX" => answer(plan, "nxdomain"),
            "NODATA" => answer(plan, "nodata"),
            _ => plan.leave(
                format!("dns.blocking.mode = {mode}"),
                "blocked names get the address 0.0.0.0; see server.block_address and block_answer",
            ),
        },
    }
    if take("dns.blocking.active") == false {
        plan.different.push("blocking is switched off in Pi-hole; here it is on".into());
    }
    // What is left has no counterpart. Pi-hole marks what differs from its usual value.
    for (key, value) in settings {
        let own = key.starts_with("files.") || key == "webserver.port" || key == "webserver.tls.cert";
        if !changed.contains(&key) || own {
            continue;
        }
        if key.starts_with("webserver.api.") && is_secret(&key) {
            plan.leave(key, "logins are not taken over; make users with: pacod-gate user code <name>");
        } else if key.starts_with("dhcp.") {
            plan.leave(shown(&key, &value), why);
        } else {
            plan.leave(shown(&key, &value), "this setting is not taken over");
        }
    }
    Ok(())
}

/// `5.2.0.192.in-addr.arpa`
fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => {
            let [a, b, c, d] = address.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(address) => {
            let digits = address.octets().into_iter().rev().flat_map(|byte| [byte & 15, byte >> 4]);
            digits.map(|digit| format!("{digit:x}.")).collect::<String>() + "ip6.arpa"
        }
    }
}

/// What own names do here in another way.
fn local_differences(plan: &mut Plan, domain: &str) {
    let own = name(domain).ok();
    let mut kinds: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut names = Vec::new();
    for (table, entry, _) in plan.local.iter().filter(|(_, entry, _)| entry["type"] != "PTR") {
        let Some(name) = entry["name"].as_str().and_then(|text| name(text).ok()) else { continue };
        names.push(name);
        let kind = entry["type"].as_str().unwrap_or_default();
        if *table == "record" && kind != "CNAME" && !own.is_some_and(|own| name.is_within(&own)) {
            kinds.entry(name.to_string()).or_default().insert(kind.into());
        }
    }
    let one: Vec<String> = kinds.into_iter().filter(|(_, kinds)| kinds.len() == 1).map(|(name, _)| name).collect();
    if !one.is_empty() {
        plan.different.push(format!(
            "own names with only an IPv4 or only an IPv6 address ({}), and their aliases: here, there is no other address; in Pi-hole, one of the other kind comes from the upstream server",
            one.join(", ")
        ));
    }
    let covers = |rule: &PlannedRule| {
        rule.matches.starts_with('/')
            || pattern(&rule.matches)
                .is_ok_and(|(from, below)| names.iter().any(|name| *name == from || below && name.is_within(&from)))
    };
    if !names.is_empty() && plan.rules.iter().any(|rule| !rule.allow && covers(rule)) {
        let what = "own local names and local zones are never blocked here; in Pi-hole, a rule that blocks counts for them too";
        plan.different.push(what.into());
    }
}

/// The answer to blocked names, for all groups that come from the other program.
fn answer(plan: &mut Plan, answer: &str) {
    for group in &mut plan.groups {
        group.set.insert("block_answer".into(), answer.into());
    }
}

/// Settings behind which Pi-hole has written that they are changed.
fn marked(table: &dyn TableLike, prefix: &str, found: &mut BTreeSet<String>) {
    for (key, item) in table.iter() {
        let key = if prefix.is_empty() { key.to_string() } else { format!("{prefix}.{key}") };
        match item {
            Item::Value(value) => {
                if value.decor().suffix().and_then(|text| text.as_str()).is_some_and(|text| text.contains("CHANGED")) {
                    found.insert(key);
                }
            }
            Item::Table(table) => marked(table, &key, found),
            _ => {}
        }
    }
}
