//! AdGuard Home: `AdGuardHome.yaml`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use serde_json::{Map, Value as Json, json};

use super::{
    Imported, Plan, PlannedGroup, PlannedList, PlannedRule, flatten, is_secret, plain_server, shown, title_of, yaml,
};
use crate::Problem;
use crate::text::name;

/// Settings with the value of a new installation; `*` for those that mean nothing to anybody else.
const USUAL: &str = include_str!("adguard.txt");

/// Adds the content of the file to a configuration. With `fresh`, nobody uses that one yet.
pub fn import(text: &str, base: &str, fresh: bool) -> Result<Imported, Problem> {
    let wrong = |what: String| Problem::new("AdGuardHome.yaml", what);
    let mut file = yaml::parse(text).map_err(wrong)?;
    if !file["schema_version"].is_number() || !file["dns"].is_object() {
        return Err(wrong("this is no configuration of AdGuard Home".into()));
    }
    let mut plan = Plan::new();
    let mut take = |place: &str| -> Json {
        let (table, key) = place.split_once('.').unwrap_or(("", place));
        let table = if table.is_empty() { Some(&mut file) } else { file.get_mut(table) };
        table.and_then(Json::as_object_mut).and_then(|table| table.remove(key)).unwrap_or_default()
    };

    if take("filtering.protection_enabled") == false {
        plan.different.push("protection is switched off in AdGuard Home; here, everything counts".into());
    }
    let filters = take("filtering.filtering_enabled") != false;
    if !filters {
        plan.different.push("lists and rules are switched off in AdGuard Home; here, they count".into());
    }
    let search = take("filtering.safe_search");
    safe_search(&mut plan, 0, &search, "filtering.safe_search");
    clients(&mut plan, take("clients.persistent"));

    // Everybody except those for whom somebody has switched filtering off.
    let filtered: BTreeSet<usize> =
        plan.groups.iter().enumerate().filter(|(_, group)| !group.set.contains_key(OPEN)).map(|(at, _)| at).collect();
    for group in &mut plan.groups {
        group.set.remove(OPEN);
    }
    for (table, allow) in [("filters", false), ("whitelist_filters", true)] {
        for list in items(take(table)) {
            let url = text_of(&list["url"]);
            if list["enabled"] == true {
                let title = Some(text_of(&list["name"])).filter(|name| !name.is_empty());
                let title = title.unwrap_or_else(|| title_of(&url));
                plan.lists.push(PlannedList { title, url, allow, groups: filtered.clone() });
            } else {
                plan.leave(format!("list {url}"), "it is switched off");
            }
        }
    }
    let mut addresses: Vec<String> = Vec::new();
    for line in items(take("user_rules")) {
        let line = text_of(&line);
        match rule(&line) {
            Ok(None) => {}
            Ok(Some(Line::Rule { matches, allow, important })) => {
                if important && !allow {
                    plan.different.push(format!("rule {line}: here, a rule or list that allows counts more"));
                }
                let (more, groups) = (Map::new(), filtered.clone());
                plan.rules.push(PlannedRule { source: line, matches, allow, more, groups });
            }
            Ok(Some(Line::Address { names, address })) => {
                for one in names {
                    if let Err(why) = name(&one) {
                        plan.leave(format!("rule {line}"), why);
                        continue;
                    }
                    plan.local.push(("redirect", json!({"match": one, "to": address}), format!("rule {line}")));
                    addresses.push(one);
                }
            }
            Err(why) => plan.leave(format!("rule {line}"), why),
        }
    }
    if plan.lists.iter().any(|list| list.allow) && plan.rules.iter().any(|rule| !rule.allow) {
        plan.different.push("a name on an allowing list stays blocked here if an own rule blocks it".into());
    }
    if !addresses.is_empty() {
        plan.different.push(format!(
            "rules with an address ({}): here, there is no other address; in AdGuard Home, the other kind (IPv4 or IPv6) is 0.0.0.0 or ::",
            addresses.join(", ")
        ));
    }
    plan.redirected = Some(filtered);
    rewrites(&mut plan, take("filtering.rewrites"), take("filtering.rewrites_enabled") != false);
    upstream(&mut plan, take("dns.upstream_dns"));
    // Here, signatures are checked unless somebody has switched that off.
    take("dns.enable_dnssec");
    // Only for finding the servers above by name.
    take("dns.bootstrap_dns");

    let (v4, v6) = (take("filtering.blocking_ipv4"), take("filtering.blocking_ipv6"));
    match text_of(&take("filtering.blocking_mode")).as_str() {
        "" | "default" | "null_ip" => {}
        "nxdomain" => {
            for group in &mut plan.groups {
                group.set.insert("block_answer".into(), "nxdomain".into());
            }
        }
        "custom_ip" => plan.leave(
            format!("filtering.blocking_mode = custom_ip with {} and {}", text_of(&v4), text_of(&v6)),
            "blocked names get the address 0.0.0.0; see server.block_address and block_answer",
        ),
        mode => plan.leave(
            format!("filtering.blocking_mode = {mode}"),
            "blocked names get the address 0.0.0.0; see block_answer",
        ),
    }

    // Everything else has no counterpart. What differs from a new installation, somebody has chosen.
    let usual: BTreeMap<&str, &str> = USUAL.lines().filter_map(|line| line.split_once(' ')).collect();
    let mut settings = BTreeMap::new();
    flatten(&file, "", &mut settings);
    for (key, value) in settings {
        let same = usual
            .get(&*key)
            .is_some_and(|usual| *usual == "*" || serde_json::from_str(usual).is_ok_and(|usual: Json| usual == value));
        let switched_off = key.starts_with("tls.") && file["tls"]["enabled"] == false && !is_secret(&key);
        if same || switched_off || value.as_object().is_some_and(Map::is_empty) {
            continue;
        }
        if key == "users" {
            plan.leave(key, "logins are not taken over; make users with: pacod-gate user code <name>");
        } else if key.starts_with("dhcp.") {
            plan.leave(shown(&key, &value), "DHCP settings are taken over only from Pi-hole");
        } else {
            plan.leave(shown(&key, &value), "this setting is not taken over");
        }
    }
    plan.carry_out(base, fresh)
}

/// Marks a group without filtering until the lists are known.
const OPEN: &str = "\0open";

fn items(value: Json) -> Vec<Json> {
    if let Json::Array(items) = value { items } else { Vec::new() }
}

/// The text of a value, also if it looks like a number.
fn text_of(value: &Json) -> String {
    match value {
        Json::String(text) => text.clone(),
        Json::Null => String::new(),
        other => other.to_string(),
    }
}

fn safe_search(plan: &mut Plan, group: usize, settings: &Json, place: &str) {
    if settings["enabled"] != true {
        return;
    }
    let on = |name: &str| settings[name] == true;
    let all = ["google", "bing", "duckduckgo"];
    if all.iter().all(|name| on(name)) {
        plan.groups[group].set.insert("safe_search".into(), true.into());
    } else if all.iter().any(|name| on(name)) {
        plan.leave(place, "here, filtered search counts for Google, Bing and DuckDuckGo together; see safe_search");
    }
    if on("youtube") {
        // The level that AdGuard Home uses.
        plan.groups[group].set.insert("youtube".into(), "moderate".into());
    }
    let others: Vec<&str> = ["ecosia", "pixabay", "yandex"].into_iter().filter(|name| on(name)).collect();
    if !others.is_empty() {
        plan.leave(format!("{place} for {}", others.join(", ")), "this has no counterpart");
    }
}

/// Clients with settings of their own get a group; all others belong to `default`.
fn clients(plan: &mut Plan, all: Json) {
    for client in items(all) {
        let name = text_of(&client["name"]);
        let place = |what: &str| format!("device {name}: {what}");
        let own = client["use_global_settings"] != true;
        let mut group = 0;
        if own {
            group = plan.groups.len();
            plan.groups.push(PlannedGroup { name: name.clone(), ..PlannedGroup::default() });
            if client["filtering_enabled"] != true {
                plan.groups[group].set.insert(OPEN.into(), true.into());
            }
            safe_search(plan, group, &client["safe_search"], &place("safe_search"));
            for key in ["parental_enabled", "safebrowsing_enabled"] {
                if client[key] == true {
                    plan.leave(place(key), "this has no counterpart; use a list");
                }
            }
        }
        for id in items(client["ids"].clone()) {
            let id = text_of(&id);
            let ours = if id.parse::<crate::Network>().is_ok() {
                id.clone()
            } else if crate::text::mac(&id).is_some() {
                format!("mac:{}", id.to_ascii_lowercase())
            } else {
                plan.leave(place(&id), "names that devices send with encrypted DNS are not used");
                continue;
            };
            plan.groups[group].clients.push((ours, format!("{id} ({name})")));
        }
        let services = items(client["blocked_services"]["ids"].clone());
        if client["use_global_blocked_services"] != true && !services.is_empty() {
            let services: Vec<String> = services.iter().map(text_of).collect();
            plan.leave(place(&format!("blocked services {}", services.join(", "))), "use a list or rules");
        }
        for (key, why) in [("tags", "they are not used"), ("upstreams", "all devices have the same upstream servers")] {
            let values: Vec<String> = items(client[key].clone()).iter().map(text_of).collect();
            if !values.is_empty() {
                plan.leave(place(&format!("{key} {}", values.join(", "))), why);
            }
        }
        for key in ["ignore_querylog", "ignore_statistics"] {
            if client[key] == true {
                plan.leave(place(key), "this has no counterpart for one device; see log.level");
            }
        }
        const KNOWN: [&str; 17] = [
            "name",
            "ids",
            "tags",
            "upstreams",
            "uid",
            "blocked_services",
            "safe_search",
            "use_global_settings",
            "use_global_blocked_services",
            "filtering_enabled",
            "parental_enabled",
            "safebrowsing_enabled",
            "ignore_querylog",
            "ignore_statistics",
            "upstreams_cache_enabled",
            "upstreams_cache_size",
            "safesearch_enabled",
        ];
        for key in client.as_object().into_iter().flat_map(Map::keys).filter(|key| !KNOWN.contains(&&***key)) {
            plan.leave(place(key), "this setting is unknown");
        }
    }
}

enum Line {
    Rule { matches: String, allow: bool, important: bool },
    Address { names: Vec<String>, address: String },
}

/// One of the own rules. Options are never left out silently: without them, a rule would count for more
/// devices or names than it should.
fn rule(line: &str) -> Result<Option<Line>, &'static str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with(['!', '#']) {
        return Ok(None);
    }
    let (allow, rest) = line.strip_prefix("@@").map_or((false, line), |rest| (true, rest));
    let words: Vec<&str> = rest.split('#').next().unwrap_or_default().split_whitespace().collect();
    if let [address, names @ ..] = &words[..]
        && let Ok(address) = address.parse::<IpAddr>()
        && !names.is_empty()
        && !allow
    {
        if address.is_unspecified() || address.is_loopback() {
            return match names {
                // Not a pattern, whatever it looks like.
                [one] => name(one).map(|_| Some(Line::Rule { matches: one.to_string(), allow, important: false })),
                _ => Err("several names in one line; write one rule for each"),
            };
        }
        let names = names.iter().map(|name| name.to_string()).collect();
        return Ok(Some(Line::Address { names, address: address.to_string() }));
    }
    let important;
    let matches = if let Some(expression) = rest.strip_prefix('/') {
        let (expression, options) = expression.rsplit_once('/').ok_or("it is not understood")?;
        important = options == "$important";
        if !(options.is_empty() || important) {
            return Err("its options have no counterpart");
        }
        format!("/{expression}/")
    } else {
        let (pattern, options) = rest.split_once('$').unwrap_or((rest, ""));
        important = options == "important";
        if !(options.is_empty() || important) {
            return Err("its options have no counterpart");
        }
        let name = |text: &str| !text.contains(['*', '|', '^', '/', ':']);
        match (pattern.strip_prefix("||"), pattern.strip_suffix('^')) {
            (Some(_), Some(_)) if name(&pattern[2..pattern.len() - 1]) => pattern.to_string(),
            (None, Some(before)) if before.starts_with('|') && name(&before[1..]) => before[1..].to_string(),
            (None, None) if !allow && pattern.contains('.') && name(pattern) => pattern.to_string(),
            _ => return Err("this form has no counterpart; use ||name^ or a regular expression"),
        }
    };
    Ok(Some(Line::Rule { matches, allow, important }))
}

fn rewrites(plan: &mut Plan, all: Json, on: bool) {
    // Both addresses of a name belong into one entry.
    let mut found: Vec<(String, Vec<String>)> = Vec::new();
    for entry in items(all) {
        let (domain, answer) = (text_of(&entry["domain"]), text_of(&entry["answer"]));
        let source = format!("rewrite {domain} to {answer}");
        if !on || entry["enabled"] == false {
            plan.leave(source, "it is switched off");
        } else if matches!(&*answer, "A" | "AAAA") || domain == answer {
            plan.leave(source, "an exception from a rewrite has no counterpart");
        } else if let Some((_, answers)) = found.iter_mut().find(|(known, _)| *known == domain) {
            answers.push(answer);
        } else {
            found.push((domain, vec![answer]));
        }
    }
    for (domain, answers) in found {
        let to = answers.join(" ");
        let source = format!("rewrite {domain} to {to}");
        let matches = match domain.strip_prefix("*.") {
            Some(parent) => {
                // Led to itself, a name is answered as usual.
                if to != parent {
                    plan.different.push(format!("{source}: here, it also counts for {parent} itself"));
                }
                format!("||{parent}^")
            }
            None => {
                if let Err(why) = name(&domain) {
                    plan.leave(source, why);
                    continue;
                }
                domain
            }
        };
        plan.local.push(("redirect", json!({"match": matches, "to": to}), source));
    }
}

fn upstream(plan: &mut Plan, all: Json) {
    for line in items(all) {
        let line = text_of(&line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // An address, also with a port.
        let plain = |text: &str| -> Option<String> {
            let text = text.strip_prefix("udp://").unwrap_or(text);
            match text.parse::<SocketAddr>() {
                Ok(address) => plain_server(&address.ip().to_string(), Some(&address.port().to_string())),
                Err(_) => plain_server(text, None),
            }
        };
        if let Some((zones, server)) = line.strip_prefix("[/").and_then(|rest| rest.split_once("/]")) {
            for zone in zones.split('/') {
                let source = format!("server {server} for names below {zone}");
                match plain(server) {
                    Some(forward) if !zone.is_empty() && !zone.contains('*') => {
                        plan.local.push(("zone", json!({"name": zone, "forward": forward}), source));
                    }
                    _ => plan.leave(
                        source,
                        "a local zone needs a name, and a server with an address and without encryption",
                    ),
                }
            }
            continue;
        }
        // With a name instead of an address, somebody must decide how it is found.
        let encrypted = ["tls://", "https://", "quic://"].iter().any(|start| line.starts_with(start));
        let host = line.split_once("://").map_or("", |(_, rest)| rest).split('/').next().unwrap_or_default();
        let has_address = host.parse::<SocketAddr>().is_ok() || host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok();
        let url = if encrypted {
            has_address.then(|| line.clone())
        } else {
            plain(&line).map(|server| format!("udp://{server}"))
        };
        plan.upstream.push((url, line));
    }
}
