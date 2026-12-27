//! The DHCP settings of Pi-hole.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;

use serde_json::{Map, Value as Json, json};

use super::{Plan, fits};
use crate::text::mac;

/// Most fixed addresses, as for a range.
const MAX_FIXED: usize = 4096;
/// What Pi-hole uses if no lease time is given.
const USUAL: u32 = 3600;
const LONGEST: u32 = 365 * 86_400;

/// Takes over `dhcp.*`, if the server there is switched on. `domain` is the own domain of Pi-hole.
pub(super) fn dhcp(plan: &mut Plan, settings: &mut BTreeMap<String, Json>, domain: &str) {
    if settings.get("dhcp.active") != Some(&Json::Bool(true)) {
        return;
    }
    let mut take = |key: &str| settings.remove(&format!("dhcp.{key}")).unwrap_or_default();
    take("active");
    let address = |value: &Json| value.as_str().and_then(|text| text.parse::<Ipv4Addr>().ok());
    let (first, last, router) = (take("start"), take("end"), take("router"));
    let (Some(start), Some(end)) = (address(&first), address(&last)) else {
        plan.leave("dhcp.active = true", format!("the range from {first} to {last} is not understood"));
        return;
    };
    let interface = settings.get("dns.interface").and_then(Json::as_str).filter(|name| !name.is_empty());
    let mut entry = Map::new();
    entry.insert("interface".into(), interface.unwrap_or("eth0").into());
    if interface.is_none() {
        plan.different.push("DHCP: Pi-hole does not say on which interface; eth0 is only a guess, so check it".into());
    }
    settings.remove("dns.interface");
    let mut take = |key: &str| settings.remove(&format!("dhcp.{key}")).unwrap_or_default();
    entry.insert("range".into(), json!([start.to_string(), end.to_string()]));
    match address(&router) {
        Some(router) => drop(entry.insert("router".into(), router.to_string().into())),
        None => plan.different.push(
            "DHCP: Pi-hole names no router, so devices use its own machine as one; here, they get none until you set router".into(),
        ),
    }
    let text = take("leaseTime");
    let text = text.as_str().unwrap_or_default();
    let lease = if text.is_empty() { Some(USUAL) } else { seconds(text) };
    let lease = lease.unwrap_or_else(|| {
        plan.different.push(format!("DHCP: the lease time {text} is not understood; here, it is one hour"));
        USUAL
    });
    if !(120..=LONGEST).contains(&lease) {
        plan.different.push("DHCP: a lease lasts between 2 minutes and 365 days here".into());
    }
    entry.insert("lease".into(), format!("{}m", lease.clamp(120, LONGEST).div_ceil(60)).into());
    for (key, name) in [("ignoreUnknownClients", "known_only"), ("rapidCommit", "rapid_commit")] {
        if take(key) == true {
            entry.insert(name.into(), true.into());
        }
    }
    if take("ipv6") == true {
        plan.leave("DHCP over IPv6", "set ipv6 = true in [[dhcp]]; devices then form their addresses themselves");
    }
    let hosts = take("hosts");
    let hosts = hosts.as_array().into_iter().flatten().filter_map(Json::as_str);
    let fixed = fixed(plan, &Json::Object(entry.clone()), hosts);
    if !fixed.is_empty() {
        entry.insert("fixed".into(), fixed.into());
    }
    names(plan, &mut entry, domain, [start, end], &take("netmask"));
    plan.local.push(("dhcp", entry.into(), format!("DHCP range {start} to {end}")));
    plan.different.push(
        "DHCP: here, no device gets an address until no other DHCP server answers, so switch off that of Pi-hole"
            .into(),
    );
}

/// Devices have names in the own domain, if there is a local zone for it.
fn names(plan: &mut Plan, entry: &mut Map<String, Json>, domain: &str, range: [Ipv4Addr; 2], mask: &Json) {
    if domain.is_empty() {
        return;
    }
    entry.insert("domain".into(), domain.into());
    // Reverse names of the network may already lead to another server.
    let has_reverse = plan.local.iter().any(|(table, entry, _)| *table == "zone" && !entry["reverse"].is_null());
    let is_own = |entry: &Json| entry["name"] == *domain && entry["forward"].is_null();
    let Some((_, zone, _)) = plan.local.iter_mut().find(|(table, entry, _)| *table == "zone" && is_own(entry)) else {
        plan.different.push(format!("DHCP: devices have no names here until there is a [[zone]] {domain} with dhcp"));
        return;
    };
    zone["dhcp"] = true.into();
    if has_reverse {
        return;
    }
    // Without a mask, Pi-hole uses that of the interface, which nobody knows here.
    let mask = mask.as_str().and_then(|text| text.parse::<Ipv4Addr>().ok()).map_or(0xffff_ff00, u32::from);
    let [first, last] = range.map(|address| u32::from(address) & mask);
    if first == last && mask.leading_ones() + mask.trailing_zeros() == 32 && mask != 0 {
        zone["reverse"] = json!([format!("{}/{}", Ipv4Addr::from(first), mask.leading_ones())]);
    }
}

/// Entries such as `00:20:e0:3b:13:af,192.168.0.123,laptop,24h`.
fn fixed<'a>(plan: &mut Plan, range: &Json, hosts: impl Iterator<Item = &'a str>) -> Vec<Json> {
    let mut found = Vec::new();
    let mut used = HashSet::new();
    for line in hosts {
        let source = format!("fixed address {line}");
        let entry = match host(plan, line) {
            Ok(entry) => entry,
            Err(why) => {
                plan.leave(source, why);
                continue;
            }
        };
        let words = ["mac", "id", "address", "name"].map(|key| entry.get(key).map(|value| (key, value.to_string())));
        let mut one = range.clone();
        one["fixed"] = json!([entry]);
        if found.len() >= MAX_FIXED {
            plan.leave(source, "at most 4096 fixed addresses are possible");
        } else if words.iter().flatten().any(|word| used.contains(word)) {
            plan.leave(source, "another entry has the same device, address or name");
        } else if let Err(problem) = fits("dhcp", &one) {
            plan.leave(source, problem);
        } else {
            used.extend(words.into_iter().flatten());
            found.push(entry.into());
        }
    }
    found
}

fn host(plan: &mut Plan, line: &str) -> Result<Map<String, Json>, &'static str> {
    let mut entry = Map::new();
    let mut set = |key: &str, value: String, twice| match entry.insert(key.into(), value.into()) {
        None => Ok(()),
        Some(_) => Err(twice),
    };
    let mut left = Vec::new();
    for word in line.split(',').map(str::trim).filter(|word| !word.is_empty()) {
        let lower = word.to_ascii_lowercase();
        if mac(word).is_some() {
            set("mac", lower, "one entry is for one device here")?;
        } else if let Some(id) = lower.strip_prefix("id:") {
            if id == "*" {
                // It counts by its MAC address here in any case.
                continue;
            }
            // With digits and `:`, these are bytes, otherwise a text.
            let is_hex = id.contains(':') && id.bytes().all(|byte| byte == b':' || byte.is_ascii_hexdigit());
            let text = &word[3..];
            let bytes = || text.bytes().map(|byte| format!("{byte:02x}")).collect();
            set("id", if is_hex { id.into() } else { bytes() }, "one entry is for one device here")?;
        } else if word.parse::<Ipv4Addr>().is_ok() {
            set("address", lower, "one entry has one address here")?;
        } else if lower == "ignore" {
            return Err("a device cannot be refused here");
        } else if lower.starts_with("tag:") {
            return Err("tags are not possible here");
        } else if lower == "*" {
        } else if lower.starts_with("set:") || word.starts_with('[') || seconds(word).is_some() {
            left.push(word);
        } else if word.contains([':', '*']) {
            return Err("it is not understood");
        } else {
            let name = lower.split('.').next().unwrap_or_default();
            set("name", name.into(), "one entry has one name here")?;
        }
    }
    if !entry.contains_key("address") {
        return Err("an entry needs an address here");
    }
    if entry.contains_key("mac") && entry.contains_key("id") {
        // The MAC address counts whatever the device sends.
        entry.remove("id");
    }
    if !left.is_empty() {
        plan.different.push(format!("fixed address {line}: without {}", left.join(", ")));
    }
    Ok(entry)
}

/// A lease time of dnsmasq.
fn seconds(text: &str) -> Option<u32> {
    if text == "infinite" {
        return Some(u32::MAX);
    }
    let digits = text.trim_end_matches(|last: char| last.is_ascii_alphabetic());
    let unit = match &text[digits.len()..] {
        "" | "s" | "S" => 1,
        "m" | "M" => 60,
        "h" | "H" => 3600,
        "d" | "D" => 86_400,
        "w" | "W" => 604_800,
        _ => return None,
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(digits.parse::<u32>().unwrap_or(u32::MAX).saturating_mul(unit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_times() {
        for (text, wanted) in [
            ("45m", Some(2700)),
            ("1h", Some(3600)),
            ("2d", Some(172_800)),
            ("1w", Some(604_800)),
            ("7200", Some(7200)),
            ("infinite", Some(u32::MAX)),
            ("99999999999w", Some(u32::MAX)),
            ("laptop", None),
            ("h", None),
            ("", None),
            ("tv2", None),
            ("é", None),
        ] {
            assert_eq!(seconds(text), wanted, "{text}");
        }
    }
}
