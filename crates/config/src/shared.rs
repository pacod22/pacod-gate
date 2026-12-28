//! What several instances have in common: the policy. One of them, the leader, has it; others follow.
//! See docs/adr/0048.

use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Map, Value as Json};
use toml_edit::{Array, DocumentMut, Item, Table, Value};

use crate::{Config, MAX_CONFIG, Problem};

/// Everything else is local, so that a new section stays so until somebody decides otherwise.
const SHARED: [&str; 8] = ["protection", "list", "group", "rule", "zone", "record", "redirect", "url_rule"];
/// One setting of a section that is local otherwise: names that no list can block.
const PROTECTED: (&str, &str) = ("updates", "protected");
/// So that the entries of the leader stand behind the own ones.
const BEHIND: isize = 1 << 24;

/// `[bundle]`: others may follow this instance.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Bundle {
    /// Whether they may.
    pub serve: bool,
}

/// `[follow]`: this instance has the policy of another one.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Follow {
    /// The address of its API, `https://name` with a port if it is not 443.
    pub url: String,
    /// The public key of the leader, as `pacod-gate bundle key` shows it there.
    pub leader: String,
    /// A file with an app password of the leader for the role `instance`.
    pub token_file: PathBuf,
    /// The certificate of the leader or of its authority, as PEM text. It replaces those of the system.
    pub ca: Option<String>,
    /// The leader is in the own network. Otherwise such an address is refused.
    #[serde(default)]
    pub private: bool,
}

impl Follow {
    /// The public key.
    pub fn key(&self) -> Option<[u8; 32]> {
        let text = self.leader.as_bytes();
        if text.len() != 64 || !text.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let mut key = [0; 32];
        for (byte, digits) in key.iter_mut().zip(text.as_chunks::<2>().0) {
            *byte = u8::from_str_radix(str::from_utf8(digits).ok()?, 16).ok()?;
        }
        Some(key)
    }

    fn check(&self) -> Result<(), (&'static str, &'static str)> {
        let host = self.url.strip_prefix("https://").filter(|host| !host.contains(['/', '?', '#', '@']));
        if host.is_none_or(|host| host.is_empty() || !host.bytes().all(|byte| byte.is_ascii_graphic())) {
            return Err(("url", "it must be https:// with a name, and a port if it is not 443"));
        }
        if self.key().is_none() {
            return Err(("leader", "it must be the 64 characters that \"pacod-gate bundle key\" shows at the leader"));
        }
        if !self.token_file.is_absolute() {
            return Err(("token_file", "it must be a complete path"));
        }
        Ok(())
    }
}

impl Config {
    /// Checks what an instance may not be at the same time.
    pub(crate) fn instance(&self) -> Result<(), Problem> {
        let Some(follow) = &self.follow else { return Ok(()) };
        follow.check().map_err(|(place, what)| Problem::new(format!("follow.{place}"), what))?;
        if !self.dhcp.is_empty() {
            let what = "an instance that follows another one cannot be a DHCP server too: only one may give addresses";
            return Err(Problem::new("follow", what));
        }
        if self.bundle.serve {
            return Err(Problem::new("follow", "an instance that follows another one cannot be a leader too"));
        }
        Ok(())
    }
}

fn read(text: &str) -> Result<DocumentMut, Problem> {
    if text.len() > MAX_CONFIG {
        return Err(Problem::new("", "the file is larger than 4 MB"));
    }
    text.parse().map_err(|error: toml_edit::TomlError| Problem::new("", error.message()))
}

fn values(text: &str) -> Result<Map<String, Json>, Problem> {
    toml::from_str(text).map_err(|error| Problem::new("", error.message()))
}

/// The values that are shared; one that is missing and one without entries are the same.
fn common(text: &str) -> Result<Map<String, Json>, Problem> {
    let mut all = values(text)?;
    let (section, key) = PROTECTED;
    let protected = all.get(section).and_then(|section| section.get(key)).cloned();
    all.retain(|key, _| SHARED.contains(&&**key));
    all.extend(protected.map(|names| (section.to_string(), names)));
    let is_empty =
        |value: &Json| value.as_array().is_some_and(Vec::is_empty) || value.as_object().is_some_and(Map::is_empty);
    all.retain(|_, value| !is_empty(value));
    Ok(all)
}

/// Whether two configurations have the same policy.
pub fn is_same_policy(one: &str, other: &str) -> Result<bool, Problem> {
    Ok(common(one)? == common(other)?)
}

/// The part of a configuration that others get.
pub fn shared(text: &str) -> Result<String, Problem> {
    let mut document = read(text)?;
    let (section, key) = PROTECTED;
    let names = document.get(section).and_then(|section| section.get(key)).and_then(Item::as_array).cloned();
    let local: Vec<String> =
        document.iter().map(|(key, _)| key.to_string()).filter(|key| !SHARED.contains(&&**key)).collect();
    for key in local {
        document.remove(&key);
    }
    document.set_trailing("");
    if let Some(names) = names {
        document.insert(section, protected(names));
    }
    let shared = document.to_string();
    if common(&shared)? != common(text)? {
        return Err(Problem::new("", "the policy cannot be separated from the rest of the file"));
    }
    Ok(shared)
}

fn protected(names: Array) -> Item {
    let mut table = Table::new();
    table.insert(PROTECTED.1, Item::Value(Value::Array(names)));
    Item::Table(table)
}

/// The own configuration `local` with the policy of the leader.
pub fn merge(local: &str, policy: &str) -> Result<String, Problem> {
    let mut document = read(local)?;
    let mut policy_document = read(policy)?;
    let (section, key) = PROTECTED;
    // Whatever else is in it could change this machine, for example make it a DHCP server.
    for (name, item) in policy_document.iter() {
        let only_names = || item.as_table_like().is_some_and(|table| table.iter().all(|(name, _)| name == key));
        if !SHARED.contains(&name) && !(name == section && only_names()) {
            return Err(Problem::new(name, "the leader has sent something that is not part of the policy"));
        }
    }
    let names = policy_document.remove(section).and_then(|mut section| {
        section.as_table_like_mut().and_then(|section| section.remove(key)).and_then(|names| names.as_array().cloned())
    });
    if let Some(own) = document.get_mut(section).and_then(Item::as_table_like_mut) {
        own.remove(key);
    }
    if let Some(names) = names {
        match document.get_mut(section).and_then(Item::as_table_like_mut) {
            Some(own) => drop(own.insert(key, Item::Value(Value::Array(names)))),
            None => drop(document.insert(section, protected(names))),
        }
    }
    for name in SHARED {
        document.remove(name);
        if let Some(mut item) = policy_document.remove(name) {
            put_behind(&mut item);
            document.insert(name, item);
        }
    }
    let merged = document.to_string();
    // Two texts have become one. Nothing may have got lost or moved into another section.
    let rest = |text: &str| {
        let mut all = values(text)?;
        all.retain(|name, _| !SHARED.contains(&&**name));
        if let Some(own) = all.get_mut(section).and_then(Json::as_object_mut) {
            own.remove(key);
        }
        all.retain(|name, value| name != section || value.as_object().is_none_or(|own| !own.is_empty()));
        Ok(all)
    };
    if common(&merged)? != common(policy)? || rest(&merged)? != rest(local)? {
        return Err(Problem::new("", "the policy of the leader does not fit into this file"));
    }
    Config::parse(&merged)?;
    Ok(merged)
}

fn put_behind(item: &mut Item) {
    let push = |table: &mut Table| {
        table.set_position(table.position().map(|place| place + BEHIND));
        table.iter_mut().for_each(|(_, item)| put_behind(item));
    };
    match item {
        Item::Table(table) => push(table),
        Item::ArrayOfTables(tables) => tables.iter_mut().for_each(push),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEADER: &str = "# Office
protection.rebinding = false
[server]
listen = [\"192.0.2.1:53\"]
[bundle]
serve = true
[[upstream]]
url = \"udp://192.0.2.53\"
[updates]
lists = \"daily 03:00\"
protected = [\"work.example\"]
# Advertising
[[list]]
name = \"ads\"
url = \"https://lists.example/ads\"
action = \"block\"
[[dhcp]]
interface = \"eth0\"
range = [\"192.0.2.100\", \"192.0.2.200\"]
[[dhcp.fixed]]
mac = \"02:00:00:00:00:01\"
address = \"192.0.2.9\"
[[group]]
name = \"children\" # both of them
clients = [\"192.0.2.7\"]
lists = [\"ads\"]
[[rule]]
match = \"a.example\"
action = \"block\"
groups = [\"children\"]
";

    fn follower(more: &str) -> String {
        format!(
            "log.days = 3\n[server]\nlisten = [\"192.0.2.2:53\"]\n[follow]\nurl = \"https://gate.example\"\nleader = \"{}\"\n\
             token_file = \"/etc/token\"\n[[upstream]]\nurl = \"udp://192.0.2.54\"\n{more}",
            "0a".repeat(32)
        )
    }

    #[test]
    fn only_the_policy_is_shared() {
        let policy = shared(LEADER).expect("sound");
        for part in ["rebinding", "ads", "# Advertising", "both of them", "a.example", "work.example"] {
            assert!(policy.contains(part), "{part}: {policy}");
        }
        for part in ["192.0.2.1:53", "upstream", "dhcp", "02:00", "daily", "serve"] {
            assert!(!policy.contains(part), "{part}: {policy}");
        }
        assert!(shared("").expect("sound").is_empty());
    }

    #[test]
    fn a_follower_keeps_what_is_its_own() {
        let policy = shared(LEADER).expect("sound");
        let old = "protection.rebinding = true\n";
        let own = "[[rule]]\nmatch = \"old.example\"\naction = \"allow\"\n[updates]\nlists = \"off\"\nprotected = [\"x.example\"]\n";
        for local in [follower(""), format!("{old}{}", follower(own))] {
            let merged = merge(&local, &policy).expect("both fit");
            assert!(is_same_policy(&merged, LEADER).expect("sound"), "{merged}");
            assert!(!is_same_policy(&local, LEADER).expect("sound"));
            let config = Config::parse(&merged).expect("sound");
            assert_eq!(config.server.listen, ["192.0.2.2:53".parse().expect("an address")]);
            assert_eq!((config.log.days, config.rule.len()), (3, 1));
            assert_eq!(config.updates.protected, ["work.example"]);
            assert_eq!(merge(&merged, &policy).expect("again"), merged, "the second time changes nothing");
            // Everything that the leader has removed goes.
            let bare = merge(&merged, "").expect("sound");
            assert!(is_same_policy(&bare, "").expect("sound"), "{bare}");
        }
    }

    #[test]
    fn a_leader_cannot_change_anything_else() {
        for more in [
            "[[dhcp]]\ninterface = \"eth0\"\nrange = [\"192.0.2.100\", \"192.0.2.200\"]\n",
            "[server]\nlisten = [\"192.0.2.1:53\"]\n",
            "[updates]\nca_file = \"/tmp/x\"\n",
            "updates = 1\n",
            "[follow]\nurl = \"https://other.example\"\n",
            "[unknown]\n",
        ] {
            assert!(merge(&follower(""), more).is_err(), "{more}");
        }
    }

    #[test]
    fn instances_have_one_dhcp_server_and_one_leader() {
        assert!(Config::parse(&follower("")).is_ok(), "{:?}", Config::parse(&follower("")));
        for (more, reason) in [
            ("[[dhcp]]\ninterface = \"eth0\"\nrange = [\"192.0.2.100\", \"192.0.2.200\"]\n", "only one may give"),
            ("[bundle]\nserve = true\n", "a leader too"),
        ] {
            let error = Config::parse(&follower(more)).expect_err(more).to_string();
            assert!(error.contains(reason), "{error}");
        }
        for (right, wrong) in [
            ("https://gate.example", "http://gate.example"),
            ("https://gate.example", "https://gate.example/x"),
            ("https://gate.example", "https://"),
            ("0a0a", "0a0"),
            ("0a0a", "+a0a"),
        ] {
            let error = Config::parse(&follower("").replacen(right, wrong, 1)).expect_err(wrong).to_string();
            assert!(error.starts_with("follow."), "{wrong}: {error}");
        }
    }
}
