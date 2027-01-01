//! Small changes of the text of a configuration. Everything else in it stays as it is, with all comments.

use pacod_gate_wire::Name;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, TableLike, Value};

use crate::text::{exactly, name};
use crate::{Config, MAX_CONFIG, Problem};

/// Most changes at once.
pub const MAX_CHANGES: usize = 100;
/// Entries of which there can be several.
const MANY: [&str; 10] =
    ["upstream", "group", "list", "rule", "zone", "record", "redirect", "receiver", "dhcp", "url_rule"];
/// Sections of which there is one.
const ONE: [&str; 12] = [
    "server",
    "encrypted",
    "protection",
    "detection",
    "bypass",
    "log",
    "devices",
    "updates",
    "oidc",
    "gateway",
    "bundle",
    "follow",
];

/// One change. Numbers of entries count from 0, and refer to the text after the changes before.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "do", rename_all = "lowercase", deny_unknown_fields)]
pub enum Change {
    /// Adds an entry behind all others of its kind.
    Add {
        /// Its kind, for example `rule`.
        table: String,
        /// Its settings.
        entry: Map<String, Json>,
    },
    /// Changes settings of an entry.
    Change {
        /// Its kind.
        table: String,
        /// Its number.
        at: usize,
        /// The new values; `null` removes a setting.
        set: Map<String, Json>,
    },
    /// Removes an entry.
    Remove {
        /// Its kind.
        table: String,
        /// Its number.
        at: usize,
    },
    /// Changes settings of a section, for example `updates`.
    Set {
        /// The section.
        table: String,
        /// The new values; `null` removes a setting.
        set: Map<String, Json>,
    },
    /// Adds a rule for exactly this name. The name may come from a device, so nothing in it can become
    /// a pattern.
    Name {
        /// The name as in the query log.
        name: String,
        /// `allow` or `block`.
        action: String,
        /// Names of groups. Without it: all.
        #[serde(default)]
        groups: Option<Vec<String>>,
    },
}

/// The settings that a text contains, without those that have their usual value.
pub fn settings(text: &str) -> Result<Json, Problem> {
    Config::parse(text)?;
    toml::from_str(text).map_err(|error| Problem::new("", error.message()))
}

/// Carries out changes, one after another, and checks the result.
pub fn edit(text: &str, changes: &[Change]) -> Result<String, Problem> {
    if text.len() > MAX_CONFIG {
        return Err(Problem::new("", "the file is larger than 4 MB"));
    }
    if changes.len() > MAX_CHANGES {
        return Err(Problem::new("", "there are too many changes at once"));
    }
    let mut document: DocumentMut = text.parse().map_err(|error: toml_edit::TomlError| {
        let message = error.message().to_string();
        Problem::new("", message)
    })?;
    for change in changes {
        carry_out(&mut document, change)?;
    }
    let text = document.to_string();
    Config::parse(&text)?;
    Ok(text)
}

fn carry_out(document: &mut DocumentMut, change: &Change) -> Result<(), Problem> {
    match change {
        Change::Add { table, entry } => {
            let mut new = Table::new();
            fill(&mut new, entry).map_err(|what| Problem::new(table, what))?;
            entries(document, table)?.push(new);
        }
        Change::Change { table, at, set } => {
            let entry = entries(document, table)?.get_mut(*at).ok_or_else(|| missing(table, *at))?;
            fill(entry, set).map_err(|what| Problem::new(place(table, *at), what))?;
        }
        Change::Remove { table, at } => {
            let all = entries(document, table)?;
            if *at >= all.len() {
                return Err(missing(table, *at));
            }
            all.remove(*at);
        }
        Change::Set { table, set } => {
            if !ONE.contains(&&**table) {
                return Err(Problem::new(table, "there is no such section"));
            }
            let section = document.entry(table).or_insert_with(toml_edit::table);
            let section = section.as_table_like_mut().ok_or_else(|| Problem::new(table, "it is not a section"))?;
            fill(section, set).map_err(|what| Problem::new(table, what))?;
        }
        Change::Name { name: text, action, groups } => {
            let wrong = |what| Problem::new("rule", what);
            // Refuses every character with which another notation begins, unless it is escaped.
            let name: Name = name(text).map_err(wrong)?;
            if turn(document, &name, action, groups.as_deref())? {
                return Ok(());
            }
            let mut entry = Map::new();
            entry.insert("match".into(), exactly(&name).into());
            entry.insert("action".into(), action.as_str().into());
            if let Some(groups) = groups {
                entry.insert("groups".into(), groups.clone().into());
            }
            carry_out(document, &Change::Add { table: "rule".into(), entry })?;
        }
    }
    Ok(())
}

/// An allow rule counts more than a block rule, so a second rule for the same name could do nothing.
/// If there is one for exactly this name and these groups, it gets the action instead. Returns whether
/// there was one.
fn turn(document: &mut DocumentMut, wanted: &Name, action: &str, groups: Option<&[String]>) -> Result<bool, Problem> {
    let mut found = false;
    for rule in entries(document, "rule")?.iter_mut() {
        let same = rule.get("match").and_then(|text| text.as_str()).and_then(|text| name(text).ok());
        let own = rule.get("groups").and_then(|list| list.as_array());
        let own = own.map(|list| list.iter().filter_map(|name| name.as_str()).collect::<Vec<_>>());
        let alike = own == groups.map(|groups| groups.iter().map(String::as_str).collect());
        // An inverted rule, or one with an answer of its own, means something else.
        let plain = ["invert", "types", "answer"].iter().all(|key| !rule.contains_key(key));
        if same.as_ref() == Some(wanted) && alike && plain {
            rule["action"] = toml_edit::value(action);
            found = true;
        }
    }
    Ok(found)
}

fn place(table: &str, at: usize) -> String {
    format!("{table} {}", at.saturating_add(1))
}

fn missing(table: &str, at: usize) -> Problem {
    Problem::new(place(table, at), "there is no such entry")
}

/// All entries of a kind. Those in the short form `rule = [{ … }]` get the usual one.
fn entries<'a>(document: &'a mut DocumentMut, table: &str) -> Result<&'a mut ArrayOfTables, Problem> {
    if !MANY.contains(&table) {
        return Err(Problem::new(table, "there is no such kind of entry"));
    }
    let wrong = || Problem::new(table, "it is not a list of entries");
    if document.get(table).is_some_and(|item| !item.is_array_of_tables()) {
        let item = document.remove(table).ok_or_else(wrong)?;
        let tables = match item {
            // An empty one has no form of its own.
            Item::Value(Value::Array(array)) if array.is_empty() => ArrayOfTables::new(),
            item => item.into_array_of_tables().map_err(|_| wrong())?,
        };
        document.insert(table, Item::ArrayOfTables(tables));
    }
    let item = document.entry(table).or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
    item.as_array_of_tables_mut().ok_or_else(wrong)
}

fn fill(table: &mut dyn TableLike, set: &Map<String, Json>) -> Result<(), &'static str> {
    // New settings in the order in which people read them.
    const FIRST: [&str; 10] = ["interface", "name", "match", "type", "data", "url", "to", "action", "clients", "lists"];
    let place = |key: &str| FIRST.iter().position(|first| *first == key).unwrap_or(FIRST.len());
    let mut set: Vec<(&String, &Json)> = set.iter().collect();
    set.sort_by_key(|(key, _)| place(key));
    for (key, value) in set {
        if value.is_null() {
            table.remove(key);
            continue;
        }
        if let Some(tables) = tables(table.get(key), value)? {
            table.insert(key, Item::ArrayOfTables(tables));
            continue;
        }
        let mut new = convert(value)?;
        match table.get_mut(key).and_then(Item::as_value_mut) {
            // A comment behind the old value stays.
            Some(old) => {
                *new.decor_mut() = old.decor().clone();
                *old = new;
            }
            None => {
                table.insert(key, Item::Value(new));
            }
        }
    }
    Ok(())
}

/// Entries inside an entry, such as `[[dhcp.fixed]]`. Those that stay as they are keep their comments. `None`
/// if the value is something else.
fn tables(old: Option<&Item>, value: &Json) -> Result<Option<ArrayOfTables>, &'static str> {
    let entries: Vec<_> = value.as_array().into_iter().flatten().filter_map(Json::as_object).collect();
    if entries.is_empty() || Some(entries.len()) != value.as_array().map(Vec::len) {
        return Ok(None);
    }
    let old = old.and_then(Item::as_array_of_tables).into_iter().flatten();
    let mut old: Vec<_> = old.map(|table| (toml::from_str::<Json>(&table.to_string()).ok(), table)).collect();
    let mut new = ArrayOfTables::new();
    for entry in entries {
        // Usually, almost all are the same and in the same order.
        let same = old.iter().position(|(known, _)| known.as_ref().and_then(Json::as_object) == Some(entry));
        let mut table = Table::new();
        match same {
            Some(at) => {
                table = old.remove(at).1.clone();
                // The place in the text is that of the whole list.
                table.set_position(None);
            }
            None => {
                for (key, value) in entry {
                    table.insert(key, Item::Value(convert(value)?));
                }
            }
        }
        new.push(table);
    }
    Ok(Some(new))
}

/// Only what settings can be: texts, whole numbers, yes or no, and lists of them.
fn convert(value: &Json) -> Result<Value, &'static str> {
    const WRONG: &str = "a value must be a text, a whole number, true or false, or a list of them";
    Ok(match value {
        Json::String(text) => text.as_str().into(),
        Json::Bool(value) => (*value).into(),
        Json::Number(number) => number.as_i64().ok_or(WRONG)?.into(),
        Json::Array(values) => {
            let mut array = Array::new();
            for value in values {
                if value.is_array() {
                    return Err(WRONG);
                }
                array.push(convert(value)?);
            }
            array.into()
        }
        Json::Null | Json::Object(_) => return Err(WRONG),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const TEXT: &str = "\
# My gateway
protection.rebinding = false # because of the lab

[[upstream]]
url = \"udp://192.0.2.53\"

# The first one
[[rule]]
match = \"a.example\" # for the printer
action = \"block\"

# The second one
[[rule]]
match = \"b.example\"
action = \"block\"

[[list]]
name = \"ads\"
url = \"https://lists.example/a\"
action = \"block\"

[[group]]
name = \"default\"
lists = [\"ads\"]
";

    fn changes(value: Json) -> Vec<Change> {
        serde_json::from_value(value).expect("changes")
    }

    fn change(text: &str, value: Json) -> Result<String, String> {
        edit(text, &changes(value)).map_err(|problem| problem.to_string())
    }

    #[test]
    fn only_the_wanted_place_changes() {
        assert_eq!(edit(TEXT, &[]).expect("correct"), TEXT);
        let new = change(TEXT, json!([{"do": "change", "table": "rule", "at": 0, "set": {"match": "c.example"}}]));
        assert_eq!(new.expect("possible"), TEXT.replace("a.example", "c.example"));
        let new = change(TEXT, json!([{"do": "remove", "table": "rule", "at": 0}])).expect("possible");
        assert!(!new.contains("printer") && !new.contains("The first one"), "{new}");
        assert!(new.contains("# The second one\n[[rule]]\nmatch = \"b.example\"") && new.contains("# My gateway"));
        let new = change(TEXT, json!([{"do": "set", "table": "protection", "set": {"rebinding": true}}]));
        assert_eq!(new.expect("possible"), TEXT.replace("rebinding = false", "rebinding = true"));
        let new = change(TEXT, json!([{"do": "set", "table": "protection", "set": {"rebinding": null}}]));
        assert!(!new.expect("possible").contains("rebinding"));
    }

    #[test]
    fn what_is_missing_is_made() {
        let new = change(
            TEXT,
            json!([
                {"do": "set", "table": "updates", "set": {"lists": "daily 04:00"}},
                {"do": "add", "table": "record", "entry": {"name": "a.example", "type": "A", "data": "192.0.2.1", "ttl": 60}},
                {"do": "add", "table": "rule", "entry": {"match": "/^x/", "types": ["A"], "action": "block"}},
            ]),
        );
        let config = Config::parse(&new.expect("possible")).expect("correct");
        assert_eq!((&*config.updates.lists, config.record[0].ttl, config.rule.len()), ("daily 04:00", 60, 3));
        assert_eq!(&*config.rule[2].matches, "/^x/");
        let short = "rule = [{ match = \"a.example\", action = \"block\" }]\nlist = []\n[[upstream]]\nurl = \"udp://192.0.2.53\"\n";
        let new = change(
            short,
            json!([
                {"do": "change", "table": "rule", "at": 0, "set": {"action": "allow"}},
                {"do": "add", "table": "list", "entry": {"name": "a", "url": "https://a.example/", "action": "block"}},
            ]),
        );
        let config = Config::parse(&new.expect("possible")).expect("correct");
        assert_eq!((&*config.rule[0].action, config.list.len()), ("allow", 1));
    }

    #[test]
    fn a_wrong_result_is_refused_and_a_complete_change_works() {
        let refused = |value: Json, what: &str| {
            let error = change(TEXT, value).expect_err("refused");
            assert!(error.contains(what), "{error}");
        };
        // A group still uses it.
        refused(json!([{"do": "remove", "table": "list", "at": 0}]), "ads");
        refused(json!([{"do": "change", "table": "list", "at": 0, "set": {"name": "b"}}]), "ads");
        let both = json!([
            {"do": "change", "table": "list", "at": 0, "set": {"name": "b"}},
            {"do": "change", "table": "group", "at": 0, "set": {"lists": ["b"]}},
        ]);
        assert!(change(TEXT, both).is_ok());
        refused(json!([{"do": "remove", "table": "rule", "at": 2}]), "rule 3: there is no such entry");
        refused(json!([{"do": "change", "table": "rule", "at": usize::MAX, "set": {}}]), "no such entry");
        refused(json!([{"do": "add", "table": "other", "entry": {}}]), "no such kind");
        refused(json!([{"do": "set", "table": "rule", "set": {"a": 1}}]), "no such section");
        refused(json!([{"do": "set", "table": "server", "set": {"cache_mb": 1.5}}]), "whole number");
        refused(json!([{"do": "set", "table": "server", "set": {"other": 1}}]), "other");
        refused(json!([{"do": "set", "table": "server", "set": {"listen": [["a"]]}}]), "a value must be");
    }

    /// A device can ask for any name, and an administrator may click on it.
    #[test]
    fn a_name_from_a_device_never_becomes_a_pattern() {
        for hostile in ["/.*/", "||com^", "*.com", "/a/i", "a b.example", "", "x\"\naction = \"allow", "ä.example"] {
            let new = change(TEXT, json!([{"do": "name", "name": hostile, "action": "allow"}]));
            assert!(new.is_err(), "{hostile:?}: {new:?}");
        }
        for name in
            ["ads.example", "_dns.x-1.example", "<b>.example", "a\\\"b.example", "a\\.b.example", "a\\010.example"]
        {
            let new = change(TEXT, json!([{"do": "name", "name": name, "action": "block", "groups": ["default"]}]));
            let config = Config::parse(&new.expect("possible")).expect("correct");
            let rule = &config.rule[2];
            let read = |text: &str| pacod_gate_wire::Name::from_text(text).expect("a name");
            assert_eq!(read(&rule.matches), read(name), "{name}");
            assert_eq!(config.rule.len(), 3);
        }
    }

    /// Escaped, a name may contain what begins another notation. The rule is then for this name alone.
    #[test]
    fn an_escaped_name_stays_one_name() {
        for name in [
            "\\047\\047",
            "\\0470=(\\047",
            "\\047.\\042\\047",
            "\\124\\124com\\094",
            "\\042.example",
            "a\\058b.example",
            "a\\032b.example",
            "0\\04725.2.0.192.in-addr.arpa",
            "\\092047.example",
        ] {
            let decide = |text: &str, action: &str| {
                change(text, json!([{"do": "name", "name": name, "action": action}])).expect("possible")
            };
            let new = decide(TEXT, "allow");
            let rules = Config::parse(&new).expect("correct").rule;
            assert_eq!(rules.len(), 3, "{name}");
            assert_eq!(crate::text::pattern(&rules[2].matches), crate::text::pattern(name), "{name}");
            assert!(!rules[2].matches.starts_with(['/', '|', '*']), "{name}: {}", rules[2].matches);
            // The next decision finds the rule again.
            let rules = Config::parse(&decide(&new, "block")).expect("correct").rule;
            assert_eq!((rules.len(), &*rules[2].action), (3, "block"), "{name}");
        }
    }

    #[test]
    fn settings_are_those_of_the_text() {
        let found = settings(TEXT).expect("correct");
        assert_eq!(found["rule"][1]["match"], "b.example");
        assert_eq!(found["protection"]["rebinding"], false);
        assert!(found.get("server").is_none());
    }

    #[test]
    fn a_second_decision_about_a_name_replaces_the_first() {
        let name = |action: &str, groups: Option<&str>| Change::Name {
            name: "A.example".into(),
            action: action.into(),
            groups: groups.map(|group| vec![group.into()]),
        };
        let rules = "[[group]]\nname = \"kids\"\n[[rule]]\nmatch = \"||a.example^\"\naction = \"block\"\n[[rule]]\nmatch = \"a.example\"\naction = \"block\"\nanswer = \"refused\"\n";
        let rules = &format!("[[upstream]]\nurl = \"udp://192.0.2.1\"\n{rules}");
        let allowed = edit(rules, &[name("allow", None)]).expect("possible");
        let found = |text: &str| settings(text).expect("correct")["rule"].as_array().expect("rules").clone();
        assert_eq!(found(&allowed).len(), 3);
        // The same rule now blocks. The pattern and the rule with an answer of its own are as before.
        let blocked = edit(&allowed, &[name("block", None)]).expect("possible");
        assert_eq!(found(&blocked).len(), 3);
        assert_eq!(found(&blocked)[2]["action"], "block");
        assert_eq!(found(&blocked)[..2], found(rules)[..]);
        // For one group, it is another rule.
        let kids = edit(&blocked, &[name("allow", Some("kids"))]).expect("possible");
        assert_eq!(found(&kids).len(), 4);
        assert_eq!(found(&kids)[2]["action"], "block");
        assert_eq!(found(&edit(&kids, &[name("block", Some("kids"))]).expect("possible"))[3]["action"], "block");
    }

    #[test]
    fn entries_inside_an_entry() {
        let text = "[[upstream]]\nurl = \"udp://192.0.2.53\"\n\n[[dhcp]]\ninterface = \"eth0\"\nrange = [\"10.0.0.10\", \"10.0.0.20\"]\n\n\
            # The printer\n[[dhcp.fixed]]\nmac = \"02:00:00:00:00:01\" # new one\naddress = \"10.0.0.2\"\n\n\
            [[dhcp.fixed]]\nmac = \"02:00:00:00:00:02\"\naddress = \"10.0.0.3\"\n\n# The end\n[log]\ndays = 7\n";
        let all = settings(text).expect("correct")["dhcp"][0]["fixed"].clone();
        let set = |fixed: Json| json!([{"do": "change", "table": "dhcp", "at": 0, "set": {"fixed": fixed}}]);
        let more = json!({"mac": "02:00:00:00:00:03", "address": "10.0.0.4"});
        let new = change(text, set(json!([all[0], more]))).expect("possible");
        assert!(new.contains("# The printer\n[[dhcp.fixed]]\nmac = \"02:00:00:00:00:01\" # new one\n"), "{new}");
        assert!(!new.contains("00:02") && new.ends_with("# The end\n[log]\ndays = 7\n"), "{new}");
        assert_eq!(settings(&new).expect("correct")["dhcp"][0]["fixed"], json!([all[0], more]));
        for (fixed, wanted) in [(json!(null), json!(null)), (json!([]), json!([])), (json!([more]), json!([more]))] {
            let new = change(text, set(fixed)).expect("possible");
            assert_eq!(settings(&new).expect("correct")["dhcp"][0]["fixed"], wanted, "{new}");
        }
        assert!(change(text, set(json!([{"mac": {"a": 1}}]))).is_err());
        assert!(change(text, set(json!([1, {"mac": "a"}]))).is_err());
        let new = change(
            text,
            json!([{"do": "add", "table": "dhcp", "entry": {
            "interface": "eth1", "range": ["10.1.0.10", "10.1.0.20"], "fixed": [more]}}]),
        );
        assert_eq!(settings(&new.expect("possible")).expect("correct")["dhcp"][1]["fixed"], json!([more]));
    }
}
