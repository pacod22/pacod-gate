//! What the other program has must be in the new configuration or in the report. Nothing may be lost.

use serde_json::{Value as Json, json};

use super::pihole::Export;
use super::sqlite::Database;
use super::*;

const DATABASE: &[u8] = include_bytes!("fixtures/pihole.db");
const BASE: &str = "# mine\n[server]\nlisten = [\"0.0.0.0:53\"]\napi = [\"192.0.2.2:443\"]\n\n[[upstream]] # chosen\nurl = \"udp://192.0.2.53\"\n";

const PIHOLE: &str = r#"
[dns]
  upstreams = ["9.9.9.9", "192.0.2.3#5335", "resolver.example"] ### CHANGED, default = []
  hosts = ["192.0.2.5 nas.lan nas # comment", "2001:db8::5 nas.lan", "300.0.0.1 wrong.lan", "192.0.2.6 other.example"] ### CHANGED, default = []
  cnameRecords = ["www.lan,nas.lan", "a.lan,b.lan,nas.lan,300", "alone", "c.lan,www.lan"] ### CHANGED, default = []
  revServers = ["true,192.0.2.0/24,192.0.2.1#53,fritz.box", "false,192.0.2.0/24,192.0.2.1,off.box", "true,192.0.2.0/24,192.0.2.1"] ### CHANGED, default = []
  invented = 7 ### CHANGED, default = 1
  untouched = 8
  [dns.domain]
    name = "lan"
    local = true
  [dns.blocking]
    mode = "NX" ### CHANGED, default = "NULL"
[dhcp]
  active = true ### CHANGED, default = false
[webserver.api]
  pwhash = "$BALLOON$hidden" ### CHANGED, default = ""
"#;

fn pihole(base: &str, fresh: bool) -> Imported {
    let export = Export {
        settings: Some(PIHOLE),
        database: Some(DATABASE),
        leases: Some("1 02:00:00:00:00:01 192.0.2.7 x *\n"),
    };
    pihole::import(export, base, fresh).expect("possible")
}

fn entry<'a>(settings: &'a Json, table: &str, key: &str, value: &str) -> &'a Json {
    let all = settings[table].as_array().unwrap_or_else(|| panic!("no {table}"));
    all.iter().find(|entry| entry[key] == value).unwrap_or_else(|| panic!("{value} is missing in {all:#?}"))
}

fn is_left(imported: &Imported, what: &str) -> bool {
    imported.left.iter().any(|line| line.contains(what))
}

#[test]
fn everything_from_pihole_is_there_or_in_the_report() {
    let imported = pihole(BASE, true);
    let new = settings(&imported.text).expect("correct");
    let database = Database::open(DATABASE).expect("sound");
    let mut seen = 0;
    for (table, column) in [("adlist", "address"), ("domainlist", "domain"), ("client", "ip"), ("group", "name")] {
        for [text] in database.rows(table, [column]).expect("sound") {
            let text = text.text();
            let expression = text.split(';').next().unwrap_or_default();
            let slug = label(text, &Default::default());
            let plain = expression.replace("(\\.|^)", "").replace("\\.", ".").replace('$', "");
            let json = new.to_string().to_lowercase();
            let there = [text, expression, &slug, &plain]
                .iter()
                .any(|form| json.contains(json!(form.to_lowercase()).to_string().trim_matches('"')));
            assert!(there || is_left(&imported, text), "{text} is lost: {:#?}", imported.left);
            seen += 1;
        }
    }
    assert_eq!(seen, 7 + 16 + 8 + 5);
    for what in [
        "resolver.example",
        "wrong.lan",
        "alone",
        "off.box",
        "192.0.2.1: a zone",
        "dns.invented = 7",
        "1 DHCP leases",
        "dhcp.active",
        "webserver.api.pwhash",
        "http://a.example",
        "lonely.txt",
        "new.txt",
        "querytype=!A",
        "future=1",
        "(b)\\1",
        "kind.example",
        "reply=192.0.2.1",
        "not a client",
        "[[rule]]",
    ] {
        assert!(is_left(&imported, what), "{what} is not in {:#?}", imported.left);
    }
    assert!(!format!("{imported:?}").contains("hidden"), "a password");
    assert!(!is_left(&imported, "untouched"));
}

#[test]
fn groups_and_rules_of_pihole_mean_the_same() {
    let imported = pihole(BASE, true);
    assert!(imported.text.starts_with("# mine\n") && imported.text.contains("api = "));
    let new = settings(&imported.text).expect("correct");
    let upstream: Vec<&Json> = new["upstream"].as_array().expect("servers").iter().map(|entry| &entry["url"]).collect();
    assert_eq!(upstream, ["udp://9.9.9.9", "udp://192.0.2.3:5335"]);

    // Two groups there would have the same name here.
    let group = |name: &str| entry(&new, "group", "name", name);
    assert_eq!(group("kids-room")["clients"], json!(["192.0.2.1", "192.0.2.10"]));
    assert_eq!(group("kids-room-2")["clients"], json!([]));
    // In two groups: the lists of both.
    let both = group("kids-room-3");
    assert_eq!(both["clients"], json!(["mac:02:aa:00:00:00:01"]));
    assert_eq!(both["lists"].as_array().map(Vec::len), Some(3));
    assert_eq!(group("default")["clients"], json!(["192.0.2.0/24"]));
    assert_eq!(group("imported")["clients"], json!(["if:eth1"]));
    // Only in a group that is switched off: nothing is blocked.
    assert_eq!((&group("unfiltered")["clients"], &group("unfiltered")["lists"]), (&json!(["192.0.2.9"]), &json!([])));
    assert!(new["group"].as_array().expect("groups").iter().all(|group| group["block_answer"] == "nxdomain"));

    // Allowed in Default, blocked in the group for children.
    let rules: Vec<&Json> =
        new["rule"].as_array().expect("rules").iter().filter(|rule| rule["match"] == "both.example").collect();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["action"], "allow");
    let blocked = rules[1]["groups"].as_array().expect("groups");
    assert!(blocked.contains(&json!("kids-room")) && !blocked.contains(&json!("default")));
    assert!(is_left(&imported, "both.example: another rule"));
    assert_eq!(entry(&new, "rule", "match", "||wild.example^")["action"], "block");
    let inverted = entry(&new, "rule", "match", "/^a.*z$/");
    assert_eq!((&inverted["types"], &inverted["invert"]), (&json!(["A", "AAAA"]), &json!(true)));
    assert_eq!(entry(&new, "rule", "match", "/x/")["answer"], "nxdomain");
    assert_eq!(entry(&new, "rule", "match", "/(\\.|^)no.dot\\.example$/")["action"], "block");
    assert!(new["rule"].as_array().expect("rules").iter().all(|rule| rule["groups"].is_array()));

    assert_eq!(entry(&new, "record", "name", "nas")["data"], "192.0.2.5");
    let alias = entry(&new, "record", "name", "b.lan");
    assert_eq!((&alias["type"], &alias["data"], &alias["ttl"]), (&json!("CNAME"), &json!("nas.lan"), &json!(300)));
    assert_eq!(entry(&new, "record", "name", "5.2.0.192.in-addr.arpa")["data"], "nas.lan");
    let long = "5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
    assert_eq!(entry(&new, "record", "name", long)["data"], "nas.lan");
    // What differs is not only in the documents.
    let differs = |what: &str| imported.different.iter().any(|line| line.contains(what));
    assert!(differs("other.example), and their aliases") && differs("never blocked here"), "{:#?}", imported.different);
    // In the own domain, where redirections would have no effect.
    assert_eq!(entry(&new, "record", "name", "c.lan")["data"], "www.lan");
    // Names in the own domain never leave the house.
    assert_eq!(entry(&new, "zone", "name", "lan")["forward"], Json::Null);
    let zone = entry(&new, "zone", "name", "fritz.box");
    assert_eq!((&zone["forward"], &zone["reverse"]), (&json!("192.0.2.1"), &json!(["192.0.2.0/24"])));
}

#[test]
fn what_somebody_has_chosen_here_stays() {
    let mine = format!(
        "{BASE}[[list]]\nname = \"mine\"\nurl = \"https://a.example/ads.txt\"\naction = \"block\"\n[[group]]\nname = \"default\"\nlists = [\"mine\"]\nblock_answer = \"nodata\"\n[[group]]\nname = \"kids-room\"\nclients = [\"192.0.2.1\"]\n[[rule]]\nmatch = \"BOTH.example\"\naction = \"block\"\n[[redirect]]\nmatch = \"www.lan\"\nto = \"192.0.2.99\"\n"
    );
    let imported = pihole(&mine, false);
    let new = settings(&imported.text).expect("correct");
    assert_eq!(new["upstream"], json!([{"url": "udp://192.0.2.53"}]));
    assert!(is_left(&imported, "upstream server 9.9.9.9") && is_left(&imported, "192.0.2.1: it is already in a group"));
    assert_eq!(entry(&new, "list", "url", "https://a.example/ads.txt")["name"], "mine");
    assert_eq!(entry(&new, "group", "name", "default")["block_answer"], "nodata");
    assert!(is_left(&imported, "block_answer") && is_left(&imported, "alias www.lan"));
    assert!(is_left(&imported, "own domain lan: a redirection"));
    assert_eq!(entry(&new, "group", "name", "kids-room")["clients"], json!(["192.0.2.1"]));
    assert_eq!(entry(&new, "redirect", "match", "www.lan")["to"], "192.0.2.99");
    assert!(is_left(&imported, "both.example: another rule"));
    // The same again adds nothing but groups that nobody is in.
    let again = pihole(&imported.text, false);
    let count = |text: &str, table: &str| settings(text).expect("correct")[table].as_array().map_or(0, Vec::len);
    for table in ["list", "record", "redirect", "zone"] {
        assert_eq!(count(&again.text, table), count(&imported.text, table), "{table}");
    }
}

const ADGUARD: &str = r#"
users:
  - name: admin
    password: $2a$10$hidden
dns:
  upstream_dns:
    - tls://192.0.2.1
    - https://dns.example/dns-query
    - '[/lan/home.arpa/]192.0.2.1:5353'
    - '# comment'
    - 9.9.9.9
  cache_size: 1
  invented: x
tls:
  enabled: true
  private_key: |-
    hidden
filters:
  - {}
whitelist_filters: []
filtering:
  filtering_enabled: true
  rewrites_enabled: true
  blocking_mode: nxdomain
  safe_search:
    enabled: true
    google: true
    bing: true
    duckduckgo: true
    ecosia: true
    youtube: true
  rewrites:
    - domain: '*.home.example'
      answer: 192.0.2.7
      enabled: true
    - domain: both.example
      answer: 192.0.2.8
      enabled: true
    - domain: both.example
      answer: 2001:db8::8
      enabled: true
    - domain: alias.example
      answer: x.home.example
      enabled: true
    - domain: '*.own.example'
      answer: own.example
      enabled: true
    - domain: '*.host.example'
      answer: www.host.example
      enabled: true
    - domain: circle.example
      answer: round.example
      enabled: true
    - domain: round.example
      answer: circle.example
      enabled: true
    - domain: nas.home.arpa
      answer: 192.0.2.40
      enabled: true
    - domain: www.home.arpa
      answer: elsewhere.example
      enabled: true
    - domain: '*.all.home.arpa'
      answer: 192.0.2.41
      enabled: true
    - domain: off.example
      answer: 192.0.2.9
      enabled: false
    - domain: keep.example
      answer: A
      enabled: true
clients:
  persistent:
    - name: Open
      ids:
        - 192.0.2.20
        - some-id
      use_global_settings: false
      filtering_enabled: false
      parental_enabled: true
      upstreams:
        - 192.0.2.66
      future_setting: 1
    - name: Usual
      ids:
        - 192.0.2.21
      use_global_settings: true
      filtering_enabled: false
schema_version: 35
"#;

#[test]
fn everything_from_adguard_home_is_there_or_in_the_report() {
    let lists = "filters:\n  - enabled: true\n    url: https://a.example/one.txt\n    name: 'One: list'\n  - enabled: false\n    url: https://a.example/two.txt\n    name: Two\nuser_rules:\n";
    let rules = [
        // As it is in the file, and the rule here.
        ("||ads.example^", Some(("||ads.example^", "block"))),
        ("@@||good.example^$important", Some(("||good.example^", "allow"))),
        ("|start.example^", Some(("start.example", "block"))),
        ("plain.example", Some(("plain.example", "block"))),
        ("0.0.0.0 hosts.example # why", Some(("hosts.example", "block"))),
        ("/^x[0-9]+$/", Some(("/^x[0-9]+$/", "block"))),
        ("||c.example^$client=192.0.2.5", None),
        ("||i.example^$important", Some(("||i.example^", "block"))),
        ("/^i[0-9]$/$important", Some(("/^i[0-9]$/", "block"))),
        ("||r.example^$dnsrewrite=1.2.3.4", None),
        ("/re/$dnstype=A", None),
        ("||f.example^$future", None),
        ("||*.w.example^", None),
        ("||half.example", None),
        ("half", None),
        ("0.0.0.0 a.example b.example", None),
        ("/(a)\\\\1/", None),
        ("||ü.example^", None),
    ];
    let lines: String = rules.iter().map(|(line, _)| format!("  - \"{line}\"\n")).collect();
    let text =
        ADGUARD.replace("filters:\n  - {}\n", &format!("{lists}{lines}  - '! comment'\n  - 192.0.2.30 nas.example\n"));
    let imported = adguard::import(&text, BASE, true).expect("possible");
    let new = settings(&imported.text).expect("correct");
    for (line, expected) in rules {
        match expected {
            Some((matches, action)) => {
                let rule = entry(&new, "rule", "match", matches);
                assert_eq!(rule["action"], action, "{line}");
                // Filtering is off for the group "open".
                assert_eq!(rule["groups"], json!(["default"]), "{line}");
            }
            None => assert!(is_left(&imported, &line.replace("\\\\", "\\")), "{line} is not in {:#?}", imported.left),
        }
    }
    assert_eq!(new["rule"].as_array().map(Vec::len), Some(8));
    for what in [
        "dns.example",
        "9.9.9.9",
        "keep.example",
        "off.example",
        "two.txt",
        "some-id",
        "Open: parental_enabled",
        "Open: upstreams 192.0.2.66",
        "Open: future_setting",
        "dns.cache_size = 1",
        "dns.invented",
        "tls.private_key",
        "users",
        "ecosia",
    ] {
        assert!(is_left(&imported, what), "{what} is not in {:#?}", imported.left);
    }
    assert!(!format!("{imported:?}").contains("hidden"), "a password or key");

    assert_eq!(new["upstream"], json!([{"url": "tls://192.0.2.1"}]));
    let default = entry(&new, "group", "name", "default");
    assert_eq!((&default["clients"], &default["lists"]), (&json!(["192.0.2.21"]), &json!(["one-list"])));
    assert_eq!((&default["safe_search"], &default["youtube"]), (&json!(true), &json!("moderate")));
    let open = entry(&new, "group", "name", "open");
    assert_eq!(
        (&open["clients"], &open["lists"], &open["safe_search"]),
        (&json!(["192.0.2.20"]), &json!([]), &Json::Null)
    );
    assert_eq!(open["block_answer"], "nxdomain");
    assert_eq!(entry(&new, "redirect", "match", "both.example")["to"], "192.0.2.8 2001:db8::8");
    assert_eq!(entry(&new, "redirect", "match", "||home.example^")["to"], "192.0.2.7");
    assert!(is_left(&imported, "circle.example to round.example: the aliases lead in a circle"));
    // The target is below the rewritten name, or the name itself.
    assert_eq!(entry(&new, "redirect", "match", "||own.example^")["to"], "own.example");
    assert_eq!(entry(&new, "redirect", "match", "||host.example^")["to"], "www.host.example");
    let differs = |what: &str| imported.different.iter().any(|line| line.contains(what));
    assert!(
        differs("(alias.example with 192.0.2.7)") && differs("an address (nas.example)"),
        "{:#?}",
        imported.different
    );
    assert!(!differs("counts for own.example itself") && differs("counts for host.example itself"));
    // Below a local zone.
    assert_eq!(entry(&new, "record", "name", "nas.home.arpa")["data"], "192.0.2.40");
    assert_eq!(entry(&new, "record", "name", "www.home.arpa")["type"], "CNAME");
    assert!(is_left(&imported, "*.all.home.arpa to 192.0.2.41: in a local zone"));
    let config = crate::Config::parse(&imported.text).expect("correct");
    assert!(!config.warnings().iter().any(|warning| warning.place.starts_with("redirect")));
    let alias = entry(&new, "redirect", "match", "alias.example");
    assert_eq!((&alias["to"], &alias["groups"]), (&json!("192.0.2.7"), &json!(["default"])));
    assert!(imported.different.iter().any(|line| line.starts_with("rule ||i.example^$important: ")));
    assert_eq!(entry(&new, "redirect", "match", "nas.example")["to"], "192.0.2.30");
    assert_eq!(entry(&new, "zone", "name", "home.arpa")["forward"], "192.0.2.1:5353");
}

#[test]
fn other_files_are_refused() {
    for text in ["", "a: 1", "- 1", "schema_version: 1", "dns: [1"] {
        assert!(adguard::import(text, BASE, true).is_err(), "{text}");
    }
    let database = |bytes| pihole::import(Export { database: Some(bytes), ..Export::default() }, BASE, true);
    assert!(database(b"no").is_err());
    assert!(database(include_bytes!("fixtures/tables.db")).is_err());
}

#[test]
fn names_for_groups_and_lists() {
    let used = ["ads".to_string(), "ads-2".into()].into();
    for (title, expected) in [("Ads!", "ads-3"), ("Über uns", "ber-uns"), ("日本", "imported"), ("--a--b", "a-b")] {
        assert_eq!(label(title, &used), expected);
    }
    let long = label(&"x".repeat(100), &used);
    assert!(is_label(&long) && long.len() == 34);
    assert_eq!(title_of("https://www.a.example/x/hosts.txt?y=1#z"), "a.example-hosts");
    assert_eq!(title_of("https://a.example/"), "a.example");
}

#[test]
fn the_dhcp_server_of_pihole() {
    let text = |more: &str| {
        format!(
            "[dns]\ninterface = \"eth1\" ### CHANGED, default = \"\"\n[dns.domain]\nname = \"lan\"\nlocal = true\n\
             [dhcp]\nactive = true ### CHANGED, default = false\nstart = \"192.168.1.100\"\nend = \"192.168.1.200\"\n{more}\n"
        )
    };
    let import = |text: &str, base: &str| {
        pihole::import(Export { settings: Some(text), ..Export::default() }, base, false).expect("possible")
    };
    let first = text(
        r#"router = "192.168.1.1"
leaseTime = "1w"
rapidCommit = true
ipv6 = true ### CHANGED, default = false
logging = true ### CHANGED, default = false
hosts = ["02:00:00:00:00:01,192.168.1.10,NAS.lan,24h", "id:printer,192.168.1.11", "id:01:02:03,192.168.1.12,cam",
  "02:00:00:00:00:02,id:*,set:x,192.168.1.13", "02:00:00:00:00:03,laptop", "02:00:00:00:00:04,ignore",
  "02:00:00:00:00:05,02:00:00:00:00:06,192.168.1.14", "02:00:00:00:00:01,192.168.1.15",
  "02:00:00:00:00:*,192.168.1.16", "02:00:00:00:00:07,192.168.1.17,a_b"]"#,
    );
    let imported = import(&first, BASE);
    let new = settings(&imported.text).expect("correct");
    let range = &new["dhcp"][0];
    let wanted = [("interface", json!("eth1")), ("range", json!(["192.168.1.100", "192.168.1.200"]))];
    for (key, value) in wanted.into_iter().chain([
        ("router", json!("192.168.1.1")),
        ("lease", json!("10080m")),
        ("rapid_commit", json!(true)),
        ("domain", json!("lan")),
    ]) {
        assert_eq!(range[key], value, "{key}");
    }
    let fixed = json!([
        {"mac": "02:00:00:00:00:01", "address": "192.168.1.10", "name": "nas"},
        {"id": "7072696e746572", "address": "192.168.1.11"},
        {"id": "01:02:03", "address": "192.168.1.12", "name": "cam"},
        {"mac": "02:00:00:00:00:02", "address": "192.168.1.13"},
    ]);
    assert_eq!(range["fixed"], fixed, "{:#?}", imported.left);
    assert_eq!(new["zone"], json!([{"name": "lan", "dhcp": true, "reverse": ["192.168.1.0/24"]}]));
    assert!(imported.taken.contains(&"1 DHCP range".into()));
    for what in [":03,laptop", ":04,ignore", ":06,192.168.1.14", "192.168.1.15", ":*,192", "a_b", "IPv6", "logging"] {
        assert!(is_left(&imported, what), "{what} is not in {:#?}", imported.left);
    }
    assert!(!is_left(&imported, "dns.interface"), "{:#?}", imported.left);
    let different = imported.different.join("\n");
    assert!(different.contains("192.168.1.13: without set:x") && different.contains("switch off that of Pi-hole"));

    // Once more: everything is there already.
    let again = import(&first, &imported.text);
    assert_eq!(settings(&again.text).expect("correct"), new);
    // What Pi-hole leaves open.
    let imported = import(&text("leaseTime = \"\"\nignoreUnknownClients = true\n").replace("eth1", ""), BASE);
    let new = settings(&imported.text).expect("correct");
    assert_eq!((&new["dhcp"][0]["lease"], &new["dhcp"][0]["known_only"]), (&json!("60m"), &json!(true)));
    let different = imported.different.join("\n");
    assert!(different.contains("eth0 is only a guess") && different.contains("no router"), "{different}");
    // The names of devices already belong to another zone.
    let base = format!("{BASE}\n[[zone]]\nname = \"home.arpa\"\ndhcp = true\n");
    let new = settings(&import(&first, &base).text).expect("correct");
    assert_eq!(new["zone"][1], json!({"name": "lan", "reverse": ["192.168.1.0/24"]}));
    // Switched off there: nothing is switched on here.
    let imported = import(&first.replace("active = true", "active = false"), BASE);
    assert!(settings(&imported.text).expect("correct")["dhcp"].is_null());
    assert!(is_left(&imported, "switched off"));
}

/// Where the other program means one name, the notation of a pattern would count for many here.
#[test]
fn a_name_from_another_program_never_becomes_a_pattern() {
    let adguard = "schema_version: 35
dns:
  upstream_dns: []
user_rules:
  - 0.0.0.0 /x/
  - 0.0.0.0 ||com^
  - 127.0.0.1 good.example
  - 192.0.2.31 ||net^ also.example
filtering:
  rewrites:
    - domain: '||org^'
      answer: 192.0.2.32
    - domain: one.example
      answer: 192.0.2.32
";
    let imported = adguard::import(adguard, BASE, true).expect("possible");
    let new = settings(&imported.text).expect("correct");
    let all = |table: &str| -> Vec<&str> {
        new[table].as_array().into_iter().flatten().filter_map(|entry| entry["match"].as_str()).collect()
    };
    assert_eq!(all("rule"), ["good.example"]);
    assert_eq!(all("redirect"), ["also.example", "one.example"]);
    for what in ["rule 0.0.0.0 /x/: ", "rule 0.0.0.0 ||com^: ", "rule 192.0.2.31 ||net^ ", "rewrite ||org^ to "] {
        assert!(is_left(&imported, what), "{what} is not in {:#?}", imported.left);
    }

    for hostile in ["/ids.exampl/", "||ds.exampl^"] {
        let (old, mut database) = (b"kids.example", DATABASE.to_vec());
        let at = database.windows(old.len()).position(|part| part == old).expect("an exact name");
        database[at..at + old.len()].copy_from_slice(hostile.as_bytes());
        let export = Export { database: Some(&database), ..Export::default() };
        let imported = pihole::import(export, BASE, true).expect("possible");
        let new = settings(&imported.text).expect("correct");
        assert!(!new["rule"].to_string().contains(hostile), "{hostile}: {}", new["rule"]);
        assert!(is_left(&imported, &format!("rule {hostile}: ")), "{hostile} is not in {:#?}", imported.left);
    }
}
