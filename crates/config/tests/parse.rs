//! Correct files are understood, wrong ones are refused at the right place.
#![forbid(unsafe_code)]

use pacod_gate_config::Config;

const UPSTREAM: &str = "[[upstream]]\nurl = \"udp://192.0.2.53\"\n";

/// Everything that release 0.1 knows, as in PLAN.md.
const FULL: &str = r#"
[server]
listen       = ["0.0.0.0:53", "[::]:53"]
clients      = ["192.168.0.0/16", "fd00::/8"]
block_answer = "null"

[[upstream]]
url          = "udp://9.9.9.9"

[[group]]
name         = "managed"
clients      = ["192.168.1.0/26", "mac:02:00:00:00:00:01", "host:laptop"]
lists        = ["threats", "good"]
safe_search  = true
youtube      = "strict"

[[group]]
name         = "default"
lists        = ["threats"]

[[group]]
name         = "iot"
clients      = ["if:vlan30"]
default      = "block"
block_answer = "nxdomain"

[[list]]
name         = "threats"
url          = "https://lists.example/tif.txt"
action       = "block"

[[list]]
name         = "good"
url          = "https://lists.example/good.txt"
action       = "allow"

[[rule]]
match        = '/^ads?[0-9]*\./'
types        = ["A", "AAAA", "TYPE65"]
invert       = false
action       = "block"
answer       = "refused"
groups       = ["default"]

[[zone]]
name         = "home.arpa"
reverse      = ["192.168.1.0/24"]
groups       = ["default", "managed"]

[[zone]]
name         = "office.internal"
forward      = "192.168.1.1"
hidden       = "nxdomain"

[[record]]
name         = "_ldap._tcp.home.arpa"
type         = "SRV"
data         = "0 5 389 server.home.arpa"

[[redirect]]
match        = "||old-wiki.example.com^"
to           = "wiki.home.arpa"
"#;

#[test]
fn a_full_file_is_understood() {
    let config = Config::parse(FULL).expect("correct");
    assert_eq!(
        config.settings().expect("correct").upstream,
        ["9.9.9.9:53".parse::<std::net::SocketAddr>().expect("an address").into()]
    );
    assert_eq!(config.warnings().iter().map(ToString::to_string).collect::<Vec<_>>().len(), 1, "host name and zone");
}

#[test]
fn a_short_file_is_enough() {
    Config::parse(UPSTREAM).expect("correct");
}

#[test]
fn mistakes_are_found_and_named() {
    let group = |text: &str| format!("[[group]]\nname = \"g\"\n{text}");
    let rule = |text: &str| format!("[[rule]]\n{text}");
    let zone = |text: &str| format!("[[zone]]\nname = \"a.internal\"\n{text}");
    let receiver = |text: &str| format!("[[receiver]]\nname = \"r\"\n{text}");
    let list = |action: &str, alert: &str| {
        format!("[[list]]\nname = \"a\"\nurl = \"https://x\"\naction = \"{action}\"\nalert = \"{alert}\"")
    };
    for (text, expected) in [
        ("lissten = 1".into(), "line 1: unknown field `lissten`"),
        ("[server]\nblock_answer = \"no\"".into(), "server.block_answer"),
        ("[server]\nblock_answer = \"address\"".into(), "server.block_address"),
        ("[server]\nlisten = []".into(), "server.listen"),
        ("[server]\nclients = [\"192.168.1.1/24\"]".into(), "server.clients: the address has bits after"),
        ("[server]\ncache_mb = 0".into(), "server.cache_mb"),
        ("[server]\ntrust_anchors = [\"x\"]".into(), "server.trust_anchors"),
        ("[server]\ntime_servers = [\"*.a\"]".into(), "server.time_servers"),
        ("[encrypted]\ntls = [\"0.0.0.0:853\"]".into(), "encrypted.name: the name in the certificate is needed"),
        ("[encrypted]\nannounce = false\ntls = [\"192.0.2.1:53\"]".into(), "encrypted.tls: an address with this port"),
        (
            "[server]\napi = [\"0.0.0.0:53\"]".into(),
            "server.api: an address with this port is already used by server.listen",
        ),
        (
            "[server]\napi = [\"192.0.2.1:443\"]\n[encrypted]\nannounce = false\nhttps = [\"0.0.0.0:443\"]".into(),
            "encrypted.https: an address with this port is already used by server.api",
        ),
        ("[server]\napi_names = [\"Gate.example\"]".into(), "server.api_names: a name has small letters"),
        ("[server]\napi_names = [\"gate.example:443\"]".into(), "server.api_names: a name has small letters"),
        (
            "[oidc]\nissuer = \"http://a.example\"\nclient_id = \"a\"\nsecond_factor = \"mfa\"".into(),
            "oidc.issuer: it must start",
        ),
        (
            "[oidc]\nissuer = \"https://a.example/?b\"\nclient_id = \"a\"\nsecond_factor = \"mfa\"".into(),
            "oidc.issuer: it must start",
        ),
        (
            "[oidc]\nissuer = \"https://a.example\"\nclient_id = \"\"\nsecond_factor = \"mfa\"".into(),
            "oidc.client_id: it must have",
        ),
        (
            "[oidc]\nissuer = \"https://a.example\"\nclient_id = \"a\"\nsecond_factor = \"\"".into(),
            "oidc.second_factor: it must be",
        ),
        ("[oidc]\nissuer = \"https://a.example\"\nclient_id = \"a\"".into(), "missing field `second_factor`"),
        ("[server]\napi_names = [\"\"]".into(), "server.api_names: a name has small letters"),
        ("[encrypted]\nannounce = false\nquic = [\"[::1]:53\"]".into(), "encrypted.quic: an address with this port"),
        (
            "[encrypted]\nannounce = false\ntls = [\"192.0.2.1:853\"]\nhttps = [\"192.0.2.1:853\"]".into(),
            "encrypted.https: an address with this port is already used by encrypted.tls",
        ),
        ("[protection]\nprivate_names = [\"*.a\"]".into(), "protection.private_names"),
        ("[protection]\nblock_networks = [\"1.2.3.4/8\"]".into(), "protection.block_networks: the address has bits"),
        (format!("[protection]\nblock_networks = [{}]", "\"1.2.3.4\",".repeat(257)), "at most 256"),
        ("[[upstream]]\nurl = \"tls://dns.quad9.net\"".into(), "upstream 1: it is not the IP address"),
        ("[[upstream]]\nurl = \"tls://9.9.9.9\"\nca = \"x\"".into(), "upstream 1: ca contains no"),
        ("[[upstream]]\nurl = \"udp://9.9.9.9\"\n[[upstream]]\nurl = \"tls://9.9.9.9\"".into(), "without encryption"),
        ("[[upstream]]\nurl = \"9.9.9.9\"".into(), "upstream 1"),
        ("[[upstream]]\nurl = \"udp://0.0.0.0\"".into(), "upstream 1"),
        (group("lists = [\"x\"]"), "group g: there is no list \"x\""),
        (group("clients = [\"mac:1\"]"), "MAC address"),
        (group("clients = [\"10.0.0.1/8\"]"), "bits after the prefix"),
        (group("youtube = \"on\""), "strict or moderate"),
        (group("[[group]]\nname = \"g\""), "two groups"),
        ("[[group]]\nname = \"G x\"".into(), "a name must consist"),
        ("[[list]]\nname = \"a\"\nurl = \"http://x\"\naction = \"block\"".into(), "list 1: its address must start"),
        ("[[list]]\nname = \"../a\"\nurl = \"https://x\"\naction = \"block\"".into(), "list 1: its name"),
        (rule("match = \"a.example\"\naction = \"no\""), "rule 1: it must be allow or block"),
        (rule("match = \"*.example\"\naction = \"block\""), "a character that no name has"),
        (rule("match = \"||a.example\"\naction = \"block\""), "a ^ is missing"),
        (rule("match = \"a.example\"\naction = \"allow\"\nanswer = \"null\""), "has no answer"),
        (rule("match = \"a.example\"\naction = \"block\"\nanswer = \"b.example\""), "use [[redirect]]"),
        (rule("match = \"a.example\"\naction = \"block\"\ninvert = true"), "regular expression"),
        (rule("match = \"/a/\"\naction = \"block\"\ntypes = [\"a\"]"), "query type is unknown"),
        (rule("match = \"a.example\"\naction = \"block\"\ngroups = [\"x\"]"), "there is no group \"x\""),
        (rule("match = \"a.example\"\naction = \"block\"\ngroups = []"), "is empty"),
        (zone("hidden = \"no\""), "zone a.internal: hidden"),
        (zone("forward = \"x\""), "forward is not an address"),
        ("[[zone]]\nname = \"a.local\"".into(), "home.arpa or internal"),
        ("[[record]]\nname = \"a.example\"\ntype = \"A\"\ndata = \"x\"".into(), "record 1: it is not an IPv4"),
        ("[[redirect]]\nmatch = \"a.example\"\nto = \"a.example\"".into(), "redirect 1: it leads to itself"),
        (receiver(""), "receiver 1: either url or url_file"),
        (receiver("url = \"tls://a\"\nurl_file = \"/a\""), "either url or url_file"),
        (receiver("url = \"http://a.example\""), "must start with udp://"),
        (receiver("url = \"https://\""), "address of the webhook is wrong"),
        (receiver("url = \"udp://a.example:0\""), "a host and a port"),
        (receiver("url = \"udp://0.0.0.0\""), "a host and a port"),
        (receiver("url = \"udp://\""), "a host and a port"),
        (receiver("url_file = \"a\""), "complete path"),
        (receiver("url = \"tls://a\"\ntoken_file = \"/a\""), "only a webhook has a token"),
        (receiver("url = \"tcp://a\"\nca = \"x\""), "ca is only for"),
        (receiver("url = \"tls://a\"\nlevel = \"high\""), "level must be"),
        (receiver("url = \"https://a\"\nqueries = true"), "only to syslog"),
        (receiver("url = \"udp://a\"\nqueries = true"), "only with tls://"),
        (receiver("url = \"tcp://a\"\naudit = true"), "the audit log leaves the own network only with"),
        (receiver("url = \"tls://a\"\nqueries = true\n[log]\nlevel = \"off\""), "needs the query log"),
        (receiver("url = \"tls://a\"\n[[receiver]]\nname = \"r\"\nurl = \"tls://b\""), "same name"),
        ("[bypass]\ninterfaces = [\"a b\"]".into(), "bypass: interfaces must be"),
        ("[devices]\ndays = 3651".into(), "devices.days: it must be"),
        ("[detection]\nignore = [\"*.a\"]".into(), "detection.ignore: the name contains"),
        ("[bypass]\nplain = \"no\"".into(), "bypass.plain: it must be"),
        ("[bypass]\nservers = [\"::/0\"]".into(), "all addresses"),
        ("[bypass]\nexcept = [\"x\"]".into(), "bypass.except: it is not a network"),
        (list("allow", "error"), "only for a list that blocks"),
        (list("block", "high"), "alert must be"),
    ] {
        let upstream = if text.contains("[[upstream]]") { "" } else { UPSTREAM };
        let error = Config::parse(&format!("{text}\n{upstream}")).expect_err(&text).to_string();
        assert!(error.contains(expected), "{error}\nexpected: {expected}");
    }
    assert!(Config::parse("").expect_err("no upstream").to_string().contains("at least one server"));
}

/// Errors go to terminals and logs, so they must not repeat what the file contains.
#[test]
fn a_secret_is_refused_and_not_repeated() {
    for text in ["password = \"hunter2\"", "x = \"https://u:hunter2@lists.example\"", "webhook_hunter = hunter2"] {
        let error = Config::parse(&format!("{UPSTREAM}{text}")).expect_err("refused").to_string();
        assert!(!error.contains("hunter2"), "{error}");
        assert!(error.starts_with("line 3"), "{error}");
    }
}

/// In a local zone, only its own entries count.
#[test]
fn a_redirection_without_effect() {
    let zone = "[[zone]]\nname = \"home.arpa\"\n";
    for (name, warned) in [("nas.Home.arpa", true), ("||home.arpa^", true), ("nas.example", false)] {
        let redirect = format!("[[redirect]]\nmatch = \"{name}\"\nto = \"192.0.2.1\"\n");
        let config = Config::parse(&format!("{UPSTREAM}{zone}{redirect}")).expect("correct");
        let warnings = config.warnings();
        assert_eq!(warnings.iter().any(|warning| warning.to_string().starts_with("redirect 1: ")), warned, "{name}");
    }
}

/// DNS over TLS and QUIC have the same port, and that is no conflict.
#[test]
fn encrypted_servers() {
    let text = "[encrypted]\ntls = [\"0.0.0.0:853\"]\nquic = [\"0.0.0.0:853\"]\nhttps = [\"0.0.0.0:443\"]\nname = \"dns.home.arpa\"\n";
    let config = Config::parse(&format!("{text}{UPSTREAM}")).expect("correct");
    assert!(config.settings().expect("correct").announce.is_some());
    assert!(config.warnings().iter().any(|warning| warning.to_string().contains("add a [[record]]")));
    let record = "[[record]]\nname = \"DNS.home.arpa\"\ntype = \"A\"\ndata = \"192.168.1.2\"\n";
    let config = Config::parse(&format!("{text}{UPSTREAM}{record}")).expect("correct");
    assert!(config.warnings().is_empty());
}

#[test]
fn receivers() {
    use pacod_gate_config::Transport;
    for (url, transport, host, port) in [
        ("udp://192.0.2.1", Transport::Udp, "192.0.2.1", 514),
        ("tcp://192.0.2.1:1514", Transport::Tcp, "192.0.2.1", 1514),
        ("tls://[2001:db8::1]", Transport::Tls, "2001:db8::1", 6514),
        ("tls://[2001:db8::1]:7000", Transport::Tls, "2001:db8::1", 7000),
        ("tls://logs.example", Transport::Tls, "logs.example", 6514),
        ("tls://logs.example:7000", Transport::Tls, "logs.example", 7000),
    ] {
        let config = Config::parse(&format!("{UPSTREAM}[[receiver]]\nname = \"r\"\nurl = \"{url}\"\n")).expect(url);
        assert_eq!(config.receiver[0].target(), Ok((transport, host, port)), "{url}");
    }
    for (address, secret) in [
        ("url = \"https://hooks.example/services/T00000000/B00000000/abcdefghijklmnopqrstuvwx\"", true),
        ("url = \"https://hooks.example/x?key=1\"", true),
        ("url = \"https://hooks.example/alerts\"", false),
        ("url_file = \"/etc/pacod-gate/hook\"", false),
    ] {
        let config = Config::parse(&format!("{UPSTREAM}[[receiver]]\nname = \"r\"\n{address}\n")).expect(address);
        assert_eq!(config.warnings().iter().any(|warning| warning.what.contains("url_file")), secret, "{address}");
    }
}

#[test]
fn firewall_rules_cover_both_protocols() {
    use pacod_gate_config::Format;
    let config = |text: &str| Config::parse(&format!("{UPSTREAM}[bypass]\n{text}")).expect("correct");
    assert_eq!(config("").firewall(), Ok(None));
    let rules = config("interfaces = [\"br-lan\"]\nservers = [\"192.0.2.0/24\"]").firewall().expect("correct");
    let rules = rules.expect("there are some");
    let own = rules.text(Format::Own).expect("possible");
    for part in
        ["{ tcp, udp } th dport 53 redirect", "192.0.2.0/24", "ip daddr @servers4 udp", "ip6 daddr @servers6 tcp"]
    {
        assert!(own.contains(part), "{part} is missing in {own}");
    }
    // A router would otherwise cut pacod-gate off from its own servers.
    assert!(rules.text(Format::Nftables).expect_err("refused").contains("bypass.except"));
    let rules =
        config("interfaces = [\"br-lan\"]\nexcept = [\"192.168.1.2\"]\nknown_servers = false\nencrypted = false");
    let router = rules.firewall().expect("correct").expect("some").text(Format::Nftables).expect("possible");
    assert!(
        router.contains("tcp dport 53 reject") && !router.contains("redirect") && !router.contains("443"),
        "{router}"
    );
}
