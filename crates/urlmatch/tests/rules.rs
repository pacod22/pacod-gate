//! Rules, and everything that somebody could try to get around them.

use pacod_gate_urlmatch::{Action, Decision, Request, Rule, Rules, host};
use proptest::prelude::*;

const HOST: &str = "www.example.com";

fn rule(action: Action, path: &str) -> Rule {
    let path = (!path.is_empty()).then(|| path.to_string());
    Rule { host: HOST.into(), path, regex: None, query: vec![], methods: vec![], action }
}

fn compile(rules: &[Rule]) -> Rules {
    Rules::compile(rules).expect("sound rules")
}

fn ask(rules: &Rules, target: &[u8], blocked: bool) -> Decision {
    rules.decide(&Request { host: HOST, methods: &["GET"], target }, blocked, |_| true)
}

/// One rule that blocks; tells whether the target gets through.
fn passes(pattern: &str, target: &[u8]) -> bool {
    ask(&compile(&[rule(Action::Block, pattern)]), target, false) == Decision::Domain
}

#[test]
fn patterns() {
    for (pattern, target, matches) in [
        ("/tools/*.exe", "/tools/setup.exe", true),
        ("/tools/*.exe", "/tools/setup.exe?a=1", true),
        ("/tools/*.exe", "/tools/setup.zip", false),
        ("/tools/*.exe", "/tools/old/setup.exe", false),
        ("/tools/**/*.exe", "/tools/old/older/setup.exe", true),
        ("/tools/**/*.exe", "/tools/setup.exe", true),
        ("/legacy/**", "/legacy", true),
        ("/legacy/**", "/legacy/", true),
        ("/legacy/**", "/legacy/a/b", true),
        ("/legacy/**", "/legacy2/a", false),
        ("/a/*", "/a/", false),
        ("/a", "/a/", true),
        ("/", "/", true),
        ("/", "/a", false),
        ("/**", "/", true),
        ("/a b", "/a%20b", true),
        ("/a%20b", "/a%20b", true),
        ("/ä*", "/%C3%A4rger", true),
        ("/*a*b*c", "/xxaxxbxxabxxc", true),
        ("/**/x/**/y", "/x/a/x/b/y", true),
        ("/**/x/**/y", "/x/a/x/b/z", false),
    ] {
        assert_eq!(!passes(pattern, target.as_bytes()), matches, "{pattern} and {target}");
    }
}

/// The collection for "known evasion patterns are blocked" in PLAN.md.
#[test]
fn tricks_do_not_help() {
    let pattern = "/admin/*.php";
    for target in [
        "/admin/a.php",
        // Encoded once, twice, three times, and in part.
        "/%61dmin/a.php",
        "/admin%2fa.php",
        "/admin%2Fa%2ephp",
        "/%2561dmin/a.php",
        "/admin%252fa.php",
        "/%25%36%31dmin/a.php",
        "/%252561dmin/a.php",
        // Directories.
        "/./admin/a.php",
        "/x/../admin/a.php",
        "/x/%2e%2e/admin/a.php",
        "/x/%2e./admin/a.php",
        "/x/%252e%252e/admin/a.php",
        "/admin/./a.php",
        "/../../admin/a.php",
        "/x%2f../admin/a.php",
        "/x%2f..%2fadmin%2fa.php",
        "/admin/b/../a.php",
        "/admin/a.php/.",
        "/admin/a.php/b/..",
        // First the directories, then decoding, and the other way round.
        "/admin/x%2f../../admin/a.php",
        "/x/..%2f/admin/a.php",
        "/admin/b%2f../a%2ephp",
        // Slashes.
        "//admin/a.php",
        "/admin//a.php",
        "/admin///a.php/",
        "/admin\\a.php",
        "\\admin/a.php",
        "/admin%5ca.php",
        "/x\\..\\admin\\a.php",
        "/x/..\\admin/a.php",
        // Parameters of a segment.
        "/admin;/a.php",
        "/admin;x=1/a.php;y=2",
        "/x/..;/admin/a.php",
        "/x/..;a=b/admin/a.php",
        "/admin%3bx/a.php",
        "/;x/admin/a.php",
        // Names in Windows.
        "/admin/a.php.",
        "/admin/a.php%20",
        "/admin/a.php...%20.",
        "/admin./a.php",
        "/admin/a.php::$DATA",
        "/ADMIN/A.PHP",
        "/Admin/a.Php",
        // Old notations.
        "/admin%c0%afa.php",
        "/x/%c0%ae%c0%ae/admin/a.php",
        "/x/%e0%80%ae%e0%80%ae/admin/a.php",
        "/admin%u002fa.php",
        "/%u0061dmin/a.php",
        "/%uff41dmin/a.php",
        "/%EF%BD%81dmin/a.php",
        "/admin%25c0%25afa.php",
        // An encoded end.
        "/admin/a.php%3f",
        "/admin/a.php%3fx/y",
        "/admin/a.php%23",
        "/admin/a.php%253fx",
        // Control characters and broken forms are refused.
        "/admin/a.php%00",
        "/admin/a.php%00.jpg",
        "/admin/a%0a.php",
        "/ad%09min/a.php",
        "/admin/a.php%2500.jpg",
        "/admin/a.php#x",
        "admin/a.php",
        "*",
        "",
    ] {
        assert!(!passes(pattern, target.as_bytes()), "{target} gets through");
    }
    // The same without any encoding, and invalid UTF-8.
    assert!(!passes(pattern, b"/admin\xc0\xafa.php"));
    assert!(!passes(pattern, b"/admin/\xff.php"));
    assert!(!passes(pattern, b"/admin/%ff.php"));
}

#[test]
fn ordinary_addresses_are_not_touched() {
    for target in [
        "/",
        "/administration/a.php",
        "/admin/a.phpx",
        "/a.php?file=/admin/a.php",
        "/search?q=100%&text=line%0Aline&x=%25%32%30",
        "/wiki/C%2B%2B_(language)",
        "/a;b=1/c,d;e/@f:g!$&'()*+",
        "/%E4%BD%A0%E5%A5%BD/100%25%20sure",
        "/login?next=https%3A%2F%2Fwww.example.com%2Fa%3Fb%3D1%2526c%253D2",
        "/files/https://www.example.com//x/../y",
    ] {
        assert!(passes("/admin/*.php", target.as_bytes()), "{target} does not get through");
    }
}

#[test]
fn allowed_paths_open_nothing_else() {
    let rules = compile(&[rule(Action::Allow, "/public/**")]);
    for target in ["/public/a", "/public/a%20b?x=%0A", "/public//a", "/public/a;b", "/public/"] {
        assert_eq!(ask(&rules, target.as_bytes(), true), Decision::Rule(0), "{target}");
    }
    for target in
        ["/a", "/public/../a", "/public/%2e%2e/a", "/public/..;/a", "/public%2f..%2fa", "/x/../public/a", "/Public/a"]
    {
        assert_eq!(ask(&rules, target.as_bytes(), true), Decision::Domain, "{target}");
    }
}

#[test]
fn the_first_rule_decides_and_doubt_makes_it_stricter() {
    let rules = compile(&[
        rule(Action::Allow, "/a/b/**"),
        rule(Action::Redirect, "/a/**"),
        rule(Action::Reroute, "/r/**"),
        rule(Action::Block, "/r/x/**"),
        rule(Action::Block, "/z"),
    ]);
    for (target, number) in [
        ("/a/b/c", Some(0)),
        ("/a/c", Some(1)),
        ("/r/x/y", Some(2)),
        ("/z", Some(4)),
        ("/other", None),
        // Allowed or redirected: redirected.
        ("/a/b/../c", Some(1)),
        // Rerouted or blocked: blocked.
        ("/r/../z", Some(4)),
        ("/r//x/../y/../../z", Some(3)),
    ] {
        let expected = number.map_or(Decision::Domain, Decision::Rule);
        assert_eq!(ask(&rules, target.as_bytes(), false), expected, "{target}");
    }
    // Rules that do not count for a client are not there.
    let request = Request { host: HOST, methods: &["GET"], target: b"/a/b/c" };
    assert_eq!(rules.decide(&request, false, |number| number != 0), Decision::Rule(1));
    assert_eq!(rules.decide(&request, false, |_| false), Decision::Domain);
}

#[test]
fn parameters_and_methods() {
    let mut own = rule(Action::Block, "/get");
    own.query = vec!["file=*.exe".into(), "raw".into()];
    let rules = compile(&[own.clone()]);
    for (query, blocked) in [
        ("file=a.exe&raw", true),
        ("raw=1&x=2&file=a.exe", true),
        ("file=a.exe", false),
        ("file=a.zip&raw", false),
        ("profile=a.exe&raw", false),
        ("file=a%2eexe&raw", true),
        ("f%69le=a.exe&raw", true),
        ("file=a.zip&file=a.exe&raw", true),
        ("file=a.exe&file=a.zip&raw", true),
        ("file=a%252eexe&raw", true),
        ("FILE=A.EXE&raw", true),
        ("file[]=a.exe&raw", true),
        ("+file=a.exe&raw", true),
        ("x=1;file=a.exe&raw", true),
        ("x=1%26file%3da.exe%26raw", true),
    ] {
        let decision = ask(&rules, format!("/get?{query}").as_bytes(), false);
        assert_eq!(decision != Decision::Domain, blocked, "{query}");
    }
    // To open something, every value must be right.
    own.action = Action::Allow;
    let rules = compile(&[own]);
    assert_eq!(ask(&rules, b"/get?file=a+b.exe&raw&other=1", true), Decision::Rule(0));
    for query in ["file=a.exe&file=b.zip&raw", "file=a.exe;x=.zip&raw", "file[]=a.exe&raw", "file=a.exe"] {
        assert_eq!(ask(&rules, format!("/get?{query}").as_bytes(), true), Decision::Domain, "{query}");
    }

    let mut own = rule(Action::Block, "");
    own.methods = vec!["GET".into(), "DELETE".into()];
    let rules = compile(&[own]);
    let decide = |methods: &[&str]| rules.decide(&Request { host: HOST, methods, target: b"/" }, false, |_| true);
    for methods in [&["GET"][..], &["HEAD"], &["DELETE"], &["delete"], &["POST", "DELETE"]] {
        assert_eq!(decide(methods), Decision::Rule(0), "{methods:?}");
    }
    assert_eq!(decide(&["POST"]), Decision::Domain);
}

#[test]
fn regular_expressions() {
    let mut own = rule(Action::Block, "/v/**");
    own.regex = Some(r"/[0-9]{4}\.(zip|rar)$".into());
    let rules = compile(&[own.clone()]);
    for (target, blocked) in [
        ("/v/2026.zip", true),
        ("/v/%32026.ZIP", true),
        ("/v/2026.zip/..", false),
        ("/v/206.zip", false),
        ("/w/2026.zip", false),
    ] {
        assert_eq!(ask(&rules, target.as_bytes(), false) != Decision::Domain, blocked, "{target}");
    }
    for wrong in ["(", r"(a)\1", "a{1000}{1000}", &"a".repeat(600)] {
        own.regex = Some(wrong.into());
        assert!(Rules::compile(std::slice::from_ref(&own)).is_err(), "{wrong}");
    }
}

#[test]
fn hosts() {
    for (text, expected) in [
        ("www.example.com", Some("www.example.com")),
        ("WWW.Example.COM", Some("www.example.com")),
        ("www.example.com.", Some("www.example.com")),
        ("www.example.com:443", Some("www.example.com")),
        ("www.example.com.:443", Some("www.example.com")),
        ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
        ("www.example.com:8443", None),
        ("www.example.com:", None),
        ("www.example.com..", None),
        (".example.com", None),
        ("user@www.example.com", None),
        ("www.example.com/x", None),
        ("www.example.com%2ex", None),
        ("www.example.com\t", None),
        ("bücher.example", None),
        ("192.0.2.1", None),
        ("0xc0000201", None),
        ("192.0.2.0x1", None),
        ("3221225985", None),
        ("[2001:db8::1]", None),
        ("", None),
    ] {
        assert_eq!(host(text).as_deref(), expected, "{text}");
    }

    let mut rules = vec![rule(Action::Block, "/1"); 4];
    for (rule, host) in rules.iter_mut().zip(["||example.com^", "www.example.com", "||www.example.com^", "example.com"])
    {
        rule.host = host.into();
    }
    let rules = compile(&rules);
    assert_eq!(rules.of_host("www.example.com"), [0, 1, 2]);
    assert_eq!(rules.of_host("a.www.example.com"), [0, 2]);
    assert_eq!(rules.of_host("example.com"), [0, 3]);
    assert!(rules.of_host("badexample.com").is_empty());
}

#[test]
fn wrong_rules_are_refused() {
    let sound = rule(Action::Block, "/a");
    let mut wrong = Vec::new();
    for host in ["", "com", "||com^", "*.example.com", "https://example.com", "example.com:443", "192.0.2.1"] {
        wrong.push(Rule { host: host.into(), ..sound.clone() });
    }
    let long = format!("/{}", "a".repeat(600));
    for path in
        ["a", "/a?b=1", "/a#b", "/a//b", "/a/../b", "/a/x**", "/a%2fb", "/a%2ab", "/a%00", &long, "/*a*a*a*a*a*a*a*a*a"]
    {
        wrong.push(rule(Action::Block, path));
    }
    for query in ["", "=1", "a*=1", "a=%2f", "a=1&b=2"] {
        wrong.push(Rule { query: vec![query.into()], ..sound.clone() });
    }
    for method in ["", "get", "GET POST"] {
        wrong.push(Rule { methods: vec![method.into()], ..sound.clone() });
    }
    wrong.push(Rule { query: vec!["a".into(); 17], ..sound.clone() });
    for rule in wrong {
        let result = Rules::compile(&[sound.clone(), rule.clone()]);
        assert!(result.is_err_and(|(number, text)| number == 1 && !text.is_empty()), "{rule:?}");
    }
    let many = vec![Rule { regex: Some("a".into()), ..sound }; 33];
    assert_eq!(Rules::compile(&many).expect_err("too many").0, 32);
}

#[test]
fn work_has_a_limit() {
    let rules = compile(&[rule(Action::Block, "/**/a*a*a*a*b/**/c")]);
    let long = |part: &str, count: usize| format!("/{}", part.repeat(count)).into_bytes();
    let start = std::time::Instant::now();
    for target in [
        long("a", 8000),
        long("a/", 4000),
        long("%25", 2600),
        long("%2525252525", 700),
        long("../;%5c/", 1000),
        long(".;/%2e", 1300),
        long("a/%2e%2e;/", 800),
        [b"/?".to_vec(), long("a&", 4000)].concat(),
        [b"/?".to_vec(), long("%2525%26+", 800)].concat(),
    ] {
        ask(&rules, &target, false);
    }
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    assert!(matches!(ask(&rules, &long("a", 9000), false), Decision::Refused(_)));
}

fn strictness(decision: Decision, rules: &[Rule], blocked: bool) -> u8 {
    match decision {
        Decision::Refused(_) => 4,
        Decision::Rule(number) => match rules[number].action {
            Action::Block => 3,
            Action::Redirect => 2,
            Action::Reroute => 1,
            Action::Allow => 0,
        },
        Decision::Domain => 3 * u8::from(blocked),
    }
}

/// Writes the same path in another way, as an attacker would.
fn disguise(path: &str, tricks: &[(u8, u8)]) -> Vec<u8> {
    let mut out: Vec<u8> = path.into();
    for (kind, place) in tricks {
        let place = usize::from(*place) % out.len().max(1);
        let slash = (0..out.len()).cycle().skip(place).take(out.len()).find(|at| out[*at] == b'/').unwrap_or(0);
        let after_dot = slash > 0 && out[slash - 1] == b'.';
        let mut insert = |at: usize, text: &[u8]| drop(out.splice(at..at, text.iter().copied()));
        match kind % 9 {
            0 | 1 if place > 0 => {
                let encoded = format!("%{:02x}", out[place]);
                drop(out.splice(place..=place, encoded.bytes()));
            }
            2 => insert(slash, b"/x/.."),
            3 => insert(slash, b"/."),
            4 => insert(slash, b"/"),
            5 if slash > 0 => insert(slash, b";v=1"),
            6 if slash > 0 => out[slash] = b'\\',
            7 => insert(slash, b"/x/..;"),
            // After a dot this would be another name.
            8 if slash > 0 && !after_dot => insert(slash, b"."),
            _ => {}
        }
    }
    out
}

fn some_rules() -> impl Strategy<Value = Vec<Rule>> {
    let action = prop::sample::select(vec![Action::Allow, Action::Reroute, Action::Redirect, Action::Block]);
    let path =
        prop::sample::select(vec!["/a/**", "/a/b", "/a/*", "/**", "/b/*.c", "/A/**", "/a/b/c", "/x/**", "/**/c"]);
    prop::collection::vec((action, path).prop_map(|(action, path)| rule(action, path)), 1..5)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4000, failure_persistence: None, ..ProptestConfig::default() })]

    /// No other spelling of an address leads to a less strict decision.
    #[test]
    fn another_spelling_is_never_treated_better(
        rules in some_rules(),
        path in "(/[abc]{1}(\\.c)?){1,4}",
        tricks in prop::collection::vec((any::<u8>(), any::<u8>()), 1..6),
        blocked in any::<bool>(),
    ) {
        let compiled = compile(&rules);
        let other = disguise(&path, &tricks);
        let plain = strictness(ask(&compiled, path.as_bytes(), blocked), &rules, blocked);
        let disguised = strictness(ask(&compiled, &other, blocked), &rules, blocked);
        prop_assert!(disguised >= plain, "{} becomes {}", path, other.escape_ascii());
    }

    #[test]
    fn any_bytes_get_an_answer(rules in some_rules(), target in prop::collection::vec(any::<u8>(), 0..200)) {
        ask(&compile(&rules), &target, true);
        ask(&compile(&rules), &[b"/", &target[..]].concat(), false);
    }
}
