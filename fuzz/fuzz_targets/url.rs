#![no_main]
//! Addresses from requests, and rules from administrators.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use pacod_gate_urlmatch::{Action, Decision, Request, Rule, Rules, host};

const HOST: &str = "a.b";

fn rule(action: Action, path: &str) -> Rule {
    Rule { host: HOST.into(), path: Some(path.into()), regex: None, query: vec![], methods: vec![], action }
}

/// Only what is surely below `/a` is allowed.
static RULES: LazyLock<Rules> = LazyLock::new(|| {
    let mut query = rule(Action::Block, "/a/b/**");
    query.query = vec!["c=*d*".into()];
    let mut regex = rule(Action::Redirect, "/**");
    regex.regex = Some("[0-9]{3}x".into());
    Rules::compile(&[query, regex, rule(Action::Allow, "/a/**")]).expect("sound rules")
});

fuzz_target!(|bytes: &[u8]| {
    let request = Request { host: HOST, methods: &["GET"], target: bytes };
    if RULES.decide(&request, true, |_| true) == Decision::Rule(2) {
        assert!(bytes.starts_with(b"/a"), "allowed: {}", bytes.escape_ascii());
    }
    // The first line is a pattern, the second an expression, the third a parameter, the rest an address.
    let mut lines = bytes.splitn(4, |byte| *byte == b'\n').map(|line| str::from_utf8(line).ok());
    if let (Some(Some(path)), Some(Some(regex)), Some(Some(query)), Some(rest)) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    {
        let mut own = rule(Action::Block, path);
        own.regex = Some(regex.into()).filter(|regex: &String| !regex.is_empty());
        own.query = vec![query.into()];
        if let (Ok(rules), Some(rest)) = (Rules::compile(&[own]), rest) {
            rules.decide(&Request { target: rest.as_bytes(), ..request }, false, |_| true);
        }
    }
    if let Some(name) = str::from_utf8(bytes).ok().and_then(host) {
        assert_eq!(host(&name).as_ref(), Some(&name));
    }
});
