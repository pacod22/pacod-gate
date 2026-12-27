//! URL normalisation and rule matching.
//!
//! Web servers do not agree on what an address means: some decode it twice, some take `\` for `/`,
//! some ignore what follows a `;`. So a request is not brought into one form that would have to be
//! the right one. [`forms`] finds every meaning that a server could see in it, and a rule matches
//! *surely* (in every meaning), *possibly* (in some) or not at all. The rules are read in their
//! order up to the first one that matches surely. Of all rules that matched until then, the strictest
//! one decides. Another spelling of the same address can only add meanings, so it never leads to a
//! less strict decision. See docs/adr/0047.
#![forbid(unsafe_code)]

mod forms;
mod pattern;
mod query;

use std::collections::HashMap;

use pattern::{Expression, Path};
use query::Parameter;

/// Longest address after the host, in bytes. Longer ones are refused.
pub const MAX_TARGET: usize = 8 << 10;
/// Most rules together.
pub const MAX_RULES: usize = 4096;
/// Most rules with a regular expression: each may need half a megabyte while it works.
const MAX_EXPRESSIONS: usize = 32;
/// Most conditions of one kind in a rule.
const MAX_CONDITIONS: usize = 16;

/// What happens with a request.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    /// It goes to the real server.
    Allow,
    /// Another server answers it.
    Reroute,
    /// The browser is sent elsewhere.
    Redirect,
    /// It is refused.
    Block,
}

/// A rule as an administrator writes it.
#[derive(Clone, Debug)]
pub struct Rule {
    /// `www.example.com`, or `||example.com^` with all names below it.
    pub host: String,
    /// `*` stands for any part of one segment, `**` for any number of segments.
    pub path: Option<String>,
    /// A regular expression that must be found in the path.
    pub regex: Option<String>,
    /// `name=value` or `name`, with `*` in the value. All of them must be there.
    pub query: Vec<String>,
    /// Any of them; none means every method.
    pub methods: Vec<String>,
    /// What happens with a request that matches.
    pub action: Action,
}

/// The part of a request that rules can see.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The name from the TLS connection, as [`host`] returns it.
    pub host: &'a str,
    /// The method. If a header names another one that the server may use instead, that one too.
    pub methods: &'a [&'a str],
    /// Path and query exactly as they are sent on.
    pub target: &'a [u8],
}

/// The answer to a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// The rule with this number decides.
    Rule(usize),
    /// No rule decides; the policy for the domain applies.
    Domain,
    /// Nobody can say what a server would make of this request. It must not be sent on.
    Refused(&'static str),
}

/// How surely something matches. The order counts: of several conditions the smallest one decides.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Match {
    No,
    Possible,
    Sure,
}

impl Match {
    /// One result out of those for every meaning.
    fn all(mut each: impl Iterator<Item = Match>) -> Match {
        let Some(first) = each.next() else { return Match::No };
        each.fold(first, |one, other| if one == other { one } else { Match::Possible })
    }

    /// The exact comparison counts fully; one that ignores the case of letters only possibly.
    fn letters(exact: bool, folded: impl FnOnce() -> bool) -> Match {
        match exact {
            true => Match::Sure,
            false if folded() => Match::Possible,
            false => Match::No,
        }
    }
}

#[derive(Debug)]
struct Compiled {
    path: Option<Path>,
    regex: Option<Expression>,
    query: Vec<Parameter>,
    methods: Vec<String>,
    action: Action,
}

#[derive(Debug, Default)]
struct Numbers {
    /// Rules for exactly this name.
    exact: Vec<usize>,
    /// Rules for this name and all below it.
    tree: Vec<usize>,
}

/// Rules ready for use. The cost of a decision depends only on the rules of one host.
#[derive(Debug, Default)]
pub struct Rules {
    hosts: HashMap<String, Numbers>,
    rules: Vec<Compiled>,
}

impl Rules {
    /// Checks and compiles rules. An error holds the number of a rule and what is wrong with it.
    pub fn compile(rules: &[Rule]) -> Result<Rules, (usize, String)> {
        let mut out = Rules::default();
        for (number, rule) in rules.iter().enumerate() {
            out.add(number, rule).map_err(|error| (number, error))?;
        }
        Ok(out)
    }

    fn add(&mut self, number: usize, rule: &Rule) -> Result<(), String> {
        if number >= MAX_RULES {
            return Err(format!("there are more than {MAX_RULES} rules"));
        }
        if rule.query.len() > MAX_CONDITIONS || rule.methods.len() > MAX_CONDITIONS {
            return Err(format!("it has more than {MAX_CONDITIONS} conditions of one kind"));
        }
        if rule.regex.is_some() && self.rules.iter().filter(|rule| rule.regex.is_some()).count() == MAX_EXPRESSIONS {
            return Err(format!("there are more than {MAX_EXPRESSIONS} regular expressions"));
        }
        let (tree, name) = match rule.host.strip_prefix("||").and_then(|rest| rest.strip_suffix('^')) {
            Some(name) => (true, name),
            None => (false, rule.host.as_str()),
        };
        // Without a port, which `host` would accept.
        let name =
            host(name).filter(|_| !name.contains(':')).ok_or("the host must be a name such as www.example.com")?;
        if !name.contains('.') {
            return Err("the host needs at least two parts, such as example.com".into());
        }
        if let Some(method) = rule.methods.iter().find(|m| m.is_empty() || !m.bytes().all(|b| b.is_ascii_uppercase())) {
            return Err(format!("\"{}\" is not a method such as GET", method.escape_debug()));
        }
        let compiled = Compiled {
            path: rule.path.as_deref().map(Path::new).transpose()?,
            regex: rule.regex.as_deref().map(Expression::new).transpose()?,
            query: rule.query.iter().map(|text| Parameter::new(text)).collect::<Result<_, _>>()?,
            methods: rule.methods.clone(),
            action: rule.action,
        };
        let numbers = self.hosts.entry(name).or_default();
        if tree { &mut numbers.tree } else { &mut numbers.exact }.push(number);
        self.rules.push(compiled);
        Ok(())
    }

    /// The numbers of all rules for a host, in their order.
    pub fn of_host(&self, host: &str) -> Vec<usize> {
        let mut found: Vec<usize> = self.hosts.get(host).map(|numbers| numbers.exact.clone()).unwrap_or_default();
        let mut name = Some(host);
        while let Some(this) = name {
            found.extend(self.hosts.get(this).iter().flat_map(|numbers| &numbers.tree));
            name = this.split_once('.').map(|(_, parent)| parent);
        }
        found.sort_unstable();
        found
    }

    /// Decides about a request. `applies` says whether a rule counts for this client, and `blocked`
    /// whether the policy for the domain would block it.
    pub fn decide(&self, request: &Request, blocked: bool, applies: impl Fn(usize) -> bool) -> Decision {
        let numbers: Vec<usize> = self.of_host(request.host).into_iter().filter(|number| applies(*number)).collect();
        if request.target.len() > MAX_TARGET {
            return Decision::Refused("the address is too long");
        }
        let (path, query) = match request.target.iter().position(|byte| *byte == b'?') {
            Some(place) => (&request.target[..place], Some(&request.target[place + 1..])),
            None => (request.target, None),
        };
        if !path.starts_with(b"/") || request.target.contains(&b'#') {
            return Decision::Refused("the address has a wrong form");
        }
        let Some(paths) = forms::of_path(path) else {
            return Decision::Refused("the path can be understood in too many ways");
        };
        let Some(query) = query::Meanings::new(query.unwrap_or_default()) else {
            return Decision::Refused("the query can be understood in too many ways");
        };

        let domain = (if blocked { Action::Block } else { Action::Allow }, Decision::Domain);
        let mut strictest: Option<(Action, Decision)> = None;
        let mut consider = |candidate: (Action, Decision)| {
            // Of two that are equally strict, the first one is named.
            if strictest.is_none_or(|(action, _)| candidate.0 > action) {
                strictest = Some(candidate);
            }
        };
        let mut open = true;
        for number in numbers {
            let rule = &self.rules[number];
            let result = rule.matches(request.methods, &paths, &query);
            if result != Match::No {
                consider((rule.action, Decision::Rule(number)));
            }
            if result == Match::Sure {
                open = false;
                break;
            }
        }
        if open {
            consider(domain);
        }
        strictest.unwrap_or(domain).1
    }
}

impl Compiled {
    fn matches(&self, methods: &[&str], paths: &[Vec<u8>], query: &query::Meanings) -> Match {
        let mut result = Match::Sure;
        if !self.methods.is_empty() {
            result = result.min(Match::all(methods.iter().map(|method| self.method(method))));
        }
        if let Some(path) = &self.path {
            result = result.min(Match::all(paths.iter().map(|form| path.matches(form))));
        }
        if let (Some(regex), true) = (&self.regex, result != Match::No) {
            result = result.min(Match::all(paths.iter().map(|form| regex.matches(form))));
        }
        for parameter in &self.query {
            if result == Match::No {
                break;
            }
            result = result.min(query.matches(parameter));
        }
        result
    }

    fn method(&self, method: &str) -> Match {
        // A server answers HEAD like GET, only without the content.
        let method = if method.eq_ignore_ascii_case("HEAD") { "GET" } else { method };
        let known = |own: &String| if own == "HEAD" { "GET" } else { own.as_str() }.to_string();
        let own: Vec<String> = self.methods.iter().map(known).collect();
        let exact = own.iter().any(|own| own == method);
        Match::letters(exact, || own.iter().any(|own| own.eq_ignore_ascii_case(method)))
    }
}

/// The name of a host in the only form that rules know: small letters, no dot at the end and no port
/// 443. Everything that is not a plain name gives `None`: addresses, other ports, user names.
pub fn host(text: &str) -> Option<String> {
    let text = text.strip_suffix(":443").unwrap_or(text);
    let text = text.strip_suffix('.').unwrap_or(text);
    let label = |label: &str| {
        let sound = label.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        sound && (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
    };
    // The last part of an IPv4 address begins with a digit, in every notation; that of a name never does.
    let last = text.rsplit('.').next().unwrap_or_default();
    let is_name = text.len() <= 253 && text.split('.').all(label) && !last.starts_with(|c: char| c.is_ascii_digit());
    is_name.then(|| text.to_ascii_lowercase())
}
