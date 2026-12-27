//! `[[url_rule]]`: rules for addresses, which the gateway carries out.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use pacod_gate_wire::Name;
use serde::Deserialize;

use pacod_gate_urlmatch as urlmatch;

use crate::compile::overlap;
use crate::text::name;
use crate::{Config, Problem};

/// Most hosts with rules. All of them are in the certificate that the gateway sends to every client.
pub const MAX_HOSTS: usize = 200;

/// `[gateway]`: the process that carries out `[[url_rule]]`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    /// One IPv4 address, one IPv6 address or both, with port 443. Clients are led to them.
    pub listen: Vec<SocketAddr>,
    /// Where requests without encryption are sent on to HTTPS. Without it: the same addresses with port 80.
    pub plain: Option<Vec<SocketAddr>>,
    /// A file with the certificate authorities of the real servers. They replace those of the system.
    pub ca_file: Option<PathBuf>,
    /// `name` or `||name^`: hosts that the gateway never looks at although a rule is for them. For apps that
    /// accept only the certificate of their maker.
    #[serde(default)]
    pub no_inspection: Vec<String>,
}

impl Gateway {
    /// The hosts that nobody looks at, and whether that is also for all names below.
    pub fn exceptions(&self) -> Vec<(Name, bool)> {
        let read = |host: &String| Some((name(&bare(host)?).ok()?, host.starts_with("||")));
        self.no_inspection.iter().filter_map(read).collect()
    }

    /// Whether nobody looks at this host.
    pub fn is_exception(&self, host: &str) -> bool {
        self.no_inspection.iter().any(|entry| {
            let Some(name) = bare(entry) else { return false };
            let rest = host.strip_suffix(name.as_str());
            rest.is_some_and(|rest| rest.is_empty() || entry.starts_with("||") && rest.ends_with('.'))
        })
    }

    /// Where requests without encryption arrive.
    pub fn plain(&self) -> Vec<SocketAddr> {
        let same = || self.listen.iter().map(|address| SocketAddr::new(address.ip(), 80)).collect();
        self.plain.clone().unwrap_or_else(same)
    }

    /// The addresses for clients.
    pub fn addresses(&self) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        let v4 =
            self.listen.iter().find_map(|address| if let IpAddr::V4(own) = address.ip() { Some(own) } else { None });
        let v6 =
            self.listen.iter().find_map(|address| if let IpAddr::V6(own) = address.ip() { Some(own) } else { None });
        (v4, v6)
    }
}

/// What DNS must know about a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Steer {
    /// The number of the rule, counted from 0.
    pub number: u32,
    /// The host.
    pub host: Name,
    /// Also all names below it.
    pub below: bool,
    /// One bit for each group.
    pub groups: [u64; 4],
    /// The host is blocked for these groups where the gateway cannot look.
    pub blocks: bool,
}

/// `[[url_rule]]`
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UrlRule {
    /// `name`, or `||name^` for the name with all names below it.
    pub host: String,
    /// `/a/*.exe` or `/a/**`. Without it, and without `regex`: every path.
    pub path: Option<String>,
    /// A regular expression that is found in the path.
    pub regex: Option<String>,
    /// `name=value` or `name`, each of which must be in the query.
    #[serde(default)]
    pub query: Vec<String>,
    /// `GET`, `POST` and so on. Without an entry: all.
    #[serde(default)]
    pub methods: Vec<String>,
    /// `allow`, `block`, `redirect` or `reroute`.
    pub action: String,
    /// Where a redirection leads, or the server that answers a rerouted request.
    pub to: Option<String>,
    /// 302 (default) or 307 for a redirection. With 307, the browser sends the content of a form again.
    pub status: Option<u16>,
    /// What happens with the whole host where the gateway cannot look: `block` (default) or `allow`.
    pub fallback: Option<String>,
    /// Names of groups. Without it: all.
    pub groups: Option<Vec<String>>,
    /// The other server of `reroute` also gets cookies and logins.
    #[serde(default)]
    pub keep_login: bool,
    /// The server is in the own network. Otherwise such an address is refused.
    #[serde(default)]
    pub private: bool,
}

impl UrlRule {
    /// The rule for the matcher.
    fn matcher(&self) -> Result<urlmatch::Rule, String> {
        let action = match self.action.as_str() {
            "allow" => urlmatch::Action::Allow,
            "block" => urlmatch::Action::Block,
            "redirect" => urlmatch::Action::Redirect,
            "reroute" => urlmatch::Action::Reroute,
            _ => return Err("the action must be allow, block, redirect or reroute".into()),
        };
        Ok(urlmatch::Rule {
            host: self.host.clone(),
            path: self.path.clone(),
            regex: self.regex.clone(),
            query: self.query.clone(),
            methods: self.methods.clone(),
            action,
        })
    }

    /// Whether the whole host is blocked where the gateway cannot look.
    pub fn blocks_without_gateway(&self) -> bool {
        self.fallback.as_deref() != Some("allow")
    }

    /// The host without the signs for "and all below it".
    fn name(&self) -> Option<String> {
        bare(&self.host)
    }

    fn check(&self) -> Result<(), &'static str> {
        match (self.action.as_str(), &self.to) {
            ("redirect", Some(to)) if is_address(to) => {}
            ("redirect", _) => return Err("a redirection needs to = \"https://…\""),
            ("reroute", Some(to)) if origin(to).is_some() => {}
            ("reroute", _) => {
                return Err("a reroute needs to = \"https://name\", with a port if necessary, but without a path");
            }
            (_, Some(_)) => return Err("only a redirection or a reroute can have the entry to"),
            _ => {}
        }
        if !matches!(self.fallback.as_deref(), None | Some("block" | "allow")) {
            return Err("fallback must be block or allow");
        }
        if self.status.is_some() && self.action != "redirect" {
            return Err("only a redirection can have a status");
        }
        if !matches!(self.status, None | Some(302 | 307)) {
            return Err("the status must be 302 or 307");
        }
        if self.keep_login && self.action != "reroute" {
            return Err("only a reroute can have keep_login");
        }
        if self.private && self.action != "reroute" && self.action != "allow" {
            return Err("only allow and reroute lead to a server, so only they can have private");
        }
        Ok(())
    }
}

fn bare(host: &str) -> Option<String> {
    let name = host.strip_prefix("||").and_then(|rest| rest.strip_suffix('^'));
    urlmatch::host(name.unwrap_or(host))
}

/// An address for a browser, in characters that can be sent as they are.
fn is_address(text: &str) -> bool {
    let rest = text.strip_prefix("https://").or_else(|| text.strip_prefix("http://")).unwrap_or_default();
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let is_plain =
        text.len() <= 2048 && text.bytes().all(|byte| byte.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&byte));
    is_plain && !host.is_empty() && !host.contains('@')
}

/// Name and port of `https://name:port`.
pub fn origin(text: &str) -> Option<(String, u16)> {
    let rest = text.strip_prefix("https://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (name, port) = match rest.split_once(':') {
        Some((name, port)) => (name, port.parse().ok().filter(|port| *port > 0)?),
        None => (rest, 443),
    };
    Some((urlmatch::host(name).filter(|_| !name.contains(':'))?, port))
}

impl Config {
    /// Checks all rules for addresses. The numbers in the result are those of `self.url_rule`.
    pub fn url_rules(&self) -> Result<urlmatch::Rules, Problem> {
        let wrong = |number: usize, what: String| Problem::new(format!("url_rule {}", number + 1), what);
        let mut rules = Vec::new();
        for (number, rule) in self.url_rule.iter().enumerate() {
            rules.push(rule.matcher().map_err(|what| wrong(number, what))?);
            rule.check().map_err(|what| wrong(number, what.into()))?;
            self.mask(rule.groups.as_ref()).map_err(|what| wrong(number, what))?;
        }
        let rules = urlmatch::Rules::compile(&rules).map_err(|(number, what)| wrong(number, what))?;
        if self.url_hosts().len() > MAX_HOSTS {
            return Err(Problem::new("url_rule", format!("at most {MAX_HOSTS} hosts are possible")));
        }
        Ok(rules)
    }

    /// Checks `[gateway]`.
    pub(crate) fn gateway(&self) -> Result<(), Problem> {
        let Some(gateway) = &self.gateway else { return Ok(()) };
        let wrong = |what: &str| Err(Problem::new("gateway.listen", what));
        let families = [true, false].map(|v4| gateway.listen.iter().filter(|address| address.is_ipv4() == v4).count());
        if gateway.listen.is_empty() || families.iter().any(|count| *count > 1) {
            return wrong("one IPv4 address, one IPv6 address or both are needed");
        }
        if gateway.listen.iter().any(|address| address.ip().is_unspecified() || address.ip().is_multicast()) {
            return wrong("clients are led to this address, so it must be a certain one, such as 192.168.1.3:443");
        }
        if let Some(host) = gateway.no_inspection.iter().find(|host| bare(host).is_none()) {
            return Err(Problem::new(
                "gateway.no_inspection",
                format!("{host:?} is not a host such as a.example or ||a.example^"),
            ));
        }
        let plain = gateway.plain();
        let others = [
            ("server.listen", &self.server.listen),
            ("server.api", &self.server.api),
            ("encrypted.tls", &self.encrypted.tls),
            ("encrypted.https", &self.encrypted.https),
        ];
        for own in gateway.listen.iter().chain(&plain) {
            if let Some((place, _)) = others.iter().find(|(_, all)| all.iter().any(|other| overlap(*own, *other))) {
                return wrong(&format!("{own} is already used by {place}; the gateway needs an address of its own"));
            }
        }
        if plain.iter().any(|plain| gateway.listen.iter().any(|own| overlap(*own, *plain))) {
            return Err(Problem::new("gateway.plain", "it must not be the same as gateway.listen"));
        }
        Ok(())
    }

    /// Whether there is something to do for the gateway.
    pub fn wants_gateway(&self) -> bool {
        self.gateway.is_some() && !self.url_rule.is_empty()
    }

    /// The numbers of the groups whose addresses the gateway may look at, and the hosts for DNS.
    pub fn steering(&self) -> (Vec<u8>, Vec<Steer>) {
        let inspects = |name: &&str| self.group.iter().any(|group| group.name == **name && group.url_inspection);
        let groups = (0..=u8::MAX).zip(self.group_names()).filter(|(_, name)| inspects(name)).map(|(number, _)| number);
        let rules = (0..).zip(&self.url_rule).filter_map(|(number, rule)| {
            Some(Steer {
                number,
                host: name(&rule.name()?).ok()?,
                below: rule.host.starts_with("||"),
                groups: self.mask(rule.groups.as_ref()).ok()?,
                blocks: rule.blocks_without_gateway(),
            })
        });
        (groups.collect(), rules.collect())
    }

    /// Things about URL rules that work but are probably not meant.
    pub(crate) fn url_warnings(&self) -> Vec<Problem> {
        let mut warnings = Vec::new();
        let mut warn = |place: &str, what: &str| warnings.push(Problem::new(place, what));
        let inspects = self.group.iter().any(|group| group.url_inspection);
        if !self.url_rule.is_empty() {
            let effect = "so the fallback of each rule counts for the whole host";
            if self.gateway.is_none() {
                warn("url_rule", &format!("there is no [gateway], {effect}"));
            } else if !inspects {
                warn("url_rule", &format!("no group has url_inspection = true, {effect}"));
            }
        }
        if let Some(gateway) = &self.gateway {
            if gateway.listen.iter().any(|address| address.port() != 443) {
                warn("gateway.listen", "browsers find the gateway only with port 443");
            }
            if self.url_rule.is_empty() {
                warn("gateway", "it has nothing to do without a [[url_rule]]");
            }
        }
        warnings
    }

    /// The hosts with rules, each once and without those that are below another one. The gateway may
    /// have certificates only for these and for names below them. Exceptions are missing, unless a rule is
    /// also for names below, and the exception is not.
    pub fn url_hosts(&self) -> Vec<String> {
        let is_open = |rule: &UrlRule, name: &String| {
            let Some(gateway) = &self.gateway else { return true };
            let below = format!("x.{name}");
            !gateway.is_exception(name) || rule.host.starts_with("||") && !gateway.is_exception(&below)
        };
        let named = self.url_rule.iter().filter_map(|rule| Some((rule, rule.name()?)));
        let mut all: Vec<String> = named.filter(|(rule, name)| is_open(rule, name)).map(|(_, name)| name).collect();
        all.sort_unstable();
        all.dedup();
        let is_covered = |name: &String| {
            all.iter().any(|other| name.strip_suffix(other.as_str()).is_some_and(|rest| rest.ends_with('.')))
        };
        all.iter().filter(|name| !is_covered(name)).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(rules: &str) -> Result<Config, String> {
        let text = format!("[[upstream]]\nurl = \"udp://192.0.2.53\"\n[[group]]\nname = \"managed\"\n{rules}");
        Config::parse(&text).map_err(|problem| problem.to_string())
    }

    #[test]
    fn rules_are_checked() {
        let sound = [
            "host = \"a.example.com\"\npath = \"/tools/*.exe\"\naction = \"block\"\nfallback = \"allow\"",
            "host = \"||example.com^\"\naction = \"redirect\"\nto = \"https://b.example/new?x=1\"\nstatus = 307",
            "host = \"a.example.com\"\naction = \"reroute\"\nto = \"https://mirror.example:8443\"\nkeep_login = true",
            "host = \"a.example.com\"\nregex = \"x$\"\nmethods = [\"GET\"]\nquery = [\"a=b*\"]\naction = \"allow\"\n\
             groups = [\"managed\", \"default\"]",
        ];
        for rule in sound {
            check(&format!("[[url_rule]]\n{rule}\n")).expect(rule);
        }
        for (rule, reason) in [
            ("host = \"com\"\naction = \"block\"", "two parts"),
            ("host = \"a.b\"\naction = \"drop\"", "the action"),
            ("host = \"a.b\"\naction = \"block\"\npath = \"x\"", "begin with /"),
            ("host = \"a.b\"\naction = \"block\"\nto = \"https://a.b\"", "only a redirection"),
            ("host = \"a.b\"\naction = \"redirect\"", "needs to"),
            ("host = \"a.b\"\naction = \"redirect\"\nto = \"javascript:alert(1)\"", "needs to"),
            ("host = \"a.b\"\naction = \"redirect\"\nto = \"https:///x\"", "needs to"),
            ("host = \"a.b\"\naction = \"redirect\"\nto = \"https://a.b/\\r\\nX: y\"", "needs to"),
            ("host = \"a.b\"\naction = \"redirect\"\nto = \"https://a.b/\"\nstatus = 200", "302 or 307"),
            ("host = \"a.b\"\naction = \"reroute\"\nto = \"http://a.b\"", "needs to"),
            ("host = \"a.b\"\naction = \"reroute\"\nto = \"https://a.b/x\"", "needs to"),
            ("host = \"a.b\"\naction = \"reroute\"\nto = \"https://192.0.2.1\"", "needs to"),
            ("host = \"a.b\"\naction = \"block\"\nfallback = \"open\"", "fallback"),
            ("host = \"a.b\"\naction = \"block\"\nkeep_login = true", "keep_login"),
            ("host = \"a.b\"\naction = \"block\"\ngroups = [\"x\"]", "no group \"x\""),
        ] {
            let error = check(&format!("[[url_rule]]\n{}\n[[url_rule]]\n{rule}\n", sound[0])).expect_err(rule);
            assert!(error.starts_with("url_rule 2: ") && error.contains(reason), "{rule}: {error}");
        }
    }

    #[test]
    fn the_gateway_is_checked() {
        let rule = "[[url_rule]]\nhost = \"||a.example^\"\naction = \"block\"\ngroups = [\"managed\"]\n";
        let config =
            check(&format!("url_inspection = true\n{rule}[gateway]\nlisten = [\"192.0.2.3:443\"]\n")).expect("sound");
        assert!(config.url_warnings().is_empty(), "{:?}", config.url_warnings());
        let gateway = config.gateway.clone().expect("a gateway");
        assert_eq!(gateway.plain(), ["192.0.2.3:80".parse().expect("an address")]);
        assert_eq!(gateway.addresses(), (Some([192, 0, 2, 3].into()), None));
        let mut with = gateway.clone();
        with.no_inspection = vec!["||App.example^".into(), "b.example".into()];
        let exceptions = [("app.example", true), ("b.example", false)];
        assert_eq!(with.exceptions(), exceptions.map(|(host, below)| (name(host).expect("a name"), below)));
        for (host, is_one) in [
            ("app.example", true),
            ("x.app.example", true),
            ("xapp.example", false),
            ("b.example", true),
            ("x.b.example", false),
        ] {
            assert_eq!(with.is_exception(host), is_one, "{host}");
        }
        // Names below it still need the certificate.
        for (exception, hosts) in
            [("a.example", &["a.example"][..]), ("||a.example^", &[]), ("b.example", &["a.example"])]
        {
            let mut config = config.clone();
            with.no_inspection = vec![exception.into()];
            config.gateway = Some(with.clone());
            assert_eq!(config.url_hosts(), hosts, "{exception}");
        }
        let (groups, steer) = config.steering();
        assert_eq!(groups, [1]);
        let host = name("a.example").expect("a name");
        assert_eq!(steer, [Steer { number: 0, host, below: true, groups: [2, 0, 0, 0], blocks: true }]);
        assert_eq!(check(rule).expect("sound").url_warnings().len(), 1);

        for (rest, reason) in [
            ("listen = []", "one IPv4"),
            ("listen = [\"192.0.2.3:443\", \"192.0.2.4:443\"]", "one IPv4"),
            ("listen = [\"0.0.0.0:443\"]", "a certain one"),
            ("listen = [\"192.0.2.3:443\"]\nplain = [\"192.0.2.3:443\"]", "the same"),
            ("listen = [\"192.0.2.3:443\"]\n[server]\napi = [\"0.0.0.0:443\"]", "already used by server.api"),
            ("listen = [\"192.0.2.3:443\"]\n[server]\napi = [\"192.0.2.3:443\"]", "already used by server.api"),
            ("listen = [\"192.0.2.3:443\"]\nno_inspection = [\"a b\"]", "not a host"),
        ] {
            let error = check(&format!("[gateway]\n{rest}\n")).expect_err(rest);
            assert!(error.starts_with("gateway.") && error.contains(reason), "{rest}: {error}");
        }
    }

    #[test]
    fn hosts_for_the_certificate() {
        let rule = |host: &str| UrlRule { host: host.into(), ..UrlRule::default() };
        let hosts = ["www.example.com", "||example.net^", "a.example.net", "WWW.example.com", "badexample.net"];
        let config = Config { url_rule: hosts.map(rule).into(), ..Config::default() };
        assert_eq!(config.url_hosts(), ["badexample.net", "example.net", "www.example.com"]);
    }
}
