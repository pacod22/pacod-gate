//! What the gateway does with which address: the rules, ready for use.

use std::collections::HashSet;
use std::net::IpAddr;

use hyper::Uri;
use hyper::header::HeaderValue;
use pacod_gate_config::{self as config, Config, UrlRule, origin};
use pacod_gate_urlmatch::{Decision, Request, Rules};

use crate::server::Verdict;

/// A server on the other side.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Target {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// It may be in a private network.
    pub(crate) private: bool,
    /// A rule allows it, so the policy for domains does not count. Part of the key for connections: one
    /// that was opened for an allowed address must not serve the others.
    pub(crate) open: bool,
}

/// What a client gets.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Way {
    /// The answer of this server. `foreign`: it is not the one that the client believes, and so it gets
    /// neither cookies nor logins, unless the rule says so.
    Server { target: Target, foreign: bool, keep_login: bool },
    /// Another address.
    Elsewhere { status: u16, to: HeaderValue },
    /// A page that says why not.
    Blocked { reason: String },
    /// The request itself is not acceptable.
    Refused { reason: &'static str },
}

/// The rules of one version of the configuration.
#[derive(Debug)]
pub struct Plan {
    rules: Rules,
    entries: Vec<UrlRule>,
    /// Hosts with rules that may be in a private network.
    private: HashSet<usize>,
    /// Own addresses. A connection to one of them would come back.
    own: Vec<IpAddr>,
    /// With the hosts that nobody looks at.
    gateway: Option<config::Gateway>,
}

impl Plan {
    /// Takes the rules of a checked configuration. `own` are the addresses of this gateway.
    pub fn new(config: &Config, own: Vec<IpAddr>) -> Result<Plan, String> {
        let rules = config.url_rules().map_err(|problem| problem.to_string())?;
        let private = (0..config.url_rule.len()).filter(|number| config.url_rule[*number].private).collect();
        Ok(Plan { rules, entries: config.url_rule.clone(), private, own, gateway: config.gateway.clone() })
    }

    /// Whether an address is one of the gateway itself.
    pub(crate) fn is_own(&self, address: IpAddr) -> bool {
        self.own.contains(&address.to_canonical())
    }

    /// Whether nobody looks at this host. A client that still remembers the address of the gateway for it gets
    /// no connection, instead of one that is inspected.
    pub(crate) fn is_exception(&self, host: &str) -> bool {
        self.gateway.as_ref().is_some_and(|gateway| gateway.is_exception(host))
    }

    /// Whether there are rules for a host, and no exception.
    pub(crate) fn covers(&self, host: &str) -> bool {
        !self.is_exception(host) && !self.rules.of_host(host).is_empty()
    }

    /// The rule with this number, as text for the log: its action, and its host with the path.
    pub(crate) fn describe(&self, number: usize) -> (String, String) {
        let Some(rule) = self.entries.get(number) else { return Default::default() };
        let path = rule.path.as_deref().or(rule.regex.as_deref()).unwrap_or_default();
        (rule.action.clone(), format!("{}{path}", rule.host).chars().take(200).collect())
    }

    /// Decides about a request of this client. Also returns the number of the rule, if there is one.
    pub(crate) fn decide(&self, request: &Request, client: &Verdict) -> (Way, Option<usize>) {
        let blocked = client.blocked.as_deref();
        let applies = |number: usize| {
            let groups = self.entries.get(number).and_then(|rule| rule.groups.as_ref());
            groups.is_none_or(|groups| groups.contains(&client.group))
        };
        let server = |open| Way::Server {
            target: Target {
                host: request.host.into(),
                port: 443,
                private: self.rules.of_host(request.host).iter().any(|number| self.private.contains(number)),
                open,
            },
            foreign: false,
            keep_login: true,
        };
        // As without the gateway: a pause ends all rules.
        if client.paused {
            return (server(true), None);
        }
        let number = match self.rules.decide(request, blocked.is_some(), applies) {
            Decision::Refused(reason) => return (Way::Refused { reason }, None),
            Decision::Domain => {
                let way = match blocked {
                    Some(reason) => Way::Blocked { reason: reason.into() },
                    None => server(false),
                };
                return (way, None);
            }
            Decision::Rule(number) => number,
        };
        let rule = &self.entries[number];
        let to = rule.to.as_deref().unwrap_or_default();
        let way = match rule.action.as_str() {
            "allow" => Some(server(true)),
            "redirect" => {
                let status = rule.status.unwrap_or(302);
                HeaderValue::from_str(to).ok().map(|to| Way::Elsewhere { status, to })
            }
            "reroute" => origin(to).map(|(host, port)| Way::Server {
                target: Target { host, port, private: rule.private, open: true },
                foreign: true,
                keep_login: rule.keep_login,
            }),
            _ => None,
        };
        // Everything else, also what cannot happen after the check of the configuration.
        let blocked = || Way::Blocked { reason: format!("url_rule {} for {}", number + 1, rule.host) };
        (way.unwrap_or_else(blocked), Some(number))
    }
}

/// Path and query exactly as the client has sent them.
pub(crate) fn target_of(uri: &Uri) -> &[u8] {
    uri.path_and_query().map_or(&[], |target| target.as_str().as_bytes())
}
