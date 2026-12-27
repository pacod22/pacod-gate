//! What the API answers, for programs and for the command line.

use std::fmt;

use pacod_gate_config::Config;
use pacod_gate_qlog::Cause;
use serde::{Deserialize, Serialize};

use crate::link::State;
use crate::update::{Attempts, Copy};

/// The entry of the configuration behind a decision.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Reason {
    /// `none`, `default`, `rule`, `list`, `zone`, `redirect`, `safe-search`,
    /// `private-address`, `network`, `firefox-canary`, `private-relay` or `designated-resolver`.
    pub kind: String,
    /// The number of the entry, counted from 1 as in messages about the configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<u32>,
    /// What the entry says. Missing if the version of the configuration is not kept any more.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

impl Reason {
    /// Names a cause with the configuration that it refers to.
    pub fn new(cause: Cause, config: Option<&Config>) -> Reason {
        let (kind, number) = match cause {
            Cause::None => ("none", None),
            Cause::Default => ("default", None),
            Cause::Rule(number) => ("rule", Some(number)),
            Cause::List(number) => ("list", Some(number)),
            Cause::Zone(number) => ("zone", Some(number)),
            Cause::Redirect(number) => ("redirect", Some(number)),
            Cause::Private => ("private-address", None),
            Cause::Network(number) => ("network", Some(number)),
            Cause::Firefox => ("firefox-canary", None),
            Cause::PrivateRelay => ("private-relay", None),
            Cause::Resolver => ("designated-resolver", None),
        };
        let index = number.unwrap_or(0) as usize;
        let text = config.and_then(|config| match cause {
            Cause::None | Cause::Default | Cause::Private | Cause::Firefox | Cause::PrivateRelay | Cause::Resolver => {
                None
            }
            Cause::Rule(_) => config.rule.get(index).map(|rule| rule.matches.clone()),
            Cause::List(_) => config.list.get(index).map(|list| list.name.clone()),
            Cause::Zone(_) => config.zone.get(index).map(|zone| zone.name.clone()),
            Cause::Redirect(_) => config.redirect.get(index).map(|entry| format!("{} to {}", entry.matches, entry.to)),
            Cause::Network(_) => config.protection.block_networks.get(index).cloned(),
        });
        // Behind the own ones, the compiler has added those for the filtered search.
        if matches!(cause, Cause::Redirect(_)) && config.is_some() && text.is_none() {
            return Reason { kind: "safe-search".into(), number: None, text: None };
        }
        Reason { kind: kind.into(), number: number.map(|number| number.saturating_add(1)), text }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.kind.as_str(), self.number, &self.text) {
            ("none", ..) => Ok(()),
            ("default", ..) => f.write_str("default of the group"),
            ("private-address", ..) => f.write_str("private address from a public server (protection.rebinding)"),
            ("firefox-canary", ..) => f.write_str("special name of Firefox (protection.firefox_canary)"),
            ("private-relay", ..) => f.write_str("special name of iCloud Private Relay (protection.private_relay)"),
            ("designated-resolver", ..) => f.write_str("special name for encrypted DNS in this network"),
            ("list" | "zone", _, Some(text)) => write!(f, "{} {}", self.kind, printable(text)),
            (kind, Some(number), Some(text)) => write!(f, "{kind} {number} ({})", printable(text)),
            (kind, Some(number), None) => write!(f, "{kind} {number} of an earlier configuration"),
            (kind, ..) => f.write_str(kind),
        }
    }
}

/// Text without anything that a terminal could obey.
pub fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

/// How a query is answered, step by step.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Explained {
    /// The version of the configuration.
    pub version: u64,
    /// The name.
    pub name: String,
    /// The query type.
    #[serde(rename = "type")]
    pub qtype: String,
    /// Who asks.
    pub client: String,
    /// The MAC address of the client, if the system knows it.
    pub mac: Option<String>,
    /// The client may ask. Otherwise it gets no answer.
    pub permitted: bool,
    /// Its group.
    pub group: String,
    /// `network`, `interface`, `mac`, `host` or `default`.
    pub recognised_by: String,
    /// Nothing is blocked for this group at the moment.
    pub paused: bool,
    /// The name itself, then every name that it leads to.
    pub steps: Vec<ExplainedStep>,
    /// `forwarded`, `cached`, `blocked`, `local`, `redirected` or `failed`, as in the log.
    pub status: String,
    /// The reason that the log names.
    pub reason: Reason,
    /// The response code, or none if the client gets no answer.
    pub code: Option<u8>,
    /// The records of the answer.
    pub answer: Vec<String>,
    /// What is wrong with the signatures of the answer (DNSSEC).
    pub problem: Option<String>,
}

/// One name on the way to an answer.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct ExplainedStep {
    /// The name.
    pub name: String,
    /// `allowed`, `blocked`, `missing`, `local`, `forwarded` or `redirected`.
    pub result: String,
    /// Why.
    pub reason: Reason,
    /// The entry of the list, if a list decides: the name itself or a parent domain.
    pub entry: Option<String>,
    /// Everything that applies too but does not decide.
    pub also: Vec<String>,
    /// It is blocked, but this does not count, because the first name is allowed on purpose.
    pub overruled: bool,
}

/// A line of the query log.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Line {
    /// Milliseconds since 1970.
    pub time: i64,
    /// Who asked, unless hidden.
    pub client: Option<String>,
    /// The name, unless hidden.
    pub name: Option<String>,
    /// The query type.
    #[serde(rename = "type")]
    pub qtype: String,
    /// `forwarded`, `cached`, `blocked`, `local`, `redirected` or `failed`.
    pub status: String,
    /// The response code.
    pub code: u8,
    /// Why.
    pub reason: Reason,
    /// How long it took, in microseconds.
    pub micros: u32,
}

/// Everything about the state of the gateway.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Status {
    /// The version of this program.
    pub program: String,
    /// The active version of the configuration.
    pub version: Option<u64>,
    /// All versions that are kept.
    pub versions: Vec<u64>,
    /// The DNS process, if it is running.
    pub dns: Option<State>,
    /// The copies of the lists.
    pub lists: Vec<ListStatus>,
    /// The last attempts to load lists.
    pub updates: Attempts,
    /// The receivers of alerts, once `control` has used them.
    pub receivers: Vec<ReceiverState>,
    /// What needs attention.
    pub messages: Vec<String>,
}

/// How a receiver of alerts is doing.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct ReceiverState {
    /// Its name.
    pub name: String,
    /// Why the last attempt failed.
    pub problem: Option<String>,
    /// Alerts that are not sent yet.
    pub waiting: usize,
    /// Alerts that were dropped, because too many were waiting.
    pub lost: u64,
}

/// What came of a test message.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Tested {
    /// The name of the receiver.
    pub name: String,
    /// Why it did not get the message.
    pub problem: Option<String>,
}

/// A subscribed list.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct ListStatus {
    /// Its name.
    pub name: String,
    /// The copy in use, if there is one.
    pub copy: Option<Copy>,
}

/// Every error of the API.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Failure {
    /// The HTTP status.
    #[serde(skip)]
    pub status: u16,
    /// What went wrong.
    pub error: String,
    /// Seconds until another attempt makes sense.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait: Option<i64>,
}

impl Failure {
    pub(crate) fn new(status: u16, error: impl fmt::Display) -> Failure {
        Failure { status, error: error.to_string(), wait: None }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&printable(&self.error))
    }
}

impl std::error::Error for Failure {}

/// A code with which somebody chooses a password.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Invited {
    /// Counts once, for 15 minutes.
    pub code: String,
    /// Where to enter it.
    pub addresses: Vec<String>,
    /// SHA-256 of the certificate, as browsers show it.
    pub fingerprint: String,
}
