//! TOML schema and checks.
#![forbid(unsafe_code)]

mod bypass;
mod check;
mod compile;
mod dhcp;
mod edit;
pub mod import;
mod protect;
mod receiver;
mod schedule;
mod schema;
mod shared;
mod text;
mod url;

pub use bypass::{Bypass, FirewallRules, Format, MAX_RULES, NO_RULES};
pub use check::contains_secret;
pub use compile::Settings;
pub use dhcp::{Dhcp, DhcpDevice, DhcpOption, Fixed, FixedAddress, Range};
pub use edit::{Change, MAX_CHANGES, edit, settings};
pub use protect::Protected;
pub use receiver::{Checked as CheckedReceiver, Severity, Transport, webhook};
pub use schedule::Schedule;
pub use schema::Oidc;
pub use schema::{
    Config, Detection, Devices, Group, List, Log, Receiver, Record, Redirect, Rule, Server, Updates, Upstream, Zone,
};
pub use shared::{Bundle, Follow, is_same_policy, merge, shared};
pub use text::{Network, query_type, type_name};
pub use url::{Gateway, MAX_HOSTS, Steer, UrlRule, origin};

use std::fmt;

/// Longest configuration file, in bytes.
pub const MAX_CONFIG: usize = 4 << 20;

/// Why a configuration is not used. Never quotes the file, which could contain a secret by mistake.
#[derive(Clone, Debug, serde::Deserialize, PartialEq, Eq, serde::Serialize)]
pub struct Problem {
    /// The place: a line of the file, or an entry such as `rule 3`.
    pub place: String,
    /// What is wrong there.
    pub what: String,
}

impl Problem {
    pub(crate) fn new(place: impl Into<String>, what: impl Into<String>) -> Problem {
        Problem { place: place.into(), what: what.into() }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.place.is_empty() { f.write_str(&self.what) } else { write!(f, "{}: {}", self.place, self.what) }
    }
}

impl std::error::Error for Problem {}
