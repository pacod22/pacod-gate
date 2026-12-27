//! The calls of the API: from method and address to a checked value, and back.

use std::fmt::Write;
use std::net::IpAddr;

use pacod_gate_config::{MAX_CONFIG, query_type, type_name};
use pacod_gate_qlog::Status;
use pacod_gate_wire::Name;

use crate::answers::Failure;
use crate::link::MAX_PAUSE;
use crate::login::{Caller, Role};

/// Longest path with its parameters.
const MAX_PATH: usize = 4096;
/// Most queries that one search returns.
pub const MAX_LINES: usize = 10_000;
/// Most entries in each list of the statistics.
const MAX_TOP: usize = 200;

/// Something that the API can do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    /// `GET /v1/config`: the text of the active configuration.
    Config,
    /// `POST /v1/config/check`, with the text as the body.
    Check,
    /// `PUT /v1/config`, with the text as the body.
    Apply,
    /// `POST /v1/config/rollback`
    Rollback,
    /// `POST /v1/lists/update`
    Update {
        /// Accept a large change.
        confirm: bool,
    },
    /// `GET /v1/explain`
    Explain {
        /// The name.
        name: Box<Name>,
        /// The query type.
        qtype: u16,
        /// Who would ask.
        client: IpAddr,
    },
    /// `POST /v1/pause`
    Pause {
        /// Without it: all groups except strict ones.
        group: Option<String>,
        /// 0 ends the pause.
        minutes: u32,
    },
    /// `GET /v1/queries`
    Queries(Search),
    /// `GET /v1/findings`: what looks suspicious in the whole query log.
    Findings,
    /// `GET /v1/users`
    Users,
    /// `POST /v1/users/code`: a code with which this user chooses a password.
    Invite {
        /// The name.
        name: String,
        /// What the user may do. Without it, as before.
        role: Option<Role>,
    },
    /// `DELETE /v1/users`
    RemoveUser {
        /// The name.
        name: String,
    },
    /// `GET /v1/status`
    Status,
    /// `POST /v1/alerts/test`: sends a message to every receiver.
    TestAlert,
    /// `GET /v1/statistics`
    Statistics {
        /// Entries in each list.
        count: usize,
    },
    /// `GET /metrics`
    Metrics,
}

/// Which lines of the query log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Search {
    /// Only from this client.
    pub client: Option<IpAddr>,
    /// Only names that contain this text.
    pub name: Option<String>,
    /// Only those that this happened to.
    pub status: Option<Status>,
    /// The latest ones, up to this number.
    pub limit: usize,
    /// Then also new ones, until the reader stops.
    pub follow: bool,
}

impl Default for Search {
    fn default() -> Search {
        Search { client: None, name: None, status: None, limit: 100, follow: false }
    }
}

impl Call {
    /// Method, path and parameters of an HTTP request.
    pub fn parse(method: &str, path: &str) -> Result<Call, Failure> {
        if path.len() > MAX_PATH {
            return Err(Failure::new(414, "the address is too long"));
        }
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let mut parameters = Parameters::parse(query)?;
        let call = match (method, path) {
            ("GET", "/v1/config") => Call::Config,
            ("PUT", "/v1/config") => Call::Apply,
            ("POST", "/v1/config/check") => Call::Check,
            ("POST", "/v1/config/rollback") => Call::Rollback,
            ("POST", "/v1/lists/update") => Call::Update { confirm: parameters.flag("confirm")? },
            ("GET", "/v1/explain") => Call::Explain {
                name: Name::from_text(&parameters.needed("name")?).map_err(|_| wrong("name"))?.into(),
                qtype: parameters.read("type", query_type)?.unwrap_or(1),
                client: parameters.read("client", address)?.ok_or_else(|| missing("client"))?,
            },
            ("POST", "/v1/pause") => {
                let minutes = |text: &str| number(text).filter(|minutes| *minutes <= MAX_PAUSE as usize);
                let minutes = parameters.read("minutes", minutes)?.ok_or_else(|| missing("minutes"))?;
                Call::Pause { group: parameters.take("group"), minutes: minutes as u32 }
            }
            ("GET", "/v1/queries") => Call::Queries(Search {
                client: parameters.read("client", address)?,
                name: parameters.take("name").map(|name| name.to_ascii_lowercase()),
                status: parameters.read("status", status)?,
                limit: parameters
                    .read("limit", |text| number(text).filter(|limit| *limit <= MAX_LINES))?
                    .unwrap_or(100),
                follow: parameters.flag("follow")?,
            }),
            ("GET", "/v1/findings") => Call::Findings,
            ("GET", "/v1/users") => Call::Users,
            ("DELETE", "/v1/users") => Call::RemoveUser { name: parameters.needed("name")? },
            ("POST", "/v1/users/code") => {
                Call::Invite { name: parameters.needed("name")?, role: parameters.read("role", Role::parse)? }
            }
            ("GET", "/v1/status") => Call::Status,
            ("POST", "/v1/alerts/test") => Call::TestAlert,
            ("GET", "/v1/statistics") => {
                let count = parameters.read("count", |text| number(text).filter(|count| *count <= MAX_TOP))?;
                Call::Statistics { count: count.unwrap_or(10) }
            }
            ("GET", "/metrics") => Call::Metrics,
            (_, "/v1/config" | "/v1/config/check" | "/v1/config/rollback" | "/v1/lists/update" | "/v1/explain")
            | (_, "/v1/pause" | "/v1/queries" | "/v1/status" | "/v1/statistics" | "/v1/alerts/test" | "/v1/findings")
            | (_, "/v1/users" | "/v1/users/code")
            | (_, "/metrics") => {
                return Err(Failure::new(405, "this address has another method"));
            }
            _ => return Err(Failure::new(404, "there is nothing at this address")),
        };
        match parameters.0.first() {
            Some((name, _)) => Err(Failure::new(400, format!("unknown parameter {name:?}"))),
            None => Ok(call),
        }
    }

    /// Whether somebody may do this. Every call is named, so that a new one cannot be forgotten.
    pub fn permit(&self, caller: &Caller) -> Result<(), Failure> {
        let (needed, only_recent) = match self {
            Call::Status | Call::Statistics { .. } | Call::Metrics => (Role::Viewer, false),
            Call::Explain { .. } | Call::Queries(_) | Call::Findings => (Role::Viewer, false),
            Call::Pause { .. } | Call::Update { .. } | Call::TestAlert => (Role::Operator, false),
            // It contains addresses of lists and webhooks. Whoever changes it decides where this
            // gateway connects to.
            Call::Config | Call::Check | Call::Apply | Call::Rollback => (Role::Administrator, false),
            Call::Users => (Role::Administrator, false),
            Call::Invite { .. } | Call::RemoveUser { .. } => (Role::Administrator, true),
        };
        match caller {
            Caller::Local => Ok(()),
            Caller::User { role, .. } if *role < needed => {
                Err(Failure::new(403, format!("this needs the role {}", needed.word())))
            }
            Caller::User { recent: false, .. } if only_recent => {
                Err(Failure::new(403, "this needs a new login, not older than five minutes"))
            }
            Caller::User { .. } => Ok(()),
        }
    }

    /// Most bytes of the body. Only calls with a configuration have one.
    pub(crate) fn longest_body(&self) -> usize {
        if matches!(self, Call::Check | Call::Apply) { MAX_CONFIG } else { 0 }
    }

    /// Method, path and parameters for this call.
    pub fn address(&self) -> (&'static str, String) {
        let mut out = Address { text: String::new(), first: true };
        let method = match self {
            Call::Config => out.path("GET", "/v1/config"),
            Call::Check => out.path("POST", "/v1/config/check"),
            Call::Apply => out.path("PUT", "/v1/config"),
            Call::Rollback => out.path("POST", "/v1/config/rollback"),
            Call::Update { confirm } => {
                let method = out.path("POST", "/v1/lists/update");
                out.flag("confirm", *confirm);
                method
            }
            Call::Explain { name, qtype, client } => {
                let method = out.path("GET", "/v1/explain");
                out.add("name", &name.to_string());
                out.add("type", &type_name(*qtype));
                out.add("client", &client.to_string());
                method
            }
            Call::Pause { group, minutes } => {
                let method = out.path("POST", "/v1/pause");
                out.add("minutes", &minutes.to_string());
                out.option("group", group.as_deref());
                method
            }
            Call::Queries(search) => {
                let method = out.path("GET", "/v1/queries");
                out.option("client", search.client.map(|client| client.to_string()).as_deref());
                out.option("name", search.name.as_deref());
                out.option("status", search.status.map(Status::word));
                out.add("limit", &search.limit.to_string());
                out.flag("follow", search.follow);
                method
            }
            Call::Findings => out.path("GET", "/v1/findings"),
            Call::Users => out.path("GET", "/v1/users"),
            Call::Invite { name, role } => {
                let method = out.path("POST", "/v1/users/code");
                out.add("name", name);
                out.option("role", role.map(Role::word));
                method
            }
            Call::RemoveUser { name } => {
                let method = out.path("DELETE", "/v1/users");
                out.add("name", name);
                method
            }
            Call::Status => out.path("GET", "/v1/status"),
            Call::TestAlert => out.path("POST", "/v1/alerts/test"),
            Call::Statistics { count } => {
                let method = out.path("GET", "/v1/statistics");
                out.add("count", &count.to_string());
                method
            }
            Call::Metrics => out.path("GET", "/metrics"),
        };
        (method, out.text)
    }
}

fn wrong(name: &str) -> Failure {
    Failure::new(400, format!("the value of {name} is wrong"))
}

fn missing(name: &str) -> Failure {
    Failure::new(400, format!("{name} is missing"))
}

fn address(text: &str) -> Option<IpAddr> {
    text.parse().ok()
}

fn number(text: &str) -> Option<usize> {
    text.bytes().all(|byte| byte.is_ascii_digit()).then(|| text.parse().ok())?
}

fn status(text: &str) -> Option<Status> {
    Status::ALL.into_iter().find(|status| status.word() == text)
}

/// Those that nobody has asked for yet.
struct Parameters(Vec<(String, String)>);

impl Parameters {
    fn parse(query: &str) -> Result<Parameters, Failure> {
        let mut found: Vec<(String, String)> = Vec::new();
        for part in query.split('&').filter(|part| !part.is_empty()) {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            let text = |text| decode(text).ok_or_else(|| Failure::new(400, "the parameters are not proper text"));
            let (name, value) = (text(name)?, text(value)?);
            if found.iter().any(|(known, _)| *known == name) {
                return Err(Failure::new(400, format!("{name:?} is there twice")));
            }
            found.push((name, value));
        }
        Ok(Parameters(found))
    }

    fn take(&mut self, name: &str) -> Option<String> {
        let index = self.0.iter().position(|(known, _)| known == name)?;
        Some(self.0.swap_remove(index).1)
    }

    fn needed(&mut self, name: &str) -> Result<String, Failure> {
        self.take(name).ok_or_else(|| missing(name))
    }

    fn read<T>(&mut self, name: &str, read: impl FnOnce(&str) -> Option<T>) -> Result<Option<T>, Failure> {
        self.take(name).map(|value| read(&value).ok_or_else(|| wrong(name))).transpose()
    }

    fn flag(&mut self, name: &str) -> Result<bool, Failure> {
        let value = |text: &str| match text {
            "" | "true" => Some(true),
            "false" => Some(false),
            _ => None,
        };
        Ok(self.read(name, value)?.unwrap_or(false))
    }
}

/// `%20` and `+`, as in forms.
pub(crate) fn decode(text: &str) -> Option<String> {
    let mut bytes = text.bytes();
    let mut out = Vec::new();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let mut digit = || char::from(bytes.next()?).to_digit(16);
                (digit()? * 16 + digit()?) as u8
            }
            _ => byte,
        });
    }
    String::from_utf8(out).ok()
}

struct Address {
    text: String,
    first: bool,
}

impl Address {
    fn path(&mut self, method: &'static str, path: &str) -> &'static str {
        self.text.push_str(path);
        method
    }

    fn add(&mut self, name: &str, value: &str) {
        self.text.push(if std::mem::take(&mut self.first) { '?' } else { '&' });
        self.text.push_str(name);
        self.text.push('=');
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b':') {
                self.text.push(byte.into());
            } else {
                // Writing into a text cannot fail.
                let _ = write!(self.text, "%{byte:02X}");
            }
        }
    }

    fn option(&mut self, name: &str, value: Option<&str>) {
        if let Some(value) = value {
            self.add(name, value);
        }
    }

    fn flag(&mut self, name: &str, value: bool) {
        if value {
            self.add(name, "true");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_survives_the_way_through_an_address() {
        let client = [192, 0, 2, 1].into();
        let search = Search {
            client: Some(client),
            name: Some("a b&c=%é".into()),
            status: Some(Status::Blocked),
            ..Search::default()
        };
        for call in [
            Call::Config,
            Call::Check,
            Call::Apply,
            Call::Rollback,
            Call::Update { confirm: true },
            Call::Update { confirm: false },
            Call::Explain { name: Box::new(Name::from_text("a.example").expect("valid")), qtype: 65, client },
            Call::Explain { name: Box::new(Name::from_text("a.example").expect("valid")), qtype: 999, client },
            Call::Pause { group: Some("kids".into()), minutes: 5 },
            Call::Pause { group: None, minutes: 0 },
            Call::Queries(search),
            Call::Queries(Search { follow: true, limit: 0, ..Search::default() }),
            Call::Status,
            Call::Statistics { count: 3 },
            Call::Metrics,
        ] {
            let (method, address) = call.address();
            assert_eq!(Call::parse(method, &address), Ok(call), "{address}");
        }
    }

    #[test]
    fn wrong_calls_are_refused() {
        for (method, address, status) in [
            ("GET", "/", 404),
            ("GET", "/v1/config/", 404),
            ("DELETE", "/v1/config", 405),
            ("GET", "/v1/pause?minutes=1", 405),
            ("POST", "/v1/pause", 400),
            ("POST", "/v1/pause?minutes=-1", 400),
            ("POST", "/v1/pause?minutes=10081", 400),
            ("POST", "/v1/pause?minutes=1&minutes=2", 400),
            ("POST", "/v1/pause?minutes=1&grup=kids", 400),
            ("GET", "/v1/explain?name=a.example", 400),
            ("GET", "/v1/explain?name=a..example&client=192.0.2.1", 400),
            ("GET", "/v1/explain?name=%zz&client=192.0.2.1", 400),
            ("GET", "/v1/explain?name=%ff&client=192.0.2.1", 400),
            ("GET", "/v1/queries?limit=10001", 400),
            ("GET", "/v1/queries?status=x", 400),
            ("GET", "/v1/queries?follow=perhaps", 400),
        ] {
            assert_eq!(Call::parse(method, address).map_err(|failure| failure.status), Err(status), "{address}");
        }
        assert_eq!(Call::parse("GET", &format!("/{}", "a".repeat(5000))).map_err(|failure| failure.status), Err(414));
    }
}
