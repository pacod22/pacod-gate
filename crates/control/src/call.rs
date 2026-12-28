//! The calls of the API: from method and address to a checked value, and back.

use std::fmt::Write;
use std::net::IpAddr;

use pacod_gate_config::{MAX_CONFIG, query_type, type_name};
use pacod_gate_dhcp::dnsmasq;
use pacod_gate_qlog::Status;
use pacod_gate_wire::Name;

use crate::answers::Failure;
use crate::audit::MAX_ENTRIES;
use crate::backup::{MAX_BACKUP, MAX_ORDER};
use crate::hits::MAX_HITS;
use crate::link::MAX_PAUSE;
use crate::login::{Caller, LONGEST_DAYS, Role};

/// Longest path with its parameters.
const MAX_PATH: usize = 4096;
/// Longest body with changes.
const MAX_EDIT: usize = 256 << 10;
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
    Apply {
        /// The hash of the configuration that the text was made from. If another one is active by now,
        /// nothing is changed.
        base: Option<String>,
    },
    /// `GET /v1/settings`: the active configuration as text and as values.
    Settings,
    /// `POST /v1/config/edit`, with changes as the body: the text as it would be. Changes nothing.
    Edit {
        /// As for `Apply`.
        base: Option<String>,
    },
    /// `POST /v1/config/rollback`
    Rollback {
        /// The version to take back. If another one is active by now, nothing is changed.
        from: Option<u64>,
    },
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
    /// `GET /v1/devices`: the overview of the network.
    Devices,
    /// `GET /v1/dhcp/leases`: current and fixed addresses of devices.
    Leases,
    /// `GET /v1/bundle`: the signed policy, for instances that follow this one.
    Bundle,
    /// `GET /v1/bundle/list`: a list of this policy.
    BundleList {
        /// Its SHA-256.
        sha256: String,
    },
    /// `GET /v1/bundle/key`: the public key that followers need.
    BundleKey,
    /// `GET /v1/url-hits`: for which requests a rule of the URL gateway has decided.
    UrlHits {
        /// The latest ones, up to this number.
        limit: usize,
    },
    /// `POST /v1/dhcp/leases`: takes over the leases of Pi-hole. The body is its file `dhcp.leases`.
    ImportLeases,
    /// `POST /v1/backup`: one encrypted file. The body is a line with the passphrase.
    Backup,
    /// `POST /v1/restore`: the same line, and then the file.
    Restore,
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
    /// `GET /v1/apps`: the app passwords, without the secrets.
    Apps,
    /// `POST /v1/apps`: a new one, which is shown only in this answer.
    AddApp {
        /// The name.
        name: String,
        /// What it may do.
        role: Role,
        /// For how long.
        days: u32,
    },
    /// `DELETE /v1/apps`: it counts no more.
    RemoveApp {
        /// The name.
        name: String,
    },
    /// `GET /v1/audit`: who changed what, and whether the log is complete.
    Audit {
        /// Only entries before this number.
        before: Option<u64>,
        /// The latest ones, up to this number.
        limit: usize,
        /// Number and hash of an entry that somebody has noted elsewhere.
        known: Option<(u64, String)>,
    },
    /// `POST /v1/audit/accept`: somebody has seen the problems of the audit log.
    AcceptAudit,
    /// `POST /v1/firewall/note`: the administrator changes the firewall, which `control` cannot do.
    NoteFirewall(Firewall),
    /// `GET /v1/status`
    Status,
    /// `POST /v1/debug-report`: a text without secrets and without anything about clients.
    DebugReport,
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

/// What the administrator does with the firewall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Firewall {
    /// It gets the rules.
    Activate,
    /// They go.
    Remove,
    /// That did not work.
    Failed,
}

impl Firewall {
    /// Reads the word for it.
    pub fn parse(text: &str) -> Option<Firewall> {
        Firewall::ALL.into_iter().find(|what| what.word() == text)
    }

    const ALL: [Firewall; 3] = [Firewall::Activate, Firewall::Remove, Firewall::Failed];

    /// The word for it.
    pub fn word(self) -> &'static str {
        match self {
            Firewall::Activate => "activate",
            Firewall::Remove => "remove",
            Firewall::Failed => "failed",
        }
    }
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
            ("PUT", "/v1/config") => Call::Apply { base: parameters.read("base", hash)? },
            ("GET", "/v1/settings") => Call::Settings,
            ("POST", "/v1/config/edit") => Call::Edit { base: parameters.read("base", hash)? },
            ("POST", "/v1/config/check") => Call::Check,
            ("POST", "/v1/config/rollback") => {
                Call::Rollback { from: parameters.read("from", number)?.map(|from| from as u64) }
            }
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
            ("GET", "/v1/devices") => Call::Devices,
            ("GET", "/v1/dhcp/leases") => Call::Leases,
            ("POST", "/v1/dhcp/leases") => Call::ImportLeases,
            ("GET", "/v1/bundle") => Call::Bundle,
            ("GET", "/v1/bundle/list") => Call::BundleList { sha256: parameters.needed("sha256")? },
            ("GET", "/v1/bundle/key") => Call::BundleKey,
            ("GET", "/v1/url-hits") => {
                let limit = parameters.read("limit", |text| number(text).filter(|limit| *limit <= MAX_HITS))?;
                Call::UrlHits { limit: limit.unwrap_or(100) }
            }
            ("POST", "/v1/backup") => Call::Backup,
            ("POST", "/v1/restore") => Call::Restore,
            ("GET", "/v1/users") => Call::Users,
            ("DELETE", "/v1/users") => Call::RemoveUser { name: parameters.needed("name")? },
            ("POST", "/v1/users/code") => {
                Call::Invite { name: parameters.needed("name")?, role: parameters.read("role", Role::parse)? }
            }
            ("GET", "/v1/apps") => Call::Apps,
            ("DELETE", "/v1/apps") => Call::RemoveApp { name: parameters.needed("name")? },
            ("POST", "/v1/apps") => {
                let days = |text: &str| number(text).filter(|days| (1..=LONGEST_DAYS as usize).contains(days));
                Call::AddApp {
                    name: parameters.needed("name")?,
                    role: parameters.read("role", Role::parse)?.ok_or_else(|| missing("role"))?,
                    days: parameters.read("days", days)?.ok_or_else(|| missing("days"))? as u32,
                }
            }
            ("GET", "/v1/audit") => {
                let limit = parameters.read("limit", |text| number(text).filter(|limit| *limit <= MAX_ENTRIES))?;
                let (at, hash) = (parameters.read("number", number)?, parameters.read("hash", hash)?);
                let known = match (at, hash) {
                    (Some(at), Some(hash)) => Some((at as u64, hash)),
                    (None, None) => None,
                    _ => return Err(Failure::new(400, "number and hash belong together")),
                };
                let before = parameters.read("before", number)?.map(|before| before as u64);
                Call::Audit { before, limit: limit.unwrap_or(100), known }
            }
            ("POST", "/v1/audit/accept") => Call::AcceptAudit,
            ("POST", "/v1/firewall/note") => {
                Call::NoteFirewall(parameters.read("what", Firewall::parse)?.ok_or_else(|| missing("what"))?)
            }
            ("GET", "/v1/status") => Call::Status,
            ("POST", "/v1/debug-report") => Call::DebugReport,
            ("POST", "/v1/alerts/test") => Call::TestAlert,
            ("GET", "/v1/statistics") => {
                let count = parameters.read("count", |text| number(text).filter(|count| *count <= MAX_TOP))?;
                Call::Statistics { count: count.unwrap_or(10) }
            }
            ("GET", "/metrics") => Call::Metrics,
            (_, "/v1/settings" | "/v1/config/edit" | "/v1/apps" | "/v1/devices")
            | (_, "/v1/config" | "/v1/config/check" | "/v1/config/rollback" | "/v1/lists/update" | "/v1/explain")
            | (_, "/v1/pause" | "/v1/queries" | "/v1/status" | "/v1/statistics" | "/v1/alerts/test" | "/v1/findings")
            | (_, "/v1/users" | "/v1/users/code" | "/v1/audit" | "/v1/audit/accept" | "/v1/firewall/note")
            | (_, "/v1/url-hits" | "/v1/bundle" | "/v1/bundle/list" | "/v1/bundle/key")
            | (_, "/metrics" | "/v1/dhcp/leases" | "/v1/backup" | "/v1/restore" | "/v1/debug-report") => {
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
            Call::Explain { .. } | Call::Queries(_) | Call::Findings | Call::Devices | Call::Leases => {
                (Role::Viewer, false)
            }
            Call::UrlHits { .. } => (Role::Viewer, false),
            Call::Pause { .. } | Call::Update { .. } | Call::TestAlert => (Role::Operator, false),
            // It contains addresses of lists and webhooks. Whoever changes it decides where this
            // gateway connects to.
            Call::Config | Call::Check | Call::Apply { .. } | Call::Rollback { .. } => (Role::Administrator, false),
            // It shows how the configuration is built, but no text of it.
            Call::Settings | Call::Edit { .. } | Call::DebugReport => (Role::Administrator, false),
            Call::ImportLeases => (Role::Administrator, false),
            // It contains the differences of configurations.
            Call::Users | Call::Apps | Call::Audit { .. } => (Role::Administrator, false),
            Call::Invite { .. } | Call::RemoveUser { .. } | Call::AcceptAudit => (Role::Administrator, true),
            Call::AddApp { .. } | Call::RemoveApp { .. } => (Role::Administrator, true),
            // With the users: hashes of passwords, and secrets of second factors.
            Call::Backup | Call::Restore => (Role::Administrator, true),
            // Everything about names and devices, but only for whoever was invited to follow, and nobody who may
            // only look.
            Call::Bundle | Call::BundleList { .. } => {
                let is_other = matches!(caller, Caller::App { role: Role::Instance, .. });
                return if is_other { Ok(()) } else { Call::Config.permit(caller) };
            }
            Call::BundleKey => (Role::Viewer, false),
            Call::NoteFirewall(_) => {
                let local = matches!(caller, Caller::Local { .. });
                let what = "only the command line on the machine changes the firewall";
                return if local { Ok(()) } else { Err(Failure::new(403, what)) };
            }
        };
        match caller {
            Caller::Local { .. } => Ok(()),
            Caller::User { role, .. } | Caller::App { role, .. } if *role < needed => {
                Err(Failure::new(403, format!("this needs the role {}", needed.word())))
            }
            Caller::User { recent: false, .. } if only_recent => {
                Err(Failure::needs_login("this needs a new login, not older than five minutes"))
            }
            // Whoever finds one must not be able to stay.
            Caller::App { .. } if only_recent || matches!(self, Call::Users | Call::Apps) => {
                Err(Failure::new(403, "an app password never manages users, app passwords, backups or the audit log"))
            }
            Caller::User { .. } | Caller::App { .. } => Ok(()),
        }
    }

    /// Most bytes of the body. Most calls have none.
    pub(crate) fn longest_body(&self) -> usize {
        match self {
            Call::Check | Call::Apply { .. } => MAX_CONFIG,
            Call::Edit { .. } => MAX_EDIT,
            Call::Backup => MAX_ORDER,
            Call::ImportLeases => dnsmasq::MAX_LEASES,
            // With a large one, the rest goes to the disk.
            Call::Restore => MAX_ORDER + MAX_BACKUP as usize,
            _ => 0,
        }
    }

    /// Method, path and parameters for this call.
    pub fn address(&self) -> (&'static str, String) {
        let mut out = Address { text: String::new(), first: true };
        let method = match self {
            Call::Config => out.path("GET", "/v1/config"),
            Call::Check => out.path("POST", "/v1/config/check"),
            Call::Apply { base } => {
                let method = out.path("PUT", "/v1/config");
                out.option("base", base.as_deref());
                method
            }
            Call::Settings => out.path("GET", "/v1/settings"),
            Call::Edit { base } => {
                let method = out.path("POST", "/v1/config/edit");
                out.option("base", base.as_deref());
                method
            }
            Call::Rollback { from } => {
                let method = out.path("POST", "/v1/config/rollback");
                out.option("from", from.map(|from| from.to_string()).as_deref());
                method
            }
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
            Call::Devices => out.path("GET", "/v1/devices"),
            Call::Leases => out.path("GET", "/v1/dhcp/leases"),
            Call::ImportLeases => out.path("POST", "/v1/dhcp/leases"),
            Call::Bundle => out.path("GET", "/v1/bundle"),
            Call::BundleList { sha256 } => {
                let method = out.path("GET", "/v1/bundle/list");
                out.add("sha256", sha256);
                method
            }
            Call::BundleKey => out.path("GET", "/v1/bundle/key"),
            Call::UrlHits { limit } => {
                let method = out.path("GET", "/v1/url-hits");
                out.add("limit", &limit.to_string());
                method
            }
            Call::Backup => out.path("POST", "/v1/backup"),
            Call::Restore => out.path("POST", "/v1/restore"),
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
            Call::Apps => out.path("GET", "/v1/apps"),
            Call::AddApp { name, role, days } => {
                let method = out.path("POST", "/v1/apps");
                out.add("name", name);
                out.add("role", role.word());
                out.add("days", &days.to_string());
                method
            }
            Call::RemoveApp { name } => {
                let method = out.path("DELETE", "/v1/apps");
                out.add("name", name);
                method
            }
            Call::Audit { before, limit, known } => {
                let method = out.path("GET", "/v1/audit");
                out.option("before", before.map(|before| before.to_string()).as_deref());
                out.add("limit", &limit.to_string());
                if let Some((number, hash)) = known {
                    out.add("number", &number.to_string());
                    out.add("hash", hash);
                }
                method
            }
            Call::AcceptAudit => out.path("POST", "/v1/audit/accept"),
            Call::NoteFirewall(what) => {
                let method = out.path("POST", "/v1/firewall/note");
                out.add("what", what.word());
                method
            }
            Call::Status => out.path("GET", "/v1/status"),
            Call::DebugReport => out.path("POST", "/v1/debug-report"),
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

/// SHA-256 in lower case, as it is shown.
fn hash(text: &str) -> Option<String> {
    let good = text.len() == 64 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    good.then(|| text.into())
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
            Call::Apply { base: None },
            Call::Apply { base: Some("0a".repeat(32)) },
            Call::Settings,
            Call::Edit { base: Some("0a".repeat(32)) },
            Call::Rollback { from: None },
            Call::Rollback { from: Some(7) },
            Call::Update { confirm: true },
            Call::Update { confirm: false },
            Call::Explain { name: Box::new(Name::from_text("a.example").expect("valid")), qtype: 65, client },
            Call::Explain { name: Box::new(Name::from_text("a.example").expect("valid")), qtype: 999, client },
            Call::Pause { group: Some("kids".into()), minutes: 5 },
            Call::Pause { group: None, minutes: 0 },
            Call::Queries(search),
            Call::Queries(Search { follow: true, limit: 0, ..Search::default() }),
            Call::Audit { before: None, limit: 7, known: None },
            Call::Audit { before: Some(9), limit: 1000, known: Some((5, "0a".repeat(32))) },
            Call::AcceptAudit,
            Call::Leases,
            Call::ImportLeases,
            Call::UrlHits { limit: 7 },
            Call::Bundle,
            Call::BundleList { sha256: "0a".repeat(32) },
            Call::BundleKey,
            Call::NoteFirewall(Firewall::Activate),
            Call::NoteFirewall(Firewall::Failed),
            Call::Status,
            Call::DebugReport,
            Call::Statistics { count: 3 },
            Call::Metrics,
        ] {
            let (method, address) = call.address();
            assert_eq!(Call::parse(method, &address), Ok(call), "{address}");
        }
    }

    #[test]
    fn a_call_that_becomes_too_long_is_refused() {
        let call = Call::parse("DELETE", &format!("/v1/users?name={}", "!".repeat(3000))).expect("short enough");
        let (method, address) = call.address();
        assert_eq!(Call::parse(method, &address).map_err(|failure| failure.status), Err(414));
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
            ("PUT", "/v1/config?base=1", 400),
            ("GET", "/v1/config/edit", 405),
            ("GET", "/v1/audit?limit=1001", 400),
            ("GET", "/v1/audit?number=5", 400),
            ("GET", "/v1/audit?number=5&hash=0A", 400),
            ("GET", "/v1/audit/accept", 405),
            ("GET", "/v1/debug-report", 405),
            ("POST", "/v1/firewall/note", 400),
            ("POST", "/v1/firewall/note?what=nothing", 400),
        ] {
            assert_eq!(Call::parse(method, address).map_err(|failure| failure.status), Err(status), "{address}");
        }
        assert_eq!(Call::parse("GET", &format!("/{}", "a".repeat(5000))).map_err(|failure| failure.status), Err(414));
    }
}
