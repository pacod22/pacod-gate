//! What stands behind the API. The command line uses it directly if `control` is not running.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use pacod_gate_config::{Config, FirewallRules, Group, List, MAX_RULES, Receiver, Severity, UrlRule, type_name};
use pacod_gate_qlog::{Reader, Record, files};
use serde::Serialize;

use crate::alert::Condition;
use crate::answers::{Edited, Failure, Invited, Line, ListStatus, Reason, ReceiverState, Status};
use crate::api::PART;
use crate::audit::{Action, Actor, AuditError, Audited, Change, Mark};
use crate::bundle::FollowState;
use crate::call::{Call, Firewall, Search};
use crate::detect::{Detector, Finding, Kind};
use crate::devices::{Devices, Overview};
use crate::hits::hits;
use crate::host::Host;
use crate::link::{
    DhcpLeases, DhcpState, GatewayState, LinkError, RangeState, Request, State, Top, UpstreamState, is_running,
};
use crate::login::{Caller, Logins, Role, fingerprint};
use crate::makers::Makers;
use crate::store::{Error, Store};
use crate::update::{Attempts, Updater, now};
use crate::web::Entrance;

/// How often a live view looks for new queries.
const LOOK: Duration = Duration::from_secs(1);
/// Configurations that are remembered while log lines are named.
const REMEMBERED: usize = 16;

/// Seconds for which a failure of an upstream server counts as recent.
const RECENT: u64 = 60;
/// The rules that the administrator has approved for the firewall. Only the administrator can write it.
pub const APPROVED: &str = "/etc/pacod-gate/firewall.json";
/// Most findings of one search.
const FINDINGS: usize = 10_000;
/// How long the result of a check of the audit log counts, if its files do not change.
const CHECKED: Duration = Duration::from_secs(600);
/// The kind of a problem with a receiver of alerts.
pub(crate) const RECEIVER: &str = "receiver";

/// Takes a part of an answer. Returns false when nobody wants more.
pub type Out<'a> = &'a mut dyn FnMut(Vec<u8>) -> bool;

/// Carries out calls, one after another or at the same time.
#[derive(Debug)]
pub struct Service {
    store: Store,
    program: PathBuf,
    unprotected: Vec<String>,
    /// The way in for people elsewhere in the network, while it is open.
    entrance: Mutex<Option<Arc<Entrance>>>,
    /// Why it is not open, or what is wrong with its certificate.
    closed: Mutex<Option<String>>,
    /// How the receivers of alerts are doing.
    pub(crate) receivers: Mutex<Vec<ReceiverState>>,
    /// What was wrong with the audit log, and for which state of its files.
    audited: Mutex<Option<Checked>>,
    /// The devices in the network, if this process watches over them.
    pub(crate) devices: Mutex<Option<Devices>>,
    makers: Mutex<Makers>,
    /// The only copy of the users in this process, once somebody has needed them.
    logins: Mutex<Option<Arc<Logins>>>,
}

/// Everything at one moment.
pub(crate) struct Present {
    pub version: Result<Option<u64>, Error>,
    /// The active configuration, if there is one.
    pub config: Option<Result<Config, Error>>,
    pub dns: Option<State>,
    pub dhcp: Option<DhcpState>,
    pub gateway: Option<GatewayState>,
    pub updates: Attempts,
    pub host: Host,
    pub receivers: Vec<ReceiverState>,
    pub control: bool,
    /// What needs attention.
    pub conditions: Vec<Condition>,
}

#[derive(Debug)]
struct Checked {
    state: Vec<(PathBuf, u64, Option<std::time::SystemTime>)>,
    at: Instant,
    problems: Vec<String>,
}

impl From<AuditError> for Failure {
    fn from(error: AuditError) -> Failure {
        Failure::new(500, error)
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        let status = match &error {
            Error::Config(_) => 422,
            Error::Busy | Error::NoVersion | Error::Changed => 409,
            Error::List(..) | Error::Dns(_) | Error::Leader(_) => 502,
            Error::Io(..) | Error::Audit(_) => 500,
        };
        Failure::new(status, error)
    }
}

impl From<LinkError> for Failure {
    fn from(error: LinkError) -> Failure {
        let status = match &error {
            LinkError::NotRunning => 503,
            LinkError::Refused(_) => 422,
            LinkError::Broken(_) => 502,
        };
        Failure::new(status, error)
    }
}

impl Service {
    /// `program` is this program; it is started again to load lists.
    pub fn new(store: Store, program: PathBuf) -> Service {
        Service {
            store,
            program,
            unprotected: Vec::new(),
            entrance: Mutex::default(),
            closed: Mutex::default(),
            receivers: Mutex::default(),
            audited: Mutex::default(),
            devices: Mutex::default(),
            makers: Mutex::default(),
            logins: Mutex::default(),
        }
    }

    /// The users. Always the same ones, so that nobody writes back what somebody else has replaced.
    pub(crate) fn logins(&self) -> Result<Arc<Logins>, String> {
        let mut logins = self.logins.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(logins) = &*logins {
            return Ok(logins.clone());
        }
        let new = Arc::new(Logins::open(&self.store.root().join("control"), self.store.audit())?);
        Ok(logins.insert(new).clone())
    }

    /// Notes which protections the process of this service lacks, for `status`.
    pub fn lacks(self, unprotected: Vec<String>) -> Service {
        Service { unprotected, ..self }
    }

    /// Opens or closes the way in.
    pub(crate) fn open_to(&self, entrance: Option<Arc<Entrance>>, problem: Option<String>) {
        *self.entrance.lock().unwrap_or_else(PoisonError::into_inner) = entrance;
        self.closed_because(problem);
    }

    pub(crate) fn closed_because(&self, problem: Option<String>) {
        let mut closed = self.closed.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(problem) = problem.as_ref().filter(|problem| Some(*problem) != closed.as_ref()) {
            eprintln!("pacod-gate control: server.api: {problem}");
        }
        *closed = problem;
    }

    fn entrance(&self) -> Result<Arc<Entrance>, Failure> {
        let entrance = self.entrance.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let what = "users need the running process control with an address in server.api; see status";
        entrance.ok_or_else(|| Failure::new(503, what))
    }

    /// Whoever chooses the provider of single sign-on decides who can log in, and whoever chooses where
    /// a file with a secret goes can read it. So this needs a new login like a change of users.
    fn permit_secrets(&self, caller: &Caller, call: &Call, body: &[u8]) -> Result<(), Failure> {
        let is_app = match caller {
            Caller::Local { .. } | Caller::User { recent: true, .. } => return Ok(()),
            Caller::User { recent: false, .. } => false,
            Caller::App { .. } => true,
        };
        if !matches!(call, Call::Apply { .. } | Call::Rollback { .. }) {
            return Ok(());
        }
        let now = match self.store.active()? {
            Some(_) => Some(self.store.load()?.0),
            None => None,
        };
        let secret = |receiver: &&Receiver| receiver.token_file.is_some() || receiver.url_file.is_some();
        let changes = |new: &Config| {
            let known = |receiver| now.as_ref().is_some_and(|now| now.receiver.contains(receiver));
            // Whoever gets devices inspected can read what they send, and with a reroute somebody else can.
            let inspects = new.group.iter().any(|group| group.url_inspection);
            let reroutes = |rule: &&UrlRule| rule.action == "reroute";
            let same = |a: &Group, b: &Group| {
                (&a.name, &a.clients, a.url_inspection) == (&b.name, &b.clients, b.url_inspection)
            };
            // Of all groups: a device that leaves another one can fall into the network of an inspected one.
            let as_before = || {
                let old = now.as_ref().map_or(&[][..], |now| &now.group);
                old.len() == new.group.len() && old.iter().zip(&new.group).all(|(old, new)| same(old, new))
            };
            let led = |rule| now.as_ref().is_some_and(|now| now.url_rule.contains(rule));
            // The leader decides the whole policy, and a follower gets all of it.
            new.follow.as_ref() != now.as_ref().and_then(|now| now.follow.as_ref())
                || new.bundle.serve && !now.as_ref().is_some_and(|now| now.bundle.serve)
                || new.oidc.as_ref() != now.as_ref().and_then(|now| now.oidc.as_ref())
                || inspects && !as_before()
                || !new.url_rule.iter().filter(reroutes).all(led)
                || new
                    .gateway
                    .as_ref()
                    .is_some_and(|new| now.as_ref().and_then(|now| now.gateway.as_ref()) != Some(new))
                || !new.receiver.iter().filter(secret).all(known)
        };
        let refused = match call {
            // What cannot be read is refused later, and with a reason.
            Call::Apply { .. } => {
                str::from_utf8(body).ok().and_then(|text| Config::parse(text).ok()).is_some_and(|new| changes(&new))
            }
            // Which one it will be is decided later, so none of them may be different.
            _ => {
                let mut versions = self.store.versions()?.into_iter();
                versions.any(|version| self.store.version(version).map_or(true, |(old, _)| changes(&old)))
            }
        };
        if refused && is_app {
            let what = "an app password cannot change [oidc], [follow], [bundle], [gateway], a receiver with a secret file, a group with URL inspection, or a reroute";
            return Err(Failure::new(403, what));
        }
        if refused {
            let what = "a change of [oidc], of [follow], of [bundle], of [gateway], of a receiver with a secret file, of a group with URL inspection, or of a reroute needs a new login, not older than five minutes";
            return Err(Failure::needs_login(what));
        }
        Ok(())
    }

    /// The active configuration after these changes, which are not carried out.
    fn edited(&self, base: Option<&str>, changes: &[pacod_gate_config::Change]) -> Result<Edited, Failure> {
        let text = if self.store.active()?.is_some() { self.store.text()? } else { String::new() };
        let now = crate::audit::hash(text.as_bytes());
        if base.is_some_and(|base| base != now) {
            return Err(Error::Changed.into());
        }
        let wrong = |problem| Failure::from(Error::Config(problem));
        // One that is not changed is shown as it is.
        let text = if changes.is_empty() { text } else { pacod_gate_config::edit(&text, changes).map_err(wrong)? };
        let settings =
            if text.is_empty() { serde_json::json!({}) } else { pacod_gate_config::settings(&text).map_err(wrong)? };
        Ok(Edited { text, settings, base: now })
    }

    fn invite(&self, by: &Actor, name: &str, role: Option<Role>) -> Result<Invited, Failure> {
        let entrance = self.entrance()?;
        let code = entrance.logins.invite(by, name, role).map_err(|error| Failure::new(422, error))?;
        let certificate = entrance.certificate.content().unwrap_or_default();
        Ok(Invited { code, addresses: entrance.places(), fingerprint: fingerprint(&certificate) })
    }

    fn pause(&self, by: &Actor, group: Option<String>, minutes: u32) -> Result<Vec<String>, Failure> {
        let which = match &group {
            Some(group) => format!("group {group}"),
            None if minutes == 0 => "all groups".into(),
            None => "all groups that are not strict".into(),
        };
        let about = match minutes {
            0 => format!("blocking goes on for {which}"),
            _ => format!("nothing is blocked for {minutes} minutes for {which}"),
        };
        let change = Change { action: Action::Pause, about, difference: String::new() };
        let ask = || Ok::<_, Failure>(self.store.link().ask::<Vec<String>>(&Request::Pause { group, minutes })?);
        self.store.audit().change(by, change, ask)
    }

    fn note_firewall(&self, by: &Actor, what: Firewall) -> Result<(), Failure> {
        let version = self.store.active()?.unwrap_or(0);
        let (action, about) = match what {
            Firewall::Activate => {
                (Action::Firewall, format!("this machine gets the rules of version {version} in its firewall"))
            }
            Firewall::Remove => (Action::Firewall, "the rules are removed from the firewall of this machine".into()),
            Firewall::Failed => (Action::Failed, "the last change of the firewall did not happen".into()),
        };
        self.store.audit().write(by, Change { action, about, difference: String::new() })?;
        Ok(())
    }

    /// First the state of the log, then the entries, one in each line.
    fn show_audit(&self, before: Option<u64>, limit: usize, known: Option<&Mark>, out: Out) -> Result<(), Failure> {
        let wrong = |error| Failure::new(500, format!("the audit log cannot be read: {error}"));
        let audit = self.store.audit();
        let state: Audited = audit.check(known).map_err(wrong)?;
        let entries = audit.entries(before, limit).map_err(wrong)?;
        let mut line = |value: Result<Vec<u8>, serde_json::Error>| {
            let mut text = value.map_err(|error| Failure::new(500, error))?;
            text.push(b'\n');
            Ok::<_, Failure>(out(text))
        };
        let mut goes_on = line(serde_json::to_vec(&state))?;
        for entry in entries {
            goes_on = goes_on && line(serde_json::to_vec(&entry))?;
        }
        Ok(())
    }

    /// What is wrong with the audit log. Everything is read again only when its files have changed, and
    /// now and then.
    fn audit_problems(&self) -> Vec<String> {
        let audit = self.store.audit();
        let state = audit.state();
        let mut audited = self.audited.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(checked) = &*audited
            && checked.state == state
            && checked.at.elapsed() < CHECKED
        {
            return checked.problems.clone();
        }
        let problems = match audit.check(None) {
            Ok(checked) => checked.problems,
            Err(error) => vec![format!("it cannot be read: {error}")],
        };
        *audited = Some(Checked { state, at: Instant::now(), problems: problems.clone() });
        problems
    }

    fn leases(&self) -> Result<DhcpLeases, Failure> {
        self.store.dhcp_leases().map_err(|error| match error {
            LinkError::NotRunning => Failure::new(503, "the DHCP process is not running"),
            _ => Failure::new(502, "the DHCP process does not answer"),
        })
    }

    fn overview(&self) -> Result<Overview, Failure> {
        let config = self.store.load()?.0;
        // Without the DHCP process, names are missing, and nothing else.
        let leases = if config.dhcp.is_empty() { None } else { self.store.dhcp_leases().ok() }.unwrap_or_default();
        let mut makers = self.makers.lock().unwrap_or_else(PoisonError::into_inner);
        let devices = self.devices.lock().unwrap_or_else(PoisonError::into_inner);
        let now = crate::update::now();
        Ok(match &*devices {
            Some(devices) => devices.show(&self.store, &config, &leases.leases, &mut makers, now),
            // The command line, while `control` is not running.
            None => Devices::load(&self.store).show(&self.store, &config, &leases.leases, &mut makers, now),
        })
    }

    /// This program.
    pub(crate) fn program(&self) -> &Path {
        &self.program
    }

    /// The store behind it.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Loads and applies lists.
    pub fn updater(&self) -> Updater<'_> {
        Updater::new(&self.store, &self.program)
    }

    /// Restores a backup that is too large for the memory. The same as [`Call::Restore`].
    pub fn restore_from(&self, caller: &Caller, body: &mut dyn Read, out: Out) -> Result<(), Failure> {
        Call::Restore.permit(caller)?;
        json(&self.restore(&Actor::from(caller), body)?, out)
    }

    /// Carries out a call. May take long. The answer is one JSON value; for `Queries` one in each
    /// line, and for `Config`, `Metrics` and
    /// `DebugReport` text. Nothing is sent before an error.
    pub fn call(&self, caller: &Caller, call: Call, body: &[u8], out: Out) -> Result<(), Failure> {
        call.permit(caller)?;
        self.permit_secrets(caller, &call, body)?;
        let text = || str::from_utf8(body).map_err(|_| Failure::new(400, "the configuration is not UTF-8 text"));
        let link = self.store.link();
        let by = &Actor::from(caller);
        match call {
            Call::Config => {
                out(self.store.text()?.into_bytes());
                Ok(())
            }
            Call::Check => json(&self.store.check(text()?)?, out),
            Call::Apply { base } => json(&self.updater().apply(text()?, base.as_deref(), by)?, out),
            Call::Settings => json(&self.edited(None, &[])?, out),
            Call::Edit { base } => {
                let wrong = |error| Failure::new(400, format!("the changes are not understood: {error}"));
                let changes: Vec<pacod_gate_config::Change> = serde_json::from_slice(body).map_err(wrong)?;
                json(&self.edited(base.as_deref(), &changes)?, out)
            }
            Call::Rollback { from } => json(&self.store.rollback_from(from, by)?, out),
            Call::Update { confirm } => json(&self.updater().update(confirm, by)?, out),
            Call::Explain { name, qtype, client } => json(&link.explain(name.to_string(), qtype, client)?, out),
            Call::Pause { group, minutes } => json(&self.pause(by, group, minutes)?, out),
            Call::Queries(search) => self.queries(&search, out),
            Call::Findings => json(&self.findings()?, out),
            Call::Devices => json(&self.overview()?, out),
            Call::Leases => json(&self.leases()?, out),
            Call::ImportLeases => json(&self.import_leases(by, body)?, out),
            Call::UrlHits { limit } => {
                let read = hits(&self.store.hits_directory(), limit);
                json(&read.map_err(|error| Failure::new(500, format!("the log of the rules: {error}")))?, out)
            }
            Call::Bundle => {
                let bundle = self.store.bundle().map_err(|error| Failure::new(500, format!("the bundle: {error}")))?;
                out(bundle.ok_or_else(|| Failure::new(404, "nobody may follow this instance; see bundle.serve"))?);
                Ok(())
            }
            Call::BundleList { sha256 } => {
                let mut file = self.store.bundle_list(&sha256).map_err(|error| Failure::new(404, error))?;
                loop {
                    let mut part = Vec::with_capacity(PART);
                    let read = file.by_ref().take(PART as u64).read_to_end(&mut part);
                    if read.map_err(|error| Failure::new(500, error))? == 0 || !out(part) {
                        return Ok(());
                    }
                }
            }
            Call::BundleKey => json(&self.store.bundle_key().map_err(|error| Failure::new(500, error))?, out),
            Call::Backup => self.back_up(by, body, out),
            Call::Restore => json(&self.restore(by, &mut &*body)?, out),
            Call::Status => json(&self.status()?, out),
            Call::DebugReport => {
                out(self.report().into_bytes());
                Ok(())
            }
            Call::Users => json(&self.entrance()?.logins.accounts(), out),
            Call::Invite { name, role } => json(&self.invite(by, &name, role)?, out),
            Call::RemoveUser { name } => {
                let entrance = self.entrance()?;
                if !entrance.logins.accounts().iter().any(|user| user.name == name) {
                    return Err(Failure::new(404, format!("there is no user {name}")));
                }
                entrance.logins.remove(by, &name).map_err(|error| Failure::new(500, error))?;
                json(&(), out)
            }
            Call::Apps => json(&self.entrance()?.logins.apps(), out),
            Call::AddApp { name, role, days } => {
                let made = self.entrance()?.logins.add_app(by, &name, role, days);
                json(&made.map_err(|error| Failure::new(422, error))?, out)
            }
            Call::RemoveApp { name } => {
                let entrance = self.entrance()?;
                if !entrance.logins.apps().iter().any(|app| app.name == name) {
                    return Err(Failure::new(404, format!("there is no app password {name}")));
                }
                entrance.logins.remove_app(by, &name).map_err(|error| Failure::new(500, error))?;
                json(&(), out)
            }
            Call::Audit { before, limit, known } => {
                let known = known.map(|(number, hash)| Mark { number, hash });
                self.show_audit(before, limit, known.as_ref(), out)
            }
            Call::AcceptAudit => json(&self.store.audit().accept(by)?, out),
            Call::NoteFirewall(what) => json(&self.note_firewall(by, what)?, out),
            Call::TestAlert => json(&self.test_alert()?, out),
            Call::Statistics { count } => json(&link.ask::<Top>(&Request::Top { count })?, out),
            Call::Metrics => {
                out(self.metrics()?.into_bytes());
                Ok(())
            }
        }
    }

    /// Everything that is wrong or unusual at the moment. With `past`, also upstream servers that
    /// failed a moment ago: the failure may be over before anybody looks.
    pub(crate) fn conditions(
        &self,
        dns: &Result<State, LinkError>,
        version: Option<u64>,
        updates: &Attempts,
        host: &Host,
        past: bool,
    ) -> Vec<Condition> {
        use Severity::{Error, Notice, Warning};
        let mut found = Vec::new();
        let mut add = |kind, subject: &str, level, from_dns, text: String| {
            found.push(Condition { kind, subject: subject.into(), level, text, from_dns });
        };
        match dns {
            Err(error) => add("dns-stopped", "", Error, false, error.to_string()),
            Ok(dns) => {
                if Some(dns.version) != version {
                    let text = format!("the DNS process still uses version {}", dns.version);
                    add("dns-version", "", Warning, true, text);
                }
                for what in &dns.restart {
                    add("restart", what, Notice, true, format!("{what} is used only after a restart of dns"));
                }
                for what in &dns.unprotected {
                    add("dns-unprotected", what, Warning, true, format!("dns runs without {what}"));
                }
                for server in &dns.upstream {
                    let recent = past && server.since.is_some_and(|since| since < RECENT);
                    if !server.works || recent {
                        let problem = server.problem.as_deref().unwrap_or("it does not work");
                        let text = format!("upstream server {}: {problem}", server.server);
                        add("upstream", &server.server, Warning, true, text);
                    }
                }
                if dns.dnssec && dns.unproven && dns.bogus > 0 {
                    let text = "DNSSEC: no signature could be verified yet; the clock is wrong, or the upstream \
                                servers do not deliver signatures (server.dnssec)";
                    add("dnssec", "", Error, true, text.into());
                }
                if let Some(problem) = &dns.certificate {
                    let text = format!("the certificate for encrypted DNS cannot be used: {problem}");
                    add("certificate", "", Error, true, text);
                }
                if dns.failing {
                    add("query-log", "", Error, true, "the query log cannot be written".into());
                }
                for (group, left) in &dns.paused {
                    let text = format!("nothing is blocked for group {group}, {} min left", left.div_ceil(60));
                    add("paused", group, Notice, true, text);
                }
            }
        }
        for what in &self.unprotected {
            add("control-unprotected", what, Warning, false, format!("control runs without {what}"));
        }
        if let Some(problem) = &*self.closed.lock().unwrap_or_else(PoisonError::into_inner) {
            add("api", "", Error, false, format!("server.api: {problem}"));
        }
        if let [first, rest @ ..] = &*self.audit_problems() {
            let more = if rest.is_empty() { String::new() } else { format!(", and {} more problems", rest.len()) };
            add("audit", "", Error, false, format!("the audit log was changed or is damaged: {first}{more}"));
        }
        if updates.failures > 0 {
            let text = format!("the last {} attempts to load all lists have failed", updates.failures);
            add("lists", "", Warning, false, text);
        }
        for receiver in self.receivers.lock().unwrap_or_else(PoisonError::into_inner).iter() {
            if let Some(problem) = &receiver.problem {
                let text = format!("receiver {}: {problem}", receiver.name);
                add(RECEIVER, &receiver.name, Warning, false, text);
            }
        }
        found.extend(host.conditions());
        found
    }

    /// Looks at everything once. What cannot be read is an error of its own, so that the rest can still
    /// be shown.
    pub(crate) fn present(&self) -> Present {
        let version = self.store.active();
        let active = version.as_ref().ok().copied().flatten();
        let config = active.map(|_| self.store.load().map(|(config, _)| config));
        let dns = self.store.link().ask::<State>(&Request::State);
        let (updates, host) = (self.updater().attempts(), Host::look(self.store.root()));
        let mut conditions = Vec::new();
        let mut add = |kind, level, text| {
            conditions.push(Condition { kind, subject: String::new(), level, text, from_dns: false });
        };
        match &config {
            Some(Ok(config)) => {
                if let Some(text) = firewall(config) {
                    add("firewall", Severity::Warning, text);
                }
                if let Some((kind, level, text)) = self.store.follows(config, now()).as_ref().and_then(leader) {
                    add(kind, level, text);
                }
            }
            Some(Err(_)) => add("configuration", Severity::Error, "the configuration cannot be read".into()),
            None => add("no-configuration", Severity::Notice, "there is no configuration yet".into()),
        }
        let dhcp = self.store.dhcp().ok();
        let wanted = matches!(&config, Some(Ok(config)) if !config.dhcp.is_empty());
        conditions.extend(addresses(wanted, dhcp.as_ref()));
        let gateway = self.store.gateway().ok();
        let wanted = matches!(&config, Some(Ok(config)) if config.wants_gateway());
        conditions.extend(pages(wanted, gateway.as_ref(), now()));
        conditions.extend(self.conditions(&dns, active, &updates, &host, false));
        let receivers = self.receivers.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let control = is_running(&self.store.api_socket());
        Present { version, config, dns: dns.ok(), dhcp, gateway, updates, host, receivers, control, conditions }
    }

    fn status(&self) -> Result<Status, Failure> {
        let now = self.present();
        let config = now.config.transpose()?;
        let follow = config.as_ref().and_then(|config| self.store.follows(config, crate::update::now()));
        let list = |list: &List| ListStatus { name: list.name.clone(), copy: self.store.copy(&list.name) };
        Ok(Status {
            program: env!("CARGO_PKG_VERSION").into(),
            version: now.version?,
            versions: self.store.versions()?,
            host: now.host,
            control: now.control,
            dns: now.dns,
            dhcp: now.dhcp,
            gateway: now.gateway,
            follow,
            lists: config.iter().flat_map(|config| &config.list).map(list).collect(),
            updates: now.updates,
            receivers: now.receivers,
            messages: now.conditions.into_iter().map(|condition| condition.text).collect(),
        })
    }

    /// The format of Prometheus. Contains no name and no client.
    fn metrics(&self) -> Result<String, Failure> {
        let status = self.status()?;
        let mut text = String::new();
        // Writing into a text cannot fail.
        let mut metric = |name: &str, kind: &str, help: &str, values: &[(String, String)]| {
            if !values.is_empty() {
                let _ = writeln!(text, "# HELP pacod_gate_{name} {help}\n# TYPE pacod_gate_{name} {kind}");
            }
            for (labels, value) in values {
                let _ = writeln!(text, "pacod_gate_{name}{labels} {value}");
            }
        };
        let one = |value: u64| [(String::new(), value.to_string())];
        metric("dns_up", "gauge", "Whether the DNS process answers.", &one(status.dns.is_some().into()));
        metric("config_version", "gauge", "Active version of the configuration.", &one(status.version.unwrap_or(0)));
        if let Some(dns) = &status.dns {
            let label = |(status, count): (&String, &u64)| (format!("{{status=\"{status}\"}}"), count.to_string());
            let queries: Vec<_> = dns.queries.iter().map(label).collect();
            metric("queries_total", "counter", "Answered queries by what happened to them.", &queries);
            metric("dns_uptime_seconds", "gauge", "Time since the start of the DNS process.", &one(dns.uptime));
            metric("dns_config_version", "gauge", "Version that the DNS process uses.", &one(dns.version));
            metric("policy_names", "gauge", "Different names in the policy.", &one(dns.names as u64));
            metric("paused_groups", "gauge", "Groups for which nothing is blocked.", &one(dns.paused.len() as u64));
            // By position, so that no address leaves the gateway this way.
            let server = |(number, server): (usize, &UpstreamState)| {
                (format!("{{server=\"{number}\"}}"), u8::from(server.works).to_string())
            };
            let servers: Vec<_> = (1..).zip(&dns.upstream).map(server).collect();
            metric("upstream_up", "gauge", "Whether an upstream server works.", &servers);
            metric("dnssec_bogus_total", "counter", "Answers with wrong or missing signatures.", &one(dns.bogus));
            metric("log_skipped_total", "counter", "Queries that are missing in the log.", &one(dns.skipped));
            metric("log_failing", "gauge", "Whether the log cannot be written.", &one(dns.failing.into()));
        }
        let host = &status.host;
        if let Some((all, free)) = host.memory {
            metric("host_memory_bytes", "gauge", "Memory of the machine.", &one(all));
            metric("host_memory_available_bytes", "gauge", "Memory that programs can still get.", &one(free));
        }
        if let Some((all, free)) = host.disk {
            metric("host_disk_bytes", "gauge", "Size of the file system with the data.", &one(all));
            metric("host_disk_free_bytes", "gauge", "Free space on it.", &one(free));
        }
        if let Some([load, ..]) = host.load {
            let load = [(String::new(), format!("{}.{:02}", load / 100, load % 100))];
            metric("host_load1", "gauge", "Processes that want to run, on average over a minute.", &load);
        }
        if let Some(degrees) = host.temperature {
            let degrees = [(String::new(), degrees.to_string())];
            metric("host_temperature_celsius", "gauge", "The hottest sensor.", &degrees);
        }
        // Names of lists consist of letters, digits, - and _.
        let copies =
            status.lists.iter().filter_map(|list| Some((format!("{{list=\"{}\"}}", list.name), list.copy.as_ref()?)));
        let copies: Vec<_> = copies.collect();
        let names: Vec<_> = copies.iter().map(|(label, copy)| (label.clone(), copy.names.to_string())).collect();
        let loaded: Vec<_> = copies.iter().map(|(label, copy)| (label.clone(), copy.loaded.to_string())).collect();
        metric("list_names", "gauge", "Names on a list.", &names);
        metric("list_loaded_timestamp_seconds", "gauge", "When the copy of a list was loaded.", &loaded);
        metric(
            "list_update_failures",
            "gauge",
            "Failed updates since the last success.",
            &one(status.updates.failures.into()),
        );
        let label = |receiver: &ReceiverState| format!("{{receiver=\"{}\"}}", receiver.name);
        let up = |receiver: &ReceiverState| (label(receiver), u8::from(receiver.problem.is_none()).to_string());
        let up: Vec<_> = status.receivers.iter().map(up).collect();
        metric("receiver_up", "gauge", "Whether the last alert reached the receiver.", &up);
        let lost: Vec<_> = status.receivers.iter().map(|one| (label(one), one.lost.to_string())).collect();
        metric("receiver_lost_total", "counter", "Alerts that the receiver never got.", &lost);
        Ok(text)
    }

    /// Looks through the whole query log. Each client and domain appear once for each hour.
    fn findings(&self) -> Result<Vec<Finding>, Failure> {
        let (config, _) = self.store.load()?;
        if config.log.level != "full" {
            // Otherwise "nothing found" would be a wrong promise.
            return Err(Failure::new(422, "this needs names and clients in the query log: log.level = \"full\""));
        }
        let mut detector = Detector::new(&config.detection);
        let mut found: Vec<Finding> = Vec::new();
        // If the DNS process does not run, everything is written anyway.
        let _ = self.store.link().ask::<()>(&Request::Flush);
        let list = match files(&self.store.log()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            result => result.map_err(|error| Failure::new(500, error))?,
        };
        for (hour, path) in list {
            // Removed because of its age in the meantime, or damaged: the others still count.
            let Ok(mut reader) = File::open(&path).and_then(|file| Reader::new(file, hour)) else { continue };
            let start = found.len();
            let add = |record: Record| {
                if let Some(finding) = detector.add(&record)
                    && !found[start..].iter().any(|other| {
                        other.client == finding.client
                            && other.kind == finding.kind
                            && (other.domain == finding.domain || finding.kind == Kind::Generated)
                    })
                {
                    found.push(finding);
                }
                found.len() < FINDINGS
            };
            reader.read(add).map_err(|error| Failure::new(500, error))?;
        }
        Ok(found)
    }

    fn queries(&self, search: &Search, out: Out) -> Result<(), Failure> {
        let directory = self.store.log();
        let broken = |error: io::Error| Failure::new(500, format!("{}: {error}", directory.display()));
        let flush = || match self.store.link().ask::<()>(&Request::Flush) {
            // Then the files are complete anyway.
            Ok(()) | Err(LinkError::NotRunning) => Ok(()),
            Err(error) => Err(Failure::from(error)),
        };
        let list = || match files(&directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            result => result.map_err(broken),
        };
        flush()?;
        let mut found: VecDeque<Record> = VecDeque::new();
        let mut last: Option<(PathBuf, Reader<File>)> = None;
        // The latest file first. The oldest queries of a file are at its start, so it is read to its
        // end, but only as many lines are kept as are still missing.
        for (hour, path) in list()?.into_iter().rev() {
            let missing = search.limit - found.len();
            if missing == 0 && (last.is_some() || !search.follow) {
                break;
            }
            // Removed because of its age in the meantime, or damaged: the others still count.
            let Ok(mut reader) = File::open(&path).and_then(|file| Reader::new(file, hour)) else { continue };
            let mut here = VecDeque::new();
            let keep = |record: Record| {
                if missing > 0 && matches(search, &record) {
                    if here.len() == missing {
                        here.pop_front();
                    }
                    here.push_back(record);
                }
                true
            };
            reader.read(keep).map_err(broken)?;
            here.append(&mut found);
            found = here;
            last.get_or_insert((path, reader));
        }
        let mut names = Names::new(&self.store);
        // Also without a line: the reader should know that the search is running.
        if !out(names.lines(found)) || !search.follow {
            return Ok(());
        }
        loop {
            std::thread::sleep(LOOK);
            // The DNS process may be restarting. Its queries show up later.
            let _ = flush();
            // Before reading: if there is a later file, the one before it is complete.
            let files = list()?;
            let mut new = VecDeque::new();
            let mut take = |record: Record| {
                if matches(search, &record) {
                    new.push_back(record);
                }
                true
            };
            if let Some((_, reader)) = &mut last {
                reader.read(&mut take).map_err(broken)?;
            }
            let place = last.as_ref().and_then(|(path, _)| files.iter().position(|(_, other)| other == path));
            let later = match (&last, place) {
                (None, _) => 0,
                (Some(_), Some(place)) => place + 1,
                // It was removed, so all others are later ones.
                (Some(_), None) => 0,
            };
            for (hour, path) in files.into_iter().skip(later) {
                // Not even its start is written yet: next time.
                let Ok(mut reader) = File::open(&path).and_then(|file| Reader::new(file, hour)) else { break };
                reader.read(&mut take).map_err(broken)?;
                last = Some((path, reader));
            }
            let mut lines = names.lines(new);
            if lines.is_empty() {
                // Shows whether anybody is still there.
                lines.push(b'\n');
            }
            if !out(lines) {
                return Ok(());
            }
        }
    }
}

/// What is wrong with the DHCP server. Nothing, if nobody has wanted one.
pub(crate) fn addresses(wanted: bool, dhcp: Option<&DhcpState>) -> Vec<Condition> {
    let condition = |kind, subject: &str, level, text| {
        let subject = subject.into();
        Condition { kind, subject, level, text, from_dns: false }
    };
    let Some(dhcp) = dhcp else {
        let text = "the DHCP process is not running, so devices get no addresses".into();
        let stopped = condition("dhcp-stopped", "", Severity::Error, text);
        return if wanted { vec![stopped] } else { Vec::new() };
    };
    let lacks =
        |what: &String| condition("dhcp-unprotected", what, Severity::Warning, format!("dhcp runs without {what}"));
    let wrong = |range: &RangeState| {
        let text = format!("no addresses on {}: {}", range.interface, range.problem.as_ref()?);
        Some(condition("dhcp", &range.interface, Severity::Error, text))
    };
    let wrong6 = |range: &RangeState| {
        let what = range.ipv6.as_ref()?.problem.as_ref()?;
        let text = format!("no settings over IPv6 on {}: {what}", range.interface);
        Some(condition("dhcp-ipv6", &range.interface, Severity::Warning, text))
    };
    let full = |range: &RangeState| {
        let RangeState { interface, leased, size, .. } = range;
        let level = match range {
            _ if range.problem.is_some() || u64::from(*leased) * 10 < u64::from(*size) * 9 || *size == 0 => {
                return None;
            }
            _ if leased >= size => Severity::Error,
            _ => Severity::Warning,
        };
        let text = format!("almost no addresses left on {interface}: {leased} of {size} are in use");
        Some(condition("dhcp-range", interface, level, text))
    };
    let others = |range: &RangeState| {
        let RangeState { interface, others, .. } = range;
        let known: Vec<_> = others.iter().map(ToString::to_string).collect();
        let known = known.join(", ");
        let (level, text) = match range {
            _ if others.is_empty() => return None,
            RangeState { waits: true, .. } => {
                let what = "stop it, or set with_others = true";
                (Severity::Error, format!("no addresses on {interface}: another DHCP server answers ({known}); {what}"))
            }
            _ => (Severity::Warning, format!("another DHCP server answers on {interface}: {known}")),
        };
        Some(condition("dhcp-others", interface, level, text))
    };
    let flood = |range: &RangeState| {
        let text = format!("too many new devices at once on {}: only some of them get an address", range.interface);
        range.limited.then(|| condition("dhcp-flood", &range.interface, Severity::Warning, text))
    };
    let storage = dhcp.problem.iter().map(|what| {
        let text = format!("devices get no addresses, because the leases cannot be written: {what}");
        condition("dhcp-leases", "", Severity::Error, text)
    });
    let ranges = || dhcp.ranges.iter();
    dhcp.unprotected
        .iter()
        .map(lacks)
        .chain(storage)
        .chain(ranges().filter_map(wrong))
        .chain(ranges().filter_map(wrong6))
        .chain(ranges().filter_map(full))
        .chain(ranges().filter_map(flood))
        .chain(ranges().filter_map(others))
        .collect()
}

/// How many days before its end the certificate of the URL gateway is a reason for a message.
const CERTIFICATE: i64 = 30;

/// What is wrong with following. That the leader was away for a moment is only shown.
fn leader(state: &FollowState) -> Option<(&'static str, Severity, String)> {
    let problem = state.problem.as_deref().unwrap_or("no answer");
    if state.refused {
        return Some(("leader-refused", Severity::Error, format!("the policy of the leader is not used: {problem}")));
    }
    let silent = || format!("no contact with the leader for more than a day, so the policy may be old: {problem}");
    state.silent.then(|| ("leader-silent", Severity::Warning, silent()))
}

/// What is wrong with the URL gateway. Nothing, if nobody has wanted one.
pub(crate) fn pages(wanted: bool, gateway: Option<&GatewayState>, now: i64) -> Vec<Condition> {
    let condition = |kind, subject: &str, level, text| {
        let subject = subject.into();
        Condition { kind, subject, level, text, from_dns: false }
    };
    const EFFECT: &str = "the fallback of each url_rule counts";
    let Some(gateway) = gateway.filter(|_| wanted) else {
        let stopped = || {
            condition("gateway-stopped", "", Severity::Error, format!("the URL gateway is not running, so {EFFECT}"))
        };
        return wanted.then(stopped).into_iter().collect();
    };
    let lacks = |what: &String| {
        condition("gateway-unprotected", what, Severity::Warning, format!("the URL gateway runs without {what}"))
    };
    let mut conditions: Vec<_> = gateway.unprotected.iter().map(lacks).collect();
    if let Some(problem) = &gateway.log {
        let text = format!("the log of the URL gateway cannot be written: {problem}");
        conditions.push(condition("gateway-log", "", Severity::Warning, text));
    }
    if let Some(problem) = &gateway.problem {
        let text = format!("the certificate of the URL gateway cannot be used, so {EFFECT}: {problem}");
        conditions.push(condition("gateway-certificate", "", Severity::Error, text));
        return conditions;
    }
    if let Some(days) = gateway.until.map(|until| (until - now) / (24 * 3600)).filter(|days| *days < CERTIFICATE) {
        let text = format!("the certificate of the URL gateway ends in {days} days; use: pacod-gate ca sign");
        conditions.push(condition("gateway-certificate-ends", "", Severity::Warning, text));
    }
    if let Some(first) = gateway.uncovered.first() {
        let more = match gateway.uncovered.len() - 1 {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        let text = format!(
            "the certificate of the URL gateway is not for {first}{more}, so {EFFECT} there; use: pacod-gate ca sign"
        );
        conditions.push(condition("gateway-hosts", "", Severity::Warning, text));
    }
    conditions
}

/// Whether the firewall has other rules than the configuration, as far as this process can know.
fn firewall(config: &Config) -> Option<String> {
    let wanted = config.firewall().ok().flatten();
    let approved = File::open(APPROVED).ok().and_then(|file| {
        let mut text = String::new();
        file.take(MAX_RULES as u64).read_to_string(&mut text).ok()?;
        serde_json::from_str::<FirewallRules>(&text).ok()
    });
    // Without approved ones, the rules may be for a router.
    let what = match (wanted, approved?) {
        (Some(wanted), approved) if wanted == approved => return None,
        (None, _) => "the firewall still has rules, but bypass.interfaces is empty; use: pacod-gate firewall remove",
        (Some(_), _) => "the firewall has other rules than the configuration; use: pacod-gate firewall activate",
    };
    Some(what.into())
}

fn json(value: &impl Serialize, out: Out) -> Result<(), Failure> {
    out(serde_json::to_vec(value).map_err(|error| Failure::new(500, error))?);
    Ok(())
}

fn matches(search: &Search, record: &Record) -> bool {
    search.client.is_none_or(|client| record.client == Some(client.to_canonical()))
        && search.status.is_none_or(|status| record.status == status)
        && search
            .name
            .as_ref()
            .is_none_or(|text| record.name.as_ref().is_some_and(|name| name.to_string().contains(text.as_str())))
}

/// Names the causes of log lines with the configuration that was active at that moment.
pub(crate) struct Names<'a> {
    store: &'a Store,
    known: HashMap<u64, Option<Config>>,
}

impl Names<'_> {
    pub(crate) fn new(store: &Store) -> Names<'_> {
        Names { store, known: HashMap::new() }
    }

    /// The entry of the configuration that led to an answer.
    pub(crate) fn reason(&mut self, record: &Record) -> Reason {
        if self.known.len() >= REMEMBERED && !self.known.contains_key(&record.version) {
            self.known.clear();
        }
        let load = || self.store.version(record.version).ok().map(|(config, _)| config);
        let config = self.known.entry(record.version).or_insert_with(load);
        Reason::new(record.cause, config.as_ref())
    }

    fn lines(&mut self, records: impl IntoIterator<Item = Record>) -> Vec<u8> {
        let mut text = Vec::new();
        for record in records {
            let line = Line {
                time: record.time,
                client: record.client.map(|client| client.to_string()),
                name: record.name.map(|name| name.to_string()),
                qtype: type_name(record.qtype),
                status: record.status.word().into(),
                code: record.rcode,
                reason: self.reason(&record),
                micros: record.micros,
            };
            // A line of numbers and texts can always be written.
            if serde_json::to_writer(&mut text, &line).is_ok() {
                text.push(b'\n');
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditions_of_the_url_gateway() {
        let day = 24 * 3600;
        let sound = GatewayState { until: Some(180 * day), hosts: 1, ..GatewayState::default() };
        let kinds = |gateway: Option<&GatewayState>| {
            let all = pages(true, gateway, 0).into_iter();
            all.map(|condition| (condition.kind, condition.level)).collect::<Vec<_>>()
        };
        assert_eq!(kinds(Some(&sound)), []);
        assert_eq!(kinds(None), [("gateway-stopped", Severity::Error)]);
        assert!(pages(false, None, 0).is_empty());
        let found = GatewayState { until: Some(29 * day), ..sound.clone() };
        assert_eq!(kinds(Some(&found)), [("gateway-certificate-ends", Severity::Warning)]);
        let found = GatewayState { problem: Some("there is none yet".into()), until: None, ..sound.clone() };
        assert_eq!(kinds(Some(&found)), [("gateway-certificate", Severity::Error)]);
        let found = GatewayState { uncovered: vec!["a.example".into(), "b.example".into()], ..sound.clone() };
        assert_eq!(kinds(Some(&found)), [("gateway-hosts", Severity::Warning)]);
        assert!(pages(true, Some(&found), 0)[0].text.contains("not for a.example and 1 more"));
        let found = GatewayState { unprotected: vec!["seccomp".into()], ..sound };
        assert_eq!(kinds(Some(&found)), [("gateway-unprotected", Severity::Warning)]);
    }

    #[test]
    fn conditions_of_the_dhcp_server() {
        let kinds = |range: RangeState| -> Vec<(&str, Severity)> {
            let state = DhcpState { ranges: vec![range], ..DhcpState::default() };
            addresses(true, Some(&state)).into_iter().map(|found| (found.kind, found.level)).collect()
        };
        let range = RangeState { interface: "eth0".into(), size: 100, ..RangeState::default() };
        let others = vec![[192, 0, 2, 1].into()];
        assert_eq!(kinds(range.clone()), []);
        assert_eq!(kinds(RangeState { leased: 89, ..range.clone() }), []);
        assert_eq!(kinds(RangeState { leased: 90, ..range.clone() }), [("dhcp-range", Severity::Warning)]);
        assert_eq!(kinds(RangeState { leased: 100, ..range.clone() }), [("dhcp-range", Severity::Error)]);
        // The search itself is no reason for a message, only what it finds.
        assert_eq!(kinds(RangeState { waits: true, size: 0, ..range.clone() }), []);
        let found = RangeState { waits: true, size: 0, others: others.clone(), ..range.clone() };
        assert_eq!(kinds(found), [("dhcp-others", Severity::Error)]);
        assert_eq!(kinds(RangeState { others, ..range }), [("dhcp-others", Severity::Warning)]);
        assert_eq!(addresses(true, None).len(), 1);
        assert!(addresses(false, None).is_empty());
    }
}
