use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use pacod_gate_config::{Config, MAX_CONFIG, Problem};
use pacod_gate_policy::Policy;
use serde::{Deserialize, Serialize};

use crate::audit::{Action, Actor, Audit, AuditError, Change};
use crate::diff::difference;
use crate::link::{Activated, DhcpLeases, DhcpRequest, DhcpState, GatewayRequest, GatewayState, Link, LinkError};

/// How many versions are kept, the active one included.
pub const KEPT: usize = 5;
/// Longest list, in bytes: about ten times the largest one in use today.
pub(crate) const MAX_LIST: u64 = 200 << 20;

/// The directory with all versions of configuration and policy:
///
/// ```text
/// lists/<name>, <name>.json             last good copy of each list, and where it is from
/// versions/<number>/config.toml, policy one directory for each version
/// current                               link to the active version
/// log/                                  the query log, written by the DNS process
/// lock                                  held while something changes
/// dns/socket                            how other processes reach the DNS process
/// control/socket                        the API
/// control/audit/                        who changed what; see `audit`
/// ```
///
/// A version is complete before it gets its name, and never changes afterwards. `current` is
/// replaced in one step. So a power failure at any moment leaves a sound version active.
#[derive(Debug)]
pub struct Store {
    root: PathBuf,
}

/// Why nothing was changed.
#[derive(Debug)]
pub enum Error {
    /// The configuration is wrong.
    Config(Problem),
    /// The directory cannot be used.
    Io(PathBuf, io::Error),
    /// A list, by its name, cannot be loaded.
    List(String, String),
    /// Another change is running.
    Busy,
    /// There is no earlier version.
    NoVersion,
    /// The DNS process does not use the new version, so the old one stays active.
    Dns(LinkError),
    /// Somebody else has changed the configuration meanwhile.
    Changed,
    /// The change could not be written down.
    Audit(AuditError),
    /// The policy of the leader is not used.
    Leader(String),
}

impl From<AuditError> for Error {
    fn from(error: AuditError) -> Error {
        Error::Audit(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(problem) => problem.fmt(f),
            Error::Io(path, error) => write!(f, "{}: {error}", path.display()),
            Error::List(name, what) => write!(f, "list {name}: {what}"),
            Error::Busy => f.write_str("another change is running"),
            Error::Changed => f.write_str("somebody else has changed the configuration meanwhile; nothing was changed"),
            Error::NoVersion => f.write_str("there is no earlier version"),
            Error::Dns(error) => write!(f, "{error}; nothing was changed"),
            Error::Audit(error) => error.fmt(f),
            Error::Leader(what) => write!(f, "the policy of the leader: {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// What a check has found.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Checked {
    /// Different names in the policy.
    pub names: usize,
    /// Size of the policy file in bytes.
    pub bytes: u64,
    /// What works but is probably not meant.
    pub warnings: Vec<Problem>,
}

/// A new active version.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Applied {
    /// Its number.
    pub version: u64,
    /// What the check has found.
    pub checked: Checked,
    /// The answer of the DNS process; none if it is not running.
    pub dns: Option<Activated>,
}

/// An earlier version that is active again.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct RolledBack {
    /// Its number.
    pub version: u64,
    /// The answer of the DNS process; none if it is not running.
    pub dns: Option<Activated>,
}

/// Why there is a new version.
enum Why {
    Apply,
    /// Lists have changed, and how.
    Lists(String),
    /// Everything comes from this backup.
    Restore(String),
    /// The policy with this number comes from the leader.
    Bundle(i64),
}

impl Store {
    /// Uses this directory. It is created with the first change.
    pub fn new(root: impl Into<PathBuf>) -> Store {
        Store { root: root.into() }
    }

    /// The directory of the query log.
    pub fn log(&self) -> PathBuf {
        self.root.join("log")
    }

    /// The directory of everything.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The directory with certificate and key for encrypted DNS. Only the DNS process reads it.
    pub fn tls(&self) -> PathBuf {
        self.root.join("tls")
    }

    /// The directory of all versions.
    pub fn versions_directory(&self) -> PathBuf {
        self.root.join("versions")
    }

    /// The socket of the DNS process.
    pub fn dns_socket(&self) -> PathBuf {
        self.root.join("dns").join("socket")
    }

    /// The directory of the DHCP process.
    pub fn dhcp_directory(&self) -> PathBuf {
        self.root.join("dhcp")
    }

    /// The socket of the DHCP process.
    pub fn dhcp_socket(&self) -> PathBuf {
        self.dhcp_directory().join("socket")
    }

    /// The directory with the certificates of the URL gateway. Only the gateway reads it.
    pub fn gateway_directory(&self) -> PathBuf {
        self.root.join("gateway")
    }

    /// The socket of the URL gateway.
    pub fn gateway_socket(&self) -> PathBuf {
        self.gateway_directory().join("socket")
    }

    /// The directory with the log of the URL gateway.
    pub fn hits_directory(&self) -> PathBuf {
        self.gateway_directory().join("log")
    }

    /// The socket of the DNS process for the URL gateway.
    pub fn steering_socket(&self) -> PathBuf {
        self.root.join("dns").join("gateway")
    }

    /// The real place of a file with a secret for somebody else. Files of the gateway itself are refused:
    /// otherwise whoever may change the configuration could have passwords and keys sent to any address.
    pub(crate) fn foreign(&self, path: &mut Option<PathBuf>) -> Result<(), String> {
        let Some(given) = path else { return Ok(()) };
        let wrong = |given: &Path, what: &str| format!("{}: {what}", given.display());
        let real = given.canonicalize().map_err(|error| wrong(given, &error.to_string()))?;
        let own = self.root.canonicalize().map_err(|error| wrong(&self.root, &error.to_string()))?;
        if real.starts_with(own) {
            return Err(wrong(given, "this file belongs to pacod-gate itself and is not sent to anybody"));
        }
        *given = real;
        Ok(())
    }

    /// Certificate and key of the API over HTTPS. Only for `control`.
    pub fn api_tls(&self) -> PathBuf {
        self.root.join("control").join("tls")
    }

    /// The socket of the API.
    pub fn api_socket(&self) -> PathBuf {
        self.root.join("control").join("socket")
    }

    /// The way to the DNS process.
    pub fn link(&self) -> Link {
        Link::new(self.dns_socket())
    }

    /// How the DHCP process is doing.
    pub(crate) fn dhcp(&self) -> Result<DhcpState, LinkError> {
        Link::new(self.dhcp_socket()).ask(&DhcpRequest::State)
    }

    /// How the URL gateway is doing.
    pub(crate) fn gateway(&self) -> Result<GatewayState, LinkError> {
        Link::new(self.gateway_socket()).ask(&GatewayRequest::State)
    }

    /// The addresses that belong to devices.
    pub(crate) fn dhcp_leases(&self) -> Result<DhcpLeases, LinkError> {
        Link::new(self.dhcp_socket()).ask(&DhcpRequest::Leases)
    }

    pub(crate) fn lists(&self) -> PathBuf {
        self.root.join("lists")
    }

    /// A new directory on the same file system, for files that may get a permanent name.
    pub(crate) fn temporary(&self) -> Result<Temporary, Error> {
        create_dir(&self.lists())?;
        Temporary::new(&self.lists())
    }

    /// Replaces a small file in one step.
    pub(crate) fn write_json(&self, path: &Path, content: &impl serde::Serialize) -> Result<(), Error> {
        self.write_json_in(&self.lists(), path, content)
    }

    /// The same for a file in another directory.
    pub(crate) fn write_json_in(
        &self,
        directory: &Path,
        path: &Path,
        content: &impl serde::Serialize,
    ) -> Result<(), Error> {
        let wrong = |error| Error::Io(path.into(), error);
        create_dir(directory)?;
        let place = Temporary::new(directory)?;
        let new = place.0.join("json");
        write_new(&new, &serde_json::to_vec(content).map_err(|error| wrong(error.into()))?)?;
        fs::rename(&new, path).map_err(wrong)?;
        sync(directory)
    }

    /// Whether a list is newer than the active policy.
    pub(crate) fn is_outdated(&self, config: &Config) -> Result<bool, Error> {
        let modified = |path: PathBuf| {
            fs::metadata(&path).and_then(|found| found.modified()).map_err(|error| Error::Io(path, error))
        };
        let policy = modified(self.active_directory()?.join("policy"))?;
        for list in &config.list {
            if modified(self.list(&list.name)).is_ok_and(|loaded| loaded > policy) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Compiles the active configuration again, with the lists as they are now. `lists` says how they
    /// have changed.
    pub(crate) fn reapply(&self, by: &Actor, lists: String) -> Result<Applied, Error> {
        self.replace(None, None, by, Why::Lists(lists))
    }

    /// Who changed what.
    pub(crate) fn audit(&self) -> Audit {
        Audit::new(&self.root)
    }

    /// The file of a list as loaded. `name` comes from a checked configuration.
    pub fn list(&self, name: &str) -> PathBuf {
        self.lists().join(name)
    }

    /// The directory of the active version itself. Whoever reads several files of one version must
    /// use this, because the link can change in between.
    pub fn active_directory(&self) -> Result<PathBuf, Error> {
        fs::canonicalize(self.current()).map_err(|error| Error::Io(self.current(), error))
    }

    /// The link to the active version.
    pub fn current(&self) -> PathBuf {
        self.root.join("current")
    }

    /// The active configuration, with the policy file that was made from it.
    pub fn load(&self) -> Result<(Config, PathBuf), Error> {
        read_version(&self.active_directory()?)
    }

    /// The configuration and the policy file of one version.
    pub fn version(&self, version: u64) -> Result<(Config, PathBuf), Error> {
        read_version(&self.directory(version))
    }

    /// The text of the active configuration.
    pub fn text(&self) -> Result<String, Error> {
        read_config(&self.active_directory()?.join("config.toml"))
    }

    /// The hash of the active configuration; of an empty text if there is none.
    pub(crate) fn base(&self) -> Result<String, Error> {
        let text = if self.active()?.is_some() { self.text()? } else { String::new() };
        Ok(crate::audit::hash(text.as_bytes()))
    }

    /// Checks a configuration completely, up to a finished policy, without activating it. A list
    /// that is not loaded yet is a warning.
    pub fn check(&self, text: &str) -> Result<Checked, Error> {
        // Next to nothing of this is worth keeping, so it goes to the place for temporary files.
        let place = Temporary::new(&std::env::temp_dir())?;
        self.compile(text, &place.0, true)
    }

    /// Checks a configuration, stores it as a new version and makes it the active one. If the DNS
    /// process is running, it must accept the version first.
    pub fn apply(&self, text: &str, by: &Actor) -> Result<Applied, Error> {
        self.apply_to(text, None, by)
    }

    /// The same, but only if the active configuration still has the hash `base`. So nobody takes back
    /// what somebody else has changed meanwhile.
    pub fn apply_to(&self, text: &str, base: Option<&str>, by: &Actor) -> Result<Applied, Error> {
        self.replace(Some(text), base, by, Why::Apply)
    }

    /// The same with the configuration of a backup. `from` says which one.
    pub(crate) fn restore(&self, text: &str, by: &Actor, from: String) -> Result<Applied, Error> {
        self.replace(Some(text), None, by, Why::Restore(from))
    }

    /// The same with the policy of the leader.
    pub(crate) fn use_bundle(&self, text: &str, base: &str, by: &Actor, serial: i64) -> Result<Applied, Error> {
        self.replace(Some(text), Some(base), by, Why::Bundle(serial))
    }

    /// Without a text: the active one again.
    fn replace(&self, text: Option<&str>, base: Option<&str>, by: &Actor, why: Why) -> Result<Applied, Error> {
        let _lock = self.lock()?;
        // Read only now: before, another change could still be running.
        let old;
        let text = match text {
            Some(text) => text,
            None => {
                old = self.text()?;
                &old
            }
        };
        if let Some(base) = base
            && base != self.base()?
        {
            return Err(Error::Changed);
        }
        if matches!(why, Why::Apply) {
            self.may_change(text)?;
        }
        let versions = self.root.join("versions");
        create_dir(&versions)?;
        let version = self.versions()?.last().map_or(1, |last| last + 1);
        let place = Temporary::new(&versions)?;
        let checked = self.compile(text, &place.0, false)?;
        write_new(&place.0.join("config.toml"), text.as_bytes())?;
        let config = Config::parse(text).map_err(Error::Config)?;
        if config.bundle.serve {
            self.keep_lists(&config, &place.0)?;
        }
        sync(&place.0)?;
        let active = self.active()?;
        let about = match active {
            Some(active) => format!("version {version} instead of {active}"),
            None => format!("version {version}, the first one"),
        };
        let difference = || difference(&self.old_text(active), text);
        let change = match why {
            Why::Lists(difference) => Change { action: Action::Lists, about, difference },
            Why::Apply => Change { action: Action::Apply, about, difference: difference() },
            Why::Bundle(serial) => Change {
                action: Action::Bundle,
                about: format!("{about}, number {serial} of the leader"),
                difference: difference(),
            },
            Why::Restore(from) => {
                Change { action: Action::Restore, about: format!("{about}, {from}"), difference: difference() }
            }
        };
        let dns = self.audit().change(by, change, || {
            let target = self.directory(version);
            fs::rename(&place.0, &target).map_err(|error| Error::Io(target, error))?;
            sync(&versions)?;
            let dns = self.activate(version);
            // Refused, so nobody uses it. After any other error, the DNS process may have
            // accepted it: then it stays until it is one of the oldest.
            if matches!(dns, Err(Error::Dns(LinkError::Refused(_)))) {
                let _ = fs::remove_dir_all(self.directory(version));
            }
            dns
        })?;
        self.remove_old()?;
        Ok(Applied { version, checked, dns })
    }

    /// Makes the version before the active one active again, without loading or compiling anything.
    pub fn rollback(&self, by: &Actor) -> Result<RolledBack, Error> {
        self.rollback_from(None, by)
    }

    /// As `rollback`, but only if this version is still the active one.
    pub fn rollback_from(&self, from: Option<u64>, by: &Actor) -> Result<RolledBack, Error> {
        let _lock = self.lock()?;
        let active = self.active()?.ok_or(Error::NoVersion)?;
        if from.is_some_and(|from| from != active) {
            return Err(Error::Changed);
        }
        let mut earlier = self.versions()?.into_iter().rev().filter(|version| *version < active);
        // One that was damaged on the disk is of no use.
        let sound = |version: &u64| Policy::open(&self.directory(*version).join("policy")).is_ok();
        let version = earlier.find(sound).ok_or(Error::NoVersion)?;
        let change = Change {
            action: Action::Rollback,
            about: format!("version {version} again, instead of {active}; also with its lists"),
            difference: difference(&self.old_text(Some(active)), &self.old_text(Some(version))),
        };
        let dns = self.audit().change(by, change, || self.activate(version))?;
        Ok(RolledBack { version, dns })
    }

    /// The text of a version, for a comparison. One that cannot be read counts as empty, so that the
    /// difference shows everything.
    fn old_text(&self, version: Option<u64>) -> String {
        let read = |version| read_config(&self.directory(version).join("config.toml")).ok();
        version.and_then(read).unwrap_or_default()
    }

    /// Makes the DNS process use the active version if it uses another one. This can happen if a
    /// process or the power failed in the middle of a change. Returns whether it was necessary.
    pub fn align(&self) -> Result<bool, Error> {
        let _lock = self.lock()?;
        let Some(active) = self.active()? else { return Ok(false) };
        let link = self.link();
        let state: crate::link::State = match link.ask(&crate::link::Request::State) {
            Ok(state) => state,
            Err(LinkError::NotRunning) => return Ok(false),
            Err(error) => return Err(Error::Dns(error)),
        };
        if state.version == active {
            return Ok(false);
        }
        link.activate(active).map_err(Error::Dns)?;
        Ok(true)
    }

    /// The number of the active version.
    pub fn active(&self) -> Result<Option<u64>, Error> {
        match fs::read_link(self.current()) {
            Ok(target) => Ok(target.file_name().and_then(|name| name.to_str()).and_then(|name| name.parse().ok())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Error::Io(self.current(), error)),
        }
    }

    /// The numbers of all versions, in rising order.
    pub fn versions(&self) -> Result<Vec<u64>, Error> {
        let path = self.root.join("versions");
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::Io(path, error)),
        };
        let number = |entry: fs::DirEntry| entry.file_name().to_str()?.parse::<u64>().ok();
        let mut versions: Vec<u64> = entries.flatten().filter_map(number).collect();
        versions.sort_unstable();
        Ok(versions)
    }

    fn directory(&self, version: u64) -> PathBuf {
        self.root.join("versions").join(format!("{version:08}"))
    }

    fn compile(&self, text: &str, target: &Path, lists_may_miss: bool) -> Result<Checked, Error> {
        let config = Config::parse(text).map_err(Error::Config)?;
        let mut warnings = config.warnings();
        let mut compiler = config.compiler().map_err(Error::Config)?;
        let protected = config.protected().map_err(Error::Config)?;
        for (number, list) in config.list.iter().enumerate() {
            let path = self.list(&list.name);
            let wrong = |what: String| Error::Config(Problem { place: format!("list {}", list.name), what });
            match File::open(&path) {
                Ok(file) => {
                    let reader = io::BufReader::new(file);
                    let mut left_out = Vec::new();
                    let add = |entry: pacod_gate_lists::Entry| {
                        if list.action == "block" && protected.conflicts(&entry.name, entry.subdomains) {
                            left_out.push(entry.name.to_string());
                        } else {
                            compiler.add(number, &entry.name, entry.subdomains);
                        }
                    };
                    pacod_gate_lists::parse(reader, MAX_LIST, add).map_err(|error| wrong(error.to_string()))?;
                    if let Some(first) = left_out.first() {
                        let what = format!("{} entries would block protected names, such as {first}", left_out.len());
                        warnings.push(Problem { place: format!("list {}", list.name), what });
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let what = "it is not loaded yet".to_string();
                    if !lists_may_miss {
                        return Err(wrong(what));
                    }
                    warnings.push(Problem { place: format!("list {}", list.name), what });
                }
                Err(error) => return Err(Error::Io(path, error)),
            }
        }
        let path = target.join("policy");
        compiler.write(&path).map_err(|error| Error::Config(config.explain(&error)))?;
        // The same check as in the DNS process, which would refuse the file later.
        let policy = Policy::open(&path).map_err(|error| Error::Io(path.clone(), io::Error::other(error)))?;
        let bytes = fs::metadata(&path).map_err(|error| Error::Io(path, error))?.len();
        Ok(Checked { names: policy.names(), bytes, warnings })
    }

    /// Asks the DNS process first, so that a version which it refuses is never the active one.
    fn activate(&self, version: u64) -> Result<Option<Activated>, Error> {
        let link = self.link();
        let dns = link.activate(version).map_err(Error::Dns)?;
        let result = self.point_to(version);
        if result.is_err()
            && dns.is_some()
            && let Ok(Some(old)) = self.active()
        {
            // For example no room on the disk. If this fails too, `align` repeats it.
            let _ = link.activate(old);
        }
        result.map(|()| dns)
    }

    /// Replaces the link in one step.
    fn point_to(&self, version: u64) -> Result<(), Error> {
        let next = self.root.join("current.new");
        let wrong = |error| Error::Io(next.clone(), error);
        // Left behind if the power failed at this point before.
        match fs::remove_file(&next) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(wrong(error)),
            _ => {}
        }
        std::os::unix::fs::symlink(format!("versions/{version:08}"), &next).map_err(wrong)?;
        fs::rename(&next, self.current()).map_err(wrong)?;
        sync(&self.root)
    }

    /// Removes the oldest versions, but never the active one, and what an interrupted change left.
    fn remove_old(&self) -> Result<(), Error> {
        let active = self.active()?;
        let versions = self.versions()?;
        let old = versions.len().saturating_sub(KEPT);
        for version in versions.into_iter().take(old).filter(|version| Some(*version) != active) {
            let path = self.directory(version);
            fs::remove_dir_all(&path).map_err(|error| Error::Io(path, error))?;
        }
        let path = self.root.join("versions");
        for entry in fs::read_dir(&path).map_err(|error| Error::Io(path, error))?.flatten() {
            if entry.file_name().to_str().is_some_and(|name| name.starts_with(PREFIX)) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        Ok(())
    }

    /// Held by the system, so it ends with the process in every case.
    pub(crate) fn lock(&self) -> Result<File, Error> {
        lock(&self.root)
    }
}

/// Locks a directory of the store for as long as the file lives.
pub(crate) fn lock(directory: &Path) -> Result<File, Error> {
    create_dir(directory)?;
    let path = directory.join("lock");
    let file = OpenOptions::new().create(true).truncate(false).write(true).open(&path);
    let file = file.map_err(|error| Error::Io(path.clone(), error))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::Busy),
        Err(TryLockError::Error(error)) => Err(Error::Io(path, error)),
    }
}

fn read_version(directory: &Path) -> Result<(Config, PathBuf), Error> {
    let config = Config::parse(&read_config(&directory.join("config.toml"))?).map_err(Error::Config)?;
    Ok((config, directory.join("policy")))
}

/// Reads a configuration file, but no more than allowed.
fn read_config(path: &Path) -> Result<String, Error> {
    let wrong = |error| Error::Io(path.into(), error);
    let mut text = String::new();
    File::open(path).map_err(wrong)?.take(MAX_CONFIG as u64 + 1).read_to_string(&mut text).map_err(wrong)?;
    Ok(text)
}

const PREFIX: &str = ".new-";

/// A new directory that disappears again unless it is renamed.
#[derive(Debug)]
pub(crate) struct Temporary(PathBuf);

impl Temporary {
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    fn new(parent: &Path) -> Result<Temporary, Error> {
        use std::hash::{BuildHasher, RandomState};
        use std::os::unix::fs::DirBuilderExt;
        // Fails if the name exists, so nobody can prepare it.
        let path = parent.join(format!("{PREFIX}{:016x}", RandomState::new().hash_one(std::process::id())));
        DirBuilder::new().mode(0o750).create(&path).map_err(|error| Error::Io(path.clone(), error))?;
        Ok(Temporary(path))
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Readable for the group, to which the DNS process belongs, and for nobody else.
pub(crate) fn create_dir(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::DirBuilderExt;
    DirBuilder::new().recursive(true).mode(0o750).create(path).map_err(|error| Error::Io(path.into(), error))
}

pub(crate) fn write_new(path: &Path, content: &[u8]) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let write = || {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o640).open(path)?;
        file.write_all(content)?;
        file.sync_all()
    };
    write().map_err(|error| Error::Io(path.into(), error))
}

/// Waits until the names in a directory are on the disk.
pub(crate) fn sync(path: &Path) -> Result<(), Error> {
    File::open(path).and_then(|directory| directory.sync_all()).map_err(|error| Error::Io(path.into(), error))
}
