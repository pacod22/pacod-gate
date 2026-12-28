//! One encrypted file with everything that is needed to go on elsewhere: the active configuration, the
//! copies of its lists, the users, and the leases of the DHCP server. Without the lists, another day would give other decisions.
//!
//! What it never contains: private keys, files with secrets of other services, app passwords, logs, and
//! the overview of devices.

mod sealed;

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use pacod_gate_config::{Config, MAX_CONFIG};
use pacod_gate_dhcp::{Book, dnsmasq};
use pacod_gate_resolver::certificate::{CERTIFICATE, KEY};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::answers::Failure;
use crate::audit::{Action, Actor, Change};
use crate::login::{User, are_users, is_passphrase};
use crate::service::Service;
use crate::store::{Applied, Error, MAX_LIST, Store, Temporary, create_dir, lock, sync, write_new};
use crate::update::{Copy, now};

/// Most bytes of a backup.
pub const MAX_BACKUP: u64 = 1 << 30;
/// Longest line before the backup, with the passphrase.
pub(crate) const MAX_ORDER: usize = 4096;
/// How long it waits for another change.
const PATIENCE: Duration = Duration::from_secs(10);
/// Most bytes of a file with leases: 65536 devices with long identifiers.
pub const MAX_LEASE_FILE: u64 = 64 << 20;
/// The file with the leases of a backup, in the directory of the versions. Only `control` writes it, and the
/// DHCP process takes from it what it does not know better.
pub const RESTORED_LEASES: &str = "leases";
const MAX_LINE: u64 = 1024;
const MAX_SMALL: u64 = 1 << 20;
/// Parts of a configuration. More lists are not possible.
const MAX_PARTS: usize = 4096;

/// The first line of a request for a backup, and of one to restore it.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Order {
    passphrase: String,
}

/// The first line of a request with this passphrase.
pub fn backup_order(passphrase: &str) -> Vec<u8> {
    let mut line = serde_json::json!({ "passphrase": passphrase }).to_string().into_bytes();
    line.push(b'\n');
    line
}

/// Where a backup comes from.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Origin {
    /// The version of the program.
    pub program: String,
    /// When it was made, in seconds since 1970.
    pub time: i64,
    /// The number that the configuration had there.
    pub version: u64,
}

/// What a backup contains.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Where it comes from.
    pub origin: Origin,
    /// Its lists.
    pub lists: Vec<String>,
    /// Its users.
    pub users: Vec<String>,
    /// How many devices had an address from the DHCP server, now or in the last 30 days.
    pub leases: usize,
}

/// What came of a restore.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Restored {
    /// What was in the backup.
    pub backup: Summary,
    /// The new version.
    pub applied: Applied,
    /// Files that the configuration names and that are not here. They are never part of a backup.
    pub missing: Vec<String>,
}

/// The line before each part.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Part {
    kind: Kind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    size: u64,
}

/// In this order. `Leases` can be missing.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Origin,
    Config,
    /// The description of the copy of a list, directly before the copy.
    Copy,
    List,
    Users,
    /// The leases of the DHCP server, as in its file.
    Leases,
    /// Nothing follows.
    End,
}

/// A backup that was read and checked completely.
struct Content {
    origin: Origin,
    text: String,
    /// The copies are files in the directory that was given, named by their place here.
    lists: Vec<(String, Copy)>,
    users: Vec<User>,
    leases: Book,
}

impl Content {
    fn summary(&self) -> Summary {
        Summary {
            origin: self.origin.clone(),
            lists: self.lists.iter().map(|(name, _)| name.clone()).collect(),
            users: self.users.iter().map(|user| user.name.clone()).collect(),
            leases: self.leases.leases().len(),
        }
    }
}

fn write_part(out: &mut impl Write, kind: Kind, name: &str, content: impl Read, size: u64) -> io::Result<()> {
    serde_json::to_writer(&mut *out, &Part { kind, name: name.into(), size })?;
    out.write_all(b"\n")?;
    if io::copy(&mut content.take(size), out)? != size {
        return Err(io::Error::other(format!("a file became shorter: {name}")));
    }
    Ok(())
}

/// Reads all parts up to the end. Copies of lists go to `place`, if there is one; otherwise they are only
/// counted. Nothing in it is trusted: whoever knows the passphrase could have made it.
fn read_parts(input: impl Read, place: Option<&Path>) -> Result<Content, String> {
    let damaged = |error: io::Error| error.to_string();
    let mut input = BufReader::new(input);
    let (mut origin, mut text, mut users, mut leases) = (None, None, None, Book::default());
    let (mut lists, mut copy) = (Vec::<(String, Copy)>::new(), None::<(String, Copy)>);
    let mut before = None;
    for _ in 0..MAX_PARTS {
        let mut line = Vec::new();
        (&mut input).take(MAX_LINE).read_until(b'\n', &mut line).map_err(damaged)?;
        let part: Part = serde_json::from_slice(&line).map_err(|_| "the backup contains a part that is not known")?;
        let is_list = |kind| matches!(kind, Some(Kind::Copy | Kind::List));
        if before >= Some(part.kind) && !(is_list(before) && is_list(Some(part.kind))) {
            return Err("the parts of the backup are in a wrong order".into());
        }
        if copy.is_some() != (part.kind == Kind::List) {
            return Err("a list and its description do not belong together".into());
        }
        before = Some(part.kind);
        let most = match part.kind {
            Kind::Config => MAX_CONFIG as u64,
            Kind::List => MAX_LIST,
            Kind::Leases => MAX_LEASE_FILE,
            _ => MAX_SMALL,
        };
        if part.size > most {
            return Err("a part of the backup is too large".into());
        }
        let mut content = (&mut input).take(part.size);
        match part.kind {
            Kind::Origin => origin = Some(small::<Origin>(content)?),
            Kind::Config => {
                let mut read = String::new();
                content.read_to_string(&mut read).map_err(damaged)?;
                text = Some(read);
            }
            Kind::Copy => copy = Some((part.name, small(content)?)),
            Kind::List => {
                let copied = match place {
                    Some(place) => {
                        let mut file = new_file(&place.join(lists.len().to_string())).map_err(damaged)?;
                        let copied = io::copy(&mut content, &mut file).map_err(damaged)?;
                        file.sync_all().map_err(damaged)?;
                        copied
                    }
                    None => io::copy(&mut content, &mut io::sink()).map_err(damaged)?,
                };
                let (name, copy) = copy.take().ok_or("a list has no description")?;
                if copied != part.size || name != part.name {
                    return Err("a list of the backup is not complete".into());
                }
                lists.push((name, copy));
            }
            Kind::Users => users = Some(small::<Vec<User>>(content)?),
            Kind::Leases => {
                let mut read = Vec::new();
                content.read_to_end(&mut read).map_err(damaged)?;
                let (book, wrong) = Book::read(&read);
                if wrong > 0 || read.len() as u64 != part.size {
                    return Err("the leases of the backup are damaged".into());
                }
                leases = book;
            }
            Kind::End => {
                // Only now it is sure that nothing is missing.
                if input.read(&mut [0]).map_err(damaged)? != 0 {
                    return Err("something follows after the end of the backup".into());
                }
                let missing = "a part of the backup is missing";
                let (origin, text) = (origin.ok_or(missing)?, text.ok_or(missing)?);
                return check(Content { origin, text, lists, users: users.ok_or(missing)?, leases });
            }
        }
    }
    Err("the backup has too many parts".into())
}

fn small<T: DeserializeOwned>(content: impl Read) -> Result<T, String> {
    // Without details: they could show something secret.
    serde_json::from_reader(content).map_err(|_| "a part of the backup is damaged".into())
}

/// Whether the parts fit together. Names of lists become names of files, so they count only if they
/// belong to the configuration, which allows no others than harmless ones.
fn check(content: Content) -> Result<Content, String> {
    let config =
        Config::parse(&content.text).map_err(|problem| format!("the configuration of the backup: {problem}"))?;
    let mut left: HashSet<&str> = config.list.iter().map(|list| &*list.name).collect();
    for (name, _) in &content.lists {
        if !left.remove(&**name) {
            return Err("the backup contains a list that does not belong to its configuration".into());
        }
    }
    if let Some(name) = left.iter().min() {
        return Err(format!("the backup does not contain the list {name}"));
    }
    are_users(&content.users)?;
    Ok(content)
}

pub(crate) fn new_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)
}

/// Reads a whole backup and says what is in it, without using it.
pub fn read_backup(input: impl Read, passphrase: &str) -> Result<Summary, String> {
    Ok(read_parts(sealed::Reader::new(passphrase, input)?, None)?.summary())
}

/// Any content as a sealed file, and as what is in one.
#[cfg(fuzzing)]
pub fn fuzz_backup(content: &[u8]) {
    let _ = sealed::fuzz(content);
    let _ = read_parts(content, None);
}

/// The passphrase before the rest of a request.
fn passphrase(body: &mut impl BufRead) -> Result<String, Failure> {
    let mut line = Vec::new();
    let wrong = |error| Failure::new(400, format!("the request cannot be read: {error}"));
    body.take(MAX_ORDER as u64).read_until(b'\n', &mut line).map_err(wrong)?;
    let what = r#"the first line must be {"passphrase":"…"}"#;
    let order: Order = serde_json::from_slice(&line).map_err(|_| Failure::new(400, what))?;
    is_passphrase(&order.passphrase).map_err(|what| Failure::new(422, what))?;
    Ok(order.passphrase)
}

/// Waits a moment for the end of another change. A backup shall not fail because of a check that takes
/// a few milliseconds, as `control` makes one every minute.
fn patiently<T>(take: impl Fn() -> Result<T, Error>) -> Result<T, Error> {
    let begun = Instant::now();
    loop {
        match take() {
            Err(Error::Busy) if begun.elapsed() < PATIENCE => std::thread::sleep(Duration::from_millis(50)),
            result => return result,
        }
    }
}

/// A list was replaced after the active version was made, for example because of a way back. A backup has
/// the newer list, so it would not give the same decisions.
pub fn has_newer_lists(store: &Store) -> Result<bool, Error> {
    store.is_outdated(&store.load()?.0)
}

impl Service {
    /// Makes a backup and gives it out in parts.
    pub(crate) fn back_up(&self, by: &Actor, mut body: &[u8], out: crate::service::Out) -> Result<(), Failure> {
        let passphrase = passphrase(&mut body)?;
        let store = self.store();
        let wrong = |error: io::Error| Failure::new(500, format!("the backup is not complete: {error}"));
        // Nothing changes between the first and the last of these. The files stay open afterwards, also if
        // somebody replaces them.
        let locks = (patiently(|| lock(&store.lists()))?, patiently(|| store.lock())?);
        let version = store.active()?.ok_or(Error::NoVersion)?;
        let text = store.text()?;
        let config = Config::parse(&text).map_err(Error::Config)?;
        let mut lists = Vec::new();
        for list in &config.list {
            let missing = || Failure::new(409, format!("list {} is not loaded; load it first: update", list.name));
            let copy = store.copy(&list.name).ok_or_else(missing)?;
            let file = File::open(store.list(&list.name)).map_err(wrong)?;
            lists.push((&list.name, copy, file));
        }
        let users = self.logins().map_err(|error| Failure::new(500, error))?.export();
        let leases = leases(store).map_err(wrong)?;
        drop(locks);
        let about = format!("of version {version}, with {} lists and {} users", lists.len(), users.len());
        store.audit().write(by, Change { action: Action::Backup, about, difference: String::new() })?;

        let send = |part| if out(part) { Ok(()) } else { Err(io::Error::other("nobody reads it any more")) };
        let mut writer = sealed::Writer::new(&passphrase, send).map_err(|error| Failure::new(500, error))?;
        let origin = Origin { program: env!("CARGO_PKG_VERSION").into(), time: now(), version };
        let write = || {
            let origin = serde_json::to_vec(&origin)?;
            write_part(&mut writer, Kind::Origin, "", &origin[..], origin.len() as u64)?;
            write_part(&mut writer, Kind::Config, "", text.as_bytes(), text.len() as u64)?;
            for (name, copy, file) in lists {
                let copy = serde_json::to_vec(&copy)?;
                write_part(&mut writer, Kind::Copy, name, &copy[..], copy.len() as u64)?;
                let size = file.metadata()?.len();
                write_part(&mut writer, Kind::List, name, file, size)?;
            }
            let users = serde_json::to_vec(&users)?;
            write_part(&mut writer, Kind::Users, "", &users[..], users.len() as u64)?;
            if !leases.is_empty() {
                write_part(&mut writer, Kind::Leases, "", leases.as_bytes(), leases.len() as u64)?;
            }
            write_part(&mut writer, Kind::End, "", io::empty(), 0)
        };
        write().and_then(|()| writer.end()).map_err(wrong)
    }

    /// Replaces configuration, lists and users by those of a backup. Before anything changes, all of it
    /// is read and checked.
    pub(crate) fn restore(&self, by: &Actor, body: &mut dyn Read) -> Result<Restored, Failure> {
        let mut body = BufReader::new(body);
        let passphrase = passphrase(&mut body)?;
        let store = self.store();
        let _lists = patiently(|| lock(&store.lists()))?;
        let place = store.temporary()?;
        let refused = |what| Failure::new(422, what);
        let input = body.take(MAX_BACKUP);
        let content = sealed::Reader::new(&passphrase, input).map_err(refused)?;
        let content = read_parts(content, Some(place.path())).map_err(refused)?;
        let logins = self.logins().map_err(|error| Failure::new(500, error))?;

        let time = crate::time::rfc3339(content.origin.time.saturating_mul(1000));
        let from = format!("from a backup of {time}, there version {}", content.origin.version);
        let swapped = Swapped::new(store, &place, &content.lists)?;
        let applied = match patiently(|| store.restore(&content.text, by, from.clone())) {
            Ok(applied) => applied,
            Err(error) => {
                swapped.undo().map_err(|undo| {
                    Failure::new(500, format!("{error}; and the lists of before are not back in place: {undo}"))
                })?;
                return Err(error.into());
            }
        };
        let missing = missing(&content.text, store);
        let backup = content.summary();
        keep_leases(store, content.leases).map_err(|error| {
            Failure::new(500, format!("configuration and lists are restored, but leases and users are not: {error}"))
        })?;
        logins.replace(by, content.users).map_err(|error| {
            Failure::new(500, format!("configuration and lists are restored, but the users are not: {error}"))
        })?;
        Ok(Restored { backup, applied, missing })
    }
}

/// All leases: those that the DHCP process has written, and those of a backup that it has not seen yet.
fn leases(store: &Store) -> io::Result<String> {
    let mut all = book(&store.dhcp_directory().join("leases"))?;
    all.merge(&book(&store.versions_directory().join(RESTORED_LEASES))?);
    Ok(all.write(now()))
}

fn book(path: &Path) -> io::Result<Book> {
    let mut bytes = Vec::new();
    may_miss(File::open(path).and_then(|file| file.take(MAX_LEASE_FILE).read_to_end(&mut bytes).map(drop)))?;
    Ok(Book::read(&bytes).0)
}

/// Puts the leases of a backup where the DHCP process looks for them.
fn keep_leases(store: &Store, mut leases: Book) -> Result<(), Error> {
    let text = leases.write(now());
    if text.is_empty() {
        return Ok(());
    }
    let (place, versions) = (store.temporary()?, store.versions_directory());
    let (new, path) = (place.path().join("leases"), versions.join(RESTORED_LEASES));
    write_new(&new, text.as_bytes())?;
    fs::rename(&new, &path).map_err(|error| Error::Io(path, error))?;
    sync(&versions)
}

/// The result of taking over leases.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct ImportedLeases {
    /// Addresses that belong to a device now.
    pub current: usize,
    /// Those that are over. Such a device gets the same address again if it is free.
    pub over: usize,
    /// What was not taken over, and why.
    pub left: Vec<String>,
}

impl Service {
    /// Takes over the leases of the DHCP server before. What the own one has written counts more.
    pub(crate) fn import_leases(&self, by: &Actor, body: &[u8]) -> Result<ImportedLeases, Failure> {
        let text = str::from_utf8(body).map_err(|_| Failure::new(400, "the file is not UTF-8 text"))?;
        let taken = dnsmasq::read(text, now()).map_err(|what| Failure::new(422, what))?;
        let (current, all) = (taken.current, taken.book.leases().len());
        if all == 0 {
            return Err(Failure::new(422, "there is no lease in this file"));
        }
        let store = self.store();
        let _lock = store.lock()?;
        let wrong = |error| Failure::new(500, format!("the leases cannot be read: {error}"));
        // Leases that the DHCP process has not seen yet, for example from a file before.
        let mut book = book(&store.versions_directory().join(RESTORED_LEASES)).map_err(wrong)?;
        book.merge(&taken.book);
        let about = format!("{current} current leases, {} that are over", all - current);
        store.audit().write(by, Change { action: Action::Leases, about, difference: String::new() })?;
        keep_leases(store, book)?;
        Ok(ImportedLeases { current, over: all - current, left: taken.left })
    }
}

/// Copies of lists that have taken the place of others.
pub(crate) struct Swapped<'a> {
    store: &'a Store,
    old: std::path::PathBuf,
    /// With the files that were not there before.
    names: Vec<(&'a str, [bool; 2])>,
}

impl<'a> Swapped<'a> {
    /// The new ones are files in `place`, named by their position in `lists`.
    pub(crate) fn new(store: &'a Store, place: &Temporary, lists: &'a [(String, Copy)]) -> Result<Swapped<'a>, Error> {
        let old = place.path().join("old");
        create_dir(&old)?;
        let mut swapped = Swapped { store, old, names: Vec::new() };
        for (at, (name, copy)) in lists.iter().enumerate() {
            swapped.names.push((name, swapped.files(name).map(|(path, _)| !path.exists())));
            let new = place.path().join(at.to_string());
            let result = swapped.keep(name).map_err(|error| Error::Io(store.list(name), error));
            if let Err(error) = result.and_then(|()| store.replace_list(name, &new, copy)) {
                // What this error says is more useful than another one.
                let _ = swapped.undo();
                return Err(error);
            }
        }
        Ok(swapped)
    }

    /// The copy with its description.
    fn files(&self, name: &str) -> [(std::path::PathBuf, std::path::PathBuf); 2] {
        [name.to_string(), format!("{name}.json")].map(|file| (self.store.lists().join(&file), self.old.join(&file)))
    }

    fn keep(&self, name: &str) -> io::Result<()> {
        self.files(name).into_iter().try_for_each(|(path, old)| may_miss(fs::rename(path, old)))
    }

    pub(crate) fn undo(self) -> io::Result<()> {
        for (name, new) in &self.names {
            for ((path, old), is_new) in self.files(name).into_iter().zip(new) {
                // Without a copy that was put aside, the one in place is the one of before.
                may_miss(if *is_new { fs::remove_file(&path) } else { fs::rename(old, path) })?;
            }
        }
        Ok(())
    }
}

fn may_miss(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Files that somebody has to bring here too.
fn missing(text: &str, store: &Store) -> Vec<String> {
    let Ok(config) = Config::parse(text) else { return Vec::new() };
    let mut files = Vec::new();
    files.extend(config.updates.ca_file.clone());
    for receiver in &config.receiver {
        files.extend(receiver.url_file.clone());
        files.extend(receiver.token_file.clone());
    }
    files.extend(config.follow.as_ref().map(|follow| follow.token_file.clone()));
    files.extend(config.oidc.as_ref().and_then(|oidc| oidc.secret_file.clone()));
    let encrypted = &config.encrypted;
    if [&encrypted.tls, &encrypted.https, &encrypted.quic].iter().any(|addresses| !addresses.is_empty()) {
        files.extend([CERTIFICATE, KEY].map(|name| store.tls().join(name)));
    }
    // `control` cannot look into every directory. What it cannot see, it does not call missing.
    let is_missing =
        |path: &std::path::PathBuf| fs::metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound);
    files.iter().filter(|path| is_missing(path)).map(|path| path.display().to_string()).collect()
}
