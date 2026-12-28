//! Signed bundles: one instance, the leader, has the policy, and others fetch it. See docs/adr/0048.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use pacod_gate_config::{Config, Follow, MAX_CONFIG, Problem, is_same_policy, merge, shared};
use ring::digest::{Context, SHA256};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use crate::audit::Actor;
use crate::backup::Swapped;
use crate::store::{Applied, Error, MAX_LIST, Store, create_dir, lock, sync, write_new};
use crate::update::{Copy, Updater, now, read_json};

/// Before what is signed, so that no other signature of this key could ever count as a bundle.
const PURPOSE: &[u8] = b"pacod-gate bundle 1\n";
const FORMAT: u32 = 1;
/// The signature in hexadecimal digits, and the end of the line.
const HEAD: usize = 129;
/// The policy as a JSON text, where many characters need two bytes, and the lists.
const MAX_BUNDLE: usize = 3 * MAX_CONFIG;
/// Longest file with an app password.
const MAX_TOKEN: u64 = 4096;
/// Seconds between two questions, and after one that has failed.
const PAUSE: i64 = 300;
const RETRY: i64 = 900;
/// After this many seconds without the leader, somebody should know. A blocked connection looks like
/// "nothing new".
const SILENCE: i64 = 24 * 3600;
/// The lists of a version, in its directory.
const LISTS: &str = "lists.json";

/// A list, as the leader has used it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct ListFile {
    name: String,
    copy: Copy,
    size: u64,
    sha256: String,
}

/// What is signed.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    /// Higher for everything newer.
    serial: i64,
    /// The version of the program.
    program: String,
    /// The shared part of the configuration.
    policy: String,
    lists: Vec<ListFile>,
}

impl Manifest {
    /// What it is about, without the serial and the program.
    fn content(&self) -> Result<String, String> {
        let content = serde_json::to_vec(&(self.format, &self.policy, &self.lists));
        Ok(crate::audit::hash(&content.map_err(|error| error.to_string())?))
    }
}

/// The last serial that the leader has given out, and for which content.
#[derive(Debug, Default, Deserialize, Serialize)]
struct Serial {
    serial: i64,
    content: String,
}

/// What a follower remembers. Outside of the versions, so that no rollback and no restore makes it forget.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Memory {
    /// The key of the leader. With another one, everything begins again.
    leader: String,
    serial: i64,
    content: String,
    /// Whether this content was used.
    applied: bool,
    /// The first attempt, the last one, and the last answer with a good signature, in seconds since 1970.
    since: i64,
    tried: i64,
    contact: i64,
    problem: Option<String>,
    /// The leader has answered, and the answer is not acceptable.
    refused: bool,
}

/// How a follower is doing.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct FollowState {
    /// The address of the leader.
    pub url: String,
    /// The last answer with a good signature, in seconds since 1970.
    pub contact: Option<i64>,
    /// The number of the newest policy, and whether it is or was in use here.
    pub serial: Option<i64>,
    /// Whether it was used.
    pub applied: bool,
    /// Why the last attempt failed.
    pub problem: Option<String>,
    /// The leader has answered, and the answer is not acceptable.
    pub refused: bool,
    /// The leader has been silent for too long.
    pub silent: bool,
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn hex(bytes: &[u8]) -> String {
    crate::login::hex(bytes)
}

fn unhex(text: &[u8]) -> Option<Vec<u8>> {
    crate::login::unhex(str::from_utf8(text).ok()?)
}

/// Size and SHA-256 of a file.
fn measure(path: &Path) -> io::Result<(u64, String)> {
    let mut file = File::open(path)?.take(MAX_LIST + 1);
    let (mut context, mut size, mut buffer) = (Context::new(&SHA256), 0, vec![0; 64 << 10]);
    loop {
        match file.read(&mut buffer)? {
            0 => return Ok((size, hex(context.finish().as_ref()))),
            length => {
                context.update(&buffer[..length]);
                size += length as u64;
            }
        }
    }
}

fn sign(key: &Ed25519KeyPair, manifest: &Manifest) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(manifest).map_err(text)?;
    let signature = key.sign(&[PURPOSE, &body].concat());
    Ok([hex(signature.as_ref()).as_bytes(), b"\n", &body].concat())
}

/// Checks the size, then the signature, and only then reads what is in it.
fn open(key: &[u8; 32], bundle: &[u8]) -> Result<Manifest, String> {
    if bundle.len() > MAX_BUNDLE {
        return Err("the bundle is too large".into());
    }
    let (head, body) = bundle.split_at_checked(HEAD).ok_or("this is not a bundle")?;
    let signature = head.strip_suffix(b"\n").and_then(unhex).ok_or("the bundle has no signature")?;
    let message = [PURPOSE, body].concat();
    let valid = UnparsedPublicKey::new(&ED25519, key).verify(&message, &signature);
    valid.map_err(|_| "the signature is not from the key in follow.leader")?;
    read(body)
}

fn read(body: &[u8]) -> Result<Manifest, String> {
    #[derive(Deserialize)]
    struct Format {
        format: u32,
    }
    let Format { format } = serde_json::from_slice(body).map_err(|_| "the bundle cannot be read")?;
    if format != FORMAT {
        return Err("the leader has a newer program; update this instance".into());
    }
    let manifest: Manifest = serde_json::from_slice(body).map_err(|_| "the bundle cannot be read")?;
    let is_hash = |text: &str| text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    if !manifest.lists.iter().all(|list| is_hash(&list.sha256) && list.size <= MAX_LIST) {
        return Err("the bundle describes a list that is not possible".into());
    }
    Ok(manifest)
}

/// Any content, as if its signature were good.
#[cfg(fuzzing)]
pub fn fuzz_bundle(content: &[u8]) {
    let _ = open(&[7; 32], content);
    let Ok(manifest) = read(content) else { return };
    let _ = manifest.content();
    let local = "log.days = 3\n[updates]\nlists = \"off\"\nprotected = [\"a.example\"]\n[[upstream]]\nurl = \"udp://192.0.2.1\"\n";
    if let Ok(merged) = merge(local, &manifest.policy) {
        assert_eq!(is_same_policy(&merged, &manifest.policy), Ok(true));
        assert_eq!(Config::parse(&merged).map(|config| config.log.days), Ok(3));
    }
}

impl Store {
    fn bundle_directory(&self) -> PathBuf {
        self.root().join("control").join("bundle")
    }

    /// Keeps the lists that a new version uses, as further names of the same files. So others get exactly
    /// these, also after a way back to an earlier version.
    pub(crate) fn keep_lists(&self, config: &Config, version: &Path) -> Result<(), Error> {
        let mut lists = Vec::new();
        for list in &config.list {
            let path = self.list(&list.name);
            let wrong = |error| Error::Io(path.clone(), error);
            let copy = self.copy(&list.name).ok_or_else(|| wrong(io::ErrorKind::NotFound.into()))?;
            let (size, sha256) = measure(&path).map_err(wrong)?;
            let kept = version.join(&sha256);
            // Two lists can have the same content.
            if !kept.exists() && fs::hard_link(&path, &kept).is_err() {
                // Not every file system and kernel can do it.
                duplicate(&path, &kept).map_err(wrong)?;
            }
            lists.push(ListFile { name: list.name.clone(), copy, size, sha256 });
        }
        let lists = serde_json::to_vec(&lists).map_err(|error| Error::Io(version.into(), error.into()))?;
        write_new(&version.join(LISTS), &lists)
    }

    fn signing_key(&self) -> Result<Ed25519KeyPair, String> {
        let directory = self.bundle_directory();
        create_dir(&directory).map_err(text)?;
        let _lock = lock(&directory).map_err(text)?;
        let path = directory.join("key");
        let content = match fs::read(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let key = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new());
                let key = key.map_err(|_| "the system has no random numbers")?;
                // Complete before it gets its name.
                let new = directory.join("key.new");
                let _ = fs::remove_file(&new);
                write_secret(&new, key.as_ref()).and_then(|()| fs::rename(&new, &path)).map_err(text)?;
                sync(&directory).map_err(text)?;
                key.as_ref().to_vec()
            }
            result => result.map_err(|error| format!("{}: {error}", path.display()))?,
        };
        Ed25519KeyPair::from_pkcs8(&content).map_err(|_| format!("{} is damaged", path.display()))
    }

    /// The public key that followers need. Makes one if there is none yet.
    pub fn bundle_key(&self) -> Result<String, String> {
        Ok(hex(self.signing_key()?.public_key().as_ref()))
    }

    /// The bundle of the active version. `None` if this instance is no leader.
    pub(crate) fn bundle(&self) -> Result<Option<Vec<u8>>, String> {
        // It may become the oldest version and disappear while it is read.
        let directory =
            self.active_directory().and_then(|path| path.canonicalize().map_err(|error| Error::Io(path, error)));
        let directory = directory.map_err(text)?;
        let policy = fs::read_to_string(directory.join("config.toml")).map_err(text)?;
        if !Config::parse(&policy).map_err(text)?.bundle.serve {
            return Ok(None);
        }
        let lists: Vec<ListFile> = fs::read(directory.join(LISTS))
            .map_err(text)
            .and_then(|content| serde_json::from_slice(&content).map_err(text))?;
        let program = env!("CARGO_PKG_VERSION").into();
        let policy = shared(&policy).map_err(text)?;
        let mut manifest = Manifest { format: FORMAT, serial: 0, program, policy, lists };
        let key = self.signing_key()?;
        manifest.serial = self.serial(manifest.content()?)?;
        sign(&key, &manifest).map(Some)
    }

    /// Not the number of the version: a way back would lower it, and a new machine begins again with 1.
    fn serial(&self, content: String) -> Result<i64, String> {
        let directory = self.bundle_directory();
        let _lock = lock(&directory).map_err(text)?;
        let path = directory.join("serial.json");
        let last: Serial = read_json(&path).unwrap_or_default();
        if last.content == content {
            return Ok(last.serial);
        }
        let serial = last.serial.saturating_add(1).max(now());
        self.write_json_in(&directory, &path, &Serial { serial, content }).map_err(text)?;
        Ok(serial)
    }

    /// A list of the active version, by its hash.
    pub(crate) fn bundle_list(&self, sha256: &str) -> Result<File, String> {
        let config = self.load().map_err(text)?.0;
        // Nothing but digits can become part of a path.
        let is_hash = sha256.len() == 64 && sha256.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if !config.bundle.serve || !is_hash {
            return Err("there is no such list".into());
        }
        let path = self.active_directory().map_err(text)?.join(sha256);
        File::open(path).map_err(|_| "there is no such list".into())
    }

    fn memory(&self, follow: &Follow) -> Memory {
        let known: Memory = read_json(&self.bundle_directory().join("followed.json")).unwrap_or_default();
        let new = || Memory { leader: follow.leader.to_ascii_lowercase(), ..Memory::default() };
        if known.leader.eq_ignore_ascii_case(&follow.leader) { known } else { new() }
    }

    fn remember(&self, memory: &Memory) -> Result<(), String> {
        let directory = self.bundle_directory();
        create_dir(&directory).map_err(text)?;
        self.write_json_in(&directory, &directory.join("followed.json"), memory).map_err(text)
    }

    /// How it goes with the leader, if there is one.
    pub(crate) fn follows(&self, config: &Config, now: i64) -> Option<FollowState> {
        let follow = config.follow.as_ref()?;
        let memory = self.memory(follow);
        let heard = memory.contact.max(memory.since);
        Some(FollowState {
            url: follow.url.clone(),
            contact: (memory.contact > 0).then_some(memory.contact),
            serial: (memory.serial > 0).then_some(memory.serial),
            applied: memory.applied,
            problem: memory.problem,
            refused: memory.refused,
            silent: heard > 0 && now - heard > SILENCE,
        })
    }

    /// While an instance follows another one, nobody changes the policy here: the next bundle would silently
    /// take it back.
    pub(crate) fn may_change(&self, new: &str) -> Result<(), Error> {
        if self.active()?.is_none() {
            return Ok(());
        }
        let old = self.text()?;
        let follows = |text: &str| Config::parse(text).is_ok_and(|config| config.follow.is_some());
        if !follows(&old) || !follows(new) || is_same_policy(&old, new).map_err(Error::Config)? {
            return Ok(());
        }
        let what = "groups, lists, rules, zones, records, redirections and protection come from the leader; change \
                    them there, or remove [follow] first";
        Err(Error::Config(Problem { place: "follow".into(), what: what.into() }))
    }
}

fn duplicate(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut target = fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(to)?;
    io::copy(&mut File::open(from)?, &mut target)?;
    target.sync_all()
}

fn write_secret(path: &Path, content: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    file.write_all(content)?;
    file.sync_all()
}

/// Why nothing new is used.
enum Trouble {
    /// The leader cannot be reached, or something here does not work.
    Failed(String),
    /// The answer is not acceptable.
    Refused(String),
}

impl Updater<'_> {
    /// Seconds until the leader is asked again.
    pub(crate) fn next_contact(&self, follow: &Follow, now: i64) -> i64 {
        let memory = self.store().memory(follow);
        let pause = if memory.problem.is_some() { RETRY } else { PAUSE };
        // A clock that was corrected must not stop it.
        if memory.tried > now { 0 } else { (memory.tried + pause - now).max(0) }
    }

    /// Asks the leader, and uses what is new.
    pub(crate) fn follow(&self, config: &Config, follow: &Follow, by: &Actor) -> Result<Option<Applied>, Error> {
        let store = self.store();
        let mut memory = store.memory(follow);
        memory.tried = now();
        if memory.since == 0 {
            memory.since = memory.tried;
        }
        let result = self.ask_leader(config, follow, &mut memory, by);
        (memory.problem, memory.refused) = match &result {
            Ok(_) => (None, false),
            Err(Trouble::Failed(what)) => (Some(what.clone()), false),
            Err(Trouble::Refused(what)) => (Some(what.clone()), true),
        };
        store.remember(&memory).map_err(Error::Leader)?;
        result.map_err(|trouble| match trouble {
            Trouble::Failed(what) | Trouble::Refused(what) => Error::Leader(what),
        })
    }

    fn ask_leader(
        &self,
        config: &Config,
        follow: &Follow,
        memory: &mut Memory,
        by: &Actor,
    ) -> Result<Option<Applied>, Trouble> {
        let failed = |error: String| Trouble::Failed(error);
        let store = self.store();
        let place = store.temporary().map_err(|error| failed(text(error)))?;
        let key = follow.key().ok_or_else(|| failed("follow.leader is no key".into()))?;
        let mut path = Some(follow.token_file.clone());
        store.foreign(&mut path).map_err(failed)?;
        let token = path.map(token).transpose().map_err(failed)?;
        let order = |what: &str, limit| crate::fetch::Order {
            url: format!("{}{what}", follow.url),
            resolvers: config.upstream.clone(),
            ca_file: None,
            ca: follow.ca.clone(),
            private: follow.private,
            marks: crate::fetch::Marks::default(),
            limit,
            token: token.clone(),
        };
        let file = place.path().join("bundle");
        self.fetch(&order("/v1/bundle", MAX_BUNDLE as u64), &file).map_err(failed)?;
        let bundle = fs::read(&file).map_err(|error| failed(text(error)))?;
        let manifest = open(&key, &bundle).map_err(Trouble::Refused)?;
        let content = manifest.content().map_err(Trouble::Refused)?;
        if manifest.serial < memory.serial {
            return Err(Trouble::Refused("the leader has sent an older policy than before".into()));
        }
        if manifest.serial == memory.serial && content != memory.content {
            return Err(Trouble::Refused("the leader has sent two different policies with the same number".into()));
        }
        memory.contact = memory.tried;
        if manifest.serial == memory.serial && memory.applied {
            return Ok(None);
        }
        (memory.serial, memory.content, memory.applied) = (manifest.serial, content, false);
        // Before anything is used, so that a power failure cannot make it forget the number.
        store.remember(memory).map_err(failed)?;
        let own = store.text().map_err(|error| failed(text(error)))?;
        let merged = merge(&own, &manifest.policy).map_err(|error| {
            Trouble::Refused(format!("{error}; if the leader has a newer program, update this one"))
        })?;
        let known = Config::parse(&merged).map_err(|error| Trouble::Refused(text(error)))?;
        let mut names: Vec<(&str, &str)> = known.list.iter().map(|list| (&*list.name, &*list.url)).collect();
        let mut sent: Vec<(&str, &str)> = manifest.lists.iter().map(|list| (&*list.name, &*list.copy.url)).collect();
        names.sort_unstable();
        sent.sort_unstable();
        if names != sent {
            return Err(Trouble::Refused("the bundle does not contain exactly the lists of its policy".into()));
        }
        let mut new = Vec::new();
        for list in &manifest.lists {
            let old = measure(&store.list(&list.name)).ok();
            if old == Some((list.size, list.sha256.clone())) && store.copy(&list.name) == Some(list.copy.clone()) {
                continue;
            }
            let file = place.path().join(new.len().to_string());
            let address = format!("/v1/bundle/list?sha256={}", list.sha256);
            self.fetch(&order(&address, list.size), &file).map_err(failed)?;
            let found = measure(&file).map_err(|error| failed(text(error)))?;
            if found != (list.size, list.sha256.clone()) {
                return Err(Trouble::Refused(format!("list {} is not the one that the leader has signed", list.name)));
            }
            new.push((list.name.clone(), list.copy.clone()));
        }
        if new.is_empty() && is_same_policy(&own, &merged).map_err(|error| failed(text(error)))? {
            memory.applied = true;
            return Ok(None);
        }
        let swapped = Swapped::new(store, &place, &new).map_err(|error| failed(text(error)))?;
        let base = crate::audit::hash(own.as_bytes());
        match store.use_bundle(&merged, &base, by, manifest.serial) {
            Ok(applied) => {
                memory.applied = true;
                Ok(Some(applied))
            }
            Err(error) => {
                swapped.undo().map_err(|undo| {
                    failed(format!("{error}; and the lists of before are not back in place: {undo}"))
                })?;
                Err(failed(text(error)))
            }
        }
    }
}

fn token(path: PathBuf) -> Result<String, String> {
    let mut token = String::new();
    let wrong = |error: io::Error| format!("{}: {error}", path.display());
    File::open(&path).map_err(wrong)?.take(MAX_TOKEN).read_to_string(&mut token).map_err(wrong)?;
    let token = token.trim();
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(format!("{} does not contain an app password", path.display()));
    }
    Ok(token.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_is_as_good_as_a_link() {
        let place = std::env::temp_dir().join(format!("pacod-gate-bundle-{}", std::process::id()));
        fs::create_dir(&place).expect("created");
        fs::write(place.join("a"), "a.example\n").expect("written");
        duplicate(&place.join("a"), &place.join("b")).expect("copied");
        assert_eq!(measure(&place.join("a")).expect("readable"), measure(&place.join("b")).expect("readable"));
        assert!(duplicate(&place.join("a"), &place.join("b")).is_err(), "nothing is replaced");
        fs::remove_dir_all(&place).expect("removed");
    }

    fn key() -> Ed25519KeyPair {
        let key = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).expect("a key");
        Ed25519KeyPair::from_pkcs8(key.as_ref()).expect("sound")
    }

    #[test]
    fn only_the_right_key_opens_a_bundle_and_no_byte_can_change() {
        let (key, other) = (key(), key());
        let public = |key: &Ed25519KeyPair| <[u8; 32]>::try_from(key.public_key().as_ref()).expect("32 bytes");
        let manifest =
            Manifest { format: 1, serial: 7, program: "1".into(), policy: "a = \"b\"\n".into(), lists: Vec::new() };
        let bundle = sign(&key, &manifest).expect("signed");
        let opened = open(&public(&key), &bundle).expect("sound");
        assert_eq!((opened.serial, opened.content()), (7, manifest.content()));
        assert!(open(&public(&other), &bundle).is_err());
        for place in 0..bundle.len() {
            let mut changed = bundle.clone();
            changed[place] ^= 1;
            // Capital letters are the same digits.
            assert!(open(&public(&key), &changed).is_err(), "byte {place}");
        }
        for length in 0..bundle.len() {
            assert!(open(&public(&key), &bundle[..length]).is_err(), "{length} bytes");
        }
        // Without a signature, and with one for something else.
        let body = &bundle[HEAD..];
        assert!(open(&public(&key), body).is_err());
        let bare = [hex(key.sign(body).as_ref()).as_bytes(), b"\n", body].concat();
        assert!(open(&public(&key), &bare).is_err());
        let newer = sign(&key, &Manifest { format: 2, ..manifest }).expect("signed");
        assert!(open(&public(&key), &newer).expect_err("newer").contains("update this instance"));
    }
}
