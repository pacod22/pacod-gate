//! Loads lists, keeps the last good copy of each, and decides when to load again.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use pacod_gate_config::{Config, List, MAX_CONFIG};
use pacod_gate_lists::Reason;
use pacod_gate_sys::sandbox::{self, Calls, Rights};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::answers::printable;
use crate::audit::Actor;
use crate::fetch::{Fetched, Marks, Order};
use crate::store::{Applied, Error, MAX_LIST, Store, lock};

/// Most text that a child process may answer.
const MAX_ANSWER: u64 = 64 << 10;
/// After a failure, the next attempt comes after this many seconds; twice as many after each
/// further one, up to the longest.
const RETRY: i64 = 900;
const LONGEST_RETRY: i64 = 6 * 3600;
/// Loads are spread over this many seconds, so that not everybody asks at the same moment.
const SPREAD: i64 = 3600;

/// What is known about the copy of a list.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Copy {
    /// Where it came from.
    pub url: String,
    /// The server's description of this version.
    pub marks: Marks,
    /// When it was loaded, in seconds since 1970.
    pub loaded: i64,
    /// Its names.
    pub names: u64,
    /// Lines that were not understood.
    pub ignored: u64,
}

/// What came of one list.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum Outcome {
    /// The provider has nothing new.
    Unchanged,
    /// There is a new copy.
    New(Copy),
    /// More than half would change, so somebody must confirm it.
    NeedsConfirmation {
        /// Names in the copy in use.
        names: u64,
        /// How many would be added.
        added: u64,
        /// How many would be removed.
        removed: u64,
    },
    /// The old copy stays in use.
    Failed {
        /// Why.
        error: String,
    },
}

/// The results of the last attempts.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Attempts {
    /// When the last attempt began.
    pub last: i64,
    /// How many failed since the last success.
    pub failures: u32,
}

/// What an update has done.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Updated {
    /// Each list by its name.
    pub lists: Vec<(String, Outcome)>,
    /// The new version, if there was something new.
    pub applied: Option<Applied>,
}

/// Loads lists with the help of child processes.
#[derive(Debug)]
pub struct Updater<'a> {
    store: &'a Store,
    /// This program; it is started again for each step.
    program: PathBuf,
}

impl<'a> Updater<'a> {
    /// `program` must understand the commands `fetch-list` and `parse-list`.
    pub fn new(store: &'a Store, program: impl Into<PathBuf>) -> Updater<'a> {
        Updater { store, program: program.into() }
    }

    /// Checks a configuration, loads the lists that it needs and that are not there, and applies it.
    /// With `base`, only if the active configuration still has this hash.
    pub fn apply(&self, text: &str, base: Option<&str>, by: &Actor) -> Result<Applied, Error> {
        let config = Config::parse(text).map_err(Error::Config)?;
        let missing = |list: &&List| self.store.copy(&list.name).is_none_or(|copy| copy.url != list.url);
        let missing: Vec<&List> = config.list.iter().filter(missing).collect();
        // Those of a follower come from the leader.
        if !missing.is_empty() && config.follow.is_none() {
            let _lock = self.lock()?;
            for list in missing {
                match self.load(&config, list, false) {
                    Outcome::Failed { error } => return Err(Error::List(list.name.clone(), error)),
                    _ => continue,
                }
            }
        }
        self.store.apply_to(text, base, by)
    }

    /// Loads all lists of the active configuration. If one is new, a new version is made. A list that
    /// fails changes nothing for the others. `confirmed` accepts a large change.
    pub fn update(&self, confirmed: bool, by: &Actor) -> Result<Updated, Error> {
        let _lock = self.lock()?;
        let (config, _) = self.store.load()?;
        if let Some(follow) = &config.follow {
            return Ok(Updated { lists: Vec::new(), applied: self.follow(&config, follow, by)? });
        }
        let before = self.attempts();
        self.note(&Attempts { last: now(), failures: before.failures.saturating_add(1) })?;
        let mut updated = Updated { lists: Vec::new(), applied: None };
        let mut failed = false;
        let mut changes = String::new();
        for list in &config.list {
            let old = self.store.copy(&list.name).map_or(0, |copy| copy.names);
            let outcome = self.load(&config, list, confirmed);
            if let Outcome::New(copy) = &outcome {
                changes += &format!("-list {}: {old} names\n+list {}: {} names\n", list.name, list.name, copy.names);
            }
            failed |= matches!(outcome, Outcome::Failed { .. });
            updated.lists.push((list.name.clone(), outcome));
        }
        // Also after a stop between loading and applying: the policy is older than a copy.
        if self.store.is_outdated(&config)? {
            if changes.is_empty() {
                changes = "lists that were loaded before, but not used yet\n".into();
            }
            updated.applied = Some(self.store.reapply(by, changes)?);
        }
        if !failed {
            self.note(&Attempts { last: now(), failures: 0 })?;
        }
        Ok(updated)
    }

    /// Seconds until the next planned update; `None` if there is none. `random` is any number and
    /// should stay the same for one process.
    pub fn next(&self, now: i64, random: u64) -> Result<Option<i64>, Error> {
        let (config, _) = self.store.load()?;
        if let Some(follow) = &config.follow {
            return Ok(Some(self.next_contact(follow, now)));
        }
        let Some(schedule) = config.schedule().map_err(Error::Config)? else { return Ok(None) };
        if config.list.is_empty() {
            return Ok(None);
        }
        let attempts = self.attempts();
        let offset = pacod_gate_sys::clock::offset;
        let spread = (random % SPREAD as u64) as i64;
        if attempts.failures > 0 && attempts.last <= now {
            let wait = RETRY << attempts.failures.saturating_sub(1).min(8);
            return Ok(Some((attempts.last + wait.min(LONGEST_RETRY) + spread / 12 - now).max(0)));
        }
        let planned = schedule.last(now, offset);
        if attempts.last < planned || attempts.last > now {
            // Due, or missed while the program was not running, or the clock was wrong.
            return Ok(Some((planned + spread - now).max(0)));
        }
        // The next moment is at most a week and a change of summer time away. Looking again every
        // hour also notices a clock or configuration that has changed.
        Ok(Some(SPREAD))
    }

    /// When and how the last attempts went.
    pub fn attempts(&self) -> Attempts {
        read_json(&self.store.lists().join("attempts.json")).unwrap_or_default()
    }

    fn note(&self, attempts: &Attempts) -> Result<(), Error> {
        self.store.write_json(&self.store.lists().join("attempts.json"), attempts)
    }

    fn lock(&self) -> Result<File, Error> {
        lock(&self.store.lists())
    }

    fn load(&self, config: &Config, list: &List, confirmed: bool) -> Outcome {
        self.try_load(config, list, confirmed).unwrap_or_else(|error| Outcome::Failed { error })
    }

    fn try_load(&self, config: &Config, list: &List, confirmed: bool) -> Result<Outcome, String> {
        let text = |error: Error| error.to_string();
        let place = self.store.temporary().map_err(text)?;
        // A copy from another address says nothing about this one.
        let old = self.store.copy(&list.name).filter(|copy| copy.url == list.url);
        let order = Order {
            url: list.url.clone(),
            resolvers: config.upstream.clone(),
            ca_file: config.updates.ca_file.clone(),
            ca: None,
            token: None,
            private: list.private,
            marks: old.as_ref().map(|copy| copy.marks.clone()).unwrap_or_default(),
            limit: MAX_LIST,
        };
        let raw = place.path().join("raw");
        let marks = match self.fetch(&order, &raw)? {
            Fetched::Unchanged => return Ok(Outcome::Unchanged),
            Fetched::New(marks) => marks,
        };
        let clean = place.path().join("clean");
        let input = File::open(&raw).map_err(|error| error.to_string())?;
        let parsed: Parsed = self.run("parse-list", Input::File(input), &clean)?;
        if parsed.names == 0 {
            return Err("the file contains no names; perhaps it is a web page with an error".into());
        }
        let copy = Copy { url: list.url.clone(), marks, loaded: now(), names: parsed.names, ignored: parsed.ignored };
        if let Some(old) = &old {
            let (added, removed) =
                difference(&self.store.list(&list.name), &clean).map_err(|error| error.to_string())?;
            if added + removed == 0 {
                // Not every provider says whether a file has changed. A new version of the policy
                // would push out an older one that somebody may want back.
                self.store.describe_list(&list.name, &copy).map_err(text)?;
                return Ok(Outcome::Unchanged);
            }
            if !confirmed && (added + removed) * 2 > old.names {
                return Ok(Outcome::NeedsConfirmation { names: old.names, added, removed });
            }
        }
        self.store.replace_list(&list.name, &clean, &copy).map_err(text)?;
        Ok(Outcome::New(copy))
    }

    /// The store behind it.
    pub(crate) fn store(&self) -> &Store {
        self.store
    }

    /// Loads a file in a process of its own.
    pub(crate) fn fetch(&self, order: &Order, output: &Path) -> Result<Fetched, String> {
        let order = serde_json::to_vec(order).map_err(|error| error.to_string())?;
        self.run("fetch-list", Input::Text(order), output)
    }

    fn run<T: DeserializeOwned>(&self, command: &str, input: Input, output: &Path) -> Result<T, String> {
        let output = File::create_new(output).map_err(|error| format!("{command}: {error}"))?;
        run(&self.program, command, input, output.into())
    }
}

/// Starts this program for one step. It gets no environment, and nothing but input and output.
pub(crate) fn run<T: DeserializeOwned>(
    program: &Path,
    command: &str,
    input: Input,
    output: Stdio,
) -> Result<T, String> {
    let failed = |error: io::Error| format!("{command}: {error}");
    let mut child = Command::new(program);
    child.arg(command).env_clear().stdout(output).stderr(Stdio::piped());
    let mut child = match input {
        Input::File(file) => spawn(child.stdin(file)).map_err(failed)?,
        Input::Text(text) => {
            let mut child = spawn(child.stdin(Stdio::piped())).map_err(failed)?;
            if let Some(mut stdin) = child.stdin.take() {
                // An error shows in the answer.
                let _ = stdin.write_all(&text);
            }
            child
        }
    };
    let mut answer = String::new();
    let read = child.stderr.take().map(|stderr| stderr.take(MAX_ANSWER).read_to_string(&mut answer));
    let status = child.wait().map_err(failed)?;
    read.transpose().map_err(failed)?;
    if !status.success() {
        let line = answer.lines().last().unwrap_or("the process stopped without an answer");
        return Err(printable(line).chars().take(300).collect());
    }
    serde_json::from_str(answer.trim()).map_err(|_| format!("{command}: the answer of the process is wrong"))
}

/// One start at a time. On macOS, a process that starts at the same moment can inherit the pipe of
/// another one, which then waits for the end of its input until the first one has ended.
fn spawn(command: &mut Command) -> io::Result<Child> {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    command.spawn()
}

pub(crate) enum Input {
    File(File),
    Text(Vec<u8>),
}

/// What the parsing process answers.
#[derive(Debug, Deserialize, Serialize)]
struct Parsed {
    names: u64,
    ignored: u64,
}

/// The process that downloads: reads an [`Order`] from `input` and writes the file to `output`.
/// Returns the answer for the parent.
pub fn fetch_list(input: impl Read, output: impl Write) -> Result<String, String> {
    let order: Order = serde_json::from_reader(input.take(2 * MAX_CONFIG as u64)).map_err(|error| error.to_string())?;
    // Only what this one file needs. If the system cannot do it, `control` has asked for consent.
    let own = order.ca_file.iter().map(PathBuf::as_path);
    let read: Vec<&Path> = own.chain(pacod_gate_resolver::tls::ROOTS.iter().map(Path::new)).collect();
    protect(&read, Calls::Fetch)?;
    let mut output = BufWriter::with_capacity(64 << 10, output);
    let fetched = crate::fetch::fetch(&order, &mut output)?;
    serde_json::to_string(&fetched).map_err(|error| error.to_string())
}

/// The process that parses: reads a list in any format from `input`, and writes the names it
/// contains, one in each line, to `output`. Returns the answer for the parent.
pub fn parse_list(input: impl Read, output: impl Write) -> Result<String, String> {
    protect(&[], Calls::Parse)?;
    let mut output = BufWriter::with_capacity(64 << 10, output);
    let mut result = Ok(());
    let report = pacod_gate_lists::parse(BufReader::with_capacity(64 << 10, input), MAX_LIST, |entry| {
        if result.is_ok() {
            let (before, after) = if entry.subdomains { ("||", "^") } else { ("", "") };
            result = writeln!(output, "{before}{}{after}", entry.name);
        }
    });
    let report = report.map_err(|error| error.to_string())?;
    result.and_then(|()| output.flush()).map_err(|error| error.to_string())?;
    let ignored = Reason::ALL.iter().map(|reason| report.ignored(*reason).count).sum();
    serde_json::to_string(&Parsed { names: report.entries, ignored }).map_err(|error| error.to_string())
}

/// Takes all other rights away from this process.
pub(crate) fn protect(read: &[&Path], calls: Calls) -> Result<(), String> {
    let rights = Rights { read, write: &[], execute: &[], calls };
    sandbox::enter(&rights).map(drop).map_err(|error| format!("the process cannot be protected: {error}"))
}

/// How many different lines were added and removed.
fn difference(old: &Path, new: &Path) -> io::Result<(u64, u64)> {
    use std::hash::{BuildHasher, RandomState};
    use std::io::BufRead;
    // Hashes with a random key instead of texts: 8 bytes for each name.
    let hasher = RandomState::new();
    let read = |path: &Path| -> io::Result<HashSet<u64>> {
        BufReader::new(File::open(path)?).split(b'\n').map(|line| Ok(hasher.hash_one(line?))).collect()
    };
    let (old, new) = (read(old)?, read(new)?);
    let common = new.iter().filter(|line| old.contains(line)).count();
    Ok(((new.len() - common) as u64, (old.len() - common) as u64))
}

pub(crate) fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let file = File::open(path).ok()?;
    serde_json::from_reader(file.take(MAX_ANSWER)).ok()
}

/// Seconds since 1970.
pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs() as i64)
}

impl Store {
    /// What is known about the copy of a list, if there is one.
    pub fn copy(&self, name: &str) -> Option<Copy> {
        read_json(&self.lists().join(format!("{name}.json"))).filter(|_| self.list(name).exists())
    }

    pub(crate) fn replace_list(&self, name: &str, file: &Path, copy: &Copy) -> Result<(), Error> {
        let target = self.list(name);
        let wrong = |error| Error::Io(target.clone(), error);
        File::open(file).and_then(|file| file.sync_all()).map_err(wrong)?;
        // The list first: with an old description it is only loaded once more.
        fs::rename(file, &target).map_err(wrong)?;
        self.describe_list(name, copy)
    }

    fn describe_list(&self, name: &str, copy: &Copy) -> Result<(), Error> {
        self.write_json(&self.lists().join(format!("{name}.json")), copy)
    }
}
