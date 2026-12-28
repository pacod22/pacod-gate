//! The audit log: who changed what, and when. It is only for `control`.
//!
//! ```text
//! control/audit/<number>.log   entries, one JSON object in each line; the name is the first number
//! control/audit/head           number and hash of the last entry
//! control/audit/reserve        room that is given up when the disk is full
//! control/audit/lock           held while somebody writes
//! ```
//!
//! Each entry contains the SHA-256 hash of the line before it. So a changed, missing or moved line shows
//! in the next one, and for the last one in `head`. An entry is on the disk before the change happens; if
//! that is not possible, nothing is changed.
//!
//! This does not stop somebody with the rights of `control`, who can calculate everything anew. Only a
//! copy on another machine does: a receiver with `audit = true`.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::diff::{LONGEST, count};
use crate::update::now;

/// Longest entry, in bytes.
const MAX_LINE: u64 = 1 << 20;
/// Longest file. After that, a new one begins.
const MAX_FILE: u64 = 1 << 20;
/// Files that are kept.
const FILES: usize = 16;
/// Enough for the longest entry in a new file, and for `head`.
const RESERVE: usize = 2 << 20;
/// Longest text about what an entry is about.
const MAX_ABOUT: usize = 500;
/// Most problems that are named one by one.
const MAX_PROBLEMS: usize = 50;
/// Most entries, and most bytes, of one answer.
pub const MAX_ENTRIES: usize = 1000;
const MAX_ANSWER: usize = 4 << 20;

/// Who changed something.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Actor {
    /// The command line on this machine.
    Local {
        /// The number of the user in the system.
        uid: u32,
    },
    /// Somebody who has logged in, or has used a code to do so.
    User {
        /// The name.
        name: String,
    },
    /// A program with an app password.
    App {
        /// The name of the password.
        name: String,
    },
    /// The planned update of the lists.
    Schedule,
    /// The gateway itself.
    Gateway,
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Actor::Local { uid } => write!(f, "command line (uid {uid})"),
            Actor::User { name } => write!(f, "user {name}"),
            Actor::App { name } => write!(f, "app password {name}"),
            Actor::Schedule => f.write_str("schedule"),
            Actor::Gateway => f.write_str("gateway"),
        }
    }
}

/// What was done.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Another configuration.
    Apply,
    /// Other content of lists.
    Lists,
    /// An earlier version.
    Rollback,
    /// Blocking was paused, or goes on.
    Pause,
    /// Everything of a backup is used.
    Restore,
    /// Somebody got a backup.
    Backup,
    /// The policy of the leader is used.
    Bundle,
    /// Leases of the DHCP server before were taken over.
    Leases,
    /// Users and what they may do.
    User,
    /// The firewall of this machine.
    Firewall,
    /// A change that was announced did not happen.
    Failed,
    /// A write that was interrupted, for example by a power failure, was removed.
    Repaired,
    /// Something is wrong with the audit log.
    Damaged,
    /// Somebody has seen the problems of the audit log.
    Accepted,
}

impl Action {
    /// The word for it.
    pub fn word(self) -> &'static str {
        match self {
            Action::Apply => "apply",
            Action::Lists => "lists",
            Action::Rollback => "rollback",
            Action::Pause => "pause",
            Action::Restore => "restore",
            Action::Backup => "backup",
            Action::Bundle => "bundle",
            Action::Leases => "leases",
            Action::User => "user",
            Action::Firewall => "firewall",
            Action::Failed => "failed",
            Action::Repaired => "repaired",
            Action::Damaged => "damaged",
            Action::Accepted => "accepted",
        }
    }
}

/// One entry.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Counted from 1, without a gap. It gives the order, because a clock can be set.
    pub number: u64,
    /// Milliseconds since 1970.
    pub time: i64,
    /// Who.
    pub by: Actor,
    /// What.
    pub action: Action,
    /// The same in more detail. Contains nothing that is secret.
    pub about: String,
    /// The difference, line by line. Only for administrators: a configuration can contain addresses
    /// that nobody else may know.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub difference: String,
    /// Entries up to this one were removed, because there is room only for a certain number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<u64>,
    /// SHA-256 of the line before; empty for the first one.
    pub previous: String,
}

/// An entry as it is shown.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Shown {
    /// SHA-256 of its line.
    pub hash: String,
    /// The entry.
    pub entry: Entry,
}

/// The state of the whole log.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Audited {
    /// The number of the last entry; 0 if there is none.
    pub number: u64,
    /// The hash of the last entry. Together with the number, it proves later that nothing until then was
    /// changed.
    pub hash: String,
    /// What is wrong, and was not accepted yet.
    pub problems: Vec<String>,
}

/// Number and hash of an entry.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct Mark {
    pub number: u64,
    pub hash: String,
}

/// The log cannot be written, so nothing may be changed.
#[derive(Debug)]
pub struct AuditError(String);

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nothing was changed, because the audit log cannot be written: {}", self.0)
    }
}

impl From<AuditError> for String {
    fn from(error: AuditError) -> String {
        error.to_string()
    }
}

/// What is announced before it happens.
#[derive(Clone, Debug)]
pub(crate) struct Change {
    pub action: Action,
    pub about: String,
    pub difference: String,
}

/// The log in the directory of the store.
#[derive(Clone, Debug)]
pub(crate) struct Audit {
    root: PathBuf,
}

/// What the files say about the end of the log.
struct End {
    /// The next entry follows this one.
    mark: Mark,
    /// What is wrong.
    damage: Vec<String>,
    /// The last file, if an entry can be added to it, and how long its complete lines are.
    file: Option<(PathBuf, u64)>,
    /// The last file has more than that: a line that was never finished.
    unfinished: bool,
    /// Files behind it in which not even the first line was finished.
    scraps: Vec<PathBuf>,
}

impl Audit {
    pub(crate) fn new(root: &Path) -> Audit {
        Audit { root: root.into() }
    }

    fn directory(&self) -> PathBuf {
        self.root.join("control").join("audit")
    }

    /// Writes down who does what, and then does it. If it fails, that is written down too.
    pub(crate) fn change<T, E: From<AuditError> + fmt::Display>(
        &self,
        by: &Actor,
        change: Change,
        work: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let number = self.announce(by, change)?;
        let result = work();
        if let Err(error) = &result {
            let about = format!("entry {number} did not happen: {error}");
            let failed = Change { action: Action::Failed, about, difference: String::new() };
            if let Err(AuditError(problem)) = self.announce(by, failed) {
                eprintln!(
                    "pacod-gate: audit log: entry {number} did not happen, but this cannot be written: {problem}"
                );
            }
        }
        // Not before the change: on a full disk, it needs the room that the entry has made.
        self.reserve();
        result
    }

    /// Adds an entry for something that needs no room itself. Returns its number.
    pub(crate) fn write(&self, by: &Actor, change: Change) -> Result<u64, AuditError> {
        let number = self.announce(by, change);
        self.reserve();
        number
    }

    /// Adds an entry and returns its number. It is on the disk after this.
    fn announce(&self, by: &Actor, change: Change) -> Result<u64, AuditError> {
        let write = || {
            let _lock = self.lock()?;
            let mut end = self.recover()?;
            self.add(&mut end, by, change)?;
            Ok(end.mark.number)
        };
        write().map_err(|error: io::Error| AuditError(format!("{}: {error}", self.directory().display())))
    }

    /// Notes that somebody has seen everything that is wrong. Returns what it was.
    pub(crate) fn accept(&self, by: &Actor) -> Result<Vec<String>, AuditError> {
        let write = || {
            let _lock = self.lock()?;
            let mut end = self.recover()?;
            let problems = self.verify(None)?.problems;
            if !problems.is_empty() {
                let about = format!("{} problems of the audit log were seen", problems.len());
                let change = Change { action: Action::Accepted, about, difference: problems.join("\n") };
                self.add(&mut end, by, change)?;
            }
            Ok(problems)
        };
        write().map_err(|error: io::Error| AuditError(format!("{}: {error}", self.directory().display())))
    }

    /// Reads the whole log and names everything that does not fit. With `known`, an entry that somebody
    /// has noted elsewhere must be there too.
    pub(crate) fn check(&self, known: Option<&Mark>) -> io::Result<Audited> {
        // Without a log, and without the right to make one, there is nothing that could change meanwhile.
        let _lock = if self.directory().exists() { Some(self.lock()?) } else { None };
        self.verify(known)
    }

    /// The latest entries before this number, the oldest first. Fewer if they are very long.
    pub(crate) fn entries(&self, before: Option<u64>, limit: usize) -> io::Result<Vec<Shown>> {
        let mut found: Vec<Shown> = Vec::new();
        let mut room = MAX_ANSWER;
        for (_, path) in self.files()?.into_iter().rev() {
            let mut here = VecDeque::new();
            let (mut size, mut full) = (0, false);
            let missing = limit - found.len();
            lines(&path, |line, complete| {
                let Some(entry) = parse(line).filter(|_| complete) else { return };
                if before.is_some_and(|before| entry.number >= before) || missing == 0 {
                    return;
                }
                size += line.len();
                here.push_back((line.len(), Shown { hash: hash(line), entry }));
                while here.len() > missing || size > room {
                    size -= here.pop_front().map_or(0, |(length, _)| length);
                    full = true;
                }
            })?;
            room -= size;
            found.splice(..0, here.into_iter().map(|(_, shown)| shown));
            if found.len() >= limit || full {
                break;
            }
        }
        Ok(found)
    }

    /// Entries after this number, the oldest first, and whether some between were removed.
    pub(crate) fn after(&self, number: u64, limit: usize) -> io::Result<(Vec<Shown>, bool)> {
        let files = self.files()?;
        // The last file that begins at or before the wanted entry, and all later ones.
        let start = files.iter().rposition(|(first, _)| *first <= number + 1).unwrap_or(0);
        let mut found = Vec::new();
        for (_, path) in &files[start..] {
            lines(path, |line, complete| {
                if complete
                    && found.len() < limit
                    && let Some(entry) = parse(line).filter(|entry| entry.number > number)
                {
                    found.push(Shown { hash: hash(line), entry });
                }
            })?;
            if found.len() >= limit {
                break;
            }
        }
        let gap = found.first().is_some_and(|first: &Shown| first.entry.number != number + 1);
        Ok((found, gap))
    }

    /// Number and hash of the last entry, as `head` says.
    pub(crate) fn head(&self) -> Option<Mark> {
        read_head(&self.directory()).ok().flatten()
    }

    /// Changes whenever a file of the log changes.
    pub(crate) fn state(&self) -> Vec<(PathBuf, u64, Option<std::time::SystemTime>)> {
        let Ok(entries) = fs::read_dir(self.directory()) else { return Vec::new() };
        let state = |entry: fs::DirEntry| {
            let data = entry.metadata().ok()?;
            Some((entry.path(), data.len(), data.modified().ok()))
        };
        let mut found: Vec<_> = entries.flatten().filter_map(state).collect();
        found.sort();
        found
    }

    /// Waits for others, who need it only for a moment.
    fn lock(&self) -> io::Result<File> {
        // The store itself is readable for the group, but not this part.
        fs::DirBuilder::new().recursive(true).mode(0o750).create(&self.root)?;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(self.directory())?;
        let file = private().create(true).truncate(false).open(self.directory().join("lock"))?;
        file.lock()?;
        Ok(file)
    }

    /// All files with the number in their name, in order.
    fn files(&self) -> io::Result<Vec<(u64, PathBuf)>> {
        let entries = match fs::read_dir(self.directory()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            result => result?,
        };
        let mut files = Vec::new();
        for entry in entries {
            let path = entry?.path();
            files.extend(number_of(&path).map(|number| (number, path)));
        }
        files.sort();
        Ok(files)
    }

    /// Whether this gateway was in use, so that there must be a log.
    fn is_used(&self) -> bool {
        let versions = fs::read_dir(self.root.join("versions"));
        self.root.join("control").join("users.json").exists()
            || versions.is_ok_and(|versions| {
                versions
                    .flatten()
                    .any(|entry| entry.file_name().to_str().is_some_and(|name| name.parse::<u64>().is_ok()))
            })
    }

    /// Compares the last file with `head`. Changes nothing.
    fn end(&self) -> io::Result<End> {
        let files = self.files()?;
        let mut last: Option<(Mark, String)> = None;
        let mut last_file = None;
        let mut scraps = Vec::new();
        // Bytes of all complete lines, and of everything.
        let (mut length, mut size) = (0, 0);
        let mut unreadable = false;
        for (_, path) in files.iter().rev() {
            (length, size) = (0, 0);
            lines(path, |line, complete| {
                size += line.len() as u64 + u64::from(complete);
                if !complete {
                    return;
                }
                length = size;
                let entry = parse(line);
                unreadable = entry.is_none();
                if let Some(entry) = entry {
                    last = Some((Mark { number: entry.number, hash: hash(line) }, entry.previous));
                }
            })?;
            if length > 0 {
                last_file = Some(path);
                break;
            }
            // What a power failure leaves of the first line in a new file. If it was more, `head` or
            // the file before it says so.
            scraps.push(path.clone());
        }
        let head = read_head(&self.directory())?;
        let mut damage = Vec::new();
        let mark = match (head, last) {
            _ if unreadable => {
                damage.push("the last entry cannot be read".to_string());
                None
            }
            (Some(head), Some((last, _))) if last == head => Some(last),
            // Written, but the power failed before `head`.
            (Some(head), Some((last, previous))) if last.number == head.number + 1 && previous == head.hash => {
                Some(last)
            }
            // The same for the very first entry. After it, there would be a version or a user.
            (None, Some((last, _)))
                if last.number == 1 && !self.directory().join("head").exists() && !self.is_used() =>
            {
                Some(last)
            }
            (None, None) if last_file.is_none() && !self.directory().join("head").exists() => {
                if self.is_used() {
                    damage.push("the whole audit log is missing".into());
                }
                Some(Mark::default())
            }
            (Some(head), last) => {
                damage.push(match last {
                    None => format!("all entries up to {} are missing", head.number),
                    Some((last, _)) if last.number < head.number => {
                        format!("the entries {} to {} are missing at the end", last.number + 1, head.number)
                    }
                    Some((last, _)) => format!(
                        "entry {} with the hash {} is not the last one that was written",
                        last.number,
                        short(&last.hash)
                    ),
                });
                None
            }
            (None, _) => {
                damage.push("the file head, which names the last entry, is missing or damaged".into());
                None
            }
        };
        let mark = match mark {
            Some(mark) => mark,
            // So that the damage stays visible: after everything that has ever had a number, and with the
            // hash that the last entry should have.
            None => {
                let head = self.head().unwrap_or_default();
                let known = files.last().map_or(0, |(number, _)| *number);
                let mut highest = known.max(head.number);
                if let Some(path) = last_file {
                    lines(path, |line, _| highest = highest.max(parse(line).map_or(0, |entry| entry.number)))?;
                }
                Mark { number: highest, hash: head.hash }
            }
        };
        // What is damaged stays as it is. A new file begins behind it.
        let file = last_file.filter(|_| damage.is_empty()).map(|path| (path.clone(), length));
        Ok(End { mark, damage, file, unfinished: length > 0 && size > length, scraps })
    }

    /// Brings the end of the log in order, and writes down whatever was wrong with it.
    fn recover(&self) -> io::Result<End> {
        let mut end = self.end()?;
        let gateway = Actor::Gateway;
        if !end.damage.is_empty() {
            let about = end.damage.join("; ");
            let change = Change { action: Action::Damaged, about, difference: String::new() };
            self.add(&mut end, &gateway, change)?;
            return Ok(end);
        }
        if end.mark.number > 0 && read_head(&self.directory())?.as_ref() != Some(&end.mark) {
            // Otherwise it would be two entries behind if the power failed again.
            self.with_room(|| write_head(&self.directory(), &end.mark))?;
        }
        // Never complete, so nothing was changed because of it.
        let mut unfinished = end.unfinished;
        for path in std::mem::take(&mut end.scraps) {
            unfinished |= fs::metadata(&path)?.len() > 0;
            fs::remove_file(path)?;
        }
        if end.unfinished
            && let Some((path, length)) = &end.file
        {
            cut(path, *length)?;
        }
        if unfinished {
            let about = format!("an unfinished line after entry {} was removed", end.mark.number);
            let change = Change { action: Action::Repaired, about, difference: String::new() };
            self.add(&mut end, &gateway, change)?;
        }
        Ok(end)
    }

    /// Adds one entry behind `end`.
    fn add(&self, end: &mut End, by: &Actor, change: Change) -> io::Result<()> {
        let Change { action, about, mut difference } = change;
        if difference.len() > LONGEST {
            difference.truncate(difference.floor_char_boundary(LONGEST));
            difference.push_str("\n…");
        }
        let mut entry = Entry {
            number: end.mark.number.saturating_add(1),
            time: now() * 1000,
            by: by.clone(),
            action,
            about: about.chars().take(MAX_ABOUT).collect(),
            difference,
            removed: None,
            previous: end.mark.hash.clone(),
        };
        let mut line = serde_json::to_vec(&entry)?;
        let mut old = Vec::new();
        let (path, start) = match end.file.take() {
            Some((path, length)) if length + (line.len() as u64) < MAX_FILE => (path, length),
            _ => {
                let files = self.files()?;
                let many = (files.len() + 1).saturating_sub(FILES);
                if many > 0
                    && let Some((first, _)) = files.get(many)
                {
                    entry.removed = Some(first - 1);
                    line = serde_json::to_vec(&entry)?;
                    old.extend(files.into_iter().take(many).map(|(_, path)| path));
                }
                (self.directory().join(format!("{:020}.log", entry.number)), 0)
            }
        };
        if line.len() as u64 >= MAX_LINE {
            return Err(io::Error::other("the entry is too long"));
        }
        let hash = hash(&line);
        line.push(b'\n');
        let mark = Mark { number: entry.number, hash };
        let written = self
            .with_room(|| self.append(&path, start, &line))
            .and_then(|()| self.with_room(|| write_head(&self.directory(), &mark)));
        if let Err(error) = written {
            // The change does not happen, so the entry must not stay.
            let _ = if start == 0 { fs::remove_file(&path) } else { cut(&path, start) };
            if self.head().as_ref() == Some(&mark) {
                let _ = write_head(&self.directory(), &end.mark);
            }
            return Err(error);
        }
        // Only now: if this is interrupted, there is more than necessary, and it goes next time.
        for path in old {
            let _ = fs::remove_file(path);
        }
        (end.file, end.mark) = (Some((path, start + line.len() as u64)), mark);
        (end.damage, end.unfinished) = (Vec::new(), false);
        Ok(())
    }

    /// Writes behind the complete lines, whatever is there.
    fn append(&self, path: &Path, start: u64, line: &[u8]) -> io::Result<()> {
        let mut file = private().create(true).truncate(false).open(path)?;
        file.set_len(start)?;
        file.seek(io::SeekFrom::Start(start))?;
        file.write_all(line)?;
        file.sync_all()?;
        if start == 0 { sync(&self.directory()) } else { Ok(()) }
    }

    /// If the disk is full, the reserve goes, and it is tried once more.
    fn with_room(&self, write: impl Fn() -> io::Result<()>) -> io::Result<()> {
        match write() {
            Err(error) if matches!(error.kind(), io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded) => {
                fs::remove_file(self.directory().join("reserve")).map_err(|_| error)?;
                sync(&self.directory())?;
                write()
            }
            result => result,
        }
    }

    /// Takes room for bad times. Without it, everything works as long as the disk is not full.
    fn reserve(&self) {
        // Without the lock, two processes could write the same new file.
        let Ok(_lock) = self.lock() else { return };
        let (path, new) = (self.directory().join("reserve"), self.directory().join("reserve.new"));
        if path.exists() {
            return;
        }
        let write = || {
            let mut file = private().create(true).truncate(true).open(&new)?;
            // Not only zeros, which some file systems would not store.
            let block: Vec<u8> = (0..4096u32).map(|number| (number.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
            for _ in 0..RESERVE / block.len() {
                file.write_all(&block)?;
            }
            file.sync_all()?;
            fs::rename(&new, &path)
        };
        if write().is_err() {
            let _ = fs::remove_file(&new);
        }
    }

    fn verify(&self, known: Option<&Mark>) -> io::Result<Audited> {
        let mut problems = Vec::new();
        let mut accepted: HashSet<String> = HashSet::new();
        // The entry before the current one: number and hash. No number after a line that cannot be read.
        let mut before: Option<(Option<u64>, String)> = None;
        let mut first = None;
        let mut removed = 0;
        let mut found = known.is_none();
        let files = self.files()?;
        let count = files.len();
        let mut unfinished = None;
        for (index, (_, path)) in files.iter().enumerate() {
            lines(path, |line, complete| {
                let own = hash(line);
                let last = before.as_ref().and_then(|(number, _)| *number).unwrap_or(0);
                let Some(entry) = parse(line).filter(|_| complete) else {
                    let what = format!("a line after entry {last} cannot be read (hash {})", short(&own));
                    if complete || index + 1 < count {
                        problems.push(what);
                        before = Some((None, own));
                    } else {
                        unfinished = Some(what);
                    }
                    return;
                };
                let number = entry.number;
                match &before {
                    None => first = Some(number),
                    // After a line that cannot be read, this one says whether it was the right one.
                    Some((None, hash)) if *hash != entry.previous => {
                        problems.push(format!("something before entry {number} was changed or is missing"));
                    }
                    Some((Some(last), _)) if number > last + 1 => {
                        problems.push(format!("the entries {} to {} are missing", last + 1, number - 1));
                    }
                    Some((Some(last), _)) if number <= *last => {
                        problems.push(format!("entry {number} is at a wrong place, after entry {last}"));
                    }
                    Some((Some(last), hash)) if *hash != entry.previous => {
                        problems.push(format!("entry {last} was changed (hash {})", short(hash)));
                    }
                    _ => {}
                }
                removed = removed.max(entry.removed.unwrap_or(0));
                match entry.action {
                    Action::Damaged => problems.push(format!("entry {number}: {}", entry.about)),
                    Action::Accepted => accepted.extend(entry.difference.lines().map(String::from)),
                    _ => {}
                }
                if let Some(known) = known.filter(|known| known.number == number) {
                    found = true;
                    if known.hash != own {
                        problems.push(format!("entry {number} has another hash than the given one"));
                    }
                }
                before = Some((Some(number), own));
            })?;
        }
        if let Some(first) = first.filter(|first| *first > removed + 1) {
            problems.insert(0, format!("the entries {} to {} are missing", removed + 1, first - 1));
        }
        if !found && let Some(known) = known {
            let old = known.number <= removed;
            let why = if old { "was removed, because it is too old" } else { "is missing" };
            problems.push(format!("the given entry {} {why}", known.number));
        }
        let end = self.end()?;
        let damaged = !end.damage.is_empty();
        problems.extend(end.damage);
        // Nothing uncertain about the end: what a power failure leaves is no problem.
        if let Some(what) = unfinished.filter(|_| damaged) {
            problems.push(what);
        }
        let mut seen = HashSet::new();
        problems.retain(|problem| seen.insert(problem.clone()));
        if problems.len() > MAX_PROBLEMS {
            let rest = problems.split_off(MAX_PROBLEMS);
            problems.push(format!("and {} more (hash {})", rest.len(), short(&hash(rest.join("\n").as_bytes()))));
        }
        problems.retain(|problem| !accepted.contains(problem));
        Ok(Audited { number: end.mark.number, hash: end.mark.hash, problems })
    }
}

/// Text for a receiver: everything but the difference, which can contain secrets.
pub(crate) fn summary(shown: &Shown) -> String {
    let Shown { hash, entry } = shown;
    let (added, removed) = count(&entry.difference);
    format!(
        "entry={} by=\"{}\" action={} added={added} removed={removed} hash={hash} about=\"{}\"",
        entry.number,
        entry.by,
        entry.action.word(),
        entry.about.replace(['"', '\\'], "'")
    )
}

pub(crate) fn hash(line: &[u8]) -> String {
    let hash = ring::digest::digest(&ring::digest::SHA256, line);
    hash.as_ref().iter().map(|byte| format!("{byte:02x}")).collect()
}

fn short(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

fn parse(line: &[u8]) -> Option<Entry> {
    serde_json::from_slice(line).ok()
}

/// The number in the name of a file.
fn number_of(path: &Path) -> Option<u64> {
    path.file_name()?.to_str()?.strip_suffix(".log")?.parse().ok()
}

/// Calls `each` with every line without its end, and whether it had one. A line that is too long
/// comes in parts, none of which is an entry.
fn lines(path: &Path, mut each: impl FnMut(&[u8], bool)) -> io::Result<()> {
    let mut reader = BufReader::with_capacity(64 << 10, File::open(path)?);
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.by_ref().take(MAX_LINE + 1).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let complete = line.last() == Some(&b'\n');
        each(line.strip_suffix(b"\n").unwrap_or(&line), complete);
    }
}

/// `None` if it is missing or damaged. An error is only what may be better next time.
fn read_head(directory: &Path) -> io::Result<Option<Mark>> {
    let mut text = Vec::new();
    match File::open(directory.join("head")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => result?.take(4096).read_to_end(&mut text)?,
    };
    Ok(serde_json::from_slice(&text).ok())
}

/// Replaces it in one step.
fn write_head(directory: &Path, mark: &Mark) -> io::Result<()> {
    let new = directory.join("head.new");
    let mut file = private().create(true).truncate(true).open(&new)?;
    file.write_all(&serde_json::to_vec(mark)?)?;
    file.sync_all()?;
    fs::rename(&new, directory.join("head"))?;
    sync(directory)
}

fn cut(path: &Path, length: u64) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(length)?;
    file.sync_all()
}

/// For files that nobody else can read, not even for a moment.
fn private() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).mode(0o600);
    options
}

fn sync(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
