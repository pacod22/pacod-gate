//! The log of the URL gateway: which rule has decided about which request. Without what follows the `?` in
//! an address, because that often contains names, searches and passwords.
//!
//! One file for each day, one line of JSON for each request. The gateway writes, `control` reads.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::time::parts;

/// All files together. The oldest ones go first.
const MOST: u64 = 32 << 20;
/// How much of each file is read, from its end.
const TAIL: u64 = 4 << 20;
/// Longest line that is read.
const LINE: usize = 4096;
/// Longest path in the log.
const PATH: usize = 1024;
/// Most entries in one answer.
pub const MAX_HITS: usize = 1000;
const ENDING: &str = ".jsonl";

/// One request for which a rule has decided.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct Hit {
    /// Seconds since 1970.
    pub time: i64,
    /// The client, if the query log contains clients too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// The method.
    pub method: String,
    /// The host.
    pub host: String,
    /// The path as the client has sent it.
    pub path: String,
    /// What has happened: the action of the rule.
    pub action: String,
    /// The rule as it was at that time: its host and path.
    pub rule: String,
}

impl Hit {
    /// Cuts a path before the parameters, and if it is very long.
    pub fn path(target: &str) -> String {
        let path = target.split(['?', '#']).next().unwrap_or_default();
        path.chars().take(PATH).collect()
    }
}

/// Writes the log.
#[derive(Debug)]
pub struct HitLog {
    directory: PathBuf,
}

impl HitLog {
    /// Uses this directory, and creates it if necessary.
    pub fn open(directory: PathBuf) -> io::Result<HitLog> {
        DirBuilder::new().recursive(true).mode(0o750).create(&directory)?;
        Ok(HitLog { directory })
    }

    /// Adds these entries, and removes files that are older than `days`, or too many.
    pub fn write(&self, hits: &[Hit], now: i64, days: u32) -> io::Result<()> {
        let mut text = Vec::new();
        for hit in hits {
            serde_json::to_writer(&mut text, hit)?;
            text.push(b'\n');
        }
        let path = self.directory.join(format!("{}{ENDING}", day(now)));
        let mut file = OpenOptions::new().create(true).append(true).mode(0o640).open(path)?;
        let before = file.metadata()?.len();
        if let Err(error) = file.write_all(&text) {
            // No half line stays behind.
            let _ = file.set_len(before);
            return Err(error);
        }
        self.clean(now, days)
    }

    /// Removes what is too old, or too much.
    pub fn clean(&self, now: i64, days: u32) -> io::Result<()> {
        let first = day(now - i64::from(days) * 24 * 3600);
        let mut all = 0;
        for (name, size) in files(&self.directory)? {
            all += size;
            if name[..name.len() - ENDING.len()] < *first || all > MOST {
                fs::remove_file(self.directory.join(name))?;
            }
        }
        Ok(())
    }
}

/// `2026-12-27`, in UTC. In this form, the order of the texts is that of the days.
fn day(time: i64) -> String {
    let [year, month, day, ..] = parts(time);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The files of the log with their sizes, the latest first.
fn files(directory: &Path) -> io::Result<Vec<(String, u64)>> {
    let mut all = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().into_string()
            && name.len() == 10 + ENDING.len()
            && name.ends_with(ENDING)
            && name.is_ascii()
        {
            all.push((name, entry.metadata()?.len()));
        }
    }
    all.sort_by(|a, b| b.cmp(a));
    Ok(all)
}

/// The latest entries, the newest first. Lines that are damaged are left out.
pub(crate) fn hits(directory: &Path, limit: usize) -> io::Result<Vec<Hit>> {
    let files = match files(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        files => files?,
    };
    let mut found = Vec::new();
    for (name, size) in files {
        let mut file = File::open(directory.join(name))?;
        file.seek(SeekFrom::Start(size.saturating_sub(TAIL)))?;
        let mut text = Vec::new();
        file.take(TAIL).read_to_end(&mut text)?;
        let lines = text.rsplit(|byte| *byte == b'\n').filter(|line| !line.is_empty() && line.len() <= LINE);
        found.extend(lines.filter_map(|line| serde_json::from_slice(line).ok()).take(limit - found.len()));
        if found.len() == limit {
            break;
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * 3600;

    fn hit(time: i64, path: &str) -> Hit {
        Hit { time, host: "a.example".into(), path: Hit::path(path), ..Hit::default() }
    }

    #[test]
    fn what_is_written_is_read_and_what_is_old_goes() {
        let place = std::env::temp_dir().join(format!("pacod-gate-hits-{}", std::process::id()));
        let log = HitLog::open(place.join("log")).expect("a directory");
        assert_eq!(hits(&place.join("other"), 9).expect("nothing"), []);
        assert_eq!(hit(0, "/a?token=secret#x").path, "/a");
        for number in 0..5 {
            let hits = [hit(number * DAY, "/a"), hit(number * DAY + 1, &format!("/{number}?q"))];
            log.write(&hits, number * DAY + 2, 2).expect("written");
        }
        fs::write(place.join("log/notes.txt"), "of somebody else").expect("written");
        let read = |limit| hits(&place.join("log"), limit).expect("read");
        let paths = |limit| read(limit).into_iter().map(|hit| hit.path).collect::<Vec<_>>();
        assert_eq!(paths(9), ["/4", "/a", "/3", "/a", "/2", "/a"], "three days: today and two before");
        assert_eq!(paths(3), ["/4", "/a", "/3"]);
        // A line that a full disk or somebody else has damaged.
        let path = place.join("log").join(format!("{}{ENDING}", day(4 * DAY)));
        OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut file| file.write_all(b"{\"time\":\n"))
            .expect("written");
        assert_eq!(paths(1), ["/4"]);
        // Too much: the older days go, and in the end the present one too.
        File::create(place.join("log/1970-01-04.jsonl")).and_then(|file| file.set_len(MOST)).expect("written");
        log.write(&[hit(4 * DAY, "/b")], 4 * DAY, 9).expect("written");
        assert_eq!(files(&place.join("log")).expect("files").len(), 1);
        fs::remove_dir_all(&place).expect("removed");
    }
}
