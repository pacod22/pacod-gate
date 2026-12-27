//! Reads new lines of the query log, and remembers how far across a restart.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pacod_gate_qlog::{Reader, Record, files};
use serde::{Deserialize, Serialize};

use crate::store::Store;
use crate::update::read_json;

/// How often the place is written down. After a power failure, lines of this time come again.
const SAVE: Duration = Duration::from_secs(60);

/// A place in the log.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
struct Place {
    /// The file, by its beginning in milliseconds since 1970.
    hour: i64,
    /// The queries in it that are done.
    count: u64,
}

/// Reads the log in portions. The files are its memory: a reader that waits loses nothing until the
/// files are removed because of their age.
pub(crate) struct Tail {
    directory: PathBuf,
    /// Where the place is written down.
    note: PathBuf,
    place: Place,
    noted: (Place, Instant),
    /// The file that is read, by its beginning.
    reader: Option<(i64, Reader<File>)>,
    /// Read but not handed out.
    records: VecDeque<(i64, Record)>,
    /// Whether files were removed before they were read.
    lost: bool,
}

impl Tail {
    /// Goes on at the place that was written down under this name, or else begins with the next query.
    pub(crate) fn open(store: &Store, name: &str) -> io::Result<Tail> {
        let (directory, note) = (store.log(), Tail::note(store, name));
        let known: Option<Place> = read_json(&note);
        let place = known.unwrap_or_default();
        let (reader, records) = (None, VecDeque::new());
        let mut tail = Tail { directory, note, place, noted: (place, Instant::now()), reader, records, lost: false };
        let files = tail.files()?;
        match (known, files.last()) {
            (None, Some((hour, _))) => {
                // Everything until now is old.
                tail.place = Place { hour: *hour, count: 0 };
                while tail.next()?.is_some() {}
            }
            (Some(place), _) if place.count > 0 => {
                tail.lost = !files.iter().any(|(hour, _)| *hour == place.hour);
                tail.place.count = 0;
                while !tail.lost && tail.place.count < place.count {
                    // Shorter than before only after a power failure.
                    if tail.next()?.is_none_or(|(hour, _)| hour != place.hour) {
                        break;
                    }
                }
            }
            _ => {}
        }
        Ok(tail)
    }

    /// The file for the place of this name.
    pub(crate) fn note(store: &Store, name: &str) -> PathBuf {
        store.root().join("control").join(format!("{name}.json"))
    }

    /// Up to `limit` new queries.
    pub(crate) fn take(&mut self, limit: usize) -> io::Result<Vec<Record>> {
        let mut found = Vec::new();
        while found.len() < limit {
            let Some((_, record)) = self.next()? else { break };
            found.push(record);
        }
        Ok(found)
    }

    /// Whether lines were lost since the last call.
    pub(crate) fn has_lost(&mut self) -> bool {
        std::mem::take(&mut self.lost)
    }

    /// Writes the place down, but not each time. Only for what is done completely.
    pub(crate) fn save(&mut self, store: &Store, now: bool) {
        let (noted, at) = self.noted;
        if noted != self.place && (now || at.elapsed() >= SAVE) {
            // If this fails, some lines come twice after a restart.
            let _ = store.write_json(&self.note, &self.place);
            self.noted = (self.place, Instant::now());
        }
    }

    fn files(&self) -> io::Result<Vec<(i64, PathBuf)>> {
        match files(&self.directory) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            result => result,
        }
    }

    fn next(&mut self) -> io::Result<Option<(i64, Record)>> {
        while self.records.is_empty() {
            if !self.fill()? {
                return Ok(None);
            }
        }
        Ok(self.pop())
    }

    fn pop(&mut self) -> Option<(i64, Record)> {
        let (hour, record) = self.records.pop_front()?;
        if hour != self.place.hour {
            self.place = Place { hour, count: 0 };
        }
        self.place.count += 1;
        Some((hour, record))
    }

    /// Reads the next part of the log. Returns false if there is nothing new.
    fn fill(&mut self) -> io::Result<bool> {
        loop {
            // Before reading: if there is a later file, the one before it is complete.
            let files = self.files()?;
            if let Some((hour, reader)) = &mut self.reader {
                let (hour, records) = (*hour, &mut self.records);
                if reader.read_block(|record| records.push_back((hour, record)))? {
                    return Ok(true);
                }
            }
            // Without an open file: the one of the place, if it is still there.
            let after = self.reader.as_ref().map_or(self.place.hour - 1, |(hour, _)| *hour);
            let Some((hour, path)) = files.iter().find(|(hour, _)| *hour > after) else { return Ok(false) };
            if self.reader.is_some() && !files.iter().any(|(hour, _)| *hour == after) {
                self.lost = true;
            }
            // Not even its start is written yet, or it was just removed: next time.
            let Ok(reader) = File::open(path).and_then(|file| Reader::new(file, *hour)) else { return Ok(false) };
            self.reader = Some((*hour, reader));
        }
    }
}
