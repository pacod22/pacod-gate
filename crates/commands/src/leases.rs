//! The file with the leases of the DHCP server: `dhcp/leases`. New lines are added at its end, and are on
//! the disk before a device hears of them. At the start, and when it has become long, a new file takes its
//! place.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use pacod_gate_control::{MAX_LEASE_FILE, RESTORED_LEASES};
use pacod_gate_dhcp::{Book, Lease};

/// From this length on, the file becomes short again if at least three quarters of it are old.
const LONG: u64 = 1 << 20;
/// Room that is given up when the disk is full: enough for many renewals.
const RESERVE: usize = 1 << 20;
/// How long it waits after an error. Devices ask again anyway.
const PATIENCE: Duration = Duration::from_secs(2);

/// The leases, in memory and on the disk.
pub struct Leases {
    place: PathBuf,
    /// Leases from a backup. Only `control` writes them.
    restored: PathBuf,
    seen: Option<(SystemTime, u64)>,
    /// Missing after an error: then the next attempt writes a new file.
    file: Option<File>,
    length: u64,
    longest: u64,
    book: Book,
    /// What is wrong, and until when nothing is tried.
    problem: Option<(String, Instant)>,
}

impl Leases {
    /// Reads the file, and writes a short one. `clock` is the time in seconds since 1970.
    pub fn open(place: &Path, versions: &Path, clock: i64) -> io::Result<Leases> {
        let mut leases = Leases {
            place: place.into(),
            restored: versions.join(RESTORED_LEASES),
            seen: None,
            file: None,
            length: 0,
            longest: LONG,
            book: Book::default(),
            problem: None,
        };
        let path = leases.path();
        if let Some(bytes) = read(&path)? {
            let (book, damaged) = Book::read(&bytes);
            if damaged > 0 {
                let copy = leases.place.join("leases.damaged");
                eprintln!(
                    "pacod-gate dhcp: attention: {damaged} lines of {} are damaged; the old file is now {}",
                    path.display(),
                    copy.display()
                );
                fs::copy(&path, &copy)?;
            }
            leases.book = book;
        }
        leases.look();
        let now = leases.book.last().map_or(clock, |last| last.max(clock));
        // Without it, devices get no addresses, and the state says why.
        let _ = leases.renew(now);
        Ok(leases)
    }

    fn path(&self) -> PathBuf {
        self.place.join("leases")
    }

    /// All leases, also those that are over.
    pub fn all(&self) -> Vec<Lease> {
        self.book.leases()
    }

    /// The time cannot be earlier than this.
    pub fn last(&self) -> Option<i64> {
        self.book.last()
    }

    /// Why nothing can be written.
    pub fn problem(&self) -> Option<&str> {
        self.problem.as_ref().map(|(what, _)| &**what)
    }

    /// Looks for leases from a backup. Returns whether there are new ones.
    pub fn look(&mut self) -> bool {
        let seen = fs::metadata(&self.restored).and_then(|about| Ok((about.modified()?, about.len()))).ok();
        if seen.is_none() || seen == self.seen {
            return false;
        }
        self.seen = seen;
        match read(&self.restored) {
            Ok(Some(bytes)) => {
                self.book.merge(&Book::read(&bytes).0);
                true
            }
            Ok(None) => false,
            Err(error) => {
                eprintln!("pacod-gate dhcp: attention: {}: {error}", self.restored.display());
                false
            }
        }
    }

    /// Adds leases. After this, they are on the disk, or there is an error.
    pub fn store(&mut self, leases: impl IntoIterator<Item = Lease>, now: i64) -> Result<(), ()> {
        let lines: String = leases.into_iter().map(|lease| self.book.add(lease, now)).collect();
        if let Some(file) = &mut self.file {
            if file.write_all(lines.as_bytes()).and_then(|()| file.sync_data()).is_ok() {
                self.length += lines.len() as u64;
                if self.length >= self.longest && self.renew(now).is_err() {
                    // Everything is in the old file.
                    (self.longest, self.problem) = (self.longest * 2, None);
                }
                return Ok(());
            }
            // Nobody knows how much of it is there. The new file will have all of it.
            self.file = None;
        }
        if self.problem.as_ref().is_some_and(|(_, until)| Instant::now() < *until) {
            return Err(());
        }
        self.renew(now)
    }

    /// The clock has been changed: all leases last as long as before.
    pub fn shift(&mut self, by: i64, now: i64) {
        self.book.shift(by);
        let _ = self.renew(now);
    }

    /// Writes everything into a new file.
    pub fn renew(&mut self, now: i64) -> Result<(), ()> {
        let text = self.book.write(now);
        let result = match self.replace(&text) {
            Err(error) if matches!(error.kind(), io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded) => {
                fs::remove_file(self.place.join("reserve")).map_err(|_| error).and_then(|()| self.replace(&text))
            }
            result => result,
        };
        match result {
            Ok(file) => {
                if self.problem.take().is_some() {
                    eprintln!("pacod-gate dhcp: the leases can be written again");
                }
                self.file = Some(file);
                self.length = text.len() as u64;
                self.longest = LONG.max(4 * self.length);
                self.reserve();
                Ok(())
            }
            Err(error) => {
                let what = format!("{}: {error}", self.path().display());
                if self.problem.is_none() {
                    eprintln!("pacod-gate dhcp: attention: the leases cannot be written: {what}");
                }
                self.problem = Some((what, Instant::now() + PATIENCE));
                Err(())
            }
        }
    }

    fn replace(&self, text: &str) -> io::Result<File> {
        let new = self.place.join("leases.new");
        let write = || {
            let mut file = create(&new)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::rename(&new, self.path())?;
            File::open(&self.place)?.sync_all()?;
            Ok(file)
        };
        write().inspect_err(|_| drop(fs::remove_file(&new)))
    }

    /// Takes room for bad times. Without it, everything works as long as the disk is not full.
    fn reserve(&self) {
        let (path, new) = (self.place.join("reserve"), self.place.join("reserve.new"));
        if path.exists() {
            return;
        }
        let write = || {
            let mut file = create(&new)?;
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
}

/// `control` reads it for a backup.
fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create(true).truncate(true).mode(0o640).open(path)
}

fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file?,
    };
    let mut bytes = Vec::new();
    if file.take(MAX_LEASE_FILE + 1).read_to_end(&mut bytes)? as u64 > MAX_LEASE_FILE {
        return Err(io::Error::other(format!("{} is too large", path.display())));
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pacod_gate_dhcp::Client;

    const NOW: i64 = 1_800_000_000;

    fn lease(number: u16, until: i64) -> Lease {
        let [high, low] = number.to_be_bytes();
        let mac = [2, 0, 0, 0, high, low];
        Lease { address: [10, 0, high, low].into(), client: Client::Mac(mac), mac, until, name: None }
    }

    fn place(name: &str) -> PathBuf {
        let place = std::env::temp_dir().join(format!("pacod-gate-leases-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&place);
        fs::create_dir_all(place.join("versions")).expect("a directory");
        place
    }

    fn open(place: &Path) -> Leases {
        Leases::open(place, &place.join("versions"), NOW).expect("readable")
    }

    #[test]
    fn leases_survive_a_new_start() {
        let place = place("start");
        let mut leases = open(&place);
        assert_eq!((leases.all(), leases.last()), (Vec::new(), None));
        leases.store([lease(1, NOW + 100), lease(2, NOW + 100)], NOW).expect("written");
        leases.store([lease(1, NOW + 200)], NOW + 50).expect("written");
        // Without an orderly end, and with a line that is not complete.
        let mut file = OpenOptions::new().append(true).open(place.join("leases")).expect("the file");
        file.write_all(b"0123").expect("written");
        let again = open(&place);
        assert_eq!(again.all(), [lease(2, NOW + 100), lease(1, NOW + 200)]);
        assert_eq!(again.last(), Some(NOW + 50));
        assert_eq!(fs::read_to_string(place.join("leases")).expect("text").lines().count(), 2, "short again");
        assert!(!place.join("leases.damaged").exists(), "this is normal after a power failure");
        fs::write(place.join("leases"), "nonsense\n").expect("written");
        assert_eq!(open(&place).all(), []);
        assert_eq!(fs::read(place.join("leases.damaged")).expect("a copy"), b"nonsense\n");
        fs::remove_dir_all(place).expect("removed");
    }

    #[test]
    fn the_file_does_not_grow_without_end() {
        let place = place("long");
        let mut leases = open(&place);
        for round in 0..200 {
            leases.store((0..200).map(|number| lease(number, NOW + round + 100)), NOW + round).expect("written");
        }
        assert!(fs::metadata(place.join("leases")).expect("the file").len() < LONG);
        assert_eq!(open(&place).all().len(), 200);
        fs::remove_dir_all(place).expect("removed");
    }

    #[test]
    fn after_an_error_everything_is_written_anew() {
        let place = place("error");
        let mut leases = open(&place);
        leases.store([lease(1, NOW + 100)], NOW).expect("written");
        // Every write fails, also into a new file.
        leases.file = Some(File::open(place.join("leases")).expect("only for reading"));
        fs::create_dir(place.join("leases.new")).expect("in the way");
        assert_eq!(leases.store([lease(2, NOW + 100)], NOW), Err(()));
        assert!(leases.problem().is_some());
        fs::remove_dir(place.join("leases.new")).expect("removed");
        assert_eq!(leases.store([lease(3, NOW + 100)], NOW), Err(()), "not at once");
        assert_eq!(open(&place).all(), [lease(1, NOW + 100)]);
        leases.problem.as_mut().expect("a problem").1 = Instant::now();
        leases.store([lease(2, NOW + 100)], NOW).expect("written");
        assert_eq!((open(&place).all().len(), leases.problem()), (3, None));
        fs::remove_dir_all(place).expect("removed");
    }

    #[test]
    fn leases_from_a_backup() {
        let place = place("backup");
        let mut leases = open(&place);
        leases.store([lease(1, NOW + 200)], NOW).expect("written");
        assert!(!leases.look());
        let mut backup = Book::default();
        let text = backup.add(lease(1, NOW + 50), NOW - 50) + &backup.add(lease(2, NOW + 50), NOW - 50);
        fs::write(place.join("versions").join(RESTORED_LEASES), text).expect("written");
        assert!(leases.look() && !leases.look());
        assert_eq!(leases.all(), [lease(1, NOW + 200), lease(2, NOW + 50)]);
        assert_eq!(open(&place).all().len(), 2);
        fs::remove_dir_all(place).expect("removed");
    }
}
