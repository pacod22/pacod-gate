use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Write};
use std::path::Path;

use pacod_gate_wire::Name;

use crate::MAX_LISTS;
use crate::file::{BUCKETS, CHECKSUM, MAGIC, NAME, NAMES, SET, STARTS, VERSION, checksum, hash};

/// Collects names and writes a policy file.
///
/// Needs 16 bytes for each name of each list while it collects.
#[derive(Debug)]
pub struct Compiler {
    key: (u64, u64),
    /// Hash; list number times 2, plus 1 if all names below are meant.
    names: Vec<(u64, u8)>,
}

impl Default for Compiler {
    fn default() -> Self {
        Compiler::new()
    }
}

impl Compiler {
    /// Starts with a new random key, so that nobody can prepare a name that collides with another.
    pub fn new() -> Compiler {
        let random = || RandomState::new().hash_one(0);
        Compiler { key: (random(), random()), names: Vec::new() }
    }

    /// Adds a name of list number `list`, which must be below [`MAX_LISTS`].
    pub fn add(&mut self, list: usize, name: &Name, subdomains: bool) {
        assert!(list < MAX_LISTS, "list {list}");
        self.names.push((hash(self.key, name.as_bytes()), (list * 2) as u8 | u8::from(subdomains)));
    }

    /// Writes the policy to a new file and waits until it is on the disk.
    ///
    /// Fails if the file exists: a file in use must never change.
    pub fn write(mut self, path: &Path) -> io::Result<()> {
        self.names.sort_unstable();
        let too_many = |what| io::Error::new(io::ErrorKind::InvalidInput, format!("too many {what}"));
        let count = self.names.chunk_by(|a, b| a.0 == b.0).count();
        u32::try_from(count).map_err(|_| too_many("names"))?;

        let mut file = vec![0; NAMES + count * NAME];
        let mut sets: Vec<[u64; 2]> = Vec::new();
        let mut numbers: HashMap<[u64; 2], u16> = HashMap::new();
        let mut sizes = vec![0u32; BUCKETS];
        for (same, place) in self.names.chunk_by(|a, b| a.0 == b.0).zip(file[NAMES..].as_chunks_mut::<NAME>().0) {
            let mut set = [0; 2];
            for (_, list) in same {
                set[usize::from(list & 1)] |= 1 << (list >> 1);
            }
            let number = match numbers.get(&set) {
                Some(&number) => number,
                None => {
                    let number = u16::try_from(sets.len()).map_err(|_| too_many("combinations of lists"))?;
                    sets.push(set);
                    numbers.insert(set, number);
                    number
                }
            };
            let hash = same[0].0;
            sizes[(hash >> 48) as usize] += 1;
            *place = (hash << 16 | u64::from(number)).to_le_bytes();
        }
        drop(self.names);

        let mut sum = 0;
        for (bucket, size) in sizes.iter().enumerate() {
            sum += size;
            let at = STARTS + (bucket + 1) * 4;
            file[at..at + 4].copy_from_slice(&sum.to_le_bytes());
        }
        file.reserve_exact(sets.len() * SET);
        file.extend(sets.iter().flatten().flat_map(|lists| lists.to_le_bytes()));
        file[..8].copy_from_slice(MAGIC);
        file[8..12].copy_from_slice(&VERSION.to_le_bytes());
        file[12..16].copy_from_slice(&(sets.len() as u32).to_le_bytes());
        file[16..24].copy_from_slice(&(count as u64).to_le_bytes());
        file[24..32].copy_from_slice(&self.key.0.to_le_bytes());
        file[32..40].copy_from_slice(&self.key.1.to_le_bytes());
        let sum = checksum(&file);
        file[CHECKSUM..CHECKSUM + 8].copy_from_slice(&sum.to_le_bytes());

        let mut target = OpenOptions::new().write(true).create_new(true).open(path)?;
        target.write_all(&file)?;
        target.sync_all()?;
        // The name of the file must be on the disk as well.
        let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()
    }
}
