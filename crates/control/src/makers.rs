//! Manufacturers of network devices, from the files that the IEEE publishes.
//!
//! The files do not come with this program. Nothing of them stays in memory except the names that were
//! found: they are read from the beginning when somebody looks at a device that is not known yet.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use pacod_gate_sys::neighbour::Mac;

/// For blocks of 24, 28 and 36 bits, as the IEEE and Debian (`ieee-data`) name them.
const FILES: [&str; 3] = ["oui.csv", "mam.csv", "oui36.csv"];
/// Where the package of the system puts them. Files in the own directory come first.
const SYSTEM: &str = "/usr/share/ieee-data";
/// Most bytes of a file. The largest has less than 4 MB.
const MAX_FILE: u64 = 16 << 20;
/// Most bytes of a line that are looked at.
const MAX_LINE: u64 = 4096;
/// Most characters of a name.
const MAX_NAME: usize = 100;
/// Most devices whose manufacturers are remembered.
const REMEMBERED: usize = 4096;
/// Owner of the large blocks that are divided into smaller ones. It makes no devices.
const DIVIDED: &str = "IEEE Registration Authority";

/// Whether somebody else than a manufacturer has chosen the address: the device itself, which then often
/// changes it, or the software of a virtual machine.
pub(crate) fn is_local(mac: Mac) -> bool {
    mac[0] & 2 != 0
}

/// The names that were found, and in which files.
#[derive(Debug, Default)]
pub(crate) struct Makers {
    files: Vec<(PathBuf, Option<SystemTime>)>,
    known: HashMap<Mac, Option<String>>,
}

impl Makers {
    /// The manufacturers of these devices, as far as the files in `own` or of the system know them.
    pub(crate) fn find(&mut self, own: &Path, macs: impl Iterator<Item = Mac>) -> &HashMap<Mac, Option<String>> {
        let place =
            |name| [own, Path::new(SYSTEM)].map(|place| place.join(name)).into_iter().find(|path| path.exists());
        let time = |path: &PathBuf| std::fs::metadata(path).and_then(|found| found.modified()).ok();
        let files: Vec<_> = FILES.into_iter().filter_map(place).map(|path| (path.clone(), time(&path))).collect();
        if files != self.files || self.known.len() > REMEMBERED {
            self.known.clear();
            self.files = files;
        }
        let new: Vec<Mac> = macs.filter(|mac| !is_local(*mac) && !self.known.contains_key(mac)).collect();
        if !new.is_empty() {
            let mut search = Search::new(&new);
            for (path, _) in &self.files {
                // One that cannot be read is like one that is not there.
                if let Ok(file) = File::open(path) {
                    search.read(file);
                }
            }
            let mut found = search.found;
            self.known.extend(new.into_iter().map(|mac| (mac, found.remove(&mac).map(|(_, name)| name))));
        }
        &self.known
    }
}

/// The block of this many bits that an address belongs to.
fn block(mac: Mac, bits: u32) -> (u64, u32) {
    let [a, b, c, d, e, f] = mac;
    (u64::from_be_bytes([0, 0, a, b, c, d, e, f]) >> (48 - bits), bits)
}

struct Search {
    wanted: HashMap<(u64, u32), Vec<Mac>>,
    /// With the size of the block: the smallest one counts.
    found: HashMap<Mac, (u32, String)>,
}

impl Search {
    fn new(macs: &[Mac]) -> Search {
        let mut wanted: HashMap<_, Vec<Mac>> = HashMap::new();
        for mac in macs {
            for bits in [24, 28, 36] {
                wanted.entry(block(*mac, bits)).or_default().push(*mac);
            }
        }
        Search { wanted, found: HashMap::new() }
    }

    fn read(&mut self, file: impl Read) {
        let mut reader = BufReader::new(file.take(MAX_FILE));
        let mut text = Vec::new();
        loop {
            text.clear();
            // The rest of a longer line is a line that says nothing.
            match (&mut reader).take(MAX_LINE).read_until(b'\n', &mut text) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let Some((block, rest)) = prefix(&text) else { continue };
            let Some(macs) = self.wanted.get(&block) else { continue };
            let Some(name) = name(rest) else { continue };
            for mac in macs {
                if self.found.get(mac).is_none_or(|(bits, _)| *bits < block.1) {
                    self.found.insert(*mac, (block.1, name.clone()));
                }
            }
        }
    }
}

/// `MA-L,286FB9,"Example, Inc.",address`: the block, and what follows.
fn prefix(line: &[u8]) -> Option<((u64, u32), &[u8])> {
    let mut parts = line.splitn(3, |byte| *byte == b',');
    let (_, digits, rest) = (parts.next()?, parts.next()?, parts.next()?);
    if !matches!(digits.len(), 6 | 7 | 9) || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let number = u64::from_str_radix(str::from_utf8(digits).ok()?, 16).ok()?;
    Some(((number, digits.len() as u32 * 4), rest))
}

/// The first field of the rest of a line, with or without quotation marks.
fn name(rest: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(rest);
    let mut name = String::new();
    match text.strip_prefix('"') {
        Some(quoted) => {
            let mut signs = quoted.chars().peekable();
            while let Some(sign) = signs.next() {
                // Two of them stand for one.
                if sign == '"' && signs.next_if_eq(&'"').is_none() {
                    break;
                }
                name.push(sign);
            }
        }
        None => name.push_str(text.split([',', '\r', '\n']).next()?),
    }
    let name = crate::answers::printable(name.trim());
    let name: String = name.chars().take(MAX_NAME).collect();
    (!name.is_empty() && name != DIVIDED).then_some(name)
}

/// Any content as a file.
#[cfg(fuzzing)]
pub fn fuzz_makers(content: &[u8]) {
    let macs = [[0; 6], [0x28, 0x6f, 0xb9, 1, 2, 3], [0xff; 6]];
    let mut search = Search::new(&macs);
    search.read(content);
    for (bits, name) in search.found.values() {
        assert!(matches!(bits, 24 | 28 | 36) && !name.is_empty() && name.chars().count() <= MAX_NAME);
        assert_eq!(*name, crate::answers::printable(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(content: &[u8], mac: Mac) -> Option<String> {
        let mut search = Search::new(&[mac]);
        search.read(content);
        search.found.remove(&mac).map(|(_, name)| name)
    }

    #[test]
    fn the_smallest_block_names_the_manufacturer() {
        let content = b"Registry,Assignment,Organization Name,Organization Address\r\n\
            MA-L,A0B1C2,\"Large, \"\"Old\"\" Inc.\",\"Street 1, City\"\r\n\
            MA-S,A0B1C2D3E,Small,Street 2\r\n\
            MA-M,A0B1C2D,Medium,Street 3\r\n\
            MA-L,A0B1C3,IEEE Registration Authority,Street 4\r\n";
        assert_eq!(find(content, [0xa0, 0xb1, 0xc2, 0, 0, 1]).as_deref(), Some("Large, \"Old\" Inc."));
        assert_eq!(find(content, [0xa0, 0xb1, 0xc2, 0xd0, 0, 1]).as_deref(), Some("Medium"));
        assert_eq!(find(content, [0xa0, 0xb1, 0xc2, 0xd3, 0xe5, 1]).as_deref(), Some("Small"));
        assert_eq!(find(content, [0xa0, 0xb1, 0xc3, 0, 0, 1]), None, "nobody has made it");
        assert_eq!(find(content, [0xa0, 0xb1, 0xc4, 0, 0, 1]), None);
    }

    #[test]
    fn broken_and_hostile_lines_do_no_harm() {
        let mac = [0xa0, 0xb1, 0xc2, 0, 0, 1];
        for line in ["", ",", "MA-L,A0B1C2", "MA-L,A0B1C2,", "MA-L,+0B1C2,x", "MA-L,A0B1C,x", "MA-L,A0B1C2,\"\""] {
            assert_eq!(find(line.as_bytes(), mac), None, "{line}");
        }
        assert_eq!(find(b"MA-L,A0B1C2,\"open", mac).as_deref(), Some("open"));
        let shown = find(b"MA-L,A0B1C2,\x1b[31mred\xff", mac).expect("a name");
        assert!(!shown.contains('\x1b'), "{shown:?}");
        let long = [b"MA-L,A0B1C2,".as_slice(), &[b'a'; 100_000]].concat();
        assert_eq!(find(&long, mac).expect("a name").len(), MAX_NAME);
    }

    #[test]
    fn new_files_are_used_and_local_addresses_have_no_manufacturer() {
        let place = std::env::temp_dir().join(format!("pacod-gate-makers-{}", std::process::id()));
        std::fs::create_dir_all(&place).expect("a directory");
        let (mac, local) = ([0xfc, 0xff, 0xff, 0, 0, 1], [0xfe, 0xff, 0xff, 0, 0, 1]);
        let mut makers = Makers::default();
        assert_eq!(makers.find(&place, [mac].into_iter()).get(&mac), Some(&None));
        std::fs::write(place.join("oui.csv"), "MA-L,FCFFFF,Own,\nMA-L,FEFFFF,Wrong,\n").expect("a file");
        let found = makers.find(&place, [mac, local].into_iter());
        assert_eq!((found.get(&mac), found.get(&local)), (Some(&Some("Own".into())), None));
        std::fs::remove_dir_all(&place).expect("removed");
    }
}
