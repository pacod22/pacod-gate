//! Files as read-only memory.

use std::fs::File;
use std::io;
use std::ops::Deref;

use memmap2::Mmap;

/// The content of a file. Its pages belong to the file cache, not to this process.
#[derive(Debug)]
pub struct Map(Mmap);

impl Map {
    /// Maps a file that nobody changes any more.
    ///
    /// The control process writes a policy under a new name, never opens it for writing again and only
    /// ever removes it as a whole. The other processes may not write to its directory. If the file is
    /// changed all the same, its reader can see other values at any time, or is ended by the system
    /// when the file becomes shorter. So a reader must check every position when it uses it.
    pub fn open(file: &File) -> io::Result<Map> {
        // SAFETY: only read, and the file is not changed while it is mapped, as described above. All
        // bit patterns are valid for bytes.
        unsafe { Mmap::map(file) }.map(Map)
    }
}

impl Deref for Map {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}
