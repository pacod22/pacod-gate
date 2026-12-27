//! Space on a file system.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// All bytes of the file system with this path, and those that this user can still write.
pub fn space(path: &Path) -> io::Result<(u64, u64)> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut found = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` ends with a zero and lives during the call. `found` has the type that the function
    // fills.
    if unsafe { libc::statvfs(path.as_ptr(), found.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the function was successful, so it has filled the structure.
    let found = unsafe { found.assume_init() };
    #[allow(clippy::useless_conversion, reason = "macOS counts blocks with 32 bits")]
    let (all, free): (u64, u64) = (found.f_blocks.into(), found.f_bavail.into());
    Ok((all.saturating_mul(found.f_frsize), free.saturating_mul(found.f_frsize)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_system_has_a_size() {
        let (all, free) = space(&std::env::temp_dir()).expect("a file system");
        assert!(all > 1 << 20 && free <= all, "{free} of {all}");
        assert!(space(Path::new("/does/not/exist")).is_err());
        assert!(space(Path::new("a\0b")).is_err());
    }
}
