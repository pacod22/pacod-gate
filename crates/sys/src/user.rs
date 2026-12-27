//! The user of this process.

/// The number of the user whose rights the process has. 0 is the administrator.
pub fn effective() -> u32 {
    // SAFETY: The call has no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Files that this process creates can be read by its group and by nobody else, whatever the caller
/// has set. Otherwise the two processes might not be able to read each other's files.
pub fn share_with_group() {
    // SAFETY: The call only replaces a number of this process and cannot fail.
    unsafe { libc::umask(0o027) };
}
