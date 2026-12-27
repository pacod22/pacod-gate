//! The request to end.

use std::io;

/// Waits for the request to end a process.
#[derive(Debug)]
pub struct End(());

impl End {
    /// From now on, SIGTERM and SIGINT do not end the process at once. Must be called before the
    /// process has a second thread, because threads take this over from the one that starts them.
    pub fn prepare() -> io::Result<End> {
        let set = signals();
        // SAFETY: `set` is initialised and lives during the call; the old set is not asked for.
        let error = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut()) };
        if error == 0 { Ok(End(())) } else { Err(io::Error::from_raw_os_error(error)) }
    }

    /// Returns when somebody asks the process to end.
    pub fn wait(&self) {
        let set = signals();
        let mut signal = 0;
        // SAFETY: Both pointers are valid during the call. The signals are blocked, as `sigwait`
        // needs it, because only `prepare` creates this type.
        while unsafe { libc::sigwait(&raw const set, &raw mut signal) } != 0 {}
    }
}

fn signals() -> libc::sigset_t {
    let mut set = std::mem::MaybeUninit::uninit();
    // SAFETY: `sigemptyset` initialises the set completely before anything reads it, and both
    // signals exist, so no call can fail.
    unsafe {
        libc::sigemptyset(set.as_mut_ptr());
        libc::sigaddset(set.as_mut_ptr(), libc::SIGTERM);
        libc::sigaddset(set.as_mut_ptr(), libc::SIGINT);
        set.assume_init()
    }
}
