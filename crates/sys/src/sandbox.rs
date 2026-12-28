//! Takes rights away from the current process, for good: Landlock for files, seccomp for system
//! calls.
//!
//! Both apply to the calling thread and to everything that it starts afterwards. So a process must
//! call [`enter`] before it has a second thread.

use std::io;
use std::path::Path;

/// The system calls that a process may use. All others fail with "operation not permitted".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Calls {
    /// The DNS process: network and files, but no programs, no new Unix sockets and no memory that
    /// can be executed.
    Dns,
    /// The control process: also starts programs.
    Control,
    /// The DHCP process: like `Dns`, but uses only the sockets that it has opened before.
    Dhcp,
    /// The URL gateway: network and files. It cannot open Unix sockets, so it reaches the other processes only through what it has opened before.
    Gateway,
    /// Loads a file from the network: like `Dns`, but cannot wait for connections.
    Fetch,
    /// Reads and writes what is open already, and nothing else.
    Parse,
}

/// What a process may still do.
#[derive(Clone, Copy, Debug)]
pub struct Rights<'a> {
    /// Files and directories that it may read, with everything below. Missing ones are left out.
    pub read: &'a [&'a Path],
    /// Files and directories that it may also change.
    pub write: &'a [&'a Path],
    /// Programs that it may start.
    pub execute: &'a [&'a Path],
    /// The system calls.
    pub calls: Calls,
}

/// Gives up all other rights. Returns the protections that this system does not have, or has only in
/// part, in words for the administrator. An error means that the process is not protected as it
/// should be although the system could do it.
pub fn enter(rights: &Rights) -> io::Result<Vec<String>> {
    system::enter(rights)
}

#[cfg(not(target_os = "linux"))]
mod system {
    use super::Rights;

    pub(super) fn enter(_rights: &Rights) -> std::io::Result<Vec<String>> {
        Ok(vec!["protection of files (Landlock)".into(), "protection of system calls (seccomp)".into()])
    }
}

#[cfg(target_os = "linux")]
mod system {
    use std::collections::BTreeMap;
    use std::io;

    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError,
        RulesetStatus, Scope, path_beneath_rules,
    };
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };

    use super::{Calls, Rights};

    /// The first version in which files can move between directories, which `control` needs.
    const NEEDED: ABI = ABI::V2;
    /// The version with everything that is of use here: also cutting files off (3), and signals and
    /// abstract Unix sockets to processes outside (6).
    const WANTED: ABI = ABI::V6;

    pub(super) fn enter(rights: &Rights) -> io::Result<Vec<String>> {
        let mut missing = Vec::new();
        match files(rights).map_err(io::Error::other)? {
            RulesetStatus::FullyEnforced => {}
            RulesetStatus::PartiallyEnforced => {
                missing.push("part of the protection of files (the Landlock version of this kernel is old)".into());
            }
            RulesetStatus::NotEnforced => missing.push("protection of files (Landlock)".into()),
        }
        if !system_calls(rights.calls)? {
            missing.push("protection of system calls (seccomp)".into());
        }
        Ok(missing)
    }

    fn files(rights: &Rights) -> Result<RulesetStatus, RulesetError> {
        // What nobody here ever needs.
        let special = AccessFs::MakeBlock | AccessFs::MakeChar | AccessFs::IoctlDev;
        let read = AccessFs::from_read(WANTED) & !AccessFs::Execute;
        let write = AccessFs::from_all(WANTED) & !AccessFs::Execute & !special;
        // Less than the needed version would not work, so it counts as nothing.
        let needed = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(NEEDED));
        let Ok(rules) = needed else { return Ok(RulesetStatus::NotEnforced) };
        let status = rules
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(WANTED))?
            .scope(Scope::from_all(WANTED))?
            .create()?
            .add_rules(path_beneath_rules(rights.read, read))?
            .add_rules(path_beneath_rules(rights.write, write))?
            .add_rules(path_beneath_rules(rights.execute, read | AccessFs::Execute))?
            .restrict_self()?;
        Ok(status.ruleset)
    }

    /// Returns false if the system cannot do it.
    fn system_calls(calls: Calls) -> io::Result<bool> {
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        let mut allow = |numbers: &[i64]| rules.extend(numbers.iter().map(|number| (*number, Vec::new())));
        allow(BASIC);
        if calls != Calls::Parse {
            allow(FILES);
            allow(NETWORK);
        }
        if matches!(calls, Calls::Dns | Calls::Control | Calls::Dhcp | Calls::Gateway) {
            allow(LISTEN);
            allow(CHANGE);
        }
        if calls == Calls::Dhcp {
            // A new file with leases takes the place of the old one.
            allow(RENAME);
        }
        if calls == Calls::Control {
            allow(PROGRAMS);
        } else {
            // Memory is for data or for the program, never both.
            let data = || condition(2, SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64), 0);
            rules.insert(libc::SYS_mmap, vec![rule(data()?)?]);
            rules.insert(libc::SYS_mprotect, vec![rule(data()?)?]);
        }
        if !matches!(calls, Calls::Parse | Calls::Dhcp) {
            // The DNS process could otherwise reach the API of `control`.
            let mut families = vec![libc::AF_INET, libc::AF_INET6];
            if calls != Calls::Gateway {
                families.push(libc::AF_NETLINK);
            }
            if calls == Calls::Control {
                families.push(libc::AF_UNIX);
            }
            let family = |family| rule(condition(0, SeccompCmpOp::Eq, family as u64)?);
            rules.insert(libc::SYS_socket, families.into_iter().map(family).collect::<Result<_, _>>()?);
        }
        let refuse = SeccompAction::Errno(libc::EPERM as u32);
        let architecture = std::env::consts::ARCH.try_into().map_err(other)?;
        let filter = SeccompFilter::new(rules, refuse, SeccompAction::Allow, architecture).map_err(other)?;
        let program: BpfProgram = filter.try_into().map_err(other)?;
        match seccompiler::apply_filter(&program) {
            Ok(()) => Ok(true),
            // The kernel was built without it, or an emulator does not know it.
            Err(seccompiler::Error::Seccomp(error) | seccompiler::Error::Prctl(error))
                if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) =>
            {
                Ok(false)
            }
            Err(error) => Err(other(error)),
        }
    }

    fn condition(argument: u8, operator: SeccompCmpOp, value: u64) -> io::Result<SeccompCondition> {
        SeccompCondition::new(argument, SeccompCmpArgLen::Dword, operator, value).map_err(other)
    }

    fn rule(condition: SeccompCondition) -> io::Result<SeccompRule> {
        SeccompRule::new(vec![condition]).map_err(other)
    }

    fn other(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
        io::Error::other(error)
    }

    /// Memory, threads, time, and open files.
    const BASIC: &[i64] = &[
        libc::SYS_brk,
        libc::SYS_clock_getres,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_clone,
        libc::SYS_clone3,
        libc::SYS_close,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_fcntl,
        libc::SYS_fstat,
        libc::SYS_futex,
        libc::SYS_getpid,
        libc::SYS_getrandom,
        libc::SYS_gettid,
        libc::SYS_gettimeofday,
        libc::SYS_lseek,
        libc::SYS_madvise,
        libc::SYS_membarrier,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_mremap,
        libc::SYS_munmap,
        libc::SYS_nanosleep,
        libc::SYS_ppoll,
        libc::SYS_prctl,
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_restart_syscall,
        libc::SYS_rseq,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigtimedwait,
        libc::SYS_sched_getaffinity,
        libc::SYS_sched_yield,
        libc::SYS_set_robust_list,
        libc::SYS_set_tid_address,
        libc::SYS_sigaltstack,
        libc::SYS_tgkill,
        libc::SYS_tkill,
        libc::SYS_write,
        libc::SYS_writev,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_arch_prctl,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_poll,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_time,
    ];

    /// Opening and looking. Landlock decides which files.
    const FILES: &[i64] = &[
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_getcwd,
        libc::SYS_getdents64,
        libc::SYS_newfstatat,
        libc::SYS_openat,
        libc::SYS_pread64,
        libc::SYS_readlinkat,
        libc::SYS_statx,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_access,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_lstat,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_open,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_readlink,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_stat,
    ];

    /// Files that change.
    const CHANGE: &[i64] = &[
        libc::SYS_fdatasync,
        libc::SYS_fsync,
        libc::SYS_ftruncate,
        libc::SYS_mkdirat,
        libc::SYS_unlinkat,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_mkdir,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rmdir,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_unlink,
    ];

    const RENAME: &[i64] = &[
        libc::SYS_renameat,
        libc::SYS_renameat2,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rename,
    ];

    /// `socket` is allowed only with certain arguments.
    const NETWORK: &[i64] = &[
        libc::SYS_bind,
        libc::SYS_connect,
        libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl,
        libc::SYS_epoll_pwait,
        libc::SYS_eventfd2,
        libc::SYS_getpeername,
        libc::SYS_getsockname,
        libc::SYS_getsockopt,
        libc::SYS_ioctl,
        libc::SYS_recvfrom,
        libc::SYS_recvmmsg,
        libc::SYS_recvmsg,
        libc::SYS_sendmmsg,
        libc::SYS_sendmsg,
        libc::SYS_sendto,
        libc::SYS_setsockopt,
        libc::SYS_shutdown,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_epoll_wait,
    ];

    const LISTEN: &[i64] = &[libc::SYS_accept, libc::SYS_accept4, libc::SYS_listen];

    /// Starting programs and what `control` does with files, and what the programs need to protect
    /// themselves.
    const PROGRAMS: &[i64] = &[
        libc::SYS_chdir,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_execve,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_flock,
        libc::SYS_getegid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getuid,
        libc::SYS_kill,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_restrict_self,
        libc::SYS_pidfd_open,
        libc::SYS_pidfd_send_signal,
        libc::SYS_pipe2,
        libc::SYS_prlimit64,
        libc::SYS_renameat,
        libc::SYS_renameat2,
        libc::SYS_seccomp,
        libc::SYS_socketpair,
        // How much space is left on the disk.
        libc::SYS_statfs,
        libc::SYS_symlinkat,
        // The lists of a version are further names of the same files. Landlock limits where.
        libc::SYS_linkat,
        libc::SYS_umask,
        libc::SYS_wait4,
        libc::SYS_waitid,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_chmod,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_dup2,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_fork,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_pipe,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_rename,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_symlink,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_vfork,
    ];
}
