//! What confines a scan worker. Stage 1 runs first thing: no privilege, no
//! filesystem. Stage 2 runs once the rules are compiled: a syscall allowlist
//! under which the worker can read the descriptors it is handed and answer,
//! and nothing else.
//!
//! Read in the crate sources (not recalled):
//! - `landlock-0.4.8`: `Ruleset::default().handle_access(..)?.create()?
//!   .restrict_self()?` (`ruleset.rs:397`, `:506`, `:1329`); in the default
//!   best-effort mode the rights the running kernel does not know are left
//!   out, and `RestrictionStatus { ruleset, landlock, .. }` (`:100`) says
//!   what was enforced and which ABI the kernel has (`compat.rs:172`).
//!   `restrict_self` also sets `PR_SET_NO_NEW_PRIVS`.
//! - `seccompiler-0.5.0`: `SeccompFilter::new(rules, mismatch, match, arch)`
//!   (`backend/filter.rs:85`), an empty rule vector allowing the syscall
//!   whatever its arguments; `apply_filter_all_threads` (`lib.rs:324`) uses
//!   `SECCOMP_FILTER_FLAG_TSYNC`.

use std::collections::BTreeMap;
use std::io;

use landlock::{ABI, Access, AccessFs, LandlockStatus, Ruleset, RulesetAttr, RulesetStatus};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule,
};

pub struct Stage1 {
    /// The kernel's landlock ABI, `None` when landlock is not available.
    pub landlock_abi: Option<i32>,
    /// The uid the worker runs as from here on.
    pub uid: u32,
}

/// Open files the worker may hold: the socket, stdio and one batch of rule
/// files or one file to scan.
const NOFILE: libc::rlim_t = 64;

fn check(r: libc::c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Takes every capability but those in `keep` out of the bounding set.
fn drop_bounding(keep: &[libc::c_int]) -> io::Result<()> {
    for cap in (0..64).filter(|cap| !keep.contains(cap)) {
        // SAFETY: a plain syscall on this process.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } != 0 {
            let e = io::Error::last_os_error();
            // Past the last capability this kernel has.
            if e.raw_os_error() == Some(libc::EINVAL) {
                break;
            }
            return Err(e);
        }
    }
    Ok(())
}

/// `_LINUX_CAPABILITY_VERSION_3`, this thread.
const CAP_HEADER: [u32; 2] = [0x2008_0522, 0];

/// `caps`: effective, permitted, inheritable, and the high halves of these.
fn set_caps(caps: &[u32; 6]) -> io::Result<()> {
    // SAFETY: the header and the six words are what version 3 takes.
    let r = unsafe { libc::syscall(libc::SYS_capset, CAP_HEADER.as_ptr(), caps.as_ptr()) };
    check(r as libc::c_int)
}

/// No new privileges, no core dumps and few open files.
fn limits() -> io::Result<()> {
    // SAFETY (both calls): plain syscalls; `lim` is a live rlimit.
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    for (what, max) in [(libc::RLIMIT_CORE, 0), (libc::RLIMIT_NOFILE, NOFILE)] {
        let lim = libc::rlimit {
            rlim_cur: max,
            rlim_max: max,
        };
        check(unsafe { libc::setrlimit(what, &lim) })?;
    }
    Ok(())
}

/// What confines a helper ([`crate::helper`]): of the capabilities it was
/// started with it keeps those in `keep`, and gets no other. It stays root when
/// started as root, so that no other user can end it.
pub fn keep_only(keep: &[libc::c_int]) -> io::Result<()> {
    // SAFETY: no arguments, no side effects.
    if unsafe { libc::geteuid() } == 0 {
        drop_bounding(keep)?;
        let mut caps = [0u32; 6];
        // SAFETY: the header and six writable words are what version 3 takes.
        let r = unsafe { libc::syscall(libc::SYS_capget, CAP_HEADER.as_ptr(), caps.as_mut_ptr()) };
        check(r as libc::c_int)?;
        let mask = keep.iter().fold(0u64, |m, cap| m | 1 << cap);
        let permitted = [caps[1] & mask as u32, caps[4] & (mask >> 32) as u32];
        set_caps(&[permitted[0], permitted[0], 0, permitted[1], permitted[1], 0])?;
    }
    limits()
}

/// Drops to `uid`/`gid` with no groups, no capability and an empty bounding
/// set (when started as root; otherwise those steps are skipped), then sets
/// no-new-privs, forbids core dumps, caps open files and denies every
/// filesystem right landlock knows. Landlock missing is not an error.
pub fn stage1(uid: u32, gid: u32) -> io::Result<Stage1> {
    // SAFETY (whole function): plain syscalls on this process with valid
    // arguments; the pointers passed are to live locals.
    if unsafe { libc::geteuid() } == 0 {
        if uid == 0 || gid == 0 {
            return Err(other("the scan worker does not run as root"));
        }
        check(unsafe { libc::setgroups(0, std::ptr::null()) })?;
        drop_bounding(&[])?;
        check(unsafe { libc::setresgid(gid, gid, gid) })?;
        check(unsafe { libc::setresuid(uid, uid, uid) })?;
        check(unsafe {
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        })?;
        // The uid change already cleared these; say it outright.
        set_caps(&[0; 6])?;
        if unsafe { libc::geteuid() } != uid || unsafe { libc::setuid(0) } == 0 {
            return Err(other("the scan worker could not give up root"));
        }
    }
    limits()?;
    Ok(Stage1 {
        landlock_abi: landlock()?,
        // SAFETY: no arguments, no side effects.
        uid: unsafe { libc::geteuid() },
    })
}

/// A ruleset that handles every filesystem right and grants none.
fn landlock() -> io::Result<Option<i32>> {
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V10))
        .map_err(other)?
        .create()
        .map_err(other)?
        .restrict_self()
        .map_err(other)?;
    Ok(match status.landlock {
        LandlockStatus::Available {
            effective_abi,
            kernel_abi,
        } if status.ruleset != RulesetStatus::NotEnforced => {
            Some(kernel_abi.unwrap_or(effective_abi as i32))
        }
        _ => None,
    })
}

/// Syscalls a worker makes after its rules are compiled, with no condition
/// on their arguments: what reading a descriptor, answering on the socket,
/// the allocator, the engine's timer thread and an exit need. None of them
/// opens a path, makes a socket, starts a process or signals another one.
/// Checked by running `tests/av_worker.rs` with the filter set to trap and
/// report instead of kill: nothing outside this list and the conditional
/// entries in [`stage2`] was called.
const ALLOWED: &[libc::c_long] = &[
    // the socket and the file handed over it
    libc::SYS_recvmsg,
    libc::SYS_sendmsg,
    libc::SYS_pread64,
    libc::SYS_fstat,
    libc::SYS_newfstatat, // with AT_EMPTY_PATH on a descriptor; a path needs a right landlock denies
    libc::SYS_statx,
    libc::SYS_close,
    // memory, without PROT_EXEC (see `stage2`)
    libc::SYS_munmap,
    libc::SYS_madvise,
    libc::SYS_mremap,
    libc::SYS_brk,
    // threads that already exist, time, exit
    libc::SYS_futex,
    libc::SYS_sched_yield,
    libc::SYS_clock_gettime,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_gettid,
    libc::SYS_getpid,
    libc::SYS_getrandom,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_restart_syscall,
    // The engine's timer thread is created before the filter but may still
    // be starting when it lands: these are what a starting thread calls.
    libc::SYS_sched_getaffinity,
    libc::SYS_set_robust_list,
    libc::SYS_rseq,
    libc::SYS_exit,
    libc::SYS_exit_group,
];

/// Installs the allowlist on every thread; anything else kills the process.
/// `mmap` and `mprotect` are allowed without `PROT_EXEC` only, `write` to
/// stderr only, and `fcntl` for `F_GETFD` only (a debug build's standard
/// library checks a descriptor is open before closing it).
pub fn stage2() -> io::Result<()> {
    let cond = |arg, op, value| {
        SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value)
            .and_then(|c| SeccompRule::new(vec![c]))
            .map_err(other)
    };
    let no_exec = || cond(2, SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64), 0);
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
        ALLOWED.iter().map(|nr| (*nr, Vec::new())).collect();
    rules.insert(libc::SYS_mmap, vec![no_exec()?]);
    rules.insert(libc::SYS_mprotect, vec![no_exec()?]);
    rules.insert(libc::SYS_write, vec![cond(0, SeccompCmpOp::Eq, 2)?]);
    rules.insert(
        libc::SYS_fcntl,
        vec![cond(1, SeccompCmpOp::Eq, libc::F_GETFD as u64)?],
    );
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into().map_err(other)?,
    )
    .map_err(other)?;
    let program: BpfProgram = filter.try_into().map_err(other)?;
    seccompiler::apply_filter_all_threads(&program).map_err(other)
}
