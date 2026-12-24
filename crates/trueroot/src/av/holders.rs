//! W2 Task 15: processes that hold a matched file (run it as their `exe`
//! or map it executable), and their kill through a pidfd.
//!
//! A candidate is re-checked after its pidfd is held: the pidfd pins the
//! process (its pid cannot be reused while the fd is open), so the
//! re-check reads the same process the signal reaches, and a pid reused
//! before the open is a process that no longer holds the file.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use trueroot_common::InodeKey;
use trueroot_common::fsid::{Mounts, encode_kernel_dev, read_lossy};

/// The `(kernel s_dev, ino, exec)` of each file-backed line of a
/// `/proc/<pid>/maps` text. Anonymous lines (inode 0) and malformed lines
/// are left out. The device `maps` prints is the superblock's `s_dev`, so
/// it is encoded directly, with no `stat`.
pub fn parse_maps(text: &str) -> Vec<(u64, u64, bool)> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_ascii_whitespace();
            let _range = f.next()?;
            let perms = f.next()?;
            let _offset = f.next()?;
            let (maj, min) = f.next()?.split_once(':')?;
            let ino = f.next()?.parse::<u64>().ok()?;
            if ino == 0 {
                return None;
            }
            let dev = encode_kernel_dev(
                u32::from_str_radix(maj, 16).ok()?,
                u32::from_str_radix(min, 16).ok()?,
            );
            Some((dev, ino, perms.as_bytes().get(2) == Some(&b'x')))
        })
        .collect()
}

/// The numeric entries of `proc_root`.
fn pids(proc_root: &Path) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    rd.flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .collect()
}

/// The key of `pid`'s `exe`; `None` for a kernel thread (no link), a
/// process that is gone, or one whose mount is not in our table.
fn exe_key(proc_root: &Path, pid: u32, mounts: &Mounts) -> Option<InodeKey> {
    mounts
        .inode_key_for(&proc_root.join(pid.to_string()).join("exe"))
        .ok()
}

fn holds(proc_root: &Path, pid: u32, key: InodeKey, mounts: &Mounts) -> bool {
    let Some(exe) = exe_key(proc_root, pid, mounts) else {
        return false;
    };
    if exe == key {
        return true;
    }
    read_lossy(proc_root.join(pid.to_string()).join("maps")).is_ok_and(|m| {
        parse_maps(&m)
            .into_iter()
            .any(|(dev, ino, exec)| exec && dev == key.dev && ino == key.ino)
    })
}

/// Every tgid under `proc_root` whose `exe` or an executable mapping is
/// `key`. Skips pid 1, kernel threads (no `exe` link) and `never`. An
/// unreadable mount table finds none.
pub fn holders(proc_root: &Path, key: InodeKey, never: &[u32]) -> Vec<u32> {
    let Ok(mounts) = Mounts::read() else {
        log::warn!("av: holder search: mount table unreadable");
        return Vec::new();
    };
    pids(proc_root)
        .into_iter()
        .filter(|&pid| pid != 1 && !never.contains(&pid))
        .filter(|&pid| holds(proc_root, pid, key, &mounts))
        .collect()
}

/// Whether `pid`'s `exe` or an executable mapping is `key`.
pub fn still_holds(proc_root: &Path, pid: u32, key: InodeKey) -> bool {
    Mounts::read().is_ok_and(|m| holds(proc_root, pid, key, &m))
}

/// What [`kill_holders`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KillOutcome {
    pub killed: Vec<u32>,
    pub remaining: Vec<u32>,
}

fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; on success it returns a new fd we own.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn pidfd_kill(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: plain syscall on a pidfd we own; no siginfo, no flags.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// For each candidate: `pidfd_open`, then [`still_holds`] under
/// `proc_root` (the re-check, with the process pinned), then `SIGKILL`
/// through the pidfd. Returns the killed pids. Pid 1 is never signalled.
pub fn kill_candidates(proc_root: &Path, candidates: &[u32], key: InodeKey) -> Vec<u32> {
    let Ok(mounts) = Mounts::read() else {
        log::warn!("av: holder kill: mount table unreadable");
        return Vec::new();
    };
    candidates
        .iter()
        .copied()
        .filter(|&pid| pid != 1)
        .filter(|&pid| {
            let Ok(fd) = pidfd_open(pid) else {
                return false; // gone
            };
            if !holds(proc_root, pid, key, &mounts) {
                return false;
            }
            match pidfd_kill(&fd) {
                Ok(()) => true,
                Err(e) => {
                    if e.raw_os_error() != Some(libc::ESRCH) {
                        log::warn!("av: kill of holder {pid} failed: {e}");
                    }
                    false
                }
            }
        })
        .collect()
}

/// Up to `passes` rounds of [`holders`] then [`kill_candidates`] on
/// `/proc`; stops at the first round that finds none. `remaining` is what
/// the last round still found holding.
pub fn kill_holders(key: InodeKey, never: &[u32], passes: u32) -> KillOutcome {
    let proc_root = Path::new("/proc");
    let mut out = KillOutcome::default();
    for _ in 0..passes {
        let found = holders(proc_root, key, never);
        if found.is_empty() {
            out.remaining.clear();
            return out;
        }
        let killed = kill_candidates(proc_root, &found, key);
        out.remaining = found.into_iter().filter(|p| !killed.contains(p)).collect();
        out.killed.extend(killed);
        // A SIGKILLed process keeps its mappings until it is torn down.
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    out.remaining = holders(proc_root, key, never)
        .into_iter()
        .filter(|p| !out.killed.contains(p))
        .chain(out.remaining.iter().copied())
        .collect();
    out.remaining.sort_unstable();
    out.remaining.dedup();
    out
}

/// Every tgid under `proc_root` whose `exe` is `own_exe` (the trueroot
/// binary: the daemon, its workers, a running CLI), plus `extra`.
pub fn never_list_in(proc_root: &Path, own_exe: InodeKey, extra: &[u32]) -> Vec<u32> {
    let mut v: Vec<u32> = match Mounts::read() {
        Ok(m) => pids(proc_root)
            .into_iter()
            .filter(|&pid| exe_key(proc_root, pid, &m) == Some(own_exe))
            .collect(),
        Err(_) => Vec::new(),
    };
    v.extend_from_slice(extra);
    v.sort_unstable();
    v.dedup();
    v
}

/// [`never_list_in`] on `/proc`.
pub fn never_list(own_exe: InodeKey, extra: &[u32]) -> Vec<u32> {
    never_list_in(Path::new("/proc"), own_exe, extra)
}
