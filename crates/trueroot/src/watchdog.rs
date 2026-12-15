//! The out-of-process watchdog layer: `trueroot watchdog --once`, run from a
//! systemd timer, unpins trueroot's links once the daemon is confirmed dead.
//!
//! Pinned links keep every program attached across `kill -9` (K1), so
//! without this layer a crashed daemon would leave its hooks attached
//! indefinitely. The in-kernel layer (`enforcing()` checks the heartbeat)
//! already stops enforcement after `heartbeat_timeout_s`; this layer then
//! removes the hooks entirely. Both fail open.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::Duration;

use aya::maps::{Array, Map, MapData};
use trueroot_common::maps;

use crate::clock::boottime_ns;
use crate::config::Config;
use crate::loader::{PinLayout, remove_dir_if_exists};
use crate::secure;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    Nothing,
    Unpin,
}

/// Unpin only when the heartbeat is older than `timeout`, the daemon is not
/// alive, and a second heartbeat read (taken after the liveness check) is
/// still stale, so a daemon that started in between is never unpinned.
pub fn decide(
    heartbeat_age: Duration,
    timeout: Duration,
    daemon_alive: bool,
    second_read_stale: bool,
) -> WatchdogAction {
    if heartbeat_age > timeout && !daemon_alive && second_read_stale {
        WatchdogAction::Unpin
    } else {
        WatchdogAction::Nothing
    }
}

/// One watchdog pass over the default [`PinLayout`].
///
/// Holds `run_dir/lock` while it decides and unpins, so a daemon cannot
/// start (and adopt links) in the middle; if the lock is held, the daemon
/// is alive and nothing happens. Liveness is `pidfd_open` on the pid in
/// `run_dir/trueroot.pid`, whose recorded starttime must match the process
/// (see [`daemon_alive`]).
///
/// On unpin it removes every link directory and logs at ERR
/// `trueroot watchdog: daemon dead for {N}s; links unpinned; host UNPROTECTED (fail open)`.
pub fn run_once(cfg: &Config) -> io::Result<WatchdogAction> {
    let pins = PinLayout::default();
    if !pins.link_dirs().iter().any(|d| d.exists()) {
        log::info!("trueroot watchdog: no pinned links");
        return Ok(WatchdogAction::Nothing);
    }

    secure::ensure_dir(&cfg.run_dir, secure::ROOT_UID)?;
    let lock = secure::open_lock(&cfg.lock_path(), secure::ROOT_UID)?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            log::info!(
                "trueroot watchdog: daemon holds {}",
                cfg.lock_path().display()
            );
            return Ok(WatchdogAction::Nothing);
        }
        Err(fs::TryLockError::Error(e)) => return Err(e),
    }

    let timeout = Duration::from_secs(cfg.heartbeat_timeout_s);
    let age = heartbeat_age(&pins)?;
    let alive = daemon_alive(&cfg.pid_path());
    let second_read_stale = heartbeat_age(&pins)? > timeout;
    let action = decide(age, timeout, alive, second_read_stale);
    log::info!(
        "trueroot watchdog: heartbeat age {}s, timeout {}s, daemon alive {alive}: {action:?}",
        age.as_secs(),
        timeout.as_secs()
    );
    if action == WatchdogAction::Unpin {
        for dir in pins.link_dirs() {
            remove_dir_if_exists(&dir)?;
        }
        log::error!(
            "trueroot watchdog: daemon dead for {}s; links unpinned; host UNPROTECTED (fail open)",
            age.as_secs()
        );
    }
    Ok(action)
}

/// Age of `HEARTBEAT[0]`. A missing or unreadable map, or a beat of 0,
/// reads as "never beat" (age = time since boot).
fn heartbeat_age(pins: &PinLayout) -> io::Result<Duration> {
    let beat = read_heartbeat(&pins.maps().join(maps::HEARTBEAT)).unwrap_or_else(|e| {
        log::warn!("trueroot watchdog: reading {}: {e}", maps::HEARTBEAT);
        0
    });
    Ok(Duration::from_nanos(boottime_ns()?.saturating_sub(beat)))
}

fn read_heartbeat(pin: &Path) -> Result<u64, Box<dyn std::error::Error>> {
    let data = MapData::from_pin(pin)?;
    let arr: Array<MapData, u64> = Array::try_from(Map::Array(data))?;
    Ok(arr.get(&0, 0)?)
}

/// The pid file's contents for process `pid`: `"<pid> <starttime>\n"`,
/// where starttime is field 22 of `/proc/<pid>/stat` (clock ticks since
/// boot). Together they name one process even after the pid is recycled.
pub fn pid_record(pid: u32) -> io::Result<String> {
    let start = proc_starttime(pid)?;
    Ok(format!("{pid} {start}\n"))
}

/// Field 22 (`starttime`) of `/proc/<pid>/stat`. The fields are counted
/// after the last `)`, since `comm` may contain spaces and parentheses.
fn proc_starttime(pid: u32) -> io::Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_starttime(&stat).ok_or_else(|| io::Error::other(format!("unparsable /proc/{pid}/stat")))
}

fn parse_starttime(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        .and_then(|f| f.parse().ok())
}

/// True when the pid file names a live process that is the one that wrote
/// it. A `pidfd_open` pidfd pins the process identity: `/proc/<pid>/stat`
/// is read while holding it, and if the pidfd then reports the process
/// still running, the starttime read belongs to that process; it must
/// match the recorded one. A pid file without a starttime, or errors other
/// than "no such process", count as alive, which only defers the unpin.
pub(crate) fn daemon_alive(pid_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(pid_path) else {
        return false;
    };
    let mut fields = raw.split_whitespace();
    let Some(pid) = fields
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .filter(|&p| p > 0 && i32::try_from(p).is_ok())
    else {
        return false;
    };
    let recorded: Option<u64> = fields.next().and_then(|s| s.parse().ok());

    // SAFETY: pidfd_open(2) takes a pid and flags and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
    }
    // SAFETY: `fd` is a fresh pidfd that nothing else owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let start = proc_starttime(pid);
    let mut pfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd, zero timeout. A pidfd polls readable once
    // the process has exited.
    let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
    if ready == 1 && pfd.revents & libc::POLLIN != 0 {
        return false;
    }
    match (recorded, start) {
        (Some(want), Ok(got)) => want == got,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid_file(contents: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("trueroot.pid");
        fs::write(&p, contents).unwrap();
        (d, p)
    }

    #[test]
    fn missing_garbage_or_zero_pid_is_dead() {
        let d = tempfile::tempdir().unwrap();
        assert!(!daemon_alive(&d.path().join("absent")));
        for c in ["", "garbage\n", "0 123\n", "-5 1\n", "4294967295 1\n"] {
            let (_d, p) = pid_file(c);
            assert!(!daemon_alive(&p), "{c:?}");
        }
    }

    #[test]
    fn own_pid_alive_only_with_matching_starttime() {
        let me = std::process::id();
        let (_d, p) = pid_file(&pid_record(me).unwrap());
        assert!(daemon_alive(&p), "own record");

        let start = proc_starttime(me).unwrap();
        let (_d, p) = pid_file(&format!("{me} {}\n", start + 1));
        assert!(!daemon_alive(&p), "recycled pid (starttime mismatch)");

        let (_d, p) = pid_file(&format!("{me}\n"));
        assert!(daemon_alive(&p), "no starttime recorded: assume alive");
    }

    #[test]
    fn exited_pid_is_dead() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let (_d, p) = pid_file(&format!("{pid} 1\n"));
        assert!(!daemon_alive(&p));
    }

    #[test]
    fn starttime_parsing_survives_odd_comm() {
        // comm with spaces and a ')' must not shift the fields.
        let stat = "42 (a b) c) S 1 42 42 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 0 0";
        assert_eq!(parse_starttime(stat), Some(98765));
        assert_eq!(parse_starttime("42 (x"), None);
    }
}
