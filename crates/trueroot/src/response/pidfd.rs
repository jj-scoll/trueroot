//! Pidfds whose identity was checked (W5 plan Decision 16).
//!
//! A member's pidfd comes from [`open_checked`] and from nowhere else: the
//! `TASK_LINEAGE` value read through the pidfd must name the target
//! session before anything is done to the process.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use trueroot_common::{SessionRef, TaskLineage};

use super::{MemberRec, SignalResult, Signaller};
use crate::entity::read_stat;
use crate::task_storage::TaskStorageMap;

/// What [`open_checked`] found.
#[derive(Debug)]
pub enum Checked {
    /// The process is in the target session; the pidfd names it.
    Member(OwnedFd),
    /// No such process.
    Gone,
    /// The number names a process outside the target session (or one
    /// started at another time).
    Reused,
    /// The lineage could not be read: never acted on.
    Failed(String),
}

/// `pidfd_open(2)`.
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; on success it returns a new fd we own.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Opens a pidfd for `tgid` and checks it is a member of `target`:
/// `lineage(fd)` must return a value whose `agent_session` is `target`
/// and, when `start_ns != 0`, the process must have started at `start_ns`
/// (to clock-tick precision, the most `/proc` gives).
pub fn open_checked(
    tgid: u32,
    start_ns: u64,
    target: SessionRef,
    lineage: &dyn Fn(RawFd) -> io::Result<Option<TaskLineage>>,
) -> Checked {
    let fd = match pidfd_open(tgid) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return Checked::Gone,
        Err(e) => return Checked::Failed(format!("pidfd_open({tgid}): {e}")),
    };
    match lineage(fd.as_raw_fd()) {
        Ok(Some(l)) if l.agent_session == target => {}
        // A process that died after the pidfd was opened has no lineage
        // left. It is the one that was listed, not a reused number.
        Ok(None) if exited(&fd) => return Checked::Gone,
        Ok(_) => return Checked::Reused,
        Err(e) => return Checked::Failed(format!("lineage of {tgid}: {e}")),
    }
    if start_ns != 0 {
        // Read after the pidfd is held: if the number was reused since,
        // the start time is the new process's and does not match.
        let stat = read_stat(tgid);
        match stat.as_deref().map(crate::entity::stat_start_ticks) {
            Ok(Some(t)) if t == start_ns / crate::seed::ns_per_tick() => {}
            Ok(Some(_)) => return Checked::Reused,
            // No start time was read. That alone does not say the process
            // is gone: the pidfd does.
            _ if exited(&fd) => return Checked::Gone,
            Ok(None) => return Checked::Failed(format!("/proc/{tgid}/stat has no start time")),
            Err(e) => return Checked::Failed(format!("/proc/{tgid}/stat: {e}")),
        }
    }
    Checked::Member(fd)
}

/// True when the process `fd` refers to has exited: a pidfd polls
/// readable from then on, reaped or not.
fn exited(fd: &OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd, no wait.
    let n = unsafe { libc::poll(&raw mut p, 1, 0) };
    n == 1 && p.revents & libc::POLLIN != 0
}

/// The lineage source a [`PidfdSignaller`] checks members with.
type LineageFn = Box<dyn Fn(RawFd) -> io::Result<Option<TaskLineage>> + Send>;

/// Signals members of one session, each through a pidfd from
/// [`open_checked`] opened for that call. It holds no pidfd between calls.
pub struct PidfdSignaller {
    target: SessionRef,
    lineage: LineageFn,
}

impl PidfdSignaller {
    pub fn new(target: SessionRef, task: TaskStorageMap) -> Self {
        Self::with_lineage(target, Box::new(move |fd| task.get(fd)))
    }

    pub fn with_lineage(target: SessionRef, lineage: LineageFn) -> Self {
        Self { target, lineage }
    }
}

impl Signaller for PidfdSignaller {
    fn signal(&mut self, m: &MemberRec, sig: i32) -> SignalResult {
        match open_checked(m.tgid, m.start_ns, self.target, &*self.lineage) {
            Checked::Member(fd) => match send_signal(&fd, sig) {
                Ok(()) => SignalResult::Sent,
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => SignalResult::Gone,
                Err(e) => SignalResult::Failed(format!("pidfd_send_signal({}): {e}", m.tgid)),
            },
            Checked::Gone => SignalResult::Gone,
            Checked::Reused => SignalResult::Reused,
            Checked::Failed(e) => SignalResult::Failed(e),
        }
    }

    /// `Z` or `X` straight from `/proc` (nothing is ever sent to a dead
    /// process, so it needs no identity). Otherwise the state is read with
    /// a checked pidfd held, and is `?` when it cannot be read or the
    /// identity is not proven: the member stays live, and [`Self::signal`]
    /// then says why.
    fn state(&mut self, m: &MemberRec) -> Option<char> {
        let st = proc_state(m.tgid)?;
        if matches!(st, 'Z' | 'X' | '?') {
            return Some(st);
        }
        match open_checked(m.tgid, m.start_ns, self.target, &*self.lineage) {
            Checked::Member(fd) => {
                let st = proc_state(m.tgid)?;
                // Still the process the pidfd names?
                match send_signal(&fd, 0) {
                    Err(e) if e.raw_os_error() == Some(libc::ESRCH) => None,
                    _ => Some(st),
                }
            }
            Checked::Gone => None,
            Checked::Reused | Checked::Failed(_) => Some('?'),
        }
    }
}

/// `pidfd_send_signal(2)`.
fn send_signal(fd: &OwnedFd, sig: i32) -> io::Result<()> {
    // SAFETY: plain syscall on a pidfd we own; no siginfo.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Field 3 of `/proc/<pid>/stat`; `None` when there is no such process, `?`
/// when there may be one and its state cannot be read.
fn proc_state(pid: u32) -> Option<char> {
    let stat = match read_stat(pid) {
        Ok(stat) => stat,
        // ESRCH: it was reaped between the open and the read.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => return None,
        Err(_) => return Some('?'),
    };
    let state = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().chars().next());
    Some(state.unwrap_or('?'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: SessionRef = SessionRef {
        root_tgid: 4200,
        _pad: 0,
        root_start_ns: 900,
    };

    fn in_session(s: SessionRef) -> TaskLineage {
        TaskLineage {
            tags: 1,
            orphan_of: 0,
            child_tags: 0,
            parent_tgid_at_fork: 1,
            agent_session: s,
            pkg_session: SessionRef {
                root_tgid: 0,
                _pad: 0,
                root_start_ns: 0,
            },
            web_session: SessionRef {
                root_tgid: 0,
                _pad: 0,
                root_start_ns: 0,
            },
        }
    }

    fn me() -> u32 {
        std::process::id()
    }

    /// This process's start time, to clock-tick precision.
    fn my_start_ns() -> u64 {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        crate::entity::stat_start_ticks(&stat).unwrap() * crate::seed::ns_per_tick()
    }

    #[test]
    fn lineage_of_the_target_session_is_a_member() {
        let got = open_checked(me(), 0, T, &|_| Ok(Some(in_session(T))));
        assert!(matches!(got, Checked::Member(_)), "{got:?}");
        let got = open_checked(me(), my_start_ns(), T, &|_| Ok(Some(in_session(T))));
        assert!(matches!(got, Checked::Member(_)), "{got:?}");
    }

    #[test]
    fn lineage_of_another_session_is_reused() {
        let other = SessionRef {
            root_tgid: 4201,
            ..T
        };
        let got = open_checked(me(), 0, T, &|_| Ok(Some(in_session(other))));
        assert!(matches!(got, Checked::Reused), "{got:?}");
    }

    #[test]
    fn another_start_time_is_reused() {
        let got = open_checked(me(), my_start_ns() + 10_000_000_000, T, &|_| {
            Ok(Some(in_session(T)))
        });
        assert!(matches!(got, Checked::Reused), "{got:?}");
    }

    #[test]
    fn no_lineage_is_reused() {
        let got = open_checked(me(), 0, T, &|_| Ok(None));
        assert!(matches!(got, Checked::Reused), "{got:?}");
    }

    /// A member that dies between the pidfd and the lineage read (the fork
    /// deny kills members on its own) has no lineage left: gone, not a
    /// reused number.
    #[test]
    fn no_lineage_of_a_process_that_died_is_gone() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let pid = child.id();
        let child = std::cell::RefCell::new(&mut child);
        let got = open_checked(pid, 0, T, &|_| {
            let mut c = child.borrow_mut();
            c.kill().unwrap();
            c.wait().unwrap();
            Ok(None)
        });
        assert!(matches!(got, Checked::Gone), "{got:?}");
    }

    #[test]
    fn unreadable_lineage_is_failed_not_member() {
        let got = open_checked(me(), 0, T, &|_| Err(io::Error::other("EPERM")));
        assert!(
            matches!(&got, Checked::Failed(e) if e.contains("EPERM")),
            "{got:?}"
        );
    }

    #[test]
    fn exited_child_is_gone() {
        // Reaped by `wait()`, so the number names nothing (barring reuse
        // within microseconds). Nothing is signalled.
        let child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        let mut child = child;
        assert!(child.wait().unwrap().success());
        let got = open_checked(pid, 0, T, &|_| Ok(Some(in_session(T))));
        assert!(matches!(got, Checked::Gone), "{got:?}");
    }

    // ---- PidfdSignaller. Only `sleep` children this test spawned are
    // signalled, through a pidfd opened while they are unreaped (so the
    // number cannot name anyone else).

    fn sleeper() -> std::process::Child {
        std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawning sleep")
    }

    fn member(c: &std::process::Child) -> MemberRec {
        MemberRec {
            tgid: c.id(),
            start_ns: 0,
            threads: 1,
        }
    }

    /// Kills our own unreaped child through a pidfd, and reaps it.
    fn cleanup(mut c: std::process::Child) {
        if c.try_wait().unwrap().is_none() {
            let fd = pidfd_open(c.id()).unwrap();
            // SAFETY: plain syscall on a pidfd we own.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    0,
                    0,
                )
            };
        }
        c.wait().unwrap();
    }

    fn sig_for(session: SessionRef) -> PidfdSignaller {
        PidfdSignaller::with_lineage(T, Box::new(move |_| Ok(Some(in_session(session)))))
    }

    #[test]
    fn signaller_kills_a_checked_member() {
        let mut c = sleeper();
        let m = member(&c);
        let mut s = sig_for(T);
        // Any live state: a child still in exec can be `D` on a busy host.
        let st = s.state(&m);
        assert!(st.is_some_and(|c| !matches!(c, '?' | 'Z' | 'X')), "{st:?}");
        assert_eq!(s.signal(&m, libc::SIGKILL), SignalResult::Sent);
        let status = c.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        // Reaped: gone.
        assert_eq!(s.state(&m), None);
        assert_eq!(s.signal(&m, libc::SIGKILL), SignalResult::Gone);
    }

    #[test]
    fn signaller_never_signals_a_process_of_another_session() {
        let mut c = sleeper();
        let m = member(&c);
        let mut s = sig_for(SessionRef { root_tgid: 77, ..T });
        assert_eq!(s.signal(&m, libc::SIGKILL), SignalResult::Reused);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(c.try_wait().unwrap().is_none(), "the process was signalled");
        cleanup(c);
    }

    #[test]
    fn signaller_reports_a_zombie_without_checking_it() {
        let mut c = sleeper();
        let m = member(&c);
        // The lineage reader must not be consulted for a zombie.
        let mut s = PidfdSignaller::with_lineage(T, Box::new(|_| Err(io::Error::other("EIO"))));
        let fd = pidfd_open(c.id()).unwrap();
        // SAFETY: plain syscall on a pidfd of our own unreaped child.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                0,
                0,
            )
        };
        // Unreaped, it becomes a zombie.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while s.state(&m) != Some('Z') {
            assert!(
                std::time::Instant::now() < deadline,
                "no zombie: {:?}",
                s.state(&m)
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        c.wait().unwrap();
    }
}
