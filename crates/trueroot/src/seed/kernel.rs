//! The running system behind [`World`]: procfs, and the lineage and fork
//! maps.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use aya::maps::MapError;
use trueroot_common::fsid::{Mounts, ReadLimit};
use trueroot_common::{SessionRef, TaskLineage};

use super::args::{ArgReader, Args};
use super::start::{ALL_TABLES, NoStart, StartMaps, Starts, exe_key, give_starts, store_start};
use super::tree::{Fork, Id, Listing, Put, Read, World};
use super::{MirrorFix, ProcInfo, SeedMaps, mirror_fixes, pidfd_open, unified_cgroup};
use crate::procfs::Procfs;
use crate::task_storage::{BPF_ANY, BPF_NOEXIST};

/// `linux/sched.h`.
const PF_EXITING: u32 = 0x4;
const PF_KTHREAD: u32 = 0x0020_0000;

/// What seeding takes from `/proc/<pid>/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Stat {
    pub ppid: u32,
    pub start_ticks: u64,
    pub kernel: bool,
    /// The whole process is exiting or a zombie: it forks no more. A first
    /// thread that ended before the others is not that.
    pub dead: bool,
}

/// `None` when `text` is not the stat of `pid`.
pub(super) fn parse_stat(pid: u32, text: &[u8]) -> Option<Stat> {
    let text = String::from_utf8_lossy(text);
    let (head, rest) = text.rsplit_once(')')?;
    if head.split_once(' ')?.0.parse() != Ok(pid) {
        return None;
    }
    // From field 3, the state.
    let f: Vec<&str> = rest.split_ascii_whitespace().collect();
    let flags: u32 = f.get(6)?.parse().ok()?;
    let threads: i64 = f.get(17)?.parse().ok()?;
    let ended = flags & PF_EXITING != 0 || matches!(*f.first()?, "Z" | "X" | "x");
    Some(Stat {
        ppid: f.get(1)?.parse().ok()?,
        start_ticks: f.get(19)?.parse().ok()?,
        kernel: flags & PF_KTHREAD != 0,
        dead: ended && threads <= 1,
    })
}

/// Whether `e`, from `/proc/<pid>` or `pidfd_open`, says that no process has
/// the pid. A thread can have it: that is `EINVAL`, or `ENOENT` on newer
/// kernels. Any other error says nothing about the process.
fn no_process(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ESRCH | libc::ENOENT | libc::EINVAL)
    )
}

/// `None` when there is no such process.
pub(super) fn stat(proc: &Procfs, pid: u32) -> io::Result<Option<Stat>> {
    match proc.read(pid, "stat") {
        Ok(text) => match parse_stat(pid, &text) {
            None => Err(io::Error::new(io::ErrorKind::InvalidData, "not its stat")),
            s => Ok(s),
        },
        Err(e) if no_process(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The process `id` is, if it still runs.
pub(super) fn live(proc: &Procfs, id: Id) -> io::Result<Option<Stat>> {
    Ok(stat(proc, id.tgid)?.filter(|s| s.start_ticks == id.start_ticks && !s.dead))
}

pub(super) fn list(proc: &Procfs, beat: &dyn Fn()) -> io::Result<Listing> {
    let mut out = Listing::default();
    for pid in proc.pids()? {
        beat();
        // Twice: a process that ends, or whose pid changes hands, fails to
        // read once.
        let stat = || stat(proc, pid).ok().flatten();
        match stat().or_else(stat) {
            Some(s) if s.dead => {}
            Some(s) => {
                let start_ticks = s.start_ticks;
                let id = Id {
                    tgid: pid,
                    start_ticks,
                };
                out.procs.push((id, s.ppid));
            }
            None => match pidfd_open(pid) {
                Err(e) if no_process(&e) => {}
                _ => out.unreadable.push(pid),
            },
        }
    }
    Ok(out)
}

/// How often a process is read before it counts as one that execs all the
/// time.
const READS: u32 = 5;

/// What `id` is and runs. `unread` when that could not be told,
/// or something else a match needs: it is read again later, and counted if
/// that finds nothing either.
fn read(proc: &Procfs, mounts: &Mounts, id: Id, args: &mut GetArgs) -> Read {
    let mut read = read_once(proc, mounts, id, args);
    for _ in 1..READS {
        if !matches!(read, (_, true)) {
            break;
        }
        read = read_once(proc, mounts, id, args);
    }
    read.0
}

/// The arguments of a process, given its open `cmdline`.
type GetArgs<'a> = dyn FnMut(Id, &File) -> Args + 'a;

/// Also whether it exec'd meanwhile: then what was read is of two programs.
fn read_once(proc: &Procfs, mounts: &Mounts, id: Id, args: &mut GetArgs) -> (Read, bool) {
    let pid = id.tgid;
    let read_ns = crate::clock::boottime_ns().unwrap_or(0);
    // It may still run, and is counted then.
    let unknown = || {
        let info = ProcInfo {
            tgid: pid,
            start_ticks: id.start_ticks,
            unread: true,
            ..ProcInfo::default()
        };
        (Read::Proc(info), false)
    };
    match live(proc, id) {
        Err(_) => return unknown(),
        Ok(None) => return (Read::Gone, false),
        Ok(Some(s)) if s.kernel => return (Read::Kernel, false),
        Ok(Some(_)) => {}
    }
    let dir = proc.running(pid);
    let file = |name: &str| format!("{dir}{name}");
    // Empty when it cannot be read, which is counted.
    let first = proc.exe_path(pid, &file("exe")).unwrap_or_default();
    let image_ns = crate::clock::boottime_ns().unwrap_or(0);
    let path = first.strip_suffix(b" (deleted)").unwrap_or(&first).to_vec();
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
    let exe = proc.exe_key(pid, &file("exe"), mounts).ok();
    // Opening it does not wait for anybody.
    let argv = proc
        .open(pid, &file("cmdline"))
        .map_or(Args::Unreadable, |cmdline| args(id, &cmdline));
    let cgroup = proc.read(pid, &file("cgroup"));
    // Without either a match can be missed.
    let whole = matches!(argv, Args::Read(_)) && cgroup.is_ok();
    let cgroup = cgroup.as_deref().ok().and_then(unified_cgroup);
    // A process that was killed meanwhile may have had no `cmdline` any more.
    let last = proc.exe_path(pid, &file("exe"));
    let same = last.as_ref().is_ok_and(|last| *last == first);
    let execd = last.is_ok() && !same;
    // The pid may have changed hands in between.
    let s = match live(proc, id) {
        Err(_) => return unknown(),
        Ok(None) => return (Read::Gone, false),
        Ok(Some(s)) => s,
    };
    let mut info = ProcInfo {
        tgid: pid,
        ppid: s.ppid,
        start_ticks: id.start_ticks,
        exe,
        exe_name: name.to_vec(),
        args_withheld: argv == Args::Withheld,
        argv: match argv {
            Args::Read(argv) => argv,
            Args::Withheld | Args::Unreadable => Vec::new(),
        },
        cgroup: cgroup.unwrap_or_default().to_vec(),
        exe_path: if same { path } else { Vec::new() },
        unread: !(same && whole),
        read_ns,
        image_ns,
    };
    if execd {
        // Of two programs: together they can match what neither is.
        (info.exe, info.exe_name, info.argv) = (None, Vec::new(), Vec::new());
        info.args_withheld = false;
    }
    (Read::Proc(info), execd)
}

/// Writes the mirror row of a process whose storage was set to `l`. An exec
/// between the two writes leaves a newer value in both, and the row would then
/// lose it. `write` writes the row and returns what the storage holds after
/// that; it is called again until the two are the same. An exec that is held up
/// between its own two writes can still undo that ([`World::level`]).
fn until_level(l: &TaskLineage, mut write: impl FnMut(&TaskLineage) -> Option<TaskLineage>) {
    let mut row = *l;
    while let Some(held) = write(&row).filter(|held| *held != row) {
        row = held;
    }
}

pub(super) struct Kernel<'a, 'b> {
    maps: &'a mut SeedMaps<'b>,
    proc: &'static Procfs,
    /// Beats the daemon's heartbeat.
    beat: &'a dyn Fn(),
    mounts: Mounts,
    npt: u64,
    began: Instant,
    /// Rows `LINEAGE_BY_TGID` did not take, or that may be old.
    pub unmirrored: u64,
    fork_errors: bool,
    /// What may still be read of mount tables.
    tables: ReadLimit,
    args: ArgReader<'a>,
}

impl<'a, 'b> Kernel<'a, 'b> {
    pub fn new(
        maps: &'a mut SeedMaps<'b>,
        proc: &'static Procfs,
        npt: u64,
        beat: &'a dyn Fn(),
    ) -> io::Result<Self> {
        Ok(Self {
            maps,
            proc,
            beat,
            mounts: proc.mounts()?,
            npt,
            began: Instant::now(),
            unmirrored: 0,
            fork_errors: false,
            tables: ALL_TABLES,
            args: ArgReader::new(proc, beat),
        })
    }

    /// Whether the fork record could not be read.
    pub fn fork_errors(&self) -> bool {
        self.fork_errors
    }

    /// See [`give_starts`].
    pub fn starts(&mut self, first: BTreeSet<Id>) -> BTreeMap<NoStart, u64> {
        give_starts(self, first)
    }

    fn gone(&self, id: Id) -> bool {
        matches!(live(self.proc, id), Ok(None))
    }

    /// `None` when it is gone.
    fn open(&self, id: Id) -> Option<io::Result<OwnedFd>> {
        let pidfd = pidfd_open(id.tgid);
        // The pidfd names whatever has this pid now: make sure it is still
        // the process that was read. If it is, an error is not its end.
        let live = live(self.proc, id).transpose()?;
        Some(live.and(pidfd))
    }

    fn mirror(&mut self, id: Id, l: &TaskLineage, flags: u64) {
        match self.maps.by_tgid.insert(&id.tgid, l, flags) {
            Ok(()) => {}
            Err(MapError::SyscallError(s)) if s.io_error.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) => {
                log::warn!("seed: mirroring {}: {e}", id.tgid);
                self.unmirrored += 1;
            }
        }
        if !self.gone(id) {
            // The exit program is still to come and removes the row.
            return;
        }
        // It may have come before the row: nothing would remove it, and the
        // next process with this pid would take its tags from it.
        let own = stat(self.proc, id.tgid).ok().flatten();
        let own = own.filter(|s| s.start_ticks != id.start_ticks);
        let fix = mirror_fixes(&[(id.tgid, *l)], |tgid| {
            own?;
            let pidfd = pidfd_open(tgid).ok()?;
            self.maps.task.get(pidfd.as_raw_fd()).ok()
        });
        let done = match fix.first() {
            Some(MirrorFix::Remove(tgid)) => self.maps.by_tgid.remove(tgid),
            Some(MirrorFix::Rewrite(tgid, l)) => self.maps.by_tgid.insert(tgid, l, BPF_ANY),
            None => Ok(()),
        };
        if let Err(e) = done {
            log::debug!("seed: mirror row of {}: {e}", id.tgid);
        }
    }

    fn put(&mut self, id: Id, l: &TaskLineage, from: Option<&TaskLineage>) -> Put {
        let pidfd = match self.open(id) {
            None => return Put::Gone,
            Some(Ok(pidfd)) => pidfd,
            Some(Err(e)) => {
                log::warn!("seed: opening {}: {e}", id.tgid);
                return Put::Failed;
            }
        };
        let fd = pidfd.as_raw_fd();
        let flags = match from {
            None => BPF_NOEXIST,
            // Not atomic: an exec or an orphan mark of this process between
            // these two calls is written over.
            Some(from) => match self.maps.task.get(fd) {
                Ok(Some(k)) if k != *from => return Put::Exists(k),
                Ok(_) => BPF_ANY,
                Err(_) => return Put::Failed,
            },
        };
        match self.maps.task.insert_with(fd, l, flags) {
            // The storage first, then the row: the fork program relies on it
            // when it removes a row (`drop_stale_row`).
            Ok(()) => {
                if from.is_none() {
                    self.mirror(id, l, flags);
                } else {
                    until_level(l, |row| {
                        self.mirror(id, row, flags);
                        self.maps.task.get(fd).ok().flatten()
                    });
                }
                Put::Written
            }
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => match self.maps.task.get(fd) {
                Ok(Some(k)) => Put::Exists(k),
                _ => Put::Failed,
            },
            Err(_) if self.gone(id) => Put::Gone,
            Err(e) => {
                log::warn!("seed: {}: {e}", id.tgid);
                Put::Failed
            }
        }
    }
}

impl Starts for Kernel<'_, '_> {
    fn list(&mut self) -> io::Result<Vec<Id>> {
        let listing = list(self.proc, self.beat)?;
        Ok(listing.procs.into_iter().map(|(id, _)| id).collect())
    }

    fn forks(&mut self) -> Vec<Fork> {
        World::forks(self)
    }

    fn give(&mut self, id: Id, new: bool) -> Result<bool, NoStart> {
        (self.beat)();
        let had = self.maps.start(id.tgid).is_some();
        let exe = || exe_key(self.proc, id.tgid, &self.mounts, &mut self.tables);
        store_start(self.maps, self.proc, id, new, exe)?;
        Ok(!had && self.maps.start(id.tgid).is_some())
    }
}

impl World for Kernel<'_, '_> {
    fn list(&mut self) -> io::Result<Listing> {
        list(self.proc, self.beat)
    }

    fn read(&mut self, id: Id) -> Read {
        let args = &mut |id, cmdline: &File| self.args.read(id, cmdline);
        read(self.proc, &self.mounts, id, args)
    }

    fn forks(&mut self) -> Vec<Fork> {
        let npt = self.npt;
        let id = |r: &SessionRef| Id {
            tgid: r.root_tgid,
            start_ticks: r.root_start_ns / npt,
        };
        let mut rows = Vec::new();
        for row in self.maps.forks.iter() {
            match row {
                Ok(row) => rows.push(row),
                Err(e) => {
                    log::warn!("seed: reading the fork record: {e}");
                    self.fork_errors = true;
                    break;
                }
            }
        }
        for (child, _) in &rows {
            // It fails only for a row that is gone.
            let _ = self.maps.forks.remove(child);
        }
        rows.iter()
            .map(|(child, [parent, grandparent])| Fork {
                child: id(child),
                parent: id(parent),
                grandparent: (grandparent.root_tgid != 0).then(|| id(grandparent)),
            })
            .collect()
    }

    fn insert(&mut self, id: Id, l: &TaskLineage) -> Put {
        self.put(id, l, None)
    }

    fn replace(&mut self, id: Id, from: &TaskLineage, to: &TaskLineage) -> Put {
        self.put(id, to, Some(from))
    }

    fn elapsed(&self) -> Duration {
        self.began.elapsed()
    }

    /// The kernel runs these programs as RCU readers, and this call waits for
    /// a grace period. It does not with one CPU online, and fails on a kernel
    /// with `nohz_full`: then it is only likely that they are over.
    fn level(&mut self, ids: &BTreeSet<Id>) {
        // SAFETY: membarrier(2) with this command takes no pointer.
        let r = unsafe { libc::syscall(libc::SYS_membarrier, libc::MEMBARRIER_CMD_GLOBAL, 0, 0) };
        let waited = if r == 0 {
            "after membarrier"
        } else {
            let e = io::Error::last_os_error();
            log::warn!("seed: cannot wait for the programs that run: {e}");
            "without a wait"
        };
        let mut rows = 0;
        for &id in ids {
            self.progress();
            let pidfd = match self.open(id) {
                None => continue,
                Some(Ok(pidfd)) => pidfd,
                Some(Err(e)) => {
                    log::warn!("seed: opening {}: {e}", id.tgid);
                    self.unmirrored += 1;
                    continue;
                }
            };
            let fd = pidfd.as_raw_fd();
            match self.maps.task.get(fd) {
                Ok(Some(held)) => {
                    until_level(&held, |row| {
                        self.mirror(id, row, BPF_ANY);
                        self.maps.task.get(fd).ok().flatten()
                    });
                    rows += 1;
                }
                // It is gone.
                Ok(None) => {}
                Err(e) => {
                    log::warn!("seed: reading the value of {}: {e}", id.tgid);
                    self.unmirrored += 1;
                }
            }
        }
        // The VM scenario `seed_sees_a_covered_proc_entry` reads this line.
        log::info!("seed: rows set again {waited}: {rows}");
    }

    fn progress(&mut self) {
        (self.beat)();
    }

    fn holds(&self, id: Id) -> bool {
        let pidfd = self.open(id).and_then(Result::ok);
        pidfd.is_none_or(|fd| !matches!(self.maps.task.get(fd.as_raw_fd()), Ok(None)))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::super::args::{ARGS, CMDLINE_MAX, head_args};
    use super::*;
    use crate::catalogue;

    /// With arguments that anybody can read.
    fn read(proc: &Procfs, mounts: &Mounts, id: Id) -> Read {
        super::read(proc, mounts, id, &mut |_, cmdline| {
            head_args(cmdline).map_or(Args::Unreadable, Args::Read)
        })
    }

    /// Field 3 on; flags, threads and the start time where stat has them.
    fn line(pid: u32, name: &str, state: &str, flags: u32, threads: u32) -> Vec<u8> {
        format!(
            "{pid} ({name}) {state} 7 1 1 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 {threads} 0 4242 0 0"
        )
        .into_bytes()
    }

    #[test]
    fn stat_is_parsed_by_field() {
        let want = Stat {
            ppid: 7,
            start_ticks: 4242,
            kernel: false,
            dead: false,
        };
        let stat = |state, flags, threads| parse_stat(5, &line(5, "a) (b", state, flags, threads));
        assert_eq!(stat("S", 0x40_0000, 1), Some(want));
        let kernel = Stat {
            kernel: true,
            ..want
        };
        assert_eq!(stat("I", PF_KTHREAD | 0x40, 1), Some(kernel));
        let dead = Stat { dead: true, ..want };
        assert_eq!(stat("Z", PF_EXITING, 1), Some(dead));
        assert_eq!(stat("R", PF_EXITING, 1), Some(dead));
        // The first thread ended, others still run.
        assert_eq!(stat("Z", PF_EXITING, 2), Some(want));
    }

    /// Ends the process, whose first thread only does not end it.
    struct Fork(libc::pid_t);

    impl Drop for Fork {
        fn drop(&mut self) {
            // SAFETY: a child of this process that nothing else waits for.
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                libc::waitpid(self.0, std::ptr::null_mut(), 0);
            }
        }
    }

    extern "C" fn sleeps(_: *mut libc::c_void) -> *mut libc::c_void {
        loop {
            // SAFETY: pause(2) has no preconditions.
            unsafe { libc::pause() };
        }
    }

    /// Any user can have one: `exe` and `cmdline` of its first thread are
    /// gone, those of the others are not.
    #[test]
    fn a_process_whose_first_thread_ended_is_read() {
        // SAFETY: the child only starts a thread and ends its own.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: valid out pointer, default attributes; the thread
            // reads no argument.
            unsafe {
                let mut t = std::mem::zeroed();
                libc::pthread_create(&mut t, std::ptr::null(), sleeps, std::ptr::null_mut());
                libc::syscall(libc::SYS_exit, 0);
            }
        }
        let child = Fork(pid);
        let pid = child.0.cast_unsigned();
        let proc = Procfs::mounted().unwrap();
        let ended = |text: Vec<u8>| String::from_utf8_lossy(&text).contains(") Z ");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ended(proc.read(pid, "stat").unwrap()) {
            assert!(Instant::now() < deadline, "the first thread did not end");
            std::thread::sleep(Duration::from_millis(5));
        }
        let start_ticks = stat(&proc, pid).unwrap().unwrap().start_ticks;
        let id = Id {
            tgid: pid,
            start_ticks,
        };
        let mounts = Mounts::read().unwrap();
        let Read::Proc(p) = read(&proc, &mounts, id) else {
            panic!("not read");
        };
        let exe = std::env::current_exe().unwrap();
        assert_eq!(p.exe_path, exe.as_os_str().as_encoded_bytes());
        assert_eq!(p.exe, trueroot_common::fsid::inode_key_for(&exe).ok());
        assert!(!p.argv.is_empty());
    }

    /// A process with threads that is killed between two reads: `cmdline` is
    /// empty and says nothing of what it ran, so it must not count as read.
    #[test]
    fn a_process_that_ends_while_it_is_read_has_no_exe() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("5");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("stat"), line(5, "node", "S", 0, 2)).unwrap();
        std::fs::write(dir.join("cgroup"), "0::/a\n").unwrap();
        let exe = dir.join("exe");
        std::os::unix::fs::symlink("/bin/node", &exe).unwrap();
        // A read of it waits for the writer, which is the kill.
        let cmdline = dir.join("cmdline");
        let path = std::ffi::CString::new(cmdline.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `path` is NUL-terminated and outlives the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let kill = std::thread::spawn(move || {
            let _writer = std::fs::OpenOptions::new().write(true).open(cmdline);
            std::fs::remove_file(exe).unwrap();
        });
        let id = Id {
            tgid: 5,
            start_ticks: 4242,
        };
        let proc = Procfs::under(root.path()).unwrap();
        let Read::Proc(p) = read(&proc, &Mounts::read().unwrap(), id) else {
            panic!("not read");
        };
        kill.join().unwrap();
        assert_eq!(p.argv, Vec::<Vec<u8>>::new());
        assert_eq!(String::from_utf8_lossy(&p.exe_path), "");
        assert!(p.unread);
    }

    /// The entity cache takes an exec from before `read_ns` for one that the
    /// program read here came after, so no exec during the read may be. The
    /// program is known to run only from after it was read.
    #[test]
    fn the_times_of_a_read_are_from_before_and_after_it() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("5");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink("/bin/node", dir.join("exe")).unwrap();
        std::fs::write(dir.join("cgroup"), "0::/a\n").unwrap();
        let text = line(5, "node", "S", 0, 1);
        let next = dir.join("next");
        std::fs::write(&next, &text).unwrap();
        // The first file read, and the one after `exe`. Each waits for the
        // writer, which leaves a plain `stat` for the later reads.
        let (first, after) = (dir.join("stat"), dir.join("cmdline"));
        for p in [&first, &after] {
            let path = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: `path` is NUL-terminated and outlives the call.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        }
        let writer = std::thread::spawn(move || {
            let mut to = std::fs::OpenOptions::new()
                .write(true)
                .open(&first)
                .unwrap();
            let during = crate::clock::boottime_ns().unwrap();
            std::fs::rename(next, first).unwrap();
            std::io::Write::write_all(&mut to, &text).unwrap();
            drop(to);
            let _writer = std::fs::OpenOptions::new().write(true).open(after).unwrap();
            (during, crate::clock::boottime_ns().unwrap())
        });
        let before = crate::clock::boottime_ns().unwrap();
        let id = Id {
            tgid: 5,
            start_ticks: 4242,
        };
        let proc = Procfs::under(root.path()).unwrap();
        let Read::Proc(p) = read(&proc, &Mounts::read().unwrap(), id) else {
            panic!("not read");
        };
        let (during, later) = writer.join().unwrap();
        assert_eq!(p.exe_path, b"/bin/node");
        assert!((before..=during).contains(&p.read_ns), "{}", p.read_ns);
        assert!((during..=later).contains(&p.image_ns), "{}", p.image_ns);
    }

    /// The matches look at the first arguments, and at none longer than a
    /// key. No more is read, however long the command line is.
    #[test]
    fn a_command_line_is_read_as_far_as_the_matches_look() {
        let head_args = |r: &mut dyn io::Read| head_args(r).unwrap();
        assert_eq!(
            head_args(&mut &b"node\0\0cli.js\0"[..]),
            [&b"node"[..], b"", b"cli.js"]
        );
        assert_eq!(head_args(&mut &b"a title"[..]), [b"a title"]);
        assert_eq!(head_args(&mut &b""[..]), Vec::<Vec<u8>>::new());

        let size = |argv: Vec<Vec<u8>>| argv.iter().map(|a| a.len() + 1).sum::<usize>();
        let long = [vec![b'a'; 1000], b"\0cli.js\0".to_vec()].concat();
        let argv = head_args(&mut &long[..]);
        assert_eq!(argv[1], b"cli.js");
        let node = trueroot_common::interp::NODE;
        assert_eq!(catalogue::arg_key(node, &argv[0]), None, "too long");
        for byte in [b'a', 0] {
            let mut endless = io::repeat(byte).take(64 << 20);
            assert!(size(head_args(&mut endless)) < 1000);
        }
        // Cut in the middle, an argument could pass for another one.
        let cut = [vec![b'a'; CMDLINE_MAX - 4], b"\0cli.js\0".to_vec()].concat();
        assert_eq!(head_args(&mut &cut[..]).len(), 1);
    }

    #[test]
    fn a_process_keeps_no_more_arguments_than_the_matches_look_at() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("5");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("stat"), line(5, "node", "S", 0, 1)).unwrap();
        std::fs::write(dir.join("cgroup"), "0::/a\n").unwrap();
        std::os::unix::fs::symlink("/bin/node", dir.join("exe")).unwrap();
        let mut args = b"node\0cli.js\0".to_vec();
        args.resize(1 << 20, 0);
        std::fs::write(dir.join("cmdline"), args).unwrap();
        let id = Id {
            tgid: 5,
            start_ticks: 4242,
        };
        let argv = || {
            let proc = Procfs::under(root.path()).unwrap();
            match read(&proc, &Mounts::read().unwrap(), id) {
                Read::Proc(p) => p.argv,
                _ => panic!("not read"),
            }
        };
        let got = argv();
        assert_eq!(got.len(), ARGS);
        assert_eq!(got[..2], [&b"node"[..], b"cli.js"]);
    }

    #[test]
    fn the_heartbeat_goes_on_with_each_process_listed() {
        let root = tempfile::tempdir().unwrap();
        for pid in 5..8 {
            let dir = root.path().join(pid.to_string());
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("stat"), line(pid, "sh", "S", 0, 1)).unwrap();
        }
        let beats = std::cell::Cell::new(0);
        let beat = || beats.set(beats.get() + 1);
        let listing = list(&Procfs::under(root.path()).unwrap(), &beat).unwrap();
        assert_eq!((listing.procs.len(), beats.get()), (3, 3));
    }

    /// Execs between the write of the storage and that of the row: the last
    /// row is what the storage holds.
    #[test]
    fn a_row_is_written_until_it_is_what_the_storage_holds() {
        let l = |tags| TaskLineage {
            tags,
            ..super::super::EMPTY
        };
        for execs in 0..3 {
            let (mut held, mut row) = (l(1), l(0));
            until_level(&l(1), |r| {
                if held.tags < 1 << execs {
                    held.tags <<= 1;
                }
                row = *r;
                Some(held)
            });
            assert_eq!(row, l(1 << execs), "{execs}");
        }
        let mut writes = 0;
        until_level(&l(1), |_| {
            writes += 1;
            None
        });
        assert_eq!(writes, 1, "the process is gone");
    }

    /// An exec between the reads of `exe` and `cmdline`: the program and the
    /// arguments are of the same one.
    #[test]
    fn a_program_is_not_read_with_the_arguments_of_the_next() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("5");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("stat"), line(5, "node", "S", 0, 1)).unwrap();
        std::fs::write(dir.join("cgroup"), "0::/a\n").unwrap();
        std::os::unix::fs::symlink("/bin/node", dir.join("exe")).unwrap();
        std::os::unix::fs::symlink("/bin/cat", dir.join("next")).unwrap();
        std::fs::write(dir.join("args"), "cat\0cli.js\0").unwrap();
        // A read of it waits for the writer, which is the exec.
        let cmdline = dir.join("cmdline");
        let path = std::ffi::CString::new(cmdline.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `path` is NUL-terminated and outlives the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let exec = std::thread::spawn(move || {
            let mut to = std::fs::OpenOptions::new()
                .write(true)
                .open(&cmdline)
                .unwrap();
            std::fs::rename(dir.join("next"), dir.join("exe")).unwrap();
            std::fs::rename(dir.join("args"), cmdline).unwrap();
            std::io::Write::write_all(&mut to, b"cat\0cli.js\0").unwrap();
        });
        let id = Id {
            tgid: 5,
            start_ticks: 4242,
        };
        let proc = Procfs::under(root.path()).unwrap();
        let Read::Proc(p) = read(&proc, &Mounts::read().unwrap(), id) else {
            panic!("not read");
        };
        exec.join().unwrap();
        assert_eq!(p.argv, [&b"cat"[..], b"cli.js"]);
        assert_eq!(String::from_utf8_lossy(&p.exe_path), "/bin/cat");
    }

    /// It execs during each read: no two parts of one are sure to be of the
    /// same program, so none is matched.
    #[test]
    fn a_process_that_execs_during_every_read_is_no_program() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("5");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("stat"), line(5, "node", "S", 0, 1)).unwrap();
        std::fs::write(dir.join("cgroup"), "0::/a\n").unwrap();
        // A read of `cmdline` waits for the writer, which is the exec. Each is
        // a new file, so that no writer meets the reader before.
        for n in 0..=READS {
            let exe = dir.join(format!("exe{n}"));
            std::os::unix::fs::symlink(format!("/bin/p{n}"), exe).unwrap();
            let args = dir.join(format!("args{n}"));
            let path = std::ffi::CString::new(args.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: `path` is NUL-terminated and outlives the call.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        }
        let (exe, cmdline) = (dir.join("exe"), dir.join("cmdline"));
        std::fs::rename(dir.join("exe0"), &exe).unwrap();
        std::fs::rename(dir.join("args0"), &cmdline).unwrap();
        let execs = std::thread::spawn(move || {
            for n in 1..=READS {
                let mut to = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&cmdline)
                    .unwrap();
                std::fs::rename(dir.join(format!("exe{n}")), &exe).unwrap();
                std::fs::rename(dir.join(format!("args{n}")), &cmdline).unwrap();
                std::io::Write::write_all(&mut to, b"node\0cli.js\0").unwrap();
            }
        });
        let id = Id {
            tgid: 5,
            start_ticks: 4242,
        };
        let proc = Procfs::under(root.path()).unwrap();
        let Read::Proc(p) = read(&proc, &Mounts::read().unwrap(), id) else {
            panic!("not read");
        };
        execs.join().unwrap();
        assert_eq!(p.exe_path, b"");
        assert_eq!((p.exe, p.exe_name, p.argv), (None, vec![], vec![]));
    }

    /// An error that does not say the process ended, as when the daemon has
    /// no descriptor left: it is counted, not taken for one that is gone.
    #[test]
    fn a_process_whose_stat_cannot_be_read_is_not_gone() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("5");
        std::fs::create_dir(&dir).unwrap();
        let id = Id {
            tgid: 5,
            start_ticks: 4242,
        };
        let read = || {
            let proc = Procfs::under(root.path()).unwrap();
            read(&proc, &Mounts::read().unwrap(), id)
        };
        assert!(matches!(read(), Read::Gone), "no such file");
        // Reading a directory fails with EISDIR.
        std::fs::create_dir(dir.join("stat")).unwrap();
        let Read::Proc(p) = read() else {
            panic!("taken for gone");
        };
        assert_eq!(p.exe_path, b"");
    }

    #[test]
    fn only_a_pid_without_a_process_is_gone() {
        let gone = |e| no_process(&io::Error::from_raw_os_error(e));
        assert!(gone(libc::ESRCH) && gone(libc::ENOENT) && gone(libc::EINVAL));
        for e in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::EPERM] {
            assert!(!gone(e), "{e}");
        }
    }

    /// Without them a match can be missed: it is read again, and counted when
    /// that fails too.
    #[test]
    fn a_process_without_its_arguments_or_cgroup_does_not_count_as_read() {
        for lacks in ["cmdline", "cgroup"] {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path().join("5");
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("stat"), line(5, "node", "S", 0, 1)).unwrap();
            std::fs::write(dir.join("cgroup"), "0::/a\n").unwrap();
            std::fs::write(dir.join("cmdline"), "node\0").unwrap();
            std::os::unix::fs::symlink("/bin/node", dir.join("exe")).unwrap();
            let id = Id {
                tgid: 5,
                start_ticks: 4242,
            };
            let unread = || {
                let proc = Procfs::under(root.path()).unwrap();
                match read(&proc, &Mounts::read().unwrap(), id) {
                    Read::Proc(p) => (p.unread, String::from_utf8(p.exe_path).unwrap()),
                    _ => panic!("not read"),
                }
            };
            assert_eq!(unread(), (false, "/bin/node".into()));
            std::fs::remove_file(dir.join(lacks)).unwrap();
            // Its program is known all the same.
            assert_eq!(unread(), (true, "/bin/node".into()), "without {lacks}");
        }
    }

    /// What it runs is known, so the tags that depend on the arguments are
    /// too ([`compute`](super::super::compute)); it is counted all the same.
    #[test]
    fn a_process_whose_arguments_are_withheld_is_counted_with_what_it_runs() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("5");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("stat"), line(5, "node", "S", 0, 1)).unwrap();
        std::fs::write(dir.join("cgroup"), "0::/a\n").unwrap();
        std::fs::write(dir.join("cmdline"), "node\0").unwrap();
        std::os::unix::fs::symlink("/bin/node", dir.join("exe")).unwrap();
        let id = Id {
            tgid: 5,
            start_ticks: 4242,
        };
        let proc = Procfs::under(root.path()).unwrap();
        let mounts = Mounts::read().unwrap();
        let args = &mut |_: Id, _: &File| Args::Withheld;
        let Read::Proc(p) = super::read(&proc, &mounts, id, args) else {
            panic!("not read");
        };
        assert!(p.args_withheld && p.unread);
        assert_eq!((p.exe_name, p.argv), (b"node".to_vec(), vec![]));
        assert_eq!(p.exe_path, b"/bin/node");
        let Read::Proc(p) = read(&proc, &mounts, id) else {
            panic!("not read");
        };
        assert!(!p.args_withheld && !p.unread);
    }

    /// The kernel walks up to 48 pages of the arguments. What it finds there
    /// is found here.
    #[test]
    fn an_argument_is_found_as_far_in_as_the_kernel_looks() {
        let argv = [vec![b'a'; 190_000], b"\0cli.js\0".to_vec()].concat();
        let argv = head_args(&argv[..]).unwrap();
        assert_eq!(argv.get(1).map(Vec::as_slice), Some(&b"cli.js"[..]));
    }

    /// Another process's directory mounted over this one's.
    #[test]
    fn the_stat_of_another_process_is_not_this_ones() {
        assert_eq!(parse_stat(6, &line(5, "sh", "S", 0, 1)), None);
        assert_eq!(parse_stat(6, b""), None);
    }
}
