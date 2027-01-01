//! The scan queue: bounded, one entry per file and name, highest priority first.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use trueroot_common::{InodeKey, RawExec};
use trueroot_events::Event;

use crate::procfs::own_exe;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Low,
    Normal,
    High,
}

/// What asked for a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Exec,
    Sweep,
    Hit,
    Write,
    Restore,
}

impl Trigger {
    /// The value of `lineage.scan.trigger`.
    pub fn as_str(self) -> &'static str {
        match self {
            Trigger::Exec => "exec",
            Trigger::Sweep => "sweep",
            Trigger::Hit => "hit",
            Trigger::Write => "write",
            Trigger::Restore => "restore",
        }
    }
}

#[derive(Debug)]
pub struct Job {
    pub key: InodeKey,
    pub path: PathBuf,
    pub trigger: Trigger,
    pub priority: Priority,
    /// The process whose exec asked, when one did. For a helper of the daemon it
    /// is the daemon, which runs the same program and is still there.
    pub tgid: Option<u32>,
    /// The event that asked: its process, user and lineage go on the
    /// scanner's own events.
    pub context: Option<Box<Event>>,
}

/// The scans one exec asks for: the executable, and the script it
/// interprets when the kernel named one. `event` is the exec's own event.
pub fn exec_jobs(raw: &RawExec, event: &Event) -> (Job, Option<Job>) {
    let path = |bytes: &[u8]| {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        PathBuf::from(OsStr::from_bytes(&bytes[..end]))
    };
    let job = |key, path, tgid| Job {
        key,
        path,
        trigger: Trigger::Exec,
        priority: Priority::High,
        tgid,
        context: Some(Box::new(event.clone())),
    };
    let script = (raw.script != InodeKey { dev: 0, ino: 0 })
        .then(|| job(raw.script, path(&raw.script_path), None));
    // For a script `raw.path` is the script. The interpreter the kernel ran
    // is argv[0]; once the process is gone that path is the only way in.
    let exe_path = if script.is_some() && raw.args[0] != 0 {
        path(&raw.args)
    } else {
        path(&raw.path)
    };
    // By the kernel's record: the event has no parent that is not in the table.
    let daemon = std::process::id();
    let helper = raw.hdr.ppid == daemon && path(&raw.path).as_os_str() == own_exe().as_str();
    let tgid = if helper { daemon } else { raw.hdr.tgid };
    (job(raw.exe, exe_path, Some(tgid)), script)
}

/// What the queue has one entry for, see [`place`].
pub type Place = (InodeKey, PathBuf, Option<u32>);

/// The longest path that an exec's record has room for.
const RECORD_PATH_MAX: usize = 255;

/// Whether `path` is a name from the root on, and none that may be cut.
pub(super) fn is_whole(path: &Path) -> bool {
    path.is_absolute() && path.as_os_str().len() < RECORD_PATH_MAX
}

/// The file of `j` and its name. Several files can have one key. A relative
/// path, or one that may be cut, is a name only within its process.
pub fn place(j: &Job) -> Place {
    let of_event = || Some(j.context.as_ref()?.process.as_ref()?.pid);
    let process = if is_whole(&j.path) {
        None
    } else {
        j.tgid.or_else(of_event)
    };
    (j.key, j.path.clone(), process)
}

pub struct ScanQueue {
    max: usize,
    /// Indexed by priority, each first in, first out.
    lanes: [VecDeque<Job>; 3],
    queued: BTreeMap<Place, Priority>,
}

impl ScanQueue {
    pub fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            lanes: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            queued: BTreeMap::new(),
        }
    }

    /// Queues `j`. A place already queued keeps one entry, at the higher of
    /// the two priorities. When the queue is full the newest job of the
    /// lowest priority is dropped and returned; that is `j` itself unless
    /// `j` outranks something queued.
    pub fn push(&mut self, j: Job) -> Option<Job> {
        let at = place(&j);
        if let Some(&have) = self.queued.get(&at) {
            if j.priority > have {
                self.lanes[have as usize].retain(|q| q.key != j.key || place(q) != at);
                self.queued.insert(at, j.priority);
                self.lanes[j.priority as usize].push_back(j);
            }
            return None;
        }
        let mut dropped = None;
        if self.queued.len() >= self.max {
            let lowest = self.lanes.iter().position(|l| !l.is_empty())?;
            if lowest >= j.priority as usize {
                return Some(j);
            }
            let victim = self.lanes[lowest].pop_back()?;
            self.queued.remove(&place(&victim));
            dropped = Some(victim);
        }
        self.queued.insert(at, j.priority);
        self.lanes[j.priority as usize].push_back(j);
        dropped
    }

    pub fn pop(&mut self) -> Option<Job> {
        let j = self.lanes.iter_mut().rev().find_map(VecDeque::pop_front)?;
        self.queued.remove(&place(&j));
        Some(j)
    }

    pub fn len(&self) -> usize {
        self.queued.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queued.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(ino: u64, priority: Priority) -> Job {
        Job {
            key: InodeKey { dev: 1, ino },
            path: format!("/f{ino}").into(),
            trigger: Trigger::Sweep,
            priority,
            tgid: None,
            context: None,
        }
    }

    fn inos(q: &mut ScanQueue) -> Vec<u64> {
        std::iter::from_fn(|| q.pop()).map(|j| j.key.ino).collect()
    }

    #[test]
    fn one_entry_per_key_keeps_highest_priority() {
        let mut q = ScanQueue::new(8);
        assert!(q.push(job(1, Priority::Low)).is_none());
        assert!(q.push(job(1, Priority::High)).is_none());
        assert!(q.push(job(1, Priority::Normal)).is_none());
        assert_eq!(q.len(), 1);
        let j = q.pop().unwrap();
        assert_eq!(j.priority, Priority::High);
        assert!(q.pop().is_none());
        assert_eq!(q.len(), 0);
    }

    /// A name that is not a full path is one only within its process.
    #[test]
    fn a_key_has_an_entry_for_each_name() {
        let named = |path: &str, tgid, priority| Job {
            path: path.into(),
            tgid: Some(tgid),
            ..job(1, priority)
        };
        let (low, high) = (Priority::Low, Priority::High);
        // As long as an exec's record has room for, so maybe cut.
        let long = format!("/{}", "n".repeat(254));
        let mut q = ScanQueue::new(6);
        for (path, tgid) in [
            ("/a/x", 1),
            ("/b/x", 2),
            ("/a/x", 3),
            ("x", 4),
            ("x", 5),
            ("x", 4),
            (long.as_str(), 6),
            (long.as_str(), 7),
        ] {
            assert!(q.push(named(path, tgid, low)).is_none());
        }
        assert_eq!(q.len(), 6);
        let dropped = q.push(named("/c/x", 8, low)).expect("overflow");
        assert_eq!(dropped.tgid, Some(8), "names count towards the limit");
        assert!(q.push(named("/b/x", 9, high)).is_none());
        let tgids: Vec<_> = std::iter::from_fn(|| q.pop()).map(|j| j.tgid).collect();
        assert_eq!(tgids, [9, 1, 4, 5, 6, 7].map(Some));
        assert!(q.is_empty());
    }

    /// The daemon starts its own program by a relative path, time and again.
    #[test]
    fn the_starts_of_the_daemons_program_have_one_entry() {
        let event: Event = serde_json::from_str(include_str!(
            "../../../trueroot-events/tests/golden/process_exec.json"
        ))
        .unwrap();
        let daemon = std::process::id();
        let name = format!("{daemon}/exe");
        // `by` is from the kernel's record, `known` from the daemon's own table.
        let started = |by, known: u32, tgid| {
            let mut event = event.clone();
            let process = event.process.as_mut().unwrap();
            process.parent.as_mut().unwrap().pid = known;
            // SAFETY: a padding-free `repr(C)` record of integers and bytes.
            let mut raw: RawExec = unsafe { std::mem::zeroed() };
            (raw.hdr.tgid, raw.hdr.ppid) = (tgid, by);
            raw.path[..name.len()].copy_from_slice(name.as_bytes());
            exec_jobs(&raw, &event).0
        };
        for (by, known, entries) in [(daemon, 1, 1), (daemon + 1, daemon, 2)] {
            let mut q = ScanQueue::new(8);
            for tgid in [8, 9] {
                assert!(q.push(started(by, known, tgid)).is_none());
            }
            assert_eq!(q.len(), entries, "started by {by}, the daemon is {daemon}");
        }
    }

    #[test]
    fn pop_is_high_first_then_fifo() {
        let mut q = ScanQueue::new(8);
        for (ino, p) in [
            (1, Priority::Low),
            (2, Priority::Normal),
            (3, Priority::High),
            (4, Priority::Normal),
            (5, Priority::High),
        ] {
            assert!(q.push(job(ino, p)).is_none());
        }
        assert_eq!(inos(&mut q), [3, 5, 2, 4, 1]);
    }

    #[test]
    fn overflow_drops_lowest_and_returns_it() {
        let mut q = ScanQueue::new(2);
        q.push(job(1, Priority::Low));
        q.push(job(2, Priority::Normal));
        let dropped = q.push(job(3, Priority::High)).expect("overflow");
        assert_eq!(dropped.key.ino, 1);
        assert_eq!(q.len(), 2);
        assert_eq!(inos(&mut q), [3, 2]);
    }

    #[test]
    fn overflow_of_equal_priority_drops_the_newcomer() {
        let mut q = ScanQueue::new(2);
        q.push(job(1, Priority::Normal));
        q.push(job(2, Priority::Normal));
        let dropped = q.push(job(3, Priority::Normal)).expect("overflow");
        assert_eq!(dropped.key.ino, 3);
        let dropped = q.push(job(4, Priority::Low)).expect("overflow");
        assert_eq!(dropped.key.ino, 4);
        // A key already queued is never an overflow.
        assert!(q.push(job(2, Priority::High)).is_none());
        assert_eq!(inos(&mut q), [2, 1]);
    }

    #[test]
    fn triggers_are_lower_case() {
        for (t, s) in [
            (Trigger::Exec, "exec"),
            (Trigger::Sweep, "sweep"),
            (Trigger::Hit, "hit"),
            (Trigger::Write, "write"),
            (Trigger::Restore, "restore"),
        ] {
            assert_eq!(t.as_str(), s);
        }
    }

    #[test]
    fn exec_jobs_are_the_executable_and_its_script() {
        let event: Event = serde_json::from_str(include_str!(
            "../../../trueroot-events/tests/golden/process_exec.json"
        ))
        .unwrap();
        // SAFETY: a padding-free `repr(C)` record of integers and bytes.
        let mut raw: RawExec = unsafe { std::mem::zeroed() };
        raw.hdr.tgid = 4242;
        raw.exe = InodeKey { dev: 7, ino: 11 };
        raw.path[..7].copy_from_slice(b"/bin/sh");

        let (exe, script) = exec_jobs(&raw, &event);
        assert!(script.is_none(), "no script key, no second job");
        assert_eq!(exe.key, raw.exe);
        assert_eq!(exe.path, PathBuf::from("/bin/sh"));
        assert_eq!(exe.trigger, Trigger::Exec);
        assert_eq!(exe.priority, Priority::High);
        assert_eq!(exe.tgid, Some(4242));
        assert_eq!(exe.context.as_deref(), Some(&event));

        raw.script = InodeKey { dev: 7, ino: 12 };
        raw.script_path[..9].copy_from_slice(b"/opt/x.sh");
        let script = exec_jobs(&raw, &event).1.unwrap();
        assert_eq!(script.key, raw.script);
        assert_eq!(script.path, PathBuf::from("/opt/x.sh"));
        assert_eq!(script.trigger, Trigger::Exec);
        assert_eq!(script.priority, Priority::High);
        // `/proc/<tgid>/exe` is the interpreter, not the script.
        assert_eq!(script.tgid, None);
        assert_eq!(script.context.as_deref(), Some(&event));
    }

    /// Issue #49: a script's process (run-parts' motd scripts at boot) is
    /// gone before the opener gets to its interpreter, so the interpreter
    /// is opened by path. That path must be the interpreter, not the script.
    #[test]
    fn script_interpreter_opens_by_path_once_the_process_is_gone() {
        use crate::av::opener::{MountView, Opened, look, open_exec};
        use trueroot_common::fsid::inode_key_for;

        let event: Event = serde_json::from_str(include_str!(
            "../../../trueroot-events/tests/golden/process_exec.json"
        ))
        .unwrap();
        let interp = std::env::current_exe().unwrap();
        let d = tempfile::tempdir().unwrap();
        let script = d.path().join("10-uname");
        std::fs::write(&script, "#!/bin/sh\nuname\n").unwrap();
        let script_bytes = script.as_os_str().as_bytes();
        let interp_bytes = interp.as_os_str().as_bytes();

        // SAFETY: a padding-free `repr(C)` record of integers and bytes.
        let mut raw: RawExec = unsafe { std::mem::zeroed() };
        // No such process: it has exited.
        raw.hdr.tgid = u32::MAX - 1;
        raw.exe = inode_key_for(&interp).unwrap();
        raw.script = inode_key_for(&script).unwrap();
        // The kernel's `bprm->filename` is the script, for both paths.
        raw.path[..script_bytes.len()].copy_from_slice(script_bytes);
        raw.script_path[..script_bytes.len()].copy_from_slice(script_bytes);
        // argv after the `#!` round: [interpreter, script].
        let argv = [interp_bytes, b"\0", script_bytes, b"\0"].concat();
        raw.args[..argv.len()].copy_from_slice(&argv);
        raw.argc = 2;

        let (exe, script_job) = exec_jobs(&raw, &event);
        let view = MountView::read().unwrap();
        let mut look = |path: &std::path::Path, follow: bool| look(path, follow);
        match open_exec(exe.tgid.unwrap(), exe.key, &exe.path, &view, &[], &mut look) {
            Opened::File { key, .. } => assert_eq!(key, raw.exe),
            Opened::Skip(reason) => panic!(
                "interpreter skipped as {:?} via path {}",
                reason.as_str(),
                exe.path.display()
            ),
        }
        assert_eq!(exe.path, interp);
        assert_eq!(script_job.unwrap().path, script);
    }
}
