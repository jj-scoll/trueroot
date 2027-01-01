//! The scan queue: bounded, one entry per file, highest priority first.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use trueroot_common::{InodeKey, RawExec};
use trueroot_events::Event;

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
    /// The process whose exec asked, when one did.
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
    (job(raw.exe, exe_path, Some(raw.hdr.tgid)), script)
}

pub struct ScanQueue {
    max: usize,
    /// Indexed by priority, each first in, first out.
    lanes: [VecDeque<Job>; 3],
    queued: BTreeMap<InodeKey, Priority>,
}

impl ScanQueue {
    pub fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            lanes: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            queued: BTreeMap::new(),
        }
    }

    /// Queues `j`. A key already queued keeps one entry, at the higher of
    /// the two priorities. When the queue is full the newest job of the
    /// lowest priority is dropped and returned; that is `j` itself unless
    /// `j` outranks something queued.
    pub fn push(&mut self, j: Job) -> Option<Job> {
        if let Some(&have) = self.queued.get(&j.key) {
            if j.priority > have {
                self.lanes[have as usize].retain(|q| q.key != j.key);
                self.queued.insert(j.key, j.priority);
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
            self.queued.remove(&victim.key);
            dropped = Some(victim);
        }
        self.queued.insert(j.key, j.priority);
        self.lanes[j.priority as usize].push_back(j);
        dropped
    }

    pub fn pop(&mut self) -> Option<Job> {
        let j = self.lanes.iter_mut().rev().find_map(VecDeque::pop_front)?;
        self.queued.remove(&j.key);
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
