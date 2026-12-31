//! W2 Task 15: processes that hold a matched file (run it as their `exe`
//! or map it executable), and their kill through a pidfd.
//!
//! A holder is known by the identity of the file, never by a path: what
//! `statx` says of `/proc/<pid>/exe` and `/proc/<pid>/map_files/`, against
//! what it says of the descriptor the match was made on. Those links lead
//! to the open file itself, so the answer is the same for a process in
//! another mount namespace, for a deleted file and for one whose name leads
//! elsewhere by now. While the descriptor is open the inode number cannot
//! be given to another file.
//!
//! On an overlay two files can have one identity, so there a page in common
//! has to prove it as well ([`super::frames`]).
//!
//! A process that may hold the file, but for which that cannot be shown, is
//! never killed: it is reported ([`KillOutcome::undecided`]).
//!
//! A candidate is re-checked after its pidfd is held: the pidfd pins the
//! process (its pid cannot be reused while the fd is open), so the
//! re-check reads the same process the signal reaches, and a pid reused
//! before the open is a process that no longer holds the file.
//!
//! Processes start and end while the search goes on. So `/proc` is listed
//! again, and what is new is looked at, until each process on the list was
//! seen alive ([`Search`]). A search that does not get there says so; it does
//! not say that nobody holds the file.
//!
//! The clock is read between any two steps of which there can be many:
//! processes, threads, mappings, open files, lines of a table. What the time
//! was too short for is never taken for an answer.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trueroot_common::InodeKey;
use trueroot_common::fsid::{
    OVERLAYFS_SUPER_MAGIC, encode_kernel_dev, file_magic, inode_key_is_unique, read_lossy,
    statx_cached, statx_fd,
};

use super::frames;
use crate::entity::stat_start_ticks;

/// How long one [`kill_holders`] searches and waits for killed processes to
/// end, in all. A process that was found is still looked at again and killed
/// when the time is over.
pub const SEARCH_LIMIT: Duration = Duration::from_secs(2);
/// How long the first look at one process takes. Those that need more are looked
/// at in full once the search has settled for all others ([`Search::next`]).
const LOOK_LIMIT: Duration = Duration::from_millis(50);
/// What is kept of the time for those, if it does not settle.
const SLOW_LIMIT: Duration = Duration::from_secs(1);
/// How long those that were signalled have to end after the search, in all.
const LAST_LIMIT: Duration = Duration::from_millis(200);
/// What is read of a file in `/proc` between two looks at the clock.
const READ_STEP: u64 = 64 << 10;
/// Undecided processes named in one message; the rest are counted.
const NAMED_MAX: usize = 10;

const OTHER_LAYER: &str = "runs or maps a file of this size on another layer";
const UNREADABLE_MAPPING: &str = "maps a file with this inode number";
const UNREADABLE_OVERLAY: &str = "maps a file on an overlay";
const OTHER_FILE: &str =
    "runs or maps another file, or an earlier content, with this device and inode number";
const UNPROVED: &str =
    "runs or maps a file with this device and inode number, which could not be compared";
const OPEN: &str = "has the file open";
const OWN: &str = "it runs trueroot";
const INIT: &str = "it is the init process";
const SLOW: &str = "has more threads, mappings or open files than there was time to look at";
const ENDED: &str = "ended, or a thread of it did, while it was looked at";
const UNSETTLED: &str = "the search did not settle: processes had ended, or its time was over, \
                         before they were looked at, and one of them may hold the file";
const CLAIMED: &str = "status.json has this pid for the daemon, but it runs another program";

/// A file as `stat` names it. Unlike an [`InodeKey`] it needs no mount
/// table, and on btrfs it tells the subvolumes apart. Two files can share it
/// on an overlay (its layers can be subvolumes, for which it has one device
/// number) and on bcachefs, which gives all its subvolumes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    dev: (u32, u32),
    ino: u64,
}

impl FileId {
    fn new(stx: &libc::statx) -> Self {
        Self {
            dev: (stx.stx_dev_major, stx.stx_dev_minor),
            ino: stx.stx_ino,
        }
    }

    /// Of the file `path` leads to.
    pub fn of(path: &Path) -> io::Result<Self> {
        statx_cached(path).map(|stx| Self::new(&stx))
    }
}

/// The file whose holders are looked for.
#[derive(Debug, Clone)]
pub struct Target {
    key: InodeKey,
    id: FileId,
    size: u64,
    /// No other file has `key`.
    unique: bool,
    overlay: bool,
    file: Arc<fs::File>,
    /// Not an ELF file: what runs it is an interpreter that reads it.
    script: bool,
}

impl Target {
    /// `key` is the kernel's key of the file `fd` is open on. The answers
    /// hold for as long as `fd` stays open.
    pub fn new(fd: BorrowedFd, key: InodeKey) -> io::Result<Self> {
        let stx = statx_fd(fd)?;
        let file = fs::File::from(fd.try_clone_to_owned()?);
        let magic = file_magic(&file)?;
        let elf = head(&file).is_some_and(|head| head == *b"\x7fELF");
        Ok(Self {
            key,
            id: FileId::new(&stx),
            size: stx.stx_size,
            unique: inode_key_is_unique(magic),
            overlay: magic == OVERLAYFS_SUPER_MAGIC,
            file: Arc::new(file),
            script: !elf,
        })
    }
}

/// The first bytes of `file`, which was just hashed. Where they are in memory
/// they are read without a wait: who writes to the file could make that long.
/// `None` when they cannot be read so, and what is no program for sure is
/// treated as a script.
fn head(file: &fs::File) -> Option<[u8; 4]> {
    let mut head = [0u8; 4];
    let read = |head: &mut [u8; 4], flags| {
        let part = libc::iovec {
            iov_base: head.as_mut_ptr().cast(),
            iov_len: head.len(),
        };
        // SAFETY: `file` is open and `part` names `head`, writable and of that
        // length, for the time of the call.
        let n = unsafe { libc::preadv2(file.as_raw_fd(), &raw const part, 1, 0, flags) };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    };
    let n = match read(&mut head, libc::RWF_NOWAIT) {
        // A file system that does not know how.
        Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => read(&mut head, 0),
        r => r,
    };
    (n.ok()? == head.len()).then_some(head)
}

/// One file-backed line of `/proc/<pid>/maps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub exec: bool,
    /// Where in the file it starts.
    pub offset: u64,
    /// The superblock's `s_dev` and the inode, as `maps` prints them.
    pub key: InodeKey,
}

/// The file-backed lines of a `/proc/<pid>/maps` text. Anonymous lines
/// (inode 0) and malformed lines are left out. The device `maps` prints is
/// the superblock's `s_dev`, so it is encoded directly, with no `stat`.
pub fn parse_maps(text: &str) -> Vec<Mapping> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_ascii_whitespace();
            let (start, end) = f.next()?.split_once('-')?;
            let perms = f.next()?;
            let offset = f.next()?;
            let (maj, min) = f.next()?.split_once(':')?;
            let ino = f.next()?.parse::<u64>().ok()?;
            if ino == 0 {
                return None;
            }
            Some(Mapping {
                start: u64::from_str_radix(start, 16).ok()?,
                end: u64::from_str_radix(end, 16).ok()?,
                exec: perms.as_bytes().get(2) == Some(&b'x'),
                offset: u64::from_str_radix(offset, 16).ok()?,
                key: InodeKey {
                    dev: encode_kernel_dev(
                        u32::from_str_radix(maj, 16).ok()?,
                        u32::from_str_radix(min, 16).ok()?,
                    ),
                    ino,
                },
            })
        })
        .collect()
}

/// The numeric entries of `dir`.
fn pids(dir: &Path) -> io::Result<Vec<u32>> {
    Ok(fs::read_dir(dir)?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .collect())
}

fn proc_dir(proc_root: &Path, pid: u32) -> PathBuf {
    proc_root.join(pid.to_string())
}

/// Not there, or its process ended during the read.
fn gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    No,
    Yes,
    Maybe(&'static str),
    /// What `/proc` has of it cannot be read.
    Unread,
    /// It has no program: a zombie, a kernel thread, or not there any more.
    /// It stays that way.
    Ended,
    /// It, or the thread that was looked at, ended meanwhile: look again.
    Ending,
}

/// One look at a process, by the folder of it or of one of its threads.
struct Look<'a> {
    dir: &'a Path,
    /// When it is given up ([`SLOW`]).
    until: Instant,
    /// `mountinfo`, once it was needed: a process can have many mappings, and
    /// a long mount table.
    mounts: OnceCell<String>,
}

impl<'a> Look<'a> {
    fn new(dir: &'a Path, until: Instant) -> Self {
        Self {
            dir,
            until,
            mounts: OnceCell::new(),
        }
    }

    fn over(&self) -> bool {
        Instant::now() >= self.until
    }

    /// The lines of the file `name`, and whether these are all.
    fn lines(&self, name: &str) -> io::Result<(String, bool)> {
        let mut file = fs::File::open(self.dir.join(name))?;
        let mut text = Vec::new();
        let all = loop {
            let step = (&mut file).take(READ_STEP).read_to_end(&mut text)?;
            if (step as u64) < READ_STEP {
                break true;
            }
            if self.over() {
                break false;
            }
        };
        if !all {
            // Half a number would be another number.
            let end = text.iter().rposition(|&b| b == b'\n').map_or(0, |n| n + 1);
            text.truncate(end);
        }
        Ok((String::from_utf8_lossy(&text).into_owned(), all))
    }

    /// Whether the first mount that `is_it` picks from the `mountinfo` lines
    /// is an overlay; `None` when it picks none.
    fn on_overlay(&self, is_it: impl Fn(&str) -> bool) -> Option<bool> {
        let table = self
            .mounts
            .get_or_init(|| self.lines("mountinfo").map(|(t, _)| t).unwrap_or_default());
        let line = table.lines().find(|l| is_it(l))?;
        let fstype = line.split_once(" - ")?.1.split(' ').next()?;
        Some(fstype == "overlay")
    }
}

/// Whether the file `stx` describes, which the process of `look` runs or maps,
/// is the target. A file on an overlay and the file under it are one content
/// with two identities, which nothing in user space connects; the size is
/// all they share.
fn compare(look: &Look, stx: &libc::statx, t: &Target) -> Held {
    let id = FileId::new(stx);
    if id == t.id {
        Held::Yes
    } else if stx.stx_size == t.size
        && id.dev != t.id.dev
        && (t.overlay || may_be_overlay(look, stx))
    {
        Held::Maybe(OTHER_LAYER)
    } else {
        Held::No
    }
}

/// What a comparison says of a file of process `dir` that has the target's
/// device and inode number.
fn proven(dir: &Path, same: io::Result<bool>) -> Held {
    match same {
        Ok(true) => Held::Yes,
        Ok(false) => Held::Maybe(OTHER_FILE),
        Err(e) => {
            log::debug!("av: comparing the file of {}: {e}", dir.display());
            Held::Maybe(UNPROVED)
        }
    }
}

/// Whether the mount `stx` names is an overlay in the mount namespace of the
/// process; also true for a mount that is not listed there (a memfd, a mount
/// since detached).
fn may_be_overlay(look: &Look, stx: &libc::statx) -> bool {
    let id = stx.stx_mnt_id.to_string();
    look.on_overlay(|l| l.split(' ').next() == Some(id.as_str()))
        .unwrap_or(true)
}

/// What is known of a mapping whose device and inode are not the target's,
/// when the mapped file cannot be asked.
fn compare_unasked(look: &Look, dev: u64, t: &Target) -> Held {
    if t.overlay {
        // It can be the file below, on any file system.
        return Held::Unread;
    }
    let of_dev = |l: &str| {
        let (maj, min) = l.split(' ').nth(2)?.split_once(':')?;
        Some(encode_kernel_dev(maj.parse().ok()?, min.parse().ok()?))
    };
    match look.on_overlay(|l| of_dev(l) == Some(dev)) {
        Some(true) => Held::Maybe(UNREADABLE_OVERLAY),
        Some(false) => Held::No,
        None => Held::Unread,
    }
}

/// The first thread of `pid` that still has an `exe`: `/proc/<pid>` shows
/// none once the process's first thread has ended, whatever the others do.
/// Without one, what that says of the process. `tids` lists its threads.
fn live_thread(
    proc_root: &Path,
    pid: u32,
    until: Instant,
    tids: &mut dyn FnMut() -> io::Result<Vec<u32>>,
) -> Result<u32, Held> {
    let mut others = || match tids() {
        Ok(mut tids) => {
            tids.retain(|&tid| tid != pid);
            tids.sort_unstable();
            Ok(tids)
        }
        Err(e) if gone(&e) => Err(Held::Ended),
        Err(_) => Err(Held::Unread),
    };
    let listed = others()?;
    for &tid in &listed {
        if Instant::now() >= until {
            return Err(Held::Maybe(SLOW));
        }
        if !FileId::of(&proc_dir(proc_root, tid).join("exe")).is_err_and(|e| gone(&e)) {
            return Ok(tid);
        }
    }
    // One without an `exe` runs nothing any more. That is the end of all of
    // them if the list is the same after the look, and none has taken over
    // the pid by starting another program.
    let same = others()? == listed;
    let exe = proc_dir(proc_root, pid).join("exe");
    if same && statx_cached(&exe).as_ref().is_err_and(gone) {
        Err(Held::Ended)
    } else {
        Err(Held::Ending)
    }
}

/// Whether process `pid` holds `t`, by a look that is given up at `until`.
fn holds(proc_root: &Path, pid: u32, t: &Target, until: Instant) -> Held {
    let mut dir = proc_dir(proc_root, pid);
    let mut thread = None;
    if statx_cached(&dir.join("exe")).as_ref().is_err_and(gone) {
        let task = dir.join("task");
        match live_thread(proc_root, pid, until, &mut || pids(&task)) {
            Ok(tid) => {
                dir = proc_dir(proc_root, tid);
                thread = Some(task.join(tid.to_string()));
            }
            Err(none) => return none,
        }
    }
    let held = holds_in(&dir, t, until);
    // The number of a thread that ended can be another process's by now.
    if thread.is_some_and(|thread| !thread.exists()) {
        return Held::Ending;
    }
    // `maps` of a process that ends is cut short without an error.
    if held != Held::Yes && statx_cached(&dir.join("exe")).as_ref().is_err_and(gone) {
        return Held::Ending;
    }
    held
}

/// [`holds`], by what the folder `dir` of a process or thread shows.
fn holds_in(dir: &Path, t: &Target, until: Instant) -> Held {
    let look = Look::new(dir, until);
    // An `exe` that cannot be read (a user's own FUSE mount) is not on the
    // target's file system; `maps` still says what else is mapped.
    let exe = statx_cached(&dir.join("exe"));
    let mut held = exe.map_or(Held::No, |stx| compare(&look, &stx, t));
    if held == Held::Yes && t.overlay {
        // Not the mapping: a packed program unmaps its own file.
        let exe = fs::File::open(dir.join("exe"));
        let proc_root = dir.parent().unwrap_or(dir);
        held = proven(
            dir,
            exe.and_then(|f| frames::one_file(proc_root, &f, &t.file)),
        );
    }
    if held == Held::Yes {
        return held;
    }
    let (maps, all) = match look.lines("maps") {
        Ok(read) => read,
        Err(e) if gone(&e) => return Held::Ending,
        Err(_) => return Held::Unread,
    };
    let mut maps = parse_maps(&maps);
    maps.retain(|m| m.exec);
    // First those with the key of the target, which cost the least and say
    // the most.
    maps.sort_by_key(|m| m.key != t.key);
    for m in maps {
        if m.key == t.key && t.unique && !t.overlay {
            return Held::Yes;
        }
        // Another file of the same file system. On another one the inode
        // number says nothing: an overlay can show a number of its own.
        if m.key.dev == t.key.dev && m.key.ino != t.key.ino && !t.overlay {
            continue;
        }
        if look.over() {
            return Held::Maybe(SLOW);
        }
        // The key does not settle it: ask the mapped file itself.
        let link = dir.join(format!("map_files/{:x}-{:x}", m.start, m.end));
        let seen = match statx_cached(&link) {
            Ok(stx) => match compare(&look, &stx, t) {
                Held::Yes if t.overlay => {
                    let at = (m.start, m.end);
                    let same = frames::maps_file(dir, at, m.offset, &t.file, t.size);
                    proven(dir, same)
                }
                other => other,
            },
            Err(_) if m.key == t.key => Held::Maybe(UNREADABLE_MAPPING),
            // Unmapped since.
            Err(e) if gone(&e) => Held::No,
            Err(_) => compare_unasked(&look, m.key.dev, t),
        };
        match (seen, held) {
            (Held::Yes, _) => return seen,
            (Held::Maybe(_), Held::No | Held::Unread) | (Held::Unread, Held::No) => held = seen,
            _ => {}
        }
    }
    if !all {
        return Held::Maybe(SLOW);
    }
    if matches!(held, Held::No | Held::Unread) && t.script {
        held = has_open(&look, t).unwrap_or(held);
    }
    held
}

/// Whether the process has the target open; `None` if not.
fn has_open(look: &Look, t: &Target) -> Option<Held> {
    for fd in fs::read_dir(look.dir.join("fd")).ok()?.flatten() {
        if FileId::of(&fd.path()).is_ok_and(|id| id == t.id) {
            return Some(Held::Maybe(OPEN));
        }
        if look.over() {
            return Some(Held::Maybe(SLOW));
        }
    }
    None
}

/// What a search under `/proc` found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Found {
    pub holders: Vec<u32>,
    /// Hold it too, and why they are not killed ([`Never`]).
    pub spared: Vec<(u32, &'static str)>,
    /// May hold the file, and why.
    pub maybe: Vec<(u32, &'static str)>,
    /// Processes whose `/proc` entries could not be read.
    pub unread: u32,
    /// Of the last listing, when the time was over: the processes that had
    /// ended before the look at them, and those for which there was no time
    /// left.
    pub unseen: u32,
}

/// `<pid> (<why>)` for each, up to [`NAMED_MAX`].
fn named(pids: &[(u32, &'static str)]) -> Vec<String> {
    let mut parts: Vec<String> = pids
        .iter()
        .take(NAMED_MAX)
        .map(|(pid, why)| format!("{pid} ({why})"))
        .collect();
    if let Some(n) = pids.len().checked_sub(NAMED_MAX).filter(|&n| n > 0) {
        parts.push(format!("{n} more"));
    }
    parts
}

impl Found {
    /// The processes that are left alone though they hold the file or may
    /// hold it; `None` without any.
    pub fn undecided(&self) -> Option<String> {
        let mut maybe = named(&self.maybe);
        if self.unread > 0 {
            maybe.push(format!("{} that could not be read", self.unread));
        }
        let mut all: Vec<String> = [("hold", named(&self.spared)), ("may hold", maybe)]
            .into_iter()
            .filter(|(_, parts)| !parts.is_empty())
            .map(|(verb, parts)| {
                let parts = parts.join(", ");
                format!("process(es) that {verb} the file, not killed: {parts}")
            })
            .collect();
        if self.unseen > 0 {
            all.push(UNSETTLED.to_owned());
        }
        (!all.is_empty()).then(|| all.join("; "))
    }

    /// Whether all of [`Self::undecided`] is for lack of time.
    fn unsettled(&self) -> bool {
        let known = |why: &str| ![SLOW, ENDED].contains(&why);
        (self.unseen > 0 || !self.maybe.is_empty())
            && self.spared.is_empty()
            && self.unread == 0
            && !self.maybe.iter().any(|(_, why)| known(why))
    }
}

/// When process `pid` started, in clock ticks since the boot; `None` when it is
/// not there.
fn start_ticks(proc_root: &Path, pid: u32) -> Option<u64> {
    stat_start_ticks(&read_lossy(proc_dir(proc_root, pid).join("stat")).ok()?)
}

/// A search under `proc_root` for the processes that hold `t`.
struct Search<'a> {
    proc_root: &'a Path,
    t: &'a Target,
    never: &'a Never,
    until: Instant,
    /// What was seen of each process of the last listing, with its start: a pid
    /// can be given to another process.
    seen: HashMap<u32, (u64, Held)>,
}

impl<'a> Search<'a> {
    fn new(proc_root: &'a Path, t: &'a Target, never: &'a Never, until: Instant) -> Self {
        Self {
            proc_root,
            t,
            never,
            until,
            seen: HashMap::new(),
        }
    }

    /// Looks at each process that `list` gives and that was not looked at yet,
    /// and lists again, until there is a holder to kill or the search is
    /// settled: no process on the list had ended before the look at it. Twice
    /// in a row, because a listing goes up through the pids: where they begin
    /// again at the lowest meanwhile, it misses a process. Gives up when the
    /// time is over ([`Found::unseen`]).
    ///
    /// A process whose first look was cut off waits until then, or until
    /// [`SLOW_LIMIT`] is left, and is then looked at in full. The others come
    /// first, and `/proc` is listed again meanwhile.
    fn next(&mut self, list: &mut dyn FnMut() -> io::Result<Vec<u32>>) -> io::Result<Found> {
        let mut settled = 0;
        loop {
            let before = std::mem::take(&mut self.seen);
            let mut found = Found::default();
            for pid in list()? {
                if self.never.skip.contains(&pid) {
                    continue;
                }
                // Read before the look, so that it is never newer than that.
                let start = start_ticks(self.proc_root, pid);
                let known = before.get(&pid).filter(|(then, _)| Some(*then) == start);
                if let Some(&(then, held)) = known {
                    self.seen.insert(pid, (then, held));
                    self.count(pid, held, &mut found);
                    continue;
                }
                let now = Instant::now();
                if now >= self.until {
                    found.unseen += 1;
                    continue;
                }
                let until = self.until.min(now + LOOK_LIMIT);
                let held = holds(self.proc_root, pid, self.t, until);
                self.note(pid, start, held, &mut found);
            }
            settled = if found.unseen == 0 { settled + 1 } else { 0 };
            let now = Instant::now();
            let over = now >= self.until;
            if !found.holders.is_empty() && !over {
                // They are killed, then the rest is looked at.
                found.unseen = 0;
            }
            if !found.holders.is_empty() || (settled == 0 && over) {
                return Ok(found);
            }
            let in_full = !over && (settled == 2 || now + SLOW_LIMIT >= self.until);
            if in_full && self.look_in_full() {
                settled = 0;
            } else if settled == 2 {
                return Ok(found);
            }
        }
    }

    /// Looks again, with all the time that is left, at each process whose first
    /// look was cut off. Whether there was one.
    fn look_in_full(&mut self) -> bool {
        let slow = self
            .seen
            .iter()
            .filter(|(_, (_, h))| *h == Held::Maybe(SLOW));
        let mut slow: Vec<(u32, u64)> = slow.map(|(&pid, &(start, _))| (pid, start)).collect();
        slow.sort_unstable();
        for &(pid, start) in &slow {
            let held = holds(self.proc_root, pid, self.t, self.until);
            // One that ended meanwhile is a new one if it is still listed.
            self.seen.remove(&pid);
            if held != Held::Ending {
                self.seen.insert(pid, (start, held));
            }
        }
        !slow.is_empty()
    }

    /// Takes down what a look at `pid`, which started at `start`, showed.
    fn note(&mut self, pid: u32, start: Option<u64>, held: Held, found: &mut Found) {
        if start.is_none() || matches!(held, Held::Ended | Held::Ending) {
            found.unseen += 1;
        }
        if let Some(start) = start.filter(|_| held != Held::Ending) {
            self.seen.insert(pid, (start, held));
        }
        self.count(pid, held, found);
    }

    fn count(&self, pid: u32, held: Held, found: &mut Found) {
        match held {
            Held::No | Held::Ended => {}
            Held::Ending => found.maybe.push((pid, ENDED)),
            Held::Yes => match self.never.why(pid) {
                Some(why) => found.spared.push((pid, why)),
                None => found.holders.push(pid),
            },
            // A worker or a command that reads the file, to scan or hash it.
            Held::Maybe(OPEN) if self.never.own.contains(&pid) => {}
            Held::Maybe(why) => found.maybe.push((pid, why)),
            Held::Unread => found.unread += 1,
        }
    }
}

/// Every tgid under `proc_root` that runs `t` or has an executable mapping
/// of it, and those for which that is unknown. Skips kernel threads (no
/// `exe` link).
pub fn holders(proc_root: &Path, t: &Target, never: &Never) -> io::Result<Found> {
    let until = Instant::now() + SEARCH_LIMIT;
    Search::new(proc_root, t, never, until).next(&mut || pids(proc_root))
}

/// Whether `pid` runs `t` or has an executable mapping of it. With as much time
/// as a whole search, since one that was found has to be found again.
pub fn still_holds(proc_root: &Path, pid: u32, t: &Target) -> bool {
    holds(proc_root, pid, t, Instant::now() + SEARCH_LIMIT) == Held::Yes
}

/// What [`kill_holders`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KillOutcome {
    /// Signalled, and ended.
    pub killed: Vec<u32>,
    /// Holders that still run.
    pub remaining: Vec<u32>,
    /// Those of `remaining` that were signalled and had not ended yet.
    pub signalled: Vec<u32>,
    /// The processes that may hold the file or are never killed, by pid, or
    /// why there was no search.
    pub undecided: Option<String>,
    /// All of `undecided` is for lack of time. What was seen of a process before
    /// its time was over ([`SLOW`]) is not in it.
    pub unsettled: bool,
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

/// Whether the process of `fd` has ended by `deadline`.
fn ended(fd: &OwnedFd, deadline: Instant) -> bool {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd for the length given.
        let r = unsafe { libc::poll(&mut p, 1, left.as_millis() as libc::c_int) };
        if r > 0 {
            return true;
        }
        if r == 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return false;
        }
    }
}

/// For each candidate: `pidfd_open`, then a second look under `proc_root`,
/// with the process pinned, then `SIGKILL` through the pidfd. Returns the
/// pids that ended by `deadline`, and the others that were signalled, with
/// their pidfds. The second looks take up to [`SEARCH_LIMIT`] in all; what is
/// not seen again by then is not signalled, nor is pid 1.
pub fn kill_candidates(
    proc_root: &Path,
    candidates: &[u32],
    t: &Target,
    deadline: Instant,
) -> (Vec<u32>, Vec<(u32, OwnedFd)>) {
    let until = Instant::now() + SEARCH_LIMIT;
    let signalled: Vec<(u32, OwnedFd)> = candidates
        .iter()
        .copied()
        .filter(|&pid| pid != 1)
        .filter_map(|pid| {
            let fd = pidfd_open(pid).ok()?; // gone
            if holds(proc_root, pid, t, until) != Held::Yes {
                return None;
            }
            match pidfd_kill(&fd) {
                Ok(()) => Some((pid, fd)),
                Err(e) => {
                    if e.raw_os_error() != Some(libc::ESRCH) {
                        log::warn!("av: kill of holder {pid} failed: {e}");
                    }
                    None
                }
            }
        })
        .collect();
    let (killed, late): (Vec<_>, Vec<_>) = signalled
        .into_iter()
        .partition(|(_, fd)| ended(fd, deadline));
    (killed.into_iter().map(|(pid, _)| pid).collect(), late)
}

/// Looks once more at those that were signalled and had not ended, however
/// little time the search had left for them: each is named in `out`.
fn last_look(late: &[(u32, OwnedFd)], out: &mut KillOutcome) {
    let deadline = Instant::now() + LAST_LIMIT;
    for (pid, fd) in late {
        if ended(fd, deadline) {
            out.remaining.retain(|p| p != pid);
            out.signalled.retain(|p| p != pid);
            if !out.killed.contains(pid) {
                out.killed.push(*pid);
            }
        } else {
            for list in [&mut out.remaining, &mut out.signalled] {
                if !list.contains(pid) {
                    list.push(*pid);
                }
            }
        }
    }
}

/// Kills the processes that hold the file `fd` is open on, whose kernel key
/// is `key`: up to `passes` rounds of [`Search::next`] then
/// [`kill_candidates`] on `proc_root`, until a round finds none. `remaining` and
/// `undecided` are what the last round found; a process that was signalled is in
/// `killed` or in `remaining`, whatever that round found.
pub fn kill_holders(
    proc_root: &Path,
    fd: BorrowedFd,
    key: InodeKey,
    never: &Never,
    passes: u32,
) -> KillOutcome {
    let mut out = KillOutcome::default();
    let until = Instant::now() + SEARCH_LIMIT;
    let done = Target::new(fd, key)
        .and_then(|t| kill_rounds(proc_root, &t, never, passes, until, &mut out));
    if let Err(e) = done {
        out.undecided = Some(no_search(&e));
        out.unsettled = false;
    }
    if !out.remaining.is_empty() {
        log::warn!("av: still hold the file: {:?}", out.remaining);
    }
    if let Some(u) = &out.undecided {
        log::warn!("av: {u}");
    }
    out
}

/// [`KillOutcome::undecided`] without a search.
pub fn no_search(e: &io::Error) -> String {
    format!("searching for processes that hold the file: {e}")
}

fn kill_rounds(
    proc_root: &Path,
    t: &Target,
    never: &Never,
    passes: u32,
    until: Instant,
    out: &mut KillOutcome,
) -> io::Result<()> {
    let mut search = Search::new(proc_root, t, never, until);
    let mut late = Vec::new();
    let mut pass = 0;
    let done = loop {
        let found = match search.next(&mut || pids(proc_root)) {
            Ok(found) => found,
            Err(e) => break Err(e),
        };
        let again = Instant::now() + SEARCH_LIMIT;
        let hold = |&pid: &u32| holds(proc_root, pid, t, again) == Held::Yes;
        let spared = found.spared.iter().map(|(pid, _)| *pid);
        let now: Vec<u32> = found.holders.iter().copied().chain(spared).collect();
        // Without time for a look at each, those of the round before count too.
        out.remaining
            .retain(|pid| found.unseen > 0 && !now.contains(pid) && hold(pid));
        out.remaining.extend(now);
        out.undecided = found.undecided();
        out.unsettled = found.unsettled();
        if pass == passes && !found.holders.is_empty() && out.undecided.is_none() {
            out.undecided = Some(UNSETTLED.to_owned());
            out.unsettled = true;
        }
        if found.holders.is_empty() || pass == passes {
            break Ok(());
        }
        // Half of the time that is left: one that is slow to end does not keep
        // the search from the others.
        let wait = until.saturating_duration_since(Instant::now()) / 2;
        let deadline = Instant::now() + wait;
        let (killed, not_yet) = kill_candidates(proc_root, &found.holders, t, deadline);
        late.extend(not_yet);
        out.remaining.retain(|pid| !killed.contains(pid));
        if killed.is_empty() && !found.holders.iter().any(hold) && Instant::now() < until {
            // They ended before the signal: go on with the search.
            search.seen.retain(|pid, _| !found.holders.contains(pid));
            continue;
        }
        out.killed.extend(killed);
        // What was looked at before can have started the program since.
        search.seen.clear();
        pass += 1;
    };
    last_look(&late, out);
    done
}

/// The processes that are never killed, besides pid 1. One that holds the file
/// is reported instead, except this daemon or command itself.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Never {
    /// This process, and the running daemon: not looked at.
    pub skip: Vec<u32>,
    /// The others that run the trueroot binary: workers, another command.
    pub own: Vec<u32>,
    /// The daemon's pid by `status.json`, when that process runs something
    /// else: the file is old, or the daemon runs the binary of before an
    /// update.
    pub claimed: Option<u32>,
}

impl Never {
    /// Under `proc_root`, for the process `me`. `own_exe` is the trueroot
    /// binary, `daemon` the pid in `status.json`.
    pub fn find(
        proc_root: &Path,
        own_exe: io::Result<FileId>,
        me: u32,
        daemon: Option<u32>,
    ) -> Self {
        let mut own = Vec::new();
        if let Ok(exe) = own_exe {
            own = pids(proc_root).unwrap_or_default();
            own.retain(|&pid| {
                FileId::of(&proc_dir(proc_root, pid).join("exe")).is_ok_and(|e| e == exe)
            });
        }
        let daemon = daemon.filter(|&pid| pid != me);
        let (running, claimed) = match daemon {
            Some(pid) if own.contains(&pid) => (Some(pid), None),
            other => (None, other),
        };
        let skip: Vec<u32> = running.into_iter().chain([me]).collect();
        own.retain(|pid| !skip.contains(pid));
        Self { skip, own, claimed }
    }

    /// Of the running process.
    pub fn here(proc_root: &Path, daemon: Option<u32>) -> Self {
        let own_exe = FileId::of(&proc_root.join("self/exe"));
        Self::find(proc_root, own_exe, std::process::id(), daemon)
    }

    /// Why `pid` is not killed.
    fn why(&self, pid: u32) -> Option<&'static str> {
        if self.own.contains(&pid) {
            Some(OWN)
        } else if pid == 1 {
            Some(INIT)
        } else {
            (self.claimed == Some(pid)).then_some(CLAIMED)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::thread::JoinHandle;

    use super::*;

    const LINE: &str = "7f0000000000-7f0000001000";
    /// The device of the overlay in [`MOUNTS`], as `maps` prints it.
    const OVERLAY_DEV: &str = "00:4d";
    const MOUNTS: &str = "\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw
90 22 0:77 / /merged rw,relatime - overlay overlay rw,xino=on
";

    /// No process has this pid: the kernel gives out none above 2^22.
    const NOBODY: u32 = 1 << 23;

    /// A folder that stands for `/proc`, and a file that is looked for.
    struct Fake {
        dir: tempfile::TempDir,
        file: PathBuf,
        t: Target,
    }

    impl Fake {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("lib.so");
            fs::write(&file, b"\x7fELF, and more").unwrap();
            let f = fs::File::open(&file).unwrap();
            let key = InodeKey {
                dev: encode_kernel_dev(259, 2),
                ino: f.metadata().unwrap().ino(),
            };
            let mut t = Target::new(f.as_fd(), key).unwrap();
            // Whatever the test's own folder is on.
            (t.unique, t.overlay) = (true, false);
            Self { dir, file, t }
        }

        fn root(&self) -> PathBuf {
            self.dir.path().join("proc")
        }

        /// Process 100: it runs `exe` and has one executable mapping, of the
        /// file `dev` and `ino` name in `maps`, whose link leads to `link`.
        fn maps(&self, exe: &Path, dev: &str, ino: u64, link: Option<&Path>) {
            let d = self.root().join("100");
            fs::create_dir_all(d.join("map_files")).unwrap();
            symlink(exe, d.join("exe")).unwrap();
            let line = format!("{LINE} r-xp 00000000 {dev} {ino} /x\n");
            fs::write(d.join("maps"), line).unwrap();
            if let Some(to) = link {
                symlink(to, d.join("map_files").join(LINE)).unwrap();
            }
            self.starts(100, 1);
        }

        /// Process `pid` has started `ticks` after the boot.
        fn starts(&self, pid: u32, ticks: u64) {
            let stat = format!("{pid} (a) b) S {}{ticks} 0\n", "0 ".repeat(18));
            fs::write(self.root().join(pid.to_string()).join("stat"), stat).unwrap();
        }

        /// Process 100 is process `pid` from now on.
        fn is_now(&self, pid: u32) {
            fs::rename(self.root().join("100"), self.root().join(pid.to_string())).unwrap();
        }

        fn maps_of(&self, pid: u32) -> PathBuf {
            self.root().join(format!("{pid}/maps"))
        }

        fn mounts(&self) {
            fs::write(self.root().join("100/mountinfo"), MOUNTS).unwrap();
        }

        fn other(&self, content: &[u8]) -> PathBuf {
            let p = self.dir.path().join("other");
            fs::write(&p, content).unwrap();
            p
        }

        fn says(&self) -> Held {
            self.says_by(Instant::now() + SEARCH_LIMIT)
        }

        fn says_by(&self, until: Instant) -> Held {
            holds(&self.root(), 100, &self.t, until)
        }
    }

    /// `xino=on` puts the layer into the inode number `maps` shows. The mapped
    /// file is asked: it has the size, on another device.
    #[test]
    fn a_mapping_on_an_overlay_is_seen_under_another_inode_number() {
        let mut f = Fake::new();
        let ino = f.t.key.ino | 1 << 63;
        // Stands for the file as the overlay shows it.
        let shown = f.other(&fs::read(&f.file).unwrap());
        f.t.id.dev.1 += 1;
        f.maps(Path::new("/dev/null"), OVERLAY_DEV, ino, Some(&shown));
        assert_eq!(f.says(), Held::Maybe(OTHER_LAYER));
        fs::write(&shown, "another size").unwrap();
        assert_eq!(f.says(), Held::No);
    }

    /// Without root the link of a mapping cannot be followed.
    #[test]
    fn a_mapping_that_cannot_be_asked_for_counts_by_its_mount() {
        let mut f = Fake::new();
        let (null, ino) = (Path::new("/dev/null"), f.t.key.ino | 1 << 63);
        // A link to itself: an error that is not "gone".
        let looped = f.root().join("100/map_files").join(LINE);
        f.maps(null, OVERLAY_DEV, ino, Some(&looped));
        assert_eq!(f.says(), Held::Unread, "a mount that is not listed");
        f.mounts();
        assert_eq!(f.says(), Held::Maybe(UNREADABLE_OVERLAY));
        let line = format!("{LINE} r-xp 00000000 103:03 {ino} /x\n");
        fs::write(f.root().join("100/maps"), &line).unwrap();
        assert_eq!(f.says(), Held::Unread, "not listed either");
        let line = format!("{LINE} r-xp 00000000 103:02 {ino} /x\n");
        fs::write(f.root().join("100/maps"), &line).unwrap();
        assert_eq!(f.says(), Held::No, "another file of the same file system");
        // That one may be the file below the target.
        f.t.overlay = true;
        assert_eq!(f.says(), Held::Unread);
    }

    /// Two files with one inode number, on two file systems: not one file.
    #[test]
    fn an_inode_number_alone_is_no_match() {
        let mut f = Fake::new();
        f.t.id.dev.1 += 1;
        f.t.size += 1;
        f.maps(&f.file, "103:03", f.t.key.ino, Some(&f.file));
        assert_eq!(f.says(), Held::No);
        f.t.id.dev.1 -= 1;
        assert_eq!(f.says(), Held::Yes, "the test's own check");
    }

    /// On btrfs two subvolumes can each have a file with the same key. Only
    /// the mapped file can tell which one it is.
    #[test]
    fn a_key_that_is_not_unique_is_no_match() {
        let mut f = Fake::new();
        let (null, ino) = (Path::new("/dev/null"), f.t.key.ino);
        f.t.unique = false;
        let twin = f.other(b"\x7fELF of the same key");
        f.maps(null, "103:02", ino, Some(&twin));
        assert_eq!(f.says(), Held::No);
        let link = f.root().join("100/map_files").join(LINE);
        fs::remove_file(&link).unwrap();
        // Nothing to ask: it may be the target.
        assert_eq!(f.says(), Held::Maybe(UNREADABLE_MAPPING));
        assert!(
            !still_holds(&f.root(), 100, &f.t),
            "maybe is no reason to kill"
        );
        symlink(&f.file, &link).unwrap();
        assert_eq!(f.says(), Held::Yes);
        assert!(still_holds(&f.root(), 100, &f.t));
    }

    /// On an overlay two files can have one device and inode number. The
    /// process that runs or maps the other one is named, not killed.
    #[test]
    fn a_number_alone_is_no_proof_on_an_overlay() {
        for runs_it in [true, false] {
            let mut f = Fake::new();
            let twin = f.other(b"\x7fELF of the same number");
            f.t.overlay = true;
            f.t.id = FileId::of(&twin).unwrap();
            let exe = if runs_it {
                &twin
            } else {
                Path::new("/dev/null")
            };
            f.maps(exe, OVERLAY_DEV, f.t.id.ino, Some(&twin));
            assert!(matches!(f.says(), Held::Maybe(_)), "{runs_it}");
            assert!(!still_holds(&f.root(), 100, &f.t), "{runs_it}");
            // Where the number is proof enough.
            f.t.overlay = false;
            assert_eq!(f.says(), Held::Yes, "the test's own check");
        }
    }

    /// Whoever reads `path` waits for someone who writes it.
    fn fifo(path: &Path) {
        let path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: `path` is a NUL-terminated string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    /// The writing end of the pipe at `path`, once the search reads it. Fails
    /// where it never does, which would hold up the test for good.
    fn writer(path: &Path) -> fs::File {
        use std::os::unix::fs::OpenOptionsExt;
        let end = Instant::now() + 5 * SEARCH_LIMIT;
        let mut o = fs::OpenOptions::new();
        o.write(true).custom_flags(libc::O_NONBLOCK);
        let w = loop {
            match o.open(path) {
                Ok(w) => break w,
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("nobody reads {}: {e}", path.display()),
            }
        };
        // SAFETY: plain syscall on a descriptor of this function.
        assert_eq!(unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETFL, 0) }, 0);
        w
    }

    /// The next look at `maps` of a process gets what is in it now, but not before
    /// `then` is done. The looks after that one find the file as `then` leaves it.
    fn held_up(maps: &Path, then: impl FnOnce(&Path) + Send + 'static) -> JoinHandle<()> {
        let (maps, text) = (maps.to_owned(), fs::read(maps).unwrap());
        fs::remove_file(&maps).unwrap();
        fifo(&maps);
        std::thread::spawn(move || {
            let mut w = writer(&maps);
            fs::remove_file(&maps).unwrap();
            fs::write(&maps, &text).unwrap();
            then(&maps);
            io::Write::write_all(&mut w, &text).unwrap();
        })
    }

    /// The next look at `maps` lasts until `until`.
    fn held_up_until(maps: &Path, until: Instant) -> JoinHandle<()> {
        held_up(maps, move |_| {
            std::thread::sleep(until.saturating_duration_since(Instant::now()));
        })
    }

    /// The kernel cuts `maps` of a process that ends short, without an error.
    /// Here it ends while its `maps` is read.
    #[test]
    fn a_process_that_ends_during_the_look_is_not_cleared() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        assert_eq!(f.says(), Held::No, "the test's own check");
        let (exe, maps) = (f.root().join("100/exe"), f.root().join("100/maps"));
        fs::remove_file(&maps).unwrap();
        fifo(&maps);
        let end = std::thread::spawn(move || {
            let _maps = fs::OpenOptions::new().write(true).open(maps).unwrap();
            fs::remove_file(exe).unwrap();
        });
        assert_eq!(f.says(), Held::Ending);
        end.join().unwrap();
    }

    #[test]
    fn a_look_at_the_content_without_an_answer_is_no_proof() {
        let dir = Path::new("/proc/self");
        let e = || Err(io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(proven(dir, Ok(true)), Held::Yes);
        assert_eq!(proven(dir, Ok(false)), Held::Maybe(OTHER_FILE));
        assert_eq!(proven(dir, e()), Held::Maybe(UNPROVED));
    }

    /// Another file on another device, which has to be asked for.
    const OTHER: &str = "7f0000000000-7f0000001000 r-xp 00000000 103:09 7 /other\n";

    /// However many mappings there are, the key of the target counts first, and
    /// without time for the others the answer is not "no".
    #[test]
    fn a_look_without_time_is_no_answer() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        let maps = |text: String| fs::write(f.root().join("100/maps"), text).unwrap();
        let ours = format!("{LINE} r-xp 00000000 103:02 {} /x\n", f.t.key.ino);
        let steps = |n| OTHER.repeat(n * READ_STEP as usize / OTHER.len());
        let now = Instant::now;
        maps(OTHER.repeat(9));
        assert_eq!(f.says_by(now()), Held::Maybe(SLOW));
        assert_eq!(f.says(), Held::No, "the test's own check");
        maps(OTHER.repeat(9) + &ours);
        assert_eq!(f.says_by(now()), Held::Yes);
        maps(steps(2) + &ours);
        assert_eq!(f.says_by(now()), Held::Maybe(SLOW));
        assert_eq!(f.says(), Held::Yes);
    }

    /// Where the time ends within a line, half of an inode number is no number.
    #[test]
    fn a_line_that_was_read_in_part_does_not_count() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        let half = format!("{LINE} r-xp 00000000 103:02 {}", f.t.key.ino);
        let pad = READ_STEP as usize - half.len() - 1;
        let maps = |rest: &str| {
            let text = format!("{}\n{half}{rest}", "x".repeat(pad));
            fs::write(f.root().join("100/maps"), text).unwrap();
        };
        maps("7 /x\n");
        assert_eq!(f.says_by(Instant::now()), Held::Maybe(SLOW));
        assert_eq!(f.says(), Held::No);
        maps(" /x\n");
        assert_eq!(f.says(), Held::Yes, "the test's own check");
    }

    #[test]
    fn a_script_among_more_open_files_than_there_is_time_for() {
        let mut f = Fake::new();
        f.t.script = true;
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        fs::write(f.root().join("100/maps"), "").unwrap();
        let fds = f.root().join("100/fd");
        fs::create_dir(&fds).unwrap();
        symlink("/dev/null", fds.join("3")).unwrap();
        symlink("/dev/null", fds.join("4")).unwrap();
        assert_eq!(f.says_by(Instant::now()), Held::Maybe(SLOW));
        assert_eq!(f.says(), Held::No);
        symlink(&f.file, fds.join("5")).unwrap();
        assert_eq!(f.says(), Held::Maybe(OPEN));
    }

    /// The second looks at the processes that were found have one limit in all,
    /// as long as that of a whole search, and not one each.
    #[test]
    fn the_second_looks_share_one_limit() {
        let mut f = Fake::new();
        let mut child = sleeper();
        slow(&mut f);
        f.is_now(child.id());
        let start = Instant::now();
        let (killed, late) = kill_candidates(&f.root(), &[child.id(); 3], &f.t, start);
        let took = start.elapsed();
        child.kill().unwrap();
        child.wait().unwrap();
        println!("three second looks took {took:?}");
        assert!(killed.is_empty() && late.is_empty());
        assert!(took >= SEARCH_LIMIT, "the test's own check: {took:?}");
        assert!(took < 2 * SEARCH_LIMIT, "{took:?}");
    }

    /// The time is over when the holder is found, and so when it is killed.
    #[test]
    fn a_process_that_is_killed_after_the_time_is_over_is_named() {
        use std::os::unix::process::ExitStatusExt;
        let f = Fake::new();
        let mut child = sleeper();
        let pid = child.id();
        // Gone when the process is.
        let exe = PathBuf::from(format!("/proc/{pid}/exe"));
        f.maps(&exe, "103:02", f.t.key.ino, None);
        f.is_now(pid);
        // The first look at its `maps` has to wait until then.
        let until = Instant::now() + SEARCH_LIMIT;
        let look = held_up_until(&f.maps_of(pid), until);
        let mut out = KillOutcome::default();
        kill_rounds(&f.root(), &f.t, &Never::default(), 5, until, &mut out).unwrap();
        look.join().unwrap();
        let end = child.wait().unwrap();
        assert_eq!(end.signal(), Some(libc::SIGKILL), "the test's own check");
        let named: Vec<u32> = out.killed.iter().chain(&out.remaining).copied().collect();
        assert_eq!(named, [pid], "{out:?}");
    }

    /// A round that found a holder stopped at that listing, so the last one says
    /// nothing of the others on it, also when the holder ends after all.
    #[test]
    fn a_last_round_that_found_a_holder_has_not_settled() {
        let f = Fake::new();
        f.maps(&f.file, "103:02", 1, None);
        let until = Instant::now() + SEARCH_LIMIT;
        let mut out = KillOutcome::default();
        // No round is left to kill it in.
        kill_rounds(&f.root(), &f.t, &Never::default(), 0, until, &mut out).unwrap();
        assert_eq!(out.remaining, [100], "the test's own check");
        assert_eq!(out.undecided.as_deref(), Some(UNSETTLED));
    }

    /// A holder that got no signal is still one that is left when the next round has
    /// no time for a look at it.
    #[test]
    fn a_holder_that_the_last_round_did_not_come_to_is_still_left() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", f.t.key.ino, None);
        f.is_now(NOBODY);
        let until = Instant::now() + SEARCH_LIMIT;
        let look = held_up_until(&f.maps_of(NOBODY), until);
        let mut out = KillOutcome::default();
        kill_rounds(&f.root(), &f.t, &Never::default(), 5, until, &mut out).unwrap();
        look.join().unwrap();
        let undecided = out.undecided.as_deref();
        assert_eq!(undecided, Some(UNSETTLED), "the test's own check");
        assert_eq!(out.remaining, [NOBODY]);
    }

    /// What is known of the others is said after a last round that found a holder
    /// too, and is no lack of time.
    #[test]
    fn a_last_round_that_found_a_holder_names_who_may_hold_it() {
        let mut f = Fake::new();
        let (null, shown) = (Path::new("/dev/null"), f.other(&fs::read(&f.file).unwrap()));
        f.t.id.dev.1 += 1;
        f.maps(&shown, "103:02", 1, None);
        f.is_now(101);
        f.maps(null, "103:02", f.t.key.ino, None);
        let until = Instant::now() + SEARCH_LIMIT;
        let mut out = KillOutcome::default();
        // No round is left to kill it in.
        kill_rounds(&f.root(), &f.t, &Never::default(), 0, until, &mut out).unwrap();
        assert_eq!(out.remaining, [100], "the test's own check");
        let why = format!("process(es) that may hold the file, not killed: 101 ({OTHER_LAYER})");
        assert_eq!((out.undecided, out.unsettled), (Some(why), false));
    }

    /// The kill can take a while, and a process that did not hold the file before
    /// can do so after it.
    #[test]
    fn a_process_that_holds_the_file_since_the_look_at_it_is_found_after_a_kill() {
        let f = Fake::new();
        let mut child = sleeper();
        let pid = child.id();
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        f.is_now(NOBODY);
        // Gone when the process is.
        let exe = PathBuf::from(format!("/proc/{pid}/exe"));
        f.maps(&exe, "103:02", f.t.key.ino, None);
        f.is_now(pid);
        let holds_it = fs::read(f.maps_of(pid)).unwrap();
        let other = f.maps_of(NOBODY);
        // The second look, before the signal, comes after the look at all others.
        let looks = held_up(&f.maps_of(pid), move |maps| {
            held_up(maps, move |_| fs::write(other, holds_it).unwrap());
        });
        let until = Instant::now() + SEARCH_LIMIT;
        let mut out = KillOutcome::default();
        let done = kill_rounds(&f.root(), &f.t, &Never::default(), 5, until, &mut out);
        child.kill().unwrap();
        child.wait().unwrap();
        looks.join().unwrap();
        done.unwrap();
        assert_eq!(out.killed, [pid], "the test's own check");
        assert_eq!(out.remaining, [NOBODY]);
    }

    /// A process that no longer holds the file when it is to be killed is looked at
    /// again, not taken for a holder until the time is over.
    #[test]
    fn a_holder_that_is_none_any_more_does_not_keep_the_search_open() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", f.t.key.ino, None);
        f.is_now(NOBODY);
        let look = held_up(&f.maps_of(NOBODY), |maps| fs::write(maps, "").unwrap());
        let until = Instant::now() + SEARCH_LIMIT;
        let mut out = KillOutcome::default();
        kill_rounds(&f.root(), &f.t, &Never::default(), 5, until, &mut out).unwrap();
        look.join().unwrap();
        assert_eq!(out, KillOutcome::default());
        assert!(Instant::now() < until, "the search took all its time");
    }

    /// What there was no time for is told from what is known of a process. One
    /// of the second kind is enough.
    #[test]
    fn only_a_lack_of_time_is_unsettled() {
        let found = |why: &[&'static str], unread, unseen| Found {
            maybe: why.iter().map(|why| (7, *why)).collect(),
            unread,
            unseen,
            ..Found::default()
        };
        for time in [
            found(&[], 0, 1),
            found(&[SLOW], 0, 0),
            found(&[ENDED, SLOW], 0, 2),
        ] {
            assert!(time.undecided().is_some() && time.unsettled(), "{time:?}");
            let spared = Found {
                spared: vec![(1, INIT)],
                ..time
            };
            assert!(!spared.unsettled(), "{spared:?}");
        }
        assert!(!found(&[], 0, 0).unsettled(), "nothing is undecided");
        assert!(!found(&[], 1, 1).unsettled(), "one could not be read");
        for known in [
            OTHER_LAYER,
            UNREADABLE_MAPPING,
            UNREADABLE_OVERLAY,
            OTHER_FILE,
            UNPROVED,
            OPEN,
        ] {
            let both = found(&[SLOW, known], 0, 1);
            assert!(!both.unsettled(), "{both:?}");
        }
    }

    /// The kill says it of its last search, also when that one stopped at a
    /// holder.
    #[test]
    fn a_kill_says_that_its_last_search_did_not_settle() {
        let kill = |holder: bool, limit| {
            let f = Fake::new();
            let exe = holder.then(|| f.file.clone());
            f.maps(&exe.unwrap_or("/dev/null".into()), "103:02", 1, None);
            let until = Instant::now() + limit;
            let mut out = KillOutcome::default();
            kill_rounds(&f.root(), &f.t, &Never::default(), 0, until, &mut out).unwrap();
            (out.undecided.as_deref() == Some(UNSETTLED), out.unsettled)
        };
        let none = Duration::ZERO;
        assert_eq!(kill(true, none), (true, true), "no time to look at it");
        assert_eq!(kill(true, SEARCH_LIMIT), (true, true), "no round is left");
        assert_eq!(kill(false, SEARCH_LIMIT), (false, false));
    }

    /// Threads that were traced can stay listed after their end.
    #[test]
    fn threads_that_all_ended_are_the_end_of_the_process() {
        let f = Fake::new();
        let soon = Instant::now() + SEARCH_LIMIT;
        let says = |lists: [&[u32]; 2], until| {
            let mut lists = lists.into_iter();
            let mut tids = || Ok(lists.next().unwrap().to_vec());
            live_thread(&f.root(), 100, until, &mut tids)
        };
        assert_eq!(
            says([&[100, 101, 102], &[102, 101, 100]], soon),
            Err(Held::Ended)
        );
        assert_eq!(says([&[100], &[100]], soon), Err(Held::Ended));
        // The list is another one after the look.
        assert_eq!(says([&[100, 101], &[100, 102]], soon), Err(Held::Ending));
        assert_eq!(says([&[100, 101], &[100]], soon), Err(Held::Ending));
        let slow = Err(Held::Maybe(SLOW));
        assert_eq!(says([&[100, 101], &[100, 101]], Instant::now()), slow);
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        fs::rename(f.root().join("100"), f.root().join("102")).unwrap();
        assert_eq!(says([&[100, 101, 102], &[]], soon), Ok(102));
    }

    /// Such a thread takes over the pid, and the start time with it.
    #[test]
    fn a_thread_that_starts_another_program_is_not_the_end_of_the_process() {
        let f = Fake::new();
        let mut tids = || {
            if !f.root().join("100").exists() {
                f.maps(&f.file, "103:02", 1, None);
            }
            Ok(vec![100])
        };
        let soon = Instant::now() + SEARCH_LIMIT;
        let none = live_thread(&f.root(), 100, soon, &mut tids);
        assert_eq!(none, Err(Held::Ending));
        assert_eq!(f.says(), Held::Yes, "the test's own check");
    }

    /// The first thread has ended, and the one that is looked at does so
    /// meanwhile: another process can have its number by now.
    #[test]
    fn a_number_that_is_no_longer_a_thread_of_the_process_says_nothing() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", f.t.key.ino, None);
        fs::rename(f.root().join("100"), f.root().join("101")).unwrap();
        let task = f.root().join("100/task/101");
        fs::create_dir_all(&task).unwrap();
        assert_eq!(f.says(), Held::Yes, "the test's own check");
        let maps = f.root().join("101/maps");
        let text = fs::read(&maps).unwrap();
        fs::remove_file(&maps).unwrap();
        fifo(&maps);
        let end = std::thread::spawn(move || {
            let mut maps = fs::OpenOptions::new().write(true).open(maps).unwrap();
            fs::remove_dir(task).unwrap();
            io::Write::write_all(&mut maps, &text).unwrap();
        });
        assert_eq!(f.says(), Held::Ending);
        end.join().unwrap();
    }

    /// Searches the listings that `list` gives, which have to end the search: the
    /// time is only for a test that fails. Returns how many there were too.
    fn search(f: &Fake, list: impl FnMut(u32) -> Vec<u32>) -> (Found, u32) {
        search_until(f, Instant::now() + 30 * SEARCH_LIMIT, list)
    }

    fn search_until(
        f: &Fake,
        until: Instant,
        mut list: impl FnMut(u32) -> Vec<u32>,
    ) -> (Found, u32) {
        let mut n = 0;
        let never = Never::default();
        let root = f.root();
        let mut search = Search::new(&root, &f.t, &never, until);
        let found = search.next(&mut || {
            n += 1;
            Ok(list(n))
        });
        (found.unwrap(), n)
    }

    #[test]
    fn a_search_without_time_left_does_not_say_that_nobody_holds_it() {
        let f = Fake::new();
        f.maps(&f.file, "103:02", 1, None);
        let (found, n) = search_until(&f, Instant::now(), |_| vec![100]);
        assert_eq!((found.unseen, found.holders.len(), n), (1, 0, 1));
        assert_eq!(found.undecided().as_deref(), Some(UNSETTLED));
        assert_eq!(search(&f, |_| vec![100]).0.holders, [100]);
    }

    #[test]
    fn a_search_that_always_comes_too_late_says_so() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        // Only the time ends these. However late they start, they end after it.
        let soon = || Instant::now() + Duration::from_millis(100);
        // One process on each listing is gone when looked at.
        let until = soon();
        let (found, n) = search_until(&f, until, |n| vec![100, 200 + n]);
        let over = Instant::now() >= until;
        assert!(found.unseen > 0 && over, "{found:?}, {n}");
        assert_eq!(found.undecided().as_deref(), Some(UNSETTLED));
        // The same where the pid was on the list before.
        for lists in [[100, 200], [200, 200]] {
            let (found, _) = search_until(&f, soon(), |n| vec![lists[n as usize % 2]]);
            assert_eq!(found.undecided().as_deref(), Some(UNSETTLED));
        }
    }

    #[test]
    fn a_process_that_ended_long_ago_does_not_keep_the_search_open() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        // Zombies and kernel threads: listed, without an `exe`.
        for pid in [2, 3] {
            let task = f.root().join(format!("{pid}/task/{pid}"));
            fs::create_dir_all(task).unwrap();
            f.starts(pid, 1);
        }
        let (found, n) = search(&f, |_| vec![2, 3, 100]);
        assert_eq!((found, n), (Found::default(), 3));
        // One listing without a new process is not enough.
        let (found, n) = search(&f, |n| match n {
            1 | 3 => vec![100, 200 + n],
            _ => vec![100],
        });
        assert_eq!((found, n), (Found::default(), 5));
    }

    /// Between two listings the process ended and another one got its pid.
    #[test]
    fn a_pid_that_another_process_has_by_now_is_looked_at_again() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        let (found, _) = search(&f, |n| {
            if n == 2 {
                fs::remove_dir_all(f.root().join("100")).unwrap();
                f.maps(&f.file, "103:02", 1, None);
                f.starts(100, 2);
            }
            vec![100]
        });
        assert_eq!(found.holders, [100]);
    }

    #[test]
    fn a_holder_that_a_later_listing_shows_is_found() {
        let f = Fake::new();
        f.maps(&f.file, "103:02", f.t.key.ino, None);
        let (found, n) = search(&f, |n| if n < 4 { vec![200 + n] } else { vec![100, 204] });
        assert_eq!((found.holders.as_slice(), n), (&[100][..], 4));
        assert_eq!(found.undecided(), None, "it is killed, then looked again");
    }

    /// The time ended with the look at the holder. The other process was not looked
    /// at, and the search says so.
    #[test]
    fn a_holder_that_is_found_too_late_does_not_make_the_others_seen() {
        let f = Fake::new();
        let null = Path::new("/dev/null");
        f.maps(null, "103:02", 1, None);
        f.is_now(200);
        f.maps(null, "103:02", f.t.key.ino, None);
        let until = Instant::now() + SEARCH_LIMIT;
        let look = held_up_until(&f.maps_of(100), until);
        let (found, _) = search_until(&f, until, |_| vec![100, 200]);
        look.join().unwrap();
        assert_eq!((found.holders.as_slice(), found.unseen), (&[100][..], 1));
    }

    /// A process of this test that may be killed.
    fn sleeper() -> std::process::Child {
        let mut c = std::process::Command::new("sleep");
        c.arg("60").spawn().unwrap()
    }

    /// Process 100 is one whose look is cut off.
    fn slow(f: &mut Fake) {
        let shown = f.other(&fs::read(&f.file).unwrap());
        f.t.id.dev.1 += 1;
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        // The files that a look at it reads.
        let own = f.root().join("100");
        fs::write(own.join("maps"), OTHER.repeat(50_000)).unwrap();
        fs::write(own.join("mountinfo"), MOUNTS.repeat(8_000)).unwrap();
        let range = OTHER.split(' ').next().unwrap();
        symlink(&shown, own.join("map_files").join(range)).unwrap();
    }

    /// The look at process 100 is cut off, and the listings go on: the holder
    /// that only the fourth one shows is found. Where process 100 is alone, it is
    /// named as one that was not looked at to the end.
    #[test]
    fn a_slow_process_does_not_keep_the_search_from_the_others() {
        let mut f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", f.t.key.ino, None);
        f.is_now(300);
        slow(&mut f);
        assert_eq!(f.says(), Held::Maybe(SLOW), "the test's own check");
        let soon = || Instant::now() + SEARCH_LIMIT;
        let (found, n) = search_until(&f, soon(), |n| match n {
            1..=3 => vec![100, 200 + n],
            _ => vec![100, 300],
        });
        assert_eq!((found.holders.as_slice(), n), (&[300][..], 4), "{found:?}");
        // Alone it is named all the same, and the search ends.
        let (found, _) = search_until(&f, soon(), |_| vec![100]);
        assert_eq!((found.maybe, found.unseen), (vec![(100, SLOW)], 0));
    }

    /// Process 100 maps the file. The first look at it is cut off, and the
    /// second one sees all of `maps`.
    fn slow_at_first(f: &mut Fake) -> std::thread::JoinHandle<()> {
        // Its links have to be followed, in the order of the mappings.
        f.t.unique = false;
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        let (own, file) = (f.root().join("100"), f.file.clone());
        let last = "7f0000002000-7f0000003000";
        symlink(file, own.join("map_files").join(last)).unwrap();
        let first = OTHER.repeat(READ_STEP as usize / OTHER.len() + 1);
        let last = format!("{last} r-xp 00000000 103:09 8 /last\n");
        let (maps, whole) = (own.join("maps"), own.join("whole"));
        fs::write(&whole, format!("{first}{last}")).unwrap();
        fs::remove_file(&maps).unwrap();
        fifo(&maps);
        std::thread::spawn(move || {
            let mut w = writer(&maps);
            fs::rename(whole, &maps).unwrap();
            // Nobody may read any more, from here on.
            let _ = io::Write::write_all(&mut w, first.as_bytes());
            std::thread::sleep(3 * LOOK_LIMIT);
            let _ = io::Write::write_all(&mut w, last.as_bytes());
        })
    }

    /// Those whose first look was cut off are looked at in full: once the
    /// others are known, and also if that never comes about.
    #[test]
    fn a_slow_process_is_looked_at_in_full_in_the_end() {
        for busy in [false, true] {
            let mut f = Fake::new();
            let writer = slow_at_first(&mut f);
            let start = Instant::now();
            let (found, n) = search_until(&f, start + SEARCH_LIMIT, |n| match busy {
                true => vec![100, 200 + n],
                false => vec![100],
            });
            let took = start.elapsed();
            writer.join().unwrap();
            println!("busy {busy}: {n} listings, {took:?}");
            assert_eq!(found.holders, [100], "busy {busy}: {found:?}");
            assert!(took < SEARCH_LIMIT, "busy {busy}: {took:?}");
        }
    }

    /// Whoever runs the test may read every file, so `maps` is a folder here.
    #[test]
    fn a_process_that_cannot_be_read_is_counted() {
        let f = Fake::new();
        f.maps(Path::new("/dev/null"), "103:02", 1, None);
        fs::remove_file(f.root().join("100/maps")).unwrap();
        fs::create_dir(f.root().join("100/maps")).unwrap();
        let found = holders(&f.root(), &f.t, &Never::default()).unwrap();
        assert_eq!((found.holders.len(), found.unread), (0, 1));
        let text = "process(es) that may hold the file, not killed: 1 that could not be read";
        assert_eq!(found.undecided().as_deref(), Some(text));
    }
}
