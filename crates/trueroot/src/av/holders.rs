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

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trueroot_common::InodeKey;
use trueroot_common::fsid::{
    OVERLAYFS_SUPER_MAGIC, encode_kernel_dev, file_magic, inode_key_is_unique, read_lossy,
    statx_cached, statx_fd,
};

use super::frames;

/// How long [`kill_holders`] waits, in all, for killed processes to end.
const EXIT_WAIT: Duration = Duration::from_secs(2);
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
        let mut head = [0; 4];
        let elf = file.read_exact_at(&mut head, 0).is_ok() && head == *b"\x7fELF";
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
}

/// Whether the file `stx` describes, which process `dir` runs or maps, is
/// the target. A file on an overlay and the file under it are one content
/// with two identities, which nothing in user space connects; the size is
/// all they share.
fn compare(dir: &Path, stx: &libc::statx, t: &Target) -> Held {
    let id = FileId::new(stx);
    if id == t.id {
        Held::Yes
    } else if stx.stx_size == t.size
        && id.dev != t.id.dev
        && (t.overlay || may_be_overlay(dir, stx))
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
        Err(_) if statx_cached(&dir.join("exe")).as_ref().is_err_and(gone) => Held::No,
        Err(e) => {
            log::debug!("av: comparing the file of {}: {e}", dir.display());
            Held::Maybe(UNPROVED)
        }
    }
}

/// Whether the mount `stx` names is an overlay in the mount namespace of
/// process `dir`; also true for a mount that is not listed there (a memfd,
/// a mount since detached).
fn may_be_overlay(dir: &Path, stx: &libc::statx) -> bool {
    let id = stx.stx_mnt_id.to_string();
    on_overlay(dir, |l| l.split(' ').next() == Some(id.as_str())).unwrap_or(true)
}

/// Whether the first mount that `is_it` picks from the `mountinfo` lines of
/// process `dir` is an overlay; `None` when it picks none.
fn on_overlay(dir: &Path, is_it: impl Fn(&str) -> bool) -> Option<bool> {
    let table = read_lossy(dir.join("mountinfo")).unwrap_or_default();
    let line = table.lines().find(|l| is_it(l))?;
    let fstype = line.split_once(" - ")?.1.split(' ').next()?;
    Some(fstype == "overlay")
}

/// What is known of a mapping of process `dir` whose device and inode are not
/// the target's, when the mapped file cannot be asked.
fn compare_unasked(dir: &Path, dev: u64, t: &Target) -> Held {
    if t.overlay {
        // It can be the file below, on any file system.
        return Held::Unread;
    }
    let of_dev = |l: &str| {
        let (maj, min) = l.split(' ').nth(2)?.split_once(':')?;
        Some(encode_kernel_dev(maj.parse().ok()?, min.parse().ok()?))
    };
    match on_overlay(dir, |l| of_dev(l) == Some(dev)) {
        Some(true) => Held::Maybe(UNREADABLE_OVERLAY),
        Some(false) => Held::No,
        None => Held::Unread,
    }
}

/// The first thread of `pid` that still has an `exe`: `/proc/<pid>` shows
/// none once the process's first thread has ended, whatever the others do.
/// `None` for a kernel thread, a zombie and a process that is gone.
fn live_thread(proc_root: &Path, pid: u32) -> Option<u32> {
    pids(&proc_dir(proc_root, pid).join("task"))
        .ok()?
        .into_iter()
        .find(|&tid| {
            tid != pid
                && !FileId::of(&proc_dir(proc_root, tid).join("exe")).is_err_and(|e| gone(&e))
        })
}

fn holds(proc_root: &Path, pid: u32, t: &Target) -> Held {
    let mut dir = proc_dir(proc_root, pid);
    let mut exe = statx_cached(&dir.join("exe"));
    if exe.as_ref().is_err_and(gone) {
        let Some(tid) = live_thread(proc_root, pid) else {
            return Held::No;
        };
        dir = proc_dir(proc_root, tid);
        exe = statx_cached(&dir.join("exe"));
    }
    // An `exe` that cannot be read (a user's own FUSE mount) is not on the
    // target's file system; `maps` still says what else is mapped.
    let mut held = exe.map_or(Held::No, |stx| compare(&dir, &stx, t));
    if held == Held::Yes && t.overlay {
        // Not the mapping: a packed program unmaps its own file.
        let exe = fs::File::open(dir.join("exe"));
        held = proven(&dir, exe.and_then(|f| frames::one_file(&f, &t.file)));
    }
    if held == Held::Yes {
        return held;
    }
    let maps = match read_lossy(dir.join("maps")) {
        Ok(m) => m,
        Err(e) if gone(&e) => return Held::No,
        Err(_) => return Held::Unread,
    };
    for m in parse_maps(&maps).into_iter().filter(|m| m.exec) {
        if m.key == t.key && t.unique && !t.overlay {
            return Held::Yes;
        }
        // Another file of the same file system. On another one the inode
        // number says nothing: an overlay can show a number of its own.
        if m.key.dev == t.key.dev && m.key.ino != t.key.ino && !t.overlay {
            continue;
        }
        // The key does not settle it: ask the mapped file itself.
        let link = dir.join(format!("map_files/{:x}-{:x}", m.start, m.end));
        let seen = match statx_cached(&link) {
            Ok(stx) => match compare(&dir, &stx, t) {
                Held::Yes if t.overlay => {
                    let at = (m.start, m.end);
                    let same = frames::maps_file(&dir, at, m.offset, &t.file, t.size);
                    proven(&dir, same)
                }
                other => other,
            },
            Err(_) if m.key == t.key => Held::Maybe(UNREADABLE_MAPPING),
            // Unmapped since.
            Err(e) if gone(&e) => Held::No,
            Err(_) => compare_unasked(&dir, m.key.dev, t),
        };
        match (seen, held) {
            (Held::Yes, _) => return seen,
            (Held::Maybe(_), Held::No | Held::Unread) | (Held::Unread, Held::No) => held = seen,
            _ => {}
        }
    }
    if matches!(held, Held::No | Held::Unread) && t.script && has_open(&dir, t) {
        held = Held::Maybe(OPEN);
    }
    held
}

/// Whether process `dir` has the target open.
fn has_open(dir: &Path, t: &Target) -> bool {
    pids(&dir.join("fd")).is_ok_and(|fds| {
        fds.into_iter()
            .any(|fd| FileId::of(&dir.join(format!("fd/{fd}"))).is_ok_and(|id| id == t.id))
    })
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
        let all: Vec<String> = [("hold", named(&self.spared)), ("may hold", maybe)]
            .into_iter()
            .filter(|(_, parts)| !parts.is_empty())
            .map(|(verb, parts)| {
                let parts = parts.join(", ");
                format!("process(es) that {verb} the file, not killed: {parts}")
            })
            .collect();
        (!all.is_empty()).then(|| all.join("; "))
    }
}

/// Every tgid under `proc_root` that runs `t` or has an executable mapping
/// of it, and those for which that is unknown. Skips kernel threads (no
/// `exe` link).
pub fn holders(proc_root: &Path, t: &Target, never: &Never) -> io::Result<Found> {
    let mut found = Found::default();
    for pid in pids(proc_root)? {
        if never.skip.contains(&pid) {
            continue;
        }
        match holds(proc_root, pid, t) {
            Held::No => {}
            Held::Yes => match never.why(pid) {
                Some(why) => found.spared.push((pid, why)),
                None => found.holders.push(pid),
            },
            // A worker or a command that reads the file, to scan or hash it.
            Held::Maybe(OPEN) if never.own.contains(&pid) => {}
            Held::Maybe(why) => found.maybe.push((pid, why)),
            Held::Unread => found.unread += 1,
        }
    }
    Ok(found)
}

/// Whether `pid` runs `t` or has an executable mapping of it.
pub fn still_holds(proc_root: &Path, pid: u32, t: &Target) -> bool {
    holds(proc_root, pid, t) == Held::Yes
}

/// What [`kill_holders`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KillOutcome {
    /// Signalled, and ended.
    pub killed: Vec<u32>,
    /// Holders that still run.
    pub remaining: Vec<u32>,
    /// The processes that may hold the file or are never killed, by pid, or
    /// why there was no search.
    pub undecided: Option<String>,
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

/// For each candidate: `pidfd_open`, then [`still_holds`] under
/// `proc_root` (the re-check, with the process pinned), then `SIGKILL`
/// through the pidfd. Returns the pids that ended by `deadline`. Pid 1 is
/// never signalled.
pub fn kill_candidates(
    proc_root: &Path,
    candidates: &[u32],
    t: &Target,
    deadline: Instant,
) -> Vec<u32> {
    let signalled: Vec<(u32, OwnedFd)> = candidates
        .iter()
        .copied()
        .filter(|&pid| pid != 1)
        .filter_map(|pid| {
            let fd = pidfd_open(pid).ok()?; // gone
            if !still_holds(proc_root, pid, t) {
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
    signalled
        .into_iter()
        .filter(|(_, fd)| ended(fd, deadline))
        .map(|(pid, _)| pid)
        .collect()
}

/// Kills the processes that hold the file `fd` is open on, whose kernel key
/// is `key`: up to `passes` rounds of [`holders`] then [`kill_candidates`]
/// on `/proc`, until a round finds none. `remaining` and `undecided` are
/// what the last round found.
pub fn kill_holders(fd: BorrowedFd, key: InodeKey, never: &Never, passes: u32) -> KillOutcome {
    let mut out = KillOutcome::default();
    if let Err(e) = kill_rounds(fd, key, never, passes, &mut out) {
        out.undecided = Some(format!("searching for processes that hold the file: {e}"));
    }
    if !out.remaining.is_empty() {
        log::warn!("av: still hold the file: {:?}", out.remaining);
    }
    if let Some(u) = &out.undecided {
        log::warn!("av: {u}");
    }
    out
}

fn kill_rounds(
    fd: BorrowedFd,
    key: InodeKey,
    never: &Never,
    passes: u32,
    out: &mut KillOutcome,
) -> io::Result<()> {
    let proc_root = Path::new("/proc");
    let t = Target::new(fd, key)?;
    let deadline = Instant::now() + EXIT_WAIT;
    for pass in 0..=passes {
        let found = holders(proc_root, &t, never)?;
        out.undecided = found.undecided();
        out.remaining = found.holders.clone();
        out.remaining
            .extend(found.spared.iter().map(|(pid, _)| pid));
        if found.holders.is_empty() || pass == passes {
            break;
        }
        let killed = kill_candidates(proc_root, &found.holders, &t, deadline);
        out.killed.extend(killed);
    }
    Ok(())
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

    /// Of the running process, on `/proc`.
    pub fn here(daemon: Option<u32>) -> Self {
        let own_exe = FileId::of(Path::new("/proc/self/exe"));
        Self::find(Path::new("/proc"), own_exe, std::process::id(), daemon)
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
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;

    const LINE: &str = "7f0000000000-7f0000001000";
    /// The device of the overlay in [`MOUNTS`], as `maps` prints it.
    const OVERLAY_DEV: &str = "00:4d";
    const MOUNTS: &str = "\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw
90 22 0:77 / /merged rw,relatime - overlay overlay rw,xino=on
";

    /// A folder that stands for `/proc`, and a file that is looked for.
    struct Fake {
        dir: tempfile::TempDir,
        file: PathBuf,
        t: Target,
    }

    impl Fake {
        fn new() -> Self {
            use std::os::fd::AsFd;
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
            holds(&self.root(), 100, &self.t)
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
