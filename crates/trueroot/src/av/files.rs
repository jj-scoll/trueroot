//! Files and directories of ordinary users, by way of a helper process
//! ([`crate::helper`]), where the call itself can wait: looking up a
//! name in a directory, opening, listing or changing
//! a directory, reading a file that is being written to. A thread of the daemon that
//! waited there could not even be killed, and with it the daemon would not end.
//!
//! These helpers stay in the daemon's mount namespace: the mounts of what they
//! find are the ones in the daemon's table.

use std::ffi::{CStr, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use trueroot_common::fsid::statx_fd;

use super::cache::Cookie;
use super::opener::{look, look_cached, look_started};
use super::proto::{ProtoError, Reader};
use super::quarantine::{self, RemoveError};
use super::queue::is_whole;
use crate::helper::{self, Helper, Reply, SCANNER, Task, Wait};

/// How long a file may take to be looked up.
const LOOK_LIMIT: Duration = Duration::from_secs(2);
/// How long the next part of a directory may take.
pub const LIST_LIMIT: Duration = Duration::from_secs(5);
/// A part of a directory is sent once it is this long.
const LIST_PART: usize = 16 << 10;
/// How long the removal of a name may take.
const REMOVE_LIMIT: Duration = Duration::from_secs(5);
/// How much of a file is sent at a time.
const READ_PART: usize = 60 << 10;
/// How long the reading of a file may take, and per second more how many bytes.
const READ_LIMIT: Duration = Duration::from_secs(5);
const READ_PER_S: u64 = 8 << 20;

const LOOK: u8 = 1;
const LIST: u8 = 2;
const REMOVE: u8 = 3;
const READ: u8 = 4;
const OPEN_DIR: u8 = 5;
const LOOK_STARTED: u8 = 7;

/// A file or directory in a directory that was listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: OsString,
    pub is_dir: bool,
    pub mnt_id: u64,
    pub ino: u64,
    pub cookie: Cookie,
}

// ---------------------------------------------------------------------------
// Whose it is.

/// For whom a call about `path` is counted ([`helper::SCANNER`]): the owner of
/// the first directory on the way that is not root's. Where there is none, or
/// only a wait would tell, it is the home or the directory at the top: the
/// wait can be for `/tmp`, and that should not cost the others in `/`.
pub fn owner_of(path: &Path) -> u32 {
    let mut parts: Vec<&Path> = path.ancestors().collect();
    parts.reverse();
    for part in parts {
        // A directory somebody has open is in memory, and so are those above.
        match look_cached(part, false).and_then(|fd| statx_fd(fd.as_fd())) {
            Ok(stx) if stx.stx_uid != 0 => return SCANNER | helper::owner(stx.stx_uid),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let depth = if path.starts_with("/home") { 3 } else { 2 };
    let mut h = DefaultHasher::new();
    path.components().take(depth).for_each(|c| c.hash(&mut h));
    SCANNER | DIRS | (h.finish() as u32 % DIRS)
}

/// The reads of a user's files and the removals of names are counted apart from
/// the other calls. Whoever holds a few directories would else be rid of the
/// scans of all their files, and of what follows a match.
const READS: u32 = SCANNER | 1 << 29;
const REMOVALS: u32 = SCANNER | 1 << 28;
/// Set where the owner is a directory. All are larger than a user's number.
const DIRS: u32 = 1 << 27;

/// For whom a process is counted that does not come back from reading the open
/// file `fd`: its owner.
pub(super) fn owner_of_file(fd: BorrowedFd) -> u32 {
    READS | statx_fd(fd).map_or(0, |stx| helper::owner(stx.stx_uid))
}

/// Whether nothing more is started that reads files like `fd`. What is left
/// behind of the lookups and listings does not count.
pub(super) fn reads_refused(fd: BorrowedFd) -> bool {
    helper::refused_among(READS, owner_of_file(fd))
}

// ---------------------------------------------------------------------------
// The daemon's side. An answer that did not come is a `TimedOut`, whatever the
// reason; any other error is what the call itself gave.

/// Looks up names and lists directories.
pub struct Looker {
    helper: Helper,
    /// When it was last asked.
    used: Instant,
    /// The process that looked a name up last.
    asked: Option<u32>,
}

impl Default for Looker {
    fn default() -> Self {
        Self {
            helper: Helper::new(Task::Look),
            used: Instant::now(),
            asked: None,
        }
    }
}

impl Looker {
    /// Ends a process that has had nothing to do for `time`.
    pub fn end_idle(&mut self, time: Duration) {
        if self.used.elapsed() >= time {
            self.helper = Helper::new(Task::Look);
        }
    }

    /// Whether the process that looked a name up last gave no answer, and is
    /// still there.
    pub fn waits(&self) -> bool {
        self.asked.is_some_and(helper::is_left)
    }

    /// [`look`] for `path`, for at most [`LOOK_LIMIT`]. What the kernel has in
    /// memory needs no helper.
    pub fn look(&mut self, path: &Path, follow: bool) -> io::Result<OwnedFd> {
        match look_cached(path, follow) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            known => return known,
        }
        self.open(path, &[LOOK, u8::from(follow)])
    }

    /// The same as by [`look_started`].
    pub fn look_started(&mut self, path: &Path, follow: bool) -> io::Result<OwnedFd> {
        match look_cached(path, follow) {
            // The file system of what it leads to is asked by the helper.
            Ok(_) if !is_whole(path) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            known => return known,
        }
        self.open(path, &[LOOK_STARTED, u8::from(follow)])
    }

    /// Opens the directory `path` for reading, for at most [`LOOK_LIMIT`].
    pub fn open_dir(&mut self, path: &Path) -> io::Result<OwnedFd> {
        self.open(path, &[OPEN_DIR])
    }

    fn open(&mut self, path: &Path, request: &[u8]) -> io::Result<OwnedFd> {
        self.used = Instant::now();
        let owner = owner_of(path);
        let msg = [request, path.as_os_str().as_bytes()].concat();
        let wait = Wait::only(LOOK_LIMIT);
        self.helper.ask(owner, &msg, &[], wait)?;
        self.asked = self.helper.pid();
        let (msg, mut fds) = self.helper.answer(owner, wait)?;
        result(&msg)?;
        fds.pop().ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    /// The files and directories in `dir`, each with `f`; [`list`] says which.
    /// `limit` is for each part of the answer.
    pub fn list(
        &mut self,
        owner: u32,
        dir: &Path,
        limit: Duration,
        f: &mut dyn FnMut(Entry),
    ) -> io::Result<()> {
        self.used = Instant::now();
        let msg = [&[LIST], dir.as_os_str().as_bytes()].concat();
        // Its start is not what the user holds up.
        self.helper.ready(Wait::only(LIST_LIMIT))?;
        let wait = Wait::only(limit);
        self.helper.ask(owner, &msg, &[], wait)?;
        loop {
            let (msg, _) = self.helper.answer(owner, wait)?;
            let mut rest = match msg.split_first() {
                Some((&MORE, rest)) => Reader::new(rest)?,
                _ => return result(&msg),
            };
            while !rest.is_empty() {
                f(Entry::take(&mut rest)?);
            }
        }
    }
}

/// The content of the open file `fd` up to `most` bytes, each part with `f`.
/// The offset of `fd` stays as it is. Waits for as long as a slow disk needs
/// for a file of its size ([`READ_LIMIT`]); the time `f` takes is not counted.
pub(super) fn read(
    fd: BorrowedFd,
    most: u64,
    f: &mut dyn FnMut(&mut [u8]) -> io::Result<()>,
) -> io::Result<()> {
    let owner = owner_of_file(fd);
    let size = statx_fd(fd)?.stx_size.min(most);
    let mut left = READ_LIMIT + Duration::from_secs(size / READ_PER_S);
    let mut helper = Helper::new(Task::Read);
    let msg = [&[READ][..], &most.to_le_bytes()].concat();
    helper.ask(owner, &msg, &[fd], Wait::only(left))?;
    loop {
        let began = Instant::now();
        let (mut msg, _) = helper.answer(owner, Wait::only(left))?;
        left = left.saturating_sub(began.elapsed());
        match msg.split_first_mut() {
            Some((&mut MORE, part)) => {
                if let Err(e) = f(part) {
                    helper.end(owner);
                    return Err(e);
                }
            }
            _ => return result(&msg),
        }
    }
}

/// [`read`] without a helper, for as long as it takes.
pub(super) fn read_here(
    fd: BorrowedFd,
    most: u64,
    f: &mut dyn FnMut(&mut [u8]) -> io::Result<()>,
) -> io::Result<()> {
    let file = File::from(fd.try_clone_to_owned()?);
    let mut buf = vec![0; READ_PART];
    let mut at = 0;
    loop {
        let want = READ_PART.min(usize::try_from(most - at).unwrap_or(READ_PART));
        match file.read_at(&mut buf[..want], at) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                f(&mut buf[..n])?;
                at += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// [`quarantine::remove_name`] in a helper. Waits [`REMOVE_LIMIT`]: past that it
/// failed for the caller, and the helper still does it once the directory is
/// free.
pub(super) fn remove_name(path: &Path, file: BorrowedFd) -> Result<(), RemoveError> {
    let owner = REMOVALS | owner_of(path);
    let mut helper = Helper::new(Task::Remove);
    let msg = [&[REMOVE], path.as_os_str().as_bytes()].concat();
    let wait = Wait::only(REMOVE_LIMIT);
    let answer = helper
        .ask(owner, &msg, &[file], wait)
        .and_then(|()| helper.answer(owner, wait));
    let (msg, _) = answer.map_err(io::Error::from)?;
    let mut r = Reader::new(&msg).map_err(io::Error::from)?;
    removed(&mut r).map_err(io::Error::from)?
}

// ---------------------------------------------------------------------------
// The helper's side.

/// Answers one request of [`Task::Look`], [`Task::Remove`] or [`Task::Read`].
pub(crate) fn serve(msg: &[u8], fds: Vec<OwnedFd>, reply: Reply) -> io::Result<()> {
    let path = |b: &[u8]| PathBuf::from(OsStr::from_bytes(b));
    let opened = |r: io::Result<OwnedFd>| match r {
        Ok(found) => reply(&last(&Ok(())), &[found.as_fd()]),
        Err(e) => reply(&last(&Err(e)), &[]),
    };
    let given = fds.into_iter().next().map(File::from);
    match msg {
        [LOOK, follow, at @ ..] => opened(look(&path(at), *follow == 1)),
        [LOOK_STARTED, follow, at @ ..] => opened(look_started(&path(at), *follow == 1)),
        [OPEN_DIR, at @ ..] => opened(open_dir(&path(at), 0).map(OwnedFd::from)),
        [LIST, at @ ..] => {
            let mut parts = Parts::new(LIST_PART, reply);
            let r = list(&path(at), &mut |entry| parts.add(|out| entry.put(out)));
            parts.end(&r)
        }
        [REMOVE, at @ ..] => {
            let file = given.ok_or(io::ErrorKind::InvalidData)?;
            let r = quarantine::remove_name(&path(at), file.as_fd());
            // Next, the daemon looks for processes that have the file open.
            drop(file);
            reply(&put_removed(&r), &[])
        }
        [READ, most @ ..] => {
            let most = most.try_into().map(u64::from_le_bytes);
            let most = most.map_err(|_| io::ErrorKind::InvalidData)?;
            let file = given.ok_or(io::ErrorKind::InvalidData)?;
            let r = read_here(file.as_fd(), most, &mut |part| {
                reply(&[&[MORE], &*part].concat(), &[])
            });
            reply(&last(&r), &[])
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// The first byte of an answer: the last one, with an error number, or a part.
const LAST: u8 = 0;
const MORE: u8 = 1;

/// Sends what is added in parts of at least `size` bytes.
struct Parts<'a> {
    size: usize,
    part: Vec<u8>,
    reply: Reply<'a>,
    sent: io::Result<()>,
}

impl<'a> Parts<'a> {
    fn new(size: usize, reply: Reply<'a>) -> Self {
        Self {
            size,
            part: vec![MORE],
            reply,
            sent: Ok(()),
        }
    }

    fn add(&mut self, put: impl FnOnce(&mut Vec<u8>)) {
        put(&mut self.part);
        if self.part.len() >= self.size {
            self.send();
        }
    }

    fn send(&mut self) {
        if self.sent.is_ok() {
            self.sent = (self.reply)(&self.part, &[]);
        }
        self.part.truncate(1);
    }

    fn end(mut self, r: &io::Result<()>) -> io::Result<()> {
        if self.part.len() > 1 {
            self.send();
        }
        self.sent?;
        (self.reply)(&last(r), &[])
    }
}

impl From<ProtoError> for io::Error {
    fn from(e: ProtoError) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, e.to_string())
    }
}

fn result(msg: &[u8]) -> io::Result<()> {
    let errno = msg.strip_prefix(&[LAST]).and_then(|m| m.try_into().ok());
    match errno.map(i32::from_le_bytes) {
        Some(0) => Ok(()),
        Some(e) => Err(io::Error::from_raw_os_error(e)),
        None => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn last(r: &io::Result<()>) -> Vec<u8> {
    let errno = r
        .as_ref()
        .err()
        .map(|e| e.raw_os_error().unwrap_or(libc::EIO));
    [&[LAST][..], &errno.unwrap_or(0).to_le_bytes()].concat()
}

impl Entry {
    fn put(&self, out: &mut Vec<u8>) {
        out.push(u8::from(self.is_dir));
        out.extend(self.mnt_id.to_le_bytes());
        out.extend(self.ino.to_le_bytes());
        out.extend(self.cookie.ctime_sec.to_le_bytes());
        out.extend(self.cookie.ctime_nsec.to_le_bytes());
        out.extend(self.cookie.size.to_le_bytes());
        out.extend((self.name.len() as u16).to_le_bytes());
        out.extend(self.name.as_bytes());
    }

    fn take(from: &mut Reader) -> Result<Self, ProtoError> {
        Ok(Self {
            is_dir: from.flag()?,
            mnt_id: from.u64()?,
            ino: from.u64()?,
            cookie: Cookie {
                ctime_sec: from.u64()?,
                ctime_nsec: from.u32()?,
                size: from.u64()?,
            },
            name: {
                let n = from.u16()?.into();
                OsString::from_vec(from.take(n)?.to_vec())
            },
        })
    }
}

fn put_removed(r: &Result<(), RemoveError>) -> Vec<u8> {
    let (code, errno, text) = match r {
        Ok(()) => (0, 0, String::new()),
        Err(RemoveError::Swapped) => (1, 0, String::new()),
        Err(RemoveError::ReadOnly) => (2, 0, String::new()),
        Err(RemoveError::Immutable) => (3, 0, String::new()),
        Err(RemoveError::Io(e)) => (4, e.raw_os_error().unwrap_or(0), e.to_string()),
    };
    [&[code][..], &errno.to_le_bytes(), text.as_bytes()].concat()
}

fn removed(from: &mut Reader) -> Result<Result<(), RemoveError>, ProtoError> {
    let (code, errno) = (from.u8()?, i32::from_le_bytes(from.array()?));
    Ok(match code {
        0 => Ok(()),
        1 => Err(RemoveError::Swapped),
        2 => Err(RemoveError::ReadOnly),
        3 => Err(RemoveError::Immutable),
        _ if errno != 0 => Err(io::Error::from_raw_os_error(errno).into()),
        _ => Err(io::Error::other(String::from_utf8_lossy(from.rest())).into()),
    })
}

fn open_dir(dir: &Path, flags: libc::c_int) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK | flags)
        .open(dir)
}

/// The files and directories in `dir`, which is not followed if it is a
/// symlink, each with `f`. Says what the kernel holds of each: a server behind
/// a mount point is not asked.
pub fn list(dir: &Path, f: &mut dyn FnMut(Entry)) -> io::Result<()> {
    let dir: OwnedFd = open_dir(dir, libc::O_NOFOLLOW)?.into();
    let names = dir.try_clone()?;
    // SAFETY: an open directory; on success the stream owns the fd.
    let stream = unsafe { libc::fdopendir(names.as_raw_fd()) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = names.into_raw_fd();
    let end = loop {
        // SAFETY: errno is this thread's own.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `stream` is open and used by this thread only.
        let next = unsafe { libc::readdir(stream) };
        if next.is_null() {
            break io::Error::last_os_error();
        }
        // SAFETY: a non-null entry has a NUL-terminated name and is valid
        // until the next call on `stream`.
        let name = unsafe { CStr::from_ptr((*next).d_name.as_ptr()) };
        if name != c"."
            && name != c".."
            && let Some(entry) = entry(dir.as_fd(), name)
        {
            f(entry);
        }
    };
    // SAFETY: `stream` is open and not used again.
    unsafe { libc::closedir(stream) };
    match end.raw_os_error() {
        Some(0) => Ok(()),
        _ => Err(end),
    }
}

/// `None` for what is neither a file nor a directory, or gone by now.
fn entry(dir: BorrowedFd, name: &CStr) -> Option<Entry> {
    // SAFETY: an all-zero statx is a valid value (integers and padding).
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is open, `name` is NUL-terminated and `stx` is writable.
    let r = unsafe {
        libc::statx(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT | libc::AT_STATX_DONT_SYNC,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            &mut stx,
        )
    };
    let is_dir = match u32::from(stx.stx_mode) & libc::S_IFMT {
        libc::S_IFREG => false,
        libc::S_IFDIR => true,
        _ => return None,
    };
    (r == 0).then(|| Entry {
        name: OsStr::from_bytes(name.to_bytes()).to_owned(),
        is_dir,
        mnt_id: stx.stx_mnt_id,
        ino: stx.stx_ino,
        cookie: Cookie {
            ctime_sec: stx.stx_ctime.tv_sec.max(0) as u64,
            ctime_nsec: stx.stx_ctime.tv_nsec,
            size: stx.stx_size,
        },
    })
}
