//! Reading a watched file: `lstat`, a rate-capped SHA-256, and the checks
//! that keep a hostile path from steering the read somewhere else.
//!
//! Paths here are untrusted. Nothing follows a symlink at the last
//! component (`O_NOFOLLOW`, `AT_SYMLINK_NOFOLLOW`), only a regular file is
//! opened (a device node or FIFO is described by its metadata), and the open
//! is `O_NONBLOCK` in case the object was swapped between the two calls.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// md-5 0.10 is on digest 0.10 and sha2 on 0.11: each needs its own trait.
use md5::{Digest as _, Md5};
use sha2::{Digest, Sha256};
use trueroot_common::InodeKey;
use trueroot_common::fsid::Mounts;

use crate::fim::baseline::Stamp;
use crate::token_bucket::TokenBucket;

/// Bytes read and charged to the rate cap at a time.
const CHUNK: usize = 16 << 10;
/// How long the hasher sleeps when the rate cap is reached.
const RATE_POLL: Duration = Duration::from_millis(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

impl Kind {
    /// The `FimState.type` / ECS `file.type` string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

/// What `lstat` says about a watched object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub key: InodeKey,
    pub kind: Kind,
    /// Permission bits, including setuid, setgid and sticky.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
    /// [`security_xattr_digest`] of the object's extended attributes.
    pub xattrs: Option<[u8; 32]>,
}

impl Meta {
    /// The part a scan compares to decide whether to hash again.
    pub fn stamp(&self) -> Stamp {
        let clamp = |ns: i128| i64::try_from(ns).unwrap_or(i64::MAX);
        Stamp {
            dev: self.key.dev,
            ino: self.key.ino,
            mtime_ns: clamp(self.mtime_ns),
            ctime_ns: clamp(self.ctime_ns),
        }
    }
}

/// The mount table every key is computed against. Re-read when a mount id is
/// not in it, and by [`refresh_mounts`] at the start of each scan (mount ids
/// are reused).
static MOUNTS: Mutex<Option<Mounts>> = Mutex::new(None);

/// Re-reads `/proc/self/mountinfo`.
pub fn refresh_mounts() -> io::Result<()> {
    let m = Mounts::read()?;
    *MOUNTS.lock().unwrap_or_else(|e| e.into_inner()) = Some(m);
    Ok(())
}

fn key_of(stx: &libc::statx) -> io::Result<InodeKey> {
    {
        let guard = MOUNTS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(Ok(k)) = guard.as_ref().map(|m| m.key(stx)) {
            return Ok(k);
        }
    }
    refresh_mounts()?;
    let guard = MOUNTS.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(m) => m.key(stx),
        None => Err(io::Error::other("no mount table")),
    }
}

fn statx(fd: libc::c_int, path: &std::ffi::CStr, flags: libc::c_int) -> io::Result<libc::statx> {
    // SAFETY: an all-zero statx is a valid value (integers and padding).
    let mut stx: libc::statx = unsafe { core::mem::zeroed() };
    // SAFETY: `path` is NUL-terminated and `stx` is a valid, writable statx.
    let rc = unsafe {
        libc::statx(
            fd,
            path.as_ptr(),
            flags | libc::AT_STATX_SYNC_AS_STAT,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            &mut stx,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stx)
}

fn statx_at(fd: libc::c_int, path: &std::ffi::CStr, flags: libc::c_int) -> io::Result<Meta> {
    let stx = statx(fd, path, flags)?;
    let kind = match u32::from(stx.stx_mode) & libc::S_IFMT {
        libc::S_IFREG => Kind::File,
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFLNK => Kind::Symlink,
        _ => Kind::Other,
    };
    let ns =
        |t: &libc::statx_timestamp| i128::from(t.tv_sec) * 1_000_000_000 + i128::from(t.tv_nsec);
    Ok(Meta {
        key: key_of(&stx)?,
        kind,
        mode: u32::from(stx.stx_mode) & 0o7777,
        uid: stx.stx_uid,
        gid: stx.stx_gid,
        size: stx.stx_size,
        mtime_ns: ns(&stx.stx_mtime),
        ctime_ns: ns(&stx.stx_ctime),
        xattrs: security_xattrs(fd, path),
    })
}

/// One `*listxattr`/`*getxattr` call on the object `statx_at` described:
/// `f(path, buf, len)` for a path (`l*`, never following a symlink),
/// `f(fd, buf, len)` for an fd (`f*`). Grows the buffer on `ERANGE`.
fn xattr_call(mut call: impl FnMut(*mut libc::c_void, usize) -> isize) -> io::Result<Vec<u8>> {
    for _ in 0..4 {
        let want = call(std::ptr::null_mut(), 0);
        if want < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; want as usize];
        let got = call(buf.as_mut_ptr().cast(), buf.len());
        if got >= 0 {
            buf.truncate(got as usize);
            return Ok(buf);
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ERANGE) {
            return Err(e);
        }
    }
    Err(io::Error::from_raw_os_error(libc::ERANGE))
}

/// [`security_xattr_digest`] of the object at `path` (or `fd` when `path`
/// is empty). `None` when it has no `security.*` attribute or they cannot
/// be listed (a filesystem without xattrs).
fn security_xattrs(fd: libc::c_int, path: &std::ffi::CStr) -> Option<[u8; 32]> {
    let by_fd = path.to_bytes().is_empty();
    // SAFETY (each call): `path` is NUL-terminated, `fd` is open for the
    // caller's duration, and `buf` is valid for `len` bytes or null with 0.
    let names = xattr_call(|buf, len| unsafe {
        if by_fd {
            libc::flistxattr(fd, buf.cast(), len)
        } else {
            libc::llistxattr(path.as_ptr(), buf.cast(), len)
        }
    })
    .ok()?;
    let attrs = names
        .split(|b| *b == 0)
        .filter(|n| n.starts_with(b"security."))
        .filter_map(|n| {
            let name = CString::new(n).ok()?;
            // A name removed since the listing is skipped (`ENODATA`).
            let value = xattr_call(|buf, len| unsafe {
                if by_fd {
                    libc::fgetxattr(fd, name.as_ptr(), buf, len)
                } else {
                    libc::lgetxattr(path.as_ptr(), name.as_ptr(), buf, len)
                }
            })
            .ok()?;
            Some((n.to_vec(), value))
        });
    security_xattr_digest(attrs)
}

/// SHA-256 over the `security.*` attributes among `attrs` (name, value):
/// each as the name, a NUL, the value's length (u32, little-endian) and the
/// value, sorted by name. `None` when there are none.
pub fn security_xattr_digest(
    attrs: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
) -> Option<[u8; 32]> {
    let mut attrs: Vec<_> = attrs
        .into_iter()
        .filter(|(n, _)| n.starts_with(b"security."))
        .collect();
    if attrs.is_empty() {
        return None;
    }
    attrs.sort();
    let mut h = Sha256::new();
    for (name, value) in &attrs {
        h.update(name);
        h.update([0]);
        h.update(u32::try_from(value.len()).unwrap_or(u32::MAX).to_le_bytes());
        h.update(value);
    }
    Some(h.finalize().into())
}

/// `bytes` as lowercase hex.
pub fn hex_of(bytes: &[u8]) -> String {
    hex(bytes)
}

/// `lstat`: the object itself, never a symlink's target.
pub fn lstat_meta(path: &Path) -> io::Result<Meta> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    statx_at(libc::AT_FDCWD, &c, libc::AT_SYMLINK_NOFOLLOW)
}

/// The key alone, without reading the extended attributes.
pub fn lstat_key(path: &Path) -> io::Result<InodeKey> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    key_of(&statx(libc::AT_FDCWD, &c, libc::AT_SYMLINK_NOFOLLOW)?)
}

fn fstat_meta(f: &File) -> io::Result<Meta> {
    statx_at(f.as_raw_fd(), c"", libc::AT_EMPTY_PATH)
}

/// What reading one watched path gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashOutcome {
    Hashed {
        sha256: String,
        /// Of the same read; only when the caller asked for it.
        md5: Option<String>,
        meta: Meta,
    },
    /// Larger than the cap: metadata only.
    SkippedBySize(Meta),
    /// Not the inode the caller expected.
    InodeChanged(Meta),
    /// Size or times changed during the read, twice.
    ChangedWhileHashing,
    /// Changed at every read for so long that its metadata has to do, or
    /// busy and too large to read before it is quiet.
    Unread(Meta),
    Unreadable(String),
    /// A symlink: its target string, never its target's content.
    Symlink {
        target: Vec<u8>,
        meta: Meta,
    },
    /// A directory, device, socket or FIFO: nothing to hash, never opened.
    MetaOnly(Meta),
    /// The path does not exist.
    Gone,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// SHA-256 of everything `r` yields, in lower-case hex, and its MD5 when
/// `md5` asks for it (one read for both). Each chunk is charged to
/// `bucket`; when it is empty the call sleeps and asks `now` again.
pub fn digest_stream(
    r: &mut impl Read,
    bucket: &mut TokenBucket,
    mut now: impl FnMut() -> Instant,
    md5: bool,
) -> io::Result<(String, Option<String>)> {
    let mut h = Sha256::new();
    let mut weak = md5.then(Md5::new);
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        while !bucket.take(n as u64, now()) {
            std::thread::sleep(RATE_POLL);
        }
        h.update(&buf[..n]);
        if let Some(w) = &mut weak {
            w.update(&buf[..n]);
        }
    }
    Ok((hex(&h.finalize()), weak.map(|w| hex(&w.finalize()))))
}

/// [`digest_stream`] for the SHA-256 alone.
pub fn sha256_stream(
    r: &mut impl Read,
    bucket: &mut TokenBucket,
    now: impl FnMut() -> Instant,
) -> io::Result<String> {
    digest_stream(r, bucket, now, false).map(|(sha256, _)| sha256)
}

fn open_nofollow(path: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

fn symlink_outcome(path: &Path, meta: Meta) -> HashOutcome {
    match std::fs::read_link(path) {
        Ok(t) => HashOutcome::Symlink {
            target: t.as_os_str().as_bytes().to_vec(),
            meta,
        },
        Err(e) => HashOutcome::Unreadable(e.to_string()),
    }
}

/// Reads `path`: metadata for anything that is not a regular file, else its
/// SHA-256. `expect` is the inode the caller believes is there. `md5` asks
/// for the MD5 of the same read, for a file whose package database records
/// nothing stronger.
pub fn hash_path(
    path: &Path,
    expect: Option<InodeKey>,
    max_bytes: u64,
    bucket: &mut TokenBucket,
    md5: bool,
) -> HashOutcome {
    hash_file(path, expect, max_bytes, bucket, md5, &mut |_| {
        #[cfg(test)]
        AFTER_READ.with_borrow_mut(|f| f.iter_mut().for_each(|f| f()));
    })
}

#[cfg(test)]
thread_local! {
    /// Called by [`hash_path`] on this thread after each read of a file: the
    /// worker's tests change the file there.
    pub(super) static AFTER_READ: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// [`hash_path`] with a hook called after each read and before the second
/// `fstat` (tests change the file there).
fn hash_file(
    path: &Path,
    expect: Option<InodeKey>,
    max_bytes: u64,
    bucket: &mut TokenBucket,
    md5: bool,
    after_read: &mut dyn FnMut(u32),
) -> HashOutcome {
    let unreadable = |e: io::Error| match e.kind() {
        io::ErrorKind::NotFound => HashOutcome::Gone,
        _ => HashOutcome::Unreadable(e.to_string()),
    };
    let seen = match lstat_meta(path) {
        Ok(m) => m,
        Err(e) => return unreadable(e),
    };
    match seen.kind {
        Kind::Symlink => return symlink_outcome(path, seen),
        Kind::Dir | Kind::Other => return HashOutcome::MetaOnly(seen),
        Kind::File => {}
    }
    if expect.is_some_and(|k| k != seen.key) {
        return HashOutcome::InodeChanged(seen);
    }
    if seen.size > max_bytes {
        return HashOutcome::SkippedBySize(seen);
    }
    let mut f = match open_nofollow(path) {
        Ok(f) => f,
        // Swapped for a symlink since the lstat.
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return match lstat_meta(path) {
                Ok(m) if m.kind == Kind::Symlink => symlink_outcome(path, m),
                Ok(m) => HashOutcome::InodeChanged(m),
                Err(e) => unreadable(e),
            };
        }
        Err(e) => return unreadable(e),
    };
    let mut before = match fstat_meta(&f) {
        Ok(m) => m,
        Err(e) => return unreadable(e),
    };
    // What was opened must be the regular file that was looked at.
    if before.kind != Kind::File || before.key != seen.key {
        return HashOutcome::InodeChanged(before);
    }
    for attempt in 1..=2 {
        if before.size > max_bytes {
            return HashOutcome::SkippedBySize(before);
        }
        let (sha256, md5) = match digest_stream(&mut f, bucket, Instant::now, md5) {
            Ok(d) => d,
            Err(e) => return unreadable(e),
        };
        after_read(attempt);
        let after = match fstat_meta(&f) {
            Ok(m) => m,
            Err(e) => return unreadable(e),
        };
        if after == before {
            return HashOutcome::Hashed {
                sha256,
                md5,
                meta: after,
            };
        }
        before = after;
        if let Err(e) = f.rewind() {
            return unreadable(e);
        }
    }
    HashOutcome::ChangedWhileHashing
}

/// SHA-256 of the first `len` bytes of the regular file at `path`; `None`
/// when it is not one, is shorter, or cannot be read. For `append_only`
/// sets: equal to the old hash means the file only grew.
pub fn hash_prefix(path: &Path, len: u64, bucket: &mut TokenBucket) -> Option<String> {
    let f = open_nofollow(path).ok()?;
    let m = fstat_meta(&f).ok()?;
    if m.kind != Kind::File || m.size < len {
        return None;
    }
    sha256_stream(&mut f.take(len), bucket, Instant::now).ok()
}

/// Puts the calling thread in the idle CPU and I/O classes, so hashing
/// yields to everything else on the host.
pub fn set_idle_priority() -> io::Result<()> {
    const IOPRIO_WHO_PROCESS: libc::c_long = 1;
    const IOPRIO_CLASS_IDLE: libc::c_long = 3;
    const IOPRIO_CLASS_SHIFT: u32 = 13;
    // SAFETY: sched_param is plain integers (musl's has more fields than
    // glibc's); all zero is the priority SCHED_IDLE requires.
    let param: libc::sched_param = unsafe { std::mem::zeroed() };
    // The raw system call: musl's sched_setscheduler() is a stub that
    // always fails with ENOSYS, and the release binary is musl.
    // SAFETY: `param` is a valid sched_param; pid 0 is the calling thread.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_sched_setscheduler,
            0 as libc::c_long,
            libc::c_long::from(libc::SCHED_IDLE),
            &raw const param,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ioprio_set(2) takes three integers; who 0 is the calling
    // thread.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            0 as libc::c_long,
            IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn fast() -> TokenBucket {
        TokenBucket::new(u64::MAX / 4, u64::MAX / 4, Instant::now())
    }

    fn mkfifo(p: &Path) {
        let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    /// Runs `f` on another thread and fails if it takes a second: a blocked
    /// open of a FIFO would never return.
    fn within_a_second<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(f()));
        rx.recv_timeout(Duration::from_secs(1))
            .expect("the call blocked")
    }

    /// dpkg records MD5 only, so a file a package owns is read once for
    /// both digests (rulings, seventh round item 1).
    fn attr(n: &str, v: &str) -> (Vec<u8>, Vec<u8>) {
        (n.as_bytes().to_vec(), v.as_bytes().to_vec())
    }

    #[test]
    fn xattr_digest_covers_security_attributes_only() {
        let d = |a: &[(&str, &str)]| security_xattr_digest(a.iter().map(|(n, v)| attr(n, v)));
        assert_eq!(
            d(&[("user.x", "1"), ("trusted.y", "2")]),
            None,
            "no security.*"
        );
        let one = d(&[("security.selinux", "ctx_a")]);
        assert!(one.is_some());
        assert_eq!(
            d(&[("user.x", "1"), ("security.selinux", "ctx_a")]),
            one,
            "user.* is not covered"
        );
        assert_ne!(d(&[("security.selinux", "ctx_b")]), one, "the value counts");
        assert_ne!(d(&[("security.selinux2", "ctx_a")]), one, "the name counts");
        let ab = d(&[("security.a", "1"), ("security.b", "2")]);
        assert_eq!(
            d(&[("security.b", "2"), ("security.a", "1")]),
            ab,
            "order does not"
        );
        assert_ne!(
            d(&[("security.a", "12"), ("security.b", "")]),
            ab,
            "values are framed"
        );
        assert_ne!(
            d(&[
                ("security.a", "1"),
                ("security.b", "2"),
                ("security.capability", "\x01")
            ]),
            ab,
            "an added capability"
        );
    }

    /// The listing reads the object, path or fd: `user.*` never moves the
    /// digest. As root (the VM legs) a `security.*` name does, and its
    /// removal moves it back.
    #[test]
    fn meta_digest_follows_security_xattrs() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        std::fs::write(&p, "x").unwrap();
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        let base = lstat_meta(&p).unwrap().xattrs;
        // SAFETY: NUL-terminated strings and a buffer that outlive each call.
        unsafe {
            libc::setxattr(
                c.as_ptr(),
                c"user.trueroot".as_ptr(),
                c"1".as_ptr().cast(),
                1,
                0,
            )
        };
        assert_eq!(lstat_meta(&p).unwrap().xattrs, base, "user.* ignored");
        // SAFETY: as above.
        let set = unsafe {
            libc::setxattr(
                c.as_ptr(),
                c"security.trueroot-test".as_ptr(),
                c"1".as_ptr().cast(),
                1,
                0,
            )
        };
        if set == 0 {
            let with = lstat_meta(&p).unwrap().xattrs;
            assert!(with.is_some() && with != base, "security.* covered");
            let f = File::open(&p).unwrap();
            assert_eq!(fstat_meta(&f).unwrap().xattrs, with, "the fd form agrees");
            // SAFETY: as above.
            unsafe { libc::removexattr(c.as_ptr(), c"security.trueroot-test".as_ptr()) };
            assert_eq!(
                lstat_meta(&p).unwrap().xattrs,
                base,
                "removal moves it back"
            );
        } else {
            let e = io::Error::last_os_error().raw_os_error();
            assert!(
                matches!(e, Some(libc::EPERM | libc::EOPNOTSUPP | libc::EACCES)),
                "setting security.* as a non-root user: {e:?}"
            );
        }
    }

    #[test]
    fn md5_is_computed_only_when_asked() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, "abc").unwrap();
        match hash_path(&p, None, 1 << 20, &mut fast(), true) {
            HashOutcome::Hashed { sha256, md5, .. } => {
                assert_eq!(sha256, ABC);
                assert_eq!(md5.as_deref(), Some("900150983cd24fb0d6963f7d28e17f72"));
            }
            o => panic!("{o:?}"),
        }
        assert!(matches!(
            hash_path(&p, None, 1 << 20, &mut fast(), false),
            HashOutcome::Hashed { md5: None, .. }
        ));
        // Changed while hashing once: both digests are of the second read.
        let mut n = 0;
        let o = hash_file(&p, None, 1 << 20, &mut fast(), true, &mut |_| {
            n += 1;
            if n == 1 {
                fs::write(&p, "abcd").unwrap();
            }
        });
        match o {
            HashOutcome::Hashed { md5, meta, .. } => {
                assert_eq!(meta.size, 4);
                assert_eq!(md5.as_deref(), Some("e2fc714c4727ee9395f324cd2e7f331f"));
            }
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn hashes_a_file_and_reports_its_meta() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, "abc").unwrap();
        let m = lstat_meta(&p).unwrap();
        assert_eq!((m.kind, m.size), (Kind::File, 3));
        assert_eq!(m.mode & 0o777, 0o644);
        match hash_path(&p, Some(m.key), 1 << 20, &mut fast(), false) {
            HashOutcome::Hashed { sha256, meta, .. } => {
                assert_eq!(sha256, ABC);
                assert_eq!(meta, m);
            }
            o => panic!("{o:?}"),
        }
        assert!(matches!(
            hash_path(&d.path().join("absent"), None, 1, &mut fast(), false),
            HashOutcome::Gone
        ));
    }

    #[test]
    fn hasher_refuses_symlink_swap() {
        let d = tempfile::tempdir().unwrap();
        let outside = d.path().join("outside");
        mkfifo(&outside);
        let p = d.path().join("watched");
        fs::write(&p, "abc").unwrap();
        let old = lstat_meta(&p).unwrap().key;
        fs::remove_file(&p).unwrap();
        symlink(&outside, &p).unwrap();
        let o = within_a_second(move || hash_path(&p, Some(old), 1 << 20, &mut fast(), false));
        match o {
            HashOutcome::Symlink { target, meta } => {
                assert_eq!(target, outside.as_os_str().as_encoded_bytes());
                assert_eq!(meta.kind, Kind::Symlink);
            }
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn hasher_detects_inode_swap() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, "abc").unwrap();
        let old = lstat_meta(&p).unwrap().key;
        let other = d.path().join("g");
        fs::write(&other, "xyz").unwrap();
        fs::rename(&other, &p).unwrap();
        match hash_path(&p, Some(old), 1 << 20, &mut fast(), false) {
            HashOutcome::InodeChanged(m) => assert_ne!(m.key, old),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn changed_while_hashing_retries_then_reports() {
        use std::io::Write as _;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, "ab").unwrap();
        let grow = |p: &Path| {
            let mut f = fs::OpenOptions::new().append(true).open(p).unwrap();
            f.write_all(b"c").unwrap();
        };
        // Changed during the first read only: the retry sees "abc".
        let mut tries = 0;
        let o = hash_file(&p, None, 1 << 20, &mut fast(), false, &mut |_| {
            tries += 1;
            if tries == 1 {
                grow(&p);
            }
        });
        assert!(
            matches!(&o, HashOutcome::Hashed { sha256, meta, .. } if sha256 == ABC && meta.size == 3),
            "{o:?}"
        );
        assert_eq!(tries, 2);
        // Changed during both.
        let o = hash_file(&p, None, 1 << 20, &mut fast(), false, &mut |_| grow(&p));
        assert!(matches!(o, HashOutcome::ChangedWhileHashing), "{o:?}");
    }

    #[test]
    fn size_cap_skips_hash_keeps_meta() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, "abcd").unwrap();
        match hash_path(&p, None, 3, &mut fast(), false) {
            HashOutcome::SkippedBySize(m) => assert_eq!(m.size, 4),
            o => panic!("{o:?}"),
        }
        assert!(matches!(
            hash_path(&p, None, 4, &mut fast(), false),
            HashOutcome::Hashed { .. }
        ));
    }

    #[test]
    fn fifo_is_not_blocked_on() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("fifo");
        mkfifo(&p);
        let o = within_a_second(move || hash_path(&p, None, 1 << 20, &mut fast(), false));
        assert!(
            matches!(&o, HashOutcome::MetaOnly(m) if m.kind == Kind::Other),
            "{o:?}"
        );
    }

    #[test]
    fn directory_is_meta_only() {
        let d = tempfile::tempdir().unwrap();
        let o = hash_path(d.path(), None, 1 << 20, &mut fast(), false);
        assert!(
            matches!(&o, HashOutcome::MetaOnly(m) if m.kind == Kind::Dir),
            "{o:?}"
        );
    }

    #[test]
    fn rate_cap_is_honoured() {
        let start = Instant::now();
        let mut t = start;
        let mut bucket = TokenBucket::new(16 << 10, 16 << 10, start);
        let data = vec![7u8; 64 << 10];
        let sha = sha256_stream(&mut &data[..], &mut bucket, || {
            t += Duration::from_millis(100);
            t
        })
        .unwrap();
        assert!(t - start >= Duration::from_secs(3), "{:?}", t - start);
        let mut unlimited = fast();
        assert_eq!(
            sha,
            sha256_stream(&mut &data[..], &mut unlimited, Instant::now).unwrap()
        );
    }

    #[test]
    fn prefix_hash_covers_only_the_prefix() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, "abc and more").unwrap();
        assert_eq!(hash_prefix(&p, 3, &mut fast()).as_deref(), Some(ABC));
        assert_eq!(
            hash_prefix(&p, 100, &mut fast()),
            None,
            "shorter than the prefix"
        );
        symlink(&p, d.path().join("l")).unwrap();
        assert_eq!(hash_prefix(&d.path().join("l"), 3, &mut fast()), None);
    }

    #[test]
    fn idle_priority_can_be_set() {
        std::thread::spawn(|| set_idle_priority().unwrap())
            .join()
            .unwrap();
    }
}
