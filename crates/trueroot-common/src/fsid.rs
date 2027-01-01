//! The kernel's identity for a file, `InodeKey { s_dev, ino }`, computed in
//! userspace. Shared by the catalogue and the policy compiler so the two can
//! never disagree about the key of one file.
//!
//! The device is not `stat`'s `st_dev`, for two reasons:
//! - **Encoding.** Userspace `dev_t` uses the `new_encode_dev`/glibc
//!   `makedev` layout (`minor & 0xff | major << 8 | (minor & !0xff) << 12`);
//!   the kernel's `s_dev` is `MKDEV(major, minor) = major << 20 | minor`.
//! - **Value.** `st_dev` comes from the filesystem's `getattr`, and some
//!   filesystems report a device other than the superblock's: btrfs gives
//!   each subvolume its own anonymous device, and overlayfs can report the
//!   underlying layer's. BPF reads `i_sb->s_dev` directly.
//!
//! `/proc/self/mountinfo` field 3 prints `MAJOR(sb->s_dev):MINOR(sb->s_dev)`
//! for each mount, and `statx(STATX_MNT_ID)` names the mount holding the
//! file, so the pair gives exactly the kernel's value. Needs Linux 5.8.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::InodeKey;

/// How much of somebody else's files may still be read, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimit {
    pub bytes: u64,
    pub time: Duration,
}

/// `statfs.f_type` of btrfs.
pub const BTRFS_SUPER_MAGIC: i64 = 0x9123_683E;
/// `f_type` of cgroup v2.
pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
/// `statfs.f_type` of overlayfs.
pub const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
/// `statfs.f_type` of bcachefs.
pub const BCACHEFS_SUPER_MAGIC: i64 = 0xca45_1a4e;

/// A text file, with U+FFFD for the bytes that are not UTF-8. For the files
/// that hold names somebody else chose (`/proc/<pid>/stat` and `maps`,
/// mountinfo, `/etc/passwd`): a strict read fails as a whole on one such
/// name. Only for fields that are ASCII, never for the names themselves.
pub fn read_lossy(path: impl AsRef<Path>) -> io::Result<String> {
    Ok(String::from_utf8_lossy(&fs::read(path)?).into_owned())
}

/// See [`read_proc_from`].
static PROC: OnceLock<BorrowedFd<'static>> = OnceLock::new();

/// Has this process read its files of `/proc` in `root`, a procfs that nobody
/// else uses. Without it, as in every command, that is `/proc`.
pub fn read_proc_from(root: BorrowedFd<'static>) {
    let _ = PROC.set(root);
}

/// Where `name`, a path below `/proc`, is read.
fn in_proc(name: &str) -> io::Result<(RawFd, CString)> {
    Ok(match PROC.get() {
        Some(root) => (root.as_raw_fd(), CString::new(name)?),
        None => (libc::AT_FDCWD, CString::new(format!("/proc/{name}"))?),
    })
}

/// The text of `name`, a path below `/proc`, as [`read_lossy`] has it.
pub fn read_proc(name: &str) -> io::Result<String> {
    let (dir, path) = in_proc(name)?;
    let mut text = Vec::new();
    open_at(dir, &path, libc::O_RDONLY)?.read_to_end(&mut text)?;
    // Not copied when it is UTF-8: the kernel's symbols are 10 MB and more.
    Ok(String::from_utf8(text)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Where the symlink `name`, a path below `/proc`, leads to.
pub fn read_proc_link(name: &str) -> io::Result<PathBuf> {
    let (dir, path) = in_proc(name)?;
    read_link_at(dir, &path)
}

fn open_at(dir: RawFd, path: &CStr, flags: libc::c_int) -> io::Result<fs::File> {
    // SAFETY: `path` is NUL-terminated and outlives the call.
    let fd = unsafe { libc::openat(dir, path.as_ptr(), libc::O_CLOEXEC | flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat` returned this descriptor and nothing else owns it.
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

fn read_link_at(dir: RawFd, path: &CStr) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: `path` is NUL-terminated, and `buf` is writable for the length
    // given.
    let n = unsafe { libc::readlinkat(dir, path.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    buf.truncate(n);
    Ok(std::ffi::OsString::from_vec(buf).into())
}

/// The kernel's internal `dev_t` encoding (`MKDEV`): `major << 20 | minor`.
pub fn encode_kernel_dev(major: u32, minor: u32) -> u64 {
    (u64::from(major) << 20) | u64::from(minor)
}

/// Device and inode as stat(2) has them. The device is not always the one the
/// kernel compares ([`Mounts::key`]): btrfs has one per subvolume, an overlay
/// one per layer.
pub fn stat_id(stx: &libc::statx) -> (u64, u64) {
    let dev = encode_kernel_dev(stx.stx_dev_major, stx.stx_dev_minor);
    (dev, stx.stx_ino)
}

fn parse_line(line: &str) -> Option<(u64, (u32, u32))> {
    let mut f = line.split_ascii_whitespace();
    let id = f.next()?.parse::<u64>().ok()?;
    let (maj, min) = f.nth(1)?.split_once(':')?;
    Some((id, (maj.parse().ok()?, min.parse().ok()?)))
}

/// The `major:minor` (field 3) of the `/proc/self/mountinfo` line whose
/// mount id (field 1) is `mnt_id`.
pub fn parse_mountinfo_dev(mountinfo: &str, mnt_id: u64) -> Option<(u32, u32)> {
    mountinfo
        .lines()
        .filter_map(parse_line)
        .find_map(|(id, dev)| (id == mnt_id).then_some(dev))
}

/// The kernel `s_dev` of mount `mnt_id` in `table`, the mountinfo of another
/// process. Keeps no more than the beginning of a line, stops at the mount
/// and reads no more than `left`, which it takes its share from.
pub fn find_kernel_dev(mut table: impl Read, mnt_id: u64, left: &mut ReadLimit) -> io::Result<u64> {
    /// More than the three fields before the names take.
    const HEAD: usize = 64;
    let began = Instant::now();
    let dev_in = |head: &[u8]| {
        parse_mountinfo_dev(&String::from_utf8_lossy(head), mnt_id)
            .map(|(maj, min)| encode_kernel_dev(maj, min))
    };
    let mut buf = vec![0; 64 << 10];
    let mut head = Vec::with_capacity(HEAD);
    let found = 'table: loop {
        if left.bytes == 0 || began.elapsed() >= left.time {
            break Err(io::Error::other("the mount table is too long"));
        }
        let max = usize::try_from(left.bytes).map_or(buf.len(), |b| b.min(buf.len()));
        let n = match table.read(&mut buf[..max]) {
            Ok(0) => break dev_in(&head).ok_or_else(|| io::ErrorKind::NotFound.into()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(e),
        };
        left.bytes -= n as u64;
        for part in buf[..n].split_inclusive(|&b| b == b'\n') {
            head.extend(&part[..part.len().min(HEAD - head.len())]);
            if part.ends_with(b"\n") {
                if let Some(dev) = dev_in(&head) {
                    break 'table Ok(dev);
                }
                head.clear();
            }
        }
    };
    left.time = left.time.saturating_sub(began.elapsed());
    found
}

/// A parsed mount table: mount id → kernel `s_dev`. Parse it once per pass
/// (catalogue resolve, policy compile) and key every file against it. A
/// table read before a mount appeared cannot key files on that mount.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mounts {
    devs: BTreeMap<u64, u64>,
}

impl Mounts {
    /// Reads `/proc/self/mountinfo`, see [`Mounts::of_table`].
    pub fn read() -> io::Result<Self> {
        Self::of_table(&read_proc("self/mountinfo")?)
    }

    /// Parses the text of `/proc/self/mountinfo`. An empty table is an
    /// error, so a caller can never mistake "no mounts" for "no files".
    pub fn of_table(mountinfo: &str) -> io::Result<Self> {
        let m = Self::parse(mountinfo);
        if m.devs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "/proc/self/mountinfo holds no parseable mount",
            ));
        }
        Ok(m)
    }

    /// Parses mountinfo text; malformed lines are skipped.
    pub fn parse(mountinfo: &str) -> Self {
        Self {
            devs: mountinfo
                .lines()
                .filter_map(parse_line)
                .map(|(id, (maj, min))| (id, encode_kernel_dev(maj, min)))
                .collect(),
        }
    }

    /// The kernel `s_dev` of the mount with this id.
    pub fn dev(&self, mnt_id: u64) -> Option<u64> {
        self.devs.get(&mnt_id).copied()
    }

    /// The kernel `s_dev` of the mount `stx` reports (`STATX_MNT_ID`).
    pub fn kernel_dev(&self, stx: &libc::statx) -> io::Result<u64> {
        if stx.stx_mask & libc::STATX_MNT_ID == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "statx returned no STATX_MNT_ID (kernel older than 5.8)",
            ));
        }
        self.dev(stx.stx_mnt_id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("mount id {} not in /proc/self/mountinfo", stx.stx_mnt_id),
            )
        })
    }

    /// The key of the file `stx` describes.
    pub fn key(&self, stx: &libc::statx) -> io::Result<InodeKey> {
        Ok(InodeKey {
            dev: self.kernel_dev(stx)?,
            ino: stx.stx_ino,
        })
    }

    /// The key of `path`'s file, symlinks followed.
    pub fn inode_key_for(&self, path: &Path) -> io::Result<InodeKey> {
        self.key(&statx(path, 0)?)
    }
}

/// The device number the kernel compares at exec and open:
/// `file->f_inode->i_sb->s_dev` of `path`'s file, as `major << 20 | minor`.
/// Symlinks are followed. Reads mountinfo on every call; use [`Mounts`] for
/// more than one file.
pub fn kernel_dev_for(path: &Path) -> io::Result<u64> {
    Mounts::read()?.kernel_dev(&statx(path, 0)?)
}

/// The kernel's `InodeKey` for `path`'s file, symlinks followed. Reads
/// mountinfo on every call; use [`Mounts::inode_key_for`] for more than one
/// file.
pub fn inode_key_for(path: &Path) -> io::Result<InodeKey> {
    Mounts::read()?.inode_key_for(path)
}

/// One file, directory or symlink, held open (`O_PATH`) so that all that is
/// asked of it is about the same object, whatever happens to its name.
#[derive(Debug)]
pub struct Handle {
    file: fs::File,
    stx: libc::statx,
}

impl Handle {
    /// Opens `name` in `dir`, or the absolute path `name` without one. A
    /// symlink at the end is not followed.
    pub fn open(dir: Option<&Handle>, name: &Path) -> io::Result<Self> {
        Self::open_at(dir, name, libc::O_NOFOLLOW)
    }

    /// Opens what `path` leads to, symlinks followed by the kernel.
    pub fn follow(path: &Path) -> io::Result<Self> {
        Self::open_at(None, path, 0)
    }

    fn open_at(dir: Option<&Handle>, name: &Path, flags: libc::c_int) -> io::Result<Self> {
        let c = CString::new(name.as_os_str().as_bytes())?;
        let at = dir.map_or(libc::AT_FDCWD, |d| d.file.as_raw_fd());
        let file = open_at(at, &c, libc::O_PATH | flags)?;
        let flags = libc::AT_EMPTY_PATH | libc::AT_STATX_SYNC_AS_STAT;
        let stx = statx_at(file.as_raw_fd(), c"", flags)?;
        Ok(Self { file, stx })
    }

    pub fn key(&self, mounts: &Mounts) -> io::Result<InodeKey> {
        mounts.key(&self.stx)
    }

    pub fn uid(&self) -> u32 {
        self.stx.stx_uid
    }

    /// Type and permissions, as in `st_mode`.
    pub fn mode(&self) -> u32 {
        u32::from(self.stx.stx_mode)
    }

    pub fn is_file(&self) -> bool {
        self.mode() & libc::S_IFMT == libc::S_IFREG
    }

    pub fn is_dir(&self) -> bool {
        self.mode() & libc::S_IFMT == libc::S_IFDIR
    }

    pub fn is_symlink(&self) -> bool {
        self.mode() & libc::S_IFMT == libc::S_IFLNK
    }

    /// Where the object is now, without a symlink in the path.
    pub fn path(&self) -> io::Result<PathBuf> {
        read_proc_link(&format!("self/fd/{}", self.file.as_raw_fd()))
    }

    /// The target of this symlink.
    pub fn read_link(&self) -> io::Result<PathBuf> {
        read_link_at(self.file.as_raw_fd(), c"")
    }
}

impl AsRawFd for Handle {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

/// `statx(2)` with type, mode, owner, inode and mount id. `flags` is passed
/// through (e.g. `AT_SYMLINK_NOFOLLOW`), with `AT_STATX_SYNC_AS_STAT` added.
pub fn statx(path: &Path, flags: libc::c_int) -> io::Result<libc::statx> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    statx_at(libc::AT_FDCWD, &c, flags | libc::AT_STATX_SYNC_AS_STAT)
}

/// [`statx`] of the file `fd` is open on (`O_PATH` is enough), with its size,
/// from what the kernel holds of it: on a network mount a server that is gone would hold up
/// the caller for as long as it is. Inode number and mount id do not change
/// while the file is open; type, mode, owner and size can be out of date.
pub fn statx_fd(fd: BorrowedFd<'_>) -> io::Result<libc::statx> {
    let flags = libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC;
    statx_at(fd.as_raw_fd(), c"", flags)
}

/// [`statx_fd`] of the file `path` leads to, for links of `/proc` that lead to
/// a file the kernel has open: looking up any other path can wait for a server.
pub fn statx_cached(path: &Path) -> io::Result<libc::statx> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    statx_at(libc::AT_FDCWD, &c, libc::AT_STATX_DONT_SYNC)
}

fn statx_at(dir: libc::c_int, c: &CStr, flags: libc::c_int) -> io::Result<libc::statx> {
    // SAFETY: an all-zero statx is a valid value (integers and padding).
    let mut stx: libc::statx = unsafe { core::mem::zeroed() };
    let mut mask = libc::STATX_TYPE
        | libc::STATX_MODE
        | libc::STATX_UID
        | libc::STATX_INO
        | libc::STATX_MNT_ID;
    // Asked of a network mount with a sync, it would write out dirty pages.
    if flags & libc::AT_STATX_DONT_SYNC != 0 {
        mask |= libc::STATX_SIZE;
    }
    // SAFETY: `c` is NUL-terminated and `stx` is a valid, writable statx;
    // both outlive the call.
    let rc = unsafe { libc::statx(dir, c.as_ptr(), flags, mask, &mut stx) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stx)
}

/// `statfs(2).f_type` of the filesystem holding `path`.
pub fn fs_magic(path: &Path) -> io::Result<i64> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: an all-zero statfs is a valid value (integers only).
    let mut st: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and `st` is a valid, writable statfs.
    if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // `f_type`'s type varies by architecture and libc (glibc x86_64: i64;
    // musl x86_64: u64). Filesystem magics fit in 32 bits, so `as` is exact.
    #[allow(clippy::unnecessary_cast)]
    Ok(st.f_type as i64)
}

/// [`fs_magic`] of the filesystem an open file is on.
pub fn file_magic(file: &fs::File) -> io::Result<i64> {
    // SAFETY: an all-zero statfs is a valid value (integers only).
    let mut st: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: the descriptor is open while `file` is borrowed, and `st` is a
    // valid, writable statfs.
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // As in `fs_magic`.
    #[allow(clippy::unnecessary_cast)]
    Ok(st.f_type as i64)
}

/// True when `(s_dev, ino)` identifies at most one file on a filesystem of
/// type `magic`. btrfs and bcachefs number inodes per subvolume while every
/// subvolume shares the superblock's `s_dev`, and an unprivileged user can
/// create subvolumes, so a chosen inode number can be made to collide.
pub fn inode_key_is_unique(magic: i64) -> bool {
    !matches!(magic, BTRFS_SUPER_MAGIC | BCACHEFS_SUPER_MAGIC)
}
