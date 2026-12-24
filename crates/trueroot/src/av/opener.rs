//! Opening a file to scan: never follows a symlink, never blocks on a FIFO
//! or a device, never touches a filesystem that can hang, and only hands
//! over the file the kernel named.
//!
//! The key of an opened file is the kernel's (`i_sb->s_dev`, inode), found
//! from the open descriptor with `statx(STATX_MNT_ID)` and the mount table
//! (`trueroot_common::fsid`). `stat`'s `st_dev` is not that value on btrfs
//! or overlayfs, so nothing here derives a key from `Metadata`.

use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use trueroot_common::InodeKey;
use trueroot_common::fsid::Mounts;

use super::cache::{Cookie, SkipReason};
use super::rules::{is_excluded, path_is_excluded};

/// Filesystem types whose `open` or `read` can wait on a remote server or a
/// userspace daemon for as long as it likes.
fn is_hang_type(fstype: &str) -> bool {
    matches!(
        fstype,
        "fuse" | "nfs" | "nfs4" | "cifs" | "smb3" | "autofs" | "9p" | "ceph"
    ) || fstype.starts_with("fuse.")
}

/// `\040`-style octal escapes, as mountinfo writes a space, tab, newline or
/// backslash in a path. Every other byte stands for itself.
pub(super) fn unescape(b: &[u8]) -> PathBuf {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = (b[i] == b'\\' && i + 3 < b.len())
            .then(|| std::str::from_utf8(&b[i + 1..i + 4]).ok())
            .flatten()
            .and_then(|s| u8::from_str_radix(s, 8).ok());
        match octal {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    PathBuf::from(OsString::from_vec(out))
}

/// Which mount points hold a filesystem that can hang.
#[derive(Clone, Debug, Default)]
pub struct HangFs {
    /// (mount point, hang-prone), in mountinfo order.
    mounts: Vec<(PathBuf, bool)>,
}

impl HangFs {
    /// Parses `/proc/self/mountinfo`; malformed lines are skipped. Fields
    /// end at a space and nowhere else: a mount point can hold any other
    /// white space as it is.
    pub fn from_mountinfo(mountinfo: impl AsRef<[u8]>) -> Self {
        let mounts = mountinfo
            .as_ref()
            .split(|&b| b == b'\n')
            .filter_map(|line| {
                let dash = line.windows(3).position(|w| w == b" - ")?;
                let point = line[..dash].split(|&b| b == b' ').nth(4)?;
                let fstype = line[dash + 3..].split(|&b| b == b' ').next()?;
                let hang = std::str::from_utf8(fstype).is_ok_and(is_hang_type);
                Some((unescape(point), hang))
            })
            .collect();
        Self { mounts }
    }

    /// True when the mount holding `path` is hang-prone. The longest mount
    /// point that is a prefix of `path` decides; of two mounts on one
    /// point, the later one (the one on top).
    pub fn is_hang(&self, path: &Path) -> bool {
        let mut best: Option<(usize, bool)> = None;
        for (point, hang) in &self.mounts {
            if !path.starts_with(point) {
                continue;
            }
            let depth = point.components().count();
            if best.is_none_or(|(d, _)| depth >= d) {
                best = Some((depth, *hang));
            }
        }
        best.is_some_and(|(_, hang)| hang)
    }
}

/// One reading of the mount table: the kernel device of every mount, and
/// which mounts can hang. A file on a mount made after the reading cannot
/// be keyed until the table is read again.
#[derive(Clone, Debug, Default)]
pub struct MountView {
    pub mounts: Mounts,
    pub hang: HangFs,
}

impl MountView {
    pub fn read() -> io::Result<Self> {
        Ok(Self::parse(fs::read("/proc/self/mountinfo")?))
    }

    pub fn parse(mountinfo: impl AsRef<[u8]>) -> Self {
        let mountinfo = mountinfo.as_ref();
        Self {
            mounts: Mounts::parse(&String::from_utf8_lossy(mountinfo)),
            hang: HangFs::from_mountinfo(mountinfo),
        }
    }
}

pub enum Opened {
    File {
        fd: OwnedFd,
        key: InodeKey,
        cookie: Cookie,
        md: Box<Metadata>,
    },
    Skip(SkipReason),
}

/// The kernel's key of the open file `fd`.
pub fn key_of_fd(fd: BorrowedFd, mounts: &Mounts) -> io::Result<InodeKey> {
    // SAFETY: an all-zero statx is a valid value (integers and padding).
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open, the path is an empty NUL-terminated string
    // (AT_EMPTY_PATH: the descriptor itself), and `stx` is writable.
    let rc = unsafe {
        libc::statx(
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_INO | libc::STATX_MNT_ID,
            &mut stx,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    mounts.key(&stx)
}

/// Opens `path` without waiting on anything and checks what was opened.
fn open_checked(
    path: &Path,
    follow: bool,
    want: Option<InodeKey>,
    view: &MountView,
    excluded: &[PathBuf],
) -> Opened {
    let nofollow = if follow { 0 } else { libc::O_NOFOLLOW };
    // O_NONBLOCK: a FIFO with no writer returns at once instead of waiting.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(nofollow | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(path)
    {
        Ok(f) => f,
        // Gone, a symlink (ELOOP), unreadable: there is no file to scan.
        Err(_) => return Opened::Skip(SkipReason::Vanished),
    };
    let md = match file.metadata() {
        Ok(md) if md.is_file() => md,
        _ => return Opened::Skip(SkipReason::Vanished),
    };
    if is_excluded(file.as_fd(), excluded) {
        return Opened::Skip(SkipReason::Vanished);
    }
    let key = match key_of_fd(file.as_fd(), &view.mounts) {
        Ok(k) => k,
        Err(_) => return Opened::Skip(SkipReason::Unresolved),
    };
    if want.is_some_and(|w| w != key) {
        return Opened::Skip(SkipReason::Unresolved);
    }
    Opened::File {
        cookie: Cookie::of(&md),
        fd: file.into(),
        key,
        md: Box::new(md),
    }
}

/// Opens the regular file at `path` for scanning. A path under `excluded`
/// or on a hang-prone mount is refused before any `open`; a symlink, a
/// FIFO, a device or a directory is `Vanished`; a file that is not `want`
/// is `Unresolved`.
pub fn open_path(
    path: &Path,
    want: Option<InodeKey>,
    view: &MountView,
    excluded: &[PathBuf],
) -> Opened {
    if path_is_excluded(path, excluded) {
        return Opened::Skip(SkipReason::Vanished);
    }
    if view.hang.is_hang(path) {
        return Opened::Skip(SkipReason::Fs);
    }
    open_checked(path, false, want, view, excluded)
}

/// Opens the image the kernel reported at an exec: the running process's
/// own `/proc/<tgid>/exe` first, then `path`, each accepted only if it is
/// the file `exe`.
pub fn open_exec(
    tgid: u32,
    exe: InodeKey,
    path: &Path,
    view: &MountView,
    excluded: &[PathBuf],
) -> Opened {
    if view.hang.is_hang(path) {
        return Opened::Skip(SkipReason::Fs);
    }
    let link = PathBuf::from(format!("/proc/{tgid}/exe"));
    // Where the link leads decides whether opening it could hang.
    if let Ok(target) = fs::read_link(&link) {
        if view.hang.is_hang(&target) {
            return Opened::Skip(SkipReason::Fs);
        }
        if let opened @ Opened::File { .. } = open_checked(&link, true, Some(exe), view, excluded) {
            return opened;
        }
    }
    // The path may itself be a symlink (`/usr/bin/python`); following it is
    // safe because only the file with the kernel's key is accepted.
    match open_checked(path, true, Some(exe), view, excluded) {
        opened @ Opened::File { .. } => opened,
        Opened::Skip(_) => Opened::Skip(SkipReason::Unresolved),
    }
}

/// True when the open file still has the change cookie `before`. A result
/// for a file that changed while it was being read is discarded.
pub fn unchanged(fd: BorrowedFd, before: &Cookie) -> bool {
    let Ok(dup) = fd.try_clone_to_owned() else {
        return false;
    };
    File::from(dup)
        .metadata()
        .is_ok_and(|md| Cookie::of(&md) == *before)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    // Plain files only; no rule text and no marker is written here.
    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn view() -> MountView {
        MountView::read().unwrap()
    }

    const MOUNTINFO: &str = "\
22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw
30 22 0:27 / /home rw shared:2 - btrfs /dev/sdb rw
41 30 0:50 / /home/u/remote rw - fuse.sshfs host:/ rw
42 30 0:51 / /home/u/remote/local rw - ext4 /dev/sdc rw
43 22 0:52 / /mnt/nfs rw - nfs4 server:/x rw
44 22 0:53 / /mnt/with\\040space rw - cifs //s/x rw
45 22 0:54 / /mnt/p9 rw - 9p host rw
46 22 0:55 / /mnt/fusectl rw - fusectl fusectl rw
47 22 0:56 / /mnt/plainfuse rw - fuse src rw
";

    #[test]
    fn fuse_and_nfs_mounts_are_skipped_as_fs() {
        let h = HangFs::from_mountinfo(MOUNTINFO);
        for p in [
            "/home/u/remote/file",
            "/home/u/remote",
            "/mnt/nfs/a/b",
            "/mnt/with space/x",
            "/mnt/p9/x",
            "/mnt/plainfuse/x",
        ] {
            assert!(h.is_hang(Path::new(p)), "{p}");
        }
        for p in [
            "/",
            "/etc/passwd",
            "/home/u/file",
            "/mnt/nfsx/a",
            "/mnt/fusectl/x",
        ] {
            assert!(!h.is_hang(Path::new(p)), "{p}");
        }
    }

    #[test]
    fn longest_mount_prefix_wins() {
        let h = HangFs::from_mountinfo(MOUNTINFO);
        assert!(!h.is_hang(Path::new("/home/u/remote/local/file")));
        assert!(h.is_hang(Path::new("/home/u/remote/other/file")));
        assert!(!h.is_hang(Path::new("/home/u/remotely")));
    }

    #[test]
    fn regular_file_opens_with_its_key_and_cookie() {
        let d = dir();
        let p = d.path().join("f");
        fs::write(&p, b"hello").unwrap();
        let want = trueroot_common::fsid::inode_key_for(&p).unwrap();
        let Opened::File {
            fd,
            key,
            cookie,
            md,
        } = open_path(&p, Some(want), &view(), &[])
        else {
            panic!("not opened");
        };
        assert_eq!(key, want);
        assert_eq!(cookie.size, 5);
        assert_eq!(md.len(), 5);
        assert!(unchanged(fd.as_fd(), &cookie));
        // A hang-prone mount is refused before any open.
        let mut v = view();
        v.hang = HangFs::from_mountinfo(&format!(
            "9 1 0:9 / {} rw - nfs4 s:/x rw\n",
            d.path().display()
        ));
        assert!(matches!(
            open_path(&p, None, &v, &[]),
            Opened::Skip(SkipReason::Fs)
        ));
        // A missing file has vanished.
        assert!(matches!(
            open_path(&d.path().join("gone"), None, &view(), &[]),
            Opened::Skip(SkipReason::Vanished)
        ));
        // An excluded root is never opened.
        assert!(matches!(
            open_path(&p, None, &view(), &[d.path().to_owned()]),
            Opened::Skip(SkipReason::Vanished)
        ));
    }

    /// Review finding on this task: `Metadata` cannot give the kernel's key
    /// (no mount id; on btrfs and overlayfs `st_dev` is not `s_dev`). The
    /// device must be the mount table's entry for the file's mount, so a
    /// table that says something else than `st_dev` must win.
    #[test]
    fn key_device_comes_from_the_mount_table_not_st_dev() {
        use std::os::unix::fs::MetadataExt;
        let d = dir();
        let p = d.path().join("f");
        fs::write(&p, b"x").unwrap();
        let mnt_id = trueroot_common::fsid::statx(&p, 0).unwrap().stx_mnt_id;
        let table = format!("{mnt_id} 1 0:99 / /somewhere rw - btrfs /dev/x rw\n");
        let f = File::open(&p).unwrap();
        let key = key_of_fd(f.as_fd(), &Mounts::parse(&table)).unwrap();
        assert_eq!(key.dev, trueroot_common::fsid::encode_kernel_dev(0, 99));
        assert_eq!(key.ino, f.metadata().unwrap().ino());
        // A mount that is not in the table is an error, never a guess.
        assert!(key_of_fd(f.as_fd(), &Mounts::parse("")).is_err());
        let mut v = view();
        v.mounts = Mounts::parse("");
        assert!(matches!(
            open_path(&p, None, &v, &[]),
            Opened::Skip(SkipReason::Unresolved)
        ));
    }

    #[test]
    fn symlink_is_not_followed() {
        let d = dir();
        let target = d.path().join("target");
        fs::write(&target, b"x").unwrap();
        let link = d.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            open_path(&link, None, &view(), &[]),
            Opened::Skip(SkipReason::Vanished)
        ));
    }

    #[test]
    fn fifo_does_not_block_and_is_skipped() {
        let d = dir();
        let p = d.path().join("fifo");
        let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // Without O_NONBLOCK this open would wait for a writer forever.
        assert!(matches!(
            open_path(&p, None, &view(), &[]),
            Opened::Skip(SkipReason::Vanished)
        ));
        assert!(matches!(
            open_path(d.path(), None, &view(), &[]),
            Opened::Skip(SkipReason::Vanished)
        ));
    }

    #[test]
    fn wrong_key_is_unresolved() {
        let d = dir();
        let p = d.path().join("f");
        fs::write(&p, b"x").unwrap();
        let mut want = trueroot_common::fsid::inode_key_for(&p).unwrap();
        want.ino += 1;
        assert!(matches!(
            open_path(&p, Some(want), &view(), &[]),
            Opened::Skip(SkipReason::Unresolved)
        ));
        // Neither /proc/<tgid>/exe nor the path is the wanted file.
        assert!(matches!(
            open_exec(std::process::id(), want, &p, &view(), &[]),
            Opened::Skip(SkipReason::Unresolved)
        ));
    }

    #[test]
    fn open_exec_prefers_the_running_image() {
        let exe = std::env::current_exe().unwrap();
        let want = trueroot_common::fsid::inode_key_for(&exe).unwrap();
        // The path is wrong, but /proc/<tgid>/exe is the wanted file.
        let Opened::File { key, .. } = open_exec(
            std::process::id(),
            want,
            Path::new("/nonexistent"),
            &view(),
            &[],
        ) else {
            panic!("not opened through /proc/<tgid>/exe");
        };
        assert_eq!(key, want);
        // A dead tgid falls back to the path.
        let Opened::File { key, .. } = open_exec(u32::MAX - 1, want, &exe, &view(), &[]) else {
            panic!("not opened through the path");
        };
        assert_eq!(key, want);
    }

    #[test]
    fn changed_cookie_discards_result() {
        let d = dir();
        let p = d.path().join("f");
        fs::write(&p, b"hello").unwrap();
        let Opened::File { fd, cookie, .. } = open_path(&p, None, &view(), &[]) else {
            panic!("not opened");
        };
        assert!(unchanged(fd.as_fd(), &cookie));
        // ctime has a coarse clock: make sure the write lands on a later tick.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut f = fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"more").unwrap();
        assert!(!unchanged(fd.as_fd(), &cookie), "after a write");

        let Opened::File { fd, cookie, .. } = open_path(&p, None, &view(), &[]) else {
            panic!("not opened");
        };
        f.set_len(0).unwrap();
        assert!(!unchanged(fd.as_fd(), &cookie), "after a truncate");
    }
}
