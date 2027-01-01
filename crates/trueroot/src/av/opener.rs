//! Opening a file to scan: never follows a symlink, never blocks on a FIFO
//! or a device, never touches a filesystem that can hang, and only hands
//! over the file the kernel named.
//!
//! Files and directories of ordinary users, and file systems that they mount,
//! may never answer. So a file is
//! first looked up without being opened (`O_PATH`), by a helper process where
//! that could wait ([`super::files::Looker`]), and opened only when it is on a
//! mount of this process's own table that cannot hang.
//!
//! The key of an opened file is the kernel's (`i_sb->s_dev`, inode), found
//! from the open descriptor with `statx(STATX_MNT_ID)` and the mount table
//! (`trueroot_common::fsid`). `stat`'s `st_dev` is not that value on btrfs
//! or overlayfs, so nothing here derives a key from `Metadata`.

use std::ffi::{CString, OsString};
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process;

use trueroot_common::InodeKey;
use trueroot_common::fsid::{Mounts, statx_fd};

use super::cache::{Cookie, SkipReason};
use super::rules::{is_excluded, path_is_excluded};
use crate::helper::NoAnswer;
use crate::procfs::Procfs;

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
    /// (mount id, mount point, hang-prone), in mountinfo order.
    mounts: Vec<(u64, PathBuf, bool)>,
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
                let mut head = line[..dash].split(|&b| b == b' ');
                let id = std::str::from_utf8(head.next()?).ok()?.parse().ok()?;
                let point = head.nth(3)?;
                let fstype = line[dash + 3..].split(|&b| b == b' ').next()?;
                let hang = std::str::from_utf8(fstype).is_ok_and(is_hang_type);
                Some((id, unescape(point), hang))
            })
            .collect();
        Self { mounts }
    }

    /// True when the mount holding `path` is hang-prone. The longest mount
    /// point that is a prefix of `path` decides; of two mounts on one
    /// point, the later one (the one on top).
    pub fn is_hang(&self, path: &Path) -> bool {
        let mut best: Option<(usize, bool)> = None;
        for (_, point, hang) in &self.mounts {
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

    /// The same for the mount with this id.
    fn is_hang_mount(&self, id: u64) -> bool {
        self.mounts.iter().any(|(i, _, hang)| *i == id && *hang)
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
        Ok(Self::parse(
            Procfs::own()?.read(process::id(), "mountinfo")?,
        ))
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

/// How a path is looked up, as by [`look`]: the flag says whether a symlink at
/// the end is followed. [`NoAnswer`] is a lookup that was given up.
pub type Look<'a> = &'a mut dyn FnMut(&Path, bool) -> io::Result<OwnedFd>;

fn look_with(path: &Path, follow: bool, resolve: u64) -> io::Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    let nofollow = if follow { 0 } else { libc::O_NOFOLLOW };
    // SAFETY: an all-zero open_how is a valid value (integers only).
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC | nofollow) as u64;
    how.resolve = resolve;
    // SAFETY: `c` is NUL-terminated, `how` is a valid open_how of the size
    // passed, and both outlive the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c.as_ptr(),
            &raw const how,
            size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openat2` returned this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Looks `path` up with what the kernel has in memory (`RESOLVE_CACHED`): that
/// takes no lock and asks no file system. `WouldBlock` when it is not enough.
pub fn look_cached(path: &Path, follow: bool) -> io::Result<OwnedFd> {
    look_with(path, follow, libc::RESOLVE_CACHED).map_err(|e| match e.raw_os_error() {
        // Linux before 5.12 does not know the flag.
        Some(libc::EINVAL) => io::ErrorKind::WouldBlock.into(),
        _ => e,
    })
}

/// Looks `path` up for as long as that takes.
pub fn look(path: &Path, follow: bool) -> io::Result<OwnedFd> {
    look_with(path, follow, 0)
}

/// Set when a helper process gave no answer.
pub(super) fn no_answer(e: &io::Error) -> Option<&NoAnswer> {
    e.get_ref()?.downcast_ref()
}

/// Why there is no file: there was no answer, or else it is gone, or cannot be
/// reached.
pub(super) fn why_not(e: &io::Error) -> SkipReason {
    match no_answer(e) {
        Some(NoAnswer::Late | NoAnswer::Refused) => SkipReason::Timeout,
        Some(NoAnswer::Failed(_)) => SkipReason::IoError,
        None => SkipReason::Vanished,
    }
}

/// The kernel's key of the open file `fd`.
pub fn key_of_fd(fd: BorrowedFd, mounts: &Mounts) -> io::Result<InodeKey> {
    mounts.key(&statx_fd(fd)?)
}

/// Opens the file that was looked up, if it is a regular one, on a mount that
/// is known and cannot hang, and `want`. Nothing before that waits.
fn open_found(
    found: io::Result<OwnedFd>,
    want: Option<InodeKey>,
    view: &MountView,
    excluded: &[PathBuf],
) -> Opened {
    let found = match found {
        Ok(fd) => fd,
        Err(e) => return Opened::Skip(why_not(&e)),
    };
    let Ok(stx) = statx_fd(found.as_fd()) else {
        return Opened::Skip(SkipReason::Vanished);
    };
    // A symlink, too, when it was not to be followed.
    if u32::from(stx.stx_mode) & libc::S_IFMT != libc::S_IFREG
        || is_excluded(found.as_fd(), excluded)
    {
        return Opened::Skip(SkipReason::Vanished);
    }
    let Ok(key) = view.mounts.key(&stx) else {
        return Opened::Skip(SkipReason::Unresolved);
    };
    if view.hang.is_hang_mount(stx.stx_mnt_id) {
        return Opened::Skip(SkipReason::Fs);
    }
    if want.is_some_and(|w| w != key) {
        return Opened::Skip(SkipReason::Unresolved);
    }
    // O_NONBLOCK: a file with a lease is refused at once.
    let opened = Procfs::own()
        .and_then(|proc| proc.reopen(found.as_fd(), libc::O_NONBLOCK | libc::O_NOCTTY))
        .and_then(|file| Ok((file.metadata()?, file)));
    let Ok((md, file)) = opened else {
        return Opened::Skip(SkipReason::Vanished);
    };
    Opened::File {
        cookie: Cookie::of(&md),
        fd: file.into(),
        key,
        md: Box::new(md),
    }
}

/// Opens the regular file at `path` for scanning. A path under `excluded`
/// or on a hang-prone mount is refused before anything is looked up; a
/// symlink, a FIFO, a device or a directory is `Vanished`; a file that is not
/// `want` or on a mount this process does not have is `Unresolved`.
pub fn open_path(
    path: &Path,
    want: Option<InodeKey>,
    view: &MountView,
    excluded: &[PathBuf],
    look: Look,
) -> Opened {
    if path_is_excluded(path, excluded) {
        return Opened::Skip(SkipReason::Vanished);
    }
    if view.hang.is_hang(path) {
        return Opened::Skip(SkipReason::Fs);
    }
    open_found(look(path, false), want, view, excluded)
}

/// Opens the image the kernel reported at an exec: the running process's
/// own `/proc/<tgid>/exe` first, then the daemon's, then `path`, each accepted
/// only if it is the file `exe`.
pub fn open_exec(
    tgid: u32,
    exe: InodeKey,
    path: &Path,
    view: &MountView,
    excluded: &[PathBuf],
    look: Look,
) -> Opened {
    if view.hang.is_hang(path) {
        return Opened::Skip(SkipReason::Fs);
    }
    // It leads to a file that is open: there is no name to look up.
    let run_by = |pid| {
        let runs = Procfs::own().and_then(|proc| proc.exe_file(pid));
        open_found(runs.map(OwnedFd::from), Some(exe), view, excluded)
    };
    let opened = run_by(tgid);
    if matches!(opened, Opened::File { .. } | Opened::Skip(SkipReason::Fs)) {
        return opened;
    }
    // A helper of the daemon runs its program by a name that nobody else has.
    if let opened @ Opened::File { .. } = run_by(process::id()) {
        return opened;
    }
    // The path may itself be a symlink (`/usr/bin/python`); following it is
    // safe because only the file with the kernel's key is accepted.
    match open_found(look(path, true), Some(exe), view, excluded) {
        Opened::Skip(SkipReason::Vanished) => Opened::Skip(SkipReason::Unresolved),
        opened => opened,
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
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::symlink;

    // With time for the lookup.
    fn open_path(p: &Path, want: Option<InodeKey>, v: &MountView, not: &[PathBuf]) -> Opened {
        super::open_path(p, want, v, not, &mut look)
    }

    fn open_exec(tgid: u32, exe: InodeKey, p: &Path, v: &MountView, not: &[PathBuf]) -> Opened {
        super::open_exec(tgid, exe, p, v, not, &mut look)
    }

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

    /// A helper of the daemon that has ended: nothing is left of its process,
    /// and the name it was started by was in a procfs of the daemon's.
    #[test]
    fn the_daemons_own_program_is_found_without_its_process() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let gone = child.id();
        child.wait().unwrap();
        let own = trueroot_common::fsid::inode_key_for(&std::env::current_exe().unwrap()).unwrap();
        let other = trueroot_common::fsid::inode_key_for(Path::new("/")).unwrap();
        let open = |key| open_exec(gone, key, Path::new("7/exe"), &view(), &[]);
        assert!(matches!(open(own), Opened::File { key, .. } if key == own));
        assert!(matches!(open(other), Opened::Skip(SkipReason::Unresolved)));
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
