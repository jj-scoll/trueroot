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
use trueroot_common::fsid::{
    Mounts, OVERLAYFS_SUPER_MAGIC, file_magic, inode_key_is_unique, statx_fd,
};

use super::cache::{Cookie, SkipReason};
use super::queue::is_whole;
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
/// takes no lock and asks no file system. `WouldBlock` when it is not enough, and
/// it never is for a link in /proc to what a process has open.
pub fn look_cached(path: &Path, follow: bool) -> io::Result<OwnedFd> {
    let resolve = libc::RESOLVE_CACHED | libc::RESOLVE_NO_MAGICLINKS;
    look_with(path, follow, resolve).map_err(|e| match e.raw_os_error() {
        // Linux before 5.12 does not know the flag.
        Some(libc::EINVAL) => io::ErrorKind::WouldBlock.into(),
        _ => e,
    })
}

/// Looks `path` up for as long as that takes.
pub fn look(path: &Path, follow: bool) -> io::Result<OwnedFd> {
    look_with(path, follow, 0)
}

/// [`look`], but not through what a process has open: such a link in /proc is
/// `ELOOP`. For a name that another process used, `/proc/self` is not this one.
pub fn look_apart(path: &Path, follow: bool) -> io::Result<OwnedFd> {
    look_with(path, follow, libc::RESOLVE_NO_MAGICLINKS)
}

/// [`look`] for the name that a file was started by. Where another file can have
/// its key, the name has to lead there for every process: `ENOTUNIQ` if it is not
/// a whole one, or one that [`look_apart`] does not follow.
pub fn look_started(path: &Path, follow: bool) -> io::Result<OwnedFd> {
    look_started_on(file_magic, path, follow)
}

/// [`look_started`]. `magic` says which file system a file is on.
fn look_started_on(
    magic: fn(&File) -> io::Result<i64>,
    path: &Path,
    follow: bool,
) -> io::Result<OwnedFd> {
    if is_whole(path) {
        match look_apart(path, follow) {
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {}
            looked => return looked,
        }
    }
    let found = File::from(look(path, follow)?);
    if magic(&found).is_ok_and(key_names_one_file) {
        return Ok(found.into());
    }
    Err(io::Error::from_raw_os_error(libc::ENOTUNIQ))
}

/// Set when a helper process gave no answer.
pub(super) fn no_answer(e: &io::Error) -> Option<&NoAnswer> {
    e.get_ref()?.downcast_ref()
}

/// Why there is no file: there was no answer, or nobody knows which one it is
/// ([`look_started`]), or else it is gone, or cannot be reached.
pub(super) fn why_not(e: &io::Error) -> SkipReason {
    match no_answer(e) {
        Some(NoAnswer::Late | NoAnswer::Refused) => SkipReason::Timeout,
        Some(NoAnswer::Failed(_)) => SkipReason::IoError,
        None if e.raw_os_error() == Some(libc::ENOTUNIQ) => SkipReason::Unresolved,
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

/// Whether two files of a file system of type `magic` never have one key. The
/// layers of an overlay can have the same inode numbers.
fn key_names_one_file(magic: i64) -> bool {
    magic != OVERLAYFS_SUPER_MAGIC && inode_key_is_unique(magic)
}

/// Opens the image the kernel reported at an exec: the running process's
/// own `/proc/<tgid>/exe` first, then the daemon's, if its key names no other
/// file, then `path`, each accepted only if it is the file `exe`.
pub fn open_exec(
    tgid: u32,
    exe: InodeKey,
    path: &Path,
    view: &MountView,
    excluded: &[PathBuf],
    look: Look,
) -> Opened {
    open_exec_on(file_magic, tgid, exe, path, view, excluded, look)
}

/// [`open_exec`]. `magic` says which file system a file is on.
fn open_exec_on(
    magic: fn(&File) -> io::Result<i64>,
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
    let runs = Procfs::own().and_then(|proc| proc.exe_file(tgid));
    let opened = open_found(runs.map(OwnedFd::from), Some(exe), view, excluded);
    if matches!(opened, Opened::File { .. } | Opened::Skip(SkipReason::Fs)) {
        return opened;
    }
    // The helpers of a command run this program, too, and end as soon as the
    // daemon's. Its file system is asked last: that can wait.
    let own = Procfs::own().and_then(|proc| proc.exe_file(process::id()));
    if let Ok(own) = own
        && let Ok(found) = own.try_clone()
        && let opened @ Opened::File { .. } =
            open_found(Ok(found.into()), Some(exe), view, excluded)
        && magic(&own).is_ok_and(key_names_one_file)
    {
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
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::symlink;

    use trueroot_common::fsid::{BCACHEFS_SUPER_MAGIC, BTRFS_SUPER_MAGIC};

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
    /// and the name it was started by was in a procfs of the daemon's. Who
    /// started it is in the kernel's record; the event names another process.
    fn open_ended(magic: Magic, by: u32, name: &str, exe: InodeKey) -> Opened {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let gone = child.id();
        child.wait().unwrap();
        let event: trueroot_events::Event = serde_json::from_str(include_str!(
            "../../../trueroot-events/tests/golden/process_exec.json"
        ))
        .unwrap();
        // SAFETY: a padding-free `repr(C)` record of integers and bytes.
        let mut raw: trueroot_common::RawExec = unsafe { std::mem::zeroed() };
        (raw.hdr.tgid, raw.hdr.ppid, raw.exe) = (gone, by, exe);
        raw.path[..name.len()].copy_from_slice(name.as_bytes());
        let (job, _) = crate::av::queue::exec_jobs(&raw, &event);
        let tgid = job.tgid.unwrap();
        open_exec_on(magic, tgid, job.key, &job.path, &view(), &[], &mut look)
    }

    type Magic = fn(&File) -> io::Result<i64>;

    /// The keys of this program and of something else.
    fn own_and_other() -> [InodeKey; 2] {
        let program = std::env::current_exe().unwrap();
        [program.as_path(), Path::new("/")]
            .map(|p| trueroot_common::fsid::inode_key_for(p).unwrap())
    }

    /// Where two files can have one key.
    #[test]
    fn the_daemons_own_program_is_found_for_its_helpers_only() {
        let magics: [Magic; 4] = [
            |_| Ok(BTRFS_SUPER_MAGIC),
            |_| Ok(BCACHEFS_SUPER_MAGIC),
            |_| Ok(OVERLAYFS_SUPER_MAGIC),
            |_| Err(io::ErrorKind::Unsupported.into()),
        ];
        let [own, other] = own_and_other();
        let daemon = process::id();
        let name = format!("{daemon}/exe");
        for (n, magic) in magics.into_iter().enumerate() {
            let opened = open_ended(magic, daemon, &name, own);
            assert!(matches!(opened, Opened::File { key, .. } if key == own));
            for (by, name, exe) in [
                (daemon, name.as_str(), other),
                (daemon, "another/exe", own),
                (daemon + 1, &name, own),
                (0, &name, own),
            ] {
                let opened = open_ended(magic, by, name, exe);
                assert!(
                    matches!(opened, Opened::Skip(SkipReason::Unresolved)),
                    "{n}: {exe:?} as {name}, started by {by}, the daemon is {daemon}"
                );
            }
        }
    }

    /// Where a key names one file, that is enough: the helpers of a command run
    /// this program, too.
    #[test]
    fn the_daemons_own_program_is_found_by_a_key_that_names_one_file() {
        let [own, other] = own_and_other();
        let daemon = process::id();
        let of_command = format!("{}/exe", daemon + 1);
        // ext4, xfs
        let magics: [Magic; 2] = [|_| Ok(0xef53), |_| Ok(0x5846_5342)];
        for magic in magics {
            let opened = open_ended(magic, daemon + 1, &of_command, own);
            assert!(
                matches!(opened, Opened::File { key, .. } if key == own),
                "{own:?} as {of_command}, the daemon is {daemon}"
            );
            let opened = open_ended(magic, daemon + 1, &of_command, other);
            assert!(matches!(opened, Opened::Skip(SkipReason::Unresolved)));
        }
        // And as it is where this program is.
        let magic = file_magic(&File::open(std::env::current_exe().unwrap()).unwrap()).unwrap();
        let one = inode_key_is_unique(magic) && magic != OVERLAYFS_SUPER_MAGIC;
        let path = Path::new(&of_command);
        let opened = open_exec(u32::MAX - 1, own, path, &view(), &[]);
        assert_eq!(matches!(opened, Opened::File { .. }), one, "{magic:#x}");
    }

    /// What `name` leads to as the name of a program that has ended, and as that
    /// of a script, on a file system of type `magic`.
    fn open_started(magic: Magic, name: &Path, want: InodeKey) -> [Opened; 2] {
        let mut look = |path: &Path, follow: bool| look_started_on(magic, path, follow);
        let gone = u32::MAX - 1;
        let program = open_exec_on(magic, gone, want, name, &view(), &[], &mut look);
        let script = super::open_path(name, Some(want), &view(), &[], &mut look);
        [program, script]
    }

    /// The names here lead to a file by the directory, the root or a descriptor
    /// of the process that looks. Where a key names one file, it is that file.
    #[test]
    fn a_start_is_found_by_a_name_that_every_process_has_for_it() {
        let here = std::env::current_dir().unwrap();
        let file = here.join("Cargo.toml");
        let want = trueroot_common::fsid::inode_key_for(&file).unwrap();
        let (d, open) = (dir(), File::open(&here).unwrap());
        let link = d.path().join("dir");
        symlink("/proc/self/cwd", &link).unwrap();
        let names = [
            "Cargo.toml".to_owned(),
            "./Cargo.toml".to_owned(),
            "/proc/self/cwd/Cargo.toml".to_owned(),
            "//proc/./self//cwd/Cargo.toml".to_owned(),
            "/proc/../proc/self/cwd/Cargo.toml".to_owned(),
            "/proc/thread-self/cwd/Cargo.toml".to_owned(),
            format!("/proc/{}/cwd/Cargo.toml", process::id()),
            format!("/proc/self/root{}", file.display()),
            format!("/proc/self/fd/{}/Cargo.toml", open.as_raw_fd()),
            format!("{}/Cargo.toml", link.display()),
        ];
        // ext4, xfs
        let one: [Magic; 2] = [|_| Ok(0xef53), |_| Ok(0x5846_5342)];
        let several: [Magic; 4] = [
            |_| Ok(BTRFS_SUPER_MAGIC),
            |_| Ok(BCACHEFS_SUPER_MAGIC),
            |_| Ok(OVERLAYFS_SUPER_MAGIC),
            |_| Err(io::ErrorKind::Unsupported.into()),
        ];
        for magic in one {
            for name in names.iter().map(Path::new).chain([file.as_path()]) {
                for opened in open_started(magic, name, want) {
                    assert!(
                        matches!(opened, Opened::File { key, .. } if key == want),
                        "{name:?}"
                    );
                }
            }
        }
        for magic in several {
            for opened in open_started(magic, &file, want) {
                assert!(matches!(opened, Opened::File { key, .. } if key == want));
            }
            let mut found = Vec::new();
            for name in &names {
                let opened = open_started(magic, Path::new(name), want);
                for (what, opened) in ["program", "script"].into_iter().zip(opened) {
                    if !matches!(opened, Opened::Skip(SkipReason::Unresolved)) {
                        found.push(format!("{what} {name}"));
                    }
                }
            }
            assert_eq!(found, Vec::<String>::new());
        }
    }

    /// The record of a start has room for 255 bytes. A name of that length may be
    /// the beginning of a longer one, and lead to another file.
    #[test]
    fn a_start_is_found_by_a_name_that_is_whole() {
        let file = std::env::current_dir().unwrap().join("Cargo.toml");
        let want = trueroot_common::fsid::inode_key_for(&file).unwrap();
        let ext4: Magic = |_| Ok(0xef53);
        let btrfs: Magic = |_| Ok(BTRFS_SUPER_MAGIC);
        let mut wrong = Vec::new();
        for (len, magic, is_found) in [(254, btrfs, true), (255, ext4, true), (255, btrfs, false)] {
            // More slashes at the front lead to the same file.
            let name = format!("{:/>len$}", file.to_str().unwrap());
            assert_eq!(name.len(), len);
            let opened = open_started(magic, Path::new(&name), want);
            for (what, opened) in ["program", "script"].into_iter().zip(opened) {
                let right = match opened {
                    Opened::File { key, .. } => is_found && key == want,
                    Opened::Skip(reason) => !is_found && reason == SkipReason::Unresolved,
                };
                if !right {
                    wrong.push(format!("{what}, {len} bytes, found: {}", !is_found));
                }
            }
        }
        assert_eq!(wrong, Vec::<String>::new());
    }

    /// The name of an interpreter is the one that its script has for it.
    #[test]
    fn an_interpreter_is_found_by_a_name_that_every_process_has_for_it() {
        let event: trueroot_events::Event = serde_json::from_str(include_str!(
            "../../../trueroot-events/tests/golden/process_exec.json"
        ))
        .unwrap();
        // SAFETY: a padding-free `repr(C)` record of integers and bytes.
        let mut raw: trueroot_common::RawExec = unsafe { std::mem::zeroed() };
        raw.exe = trueroot_common::fsid::inode_key_for(Path::new("Cargo.toml")).unwrap();
        raw.script = InodeKey { dev: 0, ino: 1 };
        let ext4: Magic = |_| Ok(0xef53);
        let btrfs: Magic = |_| Ok(BTRFS_SUPER_MAGIC);
        for name in ["Cargo.toml", "/proc/self/cwd/Cargo.toml"] {
            raw.args = [0; 512];
            raw.args[..name.len()].copy_from_slice(name.as_bytes());
            let (job, _) = crate::av::queue::exec_jobs(&raw, &event);
            let [opened, _] = open_started(ext4, &job.path, job.key);
            assert!(matches!(opened, Opened::File { .. }), "{name}");
            let [opened, _] = open_started(btrfs, &job.path, job.key);
            assert!(
                matches!(opened, Opened::Skip(SkipReason::Unresolved)),
                "{name}"
            );
        }
    }

    /// Not even when the kernel has every name on the way in memory.
    #[test]
    fn a_lookup_in_memory_goes_through_nothing_that_a_process_has_open() {
        for dir in ["/proc/self/cwd", "/proc/thread-self/cwd"] {
            let name = Path::new(dir).join("Cargo.toml");
            look(&name, true).unwrap();
            let e = look_cached(&name, true).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{dir}");
        }
    }

    /// A relative name that leads to nothing from the root on is a skip by
    /// design.
    #[test]
    fn a_script_that_is_not_there_by_its_relative_name_is_vanished() {
        let magics: [Magic; 2] = [|_| Ok(0xef53), |_| Ok(BTRFS_SUPER_MAGIC)];
        let want = trueroot_common::fsid::inode_key_for(Path::new("Cargo.toml")).unwrap();
        for magic in magics {
            let [program, script] = open_started(magic, Path::new("./not-here"), want);
            assert!(matches!(program, Opened::Skip(SkipReason::Unresolved)));
            assert!(matches!(script, Opened::Skip(SkipReason::Vanished)));
        }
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
        // A dead tgid falls back to the path, here where the key is not enough.
        let magic: Magic = |_| Ok(BTRFS_SUPER_MAGIC);
        let gone = u32::MAX - 1;
        let opened = open_exec_on(magic, gone, want, &exe, &view(), &[], &mut look);
        let Opened::File { key, .. } = opened else {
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
