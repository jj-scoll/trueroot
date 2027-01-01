//! Telling which deny entries belong to a file that is gone.
//!
//! `AV_DENY` is keyed by inode and holds no path, and an entry is kept on
//! purpose after the scanned name is removed (another hard link, a holder
//! that would not die, a quarantine that failed). So nothing in the table
//! says whether its file still exists, and the table is not unbounded.
//!
//! When an entry is written, the file's kernel file handle
//! (`name_to_handle_at`) is saved here under the entry's key. Opening that
//! handle later (`open_by_handle_at`) reaches the same inode or fails with
//! `ESTALE`: the handle carries the inode's generation, so an inode number
//! that was given to a new file is not mistaken for the old one. An entry
//! is dead when its handle is stale, or when the file it opens no longer
//! has the change time and size the entry holds (the kernel compares
//! exactly those, so such an entry can never match again). Everything else
//! is kept: no saved handle, a file system that gives no handles or is
//! not one of the local ones [`stale_means_gone`] lists, a file system
//! that is not mounted, a missing capability.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process;

use trueroot_common::InodeKey;
use trueroot_common::fsid::{BTRFS_SUPER_MAGIC, Mounts, encode_kernel_dev, file_magic, statx_fd};

use crate::av::cache::Cookie;
use crate::av::files::Looker;
use crate::av::opener::unescape;
use crate::procfs::Procfs;
use crate::secure;

/// The kernel's `MAX_HANDLE_SZ`.
const MAX_HANDLE: usize = 128;

/// The kernel's `struct file_handle` with room for the largest handle.
#[repr(C)]
struct RawHandle {
    handle_bytes: u32,
    handle_type: i32,
    f_handle: [u8; MAX_HANDLE],
}

/// The kernel's `FILEID_BTRFS_WITHOUT_PARENT` and `FILEID_BCACHEFS_WITHOUT_PARENT`.
const KINDS_WITH_SUBVOLUME: [i32; 2] = [0x4d, 0xb1];

/// What `name_to_handle_at` gave for a file.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct FileHandle {
    kind: i32,
    bytes: Vec<u8>,
}

impl FileHandle {
    /// Whether it is of a file system that numbers inodes per subvolume, where
    /// an [`InodeKey`] is not unique (`fsid::inode_key_is_unique`).
    pub fn has_subvolume(&self) -> bool {
        KINDS_WITH_SUBVOLUME.contains(&self.kind)
    }

    /// `kind` (4 bytes), length (4 bytes), the handle; little-endian.
    fn encode(&self) -> Vec<u8> {
        let mut out = self.kind.to_le_bytes().to_vec();
        out.extend((self.bytes.len() as u32).to_le_bytes());
        out.extend(&self.bytes);
        out
    }

    /// `None` for anything [`Self::encode`] did not write whole.
    fn decode(raw: &[u8]) -> Option<Self> {
        let kind = i32::from_le_bytes(raw.get(..4)?.try_into().ok()?);
        let len = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?) as usize;
        let bytes = raw.get(8..)?;
        (len == bytes.len() && (1..=MAX_HANDLE).contains(&len)).then(|| Self {
            kind,
            bytes: bytes.to_vec(),
        })
    }
}

#[cfg(test)]
impl FileHandle {
    pub(super) fn of_kind(kind: i32, bytes: &[u8]) -> Self {
        Self {
            kind,
            bytes: bytes.to_vec(),
        }
    }
}

/// The file handle of an open file. An error on a file system that gives
/// none (`EOPNOTSUPP`).
pub fn handle_of(file: BorrowedFd) -> io::Result<FileHandle> {
    let mut raw = RawHandle {
        handle_bytes: MAX_HANDLE as u32,
        handle_type: 0,
        f_handle: [0; MAX_HANDLE],
    };
    let mut mount_id: libc::c_int = 0;
    // SAFETY: the path is a NUL-terminated literal; `raw` is a writable
    // `file_handle` whose `handle_bytes` is the room after its header;
    // `mount_id` is a writable int. All outlive the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            file.as_raw_fd(),
            c"".as_ptr(),
            &raw mut raw,
            &raw mut mount_id,
            libc::AT_EMPTY_PATH,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = raw
        .f_handle
        .get(..raw.handle_bytes as usize)
        .ok_or_else(|| io::Error::other("file handle longer than MAX_HANDLE_SZ"))?;
    Ok(FileHandle {
        kind: raw.handle_type,
        bytes: bytes.to_vec(),
    })
}

/// The saved handles: one small file per deny entry, named by its key.
#[derive(Debug)]
pub struct Handles {
    dir: PathBuf,
}

impl Handles {
    /// `dir` is made if missing, for `owner` only; the directory above it
    /// as the daemon makes its state directories
    /// ([`secure::ensure_unlisted_dir`]).
    /// Both must be real directories that `owner` owns and no one else can
    /// write: a handle planted here would decide which entries are dropped.
    pub fn open(dir: &Path, owner: u32) -> io::Result<Self> {
        if let Some(parent) = dir.parent() {
            secure::ensure_unlisted_dir(parent, owner)?;
        }
        secure::create_dir(dir, 0o700)?;
        secure::check_owned(dir, secure::Kind::Dir, owner)?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn file(&self, key: InodeKey) -> PathBuf {
        self.dir.join(format!("{:x}-{:x}", key.dev, key.ino))
    }

    /// Saves `handle` for `key`, or with `None` forgets what was saved: a
    /// handle left from an earlier file with the same inode number would
    /// be stale and call the new file dead.
    pub fn set(&self, key: InodeKey, handle: Option<&FileHandle>) -> io::Result<()> {
        self.forget(key);
        let Some(handle) = handle else { return Ok(()) };
        // Renamed into place: a reader never sees half a handle.
        let tmp = self.dir.join(format!(".{:x}-{:x}.tmp", key.dev, key.ino));
        fs::write(&tmp, handle.encode())?;
        fs::rename(&tmp, self.file(key))
    }

    pub fn forget(&self, key: InodeKey) {
        let _ = fs::remove_file(self.file(key));
    }

    pub fn get(&self, key: InodeKey) -> Option<FileHandle> {
        FileHandle::decode(&fs::read(self.file(key)).ok()?)
    }

    /// The keys a handle is saved for.
    pub fn keys(&self) -> Vec<InodeKey> {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        rd.flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let (dev, ino) = name.to_str()?.split_once('-')?;
                Some(InodeKey {
                    dev: u64::from_str_radix(dev, 16).ok()?,
                    ino: u64::from_str_radix(ino, 16).ok()?,
                })
            })
            .collect()
    }
}

/// What can be said of a deny entry's file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// The file exists with the change time and size the entry holds.
    Live,
    /// The file is gone, or changed so the entry can never match.
    Dead,
    /// Not known; the entry is kept.
    Unknown,
}

/// The keys of `entries` whose file `fate` finds dead. Saved handles that
/// belong to no entry (the table is pinned in memory and empty after a
/// reboot; the handles are on disk) are forgotten.
pub fn dead(
    entries: &[(InodeKey, Cookie)],
    handles: &Handles,
    fate: &mut dyn FnMut(InodeKey, Cookie, Option<&FileHandle>) -> Fate,
) -> Vec<InodeKey> {
    for key in handles.keys() {
        if !entries.iter().any(|(k, _)| *k == key) {
            handles.forget(key);
        }
    }
    entries
        .iter()
        .filter(|(key, cookie)| fate(*key, *cookie, handles.get(*key).as_ref()) == Fate::Dead)
        .map(|(key, _)| *key)
        .collect()
}

/// Opens saved handles on the file systems mounted now.
pub struct Probe {
    mountinfo: Vec<u8>,
    mounts: Mounts,
    /// A directory on the file system with each kernel device asked for.
    dirs: BTreeMap<u64, Option<File>>,
    /// Opens those: one may not answer.
    looker: Looker,
}

impl Probe {
    pub fn read() -> io::Result<Self> {
        let mountinfo = Procfs::own()?.read(process::id(), "mountinfo")?;
        Ok(Self {
            mounts: Mounts::parse(&String::from_utf8_lossy(&mountinfo)),
            mountinfo,
            dirs: BTreeMap::new(),
            looker: Looker::default(),
        })
    }

    /// The fate of the file of the entry `key` with `cookie`, whose saved
    /// handle is `handle`.
    pub fn fate(&mut self, key: InodeKey, cookie: Cookie, handle: Option<&FileHandle>) -> Fate {
        let Some(handle) = handle else {
            return Fate::Unknown;
        };
        let Probe {
            mountinfo,
            mounts,
            dirs,
            looker,
        } = self;
        let dir = dirs
            .entry(key.dev)
            .or_insert_with(|| mount_dir(mountinfo, mounts, looker, key.dev));
        let Some(dir) = dir else {
            return Fate::Unknown;
        };
        match open_handle(dir, handle) {
            Ok(file) => match file.metadata() {
                Ok(md) if md.ino() != key.ino => Fate::Unknown,
                Ok(md) if Cookie::of(&md) == cookie => Fate::Live,
                Ok(_) => Fate::Dead,
                Err(_) => Fate::Unknown,
            },
            Err(e) if e.raw_os_error() == Some(libc::ESTALE) => Fate::Dead,
            Err(_) => Fate::Unknown,
        }
    }
}

/// The mount points of `mountinfo` whose device is `dev`.
fn mount_points(mountinfo: &[u8], dev: u64) -> Vec<PathBuf> {
    mountinfo
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let mut f = line.split(|&b| b == b' ');
            let (maj, min) = std::str::from_utf8(f.nth(2)?).ok()?.split_once(':')?;
            let point = f.nth(1)?;
            (encode_kernel_dev(maj.parse().ok()?, min.parse().ok()?) == dev)
                .then(|| unescape(point))
        })
        .collect()
}

/// An open directory that is on the file system with kernel device `dev`.
/// A mount point can be covered by another mount, so what was opened is
/// keyed again and anything on another device is passed over: a handle
/// opened on the wrong file system would be stale for the wrong reason.
fn mount_dir(mountinfo: &[u8], mounts: &Mounts, looker: &mut Looker, dev: u64) -> Option<File> {
    mount_points(mountinfo, dev).into_iter().find_map(|point| {
        let dir = File::from(looker.open_dir(&point).ok()?);
        let key = mounts.key(&statx_fd(dir.as_fd()).ok()?).ok()?;
        (key.dev == dev && stale_means_gone(file_magic(&dir).ok()?)).then_some(dir)
    })
}

/// Whether a stale handle on a file system with this `statfs` type means
/// the file is gone. The kernel answers `ESTALE` for every failure to
/// decode a handle but "out of memory", so on a file system that asks a
/// server it can also mean the server did not answer. Only the local file
/// systems whose handles are known to carry the inode's generation are
/// listed: ext2/3/4, XFS, btrfs and tmpfs.
fn stale_means_gone(magic: i64) -> bool {
    const EXT4: i64 = 0xEF53;
    const XFS: i64 = 0x5846_5342;
    const TMPFS: i64 = 0x0102_1994;
    matches!(magic, EXT4 | XFS | BTRFS_SUPER_MAGIC | TMPFS)
}

/// `open_by_handle_at` (needs `CAP_DAC_READ_SEARCH`), as an `O_PATH`
/// descriptor: enough for `fstat`, and nothing of the file is read.
fn open_handle(dir: &File, handle: &FileHandle) -> io::Result<File> {
    let mut raw = RawHandle {
        handle_bytes: handle.bytes.len() as u32,
        handle_type: handle.kind,
        f_handle: [0; MAX_HANDLE],
    };
    raw.f_handle
        .get_mut(..handle.bytes.len())
        .ok_or_else(|| io::Error::other("file handle longer than MAX_HANDLE_SZ"))?
        .copy_from_slice(&handle.bytes);
    // SAFETY: `raw` is a `file_handle` with `handle_bytes` valid bytes
    // after its header, and outlives the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            dir.as_raw_fd(),
            &raw const raw,
            libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned `fd`; nothing else owns it.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd as i32) }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    /// The daemon opens it before its first beat: what is there already must
    /// not make it wait for whoever lists the directory above.
    #[test]
    fn handles_that_are_there_are_opened_without_a_change() {
        let d = tempfile::tempdir().unwrap();
        let (av, dir) = (d.path().join("av"), d.path().join("av/deny-handles"));
        // SAFETY: geteuid has no failure mode.
        let me = unsafe { libc::geteuid() };
        Handles::open(&dir, me).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().mode() & 0o7777;
        assert_eq!((mode(&av), mode(&dir)), (0o711, 0o700));
        let again = crate::secure::tests::unchanged(|| Handles::open(&dir, me).map(drop));
        assert!(again.is_ok(), "{again:?}");
    }

    #[test]
    fn mount_points_are_picked_by_device_and_unescaped() {
        let info = b"\
22 1 8:1 / / rw - ext4 /dev/sda1 rw
23 22 0:21 / /tmp rw - tmpfs tmpfs rw
24 22 8:1 /srv /mnt/my\\040disk rw shared:1 - ext4 /dev/sda1 rw
25 22 8:1 /odd /mnt/a\xff\x0cb rw - ext4 /dev/sda1 rw
garbage
";
        assert_eq!(
            mount_points(info, encode_kernel_dev(8, 1)),
            [
                PathBuf::from("/"),
                PathBuf::from("/mnt/my disk"),
                PathBuf::from(OsStr::from_bytes(b"/mnt/a\xff\x0cb")),
            ]
        );
        assert_eq!(
            mount_points(info, encode_kernel_dev(0, 21)),
            [PathBuf::from("/tmp")]
        );
        assert!(mount_points(info, encode_kernel_dev(9, 9)).is_empty());
    }

    /// NFS, overlayfs and FUSE answer "stale" for other reasons too.
    #[test]
    fn only_listed_local_file_systems_are_probed() {
        for magic in [0xEF53, 0x5846_5342, BTRFS_SUPER_MAGIC, 0x0102_1994] {
            assert!(stale_means_gone(magic), "{magic:#x}");
        }
        for magic in [0x6969, 0x794c_7630, 0x6573_5546, 0x9fa0] {
            assert!(!stale_means_gone(magic), "{magic:#x}");
        }
    }

    #[test]
    fn unescape_leaves_other_backslashes() {
        assert_eq!(unescape(b"a\\134b\\011c"), Path::new("a\\b\tc"));
        assert_eq!(unescape(b"a\\b\\9"), Path::new("a\\b\\9"));
    }

    #[test]
    fn a_handle_survives_encoding_and_a_torn_one_does_not() {
        let h = FileHandle {
            kind: 0x81,
            bytes: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };
        let raw = h.encode();
        assert_eq!(FileHandle::decode(&raw), Some(h));
        assert_eq!(FileHandle::decode(&raw[..raw.len() - 1]), None);
        assert_eq!(FileHandle::decode(&raw[..8]), None);
        assert_eq!(FileHandle::decode(&[]), None);
    }
}
