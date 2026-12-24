//! The daemon's cgroup v2 directories: self-protection guards their control
//! files, and the watchdog thaws them. cgroup v1 is not covered.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use trueroot_common::fsid::{CGROUP2_SUPER_MAGIC, file_magic};

use crate::loader::NET_CGROUP;
use crate::seed::unified_cgroup;

/// The directories under `root` that a `/proc/<pid>/cgroup` text names: the
/// process's own, then each one above it. Without the root, which cannot be
/// frozen or killed.
pub fn dirs(root: &Path, text: &[u8]) -> Vec<PathBuf> {
    let path = Path::new(OsStr::from_bytes(unified_cgroup(text).unwrap_or(b"/")));
    path.ancestors()
        .filter_map(|p| p.strip_prefix("/").ok())
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| root.join(p))
        .collect()
}

/// The inode numbers of this process's [`dirs`], as `DAEMON_CGROUP` holds
/// them. A directory that cannot be read ends the list.
pub fn own_ids() -> Vec<u64> {
    let text = fs::read("/proc/self/cgroup").unwrap_or_default();
    dirs(Path::new(NET_CGROUP), &text)
        .iter()
        .map_while(|d| fs::metadata(d).ok())
        .map(|m| m.ino())
        .collect()
}

/// Whether one of `dirs` was frozen itself, which stops every task in it and
/// below. Not `frozen 1` in `cgroup.events`: one task that cannot be frozen
/// keeps that at 0 while all the others stand still.
///
/// An error when none was found frozen and one could not be judged: it is
/// gone, or something is mounted over it.
pub fn frozen(dirs: &[PathBuf]) -> io::Result<bool> {
    frozen_on(CGROUP2_SUPER_MAGIC, dirs)
}

fn frozen_on(magic: i64, dirs: &[PathBuf]) -> io::Result<bool> {
    let mut result = Ok(false);
    for dir in dirs {
        match open(dir, false, magic).and_then(|f| is_set(&f)) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(e) => {
                let e = io::Error::new(e.kind(), format!("{}: {e}", dir.display()));
                result = result.and(Err(e));
            }
        }
    }
    result
}

/// Opens the `cgroup.freeze` of `dir` on a filesystem of type `magic`. Root
/// can mount something over `dir` that has a link, a FIFO or any other file
/// of that name, so the file that was checked is the one to read and write.
fn open(dir: &Path, write: bool, magic: i64) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dir.join("cgroup.freeze"))?;
    if file_magic(&file)? != magic {
        return Err(io::Error::other("cgroup.freeze is not the kernel's"));
    }
    Ok(file)
}

fn is_set(mut freeze: &File) -> io::Result<bool> {
    let mut s = String::new();
    freeze.read_to_string(&mut s)?;
    Ok(s.trim() == "1")
}

/// Thaws each of `dirs` that was frozen itself. Every one is tried; the
/// first error is returned.
pub fn thaw(dirs: &[PathBuf]) -> io::Result<()> {
    thaw_on(CGROUP2_SUPER_MAGIC, dirs)
}

fn thaw_on(magic: i64, dirs: &[PathBuf]) -> io::Result<()> {
    let thaw_one = |dir: &PathBuf| {
        let file = match open(dir, true, magic) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            file => file?,
        };
        if is_set(&file)? {
            file.write_all_at(b"0", 0)?;
        }
        Ok(())
    };
    // Not `try_fold`, which would leave the rest frozen at the first error.
    let mut result = Ok(());
    for dir in dirs {
        result = result.and(thaw_one(dir));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueroot_common::fsid::fs_magic;

    #[test]
    fn dirs_go_up_to_the_root_and_leave_it_out() {
        let at = |text: &[u8]| dirs(Path::new("/cg"), text);
        assert_eq!(
            at(b"3:cpu:/x\n0::/system.slice/trueroot.service\n"),
            [
                Path::new("/cg/system.slice/trueroot.service"),
                Path::new("/cg/system.slice")
            ]
        );
        assert!(at(b"0::/\n").is_empty());
        assert!(at(b"3:cpu:/x\n").is_empty(), "no v2 hierarchy");
        assert!(at(b"").is_empty());
        let odd = at(b"0::/a\xff\n");
        assert_eq!(odd[0].as_os_str().as_bytes(), b"/cg/a\xff");
    }

    #[test]
    fn thaw_writes_only_where_it_was_frozen() {
        let root = tempfile::tempdir().unwrap();
        let (own, above) = (root.path().join("a/b"), root.path().join("a"));
        fs::create_dir_all(&own).unwrap();
        fs::write(own.join("cgroup.freeze"), "0\n").unwrap();
        fs::write(above.join("cgroup.freeze"), "1\n").unwrap();
        // A task in it that cannot be frozen keeps this at 0.
        fs::write(own.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        let gone = root.path().join("gone");
        let magic = fs_magic(root.path()).unwrap();
        let frozen = |dirs: &[PathBuf]| frozen_on(magic, dirs);
        let both = [own.clone(), above.clone()];
        assert!(frozen(&both).unwrap(), "frozen from above");
        assert!(frozen(&[gone.clone(), above.clone()]).unwrap());
        assert!(!frozen(std::slice::from_ref(&own)).unwrap() && !frozen(&[]).unwrap());
        let e = frozen(&[gone.clone(), own.clone()]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "cannot be told");
        thaw_on(magic, &[gone, own.clone(), above.clone()]).unwrap();
        assert!(!frozen(&both).unwrap());
        let read = |d: &Path| fs::read_to_string(d.join("cgroup.freeze")).unwrap();
        assert_eq!((read(&own), read(&above)), ("0\n".into(), "0\n".into()));
    }

    /// What root can put in a directory mounted over the daemon's cgroup.
    #[test]
    fn a_planted_freeze_file_is_not_written() {
        let root = tempfile::tempdir().unwrap();
        let dir = |name: &str| {
            let d = root.path().join(name);
            fs::create_dir(&d).unwrap();
            d
        };
        let victim = root.path().join("victim");
        fs::write(&victim, "1\n").unwrap();
        let link = dir("link");
        std::os::unix::fs::symlink(&victim, link.join("cgroup.freeze")).unwrap();
        let plain = dir("plain");
        fs::write(plain.join("cgroup.freeze"), "1\n").unwrap();
        let all = [link, plain.clone()];
        assert!(frozen(&all).is_err() && thaw(&all).is_err());
        // The link is refused for itself, wherever it is.
        let magic = fs_magic(root.path()).unwrap();
        assert!(thaw_on(magic, &all[..1]).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "1\n", "link");
        let plain = fs::read_to_string(plain.join("cgroup.freeze")).unwrap();
        assert_eq!(plain, "1\n", "not on cgroup2");
    }

    #[test]
    fn an_error_does_not_leave_the_rest_frozen() {
        let root = tempfile::tempdir().unwrap();
        let dirs = ["loop", "a", "is-a-dir", "b"].map(|d| root.path().join(d));
        for dir in &dirs {
            fs::create_dir(dir).unwrap();
        }
        let file = |i: usize| dirs[i].join("cgroup.freeze");
        std::os::unix::fs::symlink("cgroup.freeze", file(0)).unwrap();
        fs::create_dir(file(2)).unwrap();
        for i in [1, 3] {
            fs::write(file(i), "1\n").unwrap();
        }
        let e = thaw_on(fs_magic(root.path()).unwrap(), &dirs).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "the first error");
        for i in [1, 3] {
            assert_eq!(fs::read_to_string(file(i)).unwrap(), "0\n");
        }
    }

    #[test]
    fn a_planted_fifo_does_not_hold_the_pass() {
        let root = tempfile::tempdir().unwrap();
        let fifo = root.path().join("cgroup.freeze");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path; mkfifo has no other
        // preconditions.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let (done, end) = std::sync::mpsc::channel();
        let dirs = [root.path().to_owned()];
        std::thread::spawn(move || {
            let _ = thaw(&dirs);
            let _ = done.send(());
        });
        let waited = end.recv_timeout(std::time::Duration::from_secs(5));
        assert!(waited.is_ok(), "still waiting for a writer");
    }
}
