//! The daemon's cgroup v2 directories: self-protection guards their control
//! files, and the watchdog thaws them. cgroup v1 is not covered.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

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

/// The inode numbers of this process's [`dirs`], as `CONFIG` holds them. A
/// directory that cannot be read ends the list.
pub fn own_ids() -> Vec<u64> {
    let text = fs::read("/proc/self/cgroup").unwrap_or_default();
    dirs(Path::new(NET_CGROUP), &text)
        .iter()
        .map_while(|d| fs::metadata(d).ok())
        .map(|m| m.ino())
        .collect()
}

/// Whether the cgroup at `dir` is frozen, by itself or from above.
pub fn frozen(dir: &Path) -> bool {
    fs::read_to_string(dir.join("cgroup.events")).is_ok_and(|s| s.lines().any(|l| l == "frozen 1"))
}

/// Thaws each of `dirs` that was frozen itself. Every one is tried; the
/// first error is returned.
pub fn thaw(dirs: &[PathBuf]) -> io::Result<()> {
    let mut result = Ok(());
    for file in dirs.iter().map(|d| d.join("cgroup.freeze")) {
        if fs::read_to_string(&file).is_ok_and(|s| s.trim() == "1") {
            // `and` keeps the first error and still runs the write.
            result = result.and(fs::write(&file, "0"));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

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
        fs::write(own.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        fs::write(own.join("cgroup.freeze"), "0\n").unwrap();
        fs::write(above.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        fs::write(above.join("cgroup.freeze"), "1\n").unwrap();
        assert!(frozen(&own) && !frozen(&above) && !frozen(root.path()));
        thaw(&[own.clone(), above.clone(), root.path().join("gone")]).unwrap();
        let read = |d: &Path| fs::read_to_string(d.join("cgroup.freeze")).unwrap();
        assert_eq!((read(&own), read(&above)), ("0\n".into(), "0".into()));
    }
}
