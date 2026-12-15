//! Root-owned runtime files: `run_dir`, `state_dir`, the single-instance
//! lock and the small files written into those directories.
//!
//! `flock(2)` grants `LOCK_EX` on a read-only fd, so a lock file anyone can
//! read is a lock anyone can hold: an unprivileged process could keep the
//! daemon from restarting and make the watchdog think it is alive. The lock
//! is therefore 0600 and root-owned, in a directory nobody else can write.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// The owner every runtime directory and the lock must have.
pub const ROOT_UID: u32 = 0;

const LOCK_MODE: u32 = 0o600;
const GROUP_OTHER_WRITE: u32 = 0o022;

fn denied(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

/// Creates `dir` (and missing parents) with mode 0755, then requires it to
/// be a real directory (not a symlink) owned by `owner`. Group and other
/// write bits on an existing directory are removed. 0755 rather than 0700
/// keeps `status.json` readable for unprivileged status tools.
pub fn ensure_dir(dir: &Path, owner: u32) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    let md = fs::symlink_metadata(dir)?;
    if !md.file_type().is_dir() {
        return Err(denied(format!("{} is not a directory", dir.display())));
    }
    if md.uid() != owner {
        return Err(denied(format!(
            "{} is owned by uid {}, want {owner}; refusing to use it",
            dir.display(),
            md.uid()
        )));
    }
    if md.mode() & GROUP_OTHER_WRITE != 0 {
        fs::set_permissions(
            dir,
            Permissions::from_mode(md.mode() & 0o7777 & !GROUP_OTHER_WRITE),
        )?;
    }
    Ok(())
}

/// What [`check_owned`] requires `path` to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
}

/// Requires `path` itself (not a symlink's target) to be a `kind` owned by
/// `owner`, not writable by group or other. Read-only: unlike
/// [`ensure_dir`], it never creates or `chmod`s, for files trueroot only
/// reads (the Sigma rules).
pub fn check_owned(path: &Path, kind: Kind, owner: u32) -> io::Result<()> {
    check_metadata(path, &fs::symlink_metadata(path)?, kind, owner)
}

/// [`check_owned`] on metadata already in hand, e.g. `fstat` of a file
/// opened with `O_NOFOLLOW`.
pub fn check_metadata(path: &Path, md: &fs::Metadata, kind: Kind, owner: u32) -> io::Result<()> {
    let ok = match kind {
        Kind::Dir => md.file_type().is_dir(),
        Kind::File => md.file_type().is_file(),
    };
    if !ok {
        let want = match kind {
            Kind::Dir => "a directory",
            Kind::File => "a regular file",
        };
        return Err(denied(format!("{} is not {want}", path.display())));
    }
    if md.uid() != owner {
        return Err(denied(format!(
            "{} is owned by uid {}, want {owner}; refusing to use it",
            path.display(),
            md.uid()
        )));
    }
    if md.mode() & GROUP_OTHER_WRITE != 0 {
        return Err(denied(format!(
            "{} is writable by group or other (mode {:o}); refusing to use it",
            path.display(),
            md.mode() & 0o7777
        )));
    }
    Ok(())
}

/// Requires every ancestor of the absolute `path` (not `path` itself) to be
/// owned by root or `owner` and either not writable by group or other or
/// sticky: whoever can write a parent can swap what lies below it. A sticky
/// directory (`/tmp`) lets only an entry's owner rename it.
///
/// Both the ancestors as written and those of the resolved parent are
/// checked, so a symlinked ancestor is judged by where it lives and by
/// where it points. Symlinks themselves have no meaningful mode; only
/// their owner is checked.
pub fn check_ancestors(path: &Path, owner: u32) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(denied(format!(
            "{} is not an absolute path",
            path.display()
        )));
    }
    let check = |p: &Path| -> io::Result<()> {
        let md = fs::symlink_metadata(p)?;
        if md.uid() != ROOT_UID && md.uid() != owner {
            return Err(denied(format!(
                "{} is owned by uid {}, want {ROOT_UID} or {owner}; refusing to use what is below it",
                p.display(),
                md.uid()
            )));
        }
        let sticky = md.mode() & libc::S_ISVTX != 0;
        if !md.file_type().is_symlink() && md.mode() & GROUP_OTHER_WRITE != 0 && !sticky {
            return Err(denied(format!(
                "{} is writable by group or other (mode {:o}); refusing to use what is below it",
                p.display(),
                md.mode() & 0o7777
            )));
        }
        Ok(())
    };
    for a in path.ancestors().skip(1) {
        check(a)?;
    }
    if let Some(parent) = path.parent() {
        for a in fs::canonicalize(parent)?.ancestors() {
            check(a)?;
        }
    }
    Ok(())
}

/// Opens (creating if needed) the lock file `path` with `O_NOFOLLOW`, mode
/// 0600. An existing file must be a regular file owned by `owner`; its mode
/// is reset to 0600 with `fchmod`.
pub fn open_lock(path: &Path, owner: u32) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(LOCK_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let md = f.metadata()?;
    if !md.file_type().is_file() {
        return Err(denied(format!("{} is not a regular file", path.display())));
    }
    if md.uid() != owner {
        return Err(denied(format!(
            "{} is owned by uid {}, want {owner}; refusing to use it",
            path.display(),
            md.uid()
        )));
    }
    if md.mode() & 0o7777 != LOCK_MODE {
        f.set_permissions(Permissions::from_mode(LOCK_MODE))?;
    }
    Ok(f)
}

/// Writes `bytes` to `path` via `.<name>.tmp` and a rename, so readers
/// never see a torn file. The temp file is opened with `O_NOFOLLOW`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other(format!("{} has no file name", path.display())))?;
    let tmp = path.with_file_name(format!(".{}.tmp", name.to_string_lossy()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    f.write_all(bytes)?;
    drop(f);
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn me() -> u32 {
        // SAFETY: getuid(2) cannot fail.
        unsafe { libc::getuid() }
    }

    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    #[test]
    fn new_lock_is_0600() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock");
        open_lock(&p, me()).unwrap();
        assert_eq!(mode(&p), 0o600);
    }

    #[test]
    fn existing_world_readable_lock_is_reset_to_0600() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock");
        fs::write(&p, "").unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o644)).unwrap();
        open_lock(&p, me()).unwrap();
        assert_eq!(mode(&p), 0o600);
    }

    #[test]
    fn lock_owned_by_someone_else_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("lock");
        let e = open_lock(&p, me().wrapping_add(1)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
    }

    #[test]
    fn symlinked_lock_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("target");
        fs::write(&target, "").unwrap();
        let p = d.path().join("lock");
        symlink(&target, &p).unwrap();
        let e = open_lock(&p, me()).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");
    }

    #[test]
    fn dir_is_created_0755_and_group_other_write_is_removed() {
        let d = tempfile::tempdir().unwrap();
        let fresh = d.path().join("a/b");
        ensure_dir(&fresh, me()).unwrap();
        assert_eq!(mode(&fresh) & GROUP_OTHER_WRITE, 0);

        let open = d.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, Permissions::from_mode(0o1777)).unwrap();
        ensure_dir(&open, me()).unwrap();
        assert_eq!(mode(&open), 0o1755);
    }

    #[test]
    fn dir_owned_by_someone_else_symlink_or_file_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let e = ensure_dir(d.path(), me().wrapping_add(1)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");

        let link = d.path().join("link");
        symlink(d.path(), &link).unwrap();
        assert!(ensure_dir(&link, me()).is_err());

        let file = d.path().join("file");
        fs::write(&file, "").unwrap();
        assert!(ensure_dir(&file, me()).is_err());
    }

    #[test]
    fn check_owned_does_not_mutate() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("rules");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o775)).unwrap();
        let before = fs::symlink_metadata(&dir).unwrap();
        assert!(check_owned(&dir, Kind::Dir, me()).is_err());
        let after = fs::symlink_metadata(&dir).unwrap();
        assert_eq!(after.mode(), before.mode());
        assert_eq!(after.mtime(), before.mtime());
        assert_eq!(after.mtime_nsec(), before.mtime_nsec());
        assert_eq!(after.ctime_nsec(), before.ctime_nsec());
    }

    #[test]
    fn check_owned_requires_kind_owner_and_mode() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("rules");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        let file = dir.join("a.yml");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
        check_owned(&dir, Kind::Dir, me()).unwrap();
        check_owned(&file, Kind::File, me()).unwrap();

        assert!(check_owned(&file, Kind::Dir, me()).is_err());
        assert!(check_owned(&dir, Kind::File, me()).is_err());
        let e = check_owned(&dir, Kind::Dir, me().wrapping_add(1)).unwrap_err();
        assert!(e.to_string().contains("owned by uid"), "{e}");
        fs::set_permissions(&file, Permissions::from_mode(0o664)).unwrap();
        let e = check_owned(&file, Kind::File, me()).unwrap_err();
        assert!(e.to_string().contains("writable by group or other"), "{e}");
        let link = dir.join("link.yml");
        symlink(&file, &link).unwrap();
        assert!(check_owned(&link, Kind::File, me()).is_err());
    }

    #[test]
    fn check_ancestors_refuses_a_writable_parent() {
        let d = tempfile::tempdir().unwrap();
        let open = d.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, Permissions::from_mode(0o777)).unwrap();
        let sticky = d.path().join("sticky");
        fs::create_dir(&sticky).unwrap();
        fs::set_permissions(&sticky, Permissions::from_mode(0o1777)).unwrap();
        let root = d.path().canonicalize().unwrap();
        let e = check_ancestors(&root.join("open/rules"), me()).unwrap_err();
        assert!(e.to_string().contains("writable by group or other"), "{e}");
        check_ancestors(&root.join("sticky/rules"), me()).unwrap();
        assert!(check_ancestors(Path::new("relative/rules"), me()).is_err());
    }

    /// Review item 4: a symlinked ancestor is judged by where it points too.
    #[test]
    fn check_ancestors_follows_a_symlinked_ancestor() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let open = root.join("open");
        fs::create_dir_all(open.join("real")).unwrap();
        fs::set_permissions(&open, Permissions::from_mode(0o777)).unwrap();
        let safe = root.join("safe");
        fs::create_dir_all(safe.join("real")).unwrap();
        fs::set_permissions(&safe, Permissions::from_mode(0o755)).unwrap();
        let links = root.join("links");
        fs::create_dir(&links).unwrap();
        fs::set_permissions(&links, Permissions::from_mode(0o755)).unwrap();
        symlink(open.join("real"), links.join("to_open")).unwrap();
        symlink(safe.join("real"), links.join("to_safe")).unwrap();
        // As written, every ancestor is safe; resolved, `open` is not.
        let e = check_ancestors(&links.join("to_open/rules"), me()).unwrap_err();
        let m = e.to_string();
        assert!(m.contains("writable by group or other"), "{m}");
        assert!(m.contains(&open.display().to_string()), "{m}");
        check_ancestors(&links.join("to_safe/rules"), me()).unwrap();
    }

    #[test]
    fn write_atomic_replaces_and_refuses_a_symlinked_tmp() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("status.json");
        write_atomic(&p, b"one").unwrap();
        write_atomic(&p, b"two").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");

        let victim = d.path().join("victim");
        fs::write(&victim, "keep").unwrap();
        symlink(&victim, d.path().join(".status.json.tmp")).unwrap();
        assert!(write_atomic(&p, b"three").is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
    }
}
