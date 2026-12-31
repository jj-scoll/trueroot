//! Root-owned runtime files: `run_dir`, `state_dir`, the single-instance
//! lock and the small files written into those directories.
//!
//! `flock(2)` grants `LOCK_EX` on a read-only fd, so a lock file anyone can
//! read is a lock anyone can hold: an unprivileged process could keep the
//! daemon from restarting and make the watchdog think it is alive. The lock
//! is therefore 0600 and root-owned, in a directory nobody else can write.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The owner every runtime directory and the lock must have.
pub const ROOT_UID: u32 = 0;

const LOCK_MODE: u32 = 0o600;
const GROUP_OTHER_WRITE: u32 = 0o022;

fn denied(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg)
}

/// Creates `dir` with `mode`, in a directory that is there. What is there
/// already is left as it is, whatever it is: the caller has to check it.
///
/// It looks first: to create a directory waits for whoever is listing its
/// parent, also when it is there.
pub fn create_dir(dir: &Path, mode: u32) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        md => return md.map(drop),
    }
    match DirBuilder::new().mode(mode).create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        made => made,
    }
}

/// Creates `dir` (and missing parents) with mode 0755, then requires it to
/// be a real directory (not a symlink) owned by `owner`. Group and other
/// write bits on an existing directory are removed.
///
/// A directory that is there and has the right mode is only looked at: to
/// change its mode waits for whoever is listing it.
pub fn ensure_dir(dir: &Path, owner: u32) -> io::Result<()> {
    prepare(dir, owner, 0o755)
}

/// [`ensure_dir`] for a directory that only `owner` may list, a new one or one
/// that is there: mode 0711. Whoever may list a directory can keep it busy, and
/// a change in it then waits. Others still open a file they know the name of,
/// which is what `status.json` needs.
pub fn ensure_unlisted_dir(dir: &Path, owner: u32) -> io::Result<()> {
    prepare(dir, owner, 0o711)
}

/// [`ensure_dir`] for a directory that is for `owner` alone: mode 0700.
pub fn ensure_private_dir(dir: &Path, owner: u32) -> io::Result<()> {
    prepare(dir, owner, 0o700)
}

/// Bits for group and other that `mode` does not have are removed.
fn prepare(dir: &Path, owner: u32, mode: u32) -> io::Result<()> {
    let never = 0o077 & !mode;
    match (create_dir(dir, mode), dir.parent()) {
        (Err(e), Some(parent)) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)?;
            create_dir(dir, mode)?;
        }
        (made, _) => made?,
    }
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
    if md.mode() & never != 0 {
        fs::set_permissions(dir, Permissions::from_mode(md.mode() & 0o7777 & !never))?;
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
    let f = open_or_create(path, LOCK_MODE)?;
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

/// Creates only a file that is not there: `O_CREAT` can wait for whoever is
/// listing the directory, also when the file is there.
fn open_or_create(path: &Path, mode: u32) -> io::Result<File> {
    let open = |create| {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    };
    match open(false) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => open(true),
        f => f,
    }
}

/// Writes `json` over what `path` holds, with one write and no change to the
/// directory. A shorter text than the last one is filled up with spaces.
pub fn write_json_in_place(path: &Path, json: &[u8]) -> io::Result<()> {
    let f = open_or_create(path, 0o600)?;
    let mut bytes = json.to_vec();
    let len = usize::try_from(f.metadata()?.len()).unwrap_or(0);
    bytes.resize(bytes.len().max(len), b' ');
    f.write_all_at(&bytes, 0)
}

/// Writes `bytes` to `path` via `.<name>.tmp` and a rename, so readers
/// never see a torn file. The temp file is opened with `O_NOFOLLOW`.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_kept(path, bytes).map(drop)
}

/// [`write_atomic`], and the file: while it is open, no later one has its inode
/// number.
pub fn write_atomic_kept(path: &Path, bytes: &[u8]) -> io::Result<File> {
    let (tmp, file) = write_beside(path, bytes, 0o644)?;
    fs::rename(&tmp, path)?;
    Ok(file)
}

/// [`write_atomic`] for a file that is for its owner alone. On some file
/// systems a reader can keep a file from being replaced.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (tmp, _) = write_beside(path, bytes, 0o600)?;
    fs::rename(&tmp, path)
}

/// `bytes` in `.<name>.tmp` beside `path`, ready to be renamed onto it.
fn write_beside(path: &Path, bytes: &[u8], mode: u32) -> io::Result<(PathBuf, File)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other(format!("{} has no file name", path.display())))?;
    let tmp = path.with_file_name(format!(".{}.tmp", name.to_string_lossy()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    f.write_all(bytes)?;
    Ok((tmp, f))
}

/// The first half of a [`write_atomic`] that a power cut cannot undo or leave
/// empty: the temp file, on the disk. The caller renames it onto `path` and
/// then calls [`sync_dir`].
pub fn write_beside_synced(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let (tmp, f) = write_beside(path, bytes, 0o644)?;
    f.sync_all()?;
    Ok(tmp)
}

/// Puts the renames and removals made in `dir` on the disk.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
pub(crate) mod tests {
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
    fn json_written_in_place_is_read_back_and_the_file_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut inode = None;
        for v in [
            serde_json::json!({"a": [1, 2, 3], "b": "long"}),
            serde_json::json!({}),
            serde_json::json!({"a": [1, 2, 3, 4], "b": "longer than the first"}),
        ] {
            write_json_in_place(&path, v.to_string().as_bytes()).unwrap();
            let md = fs::metadata(&path).unwrap();
            assert_eq!(md.mode() & 0o7777, 0o600);
            assert_eq!(*inode.get_or_insert(md.ino()), md.ino());
            let read: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(read, v);
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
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

    /// What `f` comes to while every call that changes a directory fails.
    pub(crate) fn unchanged<R: Send>(f: impl FnOnce() -> R + Send) -> R {
        use seccompiler::{
            BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
            SeccompFilter, SeccompRule,
        };
        let creat = libc::O_CREAT as u64;
        let creates = SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(creat),
            creat,
        );
        let mut rules = std::collections::BTreeMap::from([
            (libc::SYS_mkdirat, vec![]),
            (libc::SYS_fchmodat, vec![]),
            (
                libc::SYS_openat,
                vec![SeccompRule::new(vec![creates.unwrap()]).unwrap()],
            ),
        ]);
        #[cfg(target_arch = "x86_64")]
        rules.extend([(libc::SYS_mkdir, vec![]), (libc::SYS_chmod, vec![])]);
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::ENOENT as u32),
            std::env::consts::ARCH.try_into().unwrap(),
        );
        let filter: BpfProgram = filter.unwrap().try_into().unwrap();
        // The filter ends with its thread.
        std::thread::scope(|s| {
            s.spawn(move || {
                seccompiler::apply_filter(&filter).unwrap();
                f()
            })
            .join()
            .unwrap()
        })
    }

    #[test]
    fn new_dir_has_its_mode_and_what_is_there_is_left_alone() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("dir");
        create_dir(&dir, 0o700).unwrap();
        create_dir(&dir, 0o755).unwrap();
        assert_eq!(mode(&dir), 0o700);
        let link = d.path().join("link");
        symlink("nowhere", &link).unwrap();
        create_dir(&link, 0o700).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        let e = create_dir(&d.path().join("no/parent"), 0o700).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
    }

    /// To create a directory or a file waits for whoever is listing the parent,
    /// also when it is there.
    #[test]
    fn what_is_there_is_not_created_again() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("run");
        let lock = dir.join("lock");
        assert!(unchanged(|| ensure_dir(&dir, me())).is_err(), "no filter");
        ensure_dir(&dir, me()).unwrap();
        assert!(unchanged(|| open_lock(&lock, me())).is_err(), "no filter");
        open_lock(&lock, me()).unwrap();
        let (again, lock) = unchanged(|| (ensure_dir(&dir, me()), open_lock(&lock, me())));
        assert!(again.is_ok() && lock.is_ok(), "{again:?}, {lock:?}");
    }

    /// A new directory and one that is there with another mode; one that is
    /// closed further stays so. Missing parents are made as ever.
    #[test]
    fn dir_that_others_may_not_list_is_0711_or_0700() {
        type Ensure = fn(&Path, u32) -> io::Result<()>;
        let cases = [
            (ensure_unlisted_dir as Ensure, 0o711),
            (ensure_private_dir, 0o700),
        ];
        for (ensure, want) in cases {
            let d = tempfile::tempdir().unwrap();
            let dir = d.path().join("parent/dir");
            ensure(&dir, me()).unwrap();
            assert_eq!((mode(&dir), mode(dir.parent().unwrap())), (want, 0o755));
            for (before, after) in [
                (0o755, want),
                (0o777, want),
                (0o750, want & 0o710),
                (0o700, 0o700),
            ] {
                fs::set_permissions(&dir, Permissions::from_mode(before)).unwrap();
                ensure(&dir, me()).unwrap();
                assert_eq!(mode(&dir), after, "from {before:o}");
            }
            fs::set_permissions(&dir, Permissions::from_mode(want)).unwrap();
            let again = unchanged(|| ensure(&dir, me()));
            assert!(again.is_ok(), "{again:?}");
        }
    }

    #[test]
    fn dir_owned_by_someone_else_symlink_or_file_is_refused() {
        for ensure in [ensure_dir, ensure_unlisted_dir, ensure_private_dir] {
            let d = tempfile::tempdir().unwrap();
            let e = ensure(d.path(), me().wrapping_add(1)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");

            let link = d.path().join("link");
            symlink(d.path(), &link).unwrap();
            assert!(ensure(&link, me()).is_err());

            let file = d.path().join("file");
            fs::write(&file, "").unwrap();
            assert!(ensure(&file, me()).is_err());
        }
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
        assert_eq!((fs::read(&p).unwrap(), mode(&p)), (b"two".to_vec(), 0o644));
        write_private(&p, b"two").unwrap();
        assert_eq!(mode(&p), 0o600);

        let victim = d.path().join("victim");
        fs::write(&victim, "keep").unwrap();
        symlink(&victim, d.path().join(".status.json.tmp")).unwrap();
        assert!(write_atomic(&p, b"three").is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
    }
}
