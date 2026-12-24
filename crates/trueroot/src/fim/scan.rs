//! The scan: compare what the watch set names on disk with the baseline.
//!
//! Also the path index: the kernel reports a change as (parent directory
//! inode, leaf name), and the index turns that back into a path. A leaf is
//! untrusted bytes; `resolve` accepts exactly one path component.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use trueroot_common::{DIR_WALK_DEPTH, InodeKey};
use trueroot_events::FimState;

use crate::fim::baseline::{Baseline, Record};
use crate::fim::hasher::{self, HashOutcome, Kind, Meta};
use crate::fim::watch::{Content, Expanded, WatchFile};
use crate::token_bucket::TokenBucket;

/// Inode ↔ path for every watched object, and the watched roots.
#[derive(Debug, Default)]
pub struct PathIndex {
    by_key: BTreeMap<InodeKey, PathBuf>,
    by_path: BTreeMap<PathBuf, InodeKey>,
    /// With the key each had when it was scanned: records change the rest.
    roots: BTreeMap<PathBuf, Option<InodeKey>>,
}

impl PathIndex {
    /// Marks `path` as a directory the watch set names (depth 0).
    pub fn add_root(&mut self, path: &Path) {
        let key = hasher::lstat_key(path).ok();
        self.roots.insert(path.to_owned(), key);
    }

    /// The watched roots, with the key each had when it was scanned.
    pub fn roots(&self) -> impl Iterator<Item = (&Path, Option<InodeKey>)> {
        self.roots.iter().map(|(p, k)| (p.as_path(), *k))
    }

    pub fn insert(&mut self, key: InodeKey, path: PathBuf) {
        if let Some(old) = self.by_key.insert(key, path.clone())
            && self.by_path.get(&old) == Some(&key)
        {
            self.by_path.remove(&old);
        }
        if let Some(other) = self.by_path.insert(path, key)
            && other != key
        {
            self.by_key.remove(&other);
        }
    }

    pub fn remove(&mut self, key: InodeKey) {
        if let Some(path) = self.by_key.remove(&key)
            && self.by_path.get(&path) == Some(&key)
        {
            self.by_path.remove(&path);
        }
    }

    pub fn path_of(&self, key: InodeKey) -> Option<&Path> {
        self.by_key.get(&key).map(PathBuf::as_path)
    }

    pub fn key_of(&self, path: &Path) -> Option<InodeKey> {
        self.by_path.get(path).copied()
    }

    /// The path of `leaf` in the indexed directory `parent`. `None` for an
    /// unknown parent and for a leaf that is not exactly one name (empty,
    /// `.`, `..`, or holding `/` or NUL), so the result is always directly
    /// inside the parent.
    pub fn resolve(&self, parent: InodeKey, leaf: &[u8]) -> Option<PathBuf> {
        if leaf.is_empty()
            || leaf == b"."
            || leaf == b".."
            || leaf.contains(&b'/')
            || leaf.contains(&0)
        {
            return None;
        }
        Some(self.path_of(parent)?.join(OsStr::from_bytes(leaf)))
    }

    /// Moves `old`, and everything indexed below it, to `leaf` in
    /// `new_parent`. A destination that does not resolve is outside the
    /// watch set: the object and what is below it are forgotten.
    pub fn rename(&mut self, old: InodeKey, new_parent: InodeKey, leaf: &[u8]) {
        let Some(from) = self.by_key.get(&old).cloned() else {
            return;
        };
        let to = self.resolve(new_parent, leaf);
        let moved: Vec<(PathBuf, InodeKey)> = self
            .by_path
            .iter()
            .filter(|(p, _)| p.starts_with(&from))
            .map(|(p, k)| (p.clone(), *k))
            .collect();
        for (path, key) in moved {
            self.remove(key);
            if let (Some(to), Ok(rest)) = (&to, path.strip_prefix(&from)) {
                self.insert(key, to.join(rest));
            }
        }
    }

    /// How many directories lie between the nearest watched root and the
    /// object: the root is 0, its entries are 1.
    pub fn depth_below_root(&self, key: InodeKey) -> Option<u32> {
        let path = self.path_of(key)?;
        self.roots
            .keys()
            .filter_map(|r| path.strip_prefix(r).ok())
            .map(|rest| rest.components().count())
            .min()
            .and_then(|n| u32::try_from(n).ok())
    }
}

/// What a scan of only a part compares with the baseline.
#[derive(Debug, Default)]
pub struct Within {
    /// These directories and everything below them.
    pub dirs: BTreeSet<PathBuf>,
    /// These objects, wherever they are.
    pub objects: BTreeSet<InodeKey>,
}

impl Within {
    fn has(&self, path: &Path, key: Option<InodeKey>) -> bool {
        key.is_some_and(|k| self.objects.contains(&k))
            || self.dirs.iter().any(|d| path.starts_with(d))
    }
}

/// One object whose state may differ from the baseline.
#[derive(Clone, Debug)]
pub struct Observed {
    pub path: PathBuf,
    /// `None` when the path is gone.
    pub key: Option<InodeKey>,
    /// `None` when the path is gone.
    pub new: Option<(Meta, HashOutcome)>,
    /// Index of the watch set.
    pub set: usize,
    /// An `append_only` file whose old content is still its beginning.
    pub grew_only: bool,
}

#[derive(Debug, Default)]
pub struct ScanResult {
    pub changes: Vec<Observed>,
    pub index: PathIndex,
    pub files: u64,
    pub dirs: u64,
    /// Directories below a recursive root that the kernel's parent walk
    /// does not reach (depth [`DIR_WALK_DEPTH`] or more): only a scan sees
    /// changes to their entries.
    pub too_deep: u64,
    pub unreadable: u64,
    pub skipped_by_size: u64,
    /// Files whose content was read.
    pub hashed: u64,
}

/// The state `meta` alone gives: no hash, no link target.
fn cheap_state(meta: &Meta) -> FimState {
    FimState {
        sha256: None,
        r#type: Some(meta.kind.as_str().to_owned()),
        mode: Some(format!("{:04o}", meta.mode)),
        uid: Some(meta.uid.to_string()),
        gid: Some(meta.gid.to_string()),
        size: (meta.kind == Kind::File).then_some(meta.size),
        target_path: None,
        xattr_sha256: meta.xattrs.map(|d| hasher::hex_of(&d)),
    }
}

/// The baseline state for what was read. `None` when the read gave nothing
/// stable (the inode or the content moved under it, or the path is gone):
/// the caller reads again.
pub fn state_of(meta: &Meta, outcome: &HashOutcome) -> Option<FimState> {
    match outcome {
        HashOutcome::Hashed { sha256, meta, .. } => Some(FimState {
            sha256: Some(sha256.clone()),
            ..cheap_state(meta)
        }),
        HashOutcome::SkippedBySize(m) | HashOutcome::MetaOnly(m) | HashOutcome::Unread(m) => {
            Some(cheap_state(m))
        }
        HashOutcome::Symlink { target, meta } => Some(FimState {
            target_path: Some(String::from_utf8_lossy(target).into_owned()),
            ..cheap_state(meta)
        }),
        HashOutcome::Unreadable(_) => Some(cheap_state(meta)),
        HashOutcome::InodeChanged(_) | HashOutcome::ChangedWhileHashing | HashOutcome::Gone => None,
    }
}

/// Whether `r` is of the same file as `meta`, by size, times and attributes:
/// it was not written since.
pub fn unwritten_since(r: &Record, meta: &Meta) -> bool {
    r.stat == Some(meta.stamp())
        && r.state.as_ref().is_some_and(|s| {
            FimState {
                sha256: None,
                ..s.clone()
            } == cheap_state(meta)
        })
}

/// Whether the file at `path`, now of `size`, still begins with the content
/// `prev` is of.
pub fn begins_as(
    path: &Path,
    size: u64,
    prev: Option<&FimState>,
    bucket: &mut TokenBucket,
) -> bool {
    let Some(FimState {
        sha256: Some(old),
        size: Some(old_size),
        ..
    }) = prev
    else {
        return false;
    };
    size >= *old_size && hasher::hash_prefix(path, *old_size, bucket).as_ref() == Some(old)
}

/// Compares one existing object with `baseline` and pushes what differs to
/// `out.changes`, as [`scan`] does for each object. False when the path is
/// not there. What is not in `within` is only indexed and counted.
#[allow(clippy::too_many_arguments)]
pub fn observe_one(
    path: &Path,
    set: usize,
    watch: &WatchFile,
    baseline: &Baseline,
    max_bytes: u64,
    bucket: &mut TokenBucket,
    full_hash: bool,
    want_md5: bool,
    within: Option<&Within>,
    out: &mut ScanResult,
) -> bool {
    let meta = match hasher::lstat_meta(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => {
            out.unreadable += 1;
            return true;
        }
    };
    out.index.insert(meta.key, path.to_owned());
    if meta.kind == Kind::Dir {
        out.dirs += 1;
    } else {
        out.files += 1;
    }
    let prev = baseline
        .current(path.as_os_str().as_bytes())
        .filter(|r| !r.deleted);
    let prev_state = prev.and_then(|r| r.state.as_ref());
    let content = watch.set.get(set).map_or(Content::Hash, |s| s.content);
    let hashable =
        meta.kind == Kind::File && matches!(content, Content::Hash | Content::AppendOnly);

    let left_out = within.is_some_and(|w| !w.has(path, Some(meta.key)));
    let mut grew_only = false;
    let outcome = if hashable {
        let over = meta.size > max_bytes;
        if over {
            out.skipped_by_size += 1;
        }
        let same = prev.is_some_and(|r| unwritten_since(r, &meta));
        if left_out || (same && !full_hash) {
            return true;
        }
        if over {
            HashOutcome::SkippedBySize(meta)
        } else {
            out.hashed += 1;
            let o = hasher::hash_path(path, Some(meta.key), max_bytes, bucket, want_md5);
            if content == Content::AppendOnly
                && let HashOutcome::Hashed {
                    sha256, meta: now, ..
                } = &o
                && prev_state.is_some_and(|s| s.sha256.as_ref() != Some(sha256))
            {
                grew_only = begins_as(path, now.size, prev_state, bucket);
            }
            o
        }
    } else if left_out {
        return true;
    } else {
        let o = if meta.kind == Kind::Symlink {
            hasher::hash_path(path, Some(meta.key), max_bytes, bucket, false)
        } else {
            HashOutcome::MetaOnly(meta)
        };
        if state_of(&meta, &o).as_ref() == prev_state && prev_state.is_some() {
            return true;
        }
        o
    };
    match &outcome {
        HashOutcome::Gone => return false,
        HashOutcome::Unreadable(_) => out.unreadable += 1,
        _ => {}
    }
    out.changes.push(Observed {
        path: path.to_owned(),
        key: Some(meta.key),
        new: Some((meta, outcome)),
        set,
        grew_only,
    });
    true
}

/// Compares everything `expanded` names with `baseline`. A regular file in
/// a `hash` or `append_only` set is read only when its size, times or inode
/// differ from the baseline's, or when `full_hash` selects it; everything
/// else is compared by metadata (and a symlink by its target). Baseline
/// paths that `watch` still names and that no longer exist are reported
/// with `new: None`. `want_md5` selects the files read for an MD5 as well.
/// With `within`, only that is compared; the index is still of everything.
#[allow(clippy::too_many_arguments)]
pub fn scan(
    expanded: &Expanded,
    watch: &WatchFile,
    homes: &[PathBuf],
    baseline: &Baseline,
    max_bytes: u64,
    bucket: &mut TokenBucket,
    full_hash: &dyn Fn(&Path) -> bool,
    want_md5: &dyn Fn(&Path) -> bool,
    within: Option<&Within>,
) -> ScanResult {
    // Mount ids are reused; a stale table would key files wrongly.
    let _ = hasher::refresh_mounts();
    let mut out = ScanResult::default();
    for (dir, _, _) in &expanded.dirs {
        out.index.add_root(dir);
    }
    out.too_deep = expanded
        .subdirs
        .iter()
        .filter(|(_, _, depth)| *depth >= DIR_WALK_DEPTH)
        .count() as u64;

    let objects = expanded
        .dirs
        .iter()
        .map(|(p, s, _)| (p, *s))
        .chain(expanded.subdirs.iter().map(|(p, s, _)| (p, *s)))
        .chain(expanded.files.iter().map(|(p, s)| (p, *s)));
    let mut seen: BTreeSet<&Path> = BTreeSet::new();
    for (path, set) in objects {
        let (full, md5) = (full_hash(path), want_md5(path));
        if observe_one(
            path, set, watch, baseline, max_bytes, bucket, full, md5, within, &mut out,
        ) {
            seen.insert(path);
        }
    }

    for r in baseline.records().filter(|r| !r.deleted) {
        let path = Path::new(OsStr::from_bytes(&r.path));
        if seen.contains(path) || within.is_some_and(|w| !w.has(path, None)) {
            continue;
        }
        let Some(set) = watch.set_for(path, homes) else {
            continue;
        };
        if hasher::lstat_meta(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            out.changes.push(Observed {
                path: path.to_owned(),
                key: None,
                new: None,
                set,
                grew_only: false,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fim::baseline::RecordKind;

    #[test]
    fn cheap_state_carries_the_xattr_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let mut m = hasher::lstat_meta(tmp.path()).unwrap();
        m.xattrs = None;
        assert_eq!(cheap_state(&m).xattr_sha256, None);
        m.xattrs = Some([0xab; 32]);
        assert_eq!(cheap_state(&m).xattr_sha256, Some("ab".repeat(32)));
    }
    use crate::fim::watch::{CAP_DIRS, CAP_FILES, expand_in, parse};
    use jiff::Timestamp;
    use std::fs;
    use std::time::Instant;
    use trueroot_common::DIR_WALK_DEPTH;
    use trueroot_events::FimVerdict;

    struct Fixture {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        watch: WatchFile,
        baseline: Baseline,
    }

    impl Fixture {
        /// A watch file with one set `t` whose body is `body`, `ROOT`
        /// standing for the fixture's root directory.
        fn new(body: &str) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("w");
            fs::create_dir(&root).unwrap();
            let text = format!(
                "version = 1\n[[set]]\nid = \"t\"\n{}\n",
                body.replace("ROOT", &root.to_string_lossy())
            );
            let (baseline, r) = Baseline::open(&tmp.path().join("fim"));
            r.unwrap();
            Self {
                root,
                watch: parse(&text).unwrap(),
                baseline,
                _tmp: tmp,
            }
        }

        fn scan_with(&self, full: &dyn Fn(&Path) -> bool) -> ScanResult {
            self.scan_within(full, None)
        }

        fn scan_within(&self, full: &dyn Fn(&Path) -> bool, within: Option<&Within>) -> ScanResult {
            let x = expand_in(&self.watch, &[], CAP_FILES, CAP_DIRS).unwrap();
            let mut bucket = TokenBucket::new(u64::MAX / 4, u64::MAX / 4, Instant::now());
            scan(
                &x,
                &self.watch,
                &[],
                &self.baseline,
                1 << 20,
                &mut bucket,
                full,
                &|p| p.file_name().is_some_and(|n| n == "md5me"),
                within,
            )
        }

        fn scan(&self) -> ScanResult {
            self.scan_with(&|_| false)
        }

        /// Records every observed state, as the worker's adoption would.
        fn adopt(&mut self, r: &ScanResult) {
            let recs: Vec<Record> = r
                .changes
                .iter()
                .map(|o| {
                    let new = o.new.as_ref();
                    Record {
                        path: o.path.as_os_str().as_encoded_bytes().to_vec(),
                        state: new.and_then(|(m, h)| state_of(m, h)),
                        deleted: new.is_none(),
                        stat: new.map(|(m, _)| m.stamp()),
                        verdict: Some(FimVerdict::AdoptedInitial),
                        ..Record::new(RecordKind::State, Timestamp::now())
                    }
                })
                .collect();
            if !recs.is_empty() {
                self.baseline.append(recs).unwrap();
            }
        }

        fn paths(&self, r: &ScanResult) -> Vec<String> {
            let mut v: Vec<String> = r
                .changes
                .iter()
                .map(|o| {
                    o.path
                        .strip_prefix(&self.root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            v.sort();
            v
        }
    }

    #[test]
    fn scan_reads_md5_only_where_wanted() {
        let f = Fixture::new("paths = [\"ROOT\"]");
        fs::write(f.root.join("md5me"), "abc").unwrap();
        fs::write(f.root.join("plain"), "abc").unwrap();
        let r = f.scan();
        let md5_of = |name: &str| {
            let c = r.changes.iter().find(|c| c.path.ends_with(name)).unwrap();
            match &c.new.as_ref().unwrap().1 {
                HashOutcome::Hashed { md5, .. } => md5.clone(),
                o => panic!("{o:?}"),
            }
        };
        assert_eq!(
            md5_of("md5me").as_deref(),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
        assert_eq!(md5_of("plain"), None);
    }

    #[test]
    fn scan_hashes_only_changed_entries() {
        let mut f = Fixture::new("paths = [\"ROOT\"]");
        for i in 0..10 {
            fs::write(f.root.join(format!("f{i}")), format!("{i}")).unwrap();
        }
        let r = f.scan();
        assert_eq!((r.files, r.dirs, r.hashed), (10, 1, 10));
        assert_eq!(r.changes.len(), 11, "ten files and the directory");
        f.adopt(&r);

        let r = f.scan();
        assert_eq!((r.hashed, r.changes.len()), (0, 0));

        fs::write(f.root.join("f3"), "changed").unwrap();
        let r = f.scan();
        assert_eq!(r.hashed, 1, "1 of 10");
        assert_eq!(f.paths(&r), ["f3"]);
        let (meta, outcome) = r.changes[0].new.as_ref().unwrap();
        assert_eq!(r.changes[0].key, Some(meta.key));
        assert!(matches!(outcome, HashOutcome::Hashed { .. }));
        assert_eq!(state_of(meta, outcome).unwrap().size, Some(7));

        // `full_hash` reads a file whatever its stamp says.
        let r = f.scan_with(&|p| p.ends_with("f5"));
        assert_eq!(r.hashed, 2);
    }

    #[test]
    fn a_scan_of_a_part_reads_and_reports_only_that() {
        let mut f = Fixture::new("paths = [\"ROOT\"]\nrecursive = true");
        let sub = f.root.join("d");
        fs::create_dir(&sub).unwrap();
        for n in ["a", "b", "gone", "d/c", "d/gone"] {
            fs::write(f.root.join(n), n).unwrap();
        }
        std::os::unix::fs::symlink("a", f.root.join("l")).unwrap();
        let r = f.scan();
        f.adopt(&r);
        for n in ["a", "b", "d/c"] {
            fs::write(f.root.join(n), "changed").unwrap();
        }
        for n in ["gone", "d/gone", "l"] {
            fs::remove_file(f.root.join(n)).unwrap();
        }
        std::os::unix::fs::symlink("b", f.root.join("l")).unwrap();
        let b = hasher::lstat_meta(&f.root.join("b")).unwrap().key;
        let within = Within {
            dirs: [sub].into(),
            objects: [b].into(),
        };
        let r = f.scan_within(&|_| false, Some(&within));
        assert_eq!(f.paths(&r), ["b", "d/c", "d/gone"]);
        assert_eq!((r.hashed, r.files, r.dirs), (2, 4, 2));
        assert!(r.index.key_of(&f.root.join("a")).is_some(), "indexed");
        let all = f.scan();
        assert_eq!(f.paths(&all), ["a", "b", "d/c", "d/gone", "gone", "l"]);
    }

    #[test]
    fn metadata_change_is_seen_without_a_content_change() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = Fixture::new("paths = [\"ROOT\"]");
        fs::write(f.root.join("a"), "x").unwrap();
        let r = f.scan();
        f.adopt(&r);
        fs::set_permissions(f.root.join("a"), fs::Permissions::from_mode(0o666)).unwrap();
        fs::set_permissions(&f.root, fs::Permissions::from_mode(0o777)).unwrap();
        let r = f.scan();
        assert_eq!(f.paths(&r), ["", "a"]);
        let state = |i: usize| {
            let (m, h) = r.changes[i].new.as_ref().unwrap();
            state_of(m, h).unwrap()
        };
        let dir = r.changes.iter().position(|o| o.path == f.root).unwrap();
        assert_eq!(state(dir).mode.as_deref(), Some("0777"));
        assert_eq!(state(dir).r#type.as_deref(), Some("dir"));
        assert_eq!(state(1 - dir).mode.as_deref(), Some("0666"));
    }

    #[test]
    fn scan_reports_deleted_baseline_paths() {
        let mut f = Fixture::new("paths = [\"ROOT\"]\nexclude = [\"*.tmp\"]");
        for n in ["a", "b", "c.tmp"] {
            fs::write(f.root.join(n), n).unwrap();
        }
        let r = f.scan();
        assert_eq!(f.paths(&r), ["", "a", "b"]);
        f.adopt(&r);
        // A baseline path the watch set no longer names is not reported.
        let stale = Record {
            path: b"/elsewhere/x".to_vec(),
            verdict: Some(FimVerdict::AdoptedInitial),
            ..Record::new(RecordKind::State, Timestamp::now())
        };
        f.baseline.append(vec![stale]).unwrap();

        fs::remove_file(f.root.join("b")).unwrap();
        let r = f.scan();
        let gone: Vec<&Observed> = r.changes.iter().filter(|o| o.new.is_none()).collect();
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].path, f.root.join("b"));
        assert_eq!((gone[0].key, gone[0].set), (None, 0));
        f.adopt(&r);
        // Recorded as deleted: not reported again.
        let r = f.scan();
        assert!(r.changes.iter().all(|o| o.new.is_some()), "{:?}", r.changes);
    }

    #[test]
    fn symlink_state_is_its_target() {
        let mut f = Fixture::new("paths = [\"ROOT\"]");
        fs::write(f.root.join("real"), "x").unwrap();
        std::os::unix::fs::symlink("real", f.root.join("link")).unwrap();
        let r = f.scan();
        assert_eq!(
            r.hashed, 1,
            "the link's target is not read through the link"
        );
        let link = r.changes.iter().find(|o| o.path.ends_with("link")).unwrap();
        let (m, h) = link.new.as_ref().unwrap();
        let s = state_of(m, h).unwrap();
        assert_eq!(
            (s.r#type.as_deref(), s.target_path.as_deref()),
            (Some("symlink"), Some("real"))
        );
        assert_eq!(s.sha256, None);
        f.adopt(&r);
        assert!(f.scan().changes.is_empty());
        fs::remove_file(f.root.join("link")).unwrap();
        std::os::unix::fs::symlink("/etc/shadow", f.root.join("link")).unwrap();
        assert_eq!(f.paths(&f.scan()), ["link"]);
    }

    #[test]
    fn append_only_growth_is_flagged() {
        use std::io::Write as _;
        let mut f = Fixture::new("paths = [\"ROOT/known_hosts\"]\ncontent = \"append_only\"");
        let p = f.root.join("known_hosts");
        fs::write(&p, "host1\n").unwrap();
        let r = f.scan();
        f.adopt(&r);
        fs::OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(b"host2\n")
            .unwrap();
        let r = f.scan();
        let o = r.changes.iter().find(|o| o.path == p).unwrap();
        assert!(o.grew_only);
        f.adopt(&r);
        fs::write(&p, "evil1\nhost2\nhost3\n").unwrap();
        let r = f.scan();
        let o = r.changes.iter().find(|o| o.path == p).unwrap();
        assert!(!o.grew_only);
    }

    #[test]
    fn ignore_content_is_never_hashed() {
        let mut f = Fixture::new("paths = [\"ROOT/gen\"]\ncontent = \"ignore\"");
        let p = f.root.join("gen");
        fs::write(&p, "1").unwrap();
        let r = f.scan();
        assert_eq!(r.hashed, 0);
        f.adopt(&r);
        // Same size, new content: not a change for this set.
        fs::write(&p, "2").unwrap();
        let r = f.scan();
        assert_eq!((r.hashed, r.changes.len()), (0, 0));
        fs::write(&p, "22").unwrap();
        assert_eq!(f.scan().changes.len(), 1);
    }

    #[test]
    fn size_cap_is_counted() {
        let f = Fixture::new("paths = [\"ROOT\"]");
        fs::write(f.root.join("big"), vec![0u8; (1 << 20) + 1]).unwrap();
        let r = f.scan();
        assert_eq!((r.skipped_by_size, r.hashed), (1, 0));
        let o = r.changes.iter().find(|o| o.path.ends_with("big")).unwrap();
        let (m, h) = o.new.as_ref().unwrap();
        assert!(matches!(h, HashOutcome::SkippedBySize(_)));
        assert_eq!(state_of(m, h).unwrap().sha256, None);
    }

    fn key(n: u64) -> InodeKey {
        InodeKey { dev: 1, ino: n }
    }

    #[test]
    fn index_resolves_parent_plus_leaf() {
        let mut ix = PathIndex::default();
        ix.add_root(Path::new("/etc/ssh"));
        ix.insert(key(1), PathBuf::from("/etc/ssh"));
        ix.insert(key(2), PathBuf::from("/etc/ssh/sshd_config"));
        assert_eq!(ix.path_of(key(2)), Some(Path::new("/etc/ssh/sshd_config")));
        assert_eq!(ix.key_of(Path::new("/etc/ssh")), Some(key(1)));
        assert_eq!(
            ix.resolve(key(1), b"new"),
            Some(PathBuf::from("/etc/ssh/new"))
        );
        assert_eq!(ix.resolve(key(9), b"new"), None, "unknown parent");
        // A leaf is one name: nothing that could leave the directory.
        for bad in [&b".."[..], b".", b"", b"a/b", b"/abs", b"a\0b"] {
            assert_eq!(ix.resolve(key(1), bad), None, "{bad:?}");
        }
        ix.remove(key(2));
        assert_eq!(ix.path_of(key(2)), None);
        assert_eq!(ix.key_of(Path::new("/etc/ssh/sshd_config")), None);
    }

    #[test]
    fn index_follows_rename_and_mkdir() {
        let mut ix = PathIndex::default();
        ix.add_root(Path::new("/r"));
        ix.insert(key(1), PathBuf::from("/r"));
        // mkdir /r/d, create /r/d/f
        let d = ix.resolve(key(1), b"d").unwrap();
        ix.insert(key(2), d);
        let f = ix.resolve(key(2), b"f").unwrap();
        ix.insert(key(3), f);
        assert_eq!(ix.depth_below_root(key(1)), Some(0));
        assert_eq!(ix.depth_below_root(key(2)), Some(1));
        assert_eq!(ix.depth_below_root(key(3)), Some(2));
        // mkdir /r/e; rename /r/d -> /r/e/d2: the file below moves with it.
        ix.insert(key(4), PathBuf::from("/r/e"));
        ix.rename(key(2), key(4), b"d2");
        assert_eq!(ix.path_of(key(2)), Some(Path::new("/r/e/d2")));
        assert_eq!(ix.path_of(key(3)), Some(Path::new("/r/e/d2/f")));
        assert_eq!(ix.key_of(Path::new("/r/d/f")), None);
        assert_eq!(ix.depth_below_root(key(3)), Some(3));
        // A rename to a bad leaf or an unknown parent forgets the object.
        ix.rename(key(3), key(4), b"..");
        assert_eq!(ix.path_of(key(3)), None);
        assert_eq!(ix.depth_below_root(key(9)), None);
    }

    /// Depth is defined beside `DIR_WALK_DEPTH`: the watched root is depth
    /// 0, and the kernel does not capture a file whose parent directory is
    /// at depth `DIR_WALK_DEPTH` or more.
    #[test]
    fn too_deep_counts_dirs_below_walk_depth() {
        let nest = |levels: u32| {
            let f = Fixture::new("paths = [\"ROOT\"]\nrecursive = true");
            let mut p = f.root.clone();
            for i in 1..=levels {
                p = p.join(format!("d{i}"));
            }
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("leaf"), "x").unwrap();
            let r = f.scan();
            // The scan itself reads every level.
            assert_eq!((r.files, r.dirs), (1, u64::from(levels) + 1));
            let deepest = r.index.key_of(&p).unwrap();
            assert_eq!(r.index.depth_below_root(deepest), Some(levels));
            r.too_deep
        };
        // Parent at depth DIR_WALK_DEPTH - 1: the last one the walk reaches.
        assert_eq!(nest(DIR_WALK_DEPTH - 1), 0);
        assert_eq!(nest(DIR_WALK_DEPTH), 1);
        assert_eq!(nest(DIR_WALK_DEPTH + 1), 2);
    }
}
