//! Resolve a policy against the filesystem and lower it to map entries.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, FileType};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use glob::{MatchOptions, Pattern};
use trueroot_common::fsid::{self, Handle, Mounts};
use trueroot_common::{
    ANY_DIR_CHILD_DEV, ANY_DIR_DEV, ANY_DIR_MAX, CLASS_EXCLUDED, DIR_CLASS_MAX, DIR_WALK_DEPTH,
    DirClass, InodeKey, LAUNCH_PARENTS_MAX, LaunchCfg, MAX_RULES_PER_CLASS, NAMED_MAX, NameKey,
    OBJ_CLASS_MAX, OPENERS_MAX, OpenerKey, RULES_MAX, RuleEntry, RuleSet, SUFFIX_DEV,
    UntaggedEntry, dir_word, suffix, tags,
};
use trueroot_events::Mode;

use crate::check::{CheckError, Warning, check};
use crate::egress::CompiledEgress;
use crate::eval::{ACTION_ALLOW, ACTION_DENY, MODE_AUDIT, MODE_ENFORCE};
use crate::model::{
    Action, AnyDirName, Hook, MAX_NAMED_CHILDREN, ObjectClass, PathKind, Policy, PolicyError, Rule,
    TREE_DEPTH, expand_web, parse_name, path_kind,
};

/// The built-in class over trueroot's own files; no policy file may define it.
pub const SELF_CLASS: &str = "trueroot.self";
/// The one rule on [`SELF_CLASS`].
pub const SELF_RULE: &str = "self.protect";

/// The bytes of a name a [`NameKey`] holds (one is the terminator).
const NAME_MAX: usize = 31;

/// Rows of each map kept for [`SELF_CLASS`], so that `policy check`, which
/// compiles without it, refuses what the daemon would.
const SELF_ROWS: usize = 16;

/// The maps whose rows files on the host add to, and how many they hold.
const OBJ_CLASS: (&str, usize) = ("OBJ_CLASS", OBJ_CLASS_MAX);
const DIR_CLASS: (&str, usize) = ("DIR_CLASS", DIR_CLASS_MAX);
const NAMED: (&str, usize) = ("NAMED", NAMED_MAX);

/// Turns patterns and executable names into inode keys.
pub trait Resolver {
    /// Every object `globs` match, minus those `exclude` matches.
    fn paths(&self, globs: &[String], exclude: &[String]) -> Matches;
    /// The directories `globs` match, each with its key, and how many more
    /// there are. `compile` passes globs that end in `/`. Defaults to none,
    /// for resolvers that predate version 2.
    fn dirs(&self, _globs: &[String]) -> (Vec<(PathBuf, InodeKey)>, usize) {
        (Vec::new(), 0)
    }
    /// As `dirs`, those `glob` matches that hold no file `name`.
    fn dirs_without(&self, glob: &str, name: &str) -> (Vec<(PathBuf, InodeKey)>, usize) {
        let (mut dirs, more) = self.dirs(&[glob.to_string()]);
        dirs.retain(|(dir, _)| {
            let file = Pattern::escape(&dir.join(name).to_string_lossy());
            self.paths(&[file], &[]).objects.is_empty()
        });
        (dirs, more)
    }
    /// The key of the directory holding `path`, whether or not `path` exists.
    fn parent_of(&self, _path: &Path) -> Option<InodeKey> {
        None
    }
    /// `path` with every symlink resolved, as the kernel's `d_parent`
    /// chain sees it; `path` itself when it cannot be resolved. Defaults
    /// to `path`, for resolvers without a filesystem.
    fn canonical(&self, path: &Path) -> PathBuf {
        path.to_path_buf()
    }
    /// The home `path` is in, if it is in one.
    fn home_of(&self, _path: &Path) -> Option<&Path> {
        None
    }
    /// Whether only root decides what is at `path`. Defaults to true, for
    /// resolvers without a filesystem.
    fn root_only(&self, _path: &Path) -> bool {
        true
    }
    /// The files that `exclude` takes out of the directories `globs` name,
    /// each to its depth: for each home the first `max` in path order, and
    /// how many more there are. Only files that a name `exclude` matches,
    /// never the difference of two searches: that has what appeared between
    /// them. Defaults to none.
    fn excluded_files(
        &self,
        _globs: &[(String, u32)],
        _exclude: &[String],
        _max: usize,
    ) -> (Vec<(PathBuf, InodeKey)>, usize) {
        (Vec::new(), 0)
    }
    /// The inodes an `except_openers` entry names.
    fn exe(&self, name: &str) -> Vec<InodeKey>;
    /// Whether every file `exe(name)` found has a unique `(s_dev, ino)` key
    /// (`trueroot_common::fsid::inode_key_is_unique`; false on btrfs and
    /// bcachefs). Defaults to true for resolvers without a filesystem.
    fn exe_keys_unique(&self, _name: &str) -> bool {
        true
    }
}

/// What one class's patterns resolve to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Matches {
    /// Regular files with their kernel keys.
    pub objects: Vec<(PathBuf, InodeKey)>,
    /// `~/` matches dropped because they resolve outside their home: for
    /// each home the first path and how many there are. [`compile`] reports
    /// each as [`Warning::SymlinkEscapesHome`].
    pub escaped: Vec<(PathBuf, usize)>,
    /// How many files there are besides `objects`.
    pub more: usize,
}

/// The real resolver.
///
/// - `~/` expands to each entry of `homes`.
/// - Only regular files are returned. Symlinks are followed, so the key is the
///   target's inode, which is what `file_open` sees. Directories, sockets and
///   other special files are skipped.
/// - `*` matches dotfiles (`glob`'s default), so a hidden key is still covered.
/// - Unreadable directories are skipped silently, because `Resolver` has no
///   error channel. The daemon runs as root, so this should be rare.
/// - What wildcards find where others than root can add to it is held only
///   up to the rows of the map it is for, for each home; the rest is counted.
/// - Every key is the kernel's `(i_sb->s_dev, ino)` from
///   [`trueroot_common::fsid`], the same code the catalogue uses. The mount
///   table is read once, at construction, so build one `FsResolver` per
///   compile: a table read before a mount appeared cannot key files on it.
pub struct FsResolver {
    pub homes: Vec<PathBuf>,
    mounts: Mounts,
}

/// Where a bare `except_openers` name is looked up. Each directory that holds
/// the name contributes its inode. Absolute paths are used as given.
///
/// This is deliberately narrower than the catalogue's `search_paths` (review
/// 12 M5): those include user-writable directories (`/home/*/.local/bin`,
/// `~/.nix-profile/bin`, ...). An exception keyed on a file the user can
/// rewrite in place keeps its inode, so an agent could overwrite the excepted
/// binary and inherit the exception. Executables in per-user profiles
/// (`/etc/profiles/per-user/*/bin`, home-manager) must be named by absolute
/// path; a bare name that is only there gives `Warning::OpenersNotFound`.
const EXE_DIRS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/run/current-system/sw/bin",
];

const MATCH: MatchOptions = MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: false,
};

/// The accounts web servers run as (Debian, RHEL, nginx.org packages, Arch,
/// openSUSE, lighttpd). Their homes are homes whatever their uid
/// (web-runtime design 2026-12-04 §5.7), so a web shell's
/// `~/.ssh/authorized_keys` or `~/.bashrc` is in the classes `~/` names.
pub const WEB_SERVICE_USERS: &[&str] =
    &["www-data", "apache", "nginx", "http", "wwwrun", "lighttpd"];

/// Homes per the plan: every user with uid >= 1000 in `passwd` (except
/// `nobody`, 65534), every [`WEB_SERVICE_USERS`] account, plus `/root`.
/// Duplicates are dropped, and so is a home of `/`.
pub fn homes_from_passwd(passwd: &str) -> Vec<PathBuf> {
    let mut homes = vec![PathBuf::from("/root")];
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let (Some(name), Some(uid), Some(home)) = (fields.first(), fields.get(2), fields.get(5))
        else {
            continue;
        };
        let Ok(uid) = uid.parse::<u32>() else {
            continue;
        };
        let user = uid >= 1000 && uid != 65534;
        let home = PathBuf::from(home);
        if (user || WEB_SERVICE_USERS.contains(name))
            && home.is_absolute()
            && home.parent().is_some()
            && !homes.contains(&home)
        {
            homes.push(home);
        }
    }
    homes
}

impl FsResolver {
    /// A resolver for `homes`, reading `/proc/self/mountinfo` now.
    pub fn new(homes: Vec<PathBuf>) -> io::Result<Self> {
        Ok(Self::with_mounts(homes, Mounts::read()?))
    }

    /// A resolver for `homes` keyed against an already-read mount table.
    pub fn with_mounts(homes: Vec<PathBuf>, mounts: Mounts) -> Self {
        Self { homes, mounts }
    }

    /// Homes per [`homes_from_passwd`].
    pub fn from_passwd(passwd: &str) -> io::Result<Self> {
        Self::new(homes_from_passwd(passwd))
    }

    /// `from_passwd` on `/etc/passwd`.
    pub fn system() -> io::Result<Self> {
        Self::from_passwd(&fsid::read_lossy("/etc/passwd")?)
    }

    /// Expand a leading `~/` once per home, paired with that home; other
    /// patterns pass through with no home.
    fn expand<'a>(&'a self, pattern: &str) -> Vec<(String, Option<&'a Path>)> {
        match pattern.strip_prefix("~/") {
            Some(rest) => self
                .homes
                .iter()
                .map(|h| {
                    let home = h.to_string_lossy();
                    let p = format!("{}/{rest}", Pattern::escape(home.trim_end_matches('/')));
                    (p, Some(h.as_path()))
                })
                .collect(),
            None => vec![(pattern.to_string(), None)],
        }
    }

    /// Whether `exclude` matches a path.
    fn excluder(&self, exclude: &[String]) -> impl Fn(&Path) -> bool {
        let (mut paths, mut names) = (Vec::new(), Vec::new());
        for e in exclude {
            if e.contains('/') {
                let all = self.expand(e).into_iter();
                paths.extend(all.filter_map(|(x, _)| Pattern::new(&x).ok()));
            } else {
                names.extend(Pattern::new(e).ok());
            }
        }
        move |path| {
            let name = path.file_name().map(|n| n.to_string_lossy());
            paths.iter().any(|p| p.matches_path_with(path, MATCH))
                || name.is_some_and(|n| names.iter().any(|p| p.matches_with(&n, MATCH)))
        }
    }

    /// What `globs` match, of the paths that `keep` takes and that lead to
    /// what `want` takes. A `~/` match is kept only if it stays inside its
    /// home (links are followed, and the user, or an agent running as them,
    /// controls the home); others go to `Matches::escaped`. Absolute patterns
    /// are root's choice and follow links freely.
    ///
    /// What entries without a wildcard name and what is root's is all
    /// returned. Of the rest it is the first `max` for each home (see
    /// [`Held`]).
    fn search(
        &self,
        globs: &[String],
        max: usize,
        keep: &dyn Fn(&Path) -> bool,
        want: fn(&Handle) -> bool,
    ) -> Matches {
        let mut out = Matches::default();
        let mut seen = BTreeSet::new();
        let mut held = Held::new(max);
        let mut escaped: BTreeMap<&Path, (PathBuf, usize)> = BTreeMap::new();
        let (literal, wild): (Vec<_>, Vec<_>) = globs.iter().partition(|g| is_literal(g));
        for glob in literal.iter().chain(&wild) {
            for (pattern, home) in self.expand(glob) {
                let home = home.map(|h| (h, self.canonical(h)));
                each_match(&pattern, &mut |path| {
                    if !keep(&path) || seen.contains(&path) {
                        return;
                    }
                    // One object, whatever takes its name meanwhile. If it
                    // dangles there is no file to protect.
                    let Ok(found) = Handle::follow(&path) else {
                        return;
                    };
                    let Ok(at) = found.path() else {
                        return;
                    };
                    if let Some((home, real)) = &home
                        && !at.starts_with(real)
                    {
                        let (first, count) =
                            escaped.entry(*home).or_insert_with(|| (path.clone(), 0));
                        *count += 1;
                        if path < *first {
                            *first = path;
                        }
                        return;
                    }
                    let Some(key) = found.key(&self.mounts).ok().filter(|_| want(&found)) else {
                        return;
                    };
                    if is_literal(glob) || is_roots(self, &path) {
                        seen.insert(path.clone());
                        out.objects.push((path, key));
                    } else {
                        held.add(self.home_of(&path), path, key);
                    }
                });
            }
        }
        out.more = held.more;
        out.escaped = escaped.into_values().collect();
        let held = held.into_objects().filter(|(path, _)| !seen.contains(path));
        out.objects.extend(held);
        out
    }

    /// Calls `f` for whatever is not a directory in the directories `globs`
    /// name, each to its depth, with its path, that path without links, and
    /// its type. Links to directories are not followed: the kernel's walk
    /// goes up a file's own path.
    fn each_child(&self, globs: &[(String, u32)], mut f: impl FnMut(PathBuf, &Path, FileType)) {
        for (glob, depth) in globs {
            for (dir, key) in self.dirs(std::slice::from_ref(glob)).0 {
                // The directory that `dirs` checked, wherever it is by now.
                if let Ok(found) = Handle::follow(&dir)
                    && found.key(&self.mounts).is_ok_and(|k| k == key)
                    && let Ok(at) = found.path()
                {
                    children(&dir, &at, *depth, &mut f);
                }
            }
        }
    }

    /// The key of the file listed at `at`, a path without links, if there is
    /// still a file at that path and not only one that links lead to.
    fn listed_key(&self, at: &Path) -> Option<InodeKey> {
        let found = Handle::open(at).ok()?;
        if !found.is_file() || found.path().ok()? != at {
            return None;
        }
        found.key(&self.mounts).ok()
    }

    /// Each home with its path without links.
    fn real_homes(&self) -> Vec<(PathBuf, &Path)> {
        let homes = self.homes.iter();
        homes.map(|h| (self.canonical(h), h.as_path())).collect()
    }

    /// The files `excluded` matches among the children of `globs`.
    fn excluded_names(
        &self,
        globs: &[(String, u32)],
        excluded: &dyn Fn(&Path) -> bool,
        max: usize,
    ) -> Held<'_> {
        let mut held = Held::new(max);
        self.each_child(globs, |path, at, kind| {
            if kind.is_file()
                && excluded(&path)
                && let Some(key) = self.listed_key(at)
            {
                held.add(self.home_of(&path), path, key);
            }
        });
        held
    }

    /// Takes out of `held` each file that a child `excluded` does not match
    /// leads to as well. A link does so only within its home.
    fn drop_other_names(
        &self,
        globs: &[(String, u32)],
        excluded: &dyn Fn(&Path) -> bool,
        held: &mut Held,
    ) {
        let homes = self.real_homes();
        let linked_key = |path: &Path, at: &Path| {
            let found = Handle::follow(at).ok()?;
            let to = innermost(
                homes.iter().map(|(h, home)| (h.as_path(), *home)),
                &found.path().ok()?,
            );
            (to == self.home_of(path)).then(|| found.key(&self.mounts).ok())?
        };
        self.each_child(globs, |path, at, kind| {
            if excluded(&path) {
                return;
            }
            let key = if kind.is_symlink() {
                linked_key(&path, at)
            } else {
                self.listed_key(at)
            };
            if let Some(key) = key {
                held.remove(&key);
            }
        });
    }
}

/// Calls `f` for each path `pattern` matches, in no particular order, as
/// [`glob::glob_with`] finds them. That holds the names of everything in a
/// directory at once; this reads one after the other. Only a pattern with a
/// `**`, or a relative one, is left to it.
fn each_match(pattern: &str, f: &mut dyn FnMut(PathBuf)) {
    let parts: Result<Vec<Pattern>, _> = pattern
        .split('/')
        .filter(|part| !part.is_empty())
        .map(Pattern::new)
        .collect();
    match parts {
        Ok(parts) if pattern.starts_with('/') && parts.iter().all(|p| p.as_str() != "**") => {
            descend(PathBuf::from("/"), &parts, pattern.ends_with('/'), f);
        }
        _ => glob::glob_with(pattern, MATCH)
            .into_iter()
            .flatten()
            .flatten()
            .for_each(f),
    }
}

/// [`each_match`] for the components `parts` below `at`. With `dir`, only
/// directories match.
fn descend(at: PathBuf, parts: &[Pattern], dir: bool, f: &mut dyn FnMut(PathBuf)) {
    let Some((part, rest)) = parts.split_first() else {
        if !dir || at.is_dir() {
            f(at);
        }
        return;
    };
    let name = part.as_str();
    if !name.contains(['*', '?', '[']) {
        let path = at.join(name);
        if path.symlink_metadata().is_ok() {
            descend(path, rest, dir, f);
        }
        return;
    }
    // Not in the listing; `glob` finds them only for a pattern with a dot.
    let dots = [".", ".."].map(OsString::from).into_iter();
    let dots = dots.filter(|_| name.starts_with('.') && at.is_dir());
    let listed = fs::read_dir(&at).into_iter().flatten().flatten();
    for entry in dots.chain(listed.map(|e| e.file_name())) {
        if entry.to_str().is_some_and(|n| part.matches_with(n, MATCH)) {
            descend(at.join(entry), rest, dir, f);
        }
    }
}

/// The home `path` is in, of homes given as where they are and their name.
fn innermost<'a>(
    homes: impl Iterator<Item = (&'a Path, &'a Path)>,
    path: &Path,
) -> Option<&'a Path> {
    homes
        .filter(|(at, _)| path.starts_with(at))
        .max_by_key(|(at, _)| at.components().count())
        .map(|(_, home)| home)
}

/// Calls `f` as [`FsResolver::each_child`] does, below `dir`, whose path
/// without links is `at`.
fn children(dir: &Path, at: &Path, depth: u32, f: &mut dyn FnMut(PathBuf, &Path, FileType)) {
    for entry in fs::read_dir(at).into_iter().flatten().flatten() {
        let (path, at) = (dir.join(entry.file_name()), entry.path());
        match entry.file_type() {
            Ok(t) if !t.is_dir() => f(path, &at, t),
            Ok(_) if depth > 1 => children(&path, &at, depth - 1, f),
            _ => {}
        }
    }
}

/// The first `max` files (or directories) of each home, in path order. The
/// rest is only counted, so that memory does not grow with the files.
struct Held<'a> {
    max: usize,
    homes: BTreeMap<Option<&'a Path>, Paths>,
    /// How many did not fit. One with more than one name can count twice.
    more: usize,
}

/// Each key's first path, both ways.
#[derive(Default)]
struct Paths {
    keys: BTreeMap<PathBuf, InodeKey>,
    paths: BTreeMap<InodeKey, PathBuf>,
}

impl<'a> Held<'a> {
    fn new(max: usize) -> Self {
        Self {
            max,
            homes: BTreeMap::new(),
            more: 0,
        }
    }

    fn add(&mut self, home: Option<&'a Path>, path: PathBuf, key: InodeKey) {
        let Paths { keys, paths } = self.homes.entry(home).or_default();
        if let Some(first) = paths.get(&key) {
            if *first <= path {
                return;
            }
            keys.remove(first);
        }
        keys.insert(path.clone(), key);
        paths.insert(key, path);
        if keys.len() > self.max
            && let Some((_, last)) = keys.pop_last()
        {
            paths.remove(&last);
            self.more += 1;
        }
    }

    fn remove(&mut self, key: &InodeKey) {
        for Paths { keys, paths } in self.homes.values_mut() {
            if let Some(path) = paths.remove(key) {
                keys.remove(&path);
            }
        }
    }

    fn into_objects(self) -> impl Iterator<Item = (PathBuf, InodeKey)> {
        self.homes.into_values().flat_map(|p| p.keys)
    }
}

impl Resolver for FsResolver {
    fn paths(&self, globs: &[String], exclude: &[String]) -> Matches {
        let excluded = self.excluder(exclude);
        self.search(globs, OBJ_CLASS_MAX, &|p| !excluded(p), Handle::is_file)
    }

    /// A `~/` match that resolves outside its home is dropped silently,
    /// because this method has no way to report it.
    fn dirs(&self, globs: &[String]) -> (Vec<(PathBuf, InodeKey)>, usize) {
        let found = self.search(globs, DIR_CLASS_MAX, &|_| true, Handle::is_dir);
        (found.objects, found.more)
    }

    /// Bounded by the names there is room for, not by the directories: the
    /// first ones may all hold the file.
    fn dirs_without(&self, glob: &str, name: &str) -> (Vec<(PathBuf, InodeKey)>, usize) {
        let absent = |dir: &Path| {
            !Handle::follow(&dir.join(name))
                .is_ok_and(|f| f.is_file() && f.key(&self.mounts).is_ok())
        };
        let found = self.search(&[glob.to_string()], NAMED_MAX, &absent, Handle::is_dir);
        (found.objects, found.more)
    }

    fn parent_of(&self, path: &Path) -> Option<InodeKey> {
        let parent = path.parent()?;
        if !fs::metadata(parent).is_ok_and(|m| m.is_dir()) {
            return None;
        }
        self.mounts.inode_key_for(parent).ok()
    }

    fn canonical(&self, path: &Path) -> PathBuf {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }

    fn home_of(&self, path: &Path) -> Option<&Path> {
        innermost(self.homes.iter().map(|h| (h.as_path(), h.as_path())), path)
    }

    /// True if every directory above `path` is root's and writable by no one
    /// else, with no link among them or at `path` (whose target could be
    /// anyone's).
    fn root_only(&self, path: &Path) -> bool {
        // Without a trailing slash, which would follow the link.
        let path = path.components().as_path();
        !path.is_symlink()
            && path.ancestors().skip(1).all(|dir| {
                fs::symlink_metadata(dir)
                    .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
            })
    }

    /// Only what a name `exclude` matches is taken, so a file that appears
    /// between the two searches is not. A file that a child `exclude` does
    /// not match leads to as well is not taken either.
    fn excluded_files(
        &self,
        globs: &[(String, u32)],
        exclude: &[String],
        max: usize,
    ) -> (Vec<(PathBuf, InodeKey)>, usize) {
        let excluded = self.excluder(exclude);
        let mut held = self.excluded_names(globs, &excluded, max);
        if !held.homes.is_empty() {
            self.drop_other_names(globs, &excluded, &mut held);
        }
        let more = held.more;
        (held.into_objects().collect(), more)
    }

    fn exe(&self, name: &str) -> Vec<InodeKey> {
        let mut keys: Vec<InodeKey> = Vec::new();
        for c in exe_candidates(name) {
            if fs::metadata(&c).is_ok_and(|m| m.is_file())
                && let Ok(key) = self.mounts.inode_key_for(&c)
                && !keys.contains(&key)
            {
                keys.push(key);
            }
        }
        keys
    }

    /// False if any candidate file is on btrfs or bcachefs (or its
    /// filesystem cannot be read: fail towards the warning/refusal).
    fn exe_keys_unique(&self, name: &str) -> bool {
        exe_candidates(name)
            .iter()
            .filter(|c| fs::metadata(c).is_ok_and(|m| m.is_file()))
            .all(|c| fsid::fs_magic(c).is_ok_and(fsid::inode_key_is_unique))
    }
}

/// The files an `except_openers` entry may name (see [`EXE_DIRS`]).
fn exe_candidates(name: &str) -> Vec<PathBuf> {
    if name.starts_with('/') {
        vec![PathBuf::from(name)]
    } else if name.contains('/') {
        // Relative to the daemon's cwd would be meaningless.
        vec![]
    } else {
        EXE_DIRS.iter().map(|d| Path::new(d).join(name)).collect()
    }
}

/// A policy lowered to the entries Task 13 writes into the kernel maps.
///
/// Id spaces:
/// - **class id** is 1-based: `class_ids[id - 1]`, sorted by class id string.
///   0 means "this inode is in no class", which is what the kernel uses when
///   the `OBJ_CLASS` lookup misses.
/// - **rule_idx** is 0-based: `rule_ids[idx]`, sorted by rule id string.
/// - **opener set** is `rule_idx + 1` for a rule with `except_openers`, and
///   for a rule with `untagged_paths` when [`SelfPaths::exe`] is set (the
///   daemon's own executable is added to it, owner decision 4 of #83); 0
///   (no set) otherwise.
/// - a rule with `untagged_paths` takes no `RuleSet` slot: its decoys are
///   `untagged_obj` entries, looked up only for an untagged opener.
/// - [`SELF_CLASS`] and [`SELF_RULE`], when [`compile_with`] adds them, come
///   after every id from the file, so the file's ids are the same with and
///   without them.
///
/// Every vector is sorted, so the same policy and the same filesystem always
/// compile to the same value, whatever order the file lists things in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledPolicy {
    /// `OBJ_CLASS`: inode → class id, sorted by (dev, ino). Includes classes
    /// that have no rules. A value of `CLASS_EXCLUDED` marks a file that a
    /// class's `exclude` takes out of a directory the class names.
    pub obj_class: Vec<(InodeKey, u32)>,
    /// `DIR_CLASS`: directory → the class of what is inside it and how many
    /// levels down, sorted by (dev, ino). The files inside have no
    /// `obj_class` entry; the kernel finds them by walking up.
    pub dir_class: Vec<(InodeKey, DirClass)>,
    /// `NAMED`: (directory, name) → class id, for a file a version 2 class
    /// names that does not exist yet. Sorted by key.
    pub named: Vec<(NameKey, u32)>,
    /// `ANY_DIR`: a class's `names` → class id, or `CLASS_EXCLUDED` for one
    /// its `exclude` takes out. Sorted by key.
    pub any_dir: Vec<(NameKey, u32)>,
    /// The `[launch_guard]` table, if the file has one.
    pub launch: Option<CompiledLaunch>,
    /// (class id, `hook_bit` mask) for every class, sorted by class id. The
    /// mask is 0 for a version 1 class, which the kernel reads as `file_open`.
    pub class_hooks: Vec<(u32, u32)>,
    /// `RULES`: class id → its rules in ascending `rule_idx`, sorted by class
    /// id. A class with no rules has no entry.
    pub rules: Vec<(u32, RuleSet)>,
    /// `OPENERS`: (opener set, exe inode) keys, sorted by (set, dev, ino).
    pub openers: Vec<OpenerKey>,
    /// The path each `obj_class` inode was first reached through, in the
    /// same order. The kernel reports only a basename; the daemon uses this
    /// to put the full path in events.
    pub obj_paths: Vec<(InodeKey, PathBuf)>,
    /// The path of every directory a `dir_class` entry keys or a `named`
    /// entry is in, sorted by (dev, ino): what gives an event on a name
    /// with no `obj_paths` entry its directory.
    pub dir_paths: Vec<(InodeKey, PathBuf)>,
    pub rule_ids: Vec<String>,
    pub class_ids: Vec<String>,
    /// Host-dependent findings (empty classes, unresolved openers).
    pub warnings: Vec<Warning>,
    /// W4 egress tables. `compile` and `compile_with` have no hash key and
    /// leave this empty; a caller with the key sets it from
    /// [`crate::compile_egress`].
    pub egress: CompiledEgress,
    /// Issue #83 (B2) `UNTAGGED_OBJ`: decoy inode -> its rule, sorted by
    /// (dev, ino). An untagged rule takes no `RULES` slot.
    pub untagged_obj: Vec<(InodeKey, UntaggedEntry)>,
    /// The path each `untagged_obj` inode was named by, in the same order.
    pub untagged_paths: Vec<(InodeKey, PathBuf)>,
}

impl CompiledPolicy {
    /// The id string for a 1-based class id; `None` for 0 or out of range.
    pub fn class_name(&self, class_id: u32) -> Option<&str> {
        let i = usize::try_from(class_id.checked_sub(1)?).ok()?;
        self.class_ids.get(i).map(String::as_str)
    }

    /// The id string for a 0-based `rule_idx`.
    pub fn rule_name(&self, rule_idx: u32) -> Option<&str> {
        self.rule_ids
            .get(usize::try_from(rule_idx).ok()?)
            .map(String::as_str)
    }
}

const EMPTY_ENTRY: RuleEntry = RuleEntry {
    rule_idx: 0,
    tag_mask: 0,
    action: 0,
    mode: 0,
    opener_set: 0,
    hooks: 0,
};

fn wire_id(i: usize) -> u32 {
    u32::try_from(i).expect("fewer than 2^32 classes and rules")
}

/// `[launch_guard]`, resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledLaunch {
    pub cfg: LaunchCfg,
    /// `LAUNCH_PARENTS`: each allowed parent executable with the
    /// `parent_allow` entry that named it, sorted by (dev, ino).
    pub parents: Vec<(PathBuf, InodeKey)>,
    /// `LAUNCH_UNITS`: the `parent_allow` units, once each in file order;
    /// a unit's map value is its index here.
    pub units: Vec<String>,
    /// `parent_allow` entries that resolve to no executable, in file order.
    pub unresolved: Vec<String>,
}

/// trueroot's own files, for [`compile_with`]: `dirs` are guarded as trees,
/// `files` one by one (by name where a file does not exist yet).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfPaths {
    pub dirs: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    /// trueroot's own executable, which every untagged rule excepts
    /// (issue #83): the daemon reads the files it guards.
    pub exe: Option<PathBuf>,
}

/// Which rows stay when a map cannot hold them all, first to last.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// The self class.
    Daemon,
    /// Only root can add it, outside every home: the operator's doing.
    Root,
    /// A path the policy spells out.
    Literal,
    /// Found by a wildcard.
    Found,
    /// A file the class excludes; without its row it is a member.
    Excluded,
}

/// One row of a kernel map: the class it is for, and the path that led to it.
struct Row<V> {
    cid: u32,
    value: V,
    rank: Rank,
    path: PathBuf,
}

/// The entries of one kernel map while classes claim them. A key holds one
/// class, so a key two classes claim goes to neither.
struct Claims<K, V> {
    owner: BTreeMap<K, Row<V>>,
    /// Keys two or more classes reached, with those classes.
    shared: BTreeMap<K, (Vec<u32>, PathBuf)>,
    /// The self class, whose keys no other class can take or share.
    fixed: Option<u32>,
}

/// A key a second class reached: the first class and both paths.
struct Shared {
    first: u32,
    first_path: PathBuf,
    second_path: PathBuf,
}

impl<K: Ord + Copy, V: Ord + Copy> Claims<K, V> {
    fn new(fixed: Option<u32>) -> Self {
        Self {
            owner: BTreeMap::new(),
            shared: BTreeMap::new(),
            fixed,
        }
    }

    /// Give `key` to class `cid`. The same class reaching a key again keeps
    /// the larger `value` and the better `rank`. Returns the collision to
    /// report, once per class.
    fn claim(&mut self, key: K, cid: u32, value: V, rank: Rank, path: PathBuf) -> Option<Shared> {
        if let Some((seen, first_path)) = self.shared.get_mut(&key) {
            if seen.contains(&cid) {
                return None;
            }
            seen.push(cid);
            return Some(Shared {
                first: seen[0],
                first_path: first_path.clone(),
                second_path: path,
            });
        }
        match self.owner.entry(key) {
            Entry::Vacant(v) => {
                v.insert(Row {
                    cid,
                    value,
                    rank,
                    path,
                });
                None
            }
            Entry::Occupied(mut o) if o.get().cid == cid => {
                let row = o.get_mut();
                row.value = row.value.max(value);
                row.rank = row.rank.min(rank);
                None
            }
            Entry::Occupied(o) if Some(o.get().cid) == self.fixed => None,
            Entry::Occupied(o) => {
                let Row {
                    cid: first,
                    path: first_path,
                    ..
                } = o.remove();
                self.shared
                    .insert(key, (vec![first, cid], first_path.clone()));
                Some(Shared {
                    first,
                    first_path,
                    second_path: path,
                })
            }
        }
    }
}

/// Whether an entry names one path, not whatever a glob finds.
fn is_literal(entry: &str) -> bool {
    !entry.contains(['*', '?', '[', ']'])
}

/// Whether `path` is the operator's doing: outside every home, where only
/// root decides what it is.
fn is_roots(r: &dyn Resolver, path: &Path) -> bool {
    r.home_of(path).is_none() && r.root_only(path)
}

/// Cuts `rows` to what `map` holds. What others than root can add gives way
/// by [`Rank`], and within a rank the homes take turns, each in path order,
/// so that one home cannot use up the rows of the others. The result depends
/// on the paths only. `taken` rows of the map are the policy's already; with
/// more of them and of [`Rank::Root`] than fit, it is an error.
fn fit<K: Ord + Copy, V>(
    rows: &mut BTreeMap<K, Row<V>>,
    (map, max): (&'static str, usize),
    taken: usize,
    r: &dyn Resolver,
    class_ids: &[String],
    warnings: &mut Vec<Warning>,
) -> Result<(), PolicyError> {
    let room = max - SELF_ROWS;
    if taken + rows.len() <= room {
        return Ok(());
    }
    let roots = taken + rows.values().filter(|row| row.rank == Rank::Root).count();
    if roots > room {
        return Err(PolicyError::Check(vec![CheckError::TooManyRows {
            map,
            count: roots,
            max: room,
        }]));
    }
    if taken + rows.len() <= max {
        return Ok(());
    }
    let mut order: Vec<_> = rows
        .iter()
        .map(|(key, row)| (row.rank, r.home_of(&row.path), row.path.as_path(), *key))
        .collect();
    order.sort_unstable();
    let mut turn = 0;
    let mut turns = Vec::with_capacity(order.len());
    for (i, &(rank, home, _, key)) in order.iter().enumerate() {
        let same = i > 0 && (order[i - 1].0, order[i - 1].1) == (rank, home);
        turn = if same { turn + 1 } else { 0 };
        turns.push((rank, turn, home, key));
    }
    turns.sort_unstable();
    let out: Vec<K> = turns[max - taken..].iter().map(|t| t.3).collect();
    let mut count: BTreeMap<(u32, bool), usize> = BTreeMap::new();
    for row in out.iter().filter_map(|key| rows.remove(key)) {
        *count
            .entry((row.cid, row.rank == Rank::Excluded))
            .or_default() += 1;
    }
    warnings.extend(
        count
            .into_iter()
            .map(|((cid, excluded), count)| Warning::LeftOut {
                class: class_ids[(cid - 1) as usize].clone(),
                map,
                count,
                max,
                excluded,
            }),
    );
    Ok(())
}

fn name_key(dir: InodeKey, name: &str) -> NameKey {
    let mut key = NameKey { dir, name: [0; 32] };
    key.name[..name.len()].copy_from_slice(name.as_bytes());
    key
}

/// The `hook_bit` mask of a checked hook set.
fn hook_mask(hooks: &[Hook]) -> u32 {
    Hook::ALL
        .iter()
        .enumerate()
        .filter(|(_, h)| hooks.contains(h))
        .fold(0, |m, (i, _)| m | 1 << i)
}

/// [`compile_with`] with nothing of trueroot's own to protect: the result
/// has no [`SELF_CLASS`].
pub fn compile(p: &Policy, r: &dyn Resolver) -> Result<CompiledPolicy, PolicyError> {
    compile_with(p, r, &SelfPaths::default())
}

/// Resolve and lower `p`, adding [`SELF_CLASS`] over `s` when `s` names
/// anything.
///
/// The self class is a tree over each of `s.dirs` plus each of `s.files`, on
/// the `write` and `namespace` hooks, with one enforce deny rule
/// ([`SELF_RULE`]) for every tag but `PKG_MANAGER`. A file or directory of
/// `s` that a class in the file also names stays in the self class, with no
/// warning.
///
/// Version 2 classes:
/// - a `dir/` or `dir/**` entry gives `dir_class` entries, not one entry per
///   file, so a file created later is covered. The same directory named
///   twice in one class keeps the deeper entry;
/// - a file entry whose last component is a plain name gives a `named` entry
///   in each directory its parent pattern matches where the file does not
///   exist. More than `MAX_NAMED_CHILDREN` such names in one class, or one
///   longer than the kernel key holds, is an error where only root could
///   create the file; elsewhere the names are not counted, and the long one
///   is a [`Warning::NameNotGuarded`];
/// - `exclude` cannot be evaluated by the kernel's walk, so each existing
///   regular file under a class's directories (to the entry's depth) that
///   `exclude` matches gets an `obj_class` entry of `CLASS_EXCLUDED`, unless
///   a class owns that file. A file created later is not excluded until the
///   next compile.
///
/// A version 1 policy compiles to what it did before version 2 existed: no
/// `dir_class`, no `named`, hook mask 0.
///
/// `check` runs first and its errors fail the compile, so an invalid policy
/// (including one with too many rules per class) can never reach the maps.
/// `parent_allow` exe entries that resolve to more than
/// `LAUNCH_PARENTS_MAX` executables are an error here, for the same reason.
/// An inode that two classes resolve to is dropped from both and reported as
/// [`Warning::ObjectInTwoClasses`]: `OBJ_CLASS` holds one class per inode, and
/// picking one would let a hard link downgrade a file's protection, but
/// failing the whole policy would let any user void it by linking one file
/// into two classes' paths. The same inode reached twice within one class
/// (hard links, overlapping globs) is kept once. Directories and names are
/// treated the same way, each against its own kind.
///
/// `OBJ_CLASS`, `DIR_CLASS` and `NAMED` rows that do not fit are left out and
/// counted in a [`Warning::LeftOut`] (see [`fit`]), for the same reason: how
/// many there are is not up to root alone. Only a policy whose rows are all
/// root's doing and still do not fit is an error
/// ([`CheckError::TooManyRows`]), as are too many `RULES` or `OPENERS` rows,
/// which nothing on the host adds to.
pub fn compile_with(
    p: &Policy,
    r: &dyn Resolver,
    s: &SelfPaths,
) -> Result<CompiledPolicy, PolicyError> {
    let mut warnings = check(p).map_err(PolicyError::Check)?;
    let mut errs = Vec::new();
    let v2 = p.version >= 2;

    let mut classes: Vec<_> = p.object_class.iter().collect();
    classes.sort_by(|a, b| a.id.cmp(&b.id));
    let mut class_ids: Vec<String> = classes.iter().map(|c| c.id.clone()).collect();
    let class_index: BTreeMap<&str, u32> = classes
        .iter()
        .enumerate()
        .map(|(i, c)| (c.id.as_str(), wire_id(i + 1)))
        .collect();
    let mut class_hooks: Vec<(u32, u32)> = classes
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mask = if v2 { hook_mask(&c.hook_set()) } else { 0 };
            (wire_id(i + 1), mask)
        })
        .collect();

    let self_cid = (!s.dirs.is_empty() || !s.files.is_empty()).then(|| wire_id(classes.len() + 1));
    let mut objs: Claims<InodeKey, ()> = Claims::new(self_cid);
    let mut dirs: Claims<InodeKey, u32> = Claims::new(self_cid);
    let mut names: Claims<NameKey, ()> = Claims::new(self_cid);

    // The self class claims first, so that nothing else can.
    if let Some(cid) = self_cid {
        let globs: Vec<String> = s
            .dirs
            .iter()
            .map(|d| {
                let d = d.to_string_lossy();
                format!("{}/", Pattern::escape(d.trim_end_matches('/')))
            })
            .collect();
        for (path, key) in r.dirs(&globs).0 {
            dirs.claim(key, cid, TREE_DEPTH, Rank::Daemon, path);
        }
        for file in &s.files {
            let found = r.paths(&[Pattern::escape(&file.to_string_lossy())], &[]);
            if found.objects.is_empty()
                && let (Some(dir), Some(name)) = (r.parent_of(file), file.file_name())
            {
                let name = name.to_string_lossy();
                if name.len() > NAME_MAX {
                    errs.push(CheckError::NameTooLong {
                        class: SELF_CLASS.into(),
                        name: name.into_owned(),
                        max: NAME_MAX,
                    });
                } else {
                    names.claim(name_key(dir, &name), cid, (), Rank::Daemon, file.clone());
                }
            }
            for (path, key) in found.objects {
                objs.claim(key, cid, (), Rank::Daemon, path);
            }
        }
    }

    let two_classes = |key: InodeKey, c: Shared, class_ids: &[String], second: &str| {
        Warning::ObjectInTwoClasses {
            key,
            first: class_ids[(c.first - 1) as usize].clone(),
            first_path: c.first_path,
            second: second.to_string(),
            second_path: c.second_path,
        }
    };
    // Files an `exclude` takes out of a directory class, with that class.
    let mut non_members: BTreeMap<InodeKey, (u32, PathBuf)> = BTreeMap::new();
    // What `r` only counted: the class, the map, whether it is excluded
    // files, and how many.
    let mut not_held: Vec<(&str, (&'static str, usize), bool, usize)> = Vec::new();
    for (i, class) in classes.iter().enumerate() {
        let cid = wire_id(i + 1);
        // `@web/` entries, once per `[web] roots` entry.
        let web = |v: &[String]| -> Vec<String> {
            v.iter()
                .flat_map(|e| expand_web(e, p.web_roots()))
                .collect()
        };
        let (paths, exclude) = (web(&class.paths), web(&class.exclude));
        // Version 1: every entry is a file glob.
        let mut files = Vec::new();
        // Directory globs ending in `/`, with their depth.
        let mut dir_globs: Vec<(String, u32)> = Vec::new();
        for entry in &paths {
            match path_kind(p.version, entry) {
                PathKind::File => files.push(entry.clone()),
                PathKind::Dir => dir_globs.push((entry.clone(), 1)),
                PathKind::Tree => {
                    let dir = entry.strip_suffix("**").unwrap_or(entry);
                    dir_globs.push((dir.to_string(), TREE_DEPTH));
                }
            }
        }

        let found = r.paths(&files, &exclude);
        // The files an entry without a wildcard names: `~/` entries once per
        // home, as `r` returns them.
        let literal: BTreeSet<&str> = files
            .iter()
            .map(String::as_str)
            .filter(|e| is_literal(e))
            .collect();
        let rank = |path: &Path| {
            let named = |p: &str| literal.contains(p);
            let in_home = r
                .home_of(path)
                .and_then(|h| path.strip_prefix(h).ok())
                .is_some_and(|rest| named(&format!("~/{}", rest.to_string_lossy())));
            if is_roots(r, path) {
                Rank::Root
            } else if in_home || named(&path.to_string_lossy()) {
                Rank::Literal
            } else {
                Rank::Found
            }
        };
        let mut empty = found.objects.is_empty() && class.names.is_empty();
        let empty_at = warnings.len();
        warnings.extend(found.escaped.into_iter().map(|(path, count)| {
            Warning::SymlinkEscapesHome {
                class: class.id.clone(),
                path,
                count,
            }
        }));
        not_held.push((&class.id, OBJ_CLASS, false, found.more));
        for (path, key) in found.objects {
            if let Some(c) = objs.claim(key, cid, (), rank(&path), path) {
                warnings.push(two_classes(key, c, &class_ids, &class.id));
            }
        }

        let glob_rank = |glob: &str, roots: bool| {
            if roots {
                Rank::Root
            } else if is_literal(glob) {
                Rank::Literal
            } else {
                Rank::Found
            }
        };
        for (glob, depth) in &dir_globs {
            let (found, more) = r.dirs(std::slice::from_ref(glob));
            not_held.push((&class.id, DIR_CLASS, false, more));
            for (path, key) in found {
                empty = false;
                let rank = glob_rank(glob, is_roots(r, &path));
                if let Some(c) = dirs.claim(key, cid, *depth, rank, path) {
                    warnings.push(two_classes(key, c, &class_ids, &class.id));
                }
            }
        }

        if v2 {
            // Names of files that do not exist, in any directory.
            let (mut absent, mut too_long) = (BTreeSet::new(), BTreeSet::new());
            for entry in &files {
                let Some((parent, name)) = entry.rsplit_once('/') else {
                    continue;
                };
                if name.is_empty() || !is_literal(name) {
                    continue;
                }
                let (found, more) = r.dirs_without(&format!("{parent}/"), name);
                if name.len() <= NAME_MAX {
                    not_held.push((&class.id, NAMED, false, more));
                }
                for (dir, key) in found {
                    let path = dir.join(name);
                    let roots = is_roots(r, &path);
                    if roots && absent.insert(name) && name.len() > NAME_MAX {
                        errs.push(CheckError::NameTooLong {
                            class: class.id.clone(),
                            name: name.to_string(),
                            max: NAME_MAX,
                        });
                    }
                    if name.len() > NAME_MAX {
                        if !roots && too_long.insert(name) {
                            warnings.push(Warning::NameNotGuarded {
                                class: class.id.clone(),
                                name: name.to_string(),
                                max: NAME_MAX,
                            });
                        }
                        continue;
                    }
                    empty = false;
                    let rank = glob_rank(parent, roots);
                    if let Some(c) = names.claim(name_key(key, name), cid, (), rank, path) {
                        warnings.push(two_classes(key, c, &class_ids, &class.id));
                    }
                }
            }
            if absent.len() > MAX_NAMED_CHILDREN {
                errs.push(CheckError::TooManyNamedChildren {
                    class: class.id.clone(),
                    count: absent.len(),
                    max: MAX_NAMED_CHILDREN,
                });
            }

            if !exclude.is_empty() && !dir_globs.is_empty() {
                let (files, more) = r.excluded_files(&dir_globs, &exclude, OBJ_CLASS_MAX);
                for (path, key) in files {
                    non_members.entry(key).or_insert((cid, path));
                }
                not_held.push((&class.id, OBJ_CLASS, true, more));
            }
        }

        if empty {
            warnings.insert(
                empty_at,
                Warning::EmptyClass {
                    class: class.id.clone(),
                },
            );
        }
    }
    if !errs.is_empty() {
        return Err(PolicyError::Check(errs));
    }

    // The class the kernel's directory walk gives `path`: the nearest of
    // its `DIR_WALK_DEPTH` parent directories with an entry whose depth
    // reaches it. The kernel follows `d_parent`, so the walk goes up the
    // resolved path: up a lexical one, a symlinked directory would lead
    // back to where the link sits, not where its target does.
    let walk = |path: &Path| -> Option<u32> {
        let path = r.canonical(path);
        let mut at = path.as_path();
        for level in 1..=DIR_WALK_DEPTH {
            let key = r.parent_of(at)?;
            if let Some(row) = dirs.owner.get(&key)
                && row.value >= level
            {
                return Some(row.cid);
            }
            at = at.parent()?;
        }
        None
    };
    // An exclude takes a file out of its own class only: one whose walk
    // reaches another class's directory first (the self class's state
    // directory under a user's `/var/lib/**`) stays in that class.
    // `CLASS_EXCLUDED` would end the kernel's lookup before the walk.
    let mut members: BTreeMap<InodeKey, Row<()>> = non_members
        .into_iter()
        .filter(|(_, (cid, path))| walk(path).is_none_or(|c| c == *cid))
        .map(|(key, (cid, path))| {
            let row = Row {
                cid,
                value: (),
                rank: Rank::Excluded,
                path,
            };
            (key, row)
        })
        .collect();
    // A file a class owns is in that class, whatever another one excludes.
    members.extend(objs.owner);

    // Issue #83 (B2): each untagged rule's decoys, by rule id. A decoy must
    // be a regular file its rule's own class covers (an `OBJ_CLASS` entry
    // of that class, or a directory of it the walk reaches), so that
    // `policy check` and coverage describe it, and the kernel map holds one
    // rule per inode. A decoy is a warning if it does not exist or either
    // does not hold: the rest of the host decides that too, and a decoy
    // only audits, so it never refuses the policy.
    let mut untagged: BTreeMap<InodeKey, (&str, PathBuf)> = BTreeMap::new();
    let mut by_id: Vec<_> = p
        .rule
        .iter()
        .filter(|r| !r.untagged_paths.is_empty())
        .collect();
    by_id.sort_by(|a, b| a.id.cmp(&b.id));
    for rule in by_id {
        let cid = class_index[rule.object_class.as_str()];
        for path in &rule.untagged_paths {
            let found = r.paths(&[Pattern::escape(path)], &[]).objects;
            if found.is_empty() {
                warnings.push(Warning::UntaggedPathMissing {
                    rule: rule.id.clone(),
                    path: path.clone(),
                });
            }
            for (at, key) in found {
                let covered = match members.get(&key) {
                    Some(row) => row.cid == cid && row.rank != Rank::Excluded,
                    None => walk(&at) == Some(cid),
                };
                let skipped = |what| Warning::UntaggedPathSkipped {
                    rule: rule.id.clone(),
                    path: path.clone(),
                    what,
                };
                if !covered {
                    warnings.push(skipped("not a file its object_class covers"));
                    continue;
                }
                match untagged.entry(key) {
                    Entry::Vacant(v) => {
                        v.insert((rule.id.as_str(), at));
                    }
                    Entry::Occupied(o) if o.get().0 != rule.id => {
                        warnings.push(skipped("a file another rule names"));
                    }
                    Entry::Occupied(_) => {}
                }
            }
        }
    }
    // The suffix rows, added below, share `NAMED`.
    let suffix_rows: usize = p
        .object_class
        .iter()
        .map(|c| c.suffixes.iter().collect::<BTreeSet<_>>())
        .collect::<BTreeSet<_>>()
        .iter()
        .map(BTreeSet::len)
        .sum();
    let mut left_out = Vec::new();
    let w = &mut left_out;
    fit(&mut members, OBJ_CLASS, 0, r, &class_ids, w)?;
    fit(&mut dirs.owner, DIR_CLASS, 0, r, &class_ids, w)?;
    fit(&mut names.owner, NAMED, suffix_rows, r, &class_ids, w)?;
    for (id, (name, max), of_excluded, more) in not_held {
        if more == 0 {
            continue;
        }
        let counted = left_out.iter_mut().find_map(|w| match w {
            Warning::LeftOut {
                class,
                map,
                count,
                excluded,
                ..
            } if (class.as_str(), *map, *excluded) == (id, name, of_excluded) => Some(count),
            _ => None,
        });
        match counted {
            Some(count) => *count += more,
            None => left_out.push(Warning::LeftOut {
                class: id.to_string(),
                map: name,
                count: more,
                max,
                excluded: of_excluded,
            }),
        }
    }
    warnings.extend(left_out);

    let mut obj_class = Vec::with_capacity(members.len());
    let mut obj_paths = Vec::with_capacity(members.len());
    for (key, row) in members {
        let excluded = row.rank == Rank::Excluded;
        obj_class.push((key, if excluded { CLASS_EXCLUDED } else { row.cid }));
        obj_paths.push((key, row.path));
    }
    let mut dir_paths: BTreeMap<InodeKey, PathBuf> = dirs
        .owner
        .iter()
        .map(|(key, row)| (*key, row.path.clone()))
        .collect();
    for (key, row) in &names.owner {
        if let Some(dir) = row.path.parent() {
            dir_paths
                .entry(key.dir)
                .or_insert_with(|| dir.to_path_buf());
        }
    }
    let dir_class = dirs
        .owner
        .into_iter()
        .map(|(key, row)| {
            let class = DirClass {
                class_id: row.cid,
                depth: row.value,
            };
            (key, class)
        })
        .collect();
    let mut named: Vec<(NameKey, u32)> = names
        .owner
        .into_iter()
        .map(|(key, row)| (key, row.cid))
        .collect();

    let launch = p.launch_guard.as_ref().map(|guard| {
        let mut parents: BTreeMap<InodeKey, PathBuf> = BTreeMap::new();
        let mut unresolved = Vec::new();
        for exe in guard.parent_allow.iter().filter_map(|a| a.exe.as_ref()) {
            let keys = r.exe(exe);
            if keys.is_empty() {
                unresolved.push(exe.clone());
                warnings.push(Warning::ParentAllowUnresolved { exe: exe.clone() });
            }
            for key in keys {
                parents.entry(key).or_insert_with(|| PathBuf::from(exe));
            }
        }
        CompiledLaunch {
            cfg: LaunchCfg {
                mode: match guard.mode {
                    Mode::Audit => MODE_AUDIT,
                    Mode::Enforce => MODE_ENFORCE,
                },
                enabled: 1,
            },
            parents: parents.into_iter().map(|(key, exe)| (exe, key)).collect(),
            units: guard
                .parent_allow
                .iter()
                .filter_map(|a| a.unit.as_ref())
                .fold(Vec::new(), |mut units, u| {
                    if !units.contains(u) {
                        units.push(u.clone());
                    }
                    units
                }),
            unresolved,
        }
    });
    if let Some(l) = &launch
        && l.parents.len() > LAUNCH_PARENTS_MAX
    {
        return Err(PolicyError::Check(vec![CheckError::TooManyParentExes {
            count: l.parents.len(),
            max: LAUNCH_PARENTS_MAX,
        }]));
    }

    let mut rules: Vec<_> = p.rule.iter().collect();
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    let mut rule_ids: Vec<String> = rules.iter().map(|r| r.id.clone()).collect();
    let mut sets: BTreeMap<u32, RuleSet> = BTreeMap::new();
    let mut openers: BTreeSet<(u32, u64, u64)> = BTreeSet::new();
    // trueroot's own, one per untagged rule, and room for them in any case.
    let mut own_openers = Vec::new();
    let untagged_rules = rules.iter().filter(|r| !r.untagged_paths.is_empty());
    let openers_max = OPENERS_MAX - untagged_rules.count();
    let (mut missing, mut missing_rules) = (Vec::<String>::new(), Vec::<String>::new());
    // An untagged rule always excepts trueroot's own executable.
    let opener_set = |i: usize, rule: &Rule| {
        let untagged = !rule.untagged_paths.is_empty() && s.exe.is_some();
        if rule.except_openers.is_empty() && !untagged {
            0
        } else {
            wire_id(i) + 1
        }
    };
    for (i, rule) in rules.iter().enumerate() {
        let rule_idx = wire_id(i);
        let untagged_rule = !rule.untagged_paths.is_empty();
        let opener_set = opener_set(i, rule);
        for name in &rule.except_openers {
            let exes = r.exe(name);
            if exes.is_empty() {
                if !missing.contains(name) {
                    missing.push(name.clone());
                }
                if missing_rules.last() != Some(&rule.id) {
                    missing_rules.push(rule.id.clone());
                }
            } else if !r.exe_keys_unique(name) {
                // The key could also name another subvolume's file.
                if rule.mode == Mode::Enforce {
                    return Err(PolicyError::OpenerKeyNotUnique {
                        rule: rule.id.clone(),
                        name: name.clone(),
                    });
                }
                warnings.push(Warning::OpenerKeyNotUnique {
                    rule: rule.id.clone(),
                    name: name.clone(),
                });
            }
            openers.extend(exes.iter().map(|k| (opener_set, k.dev, k.ino)));
        }
        if untagged_rule {
            // Owner decision 4 (issue #83): the daemon reads the files it
            // guards, so trueroot's own executable is excepted. An untagged
            // rule takes no `RULES` slot.
            if let Some(exe) = &s.exe {
                let exes = r.exe(&exe.to_string_lossy());
                own_openers.extend(exes.iter().map(|k| (opener_set, k.dev, k.ino)));
            }
            continue;
        }

        let cid = class_index[rule.object_class.as_str()];
        let set = sets.entry(cid).or_insert(RuleSet {
            n: 0,
            suffix: 0,
            rules: [EMPTY_ENTRY; MAX_RULES_PER_CLASS],
        });
        // Unreachable after `check`; kept so a slot overflow can never
        // truncate, even if `check` regresses.
        let Some(slot) = set.rules.get_mut(set.n as usize) else {
            return Err(PolicyError::Check(vec![CheckError::TooManyRules {
                class: rule.object_class.clone(),
                count: p
                    .rule
                    .iter()
                    .filter(|x| x.object_class == rule.object_class)
                    .count(),
                max: MAX_RULES_PER_CLASS,
            }]));
        };
        *slot = RuleEntry {
            rule_idx,
            tag_mask: rule.tags.iter().fold(0, |m, t| m | t.bit()),
            action: match rule.action {
                Action::Deny => ACTION_DENY,
                Action::Allow => ACTION_ALLOW,
            },
            mode: match rule.mode {
                Mode::Audit => MODE_AUDIT,
                Mode::Enforce => MODE_ENFORCE,
            },
            opener_set,
            hooks: class_hooks[(cid - 1) as usize].1,
        };
        if rule.suffix_only {
            set.suffix |= 1 << (suffix::GATE_SHIFT + set.n);
        }
        set.n += 1;
    }
    if !missing.is_empty() {
        warnings.push(Warning::OpenersNotFound {
            names: missing,
            rules: missing_rules,
        });
    }
    // One of `RULES` is the self class's.
    for (map, count, max) in [
        ("RULES", sets.len(), RULES_MAX - 1),
        ("OPENERS", openers.len(), openers_max),
    ] {
        if count > max {
            return Err(PolicyError::Check(vec![CheckError::TooManyRows {
                map,
                count,
                max,
            }]));
        }
    }
    openers.extend(own_openers);

    // Name suffixes (web-runtime slice 5): each distinct list is a set with
    // a `NAMED` row per suffix, under the set's key; a class's rule set
    // holds the set and the lengths, so the kernel looks up only the name's
    // last `L` bytes for each length `L` listed.
    let mut suffix_sets: BTreeMap<BTreeSet<&str>, u32> = BTreeMap::new();
    for class in p.object_class.iter().filter(|c| !c.suffixes.is_empty()) {
        let list: BTreeSet<&str> = class.suffixes.iter().map(String::as_str).collect();
        let next = wire_id(suffix_sets.len() + 1);
        let cid = class_index[class.id.as_str()];
        // A row's value is the first class with the list: a real class id
        // for whoever reads `NAMED`; the kernel only tests presence.
        let set_id = *suffix_sets.entry(list).or_insert_with_key(|list| {
            let dir = InodeKey {
                dev: SUFFIX_DEV,
                ino: u64::from(next),
            };
            named.extend(list.iter().map(|s| (name_key(dir, s), cid)));
            next
        });
        if suffix_sets.len() > suffix::MAX_SETS {
            return Err(PolicyError::Check(vec![CheckError::TooManySuffixSets {
                count: suffix_sets.len(),
                max: suffix::MAX_SETS,
            }]));
        }
        if let Some(set) = sets.get_mut(&cid) {
            set.suffix |= class
                .suffixes
                .iter()
                .fold(set_id << suffix::SET_SHIFT, |m, s| m | 1 << (s.len() - 1));
        }
    }
    named.sort_unstable();

    // Names guarded in any directory. `check` has refused an entry in two
    // classes and an exclusion that is not a plain name.
    let mut any_dir = Vec::new();
    for class in &p.object_class {
        let cid = class_index[class.id.as_str()];
        let mut row = |dev, dir: Option<&str>, name: &str, id| {
            let ino = dir.and_then(|d| dir_word(d.as_bytes())).unwrap_or(0);
            any_dir.push((name_key(InodeKey { dev, ino }, name), id));
        };
        for entry in class.names.iter().collect::<BTreeSet<_>>() {
            match parse_name(entry) {
                Ok(AnyDirName::File(name)) => row(ANY_DIR_DEV, None, name, cid),
                Ok(AnyDirName::In(dir, name)) => row(ANY_DIR_DEV, Some(dir), name, cid),
                Ok(AnyDirName::Children(dir, sub)) => {
                    row(ANY_DIR_CHILD_DEV, Some(dir), sub, cid);
                    row(ANY_DIR_DEV, Some(dir), sub, cid);
                }
                // Unreachable after `check`.
                Err(_) => {}
            }
        }
        if !class.names.is_empty() {
            for name in class.exclude.iter().collect::<BTreeSet<_>>() {
                row(ANY_DIR_DEV, None, name, CLASS_EXCLUDED);
            }
        }
    }
    any_dir.sort_unstable();
    any_dir.dedup();
    if any_dir.len() > ANY_DIR_MAX {
        return Err(PolicyError::Check(vec![CheckError::TooManyNameRows {
            count: any_dir.len(),
            max: ANY_DIR_MAX,
        }]));
    }

    let (mut untagged_obj, mut untagged_paths) = (Vec::new(), Vec::new());
    for (key, (id, path)) in untagged {
        let i = rules.iter().position(|r| r.id == id).unwrap_or_default();
        untagged_obj.push((
            key,
            UntaggedEntry {
                class_id: class_index[rules[i].object_class.as_str()],
                rule_idx: wire_id(i),
                opener_set: opener_set(i, rules[i]),
                _pad: 0,
            },
        ));
        untagged_paths.push((key, path));
    }

    if let Some(cid) = self_cid {
        let hooks = hook_mask(
            &ObjectClass {
                id: SELF_CLASS.into(),
                hook: None,
                hooks: vec!["write".into(), "namespace".into()],
                paths: Vec::new(),
                exclude: Vec::new(),
                suffixes: Vec::new(),
                names: Vec::new(),
            }
            .hook_set(),
        );
        let mut set = RuleSet {
            n: 1,
            suffix: 0,
            rules: [EMPTY_ENTRY; MAX_RULES_PER_CLASS],
        };
        set.rules[0] = RuleEntry {
            rule_idx: wire_id(rule_ids.len()),
            // A package manager may upgrade trueroot. The web tags are not
            // guarded yet (web-runtime slice 1 adds no deny).
            tag_mask: tags::SELF_GUARDED,
            action: ACTION_DENY,
            mode: MODE_ENFORCE,
            opener_set: 0,
            hooks,
        };
        sets.insert(cid, set);
        class_hooks.push((cid, hooks));
        class_ids.push(SELF_CLASS.into());
        rule_ids.push(SELF_RULE.into());
    }

    Ok(CompiledPolicy {
        obj_class,
        dir_class,
        named,
        any_dir,
        launch,
        class_hooks,
        rules: sets.into_iter().collect(),
        openers: openers
            .into_iter()
            .map(|(set, dev, ino)| OpenerKey {
                set,
                _pad: 0,
                exe: InodeKey { dev, ino },
            })
            .collect(),
        obj_paths,
        dir_paths: dir_paths.into_iter().collect(),
        rule_ids,
        class_ids,
        warnings,
        egress: CompiledEgress::default(),
        untagged_obj,
        untagged_paths,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn key(path: &Path) -> InodeKey {
        fsid::inode_key_for(path).unwrap()
    }

    /// Homes `a` and `b` and a directory `o` outside them, with a `t` each.
    fn homes() -> (tempfile::TempDir, FsResolver) {
        let dir = tempfile::tempdir().unwrap();
        for at in ["a", "b", "o"] {
            fs::create_dir_all(dir.path().join(at).join("t")).unwrap();
        }
        let homes = ["a", "b"].map(|h| dir.path().join(h)).to_vec();
        (dir, FsResolver::new(homes).unwrap())
    }

    /// What takes the place of a listed file before it is looked up, or of
    /// its directory, is not that file.
    #[test]
    fn a_listed_file_is_looked_up_only_where_it_was_listed() {
        let (dir, r) = homes();
        let (a, b, o) = (
            dir.path().join("a/t"),
            dir.path().join("b/t"),
            dir.path().join("o/t"),
        );
        fs::create_dir(a.join("d")).unwrap();
        for file in [
            a.join("x"),
            a.join("d/y"),
            a.join("z"),
            b.join("y"),
            o.join("x"),
        ] {
            fs::write(file, "").unwrap();
        }
        let mut listed = Vec::new();
        r.each_child(&[("~/t/".into(), 2)], |path, at, _| {
            if path.starts_with(&a) {
                listed.push(at.to_path_buf());
            }
        });
        listed.sort();
        assert_eq!(listed.len(), 3, "{listed:?}");
        fs::remove_file(a.join("x")).unwrap();
        symlink(o.join("x"), a.join("x")).unwrap();
        fs::rename(a.join("d"), a.join("e")).unwrap();
        symlink(&b, a.join("d")).unwrap();
        let found: Vec<_> = listed.iter().map(|at| r.listed_key(at)).collect();
        assert_eq!(found, [None, None, Some(key(&a.join("z")))]);
    }

    /// A file that appears, or takes the place of another, between the two
    /// searches is not excluded unless `exclude` matches its name.
    #[test]
    fn only_a_name_that_exclude_matches_is_excluded() {
        let (dir, r) = homes();
        let t = dir.path().join("a/t");
        for name in ["x.pub", "y.pub", "old"] {
            fs::write(t.join(name), "").unwrap();
        }
        let globs = [("~/t/".into(), 1)];
        let exclude = ["*.pub".to_string()];
        let excluded = r.excluder(&exclude);
        let mut held = r.excluded_names(&globs, &excluded, 10);
        fs::write(t.join("new"), "").unwrap();
        fs::write(t.join("other"), "").unwrap();
        fs::rename(t.join("other"), t.join("old")).unwrap();
        fs::rename(t.join("y.pub"), t.join("y")).unwrap();
        r.drop_other_names(&globs, &excluded, &mut held);
        let got: Vec<_> = held.into_objects().collect();
        assert_eq!(got, [(t.join("x.pub"), key(&t.join("x.pub")))]);
    }
}
