//! Resolve a policy against the filesystem and lower it to map entries.

use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, FileType};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use glob::{MatchOptions, Pattern};
use serde::{Deserialize, Serialize};
use trueroot_common::fsid::{self, Handle, Mounts};
use trueroot_common::{
    ANY_DIR_CHILD_DEV, ANY_DIR_DEV, ANY_DIR_MAX, CLASS_EXCLUDED, CLASS_UNPLACED, DIR_CLASS_MAX,
    DIR_WALK_DEPTH, DirClass, InodeKey, LAUNCH_PARENTS_MAX, LaunchCfg, MAX_RULES_PER_CLASS,
    NAMED_MAX, NameKey, OBJ_CLASS_MAX, OPENERS_MAX, OpenerKey, RULES_MAX, RuleEntry, RuleSet,
    SUFFIX_DEV, UntaggedEntry, dir_word, hook_bit, suffix, tags,
};
use trueroot_events::Mode;

use crate::calls::{Calls, Limits, Spot};
use crate::check::{CheckError, NOT_COVERED, OF_ANOTHER_RULE, Warning, check};
use crate::egress::CompiledEgress;
use crate::eval::{ACTION_ALLOW, ACTION_DENY, MODE_AUDIT, MODE_ENFORCE};
use crate::model::{
    Action, AnyDirName, Hook, MAX_NAMED_CHILDREN, ObjectClass, PathKind, Policy, PolicyError, Rule,
    TREE_DEPTH, expand_web, parse_name, path_kind,
};
use crate::wire;

/// The built-in class over trueroot's own files; no policy file may define it.
pub const SELF_CLASS: &str = "trueroot.self";
/// The one rule on [`SELF_CLASS`].
pub const SELF_RULE: &str = "self.protect";
/// The built-in class [`CLASS_UNPLACED`]: a file reached by handle, whose
/// name and directory the kernel does not know.
pub const UNPLACED_CLASS: &str = "trueroot.unplaced";
/// The one rule on [`UNPLACED_CLASS`].
pub const UNPLACED_RULE: &str = "unplaced.file";

/// The bytes of a name a [`NameKey`] holds (one is the terminator).
const NAME_MAX: usize = 31;

/// Rows of each map kept for [`SELF_CLASS`], so that `policy check`, which
/// compiles without it, refuses what the daemon would.
const SELF_ROWS: usize = 16;

/// Rows of `RULES` kept for the same reason: those of [`SELF_CLASS`] and
/// [`UNPLACED_CLASS`].
const BUILT_IN_RULE_SETS: usize = 2;

/// The maps whose rows files on the host add to, and how many they hold.
const OBJ_CLASS: (&str, usize) = ("OBJ_CLASS", OBJ_CLASS_MAX);
const DIR_CLASS: (&str, usize) = ("DIR_CLASS", DIR_CLASS_MAX);
const NAMED: (&str, usize) = ("NAMED", NAMED_MAX);

/// How many rows those maps hold, in that order.
type Bounds = [(&'static str, usize); 3];

/// Who decides what a path leads to, the least to be trusted first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Route {
    /// Others than root, through a symlink they can replace: any file or
    /// directory of the host, root's too.
    Link,
    /// Others than root can change a directory on it, but no link of theirs
    /// is on it, so it leads to nothing outside that directory.
    InPlace,
    /// Only root.
    Root,
}

/// What a path led to. All of it is from one walk of the path: who can write
/// a directory on it can change it at any moment, and a key from before with
/// a route from after would be of two different files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub path: PathBuf,
    pub key: InodeKey,
    pub route: Route,
    /// The directories above it on the path, nearest first, up to the root of
    /// the filesystem or as many as the kernel's walk takes. Above the root of
    /// a bind mount the kernel goes on in the mount's source instead.
    pub dirs: Vec<InodeKey>,
    /// For a [`Route::Link`], what is known of the link.
    pub link: Option<LinkInfo>,
}

/// The links that make a path a [`Route::Link`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    /// The directories the first of them is in, nearest first.
    pub dirs: Vec<InodeKey>,
    /// All of them are by the owner of what the path leads to.
    pub own: bool,
    /// The user whose links they all are, if they are one user's.
    pub by: Option<u32>,
    /// Only root can change what is at the place the path leads to.
    pub to_roots: bool,
}

impl Found {
    /// `key` at a path that only root decides, in no known directory. For
    /// resolvers without a filesystem.
    pub fn new(path: impl Into<PathBuf>, key: InodeKey) -> Self {
        Self {
            path: path.into(),
            key,
            route: Route::Root,
            dirs: Vec::new(),
            link: None,
        }
    }
}

/// How good a claim a path gives its class to what it leads to; the larger the
/// better. More than one path can lead to an object, and users can add to
/// them, so each path has its grade before any is dropped, and the best one
/// decides for the object. Then another path can only improve a claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Grade {
    route: Route,
    /// It does not give way to a directory of another class.
    stays: bool,
    /// No link is on it, or only links by the owner of what it leads to. Not
    /// so a link of root's to a place that only root can change.
    own: bool,
}

impl Grade {
    fn new(found: &Found, stays: bool) -> Self {
        let own = |link: &LinkInfo| link.own && !(link.to_roots && link.by == Some(0));
        Self {
            route: found.route,
            stays,
            own: found.link.as_ref().is_none_or(own),
        }
    }

    /// How far to trust the depth of a directory entry. A user's own link to
    /// their own directory says as much as the directory's own path; the link
    /// of someone else does not make an entry deeper.
    fn of_depth(self) -> (Route, bool) {
        match self.route {
            Route::Link if self.stays && self.own => (Route::InPlace, true),
            route => (route, self.stays),
        }
    }
}

/// What a search returns of the paths that others than root can add to.
pub struct Hold<'a> {
    /// How many objects for each home; the rest is counted.
    pub max: usize,
    /// Of the paths to one object the best is returned.
    pub grade: &'a dyn Fn(&Found) -> Grade,
}

impl Hold<'_> {
    /// The first `max`, with no regard to other classes.
    pub fn first(max: usize) -> Self {
        Self {
            max,
            grade: &|found| Grade::new(found, true),
        }
    }
}

/// Turns patterns and executable names into inode keys.
pub trait Resolver {
    /// Every object `globs` match, minus those `exclude` matches.
    fn paths(&self, globs: &[String], exclude: &[String], hold: &Hold) -> Matches;
    /// The directories `globs` match. `compile` passes globs that end in `/`.
    /// Defaults to none, for resolvers that predate version 2.
    fn dirs(&self, _globs: &[String], _hold: &Hold) -> Matches {
        Matches::default()
    }
    /// As `dirs`, those `glob` matches that hold no file `name`, and how many
    /// more there are.
    fn dirs_without(&self, glob: &str, name: &str, hold: &Hold) -> (Vec<Found>, usize) {
        let Matches {
            mut objects, more, ..
        } = self.dirs(&[glob.to_string()], hold);
        objects.retain(|dir| {
            let file = Pattern::escape(&dir.path.join(name).to_string_lossy());
            self.paths(&[file], &[], &Hold::first(1)).objects.is_empty()
        });
        (objects, more)
    }
    /// The key of the directory holding `path`, whether or not `path` exists.
    fn parent_of(&self, _path: &Path) -> Option<InodeKey> {
        None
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
    /// each to its depth: for each home the first `max`, and how many more
    /// there are. Only files that a name `exclude` matches, never the
    /// difference of two searches: that has what appeared between them.
    /// Defaults to none.
    fn excluded_files(
        &self,
        _globs: &[(String, u32)],
        _exclude: &[String],
        _max: usize,
    ) -> (Vec<Found>, usize) {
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
    /// The directories where a search had no answer in time, since this was last
    /// called. Then the search returned what is known of them from before
    /// ([`Known`]), an exclusion or exception there does not count, and a file
    /// there is absent, so that [`compile`] guards its name. Defaults to none.
    fn unread(&self) -> BTreeSet<PathBuf> {
        BTreeSet::new()
    }
}

/// What one class's patterns resolve to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Matches {
    /// Regular files, or directories.
    pub objects: Vec<Found>,
    /// `~/` matches dropped because they resolve outside their home: for
    /// each home the first path and how many there are. [`compile`] reports
    /// each as [`Warning::SymlinkEscapesHome`].
    pub escaped: Vec<(PathBuf, usize)>,
    /// How many there are besides `objects`.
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
///   [`FsResolver::unreadable`] names them.
/// - What wildcards find where others than root can add to it is held only
///   up to the rows of the map it is for, for each home; the rest is counted.
/// - Every key is the kernel's `(i_sb->s_dev, ino)` from
///   [`trueroot_common::fsid`], the same code the catalogue uses. The mount
///   table is read once, at construction, so build one `FsResolver` per
///   compile: a table read before a mount appeared cannot key files on it.
/// - A directory may not answer. It waits for that without a
///   limit, unless it is made with [`FsResolver::system_within`].
pub struct FsResolver {
    pub homes: Vec<PathBuf>,
    mounts: Arc<Mounts>,
    calls: Calls,
    known: Known,
    /// For each name that [`Resolver::exe`] was asked for, whether its keys are
    /// unique.
    unique: RefCell<BTreeMap<String, bool>>,
    /// Whose the files are: a test cannot make those of a second user.
    #[cfg(test)]
    owners: Option<random::Owners>,
}

/// What an earlier compile on this boot keyed, by path. It stands in for what
/// does not answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Known {
    pub homes: Vec<PathBuf>,
    pub files: BTreeMap<PathBuf, InodeKey>,
    pub dirs: BTreeMap<PathBuf, InodeKey>,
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
        Self {
            homes,
            mounts: Arc::new(mounts),
            calls: Calls::default(),
            known: Known::default(),
            unique: RefCell::default(),
            #[cfg(test)]
            owners: None,
        }
    }

    /// Homes per [`homes_from_passwd`].
    pub fn from_passwd(passwd: &str) -> io::Result<Self> {
        Self::new(homes_from_passwd(passwd))
    }

    /// `from_passwd` on `/etc/passwd`.
    pub fn system() -> io::Result<Self> {
        Self::from_passwd(&fsid::read_lossy("/etc/passwd")?)
    }

    /// [`Self::system`] that waits for nobody longer than `limits`, and goes by
    /// `known` where there is no answer ([`Resolver::unread`]). Only for a
    /// process that can be left behind: the threads of the calls that did not
    /// return keep it from ending.
    pub fn system_within(limits: Limits, known: Known) -> io::Result<Self> {
        let calls = Calls::within(limits);
        let read = calls.make(None, |spot| {
            spot.at(Path::new("/etc"));
            fsid::read_lossy("/etc/passwd")
        });
        let homes = match read {
            Some(passwd) => homes_from_passwd(&passwd?),
            None if known.homes.is_empty() => homes_from_passwd(""),
            None => known.homes.clone(),
        };
        let mounts = calls.make(None, |spot| {
            spot.at(Path::new("/proc/self"));
            Mounts::read()
        });
        let mounts = mounts.ok_or(io::ErrorKind::TimedOut)??;
        Ok(Self {
            calls,
            known,
            ..Self::with_mounts(homes, mounts)
        })
    }

    /// How many calls have still not returned.
    pub fn waiting(&self) -> usize {
        self.calls.waiting()
    }

    /// What `f` returns, which looks something up at the path it gets. Nothing
    /// if that takes longer than this resolver waits.
    pub fn look<T: Send + 'static>(
        &self,
        path: &Path,
        f: impl FnOnce(&Path) -> T + Send + 'static,
    ) -> Option<T> {
        let at = path.to_owned();
        self.calls.make(self.home_of(path), move |spot| {
            spot.at(at.parent().unwrap_or(&at));
            f(&at)
        })
    }

    /// The key of what `path` leads to, if it does and answers.
    pub fn key_of(&self, path: &Path) -> Option<InodeKey> {
        let mounts = self.mounts.clone();
        self.look(path, move |path| mounts.inode_key_for(path).ok())?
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

    /// The directories that `globs` search for names and that cannot be
    /// read, so what they would match there is not known. What is below a
    /// directory that an entry ends in (`dir/`, `dir/**`) needs no search.
    pub fn unreadable(&self, globs: &[String]) -> BTreeSet<PathBuf> {
        let mut out = BTreeSet::new();
        for glob in globs {
            for (pattern, _) in self.expand(glob.strip_suffix("**").unwrap_or(glob)) {
                // Of what is listed in a directory that lets no one in.
                let mut above = BTreeSet::new();
                let mut found = |path: PathBuf| {
                    if let Some(dir) = path.parent().filter(|_| self.closed(&path)) {
                        above.insert(dir.to_path_buf());
                    }
                };
                self.each_match(None, &pattern, &mut found, &mut |dir| {
                    out.insert(dir.to_path_buf());
                });
                out.append(&mut above);
            }
        }
        out
    }

    /// What `path` leads to ([`see`]), if anything; nothing at all if there is no
    /// answer.
    fn look_up(&self, path: &Path) -> Option<Option<Seen>> {
        let (at, mounts) = (path.to_owned(), self.mounts.clone());
        let home = self.home_of(path);
        let seen = self.calls.make(home, move |spot| see(&mounts, &at, spot))?;
        #[cfg(test)]
        if let Some(owners) = &self.owners {
            return Some(seen.map(|seen| Seen {
                found: owners.see(seen.found),
                ..seen
            }));
        }
        Some(seen)
    }

    /// What `path` led to, `key`, when it last answered. If not only root can
    /// change a directory above it, it counts as a link of someone else's, as in
    /// [`see`].
    fn known_at(&self, path: &Path, key: InodeKey) -> Found {
        let found = Found::new(path, key);
        if self.look(path, roots_above) == Some(true) {
            return found;
        }
        Found {
            route: Route::Link,
            link: Some(LinkInfo {
                dirs: Vec::new(),
                own: false,
                by: None,
                to_roots: false,
            }),
            ..found
        }
    }

    /// `home` without links; `home` itself when it leads nowhere. If even that
    /// has no answer, nothing is looked up there.
    fn real_home(&self, home: &Path) -> PathBuf {
        let real = self.look(home, |home| fs::canonicalize(home).ok());
        if real.is_none() {
            self.calls.give_up(home);
        }
        real.flatten().unwrap_or_else(|| home.to_path_buf())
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

    /// What `globs` match, of the paths that `keep` takes and that lead to a
    /// regular file, or with `dirs` to a directory. A `~/` match is kept only if
    /// it stays inside its home (links are followed, and the user, or an agent
    /// running as them, controls the home); others go to `Matches::escaped`.
    /// Absolute patterns are root's choice and follow links freely.
    ///
    /// What entries without a wildcard name and what is root's is all
    /// returned. Of the rest it is what `hold` says (see [`Held`]). What does not
    /// answer is as it was ([`Known`]).
    fn search(
        &self,
        globs: &[String],
        hold: &Hold,
        keep: &dyn Fn(&Path) -> bool,
        dirs: bool,
    ) -> Matches {
        let known = if dirs {
            &self.known.dirs
        } else {
            &self.known.files
        };
        let mut out = Matches::default();
        let mut seen = BTreeSet::new();
        let mut held = Held::new(hold.max);
        let mut escaped: BTreeMap<&Path, (PathBuf, usize)> = BTreeMap::new();
        let (literal, wild): (Vec<_>, Vec<_>) = globs.iter().partition(|g| is_literal(g));
        for glob in literal.iter().chain(&wild) {
            for (pattern, home) in self.expand(glob) {
                let home = home.map(|h| (h, self.real_home(h)));
                let mut take = |path: PathBuf| {
                    if !keep(&path) || seen.contains(&path) {
                        return;
                    }
                    let found = match (self.look_up(&path), known.get(&path)) {
                        // One object, whatever takes its name meanwhile.
                        (Some(Some(Seen { object, at, found })), _) => {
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
                            if !(if dirs {
                                object.is_dir()
                            } else {
                                object.is_file()
                            }) {
                                return;
                            }
                            found
                        }
                        (None, Some(key)) => self.known_at(&path, *key),
                        // If it dangles there is no file to protect.
                        _ => return,
                    };
                    if is_literal(glob) || is_roots(self, &path) {
                        seen.insert(path);
                        out.objects.push(found);
                    } else {
                        let grade = (hold.grade)(&found);
                        held.add(self.home_of(&path), grade, found);
                    }
                };
                let at = home.as_ref().map(|(home, _)| *home);
                let missed = self
                    .calls
                    .misses(|| self.each_match(at, &pattern, &mut take, &mut |_| {}));
                if missed {
                    let names = pattern.split('/').filter(|name| !name.is_empty());
                    let pattern: String = names.flat_map(|name| ["/", name]).collect();
                    let known = Pattern::new(&pattern).into_iter().flat_map(|pattern| {
                        let paths = known.keys();
                        paths.filter(move |path| pattern.matches_path_with(path, MATCH))
                    });
                    known.cloned().for_each(&mut take);
                }
            }
        }
        out.more = held.more;
        out.escaped = escaped.into_values().collect();
        let held = held
            .into_objects()
            .filter(|found| !seen.contains(&found.path));
        out.objects.extend(held);
        out
    }

    /// Calls `f` for whatever is not a directory in the directories `globs`
    /// name, each to its depth, with its path, that path without links, its
    /// type, whether `excluded` matches it, and whether the directory is there
    /// without the links of others. Links to directories are not followed: the
    /// kernel's walk goes up a file's own path.
    ///
    /// Where a link of someone else leads to the directory, `excluded` sees
    /// the path without links: a link that others can add must not take the
    /// files there out of the class.
    fn each_child(
        &self,
        globs: &[(String, u32)],
        excluded: &dyn Fn(&Path) -> bool,
        mut f: impl FnMut(PathBuf, &Path, FileType, bool, bool),
    ) {
        let own = |dir: &Found| dir.link.as_ref().is_none_or(|link| link.own);
        // Of the links to one directory its owner's comes first, also where
        // `Grade::new` makes no difference.
        let grade = |dir: &Found| Grade {
            own: own(dir),
            ..Grade::new(dir, true)
        };
        let hold = Hold {
            max: DIR_CLASS_MAX,
            grade: &grade,
        };
        for (glob, depth) in globs {
            for dir in self.dirs(std::slice::from_ref(glob), &hold).objects {
                let own = own(&dir);
                if let Some(at) = self.still_at(&dir) {
                    self.children(&dir.path, &at, *depth, &mut |path, at, kind| {
                        let out = excluded(if own { &path } else { at });
                        f(path, at, kind, out, own);
                    });
                }
            }
        }
    }

    /// The path without links of `dir`, unless its path leads to another
    /// object by now.
    fn still_at(&self, dir: &Found) -> Option<PathBuf> {
        let (mounts, key) = (self.mounts.clone(), dir.key);
        self.look(&dir.path, move |path| {
            let now = Handle::follow(path).ok()?;
            (now.key(&mounts).ok()? == key).then(|| now.path().ok())?
        })?
    }

    /// The file listed at `at`, a path without links, if there is still a
    /// file at that path and not only one that links lead to.
    fn listed(&self, at: &Path) -> Option<Found> {
        let seen = self.look_up(at)??;
        (seen.object.is_file() && seen.at == at).then_some(seen.found)
    }

    /// Each home with its path without links.
    fn real_homes(&self) -> Vec<(PathBuf, &Path)> {
        let homes = self.homes.iter();
        homes.map(|h| (self.real_home(h), h.as_path())).collect()
    }

    /// The files `excluded` matches among the children of `globs`. In a
    /// directory that only a link of someone else leads to, not one that has
    /// other names: they may be in a directory of another class.
    fn excluded_names(
        &self,
        globs: &[(String, u32)],
        excluded: &dyn Fn(&Path) -> bool,
        max: usize,
    ) -> Held<'_> {
        let mut held = Held::new(max);
        let only_name = |at: &Path| {
            let one = |at: &Path| fs::symlink_metadata(at).is_ok_and(|m| m.nlink() == 1);
            self.look(at, one) == Some(true)
        };
        self.each_child(globs, excluded, |path, at, kind, out, own_dir| {
            if kind.is_file()
                && out
                && (own_dir || only_name(at))
                && let Some(found) = self.listed(at)
            {
                let home = self.home_of(&path);
                held.add(home, Grade::new(&found, true), Found { path, ..found });
            }
        });
        held
    }

    /// Takes out of `held` each file that a child `excluded` does not match
    /// leads to as well. A link does so only within its home, and only if no
    /// one but the owner of the file made it. No child does so in a directory
    /// that a link of someone else leads to. If a child has no answer, whatever it
    /// leads to may be in `held`, and nothing stays there.
    fn drop_other_names(
        &self,
        globs: &[(String, u32)],
        excluded: &dyn Fn(&Path) -> bool,
        held: &mut Held,
    ) {
        let homes = self.real_homes();
        let linked_key = |path: &Path, at: &Path| {
            let mounts = self.mounts.clone();
            let (real, key) = self.look(at, move |at| {
                let found = Handle::follow(at).ok()?;
                Some((found.path().ok()?, found.key(&mounts).ok()))
            })??;
            let homes = homes.iter().map(|(h, home)| (h.as_path(), *home));
            (innermost(homes, &real) == self.home_of(path)).then_some(key)?
        };
        let take_out = |path: PathBuf, at: &Path, kind: FileType, out: bool, own_dir: bool| {
            if out || !own_dir {
                return;
            }
            let key = if kind.is_symlink() {
                linked_key(&path, at)
            } else {
                self.listed(at).map(|found| found.key)
            };
            let own = |key: InodeKey| {
                let found = self.look_up(at).flatten().map(|seen| seen.found);
                found.is_some_and(|f| f.key == key && f.link.is_none_or(|link| link.own))
            };
            if let Some(key) = key.filter(|key| held.holds(key))
                && (!kind.is_symlink() || own(key))
            {
                held.remove(&key);
            }
        };
        if self
            .calls
            .misses(|| self.each_child(globs, excluded, take_out))
        {
            held.homes.clear();
        }
    }

    /// Calls `f` for each path `pattern` matches, in no particular order, as
    /// [`glob::glob_with`] finds them. That holds the names of everything in a
    /// directory at once; this reads some after the others. Only a pattern with a
    /// `**`, or a relative one, is left to it. Calls `unread` for each directory
    /// that could not be searched. The calls count for `home`, or if that is none
    /// for the one they are in.
    fn each_match(
        &self,
        home: Option<&Path>,
        pattern: &str,
        f: &mut dyn FnMut(PathBuf),
        unread: &mut dyn FnMut(&Path),
    ) {
        let parts: Result<Vec<Pattern>, _> = pattern
            .split('/')
            .filter(|part| !part.is_empty())
            .map(Pattern::new)
            .collect();
        match parts {
            Ok(parts) if pattern.starts_with('/') && parts.iter().all(|p| p.as_str() != "**") => {
                let dir = pattern.ends_with('/');
                self.descend(home, PathBuf::from("/"), &parts, dir, f, unread);
            }
            _ => {
                let names = pattern.split_inclusive('/');
                let top: PathBuf = names.take_while(|name| is_literal(name)).collect();
                let mut left = glob::glob_with(pattern, MATCH).ok();
                while let Some(mut paths) = left.take() {
                    let top = top.clone();
                    let some = self.calls.make_long(home, move |spot| {
                        spot.at(&top);
                        let some: Vec<_> = paths.by_ref().take(AT_ONCE).collect();
                        let more = (some.len() == AT_ONCE).then_some(paths);
                        (some, more)
                    });
                    let Some((some, more)) = some else { break };
                    for found in some {
                        match found {
                            Ok(path) => f(path),
                            Err(e) => unread(e.path()),
                        }
                    }
                    left = more;
                }
            }
        }
    }

    /// Whether the directory of `path` does not tell what `path` is. A link that
    /// leads nowhere is known.
    fn closed(&self, path: &Path) -> bool {
        self.look(path, |path| {
            path.symlink_metadata().is_err_and(|e| no_answer(&e))
        }) == Some(true)
    }

    /// [`Self::each_match`] for the components `parts` below `at`. With `dir`,
    /// only directories match.
    fn descend(
        &self,
        home: Option<&Path>,
        at: PathBuf,
        parts: &[Pattern],
        dir: bool,
        f: &mut dyn FnMut(PathBuf),
        unread: &mut dyn FnMut(&Path),
    ) {
        // Whoever keeps `/home/a/x` takes no time from what is in no home, also
        // for a pattern like `/home/*/x/y`.
        let home = home.or_else(|| self.home_of(&at));
        let is_dir = || {
            let at = at.clone();
            let is_dir = self.calls.make(home, move |spot| {
                spot.at(at.parent().unwrap_or(&at));
                at.is_dir()
            });
            is_dir == Some(true)
        };
        let Some((part, rest)) = parts.split_first() else {
            if !dir || is_dir() {
                f(at);
            } else if let Some(parent) = at.parent().filter(|_| self.closed(&at)) {
                unread(parent);
            }
            return;
        };
        let name = part.as_str();
        if !name.contains(['*', '?', '[']) {
            let (path, above) = (at.join(name), at.clone());
            let next = path.clone();
            let there = self.calls.make(home, move |spot| {
                spot.at(&above);
                path.symlink_metadata().map(drop)
            });
            match there {
                Some(Ok(())) => self.descend(home, next, rest, dir, f, unread),
                Some(Err(e)) if no_answer(&e) => unread(&at),
                _ => {}
            }
            return;
        }
        let mut each = |entry: OsString, unread: &mut dyn FnMut(&Path)| {
            if entry.to_str().is_some_and(|n| part.matches_with(n, MATCH)) {
                self.descend(home, at.join(entry), rest, dir, f, unread);
            }
        };
        // Not in the listing; `glob` finds them only for a pattern with a dot.
        if name.starts_with('.') && is_dir() {
            each(".".into(), unread);
            each("..".into(), unread);
        }
        let listed = self.list(home, &at, false, &mut |entry, _| each(entry, unread));
        if listed.is_err_and(|e| no_answer(&e)) {
            unread(&at);
        }
    }

    /// Calls `f` for each name in `dir`, with its type if `types` says so. There
    /// can be any number, so it reads some and then the next.
    fn list(
        &self,
        home: Option<&Path>,
        dir: &Path,
        types: bool,
        f: &mut dyn FnMut(OsString, Option<FileType>),
    ) -> io::Result<()> {
        let mut open: Option<fs::ReadDir> = None;
        while !self.calls.held(dir) {
            let (at, open_now) = (dir.to_owned(), open.take());
            let some = self.calls.make(home, move |spot| {
                spot.at(&at);
                let mut entries = open_now.map_or_else(|| fs::read_dir(&at), Ok)?;
                let some: Vec<_> = entries.by_ref().take(AT_ONCE).collect();
                let more = (some.len() == AT_ONCE).then_some(entries);
                let names = some.into_iter().flatten().map(|entry| {
                    let kind = types.then(|| entry.file_type().ok()).flatten();
                    (entry.file_name(), kind)
                });
                io::Result::Ok((names.collect::<Vec<_>>(), more))
            });
            let Some(some) = some else { break };
            let (names, more) = some?;
            for (name, kind) in names {
                f(name, kind);
            }
            if more.is_none() {
                break;
            }
            open = more;
        }
        Ok(())
    }

    /// Calls `f` as [`Self::each_child`] does, below `dir`, whose path without
    /// links is `at`.
    fn children(
        &self,
        dir: &Path,
        at: &Path,
        depth: u32,
        f: &mut dyn FnMut(PathBuf, &Path, FileType),
    ) {
        // What cannot be read has no children.
        let _ = self.list(self.home_of(dir), at, true, &mut |name, kind| {
            let (path, at) = (dir.join(&name), at.join(&name));
            match kind {
                Some(t) if !t.is_dir() => f(path, &at, t),
                Some(_) if depth > 1 => self.children(&path, &at, depth - 1, f),
                _ => {}
            }
        });
    }
}

/// Whether `e` leaves open what is there. Nothing there is an answer.
fn no_answer(e: &io::Error) -> bool {
    !matches!(
        e.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// How many names of a directory are held at once.
const AT_ONCE: usize = 1024;

/// One object that a path led to, held open.
struct Seen {
    object: Handle,
    /// Where it is, without links.
    at: PathBuf,
    found: Found,
}

/// What `path` leads to. A path too long to follow by name ([`follow`]), or
/// that changed meanwhile, is resolved by the kernel and counts as a link of
/// someone else's: the object is found, and gives way to every other class that
/// holds it.
fn see(mounts: &Mounts, path: &Path, spot: &Spot) -> Option<Seen> {
    let by_kernel = || {
        spot.at(path.parent().unwrap_or(path));
        let real = Handle::follow(path).ok()?.path().ok()?;
        let (object, found) = follow(mounts, &real, spot)?;
        let link = LinkInfo {
            dirs: Vec::new(),
            own: false,
            by: None,
            to_roots: found.route == Route::Root,
        };
        let found = Found {
            path: path.into(),
            route: Route::Link,
            link: Some(link),
            ..found
        };
        Some((object, found))
    };
    let (object, found) = follow(mounts, path, spot).or_else(by_kernel)?;
    let at = object.path().ok()?;
    Some(Seen { object, at, found })
}

/// Goes along `path` one name at a time, each opened in the directory
/// opened before it. A link that only root can replace is followed like
/// a directory, so a path through one (`/lib64`, or `/etc/static` on
/// NixOS) is still root's. `None` if it leads nowhere or is too long.
fn follow(mounts: &Mounts, path: &Path, spot: &Spot) -> Option<(Handle, Found)> {
    // As many links as the kernel follows. It does not limit the names in
    // them, which are what takes the time.
    const LINKS_MAX: usize = 40;
    const LINK_NAMES_MAX: usize = 256;
    /// An object on the way, and whether only root decides what is there.
    struct At {
        key: Option<InodeKey>,
        uid: u32,
        mode: u32,
        roots: bool,
    }
    let names = |p: &Path| -> Vec<OsString> {
        let names = p.components().rev().filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_os_string()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        });
        names.collect()
    };
    let see = |h: &Handle, roots| At {
        key: h.key(mounts).ok(),
        uid: h.uid(),
        mode: h.mode(),
        roots,
    };
    // The directories above the last of `way`, up to the root of the
    // filesystem, where the kernel's walk ends too.
    let above = |way: &[At]| -> Vec<InodeKey> {
        let keys = way.iter().rev().map_while(|at| at.key);
        let dev = way.last().and_then(|at| at.key).map(|k| k.dev);
        let dirs = keys.skip(1).take_while(|k| Some(k.dev) == dev);
        dirs.take(DIR_WALK_DEPTH as usize).collect()
    };

    let root = Path::new("/");
    let mut now = Handle::open(None, root).ok()?;
    // From `/` down to `now`.
    let mut way = vec![see(&now, true)];
    let mut left = names(path);
    let (mut links, mut link_names) = (0, 0);
    let mut route = Route::Root;
    let (mut link_dirs, mut link_uids) = (Vec::new(), Vec::new());
    while let Some(name) = left.pop() {
        if name == ".." {
            if way.len() > 1 {
                way.pop();
                spot.below(&now);
                now = Handle::open(Some(&now), Path::new("..")).ok()?;
                // Moved since the way down.
                if now.key(mounts).ok() != way.last()?.key {
                    return None;
                }
            }
            continue;
        }
        spot.below(&now);
        let next = Handle::open(Some(&now), Path::new(&name)).ok()?;
        let dir = way.last()?;
        let only_root = only_root_changes((dir.uid, dir.mode), (next.uid(), next.mode()));
        if !only_root {
            route = route.min(Route::InPlace);
        }
        way.push(see(&next, way.last()?.roots && only_root));
        if !next.is_symlink() {
            now = next;
            continue;
        }
        if route != Route::Root {
            if route != Route::Link {
                link_dirs = above(&way);
            }
            route = Route::Link;
            link_uids.push(next.uid());
        }
        way.pop();
        let target = next.read_link().ok()?;
        if target.is_absolute() {
            now = Handle::open(None, root).ok()?;
            way.truncate(1);
        }
        let more = names(&target);
        links += 1;
        link_names += more.len();
        if links > LINKS_MAX || link_names > LINK_NAMES_MAX {
            return None;
        }
        left.extend(more);
    }
    let at = way.last()?;
    let found = Found {
        path: path.into(),
        key: at.key?,
        route,
        dirs: above(&way),
        link: (route == Route::Link).then(|| LinkInfo {
            dirs: link_dirs,
            own: link_uids.iter().all(|&uid| uid == at.uid),
            by: link_uids
                .first()
                .copied()
                .filter(|by| link_uids.iter().all(|uid| uid == by)),
            to_roots: at.roots,
        }),
    };
    Some((now, found))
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

/// The first `max` files (or directories) of each home, by [`Grade`], the best
/// first, and then by path. The rest is only counted, so that memory does not
/// grow with the files.
struct Held<'a> {
    max: usize,
    homes: BTreeMap<Option<&'a Path>, Paths>,
    /// How many did not fit. One with more than one name can count twice.
    more: usize,
}

/// Each key with its first path, and those in order.
#[derive(Default)]
struct Paths {
    order: BTreeMap<(Reverse<Grade>, PathBuf), InodeKey>,
    found: BTreeMap<InodeKey, (Grade, Found)>,
}

/// Where an object is in the order of [`Held`].
fn place((grade, found): &(Grade, Found)) -> (Reverse<Grade>, PathBuf) {
    (Reverse(*grade), found.path.clone())
}

impl<'a> Held<'a> {
    fn new(max: usize) -> Self {
        Self {
            max,
            homes: BTreeMap::new(),
            more: 0,
        }
    }

    fn add(&mut self, home: Option<&'a Path>, grade: Grade, new: Found) {
        let Paths { order, found } = self.homes.entry(home).or_default();
        let (key, new) = (new.key, (grade, new));
        let at = place(&new);
        if let Some(old) = found.get(&key).map(place) {
            if old <= at {
                return;
            }
            order.remove(&old);
        }
        order.insert(at, key);
        found.insert(key, new);
        if order.len() > self.max
            && let Some((_, last)) = order.pop_last()
        {
            found.remove(&last);
            self.more += 1;
        }
    }

    fn holds(&self, key: &InodeKey) -> bool {
        self.homes
            .values()
            .any(|paths| paths.found.contains_key(key))
    }

    fn remove(&mut self, key: &InodeKey) {
        for Paths { order, found } in self.homes.values_mut() {
            if let Some(old) = found.remove(key) {
                order.remove(&place(&old));
            }
        }
    }

    fn into_objects(self) -> impl Iterator<Item = Found> {
        let found = self.homes.into_values().flat_map(|p| p.found.into_values());
        found.map(|(_, found)| found)
    }
}

impl Resolver for FsResolver {
    fn paths(&self, globs: &[String], exclude: &[String], hold: &Hold) -> Matches {
        let excluded = self.excluder(exclude);
        self.search(globs, hold, &|p| !excluded(p), false)
    }

    fn dirs(&self, globs: &[String], hold: &Hold) -> Matches {
        self.search(globs, hold, &|_| true, true)
    }

    /// Bounded by the names there is room for, not by the directories: the
    /// first ones may all hold the file.
    fn dirs_without(&self, glob: &str, name: &str, hold: &Hold) -> (Vec<Found>, usize) {
        let absent = |dir: &Path| {
            let mounts = self.mounts.clone();
            let there = self.look(&dir.join(name), move |file| {
                Handle::follow(file).is_ok_and(|f| f.is_file() && f.key(&mounts).is_ok())
            });
            there != Some(true)
        };
        let found = self.search(&[glob.to_string()], hold, &absent, true);
        (found.objects, found.more)
    }

    fn parent_of(&self, path: &Path) -> Option<InodeKey> {
        let (parent, mounts) = (path.parent()?, self.mounts.clone());
        let key = self.look(parent, move |parent| {
            let dir = fs::metadata(parent).is_ok_and(|m| m.is_dir());
            dir.then(|| mounts.inode_key_for(parent).ok())?
        });
        key.unwrap_or_else(|| self.known.dirs.get(parent).copied())
    }

    fn home_of(&self, path: &Path) -> Option<&Path> {
        innermost(self.homes.iter().map(|h| (h.as_path(), h.as_path())), path)
    }

    /// True if every directory above `path` is root's and writable by no one
    /// else, with no link among them or at `path` (whose target could be
    /// anyone's).
    fn root_only(&self, path: &Path) -> bool {
        #[cfg(test)]
        if let Some(owners) = &self.owners {
            return owners.root_only(path);
        }
        // Without a trailing slash, which would follow the link.
        let path = path.components().as_path();
        self.look(path, |path| !path.is_symlink() && roots_above(path)) == Some(true)
    }

    /// Only what a name `exclude` matches is taken, so a file that appears
    /// between the two searches is not. A file that a child `exclude` does
    /// not match leads to as well is not taken either.
    fn excluded_files(
        &self,
        globs: &[(String, u32)],
        exclude: &[String],
        max: usize,
    ) -> (Vec<Found>, usize) {
        let excluded = self.excluder(exclude);
        let mut held = self.excluded_names(globs, &excluded, max);
        if !held.homes.is_empty() {
            self.drop_other_names(globs, &excluded, &mut held);
        }
        let more = held.more;
        (held.into_objects().collect(), more)
    }

    fn exe(&self, name: &str) -> Vec<InodeKey> {
        let (mut keys, mut unique): (Vec<InodeKey>, _) = (Vec::new(), true);
        for c in exe_candidates(name) {
            let mounts = self.mounts.clone();
            // In one call: a key without the other answer is no exception.
            let found = self.look(&c, move |c| {
                let file = fs::metadata(c).is_ok_and(|m| m.is_file());
                file.then(|| {
                    let unique = fsid::fs_magic(c).is_ok_and(fsid::inode_key_is_unique);
                    (mounts.inode_key_for(c).ok(), unique)
                })
            });
            if let Some((key, one)) = found.flatten() {
                unique &= one;
                keys.extend(key.filter(|key| !keys.contains(key)));
            }
        }
        self.unique.borrow_mut().insert(name.to_owned(), unique);
        keys
    }

    /// False if any candidate file is on btrfs or bcachefs (or its
    /// filesystem cannot be read: fail towards the warning/refusal).
    fn exe_keys_unique(&self, name: &str) -> bool {
        let seen = self.unique.borrow().get(name).copied();
        seen.unwrap_or_else(|| {
            self.exe(name);
            self.unique.borrow()[name]
        })
    }

    fn unread(&self) -> BTreeSet<PathBuf> {
        self.calls.unread()
    }
}

/// Whether every directory above `path` is root's, writable by no one else, and
/// no link.
fn roots_above(path: &Path) -> bool {
    path.ancestors().skip(1).all(|dir| {
        fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
    })
}

/// Whether only root can put something else in place of `entry` in `dir`,
/// each given by owner and mode. In a sticky directory (`/nix/store`) that
/// holds for root's own directories, and for root's links if only a group can
/// write there. It does not hold for a file, which could be a hard link, nor
/// for a link in `/tmp`, where anyone can move one that root made elsewhere.
fn only_root_changes(dir: (u32, u32), entry: (u32, u32)) -> bool {
    let writable = dir.1 & 0o022;
    let sticky = dir.1 & 0o1000 != 0 && entry.0 == 0;
    let kept = match entry.1 & 0o170_000 {
        0o040_000 => sticky,
        0o120_000 => sticky && writable & 0o002 == 0,
        _ => false,
    };
    dir.0 == 0 && (writable == 0 || kept)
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
///   without them. [`UNPLACED_RULE`] comes last; its class has the fixed id
///   [`CLASS_UNPLACED`] and is in neither `class_ids` nor `class_hooks`, as
///   it is no class of a file.
///
/// Every vector is sorted, so the same policy and the same filesystem always
/// compile to the same value, whatever order the file lists things in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(with = "wire::keyed")]
    pub obj_paths: Vec<(InodeKey, PathBuf)>,
    /// The path of every directory a `dir_class` entry keys or a `named`
    /// entry is in, sorted by (dev, ino): what gives an event on a name
    /// with no `obj_paths` entry its directory.
    #[serde(with = "wire::keyed")]
    pub dir_paths: Vec<(InodeKey, PathBuf)>,
    pub rule_ids: Vec<String>,
    pub class_ids: Vec<String>,
    /// Host-dependent findings (empty classes, unresolved openers).
    pub warnings: Vec<Warning>,
    /// W4 egress tables. `compile` and `compile_with` have no hash key and
    /// leave this empty; a caller with the key sets it from
    /// [`crate::compile_egress`]. So it is not written down either.
    #[serde(skip)]
    pub egress: CompiledEgress,
    /// Issue #83 (B2) `UNTAGGED_OBJ`: decoy inode -> its rule, sorted by
    /// (dev, ino). An untagged rule takes no `RULES` slot.
    pub untagged_obj: Vec<(InodeKey, UntaggedEntry)>,
    /// The path each `untagged_obj` inode was named by, in the same order.
    #[serde(with = "wire::keyed")]
    pub untagged_paths: Vec<(InodeKey, PathBuf)>,
}

impl CompiledPolicy {
    /// The id string for a 1-based class id; `None` for 0 or out of range.
    pub fn class_name(&self, class_id: u32) -> Option<&str> {
        if class_id == CLASS_UNPLACED {
            let known = self.rules.iter().any(|&(id, _)| id == class_id);
            return known.then_some(UNPLACED_CLASS);
        }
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

/// The rules of [`CLASS_UNPLACED`]: an audit deny for each tag on the hooks
/// where some deny rule in `sets` covers that tag. Which file it was, and so
/// which of those rules it would have met, is not known. Tags with the same
/// hooks share an entry.
fn unplaced_rules(sets: &BTreeMap<u32, RuleSet>, rule_idx: u32) -> RuleSet {
    const _: () = assert!(tags::ALL.count_ones() as usize <= MAX_RULES_PER_CLASS);
    let mut out = RuleSet {
        n: 0,
        suffix: 0,
        rules: [EMPTY_ENTRY; MAX_RULES_PER_CLASS],
    };
    for tag in (0..u32::BITS)
        .map(|i| 1 << i)
        .filter(|t| tags::ALL & t != 0)
    {
        let hooks = sets
            .values()
            .flat_map(|set| &set.rules[..set.n as usize])
            .filter(|e| e.action == ACTION_DENY && e.tag_mask & tag != 0)
            // 0 is a version 1 class, which listens on `file_open`.
            .fold(0, |all, e| match e.hooks {
                0 => all | hook_bit::FILE_OPEN,
                hooks => all | hooks,
            });
        if hooks == 0 {
            continue;
        }
        let n = out.n as usize;
        if let Some(e) = out.rules[..n].iter_mut().find(|e| e.hooks == hooks) {
            e.tag_mask |= tag;
            continue;
        }
        out.rules[n] = RuleEntry {
            rule_idx,
            tag_mask: tag,
            action: ACTION_DENY,
            mode: MODE_AUDIT,
            opener_set: 0,
            hooks,
        };
        out.n += 1;
    }
    out
}

fn wire_id(i: usize) -> u32 {
    u32::try_from(i).expect("fewer than 2^32 classes and rules")
}

/// `[launch_guard]`, resolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfPaths {
    #[serde(with = "wire::paths")]
    pub dirs: Vec<PathBuf>,
    #[serde(with = "wire::paths")]
    pub files: Vec<PathBuf>,
    /// trueroot's own executable, which every untagged rule excepts
    /// (issue #83): the daemon reads the files it guards.
    #[serde(with = "wire::option")]
    pub exe: Option<PathBuf>,
}

/// Which rows stay when a map cannot hold them all, first to last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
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

/// One row of a kernel map: the class it is for, and what led to it.
struct Row<'a, V> {
    cid: u32,
    value: V,
    /// One for each home it was found in, by home. Never empty.
    ways: Vec<Way<'a>>,
}

/// How one home, or what is in none, leads to an object.
struct Way<'a> {
    home: Option<&'a Path>,
    /// Its place among the rows of `home`, by the path that has the best.
    place: Place,
    /// By the path with the best [`Grade`], which need not be the same one.
    best: Judged,
}

/// The order of the rows of one home in [`fit`].
type Place = (Rank, Reverse<Grade>, PathBuf);

/// A path with what [`Judge`] says of it.
struct Judged {
    found: Found,
    grade: Grade,
    /// The other class with a directory that covers what it leads to. The path
    /// gives way to it unless the grade says that it stays.
    covered: Option<u32>,
}

impl<'a, V> Row<'a, V> {
    fn new(cid: u32, value: V, rank: Rank, home: Option<&'a Path>, best: Judged) -> Self {
        let place = (rank, Reverse(best.grade), best.found.path.clone());
        let ways = vec![Way { home, place, best }];
        Self { cid, value, ways }
    }

    /// The first of the ways with the best grade.
    fn best(&self) -> &Judged {
        let ways = self.ways.iter().map(|way| &way.best);
        ways.min_by_key(|best| Reverse(best.grade))
            .expect("a row has a way")
    }

    fn found(&self) -> &Found {
        &self.best().found
    }

    fn rank(&self) -> Rank {
        let ranks = self.ways.iter().map(|way| way.place.0);
        ranks.min().expect("a row has a way")
    }

    /// Adds the ways of `other`, of the same class and object. The `value` is
    /// that of the better one, by [`Grade::of_depth`]; of equal ones, the
    /// larger.
    fn merge(&mut self, other: Self)
    where
        V: Ord + Copy,
    {
        let value = |row: &Self| (row.best().grade.of_depth(), row.value);
        self.value = value(self).max(value(&other)).1;
        for new in other.ways {
            match self.ways.binary_search_by_key(&new.home, |way| way.home) {
                Err(at) => self.ways.insert(at, new),
                Ok(at) => {
                    let old = &mut self.ways[at];
                    if new.place < old.place {
                        old.place = new.place;
                    }
                    if new.best.grade > old.best.grade {
                        old.best = new.best;
                    }
                }
            }
        }
    }
}

/// What the classes claim of one kernel map: per key, a row for each class
/// that reached it, in id order.
struct Claims<'a, K, V> {
    rows: BTreeMap<K, Vec<Row<'a, V>>>,
    /// The self class, whose keys no other class can take or share.
    fixed: Option<u32>,
}

/// A map holds one class per key, so [`Claims::settle`] gives each key to one
/// class or to none.
struct Settled<'a, K, V> {
    owner: BTreeMap<K, Row<'a, V>>,
    /// Keys that no class gets, with the claims.
    shared: Vec<(K, Vec<(u32, PathBuf)>)>,
    /// Claims that gave way: the class, the class it left the key to, and
    /// its path.
    lost: Vec<(u32, u32, PathBuf)>,
}

impl<'a, K: Ord + Copy, V: Ord + Copy> Claims<'a, K, V> {
    fn new(fixed: Option<u32>) -> Self {
        Self {
            rows: BTreeMap::new(),
            fixed,
        }
    }

    /// Claims `key` with `row`. The same class reaching a key again keeps what
    /// is best for each home.
    fn claim(&mut self, key: K, row: Row<'a, V>) {
        let rows = self.rows.entry(key).or_default();
        if let Some(old) = rows.iter_mut().find(|old| old.cid == row.cid) {
            old.merge(row);
        } else if self.fixed.is_none() || rows.first().map(|r| r.cid) != self.fixed {
            rows.push(row);
        }
    }

    /// The class with the best [`Grade`] for a key gets it, so of two links the
    /// one by the owner of what they lead to. When two have it, no class does:
    /// what they reach it by does not say which is right. A row all of whose
    /// paths give way to a directory of another class takes no part: the
    /// kernel would look at it before the directory.
    fn settle(self) -> Settled<'a, K, V> {
        let mut out = Settled {
            owner: BTreeMap::new(),
            shared: Vec::new(),
            lost: Vec::new(),
        };
        for (key, rows) in self.rows {
            let (mut rows, gone): (Vec<_>, Vec<_>) =
                rows.into_iter().partition(|r| r.best().grade.stays);
            let grade = |r: &Row<'_, V>| r.best().grade;
            let best = rows.iter().map(grade).max();
            let mut with_best = (0..rows.len()).filter(|&i| Some(grade(&rows[i])) == best);
            let mut owner = None;
            if let (Some(i), None) = (with_best.next(), with_best.next()) {
                let row = rows.remove(i);
                owner = Some(row.cid);
                out.owner.insert(key, row);
            } else if !rows.is_empty() {
                let claims = rows.iter().map(|r| (r.cid, r.found().path.clone()));
                out.shared.push((key, claims.collect()));
                rows.clear();
            }
            for row in rows.iter().chain(&gone) {
                if let Some(kept) = owner.or(row.best().covered) {
                    out.lost.push((row.cid, kept, row.found().path.clone()));
                }
            }
        }
        out
    }
}

/// Gives each path its [`Grade`] for a class. What a link of others leads to
/// may be in a directory of another class already, and which of the two gets
/// it costs the other its guard. The directory's class does, but for two cases
/// where only others than root are concerned and it has no guard on reads: the
/// link is in a directory of the same class (`.env` to `shared/env` in the
/// document root), or it is by the owner of the file (dotfiles) and that class
/// would not see them make a hard link either.
///
/// A directory that a class holds only by a link of the directory's owner is
/// that class's against the links of others, with neither exception. It counts
/// for nothing against the owner's own links: they are all the owner's word.
struct Judge<'a> {
    classes: &'a [&'a ObjectClass],
    /// The directories that a class holds by a path without such links or by
    /// a link of their owner, with the depth and, for such a link, that owner.
    /// What the link of someone else leads to is not held against other links.
    firm: BTreeMap<InodeKey, (u32, u32, Option<u32>)>,
    /// Files an `exclude` takes out of a directory class, by that class.
    non_members: Claims<'a, (InodeKey, u32), ()>,
}

impl Judge<'_> {
    /// The class that holds what is in `dirs`, and whether it does by a link
    /// of the directory's owner, of which only those that `counts` takes are
    /// looked at.
    fn holder<'k>(
        &self,
        dirs: impl IntoIterator<Item = &'k InodeKey>,
        counts: impl Fn(u32) -> bool,
    ) -> Option<(u32, bool)> {
        let held = |key: &InodeKey| self.firm.get(key).filter(|e| e.2.is_none_or(&counts));
        walk(dirs, |key| {
            held(key).map(|&(cid, depth, owner)| ((cid, owner.is_some()), depth))
        })
    }

    /// The grade of `found` for class `cid`, and the other class that covers
    /// what it leads to. For a directory (`inside`) what is in it counts.
    fn grade(&self, cid: u32, found: &Found, inside: bool) -> (Grade, Option<u32>) {
        let Some(link) = &found.link else {
            return (Grade::new(found, true), None);
        };
        let dirs = inside.then_some(&found.key).into_iter().chain(&found.dirs);
        let kept = self.holder(dirs, |owner| !link.own && link.by != Some(owner));
        // A file that the directory's class excludes is not in it.
        let member = |kept: &u32| !self.non_members.rows.contains_key(&(found.key, *kept));
        let kept = kept.filter(|(kept, _)| *kept != cid && member(kept));
        let Some((kept, by_owners_link)) = kept else {
            return (Grade::new(found, true), None);
        };
        // The self class has no entry in `classes`, and gives nothing away.
        let class = self.classes.get(kept as usize - 1);
        let lists = |hook: Hook| class.is_none_or(|c| c.hook_set().contains(&hook));
        let beside = || self.holder(&link.dirs, |_| false) == Some((kept, false));
        let stays = !by_owners_link
            && !link.to_roots
            && !lists(Hook::FileOpen)
            && (beside() || link.own && !lists(Hook::InodeLink));
        (Grade::new(found, stays), Some(kept))
    }

    fn judge(&self, cid: u32, found: Found, inside: bool) -> Judged {
        let (grade, covered) = self.grade(cid, &found, inside);
        Judged {
            found,
            grade,
            covered,
        }
    }
}

/// A row of the self class, which gives way to nothing: the daemon's own
/// configuration names the path.
fn own<'a, V>(cid: u32, value: V, found: Found) -> Row<'a, V> {
    let found = Found {
        route: Route::Root,
        link: None,
        ..found
    };
    let judged = Judged {
        grade: Grade::new(&found, true),
        found,
        covered: None,
    };
    Row::new(cid, value, Rank::Daemon, None, judged)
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
/// by [`Rank`], and within a rank the homes take turns, each in the order of
/// [`Held`], so that one home cannot use up the rows of the others. A row that
/// more than one home leads to has a turn in each, and the first counts: a path
/// from elsewhere costs it nothing, and is paid for with a turn of that home.
/// The result depends on the paths only. `taken` rows of the map are the
/// policy's already; with more of them and of [`Rank::Root`] than fit, it is
/// an error. If not `all_read` that may be someone else's doing, and only
/// `taken` counts.
fn fit<K: Ord + Copy, V>(
    rows: &mut BTreeMap<K, Row<V>>,
    (map, max): (&'static str, usize),
    taken: usize,
    all_read: bool,
    class_ids: &[String],
    warnings: &mut Vec<Warning>,
) -> Result<(), PolicyError> {
    let room = max - SELF_ROWS;
    if taken + rows.len() <= room {
        return Ok(());
    }
    let roots = taken + rows.values().filter(|row| row.rank() == Rank::Root).count();
    if taken > room || (all_read && roots > room) {
        return Err(PolicyError::Check(vec![CheckError::TooManyRows {
            map,
            count: roots,
            max: room,
        }]));
    }
    if taken + rows.len() <= max {
        return Ok(());
    }
    let ways = rows
        .iter()
        .flat_map(|(key, row)| row.ways.iter().map(move |way| (way, *key)));
    let mut order: Vec<_> = ways
        .map(|(way, key)| (way.place.0, way.home, &way.place, key))
        .collect();
    order.sort_unstable();
    let mut turn = 0;
    let mut first = BTreeMap::new();
    for (i, &(rank, home, _, key)) in order.iter().enumerate() {
        let same = i > 0 && (order[i - 1].0, order[i - 1].1) == (rank, home);
        turn = if same { turn + 1 } else { 0 };
        let old = first.entry(key).or_insert((rank, turn, home));
        *old = (*old).min((rank, turn, home));
    }
    let mut turns = Vec::with_capacity(first.len());
    for (key, (rank, turn, home)) in first {
        turns.push((rank, turn, home, key));
    }
    turns.sort_unstable();
    let out: Vec<K> = turns[max - taken..].iter().map(|t| t.3).collect();
    let mut count: BTreeMap<(u32, bool), usize> = BTreeMap::new();
    for row in out.iter().filter_map(|key| rows.remove(key)) {
        *count
            .entry((row.cid, row.rank() == Rank::Excluded))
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

/// The class the kernel's directory walk gives an object in `dirs`, nearest
/// first: that of the first with an entry (class and depth, from `at`) whose
/// depth reaches it.
fn walk<'k, C>(
    dirs: impl IntoIterator<Item = &'k InodeKey>,
    at: impl Fn(&InodeKey) -> Option<(C, u32)>,
) -> Option<C> {
    let mut levels = dirs.into_iter().zip(1..=DIR_WALK_DEPTH);
    levels.find_map(|(key, level)| at(key).filter(|e| e.1 >= level).map(|e| e.0))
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

/// What the entries of one class ask a [`Resolver`] for.
struct Entries {
    files: Vec<String>,
    /// Directory globs ending in `/`, with their depth.
    dirs: Vec<(String, u32)>,
    exclude: Vec<String>,
}

impl Entries {
    fn new(p: &Policy, class: &ObjectClass) -> Self {
        // `@web/` entries, once per `[web] roots` entry.
        let web = |v: &[String]| -> Vec<String> {
            v.iter()
                .flat_map(|e| expand_web(e, p.web_roots()))
                .collect()
        };
        // Version 1: every entry is a file glob.
        let (mut files, mut dirs) = (Vec::new(), Vec::new());
        for entry in web(&class.paths) {
            match path_kind(p.version, &entry) {
                PathKind::File => files.push(entry),
                PathKind::Dir => dirs.push((entry, 1)),
                PathKind::Tree => {
                    let dir = entry.strip_suffix("**").unwrap_or(&entry);
                    dirs.push((dir.to_string(), TREE_DEPTH));
                }
            }
        }
        Self {
            files,
            dirs,
            exclude: web(&class.exclude),
        }
    }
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
/// With the self class comes [`UNPLACED_CLASS`]: a file opened by handle
/// whose name the kernel does not know is in no class, so a rule in audit
/// mode ([`UNPLACED_RULE`]) records it for the tags and hooks that the deny
/// rules cover.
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
/// `OBJ_CLASS` holds one class per inode. One that two classes resolve to goes
/// to the class with the better [`Route`] to it, so that a link others than
/// root can make takes nothing out of the class whose own path holds it. Of
/// two such links, one by the owner of what it leads to is the better, unless
/// it is root's and leads to a place that only root can change. The other
/// class reports [`Warning::KeptByOtherClass`]. It does so too where
/// such a link leads to what a directory of another class covers. The link's
/// class keeps that only if others than root can change it, the directory's
/// class does not list `file_open`, and either that class covers the link too
/// or the link is by the owner of what it leads to and the class does not
/// list `inode_link`; it reports [`Warning::TakenByLink`]. A directory that a
/// class has by a link of the directory's owner loses nothing to the links of
/// others.
///
/// Two classes with equally good paths both lose the inode, with
/// [`Warning::ObjectInTwoClasses`]: picking one would let a hard link downgrade
/// a file's protection, and failing the whole policy would let any user void
/// it. The same inode reached twice within one class (hard links, overlapping
/// globs) is kept once. Directories and names are treated the same way, each
/// against its own kind.
///
/// The rule all this must keep: whatever names, links, files or directories
/// other users add, a file that has a guard without them still has it, or
/// loses it only to the equal share of its own home, and a collision never
/// costs a row that the owner's own path gives. So every path is judged by
/// itself ([`Grade`]) before any is dropped, an object is as good as its best
/// path, and each home that leads to it pays with a turn of its own. Then a
/// path that someone adds can only improve what another one gives
/// (`compile/random.rs` tests this).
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
    compile_to(p, r, s, [OBJ_CLASS, DIR_CLASS, NAMED])
}

/// [`compile_with`] for maps of these sizes.
fn compile_to(
    p: &Policy,
    r: &dyn Resolver,
    s: &SelfPaths,
    bounds: Bounds,
) -> Result<CompiledPolicy, PolicyError> {
    let [obj_max, dir_max, named_max] = bounds;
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
    let mut names: Claims<NameKey, ()> = Claims::new(self_cid);

    // For each class where `r` had no answer. That must not become an error: a
    // user could keep the policy from being applied. `missed` takes what there
    // is since it was last called, and says whether that class has any.
    let unread: RefCell<BTreeMap<String, BTreeSet<PathBuf>>> = RefCell::default();
    let missed = |class: &str| {
        let (mut all, dirs) = (unread.borrow_mut(), r.unread());
        if !dirs.is_empty() {
            all.entry(class.into()).or_default().extend(dirs);
        }
        all.contains_key(class)
    };

    // The self class claims first, so that nothing else can.
    let mut self_dirs = Vec::new();
    if let Some(cid) = self_cid {
        let globs: Vec<String> = s
            .dirs
            .iter()
            .map(|d| {
                let d = d.to_string_lossy();
                format!("{}/", Pattern::escape(d.trim_end_matches('/')))
            })
            .collect();
        self_dirs = r.dirs(&globs, &Hold::first(dir_max.1)).objects;
        for file in &s.files {
            let glob = Pattern::escape(&file.to_string_lossy());
            let found = r.paths(&[glob], &[], &Hold::first(obj_max.1));
            if found.objects.is_empty()
                && let (Some(dir), Some(name)) = (r.parent_of(file), file.file_name())
            {
                let name = name.to_string_lossy();
                if name.len() > NAME_MAX {
                    if !missed(SELF_CLASS) {
                        errs.push(CheckError::NameTooLong {
                            class: SELF_CLASS.into(),
                            name: name.into_owned(),
                            max: NAME_MAX,
                        });
                    }
                } else {
                    names.claim(name_key(dir, &name), own(cid, (), Found::new(file, dir)));
                }
            }
            for found in found.objects {
                objs.claim(found.key, own(cid, (), found));
            }
        }
        missed(SELF_CLASS);
    }

    let entries: Vec<Entries> = classes.iter().map(|c| Entries::new(p, c)).collect();
    let glob_rank = |glob: &str, roots: bool| {
        if roots {
            Rank::Root
        } else if is_literal(glob) {
            Rank::Literal
        } else {
            Rank::Found
        }
    };
    // What the directory entries of all classes lead to: the class, the depth,
    // the rank and the directory; with what else each search says.
    let dirs_by = |judge: &Judge| {
        let mut dirs: Vec<(u32, u32, Rank, Found)> = Vec::new();
        let mut searches = Vec::new();
        for ((cid, class), entries) in (1..).zip(&classes).zip(&entries) {
            let hold = Hold {
                max: dir_max.1,
                grade: &|found| judge.grade(cid, found, true).0,
            };
            let mut all = Matches::default();
            let mut any = false;
            for (glob, depth) in &entries.dirs {
                let found = r.dirs(std::slice::from_ref(glob), &hold);
                all.escaped.extend(found.escaped);
                all.more += found.more;
                any |= !found.objects.is_empty();
                dirs.extend(found.objects.into_iter().map(|found| {
                    let rank = glob_rank(glob, is_roots(r, &found.path));
                    (cid, *depth, rank, found)
                }));
            }
            searches.push((all, any));
            missed(&class.id);
        }
        (dirs, searches)
    };
    let claim_dirs = |judge: &Judge, found: Vec<(u32, u32, Rank, Found)>| {
        let mut dirs: Claims<InodeKey, u32> = Claims::new(self_cid);
        let own_dirs = self_cid
            .iter()
            .flat_map(|cid| self_dirs.iter().map(|d| (*cid, d)));
        for (cid, found) in own_dirs {
            dirs.claim(found.key, own(cid, TREE_DEPTH, found.clone()));
        }
        for (cid, depth, rank, found) in found {
            let (key, home) = (found.key, r.home_of(&found.path));
            let judged = judge.judge(cid, found, true);
            dirs.claim(key, Row::new(cid, depth, rank, home, judged));
        }
        dirs
    };
    // Which directories are held without a link comes first, then those that a
    // link of their owner gives a class, then all links are judged by both.
    // The third step needs no search: it changes the grade of no path that the
    // second one goes by.
    let mut judge = Judge {
        classes: &classes,
        firm: BTreeMap::new(),
        non_members: Claims::new(None),
    };
    let firm = claim_dirs(&judge, dirs_by(&judge).0).settle().owner;
    judge.firm = firm
        .into_iter()
        .filter(|(_, row)| row.found().route != Route::Link)
        .map(|(key, row)| (key, (row.cid, row.value, None)))
        .collect();
    let (found, searches) = dirs_by(&judge);
    let by_owner = |found: &Found| found.link.is_some() && Grade::new(found, true).own;
    let linked: BTreeSet<InodeKey> = found
        .iter()
        .filter(|(.., found)| by_owner(found))
        .map(|(.., found)| found.key)
        .collect();
    let to_linked = found
        .iter()
        .filter(|(.., found)| linked.contains(&found.key));
    let to_linked = to_linked.cloned().collect();
    let to_linked = claim_dirs(&judge, to_linked).settle().owner.into_iter();
    let to_linked = to_linked.filter(|(_, row)| by_owner(row.found()));
    judge.firm.extend(to_linked.map(|(key, row)| {
        let by = row.found().link.as_ref().and_then(|link| link.by);
        (key, (row.cid, row.value, by))
    }));
    let dirs = claim_dirs(&judge, found);

    // What `r` only counted: the class, the map, whether it is excluded
    // files, and how many.
    let mut not_held: Vec<(&str, (&'static str, usize), bool, usize)> = Vec::new();
    for ((cid, class), entries) in (1..).zip(&classes).zip(&entries) {
        if v2 && !entries.exclude.is_empty() && !entries.dirs.is_empty() {
            let (files, more) = r.excluded_files(&entries.dirs, &entries.exclude, obj_max.1);
            for found in files {
                let (key, home) = ((found.key, cid), r.home_of(&found.path));
                let judged = judge.judge(cid, found, false);
                let row = Row::new(cid, (), Rank::Excluded, home, judged);
                judge.non_members.claim(key, row);
            }
            not_held.push((&class.id, obj_max, true, more));
            missed(&class.id);
        }
    }

    for (((cid, class), entries), (in_dirs, any_dir)) in
        (1..).zip(&classes).zip(&entries).zip(searches)
    {
        let Entries { files, exclude, .. } = entries;
        // The directories where a file that an entry names does not exist.
        let hold = Hold {
            max: named_max.1,
            grade: &|found| judge.grade(cid, found, true).0,
        };
        let absent_in = || {
            let entries = files.iter().filter_map(|entry| entry.rsplit_once('/'));
            entries
                .filter(|(_, name)| v2 && !name.is_empty() && is_literal(name))
                .map(|(parent, name)| {
                    let found = r.dirs_without(&format!("{parent}/"), name, &hold);
                    (parent, name, found)
                })
                .collect::<Vec<_>>()
        };
        // Before the files and again after them: one that is created or
        // removed meanwhile has a row by its key or by its name.
        let before = absent_in();
        let hold = Hold {
            max: obj_max.1,
            grade: &|found| judge.grade(cid, found, false).0,
        };
        let found = r.paths(files, exclude, &hold);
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
        let mut empty = found.objects.is_empty() && class.names.is_empty() && !any_dir;
        let empty_at = warnings.len();
        let escapes = |(path, count)| Warning::SymlinkEscapesHome {
            class: class.id.clone(),
            path,
            count,
        };
        let escaped = found.escaped.into_iter().chain(in_dirs.escaped);
        warnings.extend(escaped.map(escapes));
        not_held.push((&class.id, obj_max, false, found.more));
        not_held.push((&class.id, dir_max, false, in_dirs.more));
        for found in found.objects {
            let (rank, home) = (rank(&found.path), r.home_of(&found.path));
            let judged = judge.judge(cid, found, false);
            objs.claim(judged.found.key, Row::new(cid, (), rank, home, judged));
        }

        if v2 {
            // Names of files that do not exist, in any directory.
            let (mut absent, mut too_long) = (BTreeSet::new(), BTreeSet::new());
            let after = absent_in();
            // A file that did not answer counts as absent.
            let missed = missed(&class.id);
            for (_, name, (_, more)) in &after {
                if name.len() <= NAME_MAX {
                    not_held.push((&class.id, named_max, false, *more));
                }
            }
            for (parent, name, (found, _)) in before.into_iter().chain(after) {
                for dir in found {
                    let mut judged = judge.judge(cid, dir, true);
                    let dir = &mut judged.found;
                    let path = dir.path.join(name);
                    let roots = is_roots(r, &path);
                    if roots && absent.insert(name) && name.len() > NAME_MAX && !missed {
                        errs.push(CheckError::NameTooLong {
                            class: class.id.clone(),
                            name: name.to_string(),
                            max: NAME_MAX,
                        });
                    }
                    if name.len() > NAME_MAX {
                        if (!roots || missed) && too_long.insert(name) {
                            warnings.push(Warning::NameNotGuarded {
                                class: class.id.clone(),
                                name: name.to_string(),
                                max: NAME_MAX,
                            });
                        }
                        continue;
                    }
                    empty = false;
                    // The key is the directory's, wherever a dangling link at
                    // the name itself points.
                    dir.path = path;
                    dir.dirs.insert(0, dir.key);
                    let (rank, home) = (glob_rank(parent, roots), r.home_of(&dir.path));
                    let key = name_key(dir.key, name);
                    names.claim(key, Row::new(cid, (), rank, home, judged));
                }
            }
            if absent.len() > MAX_NAMED_CHILDREN && !missed {
                errs.push(CheckError::TooManyNamedChildren {
                    class: class.id.clone(),
                    count: absent.len(),
                    max: MAX_NAMED_CHILDREN,
                });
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
        missed(&class.id);
    }
    if !errs.is_empty() {
        return Err(PolicyError::Check(errs));
    }

    let (objs, mut dirs, mut names) = (objs.settle(), dirs.settle(), names.settle());
    let non_members = judge.non_members;

    // One warning per class and home, for the same reason as below.
    let mut linked: BTreeMap<(u32, &Path), BTreeSet<&Path>> = BTreeMap::new();
    for row in dirs.owner.values() {
        if row.found().route != Route::Link {
            continue;
        }
        for way in &row.ways {
            if let Some(home) = way.home {
                let paths = linked.entry((row.cid, home)).or_default();
                paths.insert(way.best.found.path.as_path());
            }
        }
    }
    for ((cid, _), paths) in linked {
        warnings.push(Warning::LinkedDirectory {
            class: class_ids[(cid - 1) as usize].clone(),
            count: paths.len(),
            path: paths.first().map(PathBuf::from).unwrap_or_default(),
        });
    }

    let class_name = |cid: u32| {
        let id = class_ids.get((cid - 1) as usize);
        id.map_or(SELF_CLASS, String::as_str).to_string()
    };
    let shared_names = names.shared.iter().map(|(key, claims)| (key.dir, claims));
    let shared = objs.shared.iter().chain(&dirs.shared);
    for (key, claims) in shared.map(|(k, c)| (*k, c)).chain(shared_names) {
        let (first, first_path) = &claims[0];
        for (second, second_path) in &claims[1..] {
            warnings.push(Warning::ObjectInTwoClasses {
                key,
                first: class_name(*first),
                first_path: first_path.clone(),
                second: class_name(*second),
                second_path: second_path.clone(),
            });
        }
    }
    // One warning per pair of classes: others than root decide how many
    // paths there are.
    let mut lost: BTreeMap<(u32, u32), BTreeSet<&Path>> = BTreeMap::new();
    for (cid, kept, path) in objs.lost.iter().chain(&dirs.lost).chain(&names.lost) {
        lost.entry((*cid, *kept)).or_default().insert(path);
    }
    for ((cid, kept), paths) in lost {
        warnings.push(Warning::KeptByOtherClass {
            class: class_name(cid),
            kept: class_name(kept),
            count: paths.len(),
            path: paths.first().map(PathBuf::from).unwrap_or_default(),
        });
    }

    // Links that take what they lead to out of the class of its directory.
    let mut taken: BTreeMap<(u32, u32), BTreeSet<&Path>> = BTreeMap::new();
    let files = objs.owner.values().map(|row| (row.cid, row.best()));
    let in_dirs = dirs.owner.values().map(|row| (row.cid, row.best()));
    let absent = names.owner.values().map(|row| (row.cid, row.best()));
    for (cid, best) in files.chain(in_dirs).chain(absent) {
        if let Some(from) = best.covered {
            let paths = taken.entry((cid, from)).or_default();
            paths.insert(best.found.path.as_path());
        }
    }
    for ((cid, from), paths) in taken {
        warnings.push(Warning::TakenByLink {
            class: class_name(cid),
            from: class_name(from),
            count: paths.len(),
            path: paths.first().map(PathBuf::from).unwrap_or_default(),
        });
    }

    let holder = |found: &Found| {
        walk(&found.dirs, |key| {
            dirs.owner.get(key).map(|row| (row.cid, row.value))
        })
    };
    // An exclude takes a file out of its own class only: one whose walk
    // reaches another class's directory first (the self class's state
    // directory under a user's `/var/lib/**`) stays in that class.
    // `CLASS_EXCLUDED` would end the kernel's lookup before the walk. That goes
    // for each of its paths: a hard link can be in another directory.
    let mut members: BTreeMap<InodeKey, Row<()>> = non_members
        .rows
        .into_iter()
        .flat_map(|((key, _), rows)| rows.into_iter().map(move |row| (key, row)))
        .filter(|(_, row)| {
            let mut holders = row.ways.iter().filter_map(|way| holder(&way.best.found));
            holders.all(|cid| cid == row.cid)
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
            let found = r.paths(&[Pattern::escape(path)], &[], &Hold::first(1));
            let found = found.objects;
            if !missed(&rule.object_class) && found.is_empty() {
                warnings.push(Warning::UntaggedPathMissing {
                    rule: rule.id.clone(),
                    path: path.clone(),
                });
            }
            for found in found {
                let covered = match members.get(&found.key) {
                    Some(row) => row.cid == cid && row.rank() != Rank::Excluded,
                    None => holder(&found) == Some(cid),
                };
                let skipped = |what| Warning::UntaggedPathSkipped {
                    rule: rule.id.clone(),
                    path: path.clone(),
                    what,
                };
                if !covered {
                    warnings.push(skipped(NOT_COVERED));
                    continue;
                }
                match untagged.entry(found.key) {
                    Entry::Vacant(v) => {
                        v.insert((rule.id.as_str(), found.path));
                    }
                    Entry::Occupied(o) if o.get().0 != rule.id => {
                        warnings.push(skipped(OF_ANOTHER_RULE));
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
    let all_read = unread.borrow().is_empty();
    let mut left_out = Vec::new();
    let w = &mut left_out;
    fit(&mut members, obj_max, 0, all_read, &class_ids, w)?;
    fit(&mut dirs.owner, dir_max, 0, all_read, &class_ids, w)?;
    fit(
        &mut names.owner,
        named_max,
        suffix_rows,
        all_read,
        &class_ids,
        w,
    )?;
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
        let excluded = row.rank() == Rank::Excluded;
        obj_class.push((key, if excluded { CLASS_EXCLUDED } else { row.cid }));
        obj_paths.push((key, row.found().path.clone()));
    }
    let mut dir_paths: BTreeMap<InodeKey, PathBuf> = dirs
        .owner
        .iter()
        .map(|(key, row)| (*key, row.found().path.clone()))
        .collect();
    for (key, row) in &names.owner {
        if let Some(dir) = row.found().path.parent() {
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
        missed("launch_guard");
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
        }
        missed(&rule.object_class);
        if untagged_rule {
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
    for (class, dirs) in unread.into_inner() {
        warnings.push(Warning::NotRead {
            class,
            count: dirs.len(),
            path: dirs.into_iter().next().unwrap_or_default(),
        });
    }
    for (map, count, max) in [
        ("RULES", sets.len(), RULES_MAX - BUILT_IN_RULE_SETS),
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
        let unplaced = unplaced_rules(&sets, wire_id(rule_ids.len()));
        sets.insert(CLASS_UNPLACED, unplaced);
        rule_ids.push(UNPLACED_RULE.into());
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
mod random;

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
        r.each_child(&[("~/t/".into(), 2)], &|_| false, |path, at, _, _, _| {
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
        let found: Vec<_> = listed.iter().map(|at| r.listed(at)).collect();
        let keys: Vec<_> = found.iter().map(|f| Some(f.as_ref()?.key)).collect();
        assert_eq!(keys, [None, None, Some(key(&a.join("z")))]);
    }

    /// What takes the place of a directory after `dirs` found it is not
    /// searched for excluded files.
    #[test]
    fn a_directory_is_listed_only_if_it_is_the_one_found() {
        let (dir, r) = homes();
        let t = dir.path().join("a/t");
        for name in ["gone", "kept", "moved", "replaced"] {
            fs::create_dir(t.join(name)).unwrap();
        }
        let mut found = r.dirs(&["~/t/*/".into()], &Hold::first(9)).objects;
        found.sort_by(|a, b| a.path.cmp(&b.path));
        fs::remove_dir(t.join("gone")).unwrap();
        fs::rename(t.join("moved"), t.join("to")).unwrap();
        symlink("to", t.join("moved")).unwrap();
        fs::rename(t.join("replaced"), t.join("old")).unwrap();
        symlink(dir.path().join("b/t"), t.join("replaced")).unwrap();
        let at: Vec<_> = found.iter().map(|dir| r.still_at(dir)).collect();
        assert_eq!(at, [None, Some(t.join("kept")), Some(t.join("to")), None]);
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
        let got: Vec<_> = got.iter().map(|f| (f.path.clone(), f.key)).collect();
        assert_eq!(got, [(t.join("x.pub"), key(&t.join("x.pub")))]);
    }

    /// Cases a test cannot make on disk without being root.
    #[test]
    fn who_can_replace_an_entry() {
        const FILE: u32 = 0o100_644;
        const DIR: u32 = 0o040_755;
        const LINK: u32 = 0o120_777;
        for (dir, entry, want) in [
            ((0, 0o040_755), (1000, FILE), true),
            ((1000, 0o040_755), (0, DIR), false),
            ((0, 0o040_775), (0, DIR), false),
            // `/nix/store`: its group can add entries, not replace root's.
            ((0, 0o041_775), (0, DIR), true),
            ((0, 0o041_775), (0, LINK), true),
            ((0, 0o041_775), (0, FILE), false),
            ((0, 0o041_775), (1000, DIR), false),
            // `/tmp`: a link of root's can come from anywhere.
            ((0, 0o041_777), (0, LINK), false),
            ((0, 0o041_777), (0, DIR), true),
        ] {
            assert_eq!(only_root_changes(dir, entry), want, "{dir:?} {entry:?}");
        }
    }
}
