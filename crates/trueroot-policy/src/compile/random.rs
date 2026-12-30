//! Random trees and policies, against the rule the accounting must keep and
//! against a slow model of it.
//!
//! The rule: whatever names, links, files or directories other users add, a
//! file that a class guards without them stays in that class. It loses its row
//! only to the equal share of its own home, and a collision never costs a row
//! that the owner's own path gives. [`Case::permitted`] lists what the
//! documentation excepts.
//!
//! The test runs as one user, so [`Owners`] says whose each file is.
//!
//! `SEED=n` runs one case, `CASES=n` the first `n`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::os::unix::fs::symlink;

use super::*;

const V: u32 = 1001;
const W: u32 = 1002;
/// The one whose additions must cost the others nothing.
const OTHER: u32 = 1003;

/// Whose each file, directory and link is, by inode number. What is not in it
/// is root's.
#[derive(Clone, Default)]
pub(super) struct Owners {
    top: PathBuf,
    uids: BTreeMap<u64, u32>,
}

impl Owners {
    fn uid(&self, path: &Path) -> u32 {
        let ino = fs::symlink_metadata(path).unwrap().ino();
        self.uids.get(&ino).copied().unwrap_or(0)
    }

    /// `found` as it is with these owners. Goes along the path by names.
    pub(super) fn see(&self, found: Found) -> Found {
        let Ok(rest) = found.path.strip_prefix(&self.top) else {
            return found;
        };
        let key = |path: &Path| InodeKey {
            dev: found.key.dev,
            ino: fs::symlink_metadata(path).unwrap().ino(),
        };
        let above = |path: &Path| -> Vec<InodeKey> {
            let dirs = path.ancestors().skip(1);
            dirs.take(DIR_WALK_DEPTH as usize).map(key).collect()
        };
        let mut at = self.top.clone();
        let mut left: Vec<OsString> = rest.iter().rev().map(OsString::from).collect();
        let (mut route, mut uids, mut link_dirs) = (Route::Root, Vec::new(), Vec::new());
        while let Some(name) = left.pop() {
            if name == ".." {
                at.pop();
                continue;
            }
            if self.uid(&at) != 0 {
                route = route.min(Route::InPlace);
            }
            at.push(name);
            if !at.is_symlink() {
                continue;
            }
            if route != Route::Root {
                if route != Route::Link {
                    link_dirs = above(&at);
                }
                route = Route::Link;
                uids.push(self.uid(&at));
            }
            let target = fs::read_link(&at).unwrap();
            at.pop();
            let target = match target.strip_prefix(&self.top) {
                Ok(rest) => {
                    at.clone_from(&self.top);
                    rest.to_path_buf()
                }
                Err(_) => target,
            };
            left.extend(target.iter().rev().map(OsString::from));
        }
        assert_eq!(key(&at), found.key);
        let within = at.strip_prefix(&self.top).unwrap().iter().count();
        assert!(found.dirs.starts_with(&above(&at)[..within.min(4)]));
        let mut dirs = at.ancestors().skip(1);
        let to_roots = dirs.all(|d| !d.starts_with(&self.top) || self.uid(d) == 0);
        let link = LinkInfo {
            dirs: link_dirs,
            own: uids.iter().all(|&uid| uid == self.uid(&at)),
            by: uids
                .first()
                .copied()
                .filter(|&by| uids == vec![by; uids.len()]),
            to_roots,
        };
        Found {
            route,
            link: (route == Route::Link).then_some(link),
            ..found
        }
    }

    pub(super) fn root_only(&self, path: &Path) -> bool {
        let mut dirs = path.ancestors().skip(1);
        !path.is_symlink()
            && dirs.all(|d| {
                !d.starts_with(&self.top)
                    || fs::symlink_metadata(d).is_ok_and(|m| m.is_dir()) && self.uid(d) == 0
            })
    }
}

/// splitmix64: the same cases on every machine.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

struct Tree {
    dir: tempfile::TempDir,
    owners: Owners,
    /// Every path made, and whether it is a directory.
    paths: Vec<(PathBuf, bool)>,
    /// What was done, for the message of a failure.
    log: String,
}

const DIRS: &[&str] = &["app", "keys", "d", "up"];
const FILES: &[&str] = &[".env", "x.pub", "f", "key"];

impl Tree {
    /// Homes `a`, `v` and `v/n`, and directories of each user in none. The
    /// paths of [`OTHER`] sort before and after those of the others.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let top = fs::canonicalize(dir.path()).unwrap();
        let mut tree = Self {
            dir,
            owners: Owners {
                top,
                ..Owners::default()
            },
            paths: Vec::new(),
            log: String::new(),
        };
        for (path, uid) in [
            ("srv", 0),
            ("srv/r", 0),
            ("srv/r/app", 0),
            ("srv/r/app/up", OTHER),
            ("srv/a", OTHER),
            ("srv/v", V),
            ("srv/w", W),
            ("srv/z", OTHER),
            ("home", 0),
            ("home/a", OTHER),
            ("home/v", V),
            ("home/v/n", V),
        ] {
            let path = tree.top().join(path);
            fs::create_dir(&path).unwrap();
            tree.add(path, true, uid);
        }
        tree
    }

    fn top(&self) -> &Path {
        &self.owners.top
    }

    fn homes(&self) -> Vec<PathBuf> {
        let homes = ["home/a", "home/v", "home/v/n"];
        homes.map(|h| self.top().join(h)).to_vec()
    }

    fn add(&mut self, path: PathBuf, is_dir: bool, uid: u32) {
        let ino = fs::symlink_metadata(&path).unwrap().ino();
        self.owners.uids.insert(ino, uid);
        self.paths.push((path, is_dir));
    }

    fn link(&mut self, path: PathBuf, to: &Path, uid: u32) {
        if path.symlink_metadata().is_ok() {
            return;
        }
        let _ = write!(self.log, "\n{uid} {} -> {}", path.display(), to.display());
        symlink(to, &path).unwrap();
        self.add(path, to.is_dir(), uid);
    }

    /// More names for files of the users, each in another directory of theirs.
    /// Returns those directories.
    fn second_names(&mut self, r: &mut Random) -> Vec<PathBuf> {
        let mut at = Vec::new();
        for uid in [V, W] {
            let own = self
                .paths
                .iter()
                .filter(|(p, _)| !p.is_symlink() && self.owners.uid(p) == uid);
            let (dirs, files): (Vec<_>, Vec<_>) = own.cloned().partition(|(_, is_dir)| *is_dir);
            for (file, _) in files {
                let dir = &r.pick(&dirs).0;
                let path = dir.join(file.file_name().unwrap());
                if path.symlink_metadata().is_err() {
                    let _ = write!(self.log, "\n{uid} {} = {}", path.display(), file.display());
                    fs::hard_link(file, &path).unwrap();
                    self.paths.push((path, false));
                    at.push(dir.clone());
                }
            }
        }
        at
    }

    /// Some files of the users are root's, in directories that stay theirs.
    fn give_to_root(&mut self, r: &mut Random) {
        let files = self.paths.iter().filter(|(p, is_dir)| {
            !is_dir && !p.is_symlink() && [V, W].contains(&self.owners.uid(p))
        });
        for (file, _) in files.cloned().collect::<Vec<_>>() {
            if r.one_in(3) {
                let _ = write!(self.log, "\n0 owns {}", file.display());
                let ino = fs::symlink_metadata(&file).unwrap().ino();
                self.owners.uids.insert(ino, 0);
            }
        }
    }

    /// A user's own links to files and directories of theirs further down.
    fn own_links(&mut self, r: &mut Random) {
        let (at, uid) = *r.pick(&[("srv/v", V), ("srv/w", W), ("home/v", V)]);
        let at = self.top().join(at);
        for name in ["d", "up"] {
            let dir = at.join(name);
            if fs::create_dir(&dir).is_ok() {
                let _ = write!(self.log, "\n{uid} {}", dir.display());
                self.add(dir.clone(), true, uid);
            }
            let file = dir.join("key");
            fs::write(&file, "").unwrap();
            let _ = write!(self.log, "\n{uid} {}", file.display());
            self.add(file.clone(), false, uid);
            if name == "d" {
                self.link(at.join(".env"), &file, uid);
            } else {
                self.link(at.join("keys"), &dir, uid);
            }
        }
    }

    /// [`OTHER`] fills one of their directories.
    fn crowd(&mut self, r: &mut Random) {
        let at = self.top().join(r.pick(&["srv/a", "srv/z", "home/a"]));
        let is_dir = r.one_in(2);
        let _ = write!(self.log, "\n{OTHER} {} * 25: {is_dir}", at.display());
        for i in 0..25 {
            let path = at.join(format!("b{i:02}"));
            if is_dir {
                let _ = fs::create_dir(&path);
            } else {
                let _ = fs::File::create_new(&path);
            }
            self.add(path, is_dir, OTHER);
        }
    }

    /// [`OTHER`] adds a link like what someone else has: with its name, as
    /// far down, to the same object.
    fn second_link(&mut self, r: &mut Random) {
        let of_others = self.paths.iter().map(|(p, _)| p);
        let of_others = of_others.filter(|p| self.owners.uid(p) != OTHER);
        let links_only = r.one_in(2);
        let of_others = of_others.filter(|p| !links_only || p.is_symlink());
        let of_others: Vec<_> = of_others.cloned().collect();
        if of_others.is_empty() {
            return;
        }
        let link = r.pick(&of_others);
        let far = |p: &Path| p.iter().count();
        let dirs = self.paths.iter().filter(|(p, is_dir)| {
            *is_dir && !p.is_symlink() && self.owners.uid(p) == OTHER && far(p) + 1 == far(link)
        });
        let dirs: Vec<_> = dirs.map(|(p, _)| p.clone()).collect();
        if !dirs.is_empty() {
            let path = r.pick(&dirs).join(link.file_name().unwrap());
            self.link(path, &fs::canonicalize(link).unwrap(), OTHER);
        }
    }

    /// `uid` adds something in a directory of theirs.
    fn act(&mut self, r: &mut Random, uid: u32) {
        let mine = |t: &Self, dirs: bool| -> Vec<PathBuf> {
            let of = t
                .paths
                .iter()
                .filter(|(p, is_dir)| *is_dir == dirs && !p.is_symlink() && t.owners.uid(p) == uid);
            of.map(|(p, _)| p.clone()).collect()
        };
        // Root's: not where only the directories of the users are.
        let mut dirs = mine(self, true);
        dirs.retain(|d| uid != 0 || d.starts_with(self.top().join("srv/r")));
        let at = r.pick(&dirs).clone();
        // For OTHER more of the links.
        let what = match r.below(20) {
            5..10 if uid == OTHER => 11,
            what => what,
        };
        let depth = at.strip_prefix(self.top()).unwrap().iter().count();
        // What a link leads to: for OTHER mostly something of the others, for
        // those mostly something of their own, with a name that fits.
        let mut targets = self.paths.clone();
        if !r.one_in(5) {
            targets.retain(|(p, _)| (self.owners.uid(p) == uid) != (uid == OTHER));
        }
        let (mut to, to_dir) = r.pick(&targets).clone();
        let name = if what < 5 || (11..19).contains(&what) && to_dir {
            *r.pick(DIRS)
        } else {
            *r.pick(FILES)
        };
        let path = at.join(name);
        if what < 19 && path.symlink_metadata().is_ok() {
            return;
        }
        let _ = write!(self.log, "\n{uid} {}", path.display());
        match what {
            0..5 if depth < 6 => {
                fs::create_dir(&path).unwrap();
                self.add(path, true, uid);
            }
            0..10 => {
                fs::write(&path, "").unwrap();
                self.add(path, false, uid);
            }
            // The kernel lets others link only to their own files.
            10 => {
                let files = mine(self, false);
                if files.is_empty() {
                    return;
                }
                let to = r.pick(&files).clone();
                let _ = write!(self.log, " = {}", to.display());
                fs::hard_link(to, &path).unwrap();
                self.paths.push((path, false));
            }
            11..19 => {
                if r.one_in(2) {
                    let up = "../".repeat(depth);
                    to = Path::new(&up).join(to.strip_prefix(self.top()).unwrap());
                }
                let _ = write!(self.log, " -> {}", to.display());
                symlink(to, &path).unwrap();
                let Ok(meta) = fs::metadata(&path) else {
                    // It leads to itself.
                    fs::remove_file(&path).unwrap();
                    return;
                };
                self.add(path, meta.is_dir(), uid);
            }
            // More than the small maps hold.
            _ => {
                let is_dir = r.one_in(3);
                let links = r.one_in(2);
                let _ = write!(self.log, " * 25: {is_dir} {links} {}", to.display());
                for i in 0..25 {
                    let path = at.join(format!("b{i:02}"));
                    if path.symlink_metadata().is_ok() {
                        return;
                    }
                    if links {
                        symlink(&r.pick(&targets).0, &path).unwrap();
                        self.owners
                            .uids
                            .insert(path.symlink_metadata().unwrap().ino(), uid);
                    } else if is_dir {
                        fs::create_dir(&path).unwrap();
                        self.add(path, true, uid);
                    } else {
                        fs::write(&path, "").unwrap();
                        self.add(path, false, uid);
                    }
                }
            }
        }
    }

    fn resolver(&self) -> FsResolver {
        let mut r = FsResolver::new(self.homes()).unwrap();
        r.owners = Some(self.owners.clone());
        r
    }
}

/// With `excludes` the first class leaves something out.
fn random_policy(r: &mut Random, top: &Path, nested: bool, excludes: bool) -> String {
    const PATHS: &[&str] = &[
        "T/srv/*/.env",
        "T/srv/*/app/.env",
        "T/srv/v/app/.env",
        "T/srv/*/*",
        "T/srv/*/keys/*",
        "T/srv/r/app/*",
        "T/srv/*/keys/",
        "T/srv/*/*/",
        "T/srv/*/app/**",
        "T/srv/v/**",
        "T/srv/r/app/**",
        "T/srv/w/app/",
        "T/home/*/*",
        "T/home/*/*/",
        "~/.env",
        "~/app/*",
        "~/*/f",
        "~/*",
        "~/keys/",
        "~/app/",
        "~/app/**",
        "~/*/",
        "~/d/**",
        "~/**",
    ];
    const TREES: &[&str] = &["T/srv/v/**", "T/srv/w/**", "~/**"];
    const NAMES: &[&str] = &["T/srv/*/.env", "T/srv/*/*", "~/.env", "~/*"];
    const HOOKS: &[&str] = &[
        "\"file_open\"",
        "\"write\"",
        "\"write\", \"namespace\"",
        "\"write\", \"inode_link\"",
        "\"file_open\", \"write\"",
    ];
    const EXCLUDE: &[&str] = &["*.pub", "~/app/f", "T/srv/a/*/key", "key"];
    let mut src = "version = 2\n".to_string();
    // With `nested` a class for all of a place, and one for some names there.
    for (i, id) in ["c", "a", "b"].iter().take(2 + r.below(2)).enumerate() {
        let mut paths = BTreeSet::new();
        for _ in 0..=r.below(3) {
            paths.insert(*r.pick(PATHS));
        }
        if nested && i < 2 {
            paths.insert(*r.pick([TREES, NAMES][i]));
        }
        let exclude = excludes && i == 0 || r.one_in(3);
        let exclude: Vec<_> = exclude.then(|| *r.pick(EXCLUDE)).into_iter().collect();
        let _ = write!(
            src,
            "[[object_class]]\nid = \"{id}\"\nhooks = [{}]\npaths = {:?}\nexclude = {exclude:?}\n",
            r.pick(HOOKS),
            Vec::from_iter(paths),
        );
    }
    src.replace("T/", &format!("{}/", top.display()))
}

// ------------------------------------------------------------- the slow model

/// One path that leads one class to one object.
#[derive(Clone, Debug)]
struct Claim<K> {
    key: K,
    cid: u32,
    depth: u32,
    rank: Rank,
    home: Option<PathBuf>,
    path: PathBuf,
    found: Found,
    /// Route, does not give way, by the owner of what it leads to.
    grade: (Route, bool, bool),
    /// Not one of those a search holds only up to a maximum.
    all: bool,
}

/// The claims of the class that has an object.
type Rows<K> = BTreeMap<K, Vec<Claim<K>>>;
type Name = (InodeKey, String);

#[derive(Debug, Default)]
struct Model {
    objs: Rows<InodeKey>,
    dirs: Rows<InodeKey>,
    names: Rows<Name>,
    /// The same three before they were cut to what the maps hold.
    uncut: (Rows<InodeKey>, Rows<InodeKey>, Rows<Name>),
    /// Files the class excludes.
    excluded: BTreeSet<InodeKey>,
    /// Of every class, before one has the object.
    file_claims: Vec<Claim<InodeKey>>,
    dir_claims: Vec<Claim<InodeKey>>,
    name_claims: Vec<Claim<Name>>,
}

fn best<K>(claims: &[Claim<K>]) -> (Route, bool, bool) {
    claims.iter().map(|c| c.grade).max().unwrap()
}

/// How deep the class reaches: what the best paths say.
fn depth<K>(claims: &[Claim<K>]) -> u32 {
    let trust = |c: &Claim<K>| match c.grade {
        (Route::Link, true, true) => (Route::InPlace, true),
        (route, stays, _) => (route, stays),
    };
    claims.iter().map(|c| (trust(c), c.depth)).max().unwrap().1
}

/// The first `max` objects of each home that wildcards find.
fn first<K: Ord + Clone>(claims: Vec<Claim<K>>, max: usize) -> Vec<Claim<K>> {
    let all: BTreeSet<_> = claims
        .iter()
        .filter(|c| c.all)
        .map(|c| c.path.clone())
        .collect();
    let (mut out, wild): (Vec<_>, Vec<_>) = claims.into_iter().partition(|c| c.all);
    let mut homes: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for claim in wild.into_iter().filter(|c| !all.contains(&c.path)) {
        homes.entry(claim.home.clone()).or_default().push(claim);
    }
    for mut claims in homes.into_values() {
        claims.sort_by_key(|c| (Reverse(c.grade), c.path.clone()));
        let mut seen = BTreeSet::new();
        claims.retain(|c| seen.insert(c.key.clone()));
        out.extend(claims.into_iter().take(max));
    }
    out
}

/// One class for each object: of those with a path that stays, the one with
/// the best one; none if two have it.
fn settle<K: Ord + Clone>(claims: &[Claim<K>]) -> Rows<K> {
    let mut objects: BTreeMap<K, BTreeMap<u32, Vec<Claim<K>>>> = BTreeMap::new();
    for c in claims {
        let classes = objects.entry(c.key.clone()).or_default();
        classes.entry(c.cid).or_default().push(c.clone());
    }
    let mut out = Rows::new();
    for (key, mut classes) in objects {
        classes.retain(|_, claims| best(claims).1);
        let grade = classes.values().map(|claims| best(claims)).max();
        classes.retain(|_, claims| Some(best(claims)) == grade);
        if classes.len() == 1 {
            out.extend(classes.into_values().map(|claims| (key.clone(), claims)));
        }
    }
    out
}

fn holder<'a>(
    dirs: impl IntoIterator<Item = &'a InodeKey>,
    rows: &Rows<InodeKey>,
) -> Option<(u32, InodeKey)> {
    let mut up = (1..=4).zip(dirs);
    up.find_map(|(level, key)| {
        let claims = rows.get(key).filter(|claims| depth(claims) >= level)?;
        Some((claims[0].cid, *key))
    })
}

struct Slow<'a> {
    policy: &'a Policy,
    r: &'a FsResolver,
    bounds: Bounds,
    firm: Rows<InodeKey>,
    /// The directories that a class holds by a link of their owner.
    linked: Rows<InodeKey>,
    excluded: BTreeSet<(InodeKey, u32)>,
}

impl Slow<'_> {
    fn is_roots(&self, path: &Path) -> bool {
        self.r.home_of(path).is_none() && self.r.root_only(path)
    }

    fn grade(&self, cid: u32, found: &Found, inside: bool) -> (Route, bool, bool) {
        let Some(link) = &found.link else {
            return (found.route, true, true);
        };
        let mut dirs = found.dirs.clone();
        if inside {
            dirs.insert(0, found.key);
        }
        // A link of someone who owns neither the file nor the directory takes
        // nothing out of what the directory's owner linked.
        let by = |c: &Claim<InodeKey>| c.found.link.as_ref().and_then(|link| link.by);
        let others = |claims: &[Claim<InodeKey>]| {
            let mut own = claims.iter().filter(|c| c.grade == best(claims));
            !link.own && own.all(|c| link.by.is_none() || by(c) != link.by)
        };
        let nearest = (1..=4).zip(&dirs).find_map(|(level, key)| {
            let linked = self.linked.get(key).filter(|claims| others(claims));
            let claims = self.firm.get(key).or(linked)?;
            (depth(claims) >= level).then(|| (claims[0].cid, linked.is_some()))
        });
        let stays = match nearest {
            None => true,
            Some((kept, _)) if kept == cid => true,
            Some((kept, _)) if self.excluded.contains(&(found.key, kept)) => true,
            Some((_, true)) => false,
            Some((kept, _)) => {
                let hooks = classes(self.policy)[kept as usize - 1].hook_set();
                let beside = holder(&link.dirs, &self.firm).is_some_and(|h| h.0 == kept);
                let own = link.own && !hooks.contains(&Hook::InodeLink);
                !link.to_roots && !hooks.contains(&Hook::FileOpen) && (beside || own)
            }
        };
        let roots = link.to_roots && link.by == Some(0);
        (found.route, stays, link.own && !roots)
    }

    /// What `glob` matches, as claims with the key of the object.
    fn claims(&self, cid: u32, glob: &str, depth: u32, exclude: &[String]) -> Vec<Claim<InodeKey>> {
        let dirs = glob.ends_with('/');
        let mut out = Vec::new();
        for (pattern, home) in self.r.expand(glob) {
            for path in glob::glob_with(&pattern, MATCH).unwrap().flatten() {
                let path: PathBuf = path.components().collect();
                let Ok(real) = fs::canonicalize(&path) else {
                    continue;
                };
                let kind = if dirs { real.is_dir() } else { real.is_file() };
                let excluded = exclude.iter().any(|x| {
                    let name = path.file_name().unwrap().to_str().unwrap();
                    let matches = |(p, _): (String, _)| Pattern::new(&p).unwrap();
                    if x.contains('/') {
                        let mut all = self.r.expand(x).into_iter().map(matches);
                        all.any(|p| p.matches_path_with(&path, MATCH))
                    } else {
                        Pattern::new(x).unwrap().matches_with(name, MATCH)
                    }
                });
                if !kind || excluded || home.is_some_and(|h| !real.starts_with(h)) {
                    continue;
                }
                let key = fsid::inode_key_for(&real).unwrap();
                let up = real.ancestors().skip(1).take(4);
                let found = Found {
                    dirs: up.map(|d| fsid::inode_key_for(d).unwrap()).collect(),
                    ..Found::new(&path, key)
                };
                let owners = self.r.owners.as_ref().unwrap();
                let found = owners.see(found);
                let rank = match () {
                    () if self.is_roots(&path) => Rank::Root,
                    () if is_literal(glob) => Rank::Literal,
                    () => Rank::Found,
                };
                out.push(Claim {
                    key,
                    cid,
                    depth,
                    rank,
                    home: self.r.home_of(&path).map(PathBuf::from),
                    grade: self.grade(cid, &found, dirs),
                    path,
                    found,
                    all: rank != Rank::Found,
                });
            }
        }
        out
    }

    fn dirs(&self) -> Vec<Claim<InodeKey>> {
        let mut out = Vec::new();
        for (cid, _, dirs, _) in entries(self.policy) {
            for (glob, depth) in dirs {
                out.extend(first(self.claims(cid, &glob, depth, &[]), self.bounds[1].1));
            }
        }
        out
    }

    fn files(&self) -> Vec<Claim<InodeKey>> {
        let mut out = Vec::new();
        for (cid, files, _, exclude) in entries(self.policy) {
            let claims = files
                .iter()
                .flat_map(|glob| self.claims(cid, glob, 0, &exclude));
            out.extend(first(claims.collect(), self.bounds[0].1));
        }
        out
    }

    fn names(&self) -> Vec<Claim<Name>> {
        let mut out = Vec::new();
        for (cid, files, ..) in entries(self.policy) {
            for (parent, name) in files.iter().filter_map(|f| f.rsplit_once('/')) {
                if !is_literal(name) {
                    continue;
                }
                let mut dirs = self.claims(cid, &format!("{parent}/"), 0, &[]);
                dirs.retain(|c| !c.path.join(name).is_file());
                out.extend(first(dirs, self.bounds[2].1).into_iter().map(|c| {
                    let path = c.path.join(name);
                    let roots = self.is_roots(&path);
                    Claim {
                        key: (c.key, name.to_string()),
                        cid,
                        depth: 0,
                        rank: match c.rank {
                            _ if roots => Rank::Root,
                            // A link of root's to a directory of others.
                            Rank::Root if is_literal(parent) => Rank::Literal,
                            Rank::Root => Rank::Found,
                            rank => rank,
                        },
                        home: self.r.home_of(&path).map(PathBuf::from),
                        path,
                        found: c.found,
                        grade: c.grade,
                        all: c.all,
                    }
                }));
            }
        }
        out
    }
}

fn classes(p: &Policy) -> Vec<&ObjectClass> {
    let mut classes: Vec<_> = p.object_class.iter().collect();
    classes.sort_by_key(|c| &c.id);
    classes
}

/// Class id, file entries, directory entries with their depth, `exclude`.
type ClassEntries = (u32, Vec<String>, Vec<(String, u32)>, Vec<String>);

fn entries(p: &Policy) -> Vec<ClassEntries> {
    let entries = (1..).zip(classes(p)).map(|(cid, class)| {
        let (mut files, mut dirs) = (Vec::new(), Vec::new());
        for entry in &class.paths {
            if let Some(dir) = entry.strip_suffix("**") {
                dirs.push((dir.to_string(), 4));
            } else if entry.ends_with('/') {
                dirs.push((entry.clone(), 1));
            } else {
                files.push(entry.clone());
            }
        }
        (cid, files, dirs, class.exclude.clone())
    });
    entries.collect()
}

/// The place of each object in the queue: the best over its homes.
fn turns<K: Ord + Clone>(rows: &Rows<K>) -> BTreeMap<K, (Rank, usize, Option<PathBuf>)> {
    let mut queues: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for (key, claims) in rows {
        let mut homes: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for c in claims {
            let place = (c.rank, Reverse(c.grade), c.path.clone());
            homes.entry(c.home.clone()).or_default().push(place);
        }
        for (home, places) in homes {
            let place = places.into_iter().min().unwrap();
            let queue = queues.entry((place.0, home)).or_default();
            queue.push((place, key.clone()));
        }
    }
    let mut out: BTreeMap<K, (Rank, usize, Option<PathBuf>)> = BTreeMap::new();
    for ((rank, home), mut queue) in queues {
        queue.sort();
        for (turn, (_, key)) in queue.into_iter().enumerate() {
            let at = (rank, turn, home.clone());
            let old = out.entry(key).or_insert_with(|| at.clone());
            if at < *old {
                *old = at;
            }
        }
    }
    out
}

/// Takes out what does not fit; false if what is root's does not.
fn cut<K: Ord + Clone>(rows: &mut Rows<K>, max: usize) -> bool {
    let rank = |claims: &Vec<Claim<K>>| claims.iter().map(|c| c.rank).min();
    let roots = rows
        .values()
        .filter(|c| rank(c) == Some(Rank::Root))
        .count();
    if roots > max - 16 {
        return false;
    }
    let mut order: Vec<_> = turns(rows).into_iter().map(|(k, at)| (at, k)).collect();
    order.sort();
    for (_, key) in order.into_iter().skip(max) {
        rows.remove(&key);
    }
    true
}

fn slow(policy: &Policy, r: &FsResolver, bounds: Bounds) -> Option<Model> {
    let mut slow = Slow {
        policy,
        r,
        bounds,
        firm: Rows::new(),
        linked: Rows::new(),
        excluded: BTreeSet::new(),
    };
    let mut firm = settle(&slow.dirs());
    firm.retain(|_, claims| best(claims).0 != Route::Link);
    slow.firm = firm;
    let mut dir_claims = slow.dirs();
    let mut linked = settle(&dir_claims);
    linked.retain(|_, claims| matches!(best(claims), (Route::Link, _, true)));
    slow.linked = linked;
    for c in &mut dir_claims {
        c.grade = slow.grade(c.cid, &c.found, true);
    }
    let mut dirs = settle(&dir_claims);
    // Which files are excluded is not modelled: it is what the resolver says.
    let mut out_of = Vec::new();
    for (cid, _, dirs, exclude) in entries(policy) {
        if exclude.is_empty() || dirs.is_empty() {
            continue;
        }
        for found in r.excluded_files(&dirs, &exclude, bounds[0].1).0 {
            slow.excluded.insert((found.key, cid));
            out_of.push(Claim {
                key: found.key,
                cid,
                depth: 0,
                rank: Rank::Excluded,
                home: r.home_of(&found.path).map(PathBuf::from),
                path: found.path.clone(),
                grade: (found.route, true, true),
                found,
                all: false,
            });
        }
    }
    let (file_claims, name_claims) = (slow.files(), slow.names());
    let (mut objs, mut names) = (settle(&file_claims), settle(&name_claims));
    let mut excluded: Rows<InodeKey> = Rows::new();
    let in_other = |c: &Claim<_>| holder(&c.found.dirs, &dirs).is_some_and(|h| h.0 != c.cid);
    let of_others = out_of.iter().filter(|c| in_other(c));
    let of_others: BTreeSet<_> = of_others.map(|c| (c.key, c.cid)).collect();
    for c in out_of {
        if objs.contains_key(&c.key) || of_others.contains(&(c.key, c.cid)) {
            continue;
        }
        let claims = excluded.entry(c.key).or_default();
        claims.retain(|old| old.cid == c.cid);
        claims.push(c);
    }
    let excluded_keys = excluded.keys().copied().collect();
    objs.extend(excluded);
    let uncut = (objs.clone(), dirs.clone(), names.clone());
    let fits =
        cut(&mut objs, bounds[0].1) & cut(&mut dirs, bounds[1].1) & cut(&mut names, bounds[2].1);
    fits.then_some(Model {
        objs,
        dirs,
        names,
        uncut,
        excluded: excluded_keys,
        file_claims,
        dir_claims,
        name_claims,
    })
}

/// The rows of a compiled policy.
#[derive(Debug, Default, PartialEq)]
struct Compiled {
    objs: BTreeMap<InodeKey, u32>,
    dirs: BTreeMap<InodeKey, (u32, u32)>,
    names: BTreeMap<Name, u32>,
}

impl Compiled {
    fn of_policy(c: &CompiledPolicy) -> Self {
        let name = |key: &NameKey| {
            let name = key.name.iter().take_while(|b| **b != 0).copied().collect();
            (key.dir, String::from_utf8(name).unwrap())
        };
        let dir = |d: &DirClass| (d.class_id, d.depth);
        Self {
            objs: c.obj_class.iter().copied().collect(),
            dirs: c.dir_class.iter().map(|(k, d)| (*k, dir(d))).collect(),
            names: c.named.iter().map(|(k, cid)| (name(k), *cid)).collect(),
        }
    }

    fn of_model(m: &Model) -> Self {
        let class = |(key, claims): (&InodeKey, &Vec<Claim<InodeKey>>)| {
            let excluded = m.excluded.contains(key);
            let cid = if excluded {
                CLASS_EXCLUDED
            } else {
                claims[0].cid
            };
            (*key, cid)
        };
        let dirs = m.dirs.iter();
        let names = m.names.iter();
        Self {
            objs: m.objs.iter().map(class).collect(),
            dirs: dirs.map(|(k, c)| (*k, (c[0].cid, depth(c)))).collect(),
            names: names.map(|(k, c)| (k.clone(), c[0].cid)).collect(),
        }
    }

    /// The class the kernel finds for something in `dirs`, and the directory
    /// that has it.
    fn walk(&self, dirs: &[InodeKey]) -> Option<(u32, InodeKey)> {
        let mut up = (1..=4).zip(dirs);
        up.find_map(|(level, key)| {
            let (cid, depth) = self.dirs.get(key)?;
            (*depth >= level).then_some((*cid, *key))
        })
    }

    /// The class and what gives it, `None` for a row of the object's own.
    fn guard(&self, on: &Object) -> Option<(u32, Option<InodeKey>)> {
        let row = match on {
            Object::File(key, _) => self.objs.get(key),
            Object::New(name, dirs) => self.names.get(&(dirs[0], name.clone())),
        };
        match row {
            Some(&CLASS_EXCLUDED) => None,
            Some(&cid) => Some((cid, None)),
            None => self.walk(on.dirs()).map(|(cid, by)| (cid, Some(by))),
        }
    }
}

/// What is guarded: a file, or a name that nothing has yet.
#[derive(Debug)]
enum Object {
    File(InodeKey, Vec<InodeKey>),
    New(String, Vec<InodeKey>),
}

impl Object {
    fn dirs(&self) -> &[InodeKey] {
        match self {
            Self::File(_, dirs) | Self::New(_, dirs) => dirs,
        }
    }
}

// ------------------------------------------------------------------ the cases

const WHOLE: Bounds = [OBJ_CLASS, DIR_CLASS, NAMED];

#[derive(Default, Debug)]
struct Counts {
    cases: usize,
    guarded: usize,
    /// Of these, those that a path of [`OTHER`] leads another class to.
    contested: usize,
    permitted: usize,
    /// Of these, those with another name that the class guards less well.
    named_elsewhere: usize,
    left_out: usize,
    refused: usize,
}

/// One tree at one time, compiled to maps of both sizes.
struct Now {
    whole: Compiled,
    slow: Model,
    small: Option<Compiled>,
    slow_small: Option<Model>,
}

struct Case {
    seed: u64,
    tree: Tree,
    src: String,
    policy: Policy,
    small: Bounds,
}

impl Case {
    fn fail(&self, what: &str) -> ! {
        panic!(
            "SEED={}: {what}\n{}\n{:?}{}",
            self.seed, self.src, self.small, self.tree.log
        );
    }

    fn compile(&self, bounds: Bounds) -> Option<Compiled> {
        let r = self.tree.resolver();
        match compile_to(&self.policy, &r, &SelfPaths::default(), bounds) {
            Ok(c) => Some(Compiled::of_policy(&c)),
            Err(PolicyError::Check(e))
                if matches!(e.as_slice(), [CheckError::TooManyRows { .. }]) =>
            {
                None
            }
            Err(e) => self.fail(&e.to_string()),
        }
    }

    fn now(&self) -> Now {
        let r = self.tree.resolver();
        Now {
            whole: self.compile(WHOLE).unwrap(),
            slow: slow(&self.policy, &r, WHOLE).unwrap(),
            small: self.compile(self.small),
            slow_small: slow(&self.policy, &r, self.small),
        }
    }

    /// The files of the others than [`OTHER`], and a new one in each of their
    /// directories.
    fn objects(&self, names: &BTreeMap<Name, u32>) -> Vec<Object> {
        let mut out = Vec::new();
        let key = |p: &Path| fsid::inode_key_for(p).unwrap();
        for (path, is_dir) in &self.tree.paths {
            let mut up = path.ancestors().take_while(|p| *p != self.tree.top());
            if path.is_symlink() || up.any(|p| self.tree.owners.uid(p) == OTHER) {
                continue;
            }
            let dirs: Vec<_> = path.ancestors().skip(1).take(4).map(key).collect();
            if *is_dir {
                let inside = [vec![key(path)], dirs].concat();
                let named = names.keys().filter(|n| n.0 == inside[0]);
                let absent = named.filter(|n| !path.join(&n.1).is_file());
                out.extend(absent.map(|n| Object::New(n.1.clone(), inside.clone())));
                out.push(Object::New("new".into(), inside));
            } else {
                out.push(Object::File(key(path), dirs));
            }
        }
        out
    }

    /// Whether [`OTHER`] made something on the path.
    fn is_others(&self, found: &Found) -> bool {
        let owners = &self.tree.owners;
        let mut by_name = found.path.ancestors().take_while(|p| *p != self.tree.top());
        let dir = fs::canonicalize(found.path.parent().unwrap()).unwrap();
        by_name.any(|p| owners.uid(p) == OTHER) || owners.uid(&dir) == OTHER
    }

    /// Whether a path of [`OTHER`] leads another class than `cid` to `on` or to
    /// a directory above it.
    fn contested(&self, on: &Object, cid: u32, is: &Now) -> bool {
        let to = |c: &Claim<InodeKey>| match on {
            Object::File(key, _) if c.key == *key => true,
            _ => on.dirs().contains(&c.key),
        };
        let mut claims = is.slow.file_claims.iter().chain(&is.slow.dir_claims);
        claims.any(|c| c.cid != cid && to(c) && self.is_others(&c.found))
    }

    /// Whether the file has a hard link that no directory of the class guards,
    /// or only one that a symlink of someone else leads to, which holds nothing
    /// against other classes: a link to that name is judged by it.
    fn named_elsewhere(&self, on: &Object, cid: u32, was: &Now) -> bool {
        let Object::File(key, _) = on else {
            return false;
        };
        let key_of = |p: &Path| fsid::inode_key_for(p).unwrap();
        let files = self.tree.paths.iter().filter(|(p, _)| !p.is_symlink());
        let mut names = files.map(|(p, _)| p).filter(|p| key_of(p) == *key);
        names.any(|p| {
            let dirs: Vec<_> = p.ancestors().skip(1).take(4).map(key_of).collect();
            let holder = was.whole.walk(&dirs);
            !holder.is_some_and(|(of, by)| {
                let had = best(&was.slow.dirs[&by]);
                of == cid && (had.0 != Route::Link || had.2)
            })
        })
    }

    /// Whether the documentation excepts it that `on`, which `cid` had by
    /// `by`, is in another class now. All need a link of [`OTHER`] to it, or
    /// to a directory between it and `by`, and concern only what the class had
    /// by a link itself, or a directory with no guard on reads where that link
    /// is beside what it leads to. A link to the same thing as the class's own
    /// has to be as good. What the class had by a link of the owner is never
    /// excepted.
    fn permitted(&self, on: &Object, cid: u32, by: Option<InodeKey>, was: &Now, is: &Now) -> bool {
        let had = match (by, on) {
            (Some(by), _) => best(&was.slow.dirs[&by]),
            (None, Object::File(key, _)) => best(&was.slow.objs[key]),
            (None, Object::New(name, dirs)) => best(&was.slow.names[&(dirs[0], name.clone())]),
        };
        let links = |cid2: u32, found: &Found, grade: (Route, bool, bool)| {
            cid2 != cid && grade.0 == Route::Link && grade.1 && self.is_others(found)
        };
        // Only the object that gave the class its guard is contested.
        let as_good = |grade, itself: bool| !itself || had.0 != Route::Link || grade >= had;
        let to_it: Vec<&Found> = match on {
            Object::File(key, _) => {
                let claims = is.slow.file_claims.iter().filter(|c| c.key == *key);
                let claims = claims.filter(|c| links(c.cid, &c.found, c.grade));
                let claims = claims.filter(|c| as_good(c.grade, by.is_none()));
                claims.map(|c| &c.found).collect()
            }
            Object::New(name, dirs) => {
                let claims = is.slow.name_claims.iter();
                let claims = claims.filter(|c| c.key.0 == dirs[0] && c.key.1 == *name);
                let claims = claims.filter(|c| links(c.cid, &c.found, c.grade));
                let claims = claims.filter(|c| as_good(c.grade, by.is_none()));
                claims.map(|c| &c.found).collect()
            }
        };
        // What the owner's own link gives, no link of someone else takes.
        if had.0 == Route::Link && had.2 {
            return false;
        }
        let Some(by) = by else {
            return had.0 == Route::Link && !to_it.is_empty();
        };
        let between = on.dirs().iter().take_while(|k| **k != by).chain([&by]);
        let between: BTreeSet<_> = between.collect();
        let above = is.slow.dir_claims.iter();
        let above = above.filter(|c| between.contains(&c.key) && links(c.cid, &c.found, c.grade));
        let above = above.filter(|c| as_good(c.grade, c.key == by));
        let above: Vec<_> = above.map(|c| &c.found).collect();
        if had.0 == Route::Link {
            return !(to_it.is_empty() && above.is_empty());
        }
        let hooks = classes(&self.policy)[cid as usize - 1].hook_set();
        let mut links = to_it.iter().chain(above.iter().filter(|f| f.key != by));
        !hooks.contains(&Hook::FileOpen)
            && links.any(|found| {
                let link = found.link.as_ref().unwrap();
                !link.to_roots && is.whole.walk(&link.dirs).is_some_and(|w| w.0 == cid)
            })
    }

    /// What was guarded without the additions still is.
    fn check_rule(&self, was: &Now, is: &Now, counts: &mut Counts) {
        for on in self.objects(&was.whole.names) {
            let Some((cid, by)) = was.whole.guard(&on) else {
                continue;
            };
            counts.guarded += 1;
            counts.contested += usize::from(self.contested(&on, cid, is));
            let now = is.whole.guard(&on);
            if now.is_some_and(|g| g.0 == cid) {
                continue;
            }
            // By that name another class can get it, but not none.
            if now.is_some() && by.is_some() && self.named_elsewhere(&on, cid, was) {
                counts.named_elsewhere += 1;
            } else if !self.permitted(&on, cid, by, was, is) {
                let key_of = |p: &PathBuf| fsid::inode_key_for(p).unwrap();
                let at = |key| self.tree.paths.iter().find(|p| key_of(&p.0) == key);
                let (at_dir, by) = (at(on.dirs()[0]), by.and_then(at));
                let now = now.map(|(cid, by)| (cid, by.and_then(at)));
                self.fail(&format!(
                    "{on:?} in {at_dir:?} was in {cid} by {by:?}, now {now:?}"
                ));
            }
            counts.permitted += 1;
        }
        let (Some(old), new) = (&was.small, &is.small) else {
            counts.refused += 1;
            return;
        };
        let Some(new) = new else {
            self.fail("the additions refuse the policy");
        };
        // The slow model at this size, which [`Case::check_model`] checks.
        let uncut = |now: &Now| now.slow_small.as_ref().unwrap().uncut.clone();
        let claims = is.slow_small.as_ref().unwrap();
        let (was, is, [objs, dirs, names]) = (uncut(was), uncut(is), self.small);
        counts.left_out += self.check_share(&was.0, &is.0, &claims.file_claims, objs.1, |k| {
            old.objs.contains_key(k) && !new.objs.contains_key(k)
        });
        counts.left_out += self.check_share(&was.1, &is.1, &claims.dir_claims, dirs.1, |k| {
            old.dirs.contains_key(k) && !new.dirs.contains_key(k)
        });
        counts.left_out += self.check_share(&was.2, &is.2, &claims.name_claims, names.1, |k| {
            old.names.contains_key(k) && !new.names.contains_key(k)
        });
    }

    /// What `docs/limitations.md` says of a policy that does not fit the maps.
    /// A home can lose a row (`lost`) to any row of a better [`Rank`]. Of its
    /// own rank it loses one only to rows of its own home that come before it,
    /// and to as many of each other home as it has itself; what others put into
    /// its queue is no reason. A row is gone without a cut only where two
    /// classes reach it by links alike, or where it gives way to a directory.
    /// Without the row of an excluded file more is guarded, not less.
    fn check_share<K: Ord + Clone + std::fmt::Debug>(
        &self,
        was: &Rows<K>,
        is: &Rows<K>,
        claims: &[Claim<K>],
        max: usize,
        lost: impl Fn(&K) -> bool,
    ) -> usize {
        let (before, now) = (turns(was), turns(is));
        let mut left_out = 0;
        for (key, (rank, _, home)) in &before {
            let others = home.as_ref().is_none_or(|h| h.ends_with("home/a"));
            if !lost(key) || others || *rank == Rank::Excluded {
                continue;
            }
            // The row of a class that excludes the file is not one that holds it.
            let held = is.get(key).is_some_and(|c| c[0].rank != Rank::Excluded);
            if !held {
                let claims = claims.iter().filter(|c| c.key == *key);
                let (stay, give_way): (Vec<_>, Vec<_>) = claims.partition(|c| c.grade.1);
                let grade = stay.iter().map(|c| c.grade).max();
                let first = stay.iter().filter(|c| Some(c.grade) == grade);
                let classes: BTreeSet<_> = first.map(|c| c.cid).collect();
                let alike = classes.len() > 1 && grade.is_some_and(|g| g.0 == Route::Link);
                if alike || stay.is_empty() && !give_way.is_empty() {
                    continue;
                }
            }
            left_out += 1;
            let place = |claims: &Vec<Claim<K>>| {
                let claims = claims.iter().filter(|c| c.home == *home);
                let place = |c: &Claim<K>| (c.rank, Reverse(c.grade), c.path.clone());
                claims.map(|c| (place(c), self.is_others(&c.found))).min()
            };
            let at = is.get(key).and_then(place).map(|(at, _)| at);
            let share = at.clone().filter(|at| at.0 <= *rank).map(|at| {
                let queue = is.values().filter_map(place);
                let own = queue.filter(|(p, of_others)| p.0 == at.0 && *p < at && !of_others);
                let better = now.values().filter(|p| p.0 < at.0).count();
                (own.count(), better)
            });
            let rank = at.as_ref().map(|at| at.0);
            let turns = is.values().flatten().filter(|c| Some(c.rank) == rank);
            let homes: BTreeSet<_> = turns.map(|c| &c.home).collect();
            if share.is_none_or(|(own, better)| better + (own + 1) * homes.len() <= max) {
                self.fail(&format!(
                    "{key:?} is left out: {share:?} before it in {home:?} of {homes:?}, \
                     was {:?}, is {:?}",
                    was[key],
                    is.get(key)
                ));
            }
        }
        left_out
    }

    fn check_model(&self, now: &Now) {
        for (got, want, size) in [
            (Some(&now.whole), Some(&now.slow), "whole"),
            (now.small.as_ref(), now.slow_small.as_ref(), "small"),
        ] {
            let want = want.map(Compiled::of_model);
            if got != want.as_ref() {
                self.fail(&format!("{size}\ngot  {got:?}\nwant {want:?}"));
            }
        }
    }
}

/// Calls `check` for each case with its tree before and after the additions
/// of [`OTHER`].
fn each_case(cases: u64, check: impl Fn(&Case, &Now, &Now, &mut Counts)) -> Counts {
    let number = |name| std::env::var(name).ok().and_then(|n| n.parse().ok());
    let cases = number("CASES").unwrap_or(cases);
    let seeds = number("SEED").map_or(0..cases, |seed| seed..seed + 1);
    let mut counts = Counts::default();
    for seed in seeds {
        let mut r = Random(seed);
        let mut tree = Tree::new();
        let nested = r.one_in(2);
        if nested {
            tree.own_links(&mut r);
        }
        for _ in 0..20 + r.below(40) {
            let uid = *r.pick(&[0, V, V, V, W]);
            tree.act(&mut r, uid);
        }
        let mut second = Vec::new();
        if seed % 8 == 6 {
            second = tree.second_names(&mut r);
        }
        if seed % 8 == 3 {
            tree.give_to_root(&mut r);
        }
        let src = random_policy(&mut r, tree.top(), nested, seed % 8 == 6);
        let Ok(policy) = crate::parse(&src) else {
            panic!("{src}");
        };
        let small = WHOLE.map(|(map, _)| (map, 17 + r.below(12)));
        let mut case = Case {
            seed,
            tree,
            src,
            policy,
            small,
        };
        let was = case.now();
        case.tree.log.push_str("\nadditions:");
        if r.one_in(2) {
            case.tree.crowd(&mut r);
        }
        for dir in second {
            let at = case.tree.top().join(r.pick(&["srv/a", "srv/z", "home/a"]));
            case.tree.link(at.join(r.pick(DIRS)), &dir, OTHER);
        }
        for _ in 0..5 + r.below(25) {
            if r.one_in(3) {
                case.tree.second_link(&mut r);
            } else {
                case.tree.act(&mut r, OTHER);
            }
        }
        let is = case.now();
        check(&case, &was, &is, &mut counts);
        counts.cases += 1;
        assert!(case.tree.dir.path().exists());
    }
    println!("{counts:?}");
    counts
}

#[test]
fn what_others_add_costs_no_guard() {
    let counts = each_case(400, |case, was, is, counts| {
        case.check_rule(was, is, counts)
    });
    // The cases say something.
    if counts.cases > 100 {
        assert!(counts.guarded > 10 * counts.cases, "{counts:?}");
        assert!(counts.contested * 3 > counts.cases, "{counts:?}");
        assert!(counts.permitted * 3 < counts.contested, "{counts:?}");
        assert!(counts.left_out > 0, "{counts:?}");
        assert!(counts.refused * 5 < counts.cases, "{counts:?}");
    }
}

#[test]
fn a_slow_model_compiles_to_the_same() {
    each_case(150, |case, was, is, _| {
        case.check_model(was);
        case.check_model(is);
    });
}

/// A pattern with a `/` in `exclude` says what root leaves out by its place.
/// The link of someone else to a directory gives its files no other place.
#[test]
fn a_link_of_others_excludes_no_file() {
    let mut tree = Tree::new();
    let file = tree.top().join("srv/w/key");
    fs::write(&file, "").unwrap();
    tree.add(file.clone(), false, W);
    let own = tree.top().join("srv/w/d");
    symlink(tree.top().join("srv/w"), &own).unwrap();
    tree.add(own, false, W);
    let top = tree.top().display().to_string();
    let policy = |dirs: &str, exclude: &str| {
        let src = format!(
            "version = 2\n[[object_class]]\nid = \"a\"\nhooks = [\"write\"]\n\
             paths = [\"{top}/{dirs}\"]\nexclude = [\"{top}/{exclude}\"]\n"
        );
        crate::parse(&src).unwrap()
    };
    let key = fsid::inode_key_for(&file).unwrap();
    let row = |tree: &Tree, dirs: &str, exclude: &str| {
        let bounds = [OBJ_CLASS, DIR_CLASS, NAMED];
        let c = compile_to(
            &policy(dirs, exclude),
            &tree.resolver(),
            &SelfPaths::default(),
            bounds,
        );
        let rows = c.unwrap().obj_class;
        rows.iter().find(|e| e.0 == key).map(|e| e.1)
    };
    assert_eq!(row(&tree, "srv/*/*/", "srv/a/*/key"), None);
    let excluded = row(&tree, "srv/*/*/", "srv/w/*/key");
    assert_eq!(excluded, Some(CLASS_EXCLUDED));

    let link = tree.top().join("srv/a/app");
    symlink(tree.top().join("srv/w"), &link).unwrap();
    tree.add(link, false, OTHER);
    // Also where no other path of the class leads to the directory.
    for dirs in ["srv/*/*/", "srv/a/*/"] {
        assert_eq!(row(&tree, dirs, "srv/a/*/key"), None, "{dirs}");
        let excluded = row(&tree, dirs, "srv/w/key");
        let want = (dirs == "srv/a/*/").then_some(CLASS_EXCLUDED);
        assert_eq!(excluded, want, "{dirs}");
    }
}

/// A file that an `exclude` matches is still guarded where it has another name
/// that is not excluded. A link gives it one only if it is by its owner.
#[test]
fn a_link_of_others_gives_an_excluded_file_no_name() {
    let mut tree = Tree::new();
    let at = |path: &str| tree.top().join(path);
    let (dir, file, in_a) = (at("srv/w/d"), at("srv/w/d/key"), at("srv/a/d"));
    fs::create_dir(&dir).unwrap();
    fs::write(&file, "").unwrap();
    fs::create_dir(&in_a).unwrap();
    tree.add(dir.clone(), true, W);
    tree.add(file.clone(), false, W);
    tree.add(in_a.clone(), true, OTHER);
    let src = format!(
        "version = 2\n[[object_class]]\nid = \"a\"\nhooks = [\"write\"]\n\
         paths = [\"{}/srv/*/*/\"]\nexclude = [\"key\"]\n",
        tree.top().display()
    );
    let policy = crate::parse(&src).unwrap();
    let key = fsid::inode_key_for(&file).unwrap();
    let row = |tree: &Tree| {
        let bounds = [OBJ_CLASS, DIR_CLASS, NAMED];
        let c = compile_to(&policy, &tree.resolver(), &SelfPaths::default(), bounds);
        let rows = c.unwrap().obj_class;
        rows.iter().find(|e| e.0 == key).map(|e| e.1)
    };
    assert_eq!(row(&tree), Some(CLASS_EXCLUDED));
    tree.link(in_a.join("f"), &file, OTHER);
    assert_eq!(row(&tree), Some(CLASS_EXCLUDED));
    tree.link(dir.join("f"), &file, W);
    assert_eq!(row(&tree), None);
}

/// Nor does a name in a directory that only a link of others leads to: the
/// class does not have that directory without the link.
#[test]
fn a_directory_linked_by_others_gives_an_excluded_file_no_name() {
    let mut tree = Tree::new();
    let at = |path: &str| tree.top().join(path);
    let (dir, file) = (at("srv/w/d"), at("srv/w/d/key"));
    let apart = at("home/w-apart");
    let (by_others, own) = (at("srv/a/d"), at("srv/w/own"));
    for dir in [&dir, &apart] {
        fs::create_dir_all(dir).unwrap();
        tree.add(dir.clone(), true, W);
    }
    fs::write(&file, "").unwrap();
    tree.add(file.clone(), false, W);
    tree.link(apart.join("f"), &file, W);
    let src = format!(
        "version = 2\n[[object_class]]\nid = \"a\"\nhooks = [\"write\"]\n\
         paths = [\"{}/srv/*/*/\"]\nexclude = [\"key\"]\n",
        tree.top().display()
    );
    let policy = crate::parse(&src).unwrap();
    let key = fsid::inode_key_for(&file).unwrap();
    let row = |tree: &Tree| {
        let bounds = [OBJ_CLASS, DIR_CLASS, NAMED];
        let c = compile_to(&policy, &tree.resolver(), &SelfPaths::default(), bounds);
        let rows = c.unwrap().obj_class;
        rows.iter().find(|e| e.0 == key).map(|e| e.1)
    };
    assert_eq!(row(&tree), Some(CLASS_EXCLUDED));
    tree.link(by_others, &apart, OTHER);
    assert_eq!(row(&tree), Some(CLASS_EXCLUDED));
    tree.link(own, &apart, W);
    assert_eq!(row(&tree), None);
}

/// The class of such a directory excludes no file that has another name, which
/// may be in a directory of another class.
#[test]
fn a_directory_linked_by_others_excludes_no_second_name() {
    let mut tree = Tree::new();
    let at = |path: &str| tree.top().join(path);
    let (dir, second) = (at("srv/w/d"), at("srv/w/up"));
    let (file, link) = (at("srv/w/d/key"), at("srv/a/app"));
    for dir in [&dir, &second] {
        fs::create_dir(dir).unwrap();
        tree.add(dir.clone(), true, W);
    }
    fs::write(&file, "").unwrap();
    tree.add(file.clone(), false, W);
    fs::hard_link(&file, second.join("key")).unwrap();
    let class = |id: &str, dirs: &str, exclude: &str| {
        let top = tree.top().display();
        format!(
            "[[object_class]]\nid = \"{id}\"\nhooks = [\"write\"]\n\
             paths = [\"{top}/{dirs}\"]\nexclude = [{exclude}]\n"
        )
    };
    let (a, c) = (
        class("a", "srv/w/d/", ""),
        class("c", "srv/a/*/", "\"key\""),
    );
    let policy = crate::parse(&format!("version = 2\n{a}{c}")).unwrap();
    let key = fsid::inode_key_for(&file).unwrap();
    let row = |tree: &Tree| {
        let bounds = [OBJ_CLASS, DIR_CLASS, NAMED];
        let c = compile_to(&policy, &tree.resolver(), &SelfPaths::default(), bounds);
        let rows = c.unwrap().obj_class;
        rows.iter().find(|e| e.0 == key).map(|e| e.1)
    };
    assert_eq!(row(&tree), None);
    tree.link(link, &second, OTHER);
    assert_eq!(row(&tree), None);
}

/// Of two links to one object, the one by its owner decides: with the shipped
/// policy and a home whose dotfiles are links, for a directory and a file.
#[test]
fn a_link_of_others_does_not_undo_the_owners() {
    let shipped = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../trueroot/assets/policy.toml"
    );
    let mut tree = Tree::new();
    let (home, web) = (tree.top().join("home/v"), tree.top().join("srv/z"));
    let (dir, npmrc) = (home.join("dotfiles/ssh"), home.join("dotfiles/npmrc"));
    fs::create_dir_all(&dir).unwrap();
    tree.add(home.join("dotfiles"), true, V);
    tree.add(dir.clone(), true, V);
    let key = dir.join("id_ed25519");
    for file in [&key, &npmrc] {
        fs::write(file, "").unwrap();
        tree.add(file.clone(), false, V);
    }
    tree.link(home.join(".ssh"), &dir, V);
    tree.link(home.join(".npmrc"), &npmrc, V);
    let src = fs::read_to_string(shipped).unwrap();
    let src = src.replace("/var/www/html", web.to_str().unwrap());
    let policy = crate::parse(&src).unwrap();
    let guards = |tree: &Tree| {
        let c = compile_to(&policy, &tree.resolver(), &SelfPaths::default(), WHOLE).unwrap();
        let rows = Compiled::of_policy(&c);
        [&key, &npmrc].map(|file| {
            let up = file.ancestors().take(5);
            let up: Vec<_> = up.map(|p| fsid::inode_key_for(p).unwrap()).collect();
            let guard = rows.guard(&Object::File(up[0], up[1..].to_vec()));
            guard.and_then(|(cid, _)| c.class_name(cid).map(String::from))
        })
    };
    let own = ["cred.ssh", "cred.tokens"].map(|id| Some(id.to_string()));
    assert_eq!(guards(&tree), own);
    tree.link(web.join("uploads"), &dir, OTHER);
    assert_eq!(guards(&tree), own);
    tree.link(web.join(".env"), &npmrc, OTHER);
    assert_eq!(guards(&tree), own);
}

/// The owner's link is the better one also to a place that only root can
/// change, but not where the owner, and so the maker of the link, is root:
/// then it is as good as a link of someone else, and neither class gets the
/// file.
#[test]
fn roots_own_link_to_a_place_of_roots_is_no_better_than_others() {
    for (uid, want) in [(V, Some("owners")), (0, None)] {
        let mut tree = Tree::new();
        let at = |path: &str| tree.top().join(path);
        let (dir, link, web) = (at("srv/r"), at("home/v/.npmrc"), at("srv/z/.env"));
        let file = dir.join("token");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&file, "").unwrap();
        tree.add(file.clone(), false, uid);
        let class = |id: &str, path: &Path| {
            format!(
                "[[object_class]]\nid = \"{id}\"\nhook = \"file_open\"\npaths = [\"{}\"]\n",
                path.display()
            )
        };
        let src = format!(
            "version = 2\n{}{}",
            class("owners", &link),
            class("others", &web)
        );
        let policy = crate::parse(&src).unwrap();
        tree.link(link, &file, uid);
        let holder = |tree: &Tree| {
            let c = compile_to(&policy, &tree.resolver(), &SelfPaths::default(), WHOLE).unwrap();
            let key = fsid::inode_key_for(&file).unwrap();
            let row = c.obj_class.iter().find(|r| r.0 == key);
            row.and_then(|r| c.class_name(r.1).map(String::from))
        };
        assert_eq!(holder(&tree).as_deref(), Some("owners"), "uid {uid}");
        tree.link(web, &file, OTHER);
        assert_eq!(holder(&tree).as_deref(), want, "uid {uid}");
    }
}

/// Nor where the class of the file's directory excludes the file.
#[test]
fn a_link_of_others_does_not_undo_the_owners_to_an_excluded_file() {
    let mut tree = Tree::new();
    let dir = tree.top().join("srv/v/keys");
    let file = dir.join("x.pub");
    fs::create_dir(&dir).unwrap();
    tree.add(dir, true, V);
    fs::write(&file, "").unwrap();
    tree.add(file.clone(), false, V);
    tree.link(tree.top().join("srv/v/.env"), &file, V);
    let class = |id: &str, path: &str, exclude: &str| {
        let top = tree.top().display();
        format!(
            "[[object_class]]\nid = \"{id}\"\nhooks = [\"file_open\"]\n\
             paths = [\"{top}/srv/{path}\"]\nexclude = [{exclude}]\n"
        )
    };
    let src = [
        class("a", "v/keys/", "\"*.pub\""),
        class("b", "*/.env", ""),
        class("c", "*/f", ""),
    ];
    let policy = crate::parse(&format!("version = 2\n{}", src.concat())).unwrap();
    let key = fsid::inode_key_for(&file).unwrap();
    let row = |tree: &Tree| {
        let c = compile_to(&policy, &tree.resolver(), &SelfPaths::default(), WHOLE);
        let rows = c.unwrap().obj_class;
        rows.iter().find(|e| e.0 == key).map(|e| e.1)
    };
    assert_eq!(row(&tree), Some(2));
    tree.link(tree.top().join("srv/a/f"), &file, OTHER);
    assert_eq!(row(&tree), Some(2));
}

/// Nor when it is itself in a directory of the same class. A second link of the
/// directory's owner still counts, also for a file of root's in there.
#[test]
fn only_the_directorys_owner_links_a_file_out_of_a_linked_directory() {
    for (by, uid, want) in [(OTHER, V, 1), (V, 0, 2)] {
        let mut tree = Tree::new();
        let (web, dir) = (tree.top().join("srv/z"), tree.top().join("home/v/site"));
        let file = dir.join("env");
        fs::create_dir(&dir).unwrap();
        tree.add(dir.clone(), true, V);
        fs::write(&file, "").unwrap();
        tree.add(file.clone(), false, uid);
        tree.link(tree.top().join("srv/v/site"), &dir, V);
        let class = |id: &str, hooks: &str, paths: [&str; 2]| {
            let paths = paths.map(|p| format!("\"{}/srv/{p}\"", tree.top().display()));
            format!(
                "[[object_class]]\nid = \"{id}\"\nhooks = [{hooks}]\npaths = [{}]\n",
                paths.join(", ")
            )
        };
        let src = [
            class("a", "\"write\", \"namespace\"", ["z/**", "v/site/**"]),
            class("b", "\"file_open\"", ["z/.env", "z/.env.local"]),
        ];
        let policy = crate::parse(&format!("version = 2\n{}", src.concat())).unwrap();
        let guard = |tree: &Tree| {
            let c = compile_to(&policy, &tree.resolver(), &SelfPaths::default(), WHOLE).unwrap();
            let up = file.ancestors().take(5);
            let up: Vec<_> = up.map(|p| fsid::inode_key_for(p).unwrap()).collect();
            let on = Object::File(up[0], up[1..].to_vec());
            Compiled::of_policy(&c).guard(&on).map(|(cid, _)| cid)
        };
        assert_eq!(guard(&tree), Some(1));
        tree.link(web.join(".env"), &file, by);
        assert_eq!(guard(&tree), Some(want), "a link by {by}, a file of {uid}");
    }
}

/// Nor does it take a file, a directory or a name that does not exist out of a
/// directory that the owner's link leads to: with the shipped policy and a
/// `~/.ssh` that is a link, also to a place in a directory of root's. What the
/// owner's own link gives another class stays there. Of a file of root's in the
/// directory neither link is the owner's, so there a link straight to it is
/// left out: it is as good as the other.
#[test]
fn a_link_of_others_takes_nothing_out_of_the_owners_linked_directory() {
    let shipped = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../trueroot/assets/policy.toml"
    );
    let shipped = fs::read_to_string(shipped).unwrap();
    for (place, by) in [("home/v/dotfiles", V), ("srv/r", V), ("srv/r", 0)] {
        let mut tree = Tree::new();
        let at = |path: &str| tree.top().join(path);
        let (home, web, dir) = (at("home/v"), at("srv/z"), at(place).join("ssh"));
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        if place.starts_with("home") {
            tree.add(home.join("dotfiles"), true, V);
        }
        tree.add(dir.clone(), true, V);
        tree.add(sub.clone(), true, V);
        let (secret, logins) = (dir.join("id_ed25519"), dir.join("authorized_keys"));
        for (file, uid) in [(&secret, V), (&logins, by)] {
            fs::write(file, "").unwrap();
            tree.add(file.clone(), false, uid);
        }
        tree.link(home.join(".ssh"), &dir, V);
        // By absolute paths: `~/` entries follow no link out of the home.
        let ssh = home.join(".ssh");
        let src = shipped
            .replace("/var/www/html", web.to_str().unwrap())
            .replace("\"~/.ssh/\"", &format!("\"{}/**\"", ssh.display()))
            .replace(
                "~/.ssh/authorized_keys",
                ssh.join("authorized_keys").to_str().unwrap(),
            );
        let policy = crate::parse(&src).unwrap();
        let guards = |tree: &Tree| {
            let c = compile_to(&policy, &tree.resolver(), &SelfPaths::default(), WHOLE).unwrap();
            let rows = Compiled::of_policy(&c);
            let key = |p: &Path| fsid::inode_key_for(p).unwrap();
            let up = |p: &Path| p.ancestors().skip(1).take(4).map(key).collect::<Vec<_>>();
            let files = [&secret, &logins].map(|f: &PathBuf| Object::File(key(f), up(f)));
            let absent = Object::New("database.php".into(), up(&dir.join("x")));
            let guards = files.iter().chain([&absent]).map(|on| {
                let guard = rows.guard(on);
                guard.and_then(|(cid, _)| c.class_name(cid).map(String::from))
            });
            (
                guards.collect::<Vec<_>>(),
                rows.dirs.contains_key(&key(&sub)),
            )
        };
        let own = guards(&tree);
        let class = |id: &str| Some(id.to_string());
        assert_eq!(own.0[0], class("cred.ssh"), "{place}");
        assert_eq!(own.0[2], class("cred.ssh"), "{place}");
        assert!(
            own.0[1].is_some() && own.0[1] != own.0[0],
            "{place}: {own:?}"
        );
        for (name, to) in [
            (".env", &secret),
            ("wp-config.php", &logins),
            ("uploads", &sub),
            ("config", &dir),
        ] {
            if by == V || to != &logins {
                tree.link(web.join(name), to, OTHER);
            }
            assert_eq!(guards(&tree), own, "{place} {by} {name}");
        }
    }
}
