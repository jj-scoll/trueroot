//! Which files a policy was applied to (issue 1).
//!
//! A policy is resolved to inodes when it is applied and not again until the
//! next apply. A file that is replaced meanwhile (an editor, a package
//! update, a shell that rewrites its history), or that first exists after
//! it, is not watched, and what opened it left no record. So the daemon
//! writes down what it keyed at each apply ([`record`]), and what it found
//! changed since the apply before; `trueroot plan` compares that with the
//! files of today ([`Watched::changed_since`]).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirEntryExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use trueroot_common::fsid::Mounts;
use trueroot_common::{DIR_WALK_DEPTH, InodeKey};
use trueroot_policy::{CompiledPolicy, FsResolver, Known, Policy, Resolver, SELF_CLASS};

/// In the policy directory, next to `active.toml`.
pub const FILE: &str = "watched-files.json";

/// The most changed files kept. The oldest go first, and with them the claim
/// to know what was watched then ([`Watched::known_since`]).
const CHANGED_MAX: usize = 256;

/// A file or directory a class was keyed to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Row {
    /// Empty for a file that an exclusion keeps out of every class.
    class: String,
    path: String,
    dev: u64,
    ino: u64,
    /// Of a directory: how many levels below it are in the class.
    #[serde(default)]
    depth: u32,
}

impl Row {
    fn key(&self) -> InodeKey {
        InodeKey {
            dev: self.dev,
            ino: self.ino,
        }
    }
}

/// A name in a directory that was watched before the file existed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Name {
    class: String,
    dev: u64,
    ino: u64,
    name: String,
    /// The path of the directory. Not in the list of an older version.
    #[serde(default)]
    dir: String,
}

/// A file that was of a class and not watched, from one apply to a later one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changed {
    pub class: String,
    pub path: String,
    pub from: Timestamp,
    pub to: Timestamp,
}

/// What one apply keyed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watched {
    /// [`crate::replay::class_digest`] of the policy.
    pub classes: String,
    boot_id: String,
    pub applied_at: Timestamp,
    /// The first apply of an unbroken row with the same classes: `changed`
    /// is all that is known of the time from here on, and nothing is known
    /// of the time before.
    pub known_since: Timestamp,
    /// The same for a class of its own ([`Self::known_since_for`]).
    unsearched: BTreeMap<String, Timestamp>,
    objects: Vec<Row>,
    dirs: Vec<Row>,
    names: Vec<Name>,
    /// The files of rules with `untagged_paths`.
    decoys: Vec<Row>,
    /// Where `~/` was. Not in the list of an older version.
    #[serde(default)]
    homes: Vec<String>,
    /// Files found changed at an apply, by the end of the time they were
    /// not watched.
    pub changed: Vec<Changed>,
}

impl Watched {
    /// What `c`, compiled from `p` just now, keys.
    pub fn of(p: &Policy, c: &CompiledPolicy) -> io::Result<Self> {
        let paths: BTreeMap<InodeKey, &Path> = c
            .obj_paths
            .iter()
            .chain(&c.dir_paths)
            .chain(&c.untagged_paths)
            .map(|(k, p)| (*k, p.as_path()))
            .collect();
        let path = |key: InodeKey| {
            let path = paths.get(&key).map(|p| p.to_string_lossy().into_owned());
            path.unwrap_or_default()
        };
        let row = |key: InodeKey, id: u32, depth: u32| Row {
            class: c.class_name(id).unwrap_or_default().to_owned(),
            path: path(key),
            dev: key.dev,
            ino: key.ino,
            depth,
        };
        let now = Timestamp::now();
        Ok(Self {
            classes: crate::replay::class_digest(p),
            boot_id: crate::entity::read_boot_id()?,
            applied_at: now,
            known_since: now,
            unsearched: BTreeMap::new(),
            objects: c.obj_class.iter().map(|&(k, id)| row(k, id, 0)).collect(),
            dirs: c
                .dir_class
                .iter()
                .map(|&(k, d)| row(k, d.class_id, d.depth))
                .collect(),
            names: c
                .named
                .iter()
                .map(|&(k, id)| Name {
                    class: c.class_name(id).unwrap_or_default().to_owned(),
                    dev: k.dir.dev,
                    ino: k.dir.ino,
                    name: String::from_utf8_lossy(&k.name)
                        .trim_end_matches('\0')
                        .to_owned(),
                    dir: path(k.dir),
                })
                .collect(),
            decoys: c
                .untagged_obj
                .iter()
                .map(|&(k, e)| row(k, e.class_id, 0))
                .collect(),
            homes: Vec::new(),
            changed: Vec::new(),
        })
    }

    /// The list to write once `c`, which `files` compiled from `p` just now,
    /// is applied ([`Self::keep`]): with what changed since the one that is in
    /// `policy_dir`.
    pub fn next(
        policy_dir: &Path,
        p: &Policy,
        c: &CompiledPolicy,
        files: &FsResolver,
    ) -> io::Result<Self> {
        let mut now = Self::of(p, c)?;
        let homes = files.homes.iter();
        now.homes = homes.map(|h| h.to_string_lossy().into_owned()).collect();
        if let Ok(then) = Self::read(policy_dir) {
            now.follow(then, files);
        }
        Ok(now)
    }

    /// What this list says of where things are, if it is of this boot: after
    /// another one the numbers may be those of something else.
    pub fn known(&self) -> Option<Known> {
        let this_boot = crate::entity::read_boot_id().ok()? == self.boot_id;
        let by_path = |rows: &[Row]| -> BTreeMap<PathBuf, InodeKey> {
            let rows = rows.iter().filter(|r| !r.path.is_empty());
            rows.map(|r| (r.path.clone().into(), r.key())).collect()
        };
        let mut dirs = by_path(&self.dirs);
        dirs.extend(self.names.iter().filter(|n| !n.dir.is_empty()).map(|n| {
            let key = InodeKey {
                dev: n.dev,
                ino: n.ino,
            };
            (n.dir.clone().into(), key)
        }));
        this_boot.then(|| Known {
            homes: self.homes.iter().map(PathBuf::from).collect(),
            files: by_path(&self.objects),
            dirs,
        })
    }

    /// From when on `changed` is all that is known of `class`: not before an
    /// apply that would have had to search its directories
    /// ([`Self::changed_between`]).
    pub fn known_since_for(&self, class: &str) -> Timestamp {
        let searched = self.unsearched.get(class).copied();
        searched.map_or(self.known_since, |at| at.max(self.known_since))
    }

    pub fn read(policy_dir: &Path) -> io::Result<Self> {
        Ok(serde_json::from_slice(&fs::read(policy_dir.join(FILE))?)?)
    }

    /// Mode 0600: the state directory is open to everyone, and this names
    /// files in the homes of others.
    fn write(&self, policy_dir: &Path) -> io::Result<()> {
        fs::create_dir_all(policy_dir)?;
        let tmp = policy_dir.join(format!(".{FILE}.tmp"));
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec(self)?)?;
        drop(f);
        fs::rename(&tmp, policy_dir.join(FILE))
    }

    /// The (class, path) of what this compile finds in a class and `then`
    /// did not watch: the kernel's `class_at` on the maps of `then`, asked
    /// for each file of now. A file is watched by its inode, by its name if
    /// it did not exist, or by the nearest directory above it that reaches
    /// down to it.
    ///
    /// Over a reboot, device numbers may differ, so inode numbers alone are
    /// compared; and a file made since the boot (a system that writes its
    /// `/etc` anew, a tmpfs) is not reported, as nothing was recorded then.
    ///
    /// Lists the directories of the classes, and can wait there for whoever
    /// else can list them: not for the daemon.
    pub fn changed_since(&self, then: &Self) -> Vec<(String, String)> {
        // Without the mount table every file counts as changed.
        let mounts = Mounts::read().unwrap_or_default();
        let files = FsResolver::with_mounts(Vec::new(), mounts);
        self.changed_between(then, self.boot_since(then), None, &files)
    }

    /// When this boot began, if `then` is from another one.
    fn boot_since(&self, then: &Self) -> Option<SystemTime> {
        let same_boot = self.boot_id == then.boot_id;
        (!same_boot).then(boot_time).flatten()
    }

    /// `boot`: see [`Self::boot_since`].
    ///
    /// A file that `then` had by its inode, as excluded or of another class,
    /// and that today's list does not have, keeps that in the kernel under
    /// every name it has, a guarded one too. That its old name is still there
    /// says nothing, as it can have two. The two callers start from the same
    /// such files, and differ in what they do with them:
    ///
    /// - Without `unsearched`, for `plan`: searches the directories of the
    ///   classes for them, by inode number and file system. One under a name
    ///   in another class is returned with that name.
    /// - With `unsearched`, for an apply: opens no directory, as one may not
    ///   answer. It adds each class that has a
    ///   directory and is not the one the file was in: from when on that class
    ///   was watched is not known before this apply
    ///   ([`Self::known_since_for`]). That is said too often, since the file
    ///   can be deleted, elsewhere, or left out of a full list. It is never
    ///   left unsaid for a file that is there. Nor for a class with a path
    ///   that `files` had no answer for.
    fn changed_between(
        &self,
        then: &Self,
        boot: Option<SystemTime>,
        mut unsearched: Option<&mut BTreeSet<String>>,
        files: &FsResolver,
    ) -> Vec<(String, String)> {
        let same_boot = self.boot_id == then.boot_id;
        let id = |k: InodeKey| (if same_boot { k.dev } else { 0 }, k.ino);
        let by_key = |rows: &[Row]| -> HashMap<(u64, u64), Row> {
            rows.iter().map(|r| (id(r.key()), r.clone())).collect()
        };
        let objects = by_key(&then.objects);
        let dirs = by_key(&then.dirs);
        let decoys: HashSet<(u64, u64)> = then.decoys.iter().map(|r| id(r.key())).collect();
        let names: HashMap<((u64, u64), &str), &str> = then
            .names
            .iter()
            .map(|n| {
                let dir = InodeKey {
                    dev: n.dev,
                    ino: n.ino,
                };
                ((id(dir), n.name.as_str()), n.class.as_str())
            })
            .collect();
        let key_of = |p: &Path| files.key_of(p).map(id);
        // The class `then` found the file or directory at `path` in, without
        // its own inode; `below` levels of it count too. The kernel looks no
        // more than `DIR_WALK_DEPTH` directories up, for a `/**` row neither,
        // so a tree in a tree reaches further down than the outer one.
        let above = |path: &Path, below: u32| -> Option<String> {
            let path = files.look(path, |path| fs::canonicalize(path).ok())??;
            if below == 0
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && let Some(class) = path
                    .parent()
                    .and_then(key_of)
                    .and_then(|dir| names.get(&(dir, name)))
            {
                return Some((*class).to_owned());
            }
            (1..=DIR_WALK_DEPTH)
                .zip(path.ancestors().skip(1))
                .find_map(|(level, dir)| {
                    let d = dirs.get(&key_of(dir)?)?;
                    (d.depth >= level + below).then(|| d.class.clone())
                })
                // A file of a class in a directory of the daemon's is keyed
                // by its inode; a new one falls to the daemon's class.
                .filter(|class| class != SELF_CLASS)
        };
        let of_this_boot = |path: &str| {
            boot.is_some_and(|boot| {
                let made = files.look(Path::new(path), |path| fs::metadata(path)?.created());
                made.is_some_and(|made| made.is_ok_and(|made| made >= boot))
            })
        };
        let held = |was: Option<String>, class: &str| {
            was.is_some_and(|was| was == class || was == SELF_CLASS)
        };
        let mut out: Vec<(String, String)> = Vec::new();
        let mut no_answer = BTreeSet::new();
        files.unread();
        let mut report = |r: &Row, watched: bool| {
            let changed = !watched && !of_this_boot(&r.path);
            if !files.unread().is_empty() {
                no_answer.insert(r.class.clone());
            } else if changed {
                out.push((r.class.clone(), r.path.clone()));
            }
        };
        // The daemon's own files are in no other class, whatever `self`, which
        // `plan` compiles without them, says.
        let own: HashSet<&str> = then
            .objects
            .iter()
            .filter(|o| o.class == SELF_CLASS)
            .map(|o| o.path.as_str())
            .collect();
        let ours = |r: &&Row| {
            !r.class.is_empty() && r.class != SELF_CLASS && !own.contains(r.path.as_str())
        };
        for r in self.objects.iter().filter(ours) {
            let was = objects.get(&id(r.key())).map(|o| o.class.clone());
            let was = was.or_else(|| above(Path::new(&r.path), 0));
            report(r, held(was, &r.class));
        }
        for r in self.dirs.iter().filter(ours) {
            let was = dirs.get(&id(r.key())).filter(|d| d.depth >= r.depth);
            let was = was.map(|d| d.class.clone());
            let was = was.or_else(|| above(Path::new(&r.path), r.depth));
            report(r, held(was, &r.class));
        }
        // See above. Under its new name today's rows show the directory alone;
        // and a file with a second name that no exclusion matches is not
        // excluded today. One of the daemon's own class counts as watched
        // wherever it is.
        let today = by_key(&self.objects);
        let moved: Vec<&Row> = then
            .objects
            .iter()
            .filter(|o| o.class != SELF_CLASS && !today.contains_key(&id(o.key())))
            .collect();
        // Without an answer it counts as moved.
        files.unread();
        if let Some(unsearched) = unsearched.as_deref_mut() {
            let dirs = self.dirs.iter();
            let other = dirs.filter(|d| moved.iter().any(|was| was.class != d.class));
            unsearched.extend(other.map(|d| d.class.clone()));
        } else if !moved.is_empty() {
            // Two file systems can each have a file with one number.
            let mut by_ino: HashMap<u64, Vec<&Row>> = HashMap::new();
            for o in moved {
                by_ino.entry(o.ino).or_default().push(o);
            }
            let real = |p: &Path| fs::canonicalize(p).ok();
            let mut dirs: Vec<&Row> = self.dirs.iter().collect();
            // The nearest directory counts, so the deepest comes first.
            dirs.sort_by_key(|d| Reverse(Path::new(&d.path).components().count()));
            let mut seen = HashSet::new();
            for d in dirs {
                let mut found = Vec::new();
                files_of(
                    Path::new(&d.path),
                    d.depth.min(DIR_WALK_DEPTH),
                    &mut |ino, p| {
                        for was in by_ino.get(&ino).into_iter().flatten() {
                            found.push((*was, p.clone()));
                        }
                    },
                );
                for (was, path) in found {
                    // Under the name it had, it did not fit the list today.
                    if key_of(&path) != Some(id(was.key()))
                        || real(&path) == real(Path::new(&was.path))
                        || !seen.insert((path.clone(), was.dev))
                    {
                        continue;
                    }
                    let r = Row {
                        class: d.class.clone(),
                        path: path.to_string_lossy().into_owned(),
                        ..was.clone()
                    };
                    if ours(&&r) {
                        report(&r, held(Some(was.class.clone()), &r.class));
                    }
                }
            }
        }
        for r in self.decoys.iter().filter(ours) {
            report(r, decoys.contains(&id(r.key())));
        }
        if let Some(unsearched) = unsearched {
            unsearched.extend(no_answer);
        }
        out.sort();
        out.dedup();
        out
    }

    /// Takes over what the apply before this one knew, and adds what changed
    /// between the two. With other classes nothing is taken over: the
    /// reports from before then do not carry this policy's signatures.
    fn follow(&mut self, then: Self, files: &FsResolver) {
        if then.classes != self.classes {
            return;
        }
        let mut unsearched = BTreeSet::new();
        let boot = self.boot_since(&then);
        let since = self.changed_between(&then, boot, Some(&mut unsearched), files);
        self.known_since = then.known_since;
        self.unsearched = then.unsearched;
        let now = self.applied_at;
        self.unsearched
            .extend(unsearched.into_iter().map(|c| (c, now)));
        self.changed = then.changed;
        for (class, path) in since {
            let known = self
                .changed
                .iter()
                .position(|c| c.class == class && c.path == path);
            // One entry for each file, over all the times it changed.
            let from = known.map_or(then.applied_at, |i| self.changed.remove(i).from);
            self.changed.push(Changed {
                class,
                path,
                from,
                to: self.applied_at,
            });
        }
        let over = self.changed.len().saturating_sub(CHANGED_MAX);
        for gone in self.changed.drain(..over) {
            self.known_since = self.known_since.max(gone.to);
        }
    }

    /// Writes the list down: what it was made from is applied by now.
    pub fn keep(mut self, policy_dir: &Path) {
        let (made, now) = (self.applied_at, Timestamp::now());
        let at = self.unsearched.values_mut();
        let at = at.chain(self.changed.iter_mut().map(|c| &mut c.to));
        for at in at.chain([&mut self.known_since, &mut self.applied_at]) {
            if *at == made {
                *at = now;
            }
        }
        done(policy_dir, self.write(policy_dir));
    }
}

/// Gives `f` the inode number and the path of each file up to `levels` levels
/// below `dir`. Follows no link; what cannot be read is left out.
fn files_of(dir: &Path, levels: u32, f: &mut impl FnMut(u64, PathBuf)) {
    if levels == 0 {
        return;
    }
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => files_of(&e.path(), levels - 1, f),
            Ok(t) if t.is_file() => f(e.ino(), e.path()),
            _ => {}
        }
    }
}

/// When this boot began, from `/proc/stat`.
fn boot_time() -> Option<SystemTime> {
    let stat = trueroot_common::fsid::read_proc("stat").ok()?;
    let at = stat.lines().find_map(|l| l.strip_prefix("btime "))?;
    Some(UNIX_EPOCH + Duration::from_secs(at.trim().parse().ok()?))
}

/// Writes down what the apply of `c`, which `files` compiled from `p`, keyed.
pub fn record(policy_dir: &Path, p: &Policy, c: &CompiledPolicy, files: &FsResolver) {
    match Watched::next(policy_dir, p, c, files) {
        Ok(now) => now.keep(policy_dir),
        Err(e) => done(policy_dir, Err(e)),
    }
}

/// If the list could not be written the old file goes too: it no longer says
/// what is watched, and `plan` then says that it does not know.
pub fn done(policy_dir: &Path, written: io::Result<()>) {
    if let Err(e) = written {
        log::warn!(
            "writing {}: {e}; `trueroot plan` cannot tell which files were watched",
            policy_dir.join(FILE).display()
        );
        let _ = fs::remove_file(policy_dir.join(FILE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = "version = 2\n[[object_class]]\nid = \"s\"\nhook = \"file_open\"\n\
                          paths = [\"@/*\"]\nexclude = [\"@/not\"]\n";

    /// A directory with `files`, and what a class on all but `not` keys.
    fn keyed(dir: &Path, files: &[&str]) -> (Policy, CompiledPolicy) {
        for f in files {
            replace(dir, f);
        }
        let src = POLICY.replace('@', dir.to_str().unwrap());
        crate::policy_maps::compile_source(&src, &Default::default()).unwrap()
    }

    fn here() -> FsResolver {
        FsResolver::new(Vec::new()).unwrap()
    }

    fn replace(dir: &Path, file: &str) {
        let new = dir.join(".new");
        fs::write(&new, "x").unwrap();
        fs::rename(&new, dir.join(file)).unwrap();
    }

    fn list(dir: &Path, files: &[&str]) -> Watched {
        let (p, c) = keyed(dir, files);
        Watched::of(&p, &c).unwrap()
    }

    fn files(dir: &Path, changed: &[(String, String)]) -> Vec<String> {
        let dir = format!("{}/", dir.display());
        changed.iter().map(|(_, p)| p.replace(&dir, "")).collect()
    }

    #[test]
    fn a_replaced_file_and_a_new_one_changed_and_an_excluded_one_did_not() {
        let t = tempfile::tempdir().unwrap();
        let then = list(t.path(), &["a", "b", "not"]);
        assert!(list(t.path(), &[]).changed_since(&then).is_empty());
        // Held open, or `c` may get its inode number. The kernel would then
        // watch `c`: a row of the maps outlives its file.
        let _old = fs::File::open(t.path().join("b")).unwrap();
        let now = list(t.path(), &["b", "c", "not"]);
        assert_eq!(files(t.path(), &now.changed_since(&then)), ["b", "c"]);
        fs::remove_file(t.path().join("a")).unwrap();
        assert_eq!(files(t.path(), &now.changed_since(&then)), ["b", "c"]);
    }

    /// The kernel goes by the inode first: a file that was excluded, or of
    /// another class, stays that under a name of this class.
    #[test]
    fn a_file_that_was_excluded_and_got_a_guarded_name_is_not_watched() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().to_str().unwrap();
        let src = POLICY
            .replace("@/*", "@/in/")
            .replace("@/not", "@/in/not*")
            .replace('@', dir)
            + &format!(
                "[[object_class]]\nid = \"t\"\nhook = \"file_open\"\npaths = [\"{dir}/t*\"]\n"
            );
        fs::create_dir(t.path().join("in")).unwrap();
        for f in ["in/a", "in/not", "in/not2", "t"] {
            replace(t.path(), f);
        }
        let list = || {
            let (p, c) = crate::policy_maps::compile_source(&src, &Default::default()).unwrap();
            Watched::of(&p, &c).unwrap()
        };
        let mv = |from: &str, to: &str| {
            fs::rename(t.path().join(from), t.path().join(to)).unwrap();
        };
        let then = list();
        mv("in/a", "in/b");
        mv("in/not2", "in/not3");
        fs::write(t.path().join("in/new"), "n").unwrap();
        assert!(list().changed_since(&then).is_empty());
        mv("in/not", "in/c");
        mv("t", "in/d");
        let changed = list().changed_since(&then);
        assert_eq!(files(t.path(), &changed), ["in/c", "in/d"]);
        assert!(changed.iter().all(|(class, _)| class == "s"));
    }

    /// Two classes, each on a tree, one in the other, without the files `not*`.
    const TREES: &str = "version = 2\n\
        [[object_class]]\nid = \"s\"\nhook = \"file_open\"\n\
        paths = [\"@/in/**\"]\nexclude = [\"not*\"]\n\
        [[object_class]]\nid = \"t\"\nhook = \"file_open\"\n\
        paths = [\"@/in/deep/**\"]\nexclude = [\"not*\"]\n";

    /// What a compile of [`TREES`] for `dir` keys now.
    fn trees(dir: &Path) -> Watched {
        let src = TREES.replace('@', dir.to_str().unwrap());
        let (p, c) = crate::policy_maps::compile_source(&src, &Default::default()).unwrap();
        Watched::of(&p, &c).unwrap()
    }

    /// `in/not`, excluded, and then under a name of the class at `to`.
    /// Returns what was reported, with `then` as `f` leaves it.
    fn moved_to(to: &str, f: impl Fn(&mut Watched)) -> Vec<(String, String)> {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("in/deep/er")).unwrap();
        fs::create_dir_all(t.path().join("in/a/b")).unwrap();
        replace(t.path(), "in/not");
        let mut then = trees(t.path());
        assert_eq!(then.objects.len(), 1, "the excluded file");
        fs::rename(t.path().join("in/not"), t.path().join(to)).unwrap();
        f(&mut then);
        let dir = format!("{}/", t.path().display());
        // Before the boot, if `f` makes that another one.
        let boot = Some(SystemTime::now() + Duration::from_secs(3600));
        let changed = trees(t.path()).changed_between(&then, boot, None, &here());
        let changed = changed.into_iter();
        changed.map(|(c, p)| (c, p.replace(&dir, ""))).collect()
    }

    /// The kernel takes the class of the nearest directory, however far up.
    #[test]
    fn a_moved_file_counts_for_the_nearest_directory_above_it() {
        for (to, class) in [
            ("in/c", "s"),
            ("in/a/b/c", "s"),
            ("in/deep/c", "t"),
            ("in/deep/er/c", "t"),
        ] {
            let named = [(class.to_owned(), to.to_owned())];
            assert_eq!(moved_to(to, |_| {}), named);
        }
    }

    /// Two file systems can each have a file with one inode number.
    #[test]
    fn a_moved_file_is_known_by_its_file_system_too() {
        let elsewhere = |r: &Row| Row {
            dev: r.dev + 1,
            path: "/elsewhere/not".into(),
            ..r.clone()
        };
        let named = [("s".to_owned(), "in/c".to_owned())];
        for at in [0, 1] {
            let both = |w: &mut Watched| w.objects.insert(at, elsewhere(&w.objects[0]));
            assert_eq!(moved_to("in/c", both), named, "{at}");
        }
        let other = |w: &mut Watched| w.objects[0] = elsewhere(&w.objects[0]);
        assert!(moved_to("in/c", other).is_empty());
    }

    /// Over a reboot it is not known which of the two it is. One of them was
    /// watched in this class, and does not answer for the other.
    #[test]
    fn a_moved_file_with_two_records_over_a_reboot_is_named() {
        let named = [("s".to_owned(), "in/c".to_owned())];
        for at in [0, 1] {
            let both = |w: &mut Watched| {
                w.boot_id = "another".into();
                let watched = Row {
                    class: "s".into(),
                    dev: w.objects[0].dev + 1,
                    path: "/elsewhere/watched".into(),
                    ..w.objects[0].clone()
                };
                w.objects.insert(at, watched);
            };
            assert_eq!(moved_to("in/c", both), named, "{at}");
        }
    }

    /// The state directory is a tree of the daemon's own class. A file in it
    /// that a policy names (the canary) is in the policy's class by its inode
    /// only: a new one falls to the daemon's. A file that is the daemon's own
    /// is in no other class, a new one neither.
    #[test]
    fn a_file_in_a_directory_of_the_daemon_is_watched_by_its_inode_only() {
        let t = tempfile::tempdir().unwrap();
        for f in ["a", "config"] {
            replace(t.path(), f);
        }
        let src = POLICY.replace('@', t.path().to_str().unwrap());
        let own = trueroot_policy::SelfPaths {
            dirs: vec![t.path().to_owned()],
            files: vec![t.path().join("config")],
            ..Default::default()
        };
        let (p, c) = crate::policy_maps::compile_source(&src, &own).unwrap();
        let then = Watched::of(&p, &c).unwrap();
        assert!(list(t.path(), &[]).changed_since(&then).is_empty());
        let now = list(t.path(), &["a", "config"]);
        assert_eq!(files(t.path(), &now.changed_since(&then)), ["a"]);
    }

    /// After a reboot the same file may be on another device number, and a
    /// file made since the boot was not there to be recorded.
    #[test]
    fn over_a_reboot_devices_and_the_files_of_the_boot_do_not_count() {
        let t = tempfile::tempdir().unwrap();
        let mut then = list(t.path(), &["a", "b"]);
        then.boot_id = "another".into();
        for r in then.objects.iter_mut().chain(&mut then.dirs) {
            r.dev += 1;
        }
        let now = list(t.path(), &["b"]);
        assert!(now.changed_since(&then).is_empty());
        // Made before the boot, so replaced while the last one ran.
        let later = SystemTime::now() + Duration::from_secs(3600);
        let changed = now.changed_between(&then, Some(later), None, &here());
        assert_eq!(files(t.path(), &changed), ["b"]);
    }

    /// The numbers of another boot can be those of other files: what is guarded
    /// where a directory does not answer must not come from them.
    #[test]
    fn a_list_of_another_boot_does_not_say_where_things_are() {
        let t = tempfile::tempdir().unwrap();
        let mut then = list(t.path(), &["a"]);
        let known = then.known().expect("a list of this boot");
        assert!(known.files.contains_key(&t.path().join("a")));
        then.boot_id = "another".into();
        assert!(then.known().is_none());
    }

    /// The list stays small, and does not claim to know what it dropped.
    #[test]
    fn a_dropped_change_moves_what_is_known() {
        let t = tempfile::tempdir().unwrap();
        let mut then = list(t.path(), &["a"]);
        let old = then.applied_at - Duration::from_secs(1000);
        then.known_since = old;
        then.changed = (0..CHANGED_MAX)
            .map(|i| Changed {
                class: "s".into(),
                path: format!("/{i}"),
                from: old,
                to: old + Duration::from_secs(1 + i as u64),
            })
            .collect();
        let mut now = list(t.path(), &["a"]);
        now.follow(then.clone(), &here());
        assert_eq!(now.changed.len(), CHANGED_MAX);
        assert_eq!(now.known_since, old + Duration::from_secs(1));
        // The same file again is not one more.
        let mut next = list(t.path(), &["a"]);
        next.follow(now.clone(), &here());
        assert_eq!(next.changed.len(), CHANGED_MAX);
        assert_eq!(next.known_since, now.known_since);
        let last = next.changed.last().unwrap();
        assert_eq!((last.from, last.to), (then.applied_at, next.applied_at));
    }

    /// Only a class with a directory can have got a file that another class,
    /// or none, had. The daemon's own program is another file after each
    /// upgrade, and what was the daemon's stays guarded.
    #[test]
    fn what_was_not_searched_is_told_by_class() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().to_str().unwrap();
        fs::create_dir(t.path().join("in")).unwrap();
        for f in ["a", "b", "own", "in/c", "d"] {
            replace(t.path(), f);
        }
        let src = POLICY.replace("@/*", "@/in/\", \"@/d").replace('@', dir)
            + &format!(
                "[[object_class]]\nid = \"t\"\nhook = \"file_open\"\n\
                 paths = [\"{dir}/a\", \"{dir}/b\"]\n"
            );
        let own = trueroot_policy::SelfPaths {
            files: vec![t.path().join("own")],
            ..Default::default()
        };
        let list = || {
            let (p, c) = crate::policy_maps::compile_source(&src, &own).unwrap();
            Watched::of(&p, &c).unwrap()
        };
        let first = list();
        // Held open, so that no new file gets one of their inode numbers.
        let _held = ["a", "own"].map(|f| fs::File::open(t.path().join(f)).unwrap());
        replace(t.path(), "own");
        let mut second = list();
        second.follow(first.clone(), &here());
        assert_eq!(second.known_since_for("s"), first.applied_at);
        replace(t.path(), "a");
        let mut third = list();
        third.follow(second, &here());
        assert_eq!(third.known_since_for("s"), third.applied_at);
        assert_eq!(third.known_since_for("t"), first.applied_at);
        let mut fourth = list();
        fourth.follow(third.clone(), &here());
        assert_eq!(fourth.known_since_for("s"), third.applied_at);
        // The class of the file itself is not concerned.
        replace(t.path(), "d");
        let mut fifth = list();
        fifth.follow(fourth, &here());
        assert_eq!(fifth.known_since_for("s"), third.applied_at);
    }

    /// An excluded file that got a second name in its class is not excluded at
    /// the next apply, though the first name is still there. Until then the
    /// kernel left it out under both. An apply does not look for the second
    /// name, so the time before it is unknown, and not taken for watched.
    #[test]
    fn a_second_name_at_an_apply_leaves_the_time_before_it_unknown() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("in/deep")).unwrap();
        replace(t.path(), "in/not");
        let first = trees(t.path());
        let mut second = trees(t.path());
        second.follow(first.clone(), &here());
        assert_eq!(second.known_since_for("s"), first.applied_at);
        fs::hard_link(t.path().join("in/not"), t.path().join("in/c")).unwrap();
        let mut third = trees(t.path());
        assert_eq!((second.objects.len(), third.objects.len()), (1, 0));
        // `plan` looks for it, and names it.
        let changed = third.changed_since(&second);
        assert_eq!(files(t.path(), &changed), ["in/c"]);
        third.follow(second, &here());
        assert_eq!(third.known_since_for("s"), third.applied_at);
        assert!(third.changed.is_empty());
        // Watched from here on.
        let mut fourth = trees(t.path());
        fourth.follow(third.clone(), &here());
        assert_eq!(fourth.known_since_for("s"), third.applied_at);
    }

    /// The list of the apply before does not stand for this one.
    #[test]
    fn a_list_that_cannot_be_written_leaves_no_old_one() {
        let t = tempfile::tempdir().unwrap();
        let (files, state) = (t.path().join("files"), t.path().join("state"));
        fs::create_dir(&files).unwrap();
        let (p, c) = keyed(&files, &["a"]);
        record(&state, &p, &c, &here());
        assert!(Watched::read(&state).is_ok());
        // A directory in the way of the temporary file.
        fs::create_dir(state.join(format!(".{FILE}.tmp"))).unwrap();
        record(&state, &p, &c, &here());
        assert!(!state.join(FILE).exists());
    }

    /// Whoever can list a directory can keep others from listing it, and the
    /// daemon is not ready before the first apply is written down.
    #[test]
    fn an_apply_opens_no_directory_of_a_class() {
        let t = tempfile::tempdir().unwrap();
        let (files, state) = (t.path().join("files"), t.path().join("state"));
        fs::create_dir(&files).unwrap();
        let src = POLICY.replace("@/*", "@/").replace("@/not", "@/not*");
        let src = src.replace('@', files.to_str().unwrap());
        let apply = || {
            replace(&files, "not");
            crate::policy_maps::compile_source(&src, &Default::default()).unwrap()
        };
        let (p, c) = apply();
        record(&state, &p, &c, &here());
        let (p, c) = apply();
        let dir = std::ffi::CString::new(files.to_str().unwrap()).unwrap();
        // SAFETY: plain syscalls on a descriptor and a buffer of this test.
        let opened = unsafe {
            let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
            assert!(libc::inotify_add_watch(fd, dir.as_ptr(), libc::IN_OPEN) >= 0);
            record(&state, &p, &c, &here());
            let mut events = [0u8; 4096];
            let n = libc::read(fd, events.as_mut_ptr().cast(), events.len());
            libc::close(fd);
            n
        };
        assert!(Watched::read(&state).is_ok());
        assert_eq!(opened, -1, "bytes of events: the directory was opened");
    }

    #[test]
    fn other_classes_begin_a_new_list() {
        let t = tempfile::tempdir().unwrap();
        let mut then = list(t.path(), &["a"]);
        then.classes = "other".into();
        let mut now = list(t.path(), &["a"]);
        now.follow(then, &here());
        assert!(now.changed.is_empty());
        assert_eq!(now.known_since, now.applied_at);
    }
}
