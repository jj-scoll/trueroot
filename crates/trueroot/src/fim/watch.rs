//! The watch set (`fim.toml`): which paths file integrity looks at and how
//! each is judged.
//!
//! Paths in a watch file and names found on disk are untrusted. Nothing here
//! follows a symlink: a matched symlink is watched as a symlink, a recursive
//! walk descends real directories only, and a `~/` match whose directory
//! resolves outside its home is dropped.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use glob::{MatchOptions, Pattern};
use serde::Deserialize;
use trueroot_common::fim_watch;
use trueroot_policy::FsResolver;

use crate::config::Config;

/// Capacity of the kernel's `FIM_INODE` map (plan D5).
pub const CAP_FILES: usize = 16_384;
/// Capacity of the kernel's `FIM_DIR` map (plan D5).
pub const CAP_DIRS: usize = 4_096;

/// Ids starting with this are the daemon's own sets.
pub const RESERVED_PREFIX: &str = "trueroot.";
/// Built-in set: the active watch file.
pub const STATE_SET: &str = "trueroot.fim-state";
/// Built-in set: the package databases the truth sources read.
pub const TRUTH_SET: &str = "trueroot.fim-truth";

/// The database files behind the truth sources (`fim::truth`), watched as a
/// trust channel. The dpkg `info` directory (thousands of files) and the
/// NixOS generation link are not here; `docs/limitations.md` says so.
pub const TRUTH_DB_PATHS: &[&str] = &[
    "/var/lib/dpkg/status",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/rpm/rpmdb.sqlite",
];

/// The file name of the active watch set inside `Config::fim_dir`.
pub const ACTIVE: &str = "active.toml";

const MATCH: MatchOptions = MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: false,
};

/// What of a file's content is compared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Content {
    /// SHA-256 of the bytes.
    #[default]
    Hash,
    /// A file that only grows (`known_hosts`): growth is not a change.
    AppendOnly,
    /// A symlink's target string only.
    LinkTarget,
    /// Metadata only, for generated files that churn.
    Ignore,
}

/// What a change is compared against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Judge {
    /// The local baseline.
    #[default]
    Baseline,
    /// A truth source first, then the baseline.
    Truth,
    /// Nothing: the change is recorded.
    Record,
    /// Always a finding unless the writer is a package manager.
    TrustChannel,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchSet {
    pub id: String,
    pub paths: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub content: Content,
    #[serde(default)]
    pub judge: Judge,
    #[serde(default)]
    pub redact: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchFile {
    pub version: u32,
    #[serde(default)]
    pub set: Vec<WatchSet>,
}

#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error("parsing watch set: {0}")]
    Parse(String),
    #[error("watch set version {0} is not supported (want 1)")]
    Version(u32),
    #[error("set id `{0}` is used twice")]
    DuplicateId(String),
    #[error("set id `{0}` is empty or reserved (`trueroot.` is the daemon's)")]
    ReservedId(String),
    #[error("set `{0}` has no paths")]
    EmptyPaths(String),
    #[error("set `{set}`: path `{path}` must start with `/` or `~/` and hold no `..`")]
    BadPath { set: String, path: String },
    #[error("set `{set}`: bad pattern `{pattern}`: {why}")]
    BadGlob {
        set: String,
        pattern: String,
        why: String,
    },
    #[error("the watch set names more than {cap} files; set `{set}` alone matches {count} or more")]
    TooManyFiles {
        set: String,
        count: usize,
        cap: usize,
    },
    #[error("the watch set names {count} directories, more than the {cap} that fit")]
    TooManyDirs { count: usize, cap: usize },
    #[error("reading {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
}

fn has_parent_component(pattern: &str) -> bool {
    Path::new(pattern)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

fn check_glob(set: &str, pattern: &str) -> Result<(), WatchError> {
    Pattern::new(pattern.strip_prefix("~/").unwrap_or(pattern))
        .map(|_| ())
        .map_err(|e| WatchError::BadGlob {
            set: set.to_owned(),
            pattern: pattern.to_owned(),
            why: e.msg.to_owned(),
        })
}

fn validate(w: &WatchFile, allow_reserved: bool) -> Result<(), WatchError> {
    if w.version != 1 {
        return Err(WatchError::Version(w.version));
    }
    let mut seen = std::collections::BTreeSet::new();
    for s in &w.set {
        if s.id.is_empty() || (!allow_reserved && s.id.starts_with(RESERVED_PREFIX)) {
            return Err(WatchError::ReservedId(s.id.clone()));
        }
        if !seen.insert(s.id.as_str()) {
            return Err(WatchError::DuplicateId(s.id.clone()));
        }
        if s.paths.is_empty() {
            return Err(WatchError::EmptyPaths(s.id.clone()));
        }
        for p in &s.paths {
            if !(p.starts_with('/') || p.starts_with("~/")) || has_parent_component(p) {
                return Err(WatchError::BadPath {
                    set: s.id.clone(),
                    path: p.clone(),
                });
            }
            check_glob(&s.id, p)?;
        }
        for x in &s.exclude {
            if has_parent_component(x) {
                return Err(WatchError::BadPath {
                    set: s.id.clone(),
                    path: x.clone(),
                });
            }
            check_glob(&s.id, x)?;
        }
    }
    Ok(())
}

/// Parses and validates a watch file. Unknown keys are errors: a misspelt
/// `exclude` must not silently widen a set.
pub fn parse(text: &str) -> Result<WatchFile, WatchError> {
    let w: WatchFile = toml::from_str(text).map_err(|e| WatchError::Parse(e.to_string()))?;
    validate(&w, false)?;
    Ok(w)
}

/// The watch set shipped in the binary.
pub fn default_watch() -> WatchFile {
    parse(include_str!("../../assets/fim.toml")).expect("the embedded fim.toml is valid")
}

fn built_in(id: &str, paths: Vec<String>) -> WatchSet {
    WatchSet {
        id: id.to_owned(),
        paths,
        exclude: Vec::new(),
        recursive: false,
        content: Content::Hash,
        judge: Judge::TrustChannel,
        redact: false,
    }
}

/// `w` followed by the two built-in trust-channel sets.
pub fn with_built_ins(mut w: WatchFile, cfg: &Config) -> WatchFile {
    let active = cfg.fim_dir().join(ACTIVE);
    w.set.push(built_in(
        STATE_SET,
        vec![Pattern::escape(&active.to_string_lossy())],
    ));
    w.set.push(built_in(
        TRUTH_SET,
        TRUTH_DB_PATHS.iter().map(|p| (*p).to_owned()).collect(),
    ));
    w
}

/// The active watch set: `fim_dir()/active.toml` if present, else the
/// default; then the built-in sets. An invalid active file is an error.
pub fn load(cfg: &Config) -> Result<WatchFile, WatchError> {
    let path = cfg.fim_dir().join(ACTIVE);
    let w = match fs::read_to_string(&path) {
        Ok(text) => parse(&text)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => default_watch(),
        Err(source) => return Err(WatchError::Read { path, source }),
    };
    Ok(with_built_ins(w, cfg))
}

/// What a watch file names on this host, by path. Nothing is opened.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expanded {
    /// Every watched object that is not a directory, with its set index.
    pub files: Vec<(PathBuf, usize)>,
    /// The directories the kernel is told about: set index and
    /// [`fim_watch`] flags (`RECURSIVE` for the root of a recursive match,
    /// `ENTRIES` for a plain directory and for the parent of a
    /// singly-watched file).
    pub dirs: Vec<(PathBuf, usize, u32)>,
    /// Directories below a recursive root: set index and depth below the
    /// root (a root's child is 1).
    pub subdirs: Vec<(PathBuf, usize, u32)>,
    /// Sets that matched nothing. Not an error: paths differ per distro.
    pub empty_sets: Vec<String>,
    /// `~/` matches dropped because their directory resolves outside the
    /// home.
    pub escaped: Vec<PathBuf>,
}

/// `pattern` with a leading `~/` replaced by each home, paired with it.
fn expand_home<'a>(pattern: &str, homes: &'a [PathBuf]) -> Vec<(String, Option<&'a Path>)> {
    match pattern.strip_prefix("~/") {
        Some(rest) => homes
            .iter()
            .map(|h| {
                let home = h.to_string_lossy();
                let p = format!("{}/{rest}", Pattern::escape(home.trim_end_matches('/')));
                (p, Some(h.as_path()))
            })
            .collect(),
        None => vec![(pattern.to_owned(), None)],
    }
}

fn excluded(set: &WatchSet, path: &Path, homes: &[PathBuf]) -> bool {
    set.exclude.iter().any(|e| {
        if e.contains('/') {
            expand_home(e, homes)
                .iter()
                .any(|(x, _)| Pattern::new(x).is_ok_and(|p| p.matches_path_with(path, MATCH)))
        } else {
            let name = path.file_name().map(|n| n.to_string_lossy());
            Pattern::new(e).is_ok_and(|p| name.is_some_and(|n| p.matches_with(&n, MATCH)))
        }
    })
}

/// True when the directory holding `path` resolves inside `home`.
fn stays_in(home: &Path, path: &Path) -> bool {
    let Ok(home) = fs::canonicalize(home) else {
        return false;
    };
    path.parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .is_some_and(|p| p.starts_with(&home))
}

struct Walk<'a> {
    w: &'a WatchFile,
    homes: &'a [PathBuf],
    files: BTreeMap<PathBuf, usize>,
    dirs: BTreeMap<PathBuf, (usize, u32)>,
    subdirs: BTreeMap<PathBuf, (usize, u32)>,
    per_set: Vec<usize>,
    /// Stop walking once this many files are named: the answer is "too
    /// many" and the walk of a pattern like `/**` would not end soon.
    limit: usize,
}

impl Walk<'_> {
    fn full(&self) -> bool {
        self.files.len() >= self.limit
    }

    fn file(&mut self, path: PathBuf, set: usize) {
        if let std::collections::btree_map::Entry::Vacant(v) = self.files.entry(path) {
            v.insert(set);
            self.per_set[set] += 1;
        }
    }

    /// The entries of `dir`, sorted, minus the set's excludes. An unreadable
    /// directory has none.
    fn entries(&self, dir: &Path, set: usize) -> Vec<(PathBuf, bool)> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out: Vec<(PathBuf, bool)> = rd
            .flatten()
            .filter_map(|e| {
                let path = e.path();
                // `file_type` does not follow a symlink.
                let is_dir = e.file_type().ok()?.is_dir();
                (!excluded(&self.w.set[set], &path, self.homes)).then_some((path, is_dir))
            })
            .collect();
        out.sort();
        out
    }

    fn tree(&mut self, dir: &Path, set: usize, depth: u32) {
        for (path, is_dir) in self.entries(dir, set) {
            if self.full() {
                return;
            }
            if is_dir {
                self.subdirs.entry(path.clone()).or_insert((set, depth));
                self.tree(&path, set, depth + 1);
            } else {
                self.file(path, set);
            }
        }
    }

    /// A directory keeps the first set that names it and the union of the
    /// flags every set asks for.
    fn dir(&mut self, path: PathBuf, set: usize, flag: u32) {
        self.dirs.entry(path).or_insert((set, 0)).1 |= flag;
    }

    fn matched(&mut self, path: PathBuf, set: usize) {
        let Ok(md) = fs::symlink_metadata(&path) else {
            return;
        };
        if !md.is_dir() {
            if let Some(parent) = path.parent() {
                self.dir(parent.to_owned(), set, fim_watch::ENTRIES);
            }
            self.file(path, set);
        } else if self.w.set[set].recursive {
            self.dir(path.clone(), set, fim_watch::RECURSIVE);
            self.tree(&path, set, 1);
        } else {
            self.dir(path.clone(), set, fim_watch::ENTRIES);
            for (entry, is_dir) in self.entries(&path, set) {
                if !is_dir {
                    self.file(entry, set);
                }
            }
        }
    }
}

/// Resolves `w` against the filesystem, with `~/` standing for each of
/// `homes`. A path two sets name belongs to the first. More than
/// `cap_files` files or `cap_dirs` kernel-visible directories is an error
/// naming the largest set.
pub fn expand_in(
    w: &WatchFile,
    homes: &[PathBuf],
    cap_files: usize,
    cap_dirs: usize,
) -> Result<Expanded, WatchError> {
    let mut walk = Walk {
        w,
        homes,
        files: BTreeMap::new(),
        dirs: BTreeMap::new(),
        subdirs: BTreeMap::new(),
        per_set: vec![0; w.set.len()],
        limit: cap_files.saturating_add(1),
    };
    let mut out = Expanded::default();
    for (i, set) in w.set.iter().enumerate() {
        let mut any = false;
        for (pattern, home) in set.paths.iter().flat_map(|p| expand_home(p, homes)) {
            let Ok(matches) = glob::glob_with(&pattern, MATCH) else {
                continue;
            };
            for path in matches.flatten() {
                if walk.full() {
                    break;
                }
                if excluded(set, &path, homes) {
                    continue;
                }
                if home.is_some_and(|h| !stays_in(h, &path)) {
                    out.escaped.push(path);
                    continue;
                }
                any = true;
                walk.matched(path, i);
            }
        }
        if !any {
            out.empty_sets.push(set.id.clone());
        }
    }
    if walk.files.len() > cap_files {
        let (set, count) = walk
            .per_set
            .iter()
            .enumerate()
            .max_by_key(|(_, n)| **n)
            .map(|(i, n)| (w.set[i].id.clone(), *n))
            .unwrap_or_default();
        return Err(WatchError::TooManyFiles {
            set,
            count,
            cap: cap_files,
        });
    }
    if walk.dirs.len() > cap_dirs {
        return Err(WatchError::TooManyDirs {
            count: walk.dirs.len(),
            cap: cap_dirs,
        });
    }
    out.files = walk.files.into_iter().collect();
    out.dirs = walk.dirs.into_iter().map(|(p, (s, f))| (p, s, f)).collect();
    out.subdirs = walk
        .subdirs
        .into_iter()
        .map(|(p, (s, d))| (p, s, d))
        .collect();
    Ok(out)
}

/// The homes `~/` stands for: the policy compiler's
/// ([`trueroot_policy::homes_from_passwd`] on `/etc/passwd`).
pub fn system_homes() -> Vec<PathBuf> {
    FsResolver::system().map(|r| r.homes).unwrap_or_default()
}

/// [`expand_in`] for this host's homes.
pub fn expand(w: &WatchFile, cap_files: usize, cap_dirs: usize) -> Result<Expanded, WatchError> {
    expand_in(w, &system_homes(), cap_files, cap_dirs)
}

impl WatchFile {
    /// The set a path belongs to, whether or not it exists: the first set
    /// with a pattern that matches the path itself, its directory, or (for a
    /// recursive set) any directory above it, and no exclude that matches.
    /// This is the leaf-name filter for a record from an `ENTRIES`
    /// directory.
    pub fn set_for(&self, path: &Path, homes: &[PathBuf]) -> Option<usize> {
        self.set.iter().position(|set| {
            if excluded(set, path, homes) {
                return false;
            }
            set.paths
                .iter()
                .flat_map(|p| expand_home(p, homes))
                .filter_map(|(p, _)| Pattern::new(&p).ok())
                .any(|p| {
                    if p.matches_path_with(path, MATCH) {
                        return true;
                    }
                    let mut above = path.ancestors().skip(1);
                    match above.next() {
                        Some(dir) if p.matches_path_with(dir, MATCH) => true,
                        _ => set.recursive && above.any(|d| p.matches_path_with(d, MATCH)),
                    }
                })
        })
    }

    /// Index of the set with this id.
    pub fn index_of(&self, id: &str) -> Option<usize> {
        self.set.iter().position(|s| s.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    fn one(body: &str) -> String {
        format!("version = 1\n[[set]]\nid = \"t\"\n{body}\n")
    }

    fn set_in(root: &Path, body: &str) -> WatchFile {
        parse(&one(&body.replace("ROOT", &root.to_string_lossy()))).unwrap()
    }

    #[test]
    fn unknown_key_is_rejected() {
        let e = parse(&one("paths = [\"/etc/passwd\"]\nexclud = []")).unwrap_err();
        assert!(e.to_string().contains("exclud"), "{e}");
        let e = parse("version = 1\nsets = []\n").unwrap_err();
        assert!(e.to_string().contains("sets"), "{e}");
    }

    #[test]
    fn relative_path_is_rejected() {
        for p in ["etc/passwd", "./x", "~user/x", "/etc/../shadow"] {
            let e = parse(&one(&format!("paths = [\"{p}\"]"))).unwrap_err();
            assert!(matches!(e, WatchError::BadPath { .. }), "{p}: {e}");
            assert!(e.to_string().contains(p), "{e}");
        }
        parse(&one(
            "paths = [\"/etc/passwd\", \"~/.ssh/authorized_keys\"]",
        ))
        .unwrap();
    }

    #[test]
    fn bad_glob_is_rejected() {
        let e = parse(&one("paths = [\"/etc/[\"]")).unwrap_err();
        assert!(matches!(e, WatchError::BadGlob { .. }), "{e}");
        let e = parse(&one("paths = [\"/etc/x\"]\nexclude = [\"[\"]")).unwrap_err();
        assert!(matches!(e, WatchError::BadGlob { .. }), "{e}");
    }

    #[test]
    fn version_2_is_rejected() {
        let e = parse("version = 2\n").unwrap_err();
        assert!(matches!(e, WatchError::Version(2)), "{e}");
    }

    #[test]
    fn empty_paths_duplicate_and_reserved_ids_are_rejected() {
        let e = parse(&one("paths = []")).unwrap_err();
        assert!(matches!(e, WatchError::EmptyPaths(_)), "{e}");
        let two = "version = 1\n[[set]]\nid = \"a\"\npaths = [\"/x\"]\n[[set]]\nid = \"a\"\npaths = [\"/y\"]\n";
        let e = parse(two).unwrap_err();
        assert!(matches!(e, WatchError::DuplicateId(_)), "{e}");
        let e =
            parse("version = 1\n[[set]]\nid = \"trueroot.mine\"\npaths = [\"/x\"]\n").unwrap_err();
        assert!(matches!(e, WatchError::ReservedId(_)), "{e}");
    }

    #[test]
    fn defaults_are_hash_baseline_unredacted() {
        let w = parse(&one("paths = [\"/etc/passwd\"]")).unwrap();
        let s = &w.set[0];
        assert!(s.exclude.is_empty());
        assert!(!s.recursive);
        assert_eq!(s.content, Content::Hash);
        assert_eq!(s.judge, Judge::Baseline);
        assert!(!s.redact);
    }

    #[test]
    fn attributes_parse() {
        let w = parse(&one(
            "paths = [\"/x\"]\ncontent = \"append_only\"\njudge = \"trust_channel\"\nredact = true\nrecursive = true",
        ))
        .unwrap();
        let s = &w.set[0];
        assert_eq!(s.content, Content::AppendOnly);
        assert_eq!(s.judge, Judge::TrustChannel);
        assert!(s.redact && s.recursive);
        for (text, c) in [
            ("link_target", Content::LinkTarget),
            ("ignore", Content::Ignore),
        ] {
            let w = parse(&one(&format!("paths = [\"/x\"]\ncontent = \"{text}\""))).unwrap();
            assert_eq!(w.set[0].content, c);
        }
        for (text, j) in [("truth", Judge::Truth), ("record", Judge::Record)] {
            let w = parse(&one(&format!("paths = [\"/x\"]\njudge = \"{text}\""))).unwrap();
            assert_eq!(w.set[0].judge, j);
        }
    }

    #[test]
    fn default_asset_parses_and_has_unique_ids() {
        let w = default_watch();
        assert_eq!(w.version, 1);
        assert!(w.set.len() >= 10, "{}", w.set.len());
        let mut ids: Vec<&str> = w.set.iter().map(|s| s.id.as_str()).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n);
    }

    #[test]
    fn default_asset_watches_linpeas_paths() {
        let w = default_watch();
        let init = w.set.iter().find(|s| s.id == "init").expect("init set");
        for p in [
            "/etc/update-motd.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/etc/anacrontab",
        ] {
            assert!(init.paths.iter().any(|q| q == p), "{p} is not in init");
        }
        let bin = w
            .set
            .iter()
            .find(|s| s.id == "local-bin")
            .expect("no local-bin set");
        assert_eq!(bin.paths, ["/usr/local/bin", "/usr/local/sbin"]);
        assert!(bin.recursive);
        assert_eq!(bin.judge, Judge::Record);
    }

    /// Web-runtime slice 2 (design §5.3): PHP configuration, Debian's and
    /// the RHEL family's, and `/usr/lib/php`, judged by the package
    /// database. An edit by an untagged (SSH-borne) root has no policy
    /// record, so this set is its witness.
    #[test]
    fn default_asset_watches_php_config() {
        let w = default_watch();
        let i = w.index_of("php").expect("no php set");
        let php = &w.set[i];
        assert!(php.recursive);
        assert_eq!(php.judge, Judge::Truth);
        for p in [
            "/etc/php/8.2/fpm/conf.d/zz.ini",
            "/etc/php/8.2/cli/php.ini",
            "/etc/php.ini",
            "/etc/php.d/zz.ini",
            "/etc/php-fpm.conf",
            "/etc/php-fpm.d/www.conf",
            "/usr/lib/php/20220829/zz.so",
            "/opt/plesk/php/8.2/etc/php.d/zz.ini",
        ] {
            assert_eq!(w.set_for(Path::new(p), &[]), Some(i), "{p}");
        }
        assert_ne!(w.set_for(Path::new("/etc/phpmyadmin/x"), &[]), Some(i));
    }

    /// Gap DET-7: each set with paths it must and must not claim, in the
    /// Debian and RHEL-family locations, and how it is judged.
    #[test]
    fn default_asset_watches_auth_binaries_spools_and_startup_files() {
        let w = default_watch();
        let homes = [PathBuf::from("/root"), PathBuf::from("/home/u")];
        type Row = (
            &'static str,
            Judge,
            &'static [&'static str],
            &'static [&'static str],
        );
        let rows: [Row; 6] = [
            (
                "pam-modules",
                Judge::Truth,
                &[
                    "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
                    "/usr/lib/aarch64-linux-gnu/security/pam_unix.so",
                    "/usr/lib64/security/pam_unix.so",
                    "/usr/lib64/security/pam_filter/upperLOWER",
                ],
                &["/usr/lib/x86_64-linux-gnu/libpam.so.0"],
            ),
            (
                "system-bin",
                Judge::Truth,
                &[
                    "/usr/sbin/sshd",
                    "/usr/lib/openssh/sshd-session",
                    "/usr/libexec/openssh/sshd-session",
                    "/usr/bin/sudo",
                    "/usr/bin/ssh",
                ],
                &["/usr/bin/sudoreplay", "/usr/lib/openssh/sftp-server"],
            ),
            (
                "job-spools",
                Judge::Baseline,
                &[
                    "/var/spool/cron/crontabs/root",
                    "/var/spool/cron/root",
                    "/var/spool/cron/atjobs/a0000101a2b3c4",
                    "/var/spool/at/a0000101a2b3c4",
                ],
                &[
                    "/var/spool/cron/atspool/a0000101a2b3c4",
                    "/var/spool/cron/atjobs/.SEQ",
                    "/var/spool/at/spool/a0000101a2b3c4",
                    "/var/spool/at/.SEQ",
                    "/var/spool/anacron/cron.daily",
                ],
            ),
            (
                "user-units",
                Judge::Baseline,
                &[
                    "/root/.config/systemd/user/x.service",
                    "/home/u/.config/systemd/user/default.target.wants/x.service",
                    "/home/u/.local/share/systemd/user/x.service",
                ],
                &["/home/u/.config/systemd/x.conf"],
            ),
            (
                "shell-startup",
                Judge::Baseline,
                &[
                    "/root/.bashrc",
                    "/root/.profile",
                    "/home/u/.bash_profile",
                    "/home/u/.zshenv",
                ],
                &["/home/u/.bash_history", "/home/u/.bashrc.swp"],
            ),
            (
                "init",
                Judge::Truth,
                &["/etc/zsh/zshenv", "/etc/zshrc"],
                &["/etc/zsh_command_not_found"],
            ),
        ];
        for (id, judge, inside, outside) in rows {
            let i = w.index_of(id).unwrap_or_else(|| panic!("no {id} set"));
            assert_eq!(w.set[i].judge, judge, "{id}");
            for p in inside {
                assert_eq!(w.set_for(Path::new(p), &homes), Some(i), "{id}: {p}");
            }
            for p in outside {
                assert_ne!(w.set_for(Path::new(p), &homes), Some(i), "{id}: {p}");
            }
        }
    }

    #[test]
    fn default_asset_redacts_shadow_and_private_keys() {
        let w = default_watch();
        for secret in [
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/ssh/ssh_host_*_key",
            "~/.ssh/id_*",
        ] {
            let sets: Vec<&WatchSet> = w
                .set
                .iter()
                .filter(|s| s.paths.iter().any(|p| p == secret))
                .collect();
            assert!(!sets.is_empty(), "{secret} is not in the default watch set");
            for s in sets {
                assert!(s.redact, "{} names {secret} without redact", s.id);
            }
        }
    }

    #[test]
    fn load_appends_the_built_in_trust_channel_sets() {
        let d = tempfile::tempdir().unwrap();
        let cfg = Config {
            state_dir: d.path().to_owned(),
            ..Config::default()
        };
        let w = load(&cfg).unwrap();
        let n = default_watch().set.len();
        assert_eq!(w.set.len(), n + 2);
        let state = &w.set[n];
        assert_eq!(state.id, STATE_SET);
        assert_eq!(state.judge, Judge::TrustChannel);
        assert!(state.paths[0].starts_with(&*cfg.fim_dir().to_string_lossy()));
        let truth = &w.set[n + 1];
        assert_eq!(truth.id, TRUTH_SET);
        assert_eq!(truth.judge, Judge::TrustChannel);

        fs::create_dir_all(cfg.fim_dir()).unwrap();
        fs::write(cfg.fim_dir().join("active.toml"), one("paths = [\"/x\"]")).unwrap();
        let w = load(&cfg).unwrap();
        assert_eq!(w.set.len(), 3);
        assert_eq!(w.set[0].id, "t");

        fs::write(cfg.fim_dir().join("active.toml"), "version = 9\n").unwrap();
        assert!(load(&cfg).is_err());
    }

    fn tree(root: &Path, files: &[&str]) {
        for f in files {
            let p = root.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, f).unwrap();
        }
    }

    fn names(root: &Path, v: &[(PathBuf, usize)]) -> Vec<String> {
        let mut out: Vec<String> = v
            .iter()
            .map(|(p, _)| p.strip_prefix(root).unwrap().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    }

    #[test]
    fn single_file_adds_parent_with_entries_flag() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path(), &["etc/passwd", "etc/other"]);
        let w = set_in(d.path(), "paths = [\"ROOT/etc/passwd\"]");
        let x = expand_in(&w, &[], CAP_FILES, CAP_DIRS).unwrap();
        assert_eq!(names(d.path(), &x.files), ["etc/passwd"]);
        assert_eq!(x.dirs, vec![(d.path().join("etc"), 0, fim_watch::ENTRIES)]);
        assert!(x.empty_sets.is_empty());
    }

    #[test]
    fn recursive_set_lists_the_tree_and_its_root() {
        let d = tempfile::tempdir().unwrap();
        tree(
            d.path(),
            &["r/a", "r/s/b", "r/s/t/c", "r/skip.bak", "r/no/x"],
        );
        let w = set_in(
            d.path(),
            "paths = [\"ROOT/r\"]\nrecursive = true\nexclude = [\"*.bak\", \"ROOT/r/no\"]",
        );
        let x = expand_in(&w, &[], CAP_FILES, CAP_DIRS).unwrap();
        assert_eq!(names(d.path(), &x.files), ["r/a", "r/s/b", "r/s/t/c"]);
        assert_eq!(x.dirs, vec![(d.path().join("r"), 0, fim_watch::RECURSIVE)]);
        assert_eq!(
            x.subdirs,
            vec![(d.path().join("r/s"), 0, 1), (d.path().join("r/s/t"), 0, 2)]
        );
    }

    #[test]
    fn plain_directory_watches_its_entries_only() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path(), &["r/a", "r/s/b"]);
        let w = set_in(d.path(), "paths = [\"ROOT/r\"]");
        let x = expand_in(&w, &[], CAP_FILES, CAP_DIRS).unwrap();
        assert_eq!(names(d.path(), &x.files), ["r/a"]);
        assert_eq!(x.dirs, vec![(d.path().join("r"), 0, fim_watch::ENTRIES)]);
        assert!(x.subdirs.is_empty());
    }

    #[test]
    fn symlinks_are_watched_not_followed() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path(), &["outside/secret", "r/a"]);
        symlink(d.path().join("outside"), d.path().join("r/link")).unwrap();
        let w = set_in(d.path(), "paths = [\"ROOT/r\"]\nrecursive = true");
        let x = expand_in(&w, &[], CAP_FILES, CAP_DIRS).unwrap();
        assert_eq!(names(d.path(), &x.files), ["r/a", "r/link"]);
        assert!(x.subdirs.is_empty());
    }

    #[test]
    fn home_pattern_expands_per_home_and_drops_escapes() {
        let d = tempfile::tempdir().unwrap();
        tree(
            d.path(),
            &[
                "home/a/.ssh/authorized_keys",
                "home/b/x",
                "etc/authorized_keys",
            ],
        );
        // b's `.ssh` points outside b's home.
        symlink(d.path().join("etc"), d.path().join("home/b/.ssh")).unwrap();
        let homes = [d.path().join("home/a"), d.path().join("home/b")];
        let w = parse(&one("paths = [\"~/.ssh/authorized_keys\"]")).unwrap();
        let x = expand_in(&w, &homes, CAP_FILES, CAP_DIRS).unwrap();
        assert_eq!(names(d.path(), &x.files), ["home/a/.ssh/authorized_keys"]);
        assert_eq!(
            x.escaped,
            vec![d.path().join("home/b/.ssh/authorized_keys")]
        );
    }

    #[test]
    fn check_rejects_over_capacity_and_reports_empty_sets() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path(), &["r/1", "r/2", "r/3", "r/4", "r/5"]);
        let text = format!(
            "version = 1\n[[set]]\nid = \"big\"\npaths = [\"{0}/r\"]\nrecursive = true\n[[set]]\nid = \"nothing\"\npaths = [\"{0}/absent/*\"]\n",
            d.path().display()
        );
        let w = parse(&text).unwrap();
        let e = expand_in(&w, &[], 4, CAP_DIRS).unwrap_err();
        assert!(
            matches!(&e, WatchError::TooManyFiles { set, count: 5, cap: 4 } if set == "big"),
            "{e}"
        );
        assert!(
            e.to_string().contains("big") && e.to_string().contains('5'),
            "{e}"
        );

        let x = expand_in(&w, &[], 5, CAP_DIRS).unwrap();
        assert_eq!(x.files.len(), 5);
        assert_eq!(x.empty_sets, ["nothing"]);

        let e = expand_in(&w, &[], 5, 0).unwrap_err();
        assert!(matches!(e, WatchError::TooManyDirs { .. }), "{e}");
    }

    #[test]
    fn first_set_wins_a_path_two_sets_name() {
        let d = tempfile::tempdir().unwrap();
        tree(d.path(), &["r/a"]);
        let text = format!(
            "version = 1\n[[set]]\nid = \"one\"\npaths = [\"{0}/r/a\"]\n[[set]]\nid = \"two\"\npaths = [\"{0}/r\"]\nrecursive = true\n",
            d.path().display()
        );
        let w = parse(&text).unwrap();
        let x = expand_in(&w, &[], CAP_FILES, CAP_DIRS).unwrap();
        assert_eq!(x.files, vec![(d.path().join("r/a"), 0)]);
        // The directory keeps its first set and gains the second's flag.
        assert_eq!(
            x.dirs,
            vec![(
                d.path().join("r"),
                0,
                fim_watch::ENTRIES | fim_watch::RECURSIVE
            )]
        );
    }

    #[test]
    fn set_for_filters_by_leaf_name_and_depth() {
        let w = parse(
            "version = 1\n[[set]]\nid = \"file\"\npaths = [\"/etc/passwd\"]\n[[set]]\nid = \"dir\"\npaths = [\"/etc/pam.d\"]\nexclude = [\"*.dpkg-new\"]\n[[set]]\nid = \"tree\"\npaths = [\"/etc/systemd/*\"]\nrecursive = true\n[[set]]\nid = \"home\"\npaths = [\"~/.ssh/id_*\"]\nexclude = [\"*.pub\"]\n",
        )
        .unwrap();
        let homes = [PathBuf::from("/home/u")];
        let set = |p: &str| {
            w.set_for(Path::new(p), &homes)
                .map(|i| w.set[i].id.as_str())
        };
        assert_eq!(set("/etc/passwd"), Some("file"));
        assert_eq!(set("/etc/passwd-"), None);
        assert_eq!(set("/etc/pam.d/sshd"), Some("dir"));
        assert_eq!(set("/etc/pam.d/sshd.dpkg-new"), None);
        assert_eq!(set("/etc/pam.d/sub/x"), None);
        assert_eq!(set("/etc/systemd/system/a/b.service"), Some("tree"));
        assert_eq!(set("/home/u/.ssh/id_ed25519"), Some("home"));
        assert_eq!(set("/home/u/.ssh/id_ed25519.pub"), None);
        assert_eq!(set("/home/other/.ssh/id_ed25519"), None);
    }
}
