//! Loading the rules under `sigma_rules_dir` into classes.
//!
//! Every `.yml`/`.yaml` file below the directory is one rule, in one of four
//! classes: loaded, skipped (not Linux process creation), unsupported (the
//! engine or the field view cannot evaluate it) or failed. The directory,
//! its ancestors, every subdirectory and every file read must be safe from
//! anyone but `owner` (see [`secure::check_owned`]).
//!
//! `sigma_rules_dir` must be a real directory and every rule a regular
//! file: a symlink at either level is refused, so a `/nix/store` link farm
//! (`linkFarm`, `symlinkJoin`) does not load. Copy the rules into one store
//! path and name that path. A subdirectory directly under
//! `sigma_rules_dir` is a rule set named after it, except `local`, which is
//! the name of the files at the top and is refused.
//!
//! A failed reload keeping the previous set is the detection thread's job.

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::engine::{CompiledRule, Engine, ParseError};
use super::view::SUPPORTED;
use crate::secure::{self, Kind};

/// Largest rule (or `ruleset.toml`) file read.
pub const MAX_FILE_BYTES: usize = 1 << 20;
/// Most rule files visited in one load.
pub const MAX_FILES: usize = 16_384;
/// Deepest directory level below `sigma_rules_dir` walked.
pub const MAX_DEPTH: usize = 8;
/// The rule set of files directly in `sigma_rules_dir`.
pub const LOCAL: &str = "local";
const RULESET_FILE: &str = "ruleset.toml";

/// What became of one rule file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Class {
    Loaded,
    /// Parses, but its logsource is not Linux process creation.
    SkippedLogsource,
    Unsupported(String),
    Failed(String),
}

pub struct Loaded {
    pub rule: Box<dyn CompiledRule>,
    pub ruleset: String,
    pub license: Option<String>,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub per_file: Vec<(PathBuf, Class)>,
    pub load_error: Option<String>,
}

#[derive(Default)]
pub struct RuleSet {
    pub rules: Vec<Loaded>,
    pub report: Report,
}

/// [`load_dir_with`] for the daemon: everything must be root's.
pub fn load_dir(dir: &Path, engine: &dyn Engine) -> RuleSet {
    load_dir_with(dir, engine, secure::ROOT_UID)
}

/// Never panics. `load_error` is set (and `rules` empty) when `dir` or an
/// ancestor fails its check. `owner` is 0 in the daemon and the caller's
/// euid in `sigma check` and tests.
pub fn load_dir_with(dir: &Path, engine: &dyn Engine, owner: u32) -> RuleSet {
    let mut w = Walk {
        engine,
        owner,
        files: 0,
        set: RuleSet::default(),
    };
    let checked = std::path::absolute(dir).and_then(|abs| {
        secure::check_owned(&abs, Kind::Dir, owner)?;
        secure::check_ancestors(&abs, owner)?;
        Ok(abs)
    });
    match checked {
        Ok(abs) => w.dir(&abs, 0, None),
        Err(e) => w.set.report.load_error = Some(format!("{}: {e}", dir.display())),
    }
    w.set
}

/// A rule set: its name and the licence from its `ruleset.toml`.
type Ruleset = (String, Option<String>);

#[derive(Deserialize)]
struct RulesetToml {
    license: Option<String>,
}

struct Walk<'a> {
    engine: &'a dyn Engine,
    owner: u32,
    files: usize,
    set: RuleSet,
}

impl Walk<'_> {
    fn fail(&mut self, path: &Path, why: String) {
        self.set
            .report
            .per_file
            .push((path.to_owned(), Class::Failed(why)));
    }

    /// `dir` has passed its check. `ruleset` is `None` only at the top.
    fn dir(&mut self, dir: &Path, depth: usize, ruleset: Option<&Ruleset>) {
        let mut entries = match fs::read_dir(dir).and_then(|it| it.collect::<io::Result<Vec<_>>>())
        {
            Ok(e) => e,
            Err(e) => return self.fail(dir, format!("reading the directory: {e}")),
        };
        entries.sort_by_key(fs::DirEntry::file_name);
        let local;
        let ruleset = match ruleset {
            Some(r) => r,
            None => {
                local = self.ruleset(dir, LOCAL.to_owned());
                &local
            }
        };
        for entry in entries {
            if self.files > MAX_FILES {
                return;
            }
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                self.fail(&path, "cannot stat".into());
                continue;
            };
            if ft.is_dir() {
                if depth + 1 > MAX_DEPTH {
                    self.fail(&path, format!("deeper than {MAX_DEPTH} levels; not walked"));
                } else if let Err(e) = secure::check_owned(&path, Kind::Dir, self.owner) {
                    self.fail(&path, e.to_string());
                } else if depth == 0 && entry.file_name() == LOCAL {
                    self.fail(
                        &path,
                        format!(
                            "the rule set name {LOCAL} is reserved for the files directly in \
                             sigma_rules_dir; not walked"
                        ),
                    );
                } else if depth == 0 {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let sub = self.ruleset(&path, name);
                    self.dir(&path, 1, Some(&sub));
                } else {
                    self.dir(&path, depth + 1, Some(ruleset));
                }
            } else if is_rule(&path) {
                self.files += 1;
                if self.files > MAX_FILES {
                    self.fail(
                        &path,
                        format!("over the {MAX_FILES}-file limit; the rest are not read"),
                    );
                    return;
                }
                let class = self.rule(&path, ruleset);
                self.set.report.per_file.push((path, class));
            }
        }
    }

    /// The rule set rooted at `dir`, with the licence from its
    /// `ruleset.toml` when there is one. A bad `ruleset.toml` is a failed
    /// file; its rules load without a ruleset licence.
    fn ruleset(&mut self, dir: &Path, name: String) -> Ruleset {
        let path = dir.join(RULESET_FILE);
        if fs::symlink_metadata(&path).is_err() {
            return (name, None);
        }
        let license = read_checked(&path, self.owner)
            .and_then(|text| toml::from_str::<RulesetToml>(&text).map_err(|e| e.to_string()));
        match license {
            Ok(t) => (name, t.license),
            Err(e) => {
                self.fail(&path, e);
                (name, None)
            }
        }
    }

    fn rule(&mut self, path: &Path, (ruleset, ruleset_license): &Ruleset) -> Class {
        let text = match read_checked(path, self.owner) {
            Ok(t) => t,
            Err(e) => return Class::Failed(e),
        };
        let rule = match self.engine.parse(&text) {
            Ok(r) => r,
            Err(ParseError::Invalid(e)) => return Class::Failed(e),
            Err(ParseError::Unsupported(e)) => return Class::Unsupported(e),
        };
        let info = rule.info();
        let ls = &info.logsource;
        if ls.category.as_deref() != Some("process_creation")
            || ls.product.as_deref() != Some("linux")
        {
            return Class::SkippedLogsource;
        }
        if let Some(f) = info
            .fields
            .iter()
            .map(|u| u.field.as_str())
            .filter(|f| !SUPPORTED.contains(f))
            .min()
        {
            return Class::Unsupported(format!("reads {f}"));
        }
        let license = info.license.clone().or_else(|| ruleset_license.clone());
        self.set.rules.push(Loaded {
            rule,
            ruleset: ruleset.clone(),
            license,
            path: path.to_owned(),
        });
        Class::Loaded
    }
}

fn is_rule(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "yml" || e == "yaml")
}

/// Reads a file that must pass [`secure::check_metadata`] on its open fd:
/// `O_NOFOLLOW` refuses a symlink, `O_NONBLOCK` keeps a FIFO from hanging
/// the open. At most [`MAX_FILE_BYTES`], UTF-8.
fn read_checked(path: &Path, owner: u32) -> Result<String, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!("not a regular file (a symlink): {}", path.display())
            } else {
                e.to_string()
            }
        })?;
    let md = f.metadata().map_err(|e| e.to_string())?;
    secure::check_metadata(path, &md, Kind::File, owner).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > MAX_FILE_BYTES {
        return Err("too large".into());
    }
    String::from_utf8(buf).map_err(|_| "not UTF-8".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::engine::FakeEngine;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn me() -> u32 {
        // SAFETY: geteuid(2) cannot fail.
        unsafe { libc::geteuid() }
    }

    fn mkdir(p: &Path) {
        fs::create_dir_all(p).unwrap();
        fs::set_permissions(p, Permissions::from_mode(0o755)).unwrap();
    }

    fn put(p: &Path, text: &str) {
        fs::write(p, text).unwrap();
        fs::set_permissions(p, Permissions::from_mode(0o644)).unwrap();
    }

    fn rule(title: &str, product: &str, fields: &str) -> String {
        format!(
            "title: {title}\nlogsource:\n  category: process_creation\n  product: {product}\nfields: {fields}\n"
        )
    }

    fn load(dir: &Path) -> RuleSet {
        load_dir_with(dir, &FakeEngine, me())
    }

    fn class(set: &RuleSet, name: &str) -> Class {
        set.report
            .per_file
            .iter()
            .find(|(p, _)| p.file_name().is_some_and(|n| n == name))
            .map(|(_, c)| c.clone())
            .unwrap_or_else(|| panic!("{name} not in {:?}", set.report))
    }

    /// Loaded, skipped, unsupported, failed.
    fn counts(r: &Report) -> [usize; 4] {
        let mut n = [0; 4];
        for (_, c) in &r.per_file {
            n[match c {
                Class::Loaded => 0,
                Class::SkippedLogsource => 1,
                Class::Unsupported(_) => 2,
                Class::Failed(_) => 3,
            }] += 1;
        }
        n
    }

    fn rules_dir() -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("rules");
        mkdir(&dir);
        (d, dir)
    }

    #[test]
    fn one_rule_per_class() {
        let (_d, dir) = rules_dir();
        put(
            &dir.join("a.yml"),
            &rule("a", "linux", "Image, CommandLine"),
        );
        put(&dir.join("b.yml"), &rule("b", "windows", "Image"));
        put(
            &dir.join("c.yaml"),
            &rule("c", "linux", "Image, CurrentDirectory, Zz"),
        );
        put(&dir.join("d.yml"), "title: bad\n");
        let set = load(&dir);
        assert_eq!(set.report.load_error, None);
        assert_eq!(counts(&set.report), [1, 1, 1, 1], "{:?}", set.report);
        assert_eq!(set.rules.len(), 1);
        assert_eq!(class(&set, "a.yml"), Class::Loaded);
        assert_eq!(class(&set, "b.yml"), Class::SkippedLogsource);
        assert_eq!(
            class(&set, "c.yaml"),
            Class::Unsupported("reads CurrentDirectory".into())
        );
        assert!(matches!(class(&set, "d.yml"), Class::Failed(_)));
        assert_eq!(set.rules[0].rule.info().title, "a");
    }

    #[test]
    fn linpeas_pack_loads_every_rule() {
        use crate::detect::engine::SigmaEval;
        use crate::detect::linpeas_pack::LINPEAS_PACK;
        let (_d, rules) = rules_dir();
        let dir = rules.join("linpeas");
        mkdir(&dir);
        for (name, text) in LINPEAS_PACK {
            put(&dir.join(name), text);
        }
        let set = load_dir_with(&rules, &SigmaEval, me());
        assert_eq!(set.report.load_error, None);
        assert_eq!(set.report.per_file.len(), 8, "{:?}", set.report);
        for (p, c) in &set.report.per_file {
            assert_eq!(*c, Class::Loaded, "{}", p.display());
        }
        for r in &set.rules {
            assert_eq!(r.ruleset, "linpeas");
            assert_eq!(r.license.as_deref(), Some("MIT"));
        }
    }

    #[test]
    fn unsupported_engine_reason_passes_through() {
        let (_d, dir) = rules_dir();
        put(&dir.join("agg.yml"), "title: agg\n");
        let set = load(&dir);
        assert_eq!(
            class(&set, "agg.yml"),
            Class::Unsupported("aggregation".into())
        );
    }

    #[test]
    fn group_writable_dir_refused() {
        let (_d, dir) = rules_dir();
        put(&dir.join("a.yml"), &rule("a", "linux", "Image"));
        fs::set_permissions(&dir, Permissions::from_mode(0o775)).unwrap();
        let set = load(&dir);
        let e = set.report.load_error.clone().unwrap_or_default();
        assert!(e.contains("writable by group or other"), "{:?}", set.report);
        assert!(set.rules.is_empty());
        assert!(set.report.per_file.is_empty());
    }

    #[test]
    fn symlinked_file_refused() {
        let (d, dir) = rules_dir();
        let real = d.path().join("real.yml");
        put(&real, &rule("a", "linux", "Image"));
        symlink(&real, dir.join("link.yml")).unwrap();
        let set = load(&dir);
        match class(&set, "link.yml") {
            Class::Failed(m) => assert!(m.contains("not a regular file"), "{m}"),
            c => panic!("{c:?}"),
        }
        assert!(set.rules.is_empty());
    }

    #[test]
    fn ruleset_and_license() {
        let (_d, dir) = rules_dir();
        put(&dir.join("a.yml"), &rule("a", "linux", "Image"));
        let acme = dir.join("acme");
        mkdir(&acme);
        put(&acme.join("ruleset.toml"), "license = \"DRL-1.1\"\n");
        put(&acme.join("b.yml"), &rule("b", "linux", "Image"));
        put(
            &acme.join("c.yml"),
            &format!("license: MIT\n{}", rule("c", "linux", "User")),
        );
        let set = load(&dir);
        assert_eq!(counts(&set.report), [3, 0, 0, 0], "{:?}", set.report);
        let by_title = |t: &str| {
            set.rules
                .iter()
                .find(|l| l.rule.info().title == t)
                .map(|l| (l.ruleset.as_str(), l.license.as_deref()))
                .unwrap()
        };
        assert_eq!(by_title("a"), ("local", None));
        assert_eq!(by_title("b"), ("acme", Some("DRL-1.1")));
        assert_eq!(by_title("c"), ("acme", Some("MIT")));
    }

    #[test]
    fn too_large_file_failed() {
        let (_d, dir) = rules_dir();
        let mut text = rule("a", "linux", "Image");
        text.push_str(&"#".repeat((1 << 20) + 1 - text.len()));
        put(&dir.join("big.yml"), &text);
        let set = load(&dir);
        assert_eq!(class(&set, "big.yml"), Class::Failed("too large".into()));
    }

    #[test]
    fn non_yaml_ignored() {
        let (_d, dir) = rules_dir();
        put(&dir.join("README.md"), "title: bad\n");
        put(&dir.join("a.yml"), &rule("a", "linux", "Image"));
        let set = load(&dir);
        assert_eq!(counts(&set.report), [1, 0, 0, 0], "{:?}", set.report);
    }

    #[test]
    fn sorted_walk_is_reproducible() {
        let (_d, dir) = rules_dir();
        for n in ["z.yml", "a.yml", "m.yml"] {
            put(&dir.join(n), &rule(n, "linux", "Image"));
        }
        mkdir(&dir.join("b"));
        put(&dir.join("b/x.yml"), &rule("x", "linux", "Image"));
        let names: Vec<_> = load(&dir)
            .rules
            .iter()
            .map(|l| l.rule.info().title.clone())
            .collect();
        assert_eq!(names, ["a.yml", "x", "m.yml", "z.yml"]);
    }

    fn failed(set: &RuleSet, name: &str) -> String {
        match class(set, name) {
            Class::Failed(m) => m,
            c => panic!("{name}: {c:?}"),
        }
    }

    /// Review item 4: a subdirectory that fails its check is a failed
    /// entry, nothing below it is read, and its siblings still load.
    #[test]
    fn unsafe_subdirectory_not_walked() {
        let (_d, dir) = rules_dir();
        put(&dir.join("a.yml"), &rule("a", "linux", "Image"));
        let open = dir.join("open");
        mkdir(&open);
        put(&open.join("b.yml"), &rule("b", "linux", "Image"));
        fs::set_permissions(&open, Permissions::from_mode(0o775)).unwrap();
        let set = load(&dir);
        assert_eq!(set.report.load_error, None);
        assert!(failed(&set, "open").contains("writable by group or other"));
        assert_eq!(counts(&set.report), [1, 0, 0, 1], "{:?}", set.report);
        assert_eq!(set.rules[0].rule.info().title, "a");
    }

    /// Review item 4: [`MAX_DEPTH`] levels are walked, the next is not.
    #[test]
    fn depth_limit() {
        let (_d, dir) = rules_dir();
        let mut p = dir.clone();
        for level in 1..=MAX_DEPTH {
            p = p.join(format!("l{level}"));
            mkdir(&p);
        }
        put(&p.join("deep.yml"), &rule("deep", "linux", "Image"));
        let too_deep = p.join("l9");
        mkdir(&too_deep);
        put(&too_deep.join("x.yml"), &rule("x", "linux", "Image"));
        let set = load(&dir);
        assert_eq!(class(&set, "deep.yml"), Class::Loaded);
        assert!(failed(&set, "l9").contains("deeper than 8 levels"));
        assert_eq!(counts(&set.report), [1, 0, 0, 1], "{:?}", set.report);
    }

    /// Review item 4: file [`MAX_FILES`] + 1 is a failure and ends the walk.
    #[test]
    fn file_limit() {
        let (_d, dir) = rules_dir();
        let text = rule("w", "windows", "Image");
        for i in 0..=MAX_FILES {
            put(&dir.join(format!("f{i:05}.yml")), &text);
        }
        mkdir(&dir.join("zz"));
        put(&dir.join("zz/after.yml"), &rule("after", "linux", "Image"));
        let set = load(&dir);
        let last = format!("f{MAX_FILES:05}.yml");
        assert!(failed(&set, &last).contains("over the 16384-file limit"));
        assert_eq!(
            counts(&set.report),
            [0, MAX_FILES, 0, 1],
            "per_file has {} entries",
            set.report.per_file.len()
        );
        assert!(set.rules.is_empty());
    }

    /// Review item 4: a `ruleset.toml` that does not parse is a failed
    /// file; the rule set's rules still load, without a ruleset licence.
    #[test]
    fn bad_ruleset_toml() {
        let (_d, dir) = rules_dir();
        let acme = dir.join("acme");
        mkdir(&acme);
        put(&acme.join("ruleset.toml"), "license = [\n");
        put(&acme.join("b.yml"), &rule("b", "linux", "Image"));
        let set = load(&dir);
        assert!(!failed(&set, "ruleset.toml").is_empty());
        assert_eq!(counts(&set.report), [1, 0, 0, 1], "{:?}", set.report);
        assert_eq!(set.rules[0].ruleset, "acme");
        assert_eq!(set.rules[0].license, None);
    }

    /// Review item 4: a group-writable rule file is refused on the `fstat`
    /// of its open fd. (A wrong owner takes root to set up; `check_metadata`
    /// is shared with `secure`'s own owner test.)
    #[test]
    fn group_writable_rule_refused() {
        let (_d, dir) = rules_dir();
        put(&dir.join("a.yml"), &rule("a", "linux", "Image"));
        fs::set_permissions(dir.join("a.yml"), Permissions::from_mode(0o664)).unwrap();
        let set = load(&dir);
        assert!(failed(&set, "a.yml").contains("writable by group or other"));
        assert!(set.rules.is_empty());
    }

    /// Review item 4: a FIFO named `*.yml` neither hangs the load nor
    /// reads as an empty rule.
    #[test]
    fn fifo_refused() {
        let (_d, dir) = rules_dir();
        let fifo = dir.join("pipe.yml");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let set = load(&dir);
        assert!(failed(&set, "pipe.yml").contains("is not a regular file"));
    }

    /// Review item 5: a subdirectory named `local` would share the rule set
    /// name (and the `local/<path>` rule ids) of the files at the top.
    #[test]
    fn subdirectory_named_local_refused() {
        let (_d, dir) = rules_dir();
        put(&dir.join("x.yml"), &rule("top", "linux", "Image"));
        mkdir(&dir.join("local"));
        put(&dir.join("local/x.yml"), &rule("sub", "linux", "Image"));
        let set = load(&dir);
        assert!(
            failed(&set, "local").contains("reserved"),
            "{:?}",
            set.report
        );
        assert_eq!(counts(&set.report), [1, 0, 0, 1], "{:?}", set.report);
        assert_eq!(set.rules[0].rule.info().title, "top");
        // Deeper down, `local` is an ordinary directory name.
        let (_d2, dir2) = rules_dir();
        mkdir(&dir2.join("acme/local"));
        put(&dir2.join("acme/local/y.yml"), &rule("y", "linux", "Image"));
        let set = load(&dir2);
        assert_eq!(class(&set, "y.yml"), Class::Loaded);
    }

    /// Review item 5: `sigma_rules_dir` itself must not be a symlink (a
    /// `/nix/store` link farm is refused whole).
    #[test]
    fn symlinked_rules_dir_refused() {
        let (d, dir) = rules_dir();
        put(&dir.join("a.yml"), &rule("a", "linux", "Image"));
        let link = d.path().join("link");
        symlink(&dir, &link).unwrap();
        let set = load(&link);
        let e = set.report.load_error.clone().unwrap_or_default();
        assert!(e.contains("is not a directory"), "{:?}", set.report);
        assert!(set.rules.is_empty());
    }

    #[test]
    fn sticky_world_writable_ancestor_passes() {
        let d = tempfile::tempdir().unwrap();
        let sticky = d.path().join("sticky");
        let open = d.path().join("open");
        for (p, mode) in [(&sticky, 0o1777), (&open, 0o777)] {
            fs::create_dir(p).unwrap();
            fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
            mkdir(&p.join("rules"));
            put(&p.join("rules/a.yml"), &rule("a", "linux", "Image"));
        }
        let ok = load(&sticky.join("rules"));
        assert_eq!(ok.report.load_error, None);
        assert_eq!(ok.rules.len(), 1);
        let refused = load(&open.join("rules"));
        let e = refused.report.load_error.clone().unwrap_or_default();
        assert!(
            e.contains("writable by group or other"),
            "{:?}",
            refused.report
        );
        assert!(refused.rules.is_empty());
    }
}
