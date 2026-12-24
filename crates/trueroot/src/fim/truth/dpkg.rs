//! dpkg: `/var/lib/dpkg/info/*.md5sums` and `*.conffiles`.
//!
//! The sums are unsigned MD5, which dpkg itself does not call a security
//! check: a match is a hint (`weak`) and never accepts a change on its own.
//! A package that takes a file over from another leaves the old package's sum
//! where it was; the packages' `*.list` files say whose the file is now.
//! A conffile is not in `*.md5sums`; it is reported as owned by its package
//! with no checksum to compare.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use trueroot_events::{FimState, FimStrength};

use crate::fim::judge::TruthAnswer;
use crate::fim::truth::{SourceState, TruthSource, truth_of, under};

const INFO: &str = "/var/lib/dpkg/info";
const STATUS: &str = "/var/lib/dpkg/status";

pub struct Dpkg {
    info: PathBuf,
    status: PathBuf,
    state: SourceState,
    packages: Vec<String>,
    /// Path to its recorded MD5 and the index of its package.
    sums: HashMap<PathBuf, (u128, u32)>,
    /// Conffile path to the index of its package.
    conffiles: HashMap<PathBuf, u32>,
}

/// `<32 hex><two spaces><path without its leading slash>`.
fn md5sums_line(line: &[u8]) -> Option<(u128, PathBuf)> {
    let (hex, rest) = line.split_at_checked(32)?;
    let rel = rest.strip_prefix(b"  ")?;
    if rel.is_empty() {
        return None;
    }
    let sum = u128::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
    Some((sum, Path::new("/").join(OsStr::from_bytes(rel))))
}

/// An absolute path, or a flag word (`remove-on-upgrade`) and then one.
fn conffiles_line(line: &[u8]) -> Option<PathBuf> {
    let path = if line.starts_with(b"/") {
        line
    } else {
        let at = line.iter().position(|b| *b == b' ')?;
        &line[at + 1..]
    };
    path.starts_with(b"/")
        .then(|| PathBuf::from(OsStr::from_bytes(path)))
}

fn parse_md5(hex: &str) -> Option<u128> {
    (hex.len() == 32)
        .then(|| u128::from_str_radix(hex, 16).ok())
        .flatten()
}

impl Dpkg {
    /// Reads nothing until [`TruthSource::refresh`].
    pub fn new(root: &Path) -> Self {
        Self {
            info: under(root, INFO),
            status: under(root, STATUS),
            state: SourceState::Absent,
            packages: Vec::new(),
            sums: HashMap::new(),
            conffiles: HashMap::new(),
        }
    }

    fn load(&mut self) -> io::Result<()> {
        // The paths more than one package has a sum for, with each of them.
        let mut shared: HashMap<PathBuf, Vec<(u128, u32)>> = HashMap::new();
        for entry in fs::read_dir(&self.info)? {
            let path = entry?.path();
            let kind = match path.extension().and_then(OsStr::to_str) {
                Some(k @ ("md5sums" | "conffiles")) => k,
                _ => continue,
            };
            let Some(package) = path.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
                continue;
            };
            let bytes = fs::read(&path)?;
            let idx = u32::try_from(self.packages.len()).unwrap_or(u32::MAX);
            self.packages.push(package);
            for line in bytes.split(|b| *b == b'\n') {
                if kind == "md5sums" {
                    if let Some((sum, p)) = md5sums_line(line) {
                        match self.sums.entry(p) {
                            Entry::Vacant(e) => {
                                e.insert((sum, idx));
                            }
                            Entry::Occupied(e) => shared
                                .entry(e.key().clone())
                                .or_insert_with(|| vec![*e.get()])
                                .push((sum, idx)),
                        }
                    }
                } else if let Some(p) = conffiles_line(line) {
                    self.conffiles.entry(p).or_insert(idx);
                }
            }
        }
        self.settle(&shared)
    }

    /// Gives each path of `shared` the sum of a package whose `.list` names
    /// it. A path that none of them lists keeps the sum it has.
    fn settle(&mut self, shared: &HashMap<PathBuf, Vec<(u128, u32)>>) -> io::Result<()> {
        let packages: BTreeSet<u32> = shared.values().flatten().map(|(_, idx)| *idx).collect();
        let mut settled = BTreeSet::new();
        for idx in packages {
            let Some(package) = self.package(idx) else {
                continue;
            };
            let list = match fs::read(self.info.join(format!("{package}.list"))) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                r => r?,
            };
            for line in list.split(|b| *b == b'\n') {
                let path = Path::new(OsStr::from_bytes(line));
                let sum = shared
                    .get(path)
                    .and_then(|all| all.iter().find(|(_, i)| *i == idx));
                if let Some(sum) = sum
                    && settled.insert(path.to_owned())
                {
                    self.sums.insert(path.to_owned(), *sum);
                }
            }
        }
        Ok(())
    }

    fn package(&self, idx: u32) -> Option<String> {
        self.packages.get(idx as usize).cloned()
    }
}

impl TruthSource for Dpkg {
    fn name(&self) -> &'static str {
        "dpkg"
    }

    fn strength(&self) -> FimStrength {
        FimStrength::Weak
    }

    fn state(&self) -> SourceState {
        self.state.clone()
    }

    fn refresh(&mut self) {
        self.packages.clear();
        self.sums.clear();
        self.conffiles.clear();
        self.state = match self.load() {
            Ok(()) => SourceState::Ok,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !self.info.exists() => {
                SourceState::Absent
            }
            Err(e) => {
                // Half a database would answer `Unknown` for what it missed.
                self.packages.clear();
                self.sums.clear();
                self.conffiles.clear();
                SourceState::Unavailable(format!("reading {}: {e}", self.info.display()))
            }
        };
    }

    fn wants_md5(&self, path: &Path) -> bool {
        self.sums.contains_key(path)
    }

    fn lookup(&self, path: &Path, new: &FimState, md5: Option<&str>) -> TruthAnswer {
        let conffile = self.conffiles.get(path).copied();
        let Some((sum, idx)) = self.sums.get(path).copied() else {
            return match conffile {
                Some(idx) => TruthAnswer::Owned(truth_of(self, self.package(idx))),
                None => TruthAnswer::Unknown,
            };
        };
        let truth = truth_of(self, self.package(idx));
        if new.r#type.as_deref() != Some("file") {
            return TruthAnswer::Mismatch(truth);
        }
        match md5.and_then(parse_md5) {
            None => TruthAnswer::Owned(truth),
            Some(m) if m == sum => TruthAnswer::Match(truth),
            Some(_) if conffile.is_some() => TruthAnswer::ConfigDiffers(truth),
            Some(_) => TruthAnswer::Mismatch(truth),
        }
    }

    fn db_paths(&self) -> Vec<PathBuf> {
        vec![self.info.clone(), self.status.clone()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use trueroot_events::FimTruth;

    const ABC_MD5: &str = "900150983cd24fb0d6963f7d28e17f72";
    const ABCD_MD5: &str = "e2fc714c4727ee9395f324cd2e7f331f";

    /// A root with one package `tool:amd64` owning `/usr/bin/tool` (content
    /// `abc`) and the conffile `/etc/tool.conf`.
    fn root() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let info = d.path().join("var/lib/dpkg/info");
        fs::create_dir_all(&info).unwrap();
        fs::write(
            info.join("tool:amd64.md5sums"),
            format!("{ABC_MD5}  usr/bin/tool\n{ABC_MD5}  usr/share/doc/tool/a b\nnot a line\n"),
        )
        .unwrap();
        fs::write(
            info.join("tool:amd64.conffiles"),
            "/etc/tool.conf\nremove-on-upgrade /etc/tool.old\n",
        )
        .unwrap();
        fs::write(info.join("tool:amd64.list"), "/usr/bin/tool\n").unwrap();
        d
    }

    fn dpkg(root: &Path) -> Dpkg {
        let mut s = Dpkg::new(root);
        s.refresh();
        s
    }

    fn file() -> FimState {
        FimState {
            r#type: Some("file".into()),
            ..FimState::default()
        }
    }

    fn truth() -> FimTruth {
        FimTruth {
            source: "dpkg".into(),
            strength: FimStrength::Weak,
            package: Some("tool:amd64".into()),
        }
    }

    #[test]
    fn dpkg_match_is_weak() {
        let d = root();
        let s = dpkg(d.path());
        assert_eq!(s.state(), SourceState::Ok);
        assert_eq!(s.strength(), FimStrength::Weak);
        let p = Path::new("/usr/bin/tool");
        assert!(s.wants_md5(p));
        assert_eq!(
            s.lookup(p, &file(), Some(ABC_MD5)),
            TruthAnswer::Match(truth())
        );
        // A path with a space in it is one path.
        assert_eq!(
            s.lookup(Path::new("/usr/share/doc/tool/a b"), &file(), Some(ABC_MD5)),
            TruthAnswer::Match(truth())
        );
        assert!(!s.wants_md5(Path::new("/usr/bin/other")));
        assert_eq!(
            s.lookup(Path::new("/usr/bin/other"), &file(), Some(ABC_MD5)),
            TruthAnswer::Unknown
        );
    }

    #[test]
    fn dpkg_mismatch() {
        let d = root();
        let s = dpkg(d.path());
        let p = Path::new("/usr/bin/tool");
        assert_eq!(
            s.lookup(p, &file(), Some(ABCD_MD5)),
            TruthAnswer::Mismatch(truth())
        );
        // No longer a regular file: not what the package shipped.
        let link = FimState {
            r#type: Some("symlink".into()),
            ..FimState::default()
        };
        assert_eq!(s.lookup(p, &link, None), TruthAnswer::Mismatch(truth()));
        // Not hashed (too large, unreadable): owned, nothing to compare.
        assert_eq!(s.lookup(p, &file(), None), TruthAnswer::Owned(truth()));
        assert_eq!(
            s.lookup(p, &file(), Some("zz")),
            TruthAnswer::Owned(truth())
        );
    }

    /// Rulings, seventh round item 1: a conffile is not in `*.md5sums`; it
    /// is package-owned with no recorded checksum.
    #[test]
    fn dpkg_conffile_is_owned_without_checksum() {
        let d = root();
        let s = dpkg(d.path());
        for p in ["/etc/tool.conf", "/etc/tool.old"] {
            let p = Path::new(p);
            assert!(!s.wants_md5(p));
            assert_eq!(
                s.lookup(p, &file(), Some(ABC_MD5)),
                TruthAnswer::Owned(truth())
            );
        }
    }

    /// A conffile some package also lists a sum for: a difference is a
    /// configured host, not a mismatch.
    #[test]
    fn dpkg_conffile_with_a_sum_that_differs_is_config() {
        let d = root();
        let info = d.path().join("var/lib/dpkg/info");
        fs::write(
            info.join("both.md5sums"),
            format!("{ABC_MD5}  etc/both.conf\n"),
        )
        .unwrap();
        fs::write(info.join("both.conffiles"), "/etc/both.conf\n").unwrap();
        let s = dpkg(d.path());
        let p = Path::new("/etc/both.conf");
        let t = FimTruth {
            package: Some("both".into()),
            ..truth()
        };
        assert!(s.wants_md5(p));
        assert_eq!(
            s.lookup(p, &file(), Some(ABC_MD5)),
            TruthAnswer::Match(t.clone())
        );
        assert_eq!(
            s.lookup(p, &file(), Some(ABCD_MD5)),
            TruthAnswer::ConfigDiffers(t)
        );
    }

    /// `Replaces:`: dpkg takes the path out of the old package's `.list` and
    /// leaves its `.md5sums` as it was.
    #[test]
    fn dpkg_file_taken_over_is_judged_by_its_new_owner() {
        let d = root();
        let info = d.path().join("var/lib/dpkg/info");
        for i in 0..8 {
            let mut files = [
                (
                    format!("old{i}.md5sums"),
                    format!("{ABCD_MD5}  usr/bin/t{i}\n"),
                ),
                (
                    format!("new{i}.md5sums"),
                    format!("{ABC_MD5}  usr/bin/t{i}\n"),
                ),
                (format!("old{i}.list"), "/.\n/usr\n/usr/bin\n".to_owned()),
                (
                    format!("new{i}.list"),
                    format!("/.\n/usr\n/usr/bin\n/usr/bin/t{i}\n"),
                ),
            ];
            // Some file systems list by age: neither order may matter.
            if i % 2 == 0 {
                files.reverse();
            }
            for (name, text) in files {
                fs::write(info.join(name), text).unwrap();
            }
        }
        let s = dpkg(d.path());
        for i in 0..8 {
            let p = PathBuf::from(format!("/usr/bin/t{i}"));
            let t = FimTruth {
                package: Some(format!("new{i}")),
                ..truth()
            };
            assert_eq!(
                s.lookup(&p, &file(), Some(ABC_MD5)),
                TruthAnswer::Match(t.clone())
            );
            assert_eq!(
                s.lookup(&p, &file(), Some(ABCD_MD5)),
                TruthAnswer::Mismatch(t)
            );
        }
    }

    /// Two packages with a sum for one path and no `.list` that names it:
    /// one of the sums is still used.
    #[test]
    fn dpkg_path_in_no_list_keeps_a_sum() {
        let d = root();
        let info = d.path().join("var/lib/dpkg/info");
        for name in ["a.md5sums", "b.md5sums"] {
            fs::write(info.join(name), format!("{ABC_MD5}  usr/bin/shared\n")).unwrap();
        }
        fs::write(info.join("a.list"), "/usr/bin/other\n").unwrap();
        let s = dpkg(d.path());
        assert_eq!(s.state(), SourceState::Ok);
        assert!(matches!(
            s.lookup(Path::new("/usr/bin/shared"), &file(), Some(ABC_MD5)),
            TruthAnswer::Match(_)
        ));
    }

    #[test]
    fn dpkg_absent_without_info_dir() {
        let d = tempfile::tempdir().unwrap();
        let s = dpkg(d.path());
        assert_eq!(s.state(), SourceState::Absent);
        assert_eq!(
            s.lookup(Path::new("/usr/bin/tool"), &file(), None),
            TruthAnswer::Unknown
        );
        assert_eq!(
            s.db_paths(),
            [
                d.path().join("var/lib/dpkg/info"),
                d.path().join("var/lib/dpkg/status")
            ]
        );
    }

    #[test]
    fn dpkg_unreadable_is_unavailable() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads a mode-000 directory
        }
        let d = root();
        let info = d.path().join("var/lib/dpkg/info");
        fs::set_permissions(&info, fs::Permissions::from_mode(0o000)).unwrap();
        let mut s = dpkg(d.path());
        assert!(
            matches!(s.state(), SourceState::Unavailable(_)),
            "{:?}",
            s.state()
        );
        assert!(!s.wants_md5(Path::new("/usr/bin/tool")));
        // Readable again: the next refresh recovers.
        fs::set_permissions(&info, fs::Permissions::from_mode(0o755)).unwrap();
        s.refresh();
        assert_eq!(s.state(), SourceState::Ok);
        assert!(s.wants_md5(Path::new("/usr/bin/tool")));
    }

    #[test]
    fn dpkg_refresh_sees_a_new_package() {
        let d = root();
        let mut s = dpkg(d.path());
        let p = Path::new("/usr/bin/new");
        assert_eq!(s.lookup(p, &file(), Some(ABC_MD5)), TruthAnswer::Unknown);
        fs::write(
            d.path().join("var/lib/dpkg/info/new.md5sums"),
            format!("{ABC_MD5}  usr/bin/new\n"),
        )
        .unwrap();
        s.refresh();
        assert!(matches!(
            s.lookup(p, &file(), Some(ABC_MD5)),
            TruthAnswer::Match(_)
        ));
    }
}
