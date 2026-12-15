//! dpkg: `/var/lib/dpkg/info/*.md5sums` and `*.conffiles`.
//!
//! The sums are unsigned MD5, which dpkg itself does not call a security
//! check: a match is a hint (`weak`) and never accepts a change on its own.
//! A conffile is not in `*.md5sums`; it is reported as owned by its package
//! with no checksum to compare.

use std::collections::HashMap;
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
                        self.sums.entry(p).or_insert((sum, idx));
                    }
                } else if let Some(p) = conffiles_line(line) {
                    self.conffiles.entry(p).or_insert(idx);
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
