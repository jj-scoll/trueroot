//! Truth sources: what the system's own metadata says a file should be.
//!
//! Three sources, asked in order: the running NixOS generation (computed),
//! the rpm database (strong, SHA-256) and dpkg's `info` directory (weak,
//! unsigned MD5). Each reads below a root directory, so tests point them at
//! a fixture. A source reads databases an attacker with root can rewrite:
//! they are watched as a trust channel, and that is the whole defence.

use std::path::{Path, PathBuf};

use trueroot_events::{FimState, FimStrength, FimTruth, FimTruthSource};

use crate::fim::judge::TruthAnswer;

pub mod dpkg;
pub mod nixos;
pub mod rpm;

/// Whether a source can be asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceState {
    Ok,
    /// This host has no such database: not an error.
    Absent,
    /// The database is there and could not be read.
    Unavailable(String),
}

impl SourceState {
    /// `"ok"`, `"absent"` or `"unavailable: <reason>"`, as coverage
    /// reports it.
    pub fn describe(&self) -> String {
        match self {
            Self::Ok => "ok".to_owned(),
            Self::Absent => "absent".to_owned(),
            Self::Unavailable(why) => format!("unavailable: {why}"),
        }
    }
}

pub trait TruthSource: Send {
    fn name(&self) -> &'static str;
    fn strength(&self) -> FimStrength;
    fn state(&self) -> SourceState;
    /// Reads the database again.
    fn refresh(&mut self);
    /// The source can only compare `path` by MD5: the hasher is asked for
    /// one in the same read as the SHA-256.
    fn wants_md5(&self, _path: &Path) -> bool {
        false
    }
    /// What the source says about `path` now being `new`. `md5` is the MD5
    /// of the content `new.sha256` names, when the hasher computed it.
    fn lookup(&self, path: &Path, new: &FimState, md5: Option<&str>) -> TruthAnswer;
    /// The files whose change means [`TruthSource::refresh`] is due.
    fn db_paths(&self) -> Vec<PathBuf>;
}

/// The truth a source's answer names.
pub(crate) fn truth_of(source: &dyn TruthSource, package: Option<String>) -> FimTruth {
    FimTruth {
        source: source.name().to_owned(),
        strength: source.strength(),
        package,
    }
}

/// `path` below `root` (`root` is `/` outside tests).
pub(crate) fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// Every source, read once, in the order they are asked.
pub fn sources(root: &Path) -> Vec<Box<dyn TruthSource>> {
    let mut all: Vec<Box<dyn TruthSource>> = vec![
        Box::new(nixos::Generation::new(root)),
        Box::new(rpm::Rpm::new(root)),
        Box::new(dpkg::Dpkg::new(root)),
    ];
    for s in &mut all {
        s.refresh();
    }
    all
}

/// The first answer that is not `Unknown`. `Unavailable` only when no source
/// knows the path and one that should be readable is not; a source this
/// host does not have never makes it so.
pub fn ask(
    sources: &[Box<dyn TruthSource>],
    path: &Path,
    new: &FimState,
    md5: Option<&str>,
) -> TruthAnswer {
    let mut unavailable = None;
    for s in sources {
        match s.state() {
            SourceState::Absent => continue,
            SourceState::Unavailable(why) => {
                unavailable.get_or_insert(format!("{}: {why}", s.name()));
                continue;
            }
            SourceState::Ok => {}
        }
        match s.lookup(path, new, md5) {
            TruthAnswer::Unknown => {}
            TruthAnswer::Unavailable(why) => {
                unavailable.get_or_insert(format!("{}: {why}", s.name()));
            }
            answer => return answer,
        }
    }
    unavailable.map_or(TruthAnswer::Unknown, TruthAnswer::Unavailable)
}

/// Some source needs the MD5 of `path` to compare it.
pub fn wants_md5(sources: &[Box<dyn TruthSource>], path: &Path) -> bool {
    sources.iter().any(|s| s.wants_md5(path))
}

/// Each source and its state, for coverage.
pub fn states(sources: &[Box<dyn TruthSource>]) -> Vec<FimTruthSource> {
    sources
        .iter()
        .map(|s| FimTruthSource {
            name: s.name().to_owned(),
            state: s.state().describe(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        name: &'static str,
        state: SourceState,
        answer: TruthAnswer,
    }

    impl TruthSource for Fake {
        fn name(&self) -> &'static str {
            self.name
        }
        fn strength(&self) -> FimStrength {
            FimStrength::Strong
        }
        fn state(&self) -> SourceState {
            self.state.clone()
        }
        fn refresh(&mut self) {}
        fn lookup(&self, _: &Path, _: &FimState, _: Option<&str>) -> TruthAnswer {
            self.answer.clone()
        }
        fn db_paths(&self) -> Vec<PathBuf> {
            Vec::new()
        }
    }

    fn fake(name: &'static str, state: SourceState, answer: TruthAnswer) -> Box<dyn TruthSource> {
        Box::new(Fake {
            name,
            state,
            answer,
        })
    }

    fn truth(source: &str) -> FimTruth {
        FimTruth {
            source: source.to_owned(),
            strength: FimStrength::Strong,
            package: None,
        }
    }

    fn asked(sources: &[Box<dyn TruthSource>]) -> TruthAnswer {
        ask(sources, Path::new("/etc/x"), &FimState::default(), None)
    }

    #[test]
    fn ask_prefers_first_knowing_source() {
        let s = [
            fake("a", SourceState::Ok, TruthAnswer::Unknown),
            fake("b", SourceState::Ok, TruthAnswer::Mismatch(truth("b"))),
            fake("c", SourceState::Ok, TruthAnswer::Match(truth("c"))),
        ];
        assert_eq!(asked(&s), TruthAnswer::Mismatch(truth("b")));
        assert_eq!(asked(&s[..1]), TruthAnswer::Unknown);
        assert_eq!(asked(&[]), TruthAnswer::Unknown);
    }

    #[test]
    fn absent_sources_do_not_make_unavailable() {
        let down = || SourceState::Unavailable("locked".into());
        // An absent source is never asked, whatever it would say.
        let s = [
            fake("a", SourceState::Absent, TruthAnswer::Match(truth("a"))),
            fake("b", SourceState::Ok, TruthAnswer::Unknown),
        ];
        assert_eq!(asked(&s), TruthAnswer::Unknown);

        // A source that is down makes the answer unavailable only when no
        // other source knows the path.
        let s = [
            fake("a", down(), TruthAnswer::Match(truth("a"))),
            fake("b", SourceState::Ok, TruthAnswer::Unknown),
        ];
        assert_eq!(asked(&s), TruthAnswer::Unavailable("a: locked".into()));
        let s = [
            fake("a", down(), TruthAnswer::Unknown),
            fake("b", SourceState::Ok, TruthAnswer::Match(truth("b"))),
        ];
        assert_eq!(asked(&s), TruthAnswer::Match(truth("b")));

        // So does a lookup that fails.
        let s = [
            fake(
                "a",
                SourceState::Ok,
                TruthAnswer::Unavailable("busy".into()),
            ),
            fake("b", SourceState::Ok, TruthAnswer::Unknown),
        ];
        assert_eq!(asked(&s), TruthAnswer::Unavailable("a: busy".into()));
    }

    #[test]
    fn states_are_described_for_coverage() {
        let s = [
            fake("a", SourceState::Ok, TruthAnswer::Unknown),
            fake("b", SourceState::Absent, TruthAnswer::Unknown),
            fake(
                "c",
                SourceState::Unavailable("x".into()),
                TruthAnswer::Unknown,
            ),
        ];
        let got: Vec<(String, String)> =
            states(&s).into_iter().map(|s| (s.name, s.state)).collect();
        let want = [("a", "ok"), ("b", "absent"), ("c", "unavailable: x")];
        assert_eq!(
            got.iter()
                .map(|(n, s)| (n.as_str(), s.as_str()))
                .collect::<Vec<_>>(),
            want
        );
    }

    #[test]
    fn a_host_with_no_database_has_three_absent_sources() {
        let d = tempfile::tempdir().unwrap();
        let s = sources(d.path());
        let names: Vec<&str> = s.iter().map(|s| s.name()).collect();
        assert_eq!(names, ["nixos", "rpm", "dpkg"]);
        assert!(s.iter().all(|s| s.state() == SourceState::Absent));
        assert_eq!(asked(&s), TruthAnswer::Unknown);
        assert!(!wants_md5(&s, Path::new("/usr/bin/x")));
    }
}
