//! The verdict table: how one settled change is judged.
//!
//! [`judge`] is the spec's ten rows in order; the first that applies
//! decides. It reads nothing: the caller brings the writer and the truth
//! source's answer.

use trueroot_events::{EntityId, FimState, FimStrength, FimTruth, FimVerdict, Tag};

use crate::fim::baseline::Record;
use crate::fim::watch::{Judge, WatchSet};

/// What the truth sources say about a path's new state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TruthAnswer {
    Match(FimTruth),
    Mismatch(FimTruth),
    /// A package's configuration file that differs from what was shipped:
    /// expected of a configured host, so not a mismatch.
    ConfigDiffers(FimTruth),
    /// A package owns the path but records no checksum that could be
    /// compared (a dpkg conffile; a file too large to hash): ownership
    /// alone vouches for nothing.
    Owned(FimTruth),
    /// No source knows the path.
    Unknown,
    /// A source that should answer could not be read.
    Unavailable(String),
}

/// The process that made a change, as far as it is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Writer {
    pub tags: Vec<Tag>,
    /// The process where the `PKG_MANAGER` tag originated.
    pub txn: Option<EntityId>,
    /// The process itself, when known.
    pub entity: Option<EntityId>,
}

impl Writer {
    /// Exactly the `PKG_MANAGER` tag: any other tag wins over it.
    pub fn pkg_only(&self) -> bool {
        self.tags == [Tag::PkgManager]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub verdict: FimVerdict,
    /// Set exactly when the verdict is a finding.
    pub rule: Option<&'static str>,
    pub truth: Option<FimTruth>,
    /// Row 7: accepted on the writer alone.
    pub weak_accept: bool,
    pub reason: String,
}

fn finding(rule: &'static str, truth: Option<FimTruth>, reason: String) -> Decision {
    Decision {
        verdict: FimVerdict::Finding,
        rule: Some(rule),
        truth,
        weak_accept: false,
        reason,
    }
}

fn accepted(verdict: FimVerdict, truth: Option<FimTruth>, reason: String) -> Decision {
    Decision {
        verdict,
        rule: None,
        truth,
        weak_accept: false,
        reason,
    }
}

/// `writer` is `None` when nothing was seen writing (a scan found the
/// change, or the event carried no process). `reconcile` says a scan found
/// it. A `baseline` set never consults truth: its answer is taken as
/// `Unknown`.
pub fn judge(
    set: &WatchSet,
    writer: Option<&Writer>,
    reconcile: bool,
    truth: &TruthAnswer,
) -> Decision {
    let unknown = TruthAnswer::Unknown;
    let truth = if set.judge == Judge::Baseline {
        &unknown
    } else {
        truth
    };
    let pkg_only = writer.is_some_and(Writer::pkg_only);
    // 1
    if set.judge == Judge::Record {
        return accepted(
            FimVerdict::Recorded,
            None,
            format!("set {} only records changes", set.id),
        );
    }
    // 2
    if set.judge == Judge::TrustChannel && !pkg_only {
        return finding(
            "fim.trust_channel",
            None,
            format!(
                "set {} is a trust channel and the writer is not a package manager alone",
                set.id
            ),
        );
    }
    // 3
    if let Some(w) = writer
        && let Some(tag) = w.tags.iter().find(|t| **t != Tag::PkgManager)
    {
        return finding(
            "fim.unexpected_change",
            None,
            format!("the writer carries the tag {tag:?}"),
        );
    }
    if pkg_only {
        return match truth {
            // 4
            TruthAnswer::Match(t) => accepted(
                FimVerdict::AcceptedPkg,
                Some(t.clone()),
                format!("written by a package manager and {} agrees", t.source),
            ),
            // 5
            TruthAnswer::Mismatch(t) => finding(
                "fim.truth_mismatch",
                Some(t.clone()),
                format!(
                    "written by a package manager but {} records something else",
                    t.source
                ),
            ),
            // 6
            TruthAnswer::ConfigDiffers(t) => accepted(
                FimVerdict::AcceptedGenerated,
                Some(t.clone()),
                format!(
                    "written by a package manager; {} lists it as a configuration file that differs",
                    t.source
                ),
            ),
            TruthAnswer::Owned(t) => accepted(
                FimVerdict::AcceptedGenerated,
                Some(t.clone()),
                format!(
                    "written by a package manager; {} owns it and gives no checksum to compare",
                    t.source
                ),
            ),
            TruthAnswer::Unknown => accepted(
                FimVerdict::AcceptedGenerated,
                None,
                "written by a package manager; no truth source knows the file".to_owned(),
            ),
            // 7
            TruthAnswer::Unavailable(why) => Decision {
                weak_accept: true,
                ..accepted(
                    FimVerdict::AcceptedWriterOnly,
                    None,
                    format!("written by a package manager; truth source unreadable: {why}"),
                )
            },
        };
    }
    // 8
    if let TruthAnswer::Match(t) = truth
        && t.strength != FimStrength::Weak
    {
        return accepted(
            FimVerdict::AcceptedTruth,
            Some(t.clone()),
            format!("the new state is what {} records", t.source),
        );
    }
    let truth_of = match truth {
        TruthAnswer::Match(t)
        | TruthAnswer::Mismatch(t)
        | TruthAnswer::ConfigDiffers(t)
        | TruthAnswer::Owned(t) => Some(t.clone()),
        TruthAnswer::Unknown | TruthAnswer::Unavailable(_) => None,
    };
    let vouch = match truth {
        TruthAnswer::Match(t) => format!("{} agrees but is only a hint", t.source),
        TruthAnswer::Mismatch(t) => format!("{} records something else", t.source),
        TruthAnswer::ConfigDiffers(t) => {
            format!("{} lists it as a configuration file that differs", t.source)
        }
        TruthAnswer::Owned(t) => format!("{} owns it and gives no checksum to compare", t.source),
        TruthAnswer::Unknown => "nothing vouches for it".to_owned(),
        TruthAnswer::Unavailable(why) => format!("truth source unreadable: {why}"),
    };
    // 9
    if reconcile {
        return finding(
            "fim.offline_change",
            truth_of,
            format!("a scan found the change, no writer was seen; {vouch}"),
        );
    }
    // 10
    finding(
        "fim.unexpected_change",
        truth_of,
        format!("the writer is not a package manager; {vouch}"),
    )
}

/// The observed state is what the baseline already holds: nothing to
/// record. `new` is `None` for a path that is gone.
pub fn is_noop(prev: Option<&Record>, new: Option<&FimState>, deleted: bool) -> bool {
    match prev {
        None => deleted,
        Some(p) if deleted => p.deleted,
        Some(p) => !p.deleted && p.state.as_ref() == new,
    }
}

/// An open finding already names this path in this state: count it, emit
/// nothing.
pub fn is_repeat(open: &[&Record], path: &[u8], new: Option<&FimState>, deleted: bool) -> bool {
    open.iter()
        .any(|r| r.path == path && r.deleted == deleted && (deleted || r.state.as_ref() == new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fim::baseline::RecordKind;
    use crate::fim::watch::Content;
    use jiff::Timestamp;

    fn set(judge: Judge) -> WatchSet {
        WatchSet {
            id: "t".into(),
            paths: vec!["/x".into()],
            exclude: Vec::new(),
            recursive: false,
            content: Content::Hash,
            judge,
            redact: false,
        }
    }

    fn writer(tags: &[Tag]) -> Writer {
        Writer {
            tags: tags.to_vec(),
            txn: tags
                .contains(&Tag::PkgManager)
                .then(|| EntityId::new("boot0000", 7, 9)),
            entity: None,
        }
    }

    fn truth(strength: FimStrength) -> FimTruth {
        FimTruth {
            source: "rpm".into(),
            strength,
            package: Some("pam".into()),
        }
    }

    fn pkg() -> Writer {
        writer(&[Tag::PkgManager])
    }

    fn check(d: &Decision, verdict: FimVerdict, rule: Option<&str>, weak: bool) {
        assert_eq!(
            (d.verdict, d.rule, d.weak_accept),
            (verdict, rule, weak),
            "{d:?}"
        );
        assert!(!d.reason.is_empty());
    }

    #[test]
    fn row_1_record() {
        // Whoever wrote it and whatever truth says.
        for w in [None, Some(writer(&[Tag::Agent])), Some(pkg())] {
            let d = judge(
                &set(Judge::Record),
                w.as_ref(),
                false,
                &TruthAnswer::Mismatch(truth(FimStrength::Strong)),
            );
            check(&d, FimVerdict::Recorded, None, false);
        }
    }

    #[test]
    fn row_2_trust_channel() {
        for w in [
            None,
            Some(writer(&[])),
            Some(writer(&[Tag::Agent, Tag::PkgManager])),
        ] {
            let d = judge(
                &set(Judge::TrustChannel),
                w.as_ref(),
                false,
                &TruthAnswer::Match(truth(FimStrength::Computed)),
            );
            check(&d, FimVerdict::Finding, Some("fim.trust_channel"), false);
        }
        // Found by a scan: still the trust-channel rule.
        let d = judge(&set(Judge::TrustChannel), None, true, &TruthAnswer::Unknown);
        check(&d, FimVerdict::Finding, Some("fim.trust_channel"), false);
    }

    #[test]
    fn trust_channel_allows_pkg_only_writer() {
        let d = judge(
            &set(Judge::TrustChannel),
            Some(&pkg()),
            false,
            &TruthAnswer::Unknown,
        );
        check(&d, FimVerdict::AcceptedGenerated, None, false);
    }

    #[test]
    fn row_3_other_tag() {
        for tags in [
            &[Tag::Agent][..],
            &[Tag::PkgInstall],
            &[Tag::OrphanOf, Tag::AgentUnsafeLaunch],
        ] {
            let d = judge(
                &set(Judge::Truth),
                Some(&writer(tags)),
                false,
                &TruthAnswer::Match(truth(FimStrength::Strong)),
            );
            check(
                &d,
                FimVerdict::Finding,
                Some("fim.unexpected_change"),
                false,
            );
        }
    }

    #[test]
    fn agent_plus_pkg_manager_is_a_finding() {
        // Row 3 beats row 4: an agent's `sudo apt install` is not accepted.
        let w = writer(&[Tag::Agent, Tag::PkgManager]);
        assert!(!w.pkg_only());
        let d = judge(
            &set(Judge::Truth),
            Some(&w),
            false,
            &TruthAnswer::Match(truth(FimStrength::Strong)),
        );
        check(
            &d,
            FimVerdict::Finding,
            Some("fim.unexpected_change"),
            false,
        );
    }

    #[test]
    fn row_4_pkg_truth_match() {
        for s in [
            FimStrength::Strong,
            FimStrength::Weak,
            FimStrength::Computed,
        ] {
            let d = judge(
                &set(Judge::Truth),
                Some(&pkg()),
                false,
                &TruthAnswer::Match(truth(s)),
            );
            check(&d, FimVerdict::AcceptedPkg, None, false);
            assert_eq!(d.truth, Some(truth(s)));
        }
    }

    #[test]
    fn row_5_pkg_truth_mismatch() {
        let d = judge(
            &set(Judge::Truth),
            Some(&pkg()),
            false,
            &TruthAnswer::Mismatch(truth(FimStrength::Weak)),
        );
        check(&d, FimVerdict::Finding, Some("fim.truth_mismatch"), false);
        assert_eq!(d.truth, Some(truth(FimStrength::Weak)));
    }

    #[test]
    fn row_6_pkg_unknown() {
        let d = judge(
            &set(Judge::Truth),
            Some(&pkg()),
            false,
            &TruthAnswer::Unknown,
        );
        check(&d, FimVerdict::AcceptedGenerated, None, false);
        assert_eq!(d.truth, None);
    }

    #[test]
    fn config_file_that_differs_is_generated_not_mismatch() {
        let t = TruthAnswer::ConfigDiffers(truth(FimStrength::Weak));
        let d = judge(&set(Judge::Truth), Some(&pkg()), false, &t);
        check(&d, FimVerdict::AcceptedGenerated, None, false);
        assert_eq!(d.truth, Some(truth(FimStrength::Weak)));
        // Without the package manager nothing vouches for it.
        let d = judge(&set(Judge::Truth), None, true, &t);
        check(&d, FimVerdict::Finding, Some("fim.offline_change"), false);
    }

    /// A dpkg conffile: the package owns it and gives no checksum to compare
    /// (rulings, seventh round item 1). Judged as row 6, never as a match.
    #[test]
    fn owned_without_checksum_is_generated_never_a_match() {
        let t = TruthAnswer::Owned(truth(FimStrength::Weak));
        let d = judge(&set(Judge::Truth), Some(&pkg()), false, &t);
        check(&d, FimVerdict::AcceptedGenerated, None, false);
        assert_eq!(d.truth, Some(truth(FimStrength::Weak)));
        let why = "owns it and gives no checksum to compare";
        assert!(d.reason.contains(why), "{}", d.reason);
        // Ownership alone vouches for nothing, whatever the strength.
        let t = TruthAnswer::Owned(truth(FimStrength::Strong));
        let d = judge(&set(Judge::Truth), None, true, &t);
        check(&d, FimVerdict::Finding, Some("fim.offline_change"), false);
        let d = judge(&set(Judge::Truth), Some(&writer(&[])), false, &t);
        check(
            &d,
            FimVerdict::Finding,
            Some("fim.unexpected_change"),
            false,
        );
        assert!(d.reason.contains(why), "{}", d.reason);
    }

    #[test]
    fn row_7_pkg_truth_unreadable() {
        let d = judge(
            &set(Judge::Truth),
            Some(&pkg()),
            false,
            &TruthAnswer::Unavailable("rpmdb locked".into()),
        );
        check(&d, FimVerdict::AcceptedWriterOnly, None, true);
        assert!(d.reason.contains("rpmdb locked"), "{}", d.reason);
    }

    #[test]
    fn row_8_truth_vouches() {
        for s in [FimStrength::Strong, FimStrength::Computed] {
            for (w, reconcile) in [(None, true), (None, false), (Some(writer(&[])), false)] {
                let d = judge(
                    &set(Judge::Truth),
                    w.as_ref(),
                    reconcile,
                    &TruthAnswer::Match(truth(s)),
                );
                check(&d, FimVerdict::AcceptedTruth, None, false);
                assert_eq!(d.truth, Some(truth(s)));
            }
        }
    }

    #[test]
    fn row_8_refuses_weak_truth() {
        let t = TruthAnswer::Match(truth(FimStrength::Weak));
        let d = judge(&set(Judge::Truth), None, true, &t);
        check(&d, FimVerdict::Finding, Some("fim.offline_change"), false);
        let d = judge(&set(Judge::Truth), Some(&writer(&[])), false, &t);
        check(
            &d,
            FimVerdict::Finding,
            Some("fim.unexpected_change"),
            false,
        );
    }

    #[test]
    fn row_9_reconcile() {
        for t in [
            TruthAnswer::Unknown,
            TruthAnswer::Mismatch(truth(FimStrength::Strong)),
            TruthAnswer::Unavailable("x".into()),
        ] {
            let d = judge(&set(Judge::Baseline), None, true, &t);
            check(&d, FimVerdict::Finding, Some("fim.offline_change"), false);
        }
    }

    #[test]
    fn row_10_untagged_unvouched() {
        for w in [None, Some(writer(&[]))] {
            let d = judge(
                &set(Judge::Baseline),
                w.as_ref(),
                false,
                &TruthAnswer::Unknown,
            );
            check(
                &d,
                FimVerdict::Finding,
                Some("fim.unexpected_change"),
                false,
            );
        }
    }

    #[test]
    fn every_decision_has_a_reason() {
        let truths = [
            TruthAnswer::Match(truth(FimStrength::Strong)),
            TruthAnswer::Match(truth(FimStrength::Weak)),
            TruthAnswer::Mismatch(truth(FimStrength::Strong)),
            TruthAnswer::ConfigDiffers(truth(FimStrength::Weak)),
            TruthAnswer::Unknown,
            TruthAnswer::Unavailable("why".into()),
        ];
        let writers = [
            None,
            Some(writer(&[])),
            Some(pkg()),
            Some(writer(&[Tag::Agent])),
        ];
        for j in [
            Judge::Baseline,
            Judge::Truth,
            Judge::Record,
            Judge::TrustChannel,
        ] {
            for w in &writers {
                for t in &truths {
                    for reconcile in [false, true] {
                        let d = judge(&set(j), w.as_ref(), reconcile, t);
                        assert!(!d.reason.is_empty(), "{j:?} {w:?} {t:?}");
                        assert_eq!(d.verdict.is_finding(), d.rule.is_some(), "{d:?}");
                    }
                }
            }
        }
    }

    fn state(sha: &str) -> FimState {
        FimState {
            sha256: Some(sha.into()),
            mode: Some("0644".into()),
            ..FimState::default()
        }
    }

    fn rec(path: &[u8], st: Option<FimState>, deleted: bool) -> Record {
        Record {
            path: path.to_vec(),
            state: st,
            deleted,
            ..Record::new(RecordKind::State, Timestamp::UNIX_EPOCH)
        }
    }

    #[test]
    fn identical_bytes_are_noop() {
        let prev = rec(b"/x", Some(state("aa")), false);
        assert!(is_noop(Some(&prev), Some(&state("aa")), false));
        assert!(!is_noop(Some(&prev), Some(&state("bb")), false));
        let chmod = FimState {
            mode: Some("0600".into()),
            ..state("aa")
        };
        assert!(!is_noop(Some(&prev), Some(&chmod), false));
        let xattr = FimState {
            xattr_sha256: Some("cc".repeat(32)),
            ..state("aa")
        };
        assert!(!is_noop(Some(&prev), Some(&xattr), false), "setxattr");
        let with = rec(b"/x", Some(xattr), false);
        assert!(
            !is_noop(Some(&with), Some(&state("aa")), false),
            "removexattr"
        );
        assert!(!is_noop(Some(&prev), None, true), "deleted");
        assert!(!is_noop(None, Some(&state("aa")), false), "new path");
        let gone = rec(b"/x", None, true);
        assert!(is_noop(Some(&gone), None, true));
        assert!(
            !is_noop(Some(&gone), Some(&state("aa")), false),
            "came back"
        );
        assert!(is_noop(None, None, true), "never seen and not there");
    }

    #[test]
    fn same_finding_state_is_a_repeat() {
        let f1 = rec(b"/x", Some(state("aa")), false);
        let f2 = rec(b"/y", None, true);
        let open = [&f1, &f2];
        assert!(is_repeat(&open, b"/x", Some(&state("aa")), false));
        assert!(!is_repeat(&open, b"/x", Some(&state("bb")), false));
        assert!(!is_repeat(&open, b"/z", Some(&state("aa")), false));
        assert!(is_repeat(&open, b"/y", None, true));
        assert!(!is_repeat(&open, b"/x", None, true));
    }
}
