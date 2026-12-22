//! W3: the `file_change` action and the optional `fim` fields. Additive under
//! `SCHEMA_VERSION = 1` (rulings 2026-12-01, ruling 1): the goldens that
//! existed before stay byte-identical and never mention these fields.

mod common;

use common::stamped;
use jiff::Timestamp;
use trueroot_events::{
    Coverage, CoverageStatus, EntityId, Event, EventId, File, FileHash, Fim, FimAdopted,
    FimCoverage, FimHead, FimMode, FimOp, FimState, FimStrength, FimTruth, FimTruthSource,
    FimVerdict, Lineage, MatchKind, Parent, Process, Rule, SCHEMA_VERSION, Tag, TagOrigin, User,
};

const BOOT: &str = "0123456789abcdef0123456789abcdef";
const OLD_SHA: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
const NEW_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn ts() -> Timestamp {
    "2026-11-24T12:00:00.123Z".parse().unwrap()
}

fn id(n: u8) -> EventId {
    format!("01a20d6d-5a7b-7000-8000-00000000001{n}")
        .parse()
        .unwrap()
}

fn me() -> EntityId {
    EntityId::new(BOOT, 4242, 1_000_000_000)
}

fn parent_entity() -> EntityId {
    EntityId::new(BOOT, 4200, 900_000_000)
}

fn writer() -> (Process, User, Lineage) {
    let process = Process {
        entity_id: me(),
        pid: 4242,
        executable: "/usr/bin/example".into(),
        args: vec!["example".into(), "/etc/example.conf".into()],
        parent: Some(Parent {
            entity_id: parent_entity(),
            pid: 4200,
        }),
        exit_code: None,
    };
    let mut l = Lineage::new(vec![Tag::Agent]);
    l.chain = vec![parent_entity(), me()];
    l.tag_origin = vec![TagOrigin {
        tag: Tag::Agent,
        entity: parent_entity(),
        match_kind: MatchKind::Exe,
        catalogue_id: Some("example-agent".into()),
    }];
    (process, User::new("0", "0"), l)
}

fn file(sha: Option<&str>) -> File {
    File {
        path: "/etc/example.conf".into(),
        inode: Some("131077".into()),
        device: Some("259".into()),
        hash: sha.map(|s| FileHash { sha256: s.into() }),
        mode: Some("0644".into()),
        uid: Some("0".into()),
        gid: Some("0".into()),
        size: Some(0),
        r#type: Some("file".into()),
        ..File::default()
    }
}

fn previous(sha: Option<&str>) -> FimState {
    FimState {
        sha256: sha.map(str::to_owned),
        r#type: Some("file".into()),
        mode: Some("0644".into()),
        uid: Some("0".into()),
        gid: Some("0".into()),
        size: Some(6),
        target_path: None,
        xattr_sha256: None,
    }
}

fn fim(op: FimOp, verdict: FimVerdict, mode: FimMode) -> Fim {
    Fim {
        op,
        set: "example.conf".into(),
        verdict,
        mode,
        previous: Some(previous(Some(OLD_SHA))),
        truth: None,
        txn: None,
        baseline_seq: Some(42),
        redacted: false,
        skipped_by_size: false,
        adopted: None,
    }
}

fn rule(id: &str) -> Rule {
    Rule {
        id: id.into(),
        name: "Unexpected change to a watched file".into(),
        ruleset: Some("trueroot.fim".into()),
        license: None,
        author: None,
    }
}

/// A finding in alert mode with a writer, a previous state and a truth
/// record that did not match.
fn finding_event() -> Event {
    let mut f = fim(FimOp::CloseWrite, FimVerdict::Finding, FimMode::Alert);
    f.truth = Some(FimTruth {
        source: "rpm".into(),
        strength: FimStrength::Strong,
        package: Some("example-1.0-1".into()),
    });
    Event::file_change(
        ts(),
        id(1),
        Some(writer()),
        file(Some(NEW_SHA)),
        f,
        Some(rule("fim.unexpected_change")),
        Some("a process tagged AGENT changed a watched file".into()),
    )
}

/// A change found by the reconcile scan: nobody to attribute it to.
fn reconcile_event() -> Event {
    Event::file_change(
        ts(),
        id(2),
        None,
        file(Some(NEW_SHA)),
        fim(FimOp::Reconcile, FimVerdict::Finding, FimMode::Audit),
        Some(Rule {
            name: "Change made while the agent was not running".into(),
            ..rule("fim.offline_change")
        }),
        Some("the file differs from the baseline and nothing vouches for it".into()),
    )
}

fn fim_coverage() -> FimCoverage {
    FimCoverage {
        state: "scan_only".into(),
        capture: "scan_only".into(),
        mode: FimMode::Audit,
        watched_files: 120,
        watched_dirs: 14,
        dirty_roots: 0,
        lost_events: 0,
        hash_backlog: 0,
        skipped_by_size: 1,
        unreadable: 0,
        too_deep: 2,
        weak_accepts: 0,
        findings_open: 3,
        baseline_ok: true,
        baseline_head: Some(FimHead {
            seq: 42,
            sha256: NEW_SHA.into(),
        }),
        truth_sources: vec![
            FimTruthSource {
                name: "rpm".into(),
                state: "ok".into(),
            },
            FimTruthSource {
                name: "dpkg".into(),
                state: "absent".into(),
            },
        ],
        last_reconcile: Some("2026-11-24T11:59:00Z".parse().unwrap()),
    }
}

fn coverage_event() -> Event {
    Event::coverage(
        ts(),
        id(3),
        Coverage {
            status: CoverageStatus::Full,
            tier: "T2".into(),
            hooks_attached: vec!["sched_process_exec".into(), "file_open".into()],
            policy_generation: 7,
            fim: Some(fim_coverage()),
            ..Coverage::default()
        },
    )
}

fn pretty(e: &Event) -> String {
    format!("{}\n", serde_json::to_string_pretty(e).unwrap())
}

macro_rules! golden_byte_exact {
    ($name:ident, $file:literal, $ctor:expr) => {
        #[test]
        fn $name() {
            let golden = include_str!(concat!("golden/", $file));
            assert_eq!(pretty(&stamped($ctor)), golden);
            let back: Event = serde_json::from_str(golden).unwrap();
            assert_eq!(pretty(&back), golden, "round trip");
        }
    };
}

golden_byte_exact!(
    golden_file_change_byte_exact,
    "file_change.json",
    finding_event()
);
golden_byte_exact!(
    golden_file_change_reconcile_byte_exact,
    "file_change_reconcile.json",
    reconcile_event()
);
golden_byte_exact!(
    golden_coverage_fim_byte_exact,
    "coverage_fim.json",
    coverage_event()
);

/// Every golden that existed before W3. None may gain a FIM field.
const EARLIER_GOLDENS: [(&str, &str); 6] = [
    ("process_exec", include_str!("golden/process_exec.json")),
    ("process_exit", include_str!("golden/process_exit.json")),
    ("policy_match", include_str!("golden/policy_match.json")),
    ("coverage", include_str!("golden/coverage.json")),
    ("launch_guard", include_str!("golden/launch_guard.json")),
    (
        "self_protection",
        include_str!("golden/self_protection.json"),
    ),
];

#[test]
fn existing_goldens_do_not_mention_fim() {
    for (name, golden) in EARLIER_GOLDENS {
        assert!(!golden.contains("\"fim\""), "{name}");
        assert!(!golden.contains("\"hash\""), "{name}");
        let e: Event = serde_json::from_str(golden).unwrap();
        assert_eq!(pretty(&e), golden, "{name}");
        let l = e.lineage.as_ref().unwrap();
        assert!(l.fim.is_none(), "{name}");
        assert!(
            l.coverage.as_ref().is_none_or(|c| c.fim.is_none()),
            "{name}"
        );
    }
}

#[test]
fn file_change_goldens_keep_the_schema_version() {
    for golden in [
        include_str!("golden/file_change.json"),
        include_str!("golden/file_change_reconcile.json"),
        include_str!("golden/coverage_fim.json"),
    ] {
        let v: serde_json::Value = serde_json::from_str(golden).unwrap();
        assert_eq!(
            v.pointer("/lineage/schema_version")
                .and_then(|x| x.as_u64()),
            Some(u64::from(SCHEMA_VERSION))
        );
        // 2 since the self-protection relief (`lineage.self_protection`).
        assert_eq!(SCHEMA_VERSION, 2);
    }
}

#[test]
fn file_change_kind_is_alert_only_for_alert_mode_findings() {
    for (verdict, mode, kind) in [
        (FimVerdict::Finding, FimMode::Alert, "alert"),
        (FimVerdict::Finding, FimMode::Audit, "event"),
        (FimVerdict::AcceptedPkg, FimMode::Alert, "event"),
        (FimVerdict::AcceptedPkg, FimMode::Audit, "event"),
    ] {
        let e = Event::file_change(
            ts(),
            id(4),
            Some(writer()),
            file(Some(NEW_SHA)),
            fim(FimOp::CloseWrite, verdict, mode),
            None,
            None,
        );
        assert_eq!(e.event.kind, kind, "{verdict:?} {mode:?}");
        assert_eq!(e.event.action, "file_change");
        assert_eq!(e.event.category, vec!["file"]);
        assert_eq!(e.event.outcome, None);
    }
    assert!(FimVerdict::Finding.is_finding());
    for v in [
        FimVerdict::Recorded,
        FimVerdict::AcceptedPkg,
        FimVerdict::AcceptedGenerated,
        FimVerdict::AcceptedWriterOnly,
        FimVerdict::AcceptedTruth,
        FimVerdict::AdoptedInitial,
    ] {
        assert!(!v.is_finding(), "{v:?}");
    }
}

#[test]
fn file_change_type_follows_op_and_verdict() {
    let ty = |op, verdict| {
        Event::file_change(
            ts(),
            id(5),
            None,
            file(None),
            fim(op, verdict, FimMode::Audit),
            None,
            None,
        )
        .event
        .types
    };
    for op in [FimOp::Create, FimOp::Mkdir, FimOp::Link, FimOp::Symlink] {
        assert_eq!(ty(op, FimVerdict::Finding), vec!["creation"], "{op:?}");
    }
    for op in [FimOp::Unlink, FimOp::Rmdir] {
        assert_eq!(ty(op, FimVerdict::Finding), vec!["deletion"], "{op:?}");
    }
    for op in [
        FimOp::OpenWrite,
        FimOp::CloseWrite,
        FimOp::Rename,
        FimOp::Truncate,
        FimOp::Setattr,
        FimOp::Setxattr,
        FimOp::Removexattr,
        FimOp::Mount,
        FimOp::Reconcile,
    ] {
        assert_eq!(ty(op, FimVerdict::Finding), vec!["change"], "{op:?}");
    }
    assert_eq!(
        ty(FimOp::Adopt, FimVerdict::AdoptedInitial),
        vec!["info"],
        "adopt"
    );
    assert_eq!(
        ty(FimOp::Create, FimVerdict::Recorded),
        vec!["info"],
        "any recorded change"
    );
}

#[test]
fn file_change_without_a_writer_has_no_process_user_or_tags() {
    let e = reconcile_event();
    assert!(e.process.is_none());
    assert!(e.user.is_none());
    let l = e.lineage.as_ref().unwrap();
    assert_eq!(l.tags, None);
    assert_eq!(l.object_class.as_deref(), Some("example.conf"));
    assert_eq!(
        l.reason.as_deref(),
        Some("the file differs from the baseline and nothing vouches for it")
    );
    let v = serde_json::to_value(&e).unwrap();
    assert!(v.get("process").is_none());
    assert!(v["lineage"].get("tags").is_none());
    assert_eq!(v["lineage"]["fim"]["op"], "reconcile");
    assert_eq!(v["rule"]["id"], "fim.offline_change");
}

#[test]
fn file_change_with_a_writer_keeps_its_lineage() {
    let e = finding_event();
    let l = e.lineage.as_ref().unwrap();
    assert_eq!(l.tags, Some(vec![Tag::Agent]));
    assert_eq!(l.chain, vec![parent_entity(), me()]);
    assert_eq!(l.object_class.as_deref(), Some("example.conf"));
    assert_eq!(e.process.as_ref().unwrap().entity_id, me());
}

/// A 64-hex run anywhere in `s`.
fn has_sha256(s: &str) -> bool {
    let mut run = 0;
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run == 64 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

#[test]
fn redacted_change_serialises_no_hash() {
    let mut f = fim(FimOp::CloseWrite, FimVerdict::Finding, FimMode::Audit);
    f.redacted = true;
    f.previous = Some(previous(None));
    f.baseline_seq = None;
    let e = Event::file_change(ts(), id(6), Some(writer()), file(None), f, None, None);
    let json = pretty(&e);
    assert!(!has_sha256(&json), "{json}");
    assert!(
        has_sha256(&pretty(&finding_event())),
        "the check can see one"
    );
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["lineage"]["fim"]["redacted"], true);
    assert!(v["file"].get("hash").is_none());
    assert!(v["lineage"]["fim"]["previous"].get("sha256").is_none());
}

/// Optional fields are omitted when absent, and `false` flags are not
/// written.
#[test]
fn absent_fim_fields_are_omitted() {
    let f = Fim {
        previous: None,
        baseline_seq: None,
        ..fim(FimOp::Create, FimVerdict::Recorded, FimMode::Audit)
    };
    let v = serde_json::to_value(&f).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"op": "create", "set": "example.conf", "verdict": "recorded", "mode": "audit"})
    );
    let v = serde_json::to_value(File {
        path: "/x".into(),
        ..File::default()
    })
    .unwrap();
    assert_eq!(v, serde_json::json!({"path": "/x"}));
}

#[test]
fn adopt_summary_carries_the_counts() {
    let mut f = fim(FimOp::Adopt, FimVerdict::AdoptedInitial, FimMode::Audit);
    f.previous = None;
    f.baseline_seq = Some(10);
    f.adopted = Some(FimAdopted {
        files: 10,
        accepted_truth: 4,
    });
    let v = serde_json::to_value(&f).unwrap();
    assert_eq!(
        v["adopted"],
        serde_json::json!({"files": 10, "accepted_truth": 4})
    );
    assert_eq!(v["verdict"], "adopted_initial");
    assert_eq!(serde_json::from_value::<Fim>(v).unwrap(), f);
}

#[test]
fn enum_names_are_snake_case() {
    let s = |v: serde_json::Value| v.as_str().unwrap().to_owned();
    assert_eq!(
        s(serde_json::to_value(FimOp::CloseWrite).unwrap()),
        "close_write"
    );
    assert_eq!(
        s(serde_json::to_value(FimVerdict::AcceptedWriterOnly).unwrap()),
        "accepted_writer_only"
    );
    assert_eq!(s(serde_json::to_value(FimMode::Alert).unwrap()), "alert");
    assert_eq!(
        s(serde_json::to_value(FimStrength::Computed).unwrap()),
        "computed"
    );
}
