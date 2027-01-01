//! Frozen userspace JSON contract. The golden files under `tests/golden/` are
//! hand-written; the code must match them, never the reverse.

mod common;

use common::stamped;
use jiff::Timestamp;
use trueroot_events::{
    ArgvSource, AuditUser, Closure, Coverage, CoverageStatus, ECS_VERSION, Effective,
    EnforcementCoverage, EntityId, Enumeration, Event, EventId, File, FreezerReport, GuardCoverage,
    GuardInfo, HookFailure, IntegrityCheck, IntegrityCoverage, IsolationReport, KernelDrops,
    Lineage, MarkCounters, MatchKind, Member, Mode, ObjectCoverage, ObjectState, Outcome, Parent,
    Phase, Process, Requester, Response, ResponseAction, Rule, SCHEMA_VERSION, SelfProtCoverage,
    SelfProtInfo, Tag, TagOrigin, Tamper, TamperRecord, User, UserspaceDrops,
};
use trueroot_events::{AvAction, FileHash, Resources, Scan, Threat};

const BOOT: &str = "0123456789abcdef0123456789abcdef";

fn ts() -> Timestamp {
    "2026-11-24T12:00:00.123Z".parse().unwrap()
}

fn id(n: u8) -> EventId {
    format!("01a20d6d-5a7b-7000-8000-00000000000{n}")
        .parse()
        .unwrap()
}

fn me() -> EntityId {
    EntityId::new(BOOT, 4242, 1_000_000_000)
}

fn parent_entity() -> EntityId {
    EntityId::new(BOOT, 4200, 900_000_000)
}

fn user() -> User {
    User::new("1000", "1000")
}

fn exec_event() -> Event {
    let process = Process {
        entity_id: me(),
        pid: 4242,
        executable: "/usr/bin/example".into(),
        args: vec!["example".into(), "--flag".into()],
        parent: Some(Parent {
            entity_id: parent_entity(),
            pid: 4200,
        }),
        exit_code: None,
    };
    let mut l = Lineage::new(vec![Tag::Agent, Tag::PkgInstall]);
    l.agent_session = Some("session-0001".into());
    l.chain = vec![parent_entity(), me()];
    l.tag_origin = vec![
        TagOrigin {
            tag: Tag::Agent,
            entity: me(),
            match_kind: MatchKind::Exe,
            catalogue_id: Some("example-agent".into()),
        },
        TagOrigin {
            tag: Tag::PkgInstall,
            entity: parent_entity(),
            match_kind: MatchKind::ChildTags,
            catalogue_id: None,
        },
    ];
    Event::process_exec(ts(), id(1), process, Some(user()), l)
}

/// The same exec by root, in the login session of uid 1000 (`sudo -i`).
fn exec_login_event() -> Event {
    let mut e = exec_event();
    e.user = Some(User {
        audit: Some(AuditUser {
            id: "1000".into(),
            session_id: Some("7".into()),
        }),
        ..User::new("0", "0")
    });
    e
}

fn exit_event() -> Event {
    let process = Process {
        entity_id: me(),
        pid: 4242,
        executable: "/usr/bin/example".into(),
        args: vec![],
        parent: None,
        exit_code: None,
    };
    Event::process_exit(ts(), id(2), process, None, Lineage::new(vec![]))
}

fn policy_event() -> Event {
    policy_event_with(Mode::Enforce, Effective::Denied)
}

fn policy_event_with(mode: Mode, effective: Effective) -> Event {
    let process = Process {
        entity_id: me(),
        pid: 4242,
        executable: "/usr/bin/example".into(),
        args: vec![],
        parent: Some(Parent {
            entity_id: parent_entity(),
            pid: 4200,
        }),
        exit_code: None,
    };
    let file = File {
        path: "/home/user/.example/credentials".into(),
        inode: Some("131077".into()),
        device: Some("259".into()),
        size: None,
        hash: None,
        directory: None,
        ..File::default()
    };
    let rule = Rule {
        id: "example-rule-001".into(),
        name: "Agent reads credential store".into(),
        ruleset: Some("example-ruleset".into()),
        license: Some("MIT".into()),
        author: None,
    };
    let mut l = Lineage::new(vec![Tag::Agent, Tag::AgentUnsafeLaunch]);
    l.orphan_of = vec![EntityId::new(BOOT, 4100, 800_000_000)];
    l.agent_session = Some("session-0001".into());
    l.chain = vec![parent_entity(), me()];
    l.tag_origin = vec![TagOrigin {
        tag: Tag::Agent,
        entity: me(),
        match_kind: MatchKind::Basename,
        catalogue_id: None,
    }];
    l.object_class = Some("credential_store".into());
    l.mode = Some(mode);
    l.reason = Some("agent_reads_credential_store".into());
    l.tier = Some("full".into());
    Event::policy_match(ts(), id(3), process, Some(user()), file, rule, effective, l)
}

fn coverage_event() -> Event {
    Event::coverage(
        ts(),
        id(4),
        Coverage {
            status: CoverageStatus::Partial,
            tier: "T2".into(),
            tier_reasons: vec![],
            hooks_attached: vec!["sched_process_exec".into(), "file_open".into()],
            hooks_failed: vec![HookFailure {
                hook: "bprm_check_security".into(),
                reason: "verifier rejected".into(),
            }],
            kernel_drops: KernelDrops {
                exec: 3,
                ..KernelDrops::default()
            },
            userspace_drops: UserspaceDrops {
                telemetry: 1,
                alerts: 0,
                processes_forgotten: 0,
            },
            store_degraded: false,
            after_crash: false,
            objects: vec![ObjectCoverage {
                class: "credential_store".into(),
                state: ObjectState::Audit,
                reason: "audit-only policy".into(),
            }],
            permanent_gaps: vec!["gpg-agent socket".into()],
            seeded: 412,
            seed_fixups: 2,
            catalogue_unmatchable: vec!["lt-agent: no such file".into()],
            resources: Some(Resources {
                anonymous_bytes: 50_331_648,
                rss_bytes: 73_400_320,
                cpu_time_ms: 1_250,
                open_files: 64,
            }),
            policy_generation: 7,
            watched: vec![],
            scan_backlog: Some(12),
            skipped_by_size: None,
            tamper: vec![],
            last_tamper: None,
            detection: None,
            launch_guard: None,
            self_protection: None,
            enforcement: None,
            fim: None,
            network: None,
            response: None,
            integrity: None,
        },
    )
}

/// The exec a `sigma_match` is built from: every lineage field it copies is set.
fn sigma_exec() -> Event {
    let mut e = exec_event();
    e.lineage.as_mut().unwrap().orphan_of = vec![EntityId::new(BOOT, 4100, 800_000_000)];
    e
}

fn sigma_rule() -> Rule {
    Rule {
        id: "7f0c1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b".into(),
        name: "Marker".into(),
        ruleset: Some("local".into()),
        license: Some("MIT".into()),
        author: None,
    }
}

fn sigma_event() -> Event {
    let mut e = Event::sigma_match(ts(), id(5), &sigma_exec(), sigma_rule(), "high");
    e.threat = Threat::from_sigma_tags(&["attack.execution", "attack.t1059.004"]);
    e
}

/// The process of the W1 events: the one that asked.
fn w1_process() -> Process {
    Process {
        entity_id: me(),
        pid: 4242,
        executable: "/usr/bin/example".into(),
        args: vec![],
        parent: Some(Parent {
            entity_id: parent_entity(),
            pid: 4200,
        }),
        exit_code: None,
    }
}

fn w1_rule(id: &str) -> Rule {
    Rule {
        id: id.into(),
        name: id.into(),
        ruleset: None,
        license: None,
        author: None,
    }
}

fn launch_guard_event() -> Event {
    let mut l = Lineage::new(vec![Tag::Agent, Tag::AgentUnsafeLaunch]);
    l.chain = vec![parent_entity(), me()];
    l.object_class = Some("agent-cli".into());
    l.mode = Some(Mode::Enforce);
    l.effective = Some(Effective::Denied);
    l.policy_generation = Some(7);
    l.launch_guard = Some(GuardInfo {
        flag: Some("--example-skip-permissions".into()),
        interactive: false,
        allowed_parent: None,
        allowed_unit: None,
        scan_complete: true,
        argv_source: ArgvSource::Bprm,
    });
    l.reason = Some(
        "deny launch of /usr/bin/example: flag --example-skip-permissions; no terminal in 16 \
         ancestors; no allowlisted parent; scan complete; argv from bprm; mode enforce"
            .into(),
    );
    Event::launch_guard(
        ts(),
        id(5),
        w1_process(),
        Some(user()),
        l,
        w1_rule("launch.unsafe-flags"),
    )
}

fn self_protection_event_on(hook: &str, target: &str, effective: Effective) -> Event {
    let info = SelfProtInfo {
        hook: hook.into(),
        target: target.into(),
        suppressed: 0,
        probe_shaped: false,
        record_only: false,
    };
    let reason = format!(
        "deny {hook} on {target} by rule self.protect on class trueroot.self; mode enforce"
    );
    self_protection_event_of(info, reason, effective)
}

fn self_protection_event_of(info: SelfProtInfo, reason: String, effective: Effective) -> Event {
    let mut l = Lineage::new(vec![Tag::Agent]);
    l.chain = vec![parent_entity(), me()];
    l.object_class = Some("trueroot.self".into());
    l.mode = Some(Mode::Enforce);
    l.effective = Some(effective);
    l.self_protection = Some(info);
    l.reason = Some(reason);
    Event::self_protection(
        ts(),
        id(6),
        w1_process(),
        Some(user()),
        l,
        w1_rule("self.protect"),
    )
}

fn self_protection_event() -> Event {
    self_protection_event_on("task_kill", "daemon pid 812, signal 15", Effective::Denied)
}

/// Self-protection relief (iii-b, iv), `SCHEMA_VERSION` 2: a probe-shaped
/// program load whose record replaced 4 repeats. Both fields are omitted
/// when 0 or false (`self_protection.json`).
fn self_protection_probe_event() -> Event {
    self_protection_event_of(
        SelfProtInfo {
            hook: "bpf".into(),
            target: "program load of type kprobe, probe-shaped".into(),
            suppressed: 4,
            probe_shaped: true,
            record_only: false,
        },
        "deny bpf on program load of type kprobe, probe-shaped by rule self.protect on class \
         trueroot.self; mode enforce; 4 repeats since the previous record"
            .into(),
        Effective::Denied,
    )
}

/// An unguarded lineage's module load: recorded, never refused.
/// `record_only` is omitted when false (`self_protection.json`).
fn self_protection_record_only_event() -> Event {
    let mut l = Lineage::new(vec![]);
    l.chain = vec![parent_entity(), me()];
    l.object_class = Some("trueroot.self".into());
    l.mode = Some(Mode::Audit);
    l.effective = Some(Effective::Audit);
    l.self_protection = Some(SelfProtInfo {
        hook: "kernel_read_file".into(),
        target: "kernel module file".into(),
        suppressed: 0,
        probe_shaped: false,
        record_only: true,
    });
    l.reason = Some(
        "recorded kernel_read_file on kernel module file by rule self.protect on class trueroot.self; \
         no guarded tag, never refused"
            .into(),
    );
    Event::self_protection(
        ts(),
        id(6),
        w1_process(),
        Some(user()),
        l,
        w1_rule("self.protect"),
    )
}

// W5 (response).

/// An event id with any low 48-bit counter (`id` takes one digit).
fn rid(n: u64) -> EventId {
    format!("01a20d6d-5a7b-7000-8000-{n:012x}").parse().unwrap()
}

fn at(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn session_root() -> EntityId {
    parent_entity()
}

fn member(pid: u32, entity_id: EntityId, exe: &str, state: &str) -> Member {
    Member {
        pid,
        entity_id,
        executable: exe.into(),
        state: state.into(),
    }
}

/// A response with only the required fields set.
fn bare_response(action_id: &str, phase: Phase, mode: Mode) -> Response {
    Response {
        id: action_id.into(),
        phase,
        mode,
        requester: Requester { pid: 5150, uid: 0 },
        session: None,
        outcome: None,
        members: None,
        member_sample: vec![],
        killed: None,
        survivors: vec![],
        reused: None,
        counters: None,
        closure: None,
        enumeration: None,
        lease_until: None,
        freezer: None,
        isolation: None,
        gaps: vec![],
        reason: None,
    }
}

fn freezer(frozen: u64, died_while_frozen: u64) -> FreezerReport {
    FreezerReport {
        cgroups: 1,
        frozen,
        not_frozen: 0,
        died_while_frozen,
        thawed: 0,
        left_in_child: 0,
    }
}

fn kill_event() -> Event {
    let mut r = bare_response(
        "01a20d6d-5a7b-7000-8000-0000000000a1",
        Phase::Completed,
        Mode::Enforce,
    );
    r.session = Some(session_root().to_string());
    r.outcome = Some(Outcome::Complete);
    r.members = Some(2);
    r.member_sample = vec![
        member(4200, session_root(), "/usr/bin/example-agent", "S"),
        member(4242, me(), "/usr/bin/example", "R"),
    ];
    r.killed = Some(2);
    r.reused = Some(0);
    r.counters = Some(MarkCounters {
        denied_forks: 2,
        denied_execs: 1,
        self_kills: 1,
    });
    r.closure = Some(Closure::Full);
    r.enumeration = Some(Enumeration::Iterator);
    r.lease_until = Some(at("2026-11-24T12:01:00.123Z"));
    Event::response(ts(), rid(7), ResponseAction::KillLineage, r)
}

fn freeze_event() -> Event {
    let mut r = bare_response(
        "01a20d6d-5a7b-7000-8000-0000000000a2",
        Phase::Completed,
        Mode::Enforce,
    );
    r.session = Some(session_root().to_string());
    r.outcome = Some(Outcome::Complete);
    r.members = Some(2);
    r.member_sample = vec![
        member(4200, session_root(), "/usr/bin/example-agent", "S"),
        member(4242, me(), "/usr/bin/example", "S"),
    ];
    r.closure = Some(Closure::Full);
    r.enumeration = Some(Enumeration::Iterator);
    r.lease_until = Some(at("2026-11-24T12:10:00.123Z"));
    r.freezer = Some(freezer(2, 0));
    Event::response(ts(), rid(8), ResponseAction::FreezeLineage, r)
}

fn thaw_event() -> Event {
    let mut r = bare_response(
        "01a20d6d-5a7b-7000-8000-0000000000a3",
        Phase::Completed,
        Mode::Enforce,
    );
    r.session = Some(session_root().to_string());
    r.outcome = Some(Outcome::Complete);
    r.members = Some(1);
    r.freezer = Some(freezer(0, 1));
    Event::response(ts(), rid(9), ResponseAction::ThawLineage, r)
}

fn isolation(
    blocked_in: u64,
    blocked_out: u64,
    passed_rule: u64,
    unparsable: u64,
) -> IsolationReport {
    IsolationReport {
        blocked_in,
        blocked_out,
        would_block_in: 0,
        would_block_out: 0,
        passed_rule,
        unparsable,
        raw_denied: 0,
        allow_entries: 2,
        sample: vec![],
    }
}

fn isolate_event() -> Event {
    let mut r = bare_response(
        "01a20d6d-5a7b-7000-8000-0000000000a4",
        Phase::Requested,
        Mode::Audit,
    );
    r.lease_until = Some(at("2026-11-24T16:00:00.123Z"));
    r.isolation = Some(isolation(0, 0, 0, 0));
    r.gaps = vec!["forwarded".into()];
    Event::response(ts(), rid(10), ResponseAction::IsolateHost, r)
}

fn release_event() -> Event {
    let mut r = bare_response(
        "01a20d6d-5a7b-7000-8000-0000000000a4",
        Phase::Expired,
        Mode::Enforce,
    );
    r.lease_until = Some(at("2026-11-24T16:00:00.123Z"));
    r.isolation = Some(isolation(120, 88, 14, 1));
    r.reason = Some("isolation lease ended".into());
    Event::response(ts(), rid(11), ResponseAction::ReleaseHost, r)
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
        }
    };
}

golden_byte_exact!(
    golden_process_exec_byte_exact,
    "process_exec.json",
    exec_event()
);
golden_byte_exact!(
    golden_process_exec_login_byte_exact,
    "process_exec_login.json",
    exec_login_event()
);
golden_byte_exact!(
    golden_process_exit_byte_exact,
    "process_exit.json",
    exit_event()
);
golden_byte_exact!(
    golden_policy_match_byte_exact,
    "policy_match.json",
    policy_event()
);
golden_byte_exact!(
    golden_coverage_byte_exact,
    "coverage.json",
    coverage_event()
);
golden_byte_exact!(
    golden_launch_guard_byte_exact,
    "launch_guard.json",
    launch_guard_event()
);
golden_byte_exact!(
    golden_self_protection_byte_exact,
    "self_protection.json",
    self_protection_event()
);
golden_byte_exact!(
    golden_self_protection_probe_byte_exact,
    "self_protection_probe.json",
    self_protection_probe_event()
);
golden_byte_exact!(
    golden_self_protection_record_only_byte_exact,
    "self_protection_record_only.json",
    self_protection_record_only_event()
);
golden_byte_exact!(
    golden_sigma_match_byte_exact,
    "sigma_match.json",
    sigma_event()
);

golden_byte_exact!(
    golden_response_kill_lineage_byte_exact,
    "response_kill_lineage.json",
    kill_event()
);
golden_byte_exact!(
    golden_response_freeze_lineage_byte_exact,
    "response_freeze_lineage.json",
    freeze_event()
);
golden_byte_exact!(
    golden_response_thaw_lineage_byte_exact,
    "response_thaw_lineage.json",
    thaw_event()
);
golden_byte_exact!(
    golden_response_isolate_host_byte_exact,
    "response_isolate_host.json",
    isolate_event()
);
golden_byte_exact!(
    golden_response_release_host_byte_exact,
    "response_release_host.json",
    release_event()
);

/// The goldens from before W5 (and W6's `sigma_match`, and the
/// self-protection relief's `self_protection_probe`); none may mention
/// `response`.
const PRE_W5_GOLDENS: usize = 10;

const GOLDENS: [(&str, &str); 15] = [
    ("process_exec", include_str!("golden/process_exec.json")),
    (
        "process_exec_login",
        include_str!("golden/process_exec_login.json"),
    ),
    ("process_exit", include_str!("golden/process_exit.json")),
    ("policy_match", include_str!("golden/policy_match.json")),
    ("coverage", include_str!("golden/coverage.json")),
    ("launch_guard", include_str!("golden/launch_guard.json")),
    (
        "self_protection",
        include_str!("golden/self_protection.json"),
    ),
    (
        "self_protection_probe",
        include_str!("golden/self_protection_probe.json"),
    ),
    (
        "self_protection_record_only",
        include_str!("golden/self_protection_record_only.json"),
    ),
    ("sigma_match", include_str!("golden/sigma_match.json")),
    (
        "response_kill_lineage",
        include_str!("golden/response_kill_lineage.json"),
    ),
    (
        "response_freeze_lineage",
        include_str!("golden/response_freeze_lineage.json"),
    ),
    (
        "response_thaw_lineage",
        include_str!("golden/response_thaw_lineage.json"),
    ),
    (
        "response_isolate_host",
        include_str!("golden/response_isolate_host.json"),
    ),
    (
        "response_release_host",
        include_str!("golden/response_release_host.json"),
    ),
];

/// A `sigma_match` is an audit alert about one exec: it copies the exec's
/// process, user and lineage, and carries nothing a policy decision sets.
#[test]
fn sigma_match_copies_exec_and_marks_audit() {
    let exec = sigma_exec();
    let e = Event::sigma_match(ts(), id(5), &exec, sigma_rule(), "high");
    assert_eq!(e.event.kind, "alert");
    assert_eq!(e.event.category, ["process"]);
    assert_eq!(e.event.types, ["indicator"]);
    assert_eq!(e.event.action, "sigma_match");
    assert_eq!(e.event.outcome, None);
    assert_eq!(e.process, exec.process);
    assert_eq!(e.user, exec.user);
    assert_eq!(e.rule, Some(sigma_rule()));
    assert_eq!(e.file, None);
    let (l, x) = (e.lineage.unwrap(), exec.lineage.unwrap());
    assert_eq!(l.tags, x.tags);
    assert_eq!(l.chain, x.chain);
    assert!(!l.orphan_of.is_empty());
    assert_eq!(l.orphan_of, x.orphan_of);
    assert_eq!(l.agent_session, x.agent_session);
    assert_eq!(l.tag_origin, x.tag_origin);
    assert_eq!(l.mode, Some(Mode::Audit));
    assert_eq!(l.reason.as_deref(), Some("sigma high: Marker"));
    assert_eq!(l.effective, None);
    assert_eq!(l.policy_generation, None);
    assert_eq!(l.object_class, None);
    assert_eq!(l.tier, None);
    assert_eq!(l.coverage, None);
}

/// W5: response events are alerts about a session or the host, with no
/// process, user, file or rule, and no `lineage.tags`.
#[test]
fn response_events_are_alerts_with_no_process() {
    for (e, action, category) in [
        (kill_event(), "kill_lineage", "process"),
        (freeze_event(), "freeze_lineage", "process"),
        (thaw_event(), "thaw_lineage", "process"),
        (isolate_event(), "isolate_host", "network"),
        (release_event(), "release_host", "network"),
    ] {
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(v["event"]["kind"], "alert", "{action}");
        assert_eq!(v["event"]["action"], action);
        assert_eq!(
            v["event"]["category"],
            serde_json::json!([category]),
            "{action}"
        );
        assert_eq!(v["event"]["type"], serde_json::json!(["info"]), "{action}");
        for absent in ["process", "user", "file", "rule"] {
            assert!(v.get(absent).is_none(), "{action}: {absent} present");
        }
        assert!(v["lineage"].get("tags").is_none(), "{action}: tags present");
        assert!(v["lineage"]["response"].is_object(), "{action}");
    }
    for (a, s) in [
        (ResponseAction::KillLineage, "kill_lineage"),
        (ResponseAction::FreezeLineage, "freeze_lineage"),
        (ResponseAction::ThawLineage, "thaw_lineage"),
        (ResponseAction::IsolateHost, "isolate_host"),
        (ResponseAction::ReleaseHost, "release_host"),
    ] {
        assert_eq!(a.as_str(), s);
        assert_eq!(serde_json::to_value(a).unwrap(), s);
    }
}

/// W5: `event.outcome` follows the phase and the outcome.
#[test]
fn response_outcome_follows_phase() {
    let rows: [(Phase, Option<Outcome>, Option<&str>); 9] = [
        (Phase::Requested, None, None),
        (Phase::Completed, None, Some("success")),
        (Phase::Completed, Some(Outcome::Complete), Some("success")),
        (Phase::Completed, Some(Outcome::Partial), Some("failure")),
        (Phase::Completed, Some(Outcome::Pending), Some("failure")),
        (Phase::Completed, Some(Outcome::Abandoned), Some("failure")),
        (Phase::Refused, None, Some("failure")),
        (Phase::Interrupted, None, Some("failure")),
        (Phase::Expired, None, Some("failure")),
    ];
    for (phase, outcome, want) in rows {
        let mut r = bare_response("a", phase, Mode::Enforce);
        r.outcome = outcome;
        let e = Event::response(ts(), rid(12), ResponseAction::KillLineage, r);
        assert_eq!(
            e.event.outcome.as_deref(),
            want,
            "phase {phase:?}, outcome {outcome:?}"
        );
    }
}

/// W5: `lineage.response` is additive; no earlier golden mentions it.
#[test]
fn response_field_is_absent_from_the_four_old_goldens() {
    for (name, golden) in &GOLDENS[..PRE_W5_GOLDENS] {
        assert!(!golden.contains("\"response\""), "{name}");
        let e: Event = serde_json::from_str(golden).unwrap();
        assert_eq!(e.lineage.unwrap().response, None, "{name}");
    }
    for (name, golden) in &GOLDENS[PRE_W5_GOLDENS..] {
        assert!(golden.contains("\"response\""), "{name}");
    }
}

#[test]
fn refused_event_carries_reason_and_requester() {
    let mut r = bare_response(
        "01a20d6d-5a7b-7000-8000-0000000000a5",
        Phase::Refused,
        Mode::Enforce,
    );
    r.requester = Requester { pid: 777, uid: 0 };
    r.session = Some(session_root().to_string());
    r.reason = Some("requester is inside a tagged session".into());
    let e = Event::response(ts(), rid(13), ResponseAction::KillLineage, r);
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["event"]["outcome"], "failure");
    assert_eq!(v["event"]["action"], "kill_lineage");
    let resp = &v["lineage"]["response"];
    assert_eq!(resp["phase"], "refused");
    assert_eq!(resp["requester"], serde_json::json!({"pid": 777, "uid": 0}));
    assert_eq!(resp["reason"], "requester is inside a tagged session");
    for absent in [
        "outcome",
        "members",
        "member_sample",
        "survivors",
        "freezer",
        "isolation",
        "gaps",
    ] {
        assert!(resp.get(absent).is_none(), "{absent} present");
    }
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// W1: `lineage.hook` and `file.directory` are additive. The golden, which
/// predates them, is still written byte for byte (`golden_roundtrip`); an
/// event that sets them writes both and reads back.
#[test]
fn policy_match_hook_and_directory_are_additive() {
    let golden = include_str!("golden/policy_match.json");
    let old: Event = serde_json::from_str(golden).unwrap();
    assert_eq!(old.lineage.as_ref().unwrap().hook, None);
    assert_eq!(old.file.as_ref().unwrap().directory, None);
    assert_eq!(pretty(&old), golden);
    assert!(!golden.contains("\"hook\"") && !golden.contains("\"directory\""));

    let mut e = policy_event();
    e.lineage.as_mut().unwrap().hook = Some("inode_rename".into());
    e.file.as_mut().unwrap().directory = Some("/home/user/.example".into());
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["lineage"]["hook"], "inode_rename");
    assert_eq!(v["file"]["directory"], "/home/user/.example");
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// `lineage.fs_directory` is additive: the golden, which predates it, is
/// still written byte for byte. `truncated` is written when false too, so a
/// path is never without it.
#[test]
fn policy_match_fs_directory_is_additive() {
    let golden = include_str!("golden/policy_match.json");
    let old: Event = serde_json::from_str(golden).unwrap();
    assert_eq!(old.lineage.as_ref().unwrap().fs_directory, None);
    assert_eq!(pretty(&old), golden);
    assert!(!golden.contains("\"fs_directory\""));

    let mut e = policy_event();
    e.lineage.as_mut().unwrap().fs_directory = Some(trueroot_events::FsDirectory {
        path: "src/a\n\u{1b}\"/.git/hooks".into(),
        truncated: false,
    });
    let line = serde_json::to_string(&e).unwrap();
    // One event stays one line, whatever the names hold.
    assert!(
        line.contains(r#""fs_directory":{"path":"src/a\n\u001b\"/.git/hooks","truncated":false}"#)
    );
    let back: Event = serde_json::from_str(&line).unwrap();
    assert_eq!(back, e);
}

/// `plan` replay: `lineage.opener` is additive. The golden, which predates
/// it, is still written byte for byte; an event that sets it writes the key
/// as two strings and reads back.
#[test]
fn policy_match_opener_is_additive() {
    let golden = include_str!("golden/policy_match.json");
    let old: Event = serde_json::from_str(golden).unwrap();
    assert_eq!(old.lineage.as_ref().unwrap().opener, None);
    assert_eq!(pretty(&old), golden);
    assert!(!golden.contains("\"opener\""));

    let mut e = policy_event();
    e.lineage.as_mut().unwrap().opener = Some(trueroot_events::Opener {
        device: "259".into(),
        inode: "18446744073709551615".into(),
        foreign_code: false,
    });
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["lineage"]["opener"]["device"], "259");
    assert_eq!(v["lineage"]["opener"]["inode"], "18446744073709551615");
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// `trueroot plan`: the rule signatures of a coverage event are additive.
#[test]
fn coverage_watched_is_additive() {
    let golden = include_str!("golden/coverage.json");
    let old: Event = serde_json::from_str(golden).unwrap();
    let c = old.lineage.as_ref().unwrap().coverage.as_ref().unwrap();
    assert!(c.watched.is_empty());
    assert_eq!(pretty(&old), golden);
    assert!(!golden.contains("\"watched\""));

    let mut e = coverage_event();
    let c = e.lineage.as_mut().unwrap().coverage.as_mut().unwrap();
    c.watched = vec!["00ff00ff00ff00ff".into()];
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["lineage"]["coverage"]["watched"][0], "00ff00ff00ff00ff");
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// W1: the three coverage blocks are additive in the same way.
#[test]
fn coverage_w1_blocks_are_additive() {
    let golden = include_str!("golden/coverage.json");
    let old: Event = serde_json::from_str(golden).unwrap();
    let c = old.lineage.as_ref().unwrap().coverage.as_ref().unwrap();
    assert_eq!(
        (&c.launch_guard, &c.self_protection, &c.enforcement),
        (&None, &None, &None)
    );
    for key in ["launch_guard", "self_protection", "enforcement"] {
        assert!(!golden.contains(key), "{key}");
    }

    let mut e = coverage_event();
    let c = e.lineage.as_mut().unwrap().coverage.as_mut().unwrap();
    c.launch_guard = Some(GuardCoverage {
        state: ObjectState::Audit,
        argv_source: ArgvSource::Exec,
        reason: Some("withheld by test switch".into()),
    });
    c.self_protection = Some(SelfProtCoverage {
        state: ObjectState::Enforce,
        hooks: vec!["task_kill".into(), "bpf".into()],
    });
    c.enforcement = Some(EnforcementCoverage {
        configured: true,
        armed: false,
        reason: None,
    });
    let v = serde_json::to_value(&e).unwrap();
    let c = &v["lineage"]["coverage"];
    assert_eq!(
        c["launch_guard"],
        serde_json::json!({"state": "audit", "argv_source": "exec", "reason": "withheld by test switch"})
    );
    assert_eq!(
        c["self_protection"],
        serde_json::json!({"state": "enforce", "hooks": ["task_kill", "bpf"]})
    );
    assert_eq!(
        c["enforcement"],
        serde_json::json!({"configured": true, "armed": false})
    );
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

#[test]
fn tamper_object_in_two_classes_serialises() {
    let t = Tamper::ObjectInTwoClasses;
    assert_eq!(t.as_str(), "object_in_two_classes");
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"object_in_two_classes\"");
    assert_eq!(serde_json::from_str::<Tamper>(&json).unwrap(), t);
}

#[test]
fn tamper_ring_gap_serialises() {
    let t = Tamper::RingGap;
    assert_eq!(t.as_str(), "ring_gap");
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"ring_gap\"");
    assert_eq!(serde_json::from_str::<Tamper>(&json).unwrap(), t);
}

#[test]
fn tamper_canary_missing_serialises() {
    let t = Tamper::CanaryMissing;
    assert_eq!(t.as_str(), "canary_missing");
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"canary_missing\"");
    assert_eq!(serde_json::from_str::<Tamper>(&json).unwrap(), t);
}

#[test]
fn tamper_hook_starved_serialises() {
    let t = Tamper::HookStarved;
    assert_eq!(t.as_str(), "hook_starved");
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"hook_starved\"");
    assert_eq!(serde_json::from_str::<Tamper>(&json).unwrap(), t);
}

#[test]
fn tamper_trampoline_starved_serialises() {
    let t = Tamper::TrampolineStarved;
    assert_eq!(t.as_str(), "trampoline_starved");
    let json = serde_json::to_string(&t).unwrap();
    assert_eq!(json, "\"trampoline_starved\"");
    assert_eq!(serde_json::from_str::<Tamper>(&json).unwrap(), t);
}

#[test]
fn tamper_integrity_names() {
    for (t, name) in [
        (Tamper::TraceViewFiltered, "trace_view_filtered"),
        (Tamper::SymbolViewFiltered, "symbol_view_filtered"),
    ] {
        assert_eq!(t.as_str(), name);
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, format!("\"{name}\""));
        assert_eq!(serde_json::from_str::<Tamper>(&json).unwrap(), t);
    }
}

#[test]
fn the_tampers_the_watchdog_reports_serialise() {
    for (t, name) in [
        (Tamper::DaemonFrozen, "daemon_frozen"),
        (Tamper::PidFileWrong, "pid_file_wrong"),
    ] {
        assert_eq!(t.as_str(), name);
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, format!("\"{name}\""));
        assert_eq!(serde_json::from_str::<Tamper>(&json).unwrap(), t);
    }
}

/// `coverage.integrity` is additive: omitted while absent (so the golden,
/// which predates it, is still written byte for byte), written and read
/// back when set.
#[test]
fn coverage_integrity_is_additive() {
    let json = serde_json::to_string(&Coverage::default()).unwrap();
    assert!(!json.contains("integrity"), "{json}");
    let golden: Event = serde_json::from_str(include_str!("golden/coverage.json")).unwrap();
    let c = golden.lineage.as_ref().unwrap().coverage.as_ref().unwrap();
    assert_eq!(c.integrity, None);
    assert!(!pretty(&golden).contains("integrity"));
    let set = Coverage {
        integrity: Some(IntegrityCoverage {
            checked_at: ts(),
            checks: vec![IntegrityCheck {
                name: "watch_list".into(),
                state: "clean".into(),
                detail: String::new(),
            }],
        }),
        ..Coverage::default()
    };
    let v = serde_json::to_value(&set).unwrap();
    assert_eq!(
        v["integrity"],
        serde_json::json!({
            "checked_at": "2026-11-24T12:00:00.123Z",
            "checks": [{"name": "watch_list", "state": "clean", "detail": ""}],
        })
    );
    assert_eq!(serde_json::from_value::<Coverage>(v).unwrap(), set);
}

/// `kernel_drops.seq_gap` is additive: omitted at 0 (so the golden, which
/// predates it, is still written byte for byte), written and read back
/// when set.
#[test]
fn seq_gap_kernel_drop_is_additive() {
    let golden: Event = serde_json::from_str(include_str!("golden/coverage.json")).unwrap();
    let c = golden.lineage.as_ref().unwrap().coverage.as_ref().unwrap();
    assert_eq!(c.kernel_drops.seq_gap, 0);
    assert!(!pretty(&golden).contains("seq_gap"));
    let set = KernelDrops {
        seq_gap: 3,
        ..KernelDrops::default()
    };
    let json = serde_json::to_string(&set).unwrap();
    assert_eq!(
        json,
        r#"{"exec":0,"exit":0,"policy_match":0,"scratch_miss":0,"tgid_map_full":0,"seq_gap":3}"#
    );
    assert_eq!(serde_json::from_str::<KernelDrops>(&json).unwrap(), set);
}

/// `event.type` and `event.outcome` follow `lineage.effective`, as for
/// `policy_match`; the allowlisted parent is written when there is one.
#[test]
fn launch_guard_audit_maps_to_info_success() {
    let mut e = launch_guard_event();
    let l = e.lineage.as_mut().unwrap();
    l.effective = Some(Effective::Audit);
    l.launch_guard.as_mut().unwrap().allowed_parent = Some("/usr/bin/cron".into());
    let e = Event::launch_guard(
        e.timestamp,
        e.event.id,
        e.process.unwrap(),
        e.user,
        e.lineage.unwrap(),
        e.rule.unwrap(),
    );
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["event"]["kind"], "alert");
    assert_eq!(v["event"]["type"], serde_json::json!(["info"]));
    assert_eq!(v["event"]["outcome"], "success");
    assert_eq!(
        v["lineage"]["launch_guard"]["allowed_parent"],
        "/usr/bin/cron"
    );
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// `task_kill` and `ptrace_access_check` act on a process; the three `bpf`
/// hooks act on the sensor's configuration; the three kernel-code hooks
/// load a module or a kexec image, or ask for a module (ECS `driver`); the
/// three mount hooks act on the bpffs holding the sensor's pins
/// (`configuration`); the procfs open acts on the daemon's process.
#[test]
fn self_protection_category_follows_the_hook() {
    for (hook, category) in [
        ("task_kill", "process"),
        ("ptrace_access_check", "process"),
        ("bpf", "configuration"),
        ("bpf_map", "configuration"),
        ("bpf_prog", "configuration"),
        ("kernel_read_file", "driver"),
        ("kernel_load_data", "driver"),
        ("sb_umount", "configuration"),
        ("move_mount", "configuration"),
        ("sb_mount", "configuration"),
        ("proc_file_open", "process"),
        ("kernel_module_request", "driver"),
        ("file_send_sigiotask", "process"),
        ("cgroup_file_open", "process"),
        ("cgroup_attach_task", "process"),
        ("task_setrlimit", "process"),
    ] {
        let e = self_protection_event_on(hook, "x", Effective::Denied);
        assert_eq!(e.event.category, vec![category], "{hook}");
        assert_eq!(e.event.action, "self_protection");
        assert_eq!(e.event.types, vec!["denied"]);
        assert_eq!(e.event.outcome.as_deref(), Some("failure"));
    }
    let audit = self_protection_event_on("bpf", "x", Effective::AuditStaleHeartbeat);
    assert_eq!(audit.event.types, vec!["info"]);
    assert_eq!(audit.event.outcome.as_deref(), Some("success"));
}

/// `tamper` is additive (Task 15): the golden, which predates it, still
/// parses (empty) and is still written byte for byte; a non-empty one is
/// written as snake_case names and reads back.
#[test]
fn coverage_tamper_is_additive() {
    let golden: Event = serde_json::from_str(include_str!("golden/coverage.json")).unwrap();
    let c = golden.lineage.as_ref().unwrap().coverage.as_ref().unwrap();
    assert!(c.tamper.is_empty());
    assert!(!pretty(&golden).contains("tamper"));

    let mut e = coverage_event();
    let c = e.lineage.as_mut().unwrap().coverage.as_mut().unwrap();
    c.status = CoverageStatus::Degraded;
    c.tamper = vec![Tamper::LinksRemoved];
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(
        v["lineage"]["coverage"]["tamper"],
        serde_json::json!(["links_removed"])
    );
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);

    // `last_tamper` (fix round 1) is additive the same way.
    assert!(c_last(&golden).is_none());
    assert!(!pretty(&golden).contains("last_tamper"));
    let c = e.lineage.as_mut().unwrap().coverage.as_mut().unwrap();
    c.tamper = vec![Tamper::LinksReplaced];
    c.last_tamper = Some(TamperRecord {
        kinds: vec![Tamper::LinksRemoved, Tamper::LinksReplaced],
        at: "2026-11-24T12:00:01Z".parse().unwrap(),
    });
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(
        v["lineage"]["coverage"]["last_tamper"],
        serde_json::json!({"kinds": ["links_removed", "links_replaced"], "at": "2026-11-24T12:00:01Z"})
    );
    assert_eq!(
        v["lineage"]["coverage"]["tamper"],
        serde_json::json!(["links_replaced"])
    );
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// W6: `detection` is absent from the golden and while detection is off;
/// a populated one round-trips.
#[test]
fn coverage_detection_is_additive() {
    let golden: Event = serde_json::from_str(include_str!("golden/coverage.json")).unwrap();
    let c = golden.lineage.as_ref().unwrap().coverage.as_ref().unwrap();
    assert_eq!(c.detection, None);
    assert!(!pretty(&golden).contains("detection"));

    let mut e = coverage_event();
    assert!(!pretty(&e).contains("detection"));
    let c = e.lineage.as_mut().unwrap().coverage.as_mut().unwrap();
    c.detection = Some(trueroot_events::Detection {
        rules_loaded: 3,
        rules_failed: 1,
        rules_unsupported: 2,
        unevaluated: 5,
        load_error: true,
    });
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(
        v["lineage"]["coverage"]["detection"],
        serde_json::json!({
            "rules_loaded": 3,
            "rules_failed": 1,
            "rules_unsupported": 2,
            "unevaluated": 5,
            "load_error": true
        })
    );
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// `after_crash` is absent from the golden and from every report that does not
/// say so; `true` round-trips.
#[test]
fn coverage_after_crash_is_additive() {
    let golden: Event = serde_json::from_str(include_str!("golden/coverage.json")).unwrap();
    let c = golden.lineage.as_ref().unwrap().coverage.as_ref().unwrap();
    assert!(!c.after_crash);
    assert!(!pretty(&golden).contains("after_crash"));

    let mut e = coverage_event();
    e.lineage
        .as_mut()
        .unwrap()
        .coverage
        .as_mut()
        .unwrap()
        .after_crash = true;
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["lineage"]["coverage"]["after_crash"], true);
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

fn c_last(e: &Event) -> Option<&TamperRecord> {
    e.lineage.as_ref()?.coverage.as_ref()?.last_tamper.as_ref()
}

#[test]
fn golden_roundtrip() {
    for (name, golden) in GOLDENS {
        let e: Event = serde_json::from_str(golden).unwrap();
        assert_eq!(pretty(&e), golden, "{name}");
    }
}

#[test]
fn ecs_core_fields_present() {
    for (name, golden) in GOLDENS {
        let v: serde_json::Value = serde_json::from_str(golden).unwrap();
        for p in [
            "/@timestamp",
            "/ecs/version",
            "/event/id",
            "/event/kind",
            "/event/category",
            "/event/type",
            "/event/action",
        ] {
            assert!(
                !v.pointer(p).unwrap_or(&serde_json::Value::Null).is_null(),
                "{name} {p}"
            );
        }
        assert_eq!(v.pointer("/ecs/version").unwrap(), ECS_VERSION, "{name}");
    }
}

#[test]
fn golden_schema_version_matches_const() {
    for (name, golden) in GOLDENS {
        let v: serde_json::Value = serde_json::from_str(golden).unwrap();
        assert_eq!(
            v.pointer("/lineage/schema_version")
                .and_then(|x| x.as_u64()),
            Some(u64::from(SCHEMA_VERSION)),
            "{name}"
        );
    }
}

#[test]
fn policy_match_audit_maps_to_info_success() {
    let e = policy_event_with(Mode::Audit, Effective::Audit);
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["event"]["type"], serde_json::json!(["info"]));
    assert_eq!(v["event"]["outcome"], "success");
    assert_eq!(v["lineage"]["effective"], "audit");
    assert_eq!(v["lineage"]["mode"], "audit");
}

#[test]
fn effective_serialises_snake_case_and_matches_common() {
    assert_eq!(
        serde_json::to_string(&Effective::AuditStaleHeartbeat).unwrap(),
        "\"audit_stale_heartbeat\""
    );
    assert_eq!(Effective::from_raw(0), Some(Effective::Audit));
    assert_eq!(Effective::from_raw(1), Some(Effective::Denied));
    assert_eq!(Effective::from_raw(2), Some(Effective::AuditStaleHeartbeat));
    // 3 is W4's `DnsUnavailable` (`net::effective_from_raw_3_is_dns_unavailable`).
    assert_eq!(Effective::from_raw(4), Some(Effective::Excepted));
    assert_eq!(
        serde_json::to_string(&Effective::Excepted).unwrap(),
        "\"excepted\""
    );
    assert_eq!(Effective::from_raw(5), None);
}

/// An excepted open is what the owner asked for: on record, and never more
/// than informational.
#[test]
fn an_excepted_match_is_informational() {
    let e = policy_event_with(Mode::Enforce, Effective::Excepted);
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["event"]["type"], serde_json::json!(["info"]));
    assert_eq!(v["event"]["outcome"], "success");
    assert_eq!(v["event"]["severity"], 1);
    assert_eq!(v["lineage"]["effective"], "excepted");
}

#[test]
fn tag_bits_match_common() {
    use trueroot_common::tags;
    assert_eq!(Tag::Agent.bit(), tags::AGENT);
    assert_eq!(Tag::PkgInstall.bit(), tags::PKG_INSTALL);
    assert_eq!(Tag::AgentUnsafeLaunch.bit(), tags::AGENT_UNSAFE_LAUNCH);
    assert_eq!(Tag::OrphanOf.bit(), tags::ORPHAN_OF);
    assert_eq!(Tag::PkgManager.bit(), tags::PKG_MANAGER);
    assert_eq!(Tag::WebRuntime.bit(), tags::WEB_RUNTIME);
    assert_eq!(Tag::WebSpawn.bit(), tags::WEB_SPAWN);
    assert_eq!(Tag::from_bits(3), vec![Tag::Agent, Tag::PkgInstall]);
    assert_eq!(Tag::from_bits(0), vec![]);
    assert_eq!(Tag::from_bits(tags::ALL).len(), 8);
}

/// Phase 3 slice H: the `HANDOFF` tag, bit 128, spelled `"HANDOFF"`.
#[test]
fn tags_all_includes_handoff() {
    use trueroot_common::tags;
    assert_eq!(tags::ALL, 255);
    assert_eq!(Tag::ALL.len(), 8);
    assert_eq!(Tag::from_bits(128), vec![Tag::Handoff]);
    assert_eq!(serde_json::to_string(&Tag::Handoff).unwrap(), "\"HANDOFF\"");
}

/// Web-runtime slice 1: the two new `lineage.tags` / `tag_origin.tag`
/// values, as they appear on the wire.
#[test]
fn web_tags_serialise_screaming_snake() {
    assert_eq!(
        serde_json::to_string(&[Tag::WebRuntime, Tag::WebSpawn]).unwrap(),
        r#"["WEB_RUNTIME","WEB_SPAWN"]"#
    );
    let back: Vec<Tag> = serde_json::from_str(r#"["WEB_SPAWN"]"#).unwrap();
    assert_eq!(back, vec![Tag::WebSpawn]);
}

#[test]
fn event_id_v7_day() {
    let t: Timestamp = "2026-11-24T23:59:59Z".parse().unwrap();
    let id = EventId::new_at(t);
    assert_eq!(id.day(), Some(jiff::civil::date(2026, 11, 24)));
    let back: EventId = id.to_string().parse().unwrap();
    assert_eq!(back, id);
}

#[test]
fn event_id_day_is_none_beyond_jiff_range() {
    let id: EventId = "ffffffff-ffff-7fff-bfff-ffffffffffff".parse().unwrap();
    assert_eq!(id.day(), None);
}

#[test]
fn event_id_rejects_non_v7() {
    assert!("not-a-uuid".parse::<EventId>().is_err());
    // v4 uuid
    assert!(
        "67e55044-10b1-426f-9247-bb680e5fe0c8"
            .parse::<EventId>()
            .is_err()
    );
}

#[test]
fn entity_id_format_and_short_boot_id() {
    assert_eq!(me().to_string(), "01234567-4242-1000000000");
    assert_eq!(EntityId::new("abc", 7, 9).to_string(), "abc-7-9");
    assert_eq!(EntityId::new("", 7, 9).to_string(), "-7-9");
    assert_eq!(
        EntityId::new("0123456789", 1, 2).to_string(),
        "01234567-1-2"
    );
}

#[test]
fn event_json_with_non_v7_id_fails_to_parse() {
    let golden = include_str!("golden/process_exec.json");
    let v4 = golden.replace(
        "01a20d6d-5a7b-7000-8000-000000000001",
        "67e55044-10b1-426f-9247-bb680e5fe0c8",
    );
    assert_ne!(v4, golden);
    assert!(serde_json::from_str::<Event>(&v4).is_err());
    assert!(serde_json::from_str::<EventId>("\"67e55044-10b1-426f-9247-bb680e5fe0c8\"").is_err());
    assert!(serde_json::from_str::<EventId>("\"01a20d6d-5a7b-7000-8000-000000000001\"").is_ok());
}

#[test]
fn policy_match_effective_overrides_lineage() {
    let mut l = Lineage::new(vec![]);
    l.effective = Some(Effective::Audit);
    let process = Process {
        entity_id: me(),
        pid: 1,
        executable: "/x".into(),
        args: vec![],
        parent: None,
        exit_code: None,
    };
    let file = File {
        path: "/f".into(),
        inode: None,
        device: None,
        size: None,
        hash: None,
        directory: None,
        ..File::default()
    };
    let rule = Rule {
        id: "r".into(),
        name: "n".into(),
        ruleset: None,
        license: None,
        author: None,
    };
    let e = Event::policy_match(ts(), id(3), process, None, file, rule, Effective::Denied, l);
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["event"]["type"], serde_json::json!(["denied"]));
    assert_eq!(v["lineage"]["effective"], "denied");
}

#[test]
fn tag_from_bits_ignores_unknown_bits() {
    assert_eq!(Tag::from_bits(1 << 31), vec![]);
    assert_eq!(
        Tag::from_bits((1 << 31) | trueroot_common::tags::AGENT),
        vec![Tag::Agent]
    );
}

#[test]
fn tag_all_matches_common_all() {
    use trueroot_common::tags;
    assert_eq!(Tag::from_bits(tags::ALL).len(), Tag::ALL.len());
    assert_eq!(Tag::ALL.iter().fold(0, |a, t| a | t.bit()), tags::ALL);
}

/// Phase 2 preparatory change: the W1/W3 kernel drop counters are additive
/// (rulings 2026-12-01, ruling 1). Zero is omitted, so an event from a
/// sensor that never counts them is byte-identical to one from before they
/// existed; an older event without them still parses.
#[test]
fn phase2_kernel_drops_are_additive() {
    let zero = serde_json::to_string(&KernelDrops::default()).unwrap();
    assert_eq!(
        zero,
        r#"{"exec":0,"exit":0,"policy_match":0,"scratch_miss":0,"tgid_map_full":0}"#
    );
    let old: KernelDrops = serde_json::from_str(&zero).unwrap();
    assert_eq!(old, KernelDrops::default());

    let set = KernelDrops {
        guard_scan_incomplete: 1,
        guard_argv_unreadable: 2,
        ancestor_walk_truncated: 3,
        dir_walk_truncated: 4,
        file_change: 5,
        record_only_limited: 6,
        exec_skipped: 7,
        fork_skipped: 8,
        exit_skipped: 9,
        ..KernelDrops::default()
    };
    let json = serde_json::to_string(&set).unwrap();
    assert_eq!(
        json,
        r#"{"exec":0,"exit":0,"policy_match":0,"scratch_miss":0,"tgid_map_full":0,"guard_scan_incomplete":1,"guard_argv_unreadable":2,"ancestor_walk_truncated":3,"dir_walk_truncated":4,"file_change":5,"record_only_limited":6,"exec_skipped":7,"fork_skipped":8,"exit_skipped":9}"#
    );
    assert_eq!(serde_json::from_str::<KernelDrops>(&json).unwrap(), set);
}

// ---------------------------------------------------------------------------
// W2: the `av_*` actions. Additive: new actions, new optional fields.

const SHA256: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn av_process() -> Process {
    Process {
        entity_id: me(),
        pid: 4242,
        executable: "/home/user/Downloads/example".into(),
        args: vec![],
        parent: Some(Parent {
            entity_id: parent_entity(),
            pid: 4200,
        }),
        exit_code: None,
    }
}

fn av_file() -> File {
    File {
        path: "/home/user/Downloads/example".into(),
        inode: Some("131077".into()),
        device: Some("259".into()),
        size: Some(8192),
        hash: Some(FileHash {
            sha256: SHA256.into(),
        }),
        ..File::default()
    }
}

fn av_rule() -> Rule {
    Rule {
        id: "example-set.example_rule".into(),
        name: "example_rule".into(),
        ruleset: Some("example-set".into()),
        license: Some("MIT".into()),
        author: Some("example author".into()),
    }
}

fn av_chain() -> Lineage {
    let mut l = Lineage::new(vec![Tag::Agent]);
    l.chain = vec![parent_entity(), me()];
    l
}

/// A lineage for an event with no process: no tags field at all.
fn av_no_process() -> Lineage {
    let mut l = Lineage::new(vec![]);
    l.tags = None;
    l
}

fn av_match_event() -> Event {
    let mut l = av_chain();
    l.scan = Some(Scan {
        rules_epoch: Some(7),
        trigger: Some("exec".into()),
        ..Scan::default()
    });
    Event::av(
        ts(),
        id(5),
        AvAction::Match,
        Some(av_process()),
        Some(user()),
        av_file(),
        Some(av_rule()),
        Effective::Audit,
        l,
    )
}

/// The summary form of `av_hit`: K-AV-5's 350 accesses.
fn av_hit_event() -> Event {
    let mut l = av_no_process();
    l.scan = Some(Scan {
        rules_epoch: Some(7),
        repeat_count: Some(349),
        first_event_id: Some(id(5)),
        ..Scan::default()
    });
    Event::av(
        ts(),
        id(6),
        AvAction::Hit,
        None,
        None,
        av_file(),
        Some(av_rule()),
        Effective::Denied,
        l,
    )
}

fn av_skip_event() -> Event {
    let mut l = av_no_process();
    l.scan = Some(Scan {
        rules_epoch: Some(7),
        trigger: Some("sweep".into()),
        skip_reason: Some("size".into()),
        ..Scan::default()
    });
    let file = File {
        size: Some(536_870_912),
        hash: None,
        ..av_file()
    };
    Event::av(
        ts(),
        id(7),
        AvAction::Skip,
        None,
        None,
        file,
        None,
        Effective::Audit,
        l,
    )
}

fn av_quarantine_event() -> Event {
    let mut l = av_no_process();
    l.scan = Some(Scan {
        rules_epoch: Some(7),
        quarantine_id: Some("q-0001".into()),
        killed_pids: vec![4242, 4243],
        holders_remaining: Some(0),
        ..Scan::default()
    });
    Event::av(
        ts(),
        id(8),
        AvAction::Quarantine,
        None,
        None,
        av_file(),
        Some(av_rule()),
        Effective::Denied,
        l,
    )
}

fn av_restore_event() -> Event {
    let mut l = av_no_process();
    l.scan = Some(Scan {
        quarantine_id: Some("q-0001".into()),
        ..Scan::default()
    });
    Event::av(
        ts(),
        id(9),
        AvAction::Restore,
        None,
        Some(user()),
        av_file(),
        None,
        Effective::Audit,
        l,
    )
}

fn av_events() -> [(&'static str, Event); 5] {
    [
        ("av_match", av_match_event()),
        ("av_hit", av_hit_event()),
        ("av_skip", av_skip_event()),
        ("av_quarantine", av_quarantine_event()),
        ("av_restore", av_restore_event()),
    ]
    .map(|(name, e)| (name, stamped(e)))
}

/// Each `av_*` action has a golden: the constructor writes it byte for byte
/// and it reads back to the same event.
#[test]
fn av_goldens_roundtrip() {
    for (name, e) in av_events() {
        let path = format!("{}/tests/golden/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let golden = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(pretty(&e), golden, "{name}");
        let back: Event = serde_json::from_str(&golden).unwrap();
        assert_eq!(back, e, "{name}");
        assert_eq!(e.event.action, name);
        // A skip found nothing: it is a coverage fact, not an alert (#37).
        let kind = if name == "av_skip" { "event" } else { "alert" };
        assert_eq!(e.event.kind, kind, "{name}");
        assert_eq!(e.event.category, ["malware"], "{name}");
    }

    let v = serde_json::to_value(av_match_event()).unwrap();
    for p in [
        "/rule/id",
        "/rule/name",
        "/rule/ruleset",
        "/rule/license",
        "/rule/author",
        "/file/path",
        "/file/inode",
        "/file/device",
        "/file/size",
        "/file/hash/sha256",
        "/lineage/scan/rules_epoch",
        "/lineage/scan/trigger",
        "/lineage/chain/0",
    ] {
        assert!(v.pointer(p).is_some(), "av_match {p}");
    }
    assert_eq!(v["event"]["type"], serde_json::json!(["info"]));
    assert_eq!(v["event"]["outcome"], "success");
    assert_eq!(v["lineage"]["effective"], "audit");

    let v = serde_json::to_value(av_hit_event()).unwrap();
    assert_eq!(v["lineage"]["scan"]["repeat_count"], 349);
    assert_eq!(v["lineage"]["scan"]["first_event_id"], id(5).to_string());
    assert_eq!(v["event"]["type"], serde_json::json!(["denied"]));
    assert_eq!(v["event"]["outcome"], "failure");
    assert_eq!(v["lineage"]["effective"], "denied");

    let v = serde_json::to_value(av_skip_event()).unwrap();
    assert_eq!(v["lineage"]["scan"]["skip_reason"], "size");
    assert!(v.get("rule").is_none() && v.get("process").is_none());

    let v = serde_json::to_value(av_quarantine_event()).unwrap();
    assert_eq!(v["lineage"]["scan"]["quarantine_id"], "q-0001");
    assert_eq!(
        v["lineage"]["scan"]["killed_pids"],
        serde_json::json!([4242, 4243])
    );
    assert_eq!(v["lineage"]["scan"]["holders_remaining"], 0);
}

fn keys(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                out.push(k.clone());
                keys(v, out);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|v| keys(v, out)),
        _ => {}
    }
}

/// The new fields are omitted when empty, so no event that existed before
/// W2 changes.
#[test]
fn av_fields_absent_from_existing_events() {
    for e in [exec_event(), exit_event(), policy_event(), coverage_event()] {
        let mut all = Vec::new();
        keys(&serde_json::to_value(&e).unwrap(), &mut all);
        for k in ["scan", "author", "size", "hash"] {
            assert!(!all.iter().any(|x| x == k), "{}: {k}", e.event.action);
        }
    }
    // An empty scan block writes nothing but its braces' worth of keys.
    assert_eq!(serde_json::to_string(&Scan::default()).unwrap(), "{}");
}

/// The store keeps alerts ahead of telemetry by action; an `av_*` event must
/// never be taken for `exec` or `exit`.
#[test]
fn av_events_are_alerts_not_telemetry() {
    for a in [
        AvAction::Match,
        AvAction::Hit,
        AvAction::Skip,
        AvAction::Quarantine,
        AvAction::Restore,
    ] {
        assert!(a.as_str().starts_with("av_"), "{}", a.as_str());
        assert!(!["exec", "exit"].contains(&a.as_str()));
    }
    for (name, e) in av_events() {
        assert_ne!(e.event.action, "exec", "{name}");
        assert_ne!(e.event.action, "exit", "{name}");
        // A skip is not an alert (#37), but it is still not telemetry: its
        // action keeps it off the rate-limited path.
        let kind = if name == "av_skip" { "event" } else { "alert" };
        assert_eq!(e.event.kind, kind, "{name}");
    }
}

// W4 (network). Additive: the goldens above are untouched.

mod net {
    use trueroot_events::{
        Destination, EgressMatch, NetConnect, NetDrops, NetFlow, Network, NetworkCoverage,
    };

    use super::*;

    fn dest() -> Destination {
        Destination {
            ip: "93.184.216.34".into(),
            port: 443,
            domain: Some("files.pythonhosted.org".into()),
        }
    }

    fn network() -> Network {
        Network {
            transport: "tcp".into(),
            ty: "ipv4".into(),
            direction: "egress".into(),
        }
    }

    fn lineage() -> Lineage {
        let mut l = Lineage::new(vec![Tag::PkgInstall]);
        l.chain = vec![parent_entity(), me()];
        l
    }

    fn net_flow_event() -> Event {
        Event::net_flow(
            ts(),
            id(7),
            w1_process(),
            Some(user()),
            lineage(),
            NetFlow {
                dest: dest(),
                network: network(),
                count: 17,
                start: "2026-12-01T10:00:00.000Z".parse().unwrap(),
                end: "2026-12-01T10:00:59.000Z".parse().unwrap(),
                connect_only: false,
            },
        )
    }

    /// #42: a `udp` row of connects only (glibc's `getaddrinfo` probe to a
    /// service's TCP port). The caller's `egress` is overridden.
    fn net_flow_connect_only_event() -> Event {
        Event::net_flow(
            ts(),
            id(7),
            w1_process(),
            Some(user()),
            lineage(),
            NetFlow {
                dest: Destination {
                    ip: "192.0.2.10".into(),
                    port: 80,
                    domain: Some("deb.example.org".into()),
                },
                network: Network {
                    transport: "udp".into(),
                    ..network()
                },
                count: 2,
                start: "2026-12-01T10:00:00.000Z".parse().unwrap(),
                end: "2026-12-01T10:00:00.001Z".parse().unwrap(),
                connect_only: true,
            },
        )
    }

    fn connect_event() -> Event {
        Event::connect(
            ts(),
            id(8),
            w1_process(),
            Some(user()),
            lineage(),
            NetConnect {
                dest: dest(),
                network: network(),
            },
        )
    }

    fn egress_match_event() -> Event {
        Event::egress_match(
            ts(),
            id(9),
            w1_process(),
            Some(user()),
            lineage(),
            EgressMatch {
                dest: dest(),
                network: network(),
                rule_id: "pkg-install-egress".into(),
                mode: Mode::Audit,
                effective: Effective::Audit,
                policy_generation: 3,
                reason: "never_learned".into(),
            },
        )
    }

    fn coverage_network_event() -> Event {
        Event::coverage(
            ts(),
            id(4),
            Coverage {
                status: CoverageStatus::Degraded,
                tier: "T2".into(),
                network: Some(NetworkCoverage {
                    state: "partial".into(),
                    dns_learning: "off".into(),
                    egress: "audit-only-no-dns".into(),
                    resolver_grade: None,
                    drops: NetDrops {
                        dns_full: 2,
                        ..NetDrops::default()
                    },
                }),
                ..Coverage::default()
            },
        )
    }

    golden_byte_exact!(net_flow_golden, "net_flow.json", net_flow_event());
    golden_byte_exact!(
        net_flow_connect_only_golden,
        "net_flow_connect_only.json",
        net_flow_connect_only_event()
    );

    /// #42: only a connect-only row changes; the flag is omitted when
    /// false, so `net_flow.json` is byte-for-byte what it was.
    #[test]
    fn connect_only_row_is_not_egress() {
        let e = net_flow_connect_only_event();
        assert_eq!(e.network.as_ref().unwrap().direction, "unknown");
        assert!(e.lineage.as_ref().unwrap().net.unwrap().connect_only);
        assert_eq!(e.event.action, "net_flow");
        let plain = net_flow_event();
        assert_eq!(plain.network.as_ref().unwrap().direction, "egress");
        assert!(!plain.lineage.as_ref().unwrap().net.unwrap().connect_only);
        assert!(!include_str!("golden/net_flow.json").contains("connect_only"));
    }
    golden_byte_exact!(connect_golden, "connect.json", connect_event());
    golden_byte_exact!(
        egress_match_golden,
        "egress_match.json",
        egress_match_event()
    );
    golden_byte_exact!(
        coverage_network_golden,
        "coverage_network.json",
        coverage_network_event()
    );

    #[test]
    fn net_goldens_roundtrip() {
        for golden in [
            include_str!("golden/net_flow.json"),
            include_str!("golden/net_flow_connect_only.json"),
            include_str!("golden/connect.json"),
            include_str!("golden/egress_match.json"),
            include_str!("golden/coverage_network.json"),
        ] {
            let e: Event = serde_json::from_str(golden).unwrap();
            assert_eq!(pretty(&e), golden);
        }
    }

    #[test]
    fn existing_goldens_do_not_mention_network() {
        for (i, (name, golden)) in GOLDENS.into_iter().enumerate() {
            // W5's isolate_host/release_host goldens carry the ECS value
            // `event.category: ["network"]`, not the W4 block: match those
            // on the key only. The pre-W5 goldens keep the bare-string check.
            let keys = if i < PRE_W5_GOLDENS {
                ["\"destination\"", "\"network\"", "\"net\""]
            } else {
                ["\"destination\":", "\"network\":", "\"net\":"]
            };
            for key in keys {
                assert!(!golden.contains(key), "{name} has {key}");
            }
            let e: Event = serde_json::from_str(golden).unwrap();
            assert_eq!(e.destination, None, "{name}");
            assert_eq!(e.network, None, "{name}");
        }
    }

    #[test]
    fn effective_from_raw_3_is_dns_unavailable() {
        assert_eq!(Effective::from_raw(3), Some(Effective::DnsUnavailable));
        assert_eq!(
            serde_json::to_string(&Effective::DnsUnavailable).unwrap(),
            "\"dns_unavailable\""
        );
    }

    #[test]
    fn net_event_kinds_and_actions() {
        for (e, kind, action) in [
            (net_flow_event(), "event", "net_flow"),
            (connect_event(), "event", "connect"),
            (egress_match_event(), "alert", "egress_match"),
        ] {
            assert_eq!(e.event.kind, kind);
            assert_eq!(e.event.action, action);
            assert_eq!(e.event.category, ["network"]);
        }
    }

    #[test]
    fn zero_net_drops_are_omitted() {
        let c = NetworkCoverage {
            state: "active".into(),
            dns_learning: "kernel".into(),
            egress: "off".into(),
            resolver_grade: None,
            drops: NetDrops::default(),
        };
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"state":"active","dns_learning":"kernel","egress":"off"}"#
        );
    }
}

/// Web-runtime slice 4: `lineage.web_session` is additive. It is printed
/// beside `agent_session` when set, absent when not, and an event written
/// before it existed still reads (no `SCHEMA_VERSION` bump).
#[test]
fn web_session_is_additive() {
    let mut e = exec_event();
    let before = serde_json::to_value(&e).unwrap();
    assert!(before["lineage"].get("web_session").is_none());
    let back: Event = serde_json::from_value(before).unwrap();
    assert_eq!(back.lineage.as_ref().unwrap().web_session, None);
    e.lineage.as_mut().unwrap().web_session = Some(EntityId::new("session", 2, 3));
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(v["lineage"]["web_session"], "session-2-3");
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// W5 Task 6: `coverage.response` is additive.
#[test]
fn coverage_response_is_additive() {
    let golden = include_str!("golden/coverage.json");
    let old: Event = serde_json::from_str(golden).unwrap();
    assert_eq!(
        old.lineage
            .as_ref()
            .unwrap()
            .coverage
            .as_ref()
            .unwrap()
            .response,
        None
    );
    assert!(!golden.contains("response"));

    let mut e = coverage_event();
    let c = e.lineage.as_mut().unwrap().coverage.as_mut().unwrap();
    c.response = Some(trueroot_events::ResponseCoverage {
        doomed: 1,
        kill_pending: 1,
        isolation: Some(trueroot_events::IsolationCoverage {
            mode: "audit".into(),
            lease_remaining_s: 60,
            state: "active".into(),
            gaps: vec!["forwarded".into()],
        }),
        ..Default::default()
    });
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(
        v["lineage"]["coverage"]["response"],
        serde_json::json!({
            "doomed": 1, "held": 0, "kill_pending": 1, "thawed": 0, "not_frozen": 0,
            "isolation": {"mode": "audit", "lease_remaining_s": 60, "state": "active", "gaps": ["forwarded"]}
        })
    );
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, e);
}

/// Web-runtime slice 4: a `WEB_UNITS` match prints as `"unit"`.
#[test]
fn unit_match_kind_is_snake_case() {
    assert_eq!(serde_json::to_value(MatchKind::Unit).unwrap(), "unit");
    let back: MatchKind = serde_json::from_value("unit".into()).unwrap();
    assert_eq!(back, MatchKind::Unit);
}

/// The web-spawn rule's origin prints as `"web_spawn"`; additive, so no
/// golden changes and no `SCHEMA_VERSION` bump.
#[test]
fn web_spawn_match_kind_is_snake_case() {
    assert_eq!(
        serde_json::to_value(MatchKind::WebSpawn).unwrap(),
        "web_spawn"
    );
    let back: MatchKind = serde_json::from_value("web_spawn".into()).unwrap();
    assert_eq!(back, MatchKind::WebSpawn);
}

/// Phase 3 slice H: the handoff origin prints as `"handoff"`; additive.
#[test]
fn handoff_match_kind_is_snake_case() {
    assert_eq!(serde_json::to_value(MatchKind::Handoff).unwrap(), "handoff");
    let back: MatchKind = serde_json::from_value("handoff".into()).unwrap();
    assert_eq!(back, MatchKind::Handoff);
}

/// W2 Task 16: `av_purge`, the retention form. A purge reports the
/// sidecar's file and first rule as `info`/`success`, never an error.
fn av_purge_event() -> Event {
    let mut l = av_no_process();
    l.scan = Some(Scan {
        quarantine_id: Some("q-0001".into()),
        trigger: Some("retention".into()),
        ..Scan::default()
    });
    Event::av(
        ts(),
        id(9),
        AvAction::Purge,
        None,
        None,
        av_file(),
        Some(av_rule()),
        Effective::Audit,
        l,
    )
}

#[test]
fn av_purge_golden_roundtrips() {
    let path = format!("{}/tests/golden/av_purge.json", env!("CARGO_MANIFEST_DIR"));
    let golden = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let e = stamped(av_purge_event());
    assert_eq!(pretty(&e), golden);
    let back: Event = serde_json::from_str(&golden).unwrap();
    assert_eq!(back, e);
}

#[test]
fn av_purge_has_no_quarantine_error() {
    let v = serde_json::to_value(av_purge_event()).unwrap();
    assert_eq!(v["event"]["action"], "av_purge");
    assert_eq!(v["event"]["type"], serde_json::json!(["info"]));
    assert_eq!(v["event"]["outcome"], "success");
    assert_eq!(v["lineage"]["scan"]["trigger"], "retention");
    assert!(
        v["lineage"]["scan"].get("quarantine_error").is_none(),
        "{v}"
    );
}
