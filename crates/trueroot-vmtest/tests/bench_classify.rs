//! Every `status.json` leaf is loss, health or ignore (W7 Task 4).

use serde_json::{Value, json};
use trueroot::fim::{FimStatus, LossReason};
use trueroot::status::{
    CatalogueStatus, DecodeDrops, Drops, EcsStatus, OutboxStatus, PipelineStatus, PolicyStatus,
    QuarantineStatus, SandboxStatus, ScannerStatus, SigmaStatus, Status, StoreStatus, Unscanned,
};
use trueroot::status::{IsoStatus, LastAction, MarkStatus, ResponseStatus};
use trueroot::status::{NetKernel, NetStatus, NetUser};
use trueroot_vmtest::bench::classify::{Class, class_of, delta, leaves};

/// `Status::default()` with the optional ECS, forward, Sigma and scanner
/// parts populated, so their leaves are visible to the walk.
fn full_status() -> Value {
    let mut v = serde_json::to_value(Status::default()).unwrap();
    v["kernel_check"] = json!({"verdict": "fixed", "detail": ""});
    v["pipeline"]["ecs"] = serde_json::to_value(EcsStatus::default()).unwrap();
    v["launch_guard"] = serde_json::to_value(trueroot::status::GuardStatus {
        state: "audit".into(),
        argv_source: "exec".into(),
        reason: Some("r".into()),
        selftest: Some("passed".into()),
    })
    .unwrap();
    v["enforcement"] = serde_json::to_value(trueroot::status::EnforcementStatus {
        configured: true,
        armed: false,
        reason: Some("r".into()),
    })
    .unwrap();
    v["boot_assess"] = serde_json::to_value(trueroot::boot_assess::BootState::default()).unwrap();
    v["self_protection"] = serde_json::to_value(trueroot::status::SelfProtStatus {
        state: "off".into(),
        hooks: vec![],
        reason: Some("r".into()),
    })
    .unwrap();
    v["pipeline"]["forward"] = serde_json::to_value(EcsStatus::default()).unwrap();
    v["pipeline"]["sigma"] = serde_json::to_value(SigmaStatus::default()).unwrap();
    v["scanner"] = serde_json::to_value(ScannerStatus::default()).unwrap();
    // File integrity is off by default: populate it, with every loss
    // reason, a head and an answered request.
    let fim = FimStatus {
        lost: LossReason::ALL
            .iter()
            .map(|r| (r.as_str().to_owned(), 0))
            .collect(),
        ..FimStatus::default()
    };
    v["fim"] = serde_json::to_value(fim).unwrap();
    v["net"] = serde_json::to_value(NetStatus::default()).unwrap();
    v["response"]["marks"] = serde_json::to_value(vec![MarkStatus::default()]).unwrap();
    v["response"]["isolation"] = serde_json::to_value(IsoStatus::default()).unwrap();
    v["response"]["last"] = serde_json::to_value(LastAction {
        id: "i".into(),
        action: "kill_lineage".into(),
        phase: "requested".into(),
        outcome: Some("pending".into()),
        at: jiff::Timestamp::UNIX_EPOCH,
    })
    .unwrap();
    v
}

/// A healthy daemon's status: T2, pipeline up, ECS, forward feed and store
/// open, detection running, scanner running.
fn healthy() -> Value {
    let mut v = full_status();
    v["response"] = serde_json::to_value(ResponseStatus::default()).unwrap();
    v["pid"] = json!(100);
    v["tier"] = json!("T2");
    v["pipeline"]["started"] = json!(true);
    v["pipeline"]["alive"] = json!(true);
    v["pipeline"]["ecs"]["open"] = json!(true);
    v["pipeline"]["forward"]["open"] = json!(true);
    v["pipeline"]["sigma"]["alive"] = json!(true);
    v["store"]["open"] = json!(true);
    v["scanner"]["state"] = json!("running");
    v["fim"]["baseline_ok"] = json!(true);
    v
}

#[test]
fn every_status_leaf_is_classified() {
    let paths = leaves(&full_status());
    assert!(paths.len() > 30, "the walk found too little: {paths:?}");
    for path in paths {
        assert!(
            class_of(&path).is_some(),
            "status.json leaf `{path}` is unclassified: add one line to \
             `bench::classify::TABLE`; if the field is an `Option` of a struct, \
             populate it in this test first"
        );
    }
}

#[test]
fn omitted_fields_are_in_the_table() {
    let paths = leaves(&full_status());
    for path in ["tamper", "last_tamper"] {
        assert!(!paths.iter().any(|p| p == path), "{path} is serialised");
        assert_eq!(class_of(path), Some(Class::Health), "{path}");
    }
    assert!(!paths.iter().any(|p| p == "after_crash"));
    assert_eq!(class_of("after_crash"), Some(Class::Ignore));
    // `fim` itself is omitted while file integrity is disabled.
    let off = leaves(&serde_json::to_value(Status::default()).unwrap());
    assert!(!off.iter().any(|p| p.starts_with("fim")), "{off:?}");
}

#[test]
fn status_structs_are_destructured_exhaustively() {
    // No `..` anywhere: a field added to one of these structs stops this
    // test compiling, which is the signal to classify it in `TABLE`.
    let Status {
        pid: _,
        tier: _,
        reasons: _,
        kernel_check: _,
        heartbeat_ns: _,
        hooks_attached: _,
        hooks_failed: _,
        hook_reasons: _,
        drops: _,
        catalogue: _,
        policy: _,
        pipeline: _,
        store: _,
        tamper: _,
        last_tamper: _,
        launch_guard: _,
        self_protection: _,
        enforcement: _,
        boot_assess: _,
        scanner: _,
        fim: _,
        net: _,
        response: _,
        canary: _,
        cross_hook: _,
        integrity: _,
        stuck: _,
        after_crash: _,
    } = Status::default();
    let ResponseStatus {
        enabled: _,
        closure: _,
        freeze: _,
        inheritance: _,
        marks: _,
        kill_pending: _,
        thawed: _,
        not_frozen: _,
        refused: _,
        fork_skipped: _,
        isolation: _,
        last: _,
    } = ResponseStatus::default();
    let MarkStatus {
        session: _,
        mode: _,
        until_boot_ns: _,
        denied_forks: _,
        denied_execs: _,
        self_kills: _,
    } = MarkStatus::default();
    let IsoStatus {
        mode: _,
        until_boot_ns: _,
        blocked_in: _,
        blocked_out: _,
        would_block_in: _,
        would_block_out: _,
        passed_rule: _,
        passed_expired: _,
        unparsable: _,
        raw_denied: _,
        gaps: _,
        state: _,
    } = IsoStatus::default();
    let LastAction {
        id: _,
        action: _,
        phase: _,
        outcome: _,
        at: _,
    } = LastAction {
        id: String::new(),
        action: String::new(),
        phase: String::new(),
        outcome: None,
        at: jiff::Timestamp::UNIX_EPOCH,
    };
    let ScannerStatus {
        state: _,
        mode: _,
        strict: _,
        strict_suspended: _,
        workers: _,
        rules_epoch: _,
        rules: _,
        rules_missing: _,
        rules_damaged: _,
        sandbox: _,
        backlog: _,
        scanned: _,
        matches: _,
        skipped_by_size: _,
        deny_entries: _,
        quarantine: _,
        outbox: _,
        unscanned: _,
    } = ScannerStatus::default();
    let OutboxStatus {
        pending: _,
        refused: _,
    } = OutboxStatus::default();
    let SandboxStatus {
        landlock_abi: _,
        seccomp: _,
        uid: _,
    } = SandboxStatus::default();
    let QuarantineStatus {
        items: _,
        bytes: _,
        failed: _,
        unsettled: _,
    } = QuarantineStatus::default();
    let Unscanned {
        size: _,
        fs: _,
        vanished: _,
        unresolved: _,
        timeout: _,
        worker_crash: _,
        io_error: _,
        queue_overflow: _,
        down: _,
        kernel_record_drops: _,
    } = Unscanned::default();
    let FimStatus {
        state: _,
        capture: _,
        close_observer: _,
        mode: _,
        watched_files: _,
        watched_dirs: _,
        dirty_roots: _,
        lost: _,
        hash_backlog: _,
        oldest_settle_ms: _,
        expired_opens: _,
        hasher_bytes_per_s: _,
        hasher_idle: _,
        skipped_by_size: _,
        unreadable: _,
        too_deep: _,
        entries_discarded: _,
        noop: _,
        repeats: _,
        weak_accepts: _,
        findings_open: _,
        events: _,
        scans: _,
        watch_overflow: _,
        watch_error: _,
        truth_errors: _,
        truth_sources: _,
        state_write_errors: _,
        unwritten: _,
        held: _,
        baseline_ok: _,
        baseline_head: _,
        broken_finding: _,
        last_reconcile: _,
        last_request: _,
    } = FimStatus::default();
    let NetStatus {
        state: _,
        dns_learning: _,
        egress: _,
        resolver_grade: _,
        resolvers: _,
        unanswered: _,
        kernel: _,
        user: _,
    } = NetStatus::default();
    let NetKernel {
        ring_full: _,
        flow_full: _,
        dns_full: _,
        dns_budget: _,
        dns_truncated: _,
        dns_malformed: _,
        dns_busy: _,
        dns_untrusted_source: _,
        dns_no_query: _,
        dns_sock_full: _,
        dns_learned: _,
        egress_would_deny: _,
        egress_no_dns: _,
        conn_seen: _,
        send_seen: _,
        dns_seen: _,
        udp_connect_unspec: _,
        udp_send_unspec: _,
        would_deny_lost: _,
    } = NetKernel::default();
    let NetUser {
        unattributed: _,
        name_table_evicted: _,
        flow_rows_emitted: _,
        net_decode_ns: _,
    } = NetUser::default();
    let Drops {
        exec: _,
        exit: _,
        policy_match: _,
        scratch_miss: _,
        tgid_map_full: _,
        fork: _,
        argv_truncated: _,
        guard_scan_incomplete: _,
        guard_argv_unreadable: _,
        ancestor_walk_truncated: _,
        dir_walk_truncated: _,
        file_change: _,
        record_only_limited: _,
        seq_gap: _,
        exec_skipped: _,
        fork_skipped: _,
        exit_skipped: _,
    } = Drops::default();
    let CatalogueStatus {
        entries: _,
        unmatchable: _,
        unanswered: _,
    } = CatalogueStatus::default();
    let PolicyStatus {
        generation: _,
        last_error: _,
        rejected: _,
        untagged_entries: _,
        unanswered: _,
        objects: _,
        class_hooks: _,
        watched: _,
        launch_mode: _,
        collision: _,
    } = PolicyStatus::default();
    let DecodeDrops {
        truncated: _,
        unknown_kind: _,
        version: _,
        zero_start: _,
    } = DecodeDrops::default();
    let EcsStatus {
        open: _,
        error: _,
        last_write_full: _,
        bytes: _,
        chunks_deleted: _,
        dropped_rate: _,
        dropped_full: _,
        dropped_closed: _,
        dropped_queue: _,
        dropped_coverage: _,
        stalled: _,
        write_errors: _,
        redacted: _,
    } = EcsStatus::default();
    let PipelineStatus {
        started: _,
        alive: _,
        error: _,
        decode_drops: _,
        sink_failures: _,
        clock_fallbacks: _,
        live_evicted: _,
        parents_unchecked: _,
        queue_drops: _,
        queue_dropped_alerts: _,
        ecs: _,
        forward: _,
        sigma: _,
    } = PipelineStatus::default();
    let SigmaStatus {
        rules_loaded: _,
        rules_skipped: _,
        rules_unsupported: _,
        rules_failed: _,
        load_error: _,
        evaluated: _,
        matches: _,
        dropped_input: _,
        eval_panics: _,
        parent_miss: _,
        cmdline_maybe_truncated: _,
        web_bursts: _,
        web_burst_unattributed: _,
        web_burst_sessions_evicted: _,
        alive: _,
    } = SigmaStatus::default();
    let StoreStatus {
        open: _,
        error: _,
        set_aside: _,
        corrupt_deleted: _,
        gap: _,
        degraded: _,
        dropped_telemetry: _,
        dropped_alerts: _,
        dropped_coverage: _,
        evicted_alerts: _,
        days_deleted: _,
        delete_errors: _,
    } = StoreStatus::default();
}

/// A guard on the table's content, not only its coverage: a counter whose
/// name says it counts lost work must not sit under `Ignore` or `Health`.
#[test]
fn counters_named_like_losses_are_losses() {
    let v = full_status();
    for path in leaves(&v) {
        let named_like_a_loss = ["drop", "failures", "write_errors", "truncated"]
            .iter()
            .any(|w| path.contains(w));
        if named_like_a_loss {
            assert_eq!(class_of(&path), Some(Class::Loss), "{path}");
        }
    }
    for path in ["store.degraded", "pipeline.ecs.last_write_full"] {
        assert_eq!(
            class_of(path),
            Some(Class::LossFlag { bad: true }),
            "{path}"
        );
    }
    for path in ["store.open", "pipeline.ecs.open", "fim.baseline_ok"] {
        assert_eq!(
            class_of(path),
            Some(Class::LossFlag { bad: false }),
            "{path}"
        );
    }
}

#[test]
fn absent_counters_count_as_zero() {
    let mut before = healthy();
    before["drops"].as_object_mut().unwrap().remove("fork");
    let mut after = before.clone();
    let d = delta(&before, &after, "T2");
    assert!(d.losses.is_empty(), "{:?}", d.losses);
    after["drops"]["fork"] = json!(3);
    let d = delta(&before, &after, "T2");
    assert_eq!(d.losses.get("drops.fork"), Some(&3));
    assert_eq!(d.losses.len(), 1);
}

#[test]
fn lossy_from_counter_or_flag() {
    let mut before = healthy();
    before["drops"]["exec"] = json!(5);
    before["drops"]["exit"] = json!(7);
    assert!(!delta(&before, &before, "T2").lossy());

    let mut after = before.clone();
    after["drops"]["exec"] = json!(9);
    let d = delta(&before, &after, "T2");
    assert!(d.lossy());
    assert_eq!(d.losses.get("drops.exec"), Some(&4));
    assert!(!d.losses.contains_key("drops.exit"), "unchanged counter");
    assert!(!d.is_invalid(), "{:?}", d.invalid);

    let mut after = before.clone();
    after["store"]["degraded"] = json!(true);
    let d = delta(&before, &after, "T2");
    assert!(d.lossy());
    assert_eq!(d.flags, ["store.degraded"]);

    let mut after = before.clone();
    after["pipeline"]["ecs"]["open"] = json!(false);
    let d = delta(&before, &after, "T2");
    assert!(d.lossy());
    assert_eq!(d.flags, ["pipeline.ecs.open"]);

    // Every loss counter in the table is seen by `delta`, not only `drops`.
    for path in [
        "pipeline.queue_drops",
        "pipeline.sink_failures",
        "pipeline.decode_drops.zero_start",
        "pipeline.ecs.dropped_rate",
        "store.dropped_alerts",
        "store.dropped_coverage",
        "store.evicted_alerts",
    ] {
        let mut after = before.clone();
        let (parent, leaf) = path.rsplit_once('.').unwrap();
        let pointer = format!("/{}", parent.replace('.', "/"));
        after.pointer_mut(&pointer).unwrap()[leaf] = json!(2);
        let d = delta(&before, &after, "T2");
        assert_eq!(d.losses.get(path), Some(&2), "{path}");
    }
}

#[test]
fn invalid_from_pid_tier_pipeline_tamper() {
    let before = healthy();
    assert!(!delta(&before, &before, "T2").is_invalid());

    let mut after = before.clone();
    after["pid"] = json!(101);
    assert_eq!(delta(&before, &after, "T2").invalid, ["pid_changed"]);

    let mut t1 = before.clone();
    t1["tier"] = json!("T1");
    assert_eq!(delta(&t1, &t1, "T2").invalid, ["tier:T1"]);
    assert_eq!(delta(&before, &t1, "T2").invalid, ["tier:T1"]);
    assert!(!delta(&t1, &t1, "T1").is_invalid());

    let mut after = before.clone();
    after["pipeline"]["alive"] = json!(false);
    assert_eq!(delta(&before, &after, "T2").invalid, ["pipeline_dead"]);

    let mut after = before.clone();
    after["pipeline"]["started"] = json!(false);
    after["pipeline"]["alive"] = json!(false);
    let d = delta(&before, &after, "T2");
    assert!(d.invalid.contains(&"pipeline_not_started".to_owned()));

    let mut after = before.clone();
    after["tamper"] = json!([{"kind": "link_unpinned"}]);
    assert_eq!(delta(&before, &after, "T2").invalid, ["tamper"]);

    // A tamper repaired between two heartbeats leaves only `last_tamper`.
    let mut after = before.clone();
    after["last_tamper"] = json!({"at": "t", "tamper": {"kind": "link_unpinned"}});
    assert_eq!(delta(&before, &after, "T2").invalid, ["tamper"]);
    assert!(!delta(&after, &after, "T2").is_invalid(), "an old tamper");
}

/// Work that hangs in either snapshot overlaps the run.
#[test]
fn stuck_work_is_invalid() {
    let idle = healthy();
    let mut hung = idle.clone();
    hung["stuck"] = json!([{"work": "status.json", "seconds": 12}]);
    for (before, after) in [(&idle, &hung), (&hung, &idle), (&hung, &hung)] {
        assert_eq!(delta(before, after, "T2").invalid, ["stuck"]);
    }
}

/// W6: a dead detection thread makes a run invalid; detection that is off
/// (`pipeline.sigma` absent) does not.
#[test]
fn sigma_dead_is_invalid_absent_is_not() {
    let before = healthy();
    let mut after = before.clone();
    after["pipeline"]["sigma"]["alive"] = json!(false);
    assert_eq!(delta(&before, &after, "T2").invalid, ["sigma_dead"]);
    let mut off = healthy();
    off["pipeline"]
        .as_object_mut()
        .unwrap()
        .remove("sigma")
        .unwrap();
    assert!(!delta(&off, &off, "T2").is_invalid());
}

#[test]
fn ecs_null_is_not_a_loss() {
    let mut v = healthy();
    v["pipeline"]["ecs"] = Value::Null;
    let d = delta(&v, &v, "T2");
    assert!(!d.lossy(), "{d:?}");
    assert!(!d.is_invalid(), "{d:?}");
}

/// W2: files that should have had a verdict and got none are losses; files
/// skipped by design (size, filesystem, gone) are not.
#[test]
fn scanner_counters_are_loss_or_ignore() {
    for leaf in [
        "timeout",
        "worker_crash",
        "io_error",
        "queue_overflow",
        "down",
        "kernel_record_drops",
        "unresolved",
    ] {
        let path = format!("scanner.unscanned.{leaf}");
        assert_eq!(class_of(&path), Some(Class::Loss), "{path}");
    }
    for leaf in ["failed", "unsettled"] {
        let path = format!("scanner.quarantine.{leaf}");
        assert_eq!(class_of(&path), Some(Class::Loss), "{path}");
    }
    assert_eq!(class_of("scanner.state"), Some(Class::Health));
    for path in [
        "scanner.unscanned.size",
        "scanner.unscanned.fs",
        "scanner.unscanned.vanished",
        "scanner.backlog",
        "scanner.skipped_by_size",
        "scanner.sandbox.landlock_abi",
        "scanner.quarantine.items",
    ] {
        assert_eq!(class_of(path), Some(Class::Ignore), "{path}");
    }

    let before = healthy();
    assert!(!delta(&before, &before, "T2").is_invalid());
    let mut after = before.clone();
    after["scanner"]["unscanned"]["worker_crash"] = json!(2);
    after["scanner"]["unscanned"]["size"] = json!(5);
    let d = delta(&before, &after, "T2");
    assert_eq!(d.losses.get("scanner.unscanned.worker_crash"), Some(&2));
    assert_eq!(d.losses.len(), 1, "{:?}", d.losses);
    after["scanner"]["state"] = json!("down");
    assert_eq!(delta(&before, &after, "T2").invalid, ["scanner:down"]);

    // No scanner section (av off): nothing to check.
    let mut off = healthy();
    off.as_object_mut().unwrap().remove("scanner");
    let d = delta(&off, &off, "T2");
    assert!(!d.is_invalid() && !d.lossy(), "{d:?}");
}

/// W3: a change the file-integrity worker did not see as it happened is a
/// loss, whatever the reason; so is a broken baseline.
#[test]
fn fim_losses_are_seen_by_delta() {
    let before = healthy();
    let mut after = healthy();
    for r in LossReason::ALL {
        assert_eq!(
            class_of(&format!("fim.lost.{}", r.as_str())),
            Some(Class::Loss),
            "{r:?}"
        );
    }
    after["fim"]["lost"]["ring_drop"] = json!(2);
    after["fim"]["watch_overflow"] = json!(1);
    after["fim"]["state_write_errors"] = json!(3);
    after["fim"]["baseline_ok"] = json!(false);
    let d = delta(&before, &after, "T2");
    assert_eq!(d.losses.get("fim.lost.ring_drop"), Some(&2));
    assert_eq!(d.losses.get("fim.watch_overflow"), Some(&1));
    assert_eq!(d.losses.get("fim.state_write_errors"), Some(&3));
    assert!(d.flags.contains(&"fim.baseline_ok".to_owned()), "{d:?}");

    // Disabled: no `fim` at all is neither loss nor invalid.
    let mut off = healthy();
    off.as_object_mut().unwrap().remove("fim");
    let d = delta(&off, &off, "T2");
    assert!(!d.lossy() && !d.is_invalid(), "{d:?}");
}

/// W5 Task 6: a benchmark run that overlaps a live mark or an isolation
/// measures a host under response, not the sensor.
#[test]
fn a_run_during_a_response_action_is_invalid() {
    let before = healthy();
    assert!(!delta(&before, &before, "T2").is_invalid());

    let mut after = before.clone();
    after["response"]["marks"] = json!([{"session": "e-1", "mode": "doom"}]);
    assert_eq!(delta(&before, &after, "T2").invalid, ["response_active"]);
    assert_eq!(delta(&after, &before, "T2").invalid, ["response_active"]);

    let mut after = before.clone();
    after["response"]["isolation"] = json!({"mode": "enforce", "state": "active"});
    assert_eq!(delta(&before, &after, "T2").invalid, ["isolation_active"]);

    // Counters and the last action alone do not invalidate a run.
    let mut after = before.clone();
    after["response"]["refused"] = json!(3);
    after["response"]["last"] =
        json!({"id": "i", "action": "freeze", "phase": "requested", "at": "t"});
    assert!(!delta(&before, &after, "T2").is_invalid());
    // An older status file has no `response`.
    let mut old = before.clone();
    old.as_object_mut().unwrap().remove("response");
    assert!(!delta(&old, &old, "T2").is_invalid());
}
