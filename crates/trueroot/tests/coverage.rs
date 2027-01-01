//! Coverage events: when they are emitted and what status they carry.

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use trueroot::clock::{Clock, FakeClock};
use trueroot::coverage::{CoverageTracker, PERMANENT_GAPS, Snapshot};
use trueroot_events::{
    Coverage, CoverageStatus, Event, HookFailure, KernelDrops, ObjectCoverage, ObjectState, Tamper,
    TamperRecord,
};

const INTERVAL: Duration = Duration::from_secs(60);

fn t0() -> Timestamp {
    "2026-11-24T12:00:00Z".parse().unwrap()
}

fn tracker() -> (CoverageTracker, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(t0()));
    (CoverageTracker::new(INTERVAL, clock.clone()), clock)
}

fn advance(clock: &FakeClock, secs: i64) {
    let now = clock.now_utc();
    clock.set(now + jiff::SignedDuration::from_secs(secs));
}

fn t2() -> Snapshot {
    Snapshot {
        tier: "T2".into(),
        hooks_attached: vec!["sched_process_exec".into(), "file_open".into()],
        ..Snapshot::default()
    }
}

fn cov(e: &Event) -> &Coverage {
    e.lineage.as_ref().unwrap().coverage.as_ref().unwrap()
}

#[test]
fn drop_increase_emits_immediately() {
    let (mut t, clock) = tracker();
    assert!(t.tick(t2()).is_some(), "the first tick reports");
    advance(&clock, 1);
    assert!(t.tick(t2()).is_none(), "nothing changed, interval not up");
    advance(&clock, 1);
    let mut s = t2();
    s.kernel_drops.exec = 5;
    let e = t.tick(s.clone()).expect("a new drop emits at once");
    assert_eq!(cov(&e).kernel_drops.exec, 5);
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    advance(&clock, 1);
    assert!(t.tick(s.clone()).is_none(), "same count again is quiet");
    advance(&clock, 1);
    s.userspace_drops.alerts = 1;
    assert!(t.tick(s).is_some(), "a userspace drop emits at once too");
}

/// A full store refuses events for as long as the load lasts, up to a
/// whole day. That state is reported at once, then every interval: a coverage
/// event a second would fill the space the store keeps for alerts.
#[test]
fn losses_of_a_full_store_wait_for_the_interval() {
    let (mut t, clock) = tracker();
    assert!(t.tick(t2()).is_some());
    let mut s = t2();
    (s.store_degraded, s.store_full) = (true, true);
    let mut events = Vec::new();
    for second in 1..=600 {
        advance(&clock, 1);
        s.userspace_drops.telemetry += 1;
        s.kernel_drops.exec += 1;
        s.scanner_degraded += 1;
        if let Some(e) = t.tick(s.clone()) {
            assert_eq!(cov(&e).status, CoverageStatus::Degraded);
            assert_eq!(cov(&e).userspace_drops, s.userspace_drops);
            events.push(second);
        }
    }
    assert_eq!(events, [1, 61, 121, 181, 241, 301, 361, 421, 481, 541]);

    // The first lost alert is news, the next ones are not.
    s.userspace_drops.alerts = 1;
    let e = t.tick(s.clone()).expect("the first lost alert is reported");
    assert_eq!(cov(&e).userspace_drops.alerts, 1);
    advance(&clock, 1);
    s.userspace_drops.alerts = 2;
    assert!(t.tick(s.clone()).is_none(), "the second waits");
    // So is any change of state.
    s.policy_generation += 1;
    assert!(t.tick(s.clone()).is_some());
    advance(&clock, 1);
    (s.store_degraded, s.store_full) = (false, false);
    assert!(t.tick(s.clone()).is_some(), "the end of it");
    advance(&clock, 1);
    s.userspace_drops.telemetry += 1;
    assert!(t.tick(s).is_some(), "a new drop emits at once again");
}

/// Each Phase 2 kernel drop counter (W1 guard and walk counters, W3
/// `file_change`) is in the tracker's new-drops comparison: an increase
/// emits at once and that event reads `degraded`.
#[test]
fn phase2_drop_counters_emit_and_degrade() {
    let bumps: [(&str, fn(&mut KernelDrops)); 7] = [
        ("guard_scan_incomplete", |k| k.guard_scan_incomplete += 1),
        ("guard_argv_unreadable", |k| k.guard_argv_unreadable += 1),
        ("ancestor_walk_truncated", |k| {
            k.ancestor_walk_truncated += 1;
        }),
        ("dir_walk_truncated", |k| k.dir_walk_truncated += 1),
        ("file_change", |k| k.file_change += 1),
        ("record_only_limited", |k| k.record_only_limited += 1),
        ("exec_skipped", |k| k.exec_skipped += 1),
    ];
    let (mut t, clock) = tracker();
    assert_eq!(cov(&t.tick(t2()).unwrap()).status, CoverageStatus::Partial);
    let mut s = t2();
    for (name, bump) in bumps {
        advance(&clock, 1);
        bump(&mut s.kernel_drops);
        let e = t
            .tick(s.clone())
            .unwrap_or_else(|| panic!("{name}: a new drop emits at once"));
        assert_eq!(cov(&e).status, CoverageStatus::Degraded, "{name}");
        assert_eq!(cov(&e).kernel_drops, s.kernel_drops, "{name}");
        advance(&clock, 1);
        assert!(t.tick(s.clone()).is_none(), "{name}: same count is quiet");
    }
}

/// Skipped runs of the fork and exit programs are an upper bound: most are
/// threads, which have no record to lose. They are in the next event, and
/// neither make one due nor degrade it.
#[test]
fn skipped_fork_and_exit_runs_are_reported_and_do_not_degrade() {
    let (mut t, clock) = tracker();
    let mut s = t2();
    assert!(t.tick(s.clone()).is_some());
    advance(&clock, 1);
    s.kernel_drops.fork_skipped = 5;
    s.kernel_drops.exit_skipped = 7;
    assert!(t.tick(s.clone()).is_none(), "nothing certain was lost");
    advance(&clock, 3600);
    let e = t.tick(s).expect("the interval's event");
    assert_eq!(cov(&e).status, CoverageStatus::Partial);
    let k = cov(&e).kernel_drops;
    assert_eq!((k.fork_skipped, k.exit_skipped), (5, 7));

    // Nor in the first event, whose counts are all new.
    let (mut t, _) = tracker();
    let mut s = t2();
    s.kernel_drops.fork_skipped = 5;
    let e = t.tick(s).expect("the first event");
    assert_eq!(cov(&e).status, CoverageStatus::Partial);
}

/// EDR item 4: a sequence gap (records reserved in the ring and never
/// delivered) is a new drop: it emits at once and reads `degraded`.
#[test]
fn seq_gap_rise_emits_and_degrades() {
    let (mut t, clock) = tracker();
    assert_eq!(cov(&t.tick(t2()).unwrap()).status, CoverageStatus::Partial);
    advance(&clock, 1);
    let mut s = t2();
    s.kernel_drops.seq_gap = 4;
    let e = t.tick(s.clone()).expect("a sequence gap emits at once");
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    assert_eq!(cov(&e).kernel_drops.seq_gap, 4);
    advance(&clock, 1);
    assert!(t.tick(s).is_none(), "the same count is quiet");
}

/// A connect that a rule would deny is an alert like any policy match. One
/// that neither ring had room for counts with them, not as lost network
/// telemetry.
#[test]
fn a_lost_egress_alert_is_a_lost_alert() {
    use trueroot::coverage::{Enforce, snapshot_from_status};
    use trueroot::status::{Drops, NetKernel, NetStatus, Status};
    let with = |would_deny_lost: u64| {
        let status = Status {
            tier: "T2".into(),
            drops: Drops {
                policy_match: 2,
                ..Drops::default()
            },
            net: Some(NetStatus {
                kernel: NetKernel {
                    would_deny_lost,
                    ..NetKernel::default()
                },
                ..NetStatus::default()
            }),
            ..Status::default()
        };
        snapshot_from_status(&status, (0, 0), vec![], Enforce::Off)
    };
    let s = with(3);
    assert_eq!(s.kernel_drops.policy_match, 5);
    assert_eq!(s.network.unwrap().drops.ring_full, 0);

    let (mut t, clock) = tracker();
    t.tick(with(3)).expect("the first tick reports");
    advance(&clock, 1);
    assert!(t.tick(with(3)).is_none(), "the same count is quiet");
    advance(&clock, 1);
    let e = t.tick(with(4)).expect("one more lost alert emits at once");
    assert_eq!(cov(&e).kernel_drops.policy_match, 6);
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
}

#[test]
fn emits_every_interval_and_on_changes() {
    let (mut t, clock) = tracker();
    assert!(t.tick(t2()).is_some());
    advance(&clock, 59);
    assert!(t.tick(t2()).is_none());
    advance(&clock, 1);
    assert!(t.tick(t2()).is_some(), "interval elapsed");
    advance(&clock, 1);
    let mut s = t2();
    s.policy_generation = 2;
    assert!(t.tick(s.clone()).is_some(), "policy generation changed");
    advance(&clock, 1);
    s.tier = "T1".into();
    assert!(t.tick(s.clone()).is_some(), "tier changed");
    advance(&clock, 1);
    s.hooks_failed.push(HookFailure {
        hook: "file_open".into(),
        reason: "verifier".into(),
    });
    assert!(t.tick(s).is_some(), "hook failure");
}

/// Rulings 2026-12-01, ruling 2: a hook of an optional LSM group that
/// failed leaves the tier at T2, and the report reads `degraded` for as
/// long as the hook is listed (not only on the event that first shows it).
#[test]
fn failed_hook_at_t2_reads_degraded() {
    let (mut t, clock) = tracker();
    let mut s = t2();
    s.hooks_failed.push(HookFailure {
        hook: "inode_rename".into(),
        reason: "verifier rejected inode_rename".into(),
    });
    let e = t.tick(s.clone()).unwrap();
    assert_eq!(cov(&e).tier, "T2");
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    assert_eq!(cov(&e).hooks_failed, s.hooks_failed);
    advance(&clock, 60);
    let e = t.tick(s).expect("interval elapsed");
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
}

#[test]
fn scan_backlog_absent_not_zero() {
    let (mut t, _) = tracker();
    let e = t.tick(t2()).unwrap();
    let v = serde_json::to_value(&e).unwrap();
    let c = &v["lineage"]["coverage"];
    assert!(c.get("scan_backlog").is_none(), "{c}");
    assert!(c.get("skipped_by_size").is_none(), "{c}");
    assert!(c.get("kernel_drops").is_some(), "other fields stay: {c}");
}

/// W1 Task 14: the gaps W1 states are reported on every coverage event.
#[test]
fn permanent_gaps_name_the_w1_gaps() {
    let has = |needle: &str| PERMANENT_GAPS.iter().any(|g| g.contains(needle));
    for needle in [
        "core.hooksPath",
        ".cursor/",
        "/proc/<pid>/mem",
        "environ",
        "except_openers",
        "bind mount",
        "opened before",
    ] {
        assert!(
            has(needle),
            "no permanent gap names {needle:?}: {PERMANENT_GAPS:?}"
        );
    }
    // Recorded since the persist.repo-* classes.
    for covered in [".git/hooks", ".mcp.json", ".git/config", ".claude/settings"] {
        assert!(!has(covered), "{covered:?}: {PERMANENT_GAPS:?}");
    }
}

#[test]
fn status_partial_with_permanent_gaps() {
    let (mut t, _) = tracker();
    let e = t.tick(t2()).unwrap();
    let c = cov(&e);
    assert_eq!(c.status, CoverageStatus::Partial);
    assert_eq!(c.permanent_gaps, PERMANENT_GAPS);
    assert!(c.permanent_gaps.iter().any(|g| g.contains("gpg-agent")));
    assert!(c.permanent_gaps.iter().any(|g| g.contains("ssh-agent")));
    assert!(
        c.permanent_gaps
            .iter()
            .any(|g| g.contains("Secret Service"))
    );
}

#[test]
fn status_degraded_below_t2_or_new_drops() {
    for tier in ["T1", "T0"] {
        let (mut t, _) = tracker();
        let mut s = t2();
        s.tier = tier.into();
        let e = t.tick(s).unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Degraded, "{tier}");
    }

    // New drops make one event degraded; the next event with no further
    // drops is partial again, but still carries the cumulative count.
    let (mut t, clock) = tracker();
    assert_eq!(cov(&t.tick(t2()).unwrap()).status, CoverageStatus::Partial);
    advance(&clock, 1);
    let mut s = t2();
    s.kernel_drops = KernelDrops {
        exec: 1,
        ..KernelDrops::default()
    };
    assert_eq!(
        cov(&t.tick(s.clone()).unwrap()).status,
        CoverageStatus::Degraded
    );
    advance(&clock, 60);
    let e = t.tick(s.clone()).unwrap();
    assert_eq!(cov(&e).status, CoverageStatus::Partial);
    assert_eq!(cov(&e).kernel_drops.exec, 1);

    // A new hook failure is degraded too, and so is a degraded store.
    advance(&clock, 1);
    let mut s2 = s.clone();
    s2.hooks_failed.push(HookFailure {
        hook: "file_open".into(),
        reason: "verifier".into(),
    });
    assert_eq!(cov(&t.tick(s2).unwrap()).status, CoverageStatus::Degraded);
    advance(&clock, 1);
    let mut s3 = s;
    s3.store_degraded = true;
    let e = t.tick(s3).unwrap();
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    assert!(cov(&e).store_degraded);
}

#[test]
fn status_none_at_tx() {
    let (mut t, _) = tracker();
    let s = Snapshot {
        tier: "Tx".into(),
        ..Snapshot::default()
    };
    let e = t.tick(s).unwrap();
    assert_eq!(cov(&e).status, CoverageStatus::None);
}

#[test]
fn rule_signatures_reach_the_event() {
    let (mut t, _) = tracker();
    let mut s = t2();
    assert!(cov(&t.tick(s.clone()).unwrap()).watched.is_empty());
    let (mut t, _) = tracker();
    s.watched = vec!["0a".into(), "0b".into()];
    assert_eq!(cov(&t.tick(s).unwrap()).watched, ["0a", "0b"]);
}

#[test]
fn objects_passed_through_verbatim() {
    let (mut t, _) = tracker();
    let objects = vec![
        ObjectCoverage {
            class: "credential_store".into(),
            state: ObjectState::Enforce,
            reason: "policy enforce".into(),
        },
        ObjectCoverage {
            class: "ssh_agent".into(),
            state: ObjectState::Uncovered,
            reason: "socket not hookable".into(),
        },
    ];
    let mut s = t2();
    s.objects = objects.clone();
    let e = t.tick(s).unwrap();
    assert_eq!(cov(&e).objects, objects);
}

#[test]
fn event_carries_the_snapshot() {
    let (mut t, _) = tracker();
    let mut s = t2();
    s.tier_reasons = vec!["why".into()];
    s.seeded = 400;
    s.seed_fixups = 3;
    s.catalogue_unmatchable = vec!["x".into()];
    s.policy_generation = 9;
    let e = t.tick(s).unwrap();
    let c = cov(&e);
    assert_eq!(c.tier, "T2");
    assert_eq!(c.tier_reasons, ["why"]);
    assert_eq!(c.hooks_attached, ["sched_process_exec", "file_open"]);
    assert_eq!((c.seeded, c.seed_fixups, c.policy_generation), (400, 3, 9));
    assert_eq!(c.catalogue_unmatchable, ["x"]);
    assert_eq!(e.event.action, "coverage");
    assert_eq!(e.timestamp, t0());
    assert_eq!(
        e.event.id.day(),
        Some(jiff::tz::TimeZone::UTC.to_datetime(t0()).date())
    );
}

fn tampered() -> Snapshot {
    Snapshot {
        tamper: vec![Tamper::LinksRemoved],
        ..t2()
    }
}

/// A detected tamper is reported at once and never reads healthy, even
/// though the daemon has already re-pinned by the time it ticks.
#[test]
fn tamper_emits_immediately_and_reads_degraded() {
    let (mut t, clock) = tracker();
    assert_eq!(cov(&t.tick(t2()).unwrap()).status, CoverageStatus::Partial);
    advance(&clock, 1);
    let e = t.tick(tampered()).expect("a tamper emits at once");
    assert_eq!(cov(&e).tamper, [Tamper::LinksRemoved]);
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    advance(&clock, 1);
    assert!(
        t.tick(t2()).is_none(),
        "re-pinned: nothing new, interval not up"
    );
    advance(&clock, 1);
    let again = t.tick(tampered()).expect("a second removal emits again");
    assert_eq!(cov(&again).tamper, [Tamper::LinksRemoved]);
    advance(&clock, 60);
    let periodic = t.tick(t2()).unwrap();
    assert!(cov(&periodic).tamper.is_empty());
    assert_eq!(cov(&periodic).status, CoverageStatus::Partial);
}

/// Item 8 C: while the cross-hook exec count has no first reference
/// (tasks in a tracing stop at start) it checks nothing. That is a
/// coverage loss, reported at once as `degraded`, never as tamper, and
/// cleared by the reading that arms.
#[test]
fn unarmed_cross_hook_reads_degraded_until_it_arms() {
    let (mut t, clock) = tracker();
    assert_eq!(cov(&t.tick(t2()).unwrap()).status, CoverageStatus::Partial);
    advance(&clock, 1);
    let unarmed = || Snapshot {
        cross_hook_unarmed: 3,
        ..t2()
    };
    let e = t.tick(unarmed()).expect("not armed emits at once");
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    assert!(cov(&e).tamper.is_empty());
    advance(&clock, 1);
    assert!(t.tick(unarmed()).is_none(), "still not armed is quiet");
    advance(&clock, 1);
    let e = t.tick(t2()).expect("arming emits at once");
    assert_eq!(cov(&e).status, CoverageStatus::Partial);
}

/// Work that is stuck is a coverage loss from the tick it is seen, named in
/// `tier_reasons`, and over with the tick that finds it done. That it takes
/// longer and longer is no news.
#[test]
fn stuck_work_reads_degraded_until_it_is_done() {
    use trueroot::coverage::{Enforce, snapshot_from_status};
    use trueroot::status::{Status, Stuck};
    let with = |seconds: &[u64]| {
        let stuck = seconds.iter().map(|s| Stuck {
            work: "writing status.json".into(),
            seconds: *s,
        });
        let status = Status {
            tier: "T2".into(),
            stuck: stuck.collect(),
            ..Status::default()
        };
        let read = snapshot_from_status(&status, (0, 0), vec![], Enforce::Off);
        Snapshot {
            stuck: read.stuck,
            tier_reasons: read.tier_reasons,
            ..t2()
        }
    };
    let (mut t, clock) = tracker();
    assert_eq!(
        cov(&t.tick(with(&[])).unwrap()).status,
        CoverageStatus::Partial
    );
    advance(&clock, 1);
    let e = t.tick(with(&[10])).expect("stuck work emits at once");
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    assert_eq!(cov(&e).tier_reasons, ["writing status.json is stuck"]);
    assert!(cov(&e).tamper.is_empty());
    advance(&clock, 1);
    assert!(t.tick(with(&[11])).is_none(), "still stuck is quiet");
    advance(&clock, 1);
    let e = t.tick(with(&[])).expect("done emits at once");
    assert_eq!(cov(&e).status, CoverageStatus::Partial);
}

/// `status.json` says it for as long as the daemon runs, the events once, as a
/// loss like any other.
#[test]
fn only_the_first_event_after_a_crash_says_so() {
    use trueroot::coverage::{Enforce, snapshot_from_status};
    use trueroot::status::Status;
    let after = |after_crash| {
        let status = Status {
            tier: "T2".into(),
            after_crash,
            ..Status::default()
        };
        let read = snapshot_from_status(&status, (0, 0), vec![], Enforce::Off);
        Snapshot {
            after_crash: read.after_crash,
            ..t2()
        }
    };
    let (mut t, clock) = tracker();
    let e = t.tick(after(true)).unwrap();
    assert!(cov(&e).after_crash);
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    advance(&clock, 1);
    assert!(t.tick(after(true)).is_none(), "said once is enough");
    advance(&clock, 60);
    let e = t.tick(after(true)).expect("the interval is up");
    assert!(!cov(&e).after_crash);
    assert_eq!(cov(&e).status, CoverageStatus::Partial);

    let (mut t, _) = tracker();
    let e = t.tick(after(false)).unwrap();
    assert!(!cov(&e).after_crash);
    assert_eq!(cov(&e).status, CoverageStatus::Partial);
}

/// The snapshot takes the count from `status.json` `cross_hook` and says
/// why in `tier_reasons`; an armed or absent count adds nothing.
#[test]
fn unarmed_cross_hook_is_read_from_status_with_a_reason() {
    use trueroot::coverage::{Enforce, snapshot_from_status};
    use trueroot::status::{CrossHookStatus, Status};
    let reason = "cross-hook exec count not armed: 3 tasks in a tracing stop";
    let with = |deferred: Option<u64>| {
        let status = Status {
            tier: "T2".into(),
            cross_hook: deferred.map(|arming_deferred| CrossHookStatus {
                arming_deferred,
                ..CrossHookStatus::default()
            }),
            ..Status::default()
        };
        snapshot_from_status(&status, (0, 0), vec![], Enforce::Off)
    };
    let s = with(Some(3));
    assert_eq!(s.cross_hook_unarmed, 3);
    assert_eq!(s.tier_reasons, [reason]);
    assert!(s.tamper.is_empty());
    for armed in [with(Some(0)), with(None)] {
        assert_eq!(armed.cross_hook_unarmed, 0);
        assert!(armed.tier_reasons.is_empty(), "{:?}", armed.tier_reasons);
    }
}

/// Issue 2: execs lost too slowly for a tamper verdict degrade the coverage
/// and say why, for as long as the status shows them.
#[test]
fn a_slow_exec_loss_reads_degraded_with_a_reason() {
    use trueroot::coverage::{Enforce, snapshot_from_status};
    use trueroot::status::{CrossHookStatus, Status, StoreStatus};
    let with = |slow_loss: u64| {
        let status = Status {
            tier: "T2".into(),
            cross_hook: Some(CrossHookStatus {
                variant: "bprm_execve".into(),
                slow_loss,
                ..CrossHookStatus::default()
            }),
            store: StoreStatus {
                open: true,
                ..StoreStatus::default()
            },
            ..Status::default()
        };
        snapshot_from_status(&status, (0, 0), vec![], Enforce::Off)
    };
    let (mut t, clock) = tracker();
    let e = t.tick(with(0)).expect("the first tick emits");
    assert_eq!(cov(&e).status, CoverageStatus::Partial);
    advance(&clock, 1);
    let e = t.tick(with(6)).expect("a slow loss emits at once");
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    assert!(cov(&e).tamper.is_empty());
    assert_eq!(
        cov(&e).tier_reasons,
        [
            "6 execs of the last 7 days were counted on bprm_execve and never by the \
             exec program: something may hide execs slowly"
        ]
    );
    advance(&clock, 1);
    assert!(t.tick(with(6)).is_none(), "the same loss is quiet");
    advance(&clock, 1);
    let e = t.tick(with(0)).expect("its end emits at once");
    assert_eq!(cov(&e).status, CoverageStatus::Partial);
}

/// Item 8 C: with no exec count program attached the check is off for the
/// daemon's life. That is a coverage loss like the count that is not
/// armed: `degraded`, never tamper, and the loader's reason stays in
/// `tier_reasons`. Another reason at T2 does not degrade.
#[test]
fn cross_hook_with_no_program_attached_reads_degraded() {
    use trueroot::coverage::{Enforce, snapshot_from_status};
    use trueroot::status::{Status, StoreStatus};
    let off = "the cross-hook exec count is off (tier unchanged): \
               bprm_execve has 3 parameters: no program reads its return value there; \
               verifier rejected begin_new_exec";
    let first = |reason: &str| {
        let status = Status {
            tier: "T2".into(),
            reasons: vec![reason.to_owned()],
            store: StoreStatus {
                open: true,
                ..StoreStatus::default()
            },
            ..Status::default()
        };
        let (mut t, _clock) = tracker();
        t.tick(snapshot_from_status(&status, (0, 0), vec![], Enforce::Off))
            .expect("the first tick emits")
    };
    let e = first(off);
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    assert!(cov(&e).tamper.is_empty());
    assert_eq!(cov(&e).tier, "T2");
    assert_eq!(cov(&e).tier_reasons, [off]);
    let other = first("optional lsm hook inode_create is not attached (tier unchanged)");
    assert_eq!(cov(&other).status, CoverageStatus::Partial);
}

/// A tamper that persists (the re-pin keeps failing) is reported once at
/// once, then by every periodic event, each degraded.
#[test]
fn persistent_tamper_stays_degraded_without_flooding() {
    let (mut t, clock) = tracker();
    assert!(t.tick(t2()).is_some());
    advance(&clock, 1);
    assert!(t.tick(tampered()).is_some());
    for _ in 0..59 {
        advance(&clock, 1);
        assert!(
            t.tick(tampered()).is_none(),
            "the same tamper again is quiet"
        );
    }
    advance(&clock, 1);
    let e = t.tick(tampered()).expect("interval elapsed");
    assert_eq!(cov(&e).tamper, [Tamper::LinksRemoved]);
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
}

#[test]
fn full_needs_no_gaps_and_nothing_degraded() {
    use trueroot::coverage::derive_status;
    assert_eq!(derive_status("T2", false, false), CoverageStatus::Full);
    assert_eq!(derive_status("T2", false, true), CoverageStatus::Partial);
    assert_eq!(derive_status("T2", true, false), CoverageStatus::Degraded);
    assert_eq!(derive_status("Tx", false, true), CoverageStatus::None);
}

// ---- file integrity (W3) ---------------------------------------------------

mod fim {
    use super::*;
    use trueroot::coverage::{Enforce, fim_coverage, fim_degraded, snapshot_from_status};
    use trueroot::fim::FimStatus;
    use trueroot::status::Status;
    use trueroot_events::{FimCoverage, FimHead, FimTruthSource};

    fn head() -> FimHead {
        FimHead {
            seq: 7,
            sha256: "ab".repeat(32),
        }
    }

    /// A clean worker with no kernel capture.
    fn clean() -> FimCoverage {
        FimCoverage {
            state: "scan_only".into(),
            capture: "scan_only".into(),
            baseline_ok: true,
            baseline_head: Some(head()),
            ..FimCoverage::default()
        }
    }

    fn with(f: FimCoverage) -> Snapshot {
        Snapshot {
            fim: Some(f),
            ..t2()
        }
    }

    fn status_of(s: Snapshot) -> CoverageStatus {
        let (mut t, _) = tracker();
        cov(&t.tick(s).unwrap()).status
    }

    fn source(state: &str) -> FimTruthSource {
        FimTruthSource {
            name: "rpm".into(),
            state: state.into(),
        }
    }

    #[test]
    fn fim_absent_when_disabled() {
        let (mut t, _) = tracker();
        let e = t.tick(t2()).unwrap();
        assert!(cov(&e).fim.is_none());
        assert!(!serde_json::to_string(&e).unwrap().contains("\"fim\""));
        let s = snapshot_from_status(&Status::default(), (0, 0), vec![], Enforce::Off);
        assert!(s.fim.is_none());
    }

    #[test]
    fn scan_only_clean_is_not_degraded() {
        assert!(!fim_degraded(&clean(), 0));
        assert_eq!(status_of(with(clean())), CoverageStatus::Partial);
        let covered = FimCoverage {
            state: "covered".into(),
            capture: "hooks".into(),
            ..clean()
        };
        assert_eq!(status_of(with(covered)), CoverageStatus::Partial);
    }

    #[test]
    fn fim_reconciling_is_degraded() {
        let f = FimCoverage {
            state: "reconciling".into(),
            ..clean()
        };
        assert!(fim_degraded(&f, 0));
        assert_eq!(status_of(with(f)), CoverageStatus::Degraded);
    }

    #[test]
    fn fim_dirty_is_degraded() {
        let f = FimCoverage {
            state: "dirty".into(),
            dirty_roots: 1,
            ..clean()
        };
        assert_eq!(status_of(with(f)), CoverageStatus::Degraded);
    }

    #[test]
    fn broken_baseline_is_degraded() {
        let f = FimCoverage {
            baseline_ok: false,
            ..clean()
        };
        assert_eq!(status_of(with(f)), CoverageStatus::Degraded);
    }

    #[test]
    fn unavailable_truth_source_is_degraded() {
        let f = FimCoverage {
            truth_sources: vec![source("unavailable: rpmdb backend not sqlite")],
            ..clean()
        };
        assert_eq!(status_of(with(f)), CoverageStatus::Degraded);
    }

    #[test]
    fn absent_truth_source_is_not() {
        let f = FimCoverage {
            truth_sources: vec![source("absent"), source("ok")],
            ..clean()
        };
        assert_eq!(status_of(with(f)), CoverageStatus::Partial);
    }

    #[test]
    fn watch_overflow_is_degraded() {
        assert!(fim_degraded(&clean(), 1));
        let s = Snapshot {
            fim_watch_overflow: 1,
            ..with(clean())
        };
        assert_eq!(status_of(s), CoverageStatus::Degraded);
    }

    #[test]
    fn state_change_emits_at_once() {
        let (mut t, clock) = tracker();
        let reconciling = FimCoverage {
            state: "reconciling".into(),
            ..clean()
        };
        assert!(t.tick(with(reconciling.clone())).is_some());
        advance(&clock, 1);
        assert!(t.tick(with(reconciling)).is_none(), "nothing changed");
        advance(&clock, 1);
        let e = t.tick(with(clean())).expect("the state changed");
        assert_eq!(cov(&e).fim.as_ref().unwrap().state, "scan_only");
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
        advance(&clock, 1);
        let broken = FimCoverage {
            baseline_ok: false,
            ..clean()
        };
        assert!(t.tick(with(broken)).is_some(), "the baseline broke");
    }

    #[test]
    fn lost_events_rise_emits_at_once() {
        let (mut t, clock) = tracker();
        assert!(t.tick(with(clean())).is_some());
        advance(&clock, 1);
        let lost = FimCoverage {
            lost_events: 3,
            ..clean()
        };
        let e = t.tick(with(lost.clone())).expect("a change was lost");
        assert_eq!(cov(&e).fim.as_ref().unwrap().lost_events, 3);
        advance(&clock, 1);
        assert!(t.tick(with(lost)).is_none(), "the same count is not news");
    }

    #[test]
    fn head_is_in_every_fim_coverage_event() {
        let (mut t, clock) = tracker();
        for _ in 0..3 {
            let e = t.tick(with(clean())).unwrap();
            assert_eq!(cov(&e).fim.as_ref().unwrap().baseline_head, Some(head()));
            assert!(
                serde_json::to_string(&e)
                    .unwrap()
                    .contains(&"ab".repeat(32))
            );
            advance(&clock, INTERVAL.as_secs() as i64);
        }
    }

    #[test]
    fn status_becomes_the_coverage_block() {
        let st = FimStatus {
            state: "dirty".into(),
            capture: "scan_only".into(),
            watched_files: 12,
            watched_dirs: 3,
            dirty_roots: 1,
            lost: [("ring_drop".to_owned(), 2), ("unresolved".to_owned(), 1)].into(),
            hash_backlog: 4,
            findings_open: 5,
            weak_accepts: 6,
            watch_overflow: 1,
            baseline_ok: true,
            baseline_head: Some(head()),
            truth_sources: vec![source("ok")],
            ..FimStatus::default()
        };
        let f = fim_coverage(&st);
        assert_eq!(
            (f.state.as_str(), f.capture.as_str()),
            ("dirty", "scan_only")
        );
        assert_eq!((f.watched_files, f.watched_dirs, f.dirty_roots), (12, 3, 1));
        assert_eq!((f.lost_events, f.hash_backlog), (3, 4));
        assert_eq!((f.findings_open, f.weak_accepts), (5, 6));
        assert_eq!(f.baseline_head, Some(head()));
        let status = Status {
            tier: "T2".into(),
            fim: Some(st),
            ..Status::default()
        };
        let s = snapshot_from_status(&status, (0, 0), vec![], Enforce::Off);
        assert_eq!(s.fim, Some(f));
        assert_eq!(s.fim_watch_overflow, 1);
    }
}

// ---- daemon-side logic: store open failure, snapshot, emitter -------------

mod daemon_side {
    use std::sync::mpsc::sync_channel;

    use super::*;
    use trueroot::config::Config;
    use trueroot::coverage::{
        AV_PERMANENT_GAPS, CoverageEmitter, Enforce, clamp_objects, open_store,
        snapshot_from_status,
    };
    use trueroot::status::{Drops, EcsStatus, ScannerStatus, SigmaStatus, Status};
    use trueroot::store::StoreConfig;

    fn clock() -> Arc<FakeClock> {
        Arc::new(FakeClock::new(t0()))
    }

    fn t2_status() -> Status {
        Status {
            tier: "T2".into(),
            hooks_attached: vec!["sched_process_exec".into(), "file_open".into()],
            ..Status::default()
        }
    }

    fn open_status() -> Status {
        let mut s = t2_status();
        s.store.open = true;
        s
    }

    #[test]
    fn store_open_failure_is_logged_not_fatal_and_reads_degraded() {
        let dir = tempfile::tempdir().unwrap();
        // The parent of the store dir is missing: `Store::start` creates only
        // the leaf, so this fails.
        let cfg = Config {
            state_dir: dir.path().join("missing").join("state"),
            ..Config::default()
        };
        let (store, st) = open_store(&cfg, clock());
        assert!(store.is_some(), "it is tried again");
        assert!(!st.open);
        assert!(st.error.as_deref().is_some_and(|e| !e.is_empty()), "{st:?}");

        let mut status = t2_status();
        status.store = st;
        let snap = snapshot_from_status(&status, (0, 0), vec![], Enforce::Off);
        assert!(snap.store_degraded, "never-opened store is degraded");
        assert!(!snap.store_full, "and there is no space in it to save");
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t.tick(snap).unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        assert!(cov(&e).store_degraded);
    }

    #[test]
    fn store_open_success_reports_open() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            state_dir: dir.path().to_owned(),
            ..Config::default()
        };
        let (store, st) = open_store(&cfg, clock());
        assert!(store.is_some());
        assert!(st.open && st.error.is_none(), "{st:?}");
        let snap = snapshot_from_status(&open_status(), (0, 0), vec![], Enforce::Off);
        assert!(!snap.store_degraded);
    }

    /// W1 Task 9: `status.launch_guard` reaches `coverage.launch_guard`,
    /// and a guard with a reason (not armed) makes coverage `degraded`.
    #[test]
    fn launch_guard_status_reaches_coverage_and_a_reason_degrades() {
        use trueroot::status::GuardStatus;
        use trueroot_events::{ArgvSource, GuardCoverage};
        let mut s = open_status();
        s.launch_guard = Some(GuardStatus {
            state: "enforce".into(),
            argv_source: "bprm".into(),
            reason: None,
            selftest: Some("passed".into()),
        });
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        assert_eq!(
            cov(&e).launch_guard,
            Some(GuardCoverage {
                state: ObjectState::Enforce,
                argv_source: ArgvSource::Bprm,
                reason: None,
            })
        );
        assert_eq!(cov(&e).status, CoverageStatus::Partial);

        s.launch_guard = Some(GuardStatus {
            state: "audit".into(),
            argv_source: "exec".into(),
            reason: Some("5-level paging".into()),
            selftest: None,
        });
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        assert_eq!(
            cov(&e).launch_guard,
            Some(GuardCoverage {
                state: ObjectState::Audit,
                argv_source: ArgvSource::Exec,
                reason: Some("5-level paging".into()),
            })
        );
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    }

    /// W1 Task 12: `status.enforcement` reaches `coverage.enforcement`;
    /// configured and not armed (the boot fallback) makes it `degraded`,
    /// and the clamp names the fallback on an enforce class.
    #[test]
    fn boot_fallback_reaches_coverage_and_degrades() {
        use trueroot::status::EnforcementStatus;
        use trueroot_events::EnforcementCoverage;
        let mut s = open_status();
        s.enforcement = Some(EnforcementStatus {
            configured: true,
            armed: true,
            reason: None,
        });
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Armed))
            .unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Partial);

        let why = "boot assessment fallback after 3 unconfirmed boots";
        s.enforcement = Some(EnforcementStatus {
            configured: true,
            armed: false,
            reason: Some(why.into()),
        });
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t
            .tick(snapshot_from_status(
                &s,
                (0, 0),
                vec![],
                Enforce::BootFallback { unconfirmed: 3 },
            ))
            .unwrap();
        assert_eq!(
            cov(&e).enforcement,
            Some(EnforcementCoverage {
                configured: true,
                armed: false,
                reason: Some(why.into()),
            })
        );
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        let clamped = clamp_objects(
            &[ObjectCoverage {
                class: "c".into(),
                state: ObjectState::Enforce,
                reason: String::new(),
            }],
            "T2",
            Enforce::BootFallback { unconfirmed: 3 },
            &[],
            &[],
        );
        assert_eq!(clamped[0].state, ObjectState::Audit);
        assert_eq!(
            clamped[0].reason,
            "enforce rule, audited only: boot assessment fallback after 3 unconfirmed boots"
        );
    }

    /// W1 Task 11: `status.self_protection` reaches
    /// `coverage.self_protection`; `off` reads `uncovered`.
    #[test]
    fn self_protection_status_reaches_coverage() {
        use trueroot::status::SelfProtStatus;
        use trueroot_events::SelfProtCoverage;
        let mut s = open_status();
        s.self_protection = Some(SelfProtStatus {
            state: "audit".into(),
            hooks: vec!["task_kill".into(), "bpf".into()],
            reason: None,
        });
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        let e = CoverageTracker::new(INTERVAL, clock()).tick(snap).unwrap();
        assert_eq!(
            cov(&e).self_protection,
            Some(SelfProtCoverage {
                state: ObjectState::Audit,
                hooks: vec!["task_kill".into(), "bpf".into()],
            })
        );
        s.self_protection = Some(SelfProtStatus {
            state: "off".into(),
            hooks: vec![],
            reason: Some("BPF-LSM not active (tier T1)".into()),
        });
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        let e = CoverageTracker::new(INTERVAL, clock()).tick(snap).unwrap();
        assert_eq!(
            cov(&e).self_protection.as_ref().map(|c| c.state),
            Some(ObjectState::Uncovered)
        );
    }

    /// Hooks attached, and some of the daemon's own objects unknown to
    /// them: coverage claims neither `enforce` nor `complete`.
    #[test]
    fn partial_self_protection_degrades_coverage() {
        use trueroot::status::SelfProtStatus;
        let mut s = open_status();
        let coverage_of = |s: &_| {
            let snap = snapshot_from_status(s, (0, 0), vec![], Enforce::Off);
            CoverageTracker::new(INTERVAL, clock()).tick(snap).unwrap()
        };
        let state = |state: &str, reason: Option<&str>| {
            Some(SelfProtStatus {
                state: state.into(),
                hooks: vec!["task_kill".into(), "bpf".into()],
                reason: reason.map(Into::into),
            })
        };
        s.self_protection = state("enforce", None);
        let whole = cov(&coverage_of(&s)).status;
        assert_ne!(whole, CoverageStatus::Degraded);
        s.self_protection = state("partial", Some("2 missing"));
        s.reasons.push("2 missing".into());
        let e = coverage_of(&s);
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        assert!(cov(&e).tier_reasons.iter().any(|r| r == "2 missing"));
        let sp = cov(&e).self_protection.as_ref().unwrap();
        assert_eq!((sp.state, sp.hooks.len()), (ObjectState::Uncovered, 2));
    }

    /// W1 Task 11 (spec open item 11): a hard link that puts one inode in
    /// two classes, one of them with a deny rule, is tamper; the same
    /// collision between classes with only allow rules is not.
    #[test]
    fn object_in_two_classes_on_a_deny_class_is_tamper() {
        use std::fs;
        use trueroot::coverage::tamper_of;
        use trueroot::policy_maps::{ACTIVE, MemBackend, PolicyNames, PolicyRuntime, policy_dir};
        let policy = |action: &str| {
            let t = tempfile::tempdir().unwrap();
            let files = t.path().join("files");
            fs::create_dir(&files).unwrap();
            fs::write(files.join("key"), "k").unwrap();
            fs::write(files.join("other"), "o").unwrap();
            fs::hard_link(files.join("key"), files.join("netrc")).unwrap();
            let f = files.display();
            let dir = policy_dir(t.path());
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join(ACTIVE),
                format!(
                    "version = 1\n[[object_class]]\nid = \"creds\"\nhook = \"file_open\"\n\
                     paths = [\"{f}/netrc\"]\n[[object_class]]\nid = \"keys\"\n\
                     hook = \"file_open\"\npaths = [\"{f}/key\", \"{f}/other\"]\n\
                     [[rule]]\nid = \"r1\"\nobject_class = \"keys\"\ntags = [\"AGENT\"]\n\
                     action = \"{action}\"\n"
                ),
            )
            .unwrap();
            let mut rt = PolicyRuntime::new(
                MemBackend::default(),
                PolicyNames::default(),
                t.path(),
                trueroot_common::net::DnsHashKey { k0: 1, k1: 2 },
            );
            rt.start();
            let st = rt.status().lock().unwrap().clone();
            assert_eq!(st.generation, 1, "{:?}", st.last_error);
            st
        };
        let deny = policy("deny");
        assert_eq!(
            tamper_of(vec![Tamper::LinksRemoved], &deny, false, false, &[]),
            [Tamper::LinksRemoved, Tamper::ObjectInTwoClasses]
        );
        let mut s = open_status();
        s.tamper = tamper_of(vec![], &deny, false, false, &[]);
        let e = CoverageTracker::new(INTERVAL, clock())
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        assert_eq!(cov(&e).tamper, [Tamper::ObjectInTwoClasses]);
        assert!(tamper_of(vec![], &policy("allow"), false, false, &[]).is_empty());
    }

    /// EDR item 4: ring records that were reserved and never delivered
    /// (`drops.seq_gap` rose on this tick) are tamper, `ring_gap`, beside
    /// whatever the link check found.
    /// Item 8 D: a canary round that never came back, while no loss could
    /// explain it, is tamper, `canary_missing`, after the ring gap.
    #[test]
    fn a_missing_canary_is_tamper() {
        use trueroot::coverage::tamper_of;
        use trueroot::status::PolicyStatus;
        let none = PolicyStatus::default();
        assert_eq!(
            tamper_of(vec![], &none, false, true, &[]),
            [Tamper::CanaryMissing]
        );
        assert_eq!(
            tamper_of(vec![], &none, true, true, &[]),
            [Tamper::RingGap, Tamper::CanaryMissing]
        );
        let mut s = open_status();
        s.tamper = tamper_of(vec![], &none, false, true, &[]);
        let e = CoverageTracker::new(INTERVAL, clock())
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        assert_eq!(cov(&e).tamper, [Tamper::CanaryMissing]);
    }

    /// Item 8 C: the cross-hook exec count's verdict is appended to the
    /// tick's tamper by the daemon; the coverage event carries it.
    #[test]
    fn a_starved_hook_is_tamper() {
        for kind in [Tamper::HookStarved, Tamper::TrampolineStarved] {
            let mut s = open_status();
            s.tamper = vec![Tamper::RingGap, kind];
            let e = CoverageTracker::new(INTERVAL, clock())
                .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
                .unwrap();
            assert_eq!(cov(&e).status, CoverageStatus::Degraded);
            assert_eq!(cov(&e).tamper, [Tamper::RingGap, kind]);
        }
    }

    /// Item 8 E: the hook-site integrity run's tamper comes last and is
    /// not repeated; its checks ride on the coverage event. A watch-list
    /// finding (a legitimate tracer makes one) is reported at once and
    /// does not degrade.
    #[test]
    fn integrity_tamper_and_checks_are_reported() {
        use trueroot::coverage::tamper_of;
        use trueroot::status::PolicyStatus;
        use trueroot_events::{IntegrityCheck, IntegrityCoverage};
        let none = PolicyStatus::default();
        assert_eq!(
            tamper_of(vec![], &none, false, false, &[Tamper::SymbolViewFiltered]),
            [Tamper::SymbolViewFiltered]
        );
        assert_eq!(
            tamper_of(
                vec![Tamper::LinksRemoved],
                &none,
                true,
                true,
                &[
                    Tamper::TraceViewFiltered,
                    Tamper::SymbolViewFiltered,
                    Tamper::TraceViewFiltered
                ]
            ),
            [
                Tamper::LinksRemoved,
                Tamper::RingGap,
                Tamper::CanaryMissing,
                Tamper::TraceViewFiltered,
                Tamper::SymbolViewFiltered
            ]
        );
        let integrity = |state: &str| {
            Some(IntegrityCoverage {
                checked_at: clock().now_utc(),
                checks: vec![IntegrityCheck {
                    name: "watch_list".into(),
                    state: state.into(),
                    detail: String::new(),
                }],
            })
        };
        let mut tracker = CoverageTracker::new(INTERVAL, clock());
        let mut s = open_status();
        let first = tracker
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        assert_eq!(cov(&first).integrity, None);
        // The first run arriving clean is not news.
        s.integrity = integrity("clean");
        assert!(
            tracker
                .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
                .is_none()
        );
        s.integrity = integrity("finding");
        let e = tracker
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        assert_eq!(cov(&e).integrity, s.integrity);
        assert_eq!(cov(&e).status, cov(&first).status);
        assert!(
            tracker
                .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
                .is_none()
        );
    }

    #[test]
    fn a_ring_gap_is_tamper() {
        use trueroot::coverage::tamper_of;
        use trueroot::status::PolicyStatus;
        let none = PolicyStatus::default();
        assert_eq!(
            tamper_of(vec![], &none, true, false, &[]),
            [Tamper::RingGap]
        );
        assert_eq!(
            tamper_of(vec![Tamper::LinksRemoved], &none, true, false, &[]),
            [Tamper::LinksRemoved, Tamper::RingGap]
        );
        assert!(tamper_of(vec![], &none, false, false, &[]).is_empty());
        let mut s = open_status();
        s.drops.seq_gap = 2;
        s.tamper = tamper_of(vec![], &none, true, false, &[]);
        let e = CoverageTracker::new(INTERVAL, clock())
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        assert_eq!(cov(&e).tamper, [Tamper::RingGap]);
        assert_eq!(cov(&e).kernel_drops.seq_gap, 2);
    }

    #[test]
    fn store_degraded_flag_passes_through() {
        let mut s = open_status();
        s.store.degraded = true;
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert!(snap.store_degraded && snap.store_full);
    }

    /// Making room by deleting old days is not a gap in what is seen now, as
    /// with the feeds' `chunks_deleted`. `status.json` has the count.
    #[test]
    fn evicted_alerts_are_not_a_coverage_loss() {
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let mut s = open_status();
        let base = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert!(t.tick(base).is_some());
        s.store.evicted_alerts = 5;
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.userspace_drops, Default::default());
        assert!(t.tick(snap).is_none(), "no event is due for it");
    }

    /// W6: the forward feed's drops are alerts the feed did not get; the
    /// store may still hold them. They never count as telemetry.
    #[test]
    fn forward_drops_fold_into_alerts() {
        let mut s = open_status();
        s.store.dropped_alerts = 2;
        let telemetry = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off)
            .userspace_drops
            .telemetry;
        s.pipeline.forward = Some(EcsStatus {
            dropped_rate: 3,
            dropped_full: 1,
            ..EcsStatus::default()
        });
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.userspace_drops.alerts, 6);
        assert_eq!(snap.userspace_drops.telemetry, telemetry);
    }

    /// W6: exec events detection did not evaluate are telemetry it lost;
    /// the coverage event carries the detection counts while it is on.
    #[test]
    fn sigma_unevaluated_folds_into_telemetry() {
        let mut s = open_status();
        let off = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(off.detection, None);
        s.pipeline.sigma = Some(SigmaStatus {
            rules_loaded: 3,
            rules_unsupported: 2,
            rules_failed: 1,
            dropped_input: 4,
            eval_panics: 1,
            alive: true,
            ..SigmaStatus::default()
        });
        let on = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(
            on.userspace_drops.telemetry,
            off.userspace_drops.telemetry + 5
        );
        assert_eq!(on.userspace_drops.alerts, off.userspace_drops.alerts);
        assert_eq!(
            on.detection,
            Some(trueroot_events::Detection {
                rules_loaded: 3,
                rules_failed: 1,
                rules_unsupported: 2,
                unevaluated: 5,
                load_error: false,
            })
        );
        s.pipeline.sigma.as_mut().unwrap().load_error = Some("refused".into());
        let refused = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert!(refused.detection.unwrap().load_error);
    }

    /// A rule-load failure is a standing state: a change in `rules_failed`
    /// or in `load_error` reports at once, without degrading the status.
    #[test]
    fn detection_failure_change_emits_now() {
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let mut s = open_status();
        s.pipeline.sigma = Some(SigmaStatus {
            rules_loaded: 1,
            alive: true,
            ..SigmaStatus::default()
        });
        let base = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert!(t.tick(base.clone()).is_some());
        assert!(t.tick(base.clone()).is_none(), "nothing changed");
        s.pipeline.sigma.as_mut().unwrap().rules_failed = 1;
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .expect("rules_failed changed");
        assert_eq!(cov(&e).detection.as_ref().unwrap().rules_failed, 1);
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
        assert!(
            t.tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
                .is_none()
        );
        s.pipeline.sigma.as_mut().unwrap().load_error = Some("refused".into());
        assert!(
            t.tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
                .is_some(),
            "load_error set"
        );
    }

    #[test]
    fn ecs_sink_failures_degrade_coverage() {
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let base = snapshot_from_status(&open_status(), (0, 0), vec![], Enforce::Off);
        assert_eq!(cov(&t.tick(base).unwrap()).status, CoverageStatus::Partial);
        // The store sink never fails, so every ECS write failure is a lost
        // event that no other counter shows.
        let mut s = open_status();
        s.pipeline.sink_failures = 3;
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.userspace_drops.telemetry, 3);
        let e = t.tick(snap).unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    }

    #[test]
    fn snapshot_sums_userspace_telemetry_drops() {
        let mut s = open_status();
        s.pipeline.queue_drops = 1;
        s.pipeline.decode_drops.truncated = 2;
        s.pipeline.decode_drops.unknown_kind = 4;
        s.pipeline.decode_drops.version = 8;
        s.pipeline.decode_drops.zero_start = 16;
        s.store.dropped_telemetry = 32;
        s.store.dropped_alerts = 7;
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.userspace_drops.telemetry, 63);
        assert_eq!(snap.userspace_drops.alerts, 7);
    }

    /// A process the daemon forgot is no event it dropped: coverage reads
    /// `degraded`, and `plan`, which reads a rise in the dropped events as
    /// a match that may be lost, sees none.
    #[test]
    fn a_forgotten_process_is_not_a_dropped_event() {
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let mut s = open_status();
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        t.tick(snap).unwrap();
        s.pipeline.live_evicted = 7;
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        let e = t.tick(snap).expect("the count rose");
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        let point = trueroot::replay::CoveragePoint::from_event(&e).unwrap();
        assert_eq!(point.other_lost.iter().sum::<u64>(), 0, "{point:?}");
        assert_eq!(cov(&e).userspace_drops.telemetry, 0);
    }

    #[test]
    fn alerts_dropped_at_the_queue_count_as_alerts() {
        let mut s = open_status();
        s.pipeline.queue_drops = 1;
        s.pipeline.queue_dropped_alerts = 2;
        s.store.dropped_alerts = 7;
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.userspace_drops.telemetry, 1);
        assert_eq!(snap.userspace_drops.alerts, 9);
    }

    #[test]
    fn snapshot_folds_ecs_drops_into_telemetry() {
        let mut s = open_status();
        s.pipeline.ecs = Some(EcsStatus {
            dropped_rate: 2,
            dropped_full: 3,
            dropped_closed: 5,
            write_errors: 7,
            dropped_queue: 11,
            ..EcsStatus::default()
        });
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.userspace_drops.telemetry, 28);
        assert_eq!(snap.userspace_drops.alerts, 0);
    }

    #[test]
    fn snapshot_carries_status_fields() {
        let mut s = open_status();
        s.reasons = vec!["BPF-LSM missing".into()];
        s.drops = Drops {
            exec: 1,
            exit: 2,
            policy_match: 3,
            scratch_miss: 4,
            tgid_map_full: 5,
            fork: 6,
            argv_truncated: 7,
            guard_scan_incomplete: 8,
            guard_argv_unreadable: 9,
            ancestor_walk_truncated: 10,
            dir_walk_truncated: 11,
            file_change: 12,
            record_only_limited: 14,
            seq_gap: 13,
            exec_skipped: 15,
            fork_skipped: 16,
            exit_skipped: 17,
        };
        s.policy.generation = 9;
        let snap = snapshot_from_status(&s, (400, 3), vec!["x".into()], Enforce::Off);
        assert_eq!(snap.tier, "T2");
        assert_eq!(snap.tier_reasons, ["BPF-LSM missing"]);
        assert_eq!(snap.hooks_attached, ["sched_process_exec", "file_open"]);
        assert_eq!(
            snap.kernel_drops,
            KernelDrops {
                exec: 1,
                exit: 2,
                policy_match: 3,
                scratch_miss: 4,
                tgid_map_full: 5,
                fork: 6,
                argv_truncated: 7,
                guard_scan_incomplete: 8,
                guard_argv_unreadable: 9,
                ancestor_walk_truncated: 10,
                dir_walk_truncated: 11,
                file_change: 12,
                record_only_limited: 14,
                seq_gap: 13,
                exec_skipped: 15,
                fork_skipped: 16,
                exit_skipped: 17,
            }
        );
        assert_eq!((snap.seeded, snap.seed_fixups), (400, 3));
        assert_eq!(snap.catalogue_unmatchable, ["x"]);
        assert_eq!(snap.policy_generation, 9);
        assert_eq!((snap.scan_backlog, snap.skipped_by_size), (None, None));
        assert!(snap.objects.is_empty());
    }

    /// Rulings item 11: `inode_create` is a substring of its twin's name
    /// `security_inode_create`, so the reason is found by exact hook name.
    /// A status file from before `hook_reasons` still gets the substring
    /// match (the test below).
    #[test]
    fn failed_hook_reason_is_looked_up_by_exact_name() {
        let mut s = open_status();
        s.hooks_failed = vec!["inode_create".into(), "security_inode_create".into()];
        let twin = "security_inode_create: EINVAL; policy matches are not reported";
        let lsm = "verifier rejected inode_create: boom; optional inode_create hook \
                   inode_create is not attached (tier unchanged)";
        // The twin's line comes first and contains the LSM hook's name.
        s.reasons = vec![twin.into(), lsm.into()];
        s.hook_reasons = vec![
            ("security_inode_create".into(), twin.into()),
            ("inode_create".into(), lsm.into()),
        ];
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.hooks_failed[0].hook, "inode_create");
        assert_eq!(snap.hooks_failed[0].reason, lsm);
        assert_eq!(snap.hooks_failed[1].hook, "security_inode_create");
        assert_eq!(snap.hooks_failed[1].reason, twin);

        // An older daemon's file reads back with no `hook_reasons`.
        let json = serde_json::to_value(Status::default()).unwrap();
        assert!(json.get("hook_reasons").is_none(), "omitted while empty");
        let old: Status = serde_json::from_value(json).unwrap();
        assert!(old.hook_reasons.is_empty());
    }

    #[test]
    fn failed_hook_gets_its_reason_and_stays_degraded() {
        let mut s = open_status();
        s.hooks_failed = vec!["file_open".into(), "bprm".into()];
        s.reasons = vec!["attach file_open: EPERM; running as T1".into()];
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.hooks_failed[0].hook, "file_open");
        assert!(snap.hooks_failed[0].reason.contains("EPERM"));
        assert!(!snap.hooks_failed[1].reason.is_empty(), "honest fallback");

        // The failure is not new on later events, yet the status stays
        // degraded (a persistent failed hook is never green).
        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        assert_eq!(
            cov(&t.tick(snap.clone()).unwrap()).status,
            CoverageStatus::Degraded
        );
        advance(&c, 60);
        assert_eq!(cov(&t.tick(snap).unwrap()).status, CoverageStatus::Degraded);
    }

    #[test]
    fn clock_stepped_backwards_still_emits() {
        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        assert!(t.tick(t2()).is_some());
        advance(&c, -3600);
        assert!(t.tick(t2()).is_some());
    }

    #[test]
    fn emitter_holds_event_when_queue_is_full_then_delivers() {
        let (tx, rx) = sync_channel::<Event>(1);
        tx.try_send(Event::coverage(
            t0(),
            trueroot_events::EventId::new_at(t0()),
            Coverage::default(),
        ))
        .unwrap();
        let c = clock();
        let mut em =
            CoverageEmitter::new(CoverageTracker::new(INTERVAL, c.clone()), Some(tx), None);
        em.tick(t2());
        assert!(em.has_pending(), "full queue keeps the event");
        rx.recv().unwrap();
        advance(&c, 1);
        em.tick(t2()); // tracker is not due; the pending event is retried
        assert!(!em.has_pending());
        let e = rx.try_recv().expect("the held event arrived");
        assert_eq!(e.event.action, "coverage");
        assert_eq!(cov(&e).tier, "T2");
    }

    /// `after_crash` and the status of the events that arrive, one a minute, once
    /// the queue has room again. Until then the first event waited in vain, and
    /// `snap(1)` and `snap(2)` each made another one due.
    fn after_waiting(snap: impl Fn(u64) -> Snapshot) -> Vec<(bool, CoverageStatus)> {
        let (tx, rx) = sync_channel::<Event>(1);
        tx.try_send(Event::coverage(
            t0(),
            trueroot_events::EventId::new_at(t0()),
            Coverage::default(),
        ))
        .unwrap();
        let c = clock();
        let mut em =
            CoverageEmitter::new(CoverageTracker::new(INTERVAL, c.clone()), Some(tx), None);
        for n in 0..3 {
            em.tick(snap(n));
            assert!(em.has_pending(), "full queue keeps the event");
            assert!(!em.crash_said(), "nobody has it yet");
            advance(&c, 1);
        }
        rx.recv().unwrap();
        let mut seen = Vec::new();
        for _ in 0..3 {
            em.tick(snap(2));
            seen.extend(rx.try_iter().map(|e| (cov(&e).after_crash, cov(&e).status)));
            assert!(em.crash_said());
            advance(&c, 60);
        }
        seen
    }

    const SAID_ONCE: [(bool, CoverageStatus); 3] = [
        (true, CoverageStatus::Degraded),
        (false, CoverageStatus::Partial),
        (false, CoverageStatus::Partial),
    ];

    #[test]
    fn a_crash_is_said_although_a_later_event_replaced_the_first() {
        let seen = after_waiting(|scratch_miss| Snapshot {
            after_crash: true,
            kernel_drops: KernelDrops {
                scratch_miss,
                ..KernelDrops::default()
            },
            ..t2()
        });
        assert_eq!(seen, SAID_ONCE);
    }

    /// A new policy generation is no loss: an event for it alone is `partial`.
    #[test]
    fn a_replaced_event_leaves_its_degraded_to_the_next() {
        let seen = after_waiting(|policy_generation| Snapshot {
            after_crash: true,
            policy_generation,
            ..t2()
        });
        assert_eq!(seen, SAID_ONCE);
    }

    #[test]
    fn a_crash_is_not_said_without_a_crash_or_a_sink() {
        let said = |after_crash, events, store| {
            let mut em =
                CoverageEmitter::new(CoverageTracker::new(INTERVAL, clock()), events, store);
            em.tick(Snapshot {
                after_crash,
                ..t2()
            });
            em.crash_said()
        };
        let (tx, _rx) = sync_channel::<Event>(2);
        assert!(said(true, Some(tx.clone()), None));
        assert!(!said(false, Some(tx), None));
        assert!(!said(true, None, None), "neither a pipeline nor a store");
        let dir = tempfile::tempdir().unwrap();
        let store = trueroot::store::Store::open(
            StoreConfig {
                dir: dir.path().join("store"),
                retention_days: 30,
                max_bytes: u64::MAX,
            },
            clock(),
        )
        .unwrap();
        let refuses = store.handle();
        drop(store);
        assert!(!said(true, None, Some(refuses)), "the store took nothing");
    }

    #[test]
    fn a_replaced_event_does_not_make_tier_tx_degraded() {
        let seen = after_waiting(|n| Snapshot {
            after_crash: true,
            tier: if n == 0 { "T2" } else { "Tx" }.into(),
            ..t2()
        });
        assert_eq!(seen[0], (true, CoverageStatus::None));
    }

    #[test]
    fn emitter_falls_back_to_the_store_when_the_pipeline_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let c = clock();
        let store = trueroot::store::Store::open(
            StoreConfig {
                dir: dir.path().join("store"),
                retention_days: 30,
                max_bytes: u64::MAX,
            },
            c.clone(),
        )
        .unwrap();
        let (tx, rx) = sync_channel::<Event>(1);
        drop(rx);
        let mut em = CoverageEmitter::new(
            CoverageTracker::new(INTERVAL, c),
            Some(tx),
            Some(store.handle()),
        )
        .with_identity(trueroot::identity::Identity::load(dir.path(), dir.path()));
        em.tick(Snapshot {
            after_crash: true,
            ..t2()
        });
        assert!(!em.has_pending() && em.crash_said());
        store.flush();
        let dir_reader = trueroot::store::StoreReader::from_config(&Config {
            state_dir: dir.path().to_owned(),
            ..Config::default()
        })
        .unwrap();
        let e = dir_reader.latest_coverage().unwrap().expect("stored");
        assert_eq!(cov(&e).tier, "T2");
        // This path does not pass the pipeline, which stamps the others.
        let host = e.host.as_ref().unwrap();
        assert!(!host.name.is_empty() && !host.id.is_empty());
        assert!(host.os.is_some() && host.architecture.is_some());
        assert_eq!(e.agent.as_ref().unwrap().r#type, "trueroot");
        assert!(cov(&e).resources.unwrap().open_files > 0);
    }

    /// Task 13 hand-off: after a policy apply, the snapshot (and so the
    /// event) carries that policy's objects. `enforce` is clamped to
    /// `audit`, with the reason, when enforcement is off or the tier cannot
    /// enforce (below T2: no BPF-LSM, only the audit fallback hook).
    #[test]
    fn snapshot_carries_applied_policy_objects_with_enforce_clamped() {
        use trueroot::policy_maps::{
            MemBackend, PENDING, PolicyNames, PolicyRuntime, SHIPPED, policy_dir,
        };

        let state = tempfile::tempdir().unwrap();
        let locked = state.path().join("locked");
        std::fs::write(&locked, b"").unwrap();
        let src = format!(
            "{SHIPPED}\n[[object_class]]\nid = \"locked\"\nhook = \"file_open\"\npaths = [\"{}\"]\n\n\
             [[rule]]\nid = \"enforce.locked\"\nobject_class = \"locked\"\ntags = [\"AGENT\"]\n\
             action = \"deny\"\nmode = \"enforce\"\n",
            locked.display()
        );
        let mut rt = PolicyRuntime::new(
            MemBackend::default(),
            PolicyNames::default(),
            state.path(),
            trueroot_common::net::DnsHashKey { k0: 1, k1: 2 },
        );
        rt.start();
        let started = rt.status().lock().unwrap().generation;
        let dir = policy_dir(state.path());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(PENDING), &src).unwrap();
        rt.reload_pending();
        let applied = rt.object_coverage().to_vec();
        let state_of = |objs: &[ObjectCoverage], id: &str| {
            objs.iter().find(|o| o.class == id).cloned().unwrap()
        };
        assert_eq!(state_of(&applied, "locked").state, ObjectState::Enforce);

        let mut s = open_status();
        s.policy = rt.status().lock().unwrap().clone();
        assert_ne!(
            s.policy.generation, started,
            "the apply moved the generation"
        );

        // Enforcing at T2: the applied objects, verbatim, reach the event.
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Armed);
        assert_eq!(snap.objects, applied);
        assert_eq!(snap.policy_generation, s.policy.generation);
        let e = CoverageTracker::new(INTERVAL, clock()).tick(snap).unwrap();
        assert_eq!(cov(&e).objects, applied);

        // enforce_enabled = false: enforce reads audit and says why; the
        // audit-only canary is untouched.
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        let l = state_of(&snap.objects, "locked");
        assert_eq!(l.state, ObjectState::Audit);
        assert!(l.reason.contains("enforce_enabled = false"), "{l:?}");
        assert_eq!(
            state_of(&snap.objects, "trueroot-canary"),
            state_of(&applied, "trueroot-canary")
        );

        // Below T2 the tier cannot enforce, whatever the config says.
        s.tier = "T1".into();
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Armed);
        let l = state_of(&snap.objects, "locked");
        assert_eq!(l.state, ObjectState::Audit);
        assert!(l.reason.contains("T1"), "{l:?}");

        // A rejected apply keeps the last successful apply's generation and
        // objects: the event never reports a policy the kernel does not hold.
        std::fs::write(dir.join(PENDING), "[[rule]\nid=").unwrap();
        rt.reload_pending();
        let after = rt.status().lock().unwrap().clone();
        assert!(after.last_error.is_some(), "the rejection is reported");
        assert_eq!(
            (after.generation, &after.objects),
            (s.policy.generation, &applied)
        );
    }

    fn record() -> TamperRecord {
        TamperRecord {
            kinds: vec![Tamper::LinksReplaced],
            at: t0() + jiff::SignedDuration::from_secs(1),
        }
    }

    /// Fix round 1 (I2): the tamper reaches the snapshot through the status,
    /// like every other field, and the latest one outlives the repair.
    #[test]
    fn tamper_flows_from_status_and_outlives_the_repair() {
        let mut s = open_status();
        s.tamper = vec![Tamper::LinksReplaced];
        s.last_tamper = Some(record());
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Off);
        assert_eq!(snap.tamper, [Tamper::LinksReplaced]);
        assert_eq!(snap.last_tamper, Some(record()));

        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        let e = t.tick(snap).expect("first tick");
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        assert_eq!(cov(&e).last_tamper, Some(record()));

        // Re-pinned: this heartbeat is clean, the record stays.
        s.tamper.clear();
        advance(&c, 60);
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .expect("periodic");
        assert!(cov(&e).tamper.is_empty());
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
        assert_eq!(cov(&e).last_tamper, Some(record()));
    }

    /// `status.json` view: the fields appear when set, are absent when not,
    /// and a file from an older daemon still parses.
    #[test]
    fn status_json_shows_the_latest_tamper() {
        let mut s = open_status();
        let v = serde_json::to_value(&s).unwrap();
        assert!(
            v.get("tamper").is_none() && v.get("last_tamper").is_none(),
            "{v}"
        );
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("store");
        assert_eq!(
            serde_json::from_value::<Status>(old).unwrap().last_tamper,
            None
        );

        s.tamper = vec![Tamper::LinksReplaced];
        s.last_tamper = Some(record());
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["tamper"], serde_json::json!(["links_replaced"]));
        assert_eq!(
            v["last_tamper"],
            serde_json::json!({"kinds": ["links_replaced"], "at": "2026-11-24T12:00:01Z"})
        );
        assert_eq!(serde_json::from_value::<Status>(v).unwrap(), s);
    }

    /// Text `trueroot coverage` view.
    #[test]
    fn coverage_text_shows_the_latest_tamper() {
        let mut s = open_status();
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        let text = trueroot::cli::coverage::render(&e);
        assert!(text.contains("  last tamper:          (none)\n"), "{text}");

        s.last_tamper = Some(record());
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Off))
            .unwrap();
        let text = trueroot::cli::coverage::render(&e);
        assert!(
            text.contains("  last tamper:          links_replaced at 2026-11-24T12:00:01Z\n"),
            "{text}"
        );
    }

    fn enforce_class(id: &str) -> ObjectCoverage {
        ObjectCoverage {
            class: id.into(),
            state: ObjectState::Enforce,
            reason: "enforce-mode deny rule".into(),
        }
    }

    #[test]
    fn the_applied_policys_rule_signatures_are_in_the_snapshot() {
        let mut s = open_status();
        s.policy.watched = vec!["0a".into()];
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Armed);
        assert_eq!(snap.watched, ["0a"]);
    }

    /// A class reads `audit` when a hook it listens on is not attached
    /// (only that hook's fentry twin runs, which cannot deny); a class on
    /// other hooks keeps `enforce`.
    #[test]
    fn class_on_a_failed_hook_reads_audit_with_the_hook_in_the_reason() {
        let mut s = open_status();
        s.hooks_failed = vec!["inode_create".into()];
        s.policy.objects = vec![enforce_class("keys"), enforce_class("rc")];
        s.policy.class_hooks = vec![
            ("keys".into(), vec!["file_open".into()]),
            (
                "rc".into(),
                vec!["file_write".into(), "inode_create".into()],
            ),
        ];
        let snap = snapshot_from_status(&s, (0, 0), vec![], Enforce::Armed);
        assert_eq!(snap.objects[0], enforce_class("keys"));
        assert_eq!(
            snap.objects[1],
            ObjectCoverage {
                class: "rc".into(),
                state: ObjectState::Audit,
                reason: "enforce rule, audited only on inode_create: hook not attached".into(),
            }
        );
    }

    /// An ACL change is an xattr change to the policy, so a class on the
    /// xattr hooks is not enforced while the kernel's ACL hook is not
    /// attached.
    #[test]
    fn failed_acl_hook_clamps_a_class_on_the_xattr_hook() {
        for (failed, hook) in [
            ("inode_set_acl", "inode_setxattr"),
            ("inode_remove_acl", "inode_removexattr"),
        ] {
            let clamp = |listens: &str| {
                clamp_objects(
                    &[enforce_class("keys")],
                    "T2",
                    Enforce::Armed,
                    &[failed.into()],
                    &[("keys".into(), vec![listens.into()])],
                )
                .remove(0)
            };
            let c = clamp(hook);
            assert_eq!(c.state, ObjectState::Audit);
            assert_eq!(
                c.reason,
                format!("enforce rule, audited only on {failed}: hook not attached")
            );
            assert_eq!(clamp("inode_create").state, ObjectState::Enforce);
        }
    }

    #[test]
    fn boot_fallback_clamp_names_the_count() {
        let mut s = open_status();
        s.policy.objects = vec![enforce_class("keys")];
        let snap =
            snapshot_from_status(&s, (0, 0), vec![], Enforce::BootFallback { unconfirmed: 3 });
        assert_eq!(snap.objects[0].state, ObjectState::Audit);
        assert_eq!(
            snap.objects[0].reason,
            "enforce rule, audited only: boot assessment fallback after 3 unconfirmed boots"
        );
    }

    /// The directory-walk counter flows from the status into the event and
    /// reads `degraded` when it grows.
    #[test]
    fn dir_walk_truncated_degrades() {
        let mut s = open_status();
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Armed))
            .unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
        s.drops.dir_walk_truncated = 2;
        let e = t
            .tick(snapshot_from_status(&s, (0, 0), vec![], Enforce::Armed))
            .expect("a new drop emits at once");
        assert_eq!(cov(&e).kernel_drops.dir_walk_truncated, 2);
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        let text = trueroot::cli::coverage::render(&e);
        assert!(text.contains("dir_walk_truncated 2"), "{text}");
    }

    #[test]
    fn emitter_with_no_sinks_does_not_panic_or_hold() {
        let mut em = CoverageEmitter::new(CoverageTracker::new(INTERVAL, clock()), None, None);
        em.tick(t2());
        assert!(!em.has_pending());
    }

    // ---- the antivirus scanner in coverage (W2 Task 11) -----------------

    /// A T2 status with a scanner in `state`, every counter zero.
    fn av_status(state: &str) -> Status {
        let mut s = open_status();
        s.scanner = Some(ScannerStatus {
            state: state.into(),
            ..ScannerStatus::default()
        });
        s
    }

    fn scanner(s: &mut Status) -> &mut ScannerStatus {
        s.scanner.as_mut().unwrap()
    }

    fn snap(s: &Status) -> Snapshot {
        snapshot_from_status(s, (0, 0), vec![], Enforce::Off)
    }

    /// Review focus 5: a scanner that is off is absent, not zero.
    #[test]
    fn coverage_fields_absent_when_av_off() {
        let sn = snap(&open_status());
        assert_eq!((sn.scan_backlog, sn.skipped_by_size), (None, None));
        assert_eq!(
            (sn.scanner_state.as_deref(), sn.scanner_degraded),
            (None, 0)
        );
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t.tick(sn).unwrap();
        let v = serde_json::to_value(&e).unwrap();
        let c = &v["lineage"]["coverage"];
        assert!(c.get("scan_backlog").is_none(), "{c}");
        assert!(c.get("skipped_by_size").is_none(), "{c}");
        // O-4: the text says the antivirus is off; nothing failed.
        let text = trueroot::cli::coverage::render(&e);
        assert!(
            text.contains("  antivirus:            disabled (kernel hook not attached)\n"),
            "{text}"
        );
        assert!(text.contains("  failed hooks:         (none)\n"), "{text}");
    }

    #[test]
    fn coverage_fields_some_zero_when_av_on() {
        let sn = snap(&av_status("running"));
        assert_eq!((sn.scan_backlog, sn.skipped_by_size), (Some(0), Some(0)));
        assert_eq!(sn.scanner_state.as_deref(), Some("running"));
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t.tick(sn).unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
        let v = serde_json::to_value(&e).unwrap();
        let c = &v["lineage"]["coverage"];
        assert_eq!(c["scan_backlog"], 0, "{c}");
        assert_eq!(c["skipped_by_size"], 0, "{c}");
        let text = trueroot::cli::coverage::render(&e);
        assert!(!text.contains("antivirus:"), "{text}");
    }

    #[test]
    fn skipped_by_size_rise_emits_at_once_not_degraded() {
        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        let mut s = av_status("running");
        assert!(t.tick(snap(&s)).is_some());
        advance(&c, 1);
        assert!(t.tick(snap(&s)).is_none(), "nothing changed");
        advance(&c, 1);
        scanner(&mut s).skipped_by_size = 1;
        scanner(&mut s).unscanned.size = 1;
        let e = t.tick(snap(&s)).expect("a rise emits at once");
        assert_eq!(cov(&e).skipped_by_size, Some(1));
        assert_eq!(
            cov(&e).status,
            CoverageStatus::Partial,
            "a size skip is by design"
        );
        advance(&c, 1);
        assert!(t.tick(snap(&s)).is_none(), "the same count is quiet");
    }

    #[test]
    fn scan_backlog_emits_when_it_leaves_or_reaches_zero() {
        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        let mut s = av_status("running");
        assert!(t.tick(snap(&s)).is_some());
        advance(&c, 1);
        scanner(&mut s).backlog = 5;
        assert_eq!(cov(&t.tick(snap(&s)).unwrap()).scan_backlog, Some(5));
        advance(&c, 1);
        scanner(&mut s).backlog = 9;
        assert!(t.tick(snap(&s)).is_none(), "non-zero to non-zero waits");
        advance(&c, 1);
        scanner(&mut s).backlog = 0;
        assert_eq!(cov(&t.tick(snap(&s)).unwrap()).scan_backlog, Some(0));
    }

    /// Every counter of files that should have had a verdict and got none.
    #[test]
    fn worker_crash_rise_is_degraded() {
        type Bump = fn(&mut ScannerStatus);
        let bumps: [(&str, Bump); 9] = [
            ("timeout", |x| x.unscanned.timeout += 1),
            ("worker_crash", |x| x.unscanned.worker_crash += 1),
            ("io_error", |x| x.unscanned.io_error += 1),
            ("queue_overflow", |x| x.unscanned.queue_overflow += 1),
            ("down", |x| x.unscanned.down += 1),
            ("kernel_record_drops", |x| {
                x.unscanned.kernel_record_drops += 1;
            }),
            ("unresolved", |x| x.unscanned.unresolved += 1),
            ("quarantine.failed", |x| x.quarantine.failed += 1),
            ("quarantine.unsettled", |x| x.quarantine.unsettled += 1),
        ];
        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        let mut s = av_status("running");
        assert_eq!(
            cov(&t.tick(snap(&s)).unwrap()).status,
            CoverageStatus::Partial
        );
        for (name, bump) in bumps {
            advance(&c, 1);
            bump(scanner(&mut s));
            let e = t
                .tick(snap(&s))
                .unwrap_or_else(|| panic!("{name}: a rise emits at once"));
            assert_eq!(cov(&e).status, CoverageStatus::Degraded, "{name}");
            advance(&c, 1);
            assert!(t.tick(snap(&s)).is_none(), "{name}: same count is quiet");
        }
        // Not new any more at the next periodic event.
        advance(&c, 60);
        assert_eq!(
            cov(&t.tick(snap(&s)).unwrap()).status,
            CoverageStatus::Partial
        );
        // By design, not a loss: these three never degrade.
        for bump in [
            (|x| x.unscanned.size += 1) as fn(&mut ScannerStatus),
            |x| x.unscanned.fs += 1,
            |x| x.unscanned.vanished += 1,
        ] {
            bump(scanner(&mut s));
        }
        assert_eq!(snap(&s).scanner_degraded, 9);
    }

    /// Review focus 5: a scanner that is down never reads as healthy.
    #[test]
    fn scanner_down_is_degraded_every_tick() {
        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        let s = av_status("down");
        for _ in 0..3 {
            let e = t.tick(snap(&s)).expect("first tick, then each interval");
            assert_eq!(cov(&e).status, CoverageStatus::Degraded);
            advance(&c, 60);
        }
    }

    #[test]
    fn scanner_state_change_emits_at_once() {
        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        let mut s = av_status("starting");
        assert!(t.tick(snap(&s)).is_some());
        advance(&c, 1);
        scanner(&mut s).state = "running".into();
        let e = t.tick(snap(&s)).expect("starting to running");
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
        advance(&c, 1);
        scanner(&mut s).state = "down".into();
        let e = t.tick(snap(&s)).expect("running to down");
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        advance(&c, 1);
        scanner(&mut s).state = "running".into();
        let e = t.tick(snap(&s)).expect("down to running");
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
    }

    /// Fewer rules than imported: reported at once, with the names, and
    /// `degraded` for as long as it lasts.
    #[test]
    fn lost_rule_files_are_degraded_and_named() {
        let c = clock();
        let mut t = CoverageTracker::new(INTERVAL, c.clone());
        let mut s = av_status("running");
        assert_eq!(
            cov(&t.tick(snap(&s)).unwrap()).status,
            CoverageStatus::Partial
        );
        advance(&c, 1);
        scanner(&mut s).rules_missing = vec!["a".into(), "b".into()];
        for _ in 0..2 {
            let e = t.tick(snap(&s)).expect("at once, then each interval");
            assert_eq!(cov(&e).status, CoverageStatus::Degraded);
            assert_eq!(cov(&e).tier_reasons, ["antivirus rule files missing: a, b"]);
            advance(&c, 60);
        }
        scanner(&mut s).rules_missing.clear();
        scanner(&mut s).rules_damaged = vec!["a".into(), "b".into()];
        for _ in 0..2 {
            let e = t.tick(snap(&s)).expect("at once, then each interval");
            assert_eq!(cov(&e).status, CoverageStatus::Degraded);
            assert_eq!(cov(&e).tier_reasons, ["antivirus rule files damaged: a, b"]);
            advance(&c, 60);
        }
        scanner(&mut s).rules_damaged.clear();
        let e = t.tick(snap(&s)).expect("the interval");
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
    }

    #[test]
    fn av_gaps_listed_only_when_av_on() {
        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t.tick(snap(&open_status())).unwrap();
        assert_eq!(cov(&e).permanent_gaps, PERMANENT_GAPS);

        let mut t = CoverageTracker::new(INTERVAL, clock());
        let e = t.tick(snap(&av_status("running"))).unwrap();
        let gaps = &cov(&e).permanent_gaps;
        assert_eq!(gaps.len(), PERMANENT_GAPS.len() + AV_PERMANENT_GAPS.len());
        assert_eq!(gaps[..PERMANENT_GAPS.len()], *PERMANENT_GAPS);
        assert_eq!(gaps[PERMANENT_GAPS.len()..], *AV_PERMANENT_GAPS);
        assert_eq!(AV_PERMANENT_GAPS.len(), 5);
        assert!(gaps.iter().any(|g| g.contains("archives")));
        assert!(gaps.iter().any(|g| g.contains("av_max_scan_bytes")));
    }
}

/// W5 Task 6: response state in coverage.
mod response {
    use super::*;
    use trueroot::coverage::{
        Enforce, RESPONSE_GAP_NO_CLOSURE, inheritance_gap, response_gaps, snapshot_from_status,
    };
    use trueroot::status::{IsoStatus, MarkStatus, Status};
    use trueroot_events::{IsolationCoverage, ResponseCoverage};

    fn with(r: ResponseCoverage) -> Snapshot {
        Snapshot {
            response: Some(r),
            ..t2()
        }
    }

    fn mark(mode: &str) -> MarkStatus {
        MarkStatus {
            session: "e-1-2".into(),
            mode: mode.into(),
            until_boot_ns: 70_000_000_000,
            ..MarkStatus::default()
        }
    }

    #[test]
    fn response_absent_while_idle_and_present_with_a_mark() {
        let mut st = Status {
            tier: "T2".into(),
            ..Status::default()
        };
        st.response.closure = "full".into();
        st.response.freeze = "available".into();
        let sn = snapshot_from_status(&st, (0, 0), vec![], Enforce::Off);
        assert_eq!(sn.response, None);
        let (mut t, clock) = tracker();
        let v = serde_json::to_value(t.tick(sn).unwrap()).unwrap();
        assert!(v["lineage"]["coverage"].get("response").is_none(), "{v}");

        st.heartbeat_ns = 10_000_000_000;
        st.response.marks = vec![mark("doom"), mark("hold"), mark("hold")];
        st.response.isolation = Some(IsoStatus {
            mode: "enforce".into(),
            until_boot_ns: 3_610_000_000_000,
            state: "active".into(),
            gaps: vec!["forwarded".into()],
            ..IsoStatus::default()
        });
        let sn = snapshot_from_status(&st, (0, 0), vec![], Enforce::Off);
        assert_eq!(
            sn.response,
            Some(ResponseCoverage {
                doomed: 1,
                held: 2,
                isolation: Some(IsolationCoverage {
                    mode: "enforce".into(),
                    lease_remaining_s: 3600,
                    state: "active".into(),
                    gaps: vec!["forwarded".into()],
                }),
                ..ResponseCoverage::default()
            })
        );
        advance(&clock, 1);
        let e = t.tick(sn).expect("a new mark emits at once");
        assert_eq!(cov(&e).response.as_ref().unwrap().held, 2);
    }

    #[test]
    fn kill_pending_reads_degraded() {
        let (mut t, _) = tracker();
        let e = t
            .tick(with(ResponseCoverage {
                doomed: 1,
                kill_pending: 1,
                ..ResponseCoverage::default()
            }))
            .unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        let (mut t, _) = tracker();
        let e = t
            .tick(with(ResponseCoverage {
                doomed: 1,
                ..ResponseCoverage::default()
            }))
            .unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
    }

    #[test]
    fn new_thaw_reads_degraded_for_one_tick() {
        let (mut t, clock) = tracker();
        let held = |thawed| {
            with(ResponseCoverage {
                held: 1,
                thawed,
                ..ResponseCoverage::default()
            })
        };
        assert_eq!(
            cov(&t.tick(held(0)).unwrap()).status,
            CoverageStatus::Partial
        );
        advance(&clock, 1);
        let e = t.tick(held(1)).expect("a new thaw emits at once");
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
        advance(&clock, 61);
        let e = t.tick(held(1)).expect("periodic");
        assert_eq!(cov(&e).status, CoverageStatus::Partial);
    }

    #[test]
    fn not_frozen_reads_degraded() {
        let (mut t, _) = tracker();
        let e = t
            .tick(with(ResponseCoverage {
                held: 1,
                not_frozen: 2,
                ..ResponseCoverage::default()
            }))
            .unwrap();
        assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    }

    #[test]
    fn isolation_not_active_reads_degraded() {
        let iso = |state: &str| {
            with(ResponseCoverage {
                isolation: Some(IsolationCoverage {
                    mode: "enforce".into(),
                    lease_remaining_s: 10,
                    state: state.into(),
                    gaps: vec![],
                }),
                ..ResponseCoverage::default()
            })
        };
        let (mut t, _) = tracker();
        assert_eq!(
            cov(&t.tick(iso("active")).unwrap()).status,
            CoverageStatus::Partial
        );
        let (mut t, _) = tracker();
        assert_eq!(
            cov(&t.tick(iso("state_lost")).unwrap()).status,
            CoverageStatus::Degraded
        );
    }

    #[test]
    fn response_change_emits_immediately() {
        let (mut t, clock) = tracker();
        assert!(t.tick(t2()).is_some());
        advance(&clock, 1);
        assert!(t.tick(t2()).is_none());
        advance(&clock, 1);
        let doomed = with(ResponseCoverage {
            doomed: 1,
            ..ResponseCoverage::default()
        });
        assert!(t.tick(doomed.clone()).is_some(), "a mark appeared");
        advance(&clock, 1);
        assert!(t.tick(doomed).is_none(), "unchanged");
        advance(&clock, 1);
        assert!(t.tick(t2()).is_some(), "the mark went away");
        // A lease counting down is not a change.
        let iso = |s| {
            with(ResponseCoverage {
                isolation: Some(IsolationCoverage {
                    mode: "enforce".into(),
                    lease_remaining_s: s,
                    state: "active".into(),
                    gaps: vec![],
                }),
                ..ResponseCoverage::default()
            })
        };
        advance(&clock, 1);
        assert!(t.tick(iso(100)).is_some());
        advance(&clock, 1);
        assert!(t.tick(iso(99)).is_none());
    }

    #[test]
    fn gaps_below_t2_and_without_cgroup2() {
        const B_CG: &str = "freeze unavailable: cgroup v2 is not mounted at /sys/fs/cgroup";
        let a = RESPONSE_GAP_NO_CLOSURE.to_owned();
        // T2, both hooks.
        assert!(response_gaps("T2", "full", "available").is_empty());
        // T2, resp_bprm failed.
        assert!(response_gaps("T2", "fork_only", "available").is_empty());
        // T2, resp_task_alloc failed; T1; T0 lockdown.
        for tier in ["T2", "T1", "T0"] {
            assert_eq!(response_gaps(tier, "none", "available"), vec![a.clone()]);
        }
        // T0, no cgroup v2.
        assert_eq!(
            response_gaps(
                "T0",
                "none",
                "unavailable: cgroup v2 is not mounted at /sys/fs/cgroup"
            ),
            vec![a.clone(), B_CG.to_owned()]
        );
        // Not in the initial cgroup namespace, at T2 with closure.
        assert_eq!(
            response_gaps(
                "T2",
                "full",
                "unavailable: daemon is not in the initial cgroup namespace"
            ),
            vec!["freeze unavailable: daemon is not in the initial cgroup namespace".to_owned()]
        );
        // Tx: coverage is `none` already; no response gap.
        assert!(response_gaps("Tx", "none", "unavailable: no sensor (Tx)").is_empty());
    }

    /// A host where only tracing programs write a new task's lineage says
    /// so, and names them; an LSM program on `task_alloc` closes the gap.
    #[test]
    fn inheritance_gap_without_an_lsm_program_on_task_alloc() {
        let list = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        for attached in [
            &["resp_task_alloc", "sched_process_fork"][..],
            &["inherit_task_alloc", "sched_process_fork"],
            &["inherit_task_alloc"],
        ] {
            assert_eq!(inheritance_gap("T2", &list(attached)), None, "{attached:?}");
        }
        let twin = inheritance_gap("T1", &list(&["security_task_alloc", "sched_process_fork"]))
            .expect("a gap with the twin");
        assert!(
            twin.contains("security_task_alloc, sched_process_fork") && twin.contains("skip"),
            "{twin}"
        );
        let alone = inheritance_gap("T0", &list(&["sched_process_fork"])).expect("a gap");
        assert!(alone.contains("(attached: sched_process_fork)"), "{alone}");
        let nothing = inheritance_gap("T2", &[]).expect("a gap with no writer");
        assert!(nothing.contains("(attached: none)"), "{nothing}");
        assert_eq!(inheritance_gap("Tx", &[]), None);
    }

    #[test]
    fn coverage_text_shows_response() {
        let (mut t, _) = tracker();
        let text = trueroot::cli::coverage::render(&t.tick(t2()).unwrap());
        assert!(!text.contains("response:"), "{text}");
        let (mut t, _) = tracker();
        let e = t
            .tick(with(ResponseCoverage {
                doomed: 1,
                held: 2,
                kill_pending: 1,
                isolation: Some(IsolationCoverage {
                    mode: "enforce".into(),
                    lease_remaining_s: 90,
                    state: "active".into(),
                    gaps: vec!["forwarded".into()],
                }),
                ..ResponseCoverage::default()
            }))
            .unwrap();
        let text = trueroot::cli::coverage::render(&e);
        for want in [
            "  response:             1 doomed, 2 held, 1 kill pending, 0 thawed, 0 not frozen\n",
            "  isolation:            enforce, active, 90s left; gaps forwarded\n",
        ] {
            assert!(text.contains(want), "{want:?} not in:\n{text}");
        }
    }

    #[test]
    fn response_gaps_reach_the_event() {
        let mut st = Status {
            tier: "T1".into(),
            ..Status::default()
        };
        st.response.freeze = "available".into();
        st.response.inheritance = vec!["sched_process_fork".into()];
        let sn = snapshot_from_status(&st, (0, 0), vec![], Enforce::Off);
        let inherit = inheritance_gap("T1", &st.response.inheritance).unwrap();
        assert_eq!(
            sn.response_gaps,
            vec![RESPONSE_GAP_NO_CLOSURE.to_owned(), inherit.clone()]
        );
        let (mut t, _) = tracker();
        let e = t.tick(sn).unwrap();
        assert_eq!(cov(&e).permanent_gaps.last(), Some(&inherit));
        assert!(
            cov(&e)
                .permanent_gaps
                .iter()
                .any(|g| g == RESPONSE_GAP_NO_CLOSURE)
        );
    }
}

/// A start that could not seed every running process leaves some of them
/// without their tags until they exec: `degraded`, with the reason.
#[test]
fn a_seeding_gap_reads_degraded() {
    use trueroot::coverage::{Enforce, snapshot_from_status};
    use trueroot::seed::SeedGaps;
    use trueroot::status::{Status, StoreStatus};
    let first = |gaps: SeedGaps| {
        let status = Status {
            tier: "T2".into(),
            reasons: gaps.reason().into_iter().collect(),
            store: StoreStatus {
                open: true,
                ..StoreStatus::default()
            },
            ..Status::default()
        };
        let (mut t, _clock) = tracker();
        t.tick(snapshot_from_status(&status, (0, 0), vec![], Enforce::Off))
            .expect("the first tick emits")
    };
    let e = first(SeedGaps {
        unreadable: 2,
        ..SeedGaps::default()
    });
    assert_eq!(cov(&e).status, CoverageStatus::Degraded);
    assert_eq!(
        cov(&e).tier_reasons,
        ["running processes were not all seeded: 2 could not be read"]
    );
    assert_ne!(
        cov(&first(SeedGaps::default())).status,
        CoverageStatus::Degraded
    );
}
