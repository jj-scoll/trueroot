//! Classifies every `status.json` leaf as loss, health or ignore.
//!
//! A workstream that adds a field to `trueroot::status` adds one line to
//! [`TABLE`]; `tests/bench_classify.rs` fails until it does.

use std::collections::BTreeMap;

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A counter of work the agent did not do; a rise makes a run `lossy`.
    Loss,
    /// A boolean that means loss while it equals `bad`.
    LossFlag {
        bad: bool,
    },
    /// Checked by [`delta`]; a failed check makes a run `invalid`.
    Health,
    Ignore,
}

/// Keyed by dotted path; an entry covers its path and everything under it.
pub const TABLE: &[(&str, Class)] = &[
    ("drops.exec", Class::Loss),
    ("drops.exit", Class::Loss),
    ("drops.policy_match", Class::Loss),
    ("drops.scratch_miss", Class::Loss),
    ("drops.tgid_map_full", Class::Loss),
    ("drops.fork", Class::Loss),
    ("drops.argv_truncated", Class::Loss),
    ("drops.guard_scan_incomplete", Class::Loss),
    ("drops.guard_argv_unreadable", Class::Loss),
    ("drops.ancestor_walk_truncated", Class::Loss),
    ("drops.dir_walk_truncated", Class::Loss),
    ("drops.file_change", Class::Loss),
    ("drops.record_only_limited", Class::Loss),
    ("drops.seq_gap", Class::Loss),
    ("drops.exec_skipped", Class::Loss),
    ("drops.fork_skipped", Class::Loss),
    ("drops.exit_skipped", Class::Loss),
    ("pipeline.decode_drops.truncated", Class::Loss),
    ("pipeline.decode_drops.unknown_kind", Class::Loss),
    ("pipeline.decode_drops.version", Class::Loss),
    ("pipeline.decode_drops.zero_start", Class::Loss),
    ("pipeline.sink_failures", Class::Loss),
    ("pipeline.live_evicted", Class::Loss),
    ("pipeline.queue_drops", Class::Loss),
    ("pipeline.queue_dropped_alerts", Class::Loss),
    ("pipeline.ecs.dropped_rate", Class::Loss),
    ("pipeline.ecs.dropped_full", Class::Loss),
    ("pipeline.ecs.dropped_closed", Class::Loss),
    ("pipeline.ecs.dropped_queue", Class::Loss),
    ("pipeline.ecs.dropped_coverage", Class::Loss),
    ("pipeline.ecs.stalled", Class::LossFlag { bad: true }),
    ("pipeline.ecs.write_errors", Class::Loss),
    ("pipeline.forward.dropped_rate", Class::Loss),
    ("pipeline.forward.dropped_full", Class::Loss),
    ("pipeline.forward.dropped_closed", Class::Loss),
    ("pipeline.forward.dropped_queue", Class::Loss),
    ("pipeline.forward.dropped_coverage", Class::Loss),
    ("pipeline.forward.stalled", Class::LossFlag { bad: true }),
    ("pipeline.forward.write_errors", Class::Loss),
    ("pipeline.sigma.dropped_input", Class::Loss),
    ("pipeline.sigma.eval_panics", Class::Loss),
    // Evaluation quality, not loss; listed as `Loss` only because its name
    // says "truncated" (`counters_named_like_losses_are_losses`). With
    // detection off, as in the bench, it is absent.
    ("pipeline.sigma.cmdline_maybe_truncated", Class::Loss),
    ("store.dropped_telemetry", Class::Loss),
    ("store.dropped_alerts", Class::Loss),
    ("store.dropped_coverage", Class::Loss),
    ("store.evicted_alerts", Class::Loss),
    ("store.degraded", Class::LossFlag { bad: true }),
    (
        "pipeline.ecs.last_write_full",
        Class::LossFlag { bad: true },
    ),
    ("store.open", Class::LossFlag { bad: false }),
    ("pipeline.ecs.open", Class::LossFlag { bad: false }),
    (
        "pipeline.forward.last_write_full",
        Class::LossFlag { bad: true },
    ),
    ("pipeline.forward.open", Class::LossFlag { bad: false }),
    ("pid", Class::Health),
    ("tier", Class::Health),
    ("pipeline.started", Class::Health),
    ("pipeline.alive", Class::Health),
    ("pipeline.sigma.alive", Class::Health),
    ("tamper", Class::Health),
    ("stuck", Class::Health),
    // Of a daemon before the run's. One that dies in the run changes `pid`.
    ("after_crash", Class::Ignore),
    // A missed canary already shows as `tamper: canary_missing`; its own
    // counters (late rounds under load, rtt) are not loss of work.
    ("canary", Class::Ignore),
    // Likewise `tamper: hook_starved`; the counters only grow with execs.
    ("cross_hook", Class::Ignore),
    // A filtered view already shows as `tamper`; a watch-list finding (a
    // tracer on a BPF function) is not loss of work.
    ("integrity", Class::Ignore),
    ("last_tamper", Class::Health),
    ("heartbeat_ns", Class::Ignore),
    ("reasons", Class::Ignore),
    ("kernel_check", Class::Ignore),
    ("hooks_attached", Class::Ignore),
    ("hooks_failed", Class::Ignore),
    ("hook_reasons", Class::Ignore),
    ("catalogue.entries", Class::Ignore),
    ("catalogue.unmatchable", Class::Ignore),
    // Programs there may lack a tag; no event is lost.
    ("catalogue.unanswered", Class::Ignore),
    ("policy.generation", Class::Ignore),
    ("policy.last_error", Class::Ignore),
    ("policy.rejected", Class::Ignore),
    ("policy.untagged_entries", Class::Ignore),
    ("policy.unanswered", Class::Ignore),
    ("pipeline.error", Class::Ignore),
    ("pipeline.clock_fallbacks", Class::Ignore),
    // A check that was skipped, not an event or a field that is missing.
    ("pipeline.parents_unchecked", Class::Ignore),
    ("pipeline.ecs.error", Class::Ignore),
    // The next two are recorded as cost, not as loss.
    ("pipeline.ecs.bytes", Class::Ignore),
    ("pipeline.ecs.chunks_deleted", Class::Ignore),
    ("pipeline.ecs.redacted", Class::Ignore),
    ("pipeline.forward.error", Class::Ignore),
    ("pipeline.forward.bytes", Class::Ignore),
    ("pipeline.forward.chunks_deleted", Class::Ignore),
    ("pipeline.forward.redacted", Class::Ignore),
    ("store.error", Class::Ignore),
    ("store.set_aside", Class::Ignore),
    ("store.corrupt_deleted", Class::Ignore),
    // The events lost in it are in the drop counters.
    ("store.gap", Class::Ignore),
    // Retention at work; the alerts lost to it early are `evicted_alerts`.
    ("store.days_deleted", Class::Ignore),
    // The file is still there. What finds no room for it is in the drop
    // counters.
    ("store.delete_errors", Class::Ignore),
    // The guard's configuration, not a loss: the policy decides it.
    ("launch_guard", Class::Ignore),
    // Self-protection's configuration: decided at start, not a loss.
    ("self_protection", Class::Ignore),
    // Configuration and the boot assessment's state, not a loss.
    ("enforcement", Class::Ignore),
    ("boot_assess", Class::Ignore),
    // Rule counts are configuration; `parent_miss` is evaluation quality.
    ("pipeline.sigma.rules_loaded", Class::Ignore),
    ("pipeline.sigma.rules_skipped", Class::Ignore),
    ("pipeline.sigma.rules_unsupported", Class::Ignore),
    ("pipeline.sigma.rules_failed", Class::Ignore),
    ("pipeline.sigma.load_error", Class::Ignore),
    ("pipeline.sigma.evaluated", Class::Ignore),
    ("pipeline.sigma.matches", Class::Ignore),
    ("pipeline.sigma.parent_miss", Class::Ignore),
    // Web burst alerts and the burst detector's attribution and cap.
    ("pipeline.sigma.web_bursts", Class::Ignore),
    ("pipeline.sigma.web_burst_unattributed", Class::Ignore),
    ("pipeline.sigma.web_burst_sessions_evicted", Class::Ignore),
    // The antivirus scanner (W2). A file that should have had a verdict and
    // got none is a loss; `size`, `fs` and `vanished` are skips by design
    // and fall under the last line with the rest of the section.
    ("scanner.unscanned.timeout", Class::Loss),
    ("scanner.unscanned.worker_crash", Class::Loss),
    ("scanner.unscanned.io_error", Class::Loss),
    ("scanner.unscanned.queue_overflow", Class::Loss),
    ("scanner.unscanned.down", Class::Loss),
    ("scanner.unscanned.kernel_record_drops", Class::Loss),
    ("scanner.unscanned.unresolved", Class::Loss),
    ("scanner.quarantine.failed", Class::Loss),
    ("scanner.quarantine.unsettled", Class::Loss),
    // A refused spool file is a CLI event that never reached the store.
    ("scanner.outbox.refused", Class::Loss),
    ("scanner.outbox.pending", Class::Ignore),
    ("scanner.state", Class::Health),
    ("scanner", Class::Ignore),
    // W3 file integrity. Absent while `fim_enabled` is false.
    ("fim.lost.ring_drop", Class::Loss),
    ("fim.lost.channel_full", Class::Loss),
    ("fim.lost.undecodable", Class::Loss),
    ("fim.lost.unresolved", Class::Loss),
    ("fim.lost.hasher_overflow", Class::Loss),
    ("fim.lost.changed_while_hashing", Class::Loss),
    ("fim.lost.mount_over", Class::Loss),
    ("fim.lost.watch_overflow", Class::Loss),
    ("fim.lost.rename_unfinished", Class::Loss),
    ("fim.lost.unfinished", Class::Loss),
    ("fim.watch_overflow", Class::Loss),
    ("fim.state_write_errors", Class::Loss),
    ("fim.truth_errors", Class::Loss),
    ("fim.baseline_ok", Class::LossFlag { bad: false }),
    ("fim.state", Class::Ignore),
    ("fim.capture", Class::Ignore),
    ("fim.close_observer", Class::Ignore),
    ("fim.mode", Class::Ignore),
    ("fim.watched_files", Class::Ignore),
    ("fim.watched_dirs", Class::Ignore),
    ("fim.dirty_roots", Class::Ignore),
    ("fim.hash_backlog", Class::Ignore),
    ("fim.oldest_settle_ms", Class::Ignore),
    ("fim.expired_opens", Class::Ignore),
    ("fim.hasher_bytes_per_s", Class::Ignore),
    ("fim.hasher_idle", Class::Ignore),
    ("fim.skipped_by_size", Class::Ignore),
    ("fim.unreadable", Class::Ignore),
    ("fim.too_deep", Class::Ignore),
    ("fim.entries_discarded", Class::Ignore),
    ("fim.noop", Class::Ignore),
    ("fim.repeats", Class::Ignore),
    ("fim.weak_accepts", Class::Ignore),
    ("fim.findings_open", Class::Ignore),
    ("fim.events", Class::Ignore),
    ("fim.scans", Class::Ignore),
    ("fim.watch_error", Class::Ignore),
    ("fim.truth_sources", Class::Ignore),
    ("fim.unwritten", Class::Ignore),
    ("fim.held", Class::Ignore),
    ("fim.baseline_head", Class::Ignore),
    ("fim.broken_finding", Class::Ignore),
    ("fim.last_reconcile", Class::Ignore),
    ("fim.last_request", Class::Ignore),
    // W4 (network). The loss counters are the ones coverage reports.
    ("net.kernel.ring_full", Class::Loss),
    ("net.kernel.flow_full", Class::Loss),
    ("net.kernel.dns_full", Class::Loss),
    ("net.kernel.dns_budget", Class::Loss),
    ("net.kernel.dns_truncated", Class::Loss),
    ("net.kernel.dns_malformed", Class::Loss),
    ("net.kernel.dns_busy", Class::Loss),
    ("net.kernel.dns_sock_full", Class::Loss),
    ("net.kernel.would_deny_lost", Class::Loss),
    ("net.user.unattributed", Class::Loss),
    ("net.user.name_table_evicted", Class::Loss),
    ("net.kernel.dns_untrusted_source", Class::Ignore),
    ("net.kernel.dns_no_query", Class::Ignore),
    ("net.kernel.dns_learned", Class::Ignore),
    ("net.kernel.egress_would_deny", Class::Ignore),
    ("net.kernel.egress_no_dns", Class::Ignore),
    ("net.kernel.conn_seen", Class::Ignore),
    ("net.kernel.send_seen", Class::Ignore),
    ("net.kernel.dns_seen", Class::Ignore),
    ("net.kernel.udp_connect_unspec", Class::Ignore),
    ("net.kernel.udp_send_unspec", Class::Ignore),
    // The next two are recorded as cost, not as loss.
    ("net.user.flow_rows_emitted", Class::Ignore),
    ("net.user.net_decode_ns", Class::Ignore),
    ("net.state", Class::Ignore),
    ("net.dns_learning", Class::Ignore),
    ("net.egress", Class::Ignore),
    ("net.resolver_grade", Class::Ignore),
    ("net.resolvers", Class::Ignore),
    ("net.unanswered", Class::Ignore),
    // W5: a live mark or isolation means the host is under a response
    // action: a measurement across one is not what it claims.
    ("response.marks", Class::Health),
    ("response.isolation", Class::Health),
    ("response.enabled", Class::Ignore),
    ("response.closure", Class::Ignore),
    ("response.freeze", Class::Ignore),
    ("response.inheritance", Class::Ignore),
    ("response.kill_pending", Class::Ignore),
    ("response.thawed", Class::Ignore),
    ("response.not_frozen", Class::Ignore),
    ("response.refused", Class::Ignore),
    ("response.fork_skipped", Class::Ignore),
    ("response.last", Class::Ignore),
];

/// Dotted paths of every leaf: objects are walked, everything else (numbers,
/// booleans, strings, arrays, `null`) is a leaf.
pub fn leaves(v: &Value) -> Vec<String> {
    fn walk(v: &Value, path: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    walk(child, &p, out);
                }
            }
            _ => out.push(path.to_owned()),
        }
    }
    let mut out = Vec::new();
    walk(v, "", &mut out);
    out
}

/// The class of the longest [`TABLE`] entry that covers `path`.
pub fn class_of(path: &str) -> Option<Class> {
    TABLE
        .iter()
        .filter(|(entry, _)| {
            path.strip_prefix(entry)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        })
        .max_by_key(|(entry, _)| entry.len())
        .map(|&(_, class)| class)
}

/// The value at a dotted path, `None` when any part is absent.
pub fn at<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |v, key| v.get(key))
}

/// What changed between two status snapshots around a timed region.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delta {
    /// Loss counters that rose, by path, with the rise.
    pub losses: BTreeMap<String, u64>,
    /// Loss flags in their bad state in `after`.
    pub flags: Vec<String>,
    /// Why the measurement is not what it claims.
    pub invalid: Vec<String>,
}

impl Delta {
    pub fn lossy(&self) -> bool {
        !self.losses.is_empty() || !self.flags.is_empty()
    }

    pub fn is_invalid(&self) -> bool {
        !self.invalid.is_empty()
    }
}

/// A counter absent on either side counts as 0 (older status files, and
/// `pipeline.ecs: null`); a flag that is absent is not in its bad state.
pub fn delta(before: &Value, after: &Value, expected_tier: &str) -> Delta {
    let mut d = Delta::default();
    let count = |v: &Value, path: &str| at(v, path).and_then(Value::as_u64).unwrap_or(0);
    for &(path, class) in TABLE {
        match class {
            Class::Loss => {
                let (b, a) = (count(before, path), count(after, path));
                if a > b {
                    d.losses.insert(path.to_owned(), a - b);
                }
            }
            Class::LossFlag { bad } => {
                if at(after, path).and_then(Value::as_bool) == Some(bad) {
                    d.flags.push(path.to_owned());
                }
            }
            Class::Health => {
                if let Some(reason) = health(path, before, after, expected_tier)
                    && !d.invalid.contains(&reason)
                {
                    d.invalid.push(reason);
                }
            }
            Class::Ignore => {}
        }
    }
    d
}

/// The check behind one `Health` entry. An entry with no check is itself a
/// reason, so adding a `Health` line without a check cannot pass silently.
fn health(path: &str, before: &Value, after: &Value, expected_tier: &str) -> Option<String> {
    let flag = |v: &Value| at(v, path).and_then(Value::as_bool) == Some(true);
    match path {
        "pid" => (at(before, path) != at(after, path)).then(|| "pid_changed".into()),
        "tier" => [after, before]
            .into_iter()
            .map(|v| at(v, path).and_then(Value::as_str).unwrap_or("absent"))
            .find(|found| *found != expected_tier)
            .map(|found| format!("tier:{found}")),
        "pipeline.started" => (!flag(after)).then(|| "pipeline_not_started".into()),
        "pipeline.alive" => (!flag(after)).then(|| "pipeline_dead".into()),
        // Absent while detection is off; only a present, dead thread counts.
        "pipeline.sigma.alive" => {
            (at(after, path).and_then(Value::as_bool) == Some(false)).then(|| "sigma_dead".into())
        }
        "tamper" => at(after, path)
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
            .then(|| "tamper".into()),
        // A tamper repaired between two heartbeats is only visible here.
        "last_tamper" => {
            let (b, a) = (at(before, path), at(after, path));
            (a.is_some_and(|a| !a.is_null()) && a != b).then(|| "tamper".into())
        }
        // Absent (av off) is not a failure; any state but `running` is.
        "scanner.state" => at(after, path)
            .and_then(Value::as_str)
            .filter(|state| *state != "running")
            .map(|state| format!("scanner:{state}")),
        // Absent in older files; an entry in either snapshot overlaps the run.
        "response.marks" | "stuck" => [before, after]
            .into_iter()
            .any(|v| {
                at(v, path)
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            })
            .then(|| match path {
                "stuck" => "stuck".into(),
                _ => "response_active".into(),
            }),
        "response.isolation" => [before, after]
            .into_iter()
            .any(|v| at(v, path).is_some_and(|i| !i.is_null()))
            .then(|| "isolation_active".into()),
        other => Some(format!("unchecked_health:{other}")),
    }
}
