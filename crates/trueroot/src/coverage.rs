//! Coverage events: the daemon's honest report of what it can and cannot
//! see. [`CoverageTracker::tick`] turns a [`Snapshot`] of the daemon's
//! counters into a `coverage` event every `coverage_interval_s`, and at once
//! when the tier, a drop counter, a hook failure, the policy generation or
//! detection's rule failures change, or a tamper is newly detected. While the
//! store is full, a drop counter that goes on rising waits for the interval.
//!
//! Known limit (Task 10 review M-5): `store_degraded` is set at the store's
//! size limit and on ENOSPC, and stays set until a store sweep finds room
//! again: after the size limit usually on the next UTC day, on a disk that
//! stays full for longer. Coverage reports it for as long as the store does.

use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::Duration;

use jiff::Timestamp;
use trueroot_events::{
    ArgvSource, Coverage, CoverageStatus, Detection, EnforcementCoverage, Event, EventId,
    FimCoverage, GuardCoverage, HookFailure, KernelDrops, ObjectCoverage, ObjectState,
    SelfProtCoverage, Tamper, TamperRecord, UserspaceDrops,
};
// W4 (network).
use trueroot_events::{NetDrops, NetworkCoverage};
// W5 (response).
use trueroot_events::{IsolationCoverage, ResponseCoverage};
// Item 8 E (hook-site integrity).
use trueroot_events::IntegrityCoverage;

use crate::clock::Clock;
use crate::config::Config;
use crate::fim::FimStatus;
use crate::identity::Identity;
use crate::loader::policy_hook_of;
use crate::procfs::Procfs;
use crate::resources;
use crate::status::{EcsStatus, PolicyStatus, SigmaStatus, Status, StoreStatus};
use crate::store::{Store, StoreConfig, StoreHandle, SubmitResult};

/// What no v1 hook covers: credential stores (spec G3) and the gaps W1
/// states (`docs/limitations.md`). Always reported, so the status is
/// `partial` at best.
pub const PERMANENT_GAPS: &[&str] = &[
    "gpg-agent socket",
    "ssh-agent socket",
    "Secret Service keyring (gh token, Docker credentials)",
    "per-repository persistence outside the persist.repo-* names or through git \
     (core.hooksPath, .husky/, the rest of .cursor/)",
    "/proc/<pid>/mem and environ of processes other than the daemon",
    "interpreter-run consumers of except_openers",
    "a bind mount over a guarded directory",
    "writes through a descriptor opened before tagging",
];

/// What the antivirus scanner never looks at (W2). Reported after
/// [`PERMANENT_GAPS`] while a scanner exists.
pub const AV_PERMANENT_GAPS: &[&str] = &[
    "archives and packed files (not unpacked)",
    "files over av_max_scan_bytes",
    "network and FUSE filesystems",
    "scripts passed to an interpreter as an argument",
    "libraries outside the watch directories",
];

/// Everything one coverage event reports, read by the daemon at tick time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// `Tier`'s `Display`: `"T2"`, `"T1"`, `"T0"` or `"Tx"`.
    pub tier: String,
    pub tier_reasons: Vec<String>,
    pub hooks_attached: Vec<String>,
    pub hooks_failed: Vec<HookFailure>,
    pub kernel_drops: KernelDrops,
    pub userspace_drops: UserspaceDrops,
    /// The store does not take telemetry, or never opened.
    pub store_degraded: bool,
    /// The store is open and refuses telemetry (size limit or full disk).
    pub store_full: bool,
    /// Passed through verbatim: the daemon fills it from the applied
    /// policy, clamped (`snapshot_from_status`).
    pub objects: Vec<ObjectCoverage>,
    /// The applied policy's rule signatures (`PolicyStatus::watched`).
    pub watched: Vec<String>,
    pub seeded: u64,
    pub seed_fixups: u64,
    pub catalogue_unmatchable: Vec<String>,
    pub policy_generation: u64,
    pub scan_backlog: Option<u64>,
    pub skipped_by_size: Option<u64>,
    /// The scanner's state (`"running"`, `"down"`, ...); `None` while no
    /// scanner exists.
    pub scanner_state: Option<String>,
    /// Files that should have had a verdict and got none, and quarantines
    /// that failed, summed (see [`snapshot_from_status`]). Only ever rises.
    pub scanner_degraded: u64,
    /// Imported rule sets the scanner has to do without. Above 0 makes the
    /// status `degraded`; their names are in `tier_reasons`.
    pub rules_missing: usize,
    /// The same for sets whose file does not hold what was imported.
    pub rules_damaged: usize,
    /// Tampering the daemon detected on this tick.
    pub tamper: Vec<Tamper>,
    /// The latest tamper since the daemon started, repaired or not.
    pub last_tamper: Option<TamperRecord>,
    /// The launch guard; `None` when the policy has no `[launch_guard]`
    /// table. One with a reason (not armed) makes the status `degraded`.
    pub launch_guard: Option<GuardCoverage>,
    /// Self-protection (W1 Task 11); `None` from a status without it.
    pub self_protection: Option<SelfProtCoverage>,
    /// Whether enforce rules deny (W1 Task 12); `None` from a status
    /// without it. Configured and not armed makes the status `degraded`.
    pub enforcement: Option<EnforcementCoverage>,
    /// Sigma detection, while `sigma_rules_dir` is set.
    pub detection: Option<Detection>,
    /// File integrity; `None` while it is disabled.
    pub fim: Option<FimCoverage>,
    /// `status.json` `fim.watch_overflow`: the watch set names more than
    /// is watched.
    pub fim_watch_overflow: u64,
    /// W4: `None` when the net group is switched off.
    pub network: Option<NetworkCoverage>,
    /// W5: `None` while no mark, no isolation and no pending kill exists.
    pub response: Option<ResponseCoverage>,
    /// W5: gap A / gap B ([`response_gaps`]), appended to the permanent
    /// gaps.
    pub response_gaps: Vec<String>,
    /// Item 8 E: the latest hook-site integrity run; `None` while it is
    /// off and until the first run finishes.
    pub integrity: Option<IntegrityCoverage>,
    /// Item 8 C: tasks in a tracing stop that keep the cross-hook exec
    /// count from arming (`status.json` `cross_hook.arming_deferred`).
    /// Above 0 makes the status `degraded`; the count is in
    /// `tier_reasons`.
    pub cross_hook_unarmed: u64,
    /// `status.json` `stuck`, without the times. Any makes the status
    /// `degraded`; `tier_reasons` names them.
    pub stuck: Vec<String>,
    /// Item 8 C: no exec count program attached, so the check is off
    /// (the loader's [`crate::xcheck::OFF_REASON`] line, which stays in
    /// `tier_reasons`). Makes the status `degraded`.
    pub cross_hook_off: bool,
    /// Item 8 C: execs lost too slowly for a tamper verdict (`status.json`
    /// `cross_hook.slow_loss`). Above 0 makes the status `degraded`; the
    /// count is in `tier_reasons`.
    pub cross_hook_slow_loss: u64,
    /// Processes that were running at the start may lack their tags (the
    /// [`crate::seed::GAP_REASON`] line, which stays in `tier_reasons`).
    /// Makes the status `degraded`.
    pub seed_gap: bool,
    /// `self_protection.state` is `partial`: tagged processes can reach some
    /// of the daemon's own BPF objects by id. Makes the status `degraded`.
    pub self_ids_short: bool,
    /// `status.json` `after_crash`. In the first event it makes the status
    /// `degraded`; later ones leave it out.
    pub after_crash: bool,
}

/// What `trueroot status` and `trueroot coverage` say of `after_crash`.
pub const AFTER_CRASH: &str = "a daemon before this one did not stop in order: events from before \
                               the crash can be missing";

/// W5 gap A: no fork closure for kill-lineage and freeze.
pub const RESPONSE_GAP_NO_CLOSURE: &str = "kill-lineage and freeze run without fork closure";

/// The response gaps for `status.json` `response.closure` and
/// `response.freeze` at `tier` (W5 plan, "What each field reads").
pub fn response_gaps(tier: &str, closure: &str, freeze: &str) -> Vec<String> {
    if tier == "Tx" {
        return Vec::new();
    }
    let mut gaps = Vec::new();
    if closure == "none" {
        gaps.push(RESPONSE_GAP_NO_CLOSURE.to_owned());
    }
    if let Some(reason) = freeze.strip_prefix("unavailable: ") {
        gaps.push(format!("freeze unavailable: {reason}"));
    }
    gaps
}

/// The response gap of a host where no LSM program writes a new task's
/// lineage at `task_alloc` (`status.json` `response.inheritance`): what is
/// attached is tracing programs, which the kernel can skip. `None` at Tx
/// and where the fork deny or the inherit-only program is attached.
pub fn inheritance_gap(tier: &str, inheritance: &[String]) -> Option<String> {
    use crate::loader::{INHERIT_TASK_ALLOC, RESP_TASK_ALLOC};
    let lsm = |h: &String| h == RESP_TASK_ALLOC || h == INHERIT_TASK_ALLOC;
    if tier == "Tx" || inheritance.iter().any(lsm) {
        return None;
    }
    let attached = if inheritance.is_empty() {
        "none".to_owned()
    } else {
        inheritance.join(", ")
    };
    Some(format!(
        "a fork the kernel skips the lineage programs for leaves its session: \
         none of them is an LSM program (attached: {attached})"
    ))
}

/// `ResponseStatus::default()`'s freeze: no response thread has reported,
/// so nothing runs and there is no gap to state yet.
const FREEZE_NOT_PROBED: &str = "unavailable: not probed";

/// The parts of the response block whose change makes an event due: all
/// but the isolation lease, which counts down every tick.
type RespKey = (
    u64,
    u64,
    u64,
    u64,
    u64,
    Option<(String, String, Vec<String>)>,
);

fn resp_key(r: Option<&ResponseCoverage>) -> Option<RespKey> {
    r.map(|r| {
        (
            r.doomed,
            r.held,
            r.kill_pending,
            r.thawed,
            r.not_frozen,
            r.isolation
                .as_ref()
                .map(|i| (i.mode.clone(), i.state.clone(), i.gaps.clone())),
        )
    })
}

/// A response block that degrades the status: a kill not yet confirmed, a
/// held member not frozen, or an isolation that is not `active`. A new
/// thaw degrades too, for the tick that reports it (see `tick`).
fn resp_degraded(r: &ResponseCoverage) -> bool {
    r.kill_pending > 0
        || r.not_frozen > 0
        || r.isolation.as_ref().is_some_and(|i| i.state != "active")
}

/// A network block that is a coverage gap: DNS learning off, or the net
/// group not fully attached.
pub fn net_gap(n: &NetworkCoverage) -> bool {
    n.dns_learning == "off" || n.state != "active"
}

/// True when any network loss counter is higher in `now` than in `then`.
fn net_drops_rose(now: &NetDrops, then: &NetDrops) -> bool {
    now.ring_full > then.ring_full
        || now.flow_full > then.flow_full
        || now.dns_full > then.dns_full
        || now.dns_budget > then.dns_budget
        || now.dns_truncated > then.dns_truncated
        || now.dns_malformed > then.dns_malformed
        || now.dns_busy > then.dns_busy
        || now.dns_sock_full > then.dns_sock_full
        || now.unattributed > then.unattributed
        || now.name_table_evicted > then.name_table_evicted
}

/// The parts of the network block whose change makes an event due (the
/// resolver grade is not one).
fn net_key(n: Option<&NetworkCoverage>) -> Option<(&str, &str, &str)> {
    n.map(|n| (n.state.as_str(), n.dns_learning.as_str(), n.egress.as_str()))
}

/// What the last emitted event reported, to detect change and "new since".
struct Last {
    network: Option<NetworkCoverage>,
    response: Option<RespKey>,
    thawed: u64,
    at: Timestamp,
    tier: String,
    kernel: KernelDrops,
    user: UserspaceDrops,
    failed: Vec<String>,
    generation: u64,
    store_degraded: bool,
    store_full: bool,
    /// Detection's standing failures: `(rules_failed, load_error)`.
    detection_failures: Option<(u64, bool)>,
    scan_backlog: Option<u64>,
    skipped_by_size: Option<u64>,
    scanner_state: Option<String>,
    scanner_degraded: u64,
    rules_missing: usize,
    rules_damaged: usize,
    /// File integrity's state, lost changes and whether its baseline
    /// verifies: a change in any is reported at once.
    fim: Option<(String, u64, bool)>,
    /// The hook-site integrity checks that are a `finding`: a change is
    /// reported at once.
    integrity_findings: Vec<String>,
    cross_hook_unarmed: u64,
    cross_hook_slow_loss: bool,
    stuck: Vec<String>,
}

/// Decides when a coverage event is due and what status it carries.
///
/// The first tick always emits. Drops are compared with the previous
/// *emitted* event (zero before the first): the `DROPS` map is pinned, so
/// drops that happened while no daemon was consuming show as new on the
/// first event after a restart.
pub struct CoverageTracker {
    interval: Duration,
    clock: Arc<dyn Clock>,
    last: Option<Last>,
    /// The previous tick's tamper (emitted or not): a tamper not in it is
    /// new and emits at once; one that persists waits for the interval.
    prev_tamper: Vec<Tamper>,
}

/// `k` without the counts that are only upper bounds. They are reported with
/// the next event; alone they neither make one due nor degrade it.
fn certain(k: &KernelDrops) -> KernelDrops {
    KernelDrops {
        fork_skipped: 0,
        exit_skipped: 0,
        ..*k
    }
}

impl CoverageTracker {
    pub fn new(interval: Duration, clock: Arc<dyn Clock>) -> Self {
        Self {
            interval,
            clock,
            last: None,
            prev_tamper: Vec::new(),
        }
    }

    /// An event when one is due, else `None`. A tick that returns an event
    /// records it as the baseline; the caller must deliver it (or hold it
    /// and retry), since the tracker will not repeat it.
    pub fn tick(&mut self, snapshot: Snapshot) -> Option<Event> {
        let now = self.clock.now_utc();
        let failed: Vec<String> = snapshot
            .hooks_failed
            .iter()
            .map(|h| h.hook.clone())
            .collect();
        let new_tamper = snapshot
            .tamper
            .iter()
            .any(|t| !self.prev_tamper.contains(t));
        self.prev_tamper.clone_from(&snapshot.tamper);
        let detection_failures = snapshot
            .detection
            .as_ref()
            .map(|d| (d.rules_failed, d.load_error));
        let fim = snapshot
            .fim
            .as_ref()
            .map(|f| (f.state.clone(), f.lost_events, f.baseline_ok));
        let fim_bad = snapshot
            .fim
            .as_ref()
            .is_some_and(|f| fim_degraded(f, snapshot.fim_watch_overflow));
        // Item 8 E: a check that becomes a finding, or stops being one,
        // makes an event due. A finding alone does not degrade the status
        // (a legitimate tracer makes one); the tamper it may carry does.
        let integrity_findings: Vec<String> = snapshot
            .integrity
            .iter()
            .flat_map(|i| &i.checks)
            .filter(|c| c.state == "finding")
            .map(|c| c.name.clone())
            .collect();
        // W4: a network loss counter that rose, or a changed network state,
        // makes an event due. Neither degrades the status by itself.
        let (net_loss, net_due) = {
            let zero = NetDrops::default();
            let then = self.last.as_ref().and_then(|l| l.network.as_ref());
            let rose = snapshot
                .network
                .as_ref()
                .is_some_and(|n| net_drops_rose(&n.drops, then.map_or(&zero, |t| &t.drops)));
            let changed = net_key(snapshot.network.as_ref()) != net_key(then);
            (rose, self.last.is_some() && changed)
        };
        // W5: a response block that changed makes an event due; a thaw
        // count above the last emitted one degrades that event.
        let response = resp_key(snapshot.response.as_ref());
        let thawed = snapshot.response.as_ref().map_or(0, |r| r.thawed);
        let resp_due = self.last.as_ref().is_some_and(|l| l.response != response);
        let new_thaw = thawed > self.last.as_ref().map_or(0, |l| l.thawed);
        let after_crash = snapshot.after_crash && self.last.is_none();
        let (new_drops, new_failure, due) = match &self.last {
            None => (
                certain(&snapshot.kernel_drops) != KernelDrops::default()
                    || snapshot.userspace_drops != UserspaceDrops::default()
                    || snapshot.scanner_degraded != 0,
                !failed.is_empty(),
                true,
            ),
            Some(l) => {
                let k = &snapshot.kernel_drops;
                let u = &snapshot.userspace_drops;
                let new_drops = k.exec > l.kernel.exec
                    || k.exit > l.kernel.exit
                    || k.policy_match > l.kernel.policy_match
                    || k.scratch_miss > l.kernel.scratch_miss
                    || k.tgid_map_full > l.kernel.tgid_map_full
                    || k.fork > l.kernel.fork
                    || k.argv_truncated > l.kernel.argv_truncated
                    || k.guard_scan_incomplete > l.kernel.guard_scan_incomplete
                    || k.guard_argv_unreadable > l.kernel.guard_argv_unreadable
                    || k.ancestor_walk_truncated > l.kernel.ancestor_walk_truncated
                    || k.dir_walk_truncated > l.kernel.dir_walk_truncated
                    || k.file_change > l.kernel.file_change
                    || k.record_only_limited > l.kernel.record_only_limited
                    || k.seq_gap > l.kernel.seq_gap
                    || k.exec_skipped > l.kernel.exec_skipped
                    || u.telemetry > l.user.telemetry
                    || u.alerts > l.user.alerts
                    || u.processes_forgotten > l.user.processes_forgotten
                    || snapshot.scanner_degraded > l.scanner_degraded;
                let new_failure = failed.iter().any(|h| !l.failed.contains(h));
                let fim_state = |f: &Option<(String, u64, bool)>| {
                    f.as_ref().map(|(state, _, ok)| (state.clone(), *ok))
                };
                // Loss counters. While the store is full, which the last event
                // said, they can rise every second for hours, and each event
                // uses space the store keeps for alerts. So they wait for the
                // interval, except for the first lost alert.
                let loss = certain(k) != certain(&l.kernel)
                    || *u != l.user
                    || net_loss
                    || snapshot.scanner_degraded != l.scanner_degraded
                    || snapshot.skipped_by_size > l.skipped_by_size
                    || fim.as_ref().map(|f| f.1) != l.fim.as_ref().map(|f| f.1);
                let loss_waits =
                    snapshot.store_full && l.store_full && (u.alerts == 0) == (l.user.alerts == 0);
                let changed = (loss && !loss_waits)
                    || failed != l.failed
                    || snapshot.tier != l.tier
                    || snapshot.policy_generation != l.generation
                    || snapshot.store_degraded != l.store_degraded
                    || detection_failures != l.detection_failures
                    || snapshot.scanner_state != l.scanner_state
                    || snapshot.rules_missing != l.rules_missing
                    || snapshot.rules_damaged != l.rules_damaged
                    // A backlog that appears or drains; its size while
                    // non-zero waits for the interval.
                    || snapshot.scan_backlog.map(|n| n == 0) != l.scan_backlog.map(|n| n == 0)
                    || fim_state(&fim) != fim_state(&l.fim)
                    || integrity_findings != l.integrity_findings
                    || snapshot.cross_hook_unarmed != l.cross_hook_unarmed
                    || (snapshot.cross_hook_slow_loss > 0) != l.cross_hook_slow_loss
                    || snapshot.stuck != l.stuck;
                let elapsed = now.duration_since(l.at);
                // A wall clock stepped backwards must not silence the report.
                let periodic = elapsed.is_negative() || elapsed >= self.interval_signed();
                (
                    new_drops,
                    new_failure,
                    changed || periodic || new_tamper || net_due || resp_due,
                )
            }
        };
        if !due {
            return None;
        }
        let av_gaps: &[&str] = if snapshot.scan_backlog.is_some() {
            AV_PERMANENT_GAPS
        } else {
            &[]
        };
        let permanent_gaps: Vec<String> = PERMANENT_GAPS
            .iter()
            .chain(av_gaps)
            .map(|g| (*g).to_owned())
            .chain(snapshot.response_gaps.iter().cloned())
            .collect();
        let status = derive_status(
            &snapshot.tier,
            new_drops
                || new_failure
                || !failed.is_empty()
                || snapshot.store_degraded
                || snapshot.scanner_state.as_deref() == Some("down")
                || snapshot.rules_missing > 0
                || snapshot.rules_damaged > 0
                || !snapshot.tamper.is_empty()
                || snapshot
                    .launch_guard
                    .as_ref()
                    .is_some_and(|g| g.reason.is_some())
                || snapshot
                    .enforcement
                    .as_ref()
                    .is_some_and(|e| e.configured && !e.armed)
                || fim_bad
                || snapshot.cross_hook_unarmed > 0
                || snapshot.cross_hook_off
                || snapshot.cross_hook_slow_loss > 0
                || !snapshot.stuck.is_empty()
                || snapshot.seed_gap
                || snapshot.self_ids_short
                || new_thaw
                || after_crash
                || snapshot.response.as_ref().is_some_and(resp_degraded),
            !permanent_gaps.is_empty() || snapshot.network.as_ref().is_some_and(net_gap),
        );
        self.last = Some(Last {
            network: snapshot.network.clone(),
            response,
            thawed,
            at: now,
            tier: snapshot.tier.clone(),
            kernel: snapshot.kernel_drops,
            user: snapshot.userspace_drops,
            failed,
            generation: snapshot.policy_generation,
            store_degraded: snapshot.store_degraded,
            store_full: snapshot.store_full,
            detection_failures,
            scan_backlog: snapshot.scan_backlog,
            skipped_by_size: snapshot.skipped_by_size,
            scanner_state: snapshot.scanner_state,
            scanner_degraded: snapshot.scanner_degraded,
            rules_missing: snapshot.rules_missing,
            rules_damaged: snapshot.rules_damaged,
            fim,
            integrity_findings,
            cross_hook_unarmed: snapshot.cross_hook_unarmed,
            cross_hook_slow_loss: snapshot.cross_hook_slow_loss > 0,
            stuck: snapshot.stuck,
        });
        Some(Event::coverage(
            now,
            EventId::new_at(now),
            Coverage {
                status,
                tier: snapshot.tier,
                tier_reasons: snapshot.tier_reasons,
                hooks_attached: snapshot.hooks_attached,
                hooks_failed: snapshot.hooks_failed,
                kernel_drops: snapshot.kernel_drops,
                userspace_drops: snapshot.userspace_drops,
                store_degraded: snapshot.store_degraded,
                objects: snapshot.objects,
                watched: snapshot.watched,
                permanent_gaps,
                seeded: snapshot.seeded,
                seed_fixups: snapshot.seed_fixups,
                catalogue_unmatchable: snapshot.catalogue_unmatchable,
                // `CoverageEmitter` reads them for an event that is due.
                resources: None,
                policy_generation: snapshot.policy_generation,
                scan_backlog: snapshot.scan_backlog,
                skipped_by_size: snapshot.skipped_by_size,
                tamper: snapshot.tamper,
                last_tamper: snapshot.last_tamper,
                launch_guard: snapshot.launch_guard,
                self_protection: snapshot.self_protection,
                enforcement: snapshot.enforcement,
                detection: snapshot.detection,
                fim: snapshot.fim,
                network: snapshot.network,
                response: snapshot.response,
                integrity: snapshot.integrity,
                after_crash,
            },
        ))
    }

    fn interval_signed(&self) -> jiff::SignedDuration {
        jiff::SignedDuration::try_from(self.interval).unwrap_or(jiff::SignedDuration::MAX)
    }
}

/// `None` at Tx; `Degraded` below T2 or when `degraded` (a new drop or hook
/// failure, a failed hook, a degraded store, a scanner that is down or that
/// newly left a file unscanned, a tamper, file integrity that is
/// [`fim_degraded`], a cross-hook exec count that is off, not armed or shows
/// a slow loss, the first event after a crash); `Partial` while
/// permanent gaps exist (always, in v1); otherwise `Full`.
pub fn derive_status(tier: &str, degraded: bool, has_gaps: bool) -> CoverageStatus {
    match tier {
        "Tx" => CoverageStatus::None,
        "T2" if !degraded => {
            if has_gaps {
                CoverageStatus::Partial
            } else {
                CoverageStatus::Full
            }
        }
        _ => CoverageStatus::Degraded,
    }
}

/// File integrity cannot vouch for the watch set right now: it is still
/// scanning, a change was lost and not yet scanned for, the baseline does
/// not verify, the watch set names more than is watched, or a truth source
/// that exists cannot be read. Scanning without kernel capture
/// (`capture = "scan_only"`) is reported and does not degrade.
pub fn fim_degraded(f: &FimCoverage, watch_overflow: u64) -> bool {
    f.state == "reconciling"
        || f.state == "dirty"
        || !f.baseline_ok
        || watch_overflow > 0
        || f.truth_sources
            .iter()
            .any(|s| s.state.starts_with("unavailable"))
}

/// The worker's status as a coverage event reports it.
pub fn fim_coverage(s: &FimStatus) -> FimCoverage {
    FimCoverage {
        state: s.state.clone(),
        capture: s.capture.clone(),
        mode: s.mode,
        watched_files: s.watched_files,
        watched_dirs: s.watched_dirs,
        dirty_roots: s.dirty_roots,
        lost_events: s.lost_events(),
        hash_backlog: s.hash_backlog,
        skipped_by_size: s.skipped_by_size,
        unreadable: s.unreadable,
        too_deep: s.too_deep,
        weak_accepts: s.weak_accepts,
        findings_open: s.findings_open,
        baseline_ok: s.baseline_ok,
        baseline_head: s.baseline_head.clone(),
        truth_sources: s.truth_sources.clone(),
        last_reconcile: s.last_reconcile,
    }
}

/// Opens the event store at `Config::store_dir()` (`Store::start` creates only
/// the leaf directory; the daemon prepares `state_dir` first). A store that
/// cannot open is logged and reported as not open, never fatal: coverage then
/// reads `store_degraded` until its writer has opened it. None only when that
/// thread did not start.
pub fn open_store(cfg: &Config, clock: Arc<dyn Clock>) -> (Option<Store>, StoreStatus) {
    let started = Store::start(
        StoreConfig {
            dir: cfg.store_dir(),
            retention_days: u32::try_from(cfg.retention_days).unwrap_or(u32::MAX),
            max_bytes: cfg.store_max_bytes,
        },
        clock,
    );
    match started {
        Ok(store) => {
            let status = store.handle().status();
            (Some(store), status)
        }
        Err(e) => {
            log::error!("event store not opened; coverage reports it degraded: {e:#}");
            (
                None,
                StoreStatus {
                    error: Some(format!("{e:#}")),
                    ..StoreStatus::default()
                },
            )
        }
    }
}

/// Whether an enforce-mode rule can deny right now, as far as the daemon's
/// own switches go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enforce {
    /// `enforce_enabled = false`.
    Off,
    Armed,
    /// Enforcement is configured but held back: the last `unconfirmed`
    /// boots never confirmed that the host came up with it on.
    BootFallback {
        unconfirmed: u32,
    },
    /// Configured, but the boot assessment state could not be read or
    /// written: observe-only.
    Unassessed,
}

/// The applied policy's objects as this sensor can honour them. `enforce`
/// reads `audit` (the kernel still reports, never denies), with the reason,
/// when:
/// - the tier is below T2 (no BPF-LSM; only the fentry audit hooks run);
/// - `enforce` is not [`Enforce::Armed`];
/// - a hook the class listens on is in `hooks_failed` (only that hook's
///   fentry twin runs), or one it covers without naming it
///   ([`policy_hook_of`]). `class_hooks` gives each class's hooks; a class
///   missing from it is left as it is.
pub fn clamp_objects(
    objects: &[ObjectCoverage],
    tier: &str,
    enforce: Enforce,
    hooks_failed: &[String],
    class_hooks: &[(String, Vec<String>)],
) -> Vec<ObjectCoverage> {
    let why = if tier != "T2" {
        Some(format!(
            "enforce rule, audited only: tier {tier} cannot enforce (needs T2, BPF-LSM)"
        ))
    } else {
        match enforce {
            Enforce::Off => Some("enforce rule, audited only: enforce_enabled = false".to_owned()),
            Enforce::BootFallback { unconfirmed } => Some(format!(
                "enforce rule, audited only: boot assessment fallback after {unconfirmed} unconfirmed boots"
            )),
            Enforce::Unassessed => {
                Some("enforce rule, audited only: boot assessment state unreadable".to_owned())
            }
            Enforce::Armed => None,
        }
    };
    objects
        .iter()
        .map(|o| {
            if o.state != ObjectState::Enforce {
                return o.clone();
            }
            let why = why.clone().or_else(|| {
                let (_, hooks) = class_hooks.iter().find(|(class, _)| *class == o.class)?;
                let failed: Vec<&str> = hooks
                    .iter()
                    .flat_map(|h| hooks_failed.iter().filter(move |f| policy_hook_of(f) == h))
                    .map(String::as_str)
                    .collect();
                (!failed.is_empty()).then(|| {
                    format!(
                        "enforce rule, audited only on {}: hook not attached",
                        failed.join(", ")
                    )
                })
            });
            match why {
                Some(reason) => ObjectCoverage {
                    class: o.class.clone(),
                    state: ObjectState::Audit,
                    reason,
                },
                None => o.clone(),
            }
        })
        .collect()
}

/// What the next coverage event reports, from the same values `status.json`
/// carries (so an event and the status file agree on the drop counters),
/// plus the applied policy's objects, clamped by [`clamp_objects`].
pub fn snapshot_from_status(
    status: &Status,
    (seeded, seed_fixups): (u64, u64),
    catalogue_unmatchable: Vec<String>,
    enforce: Enforce,
) -> Snapshot {
    let hooks_failed = status
        .hooks_failed
        .iter()
        .map(|hook| HookFailure {
            hook: hook.clone(),
            // By exact name first: one hook's name can be part of
            // another's. A file from an older daemon has no `hook_reasons`.
            reason: status
                .hook_reasons
                .iter()
                .find(|(h, _)| h == hook)
                .map(|(_, r)| r)
                .or_else(|| status.reasons.iter().find(|r| r.contains(hook.as_str())))
                .cloned()
                .unwrap_or_else(|| "did not attach (see tier_reasons)".to_owned()),
        })
        .collect();
    let d = &status.drops;
    let decode = &status.pipeline.decode_drops;
    let sc = status.scanner.as_ref();
    let cross_hook_unarmed = status.cross_hook.as_ref().map_or(0, |c| c.arming_deferred);
    let mut tier_reasons = status.reasons.clone();
    if cross_hook_unarmed > 0 {
        tier_reasons.push(format!(
            "cross-hook exec count not armed: {cross_hook_unarmed} tasks in a tracing stop"
        ));
    }
    let slow_loss = status.cross_hook.as_ref().filter(|c| c.slow_loss > 0);
    if let Some(c) = slow_loss {
        let or = if c.variant == "bprm_execve" {
            ""
        } else {
            ", or programs whose loading failed"
        };
        tier_reasons.push(format!(
            "{} execs of the last 7 days were counted on {} and never by the exec program: \
             something may hide execs slowly{or}",
            c.slow_loss, c.variant
        ));
    }
    for s in &status.stuck {
        tier_reasons.push(format!("{} is stuck", s.work));
    }
    if let Some(s) = sc.filter(|s| !s.rules_missing.is_empty()) {
        tier_reasons.push(format!(
            "antivirus rule files missing: {}",
            s.rules_missing.join(", ")
        ));
    }
    if let Some(s) = sc.filter(|s| !s.rules_damaged.is_empty()) {
        tier_reasons.push(format!(
            "antivirus rule files damaged: {}",
            s.rules_damaged.join(", ")
        ));
    }
    Snapshot {
        cross_hook_unarmed,
        stuck: status.stuck.iter().map(|s| s.work.clone()).collect(),
        cross_hook_slow_loss: slow_loss.map_or(0, |c| c.slow_loss),
        cross_hook_off: status
            .reasons
            .iter()
            .any(|r| r.starts_with(crate::xcheck::OFF_REASON)),
        self_ids_short: status
            .self_protection
            .as_ref()
            .is_some_and(|p| p.state == "partial"),
        seed_gap: status
            .reasons
            .iter()
            .any(|r| r.starts_with(crate::seed::GAP_REASON)),
        after_crash: status.after_crash,
        tier: status.tier.clone(),
        tier_reasons,
        hooks_attached: status.hooks_attached.clone(),
        hooks_failed,
        kernel_drops: KernelDrops {
            exec: d.exec,
            exit: d.exit,
            // An egress alert is a policy match; the network programs count
            // the ones they lost on their own.
            policy_match: d
                .policy_match
                .saturating_add(status.net.as_ref().map_or(0, |n| n.kernel.would_deny_lost)),
            scratch_miss: d.scratch_miss,
            tgid_map_full: d.tgid_map_full,
            fork: d.fork,
            argv_truncated: d.argv_truncated,
            guard_scan_incomplete: d.guard_scan_incomplete,
            guard_argv_unreadable: d.guard_argv_unreadable,
            ancestor_walk_truncated: d.ancestor_walk_truncated,
            dir_walk_truncated: d.dir_walk_truncated,
            file_change: d.file_change,
            record_only_limited: d.record_only_limited,
            seq_gap: d.seq_gap,
            exec_skipped: d.exec_skipped,
            fork_skipped: d.fork_skipped,
            exit_skipped: d.exit_skipped,
        },
        // Records lost between the ring buffer and the sinks: telemetry the
        // full queue refused, undecodable records, telemetry the store
        // refused; `sink_failures` (sink writes
        // that returned an error; the ECS sink counts its own failed writes
        // in `ecs.write_errors` instead); and the ECS sink's counted drops
        // (rate limit, cap, closed sink, stuck write, write errors; the store
        // may still hold those lines). The store's `writer_failures` is not added: a
        // panicked batch is already counted in `dropped_*` (store.rs writer
        // loop).
        userspace_drops: UserspaceDrops {
            processes_forgotten: status.pipeline.live_evicted,
            telemetry: status
                .pipeline
                .queue_drops
                .saturating_add(decode.truncated)
                .saturating_add(decode.unknown_kind)
                .saturating_add(decode.version)
                .saturating_add(decode.zero_start)
                .saturating_add(status.store.dropped_telemetry)
                .saturating_add(status.pipeline.sink_failures)
                .saturating_add(status.pipeline.ecs.as_ref().map_or(0, EcsStatus::dropped))
                // Exec events detection did not evaluate (W6).
                .saturating_add(
                    status
                        .pipeline
                        .sigma
                        .as_ref()
                        .map_or(0, SigmaStatus::unevaluated),
                ),
            // Kernel alerts the pipeline queue had no room for, alerts the
            // store refused, and alerts the forward feed did not get (rate,
            // full, closed, stuck write, write errors; the store may still hold
            // those).
            // Coverage lines are never counted in either; the store and
            // each feed have `dropped_coverage` for them, in the status only.
            alerts: status
                .pipeline
                .queue_dropped_alerts
                .saturating_add(status.store.dropped_alerts)
                .saturating_add(
                    status
                        .pipeline
                        .forward
                        .as_ref()
                        .map_or(0, EcsStatus::dropped),
                ),
        },
        // A store that never opened has nowhere to write: degraded.
        store_degraded: status.store.degraded || !status.store.open,
        store_full: status.store.degraded,
        objects: clamp_objects(
            &status.policy.objects,
            &status.tier,
            enforce,
            &status.hooks_failed,
            &status.policy.class_hooks,
        ),
        watched: status.policy.watched.clone(),
        seeded,
        seed_fixups,
        catalogue_unmatchable,
        policy_generation: status.policy.generation,
        // `Some`, zero included, exactly when a scanner exists.
        scan_backlog: sc.map(|s| s.backlog),
        skipped_by_size: sc.map(|s| s.skipped_by_size),
        scanner_state: sc.map(|s| s.state.clone()),
        rules_missing: sc.map_or(0, |s| s.rules_missing.len()),
        rules_damaged: sc.map_or(0, |s| s.rules_damaged.len()),
        // Not `size`, `fs` or `vanished`: those are skips by design.
        scanner_degraded: sc.map_or(0, |s| {
            let u = &s.unscanned;
            [
                u.timeout,
                u.worker_crash,
                u.io_error,
                u.queue_overflow,
                u.down,
                u.kernel_record_drops,
                u.unresolved,
                s.quarantine.failed,
                s.quarantine.unsettled,
            ]
            .into_iter()
            .fold(0, u64::saturating_add)
        }),
        tamper: status.tamper.clone(),
        last_tamper: status.last_tamper.clone(),
        launch_guard: status.launch_guard.as_ref().map(|g| GuardCoverage {
            state: if g.state == "enforce" {
                ObjectState::Enforce
            } else {
                ObjectState::Audit
            },
            argv_source: if g.argv_source == "bprm" {
                ArgvSource::Bprm
            } else {
                ArgvSource::Exec
            },
            reason: g.reason.clone(),
        }),
        enforcement: status.enforcement.as_ref().map(|e| EnforcementCoverage {
            configured: e.configured,
            armed: e.armed,
            reason: e.reason.clone(),
        }),
        self_protection: status.self_protection.as_ref().map(|p| SelfProtCoverage {
            state: match p.state.as_str() {
                "enforce" => ObjectState::Enforce,
                "audit" => ObjectState::Audit,
                _ => ObjectState::Uncovered,
            },
            hooks: p.hooks.clone(),
        }),
        detection: status.pipeline.sigma.as_ref().map(|s| Detection {
            rules_loaded: s.rules_loaded,
            rules_failed: s.rules_failed,
            rules_unsupported: s.rules_unsupported,
            unevaluated: s.unevaluated(),
            load_error: s.load_error.is_some(),
        }),
        fim: status.fim.as_ref().map(fim_coverage),
        fim_watch_overflow: status.fim.as_ref().map_or(0, |f| f.watch_overflow),
        network: status.net.as_ref().map(|n| NetworkCoverage {
            state: n.state.clone(),
            dns_learning: n.dns_learning.clone(),
            egress: n.egress.clone(),
            resolver_grade: n.resolver_grade.clone(),
            drops: NetDrops {
                ring_full: n.kernel.ring_full,
                flow_full: n.kernel.flow_full,
                dns_full: n.kernel.dns_full,
                dns_budget: n.kernel.dns_budget,
                dns_truncated: n.kernel.dns_truncated,
                dns_malformed: n.kernel.dns_malformed,
                dns_busy: n.kernel.dns_busy,
                dns_sock_full: n.kernel.dns_sock_full,
                unattributed: n.user.unattributed,
                name_table_evicted: n.user.name_table_evicted,
            },
        }),
        response: response_coverage(status),
        response_gaps: if status.response.freeze == FREEZE_NOT_PROBED {
            Vec::new()
        } else {
            let mut gaps = response_gaps(
                &status.tier,
                &status.response.closure,
                &status.response.freeze,
            );
            gaps.extend(inheritance_gap(&status.tier, &status.response.inheritance));
            gaps
        },
        integrity: status.integrity.clone(),
    }
}

/// `coverage.response` from `status.json` `response`: `None` while no
/// mark, no isolation and no pending kill exists. The lease left is
/// measured against the heartbeat (both `CLOCK_BOOTTIME`).
fn response_coverage(status: &Status) -> Option<ResponseCoverage> {
    let r = &status.response;
    if r.marks.is_empty() && r.isolation.is_none() && r.kill_pending == 0 {
        return None;
    }
    let count = |mode: &str| r.marks.iter().filter(|m| m.mode == mode).count() as u64;
    Some(ResponseCoverage {
        doomed: count("doom"),
        held: count("hold"),
        kill_pending: r.kill_pending,
        thawed: r.thawed,
        not_frozen: r.not_frozen,
        isolation: r.isolation.as_ref().map(|i| IsolationCoverage {
            mode: i.mode.clone(),
            lease_remaining_s: i.until_boot_ns.saturating_sub(status.heartbeat_ns) / 1_000_000_000,
            state: i.state.clone(),
            gaps: i.gaps.clone(),
        }),
    })
}

/// This tick's tamper: what the link-pin check found, then
/// [`Tamper::ObjectInTwoClasses`] while a link took an object from a class
/// with a deny rule in the policy in force (spec open item 11), then
/// [`Tamper::RingGap`] when `drops.seq_gap` rose on this tick (EDR item 4),
/// then [`Tamper::CanaryMissing`] from a canary round that was missed until
/// one is ok (item 8 D), then what the latest hook-site integrity run found
/// (`integrity`, item 8 E), each kind once.
pub fn tamper_of(
    mut links: Vec<Tamper>,
    policy: &PolicyStatus,
    ring_gap: bool,
    canary_missing: bool,
    integrity: &[Tamper],
) -> Vec<Tamper> {
    if policy.collision && !links.contains(&Tamper::ObjectInTwoClasses) {
        links.push(Tamper::ObjectInTwoClasses);
    }
    if ring_gap {
        links.push(Tamper::RingGap);
    }
    if canary_missing {
        links.push(Tamper::CanaryMissing);
    }
    for t in integrity {
        if !links.contains(t) {
            links.push(*t);
        }
    }
    links
}

/// Owns the tracker and delivers its events to every sink: through the
/// pipeline when there is one (ECS file and store), else straight to the
/// store. A full pipeline queue (what an overload produces) holds the event
/// for the next tick instead of losing it, until a later event replaces it.
pub struct CoverageEmitter {
    tracker: CoverageTracker,
    events: Option<SyncSender<Event>>,
    store: Option<StoreHandle>,
    pending: Option<Event>,
    crash_said: bool,
    identity: Option<Identity>,
}

impl CoverageEmitter {
    pub fn new(
        tracker: CoverageTracker,
        events: Option<SyncSender<Event>>,
        store: Option<StoreHandle>,
    ) -> Self {
        Self {
            tracker,
            events,
            store,
            pending: None,
            crash_said: false,
            identity: None,
        }
    }

    /// Stamps the events that go straight to the store; the pipeline stamps
    /// the rest.
    pub fn with_identity(mut self, identity: Identity) -> Self {
        self.identity = Some(identity);
        self
    }

    /// True while an event waits for room in the pipeline queue.
    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// True once an event with `after_crash` is with the pipeline or the store.
    pub fn crash_said(&self) -> bool {
        self.crash_said
    }

    pub fn tick(&mut self, snapshot: Snapshot) {
        if let Some(mut e) = self.tracker.tick(snapshot) {
            if let Some(c) = e.lineage.as_mut().and_then(|l| l.coverage.as_mut()) {
                c.resources = Procfs::own().ok().and_then(resources::read);
                // The tracker says each of these once, and nobody has the event
                // that this one replaces. Its counts are in this one's.
                if let Some(waited) = self.pending.as_ref().and_then(coverage_of) {
                    c.after_crash |= waited.after_crash;
                    if waited.status == CoverageStatus::Degraded && c.status != CoverageStatus::None
                    {
                        c.status = CoverageStatus::Degraded;
                    }
                }
            }
            self.pending = Some(e);
        }
        if let Some(e) = self.pending.take() {
            self.pending = self.deliver(e);
        }
    }

    /// The event back when the pipeline queue is full: retry later.
    fn deliver(&mut self, e: Event) -> Option<Event> {
        let after_crash = coverage_of(&e).is_some_and(|c| c.after_crash);
        let e = match &self.events {
            Some(tx) => match tx.try_send(e) {
                Ok(()) => {
                    self.crash_said |= after_crash;
                    return None;
                }
                Err(TrySendError::Full(e)) => return Some(e),
                Err(TrySendError::Disconnected(e)) => e,
            },
            None => e,
        };
        // No pipeline (or it died): the store alone. Refusals are counted
        // in the store's own drop counters.
        if let Some(h) = &self.store {
            let mut e = e;
            if let Some(i) = &self.identity {
                i.stamp(&mut e);
            }
            let taken = h.submit(e) == SubmitResult::Queued;
            self.crash_said |= after_crash && taken;
        }
        None
    }
}

fn coverage_of(e: &Event) -> Option<&Coverage> {
    e.lineage.as_ref()?.coverage.as_ref()
}
