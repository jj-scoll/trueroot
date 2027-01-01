//! `run_dir/status.json`: the daemon's state, rewritten every heartbeat.
//! The CLI (Task 14) only renders this file. `policy` is the daemon's
//! `PolicyRuntime` status (Task 13): generation and last error are written
//! here; its per-class `objects` go only to the coverage event.

use std::io;
use std::path::Path;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use trueroot_events::{ObjectCoverage, Tamper, TamperRecord};

use crate::av::cache::SkipReason;
use crate::av::manager::ScannerSnapshot;
use crate::config::{AvMode, AvStrict, Config};
use crate::detect::SigmaStats;
use crate::kernel_fix::KernelCheck;
use crate::policy_maps;
use crate::queue_loss::Lost;
use crate::side::Side;
use crate::sink::EcsStats;
use crate::sink_queue::STALL_AFTER;

pub const FILE_NAME: &str = "status.json";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drops {
    pub exec: u64,
    pub exit: u64,
    pub policy_match: u64,
    pub scratch_miss: u64,
    pub tgid_map_full: u64,
    /// Absent in files written by an older daemon (as is the next).
    #[serde(default)]
    pub fork: u64,
    /// Execs whose argv walk stopped before every argument the rules read.
    #[serde(default)]
    pub argv_truncated: u64,
    /// Phase 2 slots (`drop_idx` 7..=11), 0 until W1 and W3 count into
    /// them. Absent in files written by an older daemon.
    #[serde(default)]
    pub guard_scan_incomplete: u64,
    #[serde(default)]
    pub guard_argv_unreadable: u64,
    #[serde(default)]
    pub ancestor_walk_truncated: u64,
    #[serde(default)]
    pub dir_walk_truncated: u64,
    #[serde(default)]
    pub file_change: u64,
    /// Record-only self-protection records over their budget. Absent in
    /// files written by an older daemon.
    #[serde(default)]
    pub record_only_limited: u64,
    /// EDR item 4: ring records reserved and never delivered, counted by
    /// the ring reader from their sequence (`ring_seq`), not read from
    /// `DROPS`. A rise is `tamper: ring_gap`. Absent in older files.
    #[serde(default)]
    pub seq_gap: u64,
    /// Execs that left no record: the kernel skipped the exec program and
    /// the recovery program did not make up for it ([`crate::xcheck::Skipped`]).
    /// Not read from `DROPS`. Absent in older files, as are the next two.
    #[serde(default)]
    pub exec_skipped: u64,
    /// Runs of the fork program the kernel skipped: at most this many
    /// forks without a record. New threads and forks of untagged
    /// processes, which have no record, count too.
    #[serde(default)]
    pub fork_skipped: u64,
    /// Runs of the exit program the kernel skipped: at most this many
    /// exits without a record. Threads count too.
    #[serde(default)]
    pub exit_skipped: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueStatus {
    pub entries: u64,
    pub unmatchable: u64,
    /// Directories and files that did not answer in the last refresh. What was
    /// catalogued in them before still is; what is new there is not.
    #[serde(default)]
    pub unanswered: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatus {
    pub generation: u64,
    pub last_error: Option<String>,
    /// The policy asked for last is not in force: `last_error` says why.
    /// `false` with a `last_error`: it is in force, but not all of it.
    /// `None`: no policy was asked for, or an older daemon wrote the file
    /// ([`Self::not_in_force`]).
    #[serde(default)]
    pub rejected: Option<bool>,
    /// Issue #83 (B2): decoy files of untagged rules in the policy in force
    /// (a missing one is a compile warning, not counted).
    #[serde(default)]
    pub untagged_entries: u64,
    /// The first directory of each class that did not answer when the policy
    /// in force was loaded (`Warning::NotRead`), sorted. `packaging/install.sh`
    /// finds it by the name it has in [`CatalogueStatus`] too.
    #[serde(default)]
    pub unanswered: Vec<String>,
    /// Per-class coverage of the policy in force (the latest successful
    /// apply), as `PolicyRuntime::object_coverage` reports it. Not written
    /// to `status.json`: it reaches the coverage event, under the same lock
    /// as `generation`, so the two never disagree.
    #[serde(skip)]
    pub objects: Vec<ObjectCoverage>,
    /// The kernel hooks each class of that policy listens on (class name,
    /// hook names). Not written to `status.json`, as `objects`.
    #[serde(skip)]
    pub class_hooks: Vec<(String, Vec<String>)>,
    /// One signature per file rule of that policy
    /// (`replay::watch_signatures`), sorted. Not written to `status.json`,
    /// as `objects`: it reaches the coverage event.
    #[serde(skip)]
    pub watched: Vec<String>,
    /// The `[launch_guard]` mode of that policy; `None` without the
    /// table. Not written to `status.json`: it decides `launch_guard`.
    #[serde(skip)]
    pub launch_mode: Option<u32>,
    /// Two classes of that policy reached one inode, and one with a deny
    /// rule does not hold it (`Warning::ObjectInTwoClasses`,
    /// `Warning::KeptByOtherClass`): reported as tamper. Not
    /// written to `status.json` itself; `tamper` carries it.
    #[serde(skip)]
    pub collision: bool,
}

impl PolicyStatus {
    /// The policy asked for last is not in force. For the status of an older
    /// daemon, which has no `rejected`, the error's text decides.
    pub fn not_in_force(&self) -> bool {
        self.rejected.unwrap_or_else(|| {
            self.last_error
                .as_deref()
                .is_some_and(|e| !policy_maps::says_in_force(e))
        })
    }
}

/// Raw records `decode` dropped, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DecodeDrops {
    pub truncated: u64,
    pub unknown_kind: u64,
    pub version: u64,
    /// Records with `start_ns == 0` (Task 9 context item 7).
    pub zero_start: u64,
}

/// The ECS JSON-lines sink, as `EcsStats` reports it. `open: false` with
/// `error` is a closed sink; `last_write_full` is ENOSPC on the last write.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EcsStatus {
    pub open: bool,
    pub error: Option<String>,
    pub last_write_full: bool,
    /// Total size of all chunks in the ECS directory.
    pub bytes: u64,
    pub chunks_deleted: u64,
    pub dropped_rate: u64,
    pub dropped_full: u64,
    pub dropped_closed: u64,
    /// Lines that found the feed's queue full while a write was stuck or the
    /// feed too slow, or that a stop did not get written in time.
    pub dropped_queue: u64,
    /// Coverage events refused the same way. Not in [`Self::dropped`], nor in
    /// the coverage event's drop counters.
    pub dropped_coverage: u64,
    pub write_errors: u64,
    /// The write under way has not returned for `sink_queue::STALL_AFTER` (a
    /// frozen file system, or a disk or mount that hangs), or the feed is so
    /// slow that events are dropped. The other feeds go on.
    pub stalled: bool,
    /// Secrets masked in command lines; always 0 for `ecs_dir`.
    pub redacted: u64,
}

impl EcsStatus {
    /// Events the ECS feed did not get: the five drop counters, summed.
    pub fn dropped(&self) -> u64 {
        self.dropped_rate
            .saturating_add(self.dropped_full)
            .saturating_add(self.dropped_closed)
            .saturating_add(self.dropped_queue)
            .saturating_add(self.write_errors)
    }

    pub fn from_stats(s: &EcsStats) -> Self {
        Self {
            open: s.open.load(Ordering::Relaxed),
            error: s
                .error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            last_write_full: s.last_write_full.load(Ordering::Relaxed),
            bytes: s.bytes.load(Ordering::Relaxed),
            chunks_deleted: s.chunks_deleted.load(Ordering::Relaxed),
            dropped_rate: s.dropped_rate.load(Ordering::Relaxed),
            dropped_full: s.dropped_full.load(Ordering::Relaxed),
            dropped_closed: s.dropped_closed.load(Ordering::Relaxed),
            dropped_queue: s.dropped_queue.load(Ordering::Relaxed),
            dropped_coverage: s.dropped_coverage.load(Ordering::Relaxed),
            stalled: s.behind.load(Ordering::Relaxed)
                || s.writing_since
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_some_and(|t| t.elapsed() >= STALL_AFTER),
            write_errors: s.write_errors.load(Ordering::Relaxed),
            redacted: s.redacted.load(Ordering::Relaxed),
        }
    }
}

/// Sigma detection (W6), as `SigmaStats` reports it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SigmaStatus {
    pub rules_loaded: u64,
    pub rules_skipped: u64,
    pub rules_unsupported: u64,
    pub rules_failed: u64,
    /// Why the rules directory was refused on the latest load. The previous
    /// rule set, if any, is still in use.
    pub load_error: Option<String>,
    /// Exec events every loaded rule evaluated without a panic.
    pub evaluated: u64,
    pub matches: u64,
    /// Exec events detection never got (queue full, or left in the queue at
    /// stop).
    pub dropped_input: u64,
    /// Rule evaluations that panicked.
    pub eval_panics: u64,
    /// Evaluations without the parent fields: the parent is not in the
    /// detection thread's table.
    pub parent_miss: u64,
    /// Evaluations whose command line may have been cut at 512 bytes.
    pub cmdline_maybe_truncated: u64,
    /// `web_burst` alerts raised by the web burst detector.
    pub web_bursts: u64,
    /// Web spawn execs whose web session could not be told; they count in
    /// one host-wide bucket.
    pub web_burst_unattributed: u64,
    /// Web sessions the burst detector dropped at its cap (1024).
    pub web_burst_sessions_evicted: u64,
    /// The detection thread is running.
    pub alive: bool,
}

impl SigmaStatus {
    /// Exec events detection did not evaluate.
    pub fn unevaluated(&self) -> u64 {
        self.dropped_input.saturating_add(self.eval_panics)
    }

    pub fn from_stats(s: &SigmaStats) -> Self {
        let n = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
        Self {
            rules_loaded: n(&s.rules_loaded),
            rules_skipped: n(&s.rules_skipped),
            rules_unsupported: n(&s.rules_unsupported),
            rules_failed: n(&s.rules_failed),
            load_error: s
                .load_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            evaluated: n(&s.evaluated),
            matches: n(&s.matches),
            dropped_input: n(&s.dropped_input),
            eval_panics: n(&s.eval_panics),
            parent_miss: n(&s.parent_miss),
            cmdline_maybe_truncated: n(&s.cmdline_maybe_truncated),
            web_bursts: n(&s.web_bursts),
            web_burst_unattributed: n(&s.web_burst_unattributed),
            web_burst_sessions_evicted: n(&s.web_burst_sessions_evicted),
            alive: s.alive.load(Ordering::Relaxed),
        }
    }
}

/// The decode/entity/sink pipeline (Task 8). A daemon whose pipeline failed
/// to start keeps enforcing but writes no event log; `started: false` with
/// `error` is how status and the watchdog see that.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PipelineStatus {
    pub started: bool,
    /// Both pipeline threads are running; false with `started: true` means
    /// a decoder or writer thread died.
    pub alive: bool,
    pub error: Option<String>,
    pub decode_drops: DecodeDrops,
    /// Failed event-sink writes, summed over sinks.
    pub sink_failures: u64,
    /// Events stamped with the daemon's `now` because the boot clock could
    /// not be read.
    pub clock_fallbacks: u64,
    /// Processes the full entity cache forgot although no record says that
    /// they ended. Their later events, and their children's, can lack the
    /// executable, the chain and the tag origins; tags and rules are
    /// unaffected.
    pub live_evicted: u64,
    /// Events whose process has a cached parent that was not looked up, because
    /// too many came at once or the look failed. Not a loss: the parent is
    /// wrong only when its exit record was lost and its pid is in use again.
    pub parents_unchecked: u64,
    /// Telemetry from the ring buffer dropped because the pipeline queue was
    /// full.
    pub queue_drops: u64,
    /// Kernel alerts dropped because the queue was full and so was the room
    /// the ring reader holds them in. 0 in files written by an older daemon,
    /// which counted them in `queue_drops`.
    pub queue_dropped_alerts: u64,
    /// The ECS file sink. `None` in files written by an older daemon (and
    /// before the pipeline starts): status reports it as not reported and
    /// does not count it against the exit code.
    pub ecs: Option<EcsStatus>,
    /// The alerts-and-coverage feed (W6). `None` while `forward_dir` is
    /// unset, and in files written by an older daemon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward: Option<EcsStatus>,
    /// Sigma detection (W6). `None` while `sigma_rules_dir` is unset, and
    /// in files written by an older daemon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigma: Option<SigmaStatus>,
}

impl PipelineStatus {
    pub fn from_snapshot(s: &crate::pipeline::PipelineSnapshot) -> Self {
        Self {
            started: true,
            alive: s.alive,
            error: None,
            decode_drops: DecodeDrops {
                truncated: s.decode.truncated,
                unknown_kind: s.decode.unknown_kind,
                version: s.decode.version,
                zero_start: s.decode.zero_start,
            },
            sink_failures: s.sink_failures,
            clock_fallbacks: s.clock_fallbacks,
            live_evicted: s.live_evicted,
            parents_unchecked: s.parents_unchecked,
            queue_drops: 0,
            queue_dropped_alerts: 0,
            ecs: None,
            forward: None,
            sigma: None,
        }
    }

    pub fn lost_at_queue(&self) -> Lost {
        Lost {
            records: self.queue_drops,
            alerts: self.queue_dropped_alerts,
        }
    }

    pub fn failed(error: String) -> Self {
        Self {
            started: false,
            error: Some(error),
            ..Self::default()
        }
    }
}

/// The event store (Task 10). A daemon whose store cannot open keeps
/// running and trying; `open: false` with `error` is how status and coverage
/// see that.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreStatus {
    pub open: bool,
    pub error: Option<String>,
    /// Where the last corrupt day file is kept, since the daemon started. Its
    /// events are in no other file. Gone from here once the daemon deleted it;
    /// `corrupt_deleted` then names its day.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_aside: Option<String>,
    /// The days whose corrupt files were deleted since the daemon started, and
    /// how many: `2026-12-01 (2 files), ...`. Events of them are missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub corrupt_deleted: Option<String>,
    /// The last time in which nothing was stored, once it is over, since the
    /// daemon started: from when to when, how many events, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gap: Option<String>,
    /// The size limit or ENOSPC: telemetry is not being stored. Stays set
    /// until a sweep finds room (Task 10 review M-5).
    pub degraded: bool,
    pub dropped_telemetry: u64,
    pub dropped_alerts: u64,
    /// The daemon's own coverage events that were not stored. Not in the
    /// coverage event's drop counters.
    pub dropped_coverage: u64,
    /// Alerts deleted with a stored day file to make room, before
    /// `retention_days` was up. Not in the coverage event either: they were
    /// stored, and on a busy host this is how the store stays in its limit.
    pub evicted_alerts: u64,
    /// Day files deleted, for their age or to make room, and corrupt ones.
    pub days_deleted: u64,
    /// Failed tries to delete one. It is tried again when room is needed.
    pub delete_errors: u64,
}

/// The launch guard (W1), as `loader::guard_status` derives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardStatus {
    /// `enforce` or `audit`.
    pub state: String,
    /// `bprm` (the guard reads argv at `bprm_check_security`) or `exec`
    /// (the exec-time argv window, audit only).
    pub argv_source: String,
    /// Why the guard is not armed; none when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The load-time self-test: `passed` or `failed`; absent when it did
    /// not run (the guard was not attached or cannot read argv).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selftest: Option<String>,
}

/// Whether enforce rules deny (W1 Task 12).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementStatus {
    /// `enforce_enabled` in the config.
    pub configured: bool,
    /// Configured, and the boot assessment armed it.
    pub armed: bool,
    /// Why it is configured and not armed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Self-protection (W1 Task 11), as `loader::selfprot_status` derives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfProtStatus {
    /// `enforce`, `audit`, `off`, or `partial`: the hooks are attached, and
    /// some of the daemon's own BPF objects are not known to them.
    pub state: String,
    /// The self-protection hooks attached; empty when `off`.
    pub hooks: Vec<String>,
    /// Why it is `off` or `partial`; none otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What the scan workers report of their own sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxStatus {
    /// `null` when landlock is not available (or no worker has reported).
    pub landlock_abi: Option<i32>,
    pub seccomp: bool,
    pub uid: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantineStatus {
    pub items: u64,
    pub bytes: u64,
    /// Responses that left the file where it was, a process that has or may
    /// have it, or no deny entry.
    pub failed: u64,
    /// Not in `failed`: the file is quarantined, but there was not enough time
    /// to know that no process holds it.
    pub unsettled: u64,
}

/// The CLI's event outbox (`state_dir/av/outbox`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboxStatus {
    /// Events the last drain left for the next one (the pipeline was full).
    pub pending: u64,
    /// Spool files set aside under `refused/` since the daemon started.
    pub refused: u64,
}

/// Files due a scan that got no verdict, by reason. `size`, `fs` and
/// `vanished` are by design; the rest are scans that should have happened.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Unscanned {
    pub size: u64,
    pub fs: u64,
    pub vanished: u64,
    pub unresolved: u64,
    pub timeout: u64,
    pub worker_crash: u64,
    pub io_error: u64,
    pub queue_overflow: u64,
    pub down: u64,
    pub kernel_record_drops: u64,
}

impl Unscanned {
    pub fn total(&self) -> u64 {
        [
            self.size,
            self.fs,
            self.vanished,
            self.unresolved,
            self.timeout,
            self.worker_crash,
            self.io_error,
            self.queue_overflow,
            self.down,
            self.kernel_record_drops,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }
}

/// The antivirus scanner (W2). Present exactly when `av_enabled` is true.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerStatus {
    /// `"off"`, `"starting"`, `"running"` or `"down"`.
    pub state: String,
    pub mode: String,
    pub strict: String,
    pub strict_suspended: bool,
    pub workers: u64,
    pub rules_epoch: u64,
    pub rules: u64,
    /// Imported rule sets that files are scanned without, because the rule
    /// file is gone. Absent while none. `packaging/install.sh` reads it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules_missing: Vec<String>,
    /// The same for sets whose file does not hold what was imported.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules_damaged: Vec<String>,
    pub sandbox: SandboxStatus,
    pub backlog: u64,
    pub scanned: u64,
    pub matches: u64,
    pub skipped_by_size: u64,
    pub deny_entries: u64,
    pub quarantine: QuarantineStatus,
    pub outbox: OutboxStatus,
    pub unscanned: Unscanned,
}

impl ScannerStatus {
    /// A scanner that did not start: `down`, with the configured mode.
    pub fn down(cfg: &Config) -> Self {
        Self {
            state: "down".into(),
            mode: match cfg.av_mode {
                AvMode::Audit => "audit",
                AvMode::Enforce => "enforce",
            }
            .into(),
            strict: match cfg.av_strict {
                AvStrict::Off => "off",
                AvStrict::Audit => "audit",
                AvStrict::Enforce => "enforce",
            }
            .into(),
            ..Self::default()
        }
    }

    pub fn from_snapshot(s: &ScannerSnapshot, cfg: &Config) -> Self {
        Self {
            state: s.state.as_str().into(),
            workers: s.workers,
            rules_epoch: s.rules_epoch,
            rules: s.rules,
            rules_missing: s.rules_missing.clone(),
            rules_damaged: s.rules_damaged.clone(),
            sandbox: SandboxStatus {
                landlock_abi: s.landlock_abi,
                seccomp: s.seccomp,
                uid: s.uid,
            },
            backlog: s.backlog,
            scanned: s.scanned,
            matches: s.matches,
            skipped_by_size: s.skipped_by_size,
            deny_entries: s.deny_entries,
            quarantine: QuarantineStatus {
                items: s.quarantine_items,
                bytes: s.quarantine_bytes,
                failed: s.quarantine_failed,
                unsettled: s.quarantine_unsettled,
            },
            outbox: OutboxStatus {
                pending: s.outbox_pending,
                refused: s.outbox_refused,
            },
            unscanned: Unscanned {
                size: s.unscanned(SkipReason::Size),
                fs: s.unscanned(SkipReason::Fs),
                vanished: s.unscanned(SkipReason::Vanished),
                unresolved: s.unscanned(SkipReason::Unresolved),
                timeout: s.unscanned(SkipReason::Timeout),
                worker_crash: s.unscanned(SkipReason::WorkerCrash),
                io_error: s.unscanned(SkipReason::IoError),
                queue_overflow: s.unscanned(SkipReason::QueueOverflow),
                down: s.unscanned(SkipReason::Down),
                kernel_record_drops: s.kernel_record_drops,
            },
            ..Self::down(cfg)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub pid: u32,
    /// `Tier`'s `Display`: `"T2"`, `"T1"`, `"T0"` or `"Tx"`.
    pub tier: String,
    pub reasons: Vec<String>,
    /// Whether the kernel has the fix for the task storage bug. Absent in
    /// files written by an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_check: Option<KernelCheck>,
    /// `CLOCK_BOOTTIME` ns of the last heartbeat; 0 before the first.
    pub heartbeat_ns: u64,
    pub hooks_attached: Vec<String>,
    pub hooks_failed: Vec<String>,
    /// `(hook, reason)` for each of `hooks_failed` (`Loaded::hook_reasons`).
    /// Absent in files written by an older daemon and while none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hook_reasons: Vec<(String, String)>,
    pub drops: Drops,
    pub catalogue: CatalogueStatus,
    pub policy: PolicyStatus,
    /// Absent in files written by an older daemon.
    #[serde(default)]
    pub pipeline: PipelineStatus,
    /// Absent in files written by an older daemon.
    #[serde(default)]
    pub store: StoreStatus,
    /// Tamper detected on this heartbeat (see `daemon::check_link_pins`).
    /// Absent in older files and while none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tamper: Vec<Tamper>,
    /// The latest tamper since the daemon started, kept after the repair.
    /// Absent in older files and while none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_tamper: Option<TamperRecord>,
    /// The launch guard; absent when the policy has no `[launch_guard]`
    /// table, and in files written by an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_guard: Option<GuardStatus>,
    /// Self-protection; absent in files written by an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_protection: Option<SelfProtStatus>,
    /// Absent in files written by an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<EnforcementStatus>,
    /// The boot assessment's state file; absent when enforcement is not
    /// configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_assess: Option<crate::boot_assess::BootState>,
    /// The antivirus scanner. Absent while `av_enabled` is false (and in
    /// older files): absent means "no scanner", never "healthy".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanner: Option<ScannerStatus>,
    /// File integrity (W3). Absent while `fim_enabled` is false and in
    /// older files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fim: Option<crate::fim::FimStatus>,
    /// W4. Absent in older files and when `net_enabled = false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetStatus>,
    /// W5: response actions (kill-lineage, freeze, isolation). Always
    /// written; the defaults when no response thread reported.
    #[serde(default)]
    pub response: ResponseStatus,
    /// The exec canary (item 8 D); absent when it is off or not started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<CanaryStatus>,
    /// The cross-hook exec count (item 8 C); absent when its trampoline
    /// program is not attached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_hook: Option<CrossHookStatus>,
    /// The latest hook-site integrity run (item 8 E); absent while
    /// `integrity_interval_s` is 0 and until the first run finishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<trueroot_events::IntegrityCoverage>,
    /// Work beside the main loop that does not come back ([`crate::side`]).
    /// Absent in older files and while none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stuck: Vec<Stuck>,
    /// A daemon before this one did not stop in order
    /// ([`crate::coverage::AFTER_CRASH`]). Stays until this one ends. Absent
    /// in older files and otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub after_crash: bool,
}

/// Work that has been going on for longer than it can take.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stuck {
    pub work: String,
    pub seconds: u64,
}

/// `status.json` `cross_hook`: execs counted on two dispatch paths
/// ([`crate::xcheck`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossHookStatus {
    /// The function the trampoline count is attached to: `bprm_execve` or
    /// `begin_new_exec`.
    pub variant: String,
    /// Execs that succeeded, counted on the trampoline.
    pub exec_ok: u64,
    /// Times the `sched_process_exec` program ran.
    pub exec_tp: u64,
    /// `exec_ok - exec_tp` at the last reading.
    pub gap: i64,
    /// The lowest gap of the last ten readings.
    pub window_min_gap: i64,
    /// The gap the check measures from; absent for the first ten seconds,
    /// while there is no verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<i64>,
    /// Execs that succeeded and the tracepoint program never counted,
    /// since start.
    #[serde(default)]
    pub lost_execs: u64,
    /// Runs of the trampoline program the kernel skipped because it was
    /// already running on that CPU; a fall of the gap by these is not
    /// tamper.
    #[serde(default)]
    pub recursion_misses: u64,
    /// Runs of the `sched_process_exec` program the kernel skipped for the
    /// same reason. A rise of the gap by these is not tamper. Those that
    /// left no record are `drops.exec_skipped`.
    #[serde(default)]
    pub tp_recursion_misses: u64,
    /// Not armed: this many tasks were in a tracing stop when the check
    /// last tried to take its first reference (it tries once a minute).
    /// Until it is 0 the check raises nothing.
    #[serde(default)]
    pub arming_deferred: u64,
    /// Execs of the last week the tracepoint program never counted, lost
    /// too slowly for a tamper verdict. 0 while there are too few to tell
    /// from noise; above 0 makes the coverage `degraded`.
    #[serde(default)]
    pub slow_loss: u64,
}

/// `status.json` `canary`: the last verdict and the counters since start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryStatus {
    /// `pending` (no verdict yet), `ok`, `late` (inconclusive: losses
    /// moved; or back once a pipeline that was behind had caught up) or
    /// `missing` (tamper).
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ok: Option<jiff::Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default)]
    pub missed: u64,
    #[serde(default)]
    pub late: u64,
    #[serde(default)]
    pub exit_missing: u64,
    #[serde(default)]
    pub spawn_errors: u64,
    /// Records of a round that came back after it was judged.
    #[serde(default)]
    pub late_arrivals: u64,
    /// Rounds in a row, up to the last one, that did not get both records
    /// back. From [`crate::canary::UNPROVEN_MAX`] on, `trueroot status`
    /// exits 1.
    #[serde(default)]
    pub unproven: u64,
}

/// `status.json` `response` (W5 Task 6). Daemon-internal, not frozen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseStatus {
    /// `response_enabled`: false means every command is a dry run.
    pub enabled: bool,
    /// `full`, `fork_only` or `none` (W5 plan Decision 4).
    pub closure: String,
    /// `available` or `unavailable: <reason>`.
    pub freeze: String,
    /// The attached hooks that give a new task its lineage, in the order
    /// they run for one fork (`response::exec::inheritance_of`):
    /// `resp_task_alloc`, `inherit_task_alloc` or `security_task_alloc`,
    /// then `sched_process_fork`.
    pub inheritance: Vec<String>,
    /// The live rows of `RESP_SESSIONS`.
    pub marks: Vec<MarkStatus>,
    /// Kill actions whose outcome is `pending`.
    pub kill_pending: u64,
    /// Held members found outside their freeze cgroup, since start.
    pub thawed: u64,
    /// Held members whose freeze cgroup does not read `frozen 1`.
    pub not_frozen: u64,
    /// Requests refused, since start.
    pub refused: u64,
    /// Forks the kernel ran without the fork program while a kill had no
    /// fork closure, summed over the kills that ended since start. Each
    /// may be a child the kill did not see.
    pub fork_skipped: u64,
    /// The host isolation; `None` while none is attached.
    pub isolation: Option<IsoStatus>,
    /// The last action's result.
    pub last: Option<LastAction>,
}

impl Default for ResponseStatus {
    fn default() -> Self {
        Self {
            enabled: false,
            closure: "none".into(),
            freeze: "unavailable: not probed".into(),
            inheritance: Vec::new(),
            marks: Vec::new(),
            kill_pending: 0,
            thawed: 0,
            not_frozen: 0,
            refused: 0,
            fork_skipped: 0,
            isolation: None,
            last: None,
        }
    }
}

/// One `RESP_SESSIONS` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MarkStatus {
    /// The session root's entity id.
    pub session: String,
    /// `doom` or `hold`.
    pub mode: String,
    /// `CLOCK_BOOTTIME` ns the mark's lease ends.
    pub until_boot_ns: u64,
    pub denied_forks: u64,
    pub denied_execs: u64,
    pub self_kills: u64,
}

/// The host isolation (`ISOLATION`, `ISO_STATS`). Counters are `blocked_*`,
/// not `dropped_*`: a blocked packet is the feature working (W5 plan
/// Decision 9).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IsoStatus {
    /// `audit` or `enforce`.
    pub mode: String,
    pub until_boot_ns: u64,
    pub blocked_in: u64,
    pub blocked_out: u64,
    pub would_block_in: u64,
    pub would_block_out: u64,
    pub passed_rule: u64,
    pub passed_expired: u64,
    pub unparsable: u64,
    pub raw_denied: u64,
    pub gaps: Vec<String>,
    /// `active`, `expired_unremoved` or `state_lost`.
    pub state: String,
}

/// The last response action's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastAction {
    pub id: String,
    pub action: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    pub at: jiff::Timestamp,
}

/// `NET_STATS`, summed over CPUs. The first seven, `dns_sock_full` and
/// `would_deny_lost` are losses; the rest are informational.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetKernel {
    pub ring_full: u64,
    pub flow_full: u64,
    pub dns_full: u64,
    pub dns_budget: u64,
    pub dns_truncated: u64,
    pub dns_malformed: u64,
    pub dns_busy: u64,
    pub dns_untrusted_source: u64,
    pub dns_no_query: u64,
    pub dns_sock_full: u64,
    pub dns_learned: u64,
    pub egress_would_deny: u64,
    pub egress_no_dns: u64,
    pub conn_seen: u64,
    pub send_seen: u64,
    pub dns_seen: u64,
    pub udp_connect_unspec: u64,
    pub udp_send_unspec: u64,
    pub would_deny_lost: u64,
}

/// The daemon's own net counters (`net_names::NetUserStats`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetUser {
    pub unattributed: u64,
    pub name_table_evicted: u64,
    pub flow_rows_emitted: u64,
    pub net_decode_ns: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetStatus {
    /// `"active"`, `"partial"` or `"unavailable"`.
    pub state: String,
    /// `"kernel"` or `"off"`.
    pub dns_learning: String,
    /// `"off"`, `"audit"` or `"audit-only-no-dns"`.
    pub egress: String,
    /// `"own-socket"`, `"host-wide"`, `"mixed"`; `null` before any allowed
    /// connect was graded.
    pub resolver_grade: Option<String>,
    pub resolvers: Vec<String>,
    /// `/etc/resolv.conf` while it does not answer: `resolvers` is then what the
    /// kernel had before. `packaging/install.sh` finds it by the name it has in
    /// [`CatalogueStatus`] too.
    pub unanswered: Vec<String>,
    pub kernel: NetKernel,
    pub user: NetUser,
}

/// Writes [`Status`] to `run_dir/status.json` atomically (temp file and
/// rename), so a reader never sees a half-written file. A thread of its own
/// does it: whoever calls [`Self::write`] is not held up by the directory.
pub struct StatusFile {
    writer: Side<Vec<u8>, ()>,
}

impl StatusFile {
    pub fn start(run_dir: &Path) -> io::Result<Self> {
        let path = run_dir.join(FILE_NAME);
        let writer = Side::start("trueroot-status", move |json: Vec<u8>| {
            if let Err(e) = crate::secure::write_atomic(&path, &json) {
                log::warn!("writing {}: {e}", path.display());
            }
        })?;
        Ok(Self { writer })
    }

    /// Does nothing while the write before is under way.
    pub fn write(&self, s: &Status) -> io::Result<()> {
        if self.busy_for().is_some() {
            return Ok(());
        }
        let mut json = serde_json::to_vec_pretty(s)?;
        json.push(b'\n');
        self.writer.give(json);
        Ok(())
    }

    /// How long the write under way has taken so far.
    pub fn busy_for(&self) -> Option<Duration> {
        self.writer.busy_for()
    }
}
