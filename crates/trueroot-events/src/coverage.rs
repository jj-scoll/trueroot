use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::ecs::ArgvSource;

/// Overall verdict of a coverage report. Never "degraded but green":
/// anything that makes the sensor blind or lossy is `Degraded` or `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoverageStatus {
    /// Every object class is covered and nothing is degraded.
    Full,
    /// Healthy, with known permanent gaps (`permanent_gaps` is non-empty).
    Partial,
    /// Below T2, or a drop or hook failure is new since the last event.
    Degraded,
    /// No sensor at all (tier Tx).
    #[default]
    None,
}

impl CoverageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Degraded => "degraded",
            Self::None => "none",
        }
    }
}

/// A hook that did not attach, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookFailure {
    pub hook: String,
    pub reason: String,
}

/// Kernel-side drop counters (`DROPS`, summed over CPUs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelDrops {
    pub exec: u64,
    pub exit: u64,
    /// Alerts neither ring buffer had room for: policy matches, the records
    /// of the launch guard and of self-protection, and egress alerts, which
    /// `NET_STATS` counts.
    pub policy_match: u64,
    pub scratch_miss: u64,
    pub tgid_map_full: u64,
    /// Additive (Task 9 indices): absent from older events, omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub fork: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub argv_truncated: u64,
    /// Additive (Phase 2 preparatory change; `drop_idx` 7..=11): absent
    /// from older events, omitted when 0. Nothing counts them until W1
    /// (the first four) and W3 (`file_change`) land.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub guard_scan_incomplete: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub guard_argv_unreadable: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ancestor_walk_truncated: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dir_walk_truncated: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub file_change: u64,
    /// Additive: actions of a process outside every guarded lineage
    /// (`lineage.self_protection.record_only`) that were over the budget
    /// for such records, counted instead. Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub record_only_limited: u64,
    /// Additive (EDR item 4): ring records reserved and never delivered,
    /// found by their per-CPU sequence (not a kernel counter: the daemon
    /// counts it). Absent from older events, omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub seq_gap: u64,
    /// Additive: execs that left no record because the kernel skipped the
    /// exec program and nothing made up for it (the daemon counts them).
    /// Omitted when 0, as are the next two.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub exec_skipped: u64,
    /// Additive: runs of the fork program the kernel skipped. An upper
    /// bound on the forks not recorded: it runs for every new thread and
    /// process, and only a process of a tagged parent has a record.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub fork_skipped: u64,
    /// Additive: runs of the exit program the kernel skipped. An upper
    /// bound on the exits not recorded: it runs for every thread, and only
    /// the last one of a process has a record.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub exit_skipped: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Tampering with the sensor that the daemon detected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tamper {
    /// Pins under `/sys/fs/bpf/trueroot/links/` were removed while the
    /// daemon ran. The daemon pins the links again; the event that reports
    /// the removal keeps it even when that succeeds.
    LinksRemoved,
    /// Something other than the daemon's own link sits where a pin belongs
    /// (a symlink, a directory, another BPF object, or `links/` itself
    /// replaced by a non-directory). The daemon removes the impostor and
    /// pins its link again.
    LinksReplaced,
    /// Two object classes reached an inode, and one with a deny rule does
    /// not hold it (W1): the other class has it, or neither. A link can do
    /// that.
    ObjectInTwoClasses,
    /// Ring-buffer records were reserved and never delivered (EDR item 4):
    /// `kernel_drops.seq_gap` rose on this tick. trueroot never discards a
    /// reserved record, so something else did, such as a rootkit's hook on
    /// `bpf_ringbuf_submit`.
    RingGap,
    /// The daemon's canary exec (item 8 D) never came back, while no ring,
    /// queue or decode loss could explain it: exec telemetry is blind, as
    /// when the exec program is detached or replaced, or every tracepoint
    /// program is suppressed.
    CanaryMissing,
    /// Execs succeeded that the `sched_process_exec` program never ran for
    /// (item 8 C): the count taken on a BPF trampoline ran ahead of the
    /// tracepoint program's own. Something keeps tracepoint programs from
    /// running, for some processes at least.
    HookStarved,
    /// The reverse (item 8 C): the tracepoint program's count ran ahead of
    /// the trampoline's, so something keeps trampoline programs from
    /// running.
    TrampolineStarved,
    /// The kernel's ftrace listing (`enabled_functions`) lacks the daemon's
    /// own attached trampoline sites (item 8 E): something filters the
    /// view, as a rootkit that hides its own ftrace hooks does.
    TraceViewFiltered,
    /// `/proc/kallsyms` lacks functions the kernel's BTF names (item 8 E):
    /// something filters the symbol view by keyword, as a rootkit that
    /// hides its hook and taint symbols does.
    SymbolViewFiltered,
    /// The daemon was stopped by a signal or held by a tracer. The watchdog
    /// writes this event, not the daemon; its `tier_reasons` say what the
    /// watchdog did.
    DaemonFrozen,
    /// `trueroot.pid` does not name the daemon that the pinned `CONFIG` map
    /// names, which is running. The watchdog writes this event too.
    PidFileWrong,
}

impl Tamper {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LinksRemoved => "links_removed",
            Self::LinksReplaced => "links_replaced",
            Self::ObjectInTwoClasses => "object_in_two_classes",
            Self::RingGap => "ring_gap",
            Self::CanaryMissing => "canary_missing",
            Self::HookStarved => "hook_starved",
            Self::TrampolineStarved => "trampoline_starved",
            Self::TraceViewFiltered => "trace_view_filtered",
            Self::SymbolViewFiltered => "symbol_view_filtered",
            Self::DaemonFrozen => "daemon_frozen",
            Self::PidFileWrong => "pid_file_wrong",
        }
    }
}

/// How the launch guard is covered (`coverage.launch_guard`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardCoverage {
    /// `enforce`: it can deny. `audit`: it reports only. `uncovered`: it
    /// sees no launch.
    pub state: ObjectState,
    pub argv_source: ArgvSource,
    /// Why the state is less than the policy asks for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// How the daemon protects itself (`coverage.self_protection`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfProtCoverage {
    /// `uncovered` with `hooks` listed: they run, and some of the daemon's
    /// own BPF objects are not known to them (`tier_reasons` names them).
    pub state: ObjectState,
    /// The self-protection hooks that are attached.
    pub hooks: Vec<String>,
}

/// Whether enforce rules deny (`coverage.enforcement`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementCoverage {
    /// The configuration asks for enforcement.
    pub configured: bool,
    /// The kernel is denying.
    pub armed: bool,
    /// Why it is configured and not armed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The latest tamper the daemon detected, kept after the repair so that a
/// later (healthy) report still shows it until the daemon restarts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperRecord {
    pub kinds: Vec<Tamper>,
    pub at: Timestamp,
}

/// One hook-site integrity check (item 8 E).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntegrityCheck {
    /// `watch_list`, `self_sentinel`, `kallsyms_sentinel`, `kprobes` or
    /// `interpreter`.
    pub name: String,
    /// `clean`, `finding` or `unknown`. `unknown` means the check's source
    /// was unreadable or absent: never read it as `clean`.
    pub state: String,
    pub detail: String,
}

/// The latest hook-site integrity run (`coverage.integrity`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IntegrityCoverage {
    pub checked_at: Timestamp,
    pub checks: Vec<IntegrityCheck>,
}

/// Sigma detection (W6), while `sigma_rules_dir` is set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Detection {
    pub rules_loaded: u64,
    /// Rule files that did not load (failed to parse, unreadable, or
    /// refused by the ownership check).
    pub rules_failed: u64,
    pub rules_unsupported: u64,
    /// Exec events detection did not evaluate (also counted in
    /// `userspace_drops.telemetry`).
    pub unevaluated: u64,
    /// The rules directory itself was refused on the latest load; the
    /// previous rule set, if any, is still in use.
    pub load_error: bool,
}

/// Userspace drop counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserspaceDrops {
    /// Exec/exit events lost before they reached the store (pipeline queue
    /// full, store queue full or store degraded), or that the ECS feed did
    /// not get (the store may still hold those), or that detection did not
    /// evaluate.
    pub telemetry: u64,
    /// Kernel alerts the full pipeline queue had no room for, alerts the
    /// store's priority queue refused, or alerts that the forward feed did
    /// not get; the store may still hold those last ones.
    pub alerts: u64,
    /// Running processes the daemon had no room to remember. No event is
    /// lost; later ones of such a process lack its details. Additive:
    /// omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub processes_forgotten: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObjectState {
    /// At least one enforce-mode deny rule guards it.
    Enforce,
    /// Rules guard it, none of them an enforce-mode deny.
    Audit,
    /// No rule guards it.
    Uncovered,
}

impl ObjectState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Audit => "audit",
            Self::Uncovered => "uncovered",
        }
    }
}

/// How one protected object class is covered under the active policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectCoverage {
    pub class: String,
    pub state: ObjectState,
    pub reason: String,
}

/// Sensor coverage report, serialised under `lineage.coverage`.
///
/// `scan_backlog` and `skipped_by_size` are absent (not zero) while no
/// scanner exists: absent means "not applicable", never "none".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Coverage {
    pub status: CoverageStatus,
    /// `"T2"`, `"T1"`, `"T0"` or `"Tx"`.
    pub tier: String,
    pub tier_reasons: Vec<String>,
    pub hooks_attached: Vec<String>,
    pub hooks_failed: Vec<HookFailure>,
    pub kernel_drops: KernelDrops,
    pub userspace_drops: UserspaceDrops,
    pub store_degraded: bool,
    pub objects: Vec<ObjectCoverage>,
    pub permanent_gaps: Vec<String>,
    /// Processes seeded into the kernel's lineage maps at start.
    pub seeded: u64,
    pub seed_fixups: u64,
    pub catalogue_unmatchable: Vec<String>,
    /// Additive: what the daemon itself uses. Absent from older events and
    /// when `/proc/self` could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<Resources>,
    pub policy_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_backlog: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped_by_size: Option<u64>,
    /// Additive (Task 15): tampering the daemon detected on the tick that
    /// emitted this event. Absent from older events, omitted when empty.
    /// Non-empty means the status is `degraded`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tamper: Vec<Tamper>,
    /// Additive (Task 15 fix round 1): the latest tamper since the daemon
    /// started, repaired or not. Absent from older events and while none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_tamper: Option<TamperRecord>,
    /// Additive (`trueroot plan`): one opaque signature per file rule of
    /// the policy in force, sorted. A signature covers what decides whether
    /// an operation leaves a `policy_match` record (every class's id, paths
    /// and exclusions, the rule's class's hooks and suffixes, its tags or
    /// decoys, and its `except_openers`), and not the rule's id, action or
    /// mode. Absent from older events and while no policy is applied.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub watched: Vec<String>,
    /// Additive (W6): Sigma detection's rule and evaluation counts. Absent
    /// while detection is off and from older events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detection: Option<Detection>,
    /// Additive (W1), each absent from older events and until the daemon
    /// reports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_guard: Option<GuardCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_protection: Option<SelfProtCoverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<EnforcementCoverage>,
    /// Additive (W3): file integrity. Absent from older events and while
    /// file integrity is disabled: absent means "not applicable".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fim: Option<crate::fim::FimCoverage>,
    /// Additive (W4): absent from older events and while the `net` group is
    /// disabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkCoverage>,
    /// Additive (W5): response actions. Absent from older events and while
    /// no mark, no isolation and no pending kill exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseCoverage>,
    /// Additive (item 8 E): the latest hook-site integrity run. Absent from
    /// older events, while `integrity_interval_s` is 0 and until the first
    /// run finishes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<IntegrityCoverage>,
    /// Additive: a daemon before this one did not stop in order, so events from
    /// before the crash can be missing; how many, nothing knows. Only in the
    /// first report after it. Absent from older events and otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub after_crash: bool,
}

/// The daemon process's own resource use (`coverage.resources`), read when
/// the event was made. Its child processes are not in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Resources {
    /// `RssAnon`: the heap and stacks, without file-backed pages.
    pub anonymous_bytes: u64,
    /// `VmRSS`.
    pub rss_bytes: u64,
    /// User and system time since the daemon started.
    pub cpu_time_ms: u64,
    pub open_files: u64,
}

/// What response actions are live (`coverage.response`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseCoverage {
    /// Sessions with a doom mark.
    pub doomed: u64,
    /// Sessions with a hold mark.
    pub held: u64,
    pub kill_pending: u64,
    /// Held members found outside their freeze cgroup, since start.
    pub thawed: u64,
    pub not_frozen: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation: Option<IsolationCoverage>,
}

/// The host isolation, while one is attached.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IsolationCoverage {
    /// `audit` or `enforce`.
    pub mode: String,
    pub lease_remaining_s: u64,
    /// `active`, `expired_unremoved` or `state_lost`.
    pub state: String,
    pub gaps: Vec<String>,
}

/// Network loss counters since the daemon started (`NET_STATS` summed over
/// CPUs, and the daemon's own). Each is omitted when 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetDrops {
    #[serde(skip_serializing_if = "is_zero")]
    pub ring_full: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub flow_full: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub dns_full: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub dns_budget: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub dns_truncated: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub dns_malformed: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub dns_busy: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub dns_sock_full: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub unattributed: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub name_table_evicted: u64,
}

impl NetDrops {
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }
}

/// How the network sensor is covered (`coverage.network`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCoverage {
    /// `active`: all five programs attached. `partial`: some did.
    /// `unavailable`: none did, or there is no cgroup2 hierarchy.
    pub state: String,
    /// `kernel` or `off`.
    pub dns_learning: String,
    /// `audit`, `audit-only-no-dns` or `off`.
    pub egress: String,
    /// `own-socket`, `host-wide` or `mixed`; absent until a name matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_grade: Option<String>,
    #[serde(default, skip_serializing_if = "NetDrops::is_zero")]
    pub drops: NetDrops,
}
