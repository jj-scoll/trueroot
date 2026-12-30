//! Every map in the kernel/userspace contract (`trueroot_common::maps`).
//!
//! Each static's symbol name equals its `trueroot_common::maps` constant;
//! `trueroot/tests/ebpf_object.rs` checks the object for all of them. The
//! userspace loader pins every map under `/sys/fs/bpf/trueroot/maps/<NAME>`
//! and reuses a compatible pin on restart.
//!
//! Task 9 reads and writes the lineage, catalogue, scratch, event and drop
//! maps; the policy maps get readers in Task 13. Capacities not set by the
//! plan are noted.

use core::{ffi::c_void, ptr};

use crate::argv::{ArgvWork, CpuWork};
use crate::exec::EarlyExec;
use crate::guard::GuardWork;
use aya_ebpf::{
    bindings::{BPF_F_NO_PREALLOC, bpf_map_type},
    btf_maps::{Array, HashMap, LruHashMap, PerCpuArray, RingBuf},
    macros::btf_map,
};
use trueroot_common::foreign::StartRow;
use trueroot_common::net::{
    DNS_LEARNED_MAX, DNS_RESOLVERS_MAX, DNS_SOCK_MAX, DnsHashKey, DnsKey, DnsSockVal, DnsVal,
    EGRESS_RULES_MAX, EGRESS_SETS_MAX, EgressRule, EgressSet, FlowKey, FlowVal, NET_FLOWS_MAX,
    NetCtl, RawDnsLearn, net_stat,
};
use trueroot_common::{
    ALERT_RING_BYTES, ANY_DIR_MAX, ArgKey, AvDenyEntry, CatalogueEntry, DAEMON_CGROUP_LEVELS,
    DirClass, EventHeader, ExecScratch, FimWatch, FlagKey, GuardTest, InodeKey, IsoAllowKey,
    IsolationState, LAUNCH_PARENTS_MAX, LAUNCH_UNITS_MAX, LaunchCfg, NAMED_MAX, NameKey, OpenerKey,
    RuleSet, SEED_FORKS_MAX, SELF_IDS_ROWS, SelfId, SelfSeen, SelfSeenKey, SessionMark, SessionRef,
    TaskLineage, UNTAGGED_OBJ_MAX, UnitKey, UntaggedEntry, WEB_UNITS_MAX, WebUnitKey,
    av_config_idx, av_drop_idx, config_idx, drop_idx, iso_stat, seed_ctl, xcount,
};

/// BPF task storage. aya-ebpf 0.3 has no `TaskStorage`
/// map type and its `btf_map_def!` is private, so this mirrors that macro's
/// flat layout by hand (spike 0.3, `docs/spikes/taskstorage.md`). The
/// userspace loader needs `EbpfLoader::allow_unsupported_maps()` for it.
#[repr(C)]
pub struct TaskStorageDef<V: 'static> {
    r#type: *const [i32; bpf_map_type::BPF_MAP_TYPE_TASK_STORAGE as usize],
    key: *const i32,
    value: *const V,
    max_entries: *const [i32; 0],
    map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
}

// SAFETY: the fields are BTF placeholders that are never dereferenced; the
// loader rewrites references to the symbol into the map fd.
unsafe impl<V> Sync for TaskStorageDef<V> {}

impl<V> TaskStorageDef<V> {
    const fn new() -> Self {
        Self {
            r#type: ptr::null(),
            key: ptr::null(),
            value: ptr::null(),
            max_entries: ptr::null(),
            map_flags: ptr::null(),
        }
    }

    /// The map pointer helpers such as `bpf_task_storage_get` take.
    #[inline(always)]
    pub fn as_ptr(&'static self) -> *mut c_void {
        ptr::from_ref(self).cast_mut().cast()
    }
}

/// Lineage per task.
#[btf_map]
pub static TASK_LINEAGE: TaskStorageDef<TaskLineage> = TaskStorageDef::new();

/// tgid -> lineage mirror for programs without task storage (plan: 65 536,
/// never LRU).
#[btf_map]
pub static LINEAGE_BY_TGID: HashMap<u32, TaskLineage, 65536> = HashMap::new();

/// Child process -> the process that forked it and that one's parent, while
/// `SEED_CTL[ON]` is 1.
#[btf_map]
pub static SEED_FORKS: HashMap<SessionRef, [SessionRef; 2], SEED_FORKS_MAX> = HashMap::new();

/// Indexed by `seed_ctl`. Shared, so its counter is bumped atomically.
#[btf_map]
pub static SEED_CTL: Array<u64, { seed_ctl::LEN as usize }> = Array::new();

/// tgid -> the program the process was started as, and whether it loaded a
/// file that not only root can write (`foreign.rs`). As many as
/// `LINEAGE_BY_TGID`: only processes with lineage have a row.
#[btf_map]
pub static FOREIGN_CODE: HashMap<u32, StartRow, 65536> = HashMap::new();

/// pid -> bprm rounds between `security_bprm_check` and exec (plan: LRU,
/// 16 384).
#[btf_map]
pub static EXEC_SCRATCH: LruHashMap<u32, ExecScratch, 16384> = LruHashMap::new();

/// The exec a task is in, for `exec::on_committed`. Per task, not per CPU:
/// an LSM program can be preempted, and another run of it on the same CPU
/// would write over a per-CPU value. Made at the task's first exec and kept
/// until it ends: `exec::before_early` says why it is not freed earlier.
#[btf_map]
pub static EXEC_EARLY: TaskStorageDef<EarlyExec> = TaskStorageDef::new();

/// pid -> where `exec::on_committed` works out the tags; a row is there only
/// while it runs for that task. Not LRU: a row in use must not go to another
/// task. The kernel allocates all rows when the map is made, so the work
/// needs no memory then, and a row that is removed is free at once.
#[btf_map]
pub static EXEC_WORK: HashMap<u32, ArgvWork, EXEC_WORK_MAX> = HashMap::new();

/// Tasks that can be in `exec::on_committed` at the same time: one on each
/// CPU, and on a preemptible kernel those that were preempted in it.
const EXEC_WORK_MAX: usize = 1024;

/// Catalogue by executable inode. Capacity chosen here (4096).
#[btf_map]
pub static CATALOGUE_INODE: HashMap<InodeKey, CatalogueEntry, 4096> = HashMap::new();

/// Catalogue by interpreter argv token. Capacity chosen here (1024).
#[btf_map]
pub static CATALOGUE_ARGV: HashMap<ArgKey, CatalogueEntry, 1024> = HashMap::new();

/// Unsafe-launch flags per catalogue entry (set; value unused). Capacity
/// chosen here (1024).
#[btf_map]
pub static UNSAFE_FLAGS: HashMap<FlagKey, u8, 1024> = HashMap::new();

/// Catalogue entries with `units`: (executable, cgroup leaf name) ->
/// entry (web-runtime slice 4). Looked up once per exec, by hash.
#[btf_map]
pub static WEB_UNITS: HashMap<WebUnitKey, CatalogueEntry, WEB_UNITS_MAX> = HashMap::new();

/// Raw events to userspace. The loader overrides the size with
/// `Config::ringbuf_bytes` (default 8 MiB, the value here).
#[btf_map]
pub static EVENTS: RingBuf<EventHeader, { 8 << 20 }> = RingBuf::new();

/// Per-CPU drop counters, indexed by `drop_idx`.
#[btf_map]
pub static DROPS: PerCpuArray<u64, { drop_idx::LEN as usize }> = PerCpuArray::new();

/// `SEQ[0]`, per CPU: records in `EVENTS` this CPU stamped with a ring
/// sequence (EDR item 4). Incremented only after a successful reserve, so a gap in what
/// userspace receives is a record reserved and never delivered.
#[btf_map]
pub static SEQ: PerCpuArray<u64, 1> = PerCpuArray::new();

/// Alerts that `EVENTS` had no room for. Fixed size.
#[btf_map]
pub static ALERTS: RingBuf<EventHeader, { ALERT_RING_BYTES as usize }> = RingBuf::new();

/// `SEQ` for the records in `ALERTS`. Each ring is checked in its own order:
/// an alert that overflowed can arrive long after the records of `EVENTS`
/// stamped around it.
#[btf_map]
pub static ALERT_SEQ: PerCpuArray<u64, 1> = PerCpuArray::new();

/// The cross-hook counts, indexed by `xcount` (item 8 C): execs counted on
/// a BPF trampoline and by the tracepoint program, which userspace
/// compares. A shared `Array`, bumped atomically: the verifier inlines its
/// lookup in a JITed program, so the increment calls no helper that a hook
/// on `bpf_map_lookup_elem` could filter (a per-CPU array's lookup is a
/// call on 6.1 and 6.8).
#[btf_map]
pub static XCOUNT: Array<u64, { xcount::LEN as usize }> = Array::new();

/// `HEARTBEAT[0]`: `CLOCK_BOOTTIME` ns of the daemon's last beat.
#[btf_map]
pub static HEARTBEAT: Array<u64, 1> = Array::new();

/// Daemon settings, indexed by `config_idx`.
#[btf_map]
pub static CONFIG: Array<u64, { config_idx::LEN as usize }> = Array::new();

/// The cgroup directories the daemon is in, nearest first.
#[btf_map]
pub static DAEMON_CGROUP: Array<u64, { DAEMON_CGROUP_LEVELS as usize }> = Array::new();

/// `POLICY_SEL[0]`: which policy set (0 = A, 1 = B) is live.
#[btf_map]
pub static POLICY_SEL: Array<u32, 1> = Array::new();

/// Object inode -> class id, per policy set. Capacity chosen here (4096).
#[btf_map]
pub static OBJ_CLASS_A: HashMap<InodeKey, u32, 4096> = HashMap::new();
#[btf_map]
pub static OBJ_CLASS_B: HashMap<InodeKey, u32, 4096> = HashMap::new();

/// Directory inode -> the class of what is inside it, per policy set.
#[btf_map]
pub static DIR_CLASS_A: HashMap<InodeKey, DirClass, 1024> = HashMap::new();
#[btf_map]
pub static DIR_CLASS_B: HashMap<InodeKey, DirClass, 1024> = HashMap::new();

/// (directory, name) -> class id, for a named file that does not exist
/// yet, per policy set. Capacity `NAMED_MAX` (512, owner ruling 2026-12-09).
#[btf_map]
pub static NAMED_A: HashMap<NameKey, u32, NAMED_MAX> = HashMap::new();
#[btf_map]
pub static NAMED_B: HashMap<NameKey, u32, NAMED_MAX> = HashMap::new();

/// Name -> class id, for a name guarded in every directory, per policy set.
/// The key's `dir` is `ANY_DIR_DEV` or `ANY_DIR_CHILD_DEV` and a `dir_word`.
#[btf_map]
pub static ANY_DIR_A: HashMap<NameKey, u32, ANY_DIR_MAX> = HashMap::new();
#[btf_map]
pub static ANY_DIR_B: HashMap<NameKey, u32, ANY_DIR_MAX> = HashMap::new();

/// Class id -> rules, per policy set. Capacity chosen here (1024).
#[btf_map]
pub static RULES_A: HashMap<u32, RuleSet, 1024> = HashMap::new();
#[btf_map]
pub static RULES_B: HashMap<u32, RuleSet, 1024> = HashMap::new();

/// Opener sets (set; value unused), per policy set. Capacity chosen here
/// (1024).
#[btf_map]
pub static OPENERS_A: HashMap<OpenerKey, u8, 1024> = HashMap::new();
#[btf_map]
pub static OPENERS_B: HashMap<OpenerKey, u8, 1024> = HashMap::new();

/// Issue #83 (B2): decoy inode -> the untagged rule that audits a read of
/// it, per policy set. `CONFIG[UNTAGGED_N_A + sel]` is its entry count.
#[btf_map]
pub static UNTAGGED_OBJ_A: HashMap<InodeKey, UntaggedEntry, UNTAGGED_OBJ_MAX> = HashMap::new();
#[btf_map]
pub static UNTAGGED_OBJ_B: HashMap<InodeKey, UntaggedEntry, UNTAGGED_OBJ_MAX> = HashMap::new();

/// The `[launch_guard]` table, per policy set (`LaunchCfg::enabled` 0:
/// the policy has none).
#[btf_map]
pub static LAUNCH_CFG_A: Array<LaunchCfg, 1> = Array::new();
#[btf_map]
pub static LAUNCH_CFG_B: Array<LaunchCfg, 1> = Array::new();

/// Executables allowed to launch an agent CLI unattended (set; value
/// unused), per policy set.
#[btf_map]
pub static LAUNCH_PARENTS_A: HashMap<InodeKey, u8, LAUNCH_PARENTS_MAX> = HashMap::new();
#[btf_map]
pub static LAUNCH_PARENTS_B: HashMap<InodeKey, u8, LAUNCH_PARENTS_MAX> = HashMap::new();

/// systemd units allowed to launch an agent CLI unattended: a cgroup v2
/// name -> its index in the generation's unit names, per policy set.
#[btf_map]
pub static LAUNCH_UNITS_A: HashMap<UnitKey, u32, LAUNCH_UNITS_MAX> = HashMap::new();
#[btf_map]
pub static LAUNCH_UNITS_B: HashMap<UnitKey, u32, LAUNCH_UNITS_MAX> = HashMap::new();

/// The launch guard's scan, keyed by pid (`guard::GuardWork`). Never
/// per-CPU: an LSM program can be preempted mid-scan (plan: 1024).
#[btf_map]
pub static GUARD_SCRATCH: LruHashMap<u32, GuardWork, 1024> = LruHashMap::new();

/// The launch guard's load-time self-test (KW1-c); `exe` zero outside it.
#[btf_map]
pub static GUARD_TEST: Array<GuardTest, 1> = Array::new();

/// The daemon's own maps, programs and links (set; value unused), which
/// self-protection keeps from tagged lineages. The loader adds ids as it
/// loads and then deletes the rest (`self_ids.rs`); a daemon that found no
/// room for all says so in its status.
#[btf_map]
pub static SELF_IDS: HashMap<SelfId, u8, { SELF_IDS_ROWS as usize }> = HashMap::new();

/// Self-protection's repeat collapse (`selfprot::first_in_window`): the
/// last record of each key and the repeats counted since (kernel-only;
/// capacity not set by a plan: an evicted key records again).
#[btf_map]
pub static SELF_SEEN: LruHashMap<SelfSeenKey, SelfSeen, 4096> = LruHashMap::new();

/// The exec program's argv walk state (`argv::ArgvWork`: over the BPF
/// stack limit).
#[btf_map]
pub static ARGV_WORK: PerCpuArray<CpuWork, 1> = PerCpuArray::new();

/// [`ARGV_WORK`] for the recovery program (`exec::on_recover`): it can run
/// on a CPU where the exec program was preempted with its walk half done.
#[btf_map]
pub static RECOVER_WORK: PerCpuArray<RecoverWork, 1> = PerCpuArray::new();

/// The value of [`RECOVER_WORK`]. 0.1.0-rc.4 pins the map without `_other_size`.
/// It may have taken it, guarded again, from a rollback to 0.1.0-rc.3, which
/// left it open to writes. With another size the loader replaces that pin.
#[repr(C)]
pub struct RecoverWork {
    pub w: CpuWork,
    _other_size: u64,
}

/// W3. Watched objects by inode (plan D5: 16 384).
#[btf_map]
pub static FIM_INODE: HashMap<InodeKey, FimWatch, 16384> = HashMap::new();

/// W3. Watched directories by inode (plan D5: 4 096).
#[btf_map]
pub static FIM_DIR: HashMap<InodeKey, FimWatch, 4096> = HashMap::new();

// W5 (response). `trueroot_rfork` (`response.rs`) reads `RESP_ACTIVE` and
// reads and counts in `RESP_SESSIONS`; no program touches the rest yet.

/// `RESP_ACTIVE[0]`: the number of rows in `RESP_SESSIONS`.
#[btf_map]
pub static RESP_ACTIVE: Array<u32, 1> = Array::new();

/// Agent session -> its response mark (kill or hold).
#[btf_map]
pub static RESP_SESSIONS: HashMap<SessionRef, SessionMark, 64> = HashMap::new();

/// `ISOLATION[0]`: the host isolation lease.
#[btf_map]
pub static ISOLATION: Array<IsolationState, 1> = Array::new();

/// What isolation lets through (set; value unused), plus one cgroup marker
/// row per cgroup an entry names.
#[btf_map]
pub static ISO_ALLOW: HashMap<IsoAllowKey, u8, 64> = HashMap::new();

/// Per-CPU isolation counters, indexed by `iso_stat`.
#[btf_map]
pub static ISO_STATS: PerCpuArray<u64, { iso_stat::LEN as usize }> = PerCpuArray::new();

/// (socket cgroup id, zero address, remote port, protocol) -> packet count
/// of what an audit isolation would have blocked. Inserts fail once 64 keys
/// exist, so the sample is the first 64.
#[btf_map]
pub static ISO_SAMPLE: HashMap<IsoAllowKey, u64, 64> = HashMap::new();

// W2 (antivirus).
/// The files a scan found bad, with the change time and size it saw.
/// Written by the daemon in enforce mode only; never LRU, so a full table
/// is a failed insert the daemon counts.
#[btf_map]
pub static AV_DENY: HashMap<InodeKey, AvDenyEntry, 4096> = HashMap::new();

/// Antivirus settings, indexed by `av_config_idx`. All 0 (audit) until the
/// daemon writes them.
#[btf_map]
pub static AV_CONFIG: Array<u64, { av_config_idx::LEN as usize }> = Array::new();

/// Per-CPU antivirus counters, indexed by `av_drop_idx`.
#[btf_map]
pub static AV_DROPS: PerCpuArray<u64, { av_drop_idx::LEN as usize }> = PerCpuArray::new();

// W4 (network). Never LRU: a full map is a counted failed insert
// (`NET_STATS`), not a silent eviction.

/// Per-CPU network counters, indexed by `net_stat`.
#[btf_map]
pub static NET_STATS: PerCpuArray<u64, { net_stat::LEN as usize }> = PerCpuArray::new();

/// `NET_CTL[0]`: what the daemon tells the net programs.
#[btf_map]
pub static NET_CTL: Array<NetCtl, 1> = Array::new();

/// One row per (process, destination, port, protocol) per window; the
/// daemon drains it.
#[btf_map]
pub static NET_FLOWS: HashMap<FlowKey, FlowVal, { NET_FLOWS_MAX as usize }> = HashMap::new();

/// Addresses the configured resolvers returned, by queried name.
#[btf_map]
pub static DNS_LEARNED: HashMap<DnsKey, DnsVal, { DNS_LEARNED_MAX as usize }> = HashMap::new();

/// `sock_row` of a socket, or one of the keys after it -> who sent a query to
/// a resolver from it.
#[btf_map]
pub static DNS_SOCK: HashMap<u64, DnsSockVal, { DNS_SOCK_MAX as usize }> = HashMap::new();

/// The resolver addresses (set; value unused), v4-mapped.
#[btf_map]
pub static DNS_RESOLVERS: HashMap<[u8; 16], u32, { DNS_RESOLVERS_MAX as usize }> = HashMap::new();

/// `DNS_HASH_KEY[0]`: the key of the name hash, generated once per host.
#[btf_map]
pub static DNS_HASH_KEY: Array<DnsHashKey, 1> = Array::new();

/// The DNS parser's state (over the BPF stack limit). `rec` is the
/// `KIND_DNS_LEARN` record of the reply being read: the question name is
/// read into `rec.name`, the fields every record of the reply shares are
/// written once, and each learned address is sent from here with one
/// `bpf_ringbuf_output`. The size is part of the pinned map: changing it
/// replaces the pin on upgrade.
#[repr(C)]
pub struct DnsScratch {
    pub busy: u32,
    pub _pad: u32,
    pub rec: RawDnsLearn,
    pub rest: [u8; 336],
}

#[btf_map]
pub static DNS_SCRATCH: PerCpuArray<DnsScratch, 1> = PerCpuArray::new();

/// Egress rule slots, per policy set.
#[btf_map]
pub static EGRESS_RULES_A: Array<EgressRule, EGRESS_RULES_MAX> = Array::new();
#[btf_map]
pub static EGRESS_RULES_B: Array<EgressRule, EGRESS_RULES_MAX> = Array::new();

/// Destination sets, per policy set.
#[btf_map]
pub static EGRESS_SETS_A: Array<EgressSet, EGRESS_SETS_MAX> = Array::new();
#[btf_map]
pub static EGRESS_SETS_B: Array<EgressSet, EGRESS_SETS_MAX> = Array::new();

/// `CONFIG[idx]`, 0 when unset.
#[inline(always)]
pub fn config(idx: u32) -> u64 {
    CONFIG.get(idx).copied().unwrap_or(0)
}

/// `now_boot - HEARTBEAT[0] <= CONFIG[HEARTBEAT_TIMEOUT_NS]`. A heartbeat
/// that was never written (0) or lies in the future counts as stale, so a
/// missing daemon always falls open.
#[inline(always)]
pub fn heartbeat_fresh() -> bool {
    let beat = HEARTBEAT.get(0).copied().unwrap_or(0);
    if beat == 0 {
        return false;
    }
    // SAFETY: helper with no arguments; available from 5.8, the floor.
    let now = unsafe { aya_ebpf::helpers::generated::bpf_ktime_get_boot_ns() };
    now >= beat && now - beat <= config(config_idx::HEARTBEAT_TIMEOUT_NS)
}

/// True when enforcement is on and the daemon's heartbeat is fresh:
/// `CONFIG[ENFORCE_ENABLED] == 1 && heartbeat_fresh()`.
#[inline(always)]
pub fn enforcing() -> bool {
    config(config_idx::ENFORCE_ENABLED) == 1 && heartbeat_fresh()
}
