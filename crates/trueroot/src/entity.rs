//! Entity cache: turns decoded kernel records into ECS [`Event`]s, keeping
//! just enough per-process state to fill `lineage.chain` and
//! `lineage.tag_origin`.
//!
//! The kernel only emits exec, exit and policy-match records, so a process
//! enters the cache at its first exec. A parent that was forked but never
//! exec'd (a subshell, say) is invisible: the pid-to-entity index has no row
//! for it and the chain starts at its first catalogued descendant.
//!
//! Memory is bounded: at most `cap` entities are kept. Those that ended go
//! first ([`Keep`]), so uptime alone never evicts a running process: its
//! later events keep their executable, chain and tag origins, and so do its
//! children's. Evicting an ancestor shortens its descendants' chains; it
//! never makes `observe` fail. Only more running processes than `cap` (or
//! that many lost exit records) evict a live one, which is counted
//! ([`EntityCache::live_evicted`]). A chain is at most [`MAX_CHAIN`] entities
//! (self plus 63 ancestors).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::path::{Component, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trueroot_common::{
    AUDIT_UNSET, EventHeader, InodeKey, RawAvHit, RawExec, RawExecTags, RawExit, RawFork,
    RawLaunchGuard, RawPolicyMatch, RawSelfProtection, SessionRef, av_hit_kind, dirs, guard_flag,
    hook_bit, match_kind, self_cgroup, self_flag, self_hook, self_proc, self_signal_stops,
    tags as tagbits,
};
use trueroot_events::{
    ArgvSource, AuditUser, AvAction, Effective, EntityId, Event, EventId, File, FsDirectory,
    GuardInfo, Lineage, MatchKind, Mode, Opener, Parent, Process, Rule, Scan, SelfProtInfo, Tag,
    TagOrigin, User, severity,
};
use trueroot_policy::{SELF_CLASS, SELF_RULE};
// W4 (network).
use trueroot_common::net::{self, RawDnsLearn, RawNetConn};
use trueroot_events::{Destination, EgressMatch, NetConnect, NetFlow, Network};

use crate::catalogue::ResolvedCatalogue;
use crate::clock::Clock;
use crate::decode::RawEvent;
use crate::net_names::{NameTable, NetUserStats, View, wire_to_dotted};
use crate::policy_maps::PolicyNames;
use crate::procfs::Procfs;
use crate::seed::{SeedProc, SeedRecord};
use crate::token_bucket::TokenBucket;

/// Longest `lineage.chain`, root to self.
pub const MAX_CHAIN: usize = 64;

/// The most start times [`EntityCache::sweep`] reads at a time, some 10 us
/// each.
const SWEEP_READS: usize = 4096;

/// Parents whose start time is read per second, at most; see
/// [`EntityCache::confirm_parents`].
const PARENT_READS: u64 = 1000;

/// kthreadd, the parent of every kernel thread and of most programs the
/// kernel starts itself (header pids are global).
pub(crate) const KTHREADD_PID: u32 = 2;

/// Addresses the name table keeps (W4).
pub const NET_NAMES_CAP: usize = 8192;

/// `/proc/sys/kernel/random/boot_id`, the host's current boot identity.
pub fn read_boot_id() -> io::Result<String> {
    Ok(
        trueroot_common::fsid::read_proc("sys/kernel/random/boot_id")?
            .trim()
            .to_owned(),
    )
}

/// Finds the cwd of the process `(tgid, start_ns)`, or `None` when it cannot
/// be sure it is that process.
type CwdResolver = Box<dyn Fn(u32, u64) -> Option<PathBuf> + Send>;

/// A cached parent: its entity and the pid it had.
type ParentRef = (EntityId, u32);

/// How much an entry is worth keeping. The lowest is evicted first, and in
/// each the one that has been in it the longest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Keep {
    /// It exited, or its pid was seen again under another start time.
    Ended,
    Live,
    /// Live, and an alert of its own or of its children needs it as the
    /// origin of a tag.
    LiveTagged,
}

/// What the cache remembers about one process.
struct Entry {
    place: Place,
    pid: u32,
    start_ns: u64,
    /// `ts_boot_ns` of the exit record; `None` while live. When that record
    /// was lost, the latest that the process can have ended. A pid link to an
    /// exited process is valid only for children forked before this.
    exit_ns: Option<u64>,
    parent: Option<ParentRef>,
    executable: String,
    /// Since when (boot time) the process is known to run `executable`.
    image_ns: u64,
    /// The program before that one, and since when it ran.
    image_before: Option<(u64, String)>,
    /// `SeedProc::read_ns` of a seeded process, else 0.
    seeded_ns: u64,
    /// Catalogue id of the last exec's match, 0 for none.
    catalogue_id: u32,
    tags: u32,
    /// What the kernel adds to the tags of a process that this one forks.
    child_tags: u32,
    origins: Vec<TagOrigin>,
    /// The last exec was the daemon's own executable, run as `watchdog`.
    watchdog: bool,
}

impl Entry {
    fn keep(&self) -> Keep {
        match (self.exit_ns, self.tags) {
            (Some(_), _) => Keep::Ended,
            (None, 0) => Keep::Live,
            (None, _) => Keep::LiveTagged,
        }
    }

    /// The program this process ran from `first` to `last` (boot time);
    /// empty when it ran more than one, or when no record says which.
    /// `None` when the pid was not this process's for all of that time.
    fn program_during(&self, first: u64, last: u64) -> Option<&str> {
        if first < self.start_ns || self.exit_ns.is_some_and(|x| x < last) {
            return None;
        }
        if self.image_ns <= first {
            return Some(&self.executable);
        }
        Some(match &self.image_before {
            Some((since, exe))
                if *since <= first && (last < self.image_ns || *exe == self.executable) =>
            {
                exe
            }
            _ => "",
        })
    }
}

/// Where an entry stands in the order of eviction. The number is unique.
type Place = (Keep, u64);

/// The place of an entry that [`EntityCache::remember`] has yet to put in.
const UNPLACED: Place = (Keep::Live, 0);

pub struct EntityCache {
    boot_id: String,
    cap: usize,
    by_entity: HashMap<EntityId, Entry>,
    /// Every entry once, the next to evict first.
    order: BTreeMap<Place, EntityId>,
    /// The number of the next [`Place`].
    next_place: u64,
    /// Latest process (tgid) to its entity. An exited process stays mapped
    /// (its orphaned children still name it as their fork-time parent) until
    /// the pid is reused or the entity is evicted, so the map is bounded by
    /// `cap`. Every link taken from it is validated by start time.
    by_pid: HashMap<u32, EntityId>,
    catalogue: HashMap<u32, String>,
    policy_names: PolicyNames,
    cwd_of: CwdResolver,
    /// Seed records by tgid (see [`Self::add_seeded`]).
    seeded: HashMap<u32, SeedRecord>,
    ns_per_tick: u64,
    /// Events stamped with `now` because `CLOCK_BOOTTIME` was unreadable.
    clock_fallbacks: Arc<AtomicU64>,
    /// See [`Self::live_evicted`].
    live_evicted: Arc<AtomicU64>,
    /// See [`Self::parents_unchecked`].
    parents_unchecked: Arc<AtomicU64>,
    /// See [`Self::set_running`].
    running: Option<(Box<dyn Procs>, Duration)>,
    /// When [`Self::sweep`] last ran.
    swept: Option<Instant>,
    parent_reads: TokenBucket,
    /// See [`Self::set_own_exe`].
    own_exe: Option<InodeKey>,
    /// W4: names learned for addresses, and the net counters.
    net_names: NameTable,
    net_stats: Arc<NetUserStats>,
}

/// `/proc/<pid>/stat`, from [`Procfs::own`]. The process chose its own name, so
/// the name can hold any byte; every other field is ASCII.
pub fn read_stat(pid: u32) -> io::Result<String> {
    let stat = Procfs::own()?.read(pid, "stat")?;
    Ok(String::from_utf8_lossy(&stat).into_owned())
}

/// Ends its process with the test.
#[cfg(test)]
pub(crate) struct Running(pub(crate) std::process::Child);

#[cfg(test)]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A shell that waits on its input, with `name` as its process name.
///
/// `spawn` returns when the child's exec has let go of this process's memory.
/// The kernel sets the new name a little after that, so until the shell has
/// said something its name can still be this thread's.
#[cfg(test)]
pub(crate) fn process_called(name: &[u8]) -> Running {
    use std::os::unix::ffi::OsStrExt;
    let t = tempfile::tempdir().unwrap();
    let link = t.path().join(std::ffi::OsStr::from_bytes(name));
    let path = std::env::var_os("PATH").unwrap();
    let sh = std::env::split_paths(&path)
        .map(|d| d.join("sh"))
        .find(|p| p.exists());
    std::os::unix::fs::symlink(sh.unwrap(), &link).unwrap();
    let mut child = std::process::Command::new(&link)
        .args(["-c", "echo; read x"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let said = child.stdout.as_mut().unwrap();
    io::Read::read_exact(said, &mut [0]).unwrap();
    let comm = std::fs::read(format!("/proc/{}/comm", child.id())).unwrap();
    assert_eq!(comm.strip_suffix(b"\n"), Some(name));
    Running(child)
}

/// `starttime` (field 22, clock ticks since boot) from `/proc/<pid>/stat`
/// text. The command name is in parentheses and may contain spaces and
/// parentheses, so parsing starts after the last `)`.
pub fn stat_start_ticks(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // `rest` starts at field 3 (state); field 22 is the 20th token.
    rest.split_ascii_whitespace().nth(19)?.parse().ok()
}

/// Which processes run now: [`ProcFs`], or a test's own.
pub trait Procs: Send {
    /// The pid of every process; `None` when they cannot be listed.
    fn pids(&self) -> Option<HashSet<u32>>;
    /// When process `pid` started, in clock ticks since boot. `Ok(None)`: no
    /// process has that pid.
    fn start_ticks(&self, pid: u32) -> io::Result<Option<u64>>;
}

/// [`Procs`] from [`Procfs::own`].
pub struct ProcFs;

impl Procs for ProcFs {
    fn pids(&self) -> Option<HashSet<u32>> {
        // A listing cut short is an error: it would make running processes
        // look gone.
        let pids = Procfs::own().and_then(Procfs::pids);
        let pids = pids.inspect_err(|e| log::warn!("listing the processes: {e}"));
        Some(pids.ok()?.into_iter().collect())
    }

    fn start_ticks(&self, pid: u32) -> io::Result<Option<u64>> {
        match read_stat(pid) {
            Ok(stat) => stat_start_ticks(&stat)
                .map(Some)
                .ok_or_else(|| io::ErrorKind::InvalidData.into()),
            // ESRCH: it ended between the open and the read.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

/// [`Procs`] that looks nobody up, and says so.
struct NoProcs;

impl Procs for NoProcs {
    fn pids(&self) -> Option<HashSet<u32>> {
        None
    }

    fn start_ticks(&self, _: u32) -> io::Result<Option<u64>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Accepts a cwd only when it is an absolute path that is not a deleted
/// directory (the kernel renders those as `"<path> (deleted)"`).
pub fn clean_cwd(cwd: PathBuf) -> Option<PathBuf> {
    let s = cwd.to_str()?;
    (cwd.is_absolute() && !s.ends_with(" (deleted)")).then_some(cwd)
}

fn start_ticks_of(tgid: u32) -> Option<u64> {
    stat_start_ticks(&read_stat(tgid).ok()?)
}

/// `<tgid>/cwd` in [`Procfs::own`], but only if `tgid` is still the process
/// that started at `start_ns`: the stat start time must match before and after
/// the read. A reused pid, a process that has exited, a deleted cwd and a
/// non-absolute target all give `None`.
///
/// This is best effort. A live process can still `chdir` between its exec
/// and this read, and a process in another mount namespace or chroot reports
/// a path that means something else from the daemon's root; neither is
/// detectable here. Task 9 should emit `bpf_d_path(&bprm->file->f_path)` in
/// `RawExec.path`, which removes the need for this resolution.
pub fn verified_cwd(tgid: u32, start_ns: u64) -> Option<PathBuf> {
    // SAFETY: `sysconf` has no preconditions.
    let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })
        .ok()
        .filter(|&h| h > 0)?;
    let want = start_ns / (1_000_000_000 / hz);
    if start_ticks_of(tgid)? != want {
        return None;
    }
    let cwd = Procfs::own().ok()?.exe_path(tgid, "cwd").ok()?;
    let cwd = clean_cwd(OsString::from_vec(cwd).into())?;
    (start_ticks_of(tgid)? == want).then_some(cwd)
}

/// ECS `process.exit_code` from the kernel's `task->exit_code` wait
/// status: the exit code for a normal exit, `128 + signal` for a kill (the
/// shell's `$?`).
fn exit_code(status: i32) -> i32 {
    let sig = status & 0x7f;
    if sig == 0 {
        (status >> 8) & 0xff
    } else {
        128 + sig
    }
}

/// The `policy_match` reason says an allow entry matched: the formatter in
/// `EntityCache::policy_match` writes `allow by rule …` for those, and a
/// test drives that formatter through each decision to keep the two tied.
pub fn policy_match_is_allow(reason: &str) -> bool {
    reason.starts_with("allow by rule ")
}

/// Who logged in, by the kernel's audit login uid; `None` in no login.
fn login(raw: &RawExec) -> Option<AuditUser> {
    let set = |v: u32| (v != AUDIT_UNSET).then(|| v.to_string());
    Some(AuditUser {
        id: set(raw.loginuid)?,
        session_id: set(raw.sessionid),
    })
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Where a policy match's file is on its filesystem: `None` when the kernel
/// read no directory. A name that is not there although `dir_info` counts it
/// ends the path as one the kernel could not read does.
fn fs_directory(m: &RawPolicyMatch) -> Option<FsDirectory> {
    let count = (m.dir_info & dirs::COUNT) as usize;
    let mut names: Vec<_> = m
        .dirs
        .split_inclusive(|&b| b == 0)
        .take(count)
        .take_while(|n| n.len() > 1 && n.ends_with(&[0]))
        .map(cstr)
        .collect();
    let truncated = m.dir_info & dirs::ROOT == 0 || names.len() < count;
    if names.is_empty() {
        return (!truncated).then(|| FsDirectory {
            path: ".".into(),
            truncated,
        });
    }
    names.reverse();
    Some(FsDirectory {
        path: names.join("/"),
        truncated,
    })
}

fn kind_of(raw: u32) -> Option<MatchKind> {
    match raw {
        match_kind::EXE => Some(MatchKind::Exe),
        match_kind::SCRIPT => Some(MatchKind::Script),
        match_kind::ARGV => Some(MatchKind::Argv),
        match_kind::CHILD_TAGS => Some(MatchKind::ChildTags),
        match_kind::SEED => Some(MatchKind::Seed),
        match_kind::BASENAME => Some(MatchKind::Basename),
        match_kind::UNIT => Some(MatchKind::Unit),
        _ => None,
    }
}

/// `argv` from the kernel's NUL-separated, fixed-size buffer. `argc` comes
/// from the kernel and is not trusted: at most `buf.len()` arguments are
/// returned, and when it overstates what the buffer holds the empty padding
/// is dropped.
fn parse_args(buf: &[u8], argc: u32) -> Vec<String> {
    let want = (argc as usize).min(buf.len());
    let mut out: Vec<String> = buf
        .split(|&b| b == 0)
        .take(want)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let nuls = buf.iter().filter(|&&b| b == 0).count();
    if want > nuls {
        while out.last().is_some_and(String::is_empty) {
            out.pop();
        }
    }
    out
}

impl EntityCache {
    pub fn new(boot_id: String, cap: usize) -> Self {
        Self {
            boot_id,
            cap: cap.max(1),
            by_entity: HashMap::new(),
            order: BTreeMap::new(),
            next_place: 0,
            by_pid: HashMap::new(),
            catalogue: HashMap::new(),
            policy_names: PolicyNames::default(),
            cwd_of: Box::new(verified_cwd),
            seeded: HashMap::new(),
            ns_per_tick: 10_000_000,
            clock_fallbacks: Arc::new(AtomicU64::new(0)),
            live_evicted: Arc::default(),
            parents_unchecked: Arc::default(),
            running: None,
            swept: None,
            parent_reads: TokenBucket::new(PARENT_READS, PARENT_READS, Instant::now()),
            own_exe: None,
            net_names: NameTable::new(NET_NAMES_CAP),
            net_stats: Arc::default(),
        }
    }

    /// Replaces the name table and the counters the net records feed.
    pub fn set_net(&mut self, names: NameTable, stats: Arc<NetUserStats>) {
        self.net_names = names;
        self.net_stats = stats;
    }

    /// Records a name the kernel learned for an address. Nothing is
    /// emitted. A name that does not decode, or a length the record
    /// cannot hold, teaches nothing.
    pub fn dns_learn(&mut self, r: &RawDnsLearn) {
        let Some(wire) = r.name.get(..usize::from(r.name_len)) else {
            return;
        };
        if let Some(name) = wire_to_dotted(wire) {
            self.net_names.learn(r.addr, &name, r.netns);
            self.net_stats
                .name_table_evicted
                .store(self.net_names.evicted(), Ordering::Relaxed);
        }
    }

    /// A connect, an unconnected send, or a drained flow row. The header
    /// has no start time, so the process is the one the cache last saw
    /// under that pid; an unknown pid gives a process with the pid only.
    ///
    /// A flow row is up to a window old. Its process and program are those
    /// that had the pid during its calls ([`Entry::program_during`]), or
    /// unknown: a process with the pid only, or an empty executable.
    fn net_conn(&mut self, n: &RawNetConn, clock: &dyn Clock) -> Event {
        let began = std::time::Instant::now();
        let h = &n.hdr;
        let stats = self.net_stats.clone();
        let is_flow = matches!(n.op, net::op::FLOW_ROW | net::op::FLOW_ROW_LATE);
        let known = self.by_pid.get(&h.tgid).and_then(|id| {
            let e = self.by_entity.get(id)?;
            let program = match n.op {
                // Two CPUs can store their calls in either order.
                net::op::FLOW_ROW => {
                    e.program_during(n.first_ns.min(h.ts_boot_ns), n.first_ns.max(h.ts_boot_ns))?
                }
                net::op::FLOW_ROW_LATE => return None,
                _ => &e.executable,
            };
            Some((id.clone(), e, program.to_owned()))
        });
        let (process, chain, mut origins) = match known {
            Some((id, e, executable)) => (
                Process {
                    entity_id: id.clone(),
                    pid: h.tgid,
                    executable,
                    args: Vec::new(),
                    parent: e
                        .parent
                        .clone()
                        .map(|(entity_id, pid)| Parent { entity_id, pid }),
                    exit_code: None,
                },
                self.chain(&id),
                e.origins.clone(),
            ),
            None => {
                stats.unattributed.fetch_add(1, Ordering::Relaxed);
                (
                    Process {
                        entity_id: EntityId::new(&self.boot_id, h.tgid, 0),
                        pid: h.tgid,
                        executable: String::new(),
                        args: Vec::new(),
                        parent: None,
                        exit_code: None,
                    },
                    Vec::new(),
                    Vec::new(),
                )
            }
        };
        if is_flow {
            // An exec after the calls can have added tags.
            origins.retain(|o| h.lineage.tags & o.tag.bit() != 0);
        }
        let lineage = self.lineage(h, chain, origins, false);
        // A flow row does not say which network namespace it is from.
        let view = if is_flow {
            View::Any
        } else {
            View::Netns(net::netns_id(n.connects))
        };
        let names = self.net_names.names(&n.daddr, view);
        let v4 = n.family == 4;
        let ip = if v4 {
            std::net::Ipv4Addr::new(n.daddr[12], n.daddr[13], n.daddr[14], n.daddr[15]).to_string()
        } else {
            std::net::Ipv6Addr::from(n.daddr).to_string()
        };
        let dest = Destination {
            ip,
            port: n.dport,
            domain: names.first().map(|n| (*n).to_owned()),
        };
        let network = Network {
            transport: match n.proto {
                6 => "tcp".to_owned(),
                17 => "udp".to_owned(),
                other => other.to_string(),
            },
            ty: if v4 { "ipv4" } else { "ipv6" }.to_owned(),
            direction: "egress".to_owned(),
        };
        let ts = self.stamp(clock, h.ts_boot_ns);
        let id = EventId::new_at(ts);
        let event = if is_flow {
            stats.flow_rows_emitted.fetch_add(1, Ordering::Relaxed);
            // From `ts`, not from the clocks again: they move between two
            // readings, and a single call would start after its end.
            let span = i128::from(h.ts_boot_ns.saturating_sub(n.first_ns));
            let flow = NetFlow {
                dest,
                network,
                count: u64::from(n.count),
                start: jiff::Timestamp::from_nanosecond(ts.as_nanosecond() - span).unwrap_or(ts),
                end: ts,
                // UDP only: a TCP connect is the handshake leaving (#42).
                connect_only: n.proto == 17 && n.connects != 0 && n.connects >= n.count,
            };
            // A flow row carries no uid.
            Event::net_flow(ts, id, process, None, lineage, flow)
        } else if n.verdict == net::verdict::WOULD_DENY {
            let reason = match n.reason {
                net::reason::PORT => "port",
                net::reason::EXPIRED => "expired",
                net::reason::DNS_UNAVAILABLE => "dns_unavailable",
                _ if self.net_names.named(&n.daddr, view) => "never_learned,shared_address",
                // Learned in a third namespace only, maybe for an allowed
                // name: a DNS container asked for the one that connects.
                _ if n.connects != 0 && self.net_names.named(&n.daddr, View::Any) => {
                    "never_learned"
                }
                _ if self.net_names.evicted() == 0 => "literal_ip",
                _ => "never_learned",
            };
            let m = EgressMatch {
                dest,
                network,
                // Named by the generation the kernel walked; an index form
                // when that generation's names are gone or lack the rule.
                rule_id: self
                    .policy_names
                    .get(u64::from(n.policy_gen))
                    .and_then(|g| g.egress_rule(n.rule_idx).map(str::to_owned))
                    .unwrap_or_else(|| format!("egress[{}]", n.rule_idx)),
                mode: if n.mode == 1 {
                    Mode::Enforce
                } else {
                    Mode::Audit
                },
                effective: u8::try_from(n.effective)
                    .ok()
                    .and_then(Effective::from_raw)
                    .unwrap_or(Effective::Audit),
                policy_generation: u64::from(n.policy_gen),
                reason: reason.to_owned(),
            };
            Event::egress_match(ts, id, process, Some(Self::user(h)), lineage, m)
        } else {
            if n.verdict == net::verdict::ALLOWED {
                match n.grade {
                    net::grade::OWN_SOCKET => stats.grade_own.fetch_add(1, Ordering::Relaxed),
                    net::grade::HOST_WIDE => stats.grade_host.fetch_add(1, Ordering::Relaxed),
                    _ => 0,
                };
            }
            let c = NetConnect { dest, network };
            Event::connect(ts, id, process, Some(Self::user(h)), lineage, c)
        };
        let spent = u64::try_from(began.elapsed().as_nanos()).unwrap_or(u64::MAX);
        stats.net_decode_ns.fetch_add(spent, Ordering::Relaxed);
        event
    }

    /// Shared count of events stamped with `now` because the boot clock
    /// could not be read (their timestamps are approximate).
    pub fn clock_fallbacks(&self) -> Arc<AtomicU64> {
        self.clock_fallbacks.clone()
    }

    /// Shared count of processes evicted although no record says that they
    /// ended: later events of theirs, and of their children, lack the
    /// executable, the chain or the tag origins that were cached.
    pub fn live_evicted(&self) -> Arc<AtomicU64> {
        self.live_evicted.clone()
    }

    /// Shared count of cached parents that were taken as they are because
    /// [`PARENT_READS`] was used up or the look failed. Only one whose exit
    /// record was lost and whose pid is in use again is wrong.
    pub fn parents_unchecked(&self) -> Arc<AtomicU64> {
        self.parents_unchecked.clone()
    }

    /// Wall time for a kernel timestamp; falls back to `now_utc` and counts
    /// it when `CLOCK_BOOTTIME` is unreadable.
    fn stamp(&self, clock: &dyn Clock, ts_boot_ns: u64) -> jiff::Timestamp {
        clock.wall(ts_boot_ns).unwrap_or_else(|| {
            self.clock_fallbacks.fetch_add(1, Ordering::Relaxed);
            clock.now_utc()
        })
    }

    /// Catalogue id to entry name, for `tag_origin.catalogue_id`.
    pub fn set_catalogue_names(&mut self, names: HashMap<u32, String>) {
        self.catalogue = names;
    }

    pub fn set_catalogue(&mut self, c: &ResolvedCatalogue) {
        self.catalogue = c.entries.iter().map(|(n, e)| (e.id, n.clone())).collect();
    }

    /// The inode key of the daemon's own executable, which the watchdog runs
    /// too. Without it no process is taken for the watchdog.
    pub fn set_own_exe(&mut self, exe: Option<InodeKey>) {
        self.own_exe = exe;
    }

    /// Processes seeded at start (`seed::seed_existing`), for `Seed` origins.
    /// A seeded tag that no exec-time origin explains (the process, or the
    /// parent it forked from after attach, was seeded) is reported as
    /// `Seed`, naming the process whose match added it. Seed records have
    /// `/proc` tick precision: a record applies to a process only if its
    /// start tick matches, and an origin in another process gets
    /// `start_ticks * ns_per_tick` as its start time (which may differ from
    /// that process's kernel entity id below one tick).
    pub fn add_seeded(&mut self, records: Vec<SeedRecord>, ns_per_tick: u64) {
        self.ns_per_tick = ns_per_tick.max(1);
        for r in records {
            self.seeded.insert(r.tgid, r);
        }
    }

    /// Makes the processes running at daemon start ordinary cache entries
    /// (untagged ones included, unlike [`Self::add_seeded`]), so a child
    /// exec'd later resolves a seeded parent and the exit of a seeded
    /// process carries its executable. Nothing is emitted for them.
    ///
    /// `/proc` has tick precision: a seeded entity's start time is
    /// `start_ticks * ns_per_tick`, at most one tick below the kernel's
    /// `start_ns` for the same process. Events that name the process
    /// (an exit, a policy match, a re-exec) are matched to the seeded entry
    /// by pid and tick and report its id, so a seeded process has one id in
    /// the stream (the same one `seed_origin` uses).
    ///
    /// To leave room for the processes to come, at most `cap / 2` entries
    /// (counting those already cached) are held after seeding; the oldest
    /// processes are kept, being the likeliest ancestors. Returns how many
    /// of `procs` were not cached (over that limit, or pid already cached).
    pub fn add_seeded_procs(&mut self, mut procs: Vec<SeedProc>, ns_per_tick: u64) -> usize {
        self.ns_per_tick = ns_per_tick.max(1);
        // For those whose `image_ns` is not known. Without a clock, no earlier
        // program is claimed for them.
        let now = crate::clock::boottime_ns().unwrap_or(u64::MAX);
        procs.sort_by_key(|p| (p.start_ticks, p.tgid));
        let room = (self.cap / 2).saturating_sub(self.by_entity.len());
        let mut skipped = procs.len();
        for p in procs.into_iter().take(room) {
            if self.by_pid.contains_key(&p.tgid) {
                continue;
            }
            let start_ns = p.start_ticks.saturating_mul(self.ns_per_tick);
            // Sorted by start, so a parent is cached before its children
            // and a cycle is impossible; a cached pid that started later
            // (a live process) is not this process's parent.
            let parent = (p.ppid != p.tgid)
                .then(|| self.by_pid.get(&p.ppid))
                .flatten()
                .filter(|e| {
                    self.by_entity
                        .get(*e)
                        .is_some_and(|e| e.start_ns <= start_ns)
                })
                .map(|e| (e.clone(), p.ppid));
            let id = EntityId::new(&self.boot_id, p.tgid, start_ns);
            self.remember(
                id,
                Entry {
                    place: UNPLACED,
                    pid: p.tgid,
                    start_ns,
                    exit_ns: None,
                    parent,
                    executable: p.executable,
                    // Not the present: programs loaded since, for seconds,
                    // and what it forked meanwhile has its program.
                    image_ns: if p.image_ns == 0 { now } else { p.image_ns },
                    image_before: None,
                    seeded_ns: p.read_ns,
                    catalogue_id: 0,
                    tags: 0,
                    child_tags: 0,
                    origins: Vec::new(),
                    watchdog: false,
                },
                p.tgid,
            );
            skipped -= 1;
        }
        skipped
    }

    /// The seed origin of `tag` for the process in `h`: its own seed
    /// record, else the one of the parent it forked from.
    fn seed_origin(&self, h: &EventHeader, me: &EntityId, tag: Tag) -> Option<TagOrigin> {
        let tick = h.start_ns / self.ns_per_tick;
        let own = self.seeded.get(&h.tgid).filter(|r| r.start_ticks == tick);
        let rec = own.or_else(|| {
            [h.lineage.parent_tgid_at_fork, h.ppid]
                .into_iter()
                .filter(|&p| p != 0 && p != h.tgid)
                .find_map(|p| self.seeded.get(&p).filter(|r| r.start_ticks <= tick))
        })?;
        let o = rec.origin(tag.bit())?;
        let entity = if o.tgid == h.tgid && o.start_ticks == tick {
            me.clone()
        } else {
            EntityId::new(&self.boot_id, o.tgid, o.start_ticks * self.ns_per_tick)
        };
        Some(TagOrigin {
            tag,
            entity,
            match_kind: MatchKind::Seed,
            catalogue_id: self.catalogue_name(o.catalogue_id),
        })
    }

    /// The policy names table the loader publishes each generation into
    /// (`policy_maps::PolicyNames`).
    pub fn set_policy_names(&mut self, names: PolicyNames) {
        self.policy_names = names;
    }

    /// Replaces how a relative `bprm->filename` finds its cwd (default
    /// [`verified_cwd`]). A resolved path is best effort: see
    /// [`verified_cwd`]. `lineage.path_relative == false` therefore means
    /// "absolute, or resolved best-effort", not "verified".
    pub fn set_cwd_resolver(&mut self, f: CwdResolver) {
        self.cwd_of = f;
    }

    /// Lets the cache ask `running` about processes that no record says have
    /// ended: their exit record may have been lost. Without it (the default)
    /// it goes by the records alone. All of them are looked at at most once
    /// per `every`, and only when one would have to be evicted.
    pub fn set_running(&mut self, running: Box<dyn Procs>, every: Duration) {
        self.running = Some((running, every));
    }

    /// Looks processes up in [`Procfs::own`] when that is the daemon's `own`.
    /// In the `/proc` of everybody a lookup can take long, and every event
    /// of the host would wait behind it. So without its own the cache looks
    /// nobody up: a relative path stays one, and a parent counts as not
    /// checked. `every` is that of [`Self::set_running`].
    pub fn look_up_processes(&mut self, own: bool, every: Duration) {
        if own {
            self.set_running(Box::new(ProcFs), every);
        } else {
            self.set_running(Box::new(NoProcs), every);
            self.set_cwd_resolver(Box::new(|_, _| None));
        }
    }

    pub fn len(&self) -> usize {
        self.by_entity.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_entity.is_empty()
    }

    /// Root-to-self chain for `id`, at most [`MAX_CHAIN`] long. Empty when
    /// `id` is not cached.
    pub fn chain(&self, id: &EntityId) -> Vec<EntityId> {
        if !self.by_entity.contains_key(id) {
            return Vec::new();
        }
        let mut chain = Vec::new();
        let mut cur = Some(id);
        while let Some(c) = cur {
            if chain.len() == MAX_CHAIN {
                break;
            }
            chain.push(c.clone());
            cur = self
                .by_entity
                .get(c)
                .and_then(|e| e.parent.as_ref())
                .map(|(p, _)| p)
                .filter(|p| self.by_entity.contains_key(*p));
        }
        chain.reverse();
        chain
    }

    /// The event of one record. `None` for a file change: that is not an
    /// event yet; the pipeline hands it to the file-integrity worker with
    /// [`Self::writer`]. `None` too for a kernel thread's exit.
    pub fn observe(&mut self, raw: RawEvent, clock: &dyn Clock) -> Option<Event> {
        Some(match raw {
            RawEvent::Exec(e) => self.exec(&e, clock),
            RawEvent::Exit(e) => return self.exit(&e, clock),
            RawEvent::PolicyMatch(m) => self.policy_match(&m, clock),
            RawEvent::LaunchGuard(g) => self.launch_guard(&g, clock),
            RawEvent::SelfProtection(s) => self.self_protection(&s, clock),
            RawEvent::NetConn(n) => self.net_conn(&n, clock),
            RawEvent::AvHit(a) => return self.av_hit(&a, clock),
            RawEvent::FileChange(_) => return None,
        })
    }

    /// The process in `h` as an event describes it, with its user and
    /// lineage: the writer of a file change.
    pub fn writer(&mut self, h: &EventHeader) -> (Process, User, Lineage) {
        let (process, chain, origins) = self.existing(h);
        let lineage = self.lineage(h, chain, origins, false);
        (process, Self::user(h), lineage)
    }

    /// The entity of the process in `h`: the cached entity it is, else the
    /// kernel's id. A seeded process (see [`Self::add_seeded_procs`]) is
    /// recognised by pid and start tick, since its cached start time has
    /// tick precision.
    fn entity_of(&self, h: &EventHeader) -> EntityId {
        let exact = EntityId::new(&self.boot_id, h.tgid, h.start_ns);
        if h.start_ns == 0 || self.by_entity.contains_key(&exact) {
            return exact;
        }
        let tick = h.start_ns / self.ns_per_tick;
        self.by_pid
            .get(&h.tgid)
            .filter(|id| {
                self.by_entity
                    .get(*id)
                    .is_some_and(|e| e.start_ns != 0 && e.start_ns / self.ns_per_tick == tick)
            })
            .cloned()
            .unwrap_or(exact)
    }

    /// The cached parent of the process in `h`. Tries the fork-time parent
    /// (`parent_tgid_at_fork`, which survives reparenting to init or a
    /// subreaper) and then the current `ppid`. A pid link is accepted only
    /// if the entity it names started strictly before the child: that
    /// rejects a reused pid and any stale link, and makes parent cycles
    /// impossible. An exited parent is still a valid parent.
    fn parent_of(&self, h: &EventHeader, me: &EntityId) -> Option<ParentRef> {
        [h.lineage.parent_tgid_at_fork, h.ppid]
            .into_iter()
            .filter(|&pid| pid != 0)
            .find_map(|pid| {
                let e = self.by_pid.get(&pid)?;
                let parent = self.by_entity.get(e)?;
                // A zero start time means "unknown" (a seeded or partial
                // record): no ordering can be checked, so the link is kept
                // rather than rejecting every parent. Otherwise the parent
                // must have started first and, if exited, not before the
                // child was forked (`child.start_ns` is the fork time): that
                // rejects a pid since reused by a never-exec'd process.
                let known = h.start_ns != 0 && parent.start_ns != 0;
                let ordered = !known
                    || (parent.start_ns < h.start_ns
                        && parent.exit_ns.is_none_or(|x| h.start_ns <= x));
                (e != me && ordered).then(|| (e.clone(), pid))
            })
    }

    /// Ends the cached parents of the process in `h` whose pid belongs to
    /// another process by now: their exit record was lost, or is still to
    /// come. The new owner need not have a record of its own (a fork without
    /// lineage has none). Over [`PARENT_READS`] a second the cached parent is
    /// trusted unseen, and counted. One process that is not in the cache can
    /// use them up: each of its events asks again.
    ///
    /// When nobody has the pid any more, the cached owner is taken to have
    /// ended just now and stays the parent. That is the common case, a parent
    /// whose exit record is on its way; a second owner that has ended as well
    /// looks the same.
    fn confirm_parents(&mut self, h: &EventHeader) {
        if self.running.is_none() {
            return;
        }
        let at_fork = h.lineage.parent_tgid_at_fork;
        let now = (h.ppid != at_fork).then_some(h.ppid);
        for pid in [Some(at_fork), now].into_iter().flatten() {
            let Some(id) = self.by_pid.get(&pid).cloned() else {
                continue;
            };
            let unsure = self
                .by_entity
                .get(&id)
                .is_some_and(|e| e.exit_ns.is_none() && e.start_ns != 0 && e.start_ns < h.start_ns);
            if !unsure {
                continue;
            }
            if !self.parent_reads.take(1, Instant::now()) {
                self.parents_unchecked.fetch_add(1, Ordering::Relaxed);
                return;
            }
            match self.by_entity.get(&id).map(|e| self.ended_by(e)) {
                Some(Ok(Some(by))) => self.end(&id, by),
                Some(Err(_)) => {
                    self.parents_unchecked.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    /// When the process of `e` had ended at the latest, if it no longer runs.
    fn ended_by(&self, e: &Entry) -> io::Result<Option<u64>> {
        let Some((running, _)) = &self.running else {
            return Ok(None);
        };
        Ok(match running.start_ticks(e.pid)? {
            Some(t) if t == e.start_ns / self.ns_per_tick => None,
            Some(t) => Some(t.saturating_mul(self.ns_per_tick)),
            None => Some(crate::clock::boottime_ns().unwrap_or(u64::MAX)),
        })
    }

    /// Notes that `id` ended, at `by` at the latest. An exit record that comes
    /// later sets the time right.
    fn end(&mut self, id: &EntityId, by: u64) {
        if let Some(e) = self.by_entity.get_mut(id) {
            e.exit_ns.get_or_insert(by);
            self.move_to(id, Keep::Ended);
        }
    }

    /// Ends every process that no longer runs although no record says so. One
    /// listing finds the pids that are gone; the start time, which tells a
    /// reused pid, is read for [`SWEEP_READS`] of the others, the next to be
    /// evicted first. At most once per interval (see [`Self::set_running`]),
    /// so that short-lived processes cannot make it run for each of them.
    fn sweep(&mut self) {
        let Some((running, every)) = &self.running else {
            return;
        };
        if self.swept.is_some_and(|t| t.elapsed() < *every) {
            return;
        }
        self.swept = Some(Instant::now());
        let Some(pids) = running.pids() else {
            return;
        };
        let now = crate::clock::boottime_ns().unwrap_or(u64::MAX);
        let mut reads = SWEEP_READS;
        let mut gone = Vec::new();
        for id in self.order.range((Keep::Live, 0)..).map(|(_, id)| id) {
            let Some(e) = self.by_entity.get(id) else {
                continue;
            };
            let by = if !pids.contains(&e.pid) {
                Some(now)
            } else if reads > 0 && e.start_ns != 0 {
                reads -= 1;
                self.ended_by(e).ok().flatten()
            } else {
                None
            };
            gone.extend(by.map(|by| (id.clone(), by)));
        }
        for (id, by) in gone {
            self.end(&id, by);
        }
    }

    fn user(h: &EventHeader) -> User {
        User::new(h.uid.to_string(), h.euid.to_string())
    }

    fn session(&self, s: SessionRef) -> Option<String> {
        (s.root_tgid != 0)
            .then(|| EntityId::new(&self.boot_id, s.root_tgid, s.root_start_ns).to_string())
    }

    /// Resolves a relative `bprm->filename`; the bool is `path_relative`.
    fn executable(&self, tgid: u32, start_ns: u64, path: &str) -> (String, bool) {
        if path.starts_with('/') {
            return (path.to_owned(), false);
        }
        // Any doubt (empty path, unverified process, deleted or relative
        // cwd) leaves the path as-is and flagged.
        let resolved = if path.is_empty() {
            None
        } else {
            (self.cwd_of)(tgid, start_ns).and_then(clean_cwd)
        };
        let Some(cwd) = resolved else {
            return (path.to_owned(), true);
        };
        let mut full = cwd;
        for c in std::path::Path::new(path).components() {
            match c {
                Component::CurDir => {}
                other => full.push(other.as_os_str()),
            }
        }
        (full.to_string_lossy().into_owned(), false)
    }

    /// Tag origins for a process that holds `tags` after an exec. A tag this
    /// exec added names the process itself (`WEB_SPAWN` with kind
    /// `web_spawn` and no catalogue id); an older one is kept; an
    /// inherited one comes from the parent's origin (so it always names the
    /// nearest adder), or, when the parent did not have the tag but its exec
    /// matched a catalogue entry with the tag in its `child_tags`, from that
    /// entry; failing all of those, from a seed record ([`Self::add_seeded`]).
    ///
    /// What a parent passes on, a process has from its fork on, so one that is
    /// cached (`prior`) has it there. A tag that is not there came with an exec
    /// of its own that has no record. No parent gave it, and it gets no origin.
    ///
    /// `own` is the record's `(tags_added, match_kind, catalogue_id)`; a
    /// fork adds nothing and passes zeros.
    fn origins(
        &self,
        me: &EntityId,
        h: &EventHeader,
        own: (u32, u32, u32),
        parent: Option<&EntityId>,
        prior: Option<&Entry>,
    ) -> Vec<TagOrigin> {
        let (tags_added, own_kind, own_catalogue) = own;
        let tags = h.lineage.tags;
        let parent = parent
            .filter(|_| prior.is_none())
            .and_then(|p| self.by_entity.get(p).map(|e| (p, e)));
        let mut out = Vec::new();
        for tag in Tag::ALL {
            let bit = tag.bit();
            if tags & bit == 0 {
                continue;
            }
            if tags_added & bit != 0 {
                // WEB_SPAWN comes from the web-spawn rule and HANDOFF from
                // the taint of the file exec'd, never from a catalogue hit,
                // so `own_kind` says nothing about them.
                let named = match tag {
                    Tag::WebSpawn => Some((MatchKind::WebSpawn, None)),
                    Tag::Handoff => Some((MatchKind::Handoff, None)),
                    _ => kind_of(own_kind).map(|mk| (mk, self.catalogue_name(own_catalogue))),
                };
                if let Some((match_kind, catalogue_id)) = named {
                    out.push(TagOrigin {
                        tag,
                        entity: me.clone(),
                        match_kind,
                        catalogue_id,
                    });
                }
                continue;
            }
            if let Some(o) = prior.and_then(|p| p.origins.iter().find(|o| o.tag == tag)) {
                out.push(o.clone());
            } else if let Some(o) =
                parent.and_then(|(_, e)| e.origins.iter().find(|o| o.tag == tag))
            {
                out.push(o.clone());
            } else if let Some((pid, pe)) = parent
                && pe.tags & bit == 0
                && pe.child_tags & bit != 0
                && pe.catalogue_id != 0
            {
                out.push(TagOrigin {
                    tag,
                    entity: pid.clone(),
                    match_kind: MatchKind::ChildTags,
                    catalogue_id: self.catalogue_name(pe.catalogue_id),
                });
            } else if let Some(o) = self.seed_origin(h, me, tag) {
                out.push(o);
            }
        }
        out
    }

    fn catalogue_name(&self, id: u32) -> Option<String> {
        (id != 0)
            .then(|| self.catalogue.get(&id).cloned())
            .flatten()
    }

    fn remember(&mut self, id: EntityId, mut entry: Entry, pid: u32) {
        let keep = entry.keep();
        let former = self.by_pid.insert(pid, id.clone());
        if let Some(former) = former.filter(|f| *f != id) {
            self.move_to(&former, Keep::Ended);
        }
        if let Some(e) = self.by_entity.get_mut(&id) {
            entry.place = e.place;
            *e = entry;
            self.move_to(&id, keep);
            return;
        }
        while self.by_entity.len() >= self.cap {
            let next = self.order.first_key_value();
            if next.is_some_and(|((keep, _), _)| *keep != Keep::Ended) {
                self.sweep();
            }
            let Some(((keep, _), old)) = self.order.pop_first() else {
                break;
            };
            if keep != Keep::Ended {
                let n = self.live_evicted.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 1024 == 1 {
                    log::warn!("entity cache full: live process evicted ({n} so far)");
                }
            }
            if let Some(e) = self.by_entity.remove(&old)
                && self.by_pid.get(&e.pid) == Some(&old)
            {
                self.by_pid.remove(&e.pid);
            }
        }
        entry.place = self.place(keep);
        self.order.insert(entry.place, id.clone());
        self.by_entity.insert(id, entry);
    }

    fn place(&mut self, keep: Keep) -> Place {
        self.next_place += 1;
        (keep, self.next_place)
    }

    /// Moves `id` behind the others that are kept as `keep`; one that is
    /// there already stays in its place.
    fn move_to(&mut self, id: &EntityId, keep: Keep) {
        let to = self.place(keep);
        let Some(e) = self.by_entity.get_mut(id) else {
            return;
        };
        if e.place.0 != keep {
            self.order.remove(&e.place);
            self.order.insert(to, id.clone());
            e.place = to;
        }
    }

    fn lineage(
        &self,
        h: &EventHeader,
        chain: Vec<EntityId>,
        origins: Vec<TagOrigin>,
        path_relative: bool,
    ) -> Lineage {
        let mut l = Lineage::new(Tag::from_bits(h.lineage.tags));
        l.agent_session = self.session(h.lineage.agent_session);
        l.web_session = (h.lineage.web_session.root_tgid != 0).then(|| {
            EntityId::new(
                &self.boot_id,
                h.lineage.web_session.root_tgid,
                h.lineage.web_session.root_start_ns,
            )
        });
        // A detached web payload names the runtime (WEB_RUNTIME's origin),
        // not the spawn: WEB_SPAWN's origin is left out, as it always comes
        // with WEB_RUNTIME (`tags::web_spawn`).
        l.orphan_of = {
            let mut v: Vec<EntityId> = Vec::new();
            let named = h.lineage.orphan_of & !tagbits::WEB_SPAWN;
            for o in origins.iter().filter(|o| named & o.tag.bit() != 0) {
                if !v.contains(&o.entity) {
                    v.push(o.entity.clone());
                }
            }
            v
        };
        l.chain = chain;
        l.tag_origin = origins;
        l.path_relative = path_relative;
        l
    }

    fn exec(&mut self, raw: &RawExec, clock: &dyn Clock) -> Event {
        let h = &raw.hdr;
        self.confirm_parents(h);
        let me = self.entity_of(h);
        let prior = self.by_entity.get(&me);
        // A re-exec after reparenting must not lose the original parent.
        let parent = self
            .parent_of(h, &me)
            .or_else(|| prior.and_then(|p| p.parent.clone()));
        let origins = self.origins(
            &me,
            h,
            (raw.tags_added, raw.match_kind, raw.catalogue_id),
            parent.as_ref().map(|p| &p.0),
            prior,
        );
        let (executable, path_relative) = self.executable(h.tgid, h.start_ns, &cstr(&raw.path));
        let args = parse_args(&raw.args, raw.argc);
        let (runs, image_ns, image_before) = match prior {
            // The seeding saw another program later: its record comes next,
            // or was lost.
            Some(p) if h.ts_boot_ns < p.seeded_ns && p.executable != executable => {
                (p.executable.clone(), p.image_ns.max(p.seeded_ns), None)
            }
            // A seeded program can be the one this very record is about.
            _ => (
                executable.clone(),
                h.ts_boot_ns,
                prior
                    .filter(|p| p.image_ns < h.ts_boot_ns)
                    .map(|p| (p.image_ns, p.executable.clone())),
            ),
        };
        let seeded_ns = prior.map_or(0, |p| p.seeded_ns);
        self.remember(
            me.clone(),
            Entry {
                place: UNPLACED,
                pid: h.tgid,
                start_ns: h.start_ns,
                exit_ns: None,
                parent: parent.clone(),
                executable: runs,
                image_ns,
                image_before,
                seeded_ns,
                catalogue_id: raw.catalogue_id,
                tags: h.lineage.tags & tagbits::ALL,
                child_tags: h.lineage.child_tags,
                origins: origins.clone(),
                // By inode: a path or an argv alone is anyone's to copy. The
                // subcommand sets it apart from the scan workers, which run
                // the same file on hostile input.
                watchdog: self.own_exe == Some(raw.exe)
                    && raw.args.split(|&b| b == 0).nth(1) == Some(b"watchdog".as_slice()),
            },
            h.tgid,
        );
        let chain = self.chain(&me);
        // Named, though never cached: a program the kernel started itself
        // then differs from one whose parent is unknown.
        let parent = parent.or_else(|| {
            (h.ppid == KTHREADD_PID)
                .then(|| (EntityId::new(&self.boot_id, KTHREADD_PID, 0), KTHREADD_PID))
        });
        let ts = self.stamp(clock, h.ts_boot_ns);
        Event::process_exec(
            ts,
            EventId::new_at(ts),
            Process {
                entity_id: me,
                pid: h.tgid,
                executable,
                args,
                parent: parent.map(|(entity_id, pid)| Parent { entity_id, pid }),
                exit_code: None,
            },
            Some(User {
                audit: login(raw),
                ..Self::user(h)
            }),
            self.lineage(h, chain, origins, path_relative),
        )
    }

    /// Records a process forked from one with lineage (context RULING 10).
    /// Nothing is emitted. The child is cached with its parent, the
    /// parent's executable at the fork (a fork keeps the image) and origins
    /// for the tags it inherited, so a child that never execs (a subshell)
    /// still links its own descendants to the process that added their tags.
    /// A child already cached (a duplicate record) is left as it is; a
    /// seeded one keeps its id and program.
    pub fn fork(&mut self, raw: &RawFork) {
        let h = &raw.hdr;
        let me = self.entity_of(h);
        if self.by_entity.get(&me).is_some_and(|e| e.seeded_ns == 0) {
            return;
        }
        self.confirm_parents(h);
        let seeded = self.by_entity.get(&me);
        let parent = self.parent_of(h, &me);
        let (executable, image_ns) = match (seeded, &parent) {
            (Some(e), _) => (e.executable.clone(), e.image_ns),
            (None, Some((p, _))) => self.by_entity.get(p).map_or_else(Default::default, |e| {
                match e.program_during(h.start_ns, h.start_ns) {
                    Some(exe) if !exe.is_empty() => (exe.to_owned(), h.start_ns),
                    // The parent may have exec'd since. The other events take
                    // its program as the best guess; no flow row does.
                    _ => (e.executable.clone(), u64::MAX),
                }
            }),
            (None, None) => Default::default(),
        };
        let seeded_ns = seeded.map_or(0, |e| e.seeded_ns);
        let origins = self.origins(&me, h, (0, 0, 0), parent.as_ref().map(|p| &p.0), None);
        self.remember(
            me,
            Entry {
                place: UNPLACED,
                pid: h.tgid,
                start_ns: h.start_ns,
                exit_ns: None,
                parent,
                executable,
                image_ns,
                image_before: None,
                seeded_ns,
                catalogue_id: 0,
                tags: h.lineage.tags & tagbits::ALL,
                child_tags: h.lineage.child_tags,
                origins,
                watchdog: false,
            },
            h.tgid,
        );
    }

    /// What an exec gives its process, from the program that the kernel never
    /// skips. Nothing is emitted. If the exec has a record too, that comes next
    /// and says the same; if not, the origins are here for the events to come
    /// and for the children. The entry keeps the program it has: this record
    /// names none.
    pub fn exec_tags(&mut self, raw: &RawExecTags) {
        let h = &raw.hdr;
        let me = self.entity_of(h);
        if !self.by_entity.contains_key(&me) {
            self.fork(&RawFork { hdr: *h });
        }
        let own = (raw.tags_added, raw.match_kind, raw.catalogue_id);
        let origins = self.origins(&me, h, own, None, self.by_entity.get(&me));
        let Some(e) = self.by_entity.get_mut(&me) else {
            return;
        };
        e.tags = h.lineage.tags & tagbits::ALL;
        e.child_tags = h.lineage.child_tags;
        e.catalogue_id = raw.catalogue_id;
        e.origins = origins;
        let keep = e.keep();
        self.move_to(&me, keep);
    }

    /// Process, chain and origins for a record that is not an exec. Works for
    /// an entity the cache has never seen (chain through its cached parent,
    /// no origins). Such a process has not exec'd since the daemon started
    /// (an exec would have cached it), so it runs the image it was forked
    /// with: its cached parent's executable, as for [`Self::fork`]. With no
    /// cached parent the executable is unknown (empty). A dropped or evicted
    /// exec record makes this the parent's image instead of its own.
    fn existing(&mut self, h: &EventHeader) -> (Process, Vec<EntityId>, Vec<TagOrigin>) {
        let me = self.entity_of(h);
        if !self.by_entity.contains_key(&me) {
            self.confirm_parents(h);
        }
        match self.by_entity.get(&me) {
            Some(e) => (
                Process {
                    entity_id: me.clone(),
                    pid: h.tgid,
                    executable: e.executable.clone(),
                    args: Vec::new(),
                    parent: e
                        .parent
                        .clone()
                        .map(|(entity_id, pid)| Parent { entity_id, pid }),
                    exit_code: None,
                },
                self.chain(&me),
                e.origins.clone(),
            ),
            None => {
                let parent = self.parent_of(h, &me);
                let mut chain = parent
                    .as_ref()
                    .map(|p| self.chain(&p.0))
                    .unwrap_or_default();
                if chain.len() == MAX_CHAIN {
                    chain.remove(0);
                }
                chain.push(me.clone());
                let executable = parent
                    .as_ref()
                    .and_then(|(p, _)| self.by_entity.get(p))
                    .map(|e| e.executable.clone())
                    .unwrap_or_default();
                (
                    Process {
                        entity_id: me,
                        pid: h.tgid,
                        executable,
                        args: Vec::new(),
                        parent: parent.map(|(entity_id, pid)| Parent { entity_id, pid }),
                        exit_code: None,
                    },
                    chain,
                    Vec::new(),
                )
            }
        }
    }

    /// `None` for a kernel thread: a child of kthreadd that never exec'd
    /// (`/proc` seeding skips kernel threads too). A user-mode helper the
    /// kernel started under kthreadd exec'd, is cached, and is reported.
    fn exit(&mut self, raw: &RawExit, clock: &dyn Clock) -> Option<Event> {
        let h = &raw.hdr;
        if h.ppid == KTHREADD_PID && !self.by_entity.contains_key(&self.entity_of(h)) {
            return None;
        }
        let (mut process, chain, origins) = self.existing(h);
        process.exit_code = Some(exit_code(raw.exit_code));
        // The pid stays mapped (see `by_pid`): orphaned children still name
        // this process as their fork-time parent, within `exit_ns`.
        if let Some(e) = self.by_entity.get_mut(&process.entity_id) {
            e.exit_ns = Some(h.ts_boot_ns);
            self.move_to(&process.entity_id, Keep::Ended);
        }
        // The pid had an earlier owner whose exit record was lost.
        if let Some(id) = self
            .by_pid
            .get(&h.tgid)
            .filter(|id| **id != process.entity_id)
            && self
                .by_entity
                .get(id)
                .is_some_and(|e| e.start_ns < h.start_ns)
        {
            self.end(&id.clone(), h.start_ns);
        }
        let ts = self.stamp(clock, h.ts_boot_ns);
        Some(Event::process_exit(
            ts,
            EventId::new_at(ts),
            process,
            Some(Self::user(h)),
            self.lineage(h, chain, origins, false),
        ))
    }

    fn policy_match(&mut self, m: &RawPolicyMatch, clock: &dyn Clock) -> Event {
        let h = &m.hdr;
        let (process, chain, origins) = self.existing(h);
        let mut lineage = self.lineage(h, chain, origins, false);
        // Names by the generation the kernel walked, so a record decoded
        // after a swap is not read against the newer policy's indexes.
        let names = self.policy_names.get(u64::from(m.policy_gen));
        let n = names.as_deref();
        lineage.policy_generation = Some(u64::from(m.policy_gen));
        lineage.object_class = Some(
            n.and_then(|n| n.class(m.class_id))
                .map_or_else(|| format!("class-{}", m.class_id), str::to_owned),
        );
        lineage.mode = match m.mode {
            0 => Some(Mode::Audit),
            1 => Some(Mode::Enforce),
            _ => None,
        };
        let foreign_code = m.effective & trueroot_common::effective::EXCEPTION_VOID != 0;
        let effective = u8::try_from(m.effective & !trueroot_common::effective::EXCEPTION_VOID)
            .ok()
            .and_then(Effective::from_raw);
        // Decode problems keep their text, prefixed so they stay
        // distinguishable from the normal reason set below.
        // 0 is what a program from before the hook field wrote: `file_open`.
        lineage.hook = hook_bit::name(m.hook).map(str::to_owned);
        // What `except_openers` was matched against; `trueroot plan` needs it
        // to replay the record. Zero is a task with no `mm->exe_file`.
        lineage.opener = (m.opener != InodeKey { dev: 0, ino: 0 }).then(|| Opener {
            device: m.opener.dev.to_string(),
            inode: m.opener.ino.to_string(),
            foreign_code,
        });
        let problem = if effective.is_none() {
            Some(format!("unknown effective value {}", m.effective))
        } else if lineage.mode.is_none() {
            Some(format!("unknown mode value {}", m.mode))
        } else if lineage.hook.is_none() {
            Some(format!("unknown hook value {}", m.hook))
        } else if n.is_none() {
            Some(format!(
                "names of policy generation {} unknown",
                m.policy_gen
            ))
        } else {
            None
        };
        let rule_id = n
            .and_then(|n| n.rule(m.rule_idx))
            .map_or_else(|| format!("rule-{}", m.rule_idx), str::to_owned);
        // Opened by handle with no name cached: the dentry is called "/" and
        // is its own parent, which says nothing about where the file is.
        let unplaced = m.class_id == trueroot_common::CLASS_UNPLACED;
        // The directory a name-based hook acted in, when the names of this
        // generation have its path; a zero key means the hook has none.
        let directory = n
            .filter(|_| m.parent != InodeKey { dev: 0, ino: 0 } && !unplaced)
            .and_then(|n| n.paths.get(&m.parent).cloned());
        // The kernel sends the basename; compile knows the full path of a
        // file that existed then, and the directory gives it for one that
        // did not.
        let path = n
            .and_then(|n| n.paths.get(&m.object).cloned())
            .unwrap_or_else(|| {
                if unplaced {
                    return format!("unplaced:[{}]", m.object.ino);
                }
                let name = cstr(&m.path);
                match &directory {
                    Some(d) => format!("{}/{name}", d.trim_end_matches('/')),
                    None => name,
                }
            });
        // A file guarded by name in any directory: compile knows neither it
        // nor its directory, so `path` is a bare name.
        if !unplaced && directory.is_none() && n.is_none_or(|n| !n.paths.contains_key(&m.object)) {
            lineage.fs_directory = fs_directory(m);
        }
        // Spec P4: every policy_match says what was decided, by which rule,
        // on which class, in which mode.
        lineage.reason = Some(match (problem, effective) {
            (Some(p), _) => format!("decode problem: {p}"),
            (None, e) => {
                let decision = match e {
                    // The kernel also reports allow matches (effective 0).
                    _ if m.action == trueroot_common::action::ALLOW => "allow",
                    Some(Effective::Denied) => "deny",
                    Some(Effective::AuditStaleHeartbeat) => "audit (stale heartbeat, fail-open)",
                    Some(Effective::Excepted) => "excepted",
                    _ => "audit",
                };
                let by = if e == Some(Effective::Excepted) {
                    "from"
                } else {
                    "by"
                };
                let mode = if lineage.mode == Some(Mode::Enforce) {
                    "enforce"
                } else {
                    "audit"
                };
                let class = lineage.object_class.as_deref().unwrap_or_default();
                let void = if foreign_code {
                    "; its exception is void: the process mapped code from a file that not only \
                     root can write, changed its exe, or was not seen starting"
                } else {
                    ""
                };
                let place = if unplaced {
                    "; the file was reached by handle, so its path is not known"
                } else {
                    ""
                };
                format!("{decision} {by} rule {rule_id} on class {class}; mode {mode}{void}{place}")
            }
        });
        let ts = self.stamp(clock, h.ts_boot_ns);
        let mut event = Event::policy_match(
            ts,
            EventId::new_at(ts),
            process,
            Some(Self::user(h)),
            File {
                path,
                inode: Some(m.object.ino.to_string()),
                device: Some(m.object.dev.to_string()),
                size: None,
                hash: None,
                directory,
                ..File::default()
            },
            Rule {
                name: rule_id.clone(),
                id: rule_id,
                ruleset: None,
                license: None,
                author: None,
            },
            effective.unwrap_or(Effective::Audit),
            lineage,
        );
        if m.action == trueroot_common::action::ALLOW {
            event.event.severity = Some(severity::INFORMATIONAL);
        }
        event
    }

    /// The path compile recorded for `key` in generation `policy_gen`, or the
    /// key itself in words.
    fn path_or_key(&self, policy_gen: u32, key: InodeKey) -> String {
        self.policy_names
            .get(u64::from(policy_gen))
            .and_then(|n| n.paths.get(&key).cloned())
            .unwrap_or_else(|| format!("inode {}:{}", key.dev, key.ino))
    }

    fn launch_guard(&mut self, g: &RawLaunchGuard, clock: &dyn Clock) -> Event {
        let h = &g.hdr;
        let (process, chain, origins) = self.existing(h);
        let mut lineage = self.lineage(h, chain, origins, false);
        lineage.policy_generation = Some(u64::from(g.policy_gen));
        lineage.object_class = Some(GUARD_CLASS.into());
        lineage.mode = match g.mode {
            0 => Some(Mode::Audit),
            1 => Some(Mode::Enforce),
            _ => None,
        };
        let effective = u8::try_from(g.effective).ok().and_then(Effective::from_raw);
        lineage.effective = effective;
        let has = |bit: u32| g.flags & bit != 0;
        let info = GuardInfo {
            flag: has(guard_flag::FLAG_FOUND).then(|| cstr(&g.flag)),
            interactive: has(guard_flag::INTERACTIVE),
            allowed_parent: has(guard_flag::PARENT_ALLOWED)
                .then(|| self.path_or_key(g.policy_gen, g.parent_exe)),
            allowed_unit: has(guard_flag::PARENT_UNIT).then(|| {
                self.policy_names
                    .get(u64::from(g.policy_gen))
                    .and_then(|n| n.units.get(g.unit_idx as usize).cloned())
                    .unwrap_or_else(|| format!("#{}", g.unit_idx))
            }),
            scan_complete: !has(guard_flag::SCAN_INCOMPLETE),
            argv_source: if has(guard_flag::ARGV_FROM_EXEC) {
                ArgvSource::Exec
            } else {
                ArgvSource::Bprm
            },
        };
        // Spec §6: the reason names every input of the decision.
        lineage.reason = Some(if effective.is_none() {
            format!("decode problem: unknown effective value {}", g.effective)
        } else if lineage.mode.is_none() {
            format!("decode problem: unknown mode value {}", g.mode)
        } else {
            let decision = if effective == Some(Effective::Denied) {
                "deny"
            } else if info.interactive
                || info.allowed_parent.is_some()
                || info.allowed_unit.is_some()
            {
                "allow"
            } else {
                "would deny"
            };
            let exe = self.path_or_key(g.policy_gen, g.exe);
            let flag = info
                .flag
                .as_ref()
                .map_or_else(|| "no flag found".to_owned(), |f| format!("flag {f}"));
            let terminal = if info.interactive {
                "interactive"
            } else {
                "no terminal in 16 ancestors"
            };
            let parent = [
                info.allowed_parent
                    .as_ref()
                    .map(|p| format!("parent {p} allowlisted")),
                info.allowed_unit
                    .as_ref()
                    .map(|u| format!("unit {u} allowlisted")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; ");
            let parent = if parent.is_empty() {
                "no allowlisted parent".to_owned()
            } else {
                parent
            };
            let scan = if info.scan_complete {
                "complete"
            } else {
                "incomplete"
            };
            let argv = match info.argv_source {
                ArgvSource::Bprm => "bprm",
                ArgvSource::Exec => "exec",
            };
            let mode = if lineage.mode == Some(Mode::Enforce) {
                "enforce"
            } else {
                "audit"
            };
            format!(
                "{decision} launch of {exe}: {flag}; {terminal}; {parent}; scan {scan}; argv \
                 from {argv}; mode {mode}"
            )
        });
        let allowed = effective.is_some_and(|e| e != Effective::Denied)
            && (info.interactive || info.allowed_parent.is_some() || info.allowed_unit.is_some());
        lineage.launch_guard = Some(info);
        let ts = self.stamp(clock, h.ts_boot_ns);
        let mut event = Event::launch_guard(
            ts,
            EventId::new_at(ts),
            process,
            Some(Self::user(h)),
            lineage,
            fixed_rule(GUARD_RULE),
        );
        if allowed {
            event.event.severity = Some(severity::INFORMATIONAL);
        }
        event
    }

    /// An access to a file in the antivirus deny table (W2). `None` for a
    /// write open (a scan trigger, not an alert) and for a kind this build
    /// does not know. `lineage.reason` is the hit kind. The record's path
    /// is the event's only when the kernel sent an absolute one; a name
    /// alone is not a path, and the file is then named by inode and device.
    fn av_hit(&mut self, a: &RawAvHit, clock: &dyn Clock) -> Option<Event> {
        let kind = av_hit_kind::name(a.kind).filter(|_| a.kind != av_hit_kind::WRITE_OPEN)?;
        let h = &a.hdr;
        let (process, chain, origins) = self.existing(h);
        let mut lineage = self.lineage(h, chain, origins, false);
        // 3 is a network value: the `av` programs write 0, 1 or 2.
        let effective = u8::try_from(a.effective)
            .ok()
            .filter(|e| *e <= 2)
            .and_then(Effective::from_raw);
        lineage.reason = Some(match effective {
            Some(_) => kind.to_owned(),
            None => format!(
                "{kind}; decode problem: unknown effective value {}",
                a.effective
            ),
        });
        lineage.scan = Some(Scan {
            trigger: Some("hit".into()),
            ..Scan::default()
        });
        let ts = self.stamp(clock, h.ts_boot_ns);
        Some(Event::av(
            ts,
            EventId::new_at(ts),
            AvAction::Hit,
            Some(process),
            Some(Self::user(h)),
            File {
                path: if a.path_full == 1 {
                    cstr(&a.path)
                } else {
                    String::new()
                },
                inode: Some(a.object.ino.to_string()),
                device: Some(a.object.dev.to_string()),
                ..File::default()
            },
            None,
            effective.unwrap_or(Effective::Audit),
            lineage,
        ))
    }

    /// Whether systemd or the watchdog did it: they stop the daemon as part
    /// of their work. Header pids are the initial namespace's, so 1 is the
    /// host's init and never a container's.
    fn may_stop_daemon(&self, h: &EventHeader) -> bool {
        h.tgid == 1
            || self
                .by_entity
                .get(&self.entity_of(h))
                .is_some_and(|e| e.watchdog)
    }

    fn self_protection(&mut self, s: &RawSelfProtection, clock: &dyn Clock) -> Event {
        let h = &s.hdr;
        let (process, chain, origins) = self.existing(h);
        let mut lineage = self.lineage(h, chain, origins, false);
        lineage.object_class = Some(SELF_CLASS.into());
        // The record has no mode: the self class is always enforce, and
        // `effective` says whether the kernel was denying. An unguarded
        // lineage is never refused, so for it the class only audits.
        let record_only = s.flags & self_flag::RECORD_ONLY != 0;
        lineage.mode = Some(if record_only {
            Mode::Audit
        } else {
            Mode::Enforce
        });
        let effective = u8::try_from(s.effective).ok().and_then(Effective::from_raw);
        lineage.effective = effective;
        let hook = (s.hook as usize)
            .checked_sub(1)
            .and_then(|i| self_hook::NAMES.get(i).copied());
        let probe_shaped = s.flags & self_flag::PROBE_SHAPED != 0;
        let target = match s.hook {
            self_hook::TASK_KILL => format!("daemon pid {}, signal {}", s.target, s.arg),
            self_hook::PTRACE => format!("daemon pid {}, ptrace mode {}", s.target, s.arg),
            self_hook::BPF if s.arg == BPF_PROG_LOAD => match prog_type_name(s.target) {
                Some(t) => format!("program load of type {t}"),
                None => format!("program load of type {}", s.target),
            },
            self_hook::KERNEL_READ_FILE => format!("{} file", kernel_code_name(s.target)),
            self_hook::KERNEL_LOAD_DATA => format!("{} from memory", kernel_code_name(s.target)),
            self_hook::SB_UMOUNT => format!("{}, umount flags {:#x}", pin_fs(s.target), s.arg),
            self_hook::MOVE_MOUNT => format!(
                "{}, mount moved {} it",
                pin_fs(s.target),
                if s.arg == 1 { "from" } else { "onto" }
            ),
            self_hook::SB_MOUNT => {
                format!("{}, mount onto it, flags {:#x}", pin_fs(s.target), s.arg)
            }
            self_hook::PROC_FILE_OPEN => {
                let idx = s.arg & !self_proc::WRITE;
                let name = match (idx as usize).checked_sub(1) {
                    Some(i) => self_proc::NAMES
                        .get(i)
                        .map_or_else(|| format!(" {idx}"), |n| format!(" {n}")),
                    None => String::new(),
                };
                let write = if s.arg & self_proc::WRITE != 0 {
                    " opened for write"
                } else {
                    ""
                };
                format!("daemon pid {}, /proc file{name}{write}", s.target)
            }
            self_hook::KERNEL_MODULE_REQUEST => "module autoload".into(),
            self_hook::FILE_SEND_SIGIOTASK => {
                format!("daemon pid {}, signal {}", s.target, s.arg)
            }
            self_hook::TASK_SETRLIMIT => {
                format!("daemon pid {}, limit {}", s.target, rlimit_name(s.arg))
            }
            self_hook::CGROUP_FILE_OPEN => {
                let level = s.arg >> self_cgroup::LEVEL_SHIFT;
                let idx = (s.arg & ((1 << self_cgroup::LEVEL_SHIFT) - 1)) as usize;
                let name = idx.checked_sub(1).and_then(|i| self_cgroup::NAMES.get(i));
                let name = name.unwrap_or(&"a control file");
                let at = match level {
                    0 => "of".into(),
                    n => format!("{n} above"),
                };
                format!(
                    "daemon pid {}, {name} {at} its cgroup opened for write",
                    s.target
                )
            }
            self_hook::CGROUP_ATTACH_TASK => {
                format!("daemon pid {}, moved to another cgroup", s.target)
            }
            _ => format!("bpf id {}, command {}", s.target, s.arg),
        };
        let target = if probe_shaped {
            format!("{target}, probe-shaped")
        } else {
            target
        };
        let repeats = match s.suppressed {
            0 => String::new(),
            n => format!("; {n} repeats since the previous record"),
        };
        lineage.reason = Some(match (hook, effective) {
            (None, _) => format!("decode problem: unknown hook value {}", s.hook),
            (_, None) => format!("decode problem: unknown effective value {}", s.effective),
            (Some(hook), Some(e)) => {
                let (decision, why) = if record_only {
                    ("recorded", "no guarded tag, never refused")
                } else if s.hook == self_hook::CGROUP_ATTACH_TASK {
                    ("recorded", "a move is never refused")
                } else if e == Effective::Denied {
                    ("deny", "mode enforce")
                } else {
                    ("would deny", "mode enforce")
                };
                format!(
                    "{decision} {hook} on {target} by rule {SELF_RULE} on class {SELF_CLASS}; \
                     {why}{repeats}"
                )
            }
        });
        lineage.self_protection = Some(SelfProtInfo {
            hook: hook.map_or_else(|| format!("hook-{}", s.hook), str::to_owned),
            target,
            suppressed: s.suppressed,
            probe_shaped,
            record_only,
        });
        let ts = self.stamp(clock, h.ts_boot_ns);
        let mut event = Event::self_protection(
            ts,
            EventId::new_at(ts),
            process,
            Some(Self::user(h)),
            lineage,
            fixed_rule(SELF_RULE),
        );
        if record_only
            && s.hook == self_hook::TASK_KILL
            && self_signal_stops(s.arg)
            && !self.may_stop_daemon(h)
        {
            event.event.severity = Some(severity::MEDIUM);
        }
        event
    }
}

/// `bpf()` command `BPF_PROG_LOAD`: a self-protection record for it carries
/// the program type as its target.
const BPF_PROG_LOAD: u32 = 5;

/// The names of the program types the `bpf` hook refuses to load
/// (`enum bpf_prog_type`).
fn prog_type_name(t: u32) -> Option<&'static str> {
    Some(match t {
        2 => "kprobe",
        3 => "sched_cls",
        5 => "tracepoint",
        6 => "xdp",
        7 => "perf_event",
        8 => "cgroup_skb",
        17 => "raw_tracepoint",
        24 => "raw_tracepoint_writable",
        26 => "tracing",
        27 => "struct_ops",
        28 => "ext",
        29 => "lsm",
        31 => "syscall",
        _ => return None,
    })
}

/// The bpffs holding the pins, by its kernel `s_dev` (`MKDEV`:
/// `major << 20 | minor`).
fn pin_fs(dev: u32) -> String {
    format!("the pins' bpffs (dev {}:{})", dev >> 20, dev & 0xf_ffff)
}

/// What a `kernel_read_file_id` or `kernel_load_data_id` loads; the two
/// enums share their values.
fn kernel_code_name(id: u32) -> String {
    match id {
        2 => "kernel module".into(),
        3 => "kexec image".into(),
        4 => "kexec initramfs".into(),
        7 => "compressed kernel module".into(),
        _ => format!("kernel data id {id}"),
    }
}

/// The resource limits by number, the same on x86-64 and arm64.
fn rlimit_name(resource: u32) -> String {
    const NAMES: [&str; 16] = [
        "CPU",
        "FSIZE",
        "DATA",
        "STACK",
        "CORE",
        "RSS",
        "NPROC",
        "NOFILE",
        "MEMLOCK",
        "AS",
        "LOCKS",
        "SIGPENDING",
        "MSGQUEUE",
        "NICE",
        "RTPRIO",
        "RTTIME",
    ];
    NAMES
        .get(resource as usize)
        .map_or_else(|| resource.to_string(), |n| format!("RLIMIT_{n}"))
}

/// The launch guard is not a file rule: its rule id and class are fixed.
const GUARD_RULE: &str = "launch.unsafe-flags";
const GUARD_CLASS: &str = "agent-cli";

fn fixed_rule(id: &str) -> Rule {
    Rule {
        id: id.into(),
        name: id.into(),
        ruleset: None,
        license: None,
        author: None,
    }
}
