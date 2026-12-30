//! Seeding: lineage for processes that were already running when the
//! programs attached.
//!
//! The kernel only tags at exec and inherits at fork, so a tree started
//! before the daemon (an agent session left running across an install or a
//! reboot of the daemon only) would be invisible. [`seed_existing`] walks
//! the processes, every parent before its children, and gives each one what
//! the kernel would have:
//!
//! - inherited: `tags = parent.tags | parent.child_tags`, `child_tags`,
//!   `orphan_of` and the sessions (agent, install, web) copied,
//!   `parent_tgid_at_fork = ppid`;
//! - its own matches: the exe inode (`CATALOGUE_INODE`), the interpreter
//!   argv token (`catalogue::argv_token` on `/proc/<pid>/cmdline`), the
//!   exe's basename (`interp::BASENAME`) and the exe in its cgroup v2 unit
//!   (`WEB_UNITS`, `catalogue::cgroup_unit` on `/proc/<pid>/cgroup`),
//!   combined exactly as `exec.rs` combines them. Script matches are not seeded: after a `#!` exec,
//!   `/proc/<pid>/exe` is the interpreter and the script path is only a
//!   guess from argv.
//!
//! A non-empty lineage is written to `TASK_LINEAGE` through a pidfd with
//! `BPF_NOEXIST` and mirrored into `LINEAGE_BY_TGID`. When the kernel
//! already holds a value (the process exec'd since the programs attached, or
//! a previous daemon seeded it), only what the process should have inherited
//! and lacks is added to it.
//!
//! The tree does not stand still meanwhile. Seeding runs as soon as the core
//! programs are attached and the catalogue is in the kernel, before the
//! other programs load, which takes seconds. While it runs the fork program
//! records every fork in `SEED_FORKS`, before it looks up what the parent
//! holds. A child therefore either inherits in the kernel, or is on record
//! by the time its parent is seeded. The walk and the record are read again
//! until a round writes nothing and finds no process that was gone before it
//! was seen to hold its tags (`tree.rs`), so a tree that forks all the time
//! is followed to its tips, through parents that exited. The record also
//! says what a child must not get: one forked before its parent exec'd an
//! agent is not the agent's.
//!
//! `/proc` is read through a procfs instance of the daemon's own, which a
//! mount over `/proc/<pid>` does not cover. What could not be seeded is
//! counted ([`SeedGaps`]), reported in `status.json` `reasons`, and makes
//! the coverage `degraded`.
//!
//! Before that, when the daemon starts with no link pinned (nothing ran
//! while it was down), [`reconcile_mirror`] drops `LINEAGE_BY_TGID` rows of
//! dead or untagged processes and rewrites rows that disagree with task
//! storage, so a reused pid does not inherit a stale row (review I5).
//!
//! After the walk each process with lineage also gets the mirror row if it has
//! none, and, if it got its lineage from this start, a `FOREIGN_CODE` row that
//! names the program it runs now ([`start_row`]). Without that row no opener
//! exception counts for it. So a new version of the daemon vouches for no
//! process that an earlier one gave its lineage, until its next exec. How many
//! have none, and why, is in [`SeedStats::void`].
//!
//! Every seeded tag is reported with `match_kind::SEED` (see
//! [`SeedRecord::origins`] and `EntityCache::add_seeded`).

use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use aya::maps::{Array, HashMap as BpfHashMap, Map, MapData};
use trueroot_common::foreign::StartRow;
use trueroot_common::{
    CatalogueEntry, InodeKey, SessionRef, TaskLineage, WebUnitKey, maps, seed_ctl, tags,
};

use crate::catalogue::{self, ResolvedCatalogue};
use crate::procfs::Procfs;
use crate::task_storage::TaskStorageMap;

mod args;
mod kernel;
mod start;
mod tree;
#[cfg(test)]
mod upgrade;

pub use args::serve as serve_args;
use kernel::Kernel;
pub use start::{
    KEPT_FILE, NoStart, forget_starts, is_kept, keep_map, kept_map, stale_starts, start_row,
};
use tree::Limit;

/// What seeding needs to know about one running process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcInfo {
    pub tgid: u32,
    pub ppid: u32,
    /// `/proc/<pid>/stat` field 22, clock ticks since boot.
    pub start_ticks: u64,
    /// The kernel's key of `/proc/<pid>/exe`, if it could be read.
    pub exe: Option<InodeKey>,
    /// Basename of `/proc/<pid>/exe` (without a ` (deleted)` suffix).
    pub exe_name: Vec<u8>,
    /// `/proc/<pid>/exe` target (without a ` (deleted)` suffix).
    pub exe_path: Vec<u8>,
    /// `/proc/<pid>/cmdline`, split at NULs.
    pub argv: Vec<Vec<u8>>,
    /// `argv` is empty because it did not come, which its user can bring about.
    pub args_withheld: bool,
    /// Not all of this could be read, or not of one program: it is counted.
    pub unread: bool,
    /// The cgroup v2 path of `/proc/<pid>/cgroup` (its `0::` line); empty
    /// when there is none.
    pub cgroup: Vec<u8>,
    /// Boot time from before any of this was read; 0 when unknown.
    pub read_ns: u64,
    /// Boot time from after `exe_path` was read; 0 when unknown.
    pub image_ns: u64,
}

/// Where one seeded tag came from: the process whose own match added it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedOrigin {
    /// A single `tags::*` bit.
    pub tag: u32,
    pub tgid: u32,
    pub start_ticks: u64,
    /// Catalogue id of the match, 0 if unknown.
    pub catalogue_id: u32,
}

/// One process's computed lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedRecord {
    pub tgid: u32,
    pub start_ticks: u64,
    pub lineage: TaskLineage,
    /// First catalogue id among this process's own hits (EXE, ARGV,
    /// BASENAME, UNIT), 0 for none.
    pub catalogue_id: u32,
    /// One per tag in `lineage.tags | lineage.child_tags`.
    pub origins: Vec<SeedOrigin>,
}

impl SeedRecord {
    pub fn origin(&self, tag: u32) -> Option<&SeedOrigin> {
        self.origins.iter().find(|o| o.tag == tag)
    }
}

/// One running process as the entity cache needs it: identity, parent and
/// executable, tagged or not (a [`SeedRecord`] exists only for tagged ones).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedProc {
    pub tgid: u32,
    pub ppid: u32,
    pub start_ticks: u64,
    /// `/proc/<pid>/exe` target without a ` (deleted)` suffix.
    pub executable: String,
    /// Boot time from before `executable` was read; 0 when unknown.
    pub read_ns: u64,
    /// Boot time from after it; 0 when unknown.
    pub image_ns: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeedStats {
    /// Processes written to the kernel in the first pass.
    pub seeded: u64,
    /// Writes after it: processes that started or changed meanwhile.
    pub fixups: u64,
    pub gaps: SeedGaps,
    /// Every process with a non-empty lineage, for the entity cache.
    pub records: Vec<SeedRecord>,
    /// Every process read, tagged or not, for the entity cache.
    pub procs: Vec<SeedProc>,
    /// How many processes with lineage no opener exception counts for.
    pub void: BTreeMap<NoStart, u64>,
}

impl SeedStats {
    /// [`Self::void`] for the log; `None` when there is nothing to say.
    pub fn void_line(&self) -> Option<String> {
        let all: u64 = self.void.values().sum();
        let each: Vec<String> = self.void.iter().map(|(w, n)| format!("{n} {w}")).collect();
        (all > 0).then(|| {
            format!(
                "no opener exception counts for {all} running processes until they are started \
                 again: {}",
                each.join(", ")
            )
        })
    }
}

/// How the line in `status.json` `reasons` about [`SeedGaps`] starts.
pub const GAP_REASON: &str = "running processes were not all seeded";

/// What it says of [`SeedGaps::forks_skipped`], after the number.
pub const SKIPPED: &str = "runs of the fork program were skipped by the kernel, on the whole host";

/// Where a running process may have been left without the tags it should
/// have, so that a gap is reported and not silent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeedGaps {
    /// Alive, and what it is or what it runs could not be read.
    pub unreadable: u64,
    /// Those of them whose program was found and whose arguments did not come:
    /// they have the restricting tags that these could have given them.
    pub assumed: u64,
    /// With an ancestor that exited before it was read: what that one held
    /// may be missing.
    pub unresolved: u64,
    /// The kernel refused the value.
    pub unwritten: u64,
    /// Forks the kernel had no room to record.
    pub forks_lost: u64,
    /// Runs of the fork program that the kernel skipped, on the whole host:
    /// the most forks that can be missing from the record for it.
    pub forks_skipped: u64,
    /// Seeding reached its limit before it had made sure that nothing is
    /// left to tag.
    pub incomplete: bool,
    /// The record of forks could not be read in full.
    pub forks_unread: bool,
    /// No procfs of its own: `/proc` was read, which root can mount over.
    pub shared_proc: bool,
    /// Why nothing was seeded at all, or by no catalogue.
    pub failed: Option<String>,
}

impl SeedGaps {
    /// One line for the status file and the coverage event; `None` without
    /// a gap.
    pub fn reason(&self) -> Option<String> {
        let mut parts: Vec<String> = [
            (self.unreadable, "could not be read"),
            (
                self.assumed,
                "of these are taken for what their arguments could have made them",
            ),
            (self.unresolved, "had an ancestor that exited unread"),
            (self.unwritten, "could not be written"),
            (self.forks_lost, "forks were not recorded"),
            (self.forks_skipped, SKIPPED),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        if self.incomplete {
            parts.push("stopped at its limit, so some may still be untagged".into());
        }
        if self.forks_unread {
            parts.push("the record of forks could not be read in full".into());
        }
        if self.shared_proc {
            parts.push("read through /proc, which root can mount over".into());
        }
        parts.extend(self.failed.clone());
        (!parts.is_empty()).then(|| format!("{GAP_REASON}: {}", parts.join("; ")))
    }
}

const EMPTY: TaskLineage = TaskLineage {
    tags: 0,
    orphan_of: 0,
    child_tags: 0,
    parent_tgid_at_fork: 0,
    agent_session: SessionRef {
        root_tgid: 0,
        _pad: 0,
        root_start_ns: 0,
    },
    pkg_session: SessionRef {
        root_tgid: 0,
        _pad: 0,
        root_start_ns: 0,
    },
    web_session: SessionRef {
        root_tgid: 0,
        _pad: 0,
        root_start_ns: 0,
    },
};

pub fn is_empty(l: &TaskLineage) -> bool {
    l.tags | l.child_tags | l.orphan_of == 0
}

/// What a process forked from `pr` starts with, and where each tag is from.
fn inherited(pr: &SeedRecord) -> (TaskLineage, Vec<SeedOrigin>) {
    let pl = &pr.lineage;
    let mut l = *pl;
    l.tags = pl.tags | pl.child_tags;
    let mut origins = Vec::new();
    for bit in bits(l.tags | l.child_tags) {
        let o = if pl.tags & bit != 0 {
            pr.origin(bit).copied()
        } else {
            None
        };
        // A tag the parent hands on through child_tags names the
        // parent (its exec matched the entry).
        origins.push(o.unwrap_or(SeedOrigin {
            tag: bit,
            tgid: pr.tgid,
            start_ticks: pr.start_ticks,
            catalogue_id: pr.catalogue_id,
        }));
    }
    (l, origins)
}

/// The lineage the kernel would hold for `p`, given its parent's record
/// (`None` for an untagged or unknown parent). `ns_per_tick` converts
/// `start_ticks` into the session's `root_start_ns`.
pub fn compute(
    p: &ProcInfo,
    parent: Option<&SeedRecord>,
    resolved: &ResolvedCatalogue,
    ns_per_tick: u64,
) -> SeedRecord {
    let (mut l, mut origins) = parent.map_or((EMPTY, Vec::new()), inherited);
    l.parent_tgid_at_fork = p.ppid;

    let argv: Vec<&[u8]> = p.argv.iter().map(Vec::as_slice).collect();
    let m_exe = p.exe.and_then(|k| resolved.inode.get(&k)).map(|(e, _)| *e);
    let class = m_exe.map_or(0, |e| e.interp_class);
    let m_argv = (class != 0)
        .then(|| catalogue::argv_token(class, &argv))
        .flatten()
        .and_then(|t| catalogue::arg_key(class, t))
        .and_then(|k| resolved.argv.get(&k).copied());
    let m_base = catalogue::basename_key(&p.exe_name).and_then(|k| resolved.argv.get(&k).copied());
    // m5, as `ancestry::web_unit`: the executable in a listed unit.
    let m_unit = p
        .exe
        .zip(catalogue::cgroup_unit(&p.cgroup))
        .and_then(|(exe, unit)| {
            let mut k = WebUnitKey {
                exe,
                name: [0; trueroot_common::UNIT_BUF],
            };
            k.name[..unit.len()].copy_from_slice(unit);
            resolved.web_units.get(&k).copied()
        });
    let hits: Vec<CatalogueEntry> = [m_exe, m_argv, m_base, m_unit]
        .into_iter()
        .flatten()
        .collect();

    let self_tags = hits.iter().fold(0, |a, e| a | e.self_tags);
    // Its user can keep its arguments back: it may be whatever they make it.
    let (own, children) = m_exe
        .filter(|_| p.args_withheld)
        .map_or((0, 0), |e| resolved.by_any_argument(&e));
    let added = (self_tags | own) & !l.tags;
    // As `exec.rs` phase 6: WEB_SPAWN when a web runtime's lineage runs a
    // non-runtime image. Its origin names this process with no catalogue
    // id, as `EntityCache::origins` does for the kernel path.
    let spawn = tags::web_spawn(l.tags, self_tags);
    let catalogue_id = hits.iter().find(|e| e.id != 0).map_or(0, |e| e.id);
    l.tags |= added | spawn;
    if catalogue_id != 0 {
        l.child_tags = hits
            .iter()
            .filter(|e| e.id != 0)
            .fold(0, |a, e| a | resolved.child_tags(e, &argv));
    }
    l.child_tags |= children;
    for bit in bits(added) {
        origins.retain(|o| o.tag != bit);
        origins.push(SeedOrigin {
            tag: bit,
            tgid: p.tgid,
            start_ticks: p.start_ticks,
            catalogue_id,
        });
    }
    for bit in bits(spawn) {
        origins.retain(|o| o.tag != bit);
        origins.push(SeedOrigin {
            tag: bit,
            tgid: p.tgid,
            start_ticks: p.start_ticks,
            catalogue_id: 0,
        });
    }
    // child_tags this process hands on itself name it.
    for bit in bits(l.child_tags) {
        if l.tags & bit == 0 && !origins.iter().any(|o| o.tag == bit) {
            origins.push(SeedOrigin {
                tag: bit,
                tgid: p.tgid,
                start_ticks: p.start_ticks,
                catalogue_id,
            });
        }
    }
    origins.retain(|o| (l.tags | l.child_tags) & o.tag != 0);
    origins.sort_by_key(|o| o.tag);

    let session = SessionRef {
        root_tgid: p.tgid,
        _pad: 0,
        root_start_ns: p.start_ticks.saturating_mul(ns_per_tick),
    };
    let wanted = l.tags | l.child_tags;
    if wanted & tags::AGENT != 0 && l.agent_session.root_tgid == 0 {
        l.agent_session = session;
    }
    if wanted & tags::PKG_INSTALL != 0 && l.pkg_session.root_tgid == 0 {
        l.pkg_session = session;
    }
    if l.tags & tags::WEB_RUNTIME != 0 && l.web_session.root_tgid == 0 {
        l.web_session = session;
    }
    if is_empty(&l) {
        l = EMPTY;
        origins.clear();
    }
    SeedRecord {
        tgid: p.tgid,
        start_ticks: p.start_ticks,
        lineage: l,
        catalogue_id,
        origins,
    }
}

/// The single bits set in `t`, lowest first.
fn bits(t: u32) -> impl Iterator<Item = u32> {
    (0..32).map(|i| 1u32 << i).filter(move |b| t & b != 0)
}

/// Clock ticks per second (`_SC_CLK_TCK`) as nanoseconds per tick.
pub fn ns_per_tick() -> u64 {
    // SAFETY: `sysconf` has no preconditions.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(hz)
        .ok()
        .filter(|&h| h > 0)
        .map_or(10_000_000, |h| 1_000_000_000 / h)
}

/// The cgroup v2 path in `/proc/<pid>/cgroup` text: the `0::` line's.
pub(crate) fn unified_cgroup(text: &[u8]) -> Option<&[u8]> {
    text.split(|&b| b == b'\n')
        .find_map(|line| line.strip_prefix(b"0::"))
}

fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: plain syscall; on success it returns a new fd we own.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// The maps seeding writes.
pub struct SeedMaps<'a> {
    pub task: &'a TaskStorageMap,
    pub by_tgid: &'a mut BpfHashMap<MapData, u32, TaskLineage>,
    /// `SEED_FORKS`, which seeding empties.
    pub forks: &'a mut BpfHashMap<MapData, SessionRef, [SessionRef; 2]>,
    /// `FOREIGN_CODE`; `None` when it is not available.
    pub started: Option<BpfHashMap<MapData, u32, StartRow>>,
}

/// The task-storage value of process `tgid`; an error when there is no such
/// process.
pub fn lineage_of(task: &TaskStorageMap, tgid: u32) -> io::Result<Option<TaskLineage>> {
    task.get(pidfd_open(tgid)?.as_raw_fd())
}

/// The map `name` by its pin in `dir`. Never from the loaded object: the
/// programs that load after seeding name its maps by the object's own fds,
/// which a map that is taken out of it closes.
fn pinned(dir: &Path, name: &str) -> Result<MapData, String> {
    MapData::from_pin(dir.join(name)).map_err(|e| format!("{name}: {e}"))
}

/// A correction to one `LINEAGE_BY_TGID` row (see [`mirror_fixes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorFix {
    /// Delete the row.
    Remove(u32),
    /// Overwrite the row with the process's task-storage value.
    Rewrite(u32, TaskLineage),
}

/// The fixes that make the mirror rows `rows` agree with task storage.
/// `task_of(tgid)` is `None` when no process has that tgid, `Some(None)`
/// when it has no task-storage value, `Some(Some(l))` otherwise.
///
/// The kernel falls back to a row for any task without task storage, so
/// a row whose process died while no program was attached (nothing
/// removed it at exit) would tag whatever process gets the pid next
/// (review I5). A row is kept only when it equals the process's own
/// task-storage value: a dead tgid, or a live one without a value (a
/// reused pid, or an untagged process), loses its row; a different value
/// is copied over it.
pub fn mirror_fixes(
    rows: &[(u32, TaskLineage)],
    task_of: impl Fn(u32) -> Option<Option<TaskLineage>>,
) -> Vec<MirrorFix> {
    rows.iter()
        .filter_map(|&(tgid, row)| match task_of(tgid) {
            None | Some(None) => Some(MirrorFix::Remove(tgid)),
            Some(Some(l)) if l != row => Some(MirrorFix::Rewrite(tgid, l)),
            Some(Some(_)) => None,
        })
        .collect()
}

/// Applies [`mirror_fixes`] to the pinned `LINEAGE_BY_TGID` before any
/// program is attached (the caller's job), so no program reads or writes
/// a row meanwhile. Returns `(removed, rewritten)`.
///
/// Gap: a process that exits between this call and the attach leaves its
/// row behind, as one that died during the detached gap did before.
pub fn reconcile_mirror(
    task: &TaskStorageMap,
    by_tgid: &mut BpfHashMap<&mut MapData, u32, TaskLineage>,
) -> (u64, u64) {
    let rows: Vec<(u32, TaskLineage)> = by_tgid.iter().filter_map(Result::ok).collect();
    let fixes = mirror_fixes(&rows, |tgid| {
        let pidfd = pidfd_open(tgid).ok()?;
        // An error other than "no value" keeps the row: unknown is not
        // stale.
        match task.get(pidfd.as_fd().as_raw_fd()) {
            Ok(v) => Some(v),
            Err(_) => Some(rows.iter().find(|r| r.0 == tgid).map(|r| r.1)),
        }
    });
    let (mut removed, mut rewritten) = (0, 0);
    for f in fixes {
        let r = match f {
            MirrorFix::Remove(tgid) => by_tgid.remove(&tgid).map(|()| removed += 1),
            MirrorFix::Rewrite(tgid, l) => by_tgid.insert(&tgid, &l, 0).map(|()| rewritten += 1),
        };
        if let Err(e) = r {
            log::warn!("reconciling LINEAGE_BY_TGID: {e}");
        }
    }
    (removed, rewritten)
}

/// Empties `SEED_FORKS` and has the fork program fill it, until
/// [`stop_recording`]. The core programs must be attached: a recorded
/// process is one whose every exec they see. `dir` has the pinned maps.
pub fn record_forks(dir: &Path) -> Result<(), String> {
    let map = Map::HashMap(pinned(dir, maps::SEED_FORKS)?);
    let mut forks: BpfHashMap<_, SessionRef, [SessionRef; 2]> =
        BpfHashMap::try_from(map).map_err(|e| e.to_string())?;
    // Of an earlier start that did not get to the end of seeding.
    let old: Vec<SessionRef> = forks.keys().filter_map(Result::ok).collect();
    for child in &old {
        let _ = forks.remove(child);
    }
    let mut ctl = ctl_map(dir)?;
    ctl.set(seed_ctl::LOST, &0, 0)
        .and_then(|()| ctl.set(seed_ctl::ON, &1, 0))
        .map_err(|e| e.to_string())
}

/// Ends [`record_forks`]; the number of forks that were not recorded.
pub fn stop_recording(dir: &Path) -> Result<u64, String> {
    let mut ctl = ctl_map(dir)?;
    ctl.set(seed_ctl::ON, &0, 0)
        .and_then(|()| ctl.get(&seed_ctl::LOST, 0))
        .map_err(|e| e.to_string())
}

fn ctl_map(dir: &Path) -> Result<Array<MapData, u64>, String> {
    Array::try_from(Map::Array(pinned(dir, maps::SEED_CTL)?)).map_err(|e| e.to_string())
}

/// When seeding gives up on a tree that forks faster than it can be tagged.
/// The first pass has no limit: it ends when every process listed was read.
const LIMIT: Limit = Limit {
    rounds: 1000,
    time: Duration::from_secs(2),
};

/// Seeds every running process (see the module docs) through the pinned maps
/// in `dir`. `beat` beats the heartbeat, and is called for each process: all
/// of them can take longer than `heartbeat_timeout_s`, one that hangs must not
/// look alive.
pub fn seed_existing(
    dir: &Path,
    resolved: &ResolvedCatalogue,
    beat: &dyn Fn(),
) -> Result<SeedStats, String> {
    let open = |name| Ok::<_, String>(Map::HashMap(pinned(dir, name)?));
    let task = TaskStorageMap::new(pinned(dir, maps::TASK_LINEAGE)?);
    let mut by_tgid =
        BpfHashMap::try_from(open(maps::LINEAGE_BY_TGID)?).map_err(|e| e.to_string())?;
    let mut forks = BpfHashMap::try_from(open(maps::SEED_FORKS)?).map_err(|e| e.to_string())?;
    let started = open(maps::FOREIGN_CODE)
        .and_then(|m| BpfHashMap::try_from(m).map_err(|e| e.to_string()))
        .inspect_err(|e| {
            log::error!("seed: opener exceptions are void for running processes: {e}");
        })
        .ok();
    let mut maps = SeedMaps {
        task: &task,
        by_tgid: &mut by_tgid,
        forks: &mut forks,
        started,
    };
    seed_with(&mut maps, resolved, beat).map_err(|e| e.to_string())
}

fn seed_with(
    maps: &mut SeedMaps<'_>,
    resolved: &ResolvedCatalogue,
    beat: &dyn Fn(),
) -> io::Result<SeedStats> {
    let npt = ns_per_tick();
    let proc = Procfs::own()?;
    let mut kernel = Kernel::new(maps, proc, npt, beat)?;
    let (mut stats, first) = tree::seed(&mut kernel, resolved, npt, LIMIT)?;
    stats.void = kernel.starts(first);
    stats.gaps.unwritten += kernel.unmirrored;
    stats.gaps.forks_unread = kernel.fork_errors();
    stats.gaps.shared_proc = !proc.is_own();
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use trueroot_common::interp;

    use super::*;
    use crate::entity::process_called;

    pub(super) const NS: u64 = 10_000_000;
    pub(super) const AGENT_EXE: InodeKey = InodeKey { dev: 1, ino: 10 };
    const NODE_EXE: InodeKey = InodeKey { dev: 1, ino: 11 };
    pub(super) const PM_EXE: InodeKey = InodeKey { dev: 1, ino: 12 };
    pub(super) const WEB_EXE: InodeKey = InodeKey { dev: 1, ino: 13 };

    fn entry(id: u32, self_tags: u32, child_tags: u32, class: u32) -> CatalogueEntry {
        CatalogueEntry {
            id,
            self_tags,
            child_tags,
            interp_class: class,
        }
    }

    /// agent (id 1, exe, AGENT); node interpreter (id 0); "cli.js" under
    /// node (id 2, AGENT); lt-pm (id 3, gated: PKG_INSTALL for `install`);
    /// basename build-script-build (id 4, PKG_INSTALL); web server (id 6,
    /// exe, WEB_RUNTIME).
    pub(super) fn catalogue() -> ResolvedCatalogue {
        let mut c = ResolvedCatalogue {
            inode: BTreeMap::from([
                (AGENT_EXE, (entry(1, tags::AGENT, 0, 0), "/a".into())),
                (NODE_EXE, (entry(0, 0, 0, interp::NODE), "/n".into())),
                (PM_EXE, (entry(3, 0, 0, 0), "/pm".into())),
                (WEB_EXE, (entry(6, tags::WEB_RUNTIME, 0, 0), "/web".into())),
            ]),
            ..Default::default()
        };
        c.argv.insert(
            catalogue::arg_key(interp::NODE, "cli.js").unwrap(),
            entry(2, tags::AGENT, 0, 0),
        );
        c.argv.insert(
            catalogue::gate_key(3, "install").unwrap(),
            entry(3, 0, tags::PKG_INSTALL, 0),
        );
        c.argv.insert(
            catalogue::basename_key("build-script-build").unwrap(),
            entry(4, tags::PKG_INSTALL, 0, 0),
        );
        c
    }

    fn proc_(tgid: u32, ppid: u32, exe: Option<InodeKey>, name: &str, argv: &[&str]) -> ProcInfo {
        ProcInfo {
            tgid,
            ppid,
            start_ticks: u64::from(tgid),
            exe,
            exe_name: name.into(),
            exe_path: format!("/bin/{name}").into_bytes(),
            argv: argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
            args_withheld: false,
            unread: false,
            cgroup: Vec::new(),
            read_ns: 0,
            image_ns: 0,
        }
    }

    pub(super) fn tagged(t: u32) -> TaskLineage {
        TaskLineage { tags: t, ..EMPTY }
    }

    #[test]
    fn the_log_says_how_many_have_no_start_and_why() {
        let mut s = SeedStats::default();
        assert_eq!(s.void_line(), None);
        s.void = BTreeMap::from([(NoStart::Lost, 2), (NoStart::Exe, 1)]);
        assert_eq!(
            s.void_line().unwrap(),
            "no opener exception counts for 3 running processes until they are started again: \
             1 whose program could not be identified, \
             2 that this version did not see start, as after an upgrade"
        );
    }

    /// Review I5: rows of dead processes and of processes without a
    /// task-storage value go; a row that disagrees with the process's
    /// value is rewritten from it; a matching row is left alone.
    #[test]
    fn mirror_fixes_drop_stale_rows_and_rewrite_disagreeing_ones() {
        let rows = [
            (10, tagged(tags::AGENT)),       // dead
            (11, tagged(tags::AGENT)),       // live, untagged: a reused pid
            (12, tagged(tags::AGENT)),       // live, other value
            (13, tagged(tags::PKG_INSTALL)), // live, same value
        ];
        let task_of = |tgid: u32| match tgid {
            10 => None,
            11 => Some(None),
            12 => Some(Some(tagged(tags::PKG_INSTALL))),
            13 => Some(Some(tagged(tags::PKG_INSTALL))),
            _ => unreachable!(),
        };
        assert_eq!(
            mirror_fixes(&rows, task_of),
            [
                MirrorFix::Remove(10),
                MirrorFix::Remove(11),
                MirrorFix::Rewrite(12, tagged(tags::PKG_INSTALL)),
            ]
        );
    }

    /// Review I3: a direct-`#!` script under a catalogued interpreter is
    /// seeded from `/proc/<pid>/cmdline` (interpreter, script, user
    /// arguments): the token is the script path, so a user argument equal
    /// to an argv value does not tag it. The kernel must agree.
    #[test]
    fn shebang_script_user_args_do_not_tag() {
        let c = catalogue();
        let r = compute(
            &proc_(
                16,
                1,
                Some(NODE_EXE),
                "node",
                &["node", "/opt/tool", "cli.js"],
            ),
            None,
            &c,
            NS,
        );
        assert!(is_empty(&r.lineage), "{r:?}");
    }

    #[test]
    fn untagged_process_is_empty() {
        let r = compute(&proc_(5, 1, None, "sh", &["sh"]), None, &catalogue(), NS);
        assert!(is_empty(&r.lineage));
        assert!(r.origins.is_empty());
    }

    #[test]
    fn exe_match_tags_and_opens_a_session() {
        let p = proc_(7, 1, Some(AGENT_EXE), "lt-agent", &["lt-agent"]);
        let r = compute(&p, None, &catalogue(), NS);
        assert_eq!(r.lineage.tags, tags::AGENT);
        assert_eq!(r.catalogue_id, 1);
        assert_eq!(r.lineage.agent_session.root_tgid, 7);
        assert_eq!(r.lineage.agent_session.root_start_ns, 7 * NS);
        assert_eq!(r.lineage.parent_tgid_at_fork, 1);
        assert_eq!(
            r.origins,
            [SeedOrigin {
                tag: tags::AGENT,
                tgid: 7,
                start_ticks: 7,
                catalogue_id: 1
            }]
        );
    }

    #[test]
    fn child_inherits_tags_and_origin() {
        let c = catalogue();
        let agent = compute(
            &proc_(7, 1, Some(AGENT_EXE), "lt-agent", &["lt-agent"]),
            None,
            &c,
            NS,
        );
        let child = compute(
            &proc_(8, 7, None, "sleep", &["sleep", "3"]),
            Some(&agent),
            &c,
            NS,
        );
        assert_eq!(child.lineage.tags, tags::AGENT);
        assert_eq!(child.lineage.parent_tgid_at_fork, 7);
        assert_eq!(child.lineage.agent_session, agent.lineage.agent_session);
        assert_eq!(child.origin(tags::AGENT), agent.origin(tags::AGENT));
        assert_eq!(child.catalogue_id, 0);
    }

    /// Web-runtime slice 1: seeding gives what the kernel would. A worker
    /// (forked, same exe) stays WEB_RUNTIME; a shell it runs is also
    /// WEB_SPAWN, with an origin naming itself and no catalogue id (as
    /// the live exec path names it); the shell's own child inherits both.
    #[test]
    fn web_runtime_and_spawn_are_seeded_like_the_kernel() {
        const WEBD_EXE: InodeKey = InodeKey { dev: 1, ino: 20 };
        let mut c = catalogue();
        c.inode.insert(
            WEBD_EXE,
            (entry(5, tags::WEB_RUNTIME, 0, 0), "/usr/sbin/webd".into()),
        );
        let master = compute(
            &proc_(20, 1, Some(WEBD_EXE), "webd", &["webd"]),
            None,
            &c,
            NS,
        );
        let worker = compute(
            &proc_(21, 20, Some(WEBD_EXE), "webd", &["webd"]),
            Some(&master),
            &c,
            NS,
        );
        let sh = compute(
            &proc_(22, 21, None, "sh", &["sh", "-c", "id"]),
            Some(&worker),
            &c,
            NS,
        );
        let sub = compute(&proc_(23, 22, None, "sh", &["sh"]), Some(&sh), &c, NS);
        assert_eq!(master.lineage.tags, tags::WEB_RUNTIME);
        assert_eq!(worker.lineage.tags, tags::WEB_RUNTIME);
        assert_eq!(
            worker.origin(tags::WEB_RUNTIME),
            master.origin(tags::WEB_RUNTIME)
        );
        let both = tags::WEB_RUNTIME | tags::WEB_SPAWN;
        assert_eq!(sh.lineage.tags, both);
        let spawn = SeedOrigin {
            tag: tags::WEB_SPAWN,
            tgid: 22,
            start_ticks: sh.start_ticks,
            catalogue_id: 0,
        };
        assert_eq!(sh.origin(tags::WEB_SPAWN), Some(&spawn));
        assert_eq!(
            sh.origin(tags::WEB_RUNTIME),
            master.origin(tags::WEB_RUNTIME)
        );
        assert_eq!(sub.lineage.tags, both);
        assert_eq!(sub.origin(tags::WEB_SPAWN), Some(&spawn));
        // No orphan bookkeeping in the seed: a daemonised master is plain
        // WEB_RUNTIME.
        assert_eq!(master.lineage.orphan_of, 0);
    }

    /// Web-runtime slice 4: `web_session` is the master, as `exec.rs`
    /// phase 7 sets it; workers, spawns and a spawn's child inherit it.
    #[test]
    fn web_session_is_the_runtime_master() {
        const WEBD_EXE: InodeKey = InodeKey { dev: 1, ino: 20 };
        let mut c = catalogue();
        c.inode.insert(
            WEBD_EXE,
            (entry(5, tags::WEB_RUNTIME, 0, 0), "/usr/sbin/webd".into()),
        );
        let master = compute(
            &proc_(20, 1, Some(WEBD_EXE), "webd", &["webd"]),
            None,
            &c,
            NS,
        );
        let worker = compute(
            &proc_(21, 20, Some(WEBD_EXE), "webd", &["webd"]),
            Some(&master),
            &c,
            NS,
        );
        let sh = compute(
            &proc_(22, 21, None, "sh", &["sh", "-c", "id"]),
            Some(&worker),
            &c,
            NS,
        );
        let sub = compute(&proc_(23, 22, None, "id", &["id"]), Some(&sh), &c, NS);
        let want = SessionRef {
            root_tgid: 20,
            _pad: 0,
            root_start_ns: 20 * NS,
        };
        for r in [&master, &worker, &sh, &sub] {
            assert_eq!(r.lineage.web_session, want, "{r:?}");
            assert_eq!(r.lineage.agent_session.root_tgid, 0);
            assert_eq!(r.lineage.pkg_session.root_tgid, 0);
        }
        // An untagged process and a non-web tag open no web session.
        let agent = compute(
            &proc_(7, 1, Some(AGENT_EXE), "lt-agent", &["lt-agent"]),
            None,
            &c,
            NS,
        );
        assert_eq!(agent.lineage.web_session.root_tgid, 0);
    }

    /// Web-runtime slice 4: a `units` entry's executable is a runtime in
    /// its unit only, as the kernel's `WEB_UNITS` lookup: the same `java`
    /// elsewhere, or under `user.slice`, is untagged; a shell the runtime
    /// runs in the same unit is WEB_SPAWN; a JVM the runtime starts in its
    /// unit stays a runtime.
    #[test]
    fn unit_runtime_is_seeded_like_the_kernel() {
        const JAVA: InodeKey = InodeKey { dev: 1, ino: 30 };
        let mut c = catalogue();
        c.web_units.insert(
            trueroot_common::WebUnitKey::new(JAVA, "tomcat10.service").unwrap(),
            entry(6, tags::WEB_RUNTIME, 0, 0),
        );
        let in_unit = |tgid, ppid, exe, name: &str| ProcInfo {
            cgroup: b"/system.slice/tomcat10.service".to_vec(),
            ..proc_(tgid, ppid, exe, name, &[name])
        };
        let master = compute(&in_unit(30, 1, Some(JAVA), "java"), None, &c, NS);
        assert_eq!(master.lineage.tags, tags::WEB_RUNTIME);
        assert_eq!(master.catalogue_id, 6);
        assert_eq!(master.lineage.web_session.root_tgid, 30);
        let jvm = compute(&in_unit(31, 30, Some(JAVA), "java"), Some(&master), &c, NS);
        assert_eq!(jvm.lineage.tags, tags::WEB_RUNTIME);
        let sh = compute(&in_unit(32, 30, None, "sh"), Some(&master), &c, NS);
        assert_eq!(sh.lineage.tags, tags::WEB_RUNTIME | tags::WEB_SPAWN);
        assert_eq!(sh.lineage.web_session, master.lineage.web_session);
        for cgroup in [
            &b"/system.slice/other.service"[..],
            b"/user.slice/user-1000.slice/user@1000.service/app.slice/tomcat10.service",
            b"",
        ] {
            let p = ProcInfo {
                cgroup: cgroup.to_vec(),
                ..proc_(33, 1, Some(JAVA), "java", &["java"])
            };
            let r = compute(&p, None, &c, NS);
            assert!(
                is_empty(&r.lineage),
                "{:?}: {r:?}",
                String::from_utf8_lossy(cgroup)
            );
        }
    }

    #[test]
    fn argv_token_under_an_interpreter_tags() {
        let c = catalogue();
        let r = compute(
            &proc_(9, 1, Some(NODE_EXE), "node", &["node", "cli.js"]),
            None,
            &c,
            NS,
        );
        assert_eq!(r.lineage.tags, tags::AGENT);
        assert_eq!(r.catalogue_id, 2);
        let r = compute(
            &proc_(9, 1, Some(NODE_EXE), "node", &["node", "other.js"]),
            None,
            &c,
            NS,
        );
        assert!(is_empty(&r.lineage));
    }

    /// Its user can keep the arguments from being read. That must not hide
    /// an agent, and must not make anything trusted.
    #[test]
    fn a_program_that_hides_its_arguments_is_what_they_can_make_it() {
        const PYTHON_EXE: InodeKey = InodeKey { dev: 1, ino: 14 };
        let mut c = catalogue();
        c.argv.insert(
            catalogue::arg_key(interp::NODE, "pm.js").unwrap(),
            entry(7, 0, 0, 0),
        );
        c.argv.insert(
            catalogue::gate_key(7, "add").unwrap(),
            entry(7, 0, tags::PKG_INSTALL, 0),
        );
        c.argv.insert(
            catalogue::arg_key(interp::PYTHON, "web.py").unwrap(),
            entry(8, tags::WEB_RUNTIME | tags::PKG_MANAGER, 0, 0),
        );
        c.inode
            .insert(PYTHON_EXE, (entry(0, 0, 0, interp::PYTHON), "/py".into()));
        let hides = |tgid, ppid, exe, name| ProcInfo {
            args_withheld: true,
            ..proc_(tgid, ppid, Some(exe), name, &[])
        };
        let node = compute(&hides(9, 1, NODE_EXE, "node"), None, &c, NS);
        assert_eq!(node.lineage.tags, tags::AGENT);
        assert_eq!(node.lineage.child_tags, tags::PKG_INSTALL);
        assert_eq!(node.lineage.agent_session.root_tgid, 9);
        assert_eq!(node.catalogue_id, 0);
        let kid = compute(&proc_(10, 9, None, "sh", &["sh"]), Some(&node), &c, NS);
        assert_eq!(kid.lineage.tags, tags::AGENT | tags::PKG_INSTALL);
        // One that is known without them, but not what it does.
        let pm = compute(&hides(11, 1, PM_EXE, "lt-pm"), None, &c, NS);
        assert_eq!(
            (pm.lineage.tags, pm.lineage.child_tags),
            (0, tags::PKG_INSTALL)
        );
        // Nothing depends on them, or nothing that takes rights away.
        for (exe, name) in [(PYTHON_EXE, "python"), (InodeKey { dev: 1, ino: 99 }, "sh")] {
            let r = compute(&hides(12, 1, exe, name), None, &c, NS);
            assert!(is_empty(&r.lineage), "{name}: {r:?}");
        }
        // Below a web server it is what the server started, as without them.
        let web = compute(&proc_(13, 1, Some(WEB_EXE), "web", &["web"]), None, &c, NS);
        let r = compute(&hides(14, 13, NODE_EXE, "node"), Some(&web), &c, NS);
        let want = tags::WEB_RUNTIME | tags::WEB_SPAWN | tags::AGENT;
        assert_eq!(r.lineage.tags, want);
    }

    #[test]
    fn gate_gives_child_tags_only_for_its_token() {
        let c = catalogue();
        let pm = compute(
            &proc_(10, 1, Some(PM_EXE), "lt-pm", &["lt-pm", "install"]),
            None,
            &c,
            NS,
        );
        assert_eq!(pm.lineage.tags, 0);
        assert_eq!(pm.lineage.child_tags, tags::PKG_INSTALL);
        assert_eq!(pm.lineage.pkg_session.root_tgid, 10);
        let kid = compute(&proc_(11, 10, None, "sh", &["sh"]), Some(&pm), &c, NS);
        assert_eq!(kid.lineage.tags, tags::PKG_INSTALL);
        // The tag came from lt-pm's child_tags: lt-pm is the origin.
        assert_eq!(
            kid.origin(tags::PKG_INSTALL)
                .map(|o| (o.tgid, o.catalogue_id)),
            Some((10, 3))
        );
        let test = compute(
            &proc_(12, 1, Some(PM_EXE), "lt-pm", &["lt-pm", "test"]),
            None,
            &c,
            NS,
        );
        assert!(is_empty(&test.lineage));
    }

    #[test]
    fn basename_match_tags() {
        let c = catalogue();
        let r = compute(
            &proc_(13, 1, None, "build-script-build", &["x"]),
            None,
            &c,
            NS,
        );
        assert_eq!(r.lineage.tags, tags::PKG_INSTALL);
        assert_eq!(r.catalogue_id, 4);
    }

    #[test]
    fn a_hit_without_id_keeps_inherited_child_tags() {
        let c = catalogue();
        let pm = compute(
            &proc_(10, 1, Some(PM_EXE), "lt-pm", &["lt-pm", "install"]),
            None,
            &c,
            NS,
        );
        // node has an id-0 row: inherited child_tags survive (RULING 1).
        let n = compute(
            &proc_(14, 10, Some(NODE_EXE), "node", &["node", "x.js"]),
            Some(&pm),
            &c,
            NS,
        );
        assert_eq!(n.lineage.child_tags, tags::PKG_INSTALL);
        // An id hit replaces them.
        let a = compute(
            &proc_(15, 10, Some(AGENT_EXE), "lt-agent", &["lt-agent"]),
            Some(&pm),
            &c,
            NS,
        );
        assert_eq!(a.lineage.child_tags, 0);
        assert_eq!(a.lineage.tags, tags::PKG_INSTALL | tags::AGENT);
    }

    /// Whether a running process called `name` is in the list to seed.
    fn listed(name: &[u8]) -> bool {
        let c = process_called(name);
        kernel::list(&Procfs::mounted().unwrap(), &|| {})
            .unwrap()
            .procs
            .iter()
            .any(|(id, _)| id.tgid == c.0.id())
    }

    #[test]
    fn control_a_running_process_with_an_ascii_name_is_listed() {
        assert!(listed(b"agent"));
    }

    #[test]
    fn a_running_process_whose_name_is_not_utf8_is_listed() {
        assert!(listed(b"agent\xff"));
    }
}
