//! Seeding: lineage for processes that were already running when the
//! programs attached.
//!
//! The kernel only tags at exec and inherits at fork, so a tree started
//! before the daemon (an agent session left running across an install or a
//! reboot of the daemon only) would be invisible. [`seed_existing`] walks
//! `/proc` in start-time order, so every parent is computed before its
//! children, and gives each process what the kernel would have:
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
//! already holds a value (the process forked or exec'd since the programs
//! attached, or a previous daemon seeded it), the kernel's value wins and
//! is what its children inherit here.
//!
//! Before that, when the daemon starts with no link pinned (nothing ran
//! while it was down), [`reconcile_mirror`] drops `LINEAGE_BY_TGID` rows of
//! dead or untagged processes and rewrites rows that disagree with task
//! storage, so a reused pid does not inherit a stale row (review I5).
//!
//! A second pass seeds processes that started during the first (their
//! parent may not have been seeded yet when they forked); those are the
//! `fixups`.
//!
//! Every seeded tag is reported with `match_kind::SEED` (see
//! [`SeedRecord::origins`] and `EntityCache::add_seeded`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use aya::maps::{HashMap as BpfHashMap, MapData};
use trueroot_common::fsid::Mounts;
use trueroot_common::{CatalogueEntry, InodeKey, SessionRef, TaskLineage, WebUnitKey, tags};

use crate::catalogue::{self, ResolvedCatalogue};
use crate::entity::{read_stat, stat_start_ticks};
use crate::task_storage::{BPF_NOEXIST, TaskStorageMap};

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
    /// The cgroup v2 path of `/proc/<pid>/cgroup` (its `0::` line); empty
    /// when there is none.
    pub cgroup: Vec<u8>,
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeedStats {
    /// Processes written to the kernel in the first pass.
    pub seeded: u64,
    /// Processes written in the second pass (started during the first).
    pub fixups: u64,
    /// Every process with a non-empty lineage, for the entity cache.
    pub records: Vec<SeedRecord>,
    /// Every process read, tagged or not, for the entity cache.
    pub procs: Vec<SeedProc>,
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

/// The lineage the kernel would hold for `p`, given its parent's record
/// (`None` for an untagged or unknown parent). `ns_per_tick` converts
/// `start_ticks` into the session's `root_start_ns`.
pub fn compute(
    p: &ProcInfo,
    parent: Option<&SeedRecord>,
    resolved: &ResolvedCatalogue,
    ns_per_tick: u64,
) -> SeedRecord {
    let mut l = EMPTY;
    let mut origins = Vec::new();
    if let Some(pr) = parent {
        let pl = &pr.lineage;
        l = *pl;
        l.tags = pl.tags | pl.child_tags;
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
    }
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
    let added = self_tags & !l.tags;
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

/// Sorts by start time, then tgid, so parents come before children.
pub fn sort_by_start(v: &mut [ProcInfo]) {
    v.sort_by_key(|p| (p.start_ticks, p.tgid));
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

/// `ppid` (field 4) and `starttime` (field 22) from `/proc/<pid>/stat`.
fn stat_fields(pid: u32) -> Option<(u32, u64)> {
    let stat = read_stat(pid).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    let ppid = rest.split_ascii_whitespace().nth(1)?.parse().ok()?;
    Some((ppid, stat_start_ticks(&stat)?))
}

/// Reads one process; `None` if it vanished or is a kernel thread.
fn read_proc(pid: u32, mounts: &Mounts) -> Option<ProcInfo> {
    let (ppid, start_ticks) = stat_fields(pid)?;
    let exe_path = Path::new("/proc").join(pid.to_string()).join("exe");
    let link = fs::read_link(&exe_path).ok()?;
    let name = link
        .file_name()
        .map(|n| n.as_encoded_bytes().to_vec())
        .unwrap_or_default();
    let name = name
        .strip_suffix(b" (deleted)")
        .map(<[u8]>::to_vec)
        .unwrap_or(name);
    let path = link.as_os_str().as_encoded_bytes();
    let path = path.strip_suffix(b" (deleted)").unwrap_or(path).to_vec();
    let exe = mounts.inode_key_for(&exe_path).ok();
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut argv: Vec<Vec<u8>> = cmdline.split(|&b| b == 0).map(<[u8]>::to_vec).collect();
    if argv.last().is_some_and(Vec::is_empty) {
        argv.pop();
    }
    let cgroup = fs::read(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|c| unified_cgroup(&c).map(<[u8]>::to_vec))
        .unwrap_or_default();
    Some(ProcInfo {
        tgid: pid,
        ppid,
        start_ticks,
        exe,
        exe_name: name,
        exe_path: path,
        argv,
        cgroup,
    })
}

/// The cgroup v2 path in `/proc/<pid>/cgroup` text: the `0::` line's.
pub(crate) fn unified_cgroup(text: &[u8]) -> Option<&[u8]> {
    text.split(|&b| b == b'\n')
        .find_map(|line| line.strip_prefix(b"0::"))
}

fn list_procs(mounts: &Mounts) -> io::Result<Vec<ProcInfo>> {
    let mut v: Vec<ProcInfo> = fs::read_dir("/proc")?
        .filter_map(Result::ok)
        .filter_map(|d| d.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(|pid| read_proc(pid, mounts))
        .collect();
    sort_by_start(&mut v);
    Ok(v)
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
}

/// Writes `rec` for `p` unless the kernel already has a value, which then
/// replaces `rec.lineage`. True when this call wrote it.
fn store(maps: &mut SeedMaps<'_>, p: &ProcInfo, rec: &mut SeedRecord) -> bool {
    let Ok(pidfd) = pidfd_open(p.tgid) else {
        return false;
    };
    // The pidfd names whatever has this pid now: make sure it is still the
    // process that was read.
    if stat_fields(p.tgid).map(|f| f.1) != Some(p.start_ticks) {
        return false;
    }
    let fd = pidfd.as_fd().as_raw_fd();
    match maps.task.insert_with(fd, &rec.lineage, BPF_NOEXIST) {
        Ok(()) => {
            if let Err(e) = maps.by_tgid.insert(&p.tgid, &rec.lineage, BPF_NOEXIST)
                && !matches!(&e, aya::maps::MapError::SyscallError(s) if s.io_error.raw_os_error() == Some(libc::EEXIST))
            {
                log::warn!("seed: mirroring {}: {e}", p.tgid);
            }
            true
        }
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
            if let Ok(Some(k)) = maps.task.get(fd) {
                rec.lineage = k;
            }
            false
        }
        Err(e) => {
            log::debug!("seed: {}: {e}", p.tgid);
            false
        }
    }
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

/// Seeds every running process (see the module docs).
pub fn seed_existing(
    maps: &mut SeedMaps<'_>,
    resolved: &ResolvedCatalogue,
) -> io::Result<SeedStats> {
    let mounts = Mounts::read()?;
    let npt = ns_per_tick();
    let mut stats = SeedStats::default();
    let mut done: HashMap<u32, SeedRecord> = HashMap::new();
    let mut seen: HashSet<u32> = HashSet::new();
    for pass in 0..2 {
        let read_ns = crate::clock::boottime_ns().unwrap_or(0);
        for p in list_procs(&mounts)? {
            if !seen.insert(p.tgid) {
                continue;
            }
            let parent = done.get(&p.ppid).filter(|r| r.start_ticks <= p.start_ticks);
            stats.procs.push(SeedProc {
                tgid: p.tgid,
                ppid: p.ppid,
                start_ticks: p.start_ticks,
                executable: String::from_utf8_lossy(&p.exe_path).into_owned(),
                read_ns,
            });
            let mut rec = compute(&p, parent, resolved, npt);
            if is_empty(&rec.lineage) {
                continue;
            }
            if store(maps, &p, &mut rec) {
                if pass == 0 {
                    stats.seeded += 1;
                } else {
                    stats.fixups += 1;
                }
            }
            done.insert(p.tgid, rec);
        }
    }
    stats.records = done.into_values().collect();
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use trueroot_common::interp;

    use super::*;
    use crate::entity::process_called;

    const NS: u64 = 10_000_000;
    const AGENT_EXE: InodeKey = InodeKey { dev: 1, ino: 10 };
    const NODE_EXE: InodeKey = InodeKey { dev: 1, ino: 11 };
    const PM_EXE: InodeKey = InodeKey { dev: 1, ino: 12 };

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
    /// basename build-script-build (id 4, PKG_INSTALL).
    fn catalogue() -> ResolvedCatalogue {
        let mut c = ResolvedCatalogue {
            inode: BTreeMap::from([
                (AGENT_EXE, (entry(1, tags::AGENT, 0, 0), "/a".into())),
                (NODE_EXE, (entry(0, 0, 0, interp::NODE), "/n".into())),
                (PM_EXE, (entry(3, 0, 0, 0), "/pm".into())),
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
            cgroup: Vec::new(),
        }
    }

    fn tagged(t: u32) -> TaskLineage {
        TaskLineage { tags: t, ..EMPTY }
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

    #[test]
    fn proc_order_puts_parents_first() {
        let mut v = vec![
            proc_(30, 20, None, "c", &[]),
            proc_(20, 1, None, "b", &[]),
            proc_(25, 1, None, "x", &[]),
        ];
        v[0].start_ticks = 300;
        v[1].start_ticks = 100;
        v[2].start_ticks = 100;
        sort_by_start(&mut v);
        assert_eq!(v.iter().map(|p| p.tgid).collect::<Vec<_>>(), [20, 25, 30]);
    }

    /// Whether a running process called `name` is in the list to seed.
    fn listed(name: &[u8]) -> bool {
        let c = process_called(name);
        list_procs(&Mounts::read().unwrap())
            .unwrap()
            .iter()
            .any(|p| p.tgid == c.0.id())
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
