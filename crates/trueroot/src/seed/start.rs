//! `FOREIGN_CODE` rows for processes that were already running: the program
//! each one was started as, as far as that can still be known.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;
use std::{fmt, fs};

use aya::maps::{HashMap as BpfHashMap, Map, MapError};
use serde::{Deserialize, Serialize};
use trueroot_common::foreign::{StartRow, start_flag};
use trueroot_common::fsid::{Mounts, ReadLimit, find_kernel_dev};
use trueroot_common::{InodeKey, TaskLineage, maps};

use super::kernel::live;
use super::tree::{Fork, Id};
use super::{SeedMaps, is_empty, lineage_of};
use crate::procfs::Procfs;
use crate::secure;
use crate::task_storage::BPF_NOEXIST;

/// What [`store_start`] reads and writes, so that a test can stand in for the
/// kernel.
pub(super) trait StartMaps {
    /// The process's own lineage, from task storage.
    fn lineage(&self, tgid: u32) -> io::Result<Option<TaskLineage>>;
    fn mirror(&mut self, tgid: u32, l: &TaskLineage, flags: u64) -> io::Result<()>;
    /// Removes the mirror row if it is still `l`.
    fn drop_mirror(&mut self, tgid: u32, l: &TaskLineage);
    fn start(&self, tgid: u32) -> Option<StartRow>;
    fn put_start(&mut self, tgid: u32, row: &StartRow, flags: u64) -> io::Result<()>;
    fn drop_start(&mut self, tgid: u32);
}

impl StartMaps for SeedMaps<'_> {
    fn lineage(&self, tgid: u32) -> io::Result<Option<TaskLineage>> {
        lineage_of(self.task, tgid)
    }

    fn mirror(&mut self, tgid: u32, l: &TaskLineage, flags: u64) -> io::Result<()> {
        self.by_tgid.insert(&tgid, l, flags).map_err(io_error)
    }

    fn drop_mirror(&mut self, tgid: u32, l: &TaskLineage) {
        if self.by_tgid.get(&tgid, 0).is_ok_and(|row| row == *l) {
            let _ = self.by_tgid.remove(&tgid);
        }
    }

    fn start(&self, tgid: u32) -> Option<StartRow> {
        self.started.as_ref()?.get(&tgid, 0).ok()
    }

    fn put_start(&mut self, tgid: u32, row: &StartRow, flags: u64) -> io::Result<()> {
        let Some(started) = &mut self.started else {
            // Said once, by whoever did not find the map.
            return Ok(());
        };
        started.insert(&tgid, row, flags).map_err(io_error)
    }

    fn drop_start(&mut self, tgid: u32) {
        if let Some(started) = &mut self.started {
            let _ = started.remove(&tgid);
        }
    }
}

fn io_error(e: MapError) -> io::Error {
    match e {
        MapError::SyscallError(s) => s.io_error,
        e => io::Error::other(e),
    }
}

fn already_there(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EEXIST)
}

/// Why a process with lineage has no `FOREIGN_CODE` row, so that no opener
/// exception counts for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoStart {
    /// The program it runs could not be identified.
    Exe,
    /// A map took no row.
    Room,
    /// The kernel had its lineage already, but no row.
    Lost,
    /// Its lineage could not be read.
    Unread,
}

impl fmt::Display for NoStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NoStart::Exe => "whose program could not be identified",
            NoStart::Room => "the maps had no room for",
            NoStart::Lost => "that this version did not see start, as after an upgrade",
            NoStart::Unread => "whose lineage could not be read",
        })
    }
}

/// Under `state_dir`: the `FOREIGN_CODE` whose rows count.
pub const KEPT_FILE: &str = "starts-map.json";

/// What [`KEPT_FILE`] holds. The kernel counts map ids from the boot on.
#[derive(Debug, Serialize, Deserialize)]
struct Kept {
    boot_id: String,
    map_id: u32,
}

/// The id of the `FOREIGN_CODE` that `path` names, if it did in this boot.
pub fn kept_map(path: &Path, boot_id: &str) -> io::Result<Option<u32>> {
    let bytes = match fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        bytes => bytes?,
    };
    let kept: Kept = serde_json::from_slice(&bytes)?;
    Ok((kept.boot_id == boot_id).then_some(kept.map_id))
}

/// From now on the rows of the `FOREIGN_CODE` with this id count for a later
/// start. For when the links of the programs that write it are pinned: a start
/// that ends before takes its programs with it, and leaves rows that nobody
/// kept up to date.
pub fn keep_map(path: &Path, boot_id: &str, map_id: u32) -> io::Result<()> {
    let kept = Kept {
        boot_id: boot_id.to_owned(),
        map_id,
    };
    secure::write_private(path, &serde_json::to_vec(&kept)?)
}

/// Whether the rows of the pinned `FOREIGN_CODE` count: it is the one that
/// [`kept_map`] gave when this start began. Another one has no rows, or those
/// of a start or a try of the load that failed: what happened to a process
/// since, no program of this version saw. When it cannot be told, it is
/// another.
pub fn is_kept(kept: &io::Result<Option<u32>>, now: &io::Result<Option<u32>>) -> bool {
    matches!((kept, now), (Ok(Some(kept)), Ok(Some(now))) if kept == now)
}

/// Empties `FOREIGN_CODE`, whose pin is in `dir`: nobody vouches for what is
/// running. For before this start attaches a program. Those of a start that
/// ended before it could call [`keep_map`] may run: a row that is taken from
/// them voids, and they write a new one at the next exec.
pub fn forget_starts(dir: &Path) -> io::Result<()> {
    let map = super::pinned(dir, maps::FOREIGN_CODE).map_err(io::Error::other)?;
    let mut rows: BpfHashMap<_, u32, StartRow> =
        Map::HashMap(map).try_into().map_err(io::Error::other)?;
    let there: Vec<u32> = rows.keys().collect::<Result<_, _>>().map_err(io_error)?;
    for tgid in there {
        match rows.remove(&tgid) {
            Ok(()) | Err(MapError::KeyNotFound) => {}
            Err(e) => return Err(io_error(e)),
        }
    }
    Ok(())
}

/// The `FOREIGN_CODE` row of a process that was already running: the program
/// it runs now stands for the one it was started as, which nobody saw.
pub fn start_row(exe: InodeKey) -> StartRow {
    StartRow {
        mm: 0,
        flags: start_flag::KNOWN,
        exe,
    }
}

/// Writes [`start_row`] for `id`, whose program is what `exe` returns, unless
/// there is a row. A row from the kernel knows more: every start of the daemon
/// comes by here, and a mark has to outlive it.
///
/// Only for a process that got its lineage from this start (`new`). When the
/// kernel had the lineage already and there is no row, as after an upgrade,
/// what the process did meanwhile is not known.
///
/// The kernel's word on the lineage counts, not [`super::compute`]'s: an
/// orphan has lineage that its parent of today does not explain. Now that it
/// is stored, the kernel writes a row at each exec, over this one too, so an
/// `exe` read after it is either still right or replaced. Taking the row away
/// again for another `exe` could take away the kernel's.
pub(super) fn store_start(
    maps: &mut impl StartMaps,
    proc: &Procfs,
    id: Id,
    new: bool,
    exe: impl FnOnce() -> io::Result<InodeKey>,
) -> Result<(), NoStart> {
    let tgid = id.tgid;
    // Still the process that was listed, not another one with its pid. Its
    // exit removes the rows there are; one written after that would be about
    // the next process with the pid.
    let runs = || matches!(live(proc, id), Ok(Some(_)));
    let ended = || matches!(live(proc, id), Ok(None));
    let lineage = match maps.lineage(tgid) {
        Ok(Some(l)) if !is_empty(&l) => l,
        Err(_) if !ended() => return Err(NoStart::Unread),
        _ => return Ok(()),
    };
    if !runs() {
        return if ended() {
            Ok(())
        } else {
            Err(NoStart::Unread)
        };
    }
    // A thread without lineage of its own goes by the mirror row. Without
    // one, what it loads is not marked, so nothing may vouch for the process.
    let mirrored = match maps.mirror(tgid, &lineage, BPF_NOEXIST) {
        Ok(()) if !runs() => {
            maps.drop_mirror(tgid, &lineage);
            return Ok(());
        }
        Ok(()) => true,
        Err(e) => already_there(&e),
    };
    if maps.start(tgid).is_some() {
        return Ok(());
    }
    let why = if !mirrored {
        NoStart::Room
    } else if !new {
        NoStart::Lost
    } else if let Ok(exe) = exe() {
        if !runs() {
            return Ok(());
        }
        let row = start_row(exe);
        if maps.put_start(tgid, &row, BPF_NOEXIST).is_ok() {
            if !runs() && maps.start(tgid) == Some(row) {
                maps.drop_start(tgid);
            }
            return Ok(());
        }
        NoStart::Room
    } else {
        NoStart::Exe
    };
    // The kernel can have written one by now.
    if maps.start(tgid).is_some() || ended() {
        return Ok(());
    }
    Err(why)
}

/// The running processes, so that a test can stand in for them.
pub(super) trait Starts {
    fn list(&mut self) -> io::Result<Vec<Id>>;
    /// The forks recorded since the last call.
    fn forks(&mut self) -> Vec<Fork>;
    /// [`store_start`] for `id`, which got its lineage from this start if
    /// `new`. Whether it has a row now and had none before.
    fn give(&mut self, id: Id, new: bool) -> Result<bool, NoStart>;
}

/// How often the processes are gone through before they count as forking all
/// the time.
const PASSES: usize = 16;

/// Gives every process with lineage its `FOREIGN_CODE` row, or counts why it
/// has none. `first` got their lineage from this start.
///
/// Again until a pass writes nothing: the fork program gives a child a row only
/// when its parent has one, so what a process forked before it had its row has
/// none either. Such a child got its lineage from the kernel, but its parent's
/// is from this start, and so it is as new as that.
pub(super) fn give_starts(w: &mut impl Starts, mut first: BTreeSet<Id>) -> BTreeMap<NoStart, u64> {
    let mut forks = Vec::new();
    let mut void: BTreeMap<Id, NoStart> = BTreeMap::new();
    for pass in 1..=PASSES {
        let listed = match w.list() {
            Ok(l) => l,
            Err(e) => {
                log::error!("seed: the starts of running processes: {e}");
                break;
            }
        };
        // After the list: whoever is on it was forked before this.
        forks.append(&mut w.forks());
        add_children(&mut first, &forks);
        let mut wrote = false;
        for id in listed {
            // Its mount table is not read again.
            if void.get(&id) == Some(&NoStart::Exe) {
                continue;
            }
            match w.give(id, first.contains(&id)) {
                Ok(new) => {
                    wrote |= new;
                    void.remove(&id);
                }
                Err(why) => {
                    void.insert(id, why);
                }
            }
        }
        if !wrote {
            break;
        }
        if pass == PASSES {
            log::warn!(
                "seed: processes fork faster than they get their start: no opener exception \
                 counts for those without one until they are started again"
            );
        }
    }
    let mut count = BTreeMap::new();
    for why in void.into_values() {
        *count.entry(why).or_default() += 1;
    }
    count
}

/// Adds to `first` whom `forks` has as a child of one of them, and theirs.
fn add_children(first: &mut BTreeSet<Id>, forks: &[Fork]) {
    let mut more = true;
    while more {
        more = false;
        for f in forks {
            more |= first.contains(&f.parent) && first.insert(f.child);
        }
    }
}

/// What is read at most of the mount tables of other processes: of one, and of
/// all in one start. A table with some ten thousand mounts fits.
const ONE_TABLE: ReadLimit = ReadLimit {
    bytes: 4 << 20,
    time: Duration::from_millis(100),
};
pub(super) const ALL_TABLES: ReadLimit = ReadLimit {
    bytes: 64 << 20,
    time: Duration::from_secs(1),
};

/// [`find_kernel_dev`] with [`ONE_TABLE`], or what is `left` if that is less.
fn mount_dev(table: impl Read, mnt_id: u64, left: &mut ReadLimit) -> io::Result<u64> {
    let share = ReadLimit {
        bytes: left.bytes.min(ONE_TABLE.bytes),
        time: left.time.min(ONE_TABLE.time),
    };
    let mut rest = share;
    let dev = find_kernel_dev(table, mnt_id, &mut rest);
    left.bytes -= share.bytes - rest.bytes;
    left.time -= share.time - rest.time;
    dev
}

/// The kernel's key of the program process `pid` runs. In a mount namespace
/// of its own (a container, a unit with a private `/tmp`) the program is on a
/// mount that `mounts`, the daemon's, does not have; the process's table does.
/// Mount ids are the kernel's and mean the same in both.
///
/// The kernel writes the numbers in that table, and the file is the program
/// itself and not a path. The process can change its program between the two
/// reads, so the key may be of neither; it could as well have changed it
/// before, and [`start_row`] takes what runs at this moment.
pub(super) fn exe_key(
    proc: &Procfs,
    pid: u32,
    mounts: &Mounts,
    left: &mut ReadLimit,
) -> io::Result<InodeKey> {
    let dir = proc.running(pid);
    let exe = proc.exe_statx(pid, &format!("{dir}exe"))?;
    match mounts.key(&exe) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        known => return known,
    }
    let table = proc.open(pid, &format!("{dir}mountinfo"))?;
    Ok(InodeKey {
        dev: mount_dev(table, exe.stx_mnt_id, left)?,
        ino: exe.stx_ino,
    })
}

/// The `FOREIGN_CODE` rows to delete before any program is attached: those of
/// processes that ended while none was. `lineage_of` is [`lineage_of`] on task
/// storage; the mirror does not have every process with lineage. A row nobody
/// can tell about stays, for it can be a mark.
pub fn stale_starts(
    rows: impl IntoIterator<Item = u32>,
    lineage_of: impl Fn(u32) -> io::Result<Option<TaskLineage>>,
) -> Vec<u32> {
    // What `pidfd_open` says when no process has the number, or a thread has.
    let gone = [libc::ESRCH, libc::EINVAL, libc::ENOENT];
    rows.into_iter()
        .filter(|&tgid| match lineage_of(tgid) {
            Ok(l) => l.is_none(),
            Err(e) => e.raw_os_error().is_some_and(|n| gone.contains(&n)),
        })
        .collect()
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::HashMap;

    use trueroot_common::fsid::inode_key_for;
    use trueroot_common::tags;

    use super::super::EMPTY;
    use super::super::kernel::stat;
    use super::super::tests::{AGENT_EXE, tagged};
    use super::*;
    use crate::entity::{Running, process_called};

    /// The kernel's maps as [`store_start`] uses them.
    #[derive(Default)]
    pub struct Fake {
        /// Task storage.
        lineage: HashMap<u32, TaskLineage>,
        mirror: HashMap<u32, TaskLineage>,
        /// Task storage cannot be read.
        unread: bool,
        /// `LINEAGE_BY_TGID` takes no more rows.
        full: bool,
        pub starts: HashMap<u32, StartRow>,
        /// The kernel writes this one just before a start is written.
        raced: Option<StartRow>,
        /// Run when a row was written: a mirror row, a start.
        mirrored: Option<Box<dyn Fn()>>,
        then: Option<Box<dyn Fn()>>,
    }

    fn put<V: Copy>(m: &mut HashMap<u32, V>, tgid: u32, v: &V, flags: u64) -> io::Result<()> {
        if flags == BPF_NOEXIST && m.contains_key(&tgid) {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        m.insert(tgid, *v);
        Ok(())
    }

    impl StartMaps for Fake {
        fn lineage(&self, tgid: u32) -> io::Result<Option<TaskLineage>> {
            if self.unread {
                return Err(io::Error::from_raw_os_error(libc::EMFILE));
            }
            Ok(self.lineage.get(&tgid).copied())
        }
        fn mirror(&mut self, tgid: u32, l: &TaskLineage, flags: u64) -> io::Result<()> {
            if self.full && !self.mirror.contains_key(&tgid) {
                return Err(io::Error::from_raw_os_error(libc::E2BIG));
            }
            put(&mut self.mirror, tgid, l, flags)?;
            if let Some(mirrored) = &self.mirrored {
                mirrored();
            }
            Ok(())
        }
        fn drop_mirror(&mut self, tgid: u32, l: &TaskLineage) {
            if self.mirror.get(&tgid) == Some(l) {
                self.mirror.remove(&tgid);
            }
        }
        fn start(&self, tgid: u32) -> Option<StartRow> {
            self.starts.get(&tgid).copied()
        }
        fn put_start(&mut self, tgid: u32, row: &StartRow, flags: u64) -> io::Result<()> {
            if let Some(raced) = self.raced.take() {
                self.starts.insert(tgid, raced);
            }
            put(&mut self.starts, tgid, row, flags)?;
            if let Some(then) = &self.then {
                then();
            }
            Ok(())
        }
        fn drop_start(&mut self, tgid: u32) {
            self.starts.remove(&tgid);
        }
    }

    fn proc() -> Procfs {
        Procfs::mounted().unwrap()
    }

    /// A running shell, as the listing has it, and the maps with its lineage.
    pub fn running() -> (Running, Id, Fake) {
        let c = process_called(b"agent");
        let tgid = c.0.id();
        let start_ticks = stat(&proc(), tgid).unwrap().unwrap().start_ticks;
        let agent = tagged(tags::AGENT);
        let maps = Fake {
            lineage: HashMap::from([(tgid, agent)]),
            mirror: HashMap::from([(tgid, agent)]),
            ..Fake::default()
        };
        (c, Id { tgid, start_ticks }, maps)
    }

    /// What `id` runs, as `stat(1)` would find it.
    pub fn runs(id: Id) -> InodeKey {
        inode_key_for(format!("/proc/{}/exe", id.tgid).as_ref()).unwrap()
    }

    pub fn start(maps: &mut Fake, id: Id) -> (Result<(), NoStart>, Option<StartRow>) {
        start_if(maps, id, true)
    }

    pub fn start_if(maps: &mut Fake, id: Id, new: bool) -> (Result<(), NoStart>, Option<StartRow>) {
        let done = store_start(maps, &proc(), id, new, || {
            let mounts = Mounts::read().unwrap();
            exe_key(&proc(), id.tgid, &mounts, &mut { ALL_TABLES })
        });
        (done, maps.start(id.tgid))
    }

    /// What runs when the sensor first looks is what the process was started
    /// as, as far as it can know.
    #[test]
    fn a_running_process_was_started_as_what_it_runs() {
        let (_c, id, mut maps) = running();
        let (done, row) = start(&mut maps, id);
        assert_eq!(done, Ok(()));
        assert!(!row.unwrap().voids(0xffff_8881, &runs(id)));
        assert!(row.unwrap().voids(0xffff_8881, &AGENT_EXE), "changed since");
    }

    #[test]
    fn a_process_without_lineage_gets_no_start() {
        for lineage in [None, Some(EMPTY)] {
            let (_c, id, mut maps) = running();
            maps.lineage = lineage.into_iter().map(|l| (id.tgid, l)).collect();
            maps.mirror.clone_from(&maps.lineage);
            assert_eq!(start(&mut maps, id), (Ok(()), None));
        }
    }

    /// Each start of the daemon looks at every process again. What the kernel
    /// wrote about one stays: a mark, and the program it was started as
    /// before it changed its exe. Also when it writes it at the last moment.
    #[test]
    fn a_daemon_start_keeps_what_the_kernel_recorded() {
        let (_c, id, mut maps) = running();
        let marked = StartRow {
            mm: 0xffff_8881,
            flags: start_flag::KNOWN | start_flag::FOREIGN,
            exe: runs(id),
        };
        let changed = StartRow {
            flags: start_flag::KNOWN,
            exe: AGENT_EXE,
            ..marked
        };
        for row in [marked, changed] {
            maps.starts.insert(id.tgid, row);
            assert_eq!(start(&mut maps, id), (Ok(()), Some(row)));
            maps.starts.clear();
            maps.raced = Some(row);
            assert_eq!(start(&mut maps, id), (Ok(()), Some(row)), "at the last");
        }
    }

    /// The kernel can tag a process without writing its mirror row. The
    /// threads it has go by that row, so it comes with the start.
    #[test]
    fn a_process_without_a_mirror_row_gets_a_start() {
        let (_c, id, mut maps) = running();
        maps.mirror.clear();
        let (done, row) = start(&mut maps, id);
        assert_eq!(done, Ok(()));
        assert!(row.is_some(), "no start");
        assert_eq!(maps.mirror, maps.lineage);

        // Loads by a thread without lineage are not marked, so nothing may
        // vouch for the process.
        let (_c, id, mut maps) = running();
        maps.mirror.clear();
        maps.full = true;
        assert_eq!(start(&mut maps, id), (Err(NoStart::Room), None));
    }

    /// Its exit found no row to remove, and this one would vouch for the next
    /// process with the pid. The parent has not waited for it yet.
    #[test]
    fn a_process_that_ends_meanwhile_leaves_no_start() {
        let (_c, id, mut maps) = running();
        maps.then = Some(Box::new(move || end(id.tgid)));
        assert_eq!(start(&mut maps, id), (Ok(()), None));
    }

    /// Ends a child of the test and leaves it unwaited for, so that its task
    /// storage is still there.
    fn end(pid: u32) {
        // SAFETY: a child of this test that nobody has waited for, and a
        // siginfo that outlives the call.
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
            let mut i: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(libc::P_PID, pid, &mut i, libc::WEXITED | libc::WNOWAIT);
        }
    }

    /// Its exit removed the mirror row, or found none. One written after that
    /// would give its lineage to the next process with the pid.
    #[test]
    fn a_process_that_ends_meanwhile_leaves_no_mirror_row() {
        for (new, before) in [(true, true), (true, false), (false, false)] {
            let (_c, id, mut maps) = running();
            maps.mirror.clear();
            if before {
                end(id.tgid);
            } else {
                maps.mirrored = Some(Box::new(move || end(id.tgid)));
            }
            let done = store_start(&mut maps, &proc(), id, new, || Ok(AGENT_EXE));
            assert_eq!(done, Ok(()));
            assert!(maps.mirror.is_empty() && maps.starts.is_empty());
        }
    }

    /// The process that was listed has ended and another one has its pid.
    #[test]
    fn the_next_process_with_the_pid_gets_no_start() {
        let (_c, id, mut maps) = running();
        let before = Id {
            start_ticks: id.start_ticks - 1,
            ..id
        };
        assert_eq!(start(&mut maps, before), (Ok(()), None));
    }

    /// When it cannot be told, nobody vouches for what is running.
    #[test]
    fn only_the_map_that_was_kept_is() {
        let no = || Err(io::Error::from_raw_os_error(libc::EMFILE));
        assert!(is_kept(&Ok(Some(7)), &Ok(Some(7))));
        for (kept, now) in [
            (Ok(Some(6)), Ok(Some(7))),
            (Ok(None), Ok(Some(7))),
            (Ok(None), Ok(None)),
            (no(), Ok(Some(7))),
            (Ok(Some(7)), no()),
            (no(), no()),
        ] {
            assert!(!is_kept(&kept, &now), "{kept:?} {now:?}");
        }
    }

    /// Map ids start again with the kernel, so another boot's says nothing.
    #[test]
    fn a_kept_map_is_one_of_this_boot() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(KEPT_FILE);
        assert_eq!(kept_map(&path, "a").unwrap(), None);
        keep_map(&path, "a", 7).unwrap();
        assert_eq!(kept_map(&path, "a").unwrap(), Some(7));
        assert_eq!(kept_map(&path, "b").unwrap(), None);
        keep_map(&path, "b", 8).unwrap();
        assert_eq!(kept_map(&path, "b").unwrap(), Some(8));
        fs::write(&path, "{").unwrap();
        assert!(!is_kept(&kept_map(&path, "b"), &Ok(Some(8))));
    }

    /// Processes that fork while they are gone through.
    #[derive(Default)]
    struct Tree {
        rows: BTreeSet<Id>,
        procs: Vec<Id>,
        forks: Vec<Fork>,
        /// Who forks whom right before the parent gets its row.
        next: Vec<(u32, u32)>,
        /// Whose program cannot be identified, and how often it was looked up.
        unknown: BTreeMap<Id, u32>,
        /// Every process given a row forks.
        endless: bool,
    }

    fn id(tgid: u32) -> Id {
        Id {
            tgid,
            start_ticks: u64::from(tgid),
        }
    }

    impl Tree {
        fn fork(&mut self, parent: Id, child: Id) {
            self.procs.push(child);
            self.forks.push(Fork {
                child,
                parent,
                grandparent: None,
            });
        }
    }

    impl Starts for Tree {
        fn list(&mut self) -> io::Result<Vec<Id>> {
            Ok(self.procs.clone())
        }

        fn forks(&mut self) -> Vec<Fork> {
            std::mem::take(&mut self.forks)
        }

        fn give(&mut self, at: Id, new: bool) -> Result<bool, NoStart> {
            if self.rows.contains(&at) {
                return Ok(false);
            }
            if self.endless {
                self.fork(at, id(at.tgid + 1));
            }
            let children: Vec<_> = self.next.extract_if(.., |(p, _)| *p == at.tgid).collect();
            for (_, child) in children {
                self.fork(at, id(child));
            }
            if let Some(looks) = self.unknown.get_mut(&at) {
                *looks += 1;
                return Err(NoStart::Exe);
            }
            if !new {
                return Err(NoStart::Lost);
            }
            Ok(self.rows.insert(at))
        }
    }

    /// Each was forked by the one before it, which had no row yet.
    #[test]
    fn a_process_forked_before_its_parent_had_a_row_gets_one() {
        let mut tree = Tree {
            procs: vec![id(1), id(9)],
            next: vec![(1, 2), (2, 3), (3, 4), (9, 10)],
            ..Tree::default()
        };
        let void = give_starts(&mut tree, BTreeSet::from([id(1)]));
        assert_eq!(tree.rows, [1, 2, 3, 4].map(id).into());
        // The kernel knew 9 before this start, and so its child.
        assert_eq!(void, BTreeMap::from([(NoStart::Lost, 2)]));
    }

    #[test]
    fn one_whose_program_is_unknown_is_looked_up_and_counted_once() {
        let mut tree = Tree {
            procs: vec![id(1), id(5)],
            next: vec![(1, 2)],
            unknown: BTreeMap::from([(id(5), 0)]),
            ..Tree::default()
        };
        let void = give_starts(&mut tree, BTreeSet::from([id(1), id(5)]));
        assert_eq!(void, BTreeMap::from([(NoStart::Exe, 1)]));
        assert_eq!(tree.unknown[&id(5)], 1);
    }

    #[test]
    fn a_tree_that_forks_all_the_time_is_not_waited_for() {
        let mut tree = Tree {
            procs: vec![id(1)],
            endless: true,
            ..Tree::default()
        };
        give_starts(&mut tree, BTreeSet::from([id(1)]));
        assert_eq!(tree.rows.len(), PASSES);
    }

    /// A unit with a `/tmp` of its own, or a container: the daemon's table
    /// does not have its mounts, its own does.
    #[test]
    fn a_program_on_a_mount_the_daemon_does_not_have_is_identified() {
        let (_c, id, _) = running();
        let mut left = ALL_TABLES;
        let key = |left: &mut _| exe_key(&proc(), id.tgid, &Mounts::default(), left).ok();
        assert_eq!(key(&mut left), Some(runs(id)));
        assert!(left.bytes < ALL_TABLES.bytes, "it costs nothing");
        left.bytes = 0;
        assert_eq!(key(&mut left), None);
    }

    /// One long table does not use up what there is for all of them.
    #[test]
    fn a_table_gets_its_share_and_no_more() {
        let mut left = ALL_TABLES;
        assert!(mount_dev(io::repeat(b'a'), 36, &mut left).is_err());
        assert!(left.bytes >= ALL_TABLES.bytes - ONE_TABLE.bytes);
        assert!(left.time >= ALL_TABLES.time - ONE_TABLE.time);
        let mut tables = 1;
        while left.bytes > 0 && !left.time.is_zero() {
            assert!(mount_dev(io::repeat(b'a'), 36, &mut left).is_err());
            tables += 1;
        }
        assert!(tables >= 10, "{tables}");
        assert!(mount_dev(&b"36 35 0:31 / / rw\n"[..], 36, &mut left).is_err());
    }

    /// The operator is told of a process that no exception counts for, not of
    /// one that has its row already.
    #[test]
    fn a_program_that_cannot_be_identified_is_reported() {
        let (_c, id, mut maps) = running();
        let unknown = || Err(io::Error::from_raw_os_error(libc::ENOENT));
        let done = store_start(&mut maps, &proc(), id, true, unknown);
        assert_eq!(done, Err(NoStart::Exe));
        maps.starts.insert(id.tgid, start_row(AGENT_EXE));
        assert_eq!(store_start(&mut maps, &proc(), id, true, unknown), Ok(()));
    }

    /// The kernel had its lineage and no row: what became of the process
    /// since it was started is not known, so its program of now says nothing.
    #[test]
    fn a_process_the_kernel_has_lost_the_start_of_gets_none() {
        for mirrored in [true, false] {
            let (_c, id, mut maps) = running();
            if !mirrored {
                maps.mirror.clear();
            }
            let read = std::cell::Cell::new(false);
            let done = store_start(&mut maps, &proc(), id, false, || {
                read.set(true);
                Ok(AGENT_EXE)
            });
            assert_eq!((done, maps.start(id.tgid)), (Err(NoStart::Lost), None));
            assert!(!read.get(), "its program was looked up for nothing");
            assert_eq!(maps.mirror, maps.lineage, "its threads go by the mirror");
        }
    }

    /// Whatever its own files are like, a process that has a row costs a
    /// start nothing.
    #[test]
    fn the_program_of_a_process_with_a_start_is_not_looked_up() {
        let (_c, id, mut maps) = running();
        maps.starts.insert(id.tgid, start_row(AGENT_EXE));
        let done = store_start(&mut maps, &proc(), id, true, || panic!("looked up"));
        assert_eq!(done, Ok(()));
    }

    #[test]
    fn a_process_whose_lineage_cannot_be_read_is_reported() {
        let (_c, id, mut maps) = running();
        maps.unread = true;
        assert_eq!(start(&mut maps, id), (Err(NoStart::Unread), None));
        end(id.tgid);
        assert_eq!(start(&mut maps, id), (Ok(()), None), "it has ended");
    }

    /// A row goes when its process has. One whose process has lineage stays,
    /// mirrored or not, for it can be a mark; so does one nobody can tell
    /// about.
    #[test]
    fn the_start_of_a_process_that_is_gone_is_stale() {
        let stale = stale_starts([1, 2, 3, 4], |tgid| match tgid {
            1 => Ok(Some(tagged(tags::AGENT))),
            2 => Ok(None),
            3 => Err(io::Error::from_raw_os_error(libc::ESRCH)),
            _ => Err(io::Error::from_raw_os_error(libc::EMFILE)),
        });
        assert_eq!(stale, [2, 3]);
    }
}
