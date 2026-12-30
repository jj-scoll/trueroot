//! The seeding algorithm, apart from the kernel it runs against.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::time::Duration;

use trueroot_common::{SessionRef, TaskLineage, tags};

use super::{ProcInfo, SeedGaps, SeedProc, SeedRecord, SeedStats, compute, inherited, is_empty};
use crate::catalogue::ResolvedCatalogue;

/// One process: a pid and when it started, so that a reused pid is another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Id {
    pub tgid: u32,
    pub start_ticks: u64,
}

/// What one walk of `/proc` found.
#[derive(Debug, Default)]
pub(super) struct Listing {
    /// Every live process with its parent's pid.
    pub procs: Vec<(Id, u32)>,
    /// Pids that are alive and could not be read.
    pub unreadable: Vec<u32>,
}

/// One recorded fork.
#[derive(Debug, Clone, Copy)]
pub(super) struct Fork {
    pub child: Id,
    pub parent: Id,
    /// Whose child the parent was at the time.
    pub grandparent: Option<Id>,
}

pub(super) enum Read {
    Gone,
    /// A kernel thread: it runs no file.
    Kernel,
    Proc(ProcInfo),
}

pub(super) enum Put {
    Written,
    /// The kernel already holds this value; nothing was written.
    Exists(TaskLineage),
    Gone,
    Failed,
}

/// The running system, as seeding sees it.
pub(super) trait World {
    fn list(&mut self) -> io::Result<Listing>;
    fn read(&mut self, id: Id) -> Read;
    /// The forks recorded since the last call.
    fn forks(&mut self) -> Vec<Fork>;
    /// Writes a value for a process that has none.
    fn insert(&mut self, id: Id, l: &TaskLineage) -> Put;
    /// Writes `to` over the value `from` of a process; [`Put::Exists`] when
    /// it holds another by now.
    fn replace(&mut self, id: Id, from: &TaskLineage, to: &TaskLineage) -> Put;
    fn elapsed(&self) -> Duration;
    /// Called for each process that seeding comes to.
    fn progress(&mut self);
    /// Whether the kernel holds a value for it; also when that is not known.
    fn holds(&self, id: Id) -> bool;
    /// Waits for the kernel's programs that run now: one that began before a
    /// write of seeding can still write what it read before that. Then sets
    /// the rows of `ids` to what their storage holds.
    fn level(&mut self, ids: &BTreeSet<Id>);
}

/// When seeding stops although there may be more to do.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limit {
    pub rounds: u32,
    /// Counted from the end of the first pass over every process.
    pub time: Duration,
}

enum Image {
    Unread,
    /// It exited before it was read.
    Gone,
    Kernel,
    Read(ProcInfo),
}

struct Node {
    parent: Option<Id>,
    /// The kernel recorded the fork: the programs were attached and had the
    /// catalogue by then, so they saw every exec of this process.
    recorded: bool,
    image: Image,
    /// The kernel held nothing for it when it was first read. What it holds
    /// later is from seeding, or from an exec that did not know what it was.
    bare: bool,
    /// Read since its lineage was last worked out.
    fresh: bool,
    /// Its lineage, once it has one.
    rec: Option<SeedRecord>,
    /// The part of `rec` the kernel did not know when it handled the
    /// process's forks, which its recorded children therefore lack.
    gives: Option<SeedRecord>,
    /// The batch of forks that its own was in.
    batch: u32,
    /// The kernel held all of `rec` for it by the time this many batches had
    /// been read, 0 when it did from the fork on. `None` when that was not
    /// seen: what it forked may lack `gives`.
    held: Option<u32>,
    /// The record was read again after it named this process as a parent: a
    /// fork of its own that is not on record by then was before the start.
    /// Of a process that no record names, that is not known.
    asked: bool,
    failed: bool,
    /// The kernel knows it since this start: seeding gave it its lineage, or
    /// it was forked meanwhile by one it gave it to.
    first: bool,
}

/// How often the record is read again at once because it names a parent whose
/// own fork it did not have. Only something that forks all the time needs more.
const WALKS: u32 = 10;

impl Node {
    fn new(parent: Option<Id>, recorded: bool, image: Image) -> Self {
        Node {
            parent,
            recorded,
            image,
            bare: false,
            fresh: false,
            rec: None,
            gives: None,
            batch: 0,
            held: None,
            asked: false,
            failed: false,
            first: false,
        }
    }

    fn look(&mut self, read: Read) {
        self.image = match read {
            Read::Gone => Image::Gone,
            Read::Kernel => Image::Kernel,
            Read::Proc(mut p) => {
                // Without a ppid its stat could not be read.
                if let Some(parent) = self.parent.filter(|_| self.recorded || p.ppid == 0) {
                    p.ppid = parent.tgid;
                }
                self.fresh = true;
                Image::Read(p)
            }
        };
    }
}

struct Tree<'a, W> {
    world: &'a mut W,
    resolved: &'a ResolvedCatalogue,
    npt: u64,
    /// The dead included: a child may still need what they pass on.
    nodes: BTreeMap<Id, Node>,
    first_pass: bool,
    /// When to stop, known after the first pass.
    until: Option<Duration>,
    /// Written since [`World::level`].
    written: BTreeSet<Id>,
    /// Batches of forks read so far.
    batches: u32,
    /// [`WALKS`] were not enough: somebody's parent may be a wrong guess.
    behind: bool,
    seeded: u64,
    fixups: u64,
}

/// Seeds every process of `world` (see the module docs of [`super`]). Also
/// returns those the kernel had nothing for before this start.
///
/// A child the kernel gave nothing is on record before the kernel looks its
/// parent up ([`World::forks`]). So once a process holds its lineage, every
/// child it forked without it is in the next batch of forks: the rounds
/// follow a growing tree to its tips, and end when one finds nothing left to
/// tag. A child that got everything from the kernel is no reason for another.
///
/// An exec or an orphan mark that was under way during a write puts the older
/// value back. So the last round is one after [`World::level`]: whatever still
/// runs then began after the writes, and read them.
pub(super) fn seed(
    world: &mut impl World,
    resolved: &ResolvedCatalogue,
    npt: u64,
    limit: Limit,
) -> io::Result<(SeedStats, BTreeSet<Id>)> {
    let mut t = Tree {
        world,
        resolved,
        npt,
        nodes: BTreeMap::new(),
        first_pass: true,
        until: None,
        written: BTreeSet::new(),
        batches: 0,
        behind: false,
        seeded: 0,
        fixups: 0,
    };
    let mut rounds = 0;
    let (last, incomplete) = loop {
        // The walk also finds a process whose fork is not on record.
        let mut listing = t.world.list()?;
        t.add_listed(&listing);
        t.forks();
        // All that are known, not only the listed: one that came and went
        // between two walks still owes its children what it inherited.
        let all: Vec<Id> = t.nodes.keys().copied().collect();
        let mut changed = t.settle(&all, false);
        t.first_pass = false;
        t.until.get_or_insert(t.world.elapsed() + limit.time);
        loop {
            let forks = t.forks();
            let children: Vec<Id> = forks.iter().map(|f| f.child).collect();
            if !t.settle(&children, true) {
                break;
            }
            changed = true;
            rounds += 1;
            if rounds >= limit.rounds || t.late() {
                break;
            }
        }
        if !changed {
            (listing, changed) = t.last()?;
            if !changed && !t.level() {
                break (listing, false);
            }
        }
        rounds += 1;
        if rounds >= limit.rounds || t.late() {
            t.level();
            break (listing, true);
        }
    };
    let first = t.nodes.iter().filter(|(_, n)| n.first);
    let first = first.map(|(id, _)| *id).collect();
    Ok((t.finish(&last, incomplete), first))
}

impl<W: World> Tree<'_, W> {
    /// One more look, for the count of what was missed: a process that was
    /// cut off may have forked and exited since the last walk. The record is
    /// read after the walk, for a child the walk was too early for. What was
    /// not read yet, or had no `exe` (a process that is ending), is read and
    /// settled. Returns what is alive, and whether there may be more to do.
    fn last(&mut self) -> io::Result<(Listing, bool)> {
        let mut listing = self.world.list()?;
        self.add_listed(&listing);
        let forks = self.forks();
        let unread = |(id, n): (&Id, &Node)| match &n.image {
            Image::Unread => Some(*id),
            Image::Read(p) if p.unread => Some(*id),
            _ => None,
        };
        let ids: Vec<Id> = self.nodes.iter().filter_map(unread).collect();
        for &id in &ids {
            if self.late() {
                return Ok((listing, true));
            }
            self.world.progress();
            if let Some(mut n) = self.nodes.remove(&id) {
                self.look(id, &mut n);
                self.nodes.insert(id, n);
            }
        }
        let changed = self.settle(&ids, false);
        let listed: HashSet<Id> = listing.procs.iter().map(|(id, _)| *id).collect();
        let missed = forks.iter().filter(|f| !listed.contains(&f.child));
        let missed = missed.map(|f| (f.child, f.parent.tgid));
        listing.procs.extend(missed);
        Ok((listing, changed))
    }

    /// The forks recorded since the last call. A walk of the record can find
    /// a child and miss its parent, when both were forked during the walk. The
    /// parent was on record first, so the next walk finds it.
    fn forks(&mut self) -> Vec<Fork> {
        let mut all = Vec::new();
        for _ in 0..WALKS {
            self.batches += 1;
            let forks = self.world.forks();
            self.add_forks(&forks);
            let ups = forks.iter().flat_map(|f| [Some(f.parent), f.grandparent]);
            let mut again = false;
            for up in ups.flatten() {
                self.nodes.entry(up).and_modify(|n| {
                    again |= !n.recorded && !n.asked;
                    n.asked = true;
                });
            }
            all.extend(forks);
            if !again {
                return all;
            }
        }
        self.behind = true;
        all
    }

    /// Whether anything was written since the last call.
    fn level(&mut self) -> bool {
        let written = std::mem::take(&mut self.written);
        if !written.is_empty() {
            self.world.level(&written);
        }
        !written.is_empty()
    }

    fn late(&self) -> bool {
        self.until.is_some_and(|t| self.world.elapsed() >= t)
    }

    fn add_listed(&mut self, listing: &Listing) {
        let new: Vec<(Id, u32)> = listing
            .procs
            .iter()
            .filter(|(id, _)| !self.nodes.contains_key(id))
            .copied()
            .collect();
        for (id, _) in &new {
            self.nodes
                .insert(*id, Node::new(None, false, Image::Unread));
        }
        for (id, ppid) in new.into_iter().filter(|(_, ppid)| *ppid != 0) {
            // Of the processes that had the parent's pid, the last one
            // that is not younger than the child.
            let at = |start_ticks| Id {
                tgid: ppid,
                start_ticks,
            };
            let known = self.nodes.range(at(0)..=at(id.start_ticks)).next_back();
            let parent = known.map_or(at(0), |(p, _)| *p);
            self.nodes
                .entry(parent)
                .or_insert_with(|| Node::new(None, false, Image::Gone));
            if parent != id {
                self.nodes.entry(id).and_modify(|n| n.parent = Some(parent));
            }
        }
    }

    fn add_forks(&mut self, forks: &[Fork]) {
        let batch = self.batches;
        let mut add = |id: Id, parent: Option<Id>, recorded: bool| {
            let n = self
                .nodes
                .entry(id)
                .or_insert_with(|| Node::new(None, false, Image::Unread));
            if recorded && !n.recorded {
                (n.recorded, n.batch) = (true, batch);
            }
            // The record of a process's own fork is the better source.
            if recorded || n.parent.is_none() {
                n.parent = parent;
            }
        };
        for f in forks {
            if let Some(up) = f.grandparent {
                add(up, None, false);
            }
            add(f.parent, f.grandparent, false);
            add(f.child, Some(f.parent), true);
        }
    }

    /// Gives each of `ids` its lineage, ancestors first; true when there may
    /// be more to do: something was written, or a process was gone before it
    /// was seen to hold its tags, and its children may lack them. `quick`
    /// passes on inherited tags only, without a look at what a process runs:
    /// a tree that forks fast is caught up with first and completed in the
    /// next full round. When time is up it stops, and there is more to do.
    fn settle(&mut self, ids: &[Id], quick: bool) -> bool {
        let mut done = HashSet::new();
        let mut changed = false;
        for &id in ids {
            if self.late() {
                return true;
            }
            let mut path = Vec::new();
            let mut at = Some(id);
            while let Some(up) = at.filter(|up| done.insert(*up)) {
                path.push(up);
                at = self.nodes.get(&up).and_then(|n| n.parent).filter(|p| {
                    let p = &self.nodes[p];
                    !quick || (p.recorded && p.gives.is_none())
                });
            }
            for id in path.into_iter().rev() {
                changed |= self.settle_one(id, quick);
            }
        }
        changed
    }

    fn settle_one(&mut self, id: Id, quick: bool) -> bool {
        self.world.progress();
        let Some(mut n) = self.nodes.remove(&id) else {
            return false;
        };
        let changed = self.give(id, &mut n, quick);
        self.nodes.insert(id, n);
        changed
    }

    fn look(&mut self, id: Id, n: &mut Node) {
        if matches!(n.image, Image::Unread) {
            n.bare = !self.world.holds(id);
        }
        n.look(self.world.read(id));
    }

    fn give(&mut self, id: Id, n: &mut Node, quick: bool) -> bool {
        let parent = n.parent.and_then(|p| self.nodes.get(&p));
        n.first |= n.recorded && parent.is_some_and(|p| p.first);
        let inherited = parent
            .and_then(|p| p.gives.as_ref())
            .map(|g| inherit(id, g));
        // A batch has every fork that was on record when the read began. This
        // one was not in the first batch after its parent held its tags. So
        // it was recorded later, and the kernel looked the parent up later
        // still.
        let born_with_it = n.recorded
            && parent
                .and_then(|p| p.held)
                .is_some_and(|held| held + 2 <= n.batch);
        // A child on record that the kernel gave nothing was forked before
        // its parent held what the kernel knows of it now. Any other child
        // is taken for one from before forks were recorded. That is wrong for
        // one that was listed in the instant before its fork was on record:
        // it can get a tag its parent has only from a later exec.
        let from = parent.and_then(|p| if n.recorded { &p.gives } else { &p.rec }.clone());
        let new_parent = parent.is_some_and(|p| p.first);
        if !quick && matches!(n.image, Image::Unread) {
            self.look(id, n);
        }
        let want = match &n.image {
            Image::Kernel => return false,
            Image::Read(p) => compute(p, from.as_ref(), self.resolved, self.npt),
            Image::Unread | Image::Gone => match &from {
                Some(f) => inherit(id, f),
                None => return false,
            },
        };
        if is_empty(&want.lineage) {
            return false;
        }
        let fresh = std::mem::take(&mut n.fresh);
        let (mut wrote, mut again) = (false, false);
        let mut rec = want.clone();
        let mut base = n.gives.take();
        let had = base.as_ref().map(|g| g.lineage);
        let put = match n.image {
            Image::Gone => Put::Gone,
            _ => self.world.insert(id, &want.lineage),
        };
        n.failed = matches!(put, Put::Failed);
        let (mut holds, mut lacks) = (false, false);
        match put {
            Put::Written => {
                wrote = true;
                // One that the kernel knew the parent of was forked while no
                // program ran. It has the code its parent had by then.
                n.first = new_parent || !n.parent.is_some_and(|p| self.world.holds(p));
                base = Some(want.clone());
            }
            Put::Exists(k) => {
                rec.lineage = k;
                // It has exec'd since it was read, or was read a second time:
                // the kernel does not know of the program that was found. If
                // it holds that program's tags it does know, and has handed
                // them to every child since: one that lacks them is older.
                // A missing WEB_SPAWN says so only of a program without tags of
                // its own: with some, it can be the one the kernel knows.
                let above = inherited.as_ref().map_or(0, |i| i.lineage.tags);
                let own = want.lineage.tags & !(above | tags::WEB_SPAWN) | want.lineage.child_tags;
                let spawn = if own == 0 { 0 } else { tags::WEB_SPAWN };
                let known = k.tags | above | spawn;
                let unknown =
                    want.lineage.tags & !known != 0 || want.lineage.child_tags & !k.child_tags != 0;
                if n.bare && fresh && !n.recorded && unknown {
                    base = with(Some(want.clone()), base.as_ref());
                }
                let owed = with(base.clone(), inherited.as_ref());
                let l = owed.map(|o| merged(&k, &o.lineage, inherited.as_ref(), &want.lineage));
                let l = l.filter(|l| *l != k);
                holds = l.is_none();
                if let Some(l) = l {
                    lacks = true;
                    match self.world.replace(id, &k, &l) {
                        Put::Written => {
                            (wrote, lacks) = (true, false);
                            rec.lineage = l;
                        }
                        Put::Failed => n.failed = true,
                        // Again in the next round, on the new value.
                        Put::Exists(_) => again = true,
                        Put::Gone => {}
                    }
                }
            }
            // Of a process on record the kernel knows every exec, and its
            // children have what came of them.
            Put::Gone | Put::Failed => {
                if !n.recorded && n.rec.is_none() && matches!(n.image, Image::Read(_)) {
                    base = Some(want.clone());
                }
            }
        }
        if wrote {
            self.written.insert(id);
            *if self.first_pass {
                &mut self.seeded
            } else {
                &mut self.fixups
            } += 1;
        }
        n.gives = with(base, inherited.as_ref());
        n.rec = Some(rec);
        let more = n.gives.as_ref().map(|g| g.lineage) != had;
        n.held = match n.held {
            _ if wrote => Some(self.batches),
            // It lost what it held, and so may what it forked since.
            _ if lacks => None,
            _ if born_with_it => Some(0),
            held if holds || !more => held.or(holds.then_some(self.batches)),
            _ => None,
        };
        wrote || again || (more && n.held.is_none())
    }

    fn finish(self, last: &Listing, incomplete: bool) -> SeedStats {
        let cut = cut_off(&self.nodes);
        let live = || last.procs.iter().filter_map(|(id, _)| self.nodes.get(id));
        let unread = || {
            live().filter_map(|n| match &n.image {
                Image::Read(p) if p.unread => Some(p),
                _ => None,
            })
        };
        let gaps = SeedGaps {
            unreadable: last.unreadable.len() as u64 + unread().count() as u64,
            assumed: unread()
                .filter(|p| p.args_withheld && p.exe.is_some())
                .count() as u64,
            unresolved: last
                .procs
                .iter()
                .filter(|(id, _)| cut.contains(id))
                .filter(|(id, _)| !matches!(self.nodes[id].image, Image::Gone))
                .count() as u64,
            unwritten: live().filter(|n| n.failed).count() as u64,
            incomplete: incomplete || self.behind,
            ..SeedGaps::default()
        };
        let mut stats = SeedStats {
            seeded: self.seeded,
            fixups: self.fixups,
            gaps,
            ..SeedStats::default()
        };
        for n in self.nodes.into_values() {
            if let Image::Read(p) = &n.image {
                stats.procs.push(SeedProc {
                    tgid: p.tgid,
                    ppid: p.ppid,
                    start_ticks: p.start_ticks,
                    executable: String::from_utf8_lossy(&p.exe_path).into_owned(),
                    read_ns: p.read_ns,
                    image_ns: p.image_ns,
                });
            }
            // One that nothing was read of ended before the pipeline starts,
            // and may have left no exit event.
            if !matches!(n.image, Image::Gone) {
                stats.records.extend(n.rec);
            }
        }
        stats
    }
}

/// Those with an ancestor from before the start that exited before it was
/// read, so that nothing says what they should have inherited. Every process
/// is looked at once: anybody can start a deep chain.
fn cut_off(nodes: &BTreeMap<Id, Node>) -> HashSet<Id> {
    let (mut seen, mut cut) = (HashSet::new(), HashSet::new());
    for &id in nodes.keys() {
        let mut path = Vec::new();
        let mut at = Some(id);
        let is_cut = loop {
            let Some((up, n)) = at.and_then(|up| Some((up, nodes.get(&up)?))) else {
                break false;
            };
            if !seen.insert(up) {
                break cut.contains(&up);
            }
            path.push(up);
            if matches!(n.image, Image::Gone) && !n.recorded {
                break true;
            }
            at = n.parent;
        };
        if is_cut {
            cut.extend(path);
        }
    }
    cut
}

/// What `id` holds by being forked from `parent`, before any exec.
fn inherit(id: Id, parent: &SeedRecord) -> SeedRecord {
    let (lineage, origins) = inherited(parent);
    SeedRecord {
        tgid: id.tgid,
        start_ticks: id.start_ticks,
        lineage: TaskLineage {
            parent_tgid_at_fork: parent.tgid,
            ..lineage
        },
        catalogue_id: 0,
        origins,
    }
}

/// `r` and what `inherited` has more.
fn with(r: Option<SeedRecord>, inherited: Option<&SeedRecord>) -> Option<SeedRecord> {
    let (Some(mut r), Some(i)) = (r.clone(), inherited) else {
        return r.or_else(|| inherited.cloned());
    };
    for o in &i.origins {
        if r.origin(o.tag).is_none() {
            r.origins.push(*o);
        }
    }
    r.lineage.tags |= i.lineage.tags;
    each_session(&mut r.lineage, |s, of| {
        if of(&i.lineage).root_tgid != 0 {
            *s = of(&i.lineage);
        }
    });
    Some(r)
}

/// The kernel's value `k` with the tags in `owed` it lacks, and the sessions
/// of `inherited`: a session belongs to the outermost process that has the
/// tag. `child_tags` stay: only an exec sets them, and the kernel saw it.
fn merged(
    k: &TaskLineage,
    owed: &TaskLineage,
    inherited: Option<&SeedRecord>,
    want: &TaskLineage,
) -> TaskLineage {
    let mut l = *k;
    l.tags |= owed.tags;
    if l.tags & tags::WEB_RUNTIME != 0 {
        l.tags |= want.tags & tags::WEB_SPAWN;
    }
    each_session(&mut l, |s, of| {
        let outer = inherited.map(|i| of(&i.lineage));
        if let Some(outer) = outer.filter(|o| o.root_tgid != 0) {
            *s = outer;
        } else if s.root_tgid == 0 {
            *s = of(owed);
        }
    });
    l
}

type Session = fn(&TaskLineage) -> SessionRef;

fn each_session(l: &mut TaskLineage, mut f: impl FnMut(&mut SessionRef, Session)) {
    f(&mut l.agent_session, |l| l.agent_session);
    f(&mut l.pkg_session, |l| l.pkg_session);
    f(&mut l.web_session, |l| l.web_session);
}

#[cfg(test)]
mod tests;
