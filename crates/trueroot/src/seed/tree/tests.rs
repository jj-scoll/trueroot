//! Seeding against a simulated kernel in which something happens between
//! any two steps: forks, exits, execs and reused pids.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use trueroot_common::{SessionRef, TaskLineage, tags};

use super::super::tests::{AGENT_EXE, NS, PM_EXE, WEB_EXE, catalogue};
use super::super::{EMPTY, SeedStats};
use super::*;

const LIMIT: Limit = Limit {
    rounds: 200,
    time: Duration::from_millis(20),
};
/// The basename the test catalogue gives `PKG_INSTALL`.
const BUILD: &str = "build-script-build";

#[derive(Clone)]
struct Proc {
    ppid: u32,
    start: u64,
    exe: &'static str,
    lineage: Option<TaskLineage>,
    /// Tags it has to end up with, by fork and exec alone.
    owed: u32,
    /// An ancestor from before the start was gone before seeding could see
    /// who it was: nothing can tell what this process should hold.
    excused: bool,
    /// Excused because an ancestor from before the start was gone before a
    /// child of it was even listed. It looks like any orphan, so it is not
    /// counted either.
    orphaned: bool,
    listed: bool,
    read: bool,
    /// Something is mounted over its directory.
    covered: bool,
    /// It has no `exe`, as a process that is ending.
    blank: bool,
    /// Its arguments do not come.
    withheld: bool,
    /// The kernel's row for its pid.
    row: Option<TaskLineage>,
    /// What an exec program that is held up has still to write.
    held: Option<Held>,
}

#[derive(Clone, Copy)]
struct Held {
    value: TaskLineage,
    /// The storage too, not the row only.
    storage: bool,
}

/// What happens before a step; the argument is how many steps there were.
type Script = Box<dyn FnMut(&mut Sim, u64)>;

struct Sim {
    procs: BTreeMap<u32, Proc>,
    forks: Vec<Fork>,
    /// Who forked whom, the dead included.
    parents: HashMap<Id, Id>,
    /// The newest process from before the start.
    old: u64,
    /// Forks are recorded and inherited (the programs are attached).
    attached: bool,
    steps: u64,
    clock: u64,
    next_pid: u32,
    max_pid: u32,
    script: Option<Script>,
    /// Processes read since [`World::progress`], and the most there were.
    silent_reads: (u32, u32),
    /// What [`seed`] says the kernel knows since this start.
    first: BTreeSet<Id>,
}

fn own_tags(exe: &str) -> u32 {
    match exe {
        "agent" => tags::AGENT,
        BUILD => tags::PKG_INSTALL,
        "web" => tags::WEB_RUNTIME,
        _ => 0,
    }
}

impl Sim {
    fn new() -> Self {
        let init = Proc {
            ppid: 0,
            start: 0,
            exe: "init",
            lineage: None,
            owed: 0,
            excused: false,
            orphaned: false,
            listed: false,
            read: false,
            covered: false,
            blank: false,
            withheld: false,
            row: None,
            held: None,
        };
        Sim {
            procs: BTreeMap::from([(1, init)]),
            forks: Vec::new(),
            parents: HashMap::new(),
            old: 0,
            attached: false,
            steps: 0,
            clock: 1,
            next_pid: 2,
            max_pid: u32::MAX,
            script: None,
            silent_reads: (0, 0),
            first: BTreeSet::new(),
        }
    }

    fn id(&self, pid: u32) -> Id {
        Id {
            tgid: pid,
            start_ticks: self.procs[&pid].start,
        }
    }

    /// As the kernel: the fork is recorded, then the parent looked up.
    fn fork(&mut self, parent: u32) -> u32 {
        while self.procs.contains_key(&self.next_pid) {
            self.next_pid = if self.next_pid >= self.max_pid {
                2
            } else {
                self.next_pid + 1
            };
        }
        let pid = self.next_pid;
        self.next_pid = if pid >= self.max_pid { 2 } else { pid + 1 };
        self.clock += 1;
        let p = self.procs[&parent].clone();
        let lineage = p.lineage.filter(|_| self.attached).map(|l| TaskLineage {
            tags: l.tags | l.child_tags,
            parent_tgid_at_fork: parent,
            ..l
        });
        let child = Proc {
            ppid: parent,
            start: self.clock,
            lineage,
            listed: false,
            read: false,
            covered: false,
            blank: false,
            withheld: false,
            row: lineage,
            held: None,
            ..p
        };
        self.procs.insert(pid, child);
        self.parents.insert(self.id(pid), self.id(parent));
        if self.attached {
            self.forks.push(Fork {
                child: self.id(pid),
                parent: self.id(parent),
                grandparent: self.procs.contains_key(&p.ppid).then(|| self.id(p.ppid)),
            });
        }
        pid
    }

    fn exec(&mut self, pid: u32, exe: &'static str) {
        self.exec_held(pid, exe, 0);
    }

    /// The last `held` of the exec program's two writes, storage and row, are
    /// still to come when this returns ([`Self::land`]).
    fn exec_held(&mut self, pid: u32, exe: &'static str, held: u32) {
        let attached = self.attached;
        let start = self.procs[&pid].start;
        let p = self.procs.get_mut(&pid).unwrap();
        p.exe = exe;
        let own = own_tags(exe);
        p.owed |= own | tags::web_spawn(p.owed, own);
        let mut l = p.lineage.unwrap_or(EMPTY);
        l.tags |= own | tags::web_spawn(l.tags, own);
        if attached && l.tags != 0 {
            let me = SessionRef {
                root_tgid: pid,
                _pad: 0,
                root_start_ns: start * NS,
            };
            if l.tags & tags::AGENT != 0 && l.agent_session.root_tgid == 0 {
                l.agent_session = me;
            }
            if l.tags & tags::PKG_INSTALL != 0 && l.pkg_session.root_tgid == 0 {
                l.pkg_session = me;
            }
            if l.tags & tags::WEB_RUNTIME != 0 && l.web_session.root_tgid == 0 {
                l.web_session = me;
            }
            if held < 2 {
                p.lineage = Some(l);
            }
            if held == 0 {
                p.row = Some(l);
            } else {
                p.held = Some(Held {
                    value: l,
                    storage: held == 2,
                });
            }
        }
    }

    /// Programs that were held up go on.
    fn land(&mut self) {
        for p in self.procs.values_mut() {
            if let Some(held) = p.held.take() {
                if held.storage {
                    p.lineage = Some(held.value);
                }
                p.row = Some(held.value);
            }
        }
    }

    fn exit(&mut self, pid: u32) {
        let id = self.id(pid);
        let gone = self.procs.remove(&pid).unwrap();
        let old = self.old;
        // Forks from before the start are on no record: a child has to be
        // listed while its parent lives.
        let cut: Vec<Id> = self
            .procs
            .iter()
            .filter(|(_, c)| c.ppid == pid && c.start <= old && !c.listed)
            .map(|(&tgid, c)| Id {
                tgid,
                start_ticks: c.start,
            })
            .collect();
        for c in self.procs.values_mut().filter(|c| c.ppid == pid) {
            c.ppid = 1;
        }
        let unread = gone.start <= old && !gone.read;
        for (&tgid, p) in &mut self.procs {
            let mut at = Id {
                tgid,
                start_ticks: p.start,
            };
            loop {
                p.orphaned |= cut.contains(&at);
                p.excused |= p.orphaned || (unread && at == id);
                match self.parents.get(&at) {
                    Some(&up) => at = up,
                    None => break,
                }
            }
        }
    }

    fn step(&mut self) {
        self.steps += 1;
        if let Some(mut s) = self.script.take() {
            s(self, self.steps);
            self.script = Some(s);
        }
    }

    fn is(&self, id: Id) -> bool {
        self.procs
            .get(&id.tgid)
            .is_some_and(|p| p.start == id.start_ticks)
    }

    fn tags(&self, pid: u32) -> u32 {
        self.procs[&pid].lineage.map_or(0, |l| l.tags)
    }

    fn run(&mut self) -> SeedStats {
        self.attached = true;
        self.old = self.clock;
        let (stats, first) = seed(self, &catalogue(), NS, LIMIT).unwrap();
        self.first = first;
        self.script = None;
        stats
    }

    /// Live processes whose tags are not what fork and exec made them:
    /// `(pid, owed, held)`. An excused one may lack tags, never have more.
    fn wrong(&self) -> Vec<(u32, u32, u32)> {
        self.procs
            .iter()
            .map(|(&pid, p)| (pid, p.owed, self.tags(pid), p.excused))
            .filter(|(_, owed, got, excused)| got & !owed != 0 || (owed != got && !excused))
            .map(|(pid, owed, got, _)| (pid, owed, got))
            .collect()
    }

    /// Live processes that lack tags for a reason seeding can see, when
    /// `stats` do not say that anything is missing.
    fn silent(&self, stats: &SeedStats) -> Vec<(u32, u32, u32)> {
        if stats.gaps.reason().is_some() {
            return Vec::new();
        }
        self.procs
            .iter()
            .filter(|(_, p)| !p.orphaned)
            .map(|(&pid, p)| (pid, p.owed, self.tags(pid)))
            .filter(|(_, owed, got)| owed & !got != 0)
            .collect()
    }
}

impl World for Sim {
    fn list(&mut self) -> io::Result<Listing> {
        let mut out = Listing::default();
        for pid in self.procs.keys().copied().collect::<Vec<_>>() {
            let Some(p) = self.procs.get_mut(&pid) else {
                continue;
            };
            let id = Id {
                tgid: pid,
                start_ticks: p.start,
            };
            p.listed = true;
            if p.covered {
                out.unreadable.push(pid);
            } else {
                out.procs.push((id, p.ppid));
            }
            self.step();
        }
        Ok(out)
    }

    fn read(&mut self, id: Id) -> Read {
        self.step();
        self.silent_reads.0 += 1;
        self.silent_reads.1 = self.silent_reads.1.max(self.silent_reads.0);
        if !self.is(id) {
            return Read::Gone;
        }
        let p = self.procs.get_mut(&id.tgid).unwrap();
        p.read = !p.blank;
        let (exe, path) = if p.blank {
            ("", String::new())
        } else {
            (p.exe, format!("/bin/{}", p.exe))
        };
        Read::Proc(ProcInfo {
            tgid: id.tgid,
            ppid: p.ppid,
            start_ticks: id.start_ticks,
            exe: match exe {
                "agent" => Some(AGENT_EXE),
                "pm" => Some(PM_EXE),
                "web" => Some(WEB_EXE),
                _ => None,
            },
            exe_name: exe.into(),
            exe_path: path.into_bytes(),
            argv: vec![p.exe.into(), b"install".to_vec()],
            args_withheld: p.withheld,
            unread: p.blank || p.withheld,
            cgroup: Vec::new(),
            read_ns: self.steps,
            image_ns: self.steps + 1,
        })
    }

    /// The walk of the record takes time: of the forks meanwhile it finds
    /// some, and not always the parent's before the child's. That it finds
    /// every fork that was on record when it began is assumed here, not
    /// tested: the kernel's hash map does that as long as nothing is deleted
    /// during the walk.
    fn forks(&mut self) -> Vec<Fork> {
        self.step();
        let mut found = std::mem::take(&mut self.forks);
        for _ in 0..3 {
            self.step();
        }
        let ahead = |f: &Fork| f.child.tgid % 2 == 0;
        found.extend(self.forks.extract_if(.., |f| ahead(f)));
        found
    }

    fn insert(&mut self, id: Id, l: &TaskLineage) -> Put {
        self.step();
        if !self.is(id) {
            return Put::Gone;
        }
        let p = self.procs.get_mut(&id.tgid).unwrap();
        match p.lineage {
            Some(k) => Put::Exists(k),
            None => {
                (p.lineage, p.row) = (Some(*l), Some(*l));
                Put::Written
            }
        }
    }

    fn replace(&mut self, id: Id, from: &TaskLineage, to: &TaskLineage) -> Put {
        self.step();
        if !self.is(id) {
            return Put::Gone;
        }
        let p = self.procs.get_mut(&id.tgid).unwrap();
        match p.lineage {
            Some(k) if k != *from => Put::Exists(k),
            _ => {
                (p.lineage, p.row) = (Some(*to), Some(*to));
                Put::Written
            }
        }
    }

    fn elapsed(&self) -> Duration {
        Duration::from_micros(self.steps)
    }

    fn progress(&mut self) {
        self.silent_reads.0 = 0;
    }

    /// Nothing is held up for longer than this waits.
    fn level(&mut self, ids: &BTreeSet<Id>) {
        self.step();
        self.land();
        for id in ids.iter().filter(|id| self.is(**id)).collect::<Vec<_>>() {
            let p = self.procs.get_mut(&id.tgid).unwrap();
            p.row = p.lineage;
        }
    }

    /// No step: what comes between this and the read falls on the step of
    /// the read.
    fn holds(&self, id: Id) -> bool {
        self.is(id) && self.procs[&id.tgid].lineage.is_some()
    }
}

/// init, a shell, `others` more shells, and an agent; returns the agent.
fn with_agent(sim: &mut Sim, others: u32) -> u32 {
    let sh = sim.fork(1);
    for _ in 0..others {
        sim.fork(sh);
    }
    let agent = sim.fork(sh);
    sim.exec(agent, "agent");
    agent
}

#[test]
fn control_a_still_tree_is_seeded_in_one_pass() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 3);
    let kid = sim.fork(agent);
    sim.fork(kid);
    let stats = sim.run();
    assert_eq!(sim.wrong(), []);
    assert_eq!((stats.seeded, stats.fixups), (3, 0));
    assert_eq!(stats.records.len(), 3);
}

/// Of a process that had its lineage before, and of what it forks, it is not
/// known what became of it since it was started.
#[test]
fn only_what_this_start_tagged_is_seen_for_the_first_time() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 3);
    sim.fork(agent);
    let known = with_agent(&mut sim, 0);
    let l = TaskLineage {
        tags: tags::AGENT,
        ..EMPTY
    };
    let p = sim.procs.get_mut(&known).unwrap();
    (p.lineage, p.row) = (Some(l), Some(l));
    sim.script = Some(Box::new(move |s, n| {
        if n % 8 == 0 && n < 400 {
            s.fork(agent);
            s.fork(known);
        }
    }));
    sim.run();
    assert_eq!(sim.wrong(), []);
    for (&pid, p) in &sim.procs {
        let want = pid == agent || p.ppid == agent;
        assert_eq!(
            sim.first.contains(&sim.id(pid)),
            want,
            "{pid} of {}",
            p.ppid
        );
    }
}

/// A chain that grows all through the start: each process forks the next.
#[test]
fn a_chain_that_grows_while_seeding_runs_is_tagged_to_its_tip() {
    let mut sim = Sim::new();
    let mut tip = with_agent(&mut sim, 20);
    sim.script = Some(Box::new(move |s, n| {
        if n % 8 == 0 {
            tip = s.fork(tip);
        }
    }));
    let stats = sim.run();
    assert_eq!(sim.wrong(), []);
    assert_eq!(stats.gaps.reason(), None);
}

/// As above, but every process exits as soon as it has forked: when the tip
/// is found, `/proc` names init as its parent.
#[test]
fn a_chain_whose_parents_exit_is_tagged_at_its_tip() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 20);
    let mut tip = agent;
    sim.script = Some(Box::new(move |s, n| {
        if n % 8 == 0 {
            let next = s.fork(tip);
            if tip != agent {
                s.exit(tip);
            }
            tip = next;
        }
    }));
    let stats = sim.run();
    assert_eq!(sim.wrong(), []);
    assert_eq!(stats.gaps.reason(), None);
}

/// A short chain of processes that are all gone when they are looked at. A
/// round may end the seeding only when each of them is known to have been
/// forked after its parent held the tags: one that was forked between two
/// walks of the record was not.
#[test]
fn a_chain_that_is_gone_before_it_is_read_is_followed_from_any_step() {
    for start in 1..=20 {
        let mut sim = Sim::new();
        let agent = with_agent(&mut sim, 0);
        let mut tip = agent;
        sim.script = Some(Box::new(move |s, n| {
            if n >= start && n < start + 80 && (n - start) % 4 == 0 {
                let next = s.fork(tip);
                if tip != agent {
                    s.exit(tip);
                }
                tip = next;
            }
        }));
        let stats = sim.run();
        assert_eq!(sim.wrong(), [], "from step {start}: {stats:?}");
        assert_eq!(stats.gaps.reason(), None, "from step {start}");
    }
}

/// Untagged processes from before the start that fork once each, one in
/// every walk of the record: each walk names a parent it knows nothing of.
/// Seeding does not read the record for ever, and says when it gave up.
#[test]
fn a_record_that_names_ever_more_parents_is_not_read_for_ever() {
    for (forkers, incomplete) in [(WALKS - 1, false), (WALKS, true), (WALKS + 2, true)] {
        let mut sim = Sim::new();
        let old: Vec<u32> = (0..forkers).map(|_| sim.fork(1)).collect();
        // The listing takes a step for each process, a walk takes four.
        let first = sim.procs.len() as u64 + 1;
        sim.script = Some(Box::new(move |s, n| {
            let walk = n.checked_sub(first).filter(|n| n % 4 == 0);
            if let Some(&pid) = walk.and_then(|n| old.get(n as usize / 4)) {
                s.fork(pid);
            }
        }));
        let stats = sim.run();
        assert_eq!(sim.wrong(), []);
        assert_eq!(stats.gaps.incomplete, incomplete, "{forkers}: {stats:?}");
        assert!(sim.steps < 1_000, "{}", sim.steps);
    }
}

/// An agent that runs one short command after another: what the kernel
/// tagged by itself is no reason to go on.
#[test]
fn an_agent_that_runs_short_commands_leaves_no_gap() {
    for (others, every) in [(20, 3), (20, 30), (100, 30), (100, 100)] {
        let mut sim = Sim::new();
        let agent = with_agent(&mut sim, others);
        let mut kid = None;
        sim.script = Some(Box::new(move |s, n| {
            if n % every == 0 {
                if let Some(kid) = kid.take() {
                    s.exit(kid);
                }
                kid = Some(s.fork(agent));
            }
        }));
        let stats = sim.run();
        assert_eq!(sim.wrong(), [], "{others}, {every}");
        assert_eq!(stats.gaps.reason(), None, "{others}, {every}");
    }
}

/// However late a child is found, its record says where each tag is from:
/// the agent's from the agent, the one of its own program from itself.
#[test]
fn a_late_child_has_the_origin_of_every_tag() {
    let mut last = 0;
    for at in 1..=60 {
        let mut sim = Sim::new();
        let agent = with_agent(&mut sim, 3);
        let kid = sim.next_pid;
        sim.script = Some(Box::new(move |s, n| {
            if n == at {
                s.fork(agent);
                s.exec(kid, BUILD);
            }
        }));
        let stats = sim.run();
        // One that was forked after the last look is the pipeline's.
        if !stats.procs.iter().any(|p| p.tgid == kid) {
            continue;
        }
        last = at;
        let rec = stats.records.iter().find(|r| r.tgid == kid);
        let from = |tag| rec.and_then(|r| r.origin(tag)).map(|o| o.tgid);
        assert_eq!(
            (from(tags::AGENT), from(tags::PKG_INSTALL)),
            (Some(agent), Some(kid)),
            "forked at step {at}: {rec:?}"
        );
    }
    assert!(last > 7, "never found after the first walk");
}

/// An exec writes over what seeding has just written, and the process exits
/// before that is repaired: what it forked in between lacks the tag, and is
/// followed even though each one is gone when it is looked at.
#[test]
fn what_a_process_forks_after_its_tags_were_written_over_is_followed() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 3);
    let kid = sim.fork(agent);
    sim.exec(kid, "sh");
    let mut tip = kid;
    sim.script = Some(Box::new(move |s, n| {
        if n == 21 {
            assert_eq!(s.tags(kid), tags::AGENT, "not written yet");
            s.exec(kid, BUILD);
            let l = s.procs.get_mut(&kid).unwrap().lineage.as_mut().unwrap();
            l.tags = tags::PKG_INSTALL;
            l.agent_session = EMPTY.agent_session;
        }
        // Not every 6: a quick round takes that long and would never catch up.
        if n >= 25 && (n - 25) % 7 == 0 {
            let next = s.fork(tip);
            s.exit(tip);
            tip = next;
        }
    }));
    let stats = sim.run();
    assert_eq!(sim.wrong(), []);
    assert_eq!(stats.gaps.reason(), None);
}

/// A process with threads that is ending has no `exe` for a moment. What it
/// ran may still be found at the end, and if not its children are counted.
#[test]
fn a_process_without_an_exe_is_read_again() {
    for exits in [false, true] {
        let mut sim = Sim::new();
        let agent = with_agent(&mut sim, 3);
        let kid = sim.fork(agent);
        sim.exec(kid, "sh");
        sim.procs.get_mut(&agent).unwrap().blank = true;
        sim.script = Some(Box::new(move |s, _| {
            // Once it has been read: the first pass is over the agent.
            if s.steps == 25 && exits {
                s.exit(agent);
            } else if s.steps == 25 {
                s.procs.get_mut(&agent).unwrap().blank = false;
            }
        }));
        let stats = sim.run();
        let gaps = &stats.gaps;
        if exits {
            assert_eq!((gaps.unreadable, gaps.unresolved), (0, 1), "{stats:?}");
        } else {
            assert_eq!(sim.wrong(), []);
            assert_eq!(gaps.reason(), None);
            // The times are those of the read its program is from.
            let p = stats.procs.iter().find(|p| p.tgid == agent).unwrap();
            assert_eq!(p.executable, "/bin/agent");
            assert!(p.read_ns >= 25, "{p:?}");
            assert_eq!(p.image_ns, p.read_ns + 1);
        }
    }
}

/// The heartbeat goes on with each process, in the first pass and in the last
/// look, however many there are; one read that hangs stops it.
#[test]
fn every_process_that_is_read_is_progress() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 20);
    for _ in 0..20 {
        sim.fork(agent);
    }
    for p in sim.procs.values_mut() {
        p.blank = true;
    }
    sim.run();
    assert_eq!(sim.silent_reads.1, 1);
}

/// The agent from before the start runs another catalogued program in its
/// place, at any step: once it was read as the agent, it keeps that tag.
#[test]
fn an_agent_that_execs_after_it_was_read_keeps_its_tag() {
    let mut kept = 0;
    for at in 1..=45 {
        let mut sim = Sim::new();
        let agent = with_agent(&mut sim, 3);
        let kid = sim.fork(agent);
        let read = std::rc::Rc::new(std::cell::Cell::new(false));
        let seen = read.clone();
        sim.script = Some(Box::new(move |s, n| {
            if n == at {
                seen.set(s.procs[&agent].read);
                s.exec(agent, BUILD);
            }
        }));
        let stats = sim.run();
        if read.get() {
            kept += 1;
            let both = tags::AGENT | tags::PKG_INSTALL;
            assert_eq!(sim.tags(agent), both, "at {at}: {stats:?}");
            // It may have both: its fork is on no record, so it is taken for
            // a child of what the parent runs now.
            assert_ne!(sim.tags(kid) & tags::AGENT, 0, "at {at}: {stats:?}");
        }
    }
    assert!(kept > 5, "{kept}");
}

/// It holds what it inherited when it is read again and found to run
/// something catalogued itself.
#[test]
fn a_process_without_an_exe_at_first_gets_the_tag_of_its_program_too() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 3);
    let kid = sim.fork(agent);
    sim.exec(kid, BUILD);
    sim.procs.get_mut(&kid).unwrap().blank = true;
    sim.script = Some(Box::new(move |s, n| {
        // Once it has been read and written.
        if n == 25 {
            assert_eq!(s.tags(kid), tags::AGENT);
            s.procs.get_mut(&kid).unwrap().blank = false;
        }
    }));
    let stats = sim.run();
    assert_eq!(sim.wrong(), [], "{stats:?}");
}

/// A child from before the start forks and exits before the walk gets to it:
/// `/proc` never says whose child it was, the record of its fork does.
#[test]
fn a_fork_by_a_parent_that_exits_unread_leads_to_the_agent() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 3);
    let kid = sim.fork(agent);
    sim.exec(kid, "sh");
    let next = sim.next_pid;
    sim.script = Some(Box::new(move |s, n| {
        if n == 1 {
            s.fork(kid);
            s.exit(kid);
        }
    }));
    let stats = sim.run();
    assert_eq!(sim.tags(next), tags::AGENT, "{stats:?}");
}

/// A walk of the fork record finds a child and misses its parent, forked
/// during the same walk. The parent is no process from before the start: what
/// its own parent becomes afterwards is not for it. In `twice` the next walk
/// misses another one.
#[test]
fn a_parent_the_walk_of_the_record_missed_is_not_from_before_the_start() {
    for twice in [false, true] {
        let mut sim = Sim::new();
        let mut top = sim.fork(1);
        sim.script = Some(Box::new(move |s, n| {
            // Two processes are listed, then a walk of the record takes four
            // steps. Of the forks after its first it finds even pids only.
            match n {
                4 => assert_eq!(s.fork(top), 3),
                5 => assert_eq!(s.fork(3), 4),
                6 if !twice => s.exec(top, "agent"),
                8 if twice => {
                    top = 4;
                    assert_eq!(s.fork(top), 5);
                }
                9 if twice => assert_eq!(s.fork(5), 6),
                10 if twice => s.exec(top, "agent"),
                _ => {}
            }
        }));
        let stats = sim.run();
        assert_eq!(sim.wrong(), [], "twice: {twice}, {stats:?}");
        assert_eq!(stats.gaps.reason(), None, "twice: {twice}");
    }
}

/// A shell's double fork, at any moment: the process in between is gone
/// before it is read, and is no ancestor from before the start.
#[test]
fn a_double_fork_without_a_tag_is_no_gap() {
    for others in [0, 1] {
        for at in 1..=40 {
            let mut sim = Sim::new();
            let sh = sim.fork(1);
            for _ in 0..others {
                sim.fork(sh);
            }
            let mut kid = 0;
            sim.script = Some(Box::new(move |s, n| {
                if n == at {
                    kid = s.fork(sh);
                } else if n == at + 1 {
                    s.fork(kid);
                    s.exit(kid);
                }
            }));
            let stats = sim.run();
            assert_eq!(sim.wrong(), [], "{others}, {at}");
            assert_eq!(stats.gaps.reason(), None, "{others}, {at}: {stats:?}");
        }
    }
}

/// The agent's child runs a catalogued program before seeding reaches it:
/// the kernel holds a value for it, without the agent's tag.
#[test]
fn a_child_the_kernel_tagged_first_still_gets_its_parents_tags() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 20);
    sim.script = Some(Box::new(move |s, n| {
        if n == 1 {
            let kid = s.fork(agent);
            s.exec(kid, BUILD);
            s.fork(kid);
        }
    }));
    sim.run();
    assert_eq!(sim.wrong(), []);
    let session = |pid: u32| sim.procs[&pid].lineage.unwrap().agent_session.root_tgid;
    for (&pid, p) in sim.procs.iter().filter(|(_, p)| p.owed & tags::AGENT != 0) {
        assert_eq!(session(pid), agent, "{pid} {}", p.exe);
    }
}

/// A shell forks a job and then becomes the agent: the job is not the
/// agent's. Nor does a job of the agent's shell get the tag of what that
/// becomes, or a job of a web server's shell that of the agent.
#[test]
fn a_process_forked_before_its_parent_became_an_agent_is_not_tagged() {
    for (under, becomes) in [("init", "agent"), ("agent", BUILD), ("web", "agent")] {
        for at in 1..=45 {
            let mut sim = Sim::new();
            let parent = sim.fork(1);
            sim.exec(parent, under);
            let sh = sim.fork(parent);
            sim.exec(sh, "sh");
            sim.script = Some(Box::new(move |s, n| {
                if n == at {
                    s.fork(sh);
                    s.exec(sh, becomes);
                }
            }));
            sim.run();
            assert_eq!(sim.wrong(), [], "{becomes} under {under}, at {at}");
        }
    }
}

/// A web server's shell forks a job that runs a web runtime, which gives
/// itself no WEB_SPAWN: it has the shell's. The shell's next program does not
/// take it away, if the shell was read before that.
#[test]
fn a_web_runtime_under_a_web_servers_shell_keeps_its_tag() {
    for becomes in ["agent", "web"] {
        for at in 1..=45 {
            let mut sim = Sim::new();
            let server = sim.fork(1);
            sim.exec(server, "web");
            let sh = sim.fork(server);
            sim.exec(sh, "sh");
            sim.script = Some(Box::new(move |s, n| {
                if n == at {
                    let job = s.fork(sh);
                    s.exec(job, "web");
                    s.exec(sh, becomes);
                    // Nothing tells what an unread one ran before.
                    let unread = !s.procs[&sh].read;
                    for pid in [sh, job] {
                        s.procs.get_mut(&pid).unwrap().excused |= unread;
                    }
                }
            }));
            sim.run();
            assert_eq!(sim.wrong(), [], "{becomes}, at {at}");
        }
    }
}

/// A package manager from before the start has read as one, and becomes an
/// agent before its value is written. Its child still gets what the package
/// manager hands on, which the kernel never knew.
#[test]
fn a_child_of_a_package_manager_that_becomes_an_agent_keeps_its_tag() {
    let mut hits = 0;
    for at in 1..=45 {
        let mut sim = Sim::new();
        let pm = sim.fork(1);
        sim.exec(pm, "pm");
        let kid = std::rc::Rc::new(std::cell::Cell::new(None));
        let forked = kid.clone();
        sim.script = Some(Box::new(move |s, n| {
            if n == at && !s.procs[&pm].read {
                forked.set(Some(s.fork(pm)));
            }
            if n == at + 1 {
                let p = &s.procs[&pm];
                if !p.read || p.lineage.is_some() {
                    forked.set(None);
                }
                s.exec(pm, "agent");
            }
        }));
        sim.run();
        if let Some(kid) = kid.get() {
            hits += 1;
            assert_eq!(sim.tags(kid), tags::PKG_INSTALL, "at {at}");
        }
    }
    assert!(hits > 0);
}

/// The agent's child execs at any step, and the kernel's program for that is
/// held up before its last write, or before both. What it then writes is from
/// before what seeding wrote, however late it comes.
#[test]
fn what_a_program_that_was_held_up_writes_does_not_last() {
    for writes in 1..=2 {
        let mut lacked = 0;
        for at in 1..=45 {
            let mut sim = Sim::new();
            let agent = with_agent(&mut sim, 3);
            let kid = sim.fork(agent);
            let late = std::rc::Rc::new(std::cell::Cell::new(false));
            let lacks = late.clone();
            sim.script = Some(Box::new(move |s, n| {
                if n == at {
                    s.exec_held(kid, BUILD, writes);
                    let held = s.procs[&kid].held.unwrap();
                    lacks.set(held.value.tags & tags::AGENT == 0);
                }
            }));
            let stats = sim.run();
            sim.land();
            lacked += u32::from(late.get());
            assert_eq!(sim.wrong(), [], "{writes}, at {at}: {stats:?}");
            let p = &sim.procs[&kid];
            assert_eq!(p.row, p.lineage, "{writes}, at {at}: {stats:?}");
        }
        assert!(lacked > 5, "{lacked}");
    }
}

/// Forks, exits and execs at random, in a small pid space so that pids are
/// reused all the time: nothing misses a tag and nothing gains one.
#[test]
fn whatever_forks_and_exits_the_tags_are_those_of_fork_and_exec() {
    for seed in 1..=2_000u64 {
        let mut sim = Sim::new();
        sim.max_pid = 60;
        let agent = with_agent(&mut sim, 10);
        let kid = sim.fork(agent);
        sim.fork(kid);
        let old = sim.clock;
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut rnd = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) as usize % n
        };
        // Slows down, so that seeding can end.
        sim.script = Some(Box::new(move |s, n| {
            if rnd(2 + n as usize / 40) != 0 {
                return;
            }
            let pids: Vec<u32> = s.procs.keys().copied().collect();
            let pid = pids[rnd(pids.len())];
            match rnd(6) {
                0..=2 if s.procs.len() < 50 => drop(s.fork(pid)),
                3 | 4 if pid != 1 => s.exit(pid),
                // Of a process that was there before the start, seeding
                // can only see what it runs now.
                5 if s.procs[&pid].start > old => {
                    s.exec(pid, ["agent", BUILD, "sh"][rnd(3)]);
                }
                _ => {}
            }
        }));
        let stats = sim.run();
        assert_eq!(sim.wrong(), [], "seed {seed}, {stats:?}");
        assert_eq!(sim.silent(&stats), [], "seed {seed}, {stats:?}");
    }
}

/// A mount over a process's directory hides it. It is counted, and so is
/// its child, which may have inherited something from it.
#[test]
fn a_process_that_cannot_be_read_is_counted_and_so_is_its_child() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 3);
    let kid = sim.fork(agent);
    sim.exec(kid, "sh");
    sim.procs.get_mut(&agent).unwrap().covered = true;
    let stats = sim.run();
    assert_eq!(sim.tags(kid), 0);
    let gaps = stats.gaps;
    assert_eq!((gaps.unreadable, gaps.unresolved), (1, 1));
    assert!(!gaps.incomplete);
}

#[test]
fn a_live_child_of_a_parent_that_exited_unread_is_counted() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 3);
    let kid = sim.fork(agent);
    sim.exec(kid, "sh");
    // The listing takes a step for each of seven processes.
    sim.script = Some(Box::new(move |s, n| {
        if n == 8 {
            s.exit(agent);
        }
    }));
    let stats = sim.run();
    assert_eq!(stats.gaps.unresolved, 1, "{stats:?}");
}

/// The agent exits unread at any step, and its child forks and exits at any
/// later one: the grandchild that lives on is counted, however late in the
/// run it was forked.
#[test]
fn a_late_child_of_a_process_that_was_cut_off_is_counted() {
    for first in 1..=45 {
        for then in first..=45 {
            let mut sim = Sim::new();
            let agent = with_agent(&mut sim, 3);
            let kid = sim.fork(agent);
            sim.exec(kid, "sh");
            sim.script = Some(Box::new(move |s, n| {
                if n == first {
                    s.exit(agent);
                }
                if n == then {
                    s.fork(kid);
                    s.exit(kid);
                }
            }));
            let stats = sim.run();
            assert_eq!(sim.silent(&stats), [], "{first}, {then}: {stats:?}");
        }
    }
}

/// A tag of its own does not hide that it may lack an inherited one.
#[test]
fn a_process_that_was_cut_off_is_counted_whatever_it_runs() {
    for at in 1..=45 {
        let mut sim = Sim::new();
        let agent = with_agent(&mut sim, 3);
        let kid = sim.fork(agent);
        sim.exec(kid, BUILD);
        sim.script = Some(Box::new(move |s, n| {
            if n == at {
                s.exit(agent);
            }
        }));
        let stats = sim.run();
        assert_eq!(sim.silent(&stats), [], "{at}: {stats:?}");
    }
}

/// Anybody can start a deep chain, and what comes after the time limit has
/// to be short for it too.
#[test]
fn a_deep_chain_takes_no_time_to_judge() {
    let mut sim = Sim::new();
    let mut tip = 1;
    for _ in 0..16_000 {
        tip = sim.fork(tip);
    }
    let start = std::time::Instant::now();
    sim.run();
    // Well under a second; more than a minute when each process walks the
    // whole chain.
    let took = start.elapsed();
    assert!(took < Duration::from_secs(10), "{took:?}");
}

/// A bomb that outruns seeding: the start still ends, and says so.
#[test]
fn a_tree_that_grows_faster_than_seeding_stops_it_at_the_limit() {
    let mut sim = Sim::new();
    let mut tip = with_agent(&mut sim, 3);
    sim.script = Some(Box::new(move |s, _| {
        tip = s.fork(tip);
        s.fork(tip);
    }));
    let stats = sim.run();
    assert!(stats.gaps.incomplete);
    assert!(sim.steps < 200_000, "{}", sim.steps);
}

#[test]
fn a_start_without_a_gap_reports_none() {
    let mut sim = Sim::new();
    with_agent(&mut sim, 3);
    let gaps = sim.run().gaps;
    assert_eq!((gaps.reason(), gaps), (None, SeedGaps::default()));
}

/// Its program is known, so that events it causes later name it.
#[test]
fn a_process_whose_arguments_did_not_come_is_counted_and_keeps_its_program() {
    let mut sim = Sim::new();
    let agent = with_agent(&mut sim, 3);
    sim.procs.get_mut(&agent).unwrap().withheld = true;
    let stats = sim.run();
    assert_eq!((stats.gaps.unreadable, stats.gaps.assumed), (1, 1));
    let p = stats.procs.iter().find(|p| p.tgid == agent).unwrap();
    assert_eq!(p.executable, "/bin/agent");
    // Of a program that was not found nothing is known that they could make it.
    let mut sim = Sim::new();
    with_agent(&mut sim, 3);
    let sh = sim.fork(1);
    sim.procs.get_mut(&sh).unwrap().withheld = true;
    let gaps = sim.run().gaps;
    assert_eq!((gaps.unreadable, gaps.assumed), (1, 0));
}

#[test]
fn every_gap_is_in_the_reason() {
    let gaps = SeedGaps {
        unreadable: 1,
        assumed: 1,
        unresolved: 2,
        unwritten: 3,
        forks_lost: 4,
        forks_skipped: 5,
        incomplete: true,
        forks_unread: true,
        shared_proc: true,
        failed: Some("no map".into()),
    };
    assert_eq!(
        gaps.reason().unwrap(),
        "running processes were not all seeded: 1 could not be read; \
         1 of these are taken for what their arguments could have made them; \
         2 had an ancestor that exited unread; 3 could not be written; \
         4 forks were not recorded; 5 runs of the fork program were skipped by \
         the kernel, on the whole host; stopped at its limit, so some may still \
         be untagged; the record of forks could not be read in full; \
         read through /proc, which root can mount over; no map"
    );
}

/// The kernel had the lineage of the parent before this start, but not the
/// child's: it was forked while no program ran. It has the code its parent
/// had, and nobody knows what that is.
#[test]
fn a_child_forked_unseen_by_a_known_process_is_not_new() {
    let mut sim = Sim::new();
    let known = with_agent(&mut sim, 0);
    let l = TaskLineage {
        tags: tags::AGENT,
        child_tags: tags::AGENT,
        ..EMPTY
    };
    let p = sim.procs.get_mut(&known).unwrap();
    (p.lineage, p.row) = (Some(l), Some(l));
    let child = sim.fork(known);
    let grandchild = sim.fork(child);
    assert!(sim.procs[&child].lineage.is_none());
    sim.run();
    for pid in [known, child, grandchild] {
        assert_ne!(sim.tags(pid), 0);
        assert!(!sim.first.contains(&sim.id(pid)), "{pid}");
    }
}

/// The same when the parent has run another program since, which explains no
/// lineage: the kernel has it all the same.
#[test]
fn a_child_of_a_known_process_that_runs_another_program_is_not_new() {
    let mut sim = Sim::new();
    let known = with_agent(&mut sim, 0);
    let child = sim.fork(known);
    let l = TaskLineage {
        tags: tags::AGENT,
        ..EMPTY
    };
    let p = sim.procs.get_mut(&known).unwrap();
    (p.exe, p.lineage, p.row) = ("init", Some(l), Some(l));
    sim.run();
    assert_ne!(sim.tags(child), 0);
    assert!(!sim.first.contains(&sim.id(child)));
}
