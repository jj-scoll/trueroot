//! An earlier version of the daemon gave the running processes their lineage,
//! and its programs run until the ones of this version are attached. Whatever
//! happens in between, this version must not vouch for a process with foreign
//! code: the orders of events in which it did when it copied the marks of the
//! earlier one, as far as they could be reduced.
//!
//! [`World`] does what the eBPF programs do (`foreign.rs` there), with the same
//! `trueroot_common::foreign`. The earlier version is not in it: nothing it
//! knows is used.

use std::collections::BTreeMap;

use trueroot_common::foreign::{StartRow, start_flag};

use super::start::tests::{running, runs, start_if};
use super::start::{is_kept, start_row};
use super::tests::AGENT_EXE;

struct Proc {
    mm: u64,
    /// It has foreign code.
    foreign: bool,
}

#[derive(Default)]
struct World {
    procs: BTreeMap<u32, Proc>,
    /// `FOREIGN_CODE`.
    rows: BTreeMap<u32, StartRow>,
    /// The id of the map whose rows count ([`super::kept_map`]), and of the
    /// pinned one.
    kept: Option<u32>,
    map: Option<u32>,
    /// The last address space made.
    mms: u64,
    /// This version's program that marks is attached, and the others are.
    marks_on: bool,
    core_on: bool,
}

impl World {
    /// An earlier version runs, whose map this start has replaced. Process 7
    /// has lineage from it.
    fn new() -> Self {
        let mut w = Self {
            map: Some(2),
            ..Self::default()
        };
        w.spawn(7);
        w
    }

    /// The maps of this try of the load are pinned and no program of this
    /// version is attached. `meanwhile` is what processes do.
    fn maps(&mut self, meanwhile: impl FnOnce(&mut World)) {
        meanwhile(self);
        if !is_kept(&Ok(self.kept), &Ok(self.map)) {
            self.rows.clear();
        }
    }

    /// This start has pinned the links of its programs.
    fn pin(&mut self) {
        self.kept = self.map;
    }

    /// The core programs run, and nobody has been seeded yet.
    fn core(&mut self, meanwhile: impl FnOnce(&mut World)) {
        meanwhile(self);
    }

    fn mm(&mut self) -> u64 {
        self.mms += 0x1000;
        self.mms
    }

    fn spawn(&mut self, t: u32) {
        let mm = self.mm();
        self.procs.insert(t, Proc { mm, foreign: false });
    }

    /// Process `t` loads foreign code.
    fn load(&mut self, t: u32) {
        self.procs.get_mut(&t).unwrap().foreign = true;
        if !self.marks_on {
            return;
        }
        let mm = self.procs[&t].mm;
        match self.rows.get_mut(&t).filter(|r| r.is_about(mm)) {
            Some(row) => {
                row.mm = mm;
                row.flags |= start_flag::FOREIGN;
            }
            None => {
                self.rows.insert(t, StartRow::unknown(mm));
            }
        }
    }

    /// `t` runs another program: up to where the kernel maps its interpreter.
    fn exec_begins(&mut self, t: u32) {
        if self.core_on {
            let mm = self.procs[&t].mm;
            let row = self.rows.entry(t).or_insert(StartRow::unknown(mm));
            row.before_exec(mm);
        }
        let mm = self.mm();
        self.procs.insert(t, Proc { mm, foreign: false });
    }

    fn exec_ends(&mut self, t: u32) {
        if !self.core_on {
            return;
        }
        let mm = self.procs[&t].mm;
        let row = StartRow {
            mm,
            ..start_row(AGENT_EXE)
        };
        let row = row.after_exec(self.rows.get(&t), true);
        self.rows.insert(t, row);
    }

    fn exec(&mut self, t: u32) {
        self.exec_begins(t);
        self.exec_ends(t);
    }

    fn fork(&mut self, parent: u32, child: u32) {
        self.spawn(child);
        let (from, to) = (self.procs[&parent].mm, self.procs[&child].mm);
        self.procs.get_mut(&child).unwrap().foreign = self.procs[&parent].foreign;
        if self.core_on {
            match self.rows.get(&parent).filter(|r| r.is_about(from)) {
                Some(row) => self.rows.insert(child, row.forked(to)),
                None => self.rows.remove(&child),
            };
        }
    }

    fn attach(&mut self) {
        (self.marks_on, self.core_on) = (true, true);
    }

    fn detach(&mut self) {
        (self.marks_on, self.core_on) = (false, false);
    }

    /// Whom an exception counts for when seeding is done. `new`: whether this
    /// start gave them their lineage.
    fn vouched_for(&self, new: bool) -> Vec<u32> {
        let vouched = |(t, p): &(&u32, &Proc)| {
            let (_c, id, mut maps) = running();
            if let Some(row) = self.rows.get(t) {
                let mut row = *row;
                if row.exe == AGENT_EXE {
                    row.exe = runs(id);
                }
                maps.starts.insert(id.tgid, row);
            }
            let (_, row) = start_if(&mut maps, id, new);
            row.is_some_and(|r| !r.voids(p.mm, &runs(id)))
        };
        let who = self.procs.iter().filter(vouched);
        who.map(|(t, _)| *t).collect()
    }
}

/// Nobody with foreign code is vouched for after `order`.
fn holds(order: impl Fn(&mut World)) {
    let mut w = World::new();
    order(&mut w);
    let mut who = w.vouched_for(false);
    who.retain(|t| w.procs[t].foreign);
    assert!(who.is_empty(), "vouched for: {who:?}");
}

/// Loaded while only the earlier version ran, which need not have marked it.
#[test]
fn what_was_loaded_before_the_upgrade() {
    holds(|w| {
        w.load(7);
        w.maps(|_| ());
        w.attach();
        w.core(|_| ());
    });
}

/// Its first mark is gone when the maps are made.
#[test]
fn a_program_that_ran_as_the_maps_were_made_and_loaded_after() {
    holds(|w| {
        w.load(7);
        w.maps(|w| w.exec(7));
        w.load(7);
        w.attach();
        w.core(|_| ());
        w.fork(7, 8);
    });
}

/// Its parent's mark is gone when somebody looks.
#[test]
fn a_child_of_a_process_that_then_runs_another_program() {
    holds(|w| {
        w.maps(|_| ());
        w.load(7);
        w.attach();
        w.core(|w| {
            w.fork(7, 8);
            w.exec(7);
        });
    });
}

/// Only the program that marks runs yet, which is the first one attached.
#[test]
fn a_child_from_before_the_fork_program() {
    holds(|w| {
        w.maps(|_| ());
        w.marks_on = true;
        w.load(7);
        w.fork(7, 8);
        w.attach();
        w.core(|_| ());
    });
}

/// The row it had is about the program before, and wrong.
#[test]
fn a_program_that_ran_and_loaded_once_the_core_programs_did() {
    holds(|w| {
        w.maps(|_| ());
        w.exec_begins(7);
        w.load(7);
        w.attach();
        w.exec_ends(7);
        w.core(|w| {
            w.exec(7);
            w.load(7);
        });
        w.fork(7, 8);
    });
}

/// The row is right about a program that is gone.
#[test]
fn a_row_of_a_failed_try_and_an_exec_between_the_tries() {
    holds(|w| {
        w.maps(|_| ());
        w.attach();
        w.exec(7);
        w.detach();
        w.maps(|_| ());
        w.exec(7);
        w.load(7);
        w.attach();
        w.core(|_| ());
        w.fork(7, 8);
    });
}

/// No program runs at the fork, or the row of the parent is gone.
#[test]
fn an_exec_that_only_a_failed_try_saw() {
    holds(|w| {
        w.load(7);
        w.attach();
        w.exec(7);
        w.load(7);
        w.detach();
        w.maps(|_| ());
        w.attach();
        w.fork(7, 8);
        w.core(|_| ());
    });
}

/// The parent is marked by the first try alone.
#[test]
fn a_child_from_between_two_tries() {
    holds(|w| {
        w.maps(|_| ());
        w.attach();
        w.load(7);
        w.detach();
        w.fork(7, 8);
        w.maps(|_| ());
        w.attach();
        w.core(|_| ());
    });
}

/// Its interpreter was mapped while nobody looked.
#[test]
fn an_exec_that_began_before_the_programs_ran() {
    holds(|w| {
        w.maps(|_| ());
        w.exec_begins(7);
        w.load(7);
        w.attach();
        w.core(|_| ());
        w.exec_ends(7);
    });
}

/// The row that the failed try left says that an exec began, but not this one.
#[test]
fn an_exec_across_the_second_try_and_a_row_of_the_first() {
    holds(|w| {
        w.maps(|_| ());
        w.attach();
        w.exec(7);
        w.detach();
        w.exec_begins(7);
        w.load(7);
        w.maps(|_| ());
        w.attach();
        w.core(|_| ());
        w.exec_ends(7);
    });
}

/// An exec that was seen from its start to its end, by a process nobody vouches
/// for: `git` from a shell that is older than the upgrade.
#[test]
fn a_program_started_after_an_upgrade_is_vouched_for() {
    let mut w = World::new();
    w.maps(|_| ());
    w.attach();
    w.fork(7, 8);
    assert_eq!(w.vouched_for(false), [] as [u32; 0]);
    w.exec(8);
    assert_eq!(w.vouched_for(false), [8]);
    w.exec(7);
    assert_eq!(w.vouched_for(false), [7, 8]);
}

/// The programs that wrote the map were pinned, so what is in it was seen by
/// this version.
#[test]
fn a_restart_keeps_what_was_known() {
    let mut w = World::new();
    w.maps(|_| ());
    w.attach();
    w.pin();
    w.exec(7);
    w.fork(7, 8);
    w.load(8);
    w.detach();
    w.maps(|_| ());
    w.attach();
    assert_eq!(w.vouched_for(false), [7]);
}

/// Nobody saw them before, so what they run stands for what they were
/// started as.
#[test]
fn a_first_start_vouches_for_what_runs() {
    let mut w = World::new();
    w.maps(|_| ());
    w.attach();
    assert_eq!(w.vouched_for(true), [7]);
}

/// The start that made the map ends before the links of its programs are
/// pinned, and they go with it. The next one finds the map with its rows.
#[test]
fn a_start_that_ended_before_its_links_were_pinned() {
    holds(|w| {
        w.maps(|_| ());
        w.attach();
        w.exec(7);
        w.detach();
        w.load(7);
        w.maps(|_| ());
        w.attach();
        w.core(|_| ());
    });
}

/// The same with a map that a start before had pinned programs for: it is
/// replaced, and the new one is not that one.
#[test]
fn a_start_that_replaced_the_map_and_ended_before_its_links_were_pinned() {
    holds(|w| {
        w.pin();
        w.map = Some(3);
        w.maps(|_| ());
        w.attach();
        w.exec(7);
        w.detach();
        w.load(7);
        w.maps(|_| ());
        w.attach();
        w.core(|_| ());
    });
}
