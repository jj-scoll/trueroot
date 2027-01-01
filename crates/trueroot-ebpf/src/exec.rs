//! Exec: two programs on `security_bprm_check` record each binary-handler
//! round in `EXEC_SCRATCH`; `tp_btf/sched_process_exec` computes the new
//! lineage and emits `RawExec`.
//!
//! **Rounds.** `security_bprm_check` runs once per `search_binary_handler`
//! round: round 0 is the file passed to execve (`bprm->interp ==
//! bprm->filename`, the same pointer, until an interpreter round replaces
//! `interp`); each `#!` or binfmt_misc round adds one. Round 0 also keeps
//! `bprm->argc` as `argc0`.
//!
//! **Two writers.** The kernel does not run a tracing program on a CPU where
//! that program is already running, and once the exec has succeeded nothing
//! leads from it to the script file any more. So [`note_round`] runs in
//! `trueroot_bprm` and again in the `exec_target` program on the same hook
//! (`hooks.rs`), and writes the same row both times. The second one is an
//! LSM program at T2, which the kernel does not skip (Linux 6.1.54 on);
//! below T2 it is an fentry program, skipped independently of the first.
//!
//! **The command as typed.** After interpreter rounds argv is
//! `[interp, (i_arg), ..., filename, user args...]` (context RULING 2):
//! every round inserts its words before the script path and the user
//! arguments stay last, so the script path is at index
//! `base = bprm->argc - argc0`. The argv rules then run on
//! `argv[base..]`, the command as the user typed it. This finds the same
//! index as comparing each argument with `bprm->filename`, without a
//! string compare in the verifier's path.
//!
//! **Matches.** `m1` = script inode (`rounds > 1`), `m2` = `bprm->file`
//! inode, `m3` = interpreter argv token (class from `m1` when
//! `rounds > 1`, from `m2` otherwise; an `m1` miss means no `m3`),
//! `m4` = `bprm->file` dentry name (`interp::BASENAME`). Tags are only
//! added; `child_tags` is replaced only when a hit has a nonzero catalogue
//! id (RULING 1), and is then the hits' `child_tags` plus each hit's gate
//! row (RULING 3). `match_kind` / `catalogue_id` name the first hit with a
//! nonzero id in the order SCRIPT, EXE, ARGV, BASENAME, UNIT (RULING 5).
//! `m5` = (`bprm->file` inode, cgroup leaf) in `WEB_UNITS` (web-runtime
//! slice 4); a unit entry has no gate rows and no unsafe flags, so it
//! takes no slot.
//!
//! **Skipped runs.** The kernel does not run a tracing program on a CPU
//! where that program is already running. `on_exec` takes the exec's
//! `EXEC_SCRATCH` row, so a row still there when `bprm_execve` returns 0
//! is an exec it did not run for, and `on_recover` does its work then:
//! the same task, before it returns to user space.
//!
//! **Tags before both.** The kernel can skip both for the same exec. It does
//! not skip an LSM program (Linux 6.1.54 on), so at T2 [`on_committed`]
//! computes the lineage first, on `bprm_committed_creds`: the exec can no
//! longer fail back into the old program, and no instruction of the new one
//! has run. It writes the lineage, and tells the daemon what brought it
//! ([`RawExecTags`]). The program that records the exec then starts from the
//! lineage before the exec, which `on_committed` kept, and comes to the same
//! result, now with its event and its counts. If neither runs, the lineage
//! and its origins stay and the exec is a counted loss of its event only.
//!
//! What `on_committed` needs from the rounds it finds in the task's storage
//! ([`EarlyExec`]), and the room to work in a row of `EXEC_WORK` that is the
//! task's for that one run. Without either it cannot tell the tags, and takes
//! the program for an agent ([`presume_agent`]) until one of the two programs
//! that record the exec gives it its own.
//!
//! While a daemon starts over another one the programs of both are attached,
//! so each runs twice for an exec, on the same maps. The second
//! `on_committed` finds its work done ([`tagged`]).

use aya_ebpf::{
    bindings::{BPF_RB_FORCE_WAKEUP, BPF_RB_NO_WAKEUP, task_struct},
    helpers::generated::{
        bpf_get_current_task_btf, bpf_probe_read_kernel_str, bpf_probe_read_user,
        bpf_task_storage_delete, bpf_task_storage_get,
    },
    programs::{BtfTracePointContext, FExitContext},
};
use trueroot_common::{
    CatalogueEntry, ExecScratch, InodeKey, KIND_EXEC, KIND_FORK, KIND_LAUNCH_GUARD, RawExec,
    RawExecTags, RawLaunchGuard, TaskLineage, config_idx, drop_idx, guard_flag, match_kind, tags,
    xcount,
};

use core::ptr::{null, null_mut, write_bytes};

use crate::ancestry::{ancestry, web_unit};
use crate::argv::{
    ArgvWork, ExecVars, Junk, argv_token, gate_token, read_args, set_arg_key, set_basename_key,
    set_flag_key, set_gate_key, vr, vw,
};
use crate::events::{
    count_drop, count_x, current_pid, fill_header, reserve, reserve_alert, reserve_uncounted,
};
use crate::lineage::{EMPTY, F_CREATE, is_empty, lineage_get, lineage_store, mirror, orphan_check};
use crate::maps::{
    ARGV_WORK, CATALOGUE_ARGV, CATALOGUE_INODE, EXEC_EARLY, EXEC_SCRATCH, EXEC_WORK,
    LINEAGE_BY_TGID, RECOVER_WORK, TASK_LINEAGE, UNSAFE_FLAGS,
};
use crate::offsets::{
    NO_INODE, OFF_BPRM_ARGC, OFF_BPRM_FILE, OFF_BPRM_FILENAME, OFF_BPRM_INTERP, OFF_BPRM_MM,
    OFF_BPRM_P, OFF_DENTRY_NAME, OFF_FILE_DENTRY, OFF_MM_ARG_END, OFF_MM_ARG_START, OFF_TASK_MM,
    exec_count, file_inode_key, login_of, process_start_ns, rd, tgid_of,
};

/// Longest `base` honoured: three nested interpreter rounds with an
/// argument each, plus one.
const MAX_BASE: u32 = 4;
const ARGS_LEN: u64 = 512;
const PATH_LEN: u32 = 256;

/// Notes the binary-handler round `bprm` is in. Two programs run it for each
/// round, so a second run must leave the row as it is.
///
/// Not inlined: in the `exec_target` program the row would take the policy
/// walk's frame past the verifier's 512-byte stack limit.
#[inline(never)]
pub fn note_round(bprm: u64) {
    let key = file_inode_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0));
    if key == NO_INODE {
        return;
    }
    let pid = current_pid();
    if is_first_round(bprm) {
        let _ = EXEC_SCRATCH.insert(&pid, &first_round(bprm, key), 0);
    } else if let Some(s) = EXEC_SCRATCH.get_ptr_mut(&pid) {
        // SAFETY: a valid map value pointer.
        unsafe {
            (*s).last = key;
            (*s).rounds = 2;
        }
    }
}

#[inline(always)]
fn is_first_round(bprm: u64) -> bool {
    let interp = rd::<u64>(bprm, &OFF_BPRM_INTERP).unwrap_or(0);
    interp == rd::<u64>(bprm, &OFF_BPRM_FILENAME).unwrap_or(1)
}

#[inline(always)]
fn first_round(bprm: u64, key: InodeKey) -> ExecScratch {
    let argc = rd::<i32>(bprm, &OFF_BPRM_ARGC).unwrap_or(0);
    ExecScratch {
        first: key,
        last: key,
        rounds: 1,
        argc0: if argc > 0 { argc as u32 } else { 0 },
    }
}

/// [`EarlyExec::stage`]: the binary-handler rounds are noted.
const ROUNDS_NOTED: u32 = 1;

/// [`EarlyExec::stage`] once [`on_committed`] has written the lineage of the
/// exec that `task` is in or has made last: no other exec of it within 2^30
/// has the same. So the tags of an earlier exec are not taken for this one's.
/// The notes of one that failed can be: they carry no count, and an exec that
/// nothing noted goes by them if it ends in the same file.
#[inline(always)]
fn tagged(task: *mut task_struct) -> u32 {
    (exec_count(task as u64) as u32) << 2 | 2
}

/// One exec of a task, from its first round to the program that records it.
/// Every thread that execs has one until it ends, and the kernel allocates
/// it: kept small, with [`ArgvWork`] elsewhere.
#[repr(C)]
pub struct EarlyExec {
    round: ExecScratch,
    stage: u32,
    /// The task had a lineage before the exec, `prev`.
    had: u32,
    prev: TaskLineage,
    /// The lineage [`on_committed`] wrote.
    wrote: TaskLineage,
}

// With the kernel's own 80 bytes or less it fits in an object of 256.
const _: () = assert!(size_of::<EarlyExec>() == 176);

/// The current task's [`EXEC_EARLY`] value, or null.
#[inline(always)]
unsafe fn early_of(task: *mut task_struct, flags: u64) -> *mut EarlyExec {
    // SAFETY: the caller's `task` is a trusted task pointer.
    unsafe { bpf_task_storage_get(EXEC_EARLY.as_ptr(), task, null_mut(), flags) }.cast()
}

/// Whether nothing recorded the last exec of `task`, though [`on_committed`]
/// has run for it: the exec failed after that, or the kernel skipped both
/// programs that record one. [`emit_tags`] may then have left a record that
/// woke nobody.
///
/// An exec that fails there ends its process, which has one thread by then:
/// this one. No child has the notes of its parent's exec, the next exec starts
/// them again, and [`before_early`] clears them in one that is recorded.
///
/// # Safety
/// `task` must be a trusted task pointer.
#[inline(always)]
pub unsafe fn unrecorded(task: *mut task_struct) -> bool {
    // SAFETY: per the function contract; a non-null result is its value.
    unsafe {
        let e = early_of(task, 0);
        !e.is_null() && (*e).stage == tagged(task)
    }
}

/// [`note_round`] for [`on_committed`]. The first round starts the state
/// again, so nothing of an exec that failed is left in it. Only an LSM
/// program may call this: a round that is not noted leaves the state of the
/// round before. A task that gets no state, for want of memory, is one that
/// `on_committed` finds none for. Not inlined, for the reason given there.
#[inline(never)]
pub fn note_early(bprm: u64) {
    let key = file_inode_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0));
    let first = is_first_round(bprm);
    // SAFETY: the current task is trusted; a non-null result is its value.
    unsafe {
        let task = bpf_get_current_task_btf();
        if first {
            // Presumed for an exec before this one, which nothing recorded:
            // what the task then ran may have been an agent, so it stays one.
            if let Some(l) = lineage_get(task)
                && (*l).tags & tags::PRESUMED != 0
            {
                (*l).tags &= !tags::PRESUMED;
                // `l` may be the task's storage; the row has the mark too.
                if let Some(row) = LINEAGE_BY_TGID.get_ptr_mut(&tgid_of(task as u64)) {
                    (*row).tags &= !tags::PRESUMED;
                }
            }
        }
        let e = early_of(task, if first { F_CREATE } else { 0 });
        if e.is_null() {
            return;
        }
        if first {
            (*e).round = first_round(bprm, key);
            (*e).stage = ROUNDS_NOTED;
        } else {
            (*e).round.last = key;
            (*e).round.rounds = 2;
        }
    }
}

/// Gives the current task the lineage of the program it is about to run.
///
/// # Safety
/// Must be called from an LSM program on `bprm_committed_creds`, with its
/// argument.
#[inline(always)]
pub unsafe fn on_committed(bprm: u64) {
    // SAFETY: per the function contract; the current task is trusted.
    unsafe {
        let task = bpf_get_current_task_btf();
        if !tag_early(task, bprm) {
            presume_agent(task);
        }
    }
}

/// [`on_committed`]; false if the tags cannot be told.
///
/// The work area is a row of `EXEC_WORK` under the task's pid, which no other
/// living task has. So a run that preempts this one takes another row, and
/// this one goes on with its own. The same run removes the row at its end; a
/// BPF program always comes to its end.
#[inline(always)]
unsafe fn tag_early(task: *mut task_struct, bprm: u64) -> bool {
    // SAFETY: `task` is the current one, `e` its own value and `w` its own
    // row. The junk is only written to: a run that preempts this one may use
    // it too. What the row starts with is what some exec left in the CPU's
    // work value; that is also what `on_exec` starts with.
    unsafe {
        let e = early_of(task, 0);
        let key = file_inode_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0));
        if e.is_null() || key == NO_INODE || (*e).round.last != key {
            return false;
        }
        // While a daemon takes over from one before it, the programs of both
        // are attached. The first of them has done it for the second.
        let tagged = tagged(task);
        if (*e).stage == tagged {
            return true;
        }
        if (*e).stage != ROUNDS_NOTED {
            return false;
        }
        let Some(cpu) = ARGV_WORK.get_ptr_mut(0) else {
            return false;
        };
        let pid = current_pid();
        if EXEC_WORK.insert(&pid, &(*cpu).w, 0).is_err() {
            return false;
        }
        let Some(w) = EXEC_WORK.get_ptr_mut(&pid) else {
            return false;
        };
        match lineage_get(task) {
            Some(p) => {
                (*e).prev = *p;
                (*e).had = 1;
            }
            None => {
                (*e).prev = (*w).zero;
                (*e).had = 0;
            }
        }
        record::<true>(
            task,
            0,
            &raw const (*e).round,
            bprm,
            w,
            &raw mut (*cpu).junk,
        );
        (*e).wrote = (*w).l;
        (*e).stage = tagged;
        emit_tags(w, task as u64);
        let _ = EXEC_WORK.remove(&pid);
        true
    }
}

/// Whether an exec that gave the tags `added` and hit entry `id` of the
/// catalogue is the origin of a tag, its own or its children's. `ORPHAN_OF`
/// has none: it says that the parent is gone, not what the exec ran.
#[inline(always)]
fn has_origin(added: u32, id: u32) -> bool {
    added & !tags::ORPHAN_OF != 0 || id != 0
}

/// Reserves and fills `RawExecTags` from `w`, if this exec is the origin of a
/// tag ([`has_origin`]). Any other exec changes no origin that the daemon has
/// from the fork, and its record would take a place in the daemon's queue,
/// which a burst of execs fills. If the daemon has none (the process is older
/// than the daemon, or its fork record was lost), they stay unknown until an
/// exec's own record comes. A full ring counts nothing here: the exec's own
/// record is then lost and counted, or it comes and says the same.
///
/// It does not wake the daemon, which would cost more than the rest of this
/// program. What is close behind does: the exec's own record ([`emit`]) or, if
/// the exec fails, that of the process's end ([`unrecorded`]). Where neither
/// comes at once, because the exec was skipped or something holds it up, the
/// daemon finds this one when its poll ends (`POLL_MS`).
#[inline(always)]
unsafe fn emit_tags(w: *mut ArgvWork, t: u64) {
    // SAFETY: `w` is the caller's own row, `r` the zeroed reservation.
    unsafe {
        let v = &raw const (*w).v;
        let (added, id) = (vr(&raw const (*v).added), vr(&raw const (*v).id));
        if !has_origin(added, id) {
            return;
        }
        let Some(mut e) = reserve_uncounted::<RawExecTags>() else {
            return;
        };
        let r = e.as_mut_ptr();
        fill_header(
            &raw mut (*r).hdr,
            KIND_FORK,
            size_of::<RawExecTags>(),
            t,
            &(*w).l,
        );
        (*r).tags_added = added;
        (*r).match_kind = vr(&raw const (*v).kind);
        (*r).catalogue_id = id;
        e.submit(BPF_RB_NO_WAKEUP.into());
    }
}

/// The safe side for an exec whose tags cannot be told before it runs: it is
/// an agent's. [`before_early`] takes that back in a program that records the
/// exec. No memory is needed for it: where the task's storage has none, the
/// row in `LINEAGE_BY_TGID` counts, and that map has its memory from the
/// start.
#[inline(always)]
unsafe fn presume_agent(task: *mut task_struct) {
    count_drop(drop_idx::SCRATCH_MISS);
    // SAFETY: the caller's `task` is trusted; a lineage pointer is valid for
    // the program run.
    unsafe {
        let mut l = lineage_get(task).map_or(EMPTY, |p| *p);
        if l.tags & tags::AGENT != 0 {
            return;
        }
        l.tags |= tags::AGENT | tags::PRESUMED;
        let tgid = tgid_of(task as u64);
        if l.agent_session.root_tgid == 0 {
            l.agent_session.root_tgid = tgid;
            l.agent_session.root_start_ns = process_start_ns(task as u64);
        }
        lineage_store(task, &l);
        mirror(tgid, &l);
    }
}

/// Puts the lineage before this exec back into `w` if what `w` has is what
/// [`on_committed`] wrote. Anything else came after it and stays.
#[inline(always)]
unsafe fn before_early(task: *mut task_struct, w: *mut ArgvWork) {
    // SAFETY: the caller's `task` is trusted and `w` valid; both lineages
    // are 8 aligned words.
    unsafe {
        let l = &raw mut (*w).l;
        let e = early_of(task, 0);
        let mut stage = 0;
        if !e.is_null() {
            stage = (*e).stage;
            // It has served, also for the recorder of a second daemon. The
            // value stays for the task's next exec: freed here it would wait
            // for a grace period, and a loop of execs, which any user can
            // start, would fill the memory with such values.
            (*e).stage = 0;
        }
        if (*l).tags & tags::PRESUMED != 0 {
            (*l).tags &= !(tags::AGENT | tags::PRESUMED);
            if (*l).child_tags & tags::AGENT == 0 {
                (*l).agent_session = (*w).zero.agent_session;
            }
            if is_empty(&*l) {
                // It had none, and has none again until it is stored.
                bpf_task_storage_delete(TASK_LINEAGE.as_ptr(), task);
                let _ = LINEAGE_BY_TGID.remove(&tgid_of(task as u64));
                vw(&raw mut (*w).v.had, 0);
            }
            return;
        }
        if e.is_null() {
            return;
        }
        let (now, early) = (l.cast_const(), &raw const (*e).wrote);
        let mut differs = 0;
        let mut k = 0;
        while k < size_of::<TaskLineage>() / 8 {
            differs |= vr(now.cast::<u64>().add(k)) ^ vr(early.cast::<u64>().add(k));
            k += 1;
        }
        if stage == tagged(task) && differs == 0 {
            (*w).l = (*e).prev;
            vw(&raw mut (*w).v.had, (*e).had);
        }
    }
}

/// Folds catalogue hit `slot` (m1..m4) into `v`: tags always; for a
/// nonzero id also `child_tags`, the per-slot id and AGENT flag (for the
/// gate and unsafe-flag lookups), and `match_kind`/`catalogue_id` when it
/// is the first such hit.
#[inline(always)]
unsafe fn fold(v: *mut ExecVars, slot: usize, e: CatalogueEntry, kind: u32) {
    // SAFETY: `v` is inside this CPU's work value; `slot < 4` at every
    // call site.
    unsafe {
        vw(
            &raw mut (*v).self_tags,
            vr(&raw const (*v).self_tags) | e.self_tags,
        );
        if e.id == 0 {
            return;
        }
        vw(&raw mut (*v).any_id, 1);
        vw(
            &raw mut (*v).child_tags,
            vr(&raw const (*v).child_tags) | e.child_tags,
        );
        vw((&raw mut (*v).ids).cast::<u32>().add(slot), e.id);
        vw(
            (&raw mut (*v).agent).cast::<u32>().add(slot),
            u32::from(e.self_tags & tags::AGENT != 0),
        );
        if vr(&raw const (*v).kind) == 0 {
            vw(&raw mut (*v).kind, kind);
            vw(&raw mut (*v).id, e.id);
        }
    }
}

/// Folds m5 (a `WEB_UNITS` hit) into `v` as [`fold`] does, with no slot.
#[inline(always)]
unsafe fn fold_unit(v: *mut ExecVars, e: CatalogueEntry) {
    // SAFETY: `v` is inside this CPU's work value.
    unsafe {
        vw(
            &raw mut (*v).self_tags,
            vr(&raw const (*v).self_tags) | e.self_tags,
        );
        if e.id == 0 {
            return;
        }
        vw(&raw mut (*v).any_id, 1);
        vw(
            &raw mut (*v).child_tags,
            vr(&raw const (*v).child_tags) | e.child_tags,
        );
        if vr(&raw const (*v).kind) == 0 {
            vw(&raw mut (*v).kind, match_kind::UNIT);
            vw(&raw mut (*v).id, e.id);
        }
    }
}

#[inline(always)]
unsafe fn hit_id(w: *mut ArgvWork, k: usize) -> u32 {
    // SAFETY: callers pass `k < 4`.
    unsafe { vr((&raw const (*w).v.ids).cast::<u32>().add(k)) }
}

/// The gate rows' `child_tags` for every hit with an id (RULING 3).
#[inline(always)]
unsafe fn gates(w: *mut ArgvWork, have: u32) -> u32 {
    // SAFETY: `w` is the per-CPU work value; the key lives inside it.
    let Some(j) = (unsafe { gate_token(w, have) }) else {
        return 0;
    };
    let mut out = 0;
    let mut k = 0;
    while k < 4 {
        // SAFETY: as above; `k < 4`.
        unsafe {
            let id = hit_id(w, k);
            if id != 0 {
                set_gate_key(w, id, j);
                if let Some(g) = CATALOGUE_ARGV.get(&(*w).key) {
                    out |= g.child_tags;
                }
            }
        }
        k += 1;
    }
    out
}

/// True when any of `argv[1..=8]` is an unsafe flag of a hit that sets
/// AGENT.
#[inline(always)]
unsafe fn unsafe_flag(w: *mut ArgvWork, have: u32) -> bool {
    let mut k = 0;
    while k < 4 {
        // SAFETY: `w` is the per-CPU work value; `k < 4`.
        let (id, agent) = unsafe {
            (
                hit_id(w, k),
                vr((&raw const (*w).v.agent).cast::<u32>().add(k)),
            )
        };
        if id != 0 && agent != 0 {
            let mut j: usize = 1;
            while j < crate::argv::NREL {
                if j as u32 >= have {
                    break;
                }
                // SAFETY: the keys live inside the work value.
                if unsafe { set_flag_key(w, id, j) && UNSAFE_FLAGS.get(&(*w).flag).is_some() } {
                    return true;
                }
                j += 1;
            }
        }
        k += 1;
    }
    false
}

/// # Safety
/// Must be called from the `sched_process_exec` BTF tracepoint.
#[inline(always)]
pub unsafe fn on_exec(ctx: &BtfTracePointContext) {
    let Some(c) = ARGV_WORK.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: the tracepoint's arguments; `c` is this CPU's work value.
    unsafe {
        let (w, junk) = (&raw mut (*c).w, &raw mut (*c).junk);
        let old_pid = ctx.arg::<u64>(1) as u32;
        record::<false>(ctx.arg(0), old_pid, null(), ctx.arg(2), w, junk);
    }
    // After another thread's exec the task has the leader's pid. A row the
    // leader left there (its own exec failed) is not this exec's, and
    // `on_recover` must not take it for one.
    let _ = EXEC_SCRATCH.remove(&current_pid());
}

/// Whether the `bprm_execve` with one parameter that has just returned ran a
/// program. It returns 0 to `execveat` with `AT_EXECVE_CHECK` too (Linux
/// 6.14), which only asks whether the kernel would run the file. An exec
/// takes `mm` out of the bprm; that question leaves it there.
///
/// An `mm` that cannot be read is no exec, and `SCRATCH_MISS` says so. Only
/// the count and the recovery hang on this: [`on_exec`] and [`on_committed`]
/// give the tags whatever it says. A kernel without the field in its BTF
/// gets neither program: the loader counts on `begin_new_exec`, which that
/// question does not reach, and has a line in `reasons`.
#[inline(always)]
pub fn ran_a_program(ctx: &FExitContext) -> bool {
    if ctx.arg::<i32>(1) != 0 {
        return false;
    }
    match rd::<u64>(ctx.arg(0), &OFF_BPRM_MM) {
        Some(mm) => mm == 0,
        None => {
            count_drop(drop_idx::SCRATCH_MISS);
            false
        }
    }
}

/// Records the exec that has just succeeded if [`on_exec`] did not run for
/// it. An exec by a thread that was not the leader has its row under the
/// pid it had before, so it is not found here and stays a counted loss.
///
/// # Safety
/// Must be called from the fexit of a `bprm_execve` with one parameter, if
/// [`ran_a_program`].
#[inline(always)]
pub unsafe fn on_recover(ctx: &FExitContext) {
    let pid = current_pid();
    // SAFETY: a plain map lookup; the value is copied out.
    let Some(last) = (unsafe { EXEC_SCRATCH.get(&pid) }).map(|s| s.last) else {
        return;
    };
    let bprm: u64 = ctx.arg(0);
    // The last round is the file now running; any other row is left over.
    if last != file_inode_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0)) {
        return;
    }
    let Some(c) = RECOVER_WORK.get_ptr_mut(0) else {
        return;
    };
    count_x(xcount::EXEC_RECOVERED);
    // SAFETY: the current task as a trusted pointer; `bprm` is freed only
    // after `bprm_execve` has returned to its caller; `c` is this CPU's
    // work value, which no other program uses.
    unsafe {
        let (w, junk) = (&raw mut (*c).w.w, &raw mut (*c).w.junk);
        record::<false>(bpf_get_current_task_btf(), pid, null(), bprm, w, junk);
    }
}

/// The new lineage and the `RawExec` of `task`, which has just executed
/// `bprm`; `old_pid` is the pid that ran the bprm rounds. `EARLY`: it is
/// [`on_committed`] that asks, which writes the lineage only and has the
/// rounds in `early`.
///
/// # Safety
/// `task` must be a trusted task pointer, `w` a map value that only this
/// program run uses, `junk` in a map value, and `early` too if `EARLY`.
///
/// The body runs in phases. Each phase leaves its results in `w.v` /
/// `w.l` (map memory, volatile) and the next reads them back, so the
/// verifier sees only unknown scalars at each boundary and merges the
/// previous phase's paths there. Without this, every optional lookup and
/// failed read doubled the paths through the rest of the program, and the
/// first Task 9 build hit the 1M-instruction limit.
#[inline(always)]
unsafe fn record<const EARLY: bool>(
    task: *mut task_struct,
    old_pid: u32,
    early: *const ExecScratch,
    bprm: u64,
    w: *mut ArgvWork,
    junk: *mut Junk,
) {
    let t = task as u64;

    // SAFETY: `w` is this CPU's work value; every access below stays
    // inside it, and every `v` field is read only with `vr`.
    unsafe {
        let v = &raw mut (*w).v;
        write_bytes(v.cast::<u8>(), 0, size_of::<ExecVars>());

        // Phase 1: the lineage before this exec, the file now running, and
        // the bprm rounds.
        // SAFETY: the caller's `task` is a trusted task pointer.
        match lineage_get(task) {
            Some(p) => {
                (*w).l = *p;
                vw(&raw mut (*v).had, 1);
            }
            None => (*w).l = (*w).zero,
        }
        if !EARLY {
            before_early(task, w);
        }
        let file = rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0);
        vw(&raw mut (*v).file, file);
        let k = file_inode_key(file);
        if k != NO_INODE {
            vw(&raw mut (*v).exe.dev, k.dev);
            vw(&raw mut (*v).exe.ino, k.ino);
        }
        // The scratch is keyed by the pid that ran the bprm rounds: a
        // non-leader thread's exec takes the leader's pid in de_thread.
        let row = if EARLY {
            early
        } else {
            EXEC_SCRATCH.get_ptr(&old_pid).unwrap_or(null())
        };
        if !row.is_null() && (*row).last == k {
            vw(&raw mut (*v).rounds, (*row).rounds);
            vw(&raw mut (*v).argc0, (*row).argc0);
            vw(&raw mut (*v).first.dev, (*row).first.dev);
            vw(&raw mut (*v).first.ino, (*row).first.ino);
        } else if !EARLY {
            // A row that does not end with the file now running lacks a
            // round, or is left from an exec that failed.
            count_drop(drop_idx::SCRATCH_MISS);
        }
        if !EARLY {
            let _ = EXEC_SCRATCH.remove(&old_pid);
        }

        // Phase 2: m1 (script), m2 (exe), class, base, argv bounds.
        let rounds = vr(&raw const (*v).rounds);
        let first = InodeKey {
            dev: vr(&raw const (*v).first.dev),
            ino: vr(&raw const (*v).first.ino),
        };
        // The class is m1's after an interpreter round, else m2's. Set per arm: an
        // `Option` select let the compiler test m1's class on the `None`
        // path too, on a register holding a pointer, which the verifier
        // rejects.
        if rounds > 1
            && let Some(e) = CATALOGUE_INODE.get(&first)
        {
            let e = *e;
            vw(&raw mut (*v).class, e.interp_class);
            fold(v, 0, e, match_kind::SCRIPT);
        }
        let exe = InodeKey {
            dev: vr(&raw const (*v).exe.dev),
            ino: vr(&raw const (*v).exe.ino),
        };
        if let Some(e) = CATALOGUE_INODE.get(&exe) {
            let e = *e;
            // RULING 2: after an interpreter round the class is m1's only.
            // m2 is then the interpreter of a script not in the catalogue,
            // and its rules would read the script's user arguments as
            // `argv[1..]` (review I3); the seed agrees, since its token
            // from `/proc/<pid>/cmdline` is the script path.
            if vr(&raw const (*v).rounds) <= 1 {
                vw(&raw mut (*v).class, e.interp_class);
            }
            fold(v, 1, e, match_kind::EXE);
        }

        let argc = rd::<i32>(bprm, &OFF_BPRM_ARGC).unwrap_or(0);
        let argc = if argc > 0 { argc as u32 } else { 0 };
        vw(&raw mut (*v).argc, argc);
        let argc0 = vr(&raw const (*v).argc0);
        if rounds > 1 && argc0 > 0 && argc > argc0 {
            let b = argc - argc0;
            vw(&raw mut (*v).base, if b > MAX_BASE { MAX_BASE } else { b });
        }
        // The kernel sets the bounds in the `mm` only after `on_committed`.
        // The arguments are there already, from `bprm->p` on, and the walk
        // ends at the last of `argc`.
        let (start, end) = if EARLY {
            (rd::<u64>(bprm, &OFF_BPRM_P).unwrap_or(0), u64::MAX)
        } else {
            let mm = rd::<u64>(t, &OFF_TASK_MM).unwrap_or(0);
            (
                rd::<u64>(mm, &OFF_MM_ARG_START).unwrap_or(0),
                rd::<u64>(mm, &OFF_MM_ARG_END).unwrap_or(0),
            )
        };
        vw(&raw mut (*v).arg_start, start);
        vw(&raw mut (*v).arg_end, end);

        // Phase 3: argv. A walk that stopped short may have missed an
        // unsafe flag, the token or the gate: counted, never silent.
        let cut = read_args(
            w,
            junk,
            vr(&raw const (*v).arg_start),
            vr(&raw const (*v).arg_end),
            vr(&raw const (*v).base),
            vr(&raw const (*v).argc),
        );
        if cut && !EARLY {
            count_drop(drop_idx::ARGV_TRUNCATED);
        }

        // Phase 4: m3, the interpreter's argv token.
        let class = vr(&raw const (*v).class);
        let have = vr(&raw const (*w).have);
        if class != 0
            && let Some(tok) = argv_token(w, class, have)
        {
            set_arg_key(w, class, tok);
            if let Some(e) = CATALOGUE_ARGV.get(&(*w).key) {
                fold(v, 2, *e, match_kind::ARGV);
            }
        }

        // Phase 5: m4, the executable's basename.
        let file = vr(&raw const (*v).file);
        let name = rd::<u64>(file, &OFF_FILE_DENTRY)
            .and_then(|d| rd::<u64>(d, &OFF_DENTRY_NAME))
            .unwrap_or(0);
        if name != 0
            && set_basename_key(w, name)
            && let Some(e) = CATALOGUE_ARGV.get(&(*w).key)
        {
            fold(v, 3, *e, match_kind::BASENAME);
        }

        // Phase 5b: m5, the executable inside a listed systemd unit.
        let exe = InodeKey {
            dev: vr(&raw const (*v).exe.dev),
            ino: vr(&raw const (*v).exe.ino),
        };
        if exe.ino != 0
            && let Some(e) = web_unit(t, exe, &raw mut (*w).unit)
        {
            fold_unit(v, e);
        }

        // Phase 6: tags, child_tags with gate rows, unsafe launch, and the
        // launch guard's exec-time record when the guard is not armed
        // (KW1-c: audit only, from the argv window read above).
        if !EARLY
            && crate::maps::config(config_idx::GUARD_ARMED) == 0
            && let Some((cfg, sel)) = crate::guard::launch_cfg()
        {
            vw(&raw mut (*v).guard_on, 1);
            vw(&raw mut (*v).guard_mode, cfg.mode);
            vw(&raw mut (*v).guard_sel, sel);
        }
        let l = &raw mut (*w).l;
        let have = vr(&raw const (*w).have);
        let self_tags = vr(&raw const (*v).self_tags);
        // WEB_SPAWN: a web runtime's lineage exec'ing a non-runtime image
        // (`tags::web_spawn`, shared with the seed).
        let added = (self_tags & !(*l).tags) | tags::web_spawn((*l).tags, self_tags);
        (*l).tags |= added;
        vw(&raw mut (*v).added, added);
        if vr(&raw const (*v).any_id) != 0 {
            (*l).child_tags = vr(&raw const (*v).child_tags) | gates(w, have);
        }
        // Unattended: no terminal on the task or on any of its 16 nearest
        // ancestors (the walk runs last, only for a flagged agent exec).
        if (vr(&raw const (*v).added) & tags::AGENT != 0 || vr(&raw const (*v).guard_on) != 0)
            && unsafe_flag(w, have)
        {
            let anc = ancestry(t, &raw mut (*w).anc);
            if !anc.tty {
                if vr(&raw const (*v).added) & tags::AGENT != 0 {
                    let a = tags::AGENT_UNSAFE_LAUNCH & !(*l).tags;
                    vw(&raw mut (*v).added, vr(&raw const (*v).added) | a);
                    (*l).tags |= tags::AGENT_UNSAFE_LAUNCH;
                }
                if vr(&raw const (*v).guard_on) != 0 {
                    vw(&raw mut (*v).guard, 1);
                    vw(&raw mut (*v).guard_depth, anc.depth);
                    vw(&raw mut (*v).guard_parent.dev, anc.allowed.dev);
                    vw(&raw mut (*v).guard_parent.ino, anc.allowed.ino);
                    vw(&raw mut (*v).guard_unit, anc.unit);
                }
            }
        }

        // Phase 7: sessions, orphan check, store.
        let tgid = tgid_of(t);
        let start_ns = process_start_ns(t);
        let wanted = (*l).tags | (*l).child_tags;
        if wanted & tags::AGENT != 0 && (*l).agent_session.root_tgid == 0 {
            (*l).agent_session.root_tgid = tgid;
            (*l).agent_session.root_start_ns = start_ns;
        }
        if wanted & tags::PKG_INSTALL != 0 && (*l).pkg_session.root_tgid == 0 {
            (*l).pkg_session.root_tgid = tgid;
            (*l).pkg_session.root_start_ns = start_ns;
        }
        // The runtime master: `WEB_RUNTIME` is never a child tag, and a
        // forked worker or spawn inherits the session already set.
        if (*l).tags & tags::WEB_RUNTIME != 0 && (*l).web_session.root_tgid == 0 {
            (*l).web_session.root_tgid = tgid;
            (*l).web_session.root_start_ns = start_ns;
        }
        let o = orphan_check(t, &mut *l);
        vw(&raw mut (*v).added, vr(&raw const (*v).added) | o);
        if vr(&raw const (*v).had) != 0 || !is_empty(&*l) {
            // After de_thread the exec'ing task leads its group.
            lineage_store(task, &*l);
            if EARLY {
                let _ = LINEAGE_BY_TGID.insert(&tgid, &*l, 0);
            } else {
                mirror(tgid, &*l);
                crate::foreign::on_exec(t, tgid, vr(&raw const (*v).had) != 0);
            }
        }
        if EARLY {
            return;
        }

        // Phase 8: the event.
        emit(w, t, bprm);

        // Phase 9: the launch guard's exec-time record.
        if vr(&raw const (*v).guard) != 0 {
            emit_guard(w, t);
        }
    }
}

/// Reserves and fills the exec-time `RawLaunchGuard` from `w` (phase 6
/// left the inputs in `w.v`; the flag is the key `unsafe_flag` matched).
#[inline(always)]
unsafe fn emit_guard(w: *mut ArgvWork, t: u64) {
    let Some(mut e) = reserve_alert::<RawLaunchGuard>(drop_idx::POLICY_MATCH) else {
        return;
    };
    let r = e.as_mut_ptr();
    // SAFETY: `r` is the zeroed reservation; `w` is this CPU's work value.
    unsafe {
        let v = &raw const (*w).v;
        fill_header(
            &raw mut (*r).hdr,
            KIND_LAUNCH_GUARD,
            size_of::<RawLaunchGuard>(),
            t,
            &(*w).l,
        );
        (*r).effective = crate::guard::EFF_AUDIT;
        (*r).mode = vr(&raw const (*v).guard_mode);
        let mut flags = guard_flag::FLAG_FOUND | guard_flag::ARGV_FROM_EXEC;
        let parent = InodeKey {
            dev: vr(&raw const (*v).guard_parent.dev),
            ino: vr(&raw const (*v).guard_parent.ino),
        };
        if parent.ino != 0 {
            flags |= guard_flag::PARENT_ALLOWED;
            (*r).parent_exe = parent;
        }
        let unit = vr(&raw const (*v).guard_unit);
        if unit != crate::ancestry::NO_UNIT {
            flags |= guard_flag::PARENT_UNIT;
            (*r).unit_idx = unit;
        }
        (*r).flags = flags;
        (*r).depth = vr(&raw const (*v).guard_depth);
        let sel = vr(&raw const (*v).guard_sel) & 1;
        (*r).policy_gen = crate::maps::config(config_idx::POLICY_GEN_A + sel) as u32;
        (*r).exe.dev = vr(&raw const (*v).exe.dev);
        (*r).exe.ino = vr(&raw const (*v).exe.ino);
        let src = (&raw const (*w).flag.value).cast::<u64>();
        let dst = (&raw mut (*r).flag).cast::<u64>();
        let mut k = 0;
        while k < trueroot_common::FLAG_BUF / 8 {
            *dst.add(k) = vr(src.add(k));
            k += 1;
        }
    }
    e.submit(0);
}

/// Reserves and fills `RawExec` from `w`.
#[inline(always)]
unsafe fn emit(w: *mut ArgvWork, t: u64, bprm: u64) {
    let Some(mut e) = reserve::<RawExec>(drop_idx::EXEC) else {
        return;
    };
    let r = e.as_mut_ptr();
    let filename = rd::<u64>(bprm, &OFF_BPRM_FILENAME).unwrap_or(0);
    // The ring wakes the daemon for the record that it waits at, and for none
    // behind that. [`emit_tags`] may have put one there without a wake-up.
    let mut wakeup = 0;
    // SAFETY: `r` is the zeroed reservation; reads are bounded by the
    // destination sizes; `w` is this CPU's work value.
    unsafe {
        let v = &raw const (*w).v;
        fill_header(
            &raw mut (*r).hdr,
            KIND_EXEC,
            size_of::<RawExec>(),
            t,
            &(*w).l,
        );
        (*r).exe.dev = vr(&raw const (*v).exe.dev);
        (*r).exe.ino = vr(&raw const (*v).exe.ino);
        (*r).tags_added = vr(&raw const (*v).added);
        (*r).match_kind = vr(&raw const (*v).kind);
        (*r).catalogue_id = vr(&raw const (*v).id);
        if has_origin((*r).tags_added, (*r).catalogue_id) {
            wakeup = BPF_RB_FORCE_WAKEUP;
        }
        (*r).argc = vr(&raw const (*v).argc);
        ((*r).loginuid, (*r).sessionid) = login_of(t);
        bpf_probe_read_kernel_str((&raw mut (*r).path).cast(), PATH_LEN, filename as *const _);
        if vr(&raw const (*v).rounds) > 1 {
            (*r).script.dev = vr(&raw const (*v).first.dev);
            (*r).script.ino = vr(&raw const (*v).first.ino);
            bpf_probe_read_kernel_str(
                (&raw mut (*r).script_path).cast(),
                PATH_LEN,
                filename as *const _,
            );
        }
        let arg_start = vr(&raw const (*v).arg_start);
        let arg_end = vr(&raw const (*v).arg_end);
        if arg_end > arg_start {
            let n = arg_end - arg_start;
            let n = if n > ARGS_LEN { ARGS_LEN } else { n };
            let n = core::ptr::read_volatile(&n) & 1023;
            if n <= ARGS_LEN {
                bpf_probe_read_user((&raw mut (*r).args).cast(), n as u32, arg_start as *const _);
            }
        }
    }
    e.submit(wakeup.into());
}
