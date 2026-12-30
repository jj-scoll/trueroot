//! `tp_btf/sched_process_fork(parent, child)`: lineage inheritance.
//!
//! - A new process gets `tags = parent.tags | parent.child_tags`; its
//!   `child_tags`, `orphan_of` and sessions are copied, and
//!   `parent_tgid_at_fork` is the parent's tgid. It is a thread-group
//!   leader, so it is mirrored into `LINEAGE_BY_TGID`.
//! - A new thread (the hook fires for `CLONE_THREAD` too) is a copy of the
//!   forking thread: same process, same lineage, no mirror write.
//! - Before either, the orphan check runs on the parent, so a reparented
//!   subshell marks itself (and therefore its children) `ORPHAN_OF`.
//!
//! - A new process is reported to userspace as a `RawFork` (header only:
//!   the child's identity, current parent and inherited lineage), so a
//!   process that never execs still has a cache entry (RULING 10).
//!
//! - A new process gets its parent's `FOREIGN_CODE` row, for its own `mm`,
//!   or none when the parent has none.
//!
//! A parent without lineage is left alone: the child gets none either, nor
//! what an earlier process with its pid left in `LINEAGE_BY_TGID`.
//! While the daemon seeds, that fork is recorded (`record_for_seeding`).

use core::ptr;

use aya_ebpf::{
    bindings::{BPF_NOEXIST, task_struct},
    helpers::generated::bpf_task_storage_get,
    programs::BtfTracePointContext,
};
use trueroot_common::{KIND_FORK, RawFork, SessionRef, TaskLineage, drop_idx, seed_ctl};

use crate::events::{add_one, count_drop, fill_header, reserve};
use crate::foreign;
use crate::lineage::{EMPTY, is_empty, lineage_get, lineage_store, mirror, orphan_check};
use crate::maps::{LINEAGE_BY_TGID, SEED_CTL, SEED_FORKS, TASK_LINEAGE};
use crate::offsets::{OFF_TASK_PID, OFF_TASK_REAL_PARENT, process_start_ns, rd, tgid_of};

/// The kernel's `EEXIST`.
const EEXIST: i32 = 17;

/// # Safety
/// Must be called from the `sched_process_fork` BTF tracepoint.
#[inline(always)]
pub unsafe fn on_fork(ctx: &BtfTracePointContext) {
    let parent: *mut task_struct = ctx.arg(0);
    let child: *mut task_struct = ctx.arg(1);
    record_for_seeding(parent as u64, child as u64);
    // SAFETY: tracepoint arguments are trusted task pointers; lineage_get
    // returns a valid map value pointer.
    let mut p = unsafe { lineage_get(parent) }.map_or(EMPTY, |p| unsafe { *p });
    let (pt, ct) = (parent as u64, child as u64);
    let p_tgid = tgid_of(pt);
    if is_empty(&p) {
        let c_tgid = tgid_of(ct);
        if c_tgid != p_tgid {
            // SAFETY: a tracepoint argument is a trusted task pointer.
            unsafe { drop_stale_row(child, c_tgid) };
        }
        return;
    }
    if orphan_check(pt, &mut p) != 0 {
        // SAFETY: as above.
        unsafe { lineage_store(parent, &p) };
        if rd::<i32>(pt, &OFF_TASK_PID).unwrap_or(0) as u32 == p_tgid {
            mirror(p_tgid, &p);
        }
    }
    let c_tgid = tgid_of(ct);
    let mut c = p;
    if c_tgid != p_tgid {
        c.tags = p.tags | p.child_tags;
        c.parent_tgid_at_fork = p_tgid;
    }
    // SAFETY: as above.
    unsafe { lineage_store(child, &c) };
    if c_tgid != p_tgid {
        mirror(c_tgid, &c);
        foreign::on_fork(pt, p_tgid, ct, c_tgid);
        emit(ct, &c);
    }
}

/// Removes the row of the last process with the new process's pid, for which
/// the exit program did not run.
///
/// The row can also be the child's own: `/proc` lists the child before this
/// program runs, and the record of the fork names it, so seeding may have
/// written it. Seeding writes the child's task storage first. A row that was
/// removed here therefore has its value there, and is written again; not over
/// a row that seeding wrote since, which is at least as new.
///
/// Only task storage is read, not [`lineage_get`]: its fallback is the map
/// itself, where a row found now can be the last process's, written late.
///
/// # Safety
/// As for [`lineage_get`].
#[inline(always)]
unsafe fn drop_stale_row(child: *mut task_struct, c_tgid: u32) {
    let _ = LINEAGE_BY_TGID.remove(&c_tgid);
    // SAFETY: per the function contract; a non-null result is a valid map
    // value for the program run.
    let l = unsafe { bpf_task_storage_get(TASK_LINEAGE.as_ptr(), child, ptr::null_mut(), 0) }
        .cast::<TaskLineage>();
    if !l.is_null()
        && let Err(e) = LINEAGE_BY_TGID.insert(&c_tgid, unsafe { &*l }, BPF_NOEXIST.into())
        && e != -EEXIST
    {
        count_drop(drop_idx::TGID_MAP_FULL);
    }
}

/// While the daemon seeds, every fork is recorded, whatever the parent
/// holds. This comes before the lookup of the parent's lineage: a child that
/// gets none because its parent was not seeded yet is then on record by the
/// time the parent is. The parent's own parent is recorded too: a parent
/// that exits before the daemon reads it would leave no other trace of it.
#[inline(always)]
fn record_for_seeding(parent: u64, child: u64) {
    if SEED_CTL.get(seed_ctl::ON).copied().unwrap_or(0) == 0 {
        return;
    }
    let (p, c) = (process(parent), process(child));
    if p.root_tgid == c.root_tgid {
        return;
    }
    let up = process(rd::<u64>(parent, &OFF_TASK_REAL_PARENT).unwrap_or(0));
    if SEED_FORKS.insert(&c, &[p, up], 0).is_ok() {
        return;
    }
    if let Some(lost) = SEED_CTL.get_ptr_mut(seed_ctl::LOST) {
        // SAFETY: `lost` is a valid, aligned map value for the program run.
        unsafe { add_one(lost) };
    }
}

#[inline(always)]
fn process(task: u64) -> SessionRef {
    SessionRef {
        root_tgid: tgid_of(task),
        _pad: 0,
        root_start_ns: process_start_ns(task),
    }
}

/// `RawFork` for a new process (context RULING 10): userspace needs it to
/// know a process that forks but never execs. Only processes forked from a
/// parent with lineage get one, so the volume is bounded by tagged trees.
#[inline(always)]
fn emit(child: u64, l: &TaskLineage) {
    let Some(mut e) = reserve::<RawFork>(drop_idx::FORK) else {
        return;
    };
    // SAFETY: `e` is a zeroed reservation of a `RawFork`.
    unsafe {
        fill_header(
            &raw mut (*e.as_mut_ptr()).hdr,
            KIND_FORK,
            size_of::<RawFork>(),
            child,
            l,
        );
    }
    e.submit(0);
}
