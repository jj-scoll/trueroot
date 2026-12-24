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
//! - A new process of a parent marked in `FOREIGN_CODE` is marked too.
//!
//! A parent without lineage is left alone: the child gets none either.

use aya_ebpf::{bindings::task_struct, programs::BtfTracePointContext};
use trueroot_common::{KIND_FORK, RawFork, TaskLineage, drop_idx};

use crate::events::{fill_header, reserve};
use crate::foreign;
use crate::lineage::{is_empty, lineage_get, lineage_store, mirror, orphan_check};
use crate::offsets::{OFF_TASK_PID, rd, tgid_of};

/// # Safety
/// Must be called from the `sched_process_fork` BTF tracepoint.
#[inline(always)]
pub unsafe fn on_fork(ctx: &BtfTracePointContext) {
    let parent: *mut task_struct = ctx.arg(0);
    let child: *mut task_struct = ctx.arg(1);
    // SAFETY: tracepoint arguments are trusted task pointers.
    let Some(pp) = (unsafe { lineage_get(parent) }) else {
        return;
    };
    // SAFETY: lineage_get returns a valid map value pointer.
    let mut p = unsafe { *pp };
    if is_empty(&p) {
        return;
    }
    let (pt, ct) = (parent as u64, child as u64);
    let p_tgid = tgid_of(pt);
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
