//! Lineage for a new task at `task_alloc`: what `trueroot_rfork`
//! (`response.rs`) does for a creation it lets through, and all that
//! `trueroot_ifork` and its fentry twin `trueroot_iforkf` do.
//!
//! `trueroot_fork` writes a child's lineage on `sched_process_fork`, but
//! the kernel skips a tracing program that is already running on the CPU
//! (it was preempted mid-run), and a child it is skipped for has left its
//! session. A program on `task_alloc` writes the lineage first, so the
//! fork program then only has to repeat it.
//!
//! The inherit-only programs exist for the hosts where `trueroot_rfork` is
//! not attached. They read the caller's task storage and write the
//! child's: no mark map, no counter, no signal, no verdict. The loader
//! attaches at most one program on `task_alloc` (`inherit.task_alloc` in
//! `loader.rs`): `trueroot_rfork`, else `trueroot_ifork`, else the twin.
//!
//! - `trueroot_ifork` is an LSM program, which the kernel does not skip
//!   (mainline 6.2 on; `response.rs` has the older kernels).
//! - `trueroot_iforkf` is an fentry on `security_task_alloc`, for a host
//!   without the BPF LSM. An fentry is a tracing program: the kernel can
//!   skip it exactly as it skips `trueroot_fork`. The two are counted
//!   apart, so a child is lost only when both are skipped for it.
//!
//! `task_alloc` runs before the new task has a pid (`copy_process` calls
//! `alloc_pid` later), so nothing here writes a `LINEAGE_BY_TGID` row or a
//! fork event: a child the fork program was skipped for has its task
//! storage and nothing else.
//!
//! A creation that fails after the hook frees what was written. With the
//! BPF LSM the error path's `security_task_free` does it; without it,
//! `free_task` does from Linux 6.4 on, and the loader does not attach the
//! twin to an older kernel.

use core::ptr;

use aya_ebpf::bindings::task_struct;
use aya_ebpf::helpers::generated::{bpf_get_current_task_btf, bpf_task_storage_get};
use trueroot_common::TaskLineage;

use crate::lineage::{is_empty, lineage_store};
use crate::maps::TASK_LINEAGE;
use crate::offsets::tgid_of;

const CLONE_THREAD: u64 = 0x0001_0000;

/// The current task and its lineage, when its task storage holds any.
/// One task storage lookup, which is all a caller without lineage costs.
/// Never `LINEAGE_BY_TGID`: that row is keyed by a number the kernel
/// reuses.
#[inline(always)]
pub fn caller() -> Option<(*mut task_struct, TaskLineage)> {
    // SAFETY: no arguments; LSM and tracing programs may call it.
    let task = unsafe { bpf_get_current_task_btf() };
    // SAFETY: a `bpf_get_current_task_btf` pointer; flags 0 only looks up.
    let l = unsafe { bpf_task_storage_get(TASK_LINEAGE.as_ptr(), task, ptr::null_mut(), 0) }
        .cast::<TaskLineage>();
    if l.is_null() {
        return None;
    }
    // SAFETY: a non-null storage value, valid for this program run.
    let p = unsafe { *l };
    (!is_empty(&p)).then_some((task, p))
}

/// Gives `child`, which `task` (lineage `p`) is creating with
/// `clone_flags`, its lineage: as `fork::on_fork`, a copy for a thread and
/// the inherited tags and the parent's tgid for a process.
///
/// # Safety
/// `child` must be the task argument of `task_alloc` or of
/// `security_task_alloc`.
#[inline(always)]
pub unsafe fn store_child(
    task: *mut task_struct,
    child: *mut task_struct,
    clone_flags: u64,
    p: &TaskLineage,
) {
    let mut c = *p;
    if clone_flags & CLONE_THREAD == 0 {
        c.tags = p.tags | p.child_tags;
        c.parent_tgid_at_fork = tgid_of(task as u64);
    }
    // SAFETY: per the function contract, a BTF `task_struct` pointer.
    unsafe { lineage_store(child, &c) };
}

/// The inherit-only programs: lineage for `child`, and always 0.
///
/// # Safety
/// Must run in an LSM program on `task_alloc` or an fentry on
/// `security_task_alloc`, with its two arguments.
#[inline(always)]
pub unsafe fn on_task_alloc(child: *mut task_struct, clone_flags: u64) -> i32 {
    if let Some((task, p)) = caller() {
        // SAFETY: per the function contract.
        unsafe { store_child(task, child, clone_flags, &p) };
    }
    0
}
