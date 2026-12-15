//! `trueroot_iter`: the response task iterator (W5 Task 8). Loaded only on
//! demand, by the response thread, never by the daemon's attach path.
//!
//! For every task with a lineage whose agent session is not zero it writes
//! one `IterTaskRec` (one per thread) to the iterator's seq file.

use core::{ffi::c_void, mem::size_of, ptr};

use aya_ebpf::bindings::{seq_file, task_struct};
use aya_ebpf::helpers::generated::bpf_seq_write;
use trueroot_common::IterTaskRec;

use crate::lineage::lineage_get;
use crate::offsets::{OFF_TASK_PID, process_start_ns, rd, tgid_of};

/// `struct bpf_iter_meta` (include/linux/bpf.h): `seq` is the first member.
#[repr(C)]
pub struct IterMeta {
    pub seq: *mut seq_file,
    pub session_id: u64,
    pub seq_num: u64,
}

/// `struct bpf_iter__task` (kernel/bpf/task_iter.c): `meta` at 0, `task`
/// at 8. The loader checks the kernel's BTF says so before loading.
#[repr(C)]
pub struct IterTaskCtx {
    pub meta: *mut IterMeta,
    pub task: *mut task_struct,
}

/// # Safety
/// `ctx` is the `iter/task` program context.
#[inline(always)]
pub unsafe fn on_task(ctx: *mut IterTaskCtx) -> i32 {
    // SAFETY: both loads are context reads.
    let (meta, task) = unsafe { ((*ctx).meta, (*ctx).task) };
    // The last call of a pass has no task.
    if task.is_null() {
        return 0;
    }
    // SAFETY: task is the context's non-null BTF task pointer, which
    // bpf_task_storage_get accepts (spike S2).
    let Some(l) = (unsafe { lineage_get(task) }) else {
        return 0;
    };
    // SAFETY: a non-null storage or map value.
    let session = unsafe { (*l).agent_session };
    if session.root_tgid == 0 {
        return 0;
    }
    let t = task as u64;
    let rec = IterTaskRec {
        tgid: tgid_of(t),
        pid: rd::<i32>(t, &OFF_TASK_PID).unwrap_or(0) as u32,
        start_ns: process_start_ns(t),
        session,
    };
    // SAFETY: meta is the context's BTF pointer; seq is its first member;
    // rec is a live, fully initialised stack value. A failed write (the
    // buffer is full) makes the kernel show this task again on the next
    // read, so nothing is lost.
    unsafe {
        bpf_seq_write(
            (*meta).seq,
            ptr::from_ref(&rec).cast::<c_void>(),
            size_of::<IterTaskRec>() as u32,
        );
    }
    0
}
