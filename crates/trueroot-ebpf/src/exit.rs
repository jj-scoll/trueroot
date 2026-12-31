//! `tp_btf/sched_process_exit(p)`: one `RawExit` per process, at
//! thread-group death (context RULING 6), then the process's
//! `LINEAGE_BY_TGID` and `FOREIGN_CODE` rows are deleted. Task storage is
//! freed with the task.
//!
//! `do_exit` decrements `signal->live` before this tracepoint fires, so
//! `live == 0` means the exiting thread is the group's last (true on 5.14
//! as on current kernels).

use aya_ebpf::{
    bindings::{BPF_RB_FORCE_WAKEUP, task_struct},
    programs::BtfTracePointContext,
};
use trueroot_common::{KIND_EXIT, RawExit, drop_idx};

use crate::events::{fill_header, reserve};
use crate::exec::unrecorded;
use crate::lineage::{EMPTY, lineage_get};
use crate::maps::{FOREIGN_CODE, LINEAGE_BY_TGID};
use crate::offsets::{OFF_SIGNAL_LIVE, OFF_TASK_EXIT_CODE, OFF_TASK_SIGNAL, rd, tgid_of};

/// # Safety
/// Must be called from the `sched_process_exit` BTF tracepoint.
#[inline(always)]
pub unsafe fn on_exit(ctx: &BtfTracePointContext) {
    let task: *mut task_struct = ctx.arg(0);
    let t = task as u64;
    let Some(signal) = rd::<u64>(t, &OFF_TASK_SIGNAL) else {
        return;
    };
    if rd::<i32>(signal, &OFF_SIGNAL_LIVE) != Some(0) {
        return;
    }
    // SAFETY: tracepoint arguments are trusted task pointers.
    let l = unsafe { lineage_get(task) }.map_or(EMPTY, |p| unsafe { *p });
    if let Some(mut e) = reserve::<RawExit>(drop_idx::EXIT) {
        let r = e.as_mut_ptr();
        // SAFETY: `r` is the zeroed reservation.
        unsafe {
            fill_header(&raw mut (*r).hdr, KIND_EXIT, size_of::<RawExit>(), t, &l);
            (*r).exit_code = rd::<i32>(t, &OFF_TASK_EXIT_CODE).unwrap_or(0);
        }
        // The record of its exec would have woken the daemon.
        // SAFETY: as above.
        let wakeup = if unsafe { unrecorded(task) } {
            BPF_RB_FORCE_WAKEUP
        } else {
            0
        };
        e.submit(wakeup.into());
    }
    let tgid = tgid_of(t);
    let _ = LINEAGE_BY_TGID.remove(&tgid);
    let _ = FOREIGN_CODE.remove(&tgid);
}
