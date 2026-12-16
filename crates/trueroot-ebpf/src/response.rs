//! `trueroot_rfork`: the response group's program on `task_alloc` (W5
//! Task 10). It does two things for a task that is creating a task.
//!
//! **Deny.** While a session carries a live mark in `RESP_SESSIONS`, a
//! member that tries to create a task (fork, vfork, clone, a thread) is
//! refused with `-EPERM`, and for a doom mark it is sent SIGKILL as well.
//! The member set of a session that is being killed or frozen can then
//! only shrink.
//!
//! **Inherit.** A creation that is let through gives the new task its
//! lineage here, in its task storage. `trueroot_fork` does the same on
//! `sched_process_fork`, but the kernel skips a tracing program that is
//! already running on the CPU (it was preempted mid-run), so under a fork
//! storm on a preemptible kernel some children got no lineage from it and
//! left the session: nothing could list, refuse or kill them. The kernel
//! does not skip an LSM program that way from mainline 6.2 on, in the 6.1
//! stable series from 6.1.56 at the latest, and in CentOS Stream 9; an
//! older 6.1 can, and then the creation is allowed and only
//! `trueroot_fork` is left to write the lineage.
//!
//! A creation that fails after this hook (the cgroup's task limit, a
//! pending signal, no pid) frees what was written: the kernel's error path
//! calls `security_task_free`, and the BPF LSM's `task_free` hook is
//! `bpf_task_storage_free` (`response_failed_fork_frees_storage`).
//!
//! The program sits on every task creation on the host, so every path that
//! is not "this task's session has a live mark" returns 0: the caller has
//! no lineage in its task storage or no agent session, no mark exists, its
//! session has no row, the row's mode is not one this program knows, its
//! tag filter leaves the caller out, or its lease is over. Membership is
//! read from task storage only, never from `LINEAGE_BY_TGID`: that row is
//! keyed by a number the kernel reuses, and a deny must not follow a row an
//! earlier process left behind. It does not read the heartbeat or the
//! enforce switch (W5 plan Decision 3): a doom mark keeps working after the
//! daemon dies, and is bounded by its own lease and by the watchdog
//! removing the links.

use core::ptr;

use aya_ebpf::bindings::task_struct;
use aya_ebpf::helpers::generated::{
    bpf_get_current_task_btf, bpf_ktime_get_boot_ns, bpf_send_signal, bpf_task_storage_get,
};
use trueroot_common::{RESP_MODE_DOOM, RESP_MODE_HOLD, TaskLineage};

use crate::lineage::{is_empty, lineage_store};
use crate::maps::{RESP_ACTIVE, RESP_SESSIONS, TASK_LINEAGE};
use crate::offsets::tgid_of;

const EPERM: i32 = 1;
const SIGKILL: u32 = 9;
const CLONE_THREAD: u64 = 0x0001_0000;

/// The verdict on the current task creating `child`.
///
/// # Safety
/// Must run in an LSM program on `task_alloc`, with its two arguments.
#[inline(always)]
pub unsafe fn on_task_alloc(child: *mut task_struct, clone_flags: u64) -> i32 {
    // SAFETY: no arguments; LSM programs may call it.
    let task = unsafe { bpf_get_current_task_btf() };
    // The idle path: one task storage lookup for a caller without lineage.
    // SAFETY: a `bpf_get_current_task_btf` pointer; flags 0 only looks up.
    let l = unsafe { bpf_task_storage_get(TASK_LINEAGE.as_ptr(), task, ptr::null_mut(), 0) }
        .cast::<TaskLineage>();
    if l.is_null() {
        return 0;
    }
    // SAFETY: a non-null storage value, valid for this program run.
    let p = unsafe { *l };
    if is_empty(&p) {
        return 0;
    }
    if denied(&p) {
        return -EPERM;
    }
    let mut c = p;
    if clone_flags & CLONE_THREAD == 0 {
        // As `fork::on_fork` for a new process.
        c.tags = p.tags | p.child_tags;
        c.parent_tgid_at_fork = tgid_of(task as u64);
    }
    // SAFETY: the hook's task argument, a BTF `task_struct` pointer.
    unsafe { lineage_store(child, &c) };
    0
}

/// Whether a live mark refuses a caller with lineage `l`; counts the
/// refusal and, for a doom mark, signals the caller.
#[inline(always)]
fn denied(l: &TaskLineage) -> bool {
    if RESP_ACTIVE.get(0).copied().unwrap_or(0) == 0 {
        return false;
    }
    let (session, tags) = (l.agent_session, l.tags);
    if session.root_tgid == 0 {
        return false;
    }
    let Some(mark) = RESP_SESSIONS.get_ptr_mut(&session) else {
        return false;
    };
    // SAFETY: a non-null map value, valid for this program run.
    let (mode, filter, until) =
        unsafe { ((*mark).mode, (*mark).tag_filter, (*mark).until_boot_ns) };
    if mode != RESP_MODE_DOOM && mode != RESP_MODE_HOLD {
        return false;
    }
    if filter != 0 && tags & filter == 0 {
        return false;
    }
    // SAFETY: no arguments.
    if unsafe { bpf_ktime_get_boot_ns() } > until {
        return false;
    }
    // Plain adds, as every counter in this object: two members refused on
    // two CPUs at once can count as one. The counters are reported, never
    // decided on.
    // SAFETY: the map value, as above.
    unsafe { (*mark).denied_forks += 1 };
    if mode == RESP_MODE_DOOM {
        // SAFETY: a plain helper call; it signals the current thread group.
        if unsafe { bpf_send_signal(SIGKILL) } == 0 {
            // SAFETY: the map value, as above.
            unsafe { (*mark).self_kills += 1 };
        }
    }
    true
}
