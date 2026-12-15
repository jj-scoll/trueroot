//! `trueroot_rfork`: the response group's fork deny (W5 Task 10).
//!
//! While a session carries a live mark in `RESP_SESSIONS`, a member that
//! tries to create a task (fork, vfork, clone, a thread) is refused with
//! `-EPERM`, and for a doom mark it is sent SIGKILL as well. The member set
//! of a session that is being killed or frozen can then only shrink.
//!
//! The program sits on every task creation on the host, so every path that
//! is not "this task's session has a live mark" returns 0: no mark exists,
//! the caller has no lineage or no agent session, its session has no row,
//! the row's mode is not one this program knows, its tag filter leaves the
//! caller out, or its lease is over. It does not read the heartbeat or the
//! enforce switch (W5 plan Decision 3): a doom mark keeps working after the
//! daemon dies, and is bounded by its own lease and by the watchdog
//! removing the links.

use aya_ebpf::helpers::generated::{
    bpf_get_current_task_btf, bpf_ktime_get_boot_ns, bpf_send_signal,
};
use trueroot_common::{RESP_MODE_DOOM, RESP_MODE_HOLD};

use crate::lineage::lineage_get;
use crate::maps::{RESP_ACTIVE, RESP_SESSIONS};

const EPERM: i32 = 1;
const SIGKILL: u32 = 9;

/// The verdict on the current task creating a task.
///
/// # Safety
/// Must run in an LSM program.
#[inline(always)]
pub unsafe fn on_task_alloc() -> i32 {
    // The idle path: one array read while no mark exists.
    if RESP_ACTIVE.get(0).copied().unwrap_or(0) == 0 {
        return 0;
    }
    // SAFETY: no arguments; LSM programs may call it.
    let task = unsafe { bpf_get_current_task_btf() };
    // SAFETY: a `bpf_get_current_task_btf` pointer, as `lineage_get` needs.
    let Some(l) = (unsafe { lineage_get(task) }) else {
        return 0;
    };
    // SAFETY: a non-null storage or map value, valid for this program run.
    let (session, tags) = unsafe { ((*l).agent_session, (*l).tags) };
    if session.root_tgid == 0 {
        return 0;
    }
    let Some(mark) = RESP_SESSIONS.get_ptr_mut(&session) else {
        return 0;
    };
    // SAFETY: a non-null map value, valid for this program run.
    let (mode, filter, until) =
        unsafe { ((*mark).mode, (*mark).tag_filter, (*mark).until_boot_ns) };
    if mode != RESP_MODE_DOOM && mode != RESP_MODE_HOLD {
        return 0;
    }
    if filter != 0 && tags & filter == 0 {
        return 0;
    }
    // SAFETY: no arguments.
    if unsafe { bpf_ktime_get_boot_ns() } > until {
        return 0;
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
    -EPERM
}
