//! Per-task lineage: BPF task storage, with `LINEAGE_BY_TGID` as the
//! process-level mirror.
//!
//! Task storage is usable at every tier (spike 0.3, `docs/spikes/taskstorage.md`:
//! RHEL 5.14, Debian 6.1, Fedora 7.2), so it is the primary store. The mirror
//! exists for cgroup programs (W4), which have no task, and as the fallback
//! for a thread userspace could not seed (`pidfd_open` only takes a
//! thread-group leader before Linux 6.9).
//!
//! Only non-empty lineage is stored: a process with no tags, no child tags
//! and no orphan bits needs no row, and storing one for every task on the
//! host would fill the 65 536-row mirror with zeros.

use core::ptr;

use aya_ebpf::{bindings::task_struct, helpers::generated::bpf_task_storage_get};
use trueroot_common::{SessionRef, TaskLineage, drop_idx, tags};

use crate::events::count_drop;
use crate::maps::{LINEAGE_BY_TGID, TASK_LINEAGE};
use crate::offsets::{parent_tgid_of, tgid_of};

/// Tags an orphaned process keeps a record of in `orphan_of`. The web tags
/// are kept so a detached payload names the runtime it came from, and
/// `HANDOFF` so an orphan whose parent held it with another tag names it.
pub const ORPHAN_TRACKED: u32 = tags::AGENT
    | tags::PKG_INSTALL
    | tags::AGENT_UNSAFE_LAUNCH
    | tags::WEB_RUNTIME
    | tags::WEB_SPAWN
    | tags::HANDOFF;

/// `BPF_LOCAL_STORAGE_GET_F_CREATE`.
pub const F_CREATE: u64 = 1;

pub const EMPTY: TaskLineage = TaskLineage {
    tags: 0,
    orphan_of: 0,
    child_tags: 0,
    parent_tgid_at_fork: 0,
    agent_session: SessionRef {
        root_tgid: 0,
        _pad: 0,
        root_start_ns: 0,
    },
    pkg_session: SessionRef {
        root_tgid: 0,
        _pad: 0,
        root_start_ns: 0,
    },
    web_session: SessionRef {
        root_tgid: 0,
        _pad: 0,
        root_start_ns: 0,
    },
};

#[inline(always)]
pub fn is_empty(l: &TaskLineage) -> bool {
    l.tags | l.child_tags | l.orphan_of == 0
}

/// The task's lineage: its task storage, else its process's
/// `LINEAGE_BY_TGID` row. Never creates anything.
///
/// # Safety
/// `task` must be a BTF `task_struct` pointer the verifier accepts for
/// `bpf_task_storage_get` (a tracing program argument or
/// `bpf_get_current_task_btf()`).
#[inline(always)]
pub unsafe fn lineage_get(task: *mut task_struct) -> Option<*mut TaskLineage> {
    // SAFETY: per the function contract; a null value with flags 0 only looks up.
    let p = unsafe { bpf_task_storage_get(TASK_LINEAGE.as_ptr(), task, ptr::null_mut(), 0) };
    if !p.is_null() {
        return Some(p.cast());
    }
    let tgid = tgid_of(task as u64);
    LINEAGE_BY_TGID.get_ptr_mut(&tgid)
}

/// Writes `l` to the task's storage, creating it if needed.
///
/// # Safety
/// As for [`lineage_get`].
#[inline(always)]
pub unsafe fn lineage_store(task: *mut task_struct, l: &TaskLineage) {
    // SAFETY: per the function contract.
    let p = unsafe { bpf_task_storage_get(TASK_LINEAGE.as_ptr(), task, ptr::null_mut(), F_CREATE) }
        .cast::<TaskLineage>();
    if !p.is_null() {
        // SAFETY: a non-null result points at this task's value.
        unsafe { *p = *l };
    }
}

/// Mirrors a process's lineage into `LINEAGE_BY_TGID`. A failed insert
/// (the map is full) is counted in `DROPS[TGID_MAP_FULL]`.
#[inline(always)]
pub fn mirror(tgid: u32, l: &TaskLineage) {
    if LINEAGE_BY_TGID.insert(&tgid, l, 0).is_err() {
        count_drop(drop_idx::TGID_MAP_FULL);
    }
}

/// The orphan check: a process holding an `ORPHAN_TRIGGER` tag (any tag but
/// `WEB_RUNTIME`) whose current parent is not the one it was forked from
/// has been reparented (to init or a subreaper) after its parent exited. Records the tracked tags in `orphan_of` and sets
/// `ORPHAN_OF`; returns the tag bits this call added.
///
/// A lineage without a fork-time parent (created at exec) gets the current
/// parent recorded instead, so its later reparenting is still seen.
#[inline(always)]
pub fn orphan_check(task: u64, l: &mut TaskLineage) -> u32 {
    if l.tags == 0 && l.child_tags == 0 {
        return 0;
    }
    let parent = parent_tgid_of(task);
    if l.parent_tgid_at_fork == 0 {
        l.parent_tgid_at_fork = parent;
        return 0;
    }
    // A web runtime that daemonises is reparented by design: WEB_RUNTIME
    // alone does not trigger (`tags::ORPHAN_TRIGGER`).
    if l.tags & tags::ORPHAN_TRIGGER == 0 || parent == l.parent_tgid_at_fork {
        return 0;
    }
    l.orphan_of |= l.tags & ORPHAN_TRACKED;
    let added = tags::ORPHAN_OF & !l.tags;
    l.tags |= tags::ORPHAN_OF;
    added
}
