//! Whether a person is at a terminal above a task: the task and at most
//! [`MAX_ANCESTORS`] of its `real_parent` ancestors are checked for a
//! controlling terminal (`signal->tty`). The same walk finds the first of
//! them whose executable (`mm->exe_file`) is in the live policy set's
//! `LAUNCH_PARENTS` (the launch guard's `parent_allow`). When none is, the
//! task's own cgroup v2 path is checked against `LAUNCH_UNITS` (a
//! `parent_allow` by systemd unit, K2 6(b)): the leaf and each cgroup above
//! it, at most [`MAX_CGROUP_DEPTH`] names. A path with a `user.slice`
//! component never matches, since any user can start a user unit of any
//! name; neither does a path deeper than the bound.
//!
//! The walk's cursor lives in memory the caller passes ([`AncestryState`])
//! and is read back volatile each round, the phase-boundary pattern of
//! `on_exec`: the verifier sees an unknown scalar at the top of every
//! round and merges the rounds instead of multiplying them. The exec
//! program passes part of its per-CPU `ARGV_WORK` value; a hook that can be
//! preempted must pass memory that is not per-CPU.

use aya_ebpf::helpers::generated::bpf_probe_read_kernel_str;
use trueroot_common::{CatalogueEntry, InodeKey, UNIT_BUF, UnitKey, WebUnitKey, drop_idx};

use crate::argv::{vr, vw};
use crate::events::count_drop;
use crate::maps::{
    LAUNCH_PARENTS_A, LAUNCH_PARENTS_B, LAUNCH_UNITS_A, LAUNCH_UNITS_B, POLICY_SEL, WEB_UNITS,
};
use crate::offsets::{
    NO_INODE, OFF_CGROUP_KN, OFF_CSS_SET_DFL_CGRP, OFF_KN_NAME, OFF_KN_PARENT, OFF_MM_EXE_FILE,
    OFF_SIGNAL_TTY, OFF_TASK_CGROUPS, OFF_TASK_MM, OFF_TASK_REAL_PARENT, OFF_TASK_SIGNAL,
    file_inode_key, rd,
};

/// Ancestors checked beyond the task itself.
pub const MAX_ANCESTORS: u32 = 16;
/// cgroup names checked, the task's own first. systemd's deepest common
/// path, `user.slice/user-N.slice/user@N.service/app.slice/x.service`, is 5.
pub const MAX_CGROUP_DEPTH: u32 = 8;
/// [`Ancestry::unit`] when no `LAUNCH_UNITS` unit matched.
pub const NO_UNIT: u32 = u32::MAX;
/// `b"user.slice\0"` as the two little-endian words of a zero-padded key.
const USER_SLICE: [u64; 2] = [
    u64::from_le_bytes(*b"user.sli"),
    u64::from_le_bytes(*b"ce\0\0\0\0\0\0"),
];

/// Scratch of one [`ancestry`] walk. Any contents on entry.
#[repr(C)]
pub struct AncestryState {
    pub task: u64,
    pub tty: u32,
    pub truncated: u32,
    pub depth: u32,
    /// `POLICY_SEL[0]`, read once per walk.
    pub sel: u32,
    /// The allowlisted executable found so far; `NO_INODE` for none.
    pub allowed: InodeKey,
    /// The cgroup walk's cursor (`struct kernfs_node *`).
    pub kn: u64,
    /// The `LAUNCH_UNITS` value of the nearest match; [`NO_UNIT`] for none.
    pub unit: u32,
    /// A `user.slice` component, or a path deeper than the bound, was seen.
    pub untrusted: u32,
    /// The current cgroup name as a `LAUNCH_UNITS` key.
    pub name: UnitKey,
}

#[allow(dead_code)] // `truncated`, `depth` and `allowed` are the guard's.
pub struct Ancestry {
    /// The task or one of the ancestors walked has a controlling terminal
    /// (or its terminal could not be read: unknown is not "unattended").
    pub tty: bool,
    /// The bound ended the walk before a terminal or the last ancestor;
    /// counted in `drop_idx::ANCESTOR_WALK_TRUNCATED`.
    pub truncated: bool,
    /// Ancestors walked.
    pub depth: u32,
    /// The executable of the nearest of the walked tasks (the task itself
    /// first) that is in `LAUNCH_PARENTS`; `NO_INODE` for none. A walk that
    /// ends at a terminal stops looking.
    pub allowed: InodeKey,
    /// When no executable matched: the `LAUNCH_UNITS` index of the nearest
    /// unit on the task's cgroup path; [`NO_UNIT`] for none.
    pub unit: u32,
}

/// Scratch of one [`web_unit`] lookup. Any contents on entry.
#[repr(C)]
pub struct WebUnitState {
    /// The walk's cursor (`struct kernfs_node *`).
    pub kn: u64,
    /// The lookup key; its name is then the walk's name buffer.
    pub key: WebUnitKey,
}

/// Reads kernfs node `kn`'s name into `words` (a zeroed [`UNIT_BUF`]-byte
/// buffer). False when it cannot be read or fills the buffer: a name over
/// `UNIT_MAX` bytes is never a key.
///
/// # Safety
/// `words` points at `UNIT_BUF` writable bytes of map memory.
#[inline(always)]
unsafe fn kn_name(kn: u64, words: *mut u64) -> bool {
    // SAFETY: per the contract; kernel memory is read through `rd` and
    // `bpf_probe_read_kernel_str` only.
    unsafe {
        let mut k = 0;
        while k < UNIT_BUF / 8 {
            vw(words.add(k), 0);
            k += 1;
        }
        let name = rd::<u64>(kn, &OFF_KN_NAME).unwrap_or(0);
        if name == 0 {
            return false;
        }
        let n = bpf_probe_read_kernel_str(
            words.cast(),
            UNIT_BUF as u32,
            name as *const core::ffi::c_void,
        );
        n > 0 && (n as usize) < UNIT_BUF
    }
}

/// The `WEB_UNITS` row for `exe` run in `task`'s cgroup v2 leaf (a `units`
/// catalogue entry, web-runtime slice 4), with the `parent_allow` unit
/// rule's refusals: the path must reach the root within
/// [`MAX_CGROUP_DEPTH`] names and hold no `user.slice`. The leaf is read
/// and looked up first; the walk runs only on a hit.
/// `catalogue::cgroup_unit` is the seed's copy of the rule.
///
/// # Safety
/// `task` is a `struct task_struct *` of the running hook and `st` a valid
/// pointer into map memory.
#[inline(always)]
pub unsafe fn web_unit(task: u64, exe: InodeKey, st: *mut WebUnitState) -> Option<CatalogueEntry> {
    // SAFETY: `st` is valid (caller); kernel memory is read through `rd`
    // and `kn_name` only.
    unsafe {
        let leaf = rd::<u64>(task, &OFF_TASK_CGROUPS)
            .and_then(|cs| rd::<u64>(cs, &OFF_CSS_SET_DFL_CGRP))
            .and_then(|cg| rd::<u64>(cg, &OFF_CGROUP_KN))
            .unwrap_or(0);
        // The root cgroup is no unit.
        if leaf == 0 || rd::<u64>(leaf, &OFF_KN_PARENT).unwrap_or(0) == 0 {
            return None;
        }
        let words = (&raw mut (*st).key.name).cast::<u64>();
        if !kn_name(leaf, words) {
            return None;
        }
        vw(&raw mut (*st).key.exe.dev, exe.dev);
        vw(&raw mut (*st).key.exe.ino, exe.ino);
        let e = *WEB_UNITS.get(&(*st).key)?;
        vw(&raw mut (*st).kn, leaf);
        let mut i = 0;
        while i < MAX_CGROUP_DEPTH {
            let kn = vr(&raw const (*st).kn);
            let parent = rd::<u64>(kn, &OFF_KN_PARENT).unwrap_or(0);
            if parent == 0 {
                // The root: the path is complete and trusted.
                return Some(e);
            }
            // An unreadable name is not `user.slice`: only the refusal
            // needs the name.
            kn_name(kn, words);
            if vr(words) == USER_SLICE[0] && vr(words.add(1)) == USER_SLICE[1] {
                return None;
            }
            vw(&raw mut (*st).kn, parent);
            i += 1;
        }
        None
    }
}

/// `name` in the `sel` set's `LAUNCH_UNITS`: its index.
#[inline(always)]
fn launch_unit(sel: u32, name: &UnitKey) -> Option<u32> {
    // SAFETY: plain map lookups of a `u32` value.
    unsafe {
        if sel == 0 {
            LAUNCH_UNITS_A.get(name).copied()
        } else {
            LAUNCH_UNITS_B.get(name).copied()
        }
    }
}

/// The nearest `LAUNCH_UNITS` unit on `task`'s cgroup v2 path (K2 6(b)).
///
/// # Safety
/// As [`ancestry`].
#[inline(always)]
unsafe fn cgroup_unit(task: u64, state: *mut AncestryState) -> u32 {
    // SAFETY: `state` is valid (caller); kernel memory is read through
    // `rd` and `bpf_probe_read_kernel_str` only.
    unsafe {
        vw(&raw mut (*state).unit, NO_UNIT);
        vw(&raw mut (*state).untrusted, 1);
        vw(
            &raw mut (*state).kn,
            rd::<u64>(task, &OFF_TASK_CGROUPS)
                .and_then(|cs| rd::<u64>(cs, &OFF_CSS_SET_DFL_CGRP))
                .and_then(|cg| rd::<u64>(cg, &OFF_CGROUP_KN))
                .unwrap_or(0),
        );
        let words = (&raw mut (*state).name.name).cast::<u64>();
        let mut i = 0;
        while i < MAX_CGROUP_DEPTH {
            let kn = vr(&raw const (*state).kn);
            if kn == 0 {
                return NO_UNIT;
            }
            let parent = rd::<u64>(kn, &OFF_KN_PARENT).unwrap_or(0);
            if parent == 0 {
                // The root: its name is no unit, and the path is complete.
                vw(&raw mut (*state).untrusted, 0);
                break;
            }
            let mut k = 0;
            while k < UNIT_BUF / 8 {
                vw(words.add(k), 0);
                k += 1;
            }
            let name = rd::<u64>(kn, &OFF_KN_NAME).unwrap_or(0);
            let n = if name == 0 {
                0
            } else {
                bpf_probe_read_kernel_str(
                    (&raw mut (*state).name.name).cast(),
                    UNIT_BUF as u32,
                    name as *const core::ffi::c_void,
                )
            };
            if vr(words) == USER_SLICE[0] && vr(words.add(1)) == USER_SLICE[1] {
                return NO_UNIT;
            }
            // A read that fills the buffer is a name over UNIT_MAX bytes.
            if n > 0
                && (n as usize) < UNIT_BUF
                && vr(&raw const (*state).unit) == NO_UNIT
                && let Some(idx) = launch_unit(vr(&raw const (*state).sel), &(*state).name)
            {
                vw(&raw mut (*state).unit, idx);
            }
            vw(&raw mut (*state).kn, parent);
            i += 1;
        }
        if vr(&raw const (*state).untrusted) != 0 {
            NO_UNIT
        } else {
            vr(&raw const (*state).unit)
        }
    }
}

/// `exe` is in the `sel` set's `LAUNCH_PARENTS`.
#[inline(always)]
fn launch_parent(sel: u32, exe: &InodeKey) -> bool {
    if exe.ino == 0 {
        return false;
    }
    // SAFETY: plain map lookups; the value is not read.
    unsafe {
        if sel == 0 {
            LAUNCH_PARENTS_A.get(exe).is_some()
        } else {
            LAUNCH_PARENTS_B.get(exe).is_some()
        }
    }
}

/// # Safety
/// `task` must be a `struct task_struct *` of the running hook and `state`
/// a valid pointer into map memory.
#[inline(always)]
pub unsafe fn ancestry(task: u64, state: *mut AncestryState) -> Ancestry {
    // SAFETY: `state` is valid (caller); kernel memory is read through
    // `rd` only.
    unsafe {
        vw(&raw mut (*state).task, task);
        vw(&raw mut (*state).tty, 0);
        vw(&raw mut (*state).truncated, 0);
        vw(&raw mut (*state).depth, 0);
        vw(
            &raw mut (*state).sel,
            POLICY_SEL.get(0).copied().unwrap_or(0) & 1,
        );
        vw(&raw mut (*state).allowed.dev, 0);
        vw(&raw mut (*state).allowed.ino, 0);
        let mut i = 0;
        while i <= MAX_ANCESTORS {
            let t = vr(&raw const (*state).task);
            if rd::<u64>(t, &OFF_TASK_SIGNAL).and_then(|s| rd::<u64>(s, &OFF_SIGNAL_TTY)) != Some(0)
            {
                vw(&raw mut (*state).tty, 1);
                break;
            }
            if vr(&raw const (*state).allowed.ino) == 0 {
                let exe = file_inode_key(
                    rd::<u64>(t, &OFF_TASK_MM)
                        .and_then(|mm| rd::<u64>(mm, &OFF_MM_EXE_FILE))
                        .unwrap_or(0),
                );
                if launch_parent(vr(&raw const (*state).sel), &exe) {
                    vw(&raw mut (*state).allowed.dev, exe.dev);
                    vw(&raw mut (*state).allowed.ino, exe.ino);
                }
            }
            let parent = rd::<u64>(t, &OFF_TASK_REAL_PARENT).unwrap_or(0);
            if parent == 0 || parent == t {
                // The last ancestor (the idle task is its own parent).
                break;
            }
            if i == MAX_ANCESTORS {
                vw(&raw mut (*state).truncated, 1);
                count_drop(drop_idx::ANCESTOR_WALK_TRUNCATED);
                break;
            }
            vw(&raw mut (*state).task, parent);
            vw(&raw mut (*state).depth, i + 1);
            i += 1;
        }
        let tty = vr(&raw const (*state).tty) != 0;
        let unit = if tty || vr(&raw const (*state).allowed.ino) != 0 {
            NO_UNIT
        } else {
            cgroup_unit(task, state)
        };
        Ancestry {
            unit,
            tty,
            truncated: vr(&raw const (*state).truncated) != 0,
            depth: vr(&raw const (*state).depth),
            allowed: if vr(&raw const (*state).allowed.ino) == 0 {
                NO_INODE
            } else {
                InodeKey {
                    dev: vr(&raw const (*state).allowed.dev),
                    ino: vr(&raw const (*state).allowed.ino),
                }
            },
        }
    }
}
