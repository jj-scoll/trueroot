//! Which processes are no longer just the program they were started as.
//!
//! `except_openers` trusts a program's file, and a user can load a library
//! into any program they start, or point `/proc/self/exe` of their own
//! program at a trusted one. `FOREIGN_CODE` holds a row for each process with
//! lineage: whether it loaded a file that not only root can write, and the
//! program it was started as. `policy_hook` honours no exception for a
//! process that did the first or no longer has the second, nor for one that
//! has no row. What that comes to is decided in `trueroot_common::foreign`,
//! where it has tests; here are the reads.
//!
//! A row is about an address space: it names the `mm` and counts only while
//! the process still has that one, so one left from before an exec that
//! nobody saw vouches for nothing. A fork copies the mappings and so the row;
//! an exec drops both and starts a new one. Processes that were already
//! running get their row from userspace (`seed.rs`).

use aya_ebpf::helpers::generated::bpf_get_current_task_btf;
use trueroot_common::foreign::{
    FUSE_MAGIC, StartRow, is_loadable, may_load, only_root_writes, owners_are_real, start_flag,
};
use trueroot_common::{InodeKey, drop_idx};

use crate::events::count_drop;
use crate::lineage::{is_empty, lineage_get};
use crate::maps::FOREIGN_CODE;
use crate::offsets::{
    OFF_FILE_INODE, OFF_INODE_MODE, OFF_INODE_SB, OFF_INODE_UID, OFF_MM_EXE_FILE, OFF_SB_MAGIC,
    OFF_SB_USER_NS, OFF_TASK_MM, OFF_USER_NS_LEVEL, file_inode_key, rd, tgid_of,
};

#[inline(always)]
fn store(tgid: u32, row: &StartRow) {
    if FOREIGN_CODE.insert(&tgid, row, 0).is_err() {
        count_drop(drop_idx::TGID_MAP_FULL);
    }
}

/// Whether no exception counts for process `tgid`, whose address space is
/// `mm` and whose program is `exe` by now.
#[inline(always)]
pub fn voids_exceptions(tgid: u32, mm: u64, exe: &InodeKey) -> bool {
    let Some(row) = FOREIGN_CODE.get_ptr(&tgid) else {
        return true;
    };
    // SAFETY: a non-null map value is valid for this program run.
    unsafe { &*row }.voids(mm, exe)
}

/// Whether only root can have written the file of `inode`, whose mode is
/// `mode`. What cannot be read is not known to be root's.
#[inline(always)]
fn is_roots(inode: u64, mode: u16) -> bool {
    if !only_root_writes(rd::<u32>(inode, &OFF_INODE_UID).unwrap_or(u32::MAX), mode) {
        return false;
    }
    let sb = rd::<u64>(inode, &OFF_INODE_SB).unwrap_or(0);
    let magic = rd::<u64>(sb, &OFF_SB_MAGIC).unwrap_or(FUSE_MAGIC);
    let user_ns = rd::<u64>(sb, &OFF_SB_USER_NS).unwrap_or(0);
    let level = rd::<i32>(user_ns, &OFF_USER_NS_LEVEL).unwrap_or(-1);
    owners_are_real(magic, level)
}

/// The current process maps `file` with protection `prot` and `flags`. Runs
/// on every mmap on the host, so what cannot matter returns before any
/// lookup.
///
/// The process's own program is not foreign to it: a rule that names a
/// program somebody else can write trusts that file by name.
///
/// # Safety
/// `file` must be the hook's `struct file *` or 0.
#[inline(always)]
pub unsafe fn on_map(file: u64, prot: u64, flags: u64) {
    if file == 0 || !may_load(prot, flags) {
        return;
    }
    // SAFETY: no arguments; the current task is valid for the lookup, and a
    // non-null lineage pointer for this program run.
    let (task, tracked) = unsafe {
        let task = bpf_get_current_task_btf();
        (
            task as u64,
            lineage_get(task).is_some_and(|l| !is_empty(&*l)),
        )
    };
    if !tracked {
        return;
    }
    let inode = rd::<u64>(file, &OFF_FILE_INODE).unwrap_or(0);
    // Unreadable: a regular file that everyone can write.
    let mode = rd::<u16>(inode, &OFF_INODE_MODE).unwrap_or(0o100_666);
    if !is_loadable(prot, mode) || is_roots(inode, mode) {
        return;
    }
    let mm = rd::<u64>(task, &OFF_TASK_MM).unwrap_or(0);
    let exe = rd::<u64>(mm, &OFF_MM_EXE_FILE)
        .and_then(|f| rd::<u64>(f, &OFF_FILE_INODE))
        .unwrap_or(0);
    if inode == exe {
        return;
    }
    let tgid = tgid_of(task);
    if let Some(row) = FOREIGN_CODE.get_ptr_mut(&tgid) {
        // SAFETY: a non-null map value is valid for this program run.
        let row = unsafe { &mut *row };
        if row.is_about(mm) {
            // A row from userspace is about this `mm` from here on: the mark
            // must not outlive it.
            row.mm = mm;
            row.flags |= start_flag::FOREIGN;
            return;
        }
    }
    store(tgid, &StartRow::unknown(mm));
}

/// A process with lineage forked: the child has the same code in its own
/// copy, and was started as its parent was. A parent without a row has a
/// child without one.
#[inline(always)]
pub fn on_fork(parent: u64, p_tgid: u32, child: u64, c_tgid: u32) {
    let mm = rd::<u64>(parent, &OFF_TASK_MM).unwrap_or(0);
    if let Some(p) = FOREIGN_CODE.get_ptr(&p_tgid) {
        // SAFETY: a non-null map value is valid for this program run.
        let p = unsafe { &*p };
        if p.is_about(mm) {
            let row = p.forked(rd::<u64>(child, &OFF_TASK_MM).unwrap_or(0));
            store(c_tgid, &row);
            return;
        }
    }
    // One of an earlier process with this number.
    let _ = FOREIGN_CODE.remove(&c_tgid);
}

/// The current process is about to run a new program
/// ([`StartRow::before_exec`]). Its `mm` is still the one it has. One with
/// lineage and no row gets a row, which tells [`on_exec`] that this ran.
#[inline(always)]
pub fn before_exec() {
    // SAFETY: no arguments; the current task is valid for the lookup.
    let (task, had) = unsafe {
        let task = bpf_get_current_task_btf();
        (task as u64, lineage_get(task).is_some())
    };
    let mm = rd::<u64>(task, &OFF_TASK_MM).unwrap_or(0);
    let tgid = tgid_of(task);
    if let Some(row) = FOREIGN_CODE.get_ptr_mut(&tgid) {
        // SAFETY: a non-null map value is valid for this program run.
        unsafe { &mut *row }.before_exec(mm);
    } else if had {
        store(tgid, &StartRow::unknown(mm));
    }
}

/// Process `tgid`, led by `task`, runs a new program; `had`: it had lineage
/// before. What the kernel mapped for the program (its ELF interpreter) came
/// before this, so a mark on the new `mm` stays.
#[inline(always)]
pub fn on_exec(task: u64, tgid: u32, had: bool) {
    let mm = rd::<u64>(task, &OFF_TASK_MM).unwrap_or(0);
    let file = rd::<u64>(mm, &OFF_MM_EXE_FILE).unwrap_or(0);
    let row = StartRow {
        mm,
        flags: if file != 0 { start_flag::KNOWN } else { 0 },
        exe: file_inode_key(file),
    };
    // SAFETY: a non-null map value is valid for this program run.
    let before = FOREIGN_CODE.get_ptr(&tgid).map(|p| unsafe { &*p });
    store(tgid, &row.after_exec(before, had));
}
