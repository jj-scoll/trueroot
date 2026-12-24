//! Which processes run code that somebody other than root could have written.
//!
//! `except_openers` trusts a program's file, and a user can load a library
//! into any program they start. `FOREIGN_CODE` marks a process that mapped
//! executable code from a file that not only root can write, and
//! `policy::pick` honours no exception for a marked process.
//!
//! The mark is about an address space: a row holds the `mm` the code was
//! mapped in and counts only while the process still has that one. A fork
//! copies the mappings and so the mark; an exec drops both.

use aya_ebpf::helpers::generated::bpf_get_current_task_btf;
use trueroot_common::drop_idx;

use crate::av::PROT_EXEC;
use crate::events::count_drop;
use crate::lineage::{is_empty, lineage_get};
use crate::maps::FOREIGN_CODE;
use crate::offsets::{
    OFF_FILE_INODE, OFF_INODE_MODE, OFF_INODE_UID, OFF_MM_EXE_FILE, OFF_TASK_MM, rd, tgid_of,
};

/// Write permission for the group or for everyone, in `inode.i_mode`.
const OTHERS_WRITE: u16 = 0o022;

#[inline(always)]
fn mark(tgid: u32, mm: u64) {
    if FOREIGN_CODE.insert(&tgid, &mm, 0).is_err() {
        count_drop(drop_idx::TGID_MAP_FULL);
    }
}

/// Whether process `tgid`, whose address space is `mm`, is marked.
#[inline(always)]
pub fn is_marked(tgid: u32, mm: u64) -> bool {
    // SAFETY: a plain map lookup; the value is copied out.
    mm != 0 && unsafe { FOREIGN_CODE.get(&tgid).copied() } == Some(mm)
}

/// The current process maps `file` with protection `prot`. Runs on every
/// mmap on the host, so what cannot matter returns before any lookup.
///
/// The process's own program is not foreign to it: a rule that names a
/// program somebody else can write trusts that file by name.
///
/// # Safety
/// `file` must be the hook's `struct file *` or 0.
#[inline(always)]
pub unsafe fn on_map(file: u64, prot: u64) {
    if prot & PROT_EXEC == 0 || file == 0 {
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
    // An owner or a mode that cannot be read is not known to be root's.
    let uid = rd::<u32>(inode, &OFF_INODE_UID).unwrap_or(u32::MAX);
    let mode = rd::<u16>(inode, &OFF_INODE_MODE).unwrap_or(OTHERS_WRITE);
    if uid == 0 && mode & OTHERS_WRITE == 0 {
        return;
    }
    let mm = rd::<u64>(task, &OFF_TASK_MM).unwrap_or(0);
    let exe = rd::<u64>(mm, &OFF_MM_EXE_FILE)
        .and_then(|f| rd::<u64>(f, &OFF_FILE_INODE))
        .unwrap_or(0);
    if inode != exe {
        mark(tgid_of(task), mm);
    }
}

/// A marked process forked: the child has the same code in its own copy.
#[inline(always)]
pub fn on_fork(parent: u64, p_tgid: u32, child: u64, c_tgid: u32) {
    if is_marked(p_tgid, rd::<u64>(parent, &OFF_TASK_MM).unwrap_or(0)) {
        mark(c_tgid, rd::<u64>(child, &OFF_TASK_MM).unwrap_or(0));
    }
}

/// `task` runs a new program. What the kernel mapped for it (its ELF
/// interpreter) came before this, so a mark on the new `mm` stays.
#[inline(always)]
pub fn on_exec(task: u64) {
    let tgid = tgid_of(task);
    let mm = rd::<u64>(task, &OFF_TASK_MM).unwrap_or(0);
    // SAFETY: a plain map lookup; the value is copied out.
    if let Some(marked) = unsafe { FOREIGN_CODE.get(&tgid).copied() }
        && marked != mm
    {
        let _ = FOREIGN_CODE.remove(&tgid);
    }
}
