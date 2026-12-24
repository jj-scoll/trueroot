//! The file-integrity seam. W3 owns this file.
//!
//! [`fim_observe`] runs on every W1 file hook (`file_open` and the eleven
//! `inode_*` hooks, LSM program or fentry twin alike) before the policy
//! walk, so it sees every operation whoever does it, including one the
//! policy then denies (userspace settles that to `noop`, or expires the
//! open).
//!
//! [`fim_emit`] looks the operation up in the two watch maps and, on a hit,
//! writes one `RawFileChange`. Lookup order, first hit wins:
//! 1. `FIM_INODE[object]` (`INODE_HIT`);
//! 2. a rename only: `FIM_INODE` of the inode the new name already has, the
//!    file about to be replaced (`INODE_HIT | NEW_SIDE`);
//! 3. the old name's parents: `FIM_DIR` at the direct parent with any
//!    flags, then up to `DIR_WALK_DEPTH - 1` further parents that are
//!    `RECURSIVE` (`DIR_HIT`);
//! 4. a rename or link: the same walk from the new name (`DIR_HIT |
//!    NEW_SIDE`).
//!
//! It never denies and never changes what the policy walk sees.
//!
//! Verifier budget (W3 Task 13, `docs/spikes/verifier-counts.md`):
//! - [`fim_observe`], [`inode_hits`], [`walk`] and [`fim_record`] are
//!   BPF-to-BPF calls. Their frames and the calling program's share 512
//!   bytes, each rounded up to 32; W1's programs use up to 360 (384), so
//!   `fim_observe` and one callee get 64 each. Nothing is copied out of the
//!   caller's `HookArgs`, and the record's parent keys are read again into
//!   the ring buffer rather than kept across the walk.
//! - Nothing here touches the caller's lineage pointer: a null check here
//!   split the caller's state, and the policy walk after this call was
//!   checked once per split. [`fim_record`] looks the lineage up itself.
//! - The record is cleared with one helper call, not `memset`.

use aya_ebpf::{
    bindings::task_struct,
    helpers::generated::{
        bpf_get_current_task_btf, bpf_probe_read_kernel, bpf_probe_read_kernel_str,
    },
};
use trueroot_common::{
    DIR_WALK_DEPTH, InodeKey, KIND_FILE_CHANGE, RawFileChange, TaskLineage, attr_bit, config_idx,
    drop_idx, fim_flag, fim_op, fim_watch, hook_bit,
};

use crate::events::{RingId, count_drop, fill_header, stamp_seq};
use crate::lineage::{EMPTY, lineage_get};
use crate::maps::{EVENTS, FIM_DIR, FIM_INODE, config};
use crate::offsets::{
    NO_INODE, OFF_DENTRY_NAME, OFF_DENTRY_PARENT, OFF_FILE_DENTRY, OFF_FILE_MODE, OFF_MM_EXE_FILE,
    OFF_PATH_DENTRY, OFF_TASK_MM, dentry_key, file_inode_key, rd,
};
use crate::policy::{FMODE_WRITE, HookArgs};

const NAME_LEN: u32 = 256;

/// The lineage of a task that has none, in `.rodata`.
static NO_LINEAGE: TaskLineage = EMPTY;

/// What a reservation is cleared from, in `.rodata`.
static ZERO: [u8; size_of::<RawFileChange>()] = [0; size_of::<RawFileChange>()];

/// The watch that matched.
#[repr(C)]
struct Hit {
    watch: InodeKey,
    set_id: u32,
    /// `fim_flag` bits; 0 is no hit.
    flags: u16,
    depth: u16,
}

/// Makes `*p` unknown to the verifier (see `policy::launder`), so every
/// way the lookups ended continues as one state.
///
/// # Safety
/// `p` must point at a value of the running program's stack.
#[inline(always)]
unsafe fn launder<T>(p: *mut T) {
    // SAFETY: source and destination are the caller's `T`.
    unsafe { bpf_probe_read_kernel(p.cast(), size_of::<T>() as u32, p.cast()) };
}

/// The `struct dentry *` of the existing (old) name. W1's `HookArgs`
/// names a two-name operation by `dentry` and `other`: a link's `dentry`
/// is the new name and `other` the existing one; a rename's `dentry` is
/// the existing name and `other` the new one.
#[inline(always)]
fn old_dentry(a: &HookArgs) -> u64 {
    if a.hook == hook_bit::INODE_LINK {
        a.other
    } else {
        a.dentry
    }
}

/// The `struct dentry *` of a rename's or link's new name; else 0.
#[inline(always)]
fn new_dentry(a: &HookArgs) -> u64 {
    match a.hook {
        hook_bit::INODE_LINK => a.dentry,
        hook_bit::INODE_RENAME => a.other,
        _ => 0,
    }
}

/// The key of `dentry`'s parent directory; `NO_INODE` for 0 or a root.
#[inline(always)]
fn parent_key(dentry: u64) -> InodeKey {
    match rd::<u64>(dentry, &OFF_DENTRY_PARENT) {
        Some(p) if p != 0 && p != dentry => dentry_key(p),
        _ => NO_INODE,
    }
}

/// Walks up from `dentry`: `FIM_DIR` at the direct parent (any flags), then
/// at up to `DIR_WALK_DEPTH - 1` further parents (`RECURSIVE` only),
/// stopping at the filesystem root (`d_parent == self`). Records the first
/// match in `hit` when it holds none yet.
///
/// # Safety
/// `dentry` must be 0 or a `struct dentry *` from the running hook; `hit`
/// must be on the running program's stack.
#[inline(never)]
unsafe fn walk(dentry: u64, hit: &mut Hit, side: u16) {
    let mut d = dentry;
    let mut level = 0;
    while level < DIR_WALK_DEPTH {
        let p = rd::<u64>(d, &OFF_DENTRY_PARENT).unwrap_or(0);
        if p == 0 || p == d || hit.flags != 0 {
            break;
        }
        let k = dentry_key(p);
        if k != NO_INODE
            // SAFETY: a plain map lookup; the value is copied out.
            && let Some(w) = unsafe { FIM_DIR.get(&k) }.copied()
            && (level == 0 || w.flags & fim_watch::RECURSIVE != 0)
        {
            *hit = Hit {
                watch: k,
                set_id: w.set_id,
                flags: u16::from(fim_flag::DIR_HIT) | side,
                depth: level as u16,
            };
        }
        d = p;
        level += 1;
    }
}

/// `FIM_INODE[key]` into `hit`, when it is there.
#[inline(always)]
fn inode_hit(key: InodeKey, hit: &mut Hit, side: u16) {
    if key == NO_INODE {
        return;
    }
    // SAFETY: a plain map lookup; the value is copied out.
    if let Some(w) = unsafe { FIM_INODE.get(&key) }.copied() {
        *hit = Hit {
            watch: key,
            set_id: w.set_id,
            flags: u16::from(fim_flag::INODE_HIT) | side,
            depth: 0,
        };
    }
}

/// Lookup order 1 and 2: the object, and a rename's replaced file. A
/// mount's object is its mountpoint, which may be a watched directory:
/// `FIM_DIR` at the object too (`DIR_HIT`, depth 0).
///
/// # Safety
/// As [`fim_emit`]; `hit` must be on the running program's stack.
#[inline(never)]
unsafe fn inode_hits(a: &HookArgs, op: u8, hit: &mut Hit) {
    inode_hit(a.object, hit, 0);
    if hit.flags == 0 && op == fim_op::RENAME {
        inode_hit(
            dentry_key(new_dentry(a)),
            hit,
            u16::from(fim_flag::NEW_SIDE),
        );
    }
    if hit.flags == 0
        && op == fim_op::MOUNT
        && a.object != NO_INODE
        // SAFETY: a plain map lookup; the value is copied out.
        && let Some(w) = unsafe { FIM_DIR.get(&a.object) }.copied()
    {
        *hit = Hit {
            watch: a.object,
            set_id: w.set_id,
            flags: u16::from(fim_flag::DIR_HIT),
            depth: 0,
        };
    }
}

/// Emits one `RawFileChange` of operation `op` for `a` when it touches a
/// watched object. W3's own programs (Task 14) build a `HookArgs` for it.
///
/// # Safety
/// `a`'s dentries must be 0 or `struct dentry *` from the running hook,
/// which runs in the context of the task doing the operation.
#[inline(always)]
pub unsafe fn fim_emit(a: &HookArgs, op: u8) {
    let mut hit = Hit {
        watch: NO_INODE,
        set_id: 0,
        flags: 0,
        depth: 0,
    };
    // SAFETY: `hit` is on this stack.
    unsafe { inode_hits(a, op, &mut hit) };
    // SAFETY: `hit` is on this stack.
    unsafe { launder(&raw mut hit) };
    // SAFETY: the hook's dentry; `hit` is on this stack.
    unsafe { walk(old_dentry(a), &mut hit, 0) };
    // SAFETY: as above.
    unsafe { launder(&raw mut hit) };
    // SAFETY: as above.
    unsafe { walk(new_dentry(a), &mut hit, u16::from(fim_flag::NEW_SIDE)) };
    if hit.flags == 0 {
        return;
    }
    // SAFETY: per this function's contract; `hit` is on this stack.
    unsafe { fim_record(a, op, &hit) };
}

/// Writes the record for a hit.
///
/// # Safety
/// As [`fim_emit`].
#[inline(never)]
unsafe fn fim_record(a: &HookArgs, op: u8, hit: &Hit) {
    // `events::reserve` clears the record with `memset`, a byte loop the
    // verifier walks 712 times on every way here, and a call frame that
    // takes the combined stack past 512 bytes; one helper call copies the
    // zeros instead.
    let Some(mut ev) = EVENTS.reserve_untyped::<RawFileChange>(0) else {
        count_drop(drop_idx::FILE_CHANGE);
        return;
    };
    // SAFETY: the reservation is `size_of::<RawFileChange>()` writable
    // bytes, as is `ZERO`; every field is valid all-zero.
    unsafe {
        bpf_probe_read_kernel(
            ev.as_mut_ptr().cast(),
            size_of::<RawFileChange>() as u32,
            ZERO.as_ptr().cast(),
        )
    };
    // SAFETY: no arguments; tracing and LSM programs may call it (5.11+).
    let task: *mut task_struct = unsafe { bpf_get_current_task_btf() };
    // SAFETY: a `bpf_get_current_task_btf` pointer, as `lineage_get` needs.
    let lineage: &TaskLineage = match unsafe { lineage_get(task) } {
        // SAFETY: a non-null lineage pointer is valid for this program run.
        Some(p) => unsafe { &*p },
        None => &NO_LINEAGE,
    };
    let r = ev.as_mut_ptr();
    // SAFETY: `r` is the zeroed reservation.
    unsafe {
        fill_header(
            &raw mut (*r).hdr,
            KIND_FILE_CHANGE,
            size_of::<RawFileChange>(),
            task as u64,
            lineage,
        );
        stamp_seq(&raw mut (*r).hdr, RingId::Events);
        (*r).op = op;
        (*r).flags = hit.flags as u8;
        (*r).depth = hit.depth as u8;
        (*r).set_id = hit.set_id;
        (*r).watch = hit.watch;
        (*r).object = a.object;
        (*r).parent = parent_key(old_dentry(a));
        (*r).new_parent = parent_key(new_dentry(a));
        (*r).writer_exe = file_inode_key(
            rd::<u64>(task as u64, &OFF_TASK_MM)
                .and_then(|mm| rd::<u64>(mm, &OFF_MM_EXE_FILE))
                .unwrap_or(0),
        );
        (*r).attr_mask = a.attr_mask;
        (*r).mode = a.attr[0];
        (*r).uid = a.attr[1];
        (*r).gid = a.attr[2];
        if let Some(name) = rd::<u64>(old_dentry(a), &OFF_DENTRY_NAME) {
            bpf_probe_read_kernel_str((&raw mut (*r).name).cast(), NAME_LEN, name as *const _);
        }
        if let Some(name) = rd::<u64>(new_dentry(a), &OFF_DENTRY_NAME) {
            bpf_probe_read_kernel_str((&raw mut (*r).new_name).cast(), NAME_LEN, name as *const _);
        }
    }
    ev.submit(0);
}

/// The `fim_op` of a W1 hook invocation; `None` for one FIM does not
/// record (a `file_open` that is not for writing).
#[inline(always)]
fn op_of(a: &HookArgs) -> Option<u8> {
    Some(match a.hook {
        hook_bit::FILE_OPEN if a.write => fim_op::OPEN_WRITE,
        hook_bit::INODE_CREATE | hook_bit::INODE_MKNOD => fim_op::CREATE,
        hook_bit::INODE_MKDIR => fim_op::MKDIR,
        hook_bit::INODE_SYMLINK => fim_op::SYMLINK,
        hook_bit::INODE_UNLINK => fim_op::UNLINK,
        hook_bit::INODE_RMDIR => fim_op::RMDIR,
        hook_bit::INODE_LINK => fim_op::LINK,
        hook_bit::INODE_RENAME => fim_op::RENAME,
        hook_bit::INODE_SETATTR if a.attr_mask & attr_bit::SIZE != 0 => fim_op::TRUNCATE,
        hook_bit::INODE_SETATTR => fim_op::SETATTR,
        hook_bit::INODE_SETXATTR => fim_op::SETXATTR,
        hook_bit::INODE_REMOVEXATTR => fim_op::REMOVEXATTR,
        _ => return None,
    })
}

/// Called once per hook invocation, first, with what the hook is about.
/// Does nothing until the worker has filled the watch maps and set
/// `CONFIG[FIM_ENABLED]`.
///
/// A BPF-to-BPF call, not inlined: inlined, the lookups took `inode_link`
/// and `inode_rename` past the 1,000,000 instruction limit on debian12's
/// 6.1, and every program's frame past 512 bytes.
///
/// # Safety
/// `a` must be the running hook's own arguments, in the context of the task
/// doing the operation.
#[inline(never)]
pub unsafe fn fim_observe(a: &HookArgs) {
    if config(config_idx::FIM_ENABLED) == 0 {
        return;
    }
    let Some(op) = op_of(a) else {
        return;
    };
    // SAFETY: the hook's own arguments.
    unsafe { fim_emit(a, op) };
}

/// The `HookArgs` of an operation on `dentry` alone, outside W1's hooks.
#[inline(always)]
fn own_args(object: InodeKey, dentry: u64) -> HookArgs {
    HookArgs {
        hook: 0,
        object,
        dentry,
        other: 0,
        write: false,
        open_bits: 0,
        attr_mask: 0,
        attr: [0; 3],
    }
}

/// The close observer (W3 Task 14), on whichever of `security_file_release`,
/// `security_file_free` and `__fput` the loader attached: the last close of
/// a file opened for writing is a `CLOSE_WRITE` of its inode.
///
/// # Safety
/// `file` must be the `struct file *` argument of the hooked function.
#[inline(always)]
pub unsafe fn on_close(file: u64) {
    if config(config_idx::FIM_ENABLED) == 0 {
        return;
    }
    if rd::<u32>(file, &OFF_FILE_MODE).is_none_or(|m| m & FMODE_WRITE == 0) {
        return;
    }
    let dentry = rd::<u64>(file, &OFF_FILE_DENTRY).unwrap_or(0);
    if dentry == 0 {
        return;
    }
    let a = own_args(file_inode_key(file), dentry);
    // SAFETY: the file's own dentry, in the closing task's context.
    unsafe { fim_emit(&a, fim_op::CLOSE_WRITE) };
}

/// The mount observers (W3 Task 14), on `security_sb_mount` and
/// `security_move_mount`: a mount whose mountpoint is watched, or sits
/// below a watched directory within the walk bound, is a `MOUNT`.
///
/// # Safety
/// `path` must be the hooked function's `struct path *` of the mountpoint.
#[inline(always)]
pub unsafe fn on_mount(path: u64) {
    if config(config_idx::FIM_ENABLED) == 0 {
        return;
    }
    let dentry = rd::<u64>(path, &OFF_PATH_DENTRY).unwrap_or(0);
    if dentry == 0 {
        return;
    }
    let a = own_args(dentry_key(dentry), dentry);
    // SAFETY: the mountpoint's dentry, in the mounting task's context.
    unsafe { fim_emit(&a, fim_op::MOUNT) };
}
