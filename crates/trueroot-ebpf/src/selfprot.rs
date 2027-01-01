//! Self-protection (W1 Task 11): the hooks that keep a tagged
//! lineage away from the daemon's process, its `/proc` files and its BPF
//! objects, from unmounting, moving or covering the bpffs that holds its
//! pins, and from loading kernel code (a tracing BPF program, a module, a
//! kexec image, a module autoload) that could drop trueroot's events before
//! userspace sees them. Its cgroup is guarded too, since freezing that
//! stops it without a signal. The daemon's files, and the tracefs probe-event
//! files, are the `trueroot.self` object class
//! (`trueroot_policy::compile_with`), decided by the policy hooks.
//!
//! Each hook decides only a guarded lineage ([`self_guarded`]: one of the
//! self class's rule tags, `tags::SELF_GUARDED`; not `PKG_MANAGER`, which
//! upgrades trueroot itself, and not yet the web tags) acting on the daemon:
//! its tgid (`CONFIG[DAEMON_TGID]`), a process it started ([`ours`]) or an id
//! in `SELF_IDS`. It denies with `-EPERM` (`-ENOENT` for a get of
//! one of the daemon's own BPF objects) while `enforcing()` and
//! enforcement is on, and reports otherwise; a stale heartbeat falls open.
//!
//! A lineage with none of them is refused one thing, a signal the kernel
//! would send for a file ([`on_sigio`]): who asked for that cannot be told.
//! Every other path for it returns 0. Five of its actions are recorded
//! ([`record_only`]): a module or kexec load, the load of a
//! [`KERNEL_PROG_TYPES`] program, a signal that stops the daemon, and a move
//! of the daemon to another cgroup.
//!
//! The record, never the verdict, is collapsed: a process repeating one
//! refusal within `SELF_SEEN_WINDOW_NS` of its record is counted in
//! `SELF_SEEN`, and the next record after the window carries the count
//! ([`first_in_window`]). [`on_sigio`] takes all processes without one of
//! those tags for one.

use aya_ebpf::helpers::generated::{
    bpf_get_current_pid_tgid, bpf_get_current_task_btf, bpf_ktime_get_boot_ns,
    bpf_probe_read_kernel, bpf_probe_read_kernel_str,
};
use core::ffi::c_void;
use trueroot_common::{
    DAEMON_CGROUP_LEVELS, KIND_SELF_PROTECTION, RawSelfProtection, SELF_RECORD_ONLY_BUDGET,
    SELF_SEEN_WINDOW_NS, SelfId, SelfSeen, SelfSeenKey, TaskLineage, config_idx, drop_idx,
    self_cgroup, self_flag, self_guarded, self_hook, self_kind, self_proc, self_refuses,
    self_signal_stops,
};

use crate::events::{count_drop, fill_header, reserve_alert};
use crate::lineage::{EMPTY, lineage_get};
use crate::maps::{DAEMON_CGROUP, SELF_IDS, SELF_SEEN, config, enforcing};
use crate::offsets::{
    OFF_BPF_MAP_ID, OFF_BPF_PROG_AUX, OFF_BPF_PROG_AUX_ID, OFF_CGROUP_KN, OFF_CRED_EUID,
    OFF_CSS_SET_DFL_CGRP, OFF_DENTRY_INODE, OFF_DENTRY_NAME, OFF_DENTRY_PARENT, OFF_FILE_DENTRY,
    OFF_FILE_INODE, OFF_FILE_MODE, OFF_INODE_INO, OFF_INODE_SB, OFF_KN_ID, OFF_KN_PARENT,
    OFF_PATH_DENTRY, OFF_PID_TASKS, OFF_PROC_INODE_PID, OFF_PROC_INODE_VFS, OFF_SB_DEV,
    OFF_SB_MAGIC, OFF_TASK_CGROUPS, OFF_TASK_CRED, OFF_TASK_PID_LINKS, OFF_VFSMOUNT_SB, dentry_key,
    off, parent_tgid_of, rd, tgid_of,
};
use crate::policy::launder;

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const SIGIO: u32 = 29;
/// `effective` values, as `RawPolicyMatch.effective`.
const EFF_AUDIT: u32 = 0;
const EFF_DENIED: u32 = 1;
const EFF_STALE: u32 = 2;

/// `bpf()` commands: `BPF_OBJ_GET` opens any pin, so every read-write one
/// by a tagged lineage is decided; `BPF_LINK_GET_FD_BY_ID` is the only
/// by-id open with no hook of its own.
const BPF_OBJ_GET: u32 = 7;
/// `BPF_OBJ_GET`'s `file_flags`, at this offset of the kernel's copy of the
/// attribute (after `pathname` and `bpf_fd`).
const OBJ_GET_FILE_FLAGS: u64 = 12;
/// `BPF_F_RDONLY | BPF_F_WRONLY`: the kernel opens a link or program pin
/// only read-write (`EINVAL` otherwise), and a map pin's fd is decided by
/// `bpf_map`, by id, so a get with either flag is left to those.
const OBJ_GET_NOT_RDWR: u32 = (1 << 3) | (1 << 4);
const BPF_LINK_GET_FD_BY_ID: u32 = 30;
/// `BPF_PROG_LOAD`: decided for the program types in [`KERNEL_PROG_TYPES`].
const BPF_PROG_LOAD: u32 = 5;
/// `BPF_PROG_LOAD`'s `insn_cnt` and `prog_name` (16 bytes), at these
/// offsets of the kernel's copy of the attribute.
const PROG_LOAD_INSN_CNT: u64 = 4;
const PROG_LOAD_NAME: u64 = 48;

/// The `bpf_prog_type`s that run as kernel code outside a socket or cgroup:
/// kprobe 2, tracepoint 5, perf_event 7, raw_tracepoint 17,
/// raw_tracepoint_writable 24, tracing (fentry/fexit/fmod_ret) 26,
/// struct_ops 27, ext (freplace) 28, lsm 29; and those that from 6.13 can
/// call `bpf_task_from_pid` + `bpf_send_signal_task`, a kill `task_kill`
/// never sees: sched_cls 3, xdp 6, cgroup_skb 8, syscall 31. Socket filter
/// and the other cgroup types stay loadable (rootful podman and crun load
/// cgroup-device programs).
const KERNEL_PROG_TYPES: u32 = (1 << 2)
    | (1 << 3)
    | (1 << 5)
    | (1 << 6)
    | (1 << 7)
    | (1 << 8)
    | (1 << 17)
    | (1 << 24)
    | (1 << 26)
    | (1 << 27)
    | (1 << 28)
    | (1 << 29)
    | (1 << 31);

/// `kernel_read_file_id` / `kernel_load_data_id` values decided: a module
/// (2), a kexec image (3), a kexec initramfs (4), a compressed module (7,
/// `finit_module(MODULE_INIT_COMPRESSED_FILE)` from 6.19; `READING_MAX_ID`
/// before, which no caller passes). Firmware, IMA policy and certificates
/// pass.
#[inline(always)]
fn is_kernel_code(id: u32) -> bool {
    matches!(id, 2..=4 | 7)
}

/// `PTRACE_MODE_NOAUDIT`: the kernel's own "do not report" bit, set by the
/// informational probes `/proc/<pid>/stat` and similar make. Those are
/// denied (the field reads as zero) without a record, so `ps` in a tagged
/// shell does not flood the log.
const PTRACE_MODE_NOAUDIT: u32 = 0x04;

/// The running daemon's tgid; 0 when none is armed.
#[inline(always)]
fn daemon() -> u32 {
    config(config_idx::DAEMON_TGID) as u32
}

/// The tgid of `task` when that is a thread of the daemon or of a process
/// the daemon started, a scan worker or a helper: it believes what they
/// answer. 0 for any other, and when no daemon is armed. It goes by the
/// `real_parent`, which a tracer does not change and which is there before the
/// process can be found; one that outlives its daemon is `init`'s, and nothing
/// reads its answers any more.
#[inline(always)]
fn ours(task: u64) -> u32 {
    let d = daemon();
    let tgid = tgid_of(task);
    if d != 0 && (tgid == d || parent_tgid_of(task) == d) {
        tgid
    } else {
        0
    }
}

#[inline(always)]
fn is_self(kind: u32, id: u32) -> bool {
    // SAFETY: a plain map lookup; the value is not read.
    id != 0 && unsafe { SELF_IDS.get(&SelfId { kind, id }) }.is_some()
}

/// How [`verdict`] records.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rec {
    /// No record: the kernel's own `PTRACE_MODE_NOAUDIT`.
    Quiet,
    /// One record per `(tgid, hook, target, arg)` per window.
    Each,
    /// A by-id get (`bpf_map`, `bpf_prog`, `bpf` with
    /// `BPF_LINK_GET_FD_BY_ID`): one record per `(tgid, hook)` per window,
    /// whatever the id; the record names the first. No other `bpf` record
    /// has target and arg 0, so the link case keeps a key of its own.
    ById,
}

/// Whether a record of `key` is emitted now: `Some(n)`, `n` the repeats
/// counted since the key's previous record, when there is none within
/// `SELF_SEEN_WINDOW_NS`; `None` for a repeat inside it, which is counted
/// instead. The window starts at each record. Not atomic: two CPUs racing
/// on one key can lose a count or both emit, never drop a verdict.
#[inline(always)]
fn first_in_window(key: &SelfSeenKey) -> Option<u32> {
    // SAFETY: no arguments; available from 5.8, the floor.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    if let Some(v) = SELF_SEEN.get_ptr_mut(key) {
        // SAFETY: `v` is the key's value, valid for this program run.
        unsafe {
            if now.wrapping_sub((*v).first_ns) < SELF_SEEN_WINDOW_NS {
                (*v).count = (*v).count.saturating_add(1);
                return None;
            }
            let n = (*v).count;
            (*v).first_ns = now;
            (*v).count = 0;
            return Some(n);
        }
    }
    // A failed insert (never for an LRU map with room to evict) only means
    // the next repeat records too.
    let _ = SELF_SEEN.insert(
        key,
        &SelfSeen {
            first_ns: now,
            count: 0,
            _pad: 0,
        },
        0,
    );
    Some(0)
}

/// Whether a record-only record may be emitted now: at most
/// `SELF_RECORD_ONLY_BUDGET` per hook and window over every process, root
/// and other callers apart. The count is a `SELF_SEEN` entry of its own
/// (tgid 0 is no caller). Not atomic, as [`first_in_window`].
#[inline(always)]
fn in_budget(hook: u32, root: bool) -> bool {
    let key = SelfSeenKey {
        tgid: 0,
        hook,
        target: root as u32,
        arg: 0,
        flags: self_flag::RECORD_ONLY,
        effective: EFF_AUDIT,
    };
    // SAFETY: no arguments; available from 5.8, the floor.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    if let Some(v) = SELF_SEEN.get_ptr_mut(&key) {
        // SAFETY: `v` is the key's value, valid for this program run.
        unsafe {
            if now.wrapping_sub((*v).first_ns) >= SELF_SEEN_WINDOW_NS {
                (*v).first_ns = now;
                (*v).count = 0;
            }
            if (*v).count >= SELF_RECORD_ONLY_BUDGET {
                return false;
            }
            (*v).count += 1;
        }
        return true;
    }
    let _ = SELF_SEEN.insert(
        &key,
        &SelfSeen {
            first_ns: now,
            count: 1,
            _pad: 0,
        },
        0,
    );
    true
}

/// Whether `key` had a record within the window.
#[inline(always)]
fn seen_in_window(key: &SelfSeenKey) -> bool {
    // SAFETY: no arguments; available from 5.8, the floor.
    let now = unsafe { bpf_ktime_get_boot_ns() };
    SELF_SEEN.get_ptr_mut(key).is_some_and(|v| {
        // SAFETY: `v` is the key's value, valid for this program run.
        now.wrapping_sub(unsafe { (*v).first_ns }) < SELF_SEEN_WINDOW_NS
    })
}

/// One action of the current task, whose lineage is `l`, on `target`, as
/// `effective`.
struct Act<'a> {
    task: u64,
    l: &'a TaskLineage,
    hook: u32,
    target: u32,
    arg: u32,
    /// [`self_flag`] bits.
    flags: u32,
    effective: u32,
}

impl Act<'_> {
    /// The key repeats are counted under.
    #[inline(always)]
    fn key(&self, by_id: bool) -> SelfSeenKey {
        SelfSeenKey {
            // SAFETY: no arguments.
            tgid: (unsafe { bpf_get_current_pid_tgid() } >> 32) as u32,
            hook: self.hook,
            target: if by_id { 0 } else { self.target },
            arg: if by_id { 0 } else { self.arg },
            flags: self.flags,
            effective: self.effective,
        }
    }

    /// Records the action, unless it repeats `key` inside the window.
    #[inline(always)]
    fn record(&self, key: &SelfSeenKey) {
        // The window is consulted before the reserve: a reserved record is
        // stamped with a ring sequence and must be submitted (EDR item 4).
        if let Some(suppressed) = first_in_window(key)
            && let Some(mut ev) = reserve_alert::<RawSelfProtection>(drop_idx::POLICY_MATCH)
        {
            let r = ev.as_mut_ptr();
            // SAFETY: `r` is the zeroed reservation; `task` is the current
            // task.
            unsafe {
                fill_header(
                    &raw mut (*r).hdr,
                    KIND_SELF_PROTECTION,
                    size_of::<RawSelfProtection>(),
                    self.task,
                    self.l,
                );
                (*r).hook = self.hook;
                (*r).effective = self.effective;
                (*r).target = self.target;
                (*r).arg = self.arg;
                (*r).suppressed = suppressed;
                (*r).flags = self.flags;
            }
            ev.submit(0);
        }
    }
}

/// Records an action of an unguarded lineage, which is always allowed:
/// nothing here has a verdict to return. A repeat inside its window is
/// counted before the budget, so one busy process does not use it up, and
/// a process over the budget gets no `SELF_SEEN` entry, so a flood of them
/// cannot push out the guarded keys.
#[inline(always)]
fn record_only(act: &Act) {
    let key = act.key(false);
    if !seen_in_window(&key) {
        let cred = rd::<u64>(act.task, &OFF_TASK_CRED).unwrap_or(0);
        if !in_budget(act.hook, rd::<u32>(cred, &OFF_CRED_EUID) == Some(0)) {
            count_drop(drop_idx::RECORD_ONLY_LIMITED);
            return;
        }
    }
    act.record(&key);
}

/// What a refusal comes to now.
#[inline(always)]
fn effective_now() -> u32 {
    if config(config_idx::ENFORCE_ENABLED) != 1 {
        EFF_AUDIT
    } else if enforcing() {
        EFF_DENIED
    } else {
        EFF_STALE
    }
}

/// The verdict on the current task acting on the daemon: 0 for an unguarded
/// lineage; otherwise a record (none for [`Rec::Quiet`], or for a repeat
/// inside the window: [`first_in_window`]) and `-EPERM` while enforcing.
/// `flags`: [`self_flag`] bits for the record.
///
/// # Safety
/// Must run in an LSM program.
#[inline(always)]
unsafe fn verdict(hook: u32, target: u32, arg: u32, flags: u32, rec: Rec) -> i32 {
    // SAFETY: per the function contract.
    unsafe { decide(hook, target, arg, flags, rec, false) }
}

/// [`verdict`]; an unguarded lineage's action is recorded too when
/// `watched` ([`record_only`]), and allowed either way.
///
/// # Safety
/// Must run in an LSM program.
#[inline(always)]
unsafe fn decide(hook: u32, target: u32, arg: u32, flags: u32, rec: Rec, watched: bool) -> i32 {
    // SAFETY: no arguments; LSM programs may call it.
    let task = unsafe { bpf_get_current_task_btf() };
    // SAFETY: a `bpf_get_current_task_btf` pointer, as `lineage_get` needs.
    let lp = unsafe { lineage_get(task) };
    // SAFETY: a non-null lineage pointer is valid for this program run.
    let l = lp.map_or(EMPTY, |p| unsafe { *p });
    let mut act = Act {
        task: task as u64,
        l: &l,
        hook,
        target,
        arg,
        flags,
        effective: EFF_AUDIT,
    };
    if !self_guarded(l.tags) {
        if watched {
            act.flags |= self_flag::RECORD_ONLY;
            record_only(&act);
        }
        // Allowed on every path, and the enforce setting is not read.
        return 0;
    }
    act.effective = effective_now();
    if rec != Rec::Quiet {
        act.record(&act.key(rec == Rec::ById));
    }
    if self_refuses(l.tags, act.effective) {
        -EPERM
    } else {
        0
    }
}

/// [`verdict`] for a get of one of the daemon's own BPF objects: refused
/// with `-ENOENT`, so a walk over every id (`bpftool prog list`, which
/// skips an id that went away and stops at any other error) passes over
/// it. The record is the same, collapsed per hook ([`Rec::ById`]).
///
/// # Safety
/// Must run in an LSM program.
#[inline(always)]
unsafe fn hidden(hook: u32, target: u32, arg: u32) -> i32 {
    // SAFETY: per the function contract.
    match unsafe { verdict(hook, target, arg, 0, Rec::ById) } {
        0 => 0,
        _ => -ENOENT,
    }
}

/// `task_kill`: any signal but 0 to a thread of the daemon or of a process it
/// started. From an unguarded lineage, one that stops the daemon itself
/// ([`self_signal_stops`]) is recorded. The daemon's own are neither refused nor
/// recorded, whatever it was started from: it ends its helpers itself.
///
/// # Safety
/// `p` must be the hook's `struct task_struct *`; LSM program only.
#[inline(always)]
pub unsafe fn on_kill(p: u64, sig: i32) -> i32 {
    let target = ours(p);
    if target == 0 || sig == 0 {
        return 0;
    }
    let d = daemon();
    // SAFETY: no arguments.
    if (unsafe { bpf_get_current_pid_tgid() } >> 32) as u32 == d {
        return 0;
    }
    let sig = sig as u32;
    let watched = target == d && self_signal_stops(sig);
    // SAFETY: per the function contract.
    unsafe { decide(self_hook::TASK_KILL, target, sig, 0, Rec::Each, watched) }
}

/// `file_send_sigiotask`: a signal to a thread of the daemon, or of a process it
/// started, because a file somebody pointed at it (`F_SETOWN`) became ready. The
/// kernel checks only the credentials that set the owner, and sends it from
/// whatever runs when the file becomes ready: a kernel worker for a terminal, any
/// process for a device interrupt. So every one is refused, whatever the lineage,
/// and the record names the process it was sent from. None of them asks for any.
///
/// # Safety
/// `p` must be the hook's `struct task_struct *`; LSM program only.
#[inline(always)]
pub unsafe fn on_sigio(p: u64, sig: i32) -> i32 {
    let target = ours(p);
    if target == 0 {
        return 0;
    }
    // SAFETY: no arguments; LSM programs may call it.
    let task = unsafe { bpf_get_current_task_btf() };
    // SAFETY: a `bpf_get_current_task_btf` pointer, as `lineage_get` needs;
    // a non-null lineage pointer is valid for this program run.
    let l = unsafe { lineage_get(task).map_or(EMPTY, |p| *p) };
    let act = Act {
        task: task as u64,
        l: &l,
        hook: self_hook::FILE_SEND_SIGIOTASK,
        target,
        // 0 is `F_SETSIG`'s default.
        arg: if sig == 0 { SIGIO } else { sig as u32 },
        flags: 0,
        effective: effective_now(),
    };
    let mut key = act.key(false);
    if !self_guarded(l.tags) {
        // It need not be the one that asked, and a program with the uid of a
        // scan worker can ask: one key for all of them, or many processes could
        // push the keys of guarded lineages out of `SELF_SEEN`.
        key.tgid = 0;
    }
    act.record(&key);
    if act.effective == EFF_DENIED {
        -EPERM
    } else {
        0
    }
}

/// `task_setrlimit`: a new resource limit for the daemon or a process it
/// started, from another process. The kernel ends a process at its limit of CPU
/// time, and the others can cripple it, so every resource counts, in either
/// direction. A process sets its own, and the daemon those of what it starts.
/// Reading a limit does not come here.
///
/// # Safety
/// `p` must be the hook's `struct task_struct *`; LSM program only.
#[inline(always)]
pub unsafe fn on_setrlimit(p: u64, resource: u32) -> i32 {
    let target = ours(p);
    if target == 0 {
        return 0;
    }
    // SAFETY: no arguments; LSM programs may call it.
    let me = (unsafe { bpf_get_current_pid_tgid() } >> 32) as u32;
    if me == target || me == daemon() {
        return 0;
    }
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::TASK_SETRLIMIT, target, resource, 0, Rec::Each) }
}

/// `ptrace_access_check`: any mode against the daemon or a process it started
/// (ptrace, and the `/proc/<pid>/mem`, `environ` and `maps` opens that check
/// it).
///
/// # Safety
/// `child` must be the hook's `struct task_struct *`; LSM program only.
#[inline(always)]
pub unsafe fn on_ptrace(child: u64, mode: u32) -> i32 {
    let target = ours(child);
    if target == 0 {
        return 0;
    }
    let rec = if mode & PTRACE_MODE_NOAUDIT != 0 {
        Rec::Quiet
    } else {
        Rec::Each
    };
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::PTRACE, target, mode, 0, rec) }
}

/// `bpf`: a read-write `BPF_OBJ_GET` of any pin, `BPF_LINK_GET_FD_BY_ID`
/// of one of the daemon's links (`-ENOENT`, as [`hidden`]), and `BPF_PROG_LOAD` of a [`KERNEL_PROG_TYPES`] program
/// (target: the type). `attr` is the kernel's copy of the attribute
/// (G-19); its first word is the id for every `*_GET_FD_BY_ID` command and
/// the program type for `BPF_PROG_LOAD`.
///
/// # Safety
/// `attr` must be the hook's `union bpf_attr *`; LSM program only.
#[inline(always)]
pub unsafe fn on_bpf(cmd: u32, attr: u64) -> i32 {
    let target = match cmd {
        BPF_OBJ_GET => {
            let mut flags: u32 = 0;
            // SAFETY: a kernel read into `flags`; a failed one leaves 0
            // (read-write, decided).
            unsafe {
                bpf_probe_read_kernel(
                    (&raw mut flags).cast::<c_void>(),
                    4,
                    (attr + OBJ_GET_FILE_FLAGS) as *const c_void,
                )
            };
            if flags & OBJ_GET_NOT_RDWR != 0 {
                return 0;
            }
            0 // no target: the path is not resolved yet
        }
        BPF_LINK_GET_FD_BY_ID => {
            let mut id: u32 = 0;
            // SAFETY: a kernel read into `id`; a failed one leaves 0.
            unsafe {
                bpf_probe_read_kernel((&raw mut id).cast::<c_void>(), 4, attr as *const c_void)
            };
            if !is_self(self_kind::LINK, id) {
                return 0;
            }
            // SAFETY: per the function contract.
            return unsafe { hidden(self_hook::BPF, id, cmd) };
        }
        BPF_PROG_LOAD => {
            let mut t: u32 = 0;
            // SAFETY: a kernel read into `t`; a failed one leaves 0 (allowed).
            unsafe {
                bpf_probe_read_kernel((&raw mut t).cast::<c_void>(), 4, attr as *const c_void)
            };
            if t >= 32 || KERNEL_PROG_TYPES & (1 << t) == 0 {
                return 0;
            }
            // SAFETY: per the function contract.
            return unsafe { decide(self_hook::BPF, t, cmd, probe_shape(attr), Rec::Each, true) };
        }
        _ => return 0,
    };
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::BPF, target, cmd, 0, Rec::Each) }
}

/// [`self_flag::PROBE_SHAPED`] for a `BPF_PROG_LOAD` attribute shaped like a
/// libbpf feature probe: at most [`self_flag::PROBE_MAX_INSNS`]
/// instructions and an empty `prog_name`. 0 when either read fails.
#[inline(always)]
fn probe_shape(attr: u64) -> u32 {
    let mut cnt: u32 = 0;
    let mut name0: u8 = 0;
    // SAFETY: kernel reads into `cnt` and `name0`; each result is checked.
    let ok = unsafe {
        bpf_probe_read_kernel(
            (&raw mut cnt).cast::<c_void>(),
            4,
            (attr + PROG_LOAD_INSN_CNT) as *const c_void,
        ) == 0
            && bpf_probe_read_kernel(
                (&raw mut name0).cast::<c_void>(),
                1,
                (attr + PROG_LOAD_NAME) as *const c_void,
            ) == 0
    };
    if ok && cnt <= self_flag::PROBE_MAX_INSNS && name0 == 0 {
        self_flag::PROBE_SHAPED
    } else {
        0
    }
}

/// `bpf_map`: a new fd for one of the daemon's maps (by id, by pin);
/// `-ENOENT`, as [`hidden`].
///
/// # Safety
/// `map` must be the hook's `struct bpf_map *`; LSM program only.
#[inline(always)]
pub unsafe fn on_bpf_map(map: u64, fmode: u32) -> i32 {
    let id = rd::<u32>(map, &OFF_BPF_MAP_ID).unwrap_or(0);
    if !is_self(self_kind::MAP, id) {
        return 0;
    }
    // SAFETY: per the function contract.
    unsafe { hidden(self_hook::BPF_MAP, id, fmode) }
}

/// `bpf_prog`: a new fd for one of the daemon's programs; `-ENOENT`, as
/// [`hidden`].
///
/// # Safety
/// `prog` must be the hook's `struct bpf_prog *`; LSM program only.
#[inline(always)]
pub unsafe fn on_bpf_prog(prog: u64) -> i32 {
    let id = rd::<u64>(prog, &OFF_BPF_PROG_AUX)
        .and_then(|aux| rd::<u32>(aux, &OFF_BPF_PROG_AUX_ID))
        .unwrap_or(0);
    if !is_self(self_kind::PROG, id) {
        return 0;
    }
    // SAFETY: per the function contract.
    unsafe { hidden(self_hook::BPF_PROG, id, 0) }
}

/// `kernel_read_file`: a module or kexec file (`finit_module`,
/// `kexec_file_load`). Target: the `kernel_read_file_id`.
///
/// # Safety
/// LSM program only.
#[inline(always)]
pub unsafe fn on_kernel_read_file(id: u32) -> i32 {
    if !is_kernel_code(id) {
        return 0;
    }
    // SAFETY: per the function contract.
    unsafe { decide(self_hook::KERNEL_READ_FILE, id, 0, 0, Rec::Each, true) }
}

/// `kernel_load_data`: a module or kexec image from memory (`init_module`,
/// `kexec_load`). Target: the `kernel_load_data_id`.
///
/// # Safety
/// LSM program only.
#[inline(always)]
pub unsafe fn on_kernel_load_data(id: u32) -> i32 {
    if !is_kernel_code(id) {
        return 0;
    }
    // SAFETY: per the function contract.
    unsafe { decide(self_hook::KERNEL_LOAD_DATA, id, 0, 0, Rec::Each, true) }
}

/// `PROC_SUPER_MAGIC`: `s_magic` of every procfs superblock.
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
/// `CGROUP2_SUPER_MAGIC`: the same of cgroup v2.
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
/// `FMODE_WRITE` in `file.f_mode`.
const FMODE_WRITE: u32 = 0x2;
/// `RawSelfProtection.arg` of a `move_mount`: which side is on the pins'
/// bpffs.
const MOVED_FROM: u32 = 1;
const MOVED_ONTO: u32 = 2;

/// The kernel `s_dev` of the mount `path` names; 0 when unreadable.
#[inline(always)]
fn path_dev(path: u64) -> u32 {
    dentry_key(rd::<u64>(path, &OFF_PATH_DENTRY).unwrap_or(0)).dev as u32
}

/// Whether `dev` is the bpffs holding the pins (`SELF_IDS`, kind
/// `BPFFS`).
#[inline(always)]
fn is_pin_fs(dev: u32) -> bool {
    is_self(self_kind::BPFFS, dev)
}

/// `sb_umount`: an unmount (any flags, lazy too) of a mount of the pins'
/// bpffs. Target: its `s_dev`; arg: the flags.
///
/// # Safety
/// `mnt` must be the hook's `struct vfsmount *`; LSM program only.
#[inline(always)]
pub unsafe fn on_sb_umount(mnt: u64, flags: i32) -> i32 {
    let sb = rd::<u64>(mnt, &OFF_VFSMOUNT_SB).unwrap_or(0);
    let dev = rd::<u32>(sb, &OFF_SB_DEV).unwrap_or(0);
    if !is_pin_fs(dev) {
        return 0;
    }
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::SB_UMOUNT, dev, flags as u32, 0, Rec::Each) }
}

/// `move_mount`: moving a mount of the pins' bpffs, or moving any mount
/// onto a directory on it. Target: its `s_dev`; arg: [`MOVED_FROM`] or
/// [`MOVED_ONTO`].
///
/// # Safety
/// `from` and `to` must be the hook's `struct path *`s; LSM program only.
#[inline(always)]
pub unsafe fn on_move_mount(from: u64, to: u64) -> i32 {
    let f = path_dev(from);
    let (dev, side) = if is_pin_fs(f) {
        (f, MOVED_FROM)
    } else {
        let t = path_dev(to);
        if !is_pin_fs(t) {
            return 0;
        }
        (t, MOVED_ONTO)
    };
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::MOVE_MOUNT, dev, side, 0, Rec::Each) }
}

/// `sb_mount`: a `mount(2)` whose target is on the pins' bpffs (a new
/// mount over it or a directory in it, a remount, a bind or move onto it,
/// a propagation change). Target: its `s_dev`; arg: the low 32 bits of the
/// flags. A legacy `MS_MOVE` *of* the bpffs names its source only as a
/// string here, so it is not decided.
///
/// # Safety
/// `path` must be the hook's `struct path *`; LSM program only.
#[inline(always)]
pub unsafe fn on_sb_mount(path: u64, flags: u64) -> i32 {
    let dev = path_dev(path);
    if !is_pin_fs(dev) {
        return 0;
    }
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::SB_MOUNT, dev, flags as u32, 0, Rec::Each) }
}

/// `file`'s name as [`self_proc::key`] has it; zeros when it has none.
#[inline(always)]
fn name_key(file: u64) -> [u64; 2] {
    let dentry = rd::<u64>(file, &OFF_FILE_DENTRY).unwrap_or(0);
    let name = rd::<u64>(dentry, &OFF_DENTRY_NAME).unwrap_or(0);
    if name == 0 {
        return [0; 2];
    }
    let mut buf = [0u8; 16];
    // SAFETY: `buf` is 16 bytes; the helper validates `name` and writes at
    // most 15 bytes and a NUL, leaving the rest zero.
    let n = unsafe { bpf_probe_read_kernel_str(buf.as_mut_ptr().cast(), 16, name as *const _) };
    if n <= 0 {
        return [0; 2];
    }
    // bpfel: the bytes in two little-endian words, as `self_proc::key`.
    // SAFETY: both types are 16 plain bytes.
    unsafe { core::mem::transmute::<[u8; 16], [u64; 2]>(buf) }
}

/// `file_open`: an open of a `/proc/<pid>/` or `/proc/<pid>/task/<tid>/`
/// file of a thread of the daemon or of a process it started, when the file
/// is one of [`self_proc::NAMES`] or is opened for writing. Target: its
/// tgid; arg: the name index, with [`self_proc::WRITE`]. The procfs inode
/// leads to its task: `proc_inode.pid`, then `pid.tasks[PIDTYPE_PID]`.
///
/// This decides before `mm_access()` runs (in the file's own `open`), so
/// the 6.15+ `CAP_PERFMON` grant after a refused `ptrace_access_check`
/// does not reach the daemon's memory.
///
/// # Safety
/// `file` must be the hook's `struct file *`; LSM program only.
#[inline(always)]
pub unsafe fn on_proc_file_open(file: u64) -> i32 {
    if daemon() == 0 {
        return 0;
    }
    let inode = rd::<u64>(file, &OFF_FILE_INODE).unwrap_or(0);
    let sb = rd::<u64>(inode, &OFF_INODE_SB).unwrap_or(0);
    if rd::<u64>(sb, &OFF_SB_MAGIC) != Some(PROC_SUPER_MAGIC) {
        return 0;
    }
    // `container_of(inode, struct proc_inode, vfs_inode)->pid`; null for a
    // procfs file that is not a process's (`/proc/meminfo`, `net/`).
    let ei = inode.wrapping_sub(off(&OFF_PROC_INODE_VFS));
    let pid = rd::<u64>(ei, &OFF_PROC_INODE_PID).unwrap_or(0);
    let first = rd::<u64>(pid, &OFF_PID_TASKS).unwrap_or(0);
    if first == 0 {
        return 0;
    }
    let task = first.wrapping_sub(off(&OFF_TASK_PID_LINKS));
    let target = ours(task);
    if target == 0 {
        return 0;
    }
    let write = rd::<u32>(file, &OFF_FILE_MODE).unwrap_or(0) & FMODE_WRITE != 0;
    let idx = self_proc::index(name_key(file));
    if idx == 0 && !write {
        return 0;
    }
    let mut arg = if write { idx | self_proc::WRITE } else { idx };
    // One state for the verifier, not one per file name. A failed copy
    // loses the name in the record, not the refusal.
    // SAFETY: a value of this program's stack.
    unsafe { launder(&raw mut arg) };
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::PROC_FILE_OPEN, target, arg, 0, Rec::Each) }
}

/// `DAEMON_CGROUP[level]`, 0 when unset.
#[inline(always)]
fn daemon_cgroup(level: u32) -> u64 {
    DAEMON_CGROUP.get(level).copied().unwrap_or(0)
}

/// How far above the daemon's own cgroup the directory with inode number
/// `ino` is: 0 for its own; `None` for any other directory.
#[inline(always)]
fn daemon_cgroup_level(ino: u64) -> Option<u32> {
    let mut level = 0;
    while level < DAEMON_CGROUP_LEVELS {
        let at = daemon_cgroup(level);
        if at == 0 {
            return None;
        }
        if at == ino {
            return Some(level);
        }
        level += 1;
    }
    None
}

/// Whether the cgroup directory `dentry` is below the daemon's own cgroup. A
/// single thread can only be moved to a cgroup there.
#[inline(always)]
fn below_daemon_cgroup(mut dentry: u64) -> bool {
    let own = daemon_cgroup(0);
    let mut up = 0;
    while own != 0 && up < DAEMON_CGROUP_LEVELS {
        dentry = rd::<u64>(dentry, &OFF_DENTRY_PARENT).unwrap_or(0);
        let inode = rd::<u64>(dentry, &OFF_DENTRY_INODE).unwrap_or(0);
        if rd::<u64>(inode, &OFF_INODE_INO) == Some(own) {
            return true;
        }
        up += 1;
    }
    false
}

/// `file_open`: an open for writing of a control file that acts on the
/// daemon, in its own cgroup or in one above it (a freeze, a kill or a limit
/// there reaches everything below), or on a thread of it, in a cgroup below.
/// Above its own, the files a container tool writes for its own cgroups stay
/// open to it ([`self_cgroup::OPEN_ABOVE`]). One below counts as its own.
///
/// # Safety
/// `file` must be the hook's `struct file *`; LSM program only.
#[inline(always)]
pub unsafe fn on_cgroup_file_open(file: u64) -> i32 {
    if rd::<u32>(file, &OFF_FILE_MODE).unwrap_or(0) & FMODE_WRITE == 0 {
        return 0;
    }
    let d = daemon();
    if d == 0 {
        return 0;
    }
    let inode = rd::<u64>(file, &OFF_FILE_INODE).unwrap_or(0);
    let sb = rd::<u64>(inode, &OFF_INODE_SB).unwrap_or(0);
    if rd::<u64>(sb, &OFF_SB_MAGIC) != Some(CGROUP2_SUPER_MAGIC) {
        return 0;
    }
    let dentry = rd::<u64>(file, &OFF_FILE_DENTRY).unwrap_or(0);
    let dir = rd::<u64>(dentry, &OFF_DENTRY_PARENT).unwrap_or(0);
    let inode = rd::<u64>(dir, &OFF_DENTRY_INODE).unwrap_or(0);
    let level = match daemon_cgroup_level(rd::<u64>(inode, &OFF_INODE_INO).unwrap_or(0)) {
        Some(level) => level,
        None if below_daemon_cgroup(dir) => 0,
        None => return 0,
    };
    let idx = self_cgroup::index(name_key(file));
    if level > 0 && idx != 0 && idx <= self_cgroup::OPEN_ABOVE {
        return 0;
    }
    let mut arg = idx | level << self_cgroup::LEVEL_SHIFT;
    // As in `on_proc_file_open`: one state, not one per name and level.
    // SAFETY: a value of this program's stack.
    unsafe { launder(&raw mut arg) };
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::CGROUP_FILE_OPEN, d, arg, 0, Rec::Each) }
}

/// `cgroup_attach_task`: the daemon (`whole`), or one thread of it, was moved
/// to another cgroup. `DAEMON_CGROUP` follows the whole daemon, so the
/// guard on the control files does; a thread's cgroup is below and guarded
/// there. The move is recorded, and so is that of a process the daemon started
/// when a guarded lineage made it.
/// A tracepoint after the fact refuses nothing.
/// A move in a v1 hierarchy leaves the v2 cgroup, read here, as it was.
///
/// # Safety
/// `p` must be the tracepoint's `struct task_struct *`.
#[inline(always)]
pub unsafe fn on_cgroup_move(p: u64, whole: bool) {
    let target = ours(p);
    if target == 0 {
        return;
    }
    let is_daemon = target == daemon();
    let css = rd::<u64>(p, &OFF_TASK_CGROUPS).unwrap_or(0);
    let cgrp = rd::<u64>(css, &OFF_CSS_SET_DFL_CGRP).unwrap_or(0);
    let mut kn = rd::<u64>(cgrp, &OFF_CGROUP_KN).unwrap_or(0);
    let mut moved = false;
    let mut level = 0;
    while level < DAEMON_CGROUP_LEVELS {
        // The root has no parent, and ends the list.
        let parent = rd::<u64>(kn, &OFF_KN_PARENT).unwrap_or(0);
        let id = if parent == 0 {
            0
        } else {
            rd::<u64>(kn, &OFF_KN_ID).unwrap_or(0)
        };
        if let Some(slot) = DAEMON_CGROUP.get_ptr_mut(level) {
            // SAFETY: a value of a pinned array map, valid for this run.
            unsafe {
                moved |= level == 0 && *slot != id;
                if whole && is_daemon {
                    *slot = id;
                }
            }
        }
        kn = parent;
        level += 1;
    }
    if !moved {
        return;
    }
    // SAFETY: no arguments; tracing programs may call it.
    let task = unsafe { bpf_get_current_task_btf() };
    // SAFETY: a `bpf_get_current_task_btf` pointer, as `lineage_get` needs;
    // a non-null lineage pointer is valid for this program run.
    let l = unsafe { lineage_get(task).map_or(EMPTY, |p| *p) };
    let guarded = self_guarded(l.tags);
    if !guarded && !is_daemon {
        return;
    }
    let act = Act {
        task: task as u64,
        l: &l,
        hook: self_hook::CGROUP_ATTACH_TASK,
        target,
        arg: 0,
        flags: if guarded { 0 } else { self_flag::RECORD_ONLY },
        effective: EFF_AUDIT,
    };
    if guarded {
        act.record(&act.key(false));
    } else {
        record_only(&act);
    }
}

/// `kernel_module_request`: a module autoload (`request_module`: a netdev
/// type, a protocol family, a filesystem). The kernel asks in the
/// requester's context, then loads the module from a `modprobe` started
/// outside every lineage, which `kernel_read_file` cannot attribute. Every
/// request is decided; target and arg 0.
///
/// # Safety
/// LSM program only.
#[inline(always)]
pub unsafe fn on_kernel_module_request() -> i32 {
    // SAFETY: per the function contract.
    unsafe { verdict(self_hook::KERNEL_MODULE_REQUEST, 0, 0, 0, Rec::Each) }
}
