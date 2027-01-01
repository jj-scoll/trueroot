//! Ring-buffer records and drop counting.
//!
//! [`reserve`] takes room for telemetry: when `EVENTS` is full the record is
//! dropped and counted in `DROPS[kind]`. [`reserve_alert`] is for alerts,
//! which overflow into `ALERTS` and are dropped only when both are full.
//! (The brief's `emit<T>(&T)` copies from the stack; `RawExec` is 1168
//! bytes, over the 512-byte BPF stack, so records are built in place in
//! the reservation instead.)

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid,
        generated::{bpf_get_smp_processor_id, bpf_ktime_get_boot_ns},
    },
    maps::ring_buf::RingBufEntry,
};
use trueroot_common::{EventHeader, RAW_VERSION, TaskLineage, seq};

use crate::maps::{ALERT_SEQ, ALERTS, DROPS, EVENTS, SEQ, XCOUNT};
use crate::offsets::{
    OFF_CRED_EUID, OFF_CRED_UID, OFF_TASK_CRED, OFF_TASK_PID, parent_tgid_of, process_start_ns, rd,
    tgid_of,
};

/// Adds one to the calling CPU's `DROPS[idx]`.
#[inline(always)]
pub fn count_drop(idx: u32) {
    if let Some(p) = DROPS.get_ptr_mut(idx) {
        // SAFETY: a per-CPU slot, valid for the program run.
        unsafe { *p += 1 };
    }
}

/// Adds one to the shared `XCOUNT[idx]` (item 8 C), atomically: execs on
/// two CPUs bump the same slot.
///
/// `AtomicU64::fetch_add` does not exist on the BPF target (it has no
/// compare-and-swap, so no `target_has_atomic`); the intrinsic under it
/// does. Its result must stay unused: LLVM then emits the plain atomic add
/// every kernel since 5.8 runs, and refuses the fetching form at the
/// object's BPF CPU version (see [`stamp_seq`]).
#[inline(always)]
pub fn count_x(idx: u32) {
    if let Some(p) = XCOUNT.get_ptr_mut(idx) {
        // SAFETY: `p` is a valid, aligned map value for the program run.
        unsafe { add_one(p) };
    }
}

/// Adds one to a counter that CPUs share.
///
/// # Safety
/// `p` must be a valid, aligned map value.
#[inline(always)]
pub unsafe fn add_one(p: *mut u64) {
    use core::intrinsics::{AtomicOrdering, atomic_xadd};
    // SAFETY: per the function contract.
    let _ = unsafe { atomic_xadd::<u64, u64, { AtomicOrdering::Relaxed }>(p, 1) };
}

/// Which ring a record was reserved in, and so which map counts its
/// sequence.
#[derive(Clone, Copy)]
pub enum RingId {
    Events,
    Alerts,
}

/// Stamps `h` with the calling CPU's next sequence of `ring`
/// ([`trueroot_common::seq`]) and counts it in `SEQ` or `ALERT_SEQ`.
///
/// Call it once per record, after the reserve succeeded and after the
/// zeroing (which would clear it), and never for a reserve that failed:
/// userspace reads a sequence that never arrives as a record reserved and
/// not delivered (EDR item 4).
///
/// # Safety
/// `h` must point at writable memory for an `EventHeader`.
#[inline(always)]
pub unsafe fn stamp_seq(h: *mut EventHeader, ring: RingId) {
    let slot = match ring {
        RingId::Events => SEQ.get_ptr_mut(0),
        RingId::Alerts => ALERT_SEQ.get_ptr_mut(0),
    };
    let Some(p) = slot else {
        return;
    };
    // Not an atomic fetch-add: at the object's BPF CPU version LLVM refuses
    // one whose result is used ("Invalid usage of the XADD return value").
    // A program that interrupts this one on the same CPU (a softirq's
    // cgroup program) between the load and the store can make two records
    // share a sequence, or rewind the counter to a value already stamped.
    // Every value stored is one more than a value stamped, so the stamped
    // values never skip one: a duplicate can hide a discard, a false gap
    // cannot happen.
    // SAFETY: `p` is this CPU's slot, valid for the program run.
    let n = unsafe { *p };
    // SAFETY: as above.
    unsafe { *p = n.wrapping_add(1) };
    // SAFETY: no arguments. A BPF program does not migrate while it runs,
    // so this is the CPU whose slot `p` is.
    let cpu = unsafe { bpf_get_smp_processor_id() };
    // SAFETY: per the function contract.
    unsafe { (*h).seq = seq::pack(cpu, n) };
}

/// Reserves a zeroed `T` in `EVENTS`, stamped with its ring sequence
/// ([`stamp_seq`]); on a full ring counts `DROPS[drop]`. Every `T` starts
/// with an `EventHeader`.
#[inline(always)]
pub fn reserve<T: 'static>(drop: u32) -> Option<RingBufEntry<T>> {
    const { assert!(size_of::<T>() >= size_of::<EventHeader>()) };
    match EVENTS.reserve_untyped::<T>(0) {
        Some(e) => Some(zeroed_and_stamped(e, RingId::Events)),
        None => {
            count_drop(drop);
            None
        }
    }
}

/// [`reserve`] for a record that is no loss when the ring is full.
#[inline(always)]
pub fn reserve_uncounted<T: 'static>() -> Option<RingBufEntry<T>> {
    const { assert!(size_of::<T>() >= size_of::<EventHeader>()) };
    let e = EVENTS.reserve_untyped::<T>(0)?;
    Some(zeroed_and_stamped(e, RingId::Events))
}

/// Room for an alert: in `EVENTS`, or in `ALERTS` when that is full. Not
/// zeroed, not stamped, and nothing is counted when both are full.
#[inline(always)]
pub fn reserve_alert_raw<T: 'static>() -> Option<(RingBufEntry<T>, RingId)> {
    if let Some(e) = EVENTS.reserve_untyped::<T>(0) {
        return Some((e, RingId::Events));
    }
    ALERTS.reserve_untyped::<T>(0).map(|e| (e, RingId::Alerts))
}

/// [`reserve`] for an alert: counts `DROPS[drop]` only when both rings are
/// full.
#[inline(always)]
pub fn reserve_alert<T: 'static>(drop: u32) -> Option<RingBufEntry<T>> {
    const { assert!(size_of::<T>() >= size_of::<EventHeader>()) };
    match reserve_alert_raw::<T>() {
        Some((e, ring)) => Some(zeroed_and_stamped(e, ring)),
        None => {
            count_drop(drop);
            None
        }
    }
}

/// `e`, reserved in `ring`, all zero but for its sequence. Every `T` starts
/// with an `EventHeader`.
#[inline(always)]
fn zeroed_and_stamped<T: 'static>(mut e: RingBufEntry<T>, ring: RingId) -> RingBufEntry<T> {
    // SAFETY: the reservation is size_of::<T>() writable bytes; every Raw*
    // type is valid when all-zero. Zeroing first means no stale ring bytes
    // reach userspace in fields left unset.
    unsafe { core::ptr::write_bytes(e.as_mut_ptr(), 0, 1) };
    // SAFETY: every record starts with its header (the callers assert the
    // size); the reservation is writable.
    unsafe { stamp_seq(e.as_mut_ptr().cast(), ring) };
    e
}

/// Fills `h` for a `kind` record of `len` bytes about `task` holding `l`.
///
/// # Safety
/// `h` must point at writable memory for an `EventHeader`.
#[inline(always)]
pub unsafe fn fill_header(h: *mut EventHeader, kind: u16, len: usize, task: u64, l: &TaskLineage) {
    let cred = rd::<u64>(task, &OFF_TASK_CRED).unwrap_or(0);
    // SAFETY: per the function contract.
    unsafe {
        (*h).kind = kind;
        (*h).version = RAW_VERSION;
        (*h).len = len as u32;
        (*h).ts_boot_ns = bpf_ktime_get_boot_ns();
        (*h).tgid = tgid_of(task);
        (*h).pid = rd::<i32>(task, &OFF_TASK_PID).unwrap_or(0) as u32;
        (*h).ppid = parent_tgid_of(task);
        (*h).uid = rd::<u32>(cred, &OFF_CRED_UID).unwrap_or(u32::MAX);
        (*h).euid = rd::<u32>(cred, &OFF_CRED_EUID).unwrap_or(u32::MAX);
        (*h).start_ns = process_start_ns(task);
        (*h).lineage = *l;
    }
}

/// Fills `h` for a record from a cgroup program, which has no task: no
/// start time (userspace resolves `tgid`), no parent, and `uid` for both
/// ids.
///
/// # Safety
/// `h` must point at writable memory for an `EventHeader`.
#[inline(always)]
pub unsafe fn fill_header_net(
    h: *mut EventHeader,
    kind: u16,
    len: u32,
    tgid: u32,
    uid: u32,
    l: &TaskLineage,
) {
    // SAFETY: per the function contract.
    unsafe {
        (*h).kind = kind;
        (*h).version = RAW_VERSION;
        (*h).len = len;
        (*h).ts_boot_ns = bpf_ktime_get_boot_ns();
        (*h).tgid = tgid;
        (*h).pid = tgid;
        (*h).ppid = 0;
        (*h).uid = uid;
        (*h).euid = uid;
        (*h).start_ns = 0;
        (*h).lineage = *l;
    }
}

/// The calling thread's pid (kernel tid).
#[inline(always)]
pub fn current_pid() -> u32 {
    bpf_get_current_pid_tgid() as u32
}
