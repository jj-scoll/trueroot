//! W5 spike programs (S1-S4). Throwaway; results are in
//! `docs/superpowers/specs/2026-12-01-w5-spike-results.md`.
//!
//! Each question has its own programs so one verifier rejection cannot hide
//! another answer. The runner loads programs one by one and prints each
//! verdict.
#![cfg_attr(target_arch = "bpf", no_std)]
#![cfg_attr(target_arch = "bpf", no_main)]

#[cfg(not(target_arch = "bpf"))]
use aya_ebpf as _;
#[cfg(not(target_arch = "bpf"))]
use trueroot_common as _;

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[cfg(target_arch = "bpf")]
mod prog {
    use core::{ffi::c_void, mem::size_of, ptr};

    use aya_ebpf::{
        EbpfContext,
        bindings::{__sk_buff, BPF_F_NO_PREALLOC, bpf_map_type, bpf_sock, seq_file, task_struct},
        btf_maps::{Array, HashMap, RingBuf},
        helpers::{
            bpf_get_current_pid_tgid, bpf_probe_read_kernel,
            generated::{
                bpf_get_current_cgroup_id, bpf_ktime_get_boot_ns, bpf_send_signal, bpf_seq_write,
                bpf_sk_cgroup_id, bpf_sk_fullsock, bpf_skb_cgroup_id, bpf_task_storage_get,
            },
        },
        macros::{btf_map, btf_tracepoint, cgroup_skb, lsm},
        programs::{BtfTracePointContext, LsmContext, SkBuffContext},
    };
    use trueroot_common::TaskLineage;

    const EPERM: i32 = 1;
    const SIGKILL: u32 = 9;

    // ---- kernel offsets, written by the runner from /sys/kernel/btf/vmlinux
    // (same pattern as crates/trueroot-ebpf/src/offsets.rs).

    macro_rules! offsets {
        ($($name:ident),* $(,)?) => {
            $( #[unsafe(no_mangle)] pub static $name: u64 = 0; )*
        };
    }
    offsets! {
        OFF_TASK_PID,
        OFF_TASK_TGID,
        OFF_TASK_GROUP_LEADER,
        OFF_TASK_START_BOOTTIME,
        OFF_TASK_EXIT_STATE,
    }

    #[inline(always)]
    fn rd<T>(base: u64, field: &'static u64) -> Option<T> {
        if base == 0 {
            return None;
        }
        // SAFETY: volatile so the compile-time 0 is not folded in.
        let off = unsafe { ptr::read_volatile(field) };
        // SAFETY: bpf_probe_read_kernel validates the address.
        unsafe { bpf_probe_read_kernel((base + off) as *const T).ok() }
    }

    #[inline(always)]
    fn cur_tgid() -> u32 {
        (bpf_get_current_pid_tgid() >> 32) as u32
    }

    #[inline(always)]
    fn bump(m: &Array<u64, 16>, i: u32) {
        if let Some(p) = m.get_ptr_mut(i) {
            // SAFETY: a live array slot. Not atomic; good enough for a spike.
            unsafe { *p += 1 };
        }
    }

    #[inline(always)]
    fn put(m: &Array<u64, 16>, i: u32, v: u64) {
        if let Some(p) = m.get_ptr_mut(i) {
            // SAFETY: a live array slot.
            unsafe { *p = v };
        }
    }

    // =====================================================================
    // S1: lsm/task_alloc deny, and bpf_send_signal(SIGKILL) from LSM programs.

    /// tgid -> 1. A process in here is "doomed".
    #[btf_map]
    static S1_TARGETS: HashMap<u32, u32, 64> = HashMap::new();
    /// 0 forks denied (deny prog), 1 forks denied (kill prog),
    /// 2 last bpf_send_signal rc from task_alloc, 3 execs denied,
    /// 4 last bpf_send_signal rc from bprm_check_security.
    #[btf_map]
    static S1_STATS: Array<u64, 16> = Array::new();

    #[inline(always)]
    fn s1_target() -> bool {
        // SAFETY: the value is not kept past this expression.
        unsafe { S1_TARGETS.get(&cur_tgid()) }.is_some()
    }

    /// task_alloc(struct task_struct *task, unsigned long clone_flags); the
    /// trailing argument is the previous LSM's verdict.
    #[lsm(hook = "task_alloc")]
    pub fn w5_ta_deny(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(2);
        if prev != 0 {
            return prev;
        }
        if !s1_target() {
            return 0;
        }
        bump(&S1_STATS, 0);
        -EPERM
    }

    #[lsm(hook = "task_alloc")]
    pub fn w5_ta_kill(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(2);
        if prev != 0 {
            return prev;
        }
        if !s1_target() {
            return 0;
        }
        bump(&S1_STATS, 1);
        // SAFETY: plain helper call.
        let rc = unsafe { bpf_send_signal(SIGKILL) };
        put(&S1_STATS, 2, rc as u64);
        -EPERM
    }

    /// bprm_check_security(struct linux_binprm *bprm).
    #[lsm(hook = "bprm_check_security")]
    pub fn w5_bprm_kill(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(1);
        if prev != 0 {
            return prev;
        }
        if !s1_target() {
            return 0;
        }
        bump(&S1_STATS, 3);
        // SAFETY: plain helper call.
        let rc = unsafe { bpf_send_signal(SIGKILL) };
        put(&S1_STATS, 4, rc as u64);
        -EPERM
    }

    // =====================================================================
    // S2: iter/task reading TASK_LINEAGE.

    /// Same hand-written definition as crates/trueroot-ebpf/src/maps.rs, so
    /// the runner can point it at the daemon's pin.
    #[repr(C)]
    pub struct TaskStorageDef {
        r#type: *const [i32; bpf_map_type::BPF_MAP_TYPE_TASK_STORAGE as usize],
        key: *const i32,
        value: *const TaskLineage,
        max_entries: *const [i32; 0],
        map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
    }
    // SAFETY: BTF placeholders, never dereferenced.
    unsafe impl Sync for TaskStorageDef {}

    #[btf_map]
    pub static TASK_LINEAGE: TaskStorageDef = TaskStorageDef {
        r#type: ptr::null(),
        key: ptr::null(),
        value: ptr::null(),
        max_entries: ptr::null(),
        map_flags: ptr::null(),
    };

    /// 0 tasks visited, 1 tasks with storage, 2 bpf_seq_write failures.
    #[btf_map]
    static S2_STATS: Array<u64, 16> = Array::new();

    /// `struct bpf_iter_meta` (include/linux/bpf.h): seq is the first member.
    #[repr(C)]
    pub struct IterMeta {
        seq: *mut seq_file,
        session_id: u64,
        seq_num: u64,
    }

    /// `struct bpf_iter__task` (kernel/bpf/task_iter.c): meta, then task.
    #[repr(C)]
    pub struct IterTaskCtx {
        meta: *mut IterMeta,
        task: *mut task_struct,
    }

    #[repr(C)]
    pub struct IterRec {
        pid: u32,
        tgid: u32,
        start_ns: u64,
        exit_state: u32,
        tags: u32,
        session_tgid: u32,
        _pad: u32,
        session_start_ns: u64,
    }

    /// aya-ebpf-macros 0.4 has no iterator macro; the section name is what
    /// aya-obj 0.6 keys on (`"iter"` in obj.rs).
    #[unsafe(no_mangle)]
    #[unsafe(link_section = "iter/task")]
    pub extern "C" fn w5_iter_task(ctx: *mut IterTaskCtx) -> i32 {
        // SAFETY: ctx is the iterator context; both loads are ctx reads.
        let (meta, task) = unsafe { ((*ctx).meta, (*ctx).task) };
        if task.is_null() {
            return 0;
        }
        bump(&S2_STATS, 0);
        // SAFETY: task is the non-null BTF task pointer from the context.
        let p = unsafe {
            bpf_task_storage_get(
                ptr::from_ref(&TASK_LINEAGE).cast_mut().cast(),
                task,
                ptr::null_mut(),
                0,
            )
        }
        .cast::<TaskLineage>();
        if p.is_null() {
            return 0;
        }
        bump(&S2_STATS, 1);
        // SAFETY: non-null storage value.
        let l = unsafe { &*p };
        let t = task as u64;
        let rec = IterRec {
            pid: rd::<i32>(t, &OFF_TASK_PID).unwrap_or(0) as u32,
            tgid: rd::<i32>(t, &OFF_TASK_TGID).unwrap_or(0) as u32,
            start_ns: rd::<u64>(t, &OFF_TASK_GROUP_LEADER)
                .and_then(|g| rd::<u64>(g, &OFF_TASK_START_BOOTTIME))
                .unwrap_or(0),
            exit_state: rd::<i32>(t, &OFF_TASK_EXIT_STATE).unwrap_or(-1) as u32,
            tags: l.tags,
            session_tgid: l.agent_session.root_tgid,
            _pad: 0,
            session_start_ns: l.agent_session.root_start_ns,
        };
        // SAFETY: meta is a BTF pointer; seq is its first member.
        let seq = unsafe { (*meta).seq };
        // SAFETY: rec is a live, fully initialised stack value.
        let rc = unsafe {
            bpf_seq_write(
                seq,
                ptr::from_ref(&rec).cast::<c_void>(),
                size_of::<IterRec>() as u32,
            )
        };
        if rc != 0 {
            bump(&S2_STATS, 2);
        }
        0
    }

    // =====================================================================
    // S3: cgroup_skb on the root cgroup, with an in-program lease.

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct S3State {
        until_boot_ns: u64,
        /// Base test port. Egress drops dst == port; ingress drops
        /// dst == port + 1. Nothing else is ever dropped.
        port: u32,
        _pad: u32,
    }

    #[btf_map]
    static S3_STATE: Array<S3State, 1> = Array::new();
    /// 0 egress dropped, 1 egress passed (lease over),
    /// 4 ingress dropped, 5 ingress passed (lease over).
    #[btf_map]
    static S3_STATS: Array<u64, 16> = Array::new();
    /// Four observers, four slots each: count, cgroup id, current pid_tgid,
    /// dst port. 0 skb_cgroup_id, 4 sk_cgroup_id(skb->sk),
    /// 8 sk_cgroup_id(sk_fullsock(skb->sk)), 12 get_current_cgroup_id.
    #[btf_map]
    static S3_SEEN: Array<u64, 16> = Array::new();

    /// (base port, dst port) of an IPv4 TCP/UDP packet, else None.
    /// cgroup_skb data starts at the network header.
    #[inline(always)]
    fn s3_ports(ctx: &SkBuffContext) -> Option<(u16, u16, u64)> {
        let st = S3_STATE.get(0)?;
        let vihl: u8 = ctx.load(0).ok()?;
        if vihl >> 4 != 4 {
            return None;
        }
        let proto: u8 = ctx.load(9).ok()?;
        if proto != 6 && proto != 17 {
            return None;
        }
        let ihl = usize::from(vihl & 0x0f) * 4;
        let dport = u16::from_be(ctx.load::<u16>(ihl + 2).ok()?);
        Some((st.port as u16, dport, st.until_boot_ns))
    }

    #[inline(always)]
    fn s3_decide(ctx: &SkBuffContext, add: u16, stat: u32) -> i32 {
        let Some((base, dport, until)) = s3_ports(ctx) else {
            return 1;
        };
        if dport != base + add {
            return 1;
        }
        // SAFETY: plain helper call.
        if unsafe { bpf_ktime_get_boot_ns() } > until {
            bump(&S3_STATS, stat + 1);
            return 1;
        }
        bump(&S3_STATS, stat);
        0
    }

    #[cgroup_skb(egress)]
    pub fn w5_egress(ctx: SkBuffContext) -> i32 {
        s3_decide(&ctx, 0, 0)
    }

    #[cgroup_skb(ingress)]
    pub fn w5_ingress(ctx: SkBuffContext) -> i32 {
        s3_decide(&ctx, 1, 4)
    }

    #[inline(always)]
    fn s3_observed(ctx: &SkBuffContext) -> Option<u16> {
        let (base, dport, _) = s3_ports(ctx)?;
        (dport >= base && dport <= base + 2).then_some(dport)
    }

    #[inline(always)]
    fn s3_record(slot: u32, id: u64, dport: u16) {
        bump(&S3_SEEN, slot);
        put(&S3_SEEN, slot + 1, id);
        put(&S3_SEEN, slot + 2, bpf_get_current_pid_tgid());
        put(&S3_SEEN, slot + 3, u64::from(dport));
    }

    #[cgroup_skb(ingress)]
    pub fn w5_obs_skb(ctx: SkBuffContext) -> i32 {
        if let Some(dport) = s3_observed(&ctx) {
            // SAFETY: the program's own context.
            let id = unsafe { bpf_skb_cgroup_id(ctx.as_ptr().cast::<__sk_buff>()) };
            s3_record(0, id, dport);
        }
        1
    }

    #[inline(always)]
    fn skb_sk(ctx: &SkBuffContext) -> *mut bpf_sock {
        // SAFETY: a context field read the verifier checks.
        unsafe { (*ctx.as_ptr().cast::<__sk_buff>()).__bindgen_anon_2.sk }
    }

    #[cgroup_skb(ingress)]
    pub fn w5_obs_sk(ctx: SkBuffContext) -> i32 {
        if let Some(dport) = s3_observed(&ctx) {
            let sk = skb_sk(&ctx);
            if sk.is_null() {
                s3_record(4, u64::MAX, dport);
                return 1;
            }
            // SAFETY: non-null socket pointer from the context.
            let id = unsafe { bpf_sk_cgroup_id(sk.cast()) };
            s3_record(4, id, dport);
        }
        1
    }

    #[cgroup_skb(ingress)]
    pub fn w5_obs_skf(ctx: SkBuffContext) -> i32 {
        if let Some(dport) = s3_observed(&ctx) {
            let sk = skb_sk(&ctx);
            if sk.is_null() {
                s3_record(8, u64::MAX, dport);
                return 1;
            }
            // SAFETY: non-null socket pointer from the context.
            let full = unsafe { bpf_sk_fullsock(sk) };
            if full.is_null() {
                s3_record(8, u64::MAX - 1, dport);
                return 1;
            }
            // SAFETY: non-null full socket.
            let id = unsafe { bpf_sk_cgroup_id(full.cast()) };
            s3_record(8, id, dport);
        }
        1
    }

    #[cgroup_skb(ingress)]
    pub fn w5_obs_cur(ctx: SkBuffContext) -> i32 {
        if let Some(dport) = s3_observed(&ctx) {
            // SAFETY: plain helper call.
            let id = unsafe { bpf_get_current_cgroup_id() };
            s3_record(12, id, dport);
        }
        1
    }

    // =====================================================================
    // S4: which signals does lsm/task_kill see, against signal_generate.

    #[btf_map]
    static S4_TARGETS: HashMap<u32, u32, 64> = HashMap::new();

    #[repr(C)]
    pub struct S4Rec {
        /// 1 lsm/task_kill, 2 tp_btf/signal_generate.
        src: u32,
        sig: u32,
        target_pid: u32,
        target_tgid: u32,
        sender_tgid: u32,
        /// 0 SEND_SIG_NOINFO, 1 SEND_SIG_PRIV, 2 a real kernel_siginfo.
        info_kind: u32,
        si_code: i32,
        _pad: u32,
    }

    #[btf_map]
    static S4_LOG: RingBuf<S4Rec, { 256 << 10 }> = RingBuf::new();

    #[inline(always)]
    fn s4_log(src: u32, sig: i32, task: u64, info: u64) {
        let target_tgid = rd::<i32>(task, &OFF_TASK_TGID).unwrap_or(0) as u32;
        // SAFETY: the value is not kept.
        if unsafe { S4_TARGETS.get(&target_tgid) }.is_none() {
            return;
        }
        // si_code is the third int of siginfo on every arch without
        // __ARCH_HAS_SWAPPED_SIGINFO (include/uapi/asm-generic/siginfo.h).
        let (info_kind, si_code) = match info {
            0 => (0, 0),
            1 => (1, 0),
            // SAFETY: bpf_probe_read_kernel validates the address.
            p => (2, unsafe {
                bpf_probe_read_kernel((p + 8) as *const i32).unwrap_or(i32::MIN)
            }),
        };
        let rec = S4Rec {
            src,
            sig: sig as u32,
            target_pid: rd::<i32>(task, &OFF_TASK_PID).unwrap_or(0) as u32,
            target_tgid,
            sender_tgid: cur_tgid(),
            info_kind,
            si_code,
            _pad: 0,
        };
        let _ = S4_LOG.output(&rec, 0);
    }

    /// task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig,
    /// const struct cred *cred). Observes only; never denies.
    #[lsm(hook = "task_kill")]
    pub fn w5_task_kill(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(4);
        s4_log(1, ctx.arg(2), ctx.arg(0), ctx.arg(1));
        prev
    }

    /// signal_generate(int sig, struct kernel_siginfo *info,
    /// struct task_struct *task, int group, int result).
    #[btf_tracepoint(function = "signal_generate")]
    pub fn w5_sig_gen(ctx: BtfTracePointContext) -> i32 {
        s4_log(2, ctx.arg(0), ctx.arg(2), ctx.arg(1));
        0
    }
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(target_arch = "bpf"))]
fn main() {}
