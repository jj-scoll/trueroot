//! Kernel side of trueroot. Built for `bpfel-unknown-none` by `trueroot/build.rs`.
//! On any other target this is an empty program so `cargo clippy --workspace` works.
//!
//! Program names are the kernel-visible names: they start with `trueroot_`
//! and fit the 15 bytes the kernel keeps. The exceptions are the
//! test programs `test_verifier_reject` and `test_reject_exec`, which the
//! verifier always rejects, so they never appear in the kernel's program list.
#![cfg_attr(target_arch = "bpf", no_std)]
#![cfg_attr(target_arch = "bpf", no_main)]
// `events::count_x`: the BPF target has no stable atomic add.
#![cfg_attr(target_arch = "bpf", feature(core_intrinsics))]
#![cfg_attr(target_arch = "bpf", allow(internal_features))]

#[cfg(target_arch = "bpf")]
mod ancestry;
#[cfg(target_arch = "bpf")]
mod argv;
#[cfg(target_arch = "bpf")]
mod av;
#[cfg(target_arch = "bpf")]
mod dns;
#[cfg(target_arch = "bpf")]
mod egress;
#[cfg(target_arch = "bpf")]
mod events;
#[cfg(target_arch = "bpf")]
mod exec;
#[cfg(target_arch = "bpf")]
mod exit;
#[cfg(target_arch = "bpf")]
mod fim;
#[cfg(target_arch = "bpf")]
mod foreign;
#[cfg(target_arch = "bpf")]
mod fork;
#[cfg(target_arch = "bpf")]
mod guard;
#[cfg(target_arch = "bpf")]
mod hooks;
#[cfg(target_arch = "bpf")]
mod inherit;
#[cfg(target_arch = "bpf")]
mod iter;
#[cfg(target_arch = "bpf")]
mod lineage;
#[cfg(target_arch = "bpf")]
mod maps;
#[cfg(target_arch = "bpf")]
mod net;
#[cfg(target_arch = "bpf")]
mod offsets;
#[cfg(target_arch = "bpf")]
mod policy;
#[cfg(target_arch = "bpf")]
mod response;
#[cfg(target_arch = "bpf")]
mod selfprot;

// On the host build the programs are cfg'd out; keep the pinned aya-ebpf
// dependency linked in so it is not reported unused.
#[cfg(not(target_arch = "bpf"))]
use aya_ebpf as _;

// Compile-time proof the kernel side links the shared contract.
const _: () = assert!(trueroot_common::tags::ALL == 255);
// The kernel side of the record boundary (`trueroot-common/tests/layout.rs`
// pins the same on the user side): web-runtime slice 4's `web_session` is
// the lineage's last 16 bytes, and every header grows by them.
const _: () = {
    use core::mem::{offset_of, size_of};
    use trueroot_common::{EventHeader, RAW_VERSION, SessionMark, TaskLineage};
    assert!(size_of::<TaskLineage>() == 64);
    assert!(offset_of!(TaskLineage, web_session) == 48);
    assert!(size_of::<EventHeader>() == 112);
    assert!(offset_of!(EventHeader, lineage) == 48);
    assert!(size_of::<SessionMark>() == 40);
    assert!(offset_of!(SessionMark, tag_filter) == 4);
    // EDR item 4: the ring sequence in the header's former spare word.
    assert!(offset_of!(EventHeader, seq) == 36);
    assert!(RAW_VERSION == 5);
};

/// Licence string the kernel reads from the object's `license` section.
#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[cfg(target_arch = "bpf")]
mod programs {
    use aya_ebpf::{
        macros::{btf_tracepoint, fentry, fexit, lsm},
        programs::{BtfTracePointContext, FEntryContext, FExitContext, LsmContext},
    };
    use trueroot_common::xcount;

    /// `response`, loaded on demand: lists the tasks that have an agent
    /// session. aya-ebpf-macros has no iterator macro; aya-obj keys on the
    /// section name.
    #[unsafe(no_mangle)]
    #[unsafe(link_section = "iter/task")]
    pub extern "C" fn trueroot_iter(ctx: *mut crate::iter::IterTaskCtx) -> i32 {
        // SAFETY: this is the iter/task program; ctx is its context.
        unsafe { crate::iter::on_task(ctx) }
    }

    /// `core` group: lineage at exec, and the `RawExec` record.
    #[btf_tracepoint(function = "sched_process_exec")]
    pub fn trueroot_exec(ctx: BtfTracePointContext) -> i32 {
        // Item 8 C: counted before anything can return early, so the count
        // is the times this program ran.
        crate::events::count_x(xcount::EXEC_TP);
        // SAFETY: this is the sched_process_exec tracepoint.
        unsafe { crate::exec::on_exec(&ctx) };
        0
    }

    /// Item 8 C, the trampoline side: one per exec that succeeded, which is
    /// when `sched_process_exec` fired. Optional; the loader attaches the
    /// first of these three whose function has the prototype it reads.
    /// `bprm_execve` with one parameter: the return value is context slot 1
    /// (`bpf_get_func_ret` needs 5.17, so the slot is fixed per program).
    #[fexit(function = "bprm_execve")]
    pub fn trueroot_xok(ctx: FExitContext) -> i32 {
        if crate::exec::ran_a_program(&ctx) {
            crate::events::count_x(xcount::EXEC_OK);
        }
        0
    }

    /// [`trueroot_xok`] for `bprm_execve` with four parameters (older
    /// kernels): the return value is slot 4, and 0 is always an exec.
    #[fexit(function = "bprm_execve")]
    pub fn trueroot_xok4(ctx: FExitContext) -> i32 {
        if ctx.arg::<i32>(4) == 0 {
            crate::events::count_x(xcount::EXEC_OK);
        }
        0
    }

    /// [`trueroot_xok`]'s fallback, on `begin_new_exec` (one parameter). A
    /// binary loader that fails after it counts here and fires no
    /// tracepoint.
    #[fexit(function = "begin_new_exec")]
    pub fn trueroot_xbne(ctx: FExitContext) -> i32 {
        if ctx.arg::<i32>(1) == 0 {
            crate::events::count_x(xcount::EXEC_OK);
        }
        0
    }

    /// Records an exec that `trueroot_exec` did not run for. Optional, and
    /// apart from [`trueroot_xok`], whose run stays as short as it is: a
    /// program is skipped while it is already running on the CPU.
    #[fexit(function = "bprm_execve")]
    pub fn trueroot_xrec(ctx: FExitContext) -> i32 {
        if crate::exec::ran_a_program(&ctx) {
            // SAFETY: this is the fexit of a `bprm_execve` with one
            // parameter that ran a program.
            unsafe { crate::exec::on_recover(&ctx) };
        }
        0
    }

    /// The lineage of an exec, before the new program's first instruction,
    /// for the execs that the kernel skips both programs above for.
    /// Optional; T2 only. It needs the rounds that `trueroot_xtgt` notes.
    #[lsm(hook = "bprm_committed_creds")]
    pub fn trueroot_xcred(ctx: LsmContext) -> i32 {
        // SAFETY: this is the hook, and its only argument.
        unsafe { crate::exec::on_committed(ctx.arg(0)) };
        0
    }

    /// Loaded in place of the `bprm_execve` exec count only under the
    /// daemon's `--test-reject-program bprm_execve`: the count attaches to
    /// `begin_new_exec`.
    #[fexit(function = "bprm_execve")]
    pub fn test_reject_fexit(_ctx: FExitContext) -> i32 {
        #[allow(clippy::empty_loop)]
        loop {}
    }

    /// `core` group: one round per binary handler (`#!` scripts).
    #[fentry(function = "security_bprm_check")]
    pub fn trueroot_bprm(ctx: FEntryContext) -> i32 {
        crate::foreign::before_exec();
        crate::exec::note_round(ctx.arg(0));
        0
    }

    /// `core` group: lineage inheritance and the parent's orphan check.
    #[btf_tracepoint(function = "sched_process_fork")]
    pub fn trueroot_fork(ctx: BtfTracePointContext) -> i32 {
        // SAFETY: this is the sched_process_fork tracepoint.
        unsafe { crate::fork::on_fork(&ctx) };
        0
    }

    /// `core` group: `RawExit` at thread-group death.
    #[btf_tracepoint(function = "sched_process_exit")]
    pub fn trueroot_exit(ctx: BtfTracePointContext) -> i32 {
        // SAFETY: this is the sched_process_exit tracepoint.
        unsafe { crate::exit::on_exit(&ctx) };
        0
    }

    /// `lsm` group (T2): `file_open`. The policy walk (`policy.rs`); returns
    /// `-EACCES` only for an enforce-mode deny while `enforcing()`.
    #[lsm(hook = "file_open")]
    pub fn trueroot_fopen(ctx: LsmContext) -> i32 {
        // A BPF LSM program's last argument is the previous LSM's verdict:
        // never overturn a denial already made.
        let prev: i32 = ctx.arg(1);
        if prev != 0 {
            return prev;
        }
        let file: u64 = ctx.arg(0);
        // SAFETY: argument 0 of the file_open hook is the `struct file *`.
        unsafe { crate::policy::policy_file_open(file, true) }
    }

    /// `av` group (W2): `mmap_file(file, reqprot, prot, flags)`. Runs on
    /// every mmap on the host, so a mapping that is not executable or has
    /// no file returns before any map lookup. The previous verdict is the
    /// slot after the hook's four arguments.
    #[lsm(hook = "mmap_file")]
    pub fn trueroot_avmmap(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(4);
        if prev != 0 {
            return prev;
        }
        let prot: u64 = ctx.arg(2);
        if prot & crate::av::PROT_EXEC == 0 {
            return 0;
        }
        let file: u64 = ctx.arg(0);
        if file == 0 {
            return 0;
        }
        // SAFETY: argument 0 of mmap_file is the `struct file *`, non-null
        // here.
        unsafe { crate::av::known_bad(file, trueroot_common::av_hit_kind::KNOWN_BAD_MMAP) }
    }

    /// `foreign_code` group: `mmap_file(file, reqprot, prot, flags)`, the
    /// mark that voids an opener exception. It refuses nothing itself.
    #[lsm(hook = "mmap_file")]
    pub fn trueroot_fcode(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(4);
        if prev == 0 {
            // SAFETY: argument 0 of mmap_file is the `struct file *` or null.
            unsafe { crate::foreign::on_map(ctx.arg(0), ctx.arg(2), ctx.arg(3)) };
        }
        prev
    }

    /// The twin of `trueroot_fcode` below T2:
    /// `security_mmap_file(file, prot, flags)`.
    #[fentry(function = "security_mmap_file")]
    pub fn trueroot_fcodef(ctx: FEntryContext) -> i32 {
        // SAFETY: argument 0 is the `struct file *` or null.
        unsafe { crate::foreign::on_map(ctx.arg(0), ctx.arg(1), ctx.arg(2)) };
        0
    }

    /// `audit` group (T1/T0, or T2 when the LSM attach failed): the same
    /// walk on `security_file_open`. An fentry cannot change the return
    /// value, so it only reports.
    #[fentry(function = "security_file_open")]
    pub fn trueroot_fopenf(ctx: FEntryContext) -> i32 {
        let file: u64 = ctx.arg(0);
        // SAFETY: argument 0 of security_file_open is the `struct file *`.
        unsafe { crate::policy::policy_file_open(file, false) };
        0
    }

    /// Test only (`--test-extra-bprm before|after`): a second program on
    /// the guard's hook that keeps the earlier verdict, to measure what two
    /// programs on one LSM hook cost (G-15).
    #[lsm(hook = "bprm_check_security")]
    pub fn test_bprm_noop(ctx: LsmContext) -> i32 {
        ctx.arg(1)
    }

    /// `guard` group (W1 Task 9): the launch guard.
    #[lsm(hook = "bprm_check_security")]
    pub fn trueroot_guard(ctx: LsmContext) -> i32 {
        // SAFETY: this is the bprm_check_security LSM program.
        unsafe { crate::guard::on_guard(&ctx) }
    }

    /// `selfprot.task_kill` group (W1 Task 11). The previous verdict is the
    /// slot after the hook's four arguments.
    #[lsm(hook = "task_kill")]
    pub fn trueroot_kill(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(4);
        if prev != 0 {
            return prev;
        }
        // SAFETY: argument 0 of task_kill is the target `struct task_struct *`.
        unsafe { crate::selfprot::on_kill(ctx.arg(0), ctx.arg(2)) }
    }

    /// `selfprot.ptrace_access_check` group.
    #[lsm(hook = "ptrace_access_check")]
    pub fn trueroot_ptrac(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(2);
        if prev != 0 {
            return prev;
        }
        // SAFETY: argument 0 of ptrace_access_check is the target task.
        unsafe { crate::selfprot::on_ptrace(ctx.arg(0), ctx.arg(1)) }
    }

    /// `selfprot.bpf` group. The hook gained a fourth parameter in newer
    /// kernels, so the previous verdict's slot moves; it is not read. A
    /// BPF LSM program after one that returned non-zero does not run (the
    /// trampoline stops at the first non-zero `fmod_ret` result).
    #[lsm(hook = "bpf")]
    pub fn trueroot_bpf(ctx: LsmContext) -> i32 {
        // SAFETY: arguments 0 and 1 of the bpf hook are the command and the
        // kernel's copy of the attribute.
        unsafe { crate::selfprot::on_bpf(ctx.arg(0), ctx.arg(1)) }
    }

    /// `selfprot.bpf_map` group.
    #[lsm(hook = "bpf_map")]
    pub fn trueroot_bpfm(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(2);
        if prev != 0 {
            return prev;
        }
        // SAFETY: argument 0 of bpf_map is the `struct bpf_map *`.
        unsafe { crate::selfprot::on_bpf_map(ctx.arg(0), ctx.arg(1)) }
    }

    /// `selfprot.bpf_prog` group.
    #[lsm(hook = "bpf_prog")]
    pub fn trueroot_bpfp(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(1);
        if prev != 0 {
            return prev;
        }
        // SAFETY: argument 0 of bpf_prog is the `struct bpf_prog *`.
        unsafe { crate::selfprot::on_bpf_prog(ctx.arg(0)) }
    }

    /// `selfprot.kernel_read_file` group. The previous verdict is not
    /// read: its slot depends on the kernel's parameter count, and a BPF
    /// LSM program after a non-zero one does not run (see `trueroot_bpf`).
    #[lsm(hook = "kernel_read_file")]
    pub fn trueroot_krf(ctx: LsmContext) -> i32 {
        // SAFETY: argument 1 of kernel_read_file is the read id.
        unsafe { crate::selfprot::on_kernel_read_file(ctx.arg(1)) }
    }

    /// `selfprot.kernel_load_data` group; the previous verdict as above.
    #[lsm(hook = "kernel_load_data")]
    pub fn trueroot_kld(ctx: LsmContext) -> i32 {
        // SAFETY: argument 0 of kernel_load_data is the load id.
        unsafe { crate::selfprot::on_kernel_load_data(ctx.arg(0)) }
    }

    /// `selfprot.kernel_module_request` group; the previous verdict as
    /// above. The module name (argument 0) is not read.
    #[lsm(hook = "kernel_module_request")]
    pub fn trueroot_kmr(_ctx: LsmContext) -> i32 {
        // SAFETY: an LSM program.
        unsafe { crate::selfprot::on_kernel_module_request() }
    }

    /// `selfprot.sb_umount` group; the previous verdict as above.
    #[lsm(hook = "sb_umount")]
    pub fn trueroot_spum(ctx: LsmContext) -> i32 {
        // SAFETY: arguments 0 and 1 of sb_umount are the `struct vfsmount *`
        // and the flags.
        unsafe { crate::selfprot::on_sb_umount(ctx.arg(0), ctx.arg(1)) }
    }

    /// `selfprot.move_mount` group; the previous verdict as above.
    #[lsm(hook = "move_mount")]
    pub fn trueroot_spmv(ctx: LsmContext) -> i32 {
        // SAFETY: arguments 0 and 1 of move_mount are the from and to
        // `struct path *`.
        unsafe { crate::selfprot::on_move_mount(ctx.arg(0), ctx.arg(1)) }
    }

    /// `selfprot.sb_mount` group; the previous verdict as above.
    #[lsm(hook = "sb_mount")]
    pub fn trueroot_spmnt(ctx: LsmContext) -> i32 {
        // SAFETY: arguments 1 and 3 of sb_mount are the target's
        // `struct path *` and the mount flags.
        unsafe { crate::selfprot::on_sb_mount(ctx.arg(1), ctx.arg(3)) }
    }

    /// `selfprot.proc_file_open` group, beside the policy's `file_open`
    /// program; the previous verdict as above.
    #[lsm(hook = "file_open")]
    pub fn trueroot_spfo(ctx: LsmContext) -> i32 {
        // SAFETY: argument 0 of file_open is the `struct file *`.
        unsafe { crate::selfprot::on_proc_file_open(ctx.arg(0)) }
    }

    /// `selfprot.file_send_sigiotask` group; the previous verdict as above.
    #[lsm(hook = "file_send_sigiotask")]
    pub fn trueroot_sigio(ctx: LsmContext) -> i32 {
        // SAFETY: arguments 0 and 2 of file_send_sigiotask are the target
        // `struct task_struct *` and the signal.
        unsafe { crate::selfprot::on_sigio(ctx.arg(0), ctx.arg(2)) }
    }

    /// `selfprot.task_setrlimit` group; the previous verdict as above.
    #[lsm(hook = "task_setrlimit")]
    pub fn trueroot_rlim(ctx: LsmContext) -> i32 {
        // SAFETY: arguments 0 and 1 of task_setrlimit are the target
        // `struct task_struct *` and the resource.
        unsafe { crate::selfprot::on_setrlimit(ctx.arg(0), ctx.arg(1)) }
    }

    /// `selfprot.cgroup` group, beside the other `file_open` programs; the
    /// previous verdict as above.
    #[lsm(hook = "file_open")]
    pub fn trueroot_spcg(ctx: LsmContext) -> i32 {
        // SAFETY: argument 0 of file_open is the `struct file *`.
        unsafe { crate::selfprot::on_cgroup_file_open(ctx.arg(0)) }
    }

    /// `selfprot.cgroup` group: `cgroup_attach_task(dst_cgrp, path, task,
    /// threadgroup)`, which runs in the mover's context after the move.
    #[btf_tracepoint(function = "cgroup_attach_task")]
    pub fn trueroot_spcm(ctx: BtfTracePointContext) -> i32 {
        // A bool, of which only the low byte is defined.
        let whole = ctx.arg::<u64>(3) & 0xff != 0;
        // SAFETY: argument 2 is the `struct task_struct *` that moved.
        unsafe { crate::selfprot::on_cgroup_move(ctx.arg(2), whole) };
        0
    }

    /// `resp.task_alloc` group (W5 Task 10): the fork deny for a session
    /// that is being killed or frozen, and lineage for the new task.
    /// `task_alloc(task, clone_flags)` has had this prototype since the
    /// hook exists; the previous verdict is not read (see `trueroot_bpf`).
    #[lsm(hook = "task_alloc")]
    pub fn trueroot_rfork(ctx: LsmContext) -> i32 {
        // SAFETY: this is an LSM program on `task_alloc`.
        unsafe { crate::response::on_task_alloc(ctx.arg(0), ctx.arg(1)) }
    }

    /// `inherit.task_alloc` group: lineage for the new task and nothing
    /// else, where `trueroot_rfork` is not attached. It always returns 0.
    #[lsm(hook = "task_alloc")]
    pub fn trueroot_ifork(ctx: LsmContext) -> i32 {
        // SAFETY: this is an LSM program on `task_alloc`.
        unsafe { crate::inherit::on_task_alloc(ctx.arg(0), ctx.arg(1)) }
    }

    /// The twin of `trueroot_ifork` where no LSM program is attached on
    /// `task_alloc`: `security_task_alloc(task, clone_flags)` has the
    /// hook's prototype.
    #[fentry(function = "security_task_alloc")]
    pub fn trueroot_iforkf(ctx: FEntryContext) -> i32 {
        // SAFETY: this is an fentry on `security_task_alloc`.
        unsafe { crate::inherit::on_task_alloc(ctx.arg(0), ctx.arg(1)) }
    }

    /// Loaded in place of `trueroot_fopen` only under the daemon's
    /// `--test-reject-program file_open`. The unbounded loop makes the
    /// verifier reject it, which exercises the T2 -> T1 degradation path.
    /// Under `--test-reject-program inode_create` it stands in for
    /// `trueroot_icre` (`hooks.rs`): an optional hook failing, tier kept.
    #[lsm(hook = "file_open")]
    pub fn test_verifier_reject(_ctx: LsmContext) -> i32 {
        #[allow(clippy::empty_loop)]
        loop {}
    }

    /// Loaded in place of `trueroot_exec` only under the daemon's
    /// `--test-reject-program sched_process_exec`: a rejected `core` group,
    /// which exercises the Tx path.
    #[btf_tracepoint(function = "sched_process_exec")]
    pub fn test_reject_exec(_ctx: BtfTracePointContext) -> i32 {
        #[allow(clippy::empty_loop)]
        loop {}
    }
}

/// W4: the `net` group, on the root cgroup. Optional at every tier.
#[cfg(target_arch = "bpf")]
mod net_programs {
    use aya_ebpf::{
        macros::{cgroup_skb, cgroup_sock_addr},
        programs::{SkBuffContext, SockAddrContext},
    };
    use trueroot_common::net::op;

    #[cgroup_sock_addr(connect4)]
    pub fn trueroot_conn4(ctx: SockAddrContext) -> i32 {
        crate::net::on_sock_addr(&ctx, 4, op::CONNECT)
    }

    #[cgroup_sock_addr(connect6)]
    pub fn trueroot_conn6(ctx: SockAddrContext) -> i32 {
        crate::net::on_sock_addr(&ctx, 6, op::CONNECT)
    }

    /// Unconnected UDP sends.
    #[cgroup_sock_addr(sendmsg4)]
    pub fn trueroot_send4(ctx: SockAddrContext) -> i32 {
        crate::net::on_sock_addr(&ctx, 4, op::SENDMSG)
    }

    #[cgroup_sock_addr(sendmsg6)]
    pub fn trueroot_send6(ctx: SockAddrContext) -> i32 {
        crate::net::on_sock_addr(&ctx, 6, op::SENDMSG)
    }

    /// DNS replies. Returns 1 on every path.
    #[cgroup_skb(ingress)]
    pub fn trueroot_dnsin(ctx: SkBuffContext) -> i32 {
        crate::dns::on_ingress(&ctx)
    }

    /// Loaded in place of `trueroot_conn4` only under the daemon's
    /// `--test-reject-program cgroup_connect4`: a rejected net program.
    #[cgroup_sock_addr(connect4)]
    pub fn test_reject_conn(_ctx: SockAddrContext) -> i32 {
        #[allow(clippy::empty_loop)]
        loop {}
    }

    /// Loaded in place of `trueroot_dnsin` only under the daemon's
    /// `--test-reject-program cgroup_skb_ingress`: DNS learning refused.
    #[cgroup_skb(ingress)]
    pub fn test_reject_skb(_ctx: SkBuffContext) -> i32 {
        #[allow(clippy::empty_loop)]
        loop {}
    }

    /// Never loaded by the daemon. The VM harness attaches it beside
    /// `trueroot_dnsin` to stand in for a second program on the root cgroup
    /// (scenario `net_ingress_coexists_with_second_program`).
    #[cgroup_skb(ingress)]
    pub fn test_skb_drop(ctx: SkBuffContext) -> i32 {
        crate::net::test_drop(&ctx)
    }
}

#[cfg(target_arch = "bpf")]
mod fim_programs {
    use aya_ebpf::{macros::fentry, programs::FEntryContext};

    /// `fim` group (W3): the close observer, first candidate. The loader
    /// attaches the first of `trueroot_frel`, `trueroot_ffree` and
    /// `trueroot_fput` that loads, each on the function its section names.
    #[fentry(function = "security_file_release")]
    pub fn trueroot_frel(ctx: FEntryContext) -> i32 {
        let file: u64 = ctx.arg(0);
        // SAFETY: argument 0 of security_file_release is the `struct file *`.
        unsafe { crate::fim::on_close(file) };
        0
    }

    /// `fim` group: the close observer, second candidate.
    #[fentry(function = "security_file_free")]
    pub fn trueroot_ffree(ctx: FEntryContext) -> i32 {
        let file: u64 = ctx.arg(0);
        // SAFETY: argument 0 of security_file_free is the `struct file *`.
        unsafe { crate::fim::on_close(file) };
        0
    }

    /// `fim` group: the close observer, last candidate.
    #[fentry(function = "__fput")]
    pub fn trueroot_fput(ctx: FEntryContext) -> i32 {
        let file: u64 = ctx.arg(0);
        // SAFETY: argument 0 of __fput is the `struct file *`.
        unsafe { crate::fim::on_close(file) };
        0
    }

    /// `fim` group: a mount (`mount(2)`) on or below a watched directory.
    #[fentry(function = "security_sb_mount")]
    pub fn trueroot_sbmnt(ctx: FEntryContext) -> i32 {
        let path: u64 = ctx.arg(1);
        // SAFETY: argument 1 of security_sb_mount is the mountpoint's
        // `struct path *`.
        unsafe { crate::fim::on_mount(path) };
        0
    }

    /// `fim` group: a `move_mount(2)` on or below a watched directory.
    #[fentry(function = "security_move_mount")]
    pub fn trueroot_mvmnt(ctx: FEntryContext) -> i32 {
        let path: u64 = ctx.arg(1);
        // SAFETY: argument 1 of security_move_mount is the target's
        // `struct path *`.
        unsafe { crate::fim::on_mount(path) };
        0
    }

    /// Loaded in place of a close observer candidate only under the
    /// daemon's `--test-reject-program <candidate>` (or `close_observer`,
    /// every candidate). The loader attaches an fentry program to the
    /// function it names at load time, so one stand-in serves any of them.
    #[fentry(function = "security_file_free")]
    pub fn test_reject_fentry(_ctx: FEntryContext) -> i32 {
        #[allow(clippy::empty_loop)]
        loop {}
    }
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(target_arch = "bpf"))]
fn main() {}
