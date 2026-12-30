//! Kernel struct field offsets and the reads built on them.
//!
//! aya has no CO-RE field relocations for Rust sources, so the loader reads
//! every offset below from `/sys/kernel/btf/vmlinux` and writes it into
//! these globals with `EbpfLoader::override_global` (the names are the
//! contract: `trueroot::btf::OFFSETS`). They live in `.rodata`, which the
//! loader freezes, so the verifier sees each one as a constant.
//!
//! A field renamed across kernels still has one global here: the loader
//! lists its names as alternates and writes the offset of the first one the
//! kernel has, so the alternates must all read the same way.
//!
//! An offset only optional LSM groups read may not resolve on some kernel
//! (`trueroot::btf::Need::Optional`). Its global is then `u64::MAX`
//! (`trueroot::btf::UNRESOLVED`), and the loader does not load any program of
//! a group that requires it, so no program reads through that value. The
//! exception is `Need::Checked`: [`login_of`] and [`exec_count`] compare
//! with it first.
//!
//! Every kernel read goes through `bpf_probe_read_kernel`: a wrong offset
//! yields garbage or a failed read, never a verifier rejection or an oops.

use aya_ebpf::helpers::bpf_probe_read_kernel;
use trueroot_common::{AUDIT_UNSET, InodeKey};

macro_rules! offsets {
    ($($(#[$m:meta])* $name:ident),* $(,)?) => {
        $(
            $(#[$m])*
            #[unsafe(no_mangle)]
            pub static $name: u64 = 0;
        )*
    };
}

offsets! {
    OFF_TASK_PID,
    OFF_TASK_TGID,
    OFF_TASK_REAL_PARENT,
    OFF_TASK_GROUP_LEADER,
    OFF_TASK_START_BOOTTIME,
    OFF_TASK_SIGNAL,
    OFF_TASK_MM,
    OFF_TASK_CRED,
    /// `task_struct.loginuid` (`kuid_t`) and `.sessionid`, under
    /// `CONFIG_AUDIT`: may be unresolved, so read by [`login_of`] only.
    OFF_TASK_LOGINUID,
    OFF_TASK_SESSIONID,
    /// `task_struct.self_exec_id` (`u64`): may be unresolved, so read by
    /// [`exec_count`] only.
    OFF_TASK_SELF_EXEC_ID,
    OFF_TASK_EXIT_CODE,
    /// `signal_struct.live` (`atomic_t`; its `counter` is at offset 0).
    OFF_SIGNAL_LIVE,
    OFF_SIGNAL_TTY,
    OFF_MM_ARG_START,
    OFF_MM_ARG_END,
    /// `mm_struct.exe_file`: the opener of a `file_open` (Task 13).
    OFF_MM_EXE_FILE,
    /// `cred.uid` (`kuid_t`; its `val` is at offset 0).
    OFF_CRED_UID,
    OFF_CRED_EUID,
    OFF_BPRM_FILE,
    OFF_BPRM_FILENAME,
    OFF_BPRM_INTERP,
    OFF_BPRM_ARGC,
    OFF_FILE_INODE,
    /// `file.f_path.dentry`.
    OFF_FILE_DENTRY,
    /// `file.f_mode` (`fmode_t`, a `u32`). Shared by W1/W2/W3.
    OFF_FILE_MODE,
    /// `file.f_flags` (`unsigned int`): `__FMODE_EXEC` marks an exec open
    /// (web-runtime slice 5, `file_exec`).
    OFF_FILE_FLAGS,
    OFF_INODE_INO,
    OFF_INODE_SB,
    OFF_SB_DEV,
    /// `dentry.d_name.name`.
    OFF_DENTRY_NAME,
    /// `dentry.d_parent`. Shared by W1/W3.
    OFF_DENTRY_PARENT,
    /// `dentry.d_inode`. Shared by W1/W2/W3.
    OFF_DENTRY_INODE,
    /// `dentry.d_flags` (`unsigned int`): `DCACHE_DISCONNECTED`.
    OFF_DENTRY_FLAGS,
    /// `task_struct.cgroups` (`struct css_set *`): `parent_allow` by unit.
    OFF_TASK_CGROUPS,
    /// `css_set.dfl_cgrp`: the task's cgroup v2 cgroup.
    OFF_CSS_SET_DFL_CGRP,
    /// `cgroup.kn`: its kernfs directory.
    OFF_CGROUP_KN,
    /// `kernfs_node.name` (`const char *`).
    OFF_KN_NAME,
    /// `kernfs_node.__parent` (`parent` before 6.15).
    OFF_KN_PARENT,
    /// `kernfs_node.id` (`u64`): the inode number of its directory
    /// (self-protection, optional).
    OFF_KN_ID,
    /// `linux_binprm.mm`: the new image's mm (launch guard, optional).
    OFF_BPRM_MM,
    /// `linux_binprm.p`: the user address of argv in that mm (optional).
    OFF_BPRM_P,
    /// `mm_struct.pgd` (optional).
    OFF_MM_PGD,
    /// `bpf_map.id` (self-protection, optional).
    OFF_BPF_MAP_ID,
    /// `bpf_prog.aux` (self-protection, optional).
    OFF_BPF_PROG_AUX,
    /// `bpf_prog_aux.id` (self-protection, optional).
    OFF_BPF_PROG_AUX_ID,
    /// `vfsmount.mnt_sb` (self-protection `sb_umount`, optional).
    OFF_VFSMOUNT_SB,
    /// `super_block.s_magic` (`unsigned long`; self-protection and
    /// `foreign.rs`, optional).
    OFF_SB_MAGIC,
    /// `proc_inode.pid` (`struct pid *`; self-protection, optional).
    OFF_PROC_INODE_PID,
    /// `proc_inode.vfs_inode`: where the `struct inode` sits in it
    /// (self-protection, optional).
    OFF_PROC_INODE_VFS,
    /// `pid.tasks` (`struct hlist_head[]`; `tasks[PIDTYPE_PID]` is first;
    /// self-protection, optional).
    OFF_PID_TASKS,
    /// `task_struct.pid_links` (`struct hlist_node[]`; self-protection,
    /// optional).
    OFF_TASK_PID_LINKS,
    /// `path.dentry`: the mountpoint a mount hook names (W3).
    OFF_PATH_DENTRY,
    /// `iattr.ia_valid` (W3; read by the `inode_setattr` programs only).
    OFF_IATTR_VALID,
    /// `iattr.ia_mode` (`umode_t`, 16 bits).
    OFF_IATTR_MODE,
    /// `iattr.ia_uid` (`kuid_t`; in an anonymous union on 6.x).
    OFF_IATTR_UID,
    /// `iattr.ia_gid` (`kgid_t`; in an anonymous union on 6.x).
    OFF_IATTR_GID,
    /// W2: the seconds of the inode's change time (`i_ctime.tv_sec`,
    /// `__i_ctime.tv_sec` or `i_ctime_sec`, by kernel).
    OFF_INODE_CTIME_SEC,
    /// W2: its nanoseconds (`tv_nsec` or `i_ctime_nsec`); the low 32 bits.
    OFF_INODE_CTIME_NSEC,
    /// W2: `inode.i_size`.
    OFF_INODE_SIZE,
    /// `inode.i_uid` (`kuid_t`: the id in the initial user namespace;
    /// `foreign.rs`, optional).
    OFF_INODE_UID,
    /// `inode.i_mode` (`umode_t`, 16 bits; `foreign.rs`, optional).
    OFF_INODE_MODE,
    /// `super_block.s_user_ns`: where it was mounted (`foreign.rs`,
    /// optional).
    OFF_SB_USER_NS,
    /// `user_namespace.level` (`int`): 0 for the initial one (`foreign.rs`,
    /// optional).
    OFF_USER_NS_LEVEL,
}

/// The value of an offset global.
#[inline(always)]
pub fn off(v: &'static u64) -> u64 {
    // SAFETY: a plain read of a static; volatile so LLVM does not fold the
    // compile-time 0 into every use.
    unsafe { core::ptr::read_volatile(v) }
}

/// Reads a `T` at kernel address `base + off(field)`.
#[inline(always)]
pub fn rd<T>(base: u64, field: &'static u64) -> Option<T> {
    if base == 0 {
        return None;
    }
    // SAFETY: bpf_probe_read_kernel validates the address; a bad one fails.
    unsafe { bpf_probe_read_kernel((base + off(field)) as *const T).ok() }
}

/// The audit `(loginuid, sessionid)` of `task`; `AUDIT_UNSET` for a field
/// the kernel does not have or that cannot be read.
#[inline(always)]
pub fn login_of(task: u64) -> (u32, u32) {
    let field = |f: &'static u64| {
        if off(f) == u64::MAX {
            return AUDIT_UNSET;
        }
        rd::<u32>(task, f).unwrap_or(AUDIT_UNSET)
    };
    (field(&OFF_TASK_LOGINUID), field(&OFF_TASK_SESSIONID))
}

/// The kernel's count of the execs of `task`, from what its parent had at the
/// fork. It counts an exec before it calls `bprm_committed_creds`. 0 if the
/// kernel does not have the field.
#[inline(always)]
pub fn exec_count(task: u64) -> u64 {
    if off(&OFF_TASK_SELF_EXEC_ID) == u64::MAX {
        return 0;
    }
    rd(task, &OFF_TASK_SELF_EXEC_ID).unwrap_or(0)
}

/// `task->tgid`.
#[inline(always)]
pub fn tgid_of(task: u64) -> u32 {
    rd::<i32>(task, &OFF_TASK_TGID).unwrap_or(0) as u32
}

/// `task->real_parent->tgid`: the current parent process.
#[inline(always)]
pub fn parent_tgid_of(task: u64) -> u32 {
    rd::<u64>(task, &OFF_TASK_REAL_PARENT).map_or(0, tgid_of)
}

/// `task->group_leader->start_boottime`: the process start time that,
/// with the tgid, identifies the process (`EntityId`).
#[inline(always)]
pub fn process_start_ns(task: u64) -> u64 {
    rd::<u64>(task, &OFF_TASK_GROUP_LEADER)
        .and_then(|l| rd::<u64>(l, &OFF_TASK_START_BOOTTIME))
        .unwrap_or(0)
}

/// The key of no inode (inode number 0 is never a real one).
pub const NO_INODE: InodeKey = InodeKey { dev: 0, ino: 0 };

/// `(s_dev, i_ino)` of `file->f_inode`; [`NO_INODE`] when unreadable.
#[inline(always)]
pub fn file_inode_key(file: u64) -> InodeKey {
    inode_key(rd::<u64>(file, &OFF_FILE_INODE).unwrap_or(0))
}

/// `(s_dev, i_ino)` of a `struct inode *`; [`NO_INODE`] when null or
/// unreadable.
///
/// Not an `Option`, and no early return: the key is defined on every path.
/// The payload of a `None` key is undefined, and LLVM spilled it on the
/// success paths only and then reloaded it unconditionally for an
/// `unwrap_or`; a verifier that does not let privileged programs read
/// uninitialised stack (debian12's 6.1) rejected every policy hook for it
/// ("invalid read from stack").
#[inline(always)]
pub fn inode_key(inode: u64) -> InodeKey {
    let ino = rd::<u64>(inode, &OFF_INODE_INO).unwrap_or(0);
    let sb = rd::<u64>(inode, &OFF_INODE_SB).unwrap_or(0);
    // Above any 32-bit `s_dev`: unreadable.
    let dev = rd::<u32>(sb, &OFF_SB_DEV).map_or(u64::MAX, u64::from);
    if ino == 0 || dev == u64::MAX {
        NO_INODE
    } else {
        InodeKey { dev, ino }
    }
}

/// The key of `dentry->d_inode`; [`NO_INODE`] for a negative dentry.
#[inline(always)]
pub fn dentry_key(dentry: u64) -> InodeKey {
    inode_key(rd::<u64>(dentry, &OFF_DENTRY_INODE).unwrap_or(0))
}
