//! Types shared between the eBPF programs and userspace.
//!
//! Every struct is `#[repr(C)]` with explicit `_pad` fields so there is no
//! implicit padding; layouts are pinned by `tests/layout.rs`.
//!
//! `no_std` unless the userspace-only `fsid` feature is on.
#![cfg_attr(not(feature = "fsid"), no_std)]

#[cfg(feature = "fsid")]
pub mod fsid;

pub mod foreign;
pub mod net;

pub mod tags {
    pub const AGENT: u32 = 1;
    pub const PKG_INSTALL: u32 = 2;
    pub const AGENT_UNSAFE_LAUNCH: u32 = 4;
    pub const ORPHAN_OF: u32 = 8;
    pub const PKG_MANAGER: u32 = 16;
    /// A catalogued web server (php-fpm, apache2, nginx, ...) and the
    /// workers it forks.
    pub const WEB_RUNTIME: u32 = 32;
    /// Anything a `WEB_RUNTIME` process execs that is not itself a web
    /// runtime (`php-fpm -> sh`), and its descendants. Derived at exec
    /// ([`web_spawn`]), never set by a catalogue.
    pub const WEB_SPAWN: u32 = 64;
    /// The process came from an unattended exec of a file a tagged lineage
    /// wrote, and so do its descendants. Derived at exec, never set by a
    /// catalogue. Reserved: nothing sets it until the Phase 3 `taint`
    /// group exists (docs/superpowers/specs/2026-12-09-handoff-tag-addendum.md).
    pub const HANDOFF: u32 = 128;
    pub const ALL: u32 = 255;

    /// No tag, and not in `ALL`: `AGENT` was given for want of the notes or
    /// the room to tell an exec's tags before it runs. The program that
    /// records the exec takes both bits off again; if none does, the task's
    /// next exec takes this one off, and `AGENT` stays.
    pub const PRESUMED: u32 = 1 << 31;

    /// Tags self-protection guards (the self class's rule and the
    /// `selfprot` hooks): every tag of the Phase 0 set but `PKG_MANAGER`,
    /// which upgrades trueroot itself. The web tags are left out on purpose
    /// in the web-runtime slice 1 (audit only, no new deny). `HANDOFF` is
    /// guarded (owner answer 5, 2026-12-10): a root cron payload a tagged
    /// lineage wrote must not be able to stop trueroot.
    pub const SELF_GUARDED: u32 = AGENT | PKG_INSTALL | AGENT_UNSAFE_LAUNCH | ORPHAN_OF | HANDOFF;

    /// Tags whose holder becomes `ORPHAN_OF` when it is reparented: every
    /// tag but `WEB_RUNTIME`, since a web server that daemonises (a double
    /// fork at start, as apache2 and nginx do) is reparented by design,
    /// and `HANDOFF`, since a forking service does the same and its
    /// detached children keep `HANDOFF` by inheritance (owner answer 4,
    /// 2026-12-10). A process holding only `PKG_MANAGER` still triggers it
    /// (owner ruling 2026-12-04: unchanged).
    pub const ORPHAN_TRIGGER: u32 = ALL & !(WEB_RUNTIME | HANDOFF);

    /// The web-spawn rule, shared by the kernel (`exec.rs` phase 6) and the
    /// seed: the bits an exec adds when the task already holds `tags` and
    /// the exec's own catalogue hits set `self_tags`. `WEB_SPAWN` when the
    /// task holds `WEB_RUNTIME` and the new image is not itself a web
    /// runtime (a php-fpm reload re-execs php-fpm and stays a runtime).
    #[inline(always)]
    pub const fn web_spawn(tags: u32, self_tags: u32) -> u32 {
        if tags & WEB_RUNTIME != 0 && self_tags & WEB_RUNTIME == 0 {
            WEB_SPAWN & !tags
        } else {
            0
        }
    }
}

pub mod match_kind {
    pub const NONE: u32 = 0;
    pub const EXE: u32 = 1;
    pub const SCRIPT: u32 = 2;
    pub const ARGV: u32 = 3;
    pub const CHILD_TAGS: u32 = 4;
    pub const SEED: u32 = 5;
    pub const BASENAME: u32 = 6;
    /// A `WEB_UNITS` row: the executable inside a listed systemd unit
    /// (web-runtime slice 4).
    pub const UNIT: u32 = 7;
    /// The exec added `HANDOFF` and no catalogue entry hit (Phase 3 slice
    /// H). Reserved: no program writes it yet.
    pub const HANDOFF: u32 = 8;
}

pub mod interp {
    pub const NONE: u32 = 0;
    /// node, bun, deno
    pub const NODE: u32 = 1;
    pub const PYTHON: u32 = 2;
    /// npx, bunx
    pub const NPX: u32 = 3;
    pub const PNPM: u32 = 4;

    // Reserved `CATALOGUE_ARGV` key classes. They are not interpreter
    // classes: no `CatalogueEntry::interp_class` holds them, so the
    // kernel's argv lookups (class 1..=4) can never collide with them.

    /// `ArgKey { interp_class: BASENAME, value: <name> }`: an exact
    /// `bprm->file` dentry name, e.g. `build-script-build`
    /// (`match_kind::BASENAME`).
    pub const BASENAME: u32 = 0x100;
    /// `ArgKey { interp_class: GATE, value: <id: u32 native-endian><token> }`:
    /// a `child_tags_when` subcommand of catalogue entry `id`. Its value's
    /// `child_tags` apply when the first non-flag token of `argv[1..=3]` is
    /// `token`; a gated entry's own `child_tags` is 0.
    pub const GATE: u32 = 0x101;
}

pub mod config_idx {
    pub const HEARTBEAT_TIMEOUT_NS: u32 = 0;
    pub const ENFORCE_ENABLED: u32 = 1;
    /// The live policy generation (written after the selector flips).
    pub const POLICY_GEN: u32 = 2;
    /// Generation loaded into set A / set B, written before the flip. The
    /// kernel stamps `RawPolicyMatch.policy_gen` with
    /// `CONFIG[POLICY_GEN_A + sel]`: the generation of the set it walked.
    pub const POLICY_GEN_A: u32 = 3;
    pub const POLICY_GEN_B: u32 = 4;
    /// Reserved for W3 (file integrity): 1 while FIM capture is on.
    /// Nothing reads or writes it yet.
    pub const FIM_ENABLED: u32 = 5;
    /// W1: the daemon's tgid, written by the loader before the launch
    /// guard's self-test (whose helper is the daemon's child) and read by
    /// self-protection; zeroed at a clean exit.
    pub const DAEMON_TGID: u32 = 6;
    /// W1 (launch guard): 1 once the loader has proved the guard can read
    /// argv at `bprm_check_security` (its self-test passed). This was the
    /// last free slot.
    pub const GUARD_ARMED: u32 = 7;
    /// Issue #83 (B2): how many entries `UNTAGGED_OBJ_A` / `_B` hold,
    /// written before the flip with the set's maps. 0 lets `file_open`
    /// return at once for an untagged opener, as before.
    pub const UNTAGGED_N_A: u32 = 8;
    pub const UNTAGGED_N_B: u32 = 9;
    /// The size of `CONFIG`. An upgrade that changes it starts with an empty
    /// one and loses the policy generation; a new value gets a map of its own.
    pub const LEN: u32 = 10;
}

/// The slots of `DAEMON_CGROUP`.
pub const DAEMON_CGROUP_LEVELS: u32 = 8;

/// One bit per policy hook, in `trueroot_policy::Hook::ALL` order.
/// `RuleEntry.hooks` is a mask of them; `RawPolicyMatch.hook` is one of them.
pub mod hook_bit {
    pub const FILE_OPEN: u32 = 1 << 0;
    pub const FILE_WRITE: u32 = 1 << 1;
    pub const INODE_SETATTR: u32 = 1 << 2;
    pub const INODE_SETXATTR: u32 = 1 << 3;
    pub const INODE_REMOVEXATTR: u32 = 1 << 4;
    pub const INODE_CREATE: u32 = 1 << 5;
    pub const INODE_MKNOD: u32 = 1 << 6;
    pub const INODE_MKDIR: u32 = 1 << 7;
    pub const INODE_SYMLINK: u32 = 1 << 8;
    pub const INODE_UNLINK: u32 = 1 << 9;
    pub const INODE_RMDIR: u32 = 1 << 10;
    pub const INODE_LINK: u32 = 1 << 11;
    pub const INODE_RENAME: u32 = 1 << 12;
    /// Web-runtime slice 5: an open for execution (`open_exec`: the
    /// program, its ELF interpreter, a `#!` interpreter), seen by the
    /// `file_open` hook with `__FMODE_EXEC` in `file.f_flags`. Appended, so
    /// every older bit keeps its value.
    pub const FILE_EXEC: u32 = 1 << 13;
    /// Issue #86: the program an exec round runs (`bprm->file` at
    /// `bprm_check_security`: the file `execve` names, then a `#!` or
    /// binfmt_misc interpreter), never the ELF interpreter `PT_INTERP`
    /// names, which is opened after the check. Appended.
    pub const EXEC_TARGET: u32 = 1 << 14;

    /// The policy name of bit `1 << i`.
    pub const NAMES: [&str; 15] = [
        "file_open",
        "file_write",
        "inode_setattr",
        "inode_setxattr",
        "inode_removexattr",
        "inode_create",
        "inode_mknod",
        "inode_mkdir",
        "inode_symlink",
        "inode_unlink",
        "inode_rmdir",
        "inode_link",
        "inode_rename",
        "file_exec",
        "exec_target",
    ];

    /// The name of a single hook bit. 0 is `file_open`: it is what a program
    /// or policy writer from before the mask existed stores. `None` for more
    /// than one bit or an unknown one.
    pub fn name(bit: u32) -> Option<&'static str> {
        if bit == 0 {
            return Some(NAMES[0]);
        }
        if !bit.is_power_of_two() {
            return None;
        }
        NAMES.get(bit.trailing_zeros() as usize).copied()
    }
}

/// `RawLaunchGuard.flags` bits: every input of the guard's decision.
pub mod guard_flag {
    /// The task or one of its 16 nearest ancestors has a terminal.
    pub const INTERACTIVE: u32 = 1;
    /// An ancestor's executable is in `LAUNCH_PARENTS_*`
    /// (`RawLaunchGuard.parent_exe`).
    pub const PARENT_ALLOWED: u32 = 2;
    /// The argument scan stopped before the last argument.
    pub const SCAN_INCOMPLETE: u32 = 4;
    /// A permission-skip flag was found (`RawLaunchGuard.flag`).
    pub const FLAG_FOUND: u32 = 8;
    /// argv came from the exec-time read, not from `bprm_check_security`.
    pub const ARGV_FROM_EXEC: u32 = 16;
    /// The exec'ing task's cgroup is a unit in `LAUNCH_UNITS_*`
    /// (`RawLaunchGuard.unit_idx`).
    pub const PARENT_UNIT: u32 = 32;
}

/// `RawSelfProtection.hook` values.
pub mod self_hook {
    pub const TASK_KILL: u32 = 1;
    pub const PTRACE: u32 = 2;
    pub const BPF: u32 = 3;
    pub const BPF_MAP: u32 = 4;
    pub const BPF_PROG: u32 = 5;
    /// Kernel code from a file: a module (`finit_module`) or a kexec image
    /// or initramfs (`kexec_file_load`). `target` is the kernel's
    /// `kernel_read_file_id`.
    pub const KERNEL_READ_FILE: u32 = 6;
    /// Kernel code from memory: a module (`init_module`) or a kexec image
    /// (`kexec_load`). `target` is the kernel's `kernel_load_data_id`.
    pub const KERNEL_LOAD_DATA: u32 = 7;
    /// An unmount of the bpffs holding the pins. `target` is its kernel
    /// `s_dev`, `arg` the `umount2` flags.
    pub const SB_UMOUNT: u32 = 8;
    /// A `move_mount(2)` from or onto the bpffs holding the pins. `target`
    /// is its kernel `s_dev`; `arg` is 1 when the mount moved is that
    /// bpffs, 2 when the destination is on it.
    pub const MOVE_MOUNT: u32 = 9;
    /// A `mount(2)` whose target is on the bpffs holding the pins (a mount
    /// over it, a remount, a move onto it). `target` is its kernel `s_dev`,
    /// `arg` the low 32 bits of the mount flags.
    pub const SB_MOUNT: u32 = 10;
    /// An open of one of the daemon's `/proc/<pid>/` files, on the
    /// `file_open` hook. `target` is the daemon's tgid; `arg` is the
    /// [`super::self_proc`] name index, with `self_proc::WRITE` for an
    /// open for writing.
    pub const PROC_FILE_OPEN: u32 = 11;
    /// A module autoload (`request_module`), asked for in the requester's
    /// context; the `modprobe` it starts is outside every lineage. `target`
    /// and `arg` are 0.
    pub const KERNEL_MODULE_REQUEST: u32 = 12;
    /// A signal the kernel sends the daemon, or a process it started, because
    /// a file became ready (`F_SETOWN`, `F_SETSIG`): `task_kill` is not asked
    /// for these. `target` is the tgid of that process, `arg` the signal.
    pub const FILE_SEND_SIGIOTASK: u32 = 13;
    /// An open for writing of a control file in the daemon's cgroup or one
    /// above it, on the `file_open` hook. `target` is the daemon's tgid;
    /// `arg` is the [`super::self_cgroup`] name index, with the levels above
    /// the daemon's own from `self_cgroup::LEVEL_SHIFT` on.
    pub const CGROUP_FILE_OPEN: u32 = 14;
    /// The daemon, or a process it started, was moved to another cgroup, seen
    /// after the fact on the `cgroup_attach_task` tracepoint. `target` is the
    /// tgid of that process, `arg` 0.
    pub const CGROUP_ATTACH_TASK: u32 = 15;
    /// A resource limit set on the daemon or a process it started, by another
    /// process (`prlimit`). `target` is the tgid of that process, `arg` the
    /// number of the resource (`RLIMIT_*`).
    pub const TASK_SETRLIMIT: u32 = 16;

    /// The name of value `i + 1`: its kernel hook's, except
    /// `proc_file_open` and `cgroup_file_open` (on `file_open`), named apart
    /// from the policy's `file_open` because the name is also the link
    /// pin's.
    pub const NAMES: [&str; 16] = [
        "task_kill",
        "ptrace_access_check",
        "bpf",
        "bpf_map",
        "bpf_prog",
        "kernel_read_file",
        "kernel_load_data",
        "sb_umount",
        "move_mount",
        "sb_mount",
        "proc_file_open",
        "kernel_module_request",
        "file_send_sigiotask",
        "cgroup_file_open",
        "cgroup_attach_task",
        "task_setrlimit",
    ];
}

/// The cgroup control files self-protection knows by name
/// (`self_hook::CGROUP_FILE_OPEN`).
pub mod self_cgroup {
    use super::self_proc::key;

    /// The first [`OPEN_ABOVE`] stay writable above the daemon's own cgroup:
    /// a container tool writes them there for the cgroups it makes.
    pub const NAMES: [&str; 5] = [
        "cgroup.procs",
        "cgroup.threads",
        "cgroup.subtree_control",
        "cgroup.freeze",
        "cgroup.kill",
    ];
    pub const OPEN_ABOVE: u32 = 3;
    pub const LEVEL_SHIFT: u32 = 8;

    const KEYS: [[u64; 2]; 5] = [
        key(NAMES[0]),
        key(NAMES[1]),
        key(NAMES[2]),
        key(NAMES[3]),
        key(NAMES[4]),
    ];

    /// The 1-based index in [`NAMES`] of the name keyed `k`; 0 for none.
    #[inline(always)]
    pub fn index(k: [u64; 2]) -> u32 {
        let mut i = 0;
        while i < KEYS.len() {
            if KEYS[i][0] == k[0] && KEYS[i][1] == k[1] {
                return i as u32 + 1;
            }
            i += 1;
        }
        0
    }
}

/// `SelfId.kind` values.
pub mod self_kind {
    pub const MAP: u32 = 1;
    pub const PROG: u32 = 2;
    pub const LINK: u32 = 3;
    /// The bpffs holding the pins: `id` is its superblock's kernel `s_dev`.
    pub const BPFFS: u32 = 4;
}

/// The `/proc/<pid>/` files of the daemon that self-protection decides
/// for reading (`self_hook::PROC_FILE_OPEN`): those whose open reads the
/// daemon's memory, environment or address-space layout through
/// `mm_access()` in read mode. Since 6.15 `mm_access()` grants those to a
/// `CAP_PERFMON` holder after `ptrace_access_check` refuses, with no LSM
/// hook on that path, so the ptrace guard alone does not hold. `mem`
/// (attach mode) is not granted that way and stays with the ptrace guard.
/// Every other file is decided only when opened for writing.
pub mod self_proc {
    pub const NAMES: [&str; 7] = [
        "environ",
        "maps",
        "smaps",
        "smaps_rollup",
        "numa_maps",
        "pagemap",
        "auxv",
    ];

    /// Set in `RawSelfProtection.arg` for an open for writing.
    pub const WRITE: u32 = 0x100;

    /// `name` as the eBPF program compares it: its first 15 bytes,
    /// NUL-padded to 16, as two little-endian words.
    pub const fn key(name: &str) -> [u64; 2] {
        let b = name.as_bytes();
        let mut w = [0u64; 2];
        let mut i = 0;
        while i < b.len() && i < 15 {
            w[i / 8] |= (b[i] as u64) << ((i % 8) * 8);
            i += 1;
        }
        w
    }

    /// [`key`] of each of [`NAMES`].
    pub const KEYS: [[u64; 2]; 7] = [
        key(NAMES[0]),
        key(NAMES[1]),
        key(NAMES[2]),
        key(NAMES[3]),
        key(NAMES[4]),
        key(NAMES[5]),
        key(NAMES[6]),
    ];

    /// The 1-based index in [`NAMES`] of the name keyed `k`; 0 for none.
    #[inline(always)]
    pub fn index(k: [u64; 2]) -> u32 {
        let mut i = 0;
        while i < KEYS.len() {
            if KEYS[i][0] == k[0] && KEYS[i][1] == k[1] {
                return i as u32 + 1;
            }
            i += 1;
        }
        0
    }
}

/// `RuleEntry.action` values.
pub mod action {
    pub const DENY: u32 = 1;
    pub const ALLOW: u32 = 2;
}

/// `RuleEntry.mode` values.
pub mod mode {
    pub const AUDIT: u32 = 0;
    pub const ENFORCE: u32 = 1;
}

pub mod drop_idx {
    pub const EXEC: u32 = 0;
    pub const EXIT: u32 = 1;
    pub const POLICY_MATCH: u32 = 2;
    /// An exec handled without the notes of its start, or without the room to
    /// tell its tags before it runs: they are not there, or there was no
    /// memory for them.
    pub const SCRATCH_MISS: u32 = 3;
    pub const TGID_MAP_FULL: u32 = 4;
    /// A `RawFork` the ring buffer had no room for.
    pub const FORK: u32 = 5;
    /// An exec whose argv walk stopped (read budget or a failed read)
    /// before it reached every argument the rules look at: an unsafe flag,
    /// the argv token or the gate token may have been missed.
    pub const ARGV_TRUNCATED: u32 = 6;

    // Reserved by the Phase 2 preparatory change
    // (docs/superpowers/specs/2026-12-01-phase2-rulings.md, ruling 2).
    // No program counts into 7..=11 yet; each is 0 until its workstream
    // lands.

    /// W1: the launch guard's argument scan did not finish.
    pub const GUARD_SCAN_INCOMPLETE: u32 = 7;
    /// W1: the launch guard could not read argv.
    pub const GUARD_ARGV_UNREADABLE: u32 = 8;
    /// W1: the ancestor walk stopped at its bound.
    pub const ANCESTOR_WALK_TRUNCATED: u32 = 9;
    /// W1: the directory (parent dentry) walk stopped at its bound.
    pub const DIR_WALK_TRUNCATED: u32 = 10;
    /// W3: a file-change record the ring buffer had no room for.
    pub const FILE_CHANGE: u32 = 11;
    /// Phase 3 slice H: the taint program found no exec scratch to pass a
    /// handoff hit through. Reserved: no program counts into it yet (12
    /// is left for Phase 3's `TAINT`).
    pub const HANDOFF_SCRATCH: u32 = 13;
    /// Self-protection: a record of an unguarded lineage's module, kexec or
    /// BPF load, or signal to the daemon ([`crate::self_flag::RECORD_ONLY`]),
    /// that was over [`crate::SELF_RECORD_ONLY_BUDGET`].
    pub const RECORD_ONLY_LIMITED: u32 = 14;
    // 12 and 15 are free.
    pub const LEN: u32 = 16;
}

/// `SEED_CTL` slots.
pub mod seed_ctl {
    /// 1 while the fork program records forks in `SEED_FORKS`.
    pub const ON: u32 = 0;
    /// Forks it had no room for.
    pub const LOST: u32 = 1;
    pub const LEN: u32 = 2;
}

/// Rows in `SEED_FORKS`: the forks during one walk of `/proc`, after which it
/// is emptied.
pub const SEED_FORKS_MAX: usize = 16384;

/// `XCOUNT` slots: the cross-hook counts (blinding detection, item 8 C).
/// Each pair counts the same events on two dispatch paths; userspace
/// compares them.
pub mod xcount {
    /// Execs that succeeded, counted on a BPF trampoline (fexit on
    /// `bprm_execve`, else on `begin_new_exec`).
    pub const EXEC_OK: u32 = 0;
    /// Times the `sched_process_exec` tracepoint program ran.
    pub const EXEC_TP: u32 = 1;
    /// Execs the recovery program recorded in place of the
    /// `sched_process_exec` program, which had not run for them.
    pub const EXEC_RECOVERED: u32 = 2;
    // 3..=7 are reserved for the fork and exit pairs.
    pub const LEN: u32 = 8;
}

/// Map symbol names; each value equals the map's symbol name in the BPF object.
pub mod maps {
    pub const TASK_LINEAGE: &str = "TASK_LINEAGE";
    pub const LINEAGE_BY_TGID: &str = "LINEAGE_BY_TGID";
    /// tgid -> [`StartRow`](crate::foreign::StartRow), for every process
    /// with lineage.
    pub const FOREIGN_CODE: &str = "FOREIGN_CODE";
    pub const EXEC_SCRATCH: &str = "EXEC_SCRATCH";
    /// An exec's state between the LSM programs that tag it early
    /// (kernel-only value).
    pub const EXEC_EARLY: &str = "EXEC_EARLY";
    /// Where the tags of an exec are worked out early (kernel-only value).
    pub const EXEC_WORK: &str = "EXEC_WORK";
    pub const CATALOGUE_INODE: &str = "CATALOGUE_INODE";
    pub const CATALOGUE_ARGV: &str = "CATALOGUE_ARGV";
    pub const UNSAFE_FLAGS: &str = "UNSAFE_FLAGS";
    /// [`WebUnitKey`](super::WebUnitKey) -> `CatalogueEntry`: catalogue
    /// entries with `units` (web-runtime slice 4).
    pub const WEB_UNITS: &str = "WEB_UNITS";
    pub const EVENTS: &str = "EVENTS";
    pub const DROPS: &str = "DROPS";
    /// Per-CPU count of records stamped with a ring sequence (EDR item 4).
    pub const SEQ: &str = "SEQ";
    /// The ring for alerts that `EVENTS` had no room for.
    pub const ALERTS: &str = "ALERTS";
    /// `SEQ` for the records in `ALERTS`.
    pub const ALERT_SEQ: &str = "ALERT_SEQ";
    /// The cross-hook counts, indexed by [`xcount`](super::xcount) (item
    /// 8 C). Shared, not per-CPU.
    pub const XCOUNT: &str = "XCOUNT";
    pub const HEARTBEAT: &str = "HEARTBEAT";
    pub const CONFIG: &str = "CONFIG";
    /// The inode numbers of the daemon's cgroup v2 directory and of those
    /// above it, nearest first and without the root; 0 ends the list. The
    /// daemon writes them at start, the kernel when somebody moves it.
    pub const DAEMON_CGROUP: &str = "DAEMON_CGROUP";
    pub const POLICY_SEL: &str = "POLICY_SEL";
    pub const OBJ_CLASS_A: &str = "OBJ_CLASS_A";
    pub const OBJ_CLASS_B: &str = "OBJ_CLASS_B";
    pub const RULES_A: &str = "RULES_A";
    pub const RULES_B: &str = "RULES_B";
    pub const OPENERS_A: &str = "OPENERS_A";
    pub const OPENERS_B: &str = "OPENERS_B";
    /// Per-CPU scratch for the exec program's argv walk (kernel-only value).
    pub const ARGV_WORK: &str = "ARGV_WORK";
    /// `ARGV_WORK` for the program that records a skipped exec.
    pub const RECOVER_WORK: &str = "RECOVER_WORK";

    // W1. Names only: the eBPF object does not declare these maps yet, and
    // `ALL` must equal the object's maps (`object_declares_every_contract_map`
    // in `crates/trueroot/tests/ebpf_object.rs`). The change that declares a
    // map adds its name to `ALL`.

    /// Directory inode → [`DirClass`](super::DirClass).
    pub const DIR_CLASS_A: &str = "DIR_CLASS_A";
    pub const DIR_CLASS_B: &str = "DIR_CLASS_B";
    /// [`NameKey`](super::NameKey) → class id.
    pub const NAMED_A: &str = "NAMED_A";
    pub const NAMED_B: &str = "NAMED_B";
    /// [`NameKey`](super::NameKey) under [`ANY_DIR_DEV`](super::ANY_DIR_DEV)
    /// or [`ANY_DIR_CHILD_DEV`](super::ANY_DIR_CHILD_DEV) → class id.
    pub const ANY_DIR_A: &str = "ANY_DIR_A";
    pub const ANY_DIR_B: &str = "ANY_DIR_B";
    /// One [`LaunchCfg`](super::LaunchCfg).
    pub const LAUNCH_CFG_A: &str = "LAUNCH_CFG_A";
    pub const LAUNCH_CFG_B: &str = "LAUNCH_CFG_B";
    /// Executable inodes allowed to launch an agent CLI unattended.
    pub const LAUNCH_PARENTS_A: &str = "LAUNCH_PARENTS_A";
    pub const LAUNCH_PARENTS_B: &str = "LAUNCH_PARENTS_B";
    /// [`UnitKey`](super::UnitKey) -> index into the generation's units:
    /// `parent_allow` entries by systemd unit (K2 6(b)).
    pub const LAUNCH_UNITS_A: &str = "LAUNCH_UNITS_A";
    pub const LAUNCH_UNITS_B: &str = "LAUNCH_UNITS_B";
    /// [`SelfId`](super::SelfId): the daemon's own maps, programs and links.
    pub const SELF_IDS: &str = "SELF_IDS";
    /// [`SelfSeenKey`](super::SelfSeenKey) -> [`SelfSeen`](super::SelfSeen):
    /// self-protection's repeat collapse (kernel-only, LRU).
    pub const SELF_SEEN: &str = "SELF_SEEN";
    /// Issue #83 (B2): decoy inode -> [`UntaggedEntry`](super::UntaggedEntry),
    /// the files an untagged opener is audited for reading.
    pub const UNTAGGED_OBJ_A: &str = "UNTAGGED_OBJ_A";
    pub const UNTAGGED_OBJ_B: &str = "UNTAGGED_OBJ_B";
    /// Per-pid state of the launch guard's argument scan (kernel-only value).
    pub const GUARD_SCRATCH: &str = "GUARD_SCRATCH";
    /// One [`GuardTest`](super::GuardTest).
    pub const GUARD_TEST: &str = "GUARD_TEST";
    /// W3. Watched object inode -> [`FimWatch`](super::FimWatch).
    pub const FIM_INODE: &str = "FIM_INODE";
    /// W3. Watched directory inode -> [`FimWatch`](super::FimWatch).
    pub const FIM_DIR: &str = "FIM_DIR";

    // W5 (response). Each is declared in `trueroot-ebpf/src/maps.rs`.

    /// `RESP_ACTIVE[0]`: the number of rows in `RESP_SESSIONS`; the response
    /// LSM programs return at once while it is 0.
    pub const RESP_ACTIVE: &str = "RESP_ACTIVE";
    /// [`SessionRef`](super::SessionRef) -> [`SessionMark`](super::SessionMark).
    pub const RESP_SESSIONS: &str = "RESP_SESSIONS";
    /// Child -> its parent and whose child that was, each a
    /// [`SessionRef`](super::SessionRef) that names a process: the forks
    /// while seeding runs.
    pub const SEED_FORKS: &str = "SEED_FORKS";
    /// Indexed by [`seed_ctl`](super::seed_ctl).
    pub const SEED_CTL: &str = "SEED_CTL";
    /// `ISOLATION[0]`: one [`IsolationState`](super::IsolationState).
    pub const ISOLATION: &str = "ISOLATION";
    /// [`IsoAllowKey`](super::IsoAllowKey) -> 1: what isolation lets through.
    pub const ISO_ALLOW: &str = "ISO_ALLOW";
    /// Per-CPU isolation counters, indexed by [`iso_stat`](super::iso_stat).
    pub const ISO_STATS: &str = "ISO_STATS";
    /// [`IsoAllowKey`](super::IsoAllowKey) -> packet count: the first 64
    /// (cgroup, port, protocol) an audit isolation would have blocked.
    pub const ISO_SAMPLE: &str = "ISO_SAMPLE";

    // W4 (network); types in [`net`](super::net).

    /// Per-CPU counters, indexed by [`net_stat`](super::net::net_stat).
    pub const NET_STATS: &str = "NET_STATS";
    /// One [`NetCtl`](super::net::NetCtl).
    pub const NET_CTL: &str = "NET_CTL";
    /// [`FlowKey`](super::net::FlowKey) → [`FlowVal`](super::net::FlowVal).
    pub const NET_FLOWS: &str = "NET_FLOWS";
    /// [`DnsKey`](super::net::DnsKey) → [`DnsVal`](super::net::DnsVal).
    pub const DNS_LEARNED: &str = "DNS_LEARNED";
    /// Socket cookie → [`DnsSockVal`](super::net::DnsSockVal).
    pub const DNS_SOCK: &str = "DNS_SOCK";
    /// Resolver address (16 bytes, v4-mapped) → unused.
    pub const DNS_RESOLVERS: &str = "DNS_RESOLVERS";
    /// One [`DnsHashKey`](super::net::DnsHashKey).
    pub const DNS_HASH_KEY: &str = "DNS_HASH_KEY";

    // W2 (antivirus).

    /// [`InodeKey`](super::InodeKey) → [`AvDenyEntry`](super::AvDenyEntry):
    /// files a scan matched, which the `av` programs report or refuse.
    pub const AV_DENY: &str = "AV_DENY";
    /// Scanner settings, indexed by [`av_config_idx`](super::av_config_idx).
    pub const AV_CONFIG: &str = "AV_CONFIG";
    /// Per-CPU counters, indexed by [`av_drop_idx`](super::av_drop_idx).
    pub const AV_DROPS: &str = "AV_DROPS";
    /// Per-CPU state of the DNS parser (kernel-only value).
    pub const DNS_SCRATCH: &str = "DNS_SCRATCH";
    /// [`EgressRule`](super::net::EgressRule) slots, per policy set.
    pub const EGRESS_RULES_A: &str = "EGRESS_RULES_A";
    pub const EGRESS_RULES_B: &str = "EGRESS_RULES_B";
    /// [`EgressSet`](super::net::EgressSet) slots, per policy set.
    pub const EGRESS_SETS_A: &str = "EGRESS_SETS_A";
    pub const EGRESS_SETS_B: &str = "EGRESS_SETS_B";

    /// Every map the eBPF object declares; the loader pins each one by this
    /// name.
    pub const ALL: &[&str] = &[
        TASK_LINEAGE,
        LINEAGE_BY_TGID,
        FOREIGN_CODE,
        EXEC_SCRATCH,
        EXEC_EARLY,
        EXEC_WORK,
        CATALOGUE_INODE,
        CATALOGUE_ARGV,
        UNSAFE_FLAGS,
        WEB_UNITS,
        EVENTS,
        DROPS,
        SEQ,
        ALERTS,
        ALERT_SEQ,
        XCOUNT,
        HEARTBEAT,
        CONFIG,
        DAEMON_CGROUP,
        POLICY_SEL,
        OBJ_CLASS_A,
        OBJ_CLASS_B,
        RULES_A,
        RULES_B,
        OPENERS_A,
        OPENERS_B,
        ARGV_WORK,
        RECOVER_WORK,
        NET_STATS,
        NET_CTL,
        NET_FLOWS,
        DNS_LEARNED,
        DNS_SOCK,
        DNS_RESOLVERS,
        DNS_HASH_KEY,
        DNS_SCRATCH,
        EGRESS_RULES_A,
        EGRESS_RULES_B,
        EGRESS_SETS_A,
        EGRESS_SETS_B,
        DIR_CLASS_A,
        DIR_CLASS_B,
        NAMED_A,
        NAMED_B,
        ANY_DIR_A,
        ANY_DIR_B,
        LAUNCH_CFG_A,
        LAUNCH_CFG_B,
        LAUNCH_PARENTS_A,
        LAUNCH_PARENTS_B,
        LAUNCH_UNITS_A,
        LAUNCH_UNITS_B,
        GUARD_SCRATCH,
        GUARD_TEST,
        SELF_IDS,
        SELF_SEEN,
        UNTAGGED_OBJ_A,
        UNTAGGED_OBJ_B,
        FIM_INODE,
        FIM_DIR,
        RESP_ACTIVE,
        RESP_SESSIONS,
        SEED_FORKS,
        SEED_CTL,
        ISOLATION,
        ISO_ALLOW,
        ISO_STATS,
        ISO_SAMPLE,
        AV_DENY,
        AV_CONFIG,
        AV_DROPS,
    ];
}

pub const KIND_EXEC: u16 = 1;
pub const KIND_EXIT: u16 = 2;
pub const KIND_POLICY_MATCH: u16 = 3;
/// A process forked from one with lineage (see [`RawFork`]), or the longer
/// [`RawExecTags`].
pub const KIND_FORK: u16 = 4;

// Raw kinds reserved by the Phase 2 preparatory change (rulings
// 2026-12-01, ruling 2). No struct and no program emits them yet; the
// decoder drops a record of one as an unknown kind, counted.

/// W1: launch guard.
pub const KIND_LAUNCH_GUARD: u16 = 5;
/// W1: self-protection.
pub const KIND_SELF_PROTECTION: u16 = 6;
/// W2: anti-malware hit.
pub const KIND_AV_HIT: u16 = 7;
/// W3: file change.
pub const KIND_FILE_CHANGE: u16 = 8;
/// W4: network connection.
pub const KIND_NET_CONN: u16 = 9;
/// W4: DNS answer learned.
pub const KIND_DNS_LEARN: u16 = 10;

/// 2 since the Phase 2 preparatory change: bumped once for every Phase 2
/// workstream's raw-record changes, ahead of them. 3 since web-runtime
/// slice 4: `TaskLineage.web_session` grows every record's header by 16.
/// 4 since EDR item 4: `EventHeader.seq` (the former `_pad`) carries the
/// ring sequence. The layout is that of 3, whose `seq` is padding.
/// 5 since `RawExec` ends in `loginuid` and `sessionid`, and
/// `RawPolicyMatch` in `dirs`; every other record is that of 4. `dirs` came
/// later than the login, with no release between them: a policy match of the
/// length before it still decodes, whatever its version.
pub const RAW_VERSION: u16 = 5;

/// The per-CPU ring sequence in `EventHeader.seq` (EDR item 4):
/// `(cpu << CTR_BITS) | (counter mod 2^CTR_BITS)`. The counter is the
/// calling CPU's `SEQ[0]` before the record's own increment, or its
/// `ALERT_SEQ[0]` for a record in `ALERTS`.
pub mod seq {
    pub const CTR_BITS: u32 = 22;
    pub const CTR_MASK: u32 = (1 << CTR_BITS) - 1;
    /// CPUs the remaining 10 bits can name; with more the check is off.
    pub const MAX_CPUS: u32 = 1 << (32 - CTR_BITS);

    #[inline(always)]
    pub const fn pack(cpu: u32, ctr: u64) -> u32 {
        (cpu << CTR_BITS) | (ctr as u32 & CTR_MASK)
    }

    /// `(cpu, counter)`.
    #[inline(always)]
    pub const fn unpack(seq: u32) -> (u32, u32) {
        (seq >> CTR_BITS, seq & CTR_MASK)
    }
}

/// Size of the `ALERTS` ring: 1,083 policy matches. Fixed;
/// `Config::ringbuf_bytes` sizes `EVENTS` only.
pub const ALERT_RING_BYTES: u32 = 1 << 20;

pub const MAX_RULES_PER_CLASS: usize = 8;

/// Most name suffixes one class lists (web-runtime slice 5).
pub const MAX_SUFFIXES: usize = 16;
/// Longest name suffix, in bytes.
pub const SUFFIX_MAX_LEN: usize = 16;
/// `NAMED` keys a suffix set's rows under `dir = { SUFFIX_DEV, set }`:
/// no `s_dev` is all ones (`major << 20 | minor` fits in 32 bits).
pub const SUFFIX_DEV: u64 = u64::MAX;

/// `ANY_DIR_A` and `_B` key a class's `names`, which match in any directory,
/// under `dir = { ANY_DIR_DEV, dir_word(parent) }` with the file's name, or
/// `{ ANY_DIR_DEV, 0 }` for a name whatever its directory is called.
pub const ANY_DIR_DEV: u64 = u64::MAX - 1;
/// As [`ANY_DIR_DEV`], for every name directly inside a directory: `ino` is
/// the [`dir_word`] of that directory's parent, `name` the directory's.
pub const ANY_DIR_CHILD_DEV: u64 = u64::MAX - 2;
/// Longest directory name a `names` entry may start with, in bytes.
pub const DIR_WORD_LEN: usize = 8;

/// A directory's name as the `ino` of an `ANY_DIR_A` key: its
/// bytes, zero padded. `None` when it is empty or longer than
/// [`DIR_WORD_LEN`].
pub const fn dir_word(name: &[u8]) -> Option<u64> {
    if name.is_empty() || name.len() > DIR_WORD_LEN {
        return None;
    }
    let mut w = [0; DIR_WORD_LEN];
    let mut i = 0;
    while i < name.len() {
        w[i] = name[i];
        i += 1;
    }
    Some(u64::from_ne_bytes(w))
}

/// `RawPolicyMatch.effective`, beside 0 to 2.
pub mod effective {
    /// A deny rule applies and its `except_openers` name the opener.
    pub const EXCEPTED: u32 = 4;
    /// A bit beside 0 to 2: the picked rule's `except_openers` name the
    /// opener, which had mapped code from a file that not only root can
    /// write, so the exception did not hold.
    pub const EXCEPTION_VOID: u32 = 1 << 8;
}

/// `RawPolicyMatch.dirs`: the names of the directories the file is in, each
/// with its NUL, nearest first. A name is written whole, or its first 255
/// bytes when it is longer, or not at all.
pub mod dirs {
    /// Most names one record holds.
    pub const LEVELS: u32 = 8;
    /// The longest name (`NAME_MAX`) and its NUL.
    pub const NAME: usize = 256;
    /// A name is added while fewer than [`NAME`] bytes are used, so there is
    /// always room for all of it.
    pub const LEN: usize = 2 * NAME;
    /// `RawPolicyMatch.dir_info`: how many names there are.
    pub const COUNT: u32 = 0xff;
    /// `RawPolicyMatch.dir_info`: the last name is directly in the root of
    /// the filesystem. Without it there are directories above that are not
    /// in the record.
    pub const ROOT: u32 = 1 << 8;
}

/// `RuleSet.suffix` fields.
pub mod suffix {
    /// Bit `L - 1`: the class has a suffix of `L` bytes.
    pub const LEN_MASK: u32 = 0xffff;
    /// Bit `GATE_SHIFT + i`: rule slot `i` is `suffix_only`.
    pub const GATE_SHIFT: u32 = 16;
    /// The top byte: the class's suffix set (1 to [`MAX_SETS`]), whose
    /// `NAMED` rows are keyed `{ SUFFIX_DEV, set }`. Classes that list the
    /// same suffixes share a set.
    pub const SET_SHIFT: u32 = 24;
    pub const MAX_SETS: usize = 255;
}
const _: () = assert!(
    SUFFIX_MAX_LEN == 16
        && suffix::GATE_SHIFT as usize + MAX_RULES_PER_CLASS <= suffix::SET_SHIFT as usize
        && suffix::MAX_SETS == (u32::MAX >> suffix::SET_SHIFT) as usize
);

/// How many parent directories a file hook walks looking for a
/// [`DirClass`]. W3 shares this walk.
///
/// Depth, for W3: a watched root directory is depth 0 and each directory
/// level below it adds 1; the walk looks up a file's parent and then
/// `DIR_WALK_DEPTH - 1` directories above it, so a file is captured only
/// when its parent is at depth `DIR_WALK_DEPTH - 1` or less, and a
/// directory at depth `DIR_WALK_DEPTH` or more is "too deep".
pub const DIR_WALK_DEPTH: u32 = 4;

/// An `OBJ_CLASS_*` value that says "in no class, and do not walk the
/// parents": an existing file a class's `exclude` matched.
pub const CLASS_EXCLUDED: u32 = u32::MAX;

/// The class of a file the kernel holds without its place in the tree: it
/// was opened by handle (`open_by_handle_at`) while no name of it was
/// cached, so its dentry is its own parent and has no name. No directory or
/// name entry can match it. The daemon's policy has one built-in rule on it.
pub const CLASS_UNPLACED: u32 = u32::MAX - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SessionRef {
    pub root_tgid: u32,
    pub _pad: u32,
    pub root_start_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct TaskLineage {
    pub tags: u32,
    pub orphan_of: u32,
    pub child_tags: u32,
    pub parent_tgid_at_fork: u32,
    pub agent_session: SessionRef,
    pub pkg_session: SessionRef,
    /// The web runtime this process belongs to: set at the exec that first
    /// gives a lineage `WEB_RUNTIME` (the runtime master), then inherited.
    /// Web-runtime slice 4; `RAW_VERSION` 3.
    pub web_session: SessionRef,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(C)]
pub struct InodeKey {
    /// Kernel `s_dev`: major << 20 | minor.
    pub dev: u64,
    pub ino: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct CatalogueEntry {
    pub id: u32,
    pub self_tags: u32,
    pub child_tags: u32,
    pub interp_class: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct ArgKey {
    pub interp_class: u32,
    pub _pad: u32,
    pub value: [u8; 128],
}

/// Longest unsafe flag `UNSAFE_FLAGS` matches, in bytes (codex's
/// `--dangerously-bypass-approvals-and-sandbox` is 41).
pub const FLAG_MAX: usize = 48;
/// Size of `FlagKey.value` and `RawLaunchGuard.flag`: [`FLAG_MAX`] plus
/// zero padding to whole words, since the kernel copies both 8 bytes at a
/// time.
pub const FLAG_BUF: usize = 56;

/// Longest systemd unit name `parent_allow` matches, in bytes: the kernel
/// key's buffer minus the NUL and one byte, so that a read that fills the
/// buffer always means "truncated" (K2 open item 6(b)).
pub const UNIT_MAX: usize = UNIT_BUF - 2;
/// Size of [`UnitKey`].
pub const UNIT_BUF: usize = 128;
/// Capacity of each `LAUNCH_UNITS_*` map: the distinct `parent_allow` units
/// one policy may name. The kernel looks a unit up by hash once per cgroup
/// name, so the bound costs no verifier budget, only preallocated memory
/// (about 184 bytes an entry). `check` rejects a policy over it.
pub const LAUNCH_UNITS_MAX: usize = 1024;
/// Capacity of each `LAUNCH_PARENTS_*` map: the distinct executables the
/// `parent_allow` exe entries of one policy resolve to (about 72 bytes an
/// entry). `compile` rejects a policy over it.
pub const LAUNCH_PARENTS_MAX: usize = 1024;

/// `LAUNCH_UNITS_*` key: a cgroup v2 leaf name (a systemd unit name such as
/// `gitlab-runner.service`), NUL padded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct UnitKey {
    pub name: [u8; UNIT_BUF],
}

impl UnitKey {
    /// `None` when `name` is longer than [`UNIT_MAX`].
    pub fn new(name: &str) -> Option<Self> {
        let b = name.as_bytes();
        if b.len() > UNIT_MAX {
            return None;
        }
        let mut k = Self {
            name: [0; UNIT_BUF],
        };
        k.name[..b.len()].copy_from_slice(b);
        Some(k)
    }
}

/// Capacities of the `OBJ_CLASS_*`, `DIR_CLASS_*`, `RULES_*` and `OPENERS_*`
/// maps, which `compile` keeps a policy to.
pub const OBJ_CLASS_MAX: usize = 4096;
pub const DIR_CLASS_MAX: usize = 1024;
pub const RULES_MAX: usize = 1024;
pub const OPENERS_MAX: usize = 1024;

/// Capacity of each `NAMED_*` map: `(directory, name)` rows for files a
/// class guards before they exist, one per absent name per existing parent
/// directory (G-26). Raised from 256 by owner ruling 2026-12-09; each row
/// is a 48-byte key and a 4-byte value, preallocated.
pub const NAMED_MAX: usize = 512;

/// Entries of `ANY_DIR_A` and `ANY_DIR_B`: the rows of the classes' `names`.
/// They do not grow with the host's homes.
pub const ANY_DIR_MAX: usize = 64;

/// Capacity of `WEB_UNITS`: (executable, unit) rows the catalogue's
/// `units` entries resolve to. `catalogue::resolve` rejects the rows past
/// it.
pub const WEB_UNITS_MAX: usize = 1024;

/// `WEB_UNITS` key: a catalogued executable (`bprm->file`, after any `#!`
/// round) and the cgroup v2 leaf name of the task that exec'd it, NUL
/// padded as [`UnitKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct WebUnitKey {
    pub exe: InodeKey,
    pub name: [u8; UNIT_BUF],
}

impl WebUnitKey {
    /// `None` when `name` is longer than [`UNIT_MAX`].
    pub fn new(exe: InodeKey, name: &str) -> Option<Self> {
        Some(Self {
            exe,
            name: UnitKey::new(name)?.name,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct FlagKey {
    pub catalogue_id: u32,
    pub _pad: u32,
    pub value: [u8; FLAG_BUF],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ExecScratch {
    pub first: InodeKey,
    pub last: InodeKey,
    /// 1 after round 0, 2 after any interpreter round.
    pub rounds: u32,
    /// `bprm->argc` at round 0, before any interpreter round rewrote argv.
    pub argc0: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct EventHeader {
    pub kind: u16,
    pub version: u16,
    pub len: u32,
    pub ts_boot_ns: u64,
    pub tgid: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    /// The sequence in the record's own ring ([`seq`]); 0 in a record built in userspace, in a
    /// DNS answer, and in any record of version 3.
    pub seq: u32,
    pub start_ns: u64,
    pub lineage: TaskLineage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawExec {
    pub hdr: EventHeader,
    pub exe: InodeKey,
    pub script: InodeKey,
    pub tags_added: u32,
    pub match_kind: u32,
    pub catalogue_id: u32,
    pub argc: u32,
    pub path: [u8; 256],
    pub script_path: [u8; 256],
    pub args: [u8; 512],
    /// The kernel's audit login uid: who logged in, whatever the uid is
    /// now. [`AUDIT_UNSET`] when no login set it, or the kernel has none.
    pub loginuid: u32,
    /// The audit session of that login, or [`AUDIT_UNSET`].
    pub sessionid: u32,
}

/// `INVALID_UID` and `AUDIT_SID_UNSET`: 0 is root's login, not "none".
pub const AUDIT_UNSET: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawExit {
    pub hdr: EventHeader,
    pub exit_code: i32,
    pub _pad: u32,
}

/// A new process (not a thread) forked from a process that has lineage.
/// The header describes the child: its tgid, start time, current parent and
/// the lineage it inherited. It is not an ECS event; userspace uses it so a
/// process that forks but never execs (a subshell) is still a parent in the
/// chain and passes tag origins on to its descendants (context RULING 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawFork {
    pub hdr: EventHeader,
}

/// What an exec gives its process, sent before the new program runs: the kernel
/// can skip the programs that send [`RawExec`]. The header has the lineage
/// after the exec, the other fields are those of `RawExec`. Sent only when the
/// exec is the origin of a tag, so not for `ORPHAN_OF` alone, and not an ECS
/// event.
///
/// Its kind is [`KIND_FORK`], and its length sets it apart from a [`RawFork`].
/// A daemon from before it reads it as the fork of a process that it has
/// already; it would count a kind of its own as a loss after a rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawExecTags {
    pub hdr: EventHeader,
    pub tags_added: u32,
    pub match_kind: u32,
    pub catalogue_id: u32,
    pub _pad: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawPolicyMatch {
    pub hdr: EventHeader,
    pub rule_idx: u32,
    pub class_id: u32,
    pub action: u32,
    pub mode: u32,
    /// 0 audit, 1 denied, 2 audit-because-stale-heartbeat; or [`effective`].
    pub effective: u32,
    /// Generation of the policy set the kernel walked
    /// (`CONFIG[POLICY_GEN_A + sel]`); 0 when never written.
    pub policy_gen: u32,
    /// The [`hook_bit`] the match was made on; 0 is `file_open`.
    pub hook: u32,
    /// [`dirs`]`::COUNT` and [`dirs`]`::ROOT`; 0 when no directory could be
    /// read, and from a program that has no `dirs`.
    pub dir_info: u32,
    pub opener: InodeKey,
    pub object: InodeKey,
    /// The directory the name is in, for a hook that has one; else zero.
    pub parent: InodeKey,
    pub path: [u8; 256],
    /// The directories above `path` as the kernel names them ([`dirs`]).
    pub dirs: [u8; dirs::LEN],
}

/// One launch-guard decision: an agent CLI started with a permission-skip
/// flag, or one whose arguments could not all be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawLaunchGuard {
    pub hdr: EventHeader,
    /// As `RawPolicyMatch.effective`.
    pub effective: u32,
    /// The `[launch_guard]` mode ([`mode`]).
    pub mode: u32,
    /// [`guard_flag`] bits.
    pub flags: u32,
    /// How many ancestors the walk visited.
    pub depth: u32,
    pub policy_gen: u32,
    /// Index of the allowlisted unit in the generation's
    /// `CompiledLaunch.units`; zero without [`guard_flag::PARENT_UNIT`].
    pub unit_idx: u32,
    /// The agent CLI being started.
    pub exe: InodeKey,
    /// The allowlisted ancestor's executable; zero without
    /// [`guard_flag::PARENT_ALLOWED`].
    pub parent_exe: InodeKey,
    /// The matched flag, NUL padded; all zero without
    /// [`guard_flag::FLAG_FOUND`].
    pub flag: [u8; FLAG_BUF],
}

/// One self-protection decision: a tagged task acted on the daemon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawSelfProtection {
    pub hdr: EventHeader,
    /// [`self_hook`] value.
    pub hook: u32,
    /// As `RawPolicyMatch.effective`.
    pub effective: u32,
    /// What was acted on: the daemon's tgid (`task_kill`, `ptrace`) or the
    /// id of one of its maps, programs or links.
    pub target: u32,
    /// The hook's own detail: the signal, the ptrace mode or the `bpf()`
    /// command.
    pub arg: u32,
    /// How many records of the same key (`SELF_SEEN`) the kernel did not
    /// emit since the previous one: within `SELF_SEEN_WINDOW_NS` of a
    /// record, a repeat is counted, not recorded (the verdict is
    /// unchanged), and the first record after the window carries the
    /// count.
    pub suppressed: u32,
    /// [`self_flag`] bits.
    pub flags: u32,
}

/// `RawSelfProtection.flags` bits.
pub mod self_flag {
    /// A `BPF_PROG_LOAD` shaped like a libbpf feature probe: at most
    /// [`PROBE_MAX_INSNS`] instructions and no `prog_name`. A marker only:
    /// still refused and recorded.
    pub const PROBE_SHAPED: u32 = 1;
    pub const PROBE_MAX_INSNS: u32 = 8;
    /// The caller's lineage has no guarded tag ([`crate::self_guarded`]):
    /// recorded, never refused, whatever the enforce setting.
    pub const RECORD_ONLY: u32 = 2;
}

/// Whether self-protection decides a lineage with `tags` at all.
#[inline(always)]
pub const fn self_guarded(tags: u32) -> bool {
    tags & tags::SELF_GUARDED != 0
}

/// Whether self-protection refuses the action: only for a guarded lineage,
/// and only when `effective` is denied (1).
#[inline(always)]
pub const fn self_refuses(tags: u32, effective: u32) -> bool {
    self_guarded(tags) && effective == 1
}

/// Whether `sig` stops or ends the daemon, so an unguarded sender is
/// recorded. Not 0 (a liveness check), HUP 1 (a reload), PIPE 13 (ignored),
/// CHLD 17, CONT 18, URG 23 and WINCH 28 (no effect on it).
#[inline(always)]
pub const fn self_signal_stops(sig: u32) -> bool {
    !matches!(sig, 0 | 1 | 13 | 17 | 18 | 23 | 28)
}

/// The window in which self-protection records repeats of one key
/// (`SELF_SEEN`) as a count instead of a record: 10 s.
pub const SELF_SEEN_WINDOW_NS: u64 = 10_000_000_000;

/// How many record-only self-protection records one hook emits per
/// `SELF_SEEN_WINDOW_NS`, over every process, with root and other callers
/// counted apart, so another user's own calls do not use up root's. Root is
/// effective uid 0 in the initial user namespace, whatever its
/// capabilities: uid 0 in a container without a user namespace of its own
/// shares root's count, and so does a `modprobe` the kernel starts for a
/// user. The rest are counted in [`drop_idx::RECORD_ONLY_LIMITED`].
pub const SELF_RECORD_ONLY_BUDGET: u32 = 32;

/// `DIR_CLASS_*` value: the class a directory's contents are in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(C)]
pub struct DirClass {
    pub class_id: u32,
    /// How many levels below the directory are covered: 1 for `dir/`,
    /// [`DIR_WALK_DEPTH`] for `dir/**`.
    pub depth: u32,
}

/// `NAMED_*` key: one name directly inside a directory, whether or not it
/// exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(C)]
pub struct NameKey {
    pub dir: InodeKey,
    /// Zero padded; at most 31 bytes of name.
    pub name: [u8; 32],
}

/// `LAUNCH_CFG_*` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(C)]
pub struct LaunchCfg {
    /// [`mode`].
    pub mode: u32,
    /// 1 when the policy has a `[launch_guard]` table. The map is an array,
    /// so a policy without one must say so: a zeroed entry is "off", not
    /// "audit".
    pub enabled: u32,
}

/// The catalogue id the self-test's marker is stored under in
/// `UNSAFE_FLAGS` while the self-test runs, so the guard finds it with the
/// same scan and the same lookup as a real flag. No catalogue entry has it
/// (ids are indices into a catalogue of at most a few hundred entries).
pub const SELFTEST_ID: u32 = u32::MAX;

/// `GUARD_TEST` value: the launch guard's load-time self-test. The daemon
/// writes `exe` and `marker` (and `marker` under [`SELFTEST_ID`] in
/// `UNSAFE_FLAGS`) and runs `exe` with `marker` as an argument; the guard
/// sets `seen` when its scan finds the marker. `exe` all zero: no
/// self-test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct GuardTest {
    pub exe: InodeKey,
    pub marker: [u8; 32],
    pub seen: u32,
    pub _pad: u32,
}

/// Rows of `SELF_IDS`. The map is pinned, so another number replaces it at
/// an upgrade. A restart needs the rows of the new daemon and those of the
/// old links at once (`trueroot::self_ids`).
pub const SELF_IDS_ROWS: u32 = 256;

/// `SELF_IDS` key: one of the daemon's own BPF objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct SelfId {
    /// [`self_kind`].
    pub kind: u32,
    pub id: u32,
}

/// `SELF_SEEN` key: one kind of self-protection record from one process.
/// `tgid` is 0 for a `file_send_sigiotask` record from outside every guarded
/// lineage: those of all processes are one key for each target and signal.
/// A by-id get (`bpf_map`, `bpf_prog`, `bpf` with
/// `BPF_LINK_GET_FD_BY_ID`) has `target` 0, so every id it walks is one
/// key; the record names the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SelfSeenKey {
    pub tgid: u32,
    /// [`self_hook`] value.
    pub hook: u32,
    pub target: u32,
    pub arg: u32,
    /// [`self_flag`] bits: a probe-shaped load is never counted under a
    /// record that is not, nor the reverse.
    pub flags: u32,
    /// As `RawSelfProtection.effective`: an attempt let through (audit, a
    /// stale heartbeat) is never counted under a denied record, nor the
    /// reverse.
    pub effective: u32,
}

/// `SELF_SEEN` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SelfSeen {
    /// `bpf_ktime_get_boot_ns` of the key's last record.
    pub first_ns: u64,
    /// Repeats since that record, not recorded.
    pub count: u32,
    pub _pad: u32,
}

// W2 (antivirus).

/// `AV_CONFIG` indexes.
pub mod av_config_idx {
    /// 0 audit, 1 enforce.
    pub const MODE: u32 = 0;
    /// 0 off, 1 audit, 2 enforce. No program reads it yet (strict mode).
    pub const STRICT: u32 = 1;
    /// The rule-set generation. No program reads it yet (strict mode).
    pub const RULES_EPOCH: u32 = 2;
    pub const LEN: u32 = 8;
}

/// `AV_DROPS` indexes.
pub mod av_drop_idx {
    /// A `RawAvHit` neither ring buffer had room for.
    pub const HIT: u32 = 0;
    /// Reserved: userspace counts a failed `AV_DENY` insert itself.
    pub const DENY_FULL: u32 = 1;
    /// Reserved (strict mode's directory walk).
    pub const WALK_TRUNCATED: u32 = 2;
    pub const LEN: u32 = 8;
}

/// `RawAvHit.kind` values. Only `KNOWN_BAD_MMAP` is emitted so far.
pub mod av_hit_kind {
    pub const KNOWN_BAD_EXEC: u32 = 1;
    pub const KNOWN_BAD_MMAP: u32 = 2;
    pub const KNOWN_BAD_OPEN: u32 = 3;
    pub const STRICT_EXEC: u32 = 4;
    pub const STRICT_MMAP: u32 = 5;
    /// A scan trigger, never an event.
    pub const WRITE_OPEN: u32 = 6;

    /// The `lineage.reason` of an `av_hit` event of kind `k`.
    pub fn name(k: u32) -> Option<&'static str> {
        Some(match k {
            KNOWN_BAD_EXEC => "known_bad_exec",
            KNOWN_BAD_MMAP => "known_bad_mmap",
            KNOWN_BAD_OPEN => "known_bad_open",
            STRICT_EXEC => "strict_exec",
            STRICT_MMAP => "strict_mmap",
            WRITE_OPEN => "write_open",
            _ => return None,
        })
    }
}

/// An `av` program sends at most one `RawAvHit` per `AV_DENY` entry in
/// this long; every access adds to the entry's `hits`.
pub const AV_REPORT_INTERVAL_NS: u64 = 1_000_000_000;

/// `AV_DENY` value: one file a scan matched. The entry applies only while
/// the inode's change time and size are the ones scanned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct AvDenyEntry {
    pub ctime_sec: u64,
    pub size: u64,
    /// `bpf_ktime_get_boot_ns` of the entry's last `RawAvHit`; kernel-owned.
    pub last_report_ns: u64,
    /// Nanoseconds of the change time, below 2^30.
    pub ctime_nsec: u32,
    /// Names the matched rule across restarts; 0 for an operator's entry.
    pub rule_ref: u32,
    pub flags: u32,
    /// Accesses the entry matched; kernel-owned.
    pub hits: u32,
}

/// One access to a file in `AV_DENY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawAvHit {
    pub hdr: EventHeader,
    /// [`av_hit_kind`] value.
    pub kind: u32,
    /// As `RawPolicyMatch.effective`.
    pub effective: u32,
    pub object: InodeKey,
    pub rule_ref: u32,
    /// 1: `path` is absolute; 0: the dentry's name only.
    pub path_full: u32,
    pub path: [u8; 256],
}

// W5 (response).

/// `SessionMark.mode`: the session is being killed. The response LSM
/// programs deny its forks and execs and kill the caller.
pub const RESP_MODE_DOOM: u32 = 1;
/// `SessionMark.mode`: the session is frozen. Forks and execs are denied
/// while its members are moved into the freeze cgroups.
pub const RESP_MODE_HOLD: u32 = 2;

/// `IsolationState.flags`: count what would be blocked, block nothing.
pub const ISO_F_AUDIT: u32 = 1;

/// `ISO_STATS` indexes.
pub mod iso_stat {
    pub const BLOCKED_IN: u32 = 0;
    pub const BLOCKED_OUT: u32 = 1;
    pub const PASSED_RULE: u32 = 2;
    pub const PASSED_EXPIRED: u32 = 3;
    pub const UNPARSABLE: u32 = 4;
    pub const RAW_DENIED: u32 = 5;
    pub const WOULD_BLOCK_IN: u32 = 6;
    pub const WOULD_BLOCK_OUT: u32 = 7;
    pub const LEN: u32 = 8;
}

/// `RESP_SESSIONS` value: a response action's mark on one agent session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct SessionMark {
    /// [`RESP_MODE_DOOM`] or [`RESP_MODE_HOLD`].
    pub mode: u32,
    /// Tag bits a member must hold for the mark to apply to it; 0 is every
    /// member (web-runtime design §5.6: a web mark dooms `WEB_SPAWN`
    /// members only, never the runtime). Was `_pad`; carried, not yet read.
    pub tag_filter: u32,
    /// `CLOCK_BOOTTIME` ns; the mark is live while `now <= until_boot_ns`.
    pub until_boot_ns: u64,
    pub denied_forks: u64,
    pub denied_execs: u64,
    /// Doomed tasks the program killed as they tried to fork or exec.
    pub self_kills: u64,
}

/// `ISOLATION[0]`: the host isolation lease. `until_boot_ns == 0` is "not
/// isolated".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct IsolationState {
    pub until_boot_ns: u64,
    /// [`ISO_F_AUDIT`].
    pub flags: u32,
    pub _pad: u32,
}

/// `ISO_ALLOW` and `ISO_SAMPLE` key. IPv4 addresses occupy `addr[0..4]`,
/// the rest zero. `port` is host byte order, 0 = any port; `cgroup_id` 0 =
/// any cgroup. A row with `family == 0` is a cgroup marker, which no packet
/// lookup (family 2 or 10) can match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct IsoAllowKey {
    pub cgroup_id: u64,
    pub addr: [u8; 16],
    pub port: u16,
    /// `AF_INET` (2), `AF_INET6` (10), or 0 for a cgroup marker.
    pub family: u8,
    /// `IPPROTO_TCP` (6) or `IPPROTO_UDP` (17); 0 in a marker.
    pub proto: u8,
    pub _pad: u32,
}

/// One task the response iterator emits: a task with an agent session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct IterTaskRec {
    pub tgid: u32,
    pub pid: u32,
    /// The process (group leader) start, as `process_start_ns` returns it.
    pub start_ns: u64,
    pub session: SessionRef,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(C)]
pub struct RuleEntry {
    pub rule_idx: u32,
    pub tag_mask: u32,
    /// 1 deny, 2 allow.
    pub action: u32,
    /// 0 audit, 1 enforce.
    pub mode: u32,
    /// 0 = none.
    pub opener_set: u32,
    /// [`hook_bit`] mask of the hooks the rule's class listens on. 0 means
    /// `FILE_OPEN`: it is what every version 1 writer stored here when the
    /// field was padding.
    pub hooks: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(C)]
pub struct RuleSet {
    pub n: u32,
    /// The class's name-suffix predicate ([`suffix`]): bit `L - 1` of
    /// [`suffix::LEN_MASK`] when the class has a suffix of `L` bytes, and
    /// bit `i` above [`suffix::GATE_SHIFT`] when rule slot `i` applies only
    /// to a name ending with one. 0 (every version 1 writer) is none.
    pub suffix: u32,
    pub rules: [RuleEntry; MAX_RULES_PER_CLASS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(C)]
pub struct OpenerKey {
    pub set: u32,
    pub _pad: u32,
    pub exe: InodeKey,
}

/// Issue #83 (B2): `UNTAGGED_OBJ_*` value. A file open by a process with
/// no lineage tag, of this decoy inode, is audited under rule `rule_idx`
/// of class `class_id`, unless the opener's executable is in opener set
/// `opener_set` (0: none; trueroot's own executable is always in it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(C)]
pub struct UntaggedEntry {
    pub class_id: u32,
    pub rule_idx: u32,
    pub opener_set: u32,
    pub _pad: u32,
}

/// Capacity of each `UNTAGGED_OBJ_*` map; `check` refuses a policy whose
/// `untagged_paths` name more files.
pub const UNTAGGED_OBJ_MAX: usize = 64;

/// W3. `RawFileChange.op` values. A mknod is `CREATE`.
pub mod fim_op {
    pub const OPEN_WRITE: u8 = 1;
    pub const CLOSE_WRITE: u8 = 2;
    pub const CREATE: u8 = 3;
    pub const MKDIR: u8 = 4;
    pub const UNLINK: u8 = 5;
    pub const RMDIR: u8 = 6;
    pub const RENAME: u8 = 7;
    pub const LINK: u8 = 8;
    pub const SYMLINK: u8 = 9;
    pub const TRUNCATE: u8 = 10;
    pub const SETATTR: u8 = 11;
    pub const SETXATTR: u8 = 12;
    pub const REMOVEXATTR: u8 = 13;
    pub const MOUNT: u8 = 14;
}

/// W3. `iattr.ia_valid` bits (`include/linux/fs.h`) carried in
/// `RawFileChange.attr_mask`.
pub mod attr_bit {
    pub const MODE: u32 = 1;
    pub const UID: u32 = 2;
    pub const GID: u32 = 4;
    pub const SIZE: u32 = 8;
}

/// W3. `RawFileChange.flags` bits: which watch map matched.
pub mod fim_flag {
    /// The object itself is in `FIM_INODE`.
    pub const INODE_HIT: u8 = 1;
    /// A parent directory is in `FIM_DIR`.
    pub const DIR_HIT: u8 = 2;
    /// The hit was on the new name's side of a rename or link.
    pub const NEW_SIDE: u8 = 4;
}

/// W3. `FimWatch.flags` bits.
pub mod fim_watch {
    /// The directory is watched at every level the walk reaches.
    pub const RECURSIVE: u32 = 1;
    /// Only the directory's own entries are watched: it is the parent of a
    /// singly-watched file, and userspace filters by leaf name.
    pub const ENTRIES: u32 = 2;
}

/// W3. `FIM_INODE` / `FIM_DIR` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FimWatch {
    /// Index of the watch set in the active watch file.
    pub set_id: u32,
    /// [`fim_watch`] bits.
    pub flags: u32,
}

/// W3. One operation on a watched file or inside a watched directory. The
/// header describes the writer, except for [`fim_op::CLOSE_WRITE`] and
/// [`fim_op::MOUNT`], which can run in a task with no usable identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct RawFileChange {
    pub hdr: EventHeader,
    pub object: InodeKey,
    /// The directory the name is in; zero when the hook has none.
    pub parent: InodeKey,
    /// The key that matched in `FIM_INODE` or `FIM_DIR`.
    pub watch: InodeKey,
    pub writer_exe: InodeKey,
    /// Rename and link: the directory of the new name; else zero.
    pub new_parent: InodeKey,
    /// [`fim_op`].
    pub op: u8,
    /// [`fim_flag`] bits.
    pub flags: u8,
    /// How many parents the walk climbed before the hit; 0 for the object
    /// itself or its direct parent.
    pub depth: u8,
    pub _pad: u8,
    pub set_id: u32,
    /// Setattr: the kernel's `ATTR_*` mask; else 0.
    pub attr_mask: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// The leaf name, NUL padded.
    pub name: [u8; 256],
    /// Rename and link: the new leaf name, NUL padded; else zero.
    pub new_name: [u8; 256],
}

/// SAFETY (all impls): each type is `#[repr(C)]`, `Copy`, contains only
/// integers, byte arrays and other such types, and has no implicit padding
/// (all padding is an explicit `_pad` field), so every byte is initialised
/// and any bit pattern is valid.
#[cfg(feature = "user")]
mod pod {
    use super::*;

    macro_rules! pod {
        ($($t:ty),* $(,)?) => { $(unsafe impl aya::Pod for $t {})* };
    }

    pod!(
        SessionRef,
        TaskLineage,
        InodeKey,
        crate::foreign::StartRow,
        CatalogueEntry,
        ArgKey,
        FlagKey,
        UnitKey,
        WebUnitKey,
        ExecScratch,
        EventHeader,
        RawExec,
        RawExit,
        RawFork,
        RawExecTags,
        RawPolicyMatch,
        RuleEntry,
        RuleSet,
        OpenerKey,
        UntaggedEntry,
        RawLaunchGuard,
        RawSelfProtection,
        AvDenyEntry,
        RawAvHit,
        DirClass,
        NameKey,
        LaunchCfg,
        GuardTest,
        SelfId,
        SessionMark,
        IsolationState,
        IsoAllowKey,
        IterTaskRec,
        FimWatch,
        RawFileChange,
    );
}
