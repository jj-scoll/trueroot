//! Loading, attaching and pinning the eBPF programs.
//!
//! # bpffs layout ([`PinLayout`])
//!
//! - `/sys/fs/bpf/trueroot/maps/<NAME>`: every map in `trueroot_common::maps`.
//!   A restarted daemon reuses a compatible pin, so state survives restarts.
//!   A pin whose definition no longer matches the object is replaced by a
//!   fresh map (see [`load_and_attach`]), and so is a work map that the last
//!   daemon did not guard ([`WORK_MAPS`]).
//! - `/sys/fs/bpf/trueroot/links/<hook>`: every attach link, including the
//!   exec tracker. K1 (`docs/spikes/k1.md`) showed that an unpinned exec
//!   tracker makes new execs fail open when the daemon is killed; pinned links
//!   keep every program attached across `kill -9`. Only the watchdog (or an
//!   operator) removes them; the daemon never unpins, not even on SIGTERM.
//!   A pin removed under a running daemon is tamper: the daemon pins the
//!   link again ([`Loaded::missing_link_pins`], [`Loaded::repin`]).
//!
//! # Program groups
//!
//! - `core` (required): lineage (`security_bprm_check`, `sched_process_fork`,
//!   `sched_process_exit`, `sched_process_exec`). If any fails the daemon
//!   runs as Tx. Ahead of it goes the optional `foreign_code` group: nothing
//!   may have lineage before what it loads is watched.
//! - `lsm` (T2 only): `file_open`. If it fails the daemon runs as T1 with the
//!   reason `verifier rejected file_open: <log tail>` (or the attach error).

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aya::maps::{Array, MapData, MapError};
use aya::programs::links::FdLink;
use aya::programs::{
    BtfTracePoint, CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSockAddr, FEntry, FExit,
    Lsm, ProgramError,
};
use aya::{Btf, BtfError, Ebpf, EbpfError, EbpfLoader};
use trueroot_common::{DAEMON_CGROUP_LEVELS, SelfId, config_idx, maps, self_kind};
use trueroot_events::Tamper;

use crate::btf;
use crate::config::Config;
use crate::ebpf_obj::EBPF_OBJ;
use crate::heartbeat::{self, Heartbeat, Starting};
use crate::integrity;
use crate::probe::{AttachKind, Tier};
use crate::procfs::Procfs;
use crate::seed;
use crate::self_ids::{self, SelfIds};
use crate::status::{GuardStatus, SelfProtStatus};

pub const PIN_ROOT: &str = "/sys/fs/bpf/trueroot";

/// Hooks `--test-reject-program` accepts: each has a program the verifier
/// always rejects in place of its own (`Hook::test_reject`). The first is a
/// core hook (Tx), the second the core LSM hook (T1), then the optional LSM
/// hooks (tier kept; the inherit-only program and its twin also reject the
/// lineage writers tried before them, [`test_reject_for`]), then the net
/// hooks (tier kept, only that hook lost),
/// then the close observer candidates (the next one attaches) and
/// [`CLOSE_OBSERVER_REJECT`] (none does), then the cross-hook exec count's
/// first function (the count attaches to the fallback).
pub const TEST_REJECT_HOOKS: &[&str] = &[
    "sched_process_exec",
    "file_open",
    "inode_create",
    "inode_mknod",
    "inode_mkdir",
    "inode_symlink",
    "inode_unlink",
    "inode_rmdir",
    "inode_link",
    "inode_rename",
    "inode_setattr",
    "inode_setxattr",
    "inode_removexattr",
    "inode_set_acl",
    "inode_remove_acl",
    "bprm_check_security",
    RESP_TASK_ALLOC,
    INHERIT_TASK_ALLOC,
    INHERIT_TWIN,
    EXEC_TAGS_HOOK,
    "cgroup_connect4",
    "cgroup_skb_ingress",
    "security_file_release",
    "security_file_free",
    "__fput",
    CLOSE_OBSERVER_REJECT,
    "bprm_execve",
];

/// The response group's fork deny (W5 Task 10): its hook, so its link pin
/// and its name in `hooks_attached` and `hooks_failed`.
pub const RESP_TASK_ALLOC: &str = "resp_task_alloc";
/// The response group's exec deny (W5 Task 11, not built): no group loads
/// it, so it is never in `hooks_attached`.
pub const RESP_BPRM: &str = "resp_bprm";

/// The inherit-only program on `task_alloc`: lineage for a new task where
/// the fork deny, which writes it too, is not attached. Its hook name, as
/// [`RESP_TASK_ALLOC`] is the fork deny's.
pub const INHERIT_TASK_ALLOC: &str = "inherit_task_alloc";
/// Its fentry twin on `security_task_alloc`, where no LSM program is
/// attached on the hook.
pub const INHERIT_TWIN: &str = "security_task_alloc";
/// The group of the two.
const INHERIT_GROUP: &str = "inherit.task_alloc";

/// The hook whose program already does all that `group`'s programs do.
/// Where it is attached the group is not attempted and none of its twins
/// attaches: nothing is missing, so nothing is listed as failed.
fn stands_in_for(group: &OptionalLsm) -> Option<&'static str> {
    (group.name == INHERIT_GROUP).then_some(RESP_TASK_ALLOC)
}

/// The LSM program that tags an exec before the new program runs, for the
/// execs that the kernel skips both programs that record one for.
pub const EXEC_TAGS_HOOK: &str = "bprm_committed_creds";
/// Its group.
const EXEC_TAGS_GROUP: &str = "exec_tags";

/// The hook without which `group`'s programs find nothing to do. Where it is
/// not attached they are listed as failed, not attached in vain.
fn works_with(group: &OptionalLsm) -> Option<&'static str> {
    (group.name == EXEC_TAGS_GROUP).then_some("exec_target")
}

/// The programs that write a new task's lineage at `task_alloc`, in the
/// order they are tried: each is attempted only where the ones before it
/// are not attached ([`stands_in_for`], [`twins_of`]).
const TASK_ALLOC_WRITERS: [&str; 3] = [RESP_TASK_ALLOC, INHERIT_TASK_ALLOC, INHERIT_TWIN];

/// `--test-reject-program` as the hook called `hook` reads it (VM tests
/// only). Naming one of [`TASK_ALLOC_WRITERS`] also rejects the ones tried
/// before it, or it would never be attempted: each of those reads its own
/// name. Every other hook, and every hook without the switch, reads
/// `test_reject` as given.
fn test_reject_for<'a>(hook: &'a str, test_reject: Option<&'a str>) -> Option<&'a str> {
    let at = |name: &str| TASK_ALLOC_WRITERS.iter().position(|w| *w == name);
    match (at(hook), test_reject.and_then(at)) {
        (Some(this), Some(named)) if this <= named => Some(hook),
        _ => test_reject,
    }
}

/// Whether [`INHERIT_TWIN`] may attach on a kernel of this version: from
/// Linux 6.4 on. The twin writes task storage for a task that
/// `copy_process` can still fail to create. Without the BPF LSM, whose
/// `task_free` hook frees it, only `free_task` does, and it does so from
/// 6.4 on (b0fd1852bcc2, "bpf: Fix UAF in task local storage"); on an
/// older kernel each such fork would leave the storage allocated with a
/// freed task as its owner. A version that could not be read is
/// `(0, 0, 0)`.
fn inherit_twin_fits(kernel: (u32, u32, u32)) -> bool {
    kernel >= (6, 4, 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinLayout {
    pub root: PathBuf,
}

impl Default for PinLayout {
    fn default() -> Self {
        Self {
            root: PIN_ROOT.into(),
        }
    }
}

impl PinLayout {
    pub fn maps(&self) -> PathBuf {
        self.root.join("maps")
    }

    pub fn links(&self) -> PathBuf {
        self.root.join("links")
    }

    fn links_new(&self) -> PathBuf {
        self.root.join("links_new")
    }

    fn links_old(&self) -> PathBuf {
        self.root.join("links_old")
    }

    /// Every directory that can hold pinned links: `links`, and the
    /// `links_new` / `links_old` of an interrupted [`adopt_or_replace`].
    ///
    /// The brief's `links.new` / `links.old` cannot exist: bpffs reserves
    /// dotted names, and `bpf_lookup()` (kernel/bpf/inode.c) fails any name
    /// containing `.` with EPERM, even for `lstat` (seen on Fedora 7.2).
    pub fn link_dirs(&self) -> [PathBuf; 3] {
        [self.links(), self.links_new(), self.links_old()]
    }

    /// Every directory that can hold a pin: the links, then the maps.
    pub fn dirs(&self) -> [PathBuf; 4] {
        let [links, new, old] = self.link_dirs();
        [links, new, old, self.maps()]
    }
}

#[derive(Debug, Clone, Copy)]
enum Attach {
    BtfTracePoint(&'static str),
    FEntry(&'static str),
    /// Like `FEntry`, run when the function returns.
    FExit(&'static str),
    Lsm(&'static str),
    /// A cgroup sock_addr program on [`NET_CGROUP`]; its ELF section names
    /// the hook (`cgroup/connect4`, ...).
    CgroupSockAddr,
    /// The `cgroup_skb/ingress` program on [`NET_CGROUP`].
    CgroupSkb,
}

/// One hook: its name (also its link's pin name), its program symbol, how
/// it attaches, and the program loaded instead under
/// `--test-reject-program <name>` (VM tests only), if it has one.
#[derive(Debug, Clone, Copy)]
struct Hook {
    name: &'static str,
    program: &'static str,
    attach: Attach,
    test_reject: Option<&'static str>,
}

impl Hook {
    fn program_for(&self, test_reject: Option<&str>) -> &'static str {
        match self.test_reject {
            Some(p) if test_reject == Some(self.name) => p,
            _ => self.program,
        }
    }
}

/// Attach order matters: the bprm rounds are recorded before the exec
/// program that consumes them runs, and inheritance (fork) is in place
/// before the exec program starts tagging, so a process tagged right after
/// the attach already passes its tags on.
const CORE: &[Hook] = &[
    Hook {
        name: "security_bprm_check",
        program: "trueroot_bprm",
        attach: Attach::FEntry("security_bprm_check"),
        test_reject: None,
    },
    Hook {
        name: "sched_process_fork",
        program: "trueroot_fork",
        attach: Attach::BtfTracePoint("sched_process_fork"),
        test_reject: None,
    },
    Hook {
        name: "sched_process_exit",
        program: "trueroot_exit",
        attach: Attach::BtfTracePoint("sched_process_exit"),
        test_reject: None,
    },
    Hook {
        name: "sched_process_exec",
        program: "trueroot_exec",
        attach: Attach::BtfTracePoint("sched_process_exec"),
        test_reject: Some("test_reject_exec"),
    },
];

const LSM: &[Hook] = &[Hook {
    name: "file_open",
    program: "trueroot_fopen",
    attach: Attach::Lsm("file_open"),
    test_reject: Some("test_verifier_reject"),
}];

/// An optional LSM group: LSM programs a workstream adds beside the core
/// `file_open` one. They attach at T2, after the `lsm` group. A program
/// here that fails to load or attach leaves the tier alone: its hook is
/// listed in `hooks_failed` (so coverage reads `degraded`) and the rest of
/// the group, and the other groups, still attach. Only the core `file_open`
/// program failing lowers the tier.
#[derive(Debug, Clone, Copy)]
struct OptionalLsm {
    /// The group's name, for the failure reason.
    name: &'static str,
    /// The [`btf::Need::Optional`] offset globals its programs read. If the
    /// kernel has none of one's alternates, no program of the group is
    /// loaded and every hook of it is listed as failed.
    requires: &'static [&'static str],
    hooks: &'static [Hook],
    /// `twins[i]` is the fentry twin of `hooks[i]`: the same walk on
    /// `security_<hook>`, which reports and never denies. It attaches
    /// wherever the LSM program is not attached ([`twins_of`]). Empty for a
    /// group without twins.
    twins: &'static [Hook],
    /// What `requires` is for the LSM programs, for the twins: a twin reads
    /// its own globals (the `security_<hook>` prototype, not the hook's).
    twin_requires: &'static [&'static str],
}

/// The twins to attach and the ones that cannot be ([`twins_of`]).
#[derive(Debug)]
struct Twins<'a> {
    attach: Vec<&'a Hook>,
    /// `(twin name, reason)` for each twin of a group that requires an
    /// unresolved global.
    skipped: Vec<(&'static str, String)>,
    /// Twins held back for the kernel's version ([`twins_for`]).
    withheld: Vec<&'static str>,
}

/// The fentry twins of `groups` that `tier` needs, given the hooks whose
/// LSM program attached: every twin at T1/T0 (no BPF-LSM program runs), the
/// twins of the hooks not in `attached` at T2, none at Tx. A twin reads the
/// globals in its group's `twin_requires`, so one of them in `unresolved`
/// skips the group's twins.
fn twins_of<'a>(
    groups: &'a [OptionalLsm],
    tier: Tier,
    attached: &[&str],
    unresolved: &[(&'static str, String)],
) -> Twins<'a> {
    let mut out = Twins {
        attach: Vec::new(),
        skipped: Vec::new(),
        withheld: Vec::new(),
    };
    if tier == Tier::Tx {
        return out;
    }
    for group in groups {
        if stands_in_for(group).is_some_and(|hook| attached.contains(&hook)) {
            continue;
        }
        let missing = unresolved
            .iter()
            .find(|(global, _)| group.twin_requires.contains(global));
        for (hook, twin) in group.hooks.iter().zip(group.twins) {
            if tier == Tier::T2 && attached.contains(&hook.name) {
                continue;
            }
            match missing {
                Some((_, why)) => out.skipped.push((
                    twin.name,
                    format!(
                        "kernel offset {why}; {} is not attached, so {} is not recorded",
                        twin.name, hook.name
                    ),
                )),
                None => out.attach.push(twin),
            }
        }
    }
    out
}

/// [`twins_of`] for [`OPTIONAL_LSM`].
fn twins_needed(
    tier: Tier,
    attached: &[&str],
    unresolved: &[(&'static str, String)],
) -> Twins<'static> {
    twins_of(OPTIONAL_LSM, tier, attached, unresolved)
}

/// [`twins_needed`] for the running daemon: without [`INHERIT_TWIN`] under
/// `--test-no-inherit-program`, and on a `kernel` it does not fit
/// ([`inherit_twin_fits`]), where it is named in `withheld` and is neither
/// attached nor failed ([`withheld_reasons`] says so).
fn twins_for(
    tier: Tier,
    attached: &[&str],
    unresolved: &[(&'static str, String)],
    kernel: (u32, u32, u32),
    t: &TestSwitches,
) -> Twins<'static> {
    let mut twins = twins_needed(tier, attached, unresolved);
    if t.no_inherit_program || !inherit_twin_fits(kernel) {
        let before = twins.attach.len();
        twins.attach.retain(|h| h.name != INHERIT_TWIN);
        if twins.attach.len() != before && !t.no_inherit_program {
            twins.withheld.push(INHERIT_TWIN);
        }
    }
    twins
}

/// One reason for each twin in `twins.withheld` on `kernel`: the start's
/// only record of it outside the log, since such a twin is in neither hook
/// list. As a reason it is in `status.json` `reasons` and in a coverage
/// event's `tier_reasons`. It does not degrade by itself: a host that needs
/// the twin is below T2, or at T2 with both LSM programs on `task_alloc` in
/// `hooks_failed`, and reads `degraded` for that.
fn withheld_reasons(twins: &Twins, kernel: (u32, u32, u32)) -> Vec<String> {
    twins
        .withheld
        .iter()
        .map(|twin| {
            format!(
                "{twin} is not attached (tier unchanged): trueroot attaches it from Linux \
                 6.4 only (this is {}.{}; an older kernel may free a failed fork's task \
                 storage only through the BPF LSM); only the fork program gives a new task \
                 its lineage",
                kernel.0, kernel.1
            )
        })
        .collect()
}

/// [`OPTIONAL_LSM`] for the running daemon: without the inherit-only group
/// under `--test-no-inherit-program`.
fn optional_groups(t: &TestSwitches) -> Vec<OptionalLsm> {
    OPTIONAL_LSM
        .iter()
        .filter(|g| !(t.no_inherit_program && g.name == INHERIT_GROUP))
        .copied()
        .collect()
}

/// The groups whose hook not every supported kernel has, with the hook that
/// kernels without it ask instead. A POSIX ACL has hooks of its own from 6.2
/// on, and in some older kernels by backport.
const NEWER_HOOKS: &[(&str, &str)] = &[
    ("inode_set_acl", "inode_setxattr"),
    ("inode_remove_acl", "inode_removexattr"),
];

/// The hook a policy class lists to cover `hook`: another one only for the
/// hooks a policy has no name for ([`NEWER_HOOKS`]).
pub fn policy_hook_of(hook: &str) -> &str {
    NEWER_HOOKS
        .iter()
        .find(|(newer, _)| *newer == hook)
        .map_or(hook, |(_, older)| older)
}

/// The groups of [`NEWER_HOOKS`] that a kernel whose BTF has the functions
/// `funcs` has neither the hook nor the twin's function of. Such a kernel
/// never asks the hook, so the group is left out, not failed. One with only
/// one of the two functions is not `absent`: something is then missing.
fn absent_groups<'a>(funcs: impl Iterator<Item = &'a str>) -> Vec<&'static OptionalLsm> {
    let mut absent: Vec<&OptionalLsm> = OPTIONAL_LSM
        .iter()
        .filter(|g| NEWER_HOOKS.iter().any(|(hook, _)| *hook == g.name))
        .collect();
    for func in funcs {
        let hook = func
            .strip_prefix("bpf_lsm_")
            .or_else(|| func.strip_prefix("security_"));
        absent.retain(|g| hook != Some(g.name));
    }
    absent
}

/// Whether `global` is read by a group of `absent` and by no other, so that
/// it being unresolved costs nothing.
fn needed_only_by(absent: &[&OptionalLsm], global: &str) -> bool {
    let reads = |g: &OptionalLsm| g.requires.contains(&global) || g.twin_requires.contains(&global);
    absent.iter().any(|g| reads(g))
        && !OPTIONAL_LSM
            .iter()
            .any(|g| reads(g) && !absent.iter().any(|a| a.name == g.name))
}

/// Takes the twins of `groups` out of `twins`.
fn leave_out(twins: &mut Twins, groups: &[&OptionalLsm]) {
    let theirs = |name: &str| {
        groups
            .iter()
            .any(|g| g.twins.iter().any(|twin| twin.name == name))
    };
    twins.attach.retain(|twin| !theirs(twin.name));
    twins.skipped.retain(|(name, _)| !theirs(name));
}

/// The switches of the hidden `--test-*` daemon flags (VM tests only). The
/// default is a normal start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestSwitches {
    /// A hook (one of [`TEST_REJECT_HOOKS`]) whose program is replaced by
    /// one the verifier always rejects.
    pub reject_program: Option<String>,
    /// The ring-buffer reader sleeps this long before it drains.
    pub pause_consumer_ms: u64,
    /// The pipeline's decoder sleeps this long before its first record.
    pub pause_decoder_ms: u64,
    /// The main loop stops for good this long after it began, and nothing
    /// else does; 0 is never.
    pub hang_main_loop_after_s: u64,
    /// Each program of the core and `lsm` groups is attached this much later,
    /// standing in for a host without free memory.
    pub slow_attach_ms: u64,
    /// Exec and exit records are dropped in the decoder, uncounted.
    pub blind_exec: bool,
    /// Allocate memory until the cgroup's OOM killer ends the daemon.
    pub alloc_balloon: bool,
    /// An optional global ([`btf::LSM_ARGS`] or a [`btf::Need::Optional`]
    /// offset) treated as if the kernel lacked it.
    pub unresolve_offset: Option<String>,
    /// The launch guard is told `page_offset_base` could not be read.
    pub withhold_page_offset: bool,
    /// The launch guard is given the address of `jiffies` for that of
    /// `page_offset_base`: readiness passes and every walk reads the wrong
    /// pages, so only the self-test can catch it.
    pub corrupt_page_offset: bool,
    /// Stands in for the boot id.
    pub boot_id: Option<String>,
    /// The kernel check says `affected`, whatever the kernel.
    pub affected_kernel: bool,
    /// `before` or `after`: a second program on `bprm_check_security`.
    pub extra_bprm: Option<String>,
    /// The detection thread sleeps this long per exec event (W6).
    pub sigma_delay_ms: u64,
    /// The scanner crashes its worker on a file that starts with the test
    /// crash marker (W2).
    pub av_crash_marker: bool,
    /// The hook-site integrity checks read the kernel's views under this
    /// directory instead of `/` (item 8 E).
    pub integrity_root: Option<PathBuf>,
    /// The fork program (`sched_process_fork`) is not attached, standing
    /// in for a kernel that skips every run of it: a child then gets its
    /// lineage from `task_alloc` or not at all.
    pub no_fork_program: bool,
    /// The exec program (`sched_process_exec`) is not attached, standing in
    /// for a kernel that skips every run of it.
    pub no_exec_program: bool,
    /// The inherit-only program and its twin ([`INHERIT_GROUP`]) are not
    /// attached, as before they existed.
    pub no_inherit_program: bool,
}

/// `--test-unresolve-offset`: marks `global` unresolved in whichever of
/// `offsets` and `args` has it, as if the kernel lacked it. An error for a
/// global that is not optional (or not known): withholding a core offset
/// would fail the load.
#[cfg(feature = "vm-tests")]
fn unresolve(
    global: &str,
    offsets: &mut btf::Offsets,
    args: &mut btf::LsmArgs,
) -> Result<(), LoadError> {
    let optional_offset = btf::OFFSETS
        .iter()
        .any(|(g, need, _)| *g == global && *need != btf::Need::Core);
    let (values, unresolved) = if optional_offset {
        (&mut offsets.values, &mut offsets.unresolved)
    } else {
        (&mut args.values, &mut args.unresolved)
    };
    let Some((name, value)) = values.iter_mut().find(|(g, _)| *g == global) else {
        return Err(LoadError::Config(format!(
            "--test-unresolve-offset {global}: not an optional offset or LSM argument global"
        )));
    };
    *value = btf::UNRESOLVED;
    if !unresolved.iter().any(|(g, _)| g == name) {
        unresolved.push((
            *name,
            format!("{name}: withheld by --test-unresolve-offset"),
        ));
    }
    Ok(())
}

/// One W1 inode hook as a group of its own, named by the hook: the LSM
/// program `$program` on `$hook` and its fentry twin `<$program>f` on
/// `security_<$hook>`. Under `--test-reject-program <$hook>` the LSM program
/// is replaced by `test_verifier_reject`.
macro_rules! inode_hook {
    ($hook:literal, $program:literal, $requires:expr, $twin_requires:expr) => {
        OptionalLsm {
            name: $hook,
            requires: $requires,
            hooks: &[Hook {
                name: $hook,
                program: $program,
                attach: Attach::Lsm($hook),
                test_reject: Some("test_verifier_reject"),
            }],
            twins: &[Hook {
                name: concat!("security_", $hook),
                program: concat!($program, "f"),
                attach: Attach::FEntry(concat!("security_", $hook)),
                test_reject: None,
            }],
            twin_requires: $twin_requires,
        }
    };
}

/// A hook (or twin) with one program per position of its dentry argument:
/// the hook's own `program` reads it at position 0 and `at_1` at position
/// 1, after the leading idmap or user-namespace parameter some kernels
/// have. `dentry` and `ret` name [`btf::LSM_ARGS`] rows; `ret` is
/// `(row, the parameter count with the dentry at 0)` for an LSM program,
/// which reads the earlier verdict after the hook's own arguments. `attr`
/// names the row of a parameter the programs read right after the dentry
/// (`inode_setattr`'s `struct iattr *`, W3), which must be there.
#[derive(Debug, Clone, Copy)]
struct ArgVariant {
    hook: &'static str,
    dentry: &'static str,
    ret: Option<(&'static str, u64)>,
    attr: Option<&'static str>,
    at_1: &'static str,
}

macro_rules! arg_variants {
    ($hook:literal, $program:literal, $arg:literal, ret $ret:literal) => {
        arg_variants!(@ $hook, $program, $arg, $ret, None, None)
    };
    ($hook:literal, $program:literal, $arg:literal, ret $ret:literal, attr) => {
        arg_variants!(
            @ $hook, $program, $arg, $ret,
            Some(concat!("ARG_", $arg, "_ATTR")),
            Some(concat!("ARG_SEC_", $arg, "_ATTR"))
        )
    };
    (@ $hook:literal, $program:literal, $arg:literal, $ret:literal, $attr:expr, $sec_attr:expr) => {
        [
            ArgVariant {
                hook: $hook,
                dentry: concat!("ARG_", $arg, "_DENTRY"),
                ret: Some((concat!("ARG_", $arg, "_RET"), $ret)),
                attr: $attr,
                at_1: concat!($program, "1"),
            },
            ArgVariant {
                hook: concat!("security_", $hook),
                dentry: concat!("ARG_SEC_", $arg, "_DENTRY"),
                ret: None,
                attr: $sec_attr,
                at_1: concat!($program, "1f"),
            },
        ]
    };
}

const ARG_VARIANTS: &[[ArgVariant; 2]] = &[
    arg_variants!("inode_setattr", "trueroot_isat", "INODE_SETATTR", ret 2, attr),
    arg_variants!("inode_setxattr", "trueroot_isxa", "INODE_SETXATTR", ret 5),
    arg_variants!("inode_removexattr", "trueroot_irxa", "INODE_REMOVEXATTR", ret 2),
];

/// The program to load for `hook`: its `--test-reject-program` stand-in,
/// else the [`ArgVariant`] that reads the argument positions in `args` (the
/// values of [`btf::LsmArgs`]), else its own. An error when no variant
/// reads those positions; the hook is then not attached.
fn program_of(
    hook: &Hook,
    test_reject: Option<&str>,
    args: &[(&'static str, u64)],
) -> Result<&'static str, LoadError> {
    let program = hook.program_for(test_reject);
    let variant = ARG_VARIANTS.iter().flatten().find(|v| v.hook == hook.name);
    let Some(v) = variant.filter(|_| program == hook.program) else {
        return Ok(program);
    };
    let value = |name: &str| args.iter().find(|(g, _)| *g == name).map(|(_, v)| *v);
    let dentry = value(v.dentry);
    let chosen = match dentry {
        Some(0) => Some(hook.program),
        Some(1) => Some(v.at_1),
        _ => None,
    };
    let ret_fits = match (v.ret, dentry) {
        (Some((name, at_0)), Some(d)) => value(name) == at_0.checked_add(d),
        _ => true,
    };
    let attr_fits = match (v.attr, dentry) {
        (Some(name), Some(d)) => value(name) == d.checked_add(1),
        _ => true,
    };
    match chosen {
        Some(p) if ret_fits && attr_fits => Ok(p),
        _ => Err(LoadError::Config(format!(
            "no {} program reads this kernel's arguments ({}: {dentry:?}{}{})",
            hook.name,
            v.dentry,
            v.ret
                .map(|(name, _)| format!(", {name}: {:?}", value(name)))
                .unwrap_or_default(),
            v.attr
                .map(|name| format!(", {name}: {:?}", value(name)))
                .unwrap_or_default()
        ))),
    }
}

/// The W1 file hooks beside `file_open` (`trueroot-ebpf/src/hooks.rs`), one
/// group each, so one hook failing costs only that hook.
/// A self-protection group: one LSM hook, no twin. The hook's name is
/// the kernel hook's unless given apart (`name => hook`), for a kernel hook
/// another group already pins a link under.
macro_rules! selfprot {
    ($group:literal, $hook:literal, $program:literal, $requires:expr) => {
        selfprot!($group, $hook => $hook, $program, $requires)
    };
    ($group:literal, $name:literal => $hook:literal, $program:literal, $requires:expr) => {
        OptionalLsm {
            name: $group,
            requires: $requires,
            hooks: &[Hook {
                name: $name,
                program: $program,
                attach: Attach::Lsm($hook),
                test_reject: None,
            }],
            twins: &[],
            twin_requires: &[],
        }
    };
}

const OPTIONAL_LSM: &[OptionalLsm] = &[
    inode_hook!("inode_create", "trueroot_icre", &[], &[]),
    inode_hook!("inode_mknod", "trueroot_imkn", &[], &[]),
    inode_hook!("inode_mkdir", "trueroot_imkd", &[], &[]),
    inode_hook!("inode_symlink", "trueroot_isym", &[], &[]),
    inode_hook!("inode_unlink", "trueroot_iunl", &[], &[]),
    inode_hook!("inode_rmdir", "trueroot_irmd", &[], &[]),
    inode_hook!("inode_link", "trueroot_ilnk", &[], &[]),
    inode_hook!("inode_rename", "trueroot_iren", &[], &[]),
    inode_hook!(
        "inode_setattr",
        "trueroot_isat",
        &[
            "ARG_INODE_SETATTR_DENTRY",
            "ARG_INODE_SETATTR_RET",
            "ARG_INODE_SETATTR_ATTR",
            "OFF_IATTR_VALID",
            "OFF_IATTR_MODE",
            "OFF_IATTR_UID",
            "OFF_IATTR_GID",
        ],
        &[
            "ARG_SEC_INODE_SETATTR_DENTRY",
            "ARG_SEC_INODE_SETATTR_ATTR",
            "OFF_IATTR_VALID",
            "OFF_IATTR_MODE",
            "OFF_IATTR_UID",
            "OFF_IATTR_GID",
        ]
    ),
    inode_hook!(
        "inode_setxattr",
        "trueroot_isxa",
        &["ARG_INODE_SETXATTR_DENTRY", "ARG_INODE_SETXATTR_RET"],
        &["ARG_SEC_INODE_SETXATTR_DENTRY"]
    ),
    inode_hook!(
        "inode_removexattr",
        "trueroot_irxa",
        &["ARG_INODE_REMOVEXATTR_DENTRY", "ARG_INODE_REMOVEXATTR_RET"],
        &["ARG_SEC_INODE_REMOVEXATTR_DENTRY"]
    ),
    // Not on every supported kernel ([`NEWER_HOOKS`]).
    inode_hook!(
        "inode_set_acl",
        "trueroot_isac",
        &["ARG_INODE_SET_ACL_DENTRY", "ARG_INODE_SET_ACL_RET"],
        &["ARG_SEC_INODE_SET_ACL_DENTRY"]
    ),
    inode_hook!(
        "inode_remove_acl",
        "trueroot_irac",
        &["ARG_INODE_REMOVE_ACL_DENTRY", "ARG_INODE_REMOVE_ACL_RET"],
        &["ARG_SEC_INODE_REMOVE_ACL_DENTRY"]
    ),
    // W1 Task 9: the launch guard. No fentry twin: the exec-time fallback
    // (Task 10) is the audit path where this does not attach.
    OptionalLsm {
        name: "guard",
        requires: &["OFF_BPRM_MM", "OFF_BPRM_P", "OFF_MM_PGD"],
        hooks: &[Hook {
            name: "bprm_check_security",
            program: "trueroot_guard",
            attach: Attach::Lsm("bprm_check_security"),
            test_reject: Some("test_verifier_reject"),
        }],
        twins: &[],
        twin_requires: &[],
    },
    // W1 Task 11: self-protection, one group per hook so one failure costs
    // one hook. No twins: below T2 these hooks report nothing.
    selfprot!("selfprot.task_kill", "task_kill", "trueroot_kill", &[]),
    selfprot!(
        "selfprot.ptrace_access_check",
        "ptrace_access_check",
        "trueroot_ptrac",
        &[]
    ),
    selfprot!("selfprot.bpf", "bpf", "trueroot_bpf", &[]),
    selfprot!(
        "selfprot.bpf_map",
        "bpf_map",
        "trueroot_bpfm",
        &["OFF_BPF_MAP_ID"]
    ),
    selfprot!(
        "selfprot.bpf_prog",
        "bpf_prog",
        "trueroot_bpfp",
        &["OFF_BPF_PROG_AUX", "OFF_BPF_PROG_AUX_ID"]
    ),
    selfprot!(
        "selfprot.kernel_read_file",
        "kernel_read_file",
        "trueroot_krf",
        &[]
    ),
    selfprot!(
        "selfprot.kernel_load_data",
        "kernel_load_data",
        "trueroot_kld",
        &[]
    ),
    // Item 5: the bpffs holding the pins cannot be unmounted, moved or
    // mounted over, and the daemon's /proc files cannot be read through
    // the 6.15+ `mm_access()` CAP_PERFMON path or opened for writing.
    selfprot!(
        "selfprot.sb_umount",
        "sb_umount",
        "trueroot_spum",
        &["OFF_VFSMOUNT_SB"]
    ),
    selfprot!("selfprot.move_mount", "move_mount", "trueroot_spmv", &[]),
    selfprot!("selfprot.sb_mount", "sb_mount", "trueroot_spmnt", &[]),
    selfprot!(
        "selfprot.proc_file_open",
        "proc_file_open" => "file_open",
        "trueroot_spfo",
        &[
            "OFF_SB_MAGIC",
            "OFF_PROC_INODE_PID",
            "OFF_PROC_INODE_VFS",
            "OFF_PID_TASKS",
            "OFF_TASK_PID_LINKS",
        ]
    ),
    selfprot!(
        "selfprot.kernel_module_request",
        "kernel_module_request",
        "trueroot_kmr",
        &[]
    ),
    selfprot!(
        "selfprot.file_send_sigiotask",
        "file_send_sigiotask",
        "trueroot_sigio",
        &[]
    ),
    selfprot!(
        "selfprot.task_setrlimit",
        "task_setrlimit",
        "trueroot_rlim",
        &[]
    ),
    // The control files of the daemon's cgroup, and the tracepoint that
    // follows the daemon when it is moved to another.
    OptionalLsm {
        name: "selfprot.cgroup",
        requires: &["OFF_SB_MAGIC", "OFF_KN_ID"],
        hooks: &[
            Hook {
                name: "cgroup_file_open",
                program: "trueroot_spcg",
                attach: Attach::Lsm("file_open"),
                test_reject: None,
            },
            Hook {
                name: "cgroup_attach_task",
                program: "trueroot_spcm",
                attach: Attach::BtfTracePoint("cgroup_attach_task"),
                test_reject: None,
            },
        ],
        twins: &[],
        twin_requires: &[],
    },
    // W2: the antivirus check of an executable file mapping. No twin: an
    // fentry cannot refuse a mapping, and the scanner reports the file.
    // Requires the cookie's offsets and the prototype the program reads.
    OptionalLsm {
        name: "av",
        requires: &[
            "OFF_INODE_CTIME_SEC",
            "OFF_INODE_CTIME_NSEC",
            "OFF_INODE_SIZE",
            "ARG_MMAP_FILE_PROT",
            "ARG_MMAP_FILE_RET",
        ],
        hooks: &[Hook {
            name: "av_mmap_file",
            program: "trueroot_avmmap",
            attach: Attach::Lsm("mmap_file"),
            test_reject: None,
        }],
        twins: &[],
        twin_requires: &[],
    },
    // Issue #86: the policy walk on the program an exec round runs (the
    // `exec_target` hook bit), with a twin like a W1 file hook. Named by
    // the hook bit: the guard already pins `bprm_check_security` and the
    // core group `security_bprm_check`.
    OptionalLsm {
        name: "exec_target",
        requires: &[],
        hooks: &[Hook {
            name: "exec_target",
            program: "trueroot_xtgt",
            attach: Attach::Lsm("bprm_check_security"),
            test_reject: None,
        }],
        twins: &[Hook {
            name: "security_exec_target",
            program: "trueroot_xtgtf",
            attach: Attach::FEntry("security_bprm_check"),
            test_reject: None,
        }],
        twin_requires: &[],
    },
    // The mark that voids an opener exception (`foreign.rs`). With a twin:
    // exceptions are honoured at every tier.
    OptionalLsm {
        name: "foreign_code",
        requires: &[
            "OFF_INODE_UID",
            "OFF_INODE_MODE",
            "OFF_SB_MAGIC",
            "OFF_SB_USER_NS",
            "OFF_USER_NS_LEVEL",
            "ARG_MMAP_FILE_PROT",
            "ARG_MMAP_FILE_FLAGS",
            "ARG_MMAP_FILE_RET",
        ],
        hooks: &[Hook {
            name: "mmap_file",
            program: "trueroot_fcode",
            attach: Attach::Lsm("mmap_file"),
            test_reject: None,
        }],
        twins: &[Hook {
            name: "security_mmap_file",
            program: "trueroot_fcodef",
            attach: Attach::FEntry("security_mmap_file"),
            test_reject: None,
        }],
        twin_requires: &[
            "OFF_INODE_UID",
            "OFF_INODE_MODE",
            "OFF_SB_MAGIC",
            "OFF_SB_USER_NS",
            "OFF_USER_NS_LEVEL",
            "ARG_SEC_MMAP_FILE_PROT",
            "ARG_SEC_MMAP_FILE_FLAGS",
        ],
    },
    // W5 Task 10: the fork deny for a session that is being killed or
    // frozen. No twin: nothing of it runs below T2, where kill-lineage is
    // stop-the-world. It reads no hook argument and no optional offset.
    OptionalLsm {
        name: "resp.task_alloc",
        requires: &[],
        hooks: &[Hook {
            name: RESP_TASK_ALLOC,
            program: "trueroot_rfork",
            attach: Attach::Lsm("task_alloc"),
            test_reject: Some("test_verifier_reject"),
        }],
        twins: &[],
        twin_requires: &[],
    },
    // Lineage for a new task at `task_alloc`, where the fork deny above,
    // which writes it too, is not attached ([`stands_in_for`]): as an LSM
    // program at T2, else as the fentry twin ([`inherit_twin_fits`]). It
    // reads no hook argument beyond the two every kernel has.
    OptionalLsm {
        name: INHERIT_GROUP,
        requires: &[],
        hooks: &[Hook {
            name: INHERIT_TASK_ALLOC,
            program: "trueroot_ifork",
            attach: Attach::Lsm("task_alloc"),
            test_reject: Some("test_verifier_reject"),
        }],
        twins: &[Hook {
            name: INHERIT_TWIN,
            program: "trueroot_iforkf",
            attach: Attach::FEntry("security_task_alloc"),
            test_reject: Some("test_reject_fentry"),
        }],
        twin_requires: &[],
    },
    // The tags of an exec that the kernel skips both recording programs for.
    // No twin: an fentry program can be skipped just the same. Last, so on
    // an upgrade the programs that know of it are attached before it.
    OptionalLsm {
        name: EXEC_TAGS_GROUP,
        requires: &["OFF_BPRM_P", "OFF_TASK_SELF_EXEC_ID"],
        hooks: &[Hook {
            name: EXEC_TAGS_HOOK,
            program: "trueroot_xcred",
            attach: Attach::Lsm("bprm_committed_creds"),
            test_reject: Some("test_verifier_reject"),
        }],
        twins: &[],
        twin_requires: &[],
    },
];

/// The optional LSM groups `cfg` attaches: those of [`optional_groups`],
/// and the `av` group only while the antivirus is enabled (W2 O-4). Off,
/// no mapping pays for its program and its hook is not a failed hook; an
/// entry an earlier run left in the pinned `AV_DENY` is then read by
/// nothing.
fn optional_lsm_for(cfg: &Config, t: &TestSwitches) -> Vec<OptionalLsm> {
    let mut groups = optional_groups(t);
    groups.retain(|g| g.name != "av" || cfg.av_enabled);
    groups
}

/// The group whose program marks foreign code, which [`attach_core`] attaches.
fn marks_group() -> &'static OptionalLsm {
    let group = OPTIONAL_LSM.iter().find(|g| g.name == "foreign_code");
    group.expect("OPTIONAL_LSM has the group")
}

/// Every hook of every table, attached on this host or not.
fn all_hooks() -> impl Iterator<Item = &'static Hook> {
    let optional = OPTIONAL_LSM
        .iter()
        .flat_map(|g| g.hooks.iter().chain(g.twins));
    [CORE, LSM, AUDIT, NET, FIM, CLOSE_OBSERVERS]
        .into_iter()
        .flatten()
        .chain(optional)
}

/// The kernel functions that carry a BPF trampoline while the hooks
/// `attached` (by hook name) are attached, each once, in `attached` order:
/// `bpf_lsm_<hook>` for an LSM program and the function itself for an
/// fentry. The kernel lists them in tracefs `enabled_functions` (item 8
/// E). A tracepoint or cgroup program has no such site.
pub fn trampoline_sites(attached: &[String]) -> Vec<String> {
    let mut sites = Vec::new();
    for name in attached {
        let site = match all_hooks().find(|h| h.name == name).map(|h| h.attach) {
            Some(Attach::Lsm(hook)) => format!("bpf_lsm_{hook}"),
            Some(Attach::FEntry(func)) => func.to_string(),
            _ => continue,
        };
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    sites
}

/// Every kernel function that a hook of this build puts a BPF trampoline on,
/// on some kernel or at some tier, each once. For the VM tests, which hold
/// these functions between two daemons (`hold.rs` of `trueroot-vmtest`).
pub fn every_trampoline_site() -> Vec<String> {
    let mut sites: Vec<String> = XOK_FUNCS.map(str::to_owned).into();
    for hook in all_hooks() {
        let site = match hook.attach {
            Attach::Lsm(hook) => format!("bpf_lsm_{hook}"),
            Attach::FEntry(func) | Attach::FExit(func) => func.to_owned(),
            Attach::BtfTracePoint(_) | Attach::CgroupSockAddr | Attach::CgroupSkb => continue,
        };
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    sites
}

/// The kernel hooks of the self-protection groups (W1 Task 11), in
/// [`trueroot_common::self_hook::NAMES`] order.
pub const SELFPROT_HOOKS: &[&str] = &trueroot_common::self_hook::NAMES;

/// Logs, at INFO, the kernel's prototype of every function an optional
/// hook or twin attaches to, as `prototype <function>(<name>: <struct>,
/// ...)`: the argument positions the programs read can then be checked
/// against the running kernel from the daemon's log.
fn log_prototypes(btf: &btf::RawBtf) {
    for group in OPTIONAL_LSM {
        for hook in group.hooks.iter().chain(group.twins) {
            let func = match hook.attach {
                Attach::Lsm(name) => format!("bpf_lsm_{name}"),
                Attach::FEntry(name) | Attach::FExit(name) | Attach::BtfTracePoint(name) => {
                    name.to_string()
                }
                // A cgroup program has no kernel function; none is optional.
                Attach::CgroupSockAddr | Attach::CgroupSkb => continue,
            };
            match btf.func_proto(&func) {
                Ok(proto) => {
                    let params: Vec<String> = proto
                        .params
                        .iter()
                        .map(|(name, strukt)| match strukt {
                            Some(s) => format!("{name}: {s}"),
                            None => name.clone(),
                        })
                        .collect();
                    log::info!("prototype {func}({})", params.join(", "));
                }
                Err(e) => log::info!("prototype {func}: {e}"),
            }
        }
    }
}

/// What came of the LSM groups. `L` is the link type (a unit in tests).
#[derive(Debug)]
struct LsmOutcome<L> {
    /// The probed tier, or T1 when it was T2 and the core `file_open`
    /// program failed.
    tier: Tier,
    reasons: Vec<String>,
    attached: Vec<(&'static str, L)>,
    failed: Vec<String>,
    /// `(hook, reason)` for each of `failed`: the line of `reasons` that is
    /// about it.
    hook_reasons: Vec<(String, String)>,
}

impl<L> LsmOutcome<L> {
    fn new(tier: Tier) -> Self {
        Self {
            tier,
            reasons: Vec::new(),
            attached: Vec::new(),
            failed: Vec::new(),
            hook_reasons: Vec::new(),
        }
    }

    fn fail(&mut self, hook: &str, reason: String) {
        self.reasons.push(reason.clone());
        self.failed.push(hook.to_string());
        self.hook_reasons.push((hook.to_string(), reason));
    }
}

/// At T2, attaches the `lsm` group, then each of `optional`, through
/// `attach`; below T2 it attaches nothing.
///
/// The core `file_open` program failing lowers the tier to T1; the optional
/// groups are then skipped (they are BPF-LSM programs too, and T1 means
/// running without them). Whenever groups are skipped for being below T2,
/// one reason says so; their hooks are not listed as failed. A program in an optional group failing costs only
/// that hook. A group that requires an offset in `unresolved` (the
/// `(global, why)` of [`btf::Offsets::unresolved`]) is not attached at all.
fn attach_lsm<L>(
    tier: Tier,
    optional: &[OptionalLsm],
    unresolved: &[(&'static str, String)],
    mut attach: impl FnMut(&Hook) -> Result<L, LoadError>,
) -> LsmOutcome<L> {
    let mut out = LsmOutcome::new(tier);
    if tier == Tier::T2 {
        for hook in LSM {
            match attach(hook) {
                Ok(link) => out.attached.push((hook.name, link)),
                Err(e) => {
                    out.tier = Tier::T1;
                    out.fail(hook.name, format!("{e}; running as T1 (no enforcement)"));
                }
            }
        }
    }
    if out.tier != Tier::T2 {
        if !optional.is_empty() {
            let groups: Vec<&str> = optional.iter().map(|g| g.name).collect();
            out.reasons.push(format!(
                "optional LSM groups not attempted ({}): they need T2",
                groups.join(", ")
            ));
        }
        return out;
    }
    for group in optional {
        let done = stands_in_for(group);
        if done.is_some_and(|hook| out.attached.iter().any(|(name, _)| *name == hook)) {
            continue;
        }
        let without =
            works_with(group).filter(|hook| out.attached.iter().all(|(name, _)| name != hook));
        if let Some(other) = without {
            for hook in group.hooks {
                let reason = format!(
                    "{other} is not attached; optional {} hook {} is not attached without it \
                     (tier unchanged)",
                    group.name, hook.name
                );
                out.fail(hook.name, reason);
            }
            continue;
        }
        attach_group(&mut out, group, unresolved, &mut attach);
    }
    out
}

/// Attaches the LSM programs of one optional group through `attach`, as
/// [`attach_lsm`] says.
fn attach_group<L>(
    out: &mut LsmOutcome<L>,
    group: &OptionalLsm,
    unresolved: &[(&'static str, String)],
    attach: &mut impl FnMut(&Hook) -> Result<L, LoadError>,
) {
    let missing = unresolved
        .iter()
        .find(|(global, _)| group.requires.contains(global));
    for hook in group.hooks {
        let done = match missing {
            Some((_, why)) => Err(format!("kernel offset {why}")),
            None => attach(hook).map_err(|e| e.to_string()),
        };
        match done {
            Ok(link) => out.attached.push((hook.name, link)),
            Err(why) => out.fail(
                hook.name,
                format!(
                    "{why}; optional {} hook {} is not attached (tier unchanged)",
                    group.name, hook.name
                ),
            ),
        }
    }
}

/// Attaches the program that marks foreign code, then the core group without
/// the hooks in `skip`, each with the program `program_of` names for it.
///
/// The core programs, and seeding right after them, give a process its lineage
/// and the row that vouches for its exceptions. The groups of [`attach_lsm`]
/// come seconds later, and a library mapped until then would go unmarked. So
/// `marks` ([`marks_group`]) is ahead of both: its LSM program at T2, and its
/// twin where that is not attached. For a process without lineage it does
/// nothing. It stays if `file_open` fails later and the tier becomes T1.
///
/// The maps are guarded by id before anything is attached, and each link and
/// its program as soon as it is attached. The programs of the later groups get
/// their rows in [`write_self_ids`]: before that the map has no room for them.
///
/// A core program that fails is the error. One of `marks` costs its hook, as in
/// every optional group.
fn attach_core<K: Kernel>(
    kernel: &mut K,
    pins: &PinLayout,
    tier: Tier,
    marks: &OptionalLsm,
    unresolved: &[(&'static str, String)],
    skip: &[&str],
    program_of: impl Fn(&Hook) -> Result<&'static str, LoadError>,
) -> Result<LsmOutcome<K::Link>, LoadError> {
    kernel.guard_maps(pins);
    let mut out = LsmOutcome::new(tier);
    let mut attach = |hook: &Hook| {
        let program = program_of(hook)?;
        let link = attach_guarded(kernel, hook, program)?;
        let id = kernel.program_id(program);
        kernel.guard_now(self_kind::PROG, format!("program {program}"), id);
        Ok(link)
    };
    if tier == Tier::T2 {
        attach_group(&mut out, marks, unresolved, &mut attach);
    }
    let attached: Vec<&str> = out.attached.iter().map(|(name, _)| *name).collect();
    let twins = twins_of(std::slice::from_ref(marks), tier, &attached, unresolved);
    let unmarked = "code loaded from files that not only root can write is not noticed, so \
                    except_openers go by the executable only";
    for hook in twins.attach {
        match attach(hook) {
            Ok(link) => out.attached.push((hook.name, link)),
            Err(e) => out.fail(
                hook.name,
                format!("{e}; {} is not attached: {unmarked}", hook.name),
            ),
        }
    }
    for (name, why) in twins.skipped {
        out.fail(name, format!("{why}: {unmarked}"));
    }
    for hook in CORE.iter().filter(|h| !skip.contains(&h.name)) {
        out.attached.push((hook.name, attach(hook)?));
    }
    Ok(out)
}

/// The `audit` group: the policy walk on `fentry/security_file_open`,
/// attached when the `lsm` group is not (T1/T0, or T2 whose LSM attach
/// failed). It reports matches and never denies.
const AUDIT: &[Hook] = &[Hook {
    name: "security_file_open",
    program: "trueroot_fopenf",
    attach: Attach::FEntry("security_file_open"),
    test_reject: None,
}];

/// Whether the `audit` group attaches at `tier` (the effective tier after
/// the `lsm` group's attach).
fn audit_needed(tier: Tier) -> bool {
    matches!(tier, Tier::T1 | Tier::T0)
}

/// The cgroup the `net` group attaches to: the cgroup2 root, so every
/// process on the host is covered.
pub const NET_CGROUP: &str = "/sys/fs/cgroup";

/// The `net` group (W4): connect and unconnected-send attribution and DNS
/// learning, on [`NET_CGROUP`]. Optional at every tier: each program is
/// loaded and attached on its own, and one that fails is listed in
/// `hooks_failed` and costs nothing else ([`attach_net`]). They attach with
/// a BPF link, which the kernel always treats as multi-attach, so they sit
/// beside whatever systemd or another agent has there.
const NET: &[Hook] = &[
    Hook {
        name: "cgroup_connect4",
        program: "trueroot_conn4",
        attach: Attach::CgroupSockAddr,
        test_reject: Some("test_reject_conn"),
    },
    Hook {
        name: "cgroup_connect6",
        program: "trueroot_conn6",
        attach: Attach::CgroupSockAddr,
        test_reject: None,
    },
    Hook {
        name: "cgroup_sendmsg4",
        program: "trueroot_send4",
        attach: Attach::CgroupSockAddr,
        test_reject: None,
    },
    Hook {
        name: "cgroup_sendmsg6",
        program: "trueroot_send6",
        attach: Attach::CgroupSockAddr,
        test_reject: None,
    },
    Hook {
        name: "cgroup_skb_ingress",
        program: "trueroot_dnsin",
        attach: Attach::CgroupSkb,
        test_reject: Some("test_reject_skb"),
    },
];

/// What came of the `net` group. `L` is the link type (a unit in tests).
/// There is no tier here: nothing the group does can change it.
#[derive(Debug)]
struct NetOutcome<L> {
    reasons: Vec<String>,
    attached: Vec<(&'static str, L)>,
    failed: Vec<String>,
}

/// Attaches each [`NET`] hook through `attach(hook, program)`, where
/// `program` is the hook's own or, for the hook `test_reject` names, its
/// always-rejected stand-in. A failure costs only that hook.
fn attach_net<L>(
    test_reject: Option<&str>,
    mut attach: impl FnMut(&Hook, &'static str) -> Result<L, LoadError>,
) -> NetOutcome<L> {
    let mut out = NetOutcome {
        reasons: Vec::new(),
        attached: Vec::new(),
        failed: Vec::new(),
    };
    for hook in NET {
        match attach(hook, hook.program_for(test_reject)) {
            Ok(link) => out.attached.push((hook.name, link)),
            Err(e) => {
                out.reasons.push(format!(
                    "{e}; net hook {} is not attached (tier unchanged)",
                    hook.name
                ));
                out.failed.push(hook.name.to_string());
            }
        }
    }
    out
}

/// The `fim` group (W3): the mount observers. fentry programs, attached at
/// every tier that has fentry (T2, T1, T0); one that fails is listed in
/// `hooks_failed` and changes nothing else ([`attach_fim`]).
const FIM: &[Hook] = &[
    Hook {
        name: "security_sb_mount",
        program: "trueroot_sbmnt",
        attach: Attach::FEntry("security_sb_mount"),
        test_reject: None,
    },
    Hook {
        name: "security_move_mount",
        program: "trueroot_mvmnt",
        attach: Attach::FEntry("security_move_mount"),
        test_reject: None,
    },
];

/// The `fim` group's close observer: the first of these that attaches
/// (owner's decision, W3 Task 14). `security_file_release` is only on
/// newer kernels (fedora 7.2, nixos 6.18 in the Task 7 probe);
/// `security_file_free` and `__fput` are on every leg.
const CLOSE_OBSERVERS: &[Hook] = &[
    Hook {
        name: "security_file_release",
        program: "trueroot_frel",
        attach: Attach::FEntry("security_file_release"),
        test_reject: Some("test_reject_fentry"),
    },
    Hook {
        name: "security_file_free",
        program: "trueroot_ffree",
        attach: Attach::FEntry("security_file_free"),
        test_reject: Some("test_reject_fentry"),
    },
    Hook {
        name: "__fput",
        program: "trueroot_fput",
        attach: Attach::FEntry("__fput"),
        test_reject: Some("test_reject_fentry"),
    },
];

/// `--test-reject-program close_observer`: every [`CLOSE_OBSERVERS`]
/// candidate is replaced by `test_reject_fentry`, so none attaches.
pub const CLOSE_OBSERVER_REJECT: &str = "close_observer";

/// What came of the `fim` group. `L` is the link type (a unit in tests).
#[derive(Debug)]
struct FimOutcome<L> {
    reasons: Vec<String>,
    attached: Vec<(&'static str, L)>,
    failed: Vec<String>,
    hook_reasons: Vec<(String, String)>,
    /// The close observer candidate that attached.
    close_observer: Option<&'static str>,
}

/// Attaches the [`FIM`] hooks, then the first [`CLOSE_OBSERVERS`]
/// candidate that loads, through `attach(hook, program)`; nothing at Tx.
/// A failed mount observer is listed in `failed`. A candidate that fails
/// before one attaches is only logged (most kernels lack the first); when
/// none attaches, each is listed with its reason.
fn attach_fim<L>(
    tier: Tier,
    test_reject: Option<&str>,
    mut attach: impl FnMut(&Hook, &'static str) -> Result<L, LoadError>,
) -> FimOutcome<L> {
    let mut out = FimOutcome {
        reasons: Vec::new(),
        attached: Vec::new(),
        failed: Vec::new(),
        hook_reasons: Vec::new(),
        close_observer: None,
    };
    if tier == Tier::Tx {
        return out;
    }
    let fail = |out: &mut FimOutcome<L>, hook: &Hook, reason: String| {
        out.reasons.push(reason.clone());
        out.failed.push(hook.name.to_string());
        out.hook_reasons.push((hook.name.to_string(), reason));
    };
    for hook in FIM {
        match attach(hook, hook.program_for(test_reject)) {
            Ok(link) => out.attached.push((hook.name, link)),
            Err(e) => fail(
                &mut out,
                hook,
                format!(
                    "{e}; fim hook {} is not attached (tier unchanged)",
                    hook.name
                ),
            ),
        }
    }
    let mut misses = Vec::new();
    for hook in CLOSE_OBSERVERS {
        let program = match test_reject {
            Some(CLOSE_OBSERVER_REJECT) => hook.test_reject.unwrap_or(hook.program),
            _ => hook.program_for(test_reject),
        };
        match attach(hook, program) {
            Ok(link) => {
                out.attached.push((hook.name, link));
                out.close_observer = Some(hook.name);
                break;
            }
            Err(e) => {
                log::info!("close observer candidate {} not attached: {e}", hook.name);
                misses.push((hook, e));
            }
        }
    }
    if out.close_observer.is_none() {
        for (hook, e) in misses {
            fail(
                &mut out,
                hook,
                format!(
                    "{e}; no close observer: file changes are found by the rescan (tier unchanged)"
                ),
            );
        }
    }
    out
}

/// The trampoline side of the cross-hook exec count (item 8 C,
/// [`crate::xcheck`]): an fexit program that counts each exec that
/// succeeded, on the first of these functions it can attach to. Each
/// program reads the function's return value at a fixed context slot
/// (`bpf_get_func_ret` needs 5.17), so it fits only a prototype with that
/// many parameters: `bprm_execve` has four on older kernels and one on
/// newer ones, and the kernel's BTF says which. `begin_new_exec` is the
/// fallback; it also counts the rare exec whose binary loader fails after
/// it.
const XOK: &[(Hook, usize)] = &[
    (
        Hook {
            name: "bprm_execve",
            program: "trueroot_xok",
            attach: Attach::FExit("bprm_execve"),
            test_reject: Some("test_reject_fexit"),
        },
        1,
    ),
    (
        Hook {
            name: "bprm_execve",
            program: "trueroot_xok4",
            attach: Attach::FExit("bprm_execve"),
            test_reject: Some("test_reject_fexit"),
        },
        4,
    ),
    (
        Hook {
            name: "begin_new_exec",
            program: "trueroot_xbne",
            attach: Attach::FExit("begin_new_exec"),
            test_reject: None,
        },
        1,
    ),
];

/// The functions of [`XOK`], in the order they are tried.
const XOK_FUNCS: [&str; 2] = ["bprm_execve", "begin_new_exec"];

/// What came of [`XOK`]. `L` is the link type (a unit in tests).
#[derive(Debug)]
struct XokOutcome<L> {
    /// The function the count is attached to, and its link.
    attached: Option<(&'static str, L)>,
    /// Why the check is off, when no candidate attached.
    off: Option<String>,
}

/// Attaches the first [`XOK`] candidate that fits, through
/// `attach(hook, program)`; `program` is the hook's own or, for the
/// function `test_reject` names, the one the verifier rejects.
/// `params(function)` is how many parameters the kernel's BTF gives the
/// function. A function that is passed over before one attaches is only
/// logged. When none attaches the check is off, for one reason that names
/// each: the candidates are alternatives for one check and no event class
/// listens on them, so they are not failed hooks and the tier is
/// unchanged; coverage reads `degraded` by that reason
/// ([`crate::xcheck::OFF_REASON`]).
fn attach_xok<L>(
    test_reject: Option<&str>,
    params: impl Fn(&str) -> Result<usize, String>,
    mut attach: impl FnMut(&Hook, &'static str) -> Result<L, LoadError>,
) -> XokOutcome<L> {
    let mut misses = Vec::new();
    for func in XOK_FUNCS {
        let fits = params(func).and_then(|n| {
            XOK.iter()
                .find(|(h, want)| h.name == func && *want == n)
                .map(|(h, _)| h)
                .ok_or_else(|| {
                    format!("has {n} parameters: no program reads its return value there")
                })
        });
        let reason = match fits {
            Ok(hook) => match attach(hook, hook.program_for(test_reject)) {
                Ok(link) => {
                    log::info!("exec count on {func}: program {}", hook.program);
                    return XokOutcome {
                        attached: Some((hook.name, link)),
                        off: None,
                    };
                }
                Err(e) => e.to_string(),
            },
            Err(why) => format!("{func} {why}"),
        };
        log::info!("exec count candidate {func} not attached: {reason}");
        misses.push(reason);
    }
    XokOutcome {
        attached: None,
        off: Some(format!(
            "{} (tier unchanged): {}",
            crate::xcheck::OFF_REASON,
            misses.join("; ")
        )),
    }
}

/// `bprm_execve` with one parameter returns 0 also where the caller only
/// asked whether a file would run. With this field `trueroot_xok` and
/// [`RECOVER`] tell the two apart.
const RAN_A_PROGRAM: &str = "OFF_BPRM_MM";

/// The parameters of `func`, one of [`XOK_FUNCS`], for [`attach_xok`]:
/// `params` has them in that order. No program fits `bprm_execve` with one
/// parameter without [`RAN_A_PROGRAM`].
fn xok_params(
    func: &str,
    params: &[Result<usize, String>; 2],
    unresolved: &[(&'static str, String)],
) -> Result<usize, String> {
    let i = XOK_FUNCS.iter().position(|f| *f == func);
    let n = params[i.ok_or("not a candidate")?].clone()?;
    match unresolved.iter().find(|(g, _)| *g == RAN_A_PROGRAM) {
        Some((_, why)) if func == XOK_FUNCS[0] && n == 1 => Err(format!(
            "does not tell an exec from a check of a file: {why}"
        )),
        _ => Ok(n),
    }
}

/// The program that records an exec the kernel skipped `trueroot_exec` for.
/// It reads the return value at the slot after one parameter, as
/// `trueroot_xok` does. The kernels whose `bprm_execve` has another
/// prototype run tracepoint programs with preemption off, so there the
/// exec program is not skipped this way.
const RECOVER: Hook = Hook {
    name: "bprm_execve_recover",
    program: "trueroot_xrec",
    attach: Attach::FExit("bprm_execve"),
    test_reject: None,
};

/// Attaches [`RECOVER`] where it fits and the exec count is on the same
/// function (`count_on`): the count's reader has the map that says how many
/// were recovered. The link, or why skipped execs are only counted; neither
/// where the kernel has the other prototype.
fn attach_recover<L>(
    params: &Result<usize, String>,
    count_on: Option<&str>,
    attach: impl FnOnce(&Hook, &'static str) -> Result<L, LoadError>,
) -> (Option<L>, Option<String>) {
    if *params != Ok(1) {
        return (None, None);
    }
    if count_on != Some(XOK_FUNCS[0]) {
        let why = format!(
            "skipped execs are counted, not recovered (tier unchanged): \
             the exec count is not on {}",
            XOK_FUNCS[0]
        );
        return (None, Some(why));
    }
    match attach(&RECOVER, RECOVER.program) {
        Ok(link) => (Some(link), None),
        Err(e) => (
            None,
            Some(format!(
                "skipped execs are counted, not recovered (tier unchanged): {e}"
            )),
        ),
    }
}

/// The trampoline program of the cross-hook count on `func`
/// ([`Loaded::cross_hook`]).
pub struct CrossHookProgram(aya::programs::ProgramFd);

impl CrossHookProgram {
    pub fn of(ebpf: &Ebpf, func: &str) -> Option<Self> {
        XOK.iter()
            .filter(|(h, _)| h.name == func)
            .find_map(|(h, _)| ebpf.program(h.program)?.fd().ok()?.try_clone().ok())
            .map(Self)
    }

    /// The `sched_process_exec` program, the other side of the count.
    pub fn tracepoint(ebpf: &Ebpf) -> Option<Self> {
        Self::named(ebpf, "trueroot_exec")
    }

    /// The loaded program `name`; `None` when this daemon did not load it.
    pub fn named(ebpf: &Ebpf, name: &str) -> Option<Self> {
        let fd = ebpf.program(name)?.fd().ok()?;
        fd.try_clone().ok().map(Self)
    }

    /// Runs the kernel skipped because the program was already running on
    /// that CPU (`bpf_prog_info.recursion_misses`, Linux 5.12); 0 from a
    /// kernel that does not report it.
    pub fn recursion_misses(&self) -> io::Result<u64> {
        // SAFETY: `bpf_prog_info` is plain integers and arrays; all-zero
        // is a valid value.
        let mut info: aya_obj::generated::bpf_prog_info = unsafe { std::mem::zeroed() };
        let mut attr = ObjInfoAttr {
            bpf_fd: self.0.as_fd().as_raw_fd() as u32,
            info_len: size_of_val(&info) as u32,
            info: std::ptr::from_mut(&mut info) as u64,
        };
        // SAFETY: `attr` is a live `bpf_attr` prefix for this command and
        // names `info` with its own size; the kernel writes within both.
        let r = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_OBJ_GET_INFO_BY_FD,
                &raw mut attr,
                size_of::<ObjInfoAttr>() as u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.recursion_misses)
    }
}

/// Names of the `core` group's hooks.
pub fn core_hooks() -> Vec<String> {
    CORE.iter().map(|h| h.name.to_string()).collect()
}

/// Names of the `net` group's hooks (W4), in attach order.
pub fn net_hooks() -> Vec<&'static str> {
    NET.iter().map(|h| h.name).collect()
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// `program` is the hook name (`file_open`), which is what operators
    /// and `status.json` know it by.
    #[error("verifier rejected {program}: {log_tail}")]
    Verifier { program: String, log_tail: String },
    #[error("{hook}: {source}")]
    Program {
        hook: String,
        #[source]
        source: ProgramError,
    },
    #[error("loading the eBPF object: {0}")]
    Object(#[from] EbpfError),
    #[error("map {name}: {source}")]
    Map {
        name: &'static str,
        #[source]
        source: MapError,
    },
    #[error("{0} missing from the eBPF object")]
    Missing(&'static str),
    #[error("reading kernel BTF: {0}")]
    Btf(#[from] BtfError),
    #[error("kernel struct offsets: {0}")]
    Offsets(#[from] btf::BtfError),
    #[error("config: {0}")]
    Config(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl LoadError {
    /// The hook a program-level failure belongs to; `None` for object, map
    /// or I/O errors, which affect every hook.
    pub fn hook(&self) -> Option<&str> {
        match self {
            Self::Verifier { program, .. } => Some(program),
            Self::Program { hook, .. } => Some(hook),
            _ => None,
        }
    }
}

/// The loaded object and what came of each hook. Links are held as fds
/// until [`adopt_or_replace`] pins them.
pub struct Loaded {
    pub ebpf: Ebpf,
    /// Effective tier: the probed tier, lowered to T1 if the `lsm` group failed.
    pub tier: Tier,
    /// Load-time reasons to add to the probe's.
    pub reasons: Vec<String>,
    pub hooks_attached: Vec<String>,
    pub hooks_failed: Vec<String>,
    /// `(hook, reason)` for each of `hooks_failed`: the one of `reasons`
    /// that is about that hook, kept by name because one hook's name can be
    /// part of another's (`inode_create`, `security_inode_create`).
    pub hook_reasons: Vec<(String, String)>,
    /// The function the `fim` group's close observer is attached to; `None`
    /// when none of [`CLOSE_OBSERVERS`] attached or FIM is off.
    pub close_observer: Option<&'static str>,
    /// The function the cross-hook exec count (item 8 C) is attached to;
    /// `None` when none of its candidates attached, and the check is off.
    pub cross_hook: Option<&'static str>,
    /// `XCOUNT`'s recovered execs from before this load: the map outlives
    /// a daemon, the skip count of a program does not.
    pub exec_recovered_before: u64,
    /// Maps whose incompatible pin was replaced by a fresh map.
    pub state_resets: Vec<String>,
    pub heartbeat: Arc<Heartbeat>,
    /// [`guard_readiness`] on this host: the address of `page_offset_base`
    /// written into the object, or why the guard cannot read argv.
    pub guard_readiness: Result<u64, String>,
    /// The load-time self-test: passed, failed, or not run (`None`).
    pub guard_selftest: Option<bool>,
    /// [`integrity::sentinel_names`] of the kernel BTF this load read, so
    /// the integrity thread need not read and parse the BTF again.
    pub integrity_sentinel: BTreeSet<String>,
    unpinned: Vec<(&'static str, FdLink)>,
    /// Pinned links by hook. Holding their fds keeps the programs attached
    /// even when the pins are removed.
    pinned: Vec<(&'static str, FdLink)>,
    /// `--test-extra-bprm`'s program: held, never pinned or reported.
    test_links: Vec<FdLink>,
}

/// Tamper with the link pins in `dir`: for each `(hook, id)` the daemon
/// holds, whether its pin is gone ([`Tamper::LinksRemoved`]) or something
/// else sits there ([`Tamper::LinksReplaced`]). `pinned_id` opens a path as
/// a pinned BPF link and returns its link id (`None` for anything else).
pub fn classify_link_pins(
    dir: &Path,
    held: &[(&'static str, u32)],
    pinned_id: impl Fn(&Path) -> Option<u32>,
) -> Vec<(&'static str, Tamper)> {
    let all = |t| held.iter().map(|(hook, _)| (*hook, t)).collect();
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return all(Tamper::LinksRemoved),
        // `links/` replaced by a non-directory (a symlink included).
        Err(_) => return all(Tamper::LinksReplaced),
        Ok(m) if !m.is_dir() => return all(Tamper::LinksReplaced),
        Ok(_) => {}
    }
    held.iter()
        .filter_map(|(hook, id)| {
            let p = dir.join(hook);
            let t = match fs::symlink_metadata(&p) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Tamper::LinksRemoved,
                Err(_) => Tamper::LinksReplaced,
                // A symlink is not a pin, even one that resolves to our link.
                Ok(m) if m.file_type().is_symlink() => Tamper::LinksReplaced,
                Ok(_) if pinned_id(&p) == Some(*id) => return None,
                Ok(_) => Tamper::LinksReplaced,
            };
            Some((*hook, t))
        })
        .collect()
}

/// Clears the way for a re-pin at `p`: removes whatever impostor sits
/// there (a symlink, another BPF object's pin, a directory).
fn remove_impostor(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => fs::remove_dir_all(p),
        Ok(_) => fs::remove_file(p),
    }
}

impl Loaded {
    /// Hooks whose link pin under `pins.links()` was removed or replaced
    /// while this daemon runs (tamper). Empty before [`adopt_or_replace`].
    pub fn tampered_link_pins(&self, pins: &PinLayout) -> Vec<(&'static str, Tamper)> {
        let held: Vec<(&'static str, u32)> = self
            .pinned
            .iter()
            .filter_map(|(hook, link)| Some((*hook, link.info().ok()?.id())))
            .collect();
        classify_link_pins(&pins.links(), &held, pinned_link_id)
    }

    /// Pins the links of `hooks` again under `pins.links()`, first removing
    /// any impostor in their place (and a non-directory where `links/`
    /// belongs). The links never detached (this daemon holds their fds), so
    /// this re-attaches by pinning the same links: no new attach, no gap in
    /// the hooks. Tries every hook; the error names each one that failed.
    ///
    /// Returns whether it had to create `links/` or the pin root: the
    /// `trueroot.self` class keys directories by inode, so the caller
    /// applies the policy again.
    pub fn repin(&self, pins: &PinLayout, hooks: &[&str]) -> io::Result<bool> {
        let dir = pins.links();
        if fs::symlink_metadata(&dir).is_ok_and(|m| !m.is_dir()) {
            fs::remove_file(&dir)?;
        }
        let created = !dir.is_dir();
        fs::create_dir_all(&dir)?;
        let failed: Vec<String> = self
            .pinned
            .iter()
            .filter(|(hook, _)| hooks.contains(hook))
            .filter_map(|(hook, link)| {
                let p = dir.join(hook);
                remove_impostor(&p)
                    .and_then(|()| pin_again(link, &p))
                    .err()
                    .map(|e| format!("{hook}: {e}"))
            })
            .collect();
        if failed.is_empty() {
            Ok(created)
        } else {
            Err(io::Error::other(failed.join("; ")))
        }
    }
}

const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_OBJ_PIN: libc::c_long = 6;
const BPF_OBJ_GET: libc::c_long = 7;
const BPF_PROG_GET_NEXT_ID: libc::c_long = 11;
const BPF_MAP_GET_NEXT_ID: libc::c_long = 12;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_RAW_TRACEPOINT_OPEN: libc::c_long = 17;
const BPF_LINK_GET_FD_BY_ID: libc::c_long = 30;
const BPF_LINK_GET_NEXT_ID: libc::c_long = 31;

/// `union bpf_attr` as `BPF_OBJ_GET_INFO_BY_FD` reads it.
#[repr(C)]
struct ObjInfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// `union bpf_attr` as `BPF_LINK_GET_FD_BY_ID` and the `*_GET_NEXT_ID`
/// commands use it.
#[repr(C)]
struct GetFdByIdAttr {
    id: u32,
    next_id: u32,
    open_flags: u32,
}

/// `union bpf_attr` as `BPF_OBJ_PIN` reads it.
#[repr(C)]
struct ObjPinAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

/// `union bpf_attr` as `BPF_PROG_LOAD` reads it, up to `attach_btf_id`.
#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
}

/// `union bpf_attr` as `BPF_RAW_TRACEPOINT_OPEN` reads it.
#[repr(C)]
struct RawTracepointAttr {
    name: u64,
    prog_fd: u32,
    pad: u32,
}

/// [`bpf`] for a command that writes into its attribute.
fn bpf_mut<T>(cmd: libc::c_long, attr: &mut T) -> io::Result<()> {
    // SAFETY: as in `bpf`; the reference is exclusive, so the kernel may
    // write to it.
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut T, size_of::<T>() as u32) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn bpf<T>(cmd: libc::c_long, attr: &T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is a live `bpf_attr` prefix for this command; the size
    // passed is its own, and the kernel requires the rest to be zero.
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *const T, size_of::<T>() as u32) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(r)
}

/// Runs `load` again, up to 5 times in all, while it fails with `EAGAIN`:
/// a signal that arrives during verification ends `BPF_PROG_LOAD` that way.
/// aya's loader does the same.
fn retry_eagain<T>(mut load: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 1..5 {
        match load() {
            Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => {}
            r => return r,
        }
    }
    load()
}

/// Attaches a program of `kind` that only returns 0, and detaches it again
/// (`probe::confirm_tier`). It sits for an instant on the exec check, a
/// function trueroot hooks anyway and few tasks run; 0 lets the exec go on.
pub fn test_attach(kind: AttachKind) -> io::Result<()> {
    use aya_obj::generated::{bpf_attach_type, bpf_prog_type};

    let (func, prog_type, attach_type) = match kind {
        AttachKind::Fentry => (
            "security_bprm_check",
            bpf_prog_type::BPF_PROG_TYPE_TRACING,
            bpf_attach_type::BPF_TRACE_FENTRY,
        ),
        AttachKind::Lsm => (
            "bpf_lsm_bprm_check_security",
            bpf_prog_type::BPF_PROG_TYPE_LSM,
            bpf_attach_type::BPF_LSM_MAC,
        ),
    };
    let attach_btf_id = Btf::from_sys_fs()
        .and_then(|b| b.id_by_type_name_kind(func, aya_obj::btf::BtfKind::Func))
        .map_err(io::Error::other)?;
    // `r0 = 0; exit`.
    let insns: [[u8; 8]; 2] = [[0xb7, 0, 0, 0, 0, 0, 0, 0], [0x95, 0, 0, 0, 0, 0, 0, 0]];
    // Not `trueroot_*`: that prefix counts the sensor's own programs.
    let mut prog_name = [0; 16];
    prog_name[..13].copy_from_slice(b"test_trueroot");
    let attr = ProgLoadAttr {
        prog_type: prog_type as u32,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: c"GPL".as_ptr() as u64,
        prog_name,
        expected_attach_type: attach_type as u32,
        attach_btf_id,
        ..ProgLoadAttr::default()
    };
    let prog = retry_eagain(|| bpf(BPF_PROG_LOAD, &attr))?;
    // SAFETY: the kernel returned a new fd that nothing else owns.
    let prog = unsafe { OwnedFd::from_raw_fd(prog as RawFd) };
    let link = bpf(
        BPF_RAW_TRACEPOINT_OPEN,
        &RawTracepointAttr {
            name: 0,
            prog_fd: prog.as_raw_fd() as u32,
            pad: 0,
        },
    )?;
    // SAFETY: as above. Closing the only fd of the link detaches it.
    drop(unsafe { OwnedFd::from_raw_fd(link as RawFd) });
    Ok(())
}

/// Pins `link` at `path` through a second fd, reopened by link id.
/// `FdLink::pin` consumes the link and closes its fd when pinning fails,
/// which would detach a program whose pin is already gone; here the
/// daemon's own fd is never at risk.
fn pin_again(link: &FdLink, path: &Path) -> io::Result<()> {
    let id = link.info().map_err(io::Error::other)?.id();
    let fd = bpf(
        BPF_LINK_GET_FD_BY_ID,
        &GetFdByIdAttr {
            id,
            next_id: 0,
            open_flags: 0,
        },
    )?;
    // SAFETY: the kernel returned a new fd that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    obj_pin(fd.as_fd(), path)
}

/// The id of the BPF link pinned at `path` (symlinks followed), or `None`
/// when `path` cannot be opened as a pinned BPF object or holds a map or a
/// program: only a link's fdinfo has a `link_id:` line.
pub fn pinned_link_id(path: &Path) -> Option<u32> {
    pinned_id(path, "link_id:")
}

/// The id a pinned BPF object's fdinfo gives on its `key` line
/// (`link_id:`, `map_id:` or `prog_id:`); `None` when `path` cannot be
/// opened as a pinned BPF object or is another kind.
pub fn pinned_id(path: &Path, key: &str) -> Option<u32> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    let fd = bpf(
        BPF_OBJ_GET,
        &ObjPinAttr {
            pathname: c.as_ptr() as u64,
            bpf_fd: 0,
            file_flags: 0,
        },
    )
    .ok()?;
    // SAFETY: the kernel returned a new fd that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    // Not `/proc/self`: the main loop is here every second.
    let info = Procfs::own()
        .ok()?
        .read(std::process::id(), &format!("fdinfo/{}", fd.as_raw_fd()))
        .ok()?;
    String::from_utf8_lossy(&info)
        .lines()
        .find_map(|l| l.strip_prefix(key))?
        .trim()
        .parse()
        .ok()
}

fn obj_pin(fd: BorrowedFd<'_>, path: &Path) -> io::Result<()> {
    let c = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    bpf(
        BPF_OBJ_PIN,
        &ObjPinAttr {
            pathname: c.as_ptr() as u64,
            bpf_fd: fd.as_raw_fd() as u32,
            file_flags: 0,
        },
    )?;
    Ok(())
}

/// Raises `RLIMIT_MEMLOCK` to infinity. Kernels before 5.11 charge BPF
/// memory to it; on newer kernels it is irrelevant and this is harmless.
pub fn raise_memlock() -> io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: `lim` is a valid rlimit that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Has the BPF library look up the kernel's version now, from uname(2).
///
/// The limit on open files is 0 meanwhile, so that the library goes by that
/// call alone. On some systems the patch level it gives is not the exact one;
/// nothing here goes by the patch level. The limit is that of the whole
/// process, so this is for the time in which it has one thread.
pub fn learn_kernel_version() -> io::Result<()> {
    let set = |lim: &libc::rlimit| {
        // SAFETY: `lim` is a valid rlimit that outlives the call.
        match unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, lim) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    };
    let mut usual = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `usual` is writable and outlives the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut usual) } != 0 {
        return Err(io::Error::last_os_error());
    }
    set(&libc::rlimit {
        rlim_cur: 0,
        ..usual
    })?;
    let version = aya::util::KernelVersion::current();
    set(&usual)?;
    version
        .map(drop)
        .map_err(|e| io::Error::other(e.to_string()))
}

/// [`load_and_attach_with`] without a test switch.
pub fn load_and_attach(tier: Tier, cfg: &Config, pins: &PinLayout) -> Result<Loaded, LoadError> {
    load_and_attach_with(
        tier,
        cfg,
        pins,
        &TestSwitches::default(),
        &Starting::new(heartbeat::INTERVAL, heartbeat::STEP_MAX),
        &|| {},
        &mut |_, _| {},
    )
}

/// Loads the object with every map pinned under `pins.maps()`, loads and
/// attaches the `core` group, with the program that marks foreign code ahead
/// of it ([`attach_core`]), then writes the first heartbeat and `CONFIG`
/// and, at T2, loads and attaches the `lsm` group and the optional LSM
/// groups ([`attach_lsm`]). Callers skip this at Tx.
///
/// A kernel struct offset that does not resolve fails the load if a core
/// program reads it ([`btf::Need::Core`]); one only optional LSM groups read
/// costs the groups that require it, not the load.
///
/// If the `core` group fails, this has left `HEARTBEAT` and `CONFIG`
/// untouched, so it does not re-arm a previous daemon's pinned programs; the
/// caller decides what to do with their links (the daemon unpins them).
///
/// `on_maps` is called when the maps are pinned and no program of this load is
/// attached yet: for rows the programs must find.
///
/// `on_core` is called once the core group runs and `CONFIG` is written: what
/// must not wait for the other groups, whose load takes seconds. It gets the
/// object to read only: the programs of those groups name its maps by fd, so
/// a map taken out of it here would make them fail to load.
///
/// `starting` beats from the first heartbeat on (or before it already, if the
/// caller has it do so), and each program that is attached is a step of it.
/// After an error the caller ends that.
///
/// `t.reject_program` names a hook (one of [`TEST_REJECT_HOOKS`]) whose
/// program is replaced by one the verifier always rejects.
/// `t.unresolve_offset` withholds one optional global ([`unresolve`]).
///
/// After the LSM groups, the `audit` group attaches where the core
/// `file_open` program is not, and each optional hook's fentry twin where
/// that hook's LSM program is not ([`twins_of`]).
///
/// A map pin whose definition is incompatible with the object is removed and
/// a fresh map is created in its place; each such map is logged at WARN as
/// `coverage trueroot_state_reset: <map>` and listed in
/// [`Loaded::state_resets`]. Tasks 8/11 will emit it as an ECS coverage
/// event once a sink exists.
pub fn load_and_attach_with(
    tier: Tier,
    cfg: &Config,
    pins: &PinLayout,
    t: &TestSwitches,
    starting: &Starting,
    on_maps: &dyn Fn(),
    on_core: &mut dyn FnMut(&Ebpf, &Heartbeat),
) -> Result<Loaded, LoadError> {
    let test_reject = t.reject_program.as_deref();
    fs::create_dir_all(pins.maps())?;
    let btf = Btf::from_sys_fs()?;
    let raw_btf = btf::kernel_btf()?;
    let mut offsets = btf::resolve_offsets(&raw_btf)?;
    let mut args = btf::resolve_lsm_args(&raw_btf);
    log_prototypes(&raw_btf);
    let params = XOK_FUNCS.map(|func| {
        raw_btf
            .func_proto(func)
            .map(|proto| proto.params.len())
            .map_err(|e| e.to_string())
    });
    let integrity_sentinel = integrity::sentinel_names(raw_btf.func_names());
    let absent = absent_groups(raw_btf.func_names());
    drop(raw_btf);
    #[cfg(feature = "vm-tests")]
    if let Some(global) = &t.unresolve_offset {
        unresolve(global, &mut offsets, &mut args)?;
    }
    // One list: a group `requires` globals of either kind. The argument
    // positions are not written into the object; they pick programs.
    offsets.unresolved.append(&mut args.unresolved);
    for g in &absent {
        log::info!(
            "this kernel has no {} hook: {} covers it",
            g.name,
            policy_hook_of(g.name)
        );
    }
    offsets
        .unresolved
        .retain(|(global, _)| !needed_only_by(&absent, global));
    for (_, why) in &offsets.unresolved {
        log::warn!("kernel offset unresolved (optional): {why}");
    }
    // The launch guard reads the direct-map base from this address; 0 when
    // it cannot be armed (it is then never armed below).
    let guard_readiness = guard_readiness(&host_guard_facts(t.withhold_page_offset));
    match &guard_readiness {
        Ok(addr) => log::info!("launch guard: page_offset_base at {addr:#x}"),
        Err(why) => log::warn!("launch guard cannot read argv: {why}"),
    }
    let mut base_addr = *guard_readiness.as_ref().unwrap_or(&0);
    if t.corrupt_page_offset && base_addr != 0 {
        base_addr = trueroot_common::fsid::read_proc("kallsyms")
            .ok()
            .and_then(|k| crate::kallsyms::symbol(&k, "jiffies"))
            .unwrap_or(1);
        log::warn!("test switch: launch guard given jiffies ({base_addr:#x}) as page_offset_base");
    }
    offsets.values.push(("PAGE_OFFSET_BASE_ADDR", base_addr));
    offsets
        .values
        .push(("NET_TASK_STORAGE", u64::from(net_reads_task_storage())));
    // Until the core group is attached, nothing but SELF_IDS may change of
    // what programs that are already attached (a previous daemon's pinned
    // links) see: there they find this daemon's objects as they are made
    // (`attach_core`), so that they guard them too. For the rest, reusing a
    // compatible map pin or creating a missing one changes nothing for them,
    // and replacing an incompatible pin only swaps the path, since they hold
    // the old map by reference. CONFIG, which they share, is written only after
    // the core group attaches; HEARTBEAT too, unless this start already beats
    // for them (`go_on_beating` in daemon.rs).
    let (mut ebpf, state_resets) = load_object(cfg, pins, &offsets.values, true)?;
    // No link pinned: no program has run since the last one was detached
    // (watchdog, Tx, crash recovery), so mirror rows of processes that
    // died meanwhile were never removed. Drop them before anything
    // attaches and reads them (review I5). With links pinned the old
    // programs kept the mirror current, and touching it here would race
    // them.
    if !pins.link_dirs().iter().any(|d| d.exists()) {
        reconcile_mirror(&mut ebpf, pins);
    }
    on_maps();
    let hb_map = ebpf
        .take_map(maps::HEARTBEAT)
        .ok_or(LoadError::Missing(maps::HEARTBEAT))?;
    let heartbeat = Heartbeat::new(Array::try_from(hb_map).map_err(|source| LoadError::Map {
        name: maps::HEARTBEAT,
        source,
    })?);
    let heartbeat = Arc::new(heartbeat);

    let mut skip = Vec::new();
    if t.no_fork_program {
        skip.push("sched_process_fork");
    }
    if t.no_exec_program {
        skip.push("sched_process_exec");
    }
    let mut kernel = Bpf {
        ebpf: &mut ebpf,
        btf: &btf,
        starting,
    };
    let core = attach_core(
        &mut kernel,
        pins,
        tier,
        marks_group(),
        &offsets.unresolved,
        &skip,
        |hook| {
            std::thread::sleep(Duration::from_millis(t.slow_attach_ms));
            program_of(hook, test_reject, &args.values)
        },
    )?;
    let hooks_attached = core.attached.iter().map(|(n, _)| n.to_string()).collect();

    // Beat before writing CONFIG so enforcement never sees a stale beat.
    heartbeat.beat()?;
    // The programs of a previous daemon go on refusing while the other groups
    // are attached, which can take longer than the heartbeat may be old.
    let beats = heartbeat.clone();
    starting.beat_with(move || beats.beat());
    write_config(&mut ebpf, cfg)?;
    // A mark in the pinned maps belonged to a daemon that is gone; the
    // fork deny would act on it as soon as it is attached below.
    crate::response::marks::clear_stale(pins);
    // Before `on_core`, which can take seconds: the programs a previous
    // daemon left attached protect this one from here on.
    write_identity(&mut ebpf)?;
    on_core(&ebpf, &heartbeat);
    heartbeat.beat()?;

    let mut loaded = Loaded {
        ebpf,
        tier,
        reasons: core.reasons,
        hooks_attached,
        hooks_failed: core.failed,
        hook_reasons: core.hook_reasons,
        close_observer: None,
        cross_hook: None,
        exec_recovered_before: 0,
        state_resets,
        heartbeat,
        guard_readiness,
        guard_selftest: None,
        integrity_sentinel,
        unpinned: core.attached,
        pinned: Vec::new(),
        test_links: Vec::new(),
    };

    let mut test_links = Vec::new();
    if !cfg.av_enabled {
        log::info!("antivirus disabled (av_enabled = false): the av group is not attached");
    }
    let mut optional = optional_lsm_for(cfg, t);
    // `attach_core` did this one.
    let done = [marks_group()];
    let left_out = |g: &OptionalLsm| absent.iter().chain(&done).any(|a| a.name == g.name);
    optional.retain(|g| !left_out(g));
    let lsm = attach_lsm(tier, &optional, &offsets.unresolved, |hook| {
        std::thread::sleep(Duration::from_millis(t.slow_attach_ms));
        let reject = test_reject_for(hook.name, test_reject);
        let program = program_of(hook, reject, &args.values)?;
        let extra = (hook.name == "bprm_check_security")
            .then_some(t.extra_bprm.as_deref())
            .flatten();
        let noop = Hook {
            name: "bprm_check_security",
            program: "test_bprm_noop",
            attach: Attach::Lsm("bprm_check_security"),
            test_reject: None,
        };
        // The kernel runs one hook's programs in attach order.
        if extra == Some("before") {
            test_links.push(attach(
                &mut loaded.ebpf,
                &btf,
                starting,
                &noop,
                noop.program,
            )?);
        }
        let link = attach(&mut loaded.ebpf, &btf, starting, hook, program)?;
        if extra == Some("after") {
            test_links.push(attach(
                &mut loaded.ebpf,
                &btf,
                starting,
                &noop,
                noop.program,
            )?);
        }
        Ok(link)
    });
    loaded.test_links = test_links;
    loaded.tier = lsm.tier;
    loaded.reasons.extend(lsm.reasons);
    loaded.hooks_failed.extend(lsm.failed);
    loaded.hook_reasons.extend(lsm.hook_reasons);
    let lsm_attached: Vec<&str> = lsm.attached.iter().map(|(name, _)| *name).collect();
    let kernel = crate::probe::running_kernel();
    let mut twins = twins_for(loaded.tier, &lsm_attached, &offsets.unresolved, kernel, t);
    leave_out(&mut twins, &absent);
    leave_out(&mut twins, &done);
    for reason in withheld_reasons(&twins, kernel) {
        log::info!("{reason}");
        loaded.reasons.push(reason);
    }
    for (name, link) in lsm.attached {
        loaded.unpinned.push((name, link));
        loaded.hooks_attached.push(name.to_string());
    }
    let audit: &[Hook] = if audit_needed(loaded.tier) {
        AUDIT
    } else {
        &[]
    };
    for hook in audit.iter().chain(twins.attach) {
        // Of these only the inherit twin has a `--test-reject-program`
        // stand-in.
        let reject = test_reject_for(hook.name, test_reject);
        let link = program_of(hook, reject, &args.values)
            .and_then(|program| attach(&mut loaded.ebpf, &btf, starting, hook, program));
        match link {
            Ok(link) => {
                loaded.unpinned.push((hook.name, link));
                loaded.hooks_attached.push(hook.name.to_string());
            }
            Err(e) => {
                let reason = if hook.name == INHERIT_TWIN {
                    format!("{e}; only the fork program gives a new task its lineage")
                } else {
                    format!("{e}; policy matches are not reported")
                };
                loaded.reasons.push(reason.clone());
                loaded.hooks_failed.push(hook.name.to_string());
                loaded.hook_reasons.push((hook.name.to_string(), reason));
            }
        }
    }
    for (name, reason) in twins.skipped {
        loaded.reasons.push(reason.clone());
        loaded.hooks_failed.push(name.to_string());
        loaded.hook_reasons.push((name.to_string(), reason));
    }
    // Again: until the program that follows a move to another cgroup was
    // attached above, nothing kept what was written before `on_core` current.
    write_identity(&mut loaded.ebpf)?;
    // Armed only when the guard is attached, can read argv and passed its
    // self-test; written on every start (disarmed first), so a previous
    // daemon's value never carries over.
    set_config(&mut loaded.ebpf, config_idx::GUARD_ARMED, 0)?;
    let attached = loaded
        .hooks_attached
        .iter()
        .any(|h| h == "bprm_check_security");
    if attached && loaded.guard_readiness.is_ok() {
        let result = guard_selftest(&mut loaded);
        loaded.guard_selftest = Some(result.is_ok());
        match result {
            Ok(()) => {
                set_config(&mut loaded.ebpf, config_idx::GUARD_ARMED, 1)?;
                log::info!("launch guard self-test passed; armed");
            }
            Err(why) => disarm_guard(&mut loaded, &why),
        }
    } else {
        log::info!("launch guard not armed (attached: {attached})");
    }
    if cfg.fim_enabled {
        let fim = attach_fim(loaded.tier, test_reject, |hook, program| {
            attach(&mut loaded.ebpf, &btf, starting, hook, program)
        });
        loaded.reasons.extend(fim.reasons);
        loaded.hooks_failed.extend(fim.failed);
        loaded.hook_reasons.extend(fim.hook_reasons);
        loaded.close_observer = fim.close_observer;
        for (name, link) in fim.attached {
            loaded.unpinned.push((name, link));
            loaded.hooks_attached.push(name.to_string());
        }
    }
    if cfg.net_enabled {
        // The probe already demotes a host without cgroup2 to T0 and says
        // why; here it only means there is nothing to attach to.
        if Path::new(NET_CGROUP).join("cgroup.controllers").exists() {
            let net = attach_net(test_reject, |hook, program| {
                attach(&mut loaded.ebpf, &btf, starting, hook, program)
            });
            // `attach_net` pushes one reason per failed hook, in step.
            loaded
                .hook_reasons
                .extend(net.failed.iter().cloned().zip(net.reasons.iter().cloned()));
            loaded.reasons.extend(net.reasons);
            loaded.hooks_failed.extend(net.failed);
            for (name, link) in net.attached {
                loaded.unpinned.push((name, link));
                loaded.hooks_attached.push(name.to_string());
            }
        } else {
            loaded.reasons.push(format!(
                "no cgroup2 hierarchy at {NET_CGROUP}: net programs not attempted"
            ));
        }
    }
    let xok = attach_xok(
        test_reject,
        |func| xok_params(func, &params, &offsets.unresolved),
        |hook, program| attach(&mut loaded.ebpf, &btf, starting, hook, program),
    );
    if let Some((name, link)) = xok.attached {
        loaded.unpinned.push((name, link));
        loaded.hooks_attached.push(name.to_string());
        loaded.cross_hook = Some(name);
    }
    loaded.reasons.extend(xok.off);
    if let Some(Ok(xcount)) = loaded
        .ebpf
        .map(maps::XCOUNT)
        .map(Array::<&MapData, u64>::try_from)
    {
        loaded.exec_recovered_before =
            crate::kernel_maps::exec_recovered(&xcount).unwrap_or_default();
    }
    let (link, why) = attach_recover(&params[0], loaded.cross_hook, |hook, program| {
        attach(&mut loaded.ebpf, &btf, starting, hook, program)
    });
    if let Some(link) = link {
        loaded.unpinned.push((RECOVER.name, link));
        loaded.hooks_attached.push(RECOVER.name.to_string());
    }
    if let Some(why) = why {
        log::warn!("{why}");
        loaded.reasons.push(why);
    }
    Ok(loaded)
}

/// The subcommand the self-test runs (`trueroot guard-selftest <marker>`).
pub const SELFTEST_CMD: &str = "guard-selftest";

/// KW1-c: proves the guard reads argv on this host. Runs this executable as
/// `guard-selftest <marker>` with the marker stored as a flag under
/// [`SELFTEST_ID`](trueroot_common::SELFTEST_ID); the guard's scan sets
/// `GUARD_TEST.seen` when it finds it. Leaves `GUARD_TEST.exe` zero and the
/// marker removed, so the branch is dead afterwards.
pub fn guard_selftest(l: &mut Loaded) -> Result<(), String> {
    use aya::maps::HashMap as BpfHashMap;
    use trueroot_common::{FlagKey, GuardTest, InodeKey, SELFTEST_ID};

    let exe = trueroot_common::fsid::read_proc_link("self/exe")
        .map_err(|e| format!("own executable: {e}"))?;
    let key = trueroot_common::fsid::inode_key_for(&exe)
        .map_err(|e| format!("own executable {}: {e}", exe.display()))?;
    let mut rnd = [0u8; 12];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| io::Read::read_exact(&mut f, &mut rnd))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    let marker: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let mut value = [0u8; 32];
    value[..marker.len()].copy_from_slice(marker.as_bytes());
    let mut flag = FlagKey {
        catalogue_id: SELFTEST_ID,
        _pad: 0,
        value: [0; trueroot_common::FLAG_BUF],
    };
    flag.value[..value.len()].copy_from_slice(&value);
    let test = |exe: InodeKey| GuardTest {
        exe,
        marker: value,
        seen: 0,
        _pad: 0,
    };
    let set_test = |ebpf: &mut Ebpf, t: GuardTest| -> Result<(), String> {
        let map = ebpf.map_mut(maps::GUARD_TEST).ok_or("GUARD_TEST missing")?;
        let mut a: Array<_, GuardTest> = Array::try_from(map).map_err(|e| e.to_string())?;
        a.set(0, &t, 0).map_err(|e| format!("GUARD_TEST: {e}"))
    };
    fn flags(ebpf: &mut Ebpf) -> Result<BpfHashMap<&mut MapData, FlagKey, u8>, String> {
        let map = ebpf
            .map_mut(maps::UNSAFE_FLAGS)
            .ok_or("UNSAFE_FLAGS missing")?;
        BpfHashMap::try_from(map).map_err(|e| e.to_string())
    }

    flags(&mut l.ebpf)?
        .insert(&flag, &1, 0)
        .map_err(|e| format!("UNSAFE_FLAGS: {e}"))?;
    set_test(&mut l.ebpf, test(key))?;
    let run = std::process::Command::new(&exe)
        .args([SELFTEST_CMD, &marker])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .status();
    let seen = {
        let map = l.ebpf.map(maps::GUARD_TEST).ok_or("GUARD_TEST missing")?;
        let a: Array<_, GuardTest> = Array::try_from(map).map_err(|e| e.to_string())?;
        a.get(&0, 0).map_err(|e| format!("GUARD_TEST: {e}"))?.seen
    };
    // Dead branch from here on, whatever happened above.
    let zero = InodeKey { dev: 0, ino: 0 };
    let cleanup = set_test(&mut l.ebpf, test(zero)).and_then(|()| {
        flags(&mut l.ebpf)?
            .remove(&flag)
            .map_err(|e| format!("UNSAFE_FLAGS: {e}"))
    });
    match run {
        Ok(s) if s.success() => {}
        Ok(s) => return Err(format!("self-test helper exited {s}")),
        Err(e) => return Err(format!("self-test helper: {e}")),
    }
    cleanup?;
    if seen == 0 {
        return Err("the guard did not read the marker".into());
    }
    Ok(())
}

/// The guard stays (or becomes) unarmed: `CONFIG[GUARD_ARMED] = 0`, and the
/// self-test is recorded as failed, which status reports as the reason.
pub fn disarm_guard(l: &mut Loaded, reason: &str) {
    log::warn!("launch guard self-test failed: {reason}; audit only from the exec-time argv");
    if let Err(e) = set_config(&mut l.ebpf, config_idx::GUARD_ARMED, 0) {
        log::error!("disarming the launch guard: {e}");
    }
    l.guard_selftest = Some(false);
}

/// `CONFIG[idx] = value`.
fn set_config(ebpf: &mut Ebpf, idx: u32, value: u64) -> Result<(), LoadError> {
    set_slot(ebpf, maps::CONFIG, idx, value)
}

/// `name[idx] = value`, in an array of `u64`.
fn set_slot(ebpf: &mut Ebpf, name: &'static str, idx: u32, value: u64) -> Result<(), LoadError> {
    let map_err = |source| LoadError::Map { name, source };
    let map = ebpf.map_mut(name).ok_or(LoadError::Missing(name))?;
    let mut slots: Array<_, u64> = Array::try_from(map).map_err(map_err)?;
    slots.set(idx, &value, 0).map_err(map_err)
}

/// [`seed::reconcile_mirror`] on the loaded object's maps. Task storage is
/// opened again from its pin, so the object keeps both maps for seeding.
/// Failures are logged: a stale row is a mislabel risk, not a load error.
fn reconcile_mirror(ebpf: &mut Ebpf, pins: &PinLayout) {
    let task = match MapData::from_pin(pins.maps().join(maps::TASK_LINEAGE)) {
        Ok(d) => crate::task_storage::TaskStorageMap::new(d),
        Err(e) => {
            log::warn!("mirror not reconciled: opening TASK_LINEAGE: {e}");
            return;
        }
    };
    let Some(m) = ebpf.map_mut(maps::LINEAGE_BY_TGID) else {
        log::warn!("mirror not reconciled: LINEAGE_BY_TGID missing");
        return;
    };
    let mut by_tgid = match aya::maps::HashMap::try_from(m) {
        Ok(h) => h,
        Err(e) => {
            log::warn!("mirror not reconciled: LINEAGE_BY_TGID: {e}");
            return;
        }
    };
    let (removed, rewritten) = seed::reconcile_mirror(&task, &mut by_tgid);
    log::info!("LINEAGE_BY_TGID reconciled: {removed} stale rows removed, {rewritten} rewritten");
    let started = ebpf
        .map_mut(maps::FOREIGN_CODE)
        .map(aya::maps::HashMap::<_, u32, trueroot_common::foreign::StartRow>::try_from);
    let Some(Ok(mut started)) = started else {
        log::warn!("FOREIGN_CODE not reconciled: no such map");
        return;
    };
    let stale = seed::stale_starts(started.keys().filter_map(Result::ok), |tgid| {
        seed::lineage_of(&task, tgid)
    });
    for tgid in &stale {
        if let Err(e) = started.remove(tgid) {
            log::warn!("reconciling FOREIGN_CODE: {e}");
        }
    }
    log::info!(
        "FOREIGN_CODE reconciled: {} stale rows removed",
        stale.len()
    );
}

/// The object again, for a program the response thread loads on demand
/// (the task iterator). Every map is the daemon's pin; an incompatible pin
/// is an error here, never a reset (W5 plan G-1). No program is loaded.
pub fn load_on_demand(cfg: &Config, pins: &PinLayout) -> Result<Ebpf, LoadError> {
    let offsets = btf::resolve_offsets(&btf::kernel_btf()?)?;
    load_object(cfg, pins, &offsets.values, false).map(|(ebpf, _)| ebpf)
}

/// True when the kernel's `struct bpf_iter__task` has `task` at byte 8
/// and `struct bpf_iter_meta` has `seq` at 0, as `trueroot_iter` reads
/// them. False: the iterator is never loaded.
pub fn iter_ctx_matches(btf: &btf::RawBtf) -> bool {
    btf.offset("bpf_iter__task", "task") == Ok(8) && btf.offset("bpf_iter_meta", "seq") == Ok(0)
}

/// The maps that hold nothing between two execs, and where only a map that no
/// one else wrote will do: two have a field that the programs read as zeros
/// and never write (`ArgvWork::zero`), and the others are what the tags of an
/// exec are worked out from before anything records it.
const WORK_MAPS: [&str; 4] = [
    maps::ARGV_WORK,
    maps::RECOVER_WORK,
    maps::EXEC_EARLY,
    maps::EXEC_WORK,
];

/// Removes the pins of [`WORK_MAPS`] in `dir` that were not `guarded`, so that
/// the load makes new ones, all zeros. Programs of the last daemon that are
/// still attached keep the map they have. Writing zeros into it instead would
/// change it under them, and leave it to whoever has an fd of it.
fn drop_unguarded_work_maps(dir: &Path, guarded: impl Fn(&Path) -> bool) -> io::Result<()> {
    for name in WORK_MAPS {
        let pin = dir.join(name);
        if pin.try_exists()? && !guarded(&pin) {
            log::warn!("the last daemon did not guard the pinned map {name}; making a new one");
            fs::remove_file(&pin)?;
        }
    }
    Ok(())
}

/// Whether the pinned `SELF_IDS` in `dir` has a row for the map at `pin`. A
/// release that does not know a map deletes its row. What cannot be read
/// counts as no.
fn in_self_ids(dir: &Path, pin: &Path) -> bool {
    let row = |id| {
        let ids = MapData::from_pin(dir.join(maps::SELF_IDS)).ok()?;
        let ids: aya::maps::HashMap<_, SelfId, u8> =
            aya::maps::Map::HashMap(ids).try_into().ok()?;
        let kind = self_kind::MAP;
        ids.get(&SelfId { kind, id }, 0).ok()
    };
    pinned_id(pin, "map_id:").and_then(row).is_some()
}

/// The id of the map pinned as `name`; `None` when there is no such pin.
pub fn pinned_map_id(pins: &PinLayout, name: &str) -> io::Result<Option<u32>> {
    let pin = pins.maps().join(name);
    if !pin.try_exists()? {
        return Ok(None);
    }
    let info = aya::maps::MapInfo::from_pin(&pin).map_err(io::Error::other)?;
    Ok(Some(info.id()))
}

/// `EbpfLoader::load` with every map pinned by name and every kernel struct
/// offset written into its `.rodata` global. With `reset`, an unguarded pin
/// of [`WORK_MAPS`] is removed first, and an incompatible pin is removed and
/// the load retried, each map at most once; without, it is an error.
fn load_object(
    cfg: &Config,
    pins: &PinLayout,
    offsets: &[(&'static str, u64)],
    reset: bool,
) -> Result<(Ebpf, Vec<String>), LoadError> {
    let ringbuf = u32::try_from(cfg.ringbuf_bytes).map_err(|_| {
        LoadError::Config(format!("ringbuf_bytes {} exceeds u32", cfg.ringbuf_bytes))
    })?;
    let paths: Vec<(&str, PathBuf)> = maps::ALL
        .iter()
        .map(|&name| (name, pins.maps().join(name)))
        .collect();
    if reset {
        let dir = pins.maps();
        drop_unguarded_work_maps(&dir, |pin| in_self_ids(&dir, pin))?;
    }
    let mut resets = Vec::new();
    loop {
        let mut loader = EbpfLoader::new();
        // TASK_LINEAGE is BPF task storage, which aya has no wrapper for.
        loader
            .allow_unsupported_maps()
            .map_max_entries(maps::EVENTS, ringbuf);
        for (name, path) in &paths {
            loader.map_pin_path(name, path.as_path());
        }
        for (name, value) in offsets {
            loader.override_global(name, value, true);
        }
        match loader.load(EBPF_OBJ) {
            Ok(ebpf) => return Ok((ebpf, resets)),
            Err(EbpfError::MapError(MapError::IncompatiblePinnedMap {
                name,
                property,
                expected,
                actual,
            })) if reset && !resets.contains(&name) => {
                log::warn!("coverage trueroot_state_reset: {name}");
                log::warn!(
                    "pinned map {name} has {property} {actual}, the object wants {expected}; \
                     replacing it with a fresh, empty map"
                );
                fs::remove_file(pins.maps().join(&name))?;
                resets.push(name);
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The `CONFIG` slots the loader writes. `FIM_ENABLED` is always 0 here:
/// the file-integrity worker sets it once the watch maps hold its roots,
/// so no record arrives for a watch map a previous run left behind.
fn config_slots(cfg: &Config) -> [(u32, u64); 3] {
    [
        (config_idx::HEARTBEAT_TIMEOUT_NS, cfg.heartbeat_timeout_ns()),
        (config_idx::ENFORCE_ENABLED, u64::from(cfg.enforce_enabled)),
        (config_idx::FIM_ENABLED, 0),
    ]
}

fn write_config(ebpf: &mut Ebpf, cfg: &Config) -> Result<(), LoadError> {
    let map_err = |source| LoadError::Map {
        name: maps::CONFIG,
        source,
    };
    let map = ebpf
        .map_mut(maps::CONFIG)
        .ok_or(LoadError::Missing(maps::CONFIG))?;
    let mut config: Array<_, u64> = Array::try_from(map).map_err(map_err)?;
    for (idx, value) in config_slots(cfg) {
        config.set(idx, &value, 0).map_err(map_err)?;
    }
    Ok(())
}

/// Loads `program` for `hook` and attaches it; returns the link as an fd.
fn attach(
    ebpf: &mut Ebpf,
    btf: &Btf,
    starting: &Starting,
    hook: &Hook,
    program: &'static str,
) -> Result<FdLink, LoadError> {
    let mut kernel = Bpf {
        ebpf,
        btf,
        starting,
    };
    attach_guarded(&mut kernel, hook, program)
}

/// What [`attach_core`] and [`attach_guarded`] need of the kernel. The tests
/// have a fake that notes the order.
trait Kernel {
    type Link;
    fn attach(&mut self, hook: &Hook, program: &'static str) -> Result<Self::Link, LoadError>;
    fn link_id(&self, link: &Self::Link) -> Result<u32, String>;
    fn program_id(&self, program: &str) -> Result<u32, String>;
    fn guard_maps(&mut self, pins: &PinLayout);
    fn guard_now(&mut self, kind: u32, what: String, id: Result<u32, String>);
}

struct Bpf<'a> {
    ebpf: &'a mut Ebpf,
    btf: &'a Btf,
    starting: &'a Starting,
}

impl Kernel for Bpf<'_> {
    type Link = FdLink;

    fn attach(&mut self, hook: &Hook, program: &'static str) -> Result<FdLink, LoadError> {
        let link = attach_program(self.ebpf, self.btf, hook, program);
        self.starting.step();
        link
    }

    fn link_id(&self, link: &FdLink) -> Result<u32, String> {
        link.info().map(|i| i.id()).map_err(|e| e.to_string())
    }

    fn program_id(&self, program: &str) -> Result<u32, String> {
        let program = self.ebpf.program(program).ok_or("not in the object")?;
        program.info().map(|i| i.id()).map_err(|e| e.to_string())
    }

    fn guard_maps(&mut self, pins: &PinLayout) {
        guard_maps(self.ebpf, pins);
    }

    fn guard_now(&mut self, kind: u32, what: String, id: Result<u32, String>) {
        guard_now(self.ebpf, kind, what, id);
    }
}

/// Attaches one hook and guards its link by id at once.
fn attach_guarded<K: Kernel>(
    kernel: &mut K,
    hook: &Hook,
    program: &'static str,
) -> Result<K::Link, LoadError> {
    let link = kernel.attach(hook, program)?;
    let id = kernel.link_id(&link);
    kernel.guard_now(self_kind::LINK, format!("link of {}", hook.name), id);
    Ok(link)
}

fn attach_program(
    ebpf: &mut Ebpf,
    btf: &Btf,
    hook: &Hook,
    program: &'static str,
) -> Result<FdLink, LoadError> {
    let prog_err = |source| classify(hook, source);
    let prog = ebpf
        .program_mut(program)
        .ok_or(LoadError::Missing(program))?;
    let link: FdLink = match hook.attach {
        Attach::BtfTracePoint(tp) => {
            let p: &mut BtfTracePoint = prog.try_into().map_err(prog_err)?;
            p.load(tp, btf).map_err(prog_err)?;
            let id = p.attach().map_err(prog_err)?;
            p.take_link(id).map_err(prog_err)?.into()
        }
        Attach::FEntry(f) => {
            let p: &mut FEntry = prog.try_into().map_err(prog_err)?;
            p.load(f, btf).map_err(prog_err)?;
            let id = p.attach().map_err(prog_err)?;
            p.take_link(id).map_err(prog_err)?.into()
        }
        Attach::FExit(f) => {
            let p: &mut FExit = prog.try_into().map_err(prog_err)?;
            p.load(f, btf).map_err(prog_err)?;
            let id = p.attach().map_err(prog_err)?;
            p.take_link(id).map_err(prog_err)?.into()
        }
        Attach::Lsm(name) => {
            let p: &mut Lsm = prog.try_into().map_err(prog_err)?;
            p.load(name, btf).map_err(prog_err)?;
            let id = p.attach().map_err(prog_err)?;
            p.take_link(id).map_err(prog_err)?.into()
        }
        // aya 0.16 attaches both cgroup kinds with `bpf_link_create` on
        // 5.7+ (`programs/cgroup_sock_addr.rs`, `programs/cgroup_skb.rs`),
        // so the link converts to an `FdLink` and pins like the others.
        // The mode is passed as the link-create flags, which must be zero:
        // `AllowMultiple` failed `bpf_link_create` on 5.14 (alma9). A link
        // is multi-attach whatever the flags.
        Attach::CgroupSockAddr => {
            let cgroup = fs::File::open(NET_CGROUP)?;
            let p: &mut CgroupSockAddr = prog.try_into().map_err(prog_err)?;
            p.load().map_err(prog_err)?;
            let id = p
                .attach(cgroup, CgroupAttachMode::Single)
                .map_err(prog_err)?;
            let link = p.take_link(id).map_err(prog_err)?;
            FdLink::try_from(link).map_err(|e| prog_err(e.into()))?
        }
        Attach::CgroupSkb => {
            let cgroup = fs::File::open(NET_CGROUP)?;
            let p: &mut CgroupSkb = prog.try_into().map_err(prog_err)?;
            p.load().map_err(prog_err)?;
            let id = p
                .attach(
                    cgroup,
                    CgroupSkbAttachType::Ingress,
                    CgroupAttachMode::Single,
                )
                .map_err(prog_err)?;
            let link = p.take_link(id).map_err(prog_err)?;
            FdLink::try_from(link).map_err(|e| prog_err(e.into()))?
        }
    };
    log_verifier_count(prog, hook.name);
    Ok(link)
}

/// Logs the program's size after verification at INFO, as
/// `verifier <hook>: <n> insns verified, <m> insns translated`. The
/// verified count needs 5.16+ (`None`, printed `n/a`, on alma9's 5.14).
fn log_verifier_count(prog: &aya::programs::Program, hook: &str) {
    match prog.info() {
        Ok(info) => {
            let show = |v: Option<u32>| v.map_or_else(|| "n/a".to_string(), |n| n.to_string());
            log::info!(
                "verifier {hook}: {} insns verified, {} insns translated",
                show(info.verified_instruction_count()),
                show(info.size_translated().map(|b| b / 8)),
            );
        }
        Err(e) => log::info!("verifier {hook}: program info unavailable: {e}"),
    }
}

/// Every `BPF_PROG_LOAD` failure is reported as a verifier rejection, even
/// when the cause is EPERM or E2BIG with an empty log; the tail then says
/// `(empty verifier log)`. Attach and type errors stay `Program`.
fn classify(hook: &Hook, e: ProgramError) -> LoadError {
    match e {
        ProgramError::LoadError { verifier_log, .. } => LoadError::Verifier {
            program: hook.name.to_string(),
            log_tail: log_tail(&verifier_log.to_string()),
        },
        source => LoadError::Program {
            hook: hook.name.to_string(),
            source,
        },
    }
}

/// The last three non-empty verifier log lines, joined with ` | `.
/// The kernel's trailing statistics lines (`processed N insns ...`, `stack
/// depth ...`, ...) are skipped; they never say why a program was rejected.
fn log_tail(log: &str) -> String {
    const STATS: &[&str] = &[
        "processed ",
        "insns processed",
        "stack depth",
        "verification time",
    ];
    let lines: Vec<&str> = log
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !STATS.iter().any(|s| l.starts_with(s)))
        .collect();
    let tail = lines[lines.len().saturating_sub(3)..].join(" | ");
    if tail.is_empty() {
        "(empty verifier log)".to_string()
    } else {
        tail
    }
}

/// Pins every new link to `links_new/<hook>`, then swaps it in: `links` ->
/// `links_old`, `links_new` -> `links`, and removes `links_old`. Both link
/// sets stay attached until the last step, so there is no gap; a crash in
/// between leaves `links_new` or `links_old`, which the next start or the
/// watchdog removes.
pub fn adopt_or_replace(pins: &PinLayout, new: &mut Loaded) -> io::Result<()> {
    let (cur, staged, old) = (pins.links(), pins.links_new(), pins.links_old());
    remove_dir_if_exists(&staged)?;
    remove_dir_if_exists(&old)?;
    fs::create_dir_all(&staged)?;
    for (hook, link) in new.unpinned.drain(..) {
        let pinned = link.pin(staged.join(hook)).map_err(io::Error::other)?;
        // Keep the fd; the pin path is renamed below, so PinnedLink's own
        // path would go stale.
        new.pinned.push((hook, FdLink::from(pinned)));
    }
    if cur.exists() {
        fs::rename(&cur, &old)?;
    }
    fs::rename(&staged, &cur)?;
    remove_dir_if_exists(&old)
}

/// Removes the pin directories in `dirs`, in order, and logs each one it
/// cannot remove. Whether any was there.
pub(crate) fn remove_pin_dirs(dirs: &[PathBuf]) -> bool {
    let mut any = false;
    for dir in dirs.iter().filter(|d| d.exists()) {
        any = true;
        if let Err(e) = remove_dir_if_exists(dir) {
            log::error!("removing {}: {e}", dir.display());
        }
    }
    any
}

pub(crate) fn remove_dir_if_exists(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// What decides whether the launch guard can read argv on this host
/// (W1 Task 9).
#[derive(Debug, Clone, Default)]
pub struct GuardFacts {
    /// `/proc/kallsyms`, if it could be read.
    pub kallsyms: Option<String>,
    /// `la57` in `/proc/cpuinfo` flags: 5-level paging, which the page walk
    /// does not handle.
    pub la57: bool,
    /// `sme` or `sev` in `/proc/cpuinfo` flags: the direct map may be
    /// encrypted, so a read through it is not the page's contents.
    pub mem_encrypt: bool,
    /// The test switch that withholds the guard.
    pub withheld: bool,
}

/// Whether this kernel lets a cgroup `sock_addr` program read the calling
/// task's storage. If that cannot be told, the network programs read
/// `LINEAGE_BY_TGID` alone, as they must on the older kernels.
fn net_reads_task_storage() -> bool {
    use aya::programs::ProgramType;
    use aya::sys::{BpfHelper, is_helper_supported};
    [
        BpfHelper::BPF_FUNC_get_current_task_btf,
        BpfHelper::BPF_FUNC_task_storage_get,
    ]
    .into_iter()
    .all(|helper| {
        is_helper_supported(ProgramType::CgroupSockAddr, helper).unwrap_or_else(|e| {
            log::warn!("network programs do not read task storage: {e}");
            false
        })
    })
}

/// The address of `page_offset_base` when the guard can be armed, or why
/// it cannot.
pub fn guard_readiness(f: &GuardFacts) -> Result<u64, String> {
    if f.withheld {
        return Err("withheld by test switch".into());
    }
    if f.la57 {
        return Err("5-level paging".into());
    }
    if f.mem_encrypt {
        return Err("memory encryption active".into());
    }
    f.kallsyms
        .as_deref()
        .and_then(crate::kallsyms::page_offset_base)
        .ok_or_else(|| "page_offset_base not in /proc/kallsyms".into())
}

/// The facts [`guard_readiness`] reads, from this host.
pub fn host_guard_facts(withheld: bool) -> GuardFacts {
    let flags = trueroot_common::fsid::read_proc("cpuinfo").unwrap_or_default();
    let has = |w: &str| {
        flags
            .lines()
            .filter(|l| l.starts_with("flags"))
            .any(|l| l.split_ascii_whitespace().any(|x| x == w))
    };
    GuardFacts {
        kallsyms: trueroot_common::fsid::read_proc("kallsyms").ok(),
        la57: has("la57"),
        mem_encrypt: has("sme") || has("sev"),
        withheld,
    }
}

/// The inputs of the `launch_guard` status block.
pub struct GuardInputs<'a> {
    /// The policy's `[launch_guard]` mode; `None` without the table.
    pub policy_mode: Option<u32>,
    pub tier: Tier,
    /// `trueroot_guard` is attached.
    pub attached: bool,
    pub readiness: &'a Result<u64, String>,
    /// The load-time self-test: passed, failed, or not run (`None`).
    pub selftest: Option<bool>,
}

/// The `launch_guard` status block: armed, the policy's mode with argv
/// from `bprm_check_security`; otherwise audit from the exec-time read,
/// with the first reason that applies.
pub fn guard_status(i: &GuardInputs) -> Option<GuardStatus> {
    let policy_mode = i.policy_mode?;
    let reason = if i.tier != Tier::T2 {
        Some(format!("BPF-LSM not active (tier {})", i.tier))
    } else if !i.attached {
        Some("bprm_check_security not attached".to_string())
    } else if let Err(r) = i.readiness {
        Some(r.clone())
    } else if i.selftest == Some(false) {
        Some("self-test failed".to_string())
    } else {
        None
    };
    Some(match reason {
        None => GuardStatus {
            state: if policy_mode == trueroot_common::mode::ENFORCE {
                "enforce"
            } else {
                "audit"
            }
            .into(),
            argv_source: "bprm".into(),
            reason: None,
            selftest: selftest_word(i.selftest),
        },
        Some(r) => GuardStatus {
            state: "audit".into(),
            argv_source: "exec".into(),
            reason: Some(r),
            selftest: selftest_word(i.selftest),
        },
    })
}

/// The `self_protection` status block: `enforce` with enforcement on and
/// at least one of [`SELFPROT_HOOKS`] attached, `audit` attached with it
/// off, `partial` attached when `SELF_IDS` lacks some of the daemon's own
/// objects (`short`, [`SelfIds::reason`]), `off` below T2 or with none
/// attached; the last two with the reason.
pub fn selfprot_status(
    tier: Tier,
    attached: &[String],
    enforce_enabled: bool,
    short: Option<&str>,
) -> SelfProtStatus {
    let hooks: Vec<String> = attached
        .iter()
        .filter(|h| SELFPROT_HOOKS.contains(&h.as_str()))
        .cloned()
        .collect();
    let off = if tier != Tier::T2 {
        Some(format!("BPF-LSM not active (tier {tier})"))
    } else if hooks.is_empty() {
        Some("no self-protection hook attached".to_string())
    } else {
        None
    };
    let state = match (&off, short, enforce_enabled) {
        (Some(_), _, _) => "off",
        (None, Some(_), _) => "partial",
        (None, None, true) => "enforce",
        (None, None, false) => "audit",
    };
    SelfProtStatus {
        state: state.into(),
        hooks: if off.is_some() { Vec::new() } else { hooks },
        reason: off.or(short.map(Into::into)),
    }
}

/// The time [`write_self_ids`] gives the kernel to free the old links.
const OLD_LINKS_GONE: Duration = Duration::from_secs(2);

/// The `wait` of [`self_ids::sync`]: a moment each time, false once `at_most`
/// has gone by since this call. Beats the heartbeat, since the main loop does
/// not do so yet.
fn old_links_wait(at_most: Duration, beat: impl Fn()) -> impl FnMut() -> bool {
    let start = Instant::now();
    move || {
        std::thread::sleep(Duration::from_millis(10));
        beat();
        let time_left = start.elapsed() < at_most;
        if !time_left {
            log::warn!(
                "self-protection: links of the last daemon are still there \
                 {at_most:?} after their pins went"
            );
        }
        time_left
    }
}

/// Writes the ids of the daemon's maps (read through their pins under
/// `pins.maps()`), programs and links, and the device of the bpffs holding
/// the pins ([`pin_fs_id`]), into `SELF_IDS`, and deletes every other key
/// ([`crate::self_ids::sync`] has the order). Call after
/// [`adopt_or_replace`]: the links are final then. A [`Loaded::repin`] pins
/// the same links again, so their ids do not change.
pub fn write_self_ids(l: &mut Loaded, pins: &PinLayout) -> SelfIds {
    let mut out = SelfIds::default();
    // Links before programs: only an fd of a link can detach a program.
    let mut want: Vec<(SelfId, String)> = Vec::new();
    let mut add = |kind: u32, what: String, id: Result<u32, String>| match id {
        Ok(id) => want.push((SelfId { kind, id }, what)),
        Err(e) => out.missing.push(format!("{what}: {e}")),
    };
    for (kind, what, id) in map_ids(pins) {
        add(kind, what, id);
    }
    let links = l.pinned.iter().chain(&l.unpinned);
    for (hook, link) in links
        .map(|(hook, link)| (*hook, link))
        .chain(l.test_links.iter().map(|link| ("(test)", link)))
    {
        let id = link.info().map(|i| i.id()).map_err(|e| e.to_string());
        add(self_kind::LINK, format!("link {hook}"), id);
    }
    for (name, prog) in l.ebpf.programs() {
        match prog.info() {
            Err(ProgramError::NotLoaded) => {}
            r => {
                let id = r.map(|i| i.id()).map_err(|e| e.to_string());
                add(self_kind::PROG, format!("program {name}"), id);
            }
        }
    }
    let ids: Vec<SelfId> = want.iter().map(|(id, _)| *id).collect();
    let refused = match self_id_rows(&mut l.ebpf) {
        Ok(mut rows) => {
            let start = Instant::now();
            let wait = old_links_wait(OLD_LINKS_GONE, || drop(l.heartbeat.beat()));
            let refused = self_ids::sync(&mut rows, &ids, bpf_object_exists, wait);
            log::info!("self-protection: SELF_IDS took {:?}", start.elapsed());
            refused
        }
        Err(e) => ids.iter().map(|id| (*id, e.clone())).collect(),
    };
    out.written = ids.len() - refused.len();
    for (id, e) in refused {
        let what = want.iter().find(|(w, _)| *w == id).map(|(_, what)| what);
        out.missing.extend(what.map(|what| format!("{what}: {e}")));
    }
    out
}

fn self_id_rows(ebpf: &mut Ebpf) -> Result<SelfIdRows<'_>, String> {
    let map = ebpf.map_mut(maps::SELF_IDS).ok_or("no SELF_IDS")?;
    SelfIdRows::try_from(map).map_err(|e| e.to_string())
}

/// The kind, name and id of each pinned map and of the bpffs they are on.
fn map_ids(pins: &PinLayout) -> Vec<(u32, String, Result<u32, String>)> {
    let map = |name: &&str| {
        let id = pinned_id(&pins.maps().join(name), "map_id:");
        let id = id.ok_or_else(|| "its pin cannot be read".to_string());
        (self_kind::MAP, format!("map {name}"), id)
    };
    let fs = pin_fs_id(&pins.root).ok_or_else(|| "its device cannot be read".to_string());
    let fs = (self_kind::BPFFS, "the pins' bpffs".into(), fs);
    maps::ALL.iter().map(map).chain([fs]).collect()
}

/// The rows of the maps, before anything is attached ([`self_ids::begin`]).
fn guard_maps(ebpf: &mut Ebpf, pins: &PinLayout) {
    let (ids, unread) = readable(map_ids(pins));
    log_unread(&unread);
    let refused =
        self_id_rows(ebpf).map(|mut rows| self_ids::begin(&mut rows, &ids, bpf_object_exists));
    log_not_yet(refused);
}

/// The row of an object just made: a tagged lineage must not get it by id
/// while the rest loads. What fails here is tried again, and reported, by
/// [`write_self_ids`].
fn guard_now(ebpf: &mut Ebpf, kind: u32, what: String, id: Result<u32, String>) {
    let (ids, unread) = readable(vec![(kind, what, id)]);
    log_unread(&unread);
    let loaded = ebpf.programs();
    let own = own_programs(loaded.filter_map(|(name, p)| Some((name, p.info().ok()?.id()))));
    let refused = self_id_rows(ebpf).map(|mut rows| self_ids::add(&mut rows, &ids, &own));
    log_not_yet(refused);
}

/// The ids of the daemon's own programs, given with their names, in the order
/// in which they keep their rows ([`self_ids::add`]). The core programs come
/// first: an fd of a tracepoint program, as most of them are, can attach it a
/// second time, and every record then comes twice. One of an LSM or fentry
/// program, as the marking program is, cannot. Among equals the one loaded
/// first comes first.
fn own_programs<'a>(loaded: impl Iterator<Item = (&'a str, u32)>) -> Vec<u32> {
    let core = |name: &str| CORE.iter().any(|h| h.program == name);
    let mut own: Vec<(bool, u32)> = loaded.map(|(name, id)| (!core(name), id)).collect();
    own.sort_unstable();
    own.into_iter().map(|(_, id)| id).collect()
}

/// The ids that could be read, and a line for each that could not.
fn readable(ids: Vec<(u32, String, Result<u32, String>)>) -> (Vec<SelfId>, Vec<String>) {
    let (mut read, mut unread) = (Vec::new(), Vec::new());
    for (kind, what, id) in ids {
        match id {
            Ok(id) => read.push(SelfId { kind, id }),
            Err(e) => unread.push(format!("{what}: {e}")),
        }
    }
    (read, unread)
}

fn log_unread(unread: &[String]) {
    for what in unread {
        log::warn!("self-protection: not in SELF_IDS yet: {what}");
    }
}

fn log_not_yet(refused: Result<Vec<(SelfId, String)>, String>) {
    match refused {
        Ok(refused) => {
            for (id, e) in refused {
                log::warn!("self-protection: {id:?} not in SELF_IDS yet: {e}");
            }
        }
        Err(e) => log::warn!("self-protection: SELF_IDS not written yet: {e}"),
    }
}

type SelfIdRows<'a> = aya::maps::HashMap<&'a mut MapData, SelfId, u8>;

impl self_ids::Rows for SelfIdRows<'_> {
    fn keys(&self) -> Vec<SelfId> {
        aya::maps::HashMap::keys(self)
            .filter_map(Result::ok)
            .collect()
    }

    fn insert(&mut self, id: SelfId) -> io::Result<()> {
        aya::maps::HashMap::insert(self, &id, &1, 0).map_err(|e| match e {
            // Its text leaves the errno out.
            MapError::SyscallError(e) => e.io_error,
            e => io::Error::other(e),
        })
    }

    fn remove(&mut self, id: SelfId) {
        let _ = aya::maps::HashMap::remove(self, &id);
    }
}

/// Whether the map, program or link still exists. Asks for the first id
/// after the one before it, which opens no fd. A kernel that does not say
/// counts as yes.
fn bpf_object_exists(o: SelfId) -> bool {
    let cmd = match o.kind {
        self_kind::PROG => BPF_PROG_GET_NEXT_ID,
        self_kind::MAP => BPF_MAP_GET_NEXT_ID,
        self_kind::LINK => BPF_LINK_GET_NEXT_ID,
        _ => return false,
    };
    // The kernel writes `next_id`.
    let mut attr = GetFdByIdAttr {
        id: o.id.saturating_sub(1),
        next_id: 0,
        open_flags: 0,
    };
    match bpf_mut(cmd, &mut attr) {
        Ok(_) => attr.next_id == o.id,
        Err(e) => e.raw_os_error() != Some(libc::ENOENT),
    }
}

/// The `SELF_IDS` entry of the bpffs holding `root`: its superblock's
/// kernel `s_dev` ([`trueroot_common::fsid::kernel_dev_for`]), which the
/// mount guards compare against. None when `root` cannot be read.
fn pin_fs_id(root: &Path) -> Option<u32> {
    let dev = trueroot_common::fsid::kernel_dev_for(root).ok()?;
    u32::try_from(dev).ok()
}

/// Tells the kernel which process is the daemon. Its cgroups come before its
/// tgid, from which on a move updates them in the kernel. The guard also
/// recognises the self-test's helper, our child, by its parent's tgid.
fn write_identity(ebpf: &mut Ebpf) -> Result<(), LoadError> {
    let tgid = u64::from(std::process::id());
    level_cgroups(crate::cgroup::own_ids, |ids| {
        let mut ids = ids.iter().copied();
        for level in 0..DAEMON_CGROUP_LEVELS {
            set_slot(ebpf, maps::DAEMON_CGROUP, level, ids.next().unwrap_or(0))?;
        }
        set_config(ebpf, config_idx::DAEMON_TGID, tgid)
    })?;
    // Also when its cgroups could not be read.
    set_config(ebpf, config_idx::DAEMON_TGID, tgid)
}

/// Writes the daemon's cgroups until they are still the same after that: a
/// move meanwhile was before the kernel knew the daemon, or its update is
/// written over. When they cannot be read, what the kernel has stays. Each
/// further turn takes another move, so this many mean that something moves
/// the daemon all the time.
fn level_cgroups(
    mut own: impl FnMut() -> io::Result<Vec<u64>>,
    mut write: impl FnMut(&[u64]) -> Result<(), LoadError>,
) -> Result<(), LoadError> {
    const TURNS: u32 = 100;
    let mut written = None;
    for _ in 0..TURNS {
        let now = match own() {
            Ok(now) => now,
            Err(e) => {
                log::warn!(
                    "the daemon's cgroups cannot be read, so the guard may not know them: {e}"
                );
                return Ok(());
            }
        };
        if written.as_ref() == Some(&now) {
            return Ok(());
        }
        write(&now)?;
        written = Some(now);
    }
    log::warn!(
        "the daemon was moved to another cgroup {TURNS} times in a row, so the guard may not \
         know its cgroups"
    );
    Ok(())
}

/// Zeroes `CONFIG[DAEMON_TGID]` at a clean exit: the links stay attached,
/// and a process that later gets this pid must not inherit the daemon's
/// protection. Once the policy runtime has taken `CONFIG` out of the object
/// (`AyaBackend::take`), the pin is the handle left: the same kernel map.
pub fn clear_daemon_tgid(l: &mut Loaded, pins: &PinLayout) -> Result<(), LoadError> {
    if l.ebpf.map(maps::CONFIG).is_some() {
        return set_config(&mut l.ebpf, config_idx::DAEMON_TGID, 0);
    }
    let map_err = |source| LoadError::Map {
        name: maps::CONFIG,
        source,
    };
    let data = MapData::from_pin(pins.maps().join(maps::CONFIG)).map_err(map_err)?;
    let mut config: Array<_, u64> =
        Array::try_from(aya::maps::Map::Array(data)).map_err(map_err)?;
    config.set(config_idx::DAEMON_TGID, &0, 0).map_err(map_err)
}

fn selftest_word(s: Option<bool>) -> Option<String> {
    s.map(|ok| if ok { "passed" } else { "failed" }.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A move after the cgroups were read: the kernel writes the new one, and
    /// the daemon the old one over it.
    #[test]
    fn a_move_while_the_cgroups_are_written_is_followed() {
        let (at, slot) = (std::cell::Cell::new(1), std::cell::Cell::new(0));
        let mut to = vec![3, 2];
        let own = || Ok(vec![at.get()]);
        level_cgroups(own, |ids| {
            if let Some(next) = to.pop() {
                at.set(next);
                slot.set(next);
            }
            slot.set(ids[0]);
            Ok(())
        })
        .unwrap();
        assert_eq!((at.get(), slot.get()), (3, 3));
    }

    #[test]
    fn a_daemon_that_is_moved_all_the_time_still_starts() {
        let mut moves = 0;
        let own = || {
            moves += 1;
            assert!(moves <= 1000, "still at it");
            Ok(vec![moves])
        };
        level_cgroups(own, |_| Ok(())).unwrap();
    }

    #[test]
    fn cgroups_that_cannot_be_read_leave_what_is_there() {
        let own = || Err(io::Error::from_raw_os_error(libc::EMFILE));
        level_cgroups(own, |ids| panic!("{ids:?} written")).unwrap();
    }

    #[test]
    fn every_trampoline_site_has_those_of_all_hooks_and_the_exec_count() {
        let every = every_trampoline_site();
        let names: Vec<String> = all_hooks().map(|h| h.name.to_owned()).collect();
        for site in trampoline_sites(&names) {
            assert!(every.contains(&site), "{site}");
        }
        for site in XOK_FUNCS {
            assert!(every.iter().any(|s| s == site), "{site}");
        }
        for tracepoint in ["sched_process_exec", "connect4"] {
            assert!(!every.iter().any(|s| s == tracepoint), "{tracepoint}");
        }
        let mut once = every.clone();
        once.sort();
        once.dedup();
        assert_eq!(once.len(), every.len());
    }

    /// Item 8 E: the functions the kernel lists in `enabled_functions` for
    /// the attached hooks. An LSM hook sits on `bpf_lsm_<hook>` whatever
    /// its own name, an fentry on its function; a tracepoint or cgroup
    /// program has no trampoline site.
    #[test]
    fn trampoline_sites_of_attached_hooks() {
        let attached: Vec<String> = [
            "security_bprm_check",
            "sched_process_exec",
            "file_open",
            "exec_target",
            "bprm_check_security",
            "cgroup_skb_ingress",
            "no_such_hook",
        ]
        .map(String::from)
        .into();
        assert_eq!(
            trampoline_sites(&attached),
            [
                "security_bprm_check",
                "bpf_lsm_file_open",
                "bpf_lsm_bprm_check_security"
            ]
        );
        assert!(trampoline_sites(&[]).is_empty());
    }

    /// A hook's name is its pin name, so it names one hook: the lookup by
    /// name in [`trampoline_sites`] cannot pick another table's entry.
    #[test]
    fn hook_names_are_unique_across_tables() {
        let mut seen = std::collections::BTreeMap::new();
        for h in all_hooks() {
            let attach = format!("{:?}", h.attach);
            let first = seen.entry(h.name).or_insert_with(|| attach.clone());
            assert_eq!(*first, attach, "{}", h.name);
        }
    }

    const HELD: &[(&str, u32)] = &[("file_open", 7), ("sched_process_exec", 8)];

    /// Stands in for `BPF_OBJ_GET` on a host without bpffs: a regular file
    /// whose content is a number is "a pinned link with that id".
    fn fake_pinned_id(p: &Path) -> Option<u32> {
        let m = fs::symlink_metadata(p).ok()?;
        if !m.is_file() {
            return None;
        }
        fs::read_to_string(p).ok()?.trim().parse().ok()
    }

    fn pins_ok(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        for (hook, id) in HELD {
            fs::write(dir.join(hook), id.to_string()).unwrap();
        }
    }

    #[test]
    fn classify_intact_pins_is_quiet() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("links");
        pins_ok(&dir);
        assert_eq!(classify_link_pins(&dir, HELD, fake_pinned_id), []);
    }

    /// The defect: 0.1.0-rc.3 does not know `RECOVER_WORK` and leaves its pin
    /// without a row in `SELF_IDS`, so anyone could write to it until the next
    /// upgrade takes the pin again. A normal restart keeps the maps: a new one
    /// starts without a row.
    #[test]
    fn a_work_map_that_was_not_guarded_is_not_taken_again() {
        let t = tempfile::tempdir().unwrap();
        let left = |unguarded: &[&str]| {
            for m in maps::ALL {
                fs::write(t.path().join(m), "").unwrap();
            }
            drop_unguarded_work_maps(t.path(), |pin| !unguarded.iter().any(|m| pin.ends_with(m)))
                .unwrap();
            let mut gone = maps::ALL.to_vec();
            gone.retain(|m| !t.path().join(m).exists());
            gone
        };
        assert_eq!(left(&[]), [""; 0], "a normal restart");
        assert_eq!(left(&["RECOVER_WORK"]), ["RECOVER_WORK"], "after rc.3");
        // The others may hold state that has to survive.
        let work = ["EXEC_EARLY", "EXEC_WORK", "ARGV_WORK", "RECOVER_WORK"];
        assert_eq!(left(maps::ALL), work);
        assert_eq!(left(&work[..2]), work[..2], "after rc.4");

        // The first start: no pin, or not even the directory.
        fs::remove_file(t.path().join("ARGV_WORK")).ok();
        drop_unguarded_work_maps(t.path(), |_| false).unwrap();
        drop_unguarded_work_maps(&t.path().join("none"), |_| false).unwrap();
    }

    #[test]
    fn classify_removed_pin_and_removed_dir() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("links");
        pins_ok(&dir);
        fs::remove_file(dir.join("file_open")).unwrap();
        assert_eq!(
            classify_link_pins(&dir, HELD, fake_pinned_id),
            [("file_open", Tamper::LinksRemoved)]
        );
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            classify_link_pins(&dir, HELD, fake_pinned_id),
            [
                ("file_open", Tamper::LinksRemoved),
                ("sched_process_exec", Tamper::LinksRemoved)
            ]
        );
    }

    /// Present but not the daemon's link: another link's id, a symlink
    /// (even to the right link), a directory, or anything `BPF_OBJ_GET`
    /// cannot open.
    #[test]
    fn classify_impostors_as_replaced() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("links");
        let replaced = |hook| vec![(hook, Tamper::LinksReplaced)];

        pins_ok(&dir);
        fs::write(dir.join("file_open"), "99").unwrap();
        assert_eq!(
            classify_link_pins(&dir, HELD, fake_pinned_id),
            replaced("file_open")
        );

        pins_ok(&dir);
        fs::write(dir.join("file_open"), "not a link").unwrap();
        assert_eq!(
            classify_link_pins(&dir, HELD, fake_pinned_id),
            replaced("file_open")
        );

        pins_ok(&dir);
        fs::write(t.path().join("real"), "7").unwrap();
        fs::remove_file(dir.join("file_open")).unwrap();
        std::os::unix::fs::symlink(t.path().join("real"), dir.join("file_open")).unwrap();
        assert_eq!(
            classify_link_pins(&dir, HELD, |p| fs::read_to_string(p)
                .ok()?
                .trim()
                .parse()
                .ok()),
            replaced("file_open")
        );

        fs::remove_file(dir.join("file_open")).unwrap();
        fs::create_dir(dir.join("file_open")).unwrap();
        assert_eq!(
            classify_link_pins(&dir, HELD, fake_pinned_id),
            replaced("file_open")
        );
    }

    #[test]
    fn classify_links_dir_replaced_by_a_non_directory() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("links");
        fs::write(&dir, "").unwrap();
        let all = vec![
            ("file_open", Tamper::LinksReplaced),
            ("sched_process_exec", Tamper::LinksReplaced),
        ];
        assert_eq!(classify_link_pins(&dir, HELD, fake_pinned_id), all);
        fs::remove_file(&dir).unwrap();
        fs::create_dir(t.path().join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(t.path().join("elsewhere"), &dir).unwrap();
        assert_eq!(classify_link_pins(&dir, HELD, fake_pinned_id), all);
    }

    #[test]
    fn remove_pin_dirs_takes_all_and_can_run_again() {
        let t = tempfile::tempdir().unwrap();
        let p = PinLayout {
            root: t.path().join("trueroot"),
        };
        assert!(!remove_pin_dirs(&p.dirs()), "nothing was pinned");

        let pin_all = || {
            for d in p.dirs() {
                fs::create_dir_all(&d).unwrap();
                fs::write(d.join("pin"), "").unwrap();
            }
        };
        pin_all();
        assert!(remove_pin_dirs(&p.dirs()));
        assert_eq!(fs::read_dir(&p.root).unwrap().count(), 0);
        assert!(!remove_pin_dirs(&p.dirs()), "removed twice");

        // Only the maps left, as after a watchdog pass.
        fs::create_dir_all(p.maps()).unwrap();
        assert!(remove_pin_dirs(&p.dirs()));
        assert!(!p.maps().exists());

        // One that cannot be removed does not keep the others.
        pin_all();
        fs::remove_dir_all(p.links()).unwrap();
        fs::write(p.links(), "not a directory").unwrap();
        assert!(remove_pin_dirs(&p.dirs()));
        assert!(!p.maps().exists());

        // At any other Tx the maps stay.
        fs::remove_file(p.links()).unwrap();
        pin_all();
        assert!(remove_pin_dirs(&p.link_dirs()));
        assert!(p.maps().join("pin").exists() && !p.links().exists());
    }

    #[test]
    fn an_interrupted_program_load_is_retried() {
        let run = |errors: &[i32]| {
            let mut calls = 0;
            let r = retry_eagain(|| {
                calls += 1;
                match errors.get(calls - 1) {
                    Some(&e) => Err(io::Error::from_raw_os_error(e)),
                    None => Ok(()),
                }
            });
            (r.map_err(|e| e.raw_os_error().unwrap()), calls)
        };
        assert_eq!(run(&[]), (Ok(()), 1));
        assert_eq!(run(&[libc::EAGAIN; 4]), (Ok(()), 5));
        assert_eq!(run(&[libc::EAGAIN; 9]), (Err(libc::EAGAIN), 5));
        assert_eq!(run(&[libc::EPERM]), (Err(libc::EPERM), 1));
    }

    #[test]
    fn pin_layout_paths() {
        let p = PinLayout::default();
        assert_eq!(p.maps(), Path::new("/sys/fs/bpf/trueroot/maps"));
        assert_eq!(p.links(), Path::new("/sys/fs/bpf/trueroot/links"));
        // bpffs rejects any name with a dot (EPERM), so no pin name may have one.
        for d in p.link_dirs().iter().chain([&p.maps()]) {
            let name = d.file_name().unwrap().to_str().unwrap();
            assert!(!name.contains('.'), "{name}");
        }
        for name in trueroot_common::maps::ALL.iter().chain(
            CORE.iter()
                .chain(LSM)
                .chain(AUDIT)
                .chain(FIM)
                .chain(CLOSE_OBSERVERS)
                .map(|h| &h.name),
        ) {
            assert!(!name.contains('.'), "{name}");
        }
    }

    #[test]
    fn log_tail_keeps_last_three_lines() {
        assert_eq!(log_tail("a\n\nb\nc\nd\n"), "b | c | d");
        assert_eq!(log_tail("only"), "only");
        assert_eq!(log_tail("\n \n"), "(empty verifier log)");
    }

    #[test]
    fn log_tail_skips_verifier_statistics() {
        // The trailing statistics lines seen on Fedora 7.2 for `loop {}`.
        let log = "0: R1=ctx() R10=fp0\n0: (05) goto pc-1\ninfinite loop detected at insn 0\n\
                   stack depth 0 max 0\ninsns processed 9\n\
                   processed 9 insns (limit 1000000) max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0\n";
        assert_eq!(
            log_tail(log),
            "0: R1=ctx() R10=fp0 | 0: (05) goto pc-1 | infinite loop detected at insn 0"
        );
    }

    #[test]
    fn test_reject_swaps_only_the_named_hook() {
        let hooks: Vec<&str> = CORE
            .iter()
            .chain(LSM)
            .chain(
                OPTIONAL_LSM
                    .iter()
                    .flat_map(|g| g.hooks.iter().chain(g.twins)),
            )
            .chain(NET)
            .chain(FIM)
            .chain(CLOSE_OBSERVERS)
            .filter(|h| h.test_reject.is_some())
            .map(|h| h.name)
            .chain([CLOSE_OBSERVER_REJECT, XOK_FUNCS[0]])
            .collect();
        assert_eq!(hooks, TEST_REJECT_HOOKS);
        for (h, _) in XOK {
            assert_eq!(
                h.test_reject.is_some(),
                h.name == XOK_FUNCS[0],
                "{}",
                h.name
            );
        }
        for h in CORE
            .iter()
            .chain(LSM)
            .chain(AUDIT)
            .chain(NET)
            .chain(FIM)
            .chain(CLOSE_OBSERVERS)
        {
            assert_eq!(h.program_for(None), h.program);
            assert_eq!(h.program_for(Some("other")), h.program);
            match h.test_reject {
                Some(t) => {
                    assert_eq!(h.program_for(Some(h.name)), t);
                    assert_ne!(t, h.program);
                }
                None => assert_eq!(h.program_for(Some(h.name)), h.program),
            }
        }
    }

    const OPT_A: Hook = Hook {
        name: "opt_a",
        program: "trueroot_opt_a",
        attach: Attach::Lsm("inode_create"),
        test_reject: None,
    };
    const OPT_B: Hook = Hook {
        name: "opt_b",
        program: "trueroot_opt_b",
        attach: Attach::Lsm("inode_rename"),
        test_reject: None,
    };
    const OPT_C: Hook = Hook {
        name: "opt_c",
        program: "trueroot_opt_c",
        attach: Attach::Lsm("file_release"),
        test_reject: None,
    };
    const TWIN_A: Hook = Hook {
        name: "security_opt_a",
        program: "trueroot_opt_af",
        attach: Attach::FEntry("security_inode_create"),
        test_reject: None,
    };
    const TWIN_B: Hook = Hook {
        name: "security_opt_b",
        program: "trueroot_opt_bf",
        attach: Attach::FEntry("security_inode_rename"),
        test_reject: None,
    };
    const GROUPS: &[OptionalLsm] = &[
        OptionalLsm {
            name: "first",
            requires: &["ARG_OPT_DENTRY", "ARG_OPT_MODE"],
            hooks: &[OPT_A, OPT_B],
            twins: &[TWIN_A, TWIN_B],
            twin_requires: &["ARG_SEC_OPT_DENTRY"],
        },
        OptionalLsm {
            name: "second",
            requires: &[],
            hooks: &[OPT_C],
            twins: &[],
            twin_requires: &[],
        },
    ];

    /// Decision 3 (owner ruling 2026-12-01, third round, item 3): a hook's
    /// fentry twin attaches wherever its LSM program is not attached: for
    /// every hook below T2, and at T2 for a hook whose program failed.
    #[test]
    fn twins_attach_below_t2_and_for_a_failed_hook_at_t2() {
        let names = |t: &Twins<'_>| t.attach.iter().map(|h| h.name).collect::<Vec<_>>();

        let all = ["file_open", "opt_a", "opt_b", "opt_c"];
        let t = twins_of(GROUPS, Tier::T2, &all, &[]);
        assert!(t.attach.is_empty() && t.skipped.is_empty());

        let t = twins_of(GROUPS, Tier::T2, &["file_open", "opt_a", "opt_c"], &[]);
        assert_eq!(names(&t), ["security_opt_b"]);
        // A hook with no twin has none to attach.
        let t = twins_of(GROUPS, Tier::T2, &["file_open", "opt_a", "opt_b"], &[]);
        assert!(t.attach.is_empty() && t.skipped.is_empty());

        for tier in [Tier::T1, Tier::T0] {
            let t = twins_of(GROUPS, tier, &[], &[]);
            assert_eq!(names(&t), ["security_opt_a", "security_opt_b"], "{tier}");
            assert!(t.skipped.is_empty());
        }
        let t = twins_of(GROUPS, Tier::Tx, &[], &[]);
        assert!(t.attach.is_empty() && t.skipped.is_empty());

        // The twins read their own globals (`twin_requires`): with one of
        // those unresolved the group attaches no twin, and says so per
        // twin.
        let unresolved = [(
            "ARG_SEC_OPT_DENTRY",
            "ARG_SEC_OPT_DENTRY: no such parameter".to_string(),
        )];
        for tier in [Tier::T2, Tier::T1] {
            let t = twins_of(GROUPS, tier, &["file_open", "opt_c"], &unresolved);
            assert!(t.attach.is_empty(), "{tier}");
            let skipped: Vec<&str> = t.skipped.iter().map(|(n, _)| *n).collect();
            assert_eq!(skipped, ["security_opt_a", "security_opt_b"]);
            for (name, why) in &t.skipped {
                assert!(
                    why.contains(name) && why.contains("ARG_SEC_OPT_DENTRY"),
                    "{why}"
                );
            }
        }
        // A global only the LSM programs read does not cost the twins:
        // they are what records the hook the LSM program then lacks.
        let lsm_only = [("ARG_OPT_MODE", "ARG_OPT_MODE: why".to_string())];
        let t = twins_of(GROUPS, Tier::T2, &["file_open", "opt_c"], &lsm_only);
        assert_eq!(names(&t), ["security_opt_a", "security_opt_b"]);
        assert!(t.skipped.is_empty());

        // The real table, as `load_and_attach_with` asks it.
        let real = twins_needed(Tier::T1, &[], &[]);
        let want: usize = OPTIONAL_LSM.iter().map(|g| g.twins.len()).sum();
        assert_eq!(real.attach.len(), want);
    }

    /// The functions of a kernel's BTF that the ACL groups attach to.
    const ACL_FUNCS: [&str; 4] = [
        "bpf_lsm_inode_set_acl",
        "security_inode_set_acl",
        "bpf_lsm_inode_remove_acl",
        "security_inode_remove_acl",
    ];

    /// A start at `tier` on a kernel whose BTF has the functions `funcs` and
    /// does not resolve `unresolved`: what is attached and what is failed.
    fn start_on(
        tier: Tier,
        funcs: &[&str],
        unresolved: &[&'static str],
    ) -> (Vec<&'static str>, Vec<String>) {
        let absent = absent_groups(funcs.iter().copied());
        let mut unresolved: Vec<(&'static str, String)> = unresolved
            .iter()
            .map(|g| (*g, format!("{g}: why")))
            .collect();
        unresolved.retain(|(global, _)| !needed_only_by(&absent, global));
        let mut groups = OPTIONAL_LSM.to_vec();
        groups.retain(|g| !absent.iter().any(|a| a.name == g.name));
        let lsm = attach_lsm(tier, &groups, &unresolved, |_| Ok(()));
        let mut hooks = names(&lsm.attached);
        let mut twins = twins_needed(lsm.tier, &hooks, &unresolved);
        leave_out(&mut twins, &absent);
        hooks.extend(twins.attach.iter().map(|h| h.name));
        let mut failed = lsm.failed;
        failed.extend(twins.skipped.iter().map(|(name, _)| name.to_string()));
        (hooks, failed)
    }

    /// The argument positions of the ACL groups: none resolves on a kernel
    /// without the hooks.
    const ACL_ARGS: [&str; 6] = [
        "ARG_INODE_SET_ACL_DENTRY",
        "ARG_INODE_SET_ACL_RET",
        "ARG_SEC_INODE_SET_ACL_DENTRY",
        "ARG_INODE_REMOVE_ACL_DENTRY",
        "ARG_INODE_REMOVE_ACL_RET",
        "ARG_SEC_INODE_REMOVE_ACL_DENTRY",
    ];

    /// A kernel without the ACL hooks asks the xattr hooks: the groups are
    /// neither attached nor failed there, at any tier, so their absence
    /// degrades nothing.
    #[test]
    fn acl_hooks_a_kernel_does_not_have_are_not_failed() {
        for tier in [Tier::T2, Tier::T1, Tier::T0] {
            let (attached, failed) = start_on(tier, &["bpf_lsm_file_open"], &ACL_ARGS);
            assert_eq!(failed, [""; 0], "{tier}");
            assert!(!attached.iter().any(|h| h.contains("_acl")), "{attached:?}");
            let xattr = match tier {
                Tier::T2 => "inode_setxattr",
                _ => "security_inode_setxattr",
            };
            assert!(attached.contains(&xattr), "{tier}: {attached:?}");
        }
    }

    /// Where the kernel has the ACL hooks, the programs attach at T2 and
    /// the twins below it.
    #[test]
    fn acl_hooks_a_kernel_has_are_attached() {
        for (tier, want) in [
            (Tier::T2, ["inode_set_acl", "inode_remove_acl"]),
            (
                Tier::T1,
                ["security_inode_set_acl", "security_inode_remove_acl"],
            ),
        ] {
            let (attached, failed) = start_on(tier, &ACL_FUNCS, &[]);
            assert_eq!(failed, [""; 0], "{tier}");
            let acl: Vec<&str> = attached
                .into_iter()
                .filter(|h| h.contains("_acl"))
                .collect();
            assert_eq!(acl, want, "{tier}");
        }
    }

    /// A kernel that has the hooks with arguments the programs do not read
    /// records no ACL change, and says so.
    #[test]
    fn acl_hooks_with_another_prototype_are_failed() {
        let (attached, failed) = start_on(Tier::T2, &ACL_FUNCS, &ACL_ARGS);
        assert!(!attached.iter().any(|h| h.contains("_acl")), "{attached:?}");
        assert_eq!(
            failed,
            [
                "inode_set_acl",
                "inode_remove_acl",
                "security_inode_set_acl",
                "security_inode_remove_acl"
            ]
        );
    }

    /// Only a group listed as newer than the oldest supported kernel can be
    /// left out: any other missing hook is a failed one.
    #[test]
    fn only_newer_hooks_can_be_absent() {
        let absent: Vec<&str> = absent_groups(std::iter::empty())
            .iter()
            .map(|g| g.name)
            .collect();
        assert_eq!(absent, ["inode_set_acl", "inode_remove_acl"]);
    }

    /// Every twin stands for the hook at the same place in its group, under
    /// a different name (a hook's name is its link's pin name).
    #[test]
    fn twins_pair_with_their_hooks() {
        for group in OPTIONAL_LSM.iter().chain(GROUPS) {
            assert!(group.twins.len() <= group.hooks.len(), "{}", group.name);
            for (hook, twin) in group.hooks.iter().zip(group.twins) {
                assert_ne!(hook.name, twin.name);
                assert!(matches!(twin.attach, Attach::FEntry(_)), "{}", twin.name);
                // Only the inherit twin has a stand-in ([`test_reject_for`]).
                assert_eq!(
                    twin.test_reject.is_some(),
                    twin.name == INHERIT_TWIN,
                    "{}",
                    twin.name
                );
            }
        }
    }

    /// `--test-unresolve-offset`: one optional global is treated as if the
    /// kernel lacked it. A core offset cannot be withheld (the load would
    /// fail, which is not what the switch is for).
    #[test]
    fn unresolve_switch_marks_one_optional_offset_unresolved() {
        let fresh = || {
            (
                btf::Offsets {
                    values: vec![("OFF_TASK_PID", 8)],
                    unresolved: vec![],
                },
                btf::LsmArgs {
                    values: vec![("ARG_X", 1), ("ARG_Y", 2)],
                    unresolved: vec![],
                },
            )
        };
        let (mut offsets, mut args) = fresh();
        unresolve("ARG_X", &mut offsets, &mut args).unwrap();
        assert_eq!(args.values, [("ARG_X", btf::UNRESOLVED), ("ARG_Y", 2)]);
        assert_eq!(args.unresolved.len(), 1);
        let (global, why) = &args.unresolved[0];
        assert_eq!(*global, "ARG_X");
        assert!(
            why.contains("ARG_X") && why.contains("--test-unresolve-offset"),
            "{why}"
        );
        assert_eq!(offsets, fresh().0);

        // One its reader checks is withheld the same way.
        let (mut offsets, mut args) = fresh();
        offsets.values.push(("OFF_TASK_LOGINUID", 8));
        unresolve("OFF_TASK_LOGINUID", &mut offsets, &mut args).unwrap();
        assert_eq!(offsets.values[1], ("OFF_TASK_LOGINUID", btf::UNRESOLVED));
        assert_eq!(offsets.unresolved.len(), 1);

        for global in ["OFF_TASK_PID", "ARG_NOPE"] {
            let (mut offsets, mut args) = fresh();
            let e = unresolve(global, &mut offsets, &mut args).unwrap_err();
            assert!(e.to_string().contains(global), "{e}");
            assert_eq!((offsets, args), fresh());
        }
    }

    /// `attach_lsm` at T2 over `groups`, every offset resolved, with a fake
    /// attach that rejects the hooks in `reject`; also returns the hooks it
    /// tried, in order.
    fn fake_lsm(groups: &[OptionalLsm], reject: &[&str]) -> (LsmOutcome<()>, Vec<&'static str>) {
        fake_lsm_at(Tier::T2, groups, &[], reject)
    }

    fn fake_lsm_at(
        tier: Tier,
        groups: &[OptionalLsm],
        unresolved: &[(&'static str, String)],
        reject: &[&str],
    ) -> (LsmOutcome<()>, Vec<&'static str>) {
        let mut tried = Vec::new();
        let out = attach_lsm(tier, groups, unresolved, |hook| {
            tried.push(hook.name);
            if reject.contains(&hook.name) {
                Err(LoadError::Verifier {
                    program: hook.name.to_string(),
                    log_tail: "infinite loop detected at insn 0".to_string(),
                })
            } else {
                Ok(())
            }
        });
        (out, tried)
    }

    fn names<L>(attached: &[(&'static str, L)]) -> Vec<&'static str> {
        attached.iter().map(|(n, _)| *n).collect()
    }

    /// Rulings 2026-12-01, rulings 2 and 5: a failed program in an optional
    /// LSM group leaves the tier alone and is listed in `hooks_failed`; the
    /// hooks after it, in its group and the next, still attach.
    #[test]
    fn optional_lsm_failure_keeps_the_tier_and_lists_the_hook() {
        let (out, tried) = fake_lsm(GROUPS, &["opt_b"]);
        assert_eq!(tried, ["file_open", "opt_a", "opt_b", "opt_c"]);
        assert_eq!(out.tier, Tier::T2);
        assert_eq!(out.failed, ["opt_b"]);
        assert_eq!(names(&out.attached), ["file_open", "opt_a", "opt_c"]);
        assert_eq!(out.reasons.len(), 1, "{:?}", out.reasons);
        let r = &out.reasons[0];
        // `snapshot_from_status` finds a hook's reason by its name.
        assert!(r.contains("verifier rejected opt_b"), "{r}");
        assert!(r.contains("first"), "names the group: {r}");
        assert!(!r.contains("T1"), "no tier change claimed: {r}");
        // The reason is also kept by hook name, for an exact lookup.
        assert_eq!(out.hook_reasons, [("opt_b".to_string(), r.clone())]);
    }

    /// An optional offset the kernel lacks costs the groups that require
    /// it and nothing else: their programs are never loaded (they would
    /// read through the sentinel), each hook is listed as failed with a
    /// reason naming it and the offset, and the tier stays T2.
    #[test]
    fn unresolved_optional_offset_skips_the_groups_that_require_it() {
        let unresolved = [(
            "ARG_OPT_MODE",
            "ARG_OPT_MODE: file.f_mode not found in kernel BTF".to_string(),
        )];
        let (out, tried) = fake_lsm_at(Tier::T2, GROUPS, &unresolved, &[]);
        assert_eq!(tried, ["file_open", "opt_c"]);
        assert_eq!(out.tier, Tier::T2);
        assert_eq!(out.failed, ["opt_a", "opt_b"]);
        assert_eq!(names(&out.attached), ["file_open", "opt_c"]);
        assert_eq!(out.reasons.len(), 2, "{:?}", out.reasons);
        for (r, hook) in out.reasons.iter().zip(["opt_a", "opt_b"]) {
            // `snapshot_from_status` finds a hook's reason by its name.
            assert!(r.contains(hook), "{r}");
            assert!(r.contains("ARG_OPT_MODE"), "names the offset: {r}");
            assert!(r.contains("file.f_mode"), "names the member: {r}");
            assert!(!r.contains("T1"), "no tier change claimed: {r}");
        }
        let hooks: Vec<&str> = out.hook_reasons.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(hooks, ["opt_a", "opt_b"]);
        // An unresolved offset no group requires costs nothing.
        let other = [("ARG_OTHER", "why".to_string())];
        let (out, tried) = fake_lsm_at(Tier::T2, GROUPS, &other, &[]);
        assert_eq!(tried, ["file_open", "opt_a", "opt_b", "opt_c"]);
        assert!(out.failed.is_empty() && out.reasons.is_empty());
    }

    /// W2 Task 18: the `av` group is the `mmap_file` program alone. It
    /// loads only where the cookie's three offsets resolved and the hook's
    /// prototype is the one the program reads, has no fentry twin (below
    /// T2 nothing can refuse a mapping) and no reject stand-in.
    #[test]
    fn av_group_requires_its_offsets() {
        let av = OPTIONAL_LSM
            .iter()
            .find(|g| g.name == "av")
            .expect("an av group");
        assert_eq!(
            av.requires,
            [
                "OFF_INODE_CTIME_SEC",
                "OFF_INODE_CTIME_NSEC",
                "OFF_INODE_SIZE",
                "ARG_MMAP_FILE_PROT",
                "ARG_MMAP_FILE_RET",
            ]
        );
        assert!(av.twins.is_empty() && av.twin_requires.is_empty());
        let [hook] = av.hooks else {
            panic!("one hook: {}", av.hooks.len());
        };
        assert_eq!(
            (hook.name, hook.program, hook.test_reject),
            ("av_mmap_file", "trueroot_avmmap", None)
        );
        assert_eq!(hook.name, crate::av::kernel::AV_MMAP_HOOK);
        assert!(matches!(hook.attach, Attach::Lsm("mmap_file")));
        // Any one of them unresolved: the program is never loaded, the
        // tier stays T2 and the hook is listed with the reason.
        for global in av.requires {
            let global: &'static str = global;
            let unresolved = [(global, format!("{global}: not in kernel BTF"))];
            let (out, tried) = fake_lsm_at(Tier::T2, OPTIONAL_LSM, &unresolved, &[]);
            assert!(!tried.contains(&"av_mmap_file"), "{global}");
            assert_eq!(out.tier, Tier::T2);
            assert!(out.failed.iter().any(|h| h == "av_mmap_file"), "{global}");
            let reason = out
                .hook_reasons
                .iter()
                .find(|(h, _)| h == "av_mmap_file")
                .map(|(_, r)| r.clone())
                .unwrap_or_default();
            assert!(reason.contains(global), "{reason}");
        }
        // Below T2 it is not attempted and not a failure.
        let (out, tried) = fake_lsm_at(Tier::T1, OPTIONAL_LSM, &[], &[]);
        assert!(!tried.contains(&"av_mmap_file"));
        assert!(!out.failed.iter().any(|h| h == "av_mmap_file"));
    }

    /// The mark that voids an opener exception is made wherever exceptions
    /// are honoured: at T2 by the LSM program, below it by the fentry twin,
    /// and whether or not the antivirus, which has the same hook, is on.
    #[test]
    fn foreign_code_is_watched_at_every_tier() {
        let groups = optional_lsm_for(&Config::default(), &TestSwitches::default());
        let g = groups
            .iter()
            .find(|g| g.name == "foreign_code")
            .expect("a foreign_code group");
        let ([hook], [twin]) = (g.hooks, g.twins) else {
            panic!("one hook and its twin");
        };
        assert_eq!((hook.name, hook.program), ("mmap_file", "trueroot_fcode"));
        assert!(matches!(hook.attach, Attach::Lsm("mmap_file")));
        assert_eq!(
            (twin.name, twin.program),
            ("security_mmap_file", "trueroot_fcodef")
        );
        assert!(matches!(twin.attach, Attach::FEntry("security_mmap_file")));
        for file in [
            "OFF_INODE_UID",
            "OFF_INODE_MODE",
            "OFF_SB_MAGIC",
            "OFF_SB_USER_NS",
            "OFF_USER_NS_LEVEL",
        ] {
            assert!(
                g.requires.contains(&file) && g.twin_requires.contains(&file),
                "{file}"
            );
        }
        for arg in ["ARG_MMAP_FILE_PROT", "ARG_MMAP_FILE_FLAGS"] {
            assert!(g.requires.contains(&arg), "{arg}");
        }
        for arg in ["ARG_SEC_MMAP_FILE_PROT", "ARG_SEC_MMAP_FILE_FLAGS"] {
            assert!(g.twin_requires.contains(&arg), "{arg}");
        }
        let (out, tried) = fake_lsm_at(Tier::T2, &groups, &[], &[]);
        assert!(tried.contains(&"mmap_file"), "{tried:?}");
        assert!(out.failed.is_empty(), "{out:?}");
    }

    /// [`attach_core`] with the group and the programs of a normal start.
    fn core_with(
        kernel: &mut FakeKernel,
        tier: Tier,
        unresolved: &[(&'static str, String)],
    ) -> Result<LsmOutcome<FakeLink>, LoadError> {
        let pins = PinLayout::default();
        attach_core(kernel, &pins, tier, marks_group(), unresolved, &[], |h| {
            Ok(h.program)
        })
    }

    /// [`attach_core`] with a fake kernel that rejects the hooks in `reject`;
    /// also returns the hooks it tried, in order.
    fn fake_core(
        tier: Tier,
        unresolved: &[(&'static str, String)],
        reject: &[&str],
    ) -> (Result<LsmOutcome<FakeLink>, LoadError>, Vec<&'static str>) {
        let mut kernel = FakeKernel {
            reject: reject.iter().map(|h| h.to_string()).collect(),
            ..FakeKernel::default()
        };
        let out = core_with(&mut kernel, tier, unresolved);
        (out, kernel.tried)
    }

    /// The core programs give a process its lineage and the row that
    /// vouches for it, and then seconds pass until the optional groups
    /// attach. A library mapped meanwhile must be marked, so the program that
    /// does it is there before them: at every tier, and as the twin where the
    /// kernel does not take the LSM program.
    #[test]
    fn foreign_code_is_watched_before_any_process_gets_lineage() {
        let no_offset = [("ARG_MMAP_FILE_PROT", "why".to_string())];
        let (lsm, twin) = ("mmap_file", "security_mmap_file");
        for (tier, unresolved, reject, first) in [
            (Tier::T2, &[][..], &[][..], &[lsm][..]),
            (Tier::T2, &[], &[lsm], &[lsm, twin]),
            (Tier::T2, &no_offset, &[], &[twin]),
            (Tier::T1, &[], &[], &[twin]),
            (Tier::T0, &[], &[], &[twin]),
        ] {
            let (out, tried) = fake_core(tier, unresolved, reject);
            let core = CORE.iter().map(|h| h.name);
            let want: Vec<_> = first.iter().copied().chain(core).collect();
            assert_eq!(tried, want, "{tier} {unresolved:?} {reject:?}");
            let out = out.expect("the core group attached");
            assert_eq!(out.tier, tier);
            // The LSM program that is not there is a failed hook with its
            // reason, as in every optional group.
            let failed: &[&str] = if tier == Tier::T2 && first != [lsm] {
                &[lsm]
            } else {
                &[]
            };
            assert_eq!(out.failed, failed);
            assert_eq!(out.hook_reasons.len(), out.failed.len());
        }
    }

    /// A kernel that takes neither program costs the marks, not the daemon.
    /// The core group is as required as before.
    #[test]
    fn only_the_core_group_can_fail_the_load() {
        let both = ["mmap_file", "security_mmap_file"];
        let (out, _) = fake_core(Tier::T2, &[], &both);
        let out = out.expect("the core group attached");
        assert_eq!(
            (out.tier, &out.failed[..]),
            (Tier::T2, &both.map(String::from)[..])
        );
        assert_eq!(names(&out.attached), core_hooks());
        for (hook, why) in &out.hook_reasons {
            assert!(why.contains(hook), "{why}");
        }
        for hook in CORE {
            let (out, tried) = fake_core(Tier::T2, &[], &[hook.name]);
            assert!(out.is_err());
            assert_eq!(tried.last(), Some(&hook.name));
        }
    }

    /// A second try of the load must find no program of the first attached:
    /// it empties the map they write ([`crate::seed::forget_starts`]).
    #[test]
    fn a_failed_core_group_leaves_nothing_attached() {
        for (before, hook) in CORE.iter().enumerate() {
            let mut kernel = FakeKernel {
                reject: vec![hook.name.to_string()],
                ..FakeKernel::default()
            };
            let out = core_with(&mut kernel, Tier::T2, &[]);
            // The error alone, as `load_and_attach_with` returns it.
            let _error = out.err().expect("a core hook failed");
            assert_eq!(
                (kernel.links, kernel.attached.get()),
                (before as u32 + 1, 0),
                "{}",
                hook.name
            );
        }
    }

    /// An exception that no loaded library voids is worth less than the policy
    /// says, so the status says what is left of it: at every tier, whether the
    /// kernel refuses the programs or lacks what they read. One of the two is
    /// enough for the marks.
    #[test]
    fn without_marks_the_status_says_what_exceptions_go_by() {
        const LEFT: &str = "except_openers go by the executable only";
        let (lsm, twin) = ("mmap_file", "security_mmap_file");
        let said = |tier, unresolved: &[(&'static str, String)], reject: &[&str]| {
            let (out, _) = fake_core(tier, unresolved, reject);
            let reasons = out.expect("the core group attached").reasons;
            reasons.iter().filter(|r| r.contains(LEFT)).count()
        };
        let no_owner = [("OFF_INODE_UID", "why".to_string())];
        for tier in [Tier::T2, Tier::T1, Tier::T0] {
            assert_eq!(said(tier, &[], &[lsm, twin]), 1, "{tier}");
            assert_eq!(said(tier, &no_owner, &[]), 1, "{tier}");
            assert_eq!(said(tier, &[], &[]), 0, "{tier}");
        }
        assert_eq!(said(Tier::T2, &[], &[lsm]), 0);
    }

    /// W2 O-4: the `av` group is attached only while the antivirus is
    /// enabled. Off (the default), its program is not tried, and the hook
    /// is neither a failed hook nor a reason: a host that does not scan
    /// has lost nothing. Every other group is as before.
    #[test]
    fn av_group_attaches_only_while_antivirus_is_enabled() {
        let t = TestSwitches::default();
        let off = optional_lsm_for(&Config::default(), &t);
        assert!(!off.iter().any(|g| g.name == "av"));
        assert_eq!(off.len(), OPTIONAL_LSM.len() - 1);
        let (out, tried) = fake_lsm_at(Tier::T2, &off, &[], &[]);
        assert!(!tried.contains(&"av_mmap_file"), "{tried:?}");
        assert!(out.failed.is_empty() && out.reasons.is_empty(), "{out:?}");
        // What the `av` group requires being unresolved costs nothing
        // either, where nothing reads it.
        let unresolved = [("OFF_INODE_SIZE", "OFF_INODE_SIZE: not in kernel BTF".into())];
        let (out, _) = fake_lsm_at(Tier::T2, &off, &unresolved, &[]);
        assert!(out.failed.is_empty() && out.reasons.is_empty(), "{out:?}");
        // Below T2 the reason names the groups not attempted; not this one.
        let (out, _) = fake_lsm_at(Tier::T1, &off, &[], &[]);
        assert!(!out.reasons.iter().any(|r| r.contains("av")), "{out:?}");

        let on = optional_lsm_for(
            &Config {
                av_enabled: true,
                ..Config::default()
            },
            &t,
        );
        let names = |g: &[OptionalLsm]| g.iter().map(|g| g.name).collect::<Vec<_>>();
        assert_eq!(names(&on), names(OPTIONAL_LSM));
        let (out, tried) = fake_lsm_at(Tier::T2, &on, &[], &[]);
        assert!(tried.contains(&"av_mmap_file"), "{tried:?}");
        assert!(out.failed.is_empty(), "{out:?}");
    }

    /// What a group requires must be an offset that may be unresolved or an
    /// LSM argument global: a typo would never be "unresolved", and a core
    /// one fails the load before any group. (The fixture `GROUPS` name globals
    /// no table has.)
    #[test]
    fn optional_lsm_groups_require_only_optional_offsets() {
        for group in OPTIONAL_LSM {
            for global in group.requires.iter().chain(group.twin_requires) {
                assert!(
                    btf::OFFSETS
                        .iter()
                        .any(|(g, need, _)| g == global && *need != btf::Need::Core)
                        || btf::LSM_ARGS.iter().any(|(g, ..)| g == global),
                    "{}: {global}",
                    group.name
                );
            }
        }
    }

    /// Every read of one of the `optional` offset globals in the eBPF object
    /// `obj` that could run with the global unresolved, as one line naming
    /// the program and the global. A program may read one only if no
    /// `always` hook loads it and every one of `groups` that loads it
    /// `requires` that global: nothing else keeps it from loading with the
    /// global at [`btf::UNRESOLVED`].
    ///
    /// A read is a relocation in an executable section against the global's
    /// `.rodata` symbol (or against `.rodata` itself, the address then being
    /// the instruction's immediate); the program is the function symbol
    /// covering the relocated instruction. A read in a function that is no
    /// hook's program (a shared subprogram in `.text`, say) is reported too:
    /// it cannot be put down to one group.
    fn unguarded_optional_reads(
        obj: &[u8],
        optional: &[&str],
        always: &[Hook],
        groups: &[OptionalLsm],
    ) -> Vec<String> {
        use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget, SymbolKind};

        /// Its own program, its reject stand-in, or the variant for a
        /// moved argument (`ARG_VARIANTS`).
        fn loads(hook: &Hook, program: &str) -> bool {
            hook.program == program
                || hook.test_reject == Some(program)
                || ARG_VARIANTS
                    .iter()
                    .flatten()
                    .any(|v| v.hook == hook.name && v.at_1 == program)
        }

        let file = object::File::parse(obj).expect("the eBPF object parses");
        let globals: Vec<(&str, std::ops::Range<u64>, object::SectionIndex)> = optional
            .iter()
            .map(|name| {
                let sym = file
                    .symbols()
                    .find(|s| s.name() == Ok(*name) && s.is_definition())
                    .unwrap_or_else(|| panic!("{name} missing from the eBPF object"));
                let section = sym.section_index().expect("an offset global has a section");
                (*name, sym.address()..sym.address() + sym.size(), section)
            })
            .collect();

        let mut found = Vec::new();
        for section in file.sections() {
            if section.kind() != object::SectionKind::Text {
                continue;
            }
            let code = section.data().expect("program section data");
            let functions: Vec<_> = file
                .symbols()
                .filter(|s| s.section_index() == Some(section.index()))
                .filter(|s| s.kind() == SymbolKind::Text)
                .collect();
            for (at, reloc) in section.relocations() {
                let RelocationTarget::Symbol(index) = reloc.target() else {
                    continue;
                };
                let target = file.symbol_by_index(index).expect("relocation symbol");
                // REL: the addend is the instruction's 32-bit immediate.
                let imm = &code[at as usize + 4..at as usize + 8];
                let imm = i32::from_le_bytes(imm.try_into().unwrap());
                let address = target.address().wrapping_add_signed(i64::from(imm));
                let Some((global, ..)) = globals.iter().find(|(_, range, section)| {
                    target.section_index() == Some(*section) && range.contains(&address)
                }) else {
                    continue;
                };
                let program = functions
                    .iter()
                    .find(|f| (f.address()..f.address() + f.size()).contains(&at))
                    .and_then(|f| f.name().ok())
                    .unwrap_or("<no function symbol>");
                let place = format!(
                    "{program} ({} +{at:#x}) reads optional offset {global}",
                    section.name().unwrap_or("?")
                );
                if let Some(hook) = always.iter().find(|h| loads(h, program)) {
                    found.push(format!(
                        "{place}, but hook {} loads it whether or not the offset resolved",
                        hook.name
                    ));
                    continue;
                }
                let mut in_a_group = false;
                for group in groups {
                    // A group loads its LSM programs under `requires` and
                    // its twins under `twin_requires`.
                    for (hooks, requires) in [
                        (group.hooks, group.requires),
                        (group.twins, group.twin_requires),
                    ] {
                        if !hooks.iter().any(|h| loads(h, program)) {
                            continue;
                        }
                        in_a_group = true;
                        if !requires.contains(global) {
                            found.push(format!(
                                "{place}, but optional LSM group {:?} loads it without requiring {global}",
                                group.name
                            ));
                        }
                    }
                }
                if !in_a_group {
                    found.push(format!(
                        "{place}, but it is the program of no optional LSM group"
                    ));
                }
            }
        }
        found
    }

    /// The direction [`optional_lsm_groups_require_only_optional_offsets`]
    /// does not cover: a program that reads an optional offset is loaded
    /// only by groups that require it, so none runs with the offset at
    /// [`btf::UNRESOLVED`]. Core, `lsm` and `audit` programs may read none.
    #[test]
    fn every_optional_offset_read_is_in_a_group_that_requires_it() {
        // The optional offsets are W3's `OFF_IATTR_*`, read by the setattr
        // programs. The LSM argument positions are optional in the same way
        // but no program reads them: they pick the program
        // (`arg_variants_match_the_groups_the_table_and_the_object`).
        let optional: Vec<&str> = btf::OFFSETS
            .iter()
            .filter(|(_, need, _)| *need == btf::Need::Optional)
            .map(|(global, ..)| *global)
            .collect();
        let always: Vec<Hook> = CORE
            .iter()
            .chain(LSM)
            .chain(AUDIT)
            .chain(FIM)
            .chain(CLOSE_OBSERVERS)
            .copied()
            .collect();
        // No LSM programs, but `xok_params` holds them to the same rule.
        const RETURNS: &[Hook] = &[XOK[0].0, RECOVER];
        let mut groups = OPTIONAL_LSM.to_vec();
        groups.push(OptionalLsm {
            name: "exec returns",
            requires: &[RAN_A_PROGRAM],
            hooks: RETURNS,
            twins: &[],
            twin_requires: &[],
        });
        let found = unguarded_optional_reads(EBPF_OBJ, &optional, &always, &groups);
        assert!(
            found.is_empty(),
            "a program can run with an unresolved offset (list the offset in its group's \
             `requires`, or make it `Need::Core`):\n{}",
            found.join("\n")
        );
    }

    /// [`unguarded_optional_reads`] finds reads in the built object: taking
    /// `OFF_FILE_MODE` for an optional offset, each way one of the two
    /// `file_open` programs' reads can be unguarded is reported and a
    /// properly listed one is not. (The close observers read it too; they
    /// are left out of the lines compared.)
    #[test]
    fn unguarded_optional_reads_are_found_in_the_built_object() {
        const OFFSET: &[&str] = &["OFF_FILE_MODE"];
        let group = |requires| OptionalLsm {
            name: "fixture",
            requires,
            hooks: LSM,
            twins: &[],
            twin_requires: &[],
        };
        let reads = |always, groups: &[OptionalLsm]| {
            let mut found = unguarded_optional_reads(EBPF_OBJ, OFFSET, always, groups);
            found.retain(|line| line.starts_with("trueroot_fopen"));
            // One line per reading instruction; the message ends alike.
            found.iter_mut().for_each(|line| {
                let at = line.find(" +").unwrap();
                let end = line.find(')').unwrap();
                line.replace_range(at..end, "");
            });
            found.dedup();
            found
        };

        // In no group at all.
        assert_eq!(
            reads(&[], &[]),
            [
                "trueroot_fopen (lsm/file_open) reads optional offset OFF_FILE_MODE, but it \
                 is the program of no optional LSM group",
                "trueroot_fopenf (fentry/security_file_open) reads optional offset \
                 OFF_FILE_MODE, but it is the program of no optional LSM group",
            ]
        );
        // In a group that requires it: only the other program is left.
        assert_eq!(
            reads(&[], &[group(OFFSET)]),
            [
                "trueroot_fopenf (fentry/security_file_open) reads optional offset \
              OFF_FILE_MODE, but it is the program of no optional LSM group"
            ]
        );
        // In a group that does not require it, beside one that does.
        assert_eq!(
            reads(AUDIT, &[group(OFFSET), group(&[])])[0],
            "trueroot_fopen (lsm/file_open) reads optional offset OFF_FILE_MODE, but \
             optional LSM group \"fixture\" loads it without requiring OFF_FILE_MODE"
        );
        // A core, `lsm` or `audit` program, whatever group also lists it.
        assert_eq!(
            reads(LSM, &[group(OFFSET)])[0],
            "trueroot_fopen (lsm/file_open) reads optional offset OFF_FILE_MODE, but hook \
             file_open loads it whether or not the offset resolved"
        );
        assert_eq!(
            reads(AUDIT, &[])[1],
            "trueroot_fopenf (fentry/security_file_open) reads optional offset \
             OFF_FILE_MODE, but hook security_file_open loads it whether or not the offset \
             resolved"
        );
    }

    #[test]
    fn every_optional_lsm_hook_failing_still_keeps_the_tier() {
        let (out, _) = fake_lsm(GROUPS, &["opt_a", "opt_b", "opt_c"]);
        assert_eq!(out.tier, Tier::T2);
        assert_eq!(out.failed, ["opt_a", "opt_b", "opt_c"]);
        assert_eq!(names(&out.attached), ["file_open"]);
        assert_eq!(out.reasons.len(), 3);
    }

    /// Unchanged from before optional groups existed: only the core
    /// `file_open` LSM program failing lowers the tier. The optional groups
    /// are then not attempted (no BPF-LSM tier to hang them on) and not
    /// listed as failed.
    #[test]
    fn core_file_open_failure_lowers_the_tier() {
        let (out, tried) = fake_lsm(GROUPS, &["file_open"]);
        assert_eq!(tried, ["file_open"]);
        assert_eq!(out.tier, Tier::T1);
        assert_eq!(out.failed, ["file_open"]);
        assert!(out.attached.is_empty());
        const CORE_REASON: &str = "verifier rejected file_open: infinite loop detected at insn 0; \
             running as T1 (no enforcement)";
        // One more line says the optional groups were not attempted.
        assert_eq!(out.reasons.len(), 2, "{:?}", out.reasons);
        assert_eq!(out.reasons[0], CORE_REASON);
        let r = &out.reasons[1];
        assert!(r.contains("not attempted") && r.contains("T2"), "{r}");
        assert!(r.contains("first") && r.contains("second"), "{r}");
        // With no optional group the reasons are what they always were.
        let (none, _) = fake_lsm(&[], &["file_open"]);
        assert_eq!(none.reasons, [CORE_REASON]);
        assert!(audit_needed(out.tier), "the audit fallback then attaches");
    }

    /// A host probed below T2 attaches no LSM program. With optional groups
    /// that is said once; with none (today) nothing is added.
    #[test]
    fn below_t2_optional_lsm_groups_are_not_attempted_and_say_so() {
        for tier in [Tier::T1, Tier::T0] {
            let (out, tried) = fake_lsm_at(tier, GROUPS, &[], &[]);
            assert!(tried.is_empty());
            assert_eq!(out.tier, tier);
            assert!(out.failed.is_empty() && out.attached.is_empty());
            assert_eq!(out.reasons.len(), 1, "{:?}", out.reasons);
            let r = &out.reasons[0];
            assert!(r.contains("not attempted") && r.contains("T2"), "{r}");
            assert!(r.contains("first") && r.contains("second"), "{r}");

            let (out, tried) = fake_lsm_at(tier, &[], &[], &[]);
            assert!(tried.is_empty() && out.reasons.is_empty());
            assert_eq!(out.tier, tier);
        }
    }

    #[test]
    fn lsm_groups_all_attached_is_t2_without_reasons() {
        for groups in [GROUPS, &[]] {
            let (out, _) = fake_lsm(groups, &[]);
            assert_eq!(out.tier, Tier::T2);
            assert!(out.failed.is_empty() && out.reasons.is_empty());
            assert_eq!(names(&out.attached)[0], "file_open");
        }
    }

    /// The optional LSM groups are the W1 inode hooks, one group per hook,
    /// each with its fentry twin on `security_<hook>`.
    #[test]
    fn arg_variants_pick_the_program_for_the_dentry_position() {
        let hook = |name: &str| {
            *OPTIONAL_LSM
                .iter()
                .flat_map(|g| g.hooks.iter().chain(g.twins))
                .find(|h| h.name == name)
                .unwrap()
        };
        let lsm = hook("inode_setattr");
        let twin = hook("security_inode_setattr");
        // alma9's 5.14: the hook has no idmap, `security_inode_setattr` has.
        let alma = [
            ("ARG_INODE_SETATTR_DENTRY", 0),
            ("ARG_INODE_SETATTR_RET", 2),
            ("ARG_INODE_SETATTR_ATTR", 1),
            ("ARG_SEC_INODE_SETATTR_DENTRY", 1),
            ("ARG_SEC_INODE_SETATTR_ATTR", 2),
        ];
        assert_eq!(program_of(&lsm, None, &alma).unwrap(), "trueroot_isat");
        assert_eq!(program_of(&twin, None, &alma).unwrap(), "trueroot_isat1f");
        let idmap = [
            ("ARG_INODE_SETATTR_DENTRY", 1),
            ("ARG_INODE_SETATTR_RET", 3),
            ("ARG_INODE_SETATTR_ATTR", 2),
            ("ARG_SEC_INODE_SETATTR_DENTRY", 0),
            ("ARG_SEC_INODE_SETATTR_ATTR", 1),
        ];
        assert_eq!(program_of(&lsm, None, &idmap).unwrap(), "trueroot_isat1");
        assert_eq!(program_of(&twin, None, &idmap).unwrap(), "trueroot_isatf");
        // The reject stand-in wins; a hook without variants is its own.
        assert_eq!(
            program_of(&lsm, Some("inode_setattr"), &[]).unwrap(),
            "test_verifier_reject"
        );
        let create = hook("inode_create");
        assert_eq!(program_of(&create, None, &[]).unwrap(), "trueroot_icre");
        // No variant reads these: a parameter count that does not go with
        // the dentry position, an unresolved position, a missing one.
        for args in [
            &[
                ("ARG_INODE_SETATTR_DENTRY", 0),
                ("ARG_INODE_SETATTR_RET", 3),
            ][..],
            &[
                ("ARG_INODE_SETATTR_DENTRY", btf::UNRESOLVED),
                ("ARG_INODE_SETATTR_RET", 2),
            ][..],
            &[][..],
        ] {
            let e = program_of(&lsm, None, args).unwrap_err().to_string();
            assert!(
                e.contains("no inode_setattr program reads this kernel's arguments")
                    && e.contains("ARG_INODE_SETATTR_DENTRY"),
                "{e}"
            );
        }
    }

    /// `inode_setattr`'s `struct iattr *` follows its dentry; a kernel
    /// whose prototype puts it elsewhere gets no setattr program.
    #[test]
    fn arg_variants_need_the_attr_right_after_the_dentry() {
        let hook = |name: &str| {
            *OPTIONAL_LSM
                .iter()
                .flat_map(|g| g.hooks.iter().chain(g.twins))
                .find(|h| h.name == name)
                .unwrap()
        };
        let lsm = hook("inode_setattr");
        let twin = hook("security_inode_setattr");
        let args = |d: u64, a: u64, sd: u64, sa: u64| {
            [
                ("ARG_INODE_SETATTR_DENTRY", d),
                ("ARG_INODE_SETATTR_RET", d + 2),
                ("ARG_INODE_SETATTR_ATTR", a),
                ("ARG_SEC_INODE_SETATTR_DENTRY", sd),
                ("ARG_SEC_INODE_SETATTR_ATTR", sa),
            ]
        };
        let fits = args(0, 1, 1, 2);
        assert_eq!(program_of(&lsm, None, &fits).unwrap(), "trueroot_isat");
        assert_eq!(program_of(&twin, None, &fits).unwrap(), "trueroot_isat1f");
        for bad in [args(0, 2, 1, 2), args(0, btf::UNRESOLVED, 1, 2)] {
            let e = program_of(&lsm, None, &bad).unwrap_err().to_string();
            assert!(e.contains("ARG_INODE_SETATTR_ATTR"), "{e}");
        }
        let e = program_of(&twin, None, &args(0, 1, 1, 1))
            .unwrap_err()
            .to_string();
        assert!(e.contains("ARG_SEC_INODE_SETATTR_ATTR"), "{e}");
        // The other moved hooks have no attr position.
        let xattr = hook("inode_setxattr");
        let x = [
            ("ARG_INODE_SETXATTR_DENTRY", 0),
            ("ARG_INODE_SETXATTR_RET", 5),
        ];
        assert_eq!(program_of(&xattr, None, &x).unwrap(), "trueroot_isxa");
    }

    /// W3's setattr reads (the `iattr` position and the four `iattr`
    /// offsets) are required by the `inode_setattr` group, hook and twin,
    /// and by no other group.
    #[test]
    fn fim_argument_globals_are_required_by_their_group_only() {
        const IATTR: [&str; 4] = [
            "OFF_IATTR_VALID",
            "OFF_IATTR_MODE",
            "OFF_IATTR_UID",
            "OFF_IATTR_GID",
        ];
        for group in OPTIONAL_LSM {
            let setattr = group.name == "inode_setattr";
            for (requires, arg) in [
                (group.requires, "ARG_INODE_SETATTR_ATTR"),
                (group.twin_requires, "ARG_SEC_INODE_SETATTR_ATTR"),
            ] {
                for global in IATTR.iter().chain([&arg]) {
                    assert_eq!(
                        requires.contains(global),
                        setattr,
                        "{global} in {}",
                        group.name
                    );
                }
            }
        }
    }

    /// The four `iattr` offsets are read, and only by the setattr programs
    /// and twins.
    #[test]
    fn iattr_offsets_are_read_only_by_setattr_programs() {
        const IATTR: &[&str] = &[
            "OFF_IATTR_VALID",
            "OFF_IATTR_MODE",
            "OFF_IATTR_UID",
            "OFF_IATTR_GID",
        ];
        // With no group at all, every read is reported: that is the list.
        let found = unguarded_optional_reads(EBPF_OBJ, IATTR, &[], &[]);
        for global in IATTR {
            assert!(
                found.iter().any(|l| l.contains(global)),
                "{global} is read by no program:\n{}",
                found.join("\n")
            );
        }
        let setattr = [
            "trueroot_isat ",
            "trueroot_isat1 ",
            "trueroot_isatf ",
            "trueroot_isat1f ",
        ];
        for line in &found {
            assert!(setattr.iter().any(|p| line.starts_with(p)), "{line}");
        }
    }

    /// The policy walk of an open tells a file without a place from the root
    /// of a filesystem by the flags of its dentry, at T2 and below it.
    #[test]
    fn the_file_open_programs_read_the_dentry_flags() {
        let found = unguarded_optional_reads(EBPF_OBJ, &["OFF_DENTRY_FLAGS"], &[], &[]);
        for program in ["trueroot_fopen ", "trueroot_fopenf "] {
            assert!(
                found.iter().any(|l| l.starts_with(program)),
                "{program}does not read it:\n{}",
                found.join("\n")
            );
        }
    }

    /// Each variant names a hook of a group that requires the positions it
    /// is chosen by, rows of [`btf::LSM_ARGS`], and a program in the object.
    #[test]
    fn arg_variants_match_the_groups_the_table_and_the_object() {
        use object::{Object, ObjectSymbol};
        let file = object::File::parse(EBPF_OBJ).unwrap();
        let symbols: Vec<&str> = file.symbols().filter_map(|s| s.name().ok()).collect();
        let mut covered = Vec::new();
        for v in ARG_VARIANTS.iter().flatten() {
            let group = OPTIONAL_LSM
                .iter()
                .find(|g| g.hooks.iter().chain(g.twins).any(|h| h.name == v.hook))
                .unwrap_or_else(|| panic!("{} is in no group", v.hook));
            let requires = if group.hooks.iter().any(|h| h.name == v.hook) {
                group.requires
            } else {
                group.twin_requires
            };
            for name in [v.dentry]
                .into_iter()
                .chain(v.ret.map(|(n, _)| n))
                .chain(v.attr)
            {
                assert!(requires.contains(&name), "{}: {name}", v.hook);
                assert!(btf::LSM_ARGS.iter().any(|(g, ..)| *g == name), "{name}");
                covered.push(name);
            }
            assert!(symbols.contains(&v.at_1), "{} not in the object", v.at_1);
            assert!(v.at_1.len() <= 15, "{}", v.at_1);
        }
        // And no row is resolved for nothing: it picks a program, or it
        // has one readable position and a group requires it (the group's
        // program reads that position and loads on no other prototype).
        for (name, _, _, readable) in btf::LSM_ARGS {
            let gates = readable.len() == 1
                && OPTIONAL_LSM
                    .iter()
                    .any(|g| g.requires.contains(name) || g.twin_requires.contains(name));
            assert!(covered.contains(name) || gates, "{name} picks no program");
        }
    }

    /// The bpffs guard's `SELF_IDS` entry: the kernel `s_dev` of the
    /// filesystem holding the pin root; none when the root cannot be read.
    #[test]
    fn pin_fs_id_is_the_kernel_dev_of_the_pin_root() {
        let t = tempfile::tempdir().unwrap();
        let dev = trueroot_common::fsid::kernel_dev_for(t.path()).unwrap();
        assert_eq!(pin_fs_id(t.path()), Some(u32::try_from(dev).unwrap()));
        assert_eq!(pin_fs_id(&t.path().join("missing")), None);
    }

    /// A hook's name is its link pin's file name under `links/`, so two
    /// hooks with one name would overwrite each other's pin.
    #[test]
    fn hook_names_are_unique() {
        let mut names: Vec<&str> = CORE
            .iter()
            .chain(LSM)
            .chain(AUDIT)
            .chain(NET)
            .chain(FIM)
            .chain(CLOSE_OBSERVERS)
            .map(|h| h.name)
            .chain(
                OPTIONAL_LSM
                    .iter()
                    .flat_map(|g| g.hooks.iter().chain(g.twins))
                    .map(|h| h.name),
            )
            .collect();
        let n = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), n, "a hook name repeats");
    }

    #[test]
    fn optional_lsm_groups_are_the_inode_hooks_the_guard_and_self_protection() {
        let want = [
            ("inode_create", "trueroot_icre"),
            ("inode_mknod", "trueroot_imkn"),
            ("inode_mkdir", "trueroot_imkd"),
            ("inode_symlink", "trueroot_isym"),
            ("inode_unlink", "trueroot_iunl"),
            ("inode_rmdir", "trueroot_irmd"),
            ("inode_link", "trueroot_ilnk"),
            ("inode_rename", "trueroot_iren"),
            ("inode_setattr", "trueroot_isat"),
            ("inode_setxattr", "trueroot_isxa"),
            ("inode_removexattr", "trueroot_irxa"),
            ("inode_set_acl", "trueroot_isac"),
            ("inode_remove_acl", "trueroot_irac"),
        ];
        // Then the launch guard (Task 9) and the fifteen self-protection
        // groups (Task 11, the two kernel-code hooks, the three bpffs mount
        // hooks, the procfs open hook, the module autoload hook, the file
        // signal hook, the resource limit hook, and the pair for the
        // daemon's cgroup), none with a twin. Each row is
        // (group, hook name, kernel hook, program, requires): the hook name
        // is the link pin's, so the procfs open is named apart from the
        // policy's `file_open`.
        // Then the `av` group (W2; `av_group_requires_its_offsets`), the
        // `exec_target` group (issue #86), the `foreign_code` group
        // (`foreign_code_is_watched_at_every_tier`), and the response
        // group's fork deny (W5 Task 10), which has a test of its own. After
        // it, the inherit-only group, also with a test of its own.
        // Last the `exec_tags` group, with a test of its own.
        assert_eq!(
            OPTIONAL_LSM.len(),
            want.len() + 1 + 15 + 1 + 1 + 1 + 1 + 1 + 1
        );
        let xt = &OPTIONAL_LSM[want.len() + 1 + 15 + 1];
        assert_eq!(
            (xt.name, xt.requires, xt.twin_requires),
            ("exec_target", &[][..], &[][..])
        );
        assert_eq!((xt.hooks.len(), xt.twins.len()), (1, 1));
        let (h, t) = (xt.hooks[0], xt.twins[0]);
        assert_eq!((h.name, h.program), ("exec_target", "trueroot_xtgt"));
        assert!(matches!(h.attach, Attach::Lsm("bprm_check_security")));
        assert_eq!(
            (t.name, t.program),
            ("security_exec_target", "trueroot_xtgtf")
        );
        assert!(matches!(t.attach, Attach::FEntry("security_bprm_check")));
        // The hook's name is the policy's: coverage clamps a class on it.
        assert_eq!(
            trueroot_common::hook_bit::name(trueroot_common::hook_bit::EXEC_TARGET),
            Some(h.name)
        );
        let proc_requires = &[
            "OFF_SB_MAGIC",
            "OFF_PROC_INODE_PID",
            "OFF_PROC_INODE_VFS",
            "OFF_PID_TASKS",
            "OFF_TASK_PID_LINKS",
        ][..];
        let selfprot = [
            (
                "selfprot.task_kill",
                "task_kill",
                "task_kill",
                "trueroot_kill",
                &[][..],
            ),
            (
                "selfprot.ptrace_access_check",
                "ptrace_access_check",
                "ptrace_access_check",
                "trueroot_ptrac",
                &[][..],
            ),
            ("selfprot.bpf", "bpf", "bpf", "trueroot_bpf", &[][..]),
            (
                "selfprot.bpf_map",
                "bpf_map",
                "bpf_map",
                "trueroot_bpfm",
                &["OFF_BPF_MAP_ID"][..],
            ),
            (
                "selfprot.bpf_prog",
                "bpf_prog",
                "bpf_prog",
                "trueroot_bpfp",
                &["OFF_BPF_PROG_AUX", "OFF_BPF_PROG_AUX_ID"][..],
            ),
            (
                "selfprot.kernel_read_file",
                "kernel_read_file",
                "kernel_read_file",
                "trueroot_krf",
                &[][..],
            ),
            (
                "selfprot.kernel_load_data",
                "kernel_load_data",
                "kernel_load_data",
                "trueroot_kld",
                &[][..],
            ),
            (
                "selfprot.sb_umount",
                "sb_umount",
                "sb_umount",
                "trueroot_spum",
                &["OFF_VFSMOUNT_SB"][..],
            ),
            (
                "selfprot.move_mount",
                "move_mount",
                "move_mount",
                "trueroot_spmv",
                &[][..],
            ),
            (
                "selfprot.sb_mount",
                "sb_mount",
                "sb_mount",
                "trueroot_spmnt",
                &[][..],
            ),
            (
                "selfprot.proc_file_open",
                "proc_file_open",
                "file_open",
                "trueroot_spfo",
                proc_requires,
            ),
            (
                "selfprot.kernel_module_request",
                "kernel_module_request",
                "kernel_module_request",
                "trueroot_kmr",
                &[][..],
            ),
            (
                "selfprot.file_send_sigiotask",
                "file_send_sigiotask",
                "file_send_sigiotask",
                "trueroot_sigio",
                &[][..],
            ),
            (
                "selfprot.task_setrlimit",
                "task_setrlimit",
                "task_setrlimit",
                "trueroot_rlim",
                &[][..],
            ),
        ];
        // The one group of two hooks: both find the daemon's cgroup by
        // `kernfs_node.id`. The last self-protection group.
        let cgroup = &OPTIONAL_LSM[want.len() + 1 + selfprot.len()];
        assert_eq!(cgroup.name, "selfprot.cgroup");
        assert_eq!(cgroup.requires, ["OFF_SB_MAGIC", "OFF_KN_ID"]);
        assert!(cgroup.twins.is_empty());
        assert!(matches!(
            cgroup.hooks,
            [
                Hook {
                    name: "cgroup_file_open",
                    program: "trueroot_spcg",
                    attach: Attach::Lsm("file_open"),
                    ..
                },
                Hook {
                    name: "cgroup_attach_task",
                    program: "trueroot_spcm",
                    attach: Attach::BtfTracePoint("cgroup_attach_task"),
                    ..
                },
            ]
        ));
        assert!(
            cgroup
                .hooks
                .iter()
                .all(|h| SELFPROT_HOOKS.contains(&h.name))
        );
        for (group, (name, hook, kernel, program, requires)) in
            OPTIONAL_LSM[want.len() + 1..].iter().zip(selfprot)
        {
            assert_eq!((group.name, group.requires), (name, requires));
            assert_eq!((group.hooks.len(), group.twins.len()), (1, 0), "{name}");
            let h = group.hooks[0];
            assert_eq!((h.name, h.program), (hook, program));
            assert!(matches!(h.attach, Attach::Lsm(a) if a == kernel), "{hook}");
            assert!(SELFPROT_HOOKS.contains(&hook));
        }
        let guard = &OPTIONAL_LSM[want.len()];
        assert_eq!(guard.name, "guard");
        assert_eq!(guard.requires, ["OFF_BPRM_MM", "OFF_BPRM_P", "OFF_MM_PGD"]);
        assert_eq!((guard.hooks.len(), guard.twins.len()), (1, 0));
        let g = guard.hooks[0];
        assert_eq!(
            (g.name, g.program),
            ("bprm_check_security", "trueroot_guard")
        );
        assert!(matches!(g.attach, Attach::Lsm("bprm_check_security")));
        assert_eq!(
            g.program_for(Some("bprm_check_security")),
            "test_verifier_reject"
        );
        for (group, (hook, program)) in OPTIONAL_LSM.iter().zip(want) {
            assert_eq!(group.name, hook);
            assert_eq!((group.hooks.len(), group.twins.len()), (1, 1), "{hook}");
            let h = group.hooks[0];
            assert_eq!((h.name, h.program), (hook, program));
            assert!(matches!(h.attach, Attach::Lsm(a) if a == hook), "{hook}");
            // The always-rejected program `--test-reject-program file_open`
            // loads, here in place of an optional hook's own.
            assert_eq!(h.program_for(Some(hook)), "test_verifier_reject");
            assert_eq!(h.program_for(Some("file_open")), program);
            let t = group.twins[0];
            assert_eq!(t.name, format!("security_{hook}"));
            assert_eq!(t.program, format!("{program}f"));
            assert!(
                matches!(t.attach, Attach::FEntry(a) if a == t.name),
                "{hook}"
            );
            for h in [h, t] {
                assert!(!h.name.contains('.'), "bpffs rejects dotted pin names");
                assert!(
                    h.program.starts_with("trueroot_") && h.program.len() <= 15,
                    "{}",
                    h.program
                );
                let core = CORE.iter().chain(LSM).chain(AUDIT);
                assert!(core.into_iter().all(|c| c.name != h.name));
            }
        }
    }

    #[test]
    fn core_group_is_the_four_lineage_hooks_with_exec_last() {
        assert_eq!(
            core_hooks(),
            [
                "security_bprm_check",
                "sched_process_fork",
                "sched_process_exit",
                "sched_process_exec"
            ]
        );
    }

    #[test]
    fn hook_program_names_fit_the_kernel_limit() {
        for h in CORE
            .iter()
            .chain(LSM)
            .chain(AUDIT)
            .chain(NET)
            .chain(FIM)
            .chain(CLOSE_OBSERVERS)
        {
            assert!(
                h.program.starts_with("trueroot_") && h.program.len() <= 15,
                "{}",
                h.program
            );
        }
    }

    /// The map symbols each function of the object's program sections
    /// relocates against, by function name, with those of the functions it
    /// calls (BPF-to-BPF calls into `.text`) folded in.
    fn map_references(obj: &[u8]) -> std::collections::BTreeMap<String, Vec<String>> {
        use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget, SymbolKind};
        let file = object::File::parse(obj).expect("the eBPF object parses");
        let maps_section = file.section_by_name(".maps").expect(".maps").index();
        let mut maps_of: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        let mut calls: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        for section in file.sections() {
            if section.kind() != object::SectionKind::Text {
                continue;
            }
            let functions: Vec<_> = file
                .symbols()
                .filter(|s| s.section_index() == Some(section.index()))
                .filter(|s| s.kind() == SymbolKind::Text)
                .collect();
            for (at, reloc) in section.relocations() {
                let RelocationTarget::Symbol(index) = reloc.target() else {
                    continue;
                };
                let target = file.symbol_by_index(index).expect("relocation symbol");
                let Some(f) = functions
                    .iter()
                    .find(|f| (f.address()..f.address() + f.size()).contains(&at))
                else {
                    continue;
                };
                let caller = f.name().unwrap_or("?").to_string();
                let name = target.name().unwrap_or("?").to_string();
                if target.section_index() == Some(maps_section) {
                    maps_of.entry(caller).or_default().push(name);
                } else if target.kind() == SymbolKind::Text {
                    calls.entry(caller).or_default().push(name);
                } else if target.kind() == SymbolKind::Section
                    && let Some(callee_section) = target.section_index()
                {
                    // A call into a local function names `.text` by its
                    // section symbol: every function there may be the one.
                    let callees = file
                        .symbols()
                        .filter(|s| s.section_index() == Some(callee_section))
                        .filter(|s| s.kind() == SymbolKind::Text)
                        .map(|s| s.name().unwrap_or("?").to_string());
                    calls.entry(caller).or_default().extend(callees);
                }
            }
        }
        let mut out = maps_of.clone();
        for (caller, out_maps) in &mut out {
            let mut todo = calls.get(caller).cloned().unwrap_or_default();
            let mut seen = std::collections::BTreeSet::new();
            while let Some(c) = todo.pop() {
                if seen.insert(c.clone()) {
                    out_maps.extend(maps_of.get(&c).cloned().unwrap_or_default());
                    todo.extend(calls.get(&c).cloned().unwrap_or_default());
                }
            }
        }
        out
    }

    /// W5 Task 10: the fork deny is a group of its own, with no fentry twin
    /// (nothing of it runs below T2) and no required global: it reads no
    /// hook argument and no optional offset, so it fits any kernel that has
    /// the hook.
    #[test]
    fn response_group_is_optional_has_no_twin_and_requires_nothing() {
        let g = OPTIONAL_LSM
            .iter()
            .find(|g| g.name == "resp.task_alloc")
            .expect("no resp.task_alloc group");
        assert_eq!((g.requires, g.twin_requires), (&[][..], &[][..]));
        assert_eq!((g.hooks.len(), g.twins.len()), (1, 0));
        let h = g.hooks[0];
        assert_eq!((h.name, h.program), (RESP_TASK_ALLOC, "trueroot_rfork"));
        assert!(matches!(h.attach, Attach::Lsm("task_alloc")));
        assert_eq!(h.program_for(Some(RESP_TASK_ALLOC)), "test_verifier_reject");
        assert_eq!(h.program_for(Some("file_open")), "trueroot_rfork");
        assert!(TEST_REJECT_HOOKS.contains(&RESP_TASK_ALLOC));
    }

    /// The program at `security_bprm_check` runs before the exec, and so also
    /// for one that the exec program misses ([`StartRow::before_exec`]).
    ///
    /// [`StartRow::before_exec`]: trueroot_common::foreign::StartRow::before_exec
    #[test]
    fn the_program_before_an_exec_reads_the_start_of_the_process() {
        let refs = map_references(EBPF_OBJ);
        assert!(
            refs["trueroot_bprm"]
                .iter()
                .any(|m| m == maps::FOREIGN_CODE)
        );
    }

    /// The fork deny looks the caller up in its task storage and the marks.
    /// It touches no ring buffer and no policy map.
    #[test]
    fn fork_deny_reads_the_marks_and_the_lineage_only() {
        use trueroot_common::maps;
        let refs = map_references(EBPF_OBJ);
        let mut got = refs.get("trueroot_rfork").cloned().unwrap_or_default();
        got.sort_unstable();
        got.dedup();
        // Not `LINEAGE_BY_TGID`: a row there is keyed by a number the
        // kernel reuses, and a deny must never follow a stale one.
        let mut want = [maps::RESP_ACTIVE, maps::RESP_SESSIONS, maps::TASK_LINEAGE];
        want.sort_unstable();
        assert_eq!(got, want);
    }

    /// The program that tags an exec early: an LSM program only, attached
    /// after everything else, and of no use without the one that notes the
    /// rounds.
    #[test]
    fn exec_tags_group_is_optional_and_needs_the_exec_target_hook() {
        let g = OPTIONAL_LSM.last().unwrap();
        assert_eq!(
            (g.name, g.requires),
            (
                EXEC_TAGS_GROUP,
                &["OFF_BPRM_P", "OFF_TASK_SELF_EXEC_ID"][..]
            )
        );
        assert_eq!((g.hooks.len(), g.twins.len()), (1, 0));
        let h = g.hooks[0];
        assert_eq!((h.name, h.program), (EXEC_TAGS_HOOK, "trueroot_xcred"));
        assert!(matches!(h.attach, Attach::Lsm("bprm_committed_creds")));
        assert!(TEST_REJECT_HOOKS.contains(&EXEC_TAGS_HOOK));
        for other in OPTIONAL_LSM.iter().filter(|o| o.name != EXEC_TAGS_GROUP) {
            assert_eq!(works_with(other), None, "{}", other.name);
        }

        let (out, tried) = fake_lsm(OPTIONAL_LSM, &[]);
        assert!(tried.contains(&EXEC_TAGS_HOOK), "{tried:?}");
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        let (out, tried) = fake_lsm(OPTIONAL_LSM, &["exec_target"]);
        assert!(!tried.contains(&EXEC_TAGS_HOOK), "{tried:?}");
        assert_eq!(out.tier, Tier::T2);
        assert_eq!(out.failed, ["exec_target", EXEC_TAGS_HOOK]);
        assert!(out.reasons[1].contains("exec_target is not attached"));
    }

    /// The inherit-only group: an LSM program on `task_alloc` under a hook
    /// name of its own, with an fentry twin on `security_task_alloc`. It
    /// requires nothing. It is only attempted where the fork deny is not
    /// attached, so its `--test-reject-program` stand-in is reached through
    /// [`test_reject_for`] (`inherit_programs_have_test_stand_ins`).
    #[test]
    fn inherit_group_is_optional_with_a_twin_and_follows_the_fork_deny() {
        let at = |name: &str| OPTIONAL_LSM.iter().position(|g| g.name == name);
        let (deny, inherit) = (at("resp.task_alloc"), at(INHERIT_GROUP));
        assert!(inherit.is_some(), "no {INHERIT_GROUP} group");
        // `attach_lsm` goes through the groups in order, and this one's
        // attach depends on the fork deny's.
        assert!(deny < inherit, "{deny:?} {inherit:?}");
        let g = &OPTIONAL_LSM[inherit.unwrap()];
        assert_eq!((g.requires, g.twin_requires), (&[][..], &[][..]));
        assert_eq!((g.hooks.len(), g.twins.len()), (1, 1));
        let (h, t) = (g.hooks[0], g.twins[0]);
        assert_eq!((h.name, h.program), (INHERIT_TASK_ALLOC, "trueroot_ifork"));
        assert!(matches!(h.attach, Attach::Lsm("task_alloc")));
        assert_eq!((t.name, t.program), (INHERIT_TWIN, "trueroot_iforkf"));
        assert!(matches!(t.attach, Attach::FEntry("security_task_alloc")));
        assert_eq!(stands_in_for(g), Some(RESP_TASK_ALLOC));
        for other in OPTIONAL_LSM.iter().filter(|o| o.name != INHERIT_GROUP) {
            assert_eq!(stands_in_for(other), None, "{}", other.name);
        }
    }

    /// One program writes a new task's lineage at `task_alloc`: the fork
    /// deny where it attaches, and the inherit-only program only where it
    /// does not. Neither failing lowers the tier, and the inherit-only
    /// program is not listed as failed where it was not needed.
    #[test]
    fn inherit_only_is_attempted_only_where_the_fork_deny_is_not_attached() {
        let (out, tried) = fake_lsm(OPTIONAL_LSM, &[]);
        assert!(tried.contains(&RESP_TASK_ALLOC));
        assert!(!tried.contains(&INHERIT_TASK_ALLOC), "{tried:?}");
        assert!(out.failed.is_empty() && out.reasons.is_empty());
        assert!(!names(&out.attached).contains(&INHERIT_TASK_ALLOC));

        let (out, tried) = fake_lsm(OPTIONAL_LSM, &[RESP_TASK_ALLOC]);
        assert!(tried.contains(&INHERIT_TASK_ALLOC), "{tried:?}");
        assert_eq!(out.tier, Tier::T2);
        assert_eq!(out.failed, [RESP_TASK_ALLOC]);
        assert!(names(&out.attached).contains(&INHERIT_TASK_ALLOC));

        let (out, _) = fake_lsm(OPTIONAL_LSM, &[RESP_TASK_ALLOC, INHERIT_TASK_ALLOC]);
        assert_eq!(
            out.tier,
            Tier::T2,
            "an optional group never lowers the tier"
        );
        assert_eq!(out.failed, [RESP_TASK_ALLOC, INHERIT_TASK_ALLOC]);
        let r = out.reasons.last().unwrap();
        assert!(r.contains(INHERIT_GROUP) && !r.contains("T1"), "{r}");
        assert!(names(&out.attached).contains(&"file_open"));
    }

    /// The fentry twin attaches where neither LSM program on `task_alloc`
    /// is attached: below T2, and at T2 when both failed.
    #[test]
    fn inherit_twin_attaches_only_without_an_lsm_program_on_task_alloc() {
        let wanted = |tier, attached: &[&str]| {
            twins_needed(tier, attached, &[])
                .attach
                .iter()
                .any(|h| h.name == INHERIT_TWIN)
        };
        assert!(!wanted(Tier::T2, &["file_open", RESP_TASK_ALLOC]));
        assert!(!wanted(Tier::T2, &["file_open", INHERIT_TASK_ALLOC]));
        assert!(wanted(Tier::T2, &["file_open"]));
        assert!(wanted(Tier::T1, &[]));
        assert!(wanted(Tier::T0, &[]));
        assert!(!wanted(Tier::Tx, &[]));
    }

    /// Without the BPF LSM, a fork that fails after `security_task_alloc`
    /// frees the task storage the twin wrote only from Linux 6.4 on
    /// (`free_task` calls `bpf_task_storage_free`); before, it would stay
    /// allocated with a freed task as its owner. An unreadable version is
    /// treated as old.
    #[test]
    fn inherit_twin_fits_linux_6_4_and_later() {
        for (kernel, want) in [
            ((7, 2, 0), true),
            ((6, 8, 0), true),
            ((6, 4, 0), true),
            ((6, 3, 13), false),
            ((6, 1, 54), false),
            ((5, 14, 0), false),
            ((0, 0, 0), false),
        ] {
            assert_eq!(inherit_twin_fits(kernel), want, "{kernel:?}");
        }
    }

    /// What a start whose every attach succeeds reports for the twin on a
    /// host of `tier` and `kernel`: whether it is in `hooks_attached`, in
    /// `hooks_failed`, and in `response.inheritance`.
    fn twin_reported(tier: Tier, kernel: (u32, u32, u32), t: &TestSwitches) -> (bool, bool, bool) {
        let twins = twins_for(tier, &[], &[], kernel, t);
        let hooks_attached: Vec<String> = CORE
            .iter()
            .chain(twins.attach.iter().copied())
            .map(|h| h.name.to_string())
            .collect();
        (
            hooks_attached.iter().any(|h| h == INHERIT_TWIN),
            twins.skipped.iter().any(|(name, _)| *name == INHERIT_TWIN),
            crate::response::exec::inheritance_of(&hooks_attached)
                .iter()
                .any(|h| h == INHERIT_TWIN),
        )
    }

    /// On a host without the BPF LSM and a kernel older than 6.4 the twin
    /// is held back: not attached, not failed, not in the inheritance
    /// list, and named as withheld. From 6.4 it is attached.
    #[test]
    fn inherit_twin_is_withheld_from_a_start_below_linux_6_4() {
        let t = TestSwitches::default();
        for tier in [Tier::T1, Tier::T0] {
            for kernel in [(5, 14, 0), (6, 1, 54), (6, 3, 13)] {
                assert_eq!(
                    twin_reported(tier, kernel, &t),
                    (false, false, false),
                    "{tier:?} {kernel:?}: (attached, failed, inheritance)"
                );
                let twins = twins_for(tier, &[], &[], kernel, &t);
                assert_eq!(twins.withheld, [INHERIT_TWIN], "{tier:?} {kernel:?}");
                // The other twins are not touched.
                assert_eq!(
                    twins.attach.len() + 1,
                    twins_needed(tier, &[], &[]).attach.len(),
                    "{tier:?} {kernel:?}"
                );
            }
            for kernel in [(6, 4, 0), (6, 8, 0), (7, 2, 0)] {
                assert_eq!(
                    twin_reported(tier, kernel, &t),
                    (true, false, true),
                    "{tier:?} {kernel:?}: (attached, failed, inheritance)"
                );
                assert!(twins_for(tier, &[], &[], kernel, &t).withheld.is_empty());
            }
        }
        // At T2 with an LSM program on task_alloc there is no twin to hold back.
        let twins = twins_for(Tier::T2, &[RESP_TASK_ALLOC], &[], (5, 14, 0), &t);
        assert!(twins.withheld.is_empty());
    }

    /// A twin held back for the kernel's version is one reason of the
    /// start, which names the twin and the kernel. `status.json` `reasons`
    /// carries it, so `trueroot status` prints it and the coverage event has
    /// it in `tier_reasons`. The line itself does not degrade: such a host
    /// reads `degraded` already, for its tier or its failed hooks.
    #[test]
    fn withheld_inherit_twin_is_a_reason_in_status_and_coverage() {
        use crate::clock::FakeClock;
        use crate::coverage::{CoverageTracker, Enforce, snapshot_from_status};
        use crate::probe::TierDecision;
        use crate::status::{Status, StoreStatus};
        use trueroot_events::CoverageStatus;

        let t = TestSwitches::default();
        let reasons = |tier, attached: &[&str], kernel, t: &TestSwitches| {
            withheld_reasons(&twins_for(tier, attached, &[], kernel, t), kernel)
        };
        // What the first coverage event of a start with `reasons` carries.
        let coverage = |tier: Tier, reasons: &[String]| {
            let status = Status {
                tier: tier.to_string(),
                reasons: reasons.to_vec(),
                store: StoreStatus {
                    open: true,
                    ..StoreStatus::default()
                },
                ..Status::default()
            };
            let clock = std::sync::Arc::new(FakeClock::new(jiff::Timestamp::UNIX_EPOCH));
            let mut tracker = CoverageTracker::new(std::time::Duration::from_secs(60), clock);
            let event = tracker
                .tick(snapshot_from_status(&status, (0, 0), vec![], Enforce::Off))
                .expect("the first tick emits");
            let shown = crate::cli::status::render(
                &status,
                &TierDecision {
                    tier,
                    reasons: status.reasons.clone(),
                },
                None,
                30,
            );
            (event.lineage.unwrap().coverage.unwrap(), shown)
        };

        for tier in [Tier::T1, Tier::T0] {
            for kernel in [(5, 14, 0), (6, 1, 54), (6, 3, 13)] {
                let got = reasons(tier, &[], kernel, &t);
                let want = format!(
                    "security_task_alloc is not attached (tier unchanged): trueroot attaches \
                     it from Linux 6.4 only (this is {}.{}; an older kernel may free a failed \
                     fork's task storage only through the BPF LSM); only the fork program \
                     gives a new task its lineage",
                    kernel.0, kernel.1
                );
                assert_eq!(got, [want.clone()], "{tier:?} {kernel:?}");
                let (cov, shown) = coverage(tier, &got);
                assert_eq!(cov.tier_reasons, got, "{tier:?} {kernel:?}");
                assert_eq!(cov.status, CoverageStatus::Degraded, "{tier:?} {kernel:?}");
                assert!(shown.contains(&format!("reason: {want}\n")), "{shown}");
            }
            // The twin is attached: nothing to say.
            for kernel in [(6, 4, 0), (6, 8, 0), (7, 2, 0)] {
                let got = reasons(tier, &[], kernel, &t);
                assert!(got.is_empty(), "{tier:?} {kernel:?}: {got:?}");
                let (cov, shown) = coverage(tier, &got);
                assert!(cov.tier_reasons.is_empty(), "{:?}", cov.tier_reasons);
                assert!(!shown.contains("security_task_alloc"), "{shown}");
            }
        }
        // At T2 an LSM program on task_alloc writes the lineage: no twin is
        // needed on any kernel, so none is held back.
        for lsm in [RESP_TASK_ALLOC, INHERIT_TASK_ALLOC] {
            for kernel in [(5, 14, 0), (6, 8, 0)] {
                let got = reasons(Tier::T2, &["file_open", lsm], kernel, &t);
                assert!(got.is_empty(), "{lsm} {kernel:?}: {got:?}");
            }
        }
        // At T2 where neither attached the twin is needed and held back. The
        // reason alone leaves the status as it was: what degrades that host
        // is the two failed hooks.
        let both_failed = reasons(Tier::T2, &["file_open"], (5, 14, 0), &t);
        assert_eq!(both_failed.len(), 1, "{both_failed:?}");
        assert_eq!(
            coverage(Tier::T2, &both_failed).0.status,
            CoverageStatus::Partial
        );
        // No sensor, no twin; and the test switch is not a kernel limit.
        assert!(reasons(Tier::Tx, &[], (5, 14, 0), &t).is_empty());
        let off = TestSwitches {
            no_inherit_program: true,
            ..TestSwitches::default()
        };
        assert!(reasons(Tier::T1, &[], (5, 14, 0), &off).is_empty());
    }

    /// `--test-no-inherit-program` leaves out the inherit-only group and
    /// its twin on any kernel, and nothing is named as withheld.
    #[test]
    fn no_inherit_program_holds_back_the_group_and_its_twin() {
        let t = TestSwitches {
            no_inherit_program: true,
            ..TestSwitches::default()
        };
        assert!(optional_groups(&t).iter().all(|g| g.name != INHERIT_GROUP));
        assert_eq!(optional_groups(&t).len() + 1, OPTIONAL_LSM.len());
        assert_eq!(
            optional_groups(&TestSwitches::default()).len(),
            OPTIONAL_LSM.len()
        );
        assert_eq!(
            twin_reported(Tier::T1, (7, 2, 0), &t),
            (false, false, false)
        );
        assert!(
            twins_for(Tier::T1, &[], &[], (7, 2, 0), &t)
                .withheld
                .is_empty()
        );
    }

    /// What a start reports for the lineage writers ([`start_rejecting`]).
    #[derive(Debug)]
    struct RejectedStart {
        /// Every hook an attach was attempted for, in order.
        tried: Vec<&'static str>,
        tier: Tier,
        failed: Vec<String>,
        withheld: Vec<&'static str>,
        /// `status.json` `response.inheritance`.
        inheritance: Vec<String>,
    }

    /// A start at `tier` on `kernel` under `--test-reject-program <reject>`,
    /// through the loader's seams in its order: [`optional_groups`],
    /// [`attach_lsm`], [`twins_for`], then each twin. The fake kernel
    /// refuses a program exactly when it is not the hook's own, so a hook
    /// fails here only by its stand-in, never by being left out.
    fn start_rejecting(tier: Tier, kernel: (u32, u32, u32), reject: Option<&str>) -> RejectedStart {
        let t = TestSwitches {
            reject_program: reject.map(str::to_string),
            ..TestSwitches::default()
        };
        let stand_in =
            |hook: &Hook| hook.program_for(test_reject_for(hook.name, reject)) != hook.program;
        let mut tried = Vec::new();
        let lsm = attach_lsm(tier, &optional_groups(&t), &[], |hook| {
            tried.push(hook.name);
            if stand_in(hook) {
                Err(LoadError::Verifier {
                    program: hook.name.to_string(),
                    log_tail: "infinite loop detected at insn 0".to_string(),
                })
            } else {
                Ok(())
            }
        });
        let lsm_attached = names(&lsm.attached);
        let twins = twins_for(lsm.tier, &lsm_attached, &[], kernel, &t);
        let mut attached: Vec<String> = CORE
            .iter()
            .map(|h| h.name)
            .chain(lsm_attached)
            .map(str::to_string)
            .collect();
        let mut failed = lsm.failed;
        for twin in twins.attach {
            tried.push(twin.name);
            if stand_in(twin) {
                failed.push(twin.name.to_string());
            } else {
                attached.push(twin.name.to_string());
            }
        }
        RejectedStart {
            tried,
            tier: lsm.tier,
            failed,
            withheld: twins.withheld,
            inheritance: crate::response::exec::inheritance_of(&attached),
        }
    }

    /// The inherit-only program and its twin have stand-ins the verifier
    /// rejects, and `--test-reject-program` accepts both names. Without the
    /// switch no hook loads anything but its own program, and a name that
    /// is not a lineage writer's reaches every hook unchanged.
    #[test]
    fn inherit_programs_have_test_stand_ins() {
        let g = OPTIONAL_LSM
            .iter()
            .find(|g| g.name == INHERIT_GROUP)
            .expect("no inherit group");
        let (h, twin) = (g.hooks[0], g.twins[0]);
        assert_eq!(h.test_reject, Some("test_verifier_reject"));
        assert_eq!(twin.test_reject, Some("test_reject_fentry"));
        for name in [INHERIT_TASK_ALLOC, INHERIT_TWIN] {
            assert!(TEST_REJECT_HOOKS.contains(&name), "{name} missing");
        }
        for hook in all_hooks() {
            assert_eq!(test_reject_for(hook.name, None), None, "{}", hook.name);
            assert_eq!(hook.program_for(None), hook.program, "{}", hook.name);
            for other in ["file_open", CLOSE_OBSERVER_REJECT] {
                assert_eq!(test_reject_for(hook.name, Some(other)), Some(other));
            }
            // Only a lineage writer reads a lineage writer's name as its own.
            if !TASK_ALLOC_WRITERS.contains(&hook.name) {
                for writer in TASK_ALLOC_WRITERS {
                    assert_eq!(test_reject_for(hook.name, Some(writer)), Some(writer));
                }
            }
        }
        // The fork deny's own switch is as it was: it alone is rejected.
        assert_eq!(
            test_reject_for(INHERIT_TASK_ALLOC, Some(RESP_TASK_ALLOC)),
            Some(RESP_TASK_ALLOC)
        );
        assert_eq!(
            test_reject_for(INHERIT_TWIN, Some(INHERIT_TASK_ALLOC)),
            Some(INHERIT_TASK_ALLOC)
        );
    }

    /// `--test-reject-program inherit_task_alloc` at T2: the fork deny and
    /// the inherit-only program are both attempted and rejected, the tier
    /// is kept, and the twin takes over where the kernel fits it.
    #[test]
    fn rejected_inherit_program_falls_back_to_the_twin() {
        let reject = Some(INHERIT_TASK_ALLOC);
        let s = start_rejecting(Tier::T2, (6, 8, 0), reject);
        for hook in TASK_ALLOC_WRITERS {
            assert!(s.tried.contains(&hook), "{hook} not attempted: {s:?}");
        }
        assert_eq!(s.tier, Tier::T2);
        assert_eq!(s.failed, [RESP_TASK_ALLOC, INHERIT_TASK_ALLOC]);
        assert!(s.withheld.is_empty());
        assert_eq!(s.inheritance, [INHERIT_TWIN, "sched_process_fork"]);

        // Below 6.4 the twin is withheld, not failed: the fork program alone.
        let s = start_rejecting(Tier::T2, (5, 14, 0), reject);
        assert_eq!(s.failed, [RESP_TASK_ALLOC, INHERIT_TASK_ALLOC]);
        assert!(!s.tried.contains(&INHERIT_TWIN), "{s:?}");
        assert_eq!(s.withheld, [INHERIT_TWIN]);
        assert_eq!(s.inheritance, ["sched_process_fork"]);
    }

    /// `--test-reject-program security_task_alloc`: every lineage writer at
    /// `task_alloc` that is attempted is rejected, at T2 and below, and the
    /// fork program alone is left.
    #[test]
    fn rejected_inherit_twin_leaves_the_fork_program_alone() {
        let reject = Some(INHERIT_TWIN);
        let s = start_rejecting(Tier::T2, (6, 8, 0), reject);
        assert_eq!(s.tier, Tier::T2);
        assert_eq!(s.failed, TASK_ALLOC_WRITERS);
        assert_eq!(s.inheritance, ["sched_process_fork"]);

        for tier in [Tier::T1, Tier::T0] {
            let s = start_rejecting(tier, (6, 8, 0), reject);
            assert!(s.tried.contains(&INHERIT_TWIN), "{tier:?}: {s:?}");
            assert_eq!(s.failed, [INHERIT_TWIN], "{tier:?}");
            assert_eq!(s.inheritance, ["sched_process_fork"], "{tier:?}");
        }

        let s = start_rejecting(Tier::T2, (5, 14, 0), reject);
        assert_eq!(s.failed, [RESP_TASK_ALLOC, INHERIT_TASK_ALLOC]);
        assert_eq!(s.withheld, [INHERIT_TWIN]);
    }

    /// The rejection is a failed attach, not `--test-no-inherit-program`:
    /// the group stays in the list and its hook is attempted. The fork
    /// deny's own switch and a start without one are as before.
    #[test]
    fn inherit_rejection_is_not_the_no_inherit_switch() {
        let t = TestSwitches {
            reject_program: Some(INHERIT_TASK_ALLOC.to_string()),
            ..TestSwitches::default()
        };
        assert!(!t.no_inherit_program);
        assert!(optional_groups(&t).iter().any(|g| g.name == INHERIT_GROUP));

        let s = start_rejecting(Tier::T2, (6, 8, 0), None);
        assert!(!s.tried.contains(&INHERIT_TASK_ALLOC), "{s:?}");
        assert!(s.failed.is_empty(), "{s:?}");
        assert_eq!(s.inheritance, [RESP_TASK_ALLOC, "sched_process_fork"]);

        let s = start_rejecting(Tier::T2, (6, 8, 0), Some(RESP_TASK_ALLOC));
        assert_eq!(s.failed, [RESP_TASK_ALLOC]);
        assert_eq!(s.inheritance, [INHERIT_TASK_ALLOC, "sched_process_fork"]);
    }

    /// The inherit-only programs touch the lineage task storage and no
    /// other map: no marks, no ring buffer, no counter.
    #[test]
    fn inherit_only_programs_reference_the_lineage_storage_only() {
        use trueroot_common::maps;
        let refs = map_references(EBPF_OBJ);
        for program in ["trueroot_ifork", "trueroot_iforkf"] {
            let mut got = refs.get(program).cloned().unwrap_or_default();
            got.dedup();
            assert_eq!(got, [maps::TASK_LINEAGE], "{program}");
        }
    }

    /// W3 Task 13: `fim_observe` runs in every W1 file program, so each of
    /// them (LSM program, twin, the moved-argument variants, and the two
    /// `file_open` programs) looks up both watch maps, itself or through
    /// the `fim_emit` subprogram.
    #[test]
    fn every_file_hook_program_references_fim_maps() {
        let refs = map_references(EBPF_OBJ);
        // The `inode_*` groups only: W1's guard and self-protection groups
        // are optional LSM groups too, but not file programs.
        let programs: Vec<&str> = OPTIONAL_LSM
            .iter()
            .filter(|g| g.name.starts_with("inode_"))
            .flat_map(|g| g.hooks.iter().chain(g.twins))
            .map(|h| h.program)
            .chain(ARG_VARIANTS.iter().flatten().map(|v| v.at_1))
            .chain(
                LSM.iter()
                    .chain(AUDIT)
                    .chain(FIM)
                    .chain(CLOSE_OBSERVERS)
                    .map(|h| h.program),
            )
            .collect();
        assert_eq!(programs.len(), 39, "{programs:?}");
        for p in programs {
            let maps_used = refs.get(p).cloned().unwrap_or_default();
            for m in [maps::FIM_INODE, maps::FIM_DIR] {
                assert!(
                    maps_used.iter().any(|u| u == m),
                    "{p} does not reference {m}: {maps_used:?}"
                );
            }
        }
    }

    /// W3 Task 13: the loader always writes `CONFIG[FIM_ENABLED] = 0`; the
    /// worker turns it on once the watch maps hold the roots.
    #[test]
    fn fim_enabled_slot_is_zero_at_load() {
        let cfg = Config {
            fim_enabled: true,
            ..Config::default()
        };
        let slots = config_slots(&cfg);
        assert!(slots.contains(&(config_idx::FIM_ENABLED, 0)), "{slots:?}");
    }

    #[test]
    fn net_group_is_five_cgroup_hooks() {
        let names: Vec<&str> = NET.iter().map(|h| h.name).collect();
        assert_eq!(
            names,
            [
                "cgroup_connect4",
                "cgroup_connect6",
                "cgroup_sendmsg4",
                "cgroup_sendmsg6",
                "cgroup_skb_ingress"
            ]
        );
        let programs: Vec<&str> = NET.iter().map(|h| h.program).collect();
        assert_eq!(
            programs,
            [
                "trueroot_conn4",
                "trueroot_conn6",
                "trueroot_send4",
                "trueroot_send6",
                "trueroot_dnsin"
            ]
        );
        let rejectable: Vec<(&str, &str)> = NET
            .iter()
            .filter_map(|h| Some((h.name, h.test_reject?)))
            .collect();
        assert_eq!(
            rejectable,
            [
                ("cgroup_connect4", "test_reject_conn"),
                ("cgroup_skb_ingress", "test_reject_skb")
            ]
        );
        for h in NET {
            assert!(!h.name.contains('.'), "bpffs rejects dotted pin names");
            let skb = h.name == "cgroup_skb_ingress";
            assert_eq!(matches!(h.attach, Attach::CgroupSkb), skb, "{}", h.name);
            assert_eq!(
                matches!(h.attach, Attach::CgroupSockAddr),
                !skb,
                "{}",
                h.name
            );
        }
        assert_eq!(NET_CGROUP, "/sys/fs/cgroup");
    }

    /// Each net program fails alone: the hook is listed as failed with a
    /// reason naming it, the other four attach. `attach_net` neither takes
    /// nor returns a tier, so it cannot change one.
    #[test]
    fn a_failed_net_hook_keeps_the_tier() {
        let mut tried = Vec::new();
        let out = attach_net(None, |hook, program| {
            tried.push((hook.name, program));
            if hook.name == "cgroup_connect6" {
                Err(LoadError::Verifier {
                    program: hook.name.to_string(),
                    log_tail: "unknown func bpf_get_socket_cookie#46".to_string(),
                })
            } else {
                Ok(())
            }
        });
        assert_eq!(tried.len(), 5);
        assert_eq!(tried[0], ("cgroup_connect4", "trueroot_conn4"));
        assert_eq!(out.failed, ["cgroup_connect6"]);
        assert_eq!(
            names(&out.attached),
            [
                "cgroup_connect4",
                "cgroup_sendmsg4",
                "cgroup_sendmsg6",
                "cgroup_skb_ingress"
            ]
        );
        assert_eq!(out.reasons.len(), 1, "{:?}", out.reasons);
        let r = &out.reasons[0];
        // `snapshot_from_status` finds a hook's reason by its name.
        assert!(r.contains("verifier rejected cgroup_connect6"), "{r}");
        assert!(r.contains("tier unchanged"), "{r}");

        // `--test-reject-program` swaps only the named hook's program.
        let mut programs = Vec::new();
        attach_net(Some("cgroup_skb_ingress"), |_, program| {
            programs.push(program);
            Ok(())
        });
        assert_eq!(
            programs,
            [
                "trueroot_conn4",
                "trueroot_conn6",
                "trueroot_send4",
                "trueroot_send6",
                "test_reject_skb"
            ]
        );
    }

    const CANDIDATES: [&str; 3] = ["security_file_release", "security_file_free", "__fput"];

    /// W3 Task 14: two mount observers, then the close observer
    /// candidates in the owner's order, all fentry.
    #[test]
    fn fim_group_is_the_mount_observers_and_the_close_candidates() {
        let names: Vec<&str> = FIM.iter().map(|h| h.name).collect();
        assert_eq!(names, ["security_sb_mount", "security_move_mount"]);
        let programs: Vec<&str> = FIM.iter().map(|h| h.program).collect();
        assert_eq!(programs, ["trueroot_sbmnt", "trueroot_mvmnt"]);
        let names: Vec<&str> = CLOSE_OBSERVERS.iter().map(|h| h.name).collect();
        assert_eq!(names, CANDIDATES);
        let programs: Vec<&str> = CLOSE_OBSERVERS.iter().map(|h| h.program).collect();
        assert_eq!(
            programs,
            ["trueroot_frel", "trueroot_ffree", "trueroot_fput"]
        );
        for h in FIM.iter().chain(CLOSE_OBSERVERS) {
            assert!(
                matches!(h.attach, Attach::FEntry(f) if f == h.name),
                "{}",
                h.name
            );
        }
        for h in CLOSE_OBSERVERS {
            assert_eq!(h.test_reject, Some("test_reject_fentry"), "{}", h.name);
        }
    }

    #[test]
    fn fim_group_attaches_at_t2_t1_and_t0() {
        for tier in [Tier::T2, Tier::T1, Tier::T0] {
            let mut tried = Vec::new();
            let out = attach_fim(tier, None, |hook, program| {
                tried.push((hook.name, program));
                Ok(())
            });
            assert_eq!(
                names(&out.attached),
                [
                    "security_sb_mount",
                    "security_move_mount",
                    "security_file_release"
                ],
                "{tier:?}"
            );
            assert_eq!(out.close_observer, Some("security_file_release"));
            assert!(out.failed.is_empty() && out.reasons.is_empty(), "{tier:?}");
            assert_eq!(tried[2], ("security_file_release", "trueroot_frel"));
        }
        let out = attach_fim(Tier::Tx, None, |h, _| -> Result<(), LoadError> {
            panic!("{} attached at Tx", h.name)
        });
        assert!(out.attached.is_empty() && out.failed.is_empty());
        assert_eq!(out.close_observer, None);
    }

    fn rejected(hook: &Hook) -> LoadError {
        LoadError::Verifier {
            program: hook.name.to_string(),
            log_tail: "attach_btf_id: no such function".to_string(),
        }
    }

    #[test]
    fn fim_hook_failure_keeps_tier_and_lists_hook() {
        let out = attach_fim(Tier::T2, None, |hook, _| {
            if hook.name == "security_move_mount" {
                Err(rejected(hook))
            } else {
                Ok(())
            }
        });
        assert_eq!(out.failed, ["security_move_mount"]);
        assert_eq!(
            names(&out.attached),
            ["security_sb_mount", "security_file_release"]
        );
        assert_eq!(out.hook_reasons.len(), 1);
        let (hook, r) = &out.hook_reasons[0];
        assert_eq!(hook, "security_move_mount");
        assert!(r.contains("verifier rejected security_move_mount"), "{r}");
        assert!(r.contains("tier unchanged"), "{r}");
        assert_eq!(out.reasons, [r.clone()]);
    }

    /// A candidate the kernel lacks is not a failure when a later one
    /// attaches; the ones after it are not tried.
    #[test]
    fn close_observer_is_the_first_candidate_that_attaches() {
        let mut tried = Vec::new();
        let out = attach_fim(Tier::T2, None, |hook, program| {
            tried.push(program);
            if hook.name == "security_file_release" {
                Err(rejected(hook))
            } else {
                Ok(())
            }
        });
        assert_eq!(out.close_observer, Some("security_file_free"));
        assert!(out.failed.is_empty() && out.reasons.is_empty());
        assert_eq!(
            tried,
            [
                "trueroot_sbmnt",
                "trueroot_mvmnt",
                "trueroot_frel",
                "trueroot_ffree"
            ]
        );

        // `--test-reject-program security_file_free` swaps that candidate
        // only, so the next one is the observer.
        let mut tried = Vec::new();
        let out = attach_fim(Tier::T1, Some("security_file_free"), |hook, program| {
            tried.push(program);
            match program {
                "trueroot_frel" | "test_reject_fentry" => Err(rejected(hook)),
                _ => Ok(()),
            }
        });
        assert_eq!(out.close_observer, Some("__fput"));
        assert_eq!(
            &tried[2..],
            ["trueroot_frel", "test_reject_fentry", "trueroot_fput"]
        );
    }

    #[test]
    fn close_observer_none_when_all_fail() {
        let out = attach_fim(Tier::T0, None, |hook, _| {
            if CANDIDATES.contains(&hook.name) {
                Err(rejected(hook))
            } else {
                Ok(())
            }
        });
        assert_eq!(out.close_observer, None);
        assert_eq!(out.failed, CANDIDATES);
        let hooks: Vec<&str> = out.hook_reasons.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(hooks, CANDIDATES);
        for (h, r) in &out.hook_reasons {
            assert!(r.contains(&format!("verifier rejected {h}")), "{r}");
            assert!(r.contains("no close observer"), "{r}");
        }

        // `--test-reject-program close_observer` rejects every candidate.
        let mut tried = Vec::new();
        let out = attach_fim(Tier::T2, Some(CLOSE_OBSERVER_REJECT), |hook, program| {
            tried.push(program);
            if program == "test_reject_fentry" {
                Err(rejected(hook))
            } else {
                Ok(())
            }
        });
        assert_eq!(out.close_observer, None);
        assert_eq!(&tried[2..], ["test_reject_fentry"; 3]);
        assert_eq!(
            names(&out.attached),
            ["security_sb_mount", "security_move_mount"]
        );
    }

    #[test]
    fn audit_group_is_the_fentry_file_open_fallback() {
        assert_eq!(AUDIT.len(), 1);
        let h = AUDIT[0];
        assert_eq!(h.name, "security_file_open");
        assert_eq!(h.program, "trueroot_fopenf");
        assert!(matches!(h.attach, Attach::FEntry("security_file_open")));
        assert!(h.test_reject.is_none());
        assert!(audit_needed(Tier::T1) && audit_needed(Tier::T0));
        assert!(!audit_needed(Tier::T2));
    }

    #[test]
    fn reject_hooks_accept_bprm_check_security() {
        for h in ["bprm_check_security", "sched_process_exec", "file_open"] {
            assert!(TEST_REJECT_HOOKS.contains(&h), "{h} missing");
        }
    }

    fn ready_facts() -> GuardFacts {
        GuardFacts {
            kallsyms: Some("ffffffff8b4123a8 D page_offset_base\n".into()),
            la57: false,
            mem_encrypt: false,
            withheld: false,
        }
    }

    #[test]
    fn guard_readiness_names_each_reason() {
        let missing = Err("page_offset_base not in /proc/kallsyms".to_string());
        assert_eq!(guard_readiness(&ready_facts()), Ok(0xffff_ffff_8b41_23a8));
        assert_eq!(
            guard_readiness(&GuardFacts {
                la57: true,
                ..ready_facts()
            }),
            Err("5-level paging".into())
        );
        assert_eq!(
            guard_readiness(&GuardFacts {
                kallsyms: None,
                ..ready_facts()
            }),
            missing
        );
        assert_eq!(
            guard_readiness(&GuardFacts {
                kallsyms: Some("0000000000000000 D page_offset_base\n".into()),
                ..ready_facts()
            }),
            missing
        );
        assert_eq!(
            guard_readiness(&GuardFacts {
                mem_encrypt: true,
                ..ready_facts()
            }),
            Err("memory encryption active".into())
        );
        assert_eq!(
            guard_readiness(&GuardFacts {
                withheld: true,
                ..ready_facts()
            }),
            Err("withheld by test switch".into())
        );
    }

    /// The hooks a T2 daemon with `cfg` attaches, through the functions that
    /// attach them, on a kernel with or without the ACL hooks
    /// ([`NEWER_HOOKS`]) and the `bprm_execve` that [`RECOVER`] fits.
    fn hooks_at_t2(cfg: &Config, acl: bool, recover: bool) -> usize {
        let mut groups = optional_lsm_for(cfg, &TestSwitches::default());
        groups.retain(|g| acl || !NEWER_HOOKS.iter().any(|(hook, _)| *hook == g.name));
        let lsm = attach_lsm(Tier::T2, &groups, &[], |_| Ok(()));
        let params = if recover { Ok(1) } else { Ok(4) };
        let count = attach_xok(None, |_| params.clone(), |_, _| Ok(()));
        let count_on = count.attached.map(|(name, ())| name);
        let (recovery, _) = attach_recover(&params, count_on, |_, _| Ok(()));
        let mut n = CORE.len() + lsm.attached.len();
        n += usize::from(count_on.is_some()) + usize::from(recovery.is_some());
        if cfg.fim_enabled {
            n += attach_fim(Tier::T2, None, |_, _| Ok(())).attached.len();
        }
        if cfg.net_enabled {
            n += attach_net(None, |_, _| Ok(())).attached.len();
        }
        n
    }

    /// What decides the hook count on a T2 distro: (ACL hooks, exec recovery).
    const T2_HOOK_SETS: [(&str, bool, bool); 3] = [
        ("debian12, al2023", false, false),
        ("alma9", true, false),
        ("fedora, ubuntu2404, ubuntu2604, debian13", true, true),
    ];

    /// The server profile, and the defaults with each choice of the groups
    /// that are off in them.
    fn shipped_profiles() -> Vec<(String, Config)> {
        let server = Config::parse(include_str!("../../../packaging/profiles/server.toml"));
        let base = Config::default();
        let mut profiles = vec![("server".to_string(), server.unwrap())];
        for (fim_enabled, av_enabled) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let cfg = Config {
                fim_enabled,
                av_enabled,
                ..base.clone()
            };
            profiles.push((format!("defaults, fim {fim_enabled}, av {av_enabled}"), cfg));
        }
        profiles
    }

    /// `SELF_IDS` holds the new daemon's rows and the old links' at once in
    /// every shipped configuration on every distro. When this fails, a hook
    /// or a map too many was added: at a restart some of the daemon's own
    /// objects would not be protected.
    #[test]
    fn a_restart_fits_in_self_ids_for_every_profile_and_distro() {
        let maps = maps::ALL.len();
        let mut bad = Vec::new();
        for (profile, cfg) in &shipped_profiles() {
            for (distro, acl, recover) in T2_HOOK_SETS {
                let hooks = hooks_at_t2(cfg, acl, recover);
                let one = maps + 1 + 2 * hooks;
                let needed = one + hooks;
                let line = format!(
                    "{profile} on {distro}: {hooks} hooks, {one} rows, {needed} with the \
                     old links, {} with all old objects",
                    one + 2 * hooks
                );
                println!("{line}");
                let mut loading = 0;
                // One that goes at once, one after a while.
                let whole = [0, 3].iter().all(|linger| {
                    let mut host = crate::self_ids::tests::Host::default();
                    (1..=4).all(|_| {
                        let s = host.start(maps, hooks, *linger, 100);
                        loading = loading.max(s.loading);
                        (s.missing, s.exposed, s.rows) == (0, 0, one)
                            && (s.open, s.old_core) == (0, 0)
                    })
                });
                println!("  at most {loading} while it loads");
                if !whole
                    || needed > trueroot_common::SELF_IDS_ROWS as usize
                    || loading > self_ids::ROWS_WHILE_LOADING
                {
                    bad.push(line);
                }
            }
        }
        assert!(bad.is_empty(), "no room at a restart:\n{}", bad.join("\n"));
    }

    /// The hooks 0.1.0-rc.4 attaches with `cfg`, as its daemons reported in VMs:
    /// 41 with the defaults on debian12 and 48 with the server profile on
    /// fedora. Numbers of a published release: they do not follow this
    /// version's tables.
    fn rc4_hooks(cfg: &Config, acl: bool, recover: bool) -> usize {
        41 + 2 * usize::from(acl)
            + usize::from(recover)
            + 3 * usize::from(cfg.fim_enabled)
            + usize::from(cfg.av_enabled)
    }

    /// Someone's fd can keep an old link for the whole wait, which is most of
    /// the shortest `heartbeat_timeout_s`.
    #[test]
    fn the_heartbeat_goes_on_while_old_links_are_waited_for() {
        let beats = std::cell::Cell::new(0);
        let mut wait = old_links_wait(Duration::from_millis(50), || beats.set(beats.get() + 1));
        let mut waits = 1;
        while wait() {
            waits += 1;
        }
        assert_eq!(beats.get(), waits, "beats in {waits} waits");
    }

    /// An upgrade from 0.1.0-rc.4 and going back to it, the oldest version that
    /// is promised for, fit in `SELF_IDS`. That release settles its rows as
    /// this one does, but keeps to 166 of them while it loads, and has 69 maps
    /// and no hook `bprm_committed_creds`.
    ///
    /// Each start pins a new map for every one the other version defines
    /// differently (`an_upgrade_from_rc4_replaces_two_maps` lists them), and the
    /// old one's row is there until the old programs are gone. So it is counted
    /// for those, and for all maps, which is the most a version can change.
    ///
    /// The same for 0.1.0-rc.5: it has that hook and this version's 71 maps, all
    /// defined as here, but not `task_setrlimit`.
    #[test]
    fn rc4_and_this_version_fit_in_self_ids_in_turn() {
        // Maps, how many of them the other version replaces, and hooks more than
        // in 0.1.0-rc.4.
        const OLDER: [(&str, usize, usize, usize); 2] =
            [("0.1.0-rc.4", 69, 2, 0), ("0.1.0-rc.5", 71, 0, 1)];
        let room = trueroot_common::SELF_IDS_ROWS as usize;
        let maps = maps::ALL.len();
        let mut bad = Vec::new();
        let mut in_use = std::collections::BTreeMap::new();
        let profiles = shipped_profiles();
        let cases = OLDER
            .iter()
            .flat_map(|older| profiles.iter().map(move |profile| (older, profile)));
        for ((version, old_maps, replaced, more), (profile, cfg)) in cases {
            for (distro, acl, recover) in T2_HOOK_SETS {
                let ours = (maps, hooks_at_t2(cfg, acl, recover));
                let old = (*old_maps, rc4_hooks(cfg, acl, recover) + more);
                for replace in [*replaced, maps] {
                    let mut host = crate::self_ids::tests::Host::default();
                    host.start(old.0, old.1, 3, 100);
                    host.replace = replace;
                    let turns = [
                        ("upgrade", ours, old),
                        ("back", old, ours),
                        ("upgrade again", ours, old),
                    ];
                    for (turn, (maps, hooks), (_, old_hooks)) in turns {
                        let s = host.start(maps, hooks, 3, 100);
                        let one = maps + 1 + 2 * hooks;
                        // The old links go last.
                        let most = s.loading.max(one + old_hooks);
                        let line = format!(
                            "{version}, {profile} on {distro}, {turn}, {replace} maps replaced: {} rows \
                             while it loads, {} with the old links, {} free of {room}: {s:?}",
                            s.loading,
                            one + old_hooks,
                            room.saturating_sub(most),
                        );
                        println!("{line}");
                        // With all maps replaced the old rows take the place of
                        // core programs until every hook is attached.
                        let core = replace == *replaced && (s.open, s.old_core) != (0, 0);
                        if replace == *replaced {
                            let rows = in_use.entry((*version, turn)).or_insert(0);
                            *rows = most.max(*rows);
                        }
                        if (s.missing, s.exposed, s.rows) != (0, 0, one) || core || most >= room {
                            bad.push(line);
                        }
                    }
                }
            }
        }
        assert!(
            bad.is_empty(),
            "an older release and this version do not fit in SELF_IDS in turn: some of the \
             daemon's own objects would be open by id to a tagged process. A pinned map costs one \
             row, a replaced one two, a hook two and one more for its old link:\n{}",
            bad.join("\n")
        );
        // docs/limitations.md has the largest.
        let in_use: Vec<_> = in_use.into_iter().collect();
        let want = [
            (("0.1.0-rc.4", "back"), 216),
            (("0.1.0-rc.4", "upgrade"), 220),
            (("0.1.0-rc.4", "upgrade again"), 220),
            (("0.1.0-rc.5", "back"), 220),
            (("0.1.0-rc.5", "upgrade"), 221),
            (("0.1.0-rc.5", "upgrade again"), 221),
        ];
        assert_eq!(in_use, want);
    }

    /// [`hooks_at_t2`] against the row counts daemons logged in VMs with the
    /// default configuration ("N object ids in SELF_IDS").
    #[test]
    fn the_hook_count_agrees_with_what_daemons_logged() {
        let rows =
            |acl, recover| maps::ALL.len() + 1 + 2 * hooks_at_t2(&Config::default(), acl, recover);
        assert_eq!(rows(false, false), 158, "debian12");
        assert_eq!(rows(true, false), 162, "alma9");
        assert_eq!(rows(true, true), 164, "fedora");
    }

    #[test]
    fn an_id_that_cannot_be_read_is_named() {
        let ids = vec![
            (self_kind::MAP, "map A".to_string(), Ok(5)),
            (self_kind::LINK, "link of b".to_string(), Err("gone".into())),
        ];
        let (read, unread) = readable(ids);
        let id = SelfId {
            kind: self_kind::MAP,
            id: 5,
        };
        assert_eq!((read, unread), (vec![id], some_lines(&["link of b: gone"])));
    }

    fn some_lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// Notes what is asked of it, and rejects the hooks in `reject`.
    #[derive(Default)]
    struct FakeKernel {
        reject: Vec<String>,
        /// The hooks it was asked to attach, in order.
        tried: Vec<&'static str>,
        /// The links made, and those that still exist.
        links: u32,
        attached: std::rc::Rc<std::cell::Cell<u32>>,
        log: Vec<String>,
    }

    /// Its id is its number.
    #[derive(Debug)]
    struct FakeLink(u32, std::rc::Rc<std::cell::Cell<u32>>);

    impl Drop for FakeLink {
        fn drop(&mut self) {
            self.1.set(self.1.get() - 1);
        }
    }

    impl Kernel for FakeKernel {
        type Link = FakeLink;

        fn attach(&mut self, hook: &Hook, program: &'static str) -> Result<FakeLink, LoadError> {
            self.tried.push(hook.name);
            if self.reject.iter().any(|h| h == hook.name) {
                return Err(LoadError::Missing("a program"));
            }
            self.links += 1;
            self.attached.set(self.attached.get() + 1);
            self.log.push(format!("attach {program} to {}", hook.name));
            Ok(FakeLink(self.links, self.attached.clone()))
        }

        fn link_id(&self, link: &FakeLink) -> Result<u32, String> {
            Ok(link.0)
        }

        fn program_id(&self, _: &str) -> Result<u32, String> {
            Ok(100 + self.links)
        }

        fn guard_maps(&mut self, _: &PinLayout) {
            self.log.push("guard the maps".into());
        }

        fn guard_now(&mut self, kind: u32, what: String, id: Result<u32, String>) {
            self.log.push(format!("guard {kind} {what} {id:?}"));
        }
    }

    /// Before seeding: the maps first, then the link and the program of the
    /// hook that marks foreign code and of each core hook, before the next one
    /// is attached.
    #[test]
    fn the_core_group_is_guarded_by_id_as_it_is_attached() {
        let (link, prog) = (self_kind::LINK, self_kind::PROG);
        for (tier, marks) in [
            (Tier::T2, &marks_group().hooks[0]),
            (Tier::T1, &marks_group().twins[0]),
        ] {
            let mut kernel = FakeKernel::default();
            let out = core_with(&mut kernel, tier, &[]).unwrap();
            assert_eq!(out.attached.len(), 1 + CORE.len());
            let mut want = vec!["guard the maps".to_string()];
            for (n, hook) in (1..).zip(std::iter::once(marks).chain(CORE)) {
                want.push(format!("attach {} to {}", hook.program, hook.name));
                want.push(format!("guard {link} link of {} Ok({n})", hook.name));
                let id = 100 + n;
                want.push(format!("guard {prog} program {} Ok({id})", hook.program));
            }
            assert_eq!(kernel.log, want, "{tier}");
        }
    }

    /// The marking program is loaded first and has the lowest id.
    #[test]
    fn the_core_programs_keep_their_rows_longest() {
        let marks = marks_group().hooks[0].program;
        let names = std::iter::once(marks).chain(CORE.iter().map(|h| h.program));
        let loaded = names.chain([LSM[0].program]).zip(1..);
        let mut loaded: Vec<(&str, u32)> = loaded.collect();
        // The object lists them in no order that means something.
        loaded.reverse();
        assert_eq!(own_programs(loaded.into_iter()), [2, 3, 4, 5, 1, 6]);
    }

    /// `attach`, which every other group uses, is this and the kernel.
    #[test]
    fn a_link_is_guarded_by_id_once_it_is_attached() {
        let mut kernel = FakeKernel::default();
        let link = attach_guarded(&mut kernel, &LSM[0], LSM[0].program).unwrap();
        assert_eq!(link.0, 1);
        let want = [
            format!("attach {} to {}", LSM[0].program, LSM[0].name),
            format!("guard {} link of {} Ok(1)", self_kind::LINK, LSM[0].name),
        ];
        assert_eq!(kernel.log, want);
    }

    #[test]
    fn selfprot_status_covers_every_case() {
        let some = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let attached = some(&["file_open", "task_kill", "bpf_map"]);
        let s = selfprot_status(Tier::T2, &attached, true, None);
        assert_eq!(
            s,
            SelfProtStatus {
                state: "enforce".into(),
                hooks: some(&["task_kill", "bpf_map"]),
                reason: None,
            }
        );
        assert_eq!(
            selfprot_status(Tier::T2, &attached, false, None).state,
            "audit"
        );
        // Rows missing in SELF_IDS: neither `enforce` nor `audit`.
        for enforce in [true, false] {
            let short = selfprot_status(Tier::T2, &attached, enforce, Some("why"));
            assert_eq!(
                (short.state.as_str(), short.reason.as_deref()),
                ("partial", Some("why"))
            );
            assert_eq!(short.hooks, s.hooks);
        }
        let below = selfprot_status(Tier::T1, &some(&["file_open"]), true, Some("why"));
        assert_eq!(
            (below.state.as_str(), below.reason.as_deref()),
            ("off", Some("BPF-LSM not active (tier T1)"))
        );
        assert!(below.hooks.is_empty());
        let none = selfprot_status(Tier::T2, &some(&["file_open"]), true, None);
        assert_eq!(
            (none.state.as_str(), none.reason.as_deref()),
            ("off", Some("no self-protection hook attached"))
        );
    }

    #[test]
    fn guard_status_covers_every_case() {
        use trueroot_common::mode;
        let ok: Result<u64, String> = Ok(1);
        let armed = |m| GuardInputs {
            policy_mode: Some(m),
            tier: Tier::T2,
            attached: true,
            readiness: &ok,
            selftest: Some(true),
        };
        let st = |state: &str, src: &str, reason: Option<&str>| {
            Some(GuardStatus {
                state: state.into(),
                argv_source: src.into(),
                reason: reason.map(Into::into),
                selftest: None,
            })
        };
        let passed = |g: Option<GuardStatus>| {
            g.map(|g| GuardStatus {
                selftest: Some("passed".into()),
                ..g
            })
        };
        // No `[launch_guard]` table: the block is omitted.
        assert_eq!(
            guard_status(&GuardInputs {
                policy_mode: None,
                ..armed(mode::AUDIT)
            }),
            None
        );
        // Armed: the policy's mode, argv from bprm, no reason.
        assert_eq!(
            guard_status(&armed(mode::AUDIT)),
            passed(st("audit", "bprm", None))
        );
        assert_eq!(
            guard_status(&armed(mode::ENFORCE)),
            passed(st("enforce", "bprm", None))
        );
        // Below T2 (no self-test ran).
        assert_eq!(
            guard_status(&GuardInputs {
                tier: Tier::T1,
                attached: false,
                selftest: None,
                ..armed(mode::ENFORCE)
            }),
            st("audit", "exec", Some("BPF-LSM not active (tier T1)"))
        );
        // The guard hook failed.
        assert_eq!(
            guard_status(&GuardInputs {
                attached: false,
                selftest: None,
                ..armed(mode::ENFORCE)
            }),
            st("audit", "exec", Some("bprm_check_security not attached"))
        );
        // Readiness failed.
        let r: Result<u64, String> = Err("5-level paging".into());
        assert_eq!(
            guard_status(&GuardInputs {
                readiness: &r,
                selftest: None,
                ..armed(mode::ENFORCE)
            }),
            st("audit", "exec", Some("5-level paging"))
        );
        // Self-test failed (Task 10).
        assert_eq!(
            guard_status(&GuardInputs {
                selftest: Some(false),
                ..armed(mode::ENFORCE)
            }),
            st("audit", "exec", Some("self-test failed")).map(|g| GuardStatus {
                selftest: Some("failed".into()),
                ..g
            })
        );
    }

    fn xok_tried(
        params: impl Fn(&str) -> Result<usize, String>,
        fails: &[&str],
    ) -> (XokOutcome<()>, Vec<&'static str>) {
        let mut tried = Vec::new();
        let out = attach_xok(None, params, |hook, program| {
            tried.push(program);
            if fails.contains(&program) {
                Err(rejected(hook))
            } else {
                Ok(())
            }
        });
        (out, tried)
    }

    #[test]
    fn xok_candidates_are_fexit_programs_on_their_own_names() {
        let funcs: Vec<&str> = XOK.iter().map(|(h, _)| h.name).collect();
        assert_eq!(funcs, ["bprm_execve", "bprm_execve", "begin_new_exec"]);
        for (h, _) in XOK {
            assert!(XOK_FUNCS.contains(&h.name), "{}", h.name);
            assert!(
                matches!(h.attach, Attach::FExit(f) if f == h.name),
                "{}",
                h.name
            );
            assert!(
                h.program.starts_with("trueroot_") && h.program.len() <= 15,
                "{}",
                h.program
            );
        }
        // A link is pinned under its hook's name: none may be taken.
        let taken = CORE
            .iter()
            .chain(LSM)
            .chain(AUDIT)
            .chain(NET)
            .chain(FIM)
            .chain(CLOSE_OBSERVERS)
            .chain(
                OPTIONAL_LSM
                    .iter()
                    .flat_map(|g| g.hooks.iter().chain(g.twins)),
            );
        for h in taken {
            assert!(!XOK_FUNCS.contains(&h.name), "{}", h.name);
        }
    }

    #[test]
    fn exec_recovery_attaches_to_the_one_parameter_prototype_only() {
        let (link, why) = attach_recover(&Ok(1), Some("bprm_execve"), |h, p| {
            assert_eq!((h.name, p), ("bprm_execve_recover", "trueroot_xrec"));
            Ok(())
        });
        assert_eq!((link, why), (Some(()), None));
        for params in [Ok(4), Ok(2), Err("no such function".to_string())] {
            for count_on in [Some("bprm_execve"), Some("begin_new_exec"), None] {
                let out =
                    attach_recover::<()>(&params, count_on, |_, _| panic!("{params:?}: loaded"));
                assert_eq!(out, (None, None));
            }
        }
    }

    /// Where the count is not on `bprm_execve` although recovery would fit,
    /// recovery is not tried, and that is a reason too.
    #[test]
    fn exec_recovery_not_tried_is_a_reason() {
        for count_on in [Some("begin_new_exec"), None] {
            let (link, why) = attach_recover::<()>(&Ok(1), count_on, |_, _| panic!("loaded"));
            assert!(link.is_none());
            let why = why.expect("a reason");
            assert!(
                why.starts_with("skipped execs are counted, not recovered (tier unchanged): "),
                "{why}"
            );
        }
    }

    /// A rejected recovery program is one reason: no hook is failed for
    /// it, and execs that are skipped are still counted.
    #[test]
    fn exec_recovery_rejected_is_a_reason() {
        let (link, why) =
            attach_recover::<()>(&Ok(1), Some("bprm_execve"), |h, _| Err(rejected(h)));
        assert!(link.is_none());
        let why = why.expect("a reason");
        assert!(
            why.starts_with("skipped execs are counted, not recovered"),
            "{why}"
        );
        assert!(why.contains("tier unchanged"), "{why}");
        assert!(!why.starts_with(crate::xcheck::OFF_REASON), "{why}");
    }

    /// The program is picked by how many parameters `bprm_execve` has:
    /// the return value sits in the context slot after them.
    #[test]
    fn xok_program_follows_the_prototype() {
        let (out, tried) = xok_tried(|_| Ok(1), &[]);
        assert_eq!(out.attached, Some(("bprm_execve", ())));
        assert_eq!(tried, ["trueroot_xok"]);
        assert!(out.off.is_none());

        let (out, tried) = xok_tried(|f| Ok(if f == "bprm_execve" { 4 } else { 1 }), &[]);
        assert_eq!(out.attached, Some(("bprm_execve", ())));
        assert_eq!(tried, ["trueroot_xok4"]);
        assert!(out.off.is_none());
    }

    #[test]
    fn xok_falls_back_to_begin_new_exec() {
        // A prototype no program fits: nothing is loaded against it.
        let (out, tried) = xok_tried(|f| Ok(if f == "bprm_execve" { 2 } else { 1 }), &[]);
        assert_eq!(out.attached, Some(("begin_new_exec", ())));
        assert_eq!(tried, ["trueroot_xbne"]);
        assert!(out.off.is_none());

        // Not in BTF (inlined, or renamed).
        let (out, tried) = xok_tried(
            |f| match f {
                "bprm_execve" => Err("no such function".to_string()),
                _ => Ok(1),
            },
            &[],
        );
        assert_eq!(out.attached, Some(("begin_new_exec", ())));
        assert_eq!(tried, ["trueroot_xbne"]);

        // In BTF, and the kernel refuses the attach.
        let (out, tried) = xok_tried(|_| Ok(1), &["trueroot_xok"]);
        assert_eq!(out.attached, Some(("begin_new_exec", ())));
        assert_eq!(tried, ["trueroot_xok", "trueroot_xbne"]);
        assert!(out.off.is_none());
    }

    /// Without `linux_binprm.mm` the count goes to the function that a check
    /// of a file does not reach, and nothing records a skipped exec, which
    /// is said. The older `bprm_execve` knows no such check.
    #[test]
    fn without_the_mm_of_a_bprm_no_program_reads_the_return_of_an_exec() {
        let gone = [(RAN_A_PROGRAM, "no such member".to_string())];
        for (n, unresolved, want) in [
            (1, &gone[..], "begin_new_exec"),
            (1, &[][..], "bprm_execve"),
            (4, &gone[..], "bprm_execve"),
        ] {
            let params = [Ok(n), Ok(1)];
            let (out, _) = xok_tried(|f| xok_params(f, &params, unresolved), &[]);
            assert_eq!(out.attached, Some((want, ())), "{n} {unresolved:?}");
            let (link, why) = attach_recover(&params[0], Some(want), |_, _| Ok(()));
            assert_eq!(link.is_some(), (n, want) == (1, "bprm_execve"));
            assert_eq!(why.is_some(), want == "begin_new_exec");
        }
    }

    /// Review finding 3: the candidates are alternatives for one check,
    /// not hooks an event class listens on. With none attached the check
    /// is off for one stated reason, and no hook is listed as failed.
    #[test]
    fn xok_none_is_one_reason_and_no_failed_hook() {
        let (out, tried) = xok_tried(
            |f| match f {
                "bprm_execve" => Ok(3),
                _ => Ok(1),
            },
            &["trueroot_xbne"],
        );
        assert_eq!(out.attached, None);
        assert_eq!(tried, ["trueroot_xbne"]);
        let off = out.off.expect("a reason");
        assert!(off.starts_with("the cross-hook exec count is off"), "{off}");
        assert!(off.contains("bprm_execve has 3 parameters"), "{off}");
        assert!(off.contains("verifier rejected begin_new_exec"), "{off}");
        assert!(off.contains("tier unchanged"), "{off}");
    }

    /// `--test-reject-program bprm_execve`: the fallback is what attaches,
    /// whichever prototype the kernel has, and nothing is reported.
    #[test]
    fn xok_test_reject_forces_the_fallback() {
        for n in [1, 4] {
            let mut tried = Vec::new();
            let out = attach_xok(
                Some("bprm_execve"),
                |f| Ok(if f == "bprm_execve" { n } else { 1 }),
                |hook, program| {
                    tried.push(program);
                    if program == "test_reject_fexit" {
                        Err(rejected(hook))
                    } else {
                        Ok(())
                    }
                },
            );
            assert_eq!(tried, ["test_reject_fexit", "trueroot_xbne"]);
            assert_eq!(out.attached, Some(("begin_new_exec", ())));
            assert!(out.off.is_none());
        }
    }
}
