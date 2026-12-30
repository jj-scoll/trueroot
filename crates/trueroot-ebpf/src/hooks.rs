//! The W1 inode hooks: thirteen BPF-LSM programs (the optional LSM groups,
//! T2) and, for each, an fentry twin on `security_<hook>` that runs the same
//! walk where the LSM program is not attached and can never deny. The same
//! pair on `bprm_check_security` gives the `exec_target` hook bit (issue
//! #86).
//!
//! Each entry point only turns its hook's arguments into a
//! [`HookArgs`]; `policy::policy_hook` does the rest.
//!
//! Argument positions. Eight hooks have had the same parameters since
//! before 5.14 and are read at fixed positions (the prototypes each leg's
//! kernel BTF gives are in `docs/spikes/w1-hooks.md`). So are
//! `inode_set_acl` and `inode_remove_acl`, which are newer (6.2, and some
//! older kernels by backport) and have always had the leading parameter; the
//! loader checks that and leaves them out on a kernel without them, which
//! asks the xattr hooks for an ACL. `inode_setattr`,
//! `inode_setxattr` and `inode_removexattr` gained a leading user-namespace
//! or idmap parameter in some kernels (and the hook and its `security_`
//! function do not always agree: alma9's 5.14 has it on
//! `security_inode_setattr` only). Each of those has two programs and two
//! twins, one per position, and the loader attaches the one that matches
//! the prototype in kernel BTF (`ARG_VARIANTS`, `trueroot/src/loader.rs`).
//! One program choosing the position from a `.rodata` global does not
//! verify: the compiler merges the two reads into one load at a variable
//! context offset ("dereference of modified ctx ptr", 5.14;
//! `docs/spikes/w1-hooks.md`).

use aya_ebpf::macros::{fentry, lsm};
use aya_ebpf::programs::{FEntryContext, LsmContext};
use trueroot_common::hook_bit;

use crate::exec::{note_early, note_round};
use crate::offsets::{
    NO_INODE, OFF_BPRM_FILE, OFF_FILE_DENTRY, OFF_IATTR_GID, OFF_IATTR_MODE, OFF_IATTR_UID,
    OFF_IATTR_VALID, dentry_key, file_inode_key, rd,
};
use crate::policy::{HookArgs, launder, policy_hook};
use trueroot_common::attr_bit;

/// `(dir, dentry, ..)`: a new name `dentry` (its directory is its
/// `d_parent`).
#[inline(always)]
fn creates(hook: u32, dentry: u64) -> HookArgs {
    HookArgs {
        hook,
        object: NO_INODE,
        dentry,
        other: 0,
        write: false,
        open_bits: 0,
        attr_mask: 0,
        attr: [0; 3],
    }
}

/// `(dir, dentry)`: the existing `dentry` leaves its directory.
#[inline(always)]
fn removes(hook: u32, dentry: u64) -> HookArgs {
    HookArgs {
        hook,
        object: dentry_key(dentry),
        dentry,
        other: 0,
        write: false,
        open_bits: 0,
        attr_mask: 0,
        attr: [0; 3],
    }
}

/// An attribute change on the existing `dentry`.
#[inline(always)]
fn changes(hook: u32, dentry: u64) -> HookArgs {
    HookArgs {
        hook,
        object: dentry_key(dentry),
        dentry,
        other: 0,
        write: false,
        open_bits: 0,
        attr_mask: 0,
        attr: [0; 3],
    }
}

/// `inode_setattr`: the existing `dentry` and what `attr` (its
/// `struct iattr *`) sets. Mode, uid and gid are each read only under their
/// `ATTR_*` bit: the kernel leaves the others unset (W3). The result is
/// laundered: without it each way through the three bits was verified
/// separately through the whole policy walk (`inode_setattr` 424,564
/// instructions on debian12, against 163,778 before;
/// `docs/spikes/verifier-counts.md`).
#[inline(always)]
fn sets_attrs(dentry: u64, attr: u64) -> HookArgs {
    let mask = rd::<u32>(attr, &OFF_IATTR_VALID).unwrap_or(0);
    let mut v = [mask, 0, 0, 0];
    if mask & attr_bit::MODE != 0 {
        v[1] = u32::from(rd::<u16>(attr, &OFF_IATTR_MODE).unwrap_or(0));
    }
    if mask & attr_bit::UID != 0 {
        v[2] = rd::<u32>(attr, &OFF_IATTR_UID).unwrap_or(0);
    }
    if mask & attr_bit::GID != 0 {
        v[3] = rd::<u32>(attr, &OFF_IATTR_GID).unwrap_or(0);
    }
    // SAFETY: `v` is on this program's stack.
    unsafe { launder(&raw mut v) };
    HookArgs {
        attr_mask: v[0],
        attr: [v[1], v[2], v[3]],
        ..changes(hook_bit::INODE_SETATTR, dentry)
    }
}

/// An LSM program and its fentry twin over one argument reading. `$ret` is
/// the hook's parameter count: a BPF LSM program's argument after the hook's
/// own is the earlier verdict, which is never overturned.
macro_rules! hook_pair {
    (
        $(#[$doc:meta])*
        $lsm:ident, $twin:ident, $hook:tt, $sec:tt, ret $ret:literal,
        |$ctx:ident| $args:expr
    ) => {
        $(#[$doc])*
        #[lsm(hook = $hook)]
        pub fn $lsm(ctx: LsmContext) -> i32 {
            let prev: i32 = ctx.arg($ret);
            if prev != 0 {
                return prev;
            }
            let $ctx = &ctx;
            let a = $args;
            // SAFETY: an LSM hook runs in the task doing the operation.
            unsafe { policy_hook(&a, true) }
        }

        /// The fentry twin of the program above: reports, never denies.
        #[fentry(function = $sec)]
        pub fn $twin(ctx: FEntryContext) -> i32 {
            let $ctx = &ctx;
            let a = $args;
            // SAFETY: `security_<hook>` runs in the task doing the operation.
            unsafe { policy_hook(&a, false) };
            0
        }
    };
}

hook_pair! {
    /// `inode_create(dir, dentry, mode)`.
    trueroot_icre, trueroot_icref, "inode_create", "security_inode_create", ret 3,
    |c| creates(hook_bit::INODE_CREATE, c.arg(1))
}

hook_pair! {
    /// `inode_mknod(dir, dentry, mode, dev)`.
    trueroot_imkn, trueroot_imknf, "inode_mknod", "security_inode_mknod", ret 4,
    |c| creates(hook_bit::INODE_MKNOD, c.arg(1))
}

hook_pair! {
    /// `inode_mkdir(dir, dentry, mode)`.
    trueroot_imkd, trueroot_imkdf, "inode_mkdir", "security_inode_mkdir", ret 3,
    |c| creates(hook_bit::INODE_MKDIR, c.arg(1))
}

hook_pair! {
    /// `inode_symlink(dir, dentry, old_name)`.
    trueroot_isym, trueroot_isymf, "inode_symlink", "security_inode_symlink", ret 3,
    |c| creates(hook_bit::INODE_SYMLINK, c.arg(1))
}

hook_pair! {
    /// `inode_unlink(dir, dentry)`.
    trueroot_iunl, trueroot_iunlf, "inode_unlink", "security_inode_unlink", ret 2,
    |c| removes(hook_bit::INODE_UNLINK, c.arg(1))
}

hook_pair! {
    /// `inode_rmdir(dir, dentry)`.
    trueroot_irmd, trueroot_irmdf, "inode_rmdir", "security_inode_rmdir", ret 2,
    |c| removes(hook_bit::INODE_RMDIR, c.arg(1))
}

hook_pair! {
    /// `inode_link(old_dentry, dir, new_dentry)`: the existing inode gets
    /// the name `new_dentry` in `dir`.
    trueroot_ilnk, trueroot_ilnkf, "inode_link", "security_inode_link", ret 3,
    |c| HookArgs {
        hook: hook_bit::INODE_LINK,
        object: dentry_key(c.arg(0)),
        dentry: c.arg(2),
        other: c.arg(0),
        write: false,
        open_bits: 0,
        attr_mask: 0,
        attr: [0; 3],
    }
}

hook_pair! {
    /// `inode_rename(old_dir, old_dentry, new_dir, new_dentry)`. (The
    /// `security_inode_rename` function has a trailing `flags` the hook
    /// does not get; an exchange calls the hook a second time, swapped.)
    /// `other` is the new name: its inode, when it has one, is the file the
    /// rename replaces.
    trueroot_iren, trueroot_irenf, "inode_rename", "security_inode_rename", ret 4,
    |c| HookArgs {
        hook: hook_bit::INODE_RENAME,
        object: dentry_key(c.arg(1)),
        dentry: c.arg(1),
        other: c.arg(3),
        write: false,
        open_bits: 0,
        attr_mask: 0,
        attr: [0; 3],
    }
}

/// `bprm_check_security(bprm)`, issue #86: the program this exec round runs,
/// `bprm->file` (the file `execve` names, then a `#!` or binfmt_misc
/// interpreter in the next round). The ELF interpreter `PT_INTERP` names is
/// opened later, in `load_elf_binary`, and never reaches this hook, so a
/// class can hold the loader and match only `ld.so <program>`.
#[inline(always)]
fn exec_target(bprm: u64) -> HookArgs {
    let file = rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0);
    HookArgs {
        hook: hook_bit::EXEC_TARGET,
        object: file_inode_key(file),
        dentry: rd::<u64>(file, &OFF_FILE_DENTRY).unwrap_or(0),
        other: 0,
        write: false,
        open_bits: 0,
        attr_mask: 0,
        attr: [0; 3],
    }
}

/// `bprm_check_security(bprm)`: the `exec_target` hook bit. Beside the
/// launch guard on the same hook, as a program of its own (the guard's
/// verifier budget is its own). It also notes the round, for an exec the
/// kernel skips `trueroot_bprm` for (`exec.rs`, "Two writers"), and once
/// more for `trueroot_xcred`. A [`hook_pair`] but for that last note, which
/// the twin has no use for.
#[lsm(hook = "bprm_check_security")]
pub fn trueroot_xtgt(ctx: LsmContext) -> i32 {
    let prev: i32 = ctx.arg(1);
    if prev != 0 {
        return prev;
    }
    let bprm: u64 = ctx.arg(0);
    note_round(bprm);
    note_early(bprm);
    let a = exec_target(bprm);
    // SAFETY: an LSM hook runs in the task doing the operation.
    unsafe { policy_hook(&a, true) }
}

/// The fentry twin of the program above: reports, never denies.
#[fentry(function = "security_bprm_check")]
pub fn trueroot_xtgtf(ctx: FEntryContext) -> i32 {
    let bprm: u64 = ctx.arg(0);
    note_round(bprm);
    let a = exec_target(bprm);
    // SAFETY: `security_bprm_check` runs in the task doing the operation.
    unsafe { policy_hook(&a, false) };
    0
}

/// Two [`hook_pair`]s for a hook whose dentry is its first parameter on some
/// kernels and its second (after an idmap or user namespace) on others:
/// `$lsm0`/`$twin0` read it at position 0, `$lsm1`/`$twin1` at position 1.
/// `$ret` is the parameter count without the leading one. `$build` makes
/// the arguments from the dentry `$d` and `$next()`, the parameter after it
/// (read only when called: a hook may have none).
macro_rules! moved_hook_pairs {
    (
        $(#[$doc:meta])*
        [$lsm0:ident, $twin0:ident, $lsm1:ident, $twin1:ident],
        $hook:tt, $sec:tt, ret $ret:literal,
        |$d:ident, $next:ident| $build:expr
    ) => {
        hook_pair! {
            $(#[$doc])*
            $lsm0, $twin0, $hook, $sec, ret $ret,
            |c| {
                let $d: u64 = c.arg(0);
                let $next = || -> u64 { c.arg(1) };
                $build
            }
        }

        /// As the program above, on a kernel whose hook has the leading
        /// parameter.
        #[lsm(hook = $hook)]
        pub fn $lsm1(ctx: LsmContext) -> i32 {
            let prev: i32 = ctx.arg($ret + 1);
            if prev != 0 {
                return prev;
            }
            let a = {
                let $d: u64 = ctx.arg(1);
                let $next = || -> u64 { ctx.arg(2) };
                $build
            };
            // SAFETY: an LSM hook runs in the task doing the operation.
            unsafe { policy_hook(&a, true) }
        }

        /// The fentry twin for a `security_<hook>` with the leading
        /// parameter: reports, never denies.
        #[fentry(function = $sec)]
        pub fn $twin1(ctx: FEntryContext) -> i32 {
            let a = {
                let $d: u64 = ctx.arg(1);
                let $next = || -> u64 { ctx.arg(2) };
                $build
            };
            // SAFETY: `security_<hook>` runs in the task doing the operation.
            unsafe { policy_hook(&a, false) };
            0
        }
    };
}

moved_hook_pairs! {
    /// `inode_setattr([idmap,] dentry, attr)`.
    [trueroot_isat, trueroot_isatf, trueroot_isat1, trueroot_isat1f],
    "inode_setattr", "security_inode_setattr", ret 2,
    |d, next| sets_attrs(d, next())
}

moved_hook_pairs! {
    /// `inode_setxattr([userns or idmap,] dentry, name, value, size, flags)`.
    [trueroot_isxa, trueroot_isxaf, trueroot_isxa1, trueroot_isxa1f],
    "inode_setxattr", "security_inode_setxattr", ret 5,
    |d, _next| changes(hook_bit::INODE_SETXATTR, d)
}

moved_hook_pairs! {
    /// `inode_removexattr([userns or idmap,] dentry, name)`.
    [trueroot_irxa, trueroot_irxaf, trueroot_irxa1, trueroot_irxa1f],
    "inode_removexattr", "security_inode_removexattr", ret 2,
    |d, _next| changes(hook_bit::INODE_REMOVEXATTR, d)
}

// A POSIX ACL is the extended attribute `system.posix_acl_access` (or
// `_default`), and is one to the policy whichever hook the kernel asks.
hook_pair! {
    /// `inode_set_acl(idmap or userns, dentry, acl_name, kacl)`.
    trueroot_isac, trueroot_isacf, "inode_set_acl", "security_inode_set_acl", ret 4,
    |c| changes(hook_bit::INODE_SETXATTR, c.arg(1))
}

hook_pair! {
    /// `inode_remove_acl(idmap or userns, dentry, acl_name)`.
    trueroot_irac, trueroot_iracf, "inode_remove_acl", "security_inode_remove_acl", ret 3,
    |c| changes(hook_bit::INODE_REMOVEXATTR, c.arg(1))
}
