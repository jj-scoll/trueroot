//! The `file_open` policy walk, shared by `lsm/file_open` (T2) and
//! `fentry/security_file_open` (T1/T0, which can never deny).
//!
//! Every W1 file hook enters through [`policy_hook`] (`hooks.rs` has the
//! `inode_*` entry points), which calls `fim::fim_observe` before
//! anything else and then reads the task's lineage.
//!
//! It reproduces `trueroot_policy::evaluate` (the reference evaluator):
//! - `sel = POLICY_SEL[0]` is read once, and only that set is used, so a
//!   hook sees one whole policy generation across an A/B swap;
//! - the class is looked up for the name the hook is about and, for a link
//!   or a rename, for both names, the new one first ([`class_at`]): the inode in
//!   `OBJ_CLASS`, else `(directory, name)` in `NAMED`, else the nearest of
//!   `DIR_WALK_DEPTH` parent directories in `DIR_CLASS` whose depth reaches
//!   down to the name, else, for a write or a change of names, a class's
//!   `names` ([`any_dir_class`]);
//! - a rule applies on the hooks its class lists (`RuleEntry.hooks`; 0 is
//!   `file_open`); `file_write` is a `file_open` with `FMODE_WRITE`,
//!   `file_exec` one with `__FMODE_EXEC` in `f_flags`; `exec_target` is
//!   `bprm_check_security`'s `bprm->file` (`hooks.rs`);
//! - an entry matches when `tag_mask & tags != 0` and the opener
//!   (`current->mm->exe_file`'s inode) is not in its opener set, or is in
//!   it but runs foreign code, or is not known to have been started as that
//!   program (`foreign.rs`): that voids every exception;
//! - the decision is the first matching enforce-mode deny, else the first
//!   matching deny, else the first matching allow, else the first deny that
//!   only its opener set kept from matching (enforce mode first), which is
//!   let through and recorded as `EXCEPTED`, else no match.
//!
//! One `RawPolicyMatch` is emitted per invocation unless the decision is no
//! match, stamped with the generation of the set walked
//! (`CONFIG[POLICY_GEN_A + sel]`).
//!
//! A task with no lineage tag ends the walk at once, except on `file_open`
//! of a decoy (`UNTAGGED_OBJ`, issue #83): [`untagged_pick`] decides that
//! open as an audit deny, recorded and never enforced.

use aya_ebpf::helpers::generated::{bpf_probe_read_kernel, bpf_probe_read_kernel_str};
use aya_ebpf::{bindings::task_struct, helpers::generated::bpf_get_current_task_btf};
use trueroot_common::{
    ANY_DIR_CHILD_DEV, ANY_DIR_DEV, CLASS_UNPLACED, DIR_WALK_DEPTH, DirClass, InodeKey,
    KIND_POLICY_MATCH, MAX_RULES_PER_CLASS, NameKey, OpenerKey, RawPolicyMatch, RuleSet,
    SUFFIX_DEV, SUFFIX_MAX_LEN, action, config_idx, dirs, drop_idx, effective, hook_bit, mode,
    suffix,
};

use crate::events::{count_drop, fill_header, reserve_alert_raw, stamp_seq};
use crate::fim::fim_observe;
use crate::foreign::voids_exceptions;
use crate::lineage::{EMPTY, lineage_get};
use crate::maps::{
    ANY_DIR_A, ANY_DIR_B, DIR_CLASS_A, DIR_CLASS_B, NAMED_A, NAMED_B, OBJ_CLASS_A, OBJ_CLASS_B,
    OPENERS_A, OPENERS_B, POLICY_SEL, RULES_A, RULES_B, UNTAGGED_OBJ_A, UNTAGGED_OBJ_B, config,
    enforcing,
};
use crate::offsets::{
    NO_INODE, OFF_DENTRY_FLAGS, OFF_DENTRY_NAME, OFF_DENTRY_PARENT, OFF_FILE_DENTRY,
    OFF_FILE_FLAGS, OFF_FILE_MODE, OFF_MM_EXE_FILE, OFF_TASK_MM, dentry_key, file_inode_key, rd,
    tgid_of,
};

const EACCES: i32 = 13;
const PATH_LEN: u32 = 256;
const NO_RULE: u32 = u32::MAX;
/// `FMODE_WRITE` in `file.f_mode`.
pub(crate) const FMODE_WRITE: u32 = 2;
/// `__FMODE_EXEC` in `file.f_flags`: `open_exec` opens with it (the
/// program, its ELF interpreter, a `#!` interpreter), and `open(2)` cannot
/// set it (`VALID_OPEN_FLAGS` leaves it out). The flag AppArmor, TOMOYO and
/// Landlock test for an exec open.
const FMODE_EXEC_FLAG: u32 = 0x20;
/// `FMODE_EXEC_FLAG << EXEC_SHIFT` is `hook_bit::FILE_EXEC`.
const EXEC_SHIFT: u32 = 8;
const _: () = assert!(FMODE_EXEC_FLAG << EXEC_SHIFT == hook_bit::FILE_EXEC);
const _: () = assert!(FMODE_WRITE == hook_bit::FILE_WRITE);
/// `DCACHE_DISCONNECTED` in `dentry.d_flags`: the dentry was made from a file
/// handle and is not known to be connected to the tree.
const DCACHE_DISCONNECTED: u32 = 0x20;

/// `effective` values (`RawPolicyMatch.effective`).
const EFF_AUDIT: u32 = 0;
const EFF_DENIED: u32 = 1;
const EFF_STALE: u32 = 2;

/// What a reservation is cleared from, in `.rodata`: `events::reserve`'s
/// `memset` is a loop the verifier walks once per byte.
static ZERO: [u8; size_of::<RawPolicyMatch>()] = [0; size_of::<RawPolicyMatch>()];

#[inline(always)]
fn excepted(sel: u32, set: u32, exe: InodeKey) -> bool {
    if set == 0 {
        return false;
    }
    let key = OpenerKey { set, _pad: 0, exe };
    // SAFETY: plain map lookups; the value is not read.
    unsafe {
        if sel == 0 {
            OPENERS_A.get(&key).is_some()
        } else {
            OPENERS_B.get(&key).is_some()
        }
    }
}

/// The class of the name `dentry`, whose inode is `object` (`NO_INODE` for
/// a name that has none yet), and the key of the directory the name is in
/// (zero when unknown). Class 0 is "none".
///
/// 1. `OBJ_CLASS[object]`; a `CLASS_EXCLUDED` value ends the lookup and is
///    returned: no class has that id, and [`any_dir_class`] is not asked.
/// 2. Not for `file_open`: `DIR_CLASS[object]`. Removing, renaming or
///    changing a directory a class names is an operation on that class.
/// 3. `NAMED[(directory, name)]`, for a name of at most 31 bytes.
/// 4. `DIR_CLASS` of up to `DIR_WALK_DEPTH` parents, nearest first; a hit
///    counts when its `depth` reaches down to the name. A walk that ends at
///    the bound below the filesystem root counts `DIR_WALK_TRUNCATED`.
/// 5. `CLASS_UNPLACED` for a dentry that is its own parent because it was
///    made from a file handle: none of 3 and 4 can match it. A pipe, a memfd
///    and the root of a filesystem are their own parent too, without the
///    flag.
///
/// # Safety
/// `dentry` must be 0 or a `struct dentry *` from the running hook.
#[inline(always)]
unsafe fn class_at(sel: u32, hook: u32, object: InodeKey, dentry: u64) -> (u32, InodeKey) {
    let dir = dentry_key(rd::<u64>(dentry, &OFF_DENTRY_PARENT).unwrap_or(0));
    if object != NO_INODE {
        // SAFETY: plain map lookups.
        let class = unsafe {
            if sel == 0 {
                OBJ_CLASS_A.get(&object)
            } else {
                OBJ_CLASS_B.get(&object)
            }
        };
        if let Some(&c) = class {
            return (c, dir);
        }
        if hook != hook_bit::FILE_OPEN
            && let Some(d) = dir_class(sel, &object)
        {
            return (d.class_id, dir);
        }
    }
    if dentry == 0 {
        return (0, dir);
    }
    // `qstr.len` is the four bytes before `qstr.name` (`hash_len`'s upper
    // half, little-endian).
    let len = rd::<u32>(dentry.wrapping_sub(4), &OFF_DENTRY_NAME).unwrap_or(0);
    if dir != NO_INODE
        && len != 0
        && len < 32
        && let Some(name) = rd::<u64>(dentry, &OFF_DENTRY_NAME)
    {
        let mut key = NameKey { dir, name: [0; 32] };
        // SAFETY: at most 32 bytes into `key.name`; a failed read leaves a
        // key that matches nothing.
        unsafe { bpf_probe_read_kernel_str(key.name.as_mut_ptr().cast(), 32, name as *const _) };
        // SAFETY: plain map lookups.
        let class = unsafe {
            if sel == 0 {
                NAMED_A.get(&key)
            } else {
                NAMED_B.get(&key)
            }
        };
        if let Some(&c) = class {
            return (c, dir);
        }
    }
    let mut d = dentry;
    let mut level = 1;
    while level <= DIR_WALK_DEPTH {
        let p = rd::<u64>(d, &OFF_DENTRY_PARENT).unwrap_or(0);
        if p == 0 || p == d {
            if level == 1
                && p != 0
                && rd::<u32>(d, &OFF_DENTRY_FLAGS).is_some_and(|f| f & DCACHE_DISCONNECTED != 0)
            {
                return (CLASS_UNPLACED, dir);
            }
            // The root of the filesystem: nothing above names this one.
            return (0, dir);
        }
        let k = dentry_key(p);
        if k != NO_INODE
            && let Some(c) = dir_class(sel, &k)
            && c.depth >= level
        {
            return (c.class_id, dir);
        }
        d = p;
        level += 1;
    }
    if rd::<u64>(d, &OFF_DENTRY_PARENT).is_some_and(|p| p != 0 && p != d) {
        count_drop(drop_idx::DIR_WALK_TRUNCATED);
    }
    (0, dir)
}

/// Writes the names of the directories `dentry` is in to `out`, nearest
/// first, and returns `RawPolicyMatch.dir_info`. It ends at the root of the
/// filesystem (`dirs::ROOT`), at `dirs::LEVELS` names, when `out` may not
/// hold another, or at one that cannot be read.
///
/// No lock is held: a directory renamed meanwhile can be in it under either
/// name or parts of both. Not inline: the callers have no stack left.
///
/// # Safety
/// `out` must be zeroed and writable, and `dentry` 0 or a `struct dentry *`
/// from the running hook.
#[inline(never)]
unsafe fn dir_names(out: *mut [u8; dirs::LEN], dentry: u64) -> u32 {
    let mut d = rd::<u64>(dentry, &OFF_DENTRY_PARENT).unwrap_or(0);
    if d == dentry {
        // Not connected to its filesystem's tree (opened by handle).
        return 0;
    }
    let mut used = 0u64;
    let mut count = 0;
    while count <= dirs::LEVELS {
        let Some(p) = rd::<u64>(d, &OFF_DENTRY_PARENT) else {
            break;
        };
        if p == d {
            return count | dirs::ROOT;
        }
        if count == dirs::LEVELS || used > (dirs::LEN - dirs::NAME) as u64 {
            break;
        }
        let Some(name) = rd::<u64>(d, &OFF_DENTRY_NAME) else {
            break;
        };
        // SAFETY: `used` leaves `dirs::NAME` bytes of `out`.
        let n = unsafe {
            bpf_probe_read_kernel_str(
                out.cast::<u8>().add(used as usize).cast(),
                dirs::NAME as u32,
                name as *const _,
            )
        };
        // A name and its NUL. What bounds the next write for the verifier is
        // the test of `used` above, not this one.
        if !(2..=dirs::NAME as i64).contains(&n) {
            break;
        }
        used += n as u64;
        count += 1;
        d = p;
    }
    count
}

/// The hooks a class's `names` are looked up on: all but the opens that only
/// read or exec, which are most of what a tagged task does.
const ANY_DIR_HOOKS: u32 = !(hook_bit::FILE_OPEN | hook_bit::FILE_EXEC | hook_bit::EXEC_TARGET);

/// The name of the directory `dentry` as `trueroot_common::dir_word`; 0 when
/// it is longer or cannot be read.
///
/// # Safety
/// `dentry` must be 0 or a `struct dentry *` from the running hook.
#[inline(always)]
unsafe fn dir_word_of(dentry: u64) -> u64 {
    let mut w = [0u64; 2];
    if let Some(name) = rd::<u64>(dentry, &OFF_DENTRY_NAME) {
        // SAFETY: at most 16 bytes into `w`, NUL included.
        unsafe { bpf_probe_read_kernel_str(w.as_mut_ptr().cast(), 16, name as *const _) };
    }
    if w[1] == 0 { w[0] } else { 0 }
}

/// The class whose `names` hold `dentry`, whatever directory that is in; 0
/// for none. Asked last, so a file a class guards by path stays in that
/// class. `trueroot_policy::class_in_any_dir` is the reference.
///
/// # Safety
/// `dentry` must be 0 or a `struct dentry *` from the running hook.
#[inline(always)]
unsafe fn any_dir_class(sel: u32, dentry: u64) -> u32 {
    let row = |key: &NameKey| {
        // SAFETY: plain map lookups; the value is copied out.
        unsafe {
            if sel == 0 {
                ANY_DIR_A.get(key).copied()
            } else {
                ANY_DIR_B.get(key).copied()
            }
        }
    };
    let parent = rd::<u64>(dentry, &OFF_DENTRY_PARENT).unwrap_or(0);
    let mut key = NameKey {
        dir: InodeKey {
            dev: ANY_DIR_DEV,
            // SAFETY: the parent of the hook's dentry.
            ino: unsafe { dir_word_of(parent) },
        },
        name: [0; 32],
    };
    // A name longer than 31 bytes is cut to 31, which no row has.
    if let Some(name) = rd::<u64>(dentry, &OFF_DENTRY_NAME) {
        // SAFETY: at most 32 bytes into `key.name`.
        unsafe { bpf_probe_read_kernel_str(key.name.as_mut_ptr().cast(), 32, name as *const _) };
    }
    if let Some(c) = row(&key) {
        return c;
    }
    key.dir.ino = 0;
    if let Some(c) = row(&key) {
        return c;
    }
    let up = rd::<u64>(parent, &OFF_DENTRY_PARENT).unwrap_or(0);
    // SAFETY: the grandparent of the hook's dentry.
    key.dir.ino = unsafe { dir_word_of(up) };
    key.dir.dev = ANY_DIR_CHILD_DEV;
    // The read below writes no further than its NUL.
    key.name = [0; 32];
    if let Some(name) = rd::<u64>(parent, &OFF_DENTRY_NAME) {
        // SAFETY: as above.
        unsafe { bpf_probe_read_kernel_str(key.name.as_mut_ptr().cast(), 32, name as *const _) };
    }
    row(&key).unwrap_or(0)
}

#[inline(always)]
fn dir_class(sel: u32, key: &InodeKey) -> Option<DirClass> {
    // SAFETY: plain map lookups; the value is copied out.
    unsafe {
        if sel == 0 {
            DIR_CLASS_A.get(key).copied()
        } else {
            DIR_CLASS_B.get(key).copied()
        }
    }
}

/// The name a hook invocation is decided on and its class.
#[repr(C)]
struct Found {
    class: u32,
    /// 1 when the class came from [`any_dir_class`]: the file is guarded for
    /// what it is called and not for where it is. 1 for `CLASS_UNPLACED` as
    /// well, where the place is not known. Else 0. Four bytes, so the
    /// struct has no padding for [`launder`] to read.
    any_dir: u32,
    /// Zero for a name with no inode.
    object: InodeKey,
    dir: InodeKey,
    dentry: u64,
}

/// What the rule walk has picked so far.
#[repr(C)]
struct Pick {
    /// One `RANK_*`, or 0.
    rank: u32,
    rule: u32,
    /// The hook bits the picked rule applied on.
    via: u32,
    /// `effective::EXCEPTION_VOID` when the rule's opener set holds the
    /// opener and foreign code voided that, else 0.
    void: u32,
}

/// [`Pick::rank`], [`Best::rank`]: an enforce-mode deny beats an audit-mode
/// deny, which beats an allow, which beats a deny whose opener is excepted;
/// 0 is no decision.
const RANK_ENFORCE: u32 = 5;
const RANK_DENY: u32 = 4;
const RANK_ALLOW: u32 = 3;
const RANK_EXCEPTED_ENFORCE: u32 = RANK_ENFORCE - EXCEPTED_BY;
const RANK_EXCEPTED: u32 = RANK_DENY - EXCEPTED_BY;
/// How far an exception that holds takes a deny down.
const EXCEPTED_BY: u32 = 3;

/// The strictest decision over the names of one operation, and the name it
/// was taken on. [`consider`] says which of two equally strict ones.
#[repr(C)]
struct Best {
    rank: u32,
    rule_idx: u32,
    via: u32,
    class: u32,
    object: InodeKey,
    dir: InodeKey,
    dentry: u64,
    /// As [`Pick::void`]; 64 bits, so the struct has no padding for
    /// [`launder`] to read.
    void: u64,
}

/// What the record says was decided, for [`launder`].
#[repr(C)]
struct Said {
    action: u32,
    mode: u32,
    effective: u32,
}

/// What every name of one invocation is decided against.
struct Decide {
    sel: u32,
    hook: u32,
    on: u32,
    /// `effective::EXCEPTION_VOID` when no exception counts for the process
    /// (`foreign.rs`).
    void: u32,
    tags: u32,
    opener: InodeKey,
}

/// Decides the name `dentry` (inode `object`) and keeps the decision in
/// `best` when it is stricter than what `best` holds.
///
/// Of two equally strict ones the first stays, which is the new name's: it
/// says where the file is now. The old name of a rename or link replaces it
/// when its file is guarded for its place (an inode, a name in a known
/// directory, a directory). The new name can be one that is guarded in any
/// directory, `.mcp.json` say, and the record of a key moved or linked there
/// would then not show that it was a key. Only the record depends on this:
/// both ranks are equal, so the operation is allowed or denied alike.
///
/// # Safety
/// `dentry` must be 0 or a `struct dentry *` from the running hook; `best`
/// must be on the running program's stack.
#[inline(always)]
unsafe fn consider(c: &Decide, best: &mut Best, object: InodeKey, dentry: u64) {
    // SAFETY: the caller's dentry.
    let (class, dir) = unsafe { class_at(c.sel, c.hook, object, dentry) };
    let mut f = Found {
        class,
        any_dir: u32::from(class == CLASS_UNPLACED),
        object,
        dir,
        dentry,
    };
    // SAFETY: `f` is on this stack.
    unsafe { launder(&raw mut f) };
    if f.class == 0 && c.on & ANY_DIR_HOOKS != 0 {
        // SAFETY: the caller's dentry; `f` is on this stack.
        unsafe {
            f.class = any_dir_class(c.sel, f.dentry);
            f.any_dir = 1;
            launder(&raw mut f);
        }
    }
    // SAFETY: the value stays valid for this program run (RCU).
    let rules: Option<&RuleSet> = unsafe {
        if f.class == 0 {
            None
        } else if c.sel == 0 {
            RULES_A.get(&f.class)
        } else {
            RULES_B.get(&f.class)
        }
    };
    if let Some(rules) = rules {
        // `suffix_only` slots apply only to a name with one of the class's
        // suffixes (web-runtime slice 5).
        let gated = rules.suffix >> suffix::GATE_SHIFT;
        let mut skip = gated;
        // SAFETY: the caller's dentry.
        if gated != 0 && unsafe { suffix_hit(c.sel, f.dentry, rules.suffix) } {
            skip = 0;
        }
        // SAFETY: `skip` is on this stack.
        unsafe { launder(&raw mut skip) };
        // SAFETY: a policy map value, valid for this run.
        let p = unsafe { pick(rules, c, skip) };
        // `best.rank` is 0 until a name matched, so only the second name,
        // the old one of a rename or link, can meet its own rank here.
        let old_by_place = f.any_dir == 0;
        if p.rank > best.rank || (p.rank != 0 && p.rank == best.rank && old_by_place) {
            *best = Best {
                rank: p.rank,
                rule_idx: p.rule,
                via: p.via,
                class: f.class,
                object: f.object,
                dir: f.dir,
                dentry: f.dentry,
                void: u64::from(p.void),
            };
        }
    }
    // SAFETY: `best` is on the caller's stack.
    unsafe { launder(best as *mut Best) };
}

/// The state of [`suffix_hit`]'s scan, laundered each step so that every
/// path through a step continues as one.
#[repr(C)]
struct SuffixScan {
    len: u32,
    lens: u32,
    hit: u32,
    _pad: u32,
    name: u64,
}

/// Whether the name of `dentry` ends with a suffix of the set in `word`
/// (`RuleSet.suffix`): for each length `L` set in its length mask, the
/// name's last `L` bytes are looked up in `NAMED` under
/// `{ SUFFIX_DEV, set }`.
///
/// # Safety
/// `dentry` must be 0 or a `struct dentry *` from the running hook.
#[inline(always)]
unsafe fn suffix_hit(sel: u32, dentry: u64, word: u32) -> bool {
    let mut s = SuffixScan {
        // `qstr.len`, as in `class_at`.
        len: rd::<u32>(dentry.wrapping_sub(4), &OFF_DENTRY_NAME).unwrap_or(0),
        lens: word & suffix::LEN_MASK,
        hit: 0,
        _pad: 0,
        name: rd::<u64>(dentry, &OFF_DENTRY_NAME).unwrap_or(0),
    };
    // On the stack, never per-CPU: a hook can be preempted, and another
    // task's scan on this CPU would then replace the key before its lookup.
    // The name bytes past the longest read stay zero.
    let mut key = NameKey {
        dir: InodeKey {
            dev: SUFFIX_DEV,
            ino: u64::from(word >> suffix::SET_SHIFT),
        },
        name: [0; 32],
    };
    // Unknown to the verifier from here, as a map value's bytes are: a
    // length read and a length skipped then leave the same state.
    // SAFETY: `key` is on this stack.
    unsafe { launder(&raw mut key) };
    for l in 1..=SUFFIX_MAX_LEN as u32 {
        // SAFETY: `s` is on this stack.
        unsafe { launder(&raw mut s) };
        if s.hit == 0 && s.name != 0 && s.lens & (1 << (l - 1)) != 0 && s.len >= l {
            // SAFETY: `l` bytes into `key.name` (32); lengths ascend, so
            // the read covers every byte an earlier one wrote. A failed
            // read zeroes them: a key that matches nothing.
            unsafe {
                bpf_probe_read_kernel(
                    (&raw mut key.name).cast(),
                    l,
                    (s.name + u64::from(s.len - l)) as *const _,
                )
            };
            // SAFETY: plain map lookups; the value is not read.
            let found = unsafe {
                if sel == 0 {
                    NAMED_A.get(&key).is_some()
                } else {
                    NAMED_B.get(&key).is_some()
                }
            };
            if found {
                s.hit = 1;
            }
        }
    }
    s.hit != 0
}

/// The rule of one class that decides this invocation: the first of the
/// highest rank.
///
/// # Safety
/// `rules` must be a policy map value valid for this program run.
#[inline(always)]
unsafe fn pick(rules: &RuleSet, c: &Decide, skip: u32) -> Pick {
    let n = rules.n;
    let mut pick = Pick {
        rank: 0,
        rule: NO_RULE,
        via: 0,
        void: 0,
    };
    for i in 0..MAX_RULES_PER_CLASS {
        if i as u32 >= n {
            break;
        }
        let e = &rules.rules[i];
        // 0 is what a version 1 policy stores: `file_open`.
        let hooks = if e.hooks == 0 {
            hook_bit::FILE_OPEN
        } else {
            e.hooks
        };
        if skip & (1 << i) == 0 && hooks & c.on != 0 && e.tag_mask & c.tags != 0 {
            let named = excepted(c.sel, e.opener_set, c.opener);
            let holds = named && c.void == 0;
            let rank = if e.action == action::DENY {
                let rank = if e.mode == mode::ENFORCE {
                    RANK_ENFORCE
                } else {
                    RANK_DENY
                };
                if holds { rank - EXCEPTED_BY } else { rank }
            } else if e.action == action::ALLOW && !holds {
                RANK_ALLOW
            } else {
                0
            };
            if rank > pick.rank {
                pick = Pick {
                    rank,
                    rule: e.rule_idx,
                    via: hooks & c.on,
                    void: if named { c.void } else { 0 },
                };
            }
        }
        // SAFETY: `pick` is on this stack.
        unsafe { launder(&raw mut pick) };
    }
    pick
}

/// Makes `*p` unknown to the verifier, by having a helper copy it onto
/// itself: every path that reaches the call then continues as one state,
/// instead of the rest of the program being verified once per way the
/// class was found (without it `file_open` took 579,714 instructions to
/// verify on fedora and each inode hook 123,414 to 294,825). The exec
/// program does the same through its per-CPU scratch; a hook that can be
/// preempted keeps the state on its own stack. A failed copy zeroes `*p`:
/// no class, no match.
///
/// # Safety
/// `p` must point at a value of the running program's stack.
#[inline(always)]
pub(crate) unsafe fn launder<T>(p: *mut T) {
    // SAFETY: source and destination are the caller's `T`.
    unsafe { bpf_probe_read_kernel(p.cast(), size_of::<T>() as u32, p.cast()) };
}

/// What one hook invocation is about, as its entry point read it from the
/// hook's arguments.
pub struct HookArgs {
    /// One `trueroot_common::hook_bit`.
    pub hook: u32,
    /// The existing inode acted on; `NO_INODE` when the operation creates
    /// one (or it could not be read).
    pub object: InodeKey,
    /// The `struct dentry *` of the name acted on (the new name for a create
    /// or link, the existing one for a rename); 0 when unknown.
    pub dentry: u64,
    /// The other name of a two-name operation: the existing name for a
    /// link, the new name for a rename (whose inode, if it has one, is the
    /// file the rename replaces); 0 otherwise.
    pub other: u64,
    /// `file_open` only: the file is opened for writing.
    pub write: bool,
    /// `file_open` only: `hook_bit::FILE_WRITE` and `hook_bit::FILE_EXEC`
    /// as the open has them, computed without a branch (each path would
    /// cost a walk of its own in the verifier).
    pub open_bits: u32,
    /// `inode_setattr` only: `iattr.ia_valid` (W3, filled in its Task 15).
    pub attr_mask: u32,
    /// `inode_setattr` only: mode, uid, gid, each 0 unless its `ATTR_*` bit
    /// is in `attr_mask`.
    pub attr: [u32; 3],
}

/// The policy decision for `file`; returns `-EACCES` only when `lsm` and
/// the decision is an enforce-mode deny while `enforcing()` holds.
///
/// # Safety
/// `file` must be the `struct file *` argument of `security_file_open`.
#[inline(always)]
pub unsafe fn policy_file_open(file: u64, lsm: bool) -> i32 {
    let mode = rd::<u32>(file, &OFF_FILE_MODE).unwrap_or(0);
    let flags = rd::<u32>(file, &OFF_FILE_FLAGS).unwrap_or(0);
    let a = HookArgs {
        hook: hook_bit::FILE_OPEN,
        object: file_inode_key(file),
        dentry: rd::<u64>(file, &OFF_FILE_DENTRY).unwrap_or(0),
        other: 0,
        write: mode & FMODE_WRITE != 0,
        open_bits: (mode & FMODE_WRITE) | ((flags & FMODE_EXEC_FLAG) << EXEC_SHIFT),
        attr_mask: 0,
        attr: [0; 3],
    };
    // SAFETY: the current task is the one opening `file`.
    unsafe { policy_hook(&a, lsm) }
}

/// Issue #83 (B2): the decision for a `file_open` by an untagged task. A
/// decoy (`UNTAGGED_OBJ`) whose rule's opener set does not hold the task's
/// executable fills `best` as an audit deny of that rule, which the shared
/// record tail of [`policy_hook`] reports and never enforces; anything else
/// returns false (no record).
///
/// # Safety
/// `a` must be the running `file_open`'s arguments.
#[inline(always)]
unsafe fn untagged_pick(sel: u32, a: &HookArgs, opener: InodeKey, best: &mut Best) -> bool {
    // SAFETY: plain map lookups; the value is copied out.
    let entry = unsafe {
        if sel == 0 {
            UNTAGGED_OBJ_A.get(&a.object)
        } else {
            UNTAGGED_OBJ_B.get(&a.object)
        }
    };
    let Some(&e) = entry else {
        return false;
    };
    if excepted(sel, e.opener_set, opener) {
        return false;
    }
    *best = Best {
        rank: RANK_DENY,
        rule_idx: e.rule_idx,
        via: hook_bit::FILE_OPEN,
        class: e.class_id,
        object: a.object,
        dir: dentry_key(rd::<u64>(a.dentry, &OFF_DENTRY_PARENT).unwrap_or(0)),
        dentry: a.dentry,
        void: 0,
    };
    true
}

/// The policy decision for one hook invocation, for the current task;
/// returns `-EACCES` only when `lsm` and the decision is an enforce-mode
/// deny while `enforcing()` holds.
///
/// [`fim_observe`] runs first, so it sees every invocation; the walk itself
/// ends early for an untagged task (except [`untagged_pick`]'s decoys on
/// `file_open`).
///
/// # Safety
/// Must run in the context of the task performing the operation (an LSM
/// hook or an fentry on its `security_*` function).
#[inline(always)]
pub unsafe fn policy_hook(a: &HookArgs, lsm: bool) -> i32 {
    // Read before `fim_observe`: `a` escapes into that BPF-to-BPF call, so
    // a load after it is not the entry point's constant, and the untagged
    // branch below would be kept (and verified) in every program, not only
    // `file_open` (debian12 `inode_link` 354,506 -> 621,612).
    let hook = a.hook;
    // SAFETY: the hook's own arguments.
    unsafe { fim_observe(a) };
    // SAFETY: no arguments; LSM and tracing programs may call it (5.11+).
    let task: *mut task_struct = unsafe { bpf_get_current_task_btf() };
    // Only the tags: the record looks the rest up again. A copy of the whole
    // lineage held across the walk leaves no room for `suffix_hit`'s key
    // (512-byte stack limit).
    // SAFETY: a `bpf_get_current_task_btf` pointer, as `lineage_get` needs;
    // a non-null lineage pointer is valid for this program run.
    let tags = unsafe { lineage_get(task).map_or(0, |p| (*p).tags) };
    let sel = POLICY_SEL.get(0).copied().unwrap_or(0) & 1;
    // `check` forbids tagged rules with empty tags: an untagged opener
    // matches only an untagged rule's decoy, on `file_open`, and only when
    // the set in force has one. `hook` is a constant in every program, so
    // the others keep only `return 0` here.
    if tags == 0 && (hook != hook_bit::FILE_OPEN || config(config_idx::UNTAGGED_N_A + sel) == 0) {
        return 0;
    }
    let mm = rd::<u64>(task as u64, &OFF_TASK_MM).unwrap_or(0);
    let opener = file_inode_key(rd::<u64>(mm, &OFF_MM_EXE_FILE).unwrap_or(0));

    // Each name of the operation is decided on its own, and the strictest
    // decision wins: a rename or link whose source is in a class that has
    // no rule for this hook must still be refused by the destination's.
    let mut best = Best {
        rank: 0,
        rule_idx: NO_RULE,
        via: 0,
        class: 0,
        object: NO_INODE,
        dir: NO_INODE,
        dentry: 0,
        void: 0,
    };
    if tags == 0 {
        // SAFETY: `hook` is `file_open` here, so `a` is its arguments.
        if !unsafe { untagged_pick(sel, a, opener, &mut best) } {
            return 0;
        }
    } else {
        // The hooks this invocation counts as: a write open is also
        // `file_write`, an exec open also `file_exec`. Four constant masks
        // would have the verifier walk every class lookup once per mask
        // (debian12's file_open passed 1M insns): as an unknown scalar
        // they share one walk. So is the mark, for the same reason.
        let mut known = [a.hook | a.open_bits, 0];
        if voids_exceptions(tgid_of(task as u64), mm, &opener) {
            known[1] = effective::EXCEPTION_VOID;
        }
        // SAFETY: `known` is on this stack.
        unsafe { launder(&raw mut known) };
        let ctx = Decide {
            sel,
            hook: a.hook,
            on: known[0],
            void: known[1],
            tags,
            opener,
        };
        // Straight-line, not a two-step loop: 6.1's CFG check rejects the
        // loop LLVM closes with a fall-through edge ("back-edge from
        // insn"). With two names each is decided by its own inode: a
        // link's `object` is the source's inode, which must not stand for
        // the new name (a source with an `OBJ_CLASS` entry would end the
        // destination's lookup). The new name goes first: `consider` keeps
        // the first of two that are decided alike, except for an old name
        // that is guarded for its place.
        let (one, two) = if hook == hook_bit::INODE_RENAME && a.other != 0 {
            (a.other, a.dentry)
        } else {
            (a.dentry, a.other)
        };
        let first = if two != 0 { dentry_key(one) } else { a.object };
        // SAFETY: the hook's own dentries; `best` is on this stack.
        unsafe { consider(&ctx, &mut best, first, one) };
        if two != 0 {
            // SAFETY: as above.
            unsafe { consider(&ctx, &mut best, dentry_key(two), two) };
        }
    }
    let (action, mode) = match best.rank {
        RANK_ENFORCE | RANK_EXCEPTED_ENFORCE => (action::DENY, mode::ENFORCE),
        RANK_DENY | RANK_EXCEPTED => (action::DENY, mode::AUDIT),
        RANK_ALLOW => (action::ALLOW, mode::AUDIT),
        _ => return 0,
    };

    let would_deny = best.rank == RANK_ENFORCE && lsm;
    let enabled = config(config_idx::ENFORCE_ENABLED) == 1;
    let effective = if best.rank < RANK_ALLOW {
        effective::EXCEPTED
    } else if would_deny && enabled {
        if enforcing() { EFF_DENIED } else { EFF_STALE }
    } else {
        EFF_AUDIT
    };
    let mut said = Said {
        action,
        mode,
        effective,
    };
    // One state from here: the record is verified once per ring already, and
    // once per rank and `effective` on top of that took `inode_rename` past
    // the 1,000,000 instruction limit on debian12's 6.1, which then loads
    // without it and refuses no rename.
    // SAFETY: `said` is on this stack.
    unsafe { launder(&raw mut said) };

    if let Some((mut ev, ring)) = reserve_alert_raw::<RawPolicyMatch>() {
        let r = ev.as_mut_ptr();
        // SAFETY: the reservation is `size_of::<RawPolicyMatch>()` writable
        // bytes, as is `ZERO`; every field is valid all-zero.
        unsafe {
            bpf_probe_read_kernel(
                r.cast(),
                size_of::<RawPolicyMatch>() as u32,
                ZERO.as_ptr().cast(),
            )
        };
        // SAFETY: as for `tags` above.
        let mut l = unsafe { lineage_get(task).map_or(EMPTY, |p| *p) };
        // The tags the rule was picked by, whatever the lineage holds now.
        l.tags = tags;
        // SAFETY: `r` is the zeroed reservation.
        unsafe {
            fill_header(
                &raw mut (*r).hdr,
                KIND_POLICY_MATCH,
                size_of::<RawPolicyMatch>(),
                task as u64,
                &l,
            );
            stamp_seq(&raw mut (*r).hdr, ring);
            (*r).rule_idx = best.rule_idx;
            (*r).class_id = best.class;
            (*r).action = said.action;
            (*r).mode = said.mode;
            (*r).effective = said.effective | best.void as u32;
            (*r).policy_gen = config(config_idx::POLICY_GEN_A + sel) as u32;
            // A write open reports `file_write`, an exec open `file_exec`,
            // when only that made the rule apply.
            (*r).hook = if best.via & hook_bit::FILE_OPEN != 0 {
                hook_bit::FILE_OPEN
            } else {
                best.via
            };
            (*r).opener = opener;
            (*r).object = best.object;
            (*r).parent = best.dir;
            if let Some(name) = rd::<u64>(best.dentry, &OFF_DENTRY_NAME) {
                bpf_probe_read_kernel_str((&raw mut (*r).path).cast(), PATH_LEN, name as *const _);
            }
            (*r).dir_info = dir_names(&raw mut (*r).dirs, best.dentry);
        }
        ev.submit(0);
    } else {
        count_drop(drop_idx::POLICY_MATCH);
    }
    if said.effective == EFF_DENIED {
        -EACCES
    } else {
        0
    }
}
