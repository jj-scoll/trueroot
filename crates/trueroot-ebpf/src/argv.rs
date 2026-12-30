//! argv at exec, and the kernel half of the argv rules in
//! `trueroot::catalogue` (`argv_token`, `gate_token`, unsafe flags).
//!
//! At `sched_process_exec` the new image's argv sits in user memory at
//! `mm->arg_start`, NUL-separated. [`read_args`] walks it with
//! `bpf_probe_read_user_str` reads (128 bytes into a kept slot, [`JUNK`]
//! bytes otherwise) and keeps, for the nine arguments
//! starting at `base` (the command as typed; see `exec.rs`), the first 127
//! bytes and the raw length. A read that returns 128 means "127 or more
//! bytes": the walk continues within the same argument, and its raw length
//! is what the 126/30/122-byte limits are checked against, before any
//! `@version` strip, exactly as `catalogue::argv_token` does.
//!
//! Verifier notes (spike 0.6, `docs/spikes/bprmargv.md`, and the first
//! Task 9 build, which hit the 1M-instruction limit):
//! - the walk's cursor lives in the per-CPU `ARGV_WORK` value and is read
//!   and written with volatile accesses, so loop-head states differ only in
//!   the step counter and prune;
//! - every kept argument slot is zeroed before the walk, so a key is a
//!   fixed-size word copy of the slot (bytes past the NUL are already 0)
//!   instead of a per-byte loop at every call site;
//! - the npm `@version` strip edits the key in place and returns nothing,
//!   so no later instruction depends on where the `@` was (a returned cut
//!   index forked one precise state per byte position).

use core::ffi::c_void;
use core::ptr::{copy_nonoverlapping, read_volatile, write_bytes, write_volatile};

use aya_ebpf::helpers::generated::{bpf_probe_read_kernel_str, bpf_probe_read_user_str};
use trueroot_common::{ArgKey, FlagKey, InodeKey, TaskLineage, interp};

/// Arguments kept, from `base`: `argv[0..=8]` as typed. The token window
/// is `argv[1..=4]`, the gate window `argv[1..=3]`, the unsafe-flag window
/// `argv[1..=8]`.
pub const NREL: usize = 9;
const BUF: u32 = 128;
const BUFU: usize = BUF as usize;
/// Longest matchable argv token / basename (`catalogue::ARG_MAX`).
const ARG_MAX: u32 = 126;
/// Longest matchable unsafe flag (`catalogue::FLAG_MAX`).
const FLAG_MAX: u32 = trueroot_common::FLAG_MAX as u32;
/// Longest matchable gate token (`catalogue::GATE_MAX`).
const GATE_MAX: u32 = 122;
/// Upper bound on string reads per exec. A kept argument's first 127
/// bytes take one 128-byte read; every byte that is not kept (arguments
/// before `base`, the rest of a long argument) is read in [`JUNK`]-byte
/// chunks, so 48 reads cover about 190 KB of argv. A walk that stops
/// before the last argument the rules need is counted in
/// `DROPS[ARGV_TRUNCATED]` (review I4).
const MAX_STEPS: u32 = 48;
/// Size of the reads whose bytes are not kept.
pub const JUNK: u32 = 4096;
const JUNKU: usize = JUNK as usize;

/// `on_exec`'s variables, carried between its phases through map memory
/// (see `exec.rs`): a value loaded from a map is an unknown scalar to the
/// verifier, so the paths of one phase merge before the next instead of
/// multiplying through the rest of the program. Read and written only
/// with volatile accesses, so the compiler cannot forward a constant
/// across a phase either.
#[repr(C)]
pub struct ExecVars {
    pub first: InodeKey,
    pub exe: InodeKey,
    pub file: u64,
    pub arg_start: u64,
    pub arg_end: u64,
    pub rounds: u32,
    pub argc0: u32,
    pub argc: u32,
    pub base: u32,
    pub class: u32,
    /// The task had a lineage before this exec.
    pub had: u32,
    pub self_tags: u32,
    pub child_tags: u32,
    pub any_id: u32,
    pub kind: u32,
    pub id: u32,
    pub added: u32,
    /// Catalogue id of hit m1..m4 (0: no hit or id 0).
    pub ids: [u32; 4],
    /// Hit m1..m4 sets AGENT.
    pub agent: [u32; 4],
    /// The launch guard is not armed and the policy has a `[launch_guard]`
    /// table: an unattended flagged launch gets the exec-time record.
    pub guard_on: u32,
    /// That record is due (phase 6), with the table's mode and selector,
    /// the walk's depth and the allowlisted ancestor.
    pub guard: u32,
    pub guard_mode: u32,
    pub guard_sel: u32,
    pub guard_depth: u32,
    pub guard_parent: InodeKey,
    /// The allowlisted unit's index; `ancestry::NO_UNIT` for none.
    pub guard_unit: u32,
}

/// Field order keeps every word-copied buffer 8-byte aligned: `key.value`
/// and `flag.value` sit 8 bytes into their keys, `heads` right after.
#[repr(C, align(8))]
pub struct ArgvWork {
    pub key: ArgKey,
    pub flag: FlagKey,
    pub v: ExecVars,
    /// The lineage `on_exec` computes.
    pub l: TaskLineage,
    /// Never written: a zero lineage whose bytes the verifier and the
    /// compiler cannot see as constants.
    pub zero: TaskLineage,
    pub heads: [[u8; BUFU]; NREL],
    /// Raw byte length (without the NUL) of each kept argument.
    pub lens: [u32; NREL],
    /// Kept arguments read completely: `heads[..have]` are valid.
    pub have: u32,
    pub i: u32,
    pub acc: u32,
    pub uva: u64,
    /// Scratch of the terminal walk (`ancestry`).
    pub anc: crate::ancestry::AncestryState,
    /// Scratch of the `WEB_UNITS` lookup (`ancestry::web_unit`).
    pub unit: crate::ancestry::WebUnitState,
}

/// [`ArgvWork`] with the room its reads need. The size is part of two pinned
/// maps: another one replaces their pins on upgrade.
#[repr(C, align(8))]
pub struct CpuWork {
    pub w: ArgvWork,
    pub junk: Junk,
}

/// Destination for reads whose bytes are not kept. Nothing reads it.
pub type Junk = [u8; JUNKU];

const _: () = assert!(size_of::<CpuWork>() == 6152);

#[inline(always)]
pub unsafe fn vr<T>(p: *const T) -> T {
    // SAFETY: caller passes a valid pointer.
    unsafe { read_volatile(p) }
}

#[inline(always)]
pub unsafe fn vw<T>(p: *mut T, v: T) {
    // SAFETY: caller passes a valid pointer.
    unsafe { write_volatile(p, v) }
}

/// Reads `argv[base..base + NREL]` (bounded by `argc`) from
/// `[arg_start, arg_end)` into `w.heads` / `w.lens` / `w.have`. Returns
/// true when the walk stopped (read budget or a failed read) before it
/// had read all of them.
///
/// # Safety
/// `w` must point at a map value no other program run uses, `junk` into a
/// map value.
#[inline(always)]
pub unsafe fn read_args(
    w: *mut ArgvWork,
    junk: *mut Junk,
    arg_start: u64,
    arg_end: u64,
    base: u32,
    argc: u32,
) -> bool {
    let want = if argc < base + NREL as u32 {
        argc
    } else {
        base + NREL as u32
    };
    // SAFETY: `w` is a valid map value; all accesses stay inside it.
    unsafe {
        write_bytes((&raw mut (*w).heads).cast::<u64>(), 0, NREL * BUFU / 8);
        write_bytes((&raw mut (*w).lens).cast::<u32>(), 0, NREL);
        vw(&raw mut (*w).have, 0);
        vw(&raw mut (*w).i, 0);
        vw(&raw mut (*w).acc, 0);
        vw(&raw mut (*w).uva, arg_start);
        let mut step: u32 = 0;
        while step < MAX_STEPS {
            step += 1;
            let i = vr(&raw const (*w).i);
            if i >= want {
                break;
            }
            let uva = vr(&raw const (*w).uva);
            if uva >= arg_end {
                break;
            }
            let acc = vr(&raw const (*w).acc);
            let mut head: *mut u8 = core::ptr::null_mut();
            if i >= base && acc == 0 {
                let rel = vr(&(i - base));
                if (rel as usize) < NREL {
                    head = (&raw mut (*w).heads).cast::<u8>().add(rel as usize * BUFU);
                }
            }
            // Two call sites with constant sizes: a kept head, or junk.
            let (n, size) = if head.is_null() {
                let dst = junk.cast::<c_void>();
                (
                    bpf_probe_read_user_str(dst, JUNK, uva as *const c_void),
                    JUNK,
                )
            } else {
                (
                    bpf_probe_read_user_str(head.cast(), BUF, uva as *const c_void),
                    BUF,
                )
            };
            if n <= 0 {
                break;
            }
            let n = n as u32;
            if n < size {
                if i >= base {
                    let rel = vr(&(i - base));
                    if (rel as usize) < NREL {
                        *(&raw mut (*w).lens).cast::<u32>().add(rel as usize) = acc + n - 1;
                        vw(&raw mut (*w).have, rel + 1);
                    }
                }
                vw(&raw mut (*w).i, i + 1);
                vw(&raw mut (*w).acc, 0);
                vw(&raw mut (*w).uva, uva + u64::from(n));
            } else {
                vw(&raw mut (*w).acc, acc + (size - 1));
                vw(&raw mut (*w).uva, uva + u64::from(size - 1));
            }
        }
        vr(&raw const (*w).i) < want && vr(&raw const (*w).uva) < arg_end
    }
}

/// Slot index `j`, re-read and bounds-checked right before use.
#[inline(always)]
fn slot(j: usize) -> Option<usize> {
    // SAFETY: reading a local.
    let j = unsafe { vr(&j) };
    (j < NREL).then_some(j)
}

/// Pointer to kept argument `j`, which must be `< NREL`.
#[inline(always)]
unsafe fn head(w: *mut ArgvWork, j: usize) -> *const u8 {
    // SAFETY: callers pass `j` from `slot`.
    unsafe { (&raw const (*w).heads).cast::<u8>().add(j * BUFU) }
}

#[inline(always)]
unsafe fn len(w: *mut ArgvWork, j: usize) -> u32 {
    match slot(j) {
        // SAFETY: `j < NREL`.
        Some(j) => unsafe { *(&raw const (*w).lens).cast::<u32>().add(j) },
        None => 0,
    }
}

#[inline(always)]
unsafe fn first_byte(w: *mut ArgvWork, j: usize) -> u8 {
    match slot(j) {
        // SAFETY: `j < NREL`.
        Some(j) => unsafe { *head(w, j) },
        None => 0,
    }
}

#[inline(always)]
unsafe fn is_flag(w: *mut ArgvWork, j: usize) -> bool {
    // SAFETY: as for `first_byte`.
    unsafe { first_byte(w, j) == b'-' }
}

/// Argument `j` equals `lit` (at most 3 bytes).
#[inline(always)]
unsafe fn eq(w: *mut ArgvWork, j: usize, lit: &[u8]) -> bool {
    let Some(j) = slot(j) else { return false };
    // SAFETY: `j < NREL`; `lit.len() <= 3 < BUF`.
    unsafe {
        if len(w, j) as usize != lit.len() {
            return false;
        }
        let h = head(w, j);
        let mut k = 0;
        while k < lit.len() {
            if *h.add(k) != lit[k] {
                return false;
            }
            k += 1;
        }
        true
    }
}

/// The first non-flag argument in `from..end` (`end <= 5`).
#[inline(always)]
unsafe fn first_operand(w: *mut ArgvWork, from: usize, end: usize) -> Option<usize> {
    let mut j = from;
    while j < 5 {
        if j >= end {
            return None;
        }
        // SAFETY: j < 5.
        if !unsafe { is_flag(w, j) } {
            return Some(j);
        }
        j += 1;
    }
    None
}

/// How [`set_arg_key`] builds the key from the token's argument.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Token {
    /// The whole argument.
    Whole(usize),
    /// The argument with an npm `@version` cut off.
    NpmStripped(usize),
}

#[inline(always)]
fn whole(j: usize, n: u32) -> Option<Token> {
    (n > 0 && n <= ARG_MAX).then_some(Token::Whole(j))
}

/// The token an exec with interpreter `class` is looked up by: the kernel
/// twin of `catalogue::argv_token`. `have` is the number of kept
/// arguments.
///
/// # Safety
/// `w` must hold a completed [`read_args`].
#[inline(always)]
pub unsafe fn argv_token(w: *mut ArgvWork, class: u32, have: u32) -> Option<Token> {
    let end = if have < 5 { have as usize } else { 5 };
    // SAFETY: every index below is < 5.
    unsafe {
        match class {
            interp::NODE => {
                let mut j = 1;
                while j < 5 {
                    if j >= end {
                        return None;
                    }
                    if !is_flag(w, j) && !eq(w, j, b"run") {
                        return whole(j, len(w, j));
                    }
                    j += 1;
                }
                None
            }
            interp::NPX => {
                let j = first_operand(w, 1, end)?;
                let n = len(w, j);
                (n > 0 && n <= ARG_MAX).then_some(Token::NpmStripped(j))
            }
            interp::PNPM => {
                let j = first_operand(w, 1, end)?;
                if !eq(w, j, b"dlx") {
                    return None;
                }
                let k = first_operand(w, j + 1, end)?;
                let n = len(w, k);
                (n > 0 && n <= ARG_MAX).then_some(Token::NpmStripped(k))
            }
            interp::PYTHON => {
                let mut j = 1;
                while j < 5 {
                    if j >= end {
                        return None;
                    }
                    if eq(w, j, b"-m") {
                        let k = j + 1;
                        return if k < end { whole(k, len(w, k)) } else { None };
                    }
                    if !is_flag(w, j) {
                        return whole(j, len(w, j));
                    }
                    j += 1;
                }
                None
            }
            _ => None,
        }
    }
}

/// Copies `words` u64s; both pointers must be 8-byte aligned.
#[inline(always)]
unsafe fn copy_words(dst: *mut u8, src: *const u8, words: usize) {
    // SAFETY: callers pass aligned, in-bounds buffers.
    unsafe { copy_nonoverlapping(src.cast::<u64>(), dst.cast::<u64>(), words) }
}

/// `w.key = ArgKey { class, token }`, zero-padded. For an npm token the
/// copy is cut at the first `@` (the second when it starts with `@`), as
/// `catalogue::strip_npm_version`; the cut keeps at least one byte.
///
/// # Safety
/// As for [`argv_token`]; `t` from it.
#[inline(always)]
pub unsafe fn set_arg_key(w: *mut ArgvWork, class: u32, t: Token) {
    let (j, strip) = match t {
        Token::Whole(j) => (j, false),
        Token::NpmStripped(j) => (j, true),
    };
    let Some(j) = slot(j) else { return };
    // SAFETY: `j < NREL`; the slot and key value are 128 aligned bytes.
    unsafe {
        let k = &raw mut (*w).key;
        (*k).interp_class = class;
        (*k)._pad = 0;
        let v = (&raw mut (*k).value).cast::<u8>();
        copy_words(v, head(w, j), BUFU / 8);
        if strip {
            // Bytes from the cutting `@` on become 0. Starting at byte 1
            // skips a scope's leading `@`; any other token cannot have `@`
            // at byte 0. The state after each step is only "cut yet or
            // not", so the loop prunes.
            let mut cut = false;
            let mut x = 1;
            while x < BUFU {
                let c = v.add(x);
                if cut {
                    *c = 0;
                } else if *c == b'@' {
                    cut = true;
                    *c = 0;
                }
                x += 1;
            }
        }
    }
}

/// The gate token's argument index: the first non-flag argument of
/// `argv[1..=3]` (`catalogue::gate_token`), if it fits a gate key.
///
/// # Safety
/// As for [`argv_token`].
#[inline(always)]
pub unsafe fn gate_token(w: *mut ArgvWork, have: u32) -> Option<usize> {
    let end = if have < 4 { have as usize } else { 4 };
    // SAFETY: indices < 5.
    let j = unsafe { first_operand(w, 1, end) }?;
    let n = unsafe { len(w, j) };
    (n > 0 && n <= GATE_MAX).then_some(j)
}

/// `w.key = gate key { id, argv[j] }`: the id in native order, then the
/// token (at most 122 bytes, so the slot's bytes 0..124 hold it and zeros).
///
/// # Safety
/// As for [`argv_token`]; `j` from [`gate_token`].
#[inline(always)]
pub unsafe fn set_gate_key(w: *mut ArgvWork, id: u32, j: usize) {
    let Some(j) = slot(j) else { return };
    // SAFETY: `j < NREL`; 31 u32 words = bytes 0..124 of the slot into
    // value[4..128]; both are 4-byte aligned.
    unsafe {
        let k = &raw mut (*w).key;
        (*k).interp_class = interp::GATE;
        (*k)._pad = 0;
        let v = (&raw mut (*k).value).cast::<u32>();
        *v = id;
        copy_nonoverlapping(head(w, j).cast::<u32>(), v.add(1), (BUFU - 4) / 4);
    }
}

/// `w.key = ArgKey { BASENAME, name }` from a kernel string (a dentry
/// name). False when it is empty, unreadable or over 126 bytes.
///
/// # Safety
/// As for [`read_args`].
#[inline(always)]
pub unsafe fn set_basename_key(w: *mut ArgvWork, name: u64) -> bool {
    // SAFETY: writes stay inside `w.key`.
    unsafe {
        let k = &raw mut (*w).key;
        (*k).interp_class = interp::BASENAME;
        (*k)._pad = 0;
        let v = (&raw mut (*k).value).cast::<u8>();
        write_bytes(v.cast::<u64>(), 0, BUFU / 8);
        let n = bpf_probe_read_kernel_str(v.cast(), BUF, name as *const c_void);
        n >= 2 && n <= (ARG_MAX + 1) as i64
    }
}

/// `w.flag = FlagKey { id, argv[j] }` when argument `j` (1..=8) can be an
/// unsafe flag (1..=48 bytes, so the slot's first 56 bytes are the flag
/// and zeros).
///
/// # Safety
/// As for [`argv_token`].
#[inline(always)]
pub unsafe fn set_flag_key(w: *mut ArgvWork, id: u32, j: usize) -> bool {
    let Some(j) = slot(j) else { return false };
    // SAFETY: `j < NREL`; 7 aligned words from the slot into the value.
    unsafe {
        let n = len(w, j);
        if n == 0 || n > FLAG_MAX {
            return false;
        }
        let f = &raw mut (*w).flag;
        (*f).catalogue_id = id;
        (*f)._pad = 0;
        copy_words(
            (&raw mut (*f).value).cast(),
            head(w, j),
            trueroot_common::FLAG_BUF / 8,
        );
        true
    }
}
