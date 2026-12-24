//! W1 launch guard: `lsm/bprm_check_security` (Task 9).
//!
//! An agent CLI from the catalogue, started with one of its permission-skip
//! flags anywhere in argv, by a task with no terminal on it or on any of its
//! 16 nearest ancestors, and with no allowlisted launcher among them, is
//! denied (`-EPERM`) in enforce mode and reported in audit mode.
//!
//! argv is read from the new image's mm, which at this hook is not yet
//! `current->mm`: the strings sit at the user address `bprm->p` there, so the
//! program walks `bprm->mm->pgd` (x86_64, 4-level) to each page's physical
//! address and reads it through the kernel's direct map at
//! `page_offset_base` (`docs/spikes/bprmargv.md`). The loader writes the
//! address of the kernel variable `page_offset_base` into
//! [`PAGE_OFFSET_BASE_ADDR`]; the base itself is read from there on every
//! invocation.
//!
//! The walk's state lives in a `GUARD_SCRATCH` entry keyed by pid, never in
//! per-CPU memory: an LSM program can be preempted, and a second exec on the
//! same CPU would otherwise resume on the first one's cursor. The state is
//! read back volatile each step, so the verifier sees unknown scalars at the
//! top of every step and merges the steps (the phase-boundary pattern of
//! `on_exec`).
//!
//! The loader's self-test (KW1-c) runs the same scan before the guard is
//! armed: an exec of `GUARD_TEST.exe` by a child of the daemon is scanned
//! for the marker the loader stored in `UNSAFE_FLAGS` under
//! [`SELFTEST_ID`], `GUARD_TEST.seen` records the result, and the exec is
//! never denied. The values that choose between the two (catalogue id,
//! mode, selector, executable) are kept in the scratch entry and read back
//! from there, so the verifier sees one scan, not one per branch.
//!
//! Nothing fails open: when the scan cannot reach the last argument (the
//! step budget, or a read that fails) the launch is treated as if a flag
//! was found (`SCAN_INCOMPLETE`), and the terminal and allowlist checks still
//! decide.

use aya_ebpf::bindings::BPF_ANY;
use aya_ebpf::helpers::generated::{
    bpf_get_current_pid_tgid, bpf_get_current_task_btf, bpf_probe_read_kernel,
    bpf_probe_read_kernel_str,
};
use aya_ebpf::programs::LsmContext;
use core::ffi::c_void;
use trueroot_common::{
    FLAG_BUF, FlagKey, InodeKey, KIND_LAUNCH_GUARD, LaunchCfg, RawLaunchGuard, SELFTEST_ID,
    config_idx, drop_idx, guard_flag, mode, tags,
};

use crate::ancestry::{AncestryState, ancestry};
use crate::argv::{JUNK, vr, vw};
use crate::events::{count_drop, fill_header, reserve_alert};
use crate::lineage::{EMPTY, lineage_get};
use crate::maps::{
    ARGV_WORK, CATALOGUE_INODE, GUARD_SCRATCH, GUARD_TEST, LAUNCH_CFG_A, LAUNCH_CFG_B, POLICY_SEL,
    UNSAFE_FLAGS, config, enforcing,
};
use crate::offsets::{
    NO_INODE, OFF_BPRM_ARGC, OFF_BPRM_FILE, OFF_BPRM_MM, OFF_BPRM_P, OFF_MM_PGD, file_inode_key,
    off, parent_tgid_of, rd,
};

/// What each round's `GUARD_SCRATCH` entry starts as. A `.rodata` global,
/// not a stack local: the 64-byte head made `GuardWork` 312 bytes, and a
/// local that size took the guard past the verifier's 512-byte stack
/// limit on 6.1 ("combined stack size of 2 calls is 544").
// SAFETY: an all-zero `GuardWork` is valid (plain integers).
static ZERO_WORK: GuardWork = unsafe { core::mem::zeroed() };

/// The address of the kernel variable `page_offset_base` (from
/// `/proc/kallsyms`), written by the loader. 0 when it could not be read;
/// the loader then never arms the guard.
#[unsafe(no_mangle)]
pub static PAGE_OFFSET_BASE_ADDR: u64 = 0;

const EPERM: i32 = 1;
/// `effective` values, as `RawPolicyMatch.effective`.
pub const EFF_AUDIT: u32 = 0;
const EFF_DENIED: u32 = 1;
const EFF_STALE: u32 = 2;

/// Steps of the argument scan. A step is one argument of at most 63 bytes,
/// or the first 64 bytes of a longer one, or the rest of a page of a longer
/// one. 20 short arguments, or a 6,000-byte argument ahead of the flag, take
/// well under it; two 120,000-byte arguments (60 pages) do not finish.
pub const MAX_STEPS: u32 = 48;
/// The longest flag `UNSAFE_FLAGS` can hold (`catalogue::FLAG_MAX`).
const FLAG_MAX: u32 = trueroot_common::FLAG_MAX as u32;
/// Bytes of each argument read into `head`: more than `FLAG_MAX`, so a
/// head with no NUL is too long to be a flag.
const HEAD: usize = 64;

const PAGE: u64 = 4096;
/// Bits 12..51 of a page-table entry: the physical frame.
const PFN_MASK: u64 = 0x000f_ffff_ffff_f000;
const PRESENT: u64 = 1;
/// `_PAGE_PSE`: a 1 GiB (PUD) or 2 MiB (PMD) page.
const HUGE: u64 = 1 << 7;

/// One exec round's scan, in `GUARD_SCRATCH` (kernel-only value).
#[repr(C)]
pub struct GuardWork {
    /// The terminal walk's state.
    pub anc: AncestryState,
    /// `UNSAFE_FLAGS` key of the current argument's head.
    pub flag: FlagKey,
    /// The first bytes of the current argument; 128 so a read at a variable
    /// offset below 64 of up to 64 bytes stays inside.
    pub head: [u8; 2 * HEAD],
    pub pgd: u64,
    /// The direct-map base (`*page_offset_base`).
    pub base: u64,
    /// User address of the next byte to read.
    pub uva: u64,
    pub argc: u32,
    /// Arguments read to their end.
    pub idx: u32,
    /// 1 while the rest of a long argument is being skipped.
    pub in_arg: u32,
    pub found: u32,
    /// A read failed.
    pub failed: u32,
    /// Size of the current head read, via memory (see [`bounded`]).
    pub size: u32,
    /// The gate's outputs, read back from here after the scan (see the
    /// module comment): the catalogue id whose flags are looked up ...
    pub id: u32,
    /// ... 1 for the self-test's exec ...
    pub test: u32,
    /// ... the `[launch_guard]` mode and the policy selector ...
    pub mode: u32,
    pub sel: u32,
    /// ... and the executable.
    pub exe: InodeKey,
}

/// `v` read back through map memory and masked, so the verifier sees the
/// mask: 6.1 does not carry a bound LLVM proved by a register compare, and
/// LLVM deletes a mask it can prove redundant (spike 0.6, try 1 on
/// debian12).
///
/// # Safety
/// `w` must point at the scratch entry.
#[inline(always)]
unsafe fn bounded(w: *mut GuardWork, v: u32, mask: u32) -> u32 {
    // SAFETY: per the function contract.
    unsafe {
        vw(&raw mut (*w).size, v);
        vr(&raw const (*w).size) & mask
    }
}

/// The page-table entry `idx` of the table at kernel address `table`.
#[inline(always)]
fn entry(table: u64, idx: u64) -> Option<u64> {
    // SAFETY: bpf_probe_read_kernel validates the address.
    unsafe {
        aya_ebpf::helpers::bpf_probe_read_kernel((table + (idx & 511) * 8) as *const u64).ok()
    }
}

/// The direct-map address of user address `va` in the mm whose PGD is at
/// `pgd`, x86_64 with 4-level paging; `None` for an entry that is not
/// present or cannot be read.
#[inline(always)]
fn translate(pgd: u64, base: u64, va: u64) -> Option<u64> {
    let e = entry(pgd, va >> 39)?;
    if e & PRESENT == 0 {
        return None;
    }
    let e = entry(base + (e & PFN_MASK), va >> 30)?;
    if e & PRESENT == 0 {
        return None;
    }
    if e & HUGE != 0 {
        let span = (1u64 << 30) - 1;
        return Some(base + (e & PFN_MASK & !span) + (va & span));
    }
    let e = entry(base + (e & PFN_MASK), va >> 21)?;
    if e & PRESENT == 0 {
        return None;
    }
    if e & HUGE != 0 {
        let span = (1u64 << 21) - 1;
        return Some(base + (e & PFN_MASK & !span) + (va & span));
    }
    let e = entry(base + (e & PFN_MASK), va >> 12)?;
    if e & PRESENT == 0 {
        return None;
    }
    Some(base + (e & PFN_MASK) + (va & (PAGE - 1)))
}

/// The index of the first NUL in `head[..64]`; 64 when there is none.
/// Branch-free: the count of bytes before the first NUL, so the verifier
/// walks one path with a range, not one path per outcome (a branch per
/// byte took the 64-byte head over the 1,000,000-instruction budget on
/// alma9, and over the 8,192 jump-sequence limit when the answer was
/// kept in memory).
///
/// # Safety
/// `w` must point at the scratch entry.
#[inline(always)]
unsafe fn nul_at(w: *mut GuardWork) -> u32 {
    let (mut z, mut seen) = (0u32, 0u32);
    let mut k = 0;
    while k < HEAD {
        // SAFETY: `k < 64 < head.len()`.
        let b = u32::from(unsafe { vr((&raw const (*w).head).cast::<u8>().add(k)) });
        // 1 from the first NUL on: `b - 1` wraps (top bit set) only at 0.
        seen |= b.wrapping_sub(1) >> 31;
        z += seen ^ 1;
        k += 1;
    }
    z
}

/// Reads the current argument's head into `head` (zeroed first): the bytes
/// up to the page end, and when there is no NUL among them and fewer than
/// 64 were read, the rest from the next page. Returns the head's length
/// (64: at least that long), or `None` when a read failed.
///
/// # Safety
/// `w` must point at the scratch entry.
#[inline(always)]
unsafe fn read_head(w: *mut GuardWork, kva: u64, uva: u64) -> Option<u32> {
    // SAFETY: `w` is the scratch entry; every size and offset is masked to
    // stay inside `head`.
    unsafe {
        let h = (&raw mut (*w).head).cast::<u64>();
        let mut k = 0;
        while k < 2 * HEAD / 8 {
            vw(h.add(k), 0);
            k += 1;
        }
        let avail = PAGE - (uva & (PAGE - 1));
        let first = if avail < HEAD as u64 {
            avail
        } else {
            HEAD as u64
        };
        let first = bounded(w, first as u32, 127);
        let dst = (&raw mut (*w).head).cast::<c_void>();
        if bpf_probe_read_kernel(dst, first, kva as *const c_void) != 0 {
            return None;
        }
        let z = nul_at(w);
        if z < first || first >= HEAD as u32 {
            return Some(z);
        }
        // No NUL before the page end: the argument goes on in the next page.
        let next = translate(
            vr(&raw const (*w).pgd),
            vr(&raw const (*w).base),
            uva + avail,
        )?;
        let at = bounded(w, first, 63) as usize;
        let rest = bounded(w, HEAD as u32 - first, 63);
        let dst = (&raw mut (*w).head).cast::<u8>().add(at).cast::<c_void>();
        if bpf_probe_read_kernel(dst, rest, next as *const c_void) != 0 {
            return None;
        }
        Some(nul_at(w))
    }
}

/// Whether the head (length `len`, 1..=48) is one of catalogue entry
/// `id`'s unsafe flags. The key's value is the head up to `len`, zero
/// padded: bytes past the NUL are whatever followed in memory.
///
/// # Safety
/// `w` must point at the scratch entry.
#[inline(always)]
unsafe fn is_flag(w: *mut GuardWork, id: u32, len: u32) -> bool {
    if len == 0 || len > FLAG_MAX {
        return false;
    }
    // SAFETY: `w` is the scratch entry; seven words of `head` and of the key.
    unsafe {
        let f = &raw mut (*w).flag;
        vw(&raw mut (*f).catalogue_id, id);
        vw(&raw mut (*f)._pad, 0);
        let src = (&raw const (*w).head).cast::<u64>();
        let dst = (&raw mut (*f).value).cast::<u64>();
        let mut k = 0u32;
        while k < (FLAG_BUF / 8) as u32 {
            let keep = len.saturating_sub(k * 8);
            let mask = if keep >= 8 {
                u64::MAX
            } else {
                (1u64 << (keep * 8)) - 1
            };
            vw(dst.add(k as usize), vr(src.add(k as usize)) & mask);
            k += 1;
        }
        UNSAFE_FLAGS.get(&*f).is_some()
    }
}

/// One step of the scan. Returns false when the scan is over: the flag was
/// found, every argument was read, or a read failed (`failed` set).
///
/// # Safety
/// `w` must point at the scratch entry.
#[inline(always)]
unsafe fn step(w: *mut GuardWork) -> bool {
    // SAFETY: `w` is the scratch entry; kernel memory is read through the
    // probe helpers only.
    unsafe {
        if vr(&raw const (*w).idx) >= vr(&raw const (*w).argc) {
            return false;
        }
        let uva = vr(&raw const (*w).uva);
        let Some(kva) = translate(vr(&raw const (*w).pgd), vr(&raw const (*w).base), uva) else {
            vw(&raw mut (*w).failed, 1);
            return false;
        };
        if vr(&raw const (*w).in_arg) == 0 {
            let Some(len) = read_head(w, kva, uva) else {
                vw(&raw mut (*w).failed, 1);
                return false;
            };
            if (len as usize) < HEAD {
                // The whole argument is in `head`.
                if is_flag(w, vr(&raw const (*w).id), len) {
                    vw(&raw mut (*w).found, 1);
                    return false;
                }
                vw(&raw mut (*w).uva, uva + u64::from(len) + 1);
                vw(&raw mut (*w).idx, vr(&raw const (*w).idx) + 1);
            } else {
                // Too long to be a flag: skip the rest.
                vw(&raw mut (*w).uva, uva + HEAD as u64);
                vw(&raw mut (*w).in_arg, 1);
            }
            return true;
        }
        // The rest of a long argument, up to its NUL or the page end. Only
        // the length is used: the bytes land in the per-CPU junk buffer,
        // which another program may overwrite at any time.
        let Some(aw) = ARGV_WORK.get_ptr_mut(0) else {
            vw(&raw mut (*w).failed, 1);
            return false;
        };
        let avail = PAGE - (uva & (PAGE - 1));
        let size = bounded(w, avail as u32, 8191);
        let size = if size > JUNK { JUNK } else { size };
        if size == 0 {
            vw(&raw mut (*w).failed, 1);
            return false;
        }
        let n = bpf_probe_read_kernel_str((&raw mut (*aw).junk).cast(), size, kva as *const c_void);
        if n <= 0 {
            vw(&raw mut (*w).failed, 1);
            return false;
        }
        let n = n as u64;
        let ended = if n < u64::from(size) {
            true
        } else {
            // `size` back: the NUL is the page's last byte, or the
            // argument goes on in the next page.
            let mut last = 1u8;
            if bpf_probe_read_kernel(
                (&raw mut last).cast(),
                1,
                (kva + avail - 1) as *const c_void,
            ) != 0
            {
                vw(&raw mut (*w).failed, 1);
                return false;
            }
            last == 0
        };
        vw(&raw mut (*w).uva, uva + n);
        if ended {
            vw(&raw mut (*w).in_arg, 0);
            vw(&raw mut (*w).idx, vr(&raw const (*w).idx) + 1);
        }
        true
    }
}

/// The live policy set's `[launch_guard]` table and selector; `None` when
/// the policy has none.
#[inline(always)]
pub fn launch_cfg() -> Option<(LaunchCfg, u32)> {
    let sel = POLICY_SEL.get(0).copied().unwrap_or(0) & 1;
    let cfg = if sel == 0 {
        LAUNCH_CFG_A.get(0).copied()
    } else {
        LAUNCH_CFG_B.get(0).copied()
    }?;
    (cfg.enabled != 0).then_some((cfg, sel))
}

/// Whether this exec is the loader's self-test: `GUARD_TEST.exe`, run by a
/// child of the daemon.
#[inline(always)]
fn selftest_exec(exe: InodeKey) -> bool {
    let Some(t) = GUARD_TEST.get(0).copied() else {
        return false;
    };
    if t.exe == NO_INODE || t.exe != exe {
        return false;
    }
    // SAFETY: no arguments; LSM programs may call it.
    let task = unsafe { bpf_get_current_task_btf() } as u64;
    let daemon = config(config_idx::DAEMON_TGID);
    daemon != 0 && u64::from(parent_tgid_of(task)) == daemon
}

/// The launch guard.
///
/// # Safety
/// Must be called from the `bprm_check_security` LSM program.
#[inline(always)]
pub unsafe fn on_guard(ctx: &LsmContext) -> i32 {
    // A BPF LSM program's last argument is the previous LSM's verdict:
    // never overturn a denial already made.
    // `bprm_check_security(struct linux_binprm *)` plus the verdict.
    let prev: i32 = ctx.arg(1);
    if prev != 0 {
        return prev;
    }
    let bprm: u64 = ctx.arg(0);
    let exe = file_inode_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0));
    // The self-test runs before the guard is armed (the loader arms it
    // only once the self-test passed).
    let test = selftest_exec(exe);
    let (id, cfg, sel) = if test {
        (SELFTEST_ID, LaunchCfg::default(), 0)
    } else {
        if config(config_idx::GUARD_ARMED) == 0 {
            return 0;
        }
        let Some((cfg, sel)) = launch_cfg() else {
            return 0;
        };
        // SAFETY: a plain map lookup, copied out.
        let Some(entry) = (unsafe { CATALOGUE_INODE.get(&exe) }).copied() else {
            return 0;
        };
        if entry.self_tags & tags::AGENT == 0 {
            return 0;
        }
        (entry.id, cfg, sel)
    };

    // SAFETY: no arguments.
    let pid = unsafe { bpf_get_current_pid_tgid() } as u32;
    // A failed insert must not leave an earlier round's entry in use.
    let w = if GUARD_SCRATCH
        .insert(&pid, &ZERO_WORK, u64::from(BPF_ANY))
        .is_ok()
    {
        GUARD_SCRATCH.get_ptr_mut(&pid)
    } else {
        None
    };
    let Some(w) = w else {
        if test {
            // `seen` stays 0: the self-test fails.
            return 0;
        }
        // No scratch, no scan: as a scan that cannot finish (counted there).
        // SAFETY: as below, with no scan state.
        return unsafe { decide(exe, cfg.mode, sel, None) };
    };

    // SAFETY: `w` is this exec's scratch entry; kernel reads go through the
    // probe helpers.
    unsafe {
        // From here on the gate's outputs are read from the entry only.
        vw(&raw mut (*w).id, id);
        vw(&raw mut (*w).test, u32::from(test));
        vw(&raw mut (*w).mode, cfg.mode);
        vw(&raw mut (*w).sel, sel);
        vw(&raw mut (*w).exe.dev, exe.dev);
        vw(&raw mut (*w).exe.ino, exe.ino);

        let bprm: u64 = ctx.arg(0);
        let mm = rd::<u64>(bprm, &OFF_BPRM_MM).unwrap_or(0);
        vw(&raw mut (*w).pgd, rd::<u64>(mm, &OFF_MM_PGD).unwrap_or(0));
        vw(&raw mut (*w).uva, rd::<u64>(bprm, &OFF_BPRM_P).unwrap_or(0));
        let argc = rd::<i32>(bprm, &OFF_BPRM_ARGC).unwrap_or(0);
        vw(&raw mut (*w).argc, if argc > 0 { argc as u32 } else { 0 });
        let addr = off(&PAGE_OFFSET_BASE_ADDR);
        let base = if addr == 0 {
            None
        } else {
            aya_ebpf::helpers::bpf_probe_read_kernel(addr as *const u64).ok()
        };
        match base {
            Some(b) if b != 0 && vr(&raw const (*w).pgd) != 0 => vw(&raw mut (*w).base, b),
            _ => vw(&raw mut (*w).failed, 1),
        }
        if vr(&raw const (*w).failed) == 0 {
            let mut i = 0;
            while i < MAX_STEPS {
                if !step(w) {
                    break;
                }
                i += 1;
            }
        }
        let r = if vr(&raw const (*w).test) != 0 {
            if let Some(t) = GUARD_TEST.get_ptr_mut(0) {
                vw(&raw mut (*t).seen, vr(&raw const (*w).found));
            }
            0
        } else {
            let exe = InodeKey {
                dev: vr(&raw const (*w).exe.dev),
                ino: vr(&raw const (*w).exe.ino),
            };
            decide(
                exe,
                vr(&raw const (*w).mode),
                vr(&raw const (*w).sel),
                Some(w),
            )
        };
        let _ = GUARD_SCRATCH.remove(&pid);
        r
    }
}

/// The verdict once the scan is over (`w` is `None` when there was no
/// scratch entry: nothing could be scanned).
///
/// # Safety
/// `w`, when given, must point at this exec's scratch entry.
#[inline(always)]
unsafe fn decide(exe: InodeKey, guard_mode: u32, sel: u32, w: Option<*mut GuardWork>) -> i32 {
    // SAFETY: per the function contract.
    let (found, failed, complete) = match w {
        Some(w) => unsafe {
            (
                vr(&raw const (*w).found) != 0,
                vr(&raw const (*w).failed) != 0,
                vr(&raw const (*w).idx) >= vr(&raw const (*w).argc),
            )
        },
        None => (false, true, false),
    };
    if !found && complete && !failed {
        return 0;
    }
    let incomplete = !found;
    if incomplete {
        count_drop(drop_idx::GUARD_SCAN_INCOMPLETE);
        if failed {
            count_drop(drop_idx::GUARD_ARGV_UNREADABLE);
        }
    }
    // SAFETY: no arguments; LSM programs may call it.
    let task = unsafe { bpf_get_current_task_btf() };
    let anc = match w {
        // SAFETY: the walk's state is a field of the scratch entry.
        Some(w) => unsafe { ancestry(task as u64, &raw mut (*w).anc) },
        // Without scratch the walk has nowhere to keep its state: no
        // terminal and no allowlisted parent is assumed (deny on doubt).
        None => crate::ancestry::Ancestry {
            tty: false,
            truncated: false,
            depth: 0,
            allowed: crate::offsets::NO_INODE,
            unit: crate::ancestry::NO_UNIT,
        },
    };
    if anc.tty {
        // A person is present (Decision 12): no record.
        return 0;
    }
    let allowed = anc.allowed.ino != 0;
    let unit_allowed = anc.unit != crate::ancestry::NO_UNIT;
    let effective = if allowed || unit_allowed || guard_mode != mode::ENFORCE {
        EFF_AUDIT
    } else if config(config_idx::ENFORCE_ENABLED) != 1 {
        EFF_AUDIT
    } else if enforcing() {
        EFF_DENIED
    } else {
        EFF_STALE
    };

    if let Some(mut ev) = reserve_alert::<RawLaunchGuard>(drop_idx::POLICY_MATCH) {
        let r = ev.as_mut_ptr();
        // SAFETY: `r` is the zeroed reservation; `task` is the current task.
        unsafe {
            let lp = lineage_get(task);
            let l = lp.map_or(EMPTY, |p| *p);
            fill_header(
                &raw mut (*r).hdr,
                KIND_LAUNCH_GUARD,
                size_of::<RawLaunchGuard>(),
                task as u64,
                &l,
            );
            (*r).effective = effective;
            (*r).mode = guard_mode;
            let mut flags = 0;
            if allowed {
                flags |= guard_flag::PARENT_ALLOWED;
                (*r).parent_exe = anc.allowed;
            }
            if unit_allowed {
                flags |= guard_flag::PARENT_UNIT;
                (*r).unit_idx = anc.unit;
            }
            if incomplete {
                flags |= guard_flag::SCAN_INCOMPLETE;
            }
            if found && let Some(w) = w {
                flags |= guard_flag::FLAG_FOUND;
                let src = (&raw const (*w).flag.value).cast::<u64>();
                let dst = (&raw mut (*r).flag).cast::<u64>();
                let mut k = 0;
                while k < FLAG_BUF / 8 {
                    *dst.add(k) = vr(src.add(k));
                    k += 1;
                }
            }
            (*r).flags = flags;
            (*r).depth = anc.depth;
            (*r).policy_gen = config(config_idx::POLICY_GEN_A + sel) as u32;
            (*r).exe = exe;
        }
        ev.submit(0);
    }
    if effective == EFF_DENIED { -EPERM } else { 0 }
}
