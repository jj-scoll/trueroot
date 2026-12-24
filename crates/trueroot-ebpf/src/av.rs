//! W2 (antivirus): the kernel's check of a file against the deny table.
//!
//! `AV_DENY` holds the files a scan found bad, keyed by `(dev, ino)` and
//! checked against the change time and size the scan saw (the cookie): a
//! file changed since is another file, and passes. An access to an entry is
//! reported as a `RawAvHit`, at most once per [`AV_REPORT_INTERVAL_NS`] per
//! entry, and refused only when the antivirus is in enforce mode
//! (`AV_CONFIG[MODE] == 1`) while `enforcing()`.
//!
//! Every miss passes: no inode, no entry, an unreadable cookie, a cookie
//! that differs. With no entry in the table (the shipped default: audit
//! mode inserts none) the cost of an executable mapping is one failed
//! lookup.

use aya_ebpf::helpers::generated::{
    bpf_get_current_task_btf, bpf_ktime_get_boot_ns, bpf_probe_read_kernel_str,
};
use trueroot_common::{
    AV_REPORT_INTERVAL_NS, KIND_AV_HIT, RawAvHit, av_config_idx, av_drop_idx, config_idx,
};

use crate::events::{fill_header, reserve_alert_raw, stamp_seq};
use crate::lineage::{EMPTY, lineage_get};
use crate::maps::{AV_CONFIG, AV_DENY, AV_DROPS, config, enforcing};
use crate::offsets::{
    NO_INODE, OFF_DENTRY_NAME, OFF_FILE_DENTRY, OFF_FILE_INODE, OFF_INODE_CTIME_NSEC,
    OFF_INODE_CTIME_SEC, OFF_INODE_SIZE, inode_key, rd,
};

const EACCES: i32 = 13;
const PATH_LEN: u32 = 256;
/// `PROT_EXEC` in `mmap_file`'s `prot`.
pub const PROT_EXEC: u64 = 4;
/// The nanoseconds of a change time. From 6.13 the bits above hold the
/// multigrain flag (`I_CTIME_QUERIED`), which `statx` never shows.
const NSEC_MASK: u32 = 0x3fff_ffff;

/// `effective` values (`RawAvHit.effective`), as `RawPolicyMatch`'s.
const EFF_AUDIT: u32 = 0;
const EFF_DENIED: u32 = 1;
const EFF_STALE: u32 = 2;

#[inline(always)]
fn count(idx: u32) {
    if let Some(p) = AV_DROPS.get_ptr_mut(idx) {
        // SAFETY: a per-CPU slot, valid for the program run.
        unsafe { *p += 1 };
    }
}

/// The verdict on an access of `kind` (`av_hit_kind`) to `file`: 0, or
/// `-EACCES` for a file in the deny table in enforce mode.
///
/// # Safety
/// `file` must be the hook's `struct file *`; must run in an LSM program.
#[inline(always)]
pub unsafe fn known_bad(file: u64, kind: u32) -> i32 {
    let inode = rd::<u64>(file, &OFF_FILE_INODE).unwrap_or(0);
    let object = inode_key(inode);
    if object == NO_INODE {
        return 0;
    }
    let Some(entry) = AV_DENY.get_ptr_mut(&object) else {
        return 0;
    };
    // One read at a time, each with its own return: a value is on the
    // stack only on the path that read it (see `offsets::inode_key`).
    let Some(sec) = rd::<u64>(inode, &OFF_INODE_CTIME_SEC) else {
        return 0;
    };
    let Some(nsec) = rd::<u32>(inode, &OFF_INODE_CTIME_NSEC) else {
        return 0;
    };
    let Some(size) = rd::<u64>(inode, &OFF_INODE_SIZE) else {
        return 0;
    };
    // SAFETY: `entry` is the key's value, valid for this program run.
    // The hit count and the report time are not atomic: two CPUs on one
    // entry can lose a count or report twice, never refuse wrongly.
    let (rule_ref, report) = unsafe {
        if (*entry).ctime_sec != sec
            || (*entry).ctime_nsec != nsec & NSEC_MASK
            || (*entry).size != size
        {
            return 0;
        }
        (*entry).hits = (*entry).hits.saturating_add(1);
        let now = bpf_ktime_get_boot_ns();
        let report = now.wrapping_sub((*entry).last_report_ns) >= AV_REPORT_INTERVAL_NS;
        if report {
            (*entry).last_report_ns = now;
        }
        ((*entry).rule_ref, report)
    };
    let enforce = AV_CONFIG.get(av_config_idx::MODE).copied().unwrap_or(0) == 1;
    let effective = if !enforce || config(config_idx::ENFORCE_ENABLED) != 1 {
        EFF_AUDIT
    } else if enforcing() {
        EFF_DENIED
    } else {
        EFF_STALE
    };
    if report {
        // Not `reserve_alert`: a record neither ring has room for is counted
        // in `AV_DROPS`, not `DROPS`.
        match reserve_alert_raw::<RawAvHit>() {
            Some((mut ev, ring)) => {
                let r = ev.as_mut_ptr();
                // SAFETY: no arguments; the current task is valid for the
                // helper.
                let task = unsafe { bpf_get_current_task_btf() };
                // SAFETY: `task` is the helper's BTF pointer; the value is
                // copied out at once.
                let l = unsafe { lineage_get(task) }.map_or(EMPTY, |p| unsafe { *p });
                // SAFETY: the reservation is size_of::<RawAvHit>() writable
                // bytes and valid all-zero; zeroed before the sequence.
                unsafe {
                    core::ptr::write_bytes(r, 0, 1);
                    stamp_seq(r.cast(), ring);
                    fill_header(
                        &raw mut (*r).hdr,
                        KIND_AV_HIT,
                        size_of::<RawAvHit>(),
                        task as u64,
                        &l,
                    );
                    (*r).kind = kind;
                    (*r).effective = effective;
                    (*r).object = object;
                    (*r).rule_ref = rule_ref;
                    // The file's name only (`path_full` stays 0).
                    if let Some(name) = rd::<u64>(file, &OFF_FILE_DENTRY)
                        .and_then(|d| rd::<u64>(d, &OFF_DENTRY_NAME))
                    {
                        bpf_probe_read_kernel_str(
                            (&raw mut (*r).path).cast(),
                            PATH_LEN,
                            name as *const _,
                        );
                    }
                }
                ev.submit(0);
            }
            None => count(av_drop_idx::HIT),
        }
    }
    if effective == EFF_DENIED { -EACCES } else { 0 }
}
