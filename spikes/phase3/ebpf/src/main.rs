//! Phase 3 spike programs (S1, S2, S3 and H-S1). Throwaway; results are in
//! `docs/superpowers/specs/2026-12-09-phase3-trust-handoff-design.md` §13.1.
//!
//! Each question has its own programs so one verifier rejection cannot hide
//! another answer. The runner loads programs one by one and prints each
//! verdict. Every LSM program here returns the previous LSM's verdict
//! unchanged unless it says otherwise; none of them denies anything.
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
        bindings::{BPF_F_NO_PREALLOC, bpf_map_type, inode},
        btf_maps::{Array, HashMap, InodeStorage, LruHashMap, PerCpuArray, RingBuf},
        helpers::{
            bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
            generated::{
                bpf_get_current_task, bpf_get_current_task_btf, bpf_ktime_get_ns,
                bpf_probe_read_kernel, bpf_probe_read_kernel_str, bpf_task_storage_get,
            },
        },
        macros::{btf_map, btf_tracepoint, fentry, lsm},
        programs::{BtfTracePointContext, FEntryContext, LsmContext},
    };
    use trueroot_common::{InodeKey, NameKey, SUFFIX_DEV, SUFFIX_MAX_LEN, SessionRef, TaskLineage};

    const FMODE_WRITE: u32 = 0x2;
    const EACCES: i32 = 13;

    // ---- kernel offsets, written by the runner from /sys/kernel/btf/vmlinux
    // (same names and member paths as crates/trueroot/src/btf.rs, plus two
    // the product does not have yet).

    macro_rules! offsets {
        ($($name:ident),* $(,)?) => {
            $( #[unsafe(no_mangle)] pub static $name: u64 = 0; )*
        };
    }
    offsets! {
        OFF_TASK_MM,
        OFF_MM_EXE_FILE,
        OFF_BPRM_FILE,
        OFF_BPRM_FILENAME,
        OFF_BPRM_INTERP,
        OFF_BPRM_ARGC,
        OFF_FILE_INODE,
        OFF_FILE_DENTRY,
        OFF_FILE_MODE,
        OFF_FILE_FLAGS,
        OFF_INODE_INO,
        OFF_INODE_SB,
        OFF_SB_DEV,
        OFF_DENTRY_NAME,
        OFF_DENTRY_INODE,
        // New for Phase 3 (slice 2 / decision 12).
        OFF_INODE_GENERATION,
        OFF_INODE_MODE,
    }

    /// Only tasks with this uid are logged by the S3 programs (0: none).
    #[unsafe(no_mangle)]
    pub static SPIKE_UID: u64 = 0;

    #[inline(always)]
    fn off(v: &'static u64) -> u64 {
        // SAFETY: a plain read of a static; volatile so LLVM does not fold
        // the compile-time 0.
        unsafe { ptr::read_volatile(v) }
    }

    #[inline(always)]
    fn rd<T>(base: u64, field: &'static u64) -> Option<T> {
        if base == 0 {
            return None;
        }
        // SAFETY: bpf_probe_read_kernel validates the address.
        unsafe { aya_ebpf::helpers::bpf_probe_read_kernel((base + off(field)) as *const T).ok() }
    }

    /// A BTF-typed load of the pointer at `base + offset`: `base` must be a
    /// BTF pointer the verifier knows (an LSM argument), and the offset a
    /// frozen `.rodata` constant, so the result is a BTF pointer of the
    /// member's type. This is what `bpf_inode_storage_get` needs; a
    /// `bpf_probe_read_kernel` result is a plain scalar it refuses.
    #[inline(always)]
    unsafe fn btf_load(base: *const u8, field: &'static u64) -> *mut c_void {
        // SAFETY: the caller passes a BTF pointer and a member offset.
        unsafe { *(base.add(off(field) as usize) as *const *mut c_void) }
    }

    #[inline(always)]
    fn inode_key(inode: u64) -> InodeKey {
        let ino = rd::<u64>(inode, &OFF_INODE_INO).unwrap_or(0);
        let sb = rd::<u64>(inode, &OFF_INODE_SB).unwrap_or(0);
        let dev = rd::<u32>(sb, &OFF_SB_DEV).map_or(u64::MAX, u64::from);
        InodeKey { dev, ino }
    }

    #[inline(always)]
    fn file_key(file: u64) -> InodeKey {
        inode_key(rd::<u64>(file, &OFF_FILE_INODE).unwrap_or(0))
    }

    #[inline(always)]
    fn cur_tgid() -> u32 {
        (bpf_get_current_pid_tgid() >> 32) as u32
    }

    #[inline(always)]
    fn cur_pid() -> u32 {
        bpf_get_current_pid_tgid() as u32
    }

    #[inline(always)]
    fn now() -> u64 {
        // SAFETY: plain helper.
        unsafe { bpf_ktime_get_ns() }
    }

    #[btf_map]
    static STATS: Array<u64, 32> = Array::new();

    /// STATS slots.
    mod st {
        pub const S1_CREATED: u32 = 0;
        pub const S1_CREATE_FAIL: u32 = 1;
        pub const S1_READ_HIT: u32 = 2;
        pub const S1_READ_MISS: u32 = 3;
        pub const S1_LINK_HIT: u32 = 4;
        pub const S1_LINK_MISS: u32 = 5;
        pub const S1_FENTRY_HIT: u32 = 6;
        pub const S3_LOG_N: u32 = 8;
        pub const S3_SCRATCH_MISS_LSM: u32 = 9;
        pub const S3_SCRATCH_MISS_EXEC: u32 = 10;
        pub const S2_SET: u32 = 16;
        pub const S2_READ_TAINTED: u32 = 17;
        pub const S2_RULE_HIT: u32 = 18;
        pub const S2_RING_FAIL: u32 = 19;
        pub const S2_DURABLE_HIT: u32 = 20;
        pub const S2_CREATE_FAIL: u32 = 21;
        pub const S2_SUFFIX_HIT: u32 = 22;
        pub const S2_LEAF_HIT: u32 = 23;
    }

    #[inline(always)]
    fn bump(i: u32) {
        if let Some(p) = STATS.get_ptr_mut(i) {
            // SAFETY: a live array slot. Not atomic; good enough for a spike.
            unsafe { *p += 1 };
        }
    }

    /// tgid -> role: 1 tainting writer, 2 probe reader. S2 reads the value
    /// as the task's tag word when the task has no task-storage lineage.
    #[btf_map]
    static ROLE: HashMap<u32, u32, 64> = HashMap::new();

    // =====================================================================
    // S1: inode storage from LSM programs.

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Taint {
        pub tags: u32,
        pub writes: u32,
        pub writer_tgid: u32,
        pub _pad: u32,
        pub first_ns: u64,
        pub last_ns: u64,
    }

    #[btf_map]
    static TAINT: InodeStorage<Taint> = InodeStorage::new();

    /// What the last S1 `file_open` by a tgid saw.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Probe {
        pub seq: u64,
        pub role: u32,
        /// 1: storage present (writer: created or found).
        pub present: u32,
        pub tags: u32,
        pub writes: u32,
        pub generation: u32,
        pub f_flags: u32,
        pub f_mode: u32,
        pub i_mode: u32,
        pub dev: u64,
        pub ino: u64,
    }

    #[btf_map]
    static PROBE: HashMap<u32, Probe, 64> = HashMap::new();

    #[lsm(hook = "file_open")]
    pub fn p3_s1_fopen(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(1);
        if prev != 0 {
            return prev;
        }
        let tgid = cur_tgid();
        // SAFETY: the value is copied out at once.
        let Some(role) = (unsafe { ROLE.get(&tgid) }).copied() else {
            return 0;
        };
        let file: *const u8 = ctx.arg(0);
        // SAFETY: `file` is the hook's BTF `struct file *`.
        let inode = unsafe { btf_load(file, &OFF_FILE_INODE) } as *mut inode;
        let f = file as u64;
        let i = inode as u64;
        let f_mode = rd::<u32>(f, &OFF_FILE_MODE).unwrap_or(0);
        let mut p = Probe {
            seq: now(),
            role,
            present: 0,
            tags: 0,
            writes: 0,
            generation: rd::<u32>(i, &OFF_INODE_GENERATION).unwrap_or(0),
            f_flags: rd::<u32>(f, &OFF_FILE_FLAGS).unwrap_or(0),
            f_mode,
            i_mode: rd::<u16>(i, &OFF_INODE_MODE).map_or(0, u32::from),
            dev: 0,
            ino: 0,
        };
        let k = inode_key(i);
        p.dev = k.dev;
        p.ino = k.ino;
        if role == 1 && f_mode & FMODE_WRITE != 0 {
            let mut init = Taint {
                tags: 0,
                writes: 0,
                writer_tgid: 0,
                _pad: 0,
                first_ns: p.seq,
                last_ns: 0,
            };
            let t = TAINT.get_or_insert_ptr_mut(inode, Some(&mut init));
            if t.is_null() {
                bump(st::S1_CREATE_FAIL);
            } else {
                bump(st::S1_CREATED);
                // SAFETY: a live storage value.
                unsafe {
                    (*t).tags |= 1;
                    (*t).writes += 1;
                    (*t).writer_tgid = tgid;
                    (*t).last_ns = p.seq;
                    p.present = 1;
                    p.tags = (*t).tags;
                    p.writes = (*t).writes;
                }
            }
        } else {
            let t = TAINT.get_ptr_mut(inode);
            if t.is_null() {
                bump(st::S1_READ_MISS);
            } else {
                bump(st::S1_READ_HIT);
                // SAFETY: a live storage value.
                unsafe {
                    p.present = 1;
                    p.tags = (*t).tags;
                    p.writes = (*t).writes;
                }
            }
        }
        let _ = PROBE.insert(&tgid, &p, 0);
        0
    }

    /// `inode_link(struct dentry *old_dentry, struct inode *dir, struct
    /// dentry *new_dentry)`: the placement hook reaches the linked inode's
    /// storage through `old_dentry->d_inode` (taint_place, §5.2).
    #[lsm(hook = "inode_link")]
    pub fn p3_s1_link(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(3);
        if prev != 0 {
            return prev;
        }
        // SAFETY: the value is not kept.
        if unsafe { ROLE.get(&cur_tgid()) }.is_none() {
            return 0;
        }
        let d: *const u8 = ctx.arg(0);
        // SAFETY: `d` is the hook's BTF `struct dentry *`.
        let inode = unsafe { btf_load(d, &OFF_DENTRY_INODE) } as *mut inode;
        if TAINT.get_ptr_mut(inode).is_null() {
            bump(st::S1_LINK_MISS);
        } else {
            bump(st::S1_LINK_HIT);
        }
        0
    }

    /// Expected to be refused by the verifier: inode storage from a
    /// non-LSM program (§4, "reachable only from LSM programs" [G]).
    #[fentry(function = "security_file_open")]
    pub fn p3_s1_fentry_storage(ctx: FEntryContext) -> i32 {
        let file: *const u8 = ctx.arg(0);
        // SAFETY: `file` is the traced function's BTF `struct file *`.
        let inode = unsafe { btf_load(file, &OFF_FILE_INODE) } as *mut inode;
        if !TAINT.get_ptr_mut(inode).is_null() {
            bump(st::S1_FENTRY_HIT);
        }
        0
    }

    // =====================================================================
    // S3 + H-S1: bprm_check_security, the exec'ing image, and whether an
    // LSM write to the exec scratch survives to sched_process_exec.

    /// `trueroot_common::ExecScratch` plus the addendum's `handoff` word
    /// (§4.3 item 2: 40 -> 48 bytes).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Scratch {
        pub first: InodeKey,
        pub last: InodeKey,
        pub rounds: u32,
        pub argc0: u32,
        pub handoff: u32,
        pub _pad: u32,
    }

    /// Same type and size as the product's `EXEC_SCRATCH` (maps.rs:79).
    #[btf_map]
    static EXEC_SCRATCH: LruHashMap<u32, Scratch, 16384> = LruHashMap::new();

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Rec {
        /// 1 fentry round, 2 LSM round, 3 sched_process_exec.
        pub kind: u32,
        pub pid: u32,
        pub tgid: u32,
        /// exec: old_pid.
        pub old_pid: u32,
        /// 1 when `bprm->interp == bprm->filename` (round 0 by on_bprm's test).
        pub first_round: u32,
        pub scratch: u32,
        pub rounds: u32,
        pub handoff: u32,
        pub file: InodeKey,
        /// `current->mm->exe_file`'s inode.
        pub exe: InodeKey,
        pub first: InodeKey,
        pub ns: u64,
    }

    #[btf_map]
    static S3_LOG: Array<Rec, 512> = Array::new();

    #[inline(always)]
    fn spike_task() -> bool {
        let uid = off(&SPIKE_UID);
        uid != 0 && (bpf_get_current_uid_gid() & 0xffff_ffff) == uid
    }

    #[inline(always)]
    fn exe_key() -> InodeKey {
        // SAFETY: plain helper; the result is only read through probes.
        let task = unsafe { bpf_get_current_task() };
        let mm = rd::<u64>(task, &OFF_TASK_MM).unwrap_or(0);
        file_key(rd::<u64>(mm, &OFF_MM_EXE_FILE).unwrap_or(0))
    }

    #[inline(always)]
    fn log(r: &Rec) {
        let Some(n) = STATS.get_ptr_mut(st::S3_LOG_N) else {
            return;
        };
        // SAFETY: a live array slot.
        let i = unsafe { *n };
        if i >= 512 {
            return;
        }
        // SAFETY: as above.
        unsafe { *n = i + 1 };
        let _ = S3_LOG.set(i as u32, r, 0);
    }

    /// A copy of the product's `on_bprm` (exec.rs:67-92, `39c65cc`), with
    /// the struct literal zeroing `handoff` as the addendum requires.
    #[fentry(function = "security_bprm_check")]
    pub fn p3_bprm_fentry(ctx: FEntryContext) -> i32 {
        let bprm: u64 = ctx.arg(0);
        let key = file_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0));
        if key.ino == 0 {
            return 0;
        }
        let pid = cur_pid();
        let interp = rd::<u64>(bprm, &OFF_BPRM_INTERP).unwrap_or(0);
        let filename = rd::<u64>(bprm, &OFF_BPRM_FILENAME).unwrap_or(1);
        let first = interp == filename;
        if first {
            let argc = rd::<i32>(bprm, &OFF_BPRM_ARGC).unwrap_or(0);
            let s = Scratch {
                first: key,
                last: key,
                rounds: 1,
                argc0: if argc > 0 { argc as u32 } else { 0 },
                handoff: 0,
                _pad: 0,
            };
            let _ = EXEC_SCRATCH.insert(&pid, &s, 0);
        } else if let Some(s) = EXEC_SCRATCH.get_ptr_mut(&pid) {
            // SAFETY: a valid map value pointer.
            unsafe {
                (*s).last = key;
                (*s).rounds += 1;
            }
        }
        if spike_task() {
            // SAFETY: the value is copied out at once.
            let s = unsafe { EXEC_SCRATCH.get(&pid) }.copied();
            log(&Rec {
                kind: 1,
                pid,
                tgid: cur_tgid(),
                old_pid: 0,
                first_round: first as u32,
                scratch: s.is_some() as u32,
                rounds: s.map_or(0, |s| s.rounds),
                handoff: s.map_or(0, |s| s.handoff),
                file: key,
                exe: exe_key(),
                first: s.map_or(InodeKey { dev: 0, ino: 0 }, |s| s.first),
                ns: now(),
            });
        }
        0
    }

    /// The H-S1 marker writer and the S3 observer: ORs `1 << (round - 1)`
    /// into the scratch's `handoff` through `get_ptr_mut(current pid)`,
    /// exactly as addendum §4.3 item 1 has `taint_bprm` do it.
    #[lsm(hook = "bprm_check_security")]
    pub fn p3_bprm_lsm(ctx: LsmContext) -> i32 {
        let prev: i32 = ctx.arg(1);
        if !spike_task() {
            return prev;
        }
        let bprm: u64 = ctx.arg(0);
        let key = file_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0));
        let interp = rd::<u64>(bprm, &OFF_BPRM_INTERP).unwrap_or(0);
        let filename = rd::<u64>(bprm, &OFF_BPRM_FILENAME).unwrap_or(1);
        let pid = cur_pid();
        let mut rec = Rec {
            kind: 2,
            pid,
            tgid: cur_tgid(),
            old_pid: 0,
            first_round: (interp == filename) as u32,
            scratch: 0,
            rounds: 0,
            handoff: 0,
            file: key,
            exe: exe_key(),
            first: InodeKey { dev: 0, ino: 0 },
            ns: now(),
        };
        match EXEC_SCRATCH.get_ptr_mut(&pid) {
            Some(s) => {
                // SAFETY: a valid map value pointer.
                unsafe {
                    let r = (*s).rounds;
                    (*s).handoff |= 1u32 << ((r.wrapping_sub(1)) & 7);
                    rec.scratch = 1;
                    rec.rounds = r;
                    rec.handoff = (*s).handoff;
                    rec.first = (*s).first;
                }
            }
            None => bump(st::S3_SCRATCH_MISS_LSM),
        }
        log(&rec);
        prev
    }

    /// The product's `on_exec` phase 1 read (exec.rs:247-258): look the
    /// scratch up by `old_pid` and remove it.
    #[btf_tracepoint(function = "sched_process_exec")]
    pub fn p3_exec(ctx: BtfTracePointContext) -> i32 {
        if !spike_task() {
            return 0;
        }
        let old_pid: i32 = ctx.arg(1);
        let bprm: u64 = ctx.arg(2);
        let old = old_pid as u32;
        // SAFETY: copied out at once.
        let s = unsafe { EXEC_SCRATCH.get(&old) }.copied();
        if s.is_some() {
            let _ = EXEC_SCRATCH.remove(&old);
        } else {
            bump(st::S3_SCRATCH_MISS_EXEC);
        }
        log(&Rec {
            kind: 3,
            pid: cur_pid(),
            tgid: cur_tgid(),
            old_pid: old,
            first_round: 0,
            scratch: s.is_some() as u32,
            rounds: s.map_or(0, |s| s.rounds),
            handoff: s.map_or(0, |s| s.handoff),
            file: file_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0)),
            exe: exe_key(),
            first: s.map_or(InodeKey { dev: 0, ino: 0 }, |s| s.first),
            ns: now(),
        });
        0
    }

    // =====================================================================
    // S2: the cost of a slice-1 `taint_fopen`, in three variants.

    /// Hand-declared task storage, as the product's `TASK_LINEAGE`
    /// (maps.rs:33-69).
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
    static TASK_LINEAGE: TaskStorageDef = TaskStorageDef {
        r#type: ptr::null(),
        key: ptr::null(),
        value: ptr::null(),
        max_entries: ptr::null(),
        map_flags: ptr::null(),
    };

    /// `TaintVal`, §5.1 (56 bytes).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct TaintVal {
        pub tags: u32,
        pub flags: u32,
        pub session: SessionRef,
        pub writer_tgid: u32,
        pub _pad: u32,
        pub writer_start_ns: u64,
        pub first_ns: u64,
        pub last_ns: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Durable {
        pub generation: u32,
        pub _pad: u32,
        pub val: TaintVal,
    }

    #[btf_map]
    static TAINT_STORE: InodeStorage<TaintVal> = InodeStorage::new();

    /// Decision 6: 65,536 entries, preallocated, never LRU.
    #[btf_map]
    static TAINT_DURABLE: HashMap<InodeKey, Durable, 65536> = HashMap::new();

    /// 0: durable entry count (0 skips the lookup), 1: enforcing.
    #[btf_map]
    static TAINT_CONFIG: Array<u64, 4> = Array::new();

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Rule {
        /// 0: untagged consumers only; else a tag mask.
        pub consumer_tags: u32,
        pub writer_tags: u32,
        /// 0 any, 1 leaf set, 2 suffix set.
        pub scope: u32,
        pub handoff_only: u32,
        /// 1 deny.
        pub action: u32,
        /// 1 enforce.
        pub mode: u32,
    }

    pub const MAX_RULES: usize = 8;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Rules {
        pub n: u32,
        /// `trueroot_common::suffix` word for the table's suffix set.
        pub suffix_word: u32,
        /// `NAMED` set id for the table's leaf-name set.
        pub leaf_set: u32,
        pub _pad: u32,
        pub r: [Rule; MAX_RULES],
    }

    #[btf_map]
    static TAINT_RULES: Array<Rules, 1> = Array::new();

    /// Leaf and suffix rows, keyed as web slice 5's `NAMED` rows.
    #[btf_map]
    static NAMED: HashMap<NameKey, u32, 1024> = HashMap::new();

    #[btf_map]
    static SUFFIX_KEY: PerCpuArray<NameKey, 1> = PerCpuArray::new();

    #[btf_map]
    static LEAF_KEY: PerCpuArray<NameKey, 1> = PerCpuArray::new();

    /// `RawTaint`-sized record (§5.5): header, sub, rule, effective, access,
    /// object, generation, `TaintVal`, consumer exe, name[256].
    #[repr(C)]
    pub struct RawTaint {
        pub hdr: [u64; 8],
        pub sub: u32,
        pub rule: u32,
        pub effective: u32,
        pub access: u32,
        pub object: InodeKey,
        pub generation: u32,
        pub _pad: u32,
        pub taint: TaintVal,
        pub consumer_exe: InodeKey,
        pub name: [u8; 256],
    }

    #[btf_map]
    static TAINT_EVENTS: RingBuf<RawTaint, { 256 * 1024 }> = RingBuf::new();

    /// The leaf-name dev for `NAMED` leaf rows in this spike.
    const LEAF_DEV: u64 = u64::MAX - 1;
    const TAINT_TAGS: u32 = trueroot_common::tags::ALL & !trueroot_common::tags::PKG_MANAGER;
    const WROTE: u32 = 1;

    /// # Safety
    /// `p` must point at a value of the running program's stack.
    #[inline(always)]
    unsafe fn launder<T>(p: *mut T) {
        // SAFETY: source and destination are the caller's `T`.
        unsafe { bpf_probe_read_kernel(p.cast(), size_of::<T>() as u32, p.cast()) };
    }

    #[repr(C)]
    struct SuffixScan {
        len: u32,
        lens: u32,
        hit: u32,
        _pad: u32,
        name: u64,
    }

    /// A copy of web slice 5's `suffix_hit` (policy.rs:319-371 at
    /// `39c65cc`), with one `NAMED` map instead of the A/B pair.
    ///
    /// # Safety
    /// `dentry` must be 0 or a `struct dentry *` from the running hook.
    #[inline(always)]
    unsafe fn suffix_hit(dentry: u64, word: u32) -> bool {
        let mut s = SuffixScan {
            len: rd::<u32>(dentry.wrapping_sub(4), &OFF_DENTRY_NAME).unwrap_or(0),
            lens: word & trueroot_common::suffix::LEN_MASK,
            hit: 0,
            _pad: 0,
            name: rd::<u64>(dentry, &OFF_DENTRY_NAME).unwrap_or(0),
        };
        let Some(key) = SUFFIX_KEY.get_ptr_mut(0) else {
            return false;
        };
        // SAFETY: this CPU's SUFFIX_KEY value.
        unsafe {
            key.write(NameKey {
                dir: InodeKey {
                    dev: SUFFIX_DEV,
                    ino: u64::from(word >> trueroot_common::suffix::SET_SHIFT),
                },
                name: [0; 32],
            })
        };
        for l in 1..=SUFFIX_MAX_LEN as u32 {
            // SAFETY: `s` is on this stack.
            unsafe { launder(&raw mut s) };
            if s.hit == 0 && s.name != 0 && s.lens & (1 << (l - 1)) != 0 && s.len >= l {
                // SAFETY: `l` bytes into `key.name` (32).
                unsafe {
                    bpf_probe_read_kernel(
                        (&raw mut (*key).name).cast(),
                        l,
                        (s.name + u64::from(s.len - l)) as *const _,
                    )
                };
                // SAFETY: a plain lookup; the value is not read.
                if unsafe { NAMED.get(&*key) }.is_some() {
                    s.hit = 1;
                }
            }
        }
        s.hit != 0
    }

    /// The leaf name (≤ 31 bytes) looked up in `NAMED` under `{LEAF_DEV,
    /// set}`: one bounded `d_name` read and one lookup.
    ///
    /// # Safety
    /// `dentry` must be 0 or a `struct dentry *` from the running hook.
    #[inline(always)]
    unsafe fn leaf_hit(dentry: u64, set: u32) -> bool {
        let Some(key) = LEAF_KEY.get_ptr_mut(0) else {
            return false;
        };
        let name = rd::<u64>(dentry, &OFF_DENTRY_NAME).unwrap_or(0);
        if name == 0 {
            return false;
        }
        // SAFETY: this CPU's LEAF_KEY value.
        unsafe {
            key.write(NameKey {
                dir: InodeKey {
                    dev: LEAF_DEV,
                    ino: u64::from(set),
                },
                name: [0; 32],
            });
            bpf_probe_read_kernel_str((&raw mut (*key).name).cast(), 32, name as *const _);
            NAMED.get(&*key).is_some()
        }
    }

    #[inline(always)]
    fn lineage_tags(tgid: u32) -> (u32, SessionRef) {
        // SAFETY: plain helpers; the task pointer is a BTF pointer.
        let l = unsafe {
            bpf_task_storage_get(
                ptr::from_ref(&TASK_LINEAGE).cast_mut().cast(),
                bpf_get_current_task_btf().cast(),
                ptr::null_mut(),
                0,
            )
        } as *const TaskLineage;
        let zero = SessionRef {
            root_tgid: 0,
            _pad: 0,
            root_start_ns: 0,
        };
        if !l.is_null() {
            // SAFETY: a live task-storage value.
            return unsafe { ((*l).tags, (*l).agent_session) };
        }
        // SAFETY: copied out at once.
        (unsafe { ROLE.get(&tgid) }.copied().unwrap_or(0), zero)
    }

    /// The `taint_fopen` body. `LEAF` adds the leaf-name lookup, `SUFFIX`
    /// the web slice 5 suffix scan; both run once per taint hit, before
    /// the rule loop, never per rule.
    #[inline(always)]
    fn taint_fopen<const LEAF: bool, const SUFFIX: bool>(ctx: &LsmContext) -> i32 {
        let prev: i32 = ctx.arg(1);
        if prev != 0 {
            return prev;
        }
        let file: *const u8 = ctx.arg(0);
        let f = file as u64;
        // SAFETY: `file` is the hook's BTF `struct file *`.
        let inode = unsafe { btf_load(file, &OFF_FILE_INODE) } as *mut inode;
        let f_mode = rd::<u32>(f, &OFF_FILE_MODE).unwrap_or(0);
        let tgid = cur_tgid();
        let (tags, session) = lineage_tags(tgid);

        if f_mode & FMODE_WRITE != 0 {
            if tags & TAINT_TAGS == 0 {
                return 0;
            }
            let t = TAINT_STORE.get_or_insert_ptr_mut(inode, None);
            if t.is_null() {
                bump(st::S2_CREATE_FAIL);
                return 0;
            }
            let ns = now();
            // SAFETY: a live storage value.
            unsafe {
                if (*t).first_ns == 0 {
                    (*t).first_ns = ns;
                }
                (*t).tags |= tags & TAINT_TAGS;
                (*t).flags |= WROTE;
                (*t).session = session;
                (*t).writer_tgid = tgid;
                (*t).last_ns = ns;
            }
            bump(st::S2_SET);
            return 0;
        }

        // Read side: inode storage, then the durable layer.
        let t = TAINT_STORE.get_ptr_mut(inode);
        let taint = if !t.is_null() {
            // SAFETY: a live storage value.
            unsafe { *t }
        } else {
            let n = TAINT_CONFIG.get(0).copied().unwrap_or(0);
            if n == 0 {
                return 0;
            }
            let i = inode as u64;
            let k = inode_key(i);
            let generation = rd::<u32>(i, &OFF_INODE_GENERATION).unwrap_or(0);
            // SAFETY: copied out at once.
            match unsafe { TAINT_DURABLE.get(&k) }.copied() {
                Some(d) if d.generation == generation => {
                    bump(st::S2_DURABLE_HIT);
                    d.val
                }
                _ => return 0,
            }
        };
        bump(st::S2_READ_TAINTED);

        let Some(rules) = TAINT_RULES.get(0) else {
            return 0;
        };
        let dentry = rd::<u64>(f, &OFF_FILE_DENTRY).unwrap_or(0);
        let leaf = LEAF && rules.leaf_set != 0 && {
            // SAFETY: `dentry` is the opened file's dentry.
            unsafe { leaf_hit(dentry, rules.leaf_set) }
        };
        if leaf {
            bump(st::S2_LEAF_HIT);
        }
        let sfx = SUFFIX && rules.suffix_word != 0 && {
            // SAFETY: as above.
            unsafe { suffix_hit(dentry, rules.suffix_word) }
        };
        if sfx {
            bump(st::S2_SUFFIX_HIT);
        }

        let mut hit = u32::MAX;
        let mut deny = 0u32;
        for i in 0..MAX_RULES {
            if i as u32 >= rules.n {
                break;
            }
            let r = &rules.r[i];
            let consumer = if r.consumer_tags == 0 {
                tags == 0
            } else {
                tags & r.consumer_tags != 0
            };
            let writer = taint.tags & r.writer_tags;
            let handoff = r.handoff_only == 0 || writer & !tags != 0;
            let scope = match r.scope {
                0 => true,
                1 => leaf,
                _ => sfx,
            };
            if consumer && writer != 0 && handoff && scope {
                if hit == u32::MAX {
                    hit = i as u32;
                }
                if r.action == 1 && r.mode == 1 {
                    deny = 1;
                    hit = i as u32;
                    break;
                }
            }
        }
        if hit == u32::MAX {
            return 0;
        }
        bump(st::S2_RULE_HIT);
        let enforcing = TAINT_CONFIG.get(1).copied().unwrap_or(0) != 0;
        match TAINT_EVENTS.reserve(0) {
            Some(mut e) => {
                let p = e.as_mut_ptr();
                // SAFETY: a reserved ring-buffer record.
                unsafe {
                    (*p).hdr = [0; 8];
                    (*p).hdr[0] = now();
                    (*p).hdr[1] = u64::from(tgid);
                    (*p).sub = 2;
                    (*p).rule = hit;
                    (*p).effective = deny & enforcing as u32;
                    (*p).access = 1;
                    (*p).object = inode_key(inode as u64);
                    (*p).generation = rd::<u32>(inode as u64, &OFF_INODE_GENERATION).unwrap_or(0);
                    (*p)._pad = 0;
                    (*p).taint = taint;
                    (*p).consumer_exe = exe_key();
                    let name = rd::<u64>(dentry, &OFF_DENTRY_NAME).unwrap_or(0);
                    bpf_probe_read_kernel_str((&raw mut (*p).name).cast(), 256, name as *const _);
                }
                e.submit(0);
            }
            None => bump(st::S2_RING_FAIL),
        }
        if deny != 0 && enforcing {
            return -EACCES;
        }
        0
    }

    #[lsm(hook = "file_open")]
    pub fn p3_s2_base(ctx: LsmContext) -> i32 {
        taint_fopen::<false, false>(&ctx)
    }

    #[lsm(hook = "file_open")]
    pub fn p3_s2_leaf(ctx: LsmContext) -> i32 {
        taint_fopen::<true, false>(&ctx)
    }

    #[lsm(hook = "file_open")]
    pub fn p3_s2_suffix(ctx: LsmContext) -> i32 {
        taint_fopen::<true, true>(&ctx)
    }
}

#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(not(target_arch = "bpf"))]
fn main() {}
