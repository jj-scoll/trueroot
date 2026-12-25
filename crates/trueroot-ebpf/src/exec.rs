//! Exec: `fentry/security_bprm_check` records each binary-handler round in
//! `EXEC_SCRATCH`; `tp_btf/sched_process_exec` computes the new lineage and
//! emits `RawExec`.
//!
//! **Rounds.** `security_bprm_check` runs once per `search_binary_handler`
//! round: round 0 is the file passed to execve (`bprm->interp ==
//! bprm->filename`, the same pointer, until an interpreter round replaces
//! `interp`); each `#!` or binfmt_misc round adds one. Round 0 also keeps
//! `bprm->argc` as `argc0`.
//!
//! **The command as typed.** After interpreter rounds argv is
//! `[interp, (i_arg), ..., filename, user args...]` (context RULING 2):
//! every round inserts its words before the script path and the user
//! arguments stay last, so the script path is at index
//! `base = bprm->argc - argc0`. The argv rules then run on
//! `argv[base..]`, the command as the user typed it. This finds the same
//! index as comparing each argument with `bprm->filename`, without a
//! string compare in the verifier's path.
//!
//! **Matches.** `m1` = script inode (`rounds > 1`), `m2` = `bprm->file`
//! inode, `m3` = interpreter argv token (class from `m1` when
//! `rounds > 1`, from `m2` otherwise; an `m1` miss means no `m3`),
//! `m4` = `bprm->file` dentry name (`interp::BASENAME`). Tags are only
//! added; `child_tags` is replaced only when a hit has a nonzero catalogue
//! id (RULING 1), and is then the hits' `child_tags` plus each hit's gate
//! row (RULING 3). `match_kind` / `catalogue_id` name the first hit with a
//! nonzero id in the order SCRIPT, EXE, ARGV, BASENAME, UNIT (RULING 5).
//! `m5` = (`bprm->file` inode, cgroup leaf) in `WEB_UNITS` (web-runtime
//! slice 4); a unit entry has no gate rows and no unsafe flags, so it
//! takes no slot.
//!
//! **Skipped runs.** The kernel does not run a tracing program on a CPU
//! where that program is already running. `on_exec` takes the exec's
//! `EXEC_SCRATCH` row, so a row still there when `bprm_execve` returns 0
//! is an exec it did not run for, and `on_recover` does its work then:
//! the same task, before it returns to user space.

use aya_ebpf::{
    bindings::task_struct,
    helpers::generated::{
        bpf_get_current_task_btf, bpf_probe_read_kernel_str, bpf_probe_read_user,
    },
    programs::{BtfTracePointContext, FEntryContext, FExitContext},
};
use trueroot_common::{
    CatalogueEntry, ExecScratch, InodeKey, KIND_EXEC, KIND_LAUNCH_GUARD, RawExec, RawLaunchGuard,
    config_idx, drop_idx, guard_flag, match_kind, tags, xcount,
};

use core::ptr::write_bytes;

use crate::ancestry::{ancestry, web_unit};
use crate::argv::{
    ArgvWork, ExecVars, argv_token, gate_token, read_args, set_arg_key, set_basename_key,
    set_flag_key, set_gate_key, vr, vw,
};
use crate::events::{count_drop, count_x, current_pid, fill_header, reserve, reserve_alert};
use crate::lineage::{is_empty, lineage_get, lineage_store, mirror, orphan_check};
use crate::maps::{
    ARGV_WORK, CATALOGUE_ARGV, CATALOGUE_INODE, EXEC_SCRATCH, RECOVER_WORK, UNSAFE_FLAGS,
};
use crate::offsets::{
    NO_INODE, OFF_BPRM_ARGC, OFF_BPRM_FILE, OFF_BPRM_FILENAME, OFF_BPRM_INTERP, OFF_DENTRY_NAME,
    OFF_FILE_DENTRY, OFF_MM_ARG_END, OFF_MM_ARG_START, OFF_TASK_MM, file_inode_key, login_of,
    process_start_ns, rd, tgid_of,
};

/// Longest `base` honoured: three nested interpreter rounds with an
/// argument each, plus one.
const MAX_BASE: u32 = 4;
const ARGS_LEN: u64 = 512;
const PATH_LEN: u32 = 256;

/// # Safety
/// Must be called from the `security_bprm_check` fentry program.
#[inline(always)]
pub unsafe fn on_bprm(ctx: &FEntryContext) {
    let bprm: u64 = ctx.arg(0);
    let key = file_inode_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0));
    if key == NO_INODE {
        return;
    }
    let pid = current_pid();
    let interp = rd::<u64>(bprm, &OFF_BPRM_INTERP).unwrap_or(0);
    let filename = rd::<u64>(bprm, &OFF_BPRM_FILENAME).unwrap_or(1);
    if interp == filename {
        let argc = rd::<i32>(bprm, &OFF_BPRM_ARGC).unwrap_or(0);
        let s = ExecScratch {
            first: key,
            last: key,
            rounds: 1,
            argc0: if argc > 0 { argc as u32 } else { 0 },
        };
        let _ = EXEC_SCRATCH.insert(&pid, &s, 0);
    } else if let Some(s) = EXEC_SCRATCH.get_ptr_mut(&pid) {
        // SAFETY: a valid map value pointer.
        unsafe {
            (*s).last = key;
            (*s).rounds += 1;
        }
    }
}

/// Folds catalogue hit `slot` (m1..m4) into `v`: tags always; for a
/// nonzero id also `child_tags`, the per-slot id and AGENT flag (for the
/// gate and unsafe-flag lookups), and `match_kind`/`catalogue_id` when it
/// is the first such hit.
#[inline(always)]
unsafe fn fold(v: *mut ExecVars, slot: usize, e: CatalogueEntry, kind: u32) {
    // SAFETY: `v` is inside this CPU's work value; `slot < 4` at every
    // call site.
    unsafe {
        vw(
            &raw mut (*v).self_tags,
            vr(&raw const (*v).self_tags) | e.self_tags,
        );
        if e.id == 0 {
            return;
        }
        vw(&raw mut (*v).any_id, 1);
        vw(
            &raw mut (*v).child_tags,
            vr(&raw const (*v).child_tags) | e.child_tags,
        );
        vw((&raw mut (*v).ids).cast::<u32>().add(slot), e.id);
        vw(
            (&raw mut (*v).agent).cast::<u32>().add(slot),
            u32::from(e.self_tags & tags::AGENT != 0),
        );
        if vr(&raw const (*v).kind) == 0 {
            vw(&raw mut (*v).kind, kind);
            vw(&raw mut (*v).id, e.id);
        }
    }
}

/// Folds m5 (a `WEB_UNITS` hit) into `v` as [`fold`] does, with no slot.
#[inline(always)]
unsafe fn fold_unit(v: *mut ExecVars, e: CatalogueEntry) {
    // SAFETY: `v` is inside this CPU's work value.
    unsafe {
        vw(
            &raw mut (*v).self_tags,
            vr(&raw const (*v).self_tags) | e.self_tags,
        );
        if e.id == 0 {
            return;
        }
        vw(&raw mut (*v).any_id, 1);
        vw(
            &raw mut (*v).child_tags,
            vr(&raw const (*v).child_tags) | e.child_tags,
        );
        if vr(&raw const (*v).kind) == 0 {
            vw(&raw mut (*v).kind, match_kind::UNIT);
            vw(&raw mut (*v).id, e.id);
        }
    }
}

#[inline(always)]
unsafe fn hit_id(w: *mut ArgvWork, k: usize) -> u32 {
    // SAFETY: callers pass `k < 4`.
    unsafe { vr((&raw const (*w).v.ids).cast::<u32>().add(k)) }
}

/// The gate rows' `child_tags` for every hit with an id (RULING 3).
#[inline(always)]
unsafe fn gates(w: *mut ArgvWork, have: u32) -> u32 {
    // SAFETY: `w` is the per-CPU work value; the key lives inside it.
    let Some(j) = (unsafe { gate_token(w, have) }) else {
        return 0;
    };
    let mut out = 0;
    let mut k = 0;
    while k < 4 {
        // SAFETY: as above; `k < 4`.
        unsafe {
            let id = hit_id(w, k);
            if id != 0 {
                set_gate_key(w, id, j);
                if let Some(g) = CATALOGUE_ARGV.get(&(*w).key) {
                    out |= g.child_tags;
                }
            }
        }
        k += 1;
    }
    out
}

/// True when any of `argv[1..=8]` is an unsafe flag of a hit that sets
/// AGENT.
#[inline(always)]
unsafe fn unsafe_flag(w: *mut ArgvWork, have: u32) -> bool {
    let mut k = 0;
    while k < 4 {
        // SAFETY: `w` is the per-CPU work value; `k < 4`.
        let (id, agent) = unsafe {
            (
                hit_id(w, k),
                vr((&raw const (*w).v.agent).cast::<u32>().add(k)),
            )
        };
        if id != 0 && agent != 0 {
            let mut j: usize = 1;
            while j < crate::argv::NREL {
                if j as u32 >= have {
                    break;
                }
                // SAFETY: the keys live inside the work value.
                if unsafe { set_flag_key(w, id, j) && UNSAFE_FLAGS.get(&(*w).flag).is_some() } {
                    return true;
                }
                j += 1;
            }
        }
        k += 1;
    }
    false
}

/// # Safety
/// Must be called from the `sched_process_exec` BTF tracepoint.
#[inline(always)]
pub unsafe fn on_exec(ctx: &BtfTracePointContext) {
    let Some(w) = ARGV_WORK.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: the tracepoint's arguments; `w` is this CPU's work value.
    unsafe { record(ctx.arg(0), ctx.arg::<u64>(1) as u32, ctx.arg(2), w) };
    // After another thread's exec the task has the leader's pid. A row the
    // leader left there (its own exec failed) is not this exec's, and
    // `on_recover` must not take it for one.
    let _ = EXEC_SCRATCH.remove(&current_pid());
}

/// Records the exec that has just succeeded if [`on_exec`] did not run for
/// it. An exec by a thread that was not the leader has its row under the
/// pid it had before, so it is not found here and stays a counted loss.
///
/// # Safety
/// Must be called from the fexit of a `bprm_execve` with one parameter,
/// when it returned 0.
#[inline(always)]
pub unsafe fn on_recover(ctx: &FExitContext) {
    let pid = current_pid();
    // SAFETY: a plain map lookup; the value is copied out.
    let Some(last) = (unsafe { EXEC_SCRATCH.get(&pid) }).map(|s| s.last) else {
        return;
    };
    let bprm: u64 = ctx.arg(0);
    // The last round is the file now running; any other row is left over.
    if last != file_inode_key(rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0)) {
        return;
    }
    let Some(w) = RECOVER_WORK.get_ptr_mut(0) else {
        return;
    };
    count_x(xcount::EXEC_RECOVERED);
    // SAFETY: the current task as a trusted pointer; `bprm` is freed only
    // after `bprm_execve` has returned to its caller; `w` is this CPU's
    // work value, which no other program uses.
    unsafe { record(bpf_get_current_task_btf(), pid, bprm, w) };
}

/// The new lineage and the `RawExec` of `task`, which has just executed
/// `bprm`; `old_pid` is the pid that ran the bprm rounds.
///
/// # Safety
/// `task` must be a trusted task pointer and `w` this CPU's value of a work
/// map that only the calling program uses.
///
/// The body runs in phases. Each phase leaves its results in `w.v` /
/// `w.l` (map memory, volatile) and the next reads them back, so the
/// verifier sees only unknown scalars at each boundary and merges the
/// previous phase's paths there. Without this, every optional lookup and
/// failed read doubled the paths through the rest of the program, and the
/// first Task 9 build hit the 1M-instruction limit.
#[inline(always)]
unsafe fn record(task: *mut task_struct, old_pid: u32, bprm: u64, w: *mut ArgvWork) {
    let t = task as u64;
    crate::foreign::on_exec(t);

    // SAFETY: `w` is this CPU's work value; every access below stays
    // inside it, and every `v` field is read only with `vr`.
    unsafe {
        let v = &raw mut (*w).v;
        write_bytes(v.cast::<u8>(), 0, size_of::<ExecVars>());

        // Phase 1: the lineage before this exec, and the bprm rounds.
        // SAFETY: the caller's `task` is a trusted task pointer.
        match lineage_get(task) {
            Some(p) => {
                (*w).l = *p;
                vw(&raw mut (*v).had, 1);
            }
            None => (*w).l = (*w).zero,
        }
        // The scratch is keyed by the pid that ran the bprm rounds: a
        // non-leader thread's exec takes the leader's pid in de_thread.
        match EXEC_SCRATCH.get(&old_pid).copied() {
            Some(s) => {
                let _ = EXEC_SCRATCH.remove(&old_pid);
                vw(&raw mut (*v).rounds, s.rounds);
                vw(&raw mut (*v).argc0, s.argc0);
                vw(&raw mut (*v).first.dev, s.first.dev);
                vw(&raw mut (*v).first.ino, s.first.ino);
            }
            None => count_drop(drop_idx::SCRATCH_MISS),
        }

        // Phase 2: file, m1 (script), m2 (exe), class, base, argv bounds.
        let file = rd::<u64>(bprm, &OFF_BPRM_FILE).unwrap_or(0);
        vw(&raw mut (*v).file, file);
        let k = file_inode_key(file);
        if k != NO_INODE {
            vw(&raw mut (*v).exe.dev, k.dev);
            vw(&raw mut (*v).exe.ino, k.ino);
        }
        let rounds = vr(&raw const (*v).rounds);
        let first = InodeKey {
            dev: vr(&raw const (*v).first.dev),
            ino: vr(&raw const (*v).first.ino),
        };
        // The class is m1's after an interpreter round, else m2's. Set per arm: an
        // `Option` select let the compiler test m1's class on the `None`
        // path too, on a register holding a pointer, which the verifier
        // rejects.
        if rounds > 1
            && let Some(e) = CATALOGUE_INODE.get(&first)
        {
            let e = *e;
            vw(&raw mut (*v).class, e.interp_class);
            fold(v, 0, e, match_kind::SCRIPT);
        }
        let exe = InodeKey {
            dev: vr(&raw const (*v).exe.dev),
            ino: vr(&raw const (*v).exe.ino),
        };
        if let Some(e) = CATALOGUE_INODE.get(&exe) {
            let e = *e;
            // RULING 2: after an interpreter round the class is m1's only.
            // m2 is then the interpreter of a script not in the catalogue,
            // and its rules would read the script's user arguments as
            // `argv[1..]` (review I3); the seed agrees, since its token
            // from `/proc/<pid>/cmdline` is the script path.
            if vr(&raw const (*v).rounds) <= 1 {
                vw(&raw mut (*v).class, e.interp_class);
            }
            fold(v, 1, e, match_kind::EXE);
        }

        let argc = rd::<i32>(bprm, &OFF_BPRM_ARGC).unwrap_or(0);
        let argc = if argc > 0 { argc as u32 } else { 0 };
        vw(&raw mut (*v).argc, argc);
        let argc0 = vr(&raw const (*v).argc0);
        if rounds > 1 && argc0 > 0 && argc > argc0 {
            let b = argc - argc0;
            vw(&raw mut (*v).base, if b > MAX_BASE { MAX_BASE } else { b });
        }
        let mm = rd::<u64>(t, &OFF_TASK_MM).unwrap_or(0);
        vw(
            &raw mut (*v).arg_start,
            rd::<u64>(mm, &OFF_MM_ARG_START).unwrap_or(0),
        );
        vw(
            &raw mut (*v).arg_end,
            rd::<u64>(mm, &OFF_MM_ARG_END).unwrap_or(0),
        );

        // Phase 3: argv. A walk that stopped short may have missed an
        // unsafe flag, the token or the gate: counted, never silent.
        if read_args(
            w,
            vr(&raw const (*v).arg_start),
            vr(&raw const (*v).arg_end),
            vr(&raw const (*v).base),
            vr(&raw const (*v).argc),
        ) {
            count_drop(drop_idx::ARGV_TRUNCATED);
        }

        // Phase 4: m3, the interpreter's argv token.
        let class = vr(&raw const (*v).class);
        let have = vr(&raw const (*w).have);
        if class != 0
            && let Some(tok) = argv_token(w, class, have)
        {
            set_arg_key(w, class, tok);
            if let Some(e) = CATALOGUE_ARGV.get(&(*w).key) {
                fold(v, 2, *e, match_kind::ARGV);
            }
        }

        // Phase 5: m4, the executable's basename.
        let file = vr(&raw const (*v).file);
        let name = rd::<u64>(file, &OFF_FILE_DENTRY)
            .and_then(|d| rd::<u64>(d, &OFF_DENTRY_NAME))
            .unwrap_or(0);
        if name != 0
            && set_basename_key(w, name)
            && let Some(e) = CATALOGUE_ARGV.get(&(*w).key)
        {
            fold(v, 3, *e, match_kind::BASENAME);
        }

        // Phase 5b: m5, the executable inside a listed systemd unit.
        let exe = InodeKey {
            dev: vr(&raw const (*v).exe.dev),
            ino: vr(&raw const (*v).exe.ino),
        };
        if exe.ino != 0
            && let Some(e) = web_unit(t, exe, &raw mut (*w).unit)
        {
            fold_unit(v, e);
        }

        // Phase 6: tags, child_tags with gate rows, unsafe launch, and the
        // launch guard's exec-time record when the guard is not armed
        // (KW1-c: audit only, from the argv window read above).
        if crate::maps::config(config_idx::GUARD_ARMED) == 0
            && let Some((cfg, sel)) = crate::guard::launch_cfg()
        {
            vw(&raw mut (*v).guard_on, 1);
            vw(&raw mut (*v).guard_mode, cfg.mode);
            vw(&raw mut (*v).guard_sel, sel);
        }
        let l = &raw mut (*w).l;
        let have = vr(&raw const (*w).have);
        let self_tags = vr(&raw const (*v).self_tags);
        // WEB_SPAWN: a web runtime's lineage exec'ing a non-runtime image
        // (`tags::web_spawn`, shared with the seed).
        let added = (self_tags & !(*l).tags) | tags::web_spawn((*l).tags, self_tags);
        (*l).tags |= added;
        vw(&raw mut (*v).added, added);
        if vr(&raw const (*v).any_id) != 0 {
            (*l).child_tags = vr(&raw const (*v).child_tags) | gates(w, have);
        }
        // Unattended: no terminal on the task or on any of its 16 nearest
        // ancestors (the walk runs last, only for a flagged agent exec).
        if (vr(&raw const (*v).added) & tags::AGENT != 0 || vr(&raw const (*v).guard_on) != 0)
            && unsafe_flag(w, have)
        {
            let anc = ancestry(t, &raw mut (*w).anc);
            if !anc.tty {
                if vr(&raw const (*v).added) & tags::AGENT != 0 {
                    let a = tags::AGENT_UNSAFE_LAUNCH & !(*l).tags;
                    vw(&raw mut (*v).added, vr(&raw const (*v).added) | a);
                    (*l).tags |= tags::AGENT_UNSAFE_LAUNCH;
                }
                if vr(&raw const (*v).guard_on) != 0 {
                    vw(&raw mut (*v).guard, 1);
                    vw(&raw mut (*v).guard_depth, anc.depth);
                    vw(&raw mut (*v).guard_parent.dev, anc.allowed.dev);
                    vw(&raw mut (*v).guard_parent.ino, anc.allowed.ino);
                    vw(&raw mut (*v).guard_unit, anc.unit);
                }
            }
        }

        // Phase 7: sessions, orphan check, store.
        let tgid = tgid_of(t);
        let start_ns = process_start_ns(t);
        let wanted = (*l).tags | (*l).child_tags;
        if wanted & tags::AGENT != 0 && (*l).agent_session.root_tgid == 0 {
            (*l).agent_session.root_tgid = tgid;
            (*l).agent_session.root_start_ns = start_ns;
        }
        if wanted & tags::PKG_INSTALL != 0 && (*l).pkg_session.root_tgid == 0 {
            (*l).pkg_session.root_tgid = tgid;
            (*l).pkg_session.root_start_ns = start_ns;
        }
        // The runtime master: `WEB_RUNTIME` is never a child tag, and a
        // forked worker or spawn inherits the session already set.
        if (*l).tags & tags::WEB_RUNTIME != 0 && (*l).web_session.root_tgid == 0 {
            (*l).web_session.root_tgid = tgid;
            (*l).web_session.root_start_ns = start_ns;
        }
        let o = orphan_check(t, &mut *l);
        vw(&raw mut (*v).added, vr(&raw const (*v).added) | o);
        if vr(&raw const (*v).had) != 0 || !is_empty(&*l) {
            // After de_thread the exec'ing task leads its group.
            lineage_store(task, &*l);
            mirror(tgid, &*l);
        }

        // Phase 8: the event.
        emit(w, t, bprm);

        // Phase 9: the launch guard's exec-time record.
        if vr(&raw const (*v).guard) != 0 {
            emit_guard(w, t);
        }
    }
}

/// Reserves and fills the exec-time `RawLaunchGuard` from `w` (phase 6
/// left the inputs in `w.v`; the flag is the key `unsafe_flag` matched).
#[inline(always)]
unsafe fn emit_guard(w: *mut ArgvWork, t: u64) {
    let Some(mut e) = reserve_alert::<RawLaunchGuard>(drop_idx::POLICY_MATCH) else {
        return;
    };
    let r = e.as_mut_ptr();
    // SAFETY: `r` is the zeroed reservation; `w` is this CPU's work value.
    unsafe {
        let v = &raw const (*w).v;
        fill_header(
            &raw mut (*r).hdr,
            KIND_LAUNCH_GUARD,
            size_of::<RawLaunchGuard>(),
            t,
            &(*w).l,
        );
        (*r).effective = crate::guard::EFF_AUDIT;
        (*r).mode = vr(&raw const (*v).guard_mode);
        let mut flags = guard_flag::FLAG_FOUND | guard_flag::ARGV_FROM_EXEC;
        let parent = InodeKey {
            dev: vr(&raw const (*v).guard_parent.dev),
            ino: vr(&raw const (*v).guard_parent.ino),
        };
        if parent.ino != 0 {
            flags |= guard_flag::PARENT_ALLOWED;
            (*r).parent_exe = parent;
        }
        let unit = vr(&raw const (*v).guard_unit);
        if unit != crate::ancestry::NO_UNIT {
            flags |= guard_flag::PARENT_UNIT;
            (*r).unit_idx = unit;
        }
        (*r).flags = flags;
        (*r).depth = vr(&raw const (*v).guard_depth);
        let sel = vr(&raw const (*v).guard_sel) & 1;
        (*r).policy_gen = crate::maps::config(config_idx::POLICY_GEN_A + sel) as u32;
        (*r).exe.dev = vr(&raw const (*v).exe.dev);
        (*r).exe.ino = vr(&raw const (*v).exe.ino);
        let src = (&raw const (*w).flag.value).cast::<u64>();
        let dst = (&raw mut (*r).flag).cast::<u64>();
        let mut k = 0;
        while k < trueroot_common::FLAG_BUF / 8 {
            *dst.add(k) = vr(src.add(k));
            k += 1;
        }
    }
    e.submit(0);
}

/// Reserves and fills `RawExec` from `w`.
#[inline(always)]
unsafe fn emit(w: *mut ArgvWork, t: u64, bprm: u64) {
    let Some(mut e) = reserve::<RawExec>(drop_idx::EXEC) else {
        return;
    };
    let r = e.as_mut_ptr();
    let filename = rd::<u64>(bprm, &OFF_BPRM_FILENAME).unwrap_or(0);
    // SAFETY: `r` is the zeroed reservation; reads are bounded by the
    // destination sizes; `w` is this CPU's work value.
    unsafe {
        let v = &raw const (*w).v;
        fill_header(
            &raw mut (*r).hdr,
            KIND_EXEC,
            size_of::<RawExec>(),
            t,
            &(*w).l,
        );
        (*r).exe.dev = vr(&raw const (*v).exe.dev);
        (*r).exe.ino = vr(&raw const (*v).exe.ino);
        (*r).tags_added = vr(&raw const (*v).added);
        (*r).match_kind = vr(&raw const (*v).kind);
        (*r).catalogue_id = vr(&raw const (*v).id);
        (*r).argc = vr(&raw const (*v).argc);
        ((*r).loginuid, (*r).sessionid) = login_of(t);
        bpf_probe_read_kernel_str((&raw mut (*r).path).cast(), PATH_LEN, filename as *const _);
        if vr(&raw const (*v).rounds) > 1 {
            (*r).script.dev = vr(&raw const (*v).first.dev);
            (*r).script.ino = vr(&raw const (*v).first.ino);
            bpf_probe_read_kernel_str(
                (&raw mut (*r).script_path).cast(),
                PATH_LEN,
                filename as *const _,
            );
        }
        let arg_start = vr(&raw const (*v).arg_start);
        let arg_end = vr(&raw const (*v).arg_end);
        if arg_end > arg_start {
            let n = arg_end - arg_start;
            let n = if n > ARGS_LEN { ARGS_LEN } else { n };
            let n = core::ptr::read_volatile(&n) & 1023;
            if n <= ARGS_LEN {
                bpf_probe_read_user((&raw mut (*r).args).cast(), n as u32, arg_start as *const _);
            }
        }
    }
    e.submit(0);
}
