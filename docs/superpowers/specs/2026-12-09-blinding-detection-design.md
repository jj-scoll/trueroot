# Design: detecting a sensor-blinding rootkit (EDR action item 8, parts C, D, E)

Reader: the repo owner, and whoever implements C, D and E. Doc type: design, no implementation. Out of scope: parts A (per-CPU sequence and gap counter) and B ("ring full while empty"), which are being built separately; F (auditd or `/proc` reconcile, skipped in the research note); prevention of module loading; any response action. Every finding here is reported, never denied.

Labels: **[V]** verified this session, in this repo at `fd17f20` (file:line given), in kernel or rootkit source fetched this session (URL given), or on this host (Linux 7.3.7). **[I]** inferred from verified facts or from general kernel knowledge, not checked here. Every [I] that a design choice rests on is in §6 as a spike or a VM check.

Source brief: `agent-reports-2026-12-09/ringbuf-loss-detection.md` §3 C, D, E. I treated it as unverified, and §1 corrects two of its premises.

## 0. Summary

- **C (cross-hook count).** Count successful execs on a trampoline path (`fexit` on `bprm_execve`, falling back to `begin_new_exec`) and compare that count with the number of times `trueroot_exec` (`tp_btf/sched_process_exec`, which runs through `bpf_trace_run3`) actually ran. The fexit counts one per exec, so interpreter rounds drop out and nothing needs calibrating for them. The counters live in a shared `Array` and are bumped with an atomic add, not in a `PerCpuArray`, because Singularity hooks `bpf_map_lookup_elem` (§1.3). C is the only part that catches **per-PID** suppression, which is what Singularity does.
- **D (canary).** Every 30 s the daemon runs `/proc/self/exe canary <nonce>`, the same pattern as the launch guard's existing self-test (`loader.rs:1451-1530`), and expects the `RawExec` back within 5 s. It catches **global** blinding: a detached link, a dead consumer, or a hook that drops everything. It misses Singularity, which filters hidden PIDs only (§1.3). It is the cheapest part and needs no kernel change.
- **E (hook-site integrity).** In userspace: a watch list checked against `enabled_functions` and `kprobes/list`, plus a **kallsyms sentinel**. Singularity drops every `/proc/kallsyms` line that contains `hook`, `taint` or `kallsyms_lookup_name`, so core kernel symbols such as `nf_hook_slow` vanish, and their absence beside a BTF entry is the tell (§1.3). In BPF, as an option: a test-run program reads the first bytes of each watched function and classifies the patch it finds there. The userspace check catches this rootkit family cheaply. The BPF read is the one a smarter rootkit cannot answer by filtering file reads.
- **Two corrections to the brief, both from source.** (1) `kernel/trace/` is built without ftrace instrumentation, so `bpf_trace_run1..12` and `trace_call_bpf` have no fentry NOP. Singularity hooks only through ftrace, so on a stock kernel those hooks probably **fail to install** [I]. Mainline also strips ftrace from `ringbuf.o` [V for master; which releases do this is unknown]. Which of Singularity's hooks can land is therefore a per-kernel question, and a free check settles it (§6, spike S0). (2) Singularity also hooks `bpf_map_lookup_elem`, `bpf_map_update_elem` and `array_map_update_elem`, gated on the hidden PID [V]. Wherever the verifier does not inline a `PerCpuArray` lookup, the existing `DROPS` counter and the `ARGV_WORK` scratch lookup can be silenced for a hidden process **without any ring-buffer hook at all** [I].
- **Recommended order:** S0 (spike, no code) → D → C → E-user → E-bpf (optional). This differs from the brief's C, D, E, for the reasons in §5.

## 1. Threat, corrected

### 1.1 What trueroot exposes [V]

- The process records come from BTF tracepoints: `trueroot_exec` (`sched_process_exec`, `crates/trueroot-ebpf/src/main.rs:93-98`), `trueroot_fork` (`:109-114`) and `trueroot_exit` (`:117-122`). A BTF tracepoint runs through `__bpf_trace_run` by way of `bpf_trace_runN` [I, kernel knowledge].
- `trueroot_bprm` is an **fentry** on `security_bprm_check` (`main.rs:100-106`) in the `core` group, which attaches at every tier (`loader.rs:19-21`). It already runs once per binary-handler round and records the rounds in `EXEC_SCRATCH` (`exec.rs:67-91`), which `on_exec` consumes (`exec.rs:247-257`). Fentry, fexit and LSM programs run through a BPF trampoline (`__bpf_prog_enter*`), which is not in Singularity's hook table (§1.3).
- Every exec emits a `RawExec`: `on_exec` returns early only when the `ARGV_WORK` lookup fails (`exec.rs:228-231`), and `emit` returns early only when `reserve` fails (`exec.rs:497-501`), which counts `DROPS.exec` (`events.rs:30-46`). Every process exit emits a `RawExit` (`exit.rs:17-41`). A `RawFork` is emitted only when the parent has lineage (`fork.rs:32-33`).
- `DROPS` is a `PerCpuArray` (`maps.rs:104-106`), bumped through `get_ptr_mut` (`events.rs:22-28`).
- Tamper today means link pins only: `check_link_pins` (`daemon.rs:1072-1130`) compares pins, not whether each link still has its program attached. `Tamper` has three variants (`crates/trueroot-events/src/coverage.rs:73-88`). A tamper that is new since the previous tick forces a coverage event at once (`crates/trueroot/src/coverage.rs:253-257,334`).

### 1.2 Tiers and floor [V]

`probe.rs:9-17` defines the tiers. Tx is no BTF, a kernel below **5.8**, or no privilege. T2 is BPF-LSM active on 5.14 or later. T1 is BPF-LSM below 5.14, or built but not active. T0 is no BPF-LSM. The brief says the floor is 5.14. In the code, 5.14 is the T2 floor, and T0 and T1 go down to 5.8. Below, "all tiers" means 5.8 and up, and any part that needs more says so.

The VM legs are `fedora`, `debian12`, `ubuntu2404`, `ubuntu2404-nolsm` (T1) and `alma9` (`xtask/src/vmtest.rs:60-68`) [V]. Release targets are x86_64 and aarch64 (`xtask/src/dist.rs:11`) [V].

### 1.3 Singularity, from its source [V unless marked]

Fetched this session from `github.com/MatheuZSecurity/Singularity`, branch `main`, files `modules/bpf_hook.c`, `ftrace/ftrace_helper.h`, `modules/clear_taint_dmesg.c`, `modules/reset_tainted.c` and `README.md`.

- **Hooks (29).** The ring buffer: `bpf_ringbuf_output`, `_reserve`, `_submit`, `_reserve_dynptr` and `_submit_dynptr`. Maps: `bpf_map_lookup_elem`, `bpf_map_update_elem` and `array_map_update_elem`. Perf: `perf_event_output` and `perf_trace_run_bpf_submit`. Iterators: `bpf_iter_run_prog`, `bpf_seq_write` and `bpf_seq_printf`. The syscall: `__x64_sys_bpf` and `__ia32_sys_bpf`. Execution: `trace_call_bpf`, `bpf_trace_run1..12` and `___bpf_prog_run`.
- **Mechanism: ftrace** (`struct ftrace_ops` in `struct ftrace_hook`, and `fh_ftrace_thunk`). Not kprobes, not inline patching.
- **Gate: per task.** Each hook checks `is_child_of_hidden_process(current->tgid || current->pid)`. Nothing is suppressed globally.
- **Read filtering.** It hooks `read`, `pread64`, `readv` and `preadv`. For a list of files that includes `kallsyms`, `enabled_functions`, `touched_functions`, `vmallocinfo` and `kcore`, it drops **every line** that contains one of its keywords: `hook`, `taint`, `singularity`, `ftrace_helper`, `fh_install` and `kallsyms_lookup_name`. It filters by keyword, not by who owns the entry. When an admin writes `0` to `ftrace_enabled`, the write is faked, and from then on `enabled_functions` and `touched_functions` read as empty. No reference to `kprobes/list` was found. That covers the part of `clear_taint_dmesg.c` read verbatim; the rest is from a summary.
- **Taint** is zeroed once, at init, by a hidden kthread (`reset_tainted.c`).

**What follows for trueroot.**
- *ftrace-ability.* In `kernel/trace/Makefile`, `ccflags-remove-$(CONFIG_FUNCTION_TRACER) += $(CC_FLAGS_FTRACE)` covers `bpf_trace.o`, and no per-file line adds the flags back (master and v5.15) [V]. Master's `kernel/bpf/Makefile` has `CFLAGS_REMOVE_ringbuf.o = $(CC_FLAGS_FTRACE)`, but `core.o` and `trampoline.o` are not stripped [V]. So an ftrace hook on `bpf_trace_runN` or `trace_call_bpf` should fail to register on a stock kernel. On kernels that strip `ringbuf.o`, the same holds for `bpf_ringbuf_*` [I]. `___bpf_prog_run`, `bpf_iter_run_prog`, the map helpers and `__x64_sys_bpf` stay hookable [I]. Spike S0 reads `available_filter_functions` on each leg and settles this.
- *Map helpers.* When the verifier does not inline a lookup, a hidden task's `bpf_map_lookup_elem` call can return NULL [I: depends on what the hook body does, which was not read]. The verifier inlines `ARRAY` lookups when the program is JITed (`array_map_gen_lookup`, an old feature) [I]. `PERCPU_ARRAY` lookups were inlined only recently (about 6.10, recollection) [I]. On older kernels, `DROPS` (`events.rs:24`) and `ARGV_WORK` (`exec.rs:228`) go through the helper. A hidden exec would then produce no record **and** no drop count. That is a silent loss that neither A nor B sees, because the program returns before `reserve`.
- *Interpreter.* `___bpf_prog_run` runs a program only when it is not JITed. A host with `bpf_jit_enable=0` (and no `CONFIG_BPF_JIT_ALWAYS_ON`) runs **every** trueroot program through the hooked interpreter, trampoline programs included. That would also blind C. E reports it (§4.1 check 5).

## 2. C: cross-hook count

### 2.1 Idea

Two in-kernel counts of the same set of events, reached through different dispatch paths:

| Counter | Program | Dispatch | Counts |
|---|---|---|---|
| `XC_EXEC_OK` | new fexit `trueroot_xok` on `bprm_execve` (ret == 0); fallback `begin_new_exec` (ret == 0); last fallback the round-0 branch of `trueroot_bprm` | BPF trampoline | execs that succeeded |
| `XC_EXEC_TP` | first statement of `trueroot_exec`, before the `ARGV_WORK` lookup | `bpf_trace_run3` | times the tracepoint program ran |

`bprm_execve` returning 0 is exactly the case in which `exec_binprm` has fired `trace_sched_process_exec` [I, from `fs/exec.c`; check in S1]. That makes the pair 1:1, with no residual for failed execs and none for interpreter rounds. `bprm_execve` is in this host's kallsyms as `t bprm_execve`, which is static but not inlined, and its name is in the BTF string table [V, 7.3.7]. Whether it is a traceable BTF function on alma9 (5.14) and the other legs is S1. If it is inlined somewhere, the loader falls back to `begin_new_exec` (`T`, exported, present since 5.7 [V present on 7.3.7; I for the version]). The only residual there is a binary loader that fails after the point of no return, so the process dies of a fatal signal and no tracepoint fires. That is rare, and the threshold below absorbs it. The last fallback uses the existing round-0 branch in `on_bprm` (`exec.rs:76-84`, with the counter moved above the `NO_INODE` return at `:70-72`). It costs no new program, but every exec that fails after `security_bprm_check` (an LSM deny, `ENOEXEC`) counts as residual. That is the only variant that needs calibrating. The guard's own denials can be subtracted, because each one emits a `RawLaunchGuard` (`exec.rs:449`).

The fallback chain copies the close observer's candidate list (`main.rs:307-334`, `loader.rs` "first that loads"). Which variant attached goes in `status.json`.

**Interpreter rounds.** The brief asks for the rounds to be calibrated. In this design they never enter the comparison: both counters count once per exec, and the round count stays in `EXEC_SCRATCH`, where it is today.

### 2.2 Code points

- `crates/trueroot-common/src/lib.rs`: add a `xcount` index module next to `drop_idx` (`lib.rs:227-257`), with `EXEC_OK = 0`, `EXEC_TP = 1` and `LEN = 8`. Indices 2 to 7 are reserved for fork and exit pairs (§2.6). Add `maps::XCOUNT`.
- `crates/trueroot-ebpf/src/maps.rs`: `pub static XCOUNT: Array<u64, 8>`, **shared, not per-CPU**, next to `DROPS` (`maps.rs:104-106`). Add it to the object test (`maps.rs:3-5` names `trueroot/tests/ebpf_object.rs`).
- `crates/trueroot-ebpf/src/events.rs`: `count_x(idx)` uses `XCOUNT.get_ptr_mut(idx)` and `AtomicU64::from_ptr(p).fetch_add(1, Relaxed)`, which compiles to `BPF_ATOMIC|BPF_ADD` [I that aya-ebpf emits it; `GUARD_SCRATCH`'s note at `maps.rs:173-174` gives the same reason for shared state].
  - Why an `Array`: the verifier inlines its lookup when the program is JITed, so the increment makes **no helper call** that `bpf_map_lookup_elem` could filter [I; S1 checks this with `bpftool prog dump xlated` and looks for no `call bpf_map_lookup_elem`].
  - Why atomic: execs on two CPUs bump the same slot. Exec rates are hundreds per second, so contention on the cache line is negligible [I].
- `crates/trueroot-ebpf/src/main.rs`: a new `#[fexit(function = "bprm_execve")] trueroot_xok` and its `begin_new_exec` twin, in the `core` group but **optional** (a failure loses C and keeps the tier). The `count_x(EXEC_TP)` call goes first in `trueroot_exec` (`main.rs:94`) or `on_exec` (`exec.rs:223`), before the `ARGV_WORK` lookup.
- `crates/trueroot/src/kernel_maps.rs`: an `XCounters` reader beside `DropCounters` (`kernel_maps.rs:121-162`).
- `crates/trueroot/src/daemon.rs`: in the tick, next to `status.drops = d.read()` (`daemon.rs:506-508`), feed the reading to an `XCheck` state machine (new module `crates/trueroot/src/xcheck.rs`, unit-tested without a kernel). Its verdict joins `tamper_of` (`daemon.rs:526`, `coverage.rs:814-819`).
- `crates/trueroot-events/src/coverage.rs`: `Tamper::HookStarved`, for when the trampoline count runs ahead of the tracepoint. The reverse case, where the tracepoint runs ahead, is `Tamper::TrampolineStarved`: someone is hooking `__bpf_prog_enter*`. Both are additive serde variants, so the contract test (`crates/trueroot-events/tests/contract.rs`) needs the new names.
- `crates/trueroot/src/status.rs`: a `cross_hook` block next to `drops` (`status.rs:485`) holding `{variant, exec_ok, exec_tp, gap, window_min_gap}`.

### 2.3 The check

`gap(t) = XC_EXEC_OK(t) − XC_EXEC_TP(t)`, read once per 1 s tick (`heartbeat::INTERVAL`, `heartbeat.rs:14`).

- **In flight.** An exec between `trace_sched_process_exec` and `bprm_execve`'s return has bumped TP but not OK, so the gap dips negative for a moment. The two map reads are not atomic together either. Both effects are transient. The check therefore uses **`settled = min(gap)` over the last 10 ticks**. An exec that is really lost raises every later sample by one, and an in-flight one does not.
- **Fire `HookStarved`** when `settled − settled_at_start ≥ K`, with K = 3 for `bprm_execve`, K = 5 for `begin_new_exec`, and the round-0 variant calibrated per leg (S2). Re-arm only after the baseline moves.
- **Fire `TrampolineStarved`** when `max(−gap)` over 10 ticks is ≥ K.
- **Report the size**, `lost_execs = settled − baseline`. It counts per-PID suppression precisely, because each hidden exec is one unit, even though it cannot say which PID.
- A second equation comes for free from `XC_EXEC_TP`: `EXEC_TP − (RawExec received + DROPS.exec)` is the loss **inside** the program, from a silenced `ARGV_WORK` or a reserve that returned NULL without counting (§1.3). A and B own ring-side reconciliation. This counter gives them the left-hand side, and I recommend that they use it.

### 2.4 Catches, misses, false positives

- **Catches:** any suppression of the `tp_btf` path that leaves the trampoline intact. That covers `bpf_trace_runN` and `trace_call_bpf` hooks, whether ftrace, kprobe or inline (so it still works if S0 shows Singularity's own ftrace hooks cannot land), `perf_trace_run_bpf_submit`, and a detached or replaced exec link while its pin remains (`check_link_pins` checks pins only, `daemon.rs:1072-1080`).
- **Misses:**
  - Hooks on both paths: `__bpf_prog_enter*` as well as trace_run.
  - Interpreter mode (`___bpf_prog_run`): E check 5 flags it.
  - A rootkit that rewrites `XCOUNT` (it is a BPF map with a known name, and the daemon pins it).
  - Suppression of `bprm_execve`'s fexit **and** the tracepoint together.
  - Lookups that are not inlined, if S1 shows the `Array` lookup is still a helper call on some leg.
  - It says nothing about **which** PID was hidden.
- **False positives:**
  - None from bpftrace or livepatch on the counted functions: a second fexit or fentry on `bprm_execve` adds a program to the trampoline and does not remove ours [I].
  - A livepatch that replaces `bprm_execve` or `exec_binprm` could change the 1:1 relation [I; rare, and E's livepatch list names it].
  - Kernel threads that exec via `kernel_execve` go through `bprm_execve` and fire the tracepoint, so they balance [I].
  - Threshold noise from post-point-of-no-return failures applies to the `begin_new_exec` variant only.

### 2.5 Cost and tiers

- **Cost:** one trampoline fexit per exec (tens of ns [I]), two atomic adds per exec and one 8-slot map read per second. No record size change and no `RAW_VERSION` bump.
- **Tiers:** fexit needs 5.5, and the `core` group already proves fentry works at every tier, so C runs at T0, T1 and T2 [I for fexit specifically]. It is not available at Tx. Under lockdown=confidentiality it is unaffected, because it needs no kernel read.

### 2.6 Later pairs (same map, not in the first PR)

- fork: `tp_btf/sched_process_fork` against fexit `wake_up_new_task` or `kernel_clone` [I].
- exit: `tp_btf/sched_process_exit` with `live == 0` against fentry `do_exit` filtered the same way [I].

Add these only after exec is calibrated.

### 2.7 Test plan

1. **Unit** (`xcheck.rs`): a fed sequence with an in-flight dip does not fire. A sequence with a step of K fires once and reports `lost_execs`. A negative step of K fires `TrampolineStarved`. Counter wrap and a daemon restart (counters keep running, because the map is pinned, so the baseline is taken at start) do not fire.
2. **Object test** (`crates/trueroot/tests/ebpf_object.rs`): `XCOUNT` and `trueroot_xok` are present.
3. **VM, every leg, healthy:** `stress-ng --exec 4 -t 60` plus 1,000 `#!` script execs, 1,000 `ENOEXEC` attempts and guard denies at T2. Expect `gap` back to its baseline at the end, `settled` never at K or more, and the variant that attached recorded.
4. **VM, simulated selective suppression:** a test switch `--test-xc-skip-comm <name>` (the pattern of `--test-reject-program`, `loader.rs:52-58`) makes `trueroot_exec` return **before** `count_x` for one comm, standing in for a hidden PID. Run 20 such execs and expect `tamper: hook_starved`, `lost_execs = 20 ± 0`, an ERROR log line and an immediate coverage event (as `failure.rs:326-341` asserts for `links_removed`).
5. **VM, link detach:** `bpftool link detach id <trueroot_exec>` leaves the pin in place, so `check_link_pins` stays silent. Expect `hook_starved` within 10 ticks of the next exec. This is also D's scenario (§3.6).
6. **Red team (owner's decision, §7):** Singularity itself in a disposable VM. It tests S0's prediction against the real thing.

## 3. D: canary

### 3.1 Idea

Every `canary_interval_s` (30 s), a canary thread in the daemon:

1. Draws a 96-bit nonce from `/dev/urandom`, as the guard self-test does (`loader.rs:1466-1470`).
2. Registers `(nonce, deadline = now + 5 s)` with the matcher.
3. Spawns `std::process::Command::new("/proc/self/exe").args(["canary", nonce])` with null stdio, and records the child's pid. The process exits 0 at once.
4. Waits for the matcher.

The matcher runs **in the decoder thread, on the raw record, before `cache.observe`** (`pipeline.rs:120-129`), because `observe` can return `None` (`:131-133`). A `RawExec` matches when:

- `hdr.tgid == child_pid`,
- `exe` equals the inode key of `/proc/self/exe`, which the guard self-test takes the same way (`loader.rs:1465-1467`),
- `args` holds `canary\0<nonce>`.

The matcher sends the nonce down a channel and drops the record. Canaries are not telemetry, never reach sinks, Sigma or forwarding, and cannot trip the AV tap (`daemon.rs:1022-1033`). A matching `RawExit` for the same tgid is recorded too. The canary therefore exercises **two** tracepoint programs, exec and exit, plus `reserve`/`submit`, the reader and the decoder, end to end. Fork is not exercised: the daemon has no lineage, so no `RawFork` is emitted (`fork.rs:32-33`).

### 3.2 Verdicts

| Outcome | Verdict |
|---|---|
| exec matched ≤ 5 s | ok, `canary.last_ok`, `rtt_ms` |
| not matched, but in the window `DROPS.exec`, `queue_drops` (`daemon.rs:418`) or `pipeline` decode failures moved, or the reader is paused (`--test-pause-consumer-ms`) | `canary.late` (inconclusive), no tamper |
| not matched, nothing moved | `Tamper::CanaryMissing` |
| exec matched, exit not matched in 5 s | `canary.exit_missing` counter. It becomes `Tamper::CanaryMissing` once it happens on two consecutive rounds |
| spawn failed (EAGAIN, ENOMEM) | `canary.spawn_errors`, no tamper |

A late arrival of an earlier nonce clears nothing. It is logged with its delay, so a consumer stall can be told apart from a drop.

### 3.3 Code points

- `crates/trueroot/src/main.rs`: a hidden `Canary { nonce: String }` subcommand that does nothing and exits 0, modelled on `GuardSelftest` (`main.rs:139-145`). It must run **before** any config read or logging setup, so it stays sub-millisecond.
- `crates/trueroot/src/pipeline.rs`: a `canary: Option<CanaryMatcher>` field on `Taps` (`pipeline.rs:66-69`), checked on the raw record ahead of the `exec` tap and `observe` (`:120-133`).
- `crates/trueroot/src/canary.rs` (new): the thread, the pending set, the verdict logic (unit-testable against a fake clock, `Clock` in `clock.rs`) and the counters.
- `crates/trueroot/src/daemon.rs`: start it after the ring reader (`daemon.rs:420-431`), only when `ring` and `pipeline` are both `Some`. Read its verdict in the tick and join it into `tamper_of` (`:526`).
- `crates/trueroot/src/config.rs`: `canary_interval_s` (default 30, 0 turns it off) and `canary_deadline_ms` (default 5000). Unknown keys are tolerated, as is the rule elsewhere.
- `crates/trueroot/src/status.rs`: `canary {state, last_ok, rtt_ms, missed, late, spawn_errors}`. `crates/trueroot-events/src/coverage.rs`: `Tamper::CanaryMissing`.

### 3.4 Catches, misses, false positives

- **Catches:**
  - Global blinding of exec and exit: a detached link with its pin intact, a program replaced with a no-op, `EVENTS` swapped, a reader that is alive but blocked, or the decoder stuck.
  - A rootkit that suppresses **all** tracepoint BPF.
  - The non-malicious failures among these, such as a decoder deadlock.
- **Misses:**
  - Singularity and anything else gated per PID, because the canary's PID is not hidden. A rootkit cannot hide the canary's PID before it exists, but it can allow-list trueroot's children. It can also recognise `canary` in argv and let only canaries through. The nonce stops it from **forging** a canary. It does not stop it from **passing** canaries while dropping everything else.
  - Loss on other record kinds (net, FIM).
- **False positives:**
  - A pipeline overload or a ring drop in the window, which the `late` verdict absorbs.
  - A host frozen for more than 5 s, such as a VM paused or suspended. Mitigation: measure the deadline in `CLOCK_BOOTTIME` (`clock::boottime_ns`), and when the canary thread itself overslept by more than 2 s, re-issue rather than fire.
  - Exec blocked by another LSM (SELinux or AppArmor denying the daemon's own exec). That surfaces as a spawn error, not a miss.
  - No false positive from bpftrace or livepatch.

### 3.5 Cost and tiers

- **Cost:** two execs a minute, each a few ms of CPU [I]. That is about 120 `RawExec` and 120 `RawExit` an hour, all dropped before the sinks.
- **Tiers:** all, including where the `core` group attached with the ring reader running. It does nothing at Tx, which has no exec program.
- **Guard interaction:** none. The guard acts on agent CLIs, and `trueroot` is not in the catalogue [I; S3 checks that a T2 leg in enforce mode lets the canary run].

### 3.6 Test plan

1. **Unit** (`canary.rs`): every row of §3.2 against a fake clock. A late arrival of an old nonce. Oversleep re-issue.
2. **VM, every leg, healthy:** run 10 minutes. Expect 20 matched canaries, no `late` and `rtt_ms` p99 under 500 ms. Check that no canary appears in the ECS file or the store.
3. **VM, link detach** (`bpftool link detach`): expect `canary_missing` within one interval plus 5 s, and C's `hook_starved` too.
4. **VM, consumer pause** (`--test-pause-consumer-ms 8000`): expect `late`, not `missing`.
5. **VM, ring flood** (the existing drop scenario): expect `late`, not `missing`.

## 4. E: hook-site integrity

### 4.1 E-user (userspace, all tiers)

Runs at startup and every `integrity_interval_s` (300 s) in its own thread. Each check gives `clean`, `finding` or `unknown`, the last when the file is unreadable or not mounted. `unknown` is reported, never `clean`.

**Watch list** (a constant in a new `crates/trueroot/src/integrity.rs`):
- `bpf_trace_run1..12`, `trace_call_bpf`, `___bpf_prog_run`
- `__bpf_prog_enter*`, `__bpf_prog_exit*`
- `bpf_iter_run_prog`, `bpf_seq_write`, `bpf_seq_printf`
- `bpf_ringbuf_*`
- `bpf_map_lookup_elem`, `bpf_map_update_elem`, `array_map_update_elem`
- `perf_event_output`, `perf_trace_run_bpf_submit`
- `__x64_sys_bpf`, `__ia32_sys_bpf`, `__arm64_sys_bpf`

These are the 29 Singularity names plus the trampoline entries. Match by exact name or prefix.

1. **`/sys/kernel/tracing/enabled_functions`** (fall back to `/sys/kernel/debug/tracing/`). Any watch-list function listed is a `finding`, with the owner parsed from the line's `->callback [module]` text where present.
   - **Self-sentinel:** trueroot's own fentry sites (`security_bprm_check`, `security_file_open`, the close observer that attached, `bprm_execve`) should appear as direct-call entries while their links are attached [I; S4 checks this per leg]. On a leg where they do appear, an `enabled_functions` that lacks them is `Tamper::TraceViewFiltered`. That is exactly Singularity's "fake disabled" mode, which returns an empty file.
2. **`/sys/kernel/debug/kprobes/list`**, only when debugfs is mounted. trueroot does not mount it. Any watch-list address or name is a `finding`.
3. **Kallsyms sentinel.**
   - At startup, take every BTF `FUNC` name in `/sys/kernel/btf/vmlinux` (the existing `btf.rs`/aya `Btf`) that contains `hook`, `taint` or `kallsyms_lookup_name`. Keep those that are present in `/proc/kallsyms` on a clean calibration run of the same kernel, or simply all of them if S4 shows BTF ⊆ kallsyms for these names.
   - Each period, re-read kallsyms. If any of them is missing, that is `Tamper::SymbolViewFiltered`.
   - On this host, `nf_hook_slow`, `add_taint`, `print_tainted` and `kallsyms_lookup_name` each appear in both the BTF string table and `/proc/kallsyms` [V, 7.3.7, string match only; the BTF kind was not checked]. Singularity's filter would remove all four from kallsyms. `security_hook_heads` is a variable, not a BTF FUNC, so it is excluded.
   - The same comparison works for `vmallocinfo`. Skip it.
4. **Livepatch list.** `/sys/kernel/livepatch/*/*/<func,sympos>` names functions under a livepatch. A watch-list finding on a livepatched function is downgraded to `info`.
5. **Interpreter mode.** If `/proc/sys/net/core/bpf_jit_enable` is not `1`, or one of trueroot's programs reports `jited_prog_len == 0` (from the program info), add the coverage reason "BPF interpreter in use: one hook on `___bpf_prog_run` blinds every program". This also disarms C (§2.4).

The address source for E-bpf is `kallsyms::symbol` (`crates/trueroot/src/kallsyms.rs:12-21`), which already rejects zeroed addresses.

### 4.2 E-bpf (optional, x86_64 first)

A program of type `BPF_PROG_TYPE_RAW_TRACEPOINT`, **never attached**. The daemon runs it with `BPF_PROG_TEST_RUN` each period:

- It reads 16 bytes with `bpf_probe_read_kernel` at each address in an input `Array` (up to 64, resolved from kallsyms at startup) into an output `Array`.
- The test-run path calls the JITed image directly (`bpf_prog_run`). It does not go through `bpf_trace_runN`, `trace_call_bpf` or the interpreter while JITed [I], so the hooks it is checking cannot blind it. `__x64_sys_bpf` is hooked, but gated on the caller being hidden, and the daemon is not.

**Classification** (userspace, `integrity.rs`). Skip `f3 0f 1e fa` (ENDBR64) at offset 0 when present. Then look at the next 5 bytes:

| Bytes | Meaning | Verdict |
|---|---|---|
| `0f 1f 44 00 00` | idle ftrace site | clean |
| `e8 rel32` | call | resolve the target through kallsyms. `ftrace_caller`, `ftrace_regs_caller` or `[__builtin__ftrace]` is ftrace, and the function **must** then appear in `enabled_functions`, else `TraceViewFiltered`. `bpf_trampoline_*` is a BPF fentry/fexit: list the tracing links and report the attached program if it is not ours. Anything else is a `finding` |
| `e9 rel32`, `ff 25` | inline jump hook | `finding` (`Tamper::HookSitePatched`) |
| `cc` | int3, a kprobe | must appear in `kprobes/list` when it is readable, else `finding` |
| anything else, on a function with no ftrace site (`kernel/trace/*`, a stripped `ringbuf.o`) | normal prologue | clean **unless** the first instruction is `e8`, `e9`, `ff 25` or `cc` |

FineIBT and call padding (6.2+) move or poison the ENDBR [I]. The classifier therefore also accepts the known poison patterns, and S4 records the real bytes per leg before the table is frozen. **aarch64:** different patch site (BTI plus NOP pairs). Report `unknown` there in the first cut.

The finding that matters most is **bytes say ftrace-hooked, `enabled_functions` says not**. A rootkit cannot hide that by filtering reads. It would have to hook `bpf_probe_read_kernel`'s copy path (`copy_from_kernel_nofault`), which is a much larger and more fragile hook set.

### 4.3 Code points

- `crates/trueroot/src/integrity.rs` (new): the watch list, the parsers for `enabled_functions`, `kprobes/list`, livepatch sysfs and kallsyms, the BTF sentinel, and the classifier. All of these are pure functions tested against fixture text in `crates/trueroot/tests/fixtures/`.
- `crates/trueroot/src/daemon.rs`: spawn the integrity thread next to the refresher (`daemon.rs:439-451`). The tick reads its latest result into `status` and `tamper_of` (`:526`).
- `crates/trueroot-ebpf/src/main.rs` and a new `integrity.rs`: `trueroot_hsite` (raw_tp, test-run only) and the input and output arrays in `maps.rs`. The loader loads it without attaching. A failure loses E-bpf only.
- `crates/trueroot-events/src/coverage.rs`: `Tamper::TraceViewFiltered`, `SymbolViewFiltered` and `HookSitePatched`. `HookSiteTraced` (a watch-list function traced by an identifiable owner) is reported as a coverage `finding`, not a `Tamper`, because legitimate tracers produce it.
- `crates/trueroot/src/status.rs`: `integrity {checked_at, checks: [{name, state, detail}]}`.

### 4.4 Catches, misses, false positives

- **Catches:**
  - Singularity's keyword filter on `/proc/kallsyms` (the sentinel).
  - Its fake-disabled `enabled_functions`, on legs where our own fentry sites are listed (the self-sentinel).
  - With E-bpf, every ftrace, kprobe or inline hook on a watch-list function, whatever the read filters show.
  - Cruder rootkits that filter nothing are caught by check 1 alone.
- **Misses:**
  - A rootkit that edits its keyword list, so the sentinel has nothing to find (cheap for an attacker).
  - Hooks below the watch list, such as `copy_from_kernel_nofault` or `__bpf_prog_enter*` when E-bpf is off.
  - Text pages remapped per CPU, hooks the rootkit removes during our read, a hook in place before the kallsyms baseline when using TOFU, and lockdown=confidentiality, which blocks `bpf_probe_read_kernel` and tracefs [I; `probe.rs:13` already demotes that case to T0].
- **False positives:**
  - bpftrace or perf on a watch-list function, such as `kprobe:bpf_ringbuf_submit` by someone debugging BPF. E reports it with its owner and does not tamper.
  - Other EDRs that kprobe `__x64_sys_bpf`. A config allow list by owner module or program name handles them.
  - Livepatch (check 4).
  - Distro kernels whose BTF lists a keyword function that kallsyms names differently, which S4's calibration handles.
  - The ENDBR and FineIBT variants, which S4 covers.

### 4.5 Cost and tiers

- **Cost:**
  - E-user reads kallsyms, about 10 MB of text, every 300 s [I], a burst of roughly 100 to 300 ms of CPU, plus `enabled_functions` (small unless the function tracer is on).
  - E-bpf is one test run of at most 64 reads every 300 s, which is µs.
- **Tiers:**
  - E-user runs at all tiers, whenever tracefs, debugfs and BTF are readable.
  - E-bpf needs raw_tp test-run (5.10, [I]) and `bpf_probe_read_kernel` (5.5), so legs at 5.8 or 5.9 get `unknown`. Under lockdown=confidentiality both read paths are blocked, so it reports `unknown`.

### 4.6 Test plan

1. **Unit:** parsers and the classifier against fixture files captured on each leg in S4: clean, ftrace attached, bpftrace attached and the FineIBT variant. Keyword-filtered kallsyms, built by deleting `hook` lines from a captured copy, must give `SymbolViewFiltered`. An empty `enabled_functions` while the self-sentinel is expected must give `TraceViewFiltered`.
2. **VM, every leg, clean:** run 30 minutes and expect every check `clean` or a documented `unknown`.
3. **VM, legitimate tracer:** `bpftrace -e 'kprobe:bpf_map_update_elem {}'`, then `fentry:bpf_iter_run_prog`. Expect a `finding` with owner bpftrace, and no `Tamper`.
4. **VM, simulated filter:** a test switch `--test-integrity-root <dir>` reads the four files from a fixture tree, the pattern of `ProbeEnv::root` (`probe.rs:3-4`). Expect `SymbolViewFiltered` and `TraceViewFiltered`.
5. **VM, E-bpf:** `bpftrace -e 'kprobe:bpf_ringbuf_submit {}'` (where ftrace-able, S0) gives `e8` to an ftrace trampoline that `enabled_functions` lists, so `HookSiteTraced` and not `TraceViewFiltered`. The filtered case is covered only by the red-team run (§7).

## 5. Recommended order, and why it differs from the brief

1. **S0 to S4 spikes** (§6). Half a day, no production code. S0 decides whether Singularity's trace_run hooks can even land on our five legs. If they cannot, C's main target on those kernels is gone. What is left for C is the map-helper and ring hooks, the "tracepoint starved by other means" case, and future rootkits that use kprobes.
2. **D, the canary.** It is the smallest part, needs no kernel change, works at every tier, and catches the commonest form of blinding, malicious or not. It also gives C's and E's VM tests a working end-to-end probe. It does not catch Singularity, and §3.4 says so.
3. **C, the cross-hook count.** It is the only part that catches per-PID suppression in the kernel, and it also gives A and B the "loss inside the program" equation (§2.3). It comes after D because its value depends on S0 and S1, and D's harness tests it.
4. **E-user.** The kallsyms sentinel is a few dozen lines and catches this rootkit exactly as it ships today. Most of the rest is parsing.
5. **E-bpf.** The strongest of the three, but x86_64 only, with a classifier that needs per-kernel fixtures. Do it if a red-team run or a customer threat model asks for it.

Strong opinion, loosely held: D before C. If S0 shows `bpf_trace_runN` **is** ftrace-able on some leg (a distro that builds `kernel/trace` differently), C moves to first.

The research note's untaken suggestion also belongs in the next round: a module-load tripwire, an LSM `kernel_read_file`/`kernel_load_data` hook or a fentry on `do_init_module`, which fires before any LKM installs hooks. It is outside this item.

## 6. Spikes and checks before code

| # | Question | How | Decides |
|---|---|---|---|
| S0 | Which watch-list functions are ftrace-able on each leg | `grep -E '^(bpf_trace_run|trace_call_bpf|bpf_ringbuf_|___bpf_prog_run|bpf_iter_run_prog|bpf_map_lookup_elem|__x64_sys_bpf)' /sys/kernel/tracing/available_filter_functions` as root on each leg | Whether Singularity's hooks can land, so the priority of C; the E-bpf classifier per function |
| S1 | `bprm_execve` and `begin_new_exec` attachable by fexit; `ret == 0` ⇔ `sched_process_exec` fired; `XCOUNT` lookup inlined | `bpftrace -e 'kretfunc:bprm_execve /retval==0/ {@ok=count()} tracepoint:sched:sched_process_exec {@tp=count()}'` under `stress-ng --exec`; `bpftool prog dump xlated` on a test build | C's variant chain and its K |
| S2 | Zero-code prototype of C | `sysctl kernel.bpf_stats_enabled=1`; compare `run_cnt` of `trueroot_exec` and `trueroot_bprm` under a mixed workload (rounds and failures included) | Size of the round-0 fallback's residual |
| S3 | Canary under enforce mode and SELinux/AppArmor on each leg | Run `/proc/self/exe canary x` from the daemon's unit context | That D needs no policy exception |
| S4 | Our fentry sites listed in `enabled_functions`; real entry bytes (ENDBR, FineIBT); BTF keyword functions all in kallsyms | Capture `enabled_functions`, the 16 bytes per watch-list function (bpftrace `kprobe`-free read via `/proc/kcore` on a clean VM) and the BTF/kallsyms diff, per leg, into fixtures | The self-sentinel, the classifier table, the sentinel set |

### 6.1 S0 result (2026-12-09)

Each function present in `/proc/kallsyms` was checked against `/sys/kernel/tracing/available_filter_functions` as root, on fresh Lima VMs from `vm/lima/*.yaml`, one run per leg. The VMs were deleted afterwards. NixOS was not run. `*_proto` symbols are data, not functions, and are left out.

| Function | fedora 7.2.11 | debian12 6.1.0-54 | alma9 5.14.0-687 | ubuntu2404 6.8.0-147 |
|---|---|---|---|---|
| `bpf_trace_run1..12`, `trace_call_bpf` | no | no | no | no |
| `bpf_ringbuf_{reserve,submit,discard,output,query,notify}` and `_dynptr` variants | no | **yes** | no | **yes** |
| `___bpf_prog_run`, `__bpf_prog_run32..512` | absent | **yes** | absent | absent |
| `bpf_map_lookup_elem`, `bpf_map_update_elem`, `array_map_update_elem` | yes | yes | yes | yes |
| `__x64_sys_bpf`, `bpf_iter_run_prog`, `perf_trace_run_bpf_submit` | yes | yes | yes | yes |
| `bprm_execve`, `begin_new_exec` | yes | yes | yes | yes |

What this settles [V for these four kernels]:

- Singularity's `bpf_trace_runN` and `trace_call_bpf` hooks cannot install through ftrace on any leg, as §1.3 predicted. C's main target is therefore a non-ftrace hook (kprobe or inline), not Singularity as published. §5's order stands: D before C.
- Its ring-buffer hooks can land on debian12 and ubuntu2404, where `bpf_ringbuf_*` is ftrace-able. fedora 7.2 and alma9 strip `ringbuf.o`. On debian12 and ubuntu2404, a hidden process's records can still be discarded through `bpf_ringbuf_submit`. #88's per-CPU sequence numbers and D's canary are the counters to that, and E's watch list must include these functions there.
- The map-helper hooks (§0, correction 2) can land on every leg.
- `bprm_execve` is ftrace-able on every leg, so C's first fexit variant is available everywhere (S1 still has to check `ret == 0` against `sched_process_exec`).
- The interpreter is present only on debian12's kernel. Elsewhere `___bpf_prog_run` is not in kallsyms, which is consistent with `CONFIG_BPF_JIT_ALWAYS_ON` [I].

### 6.2 S1-S4 results (2026-12-09)

Fresh Lima VMs from `vm/lima/*.yaml`, one leg at a time, deleted afterwards. `trueroot` and `trueroot-vmtest` were staged by `cargo xtask vmtest --scenario smoke --keep`. bpftrace (0.17 to 0.26), bpftool and stress-ng came from each distro's packages. Workloads ran as uid 65534, 500 rounds per phase, and bpftrace filtered on that uid. All four legs finished with no install error.

| | fedora | debian12 | alma9 | ubuntu2404 |
|---|---|---|---|---|
| Kernel | 7.2.11 | 6.1.0-54 | 5.14.0-687 | 6.8.0-147 |
| `bpf` in the LSM list | yes | yes | yes | yes |
| MAC | SELinux enforcing | AppArmor | SELinux enforcing | AppArmor |
| ENDBR at function entry | yes (sealed `0f 1f 40 d6` on `security_*`) | no | no | no |

**S1 [V].** `bprm_execve` with `ret == 0` equals `sched_process_exec` in every phase on every leg: plain, shebang, ENOEXEC, EACCES, ENOENT, bad interpreter, and a stress-ng exec mix of 6,154 to 7,393 execs with -2/-8/-13/-26 failures mixed in. `begin_new_exec` success equals the tracepoint too. C's fexit variant on `bprm_execve` is therefore sound on all four kernels, including RHEL 9's 5.14. `security_bprm_check` runs once per binfmt round: 1001 for 500 shebang execs. It also runs on ENOEXEC and bad-interpreter failures, which happen after it, and not on EACCES or ENOENT, which fail before it.

**S1b [V], partial.** In the xlated `trueroot_exec`, `__htab_map_lookup_elem` is a direct call 19 times on every leg. Per-CPU array lookups are inlined on fedora and alma9 but called on debian12 and ubuntu2404 (`percpu_array_map_lookup_elem` ×9). An `XCOUNT` per-CPU array increment would therefore cost a call on 6.1 and 6.8. That is cheap, but not free. XCOUNT itself was not built.

**S2 [V]: the round-0 fallback residual.** `run_cnt(trueroot_bprm) − run_cnt(trueroot_exec)` per phase:

| Phase | fedora | debian12 | alma9 | ubuntu2404 |
|---|---|---|---|---|
| idle, plain, EACCES, ENOENT | 0 | 0 | 0 | 1 |
| shebang (500 rounds) | 500 | 500 | 500 | 501 |
| ENOEXEC, bad interpreter | 500 | 500 | 500 | 501 |
| stress-ng exec mix | 2082 | 693 | 671 | 1214 |

The residual is exactly binfmt rounds plus failures after `bprm_check`. A fallback on these two programs alone cannot tell a blinded exec from a script-heavy or failure-heavy workload. That confirms C needs the `bprm_execve` fexit; the run_cnt comparison is not enough. Ubuntu's constant +1 is a background exec outside the workload [I].

**S3 [V], via a proxy.** With `enforce_enabled = true` the daemon logged `launch guard self-test passed; armed` on all four. A daemon-context exec of `/proc/<daemon>/exe` returned 0 on every leg: once through `systemd-run`, 20 timed transient-unit execs and 50 direct execs, at 0.4 to 0.6 ms each when direct. There were no AVC or AppArmor denials. The daemon runs as `unconfined_service_t` under SELinux and `unconfined` under AppArmor. Every leg's ECS file recorded the execs as plain `exec` events with no would-deny flag. D therefore needs no policy exception. This is a proxy: the real canary child from the armed daemon is covered by D's VM legs (§3.6). Policy-coverage caveats:
- fedora refused the all-enforce policy: `cred.gpg.agent`'s `except_openers` sit on btrfs without unique inode keys. The shipped policy ran with `enforce_enabled` instead.
- On alma9, sudo's `secure_path` has no `/usr/local/bin`, so the `trueroot policy check` step did not run.

**S4 [V].**
- **BTF keyword functions.** 82 to 136 per leg, every one in kallsyms. `nf_hook_slow`, `add_taint`, `print_tainted` and `kallsyms_lookup_name` are in both on all four.
- **The self-sentinel holds at T2 on every leg.** With the daemon up, `security_bprm_check`'s patch site became `e8` (a call) to a `bpf_trampoline_*`, and `enabled_functions` lists `security_bprm_check` plus 24 `bpf_lsm_*` sites.
- **The listing differs by kernel.** The `bpf_lsm_*` sites are `direct(jmp)-->` on fedora 7.2 and plain `direct-->` on the other three. E's parser must accept both.
- **The clean listing is not empty everywhere.** Before the daemon starts, fedora lists `bpf_lsm_file_open` (another BPF LSM user, probably systemd's) and ubuntu2404 lists `__hid_bpf_tail_call`. E must baseline foreign entries and alarm only on new ones on the watch list, not on any entry.
- **alma9 needs another resolver.** There the call target did not resolve to a `bpf_trampoline_*` name in kallsyms (it fell past `__init_scratch_end`). E-user must resolve trampoline targets from `enabled_functions`, not from kallsyms.
- **Entry bytes need ENDBR handling.** On fedora the entry is `endbr64` or the 4-byte sealed `0f 1f 40 d6`, then the nop5 patch site. Elsewhere the nop5 comes first. E's byte check must skip either ENDBR form before reading the patch site.
- **The watch list cannot use the nop5 baseline everywhere.** `bpf_ringbuf_*` begins with nop5 on debian12 and ubuntu2404, where S0 found it ftrace-able, but with a plain prologue on fedora and alma9. The check must decide per function from S0's ftrace-ability, not assume nop5.

**§3.6 step 3 cannot run as written [V].** `BPF_LINK_DETACH` on trueroot's pinned `sched_process_exec` link returns EOPNOTSUPP on fedora 7.2.11, because `tp_btf` links have no detach op. A link-detach stand-in for blinding needs another mechanism (open question for D's VM legs).

**Unexplained, left open:** in the ENOEXEC phase `trueroot_exec`'s `run_cnt` rose by 505 on debian12, alma9 and ubuntu2404 but by 5 on fedora, while the uid-filtered tracepoint saw 1 on every leg. It is probably the workload's ENOEXEC fallback exec running as another uid [I]. It does not change S1 or S2.

Raw outputs, the per-leg `enabled_functions` copies and the kbytes dumps are in the session scratchpad, not in the repo.

## 7. Owner decisions (2026-12-09)

1. **Red-team run: yes, after S0.** Run Singularity once S0 has shown which of its hooks can land on our legs, so the run tests what matters. The VM has no network and is deleted afterwards. Building it still needs the owner's go at the time.
2. **`HookSiteTraced` stays a coverage finding,** as designed. `Tamper` is kept for hidden hooks (the filtered views) and inline patches. No allow list.
3. **Canary: 30 s interval, 5 s deadline,** as designed. Both stay config keys (`canary_interval_s`, `canary_deadline_ms`).
4. **E-bpf: decide after S4.** It stays in the plan as optional and last. The decision waits for S4's per-leg byte captures (how many fixture variants it needs) and for the red-team run (whether E-user alone misses the filtered case).
