# Plan: blinding detection, part C (the cross-hook exec count)

Design: `docs/superpowers/specs/2026-12-09-blinding-detection-design.md` (below, "the design"). Reader: whoever implements or reviews part C. Out of scope: part E (hook-site integrity), parts A and B, any response action.

Branch `feat-blinding-detection` off `origin/main`. Every task writes its test first and records the failing output (the failure must be the intended assertion, not a missing symbol or fixture) before the change. VM scenarios are added and left to CI; no VM runs locally.

## 0. What is already on main, and what is missing

Checked at the branch point. "On main" cites the code; "missing" is what this plan builds or leaves out.

| Design element | State | Where |
|---|---|---|
| A: per-CPU ring sequence, gap counter, `Tamper::RingGap` | on main | `crates/trueroot-ebpf/src/events.rs:44` (`stamp_seq`), `crates/trueroot-ebpf/src/maps.rs:113` (`SEQ`), `crates/trueroot/src/ring_seq.rs:85,153`, `crates/trueroot/src/kernel_maps.rs:170` (`SeqCounters`), `crates/trueroot-events/src/coverage.rs:97`, VM `ring_gap_detected` (`crates/trueroot-vmtest/src/scenarios/coverage.rs:204`) |
| B: "ring full while empty" (`ReserveRefused`) | not built, recorded with its reason | `docs/limitations.md` "Ring-buffer loss detection", first bullet. Outside the design (its line 3) and outside this plan |
| D §3.1 canary thread, nonce, child | on main | `crates/trueroot/src/canary.rs:344` (`ProcLaunch`), `:398` (`Canary`), `crates/trueroot/src/daemon.rs:458` |
| D §3.1 matcher in the decoder, before the cache | on main | `crates/trueroot/src/canary.rs:273` (`Matcher`), `crates/trueroot/src/pipeline.rs:69,130`, `crates/trueroot/src/daemon.rs:353` |
| D §3.2 verdicts (ok, late, missing, exit_missing, spawn error, late arrival, oversleep) | on main | `crates/trueroot/src/canary.rs:58` (`Verdict`), `:208` (`poll`), `:38` (`OVERSLEEP_NS`) |
| D §3.3 hidden `canary` subcommand | on main | `crates/trueroot/src/main.rs:153,626` |
| D §3.3 `canary_interval_s`, `canary_deadline_ms` | on main | `crates/trueroot/src/config.rs:127,129,236` |
| D §3.3 `status.json` `canary`, `Tamper::CanaryMissing` | on main | `crates/trueroot/src/status.rs:542,547`, `crates/trueroot-events/src/coverage.rs:102`, `crates/trueroot/src/coverage.rs:831` |
| D §3.6 tests | on main, except step 3 | unit tests in `canary.rs`; VM `canary_round_trips`, `canary_late_under_consumer_pause`, `canary_quiet_under_ring_flood`, `canary_missing_when_exec_blinded` (`scenarios/coverage.rs:311-432`). Step 3 (link detach) cannot run: a `tp_btf` link has no detach (design §6.2), so the VM leg blinds in the decoder (`--test-blind-exec`) |
| C §2.2 `xcount` indices, `maps::XCOUNT` | **missing** | task 1 |
| C §2.2 `XCOUNT` map, `count_x`, `trueroot_xok` and its fallback, the count in `trueroot_exec` | **missing** | tasks 1, 2 |
| C §2.2 `XCounters` reader, `xcheck.rs`, `status.json` `cross_hook` | **missing** | tasks 4, 6 |
| C §2.2 `Tamper::HookStarved`, `Tamper::TrampolineStarved` | **missing** | task 3 |
| C §2.1 fallback chain, variant in `status.json` | **missing** | task 5 |
| C §2.1 last fallback (round-0 branch of `trueroot_bprm`) | **not built, on purpose** | Design §6.2 S2 measured its residual as binfmt rounds plus failures after `bprm_check` and concluded it "cannot tell a blinded exec from a script-heavy or failure-heavy workload". It would also add work to `on_bprm`. With neither fexit attached, C is off and says so |
| C §2.3 second equation (`EXEC_TP` against records received) | **not built** | The design hands it to A and B ("I recommend that they use it"). `status.json` `cross_hook.exec_tp` publishes the left-hand side |
| C §2.6 fork and exit pairs | **not built** | Design: "not in the first PR". Indices 2 to 7 stay reserved |
| C §2.7 tests 1, 2, 3 | **missing** | tasks 4, 2, 7 |
| C §2.7 test 4 (`--test-xc-skip-comm`) | **replaced** | task 7: the VM scenario moves the pinned `XCOUNT` slot instead, as `ring_gap_detected` moves `SEQ`. No test branch in `trueroot_exec` |
| C §2.7 test 5 (link detach) | **cannot run** | design §6.2: `BPF_LINK_DETACH` on a `tp_btf` link is EOPNOTSUPP |
| C §2.7 test 6, design §7.1 (red-team run) | owner's, not here | needs the owner's go at the time |
| E: everything (§4) | **missing, another branch** | boundary below |

### Boundary with hook-site integrity (part E)

A sibling branch builds part E. This plan does not add: `integrity.rs`, the watch list, any read of `enabled_functions`, `kprobes/list`, kallsyms or livepatch sysfs, the BTF sentinel, `trueroot_hsite`, `Tamper::TraceViewFiltered`, `SymbolViewFiltered` or `HookSitePatched`, `integrity_interval_s`, or `status.json` `integrity`.

Two places where the design ties C to E are left to E:
- **Interpreter mode** (design §4.1 check 5) "also disarms C". C does not read `bpf_jit_enable` or `jited_prog_len`; `docs/limitations.md` records that C is blind there.
- **The self-sentinel** (design §4.1 check 1) lists `bprm_execve` among trueroot's own fentry sites. C attaches there (or on `begin_new_exec`) and publishes which in `status.json` `cross_hook.variant` and in `hooks_attached`; E reads that.

Shared files are touched additively: `Tamper` gets two variants at the end; `coverage::tamper_of` keeps its signature (the daemon appends C's verdict after it).

## 1. Contract: `xcount` and `XCOUNT`
- `crates/trueroot-common/src/lib.rs`: `pub mod xcount { EXEC_OK = 0, EXEC_TP = 1, LEN = 8 }` next to `drop_idx`, indices 2 to 7 reserved (design §2.6); `maps::XCOUNT`, added to `maps::ALL`.
- `crates/trueroot-ebpf/src/maps.rs`: `pub static XCOUNT: Array<u64, 8>` next to `SEQ`. Shared, not per-CPU (design §2.2: an `Array` lookup is inlined when JITed, so the increment makes no helper call that a `bpf_map_lookup_elem` hook could filter; S1b found per-CPU lookups are calls on 6.1 and 6.8).
- Test first: `object_declares_every_contract_map` (`crates/trueroot/tests/ebpf_object.rs`) asserts `maps::ALL.len() == 58` and that it holds `XCOUNT`. To fail on the assertion, add the constant with the test and leave it out of `ALL`.
- verify: red (57 != 58), then green with the map declared.

## 2. Kernel: the two counts
- `crates/trueroot-ebpf/src/events.rs`: `count_x(idx)`: `XCOUNT.get_ptr_mut(idx)` and an atomic add of 1 whose result is unused.
  - The design assumed `AtomicU64::fetch_add`. The BPF target has no `target_has_atomic`, so that method does not exist there. Use `core::intrinsics::atomic_xadd` (the eBPF crate already builds on the pinned nightly), gated to `target_arch = "bpf"`.
  - verify with `llvm-objdump -d` on the built object: a `lock *(u64 *)(rX + 0) += rY` instruction in `trueroot_exec` and in each fexit program. If the toolchain cannot emit it, stop: a load-and-store on a shared slot loses counts and is not an acceptable substitute.
- `crates/trueroot-ebpf/src/main.rs`:
  - `trueroot_exec` calls `count_x(EXEC_TP)` first, before `on_exec` (so before the `ARGV_WORK` lookup). This is the only change to an existing program; the design requires the count to be in that program (a separate program would have its own link and would not show a detached or starved `trueroot_exec`).
  - Three new fexit programs, each `if ret == 0 { count_x(EXEC_OK) }`: `trueroot_xok` on `bprm_execve` with one parameter (return value at context slot 1), `trueroot_xok4` on `bprm_execve` with four (slot 4), `trueroot_xbne` on `begin_new_exec` (slot 1). The slot is fixed per program because `bpf_get_func_ret` needs 5.17 and the floor is 5.8; `bprm_execve` has four parameters on older kernels and one on newer ones; the loader reads the count from kernel BTF.
- Test first: `object_has_the_cross_hook_programs` in `ebpf_object.rs` (the three symbols in their `fexit/...` sections, names within 15 bytes).
- verify: red (sections absent), then green. Verifier counts cannot be measured locally; the VM legs' daemon logs (`verifier sched_process_exec:`) are compared with `docs/spikes/verifier-counts.md` in CI output.

## 3. Events: two tamper kinds
- `crates/trueroot-events/src/coverage.rs`: `Tamper::HookStarved` (`hook_starved`) and `Tamper::TrampolineStarved` (`trampoline_starved`), after `CanaryMissing`.
- Test first: `tamper_hook_starved_serialises`, `tamper_trampoline_starved_serialises` in `crates/trueroot-events/tests/contract.rs`. To fail on the assertion, add the variants with a wrong `as_str` arm first.
- verify: red then green; `cargo test -p trueroot-events`.

## 4. `xcheck.rs`: the check, without a kernel
- New `crates/trueroot/src/xcheck.rs`: `XCheck::new(k)`, `observe(exec_ok, exec_tp) -> Option<Tamper>`, `snapshot()`.
  - `gap = exec_ok - exec_tp` (wrapping, signed). The window is the last 10 gaps (design §2.3).
  - A sample is noisy: an exec in flight between the two count points has bumped one counter alone (low on `bprm_execve`, where the tracepoint fires before the return; high on `begin_new_exec`, which returns before the tracepoint), and the two map reads are not atomic. So a verdict needs every sample of the window to agree.
  - No verdict until the window is full. The reference is the first full window's lowest and highest sample; `baseline` is the highest.
  - `HookStarved` when `min(window) - reference.high >= K`; `TrampolineStarved` when `reference.low - max(window) >= K`. On either, the reference becomes the current window's range, so the same loss fires once (design: "re-arm only after the baseline moves").
  - `lost_execs = max(0, min(window) - baseline)`, against the start baseline, which never moves.
  - K is 3 for `bprm_execve` and 5 for `begin_new_exec` (design §2.3).
- Tests first (design §2.7 test 1): an in-flight dip does not fire; a step of K fires once and reports `lost_execs`; a step below K does not fire and a later rise to K does; a burst of 20 reports 20; a negative step of K fires `TrampolineStarved` once; counter wrap does not fire; a restart (counters already apart at the first reading) does not fire; noise in the first window is not a later verdict; nothing fires before the window is full.
- verify: red on the assertions against a stub `observe` that returns `None` and a zero snapshot, then green.

## 5. Loader: attach the first candidate that fits
- `crates/trueroot/src/loader.rs`: `Attach::FExit`, the candidate list (`bprm_execve` by parameter count from kernel BTF, then `begin_new_exec`), `attach_xok` in the shape of `attach_fim`'s close-observer loop (first that attaches; a miss before that is logged; when none attaches each is in `hooks_failed` with its reason and the tier is unchanged). It runs whenever the loader does, which is never at Tx, `Loaded::cross_hook` (the function attached to).
- The link is pinned and listed in `hooks_attached` under the function's name, like every other hook.
- Tests first, against a fake `attach` (as the close-observer tests do): one parameter picks `trueroot_xok`; four picks `trueroot_xok4`; another count skips `bprm_execve` and takes `begin_new_exec`; a failed `bprm_execve` attach falls back; none attaching lists both with reasons.
- verify: red then green; `cargo test -p trueroot loader`.

## 6. Daemon: read, check, report
- `crates/trueroot/src/kernel_maps.rs`: `XCounters` (`take`, `read() -> io::Result<(u64, u64)>`, `EXEC_OK` first).
- `crates/trueroot/src/status.rs`: `cross_hook: Option<CrossHookStatus>` `{variant, exec_ok, exec_tp, gap, window_min_gap, baseline, lost_execs}`; absent when C is off.
- `crates/trueroot/src/daemon.rs`: take the map when a variant attached; each tick read it, feed `XCheck`, write the block, append the verdict to `status.tamper` after `tamper_of`, and log at ERROR when it fires. A new tamper already forces a coverage event (`coverage.rs`).
- Test first: `xcheck::status` carries the snapshot into the block; a `status.json` without `cross_hook` still parses and one with it round-trips. `crates/trueroot/tests/coverage.rs` pins that a tick whose tamper holds either kind is a degraded coverage event carrying it (true of any tamper kind, so it passes as soon as the kinds exist). The tick wiring in `daemon.rs` has no seam below the VM scenarios; task 7 is its test.
- verify: red then green; `cargo test -p trueroot`.

## 7. VM scenarios (CI runs them)
In `crates/trueroot-vmtest/src/scenarios/coverage.rs`, every leg:
- `cross_hook_balanced` (design §2.7 test 3, without stress-ng, which the images lack): parallel `/bin/true` floods, `#!` script execs and `ENOEXEC` attempts. Expect `cross_hook.variant` set, `exec_ok` grown by at least the execs run, `lost_execs` 0, and never `hook_starved` or `trampoline_starved`.
- `cross_hook_starved_detected` (stands in for test 4): once the baseline is set, add 20 to the pinned `XCOUNT[EXEC_OK]`, the count a starved tracepoint program leaves behind. Expect a degraded coverage event with `tamper: hook_starved` and `cross_hook.lost_execs` of 20, less only the execs that raced the write.
- `cross_hook_trampoline_starved_detected`: the same on `XCOUNT[EXEC_TP]`; expect `trampoline_starved` and `lost_execs` 0.
- verify locally: `trueroot-vmtest list` names them (`cargo xtask failure-table-check`); in CI: the `launch` job and every VM leg.

## 8. Docs
- `docs/limitations.md`: a "Cross-hook exec count (EDR item 8 C)" section after the canary's: what it catches, design §2.4's misses, the unbuilt round-0 fallback, the first-window blind spot, the `begin_new_exec` residual, interpreter mode, the staged VM leg.
- `docs/failure-table.md`: rows for the three scenarios.
- `docs/spec.md`, `README.md`: no command or config key is added; change only if a statement there becomes untrue.
- verify: `cargo xtask failure-table-check`.

## 9. Gates and PR
- `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo xtask failure-table-check`, `cargo xtask sigma-boundary-check`, all in the dev shell.
- Draft PR against `main`; wait for CI, confirm `launch` succeeded and the VM legs ran.

## 10. Review fixes (supersede Task 4's verdict rule and Task 5's check-off report)
- **K is a rate.** Task 4's single reference made K a budget for the daemon's life, as design §2.3 has it (`settled − settled_at_start ≥ K`). Recorded deviation: `XCheck` keeps a reference (lowest and highest sample of the window, and the trampoline program's `recursion_misses`) every 60 readings, 60 of them, and measures a rise from the lowest `high` and a fall from the highest `low`. A verdict moves the references of its own direction only.
- **Explained falls.** A fall is weighed against the `recursion_misses` delta over the references and, when it still reaches K, against the tasks in a tracing stop (`xcheck::traced_stops`, asked lazily). A window below the newest reference with a task in a tracing stop is not kept as a reference.
- **Check off.** With no candidate attached the loader adds one line to `reasons` and nothing to `hooks_failed`; the status is not degraded for it.
- **Fallback under test.** `--test-reject-program bprm_execve` loads `test_reject_fexit` in place of the `bprm_execve` program; `cross_hook_fallback_balanced` asserts the count attaches to `begin_new_exec` and stays level.
- verify: `cargo test -p trueroot --lib -- xcheck:: loader::`; in CI: the four `cross_hook_*` scenarios.
- **Round 2.** The first reference is taken as if every task in a tracing stop had resumed (`low` and `high` raised by that count), so execs parked across a daemon start are not the baseline. `misses` is kept monotonic: a failed reading (0) is the last one again. `cross_hook_balanced` asserts the variant the kernel's `bprm_execve` prototype calls for.
- **Round 3.** The `sched_process_exec` program's `recursion_misses` is read each tick and published (`cross_hook.tp_recursion_misses`); a rise is weighed against its delta over the references, as a fall is against the trampoline program's. `canary_quiet_under_ring_flood` fails on a starved verdict.
- **Round 4.** Round 2's first reference (raised by the count of stopped tasks) is replaced: no first reference while any task is in a tracing stop, asked again every `EPOCH` readings, shown as `cross_hook.arming_deferred`. The flood scenario also fails on a verdict line in the daemon log.
- **Round 5.** Not armed reads `degraded` in the coverage event (`coverage::Snapshot::cross_hook_unarmed`, the count in `tier_reasons`), never a verdict, and clears on the reading that arms. The flood scenario requires an armed check and a readable daemon log.
