# Fast Feedback Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the VM scenario suite fast enough that a CI VM leg finishes in under 5 min and a local check of a change in under 1 min, without weakening what it proves.

**Architecture:** Measure first (per-scenario and per-daemon-start timing in the guest output, summarised by xtask). Then cut waits scenario by scenario using ordinary daemon config fields with documented minimums, tune the shard count, and add `--changed`, which picks scenario modules from a git diff via a static claims table in `trueroot-vmtest`.

**Tech Stack:** Rust workspace (`trueroot`, `trueroot-vmtest`, `xtask`), Lima VMs, nixosTest, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-02-fast-feedback-design.md`

**Starts after:** W1 (PR #11), W4 13b (PR #18, merged `86cb335`) and ci-shard (PR #16) are on main. Line numbers below are from `ci-shard` `f7c0b63`; re-locate them on main before editing.

## Global Constraints

- Same scenarios, same assertions, same legs. A wait may get shorter; an assertion may not get weaker.
- Absence checks ("X must NOT happen within T") keep a window derived from the mechanism, with a comment saying which mechanism and why.
- Interval knobs are ordinary daemon config fields (owner ruling 2026-12-02): production default unchanged, documented minimum, enforced at load with the existing clamp-with-warning (`clamp_warn`, `crates/trueroot/src/config.rs:511`), listed in `docs/config.md`.
- `--changed` may over-run, never under-run. Unsure means run everything.
- Each task merges under the merge rule: `nix develop -c cargo fmt --check`, `nix develop -c cargo clippy --workspace -- -D warnings`, `nix develop -c cargo test --workspace`, `cargo xtask failure-table-check`, then `gh pr merge --match-head-commit <40-char sha>`.
- Tasks that change a scenario's waits (5–7) also run every touched scenario on all five Lima legs (`cargo xtask vmtest --distro all --scenario <name>` per scenario) and `nix flake check`, five times in a row with zero failures, before merging.
- Report speed-ups as the CI `vmtest` step's wall time per leg (end to end), next to the baseline from Task 3.

## Review Focus

1. A shortened wait that races the real event and flakes on a slow leg (fedora, nixos). Covered by the five-in-a-row runs in Tasks 5–7.
2. `--changed` with uncommitted or untracked files, or a brand-new source file no claim covers: it must run everything. Test in Task 9.
3. `--changed` when the base ref is missing or the history is shallow: print why and run everything, never fail open to "nothing". Test in Task 9.
4. A renamed file: both the old and the new path count (`git diff --no-renames`). Test in Task 9.
5. An existing deployment whose config sets an interval below the new minimum: it loads, clamps and warns, as other fields do today. Test in Task 4.

---

### Task 1: Per-scenario and daemon-start timing in the guest output

**Files:**
- Modify: `crates/trueroot-vmtest/src/scenarios/mod.rs:145-192` (`run_shard`) and its tests at `:268-465`
- Modify: `crates/trueroot-vmtest/src/main.rs:208` (`run_scenarios`)
- Modify: `crates/trueroot-vmtest/src/ctx.rs:293` (`wait_status`)

**Interfaces:**
- Produces: guest stdout lines `ok <name> (<ms> ms)`, `FAIL <name> (<ms> ms): <why>`, `daemon-ready <ms> ms` (one per successful `wait_status`). `skip <name>` and the `vmtest <distro>: N passed, M failed` summary line are unchanged.
- Produces: `pub fn run_shard(scenarios: &[Scenario], name: &str, shard_of: Shard, ctx: &Ctx, out: &mut impl Write, clock: &mut dyn FnMut() -> Duration) -> Result<usize>`. `clock` returns monotonic time since an arbitrary origin; `main.rs` passes one built on `Instant::now()`.

- [ ] **Step 1: Write the failing test** `run_shard_prints_elapsed_ms` in `scenarios/mod.rs` tests: two passing scenarios and one failing, a fake clock that returns 0, 1500, 1500, 1750, 1750, 2000 ms in turn; assert the output contains `ok a (1500 ms)`, `ok b (250 ms)`, `FAIL c (250 ms): boom`.
- [ ] **Step 2: Run it**: `nix develop -c cargo test -p trueroot-vmtest run_shard_prints_elapsed_ms`. Expected: compile error (no `clock` parameter).
- [ ] **Step 3: Implement**: read `clock()` before and after the `catch_unwind` at `:176`; format as above. Update the existing exact-string tests to pass a constant clock and expect `(0 ms)`.
- [ ] **Step 4: Daemon-start line**: in `Ctx::wait_status`, on success print `daemon-ready <ms> ms` to stdout, ms measured from the call's start. No new test (VM-only path); the line is checked in Task 2's parser test.
- [ ] **Step 5: Run the four gates.** Expected: all pass; `failure-table-check` unchanged.
- [ ] **Step 6: Commit** `vmtest: print per-scenario and daemon-start times`.

### Task 2: xtask timing report

**Files:**
- Modify: `xtask/src/vmtest.rs` (new fns next to `parse_counts` at `:130`; call from `run()` at `:345` after `summarize` at `:472`)

**Interfaces:**
- Consumes: Task 1's line formats.
- Produces: `pub struct Timings { pub scenarios: Vec<(String, u64)>, pub ready_ms: Vec<u64> }`, `pub fn parse_timings(log: &str) -> Timings`, `pub fn timing_report(leg: &str, shards: &[Timings], top: usize) -> String`.

- [ ] **Step 1: Failing tests**: `parse_timings_reads_ok_fail_and_ready` (a log with `ok a (1500 ms)`, `FAIL b (250 ms): x`, `skip c`, two `daemon-ready 3010 ms` lines, ANSI-free Lima noise; expects scenarios `[("a",1500),("b",250)]`, ready `[3010,3010]`) and `timing_report_merges_shards` (two shards; the report states the leg, the scenario total, the number of daemon starts and their total, then the top-N scenarios sorted by ms, descending).
- [ ] **Step 2: Run**: `nix develop -c cargo test -p xtask timing`. Expected: compile error.
- [ ] **Step 3: Implement.** The report prints after the existing summary, one block per leg, `top = 15`.
- [ ] **Step 4: Run tests**; expected PASS. Then the four gates.
- [ ] **Step 5: Commit** `xtask: per-leg timing report after vmtest`. Tasks 1–2 go in one PR.

### Task 3: Baseline and checkpoint

**Files:**
- Create: `docs/superpowers/plans/2026-12-02-fast-feedback-baseline.md`

- [ ] **Step 1:** After Tasks 1–2 merge, start the full matrix: `gh workflow run ci --ref main`. Wait for it.
- [ ] **Step 2:** From each vm leg's log, copy the timing report into the baseline file: per leg, the `vmtest` step wall time, scenario total, daemon starts × total ready ms, and the top 15.
- [ ] **Step 3: Checkpoint.** Compute the daemon-start share (total ready ms ÷ scenario total) per leg. Write in the file which task order follows: if that share is ≥ 30 % on any leg, do Task 8 (shards) next, then Tasks 5–7; otherwise Tasks 5–7, then 8. Also record why `fim_offline_change_reported_at_start` takes 75 s on fedora but 23 s on ubuntu2404, read from its `daemon-ready` lines.
- [ ] **Step 4: Commit** the baseline file (docs-only PR).

### Task 4: Interval minimums and `docs/config.md`

**Files:**
- Modify: `crates/trueroot/src/config.rs` (`clamp_warn` `:511`; defaults `:159-226`)
- Modify: `crates/trueroot/src/fim/mod.rs:1434` (drop the local `.max(1)`; the config now guarantees it)
- Create: `docs/config.md`

**Interfaces:**
- Produces: minimums enforced at load: `heartbeat_timeout_s` ≥ 3 (heartbeat `INTERVAL` is 1 s, `heartbeat.rs:14`; three missed beats), `fim_settle_ms` ≥ 100, `fim_rescan_interval_s` ≥ 1, `net_flow_window_s` ≥ 1, `coverage_interval_s` ≥ 1. Existing AV minimums unchanged (sweep 60, dedup 1, strict grace 5). Defaults unchanged.

- [ ] **Step 1: Failing test** `interval_minimums_clamp_with_warning` in config.rs tests: a config with `heartbeat_timeout_s = 1`, `fim_settle_ms = 10`, `fim_rescan_interval_s = 0` loads with 3, 100 and 1, and one warning per field naming it.
- [ ] **Step 2: Run**: `nix develop -c cargo test -p trueroot interval_minimums`. Expected FAIL (values unclamped).
- [ ] **Step 3: Implement** with `clamp_warn`.
- [ ] **Step 4: Write `docs/config.md`**: one table of every timing field in `Config` (name, unit, default, minimum, what it controls), plus one line that hard-coded timings (`policy_maps::GRACE`, heartbeat `INTERVAL`, `BALLOON_DELAY`, fim `RETRY`, catalogue `REFRESH_INTERVAL`) are not configurable.
- [ ] **Step 5: Four gates; commit** `config: documented interval minimums`.

### Task 5: FIM waits from the configured settle time

**Files:**
- Modify: `crates/trueroot-vmtest/src/scenarios/fim.rs` (`quiet()` `:289`, used `:440`, `:674`; fixed `sleep(2)` at `:316` and `:502`)

**Interfaces:**
- Consumes: Task 4's `fim_settle_ms` minimum.
- Produces: `fn quiet_window(settle_ms: u64) -> Duration` = `max(3 × settle_ms, 500 ms)`, pure, in fim.rs. The FIM scenarios set `fim_settle_ms = 200` in their config unless a scenario's assertion depends on the default.

- [ ] **Step 1: Failing host test** `quiet_window_is_three_settles_with_floor`: 200 → 600 ms, 100 → 500 ms, 2000 → 6000 ms.
- [ ] **Step 2: Run**: `nix develop -c cargo test -p trueroot-vmtest quiet_window`. Expected: not found.
- [ ] **Step 3: Implement**; replace `quiet()`'s 3 s and the two `sleep(2)` absence waits with `quiet_window(cfg settle)`, each with a comment naming the settle mechanism. Leave the 6 MiB ballast and `fim_hash_bytes_per_s = 1048576` as they are (deliberate).
- [ ] **Step 4: VM**: run each FIM scenario on all five Lima legs plus `nix flake check`, five times in a row; zero failures.
- [ ] **Step 5: Four gates; commit**; the PR lists each changed wait (scenario, old, new, kind: absence or settle, reason).

### Task 6: Watchdog and heartbeat scenarios wait on state

**Files:**
- Modify: `crates/trueroot-vmtest/src/ctx.rs` (new helper)
- Modify: `crates/trueroot-vmtest/src/scenarios/loader.rs` (`watchdog_unpins_after_crash` `:291`, `sleep(8)` `:296`; `links_survive_sigkill` 10 s window `:268`)
- Modify: `crates/trueroot-vmtest/src/scenarios/net.rs` (`net_fail_open_on_watchdog` `:108`, sleeps `:120`, `:130`)
- Modify: `crates/trueroot-vmtest/src/scenarios/failure.rs` (`agent_oom_same_as_crash` 10 s window `:218`)

**Interfaces:**
- Produces: `pub fn wait_until(what: &str, timeout: Duration, pred: impl FnMut() -> bool) -> anyhow::Result<Duration>` in ctx.rs (polls at `POLL_INTERVAL`, returns the time taken, errors with `timeout waiting for <what> after <timeout>`).

- [ ] **Step 1: Failing host tests**: `wait_until_returns_when_pred_turns_true` (pred true on the 3rd call → Ok) and `wait_until_times_out_naming_what` (always false, 100 ms timeout → Err containing `pins gone`).
- [ ] **Step 2: Run**: `nix develop -c cargo test -p trueroot-vmtest wait_until`. Expected: not found.
- [ ] **Step 3: Implement** `wait_until`.
- [ ] **Step 4: Scenarios**: set `heartbeat_timeout_s = 3`; replace `sleep(8)` with `wait_until("pins gone", 3 × heartbeat_timeout, …)`; the 10 s "no drop" windows become `heartbeat_timeout + 2 s` (the watchdog is what would drop them), with that comment.
- [ ] **Step 5: VM**: five-in-a-row on all legs plus `nix flake check` for the four scenarios.
- [ ] **Step 6: Four gates; commit**; list the changed waits in the PR.

### Task 7: AV repeat collapse interval

**Files:**
- Modify: `crates/trueroot-vmtest/src/scenarios/av.rs:429` (`REPEAT_INTERVAL_S` 20)

- [ ] **Step 1:** From the Task 3 baseline log, read how long the 349-exec storm in `av_repeat_hits_collapse` takes on the slowest leg.
- [ ] **Step 2:** Set `REPEAT_INTERVAL_S` to the smallest whole number ≥ 2 × that storm time (floor 2; config minimum is 1), with a comment saying the storm must fit inside the interval.
- [ ] **Step 3: VM**: five-in-a-row on all legs plus `nix flake check`.
- [ ] **Step 4: Four gates; commit.** `policy_swap_no_gap` (hard-coded `policy_maps::GRACE`, a safety margin) and `scanner_worker_crash_is_unscanned` (already at the AV grace minimum) stay as they are.

### Task 8: Shard count

**Files:**
- Modify: `.github/workflows/ci.yml:217` (`--shards 2`)

- [ ] **Step 1:** Read the runner memory budget: VM memory in each `vm/lima/*.yaml` × shards must stay ≤ 14 GiB (16 GiB runner, 2 GiB headroom).
- [ ] **Step 2:** On a branch, set `--shards 3`, run `gh workflow run ci --ref <branch>`, and record each leg's `vmtest` wall time and failures. Repeat with 4 if memory allows.
- [ ] **Step 3:** Keep the smallest count that puts every leg under 5 min with zero failures; if none does, keep 2 and say so in the baseline file. Commit with the measured table in the PR.

### Task 9: `--changed`

**Files:**
- Create: `crates/trueroot-vmtest/src/scenarios/claims.rs`
- Modify: `crates/trueroot-vmtest/src/scenarios/mod.rs` (`all()` `:64`, `run_shard` filter)
- Modify: `crates/trueroot-vmtest/src/main.rs` (`--modules` argument)
- Modify: `xtask/src/vmtest.rs` (`--changed [<base>]`; guest argv)
- Modify: `.github/workflows/ci.yml` (PR vm leg)

**Interfaces:**
- Produces in `mod.rs`: `pub fn by_module() -> Vec<(&'static str, &'static [Scenario])>`; `all()` becomes its concatenation, same order as today. `run_shard` gains `modules: Option<&[&str]>`, applied before the shard deal.
- Produces in `claims.rs`: `pub const CLAIMS: &[(&str, &[&str])]` (module → path prefixes), `pub const RUN_ALL: &[&str]`, `pub const IGNORED: &[&str]`, `pub enum Selection { All(String), Modules(Vec<&'static str>) }`, `pub fn select(changed: &[&str]) -> Selection`.
- Guest: `trueroot-vmtest run all --distro <leg> [--shard K/N] [--modules a,b]`.
- Host: `cargo xtask vmtest --distro <leg> --changed [<base>]` (base default `origin/main`); changed files = `git diff --no-renames --name-only $(git merge-base <base> HEAD)` plus `git ls-files --others --exclude-standard`.

Rules for `select`: any path under a `RUN_ALL` prefix → `All("<path> is shared")`; any path under `crates/`, `vm/`, `nix/`, `xtask/` that no claim or `RUN_ALL` covers → `All("<path> is unclaimed")`; paths under `IGNORED` (`docs/`, `LICENSE-`, `NOTICE`, `.claude/`) are dropped; empty selection after that → `Modules([])` (nothing to run, printed). `RUN_ALL` starts as: `crates/trueroot-ebpf/`, `crates/trueroot-common/`, `crates/trueroot-events/`, `crates/trueroot/src/daemon.rs`, `crates/trueroot/src/main.rs`, `crates/trueroot/src/lib.rs`, `crates/trueroot/src/config.rs`, `crates/trueroot/src/response/`, `crates/trueroot-vmtest/src/ctx.rs`, `crates/trueroot-vmtest/src/main.rs`, `crates/trueroot-vmtest/src/scenarios/mod.rs`, and the scenario files other modules import (`scenarios/{lineage,loader,policy,coverage,net,av}.rs`), `vm/`, `nix/`, `xtask/`, `flake.nix`, `flake.lock`, `Cargo.lock`, `Cargo.toml`, `rust-toolchain.toml`, `.github/workflows/ci.yml`. `CLAIMS` follows the module → source mapping in the research notes (loader, lineage, coverage, policy, failure, ecs, sigma, av, fim, net*, prevention, bench); each module also claims its own `scenarios/<m>.rs`.

- [ ] **Step 1: Failing tests** in claims.rs: `docs_only_selects_nothing`, `fim_source_selects_fim`, `ebpf_change_runs_all`, `unclaimed_new_file_runs_all` (`crates/trueroot/src/new_thing.rs`), `rename_counts_both_paths` (old path claimed by `av`, new path by `fim` → both selected), and `every_source_file_is_claimed` (walks `crates/*/src/**/*.rs` from `CARGO_MANIFEST_DIR/../..`; each is under a claim or `RUN_ALL`).
- [ ] **Step 2: Run**: `nix develop -c cargo test -p trueroot-vmtest claims`. Expected: not found.
- [ ] **Step 3: Implement** `claims.rs`, `by_module`, the `modules` filter and the guest `--modules` argument. Test `run_shard_filters_modules_before_dealing` (2 modules × 3 scenarios, filter 1 module, 2 shards → 2 + 1 scenarios, none from the other module).
- [ ] **Step 4: xtask**: `--changed` computes the file list, calls `select`, prints the selection and each reason, then runs with `--modules` (or `all`). If `git merge-base` fails, print `--changed: base <base> not found; running everything` and run everything. Tests: `changed_plan_prints_reason` and `missing_base_runs_all` (fake git runner).
- [ ] **Step 5: CI**: the PR vm leg's checkout gets `fetch-depth: 0` and runs `vmtest --changed origin/main --shards <Task 8 count>`; main and nightly unchanged.
- [ ] **Step 6: Local check**: in a worktree with one edit to `crates/trueroot/src/fim/`, `cargo xtask vmtest --distro debian12 --changed --keep` twice; report the second run's wall time (target under 1 min).
- [ ] **Step 7: Four gates; commit** `vmtest: --changed runs only the scenarios a diff can affect`.
