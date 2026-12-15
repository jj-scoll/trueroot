# Fast-feedback baseline (Task 3)

Reader: trueroot maintainers. Doc type: measurement baseline. Out of scope: fixes (Tasks 4-9 own those).

Source: GitHub Actions run 46844990575 (jj-scoll/trueroot, `workflow_dispatch` on main, commit 04c85ab (PR #19 merge), all jobs green). Every number below is one of three kinds, marked in the text:

- **log**: copied from the `timing <leg>` block that `cargo xtask vmtest` prints after its summary, or from the `=== vmtest summary` lines.
- **raw**: computed from the raw `daemon-ready N ms` and `ok <scenario> (N ms)` lines in the same job log (the per-leg block only prints a median-based estimate, not the sum of the samples).
- **inferred**: a reading of the numbers, not printed anywhere.

Limits of the logs. The job log is dumped in one batch per shard, so every line in a shard carries the same timestamp: there is no per-scenario wall clock, only the `(N ms)` the harness measured. The timing block is merged across both shards. I split it per shard with the `=== leg <distro> i/2 finished` markers; the scenario count in each block equals that shard's "passed" count on every leg, which checks the split. The nixos job runs `nix flake check`, not `xtask vmtest`, so it has no timing block; its numbers are raw only.

## 1. Per leg: wall time, scenario total, daemon starts

`vmtest step wall` is the GitHub step `vmtest` (start to end, from `gh api .../jobs/<id>`). `summary wall` is the harness's own figure in `=== vmtest summary (wall Ns)`. The gap between them is runner-side setup after the step starts (inferred).

| Leg | Job wall | vmtest step wall | summary wall | Scenarios passed | Scenario total (log) | Daemon starts (log) | Median ready (log) | Total ready, sum of samples (raw) |
|---|---|---|---|---|---|---|---|---|
| ubuntu2404-nolsm | 8m37s (08:53:33-09:02:10) | 503 s (08:53:44-09:02:07) | 482 s | 95 | 867,376 ms | 106 | 4,865 ms | 494,726 ms |
| fedora | 14m23s (-09:07:56) | 842 s (08:53:49-09:07:51) | 816 s | 115 | 1,406,021 ms | 139 | 4,816 ms | 707,287 ms |
| ubuntu2404 | 16m05s (-09:09:38) | 945 s (08:53:49-09:09:34) | 919 s | 115 | 1,494,343 ms | 138 | 6,322 ms | 815,763 ms |
| debian12 | 15m56s (-09:09:29) | 935 s (08:53:50-09:09:25) | 913 s | 114 | 1,535,946 ms | 138 | 4,664 ms | 648,088 ms |
| alma9 | 14m54s (-09:08:27) | 874 s (08:53:49-09:08:23) | 847 s | 115 | 1,416,479 ms | 139 | 5,770 ms | 736,565 ms |
| nixos (`nix flake check`) | 32m10s (08:50:12-09:22:22) | 1,824 s (08:51:09-09:21:33, the `nix flake check` step) | n/a | 98 `ok` lines | 1,893,371 ms (raw) | 119 (raw) | n/a | 599,178 ms (raw) |

Scenario total is the sum of per-scenario ms across both shards, so it is CPU-serial work, not wall time. Scenario counts differ because `ubuntu2404-nolsm` runs fewer scenarios and debian12 runs 114.

### Per shard (raw, split by the leg markers)

Shard wall is the `end (+Ns)` offset in the summary. Overhead is shard wall minus that shard's scenario sum (boot, provisioning, teardown; inferred).

| Leg | Shard | Shard wall | Scenarios | Scenario sum | Daemon starts | Ready sum | Overhead |
|---|---|---|---|---|---|---|---|
| nolsm | 1 | 457 s | 48 | 419,703 ms | 55 | 254,690 ms | 37 s |
| nolsm | 2 | 482 s | 47 | 447,673 ms | 51 | 240,036 ms | 34 s |
| fedora | 1 | 727 s | 58 | 658,276 ms | 73 | 391,479 ms | 69 s |
| fedora | 2 | 816 s | 57 | 747,745 ms | 66 | 315,808 ms | 68 s |
| ubuntu2404 | 1 | 919 s | 58 | 857,702 ms | 68 | 410,922 ms | 61 s |
| ubuntu2404 | 2 | 698 s | 57 | 636,641 ms | 70 | 404,841 ms | 61 s |
| debian12 | 1 | 913 s | 57 | 847,801 ms | 68 | 314,852 ms | 65 s |
| debian12 | 2 | 723 s | 57 | 688,145 ms | 70 | 333,236 ms | 35 s |
| alma9 | 1 | 708 s | 58 | 637,088 ms | 73 | 385,868 ms | 71 s |
| alma9 | 2 | 847 s | 57 | 779,391 ms | 66 | 350,697 ms | 68 s |

nixos (raw, from `vm-test-run-trueroot-vm-shard{1,2}>` lines): the Python test script ran 1,447.7 s on shard 1 and 553.8 s on shard 2. Shard 1 carried 1,369,384 ms of scenario time and 58 daemon starts (297,256 ms ready); shard 2 carried 523,987 ms and 61 starts (301,922 ms ready). One scenario, `guard_exec_cost_reported`, took 802,128 ms on shard 1.

### Top 15 scenarios per leg (log)

| # | ubuntu2404-nolsm | fedora | ubuntu2404 | debian12 | alma9 |
|---|---|---|---|---|---|
| 1 | 43,995 fim_owned_hooks_attach | 244,024 guard_exec_cost_reported | 249,445 guard_exec_cost_reported | 187,487 guard_exec_cost_reported | 230,017 guard_exec_cost_reported |
| 2 | 35,671 fim_kf1_hook_corpus | 84,094 fim_offline_change_reported_at_start | 47,750 boot_assess_fallback | 57,199 boot_assess_fallback | 54,171 fim_offline_change_reported_at_start |
| 3 | 31,378 fim_offline_change_reported_at_start | 67,251 boot_assess_fallback | 45,482 fim_owned_hooks_attach | 45,779 fim_owned_hooks_attach | 45,123 fim_owned_hooks_attach |
| 4 | 26,004 av_repeat_hits_collapse | 43,333 fim_owned_hooks_attach | 36,854 fim_kf1_hook_corpus | 38,242 fim_offline_change_reported_at_start | 41,461 boot_assess_fallback |
| 5 | 20,085 bench_harness_smoke | 34,774 fim_kf1_hook_corpus | 32,799 bench_harness_smoke | 37,403 fim_kf1_hook_corpus | 34,234 fim_kf1_hook_corpus |
| 6 | 19,527 agent_oom_same_as_crash | 25,850 av_repeat_hits_collapse | 32,493 fim_offline_change_reported_at_start | 28,280 av_repeat_hits_collapse | 26,930 av_repeat_hits_collapse |
| 7 | 18,676 fim_scan_only_without_hooks | 25,659 policy_swap_no_gap | 28,375 av_repeat_hits_collapse | 28,106 policy_swap_no_gap | 26,664 policy_swap_no_gap |
| 8 | 17,579 net_tagged_connect_is_per_event | 20,600 bench_harness_smoke | 27,220 policy_swap_no_gap | 22,856 egress_enforce_branch_is_gated | 24,377 bench_harness_smoke |
| 9 | 17,488 fim_depth_boundary | 19,823 fim_scan_only_without_hooks | 21,721 agent_oom_same_as_crash | 22,603 fim_scan_only_without_hooks | 21,205 agent_oom_same_as_crash |
| 10 | 16,506 links_survive_sigkill | 19,579 bench_harness_flags | 20,385 fim_scan_only_without_hooks | 22,391 bench_harness_flags | 19,238 net_tagged_connect_is_per_event |
| 11 | 16,161 bench_harness_flags | 18,901 net_tagged_connect_is_per_event | 19,831 net_tagged_connect_is_per_event | 21,507 bench_harness_smoke | 19,175 fim_scan_only_without_hooks |
| 12 | 15,601 fim_first_run_adopts_once | 18,687 agent_oom_same_as_crash | 19,457 egress_enforce_branch_is_gated | 21,175 net_tagged_connect_is_per_event | 19,035 egress_enforce_branch_is_gated |
| 13 | 15,491 net_fail_open_on_watchdog | 16,843 fim_depth_boundary | 19,160 fim_depth_boundary | 20,879 agent_oom_same_as_crash | 18,726 bench_harness_flags |
| 14 | 14,728 fim_create_in_watched_dir | 16,709 fim_first_run_adopts_once | 18,866 links_survive_sigkill | 19,743 fim_depth_boundary | 18,069 links_survive_sigkill |
| 15 | 14,710 fim_baseline_break_detected | 16,611 sigma_overload_counts_unevaluated | 18,761 bench_harness_flags | 19,743 fim_first_run_adopts_once | 17,543 fim_depth_boundary |

Values are ms. `guard_exec_cost_reported` alone is 244,024 / 249,445 / 187,487 / 230,017 ms on fedora / ubuntu2404 / debian12 / alma9 (12-17 % of those legs' scenario totals, computed). On ubuntu2404-nolsm the log prints `skip guard_exec_cost_reported`, which is why that leg is 95 scenarios and the cheapest.

nixos top 5 (raw): `guard_exec_cost_reported` 802,128; `sigma_overload_counts_unevaluated` 60,429; `boot_assess_fallback` 45,228; `fim_owned_hooks_attach` 44,320; `bench_harness_smoke` 42,590.

## 2. Daemon-start share and the checkpoint

Share = total ready ms / scenario total. The harness's own line (`estimated start cost`, starts x median) is shown beside the raw sum of samples. Both are computed from the numbers in section 1. Daemon-ready time sits inside the scenario's own ms (inferred: the per-scenario sums equal the block's scenario total, and the ready line precedes its `ok` line).

| Leg | Raw: total ready / scenario total | Share (raw) | Harness estimate (log) |
|---|---|---|---|
| ubuntu2404-nolsm | 494,726 / 867,376 | 57.0 % | 59.5 % |
| fedora | 707,287 / 1,406,021 | 50.3 % | 47.6 % |
| ubuntu2404 | 815,763 / 1,494,343 | 54.6 % | 58.4 % |
| debian12 | 648,088 / 1,535,946 | 42.2 % | 41.9 % |
| alma9 | 736,565 / 1,416,479 | 52.0 % | 56.6 % |
| nixos (raw only) | 599,178 / 1,893,371 | 31.6 % | n/a |

**Checkpoint (Task 3, Step 3): the rule is met.** The share is at or above 30 % on every leg (lowest Lima leg: debian12, 41.9-42.2 %; nixos 31.6 %). By the rule, Task 8 (shards) comes first, then Tasks 5-7. Tasks 5 and 6 were already implemented in parallel at the owner's choice, so the order is moot for them; the outcome is recorded as measured. Task 8 and Task 7 remain open. This also says that the median daemon start (4.7-6.3 s) is the largest single cost in the matrix, larger than any one wait Tasks 5-6 shorten (inferred; a start-time fix is not in the plan).

## 3. `fim_offline_change_reported_at_start`: fedora vs ubuntu2404

This run (raw/log): fedora 84,094 ms, ubuntu2404 32,493 ms, nolsm 31,378, debian12 38,242, alma9 54,171, nixos 29,631. The earlier session's ~75 s vs ~23 s came from a different run; the ordering is the same, the sizes differ.

The scenario starts the daemon three times (begin, `start_ready` after the offline edits, then `start` for the "reported once" restart). Its `daemon-ready` samples (raw):

| Leg | Ready samples (ms) | Sum | Scenario ms | Outside daemon start |
|---|---|---|---|---|
| fedora | 4,813 / 4,773 / 4,827 | 14,413 | 84,094 | 69,681 |
| ubuntu2404 | 4,416 / 3,269 / 3,421 | 11,106 | 32,493 | 21,387 |
| alma9 | 3,813 / 2,464 / 2,364 | 8,641 | 54,171 | 45,530 |
| debian12 | 4,412 / 4,675 / 4,677 | 13,764 | 38,242 | 24,478 |

What the logs settle: daemon start is **not** the cause. Fedora's three starts cost only 3.3 s more than ubuntu2404's, while the scenario is 51.6 s longer. About 70 s of fedora's 84 s is spent outside daemon-ready. The other FIM scenarios on fedora are not slower (`fim_scan_only_without_hooks` 19.8 s vs 20.4 s on ubuntu2404; `fim_kf1_hook_corpus` 34.8 s vs 36.9 s), so this is specific to this scenario's body.

What the logs do not settle: the body has no log lines between daemon-ready and the `ok` line, and the batch timestamps give no per-step time. The scenario hashes a 6 MiB ballast at `fim_hash_bytes_per_s = 1048576` (about 6 s per scan; inferred), twice rewrites state, waits on `scan_only` (`READY` 60 s) and on four findings (`SOON` 30 s), and adds an ESP file on every Lima leg (only nixos printed "no ESP mounted"). 3 starts + 3 scans of 6 s + 3 s quiet is about 32 s, which matches ubuntu2404, so fedora carries roughly 50 s of extra wait somewhere in those steps. **Guess, unverified:** the per-file hash throttle or the vfat ESP file behaves differently on fedora (and to a lesser degree on alma9, 54 s), so a scan or a finding wait runs long. Settling it needs per-step timing inside the scenario (a `println!` with `Instant` around `wait_fim` and each `wait_event`) on one fedora run.

## 4. Sharding

Facts (log/raw, section 1):

- Wall time follows the slower shard. Shard wall = shard scenario sum + a roughly constant 34-71 s (inferred to be boot and teardown). The scenarios, not the setup, dominate every shard.
- The split is unbalanced. Within a leg the two shards differ by 25 s (nolsm), 89 s (fedora), 221 s (ubuntu2404), 190 s (debian12), 139 s (alma9) of shard wall. The cause is `guard_exec_cost_reported` (187-249 s) landing in one shard. A balanced split would cut about half of that difference per leg (computed from the table; the scenario-to-shard assignment is not changed by this doc).
- Sum of scenario time / vmtest step wall is 1.58-1.72 across the five Lima legs, so two shards are running at close to 2x parallelism after overhead.

On the hypothesis that two VMs on one 4-vCPU runner make each leg slower than one VM: **the numbers do not support it, and do not refute it either.** There is no `--shards 1` run in this data, so per-scenario cost without a competing VM is unknown.

- Against: for a 2-shard leg to be slower than a serial one, per-scenario times with one VM would have to be about 55 % or less of what was measured. Serial fedora, for example, would be about 1,406 s + 60 s of overhead = roughly 1,470 s against the measured 842 s. The 16 FIM scenarios sum to 305,479 ms on CI debian12 (two VMs per runner), versus 359,840 ms for the same 16 on the controller's single local debian12 VM (section 6). Different hardware, so this is weak evidence only.
- For (weak): nixos ran `guard_exec_cost_reported` in 802 s against 187-249 s on the Lima legs, a 3-4x gap on a CPU-bound 20,000-exec benchmark. The nixos shards also shared one runner. It is confounded with a different guest and harness, so it is a lead, not evidence.

**Task 8 must also run `--shards 1`** as a measured arm, next to 2 and 3 (4 does not fit the memory budget, below). It must also compare per-scenario ms for `guard_exec_cost_reported` and the daemon-ready median across arms, because those two figures carry the CPU-contention signal. Memory: each Lima VM is 4 GiB (`vm/lima/*.yaml`), so 2 shards = 8 GiB and 3 shards = 12 GiB fit the 14 GiB budget; 4 shards = 16 GiB do not (computed). The runner's vCPU count was not checked in these logs.

## 5. Task 7: the 349-exec storm in `av_repeat_hits_collapse`

The scenario logs the storm directly: `println!("349 execs in {:?}", start.elapsed())` (`crates/trueroot-vmtest/src/scenarios/av.rs`, scenario near `REPEAT_INTERVAL_S` at line 429). `start` is taken after the first exec's `av_match` has been seen; the loop is 349 sequential `run_exe` calls (spawn and wait each). It does not include daemon start, the first exec, or the wait for the summary. The measurement is the log line, copied:

| Leg | 349 execs in |
|---|---|
| debian12 | 304.3 ms |
| alma9 | 396.3 ms |
| fedora | 476.4 ms |
| ubuntu2404-nolsm | 480.8 ms |
| ubuntu2404 | 568.7 ms |
| nixos | 1,543.1 ms |

**Slowest Lima leg: ubuntu2404, 568.7 ms. Slowest overall: nixos, 1.543 s.** The comment above `REPEAT_INTERVAL_S` ("350 execs take longer than [5 s] on a slow leg") is not supported by this run: the worst case is 0.57 s on Lima and 1.54 s on nixos. Applying Task 7's rule (smallest whole number >= 2 x storm, floor 2): Lima legs give 2 x 0.5687 = 1.14, so 2 s; including nixos gives 2 x 1.543 = 3.09, so 4 s (computed). The scenario's own ms is 25.9-28.4 s on the Lima legs, of which about 20 s is the interval wait for the summary and about 5 s the daemon start (inferred from the `REPEAT_INTERVAL_S = 20` wait and the one ready sample of 4.7-6.3 s), so the interval is the cost Task 7 removes.

## 6. Local --changed (Task 9 step 6)

Controller-measured, copied verbatim from the controller's report; not from the CI run above.

- Leg: debian12. Change: a one-line edit under `fim/`.
- run1: 821 s (cold build + VM boot).
- run2: 382 s with `--keep`.
- Selection correct: 16 FIM scenarios.
- Scenario total: 359840 ms.
- 19 daemon starts at 5509 ms median = 104671 ms = 29.1 %.
- The <1 min target is not met.
- Re-measure after Task 5 lands.

## Not found in the logs

- Per-scenario wall-clock timestamps (the logs are batch-dumped per shard).
- A timing block for the nixos job (it does not run `xtask vmtest`); its figures here are parsed from its raw lines.
- Per-step time inside `fim_offline_change_reported_at_start`; the fedora cause is a guess.
- Any `--shards 1` or 3/4 run.
