# Benchmarks

Principle P7: overhead is measured. **Any "lightweight", "low overhead" or percentage claim elsewhere in this repository must point at a row on this page.** A claim with no row here is not allowed. The rows under [Not citable](#not-citable-calibration-storms-on-the-other-legs) are kept for the record only and do not count.

The harness, its design and its limits: `docs/superpowers/specs/2026-12-01-w7-benchmarks-design.md`. What the numbers do not cover: [limitations.md](limitations.md#benchmarks).

## How to run

Every command runs through `nix develop -c`.

| Command | What it does |
|---|---|
| `cargo xtask bench --distro fedora --workload all` | The five P7 workloads and the two calibration storms in a Fedora Lima VM. Writes `target/bench/fedora.json` and prints the summary. |
| `cargo xtask bench --distro debian12,ubuntu2404,ubuntu2404-nolsm,alma9 --workload calibration` | The two storms on the other kernels. |
| `cargo xtask bench --distro fedora --workload exec_storm --arms off,off --label aa` | An A/A run: both arms are `off`, so any difference is the harness's own. |
| `nix build .#bench-nixos -L` | `nixos_switch` in a NixOS test VM. Writes `result/nixos.json` and `result/summary.md`. |
| `cargo xtask dist` then `cargo xtask size` | SQLite's share of the shipped binary (K-STORE-3). |
| `trueroot-vmtest bench summary <file> [--markdown]` | Prints the summary of a result file again. |

Each workload runs under two arms, `off` (no daemon) and `audit` (daemon running, audit mode), with the runs interleaved. The default is 5 runs per arm for a P7 workload and 10 for a storm. `.github/workflows/bench.yml` runs the same commands weekly on `main` and when started by hand (`workflow_dispatch`), never on a push. Its first run (scheduled, 2026-12-07, run 47855739441) failed in the fedora and alma9 jobs, so no CI rows exist yet (see "Still open").

## Reading a row

- **overhead**: the difference between the `audit` median and the `off` median, as a share of the `off` median. Positive means the agent made the workload slower (or, for `pgbench`, lowered its transactions per second).
- **noise floor**: the relative spread of the `off` runs in the same session. A difference smaller than this cannot be told apart from run-to-run variation.
- **within noise**: the overhead is smaller than the noise floor. This does not mean the cost is zero. It means this run could not see a cost of that size.
- **overhead** (as a verdict): the difference is larger than the noise floor.
- **lossy**: the agent dropped events while it was measured, so it did less work than it should have and the row understates the cost. The summary names the counters.
- **invalid**: a run broke a rule of the measurement (for example the daemon's pid changed). The workload has no result and the command exits 1.
- **skipped**: the workload could not run (a missing tool, a failed prepare step). The command exits 1.

No figure is averaged across workloads or legs. The benchmark commands fail on `invalid` and `skipped` only, never on an overhead value.

## First numbers: local run on a developer machine, not CI

Taken 2026-12-01 with `TRUEROOT_VM_TAG=w7bv cargo xtask bench --distro fedora --workload all`, exit 0, 3346 s wall. Host: 12th Gen Intel Core i5-12600K, 16 logical CPUs. Guest: Lima/QEMU VM, 4 CPUs, 4 GB. Commit `5a8a2c0` with uncommitted changes to documents only. Leg `fedora`, kernel 7.2.11-300.fc45.x86_64, tier T2.

**The host was shared with other VM test runs for the whole run** (load average 4.7 at the start, 13.4 over the last 15 minutes). The noise floors of the fedora run are 28 % to 84 %, and the `nixos_switch` row, from a separate run, has 91.6 %. Every row from the fedora run and the `nixos_switch` row reads `within noise`, and none of them supports a claim about the agent's cost in either direction. They show that the harness runs end to end. This statement covers those rows only; the calibration rows from the other legs are under [Not citable](#not-citable-calibration-storms-on-the-other-legs). The CI rows replace them once a `bench.yml` run on `main` passes.

### P7 workloads

| Workload | Metric | `off` median (min to max) | `audit` median (min to max) | Overhead | Noise floor | Verdict | Lossy |
|---|---|---|---|---|---|---|---|
| `kernel_build` | wall, s | 212.9 (121.7 to 256.5) | 155.7 (129.9 to 215.1) | -26.9 % | 63.4 % | within noise | no |
| `cargo_build` | wall, s | 26.1 (25.0 to 32.3) | 27.0 (21.4 to 49.3) | +3.7 % | 28.0 % | within noise | no |
| `npm_ci` | wall, s | 26.1 (16.0 to 37.9) | 27.9 (18.9 to 54.8) | +7.0 % | 83.9 % | within noise | no |
| `pgbench` | tx/s, higher is better | 170.7 (159.3 to 237.5) | 148.4 (126.1 to 167.3) | +13.1 % | 45.8 % | within noise | no |
| `firefox_cold` | wall, s | 2.46 (1.93 to 3.29) | 2.21 (1.74 to 3.23) | -10.2 % | 55.4 % | within noise | no |

5 runs per arm. No run was invalid, skipped or lossy. `pgbench` p95 latency per run: `off` 75 to 111 ms, `audit` 101 to 143 ms.

Inputs: Linux 6.18.66 with a pinned `.config`; ripgrep 16.0.0 from crates.io; a pinned `package-lock.json` of 1,891 packages; `pgbench -s 10 -T 30 -c 8 -j 4` over a unix socket on PostgreSQL 18.3; Firefox 161.0 headless on a local page. Tool versions are in the result file under `tools`.

| Workload | Leg | Kernel | Overhead | Noise floor | Verdict | Lossy | Source |
|---|---|---|---|---|---|---|---|
| `nixos_switch` | nixos (nixosTest VM, 2 CPUs) | 6.18.64 | +45.0 % | 91.6 % | within noise | yes: `drops.scratch_miss 1` | `nix build .#bench-nixos -L`, 2026-12-01, the tree that became `36cbb1b`, 5 runs per arm |
| `nixos-rebuild switch`, taken by hand | | | | | | | not taken yet |

`nixos_switch` times `switch-to-configuration test` between two prebuilt specialisations (`off` 4.2 to 8.5 s, `audit` 4.5 to 9.0 s). It is not a full `nixos-rebuild switch`: nothing is evaluated or built inside the timed region.

### Calibration workloads (beyond the P7 list)

| Workload | Leg | Kernel | Tier | Runs per arm | Overhead | Noise floor | Verdict | Lossy |
|---|---|---|---|---|---|---|---|---|
| `exec_storm` | fedora | 7.2.11-300.fc45 | T2 | 10 | +17.5 % | 57.9 % | within noise | no |
| `open_storm` | fedora | 7.2.11-300.fc45 | T2 | 10 | +6.2 % | 55.7 % | within noise | no |

`exec_storm` is 20,000 `/bin/sh -c true` over 8 threads; `open_storm` is 2,000,000 opens over 1,000 files. These rows are from the fedora run above (`off` medians 4.65 s and 1.63 s, `audit` 5.47 s and 1.73 s).

### Not citable: calibration storms on the other legs

**No claim may point at these rows**, including the two ubuntu2404 rows whose verdict is `overhead`. They come from an earlier run the same day with `--reps 3`, on the tree that became `1e5caa0`, with the host load average at 60 to 110. Their result files were lost and the rows are copied from that run's log, so they cannot be checked or summarised again. They stay here as a record of what that run printed, until a run with result files replaces them.

| Workload | Leg | Kernel | Tier | Runs per arm | Overhead | Noise floor | Verdict | Lossy |
|---|---|---|---|---|---|---|---|---|
| `exec_storm` | debian12 | 6.1.0-54-cloud-amd64 | T2 | 3 | -30.4 % | 73.6 % | within noise | no |
| `open_storm` | debian12 | 6.1.0-54-cloud-amd64 | T2 | 3 | +20.5 % | 37.7 % | within noise | no |
| `exec_storm` | ubuntu2404 | 6.8.0-147-generic | T2 | 3 | +15.6 % | 8.0 % | overhead | yes: `pipeline.queue_drops 409` |
| `open_storm` | ubuntu2404 | 6.8.0-147-generic | T2 | 3 | +16.7 % | 8.4 % | overhead | no |
| `exec_storm` | ubuntu2404-nolsm | 6.8.0-147-generic | T1 | 3 | +24.7 % | 52.2 % | within noise | no |
| `open_storm` | ubuntu2404-nolsm | 6.8.0-147-generic | T1 | 3 | +24.6 % | 43.1 % | within noise | no |
| `exec_storm` | alma9 | 5.14.0-687.61.1.el9_8 | T2 | 3 | +39.5 % | 60.5 % | within noise | no |
| `open_storm` | alma9 | 5.14.0-687.61.1.el9_8 | T2 | 3 | -11.7 % | 51.7 % | within noise | no |

### `exec_storm` before and after the reader holds alerts (PR #10)

2026-12-23, `TRUEROOT_VM_TAG=fullring cargo xtask bench --distro ubuntu2404 --workload exec_storm --label <label>`, two runs back to back on the developer machine above, both exit 0. "Before" is the merge base `9193fc2`, "after" is `56c7133`. The host was shared: load average over 5 minutes 8.0 at the start, 7.0 between the runs, 7.4 at the end.

| Build | Workload | Leg | Kernel | Tier | Runs per arm | Overhead | Noise floor | Verdict | Lossy |
|---|---|---|---|---|---|---|---|---|---|
| before, `9193fc2` | `exec_storm` | ubuntu2404 | 6.8.0-147-generic | T2 | 10 | +20.4 % | 34.3 % | within noise | yes: `pipeline.ecs.dropped_rate 40082` |
| after, `56c7133` | `exec_storm` | ubuntu2404 | 6.8.0-147-generic | T2 | 10 | +22.3 % | 19.8 % | overhead | yes: `pipeline.ecs.dropped_rate 40664` |

| Build | `off` median (min to max) | `audit` median (min to max) | Result file |
|---|---|---|---|
| before | 2.489 s (2.401 to 3.255) | 2.996 s (2.765 to 3.892) | `ubuntu2404-queue-before.json` |
| after | 2.485 s (2.339 to 2.829) | 3.039 s (2.885 to 3.444) | `ubuntu2404-queue-after.json` |

- The two verdicts differ because of the noise floor, not the cost: one `off` run of 3.255 s raised the floor of the first run. The two `audit` medians are 1.4 % apart, which is less than the spread of either arm. These runs show no difference between the builds; a difference of a few per cent would not be visible.
- Both rows are lossy, so both understate the agent's cost.
- Neither run counted a `pipeline.queue_drops`, so the queue never refused a record. The rows cover the reader's normal path. They say nothing about its cost while it holds alerts in front of a full queue.

## K-STORE-3: SQLite's share of the binary

`cargo xtask dist` then `cargo xtask size`, 2026-12-01, commit `5a8a2c0`, both exit 0.

| Target | `trueroot` binary | SQLite | Limit | Result |
|---|---|---|---|---|
| x86_64-unknown-linux-musl | 6,129,856 bytes | 1,465,937 bytes in 2,362 symbols | 3,000,000 bytes | under |
| aarch64-unknown-linux-musl | 5,637,992 bytes | 1,424,930 bytes in 5,003 symbols | 3,000,000 bytes | under |

Method: SQLite bytes are the sum of ELF symbol sizes under the `sqlite3.c` file symbol plus the global `sqlite3*` symbols, read from the unstripped twin of the shipped link. This is a lower bound: data without a symbol and padding are not counted. There is no `[profile.release]`; the build uses cargo's defaults.

## K-STORE-1 proxy: VM, under benchmark load; not the K-STORE-1 verdict

Store growth and store-writer CPU in the `audit` arm of the fedora run above, summed over the timed regions. These are rates under a benchmark in a VM. They are not rates for a day of normal use and they do not answer K-STORE-1.

| Workload | Store growth | Writer CPU |
|---|---|---|
| `kernel_build` | 432,904 B/s | 2.77 % of a core |
| `cargo_build` | 24,614 B/s | 0.14 % of a core |
| `npm_ci` | 0 B/s | 0.01 % of a core |
| `pgbench` | 0 B/s | 0.00 % of a core |
| `firefox_cold` | 34,290 B/s | 0.00 % of a core |
| `exec_storm` | 6,993,983 B/s | 18.92 % of a core |
| `open_storm` | 0 B/s | 0.00 % of a core |

## K-STORE-1 soak

**Verdict pending: needs 14 complete days.**

K-STORE-1 asks whether, on a real host over 14 days, the store grows by more than 100 MB a day or the store writer uses more than 1 % of a core at p95. The instrument is `trueroot-vmtest soak`. It only reads files and `/proc`.

Install a timer that runs this as root once a minute:

```
trueroot-vmtest soak sample --out /var/lib/trueroot-soak/samples.jsonl
```

As systemd units:

```ini
# trueroot-soak.service
[Service]
Type=oneshot
StateDirectory=trueroot-soak
ExecStart=/path/to/trueroot-vmtest soak sample --out /var/lib/trueroot-soak/samples.jsonl

# trueroot-soak.timer
[Timer]
OnCalendar=minutely
AccuracySec=1s

[Install]
WantedBy=timers.target
```

Read the result with:

```
trueroot-vmtest soak report /var/lib/trueroot-soak/samples.jsonl
```

The report prints `K-STORE-1: N of 14 complete days` and gives a verdict only at 14. A UTC day is complete when it has a sample within 150 s of its start and one at or after its end. p95 is the 95th percentile of the writer's CPU share over one-minute windows across the whole soak.

## Per-exec cost of `exec_target` (#106)

#106 (issue #86) added `trueroot_xtgt`, a BPF-LSM program on `bprm_check_security` that runs the shared policy walk on every exec. It costs 0.3 to 0.4 µs per exec: about the same as the launch guard `trueroot_guard` on the same hook, 2.4 to 2.8 % of trueroot's BPF time per exec, and about 0.1 % of the exec. Wall time cannot show a cost this small (see the `exec_storm` noise floors above), so the number is the kernel's own program run time.

2026-12-10, main `37c4e02`. Fresh Lima instances from `TRUEROOT_VM_TAG=x106m nix develop -c cargo xtask vmtest --distro debian12,ubuntu2404 --scenario web_exec_deny --jobs 2 --keep` (both PASS; BPF-LSM active on both, so the LSM program ran, not the fentry twin). In each guest: the daemon with an empty config (defaults, shipped policy, audit), `kernel.bpf_stats_enabled=1`, 20,000 sequential `/bin/sh -c true`, and the change in `run_cnt` and `run_time_ns` from `bpftool -j prog show` before and after. Two runs per leg.

| Leg, run | `trueroot_xtgt` ns/run | `trueroot_guard` ns/run | All trueroot programs, ns/exec | `xtgt` share | Wall µs/exec with daemon |
|---|---|---|---|---|---|
| debian12 6.1.0-54, 1 | 312 | 303 | 13,245 | 2.4 % | 368.7 |
| debian12 6.1.0-54, 2 | 301 | 287 | 12,475 | 2.4 % | 350.7 |
| ubuntu2404 6.8.0-147, 1 | 379 | 295 | 15,068 | 2.5 % | 414.6 |
| ubuntu2404 6.8.0-147, 2 | 404 | 274 | 14,573 | 2.8 % | 399.6 |

`trueroot_xtgt` ran once per exec (20,003 and 20,007 runs). The largest per-exec costs are elsewhere: `trueroot_exec` 5.7 to 6.3 µs and `trueroot_exit` 4.3 to 5.0 µs (run 1). Wall time with no trueroot program loaded was 305.5 µs/exec on debian12 and 391.2 on ubuntu2404 (run 1 only: after the daemon stops, its programs stay pinned, so run 2 had no clean baseline). Each wall figure is one loop.

Not measured: the fentry twin `trueroot_xtgtf` (alma9, ubuntu2404-nolsm); hook dispatch outside the program body (bpf_stats counts the body only, plus two clock reads of its own per run); policies with more than the one shipped `exec_target` class (`exec.web-loader`); concurrent execs.

## Per-exec cost of `bprm_committed_creds`

`trueroot_xcred` gives a process the tags of its new program before that runs its first instruction, and `trueroot_xtgt` notes the file and script for it. Together they add 1.6 to 3.3 µs to an exec of `/bin/true` (13 to 25 % of trueroot's BPF time) and 2.9 to 4.6 µs to the start of an agent (10 to 15 %). trueroot's share of the wall time of an exec goes from about 5 % to about 6 %. The wall time itself shows no clear change (its noise is larger than the effect).

2026-12-30, local VM runs, seven systems at T2, the same code with and without the change. In each guest: the daemon with the shipped policy, then three rounds of 10,000 sequential execs of `/bin/true` and 10,000 starts of an agent, with the kernel's own program run time read before and after.

The host was building other things meanwhile: raw times of one system differ by up to 2.7 times between rounds. So each round is measured against the trueroot programs that the change does not touch, which ran in the same round. That ratio stays within 6 % of its median in 26 of 28 cases, and within 13 % in all. The table gives it back as time at the speed of the quietest round.

| System | `/bin/true`, ns/exec | | Agent start, ns/exec | |
|---|---|---|---|---|
| fedora 7.2 | 13,156 -> 15,611 | +19 % | 40,509 -> 44,623 | +10 % |
| ubuntu2604 7.0 | 12,456 -> 14,752 | +18 % | 19,846 -> 22,756 | +15 % |
| alma9 5.14 | 12,478 -> 15,559 | +25 % | 43,473 -> 48,063 | +11 % |
| debian12 6.1 | 14,890 -> 18,222 | +22 % | 23,428 -> 26,899 | +15 % |
| debian13 6.12 | 16,625 -> 19,126 | +15 % | 28,493 -> 32,205 | +13 % |
| ubuntu2404 6.8 | 18,731 -> 21,428 | +14 % | 27,883 -> 30,970 | +11 % |
| al2023 6.1 | 11,740 -> 13,312 | +13 % | 35,207 -> 38,767 | +10 % |

Of the added time, `trueroot_xcred` takes 1.2 to 2.1 µs for `/bin/true` and 2.5 to 4.2 µs for an agent, `trueroot_xtgt` 1.0 to 1.9 µs. `trueroot_exec`, which runs after them, gets up to 1.9 µs faster for an agent.

Not measured: T1 and T0, where neither part runs; the time to free the memory per task, which is outside the programs; concurrent execs. A slowdown that the change caused in the untouched programs would not show in the table. The wall time speaks against a large one.

Memory: each thread that has made an exec costs one kernel object of 256 bytes (the state is 176 bytes) and one of 192, by calculation; the table where tags are worked out is 1,024 rows of 2,112 bytes, 2.2 MB, whatever runs. The kernel charges both to the cgroup of the daemon.

### The record of the tags it gave

`trueroot_xcred` also sends the daemon a record of 128 bytes when an exec gave a tag that has an origin or hit the catalogue, so that an exec that the kernel skips leaves the origin of its tags. For the start of an agent that adds 0.5 to 0.8 µs to `trueroot_xcred`. The BPF time of the whole start changes by -0.2 to +1.4 %, which is the noise: `/bin/true`, for which the variants do the same work, differs by up to 1.7 %.

A record normally wakes the daemon, and that costs far more than the record: 9 to 13 µs in `trueroot_xcred`, 11 to 21 % of the start. So this one is sent without a wake-up, and the exec's own record, close behind, wakes the daemon for both. If the exec fails, the record of the process's end does.

2026-12-30, seven systems at T2, VMs on an AWS machine that ran up to seven others at the same time. The times are not comparable with the table above: these VMs run inside a VM. One daemon per system, with a switch in its programs for the three variants. Twelve rounds of 5,000 sequential execs each, four per variant, in changing order. Each round is measured against the programs that the change does not touch, as above.

| System | Agent start, ns/exec: no record | The record, as shipped | | The record with a wake-up | |
|---|---|---|---|---|---|
| fedora 7.2 | 56,271 | 56,341 | +0.1 % | 62,416 | +10.9 % |
| ubuntu2604 7.0 | 41,799 | 42,050 | +0.6 % | 50,551 | +20.9 % |
| alma9 5.14 | 56,185 | 56,666 | +0.9 % | 63,282 | +12.6 % |
| debian12 6.1 | 37,935 | 38,449 | +1.4 % | 44,494 | +17.3 % |
| debian13 6.12 | 37,920 | 37,917 | 0.0 % | 44,429 | +17.2 % |
| ubuntu2404 6.8 | 41,510 | 41,944 | +1.0 % | 49,259 | +18.7 % |
| al2023 6.1 | 56,669 | 56,581 | -0.2 % | 64,976 | +14.7 % |

Not measured: the same on a machine that is not a VM inside a VM, where a wake-up should cost less; many agents that start at once; the look-up that tells `trueroot_exit` whether the last exec was recorded, one more for each process that ends.

## Still open

- A passing `bench.yml` run on `main` (the first, on 2026-12-07, failed in the fedora and alma9 jobs). Its rows replace the local ones here and its artefacts are linked from this page.
- The 14-day K-STORE-1 soak on the owner's host.
- The hand-taken `nixos-rebuild switch` number.
- No aarch64 run and no bare-metal run exists.
