# W7: Benchmarks (P7 harness) — design

Reader: whoever plans and builds W7 in `~/src/trueroot`. Doc type: design (what and why, with the decided parts of the how). Out of scope: making trueroot faster, a self-enforced CPU/IO budget for the daemon, comparison against other EDRs, any change to the frozen Phase-1 contracts.

Labels used below: **[V]** read in the code or docs of this repo for this spec (file:line given); **[C]** concluded from those; **[G]** a guess that the builder must check.

## Intent

Spec P7 (`docs/spec.md:126`): "A reproducible benchmark harness (kernel build, `cargo build`, `npm ci`, pgbench, `nixos-rebuild switch`, cold Firefox start) runs in CI. No 'lightweight' claim without its number." Today there is no harness and no number. The research found no independent Linux EDR overhead benchmark at all (`docs/research/SYNTHESIS.md:48`, `05-operator-pain.md:90`), so any claim trueroot makes has to come from its own harness.

Appendix A gives W7 no kill-tests, but names the first two numbers it must produce: K-STORE-1 and K-STORE-3 (`docs/research/10-network-response.md` §5.4).

W7 delivers the instrument: it runs each workload with and without trueroot, in a VM, and reports the difference together with how noisy the measurement was and what the agent dropped while it was measured.

## Goals

1. One command runs the six P7 workloads with trueroot off and on, and writes one result file per leg.
2. Every reported overhead comes with its noise floor from the same run. A difference smaller than the noise is reported as "not distinguishable", never as a number.
3. Every "on" measurement records what the agent lost during it (kernel drops, queue drops, store drops, ECS drops, coverage status). A run with losses is marked `lossy` (P3): an agent that shed load was doing less work than the number implies.
4. A measurement that is not what it claims (daemon died, wrong tier, trueroot programs still loaded in the "off" arm, workload failed) is `invalid` and fails the command.
5. The harness runs in CI and publishes the result file and a readable summary.
6. K-STORE-3: the bytes SQLite adds to the shipped binary, for both dist targets, on every CI run.
7. K-STORE-1: a sampler that produces store MB/day and writer-thread CPU p95 on a real host, plus per-workload store growth and writer CPU from the VM runs as a first, clearly labelled, proxy.
8. Later workstreams can add an arm (a config plus a policy) without changing the harness.

## Non-goals

- Tuning trueroot. If a number is bad, W7 reports it; the owning workstream fixes it.
- A daemon resource budget (cgroup `CPUQuota`/`MemoryMax`, sampling under load). Research 05 folds this into its P7; spec P7 does not, and the unit sets no limits today (`nix/module.nix:138-152` [V]).
- Comparing against Falco, Tetragon, ClamAV or any commercial agent.
- aarch64 benchmark runs. The Lima templates pin x86_64 images and `vmtest` refuses other hosts (`xtask/src/vmtest.rs:267` [V]). K-STORE-3 (a size, not a run) covers both targets.
- Benchmarking enforcement paths that do not exist yet (W1 deny hooks, W2 scanning, W4 cgroup programs). The harness leaves room for them (goal 8).
- Per-PR performance gating.

## Anti-goals (a failure even if it "works")

- A headline overhead number taken while the agent was dropping events, with the drops not shown beside it.
- An "off" arm that still has trueroot programs attached. Links stay pinned after the daemon stops (failure-table row "Agent crash", `docs/failure-table.md:11` [V]), so stopping the daemon is not enough.
- A green CI job that ran four of the six workloads and says nothing about the other two.
- A threshold that fails builds because a shared CI runner had a noisy neighbour, which teaches everyone to ignore the job.
- Loading BPF on the developer's host or the CI runner itself. `vmtest` states "BPF is only ever loaded inside the guest, never on the host" (`xtask/src/vmtest.rs:14` [V]); the benchmark keeps that rule.
- Running third-party install scripts (`npm ci`) anywhere but a throwaway guest.
- A change to `SCHEMA_VERSION`, the `coverage` payload, `trueroot-common`, the policy format, or the `Scenario`/`Ctx` types.

## Constraints

- **Consumed, verified to exist:**
  - `cargo xtask dist`: `dist::TARGETS` (`xtask/src/dist.rs:11`), `PACKAGES = ["trueroot", "trueroot-vmtest"]` (`:14`), `host_target()` (`:26`), `build()` (`:36`).
  - The Lima harness: `xtask/src/vmtest.rs` — `LEGS` (`:30`), `Leg` (`:43`), instance naming and per-worktree tag (`:68-110`), `run()` (`:261`), binary staging into the guest with `limactl copy` and `install` (`run_leg`, `:434-478`), `ensure_running` (`:481`). Templates `vm/lima/{fedora,debian12,ubuntu2404,alma9}.yaml`, each 4 CPUs and 4 GiB (`vm/lima/fedora.yaml:11-12`).
  - The NixOS leg: `checks.x86_64-linux.vm` (`flake.nix:33`), `nix/tests/vm.nix` (2 cores, 2048 MB at `:62-63`; it already switches between prebuilt specialisations with `switch-to-configuration test` at `:209`).
  - `Ctx` (`crates/trueroot-vmtest/src/ctx.rs:68`): `start_daemon` (`:153`), `status_json` (`:283`), `wait_status` (`:293`), `trueroot_prog_count` (`:314`). `Scenario` (`scenarios/mod.rs:41`), `all()` (`:55`).
  - `status.json`: `Status` (`crates/trueroot/src/status.rs:175`) with `tier` (`:178`), `hooks_attached` (`:182`), `Drops` (`:19-31`), `PipelineStatus.sink_failures`/`queue_drops` (`:120`, `:125`), `EcsStatus` (`:66-77`, includes `bytes`), `StoreStatus.degraded`/`dropped_telemetry`/`dropped_alerts` (`:169-171`).
  - Store files: one `events-YYYY-MM-DD.db` per UTC day plus `-wal`/`-shm` (`crates/trueroot/src/store.rs:656-660`). The store writer thread is named `trueroot-store` (`store.rs:315-317`).
  - SQLite arrives through `rusqlite` with `bundled` (`crates/trueroot/Cargo.toml:19`).
- **What trueroot attaches today** (so what the numbers will mean): tracepoints `sched_process_exec`, `sched_process_fork`, `sched_process_exit`; fentry `security_bprm_check`; LSM `file_open` (or the fentry `security_file_open` fallback) (`crates/trueroot-ebpf/src/main.rs:51-100` [V]). Every workload in the P7 list is exec- and open-heavy, so all of them exercise the current hooks [C].
- **Defaults measured:** the "on" arm is the shipped default: `enforce_enabled = false` (`config.rs:61`), shipped policy in audit, 8 MiB ring buffer, 60 s coverage interval (`config.rs:49-50`). This is P5: the benchmark measures what a user gets out of the box.
- **CI is GitHub-hosted `ubuntu-latest` with KVM enabled per job** (`.github/workflows/ci.yml:64-80` [V]). Nested virtualisation on shared runners is noisy [G, widely reported; not measured here]. The design must give honest numbers anyway.
- **Global constraints that bind here:** no Python in the product and one static musl binary (so the harness is Rust and runs from the already-staged `trueroot-vmtest`); the daemon opens no INET sockets (unchanged; only the guest's package manager and fetch step use the network, before any timed region); nothing leaves the host by default (results are local files and CI artefacts).
- `status.json` is daemon-internal and not frozen (W8 spec, "Drop accounting"). The harness may read any of it; it must tolerate fields that are absent.
- The four Lima templates and the vmtest instances are shared with the functional test suite. Installing compilers, PostgreSQL, Node and Firefox into those instances would change what the functional scenarios see (for example, the catalogue would start resolving `node` and `npm`) [C].

## Approaches considered

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| **A** | **`trueroot-vmtest bench` in the guest, `cargo xtask bench` on the host**, reusing the Lima leg plumbing and `Ctx`, on separate `trueroot-bench-*` instances | One static binary already staged into every guest; reuses daemon start, status reading and the program count; no new dist package. The vmtest binary grows, and `xtask/src/vmtest.rs` needs its leg setup made reusable | **Chosen** |
| B | A new `trueroot-bench` crate and binary | Clean separation, but a third dist package (`dist.rs:14`, `nix/package.nix` outputs), and it would copy `Ctx` or depend on vmtest anyway | Rejected |
| C | Shell scripts plus `hyperfine` inside the guests | Least Rust; but depends on distro tooling (no `hyperfine` package on alma9 [G]), cannot read the agent's loss counters without `jq` glue, and each distro's script drifts | Rejected |
| D | Run on the CI runner directly, no VM | Less noise; but loads BPF on a host the project does not own, and breaks the `vmtest.rs:14` rule | Rejected |
| E | Register each workload as a `Scenario` | No new command; but `run all` would then take a kernel build per leg per PR, a `Scenario` returns pass/fail rather than numbers, and `Scenario` is a frozen contract | Rejected; only a short harness self-test is a `Scenario` |

## Design (decided parts)

### Commands

- Host: `cargo xtask bench --distro <leg|list|all> [--workload <name|all>] [--arms off,audit] [--reps N] [--keep]`. Builds the host dist target (as `vmtest` does at `vmtest.rs:269`), starts or creates the instance `trueroot-bench-<distro>-<tag>` from the same `vm/lima/<yaml>`, stages both binaries, runs the guest command, copies the result file back to `target/bench/<distro>.json` and prints the summary table. The `<tag>` rule and "only instances with this worktree's tag are touched" are the same as vmtest's.
- Guest: `trueroot-vmtest bench <workload|all> --distro <leg> --out <file> [--arms ...] [--reps N]`. Prepares the workload, runs the arms, writes the result file. Exit 0 only when every requested workload produced a valid result.
- Host: `cargo xtask size` (K-STORE-3, below). Needs no VM.
- Any host: `trueroot-vmtest soak sample --out <file>` and `trueroot-vmtest soak report <file>` (K-STORE-1, below). Read-only: `/proc`, `status.json`, file sizes. Loads no BPF.

### Arms

An arm is a name, a daemon config, an optional policy, and whether the daemon runs at all.

| Arm | Meaning | Ships now |
|---|---|---|
| `off` | No daemon. No trueroot BPF program loaded: before each `off` run the harness stops the daemon, removes the pins (by running `trueroot watchdog --once` once the heartbeat is stale, or by removing the pin directory; builder's choice) and asserts `Ctx::trueroot_prog_count() == 0`. A non-zero count makes the run `invalid` | yes |
| `audit` | Daemon at shipped defaults (empty config, shipped policy). The harness waits for `wait_status`, then asserts the tier the leg expects and a non-empty `hooks_attached` | yes |
| `enforce` | `enforce_enabled = true`. Opt-in, VM only, never the default arm set. Added when W1 has something to enforce | no (reserved name) |

Later workstreams add arms by adding a row to one table in the harness (name, config text, policy text). W2 would add `audit+scan`, W4 `audit+net`.

### Workloads

Each workload has: `prepare` (install packages, fetch pinned inputs, warm what should be warm; never timed), `reset` (restore the pre-run state; never timed), `run` (the timed region) and a metric.

| Workload | Timed region | Metric | Legs |
|---|---|---|---|
| `kernel_build` | `make -j$(nproc)` of a pinned kernel.org tarball with a pinned config, after `make clean` | wall seconds (lower is better) | fedora |
| `cargo_build` | `cargo build --release --offline --locked` of a pinned crate with dependencies fetched in `prepare`, after removing `target/` | wall seconds | fedora |
| `npm_ci` | `npm ci --offline` of an in-repo fixture (`package.json` + `package-lock.json` with integrity hashes), install scripts on, npm cache warmed in `prepare`, after removing `node_modules/` | wall seconds | fedora |
| `pgbench` | `pgbench -T <fixed> -c 8 -j 4` against a database initialised in `prepare` at a fixed scale | transactions per second (higher is better), plus p95 latency from the per-transaction log | fedora |
| `nixos_switch` | switching between two prebuilt system configurations | wall seconds | nixos |
| `firefox_cold` | `firefox --headless --screenshot <file> <local file URL>` from process start to exit, after dropping the page cache | wall seconds | fedora |
| `exec_storm` (calibration, beyond the P7 list) | N short-lived `sh -c true` at fixed parallelism (the load W8 measured with) | wall seconds and microseconds per exec | every leg |
| `open_storm` (calibration, beyond the P7 list) | N open+close of existing files from a single process | wall seconds and nanoseconds per open | every leg |

Rules for all of them:

- Inputs are pinned by URL and SHA-256 the way the Lima images are (`vm/lima/fedora.yaml:7-10`), or live in the repo. The versions of the guest's compiler, Node, PostgreSQL and Firefox come from the distro and are recorded in the result, since both arms share them.
- The network is used only in `prepare`. A timed region that needs the network is a harness bug.
- Before every timed run: `sync`, drop the page cache (`/proc/sys/vm/drop_caches`), run `reset`. Both arms therefore start cold in the same way.
- A workload that cannot be prepared on a leg is reported as `skipped` with the reason, and `bench all` then exits non-zero.
- The two calibration workloads exist because they give a per-operation cost with little noise, they are the worst case for the current hooks, and the harness self-test needs a workload that takes seconds. They are reported in their own section, never mixed into the P7 table.

### Run order, repetitions and the statistic

- Arms alternate within a workload: `off, audit, off, audit, …`, starting arm chosen by run index parity so neither arm always goes first. `--reps N` is runs per arm (default 5; `exec_storm`/`open_storm` default 10).
- Reported per workload and arm: every individual value, the median, the minimum and maximum.
- Overhead = `median(audit) / median(off) - 1` for time metrics; `1 - median(audit) / median(off)` for throughput. Printed as a percentage.
- Noise floor = `(max(off) - min(off)) / median(off)`, the relative spread of the `off` runs in the same session.
- Verdict per workload: `overhead` when the overhead exceeds the noise floor in absolute value, else `within noise`. The summary always prints both numbers, for example `kernel_build  +2.1 %  (noise 3.4 %)  within noise`.
- No averaging across legs or workloads, and no single "trueroot overhead" figure.

### What is recorded for each `audit` run (P3)

Sampled from `status.json` and `/proc` immediately before and after the timed region; the result stores the deltas.

- Loss counters: every field of `drops` (`status.rs:19-31`), `pipeline.queue_drops`, `pipeline.sink_failures`, `pipeline.decode_drops.*`, `pipeline.ecs.dropped_rate`/`dropped_full`/`dropped_closed`/`write_errors`, `store.dropped_telemetry`/`dropped_alerts`, and the flags `store.degraded`, `pipeline.ecs.last_write_full`.
- Health: daemon pid unchanged, `pipeline.alive`, tier unchanged, no `tamper`.
- Cost: daemon CPU time (user + system) for the whole process and per thread by thread name from `/proc/<pid>/task/*/stat`; peak RSS (`VmHWM`); bytes added to the store (sum of `events-*.db`, `-wal`, `-shm` under `Config::store_dir()`, measured by the harness itself because `StoreStatus` has no size field [V]); bytes added to ECS (`pipeline.ecs.bytes`, noting that the sweep can delete chunks mid-run, so `chunks_deleted` is recorded with it).

Result flags:

- `lossy`: any loss counter rose or a degraded flag was set. The row prints `lossy` next to the overhead with the largest counters named. In CI a `lossy` P7 workload does not fail the job (losing telemetry under a kernel build is a finding about trueroot, not a harness fault) but is listed at the top of the summary.
- `invalid`: pid changed, the pipeline died, the tier changed, the workload exited non-zero, or the `off` arm had trueroot programs. The command exits non-zero.

A single table in the harness classifies every numeric or boolean leaf of `Status` as "loss", "health" or "ignore". A unit test serialises `trueroot::status::Status::default()` (the module is public, `crates/trueroot/src/lib.rs` [V]), walks its leaves and fails when a leaf is unclassified. A workstream that adds a counter to `status.json` therefore cannot leave the benchmark blind to it.

### Thread names (the one product change)

Per-thread CPU needs names. `trueroot-store` (`store.rs:316`) and `ring-reader` (`kernel_maps.rs:175`) are named; the pipeline's decoder and writer threads are not (`pipeline.rs:73`, `:88` [V]), nor are the two threads spawned in `daemon.rs:447` and `:472`. W7 names the two pipeline threads (`trueroot-decode`, `trueroot-sink`; both fit the kernel's 15 visible bytes). Behaviour is unchanged. Unnamed threads are reported together under the process name.

### Result file

JSON, one file per leg, with its own `bench_schema: 1`, independent of `trueroot-events` `SCHEMA_VERSION`. It holds: the commit, whether the tree was dirty, the leg, kernel release, tier, guest CPU count and memory, tool versions, the arm definitions (config and policy text), and per workload the ordered list of runs with their values, deltas and flags, then the derived medians, overhead, noise floor and verdict. The summary table printed by `cargo xtask bench` and written to the CI job summary is generated from this file only.

### CI

- **Every PR and push (existing `ci.yml`):**
  - the `dist` job gains `cargo xtask size` for its matrix target (K-STORE-3; it already has the binary);
  - the `vm` matrix runs a new scenario `bench_harness_smoke` as part of `--scenario all`: `exec_storm` with a small N, both arms, 2 reps. It asserts that the `off` arm has zero trueroot programs, that the `audit` arm recorded non-zero daemon CPU and exec events, and that the result file parses and carries every required field. It asserts nothing about the overhead.
- **New `bench.yml` workflow:** triggers `workflow_dispatch` and a weekly `schedule` only, not pushes (owner ruling, round 10). Jobs: `bench (fedora)` runs `cargo xtask bench --distro fedora --workload all`; `bench (kernel matrix)` runs the two calibration workloads on `debian12`, `ubuntu2404`, `ubuntu2404-nolsm` and `alma9`; `bench (nixos)` runs `nixos_switch` through a second nixosTest. Each uploads its result file as an artefact and writes the summary table to the job summary.
- **Gating ships report-only** (the P5 rule applied to the gate itself): the workflow fails on `invalid` or `skipped`, never on an overhead value. Thresholds, once chosen (Open items), are first evaluated and printed as "would have failed" before they are allowed to fail anything.
- Published numbers: `docs/benchmarks.md` holds the latest numbers a README or release note may cite, each with commit, leg, kernel, the noise floor and the `lossy` flag. Any "lightweight" or percentage claim elsewhere in the repo must point at a row there.

### K-STORE-3 (binary size)

- `cargo xtask size [--target T]` reports, for the `trueroot` binary under `target/<target>/release/`: total file size, and the bytes attributable to SQLite. It prints both and compares the SQLite figure with 3,000,000 bytes (K-STORE-3's "3 MB").
- Attribution method is an Open item; the decided requirement is that the figure describes the shipped binary (same profile, same link) for both `dist::TARGETS`, and that the method is stated in the output.
- Above the threshold the job prints a warning annotation and stays green: K-STORE-3 says "look again", not "stop".
- [V] The workspace sets no `[profile.release]` (`Cargo.toml`, whole file read), so the dist binary is built with cargo's release defaults and is not stripped by the profile. Total size is therefore sensitive to a later decision to strip or enable LTO; the report prints the profile settings it found.

### K-STORE-1 (store growth and writer CPU)

K-STORE-1 is a 14-day measurement on the owner's desktop: store above 100 MB/day or writer above 1 % of a core at p95 means "aggregate harder". No VM run can answer it. W7 provides two things.

- **The instrument.** `trueroot-vmtest soak sample --out <file>` appends one JSON line: time, daemon pid, CPU ticks of the `trueroot-store` thread and of the whole process, the size of every store day file, the loss counters. Run from a systemd timer once a minute, as root (the state directory is root-owned). `soak report <file>` prints: MB per complete UTC day (from the day files, which the store already keeps one per day, `store.rs:656`); the writer thread's CPU as a percentage of one core per sample window and its p50/p95/max; whole-daemon CPU the same way; days and windows with losses; gaps where the pid changed or samples are missing. A report over fewer than 14 complete days says so on its first line.
- **The VM proxy.** Each `audit` run already records store bytes added and `trueroot-store` CPU. The summary shows them per workload as bytes per second and percent of a core, labelled "VM, under benchmark load; not the K-STORE-1 verdict".

The definition W7 fixes for "p95": the 95th percentile of per-window writer CPU share over one-minute windows across the whole soak (Open item to confirm).

## Tests

Appendix A lists no kill-tests for W7. The tests below are the harness's own.

- **Unit (host, no VM):** median, overhead and noise-floor arithmetic, including throughput metrics and the "within noise" boundary; arm interleaving order; result-file round trip and required fields; the `Status` leaf classification test; delta computation when a counter is absent in older status files; `lossy` and `invalid` flag derivation from synthetic before/after snapshots; `/proc/<pid>/task/*/stat` parsing with a thread name containing spaces and parentheses; soak report over synthetic samples (complete and incomplete days, a pid change, a missing hour); size report against a fixture.
- **VM scenario `bench_harness_smoke`** (every leg including nixos; described under CI).
- **VM, in `bench.yml` only:** a `--arms off,off` run of `exec_storm` (an A/A run). Its "overhead" must fall inside its own noise floor; if it does not, the harness has an ordering or cache bias. Reported, not gated, until the noise on hosted runners is known.
- **Negative checks (VM scenarios or unit tests with a fake `Ctx`, builder's choice):** an `off` run with a pinned link left behind is `invalid`; killing the daemon during an `audit` run is `invalid`; a small ring buffer under `exec_storm` produces `lossy` with the `drops.exec` delta named.
- **First numbers (the deliverable, not a test):** one `bench.yml` run on `main` with its artefacts linked from `docs/benchmarks.md`; the K-STORE-3 figure for both targets; the K-STORE-1 proxy table. The 14-day K-STORE-1 verdict follows from the soak and is recorded in the same file when it exists.

## Shared surfaces touched

| Surface | Change |
|---|---|
| `Hook` enum | none |
| Policy `version` | none |
| `Coverage` fields / `coverage` payload | none |
| `SCHEMA_VERSION`, `trueroot-common` | none |
| eBPF maps and programs | none |
| `Config` keys | none (arms are config text passed to `Ctx::start_daemon`) |
| `failure-table.md` rows | none |
| `status.json` | no field added or changed. W7 reads it, and adds a unit test in `trueroot-vmtest` that fails when `Status` gains a numeric or boolean leaf the benchmark has not classified. **Other workstreams adding a counter to `status.json` must add one line to that table** |
| `crates/trueroot/src/pipeline.rs` | the decoder and writer threads get names (`pipeline.rs:73`, `:88`); no behaviour change. Conflict risk with any workstream editing those lines |
| `trueroot-vmtest` | new `bench` and `soak` subcommands in `main.rs`; new `bench` module; one scenario `bench_harness_smoke` appended in `scenarios::all()` (`mod.rs:55`). `Scenario` and `Ctx` types unchanged; `Ctx` may gain methods, none removed |
| `xtask` | new `bench` and `size` subcommands and `USAGE` lines (`main.rs:13-23`); leg setup in `vmtest.rs` (`run_leg`, `ensure_running`) made callable from `bench` without changing vmtest behaviour; `dist::PACKAGES` unchanged |
| Lima | same templates; new instance name prefix `trueroot-bench-`. vmtest instances are not touched |
| `nix/tests/vm.nix` / `flake.nix` | a second check for `nixos_switch` (new file or new attribute); the existing `checks.x86_64-linux.vm` unchanged |
| `.github/workflows/ci.yml` | one step added to `dist` (`cargo xtask size`). New file `bench.yml` |
| Docs | new `docs/benchmarks.md`; new fixture directory for `npm_ci` and the pinned-input manifest (location is the builder's) |
| Arm table | W1, W2 and W4 each add an arm when they add hooks or workers; the arm table is the shared place |

## Left to the builder

- Module layout inside `trueroot-vmtest`, and how `xtask/src/vmtest.rs` is split so `bench` reuses it.
- Which kernel version and config `kernel_build` pins, which crate `cargo_build` pins, the `npm_ci` fixture's dependency list, the pgbench scale and duration, and N for the storms. Constraint: each must be long enough that timer resolution and process start are negligible, and the whole `fedora` job must fit a hosted runner's job limit with 5 reps per arm. [G] A `tinyconfig`-based kernel config is the likely fit for 4 CPUs and 4 GiB.
- How the `off` arm removes the pins, as long as the zero-program assertion holds.
- How `nixos_switch` gets an `off` arm on a host where the module manages the daemon (a second node without the module, or stopping the unit and unpinning).
- How results come back from the guest (`limactl copy` guest-to-host is the obvious route; vmtest only copies host-to-guest today, `vmtest.rs:443` [V]).
- Whether per-hook kernel cost is added as a separate, untimed pass using `kernel.bpf_stats_enabled` (`run_time_ns`/`run_cnt` per program). It must not be on during timed runs.
- The exact text layout of the summary table and of `docs/benchmarks.md`.

## Open items

**Decided 2026-12-01** in the plan (`docs/superpowers/plans/2026-12-01-w7-benchmarks.md`, "Decisions taken"); the owner may reverse any of them. The questions are kept below as asked.

1. Gating: (a) report-only. `bench.yml` fails on `invalid` or `skipped`, never on an overhead value.
2. `nixos-rebuild switch`: (a) `nixos_switch` times `switch-to-configuration test` between prebuilt specialisations; the real rebuild number is taken by hand.
3. K-STORE-3 attribution: (c) the sum of ELF symbol sizes, not the recommended linker map. It is a lower bound, and it needs no linker flag that `cargo zigbuild` might refuse.
4. K-STORE-1 sampler: (a) `trueroot-vmtest soak sample`, timer in the owner's own NixOS configuration. p95 is the 95th percentile of per-window writer CPU share over one-minute windows across the whole soak.
5. Matrix: (a) the P7 workloads on `fedora` only, the calibration storms on every Lima leg, `nixos_switch` on nixos. Firefox is Fedora's package, headless.
6. The two calibration workloads stay; numbers are published in a hand-updated `docs/benchmarks.md` plus CI artefacts.

The questions as asked (the recommendation is first):

1. **Gate or report?** (a) Report-only, fail only on `invalid`/`skipped` (recommended until several `bench.yml` runs show the hosted-runner noise floor); (b) fail when overhead exceeds a threshold and the noise floor is below it; research 05 G4 proposes 5 % wall-clock on kernel build and pgbench (`05-operator-pain.md:167`). If (b) later: which number, and does it apply per workload?
2. **`nixos-rebuild switch` in CI.** P7 names `nixos-rebuild switch`. A nixosTest VM has no network and no nixpkgs checkout, so a real rebuild (evaluate, build, switch) is not available there without shipping a full source closure into the VM. (a) Measure `switch-to-configuration` between two prebuilt specialisations, named `nixos_switch` and described as such, and take the real `nixos-rebuild switch` number on the owner's desktop by hand (recommended); (b) build a heavier nixosTest that does a real offline rebuild; (c) drop the workload from CI and keep it desktop-only.
3. **K-STORE-3 attribution method.** (a) A linker map for the dist link and summing the input sections that come from the `libsqlite3-sys` archive: exact for the shipped binary, but it depends on zig's linker accepting a map flag through `cargo zigbuild` [G, unverified] (recommended if it works); (b) build two throwaway probe binaries, with and without `rusqlite`, and report the difference: simple and robust, but measures a different binary; (c) sum ELF symbol sizes under the `sqlite3.c` file symbol: no extra build, but relies on the binary staying unstripped. Also confirm "3 MB" means 3,000,000 bytes rather than 3 MiB.
4. **Where the K-STORE-1 sampler lives and who installs its timer.** (a) `trueroot-vmtest soak sample` from the package's `vmtest` output (`nix/package.nix:86-89`), with the timer in the owner's own NixOS config (recommended: no product surface change); (b) a `trueroot` subcommand and a module option, which makes self-measurement a product feature; (c) have the daemon write writer CPU and store size into `status.json`, which changes a shared surface. Also confirm the p95 definition: one-minute windows over the whole 14 days.
5. **How wide the scheduled matrix is.** (a) All six P7 workloads on `fedora` only, calibration workloads on every Lima leg, `nixos_switch` on nixos (recommended); (b) the full set on every leg, which multiplies runner time by five for kernels where only the calibration numbers are expected to differ [G]. Related: is Firefox on `fedora` (headless, distro package) acceptable as "cold Firefox start", or must it be the NixOS desktop build the owner actually runs?
6. **The two calibration workloads and where numbers are published.** `exec_storm` and `open_storm` are not in the P7 list; keep them (recommended, they are the low-noise per-operation figures and the self-test's workload) or hold strictly to the six. And: is a hand-updated `docs/benchmarks.md` plus CI artefacts enough (recommended), or should CI commit results or publish them somewhere public?

Not needing a decision, but named in Appendix A and not found as written: the row says W7 consumes "the Lima harness"; there is no separate Lima crate, the harness is `xtask/src/vmtest.rs` plus `vm/lima/*.yaml` and the guest binary `trueroot-vmtest` [V]. The NixOS leg is not Lima at all (`scenarios/mod.rs:30-34` [V]), which is why `nixos_switch` goes through `nix flake check` rather than `cargo xtask bench`. (As built it is `nix build .#bench-nixos`, a package and not a check, so the per-PR `nix flake check` does not run a benchmark.)

## Corrections found while planning and building

Where this section and the text above disagree, this section is right.

1. **The `Status` leaf test cannot use `Status::default()` alone** ("What is recorded for each `audit` run"). `PipelineStatus.ecs` is an `Option` and serialises as `null`, `tamper` and `last_tamper` are omitted when empty, and `PolicyStatus.objects` is skipped. The test fills the optional parts, classifies `null` leaves too, and destructures the structs exhaustively, so a new field is a compile error in the benchmark's test.
2. **"Sampled immediately before and after the timed region" needs a heartbeat wait.** `status.json` is rewritten once per heartbeat (1 s). The "after" snapshot is taken once `heartbeat_ns` has advanced twice past the end of the timed region.
3. **Fixtures live under `crates/trueroot-vmtest/`.** They are embedded with `include_str!`, and the Nix build sees only `Cargo.toml`, `Cargo.lock`, `.cargo`, `crates` and `xtask`.
4. **"Not stripped by the profile" (K-STORE-3) is checked, not assumed.** There is no `[profile.release]`; `cargo xtask size` prints what it found and reads the symbol table of the unstripped twin of the shipped link.
5. **A small ring buffer under `exec_storm` is not lossy** ("Tests", negative checks). With `ringbuf_bytes = 65536` and 20,000 execs the run lost nothing on fedora and on ubuntu2404-nolsm; the existing overflow scenario gets its overflow from `--test-pause-consumer-ms`, which an arm cannot pass. The `lossy` path is covered against fakes only. A VM check for it is still open, for the owner.
