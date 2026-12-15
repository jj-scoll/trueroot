# Fast feedback: a quicker VM suite

Reader: whoever plans and builds this (agent or person). Type: design. Out of
scope: CI runner hosting, the nixos cargo-deps cache, the merge process.

## Why

The owner wants trueroot to be easier to develop on, and the pain they named
is slow feedback, both on their machine (edit → VM scenario → result) and
in CI (push → green or red). Nearly all of that wait is the VM scenario
suite.

Measured on main run `46821373933` (fedora leg, all green):

- VM boot about 30 s; provisioning is negligible.
- 95 scenarios, run one after another, took 627 s.
- The 15 slowest took 46 % of it. `fim_offline_change_reported_at_start`
  alone took 75 s (30 s on debian12, 23 s on ubuntu2404).
- 16 scenarios take 10 s or more (298 s total); only 8 finish under 3 s.
- The sharding work (PR #16) sampled qemu CPU: each VM averages 0.5 cores.
  The scenarios wait far more than they compute.
- CI `check` job: test 117 s, clippy 64 s, cache restore plus disk free
  117 s. Queue before any job starts: about 8 min (not addressed here).

## Goals

1. Each Lima leg's CI `vmtest` step (wall time, end to end, as run with
   PR #16's `--shards 2` inside one runner) finishes in under 5 min, down
   from 10–16 min. Two shards of today's 627 s is about 5.2 min, so Part A
   must cut real time. Raising the shard count is allowed if the runner
   keeps up (no new matrix dimension).
2. A typical local check of a change, using `--changed` on one leg with a kept VM,
   finishes in under 1 min.
3. The suite proves exactly what it proves today: same scenarios, same
   assertions, same legs.

## Non-goals

- New CI infrastructure (self-hosted runner). The repo is public, so that
  needs its own security design; revisit after this lands if the queue
  still hurts.
- Faking the kernel or BPF layer for behavior tests.
- Changing the CI job layout (PR, main, nightly rulings of 2026-12-02).

## Anti-goals (a failure even if it is faster)

- A scenario that passes because a wait got shorter than the behavior it
  checks (flakes, or a timeout racing a real event). Negative scenarios
  ("X must NOT happen within T") keep a real window and say why.
- `--changed` skipping a scenario that a change could break. When the
  mapping is unsure, it runs the scenario.
- Scenarios moved to host tests that lose what the VM proved (anything
  touching BPF, LSM, kernel paths, real systemd, real filesystems).

## Approaches considered

1. **Faster VM suite** (chosen). Cut waits in the slow scenarios, select
   scenarios by diff, finish sharding. Helps both loops; no new
   infrastructure; each step measurable.
2. **Move tests out of VMs** behind a faked kernel/BPF layer. Biggest
   long-term ceiling, but trueroot's claims are kernel behavior, and this
   week's la57 and NixOS 6.18 failures only appeared on real kernels. A
   fake is a second system to keep honest. Rejected except the slice in
   Part C.
3. **Self-hosted CI runner.** Removes queue and keeps caches warm, but does
   nothing locally and the public repo makes it a security project.
   Deferred.

The owner asked "which do you think?" and the agent picked 1 plus the
Part C slice of 2. That pick is the agent's call, not an owner ruling.

## Design

### Part 0: measure first

Add per-scenario wall time to the runner output (`ok <name> (<ms> ms)`)
and to the xtask summary. Find out what every scenario pays as fixed cost
(daemon start, BPF load). Every scenario starts its own daemon, often
2–3 times, and the fedora log shows about 3 s of BPF verification per
start, so daemon start is likely about half of each leg (unmeasured). Record a
baseline table (scenario, leg, seconds) in the PR description. Every later
part reports against this table.

### Part A: cut the waits

For each scenario over 5 s in the baseline, in descending order:

- Replace fixed sleeps and "wait the full timeout to prove absence" with
  waiting on the event, file, or state that ends the scenario.
- Where the daemon has a real interval the scenario must outlast (rescan
  period, heartbeat timeout, FIM settle, AV dedup), make that
  interval an ordinary daemon config field and set it short in the
  scenario, instead of sleeping past the production value. Owner ruling
  2026-12-02: real config fields, not a test-only build feature, so the
  VMs test the binary that ships. Each field keeps its production
  default, gets a documented minimum (validated at load), and is listed
  in the config docs. Only root can write the config.
- Absence checks keep a window, set from the mechanism (for example two
  poll periods of the configured interval), with a comment saying so.
- If the fixed per-scenario cost from Part 0 is large (say ≥ 2 s × 95),
  consider sharing one daemon across scenarios that do not restart or
  break it. This is optional and only if Part 0 shows it pays.

### Part B: `--changed`

`cargo xtask vmtest --changed [<base>]` (default base `origin/main`) runs
only the scenarios a diff can affect:

- Each scenario module declares the source paths it covers (for example
  `fim.rs` covers `crates/trueroot/src/fim/**`).
- Any change in shared paths (`trueroot-ebpf`, `trueroot-common`, the
  daemon core, `vm/`, `trueroot-vmtest/src/ctx.rs`, `flake.*`, `Cargo.lock`)
  runs everything.
- A path no scenario claims runs everything. Over-running is fine,
  under-running is not.
- The selected list is printed before the run, with the reason for each.
- A unit test asserts every source file under `crates/` is claimed by at
  least one scenario module or by the run-everything list.

- Claims are per scenario module (coarse is fine: a `fim/` change reruns
  every scenario in `fim.rs`). A module's own file `scenarios/<m>.rs` is in
  its claim.
- Selection happens once, before sharding splits the list.

PR CI uses `--changed` on its one vm leg, fetching the base ref explicitly
(`git fetch --depth=1 origin main` or `fetch-depth: 0`). Main, nightly and
the nixosTest leg keep running everything; nixosTest gets no `--changed`.

### Part C: dropped (2026-12-02, after research)

Moving VM-free scenarios to host tests was planned here. None of the four
candidates qualifies: `bench_harness_*` need real daemons and BPF program
counts, `sigma_overload_counts_unevaluated` needs BPF exec events,
`av_repeat_hits_collapse` is triggered by the exec hook. Their pure logic
is already host-tested (`tests/bench_runner.rs`, `detect/mod.rs`,
`av/dedup.rs`). Moving them would drop what only the VM proves.

### Part D: land sharding

PR #16 (`--shards 2`) merges per the 2026-12-02 merge rule, after it
reports main-push timings. Parts A–C build on it.

## Constraints

- Starts after W1 (PR #11), W4 13b and PR #16 merge: they edit the same
  scenario files.
- Each part merges separately under the merge rule: the four local gates
  (`nix develop -c cargo fmt --check`, `nix develop -c cargo clippy
  --workspace -- -D warnings`, `nix develop -c cargo test --workspace`,
  `cargo xtask failure-table-check`), then `gh pr merge
  --match-head-commit`.
- Part A also runs every touched scenario on all five Lima legs and
  `nix flake check` (nixosTest) locally before merging. The four gates
  alone are not enough for Part A.
- The builder decides which sleeps are "must not happen" windows and which
  are lazy settles, and lists each changed wait in the PR with its kind
  and reason, so a reviewer can check them one by one.
- Success is reported with the measured table, per leg, end to end
  (vmtest step wall time), not scenario sums alone.

## Left to the builder

- Order inside Part A, and which intervals become configurable.
- The exact path-claim format for Part B.
- Whether the shared-daemon idea in Part A is worth doing.
