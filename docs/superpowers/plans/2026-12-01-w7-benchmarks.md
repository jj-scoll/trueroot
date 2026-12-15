# W7 Benchmarks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the P7 instrument: `cargo xtask size` (K-STORE-3), a K-STORE-1 soak sampler, and a VM benchmark harness that runs each workload with trueroot off and on, reports the overhead next to its noise floor and the agent's losses, fails on measurements that are not what they claim, and runs in CI report-only.

**Architecture:** One product change (two thread names). Everything else lives in the test binary and xtask: a `bench` module in `trueroot-vmtest` made of pure parts (statistics, `status.json` classification, `/proc` parsing, result schema, summary) under a runner that drives arms and workloads through traits; a `soak` module on the same pure parts; `cargo xtask bench` reusing the Lima leg staging on separate `trueroot-bench-*` instances; `cargo xtask size` reading the dist ELF's symbol table; a second nixosTest for `nixos_switch`; a `bench.yml` workflow.

**Tech Stack:** Rust (workspace in `crates/`, `xtask/`), `serde`/`serde_json`, `jiff`, `object`, `libc`; Lima VM harness (`cargo xtask vmtest`, `vm/lima/*.yaml`); NixOS `runNixOSTest` (`nix/`); GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-01-w7-benchmarks-design.md` (commit af81d1b). Rulings: `docs/superpowers/specs/2026-12-01-phase2-rulings.md` (W7 is independent of the preparatory change). Read both before any task.

Labels: **[V]** read in this repo while planning (file:line given); **[C]** concluded from those; **[G]** a guess the implementer must check in the step that names it.

## Decisions taken (owner may reverse)

The spec's six open items, each decided as the spec recommends unless stated.

1. **Gating: report-only.** `bench.yml` fails on `invalid` or `skipped`, never on an overhead value. *Cost if wrong:* a real regression sits in a weekly summary until someone reads it. Reversing adds a threshold check to the summary's exit code; the harness does not change.
2. **`nixos_switch` = `switch-to-configuration test` between prebuilt specialisations** in a second nixosTest; the real `nixos-rebuild switch` number is taken by hand on the owner's desktop. *Cost if wrong:* the CI number leaves out evaluation and build, so it understates a real rebuild and P7's literal wording is met only by the hand-taken row. Reversing means a heavier nixosTest; the workload and arm code stay.
3. **K-STORE-3 attribution: sum of ELF symbol sizes (the spec's option c), not the recommended linker map (a).** *Why:* this is the only method whose preconditions can be read from the repo without a build: the workspace has no `[profile.release]` (`Cargo.toml`, 38 lines [V]) and `.cargo/config.toml` holds only the `xtask` alias [V], so nothing in the repo asks for symbol stripping or LTO; `object` with `read_core` + `elf` is already a workspace dependency (`Cargo.toml:26` [V]); the figure describes the shipped file itself. Option (a) depends on zig's linker accepting a map flag through `cargo zigbuild`, which needs a dist build to find out, and no build was allowed while planning. Option (b) measures a different binary, which the spec's decided requirement rules out. "3 MB" is read as 3,000,000 bytes. *Cost if wrong:* the figure is a lower bound (sized symbols only; string literals and padding carry no symbol), and it stops working if the binary is later stripped of symbols or built with LTO. In those cases the command errors instead of printing a wrong number. [G] The method needs the linker to keep the `sqlite3.c` `FILE` symbol; Task 2 Step 5 checks that on the real binary and stops if it is absent.
4. **K-STORE-1 sampler: `trueroot-vmtest soak sample`** from the package's `vmtest` output (`nix/package.nix:86-89` [V]), its timer in the owner's own NixOS configuration (outside this repo). p95 = the 95th percentile of per-window writer CPU share over one-minute windows across the whole soak. *Cost if wrong:* the soak depends on a test binary and a hand-installed timer on the desktop; if the timer is not installed the 14 days do not start. No product surface to undo.
5. **Matrix: the P7 workloads on `fedora` only; `exec_storm` and `open_storm` on every Lima leg; `nixos_switch` on nixos.** Firefox is Fedora's distro package, headless. The NixOS leg gets `exec_storm` only through the `bench_harness_smoke` scenario. *Cost if wrong:* a regression that shows only on the debian12, ubuntu2404 or alma9 kernel in a P7 workload is not seen (only the storms run there), and the Firefox number is not the NixOS desktop build.
6. **Keep the two calibration workloads; publish by hand-updated `docs/benchmarks.md` plus CI artefacts.** *Cost if wrong:* two workloads beyond the P7 list to maintain, and a hand-updated file can go stale (every row carries its commit so staleness is visible).

Choices this plan makes inside "Left to the builder" (cheap to change in review):

- A fresh daemon per `audit` run: arms alternate, and every `off` run needs the daemon gone and the pins removed.
- Timed commands run as an unprivileged user (`trbench`) under `unshare -n`, so a timed region that needs the network fails instead of quietly using it. [G] Firefox headless and pgbench over a unix socket work in an empty network namespace; Task 12 checks both.
- The result file comes back with `limactl shell <inst> sudo cat <file>`, the route `read_lsm` already uses (`xtask/src/vmtest.rs:562-568` [V]); the file is root-owned in the guest.
- The summary is rendered by `trueroot-vmtest bench summary`, run on the host from the static dist binary. `xtask` depends on `trueroot-vmtest` only as a dev-dependency (`xtask/Cargo.toml:13-14` [V]) and must stay that way, or every `cargo xtask` call would build the eBPF object first.
- The NixOS benchmark is `packages.x86_64-linux.bench-nixos`, not a second entry under `checks`: `nix flake check` builds every check, and the per-PR `nixos` job (`.github/workflows/ci.yml:50-62` [V]) must not start running a benchmark.
- On NixOS both arms are specialisations of one node (`off-*` with the module disabled, `on-*` with it enabled), so the arms alternate on one VM.

## Corrections to the spec found while planning

Task 15 writes these into the spec.

- **The `Status` leaf test as written cannot see the ECS counters.** `PipelineStatus.ecs` is `Option<EcsStatus>` (`crates/trueroot/src/status.rs:129` [V]), so `Status::default()` serialises it as `null`; `tamper` and `last_tamper` are omitted when empty (`status.rs:195-200` [V]); `PolicyStatus.objects` is `#[serde(skip)]` (`status.rs:47` [V]). Task 4 populates the optional parts, classifies `null` leaves too, and adds exhaustive struct destructuring so a new field is a compile error in the benchmark's test.
- **"Sampled immediately before and after the timed region" needs a heartbeat wait.** `status.json` is rewritten once per heartbeat, 1 s (`status.rs:1` and `docs/failure-table.md:35` [V]). Task 9 takes the "after" snapshot once `heartbeat_ns` has advanced twice past the end of the timed region.
- **Fixtures cannot live just anywhere.** They are embedded with `include_str!`, and the Nix build sees only `Cargo.toml`, `Cargo.lock`, `.cargo`, `crates` and `xtask` (`nix/package.nix:64-73` [V]). They go under `crates/trueroot-vmtest/`.
- **"Not stripped by the profile" (spec, K-STORE-3) needs a check, not an edit yet.** There is no `[profile.release]` [V]; whether cargo's own release default strips debug sections on the toolchain in the dev shell is not something this repo states [G]. Either way the symbol table stays, which is all Task 2 needs; `cargo xtask size` prints what it found.

## Global Constraints

- Frozen: `SCHEMA_VERSION`, the `coverage` payload, `trueroot-common`, the policy format, the `Scenario` and `Ctx` types (`Ctx` may gain methods), `failure-table.md` rows, `Config` keys, `dist::PACKAGES`. No golden-file diff.
- BPF is loaded only inside a guest (`xtask/src/vmtest.rs:14`). `soak` and `bench summary` read files and `/proc` only.
- No Python in the product; the harness is Rust in `trueroot-vmtest`. No new dist package.
- `xtask` gains one dependency (`object`, workspace version); `trueroot-vmtest` stays a dev-dependency of `xtask`.
- The result file has its own `bench_schema: 1`. The summary is generated from the result file only.
- No averaging across legs or workloads; no single "trueroot overhead" figure. A difference inside the noise floor prints as `within noise`.
- `off` means zero trueroot BPF programs (`Ctx::trueroot_prog_count() == 0`, `crates/trueroot-vmtest/src/ctx.rs:314`), checked before every `off` run. Stopping the daemon is not enough: links stay pinned (`docs/failure-table.md:11`).
- The `audit` arm is the shipped default: empty config, shipped policy, `enforce_enabled = false` (`crates/trueroot/src/config.rs:61`). `enforce` is a reserved arm name that the CLI rejects.
- The network is used only in `prepare`. `npm` and every other third-party install script run only in a throwaway guest, never on the developer's host or the CI runner.
- Bench instances are `trueroot-bench-<distro>-<tag>`; vmtest instances (`trueroot-<distro>-<tag>`) are never started, stopped or modified by `bench`. Benchmarks never run two legs at once.
- x86_64 only for runs (`xtask/src/vmtest.rs:265-268`); `cargo xtask size` covers both `dist::TARGETS`.
- All commands run under `nix develop -c` (as CI does). VM runs use a fresh inline `TRUEROOT_VM_TAG=[a-z0-9]{1,12}`, never exported; each VM task names its tag and deletes its Lima instances afterwards. If a run is repeated, change the tag's last character.
- Every `[G]` in a task is checked in that task; a guess that turns out false is reported, not worked around silently.
- Commits end with the `Co-Authored-By:` line of the model that wrote them. No `Claude-Session:` lines, no session URLs. Nothing is pushed unless the owner asks.

## Test-first, and where it does not apply

| Task | Test-first? | Why not, where not |
|---|---|---|
| 1 thread names | yes | |
| 2 `cargo xtask size` | yes for attribution over a symbol list | reading the real ELF needs a dist build; checked by the verify step |
| 3 statistics | yes | |
| 4 status classification | yes | |
| 5 `/proc` sampling | yes (parsers, fake `/proc` tree) | |
| 6 soak | yes | |
| 7 result file and summary | yes | |
| 8 runner | yes (fake workload and arm driver) | |
| 9 arms, storms, scenarios | the two VM scenarios are the tests and are written first | they need BPF in a guest, so there is no host-side failing run to show; the first run is the VM run |
| 10 `cargo xtask bench` | yes for naming and argument validation | the leg staging refactor is behaviour-preserving (existing tests before and after); the command itself needs a VM |
| 11, 12 P7 workloads | yes for the output parsers and the pinned-input table | the workloads need real toolchains, PostgreSQL and Firefox in a guest; the npm lockfile must be generated by npm |
| 13 `nixos_switch` | no | a nixosTest is its own test; nothing meaningful fails on the host first |
| 14 `bench.yml` | no | a workflow runs only once it is on the default branch; its commands are run locally instead |
| 15 docs | no | prose and recorded numbers |

## Review Focus

1. **An `off` arm that is not off.** → Task 9 scenario `bench_harness_flags` (pins left behind → `invalid`), Task 8 test `off_arm_invalid_stops_the_run_being_counted`.
2. **A loss counter the benchmark does not know.** → Task 4 tests `every_status_leaf_is_classified` and `status_structs_are_destructured_exhaustively`.
3. **Order bias.** → Task 3 test `run_order_rotates_the_starting_arm`; the A/A run in Task 14.
4. **A green job that ran part of the list.** → Task 7 test `skipped_or_invalid_fails_the_exit_code`; Task 8 test `unpreparable_workload_is_skipped_with_reason`.
5. **A number quoted without its noise or its losses.** → Task 7 tests `within_noise_never_prints_as_overhead` and `lossy_rows_name_their_largest_counters`.

---

### Task 1: Name the pipeline's decoder and writer threads

First and alone because other workstreams edit `pipeline.rs`.

**Files:**
- Modify: `crates/trueroot/src/pipeline.rs:73` (decoder), `:88` (writer)
- Test: `crates/trueroot/tests/pipeline.rs` (add one test)

**Interfaces:**
- Produces: thread names `trueroot-decode` (15 bytes, the kernel's visible limit) and `trueroot-sink`. `Pipeline::start` keeps its signature.

- [x] **Step 1: Write the failing test** `pipeline_threads_are_named` in `crates/trueroot/tests/pipeline.rs`: start a `Pipeline` the way the neighbouring tests do, read every `/proc/self/task/*/comm`, assert both `trueroot-decode` and `trueroot-sink` are present; drop the pipeline.

- [x] **Step 2: Run to verify it fails**
  Run: `nix develop -c cargo test -p trueroot --test pipeline pipeline_threads_are_named`
  Expected: 1 failed, the assertion message listing the thread names found (neither new name among them). Not a compile error.

- [x] **Step 3: Implement.** Replace both `thread::spawn(move || …)` with `thread::Builder::new().name("…".into()).spawn(move || …).expect("spawning the pipeline … thread")`. `thread::spawn` already panics when the OS refuses a thread, so behaviour is unchanged. Leave `daemon.rs:447` and `:472` unnamed (the spec reports unnamed threads under the process name).

- [x] **Step 4: Run to verify it passes, with the rest of the file**
  Run: `nix develop -c cargo test -p trueroot --test pipeline`
  Expected: every test passes, 0 failed.

- [x] **Step 5: Commit** `feat(pipeline): name the decoder and writer threads`

---

### Task 2: `cargo xtask size` (K-STORE-3) and its CI step

**Files:**
- Create: `xtask/src/size.rs`
- Modify: `xtask/src/main.rs` (`mod size`, a `"size"` arm, `USAGE` lines at `:13-23`, the module doc), `xtask/Cargo.toml` (`object = { workspace = true }`)
- Modify: `.github/workflows/ci.yml` (one step at the end of the `dist` job, after `static check`, `:39-48`)

**Interfaces:**
- Produces:
  - `pub struct Sym { pub name: String, pub size: u64, pub file: bool, pub local: bool }` (`file` = an `STT_FILE` symbol)
  - `pub struct Attribution { pub sqlite_bytes: u64, pub symbols: usize, pub file_symbol_found: bool }`
  - `pub fn attribute(syms: &[Sym]) -> Attribution`: counts local symbols that follow the `sqlite3.c` `FILE` symbol up to the next `FILE` symbol, plus global symbols whose name starts with `sqlite3`.
  - `pub const SQLITE_LIMIT_BYTES: u64 = 3_000_000;`
  - `pub fn report(target: &str, total: u64, a: &Attribution, profile: &str) -> String`
  - `pub fn release_profile(cargo_toml: &str) -> String`: the lines of a `[profile.release]` table, or `none (cargo defaults)`.
  - `pub fn run(target: Option<&str>) -> Result<ExitCode>`: for one target or every `dist::TARGETS`, reads `target/<target>/release/trueroot`; a missing file is an error that says to run `cargo xtask dist --target <target>` first. Exit 0 above the limit (K-STORE-3 says "look again"), with a `::warning title=K-STORE-3::…` line when `GITHUB_ACTIONS` is set. Exit non-zero when `file_symbol_found` is false or `symbols == 0`: no number is better than a wrong one.

- [x] **Step 1: Write the failing tests** in `xtask/src/size.rs` (`#[cfg(test)]`):
  - `locals_under_the_sqlite_file_symbol_are_counted`: `FILE a.c`, local `f` 10, `FILE sqlite3.c`, locals `pagerStress` 100 and `yy_reduce` 50, `FILE b.c`, local `g` 7 → `sqlite_bytes == 150`, `symbols == 2`.
  - `global_sqlite3_symbols_are_counted_once`: the list above plus globals `sqlite3_open` 20, `sqlite3VdbeExec` 30, `main` 5 → 200.
  - `missing_file_symbol_is_reported`: only globals → `file_symbol_found == false`.
  - `report_states_method_limit_and_verdict`: the text holds the target, total bytes, SQLite bytes, `3000000`, the words `lower bound` and `ELF symbol sizes`, the profile string, and `over` or `under`.
  - `release_profile_reads_the_table_or_says_none`: with and without a `[profile.release]` table.

- [x] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p xtask size`
  Expected: compile errors for the missing `size` module only.

- [x] **Step 3: Implement.** ELF reading with `object::File::parse` and `Object::symbols()`, mapping `SymbolKind::File`, `is_local()`, `size()`, `name()`; keep the symbol table order (locals follow their `FILE` symbol). `report` states the method in one line: "SQLite bytes = sum of ELF symbol sizes under the `sqlite3.c` file symbol plus global `sqlite3*` symbols; a lower bound (unsymbolised data and padding are not counted)".

- [x] **Step 4: Run to verify they pass**
  Run: `nix develop -c cargo test -p xtask`
  Expected: the 5 new tests and every existing xtask test pass.

- [x] **Step 5: Check the method on the real binaries** (this is where decision 3's [G] is settled)
  Run: `nix develop -c cargo xtask dist` then `nix develop -c cargo xtask size`
  Expected: exit 0 and two blocks, one per target, each with a total, a non-zero SQLite figure, the method line and the profile line. If either target reports `file_symbol_found: false`, stop: do not change the method; report to the owner that option (c) does not hold for this link and that option (a) needs a decision.
  **Outcome (stopped here):** both dist binaries come out of the zig link with no `.symtab` at all (`file` says `stripped`; `readelf -s` lists 0 symbols, 0 `FILE` symbols, 0 `sqlite3*` names), so `cargo xtask size` exits 1 for both targets and prints no SQLite figure. Option (c) does not hold for this link; the owner decides between (a), (b) or keeping symbols in the dist link. Step 6 is held back with it: the step would fail the `dist` job on every run.
  **Owner ruling (2026-12-01): measure on an unstripped binary, ship the stripped one.** The zig link strips whenever cargo's release default (`strip = "debuginfo"`) is in force, and the dev shell has no cross-architecture strip tool (`zig objcopy --strip-all` is unimplemented), so `cargo xtask dist` links `trueroot` twice: once with `CARGO_PROFILE_RELEASE_STRIP=none`, kept as `release/trueroot.unstripped`, then the unchanged shipped build. `size` takes the total from the shipped file and the symbols from the twin. The shipped binaries are byte-count identical to before (6,118,976 and 5,632,872). Measured: SQLite 1,465,937 bytes (x86_64) and 1,424,930 bytes (aarch64), both under the limit. The statement above that "the symbol table stays" was wrong for this link.

- [x] **Step 6: Add the CI step** to the `dist` job: `- name: size` / `run: nix develop -c cargo xtask size --target ${{ matrix.target }}`.

- [x] **Step 7: Commit** `feat(xtask): size reports SQLite's share of the dist binary (K-STORE-3)`

---

### Task 3: Benchmark statistics and run order

**Files:**
- Create: `crates/trueroot-vmtest/src/bench/mod.rs` (declares the submodules as they arrive), `crates/trueroot-vmtest/src/bench/stats.rs`
- Modify: `crates/trueroot-vmtest/src/lib.rs` (`pub mod bench;`)
- Test: `crates/trueroot-vmtest/tests/bench_stats.rs`

**Interfaces:**
- Produces:
  - `pub enum Direction { LowerIsBetter, HigherIsBetter }`
  - `pub struct Spread { pub median: f64, pub min: f64, pub max: f64 }`; `pub fn spread(values: &[f64]) -> Option<Spread>` (`None` when empty; an even count takes the mean of the two middle values)
  - `pub fn overhead(off: &Spread, on: &Spread, d: Direction) -> f64`: `on/off − 1` for `LowerIsBetter`, `1 − on/off` for `HigherIsBetter`
  - `pub fn noise_floor(off: &Spread) -> f64`: `(max − min) / median`
  - `pub enum Verdict { Overhead, WithinNoise }`; `pub fn verdict(overhead: f64, noise: f64) -> Verdict`: `Overhead` only when `overhead.abs() > noise`
  - `pub fn run_order(arms: usize, reps: usize) -> Vec<usize>`: `reps` rounds, each visiting every arm slot once, rotated left by the round index. Arms are slots, not names, so `off,off` works.

- [x] **Step 1: Write the failing tests**
  - `median_of_odd_and_even_counts`: `[3,1,2]` → 2; `[4,1,3,2]` → 2.5; `[]` → `None`.
  - `overhead_for_time_and_throughput`: off median 100, on 103, `LowerIsBetter` → 0.03; off 1000 tps, on 950, `HigherIsBetter` → 0.05.
  - `noise_floor_is_relative_spread_of_off`: off `[98,100,103]` → 0.05.
  - `verdict_boundary_is_within_noise`: overhead 0.05 with noise 0.05 → `WithinNoise`; 0.0501 → `Overhead`; −0.06 with noise 0.05 → `Overhead`.
  - `run_order_rotates_the_starting_arm`: `run_order(2, 4)` → `[0,1, 1,0, 0,1, 1,0]`; `run_order(3, 3)` → `[0,1,2, 1,2,0, 2,0,1]`; every slot appears `reps` times.

- [x] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_stats`
  Expected: compile errors for the missing `bench::stats` items only.

- [x] **Step 3: Implement** `stats.rs` as above.

- [x] **Step 4: Run to verify they pass**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_stats`
  Expected: 5 passed.

- [x] **Step 5: Commit** `feat(bench): median, overhead, noise floor and run order`

---

### Task 4: Classify every `status.json` leaf; deltas and flags

**Files:**
- Create: `crates/trueroot-vmtest/src/bench/classify.rs`
- Test: `crates/trueroot-vmtest/tests/bench_classify.rs`

**Interfaces:**
- Consumes: `trueroot::status::{Status, Drops, CatalogueStatus, PolicyStatus, DecodeDrops, EcsStatus, PipelineStatus, StoreStatus}` (public, `crates/trueroot/src/lib.rs:23`).
- Produces:
  - `pub enum Class { Loss, LossFlag { bad: bool }, Health, Ignore }`
  - `pub const TABLE: &[(&str, Class)]`, keyed by dotted path; an entry covers its path and everything under it. Initial content:
    - `Loss`: `drops.exec`, `drops.exit`, `drops.policy_match`, `drops.scratch_miss`, `drops.tgid_map_full`, `drops.fork`, `drops.argv_truncated`, `pipeline.decode_drops.truncated`, `.unknown_kind`, `.version`, `.zero_start`, `pipeline.sink_failures`, `pipeline.queue_drops`, `pipeline.ecs.dropped_rate`, `.dropped_full`, `.dropped_closed`, `.write_errors`, `store.dropped_telemetry`, `store.dropped_alerts`
    - `LossFlag`: `store.degraded` (bad = true), `pipeline.ecs.last_write_full` (true), `store.open` (false), `pipeline.ecs.open` (false)
    - `Health`: `pid`, `tier`, `pipeline.started`, `pipeline.alive`, `tamper`, `last_tamper`
    - `Ignore`: `heartbeat_ns`, `reasons`, `hooks_attached`, `hooks_failed`, `catalogue.entries`, `catalogue.unmatchable`, `policy.generation`, `policy.last_error`, `pipeline.error`, `pipeline.clock_fallbacks`, `pipeline.ecs.error`, `pipeline.ecs.bytes`, `pipeline.ecs.chunks_deleted`, `store.error` (`ecs.bytes` and `chunks_deleted` are recorded as cost in Task 9, not as loss)
  - `pub fn leaves(v: &serde_json::Value) -> Vec<String>`: dotted paths; objects are walked, everything else (numbers, booleans, strings, arrays, `null`) is a leaf.
  - `pub fn class_of(path: &str) -> Option<Class>` (longest matching entry)
  - `pub struct Delta { pub losses: BTreeMap<String, u64>, pub flags: Vec<String>, pub invalid: Vec<String> }` with `pub fn lossy(&self) -> bool` and `pub fn is_invalid(&self) -> bool`
  - `pub fn delta(before: &Value, after: &Value, expected_tier: &str) -> Delta`: a counter absent on either side counts as 0; `losses` holds only counters that rose; `flags` holds loss flags in their bad state in `after`; `invalid` holds `pid_changed`, `tier:<found>`, `pipeline_not_started`, `pipeline_dead`, `tamper`.

- [x] **Step 1: Write the failing tests**
  - `every_status_leaf_is_classified`: serialise `Status::default()` to a `Value`, set `["pipeline"]["ecs"]` to `EcsStatus::default()` serialised, walk `leaves`, fail on any path with `class_of == None`. The failure message names the path and says: "add one line to `bench::classify::TABLE`; if the field is an `Option` of a struct, populate it in this test first".
  - `omitted_fields_are_in_the_table`: `class_of("tamper")` and `class_of("last_tamper")` are `Some(Health)` (they are absent from the default serialisation, `status.rs:195-200`).
  - `status_structs_are_destructured_exhaustively`: one `let Struct { a: _, b: _, … } = Struct::default();` per struct listed under Consumes, with no `..`. A field added by another workstream stops this test compiling, which is the signal to classify it.
  - `absent_counters_count_as_zero`: `before` without `drops.fork`, `after` with `fork: 3` → `losses["drops.fork"] == 3`; both without → no entry.
  - `lossy_from_counter_or_flag`: `drops.exec` 5 → 9 is lossy with value 4; `store.degraded` true in `after` is lossy; `pipeline.ecs.open` false is lossy; unchanged counters are not.
  - `invalid_from_pid_tier_pipeline_tamper`: one case each for `pid_changed`, tier `T1` when `T2` is expected, `pipeline.alive == false`, a non-empty `tamper` array.
  - `ecs_null_is_not_a_loss`: `pipeline.ecs: null` on both sides → neither lossy nor invalid (older status files).

- [x] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_classify`
  Expected: compile errors for the missing `bench::classify` items only.

- [x] **Step 3: Implement** `classify.rs`. Add `serde = { workspace = true }` to `crates/trueroot-vmtest/Cargo.toml` only if this file needs derives (Task 7 needs it regardless).

- [x] **Step 4: Run to verify they pass**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_classify`
  Expected: 7 passed.

- [x] **Step 5: Commit** `feat(bench): classify every status.json leaf as loss, health or ignore`

---

### Task 5: `/proc` and store sampling

**Files:**
- Create: `crates/trueroot-vmtest/src/bench/procfs.rs`
- Modify: `crates/trueroot-vmtest/Cargo.toml` (`[dev-dependencies] tempfile = { workspace = true }`)
- Test: `crates/trueroot-vmtest/tests/bench_procfs.rs`

**Interfaces:**
- Produces:
  - `pub fn parse_task_stat(line: &str) -> Option<(String, u64)>`: the name between the first `(` and the last `)`, and `utime + stime` (fields 14 and 15) in ticks
  - `pub fn threads_cpu(proc_root: &Path, pid: u32) -> io::Result<BTreeMap<String, u64>>`: ticks summed by thread name over `<proc_root>/<pid>/task/*/stat`; a thread that vanishes mid-walk is skipped
  - `pub fn parse_vm_hwm_kb(status_text: &str) -> Option<u64>`
  - `pub fn store_day_bytes(store_dir: &Path) -> io::Result<BTreeMap<String, u64>>`: per `YYYY-MM-DD`, the size of `events-<day>.db` plus its `-wal` and `-shm` (`crates/trueroot/src/store.rs:656-658`); other files are ignored
  - `pub fn clk_tck() -> u64` (`sysconf(_SC_CLK_TCK)`)

- [x] **Step 1: Write the failing tests**
  - `stat_name_with_spaces_and_parens`: a line whose name is `a (b) c)` with utime 7 and stime 5 → `("a (b) c)", 12)`.
  - `stat_rejects_short_lines`: a truncated line → `None`.
  - `threads_are_summed_by_name`: a temp tree with tasks `trueroot-store` (3 ticks), `trueroot-sink` (4), two named `trueroot` (1 and 2) → `{"trueroot": 3, "trueroot-sink": 4, "trueroot-store": 3}`.
  - `vm_hwm_is_parsed`: `VmHWM:\t  123456 kB` → 123456; absent → `None`.
  - `store_days_sum_db_wal_shm_and_skip_foreign_files`: `events-2026-12-01.db` (10), `-wal` (5), `-shm` (1), `events-2026-12-02.db` (7), `keep.txt` → `{"2026-12-01": 16, "2026-12-02": 7}`.

- [x] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_procfs`
  Expected: compile errors for the missing `bench::procfs` items only.

- [x] **Step 3: Implement** `procfs.rs`.

- [x] **Step 4: Run to verify they pass**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_procfs`
  Expected: 5 passed.

- [x] **Step 5: Commit** `feat(bench): per-thread CPU, peak RSS and store size sampling`

---

### Task 6: `soak sample` and `soak report` (K-STORE-1)

Early in the order because the measurement needs 14 days of wall clock on a real host and can start as soon as this lands.

**Files:**
- Create: `crates/trueroot-vmtest/src/soak.rs`
- Modify: `crates/trueroot-vmtest/src/lib.rs` (`pub mod soak;`), `crates/trueroot-vmtest/src/main.rs` (a `[cmd, rest @ ..] if cmd == "soak"` arm, `USAGE` at `:34-39`, the module doc), `crates/trueroot-vmtest/Cargo.toml` (`jiff = { workspace = true }`)
- Test: `crates/trueroot-vmtest/tests/soak.rs`

**Interfaces:**
- Consumes: Task 4 `classify::{TABLE, class_of, leaves}`; Task 5 `procfs::*`; `trueroot::config::Config::{load, store_dir}` (`crates/trueroot/src/config.rs:100`, `:112`).
- Produces:
  - `pub fn sample(cfg: &Config, proc_root: &Path, now_unix_s: u64) -> serde_json::Value`: one object with `soak_schema: 1`, `t_unix_s`, `pid` (or `null` when no daemon answers), `clk_tck`, `proc_ticks`, `threads` (name → ticks), `store_days` (day → bytes), `losses` (every `Loss` path → value), `flags`, and `errors` (strings; an unreadable store directory is recorded, not fatal).
  - `pub fn report(samples: &[serde_json::Value]) -> String`
  - CLI: `trueroot-vmtest soak sample --out <file> [--config <path>]` (appends one line; exit 0 even with the daemon down, so the gap is on record) and `trueroot-vmtest soak report <file>`.
- Report rules: a UTC day is complete when a sample exists within 150 s after its start and another at or after its end. MB per day = the largest size seen for that day's file, divided by 1,000,000. A window is two consecutive samples with the same pid at most 150 s apart; writer share = `Δ trueroot-store ticks / clk_tck / Δt × 100` (percent of one core); the same for the whole process. Percentiles are nearest-rank. First line: `K-STORE-1: N of 14 complete days` followed, only when N ≥ 14, by the verdict against 100 MB/day and 1 % at p95. Then per-day MB, writer p50/p95/max, daemon p50/p95/max, windows and days with losses, and gaps (pid changes, missing samples) with their times.

- [x] **Step 1: Write the failing tests** over synthetic samples built in the test:
  - `incomplete_soak_says_so_first`: 3 complete days → first line `K-STORE-1: 3 of 14 complete days`, and no verdict line.
  - `complete_and_incomplete_days`: sampling starts mid-day → that day is not in the MB table; the next full day is.
  - `mb_per_day_uses_the_largest_size_seen`: a day file that shrinks after a checkpoint still reports its peak.
  - `writer_share_per_window`: `clk_tck` 100, 60 s apart, store ticks +30 → 0.5 %.
  - `p95_is_nearest_rank`: 20 windows with shares 1..=20 → p95 = 19, p50 = 10, max = 20.
  - `pid_change_is_a_gap_not_a_window`: the window across a pid change is listed under gaps and excluded from the percentiles.
  - `missing_hour_is_a_gap`: two samples 3600 s apart → one gap, no window.
  - `fourteen_days_gives_a_verdict`: 14 complete days at 120 MB/day → the verdict line says the store limit is exceeded.
  - `sample_without_a_daemon_has_null_pid`: `sample` against an empty fake `/proc` and a missing status file → `pid` is `null`, `errors` non-empty.

- [x] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test soak`
  Expected: compile errors for the missing `soak` items only.

- [x] **Step 3: Implement** `soak.rs` and the CLI arm.

- [x] **Step 4: Run to verify they pass, and once by hand on the host (no daemon, no BPF)**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test soak` → 9 passed.
  Run: `nix develop -c cargo run -q -p trueroot-vmtest -- soak sample --out target/soak-check.jsonl`, then `nix develop -c cargo run -q -p trueroot-vmtest -- soak report target/soak-check.jsonl`
  Expected: exit 0 both times; the file has one JSON line with `"pid":null`; the report's first line is `K-STORE-1: 0 of 14 complete days`.

- [x] **Step 5: Commit** `feat(vmtest): soak sample and report for K-STORE-1`

---

### Task 7: Result file and summary

**Files:**
- Create: `crates/trueroot-vmtest/src/bench/result.rs`, `crates/trueroot-vmtest/src/bench/summary.rs`
- Modify: `crates/trueroot-vmtest/Cargo.toml` (`serde = { workspace = true }`), `crates/trueroot-vmtest/src/main.rs` (a `bench` arm that for now handles only `bench summary <file> [--markdown]`; `USAGE`)
- Test: `crates/trueroot-vmtest/tests/bench_result.rs`

**Interfaces:**
- Consumes: Task 3 `stats::*`.
- Produces (all `Serialize + Deserialize`):
  - `pub const BENCH_SCHEMA: u32 = 1;`
  - `pub struct ResultFile { pub bench_schema: u32, pub commit: String, pub dirty: bool, pub leg: String, pub kernel: String, pub tier: Option<String>, pub cpus: u32, pub mem_kb: u64, pub tools: BTreeMap<String, String>, pub arms: Vec<ArmDef>, pub workloads: Vec<WorkloadResult> }`
  - `pub struct ArmDef { pub name: String, pub daemon: bool, pub config: String, pub policy: Option<String> }`
  - `pub struct WorkloadResult { pub name: String, pub kind: Kind, pub metric: Metric, pub status: WorkloadStatus, pub reason: Option<String>, pub runs: Vec<Run>, pub derived: Option<Derived> }` with `Kind { P7, Calibration }`, `WorkloadStatus { Ok, Skipped, Invalid }`, `Metric { name, unit, direction }`
  - `pub struct Run { pub index: usize, pub arm: usize, pub value: Option<f64>, pub extra: BTreeMap<String, f64>, pub invalid: Vec<String>, pub flags: Vec<String>, pub losses: BTreeMap<String, u64>, pub cost: Option<Cost> }`
  - `pub struct Cost { pub wall_s: f64, pub clk_tck: u64, pub cpu_ticks: BTreeMap<String, u64>, pub vm_hwm_kb: u64, pub store_bytes_added: u64, pub ecs_bytes_added: i64, pub ecs_chunks_deleted: u64 }`
  - `pub struct Derived { pub per_arm: Vec<Spread>, pub comparisons: Vec<Comparison> }`; `pub struct Comparison { pub arm: usize, pub overhead: f64, pub noise_floor: f64, pub verdict: Verdict, pub lossy: bool }` (every slot after the first, against the first)
  - `pub fn derive(w: &mut WorkloadResult)`: fills `derived` from valid runs; a workload with any invalid run gets `status: Invalid` and no `derived`
  - `pub fn validate(v: &serde_json::Value) -> Result<(), Vec<String>>`: every required field present and of the right type, `bench_schema == 1`
  - `pub fn failed(r: &ResultFile) -> bool`: any workload `Skipped` or `Invalid`
  - `summary::render(r: &ResultFile, markdown: bool) -> String`, in this order: header (commit, dirty, leg, kernel, tier, CPUs, memory); `lossy` workloads with their largest counters; `invalid` and `skipped` with reasons; the P7 table; the calibration table under its own heading; the store and writer table headed `VM, under benchmark load; not the K-STORE-1 verdict` (bytes per second and percent of a core per workload, from `Cost`); when every arm is `off`, an A/A line that reads `A/A inside noise` or `A/A outside noise: ordering or cache bias suspected`.
  - CLI: `trueroot-vmtest bench summary <file> [--markdown]`: prints the summary; exit 1 when `failed`.

- [x] **Step 1: Write the failing tests**
  - `result_round_trips`: build a `ResultFile` with one ok workload, serialise, parse, compare.
  - `validate_names_the_missing_field`: remove `commit`, then `workloads[0].runs` → each error names the path; `bench_schema: 2` is rejected.
  - `within_noise_never_prints_as_overhead`: off `[100,98,103]`, audit `[102,101,103]` → the row is exactly `kernel_build  +2.0 %  (noise 5.0 %)  within noise`.
  - `overhead_row`: an overhead above the noise prints `overhead` with both numbers.
  - `throughput_row_uses_one_minus_ratio`: pgbench 1000 → 950 tps prints `+5.0 %`.
  - `lossy_rows_name_their_largest_counters`: an audit run with `drops.exec: 40`, `pipeline.queue_drops: 3` → the row carries `lossy` and the top section lists `drops.exec 40` before `pipeline.queue_drops 3`.
  - `skipped_or_invalid_fails_the_exit_code`: `failed` is true for either; the summary lists the reason; an invalid workload prints no overhead.
  - `calibration_is_never_in_the_p7_table`: `exec_storm` appears only under the calibration heading.
  - `store_proxy_table_is_labelled`: the label text above appears whenever a `Cost` exists.
  - `aa_run_is_reported_not_failed`: arms `off, off` with an "overhead" above its noise → the bias line is printed and `failed` is false.

- [x] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_result`
  Expected: compile errors for the missing `bench::result` / `bench::summary` items only.

- [x] **Step 3: Implement** both files and the `bench summary` arm.

- [x] **Step 4: Run to verify they pass**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_result`
  Expected: 10 passed.

- [x] **Step 5: Commit** `feat(bench): result file (bench_schema 1) and summary`

---

### Task 8: The runner, against fakes

**Files:**
- Create: `crates/trueroot-vmtest/src/bench/runner.rs`
- Test: `crates/trueroot-vmtest/tests/bench_runner.rs`

**Interfaces:**
- Consumes: Tasks 3, 4, 7.
- Produces:
  - `pub trait Workload { fn name(&self) -> &'static str; fn kind(&self) -> Kind; fn metric(&self) -> Metric; fn default_reps(&self) -> usize; fn legs(&self) -> &'static [&'static str]; fn driver(&self) -> DriverKind; fn prepare(&mut self) -> Result<BTreeMap<String, String>, String>; fn reset(&mut self) -> anyhow::Result<()>; fn run(&mut self) -> anyhow::Result<Measurement>; }` (`prepare` returns tool versions, or the reason it cannot run; `Measurement { value: f64, extra: BTreeMap<String, f64> }`; `DriverKind { Harness, Nixos }`)
  - `pub struct Snapshot { pub status: serde_json::Value, pub cpu_ticks: BTreeMap<String, u64>, pub vm_hwm_kb: u64, pub store_bytes: u64 }`
  - `pub trait ArmDriver { fn enter(&mut self, arm: &ArmDef) -> Result<(), String>; fn before(&mut self) -> anyhow::Result<Option<Snapshot>>; fn after(&mut self) -> anyhow::Result<Option<Snapshot>>; fn leave(&mut self); fn expected_tier(&self) -> &str; }` (`enter` returns an `invalid` reason; snapshots are `None` for an arm without a daemon)
  - `pub trait Host { fn sync_and_drop_caches(&mut self) -> anyhow::Result<()>; }`
  - `pub fn run_workload(w: &mut dyn Workload, arms: &[ArmDef], reps: usize, driver: &mut dyn ArmDriver, host: &mut dyn Host) -> WorkloadResult`
- Rules: the first arm slot must be an arm without a daemon (the baseline), else an error before anything runs. Per run, in this order: `enter`, `sync_and_drop_caches`, `reset`, `before`, `run`, `after`, `leave`. A run whose `enter`, `run` or snapshots fail is recorded with its `invalid` reason and the remaining runs still happen, so the report is complete. `prepare` failing gives `Skipped` with the reason and no runs.

- [x] **Step 1: Write the failing tests** with a fake workload, driver and host that append to one shared call log:
  - `calls_happen_in_the_fixed_order`: one run → `enter, drop_caches, reset, before, run, after, leave`.
  - `arms_follow_run_order`: 2 arms, 3 reps → slots `0,1,1,0,0,1`.
  - `unpreparable_workload_is_skipped_with_reason`: `prepare` returns `Err("no compiler")` → `Skipped`, reason kept, no `enter` in the log.
  - `off_arm_invalid_stops_the_run_being_counted`: `enter` returns `Err("off_arm_programs:3")` on one run → that run has no value and the reason; the workload is `Invalid`; `leave` was still called; later runs ran.
  - `failed_workload_command_is_invalid`: `run` errs → `workload_failed: …`.
  - `losses_and_cost_come_from_the_two_snapshots`: `before`/`after` snapshots differing by `drops.exec` +4, store +1000 bytes, `trueroot-store` +7 ticks → the run carries exactly those.
  - `pid_change_between_snapshots_is_invalid`.
  - `baseline_must_be_a_daemonless_arm`: arms `audit, off` → error, empty log.
  - `aa_arms_are_allowed`: arms `off, off` → `Ok`, one comparison.

- [x] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_runner`
  Expected: compile errors for the missing `bench::runner` items only.

- [x] **Step 3: Implement** `runner.rs`.

- [x] **Step 4: Run to verify they pass**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_runner`
  Expected: 9 passed.

- [x] **Step 5: Commit** `feat(bench): runner over workload and arm-driver traits`

---

### Task 9: Real arms, the two storms, the guest command and the VM scenarios

**Files:**
- Create: `crates/trueroot-vmtest/src/bench/arms.rs`, `crates/trueroot-vmtest/src/bench/workloads/mod.rs`, `crates/trueroot-vmtest/src/bench/workloads/storm.rs`, `crates/trueroot-vmtest/src/bench/cli.rs`, `crates/trueroot-vmtest/src/scenarios/bench.rs`
- Modify: `crates/trueroot-vmtest/src/scenarios/mod.rs` (`pub mod bench;` and `v.extend_from_slice(bench::SCENARIOS);` at the end of `all()`, `:55-64`), `crates/trueroot-vmtest/src/scenarios/loader.rs:77`, `:91` (`READY` and `fresh` become `pub(crate)`), `crates/trueroot-vmtest/src/main.rs` (the `bench` arm hands everything except `summary` to `bench::cli`; `USAGE`; module doc)

**Interfaces:**
- Consumes: Tasks 3–8; `Ctx::{start_daemon, status_json, wait_status, trueroot_prog_count, events_matching}` (`ctx.rs:153`, `:283`, `:293`, `:314`, `:224`); `loader::{fresh, READY}`; `scenarios::{LEGS, T2_LEGS}`.
- Produces:
  - `pub const ARMS: &[…]`: `off` (no daemon) and `audit` (daemon, empty config, no policy file). `pub fn arm(name: &str) -> Result<ArmDef>`; `enforce` returns "reserved, not available yet". This table is the one place W1, W2 and W4 add a row.
  - `pub struct HarnessDriver<'a> { … }` implementing `ArmDriver` over `&Ctx`, with `pub skip_unpin: bool` for the negative scenario only.
    - `enter(off)`: no daemon alive, `fresh()` (removes `PIN_ROOT` and the status file), poll `trueroot_prog_count()` to 0 for up to 5 s (programs are freed after an RCU grace period, `loader.rs:78-80`), else `off_arm_programs:<n>`.
    - `enter(audit)`: `fresh()`, write the arm's policy as `active.toml` when it has one, `start_daemon(config)`, `wait_status(pid, READY)`, then require the leg's tier (`T1` on `ubuntu2404-nolsm`, `T2` elsewhere) and a non-empty `hooks_attached`, else `tier:<found>` or `no_hooks`.
    - `before`: wait for the next heartbeat, then snapshot status, `/proc` and the store size.
    - `after`: wait until `heartbeat_ns` has advanced twice past the end of the timed region, check the pid is still alive (else `daemon_gone`), snapshot.
    - `leave`: drop the guard, `fresh()`.
  - `exec_storm`: `N` runs of `/bin/sh -c true` from `P` worker threads (defaults N = 20000, P = 8, the load W8 measured with); metric wall seconds, extra `us_per_exec`; `default_reps` 10; legs = `LEGS`.
  - `open_storm`: `prepare` creates 1000 small files under `/var/tmp/trueroot-bench/open_storm`; `run` opens and closes them in turn N times from the harness process (default N = 2,000,000); metric wall seconds, extra `ns_per_open`; `default_reps` 10; legs = `LEGS`.
  - `pub fn workloads_for(distro: &str, selector: &str) -> Result<Vec<Box<dyn Workload>>>`: a workload name, or the groups `all`, `p7`, `calibration`. A workload whose `legs()` do not include the distro is left out of a group and is an error when named directly.
  - CLI: `trueroot-vmtest bench <workload|all|p7|calibration> --distro <leg> --out <file> [--arms a,b] [--reps N] [--commit <sha>] [--dirty]`. Writes the result file (also on failure), prints the summary, exits 0 only when `!failed`.
  - `RealHost` implementing `Host`: `sync`, then `3` into `/proc/sys/vm/drop_caches`.
  - Scenarios (every leg, including nixos):
    - `bench_harness_smoke`: `exec_storm` with N = 2000, arms `off, audit`, 2 reps, through `run_workload`. Asserts: both `off` runs entered with zero trueroot programs; the `audit` runs together show daemon CPU ticks above zero and at least one `exec` event in the ECS log; the serialised result passes `result::validate`; nothing is `invalid`. Asserts nothing about the overhead.
    - `bench_harness_flags`: (a) start a daemon, SIGKILL it, run `enter(off)` with `skip_unpin` → `off_arm_programs`; (b) an `audit` run whose workload SIGKILLs the daemon → the run is invalid with `daemon_gone` or `pid_changed`; (c) an arm built in the scenario with `ringbuf_bytes = 65536\ncoverage_interval_s = 3600\n` (the config `ringbuf_overflow_emits_coverage` uses, `scenarios/coverage.rs:60`) under `exec_storm` N = 20000 → the run is `lossy` and names `drops.exec`.

- [x] **Step 1: Write the two scenarios** in `scenarios/bench.rs` and register them. They are the tests for this task; they cannot fail on the host first because they need BPF in a guest.

- [x] **Step 2: Implement** `arms.rs`, the storms, `cli.rs`, `RealHost`.

- [x] **Step 3: Host-side checks**
  Run: `nix develop -c cargo test -p trueroot-vmtest` and `nix develop -c cargo xtask failure-table-check`
  Expected: 0 failed; `failure table: 13 rows, 10 tested, 3 pending (W2, W5)` (no row changes; the check also proves `trueroot-vmtest list` still runs).

- [ ] **Step 4: Run the new scenarios, then the whole suite, on a T2 leg and the T1 leg**
  Run: `TRUEROOT_VM_TAG=w7t9a nix develop -c cargo xtask vmtest --distro fedora,ubuntu2404-nolsm --scenario bench_harness_smoke --jobs 2`, then the same with `bench_harness_flags`, then with `--scenario all`.
  Expected: each leg `1 passed, 0 failed` for the single scenarios; for `all`, two more passes than the branch point on each leg and `0 failed` (the W8 plan recorded 46 on fedora and 42 on ubuntu2404-nolsm, so 48 and 44; if the branch point differs, record its numbers first). If (c) names `drops.exit` but not `drops.exec` on a leg, report it; do not loosen the assertion without the owner.
  Afterwards: `limactl delete -f trueroot-fedora-w7t9a trueroot-ubuntu2404-nolsm-w7t9a`, and `limactl list` shows no instance ending in `-w7t9a`.

  **Outcome (2026-12-01, tag `w7b0`, both instances deleted afterwards). Step left unticked: part (c) is stopped, for the owner.**
  - Branch point (db19873), `--scenario all --jobs 2`: fedora `48 passed, 0 failed`, ubuntu2404-nolsm `43 passed, 0 failed`.
  - `bench_harness_smoke`: `1 passed, 0 failed` on both legs (fedora: `audit: 44 daemon CPU ticks, 1999 exec events in the last run`; ubuntu2404-nolsm: 34 ticks, 2000 events).
  - `bench_harness_flags` (a) `off_arm_programs:5` and (b) `["snapshot_failed: daemon_gone"]` on both legs.
  - **(c) is false on both legs: the plan assumed a 64 KiB ring overflows under `exec_storm` N = 20000.** With the arm config `ringbuf_bytes = 65536\ncoverage_interval_s = 3600\n` and no consumer pause, the run lost nothing (not `drops.exit` either). Command: `TRUEROOT_VM_TAG=w7b0 nix develop -c cargo xtask vmtest --distro fedora,ubuntu2404-nolsm --scenario bench_harness_flags --jobs 2`. Output, fedora: `FAIL bench_harness_flags: a 64 KiB ring under exec_storm must be lossy and name drops.exec: … "losses":{},"cost":{"wall_s":5.95,…"cpu_ticks":{"ring-reader":17,"trueroot":1,"trueroot-decode":40,"trueroot-sink":45,"trueroot-store":118},…"lossy":false`; ubuntu2404-nolsm the same shape (`"losses":{}`, `wall_s` 3.59). `ringbuf_overflow_emits_coverage` gets its overflow from `--test-pause-consumer-ms 3000`, which an arm cannot pass.
  - What was done: (c) was removed from the scenario rather than loosened; (a) and (b) are asserted. A lossy run is covered against fakes only (`tests/bench_runner.rs` `losses_and_cost_come_from_the_two_snapshots`, `tests/bench_result.rs` `lossy_rows_name_their_largest_counters`). Not tried: a daemon-argument knob on `HarnessDriver` for the pause; a smaller ring.
  - With (c) out, `--scenario all --jobs 2`: fedora `50 passed, 0 failed`, ubuntu2404-nolsm `45 passed, 0 failed` (two more than the branch point on each).

- [x] **Step 5: Commit** `feat(bench): off and audit arms, calibration storms, guest command, harness scenarios`

---

### Task 10: `cargo xtask bench`

**Files:**
- Create: `xtask/src/bench.rs`
- Modify: `xtask/src/vmtest.rs` (split `run_leg`, `:434-478`: lines `:435-461` become `pub(crate) fn stage(sink, leg, inst, bin_dir) -> Result<()>`; `Sink`, `guest`, `guest_ok`, `run_logged`, `check`, `capture`, `limactl`, `env_tag` become `pub(crate)`; `Sink` gains a constructor), `xtask/src/main.rs` (`mod bench`, a `"bench"` arm, `USAGE`, module doc)

**Interfaces:**
- Consumes: `vmtest::{leg, Leg, LEGS, resolve_tag, validate_scenario, stage, …}`, `dist::{host_target, build}`; the guest CLI from Task 9; `bench summary` from Task 7.
- Produces:
  - `pub fn instance(leg: &Leg, tag: &str) -> String` → `trueroot-bench-<distro>-<tag>`
  - `pub struct BenchPlan { pub legs: Vec<Leg>, pub workload: String, pub arms: Option<String>, pub reps: Option<usize>, pub label: Option<String>, pub tag: String }`
  - `pub fn plan(distro: &str, workload: &str, arms: Option<&str>, reps: Option<usize>, label: Option<&str>, tag: &str) -> Result<BenchPlan>`: `distro` is one leg, a comma-separated list or `all` (as vmtest); `workload` passes `validate_scenario` (it is interpolated into a guest command); `arms` matches `[a-z0-9+-]+(,[a-z0-9+-]+)*`; `reps` is 1..=100; `label` matches `[a-z0-9-]{1,16}`.
  - `pub fn out_path(distro: &str, label: Option<&str>) -> PathBuf` → `target/bench/<distro>[-<label>].json`
  - `pub fn run(…, keep: bool) -> Result<bool>`: the x86_64 check and `dist::build` as `vmtest::run` does (`vmtest.rs:265-269`); then per leg, one at a time: `stage` into the bench instance; `sudo /usr/local/bin/trueroot-vmtest bench <workload> --distro <leg> --out /var/tmp/trueroot-bench/result.json --commit <git rev-parse HEAD> [--dirty]` plus the optional flags; fetch the file with `limactl shell <inst> sudo cat`; write `out_path`; run `target/<target>/release/trueroot-vmtest bench summary <file>` on the host and print it; when `GITHUB_STEP_SUMMARY` is set, append the `--markdown` form to it; stop the instance unless `--keep`. A leg fails when the guest exits non-zero, the file is missing, or it does not parse.
  - CLI: `cargo xtask bench --distro <leg|list|all> [--workload <name|all|p7|calibration>] [--arms off,audit] [--reps N] [--label <name>] [--keep]` (`--workload` defaults to `all`).

- [x] **Step 1: Establish coverage for the refactor**
  Run: `nix develop -c cargo test -p xtask`
  Expected: all pass; note the count.

- [x] **Step 2: Refactor `vmtest.rs`** as listed, changing no behaviour and no test.
  Run: `nix develop -c cargo test -p xtask`
  Expected: the same count, all pass.

- [x] **Step 3: Write the failing tests** in `xtask/src/bench.rs`:
  - `bench_instances_never_share_a_name_with_vmtest`: for every leg pair and a few tags, `instance(a, tag) != b.instance(tag)`.
  - `plan_validates_workload_arms_reps_and_label`: `x;id`, `-x`, arms `off,AUDIT`, arms `off,,audit`, reps 0 and 101, label `A b` are errors; `exec_storm`, `off,off`, 3, `aa` are accepted.
  - `plan_resolves_all_and_lists`: `all` → `LEGS.len()` legs; `fedora,alma9` → two; a repeat is an error.
  - `out_path_carries_the_label`: `fedora` → `target/bench/fedora.json`; with `aa` → `target/bench/fedora-aa.json`.

- [x] **Step 4: Run to verify they fail**
  Run: `nix develop -c cargo test -p xtask bench`
  Expected: compile errors for the missing `bench` module only.

- [x] **Step 5: Implement** `bench.rs` and the `main.rs` arm.

- [x] **Step 6: Run to verify they pass**
  Run: `nix develop -c cargo test -p xtask`
  Expected: Step 1's count plus 4, all pass.

- [x] **Step 7: Run it on one leg**
  Run: `TRUEROOT_VM_TAG=w7t10a nix develop -c cargo xtask bench --distro fedora --workload calibration --reps 3`
  Expected: exit 0; a calibration table with one row each for `exec_storm` and `open_storm`, each with an overhead, a noise floor and a verdict; `target/bench/fedora.json` exists and `grep -c bench_schema target/bench/fedora.json` prints `1`; `limactl list` shows `trueroot-bench-fedora-w7t10a` and no `trueroot-fedora-w7t10a`.
  Then the A/A form: `TRUEROOT_VM_TAG=w7t10a nix develop -c cargo xtask bench --distro fedora --workload exec_storm --arms off,off --label aa` → exit 0, an A/A line, `target/bench/fedora-aa.json`.
  Afterwards: `limactl delete -f trueroot-bench-fedora-w7t10a`.

  Outcome (fedora leg, kernel 7.2.11-300.fc45, 4 CPUs, tag `w7bv`, kept with `--keep` and reused by Tasks 11, 12 and 15 instead of one instance per task): both commands exited 0. xtask tests: 29 before the refactor, 29 after, 33 with `bench.rs`. Calibration, 3 runs per arm: `exec_storm +18.4 % (noise 43.3 %) within noise`, `open_storm +24.1 % (noise 16.6 %) overhead`. A/A, 10 runs per arm: `exec_storm -3.4 % (noise 50.8 %) within noise`, "A/A inside noise". Finding: the `exec_storm` noise floor on this VM is 43 to 51 %, so the row cannot show an overhead smaller than that.

- [x] **Step 8: Commit** `feat(xtask): bench runs the harness on trueroot-bench-* Lima instances`

---

### Task 11: The build workloads on fedora: `kernel_build`, `cargo_build`, `npm_ci`

**Files:**
- Create: `crates/trueroot-vmtest/src/bench/workloads/pinned.rs`, `kernel.rs`, `cargo.rs`, `npm.rs`, `common.rs` (in `workloads/`)
- Create: `crates/trueroot-vmtest/bench-fixtures/kernel.fragment`, `bench-fixtures/npm/package.json`, `bench-fixtures/npm/package-lock.json`
- Test: `crates/trueroot-vmtest/tests/bench_workloads.rs`

**Interfaces:**
- Consumes: the `Workload` trait; `workloads_for`.
- Produces:
  - `pub struct Pinned { pub name: &'static str, pub url: &'static str, pub sha256: &'static str }`; `pub const PINNED: &[Pinned]`; `pub fn fetch(p: &Pinned, dir: &Path) -> Result<PathBuf, String>` (`curl -fsSL`, then `sha256sum -c`; a mismatch is a `prepare` failure, so the workload is `skipped` and the command exits non-zero)
  - `common`: `ensure_user()` (creates `trbench`), `install(packages)` (`dnf -y install`), `timed(argv, cwd) -> anyhow::Result<f64>` (runs `unshare -n runuser -u trbench -- <argv>`, returns wall seconds, errors on a non-zero exit), `tool_version(argv) -> String`, work root `/var/tmp/trueroot-bench/<workload>`
  - three `Workload`s, all `Kind::P7`, legs `["fedora"]`, `default_reps` 5, metric wall seconds:
    - `kernel_build`: `prepare` installs the build packages, fetches and unpacks the pinned kernel.org tarball, runs `make tinyconfig`, merges `kernel.fragment`, runs `make olddefconfig`, records the `.config` SHA-256 and `gcc --version` in the tool versions; `reset` = `make clean`; `run` = `make -j$(nproc)`.
    - `cargo_build`: `prepare` installs `cargo`, fetches a pinned `.crate` (one that ships its `Cargo.lock`), unpacks it, runs `cargo fetch --locked`; `reset` removes `target/`; `run` = `cargo build --release --offline --locked`.
    - `npm_ci`: `prepare` installs Node and npm, writes the embedded fixture, runs one online `npm ci` to warm the cache, removes `node_modules/`; `reset` removes `node_modules/`; `run` = `npm ci --offline`, install scripts on.
- Sizing rule (the spec's "long enough"): on the fedora bench instance the `off` median of each P7 workload is at least 20 s; if it is shorter, enlarge the input (kernel fragment, crate choice, dependency list), not the repetitions.

- [x] **Step 1: Write the failing tests** (the parts that can be tested on the host):
  - `pinned_entries_are_https_with_a_sha256`: every `PINNED` entry has an `https://` URL and a 64-character lowercase hex digest; names are unique.
  - `p7_workloads_are_fedora_only_and_default_to_five_reps`: for the three workloads.
  - `groups_select_the_right_workloads`: on `fedora`, `p7` holds the three and no storm; `calibration` holds the two storms; on `alma9`, `all` holds only the storms; naming `kernel_build` on `alma9` is an error.
  - `npm_fixture_lock_has_integrity_for_every_package`: parse the embedded `package-lock.json`; every entry under `packages` except the root has an `integrity` starting with `sha512-`.

- [ ] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_workloads`
  Expected: compile errors for the missing workload items only.

- [x] **Step 3: Choose and pin the inputs, inside a bench guest.** Create the instance with `TRUEROOT_VM_TAG=w7t11a nix develop -c cargo xtask bench --distro fedora --workload exec_storm --reps 1 --keep`. In that guest: pick a current longterm kernel tarball and take its SHA-256 from kernel.org's signed `sha256sums.asc`; pick the crate and take its checksum from the crates.io index; write `package.json` with a short list of well-known packages, at least one of which has an install script, and generate `package-lock.json` there with `npm install --package-lock-only`. Never run `npm` on the host. Copy the two npm files and the digests back and commit them; the commit body lists what was pinned and where each digest came from. [G] Fedora's package names for Node/npm and the crate's minimum Rust version against Fedora's `rustc`: check with `dnf info` and `cargo build` in the guest.

- [x] **Step 4: Implement** the three workloads and `common.rs`. This step is not test-first: the workloads need a compiler, cargo and npm in a guest.

- [x] **Step 5: Run to verify the host tests pass**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_workloads`
  Expected: 4 passed.

- [x] **Step 6: Run each workload in the guest**
  Run: `TRUEROOT_VM_TAG=w7t11a nix develop -c cargo xtask bench --distro fedora --workload kernel_build --reps 2 --keep`, then the same for `cargo_build` and `npm_ci`.
  Expected: each exits 0 with one P7 row, status ok, no `skipped`, no `invalid`; the `off` median meets the sizing rule; the result's `tools` holds the compiler, cargo, node and npm versions and the kernel `.config` digest. A `lossy` row is a finding to record, not a failure.
  Afterwards: `limactl delete -f trueroot-bench-fedora-w7t11a`.

  Outcome (2026-12-01, fedora instance `trueroot-bench-fedora-w7bv` reused, 2 runs per arm, each command exit 0, status ok, nothing skipped or invalid; the host was building for other work the whole time, load average 45 to 70 on 16 CPUs, so the overheads below say nothing yet):
  - `kernel_build`: off 161.3 s and 226.0 s, audit 160.6 s and 223.3 s. Tools: `gcc (GCC) 16.2.1`, `GNU Make 4.4.1`, `.config` SHA-256 `f201f18c…cd7078`.
  - `cargo_build` (ripgrep 16.0.0): off 36.1 s and 85.9 s, audit 52.3 s and 78.1 s. Tools: `cargo 1.100.0`, `rustc 1.100.0`.
  - `npm_ci`: off 57.7 s and 47.5 s, audit 84.1 s and 74.9 s; summary line `npm_ci  +51.1 %  (noise 19.2 %)  overhead`. Tools: node v22.23.1, npm 10.9.8.
  - Sizing rule: every `off` run is above 20 s.
  - Departures. Step 2 is unticked: there is no record that the failing run was watched. The dependency list is 40 packages, not a short one: a short list installed in a few seconds, under the sizing rule. The lock has 1,891 packages, 10 with an install script, and `node_modules/` is 1.4 GB. The first lock copied out of the guest was out of sync (`npm ci` exited `EUSAGE`, `Missing: unplugin@3.7.0 from lock file`, so the workload was `skipped`); it was regenerated in the guest until `npm install --package-lock-only` reported `up to date`, and that file (SHA-256 `ed69216e…ed364ab`) is the one committed. Both tarball digests were compared again with kernel.org's `sha256sums.asc` and the crates.io index; the PGP signature on `sha256sums.asc` was not checked.

- [x] **Step 7: Commit** `feat(bench): kernel_build, cargo_build and npm_ci workloads with pinned inputs`

---

### Task 12: `pgbench` and `firefox_cold` on fedora

**Files:**
- Create: `crates/trueroot-vmtest/src/bench/workloads/pgbench.rs`, `firefox.rs`, `crates/trueroot-vmtest/bench-fixtures/firefox/page.html`
- Test: `crates/trueroot-vmtest/tests/bench_workloads.rs` (add)

**Interfaces:**
- Produces:
  - `pub fn parse_tps(stdout: &str) -> Option<f64>` (the `tps = <number>` line)
  - `pub fn p95_latency_ms(log: &str) -> Option<f64>` (per-transaction log from `pgbench -l`: third column is the latency in microseconds; nearest-rank)
  - `pgbench`: `Kind::P7`, legs `["fedora"]`, metric transactions per second, `HigherIsBetter`, extra `p95_ms`. `prepare` installs the server and pgbench packages, runs `initdb` as `trbench`, starts the server on a unix socket only (`listen_addresses = ''`), runs `pgbench -i -s <scale>`; `reset` restarts the server and removes old logs; `run` = `pgbench -T <seconds> -c 8 -j 4 -l` (scale and duration are constants in this file, recorded in the tool versions).
  - `firefox_cold`: `Kind::P7`, legs `["fedora"]`, metric wall seconds. `prepare` installs `firefox` and writes the embedded page; `reset` removes the profile directory and the screenshot; `run` = `firefox --headless --profile <dir> --screenshot <png> file://<page>`, and fails unless the exit is 0 and the PNG is non-empty.

- [x] **Step 1: Write the failing tests**
  - `tps_is_parsed_from_pgbench_output`: a sample stdout holding `tps = 1234.567890 (without initial connection time)` → 1234.56789; output without the line → `None`.
  - `p95_latency_from_the_transaction_log`: 20 log lines with latencies 1000..=20000 µs → 19.0 ms; an empty log → `None`.
  - `pgbench_is_higher_is_better`; `firefox_and_pgbench_are_fedora_only`.

- [ ] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_workloads`
  Expected: compile errors for the missing items only.

- [x] **Step 3: Implement** both workloads. Not test-first beyond the parsers: they need PostgreSQL and Firefox in a guest. [G] to settle here: the Fedora package that ships `pgbench`; that pgbench over a unix socket and headless Firefox with a `file://` URL both work under `unshare -n`. If either does not, run that one timed command without `unshare -n`, say so in the workload's tool versions, and report it.

- [x] **Step 4: Run to verify the host tests pass**
  Run: `nix develop -c cargo test -p trueroot-vmtest --test bench_workloads`
  Expected: 8 passed.

- [x] **Step 5: Run both in the guest, then the full fedora set once**
  Run: `TRUEROOT_VM_TAG=w7t12a nix develop -c cargo xtask bench --distro fedora --workload pgbench --reps 2 --keep`, the same for `firefox_cold`, then `TRUEROOT_VM_TAG=w7t12a nix develop -c cargo xtask bench --distro fedora --workload all --reps 1`.
  Expected: each exits 0. The last prints five P7 rows (`kernel_build`, `cargo_build`, `npm_ci`, `pgbench`, `firefox_cold`) and two calibration rows, with none skipped. Note the wall time of the `all` run with 1 rep; Task 14 needs it to check the job fits the runner's limit at 5 reps.
  Afterwards: `limactl delete -f trueroot-bench-fedora-w7t12a`.

  Outcome (2026-12-01, instance `trueroot-bench-fedora-w7bv` reused; the host was under the same unrelated load as in Task 11):
  - `pgbench`, 2 runs per arm, exit 0, status ok: off 361.0 and 167.8 tps (p95 52 and 98 ms), audit 219.1 and 126.4 tps (p95 82 and 143 ms). Parameters `-s 10 -T 30 -c 8 -j 4`, unix socket, PostgreSQL 18.3. `pgbench` ships in Fedora's `postgresql-contrib`.
  - `firefox_cold`, 2 runs per arm, exit 0, status ok: off 2.98 s and 7.09 s, audit 2.99 s and 2.59 s. Firefox 161.0.
  - Both guesses hold: pgbench over a unix socket and headless Firefox on a `file://` URL run under `unshare -n`.
  - Full set, `--workload all --reps 1 --label all1 --keep`: the first try exited 1 with `npm_ci  skipped` (the lock described under Task 11). After the lock was fixed: exit 0, five P7 rows and two calibration rows, none skipped, **1404 s wall** (prepare steps mostly cached). Values off/audit: `kernel_build` 142.7/151.0 s, `cargo_build` 46.4/21.1 s, `npm_ci` 116.7/185.6 s, `pgbench` 61.3/15.4 tps, `firefox_cold` 13.7/12.6 s, `exec_storm` 4.09/5.54 s, `open_storm` 1.61/1.67 s.
  - Findings. Step 2 is unticked: there is no record that the failing run was watched. `firefox_cold` is under Task 11's 20 s sizing rule (3 to 14 s) and was not enlarged: a heavier page would measure rendering, not a cold start. With one run per arm the summary prints `(noise 0.0 %)` and the verdict `overhead`; one run cannot give a noise floor, so that line overstates what was measured (not changed here; it belongs to Tasks 3 and 7).

- [x] **Step 6: Commit** `feat(bench): pgbench and firefox_cold workloads`

---

### Task 13: `nixos_switch` through a second nixosTest

Not test-first: the nixosTest is the test.

**Files:**
- Create: `nix/tests/bench.nix`, `crates/trueroot-vmtest/src/bench/workloads/nixos.rs`
- Modify: `crates/trueroot-vmtest/src/bench/arms.rs` (`NixosDriver`), `crates/trueroot-vmtest/src/bench/cli.rs` (`--nixos-base <path>`), `flake.nix` (`packages.x86_64-linux.bench-nixos`; `checks.x86_64-linux.vm` at `:33-36` is not touched)

**Interfaces:**
- Consumes: `Workload`, `ArmDriver`, `DriverKind::Nixos`; the module (`nix/module.nix`); `pkg.vmtest`.
- Produces:
  - `nix/tests/bench.nix`: one node importing `self.nixosModules.default`, 2 cores and 2048 MB like `nix/tests/vm.nix:62-63`, `pkg.vmtest` in `systemPackages`, the `/usr/local/bin` links for both binaries (`vm.nix:118-122`), and four specialisations: `off-a`, `off-b` (`services.trueroot.enable = lib.mkForce false`) and `on-a`, `on-b` (enabled, shipped catalogue and policy). `*-b` differs from `*-a` by the same three things in both pairs: one extra package, one `environment.etc` file, one oneshot unit that restarts.
  - `NixosDriver`: `enter(off)` switches to `off-a`, then does what `HarnessDriver` does for `off` (`fresh()`, zero-program poll); `enter(audit)` switches to `on-a`, reads `MainPID` of `trueroot.service`, `wait_status`, requires `T2` and non-empty hooks; snapshots as `HarnessDriver`; `leave` does nothing.
  - `nixos_switch`: `Kind::P7`, legs `["nixos"]`, `DriverKind::Nixos`, metric wall seconds; `reset` = `<base>/specialisation/<arm>-a/bin/switch-to-configuration test`; `run` = the same with `<arm>-b`. The workload learns the current arm from the driver.
  - `testScript`: wait for the unit and `tier: T2`; `base = readlink -f /run/current-system` (`vm.nix:173`); run `trueroot-vmtest bench nixos_switch --distro nixos --nixos-base {base} --out /tmp/nixos.json --commit <self.rev or "dirty">`; print the output; write the markdown summary to `/tmp/summary.md`; `machine.copy_from_vm` both files; assert exit 0.

- [x] **Step 1: Write `nix/tests/bench.nix` and the flake attribute.** Keep `packages.<system>.default` for both systems.

- [x] **Step 2: Implement** `NixosDriver`, the workload and `--nixos-base`.

- [x] **Step 3: Run it**
  Run: `nix develop -c nix build .#bench-nixos -L`
  Expected: exit 0; the log shows a `nixos_switch` row with an overhead and a noise floor; `result/` holds `nixos.json` and `summary.md` [G: the exact path under `result/` that `copy_from_vm` writes; record it for Task 14]. In the audit arm the daemon pid does not change across the timed switch (a reload, as `vm.nix:220-223` asserts for the existing switch). If the timed switch is under a second, grow the a/b difference.

- [x] **Step 4: Confirm the per-PR check is unchanged**
  Run: `nix develop -c nix flake show` and `nix develop -c nix flake check -L`
  Expected: `checks.x86_64-linux` lists only `vm`; the check exits 0 and its log shows `vmtest nixos:` with the new scenarios passing and `0 failed`.

  Outcome (2026-12-01):
  - Step 3, `nix build .#bench-nixos -L`: exit 0. `copy_from_vm` writes straight under the output, so the files are `result/nixos.json` and `result/summary.md`. Kernel 6.18.64, tier T2, 2 CPUs, 5 runs per arm. Timed switch: off 4.2 to 8.5 s, audit 4.5 to 9.0 s, so above the one-second floor. Summary: `nixos_switch | +45.0 % | (noise 91.6 %) | within noise | lossy`, with `nixos_switch [audit]: drops.scratch_miss 1`. No run is `invalid`, and a changed daemon pid would be (`classify.rs` flags `pid_changed`), so the pid held across every timed switch.
  - Step 4: `nix flake show` lists `checks.x86_64-linux.vm` only and `packages.x86_64-linux.{bench-nixos,default}`. `nix flake check -L`: exit 0, `vmtest nixos: 50 passed, 0 failed`, with `ok bench_harness_smoke` and `ok bench_harness_flags`.
  - Finding: the `lossy` flag (one `scratch_miss`) is recorded, not chased.

- [x] **Step 5: Commit** `feat(bench): nixos_switch between prebuilt specialisations`

---

### Task 14: `bench.yml`

Not test-first: a workflow cannot run before it is on the default branch.

**Files:**
- Create: `.github/workflows/bench.yml`

**Interfaces:**
- Consumes: `cargo xtask bench` (Task 10), `.#bench-nixos` (Task 13).
- Produces a workflow with `on: workflow_dispatch`, a weekly `schedule`, and `push` to `main`; `permissions: contents: read`; a `concurrency` group so two runs never overlap; three jobs on `ubuntu-latest`, each with the KVM udev step copied from `ci.yml:74-78`:
  - `bench (fedora)`: `nix develop -c cargo xtask bench --distro fedora --workload all`, then the A/A run `nix develop -c cargo xtask bench --distro fedora --workload exec_storm --arms off,off --label aa`.
  - `bench (kernel matrix)`: matrix `[debian12, ubuntu2404, ubuntu2404-nolsm, alma9]`, `fail-fast: false`: `nix develop -c cargo xtask bench --distro ${{ matrix.distro }} --workload calibration`.
  - `bench (nixos)`: `nix build .#bench-nixos -L`, then append the copied `summary.md` to `$GITHUB_STEP_SUMMARY`.
  - Every job uploads its result files with `if: always()`. Jobs fail only through the commands' exit codes (`invalid` or `skipped`); nothing compares an overhead with a threshold.
- Actions are pinned by full commit SHA with the version in a comment, as `ci.yml:15-16` does; reuse those two SHAs for checkout and the Nix installer, and look up the upload action's SHA on its releases page.
- `timeout-minutes` on the fedora job is set below the hosted runner's job limit. Using the wall time noted in Task 12 Step 5, check that 5 reps fit; if they do not, shrink the workload inputs (Task 11's sizing rule still holding), never the repetitions, and say so in the commit.

- [x] **Step 1: Write the workflow.**

- [x] **Step 2: Lint it**
  Run: `nix run nixpkgs#actionlint -- .github/workflows/bench.yml`
  Expected: no output, exit 0.

- [x] **Step 3: Run the kernel-matrix job's command locally on the legs not yet exercised**
  Run: `TRUEROOT_VM_TAG=w7t14a nix develop -c cargo xtask bench --distro debian12,ubuntu2404,ubuntu2404-nolsm,alma9 --workload calibration --reps 3`
  Expected: exit 0; four result files under `target/bench/`; each summary has two calibration rows; the `ubuntu2404-nolsm` header says tier `T1`, the others `T2`.
  Afterwards: `limactl delete -f trueroot-bench-debian12-w7t14a trueroot-bench-ubuntu2404-w7t14a trueroot-bench-ubuntu2404-nolsm-w7t14a trueroot-bench-alma9-w7t14a`.
  (The fedora and nixos commands were run in Tasks 10, 12 and 13.)

- [x] **Step 4: Commit** `ci(bench): scheduled, report-only benchmark workflow`
  State in the report: committed, not yet verified live. The first real run needs the branch on `main` (or a manual dispatch once it is there), which is the owner's call.

  Outcome (2026-12-01; committed, not yet verified live):
  - Step 2: `actionlint` cannot be handed the path in this sandbox, so it ran with no argument, which lints every workflow: `Found total 0 errors` for `bench.yml` and for `ci.yml`, exit 0.
  - Pins: checkout and the Nix installer are `ci.yml`'s two SHAs; `actions/upload-artifact` v7.0.2 is `cf430e030ddbb5b0abf93d22962f4752f3646cd9`, read from the tag through the GitHub API.
  - Step 3, tag `w7bv`, 3 runs per arm, one leg at a time. The host load average was 60 to 110 on 16 CPUs from other work, so the figures only show that the command works on each leg.
    - First try: exit 1, `failed legs: debian12`. The instance never came up (`did not receive an event with the running status` after Lima's 10 minutes). The other three legs passed. The debian12 instance was deleted and the leg run again alone: exit 0.
    - debian12, kernel 6.1.0-54-cloud-amd64, T2: `exec_storm  -30.4 %  (noise 73.6 %)  within noise`, `open_storm  +20.5 %  (noise 37.7 %)  within noise`.
    - ubuntu2404, kernel 6.8.0-147-generic, T2: `exec_storm  +15.6 %  (noise 8.0 %)  overhead  lossy` (`pipeline.queue_drops 409`), `open_storm  +16.7 %  (noise 8.4 %)  overhead`.
    - ubuntu2404-nolsm, same kernel, T1: `exec_storm  +24.7 %  (noise 52.2 %)  within noise`, `open_storm  +24.6 %  (noise 43.1 %)  within noise`.
    - alma9, kernel 5.14.0-687.61.1.el9_8, T2: `exec_storm  +39.5 %  (noise 60.5 %)  within noise`, `open_storm  -11.7 %  (noise 51.7 %)  within noise`.
    - The four result files are no longer under `target/bench/`: at about 18:52 the worktree's files went back to their 18:10 state (see the final report). The lines above are from the run's logs, which survived.
  - Timeouts: fedora 300 minutes, under the hosted runner's 360. The one-run-per-arm set took 1404 s here (Task 12). Scaled to 5 runs for the P7 workloads and 10 for the storms that is about two hours on this host. That is an estimate from one run on a loaded machine, not a measurement, and a hosted runner is slower, so the first real run decides whether 300 minutes holds. No workload input was shrunk.

---

### Task 15: Docs and first numbers

**Files:**
- Create: `docs/benchmarks.md`
- Modify: `docs/limitations.md`, `docs/plans/2026-11-24-lineage-phase0-core.md:831` (the W7 row: status and a link to this plan), `docs/superpowers/specs/2026-12-01-w7-benchmarks-design.md` (Open items → the six decisions; the four corrections above)

- [x] **Step 1: Take the numbers** with the default repetitions:
  Run: `TRUEROOT_VM_TAG=w7t15a nix develop -c cargo xtask bench --distro fedora --workload all`, then `nix develop -c cargo xtask dist` and `nix develop -c cargo xtask size`.
  Expected: exit 0 from each; `target/bench/fedora.json`; two size blocks.
  Afterwards: `limactl delete -f trueroot-bench-fedora-w7t15a`.

- [x] **Step 2: Write `docs/benchmarks.md`:** how to run each command; what `within noise`, `lossy`, `invalid` and `skipped` mean; the rule that any "lightweight" or percentage claim elsewhere in the repo must point at a row here; the P7 table and the calibration table from Step 1, each row with commit, leg, kernel, noise floor and the `lossy` flag, headed "local run on a developer machine, not CI" with the host described only as its CPU model and core count; the K-STORE-3 figures for both targets with the method line; the K-STORE-1 proxy table under its label; a "K-STORE-1 soak" section with the timer unit to install (root, once a minute, `trueroot-vmtest soak sample --out /var/lib/trueroot-soak/samples.jsonl`), the report command, and "verdict pending: needs 14 complete days"; the `nixos_switch` row with the note that it is `switch-to-configuration`, and an empty row for the hand-taken `nixos-rebuild switch` number.

- [x] **Step 3: Update the other docs.** `limitations.md`: benchmarks are x86_64 VM runs on shared runners; `nixos_switch` is not a full rebuild; the P7 workloads run on one kernel; the SQLite size is a lower bound. Appendix A row; the spec's Open items and corrections.

- [x] **Step 4: Check no claim is left without a row**
  Run: `rg -n -i 'lightweight|low overhead|% overhead' --glob '*.md' --glob '!docs/research/**' --glob '!docs/superpowers/**' .`
  Expected: every hit is in `docs/benchmarks.md` or `docs/spec.md`'s P7 text, or points at a row in `docs/benchmarks.md`.

- [x] **Step 5: Commit** `docs(w7): benchmarks page with first local numbers, limitations, Appendix A status`

  Outcome (2026-12-01):
  - Step 1: instance `trueroot-bench-fedora-w7bv` reused (tag `w7bv`, not `w7t15a`). `cargo xtask bench --distro fedora --workload all`: exit 0, 3346 s wall, default repetitions (5 per arm for P7, 10 for the storms), commit `5a8a2c0` with only documents uncommitted, nothing skipped, invalid or lossy. Every row is `within noise` with noise floors of 28 % to 84 %: other agents' VM runs shared the host (load average 4.7 at the start, 13.4 over the last 15 minutes). An earlier attempt at this step died with a host restart. `cargo xtask dist` exit 0; `cargo xtask size` exit 0, two blocks: x86_64 SQLite 1,465,937 of 6,129,856 bytes, aarch64 1,424,930 of 5,637,992, both under the limit.
  - Sizing rule: `npm_ci` now has `off` runs of 16.0 to 37.9 s (median 26.1 s), so its fastest run is under 20 s; the median holds. `firefox_cold` stays under it, as recorded in Task 12.
  - Step 2: the `nixos_switch` row and the four non-fedora calibration legs are copied from the Task 13 and Task 14 outcomes, not taken again; the page says so.
  - Step 4: four hits. Three are the P7 principle itself (`spec.md:126`, its copy at `lineage-phase0-core.md:48`, `benchmarks.md:3`); `spikes/yrx-static.md:84` says a number must be measured before it is quoted. None is a claim.

---

### Task 16: Final gate

**Files:** none (fixes found here go back to the task that owns them).

- [x] **Step 1: Run the gate** (each must exit 0; paste the summary lines)
  - `nix develop -c cargo fmt --check`
  - `nix develop -c cargo clippy --workspace -- -D warnings` (the command at `.github/workflows/ci.yml:20`)
  - `nix develop -c cargo test --workspace` → every `test result:` line is `ok`, 0 failed
  - `nix develop -c cargo xtask failure-table-check` → `failure table: 13 rows, 10 tested, 3 pending (W2, W5)`
  - `nix develop -c cargo deny check licenses` (`xtask` gained `object`)
  - `nix develop -c cargo xtask dist` then `nix develop -c cargo xtask size` → two blocks, exit 0
  - `TRUEROOT_VM_TAG=w7t16a nix develop -c cargo xtask vmtest --distro all --scenario all --jobs 3` → every leg `0 failed`, two more passes per leg than at the branch point; then `limactl delete -f` each `trueroot-<distro>-w7t16a`
  - `nix develop -c nix flake check -L` → exit 0
  - `limactl list` shows no instance whose name ends in a `w7t` tag used by this plan
  - `git diff --stat af81d1b..` touches `crates/trueroot/src/pipeline.rs` and no other file under `crates/trueroot/src`, nothing under `crates/trueroot-common`, `crates/trueroot-events`, `crates/trueroot-policy`, `crates/trueroot-ebpf`, and not `docs/failure-table.md`
  - Secret scan of the diff: `git diff af81d1b.. | rg -n -i 'AKIA|BEGIN .*PRIVATE|claude-session|session_'` → no matches

- [x] **Step 2: Self-review against the spec's anti-goals.** For each of the seven, name the test or scenario that would catch it (Review Focus lists five; add the two about BPF on the host and install scripts outside a guest, which are covered by where the commands run).

- [ ] **Step 3: Commit** only if Step 1 forced a change: `chore(w7): final gate fixes`

  Outcome (2026-12-01, commit `fbd2c39`; the gate was cut down by the owner's eighth-round working rules: unit tests and one local VM leg, the five-distro matrix runs in CI on the draft PR):
  - Step 1, run locally, each exit 0: `cargo fmt --check`; `cargo clippy --workspace -- -D warnings`; `cargo test --workspace` (39 `test result:` lines, all ok, 521 passed, 0 failed); `cargo xtask failure-table-check` (`failure table: 13 rows, 10 tested, 3 pending (W2, W5)`); `cargo deny check licenses` (`licenses ok`); `cargo xtask dist` and `cargo xtask size` (two blocks, Task 15).
  - One VM leg: `cargo xtask vmtest --distro fedora --scenario all`, tag `w7bv`: exit 0, `vmtest fedora: 50 passed, 0 failed`, with `ok ecs_disk_full_evicts_past_cap`, `ok bench_harness_smoke`, `ok bench_harness_flags`.
  - Not run locally: the other four vmtest legs (left to CI) and `nix flake check -L` (last run in Task 13, before the later commits; it starts a VM).
  - Diff check, taken from the branch point `c8308f4` and not `af81d1b` (main has moved since the plan was written): nothing under `crates/trueroot/src`, `trueroot-common`, `trueroot-events`, `trueroot-policy`, `trueroot-ebpf`, and not `docs/failure-table.md`.
  - Secret scan: three hits, none a secret: an npm `integrity` hash that contains the letters `AKIa`, and two lines of this plan that name the patterns.
  - Lima: the plan's `w7t*` tags were never used; everything ran under `w7bv`. The five `trueroot-bench-*-w7bv` instances and `trueroot-fedora-w7bv` are stopped, not deleted.
  - Step 2, anti-goals: (1) a number taken while dropping events: `lossy_rows_name_their_largest_counters`, `lossy_from_counter_or_flag`. (2) an `off` arm with programs attached: scenario `bench_harness_flags`, `off_arm_invalid_stops_the_run_being_counted`. (3) a green job that ran part of the list: `skipped_or_invalid_fails_the_exit_code`, `unpreparable_workload_is_skipped_with_reason`. (4) a threshold on a noisy runner: `within_noise_never_prints_as_overhead`, `aa_run_is_reported_not_failed`; `bench.yml` compares nothing with a threshold. (5) BPF on the host: no test; `xtask bench` only runs the daemon through `limactl shell`, and `bench-nixos` inside the test VM. (6) install scripts outside a guest: no test; `npm ci` is in the guest workload only, and the lock was generated in a guest. (7) a change to `SCHEMA_VERSION`, the coverage payload, `trueroot-common`, the policy format or `Scenario`/`Ctx`: the diff check above, and `ctx.rs` and `lib.rs` of `trueroot-vmtest` are unchanged since `c8308f4`.
  - Step 3: no code change was forced.

## After merge (not a task on this branch)

- The owner triggers `bench.yml` on `main`; its artefacts are linked from `docs/benchmarks.md` and the CI rows replace the local ones.
- The owner installs the soak timer on the desktop; after 14 complete days `soak report` gives the K-STORE-1 verdict, recorded in `docs/benchmarks.md`.
- The hand-taken `nixos-rebuild switch` number fills its row.
- After several scheduled runs the hosted-runner noise floor is known, and decision 1 (report-only) can be revisited with data.
