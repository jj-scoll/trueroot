# W8 ECS Sink Limits Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bound the ECS JSON-lines feed (size-chunked rotation, age/cap sweep, telemetry rate limit), count every line it misses into coverage, keep the store running when ECS cannot open, and make `trueroot status` exit 1 on unhealthy pipeline state (M4), with failure-table rows (M6) and a module status-wait expiry test.

**Architecture:** Two pure modules (`ecs_chunks`: chunk names, listing, sweep planning; `token_bucket`) feed a reworked `EcsSink` that never fails to construct, owns its counters in an `Arc<EcsStats>`, and returns `Ok` for every counted drop. The daemon publishes those counters as `status.json` → `pipeline.ecs`; coverage folds the drop sum into the frozen `userspace_drops.telemetry`; `trueroot status` reads `pipeline.ecs` state for its exit code.

**Tech Stack:** Rust (workspace in `crates/`), `jiff` dates, `libc`, aya-based daemon; Lima VM harness (`crates/trueroot-vmtest`, `cargo xtask vmtest`); NixOS module + `nixosTest` (`nix/`).

**Spec:** `docs/superpowers/specs/2026-11-25-w8-ecs-sink-limits-design.md` (commit 2ff9e15). Read it before any task.

## Global Constraints

- `trueroot-events` `SCHEMA_VERSION` stays `1`; **no golden-file diff**; `UserspaceDrops` gains no fields (only its doc comment changes).
- Chunk name: `events-YYYY-MM-DD.N.jsonl`, `N` decimal from 0, no padding; legacy `events-YYYY-MM-DD.jsonl` = chunk `-1` of its day (swept, never appended to).
- Order chunks by (day, N) numerically — `.10` after `.9`.
- Never delete the open chunk. Never touch a file in `ecs_dir` that does not parse as a chunk/legacy name, or that is not a regular file.
- Keep `open_day`'s safety: `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, mode `0600`, regular file owned by euid; `ecs_dir` prepared with `secure::ensure_dir(dir, secure::ROOT_UID)`.
- One `write_all` per line; a line larger than a chunk is still written whole; keep `JsonLines`' leading-`\n` after an error.
- Rate limit applies to telemetry only (`event.action` is `exec` or `exit` — reuse `store::is_telemetry`, made `pub(crate)`). Alerts and coverage bypass it.
- Coverage events (`event.action == "coverage"`) are never counted in any ECS drop counter.
- Counted drops return `Ok(())` from the sink (no double count in `sink_failures`).
- Config defaults: `ecs_retention_days = 3`, `ecs_max_bytes = 512 MiB`, `ecs_chunk_bytes = 64 MiB`, `ecs_rate_bytes_per_s = 256 KiB` (superseded: 4 MiB, see the spec's Open items), `ecs_burst_bytes = 16 MiB`. `retention_days` keeps meaning the store's.
- Rate-limit intervals: ECS reopen attempt at most every 5 s; ENOSPC sweep at most every 2 s.
- `status` exit 1 conditions (M4): `!pipeline.started`, `!pipeline.alive`, `!pipeline.ecs.open`, `pipeline.ecs.last_write_full`. Drop counters never affect the exit code.
- All commands run under `nix develop -c` (as CI does). VM runs: fresh `TRUEROOT_VM_TAG=[a-z0-9]{1,12}` per run, never exported globally; delete Lima instances afterwards.
- Commits end with the `Co-Authored-By:` line of the model that wrote them. No `Claude-Session:` lines, no session URLs.

## Review Focus

1. **Wall clock set back a day** (NTP correction): writes continue into the earlier day's highest chunk; the cap still holds; nothing from the "future" day is age-swept wrongly. → Task 1 test `sweep_with_future_day_chunks_respects_cap`, Task 2 test `clock_back_one_day_keeps_writing`.
2. **Restart with existing chunks over a lowered cap** → sweep at open brings the total within `ecs_max_bytes`. → Task 2 test `open_sweeps_existing_chunks_to_cap`.
3. **Odd entries in `ecs_dir`** (`events-garbage.jsonl`, `events-2026-11-25.x.jsonl`, `events-2026-11-25.-2.jsonl`, a directory or symlink with a chunk name, `keep.txt`) → never deleted, never followed; a symlink at the *next* chunk name makes rotation fail into the closed state, not a redirect. → Task 1 test `parse_rejects_odd_names`, Task 2 test `symlink_at_next_chunk_closes_not_follows`.
4. **A single line bigger than `ecs_burst_bytes`** → passes when the bucket is full (draining it to 0), never starves forever. → Task 1 test `oversized_take_passes_when_full`.
5. **UTC midnight while yesterday's chunk N is open** → today starts at `.0`; yesterday's chunks become evictable. → Task 2 test `midnight_starts_chunk_zero_and_old_day_is_evictable`.

---

### Task 1: Pure building blocks — chunk names, sweep planning, token bucket

**Files:**
- Create: `crates/trueroot/src/ecs_chunks.rs`, `crates/trueroot/src/token_bucket.rs`
- Modify: `crates/trueroot/src/lib.rs` (declare both modules `pub`)
- Test: `crates/trueroot/tests/ecs_chunks.rs`

**Interfaces:**
- Produces:
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct ChunkKey { pub day: jiff::civil::Date, pub n: i64 }` (derived `Ord` = (day, n); legacy `n = -1`)
  - `pub fn chunk_name(key: ChunkKey) -> String` (panics/debug-asserts on `n < 0`; legacy is never created)
  - `pub fn parse_chunk_name(name: &str) -> Option<ChunkKey>`
  - `#[derive(Clone, Debug, PartialEq, Eq)] pub struct Chunk { pub key: ChunkKey, pub path: PathBuf, pub bytes: u64 }`
  - `pub fn list_chunks(dir: &Path) -> io::Result<Vec<Chunk>>` — sorted by key; only regular files (`symlink_metadata`), only parsable names
  - `pub fn plan_sweep(chunks: &[Chunk], open: ChunkKey, today: Date, retention_days: u32, max_bytes: u64) -> Vec<ChunkKey>` — oldest first
  - `pub fn oldest_evictable(chunks: &[Chunk], open: ChunkKey) -> Option<ChunkKey>`
  - `pub struct TokenBucket` with `pub fn new(rate_per_s: u64, capacity: u64, now: Instant) -> Self` and `pub fn take(&mut self, n: u64, now: Instant) -> bool`

- [ ] **Step 1: Write the failing tests** in `crates/trueroot/tests/ecs_chunks.rs`:
  - `chunk_name_roundtrip`: `parse_chunk_name(&chunk_name(k)) == Some(k)` for `n` in `[0, 1, 9, 10, 123]`; `chunk_name(ChunkKey{day: 2026-11-25, n: 3}) == "events-2026-11-25.3.jsonl"`.
  - `legacy_name_is_minus_one`: `parse_chunk_name("events-2026-11-25.jsonl") == Some(ChunkKey{day, n: -1})`.
  - `parse_rejects_odd_names`: `None` for `events-garbage.jsonl`, `events-2026-11-25.x.jsonl`, `events-2026-11-25.-2.jsonl`, `events-2026-11-25.01.jsonl` (leading zero), `events-2026-13-01.0.jsonl`, `keep.txt`, `events-2026-11-25.0.jsonl.tmp`.
  - `ordering_is_numeric`: keys `.9` < `.10`; day 2026-11-24 `.50` < 2026-11-25 `-1` < 2026-11-25 `.0`.
  - `list_chunks_skips_dirs_symlinks_and_foreign_files`: tempdir with `events-2026-11-25.0.jsonl` (5 bytes), a dir named `events-2026-11-25.1.jsonl`, a symlink `events-2026-11-25.2.jsonl` → the first file, `keep.txt` → returns exactly one `Chunk` with `bytes == 5`.
  - `sweep_deletes_by_age_then_cap_never_open`: retention 3, today 2026-11-25; chunks 2026-11-21.0 (10), 2026-11-22.0 (10), 2026-11-24.0 (10), 2026-11-25.0 (10, open), `max_bytes = 15` → exactly `[21.0, 22.0, 24.0]` (age pass removes day < 2026-11-22 → 21.0; cap pass: 30 > 15 → 22.0; 20 > 15 → 24.0; 10 ≤ 15 stop).
  - `sweep_never_returns_open_even_over_cap`: only the open chunk, 100 bytes, `max_bytes = 10` → `[]`.
  - `sweep_with_future_day_chunks_respects_cap`: today 2026-11-25, chunks 2026-11-26.0 (10, from a clock set back) and 2026-11-25.0 (10, open), `max_bytes = 10` → `[2026-11-26.0]` (age never removes future days; cap does).
  - `oldest_evictable_skips_open`: only the open chunk → `None`; open + one older → the older.
  - `bucket_allows_burst_then_refills`: `new(100, 1000, t0)`; `take(1000, t0)` true; `take(1, t0)` false; `take(100, t0 + 1s)` true; `take(1, t0 + 1s)` false.
  - `oversized_take_passes_when_full`: `new(100, 1000, t0)`; `take(5000, t0)` true (bucket was full → drains to 0); `take(1, t0)` false; after `t0 + 10s`, `take(5000, …)` true again.

- [ ] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot --test ecs_chunks`
  Expected: compile errors for the missing modules `ecs_chunks` / `token_bucket` (no other errors).

- [ ] **Step 3: Implement both modules.** `plan_sweep`: first every non-open chunk with `day < today − retention_days`, then oldest remaining non-open chunks until `sum(bytes of remaining) ≤ max_bytes`. `TokenBucket`: tokens capped at `capacity`, refilled `rate_per_s × elapsed`; `take(n)` succeeds if `tokens ≥ n`, or if `tokens == capacity` (full) — then sets tokens to 0.

- [ ] **Step 4: Run to verify they pass**
  Run: `nix develop -c cargo test -p trueroot --test ecs_chunks`
  Expected: all 11 pass.

- [ ] **Step 5: Commit** `feat(ecs): chunk naming, sweep planning and token bucket`

---

### Task 2: `EcsSink` — chunked rotation, sweep, config limits

**Files:**
- Modify: `crates/trueroot/src/sink.rs` (rework `EcsSink`, keep `JsonLines` as is), `crates/trueroot/src/config.rs` (5 keys + `ecs_limits`)
- Modify: `crates/trueroot/tests/pipeline.rs` (existing `ecs_sink_*` tests: expected file names become `events-YYYY-MM-DD.0.jsonl`; `EcsSink::open` → `EcsSink::new`)
- Test: `crates/trueroot/tests/ecs_sink.rs` (own minimal `FakeClock` with `now_utc` + settable time; copy the 15-line pattern from `tests/pipeline.rs:27-55`)

**Interfaces:**
- Consumes: Task 1's `ChunkKey`, `chunk_name`, `list_chunks`, `plan_sweep`.
- Produces:
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub struct EcsLimits { pub retention_days: u32, pub max_bytes: u64, pub chunk_bytes: u64, pub rate_bytes_per_s: u64, pub burst_bytes: u64, pub reopen_every: Duration, pub full_sweep_every: Duration }` (the two intervals are not config keys; tests set them to zero)
  - `impl Config { pub fn ecs_limits(&self) -> EcsLimits }` — `reopen_every = 5 s`, `full_sweep_every = 2 s`; clamps with `log::warn!`: `chunk_bytes` to `[64 KiB, max(64 KiB, max_bytes / 2)]`, `rate_bytes_per_s ≥ 1 KiB`, `burst_bytes ≥ 64 KiB`, `retention_days` saturating to `u32`. Test: `ecs_limits_clamps` in `tests/ecs_sink.rs` (chunk 10 GiB with cap 512 MiB → 256 MiB; rate 0 → 1 KiB).
  - `impl EcsSink { pub fn new(dir: &Path, clock: Arc<dyn Clock>, limits: EcsLimits) -> Self }` — never fails: when the dir or chunk cannot be opened it returns a sink with `stats.open = false` and `stats.error` set, whose writes return `Ok` (Task 3 adds counting and reopen).
  - `impl EcsSink { pub fn stats(&self) -> Arc<EcsStats> }` (struct defined here with the fields below; Task 3 fills the drop counters)
  - `#[derive(Default, Debug)] pub struct EcsStats { pub open: AtomicBool, pub last_write_full: AtomicBool, pub bytes: AtomicU64, pub chunks_deleted: AtomicU64, pub dropped_rate: AtomicU64, pub dropped_full: AtomicU64, pub dropped_closed: AtomicU64, pub write_errors: AtomicU64, pub error: Mutex<Option<String>> }`

- [ ] **Step 1: Write the failing tests** in `crates/trueroot/tests/ecs_sink.rs` (tempdir per test; tiny limits, e.g. `chunk_bytes = 4096`, `max_bytes = 16384`, rate/burst huge so this task is rate-free):
  - `writes_go_to_chunk_zero`: one event → `events-2026-11-25.0.jsonl` exists with one valid JSON line.
  - `rotates_before_exceeding_chunk_bytes`: write events until > 3 × chunk_bytes → chunks `.0 .. .3` exist; every non-last chunk `≤ chunk_bytes`; each line parses.
  - `oversized_line_written_whole`: one event whose serialized size > `chunk_bytes` (long `process.args`) → lands whole in a chunk; next event goes to the next chunk.
  - `resume_highest_chunk_on_new`: pre-create `.0` (full-size) and `.1` (100 bytes) → new sink appends to `.1`; with `.1` ≥ chunk_bytes → starts `.2`. Never truncates.
  - `open_sweeps_existing_chunks_to_cap`: pre-create 8 chunks of 4096 bytes today (total 32 KiB) → after `new` with `max_bytes = 16384`, total of remaining chunks ≤ 16384 and `stats().chunks_deleted ≥ 4`.
  - `rotation_sweeps_by_age_and_cap`: pre-create `events-2026-11-20.jsonl` (legacy) and `events-2026-11-21.0.jsonl`; retention 3 → both deleted at `new`; `keep.txt` survives.
  - `total_stays_within_cap_plus_one_chunk`: write 200 KiB of events with `max_bytes = 16384`, `chunk_bytes = 4096` → `sum(list_chunks) ≤ 16384 + 4096` after every write (check every 50 writes); `stats().bytes` equals that sum.
  - `midnight_starts_chunk_zero_and_old_day_is_evictable`: write at 23:59 into `2026-11-24.2`, set clock to `2026-11-25T00:00:01Z`, write → `2026-11-25.0` created; with a cap that forces eviction, `2026-11-24.*` chunks are deleted before any `2026-11-25` chunk.
  - `clock_back_one_day_keeps_writing`: write on 2026-11-25, set clock to 2026-11-24, write → line lands in a `2026-11-24.N` chunk; no error; total ≤ cap + chunk.
  - `symlink_at_next_chunk_closes_not_follows`: fill `.0` to the chunk size, plant symlink `events-<today>.1.jsonl` → `/tmp/<unique>` target; next write → target file not created/written, `stats().open == false`, `stats().error` mentions the path.

- [ ] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot --test ecs_sink`
  Expected: compile errors for `EcsSink::new`, `EcsLimits`, `EcsStats` only.

- [ ] **Step 3: Implement** config keys (all `serde(default)`, defaults from Global Constraints) and `ecs_limits`; rework `EcsSink`: `open_day` becomes `open_chunk(dir, ChunkKey)` with identical safety checks; `new` runs `secure::ensure_dir`, sweeps (`plan_sweep`), resumes or starts the chunk, initialises `stats.bytes` from `list_chunks`; `write` rotates on day change or when `cur_bytes > 0 && cur_bytes + line_len > chunk_bytes`, sweeping after each rotation. To know `line_len` before writing, serialize the line first (split `JsonLines::write_event` into `encode(&Event) -> io::Result<Vec<u8>>` + `write_line(&[u8])`, behaviour unchanged).

- [ ] **Step 4: Run to verify they pass, plus the existing sink tests**
  Run: `nix develop -c cargo test -p trueroot --test ecs_sink --test pipeline`
  Expected: all pass.

- [ ] **Step 5: Commit** `feat(ecs): size-chunked rotation with age/cap sweep`

---

### Task 3: `EcsSink` — rate limit, ENOSPC eviction, closed state, drop accounting

**Files:**
- Modify: `crates/trueroot/src/sink.rs`, `crates/trueroot/src/store.rs:100` (`is_telemetry` → `pub(crate)`)
- Test: `crates/trueroot/tests/ecs_sink.rs` (add)

**Interfaces:**
- Consumes: Task 1 `TokenBucket`, `oldest_evictable`; Task 2 `EcsSink`, `EcsStats`.
- Produces: `impl EcsSink { #[doc(hidden)] pub fn inject_write_error_for_test(&mut self, kind: Option<io::ErrorKind>) }` — when `Some`, the next file write fails with that `raw_os_error` mapping (`StorageFull` → `ENOSPC`); used only by tests. (Real ENOSPC is proven in Task 5's VM scenario.)

- [ ] **Step 1: Write the failing tests** (add to `tests/ecs_sink.rs`; helper events: `exec_event()`, `alert_event()`, `coverage_event()` built with `trueroot_events::Event` constructors):
  - `rate_limit_drops_telemetry_only`: rate 1 KiB/s, burst 64 KiB; write exec events totalling 256 KiB at one instant → `dropped_rate > 0`; then 10 alerts and 10 coverage events → all 20 appear in the files; `dropped_rate` unchanged by them; `write()` returned `Ok` every time.
  - `enospc_evicts_past_cap_then_retries`: cap huge (so the normal sweep deletes nothing), 3 full older chunks + open chunk; inject `StorageFull` once → that write lands, ≥ 1 older chunk deleted, `dropped_full == 0`, `last_write_full == false`.
  - `enospc_with_only_open_chunk_rotates_and_deletes_old`: only the open chunk (non-empty); inject `StorageFull` once → old open chunk deleted, line lands in `.N+1`.
  - `enospc_persisting_counts_dropped_full`: inject `StorageFull` persistently → `dropped_full` increments per telemetry/alert line, `last_write_full == true`; a coverage event does not increment it; clear the injection → next write lands, `last_write_full == false`. (Limits use `full_sweep_every = 0`.)
  - `full_sweep_is_rate_limited`: `full_sweep_every = 1 h`, 3 older chunks, persistent `StorageFull` → after 10 writes, at most one sweep's worth of deletions happened (`chunks_deleted` ≤ 3 and unchanged between write 2 and write 10).
  - `other_write_errors_count_write_errors`: inject `PermissionDenied` → `write_errors` +1, `Ok` returned.
  - `closed_dir_counts_dropped_closed_and_reopens`: `ecs_dir` is a regular file (unopenable), `reopen_every = 0` → `new` gives `open == false`, `error` set; exec + alert writes → `dropped_closed == 2`; coverage write → still 2; replace the file with a directory, write → `open == true`, line lands.
  - `reopen_is_rate_limited`: as above with `reopen_every = 1 h` → after the directory is restored, writes still count `dropped_closed` (no reopen attempt yet).
  - `counted_drops_never_err`: across all the above, assert every `write()` returned `Ok(())`.

- [ ] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot --test ecs_sink`
  Expected: the 9 new tests fail (missing method / assertion failures), Task 2's tests still pass.

- [ ] **Step 3: Implement** the write path in this order: (1) closed → reopen attempt if `reopen_every` has passed since the last attempt, else count `dropped_closed` (non-coverage) and return `Ok`; (2) telemetry and `!bucket.take(len)` → `dropped_rate`, `Ok`; (3) rotation (Task 2); (4) write; on `ENOSPC`/`EDQUOT` and `full_sweep_every` passed since the last full-sweep: loop { evict `oldest_evictable` → retry } until success or none left; if none left and the open chunk is non-empty, rotate to `N+1`, delete the old one, retry; still failing → `dropped_full` (non-coverage), `last_write_full = true`; other errors → `write_errors` (non-coverage); a rotation/open error → closed state with `error`. Successful write → `last_write_full = false`, `bytes += len`. Log the first drop of each reason, then every 1024th.

- [ ] **Step 4: Run to verify they pass**
  Run: `nix develop -c cargo test -p trueroot --test ecs_sink --test pipeline`
  Expected: all pass.

- [ ] **Step 5: Commit** `feat(ecs): telemetry rate limit, ENOSPC eviction, closed state, counted drops`

---

### Task 4: Daemon, status and coverage wiring (incl. M4)

**Files:**
- Modify: `crates/trueroot/src/daemon.rs:538-570` (`start_pipeline`), `:272-273` (publish ECS stats)
- Modify: `crates/trueroot/src/status.rs` (`EcsStatus`, `PipelineStatus.ecs`)
- Modify: `crates/trueroot/src/coverage.rs:314-326` (fold ECS drops)
- Modify: `crates/trueroot-events/src/coverage.rs:92-94` (doc comment only)
- Modify: `crates/trueroot/src/cli/status.rs` (exit code, text line)
- Test: `crates/trueroot/tests/cli.rs` (add), `crates/trueroot/src/coverage.rs` tests or `crates/trueroot/tests/coverage.rs` (wherever `snapshot_from_status` is tested today)

**Interfaces:**
- Consumes: `EcsSink::new`, `EcsSink::stats`, `EcsStats`.
- Produces:
  - `#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)] pub struct EcsStatus { pub open: bool, pub error: Option<String>, pub last_write_full: bool, pub bytes: u64, pub chunks_deleted: u64, pub dropped_rate: u64, pub dropped_full: u64, pub dropped_closed: u64, pub write_errors: u64 }` with `pub fn dropped(&self) -> u64` (saturating sum of the four drop counters) and `pub fn from_stats(s: &EcsStats) -> Self`
  - `PipelineStatus { …, pub ecs: EcsStatus }`
  - `fn start_pipeline(...) -> Result<(Pipeline, Arc<EcsStats>)>` — ECS no longer an error path; `ensure_dir` moves into `EcsSink`.

- [ ] **Step 1: Write the failing tests**
  - cli.rs `status_exit_1_when_ecs_closed`: write a status.json (existing `write_status_with` helper) at T2, fresh heartbeat, `pipeline.started = true, alive = true, ecs.open = false, ecs.error = Some("…")` → exit 1; text output contains `ecs: CLOSED`.
  - cli.rs `status_exit_1_when_ecs_last_write_full`: `ecs.open = true, last_write_full = true` → exit 1.
  - cli.rs `status_exit_1_when_pipeline_not_started` and `status_exit_1_when_pipeline_thread_died` (`started = true, alive = false`).
  - cli.rs `status_exit_0_with_rate_drops`: `ecs.open = true`, `dropped_rate = 5000` → exit 0; text output contains `dropped rate 5000`.
  - Existing cli.rs exit-0 tests: set `pipeline.started = true, alive = true, ecs.open = true` in their fixture so they keep asserting 0 (update `write_status_with`'s default fixture, not each test).
  - coverage `snapshot_folds_ecs_drops_into_telemetry`: status with `ecs.dropped_rate = 2, dropped_full = 3, dropped_closed = 5, write_errors = 7` and zero other drops → `userspace_drops.telemetry == 17`.

- [ ] **Step 2: Run to verify they fail**
  Run: `nix develop -c cargo test -p trueroot --test cli` then the coverage test's target
  Expected: new tests fail on missing `ecs` field / wrong exit code.

- [ ] **Step 3: Implement.** `start_pipeline` builds `EcsSink::new(&cfg.ecs_dir, clock, cfg.ecs_limits())`, keeps `sink.stats()`, returns it with the pipeline; the heartbeat path sets `status.pipeline.ecs = EcsStatus::from_stats(&ecs)`. Coverage adds `status.pipeline.ecs.dropped()` to the telemetry sum and updates the comment there. `UserspaceDrops::telemetry` doc: "…lost before they reached the store, or that the ECS feed did not get (the store may still hold those)". `cli/status.rs`: render `ecs: open, {bytes} bytes; dropped rate {}, full {}, closed {}, write errors {}; chunks deleted {}` or `ecs: CLOSED: {error}` (sanitized like the pipeline error) and `ecs: LAST WRITE FAILED: disk full`; exit `u8::from(tier != T2 || stale || pipeline_unhealthy)` where `pipeline_unhealthy = !p.started || !p.alive || !p.ecs.open || p.ecs.last_write_full`.

- [ ] **Step 4: Run the whole workspace**
  Run: `nix develop -c cargo test --workspace`
  Expected: `failed 0` (the 373 previous tests plus the new ones).

- [ ] **Step 5: Commit** `feat(status): publish ECS state; status exits 1 on unhealthy pipeline (M4)`

---

### Task 5: VM harness, scenarios and failure-table rows (M6)

**Files:**
- Modify: `crates/trueroot-vmtest/src/ctx.rs:34-38` (doc comment), `:338-356` (`ecs_files` order by `ChunkKey`), `EcsTail::poll` (malformed line → skip + `eprintln!` + count in a `malformed: usize` field, no error)
- Create: `crates/trueroot-vmtest/src/scenarios/ecs.rs` (+ register in `scenarios/mod.rs`)
- Modify: `crates/trueroot-vmtest/src/scenarios/failure.rs:483-501` (`Tmpfs::mount` takes a `size: &str`; existing caller passes `"4m"`)
- Modify: flood scenarios that wait for exec/exit events after > 1000 execs: add `ecs_rate_bytes_per_s = 1073741824\necs_burst_bytes = 1073741824\n` to their config string (find with `rg -n 'exec_true\(|for _ in 0\.\.[0-9]{4}' crates/trueroot-vmtest/src/scenarios`)
- Modify: `docs/failure-table.md` (two rows)

**Interfaces:**
- Consumes: `trueroot::ecs_chunks::{parse_chunk_name, ChunkKey}`; `status.json` → `pipeline.ecs.*` (Task 4); `policy::{begin, end}`, `failure::{Tmpfs, exec_true}` (make `pub(super)`).
- Produces: scenarios `ecs_burst_bounded`, `ecs_disk_full_evicts_past_cap`, `ecs_dir_unwritable_store_continues` (all distros).

- [ ] **Step 1: Write the scenarios**
  - `ecs_burst_bounded`: config `ecs_max_bytes = 2097152`, `ecs_chunk_bytes = 262144`, `ecs_rate_bytes_per_s = 4096`, `ecs_burst_bytes = 65536`, `coverage_interval_s = 3600`. Run `exec_true(3000)`. Assert: daemon alive and beating; `status.pipeline.ecs.dropped_rate > 0`; a coverage event with `status == Degraded` arrives `WITHIN`; total size of ECS chunks ≤ 2097152 + 262144; the store was unaffected (`status.store.degraded == false`, `status.store.dropped_telemetry == 0`); `agent_opens_canary` alert still appears in ECS (alerts bypass); `trueroot status` exits 0 (rate drops never change the exit code).
  - `ecs_disk_full_evicts_past_cap`: `Tmpfs::mount(ECS_DIR, "2m")` before `begin`; config `ecs_max_bytes = 67108864` (cap ≫ fs), `ecs_chunk_bytes = 262144`, rate/burst 1 GiB. Exec until `ecs.chunks_deleted > 0` (bounded 30 s). Assert: `ecs.bytes` < 2 MiB when the first deletion is seen (eviction happened under the cap, i.e. via ENOSPC); daemon alive and beating; newest events still land (an exec of a uniquely named `/tmp/<tag>-marker` copy of `/bin/true` appears in ECS after eviction). Print `dropped_full` and `last_write_full` for the log; the status exit code on a full ECS disk is covered by Task 4's unit test.
  - `ecs_dir_unwritable_store_continues`: before `begin`, replace `ECS_DIR` with a regular file (restore a directory at the end, even on failure — use a guard). Assert: `status.pipeline.started == true`, `ecs.open == false`, `trueroot status` exits 1, after `exec_true(50)` `ecs.dropped_closed > 0` and `status.store.dropped_telemetry == 0`; then restore the directory, wait ≤ 10 s → `ecs.open == true`, an exec run after that appears in ECS, `trueroot status` exits 0. (The coverage fold is unit-tested in Task 4.)

- [ ] **Step 2: Add failure-table rows**
  `| ECS disk full or burst | ECS evicts its own oldest chunks (past the cap on ENOSPC), keeps writing the newest events; burst telemetry over the rate limit is dropped and counted; coverage `degraded`; store and verdicts unaffected | `ecs_burst_bounded`, `ecs_disk_full_evicts_past_cap` |`
  `| ECS dir unwritable | Store, hooks and heartbeat unaffected; ECS closed, lines counted in `dropped_closed`, coverage `degraded`, `trueroot status` exits 1; recovers without restart once writable | `ecs_dir_unwritable_store_continues` |`

- [ ] **Step 3: Run the new scenarios on one distro**
  Run: `TRUEROOT_VM_TAG=w8a$RANDOM nix develop -c cargo xtask vmtest --distro fedora --scenario all`
  Expected: `vmtest fedora: 46 passed, 0 failed`. Then `nix develop -c cargo xtask failure-table-check` → `13 rows, 10 tested, 3 pending (W2, W5)`. Delete the Lima instance.

- [ ] **Step 4: Commit** `test(vm): ECS burst, disk-full and unwritable-dir scenarios; failure-table rows (M6)`

---

### Task 6: NixOS module status-wait expiry test

**Files:**
- Modify: `nix/tests/vm.nix` (new specialisation `nostatus` + subtest `nixos_policy_wait_expiry`)

**Interfaces:**
- Consumes: the `applyPolicy` message `did not write … within 30s` (`nix/module.nix:57`).

- [ ] **Step 1: Write the subtest.** Specialisation `nostatus`: `services.trueroot.package` = a wrapper package whose `bin/trueroot` execs `sleep infinity` for the `daemon` subcommand and the real binary otherwise; `services.trueroot.policy` = a policy file whose bytes differ from the current `active.toml` (e.g. the shipped policy plus a trailing comment line), so `applyPolicy` does not exit early at its `cmp`. Subtest: switch to `nostatus`, `machine.wait_until_succeeds("journalctl -u trueroot -b --no-pager | grep -q 'did not write'", timeout=60)`; assert the service is still `active` (the `-` prefix keeps a failed `ExecStartPost` non-fatal); switch back to the base configuration and `wait_until_succeeds("trueroot status --json")`.

- [ ] **Step 2: Run**
  Run: `nix develop -c nix flake check -L`
  Expected: exit 0; the log shows `subtest: nixos_policy_wait_expiry` and `vmtest nixos: 46 passed, 0 failed`.

- [ ] **Step 3: Commit** `test(nix): module status-wait expiry`

---

### Task 7: Measure rates, set defaults, docs, final gate

**Files:**
- Modify (only if the measurement says so): `crates/trueroot/src/config.rs` defaults
- Modify: `docs/superpowers/specs/2026-11-25-w8-ecs-sink-limits-design.md` (Open items → measured numbers), `docs/plans/2026-11-24-lineage-phase0-core.md` Appendix A (W8 row: done, link this plan), `docs/limitations.md` (ECS feed is lossy by design; files rotate by size; ship them promptly)

- [ ] **Step 1: Measure** in a fresh fedora Lima instance with the daemon running at defaults: sample `pipeline.ecs.bytes` every second for 120 s idle, then during `seq 20000 | xargs -P8 -n1 sh -c true` (exec storm), then during `find /usr -type f | head -20000 | xargs -n1 -P8 file >/dev/null` (mixed). Record per-phase mean and max bytes/s and `dropped_rate`.

- [ ] **Step 2: Decide.** Keep `ecs_rate_bytes_per_s = 256 KiB` if the mixed phase's mean ≤ 64 KiB/s; otherwise set it to the next power of two ≥ 4 × that mean. Write the numbers and the decision into the spec's Open items, noting they are VM numbers and real-desktop numbers come from dogfooding.

- [ ] **Step 3: Final gate** (each must exit 0; paste the summary lines)
  - `nix develop -c cargo fmt --check`
  - `nix develop -c cargo clippy --workspace -- -D warnings`
  - `nix develop -c cargo test --workspace` → `failed 0`
  - `nix develop -c cargo xtask failure-table-check` → `13 rows, 10 tested, 3 pending (W2, W5)`
  - `nix develop -c cargo deny check licenses`
  - `TRUEROOT_VM_TAG=w8g$RANDOM nix develop -c cargo xtask vmtest --scenario all --jobs 3` → each distro `0 failed` (46 / nolsm 42 expected)
  - `nix develop -c nix flake check -L` → exit 0
  - `limactl list` shows no instances with this run's tag.
  - Secret scan of the diff: `git diff 2ff9e15.. | rg -n -i 'AKIA|BEGIN .*PRIVATE|claude-session|session_'` → no matches.

- [ ] **Step 4: Commit** `docs(w8): measured ECS rates, limitations, Appendix A status`
