# W8: ECS sink limits — design

Reader: whoever plans and builds W8 in `~/src/trueroot`. Doc type: design (what and why, with the decided parts of the how). Out of scope: W6 log forwarding, any `SCHEMA_VERSION` change, the store's own retention.

## Intent

The ECS JSON-lines files under `ecs_dir` (default `/var/log/trueroot/ecs`) have no retention, no size cap and no burst limit; Phase 1 test bursts wrote ~435 KB/s. Plan Appendix A makes this (W8) a blocker for enabling the NixOS module on a real host. W8 bounds the files, keeps every loss visible in coverage (P3), and bundles three final-review follow-ups that touch the same paths.

**What the files are for (decided, the owner 2026-11-25):** a feed that a log shipper (Wazuh agent, Vector, …) tails and forwards. The SQLite store (30 days, 2 GiB cap, ENOSPC degrade-and-resume) is the system of record. So ECS keeps only enough for a shipper to catch up after a short outage, and may drop lines in a burst as long as every drop is counted.

## Goals

1. ECS disk use never exceeds a configured cap (plus at most one chunk of slack), whatever the event rate.
2. Old ECS data ages out after a configured number of days.
3. A burst cannot flush the history a lagging shipper has not read yet.
4. ECS always keeps writing the newest events while the disk has room; it never goes blind until midnight.
5. Every ECS line not written (rate limit, cap/ENOSPC, write error) is counted, shown in `trueroot status`, and makes coverage read `degraded` on that tick.
6. An ECS problem never stops the store (the record) or the hooks.
7. Bundled: M4, M6, and a test for the module's status-wait expiry (below).

## Non-goals

- Forwarding/shipping (W6). Dedup or aggregation of events (would add a field to the ECS shape → `SCHEMA_VERSION` bump).
- Changing the store's retention, cap or its `retention_days` meaning.
- Compression of rotated chunks.

## Anti-goals (a failure even if it "works")

- A cap reached early in the day silences ECS for the rest of the day.
- Rate-limiting or cap pressure drops **coverage events or alerts** from ECS — the events that report the drops must get through.
- A drop that shows up nowhere (P3).
- ECS backpressure stalling the store or the ring-buffer reader beyond what exists today.
- A golden-file diff.

## Constraints

- Frozen contracts: `trueroot-events` `SCHEMA_VERSION = 1`; the `coverage` payload shape (`UserspaceDrops { telemetry, alerts }`) cannot gain fields.
- The ECS sink shares the pipeline's single writer thread with the store sink (`pipeline.rs:88`). Any ECS work on that thread (sweeps, retries) must be bounded.
- `Config::parse` ignores unknown keys; the NixOS module passes `services.trueroot.settings` through as TOML (`nix/module.nix:20`), so new config keys need no module option changes.
- Security posture of `open_day` stays: no following symlinks/FIFOs at chunk names, files root-owned, mode as today (`sink.rs:59-115`).
- The static musl binary targets fedora, debian12, ubuntu2404, alma9 and NixOS; the design must not rely on distro tooling.

## Approaches considered

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| A | Mirror the store: whole-day files; sweep deletes oldest days by age/cap, never today; rate limit | Least new code; but when today's file alone hits the cap ECS stops until midnight (violates goal 4) | Rejected |
| **B** | **Size-chunked rotation**: `events-YYYY-MM-DD.N.jsonl`, rotate at a chunk size; sweep deletes oldest chunks by age and total cap, including today's older chunks; token-bucket rate limit for telemetry with counted drops | Never blind, newest data always kept; shippers already follow rotated files. More code than A; file names change | **Chosen (the owner, 2026-11-25)** |
| C | logrotate from the NixOS module | Almost no Rust; but non-NixOS distros stay unbounded and logrotate deletions never reach coverage (P3) | Rejected |
| — | Dedup bursts into one line with a count | Better fidelity for compile storms; needs a new field → schema bump | Out (non-goal) |

## Design (decided parts)

### Files and rotation

- Name: `events-YYYY-MM-DD.N.jsonl`, `N` = 0, 1, 2 … (decimal, no padding) per UTC day. Day still comes from the write-time clock, as today.
- Rotate to `N+1` before a write that would take the current chunk past `ecs_chunk_bytes`. A single line larger than a chunk is still written whole (one `write_all` per line stays the invariant).
- On open (daemon start), resume the highest `N` for today if it is below the chunk size, else start `N+1`. Never truncate an existing chunk.
- Legacy `events-YYYY-MM-DD.jsonl` (pre-W8 name) counts as chunk `-1` of its day: swept like any other chunk, never appended to.

### Sweep (retention + cap)

- Deletes, oldest first (day, then `N` numerically): every chunk whose day is older than `today - ecs_retention_days`; then more oldest chunks until the total size of all ECS chunks is ≤ `ecs_max_bytes`. The current (open) chunk is never deleted.
- Runs: at open, on every rotation, and when a write fails with ENOSPC/EDQUOT (rate-limited to once per few seconds so a full disk does not turn into a sweep per line). After an ENOSPC sweep, the write is retried once.
- **ENOSPC evicts past the cap** (controller's call, 2026-11-25, from "ECS is a disposable feed, newest data first"): the disk can fill while ECS is under `ecs_max_bytes` (a filesystem smaller than the cap, or the store or another writer filling a shared `/var`). The ENOSPC sweep therefore deletes oldest chunks one at a time, ignoring the cap, until the retry succeeds or only the open chunk is left. If only the open chunk is left, rotate (open `N+1`) and delete the old one; if even that fails, count `dropped_full` and wait for the next rate-limited sweep. ECS gives up its own space before anything else.
- Only files matching the chunk/legacy name pattern are touched; anything else in `ecs_dir` is left alone (the harness test at `ctx.rs:643` keeps `keep.txt`).
- Deletions by age/cap are expected operation, not drops: counted in status (`ecs.chunks_deleted`) but not in coverage.

### Rate limit

- Token bucket in **bytes**, refilled at `ecs_rate_bytes_per_s`, capacity `ecs_burst_bytes`. Applies to telemetry (exec/exit) only.
- Alerts and coverage events bypass the bucket (they still count toward the cap and can still fail on ENOSPC). Mirrors the store's priority queue.
- A line refused by the bucket is not written to ECS; it still reaches the store.

### Drop accounting

- New counters in `status.json` → `pipeline.ecs` (status.json is daemon-internal, not frozen): `dropped_rate`, `dropped_full` (ENOSPC/EDQUOT after the retry), `write_errors` (any other I/O error), `dropped_closed` (lines not written because ECS is not open), `bytes` (current total on disk), `chunks_deleted`, plus state `open` and `last_write_full` (the most recent write failed for lack of space).
- Counted drops are returned as `Ok` from the sink, so they are not counted a second time in `sink_failures` (the store sink already works this way).
- **Coverage events are never counted as ECS drops** (controller's call): a coverage event that fails to reach ECS would change `userspace_drops`, which triggers another coverage event on the next 1 s loop, a self-sustaining 1 Hz stream (this loop already exists today under ECS ENOSPC via `sink_failures`; W8 removes it). Failed alert lines do count.
- Coverage: the sum of the four drop counters folds into the existing `userspace_drops.telemetry` (as `sink_failures` already does, `coverage.rs:314-326`). A new drop on a tick ⇒ coverage `degraded` on that tick, by the existing rule (`coverage.rs:197-210`). The per-reason split lives in `status`, not in the frozen payload. Update the `UserspaceDrops::telemetry` doc comment: it now also counts lines the ECS feed did not get (the store may still have them).
- Logging: first drop of each reason, then every 1024th (as `pipeline.rs:93`).

### ECS cannot open ≠ pipeline cannot start

Today an unwritable `ecs_dir` fails `start_pipeline` as a whole (`daemon.rs:550-553`), so the store gets nothing either. W8 changes this: if the ECS sink cannot open, the pipeline starts with the store sink only; `status.json` records `pipeline.ecs.open = false` with the error. Every telemetry/alert line not written while closed counts in `dropped_closed` (controller's call: honest about what the feed lost, and needs no new coverage input), so coverage reads `degraded` on every tick with traffic while ECS is closed. The sink retries opening ECS when a line arrives, at most every 5 s (so fixing permissions recovers without a restart; coverage events guarantee a line at least every `coverage_interval_s` even on an idle host). Plan-time refinement of "on the coverage tick": same effect, no extra plumbing from the daemon into the writer thread.

### Config (all `serde(default)`, ignored-unknown-keys preserved)

| Key | Default (see Open items for how the rate was set) |
|---|---|
| `ecs_retention_days` | 3 |
| `ecs_max_bytes` | 512 MiB |
| `ecs_chunk_bytes` | 64 MiB |
| `ecs_rate_bytes_per_s` | 4 MiB (derived from measured offered load, see Open items; was 256 KiB, then 1 MiB) |
| `ecs_burst_bytes` | 16 MiB |

`retention_days` keeps meaning the store's retention. Invalid combinations (chunk > cap, zero rate) are clamped with a warning, not fatal.

### Bundled follow-ups

- **M4 — `trueroot status` exit code: current state only (the owner, 2026-11-25).** Also exit 1 (the existing "not healthy" code, `status.rs:74-76`) while `pipeline.started` is false, a pipeline thread died (`alive` false), ECS is closed (`ecs.open` false), or ECS's last write failed for lack of space (`ecs.last_write_full`). Drop counters (rate-limited bursts included) never change the exit code; they show in coverage. This avoids a health check flapping 0/1 during a burst, and needs no delta window. Call sites that use `machine.succeed("trueroot status --json")` (`nix/tests/vm.nix:132`, `:220`) and `tests/cli.rs:523` stay valid as long as their scenarios keep ECS open. The final review deferred M4 because "the module's wait relies on the exit code"; it does not: `applyPolicy` waits on `jq -r .pid status.json` (`module.nix:47-58`). The ~14 test call sites of `status` must be checked against the new rule.
- **M6 — failure-table row** "ECS dir unwritable": hooks and store unaffected, ECS closed, coverage `degraded`, `status` exits 1, recovers without restart once writable. Test: a VM scenario.
- **Module status-wait expiry test.** The `applyPolicy` branch that exits 1 after 30 s without a `status.json` for `$MAINPID` (`module.nix:56-58`) has no test. Add one to `nix/tests/vm.nix`.

### Tests (kill-test from Appendix A plus unit coverage)

- Unit: rotation at the boundary; resume-on-open; legacy name sweep; sweep ordering (`.10` after `.9`); never deleting the open chunk; bucket refill and priority bypass; ENOSPC → sweep → retry once; counters.
- VM scenario (new, all distros): a burst plus a small `ecs_max_bytes` keeps the daemon alive, keeps ECS disk use ≤ cap + one chunk, keeps writing the newest events, and reads coverage `degraded` with non-zero `dropped_rate`. The store keeps receiving events throughout.
- VM scenario (new): ECS on a filesystem **smaller** than `ecs_max_bytes` (so ENOSPC hits while under the cap) — the sweep evicts past the cap, `dropped_full` > 0, the newest events keep landing, `status` exits 1 while `last_write_full` holds.
- Existing flood scenarios set a high `ecs_rate_bytes_per_s` in their per-scenario config so the limiter does not change what they assert.
- VM scenario for M6 (above).
- Failure-table rows: "ECS disk full / burst" and "ECS dir unwritable", both tested.
- Harness: `EcsTail`/`ecs_files` (`trueroot-vmtest/src/ctx.rs:338`) must order chunks by (day, N) and tolerate a chunk being deleted while it reads. Prefix `events-` / suffix `.jsonl` already match the new names.

## Left to the builder

- Where the token bucket and sweep live (inside `EcsSink` is the obvious place) and how the counters reach `status.json`.
- How the VM scenario creates a small ECS filesystem (loop-mounted tmpfs/ext4 with a size limit is the likely route) and how the module-expiry test stops the daemon from writing `status.json` in time.
- Exact sweep rate-limit interval on ENOSPC.

## Open items

- **Rate default measured in a VM (2026-11-25, fedora Lima, daemon at defaults: 256 KiB/s, 16 MiB burst).** `pipeline.ecs.bytes` sampled once a second from `status.json` (so each sample can lag one 1 s heartbeat):

  | Phase | Window | Mean bytes/s | Max bytes/s (1 s delta) | `dropped_rate` |
  |---|---|---|---|---|
  | idle | 119 s | 133 | 4710 (startup) | 0 |
  | exec storm (`seq 20000 \| xargs -P8 -n1 sh -c true`, 10.3 s + 3 s tail) | 13 s | 1,499,130 | 3,029,181 | 12,899 |
  | mixed (`find /usr -type f \| head -20000 \| xargs -n1 -P8 file`, 25.1 s + 3 s tail) | 27 s | 259,994 (about 254 KiB/s) | 467,012 | 30,038 more (42,937 total) |

  Decision by the plan's rule (mixed mean above 64 KiB/s, so the next power of two at or above 4 x the mean), applied to the offered load rather than the written mean. The written mean (254 KiB/s) is the old limiter's own rate, so 4 x it (1 MiB/s) was a floor, not an answer. Offered-load estimate from the figures above: the mixed phase dropped 30,038 lines at about 500-720 B per line (about 500 B in the Task 5 disk-full run, about 720 B in the storm: 19.5 MB over 40,000 - 12,899 lines), so offered = (7.0 MB written + 30,038 x 500-720 B) / 27 s, about 0.82-1.06 MB/s (decimal), which is 0.78-1.01 MiB/s. 4 x that is 3.1-4.04 MiB/s (3.1 MiB/s at 500 B per line, 3.6 at 610 B, 4.04 at 720 B; one unit throughout, MiB = 2^20 bytes). The rule's next power of two is 4 MiB/s for the lower and middle of that range and 8 MiB/s only at the very top (720 B per line, 4.04 MiB/s, just over 4). `ecs_rate_bytes_per_s` = 4 MiB/s was chosen as the conservative end of the rule; revisit on dogfooding. `ecs_burst_bytes` stays 16 MiB (4 s at the new rate).

  Caveats: these are VM numbers; real-desktop numbers come from dogfooding, and the default should be revisited then. The mixed and storm phases ran with the limiter active (it dropped lines in both), so the written means are bounded by the 256 KiB/s limit plus the burst; the offered-load figure above is an estimate from drop counts and assumed line sizes, not a direct measurement. The idle phase is not limiter-bound and is the only unbiased number: about 133 B/s. Plan Task 7 also named an idle plus `cargo build` measurement; the task brief replaced it with the three phases above.
