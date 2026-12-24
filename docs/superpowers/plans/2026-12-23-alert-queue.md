# Alerts survive a full pipeline queue: implementation plan (PR 1)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** when the pipeline queue is full, the ring reader holds kernel alerts and drops only telemetry, and an alert that is lost all the same is counted as an alert.

**Architecture:** userspace only. `Feed` (`crates/trueroot/src/kernel_maps.rs`) already holds records in order while the reader catches up at start. After that its budget is 0. It gets a second, higher limit that only alerts may use, so held alerts still go out before anything newer. A new counter carries alerts lost past that limit to the coverage event.

**Tech Stack:** Rust, `std::sync::mpsc::sync_channel`, the Lima VM harness (`cargo xtask vmtest`).

**Spec:** `docs/superpowers/specs/2026-12-23-alert-delivery-design.md`, sections 1, 2, 5 and 7. Section 3 (the overflow ring) is PR 2 and has its own plan.

## Global Constraints

- An alert is `KIND_POLICY_MATCH`, `KIND_LAUNCH_GUARD`, `KIND_SELF_PROTECTION`, `KIND_AV_HIT`, or a `KIND_NET_CONN` whose verdict is `WOULD_DENY`. Allow matches of the policy are included. File changes are not.
- Room for alerts: 1 MiB (`1 << 20` bytes of records), on top of the start budget.
- Past it the **newest** alert is dropped and counted in `pipeline.queue_dropped_alerts`, which feeds `userspace_drops.alerts`. `queue_drops` then means telemetry only.
- The coverage event's schema does not change. No eBPF change.
- `--test-*` switches exist only under the `vm-tests` feature.
- `target` is a link to `/storage/cache/trueroot-alert-path/target`. Nothing is built on `/home` or `/tmp`.
- VM runs: `TRUEROOT_VM_TAG=fullring CARGO_BUILD_JOBS=8 nice -n 5 nix develop -c cargo xtask vmtest --distro <leg> --scenario <name>`.
- Gates before the push: `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo xtask failure-table-check`, `cargo xtask sigma-boundary-check`.

## Review Focus

1. **A tagged process floods alerts on purpose.** Memory stays bounded and the loss reads as lost alerts, not telemetry. Pinned by `alerts_past_the_queue_room_are_counted` (Task 3).
2. **A burst while the reader is still catching up at start.** Telemetry that used the whole start budget must not take the alerts' room. Pinned by `a_start_backlog_past_its_budget_still_keeps_alerts` (Task 2).
3. **A stop while alerts are held.** They are out of the ring, so they must be handed over. Pinned by `a_stop_hands_over_held_alerts` (Task 2).
4. **Ordinary allowed connects on a busy host.** They share `KIND_NET_CONN` with egress alerts and must not use their room. Pinned by `what_counts_as_an_alert` (Task 2).
5. **An alert that waits behind the start mark.** The mark must still end the catch-up, or a missing canary is excused for ever. Pinned by `an_alert_behind_the_start_mark_is_kept_and_the_mark_still_goes_out` (Task 2).

---

### Task 1: a scenario that shows the loss

**Files:**
- Modify: `crates/trueroot/src/pipeline.rs` (`Taps`, decoder thread), `crates/trueroot/src/loader.rs` (`TestSwitches`), `crates/trueroot/src/main.rs` (`Cmd::Daemon`, both places), `crates/trueroot/src/daemon.rs` (`let taps = Taps {`), `xtask/src/test_switches.rs` (`SWITCHES`)
- Modify: `crates/trueroot-vmtest/src/scenarios/policy.rs`
- Test: `crates/trueroot/tests/pipeline.rs`

**Interfaces:**
- Produces: `Taps.pause: Duration` (the decoder sleeps this long before its first record; default zero), `TestSwitches.pause_decoder_ms: u64`, `--test-pause-decoder-ms <ms>` (hidden, default 0), and in `policy.rs` `fn fill_queue(ctx: &Ctx) -> Result<()>`.

- [ ] **Step 1: write the failing pipeline test** `a_paused_decoder_leaves_the_queue_full` in `tests/pipeline.rs`: start with `queue = 4` and `Taps { pause: Duration::from_millis(500), ..Taps::default() }`; send four exec records with `try_send`; assert the fifth is `Err(TrySendError::Full(_))`; `shutdown()`; assert the sink got 4 events.
- [ ] **Step 2:** `nix develop -c cargo test -p trueroot --test pipeline a_paused_decoder` → does not compile: no field `pause`. Add the field without using it, run again → FAIL: the fifth send succeeds, or fewer than 4 slots are taken.
- [ ] **Step 3:** sleep `taps.pause` in the decoder thread before `for buf in raw_rx`. Run again → PASS.
- [ ] **Step 4:** add the switch to `main.rs` only, run `nix develop -c cargo test -p xtask test_switches` → `list_matches_the_daemon_switches` FAILS. Add `"test-pause-decoder-ms"` to `SWITCHES` → PASS. Wire it through `TestSwitches` to `Taps.pause`.
- [ ] **Step 5: commit** `vmtest: a switch that pauses the decoder`.
- [ ] **Step 6: write the scenario** `policy_alert_survives_full_queue`, on all legs, next to the full-ring ones:

  - Start: `begin_with(ctx, "coverage_interval_s = 3600\n", None, &["--test-pause-decoder-ms", "20000"])`.
  - `fill_queue`: `super::coverage::flood` until `status.json` has `pipeline.queue_drops > 0`; then `drops.policy_match` must be 0. The reader keeps emptying the ring, so the ring is not what is full.
  - `sh_in(AGENT, CAT_CANARY)` exits 0; at most 19 s since the daemon was ready (the pause began up to 1 s before that).
  - `wait_event` for the policy event on `CANARY`, for the rest of the pause plus `EV`: rule `audit.canary`, tag `Agent`, exactly one such event.
  - No `exec` event has the agent's pid. Its exec record is telemetry and was refused, which shows the queue was full when the canary was opened.
  - `pipeline.queue_dropped_alerts` is `Some(0)`, and a coverage event has `userspace_drops.telemetry > 0`, `userspace_drops.alerts == 0` and status `Degraded`.

- [ ] **Step 7: run it on today's `Feed`**, on `fedora`. Expected: FAIL at "no policy event", with `queue_drops` above 0 in the output. **If it passes, stop: PR 1's premise is wrong. Report it and build nothing more.** Leave the scenario uncommitted until Task 2 makes it pass.

### Task 2: the queue keeps alerts

**Files:** Modify and test in `crates/trueroot/src/kernel_maps.rs`; modify `crates/trueroot/src/daemon.rs` (`RingCounters {`).

**Interfaces:**
- Produces: `const ALERT_ROOM: usize = 1 << 20;`, `fn is_alert(rec: &[u8]) -> bool`, `RingCounters.queue_dropped_alerts: Arc<AtomicU64>`, `Feed::new(tx, queue_drops, queue_dropped_alerts, budget)`.

- [ ] **Step 1: give the test records a kind.** The rig sends a bare `u32`, whose low half would now be read as the kind. New helpers: `rec(kind: u16, id: u16, len: usize) -> Vec<u8>` (kind in bytes 0..2, id in 2..4, native endian, zeros up to `len`) and `Rig::alert(id, len)`. `Rig::send` and `stop` use `rec(KIND_EXIT, id, 4)`, so every size in the existing tests stays as it is. Run the module's tests → all PASS, with no change to `Feed`.
- [ ] **Step 2: write the failing tests.** In all but the third, the rig is settled first and has a queue of 4.

  | Test | Input | Expected |
  |---|---|---|
  | `a_full_queue_keeps_alerts_and_drops_telemetry` | telemetry 0..6, alert 6, telemetry 7, alert 8 | delivered 0, 1, 2, 3, 6, 8; `queue_drops` 3; `queue_dropped_alerts` 0 |
  | `nothing_overtakes_a_held_alert` | telemetry 0..4, alert 4; the decoder takes one; telemetry 5; the decoder takes all; telemetry 6 | delivered 0, 1, 2, 3, 4, 6; `queue_drops` 1 |
  | `a_start_backlog_past_its_budget_still_keeps_alerts` (not settled, budget 40) | telemetry 0..15, alert 15 | delivered 0..14, then 15; `queue_drops` 1; `queue_dropped_alerts` 0 |
  | `past_their_room_the_newest_alerts_are_dropped_and_counted` | telemetry 0..4, then 1030 alerts of 1024 bytes | the first 1024 alerts, in order; `queue_dropped_alerts` 6; `queue_drops` 0 |
  | `an_alert_behind_the_start_mark_is_kept_and_the_mark_still_goes_out` (not settled) | telemetry 0..4, `drained()`, telemetry 4, alert 5 | delivered 0, 1, 2, 3, 5; `catching_up` false; `queue_drops` 1 |
  | `a_stop_hands_over_held_alerts` | telemetry 0..4, alert 4; stop with 5..7 still in the ring | delivered 0..7 |

  And `what_counts_as_an_alert`: true for full-size zeroed records of kinds 3, 5, 6 and 7, and for a `RawNetConn` with `WOULD_DENY`; false for kinds 1, 2, 4, 8 and 10, for a `RawNetConn` with `NO_RULE` or `ALLOWED` or cut just before `verdict`, and for 0 and 1 bytes.

- [ ] **Step 3:** add the names above with `is_alert` returning false. Run → the new tests FAIL on missing alerts, not on compile errors.
- [ ] **Step 4: implement.** `is_alert` reads the kind from bytes 0..2 and the verdict at `offset_of!(RawNetConn, verdict)`. In `Feed::send`, one byte count and two limits are enough: telemetry may be held up to `budget`, an alert up to `budget.saturating_add(ALERT_ROOM)` (`budget` can be `usize::MAX`). Telemetry never raises `held_bytes` above `budget`, so the alerts' room is always theirs. Past its limit a record counts in its own counter. `drained`, `flush` and `finish` do not change.
- [ ] **Step 5:** `nix develop -c cargo test -p trueroot --lib kernel_maps` → PASS, the old tests included.
- [ ] **Step 6:** bring the doc comments of `Feed`, `RingReader` and `RingCounters` in line: what is dropped, what is held, in which counter.

### Task 3: a lost alert is reported as one

**Files:**
- Modify: `crates/trueroot/src/status.rs` (`PipelineStatus`), `daemon.rs` (next to `status.pipeline.queue_drops =`), `coverage.rs` (`userspace_drops`), `crates/trueroot-vmtest/src/bench/classify.rs` (`TABLE`), `crates/trueroot-vmtest/src/scenarios/policy.rs`
- Test: `crates/trueroot/tests/coverage.rs`, `crates/trueroot-vmtest/tests/bench_classify.rs`

**Interfaces:**
- Consumes: `RingCounters.queue_dropped_alerts` (Task 2), `fill_queue` (Task 1).
- Produces: `PipelineStatus.queue_dropped_alerts: u64`, in `status.json` as `pipeline.queue_dropped_alerts`; an older file without it reads as 0.

- [ ] **Step 1: failing test** `alerts_dropped_at_the_queue_count_as_alerts` in `tests/coverage.rs`: `queue_drops = 1`, `queue_dropped_alerts = 2`, `store.dropped_alerts = 7` → `telemetry` 1, `alerts` 9. Add the status field, run → FAIL: `alerts` is 7. Add it to the sum → PASS.
- [ ] **Step 2:** `nix develop -c cargo test -p trueroot-vmtest --test bench_classify` → does not compile until the new field is named, then FAILS until `("pipeline.queue_dropped_alerts", Class::Loss)` is in `TABLE`. Then PASS.
- [ ] **Step 3:** the canary's `Noise.losses` stays as it is: a canary record is telemetry, so its loss is in `queue_drops`. Say so in the comment on `Noise.losses`.
- [ ] **Step 4: write the scenario** `alerts_past_the_queue_room_are_counted`, on all legs: the same start and `fill_queue`; then one `lt-agent` opens the canary 1,500 times without a fork (`while` loop, `: < canary`), inside the pause. 1,500 matches of 960 bytes are 1.4 MB. Expected: `drops.policy_match` 0; `pipeline.queue_dropped_alerts` above 0; a coverage event with the same number in `userspace_drops.alerts` and status `Degraded`; reported canary opens plus dropped ones make 1,500.
- [ ] **Step 5: run both scenarios** on `fedora`, `ubuntu2404` and `debian12`, and `policy_alert_lost_in_full_ring_tags_kept`, `start_backlog_reaches_the_pipeline`, `stop_delivers_what_the_ring_holds` and `canary_late_under_consumer_pause` on `fedora` → all PASS.
- [ ] **Step 6: commit** Tasks 2 and 3 with their scenarios: `fix: a full pipeline queue drops telemetry, not alerts`.

### Task 4: documents, gates, pull request

**Files:** `docs/failure-table.md`, `docs/limitations.md`, comments in `crates/trueroot/src/replay.rs`, the text in `crates/trueroot/src/cli/plan.rs` (`"userspace_drops.telemetry" =>`).

- [ ] **Step 1: `failure-table.md`.** The start-backlog row: past one ring's size telemetry is dropped, and alerts have 1 MiB more. Two new rows: the queue is full at any other time (`policy_alert_survives_full_queue`), and more alerts than the room takes (`alerts_past_the_queue_room_are_counted`).
- [ ] **Step 2: `limitations.md`.**
  - "Records that wait in the ring at start": what is past the held size is telemetry in `queue_drops`, or an alert in `queue_dropped_alerts`.
  - The `plan` section: a full queue no longer drops a match uncounted; only a record the decoder could not read can be one.
  - New, "Alerts under load": the 1 MiB bound, and that a tagged process can use it up itself; an alert whose process's exec record was refused names the parent's program; a full ring still loses alerts; and Sigma rules are matched on exec records, so a dropped exec record is a Sigma alert that never exists (spec section 5).
- [ ] **Step 3: `replay.rs` and `plan.rs`.** `userspace_lost` also counts alerts the pipeline queue had no room for. In the `LOSS_COUNTERS` comment, `telemetry` stays because of records the decoder could not read, no longer because of the queue. The `plan` line says the same. Run `cargo test -p trueroot --test cli_plan`.
- [ ] **Step 4:** run every gate in Global Constraints and paste the results into the PR.
- [ ] **Step 5:** push the branch, open the PR with the design and this plan in it. Merging needs the owner's explicit yes.

### Task 5: `exec_storm` before and after

- [ ] **Step 1:** only with the host's 5-minute load average under 8. Two runs, back to back, on the merge base and on the branch: `cargo xtask bench --distro ubuntu2404 --workload exec_storm --label queue-before` (and `queue-after`), each with the default 10 runs per arm. Keep both result files.
- [ ] **Step 2:** add both rows to `docs/benchmarks.md` with load, commit and result file, whatever the verdict. `within noise` is reported as that, not as "no slower".
- [ ] If the host does not get quiet, the PR says the rows were not taken, and why.
