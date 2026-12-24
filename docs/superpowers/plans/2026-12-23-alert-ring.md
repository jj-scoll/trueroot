# Alerts survive a full ring buffer: implementation plan (PR 2)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** when `EVENTS` has no room, a kernel alert goes into a second 1 MiB ring, `ALERTS`, and still reaches the pipeline in order; an alert that finds no room in either ring is counted as a lost alert.

**Architecture:** the alert sites in the eBPF programs try `EVENTS`, then `ALERTS`. `ALERTS` has a sequence map of its own, `ALERT_SEQ`, so the ring-gap check of each ring sees one ring's order. The reader thread merges both rings on `ts_boot_ns` through a new unit, `ring_merge`, in front of the `Feed` that PR 1 changed.

**Tech Stack:** Rust, aya / aya-ebpf ring buffers, the Lima VM harness (`cargo xtask vmtest`).

**Spec:** `docs/superpowers/specs/2026-12-23-alert-delivery-design.md`, sections 3, 4 and 7. Approved by the owner on 2026-12-23. PR 1 (`2026-12-23-alert-queue.md`) is the base.

## Global Constraints

- An alert is what `is_alert` in `kernel_maps.rs` says: `KIND_POLICY_MATCH`, `KIND_LAUNCH_GUARD`, `KIND_SELF_PROTECTION`, `KIND_AV_HIT`, or a `KIND_NET_CONN` whose verdict is `WOULD_DENY`. File changes, allowed connects and DNS answers never use `ALERTS`.
- `ALERTS` is 1 MiB (`1 << 20`), fixed, with no config key. `ringbuf_bytes` sizes `EVENTS` only.
- `ALERTS` is an overflow ring: a site tries `EVENTS` first, always.
- A drop is counted only when both rings refuse. `DROPS[POLICY_MATCH]` and `AV_DROPS` keep their meaning: the alert was lost.
- `ALERT_SEQ` is a new map. `SEQ` does not grow, or its pin would be replaced on upgrade.
- An alert waits at most 10 ms for an older `EVENTS` record that is reserved and not committed.
- Every program verifies in under 700,000 instructions on every leg.
- The coverage event's schema does not change.
- Builds and tests: `CARGO_TARGET_DIR` is the real path under `/storage/cache`, never the `target` link (`av_holders` and `av_rules` fail through a link). Nothing is built on `/home` or `/tmp`.
- VM runs: `TRUEROOT_VM_TAG=fullring CARGO_BUILD_JOBS=8 nice -n 5 nix develop -c cargo xtask vmtest --distro <leg> --scenario <name>`.
- Gates before the push: `cargo fmt --check`; `cargo clippy --workspace -- -D warnings`, also with `--features vm-tests`; `cargo test --workspace --no-fail-fast`; `cargo xtask failure-table-check`; `cargo xtask sigma-boundary-check`.

## Two decisions the spec leaves open

The owner approved both on 2026-12-23, and chose inline execution with one review of the whole branch at the end.

1. **The 10 ms wait ends early when `EVENTS` is empty.** Spec section 3, reader step 3, says to retry `EVENTS` for up to 10 ms before delivering a lone alert, because aya's `next()` returns nothing for an empty ring and for an uncommitted first record alike. Taken per alert, a full `ALERTS` behind an empty `EVENTS` would take 1,083 × 10 ms, about 11 s, and a stop would hit its 10 s limit. `poll(2)` tells the two cases apart: it reports a ring readable from the reserve on. Checked in `kernel/bpf/ringbuf.c` at v5.14 and v6.12: `ringbuf_map_poll` returns `EPOLLIN` when `producer_pos` differs from `consumer_pos`, and `__bpf_ringbuf_reserve` advances `producer_pos` before the commit. `finish` already relies on it. So: `EVENTS` not readable → deliver at once; readable → wait, at most 10 ms.
2. **A lost would-deny connect is counted once**, in the new slot `NET_STATS[WOULD_DENY_LOST]`. `RING_FULL` then means allowed connects and DNS answers. Counting it in both would show one loss twice in the coverage event.

## Review Focus

1. **A burst of alerts, then a quiet host.** `ALERTS` is full and `EVENTS` empty: it must drain in milliseconds, not 10 ms per alert. Pinned by `an_empty_events_ring_does_not_delay_alerts` (Task 1).
2. **A stop while the reader holds a record.** The merge holds up to one record from each ring. It is out of the ring, so the next start cannot read it: it must be handed over also when the stop runs into its time limit. Pinned by `what_is_held_comes_out_at_a_stop` (Task 1) and Task 2 Step 4.
3. **An egress alert that meets a full ring.** It is reserved and counted apart from the other alerts, so the policy scenarios do not cover it. Pinned by `egress_alert_survives_full_ring` (Task 4).
4. **An alert site that was forgotten.** The launch guard (two sites), self-protection and the antivirus hook have no full-ring scenario. Pinned by the `rg` check in Task 4 Step 6.
5. **A restart with alerts still in `ALERTS`.** The old records must not read as a gap in the new daemon's check. The baseline of `ALERT_SEQ` is read before the first drain, as for `SEQ`. Pinned by `both_rings_are_checked_from_their_own_baseline` (Task 2).

---

### Task 1: the merge

**Files:**
- Create: `crates/trueroot/src/ring_merge.rs` (with its unit tests)
- Modify: `crates/trueroot/src/lib.rs` (the module)

**Interfaces:**
- Produces:

```rust
/// One ring, read a record at a time.
pub trait Ring {
    /// The next committed record, or none: the ring is empty, or its first
    /// record is reserved and not committed yet.
    fn next(&mut self) -> Option<Vec<u8>>;
    /// Whether the ring holds a record, committed or only reserved.
    fn pending(&self) -> bool;
}

pub enum Step {
    Record(Vec<u8>),
    /// An alert waits for an uncommitted `EVENTS` record: sleep 1 ms, call again.
    Wait,
    /// Nothing is held and neither ring gave a record.
    Empty,
}

pub struct Merge<E, A> { /* events, alerts, one held record of each, tries */ }

impl<E: Ring, A: Ring> Merge<E, A> {
    pub fn new(events: E, alerts: A) -> Self;
    pub fn step(&mut self) -> Step;
    pub fn pending(&self) -> bool;               // either ring's `pending`
    pub fn rings(&mut self) -> (&mut E, &mut A);
    pub fn into_held(self) -> Vec<Vec<u8>>;      // oldest first, at most two
}

/// How often an alert lets the reader try `EVENTS` again, 1 ms apart.
const COMMIT_TRIES: u32 = 10;
```

`step`, in this order: fill the empty slot of `EVENTS`, then that of `ALERTS`. Both held → the one with the lower `ts_boot_ns`, the `EVENTS` one on a tie. Only an `EVENTS` record → that. Only an alert → that, if `EVENTS` is not `pending` or `COMMIT_TRIES` waits have passed for it; else `Wait`. The time is read from the bytes at `offset_of!(EventHeader, ts_boot_ns)`; a record too short to have one counts as 0. The tries start again at 0 with each alert.

- [ ] **Step 1: write the failing tests.** The mock ring is a `VecDeque<Option<Vec<u8>>>`: a `None` entry is one `next()` that finds the first record uncommitted. `pending` is "not empty".

  | Test | `EVENTS` | `ALERTS` | Expected steps |
  |---|---|---|---|
  | `an_alert_goes_between_the_execs_of_its_process` | exec at 10, exec at 30 | alert at 20 | 10, 20, 30, `Empty` |
  | `without_alerts_records_pass_in_ring_order` | 30, 10, 20 | none | 30, 10, 20, `Empty` |
  | `at_the_same_time_the_event_goes_first` | 10 | 10 | the event, the alert |
  | `an_uncommitted_event_delays_the_alert` | `None`, 10 | 20 | `Wait`, 10, 20 |
  | `an_event_that_is_never_committed_delays_it_ten_times` | `None` × 100 | 20, 21 | `Wait` × 10, 20, `Wait` × 10, 21 |
  | `an_empty_events_ring_does_not_delay_alerts` | none | 1,083 alerts | 1,083 records in order and not one `Wait` |
  | `what_is_held_comes_out_at_a_stop` | 30 | 20, 40 | one step gives 20; `into_held` gives 30 |
  | `a_record_too_short_for_a_time_goes_first` | 4 bytes | 20 | the 4 bytes, 20 |

- [ ] **Step 2:** `nix develop -c cargo test -p trueroot --lib ring_merge` → does not compile until the types exist; with `step` returning `Empty` → all eight FAIL.
- [ ] **Step 3: implement** `step` and `into_held` as above. Run again → 8 passed.
- [ ] **Step 4: commit** `ring reader: merge two rings by time`.

### Task 2: the second ring, read and empty

After this task the object declares `ALERTS`, the reader merges it, and no program writes to it yet. In this order no commit loses an alert uncounted.

**Files:**
- Modify: `crates/trueroot-common/src/lib.rs` (`maps::ALERTS`, `maps::ALERT_SEQ`, both in `maps::ALL`), `crates/trueroot-ebpf/src/maps.rs`, `crates/trueroot/src/kernel_maps.rs`
- Test: `crates/trueroot/tests/ebpf_object.rs`, `crates/trueroot/src/kernel_maps.rs`

**Interfaces:**
- Consumes: `Ring`, `Step`, `Merge` (Task 1).
- Produces: `trueroot_common::ALERT_RING_BYTES: u32 = 1 << 20`; the maps `ALERTS: RingBuf<EventHeader, { ALERT_RING_BYTES as usize }>` and `ALERT_SEQ: PerCpuArray<u64, 1>`; `SeqCounters::take(ebpf, name: &'static str)`; `Feed::send(&mut self, rec: Vec<u8>)`; `Feed::finish(..) -> Result<SyncSender<Vec<u8>>, Disconnected>`.

- [ ] **Step 1: write the failing object test** `object_has_the_alert_ring`: `ALERTS` has `max_entries` 1,048,576 and `ALERT_SEQ` has 1; `maps::ALL` contains both. In `object_declares_every_contract_map` the count goes from 62 to 64, and its comment names the two.
- [ ] **Step 2:** `nix develop -c cargo test -p trueroot --test ebpf_object` → does not compile (no `maps::ALERTS`); with the constants only → FAIL: `ALERTS` missing from `.maps`. Add the two statics → PASS.
- [ ] **Step 3: `Feed` takes ownership.** `send` takes `Vec<u8>` and no longer copies; the tests pass `rec(..)` instead of `&rec(..)`. `finish` returns its sender on success. `nix develop -c cargo test -p trueroot --lib kernel_maps` → all pass, the count as before.
- [ ] **Step 4: the reader.** A private `struct KernelRing { ring: RingBuf<MapData>, seq: Option<SeqCounters>, check: Option<SeqCheck> }` in `kernel_maps.rs` implements `Ring`: `next` is today's `read_ring` plus the copy, `pending` is `poll_ring(fd, 0)`. The thread owns `Merge<KernelRing, KernelRing>`:
  - Before the first drain, and before the test pause as today, it takes the baseline of `SEQ` and of `ALERT_SEQ`. Each ring's check can be off on its own, with today's log line plus the map's name.
  - The inner loop sends every `Step::Record`, sleeps 1 ms on `Wait`, and ends at `Empty`. Only then does it call `SeqCheck::drained` for both rings, store the sum of both `gaps()` in `seq_gap`, and call `feed.drained()`.
  - `poll_ring` takes a slice of fds and waits on both rings.
  - At a stop, `finish` gets both rings' sizes, `EVENTS` rounded up as today plus `ALERT_RING_BYTES`. `next` returns records, sleeps on `Wait`, and on `Empty` waits for `merge.pending()` as today, at most `POLL_MS` times 1 ms. After `finish`, whatever `into_held` gives is sent on the returned sender.
- [ ] **Step 5: unit test** `both_rings_are_checked_from_their_own_baseline`. Put the pairing of a `SeqCheck` with its counter readings behind a function that takes the readings, so that it runs without maps: with baselines 100 for `SEQ` and 7 for `ALERT_SEQ`, records 100 and 101 of one ring and 5, 6, 7 and 8 of the other, interleaved, give 0 gaps after two flushes; leaving out 101 gives 1. Write it before the reader change and see it fail to compile, then PASS.
- [ ] **Step 6: VM, fedora:** `ring_gap_detected`, `ringbuf_overflow_emits_coverage`, `start_backlog_reaches_the_pipeline`, `stop_delivers_what_the_ring_holds`, `canary_late_under_consumer_pause`, `policy_alert_survives_full_queue` → PASS.
- [ ] **Step 7: commit** `ring reader: read a second ring for alerts, not written yet`.

### Task 3: a counter for lost egress alerts

**Files:**
- Modify: `crates/trueroot-common/src/net.rs`, `crates/trueroot/src/net_stats.rs`, `crates/trueroot/src/status.rs` (`NetKernel`), `crates/trueroot/src/coverage.rs` (`snapshot_from_status`), `crates/trueroot/src/cli/status.rs` ("net drops"), `crates/trueroot-vmtest/src/bench/classify.rs` (`TABLE`)
- Test: `crates/trueroot/tests/coverage.rs`, `crates/trueroot-vmtest/tests/bench_classify.rs`

**Interfaces:**
- Produces: `net_stat::WOULD_DENY_LOST: u32 = 18` with `LEN = 19`; `NetKernel.would_deny_lost: u64`, `net.kernel.would_deny_lost` in `status.json`.

- [ ] **Step 1: write the failing test** `a_lost_egress_alert_is_a_lost_alert` in `tests/coverage.rs`: a status with `drops.policy_match = 2` and `net.kernel.would_deny_lost = 3` gives a snapshot with `kernel_drops.policy_match == 5`; when only `would_deny_lost` rises on the next tick, an event is emitted and its status is `Degraded`; `network.drops.ring_full` stays 0.
- [ ] **Step 2:** `nix develop -c cargo test -p trueroot --test coverage a_lost_egress` → does not compile; with the field alone → FAIL: 2, want 5. Add it with `saturating_add` in `snapshot_from_status`, when `status.net` is present → PASS.
- [ ] **Step 3:** `nix develop -c cargo test -p trueroot-vmtest --test bench_classify` → does not compile until the field is named, then FAILS until `("net.kernel.would_deny_lost", Class::Loss)` is in `TABLE` → PASS.
- [ ] **Step 4:** read the slot in `NetCounters::read` and print `would_deny_lost` in the "net drops" line of `trueroot status`. The doc of `RING_FULL` becomes "A `RawDnsLearn`, or a `RawNetConn` that no rule would deny, the ring buffer had no room for". The slot grows `NET_STATS`, so the loader replaces its pin once on upgrade (`drops_pin_of_8_slots_is_replaced` covers that path for `DROPS`).
- [ ] **Step 5: commit** `coverage: lost egress alerts count as lost alerts`.

### Task 4: the alert sites overflow into `ALERTS`

**Files:**
- Modify: `crates/trueroot-ebpf/src/events.rs`, `policy.rs:813`, `guard.rs:587`, `exec.rs:449`, `selfprot.rs:261`, `av.rs:106`, `net.rs:196`, `fim.rs` (the new `stamp_seq` argument only)
- Test: `crates/trueroot-vmtest/src/scenarios/policy.rs`, `net_egress.rs`

**Interfaces:**
- Consumes: `ALERTS`, `ALERT_SEQ` (Task 2), `net_stat::WOULD_DENY_LOST` (Task 3).
- Produces, in `events.rs`:

```rust
/// Which ring a record was reserved in, and so which map counts its sequence.
pub enum RingId { Events, Alerts }

/// `EVENTS`, or `ALERTS` when that is full. Not zeroed, not stamped, and
/// nothing is counted when both are full.
pub fn reserve_alert_raw<T: 'static>() -> Option<(RingBufEntry<T>, RingId)>;

/// [`reserve`] for an alert: zeroed and stamped; counts `DROPS[drop]` when
/// both rings are full.
pub fn reserve_alert<T: 'static>(drop: u32) -> Option<RingBufEntry<T>>;

pub unsafe fn stamp_seq(h: *mut EventHeader, ring: RingId);
```

- [ ] **Step 1: write the scenarios.** `fill_ring`, `SMALL_RING`, `RING_PAUSE` and `RING_PAUSE_ARGS` become `pub(super)`.
  - `policy_alert_lost_in_full_ring_tags_kept` becomes `policy_alert_survives_full_ring_tags_kept`: the same two opens by one lt-agent. Both are reported with `audit.canary` and `Tag::Agent`; the agent's exec is still not recorded, which shows that `EVENTS` was full; `drops.policy_match` and `drops.seq_gap` are `Some(0)`; the coverage event is degraded for `kernel_drops.exec`, with `policy_match == 0`.
  - `policy_deny_holds_in_full_ring` also waits, for the rest of the pause plus `EV`, for one policy event on `CANARY` with outcome `failure`; `drops.policy_match` is `Some(0)`. `match_refused` has no caller left and goes.
  - New, `alert_overflow_is_counted`: `fill_ring`, then `OPENS_PAST_ROOM` (1,500) opens of the canary in one lt-agent, as in `alerts_past_the_queue_room_are_counted`. After the pause, reported + `drops.policy_match` = 1,500, with at least `DELIVERED_AT_LEAST` (1,000) reported and some counted; `pipeline.queue_dropped_alerts`, `pipeline.ecs.dropped_rate` and `drops.seq_gap` are `Some(0)`; a degraded coverage event has `kernel_drops.policy_match` equal to the count.
  - New in `net_egress.rs`, `egress_alert_survives_full_ring`, on the legs of `egress_audit_never_learned`: start with `SMALL_RING` and `RING_PAUSE_ARGS`; `write_standard(mode::AUDIT, port)`; `fill_ring`; `tagged_connect` to `UNLEARNED_IP` succeeds; after the pause the `egress_match` for that pid arrives, and `net.kernel.would_deny_lost` is `Some(0)`.
- [ ] **Step 2: run them on fedora before any eBPF change.** Expected: `policy_alert_survives_full_ring_tags_kept` FAILS with one of two opens reported; `policy_deny_holds_in_full_ring` FAILS at the missing record; `alert_overflow_is_counted` FAILS with 0 reported; `egress_alert_survives_full_ring` FAILS at the missing `egress_match`. **If one passes, stop and find out why before going on.**
- [ ] **Step 3: `events.rs`.** Implement the block above. `reserve` stamps `RingId::Events`. No `EVENTS` site changes its behaviour.
- [ ] **Step 4: the sites.** `guard.rs`, `exec.rs` (`emit_guard`) and `selfprot.rs` call `reserve_alert`. `policy.rs` and `av.rs` call `reserve_alert_raw`, keep their own zeroing and count, and pass the `RingId` to `stamp_seq`. In `net.rs`, a `WOULD_DENY` verdict uses `reserve_alert_raw` and counts `WOULD_DENY_LOST` on failure; any other verdict stays on `EVENTS` and `RING_FULL`. `fim.rs` and the allowed connect pass `RingId::Events`.
- [ ] **Step 5: run the four scenarios on fedora** → PASS. If the verifier rejects a program because the two reservations meet in one path, fill the record in each arm instead; the spec measured that shape at 578,437 instructions for debian12 `file_open`.
- [ ] **Step 6: no site was forgotten.** `rg -n 'EVENTS\s*\.(reserve|output)' crates/trueroot-ebpf/src` → `events.rs` twice (`reserve`, `reserve_alert_raw`), `net.rs` once, `fim.rs` once, `dns.rs` once, and nothing else. `rg -n 'reserve::<Raw(LaunchGuard|SelfProtection|AvHit|PolicyMatch)>' crates/trueroot-ebpf/src` → nothing.
- [ ] **Step 7: every leg** (`fedora`, `alma9`, `debian12`, `ubuntu2404`, `ubuntu2404-nolsm`): the four scenarios where the leg has them, plus `ring_gap_detected`, `ringbuf_overflow_emits_coverage` and the full-ring part of the net flow scenario (`net_flows.rs`, "A tight loop of tagged connects") → PASS. From each daemon log take the `verifier <hook>: N insns verified` lines: every N is under 700,000. alma9 may report no count for some programs; name them.
- [ ] **Step 8: commit** `fix: a full ring buffer no longer loses alerts`.

### Task 5: docs, gates, pull request

**Files:** `docs/limitations.md`, `docs/failure-table.md`, `xtask/src/failure_table.rs` (it pins the row count), `docs/spikes/verifier-counts.md`, `crates/trueroot/src/replay.rs` (`LOSS_COUNTERS` comment), `crates/trueroot/src/ring_seq.rs` (module comment), the comments on `SEQ`, `EventHeader.seq` and `RingReader`

- [ ] **Step 1: `limitations.md`.**
  - "Ring-buffer loss detection": both rings, each with its own sequence map.
  - "Records that wait in the ring at start": 1 MiB more for alerts, and at a stop both rings' sizes or 10 s.
  - "Alerts under load": the item "A full ring still loses it" becomes: alerts past both rings are lost and counted in `drops.policy_match` (egress: `net.kernel.would_deny_lost`); a tagged process can cause this by opening guarded files in a loop; after an overflow an alert can, rarely, name the wrong program, when a hook was interrupted between its reserve and its timestamp.
  - `bpf_ringbuf_reserve` made to return NULL refuses both rings, as today.
- [ ] **Step 2: `failure-table.md`.** Rows for "ring full, alert raised" (`policy_alert_survives_full_ring_tags_kept`, `egress_alert_survives_full_ring`) and "both rings full" (`alert_overflow_is_counted`). Correct every row that names a renamed scenario. `cargo xtask failure-table-check` names the new counts; put them in `failure_table.rs`.
- [ ] **Step 3: `verifier-counts.md`.** A section with the counts from Task 4 Step 7, before and after, for the programs that changed.
- [ ] **Step 4:** `rg -n 'lost_in_full_ring|match_refused' crates docs xtask -g '!docs/superpowers/**'` → nothing.
- [ ] **Step 5: all gates** from Global Constraints → green; note the test count.
- [ ] **Step 6: commit** `docs: what two full rings still lose`, then a fresh whole-branch review.
- [ ] **Step 7: push and open the PR.** Base `main`, or `alert-queue` while PR #10 is open. Merging waits for the owner's yes.

## Not in this plan

- Sigma alerts (spec section 5) and any second class of telemetry.
- A benchmark row: the spec asks for one for PR 1 only. The reader does one more ring check per record; this PR claims nothing about its cost.
