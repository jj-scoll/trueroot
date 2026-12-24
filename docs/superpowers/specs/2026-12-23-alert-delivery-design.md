# Design: kernel alerts survive a full queue and a full ring

Reader: the repo owner, approving the shape before a plan is written. Doc type: design, no implementation. Out of scope: Sigma alerts (§5), the detection rules, and the store, ECS and forward stages, which already keep alerts apart from telemetry.

Labels: **[V]** read in this repo at `ea13b57`. **[I]** inferred, not run. **[G]** a guess or a sizing target, settled by a measurement before code depends on it. No VM was run for this note.

## 0. Summary

- **Gap.** Under load, an alert the kernel raised can be lost in two places: the ring buffer, and the 4096-slot queue behind it. Neither looks at what it drops.
- **Decided (2026-12-23): fix the queue first, then the ring.** One design, two PRs. A separate ring alone would leave the queue loss, which is the one the benchmark shows.
- **PR 1, userspace only.** When the queue is full, the ring reader holds alerts and drops only telemetry.
- **PR 2, kernel and reader.** A second, 1 MiB ring, `ALERTS`, takes an alert when `EVENTS` has no room for it. It is an overflow ring, not the normal path for alerts (§3 says why). **Approved by the owner, 2026-12-23.**
- **Unchanged.** A denial already holds with the ring full, and lineage tags are already kept (`policy_deny_holds_in_full_ring`, `policy_alert_lost_in_full_ring_tags_kept`).

## 1. The gap, with evidence

- **Ring.** `policy_hook` reserves in `EVENTS`; with no room it counts `DROPS[POLICY_MATCH]` and the record is gone (`crates/trueroot-ebpf/src/policy.rs:813`) [V].
- **Queue.** The reader never waits for the pipeline. Once it has caught up after the start, `Feed::send` drops any record a full queue refuses (`crates/trueroot/src/kernel_maps.rs`; `PIPELINE_QUEUE = 4096`, `daemon.rs:76`) [V]. `replay.rs` says the same: "a full queue drops a ring record of any kind, a match among them" [V].
- **Which one happens.** `exec_storm` on ubuntu2404 lost 409 records at the queue (`docs/benchmarks.md:78`). On fedora and ubuntu2404-nolsm, a 64 KiB ring under 20,000 execs lost nothing (`2026-12-01-w7-benchmarks-design.md:244`), so the ring scenarios have to pause the reader [V]. The benchmark does not say what kind the 409 were. **No run has yet shown an alert lost at the queue;** PR 1 starts with a scenario that does.
- **When the ring does fill.** The reader is starved of CPU, or the daemon is down and its pinned programs keep recording until it restarts or the watchdog unpins them [I].
- **It is reported as the wrong thing.** `queue_drops` goes into `userspace_drops.telemetry`, so an alert lost there reads as lost telemetry (`coverage.rs:758`) [V].

**What counts as an alert here:** `KIND_POLICY_MATCH`, `KIND_LAUNCH_GUARD`, `KIND_SELF_PROTECTION`, `KIND_AV_HIT`, and a `KIND_NET_CONN` whose verdict is `WOULD_DENY` (it becomes `egress_match`, `entity.rs`). Allow matches are included: telling them apart is not worth a second rule. File changes are not: whether one is a finding is decided later, in userspace.

## 2. PR 1: the queue

- `Feed` reads the record's kind (the first two bytes of `EventHeader`) and, for `KIND_NET_CONN`, its verdict: allowed connects share that kind and must not use up the alerts' room. When the queue is full, an alert goes into the existing `held` list, up to 1 MiB of alerts (about 1,000 matches) [G]. Telemetry is dropped and counted as today.
- **Order is kept.** Held records go out before anything newer, which `Feed` already does. So an alert never overtakes the exec record of its own process.
- During the catch-up at start, alerts past the general budget still have their own 1 MiB.
- Past that, the newest alert is dropped and counted in a new `pipeline.queue_dropped_alerts`, which feeds `userspace_drops.alerts`. `queue_drops` then means telemetry only. The coverage event's schema does not change, and `trueroot plan` already treats `userspace_drops.alerts` as lost matches.

**Tests, written first**
- Unit, in `kernel_maps.rs`: a full queue keeps alerts and drops telemetry; order holds; past the budget the newest alert is dropped and counted.
- VM, `policy_alert_survives_full_queue`: needs a new VM-only switch, `--test-pause-decoder-ms`, since pausing the reader fills the ring instead. Flood execs past 4096 records, have `lt-agent` open the canary, resume, and expect the alert. It must fail on today's code; if it does not, the premise of PR 1 is wrong and this design stops there.

## 3. PR 2: the ring

**Overflow ring or dedicated ring**

| | Alerts go to | Alerts kept while the reader is stopped | On a quiet host |
|---|---|---|---|
| Dedicated | `ALERTS`, always | 1,083 | each alert waits up to 10 ms for `EVENTS` to be proven empty |
| **Overflow (picked)** | `EVENTS`; `ALERTS` only when it is full | up to 8,665 in an 8 MiB `EVENTS`, then 1,083 more | as today |

Room decides it. A dedicated 1 MiB ring would lose alerts that today's single ring keeps, unless it were 8 MiB as well. What a dedicated ring would buy: a flood of alerts could not push telemetry out.

**Kernel**
- `ALERTS`: a 1 MiB ring, 1,083 policy matches (960 bytes each plus the 8-byte header). Fixed size, no config key.
- The alert sites try `EVENTS`, then `ALERTS`, and count a drop only when both refuse. `DROPS[POLICY_MATCH]` and `AV_DROPS` keep their meaning: the alert was lost.
- **Egress alerts need a counter of their own.** `NET_STATS[RING_FULL]` counts every refused connect and DNS answer, and its rise does not degrade coverage (`net.rs:196`, `dns.rs:534`, `coverage.rs:330`) [V]. A new `NET_STATS` slot counts lost would-deny records, and userspace adds it to `kernel_drops.policy_match`, which degrades coverage and which `trueroot plan` already reads. The map grows by a slot, so its pin is replaced once on upgrade, as `DROPS` was.
- **A separate sequence map, `ALERT_SEQ`.** The gap check relies on one ring's order, and a record that overflowed could arrive more than 16,384 records late and raise a false `tamper: ring_gap` [I]. It must be a new map: growing `SEQ` would replace its pin on upgrade and restart the counters under records already in the ring, which can also read as a gap [I].
- **Verifier.** debian12 `file_open` is at 503,826 of 1M. A shape with a second copy of the whole record fill measured 578,437 (`docs/spikes/verifier-counts.md`) [V], so there is room even if the two reserves do not merge into one path [I]. Gate: every program under 700,000 on every leg [G].

**Reader**, one thread, merging both rings on `ts_boot_ns`
1. Hold at most one record from each ring. Read `EVENTS` first, then `ALERTS`.
2. Holding both, deliver the older one. Holding only an `EVENTS` record, deliver it.
3. Holding only an alert, retry `EVENTS` for up to 10 ms [G], then deliver the alert. aya's `next()` returns nothing both for an empty ring and for one whose first record is not committed yet, so one empty read proves nothing [V].

Why order matters: an alert takes its program's name from the last exec record read for that process. Read too early, it names the parent's program (`EntityCache::existing`); read too late, the program the process ran next (`entity.rs:870`) [V]. A process's exec record is in `EVENTS` before its alert exists, and its next exec record comes after, so the merge puts the alert between them [I].

The reader calls `drained()` (which ends the catch-up at start) only when both rings are empty and nothing is held. A stop merges the same way, up to both rings' sizes or 10 s. Each ring has its own gap check, and both add to `drops.seq_gap`.

**Tests**
- `policy_alert_lost_in_full_ring_tags_kept` becomes `policy_alert_survives_full_ring_tags_kept`: both opens are reported and `drops.policy_match` stays 0.
- `policy_deny_holds_in_full_ring` also expects the denial's record after the pause. Both scenarios call `match_refused`, which wants `drops.policy_match` to rise; that call goes.
- New unit tests for the merge: an alert between two exec records of one process names the first; an uncommitted `EVENTS` head delays the alert; an alert alone is delivered after the wait.
- New, `alert_overflow_is_counted`: with both rings full, `drops.policy_match` rises and coverage is degraded.
- `ring_gap_detected` still passes, and no `ring_gap` is raised in the scenarios above.

## 4. What can still be lost

- Alerts beyond both rings, or beyond the 1 MiB held for the queue. A tagged process can cause this itself by opening guarded files in a loop. It is counted and degrades coverage.
- **The program's name.** If the process's own exec record was refused, its alert names the parent's executable, as today; the rule, tags and pid are right, and a policy match also carries the opener's inode. An egress alert is looked up by pid alone, so there the program is empty, or a former owner of that pid [V].
- **A rare wrong name after an overflow.** Most records are stamped just after their slot is reserved (`events.rs:120`) [V]. A hook interrupted between the two can carry a later time than its place in the ring, and an alert merged at that moment may come too early [I].
- After an upgrade, until the new programs attach, the old ones know no `ALERTS`: as today.
- A hook that makes `bpf_ringbuf_reserve` return NULL refuses both rings: as today (`docs/limitations.md`, "Ring-buffer loss detection").

## 5. Not covered: Sigma alerts

Sigma rules are matched against exec records in userspace. If the exec record is lost, there is no alert to protect. This design does nothing for that, and `docs/limitations.md` will say so. Keeping the exec records of tagged processes would be the next step, but a tagged process can flood those itself, so it needs its own design.

## 6. Approaches considered

| | Result |
|---|---|
| **Queue, then ring** | **Picked by the owner, 2026-12-23.** Two small reviews; the measured loss is fixed first |
| Both in one PR | Same end state; the simple fix waits for the kernel change |
| Separate ring only | The original idea. Alerts could still be dropped at the queue |
| Queue only | No kernel change. Alerts still lost when the ring fills |

## 7. Left to the plan

- Docs: `docs/limitations.md` (ring-loss sections), `docs/failure-table.md` (two rows), the `LOSS_COUNTERS` comment in `replay.rs`.
- `maps::ALL` and the map count in `tests/ebpf_object.rs`, and whether unpinning removes maps by directory or by list.
- A benchmark row for `exec_storm` before and after PR 1, showing the reader is no slower.
