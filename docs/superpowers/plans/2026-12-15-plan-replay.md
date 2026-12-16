# Plan: `trueroot plan` (replay a policy against recorded events)

Design: `docs/superpowers/specs/2026-12-01-w6-detection-plan-design.md` §4 ("the design"). Owner rulings: `docs/superpowers/specs/2026-12-01-phase2-rulings.md` ("the rulings"). Spec: P5 (`docs/spec.md`).

**Reader:** the agent building `plan`, with no other context. **Doc type:** implementation plan. **Out of scope:** the policy archive (design §4, "Evidence completeness"), replay of egress rules and of the launch guard, "would have been killed or isolated" (response actions are not replayed), kill-test 2 (replay speed on a 30-day store), any eBPF change.

Labels: **[V]** read in the named file on `origin/main` at `7723844`. **[C]** concluded from what was read. **[G]** a guess.

## What exists

- **The evaluator.** `trueroot_policy::evaluate_name(c, class_id, tags, opener, name)` and `evaluate_untagged(c, object, opener)` are the reference decisions the kernel walk must match (`crates/trueroot-policy/src/eval.rs:47-144`) [V]. Neither looks at the hook: the kernel applies a rule only on the hooks its class lists (`RuleEntry.hooks`, `crates/trueroot-ebpf/src/policy.rs`, `pick`) [V], so a replay has to mask the rules by hook itself.
- **The record.** A `policy_match` event is built in `EntityCache::policy_match` (`crates/trueroot/src/entity.rs:967-1075`) [V]. It carries:

  | Evaluator input | In the stored event | Where |
  |---|---|---|
  | lineage tags | yes, `lineage.tags` | `ecs.rs` `Lineage.tags` |
  | hook | yes, one name, `lineage.hook` | `entity.rs:989` |
  | object inode key | yes, `file.inode`, `file.device` | `entity.rs:1053-1054` |
  | object name (for `suffix_only`) | yes, the last component of `file.path` | `entity.rs:1015-1023` |
  | full path, for a class that keys the file some other way | only when the recording policy knew the object's or its directory's path; otherwise `file.path` is the bare name the kernel sent | `entity.rs:1015-1023` |
  | opener (`mm->exe_file`) key | **no**: the kernel sends `RawPolicyMatch.opener` (`trueroot-common/src/lib.rs:849`) and userspace drops it | `entity.rs:967-1075` |
  | the other open modes of the same call (a write or exec open reported as `file_open`) | no | `trueroot-ebpf/src/policy.rs`, record tail |
  | the second name of a link or rename | no | same |

- **The record is matches-only.** No rule matched, no record (`trueroot-ebpf/src/policy.rs:25-27`) [V].
- **The store.** One SQLite file per UTC day, `events(event_id, ts, entity_id, kind, rule_id, json)`, `kind` is `event.action`, indexed on `ts` (`crates/trueroot/src/store/schema.sql`) [V]. `StoreReader` opens day files read-only (`store.rs:589-609`) [V] and has no range scan.
- **Policy history is not kept**, and the generation does not identify a policy across restarts (design, Constraints) [V in `policy_maps.rs`: `start` reloads `active.toml`]. But every stored coverage event lists each class of the policy then in force with `enforce`, `audit` or `uncovered` (`Coverage.objects`, `policy_maps.rs` `object_coverage`) [V]. That is a per-class history, by name.
- **CLI shape.** Subcommands are a `Cmd` variant in `main.rs`, dispatched through `run_cli` to a `cli::<name>::run(cfg, ...) -> u8`; read commands use `StoreReader::from_config` and `report_read_error` (`cli/explain.rs`, `cli/coverage.rs`) [V]. `policy check` compiles with `policy_maps::compile_source` (`cli/policy.rs:33-70`) [V].

## Decisions

1. **Record the opener.** `policy_match` events gain an optional `lineage.opener { device, inode }`, omitted when the kernel sent a zero key. Ruling 1 of the rulings allows exactly this field with no `SCHEMA_VERSION` bump. It is the only change outside `plan`: no SQL schema change, no eBPF change, existing goldens byte-identical.
2. **No policy archive in this cut.** `plan` works without it. Evidence completeness is read from the stored coverage events, per class, by name. The output says that this is weaker than the design's "watched" test. The archive stays open (design O7).
3. **Replay, per stored `policy_match` in the window:**
   - `lineage.reason` starting `decode problem:` or no `lineage.tags`: skipped, counted.
   - Recorded class `trueroot.self`: skipped, counted (the self class is built in, not in the policy file).
   - Class under the candidate: the recorded key in `obj_class` (`CLASS_EXCLUDED` is "no match"); for a hook other than `file_open`, the key in `dir_class`; else, when `file.path` is absolute, by path: `obj_paths`, then `named` under the parent directory, then up to `DIR_WALK_DEPTH` parents in `dir_class` whose depth reaches the name. Anything else is **unresolved** (the path is a bare name, or the candidate does not class it), counted and listed, never folded into "no match".
   - Hooks: a rule applies when its class's hook mask has the recorded hook. A record on `file_write` or `file_exec` was also a `file_open`.
   - Opener: the recorded key when present. Without it, the replay evaluates as "not an exception" and, when a rule that could match has `except_openers`, marks the row **opener-dependent** and evaluates again with today's key of `process.executable`; both answers are shown when they differ.
   - No tags: the untagged branch (`evaluate_untagged`), `file_open` only, by key and then by path.
   - `Deny { Enforce }` is "would deny", `Deny { Audit }` "would audit".
4. **Candidate.** `--policy FILE` as written. Without it: `active.toml`, else the shipped policy, with every tagged deny rule promoted to enforce; the header says so.
5. **Read-only.** `plan` opens the store read-only, reads `status.json` and the policy file, and writes nothing. A test compares the state directory before and after.
6. **Exit codes.** 0 complete evidence; 1 ran, evidence incomplete (unresolved or opener-dependent rows, skipped records, a coverage gap, counted record loss, a class not guarded in every coverage report, an unreadable day file); 2 candidate invalid or bad `--since`; 4 no store; 70; 77.

## Tasks

Every task: write the test, run it, see it fail on the intended assertion, then implement. Gates before the push: `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo xtask failure-table-check`, `cargo xtask sigma-boundary-check`.

### 1. `lineage.opener` on `policy_match`
- `trueroot-events`: `Opener { device, inode }` (strings, as `file.device`), `Lineage.opener: Option<Opener>`, omitted when absent.
- `entity.rs`: set it from `RawPolicyMatch.opener` when the key is not zero.
- Tests first: a contract test that an event with the field round-trips and that the `policy_match` golden is unchanged; a pipeline test that a raw match with an opener key yields the field and a zero key yields none.
- verify: `cargo test -p trueroot-events -p trueroot --test pipeline`.

### 2. `StoreReader::scan`
- Events of the given kinds with `ts` in a range, every day file oldest first, in `ts` order within a file, handed to a callback as JSON text. Returns per-day row counts; a day file that cannot be read is named in the result, a permission error is an `Err`.
- Tests first, in `tests/store.rs`: kinds and range are honoured across two day files; a corrupt day file is named and the others are still read.
- verify: `cargo test -p trueroot --test store`.

### 3. Replay core (`crates/trueroot/src/replay.rs`)
- `Recorded::from_event`, `Replay::new(&CompiledPolicy)`, `Replay::decide(&Recorded, today's opener keys) -> Outcome`, and the per-rule aggregation into groups of (executable, file, tags, hook) with count, first and last time, what the kernel did then, and one event id.
- Tests first, with a fake `Resolver` and `trueroot_policy::compile`: each `Decision`; class by key, by path (`obj_paths`, `named`, a tree walk), excluded, unresolved for a bare name and for a path the candidate does not class; hook masking; recorded opener excepted and not; opener-dependent with and without a differing second answer; the untagged branch; skipped records; grouping.
- verify: `cargo test -p trueroot replay`.

### 4. Evidence from coverage events (same module)
- Gaps longer than two `coverage_interval_s` (also before the first and after the last report), increases of `kernel_drops.policy_match` and `userspace_drops.alerts`, reports with `store_degraded`, and per candidate class the share of reports that listed it guarded.
- Tests first: a gap, a counter increase, a counter reset, a class absent from some reports, no reports at all.
- verify: `cargo test -p trueroot replay`.

### 5. The command (`crates/trueroot/src/cli/plan.rs`, `main.rs`)
- `trueroot plan [--since 7d] [--policy FILE] [--json] [--config PATH]`; `--since` takes `s`, `m`, `h`, `d` and is clamped to `retention_days` with a note.
- Candidate loading (Decision 4), scan, replay, text and JSON rendering through `cli::sanitize`, exit codes (Decision 6).
- Tests first, in `tests/cli_plan.rs`, against a fixture store and the real binary, times derived from the clock: would-deny listing and `--json`; default candidate promotes; invalid candidate exits 2; no store exits 4; incomplete evidence exits 1; the state directory is byte-identical after the run.
- verify: `cargo test -p trueroot --test cli_plan`.

### 6. VM scenario `plan_predicts_enforced_denials` (T2 legs)
- Audit policy on the canary; a tagged open and an excepted-opener open are recorded; `plan --policy` with the rule in enforce lists the tagged open as would-deny; the policy is then applied with `enforce_enabled = true`, the open is denied, and the denied (executable, file) pair equals the listed one.
- Not run locally (no VMs on the build host); CI runs it.

### 7. Docs
- `README.md` command table and example; `docs/spec.md` P5 and the CLI line; `docs/limitations.md` "Plan (replay)" section: matches-only record, no policy history, name-only paths, single hook, second name, opener on older records, file rules only.

## As built

Differences from the decisions above, found while building:

- **Opener-dependent** is decided by asking the evaluator: a row is marked when one of the candidate's excepted executables would get another answer than "not an exception" does. That is the same set of rows as "a rule that could match has `except_openers`", minus those where the exception changes nothing.
- **Promotion** (Decision 4) is done on the compiled candidate, after the compile. A rule that `policy check` would refuse in enforce mode on this host (an opener on btrfs) is therefore still replayed; `policy check` on the edited file is where it is refused.
- **Skipped records** on `trueroot.self` are counted and shown but do not make the evidence incomplete (Decision 6): no policy file defines that class.
- **A coverage report from below tier T2** makes the evidence incomplete as well: no file hook runs there, so nothing is recorded.
- **Read-only** (Decision 5) holds at the level of the SQLite open flags, as for `explain` and `coverage`. SQLite itself creates an empty `-wal` and a `-shm` index next to a WAL-mode day file that no other process has open, for a read-only connection too. The test asserts that nothing else appears and that no existing file changes. Opening closed day files with `immutable=1` would avoid the two files, at the price of a torn read if the daemon writes a late event into that file during the scan; that trade is left to the owner.
- `DayScan` carries the day file's size; the per-day wall time of the design's scan statistics is one total.


### After review

- **Watched, per rule.** The check by class name let a candidate rule with new tags, new hooks or only an untagged rule read as "would deny 0, evidence complete". Coverage events did not carry enough to decide, so they gain an additive `lineage.coverage.watched`: one digest per file rule of the policy in force, over the class as written, the tags or decoy paths, `suffix_only` and `except_openers` (not the id, action or mode). `plan` counts, per deny rule of the candidate, the reports that list its signature; any report without it clears `complete`. This replaces the per-class count. It is a second additive event field next to `lineage.opener`; no SQL schema change. Reports written before it count as not recorded.
- **Recorded opener against today's exceptions.** A recorded key is checked against the file `process.executable` names today wherever an exception could change the answer; a mismatch that changes the answer, or a vanished program with an excepted name, is `Uncertain`, counted, shown, and clears `complete`.
- **Window.** The store keeps `retention_days + 1` days (today's file included), so the window is clamped to that; the arithmetic saturates.

### After the second review

- **A signature covers every class.** The signature took the rule's own class as written, so it missed `[web] roots` (which `@web/` paths expand with) and every way another class changes what a class holds: the compiler gives a file or directory two classes reach to neither, the nearest directory entry of any class takes a file, an exclusion yields to another class's file, and classes claim in id order. A signature now holds the id, the `@web/`-expanded paths and the exclusions of every class, next to the rule's own class's hooks and suffixes and the rule's tags or decoys, `suffix_only` and `except_openers`. The field and its width are unchanged; signatures written by the earlier code do not match and count as not recorded. The price: any change to any class makes every rule of the candidate read as not recorded, so `plan` confirms a change of mode, action or rule id and nothing about what is guarded.
- **A removed program is uncertain whatever its name.** The name test (`excepting`) is gone: `except_openers = ["python3"]` excepted the removed `python3.11`. Where an exception could change the answer and the recorded executable no longer exists, the record is `Uncertain`.
- **VM scenario.** Its candidate is the shipped policy with the canary rule in enforce mode (it was the canary class alone, which no longer shares a signature with the shipped policy).

### After the third review

- **Loss and tamper the daemon already reports clear "complete".** `plan` read only `kernel_drops.policy_match`, `userspace_drops.alerts`, `store_degraded` and the tier. It now also reads, from the same coverage event: a rise in `kernel_drops.seq_gap`, `scratch_miss`, `tgid_map_full`, `argv_truncated`, `ancestor_walk_truncated` or `userspace_drops.telemetry`; any `tamper` value in a report, or a `last_tamper` from a tick in the window; and `hooks_failed` naming a hook a deny rule's class listens on. `object_in_two_classes` is the hard-link case a signature cannot see: the text is the same and the link is gone. `dir_walk_truncated` is left out on purpose: the bound holds for the kernel that denies too, and the counter rises on every deep open.
- **An `except_openers` entry that names no file today** makes the exit code 1: the exception is empty in the replay, so the check of recorded openers against it passed for want of anything to compare.

### After the fourth review

- **Less reading "incomplete" on a healthy host.** `telemetry` is read less `detection.unevaluated`; `ancestor_walk_truncated` adds a tag and loses nothing, so it is a printed note (this replaces its mention in the third review above).
- **Fewer than two coverage reports is incomplete**: a loss is a counter's rise between two reports.

## Remaining after this plan
- The policy archive and the design's exact "watched" test (O7).
- Kill-test 2 and K-STORE-2 (they need a 30-day store).
- `plan_reports_unwatched_rule` VM scenario.
- Recording the directory chain of a name deep in a tree class, which would make those records resolvable.
