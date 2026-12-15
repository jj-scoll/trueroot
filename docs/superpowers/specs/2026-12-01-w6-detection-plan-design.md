# W6: Detection and plan — design

Reader: whoever plans and builds W6 in `~/src/trueroot` (and the one PR in `~/src/wazuh-detection-as-code`). Doc type: design (what and why, with the decided parts of the how). Out of scope: lowering Sigma rules into the kernel, response actions (W5), new kernel hooks or policy version 2 (W1), Wazuh manager-side rules, any change to the store's retention.

Labels: **[V]** read in this repo's code or docs in this session (file:line given). **[C]** concluded from what was read. **[G]** guess, not checked. Nothing was built or run. `~/src/wazuh-detection-as-code` was not opened; every statement about it is [G] and repeated under Open items.

## Intent

Plan Appendix A gives W6 three deliverables (`docs/plans/2026-11-24-lineage-phase0-core.md:830`):

1. The Sigma evaluator becomes a crate inside `wazuh-detection-as-code` (MIT), and trueroot consumes it as a git dependency pinned by rev, without ever compiling `schema/wcs-fields.txt`.
2. `trueroot plan --since 7d`: replay recorded events against a policy and list what it would have denied (spec P5, `docs/spec.md:124`).
3. Wazuh gets alerts and coverage events only, never the telemetry firehose (spec G10, `docs/spec.md:113`).

None of the three exists in the code today: the CLI has `status`, `coverage`, `explain`, `policy` only (`crates/trueroot/src/cli/mod.rs:11-14`), and there is no Sigma, plan or forwarding code anywhere under `crates/` [V, `rg`].

Reading the code turned up two facts that shape the design more than the Appendix A row suggests:

- **The record is matches-only.** The kernel emits a `RawPolicyMatch` only when the live policy decided Deny or Allow; an open that matched no rule leaves no record (`crates/trueroot-ebpf/src/policy.rs:14-16`, `:138-140`) [V]. So a replay can only speak for opens the policy in force at the time was already watching.
- **One input of `evaluate()` is not recorded.** `evaluate(c, class_id, tags, opener)` needs the opener's `InodeKey` (`crates/trueroot-policy/src/eval.rs:49`). The kernel sends it (`RawPolicyMatch.opener`, `crates/trueroot-common/src/lib.rs:275`), but userspace never reads it: `EntityCache::policy_match` builds the event without it (`crates/trueroot/src/entity.rs:718-797`) [V]. The stored event has the object's inode and device, not the opener's.

Both are handled below by saying so in the output (P3), not by pretending the replay is exact.

## Goals

1. A Sigma rule set chosen by the operator runs over exec events in the daemon and produces alert events that carry rule id, rule set, licence, and the full lineage of the process (P4).
2. Detection can never slow or stop verdicts, the store or the ECS feed. Every event it did not evaluate and every rule it could not load is counted and visible.
3. `trueroot plan` lists, per rule, what a candidate policy would have denied over the recorded window, grouped so a person can read it, with one event id per group for `trueroot explain`.
4. `plan` states how much of its answer rests on complete evidence. It never reports "nothing would be denied" for a rule that was not being watched.
5. A feed that holds only alerts and coverage events exists for a Wazuh agent (or Fluent Bit) to tail. It is bounded, and its drops are counted.
6. The licence boundary is checked by a tool, not by care: no AGPL-derived content in the binary.
7. The Appendix A kill-tests have an instrument that produces their numbers.

## Non-goals

- Lowering Sigma to BPF maps (report 02 G1). W6 only measures how much of SigmaHQ would be lowerable.
- Sigma over file, network or auditd logsources. Only `process_creation` / `linux` has an event stream today.
- Sigma correlation rules, aggregations (`| count`), or dedup of repeated alerts (dedup needs a count field in the event shape).
- Replaying Sigma rules in `plan`. `plan` replays the typed policy. (The same store scan could feed Sigma later.)
- "Would have been killed or isolated" in `plan`: W5's actions do not exist yet.
- Shipping any Sigma rules in the binary or the package (see Open items, O4).
- A network client. The daemon opens no INET sockets (plan Global Constraints, line 57).
- Wazuh manager decoders and rules for trueroot events.

## Anti-goals (a failure even if it "works")

- `plan` prints an empty list for a rule whose class or tags were not watched during the window, and the operator enforces on that.
- A slow or panicking rule drops exec events from the store or the ECS feed.
- A rule that failed to load shows up nowhere, so the operator believes it is live.
- Exec or exit events reach the forward feed.
- The Sigma crate, or anything it pulls in, embeds `schema/wcs-fields.txt`.
- A change to an existing golden file without the owner's ruling (O1).

## Constraints

- Frozen contracts: `trueroot-common` v1; `trueroot-events` `SCHEMA_VERSION = 1` (`crates/trueroot-events/src/lib.rs:26`); `trueroot_policy::{Policy, check, compile, evaluate}` (`crates/trueroot-policy/src/lib.rs:43-45`). A golden diff needs a version bump (plan line 815).
- No async runtime; std threads and channels. The pipeline uses `std::sync::mpsc::sync_channel` (`crates/trueroot/src/pipeline.rs:19`) [V]. (The plan text says crossbeam, line 33; the code does not use it.)
- The pipeline has one decoder thread and one writer thread; the writer calls every sink in turn (`pipeline.rs:88-101`). Anything slow on that thread backs up into the ring-buffer reader and becomes counted telemetry drops.
- `Pipeline::shutdown` blocks until every clone from `event_sender()` is dropped (`pipeline.rs:119-124`, `:135-152`) [V].
- Exec events carry `process.executable` (the `bprm->filename` as passed to execve: `crates/trueroot-ebpf/src/exec.rs:374,392`; so the script path for a shebang launch), `process.args` (from a 512-byte kernel buffer, `trueroot-common/src/lib.rs:240`), `process.parent.{entity_id,pid}` only, and `user.id` as a numeric uid (`crates/trueroot-events/src/ecs.rs:56-101`) [V]. There is no parent executable, parent command line or cwd in the event.
- The store is one SQLite file per UTC day with `events(event_id, ts, entity_id, kind, rule_id, json)` and indexes on `ts` and `(entity_id, ts)` only (`crates/trueroot/src/store/schema.sql:26-36`). It is root-only; `StoreReader` opens day files read-only (`crates/trueroot/src/store.rs:426-457`, `:582-603`) [V].
- Policy history is not kept. `state_dir/policy` holds `active.toml`, `pending.toml` and `rejected.toml` (`crates/trueroot/src/policy_maps.rs:523-524`, `:684-711`). The daemon re-applies `active.toml` at every start (`policy_maps.rs:656-680`), so the policy generation changes on every restart even when the text does not [V]. A generation number therefore does not identify a policy across restarts [C].
- `Config::parse` ignores unknown keys (`crates/trueroot/src/config.rs:3-4`); the NixOS module passes `settings` through as TOML (`nix/module.nix:20`) [V].
- `deny.toml` has a licence allow-list and no `[sources]` section (`deny.toml:1-17`) [V], so a git source is not restricted today.
- The Nix package vendors crates through `importCargoLock` (`nix/package.nix:50-79`) [V]; a git dependency needs its hash declared there [C].
- Sigma rule files and Sigma test corpora are never downloaded into `/tmp` or a scratchpad (plan Global Constraints, line 58, written for malware rules; applied here too because rule files contain attack strings).
- P5: nothing in W6 denies anything. Detection only alerts; `plan` only reads; the forward feed is off by default.

## Approaches considered

### Where Sigma evaluation runs

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| A | Inside the writer thread, as a step after the sinks | Least code, alert lands right after its trigger. But rule cost adds to the writer; under load that backs up into the reader and drops exec events from the **store** | Rejected: detection must not cost the record |
| B | In the decoder thread, next to `EntityCache::observe` | Has the entity cache for parent lookups. Same cost problem as A, one stage earlier | Rejected |
| **C** | **Own thread.** A tap sink hands exec events to a bounded queue with `try_send`; the detection thread evaluates and sends alerts back through `Pipeline::event_sender()` | One more thread and one more counted drop point. An overloaded or dead detector loses detections only | **Chosen** |
| D | A separate process reading the ECS feed | Strongest isolation. But the ECS feed is lossy by design (`docs/limitations.md`, "ECS feed"), and a second binary works against "one static binary" | Rejected |

### What `plan` replays

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| A | Trust recorded matches: list stored `policy_match` events for rules in audit | No evaluation. Wrong as soon as the candidate differs from the recorded policy, and blind to shadowing (one record per open, from the deciding rule only: `docs/limitations.md`, "Policy") | Rejected |
| **B** | **Re-evaluate every recorded match with `evaluate()` against the compiled candidate, and report evidence completeness per rule from an archive of past policy texts** | Uses the reference evaluator the kernel walker must match (`eval.rs:1`). Needs the policy archive (new, small) and is exact only once the opener is recorded (O2) | **Chosen** |
| C | Make the kernel record every open of a classed object by a tagged process, matched or not | Complete evidence for existing classes. A kernel change in W1's area, more ring-buffer load, and still nothing for new classes | Not in W6; noted for W1 |
| D | Replay from exec events and re-derive opens | Opens are not recorded as telemetry at all | Impossible with Phase-1 data |

### How alerts reach Wazuh

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| **A** | **A second JSON-lines feed (alerts and coverage only) that the Wazuh agent tails** | Reuses the W8 sink (chunks, cap, counted drops). No socket. Works for Fluent Bit and Vector too | **Chosen** |
| B | Point the agent at the existing ECS feed | No new code. The exec firehose meets the agent's default 500 events/s buffer and alerts get dropped with it (report 10 §5.4) | Rejected |
| C | Write to the Wazuh agent's local queue socket | No file. An undocumented, version-bound protocol, and Wazuh 5.0 changes its transport (report 02 G6) | Rejected |
| D | journald or syslog | Extra hop, size limits, loses the JSON structure | Rejected |

## Design (decided parts)

### 1. The Sigma crate (lands in `wazuh-detection-as-code`)

One PR in that repo. Everything in this subsection is a requirement on that PR, not a description of what the repo holds today [G].

- A workspace crate (working name `sigma-eval`; the real name is whatever the PR uses), licence MIT, edition 2024, MSRV no higher than trueroot's 1.95 (`Cargo.toml:16`).
- It contains no reference to `schema/wcs-fields.txt`: no `include_str!`/`include_bytes!` outside its own directory, no `build.rs`, no path dependency on a sibling crate that has one. Field names are not validated against a built-in schema. If the evaluator validates field names today, the list becomes a caller-supplied argument.
- A CI job in that repo deletes `schema/` and builds and tests the crate. That is the proof the file is not compiled.
- The API trueroot needs:
  1. parse one rule from YAML text into a compiled rule, with a typed error;
  2. evaluate a compiled rule against a caller-supplied lookup, returning match or no match. No global state; the compiled rule is `Send`. **Amended 2026-12-01 (owner ruling, ninth round):** the lookup is multi-valued and typed, `Sigma field name → list of JSON values`, in place of the original `Sigma field name → Option<string value>`. Behaviour is unchanged, and trueroot's field view always supplies zero or one string. The reason: the evaluator's existing `field_values` already returns a list of typed values (`wazuh-detection-as-code` `src/evaluate.rs:48`), its patterns include numbers, booleans, null and `exists`, and its JSON `matches` must keep matching array fields. See the W6 plan, Decision 4;
  3. introspection of a compiled rule: logsource, id, title, level, status, the fields it reads, the modifiers used per field, the number and length of values per field, and whether the condition uses aggregation or correlation. `trueroot sigma check` is built on this.
- Dependencies must pass trueroot's licence allow-list (`deny.toml:8-16`) and build for static musl on x86_64 and aarch64.
- The Wazuh 5.0 parity tests stay in that repo and keep running against the extracted crate.

### 2. Consuming it (lands in trueroot)

- `crates/trueroot/Cargo.toml`: a `git` dependency with a full 40-character `rev`. No branch, no tag.
- `deny.toml`: add `[sources]` with `unknown-registry = "deny"`, `unknown-git = "deny"` and `allow-git` listing only that repository.
- `nix/package.nix`: declare the git source's hash for `importCargoLock`.
- `NOTICE`: name the crate, its repository, the rev and MIT.
- A new `cargo xtask` check, run in CI, that fails when any of these is true:
  - `cargo metadata` shows more than one package from that git source;
  - the crate's source tree contains the string `wcs-fields`, a `build.rs`, or an include macro whose path leaves the crate directory.
- Bumping the rev is one commit: `rev`, `Cargo.lock`, the Nix hash, `NOTICE`.

### 3. Detection stage

**Off by default.** With `sigma_rules_dir` unset there is no detection thread and `status.json` reports `pipeline.sigma` as absent.

**Rule loading** (at daemon start and on SIGHUP, the trigger the catalogue and policy already use):

- `sigma_rules_dir` must be root-owned and not writable by group or other, checked with `secure::ensure_dir` (`crates/trueroot/src/secure.rs:28`); files in it likewise. Otherwise nothing is loaded and the reason is recorded.
- Every `*.yml`/`*.yaml` under it is parsed. Each rule ends in exactly one class:

  | Class | Meaning | Counted as |
  |---|---|---|
  | `loaded` | Evaluated on every exec event | `rules_loaded` |
  | `skipped_logsource` | Not `category: process_creation` with `product: linux` | `rules_skipped` |
  | `unsupported` | Parses, but reads a field trueroot cannot supply, or uses correlation or aggregation | `rules_unsupported`, with the reason |
  | `failed` | Does not parse | `rules_failed`, with file and error |

- A failed reload keeps the previous rule set, as a corrupt policy keeps the old maps.
- Rule set name: the first directory level under `sigma_rules_dir` (`local` for files at the top). Licence: the rule's own `license` key, else `license` in an optional `ruleset.toml` in that directory, else absent (and `sigma check` warns).

**Field view.** The lookup trueroot hands the evaluator, for an exec event:

| Sigma field | Source | Caveat |
|---|---|---|
| `Image` | `process.executable` | The path passed to execve. For a shebang launch that is the script, not the interpreter (`exec.rs:374,392`) [V]; Sysmon-style rules expect the interpreter [G]. Relative when `lineage.path_relative` is set |
| `CommandLine` | `process.args` joined by one space | At most 512 bytes of argv reach userspace (`trueroot-common/src/lib.rs:240`). An evaluation over a full buffer is counted in `cmdline_maybe_truncated` |
| `ParentImage`, `ParentCommandLine` | The detection thread's own parent table | See below |
| `User` | `user.id` mapped to a name from `/etc/passwd`, read at rule load; the numeric string when unknown | Static musl has no NSS, so directory users (LDAP, sssd) stay numeric |
| anything else (`CurrentDirectory`, `LogonId`, …) | none | A rule reading it is `unsupported` |

The SigmaHQ Linux `process_creation` field list above is from memory [G]; `sigma check` on the real corpus settles it.

**Parent table.** The event has only the parent's entity id. The detection thread keeps its own bounded map `entity_id → (executable, args)`, filled from the exec events it sees and evicted oldest-first. It does not touch `EntityCache`. A lookup that misses (parent started before the daemon, evicted, or its exec was dropped before the queue) leaves the two parent fields absent for that evaluation and counts `parent_miss`.

**Threading.**

```text
writer thread ──(tap sink, try_send, exec events only)──▶ [bounded queue] ──▶ detection thread
      ▲                                                                           │
      └────────────── Pipeline::event_sender() (blocking send) ◀── sigma_match ───┘
```

- The tap is an `EventSink` (`pipeline.rs:29-31`) that clones exec events into the queue and returns `Ok` always. A full queue counts `dropped_input`. It forwards only `event.action == "exec"`, so the alerts the stage produces are never fed back to it.
- The detection thread wraps each event's evaluation in `catch_unwind`. A panic counts `eval_panics` and that event is not evaluated; the thread carries on.
- **Shutdown order matters.** The writer ends only when every event sender is dropped, and the detection thread holds one; the detection thread's input closes only when the writer drops the tap. The daemon therefore stops the detection thread first through a stop flag (the thread polls it with a receive timeout), joins it, and only then calls `Pipeline::shutdown`. Events left in the queue at stop are counted as `dropped_input`.
- Per-event cost is bounded by the input: at most 256 + 512 bytes of text per process, twice with the parent.

**The alert event.** New constructor in `trueroot-events`, new golden file `sigma_match.json`; no existing golden changes.

- `event.kind = "alert"`, `category = ["process"]`, `type = ["indicator"]`, `action = "sigma_match"`, no `outcome`.
- `process`, `user` and `lineage` (tags, chain, orphan_of, agent_session, tag_origin) are copied from the exec event that matched, so the alert stands alone and `trueroot explain <alert-id>` shows the whole chain.
- `rule.id` = the Sigma rule id, `rule.name` = its title, `rule.ruleset`, `rule.license` (the fields exist: `ecs.rs:113-121`).
- `lineage.mode = "audit"`, always: a Sigma match never enforces.
- `lineage.reason` = `"sigma <level>: <title>"`. The level has no field of its own in the contract today (O1).
- It is not telemetry by `store::is_telemetry` (`store.rs:100-102`), so it uses the store's priority queue and bypasses the ECS rate limit (`sink.rs:628`) with no change to either.

**Accounting (P3).** `status.json` gains `pipeline.sigma`: `rules_loaded`, `rules_skipped`, `rules_unsupported`, `rules_failed`, `load_error`, `evaluated`, `matches`, `dropped_input`, `eval_panics`, `parent_miss`, `cmdline_maybe_truncated`, `alive`.

- `dropped_input + eval_panics` folds into `userspace_drops.telemetry` in `snapshot_from_status` (`crates/trueroot/src/coverage.rs:325-336`), as W8 did for the ECS feed. A new drop on a tick then reads `degraded` by the existing rule (`coverage.rs:112-130`). The doc comment on `UserspaceDrops::telemetry` (`crates/trueroot-events/src/coverage.rs:90-97`) widens to "or that detection did not evaluate".
- `trueroot status` exits 1 while `sigma.alive` is false with rules configured, or `rules_failed > 0` or `load_error` is set. A failed rule is a standing state, so it belongs in the current-state exit code, by the rule W8 set for M4.
- Rule-load failures also need to show in the coverage event. The contract has no field for that; see O5.
- Logging: first of each kind, then every 1024th (`pipeline.rs:93-96`).

**`trueroot sigma check <dir> [--json]`.** Loads a directory exactly as the daemon would, without a daemon, and prints each rule's class and reason plus totals. Exit 0 when nothing is `failed`, 2 otherwise. It also prints the hook-expressibility classification that the first kill-test needs (see Tests).

### 4. `trueroot plan`

```text
trueroot plan [--policy FILE] [--since 7d] [--json] [--config PATH]
```

- Needs root (the store is root-only; compile reads every home). Exit 77 otherwise, as `explain` does (`cli/mod.rs:26`).
- `--policy FILE`: the candidate, evaluated as written. Without it, the candidate is the policy in force (`active.toml`, else the shipped one) **with every deny rule promoted to enforce**, which answers "what if I enforced what I am auditing". The header says which.
- `--since`: default `7d`; clamped to `retention_days` with a note.
- The candidate goes through `compile_source` (`policy_maps.rs:537-542`): a policy that fails `check` exits 2 with the same message as `policy check`.

**Replay, per stored event with `kind = 'policy_match'` in the window:**

1. `tags`: `lineage.tags` back to bits with `Tag::bit` (`crates/trueroot-events/src/tag.rs:25-33`).
2. Class under the candidate: look the recorded `(file.device, file.inode)` up in `CompiledPolicy.obj_class`; on a miss, look the recorded `file.path` up in `obj_paths` (`crates/trueroot-policy/src/compile.rs:251-268`). A miss on both is **unresolved**: the file was replaced or deleted since, or the candidate does not class it. Unresolved records are counted and listed by path; they are never folded into "no match".
3. Opener: not recorded (see Intent). Until O2 lands, `plan` evaluates with a key that is in no opener set, and marks the row **opener-dependent** when any candidate rule on that class that matches the tags has an `except_openers` list. For those rows it also resolves `process.executable` to today's key and evaluates again; when the two answers differ it shows both ("would deny, unless the opener is one of the rule's exceptions; `<path>` is one today"). Rows that are not opener-dependent are exact.
4. `evaluate()` gives `Deny{rule, Enforce}` ("would deny"), `Deny{rule, Audit}` ("would audit"), `Allow` or `NoMatch`.

**Evidence completeness, per candidate rule.** This is the part that keeps `plan` honest about the matches-only record.

- New: on every successful policy load whose text differs from the newest archived one, the daemon writes the text to `state_dir/policy/history/<UTC timestamp>.toml` (root, 0600, `secure::write_atomic`, `secure.rs:81`). The hook point is the success path of `PolicyRuntime::load` (`policy_maps.rs:593`; reached from `start`, `:666`, and `reload_pending`, `:689`). Entries superseded longer ago than `retention_days` are pruned, keeping the one in force at the horizon. A write failure is logged and reported in `status.json` (`policy.history_error`); it never fails the apply.
- The archive gives `plan` the policy text in force at any time in the window. A candidate rule `R` on class `C` was **watched** under a past policy `H` when `H` has a class with the same id, hook, and set-equal `paths` and `exclude`, and for every tag of `R` there is a rule in `H` on that class carrying the tag whose `except_openers` is empty or a subset of `R`'s. Under that condition every open `R` could match also matched in `H` and was recorded [C from `eval.rs:31-48`].
- For each rule, `plan` reports the share of the window it was watched, and for the rest the reason: class new, paths differ, tag not watched, exceptions wider, or no archive entry (data older than W6, or the entry failed to parse).
- Independent of rules, the header reports evidence gaps for the whole window, read from the stored coverage events: stretches with no coverage event for more than two `coverage_interval_s` (daemon not running), and increases in `kernel_drops.policy_match`, `userspace_drops` and `store_degraded` (records lost). A day file that is unreadable or disappears mid-scan (the retention sweep, `store.rs:406`) is named.

**Output.** A header (candidate, window, the host's current tier and `enforce_enabled` from `status.json`, since nothing is denied below T2 or with enforcement off: `trueroot-ebpf/src/policy.rs:143-148`), then per rule: counts of would-deny and would-audit, grouped by (executable, file path, tags) with count, first and last time, what the kernel actually did at the time (`lineage.effective`), and one event id. Then unresolved records, opener-dependent rows, and scan statistics (days, rows read, bytes, wall time per day). All paths and command lines go through `cli::sanitize` (`cli/mod.rs:41-52`). `--json` carries the same data.

**Exit codes.** 0: ran, evidence complete for every rule. 1: ran, but some evidence is incomplete (any rule not watched for the whole window, any gap, any unresolved or opener-dependent row). 2: candidate invalid. 4: no store. 70, 77 as elsewhere.

**Reading the store.** One new streaming method on `StoreReader`: events of one kind in a time range, per day file. No schema change in the first cut: the scan filters on the `kind` column and parses JSON only for matching rows. If the replay kill-test fails, the first fallback is an index on `(kind, ts)` in `schema.sql` (idempotent on open, so it exists from the next day file on); the second is K-STORE-2's own remedy, which is a store redesign and goes back to the owner.

### 5. Forward feed

- `forward_dir` unset (the default): no feed, `pipeline.forward` absent. P6: nothing is prepared for leaving the host unless asked.
- When set, a second `EcsSink` writes there with the W8 behaviour unchanged: chunk names, rotation, cap sweep, ENOSPC eviction, reopen, counters. Two small parameters are added to the sink: an event filter and which events the rate limit applies to.
- **Filter (a positive list):** `event.kind == "alert"`, except policy matches whose rule action is allow; plus `event.action == "coverage"`. Everything else is not written and not counted as a drop. Workstreams that add alert-like or response events get them forwarded by giving them `kind = "alert"`.
- The event has no structured allow/deny marker (both read `effective: audit`, `type: info`); the only trace is the reason text built at `entity.rs:760-777` [V]. The filter uses a helper that lives next to that formatter, with a unit test that breaks if the two drift. A real field is part of O1.
- **Rate limit:** applies to alerts; coverage events bypass it, because they carry the drop counts. Over the limit an alert line is dropped and counted in `forward.dropped_rate`; the store still has it.
- Forward-feed drops fold into `userspace_drops.alerts` (doc comment widens: "or that the forward feed did not get; the store may still hold those"), so a new one reads `degraded` on that tick. Coverage lines that fail are not counted, for the reason W8 gives (a self-sustaining 1 Hz loop).
- `trueroot status` exits 1 while the feed is configured and closed or its last write failed for lack of space, as for the ECS feed.
- The Wazuh side is configuration, not code: a `<localfile>` entry with JSON format on `forward_dir/events-*.jsonl`. The snippet and the field list go in the docs; whether the NixOS module also writes it is left to the builder.

### 6. Config (all `serde(default)`)

| Key | Default | Meaning |
|---|---|---|
| `sigma_rules_dir` | unset | Directory of Sigma rules; unset means no detection |
| `forward_dir` | unset | Directory of the alerts-and-coverage feed; unset means no feed |
| `forward_max_bytes` | 64 MiB | Cap on the feed's total size |
| `forward_rate_bytes_per_s` | 64 KiB | Sustained alert rate. About 60–100 alerts/s at the 0.5–1 KB line sizes W8 measured for exec lines [G for alert lines], well under the agent's default 500 events/s |

Chunk size, burst and retention days are derived (cap/8, 16 × rate, `ecs_retention_days`), not keys. The detection queue size is a constant.

### 7. Failure-table rows (new)

| Condition | Resulting state | Test |
|---|---|---|
| Sigma rule does not load | That rule is skipped and counted; the others run; a failed reload keeps the previous set; `status` exits 1; coverage shows it (O5) | `sigma_bad_rule_skipped_and_counted` |
| Detection overloaded or its thread dead | Verdicts, store and ECS feed unaffected; unevaluated events counted; coverage `degraded`; `status` exits 1 while the thread is dead | `sigma_overload_counts_unevaluated` |
| Forward feed full, unwritable or over its rate | Store, ECS feed and verdicts unaffected; alert lines dropped and counted; coverage `degraded`; `status` exits 1 while closed | `forward_feed_alerts_only_bounded` |

`docs/limitations.md` gains a "Detection and plan" section: `Image` is the execve path, command lines are cut at 512 bytes, directory users are numeric, `plan` sees only what was watched, `plan` is opener-dependent until O2.

## Tests

### Appendix A kill-tests

1. **SigmaHQ `process_creation` ≥ ~30 % expressible at `bprm_check`** (report 02 G1, `docs/research/02-open-source-runtime.md`, "Kill criterion (cheap)"). Instrument: `trueroot sigma check --json` over `rules/linux/process_creation` of a SigmaHQ checkout at a recorded commit (123 rules on 2026-11-24 per report 02), cloned under `~/src`, never `/tmp`. The definition is fixed here, before measuring, so it cannot be fitted to the result. A rule is hook-expressible when all hold:
   - it is `loaded`;
   - it reads only `Image`, `ParentImage`, `User` and `CommandLine`;
   - its modifiers are none, `startswith`, `endswith`, `contains`, with or without `all`; wildcards only as one leading and/or trailing `*`;
   - it has at most 32 values in total, each at most 64 bytes [G: what a verifier-friendly matcher can hold];
   - its condition is and/or/not over selections, including `1 of` and `all of`.

   The headline number is that count over all rules in the directory. The tool also prints the count without `CommandLine` (W1's open risk is whether argv is readable at `bprm_check` at all, plan line 825) and at value caps of 8, 16 and unbounded, so the sensitivity is visible. W6 records the numbers in this spec; it does not build the lowering. Below ~30 % the consequence is report 02's: Sigma-driven prevention is a niche, and no later workstream should plan it.

   **Result (2026-12-01, W6 Task 13).** SigmaHQ `635f1c3ae68b35600caa2868b03edf44345e2ffb` (committed 2026-12-02T08:16:22+05:45), trueroot `33a1da6` (`w6-build`), `trueroot sigma check ~/src/sigma/rules/linux/process_creation --json`, run as uid 1000 on the build host:
   - **Headline: 103 of 123 = 83.7 % expressible**, above the ~30 % kill line.
   - Without `CommandLine`: 13 (10.6 %). Value cap 8 / 16 / 32 / none: 73 / 97 / 103 / 107.
   - `has_upper` (a value with an upper-case letter, which case-sensitive matching treats differently from SigmaHQ's intent): 22 loaded rules.
   - Classes: 117 loaded, 0 skipped, 6 unsupported, 0 failed.
   - Unsupported reasons: `reads CurrentDirectory` (2); `CommandLine|re` with a backslash escape, which Wazuh reads as a literal (3: `-(W|R)\s?…`, `\s-[FTd]\s`, `\s-O\s`); `CommandLine|re` with an inline group (1: `(?:\s-[^-\s]{0,20}d|…)`).
   - **Read with care:** 90 of the 103 read `CommandLine`, so the headline depends on argv being readable at `bprm_check` (W1's open risk, plan line 825). Without `CommandLine` the number is 10.6 %, well under 30 %.
   - **O9 data:** 11 rules read `Image` with an interpreter suffix (`/python*`, `/bash`, `/sh`, `/perl`, `/ruby`, `/node`). The measurement was taken on the debian12 vmtest guest, with trueroot `33a1da6`, two rules (`Image|endswith: /w6-o9-script` and `Image|endswith: /python3`) and the daemon's ECS feed:
     - **Shebang script** (`/usr/local/bin/w6-o9-script`, `#!/usr/bin/python3`): `Image` = `/usr/local/bin/w6-o9-script` and `CommandLine` = `/usr/bin/python3 /usr/local/bin/w6-o9-script`. The script rule matched and the `/python3` rule did not.
     - **Direct call** (`/usr/bin/python3 -c pass`): `Image` = `/usr/bin/python3`. The `/python3` rule matched.
     - So these 11 rules see direct interpreter calls only. A script launched through its shebang shows the interpreter in `CommandLine`, never in `Image`.

2. **7-day replay ≤ ~1 minute per day of data** (report 02 G2), and **K-STORE-2**: at 30 days of data, a 7-day `plan` replay ≤ 60 s and "tree + events for one event id" ≤ 300 ms p95 (report 10 §5, `docs/research/10-network-response.md:267`). The two replay thresholds differ by 7×; W6 gates on the stricter one (O6). Measured end to end as the wall time of `trueroot plan --since 7d` with a 20-rule policy, including compile and output, on the owner's desktop store once it holds 30 days; the tree query is `trueroot explain` over 100 random event ids. Both are measurements on real data, so they wait for the soak. A synthetic store generator (test helper) gives an earlier, labelled-synthetic number and a regression guard.
3. **`plan` predicts enforcement** (not in Appendix A; it is the property the deliverable exists for). VM scenario `plan_predicts_enforced_denials`, T2 legs (`crates/trueroot-vmtest/src/scenarios/mod.rs:38`): apply a policy in audit, run a fixed set of opens from tagged and untagged processes, run `plan --policy` with the same rules in enforce, then apply that policy with `enforce_enabled = true` and repeat the opens. The (executable, object) pairs `plan` listed as would-deny must equal the pairs the kernel then reported as `effective: denied`.

### Unit

- Field view: each mapping; a full args buffer counts `cmdline_maybe_truncated`; parent miss leaves parent fields absent and counts.
- Rule loading: one rule per class; writable rules directory refused; failed reload keeps the old set.
- Detection thread: full queue counts `dropped_input` and never blocks the tap; a panicking evaluation is counted and the next event is evaluated; stop flag ends the thread with the queue counted.
- `sigma_match` golden; the existing four goldens byte-identical.
- `plan` with a fake `Resolver` (`compile.rs:19-30`) and an injected clock (`store.rs:438-442`): each `Decision`; class by key, by path, unresolved; opener-dependent marking; watched/not-watched for each reason; coverage-gap and drop detection; a day file vanishing mid-scan; default candidate promotes audit denies to enforce; exit codes.
- Policy archive: written on change only, not on an identical restart; pruning keeps the entry in force at the horizon; a write failure does not fail the apply.
- Forward filter: alert in, allow match out, exec and exit out, coverage in and never rate limited; the reason-text helper and formatter agree.
- xtask licence check: passes on a clean tree; fails on a planted `wcs-fields` reference, a `build.rs`, and an include path that leaves the crate.

### VM scenarios (new, names as in the failure table)

- `sigma_match_alerts_with_lineage`: a self-written marker rule matches a marker command run from a tagged tree; the alert carries the rule id, rule set, licence and the full chain; `explain` renders it.
- `sigma_bad_rule_skipped_and_counted`, `sigma_overload_counts_unevaluated` (an exec storm against a small test-only queue), `forward_feed_alerts_only_bounded` (an exec storm plus a burst of policy matches: no exec line in the feed, `dropped_rate` > 0, coverage `degraded`, store complete).
- `plan_predicts_enforced_denials` (above) and `plan_reports_unwatched_rule` (a candidate with a new class exits 1 and names the class as not watched).
- Test rules are self-written marker rules only. No SigmaHQ file is committed to this repo.

A real Wazuh agent and manager are not in the VM matrix. Forwarding end to end (a burst of alerts plus coverage arriving at the manager, counted) is a manual check on the owner's Wazuh 5.0 setup.

## Shared surfaces touched

| Surface | Change by W6 |
|---|---|
| `Hook` enum | None. Dependency on W1: `plan` replays one hook (`file_open`). Each hook W1 adds needs its match record to carry every input of that hook's evaluator, or `plan` cannot replay it |
| Policy `version` / `trueroot-policy` API | None. `plan` uses the existing public items and fields only |
| `Coverage` fields | None in the base design. Doc comments on `UserspaceDrops.telemetry` and `.alerts` widen (unevaluated detection input; forward-feed alert drops). An optional `detection` object is proposed in O5 |
| `trueroot-events` / `SCHEMA_VERSION` | New constructor and new `event.action` value `sigma_match` with a new golden file; existing goldens unchanged; **no bump proposed** unless the owner rules a new action needs one (O1). Wanted, pending O1/O2: optional `lineage.opener`, a structured allow/deny marker on `policy_match`, a severity field |
| `trueroot-common`, eBPF programs, eBPF maps | None |
| Failure-table rows | Three new rows (Design §7) with three new scenario names |
| Config keys | `sigma_rules_dir`, `forward_dir`, `forward_max_bytes`, `forward_rate_bytes_per_s` |
| `status.json` | New `pipeline.sigma`, `pipeline.forward`, `policy.history_error`. `trueroot status` exits 1 on three more states (detection thread dead or rules failed; forward feed closed or full) |
| Store schema | None in the first cut. New `events.kind` value `sigma_match`. Fallback only if the replay kill-test fails: index on `(kind, ts)`. New read method on `StoreReader` |
| Pipeline and sinks | New tap sink; a third thread; a shutdown-order rule (detection before pipeline). `EcsSink` gains a filter and a rate-limit selector, default behaviour unchanged |
| `entity.rs` | A helper beside the `policy_match` reason formatter (allow vs deny) |
| `policy_maps.rs` | `PolicyRuntime::load` success path writes the policy archive; new directory `state_dir/policy/history/` |
| CLI | New `plan` and `sigma check` subcommands; exit codes reuse the existing set, plus 1 for "incomplete evidence" on `plan` |
| Build and licence | Git dependency in `crates/trueroot/Cargo.toml`, `Cargo.lock`, `deny.toml` `[sources]`, `nix/package.nix` hash, `NOTICE`, one new `cargo xtask` check in CI |
| Forward-feed convention | Events meant for Wazuh must have `event.kind = "alert"` (W2 detections, W5 response records) |
| Docs | `docs/failure-table.md`, `docs/limitations.md` |
| Other repo | One PR in `wazuh-detection-as-code`: the crate extraction and its `schema/`-deleted CI job |

## Left to the builder

- Module layout; the detection queue size; the parent table's capacity and eviction.
- How `User` names are refreshed when `/etc/passwd` changes.
- The exact text and JSON layout of `plan` output, and whether day files are scanned in parallel.
- The archive file-name format and how the horizon entry is chosen when pruning.
- Whether the NixOS module grows `sigma`/`forward` options or leaves both to `settings`.
- The synthetic store generator.
- Limits on rule count and rule file size.

## Open items

Each needs the owner's decision or a check that could not be done from this repo.

- **O1 — Does a new `event.action` (with its own new golden file, no change to the existing four) need a `SCHEMA_VERSION` bump?** `trueroot-events/src/lib.rs:24-26` says "any later golden change bumps it"; Phase 1 added optional fields without a bump because they were absent from existing goldens (`ecs.rs:71-73`), but W8 treated the coverage payload as closed to new fields. Options: (a) new actions and optional, omitted-when-absent fields are additive, no bump; (b) every addition bumps. Every Phase-2 workstream adds events, so the ruling applies to all of them. Recommendation: (a) for new actions now, and one coordinated bump to 2 when the first workstream needs to change an existing event; that bump should carry the three additions W6 wants on existing events (O2, the allow/deny marker, a severity field).
- **O2 — Record the opener.** Without the opener's key in `policy_match` events, `plan` is exact only for rules with no `except_openers`; the shipped policy holds only a canary rule today (`crates/trueroot/assets/policy.toml:32-41`) [V], but the credential rules spec G3 describes, which W1 adds, except their real consumers (`ssh`, `npm`, …), so most real rows will then be opener-dependent [C]. The kernel already sends the key. Options: (a) add optional `lineage.opener {device, inode}` (falls under O1); (b) keep the two-answer display for good. Recommendation: (a), at the first bump.
- **O3 — The other repo, unverified.** Not opened, so unknown: whether `wazuh-detection-as-code` is reachable by CI and the Nix build as a git dependency (a private repo breaks both); the evaluator's current shape and whether it reads `schema/wcs-fields.txt` at compile time or run time; its dependencies' licences and static-musl build; its edition and MSRV; whether it already exposes rule introspection; whether its regex engine is linear-time (command lines are attacker-controlled input to a root daemon). If the repo is private, options are to make it public, to move the crate to its own public repo, or to vendor it; recommendation: decide before the extraction PR is written.
- **O4 — Ship rules or not.** Spec anti-goal: no content without a redistribution licence. SigmaHQ's rule licence was not checked in this session. Recommendation: ship none; the operator points `sigma_rules_dir` at their own checkout. Consequence: a default install detects nothing with Sigma.
- **O5 — Rule-load failures in the coverage event.** `status` shows them; the coverage event, which is what reaches Wazuh, has no field for them. Options: (a) optional `Coverage.detection {rules_loaded, rules_failed, unevaluated}` omitted while detection is off (falls under O1); (b) a `permanent_gaps` string such as `sigma: 3 rules failed to load`, no contract change but a misuse of "permanent"; (c) status only. Recommendation: (a) if O1 allows it, else (b). (c) is "degraded but green" at the Wazuh end.
- **O6 — Two replay thresholds.** Appendix A cites report 02 ("≤ ~1 min per day of data", so about 7 minutes for 7 days) and K-STORE-2 ("7-day replay ≤ 60 s"). Recommendation: gate on 60 s total; report both.
- **O7 — Who owns the policy archive.** It is written from `PolicyRuntime::load`, code W1 will also be changing. Without it `plan` can vouch for evidence only since the daemon last started. Recommendation: W6 adds it; W1 keeps the call when it reworks the loader.
- **O8 — What counts for the 30 % if argv is not readable at `bprm_check`.** W1's spike decides (plan line 825). Recommendation: the headline is the with-`CommandLine` number while the spike is open, and switches to the without number if the spike fails.
- **O9 — `Image` for shebang launches.** Today it is the script path. Rules written for Sysmon-style telemetry expect the interpreter [G]. The kernel has both paths (`RawExec.path`, `.script_path`, `trueroot-common/src/lib.rs:238-239`); how userspace uses `script_path` was not traced. Options: leave as is and document; or have the field view try both. Recommendation: measure on the SigmaHQ corpus with `sigma check` plus a day of real exec events before choosing.
- **O10 — Wazuh, unverified.** The agent's `<localfile>` behaviour with rotated JSON chunks, its maximum line length against a coverage event with many object classes, and the 5.0 agent's limits were not checked (report 10 §5.4 covers the 4.x buffer only). Where manager-side rules for trueroot events live is undecided; recommendation: `wazuh-detection-as-code`, as a later PR outside W6.
- **Appendix A against the code.** The row says W6 consumes "`evaluate()` for `plan` replay" and "the store schema". Both exist, but the stored events lack one `evaluate()` input (O2), the record is matches-only, and the store keeps no policy history. Nothing named in the row is missing outright; the row understates what an honest replay needs.
