# W6 Detection (Sigma half) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An operator points `sigma_rules_dir` at a directory of Sigma rules. The daemon evaluates every `linux`/`process_creation` rule it can over exec events on its own thread and writes a `sigma_match` alert carrying the rule id, rule set, licence and the full lineage. Every rule it could not load and every event it did not evaluate is counted where `status` and the coverage event show it. A separate alerts-and-coverage feed exists for a Wazuh agent to tail. The Sigma evaluator comes from `wazuh-detection-as-code` as a git dependency pinned by rev, and a tool proves `schema/wcs-fields.txt` is never compiled in.

**Architecture:** A tap `EventSink` on the writer thread `try_send`s exec events into a bounded queue. A detection thread builds a field view per event (with its own bounded parent table) and evaluates each loaded rule inside `catch_unwind`. Alerts go back through `Pipeline::event_sender()`. The daemon stops the detection thread before `Pipeline::shutdown`. The forward feed is a second `EcsSink` with two new parameters: an event filter, and a selector for the events the rate limit applies to.

**Tech Stack:** Rust 1.95, std threads and `std::sync::mpsc::sync_channel` (no async runtime), serde/serde_json, toml. The new git dependency is the `sigma-eval` crate (working name), which depends on regex, serde_json, serde_norway, ipnet and thiserror.

**Spec:** `docs/superpowers/specs/2026-12-01-w6-detection-plan-design.md` ("the spec"; line numbers are written `spec:N`). **Owner rulings:** `docs/superpowers/specs/2026-12-01-phase2-rulings.md` ("the rulings"), read through the eighth round.

**Reader:** the agent building W6 Sigma, with no other context. **Doc type:** implementation plan.

**Out of scope:**
- `trueroot plan` and the policy archive (spec §4). The rulings say "W6 `plan` follows W1".
- Kill-tests 2 and 3, and the `plan_*` scenarios.
- O2, O6 and O7.
- Lowering Sigma into the kernel.
- Wazuh manager rules.

**Evidence labels:**
- **[V]** read in the named file on `main` at `669d3d8` in this worktree, or on the named branch. For the other repository: `~/src/wazuh-detection-as-code` at `ef66f8a`.
- **[C]** concluded from what was read.
- **[G]** a guess. Every guess is in the Guess register with the step that checks it.

Nothing was built or run while planning.

## Revised after review (2026-12-01)

An independent review of this plan at `3131d02` said "ready after fixes". Each finding was checked against the file it cites before anything changed. The body text that changed is marked **Revised after review**.

| # | Finding | Checked | What changed |
|---|---|---|---|
| 1 | The Task 7 loop checks `stop` and reload only on `recv_timeout`. Under steady input a stop waits for the queue to drain, and with `--test-sigma-delay-ms 50` a full queue is about 51 s | True by the plan's own loop text | Both flags are checked on every pass. The delay sleep wakes on `stop`. Anything left in the queue on exit is drained with `try_recv` and counted as `dropped_input` (Task 7 Step 3) |
| 2 | `FakeEngine` is `#[cfg(test)]`, so `tests/pipeline.rs` and the binary that `tests/cli.rs` runs cannot see it. Before Task 9 the only engine is `Unavailable` | True: integration tests and the binary build the library without `cfg(test)` | Task 8's test is a unit test in `detect/mod.rs`, with a new run command. Task 11's CLI tests move after Task 9; its `check.rs` unit tests stay before |
| 3 | `DetectOpts` has no owner, so non-root unit tests fail the ownership check. A global `RELOAD` lets parallel tests interfere | True | `DetectOpts` gains `owner: u32` and `reload: &'static AtomicBool`. It is `&'static`, not `Arc`, because the daemon's SIGHUP handler can only reach a static; tests leak one `AtomicBool` each |
| 4 | The bench walk only sees optional structs that `full_status()` fills (`crates/trueroot-vmtest/tests/bench_classify.rs:10-16` [V]), so the expected failure never appears | True | Tasks 4 and 7 fill `forward` and `sigma` in `full_status()` |
| 5 | A derived burst of 16 KiB (16 × 1 KiB) is below `MIN_BURST_BYTES` = 64 KiB (`crates/trueroot/src/config.rs:82` [V]) | True | The burst is `max(16 × rate, MIN_BURST_BYTES)`, with no warning because it is derived, not a key. The Task 1 test expects 65,536 at 1 KiB/s and 131,072 at 8 KiB/s |
| 6 | Tasks 4 and 7 edit the same five places. Tasks 8 and 11 both edit `main.rs`. Tasks 9 and 10 both edit `ci.yml` | True | The order table runs 4 before 7, 8 before 11, and 9 before 10's CI step |
| 7 | `xtask/Cargo.toml` lacks `serde_json` and `tempfile` | True (`xtask/Cargo.toml` [V]: `anyhow`, `object`; dev: `trueroot-vmtest`) | Task 10 names the file and both dependencies (both are workspace dependencies already) |
| 8 | `from_yaml` is `Rule::from_yaml` (`sigma.rs:75-76` [V]). `tests/evaluate.rs` is inline cases in the root package (29 `#[test]`s by `grep -c` [V]; the review said 31), so the parity loop cannot reuse it, and the loop is redundant once `matches` is `matches_lookup`. `git worktree remove` needs `--force` after `rm -rf schema`. A squash merge changes the SHA | True. The repository allows squash, rebase and merge commits (`gh repo view` [V]) | Task A: the guard is the existing 29 tests run unchanged. `--force` is added. `<REV>` is the commit on `main` after the merge |
| 9a | `status` should key on `sigma.is_some()` ("with rules configured", `spec:183`), not on `rules_loaded > 0` | True | Task 7 |
| 9b | No timestamp source for the alert (`spawn` has no `Clock`). No fallback for a rule with no `id` (`ecs.rs:113` requires `id: String` [V]) | True | `spawn` takes `Arc<dyn Clock>`, and stamps as `entity.rs:779-782` does. A rule with no `id` gets `<ruleset>/<path relative to the rule-set directory>` |
| 9c | "No rule file in `/tmp`" contradicts the `tempfile` tests. The spec bans downloaded rule files and corpora only (`spec:66`) | True | Global Constraints reworded |
| 9d | The sticky-ancestor test assumes `TMPDIR`'s parent is `/tmp` | True | The test makes its own `01777` and `0777` parents inside the tempdir |
| 9e | `inner_wildcard` ignores `?` (`spec:259`: "wildcards only as one leading and/or trailing `*`") | True | `inner_wildcard` is set by any `?`, or by a `*` that is not the first or last character |
| 9f | `sigma check` with the caller's euid should say which owner it checked against | Adopted | Text line and JSON field `owner_uid` |

Open items 1, 2 and 4–9 are now **adopted as interim choices** under the eighth-round rulings, item 3. The owner ruled on two more items (ninth round):
- **Item 3:** the forward feed stays in the W6 Sigma half.
- **Spec §1:** the API text is amended to a multi-valued, typed lookup with behaviour unchanged. The amendment is in the spec, in this commit.

The same ruling adds that Task A's PR in `wazuh-detection-as-code` opens only with the owner's yes at that time (Task A Step 9).

## Build review (2026-12-01, `main...14be19b`)

A read-only review of the built Tasks 1–6 and 10 found nothing that blocks a merge. Its recommendations are adopted as interim choices (rulings, eighth round, item 3). Each is built test-first.

| # | Finding | What was built |
|---|---|---|
| 1 | `sigma-boundary-check` missed `#[path = …]` module attributes, a target `path` such as `[lib] path = "../…"`, and a dotted `package.build = …` | The manifest is parsed as TOML. `package.build` other than `false` fails, and a `lib`/`bin`/`test`/`bench`/`example` `path` outside the crate fails. A `path = "…"` inside any attribute (`#[path]`, and inside `cfg_attr`) is checked like an include. Tests `manifest_build_and_target_paths`, `path_attribute_leaving_crate_fails`. Adds `toml` to `xtask/Cargo.toml` |
| 2 | The check picked the crate by the name `sigma-eval` | It inspects every package whose source is the repository (`from_git`), whatever its name, and skips only when none comes from it. Test `evaluator_is_chosen_by_source`. Items 1 and 2 are one commit, since both change the same function |
| 3 | `forward_dir` equal to `ecs_dir` was accepted: both sinks would resume the same `events-*` chunk, lines would be duplicated, and the forward sweep would cut the ECS history to 64 MiB | `Config::check` refuses it (`ConfigError::Invalid`), comparing by path component (`a/./b/` is `a/b`) and, when both exist, by device and inode. `daemon::run` calls it right after loading the config. `start_pipeline` calls it again after the ECS sink has created `ecs_dir`, which catches a `forward_dir` symlinked to it. Test `config_refuses_forward_dir_equal_to_ecs_dir` (tests/watchdog.rs, beside the other config tests). The daemon call sites need root and BPF, so they are not unit tested. There is no `config check` subcommand; the CLI read commands do not call `check`, so `status` still works on such a file. A `forward_dir` *inside* `ecs_dir` is allowed: neither sweep descends into subdirectories |
| 5 | Low: a symlinked `sigma_rules_dir` (a `/nix/store` link farm) is refused without saying so; a subdirectory named `local` collides with the top-level rule set | **Symlinks: documented, not supported.** The spec's checks are on `symlink_metadata` and `O_NOFOLLOW` (decision 6), and following a top-level symlink would judge the link's target only through `check_ancestors`. The restriction is in the `load.rs` module doc, the `Config::sigma_rules_dir` doc, and Task 14's limitations list; test `symlinked_rules_dir_refused` pins it. **`local`: rejected, not renamed.** A top-level subdirectory named `local` is a `Failed` entry ("reserved"), and nothing below it is read; deeper down, `local` is an ordinary name. Test `subdirectory_named_local_refused`. This changes Task 12's scenario, which wrote to `/etc/trueroot/sigma/local/`. It now writes to the top of `sigma_rules_dir`, and the expected `rule.ruleset == "local"` is unchanged |

**W2 merge note.** How the W6 tap sits beside W2's `Taps` is in Task 7's notes.
| 4 | Error paths without tests | Tests only; the code was already right. `detect/load.rs`: `unsafe_subdirectory_not_walked`, `depth_limit` (8 levels walked, the 9th failed), `file_limit` (16,385 files: the last failed, the walk ends, a later subdirectory is not read), `bad_ruleset_toml`, `group_writable_rule_refused` (on the `fstat`), `fifo_refused` (`is not a regular file`, not an empty rule). `secure.rs`: `check_ancestors_follows_a_symlinked_ancestor`. A rule file with the wrong owner needs root to set up, so it is not tested here; the owner branch of `check_metadata` is covered by `check_owned_requires_kind_owner_and_mode`. Since the tests pass on the existing code, each was checked by disabling its branch: with all seven branches disabled at once, exactly these seven tests failed (19 others passed); the files were then restored |

## Where the work lives

Two repositories:

1. **`~/src/wazuh-detection-as-code`** (remote `https://github.com/jj-scoll/wazuh-detection-as-code`, branch at `ef66f8a`, clean) [V]. **Task A only.** It holds the Sigma evaluator today, in the root package `wazuh-dac`:
   - `src/sigma.rs`: `from_yaml`, `Rule`, and `Error::{Unsupported, Invalid}`.
   - `src/evaluate.rs`: `matches(&Rule, &Value)` and `field_values`.

   Spec §1 makes that repository one PR: extract the evaluator into a crate, add a lookup API and introspection, and add a CI job with `schema/` deleted. The repository is **public**: `gh repo view jj-scoll/wazuh-detection-as-code --json visibility` printed `"visibility":"PUBLIC"` [V]. That settles the private-repo part of O3; G-1 covers whether the fetch works from CI and Nix.
2. **This repository**, Tasks 1–15.

**Inspected in the other repository [V]:**
- `Cargo.toml`: package `wazuh-dac`, edition 2024, MIT, no `rust-version`, no workspace. Dependencies: base64, clap, ipnet, regex, serde, serde_json, serde_norway, thiserror, ureq.
- There is no `build.rs`, no `rust-toolchain` file and no `flake.nix`.
- The only reference to `schema/wcs-fields.txt` is `src/schema.rs:17`, through `include_str!`. It is used by `tests/rules.rs` and `tests/schema.rs`, not by `sigma.rs` or `evaluate.rs`.
- Matching semantics are Wazuh 5.0, not SigmaHQ's: strings are anchored, case-sensitive wildcard matches (`sigma.rs:47`) and `|re` is an unanchored search (`sigma.rs:51`).
- Aggregations, `timeframe` and unknown modifiers are rejected. `timeframe` gives `Error::Unsupported` (`sigma.rs:96`).
- Its own rules read `process.name` and `process.args`, which are ECS names, not Sigma's `Image` and `CommandLine`.

**Not inspected:**
- Whether the parity job (`tests/wazuh_parity.rs`, ignored, needs an indexer) passes today.
- Whether the crate builds for static musl on aarch64.
- The SigmaHQ corpus.
- How a Wazuh 5.0 agent behaves.
- How `importCargoLock` locates a crate inside a git workspace (G-3).

## Decisions taken (owner may reverse)

1. **O1 is settled by the rulings, first round, item 1.** `sigma_match` is a new `event.action` with its own golden `sigma_match.json`. `SCHEMA_VERSION` stays 1, and the four existing goldens stay byte-identical. The Sigma level travels in `lineage.reason` only; no severity field is added. *Cost if wrong:* one optional field, which the same ruling allows.
2. **O5 takes option (a), because ruling 1 allows it.** `Coverage` gains an optional `detection` object, omitted while detection is off, so `coverage.json` is unchanged. It holds `rules_loaded`, `rules_failed`, `rules_unsupported` and `unevaluated`.
   - A change in `rules_failed`, or in whether `load_error` is set, makes the tracker emit an event at once, as a change of `store_degraded` does (`crates/trueroot/src/coverage.rs:142` [V]).
   - It does not change `status`. Unevaluated input reaches `degraded` through `userspace_drops.telemetry`, per the spec.
3. **The engine sits behind a local trait until the git dependency lands.** `detect::engine::{Engine, CompiledRule, RuleInfo}` is defined in Task 5 and implemented over the real crate in Task 9.
   - Tasks 5–8, and the unit tests of Task 11, are tested against a `FakeEngine`, so they can be built before Task A merges. `FakeEngine` is `#[cfg(test)]`, so only unit tests inside the crate can use it; integration tests and the binary cannot (revised after review, finding 2).
   - The branch does not merge until Task 9 is done.
   - Before Task 9, the daemon's engine is `engine::Unavailable`, which classes every rule `unsupported: no Sigma engine in this build`.
4. **The lookup API is multi-valued and typed:** `trait Lookup { fn values(&self, field: &str) -> Vec<&serde_json::Value>; }`.
   - The spec has `Sigma field name → Option<string>` (`spec:109`). That type cannot express what the crate's own evaluator does today: `field_values` returns `Vec<&Value>` (`evaluate.rs:48` [V]), patterns include `Num`, `Bool`, `Null` and `Exists` (`sigma.rs:46-56` [V]), and the JSON wrapper must keep matching array fields such as `process.args`.
   - trueroot's view always returns zero or one string.
   - **Ruled (ninth round):** the spec §1 API text is amended to "multi-valued and typed", with behaviour unchanged. See `spec:109` and the amendment note there.
5. **Aggregation and correlation become `Unsupported`, not `Invalid`**, in the extracted crate. The spec's classes depend on this: "uses correlation or aggregation" is `unsupported`, and "does not parse" is `failed`.
6. **The rules directory gets a new read-only check.** `secure::ensure_dir` (`secure.rs:28` [V]) creates and `chmod`s, which is wrong for a directory trueroot only reads. The new check is `secure::check_owned(path, kind, owner)`, which uses `symlink_metadata` and does no writes. `owner` is 0 in the daemon and the caller's euid in `sigma check` and tests.
   - It requires a directory or regular file owned by `owner`, with `mode & 0o022 == 0`.
   - It applies to the rules directory and every subdirectory and file. Files are opened with `O_NOFOLLOW`.
   - Every ancestor up to `/` is checked too, because a writable parent can swap the directory. An ancestor passes when it is owned by root or `owner`, and is either not writable by group or other, or sticky (`/tmp` is `1777`, and in a sticky directory only the owner can rename an entry).
7. **Limits, which the spec leaves to the builder:**
   - The walk visits at most 16,384 files and 8 directory levels.
   - Each file is at most 1 MiB. A larger file is `failed: too large`.
   - The detection queue holds 1,024 events. The parent table holds 16,384 entries, evicted oldest first.
8. **Reload trigger.** `on_hup` (`daemon.rs:64-66` [V]) also stores into a new static `detect::RELOAD`. The daemon passes `&detect::RELOAD` in `DetectOpts.reload`. Tests pass their own leaked flag, so parallel tests do not share one (revised after review, finding 3).
   - The refresher `swap`s `HUP` to false (`daemon.rs:450` [V]), so the detection thread cannot share that flag.
   - The detection thread reloads between events, so events that arrive during a reload are counted as `dropped_input` if the queue fills.
   - `/etc/passwd` is re-read on every reload.
9. **Forward-feed filter.** `forward::wanted(e)` is: (`event.kind == "alert"` and not an allow policy match) or `event.action == "coverage"`.
   - An allow match is recognised by `entity::policy_match_is_allow(reason)`, which sits beside the formatter at `entity.rs:760-777` [V]. A unit test builds a reason through the formatter for each decision and checks the helper.
   - The ruling would allow a structured allow/deny marker on `policy_match`. Adding one is a change to every `policy_match` event, so it is left to O2 and the `plan` half.
10. **The forward feed's rate limit applies when `event.kind == "alert"`.** The ECS feed keeps applying it when `store::is_telemetry` (`sink.rs:628` [V]); that is the default, so the ECS feed is unchanged.
11. **Derived forward limits** (`spec:240`):
    - `chunk_bytes` = `forward_max_bytes / 8`, clamped as `ecs_limits` clamps.
    - `burst_bytes` = `max(16 × forward_rate_bytes_per_s, MIN_BURST_BYTES)`. `MIN_BURST_BYTES` is 64 KiB (`config.rs:82` [V]). No warning is logged, because the burst is derived, not a key (revised after review, finding 5).
    - `retention_days` = `ecs_retention_days`.
    - `reopen_every` and `full_sweep_every` as for ECS.
12. **No NixOS module options.** `sigma_rules_dir` and `forward_dir` go through `settings` (`nix/module.nix:20` [V]).
13. **Hidden test switch `--test-sigma-delay-ms`** on `trueroot daemon`. The detection thread sleeps this long per event, so the overload scenario can fill the queue deterministically. It ships hidden, like `--test-pause-consumer-ms` (`crates/trueroot/src/main.rs:49-52` [V]), and is listed in limitations (rulings, fifth round, item 3).
14. **`CommandLine` truncation test.** The view counts `cmdline_maybe_truncated` when `Σ(len(arg) + 1) ≥ 511`. The kernel buffer is `args: [u8; 512]` (`crates/trueroot-common/src/lib.rs:284` [V]), so a value that close to it may have been cut.
15. **Forward feed is in this plan** (Tasks 1, 3, 4, and part of 12). Spec §5 is independent of W1 and of Sigma. **Ruled (ninth round):** it stays in the W6 Sigma half (Open item 3).

## Corrections to the spec found while planning

| # | Spec says | Fact | Plan does |
|---|---|---|---|
| 1 | The other repo was not opened; every statement about it is [G] (`spec:5`, O3) | It was opened (see "Where the work lives"). It holds a Wazuh-semantics evaluator with no `build.rs`. `wcs-fields.txt` is read only by `schema.rs` | Task A is written against the actual files |
| 2 | Rules directory is checked with `secure::ensure_dir` (`spec:131`) | `ensure_dir` creates the directory and `chmod`s it (`secure.rs:28` [V]) | Decision 6 |
| 3 | Lookup returns `Option<string>` (`spec:109`) | Decision 4 | Multi-valued `Lookup`. The spec text was amended by owner ruling (ninth round) |
| 4 | Aggregation and correlation are `unsupported` (`spec:138`) | The crate returns `Invalid` for them today (seen while planning; G-2 re-checks it) | Task A Step 5 |
| 5 | `UserspaceDrops` doc comment at `crates/trueroot-events/src/coverage.rs:90-97` | `:104-111` [V] | Task 7 edits `:104-111` |
| 6 | `RawExec` args at `trueroot-common/src/lib.rs:240`, paths at `:238-239` | args `:284`, `path` `:282`, `script_path` `:283` [V] | Cited as now |
| 7 | `snapshot_from_status` userspace drops at `coverage.rs:325-336` | `:335-347` [V] | Tasks 4, 7 |
| 8 | `deny.toml` gets `[sources]` | CI runs only `cargo deny check licenses` (`.github/workflows/ci.yml:26` [V]), so a `[sources]` section would never be checked | Task 9 changes the CI step to `cargo deny check licenses sources` |
| 9 | "Declare the git source's hash for `importCargoLock`" | `nix/package.nix:81` calls `importCargoLock { lockFile = ../Cargo.lock; }` with no `outputHashes` [V] | Task 9 adds `outputHashes` |
| 10 | SIGHUP is "the trigger the catalogue and policy already use" | It is, but the refresher consumes the flag with `swap` (`daemon.rs:450` [V]) | Decision 8 |
| 11 | Field view supplies Sigma names only (`spec:146-152`) | The other repo's own rules use ECS names (`process.name`, `process.args`) [V], so as written they would all be `unsupported` in trueroot | Unchanged; Open item 2 |
| 12 | Nothing about letter case | The evaluator is case-sensitive (Wazuh 5.0). SigmaHQ matching is case-insensitive by default [G: Sigma specification, not read here] | Unchanged; Open item 1. `sigma check` counts rules whose values contain upper-case letters |

## Global Constraints

- **GATES.** Run all four before every commit in this repository; each must exit 0:
  - `nix develop -c cargo fmt --check`
  - `nix develop -c cargo clippy --workspace -- -D warnings`
  - `nix develop -c cargo test --workspace`
  - `nix develop -c cargo xtask failure-table-check`
- **The licence-boundary check becomes a fifth gate from Task 10 on:** `nix develop -c cargo xtask sigma-boundary-check`.
- **Gates in the other repository (Task A).** Run them in that repository's directory, using this repository's dev shell so the toolchain is trueroot's:
  - `nix develop ~/src/trueroot -c cargo fmt --check`
  - `nix develop ~/src/trueroot -c cargo clippy --workspace -- -D warnings`
  - `nix develop ~/src/trueroot -c cargo test --workspace`
- **VM runs:** `TRUEROOT_VM_TAG=<tag> nix develop -c cargo xtask vmtest --distro <leg> --scenario <name>`.
  - The tag is `[a-z0-9]{1,12}`, written inline, never exported.
  - A passing run prints `ok <scenario>` and ends `vmtest <leg>: N passed, 0 failed`.
  - Afterwards run `nix develop -c limactl list` and `nix develop -c limactl delete -f <name>` for each instance with your tag.
  - At most three local VMs at a time (rulings, eighth round, item 1).
- **Frozen contracts:**
  - `SCHEMA_VERSION = 1`.
  - No change to `trueroot-common`, the eBPF programs or maps, `Hook`, or `trueroot-policy`.
  - The four existing goldens stay byte-identical.
  - The ECS feed's behaviour does not change.
- **P5:** nothing in W6 denies anything. With `sigma_rules_dir` and `forward_dir` unset (the default), no thread is started, no directory is touched, and `pipeline.sigma` and `pipeline.forward` are absent.
- **Detection never blocks the writer thread.** The tap only calls `try_send`. Nothing in `detect/` takes a lock that the writer or heartbeat threads hold across I/O.
- **No SigmaHQ file in this repository.** No downloaded rule file or corpus goes in `/tmp` or a scratchpad (`spec:66`); the SigmaHQ checkout for Task 13 lives under `~/src`. Test rules are self-written marker rules. Writing those into `tempfile` directories in unit tests is fine (revised after review, finding 9c).
- **A file a task changes is named in the task.**
  - A new `status.json` leaf goes into `bench::classify::TABLE` and the destructure in `crates/trueroot-vmtest/tests/bench_classify.rs` in the same task.
  - A leaf whose name contains `drop` is `Class::Loss` (`tests/bench_classify.rs` enforces it [V via the W5 plan, Decision 9]).
- **All output text from rules goes through `cli::sanitize`** in the CLI. This covers titles, ids, paths and reasons, because rule files are operator input.
- **Secrets and session links:** none in any commit, message or file.

## Test-first, and where it does not apply

Every behaviour task follows the same order:

1. **Stub:** add the types and functions in **Interfaces**, each returning the neutral value the step names.
2. **Write the tests.**
3. **Run them and see the named assertion fail.** An unresolved import means the stub is incomplete; fix the stub, not the test.
4. **Implement.**
5. **Run and see the pass line.**

VM scenarios are registered and run on one leg before the code exists, and print the `FAIL <name>: …` line the step gives.

Exceptions, granted by the house rules for this kind of work:
- Task 13, a measurement that asserts nothing.
- Task 14, documentation.
- Task 9 Step 4, the Nix hash, which can only be learnt from a failing build.

## Review Focus

- The tap never blocks. Look for any `send(` (as opposed to `try_send(`) in `detect/`.
- The detection thread holds an event sender. It is stopped and joined **before** `Pipeline::shutdown`, on every path, including a failed rule load at start.
- A panic inside one rule is caught, counted, and the next event is evaluated. `catch_unwind` needs `panic = "unwind"`; no profile sets `abort` (grep of `Cargo.toml`, `.cargo/config.toml`, `nix/package.nix` and `xtask/src/dist.rs` found none [V]). Task 15 re-checks this.
- A rule that does not load shows up in three places: `status.json`, the `trueroot status` exit code, and coverage `detection`.
- The forward filter is a positive list: exec, exit, `connect` and `net_flow` never reach the feed. A filtered event is not counted as a drop.
- Coverage lines are never counted in a forward drop counter.
- `sigma check` and the daemon share one loading function, so their classes cannot drift.
- The boundary check reads `cargo metadata`, not `Cargo.lock` text.

## Interfaces

```rust
// crates/trueroot/src/detect/mod.rs  (new; `pub mod detect;` in crates/trueroot/src/lib.rs)
pub mod engine; pub mod load; pub mod view; pub mod check;
pub const QUEUE: usize = 1024;
pub const PARENTS: usize = 16_384;
/// Set by the daemon's SIGHUP handler; swapped by the detection thread only.
pub static RELOAD: AtomicBool = AtomicBool::new(false);

#[derive(Default)]
pub struct SigmaStats {            // relaxed atomics, read by the heartbeat for status
    pub rules_loaded: AtomicU64, pub rules_skipped: AtomicU64,
    pub rules_unsupported: AtomicU64, pub rules_failed: AtomicU64,
    pub load_error: Mutex<Option<String>>,
    pub evaluated: AtomicU64, pub matches: AtomicU64,
    pub dropped_input: AtomicU64, pub eval_panics: AtomicU64,
    pub parent_miss: AtomicU64, pub cmdline_maybe_truncated: AtomicU64,
    pub alive: AtomicBool,
}
pub struct TapSink { /* SyncSender<Event>, Arc<SigmaStats> */ }
impl EventSink for TapSink { /* exec only; try_send; Full|Disconnected → dropped_input; always Ok */ }
pub struct DetectInput { /* Receiver<Event>, Arc<SigmaStats> */ }
pub fn channel(queue: usize) -> (TapSink, DetectInput);
pub struct DetectOpts {
    pub rules_dir: PathBuf, pub delay: Duration, pub passwd: PathBuf,
    pub owner: u32,                    // 0 in the daemon; geteuid() in tests
    pub reload: &'static AtomicBool,   // &RELOAD in the daemon; a leaked flag per test
}
pub struct Detector { /* JoinHandle, Arc<AtomicBool> stop, Arc<SigmaStats> */ }
impl Detector {
    pub fn spawn(input: DetectInput, alerts: SyncSender<Event>, engine: Box<dyn Engine + Send>,
                 clock: Arc<dyn Clock>, opts: DetectOpts) -> Detector;
    pub fn stats(&self) -> Arc<SigmaStats>;
    /// Sets the stop flag, joins, counts what is left in the queue as `dropped_input`.
    pub fn stop(self);
}
/// The only place either is stopped: detector first, then the pipeline.
pub fn shutdown(detector: Option<Detector>, pipeline: Pipeline) -> PipelineSnapshot;

// crates/trueroot/src/detect/engine.rs
pub trait Lookup { fn values(&self, field: &str) -> Vec<&serde_json::Value>; }
pub struct Logsource { pub category: Option<String>, pub product: Option<String>, pub service: Option<String> }
pub struct FieldUse { pub field: String, pub modifiers: Vec<String>, pub values: usize,
                      pub max_value_len: usize, pub inner_wildcard: bool, pub has_upper: bool }
pub struct RuleInfo { pub id: Option<String>, pub title: String, pub level: Option<String>,
                      pub status: Option<String>, pub license: Option<String>,
                      pub logsource: Logsource, pub fields: Vec<FieldUse> }
pub enum ParseError { Invalid(String), Unsupported(String) }
pub trait CompiledRule: Send { fn info(&self) -> &RuleInfo; fn matches(&self, view: &dyn Lookup) -> bool; }
pub trait Engine { fn parse(&self, yaml: &str) -> Result<Box<dyn CompiledRule>, ParseError>; }
pub struct Unavailable;            // Task 5; every parse → Unsupported("no Sigma engine in this build")
pub struct SigmaEval;              // Task 9; over the git dependency

// crates/trueroot/src/detect/view.rs
pub const SUPPORTED: [&str; 5] = ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "User"];
pub struct Users { /* uid → name from an /etc/passwd text */ }
impl Users { pub fn parse(passwd: &str) -> Users; pub fn name(&self, uid: &str) -> String; }
pub struct Parents { /* bounded FIFO map EntityId → (executable, cmdline) */ }
impl Parents { pub fn new(cap: usize) -> Self; pub fn record(&mut self, e: &Event); pub fn get(&self, id: &EntityId) -> Option<(&str, &str)>; }
pub struct FieldView { /* Value::String per field, built once per event */ }
pub struct Built { pub view: FieldView, pub parent_miss: bool, pub maybe_truncated: bool }
pub fn build(e: &Event, parents: &Parents, users: &Users) -> Built;
impl Lookup for FieldView {}

// crates/trueroot/src/detect/load.rs
pub enum Class { Loaded, SkippedLogsource, Unsupported(String), Failed(String) }
pub struct Loaded { pub rule: Box<dyn CompiledRule>, pub ruleset: String, pub license: Option<String>, pub path: PathBuf }
pub struct Report { pub per_file: Vec<(PathBuf, Class)>, pub load_error: Option<String> }
pub struct RuleSet { pub rules: Vec<Loaded>, pub report: Report }
/// Never panics. `load_error` set (and `rules` empty) when the directory fails its check.
/// `owner` is 0 in the daemon, the caller's euid in `sigma check` and in tests.
pub fn load_dir_with(dir: &Path, engine: &dyn Engine, owner: u32) -> RuleSet;
pub fn load_dir(dir: &Path, engine: &dyn Engine) -> RuleSet;   // = load_dir_with(dir, engine, 0)

// crates/trueroot/src/detect/check.rs  (sigma check)
pub struct Expressible { pub all: bool, pub without_cmdline: bool, pub cap8: bool, pub cap16: bool, pub uncapped: bool }
pub fn expressible(info: &RuleInfo, condition_ok: bool) -> Expressible;

// crates/trueroot/src/forward.rs  (new)
pub fn wanted(e: &Event) -> bool;
pub fn rate_limited(e: &Event) -> bool;   // e.event.kind == "alert"

// crates/trueroot/src/sink.rs
pub type EventFilter = fn(&Event) -> bool;
impl EcsSink { pub fn with_filters(self, keep: EventFilter, rate_limited: EventFilter) -> Self; }

// crates/trueroot/src/entity.rs
pub fn policy_match_is_allow(reason: &str) -> bool;

// crates/trueroot/src/secure.rs
pub enum Kind { Dir, File }
pub fn check_owned(path: &Path, kind: Kind, owner: u32) -> io::Result<()>;
pub fn check_ancestors(path: &Path, owner: u32) -> io::Result<()>;

// crates/trueroot-events/src/ecs.rs
impl Event { pub fn sigma_match(timestamp: Timestamp, id: EventId, exec: &Event, rule: Rule, level: &str) -> Self; }

// crates/trueroot-events/src/coverage.rs
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
pub struct Detection { pub rules_loaded: u64, pub rules_failed: u64, pub rules_unsupported: u64, pub unevaluated: u64 }
// Coverage gains: #[serde(skip_serializing_if = "Option::is_none")] pub detection: Option<Detection>,
```

In the other repository (Task A), crate `sigma-eval` at `crates/sigma-eval/`:

```rust
pub use sigma::{Error, Rule};                                          // parse: Rule::from_yaml (sigma.rs:75-76)
pub trait Lookup { fn values<'a>(&'a self, field: &str) -> Vec<&'a serde_json::Value>; }
impl Lookup for serde_json::Value { /* evaluate::field_values */ }
pub fn matches_lookup(rule: &Rule, lookup: &dyn Lookup) -> bool;
pub fn matches(rule: &Rule, event: &serde_json::Value) -> bool;      // = matches_lookup(rule, event)
impl Rule {
    pub fn id(&self) -> Option<&str>; pub fn level(&self) -> Option<&str>;
    pub fn status(&self) -> Option<&str>; pub fn license(&self) -> Option<&str>;
    pub fn logsource(&self) -> Logsource<'_>;                          // category/product/service
    pub fn field_uses(&self) -> Vec<FieldUse<'_>>;                     // field, modifiers, values, max_value_len, inner_wildcard, has_upper
    pub fn fields(&self) -> Vec<&str>;                                 // exists today (sigma.rs:124)
}
```

## Order and who can start when

| Task | Depends on | Can run in parallel with | Unmerged workstream needed |
|---|---|---|---|
**Revised after review (finding 6):** tasks that edit the same file are not run in parallel.
- Tasks 4 and 7 both edit `PipelineStatus`, `snapshot_from_status`, `cli/status.rs:79-81`, `TABLE` and `tests/bench_classify.rs`.
- Tasks 8 and 11 both edit `main.rs`.
- Tasks 9 and 10 both edit `ci.yml`.

| Task | Depends on | Can run in parallel with | Unmerged workstream needed |
|---|---|---|---|
| A (other repo) | — | 1–8, 10 (code steps) | none |
| 1 Config keys | — | A, 2, 5, 10 | none |
| 2 `sigma_match` event | — | A, 1, 3, 5, 6, 10 | none |
| 3 Sink filter and forward filter | 1 | A, 2, 5, 6, 10 | none |
| 4 Forward feed wiring | 1, 3 | A, 5, 6, 10 | none |
| 5 Engine trait, field view, parent table | — | A, 1–4, 10 | none |
| 6 Rule loading | 5 | A, 2, 3, 4, 10 | none |
| 7 Detection thread, status, coverage | 2, **4**, 5, 6 | A, 10 | none |
| 8 Daemon wiring and shutdown | 4, 7 | A, 10 | none |
| 9 Consume the git dependency; `SigmaEval` | A merged and its rev known; 5 | 11's unit steps | none |
| 10 xtask boundary check | — for its code and tests. Its `ci.yml` step lands **after 9** | A, 1–8 | none |
| 11 `trueroot sigma check` | 6 for the `check.rs` unit tests; **8** (`main.rs`) for the subcommand; **9** for the CLI tests | 10 | none |
| 12 VM scenarios and failure-table rows | 8, 9 | 13 | none |
| 13 Kill-test 1 measurement | 9, 11 | 12 | none for the headline. O8's switch waits on W1's spike |
| 14 Docs | 12, 13 | — | none |
| 15 Ship gate | all | — | none |

**Fastest path:**
- Start A, 1, 2, 5 and 10 (code and tests) together.
- Then 3 and 6.
- Then 4, then 7, then 8.
- A is the long pole. As soon as it merges: 9, then 10's CI step and 11's CLI part, then 12 and 13.

Nothing in this plan waits on W1–W5 code. Every conflict with them is textual (see Cross-workstream items).

## Cross-workstream items (flagged, not decided here)

1. **W2, `daemon.rs::start_pipeline`.** `w2-build` changes `start_pipeline` to `Pipeline::start_with_taps` and adds a decoder-thread `ExecTap` in `pipeline.rs` [V, `w2-build`]. W6 does not touch `pipeline.rs`: its tap is an ordinary `EventSink` on the writer thread. W6 does change `start_pipeline`'s signature and sink list (Task 4, Task 8). Whichever merges second rebases; the shape is additive.
2. **W2, `deny.toml`.** `w2-build` adds an LLVM-exception licence entry and a `crates/trueroot/build.rs` [V]. W6 adds `[sources]`. No branch adds a git dependency (`git grep "git = "` on `w1-build`, `w2-build`, `w3-build` and `w4-build` found none [V]), so `unknown-git = "deny"` breaks nobody. The boundary check (Task 10) inspects only the Sigma crate's directory, so trueroot's own `build.rs` is irrelevant to it.
3. **W4, `store::is_telemetry`.** `w4-build` adds `net_flow` and `connect` to `is_telemetry` [V]. The forward filter keys on `event.kind`, not on `is_telemetry`, so those events (kind `event`) never reach the feed. W4's `egress_match` (kind `alert`) does.
4. **Alerts other workstreams add are forwarded with no W6 change**, because they have kind `alert`:
   - W1: `launch_guard`, `self_protection`.
   - W2: `av_*`.
   - W3: `file_change`.
   - W4: `egress_match`.

   W3's `file_change_reconcile` (kind `event`) is not forwarded [V, `w3-build` goldens]. If any of these alerts has an "allow" case that should stay off the feed, that workstream owns saying so.
5. **Append-only conflicts.** Each of these places is edited by most workstreams:
   - `trueroot-events/tests/contract.rs` `GOLDENS: [(&str, &str); 4]` (`:198` [V]). The array length changes in every branch; the merge sums them.
   - `status.rs` `PipelineStatus`; `coverage.rs` `snapshot_from_status` and `Coverage`.
   - `bench/classify.rs` `TABLE` and `tests/bench_classify.rs`.
   - `scenarios/mod.rs` registration and `docs/failure-table.md`.
   - `main.rs` `Cmd` and `docs/limitations.md`.
6. **W1's reason formatter.** If W1's policy version 2 changes the `policy_match` reason text, the Task 3 unit test that ties `policy_match_is_allow` to the formatter breaks in the W1 merge. That is the intended signal. On `w1-build` the formatter keeps its shape [V, `w1-build` `entity.rs:786,797`].
7. **W5 response events** need `kind = "alert"` to reach Wazuh (`spec:305`). Raise it with W5's builder; nothing for W6 to do.

---

### Task A: Extract the Sigma crate (in `~/src/wazuh-detection-as-code`)

**Repository:** `~/src/wazuh-detection-as-code`, on a new branch `sigma-eval-crate` from `ef66f8a`.

**Files:**
- `Cargo.toml` becomes a workspace with members `.` and `crates/sigma-eval`.
- `src/sigma.rs` and `src/evaluate.rs` move to `crates/sigma-eval/src/`.
- New `crates/sigma-eval/Cargo.toml` and `crates/sigma-eval/src/lib.rs`.
- `src/lib.rs` re-exports, so `wazuh-dac` and its tests compile unchanged.
- `.github/workflows/ci.yml` gets a new job.

- [x] **Step 1: Baseline.**
  - Run `nix develop ~/src/trueroot -c cargo test --workspace` in that repository. Expected: `test result: ok` for `cli`, `convert`, `evaluate`, `rules` and `schema`, with `wazuh_parity` ignored.
  - Record the counts in the PR description. The behaviour-preserving move must keep them.
- [x] **Step 2: Workspace and crate skeleton.**
  - Root `Cargo.toml` gains `[workspace] members = [".", "crates/sigma-eval"]`.
  - `crates/sigma-eval/Cargo.toml`: `name = "sigma-eval"`, `version = "0.1.0"`, `edition = "2024"`, `rust-version = "1.95"`, `license = "MIT"`, `publish = false`.
  - Dependencies, at the versions the root uses: `regex`, `serde_json`, `serde_norway`, `ipnet`, `thiserror`. Nothing else: no `ureq`, `clap`, `base64` or `serde` derive unless the moved code needs it.
  - Move `sigma.rs` and `evaluate.rs`. The root `src/lib.rs` does `pub use sigma_eval::{sigma, evaluate};` so `crate::sigma::…` paths in `convert.rs`, `catalog.rs` and the tests still resolve.
  - Run the Step 1 command. Expected: identical counts.
- [x] **Step 3: Write the failing tests for `Lookup`** in `crates/sigma-eval/tests/lookup.rs`:
  - a `struct Map(BTreeMap<String, Vec<Value>>)` lookup, and `matches_lookup` on `Image|endswith: /curl` gives true for `{"Image": ["/usr/bin/curl"]}` and false for `{}`;
  - `exists: false` is true on an absent field;
  - a multi-valued field matches when any element matches.

  Rules are parsed with `Rule::from_yaml` (`sigma.rs:75-76` [V]).

  **Revised after review (finding 8):** there is no separate parity loop. `tests/evaluate.rs` is 29 inline cases in the root package [V], and after Step 4 `matches` *is* `matches_lookup` over the JSON lookup. The parity guard is that those 29 cases, and the rest of the Step 1 suite, pass unchanged.

  Run `nix develop ~/src/trueroot -c cargo test -p sigma-eval --test lookup`. Expected: `error[E0425]: cannot find function matches_lookup` until the stub exists. With a stub that returns `false`, expect `assertion failed: matches_lookup(&r, &m)` in `endswith_matches`.
- [x] **Step 4: Implement `Lookup`.**
  - `evaluate::matches` becomes `matches_lookup(rule, event)`, and every `field_values(event, f)` call becomes `lookup.values(f)`.
  - `impl Lookup for Value` calls `field_values`.

  Run the Step 3 command, then the Step 1 command. Expected: all pass, with the Step 1 counts unchanged.
- [x] **Step 5: Aggregation and correlation are `Unsupported`.**
  - Test first, in `crates/sigma-eval/tests/classes.rs`: a condition `selection | count() > 5` gives `Err(Error::Unsupported(_))`, and a document with a top-level `correlation:` key gives `Err(Error::Unsupported(_))`.
  - Run it. Expected failure: `assertion failed: matches!(e, Error::Unsupported(_))` with `Invalid(...)` printed (G-2). If it already passes, record that and skip the change.
  - Implement in `from_value`: reject a `|` in a condition string, and a `correlation` key, with `Unsupported` before the parser sees them.
- [x] **Step 6: Introspection.**
  - Tests first (`tests/introspect.rs`), over one marker rule with every field shape:
    - `id`, `level`, `status`, `license` and `logsource()` read from `raw`;
    - `field_uses()` reports, for `CommandLine|contains|all: [a, b]`: modifiers `["contains", "all"]`, `values == 2`, `max_value_len == 1`;
    - a value `a*b` sets `inner_wildcard`, `a?` sets it, and `*a*` does not. Any `?`, or a `*` that is not the first or last character, sets it (`spec:259`; revised after review, finding 9e);
    - `has_upper` is true for `Foo`.
  - Expected failure: `no method named field_uses`, then, with stubs returning empty, `assertion `left == right` failed` on modifiers.
  - Implement by keeping the modifier names and raw values on `Item` at parse time (`sigma.rs` `parse_item`, `Mods`).
- [x] **Step 7: Nothing in the crate reaches `schema/`.**
  - Add the CI job `sigma-eval-standalone` to `.github/workflows/ci.yml`: checkout, `rm -rf schema`, `cargo build -p sigma-eval --locked`, `cargo test -p sigma-eval --locked`.
  - Run the same thing locally on a scratch copy of the crate. That means a `git worktree add ../wdac-noschema` beside the repository, under `~/src`, never `/tmp`, then `rm -rf schema`, then build and test. Expected: `test result: ok`. Then `git worktree remove --force ../wdac-noschema`. `--force` is needed because the deletion leaves the worktree dirty.
- [x] **Step 8: Static musl and aarch64.**
  - Run `nix develop ~/src/trueroot -c cargo build -p sigma-eval --target x86_64-unknown-linux-musl` and the same with `--target aarch64-unknown-linux-musl`, from that repository.
  - The targets come from trueroot's dev shell [G-4: that the shell carries both musl targets; trueroot's `xtask dist` builds both, `ci.yml:38` [V]].
  - Expected: `Finished`. A failure here stops Task 9; report it.
- [x] **Step 9: Gates, then ask; push and PR only on the owner's yes.**
  - Run the three Task A gates.
  - **Ruled (ninth round):** the PR in `wazuh-detection-as-code` opens only with the owner's yes, given at that time. Report the branch, its commits and the gate output, then wait. A yes for trueroot work does not cover this repository.
  - On that yes: push `sigma-eval-crate` and open a **draft** PR. Do not merge it yourself.
  - **Revised after review (finding 8):** `<REV>` for Task 9 is the full 40-character SHA of the commit on that repository's `main` that contains the crate, read after the owner merges. The repository allows squash and rebase merges [V, `gh repo view`], which give a different SHA from the branch head. Get it with `git -C ~/src/wazuh-detection-as-code fetch origin`, then `git -C ~/src/wazuh-detection-as-code rev-parse origin/main`, and confirm with `git -C ~/src/wazuh-detection-as-code log -1 --stat origin/main` that it contains `crates/sigma-eval`.

**Built (2026-12-02, owner's yes given that day; deviations and notes):**
- Branch `sigma-eval-crate` from `ef66f8a`, built in a separate worktree (`~/src/wdac-sigma-eval`) so the repository's main checkout was not touched. Seven commits, head `b5aa8d46e4343db0f4209ecc920e4b36e6df6345`. Draft PR: https://github.com/jj-scoll/wazuh-detection-as-code/pull/1 (not merged).
- **Counts.** Baseline, after the move and at the head: `cli` 2, `convert` 7, `evaluate` 29, `rules` 7, `schema` 4, and `wazuh_parity` 1 ignored. The crate adds `lookup` 3, `classes` 2 and `introspect` 4.
- **API.** The crate root exports `Lookup`, `matches_lookup`, `Rule`, `Error`, `FieldUse` and `Logsource`. `Lookup::values(&self, field) -> Vec<&Value>` and `FieldUse`/`Logsource` have exactly the shape of trueroot's types in `detect/engine.rs`, so Task 9's adapter copies fields. `FieldUse` is one per selection entry, in selection-name order.
- The crate also carries `authors` and `description`. A null value's string form is empty. A `\*` or `\?` is not an inner wildcard (escapes as in `wildcard_to_regex`). An extra test checks that a correlation document without `detection` is also `Unsupported`, because the correlation check runs before the title and detection checks.
- Step 5's expected failure was seen: `Invalid("unexpected `|` in condition")`. The correlation document had been accepted (`unwrap_err` on `Ok`).
- Also fixed: the README layout table pointed at the old paths.
- Step 7 ran on a scratch worktree `~/src/wdac-noschema`, removed afterwards. Step 8: both musl targets `Finished`.
- **`<REV>` deviation (coordinator, 2026-12-02):** Task 9 pins the **branch head** `b5aa8d46e4343db0f4209ecc920e4b36e6df6345`, not a `main` SHA, because the PR is not merged. When the owner merges (squash or rebase changes the SHA), re-pin to the `origin/main` SHA as Step 9 says, and update `NOTICE` and the Nix `outputHashes`. If the branch is deleted after a squash merge, the pinned commit may stop being fetchable.

### Task 1: Config keys

**Files:**
- `crates/trueroot/src/config.rs`: the `Config` struct (`:21-42` [V]), `Default` (`:45`), and a new `forward_limits()` beside `ecs_limits()` (`:135`).
- Tests: `crates/trueroot/tests/watchdog.rs` (`config_defaults` `:47`, `config_tolerates_unknown_keys` `:30` [V]). That is where config tests live today.

- [x] **Step 1: Write the tests.** Append to `config_defaults`:
  - `sigma_rules_dir == None`, `forward_dir == None`, `forward_max_bytes == 64 << 20`, `forward_rate_bytes_per_s == 64 << 10`.

  Add a new test `forward_limits_are_derived`, which parses
  ```toml
  forward_dir = "/var/log/trueroot/forward"
  forward_max_bytes = 8388608
  forward_rate_bytes_per_s = 1024
  ecs_retention_days = 5
  ```
  and asserts `chunk_bytes == 1 << 20`, `burst_bytes == 65_536` (the `MIN_BURST_BYTES` floor), `rate_bytes_per_s == 1024` and `retention_days == 5`. The same test with `forward_rate_bytes_per_s = 8192` asserts `burst_bytes == 131_072` (16 × rate).
- [x] **Step 2: Run** `nix develop -c cargo test -p trueroot --test watchdog config_`. Expected: `error[E0609]: no field sigma_rules_dir`. With the fields stubbed to the wrong defaults (`0`), expect ``assertion `left == right` failed`` in `config_defaults`.
- [x] **Step 3: Implement.**
  - Add the fields `sigma_rules_dir: Option<PathBuf>`, `forward_dir: Option<PathBuf>`, `forward_max_bytes: u64` and `forward_rate_bytes_per_s: u64`, all under the struct's existing `serde(default)`.
  - `forward_limits()` derives as Decision 11 and clamps through the existing `clamp_warn`.
- [x] **Step 4: Run** the Step 2 command. Expected: `test result: ok`. Then run the GATES and commit: `feat(config): sigma_rules_dir and forward feed keys`.

**Built (deviation):** the new test is named `config_forward_limits_are_derived`, not `forward_limits_are_derived`, so the Step 2 filter `config_` runs it. The derived chunk is clamped through `clamp_warn` under the name `forward_max_bytes / 8`; the burst is not.

### Task 2: The `sigma_match` event

**Files:**
- `crates/trueroot-events/src/ecs.rs` (a constructor after `policy_match`, `:269-301` [V]).
- New golden `crates/trueroot-events/tests/golden/sigma_match.json`.
- `crates/trueroot-events/tests/contract.rs` (`GOLDENS` `:198` [V], plus a new test).

- [x] **Step 1: Write the test** `sigma_match_copies_exec_and_marks_audit` in `contract.rs`. Build an exec event with `Event::process_exec`; its lineage has tags, chain, `orphan_of`, `agent_session` and `tag_origin`. Then call `Event::sigma_match(ts, id, &exec, Rule { id: "7f0c…", name: "Marker", ruleset: Some("local"), license: Some("MIT") }, "high")` and assert:
  - `event.kind == "alert"`, `category == ["process"]`, `type == ["indicator"]`, `action == "sigma_match"`, and `outcome` is `None`;
  - `process`, `user`, `lineage.tags`, `chain`, `orphan_of`, `agent_session` and `tag_origin` equal the exec event's;
  - `lineage.mode == Some(Mode::Audit)` and `lineage.reason == Some("sigma high: Marker")`.

  Add `("sigma_match", include_str!("golden/sigma_match.json"))` to `GOLDENS` (length 5). Write the golden by hand from the same values, so `golden_roundtrip` and `golden_schema_version_matches_const` cover it.
- [x] **Step 2: Run** `nix develop -c cargo test -p trueroot-events --test contract`. Expected: `no function or associated item named sigma_match`. With a stub that returns `Event::base(… "event" …)`, expect ``assertion `left == right` failed`` with `left: "event"` and `right: "alert"`.
- [x] **Step 3: Implement.** Use `Self::base(ts, id, "alert", "process", "indicator", "sigma_match", None)`. Clone `process`, `user` and `lineage` from `exec`, then set `lineage.mode = Some(Mode::Audit)` and `lineage.reason`. Clear `lineage.effective`, `policy_generation`, `object_class`, `tier` and `coverage`, so a future exec field cannot leak into an alert by accident.
- [x] **Step 4: Run** the Step 2 command. Expected: `test result: ok`, with `golden_roundtrip` passing for the four existing goldens unchanged. Confirm with `git diff --stat -- crates/trueroot-events/tests/golden/`, which should list only `sigma_match.json`. Then run the GATES and commit: `feat(events): sigma_match alert`.

**Built (addition):** besides `golden_roundtrip`, a `golden_sigma_match_byte_exact` test ties the constructor to the hand-written golden, as the four existing goldens are tied. The test's exec is `exec_event()` with `orphan_of` set, so every copied lineage field is non-empty. An exec with no lineage gives a `sigma_match` with `Lineage::new(vec![])`.

### Task 3: Sink filter, rate selector, forward filter

**Files:**
- `crates/trueroot/src/sink.rs`: the `EcsSink` struct (`:151-168` [V]), `new_inner` (`:239`), and the write path at `:628` [V].
- New `crates/trueroot/src/forward.rs`; `pub mod forward;` in `lib.rs`.
- `crates/trueroot/src/entity.rs`: the helper beside the formatter, `:760-777` [V].
- Tests: `crates/trueroot/tests/ecs_sink.rs` (helpers `limits()` `:27`, `clock_at` `:44` and `event` `:66` [V]); unit tests in `forward.rs` and `entity.rs`.

- [x] **Step 1: Write the tests.**
  - In `ecs_sink.rs`, `filtered_events_are_not_written_or_counted`: `EcsSink::new(…).with_filters(|e| e.event.action != "exec", |_| false)`. Write one exec and one coverage event. Assert one line in the chunk and that every `dropped_*` is 0.
  - In `ecs_sink.rs`, `rate_selector_limits_alerts_not_coverage`: limits with `rate_bytes_per_s = 1024` and `burst_bytes = 1024`, selector `forward::rate_limited`. Write 50 policy-match alerts and 5 coverage events. Assert `dropped_rate > 0` and that all 5 coverage lines are present.
  - In `ecs_sink.rs`, `default_filters_unchanged`: the existing burst test's numbers, with no `with_filters` call. Assert they are identical. This one passes before and after; it is the regression guard.
  - In `forward.rs`, `wanted_is_a_positive_list`:
    - in: a deny `policy_match` alert, a `sigma_match`, a coverage event, and an unknown future `kind = "alert"` action;
    - out: exec, exit, an allow `policy_match`, and `action = "connect"` with kind `event`.
  - In `entity.rs`, `allow_helper_agrees_with_formatter`: drive `EntityCache::policy_match` with `RawPolicyMatch.action` = `ALLOW`, then deny, audit and stale-heartbeat. Assert `policy_match_is_allow(reason)` is true only for the first.
- [x] **Step 2: Run**
  - `nix develop -c cargo test -p trueroot --test ecs_sink`
  - `nix develop -c cargo test -p trueroot --lib forward:: entity::tests::allow_helper`

  Expected: unresolved `with_filters` and `forward`. With stubs (`with_filters` returns `self` unchanged, `wanted` returns `true`, `policy_match_is_allow` returns `false`), expect:
  - ``assertion `left == right` failed: left: 2, right: 1`` in `filtered_events_are_not_written_or_counted`;
  - `wanted(&exec)` true in `wanted_is_a_positive_list`;
  - `policy_match_is_allow` false for allow.
- [x] **Step 3: Implement.**
  - `EcsSink` gets fields `keep: EventFilter` and `rate_limited: EventFilter`, defaulting to `|_| true` and `store::is_telemetry`.
  - The `keep` check is the **first** thing in the write path, before the closed check, so a filtered event is never `dropped_closed`.
  - Line `:628` becomes `(self.rate_limited)(event) && !self.bucket.take(…)`.
  - `policy_match_is_allow` is `reason.starts_with("allow by rule ")`. The formatter keeps the literal `"allow"` decision word (`entity.rs:765` [V]); the test ties the two together.
- [x] **Step 4: Run** the Step 2 commands. Expected: `test result: ok`, and `default_filters_unchanged` still passes. Then run the GATES and commit: `feat(sink): event filter and rate selector; forward filter`.

**Built (deviations and notes):**
- **`allow_helper_agrees_with_formatter` is in `crates/trueroot/tests/pipeline.rs`, not an `entity.rs` unit test.** `entity.rs` has no test module, and the raw-record builders (`raw_exec`, `header`, `put`, `zeroed`) live in `tests/pipeline.rs`, whose `exit_and_policy_match_become_events` already drives the formatter. It goes through the public `EntityCache::observe`. Run it with `nix develop -c cargo test -p trueroot --test pipeline allow_helper`.
- `filtered_events_are_not_written_or_counted` also covers a closed sink: a filtered exec is not counted in `dropped_closed`.
- `default_filters_unchanged` uses a 1-byte bucket (as `counted_drops_never_err` does) instead of the timing-dependent burst test's numbers: 3 exec, 3 policy matches and 3 coverage events give 1 exec line, 3 and 3, and `dropped_rate == 2`. It passed on the stub and after the change.
- One extra unit test, `only_alerts_are_rate_limited`.
- `forward::wanted` checks `policy_match_is_allow` only when `event.action == "policy_match"`.

### Task 4: Forward feed wiring, status, coverage, bench

**Files:**
- `crates/trueroot/src/daemon.rs`: `start_pipeline` `:544-579` and the status block `:272-278` [V].
- `crates/trueroot/src/status.rs`: `PipelineStatus` `:124-142` [V]. Add `pub forward: Option<EcsStatus>`.
- `crates/trueroot/src/coverage.rs`: `snapshot_from_status` `:335-347` [V].
- `crates/trueroot-events/src/coverage.rs`: the `UserspaceDrops.alerts` doc comment, `:110` [V].
- `crates/trueroot/src/cli/status.rs`: `:79-80` and the render near `:199-218` [V].
- `crates/trueroot-vmtest/src/bench/classify.rs` `TABLE` (`:24` [V]) and `crates/trueroot-vmtest/tests/bench_classify.rs` (destructure of `PipelineStatus` `:112` [V]).

- [x] **Step 1: Write the tests.**
  - In `coverage.rs` unit tests, `forward_drops_fold_into_alerts`: a `Status` with `pipeline.forward = Some(EcsStatus { dropped_rate: 3, dropped_full: 1, .. })` and `store.dropped_alerts = 2` gives `userspace_drops.alerts == 6` and leaves `telemetry` unchanged.
  - In `crates/trueroot/tests/cli.rs` (or the `cli/status.rs` unit tests, wherever the ECS exit cases live; find them with `rg -n "last_write_full" crates/trueroot/tests crates/trueroot/src/cli`):
    - `status_exits_1_when_forward_closed`: forward `open: false` gives exit 1;
    - `status_exits_1_when_forward_full`: `last_write_full: true` gives exit 1;
    - `status_exits_0_when_forward_absent`.
  - In `bench_classify.rs`:
    - extend the destructure with `forward`;
    - **revised after review (finding 4):** add `v["pipeline"]["forward"] = serde_json::to_value(EcsStatus::default()).unwrap();` to `full_status()` (`:12-16` [V]). The walk only sees optional structs that `full_status()` fills, so without this line the test passes and catches nothing.

    The test then fails until `TABLE` has the `pipeline.forward.*` lines.
- [x] **Step 2: Run**
  - `nix develop -c cargo test -p trueroot --lib coverage::`
  - `nix develop -c cargo test -p trueroot --test cli status_exits`
  - `nix develop -c cargo test -p trueroot-vmtest --test bench_classify`

  Expected:
  - `no field forward on type PipelineStatus`;
  - then, with the field added but unused, ``left: 2, right: 6`` and `left: 0, right: 1`;
  - and bench_classify names `pipeline.forward.dropped_rate` as unclassified.
- [x] **Step 3: Implement.**
  - `start_pipeline`: when `cfg.forward_dir` is `Some(d)`, push `EcsSink::new(d, ROOT_UID, clock.clone(), cfg.forward_limits()).with_filters(forward::wanted, forward::rate_limited)` after the ECS sink, and return its stats. Return a small struct instead of the tuple; this is the W2 conflict point, Cross-workstream item 1.
  - The heartbeat fills `status.pipeline.forward`.
  - `alerts` becomes `store.dropped_alerts + forward.dropped()`.
  - The `UserspaceDrops.alerts` doc comment widens: "or that the forward feed did not get; the store may still hold those".
  - Status exit: `forward_unhealthy = p.forward.as_ref().is_some_and(|f| !f.open || f.last_write_full)`. The render prints a `forward:` line shaped like the `ecs:` line.
  - `TABLE` gets the same nine leaves as `pipeline.ecs.*`, with the same classes, under `pipeline.forward.`.
- [x] **Step 4: Run** the Step 2 commands. Expected: `test result: ok`. Then run the GATES and commit: `feat(forward): alerts-and-coverage feed`.

**Built (deviations and notes):**
- **`forward_drops_fold_into_alerts` is in `crates/trueroot/tests/coverage.rs` (module `daemon_side`), not a `coverage.rs` unit test.** `src/coverage.rs` has no test module; its `snapshot_from_status` tests already live there. Run it with `nix develop -c cargo test -p trueroot --test coverage forward_drops`.
- The CLI exit tests are in `tests/cli.rs`, beside `status_exit_1_when_ecs_last_write_full`. They also check the `forward: CLOSED` and `forward: LAST WRITE FAILED: disk full` lines and that a closed feed's error is sanitised.
- `PipelineStatus.forward` is `skip_serializing_if = "Option::is_none"`, so with `forward_dir` unset `status.json` has no `pipeline.forward` key (P5: absent), unlike `pipeline.ecs`, which is written as `null`.
- `bench_classify.rs`: besides `full_status()`, the `healthy()` fixture now sets `pipeline.forward.open = true`. Without that, `lossy_from_counter_or_flag` and `ecs_null_is_not_a_loss` failed: a filled forward feed with `open: false` is a loss flag in its bad state. An absent forward feed is not lossy (`delta` treats an absent flag as good).
- `start_pipeline` returns `Started { pipeline, ecs, forward }`. The forward sink goes after the ECS sink and before the store. The status render's per-feed lines moved into a helper `render_feed`, so the `ecs:` text is unchanged.
- The step 2 failure for `bench_classify` named `pipeline.forward.bytes` first (the walk order), not `dropped_rate`.

### Task 5: Engine trait, field view, parent table, users

**Files:**
- New: `crates/trueroot/src/detect/mod.rs` (types only in this task), `detect/engine.rs` and `detect/view.rs`.
- `pub mod detect;` in `crates/trueroot/src/lib.rs` [V module list].

- [x] **Step 1: Stub** everything in Interfaces for `engine.rs` and `view.rs`. `build` returns a `FieldView` whose `values` is always empty, plus `parent_miss: false` and `maybe_truncated: false`. `Users::name` returns `""`.
- [x] **Step 2: Write the tests** (unit tests in `view.rs`):
  - `image_is_executable`: `values("Image") == ["/usr/bin/curl"]`.
  - `commandline_joins_with_one_space`: args `["curl", "-s", "http://x"]` give `"curl -s http://x"`.
  - `full_buffer_counts_maybe_truncated`: args whose `Σ(len + 1) = 511` set `maybe_truncated`; 400 bytes does not.
  - `parent_fields_from_table`: record a parent exec, then build the child. `ParentImage` and `ParentCommandLine` are the parent's, and `parent_miss` is false.
  - `parent_miss_leaves_fields_absent`: no record. `values("ParentImage")` is empty and `parent_miss` is true.
  - `parent_table_evicts_oldest`: with cap 2, record 3. The first is gone and the third is present.
  - `user_name_or_numeric`: `Users::parse("root:x:0:0::/root:/bin/sh\n")` maps `"0"` to `"root"` and `"1000"` to `"1000"`. Malformed lines are skipped.
  - `unknown_field_is_empty`: `values("CurrentDirectory")` is empty.
  - `exec_without_process_is_handled`: an event with `process: None` builds an empty view and does not panic.
- [x] **Step 3: Run** `nix develop -c cargo test -p trueroot --lib detect::view`. Expected: ``assertion `left == right` failed`` with `left: []` in `image_is_executable`, and the same shape for the others.
- [x] **Step 4: Implement.**
  - The view holds a `Value::String` per field, built once.
  - `Parents` is a `HashMap<EntityId, (String, String)>` plus a `VecDeque<EntityId>` for FIFO eviction. Re-recording an existing id updates it in place and does not grow the queue.
  - The view never reads `/proc`; parents come only from the table.
- [x] **Step 5: Run** the Step 3 command. Expected: `test result: ok`. Then run the GATES and commit: `feat(detect): field view and parent table`.

**Built (notes):**
- `detect/mod.rs` holds only the module list, `QUEUE` and `PARENTS` in this task; `RELOAD`, `SigmaStats` and the rest come with Task 7. `SigmaEval` is Task 9.
- `Unavailable` is implemented here (it is one line) with one test, `unavailable_is_unsupported`.
- `parent_miss` is set only when the exec names a parent (`process.parent` is `Some`) that the table does not hold; an exec with no parent leaves the parent fields absent and does not count.
- `Users::parse` skips a line that is not seven `:`-separated fields with a non-empty name and a numeric uid; the first entry for a uid wins.
- `Parents::record` keys on `process.entity_id`, so a process that execs again updates its entry in place.

### Task 6: Rule loading

**Files:**
- New: `crates/trueroot/src/detect/load.rs`.
- `crates/trueroot/src/secure.rs`: new `check_owned` and `check_ancestors` beside `ensure_dir` (`:28` [V]).
- Test-only: `FakeEngine` in `detect/engine.rs` under `#[cfg(test)]`. It parses a tiny YAML subset and keys behaviour on the title: `title: bad` gives `Invalid`, `title: agg` gives `Unsupported("aggregation")`, otherwise a rule with the logsource and fields from the YAML.

- [x] **Step 1: Write the tests.** They use `tempfile`; directories are created with `0o755`, and files with `0o644`.
  - Since a test cannot make files owned by uid 0 unless it runs as root, `load_dir_with(dir, engine, owner)` takes the expected owner. `load_dir` passes 0, and the tests pass `geteuid()`.
  - `one_rule_per_class`: four files give `Loaded`, `SkippedLogsource` (`product: windows`), `Unsupported("reads CurrentDirectory")` and `Failed(...)`. The counts are 1/1/1/1.
  - `unsupported_engine_reason_passes_through`: `title: agg` gives `Unsupported("aggregation")`.
  - `group_writable_dir_refused`: `chmod 0o775` gives `load_error = Some(… "writable by group or other" …)` and no rules.
  - `symlinked_file_refused`: a symlink to a rule gives that file `Failed("not a regular file …")`.
  - `ruleset_and_license`:
    - `dir/a.yml` is ruleset `local`;
    - `dir/acme/b.yml`, with `dir/acme/ruleset.toml` containing `license = "DRL-1.1"`, is ruleset `acme` with licence `DRL-1.1`;
    - a rule with its own `license:` key keeps its own.
  - `too_large_file_failed`: 1 MiB + 1 byte gives `Failed("too large")`.
  - `non_yaml_ignored`: `README.md` is not counted.
  - `check_owned_does_not_mutate`: the directory's mode and mtime are the same after the check.
  - `sticky_world_writable_ancestor_passes`: inside the tempdir, make `sticky/` with mode `01777` and `open/` with mode `0777`, each holding a rule directory. The load under `sticky/` succeeds and the load under `open/` is refused. The test does not assume where `TMPDIR` is (revised after review, finding 9d).
- [x] **Step 2: Run** `nix develop -c cargo test -p trueroot --lib detect::load secure::`. Expected, with `load_dir` stubbed to an empty `RuleSet`: ``left: 0, right: 1`` in `one_rule_per_class`, and `load_error` `None` in `group_writable_dir_refused`.
- [x] **Step 3: Implement.**
  - Walk depth-first in sorted order, so runs are reproducible.
  - A file is opened with `O_NOFOLLOW | O_CLOEXEC`, then `fstat`. It must be a regular file, owned by the expected owner, with `mode & 0o022 == 0`.
  - The logsource rule is `category == "process_creation" && product == "linux"`.
  - A field not in `view::SUPPORTED` makes the rule `Unsupported("reads <field>")`, naming the first one in sorted order.
  - Reload semantics (a failed reload keeps the previous set) live in the thread (Task 7), not here.
- [x] **Step 4: Run** the Step 2 command. Expected: `test result: ok`. Then run the GATES and commit: `feat(detect): rule loading and classes`.

**Built (deviations and notes):**
- **The Step 2 command was wrong.** `cargo test` takes one filter before `--`. The working command is `nix develop -c cargo test -p trueroot --lib -- detect::load secure::`.
- Against the stubs, all 12 new tests failed. `one_rule_per_class` asserts the four counts as one array, so the failure reads `left: [0, 0, 0, 0]`, `right: [1, 1, 1, 1]`, not `left: 0, right: 1`. `group_writable_dir_refused` failed on `load_error` being `None`.
- `check_owned_does_not_mutate` and the ancestor checks are `secure.rs` unit tests (`check_owned_does_not_mutate`, `check_owned_requires_kind_owner_and_mode`, `check_ancestors_refuses_a_writable_parent`). `sticky_world_writable_ancestor_passes` is a `load.rs` test as planned. One addition: `sorted_walk_is_reproducible`.
- `secure::check_metadata(path, &md, kind, owner)` is `check_owned` on metadata already in hand. The loader uses it on the `fstat` of each file it opens with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`. `O_NONBLOCK` keeps a FIFO named `*.yml` from hanging the open.
- `check_ancestors` requires an absolute path. `load_dir_with` makes the path absolute first. It checks the ancestors as written and the ancestors of the canonicalised parent, so a symlinked ancestor is judged both where it lives and where it points. A symlink's own mode is ignored, but its owner is checked.
- A `ruleset.toml` directly in `sigma_rules_dir` gives the licence for `local`. A `ruleset.toml` that fails its check or does not parse is one `Failed` entry, and its rules load without a ruleset licence. Unknown keys are ignored.
- A subdirectory that fails `check_owned`, or that is deeper than 8 levels, is one `Failed` entry and is not walked; the rest of the set still loads. File 16,385 gets a `Failed` entry and the walk stops there.
- The walker does not follow symlinked subdirectories. One without a `.yml`/`.yaml` name is ignored without an entry, like any non-rule file.
- `FakeEngine` lives in `engine.rs` under `#[cfg(test)]` as `pub(crate)`, and its rules never match. Task 7 may need a matching variant.

### Task 7: Detection thread, status, coverage

**Files:**
- `crates/trueroot/src/detect/mod.rs`: `channel`, `TapSink`, `Detector`.
- `crates/trueroot/src/status.rs`: new `SigmaStatus` (the twelve fields of `spec:180`) and `PipelineStatus.sigma: Option<SigmaStatus>`.
- `crates/trueroot/src/coverage.rs`: fold `dropped_input + eval_panics` into `telemetry`; `Snapshot.detection`; the emit-on-change rule at `:142`.
- `crates/trueroot-events/src/coverage.rs`: new `Detection`, `Coverage.detection`, and the `UserspaceDrops.telemetry` doc comment (`:108`).
- `crates/trueroot/src/cli/status.rs`: `sigma_unhealthy`, and a render line.
- `TABLE` and `tests/bench_classify.rs`. `full_status()` gains `v["pipeline"]["sigma"] = serde_json::to_value(SigmaStatus::default()).unwrap();` (revised after review, finding 4). In `TABLE`:
  - `pipeline.sigma.dropped_input` and `eval_panics` are `Loss`;
  - `alive` is `Health`;
  - the rest are `Ignore`, with a comment that `parent_miss` and `cmdline_maybe_truncated` are evaluation quality, not loss.
- `crates/trueroot-events/tests/contract.rs`: new test `coverage_detection_is_additive`, modelled on `coverage_tamper_is_additive` (`:208` [V]).

- [x] **Step 1: Write the tests.** Unit tests in `detect/mod.rs` use:
  - `FakeEngine`;
  - a real `sync_channel` for alerts, and a 1-slot queue where needed;
  - `DetectOpts { owner: geteuid(), reload: Box::leak(Box::new(AtomicBool::new(false))), .. }`, so ownership checks pass without root and no two tests share a reload flag (revised after review, finding 3);
  - a fixed test clock.
  - `tap_forwards_exec_only`: exec, exit and `sigma_match` go into the tap. Only the exec is received.
  - `full_queue_counts_and_never_blocks`: queue 1, no consumer, 100 exec events. The call returns within 100 ms and `dropped_input == 99`.
  - `match_emits_sigma_match`: a fake rule matching `Image = /bin/marker` sends one `sigma_match` with the ruleset and licence from the load, and `matches == 1`, `evaluated == 1`.
  - `panicking_rule_counted_next_evaluated`: a fake rule panics on the first event and matches on the second. `eval_panics == 1` and one alert.
  - `stop_counts_leftover`: delay 1 s, fill the queue with 5, then call `stop`. `stop` returns within 1.5 s, and `evaluated + dropped_input == 5`. This passes only if the delay sleep wakes on `stop` and the leftovers are drained and counted (revised after review, finding 1).
  - `stop_under_steady_input`: delay 0, and a feeder thread that keeps the queue non-empty. `stop` returns within 500 ms.
  - `reload_under_steady_input`: as above, then set the test's reload flag. `rules_loaded` reflects the new directory within 500 ms, with no `recv_timeout` ever firing.
  - `failed_reload_keeps_previous_set`: load a good directory, make it group-writable, set the test's reload flag. `rules_loaded` is unchanged, `load_error` is set, and the old rule still matches.
  - `alive_false_after_thread_exit`: after `stop`, `alive == false`.
  - In `coverage.rs`, `sigma_unevaluated_folds_into_telemetry`: `dropped_input: 4` and `eval_panics: 1` raise `telemetry` by 5. `detection` is `Some` with `unevaluated == 5`, and `None` when `pipeline.sigma` is `None`.
  - In `coverage.rs`, `detection_failure_change_emits_now`: the tracker emits on a tick where only `rules_failed` changed.
  - Status exit tests, as in Task 4. The condition is `p.sigma.as_ref().is_some_and(|s| !s.alive || s.rules_failed > 0 || s.load_error.is_some())`. `sigma` is `Some` exactly when `sigma_rules_dir` is configured, which is "with rules configured" in `spec:183` (revised after review, finding 9a). The cases:
    - `alive: false` with `rules_loaded: 0` gives 1, because the thread being dead matters even when nothing loaded;
    - `rules_failed: 1` gives 1;
    - `load_error: Some` gives 1;
    - all clear gives 0.
  - In `contract.rs`, `coverage_detection_is_additive`: `coverage.json` has no `detection`, and a populated one round-trips.
- [x] **Step 2: Run**
  - `nix develop -c cargo test -p trueroot --lib detect:: coverage::`
  - `nix develop -c cargo test -p trueroot --test cli status_exits`
  - `nix develop -c cargo test -p trueroot-events --test contract`
  - `nix develop -c cargo test -p trueroot-vmtest --test bench_classify`

  Expected, with stubs (`spawn` returns a `Detector` whose thread exits at once, and the tap returns `Ok` without sending):
  - ``left: 0, right: 1`` in `match_emits_sigma_match`;
  - `recv_timeout: Timeout` in `tap_forwards_exec_only`;
  - the `detection` field missing.
- [x] **Step 3: Implement.** **Revised after review (finding 1):** both flags are checked on every pass, not only on timeout. The loop:
  1. If `stop` is set, leave the loop.
  2. If `opts.reload.swap(false)`, reload. Keep the old set on a failed load.
  3. `recv_timeout(100 ms)`. On timeout, go back to 1.
  4. `Parents::record`, then `view::build`, then for each rule `catch_unwind(AssertUnwindSafe(|| rule.matches(&view)))`.
  5. On a match, `ts = clock.now_utc()` and `EventId::new_at(ts)` (as `entity.rs:779-782` [V]). Send `Event::sigma_match` with blocking `send` on the pipeline sender. A disconnected sender ends the loop.
  6. If `opts.delay` is non-zero, sleep it in slices of at most 10 ms, leaving early when `stop` is set.

  On exit, by any path: drain the queue with `try_recv` and add the count to `dropped_input`, then set `alive = false`. `Detector::stop` sets `stop` and joins.

  **Rule id (revised after review, finding 9b).** `rule.id` is the Sigma `id`, or, when the rule has none, `<ruleset>/<path relative to the rule-set directory>`. `Rule.id` is a required `String` (`ecs.rs:113` [V]). `sigma check` warns `no id; alerts use <fallback>`.

  Logging: the first of each kind, then every 1024th (as `pipeline.rs:98-99` [V]). `alive` is set true at thread start and false in a drop guard.
- [x] **Step 4: Run** the Step 2 commands. Expected: `test result: ok` for each. Then run the GATES and commit: `feat(detect): detection thread and accounting`.

**Built (deviations and notes):**
- **`Detection` gains a fifth field, `load_error: bool`.** The plan's four fields cannot show a refused rules directory: a failed reload keeps the previous set, so every count stays the same, and the emit-on-change rule (decision 2) would emit an event identical to the last one. `Detection` is new, so the field is additive. Interim choice; the owner may drop it.
- **`pipeline.sigma.cmdline_maybe_truncated` is `Loss` in `TABLE`, not `Ignore`.** `counters_named_like_losses_are_losses` requires every leaf whose name contains `truncated` to be `Loss`. The table comment says it is evaluation quality. The bench runs with detection off, so the leaf is absent there.
- `pipeline.sigma.alive` is `Health` with its own check in `bench::classify::health`: present and `false` gives `sigma_dead`; absent (detection off) is fine. `healthy()` sets it `true`. New test `sigma_dead_is_invalid_absent_is_not`.
- **Counting.** `evaluated` counts exec events that every loaded rule evaluated without a panic. `eval_panics` counts rule evaluations that panicked (`catch_unwind` per rule, as Step 3 says), so an event with one panicking rule is still evaluated by the others. `dropped_input` counts tap drops (full or disconnected) and what is left in the queue when the thread ends.
- **Load.** The thread loads at start, so `spawn` never blocks on the directory. A load with `load_error` keeps the previous set (empty at start) and sets `status.load_error`. A load without one replaces the set, the four rule counts and the `/etc/passwd` names, and clears `load_error`. Per-file failures in a successful load are counted, not treated as a failed reload.
- An alert's `level` is the rule's level, or `unknown` when it has none, so the reason reads `sigma unknown: <title>`.
- `FakeEngine` gains `id:`, `level:`, `match: <path>` (the rule matches when `Image` equals it) and `panic: once`.
- Two tests beyond the plan: `rule_without_id_gets_ruleset_path` (`local/top.yml`, `acme/noid.yml`) and `load_error_at_start_is_recorded`.
- `coverage.rs` tests are in `crates/trueroot/tests/coverage.rs` (`daemon_side`), as in Task 4; the status exit tests are `status_exits_*_sigma_*` in `tests/cli.rs`. The `status` render prints three `sigma:` lines (state and rule counts; `RULES NOT LOADED` when refused; evaluation counters).
- Step 2 expected failures, as seen: all 11 `detect::tests` failed on the stubs (`left: 0, right: 99` in `full_queue_counts_and_never_blocks`, an `unwrap` of `Err(Timeout)` in `tap_forwards_exec_only`). `contract` and `bench_classify` failed to compile on the missing `Detection` and `sigma`. With neutral types: `left: 0, right: 5` in `sigma_unevaluated_folds_into_telemetry`, exit `0` for `1` in the sigma exit tests, and `unchecked_health:pipeline.sigma.alive` in bench_classify.
- **How this combines with W2's `Taps` (reviewer design note, adopted).** W2's `Pipeline::start_with_taps` gives the decoder thread one `exec` slot. W6 does not use it: its `TapSink` is an ordinary `EventSink` in the writer thread's sink list, added by `start_pipeline` only when `sigma_rules_dir` is set, and it needs nothing from `pipeline.rs`. At the W6 merge, after W2, the only conflict is textual in `daemon.rs::start_pipeline`. W2's `Taps` argument stays as W2 left it, and W6 keeps pushing its `TapSink` onto `sinks` before `Pipeline::start_with_taps(cache, sinks, taps, …)`. The two taps see the same exec events at different stages: decoder-side for W2, after the ECS and store sinks for W6. Neither depends on the other.

### Task 8: Daemon wiring and shutdown order

**Files:**
- `crates/trueroot/src/daemon.rs`:
  - `on_hup` `:64-66`;
  - `start_pipeline` `:544-579` (push the `TapSink` when `cfg.sigma_rules_dir` is set);
  - after `Pipeline::start` (`:576`): `Detector::spawn(input, pipeline.event_sender(), engine::default(), clock.clone(), DetectOpts { owner: 0, reload: &detect::RELOAD, .. })`;
  - status `:272-278`;
  - shutdown `:314-329`: after `drop(coverage)`, `detect::shutdown(detector, p)` replaces `p.shutdown()`.
- `crates/trueroot/src/main.rs`: the hidden `--test-sigma-delay-ms` next to `test_pause_consumer_ms` (`:49-52` [V]), passed through to `daemon::run`.
- **Revised after review (finding 2):** the test is a **unit test in `detect/mod.rs`**. `FakeEngine` is `#[cfg(test)]`, so an integration test under `crates/trueroot/tests/` cannot see it.

- [x] **Step 1: Write the test** `pipeline_shutdown_returns_with_detector` in `detect/mod.rs`. Start a `Pipeline` with `Pipeline::start(EntityCache::new(..), sinks, clock, 64)`. The constructor shape is the one `daemon.rs:563,576` uses [V], and the clock is a fixed test clock as in `tests/pipeline.rs:37-53` [V]. `sinks` holds a `TapSink` and a capture sink.
  - Spawn a `Detector` on `pipeline.event_sender()` with `FakeEngine` and a matching marker rule.
  - Send one exec `Event` through a second `event_sender()` clone. The writer hands events from that channel to every sink, as it does for coverage events. Then drop that clone.
  - Call `detect::shutdown(Some(detector), pipeline)` on a helper thread. Assert it returns within 2 s (`recv_timeout` on a done channel) and that the capture sink holds the exec and the `sigma_match`.

  A second test, `shutdown_wrong_order_would_hang`, is **not** written: a hang test is flaky. The order is enforced by `detect::shutdown` being the only place either is stopped (Review Focus).
- [x] **Step 2: Run** `nix develop -c cargo test -p trueroot --lib detect::tests::pipeline_shutdown_returns_with_detector`. Expected, with `detect::shutdown` stubbed to call `pipeline.shutdown()` first: the test times out on its 2 s guard, which a `recv_timeout` in the test thread reports as ``panicked at 'shutdown did not return in 2s'``.
- [x] **Step 3: Implement** the helper and the daemon wiring. With `sigma_rules_dir` unset nothing is created, and `status.pipeline.sigma` stays `None`.
- [x] **Step 4: Run** the Step 2 command. Expected: `test result: ok`. Then run the GATES and commit: `feat(daemon): wire detection; stop it before the pipeline`.

**Built (deviations and notes):**
- **No Task A dependency.** `detect::engine::default()` returns `Unavailable` until Task 9 swaps in `SigmaEval`. With `sigma_rules_dir` set before then, the thread runs and every rule counts as unsupported ("no Sigma engine in this build").
- **Wiring.** `start_pipeline` pushes the `TapSink` **last**, after the store, so its `try_send` never delays the ECS feed or the store. It then spawns the `Detector` on `pipeline.event_sender()` with `owner: ROOT_UID`, `passwd: /etc/passwd` and `reload: &detect::RELOAD`. `Started` carries `detector: Option<Detector>`. `start_pipeline` now takes eight arguments, so it carries `#[allow(clippy::too_many_arguments)]`. `on_hup` sets `detect::RELOAD` beside `HUP`. The heartbeat fills `status.pipeline.sigma` from `Detector::stats`. At shutdown, `detect::shutdown(detector, p)` replaces `p.shutdown()`, after `drop(coverage)`. With `sigma_rules_dir` unset, no tap and no thread exist and `pipeline.sigma` stays `None`.
- `--test-sigma-delay-ms` (hidden) is passed to `daemon::run` and becomes `DetectOpts::delay`.
- **Test.** `pipeline_shutdown_returns_with_detector` waits for `matches == 1` before calling `shutdown`, so a stop cannot overtake the evaluation. It then asserts the capture sink holds the `exec` and the `sigma_match`. Step 2's failure was seen with the order inverted inside `detect::shutdown`: `panicked at … shutdown did not return in 2s` (2.01 s). The order was then restored.
- **Live check, no VM.** `cargo run -p trueroot -- daemon --config <forward_dir = ecs_dir + "/"> --test-sigma-delay-ms 5` parses the hidden flag and exits 1 with `invalid config: forward_dir … is ecs_dir …`, creating no directory (build review item 3). The detection thread in a running daemon is exercised only by Task 12's VM scenarios.

### Task 9: Consume the git dependency; `SigmaEval`

**Precondition:** Task A merged in the other repository. You have its 40-character SHA, written `<REV>` below.

**Files:**
- `crates/trueroot/Cargo.toml`: `sigma-eval = { git = "https://github.com/jj-scoll/wazuh-detection-as-code", rev = "<REV>" }`.
- `Cargo.lock`.
- `deny.toml`:
  ```toml
  [sources]
  unknown-registry = "deny"
  unknown-git = "deny"
  allow-git = ["https://github.com/jj-scoll/wazuh-detection-as-code"]
  ```
- `.github/workflows/ci.yml:26`: `cargo deny check licenses sources`.
- `nix/package.nix:81`: `importCargoLock { lockFile = ../Cargo.lock; outputHashes = { "sigma-eval-0.1.0" = "<hash>"; }; }`.
- `NOTICE`: a "Third-party code compiled in" entry naming `sigma-eval`, the repository URL, `<REV>` and MIT.
- `crates/trueroot/src/detect/engine.rs`: `SigmaEval`, and `default()` returning it.

- [x] **Step 1: Write the tests** in `engine.rs`, over `SigmaEval` with inline marker YAML:
  - `marker_rule_matches_view`: `Image|endswith: /marker` against a `FieldView` with `/usr/local/bin/marker` gives true.
  - `aggregation_is_unsupported`: gives `ParseError::Unsupported`.
  - `bad_yaml_is_invalid`: gives `ParseError::Invalid`.
  - `info_reports_fields_and_modifiers`: `fields[0].modifiers == ["endswith"]`.
- [x] **Step 2: Run** `nix develop -c cargo test -p trueroot --lib detect::engine`. Expected: `failed to resolve: use of undeclared crate sigma_eval` before the dependency is added. After adding it, with `SigmaEval::parse` stubbed to `Err(Unsupported)`: `assertion failed: r.matches(&view)`.
- [x] **Step 3: Implement** `SigmaEval`. It is a thin adapter: `RuleInfo` from the crate's introspection, and `matches` through `sigma_eval::matches_lookup` with `FieldView` implementing the crate's `Lookup`. trueroot's own `Lookup` trait becomes `pub use sigma_eval::Lookup`. Run the Step 2 command. Expected: `test result: ok`.
- [x] **Step 4: Nix hash** (no test-first: the hash is only learnt from a failing build).
  - Set the hash to `lib.fakeHash`.
  - Run `nix build .#default -L 2>&1 | rg "got:"`.
  - Paste the `got:` value and rerun. Expected: the build succeeds.
  - G-3: if `importCargoLock` cannot find the crate inside the git workspace, stop and report. The fallback is Open item 6.
- [x] **Step 5:** Run `nix develop -c cargo deny check licenses sources`. Expected: `licenses ok, sources ok`. A source error naming another git URL means something else pulled one in; stop.
- [x] **Step 6:** Run the GATES, then `nix flake check -L` (this task touches `nix/`). Expected: the log ends with `vmtest nixos: N passed, 0 failed`. Commit: `feat(detect): consume sigma-eval at <REV>`.

**Built (deviations and notes):**
- **`<REV>` is `b5aa8d46e4343db0f4209ecc920e4b36e6df6345`, the head of `sigma-eval-crate` (draft PR jj-scoll/wazuh-detection-as-code#1), not a `main` SHA** (coordinator, 2026-12-02; see Task A's notes). Re-pin after the owner merges: change the `rev` in `crates/trueroot/Cargo.toml` and the commit in `NOTICE`, then refresh the `outputHashes` entry with `lib.fakeHash`.
- **Types.** `Logsource` and `FieldUse` are now `pub use sigma_eval::{FieldUse, Logsource}` instead of local copies, since the crate's shapes and derives are identical. `Lookup` is `pub use sigma_eval::Lookup`, as planned. `FieldView` gains a `#[cfg(test)]` constructor, `FieldView::of`, for the engine tests. `Unavailable` stays (its test still runs), but `default()` now returns `SigmaEval`.
- One test beyond the plan: `default_is_sigma_eval`.
- **Step 2 failure, as seen.** Before the dependency: `cannot find value SigmaEval` (the tests name the adapter, not the crate). With the stub: `marker_rule_matches_view`, `bad_yaml_is_invalid`, `info_reports_fields_and_modifiers` and `default_is_sigma_eval` failed. The marker test failed at the `unwrap` of the stub's `Err`, not at `r.matches`, because a stub that never parses yields no rule to match. `aggregation_is_unsupported` passed on the stub, as it must.
- **Step 4.** `got: sha256-RBf6UGsom6M2ES33oYe5TC+fhP7MyxHDp6DfqQxOumU=`. `nix build .#default` then exits 0, so `importCargoLock` found the crate inside the git workspace and G-3 did not trigger.
- **Step 5.** `licenses ok, sources ok`. The one warning is an unmatched `ISC` allowance.
- **CI.** `cargo deny check licenses sources`, and Task 10's deferred step `nix develop -c cargo xtask sigma-boundary-check` after the failure table. Locally: `sigma-boundary-check: ok (sigma-eval b5aa8d46e4343db0f4209ecc920e4b36e6df6345)`.
- **Step 6: `nix flake check -L` was not run locally.** The brief allows one local VM leg, and it went to Task 12's debian12 scenarios. CI runs `nix flake check -L` (`ci.yml:65`).

### Task 10: `cargo xtask sigma-boundary-check`

**Files:**
- New `xtask/src/sigma_boundary.rs`.
- `xtask/Cargo.toml`: add `serde_json = { workspace = true }` under `[dependencies]` and `tempfile = { workspace = true }` under `[dev-dependencies]`. Today it has only `anyhow` and `object`, plus the dev-dependency `trueroot-vmtest` [V]. Both are workspace dependencies already, as `crates/trueroot/Cargo.toml` uses them [V] (revised after review, finding 7).
- `.github/workflows/ci.yml`: this step lands after Task 9's edit to the same file (finding 6).
- `xtask/src/main.rs`: a new arm beside `"failure-table-check"` (`:79` [V]) and the `USAGE` text.
- `.github/workflows/ci.yml`: a step after `:24` [V], `nix develop -c cargo xtask sigma-boundary-check`.

The check has two pure functions and a runner:
- `check_metadata(meta: &serde_json::Value, git: &str) -> Vec<String>` fails when the number of packages whose `source` starts with `git+<git>` is not exactly 1. The source string format is G-5.
- `check_crate_dir(dir: &Path) -> Vec<String>` fails on:
  - any file whose text contains `wcs-fields`;
  - a `build.rs` anywhere in the directory, or a `build` key in its `Cargo.toml`;
  - an `include_str!`, `include_bytes!` or `include!` whose literal path, resolved from the file's directory, leaves `dir`.
- The runner calls `cargo metadata --format-version 1 --locked`, takes the package's `manifest_path` parent as `dir`, and runs both functions.
- Before Task 9 lands, there is no such package. The runner then prints `sigma-boundary-check: no sigma-eval dependency; skipped` and exits 0.

- [x] **Step 1: Write the tests** (unit tests in `sigma_boundary.rs`, using `tempfile` fixtures):
  - `clean_crate_passes`;
  - `planted_wcs_fields_fails`: a comment containing `wcs-fields` in `src/lib.rs`;
  - `build_rs_fails`;
  - `include_leaving_crate_fails`: `include_str!("../../schema/x.txt")`;
  - `include_inside_crate_passes`: `include_str!("data/x.txt")`;
  - `two_packages_from_source_fails` and `one_package_passes`, over hand-written metadata JSON.
- [x] **Step 2: Run** `nix develop -c cargo test -p xtask sigma_boundary`. Expected, with both functions stubbed to return `vec![]`: `assertion failed: !check_crate_dir(&d).is_empty()` in `planted_wcs_fields_fails`.
- [x] **Step 3: Implement.** Literal parsing is a small hand scan for the macro name followed by `("…")`. A macro whose argument is not a string literal (`concat!`, `env!`) is itself a failure: "include with a non-literal path".
- [x] **Step 4: Run** the Step 2 command, then `nix develop -c cargo xtask sigma-boundary-check`. Expected: `test result: ok`, then either the skip line (before Task 9) or `sigma-boundary-check: ok (sigma-eval <REV>)`. Then run the GATES and commit: `feat(xtask): sigma licence-boundary check`.

**Built (deviations and notes):**
- **The `ci.yml` step is not added yet.** The order table puts it after Task 9's edit to the same file, and Task 9 waits on Task A. It goes in with Task 9 or straight after it: a step after `ci.yml:24` running `nix develop -c cargo xtask sigma-boundary-check`.
- Three tests beyond the plan's list: `include_with_non_literal_path_fails` (Step 3's `concat!`/`env!` rule), `no_package_from_source_fails`, and `symlink_fails`. A symlink anywhere in the crate directory is a failure, because an include through one could leave the crate while its literal path stays inside.
- `check_metadata` matches a source of `git+<url>` followed by nothing, `.git`, `?…` or `#…`, so a sibling repository whose name starts with the same text does not count. G-5 (the exact `source` format) is still unchecked: there is no git dependency yet.
- An include path with a backslash escape is treated as non-literal (a failure). Comments are scanned too, which can only add failures.
- The runner uses `$CARGO` when set (it is under `cargo xtask`).
- Step 4 printed `sigma-boundary-check: no sigma-eval dependency; skipped` (exit 0).

### Task 11: `trueroot sigma check <dir> [--json]`

**Files:**
- `crates/trueroot/src/main.rs`: `Cmd::Sigma { #[command(subcommand)] … }` with `Check { dir, json }`.
- New `crates/trueroot/src/cli/sigma.rs`; `pub mod sigma;` in `cli/mod.rs` (`:12-15` [V]).
- `crates/trueroot/src/detect/check.rs`.
- Tests: `crates/trueroot/tests/cli.rs` (it runs the binary via `CARGO_BIN_EXE_trueroot`, `:75` [V]).

Behaviour:
- `sigma check` calls `load::load_dir_with(dir, &engine::default(), geteuid())`. The same function the daemon uses, with the running user as owner, so a non-root operator can check their own checkout.
- It prints one line per file: class, reason, ruleset, licence, id and title, all through `cli::sanitize`. Then it prints totals and the expressibility block.
- With `--json` it prints one object: `{ "rules": [...], "totals": {...}, "expressible": { "headline": n, "without_commandline": n, "cap8": n, "cap16": n, "uncapped": n, "denominator": n, "has_upper": n } }`.
- A rule with no licence gets the warning `no licence (rule key or ruleset.toml)`.
- Exit 0 when nothing is `failed`, and 2 otherwise (`spec:187`). The directory check (owner, mode) fails with exit 2 and the reason.
- The first text line is `ownership checked against uid <N>` (`"owner_uid": N` in JSON), because the daemon checks against 0 and `sigma check` against the caller (revised after review, finding 9f).
- **Order (revised after review, finding 2):** the `check.rs` unit tests (with `FakeEngine`) can be written after Task 6. The subcommand goes in after Task 8 (both edit `main.rs`). The CLI tests in `tests/cli.rs` run the real binary, whose only engine before Task 9 is `Unavailable`, so they are written and run **after Task 9**.

**Expressibility** (`spec:256-261`). The definition is fixed here, before any measurement. A rule counts when all of these hold:
- it is `Loaded`;
- every field is in `{Image, ParentImage, User, CommandLine}`;
- every modifier is in `{contains, startswith, endswith, all}`;
- there is no `inner_wildcard` (any `?`, or a `*` that is not the first or last character);
- `Σ values ≤ 32` and `max_value_len ≤ 64`;
- the condition is and/or/not, `1 of` or `all of`. Every rule the crate loads already meets this, because aggregation and correlation are `Unsupported` (Decision 5).

The variants:
- `without_commandline` additionally excludes rules that read `CommandLine`.
- `cap8`, `cap16` and `uncapped` replace the 32 cap.
- `denominator` is every `*.yml` in the directory, of any class.

- [x] **Step 1: Write the tests.** Unit tests in `check.rs` cover each condition flipping the result: a `re` modifier, a 33rd value, a 65-byte value, `a*b`, and `ParentCommandLine`. CLI tests in `cli.rs`, over a tempdir of marker rules:
  - `sigma_check_exit_0_all_loaded`;
  - `sigma_check_exit_2_on_failed`;
  - `sigma_check_json_has_expressible`: parse stdout, `expressible.headline == 1` for a fixture with one expressible and one `re` rule.
- [x] **Step 2: Run**
  - `nix develop -c cargo test -p trueroot --lib detect::check`
  - `nix develop -c cargo test -p trueroot --test cli sigma_check`

  Expected: `unrecognized subcommand 'sigma'` in stderr from the binary. With the stub, ``left: 0, right: 1``.
- [x] **Step 3: Implement**, then run the Step 2 commands. Expected: `test result: ok`. Then run the GATES and commit: `feat(cli): trueroot sigma check`.

**Built (deviations and notes):**
- `detect/check.rs` provides `expressible(info, cap, commandline)` and `summarize(&RuleSet) -> Expressible`, and the unit tests flip each condition: `re`, a 33rd value (with 32 as the boundary), 65 bytes (64 as the boundary), an inner wildcard, `ParentCommandLine`, and the counts over a mixed set. `denominator` counts `*.yml` and `*.yaml` entries in the per-file report; a subdirectory entry does not count.
- `cli/sigma.rs` gives the text form and the `--json` form (`owner_uid`, `load_error` when present, `rules[]` with path/class/reason/ruleset/license/id/title/warning, `totals`, `expressible`). The text form shows `skipped` with the reason `not linux process_creation`.
- Exit codes: 0, or 2 on any `failed` file or on a directory refusal, which prints `trueroot: <reason>` on stderr. 70 only if JSON serialisation fails.
- **Failure, as seen.** The unit tests failed against the `false`/default stubs (`left: Expressible { headline: 0, … }`). The CLI tests failed with `error: unrecognized subcommand 'sigma'`.
- **Extra CLI test:** `sigma_check_warns_without_licence`. `sigma_check_exit_2_on_failed` also covers a 0775 directory (`writable by group or other`).

### Task 12: VM scenarios and failure-table rows

**Files:**
- New `crates/trueroot-vmtest/src/scenarios/sigma.rs`; registered in `scenarios/mod.rs`.
- `docs/failure-table.md`: three rows appended, with the text from `spec:244-248`. The scenario names must exist (`xtask/src/failure_table.rs` checks it [V]).

Helpers to use:
- `Ctx::start_daemon`, `wait_event`, `events_matching`, `trueroot_cli` and `status_json` (`ctx.rs:153-293` [V]);
- `lineage::{command, install_fixtures, in_chain, exec_by_pid}` (`scenarios/lineage.rs:218-350` [V]);
- `CONFIG_PATH` and `ECS_DIR` (`ctx.rs:30,41` [V]).

Rules are written by the scenario to `/etc/trueroot/sigma/*.yml` (`sigma_rules_dir = "/etc/trueroot/sigma"`), root-owned, `0644`, with the `ruleset.toml` beside them. Files at the top are the rule set `local`. (Was `/etc/trueroot/sigma/local/`; a subdirectory named `local` is now refused, build review item 5.)

The scenarios, all with `distros: &[]` (all legs; detection is userspace and needs no tier):
- **`sigma_match_alerts_with_lineage`:**
  - A marker rule with `Image|endswith: /trueroot-sigma-marker` and `CommandLine|contains: W6MARK`, plus `ruleset.toml` with `license = "MIT"`.
  - Copy `/bin/sh` to `/usr/local/bin/trueroot-sigma-marker` (`copy_exe`, `lineage.rs:169` [V]) and run it from a tagged fixture tree with the argument `W6MARK`.
  - Expected: a `sigma_match` with `rule.ruleset == "local"`, `rule.license == "MIT"`, the rule id, and `in_chain` true for the tagged root.
  - `trueroot explain <id>` exits 0 and prints `source:   local (license MIT)`. That is the existing render (`cli/explain.rs:82-90` [V]); no `explain` change is needed.
- **`sigma_bad_rule_skipped_and_counted`:**
  - One good marker rule and one file with broken YAML.
  - Expected: `pipeline.sigma.rules_failed == 1` and `rules_loaded == 1`; the good rule still alerts; `trueroot status` exits 1; the next coverage event has `detection.rules_failed == 1`.
  - Then `chmod 0775` the directory and send SIGHUP. Expected: `load_error` is set, `rules_loaded` is still 1, and the good rule still alerts.
- **`sigma_overload_counts_unevaluated`:**
  - Daemon started with `--test-sigma-delay-ms 50` and a marker rule, then a storm of 5,000 short execs.
  - Expected: `pipeline.sigma.dropped_input > 0`; a coverage event with `status == "degraded"`; every exec of the storm is in the store (compare counts through `events_matching` on the ECS feed and `trueroot explain` on a sample).
  - The ECS feed is rate limited, so the store is the reference. Use the count that W8's `ecs_burst_bounded` uses (`scenarios/ecs.rs:24` [V]); G-6.
- **`forward_feed_alerts_only_bounded`:**
  - `forward_dir = "/var/log/trueroot/forward"`, `forward_rate_bytes_per_s = 1024`, an exec storm, and a burst of policy matches from the shipped canary rule. The derived burst is the 64 KiB floor (Decision 11), so the burst must write well over 64 KiB of alert lines: at least 500 matches. The burst is driven as the existing policy scenarios do (`scenarios/policy.rs` [V file]; G-7).
  - Expected:
    - no line in `forward/events-*.jsonl` has `event.action` of `exec` or `exit`;
    - at least one coverage line;
    - `pipeline.forward.dropped_rate > 0`;
    - a coverage event `degraded`;
    - every policy match present in the store.

- [x] **Step 1: Write** the four scenarios and register them. Append the three failure-table rows; `sigma_match_alerts_with_lineage` is not a failure row.
- [x] **Step 2: Run one leg before the code paths are reachable** (on a branch state before Task 8, or with `sigma_rules_dir` deliberately misspelt in the scenario's config). Run `TRUEROOT_VM_TAG=w6a nix develop -c cargo xtask vmtest --distro debian12 --scenario sigma_match_alerts_with_lineage`. Expected: `FAIL sigma_match_alerts_with_lineage: no sigma_match event within 10s`.
- [x] **Step 3: Run** all four on `debian12`. Expected: `ok` for each and `vmtest debian12: 4 passed, 0 failed`. Then run `nix develop -c cargo xtask failure-table-check`. Expected: exit 0.
- [ ] **Step 4:** Run the GATES and `nix flake check -L` (the scenarios run on NixOS too). Expected: `vmtest nixos: N passed, 0 failed`. Clean up the VMs. Commit: `test(vm): W6 detection and forward-feed scenarios`.

**Built (deviations and notes):**
- `scenarios/sigma.rs` holds the four scenarios. `policy::begin` gained `begin_with(…, extra)` for the delay flag. The ECS feed's limits are opened in the sigma scenarios, so the feed is a full reference count beside the store. The store check is `degraded == false`, with `dropped_telemetry == 0` and `dropped_alerts == 0`, plus `trueroot explain` on sampled ids.
- **The scenarios are stricter than the plan:**
  - overload: all 5000 storm execs (a copy of `/bin/sh` at `/usr/local/bin/trueroot-sigma-storm`) are in the ECS feed;
  - forward: all 600 canary alerts are in the ECS feed and the store, and fewer than 600 reached the forward feed;
  - bad rule: a new `sigma_match` after the refused reload.
- **Step 2 deviation.** Instead of misspelling `sigma_rules_dir`, the marker rule's `Image|endswith` was misspelt, so the rule loads but never matches. A misspelt directory would have failed at the `rules_loaded == 1` precondition, not at the alert. The result on debian12 was `FAIL sigma_match_alerts_with_lineage: no sigma_match event under lt-agent 1252; sigma_match seen: []: timeout waiting for event after 20s`.
- **Step 3.** All four passed on debian12 (one VM, `--keep`, each scenario run by name rather than `--scenario all`):
  - lineage: `ok`, explain shows `source:   local (license MIT)`;
  - bad rule: `ok`, `load_error` reads `/etc/trueroot/sigma is writable by group or other (mode 775)`;
  - overload: `ok`, with `dropped_input` 3035 and `evaluated` 20 after 5000 execs;
  - forward: `ok`, with `dropped_rate` 543 and 59 forward lines (57 `policy_match`, 2 `coverage`).
- `failure-table-check`: `16 rows, 13 tested, 3 pending`.
- **The xtask test `check_accepts_known_scenarios` pins the real table's row counts.** It is updated from 13/10 to 16/13.
- **Step 4: `nix flake check -L` (the NixOS leg) was not run locally.** The brief allows one local VM leg, which was debian12; CI runs the NixOS leg and the other four Lima legs.
### Task 13: Kill-test 1 (measurement, no assertion)

**Exception:** this is a measurement, not test-first.

- [x] **Step 1:** Clone SigmaHQ under `~/src/sigma` (never `/tmp`), and record `git -C ~/src/sigma rev-parse HEAD`. `sigma check` runs as the caller and checks ownership against the caller's euid (Task 11), so no root copy is needed. If the mode check refuses the checkout (umask other than `022`), run `chmod -R go-w ~/src/sigma/rules/linux/process_creation` on that checkout only.
- [x] **Step 2:** Run `nix develop -c cargo run -p trueroot -- sigma check ~/src/sigma/rules/linux/process_creation --json`. Record in the spec, under "Appendix A kill-tests" item 1:
  - the SigmaHQ commit, the date and the trueroot commit;
  - `headline`/`denominator` as a percentage, and also `without_commandline`, `cap8`, `cap16`, `uncapped` and `has_upper`;
  - the class totals, and the top five `unsupported` reasons with counts.
- [x] **Step 3: O9 data.** From the same run, count the rules that read `Image` with an interpreter suffix (`/python*`, `/bash`, `/sh`, `/perl`, `/ruby`, `/node`). On a debian12 VM with a marker rule set, run one shebang script and one direct interpreter call, and record what `Image` held in each. This is the measurement O9 asks for; it changes no code.
- [x] **Step 4:** Commit the spec update: `docs(spec): W6 kill-test 1 result`. If the headline is under 30 %, say so in the commit body and add it to "Open for the owner". The spec's consequence (`spec:263`) is the owner's to apply.

**Built (notes):**
- **Checkout and run.** SigmaHQ `635f1c3ae68b35600caa2868b03edf44345e2ffb` was shallow-cloned to `~/src/sigma`. The mode check accepted the checkout as-is (directories 0755), so no `chmod` was needed.
- **Headline: 103 of 123 = 83.7 %**, with the full numbers in the spec. Because it is over 30 %, nothing was added to "Open for the owner". The caveat is that 90 of the 103 read `CommandLine`; without it the figure is 10.6 %, which hangs on W1's argv-at-`bprm_check` risk.
- **O9 measurement.** It was a hand-run script in the same debian12 VM, after the Task 12 scenarios, not a new VM leg.
### Task 14: Docs

**Exception:** documentation, not test-first.

**Files:**
- `docs/limitations.md`: a new section "Detection and forward feed", after "ECS feed" (`:125` [V]). It covers:
  - `Image` is the execve path, so a shebang launch shows the script;
  - command lines are cut at 512 bytes;
  - directory users stay numeric (no NSS in static musl);
  - matching is case-sensitive (Wazuh 5.0 semantics; Open item 1);
  - parent fields are absent for parents that started before the daemon or were evicted;
  - one rule per evaluation thread, so a slow rule set loses detections, not events;
  - the hidden `--test-sigma-delay-ms`;
  - the forward feed is lossy over its rate and its drops are counted;
  - coverage lines are never counted;
  - `sigma_rules_dir` must be a real directory of regular files: a symlink at either level is refused, so a `/nix/store` link farm does not load (copy the rules into one store path), and a top-level subdirectory named `local` is refused (build review, item 5);
  - `forward_dir` must not be `ecs_dir` (build review, item 3).
- `docs/` (wherever the operator config is documented; find it with `rg -n "ecs_dir" docs/`): the four keys, and the Wazuh `<localfile>` snippet with `<log_format>json</log_format>` on `<forward_dir>/events-*.jsonl`. Mark the snippet unverified against a 5.0 agent (O10).
- `NOTICE` is done in Task 9.

- [x] **Step 1:** Write the two docs edits. Run the GATES. Commit: `docs: W6 detection and forward feed limitations`.

**Built (notes):**
- `docs/limitations.md` gains "Detection and forward feed", after "ECS feed", which is the last section. It covers every bullet above, and adds the shebang result measured in Task 13 (`Image` holds the script, `CommandLine` holds the interpreter).
- **Where the four keys went.** `rg -n "ecs_dir" docs/` finds no operator configuration page outside plans and specs; the ECS keys are documented only in limitations.md "ECS feed". So the four keys (a table with their defaults), the `trueroot sigma check` usage and the Wazuh `<localfile>` snippet (marked unverified, O10) went in the same new section. There is no separate config page.
### Task 15: Ship gate

- [x] **Step 1:** Run the five gates, then `nix develop -c cargo deny check licenses sources` and `nix flake check -L`. Paste the tail of each into the PR description.
- [x] **Step 2:** Re-check `panic = "unwind"`: `rg -n "panic" Cargo.toml .cargo/config.toml nix/package.nix xtask/src/dist.rs` finds no `abort`.
- [x] **Step 3:** Run one local VM leg (`debian12`, all four W6 scenarios). Then push `w6-build` and open a **draft** PR so CI runs the five-distro matrix (rulings, eighth round, item 1). Do not merge on GitHub. The owner merges locally.
- [ ] **Step 4:** Report:
  - the commit list;
  - the Task 13 numbers;
  - the CI run id and its conclusion. A cancelled run is not a failure; check the conclusion.
  - anything in the Guess register that turned out false.

**Built (notes):**
- **Step 1.** The five gates pass:
  - `fmt exit=0`, `clippy exit=0`, `test exit=0`;
  - `failure table: 16 rows, 13 tested, 3 pending (W2, W5)`;
  - `sigma-boundary-check: ok (sigma-eval b5aa8d46e4343db0f4209ecc920e4b36e6df6345)`.

  `cargo deny check licenses sources` printed `licenses ok, sources ok`. **`nix flake check -L` was not run locally** (one local VM leg, per the brief); CI runs it. `nix build .#default` exits 0 (Task 9).
- **Step 2.** `rg -n "panic" Cargo.toml .cargo/config.toml nix/package.nix xtask/src/dist.rs` finds nothing, so no `abort` is set and the default `unwind` holds.
- **Step 3.** The local leg is the debian12 run in Task 12 (all four `ok`). `w6-build` is pushed to the existing draft PR #6. CI was not watched (brief).
## Guess register

| # | Guess | Checked by | If false |
|---|---|---|---|
| G-1 | `wazuh-detection-as-code` is public, so CI and Nix can fetch it without credentials | Task 9 Step 4 (Nix fetch) and CI on the draft PR. Also `gh repo view jj-scoll/wazuh-detection-as-code --json visibility` before Task A | Open item 6 (vendor or a separate public repo) |
| G-2 | Aggregation (`\| count`) and `correlation` give `Invalid` today | Task A Step 5's first run | Skip the change; record it |
| G-3 | `importCargoLock` with `outputHashes` finds a crate in a subdirectory of a git workspace | Task 9 Step 4 | Open item 6 |
| G-4 | trueroot's dev shell has both musl targets usable from another directory | Task A Step 8 | Build `sigma-eval` from inside trueroot after Task 9 instead (`cargo xtask dist --target …`) |
| G-5 | `cargo metadata` writes a git package's `source` as `git+<url>?rev=<rev>#<sha>` | Task 10 Step 4 on the real tree | Match on the URL substring |
| G-6 | A 50 ms per-event delay with a 1,024 queue overflows under a 5,000-exec storm on every leg | Task 12 Step 3 | Raise the storm, or lower the delay switch's effective queue with a second hidden switch |
| G-7 | The policy scenarios have a helper that produces policy matches on demand | Task 12 Step 1, reading `scenarios/policy.rs` | Write the opens inline in `sigma.rs` |
| G-8 | SigmaHQ's Linux `process_creation` rules read mostly `Image`, `CommandLine`, `ParentImage`, `User` (`spec:154`) | Task 13 Step 2 (top unsupported reasons) | Report the fields. Adding one is a spec change for the owner |
| G-9 | Rule cost per exec is small enough that the default queue never fills on a desktop | Not checked in W6. W7's bench would show `pipeline.sigma.dropped_input` | It is counted and visible; tune `QUEUE` |

## Open for the owner

**Revised after review.** Items 1, 2 and 4–9 are **adopted as interim choices** under the rulings, eighth round, item 3: each follows a recommendation without changing the spec. They stand unless the owner reverses one. Item 3 and the spec §1 API amendment were **ruled by the owner (ninth round)**. Each item below says which applies.

1. **Letter case.** The evaluator has Wazuh 5.0 semantics: case-sensitive, anchored wildcards, and `|re` as an unanchored search. SigmaHQ rules assume case-insensitive string matching [G].
   - On Linux, `Image` paths are case-sensitive anyway. `CommandLine` values with upper-case letters would under-match.
   - Options:
     - (a) keep one evaluator with Wazuh semantics, and count `has_upper` in `sigma check`;
     - (b) add a case-insensitive mode to the crate for trueroot's use.
   - **Adopted (interim): (a)**, because it keeps one evaluator and its parity tests. Revisit with Task 13's `has_upper` count.
2. **ECS field names in the view.** The repository's own rules read `process.name` and `process.args`. The spec's view answers Sigma names only, so those rules would be `unsupported` in trueroot. Answering ECS names too is a spec change. **Adopted (interim): Sigma names only**, as the spec says.
3. **Is the forward feed part of "the Sigma half"?** It is spec §5, independent of W1 and of Sigma. **Ruled (ninth round): yes.** The forward feed stays inside the W6 Sigma half: Tasks 1, 3, 4 and part of 12.
4. **O4, ship rules.** **Adopted (interim): ship none.** The spec recommends it, and SigmaHQ's licence (DRL) was not checked. A default install detects nothing with Sigma.
5. **O8, which kill-test number is the headline** if argv is not readable at `bprm_check`. **Adopted (interim): the with-`CommandLine` number while W1's spike is open.** Task 13 prints both.
6. **If the git dependency cannot be fetched by CI or Nix** (G-1, G-3). Options: make the repository public (if it is not); move `sigma-eval` to its own public repository; vendor it under `crates/` with its licence. **Adopted (interim): none chosen. Stop at Task 9 and ask**, because each option changes the licence-boundary story. The repository is already public [V].
7. **O9, `Image` for shebang launches.** The kernel has `script_path` (`trueroot-common/src/lib.rs:283` [V]); W2's exec tap reads it. **Adopted (interim): leave `Image` as the execve path and document it.** Task 13 Step 3 produces the data for the ruling.
8. **O10, Wazuh agent behaviour** with rotated JSON chunks and long coverage lines. It is unverified, and the VM matrix has no Wazuh. **Adopted (interim): the docs snippet is marked unverified, and the end-to-end check stays manual on the owner's Wazuh 5.0 setup.**
9. **The crate name and the rev pin.** `sigma-eval` is a working name, and the rev is the commit on that repository's `main` after the owner merges Task A (Task A Step 9). **Adopted (interim): the builder picks the name in Task A, and the owner's merge in that repository fixes the rev.** No separate ruling is needed unless the owner wants a tag recorded in `NOTICE` as well. The Task A PR itself opens only on the owner's yes at that time (ninth round).
10. **Spec §1 lookup API text.** **Ruled (ninth round):** the spec is amended to a multi-valued, typed lookup, with behaviour unchanged (Decision 4). The amendment is in the spec in the same commit as this revision.
