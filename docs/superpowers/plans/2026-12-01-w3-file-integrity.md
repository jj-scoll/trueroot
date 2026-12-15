# W3 File Integrity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `file_change` ledger for a small watch set: every change is attributed to its writer, judged against package/Nix metadata or a hash-chained local baseline, accepted per file, and reconciled by a scan at agent start. FIM never denies.

**Architecture:** Spec approach B. Kernel: two maps (`FIM_INODE`, `FIM_DIR`) and one inline `fim_observe` that emits `RawFileChange` on the shared `EVENTS` ring, called from W1's file-hook programs and their fentry twins, plus three observe-only fentry programs W3 owns. Userspace: the decoder hands enriched records to one FIM worker thread that resolves paths, journals, settles, hashes at idle priority, judges, appends to the baseline and emits one `file_change` event through `Pipeline::event_sender()`. Tasks 1–12 build and test everything userspace in `scan_only` capture, with no dependency on W1; tasks 13–18 add kernel capture after W1.

**Tech Stack:** Rust (workspace as it is), aya 0.16 / aya-ebpf 0.3 as already used, `rusqlite` 0.43 (already linked), `serde`/`toml`/`serde_json`, `libc`; one new dependency, `sha2` (owner to confirm, D3).

**Spec:** `docs/superpowers/specs/2026-12-01-w3-file-integrity-design.md`. Read with `docs/superpowers/specs/2026-12-01-phase2-rulings.md` (wins where they disagree) and `docs/superpowers/specs/2026-12-01-w1-prevention-design.md` section "Hook surface W3 can rely on".

**Labels:** **[V]** read in this repo while planning (file:line). **[C]** concluded from [V] facts. **[G]** guess or from memory; every [G] a task depends on has a real-kernel or real-host check step with a stop condition.

## Start order against W1

| Group | Tasks | Can start |
|---|---|---|
| A: no W1 dependency | 1–12 | Now, in order. Userspace, baselines, event types, goldens, CLI, scan-only VM scenarios |
| B: fills W1's `fim_observe` seam and edits files W1 is rewriting | 13, then 15 | After W1 Task 6, on a branch rebased onto it |
| B2: W3-owned observers | 14 | After W1 Tasks 5–6 **and** the owner's close-observer decision ("Open for the owner", item 1); independent of 15 |
| C: needs 14 and 15 | 16, then 17 | After both |
| D: measurements | 18 | After 17; step 3 also waits for the bench ruling, and only the follow-up to step 4 is gated |

Dependency order inside A: 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 10 → 11 → 12. Tasks 3, 4 and 7 depend only on 1–2 and may run in parallel with each other.

## Decisions taken (owner may reverse)

- **D1. Directory parent-walk depth is one constant, `trueroot_common::DIR_WALK_DEPTH: u32 = 4`.** The W3 spec leaves the bound to the builder; W1's spec says its own walk is 4 levels and that W3 shares it; the rulings record "W1 says 4". Task 1 adds the constant; no other literal `4` for this purpose may appear in W3 code (Task 13 has a test). If W1 has already landed a constant for its directory walk under another name, W3 uses W1's and adds none. This is the directory walk; W1's 16-ancestor walk is the process walk and is unrelated. *Cost if wrong:* files deeper than 4 below a recursive root are reconcile-only (`too_deep`); raising it costs verifier budget in every W1 file program.
- **D2. Deeper-than-bound objects are counted by the kernel in W1's `drop_idx::DIR_WALK_TRUNCATED` (10) only if W1's walk counts there; `coverage.fim.too_deep` is the userspace count of indexed directories deeper than `DIR_WALK_DEPTH` under a recursive root** (known at scan time, as the spec says). W3 adds no kernel counter. *Cost if wrong:* none in the contract; `too_deep` is W3's own field.
- **D3. SHA-256 comes from the `sha2` crate** (`default-features = false`). No SHA-256 implementation is in `Cargo.lock` today [V: `rg sha2 Cargo.lock` is empty]. *Cost if wrong:* swap one function (`fim::hasher::sha256_stream`).
- **D4. `RawFileChange` is 712 bytes** (layout in Task 1) with two 256-byte leaf names, as `RawPolicyMatch.path` is 256 [V `crates/trueroot-common/src/lib.rs:306-322`]. *Cost if wrong:* `RAW_VERSION` is unaffected only until the first release that ships it.
- **D5. Map capacities: `FIM_INODE` 16 384, `FIM_DIR` 4 096.** The desktop watch set is about 4.5k files (spec). *Cost if wrong:* a capacity change replaces the pin on upgrade, as `DROPS` did.
- **D6. The three shared offsets become `Need::Core`.** `OFF_FILE_MODE`, `OFF_DENTRY_PARENT`, `OFF_DENTRY_INODE` are `Need::Optional` today [V `crates/trueroot/src/btf.rs:114`, `:124-130`]. `fim_observe` runs inside `lsm`, `audit` and fentry programs, which have no `requires`; rulings deviation 12 forbids that read unless the offset is `Core`. Task 13 marks them `Core` if W1 has not. *Cost if wrong:* a kernel without `dentry.d_parent`, `dentry.d_inode` or `file.f_mode` fails to load at all; all five legs have them [C].
- **D7. Baseline on disk:** JSON lines, each line `<64 hex> <json>\n`, hex = SHA-256 of (previous line's hex as ASCII, then the json bytes); segments `baseline-<first seq, 20 digits>.log`, rotate at 16 MiB, keep the newest 4; `head` holds `<seq> <hex>\n`. Findings are baseline records; an accept is another record. No second database.
- **D8. CLI writes reach the daemon like `policy apply`:** an atomic `state_dir/fim/request.json`, then SIGHUP, then wait for `status.json` `fim.last_request` [V pattern: `crates/trueroot/src/cli/policy.rs:127`, `crates/trueroot/src/daemon.rs:441-467`]. Reads (`findings`, `verify-baseline`, `status`) replay the files directly; root only.
- **D9. Rule 8 (`accepted_truth` without a `PKG_MANAGER` writer) applies to `computed` and `strong` sources only, never dpkg-weak** (spec Open item 4, option b).
- **D10. Truth databases are read in-process** (spec Open item 7, option a). rpm goes first behind the probe in Task 7; its fallback is to report the source `unavailable`, not to shell out, until the owner asks for the CLI fallback.
- **D12. `scan_only` capture does not by itself make coverage `degraded`.** The spec's status rule says `state != covered` degrades; read literally, every host would read `degraded` from Task 12 until W1 lands, and every T0 host forever. The plan reports it in `coverage.fim.state` and `capture` and degrades only on `reconciling`, `dirty`, a broken baseline, watch overflow or an unavailable truth source. *Cost if wrong:* one line in `fim_degraded` (Task 9) and one test.
- **D11. No interim approach C.** Kernel capture waits for W1. Until then FIM ships `scan_only`, which is a complete, tested state (Task 12).
- **D13 (review). W3 fills W1's seam and keeps W1's call signature.** W1 Task 6 creates `crates/trueroot-ebpf/src/fim.rs` and calls `fim_observe(a: &HookArgs, l)` from `policy_hook`. Task 13 writes the body and extends `HookArgs` (new dentry, write-open flag, setattr values); it does not replace the function or the call. W3 does its own `FIM_DIR` walk: W1's walk runs after `fim_observe` and over different maps, so there is no walk result to reuse. *Cost if wrong:* verifier budget in every W1 file program ("Open for the owner", item 5).
- **D14 (rulings fourth round, item 4). `fim_observe` runs before W1 decides; W1's order is not changed.** A recorded operation that is then denied settles to `noop`; a write-open with no matching close is expired by the settler, judged after the normal settle delay and counted (`fim.open_expired`).
- **D15 (review). `CONFIG[FIM_ENABLED]` is set by the worker, not the loader,** after the roots are in the watch maps and before the first scan; the loader writes 0. `Capture::Hooks` is reported only once both Task 14 and Task 15 have landed and every operation has a program (Task 15 step 6). In `ScanOnly`, records that still arrive are processed, the interval rescan keeps running, and nothing relies on the records. *Cost if wrong:* one rule in `Loaded` and its tests ("Open for the owner", items 2–3).
- **D16 (review). Sample re-hash rate:** one rotation of the watch set per 7 × `fim_rescan_interval_s` (`SAMPLE_ROTATION_TICKS = 7`). The spec names the sample without a rate. *Cost if wrong:* one constant ("Open for the owner", item 4).
- **D17 (review). Fentry hooks W3 owns are named by their kernel function** (`security_sb_mount`, `security_move_mount`, and whichever close function is chosen), as `security_file_open` and `security_bprm_check` are today, not `sb_mount` / `file_release`.

## Owner to confirm

1. D1: the figure 4 and the constant's home (`trueroot-common`).
2. D3: adding `sha2`.
3. D6: marking the three offsets `Core` (the alternative is extending `requires` to non-optional groups, which is loader work W1 would own).
4. D5 capacities.
5. D11: whether W3 should ship its own fentry attachments first if W1 slips (spec Open item 5 recommended yes; this plan does not build it).
6. Bench and soak configs: Task 12 sets `fim_enabled = false` in every existing scenario config; whether W7's bench runs with FIM on is not decided here (K-F4 needs it on).
7. home-manager activation as a `PKG_MANAGER` catalogue entry (spec Open item 4, catalogue owner).
8. Spec Open items 6 (store verification) and 8 (K-F6 ordering) stay open until their measurements exist; Task 18 is not started without the K-F5 result.

## Corrections to the spec found while planning

| Spec says | As landed | Plan uses |
|---|---|---|
| `KIND_FILE_CHANGE = 5` | `= 8` (`crates/trueroot-common/src/lib.rs:181`) | 8 |
| `drop_idx::FILE_CHANGE = 7`, "the last free slot", `LEN = 8` | `= 11`, `LEN = 16` (`lib.rs:114`, `:116`); 7 is W1's | 11 |
| `KernelDrops`, `Drops`, `DropCounters`, the tick comparison "gain `file_change`" | Already there (`crates/trueroot-events/src/coverage.rs:62-63`, `crates/trueroot/src/status.rs:42`, `crates/trueroot/src/kernel_maps.rs:137`, `crates/trueroot/src/coverage.rs:133`, `:325`) | No task; Task 9 only adds it to the CLI text (rulings deviation 4) |
| "new CO-RE offsets (`d_parent`, `d_inode`, `f_mode`)" | Exist, but `Need::Optional` (`crates/trueroot/src/btf.rs:114`, `:124-130`) | D6 |
| `fim` group fentry programs attach "at every tier that has fentry", like `AUDIT` | `AUDIT` attaches only at T1/T0 (`crates/trueroot/src/loader.rs:306`); no fentry group attaches at T2 today | Task 14 adds that behaviour |
| `Pipeline::event_sender()` at `pipeline.rs:122-124`; `derive_status` at `coverage.rs:200-212`; hook groups at `loader.rs:124-165` | `pipeline.rs:128-130`; `coverage.rs:205-217`; `loader.rs:129-190`, `AUDIT` at `:297` | Current lines |
| Hasher uses "userspace SHA-256" | No SHA-256 crate in the lock file | D3 |
| "a helper binary for the K-F1 corpus" | `trueroot-vmtest helper …` subcommands exist (`crates/trueroot-vmtest/src/main.rs`) | Task 16 adds `helper fim-op` there |
| `close_write` "carries only the object" | The decoder rejects a record whose header has `start_ns == 0` as `ZeroStart` (`crates/trueroot/src/decode.rs:97-99`); `file_release` can run in a task with no usable identity [G] | Task 8: `KIND_FILE_CHANGE` with op `CLOSE_WRITE` or `MOUNT` is decoded without the start check |
| `is_telemetry` "learns `file_change`" | It keys on `event.action` only (`crates/trueroot/src/store.rs:100-102`) | Task 8: it also reads `lineage.fim.verdict` |
| Shared surfaces omits the bench classifier | `Status` leaves are classified exhaustively (`crates/trueroot-vmtest/src/bench/classify.rs:24`, `tests/bench_classify.rs`) | Task 9 |
| Reserved kind 8 "constants only" tests | `layout.rs:43-80` and `crates/trueroot/tests/decode_prop.rs:206` list `KIND_FILE_CHANGE` as reserved/unknown | Tasks 1 and 8 remove it from those lists |

## Global Constraints

- FIM never returns a verdict to the kernel and never delays a syscall, boot or login. A FIM failure never stops hooks, store or heartbeat.
- `SCHEMA_VERSION` stays 1. The four goldens `crates/trueroot-events/tests/golden/{process_exec,process_exit,policy_match,coverage}.json` stay byte-identical. Every new field is optional and omitted when absent. Each new action gets its own golden.
- `RAW_VERSION` stays 2. `KIND_FILE_CHANGE = 8`, `drop_idx::FILE_CHANGE = 11`, `config_idx::FIM_ENABLED = 5`.
- No bulk accept: only named event ids, one named transaction, or `--rebuild-baseline-after-break <finding-id>`.
- A redacted hash never leaves `state_dir/fim/`.
- No INET sockets; no async runtime; std threads and channels; one static musl binary.
- Config keys are `#[serde(default)]`; unknown config keys stay ignored. `fim.toml` is `deny_unknown_fields`.
- W3 adds no `Hook` variant, no policy key, no `Tamper` variant, no `pacman`/`apk` source.
- eBPF program names start `trueroot_` and fit 15 bytes [V `crates/trueroot-ebpf/src/main.rs`]. Offset reads stay `#[inline(always)]` (rulings deviation 12).
- Gates, run at the end of every task, all four must pass:
  - `nix develop -c cargo fmt --check`
  - `nix develop -c cargo clippy --workspace -- -D warnings`
  - `nix develop -c cargo test --workspace`
  - `nix develop -c cargo xtask failure-table-check`
- VM legs: `TRUEROOT_VM_TAG=<tag> nix develop -c cargo xtask vmtest --distro <leg> --scenario <name>` with `<leg>` in `alma9`, `fedora`, `debian12`, `ubuntu2404`, `ubuntu2404-nolsm`. The tag is `[a-z0-9]{1,12}`, given inline, never exported [V `xtask/src/vmtest.rs:6`, `:39`]. After a VM step, delete the Lima instances carrying that tag (`limactl list`, `limactl delete -f <name>`) and no others. The NixOS leg is `nix build .#checks.x86_64-linux.vm -L`, which runs every scenario registered for `nixos` [V `flake.nix:33`, `nix/tests/vm.nix:185`].
- Commits end with `Co-Authored-By:` only. Nothing is pushed.

## Test-first, and where it does not apply

| Kind of task | Rule |
|---|---|
| Pure Rust (1–11) | Write the named test, run it, see it fail for the stated reason, then implement |
| eBPF (13–15) | The failing test is the object-level test in `crates/trueroot/tests/ebpf_object.rs` or the loader unit test; behaviour is proven only by the VM scenario in the same task |
| VM scenarios (12, 16, 17) | The scenario is the test. Write it, run it on one leg, see it fail on the missing behaviour (not on a harness error), then finish |
| Probe (7 step 1) | No product code; it records facts and has a stop condition |

## Review Focus

1. **A watched file swapped for a symlink or hard link that points outside the watch set.** Expected: the hasher never opens the outside target; the change is judged as a type/target change. Test: Task 5 `hasher_refuses_symlink_swap`.
2. **A crash between appending a baseline record and writing `head`.** Expected: a head that lags the log is healed silently; only a head ahead of the log, or a hash mismatch, is a break. Test: Task 4 `head_behind_log_is_not_a_break`.
3. **Leaf names that are not UTF-8 or contain a newline.** Expected: the baseline, journal and event round-trip the path without loss or line splitting. Test: Task 4 `non_utf8_and_newline_paths_round_trip`.
4. **A watch set that matches nothing, or more than the maps hold** (`paths = ["/**"]`). Expected: `fim check` exits non-zero naming the set and the count; the daemon keeps the previous set. Test: Task 3 `check_rejects_over_capacity_and_reports_empty_sets`.
5. **`fim accept` of an id that is unknown, not a finding, or already accepted.** Expected: exit `EXIT_NOT_FOUND` (4), no baseline record, nothing else accepted in the same call. Test: Task 10 `accept_is_all_or_nothing`.

## File structure

| Path | Responsibility |
|---|---|
| `crates/trueroot-common/src/lib.rs` | `RawFileChange`, `FimWatch`, `fim_op`, `fim_flag`, `fim_watch`, `DIR_WALK_DEPTH`, map names |
| `crates/trueroot-events/src/fim.rs` (new) | Event-side FIM types |
| `crates/trueroot/src/fim/mod.rs` (new) | Worker thread, `FimMsg`, `FimHandle`, counters |
| `crates/trueroot/src/fim/watch.rs` | `fim.toml` model, check, path expansion |
| `crates/trueroot/src/fim/baseline.rs` | Hash-chained log, replay, findings view |
| `crates/trueroot/src/fim/scan.rs` | `FileState`, walk, path index |
| `crates/trueroot/src/fim/hasher.rs` | Rate-capped idle hasher |
| `crates/trueroot/src/fim/judge.rs` | Verdict table, dedup |
| `crates/trueroot/src/fim/settle.rs` | Debounce, transactions |
| `crates/trueroot/src/fim/journal.rs` | Durable pending observations, dirty set, request file |
| `crates/trueroot/src/fim/truth/{mod,dpkg,rpm,nixos}.rs` | Truth sources |
| `crates/trueroot/src/fim/maps.rs` | Kernel watch-map upkeep (Task 13) |
| `crates/trueroot/src/cli/fim.rs` | `trueroot fim …` |
| `crates/trueroot-ebpf/src/fim.rs` | `fim_observe`, W3-owned programs' bodies |
| `crates/trueroot-vmtest/src/scenarios/fim.rs` | All FIM scenarios |

---

### Task 1: Raw contract in `trueroot-common`

**Files:**
- Modify: `crates/trueroot-common/src/lib.rs` (after `RawPolicyMatch`, `:306-322`; `pod!` list `:366-382`)
- Test: `crates/trueroot-common/tests/layout.rs` (`layouts_are_pinned` `:25-34`, `phase2_reserved_slots_are_pinned` `:43-80`)

**Interfaces:**
- Consumes: `EventHeader` (96 bytes, `:255-270`), `InodeKey` (`:212-218`).
- Produces:
  - `pub const DIR_WALK_DEPTH: u32 = 4;`
  - `pub mod fim_op { OPEN_WRITE=1, CLOSE_WRITE=2, CREATE=3, MKDIR=4, UNLINK=5, RMDIR=6, RENAME=7, LINK=8, SYMLINK=9, TRUNCATE=10, SETATTR=11, SETXATTR=12, REMOVEXATTR=13, MOUNT=14 }` (`u8`; mknod is `CREATE`)
  - `pub mod fim_flag { INODE_HIT=1, DIR_HIT=2 }` (`u8`, `RawFileChange.flags`)
  - `pub mod fim_watch { RECURSIVE=1, ENTRIES=2 }` (`u32`, `FimWatch.flags`)
  - `#[repr(C)] pub struct FimWatch { pub set_id: u32, pub flags: u32 }` (8 bytes, `Pod`)
  - `#[repr(C)] pub struct RawFileChange { hdr: EventHeader, object: InodeKey, parent: InodeKey, watch: InodeKey, writer_exe: InodeKey, new_parent: InodeKey, op: u8, flags: u8, depth: u8, _pad: u8, set_id: u32, attr_mask: u32, mode: u32, uid: u32, gid: u32, name: [u8; 256], new_name: [u8; 256] }` — 712 bytes, align 8, all fields `pub`, `Pod` under feature `user`.

- [x] **Step 1: Write the failing tests.** In `layout.rs` add `raw_file_change_layout_is_pinned`: `size_of::<RawFileChange>() == 712`, `align_of == 8`, `offset_of!(RawFileChange, object) == 96`, `op == 176`, `set_id == 180`, `attr_mask == 184`, `name == 200`, `new_name == 456`; `size_of::<FimWatch>() == 8`; `DIR_WALK_DEPTH == 4`; `fim_op::MOUNT == 14`. In `phase2_reserved_slots_are_pinned` keep the value assertion (`KIND_FILE_CHANGE == 8`); change that test only if it asserts that no struct exists for the kind.
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot-common --test layout`. Expected: compile error, `RawFileChange` not found.
- [x] **Step 3: Implement** the items above; add both structs to `pod!`.
- [x] **Step 4: Run** the same command. Expected: PASS. Then the four gates.
- [x] **Step 5: Commit.** `feat(common): RawFileChange, FimWatch and the shared directory-walk depth (W3)`

**Outcome (w3-build, on top of W1 tasks 1–4):** done. Step 2 failed as intended (`unresolved imports trueroot_common::FimWatch, RawFileChange, fim_flag, fim_op, fim_watch`); step 4: `cargo test -p trueroot-common --test layout` 8 passed; workspace 547 passed (546 on `w1-build`). Adjustments: `DIR_WALK_DEPTH` already existed (W1 landed it, D1 "W3 uses W1's and adds none"), so none was added; the new items are appended after `OpenerKey` and at the end of `pod!`, not after `RawPolicyMatch`, to keep W1's later additions merge-free; `phase2_reserved_slots_are_pinned` asserts values only and was not changed.

### Task 2: Event contract in `trueroot-events`

**Files:**
- Create: `crates/trueroot-events/src/fim.rs`; `crates/trueroot-events/tests/golden/file_change.json`, `file_change_reconcile.json`, `coverage_fim.json`
- Modify: `crates/trueroot-events/src/ecs.rs` (`File` `:102-109`, `Lineage` `:121-156` and `empty()`, constructors after `policy_match` `:269`), `src/coverage.rs` (`Coverage` `:146-178`), `src/lib.rs` (re-exports)
- Test: `crates/trueroot-events/tests/contract.rs` (`golden_byte_exact!` `:167`)

**Interfaces:**
- Produces (all `Serialize + Deserialize`, enums `snake_case`, every `Option`/`bool` omitted when `None`/`false`):
  - `enum FimOp { OpenWrite, CloseWrite, Create, Mkdir, Unlink, Rmdir, Rename, Link, Symlink, Truncate, Setattr, Setxattr, Removexattr, Mount, Reconcile, Adopt }`
  - `enum FimVerdict { Recorded, Finding, AcceptedPkg, AcceptedGenerated, AcceptedWriterOnly, AcceptedTruth, AdoptedInitial }` with `fn is_finding(self) -> bool`
  - `enum FimMode { Audit, Alert }`, `enum FimStrength { Computed, Strong, Weak }`
  - `struct FimState { sha256: Option<String>, r#type: Option<String>, mode: Option<String>, uid: Option<String>, gid: Option<String>, size: Option<u64>, target_path: Option<String> }`
  - `struct FimTruth { source: String, strength: FimStrength, package: Option<String> }`
  - `struct FimAdopted { files: u64, accepted_truth: u64 }`
  - `struct Fim { op: FimOp, set: String, verdict: FimVerdict, mode: FimMode, previous: Option<FimState>, truth: Option<FimTruth>, txn: Option<String>, baseline_seq: Option<u64>, redacted: bool, skipped_by_size: bool, adopted: Option<FimAdopted> }`
  - `File` gains `hash: Option<FileHash>` (`struct FileHash { sha256: String }`), `mode`, `uid`, `gid` (`Option<String>`), `size: Option<u64>`, `r#type: Option<String>` (`"file"`, `"dir"`, `"symlink"`), `target_path: Option<String>`
  - `Lineage` gains `fim: Option<Fim>`
  - `Event::file_change(ts: Timestamp, id: EventId, writer: Option<(Process, User, Lineage)>, file: File, fim: Fim, rule: Option<Rule>, reason: Option<String>) -> Event`: `event.action = "file_change"`, `category = ["file"]`, `type` = `creation` (Create, Mkdir, Link, Symlink), `deletion` (Unlink, Rmdir), `info` (Adopt, and any `Recorded`), else `change`; `kind = "alert"` iff `fim.verdict.is_finding() && fim.mode == Alert`, else `"event"`; `lineage.object_class = Some(fim.set)`; with `writer == None` the event has no `process`, no `user`, and `lineage.tags` is `None`
  - `struct FimTruthSource { name: String, state: String }`, `struct FimHead { seq: u64, sha256: String }`
  - `struct FimCoverage { state: String, capture: String, mode: FimMode, watched_files: u64, watched_dirs: u64, dirty_roots: u64, lost_events: u64, hash_backlog: u64, skipped_by_size: u64, unreadable: u64, too_deep: u64, weak_accepts: u64, findings_open: u64, baseline_ok: bool, baseline_head: Option<FimHead>, truth_sources: Vec<FimTruthSource>, last_reconcile: Option<Timestamp> }`; `Coverage` gains `fim: Option<FimCoverage>`

ECS names `file.hash.sha256`, `file.mode`, `file.uid`, `file.gid`, `file.size`, `file.type`, `file.target_path` are [G]. Check step 5.

- [x] **Step 1: Write the failing tests** in `contract.rs`: three `golden_byte_exact!` entries (a `Finding` in `Alert` mode with writer, previous state and truth; a `Reconcile` finding with no writer; a coverage event with `fim` set); `existing_goldens_do_not_mention_fim` (none of the four files contains `"fim"` or `"hash"`); `file_change_kind_is_alert_only_for_alert_mode_findings` (four combinations); `redacted_change_serialises_no_hash` (build with `redacted: true`, `file.hash: None`, `previous.sha256: None`; assert the JSON contains no 64-hex run).
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot-events --test contract`. Expected: compile error, `Event::file_change` not found.
- [x] **Step 3: Implement.** Write the three goldens from the test's `pretty(&Event)` output once, then read them: no field named outside the lists above.
- [x] **Step 4: Run.** Same command: PASS. `git diff --stat crates/trueroot-events/tests/golden/` shows only the three new files.
- [x] **Step 5: Check the [G] ECS names** against the ECS 9.5 field reference for the `file` field set (`ECS_VERSION = "9.5.0"`, `crates/trueroot-events/src/lib.rs`). **Stop condition:** a name that is not an ECS `file.*` field is renamed before the goldens are committed; if the reference cannot be reached, say so in the commit body and add the names to Task 12's limitations text as unchecked.
- [x] **Step 6: Gates, commit.** `feat(events): file_change action and optional fim fields, schema stays 1 (W3)`

**Outcome (w3-build):** done. Step 2 failed as intended (unresolved `Event::file_change`, `Fim*`, `FileHash`, and the three goldens missing). Step 4: `cargo test -p trueroot-events` 40 passed; `git diff --stat w1-build -- crates/trueroot-events/tests/golden` is empty and `git status` shows only the three new files, so the six goldens on `w1-build` (the four originals plus W1's `launch_guard.json` and `self_protection.json`) are byte-identical. Step 5 [G → V]: `gh api "repos/elastic/ecs/contents/generated/csv/fields.csv?ref=v9.5.0"` lists `file.hash.sha256`, `file.mode`, `file.uid`, `file.gid`, `file.size`, `file.type` and `file.target_path` (all `extended`); no rename needed. Adjustments: the tests are in a new file, `crates/trueroot-events/tests/contract_fim.rs` (run with `--test contract_fim`), not appended to `contract.rs`, so W1/W2/W4 additions to that file do not conflict; `existing_goldens_do_not_mention_fim` covers all six earlier goldens; `File` derives `Default` and its eight literal sites gained `..File::default()`; `Lineage.fim` sits after W1's `self_protection`, `Coverage.fim` after W1's `enforcement`; two tests beyond the plan's list (`file_change_type_follows_op_and_verdict`, `absent_fim_fields_are_omitted`). `FimCoverage.baseline_ok` and `truth_sources` are always written (a `false` there is information); `Fim.redacted` and `Fim.skipped_by_size` are omitted when false.

### Task 3: Config keys, `fim.toml` model and `check`

**Files:**
- Create: `crates/trueroot/src/fim/mod.rs` (module tree only), `crates/trueroot/src/fim/watch.rs`, `crates/trueroot/assets/fim.toml`
- Modify: `crates/trueroot/src/config.rs` (`Config` `:16-43`, defaults `:45-64`), `crates/trueroot/src/main.rs` or `lib.rs` module list (wherever `mod store;` is declared)

**Interfaces:**
- Consumes: `trueroot_policy::compile::FsResolver` (`crates/trueroot-policy/src/compile.rs:55`; it returns regular files only and expands `~/`), `trueroot_common::fsid::{inode_key_for, statx}`.
- Produces:
  - `Config` fields `fim_enabled: bool` (true), `fim_mode: FimMode` (`Audit`; serde from `"audit"`/`"alert"`), `fim_max_hash_bytes: u64` (1 << 30), `fim_hash_bytes_per_s: u64` (32 << 20), `fim_settle_ms: u64` (2000), `fim_txn_max_s: u64` (3600), `fim_rescan_interval_s: u64` (86400); `fn fim_dir(&self) -> PathBuf` = `state_dir/fim`
  - `enum Content { Hash, AppendOnly, LinkTarget, Ignore }`, `enum Judge { Baseline, Truth, Record, TrustChannel }`
  - `struct WatchSet { id: String, paths: Vec<String>, exclude: Vec<String>, recursive: bool, content: Content, judge: Judge, redact: bool }` (defaults: `exclude` empty, `recursive` false, `content` Hash, `judge` Baseline, `redact` false)
  - `struct WatchFile { version: u32, set: Vec<WatchSet> }`, `#[serde(deny_unknown_fields)]` on both
  - `fn parse(text: &str) -> Result<WatchFile, WatchError>`; errors: unknown key, `version != 1`, duplicate `id`, relative path (not `/` or `~/`), bad glob, empty `paths`
  - `fn default_watch() -> WatchFile` (embedded asset via `include_str!`)
  - `fn load(cfg: &Config) -> Result<WatchFile, WatchError>`: `fim_dir()/active.toml` if present, else the default; always appends two built-in `trust_channel` sets, `trueroot.fim-state` (`fim_dir()`, recursive) and `trueroot.fim-truth` (the truth database paths of Task 7)
  - `struct Expanded { files: Vec<(PathBuf, usize)>, dirs: Vec<(PathBuf, usize, u32)>, empty_sets: Vec<String> }` (`usize` = set index, `u32` = `fim_watch` flags) and `fn expand(w: &WatchFile, cap_files: usize, cap_dirs: usize) -> Result<Expanded, WatchError>`; the parent of each singly-watched file is added to `dirs` with `ENTRIES`
  - `const CAP_FILES: usize = 16_384; const CAP_DIRS: usize = 4_096;`

- [x] **Step 1: Write the failing tests** (`watch.rs` `#[cfg(test)]`, tempdir fixtures): `unknown_key_is_rejected` (`exclud = []` → error naming `exclud`); `relative_path_is_rejected`; `bad_glob_is_rejected`; `version_2_is_rejected`; `defaults_are_hash_baseline_unredacted`; `default_asset_parses_and_has_unique_ids`; `default_asset_redacts_shadow_and_private_keys` (the sets naming `/etc/shadow`, `/etc/gshadow` have `redact = true`); `single_file_adds_parent_with_entries_flag`; `check_rejects_over_capacity_and_reports_empty_sets` (a tree of 5 files with `cap_files = 4` → error naming the set id and `5`; a set matching nothing is listed in `empty_sets`, not an error). In `config.rs` tests: `fim_defaults` (the seven values above) and `unknown_fim_key_is_ignored`.
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot fim::watch` and `nix develop -c cargo test -p trueroot config`. Expected: compile errors for the missing items.
- [x] **Step 3: Implement.** The default asset is seeded from the spec's list (accounts and privilege, SSH trust, TLS trust store, boot chain, kernel-module config, init/rc, package-manager hooks, PAM, udev, `ld.so.*`); every path is one a leg has, checked by `default_asset_parses_and_has_unique_ids` only for syntax (existence differs per distro and an empty set is legal).
- [x] **Step 4: Run** both commands: PASS. Gates.
- [x] **Step 5: Commit.** `feat(fim): config keys and the fim.toml watch set (W3)`

**Outcome (w3-build, Task 3).** Step 2 failed as intended: 90 compile errors, all "cannot find" for the missing items (`parse`, `expand_in`, `WatchError`, `Config::fim_dir`, `fim_enabled` …). After step 3: `cargo test -p trueroot --lib -- fim::watch config::` 21 passed; gates green, workspace 581 passed. Adjustments, none silent:
- `trueroot_policy::compile` is a private module; the type is re-exported, so the import is `trueroot_policy::FsResolver`. Only its `homes` are used: its `paths()` follows symlinks and returns regular files only, which a watch set must not do (a symlink is watched as a symlink), so `watch.rs` does its own `glob` expansion (`glob` added to `crates/trueroot/Cargo.toml` from the workspace table; already in `Cargo.lock`).
- `Expanded` has two fields the plan did not list: `subdirs` (directories below a recursive root with their depth, for Task 5's path index and `too_deep`) and `escaped` (`~/` matches dropped because their directory resolves outside the home). `expand` is a wrapper over `expand_in(w, homes, cap_files, cap_dirs)` so tests do not read `/etc/passwd`.
- **Deviation for the owner:** the built-in `trueroot.fim-state` set watches `fim_dir()/active.toml` only, not `fim_dir()` recursively. The directory also holds the baseline segments, `head`, the journal and `request.json`, which the daemon itself rewrites on every batch; watched as a trust channel in scan-only capture each rescan would find the previous rescan's own baseline append and report it. Tampering with the baseline files is what the hash chain detects (Task 4).
- A directory two sets name keeps the first set's index and the union of both flags (`ENTRIES | RECURSIVE`).
- Extra rejections in `parse`: a `..` component in a path or exclude, an empty id, and an id starting `trueroot.` (reserved for the built-in sets).
- `WatchFile::set_for(path, homes)` (pattern match without touching the filesystem) is added here for Task 8's leaf-name filter.

### Task 4: Hash-chained baseline

**Files:**
- Create: `crates/trueroot/src/fim/baseline.rs`
- Modify: `crates/trueroot/Cargo.toml` (`sha2 = { version = "0.10", default-features = false }`), `Cargo.lock`

**Interfaces:**
- Consumes: `secure::{ensure_dir, write_atomic}` (`crates/trueroot/src/secure.rs:28`, `:81`), `FimVerdict`, `FimState`, `FimTruth`.
- Produces:
  - `enum RecordKind { State, Accept, Snapshot, Rebuild }`
  - `struct Record { seq: u64, ts: Timestamp, kind: RecordKind, path: Vec<u8>, state: Option<FimState>, deleted: bool, verdict: Option<FimVerdict>, rule: Option<String>, truth: Option<FimTruth>, event_id: Option<String>, txn: Option<String>, accepts: Vec<String>, accepted_by: Option<u32>, redacted: bool }` — `path` is serialised as lossless hex when not UTF-8 or when it contains a control character, else as a string; `state.sha256` is always stored here, redacted or not
  - `struct Head { seq: u64, sha256: String }`
  - `enum ChainError { Break { seq: u64, why: String }, HeadAhead { head: u64, log: u64 }, Io(String) }`
  - `struct Baseline` with `fn open(dir: &Path) -> (Baseline, Result<(), ChainError>)` (on error the value holds the last valid prefix and refuses appends until `rebuild`), `fn append(&mut self, recs: Vec<Record>) -> Result<Head, ChainError>` (assigns `seq`, writes lines, fsyncs the segment, then writes `head`), `fn current(&self, path: &[u8]) -> Option<&Record>`, `fn open_findings(&self) -> Vec<&Record>`, `fn head(&self) -> Option<Head>`, `fn ok(&self) -> bool`, `fn rebuild(&mut self, finding: &str, by: u32) -> Result<Head, ChainError>`
  - `fn verify(dir: &Path) -> Result<Head, ChainError>` (no state kept; used by the CLI)
  - `const SEGMENT_BYTES: u64 = 16 << 20; const SEGMENTS_KEPT: usize = 4;`
  - A finding is open while no later `Accept` record lists its `event_id` (or its `txn`) and no later `State` record for the same path has the same resulting state with a non-finding verdict.

- [x] **Step 1: Write the failing tests:** `append_then_replay_gives_current_state`; `chain_break_is_found_at_each_position` (flip one byte in record 0, a middle record, the last record, and delete a middle line: each is `Break` with that `seq`, and `current()` serves the prefix before it); `head_ahead_of_log_is_a_break` (truncate the log by one record: `HeadAhead`); `head_behind_log_is_not_a_break` (delete `head`, and separately write an older head: `open` is `Ok` and `head()` equals the log's last record); `rotation_starts_with_chained_snapshot` (with a 4 KiB test segment size: the new segment's first record's hash input is the old head; deleting the oldest segment still verifies from the oldest kept); `appends_are_refused_after_break_until_rebuild`; `rebuild_records_the_finding_id_and_who`; `accept_closes_only_named_findings`; `same_state_with_clean_verdict_closes_finding`; `non_utf8_and_newline_paths_round_trip` (`b"a\nb"`, `b"\xff\xfe"`: one line each on disk, equal after replay); `directory_is_created_0700`.
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot fim::baseline`. Expected: compile error.
- [x] **Step 3: Implement** with D7's encoding. Read `secure::write_atomic` first; if it does not `sync_all` the file and its directory, do so in `append` (the spec requires the head to be fsynced after each batch).
- [x] **Step 4: Run:** PASS. Gates (the Nix build vendors from `Cargo.lock`, `nix/package.nix`; a missing lock entry fails `nix build`, so commit the lock).
- [x] **Step 5: Commit.** `feat(fim): hash-chained baseline log (W3)`

**Outcome (w3-build, Task 4).** Step 2 failed as intended (compile errors: `Baseline`, `Record`, `ChainError`, `verify`, `segments` not found). After step 3: `cargo test -p trueroot --lib fim::baseline` 16 passed; gates green. `sha2 0.10` and its seven transitive crates pass `nix develop -c cargo deny check licenses` ("licenses ok"); `Cargo.lock` is committed. `secure::write_atomic` syncs neither the file nor the directory [V, `crates/trueroot/src/secure.rs:81-96`], so `append` syncs the segment, writes `head` through its own temp file with `sync_all`, renames, and syncs the directory. Additions to the plan's interface, all needed by a named test or a later task:
- `Record.prev: Option<String>`, set on the first record of every segment: the hash that record chains from. Without it the first record of the oldest kept segment could be altered unseen once its predecessor is deleted; with it `rotation_starts_with_chained_snapshot` can check "hash input is the old head" from the file alone.
- `Record.stat: Option<Stamp>` (`dev`, `ino`, `mtime_ns`, `ctime_ns`). Task 5's scan hashes only entries whose (size, mtime, ctime, inode) differ from the baseline, and `FimState` holds none of the last three. They are kept in the chained log, not a side cache, because a forged cache entry would make the scan skip a changed file.
- `RecordKind::Forget` (appended after `Rebuild`): Task 10's `apply` "drops baseline tracking for unwatched paths".
- `Baseline::{open_with, read, records, error, is_empty}` and `fn segments(dir)`.
- Sequence numbers start at 1; `verify` of an empty directory is `Ok(Head { seq: 0, .. })`.
- Rules fixed here that the plan left open: a record with no verdict (a refreshed `stat`) does not close a finding; a snapshot copy of an already-closed finding lists its own `event_id` in `accepts` so it stays closed when older segments are gone; a finding record without an `event_id` is refused; an incomplete last line past the head is a crash artefact and is truncated at `open`, the same line at or before the head is a `Break`; `rebuild` renames the unverifiable segments to `*.broken` (never deleted by the daemon) and starts at a sequence number past both the log and the head file.
- Not covered: each rotation writes a snapshot of every path (about 5 MB at the 16 384-file cap) [G size, not measured].

### Task 5: File state, scan, path index, hasher

**Files:**
- Create: `crates/trueroot/src/fim/scan.rs`, `crates/trueroot/src/fim/hasher.rs`

**Interfaces:**
- Consumes: `Expanded`, `Content`, `Baseline::current`, `TokenBucket` (`crates/trueroot/src/token_bucket.rs:8-39`), `InodeKey`, `fsid::Mounts::inode_key_for` (`:111`).
- Produces:
  - `struct Meta { key: InodeKey, kind: Kind, mode: u32, uid: u32, gid: u32, size: u64, mtime_ns: i128, ctime_ns: i128 }`, `enum Kind { File, Dir, Symlink, Other }`
  - `fn lstat_meta(path: &Path) -> io::Result<Meta>`
  - `struct PathIndex` with `insert(key, path)`, `remove(key)`, `path_of(&self, key: InodeKey) -> Option<&Path>`, `resolve(&self, parent: InodeKey, leaf: &[u8]) -> Option<PathBuf>`, `rename(&mut self, old: InodeKey, new_parent: InodeKey, leaf: &[u8])`, `depth_below_root(&self, key) -> Option<u32>`
  - `enum HashOutcome { Hashed { sha256: String, meta: Meta }, SkippedBySize(Meta), InodeChanged(Meta), ChangedWhileHashing, Unreadable(String), Symlink { target: Vec<u8>, meta: Meta } }`
  - `fn sha256_stream(r: &mut impl Read, bucket: &mut TokenBucket, now: impl FnMut() -> Instant) -> io::Result<String>`
  - `fn hash_path(path: &Path, expect: Option<InodeKey>, max_bytes: u64, bucket: &mut TokenBucket) -> HashOutcome`: `open(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`, `fstat`, compare key, hash, `fstat` again, compare size/mtime/ctime, one retry
  - `fn set_idle_priority() -> io::Result<()>` (`sched_setscheduler(0, SCHED_IDLE, …)` and `ioprio_set` idle class through `libc::syscall`) [G: both reachable from the static musl build]
  - `struct ScanResult { changes: Vec<Observed>, index: PathIndex, files: u64, dirs: u64, too_deep: u64, unreadable: u64, skipped_by_size: u64 }`, `struct Observed { path: PathBuf, key: Option<InodeKey>, new: Option<(Meta, HashOutcome)>, set: usize }`
  - `fn scan(expanded: &Expanded, sets: &[WatchSet], baseline: &Baseline, max_bytes: u64, bucket: &mut TokenBucket, full_hash: &dyn Fn(&Path) -> bool) -> ScanResult`: hashes only entries whose (size, mtime, ctime, inode) differ from the baseline, plus everything `full_hash` selects (the ESP), plus paths in the baseline that no longer exist (`new: None`)

- [x] **Step 1: Write the failing tests** (tempdirs): `hasher_refuses_symlink_swap` (a watched file replaced by a symlink to a file outside the root: `Symlink { target }`; the outside target is a FIFO with no writer and the call returns within 1 s, so it was never opened); `hasher_detects_inode_swap` (`expect` is the old key: `InodeChanged`); `changed_while_hashing_retries_then_reports` (a reader wrapper that appends between the two `fstat`s); `size_cap_skips_hash_keeps_meta`; `fifo_is_not_blocked_on` (`O_NONBLOCK`: returns `Unreadable` or `Other` within 1 s); `rate_cap_is_honoured` (64 KiB at 16 KiB/s with a fake clock advances at least 3 s); `scan_hashes_only_changed_entries` (count opens through a test hook: 1 of 10); `scan_reports_deleted_baseline_paths`; `index_resolves_parent_plus_leaf`; `index_follows_rename_and_mkdir`; `too_deep_counts_dirs_below_walk_depth` (a directory at depth `DIR_WALK_DEPTH + 1` under a recursive root counts 1; the test uses the constant, never `4`).
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot fim::scan` and `fim::hasher`. Expected: compile error.
- [x] **Step 3: Implement.**
- [x] **Step 4: Run:** PASS. Gates.
- [x] **Step 5: Commit.** `feat(fim): scan, path index and the idle hasher (W3)`

The `set_idle_priority` [G] is checked in Task 12 step 3 (`status.json` `fim.hasher_idle == true` on every leg). **Stop condition:** `false` on any leg: stop, report the errno from the daemon log, do not ship a hasher at normal priority.

**Outcome (w3-build, Task 5).** `cargo test -p trueroot --lib -- fim::scan fim::hasher` 20 passed; gates green. Process note: the failing run of step 2 was observed for `scan.rs` only (compile errors for `PathIndex`, `ScanResult`, `state_of`, `Observed`); `hasher.rs` was written tests-and-code together before its module was declared, so its tests were never seen failing. Adjustments:
- **Depth definition (review item 2).** The sentence now sits beside the constant, `crates/trueroot-common/src/lib.rs` (`DIR_WALK_DEPTH`): a watched root is depth 0; the walk is one parent lookup plus `DIR_WALK_DEPTH - 1` more, so a file is captured only when its parent directory is at depth `DIR_WALK_DEPTH - 1` or less. `too_deep` therefore counts directories at depth `>= DIR_WALK_DEPTH` (4, 5, …), not `DIR_WALK_DEPTH + 1` as this step's text said: read with root = 0 that text left level-4 directories neither captured nor counted. `too_deep_counts_dirs_below_walk_depth` asserts 0 at `DIR_WALK_DEPTH - 1`, 1 at `DIR_WALK_DEPTH`, 2 at `DIR_WALK_DEPTH + 1`, using the constant only. This agrees with W1's `DirClass.depth` doc ("`DIR_WALK_DEPTH` levels below the directory are covered"). Task 13's walk must match it.
- `HashOutcome` has two more variants: `MetaOnly(Meta)` (directory, device, socket, FIFO, and a regular file in an `ignore`/`link_target` set) and `Gone`. `hash_path` does `lstat` first and opens only a regular file, so a device node or FIFO is never opened (opening `/dev/watchdog` has side effects); `O_NOFOLLOW | O_NONBLOCK` still guards the window between the two calls. `fifo_is_not_blocked_on` therefore expects `MetaOnly` with `Kind::Other`.
- `scan` takes `(watch: &WatchFile, homes)` instead of `sets: &[WatchSet]`: a deleted baseline path needs its set, and only the pattern match (`WatchFile::set_for`) can give it for a path that no longer exists.
- `Observed.grew_only` and `hasher::hash_prefix` implement `content = "append_only"`; `ScanResult.hashed` replaces the "count opens through a test hook".
- Directories the watch set names (and the parent of a singly-watched file) are scanned as objects: type, mode, uid, gid. Their times are not compared.
- `PathIndex` also has `add_root` and `key_of`; a leaf that is empty, `.`, `..`, or holds `/` or NUL does not resolve.
- The mount table behind `InodeKey` is cached process-wide in `hasher.rs` and re-read at each scan and on an unknown mount id (`fsid::statx` asks for too few fields to reuse).
- `set_idle_priority` succeeds in the unit test on the build host (Linux 7.3); the per-leg check stays with Task 12 step 3.

### Task 6: Judge, dedup, settle, transactions

**Files:**
- Create: `crates/trueroot/src/fim/judge.rs`, `crates/trueroot/src/fim/settle.rs`

**Interfaces:**
- Consumes: `Judge`, `Content`, `Record`, `FimVerdict`, `FimTruth`, `FimStrength`, `Tag` (`crates/trueroot-events/src/tag.rs`), `TagOrigin { tag, entity, .. }` (`:55-63`).
- Produces:
  - `enum TruthAnswer { Match(FimTruth), Mismatch(FimTruth), ConfigDiffers(FimTruth), Unknown, Unavailable(String) }`
  - `struct Writer { tags: Vec<Tag>, txn: Option<EntityId> }` with `fn pkg_only(&self) -> bool` (exactly `[Tag::PkgManager]`)
  - `struct Decision { verdict: FimVerdict, rule: Option<&'static str>, truth: Option<FimTruth>, weak_accept: bool, reason: String }`
  - `fn judge(set: &WatchSet, writer: Option<&Writer>, reconcile: bool, truth: &TruthAnswer) -> Decision` implementing the spec's ten rows in order; rule ids `fim.trust_channel`, `fim.unexpected_change`, `fim.truth_mismatch`, `fim.offline_change`; row 8 requires `truth.strength != Weak` (D9); `ConfigDiffers` under a `PKG_MANAGER`-only writer is row 6
  - `fn is_noop(prev: Option<&Record>, new: &FimState, deleted: bool) -> bool`
  - `fn is_repeat(open: &[&Record], path: &[u8], new: &FimState) -> bool` (one open finding per path and resulting state)
  - `struct Settler` with `fn observe(&mut self, key: InodeKey, op: u8, writer: Option<Writer>, now: Instant)`, `fn exit(&mut self, entity: &EntityId, now: Instant)`, `fn due(&mut self, now: Instant) -> Vec<Pending>`, `fn oldest_age(&self, now: Instant) -> Option<Duration>`, built by `Settler::new(settle: Duration, txn_max: Duration, cap: usize)`; `struct Pending { key: InodeKey, ops: Vec<u8>, writer: Option<Writer>, txn: Option<EntityId> }`; `observe` returns `Err(Overflow)` past `cap` (the caller marks the root dirty)

- [x] **Step 1: Write the failing tests.** `judge.rs`: one test per verdict row, named `row_1_record` … `row_10_untagged_unvouched`, each asserting verdict, rule id and `weak_accept`; plus `agent_plus_pkg_manager_is_a_finding` (row 3 beats row 4), `trust_channel_allows_pkg_only_writer`, `row_8_refuses_weak_truth`, `config_file_that_differs_is_generated_not_mismatch`, `every_decision_has_a_reason`, `identical_bytes_are_noop`, `same_finding_state_is_a_repeat`. `settle.rs`: `metadata_ops_settle_at_once` (`SETATTR` due at `now`); `content_waits_for_quiet` (not due at `settle - 1 ms`, due at `settle`); `overlapping_writers_hold_until_last_close` (two `OPEN_WRITE`, one `CLOSE_WRITE`: not due); `pkg_only_holds_until_exit`; `pkg_only_released_at_txn_max`; `non_pkg_writer_is_not_held`; `overflow_is_reported`.
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot fim::judge` and `fim::settle`. Expected: compile error.
- [x] **Step 3: Implement.**
- [x] **Step 4: Run:** PASS. Gates.
- [x] **Step 5: Commit.** `feat(fim): verdict table, dedup, settle and transactions (W3)`

**Outcome (w3-build, Task 6).** Process note: the tests were written first, but step 2's failing run was not observed: the implementation was written while the Task 5 gates held the build, before the modules were declared. Step 4 passes; gates green. Adjustments:
- `is_noop(prev, new: Option<&FimState>, deleted)` and `is_repeat(open, path, new: Option<&FimState>, deleted)`: a deleted path has no state, so `new` is optional and `is_repeat` takes `deleted`.
- `judge` takes a `baseline` set's truth answer as `Unknown` (such a set never consults truth), so row 8 cannot accept there.
- `Settler` also has `len`, `is_empty` and `restore(Pending, now)` (Task 8 replays the journal through it). `Pending.ops` holds the distinct operations in order of first appearance, not every operation, so a hot inode cannot grow it.
- Any operation restarts the quiet time of an inode that has content pending (a `SETATTR` between two writes waits with them).
- A held inode that a second writer, not a package manager alone, also touches loses its hold and is judged by that writer; a writer that carries tags is kept over one that carries none.
- **Review item 3: unmatched `OPEN_WRITE`. Verified by `unmatched_open_write_has_no_expiry`: the settler has no expiry for it.** An inode with more `OPEN_WRITE` than `CLOSE_WRITE` is never returned by `due`, at any age, and keeps one of the `cap` slots until a matching close arrives or the daemon restarts (`restore` does not carry the open count). `fim_txn_max_s` bounds only the package-manager hold, not this. Consequences if W1's `policy_hook` reports `OPEN_WRITE` before its deny decision: each denied write-open of a watched inode pins a slot for good; enough of them reach `Overflow`, which makes the caller mark the root dirty for a scan; a real later change to that inode is not judged from events until restart (the periodic scan still sees it). `oldest_age` exposes the stuck entry. Behaviour not changed, per the instruction. Options for the owner: (a) the kernel emits `OPEN_WRITE` only after the allow decision; (b) the kernel emits a cancelling op on deny; (c) the settler expires outstanding opens after a cap (`fim_txn_max_s` would do) and treats the inode as content-changed, which costs one hash and yields a no-op when nothing changed.

### Task 7: Truth sources

**Files:**
- Create: `crates/trueroot/src/fim/truth/{mod.rs,dpkg.rs,rpm.rs,nixos.rs}`, `crates/trueroot-vmtest/src/scenarios/fim.rs` (first scenario), test fixtures under `crates/trueroot/tests/fixtures/fim/`
- Modify: `crates/trueroot-vmtest/src/scenarios/mod.rs` (`all()` `:55-64`)

**Interfaces:**
- Consumes: `TruthAnswer`, `FimTruth`, `FimStrength`, `FimState`, `rusqlite` (already a dependency, `crates/trueroot/src/store.rs:43`).
- Produces:
  - `enum SourceState { Ok, Absent, Unavailable(String) }`
  - `trait TruthSource: Send { fn name(&self) -> &'static str; fn strength(&self) -> FimStrength; fn state(&self) -> SourceState; fn refresh(&mut self); fn lookup(&self, path: &Path, new: &FimState) -> TruthAnswer; fn db_paths(&self) -> Vec<PathBuf>; }`
  - `fn sources(root: &Path) -> Vec<Box<dyn TruthSource>>` (order: nixos, rpm, dpkg) and `fn ask(sources: &[Box<dyn TruthSource>], path: &Path, new: &FimState) -> TruthAnswer` (first non-`Unknown` answer; `Unavailable` only if a source that is not `Absent` is unavailable)
  - `dpkg::Dpkg` reads `<root>/var/lib/dpkg/info/*.md5sums` and `*.conffiles`; strength `Weak`; a conffile that differs is `ConfigDiffers`
  - `rpm::Rpm` reads the rpmdb SQLite file; strength `Strong`
  - `nixos::Generation` reads `<root>/run/current-system`; strength `Computed`; answers for `/etc` entries that are symlinks into `/etc/static` and for ESP files named by `boot.json`

Guesses this task rests on, all [G]: rpmdb is SQLite at `/usr/lib/sysimage/rpm/rpmdb.sqlite` or `/var/lib/rpm/rpmdb.sqlite` on fedora and alma9, with header blobs in table `Packages`; dpkg `md5sums` lines are `<32 hex><two spaces><path without leading slash>`; `/run/current-system/etc` and `/run/current-system/boot.json` exist on the NixOS leg.

- [x] **Step 1: Probe first (no product code).** Add scenario `fim_probe_host_facts` (all `LEGS` and `NIXOS`) that prints and asserts, per leg: rpm legs — which of the two rpmdb paths exists and that its first 16 bytes are `SQLite format 3\0`; dpkg legs — that some `/var/lib/dpkg/info/*.md5sums` exists and its first line matches the format above, and whether `*.conffiles` files exist; nixos — that `/run/current-system/etc` and `/run/current-system/boot.json` exist and that `/etc/static` resolves into the same store path; every leg — that `/proc/kallsyms` lists `security_file_release`, `security_sb_mount`, `security_move_mount` and that `/sys/kernel/tracing/available_filter_functions` (if readable) lists them. Run: `TRUEROOT_VM_TAG=w3probe nix develop -c cargo xtask vmtest --distro alma9 --scenario fim_probe_host_facts`, then `fedora`, `debian12`, `ubuntu2404`, `ubuntu2404-nolsm`; NixOS through the flake check. Expected: PASS on each. Copy one real `*.md5sums` and one rpmdb header blob's shape into the fixtures directory as test data (hand-made, no host data). **Stop conditions:** rpmdb is not SQLite on a leg → `Rpm::state()` is `Unavailable("rpmdb backend not sqlite")` on that leg and the owner is told (D10 fallback question); a `security_*` symbol missing on a leg → stop, Task 14 cannot attach there, report the leg and symbol; a NixOS path missing → stop, the `Computed` source has no basis.
- [x] **Step 2: Write the failing unit tests** against fixture roots: `dpkg_match_is_weak`, `dpkg_mismatch`, `dpkg_conffile_differs_is_config`, `dpkg_absent_without_info_dir`, `dpkg_unreadable_is_unavailable` (info dir mode 000 under a non-root test user; skip when root); `rpm_digest_match_is_strong`, `rpm_config_flag_is_config_differs`, `rpm_ghost_is_unknown`, `rpm_absent_without_db`, `rpm_corrupt_db_is_unavailable`; `nixos_etc_symlink_target_is_computed`, `nixos_absent_off_nixos`; `ask_prefers_first_knowing_source`; `absent_sources_do_not_make_unavailable`.
- [x] **Step 3: Run.** `nix develop -c cargo test -p trueroot fim::truth`. Expected: compile error.
- [x] **Step 4: Implement.** The rpm header blob layout (index entries, tags for file names, digests, flags) is from memory [G]: implement against the probe's fixture, and add `rpm_reads_real_db` to the probe scenario's rpm legs in step 5.
- [ ] **Step 5: Real-host check (runs in Task 12 step 3, once the CLI of Task 10 exists).** `fim_probe_host_facts` is extended there: on rpm legs `trueroot fim truth-check /usr/bin/rpm` (the hidden subcommand of Task 10, printing the `TruthAnswer` for the file's current hash) must print `Match … strong`; on dpkg legs the same for `/usr/bin/dpkg` with `Match … weak`; on nixos for `/etc/os-release` with `Match … computed`. **Stop condition:** anything but `Match` → stop; the reader is wrong, and rules 4 and 8 must not rest on it.
- [x] **Step 6: Gates, commit.** `feat(fim): truth sources for NixOS generations, rpm and dpkg (W3)`

**Outcome (w3-build, Task 7): step 1 done, steps 2–6 STOPPED.**

Step 1. `fim_probe_host_facts` (`crates/trueroot-vmtest/src/scenarios/fim.rs`) ran on every Lima leg with `TRUEROOT_VM_TAG=w3b1 nix develop -c cargo xtask vmtest --distro <leg> --scenario fim_probe_host_facts`: PASS on alma9, fedora, debian12, ubuntu2404, ubuntu2404-nolsm. NixOS: `nix build .#checks.x86_64-linux.vm -L --no-link` rc=0, `ok fim_probe_host_facts`, `vmtest nixos: 49 passed, 0 failed`; `/run/current-system/etc` and `boot.json` exist and `/etc/static` resolves to the same store path as the generation's `etc`.

| Leg | Kernel | Package database | `security_sb_mount` | `security_move_mount` | `security_file_release` | `security_file_free` | `__fput` | `ima_file_free` |
|---|---|---|---|---|---|---|---|---|
| alma9 | not printed by this run (el9; 5.14 per the review note) | `/var/lib/rpm/rpmdb.sqlite`, SQLite; `/usr/lib/sysimage/rpm/rpmdb.sqlite` absent | yes | yes | **no** | yes | yes | yes |
| fedora | 7.2.11-300.fc45 | both rpmdb paths present, SQLite | yes | yes | yes | yes | yes | yes |
| debian12 | 6.1.0-54-cloud-amd64 | 325 `*.md5sums`, 64 `*.conffiles`; line format as guessed | yes | yes | **no** | yes | yes | yes |
| ubuntu2404 | 6.8.0-147-generic | 664 `*.md5sums`, 117 `*.conffiles`; line format as guessed | yes | yes | **no** | yes | yes | yes |
| ubuntu2404-nolsm | 6.8.0-147-generic | same as ubuntu2404 | yes | yes | **no** | yes | yes | yes |
| nixos | 6.18.64 | `/run/current-system` generation | yes | yes | yes | yes | yes | yes |

"yes" means the exact name is in `/proc/kallsyms` and in `/sys/kernel/tracing/available_filter_functions` (readable on every leg), which is what a kprobe or fentry attach needs; no program was attached, so BTF-typed `fentry` attach and the LSM hook list (`file_release` as a `lsm/` program) are not proven by this. On every leg the two columns agreed.

- **Review item 1 confirmed.** `security_file_release` is missing on alma9, debian12 and both ubuntu2404 legs; only fedora has it. This step's stop condition ("a `security_*` symbol missing on a leg → stop, Task 14 cannot attach there") therefore fires for Task 14's `trueroot_frel` on four of the five Lima legs (not fedora, not NixOS). `security_file_free`, `__fput` and `ima_file_free` are present on all six legs. Task 14 is not redesigned here. Because of that, the scenario asserts `security_sb_mount`, `security_move_mount` and "at least one release candidate", and prints the rest: asserting `security_file_release` would fail the suite on four legs.
- rpmdb: SQLite on both rpm legs; alma9 has only the `/var/lib/rpm` path, so the reader must try both. The header blob shape was not probed (no SQLite reader in the vmtest crate): the layout stays [G].
- dpkg: both guesses hold.

Steps 2–6 stopped on a plan assumption that is false, found before any source was written:
- `TruthSource::lookup(&self, path, new: &FimState)` gives the source the SHA-256 the hasher computed. dpkg records MD5 only (`*.md5sums`; conffile digests in `/var/lib/dpkg/status` are MD5 too). So `dpkg_match_is_weak` and `dpkg_mismatch` cannot be decided from `FimState`: the source needs an MD5 of the file. That takes either a new dependency (`md-5`; the rulings approve only `sha2` and `yara-x`) or a hand-written MD5, and in both cases a second read of the file, outside the hasher's rate cap and its changed-while-hashing check, of content that may differ from what was hashed. Also, `*.md5sums` does not list conffiles at all, so "a conffile that differs is `ConfigDiffers`" needs the `Conffiles:` field of `/var/lib/dpkg/status`, which the task does not name.
- Owner decision needed: (a) approve `md-5` and have the hasher compute MD5 in the same pass as SHA-256 on dpkg legs (one read; `FimState` or `lookup` gains the digest); (b) a hand-written MD5 in the dpkg source; (c) dpkg answers only "known to a package / unknown" with no content check (then rows 4 and 5 never fire on dpkg legs, row 6 does).
- rpm and NixOS sources were not written either: Task 7 is one commit and one interface, and the stop rule says stop the task. Tasks 8–12 consume `TruthSource`/`ask` (Task 8: "everything from tasks 1–7") and were not started.

Also found by this step: `set_idle_priority` (Task 5) did not compile for `x86_64-unknown-linux-musl`, the dist target (`libc::sched_param` has four more fields there). Fixed in `crates/trueroot/src/fim/hasher.rs` with a zeroed struct, as its own commit; the host gates build glibc only and had not shown it.

**Outcome (w3-build, Task 7, resumed after the seventh round of rulings): steps 2, 3, 4 and 6 done; step 5 runs in Task 12 step 3 as planned.**

- Ruling 1 as built: `md-5` 0.10.6 (`MIT OR Apache-2.0`; `nix develop -c cargo deny check licenses` → `licenses ok`). `hasher::hash_path` takes `md5: bool` and `HashOutcome::Hashed` carries `md5: Option<String>` from the same read as the SHA-256 (`md5_is_computed_only_when_asked`); `scan` takes `want_md5: &dyn Fn(&Path) -> bool`. The MD5 is asked for only where `TruthSource::wants_md5(path)` is true, which is a path in a dpkg `*.md5sums`. It is never stored: not in `FimState`, the baseline or an event.
- Interface changes from the plan: `TruthSource::lookup(&self, path, new, md5: Option<&str>)` and `ask(sources, path, new, md5)`; new `TruthSource::wants_md5`, `truth::wants_md5`, `truth::states`; `SourceState::describe()`. `TruthAnswer` gains `Owned(FimTruth)`: a package owns the path and records no checksum that can be compared. `judge` treats it as row 6 under a package-manager-only writer and as nothing vouching otherwise (`owned_without_checksum_is_generated_never_a_match`). A dpkg conffile answers `Owned` (test `dpkg_conffile_is_owned_without_checksum`, which replaces the planned `dpkg_conffile_differs_is_config`); a conffile that some `*.md5sums` also lists answers `ConfigDiffers` when it differs.
- Fixtures are built in temp directories by the tests (the rpmdb needs code to write it); nothing was added under `crates/trueroot/tests/fixtures/fim/`.
- dpkg: every `*.md5sums` and `*.conffiles` is read into memory at `refresh` (path, 16-byte sum, package index). Memory on a large desktop is not measured. Paths are compared literally: on a merged-`/usr` host a package that lists `bin/x` does not answer for `/usr/bin/x`.
- rpm: nothing is loaded up front. A lookup queries the `Basenames` index table (`key`, `hnum`, `idx`) and reads the owning packages' header blobs from `Packages`. The index table's schema and the header blob layout are both from memory [G] and the unit fixture is built from the same memory, so only step 5 on fedora and alma9 proves them. File modes are not compared; a package whose digests are not SHA-256 answers `Owned`; an entry with no digest or `%ghost` answers `Unknown`. The database is opened read-only per lookup.
- NixOS: `/etc/<x>` → `/etc/static/<x>` for entries the generation links (and the store target for `direct-symlink` entries), `/etc/static` → the generation's `etc`, nothing for copied entries (`.mode` sidecar), real directories or paths below a linked directory. With no `/etc/static` (overlay `/etc`) nothing is answered for `/etc`. ESP: `boot.json`'s `kernel` and `initrd`, under the name `<store dir>-<file>.efi` in `EFI/nixos`, compared by SHA-256 of the store file. The ESP naming is [G] and has no real-host check (the NixOS test VM has no ESP); a wrong guess answers `Unknown`, never a match.

### Task 8: Worker, journal, decoder variant, daemon wiring (scan-only)

**Files:**
- Create: `crates/trueroot/src/fim/journal.rs`; fill `crates/trueroot/src/fim/mod.rs`
- Modify: `crates/trueroot/src/decode.rs` (`RawEvent` `:35-39`, kind match `:81`, start check `:97-99`), `crates/trueroot/src/entity.rs` (`observe` `:367`, `existing` `:655`, `lineage` `:541`), `crates/trueroot/src/pipeline.rs` (`start` `:59`, decoder loop `:73-89`), `crates/trueroot/src/daemon.rs` (`run` `:75`, `spawn_refresher` `:441-467`), `crates/trueroot/src/store.rs` (`is_telemetry` `:100-102`), `crates/trueroot/tests/decode_prop.rs` (`:206`)

**Interfaces:**
- Consumes: everything from tasks 1–7; `Pipeline::event_sender()` (`pipeline.rs:128-130`); `EntityCache`.
- Produces:
  - `RawEvent::FileChange(RawFileChange)`; `decode` accepts `KIND_FILE_CHANGE` of exactly 712 bytes and skips the `start_ns == 0` rejection when `op` is `CLOSE_WRITE` or `MOUNT`
  - `EntityCache::writer(&self, h: &EventHeader) -> (Process, User, Lineage)` (public wrapper over `existing`, `user`, `lineage`); `EntityCache::observe` returns nothing for `FileChange` — the pipeline routes it instead
  - `enum FimMsg { Change { raw: Box<RawFileChange>, writer: Option<(Process, User, Lineage)> }, Exit(EntityId), Lost(LossReason), Request, Shutdown }`
  - `enum LossReason { RingDrop, ChannelFull, Undecodable, Unresolved, HasherOverflow, ChangedWhileHashing, MountOver, WatchOverflow }` with `fn as_str`
  - `struct FimHandle { tx: SyncSender<FimMsg>, shared: Arc<FimShared> }` with `fn try_send(&self, m: FimMsg)` (a full channel increments `shared.lost[ChannelFull]` and sets `shared.dirty_all`; never blocks), `fn snapshot(&self) -> FimStatus`; `const FIM_QUEUE: usize = 16_384`
  - `fn spawn(cfg: &Config, events: Sender<Event>, capture: Capture) -> io::Result<FimHandle>`; `enum Capture { ScanOnly, Hooks }` (always `ScanOnly` until Task 14)
  - `Pipeline::start` gains a final parameter `fim: Option<FimHandle>`; the decoder thread sends `Change` for `FileChange` records, and `Exit(entity)` for every `RawEvent::Exit` whose `hdr.lineage.tags & tags::PKG_MANAGER != 0` [V field `TaskLineage.tags: u32`, `lib.rs:203-204`]
  - `journal::{Journal, DirtySet, Request}`: `Journal::append(&mut self, &Pending)`, `Journal::replay(dir) -> Vec<Pending>`, `Journal::compact(&mut self, still_pending: &[Pending])`; `DirtySet { all: bool, roots: BTreeSet<PathBuf> }` with `load(dir)`, `store(&self, dir)`; `Request { id: String, action: RequestAction }`, `enum RequestAction { Accept { event_ids: Vec<String> }, AcceptTxn { txn: String }, RebuildAfterBreak { finding: String }, Scan { set: Option<String> }, Apply }`
  - `struct FimStatus` (Task 9 serialises it): `state`, `capture`, counters, `lost: BTreeMap<String, u64>`, `oldest_settle_ms`, `hasher_bytes_per_s`, `hasher_idle`, `noop`, `watch_overflow`, `truth_errors`, `last_request: Option<RequestResult>`
  - `is_telemetry(e)`: `exec`, `exit`, or `file_change` whose `lineage.fim.verdict` is not a finding
  - Worker loop order at start: load watch set → open baseline (a break emits one `fim.baseline_broken` finding event and sets `baseline_ok = false`) → load dirty set and mark everything dirty → replay journal → set idle priority → first scan (first run or newly watched paths: `AdoptedInitial` records, or `AcceptedTruth` where a strong/computed source matches, and one `FimOp::Adopt` summary event carrying `FimAdopted`) → state `covered` in `Hooks` capture or `scan_only` in `ScanOnly`. Messages received during the scan are queued behind it. In `ScanOnly` a rescan runs every `fim_rescan_interval_s`. A write error under `fim_dir()` freezes the baseline (counter `state_write_errors`, coverage degraded), keeps emitting findings, and is retried on the next batch.
  - Alert mode: after emitting a finding with `fim_mode = "alert"`, create or touch `run_dir/fim/alert`.
  - Logging: first loss of each reason, then every 1024th.

- [x] **Step 1: Write the failing tests.** `decode.rs`: `file_change_decodes`, `file_change_wrong_length_is_rejected`, `close_write_with_zero_start_decodes`, `open_write_with_zero_start_is_rejected`. `decode_prop.rs`: drop `KIND_FILE_CHANGE` from `reserved_phase2_kinds_are_counted_as_unknown`. `store.rs`: `file_change_is_telemetry_unless_finding` (three events: accepted → true, finding → false, exec → true). `fim/mod.rs` (worker driven with a temp `state_dir`, a fake clock and an `mpsc` receiver in place of the pipeline): `first_run_adopts_once_with_one_summary` (10 files: exactly one event, `op = adopt`, `adopted.files = 10`; a second start emits none); `offline_change_is_a_reconcile_finding`; `newly_watched_path_is_adopted_not_a_finding`; `change_message_resolves_path_and_emits_one_event`; `unresolved_parent_marks_root_dirty`; `channel_full_marks_all_dirty_and_never_blocks` (queue of 1, two sends, the second returns immediately); `journal_survives_restart` (kill the worker between `observe` and settle; the restarted worker judges the pending record); `held_transaction_whose_root_is_gone_is_released_after_restart` (replayed pkg-only pending with no live root is due at once, judged with rule 7 or 4 by truth); `noop_emits_nothing_and_counts`; `repeat_finding_emits_nothing`; `redacted_set_emits_no_hash` (JSON of the event has no 64-hex run; the baseline record has one); `unwritable_state_dir_keeps_emitting` (make the dir read-only after start: findings still arrive, `state_write_errors > 0`, and writes resume after `chmod` back); `alert_mode_touches_alert_file`; `audit_mode_does_not`; `scan_only_rescans_on_interval`; `pkg_exit_is_forwarded_only_for_pkg_tagged` (pipeline test).
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot fim::` and `nix develop -c cargo test -p trueroot --test decode_prop`. Expected: compile errors, then the listed failures.
- [x] **Step 3: Implement.** `daemon::run` spawns the worker only when `fim_enabled`, passes the handle to `Pipeline::start`, sends `FimMsg::Lost(RingDrop)` when `DropCounters` shows `file_change` rising between heartbeats, and `FimMsg::Request` from the SIGHUP path beside `reload_pending()` (`daemon.rs:441-467`).
- [x] **Step 4: Run:** PASS. Gates.
- [x] **Step 5: Commit.** `feat(fim): worker thread, journal and decoder wiring in scan-only capture (W3)`

**Outcome (w3-build, Task 8): steps 1–5 done.** Gates: fmt, clippy, `cargo test --workspace` (701 passed) and `failure-table-check` all rc=0.

- Order of work: the decode, settle and journal tests were written first; the worker's tests were written after the worker compiled and passed on their first run. One was then checked by mutation (the journal flush at start removed → `what_was_seen_before_a_restart_keeps_its_writer` fails with `Reconcile` ≠ `CloseWrite`). The others have not been seen to fail.
- Test names differ from step 1's list. The worker's are in `fim/tests.rs`: `first_run_adopts_with_one_summary_and_a_restart_is_quiet` (also the interval rescan), `changes_while_stopped_are_findings_reported_once` (offline change, repeat), `a_changed_watch_set_adopts_what_it_newly_names`, `a_reported_change_settles_then_is_judged` (also noop), `a_new_file_is_found_by_its_directory_and_name`, `a_record_that_names_nothing_known_is_a_loss_and_a_scan`, `a_full_queue_never_blocks_and_is_counted`, `what_was_seen_before_a_restart_keeps_its_writer` (journal and released hold), `a_package_managers_change_waits_for_its_exit_and_names_it`, `a_redacted_set_keeps_the_hash_out_of_the_event`, `an_unwritable_state_directory_still_reports_and_writes_later`, `alert_mode_touches_the_alert_file_on_a_finding_only`, `audit_mode_touches_nothing`, plus broken baseline, scan request, invalid active file, mount/unknown op and the thread loop.
- Deviations from the interface block above:
  - The worker sends to a `SyncSender<Event>` (the pipeline's event sender is one). Because the worker needs that sender and the pipeline needs the worker's handle, start is two calls: `fim::channel(FIM_QUEUE)` gives the handle to `Pipeline::start(.., fim: Option<FimHandle>)`, then `fim::spawn(&handle, rx, cfg, pipeline.event_sender(), clock, capture)`. `FimHandle::shutdown` runs before `Pipeline::shutdown`.
  - `Worker` is a plain struct (`new`, `start`, `handle`, `tick`) under a thin thread loop, so tests pass their own `Instant`s. `Options { capture, root, built_ins, homes }` keeps host package databases out of the tests.
  - The journal stores, per inode, the settler's `Pending` plus the watched paths and the writer's `(Process, User, Lineage)`; `Journal::append(&Journalled)`, not `&Pending`. `journal.rs` also holds `DirtySet` and the request files (`requests/<id>.json`, `Request`/`RequestAction`/`RequestResult`) that Task 10's CLI writes; the worker already answers all five actions.
  - `scan::observe_one` (the body of `scan`'s loop) reads one path; `Settler::observe_anon` records a close or mount without touching the writer or the hold; `EntityCache::observe` returns `Option<Event>` and `EntityCache::writer(&hdr)` describes a file change's writer. `FimMsg::Change.writer` is boxed (clippy `large_enum_variant`).
  - After a restart every replayed hold is released (the exit was missed) and the journal is judged **before** the first scan, so those changes keep their writer instead of becoming `fim.offline_change`.
- Adoption rule as built: the baseline holds a reserved State record at the non-path key `trueroot:watch-set` with the SHA-256 of the active watch text. A path with no record is adopted when that digest is absent or differs (first run, changed set) and is a `fim.offline_change` finding when it matches. Records the new set no longer names are forgotten. The active watch file itself is not adopted after the first run. **Consequence, for `docs/limitations.md` in Task 12:** a file created inside a watched directory in the same stop in which the watch file is edited by hand is adopted, not reported; the edit of `active.toml` itself is the finding.
- Broken chain: one `fim.baseline_broken` finding per start, `baseline_ok = false`, nothing adopted, record-less paths counted in `held` until `RebuildAfterBreak` names that finding.
- Unwritable state directory: events are still sent (without `baseline_seq`), records wait in memory (cap 4096, oldest dropped) and are written first by the next batch; `state_write_errors` counts.
- Daemon: the worker runs only when `fim_enabled` and the pipeline started, always with `Capture::ScanOnly` until Task 14. SIGHUP sets a second flag (`FIM_HUP`) polled by the heartbeat loop, because the refresher thread that owns `HUP` is not always spawned; a request is therefore picked up within one heartbeat interval, not at once.
- Not verified here: the daemon wiring has no unit test (it is exercised by Task 12's VM scenarios); `fim.hasher_idle` on a real host; the hook path against real kernel records (Tasks 13–16).

### Task 9: Coverage, `status.json`, CLI text, bench classifier

**Files:**
- Modify: `crates/trueroot/src/coverage.rs` (`Snapshot` `:37-59`, `Last` `:62-70`, `tick` `:100-195`, `snapshot_from_status` `:287`), `crates/trueroot/src/status.rs` (`Status` `:186-213`), `crates/trueroot/src/cli/status.rs` (`render` `:134`, drops line `:170`), `crates/trueroot/src/cli/coverage.rs`, `crates/trueroot/src/daemon.rs` (heartbeat loop), `crates/trueroot-vmtest/src/bench/classify.rs` (`TABLE` `:24`), `crates/trueroot-vmtest/tests/bench_classify.rs`

**Interfaces:**
- Consumes: `FimHandle::snapshot`, `FimCoverage`.
- Produces: `Status.fim: Option<FimStatus>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`); `Snapshot.fim: Option<FimCoverage>`; `fn fim_degraded(f: &FimCoverage, watch_overflow: u64) -> bool` = `state == "reconciling" || state == "dirty" || !baseline_ok || watch_overflow > 0 || truth_sources.iter().any(|s| s.state.starts_with("unavailable"))`. `scan_only` alone is reported in `capture` and does not degrade (D12).

- [x] **Step 1: Write the failing tests.** `coverage.rs`: `fim_absent_when_disabled`; `fim_reconciling_is_degraded`; `fim_dirty_is_degraded`; `broken_baseline_is_degraded`; `unavailable_truth_source_is_degraded`; `absent_truth_source_is_not`; `scan_only_clean_is_not_degraded`; `state_change_emits_at_once`; `lost_events_rise_emits_at_once`; `head_is_in_every_fim_coverage_event`. `cli/status.rs`: `render_shows_fim_line_and_file_change_drop` (text contains `fim: ` with state, capture, open findings, and `file_change` in the drops line). `bench_classify.rs` already fails to compile once `Status` gains `fim` — that is its failing state.
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot coverage` and `nix develop -c cargo test -p trueroot-vmtest --test bench_classify`. Expected: failures as named.
- [x] **Step 3: Implement.** Add one `TABLE` line per `fim.*` leaf (losses: `fim.lost.*`, `fim.watch_overflow`, `fim.state_write_errors`; the rest per the file's existing classes) and extend the exhaustive destructuring.
- [x] **Step 4: Run:** PASS. Gates.
- [x] **Step 5: Commit.** `feat(fim): coverage.fim, status.json fim and the status text (W3)`

**Outcome (w3-build, Task 9): steps 1–5 done.** The tests failed to compile first (`no fim_coverage in coverage`, `Snapshot has no field named fim`, `Status has no field named fim`). Gates: all four rc=0, 715 tests passed.

- `Status.fim: Option<FimStatus>` is filled from `FimHandle::snapshot()` on every heartbeat and omitted while `fim_enabled` is false. `coverage::fim_coverage(&FimStatus)` makes the event's block; `lost_events` is the sum of `fim.lost.*`.
- `Snapshot` also carries `fim_watch_overflow` (the second argument of `fim_degraded`). An event is emitted at once when `fim.state`, `lost_events` or `baseline_ok` differs from the last emitted event; other FIM counters ride the interval.
- `trueroot status` prints `fim: disabled` or one line (state, capture, mode, open findings, watched counts, lost, backlog, `BASELINE BROKEN`), and the drops line now ends `, file_change N` (the `cli.rs` assertion on that line was updated). `trueroot coverage` prints a file-integrity block.
- Bench classifier: one line per `fim.*` leaf. Loss: the eight `fim.lost.<reason>`, `fim.watch_overflow`, `fim.state_write_errors`, `fim.truth_errors`. `fim.baseline_ok` is a loss flag while false. The rest are `Ignore`. With no `fim` in `status.json` nothing is flagged (`fim_losses_are_seen_by_delta`).


### Task 10: `trueroot fim` CLI and `explain`

**Files:**
- Create: `crates/trueroot/src/cli/fim.rs`
- Modify: `crates/trueroot/src/main.rs` (`Cmd` `:39-95`, dispatch `:176-206`), `crates/trueroot/src/cli/mod.rs`, `crates/trueroot/src/cli/explain.rs` (`render` `:43-150`)

**Interfaces:**
- Consumes: `watch::{parse, expand}`, `baseline::{verify, Baseline}`, `journal::Request`, exit codes in `cli/mod.rs` (`EXIT_MALFORMED_ID = 2`, `EXIT_NOT_RUNNING = 3`, `EXIT_NOT_FOUND = 4`, `EXIT_ERROR = 70`, `EXIT_PERMISSION = 77`).
- Produces: `Cmd::Fim { cmd: FimCmd }`, `enum FimCmd { Status { json: bool }, Findings { open: bool, exit_code: bool, json: bool }, Accept { event_ids: Vec<String>, txn: Option<String>, rebuild_baseline_after_break: Option<String> }, Check { file: PathBuf }, Apply { file: PathBuf }, Scan { set: Option<String> }, VerifyBaseline, #[command(hide = true)] TruthCheck { path: PathBuf } }`. clap rejects `accept` with none or more than one of the three forms. `findings --exit-code` exits 1 while a finding is open, 0 otherwise. `apply` validates, writes `fim_dir()/pending.toml` atomically, sends SIGHUP, waits for `fim.last_request`. The daemon promotes it to `active.toml`, adopts newly watched paths, and drops baseline tracking for unwatched ones without a finding.

- [x] **Step 1: Write the failing tests** (`cli/fim.rs`, temp state dirs, the daemon side driven through the Task 8 worker): `check_reports_first_error_and_exits_2`; `check_ok_exits_0`; `findings_exit_code_is_1_while_open`; `findings_open_filters_accepted`; `accept_named_events_closes_them`; `accept_is_all_or_nothing` (one valid id plus one unknown id: exit 4, no `Accept` record, the valid finding is still open; same for an id that is not a finding and one already accepted); `accept_txn_closes_only_that_txn`; `there_is_no_accept_all` (`trueroot fim accept --all` and `accept` with no arguments are clap errors); `rebuild_requires_the_break_finding_id`; `verify_baseline_exits_70_on_break`; `not_running_exits_3` (accept/scan/apply with no live pid in `status.json`); `explain_renders_file_change` (output names path, op, verdict, set, truth source and the writer chain; does not print "(not a policy match)").
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot cli::fim` and `cli::explain`. Expected: compile error.
- [x] **Step 3: Implement.**
- [x] **Step 4: Run:** PASS. Gates.
- [x] **Step 5: Commit.** `feat(cli): trueroot fim and explain for file_change (W3)`

**Outcome (w3-build, Task 10): steps 1–5 done.** Honest note on step 2: `cli/fim.rs` was written with its tests before it was a module, so the first run that compiled also passed. Two mutation checks stand in for the failing run: with the CLI's open-finding check disabled `accept_is_all_or_nothing` fails (exit 1, want 4), and without the file-change arm in `explain` `explain_renders_file_change` fails (`missing "  (not a finding)"`). Gates: all four rc=0, 728 tests passed.

- `trueroot fim status | findings | accept | check | apply | scan | verify-baseline`, and the hidden `truth-check <path>` (prints `match <source> <strength> [package]`, `mismatch …`, `config_differs …`, `owned …`, `unknown` or `unavailable: <why>`, then one `source <name> <state>` line each; exit 0 only on a match).
- Reading needs no daemon: `findings` and `verify-baseline` read the baseline directly (`Baseline::read`, `baseline::verify`). `findings` lists the open findings plus accepted ones whose path has not changed since; an accepted finding a later change replaced is in the event store only.
- `accept`, `apply` and `scan` write a request under `fim_dir()/requests`, send SIGHUP and wait up to 120 s for `fim.last_request` with the same id in `status.json`. A refusal by the daemon exits 1 with its reason. `accept` checks the ids against the open findings first (exit 4, nothing asked of the daemon); the daemon checks again.
- The uid recorded for an accept is `/proc/self/loginuid` when set (it survives `sudo`), else the real uid.
- `apply` removes `pending.toml` again when the request is not answered, so the file does not wait for whoever signals next.
- `there_is_no_accept_all` and `explain_renders_file_change` are in `tests/cli.rs` (they need the real binary: clap's errors, and the fixture store). `explain` prints a "File change" block (path, op, verdict, set, mode, truth, txn, baseline record, redaction) and, under Rule, `(not a finding)` for a clean change; a change found by a scan says its writer is unknown.
- Not unit-tested: `fim status` rendering against a live daemon, `signal_daemon` itself (SIGHUP and the wait), and `truth-check`. The Task 12 VM scenarios use all three.


### Task 11: Alert units (NixOS module)

**Files:**
- Modify: `nix/module.nix` (beside `trueroot-watchdog`, `:153-161`), `nix/tests/vm.nix` if the module needs an option enabled for the test

**Interfaces:**
- Produces: `systemd.paths.trueroot-fim-alert` (`PathChanged = <run_dir>/fim/alert`), `systemd.services.trueroot-fim-alert` (`Type = oneshot`, `ExecStart = trueroot fim findings --open --exit-code`). No unit ordering against the display manager (spec Open item 8).

- [x] **Step 1: Write the scenario first** in `scenarios/fim.rs`, registered for `NIXOS` only: `fim_alert_mode_fails_unit` (config `fim_mode = "alert"`, watch a temp file, stop the daemon, change the file, start: `systemctl is-failed trueroot-fim-alert.service` becomes `failed`; after `trueroot fim accept <event-id>` and `systemctl start trueroot-fim-alert.service` it is not failed) and `fim_audit_mode_fails_nothing` (same change with the default mode: the alert file does not exist, the unit never ran, the finding is in `fim findings --open`).
- [ ] **Step 2: Run.** `nix build .#checks.x86_64-linux.vm -L`. Expected: FAIL in `fim_alert_mode_fails_unit`, unit not found.
- [x] **Step 3: Implement** the two units.
- [ ] **Step 4: Run** again: PASS. `nix develop -c nix flake check` is not required beyond this check. Gates.
- [x] **Step 5: Commit.** `feat(nix): trueroot-fim-alert path and service units (W3)`

**Outcome (w3-build, Task 11): units and scenarios written; not run locally.** `nix/module.nix` has `trueroot-fim-alert.path` (`PathChanged = <run_dir>/fim/alert`, wanted by `paths.target`) and `trueroot-fim-alert.service` (oneshot, `trueroot fim findings --open --exit-code`), ordered against nothing. The two NixOS-only scenarios (`fim_audit_mode_fails_nothing`, `fim_alert_mode_fails_unit`) are in `scenarios/fim.rs` and were committed with Task 12, whose helpers they share. Under the owner's eighth-round rule (one local VM leg, CI runs the rest) the NixOS check was not built locally: steps 2 and 4 are CI's, and "the unit is not found" was never observed as a failing run. `nix-instantiate --parse nix/module.nix` passes.

### Task 12: Scan-only VM scenarios, failure-table rows, limitations

**Files:**
- Modify: `crates/trueroot-vmtest/src/scenarios/fim.rs`, every scenario config outside it (find with `rg -n "start_daemon" crates/trueroot-vmtest/src`), `docs/failure-table.md`, `docs/limitations.md`, `xtask/src/failure_table.rs` only if its expected summary string (`:216`) is computed from the real table

**Interfaces:**
- Consumes: `Ctx::{start_daemon, start_daemon_logged, wait_event, events_matching, trueroot_cli, status_json, wait_status}` (`crates/trueroot-vmtest/src/ctx.rs`), `DaemonGuard::{sigterm_and_wait, sigkill}`, `scenarios::coverage::coverage` (`coverage.rs:28`), the `policy::begin` pattern (`policy.rs:108`).
- Produces: `fim::begin(ctx, cfg, watch_toml) -> DaemonGuard` (writes `state_dir/fim/active.toml`, starts, waits until `status.json` `fim.state` leaves `reconciling`); `fim::is_file_change(e)`; `fim::fim_of(e) -> &Fim`.

Scenarios (all legs unless stated; every one runs with `capture = "scan_only"` because no FIM hooks exist yet):

| Scenario | Asserts |
|---|---|
| `fim_first_run_adopts_once` | One `adopt` summary event, no findings; restart: none |
| `fim_offline_change_reported_at_start` | Daemon stopped; a PAM file under a temp watch root, an `authorized_keys` stand-in and (legs with an ESP mounted) one ESP file changed; start: coverage reads `reconciling` first, then one `fim.offline_change` finding per file with `op = reconcile` and no `process`; restart: no repeat events |
| `fim_baseline_break_detected` | Flip one byte in the newest segment while stopped; start: `fim.baseline_broken` finding, `baseline_ok = false`, coverage `degraded`, no `adopt` event; `fim accept --rebuild-baseline-after-break <id>` restores `baseline_ok` |
| `fim_state_full_keeps_running` | `state_dir/fim` on a small tmpfs filled to 100 %; exec events still arrive, heartbeat advances, a new change still produces a finding event, coverage `degraded`; after freeing space the baseline head advances without a restart |
| `fim_scan_only_without_hooks` | `coverage.fim.capture == "scan_only"`; a change made while running is found by `trueroot fim scan` and by the interval rescan (`fim_rescan_interval_s = 2`) |

- [x] **Step 1: Write the five scenarios and register them** in `all()`.
- [x] **Step 2: Run one leg to see real failures.** `TRUEROOT_VM_TAG=w3scan nix develop -c cargo xtask vmtest --distro debian12 --scenario fim_offline_change_reported_at_start`. Expected before any fix: a failure on a FIM assertion, not a harness error. Fix what the run shows.
- [ ] **Step 3: Run all five on every leg**, plus `fim_probe_host_facts` extended with the `truth-check` assertions of Task 7 step 5, and assert in `fim_scan_only_without_hooks` that `status.json` `fim.hasher_idle == true` (the Task 5 [G]). Expected: PASS on `alma9`, `fedora`, `debian12`, `ubuntu2404`, `ubuntu2404-nolsm`, and through the flake check on NixOS.
- [x] **Step 4: Protect the existing scenarios.** Add `fim_enabled = false` to every config string outside `scenarios/fim.rs` (including the bench and soak config writers under `crates/trueroot-vmtest/src/`; owner item 6). Run `TRUEROOT_VM_TAG=w3all nix develop -c cargo xtask vmtest --distro ubuntu2404 --scenario all`. Expected: every scenario that passed on `main` passes.
- [x] **Step 5: Docs.** Add to `docs/failure-table.md` the three rows whose scenarios now exist (offline change, state directory full, baseline broken), worded as in the spec. Add a "File integrity" section to `docs/limitations.md`: first-run adoption is the one accept-what-is-there moment; dpkg hashes are a weak hint; untagged root rewriting the whole chain consistently is not detected; capture is `scan_only` until kernel capture lands; `/nix/store` content is left to `nix store verify`; no pacman or apk source. Run `nix develop -c cargo xtask failure-table-check`. Expected: PASS with three more tested rows.
- [x] **Step 6: Gates, commit.** `test(fim): scan-only scenarios and failure-table rows (W3)`

**Outcome (w3-build, Task 12): steps 1, 2, 4, 5, 6 done; step 3 on one leg only.** Local leg: `debian12`, `--scenario all`: 53 passed, 1 failed; after the fix below the failed scenario passed on the same leg. The other legs and NixOS are CI's (owner's eighth-round rule). Gates: all four rc=0, 728 tests, `failure table: 16 rows, 13 tested, 3 pending (W2, W5)`.

- **Found by the VM run:** `fim_scan_only_without_hooks` failed on `fim.hasher_idle == false`. musl's `sched_setscheduler()` is a stub that returns ENOSYS, and the release binary is musl; the unit tests are glibc and could not see it. `hasher::set_idle_priority` now makes the raw system call. This is the Task 5 [G].
- **Truth check (Task 7 step 5):** `fim_probe_host_facts` runs `trueroot fim truth-check`; on debian12 it printed `match dpkg weak dpkg`. The rpm and NixOS expectations (`match rpm strong`, `match nixos computed`) are untested until CI.
- `fim_offline_change_reported_at_start` hashes a 6 MiB ballast file at `fim_hash_bytes_per_s = 1 MiB`, so the start scan lasts seconds and the first coverage event can be asserted to read `reconciling`. The ESP file is used only where a vfat file system is mounted at `/boot/efi`, `/efi` or `/boot`.
- `fim_state_full_keeps_running` puts `state_dir/fim` on a 1 MiB tmpfs. To make the spec's "coverage degraded" true, the worker now reports `fim.state = "dirty"` while records wait to be written (`unwritten > 0`).
- `fim_scan_only_without_hooks` also drives `fim status`, `scan --set`, `findings --json`, `explain`, a refused and a successful `accept` against the real daemon.
- Step 4: the only place the VM test crate writes a daemon config is `Ctx::spawn_daemon`; it now puts `fim_enabled = false` in front of any config that does not name the key (`ctx::without_fim`). The bench and soak code write no config. `--scenario all` on debian12 passed every non-FIM scenario with it.
- `docs/limitations.md` has the "File integrity" section (including the hidden `truth-check` and the hand-edited `active.toml` adoption gap); `docs/failure-table.md` has the three rows.

---

### Task 13: Watch maps, the `fim_observe` body and worker wiring — after W1 Task 6

**After W1 task:** Task 6 (`feat(ebpf): inode hook surface with twins, lineage read first, fim_observe seam`). It creates `crates/trueroot-ebpf/src/fim.rs` with an empty `fim_observe(a: &HookArgs, l: Option<*mut TaskLineage>)` and calls it from `policy_hook` in every file program and twin. Rebase `w3-build` onto the branch that has it first. All `loader.rs` and `btf.rs` line numbers in the first version of this plan predate W1 Task 5; find things by name.

**Carried from review (changes that belong to tasks 1–12; the build agent has them directly):**
- *Task 7 probe:* `fim_probe_host_facts` also reports, per leg, whether `security_file_release`, `__fput` and `ima_file_free` are in `/proc/kallsyms` and in `available_filter_functions`, and whether kernel BTF has a `FUNC` for each. `security_file_release` exists in mainline only from 6.9 (read in `security/security.c` at v6.8 and v6.9; distro kernels not checked). Task 14 reads the table.
- *Task 5 depth:* one definition, written beside `DIR_WALK_DEPTH`: the watch root is depth 0; a directory is too deep when its depth is `>= DIR_WALK_DEPTH`, because the kernel then needs more than `DIR_WALK_DEPTH` lookups to reach the root from a file inside it. Whether the built `too_deep` count matches this is checked in Step 7 below.
- *Task 6 settler (rulings fourth round, item 4):* a write-open with no matching close is expired: the file is judged after the normal settle delay, the expiry is counted in status (`fim.open_expired`), and a unit test covers it. This task and Task 15 rely on it.

**Files:**
- Modify: `crates/trueroot-ebpf/src/fim.rs` (W1's stub), `crates/trueroot-ebpf/src/policy.rs` and `crates/trueroot-ebpf/src/hooks.rs` (only the places that build a `HookArgs`), `crates/trueroot-ebpf/src/maps.rs`, `crates/trueroot-ebpf/src/offsets.rs`, `crates/trueroot-common/src/lib.rs` (`maps::ALL`, `fim_flag`), `crates/trueroot-common/tests/layout.rs`, `crates/trueroot/src/loader.rs` (`write_config`, `Loaded`), `crates/trueroot/src/daemon.rs`, `crates/trueroot/src/fim/mod.rs`, `crates/trueroot/src/status.rs` and `crates/trueroot-vmtest/src/bench/classify.rs` (new counters), `crates/trueroot/tests/ebpf_object.rs`, `docs/spikes/verifier-counts.md`
- Create: `crates/trueroot/src/fim/maps.rs`

**Interfaces:**
- Consumes: W1's `HookArgs { hook, object, parent, parent2, dentry }`, `policy_hook`, `hook_bit` (`trueroot-common`); `reserve::<T>(drop_idx)` and `fill_header` (`crates/trueroot-ebpf/src/events.rs`), `config(idx)` (`maps.rs`), `rd::<T>(base, &OFF)` and `file_inode_key` (`offsets.rs`), the exe read and the leaf-name read in `policy.rs`; the `take(ebpf)` pattern of `kernel_maps.rs` and `policy_maps.rs`. Declare maps exactly as `OBJ_CLASS_A` is declared: do not write aya map code from memory.
- Produces:
  - `maps::FIM_INODE = "FIM_INODE"`, `maps::FIM_DIR = "FIM_DIR"` in `maps::ALL`; `static FIM_INODE: HashMap<InodeKey, FimWatch, 16384>`, `static FIM_DIR: HashMap<InodeKey, FimWatch, 4096>`; `fim_flag::NEW_SIDE: u8 = 4` (the hit was on the new name's side of a rename or link).
  - `HookArgs` gains four fields, zero at every existing construction site in this task and filled in Task 15: `new_dentry: u64` (rename and link: the dentry of the new name), `fmode_write: bool` (`file_open`: `f_mode & FMODE_WRITE`), `attr_mask: u32`, `attr: [u32; 3]` (setattr: `ia_valid`, then mode, uid, gid). The entry point reads them, not `fim_observe`, so only the program that owns an argument reads its offsets (rulings deviation 12).
  - `#[inline(always)] pub fn inode_key(inode: u64) -> Option<InodeKey>` in `offsets.rs` (`None` for a null pointer).
  - `fim_observe(a: &HookArgs, l: Option<*mut TaskLineage>)` keeps W1's signature. Body: return when `config(config_idx::FIM_ENABLED) == 0`; map `a.hook` to a `fim_op` (table in Task 15; `FILE_OPEN` without `fmode_write` returns); call `fim_emit`.
  - `#[inline(always)] pub fn fim_emit(op: u8, object: Option<InodeKey>, dentry: u64, new_dentry: u64, attr_mask: u32, attr: [u32; 3], l: Option<*mut TaskLineage>)`, also called by the W3-owned programs of Task 14. Lookup order, first hit wins:
    1. `FIM_INODE[object]` when `object` is `Some` → `INODE_HIT`.
    2. Rename only: `FIM_INODE[inode of new_dentry]` when that dentry is positive (the file about to be replaced) → `INODE_HIT | NEW_SIDE`.
    3. Directory walk from `dentry.d_parent`: `FIM_DIR` at the direct parent (any flags), then up to `DIR_WALK_DEPTH - 1` further `d_parent` steps accepting only `RECURSIVE`, stopping when `d_parent == self` → `DIR_HIT`.
    4. Rename and link: the same walk from `new_dentry.d_parent` → `DIR_HIT | NEW_SIDE`.
    On a hit it reserves one `RawFileChange` with `drop_idx::FILE_CHANGE`. `object` is zero when the hook has no inode yet (see [G] 4). It returns nothing.
  - `fim::maps::FimMaps` (userspace): `fn take(ebpf: &mut Ebpf) -> io::Result<Self>`, `fn sync_roots(&mut self, expanded: &Expanded) -> SyncStats`, `fn sync(&mut self, expanded: &Expanded, index: &PathIndex) -> SyncStats` (adds before removes), `fn add_inode(&mut self, key: InodeKey, w: FimWatch) -> Result<(), WatchOverflow>`, `fn set_enabled(&mut self, on: bool) -> io::Result<()>`; all behind a map trait so unit tests use a fake.
  - `write_config` writes `CONFIG[FIM_ENABLED] = 0` at load, always. The worker turns it on (below). `Loaded` hands the worker a `FimMaps`.
  - `fim::spawn` gains a parameter `maps: Option<FimMaps>` (`None` when the object could not be loaded; the worker then never expects records).
  - Worker order at start, replacing Task 8's "first scan" line: load watch set → open baseline → dirty set → journal → `sync_roots` (every `Expanded.dirs` entry and every singly-watched file) → `set_enabled(true)` → first scan → `sync` with the scan's index. Records that arrive during the scan are queued behind it, as before. `set_enabled(true)` is called only when `fim_enabled` and `sync_roots` wrote at least the roots; a failure leaves it 0, is logged and counted in `fim.lost.watch_overflow`.
  - Worker handling of a `Change`, added to Task 8's:
    - *Create family (`CREATE`, `MKDIR`, `SYMLINK`, `LINK`, and `RENAME` with `NEW_SIDE`):* the path is `parent path + name` (or `new_parent + new_name`); the worker `lstat`s it and uses that key for the settler, never the record's zero `object`. It then calls `add_inode`; a full map is `LossReason::WatchOverflow`, counted, named in status, and degrades coverage.
    - *`MKDIR` under a recursive root:* the new directory goes into the `PathIndex` from the record and is scanned once.
    - *`ENTRIES` filter:* a `DIR_HIT` on a directory whose watch has `ENTRIES` and not `RECURSIVE` is kept only if the leaf name (or new leaf name) is a watched name in that directory; otherwise it is dropped and counted in `fim.entries_discarded`.
    - *Too-deep directories:* in every capture mode, directories the scan counted as `too_deep` are rescanned every `fim_rescan_interval_s`.
  - `status.json` `fim` gains `entries_discarded` and `open_expired` (the latter if Task 6 has not already added it); each gets a line in the bench classifier `TABLE`, as Task 9 did for the others.

[G] this task rests on: (1) a BPF hash map of these sizes and an in-place update from userspace behave as `OBJ_CLASS_*` does; (2) the body, with up to two bounded `d_parent` walks, passes the verifier inside every W1 file program and twin, including on alma9's 5.14; (3) `d_parent` of a filesystem root points to itself; (4) at `inode_create`, `inode_mknod`, `inode_mkdir` and `inode_symlink` the dentry is negative, so `object` is zero (from memory); (5) which dentry and directories W1's entry points put in `dentry`, `object`, `parent`, `parent2` for `inode_rename` and `inode_link`.

- [x] **Step 1: Read W1's entry points before writing anything.** `rg -n "HookArgs \{" crates/trueroot-ebpf/src`. Write into the commit body, per hook, what `object`, `parent`, `parent2` and `dentry` hold. **Stop condition:** for `inode_rename` or `inode_link`, `dentry` is not the existing (old) name's dentry, or W1 landed no call to `fim_observe` in `policy_hook` → stop and report; the lookup order above assumes both.
- [x] **Step 2: Write the failing tests.**
  - `ebpf_object.rs`: extend `object_declares_every_contract_map` through `maps::ALL`; add `every_file_hook_program_references_fim_maps`: for each program and twin named by `OPTIONAL_LSM` (hooks and `twins`), plus `trueroot_fopen` and `trueroot_fopenf`, the program's relocations include `FIM_INODE` and `FIM_DIR` (the relocation walk `every_optional_offset_read_is_in_a_group_that_requires_it` uses). The list is taken from the loader's tables, not typed out.
  - `layout.rs`: `fim_flag::NEW_SIDE == 4`.
  - `loader.rs`: `fim_enabled_slot_is_zero_at_load`.
  - `fim/maps.rs` against the fake: `sync_adds_before_removes`, `map_full_is_watch_overflow`, `sync_roots_writes_dirs_and_single_files_only`.
  - `fim/mod.rs` (worker with a fake `FimMaps` that records call order): `worker_populates_roots_and_enables_before_scan`; `enable_is_skipped_when_roots_do_not_fit`; `create_record_is_resolved_by_parent_and_name` (a `CREATE` with `object` zero: the settler key is the `lstat` key, and two creates in one directory are two pending entries); `create_adds_inode_to_map`; `map_full_counts_watch_overflow_and_degrades`; `mkdir_is_indexed_and_scanned_once`; `entries_filter_keeps_watched_leaf_and_counts_the_rest` (three records in an `ENTRIES` directory, one watched name: one event, `entries_discarded == 2`); `too_deep_dirs_are_rescanned_in_hooks_capture`.
- [x] **Step 3: Run.** `nix develop -c cargo test -p trueroot --test ebpf_object`, `nix develop -c cargo test -p trueroot fim::`, `nix develop -c cargo test -p trueroot loader`, `nix develop -c cargo test -p trueroot-common --test layout`. Expected: FAIL — `FIM_INODE` not declared in the object; `FimMaps` and `NEW_SIDE` not found.
- [x] **Step 4: Implement.** The walk's loop bound is written as `DIR_WALK_DEPTH` and nothing else; no literal `4`. If the three shared offsets are still `Need::Optional` on the rebased branch, mark them `Core` (W1 Task 5 already did on `w1-build`).
- [x] **Step 5: Run** the four commands of Step 3. Expected: PASS, including `every_optional_offset_read_is_in_a_group_that_requires_it`.
- [x] **Step 6: Real-kernel check of the verifier [G 2].** The body is live in every W1 program through W1's call site, so this run verifies it. `TRUEROOT_VM_TAG=w3obs nix develop -c cargo xtask vmtest --distro alma9,fedora,debian12,ubuntu2404,ubuntu2404-nolsm --scenario all`, and `nix build .#checks.x86_64-linux.vm -L`. Expected: every scenario that passed before this task passes; `status.json` `hooks_failed` has no entry that `docs/spikes/w1-hooks.md` does not already list for that leg. Read each leg's `verifier <hook>` log lines and append them to `docs/spikes/verifier-counts.md` (alma9 prints `n/a`: 5.14 has no verified-instruction count, so there it is pass or fail only). **Stop condition:** a program is rejected on a leg that accepted it before → stop; do not lower `DIR_WALK_DEPTH` alone (it is shared with W1); report the verifier log and the leg (see "Open for the owner", item 5).
- [x] **Step 7: Real-kernel check of depth and create [G 3, 4, and the carried depth definition].** Add scenario `fim_depth_boundary` (all legs): under a recursive root, create one file in a directory at each depth 0 … `DIR_WALK_DEPTH + 1`. Expected: a `file_change` with `op = create` for every directory depth `< DIR_WALK_DEPTH`; none within `fim_settle_ms + 5 s` for deeper ones; `coverage.fim.too_deep` equals the number of directories at depth `>= DIR_WALK_DEPTH`; each deeper file is found by `trueroot fim scan`. The scenario also prints the raw `object` of one `CREATE` record from the daemon's debug log. Run: `TRUEROOT_VM_TAG=w3depth nix develop -c cargo xtask vmtest --distro alma9,ubuntu2404-nolsm --scenario fim_depth_boundary`. **Stop conditions:** the kernel captures a different set of depths than the definition says, or `too_deep` differs from it → stop; fix whichever of the walk bound or the Task 5 count is off by one, and say which in the commit. A `CREATE` with a non-zero `object` is not a stop (the worker resolves by name either way); record it.
- [x] **Step 8: Gates, commit.** `feat(ebpf): FIM watch maps, fim_observe body and worker map upkeep (W3)`
- As built (deviations from the interfaces above):
  - `HookArgs` gained only `attr_mask` and `attr`. W1's `other` already is the new name's dentry (rename) or the existing name's (link), and W1's `write` already is `f_mode & FMODE_WRITE`, so `new_dentry` and `fmode_write` were not added. W1's `parent` and `parent2` were never read and are removed: the record's parent keys are read from the dentries' `d_parent`, and the 32 bytes of stack were needed (below). `inode_key` already existed in `offsets.rs`.
  - `fim_observe(a: &HookArgs)` drops W1's lineage parameter and is called before the lineage read; `fim_emit(a: &HookArgs, op: u8)` takes the `HookArgs` rather than seven scalars (Task 14's programs build one). The record looks the lineage up itself.
  - Verifier [G 2]: the body is four BPF-to-BPF calls (`fim_observe`, `inode_hits`, `walk`, `fim_record`), not inlined, and the record is cleared with one `bpf_probe_read_kernel` from a `.rodata` zero block, not `events::reserve`'s `memset`. Each build tried and why it failed is in `docs/spikes/verifier-counts.md` (W3 Task 13). debian12 `file_open` is 430,294 of 1,000,000, against 217,283 before.
  - Step 6 under the owner's CI ruling (2026-12-02): locally debian12 and alma9 with the changed scenarios; the full five-leg `--scenario all` is CI's run on the push. No program was rejected on either local leg, and both ran at tier T2.
  - Step 7: `fim_depth_boundary` passes on debian12 and alma9: `create` events for depths 0–3, none for 4 and 5, `too_deep == 2`, and `fim scan` finds the two deep files. The raw `object` of a `CREATE` record is not printed (not done).
  - FimMaps: `take` takes the `PinLayout` (`CONFIG` is owned by the policy maps and reopened from its pin). The relocation test is `every_file_hook_program_references_fim_maps` in `loader.rs` (it needs the loader's tables) and follows calls into `.text`; it covers 30 programs.
  - Worker: `watch_overflow` is cumulative. `MKDIR` enumerates up to 1,024 entries of the new directory, without a writer. When `too_deep > 0` the interval rescan is the whole scan, in every capture mode. `fim_scan_only_without_hooks` writes through descriptors opened before the daemon starts, so no hook can see the writes.

### Task 14: Loader group `fim`: close and mount observers

**Decided:** rulings seventh round, item 2: the fallback chain `security_file_release`, else `security_file_free`, else `__fput`, after a per-leg verify/fire probe. Independent of Task 15; either may land first.

**After W1 task:** Task 5 (twins and `TestSwitches` in `loader.rs`) and Task 6.

**Files:**
- Modify: `crates/trueroot-ebpf/src/main.rs`, `crates/trueroot-ebpf/src/fim.rs`, `crates/trueroot-ebpf/src/offsets.rs`, `crates/trueroot/src/btf.rs` (`OFFSETS`), `crates/trueroot/src/loader.rs` (hook groups, attach loop, `Loaded`, `TEST_REJECT_HOOKS`, the test chains that list every group), `crates/trueroot/tests/ebpf_object.rs`, `crates/trueroot-vmtest/src/main.rs` (helper ops), `crates/trueroot-vmtest/src/scenarios/fim.rs`

**Interfaces:**
- Consumes: `#[fentry(function = "…")]` with `FEntryContext` and `ctx.arg(n)` exactly as `trueroot_fopenf` uses them; `Hook { name, program, attach, test_reject }`, `Attach::FEntry`; `fim_emit` (Task 13); the probe table.
- Produces:
  - **Close observer.** One program body, `fim::on_close(file: u64)`: returns unless `f_mode & FMODE_WRITE`, takes the key from the file's dentry (a null dentry returns), calls `fim_emit(CLOSE_WRITE, …)`. It is attached to the function the owner's decision names for each leg. If the decision is "first available of several", the group lists one `Hook` per candidate function, in order, each with its own 15-byte program name (`trueroot_frel`, `trueroot_fput`, `trueroot_imaf`); the loader attaches the first that loads and does not list the later ones as failed. The hook's `name` is the kernel function name.
  - `trueroot_sbmnt` on `security_sb_mount`, `trueroot_mvmnt` on `security_move_mount`, hook names `security_sb_mount` and `security_move_mount`. Each takes the mountpoint dentry from its `struct path` argument and runs `fim_emit(MOUNT, …)`, so a mount on a watched directory, on a watched file, or anywhere inside a recursive root within the walk bound emits.
  - `const FIM: &[Hook]`, attached at every tier that has fentry (T2, T1, T0); a failure is listed in `hooks_failed` and does not change the tier.
  - `OFF_PATH_DENTRY` (`path.dentry`, `Need::Core`).
  - `Loaded.close_observer: Option<&'static str>` (the function attached, or `None`); `status.json` `fim.close_observer` carries it.
  - A new always-rejected fentry program `test_reject_fentry` (an empty `loop {}`, as `test_verifier_reject` is for LSM; the two existing reject programs are LSM and BTF-tracepoint types and cannot stand in for an fentry hook). `--test-reject-program <close observer hook name>` swaps it in; that name is added to `TEST_REJECT_HOOKS` and to `test_reject_swaps_only_the_named_hook`.
  - `trueroot-vmtest helper fim-op mount-legacy <dir>` (`mount(2)` of a tmpfs) and `mount-new <dir>` (`fsopen`/`fsconfig`/`fsmount`/`move_mount`), raw `libc` syscalls; exit 3 when the kernel returns `ENOSYS`.

[G]: `security_sb_mount(const char *dev_name, const struct path *path, const char *type, unsigned long flags, void *data)`; `security_move_mount(const struct path *from, const struct path *to)`; the chosen close function takes `struct file *` as argument 0; all are fentry-attachable on the legs the probe table says; aya loads one fentry program against a function name given at load time, so one reject program serves any hook.

- [x] **Step 1: Write the failing tests.** `ebpf_object.rs`: `object_has_the_fim_programs`. `loader.rs` (fake attach): `fim_group_attaches_at_t2_t1_and_t0`; `fim_hook_failure_keeps_tier_and_lists_hook`; `close_observer_is_the_first_candidate_that_attaches` (only if the decision has candidates); `close_observer_none_when_all_fail`; add `FIM` to every test chain that lists all groups (`rg -n "chain\(AUDIT\)" crates/trueroot/src/loader.rs`).
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot loader` and `nix develop -c cargo test -p trueroot --test ebpf_object`. Expected: FAIL, programs missing.
- [x] **Step 3: Implement.**
- [x] **Step 4: Run** both commands. Expected: PASS.
- [x] **Step 5: Real-kernel check [G].** Add scenario `fim_owned_hooks_attach` (all legs). It asserts:
  - `hooks_attached` contains `security_sb_mount`, `security_move_mount` and the close function the decision names for this leg; `fim.close_observer` equals it.
  - After `sh -c 'echo x >> <watched file>'`: exactly one `file_change` for that path within `fim_settle_ms + 5 s`, whose `file.hash.sha256` is the new content's. Before Task 15 it has no `process` (the only record is the close); after Task 15 it names the shell. The scenario accepts either and prints which.
  - `helper fim-op mount-legacy <watched dir>` raises `fim.lost.mount_over` by at least 1; after unmounting, `helper fim-op mount-new <watched dir>` raises it again (exit 3 is reported as `not_run`, not a failure); the same for a mount on a subdirectory one level below a recursive root.
  - A tmpfs mounted on a directory **before** the daemon starts, watched recursively: creating a file inside yields one `file_change` (the mounted filesystem is keyed by its own root; Task 13 [G 3]).
  Also change `fim_scan_only_without_hooks` to start with `--test-reject-program <close observer hook name>`, so one scenario still runs with no close observer. Run: `TRUEROOT_VM_TAG=w3hook nix develop -c cargo xtask vmtest --distro alma9,fedora,debian12,ubuntu2404,ubuntu2404-nolsm --scenario fim_owned_hooks_attach`, then the same with `--scenario fim_scan_only_without_hooks`, then `nix build .#checks.x86_64-linux.vm -L`. Expected: PASS on every leg. **Stop conditions:** a hook the probe table says is attachable is in `hooks_failed`, or is attached and one of its assertions sees nothing → stop; the prototype guess is wrong there; report leg and hook, do not try a second argument layout blind. Verifier rejection of a W3-owned program → stop, report the log.
- [x] **Step 6:** Append the three programs' `verifier` lines per leg to `docs/spikes/verifier-counts.md`. If Task 15 has already landed, do Task 15 Step 6 (the capture rule) now.
- [x] **Step 7: Gates, commit.** `feat(loader): fim hook group with close and mount observers (W3)`
- As built (deviations from the interfaces above):
  - Close observer per the seventh-round ruling, item 2: `CLOSE_OBSERVERS` lists `security_file_release` (`trueroot_frel`), `security_file_free` (`trueroot_ffree`), `__fput` (`trueroot_fput`); `ima_file_free` is not a candidate. The first that loads and attaches wins and later ones are not tried; earlier misses are logged at INFO, not listed as failed. All failing lists each in `hooks_failed` with "no close observer: file changes are found by the rescan (tier unchanged)". The body is `fim::on_close`; the mount body is `fim::on_mount`; both build their own `HookArgs` (`hook: 0`) for `fim_emit`. For `MOUNT`, `inode_hits` also looks the mountpoint up in `FIM_DIR` (a mount on a watched directory is a depth-0 `DIR_HIT`).
  - The group attaches only when `fim_enabled`, at T2, T1 and T0. `--test-reject-program close_observer` (`CLOSE_OBSERVER_REJECT`) swaps `test_reject_fentry` into every candidate; each candidate's own function name also works.
  - `fim::Options::host(capture, close_observer)` carries `close_observer` to `status.json`; capture stays `scan_only` until Task 15.
  - Probe: scenario `fim_close_observer_probe` loads, attaches and triggers each candidate itself and reads its run count (`BPF_ENABLE_STATS`). debian12 and alma9: `security_file_release` absent; `security_file_free`, `__fput`, both mount hooks verify and fire; `security_file_free` is attached. Counts in `docs/spikes/verifier-counts.md`. The other legs are CI's (owner's CI ruling, 2026-12-02).
  - Step 5 "a tmpfs mounted before the start, watched recursively": the mountpoint is named as a recursive root of its own, as `/boot/efi` would be. A filesystem mounted below a recursive root that is not itself named is not reached by the walk (it stops at the mounted root, `d_parent == self`), so its changes are found by the rescan only. Seen on debian12 in the first run; not fixed here.
  - Found by the VM run: after a mount over a watched root, the rescan it causes sees the mounted tree and re-keys `FIM_DIR` to it; nothing observes the unmount, so afterwards nothing under that root is captured until the next scan (`capture after unmount: false` on debian12 and alma9; `true` for a mount one level below the root). The scenario prints this and runs `trueroot fim scan` after each unmount before the next mount. Not fixed here: open for the owner.
  - `security_file_free` runs late in `__fput` (after the dentry and mount references are dropped on older kernels, concluded from memory of `fs/file_table.c`, not read for 5.14 or 6.1): `on_close` reads `f_mode` and `f_path.dentry` there. It verified and produced correct hashes on both legs; the read-after-release risk is unverified.

### Task 15: Fill the hook arguments for `fim_observe`; the capture rule — after Task 13

**After W1 task:** Task 6. What W1 provides (W1 plan, Task 6): each file program and twin reads the lineage, then calls `fim_observe`, then does its untagged return, class lookup and rules. So `fim_observe` runs **before** W1 decides, and a twin runs before any LSM decides: FIM can record an operation that is then denied. W1's order is not changed (rulings fourth round, item 4). A denied metadata operation settles to `noop`; a denied or failed write-open is closed by the settler's expiry (Task 6, carried note in Task 13). This task does not need W1 Task 7: it reads `f_mode` itself where W1 has not.

**Files:**
- Modify: `crates/trueroot-ebpf/src/hooks.rs`, `crates/trueroot-ebpf/src/policy.rs` (`policy_file_open`'s `HookArgs`), `crates/trueroot-ebpf/src/offsets.rs`, `crates/trueroot/src/btf.rs` (`OFFSETS`, `LSM_ARGS`), `crates/trueroot/src/loader.rs` (each affected group's `requires`; the capture rule in `Loaded`), `crates/trueroot/src/fim/mod.rs`, `crates/trueroot/tests/ebpf_object.rs`, `docs/spikes/verifier-counts.md`

**Interfaces:**
- Consumes: Task 13; W1's `LSM_ARGS` / `ArgSel` and per-hook argument globals; W1's `OptionalLsm { requires, hooks, twins }`.
- Produces:
  - Op mapping in `fim_observe`: `FILE_OPEN` with `fmode_write` → `OPEN_WRITE`; `INODE_CREATE`, `INODE_MKNOD` → `CREATE`; `INODE_MKDIR` → `MKDIR`; `INODE_SYMLINK` → `SYMLINK`; `INODE_UNLINK` → `UNLINK`; `INODE_RMDIR` → `RMDIR`; `INODE_LINK` → `LINK` (with `new_parent`, `new_name`); `INODE_RENAME` → `RENAME` (with `new_parent`, `new_name`); `INODE_SETATTR` with `ATTR_SIZE` in the mask → `TRUNCATE`, otherwise `SETATTR` with mask, mode, uid, gid; `INODE_SETXATTR` → `SETXATTR`; `INODE_REMOVEXATTR` → `REMOVEXATTR`.
  - Argument globals in `LSM_ARGS`: `ARG_INODE_RENAME_NEW_DENTRY` and `ARG_INODE_LINK_NEW_DENTRY` (`NthOfStruct("dentry", 1)`), `ARG_INODE_SETATTR_ATTR` (`NthOfStruct("iattr", 0)`). Offsets `OFF_IATTR_VALID`, `OFF_IATTR_MODE`, `OFF_IATTR_UID`, `OFF_IATTR_GID` (`Need::Optional`). Each new global is added to the `requires` of the one group whose programs read it (`inode_rename`, `inode_link`, `inode_setattr`), which covers that group's twin.
  - The rename, link and setattr entry points (LSM and twin) fill `new_dentry`, `attr_mask` and `attr`; `policy_file_open` fills `fmode_write` from `OFF_FILE_MODE`. `ia_mode` is read as 16 bits. Mode, uid and gid are each zeroed unless `ATTR_MODE`, `ATTR_UID`, `ATTR_GID` is set in `ia_valid` (the kernel leaves the others uninitialised) [G].
  - **Capture rule** (Step 6): `Capture::Hooks` iff the close observer is attached (or the owner's decision in item 1 says a leg runs without one), and `file_open` and each of the eleven `inode_*` hooks has its LSM program or its twin attached. Otherwise `ScanOnly`: the interval rescan keeps running, and records that still arrive are processed as usual but nothing relies on them.

[G]: `struct iattr` has members named `ia_valid`, `ia_mode`, `ia_uid`, `ia_gid` on every leg, reachable by the offset resolver although `ia_uid`/`ia_gid` sit in an anonymous union on 6.x; `ia_mode` is 16 bits; the second `struct dentry *` parameter of `inode_rename` and `inode_link` is the new name on every leg.

- [x] **Step 1: Write the failing tests.** `btf.rs`: `iattr_offsets_resolve_through_an_anonymous_union` (test `Builder` with `ia_uid` inside an unnamed union member); `new_dentry_arg_is_the_second_dentry`. `loader.rs`: `fim_argument_globals_are_required_by_their_group_only` (each new global appears in exactly the one group's `requires`); the three capture tests of Step 6. `ebpf_object.rs`: `iattr_offsets_are_read_only_by_setattr_programs` (relocations against `OFF_IATTR_*` appear only in the setattr program and its twin).
- [x] **Step 2: Run.** `nix develop -c cargo test -p trueroot btf`, `nix develop -c cargo test -p trueroot loader`, `nix develop -c cargo test -p trueroot --test ebpf_object`. Expected: FAIL — globals not found.
- [x] **Step 3: Implement** the globals, the entry-point reads and the mapping.
- [x] **Step 4: Run** the three commands. Expected: PASS, including `every_optional_offset_read_is_in_a_group_that_requires_it`.
- [x] **Step 5: Real-kernel check.** `TRUEROOT_VM_TAG=w3call nix develop -c cargo xtask vmtest --distro alma9,fedora,debian12,ubuntu2404,ubuntu2404-nolsm --scenario all`, and `nix build .#checks.x86_64-linux.vm -L`. Expected: every scenario that passed before passes; `hooks_failed` has no entry that `docs/spikes/w1-hooks.md` does not list for that leg (in particular none naming an `OFF_IATTR_*` or `ARG_*` global as unresolved). Append the `verifier` lines per leg to `docs/spikes/verifier-counts.md`. **Stop conditions:** a W1 program that verified after Task 13 is now rejected → stop and report with the log (W3 spec, Assumed 5; "Open for the owner", item 5). An `iattr` offset or a new-dentry argument unresolved on a leg → stop; report the leg and the BTF member list (`bpftool btf dump file /sys/kernel/btf/vmlinux | grep -A12 "STRUCT 'iattr'"` run in that VM); do not guess an alternate name.
- [ ] **Step 6: The capture rule.** HELD for the owner (see the as-built note below). Do this step in whichever of Tasks 14 and 15 lands second; until then `Capture` stays `ScanOnly` and FIM never reads `covered` on hooks nobody feeds. Tests in `loader.rs` (fake attach): `capture_is_hooks_when_every_op_has_a_program`; `capture_is_scan_only_when_one_inode_hook_and_its_twin_are_missing`; `capture_is_scan_only_without_a_close_observer` (reworded if the owner's decision allows a leg without one). `fim/mod.rs`: `scan_only_keeps_the_interval_rescan_and_still_processes_records`. Run `nix develop -c cargo test -p trueroot loader` and `nix develop -c cargo test -p trueroot fim::`: FAIL, then implement, then PASS.
- [x] **Step 7: Gates, commit.** `feat(ebpf): hook arguments for fim_observe and the capture rule (W3)`

- As built (deviations from the interfaces above):
  - No `ARG_INODE_RENAME_NEW_DENTRY` / `ARG_INODE_LINK_NEW_DENTRY`: W1's entry points already pass the new name (rename) and the existing name (link) as `HookArgs.other` at fixed positions, which `fim_record` reads (Task 13 as built), and `write` is already `f_mode & FMODE_WRITE`. `new_dentry_arg_is_the_second_dentry` was not written.
  - The setattr position is `ARG_INODE_SETATTR_ATTR` / `ARG_SEC_INODE_SETATTR_ATTR` (`NthOfStruct("iattr", 0)`). As with the dentry, no program reads it: `ArgVariant.attr` requires it to be the dentry's position + 1, else no setattr program is loaded (`arg_variants_need_the_attr_right_after_the_dentry`). The entry points read `iattr` at that slot through `moved_hook_pairs!`'s `next()`, which the xattr hooks never call (an fentry program may not read past the function's arguments).
  - `attr_bit` (`MODE`, `UID`, `GID`, `SIZE`) is in `trueroot-common`; `ATTR_SIZE` maps `INODE_SETATTR` to `TRUNCATE`.
  - Verifier: the bit-guarded `iattr` reads took `inode_setattr` from 163,778 to 424,564 instructions on debian12 (alma9 21,072 to 102,857); `launder`ing the four values (now `pub(crate)` in `policy.rs`) brings it back to 166,632 (alma9 44,274). Table in `docs/spikes/verifier-counts.md`.
  - Step 5 under the owner's CI ruling: locally `fim_depth_boundary` and `fim_owned_hooks_attach` on debian12 and alma9; `--scenario all` on five legs and the NixOS check are CI's. No W1 program rejected; no `OFF_IATTR_*` or `ARG_*_ATTR` unresolved on either leg.
  - `iattr_offsets_are_read_only_by_setattr_programs` is in `loader.rs` (it needs the relocation walk there), not `ebpf_object.rs`. The walk's `loads` now counts a hook's `ARG_VARIANTS` program (`trueroot_isat1`, `trueroot_isat1f`) as that hook's: these are the first optional reads in a variant.
  - Step 6 held: with `Capture::Hooks` the worker stops the interval rescan (`tick`, unless `too_deep > 0`). Task 14's VM run found two cases the hooks do not see: a watched root after a filesystem was mounted over it and unmounted (the maps keep the mounted tree's keys), and a filesystem mounted below a recursive root that is not itself named. Under `ScanOnly` the interval rescan catches both; under `Hooks` nothing would until a restart or `trueroot fim scan`. The owner decides whether Step 6 goes in as written, keeps the interval rescan in `Hooks`, or waits for an unmount observer.

**Budget is shared with W1.** W1 Tasks 7–11 add their own directory walk to the same programs. Whichever of W3 Task 15 and a later W1 task lands second re-runs the five-leg `--scenario all` with both in place and appends the counts; a rejection found then is reported to the owner, not fixed by one side alone (item 5).

### Task 16: Capture scenarios and the K-F1 corpus — after Tasks 14 and 15

**Files:**
- Modify: `crates/trueroot-vmtest/src/main.rs` (helper subcommands), `crates/trueroot-vmtest/src/scenarios/fim.rs`, `docs/limitations.md`

**Interfaces:**
- Produces: `trueroot-vmtest helper fim-op <op> <path> [<path2>]` with ops `write`, `truncate`, `ftruncate`, `otrunc`, `mmap-write`, `rename-over`, `link`, `symlink`, `unlink`, `chmod`, `chown`, `setxattr`, `removexattr`, `fallocate`, `splice`, `sendfile`, `copy-file-range`, `io-uring-write`, `tmpfile-linkat`, `fd-pass-write`, `held-fd-write` (raw `libc` syscalls). Rules for the helper:
  - Every content op writes bytes that differ from the file's current content and prints the SHA-256 of the file as it should be afterwards.
  - Exit 0 = performed; exit 3 = the kernel refused the mechanism itself (`ENOSYS`, `EPERM` from a disabled io_uring, `EOPNOTSUPP`); any other failure is exit 1.
  - `mmap-write` dirties the page after `close(fd)` and before `munmap`. `fd-pass-write` opens in one process and writes and closes in another. `held-fd-write <path> <ready-fifo>` opens for write, signals readiness, waits for a byte on the fifo, then writes and closes: the scenario starts it **before** adding the path to the watch set, so the write happens through an fd that no `OPEN_WRITE` was recorded for.

Fixture layout, fixed so "exactly one" has one meaning: root `R` watched `recursive = true`; file `R/single-dir/one` watched as a single file in a second set (its parent gets `ENTRIES`). Content and attribute ops run on `R/f-<op>`. `rename-over` runs twice: a temp file made **outside** any watch renamed over `R/f-rename` and over `R/single-dir/one`. `tmpfile-linkat` links into `R`. `link` and `symlink` create the new name inside `R`.

| Scenario | Legs | Asserts |
|---|---|---|
| `fim_untagged_writer_is_attributed` | all | An untagged root shell edits a watched file: one finding (`fim.unexpected_change`) whose `process.entity_id` is the shell's (taken from its exec event) and whose `lineage.chain` is non-empty |
| `fim_rename_over_tracks_new_inode` | all | Both `rename-over` cases: one event each, `op = rename`, hash of the new content. A second in-place `write` to the new inode of `R/single-dir/one` is also captured (map upkeep). A rename of an unwatched name inside `R/single-dir` yields no event and raises `fim.entries_discarded` |
| `fim_create_in_watched_dir` | all | Create, mkdir, and a file inside the new directory under `R`: one event each, each with a non-empty path |
| `fim_tagged_pkg_manager_is_finding` | all | A process carrying an agent tag and `PKG_MANAGER` (`install_test_catalogue`, `lt-agent` running `lt-pmsh`) writes a watched file: finding, rule 3 |
| `fim_setattr_values` | all | `chmod 0640` then `chown 1234:5678` on `R/f-attr`: two events; the first has `file.mode == "0640"` and unchanged owner, the second `file.uid == "1234"`, `file.gid == "5678"` and unchanged mode. Checks Task 15's `iattr` [G] |
| `fim_failed_open_does_not_stick` | all | A write-open that fails after the hook has run: a FIFO `R/fifo` with no reader, opened `O_WRONLY \| O_NONBLOCK` (`ENXIO` comes from the FIFO's own open, after `security_file_open`) [G]. Expected: no event; within `2 × fim_settle_ms + 5 s` `fim.open_expired >= 1` and `fim.oldest_settle_ms` is back to 0; a `write` to `R/f-write` afterwards still yields its one event. Checks the ruling-4 expiry on a real kernel. If `open_expired` stays 0 the hook did not see the open: report it as not exercised on that leg, not as a pass |
| `fim_kf1_hook_corpus` | T2 legs and `ubuntu2404-nolsm` | For each `fim-op` that exits 0: exactly one `file_change` for the path within `fim_settle_ms + 5 s`, attributed to the helper's process, and for content ops `file.hash.sha256` equal to the hash the helper printed. Exit 3 is reported as `not_run` for that leg. Prints a per-op table: `captured` / `missed` / `stale-hash` / `not_run` |

- [ ] **Step 1: Write the helper and the seven scenarios;** register them in `all()`. Run one before the helper's `write` op exists: `TRUEROOT_VM_TAG=w3kf1 nix develop -c cargo xtask vmtest --distro debian12 --scenario fim_untagged_writer_is_attributed`. Expected: a failure on a FIM assertion or a pass, not a harness error.
- [ ] **Step 2: Run** `TRUEROOT_VM_TAG=w3kf1 nix develop -c cargo xtask vmtest --distro ubuntu2404 --scenario fim_kf1_hook_corpus`, then `--distro alma9`. Expected: a per-op table on each. This step is the real-kernel check for these [G]s: truncate arrives as `inode_setattr` with `ATTR_SIZE`; the close arrives after `munmap` for a shared mapping (`mmap-write` is `captured`, not `stale-hash`); a close in another task does not misattribute (`fd-pass-write` names the opener); `splice`, `sendfile`, `copy-file-range`, `fallocate` and io_uring writes land before the close that settles them (not `stale-hash`); `O_TMPFILE` + `linkat` reaches `inode_link`. `held-fd-write` is expected to be `missed` or unattributed: it is the stated limit of open-time attribution and goes into `docs/limitations.md` whatever it shows.
- [ ] **Step 3: Apply the K-F1 rule.** Each op that is `missed` or `stale-hash` becomes a line in `docs/limitations.md` ("reconcile-only: <op> on <legs>") and the scenario expects that result on those legs. `not_run` ops are listed separately ("not exercised: <op> on <legs>, <errno>") and do not count as misses. `held-fd-write` does not count. **Stop conditions:** more than 2 ops `missed` or `stale-hash` on any leg → stop; per the spec capture is relabelled hints and the periodic rescan becomes default-on, which is an owner decision. `fd-pass-write` attributed to the closer → stop: attribution at open is broken. `fim_setattr_values` wrong on a leg → stop; report the leg and the values seen (Task 15's `iattr` read is wrong there).
- [ ] **Step 4: Run all seven scenarios and `fim_depth_boundary`** with `TRUEROOT_VM_TAG=w3cap nix develop -c cargo xtask vmtest --distro alma9,fedora,debian12,ubuntu2404,ubuntu2404-nolsm --scenario <name>` for each name, and `nix build .#checks.x86_64-linux.vm -L`. Expected: PASS; on every leg `coverage.fim.capture == "hooks"` and `state == "covered"` once the start scan ends (a leg the owner's item-1 decision leaves without a close observer is expected `scan_only`, and the scenario says so by name).
- [ ] **Step 5: Gates, commit.** `test(fim): capture scenarios and the K-F1 hook corpus (W3)`

### Task 17: Loss, truth and package-upgrade scenarios; sample re-hash; remaining failure rows — after Task 16

**Files:**
- Modify: `crates/trueroot-vmtest/src/scenarios/fim.rs`, `crates/trueroot/src/fim/mod.rs`, `crates/trueroot/src/fim/truth/mod.rs`, `crates/trueroot/src/loader.rs` (`TestSwitches`), `crates/trueroot/src/main.rs` (hidden flags), `crates/trueroot/src/status.rs`, `crates/trueroot-vmtest/src/bench/classify.rs`, `docs/failure-table.md`, `docs/limitations.md`

**Interfaces:**
- Produces:
  - Hidden test switches, fields of W1's `TestSwitches`, beside `--test-reject-program`: `--test-fim-truth-unavailable-while <path>` (every truth source that is not `Absent` reports `Unavailable("test switch")` while `<path>` exists; checked at each `refresh`; `refresh` runs at the start of every scan and at every transaction end — add those calls if Task 8 did not) and `--test-fim-hash-queue <n>` (the hasher and settler capacity, in place of the built-in one).
  - **Sample re-hash** (spec "Reconcile and dirty marks", last bullet): at idle priority the worker re-hashes unchanged baseline files in path order, `ceil(watched_files / SAMPLE_ROTATION_TICKS)` per `fim_rescan_interval_s`, with `const SAMPLE_ROTATION_TICKS: u64 = 7` (D16). A file whose metadata matches the baseline and whose hash does not is a finding (`fim.unexpected_change`, `op = reconcile`) and counts in `fim.sample_mismatch`; `fim.sample_cursor` shows progress. Both are new `status.json` leaves with bench-classifier lines.

| Scenario | Legs | Asserts |
|---|---|---|
| `fim_lost_events_mark_dirty_and_rescan` | all | Start with `--test-pause-consumer-ms 3000` and `ringbuf_bytes = 65536` (as `scenarios/coverage.rs` does for ring drops); churn watched files until `status.json` `drops.file_change > 0`; coverage is `degraded` with `fim.state = "dirty"` and `lost_events > 0`; after the rescan the last write to each file is in the baseline (`trueroot fim findings --json` shows its hash) and state returns to `covered` |
| `fim_truth_unavailable_counts_weak_accepts` | `alma9`, `fedora`, `debian12`, `ubuntu2404` | Daemon started with `--test-fim-truth-unavailable-while /run/lt-fim/truth-down`; with that file present, `lt-pmsh` (PKG_MANAGER, `scenarios/policy.rs`) rewrites a watched file: verdict `accepted_writer_only`, `weak_accepts >= 1`, `coverage.fim.truth_sources` has an `unavailable…` entry, coverage `degraded`, and `fim.state` is **not** `dirty` (the degrade is from the truth source). After removing the file and one `trueroot fim scan`, the source reads `ok` and coverage is no longer `degraded` |
| `fim_hasher_overflow_rescans` | all | `--test-fim-hash-queue 8`, `fim_hash_bytes_per_s = 65536`, `fim_max_hash_bytes = 65536`; write 200 watched 1 KiB files and one 1 MiB file: `skipped_by_size >= 1` for the large one, whose event still carries mode and size; `fim.lost.hasher_overflow > 0`; `/bin/true` run during the backlog completes in under 1 s; within 120 s `fim.state` returns to `covered` and every one of the 200 files' current hash is in the baseline |
| `fim_pkg_upgrade_accepts_per_file` | `alma9`, `debian12`, `ubuntu2404` | Install then upgrade a locally built package owning two watched files and one `%config`/conffile: each file has its own `file_change`; the two plain files are `accepted_pkg` (`truth.strength = "strong"` on rpm, `"weak"` on dpkg), the changed config file is `accepted_generated`; all share one `txn`; none is a finding; every event's timestamp is after the package manager's exit event. The scenario prints accepted / total |

The sample has no VM scenario: a content change that leaves size, mtime, ctime and inode as they were needs a raw block write, which only Task 18 step 4 does (NixOS). It is covered by the unit tests of Step 1, and Task 18 step 4 records whether the sample saw the block write when the flipped file is in the watch set.

Fedora is left out of the package scenario on purpose: its root is btrfs (`scenarios/policy.rs`, comment on `LT_PMSH`) and `PKG_MANAGER` is refused for files on btrfs (`docs/limitations.md`, btrfs entry), so `rpm` runs untagged there. `docs/limitations.md` gets the line "Fedora (btrfs root): package writes are judged by rules 8 and 10 only".

- [ ] **Step 1: Unit tests first** (`fim/mod.rs`, `fim/truth/mod.rs`): `truth_switch_makes_present_sources_unavailable_and_leaves_absent_ones`; `hash_queue_switch_sets_capacity`; `sample_visits_every_file_once_per_rotation`; `sample_mismatch_is_a_finding_and_counted`; `sample_skips_files_changed_since_baseline`. Run `nix develop -c cargo test -p trueroot fim::`. Expected: FAIL (items missing), implement, PASS.
- [ ] **Step 2: Package fixtures.** dpkg legs: build the two `.deb` versions in the VM with `dpkg-deb --build` (part of `dpkg`, always present). rpm leg: run `command -v rpmbuild` on `alma9` first. The scenario **fails** when its build tool is missing; it never skips. **Stop condition:** `rpmbuild` is absent on `alma9` → stop and ask the owner ("Open for the owner", item 6).
- [ ] **Step 3: Write the four scenarios and run each on one leg first** with tag `w3loss`: `--distro debian12` for all four, then `--distro alma9` for the truth and package ones. Expected: a real assertion failure or a pass, not a harness error. This is the real-host check that the transaction root is the `TagOrigin.entity` of the `PKG_MANAGER` tag and that the forwarded exit releases it. **Stop conditions:** the package manager's writes arrive untagged on `alma9`, `debian12` or `ubuntu2404` → stop and record the leg in `docs/limitations.md` as "rules 8 and 10 only". The printed rate is below 95 % on a leg → per the spec rule 4 falls back to rule 7 there; documented, owner told.
- [ ] **Step 4: Run all four on their legs:** `TRUEROOT_VM_TAG=w3loss nix develop -c cargo xtask vmtest --distro <legs from the table> --scenario <name>`. Expected: PASS.
- [ ] **Step 5: Docs.** Add the three remaining failure-table rows (observation lost, truth source unreadable, hasher overloaded), worded as in the spec. Add to `docs/limitations.md`: the Fedora line; writes through an fd opened before the watch existed are seen only by rescan or sample; an operation recorded and then denied is a `noop` or an expired open, never a finding. Run `nix develop -c cargo xtask failure-table-check`. Expected: PASS, six W3 rows tested, none pending.
- [ ] **Step 6: Gates, commit.** `test(fim): loss, truth and package-upgrade scenarios; sample re-hash; failure table complete (W3)`

### Task 18: Measurements

Steps 1–3 need nothing beyond Task 17 and are not gated. Step 4 produces the K-F5 result; only the follow-up it may call for (a Nix-store truth source) waits for the owner. No product code in this task except the one `fim.toml` line Step 2 may change.

- [ ] **Step 1: K-F8 (kills nothing).** Extend `fim_probe_host_facts` to print `grep -E '^CONFIG_IMA(_DEFAULT_HASH)?=' /boot/config-$(uname -r)` (NixOS: `zcat /proc/config.gz | grep -E '^CONFIG_IMA(_DEFAULT_HASH)?='`). Run it on every leg with tag `w3ima`. Expected: one or two lines per leg, or nothing where IMA is not built. Record the output per leg in `docs/limitations.md` under "File integrity". No pass or fail.
- [ ] **Step 2: K-F7.** In `nix/tests/vm.nix`, a sub-test that records `sha256sum /etc/subuid /etc/subgid`, then five times runs `machine.reboot()` and five times `machine.succeed("/run/current-system/bin/switch-to-configuration switch")`, recording the sums after each. Run `nix build .#checks.x86_64-linux.vm -L`. Expected: eleven identical pairs of sums. If any differs: those two paths get `content = "ignore"` in `crates/trueroot/assets/fim.toml`, the `default_asset_*` tests are updated, and the diff is recorded in `docs/limitations.md`. This covers re-activation of one generation in the test VM; the desktop run across real switches is the owner's (Step 5).
- [ ] **Step 3: K-F4.** Blocked on rulings third round, item 4 ("whether bench and soak run with FIM on"); K-F4 needs FIM on. When that is settled: find the W7 bench entry point (`rg -n "bench" xtask/src crates/trueroot-vmtest/src/main.rs`), run it on `alma9` with `fim_enabled = true` while `dnf -y reinstall coreutils` runs in the VM (no upgrade is available offline), and write the exact command into `docs/limitations.md` with the figures. Measured: p99 of `status.json` `fim.oldest_settle_ms` sampled once a second from the first package write to `fim.state == "covered"`, and the hasher thread's CPU seconds over the same window (`/proc/<pid>/task/<tid>/stat`). Threshold from the spec: p99 over 60 s, or more than one core, → lower `fim_hash_bytes_per_s` or shrink the default set, and re-measure. State with the figure that it covers one package reinstall on one leg, not a full `dnf upgrade` or `nixos-rebuild switch` (those need network and are the owner's).
- [ ] **Step 4: K-F5.** NixOS test VM. Pick a store file `F` (`readlink -f /run/current-system/sw/bin/true`). Case (a): `mount -o remount,rw /nix/store`, flip byte 0 with `printf '\xff' | dd of="$F" bs=1 count=1 conv=notrunc`, remount read-only. Case (b), on a second file: find its first block with `filefrag -v`, write one byte to that offset of the backing device with `dd … oflag=direct`, then `echo 3 > /proc/sys/vm/drop_caches`. After each: run `nix-store --verify --check-contents` and record whether it names the path, and whether any `file_change` or coverage change appeared. Run case (b) once more on a file that is in the watch set (a copy under a watched test root on the same filesystem) with `fim_rescan_interval_s = 2`, and record whether the sample re-hash reported it (`fim.sample_mismatch`). Expected result to record, per case: "reported by nix-store: yes/no; seen by FIM: yes/no". **Stop condition:** `filefrag` is not in the test VM or the store is not on a block device there → record case (b) as "not run" with the reason; do not improvise another method. Outcome: `docs/limitations.md` states what was observed; if both cases are caught by content verification, write a follow-up plan for the Nix-store source (owner decides whether it is built, spec Open item 6); otherwise `nix store verify` stays the store's check.
- [ ] **Step 5: K-F2 and K-F6** are the owner's (14 days on the desktop; the live-USB run). Record their results in the spec's K-test table when given.
- [ ] **Step 6: Gates, commit.** `docs(fim): K-test results (W3)`

---

## Guesses, ranked by blast radius

| # | Guess | If wrong | Checked in |
|---|---|---|---|
| 1 | A close observer can be attached on every leg (`security_file_release` is 6.9+ in mainline; `__fput` and `ima_file_free` are the candidates below that) | No close record on that leg; the owner's item-1 decision says what the leg does | Task 7 probe table, Task 14 step 5 |
| 2 | W1's programs can carry the `fim_observe` body (position, verifier budget on 5.14, two walks for rename and link) | No kernel capture on that leg; FIM is `scan_only` | Tasks 13 step 6, 15 step 5, and the shared re-run after later W1 tasks |
| 3 | W1's entry points pass the old dentry for rename and link, and call `fim_observe` from `policy_hook` | The lookup order of Task 13 does not fit | Task 13 step 1 |
| 4 | Prototypes and fentry-attachability of `security_sb_mount`, `security_move_mount` and the chosen close function | No mount dirty mark, or no close | Task 14 step 5 |
| 5 | Attribution at open survives fd passing; the close follows `munmap`; data-path syscalls land before the close | Wrong writer or a stale hash on a finding | Task 16 step 2 |
| 6 | io_uring, splice, sendfile, copy_file_range, fallocate, `O_TMPFILE`+`linkat` reach the hooks; truncate is `ATTR_SIZE` | Reconcile-only operations; more than 2 relabels capture as hints | Task 16 steps 2–3 |
| 7 | `struct iattr` member names, the 16-bit `ia_mode`, values valid only under their `ATTR_*` bit | Wrong mode or owner in an event | Tasks 15 step 5, 16 (`fim_setattr_values`) |
| 8 | `PKG_MANAGER` tag and `TagOrigin.entity` identify a real upgrade's writers on each non-btrfs leg | Every upgrade is findings (the AIDE failure) | Task 17 step 3 |
| 9 | rpmdb is SQLite with the remembered header layout | No strong truth on rpm legs; rule 4 becomes rule 7 | Task 7 steps 1, 5 |
| 10 | NixOS generation paths and `/etc/static` derivation | No `computed` source; K-F2 likely fails on NixOS | Task 7 steps 1, 5 |
| 11 | `d_parent` of a filesystem root is itself; a mounted filesystem is keyed by its own root | Walk reads past the mount or misses the ESP | Task 14 step 5 (tmpfs mounted before start) |
| 12 | The create-family hooks see a negative dentry (`object` zero); the depth definition matches what the kernel walk reaches | Creates collide in the settler; a level of directories neither captured nor counted | Task 13 step 7 |
| 13 | dpkg `md5sums` / `conffiles` layout | No weak hint on dpkg legs | Task 7 steps 1, 5 |
| 14 | `SCHED_IDLE` and idle ioprio from static musl | Hasher competes for CPU and disk | Task 12 step 3 |
| 15 | BPF hash map update-in-place and pin replacement on capacity change behave as for `OBJ_CLASS_*`; one fentry reject program serves any hook | Watch upkeep races, a failed upgrade load, or no reject test | Tasks 13 step 6, 14 step 5 |
| 16 | ECS `file.*` field names | Cosmetic rename before first release | Task 2 step 5 |

## Open for the owner

1. **The close observer on kernels without `security_file_release`** (rulings fourth round, item 6; blocks Task 14). Mainline has the function only from 6.9, so alma9 (5.14), debian12 (6.1) and both ubuntu2404 legs (6.8) lack it unless the vendor backported it; the Task 7 probe table says what each leg really has. Candidates:
   - (a) *First available of `security_file_release`, `__fput`, `ima_file_free`*, one program body, chosen per host at load. `__fput` takes the same `struct file *` and runs for every final close, as `security_file_release` does; it is a static function, so it is usable only where the probe shows it in BTF and `available_filter_functions`. `ima_file_free` exists only with IMA built and only before 6.9.
   - (b) *No close observer where the function is missing; content settles on the quiet timer* (`fim_settle_ms` after the last write-open, using the ruling-4 expiry). Capture still reads `hooks`. A write made long after the open through a held fd is hashed too early and its final content is found only by the next open, the rescan or the sample.
   - (c) *Those legs stay `scan_only`* (what the first version of this plan did by rule). No lineage on four of five Lima legs.
   - (d) *fentry on `security_file_free`* (present everywhere). Runs after the dentry reference is dropped, so the inode read is not safe to rely on. Listed to be ruled out.
   Recommendation: (a), falling back to (b) on a host where none of the three attaches, with `fim.close_observer` in status saying which a host got, and (b)'s limit written in `docs/limitations.md`. Not (c): it gives up the workstream's point on most legs. Not (d).
2. **What `capture` says when one operation has no program.** Task 15 builds the strict rule: `hooks` only if the close observer, `file_open` and all eleven `inode_*` hooks each have an LSM program or twin attached; otherwise `scan_only` (rescan keeps running, arriving records still processed). Alternatives: (i) `hooks` whenever `file_open` and the close observer attach, with the missing hook only in `hooks_failed` (coverage already reads `degraded` for it), no periodic rescan; (ii) a per-operation list in `coverage.fim` (an additive field). The strict rule is built unless told otherwise.
3. **A missing close observer under option 1(b):** `capture = "hooks"` with timer settling, or `scan_only`? Follows from item 1; the tests `capture_is_scan_only_without_a_close_observer` and `fim_scan_only_without_hooks` are reworded to match.
4. **Sample re-hash rate (D16).** Built as one full rotation of the watch set every 7 × `fim_rescan_interval_s` (7 days at the default). Options: keep; a config key; or defer the sample out of v1 (the spec lists it without a rate). If deferred, Task 17 drops the sample items and `docs/limitations.md` says bit-rot is found only when a file's metadata changes.
5. **Who gives way if W1's walk and W3's walks do not verify together on alma9 (5.14).** W1's own fallback is to shorten its walk per program (W1 plan, Task 7 G-9); W3 must not lower the shared `DIR_WALK_DEPTH` alone. Options: (i) W3 drops the second (new-side) walk for rename and link on that leg and counts those as reconcile-only; (ii) `fim_observe` moves behind its own cheap map probe so most calls do no walk; (iii) W1 shortens. Nothing is chosen until a rejection is actually seen (Task 13 step 6, Task 15 step 5).
6. **rpm fixture when `rpmbuild` is absent on `alma9`** (Task 17 step 2). Options: check two prebuilt `noarch` test rpms (a few KiB) into `crates/trueroot-vmtest/`; build them on the host in the dev shell and copy them in; or install `rpm-build` in the leg's Lima template. No choice made.
7. **K-F4 needs FIM on in the bench** (rulings third round, item 4, still open). Task 18 step 3 waits for it.
8. **Hidden test switches in the dist binary.** Task 17 adds `--test-fim-truth-unavailable-while` and `--test-fim-hash-queue` beside the existing `--test-*` flags. The third-round open item about a test-only worker-crash switch asks the same question for W2; one answer should cover both.
9. Carried over unchanged from "Owner to confirm": D5 capacities; home-manager activation as a `PKG_MANAGER` catalogue entry; spec Open items 6 (store verification, after Task 18 step 4) and 8 (K-F6 ordering).
