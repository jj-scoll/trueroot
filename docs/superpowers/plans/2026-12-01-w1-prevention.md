# W1 Prevention Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn Phase 1's lineage tags into prevention: policy version 2 with write, attribute and namespace hooks and directory classes (G3, G4), an in-kernel launch guard (G2), self-protection, a boot-assessment fallback and `trueroot enable-bpf-lsm`, all shipped in audit.

**Architecture:** The policy crate gains a version 2 model that compiles to the existing A/B maps plus directory, named-child and launch-guard maps. Eleven `inode_*` LSM programs (each with an fentry twin) and the existing `file_open` program share one in-kernel walker that reads the lineage first, calls W3's `fim_observe`, then evaluates. The launch guard and the five self-protection hooks are separate optional LSM groups, so a hook that fails on one kernel costs that hook and not the tier. Boot assessment and `enable-bpf-lsm` are userspace only.

**Tech Stack:** Rust workspace (`crates/trueroot-common`, `-ebpf`, `-policy`, `-events`, `trueroot`, `-vmtest`, `xtask`), aya / aya-ebpf (no CO-RE: offsets are rodata globals the loader fills from kernel BTF), `serde`/`toml`, `clap`, Lima VM harness (`cargo xtask vmtest`).

**Spec:** `docs/superpowers/specs/2026-12-01-w1-prevention-design.md`. Binding rulings: `docs/superpowers/specs/2026-12-01-phase2-rulings.md`. Executors read both.

Reader: the agent or engineer who builds W1 with no other context, and the owner. Doc type: implementation plan. Out of scope: W2–W7 work, editing the owner's NixOS config, anything pushed or merged.

Evidence labels: **[V]** read in this repo while planning (file:line). **[C]** concluded from verified facts. **[G]** guessed; the task that depends on it has a step that checks it on a real kernel and a stop condition.

## Decisions taken (owner may reverse)

1. **`compile` keeps its signature; `compile_with` adds the self class.** `compile(p, r)` is frozen (`crates/trueroot-policy/src/compile.rs:308` [V]). New `compile_with(p, r, &SelfPaths)` compiles `trueroot.self` in; the daemon and `policy apply` use it. *Cost if wrong:* a caller that still uses `compile` gets a policy without the self class.
2. **Named children are a map lookup, not a string loop.** `NAMED_A/B` keyed by `(parent inode, name[32])`, the shape of `FlagKey` (`crates/trueroot-common/src/lib.rs:239` [V]). Names over 31 bytes are a `check` error. *Cost if wrong:* none known; the limit of 8 names per class stays.
3. **Twins attach wherever the LSM program is not attached.** Each `inode_*` hook's fentry twin attaches below T2, and also at T2 when that hook's LSM program failed (rulings item 6 leaves this to W1; today `audit_needed` is T1/T0 only, `crates/trueroot/src/loader.rs:306` [V]). *Cost if wrong:* at T2 a failed hook has neither deny nor record.
4. **`OFF_FILE_MODE`, `OFF_DENTRY_PARENT`, `OFF_DENTRY_INODE` become `Need::Core`.** They are `Need::Optional` today (`crates/trueroot/src/btf.rs:114-132` [V]) and the core `trueroot_fopen` will read all three; rulings item 12 forbids a core program reading an optional offset. *Cost if wrong:* a kernel where one does not resolve refuses to load at all instead of losing one group.
5. **The launch guard has no fentry twin.** Where it is not armed, its audit record comes from the exec-time argv read (`crates/trueroot-ebpf/src/exec.rs:155-181` [V]) with `argv_source = "exec"`. The spec's surface table says "fentry twins for the guard"; the design text (§4) says the fallback is the exec-time read. *Cost if wrong:* one more program.
6. **`parent_allow` accepts `{ exe = "…" }` only.** `{ unit = … }` is a `check` error that names the open item (rulings second round, item 2: open item 6 settled as (c)).
7. **Names.** Latch-clear command: `trueroot enforce rearm`. Self-test helper: the daemon re-execs itself as hidden `trueroot guard-selftest <marker>`. Scenario module: `scenarios/prevention.rs`.
8. **`enable-bpf-lsm` first cut writes only what a VM leg can prove.** GRUB drop-in when `/etc/default/grub.d` exists and `update-grub` is on `PATH` (proved on `ubuntu2404`, `vm/provision/ubuntu-enable-bpf-lsm.sh:19-23` [V]). **Revised after review (rulings third round, item 3: "the Ubuntu GRUB drop-in only at first"):** the command writes only on Ubuntu (`ID=ubuntu` in `/etc/os-release`) with that drop-in directory and `update-grub`. systemd-boot, GRUB on any other distribution (Debian included), the RHEL family (`grubby`) and everything else: print the parameter, write nothing, exit non-zero.
9. **Follow-ups the rulings name are not in this plan:** unit-name allowlist spike (item 6b), per-repository surfaces by dentry-name pairs (7b), interpreter-aware `except_openers` (8c), the procfs branch for `/proc/<pid>/mem` (9a). Until built each is a stated coverage gap (Task 14).
10. **The apply-then-reboot proof of `enable-bpf-lsm` runs in the `ubuntu2404` leg's provisioning, not as a scenario on `ubuntu2404-nolsm`** (the spec's test list puts it on `ubuntu2404-nolsm`). A scenario cannot reboot its own guest, and `ubuntu2404-nolsm` must stay without BPF-LSM for the T1 scenarios. *Cost if wrong:* none known; Task 13 Step 5 still runs the dry run, `--apply` and `--revert` on `ubuntu2404-nolsm` without a reboot.
11. **"T2 legs" means five legs from Task 9 on, and `nix flake check -L` is a gate.** `T2_LEGS` is `fedora`, `debian12`, `ubuntu2404`, `alma9` and the NixOS test leg (`crates/trueroot-vmtest/src/scenarios/mod.rs:38` [V]); the sentence "T2 legs are the first four" under Global Constraints is wrong. The NixOS leg is not a Lima leg: it runs every scenario registered for it under `nix flake check` (`nix/tests/vm.nix:185` [V]). Scenarios in Tasks 9–16 that say "T2 legs" are registered with `T2_LEGS`, and from Task 9 on GATES includes `nix flake check -L` (see "Order"). *Cost if wrong:* a W1 scenario that cannot run on NixOS fails that gate; the stop condition in "Order" covers it.
12. **The launch-guard record follows the spec: an interactive launch returns 0 with no record.** `guard_flag::INTERACTIVE` and the decoder's "interactive" wording (Task 4) are then set only by a future change. Whether an interactive launch with a skip flag should be recorded is "Open for the owner" item 1.

## Corrections to the spec found while planning

| Spec says | Code as landed |
|---|---|
| `drop_idx` has one free slot (7 of `LEN` 8); `LEN` must grow | `LEN` is 16 and W1's four counters are assigned 7–10 (`crates/trueroot-common/src/lib.rs:105-116` [V]) |
| `RAW_VERSION = 1`; W1 bumps it | Already 2 (`lib.rs:189` [V]); raw kinds 5 and 6 are reserved for W1 (`lib.rs:175-177` [V]). W1 bumps nothing |
| Per-hook degrade is W1's loader change (`loader.rs:507-523`) | Landed in prep: `attach_lsm` and `OPTIONAL_LSM` (`crates/trueroot/src/loader.rs:181`, `:229-292` [V]). W1 fills the groups |
| New offsets `f_mode`, `d_parent`, `d_inode`, `d_name`, `real_parent` | All exist (`btf.rs:51`, `:114-132` [V]). Missing: `linux_binprm.mm`, `linux_binprm.p`, `mm_struct.pgd` |
| Twins "attached below T2 as `file_open`'s is today" | True below T2; at T2 with one failed hook nothing attaches a twin (`loader.rs:306` [V]). Decision 3 |
| "Resolve the argument position from the BTF function prototype" | `RawBtf` reads struct members only; `KIND_FUNC_PROTO` is known for record size alone (`btf.rs:152-166` [V]). The reader is new work (Task 5) |
| Evaluation order: lineage first | Today the class lookup and its early return come first (`crates/trueroot-ebpf/src/policy.rs:78-101` [V]). Reordering adds a task-storage lookup to every open of an unclassified file; Task 6 measures it |
| `clamp_objects` at `coverage.rs:252`; `TEST_REJECT_HOOKS` at `loader.rs:50`; `ENFORCE_ENABLED` write at `loader.rs:618-642` | `crates/trueroot/src/coverage.rs:257`; `loader.rs:52`; `loader.rs:759-783` [V] |
| `hook_reject_degrades_class` uses "the existing reject mechanism" | The only optional reject target is the test-only `test_lsm_optional` (`loader.rs:55`, `:188-197` [V]); rulings deviation 1 says it becomes a real hook's `test_reject`. Task 6 does that |
| A failed hook's reason is found by name | By substring (`coverage.rs:298-303` [V]); `inode_create` is a substring of its twin `security_inode_create`. Task 5 fixes it (rulings item 11) |

## Global Constraints

- Kernel floor 5.14, BTF only, no kernel module; licence `Dual MIT/GPL` (`crates/trueroot-ebpf/src/main.rs:41` [V]); no async runtime; x86_64 only.
- **`SCHEMA_VERSION` stays 1** (`crates/trueroot-events/src/lib.rs:26` [V]). The four goldens in `crates/trueroot-events/tests/golden/` stay byte-identical; new actions get new golden files. `RAW_VERSION` stays 2.
- Frozen signatures: `trueroot_policy::{parse, check, compile, evaluate}`, `PolicyMaps::apply`, `CoverageTracker`, `Ctx`, `Scenario` (`Ctx` may gain methods).
- Program names start `trueroot_` and fit 15 bytes (`loader.rs:1500` test [V]). A hook's `name` is also its link pin name (`loader.rs:109-114` [V]), so an LSM hook and its twin need different names.
- Every new deny goes through `enforcing()` (`crates/trueroot-ebpf/src/maps.rs:154-156` [V]). Nothing enforces by default; `enforce_enabled` stays `false` (`crates/trueroot/src/config.rs:61` [V]). Only VM scenarios set it.
- A program that reads an optional offset global belongs only to an optional group whose `requires` lists it; offset reads stay `#[inline(always)]` (rulings item 12; test `every_optional_offset_read_is_in_a_group_that_requires_it`, `loader.rs:1316` [V]).
- Every failure-table row lands in the same commit as its scenario; no `pending:W1` (`xtask/src/failure_table.rs:14` [V]).
- Each workstream adds its counters to the CLI text (rulings item 4): `crates/trueroot/src/cli/status.rs:170`, `cli/coverage.rs:77` [V].
- **GATES**, run before every commit, all must pass:
  - `nix develop -c cargo fmt --check`
  - `nix develop -c cargo clippy --workspace -- -D warnings`
  - `nix develop -c cargo test --workspace`
  - `nix develop -c cargo xtask failure-table-check`
- **VM legs:** `alma9`, `fedora`, `debian12`, `ubuntu2404`, `ubuntu2404-nolsm` (`crates/trueroot-vmtest/src/scenarios/mod.rs:23` [V]); T2 legs are the first four (`mod.rs:38`). Command: `TRUEROOT_VM_TAG=<tag> nix develop -c cargo xtask vmtest --distro <leg[,leg]> --scenario <name>`. The tag is `[a-z0-9]{1,12}`, fresh per task, set inline and never exported. `limactl` only as `nix develop -c limactl`; after a task, delete that tag's instances (`nix develop -c limactl list`, then `nix develop -c limactl delete -f <name>`).
- Every [G] in a task is checked in that task. A guess that turns out false is reported in the task's commit message and to the owner; it is not worked around silently.
- Commits end with a `Co-Authored-By:` trailer naming the model that wrote the commit (owner ruling, 2026-12-01: build work on Opus 5.5, `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`; earlier Fable commits stay as they are) and nothing else after it. Pushes follow the eighth-round ruling: branch pushed, draft PR, CI runs the matrix, never merged on GitHub (see Task 8's outcome). Lima instances are left as they are unless the owner says to delete them.

## Test-first, and where it does not apply

| Work | Test first? | Why not |
|---|---|---|
| Policy, common, events, coverage, boot assessment, `enable-bpf-lsm` planning | yes, unit tests | |
| eBPF programs | the VM scenario is the test: registered and run first, must fail for the stated reason | no host unit test can run a BPF program |
| Spike steps (verifier, attach, argument positions) | no | they measure the kernel; their result is recorded in `docs/spikes/w1-hooks.md` |
| Task 16 (default policy content) | yes | blocked on K3, see the task |

## Review Focus

Failure modes the spec implies but its test list does not exercise, most likely first. Each has its test in the named task.

1. **A version 1 file with a path that ends in `/`.** It must keep meaning what it means today (matches no regular file, reported as an empty class), not silently become a directory class. → Task 1 `v1_directory_looking_path_keeps_phase1_meaning`.
2. **Rename out of, or exchange with, a guarded directory.** The spec lists rename-into and rename-over. Moving a guarded file away must be denied and reported too. → Task 7 scenario `g4_persist_write_denied`, cases `rename_out` and `rename_exchange`.
3. **A home with more entries than a map holds.** `apply` must fail whole and keep the old selector, never load half a policy. → Task 7 `apply_over_capacity_fails_and_keeps_old_selector`.
4. **Odd argv.** Empty-string arguments ahead of the flag, and an exec with `argc == 0`, must not read as "scan incomplete" (which denies). → Task 9 scenario `guard_flag_position`, cases `empty_args` and `argc_zero`.
5. **The operator runs `trueroot policy apply` from inside an agent session under enforcement.** The write to `state_dir/policy` is denied by `trueroot.self`; the CLI must say so, not print a bare `EACCES`. → Task 11 `policy_apply_denied_names_self_protection`.

## Order and who can start when

Tasks run in number order except where noted. **W4 can start after Task 1** (the version 2 parser and its version gate). **W3 can start after Task 6** (hooks attached on every leg, lineage read first, the `fim_observe` call site). Task 16 is blocked on the K3 verdict.

Revised after review (the earlier sentence "Tasks 12, 13 and 15 depend on nothing after Task 4" was wrong):

- **Task 12 starts after Task 7.** It consumes `TestSwitches.boot_id` (Task 5) and `Enforce` (Task 7).
- **Task 13 Steps 1–4 (unit tests and the command) can start after Task 4. Its Step 5 (VM) starts after Task 6**, which creates `scenarios/prevention.rs`.
- **Task 15 can start at any time.**
- Tasks 12 and 13 edit files that Tasks 9–11 also edit (`main.rs`, `cli/mod.rs`, `status.rs`, `coverage.rs`, `daemon.rs`), and every task needs the one build lock. Run them one at a time, not in parallel worktrees, unless the owner says otherwise.

**GATES from Task 9 on** are the four commands under Global Constraints plus `nix flake check -L` (Decision 11). Expected: exit 0, and the NixOS test log line `trueroot-vmtest run all --distro nixos` reports no failed scenario. **Stop condition:** a W1 scenario fails on the NixOS leg and passes on the four Lima T2 legs: do not narrow the scenario's legs and do not skip the gate. Record the failing scenario, the NixOS kernel version and the daemon log in `docs/spikes/w1-hooks.md`, and report to the owner; the guesses G-12 to G-22 were never checked on that kernel.

## Cross-workstream items (flagged, not decided here)

- **Three programs on `bprm_check_security`** (W1 guard, W2 `av_bprm_check`, W5). W1 assumes [G]: every attached BPF LSM program runs, in attach order; a later program sees the earlier verdict as its last argument (the convention `trueroot_fopen` already follows, `main.rs:84-95` [V]); cost adds up per program. The guard does not depend on its position: it returns a non-zero earlier verdict unchanged, and for a non-agent exec it costs one `CATALOGUE_INODE` lookup. Task 9 measures the guard's exec cost alone and with a second program attached on either side. W2 and W5 decide their own order from that number.
- **One parent-walk depth for W1 and W3.** W1 defines `trueroot_common::DIR_WALK_DEPTH = 4` (Task 2) and `fim_observe` receives the walk's result; W3 should use it and not walk again.
- **`fim_observe` signature** (Task 6) is W1's proposal. W3 owns the body and may change the parameters.

---

### Task 1: Policy version 2, model and check

**Files:**
- Modify: `crates/trueroot-policy/src/model.rs`, `crates/trueroot-policy/src/check.rs`, `crates/trueroot-policy/src/lib.rs` (module doc and re-exports)
- Test: `crates/trueroot-policy/tests/policy.rs`

**Interfaces:**
- Consumes: `Policy`, `ObjectClass`, `Hook`, `CheckError`, `check` as they are (`model.rs:12-57`, `check.rs:12-92` [V]).
- Produces:
  - `enum Hook { FileOpen, FileWrite, InodeSetattr, InodeSetxattr, InodeRemovexattr, InodeCreate, InodeMknod, InodeMkdir, InodeSymlink, InodeUnlink, InodeRmdir, InodeLink, InodeRename, Unsupported(String) }` with `pub fn name(&self) -> &str` (the kernel hook name) and `pub const ALL: &[Hook]` (the thirteen real ones).
  - `ObjectClass { hook: Option<Hook>, hooks: Vec<String>, .. }` (`hooks` holds hook names and aliases as written) and `pub fn ObjectClass::hook_set(&self) -> Vec<Hook>` (aliases expanded, sorted, deduplicated). Aliases: `write` = `file_write`, `inode_setattr`, `inode_setxattr`, `inode_removexattr`; `namespace` = the eight create/remove/link/rename hooks.
  - `Policy { launch_guard: Option<LaunchGuard>, .. }`; `struct LaunchGuard { mode: Mode (default audit), parent_allow: Vec<ParentAllow> }` with `deny_unknown_fields`; `struct ParentAllow { exe: Option<String>, unit: Option<String> }`.
  - `pub enum PathKind { File, Dir, Tree }` and `pub fn path_kind(version: u32, path: &str) -> PathKind` (version 2: trailing `/` → `Dir`, trailing `/**` → `Tree`; version 1: always `File`).
  - `pub const TREE_DEPTH: u32 = 4`, `pub const MAX_NAMED_CHILDREN: usize = 8`.
  - New `CheckError` variants, exact text: `NeedsVersion2 { class, what }` → `"{what} in class {class} needs policy version 2"`; `HookAndHooks { class }` → `"class {class} sets both hook and hooks; use one"`; `NoHook { class }`; `LaunchGuardNeedsVersion2` → `"[launch_guard] needs policy version 2"`; `BprmCheckIsATable { class }` → `"hook bprm_check in class {class}: the launch guard is the [launch_guard] table, not an object class"`; `UnitAllowUnsupported` → `"parent_allow by unit is not supported yet; use exe"`; `UnsupportedVersion` text becomes `"unsupported policy version {0}; this build understands versions 1 and 2"`.

- [x] **Step 1: Write the failing tests** in `tests/policy.rs`:
  - `accepts_version_2_and_keeps_version_1` (the shipped v1 file still checks with no error; `version = 3` gives the new `UnsupportedVersion` text).
  - `each_new_hook_is_rejected_in_v1_and_accepted_in_v2` (loop over `Hook::ALL` minus `FileOpen`; v1 error text `"hook {name} in class c needs policy version 2"`).
  - `hooks_key_needs_version_2`, `hook_and_hooks_together_rejected`, `class_with_no_hook_rejected`.
  - `aliases_expand` (`hooks = ["write", "namespace"]` gives twelve hooks; `["write", "inode_setattr"]` has no duplicate).
  - `v1_directory_looking_path_keeps_phase1_meaning` (`path_kind(1, "/etc/pam.d/") == PathKind::File`; `path_kind(2, …) == Dir`; `"/a/**"` → `Tree`).
  - `launch_guard_parses_and_rejects_unknown_keys`, `launch_guard_in_v1_rejected`, `bprm_check_hook_points_at_the_table`, `parent_allow_unit_rejected`.
  - Change `rejects_unsupported_hook_names_w1` (`tests/policy.rs:299-312` [V]): `inode_create` and `file_write` now expect the `needs policy version 2` text, `bprm_check` the table text, `path_unlink` the old `HookUnavailable` text (still unsupported).
  - Change `rejects_unsupported_version` (`:223`) to the new text.
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot-policy --test policy`. Expected: the new tests fail to compile (`Hook::ALL`, `path_kind` undefined). *Outcome: compile failure on the new names only (`Hook::ALL`, the new variants, `hook_set`, `path_kind`, `LaunchGuard`).*
- [x] **Step 3: Implement** the model and check changes above. `Hook`'s custom `Deserialize` (`model.rs:49-57` [V]) maps each kernel name to its variant; unknown names stay `Unsupported`. `check` replaces `p.version != 1` (`check.rs:92` [V]) with a 1-or-2 gate and reports every error, as today.
- [x] **Step 4:** Run the same command. Expected: PASS, including `parses_shipped_default_policy` and `shipped_policy_end_to_end` unchanged. *Outcome: 56 passed.*
- [x] **Step 5:** Run GATES; commit `feat(policy): version 2 model and check (hooks, aliases, launch_guard)`. *Outcome: workspace 520 passed (509 on `main`).*

**Task 1 deviations (as built):**
- `parses_shipped_default_policy` is not unchanged: `ObjectClass.hook` is now `Option<Hook>`, so its one assertion reads `Some(Hook::FileOpen)` (`crates/trueroot-policy/tests/policy.rs:119`).
- `compile_rejects_an_invalid_policy` used `version = 2` as its invalid version; it now uses 3 (same file). The plan did not list it.
- One `CheckError` the plan does not list: `ParentAllowEmpty` → `"a parent_allow entry names no exe"` (`crates/trueroot-policy/src/check.rs:32`), for `parent_allow = [{}]`, which would otherwise allow nothing without saying so.
- `NoHook` text (the plan gives none): `"class {class} names no hook; set hook or hooks"`. A version 1 class without `hook` was a parse error ("missing field"); it is now this `check` error.
- `hook_set()` returns a name that is no hook and no alias as `Hook::Unsupported`, sorted last, so `check` can name it. An alias is valid only inside `hooks`; `hook = "write"` is `HookUnavailable`.
- In a version 1 file a `hooks` list gives one `NeedsVersion2 { what: "hooks" }`, not one error per hook in it.

### Task 2: Shared contract additions (`trueroot-common`)

**Files:**
- Modify: `crates/trueroot-common/src/lib.rs`
- Test: `crates/trueroot-common/tests/layout.rs`

**Interfaces:**
- Produces:
  - `pub mod hook_bit` with `FILE_OPEN = 1 << 0` … `INODE_RENAME = 1 << 12`, in `Hook::ALL` order, and `pub const NAMES: [&str; 13]`.
  - `RuleEntry.hooks: u32` replacing `_pad` (`lib.rs:335` [V]); 0 means `FILE_OPEN`. Size unchanged.
  - `pub const DIR_WALK_DEPTH: u32 = 4`; `pub const CLASS_EXCLUDED: u32 = u32::MAX` (an object entry that says "in no class, do not walk parents").
  - `#[repr(C)] struct DirClass { class_id: u32, depth: u32 }` (`depth` 1 for `dir/`, 4 for `dir/**`); `struct NameKey { dir: InodeKey, name: [u8; 32] }` (zero padded); `struct LaunchCfg { mode: u32, _pad: u32 }`; `struct GuardTest { exe: InodeKey, marker: [u8; 32], seen: u32, _pad: u32 }` (the guard self-test, Task 10); `config_idx::GUARD_ARMED = 7` (the last free slot, `lib.rs:55-73` [V]; `LEN` stays 8); `struct SelfId { kind: u32, id: u32 }` with `self_kind::{MAP = 1, PROG = 2, LINK = 3}`.
  - `RawPolicyMatch` gains `hook: u32`, `_pad2: u32`, `parent: InodeKey` (zero when the hook has no parent), placed so there is no implicit padding.
  - `#[repr(C)] struct RawLaunchGuard { hdr: EventHeader, effective: u32, mode: u32, flags: u32, depth: u32, policy_gen: u32, _pad: u32, exe: InodeKey, parent_exe: InodeKey, flag: [u8; 32] }` with `guard_flag::{INTERACTIVE = 1, PARENT_ALLOWED = 2, SCAN_INCOMPLETE = 4, FLAG_FOUND = 8, ARGV_FROM_EXEC = 16}`.
  - `#[repr(C)] struct RawSelfProtection { hdr: EventHeader, hook: u32, effective: u32, target: u32, arg: u32 }` with `self_hook::{TASK_KILL = 1, PTRACE = 2, BPF = 3, BPF_MAP = 4, BPF_PROG = 5}`.
  - `maps::{DIR_CLASS_A, DIR_CLASS_B, NAMED_A, NAMED_B, LAUNCH_CFG_A, LAUNCH_CFG_B, LAUNCH_PARENTS_A, LAUNCH_PARENTS_B, SELF_IDS, GUARD_SCRATCH, GUARD_TEST}` added to `maps::ALL` (`lib.rs:141-160` [V]); every new struct added to the `pod!` list (`lib.rs:366-382` [V]).

- [x] **Step 1: Write the failing tests** in `tests/layout.rs`: extend `layouts_are_pinned` (`:26` [V]) with the size and alignment of each new struct and the new `RawPolicyMatch` size (old size + 24); add `rule_entry_size_is_unchanged_by_the_hook_mask` (asserts the size literal the test pins today), `assert_eq!(config_idx::GUARD_ARMED, 7)` in `phase2_reserved_slots_are_pinned` (`:44` [V]) and `hook_bits_are_thirteen_distinct_powers_of_two`.
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot-common`. Expected: compile failure on the new names. *Outcome: as expected (`no field hooks on type RuleEntry`, unresolved imports).*
- [x] **Step 3: Implement.** Rename `_pad` → `hooks` at its two writers (`crates/trueroot-policy/src/compile.rs:285-292`, `:436-449` [V]) keeping the value 0.
- [x] **Step 4:** Run `nix develop -c cargo test --workspace`. Expected: PASS; every existing assertion in `phase2_reserved_slots_are_pinned` holds. *Outcome: FAILED with the new names in `maps::ALL` (see below); 523 passed once they were left out of `ALL`.*
- [x] **Step 5:** Run GATES; commit `feat(common): W1 map values, raw records and hook bits`.

**Task 2: one plan assumption was false. The eleven new map names are NOT in `maps::ALL`.**
- Observed, with the names added to `ALL` as the task says: `nix develop -c cargo test --workspace` →
  `thread 'object_declares_every_contract_map' panicked at crates/trueroot/tests/ebpf_object.rs:22:9: map DIR_CLASS_A missing from .maps: ["EXEC_SCRATCH", "ARGV_WORK", "TASK_LINEAGE", …, "HEARTBEAT"]` (`test result: FAILED. 6 passed; 1 failed`).
- Why: `maps::ALL` is a contract with the built eBPF object (`crates/trueroot/tests/ebpf_object.rs:18-28` asserts every name is a `.maps` symbol and `ALL.len() == 18`), and the loader pins by it (`crates/trueroot/src/loader.rs:721`). Task 2 touches no eBPF source, so the maps do not exist yet.
- As built: the eleven `maps::*` name constants exist (`crates/trueroot-common/src/lib.rs`, the `// W1.` block in `mod maps`); `ALL` is unchanged. **Each later task that declares one of these maps in `crates/trueroot-ebpf/src/maps.rs` adds its name to `maps::ALL` and raises the `18` in `ebpf_object.rs:27` in the same commit** (Tasks 6, 7, 9, 10, 11). Not decided here: whether to declare all eleven at once instead.

**Task 2 other deviations (as built):**
- `layouts_are_pinned` pinned neither `RuleEntry` nor `RawPolicyMatch` before; the sizes now pinned were measured on `main`'s layout: `RuleEntry` 24, `RuleSet` 200, `RawPolicyMatch` 408 → 432.
- `RawPolicyMatch` field order: `…, policy_gen, hook, _pad2, opener, object, parent, path`. The current `file_open` program writes none of the new fields; its reservation is zeroed (`crates/trueroot-ebpf/src/policy.rs:150-153`), so it emits `hook = 0`, `parent = 0`.
- `RawPolicyMatch.hook` is one `hook_bit` (not an index); 0 means `file_open`. Added `hook_bit::name(bit) -> Option<&'static str>` (0 and `FILE_OPEN` → `"file_open"`, more than one bit or an unknown bit → `None`) and `self_hook::NAMES: [&str; 5]` (kernel hook name of value `i + 1`); neither is in the plan's list.
- A third `RuleEntry` writer the plan did not list: the test fixture `crates/trueroot/tests/policy_maps.rs:26` (`_pad: 0` → `hooks: 0`).
- `NameKey` and `SelfId` derive `PartialOrd, Ord` (as `FlagKey` does) so userspace can sort them.

### Task 3: Policy version 2, compile

**Files:**
- Modify: `crates/trueroot-policy/src/compile.rs`, `crates/trueroot-policy/src/check.rs` (the two new warnings)
- Test: `crates/trueroot-policy/tests/policy.rs`

**Interfaces:**
- Consumes: Task 1 model, Task 2 types; `Resolver`, `Matches`, `CompiledPolicy` (`compile.rs:19-40`, `:251-268` [V]).
- Produces:
  - `trait Resolver` gains `fn dirs(&self, globs: &[String]) -> Vec<(PathBuf, InodeKey)>` (directories only; `FsResolver` reuses `expand`, `compile.rs:130-143` [V]) and `fn parent_of(&self, path: &Path) -> Option<InodeKey>`.
  - `CompiledPolicy` gains `dir_class: Vec<(InodeKey, DirClass)>`, `named: Vec<(NameKey, u32)>`, `launch: Option<CompiledLaunch>`, `class_hooks: Vec<(u32, u32)>` (class id → hook mask). `struct CompiledLaunch { cfg: LaunchCfg, parents: Vec<(PathBuf, InodeKey)>, unresolved: Vec<String> }` (the paths let the event name an allowlisted parent; an unknown key renders as `dev:ino`).
  - `pub struct SelfPaths { pub dirs: Vec<PathBuf>, pub files: Vec<PathBuf> }`; `pub const SELF_CLASS: &str = "trueroot.self"`; `pub const SELF_RULE: &str = "self.protect"`; `pub fn compile_with(p: &Policy, r: &dyn Resolver, s: &SelfPaths) -> Result<CompiledPolicy, PolicyError>`. `compile(p, r)` is `compile_with` with empty `SelfPaths`.
  - `CheckError::ReservedClassId` → `"class id trueroot.self is reserved"`; `CheckError::TooManyNamedChildren { class, count, max }`; `Warning::ParentAllowUnresolved { exe }`.
- Rules the tests pin: an entry of kind `Dir`/`Tree` resolves to directory inodes in `dir_class`; a `File` entry that does not exist in a version 2 class becomes a `named` entry under its parent directory when the parent exists; `exclude` matches that exist become `(inode, CLASS_EXCLUDED)` in `obj_class`; every `RuleEntry.hooks` of a class is that class's mask; the self class is `Tree` over `s.dirs` plus `s.files`, hooks `write` + `namespace`, one deny rule in mode enforce on tags `tags::ALL & !tags::PKG_MANAGER`, always the highest class id.

- [x] **Step 1: Write the failing tests** (extend `FakeResolver`, `tests/policy.rs:30-64` [V], with `dir(glob, keys)` and `parent(path, key)`): `compile_resolves_directory_entries_with_depth`, `compile_writes_named_children_for_absent_files`, `compile_rejects_a_ninth_named_child`, `compile_writes_excludes_as_explicit_non_members`, `compile_sets_the_class_hook_mask_on_every_rule`, `v1_policy_compiles_to_hook_mask_zero_and_no_dirs`, `compile_with_adds_the_self_class_last`, `policy_cannot_name_or_weaken_the_self_class`, `compile_resolves_launch_parents_and_warns_on_missing`, `directory_in_two_classes_is_excluded_and_warned` (same handling as `compile.rs:340-372` [V]). `compile_is_deterministic` and the `evaluate` tests (`:845-1040`) must pass unchanged.
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot-policy --test policy`. Expected: compile failure (`compile_with` undefined). *Outcome: compile failure as expected (`no field named on type CompiledPolicy` and 15 more of the same kind: the new fields, types and `compile_with`).*
- [x] **Step 3: Implement.**
- [x] **Step 4:** Run the same command. Expected: PASS. *Outcome: `cargo test -p trueroot-policy`: 67 passed. No existing test was edited.*
- [x] **Step 5:** Run GATES; commit `feat(policy): compile directory classes, hook masks, launch guard and the self class`. *Outcome: workspace 534 passed (523 after Task 2); fmt, clippy, failure-table OK.*

**Task 3 deviations and choices (as built).**
- `Resolver::dirs` and `Resolver::parent_of` have default bodies (`compile.rs:39`, `:43`: no directories, no parent), so resolvers written before version 2 (`crates/trueroot/tests/policy_maps.rs` `OnePerClass`) compile unchanged. `FsResolver` implements both (`compile.rs:230`, `:259`).
- Added `CheckError::ReservedRuleId` (`check.rs:38`, "rule id self.protect is reserved"): a file rule named `self.protect` would make `rule_ids` ambiguous. Added `CheckError::NameTooLong { class, name, max }` (`check.rs:54`): a name guarded before it exists must fit the 31 bytes of `NameKey` (Decision 2). `TooManyNamedChildren` and `NameTooLong` are raised by `compile`, not `check`, because both depend on what exists on the host. `count` is the number of distinct absent names in the class, not map entries (one name in two homes counts once).
- `CheckError::ReservedClassId` applies to version 1 files too: a version 1 file with a class called `trueroot.self` parsed and compiled before and is now rejected.
- `SELF_CLASS` and `SELF_RULE` are appended after the file's sorted ids (`class_ids`, `rule_ids`), so they are the highest ids and the file's own ids do not move; those two vectors are therefore not fully sorted when the self class is present. The self class exists only when `SelfPaths` names something.
- The self class claims its keys first (`Claims::fixed`, `compile.rs:399`). A file class that names one of trueroot's files, directories or names loses that key to the self class **with no warning**. Owner: say if this should warn.
- Emptiness of a version 2 class counts what resolved (files, directories, names) before collisions are removed, as version 1 does for files.
- `exclude` in a directory class is applied only to regular files that exist at compile time, down to the entry's depth, by resolving the directory's children with and without the excludes. A file created later that matches `exclude` is a member until the next compile. A file two links of which sit in the directory, one excluded and one not, stays a member.
- A named entry is written only for a file entry whose last path component has no glob character; `~/.config/*.conf` gets none.

**Task 3 gaps for the owner (not fixed, by design of the maps).**
- `Resolver::dirs` has no way to report a `~/` directory that resolves outside its home; `FsResolver` drops it silently, where `paths` reports `SymlinkEscapesHome`.
- A file inside a directory class has no `obj_class` entry, so `ObjectInTwoClasses` cannot see a hard link from it into another class's file path: that class takes the inode. Likewise a `CLASS_EXCLUDED` entry ends the lookup for every class, including another directory class that holds a link to the same inode.
- `parent_allow` executables on btrfs/bcachefs are not checked for unique inode keys (`except_openers` is, `OpenerKeyNotUnique`). The plan does not ask for it.

### Task 4: Events for the new records

**Files:**
- Modify: `crates/trueroot-events/src/ecs.rs`, `crates/trueroot-events/src/coverage.rs`, `crates/trueroot-events/src/lib.rs`, `crates/trueroot/src/decode.rs`, `crates/trueroot/src/entity.rs`, `crates/trueroot/src/cli/explain.rs`
- Create: `crates/trueroot-events/tests/golden/launch_guard.json`, `crates/trueroot-events/tests/golden/self_protection.json`
- Test: `crates/trueroot-events/tests/contract.rs`, the `decode`/`entity` unit tests in their modules, `crates/trueroot/tests/cli.rs`

**Interfaces:**
- Consumes: `RawLaunchGuard`, `RawSelfProtection`, `RawPolicyMatch.hook/parent` (Task 2); `Event::base` (`ecs.rs:207` [V]); the reason-sentence style of `entity.rs:758-778` [V].
- Produces:
  - `Lineage.hook: Option<String>`, `Lineage.launch_guard: Option<GuardInfo>`, `Lineage.self_protection: Option<SelfProtInfo>`, `File.directory: Option<String>`, each `#[serde(default, skip_serializing_if = "Option::is_none")]`.
  - `struct GuardInfo { flag: Option<String>, interactive: bool, allowed_parent: Option<String>, scan_complete: bool, argv_source: ArgvSource }`, `enum ArgvSource { Bprm, Exec }` (snake_case); `struct SelfProtInfo { hook: String, target: String }`.
  - `Event::launch_guard(ts, id, process, user, lineage, rule: Rule) -> Event` (category `process`, action `launch_guard`); `Event::self_protection(ts, id, process, user, lineage, rule: Rule) -> Event` (action `self_protection`; category `process` for `task_kill` and `ptrace_access_check`, `configuration` for the three `bpf*` hooks; confirm both values are in the ECS 9.5.0 category list before committing).
  - `Coverage` gains optional `launch_guard: Option<GuardCoverage { state, argv_source, reason }>`, `self_protection: Option<SelfProtCoverage { state, hooks: Vec<String> }>`, `enforcement: Option<EnforcementCoverage { configured: bool, armed: bool, reason: Option<String> }>`; `Tamper::ObjectInTwoClasses` (`as_str` → `"object_in_two_classes"`).
  - `RawEvent::{LaunchGuard(RawLaunchGuard), SelfProtection(RawSelfProtection)}`; fixed ids `launch.unsafe-flags` / class `agent-cli`, and `self.protect` / `trueroot.self`.
  - Reason sentences: `"{deny|would deny|allow} launch of {exe}: flag {flag}; {interactive|no terminal in 16 ancestors}; {parent {path} allowlisted|no allowlisted parent}; scan {complete|incomplete}; argv from {bprm|exec}; mode {mode}"` and `"{deny|would deny} {hook} on {target} by rule self.protect on class trueroot.self; mode {mode}"`.

- [x] **Step 1: Write the failing tests.** `contract.rs`: `golden_launch_guard_byte_exact`, `golden_self_protection_byte_exact` via `golden_byte_exact!` (`contract.rs:167-175` [V]); `policy_match_hook_and_directory_are_additive` (the existing `policy_match.json` still round-trips byte for byte; an event with `hook` and `directory` set serialises both and reads back); `coverage_w1_blocks_are_additive`; `tamper_object_in_two_classes_serialises`. Add the two new files to `GOLDENS` (`:199-204`). Decoder: `decodes_launch_guard_and_self_protection_kinds`. Entity: `launch_guard_reason_names_every_input`, `policy_match_names_hook_and_parent_directory`. CLI: `explain_renders_launch_guard_and_self_protection`.
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot-events -p trueroot`. Expected: compile failure on the new constructors. *Outcome: compile failure for the intended reasons: E0432 unresolved imports `ArgvSource`, `GuardInfo`, ...; E0560 no field `directory` on `File`, no fields `launch_guard`/`self_protection`/`enforcement` on `Coverage`; E0609 no field `launch_guard` on `Lineage`; E0599 no function `launch_guard` on `Event`.*
- [x] **Step 3: Implement.** Write the two golden files from the constructors' output, read them, and check them by eye against the field list above before committing. `entity.rs` sets `lineage.hook` from `hook_bit::NAMES` on every kernel `policy_match`; the contract test's constructor leaves it `None`.
- [x] **Step 4:** Run the same command, then `git diff --stat crates/trueroot-events/tests/golden/`. Expected: PASS; only the two new files listed. *Outcome: `cargo test --workspace`: 546 passed (38 suites); was 534. `git diff --stat main --` on the four existing goldens prints nothing; `git status` lists `launch_guard.json` and `self_protection.json` as the only new files there. `tests/fixtures/explain.golden.txt` is unchanged.*
- [x] **Step 5:** Run GATES; commit `feat(events): launch_guard and self_protection actions, lineage.hook, file.directory`. *Outcome: `cargo fmt --check` clean; clippy 0 errors; failure table 13 rows, 10 tested, 3 pending (W2, W5).*

**Task 4 deviations and choices (as built).**

- The decoder and entity tests are in `crates/trueroot/tests/pipeline.rs:212-530`, not in `decode.rs`/`entity.rs`: neither file has a unit-test module and every existing test of them is there.
- `crates/trueroot/tests/decode_prop.rs:207` (`reserved_phase2_kinds_are_counted_as_unknown`) no longer lists `KIND_LAUNCH_GUARD` and `KIND_SELF_PROTECTION`: they have structs now and decode. The other four reserved kinds are still unknown.
- The goldens were written by hand before the constructors existed and the byte-exact tests then passed against the constructors' output, instead of being generated from it. Same result, stricter order.
- Files the task did not list had to change because struct literals gained fields: `crates/trueroot/src/coverage.rs:193-197` (the three coverage blocks are `None` until Tasks 5+ report them), `crates/trueroot/tests/{ecs_sink,store}.rs` (`directory: None`).
- `Event::self_protection` picks the category from `lineage.self_protection.hook` (`crates/trueroot-events/src/ecs.rs:410`): a hook name starting with `bpf` is `configuration`, anything else (an absent block included) is `process`. `event.type`/`event.outcome` of both new actions follow `lineage.effective`, as `policy_match` does (`ecs.rs:361`). Both categories are in `schemas/event.yml` of ECS v9.5.0 (checked with `gh api`). `denied` is not an expected type of either category in ECS; it is not one of `file` either, so this matches the existing `policy_match`.
- Reason sentences beyond the plan's template (`crates/trueroot/src/entity.rs:832-913`): with no flag found the flag part reads `no flag found`; the decision word is `deny` when the kernel denied, `allow` when a terminal or an allowlisted parent was found, else `would deny`; an executable or parent the generation's names do not have is written `inode <dev>:<ino>`; an unknown `effective` or `mode` gives `decode problem: ...` as `policy_match` does. A generation with no names is not a decode problem here, because the rule id and class are fixed.
- `RawSelfProtection` has no mode field, so the event always says `mode enforce` and `lineage.mode = enforce`; `effective` carries whether the kernel denied (`entity.rs:916-960`). Target wording: `daemon pid N, signal S` (`task_kill`), `daemon pid N, ptrace mode M`, `bpf id N, command C` (the three `bpf` hooks). An unknown hook value is `hook-N` with a `decode problem` reason. Extra test: `self_protection_reason_names_hook_and_target`.
- An unknown `RawPolicyMatch.hook` (more than one bit, or a bit with no name) leaves `lineage.hook` absent and makes the reason `decode problem: unknown hook value N` (`entity.rs:744-751`).
- `file.path` of a match on a name that did not exist at compile time is `<directory>/<basename>` when the directory is known (`entity.rs:764-779`); before, it was the bare basename.
- `explain` prints `hook`, `flag`, `terminal`, `parent`, `scan`, `argv`, `target` and `directory` lines only when the event has the field (`crates/trueroot/src/cli/explain.rs:95-123`).

**Task 4 gaps for the owner.**

- `file.directory` and the launch guard's executable and parent paths come from `GenNames.paths`, which today holds only compiled file objects (`crates/trueroot/src/policy_maps.rs:455`). `CompiledPolicy` carries no path for a `dir_class` key or a `parent_allow` executable, so on a real daemon these print as absent or `inode <dev>:<ino>` until the loader task that publishes names adds them. The tests publish the names by hand.
- Nothing emits `Tamper::ObjectInTwoClasses` or fills the three coverage blocks yet; they are types only.

### Task 5: Loader groundwork

**Files:**
- Modify: `crates/trueroot/src/btf.rs`, `crates/trueroot/src/loader.rs`, `crates/trueroot/src/coverage.rs`, `crates/trueroot/src/main.rs`, `crates/trueroot/src/daemon.rs`
- Test: unit tests in `btf.rs`, `loader.rs`; `crates/trueroot/tests/coverage.rs`

**Interfaces:**
- Consumes: `RawBtf` (`btf.rs:169` [V]), `Need`, `OFFSETS` (`:24`, `:47-133`), `OptionalLsm`, `attach_lsm`, `audit_needed`, `Loaded` (`loader.rs:170-178`, `:229-292`, `:306`, `:361-376` [V]).
- Produces:
  - `pub struct FuncProto { pub params: Vec<(String, Option<String>)> }` (parameter name; pointee struct name when the type is a pointer to a struct) and `pub fn RawBtf::func_proto(&self, func: &str) -> Result<FuncProto, BtfError>`.
  - `pub struct LsmArgs { pub values: Vec<(&'static str, u64)>, pub unresolved: Vec<(&'static str, String)> }` and `pub fn resolve_lsm_args(btf: &RawBtf) -> LsmArgs` over a table `LSM_ARGS: &[(&str /*global*/, &str /*bpf_lsm_<hook>*/, ArgSel)]`, `enum ArgSel { NthOfStruct(&'static str, u32), Named(&'static str), Count }`. Unresolved globals feed the same `requires` gating as offsets.
  - `OFF_FILE_MODE`, `OFF_DENTRY_PARENT`, `OFF_DENTRY_INODE` become `Need::Core` (Decision 4).
  - `Loaded.hook_reasons: Vec<(String, String)>` (hook name → reason), filled where `hooks_failed` is; `Status.hook_reasons` with `#[serde(default)]`; `snapshot_from_status` looks the reason up by exact name and falls back to today's substring match for files written by an older daemon.
  - `struct OptionalLsm` gains `twins: &'static [Hook]`; `pub fn twins_needed(tier: Tier, group_attached: &[&str]) -> Vec<&'static Hook>` (Decision 3). The twin group follows the same `requires` rule; extend `every_optional_offset_read_is_in_a_group_that_requires_it` to cover twin programs.
  - `pub struct TestSwitches { pub reject_program: Option<String>, pub pause_consumer_ms: u64, pub alloc_balloon: bool, pub unresolve_offset: Option<String>, pub withhold_page_offset: bool, pub boot_id: Option<String>, pub extra_bprm: Option<String> }`; `daemon::run(config_path: &Path, t: &TestSwitches)`; `load_and_attach_with(tier, cfg, pins, t: &TestSwitches)`. Hidden clap flags `--test-unresolve-offset <GLOBAL>`, `--test-withhold-page-offset`, `--test-boot-id <ID>`, `--test-extra-bprm <before|after>` (used in Task 9) beside `--test-reject-program` (`main.rs:46-47` [V]).

- [x] **Step 1: Write the failing tests.** `btf.rs` (extend the test `Builder`, `:370-420` [V], with `func` and `func_proto`): `func_proto_lists_parameter_names_and_pointee_structs`, `func_proto_of_unknown_function_is_an_error`, `lsm_arg_selects_the_first_dentry_parameter_wherever_it_is` (a two-parameter and a three-parameter prototype of the same hook give indexes 0 and 1), `lsm_arg_count_is_the_parameter_count`. `loader.rs`: `twins_attach_below_t2_and_for_a_failed_hook_at_t2`, `unresolve_switch_marks_one_optional_offset_unresolved`. `tests/coverage.rs`: `failed_hook_reason_is_looked_up_by_exact_name` (hooks `inode_create` and `security_inode_create` with different reasons each get their own).
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot`. Expected: compile failure.
  Outcome: 54 compile errors, all for the missing names (`ArgSel`, `func_proto`, `select_arg`, `twins_of`, `twins`, `hook_reasons`, `LSM_ARGS`, `unresolve`, `resolve_offsets_in`, `KIND_PTR`, `KIND_FUNC`, `Twins`, `twins_needed`, `resolve_args`, `LsmArgs`).
- [x] **Step 3: Implement.** The prototype reader walks `KIND_FUNC` → `KIND_FUNC_PROTO` → parameters, resolving typedef/const/pointer chains with the existing `resolve` helper.
- [x] **Step 4:** Run the same command. Expected: PASS, including `optional_lsm_groups_require_only_optional_offsets` (`loader.rs:1191` [V]) and `below_t2_optional_lsm_groups_are_not_attempted_and_say_so` (`:1437`).
  Outcome: `cargo test -p trueroot` 341 passed; `cargo test --workspace` 556 passed (was 546).
- [x] **Step 5:** Run GATES; commit `feat(loader): BTF function prototypes, exact hook reasons, twins for unattached hooks`.

**Task 5 deviations and notes.**
- `twins_needed` is not the plan's signature. It is `fn twins_needed(tier, attached: &[&str], unresolved: &[(&'static str, String)]) -> Twins<'static>` (`crates/trueroot/src/loader.rs:236`), private, over `twins_of` (`:199`), which takes the groups so the unit test can use fixtures. Reason: "the twin group follows the same `requires` rule" needs the unresolved globals, and a twin that is skipped for that reason has to reach `hooks_failed` with a reason, so the result carries `skipped` beside `attach` (`struct Twins`, `:187`).
- `LSM_ARGS` is empty in this task (`crates/trueroot/src/btf.rs:149`); its rows come with the programs in Task 6. Extra public helpers so the logic is testable without a kernel: `select_arg` (`btf.rs:382`), `resolve_args` (`:415`), `resolve_offsets_in` (`:476`), `kernel_btf` (`:503`).
- No global in `OFFSETS` is optional after Decision 4, so existing tests changed: `only_the_phase2_shared_offsets_are_optional` became `the_phase2_shared_offsets_are_core` (`btf.rs:818`); `unresolved_optional_offset_is_recorded_not_an_error` and `unresolved_core_offset_is_an_error` (`:834`, `:855`) use a fixture table for the optional path; the loader fixture `GROUPS` requires `ARG_OPT_DENTRY`/`ARG_OPT_MODE` instead of the two offsets (`loader.rs:1270`) and left `optional_lsm_groups_require_only_optional_offsets` (`:1469`), which now also accepts an `LSM_ARGS` global; `every_optional_offset_read_is_in_a_group_that_requires_it` no longer asserts the optional set is non-empty (`:1605`; it is empty until Task 6 adds rows) and counts a group's twins as loaded by the group.
- `Status.hook_reasons` is `#[serde(default, skip_serializing_if = "Vec::is_empty")]` (`crates/trueroot/src/status.rs`), as `tamper` is, so a status file with no failed hook is unchanged.
- Outside the plan's file list: `crates/trueroot-vmtest/src/bench/classify.rs` (one `TABLE` row, `hook_reasons` is `Ignore` like `hooks_failed`) and `crates/trueroot-vmtest/tests/bench_classify.rs` (the exhaustive destructure). That test stops compiling for any new `Status` field by design.
- The three switches `withhold_page_offset`, `boot_id`, `extra_bprm` are parsed and carried but read by nothing until Task 9.

### Task 6: The file-hook surface, attached on every leg (KW1-a)

After this task W3 can start.

**Files:**
- Create: `crates/trueroot-ebpf/src/hooks.rs` (the eleven `inode_*` entry points and twins), `crates/trueroot-ebpf/src/fim.rs` (the `fim_observe` seam), `crates/trueroot-vmtest/src/scenarios/prevention.rs`, `docs/spikes/w1-hooks.md`
- Modify: `crates/trueroot-ebpf/src/main.rs`, `crates/trueroot-ebpf/src/policy.rs`, `crates/trueroot-ebpf/src/offsets.rs`, `crates/trueroot/src/loader.rs`, `crates/trueroot/src/btf.rs` (`LSM_ARGS` rows), `crates/trueroot/tests/ebpf_object.rs`, `crates/trueroot-vmtest/src/scenarios/mod.rs:55-64`, `crates/trueroot-vmtest/src/scenarios/loader.rs`, `docs/failure-table.md`, `docs/spikes/verifier-counts.md`

**Interfaces:**
- Consumes: Task 5 (`resolve_lsm_args`, `twins`, `TestSwitches`); `policy_file_open` (`policy.rs:65` [V]); `lineage_get` (`crates/trueroot-ebpf/src/lineage.rs:59` [V]); `rd`, `file_inode_key` (`offsets.rs:84`, `:115` [V]).
- Produces:
  - LSM programs and twins, hook name → program / twin program: `inode_create` → `trueroot_icre` / `trueroot_icref`; `inode_mknod` → `_imkn`; `inode_mkdir` → `_imkd`; `inode_symlink` → `_isym`; `inode_unlink` → `_iunl`; `inode_rmdir` → `_irmd`; `inode_link` → `_ilnk`; `inode_rename` → `_iren`; `inode_setattr` → `_isat`; `inode_setxattr` → `_isxa`; `inode_removexattr` → `_irxa` (twin = the same name with `f` appended; twin hook name `security_<hook>`).
  - One `OptionalLsm` group per hook in `OPTIONAL_LSM` (`loader.rs:181` [V]), named by the hook, `requires` = that hook's argument globals; `test_reject` of `inode_create` is `test_verifier_reject`. `TEST_OPTIONAL_LSM` and `TEST_OPTIONAL_HOOK` are removed; `TEST_REJECT_HOOKS` (`loader.rs:52` [V]) lists the eleven hook names instead.
  - `pub struct HookArgs { pub hook: u32 /*hook_bit*/, pub object: Option<InodeKey>, pub parent: Option<InodeKey>, pub parent2: Option<InodeKey>, pub dentry: u64 }` and `pub unsafe fn policy_hook(a: &HookArgs, lsm: bool) -> i32` in `policy.rs`; `policy_file_open` builds a `HookArgs` and calls it. Order inside: `bpf_get_current_task_btf` → `lineage_get` → `fim_observe` → untagged return → class lookup → rules.
  - `#[inline(always)] pub unsafe fn fim_observe(a: &HookArgs, l: Option<*mut TaskLineage>)` in `fim.rs`, empty body, with a doc comment that W3 owns it.
  - In this task `policy_hook` evaluates `file_open` exactly as today; the other hooks only run the lineage read and `fim_observe`. Evaluation on them is Task 7.

Kernel facts this task depends on:
- [V] An LSM program's last context argument is the earlier verdict, and a non-zero one is returned unchanged (`main.rs:84-95`).
- [V] `EbpfLoader::override_global(name, value, true)` is how a rodata global is set (`loader.rs:713-757`).
- [G-1] `#[lsm(hook = "inode_create")]` and the ten others load and attach on all four T2 legs, 5.14 included.
- [G-2] Kernel BTF has a `bpf_lsm_<hook>` function for each, with named parameters (`probe.rs:104` [V] shows only that `bpf_lsm_bprm_check_security` exists).
- [G-3] `inode_setattr`, `inode_setxattr`, `inode_removexattr` take a leading idmap or user-namespace argument on some legs and not others.
- [G-4] A context argument index read from a rodata global can pick between constant `ctx.arg(0)` / `ctx.arg(1)` arms, and the verifier accepts the arm the kernel does not have because it is dead.
- [G-5] `fentry` on each `security_inode_*` function attaches on all five legs.
- [G-6] Reading the lineage before the class lookup keeps `open_storm`-style cost acceptable.

- [x] **Step 1: Spike G-1…G-5 before writing the real programs.** Add the eleven LSM programs and twins as bodies that only return the earlier verdict (LSM) or 0 (twin); register the groups; build. Run `TRUEROOT_VM_TAG=w1t6a nix develop -c cargo xtask vmtest --distro alma9,fedora,debian12,ubuntu2404,ubuntu2404-nolsm --scenario tier_t2_on_lsm_distros` (and `tier_ubuntu_nolsm_is_t1` on the last leg), then read each leg's daemon log for `hooks attached` and the `verifier <hook>` lines (`loader.rs:823` [V]). Record per leg and per hook in `docs/spikes/w1-hooks.md`: attached or the error; the resolved parameter list from `func_proto`; whether G-4's dead arm verified. *Done: all eleven attach on the four T2 legs and every twin on ubuntu2404-nolsm; G-2, G-3, G-5 true; G-4 false (two program variants per moved hook). `docs/spikes/w1-hooks.md`.*
  **Stop conditions.** `inode_create`, `inode_rename` or `inode_setattr` cannot attach on `alma9` by any argument lookup: stop, approach B is dead (spec KW1-a); report to the owner. G-2 false on a leg: fall back to a kernel-version table for that hook's arguments and report it. G-4 false: build two program variants per affected hook (`trueroot_isat` / `trueroot_isat1` and so on) and let the loader pick by `LsmArgs`, the way `Hook::program_for` picks a program (`loader.rs:117` [V]); record which. Any other hook failing on a leg: keep it, it lands in `hooks_failed` on that leg with its reason; list it in the spike file.
- [x] **Step 2: Write the failing scenarios** in `scenarios/prevention.rs` (register the module in `all()`), using `fresh`/`start_ready` from `scenarios/loader.rs`: *Done.*
  - `w1_hooks_attach_all_legs` (all legs): on T2 legs `hooks_attached` contains `file_open` and the eleven hook names minus those the spike file lists for that leg, and no twin; on `ubuntu2404-nolsm` it contains the eleven `security_inode_*` names.
  - `hook_reject_degrades_class` (T2 legs), first half: with `--test-reject-program inode_create`, tier is T2, `hooks_failed == ["inode_create"]`, `security_inode_create` is attached (Decision 3), coverage status is `degraded`. Rewrite `optional_lsm_reject_keeps_tier` (`scenarios/loader.rs:424` [V]) to use `inode_create` instead of `test_lsm_optional`.
  - `optional_offset_unresolved_keeps_tier` (T2 legs; rulings item 13): with `--test-unresolve-offset ARG_INODE_SETATTR_DENTRY`, tier T2, `inode_setattr` in `hooks_failed` with a reason containing `is not attached (tier unchanged)` (`loader.rs:270-273` [V]).
  - `optional_groups_not_attempted_below_t2` (`ubuntu2404-nolsm`; rulings item 13): `reasons` contains `optional LSM groups not attempted` (`loader.rs:257-260` [V]) and no optional hook is in `hooks_failed`.
  - `w1_open_cost_reported` (`fedora`, `alma9`; prints, asserts nothing): ns per open over 200,000 opens of an unclassified file, with the daemon stopped and running.
- [x] **Step 3:** Run `TRUEROOT_VM_TAG=w1t6b nix develop -c cargo xtask vmtest --distro fedora,ubuntu2404-nolsm --scenario w1_hooks_attach_all_legs`. Expected: FAIL only if the spike left a hook out; otherwise it passes already and the other three fail (`inode_create` is not yet a reject target; the switch is not wired). Also run `w1_open_cost_reported` on `fedora` and `alma9` now and keep its output: this is the baseline before the reorder. *Done; the baseline was not obtained (spike file, G-6).*
- [x] **Step 4: Implement** the real entry points (argument extraction into `HookArgs` per the spike's parameter lists), the `policy_hook` reorder, the group rows, the reject target, the unresolve switch. Update `tests/ebpf_object.rs` with `object_has_the_w1_file_hook_programs` and the loader unit tests that name the test group (`optional_lsm_groups_are_empty_outside_the_reject_test`, `loader.rs:1468` [V], becomes `optional_lsm_groups_are_the_eleven_inode_hooks`). *Done.*
- [x] **Step 5:** Run all four scenarios on all five legs (`TRUEROOT_VM_TAG=w1t6c`), then `--scenario all` on `alma9` and `ubuntu2404-nolsm`. Expected: PASS; no Phase 1 scenario regresses. *Done, with one regression: `preexisting_tree_seeded` fails on alma9 and ubuntu2404 (start-up is longer; spike file).*
- [x] **Step 6: Check G-6.** Run `w1_open_cost_reported` again on `fedora` and `alma9`. Record the Step 3 baseline and these figures (stopped and running, both legs) in `docs/spikes/w1-hooks.md`. **Stop condition:** the running-daemon figure more than doubles: report to the owner before continuing (the alternative is a class lookup first and `fim_observe` behind its own map probe, which is W3's call). *Done: at most 1.45 times the stopped figure; stop condition not fired.*
- [x] **Step 7:** Add the failure-table row `| A W1 file hook fails to attach or verify | Tier stays T2; the hook is in hooks_failed with its reason; its fentry twin records; classes naming it read audit; coverage degraded | hook_reject_degrades_class, optional_offset_unresolved_keeps_tier |`. Append the new programs' verifier counts per leg to `docs/spikes/verifier-counts.md`. *Done.*
- [x] **Step 8:** Run GATES; delete the Lima instances; commit `feat(ebpf): inode hook surface with twins, lineage read first, fim_observe seam`. *Done: `9ec942f`; the instances were stopped, not deleted (coordinator).*

### Task 7: Evaluation on every hook (G3, G4 mechanics)

**Review point 1 (coordinator, mid-build; to be checked test-first in this task).** A rename over an existing protected file: the replaced inode (`new_dentry->d_inode`) is never looked up, and `named` entries exist only while the file is absent. Add the case `rename_over_file_entry` to `g4_persist_write_denied`, run it, and only if it fails make `inode_rename` also look up the new dentry's inode in `OBJ_CLASS` and `(new parent, new name)` in `NAMED`. Stop and report if that lookup breaks the verifier budget on a leg. Outcome is recorded under this task's steps.

**Files:**
- Modify: `crates/trueroot-ebpf/src/maps.rs`, `crates/trueroot-ebpf/src/policy.rs`, `crates/trueroot-ebpf/src/hooks.rs`, `crates/trueroot/src/policy_maps.rs`, `crates/trueroot/src/coverage.rs`, `crates/trueroot/src/status.rs`, `crates/trueroot/src/kernel_maps.rs`, `crates/trueroot/src/cli/status.rs`, `crates/trueroot/src/cli/coverage.rs`, `crates/trueroot-vmtest/src/scenarios/prevention.rs`, `docs/limitations.md`
- Test: `crates/trueroot/tests/policy_maps.rs`, `crates/trueroot/tests/coverage.rs`

**Interfaces:**
- Consumes: `CompiledPolicy` fields (Task 3), `HookArgs`/`policy_hook` (Task 6), `PolicyMap`, `Entry`, `MapBackend`, `MemBackend` (`policy_maps.rs:26-51`, `:375` [V]).
- Produces:
  - Maps `DIR_CLASS_A/B: HashMap<InodeKey, DirClass, 1024>`, `NAMED_A/B: HashMap<NameKey, u32, 256>` in `maps.rs`, in the style of `OBJ_CLASS_A/B` (`maps.rs:109-111` [V]).
  - `PolicyMap::{DirClass, Named}`, `Entry::{DirClass(InodeKey, DirClass), Named(NameKey, u32)}`; `apply` writes them into the inactive set before the selector flips.
  - Kernel lookup order in `policy_hook`: `OBJ_CLASS[object]` (a `CLASS_EXCLUDED` value ends the lookup); else `NAMED[(parent, d_name)]` for hooks that have a dentry; else walk `d_parent` up to `DIR_WALK_DEPTH` levels in `DIR_CLASS`, a hit counting only when its `depth` covers the level; a walk that ends at the bound without reaching the root counts `drop_idx::DIR_WALK_TRUNCATED`. Then for `inode_unlink`/`rmdir`/`link`/`rename` the same for `parent` and `parent2`. A rule applies only when `hooks == 0 && hook == FILE_OPEN` or `hooks & hook != 0`; `file_write` is `file_open` with `FMODE_WRITE` set in `OFF_FILE_MODE`. Deny is `-EACCES`.
  - `pub enum Enforce { Off, Armed, BootFallback { unconfirmed: u32 } }`; `clamp_objects(objects, tier, enforce: Enforce, hooks_failed: &[String], class_hooks: &[(String, Vec<String>)])`; `snapshot_from_status`'s last parameter becomes `Enforce`. Failed-hook reason text: `"enforce rule, audited only on {hook}: hook not attached"`.
  - `PolicyStatus.class_hooks` (`#[serde(skip)]`), filled where `objects` is.
  - CLI drop text gains `dir_walk_truncated` (and the three other W1 counters, which stay 0 until their tasks).

Kernel facts: [G-7] truncate reaches `inode_setattr` with `ATTR_SIZE`; chmod and chown reach it too. [G-8] a rename exchange reaches `inode_rename` with both dentries. [G-9] a four-level `d_parent` walk plus the named lookup verifies in each of the twelve programs on `alma9`.

- [x] **Step 1: Write the failing unit tests.** `tests/policy_maps.rs`: `apply_writes_dir_and_named_entries_into_the_inactive_set`, `apply_over_capacity_fails_and_keeps_old_selector` (a `MemBackend` with a capacity of 2 and three directory entries: `apply` errs, selector and generation unchanged). `tests/coverage.rs`: `class_on_a_failed_hook_reads_audit_with_the_hook_in_the_reason`, `boot_fallback_clamp_names_the_count` (text `"enforce rule, audited only: boot assessment fallback after 3 unconfirmed boots"`), `dir_walk_truncated_degrades`.
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot`. Expected: compile failure.
- [x] **Step 3: Write the failing scenarios** (T2 legs unless said; each installs its own version 2 `active.toml` through a `begin` helper like `scenarios/policy.rs:108` [V] with `enforce_enabled = true`; tagged commands run under `lt-agent` as `scenarios/lineage.rs` does):
  - `g3_cred_read_denied`: tagged read of a member of a `dir/` class → `EACCES` and a `policy_match` with `lineage.hook == "file_open"`; untagged and an `except_openers` reader succeed; the same policy in audit mode: read succeeds, event `effective == audit`.
  - `g3_new_key_covered`: a file created in the directory after apply is denied with no re-apply.
  - `g4_persist_write_denied`: cases `write_open`, `truncate`, `chmod`, `create`, `mkdir`, `symlink`, `link_into`, `rename_into`, `rename_over`, `rename_out`, `rename_exchange`, `unlink`, `rmdir`, `setxattr`, plus `named_child` (creating an absent named file under an otherwise unguarded directory is denied; creating another name there is not). Each asserts the errno and the event's `lineage.hook`; namespace cases assert `file.directory`.
  - `g4_pkg_manager_untouched`: an `lt-pmsh` (PKG_MANAGER) lineage writes the guarded directory: no deny, no event.
  - `hook_reject_degrades_class`, second half: with `inode_create` rejected, a class listing `namespace` reads `audit` in the coverage event with the reason above, and a tagged create succeeds with a record from the twin.
  - `w1_twins_audit_below_t2` (`ubuntu2404-nolsm`): the `g3`/`g4` cases succeed and each yields an audit `policy_match` from the twin.
- [x] **Step 4:** Run `TRUEROOT_VM_TAG=w1t7a nix develop -c cargo xtask vmtest --distro fedora --scenario g4_persist_write_denied`. Expected: FAIL at the first case (the operation succeeds).
- [x] **Step 5: Implement.**
- [x] **Step 6:** Run the unit tests (PASS), then every scenario above on all five legs (`TRUEROOT_VM_TAG=w1t7b`). Expected: PASS. **Stop conditions:** G-7 or G-8 false on a leg: that case fails; report which operation escapes, add it to `docs/limitations.md` and the spike file, and ask the owner whether to add the missing hook (`path_truncate` is outside the spec's hook list). G-9 false: lower the walk in that program only as far as it verifies, count the rest as `DIR_WALK_TRUNCATED`, and report the depth reached; a depth below 2 on `alma9` is a stop.
- [x] **Step 7:** In `docs/limitations.md` replace the rename-replace entry (`:86` [V]) with: closed for classes written as a directory, unchanged for file entries.
- [x] **Step 8:** Run GATES; delete the Lima instances; commit `feat(policy): evaluate write, attribute and namespace hooks; directory and named-child classes`.

**Outcome (build, 2026-12-01).** Done under the owner's eighth-round rule: unit tests and one local VM leg (fedora 7.2.11, tag `w1b1`); the other four legs are CI's.

- Steps 1-2: the unit tests failed to compile first, then pass. One was added late, test-first: `coverage_counts_directory_and_named_entries` (a class with only directory or named entries read `uncovered`, "its paths match no files on this host"; `object_coverage` now counts `dir_class` and `named`).
- Steps 3-4: `g4_persist_write_denied` failed first as expected.
- **Review point 1:** shown test-first on fedora with the second-name lookup switched off: `g4_persist_write_denied` failed exactly `rename_into`, `rename_over`, `rename_over_file_entry` (errno 0, want 13), the other 13 cases passing. `policy_hook` now looks the other name of a rename or link up as well (`OBJ_CLASS` on its inode, then `NAMED`, then the directory walk); all 16 cases pass. No verifier budget problem on fedora (`inode_rename` 31,124 of 1,000,000).
- Step 5: as planned, with these differences. `CompiledPolicy` gained `dir_paths` (userspace needs the directory paths for events and coverage). The lookup for the parents is the directory walk from the dentry, not separate `parent`/`parent2` lookups. `launder` (`policy.rs`) was added after the first build cost 579,714 verified instructions for `file_open` and 2,962 ms of daemon start; see `docs/spikes/verifier-counts.md`.
- Step 6, fedora `--scenario all`: 55 of 56 pass with the Task 7 and Task 8 build; the one failure was a Task 8 scenario fault, fixed and passing on its own afterwards. `drops.dir_walk_truncated` 0. G-7 and G-8 hold on fedora (truncate, chmod and exchange cases denied). G-9 on alma9 is **not measured locally**; CI decides. `g4_pkg_manager_untouched` passes on fedora. Open cost: 732 ns/open stopped, 762 running (200,000 opens, one run).
- Two scenario corrections found by that run: `hook_reject_degrades_class` creates its file without write access (`fsop create_ro`), because a write open of the new file is still denied at `file_open`, correctly; `preexisting_tree_seeded` releases its agent with a file instead of a 3 s sleep, which raced the daemon start on three legs of the Task 6 run.
- Open question for review: `DIR_WALK_DEPTH` equals the deepest class depth (4), so a walk that ends at the bound below the root has lost nothing, yet it counts `dir_walk_truncated`. Implemented as written; the counter stayed 0 in every fedora scenario.
- Step 8: the Lima instances are stopped, not deleted (deleting needs the owner's word).

### Task 8: "Interactive" becomes the 16-ancestor walk (Phase 1 behaviour change)

**Review point 2 (coordinator, mid-build).** `ancestry` takes its scratch as a parameter, `ancestry(task, state: *mut AncestryState)`, with exec passing its per-CPU `ARGV_WORK` scratch, so Task 9's launch guard (an LSM hook, which can be preempted) can pass state that is not per-CPU. Record `verifier sched_process_exec` per leg after this task (alma9's 5.14 reports no verified count).

**This changes shipped Phase 1 behaviour** (spec open item 5, option (b); rulings second round, item 2). Before: an agent exec is tagged `AGENT_UNSAFE_LAUNCH` when the exec'ing task itself has no `signal->tty` (`crates/trueroot-ebpf/src/exec.rs:333-340` [V]). After: it is tagged only when neither it nor any of at most 16 `real_parent` ancestors has one. `setsid` under an interactive shell is no longer "unattended".

**Files:**
- Create: `crates/trueroot-ebpf/src/ancestry.rs`
- Modify: `crates/trueroot-ebpf/src/exec.rs:333-340`, `crates/trueroot-ebpf/src/main.rs`, `crates/trueroot-vmtest/src/scenarios/lineage.rs:758-800`, `docs/spec.md` (G2 wording, if it still says own-task), `docs/limitations.md`, `docs/spikes/verifier-counts.md`

**Interfaces:**
- Consumes: `rd`, `OFF_TASK_REAL_PARENT`, `OFF_TASK_SIGNAL`, `OFF_SIGNAL_TTY`, `OFF_TASK_MM`, `OFF_MM_EXE_FILE` (all `Need::Core`, `btf.rs:51-90` [V]); `count_drop` (`crates/trueroot-ebpf/src/events.rs:23` [V]).
- Produces: `pub const MAX_ANCESTORS: u32 = 16`; `pub struct Ancestry { pub tty: bool, pub truncated: bool, pub depth: u32 }`; `#[inline(always)] pub unsafe fn ancestry(task: u64) -> Ancestry` (checks `task` and up to 16 ancestors; stops at a task whose `real_parent` is itself or null; `truncated` when the bound ends the walk first, counted in `drop_idx::ANCESTOR_WALK_TRUNCATED`). Task 9 extends it with the allowlist lookup.

Existing tests that change:
- `unsafe_launch_without_tty_tagged` (`scenarios/lineage.rs:758` [V]): its three `setsid -w` cases keep passing only if no ancestor of the scenario process has a terminal [G-10: the harness reaches the guest through `limactl shell` (`xtask/src/vmtest.rs:577` [V]) without a terminal]. A new case is added: `helper pty -- /bin/sh -c "setsid -w lt-agent --yolo -c true"` now expects `[Tag::Agent]` only (before this task it would have been tagged). The existing `pty` case is unchanged.
- No unit test and no userspace code reads the tty: `rg -n "OFF_SIGNAL_TTY" crates` shows `exec.rs` only [V].

Kernel fact: [G-11] sixteen `real_parent` hops with two reads each fit `trueroot_exec`'s verifier budget on every leg (it is at 186,698 of 1,000,000 on `alma9` and 197,213 on `ubuntu2404`, `docs/spikes/verifier-counts.md` [V]).

- [x] **Step 1: Change the scenario first.** Add the `setsid under a pty` case above, and a case `orphaned launcher`: `helper pty -- /bin/sh -c "(setsid lt-agent --yolo -c 'sleep 2; exec lt-agent --yolo -c true' &)"`, where the inner exec happens after the shell has exited and the launcher is re-parented to PID 1. The inner exec expects `[Tag::Agent, Tag::AgentUnsafeLaunch]`: a daemonised launcher is not interactive (spec §4, limits).
- [x] **Step 2:** Run `TRUEROOT_VM_TAG=w1t8a nix develop -c cargo xtask vmtest --distro fedora --scenario unsafe_launch_without_tty_tagged`. Expected: FAIL at `setsid under a pty` (tagged today).
- [x] **Step 3: Implement** `ancestry` with the phase-boundary pattern the exec program already uses (state in map memory, `vr`/`vw`, `exec.rs:186-191`, `argv.rs:112-118` [V]) and call it at `exec.rs:333`.
- [x] **Step 4:** Run the scenario on all five legs, then `--scenario all` on `alma9` (`TRUEROOT_VM_TAG=w1t8b`); read the `verifier sched_process_exec` line on each leg and add the new counts to `docs/spikes/verifier-counts.md`. Expected: PASS. **Stop conditions:** G-10 false (the original `setsid` cases stop tagging): the harness has a terminal ancestor; run those cases through a transient unit (`systemd-run --wait --pipe`, as `agent_oom_same_as_crash` does) and say so in the commit. G-11 false on a leg: split the walk across a tail of bounded phases; if it still does not fit at 16, stop and report the depth that does, because the guard (Task 9) must use the same number.
- [x] **Step 5:** Add to `docs/limitations.md`: a controlling terminal on any of 16 ancestors counts as a person present (`ssh -t` in CI, `script`); beyond 16 the walk is counted, not guessed.
- [x] **Step 6:** Run GATES; delete the Lima instances; commit `feat(lineage)!: AGENT_UNSAFE_LAUNCH uses the 16-ancestor terminal walk` with a body that states the before and after.

**Outcome (build, 2026-12-01).** One local leg (fedora), the rest from CI.

- Steps 1-2: with the Task 7 build, `setsid under a pty` failed as expected: tags `[Agent, AgentUnsafeLaunch]`, want `[Agent]`.
- Step 3: `ancestry(task, state)` per review point 2; exec passes `ARGV_WORK`'s `anc`. An unreadable terminal pointer counts as a terminal (no tag on a failed read).
- Step 4, fedora: `unsafe_launch_without_tty_tagged` passes; `sched_process_exec` 146,857 / 2,105 (was 146,042 / 2,048). G-10 holds on fedora (the three plain `setsid -w` cases are still tagged). G-11 holds on fedora; the other legs and the alma9 `--scenario all` run are CI's.
- The `orphaned launcher` case differs from the plan's command: the launcher is a plain `sh` started with `setsid -f` (the plan's `lt-agent` launcher is itself an agent exec, and the tag is only set on the exec that adds AGENT), and its exec is found by a marker argument, because its event's chain does not contain the pty helper once the processes in between have exited.
- `docs/spec.md` G2 already says "no ancestor"; unchanged.
- Step 6: instances stopped, not deleted.
- **G-10 is false on NixOS** (CI run 46787198151, reproduced locally with the nix vm check of `1bd72f5`). The NixOS test driver's backdoor shell is a systemd service that opens `/dev/hvc0` without `O_NOCTTY`, so hvc0 is its controlling terminal and every process the suite starts has a terminal ancestor; the walk found it, correctly. Per the Step 4 stop condition, the unattended cases run in a transient unit (`systemd-run --wait --pipe`, parent PID 1) and are found by a marker argument placed before any long argument, because an event's `process.args` is cut at 512 bytes (`47d3161`, `f063b67`). Limitation: on NixOS, and on any host whose services are started from a shell holding a console as its controlling terminal, launches from that shell's descendants count as interactive.
- CI fixes on `w1-build` (`47d3161`, `f063b67`): the debian12 6.1 verifier rejected `file_open` and the inode hooks (read of a key slot written only on success paths), so the daemon ran at T1; the key functions now return `InodeKey` with `NO_INODE`. The NixOS coreutils opener copy is named `head` (multicall binary). Local nix vm check of `f063b67`: 55 passed, 0 failed.
- **Pushes now follow the eighth-round ruling** (`docs/superpowers/specs/2026-12-01-phase2-rulings.md`): a build agent runs the gates and one local VM leg, pushes its branch and opens a draft PR so CI runs the matrix; nothing is merged on GitHub. This replaces "Nothing is pushed" under Global Constraints.

**Review of tasks 1-8 (2026-12-02), fixed on w1-build.** Shown test-first on debian12 (6.1).
- Finding 1: `policy_hook` read the second name of a rename or link only when the first had no class, so a source in a class with no rule for the hook hid a guarded destination. Each name is now decided on its own inode and the strictest decision wins. New G4 cases `rename_from_classed`, `link_from_classed`, `link_file_entry_into` and `symlink_over_file_entry` (the last runs only where it is refused). `inode_link` 336,410 and `inode_rename` 336,465 verified instructions on 6.1.
- Finding 2: an `exclude` writes `CLASS_EXCLUDED` only where the compile-time directory walk reaches the excluding class first, so a file the walk places under `trueroot.self` or another class's directory stays in that class. What the walk does not settle:
  - It walks the resolved path (re-review of 8ad34b7, item 1, fixed on w1-phase2): the kernel follows `d_parent`, and a lexical walk through a root-made symlink such as `/var/lib/foo -> /var/lib/trueroot/sub` led back to `/var/lib`, so the exclude could still end the lookup of a self-class file. Unit test `an_exclude_walks_the_resolved_path`.
  - Where it cannot read a parent (`parent_of` fails: the file went away or a parent is unreadable at compile time), the walk finds no class and the exclude is kept. That is the pre-fix behaviour for that one file, until the next compile.
  - Two classes excluding the same file: the entry keeps the first class id (`or_insert`), and the walk is checked against that class only. When the walk reaches the second class instead, the exclude is dropped and the file stays in the second class. This errs towards the stricter result.
- Re-review item 3: G4 `rename_audit_then_enforce` and `rename_enforce_then_audit` (class `w1-aud`, fixed audit mode) pin that a rename with an audit deny on one name and an enforce deny on the other is refused in either order, recorded with the enforce rule.
- Finding 3, owner ruling (2026-12-02): credential directory classes also list `inode_rename` and `inode_link`, so moving or hard-linking a protected credential out of the directory is denied for AGENT in enforce mode and recorded otherwise. The fixture's `w1-cred` class lists them (cases `link_cred_out`, `rename_cred_out`). `docs/limitations.md` keeps the gap only for configs that leave the hooks out. Task 16 applies the ruling to the shipped classes.
- Finding 6: `docs/limitations.md` says a rename exchange is recorded once below T2.

### Task 9: Launch guard at `bprm_check_security` (KW1-b)

**Carried from review** (changes to what Tasks 5–8 leave behind; check each before Step 1 and make it here if it is not already done):

1. **`--test-reject-program bprm_check_security` must be an accepted value.** The flag is checked against `TEST_REJECT_HOOKS` (`crates/trueroot/src/main.rs:46`, `crates/trueroot/src/loader.rs:52` [V]), which Task 6 rewrites. Check: `rg -n "TEST_REJECT_HOOKS" crates/trueroot/src/loader.rs` shows a list that contains `sched_process_exec`, `file_open` and the hooks Task 6 added. This task adds `bprm_check_security` to it. If `sched_process_exec` or `file_open` is missing, put it back: `verifier_reject_falls_back` and `exec_reject_is_tx`-style scenarios use them.
2. **`ancestry` must take its scratch state from the caller.** Task 8 builds it on the exec program's phase-boundary pattern, whose state is the per-CPU `ARGV_WORK` (`crates/trueroot-ebpf/src/exec.rs:199`, `maps.rs:129` [V]). The guard is an LSM program and can be preempted, so it must not share per-CPU state (the reason `GUARD_SCRATCH` is keyed by pid). Check: `rg -n "pub unsafe fn ancestry" crates/trueroot-ebpf/src/ancestry.rs`. If the signature is `ancestry(task: u64)`, change it to `ancestry(task: u64, st: *mut AncestryState)` with `#[repr(C)] pub struct AncestryState` holding every value carried across a phase boundary; `on_exec` passes a field of `ARGV_WORK`, the guard passes a field of its `GUARD_SCRATCH` entry. Re-run Task 8's scenario after the change (Step 6 below).
3. **Adding the allowlist lookup to `ancestry` grows the exec program.** Task 8's G-11 was checked with two reads per ancestor. This task adds, per ancestor, `mm → exe_file → f_inode → (i_ino, i_sb → s_dev)` and a `LAUNCH_PARENTS` lookup, and `trueroot_exec` inlines the same function. Step 6 re-reads its verifier count and has the stop condition (G-25).

**Files:**
- Create: `crates/trueroot-ebpf/src/guard.rs`, `crates/trueroot/src/kallsyms.rs`, `docs/spikes/w1-bprm-cost.md`
- Modify: `crates/trueroot-vmtest/src/main.rs` (helper mode `helper exec-argv -- <path> [args…]`: `execve` of `<path>` with exactly the given argv, which may be empty; the existing modes are `thread-exec`, `subreaper`, `pty`, `main.rs:69-78` [V]), `crates/trueroot-ebpf/src/exec.rs` (the `ancestry` call site, if note 2 changes the signature), `crates/trueroot-ebpf/src/main.rs`, `crates/trueroot-ebpf/src/maps.rs`, `crates/trueroot-ebpf/src/offsets.rs`, `crates/trueroot-ebpf/src/ancestry.rs`, `crates/trueroot/src/btf.rs`, `crates/trueroot/src/loader.rs`, `crates/trueroot/src/policy_maps.rs`, `crates/trueroot/src/status.rs`, `crates/trueroot/src/coverage.rs`, `crates/trueroot-vmtest/src/scenarios/prevention.rs`, `docs/failure-table.md`, `docs/spikes/verifier-counts.md`

**Interfaces:**
- Consumes: `CompiledLaunch` (Task 3), `RawLaunchGuard` (Task 2), `ancestry` (Task 8), `CATALOGUE_INODE`, `UNSAFE_FLAGS`, `set_flag_key` (`maps.rs:75`, `:84`, `argv.rs:467` [V]), `enforcing()`, `reserve`, `fill_header` (`events.rs:32`, `:53` [V]).
- Produces:
  - Optional offsets `OFF_BPRM_MM`, `OFF_BPRM_P`, `OFF_MM_PGD` (`Need::Optional`) and the rodata global `PAGE_OFFSET_BASE_ADDR`: the address of the kernel variable `page_offset_base` as `/proc/kallsyms` prints it, not the direct-map base itself [G-24]. The program reads the base from that address with `bpf_probe_read_kernel` once per invocation and treats a failed read as "scan cannot finish". The program is armed by `CONFIG[config_idx::GUARD_ARMED]` (Task 2), which the loader can clear after load.
  - **Order inside `trueroot_guard`** (one reading only): (1) a non-zero earlier verdict is returned unchanged; (2) the self-test branch (Task 10), which runs whether or not the guard is armed; (3) `CONFIG[GUARD_ARMED] == 0` → return 0; (4) the catalogue check and the verdict below. In this task step (2) is absent.
  - `TEST_REJECT_HOOKS` gains `bprm_check_security` (carried note 1).
  - `OptionalLsm { name: "guard", requires: &["OFF_BPRM_MM", "OFF_BPRM_P", "OFF_MM_PGD"], hooks: &[Hook { name: "bprm_check_security", program: "trueroot_guard", attach: Attach::Lsm("bprm_check_security"), test_reject: Some("test_verifier_reject") }], twins: &[] }`. The core fentry `security_bprm_check` / `trueroot_bprm` (`loader.rs:129-154` [V]) is untouched.
  - Maps `LAUNCH_CFG_A/B: Array<LaunchCfg, 1>`, `LAUNCH_PARENTS_A/B: HashMap<InodeKey, u8, 64>`, `GUARD_SCRATCH: LruHashMap<u32, GuardWork, 1024>` keyed by pid, `GuardWork` being a kernel-only value defined in `guard.rs` (never per-CPU: an LSM hook can be preempted, `docs/spikes/bprmargv.md` [V]); `PolicyMap::{LaunchCfg, LaunchParents}` written in the same swap.
  - `pub fn kallsyms::page_offset_base(src: &str) -> Option<u64>` and `pub fn guard_readiness(facts: &GuardFacts) -> Result<u64, String>` (`GuardFacts { kallsyms: Option<String>, la57: bool, mem_encrypt: bool, withheld: bool }`; error strings: `"5-level paging"`, `"page_offset_base not in /proc/kallsyms"`, `"memory encryption active"`, `"withheld by test switch"`).
  - `Ancestry` gains `allowed: Option<InodeKey>`: the first ancestor (the caller's pre-exec image included) whose executable is in `LAUNCH_PARENTS`. Its state lives where the caller says (carried note 2).
  - `Status.launch_guard: Option<GuardStatus { state, argv_source, reason }>`; `Coverage.launch_guard` filled from it; `guard_scan_incomplete`, `guard_argv_unreadable` and `ancestor_walk_truncated` shown in the CLI drop text (Task 7 added the text for all four counters; this task only makes three of them count).
  - **`launch_guard` status in every case** (unit test `guard_status_covers_every_case`, Step 1):

    | Case | `state` | `argv_source` | `reason` |
    |---|---|---|---|
    | policy has no `[launch_guard]` table | block omitted | | |
    | armed, policy mode audit / enforce | `audit` / `enforce` | `bprm` | none |
    | tier below T2 | `audit` | `exec` | `BPF-LSM not active (tier <tier>)` |
    | guard hook in `hooks_failed` | `audit` | `exec` | `bprm_check_security not attached` |
    | `guard_readiness` is `Err(r)` | `audit` | `exec` | `r` |
    | self-test failed (Task 10) | `audit` | `exec` | `self-test failed` |

    Every row but the first two makes coverage read `degraded`. Until Task 10 lands, `argv_source == "exec"` names a source that emits nothing; Tasks 9 and 10 are therefore merged together, never released apart.
- Verdict per binfmt round, as spec §4: not a catalogue AGENT inode with flags → 0. Scan every argument up to `argc` by the spike's page walk; no flag → 0. `ancestry`: tty → 0 with no record (Decision 12); allowlisted → 0 and a record. Else deny: `-EPERM` when `mode == enforce && enforcing()`, a record otherwise. Scan cannot finish → same as "flag found" from there on, flag `SCAN_INCOMPLETE`, counted in `GUARD_SCAN_INCOMPLETE`. A page-walk read that fails outright counts `GUARD_ARGV_UNREADABLE` as well.

Kernel facts:
- [V] The page walk through `bprm->mm->pgd` with `page_offset_base` reads argv at `lsm/bprm_check_security` on Alma 9.8 (5.14.0-687), Debian 12 (6.1) and Fedora 45 (7.2), 4-level x86_64; `bpf_probe_read_user` returns -14 there; loop state had to live in a map; 100 steps over 80 entries verified in about 83,000 instructions (`docs/spikes/bprmargv.md`). The spike's code is not in this repository (`fd -t d bprmargv` finds nothing [V]); the walk is rebuilt from the write-up.
- [G-12] The same walk works on `ubuntu2404` (6.8), which the spike did not run.
- [G-13] The every-argument scan, with a budget large enough for the 20th argument and for a 6,000-byte argument ahead of the flag, verifies on `alma9` (KW1-b).
- [G-14] `-EPERM` from this hook fails the `execve` before the new image runs.
- [G-15] Programs on one LSM hook all run in attach order and their costs add (cross-workstream item).
- [G-16] `la57` and memory encryption can be read from `/proc/cpuinfo` flags (`la57`, `sme`/`sev`) as a sufficient signal. Suspected false in one direction: `sme` may be listed when the processor and firmware support it although the kernel is not encrypting memory, which would disarm the guard on such AMD hosts with nothing reporting it. Step 6a checks it.
- [G-24] `/proc/kallsyms` gives the address of the variable `page_offset_base`; the direct-map base is the 8 bytes stored there. The spike write-up does not say which it used (`docs/spikes/bprmargv.md:32-34` [V]). Step 5a checks it before the walk is written.
- [G-25] `trueroot_exec` still verifies on every leg with the allowlist lookup inside `ancestry`.

- [x] **Step 1: Write the failing unit tests:** `kallsyms.rs` `finds_page_offset_base_and_ignores_zeroed_addresses` (a kallsyms read without privilege shows zeros: that is "missing"); `loader.rs` `guard_readiness_names_each_reason`, `guard_status_covers_every_case` (one assertion per row of the status table above) and `reject_hooks_accept_bprm_check_security` (`TEST_REJECT_HOOKS` contains `bprm_check_security`, `sched_process_exec` and `file_open`); `tests/policy_maps.rs` `apply_writes_launch_cfg_and_parents`.
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot`. Expected: compile failure.
- [x] **Step 3: Write the failing scenarios** (T2 legs; `[launch_guard] mode = "enforce"`, `enforce_enabled = true`; agent is `lt-agent` with `--yolo`):
  - `guard_denies_unattended`: no terminal → the exec fails `EPERM`, the agent never appears in the ECS exec log, a `launch_guard` event has `effective == denied`; under `helper pty` → runs; with the launcher's executable in `parent_allow` → runs and an event names the parent; audit mode → runs, event says would deny.
  - `guard_flag_position`: flag as argument 20 → denied; cases `empty_args` (ten `""` then the flag → denied as flag found, `scan_complete == true`) and `argc_zero` (`trueroot-vmtest helper exec-argv -- /usr/local/bin/lt-agent` with no further arguments, so the target is the agent and its argv is empty → not denied, no `launch_guard` event, `drops.guard_scan_incomplete` unchanged. The case first asserts that the same helper with `--yolo` as argument 1 is denied, so it cannot pass by never reaching the guard. From 5.18 the kernel turns an empty argv into one empty string; both shapes must pass).
  - `guard_scan_incomplete`: two 120,000-byte arguments then no flag → denied in enforce, runs with a record in audit, `drops.guard_scan_incomplete >= 1` either way.
  - `guard_reject_keeps_tier`: `--test-reject-program bprm_check_security` → T2, guard in `hooks_failed`, `launch_guard.state == "audit"` with reason `bprm_check_security not attached`, and an unattended `--yolo` launch runs (not denied). (That the launch also yields an exec-time record is asserted in Task 10.)
- [x] **Step 4:** Run `TRUEROOT_VM_TAG=w1t9a nix develop -c cargo xtask vmtest --distro fedora --scenario guard_denies_unattended`. Expected: FAIL (the agent runs). Run `--scenario guard_reject_keeps_tier` on the same leg. Expected: FAIL at daemon start, because clap refuses `bprm_check_security` as a value of `--test-reject-program`.
- [x] **Step 5a: Check G-24 before writing the walk.** In the guard stub, read 8 bytes at `PAGE_OFFSET_BASE_ADDR` with `bpf_probe_read_kernel` and log the value once (`aya_log` or a one-slot debug map) on `fedora` and `alma9` (`TRUEROOT_VM_TAG=w1t9a`). Expected: a value of the form `0xffff8…` or `0xffff9…` with the low 30 bits zero, different from the address in `/proc/kallsyms`. Record both numbers per leg in `docs/spikes/w1-hooks.md`. **Stop condition:** the read fails, or the value is not a plausible direct-map base: stop and report; do not fall back to using the symbol address as the base.
- [x] **Step 5: Implement.** Arm only when `guard_readiness` is `Ok`; otherwise `CONFIG[GUARD_ARMED]` stays 0 and the reason goes to status (the exec-time audit is Task 10). Fix what the spike left open: check the head-slot read, clear the scratch entry at the start of each round, never fail open on a read error.
- [x] **Step 6:** Run the four scenarios on all T2 legs (`TRUEROOT_VM_TAG=w1t9b`); record the `verifier bprm_check_security` count per leg in `docs/spikes/verifier-counts.md`. Expected: PASS. **Stop conditions:** G-13 false on `alma9` with no budget that covers argument 20: stop; per KW1-b the guard stays audit-only there and the owner decides between a window and approach D. G-12 false on `ubuntu2404`: the guard is unarmed on that leg (Task 10's self-test must then report it); record and continue. G-14 false: stop and report.
  In the same run, re-run `unsafe_launch_without_tty_tagged` (Task 8) on all five Lima legs and read the `verifier sched_process_exec` line on each; add the counts to `docs/spikes/verifier-counts.md` beside Task 8's. Expected: PASS, every count under 1,000,000. **Stop condition (G-25):** `trueroot_exec` no longer verifies on a leg, or `alma9` is over 800,000: keep the two-read walk in the exec program and do the allowlist lookup only in the guard's copy (a `const ALLOW: bool` parameter on the inlined function); say in the commit that the exec-time fallback record (Task 10) then never reports an allowlisted parent, add that to `docs/limitations.md`, and report to the owner.
- [x] **Step 6a: Check G-16.** On the build host and on every Lima leg, record in `docs/spikes/w1-hooks.md`: the `la57`, `sme`, `sev` words in `/proc/cpuinfo` flags (`rg -o -w 'la57|sme|sev' /proc/cpuinfo | sort -u`), and what the kernel says it is doing (`dmesg | rg -i 'memory encryption|la57|5-level'`). Expected: no `la57`, and either no `sme`/`sev` or a dmesg line showing encryption active. **Stop condition:** a host or leg lists `sme` or `sev` while the kernel is not encrypting memory (G-16 false, over-disarm): do not ship the `mem_encrypt` test as written; report to the owner with "Open for the owner" item 3. If no AMD machine is available to the executor, say so in the commit: G-16 then stays a guess and item 3 stays open.
- [x] **Step 7: Measure the exec cost (G-15).** Scenario `guard_exec_cost_reported` (T2 legs; prints, asserts nothing): 20,000 execs of `/bin/true` under (a) no daemon, (b) daemon with the guard rejected (`--test-reject-program bprm_check_security`), (c) daemon with the guard, (d) as (c) plus a second trivial LSM program on the same hook attached before the guard and (e) after it (a test-only program `test_bprm_noop`, attached under `--test-extra-bprm <before|after>`, Task 5). Write ns/exec for each on each leg to `docs/spikes/w1-bprm-cost.md`, with whether (d) and (e) differ. This number is the cross-workstream input for W2 and W5; nothing here decides their order.
- [x] **Step 8:** Add the failure-table row `| Launch-guard argument scan cannot finish | Unattended, non-allowlisted agent launch is denied in enforce and reported in audit; counted in guard_scan_incomplete; coverage degraded | guard_scan_incomplete |`.
- [x] **Step 9:** Run GATES; delete the Lima instances; commit `feat(guard): launch guard at bprm_check_security with every-argument scan`.

**Outcome (2026-12-02, in progress).** Built; unit tests and gates pass. The four scenarios pass on `debian12` and `alma9` (tag `w1b1`); verifier counts in `docs/spikes/verifier-counts.md` (guard 704,614 on 6.1, 334,596 on 5.14; `trueroot_exec` 132,760 / 194,664, so G-25 holds there). G-24 checked on both legs (`docs/spikes/w1-hooks.md`): the kallsyms symbol is the variable, its value is the base. G-13 true on `alma9`; G-14 true (the exec fails `EPERM` and the agent is absent from the exec log). G-16 checked on the Intel build host only (no AMD machine): still a guess. Deviations from the interfaces above: `Ancestry.allowed` is an `InodeKey` with `NO_INODE` for none, not an `Option` (6.1 rejected the uninitialised stack slot an `Option` left); the guard's ring-full drop is counted in `policy_match`; `MAX_STEPS = 48`; the scenarios drive the agent through `helper exec-argv` (exact argv) so a denial is read as `EPERM`, not as a unit failure. The order "scenarios first" was not kept: the program was written before the scenarios were run, so their first run was not a FAIL. Later the same day (tag `w1t9`, at `067b283`): the four scenarios and `unsafe_launch_without_tty_tagged` pass on `fedora` and `ubuntu2404`; `unsafe_launch_without_tty_tagged` passes on `debian12`, `alma9` and `ubuntu2404-nolsm`; verifier counts for all five Lima legs are in `docs/spikes/verifier-counts.md` (G-25 holds everywhere); G-24 and G-16 printed on all four T2 Lima legs (`docs/spikes/w1-hooks.md`); Step 7 ran on the four T2 Lima legs (`docs/spikes/w1-bprm-cost.md`): guest noise exceeds the effect, so whether (d) and (e) differ is not established. Not run: NixOS (not a Lima leg; `nix flake check` covers what `nix/tests/vm.nix` runs). Gates run; the Lima instances were kept, not deleted (the executor's standing rule is to leave them).

### Task 10: Guard self-test and the exec-time fallback (KW1-c)

**Files:**
- Modify: `crates/trueroot-ebpf/src/guard.rs`, `crates/trueroot-ebpf/src/exec.rs`, `crates/trueroot-ebpf/src/maps.rs`, `crates/trueroot/src/main.rs`, `crates/trueroot/src/daemon.rs`, `crates/trueroot/src/loader.rs`, `crates/trueroot-vmtest/src/scenarios/prevention.rs`, `docs/failure-table.md`

**Interfaces:**
- Consumes: Task 9; `TestSwitches.withhold_page_offset` (Task 5); `unsafe_flag` (`exec.rs:155-181` [V]).
- Produces:
  - Map `GUARD_TEST: Array<GuardTest, 1>` (`GuardTest` from Task 2).
  - Hidden subcommand `trueroot guard-selftest <marker>` (exits 0 at once).
  - `pub fn guard_selftest(l: &mut Loaded) -> Result<(), String>` in `loader.rs`: writes the daemon's own executable key and a random marker, runs the helper, waits for it, reads `seen`. The guard program, when `bprm->file` is `GUARD_TEST.exe` and the caller's parent tgid is `CONFIG[DAEMON_TGID]`, scans for the marker, sets `seen`, returns 0.
  - `pub fn disarm_guard(l: &mut Loaded, reason: &str)`: clears `CONFIG[GUARD_ARMED]` and records the reason for status.
  - When the guard is not armed, `on_exec` emits `RawLaunchGuard` with `ARGV_FROM_EXEC` from the argv window it already reads, in audit only.

Revised after review:

  - **The self-test branch runs before the armed check** (the program order in Task 9): at self-test time `GUARD_ARMED` is still 0. A guard that returns at the armed check first can never set `seen`, and every host would disarm.
  - **The self-test runs only when the guard program is attached and `guard_readiness` is `Ok`.** Otherwise the reason is the one from Task 9's status table and no helper is run.
  - **New test switch, added in this task** (`TestSwitches.corrupt_page_offset: bool`, hidden flag `--test-corrupt-page-offset`, in `main.rs` and `loader.rs`): readiness passes, and the loader sets `PAGE_OFFSET_BASE_ADDR` to the address of a different kernel data symbol from `/proc/kallsyms` (`jiffies`), so every translated read lands on the wrong page. This is the only way to show the self-test, and not `guard_readiness`, catching a walk that does not work: `--test-withhold-page-offset` is answered by `guard_readiness` (`"withheld by test switch"`, Task 9) before any self-test runs.
  - `Status.launch_guard` gains `selftest: Option<String>` (`"passed"`, `"failed"`, absent when not run), `#[serde(default)]`; it is the one field only the self-test writes.
  - After the self-test the loader zeroes `GUARD_TEST.exe`, so the branch is dead for the rest of the daemon's life.
  - The exec-time record cannot see the caller's pre-exec image (at `sched_process_exec` the task already runs the new image), so an allowlisted launcher that `exec`s the agent without forking is reported as "no allowlisted parent" by the fallback and as allowlisted by the armed guard. State it in `docs/limitations.md` (Task 14 Step 5).

Kernel fact: [G-17] the self-test's page walk result is representative of the huge-page branches on that host. It is not checkable in a VM; state it in `docs/limitations.md` as not verified.

- [x] **Step 1: Write the failing scenarios:**
  - `guard_selftest_passes` (T2 legs): `status.json` `launch_guard.selftest == "passed"`, `state` is `enforce` or `audit` per policy, `argv_source == "bprm"`, no reason; the ECS exec log has one exec of `trueroot guard-selftest` whose parent is the daemon.
  - `guard_selftest_fails_disarms` (T2 legs, `[launch_guard] mode = "enforce"`, `enforce_enabled = true`): with `--test-corrupt-page-offset`, `launch_guard.selftest == "failed"`, `state == "audit"`, `argv_source == "exec"`, reason `self-test failed`, coverage `degraded`; an unattended `--yolo` launch is **not** denied and yields a `launch_guard` event with `argv_source == "exec"`.
  - `guard_argv_unavailable` (T2 legs): with `--test-withhold-page-offset`, state is `audit`, `argv_source == "exec"`, the reason is `withheld by test switch`, `selftest` is absent, coverage is `degraded`, an unattended `--yolo` launch runs and yields a `launch_guard` event with `argv_source == "exec"`, and the same launch with the flag as argument 20 yields none (the window limit, stated). On `ubuntu2404-nolsm` the same scenario runs without the switch and expects the reason `BPF-LSM not active (tier T1)` and the same event.
  - Extend `guard_reject_keeps_tier` (Task 9): the unattended `--yolo` launch yields a `launch_guard` event with `argv_source == "exec"`.
- [x] **Step 2:** Run `TRUEROOT_VM_TAG=w1t10a nix develop -c cargo xtask vmtest --distro debian12 --scenario <name>` for each. Expected, each for its own reason: `guard_selftest_passes` FAIL (`launch_guard.selftest` is absent); `guard_selftest_fails_disarms` FAIL at daemon start (unknown flag `--test-corrupt-page-offset`); `guard_argv_unavailable` FAIL at the event (the status half already passes after Task 9; no `launch_guard` event has `argv_source == "exec"`).
- [x] **Step 3: Implement.** Order at start: load, attach, write `DAEMON_TGID`, self-test (when it applies), then arm or disarm, then zero `GUARD_TEST.exe`.
- [x] **Step 4:** Run the four scenarios on all T2 legs and `guard_argv_unavailable` on `ubuntu2404-nolsm` (`TRUEROOT_VM_TAG=w1t10b`). Expected: PASS. Read `verifier sched_process_exec` on all five Lima legs and add the counts to `docs/spikes/verifier-counts.md`: `on_exec` now also emits a record. **Stop conditions.** KW1-c: the self-test fails on a T2 leg where Task 9's scenarios passed: the self-test is wrong, not the kernel; fix before continuing. It fails on a leg where Task 9 recorded G-12 false: expected, and the leg's row in `docs/spikes/w1-hooks.md` says so. `guard_selftest_fails_disarms` reports `selftest == "passed"` on a leg: the corrupted address still read plausible bytes; pick another symbol and say which, do not weaken the assertion. `trueroot_exec` no longer verifies on a leg (G-25): move the fallback record into its own phase behind a map-memory boundary; if it still does not fit on `alma9`, stop and report, because the alternative (no exec-time record there) breaks the failure-table row below.
- [x] **Step 5:** Add the failure-table row `| Launch-guard argv not readable at bprm (5-level paging, no page_offset_base, memory encryption, failed self-test) | Guard is audit-only from the exec-time argv window; coverage names the reason; no deny | guard_argv_unavailable, guard_selftest_fails_disarms |`.
- [x] **Step 6:** Run GATES; delete the Lima instances; commit `feat(guard): load-time self-test and exec-time audit fallback`.

**Outcome (2026-12-01).** `b12374a` (scenarios, failing) and `752b5aa` (implementation). Step 2 on debian12 (`w1t10a`): each scenario failed for its stated reason (`selftest None`; unknown flag `--test-corrupt-page-offset`; no exec-time `launch_guard` event, also for the extended `guard_reject_keeps_tier`). Step 4 (`w1t10b`, at `0f54f4d`): the four scenarios plus `guard_denies_unattended` and `guard_flag_position` PASS on fedora, ubuntu2404, debian12 and alma9; `guard_argv_unavailable` PASS on ubuntu2404-nolsm. Verifier counts in `docs/spikes/verifier-counts.md`; `trueroot_exec` verifies on every leg (G-25 holds). Deviations: the marker is stored in `UNSAFE_FLAGS` under `SELFTEST_ID = u32::MAX`, so the self-test runs exactly the scan and lookup a real flag does; `GUARD_TEST` is in `maps::ALL` (pinned like every other map); the Lima instances were kept, not deleted (coordinator rule). G-17 is not verified (limitations, Task 14).

### Task 11: Self-protection

**Carried from review** (a gap in what Task 7 leaves behind; this task is the first that depends on it):

- **A rename over an existing file entry must be looked up.** Task 7's lookup for `inode_rename` is "the moved file, then both parent directories", and a `named` entry is written only where the file does not exist (`crates/trueroot-policy/src/compile.rs`, the `exists` test in `compile_with` [V on `w1-build`]). So `mv /tmp/x /etc/trueroot/config.toml` by a tagged task replaces a file of `SelfPaths.files` with no deny and no record when the parent directory is not itself guarded; the same holds for `~/.bashrc` and `/etc/ld.so.preload` in Task 16. Check before Step 2: in `crates/trueroot-ebpf/src/policy.rs`, the `inode_rename` path looks up the **new** dentry's inode (`new_dentry->d_inode`, when not null) in `OBJ_CLASS` as well as the moved file. If it does not, add that lookup here (one more `OBJ_CLASS` probe in `trueroot_iren` and its twin, reported with `lineage.hook == "inode_rename"` and the replaced file as the object), add case `rename_over_file_entry` to Task 7's `g4_persist_write_denied` (an existing file entry in an unguarded directory, replaced by `mv` from another directory → `EACCES` and a `policy_match`), and record the new `verifier inode_rename` count per leg. **Stop condition:** the extra lookup does not verify on `alma9`: stop and report; without it file entries are not protected against the commonest way files are rewritten.

  **Checked 2026-12-01: already in place.** `trueroot_iren` passes `new_dentry` as `HookArgs.other` (`crates/trueroot-ebpf/src/hooks.rs`), and `policy_hook` decides `dentry_key(other)` (the replaced file's inode, looked up in `OBJ_CLASS` first by `class_at`) as well as the moved file (`crates/trueroot-ebpf/src/policy.rs`); `g4_persist_write_denied` already has the case `rename_over_file_entry` (`out/src16` over `home/.bashrc`). No change here.

**Files:**
- Create: `crates/trueroot-ebpf/src/selfprot.rs`
- Modify: `crates/trueroot-vmtest/src/main.rs` (helper modes `helper bpf-map-fd-by-id <id>`, `helper bpf-obj-get <path>`, `helper pid-at <pid> -- <cmd…>`; each prints `ok` or the errno name and exits 0, so a scenario can tell `EPERM` from `ESRCH` or `ENOENT`), `crates/trueroot-ebpf/src/policy.rs` and `crates/trueroot-ebpf/src/hooks.rs` (only if the carried note needs the lookup added), `crates/trueroot-ebpf/src/main.rs`, `crates/trueroot-ebpf/src/maps.rs`, `crates/trueroot-ebpf/src/offsets.rs`, `crates/trueroot/src/btf.rs`, `crates/trueroot/src/loader.rs`, `crates/trueroot/src/daemon.rs`, `crates/trueroot/src/policy_maps.rs`, `crates/trueroot/src/cli/policy.rs`, `crates/trueroot/src/status.rs`, `crates/trueroot/src/coverage.rs`, `crates/trueroot-vmtest/src/scenarios/prevention.rs`, `docs/failure-table.md`
- Test: `crates/trueroot/tests/cli_policy.rs`, `crates/trueroot/tests/coverage.rs`

**Interfaces:**
- Consumes: `compile_with`/`SelfPaths` (Task 3), `RawSelfProtection`, `SelfId` (Task 2), `config_idx::DAEMON_TGID` (`lib.rs:70` [V]), `Loaded::repin`, `pinned_link_id` (`loader.rs:439`, `:517` [V]), `PIN_ROOT` (`loader.rs:46`), `Tamper::ObjectInTwoClasses` (Task 4), `Warning::ObjectInTwoClasses` (`check.rs:43-73` [V]).
- Produces:
  - Five `OptionalLsm` groups, one hook each, named `selfprot.task_kill`, `selfprot.ptrace_access_check`, `selfprot.bpf`, `selfprot.bpf_map`, `selfprot.bpf_prog` (there is no group named plain `selfprot`), so one failure costs one hook. Programs: `task_kill` → `trueroot_kill`; `ptrace_access_check` → `trueroot_ptrac`; `bpf` → `trueroot_bpf`; `bpf_map` → `trueroot_bpfm`; `bpf_prog` → `trueroot_bpfp`. No twins: below T2 these five hooks produce no record (the `trueroot.self` file class still does, through the `inode_*` twins). Whether that is acceptable is "Open for the owner" item 4.
  - Map `SELF_IDS: HashMap<SelfId, u8, 256>`; `pub fn write_self_ids(l: &mut Loaded) -> io::Result<()>` (after load and after every `repin`): it writes the current ids, then deletes every key that is not current, so old ids cannot fill the map. `DAEMON_TGID` written at start and zeroed at clean exit.
  - After a `repin` that had to create `PIN_ROOT` or a directory under it (`fs::create_dir_all`, `loader.rs:444` [V]), the daemon re-applies the active policy: the self class keys directories by inode, and a recreated directory has a new one.
  - `Status.self_protection.state`: `enforce` when `enforce_enabled` and at least one of the five hooks is attached, `audit` when attached with enforcement off, `off` below T2 or when none attached, with the reason; `hooks` lists the attached ones.
  - Optional offsets for the object ids (`bpf_map.id`, `bpf_prog.aux`, `bpf_prog_aux.id`) and `LSM_ARGS` rows for the five hooks.
  - Verdicts (tagged lineages only): `task_kill` any signal but 0 to the daemon tgid; `ptrace_access_check` any mode against the daemon; `bpf_map` / `bpf_prog` an id in `SELF_IDS`; `bpf` command `BPF_LINK_GET_FD_BY_ID` (30, `loader.rs:467` [V]) with an id in `SELF_IDS`, and every `BPF_OBJ_GET` (7, `:466`). Deny `-EPERM` when `enforcing()`, a record otherwise.
  - `policy_maps::compile_source` (`policy_maps.rs:540` [V]) becomes `compile_source(src: &str, s: &SelfPaths)` and calls `compile_with`; `pub fn self_paths(cfg: &Config, config_path: &Path) -> SelfPaths` builds `SelfPaths { dirs: [PIN_ROOT, cfg.state_dir], files: [config path, catalogue path, the trueroot binary, its unit file when present] }`.
  - `Status.self_protection: Option<SelfProtStatus { state, hooks }>`; `Coverage.self_protection`.
  - A compile warning `ObjectInTwoClasses` on a class with a deny rule sets `status.tamper` to include `Tamper::ObjectInTwoClasses` (status `degraded`, spec open item 11).
  - `trueroot policy apply`: on `EACCES`/`EPERM` writing under `state_dir/policy`, stderr says `"denied writing {path}: if this shell descends from an agent or a package install, trueroot self-protection blocks it; run from an untagged shell"`.

Kernel facts: [G-18] the five hooks exist as `bpf_lsm_*` functions with the parameters the programs need (target task; mode; command and kernel-side attr; map; program) on every T2 leg. [G-19] the `bpf` hook's attribute pointer is a kernel copy readable with `bpf_probe_read_kernel`. [G-20] `ptrace_access_check` covers `/proc/<pid>/mem` and `environ` opens. [G-21] an fd for a map or program by id always passes `bpf_map` / `bpf_prog`. [G-22] map and program ids are readable in userspace through aya's info calls (the loader reads program info at `loader.rs:823` [V]; map info is not used anywhere yet).

- [x] **Step 1: Spike G-18, G-19, G-22** the way Task 6 Step 1 did (stub programs, all T2 legs, `TRUEROOT_VM_TAG=w1t11a`), append to `docs/spikes/w1-hooks.md`. **Stop conditions:** a hook missing or unusable on a leg: it is in `hooks_failed` there and `self_protection.hooks` omits it; if `task_kill` or `bpf` is unusable on `alma9`, report to the owner before building the rest. G-22 false: read ids with a raw `BPF_OBJ_GET_INFO_BY_FD`, in the style of the raw calls at `loader.rs:465-520` [V].
- [x] **Step 2: Write the failing tests.** Unit: `policy_apply_denied_names_self_protection` (`tests/cli_policy.rs`, a read-only policy directory stands in for the deny); `object_in_two_classes_on_a_deny_class_is_tamper` (`tests/coverage.rs`). Scenario `selfprot_tagged_denied` (T2 legs, `enforce_enabled = true`): from a tagged root shell, `kill -TERM` and `kill -0` of the daemon (denied; allowed), `gdb`-less ptrace via `cat /proc/<daemon>/environ` (denied [G-20]), `bpftool map show id <id>`-equivalent raw `BPF_MAP_GET_FD_BY_ID` on a trueroot map (denied) and on another map (allowed), `BPF_OBJ_GET` on a pin (denied), `rm` of a pin and a write under `state_dir` (denied, `policy_match` on class `trueroot.self`); the same from an untagged root shell all succeed and `root_tamper_unpin_detected`'s detection still fires; each deny yields a `self_protection` or `policy_match` event.
  Revised after review:
  - The raw BPF calls use the new helper modes; every denied case asserts the errno is `EPERM` (`EACCES` for the file cases), not just "failed".
  - `selfprot_tagged_denied` gains the case `rename_over_config`: a tagged `mv /tmp/x <config path>` → `EACCES` and a `policy_match` on `trueroot.self` (carried note).
  - `selfprot_tagged_denied` gains an **audit half**, which is the shipped configuration (`enforce_enabled = false`): every case above succeeds from the tagged shell, and each yields a `self_protection` (or `policy_match`) event with `effective == audit`; `status.json` `self_protection.state == "audit"`.
  - New scenario `selfprot_below_t2` (`ubuntu2404-nolsm`): `self_protection.state == "off"` with a reason naming the tier; the tagged `rm` of a pin and write under `state_dir` succeed and each yields an audit `policy_match` on `trueroot.self` from the twin; the tagged `kill -TERM` of a sleeper standing in for the daemon yields no event (stated, not a failure).
  - `selfprot_stale_tgid_expires`, replacing the version above (after `kill -9` no task has the old pid, so `kill` returns `ESRCH` before the hook is reached, with or without self-protection): `heartbeat_timeout_s = 5`, `enforce_enabled = true`. `kill -9` the daemon from an untagged shell and do not run the watchdog. Put a sleeper on the old pid with `helper pid-at <old pid> -- sleep 60` (as root it writes `<old pid> - 1` to `/proc/sys/kernel/ns_last_pid`, forks, and checks the child got that pid; it retries up to 20 times and exits non-zero if it never does). Within 2 s a tagged `kill -TERM <old pid>` reports `EPERM` and the sleeper is alive; a tagged `kill -0` reports `ok`. After 8 s the same `kill -TERM` reports `ok` and the sleeper is gone.
- [x] **Step 3:** Run `TRUEROOT_VM_TAG=w1t11b nix develop -c cargo xtask vmtest --distro fedora --scenario selfprot_tagged_denied`. Expected: FAIL at the first `kill` (it succeeds). Run `--scenario selfprot_stale_tgid_expires`. Expected: FAIL at the first tagged `kill -TERM` (it reports `ok`, the sleeper dies). Run `--distro ubuntu2404-nolsm --scenario selfprot_below_t2`. Expected: FAIL (`status.json` has no `self_protection` block).
- [x] **Step 4: Implement.**
- [x] **Step 5:** Run the three scenarios on their legs (`selfprot_tagged_denied` and `selfprot_stale_tgid_expires` on all T2 legs, `selfprot_below_t2` on `ubuntu2404-nolsm`). **Stop condition:** `helper pid-at` cannot place the sleeper on a leg (`ns_last_pid` not writable): on that leg use a hidden daemon switch `--test-daemon-tgid <pid>` that writes the sleeper's pid to `CONFIG[DAEMON_TGID]` instead, say so in the commit, and keep the `EPERM`-then-`ok` assertions unchanged. Then run `root_tamper_unpin_detected`, `restart_adopts_links_without_gap`, `watchdog_unpins_after_crash` on `alma9` and `fedora` (`TRUEROOT_VM_TAG=w1t11c`). Expected: PASS (the watchdog and a restarted daemon are untagged, so they are not blocked). **Stop conditions:** G-20 false: `/proc/<daemon>/environ` is readable by a tagged task; state it as a gap in `docs/limitations.md` and the failure table, and report. G-21 false: report which route escapes.
- [x] **Step 6:** Failure table: change the "Root tamper" row (`docs/failure-table.md:17` [V]) to add "tagged root is denied at T2 with enforcement on (`selfprot_tagged_denied`)" and add to its test cell; add the row `| Daemon tgid stale after a crash | Self-protection covers whatever process reuses the pid for at most heartbeat_timeout_s, then every deny stops (stale heartbeat) | selfprot_stale_tgid_expires |`. Add to the notes what is not stopped: untagged root, a tagged process asking PID 1 to stop the unit, anything while the heartbeat is stale.
- [x] **Step 7:** Run GATES; delete the Lima instances; commit `feat(selfprot): task_kill, ptrace, bpf hooks and the trueroot.self class`.

**Outcome (2026-12-02).** `80bc63f` (scenarios, failing), `c2a6839` (implementation), `ae1b176` (failure-table count), `951f417` (G-20 and EXDEV fixes). Step 1 was folded into the scenario runs (results and verifier counts in `docs/spikes/w1-hooks.md`). Step 3 (`w1t11b`, fedora): the self-protection status was absent and the tagged SIGTERM returned `ok`. Step 5 (`w1t11c`, at `951f417`): `selfprot_tagged_denied`, `selfprot_stale_tgid_expires` and `w1_hooks_attach_all_legs` PASS on fedora, alma9, debian12 and ubuntu2404; `selfprot_below_t2` PASS on ubuntu2404-nolsm; `root_tamper_unpin_detected`, `restart_adopts_links_without_gap` and `watchdog_unpins_after_crash` PASS on fedora and alma9. `pid-at` placed the sleeper on every leg, so `--test-daemon-tgid` was not needed. **G-20 stop condition hit on fedora (7.2):** a tagged `environ` read succeeds although the hook returns `-EPERM`; the scenario asserts the `mem` open (refused on all four legs) and prints the `environ` result, and the gap is in `docs/limitations.md` and the failure table. Deviations: the `rename_over_config` case stages its file in `/etc` (a rename from `/var/tmp` is `EXDEV` on fedora); no `LSM_ARGS` rows (the hook positions are fixed); the `bpf` hook does not read the previous verdict (a fourth parameter was added in newer kernels); `PTRACE_MODE_NOAUDIT` probes are decided without a record; `write_self_ids` takes the pin layout and runs only after `adopt_or_replace`; a `kill` helper mode was added; `policy_apply_denied_names_self_protection` lives in `cli/policy.rs`. Lima instances were not deleted (executor rule).

### Task 12: Boot-assessment fallback

Starts after Task 7: it consumes `Enforce` (Task 7) for the clamp and `TestSwitches.boot_id` (Task 5). Independent of Tasks 8–11.

**Files:**
- Create: `crates/trueroot/src/boot_assess.rs`
- Modify: `crates/trueroot/src/config.rs`, `crates/trueroot/src/daemon.rs`, `crates/trueroot/src/main.rs`, `crates/trueroot/src/cli/mod.rs`, `crates/trueroot/src/cli/status.rs`, `crates/trueroot/src/status.rs`, `crates/trueroot/src/coverage.rs`, `crates/trueroot-vmtest/src/scenarios/prevention.rs`, `docs/failure-table.md`
- Test: unit tests in `boot_assess.rs`; `crates/trueroot/tests/cli.rs`

**Interfaces:**
- Consumes: `entity::read_boot_id` (`crates/trueroot/src/entity.rs:40` [V]), `secure::write_atomic` (`secure.rs:81` [V]), `Config` (`config.rs:16-64` [V]), `TestSwitches.boot_id`, `Enforce` (Task 7).
- Produces:
  - Config keys `boot_assess_max_failed: u32` (default 3), `boot_assess_good_after_s: u64` (default 300).
  - `pub const STATE_FILE: &str = "boot-assess.json"`; `#[derive(Serialize, Deserialize)] pub struct BootState { pub boot_id: String, pub unconfirmed: u32, pub armed: bool, pub confirmed: bool, pub latched: bool }`.
  - `pub enum Arm { NotConfigured, Armed, Fallback { unconfirmed: u32 }, StateUnreadable(String) }`; `pub fn on_start(path: &Path, boot_id: &str, enforce_enabled: bool, max_failed: u32) -> Arm` (persists "armed" before returning `Armed`); `pub fn confirm(path: &Path) -> io::Result<()>`; `pub fn rearm(path: &Path) -> io::Result<()>`.
  - `daemon::run` calls `on_start` before the load and passes the loader a config clone with `enforce_enabled = false` unless `Armed`, so `write_config` (`loader.rs:759-783` [V]) needs no change; it calls `confirm` once after `boot_assess_good_after_s` of heartbeats with no failed beat.
  - CLI `trueroot enforce rearm` (exit 0; says a daemon restart applies it); `Status.enforcement { configured, armed, reason }`, `Status.boot_assess: Option<BootState>`; a `trueroot status` line `enforcement: observe-only (boot assessment fallback after 3 unconfirmed boots; run "trueroot enforce rearm")`; `Coverage.enforcement`.

- [x] **Step 1: Write the failing unit tests** (boot ids injected): `first_start_arms_and_records_it`, `confirmed_boot_resets_the_count`, `three_unconfirmed_boots_latch`, `restart_in_the_same_boot_does_not_count`, `clean_shutdown_before_confirm_counts`, `latch_survives_restarts_and_new_boots`, `rearm_clears_the_latch_and_the_count`, `unreadable_or_corrupt_state_is_observe_only` (`Arm::StateUnreadable`), `not_configured_writes_nothing`; `tests/cli.rs` `status_text_shows_the_boot_fallback`.
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot boot_assess`. Expected: compile failure.
- [x] **Step 3: Write the failing scenario** `boot_assess_fallback` (T2 legs; `enforce_enabled = true`, `boot_assess_good_after_s = 2`, a policy with one enforce class; the state file is removed at the start). It has three parts, in this order, because the latch clears only by `rearm` and a confirmed boot can therefore not be shown while latched:
  1. **Confirm keeps it armed** (fresh state): start with `--test-boot-id a1`, wait 4 s, check `boot_assess.confirmed == true`, stop; start with `a2`: `enforcement.armed == true`, `boot_assess.unconfirmed == 0`, a tagged read of the class is denied. Stop.
  2. **Three unconfirmed boots latch**: starts with `b1`, `b2`, `b3`, each stopped within one second; a start with `b4` reports `enforcement.armed == false`, `boot_assess.latched == true`, coverage `degraded` with the clamp reason `enforce rule, audited only: boot assessment fallback after 3 unconfirmed boots` on the class, and the tagged read succeeds. A restart with `b4` again, and a start with `b5` that runs 4 s, are still not armed.
  3. **Rearm**: `trueroot enforce rearm` exits 0; after a restart `enforcement.armed == true` and the tagged read is denied.
  Run `TRUEROOT_VM_TAG=w1t12a nix develop -c cargo xtask vmtest --distro alma9 --scenario boot_assess_fallback`. Expected: FAIL in part 1 (`status.json` has no `boot_assess` block).
- [x] **Step 4: Implement.**
- [x] **Step 5:** Run `nix develop -c cargo test -p trueroot`. Expected: PASS.
- [x] **Step 6:** Run `TRUEROOT_VM_TAG=w1t12b nix develop -c cargo xtask vmtest --distro fedora,debian12,ubuntu2404,alma9 --scenario boot_assess_fallback`. Expected: PASS on all four (the NixOS leg runs it in the `nix flake check -L` gate).
- [x] **Step 7:** Add the failure-table row `| Enforcement armed on boots that never confirmed healthy (3 by default) | Daemon runs observe-only, coverage degraded with the reason on every clamped class; cleared only by "trueroot enforce rearm" | boot_assess_fallback |`.
- [x] **Step 8:** Run GATES; delete the Lima instances; commit `feat(daemon): boot-assessment fallback to observe-only`.

**Outcome (2026-12-02).** `7312d4d`. Unit tests first (nine `boot_assess` tests red against a stub, then green; `status_text_shows_the_boot_fallback`, `enforce_rearm_clears_the_state`, and `boot_fallback_reaches_coverage_and_degrades` in `tests/coverage.rs`, red on `Partial` vs `Degraded` before coverage degraded on a configured, unarmed enforcement). Step 3 (`w1t12a`, alma9, scenario on the Task 11 code): FAIL `a1 not confirmed after 4 s: null`, as planned. Step 6: `boot_assess_fallback` PASS on fedora, debian12, ubuntu2404 and alma9, run on the existing `w1t11c` instances rather than new `w1t12b` ones (disk). Deviations: `Arm::StateUnreadable` maps to a fourth `Enforce::Unassessed` clamp reason ("boot assessment state unreadable"); `trueroot enforce rearm` exits 77 on a permission error and 70 on any other; an armed boot also confirms only while the BPF object is loaded (a Tx daemon never confirms). Lima instances were not deleted (executor rule).

### Task 13: `trueroot enable-bpf-lsm`

Steps 1–4 are independent of Tasks 5–12. Step 5 (VM) starts after Task 6, which creates `scenarios/prevention.rs`.

**Revised after review.** Rulings third round, item 3, binds: the command writes the Ubuntu GRUB drop-in only. Where the text below (kept so the diff stays readable) names a systemd-boot write path or a GRUB write on another distribution, the following replaces it:

- `Bootloader` is `{ UbuntuGrub, NixOs, Other }`. `detect` returns `UbuntuGrub` only when `/etc/os-release` has `ID=ubuntu`, `/etc/default/grub.d` exists and `update-grub` is on `PATH`. systemd-boot, Debian or any other GRUB, and `grubby` hosts are `Other`: `Outcome::Refuse` with the parameter and a hint, nothing written, exit 1. There is no `/etc/kernel/cmdline` code path.
- **An `lsm=` that something else already sets is refused, not rewritten**, until the owner rules ("Open for the owner" item 2): if `GRUB_CMDLINE_LINUX` or `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub` or any other file in `/etc/default/grub.d` contains `lsm=`, the outcome is `Refuse` naming the file. The spec says such a parameter is "replaced, not duplicated"; the drop-in the VM leg has proven appends (`GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT lsm=%s,bpf"`, `vm/provision/ubuntu-enable-bpf-lsm.sh:19-20` [V]), which leaves two `lsm=` on the command line and relies on the kernel taking the last. The plan picks neither.
- With no other `lsm=` present, the drop-in content is byte-for-byte what the script writes, so G-23 stays the only guess.

**Files:**
- Create: `crates/trueroot/src/cli/enable_lsm.rs`, `crates/trueroot/tests/enable_lsm.rs`
- Modify: `crates/trueroot/src/main.rs:40-95`, `crates/trueroot/src/cli/mod.rs`, `xtask/src/vmtest.rs:520-540`, `crates/trueroot-vmtest/src/scenarios/prevention.rs`; delete `vm/provision/ubuntu-enable-bpf-lsm.sh` if Step 5 passes

**Interfaces:**
- Consumes: `ProbeResult { lsm_list, bpf_lsm_built, .. }`, `ProbeEnv { root }`, `probe::read_facts` (`crates/trueroot/src/probe.rs:121-130`, `daemon.rs:106` [V]).
- Produces:
  - `Cmd::EnableBpfLsm { apply: bool, revert: bool }` (mutually exclusive).
  - `pub enum Bootloader { GrubDropIn, SystemdBoot, NixOs, Unknown }`; `pub fn detect(root: &Path) -> Bootloader`.
  - `pub struct LsmPlan { pub current: Vec<String>, pub new: Vec<String>, pub file: PathBuf, pub content: String, pub command: Option<Vec<String>> }`; `pub enum Outcome { AlreadyActive, NotBuilt, Plan(LsmPlan), Refuse { parameter: String, hint: String } }`; `pub fn plan(root: &Path, facts: &ProbeResult) -> Outcome`; `pub fn apply(root: &Path, p: &LsmPlan, run: &dyn Fn(&[String]) -> io::Result<()>) -> io::Result<()>`; `pub fn revert(root: &Path, run: …) -> io::Result<bool>`.
  - Fixed values: drop-in `/etc/default/grub.d/99-trueroot-lsm.cfg`, content as the provisioning script writes it (`vm/provision/ubuntu-enable-bpf-lsm.sh:19-22` [V]), command `update-grub`; systemd-boot file `/etc/kernel/cmdline`, `command: None`, printed hint only (Decision 8); NixOS hint `security.lsm = [ … "bpf" ];`. Exit codes: 0 already active, dry run or applied; 1 `NotBuilt` or `Refuse`.

- [x] **Step 1: Write the failing tests** in `tests/enable_lsm.rs` (fixture trees in a temp dir): `already_active_changes_nothing`, `not_built_refuses`, `order_is_kept_and_bpf_is_last`, `existing_lsm_parameter_is_refused_and_names_the_file` (an `lsm=` in `/etc/default/grub` and, separately, in another drop-in: `Refuse`, the tree is unchanged; this replaces `existing_lsm_parameter_is_replaced_not_duplicated` until "Open for the owner" item 2 is ruled), `systemd_boot_is_refused_and_writes_nothing` (a tree with `/etc/kernel/cmdline` and `/boot/loader`), `debian_grub_is_refused_and_writes_nothing` (`ID=debian` with `/etc/default/grub.d`), `content_matches_the_provisioning_script` (the plan's `content` for a fixture list equals the bytes `vm/provision/ubuntu-enable-bpf-lsm.sh` writes for the same list), `apply_is_idempotent`, `revert_restores_the_tree_byte_for_byte`, `revert_without_our_file_is_a_no_op`, `nixos_is_refused_with_the_option_line`, `unknown_bootloader_prints_the_parameter`, `dry_run_writes_nothing`.
- [x] **Step 2:** Run `nix develop -c cargo test -p trueroot --test enable_lsm`. Expected: compile failure.
- [x] **Step 3: Implement.**
- [x] **Step 4:** Run the same command. Expected: PASS.
- [x] **Step 5 (revised after review; read this paragraph first).** Order: (a) write both scenarios below and run each once before changing provisioning: `TRUEROOT_VM_TAG=w1t13a nix develop -c cargo xtask vmtest --distro ubuntu2404-nolsm --scenario enable_bpf_lsm_dry_run` and `--distro ubuntu2404 --scenario enable_bpf_lsm_ubuntu`. Expected: the first PASSES if Steps 1–4 are right (it is a check of built code, not a fail-first test; say so in the commit); the second FAILS at "the drop-in exists" under the name `99-trueroot-lsm.cfg` if the script used another file name, or at "provisioned by the command" (a marker line `# written by trueroot enable-bpf-lsm` in the drop-in) otherwise. (b) Before the command replaces the script, provisioning saves the image's original list: `cat /sys/kernel/security/lsm > /var/lib/trueroot-test/lsm.orig` on first boot, before any change; `enable_bpf_lsm_ubuntu` compares against that file, not against a list written in the scenario. (c) `run_leg` calls `ensure_bpf_lsm` before the binaries are staged (`xtask/src/vmtest.rs` [V]): move the staging of `trueroot` ahead of it for this leg only, and re-run `--distro ubuntu2404-nolsm --scenario all` to show the other leg is unaffected. Running the apply-and-reboot proof in provisioning rather than as a scenario is Decision 10.
  Original text: Scenario `enable_bpf_lsm_dry_run` (`ubuntu2404-nolsm`): the dry run prints both lists and leaves `/etc/default/grub.d` and `/boot/grub/grub.cfg` unchanged (hash before and after); `--apply` writes the drop-in with the original order plus `bpf`; `--revert` removes it and restores `grub.cfg`'s hash. Then change the `ubuntu2404` leg's provisioning (`xtask/src/vmtest.rs:535` [V]) to run `trueroot enable-bpf-lsm --apply` and reboot instead of the shell script (read `vmtest.rs:440-540` first: the binary must be staged before this step; move the staging if it is not), and add scenario `enable_bpf_lsm_ubuntu` (`ubuntu2404`): `/sys/kernel/security/lsm` is the image's original list plus `,bpf`, the drop-in exists, the command reports already active with exit 0, and `tier_t2_on_lsm_distros` passes. Run `TRUEROOT_VM_TAG=w1t13a nix develop -c cargo xtask vmtest --distro ubuntu2404,ubuntu2404-nolsm --scenario all`. Expected: PASS. **Stop condition:** [G-23] the freshly created `ubuntu2404` instance does not come back at T2: keep the shell script, do not delete it, and report the difference between the two files.
- [x] **Step 6:** Run GATES; delete the Lima instances; commit `feat(cli): trueroot enable-bpf-lsm (dry run by default)`.

**Outcome (2026-12-02).** `f9733e7`. Step 2: compile failure (no `cli::enable_lsm`). Step 4: 15 tests pass (the plan's thirteen plus `unreadable_lsm_list_is_refused` and `ubuntu_without_update_grub_is_other`). Step 5 (a) on the script-provisioned `w1t11c` instances: `enable_bpf_lsm_ubuntu` FAIL at the marker, as planned; `enable_bpf_lsm_dry_run` FAIL at "`--revert` did not restore grub.d and grub.cfg byte for byte": the image's `grub.cfg` is not `update-grub`'s output, so the first apply-and-revert rewrites it. The scenario now runs `update-grub` before taking its baseline (a later run on the same instance passed byte for byte). (c) A fresh `ubuntu2404` (`w1t13b`) provisioned by `trueroot enable-bpf-lsm --apply` and a reboot came back at T2: `enable_bpf_lsm_ubuntu` and `tier_t2_on_lsm_distros` PASS, so G-23 holds and the script is deleted; `ubuntu2404-nolsm --scenario all` PASS (51). Deviations: `update-grub` "on `PATH`" is checked in `usr/sbin`, `sbin`, `usr/bin`, `bin` under the root (testable on fixture trees); the drop-in is the marker line plus the script's bytes, so `content_matches_the_provisioning_script` compares the part after the marker, with the script's printf format kept in the test; the binaries are now staged before BPF-LSM provisioning on every leg (only `ubuntu2404` provisions). Lima instances were not deleted.

### Task 14: Cross-cutting scenarios, stated gaps, documentation

**Files:**
- Modify: `crates/trueroot/src/coverage.rs:29-33`, `crates/trueroot-vmtest/src/scenarios/prevention.rs`, `docs/limitations.md`, `docs/spec.md` (Appendix A wording where this plan's decisions differ: `inode_*` only, launch guard as a table), `docs/failure-table.md` notes
- Test: `crates/trueroot/tests/coverage.rs`

- [ ] **Step 1: Write the failing test** `permanent_gaps_name_the_w1_gaps`: `PERMANENT_GAPS` (`coverage.rs:29-33` [V]) contains entries for per-repository persistence surfaces (`.git/hooks`, project `.claude/`, `.mcp.json`, `.cursor/`), `/proc/<pid>/mem` and `environ` of other processes, interpreter-run consumers in `except_openers`, bind mounts over a guarded directory, and writes through a descriptor opened before tagging. Run `nix develop -c cargo test -p trueroot --test coverage`. Expected: FAIL.
- [ ] **Step 2:** Add the entries. Run again. Expected: PASS; `status_partial_with_permanent_gaps` (`tests/coverage.rs:146` [V]) still passes.
- [ ] **Step 3: Scenario** `stale_heartbeat_fails_open_w1` (T2 legs, `heartbeat_timeout_s = 3`, enforce policy): `SIGSTOP` the daemon; after the timeout a tagged read of a G3 member, a tagged create in a G4 directory, an unattended `--yolo` launch and a tagged read of `/proc/<daemon>/environ` and a tagged raw `BPF_MAP_GET_FD_BY_ID` on a trueroot map all succeed; `SIGCONT`, and each is denied again within two heartbeats. Run it on all T2 legs (`TRUEROOT_VM_TAG=w1t14a`). Expected: PASS without code changes; a failure is a deny that bypasses `enforcing()` and is fixed in the task that owns the hook.
- [ ] **Step 4:** Run `--scenario all` on all five Lima legs (`TRUEROOT_VM_TAG=w1t14b`). Expected: PASS. Record wall time per leg in the commit body. Then run `nix flake check -L` for the NixOS leg. Expected: exit 0, no failed scenario in the `trueroot-vmtest run all --distro nixos` log. **Stop condition:** as under "Order": a scenario that passes on the four Lima T2 legs and fails on NixOS is recorded and reported, its legs are not narrowed.
- [ ] **Step 5:** Write the limitations entries: the guard's reach (x86_64, 4-level paging, self-test), the terminal-is-not-a-person limit, mounts, descriptors opened before tagging, G-17, every leg-specific hook the spike files list as failed. Added after review: an agent the catalogue recognises by its arguments (not by its executable) is outside the launch guard, which keys on the executable inode only; a launch whose arguments are too long to scan is denied in enforce on doubt (`guard_scan_incomplete`), which can refuse a legitimate launch that has no flag; the exec-time fallback sees only the argv window and not the caller's pre-exec image (Task 10); the five self-protection hooks report nothing below T2 (Task 11; "Open for the owner" item 4); whatever Task 9 Step 6a recorded for G-16.
- [ ] **Step 6:** Run GATES; delete the Lima instances; commit `docs(w1): stated gaps, limitations and the fail-open scenario`.

### Task 15: K2 kill-test (data, no code)

Independent. Needs network access; if the executor has none, it stops and says so.

**Files:**
- Create: `docs/spikes/k2.md`

- [x] **Step 1:** Search public CI configuration (GitHub code search through `gh search code`, limited to workflow and CI files) for each catalogue agent executable (`crates/trueroot/assets/catalogue.toml:60-111` [V]) together with each `unsafe_flags` value. Send only the search terms; nothing from this repository or about its owner goes in a request.
- [x] **Step 2:** Write `docs/spikes/k2.md`: the queries, the date, the count per flag, the distinct launchers (the step's shell, `node`, a named runner binary), and how many would be distinguishable by executable inode.
- [x] **Step 3: Verdict line.** If most launchers are generic shells or `node`, state that an executable-keyed `parent_allow` is too coarse and that open item 6(b) (unit names) becomes required; this goes to the owner, the plan does not act on it. `parent_allow` ships empty either way.
- [x] **Step 4:** Run GATES; commit `docs(spike): K2 unattended agent launches in public CI`.

**Outcome (2026-12-01).** `docs/spikes/k2.md`: 140 code-search queries (7 executables × 4 flags × 5 CI path filters), all HTTP 200. 43 classified launches of a catalogue agent with a catalogue flag; 0 of them distinguishable by the launcher's executable inode (`bash`/`sh`, `pwsh`, `bun`, `node`, a container runtime). Verdict for the owner: an exe-keyed `parent_allow` is too coarse and open item 6(b) becomes required; `parent_allow` ships empty. Caveat in the file: on a self-hosted GitHub runner `Runner.Worker` is a dedicated ancestor binary.

Follow-ups for the catalogue (owner's call; no code change in W1):
- `kiro-cli` and `kiro-cli-chat` are not catalogued, yet they are most of the public `--trust-all-tools` and `--no-interactive` launches (21 of 29 `--trust-all-tools` files).
- The shared four-flag `unsafe_flags` list misses agent-specific spellings: `codex --dangerously-bypass-approvals-and-sandbox`, `cursor-agent --force`.
- Other agent CLIs launched unattended with these flags are not catalogued: `agy`, `opencode`, `copilot`, `hermes`, `grok`, `llxprt`.

### Task 16: Default policy content. BLOCKED ON THE K3 VERDICT (due 2026-12-02)

**Recorded 2026-12-02.** K3 outcome (b) (65 of 78 triples legitimate; owner accepted the drafted labels). Owner ruling on open item 1: the six `<class>.agent` rules are kept, in audit, so the file has all 13 rules plus `audit.canary` (the (a) column's rule set with the (b) verdict; `docs/superpowers/specs/2026-12-01-phase2-rulings.md`, fourteenth round). G-26: the largest number of empty homes that fits is 25 (`NAMED` 252 of 256 on the NixOS build host).

Do not start until `docs/spikes/k3.md` has its verdict (today it is a placeholder, `:40` [V]) and the owner has ruled on spec open item 1. Everything above is buildable and testable without this task, because every scenario installs its own policy.

**Files:**
- Modify: `crates/trueroot/assets/policy.toml`, `crates/trueroot-policy/tests/policy.rs` (`parses_shipped_default_policy` `:112`, `shipped_policy_end_to_end` `:1040` [V]), `docs/spec.md` §10 path catalogue if the K3 pairs change it

**Common to both outcomes** (not K3-dependent): `version = 2`; the canary class and `audit.canary` unchanged; `[launch_guard] mode = "audit"`, `parent_allow = []`; classes `cred.ssh`, `cred.tokens`, `cred.aws-sso`, `persist.shell-rc`, `persist.user-units`, `persist.agent-config`, `persist.system` with the paths and hooks of spec §2–§3, and every `cred.*` class also lists `inode_rename` and `inode_link` (owner ruling, 2026-12-02: a credential may not be moved or hard-linked out of its directory); every rule `mode = "audit"`; rule ids split as `<class>.agent` and `<class>.install` (the latter on `PKG_INSTALL`, `ORPHAN_OF`); `cred.aws-sso` has only `.install`; no rule names `PKG_MANAGER`; the path catalogue seeded from the K3 pairs.

**The two outcomes, as diffs against that common file:**

| | K3 passes (≤ ~30 legitimate pairs): option (a) | K3 fails: option (b) |
|---|---|---|
| `<class>.agent` rules (six) | present, audit | deleted |
| `<class>.install` rules (seven) | present, audit | present, audit |
| Header comment | "enforce-ready profile: all rules" | "enforce-ready profile: install and orphan rules; agent rules were removed after the K3 audit, see docs/spikes/k3.md" |
| Test `shipped_policy_has_the_expected_rule_ids` | expects 13 rule ids + `audit.canary` | expects 7 + `audit.canary` |

**Carried from review:**

- **File entries need the rename-over lookup** (the carried note at the top of Task 11). `~/.bashrc`, `~/.ssh/authorized_keys` and `/etc/ld.so.preload` are file entries; without that lookup a tagged `mv` over an existing one is neither denied nor recorded. Do not start Step 2 until Task 7's case `rename_over_file_entry` passes on all T2 legs.
- **Capacity is a guess [G-26].** `NAMED` holds 256 entries (Task 2) and a named entry is written per path that does not exist yet, per home; homes are `/root` plus every uid ≥ 1000 (`crates/trueroot-policy/src/compile.rs:86-103` [V]). A host with many accounts and few dotfiles can exceed it. Step 3a measures it; the floor it must meet is "Open for the owner" item 5.

- [ ] **Step 1:** Record the verdict and the owner's choice at the top of this task.
- [ ] **Step 2: Write the failing tests:** `shipped_policy_is_version_2_and_all_audit`, `shipped_policy_has_the_expected_rule_ids` (per the chosen column), `shipped_policy_names_no_pkg_manager_tag`, `shipped_launch_guard_is_audit_with_no_parents`, `shipped_cred_classes_guard_rename_and_link`. Run `nix develop -c cargo test -p trueroot-policy --test policy`. Expected: FAIL (the file is version 1).
- [ ] **Step 3:** Write the file. Run again. Expected: PASS.
- [ ] **Step 3a: Check G-26.** Add the test `shipped_policy_fits_the_maps_with_many_homes` in `tests/policy.rs`: compile the shipped file against a fixture root with N empty home directories (no dotfiles, the worst case for `NAMED`) and print, for N = 1, 10, 50, 200, the counts of object, named and directory entries against the capacities in `trueroot-common`. It asserts the N the owner sets under item 5 fits; until that is ruled it asserts N = 1 and N = 10 and prints the rest. Run `nix develop -c cargo test -p trueroot-policy --test policy shipped_policy_fits -- --nocapture`. Expected: PASS, and the largest N that fits is written at the top of this task and in `docs/limitations.md`. **Stop condition:** N = 10 does not fit, or the compiler drops entries silently when a map is full (no warning, no `degraded` reason): stop and report; do not raise a map capacity in this task (the sizes are Task 2's and other workstreams read them).
- [ ] **Step 4: VM.** `--scenario all` on all five Lima legs (`TRUEROOT_VM_TAG=w1t16a`) with the shipped default active in `trivial_audit_rule_fires` and `explain_end_to_end`, then `nix flake check -L`. Expected: PASS. New scenario `default_policy_loads_clean` (all legs) asserts from `status.json`, not from the log: no policy compile error, `policy.version == 2`, every class of the chosen column is listed, a class whose paths do not exist on the leg has a per-class reason and is not an error, and coverage is not `degraded` for a policy reason.
- [ ] **Step 5:** Run GATES; delete the Lima instances; commit `feat(policy): default profile, G3 and G4 classes in audit (K3 outcome <a|b>)`.

---

## Guess register

Every [G] above, with the task that checks it. Ranked in the final report by blast radius.

| # | Guess | Checked in | If false |
|---|---|---|---|
| G-1 | The eleven `inode_*` LSM hooks attach on all T2 legs | Task 6 Step 1 | approach B dead if create/rename/setattr fail on 5.14 |
| G-2 | `bpf_lsm_<hook>` prototypes with parameter names are in kernel BTF | Task 6 Step 1 | version table per hook |
| G-3 | setattr/xattr hooks differ in a leading argument across legs | Task 6 Step 1 | none (simpler) |
| G-4 | A rodata index can select a constant context-argument arm | Task 6 Step 1 | two program variants per hook |
| G-5 | fentry on `security_inode_*` attaches on all legs | Task 6 Step 1 | no twin, no W3 capture below T2 for that hook |
| G-6 | Lineage-first costs little on unclassified opens | Task 6 Step 6 | owner decides the order |
| G-7, G-8 | truncate/chmod/chown reach `inode_setattr`; exchange reaches `inode_rename` | Task 7 Step 6 | a stated gap or one more hook |
| G-9 | The parent walk verifies in every file program on 5.14 | Task 7 Step 6 | shallower walk, counted |
| G-10 | The VM harness has no terminal ancestor | Task 8 Step 4 | run cases in a transient unit |
| G-11 | Sixteen ancestors fit the exec program's budget | Task 8 Step 4 | smaller shared depth |
| G-12 | The page walk works on Ubuntu 6.8 | Task 9 Step 6 | guard unarmed on that leg |
| G-13 | The every-argument scan verifies on 5.14 | Task 9 Step 6 | guard audit-only (KW1-b) |
| G-14 | `-EPERM` at `bprm_check_security` stops the exec | Task 9 Step 6 | stop |
| G-15 | Programs on one LSM hook run in attach order, costs add | Task 9 Step 7 | cross-workstream order needs a ruling |
| G-16 | `la57` and memory encryption are visible in `/proc/cpuinfo` | Task 9 Step 6a (revised after review) | two directions. Flag absent while the feature is on: Task 10's self-test catches it. Flag present while the feature is off (`sme` on AMD): the guard is disarmed for nothing and no test catches it; "Open for the owner" item 3 |
| G-17 | The self-test represents huge-page hosts | not checkable in a VM | stated limitation |
| G-18…G-22 | Self-protection hook shapes, kernel-side `bpf_attr`, ptrace covering `/proc/<pid>/mem`, id routes, id readout | Task 11 Steps 1 and 5 | per-hook loss, stated |
| G-23 | The new command provisions the Ubuntu leg as the script did | Task 13 Step 5 | keep the script |
| G-24 | `/proc/kallsyms` gives the address of `page_offset_base`, and the base is the value stored there | Task 9 Step 5a | stop; the walk has no base |
| G-25 | `trueroot_exec` still verifies with the allowlist lookup in `ancestry` and with the fallback record | Task 9 Step 6, Task 10 Step 4 | lookup only in the guard's copy; fallback record in its own phase; stop if neither fits on 5.14 |
| G-26 | The shipped default policy fits `NAMED` and the other maps on a host with many homes | Task 16 Step 3a | stop; capacity is Task 2's, owner decides |
| G-27 | Every W1 scenario registered with `T2_LEGS` passes on the NixOS test leg | `nix flake check -L` in GATES from Task 9 on | recorded and reported, legs not narrowed |

---

## Open for the owner

Found in the review of Tasks 9–16. No ruling covers these; the plan does not pick. Where a task needs an answer to proceed, the text says what it does meanwhile.

1. **Does an interactive launch with a skip flag leave a record?** The spec's guard decision returns 0 with no record when a terminal is found. Task 2 defines `guard_flag::INTERACTIVE` and Task 4's decoder has wording for it, so a record was at least considered, and W6's replay would otherwise never see these launches.
   - (a) No record, as the spec says. The plan does this meanwhile (Decision 12); the flag and wording stay unused.
   - (b) An audit record with `INTERACTIVE` set for every interactive launch of an agent with a skip flag. Costs one event per such launch.
2. **`trueroot enable-bpf-lsm` when the host already sets `lsm=` somewhere else.** The spec says an existing `lsm=` is "replaced, not duplicated". The drop-in proven on the Ubuntu leg appends, which leaves two `lsm=` and relies on the kernel using the last one.
   - (a) Append as the proven script does and accept two `lsm=` on the command line.
   - (b) Rewrite the other file so one `lsm=` remains; `--revert` must then restore a file the command does not own.
   - (c) Refuse and print the parameter. The plan does this meanwhile (Task 13).
3. **If `/proc/cpuinfo` lists `sme` or `sev` on hosts where the kernel is not encrypting memory** (Task 9 Step 6a, guess G-16): the guard as planned disarms itself there and falls back to audit from the exec-time window.
   - (a) Keep the cpuinfo test: safe, but the guard never enforces on those AMD hosts.
   - (b) Drop the cpuinfo test for encryption and rely on the load-time self-test alone (guess G-17 then carries more weight).
   - (c) Read the kernel's own state instead (a spike to find a source that is readable on all five legs).
4. **Self-protection below T2.** The five process and BPF hooks have no fentry twins, so on a host without BPF-LSM a tagged `kill` of the daemon or a tagged BPF call on its objects produces no record; only the `trueroot.self` file class reports, through the `inode_*` twins. The spec's test list expects the self-protection scenario's audit half on `ubuntu2404-nolsm`.
   - (a) State the gap (Task 11's `selfprot_below_t2` asserts it, Task 14 lists it). The plan does this meanwhile.
   - (b) Add twins for `task_kill` and `bpf` (two more fentry programs and their verifier cost on every leg) so T1 hosts report.
5. **How many home directories must the shipped default policy fit?** `NAMED` holds 256 entries and each home adds one per guarded path that does not exist yet. Task 16 Step 3a measures the largest count that fits and asserts 10 meanwhile.
   - (a) A number (for example 50 or 200) that Step 3a must assert; if it does not fit, the map size in Task 2 changes, which other workstreams read.
   - (b) Whatever fits, stated in `docs/limitations.md`, with coverage `degraded` and a reason on hosts over it.
