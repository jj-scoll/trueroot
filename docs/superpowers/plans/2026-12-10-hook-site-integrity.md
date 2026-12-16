# Item 8 E-user: Hook-Site Integrity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The daemon notices when the kernel's own views of its hook sites are filtered (`/proc/kallsyms`, `enabled_functions`) or when a watch-list BPF function is traced, and reports it in `status.json` and coverage events.

**Architecture:** A new pure module `crates/trueroot/src/integrity.rs` parses `enabled_functions`, `kprobes/list`, the livepatch tree, `/proc/kallsyms` and `bpf_jit_enable` into one `IntegrityReport` (checks plus tamper kinds). A thread of its own runs it at startup and every `integrity_interval_s`. The daemon's 1 s tick copies the latest report into `status.integrity`, `coverage.integrity` and `tamper_of`.

**Tech Stack:** Rust (trueroot, trueroot-events, trueroot-vmtest), the existing `btf::RawBtf` reader, Lima VM legs via `cargo xtask vmtest`.

**Spec:** `docs/superpowers/specs/2026-12-09-blinding-detection-design.md` §4.1, §4.3, §4.4, §4.6, §6.1 (S0), §6.2 (S4), §7.

**Base:** branch `feat-hook-integrity` on `origin/main` b0bb11c (#102, the canary, merged): `tamper_of`, `Status` and `TestSwitches` already carry the canary's additions, which this plan extends.

## Scope and deviations from the spec (decided here; flag in the PR)

- **E-user only.** E-bpf (§4.2) waits for the owner's decision (§7 Q4), and `Tamper::HookSitePatched` comes only from E-bpf, so it is not added.
- **No allow list** (§7 Q2 overrides §4.4's "config allow list by owner").
- **Kallsyms sentinel = every BTF `FUNC` name containing `hook`, `taint` or `kallsyms_lookup_name`**, with no calibration run: S4 found BTF ⊆ kallsyms for these names on all four legs (each `btf_not_in_kallsyms` capture was empty). It therefore also catches a filter that was installed before the daemon started.
- **Interpreter check: the `bpf_jit_enable` sysctl only.** The per-program `jited_prog_len` check is left out: S0 found `___bpf_prog_run` only on debian12.
- **VM "legitimate tracer" leg uses a tracefs `kprobe_events` probe**, not bpftrace (it needs no extra guest package). The 30-minute clean soak becomes a short clean leg; dogfood covers the soak.

## Global Constraints

- `integrity_interval_s`: default 300, 0 turns it off (no thread, `status.integrity` absent), minimum 1 otherwise (same clamp-and-warn as `canary_interval_s`).
- Check states are exactly `clean`, `finding`, `unknown`. Unreadable or absent source ⇒ `unknown`, never `clean` (§4.1).
- New `Tamper` variants serialise as `trace_view_filtered` and `symbol_view_filtered`.
- `HookSiteTraced` is a check `finding`, never a `Tamper` (§7 Q2).
- All new event fields are additive: `skip_serializing_if = "Option::is_none"`, absent from older events.
- Every file path is read under a root (`/` in production, `--test-integrity-root <dir>` in VM tests), in the style of `ProbeEnv::root` (`probe.rs:115`).
- Watch list (match by exact name, or by prefix where the entry ends in `*`): `bpf_trace_run*`, `trace_call_bpf`, `___bpf_prog_run`, `__bpf_prog_enter*`, `__bpf_prog_exit*`, `bpf_iter_run_prog`, `bpf_seq_write`, `bpf_seq_printf`, `bpf_ringbuf_*`, `bpf_map_lookup_elem`, `bpf_map_update_elem`, `array_map_update_elem`, `perf_event_output`, `perf_trace_run_bpf_submit`, `__x64_sys_bpf`, `__ia32_sys_bpf`, `__arm64_sys_bpf`.

## Review Focus

1. **Compiler-suffixed symbols.** On another distro kernel, a BTF keyword function appears in kallsyms only as `name.isra.0`, `name.cold` or `name.constprop.0`. Expected: it counts as present, with no `SymbolViewFiltered`. Test in Task 2.
2. **Restricted kallsyms** (`kptr_restrict` 2, every address zero). Names are still printed. Expected: the sentinel still works, because it reads names and not addresses. Test in Task 2.
3. **No trampoline sites to expect** (T0 or T1: the LSM group failed and no fentry attached). Expected: the self-sentinel is `unknown`, never `TraceViewFiltered`, even on an empty `enabled_functions`. Test in Task 3.
4. **Function tracer on** (`current_tracer = function`). Every function is listed with `ftrace_caller`. Expected: watch-list entries are `finding`s owned by the function tracer, the self-sentinel holds, and there is no tamper. Test in Task 3.
5. **tracefs only at `/sys/kernel/debug/tracing`**, or at neither path. Expected: the fallback path is used, or the check is `unknown`. Never `clean`, never tamper. Test in Task 4.

---

### Task 1: Event types

**Files:**
- Modify: `crates/trueroot-events/src/coverage.rs` (the `Tamper` enum and `as_str`; `Coverage`)
- Test: the existing tests module of that file

**Interfaces:**
- Produces: `Tamper::TraceViewFiltered`, `Tamper::SymbolViewFiltered`; `pub struct IntegrityCheck { pub name: String, pub state: String, pub detail: String }`; `pub struct IntegrityCoverage { pub checked_at: Timestamp, pub checks: Vec<IntegrityCheck> }` (both `Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize`, `#[serde(default)]`); `Coverage.integrity: Option<IntegrityCoverage>`, additive.

- [ ] **Step 1: Write the failing tests.** `tamper_integrity_names`: `TraceViewFiltered.as_str() == "trace_view_filtered"`, `SymbolViewFiltered.as_str() == "symbol_view_filtered"`, and serde produces the same strings. `coverage_integrity_is_additive`: `Coverage::default()` serialises without an `integrity` key, and an older event's JSON without it deserialises to `None`.
- [ ] **Step 2: Run `nix develop -c cargo test -p trueroot-events`.** Expected: FAIL to compile (no such variant).
- [ ] **Step 3: Add the variants, with doc comments in the style of `CanaryMissing`, and the two structs and the field.** Fix every exhaustive `match` on `Tamper` that the compiler names.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit.** `feat(events): integrity coverage and view-filtered tamper kinds`

### Task 2: Parsers and the watch list

**Files:**
- Create: `crates/trueroot/src/integrity.rs` (register it in `lib.rs`)
- Fixtures (already copied from S4, commit them in this task): `crates/trueroot/tests/fixtures/integrity/<leg>/{enabled_functions.clean,enabled_functions.daemon,btf_keyword_funcs,kbytes.*}` for fedora, debian12, alma9 and ubuntu2404. `kbytes.*` is kept for E-bpf; no test reads it yet.
- Test: `crates/trueroot/tests/integrity.rs`

**Interfaces:**
- Produces:
  - `pub const WATCH: &[&str]` and `pub fn watched(func: &str) -> bool`
  - `pub struct FtraceEntry { pub func: String, pub owner: String, pub module: Option<String> }`
  - `pub fn parse_enabled_functions(text: &str) -> Vec<FtraceEntry>`
  - `pub fn parse_kprobes(text: &str) -> Vec<FtraceEntry>`: a kprobe's `func` is the symbol with `+0x…` stripped, and its `owner` is `"kprobe"`.
  - `pub fn livepatched(entries: &[String]) -> BTreeSet<String>`: entries are `<func>,<sympos>` directory names.
  - `pub fn kallsyms_names(text: &str) -> HashSet<&str>`: the third field, with any `.suffix` cut at the first `.` and `[module]` lines skipped.

Parsing rules for `enabled_functions`: a line that does not start with whitespace starts an entry, and `func` is its first token. The `owner` comes from the `(callback)` after `tramp:` or from a ` ->callback` token. A `\tdirect-->X` or `\tdirect(jmp)-->X` continuation line sets the owner to `X` minus `+0x…`. A `[module]` anywhere in the entry sets `module`.

- [ ] **Step 1: Write the failing tests:**
  - `daemon_fixtures_parse`: for each leg, `parse_enabled_functions(enabled_functions.daemon)` contains `security_bprm_check` and 24 `bpf_lsm_*` entries. Each owner starts with `bpf_trampoline_`, whether the fixture says `direct-->` (debian12, alma9, ubuntu2404) or `direct(jmp)-->` (fedora).
  - `clean_fixtures_have_no_watched`: no entry of `enabled_functions.clean` (ubuntu2404's `__hid_bpf_tail_call`, fedora's `bpf_lsm_file_open`) is `watched`.
  - `watch_list_matches`: `watched` is true for `bpf_trace_run7`, `bpf_ringbuf_submit`, `__bpf_prog_enter_sleepable` and `__x64_sys_bpf`, and false for `bpf_map_lookup_elem_sys` and `security_bprm_check`.
  - `module_owner`: `"bpf_ringbuf_submit (1) R   \ttramp: 0xffffffffc0a01000 (fh_ftrace_thunk+0x0/0x30 [singularity])\n"` gives owner `fh_ftrace_thunk` and module `Some("singularity")`.
  - `kprobe_line`: `"ffffffff8f3f0d40  k  bpf_map_update_elem+0x0    [FTRACE]\n"` gives func `bpf_map_update_elem` and owner `kprobe`.
  - `kallsyms_suffix_and_zeroed` (Review Focus 1 and 2): `"0000000000000000 T add_taint.cold\n0000000000000000 t nf_hook_slow\n"` contains `add_taint` and `nf_hook_slow`.
  - `livepatch_names`: `["bpf_map_update_elem,1"]` gives `{"bpf_map_update_elem"}`.
- [ ] **Step 2: Run `nix develop -c cargo test -p trueroot --test integrity`.** Expected: FAIL (unresolved module).
- [ ] **Step 3: Implement the five functions in `integrity.rs`.**
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit.** `feat(integrity): parsers for ftrace, kprobe, livepatch and kallsyms views`

### Task 3: BTF sentinel names and the report

**Files:**
- Modify: `crates/trueroot/src/btf.rs` (add a method to `RawBtf`), `crates/trueroot/src/integrity.rs`
- Test: `crates/trueroot/tests/integrity.rs`, plus btf.rs's own tests

**Interfaces:**
- Consumes: Task 1 types; Task 2 parsers.
- Produces:
  - `RawBtf::func_names(&self) -> impl Iterator<Item = &str>`: every `BTF_KIND_FUNC` (kind 12) name.
  - `pub fn sentinel_names<'a>(funcs: impl Iterator<Item = &'a str>) -> BTreeSet<String>`: names containing `hook`, `taint` or `kallsyms_lookup_name`.
  - `pub struct Inputs { pub enabled_functions: Option<String>, pub kprobes: Option<String>, pub livepatch: Option<Vec<String>>, pub kallsyms: Option<String>, pub jit_enable: Option<String> }`. `None` means unreadable; `kprobes: None` also covers debugfs not mounted.
  - `pub struct IntegrityReport { pub checks: Vec<IntegrityCheck>, pub tamper: Vec<Tamper> }`
  - `pub fn assess(inp: &Inputs, sites: &[String], sentinel: &BTreeSet<String>) -> IntegrityReport`. `sites` are the daemon's trampoline sites (Task 4).

`assess` emits checks with these names, in this order:
- `watch_list`: `finding` with detail `func by owner [module]; …` for each watched entry of `enabled_functions` and of `kprobes` not in `livepatched`. A watched livepatched function is left out of the finding, and the check's detail says `livepatched: func`. `unknown` if `enabled_functions` is `None`.
- `self_sentinel`: `unknown` when `sites` is empty or `enabled_functions` is `None`. Otherwise `finding` plus `Tamper::TraceViewFiltered` when any site is missing, with the missing names in the detail; else `clean`.
- `kallsyms_sentinel`: `unknown` when `kallsyms` is `None` or `sentinel` is empty. `finding` plus `Tamper::SymbolViewFiltered` when any sentinel name is missing from `kallsyms_names`: detail is the count and the first 5 names. Else `clean`.
- `kprobes`: `unknown` when `None`, else `clean` (its findings go to `watch_list`).
- `interpreter`: `finding` with detail "BPF interpreter in use: one hook on ___bpf_prog_run blinds every program" when `jit_enable.trim() != "1"`; `unknown` when `None`; else `clean`.

- [ ] **Step 1: Write the failing tests:**
  - `btf_sentinel_on_host`: skip when `/sys/kernel/btf/vmlinux` is unreadable. `sentinel_names(RawBtf::parse(..).func_names())` contains `add_taint` and `nf_hook_slow`, and does not contain `security_hook_heads`, which is a VAR.
  - `assess_daemon_fixtures_clean`: for each leg, sites = `security_bprm_check` plus every `bpf_lsm_*` func in that leg's `enabled_functions.daemon`. The sentinel is that leg's `btf_keyword_funcs`, and kallsyms is synthesised as `"ffffffff81000000 T {name}\n"` for each. Every check is `clean` except `kprobes` and `interpreter` (both `unknown`, since their inputs are `None`), and `tamper` is empty.
  - `assess_empty_view_is_trace_filtered`: the same, with `enabled_functions = Some("")` → `self_sentinel` is `finding` and `tamper == [TraceViewFiltered]`.
  - `assess_no_sites_is_unknown` (Review Focus 3): sites empty and `enabled_functions = Some("")` → `self_sentinel` `unknown`, tamper empty.
  - `assess_hook_lines_removed_is_symbol_filtered`: drop every synthesised kallsyms line containing `hook` → `kallsyms_sentinel` `finding` and `tamper == [SymbolViewFiltered]`.
  - `assess_function_tracer_is_finding_only` (Review Focus 4): the daemon fixture plus `"bpf_map_update_elem (1)    \ttramp: ftrace_caller+0x0/0x50 ->function_trace_call+0x0/0x150\n"` → `watch_list` `finding` naming `function_trace_call`, and tamper empty.
  - `assess_livepatched_is_not_a_finding`: the same line with `livepatch = Some(vec!["bpf_map_update_elem,1"])` → `watch_list` `clean`, detail contains `livepatched`.
  - `assess_jit_off`: `jit_enable = Some("0\n")` → `interpreter` `finding`.
- [ ] **Step 2: Run the tests.** Expected: FAIL (no `assess`).
- [ ] **Step 3: Implement `func_names`, `sentinel_names` and `assess`.**
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit.** `feat(integrity): assess hook-site views into checks and tamper`

### Task 4: Wire it into the daemon

**Files:**
- Modify: `crates/trueroot/src/integrity.rs` (reader), `loader.rs` (`Loaded.trampoline_sites`, `TestSwitches.integrity_root`), `main.rs` (hidden `--test-integrity-root`), `config.rs` (`integrity_interval_s`), `daemon.rs` (thread and tick), `coverage.rs` (`tamper_of`, the Coverage mapping next to `fim:` at about `:756`), `status.rs` (`integrity`)
- Docs: `docs/config.md` (a row in the canary rows' style)
- Test: `crates/trueroot/tests/integrity.rs`, `crates/trueroot/tests/coverage.rs` (update `tamper_of` callers), config tests in `config.rs`

**Interfaces:**
- Consumes: Tasks 1-3.
- Produces:
  - `pub fn read_inputs(root: &Path) -> Inputs`. It reads `sys/kernel/tracing/enabled_functions` (falling back to `sys/kernel/debug/tracing/enabled_functions`), `sys/kernel/debug/kprobes/list`, the `sys/kernel/livepatch/*/*/` directory names (`Some(vec![])` when `sys/kernel/livepatch` exists and is empty, `None` when it is absent), `proc/kallsyms` and `proc/sys/net/core/bpf_jit_enable`.
  - `Loaded.trampoline_sites: Vec<String>`: `name` for `Attach::FEntry(name)` and `bpf_lsm_{name}` for `Attach::Lsm(name)`, for each program that attached (the naming at `loader.rs:621-623`). Nothing for tp_btf or cgroup programs.
  - `TestSwitches.integrity_root: Option<PathBuf>`
  - `Status.integrity: Option<IntegrityCoverage>`
  - `tamper_of(links, policy, ring_gap, canary_missing, integrity: &[Tamper]) -> Vec<Tamper>`, which appends `integrity` in order, without duplicates.
- Thread: spawned beside `spawn_refresher` when `integrity_interval_s > 0`. It reads BTF once (an unreadable BTF gives an empty sentinel, so `kallsyms_sentinel` is `unknown`). It runs `assess(read_inputs(root), sites, sentinel)` at once and then every interval until `STOP`, and stores `(Timestamp, IntegrityReport)` in an `Arc<Mutex<Option<_>>>`. The tick copies it into `status.integrity` and passes its `tamper` to `tamper_of`.

- [ ] **Step 1: Write the failing tests:**
  - `read_inputs_tree` (Review Focus 5), with a tempdir: tracefs present only under `sys/kernel/debug/tracing` → `enabled_functions` is `Some`; neither path → `None`; no `sys/kernel/livepatch` → `livepatch == None`.
  - In `config.rs`: default 300, `"integrity_interval_s = 0\n"` gives 0 with no warning.
  - In `tests/coverage.rs`: `tamper_of(vec![], &none, false, false, &[Tamper::SymbolViewFiltered]) == [SymbolViewFiltered]`. Update the existing calls with `&[]`.
- [ ] **Step 2: Run `nix develop -c cargo test -p trueroot`.** Expected: the new tests fail.
- [ ] **Step 3: Implement as in Interfaces.**
- [ ] **Step 4: Run `nix develop -c cargo test --workspace --no-fail-fast`, then `nix develop -c cargo clippy --workspace -- -D warnings` and `cargo fmt --check`.** Expected: no FAILED lines, 0 clippy errors, fmt clean.
- [ ] **Step 5: Commit.** `feat(integrity): run hook-site checks in the daemon; status and coverage`

### Task 5: VM legs and docs

**Files:**
- Modify: `crates/trueroot-vmtest/src/scenarios/coverage.rs` (three scenarios, registered in `SCENARIOS`)
- Docs: `docs/failure-table.md` (three rows naming the scenarios; the xtask failure-table check must pass), `docs/limitations.md` (the §4.4 misses: keyword-list edits, hooks below the watch list without E-bpf, lockdown=confidentiality)

**Interfaces:**
- Consumes: the config key and `--test-integrity-root` from Task 4; `status.integrity.checks[].{name,state}`.

Config for all three: `integrity_interval_s = 2\ncoverage_interval_s = 3600\n`.

- [ ] **Step 1: Write the scenarios:**
  - `integrity_clean`: start, wait until `status.integrity` is present, then require every check `clean` or `unknown`, `self_sentinel` and `kallsyms_sentinel` `clean`, and no `*_view_filtered` in `status.tamper`.
  - `integrity_kprobe_is_finding`: as root, write `p:trtest bpf_map_update_elem` to `/sys/kernel/tracing/kprobe_events` and `1` to `events/kprobes/trtest/enable`. Within 10 s, `watch_list` is `finding` and its detail contains `bpf_map_update_elem`, while `status.tamper` stays free of `*_view_filtered`. Disable and remove the probe in all cases (also on failure).
  - `integrity_filtered_views_tamper`: build `<tmp>/proc/kallsyms` from the guest's live `/proc/kallsyms` minus every line containing `hook`, an empty `<tmp>/sys/kernel/tracing/enabled_functions`, and `<tmp>/proc/sys/net/core/bpf_jit_enable` = `1`. Start with `--test-integrity-root <tmp>` and expect a coverage event whose tamper has both `symbol_view_filtered` and `trace_view_filtered`, with status `degraded`.
- [ ] **Step 2: Run on fedora.** `TRUEROOT_VM_TAG=hsi nix develop -c cargo xtask vmtest --distro fedora --scenario integrity_clean` (then each of the other two). Expected: 1 passed, 0 failed each.
- [ ] **Step 3: Add the failure-table rows and the limitations text, then run the xtask failure-table check.** Expected: row count +3, every new row tested.
- [ ] **Step 4: Commit.** `test(integrity): VM legs for clean, traced and filtered views`
- [ ] **Step 5: Push, open the PR, and run the full CI dispatch** (`gh workflow run ci --ref feat-hook-integrity`), so all four legs run the new scenarios.
