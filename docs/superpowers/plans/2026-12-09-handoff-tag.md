# Plan: the derived `HANDOFF` lineage tag (Phase 3 slice H)

Design: `docs/superpowers/specs/2026-12-09-handoff-tag-addendum.md` (below, "the addendum"), on top of `docs/superpowers/specs/2026-12-09-phase3-trust-handoff-design.md` ("Phase 3").

**Status: blocked.** The owner answered the addendum's §11 on 2026-12-10, taking every recommendation. Nothing here can start before:
- Phase 3 spikes S1–S3;
- Phase 3 slice 1 (`taint_bprm`, inode storage, the `[[consumer]]` table);
- slice 2 (durability) before H-K1's delayed variant.

**Preparatory slice (built ahead of the block).** The parts that need no taint program: task 1 in full; task 5's `origins()` arm (U6); task 6 (U4, U5, U8), with the canary's `HANDOFF` in a rule of its own (the addendum's status note). Still blocked, unchanged: tasks 0, 2, 3 and 4, task 5's `explain` join and coverage line, task 7, and task 8's verifier table.

Branch off origin/main at the time; local commits only. Every task writes its test first and records the failing output (the failure must be the intended assertion, not a missing symbol or fixture) before the change.

## 0. Baseline and spikes
- Verifier counts for `sched_process_exec` on debian12 and alma9 on the base commit (`verifier <hook>:` log lines).
- **H-S1 (fentry before LSM on `security_bprm_check`).** A throwaway test LSM program on `bprm_check_security` ORs a marker into `EXEC_SCRATCH[current_pid]`, and `on_exec` logs whether the marker arrived.
  - Run on all five T2 legs.
  - If any leg loses the marker, stop. Take the addendum §7 fallback (a separate `HANDOFF_SCRATCH` map) to the owner before continuing.
- verify: counts and the H-S1 result per leg recorded in `docs/spikes/verifier-counts.md` and the task report.

## 1. The bit and its constants (H1.1)
- `tags::HANDOFF = 128`, `ALL = 255`, and `main.rs`'s `ALL` assert.
- `Tag::Handoff` and `Tag::ALL: [Tag; 8]`.
- `ORPHAN_TRIGGER = ALL & !(WEB_RUNTIME | HANDOFF)` (question 4), HANDOFF added to `ORPHAN_TRACKED`, and HANDOFF added to `SELF_GUARDED` (question 5).
- `match_kind::HANDOFF = 8`, `MatchKind::Handoff`, and `drop_idx::HANDOFF_SCRATCH = 13`.
- Tests first: U1, U2 (addendum §9). To make U1 fail on the assertion, not on a missing symbol, add `HANDOFF` and `Tag::Handoff` with the test, leave `ALL = 127`, and see the assert fail. Then raise `ALL`.
- verify: `cargo test -p trueroot-common -p trueroot-events` shows U1/U2 red then green; `cargo build` of the eBPF crate passes with the new assert.

## 2. `ExecScratch.handoff` (H1.2)
- Add `handoff: u32, _pad: u32` (48 bytes). `on_bprm`'s round-0 literal sets `handoff: 0`. Update the layout test.
- Test first: U3.
- verify: U3 red (size 40), then green; `cargo xtask` layout and contract-map checks pass.

## 3. Consumer-table `handoff` column (H1.3)
- `[[consumer]] handoff = "never" | "unattended" | "always"`, default `never`, compiled into the consumer rule entry Phase 3 slice 3 defines. Until slice 3 lands, this goes into slice 1's hard-coded default table.
- The defaults of addendum §4.2: `handoff.hook.exec*` and `handoff.service.exec` → `always`; `handoff.exec.untagged` and `handoff.ide.exec` → `unattended`; read rules → `never`. `check` refuses a non-`never` value on an `open_read` rule.
- Test first: U7.
- verify: U7 red (unknown field), then green; `trueroot policy check` on the shipped policy passes.

## 4. Kernel: `taint_bprm` writes, `on_exec` commits (H1.4)
- `taint_bprm`: after rule evaluation, `mode = max(r.handoff)` over the exec rules whose handoff test hit. If it is nonzero, `EXEC_SCRATCH.get_ptr_mut(&current_pid())` and OR the mode in. `None` → `count_drop(HANDOFF_SCRATCH)`.
- `on_exec`:
  - Phase 1 copies `s.handoff` to `ExecVars.handoff`.
  - Phase 6 computes `want_unsafe` and `want_handoff` into `v` (volatile writes) and calls `ancestry()` from **one** site when either holds.
  - The `AGENT_UNSAFE_LAUNCH` and guard branches run only under `want_unsafe`. HANDOFF is added when `handoff == ALWAYS || (want_handoff && !anc.tty)`. When nothing else hit, set `v.kind = match_kind::HANDOFF`.
- verify:
  - debian12 and alma9 verifier counts before and after (H-S2). The added cost must be under 1 % [G target]; more than that means the walk is being verified twice, so fix the guard.
  - `objdump`/`bpftool prog dump xlated` shows a single inlined walk loop.
  - `cargo clippy --workspace -- -D warnings`.

## 5. Userspace: origins, explain, coverage (H1.5)
- `origins()`: `tags_added & HANDOFF` → `TagOrigin { Handoff, me, MatchKind::Handoff }` whatever `own_kind` is.
- `explain` joins the origin entity's `taint_use` (`access = exec`, same tgid and start) and renders consumer → file → writer.
- Coverage: `handoff: on | off (reason)`. `HANDOFF_SCRATCH` drops degrade it.
- Tests first: U6 and a coverage unit test for the `off` reason below T2.
- verify: U6 red (no origin), then green; `cargo test -p trueroot`.

## 6. Policy: `.handoff` rules, egress, canary, `check` gate (H1.6)
- In `policy.toml`, one `<class>.handoff` rule per class of addendum §4.5, each audit and copying its sibling's `except_openers`. Add `handoff-egress` (allow `loopback`, audit). Add `"HANDOFF"` to `audit.canary`.
- `check` refuses `mode = "enforce"` on any rule or egress entry naming HANDOFF (lifted in slice H3).
- Tests first: U4, U5, U8.
- verify: U4/U5/U8 red then green; the shipped-policy budget tests (`shipped_policy_fits_the_maps_with_many_homes`) still pass, with their printed numbers in the report.

## 7. VM scenarios (H1.7)
- New `crates/trueroot-vmtest/src/scenarios/handoff.rs` with H-K1 … H-K8, H-K10 and H-K11 (addendum §9). It reuses `lt-agent` and the `unattended_sh` pattern (`prevention.rs:1772-1789`); move the helper to a shared module rather than copying it.
- Write each scenario before task 4's kernel change lands, and record its red run on debian12:
  - H-K1, H-K4, H-K5, H-K6 and H-K8 fail for "no HANDOFF bit" or "no rule";
  - H-K2 and H-K3 pass from the start (they guard against over-tagging);
  - H-K11 passes and documents the gap.
- verify: all scenarios green on `T2_LEGS`; H-K10 green on `ubuntu2404-nolsm`. Paste the vmtest summary lines into the report.

## 8. Docs and gates (H1.8)
- `docs/limitations.md`, new "HANDOFF" entries:
  - the GUI and `ssh`-without-terminal false positives (P3, P4);
  - the interpreter-read gap (N1);
  - processes that predate the daemon;
  - the terminal-nobody-sits-at case, by reference to the `AGENT_UNSAFE_LAUNCH` entry.
- `docs/spec.md` §7: the tag list. `docs/spikes/verifier-counts.md`: the H-S2 table. The addendum: a status block.
- verify: `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo xtask failure-table-check`, `cargo xtask sigma-boundary-check`, each exit 0. Paste the output.

## Later slices (not in H1)
- **H2: the soak.** H-K9, 7 days on the desktop and the dogfood server with `.handoff` audit. Output: matches per class and per (consumer exe, class). It decides question 2 (attended launchers) and question 3 (interpreter reads).
- **H3: enforce, per class.** Each class goes enforce only after the soak and a `plan --since 7d` reading. Lift the `check` gate per class, not globally. Order: `cred.ssh`, `cred.cloud`, `cred.aws-sso`, then egress.
- **Sigma rule for unattended interpreter reads (question 3 (a)).** A Sigma rule over `taint_use` records whose consumer is an interpreter (`sh`, `bash`, `python3`, …) with no terminal in its ancestry. Ships with H1 or right after it, audit only.
- **H4 (only if H2 shows real cron payloads are mostly interpreter-run, question 3 (b)): unattended interpreter reads.** A per-task "exec'd unattended" bit set in phase 6 and read by `taint_fopen`. It needs its own design note.

## Self-review: how this plan could be wrong
- **H-S1 fails on some leg.** The scratch hand-off then breaks there, and the plan as written would ship a tag that is never set on that leg. Task 0 stops the plan on that result.
- **The widened guard in task 4 splits verifier paths.** The 1 % gate in task 4's verify catches it before merge.
- **Phase 3 slice 3 changes the consumer rule shape.** Task 3 assumes the `[[consumer]]` table of Phase 3 decision 2. If slice 3 lands differently, task 3 moves with it. The column's semantics (addendum §4.2) do not change.
- **Unchecked:** NixOS leg verifier numbers (not a Lima leg, as in earlier slices); kernels between 5.14 and 6.1 other than alma9's.
