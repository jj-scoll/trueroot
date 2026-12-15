# Plan: web-runtime slice 5 (file_exec, exec.web-deny, docroot classes, name suffixes)

Design: `docs/superpowers/specs/2026-12-04-web-runtime-lineage-design.md` §7 item 5, §5.2, §5.3, §6 (S1, S2, K-W2 deny half, K-W3).

Binding rulings (owner, 2026-12-09): NAMED cap 512; D1, every `.web` rule audit only (the K-W2 deny half is proven in a VM test policy only); credential `.web` rules only for `cred.aws-sso` and `cred.cloud`; `[web] roots` default `/var/www/html`; auto-response off; S1 first, build only what works; no new kernel hook outside the design.

Branch `web-runtime-slice5` off origin/main 5905248. Local commits only.

## 0. Baseline
- debian12 and alma9 verifier counts (`verifier <hook>:` log lines) and `NAMED_A` map memory (`memlock` in the pinned map's fdinfo) on 5905248, before any kernel change.
- verify: numbers recorded in the report and `docs/spikes/verifier-counts.md`.

## 1. NAMED cap 512
- `trueroot_common::NAMED_MAX = 512`; `NAMED_A/B` use it; the userspace budget tests (`shipped_policy_fits_the_maps_with_many_homes`, `web_appcfg_globs_take_no_named_rows`) read it; an `ebpf_object` test pins the map's `max_entries` to it.
- verify: the `ebpf_object` test fails first (256 != 512), then passes; budget tests print the new largest home count; debian12 and alma9 verifier counts and memlock after.

## 2. S1 and the `file_exec` hook bit
- `hook_bit::FILE_EXEC = 1 << 13` (appended, so existing bits and records keep their values); `Hook::FileExec` (`file_exec`, version 2 only).
- Kernel: `policy_file_open` reads `FMODE_EXEC` (0x20) from `file.f_mode` as it reads `FMODE_WRITE`; an exec open counts as `file_open | file_exec`, a read open as `file_open` only, so a `file_exec`-only class never matches a read. The record reports `file_exec` when only that bit made the rule apply.
- Userspace: `class_hooks` shows `file_exec` on the `file_open` kernel hook (as `file_write`).
- verify: layout and policy unit tests fail first (13 hooks), then pass; VM scenario `web_exec_deny` on all five legs: the exec of a `file_exec`-class binary by `WEB_SPAWN` is a record with hook `file_exec`; a read of the same file is not; an untagged exec is not.

## 3. `exec.web-deny` and staged executables (audit)
- Shipped class `exec.web-deny`, `hooks = ["file_exec"]`, the design's tool list, as globs so an absent tool takes no `NAMED` row and no name slot; rule `exec.web-deny.spawn` (`WEB_SPAWN`, deny, audit).
- Shipped class `web.staged`: `/tmp/**`, `/var/tmp/**`, `/dev/shm/**`, `file_exec`; rule `web.staged.spawn` (`WEB_SPAWN`, deny, audit).
- verify: policy tests (shipped classes resolve, rules audit, read hooks not listed) fail first, then pass; `web_exec_deny`: `curl` (or the first present tool) from a worker's shell is `exec.web-deny.spawn` audit and runs; the sendmail stub is not matched; a binary copied to `/var/tmp` and run is `web.staged.spawn`; then the same scenario with a test policy that switches `exec.web-deny.spawn` to enforce and `enforce_enabled = true`: the exec fails with EACCES and the record is `denied`. Shipped policy never enforce.

## 4. Docroot classes
- Rule-level `hooks` (version 2): narrows a rule to some of its class's hooks (`RuleEntry.hooks` = class mask & rule mask; no kernel change). `check` refuses a hook the class does not list.
- `[web] uploads` (absolute, as roots) and the `@uploads/` prefix, because `DIR_WALK_DEPTH` stops a `@web/**` tree short of `wp-content/uploads/2026/12/`.
- Shipped `web.docroot` (`@web/**`) and `web.uploads` (`@uploads/**`), each `write` + `namespace` + `file_exec`; rules `.spawn` (`WEB_SPAWN`, every hook) and `.runtime` (`WEB_RUNTIME`, `namespace`, name suffix only, step 5). All audit.
- verify: model/check/compile tests fail first, then pass.

## 5. S2 and the name-suffix predicate
- Class `suffixes = [...]` (at most 16, each 1..=16 bytes, no `/` or NUL) and rule `suffix_only = true`. `RuleSet._pad` becomes `suffixed`, a mask of rule slots that apply only to a name ending in one of the class's suffixes. New per-set maps `SUFFIXES_A/B` (class id → `SuffixSet`), applied and diffed with the rest of the set.
- Kernel: in `consider`, only when the class's `RuleSet.suffixed != 0`, read the last 16 bytes of the name and compare them with the class's suffixes (right-aligned, masked, length-checked); `pick` skips a suffix-only slot when the name does not match.
- Reference evaluator: `evaluate_access` (hooks and name) beside `evaluate`.
- verify: unit tests (compile of suffixes, the mask, the evaluator, map apply) fail first, then pass; S2 verifier counts for `inode_create`, `inode_rename` and `file_open` on debian12 before and after, and on alma9.

## 6. K-W3
- `lt-webd` gains `GET /upload?path=` (the worker creates the file, PHP's `move_uploaded_file`).
- VM scenario `web_docroot` (debian12 + alma9), shipped policy with roots and uploads under the scratch dir: the runtime's upload of `uploads/2026/12/zz.php` and `uploads/.user.ini` are `web.uploads.runtime` records naming them, its upload of `a.jpg` is not; a shell's `cp` into the docroot is `web.docroot.spawn`; the php.ini drop through `sudo` is `persist.php.web` (slice 2); then the enforce half in a test policy: the `cp` and the ini drop are refused (EACCES) and recorded `denied`.

## 7. Docs and gates
- `docs/limitations.md` web section, `docs/spec.md`, `docs/spikes/verifier-counts.md`, the design status block.
- verify: `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace`, `cargo xtask failure-table-check`, `cargo xtask sigma-boundary-check`, each exit 0.

## Not in this slice
- The daemon-side content filter (ELF magic, `#!`) of design §5.3: the kernel suffix predicate replaces the name half; the content half is reported as an owner question.
- A runtime that execs a tool itself (PHP `proc_open` with an array, `pcntl_exec`) holds only `WEB_RUNTIME` at the open: reported, not changed.
