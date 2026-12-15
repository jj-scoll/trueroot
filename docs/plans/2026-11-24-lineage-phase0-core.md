# trueroot Phase 0 (kill-tests) + Phase 1 (Core) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run the Phase-0 kill-tests and spikes, then build the Phase-1 core of `trueroot`. The core covers kernel lineage tagging, the frozen event and policy contracts, a tiered loader with pinned links and a watchdog, the local store, the CLI skeleton and the NixOS module. Out of the box it enforces nothing.

**Architecture:** A cargo workspace with two contract crates. `trueroot-common` holds the `#[repr(C)]` types shared by kernel and userspace. `trueroot-events` holds the ECS event types. aya-ebpf programs tag processes at exec, keep the tags in task storage (plus a tgid mirror), carry them across fork and exec, and emit events over a ring buffer. One static `trueroot` binary does the rest: it probes the tier, loads and pins programs, compiles a typed policy into double-buffered maps behind a selector, decodes events into SQLite and ECS JSON-lines, and serves the CLI. Kernel behaviour is proven only inside VMs.

**Tech Stack:** Rust edition 2024 (stable ≥ 1.95 for userspace, which is YARA-X's MSRV; a pinned nightly + `rust-src` + `bpf-linker` for `trueroot-ebpf`). aya 0.16.x with the matching aya-ebpf and aya-build. BPF-LSM, fentry, tp_btf, ringbuf. rusqlite (bundled), serde, serde_json, toml, uuid (v7), chrono, clap, tracing, crossbeam-channel, signal-hook. Lima for the distro VM matrix and nixosTest for NixOS. cargo-zigbuild for aarch64-musl. Tetragon v1.8.0 in Phase 0 only.

**Spec:** `linux-edr-research/docs/superpowers/specs/2026-11-24-agent-aware-linux-guard-design.md` (rev 2). Task 1 copies it to `docs/spec.md`. The research reports go to `docs/research/`, cited below as "report NN §x".

**Scope:** spec §8 Phase 0 and Phase 1 only. Phase-2 workstreams W1–W7 appear only in Appendix A.

**Schedule:** The Phase-0 tasks run in parallel. **K3 (Task 0.2) takes 7 days of wall time in the background while Phase 1 proceeds.** Its analysis lands after day 7 and feeds W1 only. Phase 1 is serial with one owner and does not wait for K3. Task 6 consumes the result of Task 0.1. Task 9 consumes the result of Task 0.3: if 0.3 fails, Task 9 builds on the tgid-map path.

**Builder's calls made in this plan** (open to objection):
- **VM tooling:** Lima runs the distro matrix: fedora, debian12, ubuntu2404-nolsm, ubuntu2404 (with the `lsm=` edit) and alma9. It is driven by `cargo xtask vmtest`, using Bombini's Lima-on-GitHub-Actions pattern with notice.
  - The NixOS leg is a nixosTest under `nix flake check`, because it doubles as the module test.
  - **AlmaLinux 9 stands in for RHEL 9.** It runs the same 5.14 kernel line and needs no subscription.
- **Tagging hooks** are the same at every tier that has BTF:
  - `fentry/security_bprm_check` records each binfmt round's file inode, so the first round is the shebang script;
  - `tp_btf/sched_process_exec` computes tags and reads argv from the new mm;
  - `tp_btf/sched_process_fork` handles inheritance.

  LSM programs are used only where a verdict is possible (`file_open`, T2).
- **Matching is by inode only.** Paths in events are informational (`bprm->filename`). `bpf_d_path` is not used in Phase 1.
- **Inode keys use the kernel's `s_dev`** (`major<<20 | minor`). Userspace derives it from `/proc/self/mountinfo` via `statx(STATX_MNT_ID)`, never from `st_dev`, because btrfs subvolumes report a different `st_dev`.
- **Atomic swap** uses double-buffered policy maps (A/B) behind a one-element `POLICY_SEL` array. Map-of-maps is not used.
- **The watchdog has two layers:**
  - in-kernel, every verdict checks heartbeat freshness and falls open after `heartbeat_timeout_s` (default 30);
  - out-of-process, `trueroot watchdog --once` runs from a systemd timer and unpins the links once the daemon is confirmed dead.
- **No async runtime.** The daemon uses std threads and crossbeam channels.
- **Config versus policy parsing:** the config tolerates unknown keys; the policy uses `deny_unknown_fields`, so a typo in a security policy fails `policy check`.

## Global Constraints

Copied verbatim from spec §3:

| # | Property | Concrete requirement |
|---|---|---|
| P1 | Can't hang or brick the host | No kernel module. **No verdict ever waits on userspace**: decisions are in-kernel map lookups. **fanotify permission events are never used**, because the kernel has no timeout for them (report 08). A boot-assessment hook drops to observe-only after N failed boots. Isolation and freeze always carry an in-kernel lease |
| P2 | Declared failure semantics | A published table covering agent crash, OOM, ring-buffer overflow, verifier rejection after a kernel update, corrupt policy, scanner-worker crash, quarantine of a killed holder, isolation-lease expiry and root tamper. For each: the resulting state and a test that proves it |
| P3 | Honest coverage | Periodic `coverage` events: attached hooks, tier, scan backlog, skipped-by-size files, uncovered credential stores. Never "degraded but green" |
| P4 | Explainable | Every deny, alert, kill or quarantine carries the rule id, object class, full lineage chain, reason and (for signatures) the rule source and licence. `trueroot explain <event-id>` |
| P5 | Plan before enforce | Every rule ships in `audit` first. `trueroot plan --since 7d` replays recorded events against a policy and lists exactly what *would* have been denied, killed or isolated |
| P6 | Local-first | Works with no network or backend. Sinks: an ECS JSON-lines file, the SQLite store, optional forwarding via Wazuh agent or Fluent Bit. No telemetry leaves the host by default |
| P7 | Overhead is measured | A reproducible benchmark harness (kernel build, `cargo build`, `npm ci`, pgbench, `nixos-rebuild switch`, cold Firefox start) runs in CI. No "lightweight" claim without its number |

- **Kernel floor:** enforcement minimum is 5.14 [verify per helper]. BTF/CO-RE only, no per-kernel builds. No kernel module.
- **Verdicts:** no fanotify permission events, ever. No verdict waits on userspace.
- **Binary:** one static binary for x86_64 and aarch64 (musl).
- **Licences:**
  - kernel programs carry the licence string `Dual MIT/GPL` [re-verify against `include/linux/license.h`]; userspace is MIT;
  - no AGPL or source-available content is compiled in, so `wazuh-detection-as-code/schema/wcs-fields.txt` stays out (cargo-deny enforces the crate side);
  - Bombini eBPF code is reimplemented, never copied. Copied Bombini userspace or CI keeps its Apache-2.0 notice in `NOTICE` and in the file header.
- **Local-first:** works with no network. No telemetry leaves the host by default, and the daemon opens no INET sockets.
- **Malware rules:** never download malware-rule archives into `/tmp` or a scratchpad, because ClamAV on-access watches `/tmp` and `/dev/shm`. Phase-0 spikes use self-written marker rules only.
- **Phase 1 enforces nothing by default (P5).** `CONFIG[ENFORCE_ENABLED]=0` and the policy mode defaults to `audit`. Only VM tests set `enforce_enabled = true`.
- **Toolchain:** Rust edition 2024, no Python in the product, eBPF via aya.

## Review Focus

1. **NixOS rebuild changes store-path exe inodes.** After `switch-to-configuration`, an agent launched from the new store path must still be tagged `AGENT`, without waiting for the 30 s re-resolve. Tests: Task 7 `refresh_after_replace_adds_new_inode_then_removes_old`; Task 16 `nixos_switch_refreshes_catalogue`.
2. **Ring-buffer overflow** must emit a coverage event with the exact dropped count, never lose events silently. Test: Task 11 `ringbuf_overflow_emits_coverage`.
3. **Corrupt policy file:** `policy check` exits 2 with a line number, `policy apply` changes nothing, and the old maps keep matching. Tests: Task 13 `corrupt_policy_keeps_old_maps`, `apply_failure_leaves_selector_unchanged`.
4. **Kernel without BTF, or with BPF-LSM built but inactive,** must report the right tier loudly: status line, WARN/ERROR log and coverage event. Tests: Task 5 table tests, `tier_ubuntu_nolsm_is_t1`.
5. **A process re-parented to init or a subreaper** gets `ORPHAN_OF(<tags it held>)`. Tests: Task 9 `orphan_reparent_to_init`, `orphan_reparent_to_subreaper`.

Spec-mandated cases outside the top five, also tested:
- setuid exec keeps tags (Task 9 `setuid_exec_keeps_tags`);
- links stay pinned across a kill (Task 13 `k1_denials_continue_after_sigkill`);
- a renamed agent copy is NOT tagged and the docs say so (Task 7 and Task 9 `renamed_agent_copy_not_tagged`).

---

## File structure (Phase 1 repo `~/src/trueroot`)

```
Cargo.toml  rust-toolchain.toml  deny.toml  flake.nix  LICENSE-MIT  NOTICE
crates/trueroot-common/src/lib.rs        #[repr(C)] contract (no_std; feature "user" = aya::Pod)
crates/trueroot-events/src/{lib,ecs,tag,id,coverage}.rs + tests/golden/*.json
crates/trueroot-policy/src/{lib,model,check,compile,eval}.rs
crates/trueroot-ebpf/src/{main,maps,lineage,exec,fork,exit,argv,policy,events}.rs
crates/trueroot/build.rs (aya-build)  src/{main,config,clock,probe,loader,heartbeat,watchdog,
    catalogue,task_storage,seed,decode,entity,sink,store,coverage,policy_maps,status}.rs
    src/cli/{status,coverage,explain,policy}.rs  assets/{catalogue.toml,policy.toml,config.toml}
crates/trueroot-vmtest/src/{main,ctx}.rs  src/scenarios/*.rs
xtask/src/{main,dist,vmtest,failure_table}.rs
vm/lima/{fedora,debian12,ubuntu2404,alma9}.yaml  vm/provision/ubuntu-enable-bpf-lsm.sh
nix/{package,module}.nix  nix/tests/vm.nix
docs/{spec.md,research/,spikes/,failure-table.md,limitations.md}
.github/workflows/ci.yml
```

---

## Phase 0: kill-tests and spikes (parallel; throwaway repo `~/src/lineage-spikes`)

Each task below is a **spike, so an exception to TDD is requested.** Each one writes `results/<id>.md` with the commands, raw numbers, verdict and the decision taken. Task 1 copies `results/` into `docs/spikes/`.

### Task 0.1: Tetragon rig and K1 (kill -9 with pinned links)

**Files:** Create `~/src/lineage-spikes/` (`git init`), `k1/policy.yaml`, `k1/run.sh`, `results/k1.md`

- [ ] **Step 1:** Run `nix shell nixpkgs#lima nixpkgs#qemu`, then `limactl start --name k1 template:fedora`. Expected: `limactl shell k1 uname -r` prints a 6.x or 7.x kernel.
- [ ] **Step 2:** In the VM, install the Tetragon v1.8.0 release tarball, recording its sha256 checked against the release page. Start it with `--keep-sensors-on-exit`.
- [ ] **Step 3:** Write `k1/policy.yaml` from report 07 §3: `lsmhooks: file_open`, `matchBinaries In [/usr/local/bin/k1-parent] followChildren: true` (a copy of bash), `matchArgs` path `Equal /var/k1/canary`, `matchActions: Override argError -1`. Check: `k1-parent -c 'cat /var/k1/canary'` gives `Operation not permitted`, while a plain `cat` succeeds.
- [ ] **Step 4:** Run `sudo kill -9 $(pgrep -x tetragon)`. Retry the denied `cat` every 5 s for 60 s, then record `sudo bpftool link list | grep -c lsm`.
- [ ] **Step 5:** Simulate the watchdog with `sudo rm -rf /sys/fs/bpf/tetragon`, retry within 1 s, and record `bpftool link list`. Control run: restart without `--keep-sensors-on-exit`, `kill -9`, retry.
- [ ] **Step 6: Verdict.**
  - **Pass:** denials continue for the full 60 s with the links listed; after the unpin, the `cat` succeeds within 1 s and no tetragon LSM links remain; in the control run, the `cat` succeeds immediately. **Decision:** the pinned links and watchdog-unpin design (spec §7) stand for Task 6.
  - **Fail, denials stop on kill:** Task 6 adds a separate pinned "warden" process (report 02 kill criterion).
  - **Fail, links survive unpinning:** Task 6's watchdog also runs `BPF_LINK_DETACH` on every link by id.
- [ ] **Step 7:** `git add k1 results/k1.md && git commit -m "spike(k1): pinned-link persistence and unpin on Tetragon"`

### Task 0.2: K3, a 7-day audit of credential opens and persistence writes by lineage (background)

**Files:** `k3/gen-policy.sh`, `k3/policies/{creds,persist}.yaml`, `k3/analyse.sh` (jq), `results/k3.md`. Raw data goes to `~/lineage-k3/` (mode 0700) and is **never committed**.

- [ ] **Step 1:** Install Tetragon on the desktop: nixpkgs `tetragon` if `nix search nixpkgs tetragon` finds it, otherwise the Task 0.1 tarball. Run `systemd-run --unit=k3-tetragon -p Restart=always tetragon --tracing-policy-dir ~/lineage-k3/policies --export-filename ~/lineage-k3/events.json --export-file-max-size-mb 100`.
- [ ] **Step 2:** `gen-policy.sh` writes `matchBinaries In … followChildren: true` over the current absolute paths of the agent CLIs (claude, codex, gemini, cursor-agent, aider, q; report 06) and the package managers (npm, pnpm, yarn, pip, uv, cargo, gem). It is **audit only** (`Post`, never `Override`). It tracks `file_open` on the spec §2 G3 and G4 path lists and records `f_mode`. Tetragon matches exact paths only (report 07 §3), so re-run the script after any agent update and log the update in `results/k3.md`.
- [ ] **Step 3, day 0:** Check that `jq -c 'select(.process_lsm)' ~/lineage-k3/events.json | head` shows at least one event, then commit the scripts. **Day 3:** the file is growing and `NRestarts` ≤ 3.
- [ ] **Step 4, day 7:** Stop the unit. `analyse.sh` emits distinct `(lineage root binary, object class, opener exe)` pairs with counts. The owner labels each pair legitimate or not.
- [ ] **Step 5: Verdict.** `results/k3.md` holds classes, counts and basenames only, never full credential paths.
  - **Pass:** ≤ ~30 legitimate pairs. W1 keeps the default profile, where AGENT, PKG_INSTALL and ORPHAN_OF are all subject to G3/G4.
  - **Fail:** > ~30 pairs. W1 narrows the default to install scripts (PKG_INSTALL, ORPHAN_OF), and AGENT stays audit-only.
  - Either way, the pairs seed W1's opener allowlists and path catalogues.
- [ ] **Step 6:** Copy `results/k3.md` into `~/src/trueroot/docs/spikes/` and commit with `docs(spikes): K3 7-day audit result`.

### Task 0.3: hand-declared TaskStorage on aya, inheritance across fork and exec, proven in VMs

**Files:** `taskstorage/` (aya-template layout): `taskstorage-ebpf/src/{main,task_storage}.rs`, `taskstorage/src/main.rs`, `results/taskstorage.md`

- [ ] **Step 1:** Declare a BTF-defined map in `.maps`: `type = BPF_MAP_TYPE_TASK_STORAGE` (29), `map_flags = BPF_F_NO_PREALLOC` (1), key `i32`, value `#[repr(C)] struct Tag { bits: u32, _pad: u32 }`. Use aya-ebpf's `btf_maps` module if the pinned release has it, otherwise the `.maps` pattern from aya PR #1485's diff (report 07 §5). Wrap `bpf_task_storage_get(map, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE=1)` in `unsafe fn get_or_create(task) -> Option<&mut Tag>`.
- [ ] **Step 2:** Four programs touch the map:
  - `tp_btf/sched_process_fork` copies the parent's bits to the child;
  - `fentry/security_bprm_check` sets bit 1 if the exe inode is in `MARKER`;
  - `tp_btf/sched_process_exec` writes `SEEN[pid] = bits`;
  - `lsm/file_open` counts tagged opens.
- [ ] **Step 3:** The driver puts the inode of `/usr/local/bin/marker-sh` (a copy of bash) into `MARKER`. It runs `marker-sh -c 'sh -c id; sudo -n id; /usr/local/bin/suid-id; python3 -c "import threading,os;t=threading.Thread(target=lambda:os.system(\"true\"));t.start();t.join()"'` plus an unrelated `sh -c id`, then prints `SEEN`. Run it on Lima `alma9` (5.14), `debian12` (6.1) and `fedora`.
- [ ] **Step 4: Verdict per kernel.**
  - **Pass:** the map is created; all four program types access it; `id`, the sudo'd `id`, the setuid `id` and the thread-spawned `true` have bit 1; the unrelated `sh` has 0.
  - Record which program types work on 5.14. This pins spec §5's "[version to pin]" for `task_storage_get`.
  - **All pass:** Task 9 uses task storage at T2, T1 and T0, plus the tgid mirror for cgroup programs.
  - **Only LSM works on 5.14:** task storage at T2, and the tgid map below T2 (spec §7).
  - **aya cannot create the map:** patch aya-obj via `[patch.crates-io]`, open the upstream PR (spec §12), and use the tgid map until it merges.
- [ ] **Step 5:** `git add taskstorage results/taskstorage.md && git commit -m "spike: hand-declared TASK_STORAGE on aya"`

### Task 0.4: YARA-X static musl build

**Files:** `yrx-static/{Cargo.toml,src/main.rs}`, `results/yrx-static.md`

- [ ] **Step 1:** Write a bin crate on `yara-x = "=1.24.0"`. It embeds one self-written rule, `rule spike_marker { strings: $a = "LINEAGE-SPIKE-MARKER-7f3a" condition: $a }`, scans argv[1] and prints the matches. **No downloaded rules.**
- [ ] **Step 2:** Build with `RUSTFLAGS='-C target-feature=+crt-static' cargo build --release --target x86_64-unknown-linux-musl` and `cargo zigbuild --release --target aarch64-unknown-linux-musl`.
- [ ] **Step 3:** Check:
  - `file` says "statically linked" (or "static-pie") and `ldd` says "not a dynamic executable";
  - `spike_marker` matches on the host and in Lima `debian12`, and the aarch64 binary matches under `qemu-aarch64`;
  - record the sizes and the scan time of a 240 MB file against a glibc build. Retry with mimalloc if musl is > 1.5× slower.
- [ ] **Step 4: Verdict.**
  - **Pass:** both targets are static, both match, and the scan time is ≤ 1.5× glibc (mimalloc allowed). W2's scanner worker becomes a mode of the single `trueroot` binary.
  - **Fail:** W2 ships `trueroot-scanner` as a second binary in the same package (spec §5).
- [ ] **Step 5:** `git add yrx-static results/yrx-static.md && git commit -m "spike: YARA-X static musl"`

### Task 0.5: verifier cost of an in-kernel DNS answer parser

**Files:** `dnsparse/` (aya): `dnsparse-ebpf/src/main.rs`, `dnsparse/src/{main,responder}.rs`, `results/dnsparse.md`

- [ ] **Step 1:** Write a `cgroup_skb/ingress` program for UDP source port 53. It uses `bpf_skb_load_bytes` and bounded `for` loops only, since `bpf_loop` is not available on 5.14. It parses the header, skips the question, and handles up to 16 answers, CNAME chains of ≥ 8 and compression pointers. It writes `LEARNED[(final_name_hash, ip)] = ts`.
- [ ] **Step 2:** A userspace responder serves an 8-CNAME chain followed by 16 A records, with compression, to a client in the same cgroup.
- [ ] **Step 3:** On Lima `alma9`, `debian12` and `fedora`, record: whether it loads; the verifier's `processed N insns` (aya log level 2); the load time; `run_time_ns/run_cnt` (with `kernel.bpf_stats_enabled=1`); and whether all 16 IPs are learned under the final name.
- [ ] **Step 4: Verdict** (K-NET-2, report 10 §1.4).
  - **Pass:** it loads and learns all 16 on 5.14. W4 uses in-kernel learning.
  - **Fail:** W4 learns host-wide from userspace (option C, report 10 §1.2), and egress stays audit-only.
- [ ] **Step 5:** `git add dnsparse results/dnsparse.md && git commit -m "spike: DNS parser verifier cost"`

### Task 0.6: argv at `bprm_check_security` (W1 launch-guard feasibility)

Spike; exception to TDD requested. Phase 1 reads argv at `sched_process_exec` from the new mm, which is fine for tagging. Denying a launch (G2) needs argv **before** exec commits, while the args still sit in `bprm->mm`, not in `current->mm`.

**Files:** `bprmargv/` (aya): `bprmargv-ebpf/src/main.rs`, `bprmargv/src/main.rs`, `results/bprmargv.md`

- [ ] **Step 1:** Write an `lsm/bprm_check_security` program, plus the `lsm/bprm_creds_from_file` variant, that tries, in order:
  - (a) reading the arg pages via `bpf_probe_read_kernel` from `bprm->p` and `bprm->vma`/`bprm->mm` (CO-RE; `bpf_copy_from_user_task` on 6.x if available);
  - (b) `bprm->filename` plus `bprm->argc` only.

  On a match of `--dangerously-skip-permissions` in argv[1..8], it returns `-EPERM`.
- [ ] **Step 2:** On Lima `alma9` (5.14), `debian12` (6.1) and `fedora` (latest), record which method loads and passes the verifier, whether it reads argv correctly for 1, 8 and 64 args and for one arg longer than a page, and the per-exec `run_time_ns`.
- [ ] **Step 3: Verdict.**
  - **Pass:** (a) works on 5.14. W1 G2 denies in-kernel at `bprm_check`.
  - **Partial:** (a) works only on newer kernels. G2 enforces there and is audit-only below; the tier table says so.
  - **Fail:** G2 becomes "kill at `sched_process_exec` before the first userspace instruction" (the new image has not run yet). W1 documents that it is a kill, not a deny, in P4 terms.
- [ ] **Step 4:** `git add bprmargv results/bprmargv.md && git commit -m "spike: argv at bprm_check_security"`

---

## Phase 1: Core (serial, one owner; freezes the contracts)

Unit tests run with `cargo test -p <crate>`. Kernel tests are scenarios in `trueroot-vmtest`, run with `cargo xtask vmtest --distro <d|all> --scenario <name|all>`. `all` means all five Lima legs: fedora, debian12, ubuntu2404, ubuntu2404-nolsm and alma9. A scenario that needs BPF-LSM declares `distros: T2_LEGS`, so it is skipped on ubuntu2404-nolsm (T1); tagging scenarios run everywhere. Each scenario prints `ok <name>` or `FAIL <name>: <why>`. A run ends with `vmtest <distro>: N passed, 0 failed`. The NixOS leg (`nix flake check`) joins from Task 16 onward.

### Task 1: repo, workspace, licences, docs, dev shell

**Files:**
- Create: `~/src/trueroot/{Cargo.toml,rust-toolchain.toml,deny.toml,LICENSE-MIT,NOTICE,flake.nix,.gitignore}`
- Create: `crates/{trueroot-common,trueroot-events,trueroot-policy,trueroot-ebpf,trueroot,trueroot-vmtest}/`, `xtask/`, each with a minimal `Cargo.toml` and `src/`
- Create: `docs/spec.md`, `docs/research/` (copy of `linux-edr-research/agent-reports/`), `docs/spikes/` (copy of `lineage-spikes/results/`)
- Create: `.github/workflows/ci.yml` (job `check`: fmt, clippy `-D warnings`, test, `cargo deny check licenses`)
- Test: `crates/trueroot/tests/ebpf_object.rs`

**Interfaces:**
- Produces:
  - workspace `edition = "2024"`, `resolver = "3"`;
  - `trueroot/build.rs` uses `aya_build` to compile `trueroot-ebpf`, and the object is embedded with `aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/trueroot"))` as `pub static EBPF_OBJ: &[u8]` in `trueroot::ebpf_obj`;
  - the devShell provides stable Rust, the pinned nightly with `rust-src`, `bpf-linker`, `cargo-zigbuild`, `cargo-deny`, `lima` and `qemu`.

- [ ] **Step 1:** `git init ~/src/trueroot`. Copy the spec, the reports and the spike results. Write the workspace and the six crate stubs. In `trueroot-ebpf/src/main.rs`, write `#[unsafe(no_mangle)] #[unsafe(link_section = "license")] pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";`.
- [ ] **Step 2: Write the failing test** `license_section_is_dual_mit_gpl`. Parse `EBPF_OBJ` with the `object` crate and `assert_eq!(section("license"), b"Dual MIT/GPL\0")`.
- [ ] **Step 3:** Run `nix develop -c cargo test -p trueroot --test ebpf_object`. Expected: FAIL, because the license section is missing until build.rs embeds the object.
- [ ] **Step 4:** Wire up `build.rs` and `ebpf_obj`. In `deny.toml`, allow MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0 and Zlib; deny everything else, including AGPL, GPL, SSPL, BUSL and Elastic-2.0.
- [ ] **Step 5:** Verify the licence string against `include/linux/license.h` on torvalds/master: run `gh api repos/torvalds/linux/contents/include/linux/license.h -H 'Accept: application/vnd.github.raw' | rg -n 'Dual MIT/GPL'`. Expected: one hit inside `license_is_gpl_compatible`. Record the result in `docs/spikes/license.md`.
- [ ] **Step 6:** Run `nix develop -c cargo test --workspace && cargo deny check licenses`. Expected: PASS and `licenses ok`.
- [ ] **Step 7:** `git add -A && git commit -m "chore: bootstrap trueroot workspace, licences, docs, dev shell"`

### Task 2: `trueroot-common`, the kernel/userspace contract

**Files:** Create `crates/trueroot-common/src/lib.rs`. Test: `crates/trueroot-common/tests/layout.rs`.

**Interfaces** (Produces; every struct is `#[repr(C)]`, `Copy`, with explicit `_pad`, and implements `aya::Pod` under feature `user`):
```rust
pub mod tags { pub const AGENT: u32 = 1; pub const PKG_INSTALL: u32 = 2; pub const AGENT_UNSAFE_LAUNCH: u32 = 4;
               pub const ORPHAN_OF: u32 = 8; pub const PKG_MANAGER: u32 = 16; pub const ALL: u32 = 31; }
pub struct SessionRef { pub root_tgid: u32, pub _pad: u32, pub root_start_ns: u64 }            // 16
pub struct TaskLineage { pub tags: u32, pub orphan_of: u32, pub child_tags: u32, pub parent_tgid_at_fork: u32,
                         pub agent_session: SessionRef, pub pkg_session: SessionRef }          // 48
pub struct InodeKey { pub dev: u64 /* kernel s_dev: major<<20|minor */, pub ino: u64 }        // 16
pub struct CatalogueEntry { pub id: u32, pub self_tags: u32, pub child_tags: u32, pub interp_class: u32 }
pub struct ArgKey { pub interp_class: u32, pub _pad: u32, pub value: [u8; 128] }
pub struct FlagKey { pub catalogue_id: u32, pub _pad: u32, pub value: [u8; 32] }
pub struct ExecScratch { pub first: InodeKey, pub last: InodeKey, pub rounds: u32, pub _pad: u32 }
pub struct EventHeader { pub kind: u16, pub version: u16, pub len: u32, pub ts_boot_ns: u64, pub tgid: u32, pub pid: u32,
                         pub ppid: u32, pub uid: u32, pub euid: u32, pub _pad: u32, pub start_ns: u64,
                         pub lineage: TaskLineage }                                            // 96
pub struct RawExec { pub hdr: EventHeader, pub exe: InodeKey, pub script: InodeKey, pub tags_added: u32,
                     pub match_kind: u32, pub catalogue_id: u32, pub argc: u32,
                     pub path: [u8; 256], pub script_path: [u8; 256], pub args: [u8; 512] }  // 1168
pub struct RawExit { pub hdr: EventHeader, pub exit_code: i32, pub _pad: u32 }
pub struct RawPolicyMatch { pub hdr: EventHeader, pub rule_idx: u32, pub class_id: u32, pub action: u32, pub mode: u32,
                            pub effective: u32 /* 0 audit, 1 denied, 2 audit-because-stale-heartbeat */, pub _pad: u32,
                            pub opener: InodeKey, pub object: InodeKey, pub path: [u8; 256] }
pub struct RuleEntry { pub rule_idx: u32, pub tag_mask: u32, pub action: u32 /* 1 deny, 2 allow */,
                       pub mode: u32 /* 0 audit, 1 enforce */, pub opener_set: u32 /* 0 = none */, pub _pad: u32 }
pub const MAX_RULES_PER_CLASS: usize = 8;
pub struct RuleSet { pub n: u32, pub _pad: u32, pub rules: [RuleEntry; MAX_RULES_PER_CLASS] }
pub struct OpenerKey { pub set: u32, pub _pad: u32, pub exe: InodeKey }
pub const KIND_EXEC: u16 = 1; pub const KIND_EXIT: u16 = 2; pub const KIND_POLICY_MATCH: u16 = 3; pub const RAW_VERSION: u16 = 1;
// shorthand below: each module holds `pub const NAME: u32 = value;`
pub mod match_kind { NONE=0, EXE=1, SCRIPT=2, ARGV=3, CHILD_TAGS=4, SEED=5, BASENAME=6 }
pub mod interp { NONE=0, NODE=1 /* node,bun,deno */, PYTHON=2, NPX=3 /* npx,bunx */, PNPM=4 }
pub mod config_idx { HEARTBEAT_TIMEOUT_NS=0, ENFORCE_ENABLED=1, POLICY_GEN=2, LEN=8 }
pub mod drop_idx { EXEC=0, EXIT=1, POLICY_MATCH=2, SCRATCH_MISS=3, TGID_MAP_FULL=4, LEN=8 }
pub mod maps { TASK_LINEAGE, LINEAGE_BY_TGID, EXEC_SCRATCH, CATALOGUE_INODE, CATALOGUE_ARGV, UNSAFE_FLAGS, EVENTS,
               DROPS, HEARTBEAT, CONFIG, POLICY_SEL, OBJ_CLASS_A, OBJ_CLASS_B, RULES_A, RULES_B,
               OPENERS_A, OPENERS_B }   // &str consts equal to the map symbol names
```

- [ ] **Step 1: Write the failing tests** in `layout.rs`:
  - `tag_bits_are_distinct_powers_of_two_and_or_to_all`;
  - `layouts_are_pinned`: assert `size_of` equals 16, 48, 16, 96 and 1168 for `SessionRef`, `TaskLineage`, `InodeKey`, `EventHeader` and `RawExec`, and `align_of::<EventHeader>() == 8`;
  - `rule_set_fits_hash_value_limit`: `size_of::<RuleSet>() <= 4096`.
- [ ] **Step 2:** Run `cargo test -p trueroot-common`. Expected: FAIL, unresolved names.
- [ ] **Step 3:** Implement the types as listed above.
- [ ] **Step 4:** Run `cargo test -p trueroot-common` and `cargo build -p trueroot` (the eBPF crate must compile against it). Expected: PASS.
- [ ] **Step 5:** `git commit -am "feat(common): repr(C) kernel/userspace contract"`

### Task 3: `trueroot-events`, the frozen ECS event contract

**Files:** Create `crates/trueroot-events/src/{lib,ecs,tag,id,coverage}.rs` and `tests/golden/{process_exec,process_exit,policy_match,coverage}.json`. Test: `crates/trueroot-events/tests/contract.rs`.

**Interfaces:**
- Consumes: `trueroot_common::tags`.
- Produces:
  - `SCHEMA_VERSION: u32 = 1`;
  - `ECS_VERSION: &str`: the latest elastic/ecs release tag at implementation time, recorded here;
  - `Tag { Agent, PkgInstall, AgentUnsafeLaunch, OrphanOf, PkgManager }`, serialised SCREAMING_SNAKE, with `fn bit(self) -> u32` and `fn from_bits(u32) -> Vec<Tag>`;
  - `Mode { Audit, Enforce }`;
  - `EventId(uuid::Uuid)` (v7) with `new_at(DateTime<Utc>)`, `day() -> NaiveDate` and `FromStr`;
  - `EntityId(String)`, formatted `"{boot_id[..8]}-{pid}-{start_ns}"`, with `EntityId::new(boot_id: &str, pid: u32, start_ns: u64)`;
  - `MatchKind { Exe, Script, Argv, ChildTags, Seed, Basename }`;
  - `TagOrigin { tag: Tag, entity: EntityId, match_kind: MatchKind, catalogue_id: Option<String> }`;
  - `Event`: the ECS-shaped serde struct:
    - `@timestamp`, `ecs.version`;
    - `event.{id, kind ("event"|"alert"|"state"), category[], type[], action, outcome}`;
    - `process.{entity_id, pid, executable, args[], parent.{entity_id, pid}}`;
    - `user.{id, effective.id}`;
    - `file.{path, inode, device}`;
    - `rule.{id, name, ruleset, license}`;
    - `lineage.{schema_version, tags[], orphan_of[], agent_session, chain[] (root→self), tag_origin[], object_class, mode, effective, reason, tier, coverage}`;
  - constructors `Event::process_exec(..)`, `process_exit(..)`, `policy_match(..)` and `coverage(Coverage)`;
  - `Coverage`, defined in Task 11 and reserved here as a struct with every field `Option`.

  Absent means "not applicable", never zero, so W2's `scan_backlog` and `skipped_by_size` are reserved `Option<u64>` fields.

- [ ] **Step 1: Write the failing tests:**
  - `golden_<kind>_byte_exact` for the 4 kinds: a fixed Event → `serde_json::to_string_pretty` equals the golden file;
  - `golden_roundtrip`: golden → Event → golden;
  - `ecs_core_fields_present`: the `@timestamp`, `ecs.version`, `event.id`, `event.kind`, `event.category`, `event.type` and `event.action` pointers are non-null;
  - `tag_bits_match_common`: `Tag::Agent.bit() == trueroot_common::tags::AGENT`, and so on, plus `Tag::from_bits(3) == vec![Agent, PkgInstall]`;
  - `event_id_v7_day`: `EventId::new_at(2026-11-24T23:59:59Z).day() == 2026-11-24`;
  - `golden_schema_version_matches_const`: every golden has `lineage.schema_version == SCHEMA_VERSION`. A golden diff therefore forces a version bump.
- [ ] **Step 2:** Run `cargo test -p trueroot-events`. Expected: FAIL.
- [ ] **Step 3:** Implement. Policy-match mapping:
  - `event.kind="alert"`;
  - `event.type=["denied"]` when `effective=denied`, otherwise `["info"]`;
  - `event.outcome="failure"` when denied, `"success"` when audited.
- [ ] **Step 4:** Run `cargo test -p trueroot-events`. Expected: PASS.
- [ ] **Step 5:** `git commit -am "feat(events): ECS event contract v1 with golden files"`

### Task 4: static dist and the Lima VM harness

**Files:**
- Create: `xtask/src/{main,dist,vmtest}.rs`, `vm/lima/{fedora,debian12,ubuntu2404,alma9}.yaml` (image URLs and digests pinned), `vm/provision/ubuntu-enable-bpf-lsm.sh`
- Create: `crates/trueroot-vmtest/src/{main,ctx}.rs`, `src/scenarios/{mod,smoke}.rs`
- Modify: `.github/workflows/ci.yml` (jobs `dist` and `vm`, matrix over the 5 Lima legs), `NOTICE` (Bombini CI pattern, Apache-2.0)

**Interfaces** (Produces):
- `cargo xtask dist [--target x86_64-unknown-linux-musl|aarch64-unknown-linux-musl]` writes `target/<t>/release/{trueroot,trueroot-vmtest}`.
- `cargo xtask vmtest --distro <fedora|debian12|ubuntu2404|ubuntu2404-nolsm|alma9|all> [--scenario <name|all>]` starts `trueroot-<distro>` if needed, copies both binaries to `/usr/local/bin`, runs `sudo trueroot-vmtest run <scenario> --distro <d>` and propagates the exit code.
- `pub struct Scenario { pub name: &'static str, pub distros: &'static [&'static str] /* empty = every leg; T2_LEGS = every leg except ubuntu2404-nolsm */, pub run: fn(&Ctx) -> anyhow::Result<()> }`, with `pub fn all() -> Vec<Scenario>`.
- `Ctx` methods:
  - `start_daemon(&self, cfg: &str /* TOML */) -> DaemonGuard`;
  - `DaemonGuard::{sigkill(), pid()}`;
  - `wait_event(&self, pred: impl Fn(&Event) -> bool, timeout: Duration) -> anyhow::Result<Event>`, which tails the ECS JSON-lines;
  - `events_matching(&self, pred) -> Vec<Event>`;
  - `trueroot_cli(&self, args: &[&str]) -> Output`;
  - `install_test_catalogue(&self, toml: &str)`;
  - `trueroot_prog_count(&self) -> usize`, which counts loaded programs named `trueroot_*` via `aya::programs::loaded_programs()`.

- [ ] **Step 1:** Write the `smoke` scenario: assert `/sys/kernel/btf/vmlinux` exists and print `uname -r`. Write the ubuntu provision script, which:
  - reads `/sys/kernel/security/lsm`;
  - writes `/etc/default/grub.d/99-trueroot-lsm.cfg` with `GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT lsm=<current>,bpf"`;
  - runs `update-grub` and `reboot`.
- [ ] **Step 2:** Run `cargo xtask dist --target x86_64-unknown-linux-musl && file target/x86_64-unknown-linux-musl/release/trueroot`. Expected: "statically linked" or "static-pie linked". Repeat for aarch64 with `file`.
- [ ] **Step 3:** Run `cargo xtask vmtest --distro all --scenario smoke`. Expected: `ok smoke` and `vmtest <d>: 1 passed, 0 failed` for each leg. On ubuntu2404, `cat /sys/kernel/security/lsm` ends in `,bpf`; on ubuntu2404-nolsm it does not.
- [ ] **Step 4:** `git commit -am "build: static dist and Lima vmtest harness"`

### Task 5: capability probe and tier selection

**Files:** Create `crates/trueroot/src/probe.rs`. Test: `crates/trueroot/tests/probe.rs` (fake sysfs trees in tempdirs).

**Interfaces** (Produces):
```rust
pub struct ProbeEnv { pub root: PathBuf }   // "/" in prod
pub struct ProbeResult { pub kernel: (u32,u32,u32), pub btf: bool, pub lsm_list: Vec<String>, pub bpf_lsm_built: bool,
                         pub cgroup2: bool, pub lockdown: Option<String>, pub privileged: bool, pub kernel_release: String }
pub fn read_facts(env: &ProbeEnv) -> ProbeResult   // bpf_lsm_built: aya_obj::btf::Btf has FUNC bpf_lsm_bprm_check_security
pub enum Tier { T2, T1, T0, Tx }
pub struct TierDecision { pub tier: Tier, pub reasons: Vec<String> }
pub fn select_tier(p: &ProbeResult) -> TierDecision
pub fn kernel_changed(last: Option<&str>, now: &str) -> bool   // last release in /var/lib/trueroot/last-probe.json
pub fn status_line(d: &TierDecision) -> String
```
On a kernel change, `select_tier` runs fresh and the reasons gain `"kernel changed <old> → <new>; re-probed"` (spec §7: re-probe after a kernel change).
Rules, applied in order:
- **Tx:** `!btf` (reason must contain "prevention unavailable"), or kernel < 5.8 ("no ring buffer"), or `!privileged`.
- **T2:** `"bpf" ∈ lsm_list` and kernel ≥ 5.14.
- **T1:** `bpf_lsm_built` and BPF-LSM not active (reason contains `lsm=`, the current list and "reboot"), or BPF-LSM active below 5.14 (reason "below enforcement floor 5.14").
- **T0:** otherwise.

- [ ] **Step 1: Write the failing tests:**
  - `t2_when_bpf_in_lsm_and_btf`;
  - `t1_when_built_not_active_mentions_lsm_edit`;
  - `t1_when_active_below_floor`;
  - `t0_without_bpf_lsm`;
  - `tx_without_btf_says_prevention_unavailable`;
  - `tx_below_5_8`;
  - `read_facts_parses_lsm_list_and_release` (fake `sys/kernel/security/lsm` = `"lockdown,capability,landlock,yama,bpf"`, `proc/sys/kernel/osrelease` = `"5.14.0-503.el9.x86_64"` → `(5,14,0)`);
  - `kernel_changed_detects_new_release`;
  - `status_line_is_loud_below_t2`: `probe::status_line(&TierDecision{T1,..})` starts with `"tier: T1 — DEGRADED"`; for Tx it starts with `"tier: Tx — PREVENTION UNAVAILABLE"`.
- [ ] **Step 2:** Run `cargo test -p trueroot --test probe`. Expected: FAIL.
- [ ] **Step 3:** Implement the module and `status_line(&TierDecision) -> String`. At daemon start, log WARN when the tier is below T2 and ERROR at Tx.
- [ ] **Step 4: VM scenarios.** These read `run_dir/status.json`, which Task 6 writes, so they run in Task 6 Step 5:
  - `tier_ubuntu_nolsm_is_t1` (ubuntu2404-nolsm): `.tier == "T1"` and some reason contains `lsm=`;
  - `tier_t2_on_lsm_distros` (the other legs): `.tier == "T2"`.
- [ ] **Step 5:** Run `cargo test -p trueroot --test probe`. Expected: PASS. Then `git commit -am "feat(probe): capability probe and loud tier selection"`.

### Task 6: loader, bpffs pinning, heartbeat, watchdog

**Files:**
- Create: `crates/trueroot/src/{loader,heartbeat,watchdog,config,clock,status}.rs`, `crates/trueroot-ebpf/src/maps.rs`, a `test_verifier_reject` program (unbounded loop; loaded only under `--test-reject-program`), `crates/trueroot-vmtest/src/scenarios/loader.rs`
- Test: `crates/trueroot/tests/watchdog.rs`

**Interfaces:**
- Consumes: `probe::{Tier, TierDecision}` and `trueroot_common::{maps, config_idx}`.
- Produces:
  - `Config` (serde, unknown keys ignored), with defaults:
    - `heartbeat_timeout_s = 30`, `coverage_interval_s = 60`;
    - `ringbuf_bytes = 8 MiB`, `retention_days = 30`, `store_max_bytes = 2 GiB`;
    - `state_dir = "/var/lib/trueroot"`, `ecs_dir = "/var/log/trueroot/ecs"`, `run_dir = "/run/trueroot"`;
    - `enforce_enabled = false`.
  - `PinLayout { root: PathBuf /* /sys/fs/bpf/trueroot */ }`, with `maps()` and `links()`.
  - `load_and_attach(tier: Tier, cfg: &Config, pins: &PinLayout) -> Result<Loaded, LoadError>`. Program groups:
    - `core` is required, and failure means Tx;
    - `lsm` is T2 only. If it fails, run as T1 with the reason `"verifier rejected <prog>"`.
  - `LoadError::Verifier { program: String, log_tail: String }`.
  - `adopt_or_replace(pins: &PinLayout, new: &mut Loaded) -> io::Result<()>`: pin the new links to `links.new`, rename `links` → `links.old` and `links.new` → `links`, then remove `links.old`. Maps are reused via `map_pin_path`; if a pin's definition is incompatible, the daemon creates fresh maps and emits coverage `trueroot_state_reset`.
  - `Heartbeat::beat(&self)` writes `CLOCK_BOOTTIME` ns into `HEARTBEAT[0]` every 1 s.
  - Kernel side: `fn enforcing() -> bool { CONFIG[ENFORCE_ENABLED]==1 && bpf_ktime_get_boot_ns() - HEARTBEAT[0] <= CONFIG[HEARTBEAT_TIMEOUT_NS] }`.
  - `watchdog::decide(heartbeat_age: Duration, timeout: Duration, daemon_alive: bool, second_read_stale: bool) -> WatchdogAction { Nothing, Unpin }`.
  - `watchdog::run_once(cfg) -> WatchdogAction`. It decides liveness by `pidfd_open` on `run_dir/trueroot.pid`. On Unpin it removes `links/` and logs at ERR: `"trueroot watchdog: daemon dead for {N}s; links unpinned; host UNPROTECTED (fail open)"`.
  - A single-instance `flock` on `run_dir/lock` (Bombini pattern, with notice).
  - `StatusFile`: `run_dir/status.json`, rewritten every heartbeat with `{pid, tier, reasons, heartbeat_ns, hooks_attached, hooks_failed, drops:{exec,exit,policy_match,scratch_miss,tgid_map_full}, catalogue:{entries,unmatchable}, policy:{generation,last_error}}`. Later tasks fill in drops, catalogue and policy; the CLI (Task 14) only renders this file.

- [ ] **Step 1: Write the failing unit tests:**
  - `watchdog_unpins_only_when_stale_twice_and_dead` (table: `(40s,30s,false,true)→Unpin`, `(40s,30s,true,true)→Nothing`, `(40s,30s,false,false)→Nothing`, `(5s,30s,false,true)→Nothing`);
  - `config_tolerates_unknown_keys`;
  - `config_defaults`.
- [ ] **Step 2: Write the VM scenarios** in `loader.rs`:
  - `pins_exist_after_start`: `/sys/fs/bpf/trueroot/{links,maps}` are non-empty;
  - `links_survive_sigkill`: `sigkill()` → `trueroot_prog_count() > 0` for 10 s;
  - `watchdog_unpins_after_crash`: config timeout 5 s, `sigkill()`, wait 8 s, `trueroot watchdog --once` → `trueroot_prog_count() == 0`;
  - `watchdog_spares_live_daemon`: `trueroot watchdog --once` while running → count unchanged;
  - `restart_adopts_links_without_gap`: a sampler counts programs every 10 ms during `systemctl restart`-equivalent (start a second daemon after SIGTERM) and never sees 0;
  - `verifier_reject_degrades_tier`: `--test-reject-program file_open` → `status.json.tier == "T1"`, and the reasons contain `verifier rejected`.
- [ ] **Step 3:** Run `cargo test -p trueroot --test watchdog && cargo xtask vmtest --distro fedora --scenario all`. Expected: FAIL.
- [ ] **Step 4:** Implement the loader, the pinning, heartbeat, watchdog, status file and the `trueroot daemon` / `trueroot watchdog --once` subcommands (a clap skeleton in `main.rs`). Implement the eBPF `maps.rs` with every map named in `trueroot_common::maps`; at this stage only `HEARTBEAT` and `CONFIG` are used.
- [ ] **Step 5:** Run `cargo test -p trueroot && cargo xtask vmtest --distro all --scenario all`. Expected: all `ok`, including Task 5's tier scenarios on their legs.
- [ ] **Step 6:** `git commit -am "feat(loader): pinned links, heartbeat, two-layer watchdog"`

### Task 7: catalogue (userspace)

**Files:** Create `crates/trueroot/src/catalogue.rs`, `crates/trueroot/assets/catalogue.toml`, `docs/limitations.md`. Test: `crates/trueroot/tests/catalogue.rs`.

**Interfaces:**
- Consumes: `trueroot_common::{InodeKey, CatalogueEntry, ArgKey, FlagKey, interp, tags}`.
- Produces:
  - `CatalogueFile`: TOML, `deny_unknown_fields`, made of:
    - `[[entry]] { id, tags (self), child_tags, exe: [names], scripts: [paths], argv: [{interp, value}], unsafe_flags: [..] }`;
    - `[[interpreter]] { class: "node"|"python"|"npx"|"pnpm", exe: [names] }`;
    - `search_paths` (default `/run/current-system/sw/bin`, `/etc/profiles/per-user/*/bin`, `/home/*/.local/bin`, `/home/*/.npm-global/bin`, `/home/*/.nix-profile/bin`, `/home/*/.bun/bin`, `/usr/local/bin`, `/usr/bin`).
  - `resolve(file: &CatalogueFile) -> ResolvedCatalogue { inode: BTreeMap<InodeKey,(CatalogueEntry,PathBuf)>, argv: BTreeMap<ArgKey,CatalogueEntry>, flags: BTreeSet<FlagKey>, unmatchable: Vec<String> }`. It canonicalises symlinks. Argv values over 127 bytes go to `unmatchable`.
  - `kernel_dev_for(path: &Path) -> io::Result<u64>`: `statx(STATX_MNT_ID)` → `parse_mountinfo_dev(&str, mnt_id) -> Option<(u32,u32)>` → `(maj<<20)|min`.
  - `diff(old: &ResolvedCatalogue, new: &ResolvedCatalogue) -> CatalogueDiff { add, remove }`.
  - `apply_diff(maps, &CatalogueDiff)` adds everything before it removes anything.
  - `argv_token(class: u32, argv: &[&[u8]]) -> Option<Vec<u8>>`: the userspace reference for the kernel matcher in Task 9. It:
    - scans `argv[1..=4]`;
    - skips tokens that start with `-`;
    - maps python `-m X` to `X`;
    - for deno, skips `run`;
    - for pnpm, requires `dlx` and takes the next token;
    - strips an npm `@version` suffix (cut at the second `@` when the token starts with `@`, else at the first).
  - Re-resolution happens on start, on SIGHUP and every 30 s.

  The shipped catalogue seeds:
  - AGENT: claude, codex, gemini, cursor-agent, aider and q (report 06), with the npx/pnpm package names, the python modules and `unsafe_flags = ["--dangerously-skip-permissions","--yolo","--trust-all-tools","--no-interactive"]`;
  - `child_tags = PKG_INSTALL` for npm, pnpm, yarn, pip, uv and gem, **gated** by an optional entry field `child_tags_when: [subcommands]`. The gate matches the first non-flag token in `argv[1..=3]`: `install|i|ci|add` for npm/pnpm/yarn, `install` for pip/gem, `sync|add|pip` for uv. An empty gate means always. `npm test`, `npm run` and `cargo run` must stay untagged, so a developer's own program keeps its credentials under W1;
  - cargo itself carries no `child_tags`. Instead, a `basename` match kind tags any exec whose `bprm->file` dentry name is exactly `build-script-build` with `PKG_INSTALL`. These are dependency build scripts, which cargo generates fresh per build, so the inode catalogue can't hold them;
  - PKG_MANAGER: dpkg, rpm, pacman, apk, nix-daemon and switch-to-configuration.

- [ ] **Step 1: Write the failing tests:**
  - `parse_mountinfo_dev_uses_field_3` (`"36 35 0:31 / / rw,relatime - btrfs /dev/vda3 rw"`, id 36 → `(0,31)`);
  - `kernel_dev_encoding_is_major_shl_20` (`(8,3)` → `0x800003`);
  - `refresh_after_replace_adds_new_inode_then_removes_old`: tempdir exe, resolve, write a new file and `rename` it over the old one, resolve → `diff.add` holds only the new inode and `diff.remove` holds only the old one;
  - `symlink_resolves_to_target_inode`;
  - `renamed_copy_is_not_in_catalogue`: copying the exe to `other-name` outside the catalogue paths leaves its inode out of `resolved.inode`;
  - `argv_token_cases`: `[node, /opt/a/cli.js] → /opt/a/cli.js`; `[python3, -m, aider] → aider`; `[npx, -y, @anthropic-ai/claude-code@1.2.3] → @anthropic-ai/claude-code`; `[pnpm, dlx, pkg@2] → pkg`; `[pnpm, install] → None`; `[deno, run, -A, /x.ts] → /x.ts`;
  - `overlong_argv_value_is_unmatchable`;
  - `pkg_install_gate`: `[npm, ci]`, `[pnpm, add, x]` and `[uv, pip, install, x]` → PKG_INSTALL; `[npm, test]`, `[npm, run, build]` and `[cargo, run]` → no child tags;
  - `limitations_doc_states_rename_evasion`: `docs/limitations.md` contains "A renamed copy of an agent binary is not tagged AGENT".
- [ ] **Step 2:** Run `cargo test -p trueroot --test catalogue`. Expected: FAIL.
- [ ] **Step 3:** Implement. Write `docs/limitations.md` with these entries:
  - rename evasion (spec G1);
  - relative-path argv is unmatchable;
  - up to 30 s before a newly installed path is tagged on non-NixOS hosts;
  - hard links share the inode, so they are tagged;
  - proc-macros run inside `rustc`, not as build scripts, so they are never tagged `PKG_INSTALL`;
  - npm lifecycle scripts run by `npm test` or `npm run` are not tagged; only install-class subcommands are.
- [ ] **Step 4:** Run `cargo test -p trueroot --test catalogue`. Expected: PASS.
- [ ] **Step 5:** `git commit -am "feat(catalogue): inode/argv catalogue with kernel s_dev and add-before-remove refresh"`

### Task 8: decode, entity cache, ECS JSON-lines sink

**Files:** Create `crates/trueroot/src/{decode,entity,sink}.rs`. Test: `crates/trueroot/tests/pipeline.rs`.

**Interfaces:**
- Consumes: `trueroot_common::{RawExec, RawExit, RawPolicyMatch, EventHeader}`, `trueroot_events::*` and `catalogue::ResolvedCatalogue` (catalogue id → name).
- Produces:
  - `trait Clock { fn now_utc(&self) -> DateTime<Utc>; fn boot_ns(&self) -> u64; }`, implemented by `SystemClock`; `wall(ts_boot_ns)` is `now_utc - (boot_ns() - ts)`;
  - `decode(buf: &[u8]) -> Result<RawEvent, DecodeError>`, where `RawEvent` is `Exec(RawExec) | Exit(RawExit) | PolicyMatch(RawPolicyMatch)` and `DecodeError` is `Truncated | UnknownKind(u16) | Version(u16)`, each counted, never a panic;
  - `EntityCache::new(boot_id: String, cap: usize /* 65536 */)`;
  - `observe(&mut self, RawEvent, &dyn Clock) -> Event`, which fills `lineage.chain` (root→self, ≤ 64 hops) and `tag_origin` (the nearest ancestor whose exec added that tag);
  - `chain(&self, &EntityId) -> Vec<EntityId>`;
  - when a relative `bprm->filename` cannot be resolved via `/proc/<pid>/cwd`, it is kept as-is and marked `lineage.path_relative = true`;
  - `EcsSink::open(dir, clock) -> EcsSink`;
  - `write(&mut self, &Event) -> io::Result<()>` writes one line per event to `events-YYYY-MM-DD.jsonl` (UTC) and rotates at midnight.
  - The daemon pipeline runs on two threads: a ringbuf reader feeding decode → entity, and a sink/store fan-out.

- [ ] **Step 1: Write the failing tests:**
  - `decode_exec_roundtrip`: build a `RawExec`, take its bytes, decode, and the fields are equal;
  - `decode_truncated_is_error`;
  - `decode_unknown_kind_is_error`;
  - `entity_id_format` (`"1a2b3c4d-4242-123456789"`);
  - `chain_three_levels_root_first`;
  - `tag_origin_is_nearest_adding_ancestor` (grandparent added AGENT, parent added PKG_INSTALL → the origins name each one);
  - `ecs_sink_one_line_per_event_valid_json`;
  - `ecs_sink_rotates_at_utc_midnight` (fake clock 23:59:59 → 00:00:01 → two files).
- [ ] **Step 2:** Run `cargo test -p trueroot --test pipeline`. Expected: FAIL.
- [ ] **Step 3:** Implement the modules and wire them into the daemon.
- [ ] **Step 4:** Run `cargo test -p trueroot --test pipeline`. Expected: PASS.
- [ ] **Step 5:** `git commit -am "feat(pipeline): raw decode, entity chain, ECS JSON-lines sink"`

### Task 9: kernel lineage engine (tags, inheritance, exec/exit events)

**Files:**
- Create: `crates/trueroot-ebpf/src/{lineage,fork,exec,exit,argv,events}.rs`
- Create: `crates/trueroot/src/{task_storage,seed}.rs`, `crates/trueroot-vmtest/src/scenarios/lineage.rs`
- Modify: `crates/trueroot/src/loader.rs` (attach the `core` group, and write the catalogue maps via `catalogue::apply_diff`)

**Interfaces:**
- Consumes:
  - the Task 0.3 verdict, which decides whether task storage is used at T1/T0;
  - `trueroot_common::*`;
  - `catalogue::{resolve, apply_diff}`.
- Produces, kernel side:
  - `lineage_get(task) -> Option<*mut TaskLineage>` reads task storage, or `LINEAGE_BY_TGID` when task storage is unusable at this tier.
  - `LINEAGE_BY_TGID` is a `HashMap<u32, TaskLineage>` with 65 536 entries, never LRU. It is always maintained, because cgroup programs (W4) read it. When an insert fails, `DROPS[TGID_MAP_FULL]` is incremented.
  - `EXEC_SCRATCH` is an `LruHashMap<u32 pid, ExecScratch>` with 16 384 entries. When it misses at exec, `DROPS[SCRATCH_MISS]` is incremented, and only the script match is lost.
  - `emit<T>(&T)`: when `EVENTS.reserve` fails, it increments the per-CPU `DROPS[kind]`. There is no other drop path.
- Produces, userspace side:
  - `TaskStorageMap::insert(&self, pidfd: RawFd, v: &TaskLineage) -> io::Result<()>`: raw `BPF_MAP_UPDATE_ELEM` on aya's `MapData` fd. This is the userspace half of the upstream contribution;
  - `seed::seed_existing(maps, &ResolvedCatalogue) -> SeedStats { seeded, fixups }`, which walks `/proc` in start-time order, computes tags with `match_kind::SEED`, and makes a second fix-up pass for processes started during seeding.

Kernel algorithm (the decisions; the implementer writes the bodies):
- **fork**, on `tp_btf/sched_process_fork(parent, child)`: `child.tags = p.tags | p.child_tags`; `child_tags`, `orphan_of` and the sessions are copied; `child.parent_tgid_at_fork = parent.tgid`; a group-leader child is mirrored into `LINEAGE_BY_TGID`.
- **bprm round**, on `fentry/security_bprm_check(bprm)`: `EXEC_SCRATCH[pid]`: on round 0, `first = last = inode(bprm->file)`; otherwise `last = inode`; then `rounds++`.
- **exec**, on `tp_btf/sched_process_exec(p, old_pid, bprm)`:
  - matches: `m1 = CATALOGUE_INODE[scratch.first]` if `rounds > 1` (script); `m2 = CATALOGUE_INODE[inode(bprm->file)]` (exe); if `m2.interp_class != 0`, read argv from `mm->arg_start` (bounded `bpf_probe_read_user_str`) and apply the `catalogue::argv_token` rule to get `m3 = CATALOGUE_ARGV[{class, token}]`;
  - tags: `added = (m1|m2|m3).self_tags & !tags`; `tags |= added`; `child_tags = (m1|m2|m3).child_tags`, reset at every exec;
  - **AGENT_UNSAFE_LAUNCH:** when AGENT is newly added, any of `argv[1..8]` is in `UNSAFE_FLAGS[{catalogue_id, token}]`, and `current->signal->tty == NULL`;
  - **sessions:** a session is set only if it is empty (first wins), to `{tgid, start_boottime}`;
  - **orphan check:** if `tags != 0` and `real_parent->tgid != parent_tgid_at_fork`, then `orphan_of |= tags & (AGENT|PKG_INSTALL|AGENT_UNSAFE_LAUNCH)` and `tags |= ORPHAN_OF`. The same check also runs in fork, for the parent;
  - tags are never cleared at exec, so setuid exec keeps them;
  - emit `RawExec` with `tags_added`, `match_kind` (the first that hit, in the order SCRIPT, EXE, ARGV, BASENAME) and `catalogue_id`.
- **exit**, on `tp_btf/sched_process_exit`: for a group leader, emit `RawExit` and delete it from `LINEAGE_BY_TGID`.

- [ ] **Step 1: Write the failing VM scenarios** in `lineage.rs`, each installing a test catalogue:
  - the test agent is `/usr/local/bin/lt-agent`, a copy of `/bin/sh`, listed with `unsafe_flags=["--yolo"]`;
  - `lt-node` is a copy of sh, registered as interpreter class node;
  - `lt-npx` and `lt-pnpm` are copies of `/bin/true`;
  - `lt-npm` is a copy of sh with `child_tags=PKG_INSTALL`;
  - `lt-dpkg` is a copy of true, tagged PKG_MANAGER.

  Each scenario asserts on `wait_event(process.executable == X)`:
  - `untagged_baseline`: `sh -c true` → tags `[]`.
  - `inherit_fork_exec`: `lt-agent -c 'sh -c "exec sleep 0"'` → sleep has `[AGENT]`, and `tag_origin[0].entity` is the lt-agent entity.
  - `setuid_exec_keeps_tags`: `lt-agent -c 'sudo -n /usr/bin/id; /usr/local/bin/suid-id'` → both execs have `user.effective.id == 0` and contain AGENT.
  - `thread_inherits`: `lt-agent -c 'trueroot-vmtest helper thread-exec /bin/true'` → true has AGENT.
  - `shebang_script_tagged`: running `/opt/lt/agent.sh` (`#!/bin/sh`, listed in `scripts`) → AGENT with `match_kind == Script`.
  - `argv_interp_tagged`: `lt-node /opt/lt/cli.js` and `python3 -m lt_agent` → AGENT with `match_kind == Argv`.
  - `npx_and_pnpm_dlx_tagged`: `lt-npx -y @lt/agent@1.2.3` and `lt-pnpm dlx @lt/agent` are both AGENT; `lt-pnpm install` has `[]`.
  - `argv_matching_parity`: for 12 argv vectors, kernel taggedness equals `catalogue::argv_token` plus a lookup in the test catalogue.
  - `pkg_install_children_tagged`: `lt-npm -c 'sh -c true'` → sh has PKG_INSTALL, and lt-npm's own exec event does not. The test catalogue entry has an empty gate.
  - `pkg_install_gate_kernel`: an entry `lt-pm` with `child_tags_when = ["install"]`. `lt-pm install` → child tagged; `lt-pm test` → child untagged. This is parity with Task 7 `pkg_install_gate`.
  - `build_script_basename_tagged`: copy `/bin/true` to `$tmp/target/debug/build/x-1/build-script-build` and exec it → PKG_INSTALL with `match_kind == Basename`. The same binary named `build-script-other` → untagged.
  - `pkg_manager_from_agent_keeps_agent`: `lt-agent -c lt-dpkg` → `[AGENT, PKG_MANAGER]`.
  - `orphan_reparent_to_init`: `lt-agent -c '(sleep 0.5; exec /bin/true) & exit 0'` → true has AGENT and ORPHAN_OF, with `orphan_of == [AGENT]`.
  - `orphan_reparent_to_subreaper`: `trueroot-vmtest helper subreaper -- lt-agent -c '(sleep 0.5; exec /bin/true) & exit 0'` (`PR_SET_CHILD_SUBREAPER`) → same assertions.
  - `unsafe_launch_without_tty_tagged`: `setsid -w lt-agent --yolo -c true` → `[AGENT, AGENT_UNSAFE_LAUNCH]`; `script -qc 'lt-agent --yolo -c true' /dev/null` → `[AGENT]`.
  - `renamed_agent_copy_not_tagged`: `cp lt-agent /usr/local/sbin/renamed && renamed -c true` → `[]`.
  - `tags_survive_daemon_restart`: `lt-agent -c 'sleep 5; exec /bin/true' &`, restart the daemon, then true has AGENT.
  - `preexisting_tree_seeded`: start `lt-agent -c 'sleep 3; exec /bin/true'` before the daemon → true has AGENT with origin `Seed`.
- [ ] **Step 2:** Run `cargo xtask vmtest --distro fedora --scenario all`. Expected: the new scenarios FAIL with `timeout waiting for event`, because no exec program is attached yet. The Task 8 decoder and sink are already in place.
- [ ] **Step 3:** Implement the kernel modules, `task_storage.rs`, `seed.rs` and the loader wiring.
- [ ] **Step 4:** Run `cargo xtask vmtest --distro all --scenario all`. Expected: all `ok` on fedora, debian12, ubuntu2404 and alma9. Record the verifier instruction counts on alma9 in `docs/spikes/verifier-counts.md`.
- [ ] **Step 5:** `git commit -am "feat(ebpf): lineage tagging, inheritance, orphan detection, exec/exit events"`

### Task 10: SQLite store (WAL, one file per UTC day)

**Files:** Create `crates/trueroot/src/store.rs` and `crates/trueroot/src/store/schema.sql`. Test: `crates/trueroot/tests/store.rs`.

**Interfaces:**
- Consumes: `trueroot_events::{Event, EventId, EntityId}` and `Clock`.
- Produces:
  - `StoreConfig { dir, retention_days, max_bytes }`;
  - `Store::open(cfg, clock) -> Result<Store>`;
  - `Store::handle(&self) -> StoreHandle`;
  - `StoreHandle::submit(&self, Event) -> SubmitResult { Queued, DroppedTelemetry }`. Telemetry (exec/exit) uses a bounded channel of 65 536; alerts and coverage use a separate priority channel of 10 000. Only telemetry is dropped in normal operation, and every drop is counted in `dropped_telemetry()`. An alert overflow increments `dropped_alerts()`, which is reported;
  - `get_event(&EventId) -> Option<Event>` opens the day file from the UUIDv7 time;
  - `process(&EntityId) -> Option<ProcessRow>` searches today, then earlier files within retention;
  - `retention_sweep()` deletes whole files only: the oldest day goes first while the age exceeds `retention_days` or the total exceeds `max_bytes`. There is no `DELETE` and no `VACUUM`;
  - on ENOSPC: telemetry writes stop, `store_degraded = true`, and the daemon keeps running.

  Schema: `processes(entity_id PK, pid, parent_entity_id, start_ns, exe, args_json, tags, orphan_of, agent_session, first_seen, last_seen)` and `events(event_id PK, ts, entity_id, kind, rule_id, json)`, with indexes on `(ts)` and `(entity_id, ts)`; `PRAGMA journal_mode=WAL; synchronous=NORMAL`.

- [ ] **Step 1: Write the failing tests:**
  - `writes_go_to_utc_day_file` (`events-2026-11-24.db`);
  - `wal_mode_enabled`;
  - `retention_deletes_whole_oldest_files_by_days`;
  - `size_cap_evicts_oldest_day_first`;
  - `backpressure_drops_telemetry_never_alerts`: with the writer paused, submit 70 000 execs and 10 policy matches, then resume → all 10 matches are stored and `dropped_telemetry() == 70_000 - stored_execs`;
  - `get_event_by_uuid_v7_finds_day_file`;
  - `process_lookup_across_midnight`.
- [ ] **Step 2:** Run `cargo test -p trueroot --test store`. Expected: FAIL.
- [ ] **Step 3:** Implement with rusqlite (`bundled`), using one writer thread.
- [ ] **Step 4:** Run `cargo test -p trueroot --test store`. Expected: PASS. Run `cargo xtask dist` and record the size increase; K-STORE-3 (report 10 §5) flags anything over 3 MB.
- [ ] **Step 5:** `git commit -am "feat(store): daily SQLite WAL store with retention and backpressure"`

### Task 11: coverage events (P3)

**Files:** Create `crates/trueroot/src/coverage.rs`, modify `crates/trueroot-events/src/coverage.rs`, and add `crates/trueroot-vmtest/src/scenarios/coverage.rs`. Test: `crates/trueroot/tests/coverage.rs`.

**Interfaces:**
- Consumes: `TierDecision`, the loader's attached and failed hooks, `DROPS` (summed per-CPU), the store drop counters, `SeedStats`, `ResolvedCatalogue.unmatchable`, and `objects: Vec<ObjectCoverage>` passed in by the caller. The list is empty until Task 13 derives it from the active policy.
- Produces:
  - `trueroot_events::Coverage { status: CoverageStatus, tier, tier_reasons[], hooks_attached[], hooks_failed[{hook,reason}], kernel_drops{exec,exit,policy_match,scratch_miss,tgid_map_full}, userspace_drops{telemetry,alerts}, store_degraded, objects: Vec<ObjectCoverage { class, state: "enforce"|"audit"|"uncovered", reason }>, permanent_gaps[], seeded, seed_fixups, catalogue_unmatchable[], policy_generation, scan_backlog: Option, skipped_by_size: Option }`;
  - `CoverageStatus { Full, Partial, Degraded, None }`: `None` at Tx; `Degraded` below T2 or when a drop or hook failure is new since the last event; `Partial` when `permanent_gaps` is non-empty, which always holds in v1; `Full` otherwise;
  - `permanent_gaps` = gpg-agent socket, ssh-agent socket, and the Secret Service keyring (gh token, Docker credentials) (spec G3);
  - `CoverageTracker::tick(&mut self, snapshot) -> Option<Event>` emits every `coverage_interval_s`, and immediately when the tier, a drop counter, a hook failure or the policy generation changes.

- [ ] **Step 1: Write the failing tests:** `drop_increase_emits_immediately`, `scan_backlog_absent_not_zero` (the JSON has no `scan_backlog` key), `status_partial_with_permanent_gaps`, `status_degraded_below_t2_or_new_drops`, `status_none_at_tx`, `objects_passed_through_verbatim`.
- [ ] **Step 2: Write the VM scenario** `ringbuf_overflow_emits_coverage`:
  - config `ringbuf_bytes = 65536` and `--test-pause-consumer-ms 3000`;
  - the helper runs 20 000 `/bin/true` execs in 3 s;
  - within 10 s, a coverage event has `kernel_drops.exec > 0`, and equals `status.json .drops.exec`.
- [ ] **Step 3:** Run `cargo test -p trueroot --test coverage && cargo xtask vmtest --distro fedora --scenario ringbuf_overflow_emits_coverage`. Expected: FAIL.
- [ ] **Step 4:** Implement it. Set the ringbuf size at load time with `EbpfLoader::set_max_entries("EVENTS", ringbuf_bytes)`.
- [ ] **Step 5:** Run the same commands with `--distro all`. Expected: PASS, `ok ringbuf_overflow_emits_coverage`.
- [ ] **Step 6:** `git commit -am "feat(coverage): honest coverage events, drop accounting"`

### Task 12: `trueroot-policy`, the typed model, check, compile and evaluate

**Files:** Create `crates/trueroot-policy/src/{lib,model,check,compile,eval}.rs`. Test: `crates/trueroot-policy/tests/policy.rs` (with a fake `Resolver`).

**Interfaces:**
- Consumes: `trueroot_events::{Tag, Mode}` and `trueroot_common::{InodeKey, RuleEntry, RuleSet, OpenerKey, MAX_RULES_PER_CLASS}`.
- Produces:
```rust
pub struct Policy { pub version: u32, pub object_class: Vec<ObjectClass>, pub rule: Vec<Rule> }   // deny_unknown_fields
pub struct ObjectClass { pub id: String, pub hook: Hook, pub paths: Vec<String>, pub exclude: Vec<String> }
pub enum Hook { FileOpen }            // others rejected by check() until W1
pub struct Rule { pub id: String, pub object_class: String, pub tags: Vec<Tag>, pub action: Action,
                  #[serde(default)] pub mode: Mode /* default Audit */, #[serde(default)] pub except_openers: Vec<String> }
pub enum Action { Deny, Allow }
pub fn parse(src: &str) -> Result<Policy, PolicyError>                 // PolicyError carries line/col
pub fn check(p: &Policy) -> Result<Vec<Warning>, Vec<CheckError>>
pub trait Resolver { fn paths(&self, globs: &[String], exclude: &[String]) -> Vec<(PathBuf, InodeKey)>;
                     fn exe(&self, name: &str) -> Vec<InodeKey>; }
pub struct FsResolver { pub homes: Vec<PathBuf> }   // `~` = each home of uid>=1000 in /etc/passwd, plus /root; `glob` crate
pub fn compile(p: &Policy, r: &dyn Resolver) -> Result<CompiledPolicy, PolicyError>
pub struct CompiledPolicy { pub obj_class: Vec<(InodeKey, u32)>, pub rules: Vec<(u32, RuleSet)>, pub openers: Vec<OpenerKey>,
                            pub rule_ids: Vec<String>, pub class_ids: Vec<String> }   // sorted, deterministic
pub enum Decision { NoMatch, Allow { rule: u32 }, Deny { rule: u32, mode: Mode } }
pub fn evaluate(c: &CompiledPolicy, class_id: u32, tags: u32, opener: InodeKey) -> Decision  // any matching Deny wins
```
`check` errors: a dangling `object_class`; a duplicate rule or class id; empty `tags`; more than `MAX_RULES_PER_CLASS` rules on one class; a hook other than `file_open` (message `"hook <h> is not available until the prevention module (W1)"`); `version != 1`. It warns when a class resolves to 0 inodes.

- [ ] **Step 1: Write the failing tests:**
  - `parses_shipped_default_policy` (`crates/trueroot/assets/policy.toml`, see Task 13), `rejects_unknown_field_with_line`, `rejects_unknown_tag`, `rejects_dangling_object_class`, `rejects_duplicate_rule_id`, `rejects_too_many_rules_per_class`, `rejects_unsupported_hook_names_w1`, `mode_defaults_to_audit`;
  - `ssh_class_excludes_pub_known_hosts_config_authorized_keys`: a fake home holds `id_ed25519`, `id_ed25519.pub`, `known_hosts`, `config`, `authorized_keys` and `work_key`, with paths `~/.ssh/*` and the G3 excludes → the class inodes are exactly `{id_ed25519, work_key}` (spec G3 lesson);
  - `deny_overrides_allow_agent_plus_pkg_manager` (allow PKG_MANAGER and deny AGENT on class X → `evaluate(tags=AGENT|PKG_MANAGER) == Deny{..}`);
  - `except_opener_skips_deny`;
  - `compile_is_deterministic`.
- [ ] **Step 2:** Run `cargo test -p trueroot-policy`. Expected: FAIL.
- [ ] **Step 3:** Implement the crate.
- [ ] **Step 4:** Run `cargo test -p trueroot-policy`. Expected: PASS.
- [ ] **Step 5:** `git commit -am "feat(policy): typed policy model, check, compile, evaluate"`

### Task 13: policy maps, atomic swap, `file_open` audit hook, `policy check|apply`

**Files:**
- Create: `crates/trueroot-ebpf/src/policy.rs`, `crates/trueroot/src/policy_maps.rs`, `crates/trueroot/src/cli/policy.rs`, `crates/trueroot/assets/policy.toml`, `crates/trueroot-vmtest/src/scenarios/policy.rs`
- Test: `crates/trueroot/tests/policy_maps.rs`, `crates/trueroot/tests/cli_policy.rs` (assert_cmd)

**Interfaces:**
- Consumes: `trueroot_policy::{parse, check, compile, evaluate, CompiledPolicy}`, `enforcing()` from Task 6, and `lineage_get` from Task 9.
- Produces, kernel side:
  - `policy_file_open(file) -> i32` is shared by `lsm/file_open` (T2) and `fentry/security_file_open` (T1/T0, which can never deny). It reads `sel = POLICY_SEL[0]` once, looks up `class = OBJ_CLASS_{sel}[inode]` (none → 0), and walks `RULES_{sel}[class]` with `evaluate` semantics, where the opener is the inode of `current->mm->exe_file`. It emits `RawPolicyMatch` for every Deny or Allow hit. It returns `-EACCES` only when the decision is Deny, the mode is enforce, `enforcing()` is true and the program is LSM. A stale heartbeat gives `effective = 2`.
- Produces, userspace side:
  - `trait MapBackend` (insert, delete, clear, read_sel, write_sel), with an aya implementation and an in-memory test implementation;
  - `object_coverage(p: &Policy, c: &CompiledPolicy) -> Vec<trueroot_events::ObjectCoverage>`, which the daemon passes to `CoverageTracker` after each apply;
  - `PolicyMaps::apply(&mut self, c: &CompiledPolicy) -> Result<u64 /* generation */, ApplyError>`. It targets `inactive = 1 - sel` and waits until ≥ 1 s has passed since the last flip (an RCU grace margin). It clears the inactive set and writes every entry. On any error it returns Err with `POLICY_SEL` and `CONFIG[POLICY_GEN]` untouched; otherwise it writes `POLICY_SEL = inactive` and increments the generation.
  - `trueroot policy check <file>` exits 0 and prints `policy OK: <N> classes, <M> rules (<A> audit, <E> enforce)`. On failure it exits 2 and writes `<file>:<line>:<col>: <error>` to stderr.
  - `trueroot policy apply <file>` runs check, writes `state_dir/policy/pending.toml`, sends SIGHUP to the daemon, and waits ≤ 5 s for `status.json.policy.generation` to increase. It then exits 0 with `applied generation <g>`, or exits 1 with `policy.last_error`. On success the daemon renames pending → `active.toml`; on failure it keeps `active.toml`.
  - Shipped `policy.toml`: class `trueroot-canary` (`file_open`, path `/var/lib/trueroot/canary`, which the daemon creates with mode 0644) and rule `audit.canary` (tags AGENT, PKG_INSTALL and ORPHAN_OF; action deny; mode audit). This is the trivial audit rule.

- [ ] **Step 1: Write the failing unit tests:**
  - `apply_flips_selector_once_and_bumps_generation`;
  - `apply_failure_leaves_selector_unchanged` (the backend fails on the 3rd insert → `sel` and the generation are unchanged and the error is returned);
  - `policy_check_rejects_corrupt_file_exit_2` (file `"[[rule]\nid="` → exit 2, stderr contains `:1:`);
  - `policy_check_ok_summary`;
  - `coverage_objects_from_policy`: the shipped policy gives `objects == [{class:"trueroot-canary", state:"audit"}]`, and a class with no rules is `"uncovered"`.
- [ ] **Step 2: Write the failing VM scenarios:**
  - `trivial_audit_rule_fires`: `lt-agent -c 'cat /var/lib/trueroot/canary'` → the cat succeeds, and the event has `rule.id == "audit.canary"`, `lineage.mode == "audit"`, `event.outcome == "success"`, and a chain containing lt-agent;
  - `untagged_open_no_event`;
  - `corrupt_policy_keeps_old_maps`: `trueroot policy apply bad.toml` exits ≠ 0; the generation is unchanged; the next canary open still yields `audit.canary`;
  - `policy_swap_no_gap`: a tagged loop opens the canary 1 000 times per second while 20 applies alternate rule ids `audit.canary` and `audit.canary2` → the count of opens equals the count of matching events, and every event carries one of the two ids;
  - `kernel_matches_userspace_evaluator`: 10 tag × opener combinations (rules include allow PKG_MANAGER and except_openers `/usr/bin/head`) → the kernel event, or its absence, equals `evaluate()`;
  - `k1_denials_continue_after_sigkill`: config `enforce_enabled = true`, `heartbeat_timeout_s = 5`, and the canary rule in enforce mode:
    - the tagged cat gets EACCES;
    - after `sigkill()`, the cat at +1 s still gets EACCES;
    - at +7 s it succeeds;
    - after `trueroot watchdog --once`, `trueroot_prog_count() == 0`.
- [ ] **Step 3:** Run `cargo test -p trueroot --test policy_maps --test cli_policy && cargo xtask vmtest --distro fedora --scenario all`. Expected: the new tests FAIL.
- [ ] **Step 4:** Implement the module, the CLI subcommands and the SIGHUP handling: on reload, the daemon re-resolves the catalogue and applies `pending.toml` if it is present.
- [ ] **Step 5:** Run `cargo test -p trueroot && cargo xtask vmtest --distro all --scenario all`. Expected: all `ok`. On ubuntu2404-nolsm, `trivial_audit_rule_fires` and `untagged_open_no_event` run on the fentry path; the swap, parity and K1 scenarios are `T2_LEGS`.
- [ ] **Step 6:** `git commit -am "feat(policy): double-buffered map swap, file_open audit hook, policy check/apply"`

### Task 14: CLI `status | coverage | explain`

**Files:** Create `crates/trueroot/src/cli/{status,coverage,explain}.rs`, `crates/trueroot/tests/cli.rs`, `tests/fixtures/{store/,status-t1.json,explain.golden.txt}`.

**Interfaces:**
- Consumes: `StatusFile`, `Store::{get_event, process}`, `probe::status_line` and `trueroot_events::Event`.
- Produces:
  - `trueroot status [--json]`. Its first line is `probe::status_line`, followed by the pid, heartbeat age, policy generation and last error, hooks, drops and catalogue entries/unmatchable. Exit codes: 0 if alive at T2, 1 if alive below T2, 3 if not running (no status file, or the pid is dead).
  - `trueroot coverage [--json]` pretty-prints the latest coverage event from the store.
  - `trueroot explain <event-id>` prints these sections:
    - `Event` (id, time, action, outcome);
    - `Rule` (id, object class, mode and effective, reason, and rule source/licence when present);
    - `Lineage chain` (root→self, one line per entity: entity id, exe, args, tags added and why: match kind plus catalogue id);
    - `Tags`.

    Exit codes: 2 for a malformed id; 4 for not found, with the message `no event <id> in store (retention <n> days)`.

- [ ] **Step 1: Write the failing tests:**
  - `explain_matches_golden` (the fixture store holds a 3-process chain and a policy match);
  - `explain_malformed_id_exit_2`;
  - `explain_unknown_id_exit_4`;
  - `status_exit_3_without_daemon`;
  - `status_t1_first_line_loud` (fixture → first line starts with `tier: T1 — DEGRADED`).
- [ ] **Step 2:** Run `cargo test -p trueroot --test cli`. Expected: FAIL.
- [ ] **Step 3:** Implement the three subcommands.
- [ ] **Step 4: Add the VM scenarios:**
  - `explain_end_to_end`: after the canary audit, `trueroot explain <id>` stdout contains `audit.canary`, `trueroot-canary` and `/usr/local/bin/lt-agent`;
  - `daemon_has_no_inet_sockets` (P6): every socket inode under `/proc/<pid>/fd` is absent from `/proc/net/{tcp,tcp6,udp,udp6}`.
- [ ] **Step 5:** Run `cargo test -p trueroot --test cli && cargo xtask vmtest --distro all --scenario all`. Expected: PASS.
- [ ] **Step 6:** `git commit -am "feat(cli): status, coverage, explain"`

### Task 15: failure-table harness (P2)

**Files:** Create `docs/failure-table.md`, `xtask/src/failure_table.rs` and `crates/trueroot-vmtest/src/scenarios/failure.rs`. Modify `.github/workflows/ci.yml` (step `cargo xtask failure-table-check`).

**Interfaces:**
- Consumes: `trueroot_vmtest::scenarios::all()` names (exported via `trueroot-vmtest list`).
- Produces:
  - `failure_table::check(md: &str, scenarios: &[String]) -> Result<(), Vec<String>>`. Every row's `Test` cell must be an existing scenario name, or exactly `pending:W2` or `pending:W5`, and those are allowed only on the scanner-worker, killed-holder and lease rows.
  - `cargo xtask failure-table-check`.

Table rows (Condition | Resulting state | Test):

| Condition | Resulting state | Test |
|---|---|---|
| Agent crash (`kill -9`) | Pinned links keep enforcing until `heartbeat_timeout_s`. In-kernel fail-open follows, then the watchdog unpins (loud ERR) | `k1_denials_continue_after_sigkill` |
| Agent OOM | Same as a crash | `agent_oom_same_as_crash` |
| Ring-buffer overflow | Verdicts unaffected; drops counted; coverage event within one tick | `ringbuf_overflow_emits_coverage` |
| Verifier rejection after a kernel update | No partial attach of that group; tier drops (T2 → T1); coverage names the program | `verifier_reject_degrades_tier` |
| Corrupt policy | `check` rejects it, old maps stay live, generation unchanged | `corrupt_policy_keeps_old_maps` |
| Daemon restart or upgrade | Links adopted without a gap; tags kept via the pinned maps | `restart_adopts_links_without_gap`, `tags_survive_daemon_restart` |
| Root tamper (untagged root removes the pins) | Daemon detects it within 2 heartbeats, re-attaches and re-pins, and emits coverage `tamper: links_removed`. Gap ≤ 2 s, documented | `root_tamper_unpin_detected` |
| Store disk full | Telemetry dropped and counted, `store_degraded=true`; verdicts and the ECS sink unaffected; daemon alive | `store_disk_full_keeps_running` |
| Scanner-worker crash | (W2) | `pending:W2` |
| Quarantine of a killed holder | (W2) | `pending:W2` |
| Isolation-lease expiry | (W5) | `pending:W5` |

- [ ] **Step 1: Write the failing tests:**
  - `check_accepts_known_scenarios`;
  - `check_rejects_unknown_test_name`;
  - `check_rejects_pending_on_core_row`.

  Write the VM scenarios:
  - `agent_oom_same_as_crash`: run the daemon under `systemd-run -p MemoryMax=64M` with `--test-alloc-balloon` → OOM kill, then assert as in links_survive_sigkill;
  - `root_tamper_unpin_detected`;
  - `store_disk_full_keeps_running`: `state_dir` on a 4 MiB tmpfs, flood execs → the daemon pid is alive, coverage has `store_degraded == true`, and the canary audit event still appears in the ECS sink, which lives on another filesystem.
- [ ] **Step 2:** Run `cargo test -p xtask && cargo xtask vmtest --distro fedora --scenario all`. Expected: FAIL.
- [ ] **Step 3:** Implement the checker and the tamper detection in the daemon (check every heartbeat that the `links/` pins exist).
- [ ] **Step 4:** Run `cargo xtask failure-table-check && cargo xtask vmtest --distro all --scenario all`. Expected: `failure table: 11 rows, 8 tested, 3 pending (W2, W5)` and all `ok`.
- [ ] **Step 5:** `git commit -am "test: P2 failure table with enforced test mapping"`

### Task 16: NixOS package, module and nixosTest leg

**Files:** Modify `flake.nix` (outputs `packages.{x86_64,aarch64}-linux.default`, `nixosModules.default`, `checks.x86_64-linux.vm`). Create `nix/package.nix`, `nix/module.nix` and `nix/tests/vm.nix`.

**Interfaces:**
- Consumes: the `trueroot` CLI (`daemon`, `watchdog --once`, `status`) and SIGHUP reload.
- Produces, as module options under `services.trueroot`:
  - `enable`;
  - `package`;
  - `settings` (attrs → `/etc/trueroot/config.toml`);
  - `catalogue` (path, default the shipped one);
  - `policy` (path, default the shipped audit policy);
  - `watchdog.intervalSec` (default 10).

  The module defines:
  - `systemd.services.trueroot`: `ExecStart=… daemon`, `ExecReload=kill -HUP $MAINPID`, `Restart=always`, `RestartSec=1`, and `reloadTriggers = [ config.system.path cfg.catalogue cfg.policy ]`, so a switch re-resolves catalogue inodes;
  - `trueroot-watchdog.{service,timer}`.

  The package uses rust-overlay with the nightly pinned in Task 1, plus `bpf-linker`, and builds the musl static binary.

- [ ] **Step 1: Write the failing nixosTest** `nix/tests/vm.nix`:
  - the node enables `services.trueroot`, adds the `trueroot-vmtest` package and `pkgs.lt-agent` (a `writeShellScriptBin` agent listed in the test catalogue by name), and defines `specialisation.alt` with a different `lt-agent` derivation, so its store path and inode differ;
  - the test script:
    - `machine.wait_for_unit("trueroot")`;
    - `machine.succeed("trueroot status | grep -q 'tier: T2'")`;
    - `machine.succeed("trueroot-vmtest run all --distro nixos")`;
    - then **`nixos_switch_refreshes_catalogue`**: `machine.succeed("/run/current-system/specialisation/alt/bin/switch-to-configuration test")`, then `lt-agent -c 'exec /bin/sh -c true'` within 2 s → `trueroot-vmtest expect-tag sh AGENT` succeeds. The 2 s limit is well under the 30 s re-resolve, which proves the reload trigger works.
- [ ] **Step 2:** Run `nix flake check -L`. Expected: FAIL (module missing).
- [ ] **Step 3:** Implement `package.nix` and `module.nix`. Add the `nixos` value to `trueroot-vmtest`'s distro filter.
- [ ] **Step 4:** Run `nix flake check -L`. Expected: `ok nixos_switch_refreshes_catalogue` and `vmtest nixos: N passed, 0 failed`. Then run `cargo xtask vmtest --distro all --scenario all` once more. Expected: all legs green.
- [ ] **Step 5:** Add a `nixos` job to `ci.yml` that runs `nix flake check -L`. Then `git commit -am "feat(nix): package, NixOS module with reload-on-switch, nixosTest leg"`.

---

## Appendix A: Phase-2 workstreams against the frozen Phase-1 contracts (each gets its own plan)

All of them consume:
- `trueroot-common` v1 and `trueroot-events` `SCHEMA_VERSION = 1`. Changing either needs a golden diff plus a version bump;
- `trueroot_policy::{Policy, check, compile, evaluate}`;
- `PolicyMaps::apply`;
- `CoverageTracker` and the `failure-table.md` rows;
- `Ctx` and `Scenario` from `trueroot-vmtest`.

Each ships audit-first (P5).

| WS | Consumes beyond the common set | Deliverable | Kill-tests |
|---|---|---|---|
| W1 Prevention | `TaskLineage`; the `UNSAFE_FLAGS` and catalogue `unsafe_flags`; the `Hook` enum, extended (policy `version` 2) for write/`inode_*`/`path_*`/`bprm_check` deny; `enforcing()`; `ENFORCE_ENABLED` | G2 launch guard (deny at `bprm_check_security`, plus a parent allowlist keyed on exe (dev, ino) or unit name). G3 per-credential classes. G4 persistence classes. Also: the self-protection hooks (`bpf`, `task_kill`, `ptrace`, spec §5); the P1 boot-assessment fallback; `trueroot enable-bpf-lsm` (spec §7 CLI) | K2 (spec §9); the K3 verdict (Task 0.2) sets the default profile. **Risk:** G2 needs argv *at* `bprm_check_security`, whereas Phase 1 reads argv only at `sched_process_exec`, which is too late to deny. Spike reading it from `bprm` first |
| W2 Antivirus | `InodeKey`; the reserved `Coverage.scan_backlog` and `skipped_by_size`; the store; the failure rows marked `pending:W2` | G6: YARA-X worker (landlock + seccomp, fds over SCM_RIGHTS), verdict map or xattr stamp, strict mode, quarantine, dedup of repeat detections, excluded rule store | report 08 §8; the Task 0.4 verdict (one binary or two); spec G6's lessons from the 2026-11-24 false positive |
| W3 File integrity | W1's file hooks; the writer's `TaskLineage`; the `PKG_MANAGER` tag; the store | G7: `file.change` ledger, package/Nix truth sources, small hash-chained baseline, reconcile at start | K-F1…K-F8 (report 09 §6) |
| W4 Network | the `LINEAGE_BY_TGID` mirror (cgroup programs lack task storage before about 6.6, report 10 §7); `DROPS` | G8: connect/sendmsg telemetry (aggregated), passive DNS, egress audit then allowlist | K-NET-1 (report 10 §1.4); K-NET-2 (the Task 0.5 verdict); K-EG-1…3 (report 10 §2.4) |
| W5 Response | `TaskLineage.agent_session` (kill-lineage root); the heartbeat/lease pattern; the `pending:W5` row | G9: kill-lineage (doomed mark, `task_alloc` deny, pidfd-SIGKILL plus an iterator), lease-bound freeze that kills on expiry, pinned isolation with an in-program lease | K-ISO-1…3 (report 10 §3.4); K-RESP-1…3 (report 10 §4.4) |
| W6 Detection and plan | the ECS contract; the store schema; `evaluate()` for `plan` replay | Sigma crate extracted in `wazuh-detection-as-code` (MIT), consumed as a git dependency pinned by rev, **never compiling `schema/wcs-fields.txt`**; `trueroot plan --since 7d`; Wazuh forwarding of alerts and coverage only | report 02 gap kill criteria (SigmaHQ `process_creation` ≥ ~30 % expressible at `bprm_check`; 7-day replay ≤ ~1 min per day of data); K-STORE-2 (report 10 §5) |
| W7 Benchmarks (**harness built 2026-12-01**; plan `docs/superpowers/plans/2026-12-01-w7-benchmarks.md`; numbers in `docs/benchmarks.md`; still open: the first `bench.yml` run on `main`, the 14-day K-STORE-1 soak, the hand-taken `nixos-rebuild switch` number) | `cargo xtask dist`; the Lima harness | P7 harness in CI (kernel build, `cargo build`, `npm ci`, pgbench, `nixos-rebuild switch`, cold Firefox start) | none in the spec. First numbers: K-STORE-1 and K-STORE-3 (report 10 §5) |
| W8 ECS sink limits (**done 2026-11-25**; plan `docs/superpowers/plans/2026-11-25-w8-ecs-sink-limits.md`; the NixOS module may now be enabled on a real host) | the ECS sink (`sink.rs`); `Config.retention_days`; `CoverageTracker` | ECS day-file retention (today `retention_days` prunes only the SQLite store, so ECS files accumulate forever), a size cap, and a rate limit or dedup for bursts (~435 KB/s seen in Phase 1 test bursts, ledger L4). Drops are counted into coverage, never silent (P3) | a VM scenario: a burst plus a full ECS filesystem keeps the daemon alive, caps disk use and reads `degraded` |

Phase-1 follow-ups from the final review (2026-11-25), not owned by a workstream yet: evict exited entities first (L3); `trueroot status` exit code when the pipeline is not started or the sink is failing (M4); failure-table rows for an unwritable `ecs_dir` and a hung daemon (M6, M7); a test for the module's status-wait expiry; make `ObjectInTwoClasses` a `Tamper` kind or force `degraded`. Each later minor from that review lives in the trueroot SDD ledger.
