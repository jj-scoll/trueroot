# 07 — Prior-art reuse: build from scratch, fork, contribute upstream, or interoperate?

**Reader:** the owner, deciding how to start building `lineage` (design doc `docs/superpowers/specs/2026-11-24-agent-aware-linux-guard-design.md`). **Doc type:** build-vs-reuse due diligence with a recommendation. **Out of scope:** the general landscape (see report 02 §1a, not redone here), commercial EDRs, legal advice. Licence-compatibility remarks are an engineer's reading, not a lawyer's.

**Date:** 2026-11-24. **Method:** I shallow-cloned `bombinisecurity/bombini` (HEAD `d4b1a99`, 2026-11-22), `Cybereason-Public/owLSM` (HEAD `3cce4db`, 2026-11-18) and `strongdm/leash` (HEAD `fd8e0c1`, 2026-04-06) and read their source, docs and LICENSE files. I read Tetragon docs and BPF source through `gh api` (main branch, 2026-11-24), and pulled GitHub metadata, contributor and commit counts through `gh api`. I compiled and ran nothing. Every runtime behaviour below is read from code, not observed.

**Refreshed 2026-12-09** through `gh` (releases, PRs, `gh api` on main) for every project below. Changed facts are marked "(2026-12-09)" with the source inline. One finding bears on the plan: Tetragon's fail-static LSM enforcement, which the K1 prototype relies on, exists only from v1.8.0 (§3). Falco, Tracee and Fibratus stay out of scope here (report 02).

**Labels:** **[V]** = I read it in a primary source (URL or repo path given). **[I]** = my inference from what I read. **[guess]** = an opinion without direct evidence.

---

> **Note, 2026-12-22.** This report does not cover [ActPlane](https://github.com/eunomia-bpf/ActPlane), [KernelEye](https://github.com/rxhtt/kerneleye) or [agent-lock](https://github.com/yeet-src/agent-lock), which also apply policy to the descendants of a chosen process. See `docs/spec.md` §1. The text below is unchanged.

## 0. Verdict (TL;DR)

**Build the core from scratch on aya. Do not fork. Borrow code and patterns under their licences (Bombini's loader and CO-RE code and its Lima kernel CI matrix; Tetragon's inherited-bitset design and pinned-link "persistent enforcement"). Make one upstream contribution that unblocks the design: `TaskStorage` support in aya. Use Tetragon as a throwaway prototype rig for kill-tests K1 and K3 before writing kernel code.**

Why, in one line per candidate:
- **Bombini** has the right stack and licence. But the parts `lineage` exists for (the state store, failure semantics, per-rule audit vs enforce, live policy swap) are the parts where Bombini's design differs. Its own issue tracker lists those as open problems, and it has one active human committer.
- **owLSM** is GPL-2.0 C with parent-only process context. That matches the design doc's existing rejection (§6, approach 3).
- **Tetragon** can already do a crude "descendants of binary X can't open file Y" on a bare host. It cannot express the design's tags (argv/script identity, package-install lifecycle, TTY-less launch). Since v1.8 it can match a process's *own* argv, but it still cannot tag that process's descendants by it (§3). Also, it is a Go/K8s-first platform, not one static Rust binary.
- **Leash** scopes by cgroup inside Docker, not by process lineage. Its repo has had no commits since 2026-04-06.

---

## 1. Bombini

Repo: https://github.com/bombinisecurity/bombini · Book: https://bombinisecurity.github.io/bombini/

### 1.1 Licence

- **Userspace and eBPF source are both Apache-2.0.** There is a single repo-wide `LICENSE` (Apache 2.0 text). The README badge says Apache-2.0, and `CONTRIBUTING.md` says sign-off licenses contributions "under Apache License 2.0". The GitHub API reports `Apache-2.0`. [V] repo `LICENSE`, `CONTRIBUTING.md:5`, `gh api repos/bombinisecurity/bombini`.
- **The eBPF objects carry no `license` section.** `rg 'GPL|link_section'` over the repo (excluding docs) returns nothing. [V] repo search.
- **Aya then declares "GPL" to the kernel by default.** `aya-obj` substitutes `CString::new("GPL")` when an object has no `license` section. [V] https://github.com/aya-rs/aya/blob/main/aya-obj/src/obj.rs (lines ~414–418). This is how Bombini can call GPL-only helpers (`bpf_send_signal`, `bpf_d_path`, `bpf_ima_inode_hash`, all imported in `bombini-detectors-ebpf/src/bin/procmon/main.rs`) [V].
- **Consequence for us.** Copying Bombini's *userspace* Rust into an MIT project is fine if we keep its Apache-2.0 notice; the project then contains MIT plus Apache-2.0 files [I]. Copying Bombini's *eBPF* code into programs we declare `Dual MIT/GPL` puts Apache-2.0 source inside a GPL-declared kernel program. The FSF considers Apache-2.0 incompatible with GPLv2 [I: general knowledge, not re-read this session]. Bombini already ships in exactly this state, so I doubt anyone would litigate it [guess]. Still, the clean path is to reimplement eBPF code and reuse only userspace code verbatim.

### 1.2 Can its rules key on per-process state inherited across fork/exec?

**No, not today. The scope language is "this binary" or "the direct parent binary".**
- Rule scope attributes are `binary_path`, `binary_name`, `binary_prefix` and `parent_binary_{path,name,prefix}`. The parent ones work in procmon and filemon only. [V] `docs/src/configuration/rules.md:32-44`.
- The in-kernel filter types are `ScopeFilter` (binary) and `ParentScopeFilter` (binary + direct parent). No ancestor or lineage attribute exists. [V] `bombini-detectors-ebpf/src/filter/scope.rs`.

**It has a per-process state store, but not task storage.**
- `PROCMON_PROC_MAP` is a pinned `LruHashMap<u32 /*tgid*/, ProcInfo>`, shared by bpffs pin between procmon and filemon. [V] `procmon/main.rs:72-73`, `filemon/main.rs:61`, `bombini/src/detector.rs:23-24`.
- Its default size is **8192** entries. [V] `install/config/config.yaml:18`.
- No `TASK_STORAGE` map is used anywhere. The name appears only as an enum value in kernelmon event decoding. [V] repo search.
- On `sched_process_fork` (a BTF tracepoint), the child's `ProcInfo` is created by **copying** the parent's filename, binary_path and args. [V] `procmon/main.rs:793-844`.
- So "inherit a tag" is mechanically a new `ProcInfo` field, copied at fork and preserved at exec [I].

**Weaknesses of that store for a security tag** (all [I] from the code above unless marked):
- **LRU eviction drops state.** Under process churn above 8192 tracked tgids, the kernel may evict a tagged process's entry. A child forked afterwards finds no tracked ancestor within 4 `real_parent` hops and gets **no entry at all** (`execve_find_parent` loops `0..4`, then `try_fork` returns `Err(-1)`) [V for the loop and the error path; the eviction scenario is I].
- **A missing entry means allow.** Every LSM hook starts with `PROCMON_PROC_MAP.get(pid)` and returns `Err(-1)` if the entry is missing. `event_capture!` maps any `Err` to `0`, which is allow. [V] `filemon/main.rs:299-303`, `bombini-detectors-ebpf/src/event_map.rs:136-141`. So an untracked process is unenforced. That is the opposite of what a lineage firewall needs.
- **Pre-existing processes** are seeded once from procfs at startup [V] `bombini/src/detector/procmon.rs:314-323`. Seeding cannot reconstruct a tag such as "descends from a `claude` that started before the agent" unless new code walks `/proc` ancestry [I].
- **The maintainers flag failure-path problems themselves.** Issue #357 says that in allow-list sandbox mode, an eBPF error before the sandbox check *skips* the event, i.e. fails open. Issue #390 raises possible races on the per-CPU scratch arrays used by LSM programs. [V] https://github.com/bombinisecurity/bombini/issues/357, /issues/390.

### 1.3 How extensible is it to new hooks and a new subject dimension?

- **Shape.** There is one eBPF binary per detector (`bin/{procmon,filemon,netmon,kernelmon,io_uringmon,sysenummon}/main.rs`) [V]. Each hook is a hand-written function with its own set of ~6–10 maps (rule array, name/path/prefix maps, parent maps, event maps), a filter struct, a userspace serializer and protobuf config, plus a lalrpop predicate grammar run by an in-kernel stack interpreter. [V] file tree; `procmon/main.rs` map list at lines 72-1064; `bombini/src/rule/predicate.lalrpop`; `bombini-detectors-ebpf/src/interpreter.rs`.
- **Adding a hook** is mostly mechanical copy-and-adapt of an existing hook [I]. Sizes: eBPF ~9.7k lines, userspace ~12k, common ~1.9k, tests ~2.4k [V `wc -l`].
- **Adding a lineage subject dimension** touches `ProcInfo` (a shared pinned struct, so every detector's object changes), the fork and exec handlers, a new attribute map and `CheckIn` arm in both scope filters, the grammar, the serializer and the docs. It is cross-cutting but tractable [I]. The FIXME on `ParentScopeFilter` says the scope filters are due for a refactor [V `scope.rs`], so such a patch may collide with planned work [I].
- **Hard limits:** 32 rules per hook, 16 operations per rule, 8 `in` operations per attribute. The bitmask is a `u8`. [V] `docs/src/configuration/rules.md:179-183`, `scope.rs` (`1 << in_op_idx` on `u8`).
- **Enforcement is a per-hook switch, not per-rule.** `sandbox.enabled` and `deny_list` sit at the hook level [V `rules.md:318-345`]. The design's P5 ("every rule ships in audit first") would need a per-rule action [I].
- **Policy changes need a restart.** "Currently, we have to restart the Bombini pod to change policies." [V] issue #360. Combined with §1.4, every policy change opens an enforcement gap [I].

### 1.4 What happens when its userspace stops?

**Enforcement stops. It fails open.**
- Programs are attached with `program.attach()?` and the link is never taken or pinned. No `take_link`, `pin()` or `PinnedLink` appears anywhere in `bombini/src`. [V] `bombini/src/detector/filemon.rs:285-291`, repo search.
- **Only maps are pinned**, under `/sys/fs/bpf/bombini` [V] `install/config/config.yaml:9`. On clean exit, a `defer!` removes the pin directory [V] `bombini/src/main.rs:73-76`. On the next start, a stale directory is detected via `flock` and deleted [V `main.rs:56-72`].
- **On SIGKILL or crash**, the kernel releases unpinned `bpf_link`s when their last fd closes, so the LSM programs detach [I: kernel semantics, not re-read]. A K1-style kill test would confirm this in minutes.
- **The ring buffer does not gate enforcement.** Events are built in a per-CPU scratch array and then `output()`-copied. If the ring buffer is full, the event is counted as lost but the verdict still applies [V] `event_map.rs:40-80,126-135`. While the daemon is alive, a slow consumer does not open the gate. That is good.

### 1.5 Activity, bus factor, code quality

- **Activity.** v1.2.0 released 2026-11-07, last push 2026-11-23, 80 stars, 11 forks. Six contributors in total: `anfedotoff` 388, dependabot 157, `Avgor46` 82, the rest small. [V] `gh api`.
- **Bus factor is about 1.** Since 2026-08-24: 63 human commits, **all by `anfedotoff`**, plus 28 dependabot commits. [V] `gh api repos/.../commits?since=2026-08-24`.
- **Positives:**
  - Edition 2024 Rust on aya 0.16, updated 2026-11-15 [V git log].
  - Integration tests run in Lima VMs on kernels **6.2, 6.8, 6.14 and 7.0** in CI [V `.github/workflows/ci.yaml`].
  - Comments mark verifier workarounds clearly (`<VERIFIER_ISSUE>`) [V].
  - A `--validate` mode works without root [V `main.rs:35-39`].
- **Negatives:**
  - About 222 `unwrap()` calls in userspace, some on load paths (e.g. `process::all_processes().unwrap()`) [V count, `procmon.rs:314`].
  - Correctness fixes to *enforcement* matching landed only on 2026-11-22: "query the egid map with the egid key in bprm_check" and "match bprm_check credential keys by rule index" [V git log]. The sandbox path is young.
  - The minimum kernel is 6.2 [V `detector.rs:47-49`]. The design targets 5.14 (RHEL 9).
- **Re-checked (2026-12-09):** v1.2.0 is still the latest release. Since 2026-11-24 there are 2 human commits, both by `anfedotoff` ("assorted fixes for aya-ebpf 0.3.0", 2026-11-27), plus dependabot bumps. Issues #357, #360 and #390 are all still open. Nothing touches link pinning, the state store or runtime rule updates. [V] https://github.com/bombinisecurity/bombini/releases , `gh api repos/bombinisecurity/bombini/commits?since=2026-11-24`, `gh issue list`.
- **Impression [guess]:** a competent, actively maintained one-person project with good CI. Its priorities are K8s-flavoured detection plus optional sandboxing, not fail-semantics-first enforcement.

---

## 2. owLSM (Cybereason / LevelBlue)

Repo: https://github.com/Cybereason-Public/owLSM · Docs: https://cybereason-public.github.io/owLSM/

- **Licence: GPL-2.0, for userspace and eBPF alike.**
  - `LICENSE` is the GPLv2 text; the README says "licensed under the GNU General Public License v2.0 (GPL-2.0)" [V `README.md:121-128`].
  - Every BPF program declares `char LICENSE[] SEC("license") = "GPL";` [V e.g. `src/Kernel/Programs/syscall_monitoring/on_fork.bpf.c:87`].
  - Bundled third-party code is mostly MIT (nlohmann json and others) [V `THIRD_PARTY_LICENSES`, SPDX scan].
  - Neither the README nor the files say "only" vs "or later". owLSM's own sources carry no SPDX headers [V by absence].
- **Process context in rules: process plus direct parent only.**
  - Rule fields are `process.*` and `parent_process.*` (path, filename, cmd, shell_command, uids, file owner/mode/suid…) [V `docs/GithubPages/rules.md:640-700`].
  - The only reference above the parent is **`parent_process.ppid`, the grandparent's numeric PID** [V `rules.md:681`]. There are no grandparent attributes, no ancestor walk and no user-defined inherited tags.
- **Internals.** owLSM keeps an `alive_processes` hash keyed by PID and a `dead_processes` LRU keyed by a unique process id [V `docs/GithubPages/architecture/process-cache.md`]. One flag *is* inherited: anti-tampering "protection is **inherited** by child processes — but only for children created *after* owLSM has started monitoring" [V `docs/GithubPages/configuration.md:299-303`]. So the mechanism exists internally but is not exposed as a rule dimension. No task storage is used [V repo search].
- **Failure behaviour.** No `bpf_link__pin`, `bpf_object__pin` or `bpf_map__pin` appears in `src` [V repo search], so enforcement presumably ends with the process [I].
- **Activity.** v0.13.0 on 2026-11-18, 282 stars, 3 contributors. Since 2026-08-24 all 23 commits are by one person, `ArielSilver99` [V `gh api`]. **(2026-12-09)** v0.14.0 shipped on 2026-12-07: faster CI, K8s TCP tests, rename-source support in company rules, and libbpf 1.8.0. Nothing changes the licence or the parent-only rule context [V https://github.com/Cybereason-Public/owLSM/releases/tag/v0.14.0].
- **Fit.** It confirms design-doc §6 approach 3: C plus GPL-2.0, a vendor-run roadmap, and adding lineage means changing their process cache and rule generator [I].

---

## 3. Tetragon: does `followChildren` give lineage-based enforcement on a bare host?

Docs: https://tetragon.io/docs/concepts/tracing-policy/selectors/ (source: `docs/content/en/docs/concepts/tracing-policy/selectors.md`)

**Yes, in a limited form.** A `TracingPolicy` loaded from a file on a systemd host can combine:
- an `lsmhooks: - hook: file_open` with a `file` argument [V `hooks.md` "LSM BPF"];
- `matchBinaries: [{operator: In, values: [/path/to/agent], followChildren: true}]` [V `selectors.md:413-428`];
- `matchArgs` on the path [V];
- `matchActions: Override argError: -1` (Override is supported on `lsmhooks`) [V `selectors.md:1175-1183`].

Together these deny the open for that binary and all its descendants [I: assembled from documented pieces, not run].

**How inheritance works.**
- Each tracked process's `execve_map` entry carries a `mb_bitset`. On exec, the parent's bits are ORed into the child (`update_mb_bitset`). `binary_reset()` deliberately leaves `mb_bitset` unzeroed so the bits survive `exec`. [V] https://github.com/cilium/tetragon/blob/main/bpf/process/bpf_mbset.h, `bpf/process/types/basic.h:336-351`.
- Bits are only ever ORed in, so re-parented orphans keep them [I].
- It is a hash keyed by TGID, not task storage [V `basic.h:354`].

**Limits:**
- Documented: at most **64** `followChildren` sections; operators `In`/`NotIn` only; children created before the policy are not matched [V `selectors.md:426-430`].
- The last limit looks partly stale. Commit `b2f5024fb2` (2025-07-07, "Add support to follow children of old process") adds a generation counter plus an ancestor walk on kernels ≥5.11 (`update_mb_task`) [V commit message]. The walk only checked the *direct* parent until fix `e8735e1d2d` on 2026-10-30 [V commit message]. It also matches ancestors' *binary paths* in `execve_map`, so pre-existing trees whose ancestors already exited are probably missed [I].
- **`matchBinaries` matches the interpreter, not the script** [V `selectors.md`, "Scripts with shebangs" caution]. npm, npx, pip and Node-installed agent CLIs all resolve to `node` or `python`, so "descendant of an npm lifecycle script" and "argv[1] is `claude`" cannot be expressed [I].
  - **Correction (2026-12-09):** half of that is stale. v1.8.0 (2026-10-30) added `matchCmdArgs`, which filters on the *current* process's argv: up to 5 filters per selector, indexes 0–31 excluding argv[0], only the first 256 bytes cached, and it needs large-program support (≥5.3) [V https://github.com/cilium/tetragon/releases/tag/v1.8.0 , PR #5442 merged 2026-09-01, `selectors.md` "Command-line arguments filter"]. So "this `node` process has argv[1] ending in `claude`" is now expressible at the hook. Still not expressible: making that argv condition *inherit* to descendants. `followChildren` bits are set by `matchBinaries` path matches only, and no documented selector feeds argv into `mb_bitset` [I from `selectors.md` and `bpf_mbset.h`]. The lineage half of the claim stands.
- **One `matchBinaries` per selector** (`+kubebuilder:validation:MaxItems=1`) [V `pkg/k8s/apis/cilium.io/v1alpha1/types.go:185-191`]. "Lineage = agent AND opener ∉ {ssh, gh}" (design §11 Q1) would need `matchParentBinaries` with `followChildren` for the lineage plus `matchBinaries NotIn` for the opener. `matchParentBinaries` needs `--parents-map-enabled`, which the docs warn costs extra memory [V `selectors.md:507-560`]. Plausible but unverified [I].
- **No conditional tagging.** A tag cannot be set from exec-time conditions such as "no TTY in the parent chain" or "permission-skip flags in argv" (design G2) [I: no such selector in the docs I read].
  - **Update (2026-12-09):** v1.8.0 added stateful policies: an `UpdateState` action sets a named `u64`, and a `matchStates` selector (`Equal`/`NotEqual`) checks it from another hook [V https://github.com/cilium/tetragon/releases/tag/v1.8.0 , PR #5776 merged 2026-10-29, `selectors.md` "matchStates"]. It is not a per-process tag. `tg_state_map` is keyed by the state's index from the policy action, not by PID or task (`state_key = actions->act[...]`), so a set state is one policy-wide latch for every process the policy covers [V `bpf/process/generic_maps.h:102-111`, `bpf/process/generic_calls.h:1167-1185`]. So the conclusion holds: no conditional, inherited, per-subtree tag.
- **In-kernel CEL (2026-12-09).** v1.7.0 (2026-04-29) added CEL compiled to BPF (PR #4504, kprobes only at first). v1.8.0 added the `matchCEL` selector plus more operators [V https://github.com/cilium/tetragon/releases/tag/v1.7.0 , /v1.8.0]. Operands are integer args and data only (arithmetic, comparison, logic, bitwise, byte order), with a pool of 8 expressions per policy [V `selectors.md` "matchCEL"]. It adds nothing for string, argv or lineage conditions [I].
- **Fail-static is available.** `--keep-sensors-on-exit` keeps programs pinned under `/sys/fs/bpf/tetragon` after the daemon exits, enforcing with no events [V https://tetragon.io/docs/concepts/enforcement/persistent-enforcement/, `docs/data/tetragon_flags.yaml:197-199`]. This corrects report 02's "doesn't state fail-open/closed" for the case where this flag is used.
  - **Version caveat (2026-12-09), affects the K1 plan below:** for `lsmhooks` this works only from **v1.8.0**. Before PR #5254 (merged 2026-07-13), `--keep-sensors-on-exit` pinned programs and maps but not LSM *links*, so LSM enforcement detached when the agent exited. kprobe `Override` policies did survive. [V https://github.com/cilium/tetragon/pull/5254 , listed in the v1.8.0 notes; not in the v1.7.1 notes https://github.com/cilium/tetragon/releases/tag/v1.7.1]. A K1 run on 1.7.x would wrongly show Tetragon failing open.
- **Health.** v1.8.0 (2026-10-30), 100+ contributors, Apache-2.0 [V `gh api`]. Still the latest release on 2026-12-09 [V https://github.com/cilium/tetragon/releases].

**Use for us [I]:** a no-code prototype. On the owner's desktop, an afternoon of TracingPolicy YAML can run K3 (audit credential opens by descendants of the agent binary) and K1 (kill the daemon with and without `--keep-sensors-on-exit`, observe behaviour). Use Tetragon **≥ v1.8.0** for K1 (see the version caveat above). That validates the threat value before any aya code exists.

---

## 4. StrongDM Leash

Repo: https://github.com/strongdm/leash · Site: https://leash.strongdm.ai/

- **Licence.** Userspace is Apache-2.0 (`LICENSE`, GitHub API) [V]. The BPF C files carry `// SPDX-License-Identifier: GPL-2.0` and `SEC("license") = "GPL"` [V `internal/lsm/bpf/lsm_open.bpf.c:1,34`].
- **Bare host: not as shipped.**
  - The README's first requirement is "Docker, Podman, or OrbStack". Leash "wraps AI coding agents in containers" and runs a separate privileged manager container [V `README.md`, `docs/design/SECURITY-MODEL.md`].
  - The daemon is reachable through a "secret" `--daemon` flag [V `cmd/leash/main.go:31`] and takes `--cgroup <path>` / `LEASH_CGROUP_PATH` [V `internal/leashd/runtime.go:173-179`]. You could in principle point it at a host cgroup such as a `systemd-run --scope` unit. That path is undocumented and untested [I].
- **Subtree scoping: cgroup subtree, not process lineage.**
  - The BPF check is `bpf_get_current_cgroup_id()` looked up in an `allowed_cgroups` map that "userspace populates with all descendant cgroup IDs" [V `lsm_open.bpf.c:111-131`].
  - The Cedar docs say: "Policies apply at the Leash container/cgroup scope; per-principal enforcement not yet available" [V `docs/design/CEDAR.md:360`].
  - A process subtree that is not in its own cgroup cannot be targeted [I]. Under systemd user-delegated cgroups, a process can often move itself to another cgroup the user owns. That makes cgroup scoping weaker than inherited task tags against same-uid code [I].
- **Activity.** Last commit 2026-04-06 (latest release v1.1.7, 2026-03-11); **zero commits since**. 7 contributors, `jaytaylor` 51 of 77 [V `gh api`]. It looks dormant [I]. Re-checked 2026-12-09: still `fd8e0c1` / v1.1.7, not archived [V `gh api repos/strongdm/leash`].
- **Fit:** none as a base. Cedar is worth a look as a policy language later [guess].

---

## 5. A finding that affects "build on aya": aya has no TaskStorage map type

- On aya `main`, the kernel side (`ebpf/aya-ebpf/src/maps/`) has `cgroup_storage` but no task, inode or sk storage. The userspace side (`aya/src/maps/`) has `inode_storage`, `sk_storage` and `cgrp_storage`, **but no task storage** [V `gh api repos/aya-rs/aya/contents/...`].
- PR #1485, "Implement BPF_MAP_TYPE_TASK_STORAGE on kernel side", has been **open** since 2026-02-22. PR #1161, the userspace task storage map type, was **closed unmerged** on 2026-07-09 [V `gh pr view`]. Re-checked 2026-12-09: both map directories on `main` still lack task storage, #1485 is still open with no update since 2026-02-22, and no newer task-storage PR exists [V `gh api .../contents`, `gh pr view 1485`, `gh search prs --repo aya-rs/aya 'task storage'`].
- The raw helper `bpf_task_storage_get` is generated in `aya-ebpf-bindings` for every arch [V code search]. So `lineage` can hand-declare a `BPF_MAP_TYPE_TASK_STORAGE` map and call the helper unsafely today [I], but it would be the first thing to write.
- **This is the natural upstream contribution:** finish #1485 (or an equivalent). It helps the whole aya ecosystem, Bombini included, and removes a local `unsafe` shim [I].
- Bombini, owLSM and Tetragon all use PID/TGID-keyed hashes, not task storage [V]. That is a small design differentiator for `lineage`: no eviction, and storage that is freed with the task [I: kernel semantics of task-local storage].

---

## 6. Options compared

| Option | What you get | What it costs / where it conflicts with the design | Verdict |
|---|---|---|---|
| **Scratch on aya** | Every P1–P7 property designed in from day one: task-storage tags, pinned links plus a watchdog, per-rule audit/enforce, atomic map swap, `plan` replay | Write the loader, CO-RE helpers, path extraction and a CI kernel matrix yourself (Bombini shows that is several thousand lines [V size]) | **Recommended**, borrowing from Bombini/Tetragon as below |
| **Fork Bombini** | ~24k lines of working aya + BPF-LSM Rust, Apache-2.0, kernel CI matrix | Would replace or rework: the state store (LRU hash, fail-open on miss), failure paths (#357), link pinning, per-hook enforce switch, restart-to-update (#360), 32-rule/8-`in` limits, 6.2+ kernel floor. Carries K8s, netmon, io_uring and sysenum code that `lineage` lists as non-goals. A fork diverges at once, and you inherit an Apache-2.0 eBPF/GPL-declaration question [I] | **No** |
| **Contribute lineage to Bombini upstream** | Users and code review from an existing project | Its maintainer (bus factor ~1) owns the roadmap. P1/P2/P5 need core semantics changed, not a feature added. Your differentiator becomes a scope attribute in someone else's tool [guess] | **No** for the core. Maybe later: a small "inherited tag" scope attribute PR as goodwill or interop |
| **Contribute to aya** (`TaskStorage`) | Removes the main `unsafe` shim; reputation in the ecosystem you depend on | Upstream review latency (PR #1485 open 9 months) [V] | **Yes**, in parallel with phase 1; hand-declared map meanwhile |
| **Build on owLSM** | Strongest existing BPF-LSM enforcement, Sigma-ish rules | GPL-2.0 C, parent-only context, vendor roadmap | **No** (as design §6 already decided) |
| **Tetragon as a base** | Mature, fail-static option, `followChildren` | Go + K8s platform, not one static Rust binary; cannot express *inherited* argv/script/TTY/PKG_INSTALL tags (v1.8 `matchCmdArgs` sees only the current process's argv; `matchStates` is policy-wide); one `matchBinaries` per selector | **No** as a base. **Yes as a prototype rig** for K1/K3 now, on **≥ v1.8.0** (LSM links persist only from there, §3) |
| **Leash** | Agent-focused UX, Cedar | Container-only, cgroup scope, dormant since 2026-04 | **No** |
| **Interop** | ECS JSON events consumable by Wazuh/Fluent Bit (already in design P6) | — | Keep P6. Optionally document how to express `lineage`'s simplest rules as Tetragon policy for K8s users [guess: low value until there are users] |

### What to borrow, concretely
1. **Bombini (Apache-2.0, keep its NOTICE and licence header on copied files):**
   - userspace aya loading patterns, including shared pinned maps via `reuse_shared_pinned_maps` (`bombini/src/detector.rs`);
   - the `flock`-on-bpffs-dir single-instance guard (`main.rs:53-79`);
   - `bpf_d_path` usage in `file_open`;
   - the Lima-on-GitHub-Actions kernel matrix (`.github/workflows/ci.yaml`).

   Read and reimplement its eBPF code rather than copying it, because of the licence question in §1.1.
2. **Tetragon:**
   - the "OR the parent bitset in, never zero it on exec" inheritance rule (`bpf_mbset.h`, `basic.h:336-351`). It is the same idea as `lineage` tags, and its edge cases (pre-existing processes, generation counters) are a ready-made test list;
   - the persistent-enforcement layout (pinned under bpffs, move-to-`_old` on restart, then swap) as a model for design §7's fail-static plus watchdog.
3. **owLSM:** nothing to copy (GPL-2.0). Read only for ideas, e.g. its alive/dead process caches.

---

## 7. Strongest case against this recommendation, checked

- **Claim:** "Forking Bombini saves months; you can fix the semantics in the fork."
- **Check:** the fixes needed are the state store, the fail-open error path in every hook (`event_capture!` maps `Err` to allow), link pinning, per-rule actions and live policy swap [V §1.2–1.4]. They touch `event_map.rs`, every hook in `filemon`/`procmon`, `ProcInfo`, the interpreter and the config proto. That is most of the eBPF crate.
- **What is left as pure savings:** the loader, CO-RE shim, path helpers and CI. I estimate those at a few thousand lines [guess]. They can be borrowed without forking.
- **Conclusion:** the claim does not survive. **Residual risk:** I have not run Bombini. If K1 on a real host showed links surviving a kill (it should not, per §1.4), the failure-semantics part of this argument would weaken.

---

## 8. Open items and blockers

- **Not run:** no binary was built or executed. The fail-open-on-exit claims for Bombini and owLSM come from code reading [I]. A 10-minute K1 per tool would make them [V].
- **Licence question, not legal advice:** Apache-2.0 eBPF source loaded with a GPL declaration (Bombini via aya's default), and what that means if we copy it. Design §11 Q3 should also settle whether our own eBPF crate states `Dual MIT/GPL` explicitly. It should, rather than relying on aya's silent "GPL" default [I].
- **aya `TaskStorage`:** not in aya. Plan a hand-rolled map plus helper wrapper in phase 1, or upstream #1485 first.
- **Kernel floor:** task storage for BPF-LSM needs ≥5.11 [I: kernel history, not re-read]. The design's 5.14 floor is consistent. Bombini's 6.2 floor would have raised it had we forked.
- **Design §11 Q2 (ownership)** still blocks any public contribution, upstream PRs included.

---

## Sources (all read 2026-11-24)

- Bombini repo at `d4b1a99`: https://github.com/bombinisecurity/bombini (files cited inline); issues #357, #360, #390: https://github.com/bombinisecurity/bombini/issues
- aya-obj default licence: https://github.com/aya-rs/aya/blob/main/aya-obj/src/obj.rs ; aya map dirs: https://github.com/aya-rs/aya/tree/main/ebpf/aya-ebpf/src/maps , https://github.com/aya-rs/aya/tree/main/aya/src/maps ; PRs https://github.com/aya-rs/aya/pull/1485 , https://github.com/aya-rs/aya/pull/1161
- owLSM repo at `3cce4db`: https://github.com/Cybereason-Public/owLSM (`LICENSE`, `README.md`, `docs/GithubPages/rules.md`, `configuration.md`, `architecture/process-cache.md`)
- Tetragon: selectors https://github.com/cilium/tetragon/blob/main/docs/content/en/docs/concepts/tracing-policy/selectors.md ; hooks https://github.com/cilium/tetragon/blob/main/docs/content/en/docs/concepts/tracing-policy/hooks.md ; persistent enforcement https://tetragon.io/docs/concepts/enforcement/persistent-enforcement/ ; `bpf/process/bpf_mbset.h`, `bpf/process/types/basic.h`, `pkg/k8s/apis/cilium.io/v1alpha1/types.go`, `docs/data/tetragon_flags.yaml` ; commits `b2f5024fb2`, `e8735e1d2d`
- Leash repo at `fd8e0c1`: https://github.com/strongdm/leash (`README.md`, `docs/design/SECURITY-MODEL.md`, `docs/design/CEDAR.md`, `internal/lsm/bpf/lsm_open.bpf.c`, `internal/leashd/runtime.go`, `cmd/leash/main.go`)
- GitHub API metadata, contributor and commit counts: `gh api repos/<owner>/<repo>`, `/contributors?anon=1`, `/commits?since=2026-08-24T00:00:00Z`

### Added in the 2026-12-09 refresh

- Tetragon releases: v1.7.0 (2026-04-29) https://github.com/cilium/tetragon/releases/tag/v1.7.0 ; v1.7.1 (2026-08-25) https://github.com/cilium/tetragon/releases/tag/v1.7.1 ; v1.8.0 (2026-10-30) https://github.com/cilium/tetragon/releases/tag/v1.8.0
- Tetragon PRs: #4504 CEL in BPF https://github.com/cilium/tetragon/pull/4504 ; #5254 pin LSM links https://github.com/cilium/tetragon/pull/5254 ; #5442 `matchCmdArgs` https://github.com/cilium/tetragon/pull/5442 ; #5776 stateful policies https://github.com/cilium/tetragon/pull/5776
- Tetragon source on `main`: `docs/content/en/docs/concepts/tracing-policy/selectors.md` ("Command-line arguments filter", "matchCEL", "matchStates", "UpdateState action"), `bpf/process/generic_maps.h`, `bpf/process/generic_calls.h`
- owLSM v0.14.0 (2026-12-07): https://github.com/Cybereason-Public/owLSM/releases/tag/v0.14.0
- Bombini releases and issues: https://github.com/bombinisecurity/bombini/releases , issues #357/#360/#390 (still open)
- aya PR #1485: https://github.com/aya-rs/aya/pull/1485
