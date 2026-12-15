# Design: narrowing self-protection so tagged tooling works on objects that are not trueroot's

Reader: the repo owner, deciding which of four reliefs to build. Doc type: design, no implementation. Out of scope: the refused program-type list itself (`KERNEL_PROG_TYPES`), module and kexec loads, the `trueroot.self` file class, and anything for untagged root (trusted by the threat model, `docs/spec.md` "Threat model").

Labels: **[V]** verified in this repo at `4636cd1` (file:line given) or in the fedora probe run of 2026-12-09 (7.2, enforce, one run; recorded in `docs/limitations.md` on branch `docs-selfprot-side-effects`). **[I]** inferred from verified facts or from general kernel and tool knowledge, not checked here. **[G]** recalled from kernel, libbpf or bpftool source without re-reading it; each one is checked by the RED test before code depends on it.

## 0. Summary

| # | Relief | Reopens | Recommendation |
|---|---|---|---|
| i | `BPF_OBJ_GET` of pins that are not trueroot's | Link detach, if done by path | Allow read-only `BPF_OBJ_GET` now (sound, small); defer a full fix to an inode-identity check; reject a path-prefix check |
| ii | `*_GET_FD_BY_ID` only for trueroot's ids | Nothing new: **already the behaviour** | Answer trueroot's own ids with `-ENOENT` instead of `-EPERM`, so enumerators skip them |
| iii | `perf record -a` flood (170 records) | Loss of evidence, if quieted | Collapse repeats per (tgid, hook, target, arg) in a time window, with a count; do not quiet |
| iv | libbpf feature-probe noise (1 to 5 records per tool) | Loss of evidence, if quieted | Keep refusing and recording; mark probe-shaped loads so the feed can rank them down |

The brief's premise for (ii) is wrong, and the reason matters for the fix: the hooks already refuse only trueroot's own ids. `bpftool prog list` exits 255 because bpftool stops its walk at the first error that is not `ENOENT`, not because other ids are refused.

## 1. Where the refusals are today [V]

- Who is decided: a lineage with any of `tags::SELF_GUARDED` (`crates/trueroot-ebpf/src/selfprot.rs:34`); everything else returns 0 in `verdict` (`selfprot.rs:101-110`).
- `verdict(hook, target, arg, quiet)` (`selfprot.rs:101-137`): one `RawSelfProtection` record unless `quiet`, `-EPERM` while enforcing. `quiet` is used once, for `PTRACE_MODE_NOAUDIT` (`selfprot.rs:76-80`, `:165`).
- `bpf` hook, `on_bpf` (`selfprot.rs:177-205`): `BPF_OBJ_GET` of **any** pin (`:179`, target 0), `BPF_LINK_GET_FD_BY_ID` only for ids in `SELF_IDS` of kind `LINK` (`:180-189`), `BPF_PROG_LOAD` of `KERNEL_PROG_TYPES` (`:52-64`, `:191-200`).
- `bpf_map` hook (`selfprot.rs:213-221`) and `bpf_prog` hook (`selfprot.rs:227-237`): refused only when the object's id is in `SELF_IDS` (`is_self`, `selfprot.rs:89-92`). These hooks run when the kernel makes a new fd for the object, whatever the route: by id, by pin, or otherwise [I: `security_bpf_map` from `bpf_map_new_fd`, `security_bpf_prog` from `bpf_prog_new_fd`].
- `SELF_IDS` (`crates/trueroot-ebpf/src/maps.rs:186`, 256 entries) holds the daemon's map, program and link ids, written by `loader::write_self_ids` (`crates/trueroot/src/loader.rs:1964-2010`). Map ids come from the pins under `/sys/fs/bpf/trueroot/maps`, links from the loader's pinned and unpinned sets (`loader.rs:50` is `PIN_ROOT`).
- Links have no LSM hook of their own; that is why `on_bpf` decides `BPF_LINK_GET_FD_BY_ID` itself (`selfprot.rs:36-40`) and why `BPF_OBJ_GET` is refused wholesale: before the path is resolved, the hook cannot tell a link pin from any other.
- The record (`crates/trueroot-common/src/lib.rs:749-761`) has `hook`, `effective`, `target`, `arg`, all `u32`. Userspace renders it in `EntityCache::self_protection` (`crates/trueroot/src/entity.rs:1178-1229`).

## 2. (i) `BPF_OBJ_GET` for pins outside `/sys/fs/bpf/trueroot`

**Seen [V]:** a tagged `bpftool prog load dev.o /sys/fs/bpf/probe_dev type cgroup/dev` loads (cgroup_device is allowed) and then fails to reopen its own pin: `bpf obj get (/sys/fs/bpf/probe_dev): Operation not permitted`.

**What the refusal protects:** only link pins. A map pin or a program pin reaching `bpf_map_new_fd` or `bpf_prog_new_fd` is decided again, by id, in `bpf_map` or `bpf_prog` [V for the hooks, I for the call path]. A link fd lets the holder `BPF_LINK_DETACH` trueroot's hook [I].

Three ways to narrow it:

- **(i-a) Path prefix (reject).** Read `attr->pathname` (a user pointer) in `on_bpf` and allow when it is not under `/sys/fs/bpf/trueroot/`. Unsound against the threat model's adversary (tagged root): the string can be rewritten by another thread between the hook's read and the kernel's `user_path_at` (TOCTOU); a bind mount of `/sys/fs/bpf` or of the pin root (bpffs mounts are not decided, `docs/limitations.md`) gives the same inode another path; bpffs symlinks, `..`, and `path_fd` with a relative path (6.5+, [G]) do the same. Every one of these turns back into a link detach.
- **(i-b) Read-only gets (recommend now).** Allow `BPF_OBJ_GET` when `attr->file_flags` (offset 12 of the kernel's copy, no user pointer, no race [G for the offset]) asks for `BPF_F_RDONLY` or `BPF_F_WRONLY`. The kernel then refuses a link or a program pin itself with `EINVAL`, since both must be opened read-write [G: `bpf_obj_get_user` in `kernel/bpf/inode.c`], and a map pin reaches `bpf_map`, which still refuses trueroot's maps by id. Reopens nothing [I, pending the RED test]. Helps only map consumers that open read-only; it does **not** fix the probe's case (a program pin is read-write).
- **(i-c) Decide on the resolved inode (spike).** `bpf_obj_do_get` calls `path_permission` on the resolved pin before making the fd [G], so an `inode_permission` LSM program can refuse when the inode is one of trueroot's link pins: filter on `i_sb->s_magic == BPF_FS_MAGIC`, then look up `(s_dev, i_ino)` in a new `SELF_PINS` set the loader fills by `stat`ing its link pins (next to `write_self_ids`). Bind mounts, symlinks and `..` all reach the same inode; no user memory is read. Then `on_bpf` stops deciding `BPF_OBJ_GET`. Costs: `inode_permission` runs for every path component of every lookup on the host, so even an early-return program adds a trampoline per call [I]; the W1 open-cost scenario (`w1_open_cost_reported`) is the measurement. Also a new optional hook group and a `SELF_PINS` map.

**RED-first test plan** (a new scenario beside `selfprot_tagged_denied`; helper `bpf-obj-get` exists, `crates/trueroot-vmtest/src/main.rs`):
1. RED for (i-b): tagged `bpf-obj-get <trueroot map pin> rdonly` must return `EPERM` with a `bpf_map` record (passes today: guards the regression), and tagged `bpf-obj-get <own map pin> rdonly` must return `ok` (fails today, `EPERM` from `bpf`). A new helper flag passes `file_flags`.
2. Kill test for (i-b): tagged `bpf-obj-get <trueroot link pin> rdonly` must not return a usable fd: `EINVAL` expected; if it returns `ok`, (i-b) is wrong and is not shipped.
3. RED for (i-c): tagged reopen of its own cgroup_device pin returns `ok` (fails today); tagged `bpf-obj-get` of a trueroot link pin returns `EPERM` through the original path, through a bind mount of `/sys/fs/bpf/trueroot` at `/var/tmp/sp-bind`, and through a symlink created in bpffs, each with a record.

**Open for the owner:** (1) Ship (i-b) alone and keep documenting the program-pin case? (2) Is the `inode_permission` cost worth a spike, or is the pin-reopen case accepted as a side effect?

## 3. (ii) by-id gets refused only for trueroot's ids

**Seen [V]:** `bpftool prog/map/link list` exit 255 at the first trueroot id with `Error: can't get prog by id (173): Operation not permitted`.

**Already true [V]:** `on_bpf_map` and `on_bpf_prog` return 0 unless `is_self` (`selfprot.rs:213-237`); the link case likewise (`selfprot.rs:180-189`). Id 173 was one of trueroot's programs [I: the probe's 29 `bpf_prog` records in `perf record` were on trueroot program ids].

**Proposal:** return `-ENOENT` instead of `-EPERM` from `verdict` when the hook is `bpf_map`, `bpf_prog`, or `bpf` with `BPF_LINK_GET_FD_BY_ID`. bpftool's list loop skips an id whose get fails with `ENOENT` (the object went away between `GET_NEXT_ID` and the get) and stops on anything else [G: `do_show` in bpftool's `prog.c`, `map.c`, `link.c`]; perf's BPF event synthesis has the same skip [G]. A BPF LSM program may return any value in `[-MAX_ERRNO, 0]` [G]. The record is unchanged: `effective: denied`.

**Threat reopened:** none; every fd that is refused today stays refused. What changes is what a tagged process is told: trueroot's objects look absent, not forbidden. An untagged admin still sees them.

**Not proposed:** allowing trueroot's own program fds. A program fd lets the holder `BPF_PROG_TEST_RUN` trueroot's cgroup programs with crafted input, which can write the maps they own, and `BPF_LINK_CREATE` them on other cgroups [I]; deciding those commands needs the fd resolved to a program inside the `bpf` hook, which another thread can race with `dup2` [I]. Map fds without `FMODE_WRITE` are not proposed either until it is checked whether a read-only map fd can be handed to a loaded (allowed) socket-filter program that then writes the map [G: whether the verifier checks the fd's mode].

**Still lost [V]:** bpftool's `pids` column. Its pid iterator is a tracing program, refused by type; a tracing program can call `bpf_task_from_pid` + `bpf_send_signal_task` from 6.13 (`selfprot.rs:44-51`), so it stays refused.

**RED-first test plan:**
1. RED: tagged `bpftool prog list` exits 0, and no id in its output is a trueroot program id (read untagged from the daemon's status or `SELF_IDS`). Fails today (255). Same for `map list` and `link list`.
2. Guard: tagged `bpf-map-fd-by-id <trueroot map id>` returns `ENOENT` (today `EPERM`; the existing `map_by_id` case in `sp_cases`, `crates/trueroot-vmtest/src/scenarios/prevention.rs:2828`, changes its expected word) and leaves a `denied` `bpf_map` record; `bpf-map-fd-by-id own` stays `ok` (`prevention.rs:2831`).
3. Audit mode: the same gets succeed with `effective: audit` (unchanged).

**Open for the owner:** (3) Is hiding (ENOENT) acceptable, or should a tagged process be told plainly that it was refused? The failure table and `docs/limitations.md` would have to say which.

## 4. (iii) the `perf record -a` flood

**Seen [V]:** `perf record -e sched:sched_switch -a sleep 0.1` exits 0 and leaves 170 denied records: 29 `bpf_prog` on trueroot program ids and 141 `ptrace_access_check` on "daemon pid N, ptrace mode 9" (`PTRACE_MODE_READ | PTRACE_MODE_FSCREDS`). Mode 9 has no `NOAUDIT` bit, so `on_ptrace` records it (`selfprot.rs:159-166`). That these come from perf reading `/proc/<pid>/task/<tid>/maps` for every thread and enumerating BPF programs to synthesize events is [I].

Options:

- **(iii-a) Quiet READ-mode checks (reject).** Treat `PTRACE_MODE_READ` without `ATTACH` as quiet. Loses the only signal of a tagged read of `/proc/<daemon>/environ`, which on fedora 7.2 succeeds despite the verdict (`docs/limitations.md`, Self-protection).
- **(iii-b) Collapse repeats (recommend).** In `verdict`, before reserving a record, look up `(tgid, hook, target, arg)` in a new LRU hash `SELF_SEEN` (value: first-seen ns, count). Within a window W (proposal: 10 s) bump the count and emit nothing; the first record after the window carries the count of those it replaced. The 141 ptrace checks share one key (target is the daemon's tgid, not the thread [V: `on_ptrace` passes `d`]), so they become one record. The 29 `bpf_prog` records have 29 different targets (one per trueroot program id), so they stay 29, with or without (ii); keying the by-id gets (`bpf_prog`, `bpf_map`, the link case of `bpf`) on `(tgid, hook)` only, with the first id as target, brings them to 1.
- The verdict (deny) is never collapsed, only the record.

**Threat reopened:** an attacker gets one record per key per window instead of one per attempt; the count keeps the volume visible. A per-tgid key means a fork per attempt defeats the collapse, which only costs log volume, the status quo.

**Code points:** `verdict` (`selfprot.rs:101-137`); a new map next to `SELF_IDS` (`maps.rs:186`) and its name in `trueroot_common::maps` (`lib.rs:319`, `:418`); a `suppressed: u32` field in `RawSelfProtection` (`lib.rs:749-761`, size pinned in `crates/trueroot-common/tests/layout.rs:117`); `SelfProtInfo` (`crates/trueroot-events/src/ecs.rs:255`) and `entity.rs:1178-1229` to carry it; the ECS golden, which may need `SCHEMA_VERSION` (`crates/trueroot-events/src/lib.rs:44`) bumped.

**RED-first test plan:**
1. RED: tagged `perf record -e sched:sched_switch -a sleep 0.1` (fedora; perf is a package install, as in the probe) leaves at most 30 `self_protection` records in its lineage, and the `ptrace_access_check` ones carry a count summing to at least 100. Fails today (170, no count).
2. Guard: the existing `mem` case (`/proc/<daemon>/mem`, `prevention.rs` `sp_cases`) still gets its record when run once, and a second run after W gets another.
3. Unit: the entity renders the count in `lineage.self_protection` (`crates/trueroot/tests/pipeline.rs`, beside `self_protection_reason_names_hook_and_target`).

**Open for the owner:** (4) W, and whether the key should include the lineage's agent session instead of the tgid. (5) Schema bump or not for an additive field.

## 5. (iv) libbpf feature-probe noise

**Seen [V]:** every libbpf-based tool run tagged adds 1 to 5 denied `bpf` records, whether or not its own work is refused. Which probes these are is [G]: libbpf probes features such as BPF cookies, perf links and kprobe/uprobe multi-links by loading tiny tracepoint or kprobe programs with no name, types in `KERNEL_PROG_TYPES`.

**Why they cannot simply be allowed:** a four-instruction kprobe program can send a signal or, from 6.13, kill the daemon by pid (`selfprot.rs:44-51`); size does not make a load safe [I]. And quieting them by shape (tiny, unnamed) lets an attacker's tiny payload go unrecorded.

**Proposal:** keep the refusal and the record; mark the record `probe_shaped` when `insn_cnt` (offset 4 of the kernel's copy of the attribute) is at most 8 and `prog_name` (offset 48, 16 bytes, in the kernel's copy, no user pointer [G for `prog_name`'s offset; `prog_load` in `crates/trueroot-vmtest/src/main.rs` writes type, `insn_cnt` and `prog_flags` at offsets 0, 4 and 44, which the probe and `selfprot_tagged_denied` exercise]) is empty. The feed or a detection rule can then rank those down; nothing is lost. (iii-b)'s collapse removes repeats within one process; a tool run many times still leaves its probes once per run, keyed per tgid.

**Code points:** the `BPF_PROG_LOAD` arm of `on_bpf` (`selfprot.rs:191-200`) reads two more fields; the flag rides in `arg` (today the `bpf()` command, a small number, so a high bit is free) or in a new field; `entity.rs` (`prog_type_name`, `:1239`) and the reason string render it.

**RED-first test plan:**
1. RED: a new helper `bpf-prog-load kprobe-probe` (two instructions, no name, as `prog_load` does today) run tagged returns `EPERM` and its record says `probe_shaped`; fails today (no such marker).
2. Guard: `bpf-prog-load kprobe` with a name, or with 16 instructions, is `EPERM` and not marked.
3. Unit: `pipeline.rs` renders the marker; the contract golden shows where it sits.

**Open for the owner:** (6) Is a marker enough, or should probe-shaped refusals be collapsed per agent session (one per type per session)? (7) The threshold of 8 instructions.

## 6. Order

(ii) first: one-line change in `verdict`'s return for three hooks, no schema change, fixes the most visible breakage (bpftool exit 255). Then (i-b), then (iii-b) with (iv)'s marker in the same schema change. (i-c) only after the cost spike.

## 7. Owner decisions (2026-12-09)

1. Ship (i-b) alone; `docs/limitations.md` keeps the program-pin reopen case.
2. No (i-c) spike. The program-pin reopen is accepted as a documented side effect, to be revisited if dogfood shows tagged agents pinning programs.
3. (ii): trueroot's by-id gets answer `-ENOENT`. The failure table and `docs/limitations.md` say that a tagged process is told the object is absent.
4. (iii-b): W = 10 s, key `(tgid, hook, target, arg)`; by-id gets (`bpf_prog`, `bpf_map`, the link case of `bpf`) keyed `(tgid, hook)` with the first id as target.
5. Not asked: the new field changes the ECS golden, and `SCHEMA_VERSION`'s doc comment (`crates/trueroot-events/src/lib.rs:42-44`) says any golden change bumps it, so it is bumped.
6. (iv): the `probe_shaped` marker only; no per-session collapse.
7. (iv): `probe_shaped` = `insn_cnt <= 8` and an empty `prog_name`.

File:line references above were taken at `4636cd1`; several have moved on `main` (`RawSelfProtection` is now `crates/trueroot-common/src/lib.rs:866`, same shape). Re-read each one before editing.
