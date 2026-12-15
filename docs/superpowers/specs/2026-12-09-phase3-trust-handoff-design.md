# Design: Phase 3, trust handoff (provenance taint on files written by tagged lineages)

Reader: the repo owner, and whoever plans Phase 3 from this. Doc type: design, no implementation. Out of scope: information-flow tracking through untagged processes, the Docker socket and other IPC escapes, cross-host provenance (a tainted file pushed and cloned elsewhere), broodhall intent scopes (Phase 4), and any change to the W1–W5 builds already merged.

Labels: **[V]** verified in this repo at `9c3a526` (file:line or doc given) or on this host this session. **[I]** inferred from verified facts or from general kernel and tool knowledge, not checked here. **[G]** a guess or a recollection, not checked; each one is a spike, a kill test or an "Open for the owner" item before code depends on it.

## 0. Summary

- A **taint** is a small record attached to a file's inode: "the content of this inode was written (or the inode was placed here) by a process holding tags T, in session S". It is set in the kernel at open-for-write by a tagged lineage, and read in the kernel when a **consumer** opens or execs the file.
- The trust handoff is the moment a consumer that **lacks** one of the writer's tags uses the file. A consumer holding all the writer's tags (an agent running its own build output) is not a handoff and is never matched.
- Recommended store: **BPF inode storage** (volatile, no capacity limit, cannot collide or go stale on inode reuse), plus a **small durable map** for consumer-relevant files, persisted by the daemon. The spec's `security.bpf.*` xattr is deferred: it needs 6.15, which four of the five Lima legs do not have, and it costs a disk metadata write per tainted file.
- **First consumer:** a web runtime (php-fpm) opening a `.php`-like file written by a `WEB_SPAWN` lineage, as the web-runtime design asks. Next: git, systemd, cron and shells executing or sourcing tainted files, then W2 strict mode by writer.
- **K4's honest answer, before any spike:** the taint survives `cargo build`'s write-then-rename and hard-link uplift (the inode moves, the taint goes with it). It does **not** survive git packing or a checkout by an untagged git, nor any copy or rewrite by an untagged process. That loss is by design (taint follows bytes a tagged process wrote, not information) and is stated, not fixed.
- **A finding the brief did not ask for:** by research note 06's own kill criterion ("more than 2 of Pillar's 7 escapes get through: too leaky"), taint-deny **fails for the agent-sandbox-escape class**. At least three of the seven escape whatever the taint does (§9). It is strong for web shells, for exec-type persistence and for AV strictness. It is weak for configuration text that a trusted tool interprets. That should shape what Phase 3 is sold as.

## 1. Intent and threat

Spec §8 names Phase 3: "trust handoff (provenance taint on files written by tagged lineages; deny automatic consumers)" (`docs/spec.md:248`) [V]. K4 asks whether the taint survives `cargo build`'s write-then-rename and git object packing (`docs/spec.md:263`) [V]. Three designs defer work here:

1. **Web runtime.** A dropped web shell is never exec'd: php-fpm opens and interprets it. W2's strict mode denies exec only. "The real control for a dropped web shell is spec Phase 3 … the strongest concrete case for Phase 3 so far" (`2026-12-04-web-runtime-lineage-design.md:173-175`), and §7 names it Phase 3's first consumer (`:289`) [V].
2. **W2 antivirus.** Writer-provenance strict mode ("written by a browser or a tagged lineage") is a W2 non-goal handed to Phase 3 (`2026-12-01-w2-antivirus-design.md:31`, Open item 2 at `:286`) [V]. The owner bound W2 to "strict mode by location only" (`docs/superpowers/plans/2026-12-01-w2-antivirus.md:17`) [V]. The `security.bpf.scan` xattr stamp is deferred with "Revisit with Phase 3" (`w2 design:30`) [V].
3. **Research.** Note 06, Gap 1, the "Mark-of-the-Web for agent-written files": taint what an agent subtree writes, gate when a non-agent automatic consumer runs, loads or sources it (`docs/research/06-devbox-ai-agents.md:180-195`) [V]. Note 03, option C, the same idea with `bpf_set_dentry_xattr` and a one-day kill test (`docs/research/03-kernel-primitives.md:138`) [V].

**Why the existing controls do not cover it.**
- G4 (the persistence firewall) decides at **write** time, and only for paths it can list when the policy is applied. Per-repository surfaces (`.git/hooks/`, a project's `.claude/`, `.mcp.json`) are deliberately not in the default policy (`crates/trueroot/assets/policy.toml:363-365`, W1 open item 7) [V]. Every AGENT rule ships in audit because K3 found 65 legitimate agent opens in a day (`docs/limitations.md`, "The default AGENT rules stay audit") [V]. A consumer-side check needs no list of repositories: git executing a hook is the same event in every repository.
- FIM records the writer's lineage only for files in its watch set (`FIM_INODE`/`FIM_DIR`, `crates/trueroot-ebpf/src/fim.rs:9-18`) [V], and never denies.
- The file-policy walk returns at once for an untagged opener (`crates/trueroot-ebpf/src/policy.rs:406-410`) [V]. The consumers that matter in a trust handoff (the human's git, systemd, bash) are untagged by definition, so no existing rule can see them.

## 2. Goals, non-goals, anti-goals

**Goals**
- T1. Every inode opened for write, or placed by rename or link, by a lineage holding a tainting tag carries that tag set and the writer's identity, in the kernel, with no userspace round trip.
- T2. A consumer rule can match (consumer, access, object scope, writer tags) and decide in the kernel: allow, audit or deny, with P4's full explanation.
- T3. Taints that matter to a consumer survive inode cache eviction and reboot.
- T4. Audit first (P5). Every consumer rule ships `mode = "audit"`, and `plan` can replay it.
- T5. A measured cost (P7) and a declared failure state for every new part (P2).

**Non-goals**
- Information flow. A tainted file read by an untagged process, which then writes another file, does not taint the output (§6.3).
- Human-initiated handoff. A person running an agent-built binary, or `cargo test` on agent-written code, is a legitimate handoff (`06-devbox-ai-agents.md:190`) [V]. It is recorded at most, never denied by default.
- Below T2. Inode storage is an LSM facility (§4). At T1, T0 and Tx coverage says `taint: off` with the reason.
- Content judgement. A taint says who wrote a file, not whether it is bad. The AV verdict map does that, and the two stay separate (§8).

**Anti-goals (a failure even if it "works")**
- A taint that makes the desktop unusable: the human's shell, git or editor refused because an agent once touched a file, with no way to clear it.
- A taint that relaxes anything. Taints only restrict, like tags.
- A deny that cannot name the writing process and session (P4).
- Any decision that waits on the daemon (P1).
- Silent loss: a taint dropped for capacity or eviction that coverage does not count.

## 3. Constraints (verified at `9c3a526` unless marked)

- **Tags.** `AGENT=1, PKG_INSTALL=2, AGENT_UNSAFE_LAUNCH=4, ORPHAN_OF=8, PKG_MANAGER=16, WEB_RUNTIME=32, WEB_SPAWN=64, ALL=127` (`crates/trueroot-common/src/lib.rs:14-27`) [V]. Web slice 1 is built: `web_spawn()` (`lib.rs:48-55`), the `lt-webd` fixture (`crates/trueroot-vmtest/src/webd.rs`, `/pid` and `/run` only, no `/upload` or `/include` yet) [V].
- **Lineage** lives in hand-declared BPF task storage (`crates/trueroot-ebpf/src/maps.rs:33-69`, `lineage.rs:64-66`) [V]. `TaskLineage` carries `agent_session` and `pkg_session`, each a `SessionRef { root_tgid, root_start_ns }` (`lib.rs:448-463`) [V]. There is no `web_session` yet (web design Q4, deferred) [V]. *Update 2026-12-09:* web slice 4 added `web_session` to `TaskLineage` (`lib.rs:464-475`), set at the runtime master's exec and inherited (`exec.rs:420-425`) [V at 5905248].
- **File hooks.** W1 attaches `lsm/file_open` and eleven `inode_*` LSM programs, each with an fentry twin (`crates/trueroot-ebpf/src/hooks.rs:1-20`, `main.rs:100-117`) [V]. `fim_observe` runs first in each (`fim.rs:1-7`) [V].
- **Verifier and stack are tight in the existing file programs.** debian12 `file_open` verifies 430,294 of 1,000,000 instructions. `inode_link`/`inode_rename` are at 376,429, after an inlined version went past the limit (`docs/spikes/verifier-counts.md`, W3 Task 13 tables) [V]. W1's frames use 360–384 of the 512 stack bytes, leaving `fim_observe` and one callee 64 each (`fim.rs:22-27`) [V]. **So taint code must not go into those programs.** Several LSM programs per hook already work: `test_bprm_noop` and `trueroot_guard` both attach to `bprm_check_security` (`main.rs:127-134`) [V], and W2 planned its own `file_open` program for its own budget (`w2 design:119`) [V].
- **Optional LSM groups.** The loader's `OPTIONAL_LSM` table attaches named groups. A failed optional program keeps T2, lists the hook in `hooks_failed` and reads `degraded` (`crates/trueroot/src/loader.rs:484`, rulings ruling 2/5 in `2026-12-01-phase2-rulings.md`) [V].
- **aya.** aya 0.16.0 and aya-ebpf 0.3.0 (`Cargo.lock`) [V]. aya-ebpf 0.3.0 ships a BTF `InodeStorage` with `get_ptr_mut`, `get_or_insert_ptr_mut` and `delete` (`~/.cargo/registry/.../aya-ebpf-0.3.0/src/btf_maps/inode_storage.rs:31-49`) [V]. Userspace already loads with `allow_unsupported_maps()` for task storage (`loader.rs:1600`) [V]. That this also covers inode storage is [G], spike S1.
- **Offsets.** Available today include `OFF_FILE_MODE`, `OFF_FILE_INODE`, `OFF_FILE_DENTRY`, `OFF_DENTRY_NAME`, `OFF_DENTRY_PARENT`, `OFF_MM_EXE_FILE`, `OFF_INODE_INO`, `OFF_SB_DEV` (`crates/trueroot-ebpf/src/offsets.rs`) [V]. There is **no** `i_mode`, `i_generation`, `f_flags` or ctime offset yet [V]. W2 slice 3 also needs `i_mode` and ctime (`w2 design:142`) [V].
- **Raw kinds and slots.** Kinds 1–10 are allocated, so the next free kind is 11 (`lib.rs:403-424`) [V]. `RAW_VERSION = 2` (`lib.rs:428`) [V]; *update 2026-12-09:* now 3 (`lib.rs:436`), and kind 11 and `drop_idx` 12–15 are still free [V at 5905248]. `drop_idx` 12–15 are free (`lib.rs:219-247`) [V]. `config_idx` is full: 0–7 all used (`lib.rs:92-111`) [V]. Phase 3 needs its own `TAINT_CONFIG` array, as W2 did with `AV_CONFIG` (`w2 design:130-133`) [V].
- **Additive events need no schema bump** (ruling 1, `2026-12-01-phase2-rulings.md:7`) [V].
- **AV state.** W2 slice 1 (scan and report) is built in userspace (`crates/trueroot/src/av/`) [V]. No AV kernel program, `AV_DENY` or `AV_CLEAN` exists in `crates/trueroot-ebpf` (`rg` for them finds nothing) [V]. Strict mode exists only as a config enum (`crates/trueroot/src/config.rs:82,158`) [V].
- **Legs and kernels.** fedora 7.2.11, debian12 6.1, ubuntu2404 6.8 (plus `-nolsm`), alma9 5.14 (`verifier-counts.md`, table headers) [V]. The NixOS test leg does not pin a kernel (`nix/tests/vm.nix` has no `kernel` line) [V], so it is the nixpkgs default [I]. This host runs 7.3.7 (`uname -r`, this session) [V].
- **Known write gap, inherited.** A descriptor opened before the process was tagged, or passed to it, writes without a new decision (`docs/limitations.md`, "Writes through a descriptor opened before tagging") [V]. The taint inherits that gap (§6.4).
- **btrfs/bcachefs.** `(s_dev, ino)` is not unique and can be forged (`docs/limitations.md`, "On btrfs and bcachefs") [V]. This matters for any inode-keyed store (§4).

## 4. Where the taint lives: options

Kernel facts this rests on:
- `bpf_set_dentry_xattr` / `bpf_remove_dentry_xattr`: 6.15. `bpf_get_file_xattr`: 6.8. `bpf_get_dentry_xattr`: by 6.12 (`03-kernel-primitives.md:20-21,44`) [V in research, with sources; not re-checked here].
- The xattr kfuncs are LSM-only and limited to `user.*` / `security.bpf.*` names (`03:44`, marked [I] there).
- 6.15+ is met by Ubuntu 26.04, Fedora, Tumbleweed, Arch, Alpine 3.23+, NixOS 26.05 and AL2023 with 6.18. It is not met by Debian 13, RHEL 10, SLES 16 or Ubuntu 24.04 (`03:93`) [V in research].
- Of our legs only fedora is ≥ 6.15 [V], plus possibly NixOS [I].
- BPF inode storage exists on every T2 kernel we support [G: introduced with the 5.10-era local-storage work; not checked]. It is reachable only from LSM programs [G]. It needs `bpf` active in `lsm=` at boot (the title of CVE-2026-64192, "BPF inode storage when BPF-LSM is not enabled at boot", `03:252`) [V title only].
- Inode storage is freed with the in-memory inode: on eviction from the inode cache, and at reboot [I].

| | Store | For | Against | Verdict |
|---|---|---|---|---|
| A | Hash map keyed by `InodeKey` (+ `i_generation` cookie) | Every T2 kernel; readable from fentry too; userspace can dump and persist it | **Capacity:** an agent's `npm install` writes ~10⁵ files [G]. A preallocated map that size costs tens of MB, and a full map either loses taints or must fail closed. **Reuse:** a freed inode number is reused on ext4 [I], so a stale entry taints an unrelated file unless every lookup checks `i_generation` (a new offset; tmpfs's generation behaviour [G]). **btrfs:** forgeable keys [V limitations] | Rejected as the primary store; used as the small durable layer in D |
| B | BPF inode storage only | No capacity limit; cannot collide or go stale, because it hangs off the `struct inode`; follows rename and hard link for free [I]; freed with the inode | **Volatile:** lost when the inode is evicted under memory pressure and at reboot [I]. A web shell used days later, or a `.bashrc` edit before a reboot, is forgotten silently. LSM-only, so T2 only [G] | Not enough alone |
| C | `security.bpf.trueroot` xattr via `bpf_set_dentry_xattr` | Persistent on disk; survives eviction and reboot; follows rename and hard link; visible to `getfattr` | **6.15 floor**: fails on debian12, ubuntu2404 and alma9 [V legs]. A disk metadata write per first taint (the `npm install` case: ~10⁵ journal writes [G]). Changes ctime, which W2's cookie and FIM compare [V w2 design:30; FIM tracks `security.*` xattrs, `limitations.md` "Only `security.*` extended attributes are tracked"]. So FIM must exclude the name, or every tainted watched file reads as changed. Which hooks may call it, and whether it may be called with the inode lock held, are [G]; aya support for sleepable LSM programs and kfunc calls is [G]. No xattrs on vfat/exfat; tmpfs and overlayfs behaviour [G]. `cp -a`/`rsync -X` may copy it as root [G] | Deferred: a later slice on 6.15+, behind spike S4 |
| **D** | **B for every taint, plus a bounded durable map (`TAINT_DURABLE`, A's shape) for consumer-relevant files, persisted by the daemon in `state_dir/taint/` and reloaded at start** | Every T2 kernel. No capacity problem for the bulk. The files a consumer rule can match survive eviction and reboot. Reuse is checked by generation only on the small durable layer | Two lookups on a consumer miss. Needs userspace to learn the relevant taints (a `taint_new` record, §5.3). A boot window before the daemon reloads the map (§11) | **Chosen** |
| E | Userspace only, from write events | No kernel store | Needs a record per tagged write, which the ring cannot carry (the FIM design rejected "emit every write" for the same reason, `w3 design:67`) [V]. And a deny still needs a kernel map | Rejected |

**This diverges from the spec**, which plans `bpf_set_dentry_xattr` on 6.15+ and "the verdict map below that" (`docs/spec.md:160`) [V]. D keeps the spec's two layers, but makes the in-memory layer inode storage rather than an inode-keyed map, and makes the xattr optional. Open item 1.

## 5. Design

### 5.1 The taint value

`TaintVal` (new, `#[repr(C)]`, layout-pinned like the rest):
- `tags: u32`: the union of the tainting tags of every writer so far. `TAINT_TAGS = ALL & !PKG_MANAGER`. PKG_MANAGER relaxes policy, so a writer holding only PKG_MANAGER leaves no taint. An agent's `sudo apt` (AGENT | PKG_MANAGER) leaves AGENT, which matches FIM's "any other tag wins" rule (`crates/trueroot/src/fim/judge.rs:41-43`) [V].
- `flags: u32`: `WROTE` (opened for write), `PLACED` (renamed or linked into place by a tainting lineage), `REPORTED_EXEC` (a plain-exec audit record has already been sent, §5.4), `DURABLE` (userspace has it in the durable ledger).
- `session: SessionRef`: the writer's `agent_session` when it holds AGENT, else `pkg_session`, else zero (WEB_SPAWN has no session until `web_session` lands) [V layout `lib.rs:448`]. *Update 2026-12-09:* `web_session` has landed, so WEB_RUNTIME and WEB_SPAWN writers carry it here.
- `writer_tgid: u32`, `writer_start_ns: u64`: the most recent tainting writer, so userspace can name an `EntityId` (P4) [I: the same pair `EventHeader` carries, `lib.rs:557-570`].
- `first_ns`, `last_ns: u64`.

`TAINT_DURABLE` (hash, non-LRU, size set by Open item 6): `InodeKey` → `{ generation: u32, TaintVal }`. Written only by the daemon.

### 5.2 Kernel programs: a new optional LSM group `taint` (T2 only)

Separate programs with their own verifier budget and stack, never code inside W1's programs (§3).

| Program | Hook | Does |
|---|---|---|
| `taint_fopen` | `lsm/file_open` | **Set:** if `f_mode & FMODE_WRITE` and the opener's `tags & TAINT_TAGS` → `get_or_insert` the inode's storage and OR in tags, `WROTE`, writer and time. **Consume:** else (a read open) look the inode up (storage, then `TAINT_DURABLE` with a generation check). On a hit, evaluate the open-read consumer rules (§5.4) |
| `taint_bprm` | `lsm/bprm_check_security` | **Consume:** look up `bprm->file`'s inode. On a hit, evaluate the exec consumer rules. `current->mm->exe_file` is still the exec'ing image here (git, systemd, crond) [I: `bprm_check_security` runs before the new mm is installed]. Read through the existing `OFF_MM_EXE_FILE` [V] |
| `taint_mmap` | `lsm/mmap_file` (PROT_EXEC only) | As `taint_bprm`, for `ld.so /path/x` and `dlopen`. The web design names `ld.so /tmp/x` as the known bypass of an exec-only rule (`web design:158`) [V] |
| `taint_place` | `lsm/inode_rename`, `lsm/inode_link` | **Set** `PLACED` (and the tags) on the moved or linked inode when the renamer holds tainting tags; **re-evaluate relevance** (§5.3) for any renamer when the inode is already tainted |

Every program returns the previous LSM's non-zero verdict unchanged, as `trueroot_fopen` does (W2 design `:119` describes the same convention) [V in doc].

**The hot path for an open that touches nothing tainted:** one `f_mode` read, one inode pointer read, one `bpf_inode_storage_get` with no create flag, which returns null. Then a `TAINT_DURABLE` lookup, which is skipped when the map is empty (a counter in `TAINT_CONFIG`). A write open by an untagged task adds one task-storage lookup. Measured in §10, not assumed.

**Clearing in the kernel:** none in slice 1. A rename-over, a dpkg upgrade, an editor's save-by-rename, or `git checkout` all make a **new** inode, which starts untainted [I]. That clears the old name naturally. Explicit clears are a userspace action (§5.6).

### 5.3 Durability: which taints become durable

A first taint emits a `taint_new` record (new raw kind 11, sub-kind `NEW`) only when the object is **consumer-relevant**:
- its leaf name or suffix is in some consumer rule's object scope (the scope sets are hash maps the program already reads for §5.4), or
- it has an exec bit (needs a new `OFF_INODE_MODE`, shared with W2), or
- it is renamed or linked into such a name (`taint_place`).

The daemon resolves the path, records `(path, InodeKey, i_generation, TaintVal)` in an append-only ledger under `state_dir/taint/`, and inserts it into `TAINT_DURABLE`. At start it reloads the ledger. It drops entries whose path no longer resolves to the same key and generation, and reports `reconciling` until done, as FIM does (`w3 design:166`) [V in doc].
- The ledger's `InodeKey` comes from the mount table, as `av/opener.rs` `key_of_fd` does, never from `stat`'s `st_dev`: on btrfs the kernel's `s_dev` (`0x22`) is not `st_dev` (`0x36`) [V, §13.1 finding 3].
- On btrfs, `i_generation` is the creation transaction id, shared by every file created in one transaction, so the generation half of the reload check is weak there. It stays strong on ext4, xfs and tmpfs [V, §13.1 finding 3].
- The kernel emits at most one `NEW` per inode: it is gated by the `DURABLE` flag in storage.
- A record the ring has no room for counts in a new `drop_idx::TAINT` (slot 12) and degrades coverage. That taint stays volatile.
- `TAINT_DURABLE` full: a counted failed insert, and coverage `degraded`. Never LRU: LRU would drop the oldest persistence silently.

**What stays volatile by design:** taints on non-executable files with no consumer-relevant name. These are most of `node_modules` and `target/`. Losing them on eviction changes only the plain-exec audit record and the AV writer predicate. Both are best-effort and say so.

### 5.4 Consumer rules

Rules are evaluated only on a taint hit, so the table can be richer than a hot-path table could be. Each rule is:

`{ id, consumer, access, scope, writer_tags, handoff_only = true, action, mode }`
- `consumer`: an opener tag mask (e.g. `WEB_RUNTIME`), or a consumer exe set (catalogue-resolved `(dev, ino)` keys, as `parent_allow` exe entries are), or `untagged`.
- `access`: `exec` (bprm + PROT_EXEC mmap) or `open_read`.
- `scope`: `any`, a leaf-name set (`.bashrc`, `.zshenv`, …), or a suffix set (`.php`, `.phtml`, `.phar`, `.php[0-9]`, `.inc`, `.user.ini`, `.htaccess`). The leaf name is one bounded read of `d_name`, as the policy walk already does [V `policy.rs` imports `OFF_DENTRY_NAME`]. The suffix compare is a spike (S2): the web design deferred a name-suffix predicate because of its cost in the tight `inode_create`/`inode_rename` programs (`web design:179`) [V]. Here it runs in a separate program, and only on a taint hit.
- `writer_tags`: the rule matches when `taint.tags & writer_tags != 0`.
- `handoff_only`: when true (the default), the rule also needs `taint.tags & writer_tags & !consumer_tags != 0`. So a consumer that already holds every relevant writer tag is not a handoff. **This is what keeps an agent's own compile-then-run loop out of every rule.**
- Decision: deny wins, as in the file policy (`policy.rs` header, "first matching enforce-mode deny…") [V]. `-EACCES` only when `mode = enforce` and `enforcing()` holds, otherwise a record with `effective` audit or stale, reusing the existing meanings [V `w2 design:138`].

**Default rule set (all `mode = audit`):**

| id | consumer | access | scope | writer tags | proposed end state |
|---|---|---|---|---|---|
| `handoff.web.include` | tag WEB_RUNTIME | open_read | web suffix set | WEB_SPAWN | deny after the soak. **First consumer** |
| `handoff.web.include-upload` | tag WEB_RUNTIME | open_read | web suffix set | WEB_RUNTIME (`handoff_only = false`) | audit forever: WordPress plugin installs and template caches are runtime-written PHP [I] |
| `handoff.web.include-dev` | tag WEB_RUNTIME | open_read | web suffix set | AGENT, PKG_INSTALL, ORPHAN_OF | audit: a developer's local php-fpm serving agent-edited code is normal |
| `handoff.hook.exec` | exe set `git` | exec | any | AGENT, ORPHAN_OF, WEB_SPAWN, AGENT_UNSAFE_LAUNCH | deny after the soak. Covers `.git/hooks/*` and any `core.hooksPath` directory in every repository |
| `handoff.hook.exec-install` | exe set `git` | exec | any | PKG_INSTALL | audit: husky-style hook managers install hooks from `prepare` scripts [G: husky v9 writes `.husky/_/` stubs], Open item 4 |
| `handoff.service.exec` | exe set `systemd`, `systemd-executor` (`/usr/lib/systemd/systemd-executor`: the exe that runs `ExecStart` on systemd 255 and later, §13.1 finding 2 [V]), `crond`/`cron`, `atd` | exec | any | all tainting | deny after the soak |
| `handoff.service.read` | exe set `systemd`, `crond`/`cron`. Not `systemd-executor`: the manager parses unit files, the executor only runs `ExecStart` [I] | open_read | leaf `*.service`/`*.timer` under user unit dirs; cron spool | all tainting | deny after the soak: the unit or crontab text is the payload (`ExecStart=/bin/sh -c …`, AsyncAPI's persistence, `06:184`) [V in research] |
| `handoff.rc.source` | exe set `bash`, `zsh`, `dash`, `sh` | open_read | rc leaf set (as `persist.shell-rc`, `policy.toml:317-328` [V]) | all tainting | deny after the soak. In enforce, bash prints a warning and starts without the file [I] |
| `handoff.exec.untagged` | `untagged` | exec | any | all tainting | audit forever, one record per inode (`REPORTED_EXEC`) |
| `handoff.ide.exec` | exe set IDE hosts (`code`, its Electron exe) | exec | any | AGENT, PKG_INSTALL, ORPHAN_OF | audit; the venv-interpreter escape (§9) |

Exe sets are resolved by the catalogue's existing machinery [I: same resolution as catalogue `exe` entries]. A consumer catalogue needs a new section and the same root-controlled-path rules, though here it only restricts [V: the TRUST_TAGS reasoning, `web design:74`].

### 5.5 Records, events, explain, plan

- Raw kind 11 `KIND_TAINT`, `RawTaint { hdr: EventHeader, sub: NEW|USE, rule, effective, access, object: InodeKey, generation, taint: TaintVal, consumer_exe: InodeKey, name[256] }`. The consumer's lineage rides in the header, so every record carries a chain (P4).
- Event actions (additive, ruling 1):
  - `taint_new`: `event.kind = "event"`, the telemetry queue.
  - `taint_use`: `"alert"` when a deny rule matched, else `"event"`.
  - Each carries new optional `lineage.taint { tags, flags, writer: {entity, chain if still cached}, session, first, last, rule, access, consumer }`.
  - `trueroot explain` renders the writer and the consumer side by side.
- **Dedup in userspace** on `(dev, ino, rule, consumer_exe)`, as AV's spec lesson requires (`docs/spec.md:89-90`) [V]. A php-fpm worker re-including a shell 10⁴ times must give one event and a counter.
- **plan (W6):** the record carries every input of the rule (taint tags, consumer tags and exe, access, name), so `plan --since 7d` can replay a changed consumer table over recorded `taint_use` events [I: W6's replay works over recorded events, spec P5]. It cannot replay rules over opens that matched no audit rule, because those were never recorded. Ship a broad audit set first for that reason.

### 5.6 Clearing

| Clear | Mechanism | Recommended |
|---|---|---|
| New inode (rename-over, editor save-by-rename, package upgrade, `git checkout`) | Natural: the new inode was written by someone else | Yes, no code |
| AV `clean` verdict | — | **No.** A git hook that runs `curl … \| sh` is clean to YARA. AV clean only satisfies the AV strict gate (§8) |
| PKG_MANAGER-only in-place rewrite | Kernel clear on write by a PKG_MANAGER-only writer | No, not needed: dpkg and rpm write new files and rename [I]. Revisit if K-T1 shows otherwise |
| `O_TRUNC` open by an untagged writer (in-place editor save) | Kernel clear; needs a new `f_flags` offset | **Open item 3** |
| Owner action | `trueroot taint clear <path>…` and `--session <ref>` (like FIM's per-file and per-transaction accepts, `w3 design:184`) [V in doc]. Recorded with the invoking uid. Through a command on the response control socket (`crates/trueroot/src/response/sock.rs`), which gives a requester and a synchronous answer (owner decision 2026-12-09; this replaced a request file plus SIGHUP, written when there was no control socket) | Yes. No "clear all" and no time-range clear, for the AIDE reason (`w3 design:34`) [V] |
| Time expiry | — | No. Volatile taints die with the inode. Durable ones are few and explicit |

`trueroot taint show <path>` reads the inode storage through an fd to the file [V: aya 0.16's userspace `InodeStorage` is keyed by a file fd, `aya-0.16.0/src/maps/inode_storage.rs:14-53`], plus the ledger.

## 6. Survival (K4)

### 6.1 Expected behaviour, every case

"Kept" means the same inode carries the taint. "Re-tainted" means the new inode is tainted because its writer is a tainting lineage.

| # | Operation on tainted file X | Store B/D result | Why |
|---|---|---|---|
| 1 | `rename` within a filesystem | Kept | Same inode [I] |
| 2 | `rename` across filesystems (`mv` copies and unlinks) | Re-tainted iff `mv` is tainting, else lost | New inode written by `mv` |
| 3 | Hard link | Kept under both names | Same inode |
| 4 | Symlink to X | Consumers see X's taint | `file_open` resolves to X's inode [I]. The symlink inode itself is tainted if a tainting lineage made it |
| 5 | `cp`, `cat >`, `rsync` (no `-X`) | Re-tainted iff copier tainting, else lost | New inode |
| 6 | `cp -a` / `rsync -X` / `tar --xattrs` | Same as 5 for B/D. With store C, root may copy the xattr [G] | — |
| 7 | Write-then-rename (`cargo`, editors, dpkg) | New inode re-tainted iff writer tainting. Old inode freed | — |
| 8 | `O_TMPFILE` + `linkat` | Re-tainted at the tmpfile's open iff writer tainting | K-F1 saw this path through a hook (`limitations.md`, "Kernel capture, as measured") [V]. That `security_file_open` fires with `FMODE_WRITE` for it is [I] |
| 9 | In-place write by an untagged process | Kept (sticky) | Content may still hold the tagged bytes |
| 10 | In-place `O_TRUNC` rewrite by an untagged process | Kept unless Open item 3 says clear | — |
| 11 | In-place write by a tagged process | Tags OR-ed in | — |
| 12 | `chmod`/`chown` by anyone | Kept. A tainting chmod sets nothing new in slice 1 | — |
| 13 | Shared `mmap` write | Covered at the open for write | — |
| 14 | Write through an fd opened before tagging, or passed in | **Not tainted** | Inherited gap (§3) |
| 15 | Inode evicted from cache | B: lost. D: kept if durable | — |
| 16 | Reboot | B: lost. D: kept if durable, from daemon start on | — |
| 17 | Agent `cargo build` | `target/**` outputs re-tainted AGENT. Uplift by hard link keeps the taint; uplift by copy re-taints, because cargo is tainting | Cargo uplifts by hard link, falling back to copy [G] |
| 18 | Agent `git commit` | Loose objects tainted AGENT | Written by the agent's git |
| 19 | `git gc`/`repack` by an untagged git | **Pack lost** | New pack inode written by an untagged git |
| 20 | `git checkout`/`stash`/`rebase` by an untagged git | **Working file lost** | git writes a new file [I] |
| 21 | Same git operations by the agent's git | Re-tainted | — |

**So K4's answer, as designed:**
- `cargo build` (under the tagged lineage): survives.
- git packing and checkout by the human: **does not survive**, and is not meant to.

The kill test (K-T1) checks that each row behaves as the table says. It does not check that everything survives.

### 6.2 Why rows 19–20 are acceptable

Git's object store is not a consumer. What git *executes* (hooks) and *reads as code* (`.git/config`, `.gitattributes`) is not versioned content that `checkout` rewrites:
- Hooks are not tracked.
- `.git/config` is rewritten in place or by rename by git itself [I].

The one versioned-and-executed class is tracked scripts that tools auto-run (`.envrc`, `.vscode/tasks.json`, `Makefile`). These lose the taint once the human's git rewrites them. Before that they keep it, and those consumers are the config-text case of §9.

### 6.3 Rejected: propagation through readers

A "has read tainted data" bit on task storage, so the reader's writes are tainted, would make `cp`, `git` and `rsync` carry taints. It would also taint everything a human's editor, shell or compiler writes after opening one agent-written file. Within a day most of `$HOME` would be tainted [I]. Rejected; recorded in case K-T1 or the soak shows laundering is the main real-world miss.

### 6.4 Laundering a tagged lineage can do on purpose

- Ask an untagged process to write for it:
  - `systemd-run --user sh -c 'echo … >> ~/.bashrc'` starts a fresh unit under the user manager, not a child [I]. That escapes every tag, not only the taint, so it is a lineage problem to raise with the owner, not Phase 3's.
  - Also: a D-Bus service, an IDE's language server, `docker.sock`.
- Write through an fd an untagged process opened (row 14).
- Get a human to copy the file.

All stated in limitations, none solved here.

## 7. Composition with existing tags and modules

- **G4 write-deny** runs first, at write time. Where it denies in enforce, there is never a taint to consume. The taint adds consumption-time coverage where G4 cannot list the path (per-repo hooks, arbitrary docroot files) or where G4's rule is audit.
- **Web design.** `web.docroot.spawn` (deny WEB_SPAWN writes in docroots) and `handoff.web.include` are two layers on the same attack. The second catches files outside the listed roots (`DIR_WALK_DEPTH = 4` limits classes, `web design:176`) [V], and catches peers' upload-handler shells at include time (audit). The web design's auto-kill condition 3 needs "a file a WEB_SPAWN tree wrote" (`web design:229`) [V]. The taint answers that in the kernel, without FIM coverage.
- **FIM.** `file_change` already carries the writer's lineage for watched paths [V `w3 design:13`]. Phase 3 does not change FIM. If store C is ever adopted, FIM must leave `security.bpf.trueroot` out of `xattr_sha256` (`limitations.md`, xattr tracking) [V].
- **ORPHAN_OF.** A detached payload keeps ORPHAN_OF, so its writes taint with it [V `lineage.rs` via `ORPHAN_TRIGGER`, `lib.rs:40`].
- **PKG_MANAGER** never taints, and never clears in slice 1 (§5.6).
- **Self-protection.** Tagged lineages already cannot touch the daemon's maps, links or state (spec §5) [V spec]. `state_dir/taint/` joins the self class (W1 owns the class) [V: `state_dir` is in `SelfPaths.dirs`, `crates/trueroot/src/policy_maps.rs:877-880`, an enforce deny for every tag but PKG_MANAGER, `crates/trueroot-policy/src/compile.rs:520-522`].
- **Response (W5).** Out of scope. A later rule may let `taint_use` with a deny feed the web auto-kill.

## 8. AV strict mode by writer (the W2 hand-off)

- W2 slice 3's strict program (not built) checks "in a strict location", then requires a matching `AV_CLEAN` stamp (`w2 design:134-137`) [V]. Phase 3 adds a second predicate: **`taint.tags & AV_STRICT_WRITERS` and a handoff (the consumer lacks one of those tags)**.
- Default `AV_STRICT_WRITERS = PKG_INSTALL | ORPHAN_OF | WEB_SPAWN | AGENT_UNSAFE_LAUNCH`. **Not AGENT**: an agent's builds run by the human would get `EACCES` until each binary is scanned. That is the exact objection W2 raised (`w2 design:286`) [V]. Open item 5.
- **Write trigger.** A `taint_new` record for an executable tainted by a strict writer queues a scan after settle, as W2 slice 3 does for strict locations (`w2 design:108`) [V]. Usually the stamp exists before the first run.
- **Separation.** The verdict map answers "is this content known bad or clean". The taint answers "who wrote it".
  - An AV clean stamp never clears a taint.
  - A known-bad deny applies whatever the taint.
  - A `taint_use` record carries the AV verdict if one exists.
- Blocked on W2 slice 3 (`AV_CLEAN`, ctime offsets, K-AV-3) [V plan].

## 9. Against the research's kill criterion: Pillar's seven escapes

Note 06 lists them: Docker socket (Codex, Cursor, Gemini), Cursor's venv interpreter run by the Python extension, git fsmonitor via metadata indirection, `.claude` hook config (CVE-2026-48124), Codex `git show` "safe command", the Antigravity Seatbelt denylist, and a `.vscode` task time-bomb (`06:137`) [V list]. The mapping below is [I] from that one-line summary; the PoCs were not read.

| Escape | Does taint-deny stop it? | Why |
|---|---|---|
| Docker socket | No | A socket connect, not a file consumer. Out of scope |
| venv interpreter run by the IDE | Yes, if the IDE host exe is catalogued and `handoff.ide.exec` is enforced | The agent wrote the interpreter, and the IDE execs it |
| git fsmonitor via metadata | Only if the payload is a file the agent wrote | An inline `core.fsmonitor = "sh -c …"` is config text that git passes to a shell [I]. Denying git's read of an agent-written `.git/config` would break git in every repository an agent touched (agents run `git config`, `git remote add`) |
| `.claude` hook config | **No** | The consumer is the agent itself (AGENT), so by the tag test it is not a handoff. Taint cannot see a sandbox boundary inside one lineage |
| `git show` "safe command" | No | Config-text indirection (diff drivers, textconv) [I] |
| Seatbelt denylist | n/a | macOS |
| `.vscode` task time-bomb | Audit only | The IDE opens `tasks.json` to display it too, so deny-on-read breaks editing |

At least three of the seven get through (or four, counting the Docker socket). By note 06's criterion the taint is too leaky **as an agent-sandbox-escape defence**. It still earns its place on:
- web shells (php-fpm includes, the strongest case);
- exec-type persistence across every repository (git hooks, units, cron, rc);
- AV strictness by writer.

Config-text consumers need content-aware detection over `taint_use` audit records. That is a later Sigma pack, not a deny. Open item 8.

## 10. Cost budget (P7)

To be measured, not assumed. Every figure below is a target or a guess until K-T8 runs.

- **Verifier:** each `taint` program under 100k verified instructions on debian12 [G target]. It is new code with its own budget, so nothing is added to W1's programs [V that they are separate programs].
- **Per open:** the `taint_fopen` invocation on every open on the host. Expected to be within noise of the W7 open storm [G]. If it is not, the read-side lookup moves behind a "any taint exists" global first.
- **Per tagged write:** one task-storage lookup plus a storage create.
- **Worst case:** `npm_ci` and `cargo_build` from the W7 harness run under an AGENT-tagged wrapper (`lt-agent`, `crates/trueroot-vmtest/src/scenarios/lineage.rs`) [V fixture exists], with taint off and on.
- **Kernel memory:** about value size + local-storage overhead per tainted cached inode. ~100 B [G], so ~10 MB for 10⁵ tainted inodes, freed with them.
- **`TAINT_DURABLE`:** entries × (16 + ~56) B, preallocated [G].
- **Ring:** `taint_new` only for consumer-relevant first taints; `taint_use` only on rule hits, deduped. A `cargo build` under an agent produces one `taint_new` per new executable (build scripts, test binaries, `.so`). Hundreds per build [G]; measure it.

## 11. Failure semantics (P2 rows)

| Condition | Resulting state | Test |
|---|---|---|
| `taint` group fails to attach | No taints set or consumed. Hooks listed in `hooks_failed`, coverage `degraded`, `taint.state = off (reason)`. Other groups unaffected | `taint_attach_failure_degrades` |
| Daemon dead | Pinned programs keep tainting and keep enforcing consumer denies until the watchdog unpins (spec §7). New `NEW` records are lost, so durable entries are missed, and coverage says so on restart | `taint_survives_daemon_kill` |
| Ring full | `drop_idx::TAINT` counted. That taint stays volatile. Coverage `degraded` | `taint_new_drop_counted` |
| `TAINT_DURABLE` full | Failed insert counted. Coverage `degraded`. Never LRU | `taint_durable_full_counted` |
| Reboot | Volatile taints gone. Durable ones return when the daemon reloads the ledger. **Consumers that run before that** (early boot units, cron at boot, a login shell before the daemon is up) are not covered. `taint.state = reconciling` until loaded | `taint_durable_reload_after_restart` |
| Ledger corrupt | Treated as empty, finding raised, coverage `degraded`. Hash-chained like the FIM baseline if Open item 7 says so | `taint_ledger_corrupt` |
| Below T2 | `taint.state = off`, reason `no BPF-LSM`. Listed in `PERMANENT_GAPS` while Phase 3 is enabled | coverage unit test |

## 12. Smallest first slice, then order

1. **Slice 1, proves the idea and answers K4. Audit only, volatile only.**
   - Contents: the `taint` group with `taint_fopen` and `taint_bprm` on inode storage; `TaintVal`; raw kind 11 `USE` only; `taint_use` event, dedup and explain.
   - Rules: `handoff.web.include` (+ `-upload`, `-dev`), `handoff.hook.exec`, `handoff.exec.untagged`, hard-coded as a default table, not yet user-editable.
   - Fixture work: `lt-webd` gains `/upload` and `/include` (planned in the web design, `:256-257`) [V].
   - Spikes S1–S3 first.
   - Kill tests: K-T1 (rows 1–14, 17–21), K-T2, K-T3, K-T6, K-T7, K-T8.
   - Nothing is denied and no durable state is kept. After it, every php-fpm include of a shell-written file and every git hook an agent wrote is a recorded, explained event.
2. **Slice 2: durability.** `taint_new`, `OFF_INODE_MODE`, `OFF_INODE_GENERATION`, `TAINT_DURABLE`, the ledger and reload, `taint_place`. Kill tests: K-T1 rows 15–16 (drop caches, restart).
3. **Slice 3: the editable consumer table** (Open item 2), consumer exe catalogue, `handoff.service.*`, `handoff.rc.source`, `handoff.ide.exec`, `taint_mmap`, `taint clear`/`show`, `plan` support. Kill tests: K-T4, K-T5. Then a soak: K-T9.
4. **Slice 4: enforce**, per rule, each after its soak and a `plan` reading: `handoff.web.include` first, then `handoff.hook.exec`, `handoff.service.*`, `handoff.rc.source`.
5. **Slice 5: AV strict by writer**, after W2 slice 3 (§8).
6. **Slice 6, optional: the 6.15+ xattr** as the durable layer where available (S4, Open item 1).

## 13. Kill tests

Each scenario is written first and must fail for the intended reason before the code lands. All run on `T2_LEGS` unless noted.

| Id | Steps | Pass when |
|---|---|---|
| K-T1 (spec K4) | Walk §6.1 rows. A tagged writer is `lt-agent`, the untagged actor is a plain shell. Includes: a no-network `cargo build` of a two-crate workspace under `lt-agent`; `git commit` under `lt-agent`, then `git gc` and `git checkout` untagged; `O_TMPFILE`+`linkat`; `echo 3 > /proc/sys/vm/drop_caches` for row 15 (2 does not evict an inode that has page-cache pages, §13.1 finding 1 [V]); a daemon restart for row 16 | Each row matches its expected result. A row that differs is either a bug or a new line in `limitations.md`, never silently accepted |
| K-T2 web | `lt-webd`: `/run?cmd=printf '<?php …' > d/zz.php` then `/include?path=d/zz.php`; `/upload` of `zz.php` then include; `/run?cmd=` writing `out.jpg`, then the worker reads it; `/include` of an untainted `index.php` | One `taint_use` (`handoff.web.include`, writer WEB_SPAWN) and an `EACCES` in enforce; one `-upload` audit record; none for the jpg or for `index.php` |
| K-T3 git hook | `lt-agent` writes `.git/hooks/pre-commit` and chmods it; an untagged `git commit`; then `git commit` under `lt-agent` | One `handoff.hook.exec` record for the untagged commit (deny in enforce). None for the agent's own commit |
| K-T4 rc | `lt-agent` appends to `~/.bashrc`; untagged `bash -i -c true` | One `handoff.rc.source` record. In enforce, bash starts and reports the file unreadable |
| K-T5 units and cron | `lt-agent` writes a user unit (NixOS leg, which has a user manager [I]) and a crontab via `crontab` (debian12) | Read records name `systemd` and `cron` as the consumer. The unit's exec record names `systemd` on systemd 252 and `systemd-executor` on 255 and later (§13.1 finding 2); check the leg's systemd version before asserting |
| K-T6 compile-then-run | `lt-agent` builds and runs its binary 100 times; then an untagged shell runs it 100 times | Zero records for the first. Exactly one `handoff.exec.untagged` record (`REPORTED_EXEC`) for the second; never a deny |
| K-T7 P1 | Daemon and workers SIGSTOPped; repeat K-T2 and K-T6 | No added latency; denies still return at once |
| K-T8 cost | W7: open and exec storms; `npm_ci` and `cargo_build` with taint off, on, and on under `lt-agent` | Numbers recorded in `benchmarks.md`. Over 5 % on a P7 workload: the read side moves behind a global "any taint" gate |
| K-T9 soak (not CI) | 7 days of audit on the desktop with agents in daily use, and on the dogfood server's test PHP site (web design Q2) | Per rule: matches a human had to read. More than ~1 legitimate match per day on a deny-candidate rule → narrow it or keep it audit |
| K-T10 (research 06) | Reproduce the classes of Pillar's escapes that apply on Linux (venv interpreter, fsmonitor-to-file, `.vscode` task, `.claude` hook) with `lt-agent` writers | Results replace §9's [I] column. If the venv case escapes too, drop `handoff.ide.exec` |

**Spikes before code**
- **S1:** inode storage from aya 0.16 + aya-ebpf 0.3 on all five T2 legs. Does `allow_unsupported_maps` load it? Do the LSM programs reach `bpf_inode_storage_get` on 5.14? Does storage survive rename and link and vanish on drop_caches?
- **S2:** verifier and stack cost of `taint_fopen` with the leaf read and a suffix compare against a ≤16-entry set, on debian12 and alma9.
- **S3:** at `bprm_check_security`, is `current->mm->exe_file` the exec'ing image for both the script round and the interpreter round, on each leg?
- **S4 (slice 6 only):** `bpf_set_dentry_xattr` on fedora and the desktop: callable hooks, aya kfunc and sleepable support, ctime effect, behaviour under tmpfs and overlayfs.

### 13.1 S1–S3 results (2026-12-10)

**No owner decision is broken.** Decision 1's condition holds: inode storage loads, attaches and works from LSM programs on alma9 5.14 [V]. Three findings change details elsewhere in this spec, without touching a decision. All three were applied on 2026-12-10: finding 1 to K-T1 (§13), finding 2 to `handoff.service.exec` (§5.4), K-T5 (§13) and addendum §4.2, finding 3 to the ledger (§5.3).

1. **K-T1 row 15 must use `drop_caches` 3, not 2.** With `echo 2`, a tainted ext4 file kept its inode storage through three rounds (debian12). One `echo 3` dropped it on ext4, xfs and btrfs [V]. My explanation is that an inode with page-cache pages is not reclaimed by 2 alone [I].
2. **On systemd 255 and later, the exe that runs a unit's `ExecStart` is `systemd-executor`, not `systemd`.** This was seen on ubuntu2404 (255) and fedora (262) [V]. `handoff.service.*` (§5.4) and K-T5 name the exe set `systemd`, so those rules would miss on both legs unless the set also holds `/usr/lib/systemd/systemd-executor`.
3. **On btrfs, `i_generation` is the creation transaction id.** Every file created in one transaction shares it: fedora showed `0x20` for one batch and `0x21`, then `0x22`, for later batches [V]. On btrfs the generation check in `TAINT_DURABLE` is therefore much weaker than on ext4, xfs or tmpfs. Two more btrfs facts: the BPF `s_dev` (`0x22`) is not `stat`'s `st_dev` (`0x36`), so the ledger must key files the way `av/opener.rs` `key_of_fd` does (from the mount table, not from `st_dev`); and btrfs's known key collision (`docs/limitations.md`) still applies.

**Setup.** Fresh Lima VMs from `vm/lima/*.yaml`, one leg at a time, each deleted afterwards. ubuntu2404 got `lsm=…,bpf` through a grub drop-in and a reboot, which is the same change as `enable-bpf-lsm`. NixOS was not run. The spike code is in `spikes/phase3/`, its own workspace outside the product crates.

- It holds one aya 0.16 / aya-ebpf 0.3 object. Offsets come from `/sys/kernel/btf/vmlinux` through `trueroot::btf` and are frozen into `.rodata`.
- The S3 / H-S1 trio replicates `on_bprm`, an LSM program and `on_exec`, with a `handoff` word added to the scratch value.
- S3 and H-S1 workloads ran as uid 65534, and the programs logged only that uid.
- To reproduce, run `spikes/phase3/run-leg.sh <leg>`. Raw output is in `spikes/phase3/raw/<leg>-s{1,2,3}.txt`.

| | debian12 | alma9 | ubuntu2404 | fedora |
|---|---|---|---|---|
| Kernel | 6.1.0-54 | 5.14.0-687.61.1 | 6.8.0-147 | 7.2.11-300 |
| LSM list | …,apparmor,tomoyo,bpf | …,selinux,bpf | …,apparmor,bpf | …,selinux,bpf,landlock,ipe,ima,evm |
| Disk fs under `/var/tmp` | ext4 | xfs | ext4 | btrfs |
| systemd | 252 | 252 | 255 | 262 |

**S1: inode storage [V on all four legs, disk fs and tmpfs].**

- **Loading.** The map type is `InodeStorage`. aya 0.16 recognises it natively (`maps/mod.rs:503`), so `allow_unsupported_maps` is only needed for the hand-declared task storage.
- **Helper access.** `lsm/file_open` and `lsm/inode_link` load, attach and reach `bpf_inode_storage_get`, including on alma9 5.14.
  - The inode pointer must be a BTF pointer. A direct load `*(file + OFF_FILE_INODE)` gives the verifier `ptr_inode`. A `probe_read` scalar would not.
  - The same helper from **fentry** `security_file_open` is rejected on every leg. 6.1 and 6.8 say `unknown func bpf_inode_storage_get#145`; 5.14 and 7.2 say `program of this type cannot use helper`. Inode storage is LSM-only, as option B assumed (§4).
- **What keeps a taint, and what does not:**

  | Case | Storage |
  |---|---|
  | The writer's first open, `O_TRUNC` re-open, `O_APPEND`, `O_RDWR\|O_TRUNC` | all hit the same storage, `writes` 1→4 |
  | A read by another task | present |
  | Userspace `InodeStorage::get(fd)` | present |
  | `rename` | present |
  | Opening through a hard link | present |
  | `inode_link` hook (looks up the old dentry's inode) | a hit for every link (a hard link and an `O_TMPFILE` `linkat` per filesystem: 4 hits, 0 misses) |
  | `O_TMPFILE` written, then `linkat` through `/proc/self/fd` | present on the linked name |
  | An untagged `cp` | absent, as intended |
  | `drop_caches` 3 on ext4, xfs or btrfs | gone; the file's `(ino, i_generation)` is unchanged |
  | `drop_caches` 3 on tmpfs | kept, because a tmpfs inode cannot be evicted while it is linked |

- **Decision 12, `O_TRUNC`.** `O_TRUNC` (0o1000) is still set in `f_flags` at `security_file_open` on every leg: `f_flags` was `0o101101` on create and `0o101001` on a truncating re-open. It is absent for `O_APPEND` (`0o102001`).
- **Decision 12, tmpfs `i_generation`.** On tmpfs it is a random 32-bit value per inode, e.g. `0xfc75c727` and `0xd9cc9fed`, so it is meaningful there. tmpfs did not reuse an inode number within the run, so reuse-with-a-new-generation was not observable on tmpfs.
- **Reuse on the disk filesystems.** After four deletes and `drop_caches`:
  - ext4 reused the inode numbers with fresh random generations.
  - xfs reused them with generation + 1, e.g. `0x6a73de87`→`0x6a73de88`.
  - btrfs did not reuse them.
  - In every case the new file had no storage.

**S2: `taint_fopen` cost [V on all four legs].**

- **What was measured.** Three variants of one program on `lsm/file_open`:
  - `base`: write side, storage then durable lookup with the generation check, a rule loop over 8 rules with the `handoff_only` test, and a `RawTaint` ring record;
  - `+leaf`: base plus a NAMED leaf lookup;
  - `+suffix`: base plus leaf plus web slice 5's per-length suffix scan, up to 16 lengths.
- **Counts.** Instructions verified / translated, from `prog.info()`:

  | Variant | debian12 | alma9 | ubuntu2404 | fedora |
  |---|---|---|---|---|
  | base | 191,533 / 1,096 | 38,152 / 1,086 | 34,961 / 1,086 | 25,794 / 1,087 |
  | +leaf | 262,357 / 1,291 | 118,832 / 1,289 | 72,897 / 1,281 | 80,704 / 1,290 |
  | +suffix | 220,743 / 1,487 | 172,597 / 1,494 | 111,252 / 1,478 | 274,814 / 1,492 |

- **Stack.** Measured on the host from the object (`p3spike stack`, the lowest r10 offset per program): 112 / 128 / 152 bytes for base / +leaf / +suffix. All three are far under 512.
- **Headroom.** The worst case is about 27 % of the 1,000,000 budget, on fedora and debian12. The counts do not depend on map contents, because verification happens before any map is filled.
  - As a separate program, `taint_fopen` has its own budget and fits on every leg.
  - Folded into `trueroot_fopen`, which is already at 430,294 on debian12 (`docs/spikes/verifier-counts.md`, W3 Task 13), it would reach about 650–700k there [I: sum, not measured]. Keep it a separate program, as §5.2's table already has it.
- **Functional check of `+suffix`.**
  - A `WEB_SPAWN` writer wrote `zz.php`, `out.jpg`, `x.phtml`, `a.user.ini` and `.bashrc`. A `WEB_RUNTIME` reader then gave rule 0 (web include) hits for `zz.php`, `x.phtml` and `a.user.ini`.
  - There was no hit for `out.jpg` (tainted, but no suffix match), for the untainted `index.php`, or for the writer reading its own file.
  - An untagged reader of `.bashrc` gave a rule 1 (leaf) hit.
  - In total there were 4 ring records and 0 reserve failures. K-T2's expected shape holds at the program level [V], but not end to end through the daemon (not tested).

**S3: `current->mm->exe_file` at `bprm_check_security` [V on all four legs].**

At both the script round and the interpreter round, `exe_file` is the image of the process that called `execve`, never the new image. The [I] in §5.2's `taint_bprm` row becomes [V].

| Consumer | Round 1 (the script) | Round 2 (`/bin/sh`) |
|---|---|---|
| The runner, direct `execv` | `p3spike` | `p3spike` |
| `sh -c 's.sh; :'`, the forked child's exec | `dash` (debian12, ubuntu2404) or `bash` (alma9, fedora) | the same |
| `git commit` running `.git/hooks/pre-commit` | `/usr/bin/git` | `/usr/bin/git` |
| `systemd-run -p User=nobody <script>` | `/usr/lib/systemd/systemd` on 252 (debian12, alma9); `/usr/lib/systemd/systemd-executor` on 255 and 262 (ubuntu2404, fedora) | the same |

The raw S3 logs mark some rounds `DIFFERENT`. That label compares a round's exe against the name of the case's consumer, not against the process that ran the exec. It appears on a case's first exec, which the runner or `sh` made, and there the exe shown is the correct one.

On alma9 the systemd case first failed with 203/EXEC: a unit cannot exec a script in `/tmp` (`user_tmp_t`) under SELinux, and that run produced no records. It was rerun with the script in `/usr/local/bin` (`bin_t`); both runs' raw logs are kept. debian12 ran the systemd case from `/tmp`.

**H-S1 (handoff addendum §9) [V on all four legs]: the LSM's write survives.**

- **Result.** In every exec, the marker the LSM program ORed into the scratch at each round was present at `sched_process_exec`: `handoff == (1 << rounds) - 1`. That is 17 of 17 execs per leg, with 0 scratch misses.
- **Attach order.** It did not matter: fentry → LSM → tp and LSM → fentry → tp give the same per-round order (fentry, then LSM), because the trampoline wraps `security_bprm_check`, which calls the LSM list.
- **Failed execs.** A failed exec (`ENOENT` bad interpreter, `ENOEXEC`) followed by `/bin/true` in the same pid left no stale marker: the next exec's round 0 `insert` reset it.
- **Consequence.** The `HANDOFF_SCRATCH` fallback (addendum §7) is not needed on these kernels. This was a replica of `on_bprm`, not the product's own `trueroot_bprm`. The ordering is kernel structure, so it should carry over [I].

**Not determined.**

- The NixOS leg was not run.
- The xattr path (S4) was out of scope.
- Inode-number reuse on tmpfs and btrfs did not occur in the run, so it was not observed.

## 14. Owner questions (decided 2026-12-09)

The owner decided all twelve on 2026-12-09, from a decision sheet read at `5905248`. Where the decision differs from the recommendation written below it, the table says how. The questions and options under the table are the record of what was asked.

| # | Decision | Needed before |
|---|---|---|
| 1 | (a) Inode storage for every taint, plus `TAINT_DURABLE` and the ledger for files consumers care about. xattr on 6.15+ stays optional for later. Holds only if spike S1 finds inode storage on alma9 5.14 | Slice 2 |
| 2 | (a) A `[[consumer]]` table in the policy file, compiled into A/B arrays that flip with `POLICY_SEL` as egress does, with enforce refused at `check` until its kill tests pass. **No version bump:** the policy stays at version 2, as egress and `[web]` were added at version 2 without one (`crates/trueroot-policy/src/model.rs:26-33`) | Slice 3 |
| 3 | Yes. An untagged in-place `O_TRUNC` rewrite clears the taint in `taint_fopen` and records a `taint_clear` naming the writer. Built in slice 3; needs an `f_flags` offset | Slice 3 |
| 4 | (a) audit-only for slices 1–3. Before `handoff.hook.exec` is enforced, add (c): the daemon clears the taint on a hook whose content hash matches a known husky or lefthook stub, and any hook whose taint includes `PKG_INSTALL` but matches no stub stays in audit. Reason: an agent's `npm install` runs lifecycle scripts as `AGENT \| PKG_INSTALL` (exec only adds tags, `crates/trueroot-ebpf/src/exec.rs:381-382`), so the stubs carry AGENT and (a) alone would let the AGENT hook deny break them | Hook enforce |
| 5 | No. `AGENT` is not in `AV_STRICT_WRITERS` | Slice 5 |
| 6 | 65,536 entries for now, the three triggers of §5.3, **plus a daemon prune** of entries whose path no longer resolves to the same key and generation. Size fixed from K-T8's `taint_new` per `cargo_build` | Slice 2 |
| 7 | A plain append file under `state_dir/taint/`, compacted on prune; no hash chain | Slice 2 |
| 8 | (a) now: web shell, persistence by exec and AV-writer provenance, with agent config-text handoffs left to detection. (b) later, as a Sigma pack on the W6 detector after K-T10 | Slice 1 |
| 9 | One record per inode, gated by `REPORTED_EXEC` | Slice 1 |
| 10 | A separate lineage design item, not Phase 3. Stated in `docs/limitations.md` now | Any time |
| 11 | Spikes S1–S3 now. Slice 1 right after web slice 5, sharing its name-suffix helper. AV by writer waits for W2 slice 3. (Web slices 2–4 merged on 2026-12-09, which overtook "next to web slice 2") | Slice 1 |
| 12 | Run S1–S3 before any slice 1 code. S1 also checks whether `O_TRUNC` is still in `f_flags` at `security_file_open`, and whether `i_generation` is meaningful on tmpfs | Slice 1 |

Also decided: `trueroot taint clear` is a command on the response control socket (§5.6).

1. **Store.**
   - (a) Inode storage plus a durable map, xattr optional on 6.15+ later (D, recommended).
   - (b) The spec's plan: xattr on 6.15+, an inode-keyed map below.
   - (c) Inode storage only, with persistence never.

   Recommendation: (a). (b) leaves the 6.1–6.12 kernels on a capacity-bound map with reuse risk. It also writes disk metadata per tainted file where xattrs exist.
2. **Where consumer rules live.**
   - (a) A `[[consumer]]` table in the policy file, through `policy check` and `plan`. That needs a policy version bump after W1's version 2.
   - (b) A separate `taint.toml`, as FIM did with `fim.toml`.
   - (c) Config keys only, as W2 did with `av_mode`.

   Recommendation: (a). These are deny rules, and P5 wants them replayable by `plan`.
3. **Does an untagged `O_TRUNC` in-place rewrite clear the taint?**
   - Yes: an editor that saves in place (truncate and rewrite) counts as a human review. Without that, an agent-touched `~/.bashrc` stays tainted after the human edits it.
   - No: a tainted script can be appended to or partly kept.

   Recommendation: yes, with the clear recorded as an event. `taint clear` stays the explicit path.
4. **git hooks installed by package lifecycle scripts** (husky and similar).
   - (a) `PKG_INSTALL`-written hooks audit-only forever.
   - (b) Deny them like agent-written hooks.
   - (c) Allow known stub hashes.

   Recommendation: (a) until the soak counts them. (b) breaks most JS repositories using husky [G].
5. **AV strict by writer: is `AGENT` in `AV_STRICT_WRITERS`?** Recommendation: no (§8). An agent's builds run by the human would be refused until scanned.
6. **`TAINT_DURABLE` capacity** and what "consumer-relevant" includes (exec bit, scope names, rename into scope). Recommendation: 65,536 entries, with the three triggers in §5.3. Revisit from K-T8 and K-T9 counts.
7. **Ledger integrity.** Hash-chain it like the FIM baseline, or a plain append file in a root-only directory? Recommendation: plain. Untagged root is trusted (spec §5), and tagged lineages are kept out by self-protection.
8. **Positioning.** §9 shows taint-deny does not meet note 06's kill criterion for agent-sandbox escapes. Options:
   - (a) Describe Phase 3 as web-shell, persistence-exec and AV-writer provenance, with agent config-text handoffs left to detection.
   - (b) Add content-aware consumer rules (parse `.git/config` and `tasks.json` in userspace on `taint_use` audit records).
   - (c) Drop the agent consumers.

   Recommendation: (a) now, (b) as a later Sigma pack.
9. **Human-initiated exec records** (`handoff.exec.untagged`): one per inode for visibility, or none? Recommendation: one per inode, as designed. It is the "Mark-of-the-Web" view and costs a flag bit.
10. **`systemd-run --user` and other IPC lineage escapes** (§6.4) defeat every tag, not only taint. Recommendation: a separate lineage design item, not Phase 3.
11. **Order against W2 slice 3 and web slices.** Slice 1 here needs only web slice 1 (built) and `lt-webd` `/upload` and `/include`. Recommendation: build Phase 3 slice 1 next to web slice 2; AV-by-writer waits for W2 slice 3.
12. **Unverified kernel facts this leans on** (each is a spike or kill test):
    - inode storage availability and LSM-only access on 5.14–7.2 [G];
    - eviction frees it [I];
    - `file_open` with `FMODE_WRITE` for `O_TMPFILE` [I];
    - the exec'ing image at `bprm_check_security` [I];
    - the xattr kfunc constraints [G];
    - cargo's hard-link uplift [G];
    - husky's hook layout [G].
