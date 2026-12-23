# W1 Prevention: launch guard, credential and persistence classes, self-protection

Reader: whoever plans and builds W1 in `~/src/trueroot`, and the owner reconciling it with the W2–W8 specs. Doc type: design (what and why, with the decided parts of the how; no code). Out of scope: the `file.change` ledger (W3), content scanning (W2), network policy (W4), response actions (W5), `plan` replay (W6), benchmarks (W7), editing the owner's NixOS config.

Evidence labels: **[V]** read in this repo while writing this spec (file:line given). **[C]** concluded from verified facts plus kernel knowledge, not checked against a running kernel here. **[G]** guessed or recalled from memory; the builder must check before relying on it.

## Intent

Phase 1 tags lineages and reports opens of one canary class. It can deny exactly one operation (`file_open`, `crates/trueroot-ebpf/src/main.rs:84-95` [V]) and ships with one audit rule (`crates/trueroot/assets/policy.toml` [V]). W1 turns the tags into prevention, as spec G2, G3 and G4 describe (`docs/spec.md:54-71`):

- **G2 launch guard.** Stop an agent CLI from being started with a permission-skip flag when nobody is at a terminal, unless its launcher is on an allowlist.
- **G3 credential classes.** Stop tagged lineages reading SSH private keys, cloud and registry tokens, and other processes' memory and environment.
- **G4 persistence classes.** Stop tagged lineages writing to the places that make code run again later: shell rc files, user units, autostart, git hooks, agent config, PAM, udev, cron, `ld.so.preload`.
- **Self-protection.** Stop tagged lineages signalling, tracing or unloading the daemon (spec §5).
- **A way back.** A boot that enforcement breaks must fall back to observe-only by itself (P1), and a host without BPF-LSM needs one command to turn it on (`trueroot enable-bpf-lsm`, `docs/spec.md:199`, `:205`).

Everything ships in audit (P5). `enforce_enabled` stays `false` by default (`crates/trueroot/src/config.rs:42`, `:61` [V]); W1 adds what enforcement would do and makes the audit record say so.

## Goals

1. Policy `version` 2: object classes can name write, attribute and namespace-changing hooks, and can cover a directory (names that do not exist yet), not only existing regular files.
2. G3 and G4 shipped as audit rules in the default policy, with separate rule ids for AGENT and for PKG_INSTALL/ORPHAN_OF so the K3 verdict can narrow the profile by deleting rules, not by redesign.
3. G2 decided in the kernel at `lsm/bprm_check_security`, from the kernel's own copy of argv, matching the flag in every argument.
4. Self-protection for the daemon's PID, BPF objects, pin directory, state directory and config.
5. Boot-assessment fallback: after N boots that armed enforcement and never confirmed healthy, the daemon runs observe-only and says so.
6. `trueroot enable-bpf-lsm`: dry-run by default, GRUB drop-in and systemd-boot first, never reboots.
7. Every W1 file hook attached whenever the tier allows, with an observe-only twin below T2, so W3 has one hook surface to consume.
8. Every way W1 can be weaker than its policy says is a counter or a coverage reason (P3), and every deny or would-deny names rule, class, hook, lineage and reason (P4).

## Non-goals

- Denying untagged tasks. Untagged root is trusted (spec §5). "Untagged non-package-manager writers to system surfaces are audited" (G4) is delivered by W3's ledger through W1's hooks, not by a W1 rule: `evaluate` never matches an untagged task (`crates/trueroot-policy/src/eval.rs:47` [V]).
- Covering gpg-agent and ssh-agent sockets or the Secret Service keyring. They stay in `PERMANENT_GAPS` (`crates/trueroot/src/coverage.rs:29-33` [V]).
- Denying mounts. A tagged root that bind-mounts over a guarded directory is observed by W3 (`sb_mount`, `move_mount`) and not denied by W1. Listed as a limitation.
- Mediating data written through a file descriptor opened before the task was tagged, or passed in over a socket. `file_permission` is too hot (report 09 §2.1).
- arm64. The eBPF object is not built for it, and the argv walk is x86_64-specific (`docs/spikes/bprmargv.md`).
- Reworking `AGENT_UNSAFE_LAUNCH` tagging (see Open item 5).

## Anti-goals

- No verdict waits on userspace; no fanotify permission events (P1). Every decision is a map lookup or a bounded walk in the hook.
- No deny while the heartbeat is stale. Every new deny goes through `enforcing()` (`crates/trueroot-ebpf/src/maps.rs:154-156` [V]), self-protection included.
- No rule that enforces by default, and no default allowlist entry that was not seen in audit data.
- No silent weakening: a hook that fails to attach, an argv that cannot be read, a walk that runs out of budget are all reported.
- No second policy language. Launch guard and classes live in the one policy file.

## Constraints

- Kernel floor 5.14, BTF only, no kernel module; licence `Dual MIT/GPL` (`crates/trueroot-ebpf/src/main.rs:41` [V]); no async runtime (plan Global Constraints, `docs/plans/2026-11-24-lineage-phase0-core.md:36`).
- Frozen contracts change only with a golden diff and a version bump: `trueroot-common` v1 (`RAW_VERSION = 1`, `crates/trueroot-common/src/lib.rs:145`), `SCHEMA_VERSION = 1` (`crates/trueroot-events/src/lib.rs:26`), `trueroot_policy::{Policy, check, compile, evaluate}`, `PolicyMaps::apply`, `CoverageTracker` and the failure table, `Ctx` and `Scenario` [V].
- Program names start `trueroot_` and fit 15 bytes [V, from the existing names].
- Policy objects are keyed by (device, inode), resolved at apply time; only regular files resolve today (`crates/trueroot-policy/src/compile.rs:44-48` [V]). Keys are not unique on btrfs/bcachefs (`docs/limitations.md:81`).
- `drop_idx` has one free slot (7 of `LEN` 8, `crates/trueroot-common/src/lib.rs:80-93` [V]); `config_idx` has three (5–7, `:55-66` [V]). W3 has already claimed drop slot 7 and config index 5 in its spec.
- `cargo xtask failure-table-check` rejects a row whose test is not a registered scenario; only W2 and W5 rows may be `pending:` (`docs/failure-table.md:3-5` [V]).
- The argv spike passed only on x86_64 with 4-level paging, on Alma 9.8 (5.14.0-687), Debian 12 (6.1) and Fedora 45 (7.2) (`docs/spikes/bprmargv.md` [V]).
- The K3 audit ends 2026-12-02 (`docs/spikes/k3.md` [V]); its verdict is not available to this spec.

## Approaches considered

| | Approach | For / against | Verdict |
|---|---|---|---|
| A | Keep inode-only classes; add `f_mode` to `file_open` and re-resolve paths often | Smallest change. Cannot guard a name that does not exist yet (a new unit file, a new git hook, a freshly generated key), and rename-replace drops protection until the next apply (`docs/limitations.md:86`) | Rejected: G4 is mostly about creating new names |
| **B** | **Policy v2 with per-kernel-hook `Hook` variants on the `inode_*` family, directory membership for classes, a `[launch_guard]` table, a built-in self class** | Covers create/rename/link into a guarded directory; `inode_*` hooks exist on every `CONFIG_SECURITY` kernel [C]; one evaluator and one event stream for G3, G4 and W3 | **Chosen** |
| C | Same as B on the `path_*` family | Hooks receive a `struct path` (mount-aware). Needs `CONFIG_SECURITY_PATH`, which is not set on every distro kernel [G]; a missing hook would lose a whole class | Rejected. Appendix A says "`inode_*`/`path_*`"; this design uses `inode_*` only (Open item 12) |
| D | Launch guard as a kill at `sched_process_exec` | Works on every arch; reuses Phase 1's argv read. It is a kill after the point of no return, not a deny, and spike 0.6 passed, so the fallback in plan Task 0.6 (`…phase0-core.md:192`) is not needed | Kept only as the audit source where argv is unreadable at `bprm` |
| E | Launch guard reads argv with `bpf_probe_read_user` at `bprm_check` | Simple. Reads the wrong mm; every call returned -14 in the spike [V, `docs/spikes/bprmargv.md`] | Rejected |
| F | Self-protection by denying every `bpf()` call from tagged lineages | One line. Breaks container runtimes that load cgroup device programs [C] | Rejected in favour of id-keyed hooks |

## Design

### 1. Policy version 2

`check` accepts `version` 1 or 2 (today `!= 1` is an error, `crates/trueroot-policy/src/check.rs:92` [V]). A version 1 file means exactly what it means today. Any key or hook name below in a version 1 file is rejected with a message that names version 2; `rejects_unsupported_hook_names_w1` (`crates/trueroot-policy/tests/policy.rs:299-312` [V]) changes to expect that message, and `file_write` moves from "unsupported" to "needs version 2".

**`Hook` variants** (`crates/trueroot-policy/src/model.rs:44-47` [V], today `FileOpen` and `Unsupported`). One variant per kernel hook, policy name equal to the kernel name, so `explain` and coverage can name the exact hook:

| Policy name | Fires on | Object looked up |
|---|---|---|
| `file_open` | any open (unchanged) | the file |
| `file_write` | an open with `FMODE_WRITE` (same kernel hook as `file_open`) | the file |
| `inode_setattr` | chmod, chown, truncate (`ATTR_SIZE`) [C], utimes | the file |
| `inode_setxattr`, `inode_removexattr` | xattr changes | the file |
| `inode_create`, `inode_mknod`, `inode_mkdir`, `inode_symlink` | a new name | the parent directory |
| `inode_unlink`, `inode_rmdir` | a name removed | the file, then the parent directory |
| `inode_link` | a hard link | the linked file, then the new parent directory |
| `inode_rename` | a rename | the moved file, then both parent directories |

A version 2 class takes `hooks = [...]` (a list) instead of `hook`; exactly one of the two keys. Two aliases expand at parse time: `write` = `file_write`, `inode_setattr`, `inode_setxattr`, `inode_removexattr`; `namespace` = the eight create/remove/link/rename hooks. A G4 class is `hooks = ["write", "namespace"]`; a G3 class is `hooks = ["file_open"]`.

**Directory membership.** A `paths` entry that ends in `/` names a directory: the class covers every name directly inside it, whether or not it exists. `/**` covers descendants to a fixed depth of 4. The resolver, which today returns only regular files (`compile.rs:44-48`), also returns directory inodes for these entries; `~/` expansion and globs work as they do now (`compile.rs:128-137` [V]). In the kernel a hook looks up the object inode first (`OBJ_CLASS_*`), and on a miss walks at most 4 parents in a new `DIR_CLASS_*` map. `exclude` entries that exist at apply time are written as explicit "not in this class" entries. A file created later that an `exclude` pattern would have matched is covered until the next apply (it errs toward protection; the `policy_match` record shows it).

Directory membership also closes the rename-replace gap (`docs/limitations.md:86`) for any class written as a directory: `~/.ssh/` keeps covering a key that `ssh-keygen` rewrote.

**Rules** are unchanged (`model.rs:61-73` [V]): tags, action, mode, `except_openers`. `evaluate`'s signature and precedence are unchanged (`eval.rs:47`). The kernel needs to know which hooks a class listens on: `RuleEntry._pad: u32` (`crates/trueroot-common/src/lib.rs:282-292` [V]) becomes a hook bitmask. Zero means `file_open`, which is what every version 1 writer stored, so the size pinned by `tests/layout.rs` does not move.

**Evaluation order in a hook** changes in one way W3 needs: the task's lineage is read first, then `fim_observe` runs (W3), then the untagged early return (`crates/trueroot-ebpf/src/policy.rs:97-101` [V]), then the class lookup. Deny returns `-EACCES` for file and inode hooks, as today (`policy.rs:142-148`, `:177`).

**Per-hook degrade.** Today an LSM attach failure lowers the whole tier to T1 (`crates/trueroot/src/loader.rs:507-523` [V]). With about seventeen LSM programs that is too coarse: one hook whose signature differs on some kernel would switch off all enforcement. W1 changes this: `file_open` failing still lowers the tier; any other W1 hook failing leaves the tier at T2, lists the hook in `hooks_failed`, sets status `degraded`, and reports every class that names the hook as `audit` with the reason (extending `clamp_objects`, `crates/trueroot/src/coverage.rs:252` [V]).

### 2. G3: credential classes (default policy, all `mode = "audit"`)

| Class | Paths | Hooks | Rules |
|---|---|---|---|
| `cred.ssh` | `~/.ssh/`, excluding `*.pub`, `known_hosts*`, `config*`, `authorized_keys` | `file_open` | deny AGENT; deny PKG_INSTALL, ORPHAN_OF; `except_openers = ["ssh", "ssh-keygen", …]` |
| `cred.tokens` | `~/.aws/terraform-identity`, `~/.npmrc`, `~/.pypirc` | `file_open` | same split; `except_openers` for `uv`, `twine` |
| `cred.aws-sso` | `~/.aws/config`, `~/.aws/sso/cache/` | `file_open` | deny PKG_INSTALL, ORPHAN_OF only (AGENT may read, per G3) |

Bare names in `except_openers` resolve only in system directories, never user-writable ones (`compile.rs:64-78` [V]). `npm` cannot be excepted safely by executable inode because its executable is `node` (Open item 8). `/proc/<pid>/mem` and `/proc/<pid>/environ` of non-descendants are not expressible as inode classes (Open item 9); until that is settled they are a named gap in coverage, not a silent one.

The exact path catalogue is seeded from the K3 pairs (plan Task 0.2, `…phase0-core.md:128`) and is left to the builder (spec §10).

### 3. G4: persistence classes (default policy, all `mode = "audit"`)

| Class | Paths | Hooks |
|---|---|---|
| `persist.shell-rc` | `~/.bashrc`, `~/.zshrc`, `~/.profile`, … as files, plus `~/` membership for those names when absent | `write`, `namespace` |
| `persist.user-units` | `~/.config/systemd/user/**`, `~/.config/autostart/` | `write`, `namespace` |
| `persist.agent-config` | `~/.claude/settings*.json`, `~/.mcp.json`, `~/.cursor/**` | `write`, `namespace` |
| `persist.system` | `/etc/ld.so.preload`, `/etc/pam.d/`, `/lib*/security/`, `/etc/udev/rules.d/`, system unit directories, cron spools | `write`, `namespace` |

Rules deny AGENT, and separately PKG_INSTALL and ORPHAN_OF. PKG_MANAGER lineages are not in any rule's tags, so a package manager updating `/etc/pam.d` is untouched. A path that does not exist on a host (`/lib/security` on NixOS, `docs/spikes/k3.md` [V]) resolves to nothing and is reported per class, as today (`crates/trueroot/src/policy_maps.rs:167-250`).

Per-repository surfaces (`.git/hooks/`, project-level `.claude/`, `.mcp.json`, `.cursor/`) cannot be enumerated at apply time. They are Open item 7. *Built 2026-12-22 as option (b): the `names` of the `persist.repo-*` classes, matched on the name and its directory's name.*

A name directly under `~/` (a new `~/.bashrc`) needs membership by name, not by directory: covering all of `~/` is wrong. The kernel compares the new dentry's name against at most 8 names per class for classes flagged "named children". This is the one place W1 compares strings in a file hook.

### 4. G2: launch guard

**Policy shape.** A version 2 table, not an object class:

```toml
[launch_guard]
mode = "audit"                       # or "enforce"
parent_allow = []                    # { exe = "/usr/bin/…" } or { unit = "ci-runner.service" }
```

The guard is not lineage-gated (the launcher is usually cron or a CI runner, untagged), and `evaluate` never matches untagged tasks, so it does not fit the class/rule model. Its rule id is fixed (`launch.unsafe-flags`), its object class is `agent-cli`. Appendix A words this as a `Hook` variant (Open item 4).

**Where.** A new LSM program on `bprm_check_security`, in the `lsm` loader group (`loader.rs:152-157` [V]). The existing `trueroot_bprm` is an fentry on `security_bprm_check` and cannot deny (`main.rs:59-64` [V]); it stays as it is. `bprm_check_security`, not `bprm_creds_from_file`, because it sees argv as the caller wrote it on every binfmt round (spike condition).

**Decision, per binfmt round:**

1. Is `bprm->file`'s inode a catalogue AGENT entry with `unsafe_flags` (`CATALOGUE_INODE`, `maps.rs:75`; `crates/trueroot/assets/catalogue.toml:72-111` [V])? If not, return 0.
2. Read argv from the new mm by the page walk the spike proved (PGD→PUD→PMD→PTE through `bprm->mm->pgd`, direct map base from `page_offset_base`). Look up **every** argument up to `argc` in `UNSAFE_FLAGS` (`maps.rs:84`, key `FlagKey`, `lib.rs:195-199`). Phase 1 checks only `argv[1..=8]` (`crates/trueroot-ebpf/src/exec.rs:155-181`, `argv.rs:35` [V]); the spike names that window as the dominant bypass. No flag: return 0.
3. Interactive? Walk the calling task and at most 16 ancestors (`real_parent`); any with `signal->tty` set counts as interactive. Return 0.
4. Allowlisted? The same walk compares each ancestor's executable (device, inode) with `LAUNCH_PARENTS_*`. The pre-exec image of the calling task is included, and so are ancestors, because launches are normally wrapped in a shell. Unit names: Open item 6. Match: allow, and still emit the record.
5. Otherwise the verdict is deny: `-EPERM` when `mode = "enforce"` and `enforcing()`; an audit record otherwise.

**Deny on doubt.** If the argument scan cannot finish (step budget, a failed read, a zero head slot), the guard has an agent CLI, no terminal and no allowlisted parent, and does not know the flags. In enforce it denies; in audit it reports "would deny: scan incomplete". Both count in a new drop counter. Allow-on-doubt would make padding argv a bypass. The cost is that an unattended, non-allowlisted agent launch with a very long argv is denied even without a skip flag; the audit period shows these before anyone enforces.

**Scan state** lives in a map keyed by pid (the shape of `EXEC_SCRATCH`, an LRU hash keyed by pid, `maps.rs:71` [V]), not in the per-CPU `ARGV_WORK` (`maps.rs:129`): an LSM hook can be preempted, and a per-CPU cursor shared by two execs gives a false allow or deny (spike condition).

**When argv is not readable at `bprm`.** The loader refuses to arm the guard, and the guard falls back to audit from the exec-time argv read Phase 1 already does (`exec.rs:193-365`), in any of these cases: 5-level paging (la57); `page_offset_base` missing from `/proc/kallsyms`; SME/SEV active and the mask not applied; or the **load-time self-test** fails. The self-test replaces a kernel allowlist: at start the daemon execs a helper with a known marker argument and checks the guard program read it back. It covers the kernels the spike did not (upstream 5.14, Ubuntu 22.04 5.15, RHEL 9.0–9.7, SLES) and the huge-page branches. The result is one coverage field with the reason, never a guess.

**Limits stated to the user.** A controlling terminal is not proof a person is present (`ssh -t` in CI, `script`). A launch where no binfmt round's file is a catalogue inode (`node /path/cli.js --yolo` directly) is not seen by the guard; Phase 1's exec-time matching still tags it [C]. `setsid` under an interactive shell is still interactive through the ancestor walk, but a daemonised launcher re-parented to PID 1 is not.

### 5. Self-protection

All of it applies to tagged lineages only and only while `enforcing()`; in audit it reports.

| Hook | Denies (returns `-EPERM`) |
|---|---|
| `task_kill` | any signal except 0 to the daemon's tgid |
| `ptrace_access_check` | any access mode against the daemon (this also covers `/proc/<daemon>/mem`, `environ` and `pidfd_getfd` [C]) |
| `bpf_map`, `bpf_prog` | a new fd for a map or program whose id is one of trueroot's, by any route |
| `bpf` | `BPF_LINK_GET_FD_BY_ID` for one of trueroot's link ids; `BPF_OBJ_GET` (Open item 10) |
| W1 file hooks, built-in class `trueroot.self` | writes and namespace changes in the pin directory (`PIN_ROOT`, `loader.rs:46`), `state_dir` (baseline log, quarantine, W3's `fim/`), the config, policy and catalogue files, the binary and its unit |

The daemon writes its tgid to a `CONFIG` slot at start and zero at clean exit, and its object ids to a new `SELF_IDS` map after load and after every re-pin (`loader.rs:303`). `trueroot.self` is compiled into every apply and cannot be removed or weakened by the policy file. Because the gate is `enforcing()`, a stale tgid after a crash protects an unrelated process for at most `heartbeat_timeout_s` (30 s default, `config.rs`).

What this does not stop, and the failure table must say so: untagged root (trusted by the threat model); a tagged process asking PID 1 to stop the unit (`systemctl stop` goes through an untagged deputy); anything while the heartbeat is stale. The existing "Root tamper" row (`docs/failure-table.md:17`) keeps its detect-and-repin behaviour and gains "tagged root is denied at T2 with enforcement on".

### 6. Boot-assessment fallback (P1)

Nothing exists today: no boot counter in the daemon or in `nix/module.nix` [V, searched]. BPF state does not survive a reboot, so enforcement is only ever on after the daemon starts and writes `ENFORCE_ENABLED` (`loader.rs:618-642` [V]). The fallback is therefore a userspace state machine in front of that write:

- State file in `state_dir`: last boot id, a count of consecutive unconfirmed boots, and an observe-only latch.
- On start with `enforce_enabled = true` and a boot id not seen before: if the previous boot armed enforcement and never confirmed, add one; if it confirmed, reset to zero.
- Count at or above `boot_assess_max_failed` (default 3): set the latch, write `ENFORCE_ENABLED = 0`, report it. Otherwise record "armed" durably, then write `ENFORCE_ENABLED = 1`.
- Confirm: after `boot_assess_good_after_s` (default 300) of unbroken heartbeat, record "good".
- A restart within the same boot never counts. A clean shutdown before the confirm mark does count: a half-broken host is often rebooted cleanly, and the safe direction is observe-only. Three quick reboots in a row therefore trip it; that is visible and one command undoes it.
- The latch clears only by an explicit operator action, never by time.

Visible as: a coverage reason on every clamped class ("enforce rule, audited only: boot assessment fallback after 3 unconfirmed boots", a third arm of `clamp_objects`), status `degraded`, a block in `status.json`, and a line in `trueroot status`.

### 7. `trueroot enable-bpf-lsm`

No such subcommand exists (`crates/trueroot/src/main.rs:42-91`, `crates/trueroot/src/cli/mod.rs` [V]). The probe already knows the inputs (`lsm_list`, `bpf_lsm_built`, `crates/trueroot/src/probe.rs:121-130`) and already tells the user what to add (`probe.rs:340-347` [V]).

- Default is a dry run: print the current list, the new list (existing order kept, `bpf` appended last, report 03), the file it would write and the command it would run. `--apply` does it. `--revert` removes what it wrote. It never reboots.
- Already active: exit 0, change nothing. BPF-LSM not built into the kernel: exit non-zero and say no parameter can help.
- An existing `lsm=` on the command line is replaced, not duplicated.
- GRUB with `/etc/default/grub.d`: the drop-in the VM provisioning script already writes (`vm/provision/ubuntu-enable-bpf-lsm.sh:19-22` [V]), then the distro's regenerate command. systemd-boot: the kernel command-line file, then the distro's reinstall step. NixOS: refuse and print the `security.lsm` option line. Anything else: print the exact parameter and exit non-zero.
- After the reboot, `trueroot status` shows T2; the command itself verifies nothing it cannot see.

### 8. Events, explain, coverage

- File and inode denies reuse `policy_match` (`crates/trueroot-events/src/ecs.rs:268-301` [V]) with one new optional field, `lineage.hook`, and for namespace hooks the parent directory in `file.directory`. `RawPolicyMatch` (`lib.rs:264-278`) has no hook field; it gains one, and the parent's key.
- Launch guard and self-protection have no constructor today (`policy_match` hard-codes `event.category = "file"`). Two new actions: `launch_guard` (category `process`; fields: matched flag, interactive, allowlisted parent, scan complete, argv source) and `self_protection` (category by hook). Each carries rule id, class, mode, effective and a reason sentence in the style of `crates/trueroot/src/entity.rs:758-778` [V]. W6 needs every evaluator input in the record to replay it; the fields above are that list.
- Coverage gains optional blocks: `launch_guard` (state `off`/`audit`/`enforce`, argv source `bprm`/`exec`, reason), `self_protection` (state, hooks), `enforcement` (configured, armed, reason). They follow the additive precedent (`crates/trueroot-events/src/coverage.rs:47-50`, `:156-164` [V]); whether that needs a schema bump is Open item 3.
- `trueroot explain` renders all three event kinds.

## Hook surface W3 can rely on

W3's spec lists nine assumptions ("Assumed from W1"). This is W1's answer to each.

1. **Hooks.** W1 attaches LSM programs on `file_open` (existing), `inode_create`, `inode_mknod`, `inode_mkdir`, `inode_symlink`, `inode_unlink`, `inode_rmdir`, `inode_link`, `inode_rename`, `inode_setattr` (chmod, chown, truncate), `inode_setxattr`, `inode_removexattr`. The `inode_*` family, not `path_*`. Each program has the object's dentry or inode and its parent directory inode in hand. Truncate arrives as `inode_setattr` with `ATTR_SIZE` [C]; W1 attaches no `file_truncate`/`path_truncate`.
2. **Always attached.** Every hook is attached whenever the tier allows, whether or not the applied policy has a class on it.
3. **Twins.** Each has an observe-only fentry twin on the matching `security_*` function in the `audit` group, attached below T2 as `file_open`'s is today (`loader.rs:161-172`).
4. **Call position.** Each program reads the lineage, then calls `fim_observe`, before the untagged and no-class early returns. It is not called when W1 denies, nor when an earlier LSM already denied (the existing convention, `main.rs:84-95`). It is called for an audit-mode would-deny, because the operation proceeds.
5. **Budget.** One small program per kernel hook; the launch guard is a separate program, so its size does not eat into the file hooks. W1's own parent walk is 4 levels; W3 should share that walk, not add a second.
6. **Ownership.** W1 owns the `Hook` variants and policy `version` 2. W3 adds neither.
7. **State directory.** `trueroot.self` covers `state_dir` recursively, so `state_dir/fim/` is included without W3 naming it.
8. **Shared inodes.** Nothing in W1 assumes it is the only reader of a hook or the only map naming an inode.
9. **Slots.** See "Shared surfaces touched" and Open item 2: there are not enough free slots for both workstreams.

Not provided, and W3 should not assume: `file_release`, `sb_mount`, `move_mount` (W3 owns those); `path_*` hooks; per-hook attach at kernels where a hook's signature differs (the hook is then in `hooks_failed`, and W3's coverage for that operation is gone with it). If W1 lands after W3, W3's interim fentry attachments (its approach C) are compatible: W1 moves the `fim_observe` call into its programs and W3 drops its own.

## Shared surfaces touched

| Surface | Change |
|---|---|
| `Hook` enum (`trueroot-policy`) | Twelve new variants (`file_write`, eleven `inode_*`); `Unsupported` stays for unknown names. No `bprm_check` variant (Open item 4) |
| Policy `version` and model | `check` accepts 1 or 2. `ObjectClass` gains `hooks`; `paths` gains directory entries; `Policy` gains `[launch_guard]`. `CompiledPolicy` gains directory keys, hook masks, launch-guard config. Golden diff for `check`/`compile`; `evaluate` unchanged |
| `PolicyMaps::apply` | Writes the new A/B maps in the same swap; `PolicyMap` enum gains variants (`policy_maps.rs:26`) |
| `trueroot-common` | `RuleEntry._pad` → hook mask (size unchanged). `RawPolicyMatch` gains hook and parent key; two new raw kinds (launch guard, self-protection) → `RAW_VERSION` 2. New `drop_idx` and `config_idx` entries (below). New map names in `maps::ALL` |
| eBPF maps | New: `DIR_CLASS_A/B`, `LAUNCH_CFG_A/B`, `LAUNCH_PARENTS_A/B`, `SELF_IDS`, a pid-keyed guard scratch map. Changed: `DROPS` and possibly `CONFIG` length (pins replaced on upgrade, counters reset) |
| eBPF programs | New LSM programs: launch guard on `bprm_check_security`; eleven `inode_*`; `task_kill`, `ptrace_access_check`, `bpf`, `bpf_map`, `bpf_prog`. Fentry twins for the guard and the `inode_*` set. `policy_file_open` reordered (lineage first) and given `FMODE_WRITE`. New CO-RE offsets (`bprm->mm`, `bprm->p`, `mm->pgd`, `f_mode`, `d_parent`, `d_inode`, `d_name`, `real_parent`) |
| Loader | Per-hook degrade instead of tier drop for non-`file_open` LSM programs; `page_offset_base` read from kallsyms; guard self-test; `SELF_IDS` and daemon tgid written at start and re-pin |
| `drop_idx` | Needs at least four counters (guard scan incomplete, guard argv unreadable, ancestor walk truncated, directory walk truncated). One slot is free and W3 claims it: `LEN` must grow |
| `config_idx` | One slot: daemon tgid. W3 claims 5; W1 takes 6 unless the owner assigns otherwise |
| Config keys | `boot_assess_max_failed` (3), `boot_assess_good_after_s` (300). Unknown keys stay tolerated (`config.rs:94`) |
| `Coverage` fields | Optional `launch_guard`, `self_protection`, `enforcement`; new `KernelDrops` fields for the counters above (and their arms in `tick`, `coverage.rs:122-130`); `clamp_objects` gains boot-fallback and failed-hook reasons |
| ECS / `SCHEMA_VERSION` | Optional `lineage.hook`, `file.directory`; new actions `launch_guard`, `self_protection` with new goldens. Version bump or not: Open item 3 |
| Failure-table rows | New: boot-assessment fallback; guard argv unreadable; guard scan incomplete; a W1 hook failed to attach; stale daemon tgid. Changed: "Root tamper" (tagged root denied under enforcement). Each lands with its scenario |
| `status.json` | New blocks: `enforcement`, `boot_assess`, `launch_guard`, `self_protection` (daemon-internal, not frozen, `crates/trueroot/src/status.rs:205`) |
| CLI | New subcommand `enable-bpf-lsm`; one operator action to clear the boot-fallback latch; `explain` renders the new events |
| Default assets | `assets/policy.toml` becomes version 2 with the G3/G4 classes and `[launch_guard]`, all audit; the canary rule stays |
| vmtest | New scenarios (below); `Ctx` and `Scenario` unchanged |

## Tests

**Appendix A kill-tests**

- **K2** (`docs/spec.md:260`): grep public CI configs for agent CLIs launched non-interactively with skip flags. Output: the count and the distinct launchers. It sizes the default `parent_allow` (which ships empty either way) and the documentation's examples. If the common launchers are generic shells or `node`, an executable-keyed allowlist is too coarse and Open item 6 (unit names) becomes required, not optional.
- **K3 verdict** (plan Task 0.2, `…phase0-core.md:126-128`): ≤ ~30 legitimate pairs keeps AGENT, PKG_INSTALL and ORPHAN_OF rules in the default profile; more than that removes the AGENT rules from the enforce-ready profile. Not available until 2026-12-02 (Open item 1).

**W1's own kill-tests** (each can stop a part of the design)

- **KW1-a, hook attach.** All twelve file hooks and five self-protection hooks load and attach on every T2 leg (`T2_LEGS`, `crates/trueroot-vmtest/src/scenarios/mod.rs:38`). A hook that fails on one leg is either fixed by a per-kernel argument lookup or dropped from that leg with a coverage reason. Kill: `inode_create`, `inode_rename` or `inode_setattr` unusable on the 5.14 leg ends approach B.
- **KW1-b, guard verifier budget.** The guard with the every-argument scan verifies on Alma 9 (the tightest leg; exec is already 186,698 instructions there, `docs/spikes/verifier-counts.md`). Kill: it cannot fit without a window; then the guard stays audit-only and G2 becomes the exec-time kill of approach D.
- **KW1-c, guard self-test.** The load-time self-test passes on every T2 leg and fails when the page-offset base is withheld.

**Unit**

- Policy: version 1 files byte-for-byte unchanged in behaviour; each new hook name rejected in version 1 and accepted in 2; alias expansion; `hook` and `hooks` together rejected; directory entries, depth, excludes; `[launch_guard]` parsing with unknown keys rejected (`deny_unknown_fields`).
- Compile: directory inodes resolved; named-children limit of 8; `trueroot.self` present in every compiled policy and not overridable.
- `evaluate` goldens unchanged.
- Boot-assessment state machine with injected boot ids: confirm resets; three unconfirmed trip the latch; same-boot restart does not count; latch survives restarts; unreadable state file fails toward observe-only.
- `enable-bpf-lsm` planning against fixture trees: order preserved, `bpf` last, existing `lsm=` replaced, idempotent, revert restores, NixOS and unknown bootloaders refused.
- Coverage: each new counter flips `degraded`; each clamp reason.

**VM** (enforcement scenarios set `enforce_enabled = true`, as only VM tests may)

- `g3_cred_read_denied`: a tagged task's read of a class member gets `EACCES`; an untagged one and an `except_openers` consumer succeed; the same in audit mode succeeds and reports.
- `g3_new_key_covered`: a key created after apply is covered by directory membership with no re-apply.
- `g4_persist_write_denied`: write-open, truncate, chmod, create, rename-into, rename-over, link-into, unlink and symlink in a guarded directory, each denied for a tagged task and each naming its hook in the event.
- `g4_pkg_manager_untouched`: a PKG_MANAGER lineage writes a system surface with no deny and no match.
- `guard_denies_unattended`: agent CLI with a skip flag, no terminal → `EPERM` before the new image runs; with a terminal on an ancestor → allowed; with an allowlisted ancestor → allowed and recorded.
- `guard_flag_position`: the flag as the 20th argument is still caught.
- `guard_scan_incomplete`: an oversized argv is denied in enforce, reported in audit, and counted.
- `guard_argv_unavailable`: with the test switch that withholds the page-offset base, the guard is audit-only from exec-time argv and coverage says why.
- `selfprot_tagged_denied`: a tagged root task cannot signal or trace the daemon, get an fd to its maps or programs, or unlink its pins; an untagged root task can (and the existing tamper detection fires).
- `hook_reject_degrades_class`: with the existing reject mechanism (`TEST_REJECT_HOOKS`, `loader.rs:50`; `--test-reject-program`, `main.rs:47`) on one `inode_*` program, the tier stays T2, the hook is in `hooks_failed`, and classes naming it read `audit`.
- `stale_heartbeat_fails_open_w1`: every new deny stops once the heartbeat is stale.
- `boot_assess_fallback`: three armed-unconfirmed boots (driven by a test-only boot-id override, the same kind of switch as `--test-reject-program`) leave `ENFORCE_ENABLED = 0` and coverage `degraded`; the operator action re-arms.
- `enable_bpf_lsm_ubuntu` on `ubuntu2404-nolsm`: dry run changes nothing; `--apply` then reboot gives T2 with the original LSM order intact.
- Below T2 (`ubuntu2404-nolsm`): every scenario above that expects a deny instead sees the operation succeed and an audit record from the fentry twin.

## Left to the builder

- Program names (15-byte limit) for seventeen LSM programs and their twins.
- Per-kernel argument positions. `inode_setattr`, `inode_setxattr` and `inode_removexattr` gained a leading idmap/user-namespace argument in some kernel between 5.14 and current [G]; resolve the position from the BTF function prototype at load, not by kernel version.
- Whether the fentry twins share one generic program per argument shape or are one per hook.
- Guard scan mechanics: step budget, chunk size for long arguments, whether `bpf_loop` is used where the kernel has it.
- Map capacities for `DIR_CLASS_*`, `LAUNCH_PARENTS_*`, `SELF_IDS`.
- The exact path catalogues for G3 and G4 (spec §10), seeded from K3.
- systemd-boot detail (`/etc/kernel/cmdline` versus loader entries, UKIs) and whether `grubby` (RHEL family) lands in the first cut; spec §10 names GRUB drop-ins and systemd-boot first.
- The name of the latch-clearing command, and of the guard self-test helper.
- Whether `vm/provision/ubuntu-enable-bpf-lsm.sh` is replaced by the new subcommand in the harness.
- Sequencing so each failure-table row lands in the same change as its scenario (the checker allows no `pending:W1`).

## Open items

Things Appendix A names that the code does not have [V]: an `enable-bpf-lsm` subcommand; any boot-assessment logic; an LSM program on `bprm_check_security` (the existing one is fentry); `path_*` hooks in any form. None blocks the design; each is new work listed above.

1. **Default profile breadth (K3).** The 7-day audit ends 2026-12-02. Options: (a) AGENT, PKG_INSTALL and ORPHAN_OF rules all in the default policy; (b) AGENT rules removed. Recommendation: ship (a) in audit now, since audit costs nothing and the rule ids are split so (b) is a deletion; decide the documented enforce-ready profile when the verdict lands.
2. **Slot and number allocation across workstreams.** `drop_idx` has one free slot and W1 needs four, W3 one; `config_idx` has three free and W1, W3 each want one; W3 takes raw kind 5 and W1 needs two more; W1 needs `RAW_VERSION` 2. Options: (a) each workstream grows things as it lands; (b) one preparatory change grows `drop_idx::LEN` and `config_idx::LEN`, assigns kinds and slots to W1/W3/W4, and bumps `RAW_VERSION` once. Recommendation: (b), before W1 or W3 starts; otherwise the pinned maps are replaced (and counters reset) once per workstream.
3. **Does additive event surface need `SCHEMA_VERSION` 2?** Same question as W3's Open item 1, and W8 read the freeze strictly. W1 adds optional fields and two new actions; existing goldens stay byte-identical. Recommendation: one ruling for all workstreams that optional fields and new actions are additive at version 1, with new goldens for the new actions.
4. **Launch guard in the policy: table or `Hook` variant.** Appendix A says the `Hook` enum is extended for `bprm_check` deny. Options: (a) `[launch_guard]` table (designed above); (b) `hook = "bprm_check"` object class with rules, which needs `evaluate` to match untagged tasks, a change to a frozen contract. Recommendation: (a); `hook = "bprm_check"` in a class gets an error pointing at the table.
5. **"Interactive" definition.** Spec G2 says no ancestor holds an interactive TTY session; Phase 1 tags `AGENT_UNSAFE_LAUNCH` from the exec'ing task's own `signal->tty` only (`exec.rs:333-340` [V]). Options: (a) guard walks 16 ancestors, tag logic untouched (two definitions); (b) both use the walk (changes a Phase 1 behaviour and its tests); (c) guard uses own-task only. Recommendation: (b), as a named Phase 1 behaviour change, so a guard verdict and a tag never disagree.
6. **Allowlist by systemd unit name.** Not readable in the kernel as such. Options: (a) userspace resolves unit → cgroup id, kernel compares `bpf_get_current_cgroup_id` (stale after every unit restart until refresh, and stale means deny); (b) kernel reads the task's cgroup leaf names and compares strings (no staleness; needs a spike) [C]; (c) executable-only allowlist in the first cut. Recommendation: (c) now, (b) spiked; let K2 decide whether it is required.
7. **Per-repository surfaces** (`.git/hooks/`, project `.claude/`, `.mcp.json`, `.cursor/`). Options: (a) globs over configured roots, re-resolved periodically (misses a new clone until the next pass); (b) a compiled-in list of at most 8 (name, parent name) pairs matched on dentry names in the kernel; (c) leave them out of the default policy and say so in coverage. Recommendation: (b), with (c) as the state until it is built. K3 notes these are not expressible by exact match.
8. **Consumers that run under an interpreter** (`npm` is `node`). `except_openers` keys on the executable inode, so excepting `npm` means excepting every Node program. Options: (a) no exception, `npm` under an agent cannot read `~/.npmrc` when enforced; (b) except `node` (a hole); (c) record the first-round script inode at exec in a side map and let `except_openers` match it. Recommendation: (c); (a) in audit until then so K3-style data shows the real cost.
9. **`/proc/<pid>/mem` and `environ` of non-descendants (G3).** Options: (a) a procfs branch in the `file_open` program (superblock magic, dentry name, target pid from the proc inode, descendant walk); needs a spike [G]; (b) `ptrace_access_check` on read mode for all non-descendants, which also blocks `/proc/<pid>/exe`, `cwd` and `fd` reads and would break ordinary tools; (c) a stated coverage gap. Recommendation: (a), with (c) until the spike passes. Only the daemon's own PID is covered in the meantime.
10. **`BPF_OBJ_GET` for tagged lineages.** The pinned-path argument is a user pointer the hook cannot read without a race. Options: (a) deny every `BPF_OBJ_GET` from a tagged lineage under enforcement; (b) leave it, relying on `bpf_map`/`bpf_prog` for maps and programs and accepting that a pinned link can be reopened and detached by tagged root. Recommendation: (a); tagged lineages have little legitimate reason to open pinned BPF objects, and audit will show any.
11. **`ObjectInTwoClasses` on a credential path** is an unowned Phase 1 follow-up (`…phase0-core.md:834`, `docs/limitations.md:90`). With real credential classes a hard link that silently drops an object from a class is a bypass. Recommendation: W1 takes it and reports it as a `Tamper` kind with status `degraded`.
12. **`inode_*` only.** Appendix A says "`inode_*`/`path_*`". This design uses no `path_*` hook because of `CONFIG_SECURITY_PATH` [G, not checked per distro]. If the owner wants mount-aware decisions (the same inode reached through two mounts), that needs `path_*` and a per-leg config check first.
13. **G2 enforcement reach.** Deny at `bprm` exists only on x86_64 with 4-level paging where the self-test passes; everywhere else the guard is audit-only. Is that acceptable for the first cut, or is the exec-time kill (approach D) wanted as an enforcing fallback? Recommendation: audit-only fallback; a kill after the point of no return is a different promise and belongs to W5.
