# Design addendum: the derived `HANDOFF` lineage tag (Phase 3)

Reader: the repo owner, and whoever plans Phase 3 slice 1 and after. Doc type: design addendum to `docs/superpowers/specs/2026-12-09-phase3-trust-handoff-design.md` (below, "the Phase 3 design"), no implementation. Out of scope: reader propagation (rejected in Phase 3 §6.3 and kept rejected here), IPC and socket lineage transfer (Phase 3 question 10), the taint store itself, and any change to rules already shipped.

Labels: **[V]** read in this repo at `fd17f20` (file:line given) or in a named doc. **[I]** inferred from verified facts or from general kernel and tool knowledge, not checked here. **[G]** a guess; each is a spike, a kill test or an owner question before code depends on it. The research proposal this answers (`agent-reports-2026-12-09/lineage-vs-agentloupe.md` §3) was treated as unverified; where it was wrong or incomplete, §1.2 says so.

**Status (preparatory slice).** Built, userspace and contract only: §4.1's constants (`tags::HANDOFF`, `ALL = 255`, `Tag::Handoff`, `ORPHAN_TRIGGER`, `ORPHAN_TRACKED`, `SELF_GUARDED`), `match_kind::HANDOFF`/`MatchKind::Handoff` and the `origins()` arm (§4.6), the reserved `drop_idx::HANDOFF_SCRATCH`, the shipped rules and the `check` gate (§4.5), and tests U1, U2, U4, U5, U6, U8. Not built, waiting for Phase 3 slice 1: `ExecScratch.handoff` (U3), the consumer `handoff` column (U7), `taint_bprm`'s write and `on_exec`'s commit (§4.3), `explain`'s `taint_use` join, the `handoff` coverage line (§4.7), and every VM scenario. No kernel program changed beyond the three constants, and nothing sets the bit. Deviation from §4.5 (owner decision, 2026-12-22): `audit.canary` does not name `HANDOFF`; the canary has a separate audit rule, `audit.canary.handoff`. `check` refuses enforce on a rule naming `HANDOFF`, and `audit.canary` has to stay enforceable.

## 0. Summary

- **Problem.** Phase 3 audits or denies the exec of a tainted file, but the process that results stays untagged. A cron-run payload an agent wrote can then read credentials, reach the network and fork children with no lineage rule seeing it.
- **Proposal.** A new tag bit, `HANDOFF = 128`. It is set at `sched_process_exec` on the new image when Phase 3's `taint_bprm` saw a handoff hit on any round of that exec **and** the launch is unattended. `taint_bprm` passes the hit to the exec program in `EXEC_SCRATCH`, the map the bprm rounds already use. It is a plain tag, inherited by fork and kept across exec like `WEB_SPAWN`, and it only restricts: new `<class>.handoff` rules, a `handoff-egress` rule and the canary, all `mode = "audit"`.
- **"Unattended"** = the matched exec consumer rule says `handoff = "always"` (git running a hook), **or** it says `handoff = "unattended"` and the 16-ancestor terminal walk `AGENT_UNSAFE_LAUNCH` already uses finds no terminal. A person at a shell running agent-built code keeps their SSH keys.
- **Dependencies.** HANDOFF cannot exist before Phase 3 slice 1 (`taint_bprm`, inode storage, T2 only). Cron-delayed payloads also need slice 2 (durable taints), because an executable written today and run by cron next week may have been evicted from the inode cache.
- **Strongest limits, stated up front.** (1) Cron runs every job through `/bin/sh -c` [I], so a crontab line `bash /tmp/x.sh` or `python3 x.py` is an interpreter *reading* a tainted file, not an exec of one, and no HANDOFF is set (§5.2, owner question 3). (2) The no-terminal test reads GUI launches (IDE run buttons, file-manager double-clicks) and `ssh host cmd` without `-t` as unattended (§5.1). Both are why every `.handoff` rule ships audit.

## 1. Problem and what the proposal got right

### 1.1 The gap [V]

- Exec only adds tags from catalogue hits and the web-spawn rule: `added = (self_tags & !(*l).tags) | tags::web_spawn(...)` (`crates/trueroot-ebpf/src/exec.rs:381-382`). Nothing in the exec path reads anything about the *file's* origin.
- The policy walk returns at once for an untagged task (`crates/trueroot-ebpf/src/policy.rs:511`), so an untagged payload matches no `cred.*` or `persist.*` rule.
- Phase 3's consumer rules decide only the exec itself (`taint_bprm`, Phase 3 §5.2, table row 2). Its `handoff.exec.untagged` rule is "audit forever, one record per inode" (Phase 3 §5.4, decision 9). After that one record, the payload runs with no further visibility.
- No taint code exists yet: `rg -il taint crates` finds nothing at `fd17f20`.

### 1.2 Corrections to the research proposal

| Proposal said | Finding |
|---|---|
| "consumer exe cron/systemd/atd/git hooks" as the unattended test | The consumer at `bprm_check_security` is the **exec'ing image** (Phase 3 §5.2, S3). systemd execs `ExecStart=` directly, so its consumer is systemd (`systemd-executor` on systemd 255 and later [V, Phase 3 §13.1 finding 2]). Cron and atd run a job through `/bin/sh -c` [I], so the consumer of the payload's exec is `sh`, not `cron`. An exe set of `cron`/`atd` would never match. The no-terminal walk covers cron, atd and systemd anyway; the exe set is needed only for an attended consumer the human did not choose, which is git running a hook (§4.2) |
| "passed via `EXEC_SCRATCH`, like the bprm rounds" | Workable, with one condition. The round recorder is an **fentry** on `security_bprm_check` (`main.rs`, `trueroot_bprm`; `exec.rs:67-92`), and `taint_bprm` is an **LSM** program on the same hook. The fentry must run first, or round 0's `insert` (`exec.rs:84`) wipes the LSM's bit. That it does is [I] (the fentry trampoline wraps the function that calls the LSM hook list); spike H-S1 |
| "Cost: no new hook" | True for the exec side. But the tag cannot exist without Phase 3's `taint_bprm`, which is a new LSM program, and a delayed cron payload needs Phase 3 slice 2 |
| Inherited "like `WEB_SPAWN`" | Yes: a tag, not a child tag. But `tags::ALL` feeds `ORPHAN_TRIGGER` (`crates/trueroot-common/src/lib.rs:40`) and userspace masks every record with `tagbits::ALL` (`crates/trueroot/src/entity.rs:819,870`). Raising `ALL` changes both. §4.1 lists every constant |

## 2. Goals, non-goals, anti-goals

**Goals**
- H1. A process that results from an unattended exec of a tainted file holds `HANDOFF`, and so does everything it forks and execs, decided in the kernel with no daemon round trip (P1).
- H2. Every existing restrict-only rule shape can name `HANDOFF`: file classes, egress, the canary. No new rule kind.
- H3. `trueroot explain` names, for a HANDOFF process, the consumer exec that added it and the taint (writer entity and session) that caused it (P4).
- H4. Audit first (P5). The shipped `.handoff` rules are `mode = "audit"`, and `check` refuses `enforce` on them until the H kill tests pass.

**Non-goals**
- Human-initiated handoff. A person at a terminal running `./target/debug/x` is not tagged (Phase 3 non-goal, §2).
- Script arguments read by an interpreter (§5.2): owner question 3.
- A HANDOFF session ref in `TaskLineage`: owner question 6.
- Seeding HANDOFF for processes that predate the daemon (§4.8).

**Anti-goals**
- HANDOFF on the human's interactive shell, editor or IDE process itself.
- Any `.handoff` rule shipped in enforce.
- A HANDOFF that relaxes anything.
- A second copy of the ancestor walk inlined into `on_exec`. That would double the walk's verifier cost (§6).

## 3. Constraints (verified at `fd17f20` unless marked)

- **Tags** are a `u32`. `AGENT=1 … WEB_SPAWN=64`, `ALL=127` (`crates/trueroot-common/src/lib.rs:14-27`). Bit 128 is free [V]. A compile-time assert pins `ALL == 127` on the kernel side (`crates/trueroot-ebpf/src/main.rs:54`).
- **Derived constants:**
  - `SELF_GUARDED = AGENT|PKG_INSTALL|AGENT_UNSAFE_LAUNCH|ORPHAN_OF` (`lib.rs:33`), used by the self class rule (`crates/trueroot-policy/src/compile.rs:1001`) and by selfprot (`crates/trueroot-ebpf/src/selfprot.rs:32`).
  - `ORPHAN_TRIGGER = ALL & !WEB_RUNTIME` (`lib.rs:40`).
  - `ORPHAN_TRACKED` is an explicit list (`crates/trueroot-ebpf/src/lineage.rs:25-29`).
- **Userspace tag enum.** `Tag` has 7 variants and `Tag::ALL: [Tag; 7]`. `from_bits` ignores unknown bits (`crates/trueroot-events/src/tag.rs:8-47`). Serde renames to `SCREAMING_SNAKE_CASE`, so the policy spelling is `"HANDOFF"`.
- **Policy rules** list `tags: Vec<Tag>` and match any of them (`crates/trueroot-policy/src/model.rs:325-326`). The kernel tests `e.tag_mask & tags != 0` (`policy.rs:400`). Egress rules have the same `tags` (`model.rs:106-108`, `egress.rs:129`). `MAX_RULES_PER_CLASS = 8` (`lib.rs:449`), and no shipped class has more than 3 rules (count over `policy.toml`), so one `.handoff` rule per class fits.
- **Exec path.**
  - `on_bprm` (fentry) inserts `ExecScratch { first, last, rounds, argc0 }` at round 0, keyed by the thread's pid, and updates it on later rounds (`exec.rs:67-92`; struct at `lib.rs:627-633`). `EXEC_SCRATCH` is an LRU hash of 16,384 entries (`crates/trueroot-ebpf/src/maps.rs:79`).
  - `on_exec` (tp_btf `sched_process_exec`) reads it by `old_pid` and removes it. A miss counts `drop_idx::SCRATCH_MISS` (`exec.rs:247-258`).
  - Phase 6 computes tags and runs the ancestor walk only for a flagged agent exec or an armed launch guard (`exec.rs:387-407`). Phase 7 stores the lineage and mirrors it to `LINEAGE_BY_TGID` (`exec.rs:427-433`). Phase 8 emits `RawExec` with `tags_added` (`exec.rs:517`).
- **Ancestor walk.** `ancestry()` checks `signal->tty` on the task and up to 16 `real_parent` ancestors. In the same walk it looks each ancestor's exe up in `LAUNCH_PARENTS` (`crates/trueroot-ebpf/src/ancestry.rs:1-17,33,277`). Semantics and known false "attended" cases are in `docs/limitations.md:81-92`. Its state lives in `ARGV_WORK` (`ancestry.rs:12-17`).
- **Verifier.** `sched_process_exec` is at 148,979 (debian12) and 199,236 (alma9) of 1,000,000 after web slices 4 and 5 (`docs/spikes/verifier-counts.md`, the slice-5 table). The 16-ancestor walk itself added about 800 on fedora (same file, "W1 Task 8"). The launch guard's LSM `bprm_check_security` program is at 704,614 on debian12 (same file, "W1 Task 9"). That is a different program from `taint_bprm`, and the HANDOFF work adds nothing to it.
- **Userspace origins.** `EntityCache::origins` names a tag's origin from `RawExec.match_kind`. When `kind_of(own_kind)` is `None` (no catalogue hit), a tag added at this exec gets **no origin** (`crates/trueroot/src/entity.rs:670-717`). That already holds for `WEB_SPAWN` [I from the code], and would hold for HANDOFF without a change. (Since fixed for `WEB_SPAWN` by the decision-10 PR: `origins()` names it from `tags_added & WEB_SPAWN` with `entity = me`, `MatchKind::WebSpawn` and no catalogue id, whatever `own_kind` says; the seed names it the same way. Userspace only: no `match_kind` value, since no catalogue entry sets `WEB_SPAWN`.)
- **Seed.** `seed.rs` derives sessions and origins from catalogue matches over `/proc` (`crates/trueroot/src/seed.rs:230-260`). It has no taint information.
- **Egress** reads lineage from the `LINEAGE_BY_TGID` mirror, because cgroup programs have no task (`lineage.rs:1-8`). Phase 7 mirrors every stored lineage, so HANDOFF reaches egress with no egress change [V `exec.rs:432`].
- **Unattended test helper.** `unattended_sh` runs `sh -c` in a transient systemd unit, parent PID 1, no terminal (`crates/trueroot-vmtest/src/scenarios/prevention.rs:1772-1789`).

## 4. Design

### 4.1 The bit and every constant it touches

| Constant | Today | With HANDOFF | Why |
|---|---|---|---|
| `tags::HANDOFF` | — | `128` | Next free bit |
| `tags::ALL` | 127 | 255 | `entity.rs:819,870` mask records with it; the `main.rs:54` assert moves with it |
| `Tag::Handoff` | — | new variant, `Tag::ALL: [Tag; 8]` | Policy spelling `"HANDOFF"`; additive in events (ruling 1) |
| `ORPHAN_TRIGGER` | `ALL & !WEB_RUNTIME` | `ALL & !(WEB_RUNTIME \| HANDOFF)` **(recommended; owner question 4)** | A systemd `Type=forking` service started from an agent-built binary reparents by design, like a web server. ORPHAN_OF would then pull it into every `.install` rule (`cred.ssh.install` lists `ORPHAN_OF`, `policy.toml:97-102`). The detached payload keeps HANDOFF by inheritance, so ORPHAN_OF adds nothing it needs |
| `ORPHAN_TRACKED` | 5 tags | add HANDOFF | So an orphan whose parent held HANDOFF (via another tag such as AGENT) still names it in `orphan_of` |
| `SELF_GUARDED` | 4 tags | add HANDOFF **(recommended; owner question 5)** | A cron payload running as root can stop trueroot today, because untagged root is the trusted admin (`docs/spec.md` §5). With HANDOFF in the guarded set it cannot. This is the one place a HANDOFF rule is enforce from day one, because the self class is enforce (`compile.rs:997-1004`). FP: an agent-written admin script, run by cron, that restarts trueroot. Rare [G] |
| Phase 3 `TAINT_TAGS` | `ALL & !PKG_MANAGER` (Phase 3 §5.1, not built) | keep the formula, so HANDOFF taints | A payload that writes the next stage (a new unit, an rc line) leaves a HANDOFF taint, and the chain continues. Owner question 7 |

`TaskLineage` does not change (the bit fits in `tags`), so there is no layout change, no `RAW_VERSION` bump and no `EventHeader` growth [V `lib.rs` `TaskLineage` holds `tags: u32`].

### 4.2 When HANDOFF is set

Let `T` be the taint `taint_bprm` read for the round's file, `C` the exec'ing task's tags before the exec, and `R` the exec-access consumer rules that matched (Phase 3 §5.4). HANDOFF is added to the new image iff the exec succeeds and, for some round of it:

```
hit(r) = T.tags & r.writer_tags & !C != 0                   (Phase 3's handoff_only test)
mode   = max of r.handoff over the matching r with hit(r)    (never < unattended < always)
set    = mode == always || (mode == unattended && !ancestry(task).tty)
```

`r.handoff` is a new column on Phase 3's consumer table (Phase 3 decision 2 put it in the policy file as `[[consumer]]`). Defaults:

| Phase 3 rule | consumer | `handoff` | Reason |
|---|---|---|---|
| `handoff.hook.exec` | exe set `git` | `always` | The human typed `git commit`, not the hook. A terminal does not mean the hook's author was consented to |
| `handoff.hook.exec-install` | exe set `git` | `always` | Same; decision 4's husky/lefthook stub clear removes the taint first, so stubs never reach here |
| `handoff.service.exec` | exe set `systemd`, `systemd-executor`, `crond`/`cron`, `atd` | `always` | systemd execs `ExecStart=` directly: as `systemd` on 252 and as `/usr/lib/systemd/systemd-executor` on 255 and later [V, Phase 3 §13.1 finding 2; S3 on four legs]. The cron and atd entries never match (they run `sh -c`, [I]); see the next row |
| `handoff.exec.untagged` | `untagged` | `unattended` | Covers cron and atd (`sh` execs the payload, no terminal), `systemd-run`, at-boot scripts and anything daemonised |
| `handoff.ide.exec` | exe set IDE hosts | `unattended` | The IDE has no terminal, so this sets HANDOFF on an IDE-run agent binary. That is the venv-interpreter escape (Phase 3 §9), and the GUI false positive of §5.1 |
| `handoff.web.*`, `handoff.*.read`, `handoff.rc.source` | — | `never` (n/a) | Read access, not exec. HANDOFF is exec-only in this addendum |

The writer side is the rule's existing `writer_tags`. `PKG_INSTALL` only reaches HANDOFF through `handoff.hook.exec-install` and the `untagged` rule. PKG_INSTALL is set on the **children** of install subcommands (`crates/trueroot/assets/catalogue.toml:136-182`), so files `npm`/`pip` write themselves are not PKG_INSTALL-tainted [I from the catalogue]. A pip-installed service's entry point is therefore not a HANDOFF trigger, but a postinstall script's output is.

**Why the rule table and not a global mask.** The rule table is what `plan` replays (Phase 3 §5.5). A `handoff` column makes "would this rule change have tagged process X" replayable from recorded `taint_use` records. A global `HANDOFF_WRITERS` config word would not be.

### 4.3 Program points

All of this is T2 only. `taint_bprm` is an LSM program and inode storage is LSM-only (Phase 3 §4, [G]).

1. **`taint_bprm` (Phase 3, new LSM program on `bprm_check_security`).** After it evaluates the exec rules for this round, it ORs `mode` (2 bits) into a new `ExecScratch.handoff: u32` through `EXEC_SCRATCH.get_ptr_mut(&current_pid())`. This is the key `on_bprm` uses (`exec.rs:73`). A `None` (scratch missing, LRU-evicted, or the fentry did not run first) counts a new `drop_idx::HANDOFF_SCRATCH` (slot 13; slots 0–11 are used and `LEN = 16`, `lib.rs:228-256` [V]; Phase 3 takes 12 for `TAINT`) and sets nothing. Fail open, counted (P2).
   - When the rule's action is an enforced deny, the exec fails and `sched_process_exec` never fires. The scratch is overwritten by the next round 0 `insert` (`exec.rs:78-84`; the struct literal must zero `handoff`). No stale bit survives [V for the overwrite, I for "never fires"].
2. **`ExecScratch`** grows from 40 to 48 bytes: `handoff: u32, _pad: u32`. The layout test pins it. `EXEC_SCRATCH` is pinned like every map, and "a pin whose definition no longer matches the object is replaced by a fresh map" (`crates/trueroot/src/loader.rs:5-8`) [V]. An upgrade therefore loses at most the in-flight execs' scratch, counted as `SCRATCH_MISS`.
3. **`on_exec` phase 1** copies `s.handoff` into a new `ExecVars.handoff` beside `rounds` (`exec.rs:249-256`).
4. **`on_exec` phase 6** becomes one walk with two consumers. Today the walk runs when `(added & AGENT || guard_on) && unsafe_flag(w, have)` (`exec.rs:389-390`). Change:
   - Compute `want_unsafe` (today's condition) into `v`.
   - Set `want_handoff = (v.handoff == UNATTENDED)`.
   - Call `ancestry()` **once** when `want_unsafe || want_handoff`.
   - Then apply today's two branches only under `want_unsafe`. Add HANDOFF when `v.handoff == ALWAYS || (want_handoff && !anc.tty)`, ORing it into `(*l).tags` and `v.added`.

   The walk's single call site is what keeps the verifier cost flat (§6).
5. **Phase 7** is unchanged. HANDOFF is in `(*l).tags`, so `lineage_store` and `mirror` carry it (`exec.rs:429-433`). `orphan_check` runs with the new `ORPHAN_TRIGGER`.
6. **Phase 8.** `RawExec.tags_added` carries the bit. No new record kind. The matching `taint_use` record (Phase 3 kind 11, sub `USE`) was already sent by `taint_bprm` with the writer, session and rule.

### 4.4 Inheritance

- **Fork:** `tags = parent.tags | parent.child_tags` (`crates/trueroot-ebpf/src/fork.rs:51-53`) [V]. HANDOFF is in `tags`, so every descendant holds it.
- **Exec:** only adds tags (`exec.rs:381-382`), so a HANDOFF process exec'ing anything keeps it. HANDOFF is never a `child_tag`. The consumer process itself is tagged, so the reverse shell's own `open("~/.ssh/id_ed25519")` is matched.
- **Never cleared.** There is no tag removal anywhere in the lineage code [V: `exec.rs` and `lineage.rs` only OR tags]. Clearing the *taint* (`trueroot taint clear`, Phase 3 §5.6) stops new HANDOFF processes. Running ones keep the tag until they exit.

### 4.5 Policy syntax

No model change beyond `Tag::Handoff`. New shipped rules, all audit, each copying its sibling's `except_openers`:

```toml
[[rule]]
id = "cred.ssh.handoff"
object_class = "cred.ssh"
tags = ["HANDOFF"]
action = "deny"
mode = "audit"
except_openers = ["ssh", "ssh-keygen", "ssh-add", "ssh-agent", "scp", "sftp"]

[[egress]]
id = "handoff-egress"
tags = ["HANDOFF"]
allow = ["loopback"]
mode = "audit"
```

- **Classes that get a `.handoff` rule:** `cred.ssh`, `cred.tokens`, `cred.aws-sso`, `cred.cloud`, `cred.dev-tokens`, `cred.agent-tokens`, `cred.history`, `cred.gpg`, `cred.browser`, `cred.system`, `persist.shell-rc`, `persist.user-units`, `persist.system`, `persist.login`, `persist.privilege`, `persist.path`.
- **`audit.canary`** adds `"HANDOFF"` to its tags (`policy.toml:63-68`).
- **Left out:** `persist.agent-config` (the consumer is the agent, Phase 3 §9), the `web.*` classes, and `persist.php`/`persist.logs`. Owner question 8 can add them.
- **`check`** refuses `mode = "enforce"` on any rule or egress entry whose `tags` contains `HANDOFF` until slice H3 (the gate Phase 3 decision 2 sets for consumer rules). A separate `.handoff` rule per class, rather than adding `"HANDOFF"` to the `.agent` rules, keeps P4 records and `plan` output naming HANDOFF on its own. It also lets each class go enforce independently.

The `except_openers` trade is the same as today's: a HANDOFF shell can exfiltrate a key with `scp`. The rule records the `scp` exec's parent chain, not a deny.

### 4.6 Events, explain, plan

- **`MatchKind::Handoff`** (additive) and `match_kind::HANDOFF = 8` (`lib.rs` `match_kind` ends at `UNIT = 7` [V]). `origins()` names HANDOFF's origin from `tags_added & HANDOFF` regardless of `own_kind`, with `entity = me`. The kernel also sets `RawExec.match_kind = HANDOFF` when nothing else hit. That fixes the no-origin case of §3 for this tag. WEB_SPAWN got the same `origins()` treatment in its own PR (decision 10), as an arm keyed on the tag bit; HANDOFF adds a second arm there.
- **`explain`** for a HANDOFF entity walks to the origin entity and joins its `taint_use` record (same tgid and start time, `access = exec`). It renders: consumer chain → tainted file → writer entity and session (Phase 3 `TaintVal.session`).
- **Dedup.** Phase 3 dedups `taint_use` per `(dev, ino, rule, consumer_exe)` (Phase 3 §5.5). A cron job every minute gives one `taint_use` and a counter, but a `RawExec` with `tags_added = HANDOFF` every minute. That is the right volume: each is a new process.
- **`plan`** replays `.handoff` rules over recorded `policy_match` records like any other rule (W6). It replays the `handoff` column over `taint_use` records whose rule matched in audit.

### 4.7 Configuration and coverage

- **Enabling.** HANDOFF is on whenever the `taint` group is attached and any consumer rule has `handoff != never`. There is no separate switch.
- **Coverage.** Coverage gains `handoff: on | off (reason)`. The reason is the `taint` group's when it is off, `"no BPF-LSM"` below T2.
- **`HANDOFF_SCRATCH` drops** degrade coverage, like `SCRATCH_MISS`.

### 4.8 Seed and restart

- **Daemon restart.** Task storage and the mirror live in pinned maps, so running HANDOFF processes keep the tag across a restart [I: as for every tag].
- **First start, and after reboot.** Processes started before the daemon have no HANDOFF. The seed cannot derive it: it has no taint and no exec-time terminal state. Stated in `limitations.md` beside Phase 3's boot window (Phase 3 §11, "Reboot" row).

## 5. False positives and false negatives

### 5.1 False positives (HANDOFF set on work a person meant)

| # | Case | Tagged? | Effect in audit | Mitigation |
|---|---|---|---|---|
| P1 | Human at a terminal runs `./target/debug/x` an agent built | No (terminal on the task or an ancestor) | none | Design intent |
| P2 | Human asked the agent to write a backup script and a crontab line | Yes, every run | `.handoff` records for whatever the script reads (often `~/.ssh` for rsync-over-ssh) | `trueroot taint clear <script>` after review (Phase 3 §5.6), or an in-place edit by the human (Phase 3 decision 3). Soak count H-K9 |
| P3 | GUI launch of agent-built code: IDE run or test button, file-manager double-click, `.desktop` launcher | Yes. GUI apps have no controlling terminal [I], and `handoff.ide.exec`/`untagged` are `unattended` | records for the program's credential reads and egress | Owner question 2: an "attended launcher" exe set (desktop shell, IDE host) that counts as a person present in the same walk, as `LAUNCH_PARENTS` does for the guard |
| P4 | `ssh host ./build.sh` without `-t`, Ansible, a CI runner, on agent-written code | Yes (no terminal) | records | Same as `AGENT_UNSAFE_LAUNCH`'s documented semantics (`limitations.md:81-92`); state it there |
| P5 | Agent ran `pre-commit install` or a hook manager; the human then commits | Yes (`always`) | records for hook children: linters, `git fetch` in pre-push (`cred.dev-tokens` reads) | Decision 4's stub-hash clear covers husky/lefthook. `pre-commit`'s generated hook needs adding to that list [G: content is version-stamped, so hash per version]. Owner question 9 |
| P6 | Agent deployed a service: wrote the binary or unit, `systemctl start` | Yes, for the service's life and every child | records | Clear the taint before deploy, or accept as signal. On the dogfood server this is the expected first hit |
| P7 | A systemd `Type=forking` service from P6 daemonises | HANDOFF kept; ORPHAN_OF only if question 4 is answered "keep in trigger" | with ORPHAN_OF, also every `.install` rule | §4.1 recommendation |

### 5.2 False negatives (a handoff that is not tagged)

| # | Case | Why missed | Covered elsewhere? |
|---|---|---|---|
| N1 | crontab `* * * * * bash /tmp/x.sh` or `python3 ~/x.py` | The tainted file is **read** by an interpreter; the exec is of an untainted `bash`/`python3` | No. Phase 3 has no open-read rule for arbitrary scripts. The biggest gap; owner question 3 |
| N2 | `.bashrc` line runs an agent-written binary in the human's terminal | Attended (terminal) | `persist.shell-rc.agent` at write (audit), `handoff.rc.source` at read (audit) |
| N3 | Payload is not a file: `ExecStart=/bin/sh -c 'curl … \| sh'` in an agent-written unit | No tainted exec, only tainted unit text | `handoff.service.read` (audit), Phase 3 §9 config-text class |
| N4 | Taint lost: evicted (slice 1), rewritten by an untagged tool, reboot before ledger reload | No taint | Phase 3 slice 2, §6.1 rows 15–16 |
| N5 | `systemd-run --user sh -c …` from an agent | `sh` is untainted | Partly: `systemd-run --user /path/agent-written` **is** caught (systemd execs a tainted file, `always`). Phase 3 question 10 remains for the rest |
| N6 | A terminal nobody sits at (`tmux` left running, `script`, `ssh -t` in CI) | Reads as attended | Same limit as `AGENT_UNSAFE_LAUNCH` |
| N7 | Ancestor walk truncated at 16 | Treated as **unattended** (`limitations.md:81-92`), so this is a false positive, not a miss | — |
| N8 | `ld.so /path/x`, `dlopen` | Exec rules see only `bprm`; `taint_mmap` is Phase 3 slice 3 | Extend §4.3 step 1 to `taint_mmap` later? No: mmap has no exec boundary to commit at. Leave out |

## 6. Verifier and stack risk

- **`on_exec`.** It adds one scratch field copy, one compare and an OR. The walk's call site stays single, by widening its guard, not by adding a second call. Expected under +1 % on every leg [G]. The headroom is large: 199,236 / 1M on alma9 [V].
  - **Risk 1, the walk running for more execs.** The walk now runs on every unattended-mode taint hit. That changes runtime cost (rare, a taint hit), not verified instructions.
  - **Risk 2, an `||` guard splitting paths.** The verifier could treat the widened guard as two paths into the walk and verify it twice. The phase-boundary pattern (`exec.rs:216-221`; write `want_*` to `v`, read back volatile) is the known fix. Measure: verifier counts before and after on debian12 and alma9 (plan task H1.4).
- **`taint_bprm`.** One `EXEC_SCRATCH` lookup and a field OR in a program Phase 3 S2 already budgets [I]. It must not share the guard's LSM program (704,614 on debian12 [V]); Phase 3 already makes it separate.
- **Stack.** `ExecVars` lives in per-CPU map memory, not on the stack (`exec.rs:229-236`). The new field costs no stack [V pattern].

## 7. Kernel tiers

| Tier / leg | HANDOFF | Why |
|---|---|---|
| T2 fedora 7.2, ubuntu2404 6.8, debian12 6.1, NixOS | on, if Phase 3 S1 passes | `taint_bprm` LSM + inode storage |
| T2 alma9 5.14 (floor) | on **iff** Phase 3 S1 finds inode storage usable from LSM on 5.14 [G]. The walk already runs there (verifier counts list it) [V] | Phase 3 decision 1 depends on the same spike |
| T1 (`ubuntu2404-nolsm`) | off, `reason = no BPF-LSM` | No LSM, so no taint. `.handoff` rules compile and never match |
| T0, Tx | off | Same |

One more condition, at every tier: the `fentry` before `LSM` ordering on `security_bprm_check` (H-S1). If a leg differs, the fallback is a separate `HANDOFF_SCRATCH` per-pid LRU map that `on_exec` looks up once per exec. That costs one lookup on every exec (the hot path), so it is the fallback, not the plan.

## 8. Failure semantics (P2 rows)

| Condition | Result | Test |
|---|---|---|
| `taint` group not attached | No HANDOFF; coverage `handoff: off`, `degraded` | `handoff_off_without_taint_group` |
| Scratch missing at `taint_bprm` | Counted `HANDOFF_SCRATCH`; no tag; `degraded` | `handoff_scratch_miss_counted` (unit: count path) |
| Scratch evicted before `on_exec` | Existing `SCRATCH_MISS`; no tag | existing |
| Ring full at `RawExec` | Tag still set in the kernel; userspace misses the origin and explain says "origin unknown" | existing `drop_idx::EXEC` |
| Daemon dead | Pinned programs keep setting and enforcing (spec §7) | covered by Phase 3 K-T7 extended (H-K7) |

## 9. Test plan (RED first)

Each test is written first and must fail for the stated reason before the code lands.

**Unit (host)**
- U1 `tags_all_includes_handoff`: `ALL == 255`, `Tag::ALL.len() == 8`, `Tag::from_bits(128) == [Handoff]`. RED: compile error or assert on 127. Must fail on the assert, not on a missing symbol, so add the constant at 0 first.
- U2 `orphan_trigger_excludes_handoff` and `self_guarded_includes_handoff`, per the owner's answers. RED: assert.
- U3 `exec_scratch_layout`: size 48, `handoff` at offset 40. RED: size 40.
- U4 `policy_parses_handoff_tag`: a rule with `tags = ["HANDOFF"]` compiles to `tag_mask & 128`. RED: serde unknown variant.
- U5 `check_refuses_enforce_handoff`: enforce on a `HANDOFF` rule is an error. RED: accepted.
- U6 `origin_for_handoff`: a `RawExec` with `tags_added = HANDOFF`, `match_kind = HANDOFF` gives `TagOrigin { Handoff, me, MatchKind::Handoff }`. RED: no origin (today's behaviour, §3).
- U7 `consumer_handoff_column`: `[[consumer]] handoff = "always"|"unattended"|"never"` parses; default `never`; the mode fold takes the max. RED: unknown field.
- U8 `shipped_policy_handoff_rules_audit`: every `.handoff` rule in `policy.toml` is audit and its class has ≤ 8 rules. RED: no rules.

**VM scenarios** (`T2_LEGS` unless noted; writer `lt-agent`; the unattended context is `unattended_sh`; the attended one is the harness shell, which holds a terminal or console per `limitations.md:89-92`)

| Id | Steps | Pass when | RED reason |
|---|---|---|---|
| H-K1 cron-shape | `lt-agent` writes `/tmp/p` (`#!/bin/sh\ncat ~/.ssh/id_test; sleep 1`) and `chmod +x`; `unattended_sh '/tmp/p'` | `RawExec` for `/tmp/p` has `tags_added ∋ HANDOFF`; the `cat` child holds HANDOFF; one `cred.ssh.handoff` audit record whose explain names the `lt-agent` writer | no HANDOFF bit |
| H-K2 attended | Same file, run from the harness shell | No HANDOFF; Phase 3's `handoff.exec.untagged` record only | n/a (guards against over-tagging; must pass before and after) |
| H-K3 agent's own run | `lt-agent -c /tmp/p` unattended | No HANDOFF (consumer holds AGENT) | n/a, guard |
| H-K4 git hook | `lt-agent` writes `.git/hooks/pre-commit` (`cat ~/.ssh/id_test`); harness-shell `git commit` | Hook process HANDOFF though attended; `cred.ssh.handoff` record | no bit |
| H-K5 systemd direct | `lt-agent` writes `/tmp/svc`; `systemd-run --wait /tmp/svc` (not via `sh -c`) | HANDOFF via `always` | no bit |
| H-K6 egress | H-K1 payload also connects to a non-loopback address | `egress_match` for `handoff-egress` | no rule |
| H-K7 P1 | Daemon SIGSTOPped; H-K1 | Tag still set; the record lands after SIGCONT | — |
| H-K8 inheritance + orphan | H-K1 payload double-forks a `sleep` | Detached `sleep` holds HANDOFF; ORPHAN_OF per question 4 | no bit |
| H-K9 soak (not CI) | 7 days on the desktop and the dogfood server, `.handoff` rules audit | Count per class of distinct (consumer exe, class) pairs a human had to read. Over ~1/day on a class keeps it audit | — |
| H-K10 tier | `ubuntu2404-nolsm` | coverage `handoff: off (no BPF-LSM)`; no bit | — |
| H-K11 interpreter-read gap | `unattended_sh 'sh /tmp/p'` | **Documents** N1: no HANDOFF. A line in `limitations.md`. Flips to a pass condition only if question 3 picks (b) | — |

**Spikes before code**
- **H-S1** On each T2 leg, with a test LSM program on `bprm_check_security` that writes a marker into `EXEC_SCRATCH`: is the marker present at `sched_process_exec`, or did the fentry's round 0 `insert` overwrite it? It can run alongside Phase 3 S3, which inspects the same hook.
- **H-S2** Verifier counts of `on_exec` with the widened walk guard on debian12 and alma9: one call site, no path split.

**H-S1 result (2026-12-10) [V on debian12 6.1, alma9 5.14, ubuntu2404 6.8, fedora 7.2; NixOS not run].** The LSM program's write survives. A replica of `on_bprm` (fentry), a test LSM program on `bprm_check_security` that ORs one bit per round into the scratch, and `on_exec` (tp_btf) gave `handoff == (1 << rounds) - 1` at `sched_process_exec` in 17 of 17 execs per leg, with 0 scratch misses. This held for direct execs, `#!` scripts (two rounds), a git hook, and a `systemd-run` unit. Attach order made no difference (fentry→LSM and LSM→fentry), and a failed exec (`ENOENT` interpreter, `ENOEXEC`) left no stale bit for the next exec in the same pid. So the `HANDOFF_SCRATCH` fallback (§7) is not needed on these kernels. Details and raw logs: Phase 3 spec §13.1, `spikes/phase3/raw/`.

## 10. Alternatives considered

| Alternative | Verdict |
|---|---|
| **Copy the writer's tags onto the consumer** (AgentLoupe's label move) | Rejected. AGENT carries session semantics (`agent_session`, `exec.rs:413-416`), and AGENT rules are tuned for agents, not for cron jobs. One tag lets the owner tune handoff on its own |
| **Write HANDOFF into task storage at `bprm_check_security`** | Rejected. Exec can still fail after the check (a later LSM's deny, an ELF load error), leaving the old image tagged. The scratch-then-commit pattern exists for this reason |
| **A separate `HANDOFF_SCRATCH` map** | Fallback only (§7). It adds a lookup to every exec |
| **Global `HANDOFF_WRITERS` word in `TAINT_CONFIG`** | Rejected for the rule column (§4.2): not replayable by `plan` |
| **Reader propagation for interpreters** | Not adopted here. That is question 3's option (b), scoped to unattended interpreters |

## 11. Owner questions (decided 2026-12-10)

The owner decided all ten on 2026-12-10 and took the recommendation every time. The questions and options under the table are the record of what was asked.

| # | Decision | Needed before |
|---|---|---|
| 1 | Yes. HANDOFF is Phase 3 slice H, built after slice 2 (durable taints) | Slice H |
| 2 | (a) Accept GUI false positives in audit and count them in H-K9. Add (b), an `attended_launchers` exe set, only if H-K9 shows more than about one a day | Slice H |
| 3 | (a) Detection now: a Sigma rule over `taint_use` of an unattended interpreter. (b) is the likely next slice if H-K9 shows real cron payloads are mostly interpreter-run. H-K11 stays a documented gap | Slice H |
| 4 | Exclude HANDOFF: `ORPHAN_TRIGGER = ALL & !(WEB_RUNTIME \| HANDOFF)` | Slice H |
| 5 | Yes. `SELF_GUARDED` gains HANDOFF, enforced from day one through the self class | Slice H |
| 6 | No `handoff_session` field in H1. Revisit when W5 needs it | W5 |
| 7 | Yes. `TAINT_TAGS` stays `ALL & !PKG_MANAGER`, so HANDOFF taints | Slice H |
| 8 | The §4.5 list (10 `cred.*` and 6 `persist.*` classes) | Slice H |
| 9 | Yes. Add the `pre-commit` framework's hook to decision 4's stub-hash clear, with per-version hashes collected in H-K9 | Hook enforce |
| 10 | A separate small PR fixes WEB_SPAWN's missing origin, independent of Phase 3 | None |

1. **Adopt HANDOFF at all**, as a Phase 3 slice ("H") after slice 2 (durability)? Recommendation: yes. Build it after Phase 3 slice 2, since a cron payload outlives a volatile taint.
2. **GUI false positives (P3).** (a) Accept them in audit and measure in H-K9. (b) Add an `attended_launchers` exe set (desktop shell, IDE host) that the walk treats as a person present. (c) Make `handoff.ide.exec` `never`. Recommendation: (a) for slice H1, then (b) if H-K9 shows more than ~1/day. (b) costs one more set lookup per walked ancestor, only on a taint hit.
3. **Interpreter-read gap (N1).** (a) Leave it to detection: a Sigma rule over `taint_use` of an unattended interpreter. (b) An `open_read` consumer rule for an interpreter exe set that sets HANDOFF on the reading interpreter when unattended. That means a per-task "exec'd unattended" bit, set at exec, because the walk cannot run in a preemptible `file_open` program (`ancestry.rs:15-17`). (c) Nothing. Recommendation: (a) now. (b) is the most likely next slice if H-K9 shows real cron payloads are mostly interpreter-run [G: attacker crontabs commonly use `bash -c`/`python3 x.py`].
4. **`ORPHAN_TRIGGER`.** Exclude HANDOFF, as WEB_RUNTIME is (recommended, §4.1), or keep the `ALL & !WEB_RUNTIME` formula?
5. **`SELF_GUARDED`.** Add HANDOFF? This is enforce from day one through the self class. Recommendation: yes. A root cron payload should not be able to stop trueroot, and the FP is rare.
6. **Session.** Add `handoff_session` to `TaskLineage` (+16 bytes, `RAW_VERSION` bump) so W5 can kill a whole handoff tree, or rely on userspace joining origin and `taint_use`? Recommendation: no field in H1. Revisit when W5 wants it.
7. **Does HANDOFF taint?** Recommendation: yes (`TAINT_TAGS` keeps `ALL & !PKG_MANAGER`), so multi-stage persistence chains stay visible.
8. **Which classes get `.handoff` rules.** The §4.5 list, or also `persist.php`, `persist.logs` and the `web.*` classes? Recommendation: the §4.5 list.
9. **Hook managers beyond husky/lefthook** (`pre-commit` framework) in decision 4's stub-hash clear? Recommendation: yes, collected from H-K9.
10. **WEB_SPAWN's missing origin** (§3, §4.6): fix it in the same slice, since the same `origins()` change applies? Recommendation: a separate small PR, not in this slice.
