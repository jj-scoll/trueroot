# Design: audit-only decoy rules for untagged processes (issue #83)

Reader: the repo owner, choosing a shape for #83 before a plan is written. Doc type: design, no implementation. Out of scope: enforce for untagged processes, FIM records for reads (`fim.rs:300-302` stays as it is), the `inode_*` hooks for untagged tasks (question 3), the Phase 3 `HANDOFF` tag, and any change to the threat model's trust in untagged root (`docs/spec.md:151`).

Labels: **[V]** read in this repo at `39c65cc` (file:line given). **[I]** inferred from verified facts or from general kernel and BPF knowledge, not checked here; a claim taken from the text of #83 and not re-checked is marked [I, #83]. **[G]** a guess or a sizing target; each is settled by a measurement in §7 before code depends on it. No VM was run for this note.

## 0. Summary

- **Gap.** A policy rule cannot match an untagged task. `policy_hook` returns before any class lookup when `l.tags == 0`, so an ssh login, a cron job or a shell started from either can read a decoy credential and leave no `policy_match`.
- **Decided (2026-12-10, §8): option B2.** A rule may carry `untagged_paths`, a short list of explicit absolute files and no tags. Such a rule must be `mode = "audit"` and `action = "deny"`. Compile resolves each file to an inode and writes it to a new small map, `UNTAGGED_OBJ_{A,B}`. The value holds the class, the rule index and the opener set. In the kernel, an untagged `file_open` does one gated hash lookup. On a hit it emits the record from its own short branch, which never rejoins the rule walk. The verifier cost is then added to the walk's count, not multiplied by it, and the hot-path cost is one lookup, paid only when some untagged rule is loaded.
- **Rejected for now.** A: a general `tags = ["UNTAGGED"]` selector, which costs a full class walk on every untagged open and floods records on a dev box. C: userspace only. Sigma sees execs only, and fanotify adds a second event pipeline that attributes by pid alone. C2 (fanotify) is kept as the Tx fallback (question 8).
- **Tiers.** T2, T1 and T0 behave the same, because the record is audit-only and the fentry twin runs the same code. Tx gets nothing new.

## 1. The gap, with evidence

- The kernel walk ends at once for an untagged task: `if l.tags == 0 { return 0; }` (`crates/trueroot-ebpf/src/policy.rs:511-515`). This happens after `fim_observe` (`:504`) and before `POLICY_SEL` is read (`:516`) [V].
- The reference evaluator says the same: "An untagged process (`tags == 0`) never matches" (`crates/trueroot-policy/src/eval.rs:42-43`). The match test is `e.tag_mask & tags == 0 → continue` (`eval.rs:75`) [V].
- `check` refuses a rule with empty `tags` (`crates/trueroot-policy/src/check.rs:429-433`, `CheckError::EmptyTags`). So no rule can mean "untagged" [V].
- ORPHAN_OF is no escape: `orphan_check` returns when `tags == 0 && child_tags == 0` (`crates/trueroot-ebpf/src/lineage.rs:111-113`) [V].
- FIM records no read: `op_of` maps `FILE_OPEN` only `if a.write` (`crates/trueroot-ebpf/src/fim.rs:300-302`) [V].
- A scenario already pins the silence: `g3_aws_credentials_by_lineage` reads the file untagged with `sh_in("/bin/sh", …)` and then asserts exactly one record, the install read's (`crates/trueroot-vmtest/src/scenarios/prevention.rs:1105,1123-1129`) [V]. Every option below must keep that true for files that are not decoys.
- The decoys (`deploy/dogfood/decoys.txt`, 8 paths) sit inside five shipped classes, entered in three ways. `~/.aws/credentials` and `~/.aws/config` are file entries of `cred.aws-sso` (`crates/trueroot/assets/policy.toml:159`). `~/.ssh/` is a directory entry of `cred.ssh` (`:85`). `~/.password-store/**` is a tree entry (`:282`). The agent-token and browser files are file globs (`:237`, `:312`) [V]. One inode belongs to at most one class: an inode two classes claim is dropped from both, with `Warning::ObjectInTwoClasses` (`crates/trueroot-policy/src/compile.rs:547-553`) [V]. So a separate "decoy" class over the same files would void the `cred.*` coverage of those files.
- Today an untagged read is covered only outside the product. `cargo xtask dogfood-report` reports the atime witness (the first read only, no pid) and execs whose argv names a decoy (`deploy/dogfood/README.md:145-160`, `xtask/src/dogfood_report.rs:331-361`) [V]. The figure "0 `policy_match` in 8 days" and the tagged `cred.aws-sso.install` hit are [I, #83].
- Threat model: "Untagged root is a trusted admin and out of scope as an adversary" (`docs/spec.md:151`) [V]. This design does not change that. A decoy read is an *indicator*: nothing legitimate opens a decoy, so recording the read judges no admin's work. That reasoning holds for decoys only, and it is why option A is rejected.

## 2. Options

| | Shape | Hot-path cost (untagged `file_open`) | Verifier (debian12 `file_open`, now 538,700 [V]) | Records on a dev box | Verdict |
|---|---|---|---|---|---|
| A | `tags = ["UNTAGGED"]` on any audit rule; the kernel ORs a pseudo-bit into `tags` and runs the normal walk | full `class_at`: `OBJ_CLASS`, a name read plus `NAMED`, up to 4 `DIR_CLASS` parents (`DIR_WALK_DEPTH`, `trueroot-common/src/lib.rs:613`), and the suffix scan for gated classes. Also on the 11 inode hooks | small if `tags` is laundered [I]; ×2 if the walk is verified once per tag state, which would put it over 1M [I] | high: every `aws` CLI read (python, which `except_openers` cannot name: `policy.toml:175-177`), every shell's history read, every `git`/`ssh` key read | reject |
| B1 | `untagged_paths` as in B2, but a hit sets the pseudo-bit and **rejoins** the walk | one gated lookup on a miss; the full walk on a hit | the walk is reached in two states; launder makes them prune [I], and a miss doubles the walk [I] | only listed files | fallback, if B2's stack does not fit |
| **B2** | `untagged_paths`; a hit emits from its own branch and returns | one `Array` config read (inlined when JITed [I]), plus one hash lookup when any untagged rule is loaded | additive: the branch's own paths (lookup, opener check, reserve, path read), about 1-5k [G] | only listed files, minus `except_openers` | **recommend** |
| C1 | Sigma over exec argv | none | none | none | already the dogfood witness; it misses `cd ~/.aws; cat credentials`, `tar`, `python open()`. Sigma sees execs only (`crates/trueroot/src/detect/mod.rs:1`) [V] |
| C2 | daemon puts fanotify `FAN_OPEN` marks on decoy inodes | only on the marked inodes (fsnotify) [I] | none | only listed files | Tx fallback only (question 8) |

The costs behind the verdicts:
- **A.** A's hot-path cost lands on nearly every open on a box with no agents. The verifier risk is real: the first S1 build, with one branch per mask bit, took debian12 `file_open` over 1M and the leg fell to T1 (`docs/spikes/verifier-counts.md:324-326`) [V]. The 11 inode programs would also grow. The cost in records decides it anyway: A makes "untagged" a policy subject, which the threat model says it is not.
- **B2 vs B1.** Both match the same objects. The difference is the verifier. In B2 the untagged branch ends in `return`, so the walk stays verified once. B1 relies on `launder` to merge two entry states into the walk, and the log has two cases where a missed merge doubled a count (`verifier-counts.md:88-115`, `:242-249`) [V]. B2 duplicates the record fill (about 20 stores and one `bpf_probe_read_kernel_str`) [V for the fill, `policy.rs:599-631`].
- **C2.** fanotify notification events are allowed; only permission events are banned (`docs/superpowers/specs/2026-12-01-w2-antivirus-design.md:49`) [V]. C2 works at Tx and costs no verifier. Its drawbacks:
  - The event carries a pid only. It has no `start_ns` and no in-context uid, and a short `cat` may exit before the daemon reads the event [I].
  - It is a second pipeline with its own overflow (the queue limit) [I].
  - Its records are not `policy_match`, so they carry no rule id and no policy generation.

## 3. Recommended design (B2)

### 3.1 Schema and check (`model.rs`, `check.rs`)

```toml
[[rule]]
id = "decoy.aws"
object_class = "cred.aws-sso"
untagged_paths = ["/root/.aws/credentials", "/root/.aws/config"]
action = "deny"          # required
mode = "audit"           # required; enforce is a check error
except_openers = ["restic"]
```

- `Rule` gains `#[serde(default)] untagged_paths: Vec<String>` (`model.rs:320-339`). The struct is `deny_unknown_fields`, so an older daemon refuses such a policy at parse time and keeps its active one [V for the attribute; I for the apply path].
- `check` keeps `EmptyTags` for a rule with neither `tags` nor `untagged_paths`. It adds the following errors:
  - `UntaggedWithTags`: both fields are set. One rule has one meaning.
  - `UntaggedEnforce`.
  - `UntaggedAllow`.
  - `UntaggedPathNotExplicit`: a path that is not absolute, or that contains `~`, `@web`, a glob character, or a trailing `/`. This rule is what makes "decoy-only" structural: an untagged rule cannot be written to cover `~/.aws/credentials` in every home.
  - `TooManyUntaggedPaths`: more than `UNTAGGED_OBJ_MAX` paths (64 [G]).
- `suffix_only` and `untagged_paths` cannot be combined (error).

### 3.2 Compile (`compile.rs`)

- Each `untagged_paths` entry is resolved with `Resolver::paths`. It must resolve to a regular file that the rule's own class covers. That means one of three things: the inode is the class's `OBJ_CLASS` entry, the parent is a `DIR_CLASS` entry of that class within its depth, or the path matches the class's globs. Otherwise it is the error `UntaggedPathOutsideClass`. Because the file is not moved to another class, the shipped `cred.*.install` rules keep covering it for tagged openers.
- A path that does not exist gives `Warning::UntaggedPathMissing`, not an error (question 5).
- Output: `untagged_obj: Vec<(InodeKey, UntaggedEntry { class_id, rule_idx, opener_set })>`. Two rules that name the same inode give an error. The rule receives a `rule_idx` and a name in the generation's names, so `entity.rs:996-998` renders its id. It takes **no `RuleSet` slot**: the walk never consults it, so `MAX_RULES_PER_CLASS` (8) is not touched.
- `config_idx::UNTAGGED_N_A` and `UNTAGGED_N_B` hold the number of entries in set A and set B. There are two, one per A/B policy set like every other policy map, so that writing the inactive set during an apply never changes the count the kernel reads for the active one.

### 3.3 Kernel (`policy.rs`, `maps.rs`)

- New `HashMap<InodeKey, UntaggedEntry, 64>` maps `UNTAGGED_OBJ_A` and `UNTAGGED_OBJ_B`, swapped with the rest of the set by `POLICY_SEL`.
- At `policy.rs:511` the early exit becomes:
  ```
  if l.tags == 0 {
      if a.hook != FILE_OPEN || config(UNTAGGED_N_A + sel) == 0 { return 0; }
      return untagged_open(a, task);   // always 0
  }
  ```
  `a.hook` is a constant in each inlined program, so the inode programs should drop the branch and gain no instructions [I; to measure].
- `untagged_open` takes these steps:
  1. Read `sel`.
  2. Look up `UNTAGGED_OBJ_{sel}[a.object]`. On a miss, return 0.
  3. Read the opener the way `:517-521` does. When `excepted(sel, opener_set, opener)`, return 0.
  4. Reserve a `RawPolicyMatch` under `drop_idx::POLICY_MATCH`. The fields are `action = DENY`, `mode = AUDIT`, `effective = EFF_AUDIT`, `hook = FILE_OPEN`, the generation stamp, `object`, `parent` and the basename. The header comes from `fill_header` with `EMPTY` lineage. It still carries tgid, pid, ppid, uid, euid and `start_ns` (`crates/trueroot-ebpf/src/events.rs:96-111`) [V].
  5. Return **0, unconditionally**. Enforce is refused twice: by `check`, and by this branch, which never returns `-EACCES` and never reads `ENFORCE_ENABLED`.
- Userspace needs no change to render the record. `policy_match` does not branch on tags, and the reason reads "audit by rule decoy.aws on class cred.aws-sso; mode audit" (`crates/trueroot/src/entity.rs:959-1034`) [V]. The ECS `process.*` fields come from the entity cache by tgid (`entity.rs:885-902`) [V].

## 4. Failure semantics

| Condition | Result |
|---|---|
| No untagged rule loaded (`UNTAGGED_N_A + sel == 0`) | Same as today: return 0, after two `Array` reads (`POLICY_SEL`, then `CONFIG[UNTAGGED_N_A + sel]`) |
| Lookup misses (any other file) | Return 0; no record, so `prevention.rs:1123-1129` still holds |
| Ring buffer full | `DROPS.policy_match` is counted, as for tagged matches (`policy.rs:599`) [V]; no record |
| Decoy replaced by a new inode (an editor's save-by-rename, `cp` over it, remove and re-plant) | The entry is stale and the decoy is silent until the next `policy apply` or daemon start [I]. The atime and argv witnesses still cover it. `status.json` gains `untagged_entries` so a drop to 0 is visible |
| Decoy missing at compile | `UntaggedPathMissing` warning; the rest of the policy applies |
| Verifier rejects the larger LSM program | Today's loader behaviour: the leg falls to T1 (`verifier-counts.md:324-325`) [V]. A tier loss is a ship blocker, and §7 V8 gates on it |
| A/B swap during an open | One `sel` per invocation, so the record names the generation it walked [V for the existing read, `policy.rs:516`] |
| Enforce requested | `check` error; the kernel branch cannot deny in any case |
| Another LSM already denied (T2) | `trueroot_fopen` returns `prev` before the walk (`crates/trueroot-ebpf/src/main.rs:131-134`) [V]; no record. The T1/T0 fentry records it [I] |
| Opener started before the daemon | The header has a pid and uid; `process.executable` may be empty if the entity cache never saw its exec [I] |
| trueroot's own reads (AV scan, FIM hashing) | Recorded unless excepted (question 4) |
| `O_PATH` open, `stat`, `ls -l` | Not a `security_file_open` and no content read, so no record [I] |
| `mv` or `ln` of a decoy by an untagged task | No record; `file_open` only (question 3) |

## 5. Tier behaviour

| Tier | Program | Untagged decoy read |
|---|---|---|
| T2 | `lsm/file_open` → `policy_file_open(file, true)` (`main.rs:127-138`) [V] | one audit `policy_match`; never denied |
| T1, T0 (and T2 whose LSM attach failed) | `fentry/security_file_open` → `policy_file_open(file, false)` (`main.rs:140-149`) [V] | the same record. The fentry runs before any LSM decides [I] |
| Tx | none | nothing new; the dogfood witnesses only |

No new helper is used, so no tier's kernel floor moves [I]. `bpf_get_current_task_btf` is already called on this path (`policy.rs:506`) [V].

## 6. Cost to measure before choosing the final shape

- **Verifier.** The latest recorded counts are debian12 `file_open` 538,700 and alma9 105,513 (`verifier-counts.md:308`) [V]. The T1 twin `security_file_open` was last recorded at 252,596 (ubuntu2404-nolsm, W1 Task 6, `verifier-counts.md:83-84`) and has not been re-measured since slice 5 [V for the record]. Budget for B2: under +10,000 on every leg, and under G-25's 800,000 (`verifier-counts.md:137`) [G for the +10k]. If B2 goes over budget, or the 512-byte stack limit is hit (the slice 5 lesson, `verifier-counts.md:300-302`) [V], try B1 next.
  - **Measured (2026-12-10, `verifier-counts.md`, "Issue #83 (B2)")** [V]. `file_open` before → after: debian12 539,226 → 503,826, ubuntu2404 124,998 → 121,151, alma9 105,033 → 118,662 (+13,629, over the +10k). The T1 twin `security_file_open` on debian12: 498,252 → 469,421. Every inode program and `exec_target` on debian12 is at or below `main` (largest change `inode_link` +100). V8 cost of an untagged open that misses, with one decoy loaded: +47 to +65 ns per `trueroot_fopen` run (125-131 → 178-194 ns). **The owner accepted the alma9 +13,629 on 2026-12-10**, so B1 was not tried.
- **Hot path.** `w1_open_cost_reported` measures wall time and was too noisy to separate under load (`docs/spikes/w1-hooks.md:92-97`) [V]. Use `BPF_ENABLE_STATS` instead, as `crates/trueroot-vmtest/src/scenarios/fim.rs:1237` and `crates/trueroot-vmtest/src/bench/workloads/net_storm.rs:16` already do: the mean `run_time_ns / run_cnt` of `trueroot_fopen` over untagged opens of an unclassified file, with `UNTAGGED_N_A`/`UNTAGGED_N_B` 0 and then 1 [V that the pattern exists].
- **Volume.** On the dogfood box, count records per day from backups, AIDE or ClamAV over `/root`, and trueroot's own scans. These are the expected false-positive sources [I]. On a dev box with no `untagged_paths` the volume is 0 by construction.

## 7. Test plan (RED first)

Order matters for RED: the schema and compile land first, with the kernel untouched. Then V1 fails for the intended reason, no record, instead of failing on a policy parse error.

Unit tests (`crates/trueroot-policy/tests/policy.rs`):
- U1 `untagged_paths_parses_and_checks`. RED: serde "unknown field `untagged_paths`".
- U2 `untagged_enforce_refused`, U3 `untagged_with_tags_refused`, U4 `untagged_allow_refused`, U5 `untagged_path_not_explicit_refused` (cases: `~/x`, `/a/*`, `/a/`, `@web/x`, `x`). RED: each returns `Ok` until its check exists. Each case is asserted as its own `CheckError` variant, never as "some error".
- U6 `empty_tags_still_refused`: a regression guard (it passes today, so it is not RED).
- U7 `untagged_obj_compiled`: a fake resolver gives `untagged_obj == [(inode, {class, rule_idx, opener_set})]`, and the class's `RuleSet.n` is unchanged. RED: the field is missing, a compile error. To make it fail on the assert, add the field empty first.
- U8 `untagged_path_outside_class_refused` and `untagged_path_missing_warns`.
- U9 `eval_untagged_matches_kernel_contract`: the reference evaluator's `evaluate_untagged(c, inode, opener)` gives `Some(rule)` for a listed inode, `None` for an unlisted inode of the same class, and `None` for an excepted opener.
- U10 object test (`trueroot/tests/ebpf_object.rs`): `UNTAGGED_OBJ_A` and `UNTAGGED_OBJ_B` exist with 64 entries.

vmtest scenarios (`crates/trueroot-vmtest/src/scenarios/prevention.rs`, all T2 legs unless noted):
- V1 `untagged_decoy_read_audited`. The policy is shipped plus a class over `/var/tmp/trueroot-w1/decoy/` and a rule with `untagged_paths = [".../decoy/a"]`, with `enforce_enabled = true`. Run `sh -c 'echo $$; exec cat .../decoy/a'` untagged. **Pass:** `cat` exits 0, and exactly one `policy_match` arrives within `EV`, with `rule.id == "decoy.test"`, `effective == Audit`, `process.pid` equal to the echoed pid, `process.executable` ending `/cat`, `user.id == "0"`, and tags empty. RED: times out with no record (the kernel is unchanged).
- V2 `untagged_other_file_silent`. In the same run, untagged reads of `.../decoy/b` (same class, not listed) and of a file in another class. **Pass:** 0 records for either. A guard, green before and after.
- V3 `untagged_decoy_tagged_rule_unchanged`. `LT_NPM` (PKG_INSTALL) reads `.../decoy/a`. **Pass:** exactly one record, from the class's tagged rule and not `decoy.test`. A guard.
- V4 `untagged_decoy_except_opener`. `LT_HEAD` is listed in `except_openers` and reads it. **Pass:** 0 records. RED until the opener check exists, then green. Needs V1 green first.
- V5 `untagged_decoy_enforce_refused`. `trueroot policy check` on the rule with `mode = "enforce"`. **Pass:** non-zero exit, and the message names `UntaggedEnforce`.
- V6 `untagged_decoy_audited_below_t2`, on ubuntu2404-nolsm (T1): V1's pass condition through `trueroot_fopenf`. RED as V1.
- V7 `untagged_decoy_rename_silent`. Untagged `mv` and `ln` of the decoy. **Pass:** 0 records. This documents the scope of question 3.
- V8 `untagged_cost_reported` (asserts load, prints cost). **Pass:** status `tier == "T2"` on every T2 leg, with the rule loaded. The `verifier trueroot_fopen` and `trueroot_fopenf` counts are each within budget (§6). The `BPF_ENABLE_STATS` mean is printed for `UNTAGGED_N_A`/`UNTAGGED_N_B` 0 and 1. Record the figures in `docs/spikes/verifier-counts.md`.
- The existing `g3_aws_credentials_by_lineage` must stay green untouched. It is the regression proof that A's behaviour did not leak in.

Docs, when built: the "An agent can plant a script…" entry in `docs/limitations.md:103-113` says the walk "returns at once for an untagged task". Narrow that entry to "except for files listed in an `untagged_paths` rule". Add the `untagged_paths` rule to `deploy/dogfood/README.md` §7, and change its stated limitation at `:145-148`.

## 8. Owner questions (decided 2026-12-10)

The owner decided all eight on 2026-12-10, each as recommended below. The questions under the table are the record of what was asked. "Needed before" names the first step of §7 that depends on the answer: schema (U1-U6), compile (U7-U9), kernel (U10, V1-V8), or the dogfood rollout.

| # | Decision | Needed before |
|---|---|---|
| 1 | B2: decoy paths only. No general untagged selector (A) | Schema |
| 2 | A rule-level `untagged_paths`: explicit absolute files, no `tags` beside it, `action = "deny"`, `mode = "audit"` | Schema |
| 3 | `file_open` only. The inode hooks keep the early exit; the namespace hooks are added only if dogfood shows decoys being moved | Kernel |
| 4 | Yes. Compile adds the daemon's executable to every untagged rule's opener set, and `policy check` says so | Compile |
| 5 | A missing decoy is `Warning::UntaggedPathMissing`, not an error, plus `status.json.untagged_entries` | Compile |
| 6 | No untagged rule in the shipped `policy.toml`. The dogfood box's active policy adds them from `decoys.txt` | Dogfood rollout |
| 7 | No kernel deduplication in v1. Revisit if V8 or the dogfood shows a reader looping | Kernel |
| 8 | No fanotify path now. `docs/limitations.md` records the Tx gap | Any time |

1. **Scope: decoy-only (B2) or a general untagged selector (A)?** Recommend B2. A turns trusted untagged root into a policy subject (`docs/spec.md:151`) and costs a full walk on every untagged open. Revisit it only if dogfood data shows a need beyond decoys.
2. **Schema: a rule-level `untagged_paths`, a top-level `[decoys]` block, or `tags = ["UNTAGGED"]`?** Recommend `untagged_paths` on a rule, with no `tags` beside it and explicit absolute files only. It reuses rule ids, `except_openers` and rendering. It keeps decoys in their `cred.*` class, so the tagged rules still fire on them. And it cannot be widened into A by a glob. The cost is one rule per class: 5 on the dogfood box.
3. **Hooks: `file_open` only, or also rename, link, unlink and setattr of a decoy?** Recommend `file_open` only. The inode programs stay unchanged, and a read is the act that matters. Add the namespace hooks if dogfood shows decoys being moved.
4. **Should trueroot's own reads (AV scan, FIM hashing) be excepted automatically?** Recommend yes. Compile adds the daemon's executable inode to every untagged rule's opener set and says so in `policy check` output. The cost is that `trueroot` itself becomes a blind reader of decoys. That is acceptable because untagged root is trusted, and a tagged lineage running it still meets the tagged rules.
5. **A missing decoy at compile: warning or error?** Recommend a warning plus `status.json.untagged_entries`. An error would block every `policy apply` while a decoy is being re-planted.
6. **Ship an untagged rule in the default `policy.toml`?** Recommend no. The shipped default stays zero-cost (`UNTAGGED_N_A` and `UNTAGGED_N_B` both 0), and the dogfood box's active policy adds the rules from `decoys.txt`.
7. **Deduplicate in the kernel (one record per tgid and inode)?** Recommend not in v1. Volume is bounded by the operator's list, and drops are already counted. Revisit if V8 or the dogfood shows a reader looping.
8. **Use fanotify (C2) for Tx hosts?** Recommend not now. Record it in `docs/limitations.md` as the Tx gap, and build it only if a Tx deployment matters.

## 9. Open risks

- **The B2 verifier figure is a guess** [G]. A shared stack slot or an un-pruned path could cost far more than 5k on debian12, which has 461k of headroom. V8 is the gate, and B1 is the fallback.
  - **Resolved (2026-12-10)** [V]. Measured: debian12 `file_open` 503,826 (−35,400), `security_file_open` 469,421; ubuntu2404 121,151; alma9 118,662 (+13,629, the one leg over the +10k budget). Every T2 leg stays at T2. The owner accepted the alma9 +13,629 on 2026-12-10. The stack risk below did not occur in the shipped shape: the decoy fills `best` and shares the record tail. A variant with its own record fill as a BPF-to-BPF call was rejected ("combined stack size of 3 calls is 544").
- **Stack.** `file_open` already hit the 512-byte limit once (`verifier-counts.md:190-191,300-302`) [V]. The new branch's locals (`UntaggedEntry` and the opener key) may push it over. Fallback: put the entry in per-CPU scratch, as `SUFFIX_KEY` does.
- **Inode staleness.** A decoy re-planted by rename is silent until the next apply. The dogfood "Plant" step must keep the inode, or end with `systemctl restart trueroot`, as "Remove" already does (`deploy/dogfood/README.md:215`) [V].
- **Untagged root can see the map.** Untagged root can read `UNTAGGED_OBJ` and avoid the decoys. That is accepted: untagged root is trusted, and the decoy aims at a careless intruder, not at an adversary who knows trueroot.
