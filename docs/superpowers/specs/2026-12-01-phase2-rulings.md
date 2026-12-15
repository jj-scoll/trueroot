# Phase 2 cross-workstream rulings (2026-12-01)

Reader: whoever plans or builds W1–W7. Doc type: decision record. Out of scope: per-workstream open items (see each spec's "Open items").

Rulings 1–2 were made by the owner. Rulings 3–5 were made by the controller under the owner's "do what you think is best"; each follows the recommendation in the specs and is cheap to reverse before the affected workstream is planned.

1. **Additive event surface stays at `SCHEMA_VERSION = 1`.** New `event.action` values and optional, omitted-when-absent fields need no bump; each new action lands with its own new golden and the four existing goldens stay byte-identical. A bump is needed only when an existing event changes. This also allows optional `lineage.opener` and an allow/deny marker on `policy_match` (W6 O2) now.
2. **One preparatory change lands before any workstream builds** (spec: `2026-12-01-phase2-prep-design.md` once written; branch `phase2-prep`). Contents:
   - Raw kinds: W1 = 5, 6 (launch guard, self-protection); W2 = 7 (`KIND_AV_HIT`); W3 = 8 (`KIND_FILE_CHANGE`); W4 = 9, 10 (`KIND_NET_CONN`, `KIND_DNS_LEARN`). Reserved as constants only; no structs yet.
   - `drop_idx::LEN` 8 → 16. W1 = 7–10; W3 = 11; 12–15 free. The pinned `DROPS` map is replaced on upgrade (counters reset once).
   - `config_idx`: W3 `FIM_ENABLED` = 5; W1 daemon tgid = 6; 7 free. No growth.
   - `RAW_VERSION` 1 → 2, once.
   - BTF offsets shared by W1/W2/W3 (`dentry.d_parent`, `dentry.d_inode`, `file.f_mode`) plus a way for one offset to name alternates across kernels (W2's inode ctime).
   - Loader: a failed program in an optional LSM group leaves the tier alone, lists the hook in `hooks_failed` and reads `degraded`; only the core `file_open` LSM program failing lowers the tier (ruling 5).
3. **W4's egress tables live in the policy file under version 2**, shared with W1. W1 owns the version-2 parser; W4's parser work is planned after W1's.
4. **K-RESP-3 (quarantine) moves from W5 to W2.**
5. **The per-hook-degrade loader change moves from W1 into the preparatory change**, because W2 and W5 assume it. W1 still owns reporting a class as `audit` when a hook it names failed (`clamp_objects`).

Where specs disagree with this file (W2/W3/W4 each wrote kind 5; W3 claims drop slot 7; W4/W5 assume `RAW_VERSION` 1), this file wins; the specs are corrected when their plans are written.

Unverified overlaps to settle in plans: three LSM programs on `bprm_check_security` (W1, W2, W5), order and exec cost; W4 DNS learning and W5 isolation both on root-cgroup `cgroup_skb` ingress; one shared parent-walk depth for W1 and W3 (W1 says 4).

Observed for the `cgroup_skb` ingress overlap (W4 plan Task 3, scenario `net_ingress_coexists_with_second_program`, branch `w4-build`, 2026-12-01): a second ingress program attached to `/sys/fs/cgroup` beside `trueroot_dnsin` on all five legs (fedora 7.2, debian12 6.1, ubuntu2404 6.8, ubuntu2404-nolsm, alma9 5.14). Both must attach with link-create flags 0 (aya `CgroupAttachMode::Single`); `AllowMultiple` makes `bpf_link_create` fail on 5.14 (W4 plan Task 2). With both attached a reply both pass is delivered and counted. When the second program drops a reply, the drop holds, and every leg printed `second-program-drop: trueroot_dnsin ran = true`: W4's program, attached first, still ran on the packet. So W4 can learn an address from a reply that W5 then drops. After the second program detaches, the same client is answered and `cgroup_skb_ingress` stays attached throughout. Not measured: the order when W5 attaches first.

Suggested order: prep → W1 → W3, W2 slices 1–2, W4 → W5 (after spikes S1–S4). W7 is independent. W6 `plan` follows W1; W6 Sigma waits on O3.

## Preparatory change: what landed (branch `phase2-prep`, 2026-12-01)

Ruling 2 with ruling 5, nothing else. Task list: `docs/superpowers/plans/2026-12-01-phase2-prep.md`.

- **Raw kinds** (`trueroot-common`): `KIND_LAUNCH_GUARD` = 5, `KIND_SELF_PROTECTION` = 6, `KIND_AV_HIT` = 7, `KIND_FILE_CHANGE` = 8, `KIND_NET_CONN` = 9, `KIND_DNS_LEARN` = 10. Constants only. The decoder is unchanged: a record of one is `DecodeError::UnknownKind`, counted in `decode_drops.unknown_kind`.
- **`RAW_VERSION`** = 2. A version-1 record is `DecodeError::Version`, counted.
- **`drop_idx`**: `GUARD_SCAN_INCOMPLETE` = 7, `GUARD_ARGV_UNREADABLE` = 8, `ANCESTOR_WALK_TRUNCATED` = 9, `DIR_WALK_TRUNCATED` = 10 (W1), `FILE_CHANGE` = 11 (W3); `LEN` = 16. Nothing counts into them yet.
- **`config_idx`**: `FIM_ENABLED` = 5, `DAEMON_TGID` = 6; `LEN` stays 8. Nothing reads or writes them yet.
- **Drop counters downstream**: the five counters are fields of `KernelDrops` (omitted when 0, so the four goldens are byte-identical), of `status.json` `drops` (always written, `0` today), of `DropCounters::read`, `snapshot_from_status` and the new-drops comparison in `CoverageTracker::tick`.
- **BTF**: `OFFSETS` is now `(global, need, [alternate member path, ...])` (`need`: deviation 8); the first alternate whose every step resolves wins (`btf::resolve_alternates`). New globals `OFF_DENTRY_PARENT`, `OFF_DENTRY_INODE`, `OFF_FILE_MODE`. No ctime offset. The eBPF program is told the offset, not which alternate matched, so alternates must read the same way (true of `i_ctime` / `__i_ctime` / `i_ctime_sec`: seconds are first in each).
- **Loader**: `OPTIONAL_LSM` (empty) holds named optional LSM groups; `attach_lsm` attaches the core `file_open` program, then the groups. An optional program that fails keeps T2, lists its hook in `hooks_failed` and adds a reason naming it; coverage then reads `degraded` (it already did for any listed hook). The core `file_open` program failing lowers the tier to T1 as before, and the optional groups are then not attempted.

Deviations and things a workstream should know:

1. **A test-only optional hook exists.** `--test-reject-program test_lsm_optional` adds an optional group whose one program is the existing always-rejected `test_verifier_reject`; VM scenario `optional_lsm_reject_keeps_tier` uses it. No BPF program was added. It goes away, or becomes a real hook's `test_reject`, once a workstream has an optional LSM program.
2. **A second VM scenario was added**, `drops_pin_of_8_slots_is_replaced`: an 8-slot `DROPS` pin is replaced by the 16-slot map at start.
3. **An existing test changed**: `decode_failures_are_counted_not_fatal` used the literal 2 as its wrong version; it now uses `RAW_VERSION + 1`.
4. **The CLI text does not show the new counters** (`trueroot status`, `trueroot coverage`); `status.json` and the coverage event do. Each workstream adds its counter to the text when something counts into it.
5. **No failure-table row** for a failed optional hook; W1's "a W1 hook failed to attach" row covers it when W1 lands.
6. **Optional groups are skipped below T2**, not listed as failed, when the core `file_open` program fails. W1 decides whether its fentry twins then attach.
7. **The upgrade across this change loses records once; accepted.** After the old daemon stops, its version-1 programs stay attached (pinned links) and keep filling the pinned `EVENTS` ring for the whole stop-to-start gap, or until the watchdog unpins them. The new daemon reuses the `EVENTS` pin (same `ringbuf_bytes`) and its reader drains the ring from the consumer position the kernel kept, before its first `poll` (read in `kernel_maps.rs` `RingReader::start_paused` and aya 0.16 `ConsumerPos::new`; not run in a VM). So every buffered version-1 record, and any emitted before the new links replace the old, is dropped as `DecodeError::Version` and counted in `decode_drops.version`; that count is part of `userspace_drops.telemetry`, so coverage reads `degraded` in the report that first carries it. Ring-full drops the old programs counted in the 8-slot `DROPS` map during the gap are lost when that map is replaced. Version-1 records are not decoded.
8. **An offset can be optional** (fix wave after review). Each `OFFSETS` entry is `(global, need, [alternates])`. `Need::Core` unresolved is a load error naming the global and each `struct.member` tried, as before. `Need::Optional` unresolved lets the load proceed: the global is set to `u64::MAX` (`btf::UNRESOLVED`; a marker, not a guard, since pointer + `u64::MAX` wraps), it is logged, and every hook of an optional LSM group whose `requires` names it is not loaded, is listed in `hooks_failed` with a reason naming the offset, and coverage reads `degraded`. The three offsets this change added are optional; a workstream whose core-tier program reads one must mark it `Core`.
9. **Below T2 the skip is said once.** When optional groups exist and are not attempted (probed T1/T0, or core `file_open` failed), `reasons` carries one line naming the groups. With the empty `OPTIONAL_LSM` nothing is added.
10. **W1 task**: failure-table row for a failed optional hook, with its scenario.
11. **Known**: coverage looks up a failed hook's reason by substring (`crates/trueroot/src/coverage.rs` near :293-301); revisit when a second optional hook exists.
12. **Binding for W1: who may read an optional offset.** A program that reads an optional offset global must be loaded only by optional LSM groups whose `requires` lists that global; the `requires` list is the only thing between such a program and a read through `u64::MAX`. The test `every_optional_offset_read_is_in_a_group_that_requires_it` (`crates/trueroot/src/loader.rs`) enforces it on the built object: it maps each relocation against an optional global to the program containing it and fails, naming the program and the global, unless every group that loads the program requires the global. Core, `lsm`, `audit` and fentry-twin programs have no `requires`, so they must not read an optional offset: either mark the offset `Core` (deviation 8) or first extend the `requires` mechanism to that group and the test with it. The test attributes a read to the function symbol around it, so a read in a shared non-inlined subprogram fails too; keep offset reads `#[inline(always)]`.
13. **W1 task**: a real-kernel scenario for the unresolved-offset path (a group whose `requires` names an unresolved offset is not loaded, its hooks are listed in `hooks_failed`, coverage reads `degraded`) and for the "not attempted" path (deviation 9). Both are proven only through the fake attach in the loader's unit tests today; no VM scenario runs either.

## Owner rulings, 2026-12-01 (second round)

1. **The one-time upgrade loss is accepted by the owner** (item 7 above was the controller's intent until now).
2. **W1 open items 4–13 go as the W1 spec recommends:** `[launch_guard]` table, not a `Hook` variant (4); "interactive" is the 16-ancestor walk for both the guard and the Phase 1 `AGENT_UNSAFE_LAUNCH` tag, a named Phase 1 behaviour change (5); executable-only allowlist, cgroup-name matching spiked (6); per-repository surfaces out of the default policy and said so in coverage until the compiled-in list is built (7); no interpreter exception in audit until the script-inode side map exists (8); `/proc/<pid>/mem` and `environ` of non-descendants are a stated gap until the procfs spike passes (9); every `BPF_OBJ_GET` from a tagged lineage is denied under enforcement (10); W1 takes `ObjectInTwoClasses` as a `Tamper` kind (11); `inode_*` hooks only (12); the guard is audit-only outside x86_64 with 4-level paging, with no exec-time kill (13). Item 1 (default profile breadth) waits for the K3 verdict due 2026-12-02.
3. **W7, K-STORE-3:** the size figure is measured on an unstripped twin of the shipped link; the shipped binary stays stripped.
4. **W7, K-STORE-1:** the worst complete day governs the store verdict (any complete day over 100 MB exceeds it); a day with no store file is not counted.
5. **Landing:** specs, the preparatory change and W7 tasks 1–8 were merged locally and pushed to `main` in one push.

## Owner rulings, 2026-12-01 (third round)

1. **Shared constants and offsets:** the directory parent-walk depth is 4, one constant in `trueroot-common`, for W1 and W3. `f_mode`, `d_parent` and `d_inode` become `Need::Core`.
2. **Dependencies approved:** `sha2` (W3) and `yara-x` (W2, with `wasmtime`), subject to the licence check against `deny.toml`; dist binary size is reported before and after.
3. **Plan deviations accepted as planned** (each reversible before its task is built). W1: fallback twins attach at T2 for a single failed hook; the launch guard takes `config_idx` slot 7; `enable-bpf-lsm` is the Ubuntu GRUB drop-in only at first. W2: no `scan_unscanned` coverage field; AV permanent gaps listed only while AV is enabled; a separate `av_strict` hook group; spec open items 3, 4, 5, 7, 9 as recommended. W3: `scan_only` alone does not make coverage read `degraded`. W4: a `NET_CTL` map, three `*_seen` counters, an 8-set cap, empty `ports` is an error, IPv6/AAAA included with a stop if the 5.14 verifier refuses.
4. **Still open:** W1 default profile breadth (K3 verdict); attach order and total cost of the W1, W2 and W5 programs on `bprm_check_security` (after measurement); what happens if W4 and W5 cannot share root-cgroup ingress; a third-party rule directory for K-AV-1; whether a test-only worker-crash switch ships in the dist binary; when `av_enabled` defaults to true; whether bench and soak run with FIM on.

## Owner rulings, 2026-12-01 (fourth round)

These follow independent read-only reviews of the unbuilt tasks in the W1–W4 plans (W1 9–16, W2 14–26, W3 13–18, W4 11–13).

1. **W4, egress compile shape:** follow the spec. `CompiledPolicy` gains the egress fields; `PolicyMaps::apply(&c)` and `GenNames::from_compiled(&c)` keep their signatures. The plan's separate `CompiledEgress` argument to `apply` is not built.
2. **W4, shipped package-install rule:** loopback is allowed on any port; registries stay on 443. The plan's port model gains a way to say "any port" for a set.
3. **W2, `trueroot quarantine add <path>`:** the full response, as for an automatic match: deny entry, holder kill (never the daemon or a worker), then quarantine.
4. **W3, a write-open with no matching close:** the settler expires it. The file is judged after the normal settle delay, the expiry is counted in status, and a unit test covers it. W1's hook order is not changed for this.
5. **Other dispositions:** CI scenario `ecs_disk_full_evicts_past_cap` is measured and fixed on `w7-bench-vm`. Build branches land in the order W7, W1, W3 and W4, W2.
6. **Still open, added by the reviews:** the W3 close observer on kernels without `security_file_release` (waits for a per-leg probe of `security_file_release`, `__fput`, `ima_file_free`); the pass rule for W2 Task 26 (K-AV would-deny counts); whether `av_file_open` attaches while AV is disabled (cost unmeasured).

## Owner rulings, 2026-12-01 (fifth round)

These follow the plan revisions made after the reviews: `w1-plan` `b89ba6a`, `w2-plan` `3040746`, `w3-plan` `3dbb19d`, `w4-plan` `91d14a2`. Each revised plan ends with an "Open for the owner" section; item numbers below refer to those sections.

1. **W2, CLI-made events (O-2):** the CLI writes the event to a root-only spool directory under the state directory and the daemon submits it on its next tick. One store writer; the event reaches the store and the ECS feed; with the daemon down it waits for the next start.
2. **W2, purge event (O-3):** a new action `av_purge` carrying the quarantine id and a trigger of `retention` or `operator`. Additive; `SCHEMA_VERSION` stays 1.
3. **Hidden test switches (W2, W3; closes the third-round item on the worker-crash switch):** they ship in the dist binary, hidden, like the existing `--test-*` flags. Each new switch is listed in `docs/limitations.md`.
4. **Every other "Open for the owner" item goes as its plan recommends, provisionally;** each can be changed before its task is built. W1 items 1–5: no record for an interactive launch with a skip flag; `enable-bpf-lsm` refuses and prints the parameter when `lsm=` is set elsewhere; the cpuinfo memory-encryption test stays for now; the self-protection gap below T2 is stated, with no new twins; the default policy fits whatever the maps hold, stated in limitations (the plan asserts 10 homes meanwhile). W3 items 2, 4, 6: the strict `capture` rule; one full sample rotation every 7 rescan intervals; the rpm fixture source is the builder's choice among the plan's options, reported. W4 items 1–5: `evaluate_egress` returns `NEVER_LEARNED` for a literal address; port 0 is a `check` error; a CIDR with host bits set is a `check` error; one `EgressNeedsVersion2` for a version-1 file with both tables; with the DNS hash key unset, file rules apply and egress rules do not, said in `policy.last_error`.
6. **W5, freeze mechanism (after spike S5 on 5.14 and 7.2, branch `w5-spikes`):** the cgroup v2 freezer. The frozen cgroup is a child of each member's own cgroup, never at the root; freeze the empty cgroup, move, re-list until nothing is outside; the fork and exec hold mark stays across the move; members that die while frozen are reported; root and the service manager are stated as able to thaw; the daemon unit never sets `ProtectControlGroups=`. On a host without cgroup v2 the freeze action is refused and coverage says so. There is no SIGSTOP fallback.
5. **Still open, waiting on measurements:** the W3 close observer (items 1 and 3; per-leg probe table); who gives way if the W1 and W3 walks do not verify together on alma9 (W3 item 5; nothing chosen until a rejection is seen); whether the `av` group attaches while AV is disabled (W2 O-4; Task 21's open-cost arm); the K-AV-8 pass rule (W2 O-1; after the first day's counts); whether bench and soak run with FIM on (third round).

## Owner rulings, 2026-12-01 (sixth round)

These follow an independent read-only review of the W5 plan (`w5-plan` `78ae349`, 20 tasks, none built). Item numbers refer to the plan's open items.

1. **W5, freeze below T2 (item 1):** allowed. With no fork and exec deny hook the hold is the cgroup freezer alone; the event and the CLI report `closure: none`.
2. **W5, default leases (item 7):** kill 60 s, freeze 600 s, isolation 4 h, as config defaults. `trueroot isolate` prints that an SSH session is cut unless an allow entry covers it.
3. **Every other W5 open item goes as the plan recommends, provisionally;** each can be changed before its task is built. Three separate programs on `bprm_check_security`, measured, with the 5 % stop (item 2); W4 and W5 share root-cgroup ingress by multi-attach, and isolation is refused on a leg where that fails (item 3); forwarded traffic during isolation is reported as a gap (item 4); suspend, Wi-Fi and VPN cases are a manual checklist (item 5); kill targets agent sessions only, not `pkg_session` (item 6); members in delegated or user-manager cgroups are measured, shipped with detection, and refused only where the move fails (item 8); the watchdog leaves an unexpired hold frozen at unpin and kills after the lease (item 9); freeze is built and the owner decides on shipping after dogfooding (item 10); response is by operator command only (item 11); `--test-resp-spare-comm` ships hidden and is listed in limitations (item 12); the commands are `kill-lineage`, `freeze`, `thaw`, `isolate` (item 13).
4. **Closes from earlier rounds:** the third-round items on `bprm_check_security` order and cost and on W4/W5 ingress sharing now have the interim choices in item 3.

## Owner rulings, 2026-12-01 (seventh round)

These follow the W3 build report (`w3-build` `ec7dc08`, tasks 1-6 built, task 7 stopped after its probe step).

1. **W3, dpkg checksums:** dpkg records MD5 only. The hasher computes MD5 alongside SHA-256 for package-owned files, using the RustCrypto `md-5` crate, subject to the licence check against `deny.toml`. Conffiles, absent from `*.md5sums`, are reported as package-owned with no recorded checksum.
2. **W3, close observer on kernels without `security_file_release`:** a fallback chain, `security_file_release`, else `security_file_free`, else `__fput`. Before Task 14 commits to the chain, the builder attaches each candidate on all six legs and reports which verify and fire. (Probe so far, kallsyms and ftrace list only: `security_file_release` is missing on alma9, debian12, ubuntu2404 and ubuntu2404-nolsm; the other three exist on all six.) This closes fourth-round item 6 and fifth-round item 5 on the close observer.
3. **W3, `fim_enabled` default:** off until the W7 bench measures its cost, as for `av_enabled`.
4. **W3, a write-open with no matching close:** unchanged from fourth-round item 4: the settler expires it, counted in status, with a unit test. The current settler has no expiry (test `unmatched_open_write_has_no_expiry`); that test is replaced when the expiry is built.
5. **W5, kill of a held session (revised plan `w5-plan` `da14b5e`, Decision 15):** carried out. The kill replaces the hold mark, kills the frozen members, and reports the freeze as `interrupted`, superseded by the kill. This is the one exception to the spec's "one action per session at a time"; every other same-session conflict is refused with the first action's id.

## Owner rulings, 2026-12-01 (eighth round): working rules to finish faster

1. **CI offload:** build agents run unit tests and one local VM leg, then push their branch to origin and open a draft PR so CI runs the five-distro VM matrix. PRs are never merged on GitHub; merges stay local, in the owner's order (W7, W1, W3 and W4, W2). At most three local VMs at a time.
2. **Pushing main:** standing approval to push local main after a merge once the gates pass on merged main and the merged branch's CI run is green. Force-pushes and destructive actions still need the owner.
3. **Interim choices:** a reviewer recommendation that does not change a spec is adopted and recorded here without asking. Spec changes, scope cuts and destructive actions go to the owner.
4. **W6:** the plan (Sigma half) is written now, in parallel with the builds, then reviewed once.
5. **No idle agents:** when a build branch merges, its agent continues with its remaining revised-plan tasks on a new branch from main. W5 tasks 1-5 start when W1 merges, in a worktree seeded with a copy of a warm `target/`.

## Owner rulings, 2026-12-01 (ninth round): W6 plan review

These follow an independent read-only review of the W6 plan (`w6-plan` `3131d02`, verdict "ready after fixes").

1. **Forward feed:** stays inside the W6 Sigma half and ships with it.
2. **Spec §1 field lookup:** the spec text is amended to match the code in `wazuh-detection-as-code`: a lookup returns several typed values (string, number, boolean, null, exists), not one optional string. Matching behaviour is unchanged.
3. **Other W6 open items (1, 2, 4-9):** adopted as the plan recommends, as interim choices under the eighth-round rules: case-sensitive matching with upper-case values counted; Sigma field names only; no rules shipped; the headline number includes `CommandLine` while W1's spike is open; stop and ask if the git dependency cannot be fetched; `Image` is the execve path, documented; the Wazuh check stays manual and marked unverified; the builder names the crate and the plan pins a SHA on the other repo's default branch.
4. **Task A** (a pull request in `wazuh-detection-as-code`, a public repository) is opened only with the owner's yes at that time.

## Owner rulings, 2026-12-01 (tenth round): merge order and bench trigger

1. **W1 merges after tasks 1-8.** CI fixes for those tasks land on `w1-build`; tasks 9-15 continue on a new branch, `w1-phase2`, with a draft PR. This lets W3 tasks 13-18 and W5 tasks 1-5 start sooner.
2. **Merge order:** W7, W1 (tasks 1-8), W3 and W4, W2, W6. W6 merges last, after W2, so the W2 `Taps` design and the W6 writer-thread tap are settled first. This replaces the eighth-round order, which ended at W2.
3. **Bench workflow:** `.github/workflows/bench.yml` runs on its weekly schedule and on manual dispatch only, never on push to `main`; a full bench run bills about 13 runner-hours on the private repository.

## Owner rulings, 2026-12-02 (eleventh round): W1 review and W6 Task A

These follow an independent read-only review of `main...w1-build` (`f063b67`, verdict "blocking findings").

1. **W6 Task A:** approved. The builder pushes branch `sigma-eval-crate` to `wazuh-detection-as-code` and opens a pull request there, which is never merged by an agent; W6 Task 9 pins the full SHA of its head.
2. **W1, credential directory classes:** they also guard `inode_rename` and `inode_link` out of the directory, so moving or hard-linking a protected credential elsewhere is denied for agent tasks in enforce mode and recorded otherwise. The test fixture's credential class gets these hooks now, Task 16's default policy gives them to the shipped credential classes, and a config whose credential classes omit them is listed in limitations.
3. **W1 review fixes before merge (interim choices under the eighth-round rules):** a rename or link checks both names' classes and takes the strictest decision (blocking finding); one class's `exclude` no longer removes another class's coverage, `trueroot.self` included; a Task 1 test that could not fail is fixed; the one-sided `RENAME_EXCHANGE` record at T1/T0 is documented.

## Owner rulings, 2026-12-02 (twelfth round): finishing the merges faster

1. **W3 merges after tasks 1-12** (scan-only), from branch `w3-scan` (`w3-build` at `7a50c95` with `main` merged in). Tasks 13-18 continue on `w3-build` and merge later, as W1 did after its tenth-round split.
2. **Merge order:** W3 (tasks 1-12), W2, W5 (tasks 1-5), W6. W5 slots after W2 and before W6; W6 stays last.
3. **W6 Wazuh pin:** `wazuh-detection-as-code` is re-pinned from the PR head `b5aa8d4` to its merge commit on `main`, `3ba382f`, with NOTICE and the Nix hash updated.
4. **Testing:** agents run only the scenarios they change locally; CI runs the full five-leg VM matrix.
5. **Merge gate:** each branch has `main` merged in on its own branch; the merges land on `main` in order once `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo test --workspace` and `cargo xtask failure-table-check` pass locally on the merged tree. `main`'s own CI then runs on each push and is never cancelled; a red run is fixed on `main`. This replaces waiting for green branch CI before each merge.

## Owner rulings, 2026-12-02 (thirteenth round): W3 Task 16 stop

These follow the K-F1 hook corpus on debian12 (`e9cc9c8`): `fd-pass-write` was attributed to the closer (a plan stop condition), and `setxattr` and `removexattr` were missed because `FimState` had no extended attributes, so the settled state equalled the baseline and was judged `noop`.

1. **Attribution is at open, fixed in the daemon.** The settler records the first task with an identity that opens an inode for writing (`Pending::opener`), and the event names it whichever task writes or closes, a task that was passed the fd included. With several openers, the first one names the change. The opener is journalled and survives a restart. Judging is unchanged: every identified writer still counts.
2. **Extended attributes are tracked.** `FimState.xattr_sha256` is a SHA-256 over the object's `security.*` attributes (`security.capability`, `security.selinux`, `security.ima`, `security.evm` and the rest), names and values sorted, absent when there are none. Scans, settled changes and `judge::is_noop` all compare it, so a setxattr or removexattr is reported and a rescan catches one. `user.*` and `trusted.*` are not tracked (`docs/limitations.md`). The corpus helper uses `security.trueroot-fim`, which needs root, as the VM legs have.

## Owner rulings, 2026-12-02 (fourteenth round): W1 parent units and the default profile

1. **K2 open item 6(b) is approved: `parent_allow` matches by systemd unit name.** Rationale: an executable-keyed allowlist is too coarse, since all 43 unattended unsafe launches K2 found came from `bash`, `sh`, `node`, `bun`, `pwsh` or a container runtime (`docs/spikes/k2.md`). Built on `w1-phase2`:
   - Policy: an entry is `{ exe = "..." }` or `{ unit = "..." }`, never both or neither. A unit name is non-empty, has no `/` and is at most 126 bytes (`UNIT_MAX`). Each distinct unit is one `LAUNCH_UNITS_A/B` entry (`UnitKey` → its index in `CompiledLaunch.units`).
   - Kernel: when no ancestor's executable is allowlisted, the exec'ing task's cgroup v2 path (`task->cgroups->dfl_cgrp->kn`, then the kernfs parents; new Core offsets `OFF_TASK_CGROUPS`, `OFF_CSS_SET_DFL_CGRP`, `OFF_CGROUP_KN`, `OFF_KN_NAME`, `OFF_KN_PARENT` with `__parent`/`parent`) is checked name by name, at most 8. A path with a `user.slice` component, or one deeper than 8, never matches: any user can start a user unit of any name.
   - Record: `RawLaunchGuard._pad` becomes `unit_idx` with flag `guard_flag::PARENT_UNIT`; the event gains `lineage.launch_guard.allowed_unit` (optional, omitted when absent; ruling 1 of 2026-12-01) and the reason says `unit <name> allowlisted`.
2. **K3 is outcome (b).** The owner accepted the agent-drafted labels (65 of 78 triples legitimate, `docs/spikes/k3.md`).
3. **W1 open item 1: the AGENT rules stay in the default profile, in audit.** This departs from the plan's Task 16 table, which deletes them under outcome (b). The default policy ships 13 rules plus `audit.canary`, all `mode = "audit"`; the header says the `<class>.agent` rules are audit-only and not to be enforced.
