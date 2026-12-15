# W5: Response (kill-lineage, freeze, host isolation) — design

Reader: whoever plans and builds W5 in `~/src/trueroot`. Doc type: design (what and why, with the decided parts of the how). Out of scope: quarantine (W2), egress allowlists (W4), rule-triggered automatic response, any code.

Labels: **[V]** read in this repo's code or docs in this session (file:line given). **[C]** concluded from verified facts or from a research report's own claim. **[G]** guess; needs a spike or a test before the plan relies on it.

## Intent

Spec G9 (`docs/spec.md:102-106`) asks for three response actions that work on a **lineage**, not on a pid or a cgroup: kill a whole agent session, hold it for a short time, and cut the host off the network. Plan Appendix A row W5 (`docs/plans/2026-11-24-lineage-phase0-core.md:829`) binds the scope: kill-lineage (doomed mark, `task_alloc` deny, pidfd-SIGKILL plus an iterator), a lease-bound freeze that kills on expiry, and pinned isolation with an in-program lease, proven by K-ISO-1…3 and K-RESP-1…3.

All three are destructive on a live host. The design therefore spends more words on what must never happen, and on what the host looks like when trueroot itself fails halfway through an action, than on the happy path.

## Goals

1. **Kill-lineage.** Given an agent session, every member process is dead and no new member can appear while the kill runs. The result is one of `complete`, `partial` or `pending`, never a bare "ok".
2. **Freeze.** Given an agent session, every member is stopped and cannot fork, exec or be continued by tagged code, for a bounded lease. When the lease ends the session is killed, not released.
3. **Isolation.** All AF_INET/AF_INET6 traffic of the host is dropped except loopback, address configuration and an explicit allow list, for a bounded lease. It holds when the daemon dies and ends by itself when the lease runs out, with no userspace running.
4. **Audit-first (P5).** With the defaults, every command only reports what it would do. Execution needs `response_enabled = true`.
5. **Every action explains itself (P4).** Each request, completion, expiry and refusal is one event that carries who asked, the target session, the member count, the outcome and the reason, and `trueroot explain <event-id>` can show it.
6. **Every shortfall is counted and visible (P3):** survivors, members that could not be signalled, a held member found running, traffic the isolation cannot see, a lease that ran out while nobody was alive to act on it.
7. **Replace the `pending:W5` failure-table row** (`docs/failure-table.md:22`) with tested rows (see Tests).

## Non-goals

- Quarantine and K-RESP-3 (see Open items 2). Spec G9 lists quarantine "as in G6", which is W2's.
- Rule-triggered response (a Sigma or policy rule that kills or isolates by itself). W5 ships the executor, the operator commands and the audit records. Triggers are Open items 6.
- Killing or freezing a real cgroup with `cgroup.kill` / `cgroup.freeze` ("kill this unit"). Spec G9 mentions it as the right tool when the target is a cgroup; it is not in the Appendix A deliverable and `systemctl kill` already does it.
- Killing a subtree below the session root, or an inner agent inside an outer one. The kernel gives a nested agent the outer session (`crates/trueroot-ebpf/src/exec.rs:346` sets `agent_session` only when it is still zero) **[V]**, so the session is the smallest unit W5 can name.
- Evidence capture during a hold (`/proc/<pid>/maps`, memory). Report 10 §4.2 suggests it; it is separate work.
- Restoring isolation after a reboot (spec G9 builder's call: not restored).
- Undoing what a killed session already changed (report 10 §4.4: no general rollback).
- Policy `version` 2 and new policy actions. `Action` stays `Deny`/`Allow` (`crates/trueroot-policy/src/model.rs:81-84`) **[V]**.

## Anti-goals (a failure even if it "works")

- **An isolation that ends when the daemon dies.** It would report a containment that is not there (report 10 K-ISO-1: kill the feature if this cannot pass).
- **An isolation or a hold with no in-kernel end** (P1). No state W5 puts in the kernel may outlive its lease, whatever userspace does.
- **A kill, freeze or isolation of the wrong thing:** PID 1, the daemon, an untagged process, a session the operator did not name, or a process that reused a member's pid.
- **A verdict that waits on userspace** (P1). The fork/exec/signal denies are map lookups.
- **"Killed" while a member is alive.** A member stuck in uninterruptible sleep is `pending`, not success.
- **A freeze that silently thaws**, or a frozen lock holder that stalls untagged work with no bound.
- **Tagged code commanding response.** A member of an agent session must not be able to release isolation, thaw itself, or kill or isolate as a denial of service.
- **A cost on every fork or packet while no action is active** (P7).
- **A response nobody can explain** (P4), or a degraded response that reads green (P3).
- A golden-file diff in an existing event, or a layout change to an existing `trueroot-common` struct.

## Constraints

- **Frozen contracts** (Appendix A, plan lines 814-819): `trueroot-common` v1, `trueroot-events` `SCHEMA_VERSION = 1` (`crates/trueroot-events/src/lib.rs:26`), `Policy`/`check`/`compile`/`evaluate`, `PolicyMaps::apply`, `CoverageTracker`, `Ctx`/`Scenario`. W5 only **adds** (new maps, new structs, new optional event fields, new golden files). Whether an addition needs a version bump is Open items 1.
- **The session identity already exists.** `TaskLineage.agent_session: SessionRef { root_tgid, root_start_ns }` (`crates/trueroot-common/src/lib.rs:151-165`) **[V]**. Fork copies it to every child and thread (`crates/trueroot-ebpf/src/fork.rs:50-56`), so orphans re-parented to init keep it **[V]**. Userspace prints it as the root's entity id (`crates/trueroot/src/entity.rs:427-431`) and the store keeps it per process (`crates/trueroot/src/store/schema.sql:20`) **[V]**. W5 needs no new field in `TaskLineage`.
- **Only AGENT sessions have `agent_session`.** PKG_INSTALL trees carry `pkg_session` instead (`exec.rs:350-353`) **[V]**. Appendix A names `agent_session` as the kill root; see Open items 7.
- **Lineage of a task** is task storage with the `LINEAGE_BY_TGID` mirror as fallback (`crates/trueroot-ebpf/src/lineage.rs:59-67`) **[V]**. The mirror is a 65 536-row hash map that can fill; a failed insert is counted in `DROPS[TGID_MAP_FULL]` (`lineage.rs:87-91`) **[V]**.
- **Fork is seen today by a tracepoint, not an LSM hook** (`crates/trueroot-ebpf/src/main.rs:66-72`) **[V]**. A tracepoint cannot deny. The only LSM program today is `file_open` (`main.rs:82-93`).
- **The heartbeat pattern**: `HEARTBEAT[0]` holds `CLOCK_BOOTTIME` ns, and `heartbeat_fresh()` compares it with `bpf_ktime_get_boot_ns()` (`crates/trueroot-ebpf/src/maps.rs:141-149`) **[V]**. W5 leases use the same clock, so suspend time counts.
- **The watchdog removes every directory in `PinLayout::link_dirs()`** (`links`, `links_new`, `links_old`) once the daemon is dead and the beat is stale (`crates/trueroot/src/watchdog.rs:88-90`, `crates/trueroot/src/loader.rs:88-90`) **[V]**. A daemon at Tx does the same (`crates/trueroot/src/daemon.rs:658-675`) **[V]**. Neither touches `maps/`. Anything that must survive the watchdog cannot be pinned in those three directories.
- **A restart replaces every link in `links/`** (`loader.rs:740-757`, `adopt_or_replace`) **[V]**, and an incompatible map pin is replaced by an empty map (`loader.rs:599-611`) **[V]**.
- **No control channel exists.** `policy apply` hands the daemon a file and sends SIGHUP (`crates/trueroot/src/cli/policy.rs:6-7`) **[V]**. The daemon opens no INET sockets (plan Global Constraints, line 57).
- **The heartbeat thread must never block.** A stale beat makes every enforce rule fall open (`maps.rs:154-156`) **[V]**. No response work may run on the thread that beats (`daemon.rs:260`).
- **No async runtime**; std threads and crossbeam (plan line 33). Static musl binary; no distro tools (`nft`, `systemctl`) may be required.
- **Program names** start with `trueroot_` and fit 15 bytes (`main.rs:4-5`) **[V]**. A hook's name is also its pin file name (`loader.rs:100-107`) **[V]**; `security_bprm_check` is taken by the core fentry (`loader.rs:127-131`).
- **Events other than `exec`/`exit` already take the priority path** in the store and bypass the ECS rate limit (`crates/trueroot/src/store.rs:100-102`) **[V]**, so response events need no new plumbing to avoid being dropped in a burst.
- **Threat model** (spec §5): the adversary is code in a tagged lineage at any uid; untagged root is a trusted admin.
- **Kernel floor 5.14.** Needed and their first versions per report 10 §4.1 **[C]**: `pidfd_open` 5.3, `pidfd_send_signal` 5.1, `bpf_send_signal` 5.3, task iterator 5.8, BPF-LSM 5.7, cgroup BPF links 5.7. Each is re-checked in the spikes below before the plan relies on it.

## Approaches considered

### Kill

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| A | `cgroup.kill` on the session's cgroup | One write, race-free. But a session is not a cgroup: it lives in the user's terminal scope, and a same-user process can move inside the delegated subtree (report 10 §4.1) | Rejected |
| B | Userspace only: walk the mirror, SIGKILL, repeat | No new kernel code. A fast forker can outrun it; this is the T1/T0 fallback, not the answer | Fallback below T2 |
| **C** | **Doomed mark in a map + LSM deny of fork and exec + pidfd SIGKILL driven by a task iterator** | The member set can only shrink once the mark is in, so the loop terminates. New LSM programs on the fork path | **Chosen** (Appendix A, spec G9) |

Added to C: the deny also sends SIGKILL to the task that tried to fork or exec (`bpf_send_signal`), so an active forker dies in the kernel without waiting for the daemon **[G: allowed from LSM programs on 5.14, spike S1]**.

### Freeze

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| **D** | **Hold mark (fork/exec deny) + SIGSTOP by pidfd + LSM `task_kill` deny of SIGCONT from tagged senders + a per-tick check that members are still stopped** | Same machinery as kill. SIGSTOP can be undone by the kernel's own SIGCONT (tty hangup, orphaned process group), which bypasses `security_task_kill` **[G, spike S4]**; the per-tick check makes that visible and re-stops | **Chosen**, pending S4 |
| E | Move members into a root-owned cgroup and use `cgroup.freeze` | Not undone by SIGCONT. But it takes processes out of their systemd unit, which may then be garbage-collected, so an operator thaw cannot put them back | Open items 3 |
| F | No freeze | Report 10 K-RESP-2 allows dropping it if the desktop stalls | Kept as the exit if K-RESP-2 fails |

### Isolation

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| G | nftables table | Right semantics, covers forwarding. Dies on `nft flush ruleset`, which NixOS runs on reload when `flushRuleset` is on (report 10 §3.2); needs `nft` or a netlink client | Rejected as primary |
| **H** | **`cgroup_skb` ingress+egress on the root cgroup, pinned, lease checked in the program** | Survives the daemon and nft flushes; can scope the allow list by the socket's cgroup. Does not see forwarded (VM, bridge) traffic or packet sockets | **Chosen** (Appendix A, spec G9) |
| I | TC/tcx per interface | Sees forwarded traffic. Per-interface re-attach on every new interface; tcx is 6.6+ | Open items 4 |

### How a request reaches the daemon

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| J | Request file + SIGHUP, as `policy apply` | Existing pattern. The daemon cannot tell who wrote the file, and SIGHUP also refreshes the catalogue | Rejected |
| **K** | **Root-only UNIX socket in `run_dir`, `SO_PEERCRED`** | The kernel names the requester's pid, so the daemon can refuse a tagged requester. One more thread | **Chosen** |

## Design (decided parts)

### Audit-first and who may ask

- New config key `response_enabled` (default `false`, like `enforce_enabled` at `crates/trueroot/src/config.rs:42,61`). While false, every command runs as a **dry run**: it resolves the target, enumerates what it would act on, emits an `audit` response event and changes nothing. While true, commands execute; `--dry-run` still gives the audit behaviour.
- The kernel side does **not** consult `CONFIG[ENFORCE_ENABLED]`. Policy rules can stay in audit while an operator kills a session. The gate is in userspace because a response is an explicit request, not a standing rule.
- Requests arrive on `run_dir/response.sock` (0600, root). The daemon reads the peer pid with `SO_PEERCRED`, requires uid 0, and reads the peer's lineage through a pidfd (the pattern at `crates/trueroot/src/seed.rs:409-412`). **A requester with any tag is refused**, and the refusal is an event. An operator whose shell is inside an agent session must use another terminal.
- This check stops tagged code that is not root. Tagged **root** can still write the pinned maps or remove pins directly; closing that is W1's self-protection (`bpf` hook, spec §5). Until W1 lands this is a stated limitation.
- One response thread serves the socket and runs the actions. It never runs on the heartbeat thread. One action per session at a time; a second request for the same session gets the first one's id.

### Shared kernel state

Two new maps for sessions, three for isolation. All are pinned under `maps/` like every other map (added to `trueroot_common::maps::ALL`, `lib.rs:118`), so a restarted daemon finds live marks and leases.

- `RESP_ACTIVE: Array<u32, 1>`: number of live session marks. Every W5 LSM program reads it first and returns at once when it is zero. That is the whole cost on a host with no action running.
- `RESP_SESSIONS: HashMap<SessionRef, SessionMark, 64>`. `SessionMark { mode (1 doom, 2 hold), until_boot_ns, denied_forks, denied_execs, denied_signals, self_kills }`. A mark whose `until_boot_ns` has passed is ignored by every program: that is the in-kernel lease. The counters are updated in place, so a fork bomb's thousands of denied forks cost no ring-buffer space and are still reported.
- `ISOLATION: Array<IsolationState, 1>`: `{ until_boot_ns, flags (audit), loopback/addrconf switches }`.
- `ISO_ALLOW: HashMap<IsoAllowKey, u8, 64>`: `{ cgroup_id (0 = any), family, proto, remote addr, remote port }`.
- `ISO_STATS: PerCpuArray<u64, N>`: dropped in/out, passed by rule, passed because the lease ended, unparsable, raw-socket creations denied.

W5 uses its own counters and does not take a `DROPS` slot or a `CONFIG` index: `drop_idx` has one free slot and `config_idx` three (`lib.rs:55-65,79-93`) **[V]**, and W1 and W4 are likelier to need them.

### New programs

Loader group `response` (T2 only, pinned in `links/` with the rest, so the watchdog removes them and they fail open like every other rule):

| Hook | Does | Notes |
|---|---|---|
| `lsm/task_alloc` | If the forking task's session has a live mark: count, return an error, and for a doom mark send SIGKILL to the forker | `current` is the parent at this hook **[C]**. Covers threads too |
| `lsm/bprm_check_security` | Same for exec | Its own small program, with a pin name different from the core fentry and from W1's launch guard |
| `lsm/task_kill` | Deny SIGCONT to a member of a held session when the sender has any lineage | Untagged senders (the daemon, an admin) pass. No daemon identity needed in the kernel |

If the `response` group fails to load or attach, the tier does **not** drop. The hooks are listed in `hooks_failed` (coverage reads `degraded`, `crates/trueroot/src/coverage.rs:148-155`), kill-lineage uses the T1 algorithm and freeze is refused.

On demand, not pinned: an `iter/task` program that writes one record per task whose lineage has the target session: `{ tgid, pid, start_ns, exit_state }`. It is loaded when an action starts. **[G: aya 0.16 (`Cargo.lock:30-31`) supports task iterators and they may read task storage on 5.14; spike S2.]** If it cannot load, enumeration walks the `LINEAGE_BY_TGID` pin instead, and the result is marked `enumeration: mirror`; if `DROPS[TGID_MAP_FULL]` is non-zero the result can never be `complete`.

Isolation group (attached only while an isolation is active; pinned in a **new directory `/sys/fs/bpf/trueroot/isolation/`** that is not in `link_dirs()`):

| Hook | Does |
|---|---|
| `cgroup_skb/egress` and `cgroup_skb/ingress` on the root cgroup | If `now > until_boot_ns`: pass. Else pass loopback, address configuration and `ISO_ALLOW` matches; drop and count the rest. In audit mode: count and pass |
| `lsm/socket_create` (T2 only) | While the lease is live, deny `AF_PACKET` and `SOCK_RAW` except for allow-listed cgroups (the DHCP client) |

These programs never call `enforcing()` or `heartbeat_fresh()`. Isolation is the one place where trueroot stays closed when the daemon dies (report 10 §3.3), bounded by its own lease.

### Kill-lineage

1. **Resolve.** The target is a session id as printed in events, or `--pid`, resolved to a `SessionRef` (the store's `processes` row for the session root has its pid and `start_ns`; a live pid's lineage is read through a pidfd). Refused, with an event: a zero session; a session the daemon itself belongs to; a session with no live member.
2. **Enumerate** with the iterator. A dry run stops here and reports the members (count, plus the first 64 as pid, exe, entity id).
3. **Mark.** Insert `mode = doom`, `until = now + kill_lease_s` (default 60), then increment `RESP_ACTIVE`. From here no member can fork or exec, and one that tries is killed in the kernel.
4. **Rounds.** Iterate. For each live member (not a zombie): `pidfd_open`, check the start time against the iterator record while holding the pidfd (the pattern at `crates/trueroot/src/watchdog.rs:137-142`), `pidfd_send_signal(SIGKILL)`. A pid whose start time differs is skipped and counted as `reused`; it is never signalled.
5. **Done** after two consecutive rounds with no live member, a few milliseconds apart. Two rounds because a fork that passed `task_alloc` just before the mark may not have its lineage yet when the first round runs (the child gets it at the `sched_process_fork` tracepoint) **[C]**.
6. **Not done by the deadline** (`kill_deadline_s`, default 5): the outcome is `pending`, with each survivor's pid and state. The daemon keeps the mark, renews its lease, retries once a second and emits a final event when the last member is gone or after `kill_lease_max_s` (default 600), when it removes the mark and reports `abandoned` with the survivors.
7. Remove the mark, decrement `RESP_ACTIVE`, emit the completion event with the counters from the mark.

**Below T2** (or when the `response` group is not attached): stop-the-world. SIGSTOP every member by pidfd, re-enumerate until two rounds agree, then SIGKILL all. At most 10 rounds; if the set never settles the outcome is `partial`. Every result from this path carries `closure: none`.

**If the daemon dies mid-kill:** the mark stays for the rest of its lease, members that fork or exec still die in the kernel, and systemd restarts the daemon (`nix/module.nix:148-149`). At start the daemon reads `RESP_SESSIONS`; for each live doom mark it resumes at step 4, and for each expired one it emits `kill interrupted` with the members still alive.

### Freeze

- T2 only. Below T2 the command is refused with the reason, because there is no fork closure and no SIGCONT deny.
- Steps: resolve and enumerate as for kill; insert `mode = hold`, `until = now + lease` (`freeze_lease_s`, default 600, clamped to `freeze_lease_max_s`, default 3600); SIGSTOP every member by pidfd; repeat until two rounds find every member stopped.
- **While held**, once per heartbeat interval the response thread reads each member's state. A member found running is stopped again and counted in `thawed`; coverage reads `degraded` on that tick.
- **Thaw** is an operator command only: remove the mark, SIGCONT every member, emit the event.
- **Lease end is a kill.** The daemon changes the mark to `doom` and runs the kill from step 4. The daemon never renews a hold by itself.
- **If the daemon is dead when the lease ends**, the mark goes inert and the members stay stopped. Two things then act: the watchdog pass (below), and the next daemon start, which kills the members of every expired hold mark and emits `freeze expired late`.
- Refused: a session the daemon belongs to. There is no `--force` in the first version.

### Watchdog duties (new)

`trueroot watchdog --once` today only unpins (`watchdog.rs:56-96`). W5 adds one step, taken only when the daemon is confirmed dead under the lock it already holds: for every hold mark that has expired, and for every hold or doom mark when the pass is about to unpin, SIGKILL the session's members found in the `LINEAGE_BY_TGID` pin, and log each at ERR. The early return when no link directory exists (`watchdog.rs:58-61`) must come after this step. The watchdog never touches `isolation/`.

### Isolation

- **Apply:** write `ISO_ALLOW`, write `ISOLATION` with `until = now + lease` (`isolation_lease_s`, default 14 400; clamped to `isolation_lease_max_s`, default 86 400), attach the three programs, pin their links under `isolation/`. The lease is written before the attach, so there is no moment with a program attached and no end time.
- **Requires** cgroup v2 at `/sys/fs/cgroup` (the probe already records it, `crates/trueroot/src/probe.rs:126,215`). Refused otherwise, and at Tx.
- **Allowed while isolated:** loopback (127.0.0.0/8, ::1); DHCPv4 (UDP 68↔67), DHCPv6 (UDP 546↔547) and ICMPv6 types 133-137; `ISO_ALLOW` entries. Anything the program cannot parse far enough to match is dropped and counted.
- **Allow list** comes from config `isolation_allow` (a list of `{ cgroup, remote, port, proto }`), resolved at apply time: cgroup path to cgroup id, name to addresses. It is **empty by default**: trueroot itself has no network channel, and Wazuh forwarding is W6. A host with a forwarder lists it here. An SSH entry for a remote admin goes here too; without one, isolating a host you reach over SSH cuts you off until the lease ends.
- **Renew and release** are operator commands. Release clears the lease, detaches and unpins. The daemon never renews by itself.
- **Break-glass, in order:** wait for the lease; `trueroot isolate --release` (works with the daemon dead: the CLI clears the pinned map and removes the pins itself); `rm /sys/fs/bpf/trueroot/isolation/*` as root; reboot (bpffs pins do not survive it).
- **Lease end with the daemon alive:** detach, unpin, emit `isolation expired`. **With the daemon dead:** the programs stay attached and pass everything; the next start removes them and emits the same event, late.
- **Daemon restart while isolated:** the new daemon does **not** replace the isolation links. It opens the existing pins, keeps their fds and reads the lease from the pinned map. If the `ISOLATION` pin was reset as incompatible (`loader.rs:599-611`), the old programs still hold the old map and the daemon can no longer read or change the lease: it logs ERROR, emits `isolation state lost`, and leaves the links for the in-program lease to end; `--release` still works because it removes the pins.
- **Tamper:** the per-heartbeat pin check (`daemon.rs:590`) is extended to `isolation/`, reusing the existing `Tamper` kinds (`crates/trueroot-events/src/coverage.rs:59-70`); no new variant.
- **Audit mode** (the default while `response_enabled` is false, or `--dry-run --for <time>`): the programs are attached with the audit flag, count what they would drop, and keep a small sample of (cgroup, proto, port) for the report. This is the "what would have been isolated" of P5.
- **Known gaps, each reported in the isolation event and in coverage while isolated:**
  - forwarded traffic (libvirt, Docker bridge), reported when IP forwarding is on and a bridge, veth or tap interface exists;
  - packet and raw sockets below T2, and sockets of those kinds opened before the isolation at any tier;
  - the forwarder's channel is lost if its service restarts while the daemon is dead (a new cgroup has a new id) **[C]**;
  - a full-tunnel VPN: the tunnel's own outer packets are dropped unless listed **[G]**.

### Events, status, coverage

- **Events.** One new optional object `lineage.response` (omitted everywhere else, so existing golden files do not change), and new `event.action` values `kill_lineage`, `freeze_lineage`, `thaw_lineage`, `isolate_host`, `release_host`. Fields: action id, phase (`requested`, `completed`, `expired`, `refused`, `interrupted`), mode (`audit`/`enforce`), requester (pid, uid), target session, members, killed, survivors with state, the mark's counters, `closure`, `enumeration`, lease end, gaps, reason. One new golden file per action. `event.kind` is `alert`, so Wazuh forwarding (W6) gets them.
- **`status.json`** (daemon-internal, not frozen): a `response` object with the live marks and leases, the isolation state and counters, and the last action's result. `trueroot status` prints one line per live action. Exit codes do not change.
- **Coverage.** One additive optional field `response` in `Coverage`, omitted when nothing is active: isolation state, remaining lease and gaps; held and doomed session counts; `kill_pending`; `thawed`. `Snapshot` (`crates/trueroot/src/coverage.rs:37-60`) gains the input. Status is `degraded` while `kill_pending > 0`, on a tick with a new `thawed`, and while a `response` hook is in `hooks_failed`. A change in response state makes a coverage event due at once.
- **Permanent gap** added to coverage while below T2: "freeze unavailable; kill-lineage without fork closure".

### Config (all `serde(default)`; unknown keys still ignored)

| Key | Default | Source of the number |
|---|---|---|
| `response_enabled` | `false` | P5 |
| `kill_lease_s` / `kill_lease_max_s` / `kill_deadline_s` | 60 / 600 / 5 | **[G]**; K-RESP-1 wants 2 s for a fork bomb |
| `freeze_lease_s` / `freeze_lease_max_s` | 600 / 3600 | report 10 §4.2 **[G there too]** |
| `isolation_lease_s` / `isolation_lease_max_s` | 14 400 / 86 400 | report 10 §3.3 **[G there too]** |
| `isolation_allow` | `[]` | |

Out-of-range values are clamped with a warning, not fatal.

## Failure modes (rows for `docs/failure-table.md`)

| Condition | Resulting state | Test |
|---|---|---|
| Isolation-lease expiry (replaces `pending:W5`) | Traffic passes again with no userspace running; the next daemon start removes the links and emits `isolation expired` | `isolation_lease_expiry_restores_network` |
| Agent crash while isolated | Isolation holds past the heartbeat timeout and the watchdog's unpin; allow-listed channel keeps working | `isolation_survives_agent_death` |
| Daemon restart while isolated | Links adopted untouched, lease unchanged | `isolation_survives_restart` |
| Agent crash during kill-lineage | Mark stays for its lease; forking members die in the kernel; the restarted daemon resumes or reports `interrupted` | `kill_lineage_resumes_after_crash` |
| Kill with a member that will not die | Outcome `pending` with the survivor named; coverage `degraded`; never `complete` | `kill_lineage_reports_pending` |
| Freeze lease expiry | Session killed. With the daemon dead: killed by the watchdog pass, or at the next start | `freeze_expiry_kills`, `freeze_expiry_daemon_dead` |
| Held member continued behind trueroot's back | Stopped again within one heartbeat, counted, coverage `degraded` | `freeze_thaw_detected` |
| `response` hooks rejected by the verifier | Tier unchanged; kill uses the T1 path with `closure: none`; freeze refused; coverage names the hooks | `response_hooks_rejected_degrade` |

Not covered by any mechanism, to be written into `docs/limitations.md`:

- A session that asks an untagged daemon to start a process (`systemd-run`, `at`, a container runtime, D-Bus activation) has a child outside the lineage. Kill and freeze do not reach it **[C]**. This is a limit of lineage tagging in general, and it matters most here.
- With an over-tagged shell (`limitations.md`, "One user can over-tag shared system binaries") a session can be a user's whole login. The dry run shows the member list; read it.
- With the daemon and the watchdog both dead when a freeze lease ends, the members stay stopped until a daemon starts. A stopped lock holder stalls whatever waits on that lock for that time.
- Tagged root can undo any response until W1's self-protection exists.

## Tests

Kill-tests from Appendix A (report 10 §3.4 and §4.4):

- **K-ISO-1** → `isolation_survives_agent_death` then `isolation_lease_expiry_restores_network`: isolate with a short lease and one allow entry, `kill -9` the daemon, wait past `heartbeat_timeout_s` and a watchdog pass; the allowed peer still answers and any other connection fails; after the lease, connections succeed with no trueroot process running. All legs. If this cannot pass, isolation is not shipped.
- **K-ISO-2** → `isolation_holds_across_nft_flush` (all legs: `nft flush ruleset`, interface down/up, a new interface) and a NixOS-leg variant across `nixos-rebuild switch`. Suspend/resume, Wi-Fi reconnect and VPN up/down cannot run in the CI VMs **[G]**; they go on a written manual checklist for the dogfooding desktop (Open items 5).
- **K-ISO-3** → `isolation_forwarded_traffic_reported`: with a bridged container or network namespace, the isolation event and coverage name the `forwarded` gap, and the test records whether the container still reaches out. The measurement decides Open items 4.
- **K-RESP-1** → `kill_lineage_fork_bomb_no_survivors` (T2 legs): a fork bomb inside a tagged session, 100 runs, each fully dead within 2 s, zero survivors, outcome `complete`. `kill_lineage_below_t2` on `ubuntu2404-nolsm`: outcome is `complete` or `partial`, never wrong about survivors.
- **K-RESP-2** → `freeze_lock_holder_bounded`: freeze a tagged session that holds the package-manager lock under `sudo`; an untagged package command waits; after the lease the session is dead and the waiter proceeds. What stalls on a real desktop is a dogfooding measurement, and decides whether freeze ships (approach F).
- **K-RESP-3** is quarantine: not in W5 (Open items 2).

Other VM scenarios: the failure-mode rows above; `response_audit_changes_nothing` (defaults: members alive, traffic flows, an audit event exists); `response_refuses_tagged_requester`; `kill_lineage_includes_orphans` (a member re-parented to init dies); `kill_lineage_spares_other_session` (two agent sessions, one killed, the other untouched); `isolate_release_with_daemon_dead`.

Unit: lease arithmetic and clamping; target resolution and each refusal; the round loop against a fake enumerator (shrinking set, reused pid, zombie, never-settling set); two-empty-rounds rule; mark lifecycle and `RESP_ACTIVE` counting; allow-list resolution; event golden files; coverage status with `kill_pending` and `thawed`; layout tests for the new `trueroot-common` structs.

`xtask/src/failure_table.rs:14,216` hard-codes the `pending:W5` placeholder and the row counts; it changes with the table.

### Spikes before the plan

- **S1.** `lsm/task_alloc` attaches on every T2 leg including alma9 (5.14), an error return fails the fork, and `bpf_send_signal(SIGKILL)` is accepted there.
- **S2.** An `iter/task` program loads through aya 0.16 and reads `TASK_LINEAGE` on 5.14.
- **S3.** A `cgroup_skb` link on the root cgroup pins, survives the daemon, applies to sockets opened before the attach, and gives the socket's cgroup id on ingress.
- **S4.** Whether closing the controlling terminal of a SIGSTOPped session continues its members, and whether `task_kill` sees that signal.

## Left to the builder

- Command names (`trueroot isolate` is in spec §7; the kill, freeze and thaw verbs are not).
- The socket's wire format, and how the CLI waits for and prints the result.
- Struct layouts and map capacities beyond those given; program and pin names within the 15-byte rule.
- Round timing inside the kill loop.
- How `cgroup_skb` recognises loopback and parses IPv6 extension headers, within the rule "not positively matched means dropped".
- How VM scenarios build a second network peer and a bridged namespace.

## Shared surfaces touched

- **`trueroot-common`** (additive only): map names `RESP_ACTIVE`, `RESP_SESSIONS`, `ISOLATION`, `ISO_ALLOW`, `ISO_STATS` added to `maps::ALL`; structs `SessionMark`, `IsolationState`, `IsoAllowKey`; the iterator record. No change to `TaskLineage`, `EventHeader`, `drop_idx`, `config_idx`, `RAW_VERSION` or any `KIND_*`.
- **eBPF maps:** the five above. No `DROPS` slot and no `CONFIG` index taken.
- **LSM hooks (new programs):** `task_alloc`; `bprm_check_security` (also W1's launch guard); `task_kill` (also W1's self-protection); `socket_create` (also W4's T2 path). W5 proposes separate programs with distinct pin names.
- **Root cgroup:** `cgroup_skb` ingress and egress (W4 attaches `cgroup_skb` ingress there for DNS).
- **Loader:** new group `response`; new pin directory `/sys/fs/bpf/trueroot/isolation/` outside `PinLayout::link_dirs()`; the heartbeat pin check extended to it.
- **Policy `Hook` enum and policy `version`:** not touched.
- **`SCHEMA_VERSION`:** proposed unchanged; new optional `lineage.response`, five new `event.action` values, new golden files.
- **`Coverage`:** new optional field `response`; new `Snapshot` input; new `degraded` conditions; one tier-dependent permanent gap.
- **`status.json`:** new `response` object. `trueroot status` exit codes unchanged.
- **Config keys:** `response_enabled`, `kill_lease_s`, `kill_lease_max_s`, `kill_deadline_s`, `freeze_lease_s`, `freeze_lease_max_s`, `isolation_lease_s`, `isolation_lease_max_s`, `isolation_allow`.
- **`run_dir`:** new `response.sock`.
- **Watchdog:** kills members of expired or abandoned marks before it unpins.
- **`docs/failure-table.md`:** the `pending:W5` row replaced, seven rows added; `xtask/src/failure_table.rs` placeholder list and counts.
- **`docs/limitations.md`:** a Response section (four entries above).
- **`trueroot-vmtest`:** new `scenarios/response.rs`; scenarios need a second network peer.
- **CLI:** new subcommands (`isolate` plus kill, freeze, thaw).

## Open items

1. **Do additive contract changes need a bump?** Appendix A says changing `trueroot-common` v1 or `SCHEMA_VERSION = 1` needs a golden diff plus a bump. W5 adds maps, structs, an optional event object and new actions, and changes no existing golden file. Precedent in the code is additive without a bump (`ecs.rs:71-74`, `coverage.rs:46,156-164`). Options: (a) additive, no bump; (b) one coordinated bump to 2 for all of Phase 2. Recommendation: (a), and fold into (b) if another workstream forces a bump anyway.
2. **K-RESP-3 is a quarantine test** (report 10 §4.4), but quarantine is W2's deliverable in Appendix A. Recommendation: move K-RESP-3 to W2 and drop it from the W5 row.
3. **Freeze mechanism and its dead-daemon case.** Options: (D) SIGSTOP plus LSM, chosen here, with detection of thaws; (E) a root-owned cgroup with `cgroup.freeze`; (F) no freeze. Also: when the daemon and watchdog are both dead at lease end, members stay stopped. Recommendation: D, decided after spike S4 and K-RESP-2; accept the dead-daemon case as a documented limitation with the watchdog as backstop.
4. **Forwarded traffic during isolation.** Options: (a) report the gap only; (b) an nftables forward drop, re-asserted; (c) a BPF netfilter link on the forward hook (kernel 6.4+ **[G]**, aya support unknown); (d) tcx per interface (6.6+). Recommendation: (a) for the first ship, decide between (c) and (d) from the K-ISO-3 measurement.
5. **K-ISO-2's suspend, Wi-Fi and VPN cases** as a manual dogfooding checklist instead of CI scenarios. Recommendation: accept; the lease clock is `CLOCK_BOOTTIME`, the same one the heartbeat already uses.
6. **Rule-triggered response.** P5 says `plan` lists what would have been killed or isolated, which needs a trigger grammar (policy v2 actions, or a field on Sigma rules). Recommendation: W5 ships operator commands and the executor only; the trigger lands with W6's `plan`, calling the same executor in audit mode first.
7. **Kill a PKG_INSTALL tree by `pkg_session`.** Appendix A names only `agent_session`. The mark is keyed on a `SessionRef`, so it costs a second lookup per hook. Recommendation: agent sessions first; add `pkg_session` in the same plan if the owner wants install scripts killable.
8. **Shared hooks with W1 and W4:** separate programs per workstream (chosen here) or one dispatcher per hook. Recommendation: separate programs; revisit only if W7 measures a cost.
9. **Default leases** (4 h isolation, 10 min freeze, 60 s kill mark) are guesses carried from report 10. Confirm or change.
