# W4 Network: connect/sendmsg telemetry, passive DNS, egress audit

Reader: the engineer who will build W4, and the owner who decides the open items. Doc type: design. Out of scope: implementation steps and task order (that is the plan), W5 isolation, W1 hook work, and any change to code or other docs (this file changes nothing but itself).

Evidence labels used below: **[V]** verified by reading the cited file at the cited line on 2026-12-01; **[C]** concluded from verified facts, not itself tested; **[G]** a guess that the builder must check before relying on it.

## Intent

Give every tier a network attribution point. A connect or an unconnected UDP send is attributed to the lineage of the process that made it, recorded cheaply, and, for lineages a rule restricts, compared with an allowlist of names whose addresses the kernel itself saw the resolver return. The first ship records what an allowlist would have denied and denies nothing.

This is G8 (`docs/spec.md:100` [V]) and the W4 row of Appendix A (`docs/plans/2026-11-24-lineage-phase0-core.md:828` [V]).

## Goals

1. Programs on the root cgroup at every tier that has cgroup2: `connect4/6`, `sendmsg4/6`, and one `cgroup_skb` ingress program for DNS replies.
2. Lineage for those programs comes from `LINEAGE_BY_TGID` only.
3. Untagged traffic is aggregated in the kernel to one row per (process, destination, port, protocol) per window. Tagged lineages get one event per connect.
4. DNS answers are learned in the kernel from replies sent by the host's configured resolvers, keyed by (queried name, address).
5. Egress rules (tags, destination set, ports) are evaluated in the kernel at connect and sendmsg, in audit mode. Each "would deny" is an alert event carrying the rule and the reason.
6. Every lost row, failed insert, skipped parse and missing program is counted and reaches `status.json` and the coverage event (P3).
7. The five kill-tests in Appendix A have a named measurement or scenario each.

## Non-goals

- Enforcing egress. The kernel branch exists and is gated, but `check` rejects `mode = "enforce"` on an egress rule in this ship (see Design, Egress).
- The T2 LSM `socket_*` path that G8 calls "richer". The cgroup path is the one that works at every tier; the LSM path adds nothing the first ship needs.
- Flow close and byte counts from `inet_sock_set_state` (report 10 §1.4).
- DNS over TCP, DoH, DoT, and EDNS-specific handling. Names resolved that way are never learned; this is stated as a limitation, not hidden.
- Inbound connections (`accept`), raw sockets, and `AF_PACKET`.
- W5's isolation lease, which shares the cgroup attach point but is a separate program set with a different failure rule.
- A per-answer DNS event stream. The UDP receive rate measured in report 10 §1.4 rules out per-datagram events.

## Anti-goals

- No packet is ever dropped or modified by the DNS program. It returns "pass" on every path, including its own errors.
- No verdict waits on userspace (P1). Userspace fills maps ahead of time; the connect path reads them.
- No NFQUEUE, no netfilter rules, no proxy.
- The daemon opens no INET socket (plan Global Constraints, P6). W4 reads `/etc/resolv.conf` as a file and nothing else.
- No silent cap. A map that is full says so in a counter; LRU maps, whose evictions cannot be counted, are not used for anything a verdict or a row depends on.
- No claim that a name-based allowlist separates two names behind one address. The limitation is written into the event (`lineage.reason`) and into the docs.

## Constraints

| Constraint | Source |
|---|---|
| Cgroup programs cannot use task storage on the kernels we support; they read the tgid mirror | `crates/trueroot-ebpf/src/lineage.rs:1` [V], plan line 828 [V] |
| The mirror holds only non-empty lineage, so a miss means "untagged" | `crates/trueroot-ebpf/src/lineage.rs:84-88` [V] |
| The mirror is written at fork and exec, removed at thread-group exit, and seeded for processes that predate the daemon | `crates/trueroot-ebpf/src/fork.rs:46,58`, `exec.rs:359`, `exit.rs:40`, `crates/trueroot/src/seed.rs:20` [V] |
| A failed mirror insert is counted in `DROPS[TGID_MAP_FULL]`; that process then looks untagged to W4 | `lineage.rs:87-88` [V], consequence [C] |
| Enforcement is on only when `CONFIG[ENFORCE_ENABLED] == 1` and the heartbeat is fresh | `crates/trueroot-ebpf/src/maps.rs:141,154` [V] |
| Program names start `trueroot_` and must fit 15 bytes | `crates/trueroot-vmtest/src/ctx.rs:64` [V] |
| The loader pins every map named in `maps::ALL` and replaces an incompatible pin with a fresh map | `load_object`, `crates/trueroot/src/loader.rs:713` [V] |
| The loader's attach kinds are tracepoint, fentry and LSM; there is no cgroup kind | `enum Attach`, `crates/trueroot/src/loader.rs:98-103` [V] |
| No cgroup2 already demotes the host to T0 with a reason naming DNS learning and egress | `crates/trueroot/src/probe.rs:270,309` [V] |
| The watchdog removes every pinned link when the daemon is dead and the heartbeat stale | `crates/trueroot/src/watchdog.rs:56,89` [V] |
| `decode` rejects unknown kinds and records with `start_ns == 0` | `crates/trueroot/src/decode.rs:82,97` [V] |
| `drop_idx::LEN` is 16 with 7 to 11 assigned and 12 to 15 free; growing it changes the `DROPS` value count | `crates/trueroot-common/src/lib.rs:87-117` [V] |
| `Policy` rejects unknown keys and `check` rejects any `version` but 1 | `crates/trueroot-policy/src/model.rs:13-16`, `check.rs:93` [V] |
| A golden diff requires a `SCHEMA_VERSION` bump | `crates/trueroot-events/src/lib.rs:4,26` [V] |
| Only `exec` and `exit` count as telemetry for the store queues and the ECS rate limit | `crates/trueroot/src/store.rs:100` [V] |
| aya 0.16 attaches cgroup sock_addr and cgroup_skb programs with `bpf_link_create` on 5.7 and later | `~/.cargo/registry/.../aya-0.16.0/src/programs/cgroup_sock_addr.rs:84`, `cgroup_skb.rs:93` [V] |
| The DNS parser passed the verifier on AlmaLinux 9.8 `5.14.0-687`, Debian 12 and Fedora, for IPv4 UDP `A` answers only | `docs/spikes/dnsparse.md` [V]; upstream 5.14, RHEL 9.0-9.7, Ubuntu 22.04 and SLES were not tested |

## Approaches considered

| Approach | Verdict |
|---|---|
| A. Cgroup sock_addr programs, tgid mirror, in-kernel aggregation, in-kernel DNS learning from `cgroup_skb` ingress | **Chosen.** One mechanism at T2, T1 and T0. The verdict is in the kernel. Learning happens in softirq before the reply reaches the socket, so the address is in the map before the program can connect to it [C]. |
| B. LSM `socket_connect` / `socket_sendmsg` | Rejected for the first ship. T2 only, so T1 and T0 would have no network attribution, which is the opposite of G8. |
| C. Parse DNS in userspace from a packet socket and write the map from the daemon | Rejected as the default. It races the first connect (K-EG-2 fires by construction) and puts a raw socket in the daemon. It is the K-NET-2 fallback and K-NET-2 did not fire. |
| D. One ring event per connect and per datagram, aggregate in userspace | Rejected. Report 10 §1.4 measured about 15 connects and 40 UDP sends per second on the reference desktop; the ring and the decode thread are shared with exec events. |
| E. LRU maps for flows and learned addresses, as the spike and report 10 §2.2 word it | Rejected. An LRU eviction is invisible to both the program and userspace, so the loss cannot be counted (P3). Plain hash maps with a counted failed insert and a userspace sweep give the same bound honestly. `LINEAGE_BY_TGID` already sets this precedent (`crates/trueroot-ebpf/src/maps.rs:66`, "never LRU") [V]. |

## Design (decided parts)

### Programs and attachment

Five programs, in a new loader group `NET`, attached to `/sys/fs/cgroup`:

| Program | Type | Job |
|---|---|---|
| `trueroot_conn4`, `trueroot_conn6` | cgroup sock_addr, connect | attribute, aggregate or emit, evaluate egress, note DNS client sockets |
| `trueroot_send4`, `trueroot_send6` | cgroup sock_addr, sendmsg (unconnected UDP) | same |
| `trueroot_dnsin` | cgroup_skb ingress | parse UDP replies from port 53, learn addresses |

- The loader gains a cgroup attach kind beside the three in `enum Attach` (`loader.rs:98`). Links are pinned under `links/` like every other hook, so `adopt_or_replace` (`loader.rs:881` [V]) swaps them with no gap and the watchdog removes them with the rest. Removal is the correct failure for egress: it fails open.
- The group loads after `CORE`. A failure in it never changes the tier and never stops the daemon. Each failed program goes into `Loaded.hooks_failed` with a reason (a field of `Loaded`, `loader.rs:361` [V]).
- The programs must coexist with systemd's own cgroup programs. With links this needs the multi-attach mode [G]; the builder confirms on the Fedora and Ubuntu legs, where systemd attaches its own.
- The net programs use no `bpf_probe_read_kernel` and no BTF offsets (`crates/trueroot-ebpf/src/offsets.rs:1-10` [V] describes the offset scheme they avoid). They therefore keep working at T0 under lockdown [C].
- A sock_addr program that returns 1 lets the call proceed. Every path returns 1 except the gated enforce branch.

### Attribution

`tgid = bpf_get_current_pid_tgid() >> 32`, then `LINEAGE_BY_TGID.get(&tgid)`. A hit yields the `TaskLineage` (`crates/trueroot-common/src/lib.rs:159` [V]) with tags and session references. A miss means untagged.

Known gaps, each visible:

- A process whose mirror insert failed is treated as untagged. Already counted as `tgid_map_full`.
- `ORPHAN_OF` is set at the orphan's next fork or exec, not at reparenting, so a reparented process that only connects is seen with its earlier tags [C]. It is still tagged, so a restrictive rule still applies.
- `bpf_get_current_pid_tgid` in sock_addr programs needs a kernel at or above the ring-buffer floor [G]. If the helper is missing on a leg the program fails to load and the failure path above applies.

Net records carry `tgid`, `uid` and the lineage snapshot, and leave `EventHeader.start_ns` zero, because a cgroup program has no cheap task pointer to read it from (`events.rs:53` takes one [V]; availability of `bpf_get_current_task` to sock_addr programs on 5.14 is [G]). Userspace resolves `tgid` to an entity through the cache's pid index (`by_pid`, `crates/trueroot/src/entity.rs:78` [V], is private; the build adds the lookup inside `EntityCache`). The decode arms for the new kinds skip the `ZeroStart` check. A tgid the cache does not know is emitted with `process.pid` only and counted as `unattributed`.

### Telemetry

- `NET_FLOWS`: plain hash map, 16,384 entries, key `{tgid, family, proto, dport, daddr[16]}`, value `{count, first_ns, last_ns, tags}`. Every connect and every unconnected UDP send increments its row. A failed insert counts `flow_full`.
- The daemon drains the map once per window (default 60 s): read, delete, emit one `net_flow` event per row. A row whose count changed between read and delete loses at most that delta; the builder uses lookup-and-delete where the kernel has it and otherwise accepts and documents the gap.
- Tagged lineages additionally get one ring record per connect or send (`KIND_NET_CONN`), carrying the egress verdict fields. A full ring counts `ring_full`.
- IPv4-mapped IPv6 destinations are normalised to IPv4 before keying.
- Userspace keeps a bounded address-to-names table fed by `KIND_DNS_LEARN` records (below) and uses it to fill `destination.domain`. The field means "a name this address was learned for", never "the name this process asked for".

### DNS learning

`trueroot_dnsin` handles UDP packets with source port 53, over IPv4 and IPv6 transport.

1. **Resolver source check.** The source address must be in `DNS_RESOLVERS`, which the daemon fills from `/etc/resolv.conf` (plus the systemd-resolved stub addresses when the file names them) at start, on SIGHUP and on the existing periodic re-resolve. A reply from any other source is not parsed and counts `dns_untrusted_source`. This closes the hole the spike named: a tagged script cannot teach the map through its own DNS server.
2. **Pending query check.** The receiving socket's cookie must be in `DNS_SOCK`, written by the connect and sendmsg programs when the destination is a resolver on port 53. The entry carries the sender's tgid and lineage, which gives the answer its attribution grade.
3. **Parse.** A parser written from the spike's write-up (`docs/spikes/dnsparse.md`; the spike's source is not in this repository, and it attached to a sub-cgroup, not the root), with its step budget. Every `A` and `AAAA` record in the answer section is attributed to the **question** name. CNAME owners are not chased or validated; the resolver is trusted. This satisfies report 10 §2.2 rule 5 (match on the queried name) and fixes the spike's keying by final CNAME target.
4. **Insert.** `DNS_LEARNED[{name_hash, addr[16]}] = {expires_ns, grade, session}`. `expires_ns` is now plus the record TTL clamped to 60 s to 1 h. A failed insert counts `dns_full`. A first insert of a key also emits `KIND_DNS_LEARN` with the question name bytes, for the userspace name table.
5. **Partial answers.** Records parsed before the budget ran out or the packet ended are kept; each is valid alone. The reply counts `dns_budget` or `dns_truncated`. A missed address can only cause a "never learned" verdict, which is the closed direction.
6. **Reentrancy.** The per-CPU parse state has a busy flag. A nested entry skips the parse and counts `dns_busy`.

Decided details:

- `DNS_LEARNED` is a plain hash map of 65,536 entries. The daemon deletes expired rows during the flow drain. There is no per-name cap of 50 as report 10 §2.2 proposed: only trusted resolvers can add rows, the TTL ceiling bounds growth, and a per-name count would need a second map. Listed under Open items.
- `name_hash` is a keyed 64-bit hash of the lower-cased wire name. The key lives in a pinned one-entry map (`DNS_HASH_KEY`), generated once, so learned rows survive a daemon restart. The spike's unkeyed FNV variant lets a script pick a name that collides with an allowlisted one. The exact function is the builder's choice subject to one requirement: without the key, a targeted collision is not practical. SipHash-1-3 is the recommendation; its verifier cost is unmeasured [G].
- Attribution grade: `own-socket` when the query socket belongs to the connecting lineage, `host-wide` when it belongs to another process (systemd-resolved under nss-resolve or the stub). The first ship records the grade and allows on either.
- Enforced flows are checked at connect and at each unconnected send. An established TCP connection is never re-checked, so live flows survive expiry. An unconnected UDP conversation is re-checked per datagram and can outlive its TTL only until the next send [C].

### Egress

Policy gains two tables (their home and version are Open item 1):

```toml
[[dest_set]]
id = "registries"
names = ["pypi.org", "files.pythonhosted.org", "registry.npmjs.org"]
cidrs = ["127.0.0.0/8", "::1/128"]
ports = [443]

[[egress]]
id = "pkg-install-egress"
tags = ["PKG_INSTALL"]
allow = ["registries"]
mode = "audit"
```

- Caps: 8 egress rules, 16 names and 4 CIDRs and 4 ports per set. `check` rejects more.
- `check` rejects `mode = "enforce"` on an egress rule with a message naming K-EG-1 and K-EG-2. Lifting that is a one-line change once both are recorded as passed.
- `compile` hashes each name with the host key and produces `EGRESS_RULES` and `EGRESS_SETS`. Both ride the existing A/B selector and generation, so `PolicyMaps::apply` (`crates/trueroot/src/policy_maps.rs:104` [V]) stays one atomic flip.
- Kernel evaluation, for a lineage whose tags match a rule: resolver on port 53 is allowed; a CIDR match on an allowed port is allowed; otherwise look up `DNS_LEARNED[{name_i, daddr}]` for each name in the allowed sets (at most 16 lookups per set, tagged lineages only) and allow on an unexpired hit. Anything else is a deny in the rule's mode. There is no derived per-address state, so a policy apply cannot strand learned rows.
- The record carries `rule`, `policy_gen`, the matched name hash if any, and `effective`: 0 audit, 1 denied, 2 stale heartbeat (the encoding of `crates/trueroot-ebpf/src/policy.rs` [V]), plus 3 "DNS learning unavailable". With `trueroot_dnsin` not attached, name rules are never enforced and every miss is reported as 3, not as a deny. This is the K-NET-2 fallback behaviour and it also keeps K-EG-1's count clean.
- `trueroot_policy` gains `evaluate_egress`, the pure counterpart of the kernel logic, beside `evaluate` (`crates/trueroot-policy/src/eval.rs:47` [V]), for unit tests and for W6's replay.
- The shipped policy adds one audit rule for `PKG_INSTALL` (registries on 443, loopback). `AGENT` gets no rule; its connects are already per-event because it is tagged. The exact name list is tuned during the K-EG-1 audit.

### Loss accounting

New per-CPU array `NET_STATS`, read once a second beside `DropCounters::read` (`crates/trueroot/src/kernel_maps.rs:123` [V]):

`ring_full`, `flow_full`, `dns_full`, `dns_budget`, `dns_truncated`, `dns_malformed`, `dns_busy`, `dns_untrusted_source`, `dns_no_query`, `dns_sock_full`, `dns_learned`, `egress_would_deny`, `egress_no_dns`. Of these `dns_untrusted_source`, `dns_no_query`, `dns_learned`, `egress_would_deny` and `egress_no_dns` are informational, not loss: under systemd-resolved every upstream reply to resolved itself comes from an address outside `/etc/resolv.conf`. Userspace adds `unattributed`, `name_table_evicted`, `flow_rows_emitted`, `net_decode_ns`.

- All of them appear in a new `net` block of `status.json`.
- The loss counters appear in a new optional `network` block of the coverage payload, with `state` (`active`, `partial`, `unavailable`), `dns_learning` (`kernel`, `off`), `egress` (`audit`, `audit-only-no-dns`, `off`) and `resolver_grade` (`own-socket`, `host-wide`, `mixed`).
- A rise in any loss counter triggers a coverage event the same way a kernel drop does (`crates/trueroot/src/coverage.rs:122` [V] is the comparison to extend).
- A failed net program at a tier with cgroup2 sets `has_gaps` for `derive_status` (`coverage.rs:200` [V]). Open item 5 asked whether that should degrade a T2 host; as landed, any hook in `hooks_failed` already reads `degraded`.

### Events

| `event.action` | Kind, category | Queue | When |
|---|---|---|---|
| `net_flow` | event, network | telemetry | one per drained flow row; `lineage.net.count`, `event.start`, `event.end` |
| `connect` | event, network | telemetry | each connect or send by a tagged lineage that a rule allowed or no rule covered |
| `egress_match` | alert, network | priority | each connect or send a rule would deny; `rule.id`, `lineage.mode`, `lineage.effective`, `lineage.policy_generation`, `lineage.reason` |

New optional ECS blocks on `Event` (`crates/trueroot-events/src/ecs.rs:189` [V]): `destination {ip, port, domain}` and `network {transport, type, direction}`. `is_telemetry` is extended to `net_flow` and `connect`; without that they would sit in the priority queue and bypass the ECS rate limit.

`lineage.reason` on `egress_match` is one of `never_learned`, `expired`, `port`, `literal_ip`, `dns_unavailable`. When the address is known to carry other names it adds `shared_address`.

### Config

| Key | Default | Meaning |
|---|---|---|
| `net_enabled` | `true` | load the `NET` group |
| `net_flow_window_s` | `60` | aggregation window; 300 is the K-NET-1 fallback |
| `dns_resolvers` | `[]` | empty reads `/etc/resolv.conf`; a list overrides it (tests, split-DNS hosts) |

TTL clamp, map sizes and caps are constants. Unknown keys are already ignored (`crates/trueroot/src/config.rs:18` [V]) and the NixOS module passes settings through (`nix/module.nix:77-88` [V]).

## Shared surfaces touched

| Surface | Change |
|---|---|
| `Hook` enum (`trueroot-policy/src/model.rs:44`) | **Not touched.** Egress uses its own tables, so W1 keeps sole ownership. |
| Policy `version` | New tables `[[dest_set]]`, `[[egress]]` on `Policy`; needs a version above 1. Collides with W1's "version 2". Open item 1. |
| `trueroot_policy` public API | Adds `evaluate_egress`; `CompiledPolicy` gains egress fields; `CheckError` gains variants. |
| `PolicyMaps` / `PolicyMap` enum (`policy_maps.rs:26`) | Two new map kinds written inside the same apply. |
| `trueroot-common` | New kinds `KIND_NET_CONN = 9`, `KIND_DNS_LEARN = 10`; new `pod!` structs with layout tests; new `net_stat` index module; new names in `maps::ALL`. `RAW_VERSION` is 2 as landed and is not changed by W4 (new kinds only; an older daemon counts them `unknown_kind`). |
| eBPF maps (all pinned) | `NET_STATS`, `NET_FLOWS`, `DNS_LEARNED`, `DNS_SOCK`, `DNS_RESOLVERS`, `DNS_HASH_KEY`, `DNS_SCRATCH`, `EGRESS_RULES_A/B`, `EGRESS_SETS_A/B`. The count assertion at `crates/trueroot/tests/ebpf_object.rs:27` (18) changes. |
| `DROPS` / `drop_idx` | **Not touched.** `LEN` is 16; slots 12 to 15 stay free. Open item 3. |
| `CONFIG` / `config_idx` | **Not touched.** Slots 5 and 6 are assigned by other work; slot 7 stays free. |
| `Coverage` (`trueroot-events/src/coverage.rs:135`) | New optional `network` block, omitted when absent. `KernelDrops` and `UserspaceDrops` unchanged. |
| `SCHEMA_VERSION` | New optional `destination` and `network` blocks and three new actions. Existing goldens stay byte-identical; new goldens are added. Bump or not is Open item 2. |
| `CoverageTracker` (`trueroot/src/coverage.rs:78`) | `tick` compares the net loss counters; snapshot carries the `network` block. |
| Failure table (`docs/failure-table.md`) | Six new rows, listed under Tests. The builder adds them with their scenario names. |
| `docs/limitations.md` | New "Network" section: shared addresses, DoH/DoT/TCP 53, host-wide grade, on-link spoofing, mirror gaps. The builder adds it. |
| `status.json` (`trueroot/src/status.rs:175`) | New `net` block, `#[serde(default)]`. Every new status leaf also goes into `bench::classify::TABLE` (`crates/trueroot-vmtest/src/bench/classify.rs:24`). |
| `Config` | `net_enabled`, `net_flow_window_s`, `dns_resolvers`. |
| Loader | Cgroup attach kind, `NET` group, extended `TEST_REJECT_HOOKS` (`loader.rs:52`, and the equality assertion at `loader.rs:1063`). |
| `decode` | Two new arms; `ZeroStart` skipped for them. |
| `is_telemetry` (`store.rs:100`) | Adds `net_flow`, `connect`. Shared with W8's rate limiter. |
| Shipped policy asset | One audit egress rule for `PKG_INSTALL`. |
| vmtest registry (`scenarios/mod.rs:55`) | New `net` scenario module. |

## Tests

### Kill-tests (Appendix A)

| Kill-test | How it is measured | Result that fires it |
|---|---|---|
| K-NET-1 | Seven days on the reference desktop. `status.json` gives `flow_rows_emitted` and `net_decode_ns`; the rate and the share of one core are computed from their deltas. | Over 50 rows/s sustained, or over 1 % of a core. Then set the window to 300 s; if still over, stop recording untagged UDP. |
| K-NET-2 | Scenario `dns_chain_parses_on_every_leg`: a local responder returns a reply with 8 CNAMEs and 16 addresses; all 16 are learned. Runs on every leg, `alma9` being the 5.14 leg. The spike already passed for IPv4 `A`; this re-proves it with the source check, the `AAAA` path and the keyed hash added. | The program fails to load or learns fewer than 16. Then learning is off, egress reports `dns_unavailable`, and the userspace parser (approach C) is a separate decision. |
| K-EG-1 | Seven-day audit. From the store: `PKG_INSTALL` sessions with at least one `egress_match` whose destination is a legitimate registry or release host, over all `PKG_INSTALL` sessions. | Over 10 % after GitHub release hosts are in the set. Then egress stays audit-only. |
| K-EG-2 | Scenario `egress_first_connect_no_race`: a tagged process resolves a fresh name and connects at once, many times with distinct names. Plus the seven-day audit: any `egress_match` with `never_learned` for an address that a `KIND_DNS_LEARN` for the same socket carried. | One occurrence. Then egress stays audit-only. |
| K-EG-3 | `run_time_ns` of `trueroot_dnsin` from `bpftool prog show` with BPF stats on, over the audit period. | Over 0.5 % of a core. Then learn only names present in a destination set. |

The seven-day items are measurements with a recorded result, not CI.

### Unit

- Policy: `check` accepts the two tables, rejects over-cap sets, unknown set references, `enforce` on egress, and bad CIDRs. `compile` output is stable for a fixed key.
- `evaluate_egress`: allow by resolver, by CIDR, by learned name; deny by port, expiry, never-learned, literal address; `dns_unavailable`.
- Hash parity: the userspace hash and the kernel hash agree on a fixed vector set, including mixed case and a 255-byte name.
- Layout tests for every new `pod!` struct.
- `decode`: both new kinds; zero `start_ns` accepted for them and still rejected for exec.
- Coverage: a rise in each net loss counter produces an event; the existing goldens are unchanged; new goldens for `net_flow`, `connect`, `egress_match` and coverage with `network`.
- `is_telemetry` classification for the three new actions.
- Parser on captured replies, host-side, if the parser core can be compiled for the host [G]; otherwise this coverage moves to the VM scenarios.

### VM scenarios

All run on every leg, including `ubuntu2404-nolsm` (T1), unless noted. Traffic stays on loopback; the responder binds a loopback address on port 53 and `dns_resolvers` points at it.

| Scenario | Proves |
|---|---|
| `net_flow_aggregates_untagged` | many connects by one untagged process yield one `net_flow` row with the right count |
| `net_tagged_connect_is_per_event` | a tagged lineage's connects each produce a `connect` event with its session |
| `net_udp_sendmsg_counted` | unconnected UDP sends are attributed and aggregated |
| `net_ipv6_connect` | `connect6`, and a mapped address keyed as IPv4 |
| `dns_learn_then_connect_allows` | resolve, connect, no `egress_match` |
| `dns_chain_parses_on_every_leg` | K-NET-2 |
| `egress_audit_never_learned` | a tagged connect to an unlearned address yields `egress_match`, effective audit, and the connect succeeds |
| `egress_first_connect_no_race` | K-EG-2 |
| `dns_untrusted_source_ignored` | a reply from a non-resolver address teaches nothing and is counted |
| `dns_map_full_counted` | failure-table row |
| `net_flow_map_full_counted` | failure-table row |
| `net_attach_failure_is_coverage` | failure-table row; tier unchanged |
| `dns_reject_falls_back` | failure-table row; telemetry kept, `dns_unavailable` reported |
| `net_fail_open_on_watchdog` | failure-table row; links gone, connects unaffected |
| `egress_enforce_rejected` | `policy apply` with `enforce` on an egress rule is refused and the old policy stays |

### Failure-table rows to add

| Failure | Behaviour | Test |
|---|---|---|
| A net program fails to load or attach | File and exec tier unchanged; network state `partial` or `unavailable`; program in `hooks_failed` | `net_attach_failure_is_coverage` |
| DNS parser rejected by the verifier | Telemetry kept; learning off; egress reports `dns_unavailable` and enforces nothing | `dns_reject_falls_back` |
| DNS-learning map full | New answers not learned; tagged lineages see `never_learned`; counted | `dns_map_full_counted` |
| Flow map full | No connect affected; lost rows counted | `net_flow_map_full_counted` |
| Daemon dead and heartbeat stale | Watchdog removes net links; egress fails open | `net_fail_open_on_watchdog` |
| Resolver list empty or unreadable | Learning off; coverage says so | `dns_reject_falls_back` (second case) |

## Left to the builder

- Exact struct layouts, field order and map value types.
- The keyed hash function, within the stated requirement, after a verifier measurement on the 5.14 leg.
- The step budget, sized from real captures as the spike asked, with the `dns_budget` count as the feedback.
- How atomic the flow drain is on each kernel, and the wording of the residual gap.
- Whether the parser core can be shared with a host-side test.
- The attach mode that coexists with systemd, confirmed on the legs.
- The test-reject hook names for the two failure scenarios.
- Whether `tampered_link_pins` (`loader.rs:425`) covers the new pins without change.
- The shipped destination-set name list.
- In-kernel de-duplication of repeated denies, only if K-NET-1 or the priority-queue drop counter shows a need.

## Open items

Decisions for the owner first, then facts the code does not settle.

1. **Where egress policy lives, and its version.** `Policy` rejects unknown keys and W1 is promised "version 2". Options: (a) tables in the policy file, and version 2 means "W1 hooks and/or egress tables", whichever merges second rebasing `model.rs`; (b) egress takes version 3; (c) a separate `egress.toml` with its own version, applied in the same generation. Recommendation: (a). One file keeps one apply and one generation; a file using a table the binary lacks fails loudly, which is the behaviour wanted.
2. **`SCHEMA_VERSION`.** The change is additive and leaves every existing golden byte-identical, which is the precedent for not bumping (`lib.rs:4-6`). W6 consumes the contract and gains three actions and two blocks. Options: no bump; bump to 2. Recommendation: no bump, with the new goldens added.
3. **Counters.** Appendix A says W4 consumes `DROPS`, but `drop_idx` has one free slot and W4 needs thirteen. Options: (a) a W4-owned `NET_STATS` map and an optional `Coverage.network` block; (b) grow `drop_idx::LEN`, which resets the pinned `DROPS` on upgrade and changes the frozen `KernelDrops`. Recommendation: (a).
4. **IPv6, `AAAA` and the keyed hash are not spiked.** The spike covered IPv4 UDP `A` with an unkeyed hash. Without `AAAA` every IPv6 connect by a restricted lineage reads as never-learned and K-EG-1 fires on noise. Options: include all three, gated on the K-NET-2 scenario passing on every leg; or ship IPv4-only and report IPv6 as `dns_unavailable`. Recommendation: include, and fall back to the second option per leg if the verifier refuses.
5. **Does a failed net group degrade a T2 host?** Below T2 the status is already always `degraded`. Options: yes, a T2 host with no network programs reports `degraded`; no, it stays `ok` with the gap listed. Recommendation: yes, G8 is a stated goal and "ok" would hide its absence.
6. **Residual DNS poisoning and the host-wide grade.** With the source check, two paths remain: an on-link accomplice spoofing the resolver's address to a socket the script opened to that resolver, and, under nss-resolve, any process on the host teaching the map for every lineage. Options: accept both and document them; or refuse `own-socket` learning for restricted lineages, which breaks ordinary resolution on hosts without a local resolver. Recommendation: accept and document; revisit before lifting the enforce gate.
7. **No per-name cap and no LRU**, where report 10 §2.2 and the spike ask for both. The reasoning is in approach E and the DNS section. Recommendation: accept the divergence.
8. **Plan wording.** The W4 row says cgroup programs lack task storage "before about 6.6"; report 10 §7 says the helper was absent at v6.6 and the version is unpinned. This design uses the mirror on every kernel, so nothing depends on the number, but the row is imprecise.
9. **`ORPHAN_OF` lag and mirror-full blindness** (Attribution). Not new, but W4 is the first consumer for which they change a verdict. Recommendation: document under limitations; no code change in W4.
10. **Deferred G8 parts.** The T2 `socket_*` path and flow close/bytes are in G8's text and not in this design. They need an owner or an explicit drop.
11. **Unverified helper and attach facts** marked [G] above: `bpf_get_current_pid_tgid` and socket cookies in sock_addr and cgroup_skb programs on 5.14, the multi-attach mode, and cgroup_skb ingress seeing loopback replies from a local resolver. None has been run. The first builder task should be a load-and-attach smoke on the `alma9` leg.
