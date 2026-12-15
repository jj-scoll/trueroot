# Design: UDP connects that send nothing are not egress (#42)

Reader: the repo owner, choosing which option to build. Doc type: design (options, recommendation, test and measurement plan; no code). Out of scope: the tagged per-event `connect` stream (kept as is, see open question 2), the two side findings in section 9, and any change to the dogfood server.

> **Decision (2026-12-04): option C was built, not A2.** K-NET-3 (#50, `docs/spikes/k-net-3.md`) measured A2's egress program at +48 to +58 ns per UDP skb end to end, +4.4% to +5.04% of a loopback send; alma9 was over the 5% line. Option C shipped in #51: UDP rows made only of connects read `network.direction: "unknown"` with `lineage.net.connect_only: true`. The recommendation below is kept as the record of the reasoning at the time.

## 1. Recommendation

Build **option A2**: on a UDP `connect`, park the would-be flow row in **socket local storage** (`BPF_MAP_TYPE_SK_STORAGE`) instead of `NET_FLOWS`. A new `cgroup_skb/egress` program on the root cgroup turns it into a `NET_FLOWS` row when the socket's first packet goes out. Policy evaluation, enforcement, the tagged `connect` event and the `DNS_SOCK` insert all stay at connect time, unchanged.

Why: it is the only option that separates a getaddrinfo probe from real connected-UDP traffic **by observation** rather than by guess, and it keeps the ECS contract as it is. Socket storage, rather than the cookie-keyed hash map that #42 sketches, gives the pending entry the socket's lifetime: nothing to sweep, no capacity to run out of, and no conflict with the "never LRU" rule for W4 maps (`crates/trueroot-ebpf/src/maps.rs:225-226`). Every helper it needs is offered to the two program types on upstream 5.14 (section 8).

The cost is new: an egress program that runs on **every egress skb on the host**, TCP included. The fast path is a few loads and no helper call for TCP. My estimate is 2 to 15 ns per skb for the program body, plus the kernel's dispatch cost if no other egress program is attached to the host yet. These are estimates, not measurements. Gate shipping on measurement K-NET-3 (section 7). If K-NET-3 fails, ship option C (mark the rows, zero per-packet cost) instead of D.

Rough size: 350 to 450 lines of Rust plus a bench workload of about 150 lines and doc updates (section 5.A2.7).

## 2. The problem, briefly

- glibc `getaddrinfo` with more than one result sorts them by RFC 6724. For each candidate it `connect()`s a UDP socket and calls `getsockname()`. No packet is sent. (Issue #42; #36 root-cause comment. Not traced at syscall level here either.)
- `on_sock_addr` adds a `NET_FLOWS` row for every connect except a UDP connect to the unspecified address (`crates/trueroot-ebpf/src/net.rs:122-155`, #36).
- Every drained row is reported as `network.direction = "egress"` with the socket's protocol as transport (`crates/trueroot/src/entity.rs:296-303`).
- Dogfood: apt's http method shows 14 `udp`/80 rows next to 7 `tcp`/80 rows. Inferred, not counted per connect: two UDP destinations per TCP destination means two candidates probed and one connected to. This matters for option D.

## 3. Constraints and where they are tested today

| # | Constraint | Current evidence |
|---|---|---|
| K1 | Connected-UDP traffic stays recorded; its `send()`s never reach `sendmsg4/6` | `docs/limitations.md:306-310`; scenario `net_udp_sendmsg_counted` (`crates/trueroot-vmtest/src/scenarios/net_flows.rs`, ten connected sends count 1) |
| K2 | Egress policy is evaluated at connect; a deny there cannot be bypassed by connect-then-send | `net.rs:178-182` (`egress::evaluate`, return 0 = `EPERM`) |
| K3 | `DNS_SOCK` keyed by socket cookie on connect/sendmsg to a resolver:53, read by the ingress DNS parser | `net.rs:157-176`; `crates/trueroot-ebpf/src/dns.rs:156-163` |
| K4 | Net programs load at every tier: no BTF-offset globals, no `bpf_probe_read_kernel` | `net.rs:1-5`; tiers in `crates/trueroot/src/probe.rs:7-17` (T0 includes lockdown=confidentiality) |
| K5 | Per-packet cost is measured, not asserted | `docs/benchmarks.md` principle P7; `docs/spikes/k-net.md:109-125` (K-EG-3 method for the ingress program, not run yet) |

Legs: alma9 (RHEL 5.14 backport, the floor), debian12 (6.1), ubuntu2404 and ubuntu2404-nolsm (6.8), fedora (7.2), nixos (6.18) (`crates/trueroot-vmtest/src/scenarios/mod.rs:34-49`; kernels from `docs/benchmarks.md` and `docs/spikes/k-net.md`).

## 4. Options at a glance

| | A2: sk_storage + egress promote | A1: cookie hash + egress promote | B: other promote hooks | C: mark connect-only rows | D: suppress when TCP to same dest:port |
|---|---|---|---|---|---|
| Probe rows gone | yes, by observation | yes, by observation | partly / not at every tier | no, labelled | some (see D) |
| K1 real connected UDP kept | yes | yes | depends | yes, but labelled ambiguous too | **no**: QUIC and DNS TCP fallback lose UDP rows |
| K2 / K3 | unchanged | unchanged | unchanged | unchanged | unchanged |
| K4 every tier | yes (5.14 helpers verified) | yes | **no** for fentry/LSM; sock_ops/sk_msg can't see UDP sends | yes | yes |
| Per-packet cost | new egress program, ~2-15 ns body (est.) | higher: cookie + hash lookup per UDP skb | per sendmsg (fentry/LSM) | none | none |
| Memory | ~300 B per not-yet-sent connected UDP socket, freed at close (est.) | fixed map, needs sweep, can fill | | +4 B per row (reuses padding) | none |
| ECS contract | unchanged | unchanged | | new field or `direction` value | unchanged |
| Size | ~400 lines + bench | ~450 lines + sweep | | ~100 lines | ~60 lines |

## 5. The options in detail

### A2. Defer in socket storage, promote on `cgroup_skb/egress` (recommended)

**5.A2.1 Mechanism.**

New common type, `#[repr(C)]`, no implicit padding, 48 bytes:

```rust
pub struct UdpPending {
    pub key: FlowKey,     // 24 bytes: tgid, dport, family, proto, daddr
    pub tags: u32,
    pub _pad: u32,
    pub connect_ns: u64,  // becomes FlowVal.first_ns on insert
    pub _rsvd: u64,
}
```

New map `UDP_PENDING: SkStorage<UdpPending>` (aya-ebpf 0.3.0 has `btf_maps::SkStorage`, `aya-ebpf-0.3.0/src/btf_maps/sk_storage.rs`). `NetCtl._pad` becomes `udp_defer: u32` (`crates/trueroot-common/src/net.rs:127-132`), set to 1 by the daemon only after the egress program attached. This works the way `dns_live` gates enforcement (`crates/trueroot-ebpf/src/egress.rs:249`).

Connect path, inside `on_sock_addr`, replacing the #36 branch:

```text
verdict = (tagged ? evaluate(...) : allow)          # evaluation moves above the flow update; result unchanged
if op == CONNECT && proto == UDP && NET_CTL.udp_defer == 1 && verdict allows:
    if unspecified(daddr): count(UDP_CONNECT_UNSPEC)  # counter kept for continuity
    p = bpf_sk_storage_get(UDP_PENDING, ctx->sk, &new, F_CREATE)
    if p: *p = new; count(UDP_CONNECT_DEFERRED)       # overwrite: a re-connect replaces the pending dest
    else: count(UDP_DEFER_FAILED); upsert NET_FLOWS    # today's behaviour, counted
else:
    (#36 skip when defer is off) / upsert NET_FLOWS as today
DNS_SOCK insert                                       # unchanged, still at connect
tagged: emit RawNetConn with the verdict; return 0 on deny   # unchanged
```

A denied UDP connect is never deferred. No packet can follow a denied connect, and `net.rs:94-96` promises "A denied call is still counted".

Egress program `trueroot_udpout`, always returns 1:

```text
if packet's L4 protocol byte is positively TCP (direct packet read, bounds-checked): return 1
sk = skb->sk; if null: return 1
p = bpf_sk_storage_get(UDP_PENDING, sk, NULL, 0); if null: return 1
v = *p
if bpf_sk_storage_delete(UDP_PENDING, sk) != 0: return 1   # another CPU promoted it first
upsert NET_FLOWS[v.key]: count += 1, last_ns = now, tags = v.tags, first_ns = v.connect_ns on insert; FLOW_FULL on failure
count(UDP_CONNECT_PROMOTED)
```

The protocol check is only a filter. It skips on *positive* TCP and sends everything else to the storage lookup. A missed check (an IPv6 extension header, a non-linear header) therefore costs time and never loses a row. The storage lookup is the deciding check, because no TCP socket ever has a `UDP_PENDING` entry.

Delete-then-promote gives at-most-once promotion in all but one case. After the first promotion the entry is gone, so a later skb's delete returns `-ENOENT` (`net/core/bpf_sk_storage.c:33-44, 289-303` at v5.14). The exception: two CPUs both look the entry up before either unlinks it. `bpf_sk_storage_del` then returns 0 to both, because the second unlink is a no-op that still reports success. The row then counts 2 for one connect. This needs two threads sending the socket's very first datagram at the same instant. It is the same class of loss as the documented "plain add" race (`net.rs:94-95`), and I would accept and document it. An exact alternative is a `promoted` word set with an atomic exchange (BPF atomics exist from 5.12), but that depends on the eBPF target emitting them, which has not been checked.

**5.A2.2 Correctness against the constraints.**

- K1: a connected socket that sends makes at least one skb through `ip_finish_output`/`ip6_finish_output`, where the egress hook runs (`net/ipv4/ip_output.c:311-315`, `net/ipv6/ip6_output.c:217` at v5.14). Ten connected sends still count 1, so `net_udp_sendmsg_counted` keeps passing unchanged. The row's `count` now means "connects followed by at least one packet" plus unconnected sends.
- K2: unchanged. The verdict is computed at connect. A denied connect returns `EPERM`, the socket is left unconnected, and a later `send()` gets `EDESTADDRREQ` (`net/ipv4/udp.c:1106-1108` at v5.14). Only the telemetry row moves.
- K3: unchanged. `DNS_SOCK` is still written at connect from the sock_addr cookie. The glibc resolver's connected socket gets its flow row on its first query packet, in the same window in practice.
- K4: see section 8. Every helper used is in the v5.14 `sock_addr_func_proto` and `cg_skb_func_proto`, and `skb->sk` reads as `PTR_TO_SOCK_COMMON_OR_NULL`, which `bpf_sk_storage_get` accepts. No kernel-BTF reads and no `bpf_probe_read_kernel`. The map is a BTF-defined map, as every trueroot map already is.
- tgid at egress: `cgroup_skb` cannot call `bpf_get_current_pid_tgid` on 5.14 (not in `cg_skb_func_proto`, `sk_filter_func_proto` or `bpf_base_func_proto`). Egress can also run outside the sender's context. So the tgid and tags are captured at connect into `UdpPending`. Attribution is then exactly today's.

**5.A2.3 Edge cases.**

| Case | Result | Note |
|---|---|---|
| glibc probe: one socket, `connect(A)`, `connect(AF_UNSPEC)`, `connect(B)`, close | no row; `DEFERRED` +2 | `AF_UNSPEC` returns before the BPF hook (`net/ipv4/af_inet.c:569-570` at v5.14), so the pending entry is simply overwritten by B, then freed at `__sk_destruct` (`net/core/sock.c:1912`) |
| connect then `send()` | one row at first packet | |
| connect, send, later re-connect same dest, send | count 2 | as today: each connect counts once |
| `sendto(addr)` on a connected socket | `sendmsg4` row for addr **and** promotion of the pending dest | the packet goes to addr, not the connected dest. The skb's daddr could be compared with the pending key to avoid this; I'd skip it (rare, and over-counts rather than hides) |
| connected send with cmsg (`IP_PKTINFO`, `UDP_SEGMENT`) | promotion as normal | see side finding 9.1 for the `sendmsg4` part |
| packet dropped by netfilter OUTPUT/POSTROUTING, or route failure in `udp_sendmsg` | **no row** (today: a row) | `ip_finish_output` runs after `NF_INET_POST_ROUTING` (`ip_output.c:417-420`). Arguably more accurate ("nothing left"), but it is a behaviour change, so limitations.md must say it |
| UDP to 0.0.0.0 / `::` | connect and no send: no row (as #36). Connect and send: **a row** (today: none) | open question 3 |
| GSO / UDP_SEGMENT | one invocation per GSO skb | hook is before segmentation (`ip_output.c:302-303` follow the hook) |
| socket created or connected before the daemon starts | recorded at connect if `udp_defer` was 0 then | |
| egress program refused or not attached | `udp_defer` stays 0: today's behaviour, nothing lost | scenario S5 |
| daemon restarts and replaces the egress link | pending entries made under the old link promote under the new one (map is pinned) | brief gap between detach and attach can lose promotions; not counted |
| egress link removed by someone else while `udp_defer` is 1 | connected-UDP rows stop until the daemon re-attaches or clears the flag | a new silent-loss path. The link-pin tamper check (`crates/trueroot/src/daemon.rs:458-512`) must cover this link and clear `udp_defer` when it cannot re-attach |
| storage create fails (memory, `optmem_max`) | today's behaviour, counted `UDP_DEFER_FAILED` | `bpf_sk_storage_charge` checks `sk_omem_alloc` against `sysctl_optmem_max` (`bpf_sk_storage.c:305-317`; default 20480 on 64-bit, `net/core/sock.c:279`) |
| multicast send | hook also in `ip_mc_finish_output` (`ip_output.c:334`) | the first skb deletes the entry, so a later copy finds nothing |
| UDP-Lite, ICMP ping sockets | not deferred (proto is not 17) | unchanged |

**5.A2.4 Kernel availability (all legs).** `cgroup_skb` egress, `sk_storage_get`/`delete` in both program types, `sk_fullsock`, `get_socket_cookie`, direct packet reads for `bpf_capable()` loaders, and per-attach-type static keys are all in upstream v5.14 (section 8). RHEL 9's 5.14 is a backport and is assumed to be a superset: it must be confirmed by loading on the alma9 leg. Attaching `CgroupSkbAttachType::Egress` uses the same aya path as today's ingress program (`crates/trueroot/src/loader.rs:1700-1713`), with link-create flags 0 as the comment there requires for 5.14.

**5.A2.5 Cost.**

Per egress skb, host-wide, all protocols. Estimates, not measured:

- Kernel dispatch, `__cgroup_bpf_run_filter_skb`: the push to the network header, the `data_end` setup, the cb save and restore, and the prog-array run (`kernel/bpf/cgroup.c:987-1024` at v5.14). Paid only if the egress static key was off before trueroot. On v5.14 the key is per attach type (`include/linux/bpf-cgroup.h:27-28`), so today's ingress program does not turn it on. Estimate 10 to 40 ns per skb. **Assumption to check per leg:** systemd units with `IPAddressDeny=`/`IPAccounting=` attach their own egress programs, in which case the key is already on and only the body below is new. Check with `bpftool cgroup tree /sys/fs/cgroup`.
- Body, TCP skb: ctx loads of `data`/`data_end`, a bounds check and two byte loads, with no helper. Estimate 2 to 5 ns.
- Body, UDP skb on a socket with no pending entry: plus a `skb->sk` load and one `sk_storage_get`, which returns after a NULL `sk_bpf_storage` check or a cache-slot miss. Estimate +5 to 10 ns.
- Promotion, once per connected UDP socket that sends: storage delete (refcount atomics, spinlock, `kfree_rcu`) plus one `NET_FLOWS` upsert. Estimate 0.2 to 1 µs, once.

Scale: bulk TCP is mostly GSO skbs, so the invocation rate is far below the wire packet rate. The worst case is small-packet egress: RPC ping-pong, ACK-heavy receivers, small UDP datagrams. At 1 M skb/s on one core and 30 ns all-in, that is about 3 % of that core. At 10 k skb/s (a quiet dev box), about 0.03 %. Precedent: trueroot already runs a host-wide per-packet program on **ingress** (`trueroot_dnsin`). Its fast path makes 2 `bpf_skb_load_bytes` calls per non-UDP packet and 3 per UDP packet (`dns.rs:112-150`), and its cost is still unmeasured (K-EG-3).

Connect path: one `sk_storage_get` with `F_CREATE` per UDP connect, which allocates. Cheaper than a `NET_FLOWS` insert for a new key, about equal on an existing key.

Memory: one `bpf_local_storage` plus one element (about 300 B, estimated from struct sizes, not measured) per connected UDP socket that has not sent yet. It is charged to the socket and freed at socket destruction. A probe socket lives for microseconds.

Verifier: `cgroup_connect4/sendmsg4` verify at 588,622 instructions on alma9, 59 % of the limit (`docs/spikes/k-net.md:132-137`). The new branch sits before the DNS and evaluate code and can multiply paths. Mitigation if needed: put the defer step in a non-inlined BPF-to-BPF subprogram. Re-measure with the method in `docs/spikes/verifier-counts.md`. **This is the most likely implementation snag.**

**5.A2.6 ECS contract.** No field changes. Behaviour changes, all to be written into `docs/limitations.md` and replacing the two UDP bullets at lines 306-318:

1. A UDP connect followed by no packet makes no `net_flow` row.
2. The row appears in the window of the first packet. `event.start` (`first_ns`) is still the connect time.
3. A UDP send dropped before `ip_finish_output` makes no row.
4. With the egress program refused, connects are recorded at connect time, as before.
5. Status gains `net.kernel.udp_connect_deferred`, `udp_connect_promoted` and `udp_defer_failed`, and `hooks_attached` gains `cgroup_skb_egress`. "Probes that never sent" is `deferred - promoted`, minus sockets still pending. It is reported as the two counters, not as a third.

**5.A2.7 Size.** Common (struct, 3 stats, `NetCtl` field, layout test): ~40 lines. eBPF (map, connect branch, egress fn, program def): ~120. Loader (`Attach::CgroupSkb` gains a direction, `NET` entry, `TEST_REJECT_HOOKS`, set `udp_defer`): ~60. Status/CLI/bench classify: ~20. net-client flags: ~50. Scenarios: ~150. Bench `net_storm` workload: ~150. Docs: limitations, k-net K-NET-3, benchmarks row.

### A1. Same, with a cookie-keyed hash map (as sketched in #42)

Works, but it is worse than A2 on every axis:

- Per UDP skb it needs `bpf_get_socket_cookie`, which also assigns a cookie to every socket it touches, plus a jhash lookup.
- Probe sockets close at once and leave stale entries. These need a userspace age sweep like `DNS_SOCK`'s (`crates/trueroot/src/net_flows.rs:117-122`).
- A fixed capacity can fill under a resolution storm. Falling back to today's behaviour is counted, but it still brings the noise back exactly when volume is high.
- The rule against LRU forbids the easy way out.

Pick A1 only if `SK_STORAGE` fails to load on the alma9 leg.

### B. Other places to promote

| Hook | Verdict | Evidence |
|---|---|---|
| `cgroup/sock_ops` | **Not usable**: TCP only. It is dispatched by `tcp_call_bpf`, and every op is a TCP event | `include/net/tcp.h:2261-2283`, `BPF_SOCK_OPS_*` in `include/uapi/linux/bpf.h:5707-5787` (v5.14). Verified that the dispatcher is TCP-side; inferred that no UDP path calls it |
| `sk_msg` | **Not usable**: needs every socket inserted into a sockmap, which changes its proto ops. The sendmsg verdict runs from `tcp_bpf`; UDP sockmap support covers only the receive and redirect side | from memory, not verified against source |
| fentry/fexit `udp_sendmsg`/`udpv6_sendmsg` | **Breaks K4**: needs kernel BTF and tracing attach, and reading the socket from a BTF pointer is the kind of kernel read the net group avoids so that it loads under lockdown=confidentiality (T0). Hooks an internal function | whether PROBE_MEM loads are refused under confidentiality lockdown on 5.14 is **not verified** |
| LSM `socket_sendmsg` (plus fentry twin) | **Breaks K4**: T2/T1 only; ubuntu2404-nolsm has no BPF-LSM. Per-sendmsg, not per-skb, so cheaper. A second mechanism beside A2 is not worth it | `probe.rs:7-17` |
| tracepoint `sock:sock_send_length` | **Not on the floor**: present in v6.3, absent in v6.2 | `include/trace/events/sock.h` at both tags (checked) |
| `cgroup/getsockname4/6` | **Not sufficient**: getaddrinfo calls it after the probe connect, but so do real programs. It marks "probe-like" sockets and is still a guess | attach types listed in `sock_addr_func_proto` (`net/core/filter.c:7159-7160, 7177-7178` at v5.14) |

### C. Mark connect-only UDP rows (userspace contract change, zero per-packet cost)

Use `FlowVal._pad` as `udp_connects: u32`, incremented on UDP connect. It is the same 4 bytes, so the key and value sizes are unchanged. A UDP row where `count == udp_connects` came only from connects. ECS then says so, either with `network.direction: "unknown"` (a valid ECS value) or with a trueroot field such as `trueroot.net.connect_only: true`.

- What C does not do: separate a probe from real connected traffic. Without a per-packet hook the kernel never learns whether a connected socket sent. So the resolver's, timesyncd's and dhclient's real traffic is labelled exactly like apt's probes. `docs/limitations.md:306` already says connected sends run no hook.
- Transport counts still contain `udp`/80. Every consumer must learn the new field.
- Size: ~100 lines plus the ECS schema doc.
- Use: the fallback if K-NET-3 rejects A2. It is honest about the ambiguity and costs nothing per packet.

### D. Suppress a UDP connect row when the same tgid TCP-connects to the same daddr:dport in the window

This can be done in userspace at drain time (`net_flows.rs:96-110` already reads the whole window). It has no kernel cost.

- False negatives (probe rows kept):
  - Every candidate the program did not connect to. getaddrinfo probes all N results and the program connects to one. The apt data suggests this is about half of the apt rows (inferred, section 2).
  - Programs that resolve and never connect (`getent ahosts`, health checks).
  - A probe and its TCP connect that straddle a window boundary.
- False positives (real UDP rows hidden), the reason to reject it:
  - HTTP/3 with TCP fallback, or happy-eyeballs between QUIC and TCP to the same `host:443`.
  - DNS over UDP to a resolver followed by a TCP retry after truncation to the same `resolver:53`.
  - Hiding real UDP egress because TCP went to the same place is a blind spot an attacker can arrange on purpose.
- Size: ~60 lines. Contract unchanged.

## 6. Test plan

TDD order: write S1 first and run it on main. It must fail because a `--times 0` connect to `127.0.0.1` produces a row. That failure is the behaviour under test, not an import or harness error.

net-client additions (`crates/trueroot-vmtest/src/netclient.rs`):

- `--udp-probe <a1>,<a2>,...` mirrors glibc: one socket, `connect` to each address with an `AF_UNSPEC` disconnect between them, and `getsockname`. It sends nothing.
- `--send-last` sends once on the last address.
- `--resolve ... --connected` resolves over a connected socket. Today `--resolve` uses `send_to` (`netclient.rs:205`), so no scenario covers the glibc resolver's connect-then-send pattern.

| Scenario | Legs | Asserts |
|---|---|---|
| **S1** `net_udp_connect_no_send_no_flow` | all | `--udp X --times 0 --connected` for X in `127.0.0.1:P`, `[::1]:P`, `192.0.2.1:P` (TEST-NET-1, via the default route; skipped if the connect fails on a VM without one): no `net_flow` row for (pid, P) after 3 s. Positive controls in the same run: `--udp 127.0.0.1:Q --times 1 --connected`, and the same to `192.0.2.1:Q` (a real-NIC egress path), each give exactly one `udp` row with count 1. `udp_connect_deferred` rose by at least the number of UDP connects made, and `udp_connect_promoted` by at least the number of positive controls |
| **S2** `net_udp_probe_pattern` | all | `--udp-probe A,B --send-last`: rows only for B, count 1; none for A |
| **S3** `net_getaddrinfo_probe_no_flow` | glibc legs (all five Lima legs and nixos) | `/etc/hosts` gets two TEST-NET addresses for `probe.test`. `sh -c 'echo $$; exec getent ahosts probe.test'` must print both (guards the assumption that the files backend returns both). No `udp` row for that pid. This is the real-world #42 reproduction |
| **S4** existing `net_udp_sendmsg_counted` | all | unchanged and must still pass: K1, sum == 1 |
| **S4b** existing `net_udp_connect_unspec_no_flow` | all | `--times 0` part unchanged. Add `--times 1` to `0.0.0.0:P`, expecting one row if open question 3 goes "defer", none if it goes "skip" |
| **S5** `net_udp_defer_off_when_egress_refused` | one leg | `--test-reject-program cgroup_skb_egress`: hook listed as failed, `udp_defer` 0, and a `--times 0` connect **does** give a row (today's behaviour is the fallback) |
| **S6** tagged enforce/audit | T2 legs | Under an enforce rule denying X: `--udp X --times 1 --connected` gives connect `EPERM`, then send `EDESTADDRREQ`, one `egress_match`, and a flow row with count 1 (denied calls are not deferred). Under audit with `--times 0`: the `connect` event is still emitted and there is no flow row |
| **S7** DNS | all | existing `dns_chain_parses_on_every_leg` and `egress_first_connect_no_race` unchanged. Add a `--resolve --connected` variant: the name is learned and there is exactly one row to resolver:53 |

Unit tests:

- `crates/trueroot-common/tests/net_layout.rs`: `UdpPending` size 48 and field offsets; `NetCtl.udp_defer` at offset 4.
- `net_stats` and status: names for the three new counters.
- Bench `classify`: the new stats (`crates/trueroot-vmtest/tests/bench_classify.rs`, which #43 also touched).
- Loader: the `NET` list and `TEST_REJECT_HOOKS` include `cgroup_skb_egress`, and the attach type is `Egress`.

## 7. Measurement plan: K-NET-3, cost of the egress program

Add it to `docs/spikes/k-net.md` beside K-EG-3 and run both together, since the ingress cost is also unmeasured.

1. **Program body, per invocation.** `sysctl -w kernel.bpf_stats_enabled=1`, run the workload, then `bpftool prog show name trueroot_udpout`: `run_time_ns / run_cnt` is the mean body cost. Do the same for `trueroot_dnsin`. On loopback every packet passes both, so the per-program split matters. Report it per leg, at least alma9 (5.14) and fedora (7.2).
2. **End to end, including dispatch.** A new storm workload `net_storm` under `crates/trueroot-vmtest/src/bench/workloads/`, on loopback, with three phases:
   - (a) TCP ping-pong, 200,000 round trips of 1 byte with `TCP_NODELAY` (skb-bound, no GSO);
   - (b) one connected UDP socket, 2,000,000 sends of 64 B to a sink;
   - (c) the same with unconnected `sendto`.

   Metric: wall time per phase. Arms: `off`, `audit`, and an `audit` arm with the egress program refused (open question 4). The audit-minus-refused difference isolates the egress program, including its dispatch. 10 runs per arm, interleaved, as the storms do (`docs/benchmarks.md`).
3. **Context per leg.** Record `bpftool cgroup tree /sys/fs/cgroup` so each row says whether egress dispatch was already on (from systemd) before trueroot.
4. **Fires** (proposed; owner sets the numbers): mean body over 50 ns on any leg, or `net_storm` phase (a) or (b) overhead over 5 % and outside noise. If it fires, A2 does not ship by default and C ships instead.

Limit: loopback in a Lima VM, no real NIC, no RPS. As with K-EG-2, the scenario shows the cost class, not a production figure.

## 8. Verified facts and assumptions

Kernel source references are upstream **v5.14**, fetched from `torvalds/linux` at tag `v5.14` and read directly. Line numbers are from those files.

| Claim | Status | Evidence |
|---|---|---|
| `sock_addr` programs may call `sk_storage_get`/`delete` and `get_socket_cookie` | verified | `net/core/filter.c:7111, 7143-7146` |
| `cgroup_skb` programs may call `sk_storage_get`/`delete`, `sk_fullsock`; via `sk_filter_func_proto` also `skb_load_bytes`, `get_socket_cookie` | verified | `net/core/filter.c:7211-7221, 7192-7197` |
| `cgroup_skb` cannot call `get_current_pid_tgid` on 5.14 | verified | absent from `cg_skb_func_proto`, `sk_filter_func_proto` (`filter.c:7189-7250`) and `bpf_base_func_proto` (`kernel/bpf/helpers.c:1009+`) |
| `__sk_buff.sk` reads as `PTR_TO_SOCK_COMMON_OR_NULL`; `bpf_sock_addr.sk` as `PTR_TO_SOCKET` | verified | `filter.c:7692-7695`, `filter.c:8201-8206` |
| `sk_storage_get` arg 2 accepts `PTR_TO_SOCK_COMMON` and `PTR_TO_SOCKET`; the helper itself rejects non-full sockets | verified | `net/core/bpf_sk_storage.c:354-362`; `kernel/bpf/verifier.c:4723-4732`; `bpf_sk_storage.c:261` |
| `cgroup_skb` direct packet reads (`data`/`data_end`) allowed when `bpf_capable()` | verified | `filter.c:7750-7754` |
| A selftest uses `cgroup_skb/egress` + `bpf_sk_fullsock` + `bpf_sk_storage_get` on 5.14 | verified | `tools/testing/selftests/bpf/progs/test_sock_fields.c:120-190` |
| `sk_storage_delete` returns `-ENOENT` once the entry is gone, but two lookups that both precede the unlink both return 0 | verified (code read) | `net/core/bpf_sk_storage.c:33-44, 289-303` |
| Socket storage is freed at socket destruction; creation is charged against `optmem_max` (20480 on 64-bit) | verified | `net/core/sock.c:1912, 279`; `bpf_sk_storage.c:305-317` |
| The egress hook runs in `ip_finish_output`/`ip6_finish_output`/`ip_mc_finish_output`, after POSTROUTING and before GSO segmentation and fragmentation | verified | `ip_output.c:311-315, 334, 417-420, 296-308`; `ip6_output.c:213-217` |
| Egress dispatch requires `sk == skb->sk` and a full socket; the static key is per attach type | verified | `include/linux/bpf-cgroup.h:240-246, 27-28` |
| `connect(AF_UNSPEC)` on a UDP socket returns before the BPF connect hook | verified | `net/ipv4/af_inet.c:569-570` |
| A UDP connect sets `sk_state = TCP_ESTABLISHED`; `send()` on an unconnected socket gives `EDESTADDRREQ` | verified | `net/ipv4/datagram.c:74`; `net/ipv4/udp.c:1106-1108` |
| `sock_ops` is dispatched from TCP code | verified (dispatcher); inferred (no UDP caller) | `include/net/tcp.h:2261-2283` |
| `sock:sock_send_length` tracepoint is 6.3+ | verified | present at v6.3, absent at v6.2 |
| aya-ebpf 0.3.0 has `SkStorage`; its `get` helpers take a `SockAddrContext` only, so the egress side calls the generated helper directly | verified | `aya-ebpf-0.3.0/src/btf_maps/sk_storage.rs` |
| aya 0.16 attaches `CgroupSkb` egress the same way as ingress | verified (API) | `aya-0.16.0/src/programs/cgroup_skb.rs:51` |
| RHEL 9 5.14 offers everything above | **assumption** | backport is normally a superset; prove by loading on alma9 |
| `SK_STORAGE` map creation needs only object BTF, which every trueroot map already has | **assumption** (inferred) | all maps are `#[btf_map]` (`maps.rs`); confirm by loading |
| Per-skb cost figures in 5.A2.5; ~300 B per pending socket | **estimate** | to be replaced by K-NET-3 |
| systemd already enables egress dispatch on some legs | **assumption** | check `bpftool cgroup tree` per leg |
| glibc reuses one socket with `AF_UNSPEC` between probe candidates | **from memory** of `sysdeps/posix/getaddrinfo.c`; A2 is correct whether or not it does | S2 and S3 cover both shapes |
| musl (the vmtest binary's libc) probes only when a result is IPv6 | **from memory**, not relied on | S3 uses glibc `getent` |
| The apt 14:7 ratio is two probes per TCP connect | **inferred** | dogfood table in #42 |

## 9. Side findings (not in scope; candidates for issues)

1. **A connected UDP send with control messages runs `sendmsg4/6` with an all-zero address.** `udp_sendmsg` clears `connected` when `msg_controllen` is set (`net/ipv4/udp.c:1120-1131` at v5.14). The sendmsg hook then runs with `usin == NULL`, which the cgroup code replaces with a zeroed sockaddr (`kernel/bpf/cgroup.c:1087-1089`). Inferred, not reproduced: trueroot records a `udp` row to `0.0.0.0:0` or `[::]:0`, and a tagged process is evaluated against that. `docs/limitations.md:306-308` ("the `send()` calls that follow run no hook") is incomplete.
2. **`DNS_SOCK` is not refreshed by connected sends.** `last_ns` is set at connect only. A connected resolver socket that keeps querying for more than two flow windows is swept (`net_flows.rs:117-122`), and its later replies count as `dns_no_query`. Inferred, not tested. The A2 egress program could refresh it, but only at the price of a `DNS_SOCK` lookup per UDP-to-53 skb.

## 10. Open questions for the owner

1. Do you accept a host-wide per-skb **egress** program, a new cost class on egress (ingress already has `trueroot_dnsin`)? What thresholds should K-NET-3 use? The proposals in section 7 are placeholders.
2. Tagged processes still emit a per-call `connect` event, which can be an `egress_match`, for each probe. Should allowed or audit-mode UDP connect events also be deferred to the first packet? The verdict would stay at connect, and the record would sit in `UdpPending`, which can hold a `RawNetConn`. Default in this design: no change.
3. UDP connect to `0.0.0.0`/`::` followed by a real send: defer it like any other connect, giving a row (more accurate, a small change to #36), or keep #36's unconditional skip?
4. For the benchmark arm and for S5, use a production kill switch (`net_udp_defer = false`) or extend bench arms to pass `--test-reject-program cgroup_skb_egress`? I lean to the test flag: no new production knob.
