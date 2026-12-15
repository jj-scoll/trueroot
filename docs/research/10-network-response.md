Reader: the owner, as builder of `lineage`. Doc type: research report with a recommended design and kill criteria for network telemetry, egress control, isolation, response actions and a local store. Out of scope: Windows/macOS, fleet console design, Kubernetes, TLS interception, implementation code.

# 10 — Network, response actions and local investigation store

Date: 2026-11-24. Builds on `docs/superpowers/specs/2026-11-24-agent-aware-linux-guard-design.md` (the design), `agent-reports/02-open-source-runtime.md` (report 02) and `agent-reports/03-kernel-primitives.md` (report 03).

**Labels.** [V] = I read it in a primary source (URL or kernel source path given) or measured it on this host (command given). [I] = inferred from verified facts. [guess] = judgement without direct evidence. Kernel source facts come from `torvalds/linux` at `master` as fetched on 2026-11-24 unless a tag is named (e.g. `v5.15`).

**Scope note.** The design lists "network egress control" as a v1 non-goal (§4). This report treats it as later-phase work and says where each piece fits the phases.

## 0. Verdict in one table

| Area | Recommendation | Confidence | Biggest risk |
|---|---|---|---|
| 1. Network telemetry | `cgroup/connect4/6` + `cgroup/sendmsg4/6` on the root cgroup as the **attribution and enforcement point at every tier**, LSM `socket_*` hooks as the richer T2 path, `inet_sock_set_state` for flow close. DNS: passive, from `cgroup_skb` ingress, not uprobes | High on the hooks, medium on in-kernel DNS parsing | Verifier cost of a DNS answer parser |
| 2. Egress by lineage | In-kernel allowlist of (lineage tag × learned IP × port), IPs learned from DNS answers in the kernel (Cilium `toFQDNs` model without the proxy). Audit first. Say plainly that it does not stop deliberate exfiltration through shared CDN IPs | Medium | CDN IP sharing (measured: pypi.org and files.pythonhosted.org share all 4 IPs) |
| 3. Host isolation | A pinned `cgroup_skb` program on the root cgroup plus an LSM deny on raw/packet sockets, with the lease expiry checked **inside the program**. It persists if the agent crashes, ends by itself when the lease runs out, and is not restored after a reboot by default | Medium-high | Forwarded traffic (VMs, bridges) and VPN paths go around a cgroup hook |
| 4. Response | Kill a lineage in-kernel: mark the session "doomed", deny fork/exec in LSM, then `pidfd` + SIGKILL until a BPF task iterator finds no members. Use `cgroup.kill` only when the target really is a cgroup. Freeze is a short, lease-bound hold that kills on expiry. Quarantine = inode deny first, then move | High on kill, medium on freeze | Freezing a lock holder stalls untagged work |
| 5. Local store | SQLite (WAL), one file per day, deleted whole for retention, with a size cap. Parquet export stays outside the binary. Wazuh gets alerts, response actions and coverage, not the firehose | High | Network event volume without aggregation |

## 1. Network telemetry with per-process and lineage attribution

### 1.1 Hook inventory (what each one can see and do)

| Hook | Since | Process context? | Can deny? | Notes |
|---|---|---|---|---|
| `BPF_PROG_TYPE_CGROUP_SKB` (ingress/egress) | 4.10 [V: bcc `docs/kernel-versions.md`] | No on ingress (softirq) [I]. Packet → socket via `bpf_get_socket_cookie`, `bpf_sk_cgroup_id`, `bpf_skb_cgroup_id` [V: `net/core/filter.c` `cg_skb_func_proto`] | Yes. Ingress: return != 1 → `-EPERM`. Egress: a drop value [V: comment on `__cgroup_bpf_run_filter_skb`, `kernel/bpf/cgroup.c`] | Per packet. Right place for DNS answers and isolation, wrong place for "who connected" |
| `BPF_CGROUP_INET4/6_CONNECT` (`cgroup_sock_addr`) | 4.17 [V: enum present in `include/uapi/linux/bpf.h` at `v4.17`, absent at `v4.16`] | Yes (`connect()` caller) [I] | Yes: return != 1 → `-EPERM` [V: comment on `__cgroup_bpf_run_filter_sock_addr`]. Can also rewrite the destination [I: Cilium/Calico use this; not re-read] | **No BPF-LSM needed.** `bpf_get_current_pid_tgid` callable here since at least `v5.15` [V: `sock_addr_func_proto` in `v5.15/net/core/filter.c`; via `cgroup_current_func_proto` in `v6.1`/`v6.6`] |
| `BPF_CGROUP_UDP4/6_SENDMSG` | 4.18 [V: enum at `v4.18`, absent at `v4.17`] | Yes [I] | Yes [I: same filter path] | Unconnected UDP (classic DNS clients). Runs only when the send names an address [I] |
| `BPF_CGROUP_UDP4/6_RECVMSG` | ≤5.2 [V: present at `v5.2`; `v5.1` lacks it] | Yes | Rewrite only [I] | Useful only with destination rewriting |
| LSM `socket_connect(sock, address, addrlen)` | BPF-LSM 5.7 [V: bcc doc] | Yes | Yes | [V: `include/linux/lsm_hook_defs.h`]. Task storage works directly. T2 only |
| LSM `socket_sendmsg`, `socket_bind`, `socket_listen`, `socket_accept`, `socket_create`, `socket_post_create` | 5.7 | Yes | Yes | All defined [V: `lsm_hook_defs.h`]. `socket_accept(sock, newsock)` runs before the peer is known [I from the signature]. `socket_create` is the hook that denies `AF_PACKET`/`SOCK_RAW` (§3) |
| `BPF_LSM_CGROUP` (per-cgroup LSM) | 6.0 [V: enum at `v6.0`, absent at `v5.19`] | Yes | Yes | Not needed: lineage is not a cgroup |
| Tracepoint `sock:inet_sock_set_state` | 4.16 [V: `include/trace/events/sock.h` at `v4.16`, absent at `v4.15`] | Often not (passive open, close from softirq) [I] | No | Best single source for flow lifecycle (SYN_SENT→ESTABLISHED→CLOSE). Attribute through a socket-keyed map filled by the connect/accept hooks |
| fentry/fexit (e.g. `inet_csk_accept`) | 5.5 [V: bcc doc] | Yes | No | Gives accepted-peer attribution, but the kernel function signature changes between versions [I], so it carries a CO-RE maintenance cost |
| Ring buffer map | 5.8 [V: bcc doc] | — | — | Already in the design |

**Key finding [V+I].** The `cgroup_sock_addr` hooks give **connect attribution and enforcement on kernels without BPF-LSM active** (T1/T0 in the design, i.e. Ubuntu 22.04/24.04 before the `lsm=` edit). On kernels before `task_storage_get` reached the base helper set (it is in `bpf_base_func_proto` on `master` [V: `kernel/bpf/helpers.c`] and absent from `v6.6/kernel/bpf/helpers.c` [V]; I did not pin the exact version), these programs cannot read the LSM's task storage. They must read a **tgid-keyed hash map**. Fork/exec/exit tracepoints keep that map in sync, which also works at T0 [I].

### 1.2 DNS capture options

| Option | Attribution | Misses | Cost/risk |
|---|---|---|---|
| A. uprobe on libc `getaddrinfo` (uretprobe reads the result list) | Exact process | Go binaries with the pure-Go resolver (the default preference on Unix [V: https://pkg.go.dev/net, "Name Resolution"]), DoH/DoT, anything not using libc | **NixOS-specific pain [I]:** uprobes attach per file, and a NixOS box has many glibc copies in `/nix/store`. Each needs its own attach and must be re-attached as generations change |
| B. Parse DNS answers in `cgroup_skb` ingress (UDP/TCP 53) | The receiving socket via socket cookie → process | DoH/DoT. With `nss-resolve`, the client talks to `systemd-resolved` over the `/run/systemd/resolve/io.systemd.Resolve` AF_UNIX socket [V: https://www.freedesktop.org/software/systemd/man/latest/nss-resolve.html], so the DNS packets arrive at resolved and not at the client. On Fedora-style hosts (`hosts: … resolve …`) attribution then falls back to "host-wide" | Verifier work: label compression and CNAME chains need bounded loops (5.3 [V: bcc doc]). The parser runs **before** the socket gets the packet, so a learned IP is in the map before the application can connect [I]. This is what makes §2 race-free |
| C. `resolvectl monitor` (systemd ≥ 252) | None: documented fields are the lookup key and RRs, with no client identity [V: https://www.freedesktop.org/software/systemd/man/latest/resolvectl.html] | Non-resolved hosts | A userspace stream. Good for telemetry enrichment, useless for in-kernel decisions. `show-cache` (≥ 254) [V] can pre-warm the map at agent start |
| D. Redirect the tagged lineage's DNS to an agent-owned resolver (`connect4`/`sendmsg4` rewrite) | Exact | DoH | **Puts userspace on the data path.** If the agent dies, the tagged lineage loses DNS. That conflicts with the spirit of P1, although only tagged lineages are affected [I] |

**Recommendation.** B for both telemetry and enforcement, C as enrichment where resolved is present, and no uprobes in v1. Connect events carry "name(s) last seen answering for this IP", with an attribution grade of `own-socket` or `host-wide`. Report the grade in every event (P4).

### 1.3 Measured volume on this host (sets the telemetry budget)

All [V], measured 2026-11-24 on the owner's desktop (kernel 7.3.5, NixOS) over an uptime of 18,878 s (5.2 h):

- `/proc/stat` `processes` = 5,114,972 → **≈271 task creations/s** on average. This counter includes threads [I], so execs are a smaller, unmeasured fraction [guess: 5–20 %].
- `/proc/net/snmp` Tcp `ActiveOpens` 286,389 → **≈15.2 outbound TCP connects/s**; `PassiveOpens` 155,678 → ≈8.2/s. Much of this is likely loopback [guess]. Host network namespace only.
- Udp `OutDatagrams` 753,734 (≈40/s); `InDatagrams` 31,175,318 (≈1,651/s). **Per-datagram hooks or events are off the table** [I].
- Extrapolated: ≈1.3 M TCP connects/day raw [I: rate × 86,400; a 5 h window is not a day].

### 1.4 Recommended telemetry design

1. A root-cgroup `connect4/6` + `sendmsg4/6` program (all tiers) keyed by tgid → lineage. It emits **one event per (process, dst, port, proto) per window** (e.g. 60 s), counted in a per-CPU LRU map, not one per call [I]. Tagged lineages emit every connect without aggregation (they are rare and they matter).
2. At T2, LSM `socket_connect`/`socket_bind`/`socket_listen` as well, for deny reasons and listener inventory ("an agent session opened a listening port" is a strong detection [guess]).
3. `inet_sock_set_state` for flow close plus bytes, joined by socket pointer/cookie.
4. Passive DNS per §1.2 B.
5. **Kernel minimum:** 4.18 for full connect/sendmsg attribution; 5.8 in practice because of the ring buffer; 5.14 stays the design's enforcement floor. All of these fit [V for each version above].

**Kill criteria (telemetry).**
- K-NET-1: on the owner's desktop for 7 days, if aggregated network events exceed **50 rows/s sustained** or the agent spends more than **1 % of a core** on network decode, aggregate harder (per 5 min) or drop untagged UDP entirely.
- K-NET-2: if the BPF DNS answer parser cannot pass the verifier on 5.14 while handling CNAME chains of ≥ 8 records and ≥ 16 answers, drop to "host-wide learning from userspace" (option C plus resolved socket parsing). Egress enforcement in §2 then stays **audit-only**.

## 2. Egress control by lineage

### 2.1 Mechanism options

| Option | Data path | P1 fit | Verdict |
|---|---|---|---|
| NFQUEUE to a userspace verdict daemon (OpenSnitch, Portmaster) | **Every new connection waits on userspace.** OpenSnitch queues new connections *and DNS responses* (`--sport 53 -j NFQUEUE … --queue-bypass`) to keep its domain cache [V: `daemon/firewall/iptables/rules.go`, github.com/evilsocket/opensnitch]. Portmaster "integrates into network stack using nfqueue on Linux" [V: github.com/safing/portmaster README] | Fails "no verdict waits on userspace" | Reject the architecture, keep the UX lessons |
| Userspace HTTP/SNI proxy for tagged lineages (redirect via `connect4`) | Userspace on the path for tagged lineages only | Partial: fail-closed for those lineages if the agent dies | The only option that checks SNI/Host, so it is the only one that beats CDN sharing. Phase-later, opt-in "strict" mode |
| **In-kernel allowlist: `connect4/6` + `sendmsg4/6` look up (lineage tag, dst IP, port) in maps; IPs learned from DNS answers in-kernel (§1.2 B)** | Map lookups only | Fits | **Recommended** |
| Static CIDR lists per registry | Map lookups | Fits | Reject: CIDRs of Cloudflare/Fastly cover every tenant [I] |

### 2.2 Mapping domains to IPs safely (rules, with prior art)

Cilium's `toFQDNs` is the closest prior art. It collects IPs "from all DNS responses seen by Cilium on the node", inserts them as CIDR-style rules, respects DNS TTLs, caps IPs per FQDN per endpoint (default 50, oldest expired first), and does not expire IPs used by live connections. It needs DNS to flow through an in-agent DNS proxy, so "DNS requests targeted by policies depend on the availability of the Cilium agent pod" [V: `Documentation/security/policy/layer3.rst` in github.com/cilium/cilium, `main`]. In-kernel learning keeps the semantics and drops the proxy.

Rules:
1. Learn from answers the kernel saw, never from the agent's own lookups. A CDN gives different answers to different resolvers and moments [I].
2. TTL respected, with a floor (e.g. 60 s) and a ceiling (e.g. 1 h). Live flows survive expiry (Cilium does the same [V]).
3. Cap entries per name (50, after Cilium [V]). LRU map so a flood cannot exhaust memory. A flood evicts *allowed* entries, which **fails closed for tagged lineages only** [I]. Count evictions in `coverage` events (P3).
4. Bind the learned IP to the lineage that received the answer when attribution is `own-socket`. Under `host-wide` attribution (nss-resolve), accept any answer for an allowlisted name [I].
5. Follow CNAME chains: `registry.npmjs.org` → CDN name → A records. The allowlist is matched on the *queried* name [I].
6. A connect to an IP never learned from DNS (hard-coded C2 IP, DoH-resolved name) is **denied** for the restricted lineage. This is the property that actually helps [I].
7. **Honest limit.** IP-level allowlisting cannot tell tenants of a shared CDN IP apart. Measured on this host [V: `getent ahostsv4`, 2026-11-24]: `pypi.org` and `files.pythonhosted.org` resolve to the **same four** 151.101.x.223 addresses. `static.crates.io` and `index.crates.io` share 151.101.x.137. `registry.npmjs.org` resolves to twelve 104.16.x.34 addresses (Cloudflare range [I]). An attacker who can host on the same CDN, or front through it, gets through [guess on how practical this is per CDN today]. The docs must say: "stops naive exfiltration and non-CDN C2; does not stop a determined attacker who uses the registry's CDN."

### 2.3 Prior art and exact licences

| Project | Licence | Mechanism | Source |
|---|---|---|---|
| OpenSnitch v1.8.0 (2025-12-15) | **GPL-3.0** (LICENSE file is GPLv3 text; "-only" vs "-or-later" not stated in the file header I read) | NFQUEUE (iptables/nftables) with optional `--queue-bypass`; eBPF for process attribution (has `ebpf_prog/`) | [V: LICENSE, `rules.go`, GitHub releases API] |
| Portmaster v2.2.9 (2026-11-11) | **GPL-3.0** (LICENSE is GPLv3 text) | nfqueue; eBPF + `/proc` for attribution; reroutes "astray" DNS to itself; resolves via DoT/DoH | [V: README, LICENSE, releases API] |
| Little Snitch for Linux | eBPF program and web UI **GPL-2.0**. Daemon **proprietary, free to use and redistribute** | eBPF; kernel ≥ 6.12 with BTF; "built for privacy, not security"; tables can overflow under heavy traffic | [V: https://obdev.at/products/littlesnitch-linux/index.html] |
| Tetragon v1.8.0 (2026-10-30) | Repo **Apache-2.0** (GitHub SPDX). The licence of the BPF sources was not checked | Override return value plus Signal/SIGKILL; "SIGKILL … does not always stop the operation". Its enforcement page has no FQDN egress feature | [V: https://tetragon.io/docs/concepts/enforcement/, GitHub API] |
| Cilium `toFQDNs` | Apache-2.0 [I: Cilium project licence, not re-read today] | DNS proxy + CIDR rules, TTL, 50-IP cap | [V: layer3.rst] |
| systemd `IPAddressAllow=`/`IPAddressDeny=` | LGPL-2.1+ [I] | Per-unit cgroup eBPF IP filters. Allow then deny then grant. Doc warns against relying on it alone where eBPF cgroup support is missing | [V: https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html] |

**Licence hygiene for `lineage` (MIT userspace).** Read the GPL-3.0 and GPL-2.0 code for design only, never copy it into MIT userspace. Copying GPL-2.0 BPF code (Little Snitch, Elastic's Dual BSD/GPLv2 programs) into the eBPF programs would make the affected programs effectively GPL-2.0, losing the MIT half of `Dual MIT/GPL`. Copying the Dual BSD/GPLv2 code would not [I]. Keep GPL-3.0 code out entirely [I: not legal advice].

### 2.4 Recommendation and phasing

- Phase 2 (with the firewalls): telemetry only (§1.4).
- Phase 3: an egress policy per tag. Default profile `PKG_INSTALL` → {registries for the active package manager, port 443} ∪ {loopback}. `AGENT` → audit only (agents legitimately fetch the web [I]). Ships in `audit`, then `plan` replay (P5).
- Phase 4+: opt-in strict SNI proxy for `PKG_INSTALL` only.
- **Important wrinkle [I]:** `PKG_INSTALL` tags the lifecycle *scripts*, not `npm`/`pip` itself (design §7), so the registry downloads made by the package manager are not restricted. That is the right split: scripts that phone home are the attack. Scripts that legitimately download binaries (e.g. `esbuild`, `sharp`, Electron postinstall fetching from GitHub releases) will hit the deny. Those are the K3-style audit's main output.

**Kill criteria (egress).**
- K-EG-1: in a 7-day audit, if more than **10 % of `PKG_INSTALL` sessions** would hit a deny that a human labels legitimate, after adding GitHub release hosts, keep egress audit-only.
- K-EG-2: if the first-connect race shows up at all (connect denied for an IP that the same socket's DNS answer carried), the in-kernel learning is broken. Fall back to audit.
- K-EG-3: if DNS-learning map churn costs more than 0.5 % CPU on the desktop, restrict learning to allowlisted names only (parse, match name, insert only on match).

## 3. Host network isolation as a response action

### 3.1 Prior art

- **Elastic Defend (Linux):** two eBPF programs. A kprobe on `tcp_v4_connect` "adds destination IP to allowlist if the PID has been marked as allowed", and a TC filter on interfaces "filters packets based on allowed IPs" [V: https://github.com/elastic/ebpf/blob/main/docs/hostisolation.md]. eBPF code is Dual BSD/GPLv2, userspace Elastic-2.0 [V: repo README]. The TC filter is per interface, so new interfaces (VPN, Wi-Fi reconnect) need re-attach [I].
- **Microsoft Defender for Endpoint (Linux):** isolation "disconnects the compromised device from the network while retaining connectivity to the Defender for Endpoint service". Full-tunnel VPNs can cut the service channel. "Exclusion is not supported for Linux isolation" [V: Microsoft Tech Community post, 2023-01-30, updated 2023-08-06]. No mechanism published.

### 3.2 Mechanism options

| Option | Survives agent crash | Survives `nft flush ruleset` | Covers forwarded/VM traffic | Covers AF_PACKET | Can scope "allowed" to the forwarder's sockets |
|---|---|---|---|---|---|
| nftables table | Yes | **No** | Yes (forward hook) | No [I] | Partly (`socket cgroupv2` match [I]) |
| Pinned `cgroup_skb` on the root cgroup | Yes (pinned link) [I, K1 in design tests the same] | Yes | **No** [I] | No [I] | **Yes**: `bpf_sk_cgroup_id`/`bpf_skb_cgroup_id` are callable in `cgroup_skb` [V: `cg_skb_func_proto`] |
| TC/tcx on each interface (Elastic) | Yes | Yes | Yes | Mostly [I; `PACKET_QDISC_BYPASS` may skip it, guess] | Only by IP/PID side table |

**NixOS fact that rules out nftables-only [V: `nixos/modules/services/networking/nftables.nix`, nixos-unstable].** `networking.nftables.flushRuleset` defaults to true when `stateVersion` < 23.11 or when `ruleset`/`rulesetFile` is set. The unit then runs `flush ruleset` on every start/reload, so a `nixos-rebuild switch` would silently end an nftables-based isolation [I]. Nftables semantics are otherwise right for isolation: "drops take immediate effect", and an accept in one base chain "isn't necessarily final" [V: https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains], so the drop wins over other firewalls.

### 3.3 Fail-open vs fail-closed, for isolation specifically

Isolation is the one place where **fail-static (stay closed) is correct**, with a bound:

- An operator or rule chose isolation because the host looked compromised. If the agent's death ended isolation, killing the agent would become the attacker's escape hatch [I]. The design's general watchdog (unpin enforcement links after missing heartbeats → open) **must not touch the isolation link**.
- The bound is a **lease checked inside the program**: `if bpf_ktime_get_boot_ns() > isolation_until → pass`. Boot time includes suspend [I], so a laptop shut overnight does not wake up still isolated forever. No userspace timer and no BPF timer are needed [I]. Default lease 4 h for desktops (operator-set; [guess] on the right number), renewable only by the agent.
- **Reboot releases isolation by default.** Pinned bpffs objects do not survive reboot [I]. The agent re-applies it at boot only if `persist_across_reboot = true` *and* the lease's wall-clock end is still in the future. Reason: a host that cannot boot into a working agent must not boot into a black hole (P1 boot-loop spirit) [I].
- **Break-glass:** the local console is unaffected (isolation touches only AF_INET/AF_INET6). Loopback stays open. `lineage isolate --release` as root, and a plain `bpftool link detach` / removing the pin as documented last resort.

### 3.4 What "keeps the management channel" means concretely

Allowed while isolated (everything else dropped both ways, existing flows included):
1. Loopback.
2. Sockets owned by the **forwarder's cgroup** (e.g. `wazuh-agent.service`, or `lineage.service` itself) to manager IP:port pairs **pinned at isolation time**: 1514/1515 for Wazuh 4.x [I], 1517/TCP HTTPS for Wazuh 5.0 [I via report 02, S33]. Pinning the IPs avoids needing DNS while isolated.
3. DHCP and IPv6 neighbour discovery. DHCP clients commonly use packet sockets that never hit the cgroup hook [I]. ICMPv6 types 133–137 must be allowed or IPv6 breaks [I].
4. Optional DNS to the configured resolver for the forwarder's cgroup only, if the manager address is a name.

Also during isolation, LSM `socket_create` denies `AF_PACKET` and `SOCK_RAW` to every process except an allowlist (the DHCP client) at T2. This closes the raw-socket bypass [I]. At T1/T0 the gap remains, and it is reported in `coverage`.

**Known gaps to report, not hide:** VM/bridge forwarded traffic (libvirt, Docker bridge to the outside) is not covered by a cgroup hook [I]. Add an nftables `forward` drop as best-effort secondary and re-assert it on nft change events. Kernel-originated tunnels (WireGuard) need the manager's *inner* address allowed [guess, test].

**Kill criteria (isolation).**
- K-ISO-1: isolate, `kill -9` the agent, wait past the watchdog. The manager channel must still work and `curl https://example.com` must still fail. Then wait for lease expiry: connectivity must return with no userspace running.
- K-ISO-2: run `nixos-rebuild switch` (flushRuleset=true host), a Wi-Fi reconnect, VPN up/down and suspend/resume while isolated. Isolation must hold across all of them and the lease must count suspend time.
- K-ISO-3: start a libvirt VM and a Docker container with bridge networking during isolation. If the VM still reaches the internet and the nftables secondary cannot be kept asserted reliably, add tcx on physical interfaces (6.6+ [I]) and accept per-interface re-attach.
- Kill the whole feature if K-ISO-1 cannot be made to pass. An isolation that dies with the agent is worse than none, because it reports a containment that isn't there (anti-goal "silently runs with less coverage").

## 4. Response actions

### 4.1 Kill a whole process tree (lineage) reliably

Verified primitives:
- `cgroup.kill` (5.14 [V: present in `cgroup-v2.rst` at `v5.14`, absent at `v5.13`]): SIGKILLs the whole cgroup subtree, "will deal with concurrent forks appropriately and is protected against migrations"; fails `EOPNOTSUPP` in threaded cgroups [V: `Documentation/admin-guide/cgroup-v2.rst`].
- `pidfd_send_signal` (5.1) exists because PID-based signals race with PID reuse [V: man7 `pidfd_send_signal(2)`]. `pidfd_open` (5.3) [V: man7 `pidfd_open(2)`].
- `bpf_send_signal` (5.3) signals the *current* task [V: bcc doc; `kernel/trace/bpf_trace.c`]. LSM programs fall back to `tracing_prog_func_proto` [V: `kernel/bpf/bpf_lsm.c`], so they can call it [I]. A `bpf_send_signal_task` kfunc for arbitrary tasks exists on `master` [V: `bpf_trace.c`]; I did not verify the version it landed in.
- LSM `task_alloc` is a BPF-LSM-attachable hook [V: listed in `bpf_lsm.c`]. Returning an error aborts the fork [I].

**The problem with `cgroup.kill` for `lineage`:** lineage ≠ cgroup. An agent session started from a terminal lives in the user's terminal scope. A same-user process can move itself anywhere inside the user's **delegated** subtree, because a migration needs write access to the common ancestor's `cgroup.procs` [V: `cgroup-v2.rst`, "Delegation Containment"]. A per-session cgroup created inside the user's delegation is escapable by the session itself [I].

**Recommended algorithm (T2):**
1. Set `doomed[session_id] = 1` in a BPF map.
2. LSM `task_alloc` denies fork/clone and `bprm_check_security` denies exec for doomed tasks. From then on the member set can only shrink, which closes the fork race [I].
3. LSM `task_kill` denies signals *between* members of a doomed or frozen session (stops a member from `SIGCONT`ing a sibling) [I].
4. Enumerate members with a BPF task iterator (5.8 [V: bcc doc]), the authoritative list, because the ring buffer can drop. For each member: `pidfd_open` → re-check the start time against the iterator record (closes the PID-reuse window between iterate and open) [I] → `pidfd_send_signal(SIGKILL)`.
5. Repeat until the iterator returns zero members, or until N rounds have passed. Report members stuck in `D` state (SIGKILL does not interrupt uninterruptible sleep [I]) as `kill_pending`, never as success (P3).
6. Orphans re-parented to init/subreapers keep `ORPHAN_OF` and the session id, so they are included [I from the design's inheritance rule].

**At T1/T0** (no LSM fork deny): use stop-the-world for the lineage. SIGSTOP every member via pidfd, re-iterate until stable, then SIGKILL all. This is weaker: a fast forker can win for a few rounds [I]. Bound it at 10 rounds and report `partial`.

**Use `cgroup.kill` when the target is a real cgroup:** a systemd service/scope or a container, e.g. "kill this unit".

### 4.2 Freeze for investigation

- `cgroup.freeze` (5.2 [V: in `cgroup-v2.rst` at `v5.2`, absent at `v5.1`]). Frozen processes "can be killed by a fatal signal", and a process can enter or leave a frozen cgroup "if freezing of the cgroup races with fork()" [V: `cgroup-v2.rst`]. Same lineage ≠ cgroup problem.
- For lineages: deny fork (as in 4.1), SIGSTOP via pidfd, and block `SIGCONT` from anyone but the agent through LSM `task_kill` [I].
- **P1 hazard:** a frozen process can hold something untagged work needs: the dpkg/apt lock, a `.git/index.lock`, a FUSE server, a file lease. That stalls *other* programs, though never the kernel [I]. Rules:
  - never freeze PID 1, the agent, session/display services, or any untagged lineage without `--force`;
  - freeze is a **lease** (default 10 min [guess]) whose expiry action is **kill**, not thaw. A thaw would release suspected malware, and an indefinite freeze is a hang by another name [opinion, loosely held];
  - during the hold, capture `/proc/<pid>/{maps,status,cmdline,environ,fd}` and optionally memory (`/proc/<pid>/mem` reads by the root agent), then let the lease run out or kill early.

### 4.3 File quarantine

Order matters:
1. **Deny first:** add the inode (dev, ino, generation) to the BPF-LSM deny map for `file_open`/`mmap_file`/`bprm_check_security`. Effective immediately, and it covers hard-link names of the same inode [I].
2. Kill or freeze processes holding it (task-file iterator 5.8 [I] or `/proc/*/fd` scan). Open fds survive rename/unlink [I].
3. `open(O_PATH|O_NOFOLLOW)` + `fstat`. Record path, mode, uid/gid, xattrs, mtime, SHA-256, nlink and the lineage that wrote it (from the store).
4. Move into `/var/lib/lineage/quarantine/<sha256>` (root 0700, file 0000). Use `rename` on the same filesystem. Across filesystems: copy, fsync, unlink, then **move the deny entry to the new inode**.
5. Write a manifest row. **Restore** reverses the steps: refuse if the original path now exists unless `--force`, restore metadata, drop the deny entry.

Refuse to move (deny-only) for read-only or managed trees: `/nix/store` (read-only, and moving a store path breaks the system [I]), dpkg/rpm-owned files (verify with the package DB first), immutable (`chattr +i`) files and overlayfs lower layers [I].

### 4.4 Undo and rollback

| Action | Undo |
|---|---|
| Kill | None |
| Freeze | Thaw (operator only; lease expiry kills) |
| Quarantine | `restore <id>` from the manifest |
| Isolation | `release`, or lease expiry |
| Egress/credential deny | Policy change, effective at next decision |
| Changes a malicious session made to files | **No general rollback without snapshots** |

Recommendation: a **change ledger**. Every create/write-close/rename/unlink by a tagged lineage is already in scope for G4 telemetry. `lineage changes <session>` lists them and shows `git status` for touched repos [I]. Optional opt-in snapshot integration where the filesystem supports it: take a btrfs/snapper or ZFS snapshot of `$HOME` at `AGENT` session start; it is cheap because it is copy-on-write [I]. No copy-before-write in the kernel path, because that would make a verdict wait on I/O (P1) [I].

**Kill criteria (response).**
- K-RESP-1: a fork-bomb lineage (`:(){ :|:& };:` inside a tagged session) must be fully dead within 2 s at T2 with zero survivors across 100 runs. Any survivor means the `task_alloc` deny is not doing what step 2 claims; fix it before shipping kill.
- K-RESP-2: freeze an `AGENT` session that is running `sudo apt install`. Measure what untagged work stalls. If the desktop session is affected, restrict freeze to sessions with no lock-holding children, or drop freeze.
- K-RESP-3: quarantine and restore 1,000 random files across ext4/btrfs/tmpfs/overlayfs. Restored metadata must match byte-for-byte, with no deny entries leaked.

## 5. Local investigation store

### 5.1 What a single-host EDR needs

- **Process entities**, not PIDs. Entity id = (boot_id, pid, start_time). Fields: parent entity, lineage tags, session, exe (dev, inode, path), argv, cwd, uid/euid, start/end, exit code.
- **Events** keyed to an entity: exec, file (scoped to object classes and tagged lineages, not every open), net flow (aggregated, §1.4), DNS answer, deny/alert (rule id, reason; P4), response action (who, what, result, undo id), coverage/health.
- **Queries:** the tree around an event (ancestors and descendants with their events), session timeline, "who talked to X", "what did session S change", `plan` replay over N days (P5).
- **Retention:** 30 days hot by default with a hard size cap. It must never fill the disk, since a full root filesystem can hang a desktop [I].

### 5.2 Size and speed (synthetic benchmark, measured)

[V] Script `store_size.py` (in the session scratchpad, not kept): 1,000,000 synthetic connect-like rows, 14 integer columns, strings dictionary-encoded, skewed distributions. Python 3.13 sqlite3 (SQLite 3.54.0) and DuckDB 1.5.5, on this host:

| Format | Bytes/row | Notes |
|---|---|---|
| SQLite, WAL, indexes on `ts` and `(proc_eid, ts)` | **95.5** | Insert ≈87,600 rows/s in 1,000-row transactions |
| DuckDB native | **24.1** | |
| Parquet, zstd (written by DuckDB) | **11.2** | |

Caveats: synthetic integers compress better than real data. Exec rows with argv and paths will be several times larger [guess: 300–600 B/row in SQLite]. **Derived [I]:** at the measured ≈15 TCP connects/s unaggregated, SQLite would grow by ≈124 MB/day for connects alone. Aggregated per (process, dst, port, minute), plus every tagged-lineage event, should land around 10–40 MB/day [guess]. That gives 0.3–1.5 GB for 30 days.

### 5.3 Options

| Option | For | Against |
|---|---|---|
| **SQLite (rusqlite, bundled)** | "Less than 900KiB" library with all features [V: https://www.sqlite.org/about.html]. Stable, cross-platform file format [V: same]. WAL gives concurrent readers (CLI queries) while the agent writes [I]. Static musl build is routine [I] | ≈4× larger than DuckDB and ≈8× larger than Parquet on this benchmark [V]. Analytic scans are slower [I] |
| DuckDB embedded | Columnar, ≈4× smaller [V benchmark]. Great for `plan` replay scans | Single read-write process per file; multi-process writes need its remote protocol [V: https://duckdb.org/docs/2.0/connect/concurrency.html]. The NixOS DuckDB 2.0.1 CLI binary here is **77 MB** [V: `stat`]. Embedding a C++ engine works against "one small static binary" [I] |
| Parquet segments (Rust `parquet` crate) | Smallest [V]. Readable by DuckDB/Polars/pandas off-host | Immutable files: needs a hot buffer plus segment rollover, and no point lookups without an index [I] |
| ECS JSON lines only (design P6 sink) | Already required, grep-able, shippable | Not a query engine. 5–10× larger than SQLite [guess] |

**Recommendation.** SQLite, WAL mode, **one database file per UTC day** (`events-2026-11-24.db`). Retention means deleting whole files, so no `DELETE` and no `VACUUM` [I]. A size cap evicts the oldest day first. One writer thread behind a bounded channel. Under backpressure it drops untagged telemetry first, never alerts or response records, and counts the drops in `coverage` events (P3). A `lineage export --parquet --since 7d` path ships later, written by the Rust `parquet` crate. Users who want columnar analysis run their own DuckDB on the export. The ECS JSON-lines sink stays as the forwarding interface (P6).

### 5.4 What Wazuh can hold instead

- The Wazuh agent's client buffer defaults to **500 events/s with a 5,000-event queue**. When it is full, "all newly arriving events will be dropped until free space opens up in the buffer" [V: https://documentation.wazuh.com/current/user-manual/agent/agent-management/antiflooding.html; ranges: queue 1–100,000, EPS 1–1,000 [V: client-buffer reference]]. The measured ≈271 task creations/s plus network events exceed that at peaks [I]. **Forward alerts, denies, response actions, coverage and hourly summaries, not raw telemetry.**
- On the indexer, retention is an ISM policy. Wazuh's example deletes `wazuh-alerts-*` at 90 days, and the page names no default [V: Wazuh index lifecycle management doc]. Wazuh can therefore be the **fleet-wide, longer-retention alert record**. The local SQLite store stays the **deep per-host timeline** that an analyst queries (via SSH/SSM, or a later "pull timeline for session S" action).
- Wazuh 5.0 is still pre-release as of report 02 (rc2, 2026-10-30), with a new HTTPS transport and local queueing [I via report 02]. Re-check the EPS limits against 5.0 once it ships.

**Kill criteria (store).**
- K-STORE-1: 14 days on the owner's desktop. If the store exceeds **100 MB/day** or the writer uses more than **1 % of a core** at p95, aggregate harder before changing engines.
- K-STORE-2: at 30 days of data, if "tree + events for one event id" exceeds **300 ms p95** or a 7-day `plan` replay exceeds **60 s**, move flow and file tables to daily Parquet segments, keeping process entities in SQLite.
- K-STORE-3: if the rusqlite-bundled static musl build adds more than 3 MB to the binary, look again [guess that it won't].

## 6. Cross-cutting consequences for the design doc

1. **The tiers widen [I].** Network enforcement (egress, isolation scoping) works at T1/T0 through `cgroup_sock_addr`/`cgroup_skb` with a tgid-keyed lineage map fed by tracepoints. The design's "T1/T0 = detect-only" becomes "detect-only for files and exec; network enforcement available". The `coverage` event has to say which.
2. **The P2 failure table gains rows:** isolation and agent crash (stays isolated until the lease ends), isolation and reboot (released unless persisted), DNS-learning map overflow (tagged lineages fail closed, counted), store disk-full (drop telemetry, keep alerts, never block).
3. **Self-protection list grows:** deny tagged lineages writes to any `cgroup.procs`/`cgroup.freeze`/`cgroup.kill` (cgroupfs control files). Deny `bpf()` link detach of the isolation link. Already implied by the `bpf` hook in §5 of the design; make it explicit [I].

## 7. Blockers and open questions

- **No live kernel test yet.** Every hook-behaviour claim marked [I] (fork deny via `task_alloc`, DHCP via packet sockets, cgroup_skb not seeing forwarded traffic, the boot-time lease clock) needs the K-tests above in the VM matrix before it can be relied on.
- **Exact landing versions not pinned:** `task_storage_get` in `bpf_base_func_proto` (after 6.6, present on master) and the `bpf_send_signal_task` kfunc. They decide whether cgroup programs can read LSM task storage directly or need the tgid mirror on RHEL 9 (5.14) / Debian 12 (6.1). Current answer: build the tgid mirror, since it is needed at T0 anyway.
- **CDN fronting practicality** (§2.2 rule 7) is unverified per CDN. It decides whether the docs say "raises cost" or "trivially bypassed".
- **The owner's call:** whether isolation ever persists across reboot by default (recommended: no), and the default freeze lease expiry action (recommended: kill).

## Sources

Kernel source (fetched 2026-11-24 from raw.githubusercontent.com/torvalds/linux): `net/core/filter.c` (`sock_addr_func_proto`, `cg_skb_func_proto`, `bpf_sk_base_func_proto`; also at `v5.15`, `v6.1`, `v6.6`), `kernel/bpf/cgroup.c` (`__cgroup_bpf_run_filter_skb`, `__cgroup_bpf_run_filter_sock_addr`, `cgroup_current_func_proto`), `kernel/bpf/helpers.c` (`bpf_base_func_proto`), `kernel/bpf/bpf_lsm.c`, `kernel/trace/bpf_trace.c`, `include/linux/lsm_hook_defs.h`, `include/uapi/linux/bpf.h` at `v4.16`, `v4.17`, `v4.18`, `v5.1`, `v5.2`, `v5.13`, `v5.14`, `v5.18`, `v5.19`, `v6.0`; `include/trace/events/sock.h` at `v4.15`/`v4.16`; `Documentation/admin-guide/cgroup-v2.rst` at `master`, `v5.1`, `v5.2`, `v5.13`, `v5.14`.

- bcc kernel feature table: https://github.com/iovisor/bcc/blob/master/docs/kernel-versions.md
- man7: https://man7.org/linux/man-pages/man2/pidfd_open.2.html, https://man7.org/linux/man-pages/man2/pidfd_send_signal.2.html
- systemd: https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html, …/nss-resolve.html, …/resolvectl.html
- Go resolver: https://pkg.go.dev/net
- nftables: https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains
- NixOS nftables module: https://github.com/NixOS/nixpkgs/blob/nixos-unstable/nixos/modules/services/networking/nftables.nix
- Cilium DNS policy: https://github.com/cilium/cilium/blob/main/Documentation/security/policy/layer3.rst
- OpenSnitch: https://github.com/evilsocket/opensnitch (LICENSE, `daemon/firewall/iptables/rules.go`)
- Portmaster: https://github.com/safing/portmaster (README, LICENSE)
- Little Snitch for Linux: https://obdev.at/products/littlesnitch-linux/index.html
- Tetragon: https://tetragon.io/docs/concepts/enforcement/
- Elastic host isolation: https://github.com/elastic/ebpf/blob/main/docs/hostisolation.md
- MDE Linux isolation: https://techcommunity.microsoft.com/blog/microsoftdefenderatpblog/announcing-device-isolation-support-for-linux/3676400
- Wazuh: https://documentation.wazuh.com/current/user-manual/agent/agent-management/antiflooding.html, https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/client-buffer.html, https://documentation.wazuh.com/current/user-manual/wazuh-indexer-cluster/index-lifecycle-management.html
- SQLite: https://www.sqlite.org/about.html; DuckDB: https://duckdb.org/docs/2.0/connect/concurrency.html
- Local measurements (this host, 2026-11-24): `/proc/stat`, `/proc/uptime`, `/proc/net/snmp`, `getent ahostsv4 <registry hosts>`, the synthetic store benchmark, `stat` of the NixOS DuckDB binary.
