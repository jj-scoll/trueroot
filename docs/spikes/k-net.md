# K-NET and K-EG: network kill-tests

Procedures for the five network kill-tests of the W4 design
(`docs/superpowers/specs/2026-12-01-w4-network-design.md`, "Kill-tests"),
with the results that exist on 2026-12-01. Two are scenarios and have
results. Three are seven-day measurements on the reference desktop and
have not been run.

## Rig for the scenarios

- Lima VMs from `cargo xtask vmtest`, tag `w4b1`. Locally only `alma9`
  (kernel 5.14.0, the RHEL backport) was run for these two; the other four
  legs (`fedora`, `debian12`, `ubuntu2404`, `ubuntu2404-nolsm`) run in CI.
- Command: `TRUEROOT_VM_TAG=w4b1 nix develop -c cargo xtask vmtest --distro alma9 --scenario <name> --keep`.
- The resolver is a harness thread on `127.0.0.77:53`, listed in
  `dns_resolvers`. The client is `trueroot-vmtest net-client`.

## Status fields used below

All from `status.json` (`trueroot status --json`), block `net`:

| Field | Meaning |
|---|---|
| `net.user.flow_rows_emitted` | `net_flow` events written since the daemon started |
| `net.user.net_decode_ns` | nanoseconds the decoder thread spent on net records since start |
| `net.kernel.conn_seen` | `connect` calls the kernel programs saw |
| `net.kernel.send_seen` | unconnected sends seen |
| `net.kernel.dns_seen` | UDP packets from port 53 the ingress program saw |

Each is a counter since daemon start; a daemon restart resets the `user`
ones. A rate is the difference of two readings over the time between them.

## K-NET-1: flow-row rate and decode cost

- **Measure.** Seven days on the reference desktop. Read
  `net.user.flow_rows_emitted` and `net.user.net_decode_ns` once a minute
  (`trueroot status --json`), keeping the time of each reading. Rows per
  second is the delta of `flow_rows_emitted` over the delta of time. Share
  of one core is the delta of `net_decode_ns` over the delta of time in
  nanoseconds. `net.kernel.conn_seen` and `send_seen` over the same
  interval give the calls behind those rows. Discard an interval that
  spans a daemon restart.
- **Fires.** Over 50 rows/s sustained, or over 1 % of a core. Then set
  `net_flow_window_s = 300` and measure again; if still over, stop
  recording untagged UDP.
- **Result.** not run.

## K-NET-2: the DNS parser loads and learns a full chain on every leg

- **Measure.** Scenario `dns_chain_parses_on_every_leg`: the responder
  answers with 8 CNAMEs, 12 `A` and 4 `AAAA` records; all 16 addresses
  must be in `DNS_LEARNED` under the question name. Repeated over IPv6
  transport and for a 253-byte name.
- **Fires.** The program fails to load, or fewer than 16 are learned, on
  any leg. Then learning is off and egress reports `dns_unavailable`.
- **Result.**

| Leg | Kernel | Result |
|---|---|---|
| `alma9` | 5.14.0 | pass, in a local `--scenario all` run (65 passed, 0 failed); `verifier cgroup_skb_ingress: 195338 insns verified` (20 % of the 1,000,000 limit) |
| `fedora` | 7.2.11 | pass, in a local `--scenario all` run; 194,750 insns verified |
| NixOS check | 6.18 | the program loads, 215,132 insns verified; the scenario is not part of that check |
| `debian12` | 6.1.0 | pass, in a local `--scenario all` run (67 passed, 0 failed); 287,761 insns verified. CI run 46796096064 had it refused (`bpf_skb_load_bytes ... size=0`, `R3 min value is outside of the allowed memory range`): 6.1 lost the lower bound of the question-name read length, now built as `min(len - q - 1, 255) + 1` |
| `ubuntu2404`, `ubuntu2404-nolsm` | | not run locally; see the CI run of the pull request |

  Did not fire on the legs run. The first build verified at 621,278 on
  5.14 and was refused as too large on 6.18 (NixOS); the parser now
  builds the learn record once per packet in its scratch value and sends
  it with `bpf_ringbuf_output`, instead of a ring reserve and copy per
  answer. Three earlier builds were refused on 5.14 as too large; the
  margin there is still the thing to watch.

## K-EG-1: false would-deny rate for package installs

- **Measure.** Seven-day audit with the shipped egress rule. From the
  event store: `PKG_INSTALL` sessions with at least one `egress_match`
  whose destination is a legitimate registry or release host, over all
  `PKG_INSTALL` sessions.
- **Fires.** Over 10 % after GitHub release hosts are in the set. Then
  egress stays audit-only.
- **Result.** not run. Runnable after Task 13 of the W4 plan: until the
  policy compiler fills the egress maps, only the harness writes rules.

## K-EG-2: the learned row is there before the first connect

- **Measure.** Scenario `egress_first_connect_no_race`: a `PKG_INSTALL`
  process resolves a fresh name and connects to the answer right after
  `recv` returns, for 500 distinct names each with its own address
  (4 batches of 125; the harness rewrites the destination sets between
  batches because a rule can hold 128 names). The scenario counts
  `connect` and `egress_match` events of that process. Plus, in the
  seven-day audit: any `egress_match` with `never_learned` for an address
  that a `KIND_DNS_LEARN` from the same socket carried.
- **Fires.** One `egress_match`. Then egress stays audit-only.
- **Result.**

| Leg | Result |
|---|---|
| `alma9` | pass: 500 first connects, 500 `connect` events, 0 `egress_match`; passes again after the verifier fixes, in a local `--scenario all` run |
| `fedora`, `debian12` | pass, in a local `--scenario all` run |
| `ubuntu2404`, `ubuntu2404-nolsm` | not run locally; see the CI run of the pull request |

  Did not fire on the legs run. The seven-day half: not run.
- **Limit of the scenario.** Client, resolver and listener are on
  loopback on a quiet VM. It shows the order holds when the reply is
  processed on the receiving CPU before `recv` returns; it does not
  exercise a real NIC, receive-packet steering or a loaded host.

## K-EG-3: cost of the ingress program

- **Measure.** Turn BPF run-time statistics on for the audit period
  (`sysctl -w kernel.bpf_stats_enabled=1`), then read the program's line:

  ```
  bpftool prog show name trueroot_dnsin
  ```

  The line carries `run_time_ns <total> run_cnt <calls>`. Share of one
  core is the delta of `run_time_ns` over the delta of wall time in
  nanoseconds; `run_cnt` against `net.kernel.dns_seen` shows how many of
  the calls were port-53 packets.
- **Fires.** Over 0.5 % of a core. Then learn only names present in a
  destination set.
- **Result.** not run.

## K-NET-3: cost of a host-wide egress program

Gate for option A2 of #42. Procedure, numbers and verdict:
[k-net-3.md](k-net-3.md). It also carries the first `trueroot_dnsin`
per-run figures (K-EG-3's program, loopback only; K-EG-3's
seven-day share-of-core reading is still not run).

## Limits

One leg, one run per scenario, loopback only. The four other legs are
left to CI by the owner's working rule (one local VM leg). The verifier
figures are for the RHEL 5.14 backport; other kernels count differently.
The sock_addr programs after the egress evaluation was added verify at
588,622 (`cgroup_connect4`, `cgroup_sendmsg4`) and about 566,890
(`cgroup_connect6`, `cgroup_sendmsg6`) instructions on that leg, 59 % of
the limit: they loaded, and they are not far from the DNS program's cost.
