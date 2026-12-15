# K-NET-3: per-packet cost of a host-wide `cgroup_skb/egress` program

Reader: the repo owner, deciding whether to ship option A2 of #42. Doc type: measurement report (method, raw numbers, verdict against the design's proposed thresholds, verified vs. assumed). Out of scope: A2's promotion path (never runs here), connect-side cost, real NICs, the fedora and ubuntu legs, K-EG-3's seven-day reading.

Design: `docs/superpowers/specs/2026-12-04-udp-connect-probe-design.md` (branch `design-udp-probe`), section 7 and 5.A2.5.

## Verdict

**At the threshold, so the owner decides.** Applied as written, the design's proposed rules make K-NET-3 **fire once in four readings, by 0.04 points**. The reading that fires is phase (b) on alma9, session r2: +5.04 % against a 5 % line, with a 1.99 % noise floor. The other three phase (b) readings are +4.44 %, +4.45 % and +4.73 %. The body rule passes with margin on both legs, and phase (a) stays far below 5 %.

- **Program body (bpf_stats; excludes dispatch, includes the timer's own cost).** In the `audit+udpout` arm the median is **30 to 38 ns per invocation** on both legs: 30.5 to 32.1 ns on debian12 (kernel 6.1) and 30.6 to 37.7 ns on alma9 (kernel 5.14). The highest single run was 39.8 ns. Without the daemon it is 19.4 to 19.7 ns per UDP skb and about 30 ns per TCP skb. Every figure is under the 50 ns line.
- **End to end, including dispatch, loopback UDP, in the `audit` configuration A2 would ship in.** The program adds **+48 to +58 ns per egress skb** (paired median per round, positive in 40 of 40 rounds). That is **+4.4 % to +5.0 %** of a loopback 64-byte send costing 1.06 to 1.09 µs. Without the daemon the same program adds only +13 to +21 ns per skb.
- **TCP ping-pong (phase a).** The overhead is +0.1 % to +2.1 %, inside the noise in every reading. The per-skb cost cannot be resolved here: paired medians range from -2 to +115 ns per skb, with per-round spreads of hundreds of ns.

Read the absolute number, not the percentage. The 5 % line sits on a phase whose whole send costs about 1.1 µs, so any program costing about 50 ns lands on it. The fixed cost is about 50 ns per egress UDP skb, on loopback, with trueroot's ingress program also attached. On a real NIC a send costs more, so the percentage would be smaller; that was not measured. If the owner keeps the 5 % rule on this rig, A2 sits on the line and option C is the safe choice. If the owner sets an absolute budget instead (for example 100 ns per egress skb, all-in), A2 passes on both legs.

## What was measured

**The program.** `trueroot_udpout` in `crates/trueroot-ebpf/src/knet3.rs` is the fast path of A2's egress program (design 5.A2.1), and nothing else:

1. direct packet read of the IP version and protocol byte (bounds-checked); positive TCP returns 1;
2. `sk = skb->sk`; NULL returns 1;
3. `bpf_sk_storage_get(UDP_PENDING, sk, NULL, 0)` on an `SK_STORAGE` map with a 48-byte value; NULL returns 1.

Nothing parks an entry, so every packet takes the path A2 takes for almost every packet: TCP returns at step 1, UDP at step 3. The promotion (storage delete, `NET_FLOWS` upsert) is not built. The object is 25 BPF instructions (200 bytes in the ELF section).

**Gating.** The program and its map are a second eBPF object (`[[bin]] trueroot-knet3` in `crates/trueroot-ebpf/Cargo.toml`), exposed as `trueroot::ebpf_obj::KNET3_OBJ`. The daemon never references it, never loads it, and its object is unchanged. Checked on the dist build: `grep -c -a trueroot_udpout` gives 0 on `target/x86_64-unknown-linux-musl/release/trueroot` and on `trueroot.unstripped`, and 6 on `trueroot-vmtest`. Only the bench harness attaches it, for the arms below, on `/sys/fs/cgroup` egress with a BPF link (flags 0, as the daemon attaches `trueroot_dnsin`), unpinned, dropped when the run leaves the arm.

**Arms** (`crates/trueroot-vmtest/src/bench/arms.rs`):

| Arm | Daemon | `trueroot_udpout` |
|---|---|---|
| `off` | no (zero trueroot programs, checked before every run) | no |
| `udpout` | no | yes, attached by the harness |
| `audit` | yes, shipped defaults (T2 on both legs) | no |
| `audit+udpout` | yes | yes |

The design's arm "audit with the egress program refused" is today's `audit`, since A2 is not built; `audit+udpout` stands in for A2's `audit`. So **`audit+udpout` minus `audit` is the design's "audit-minus-refused" figure**: the egress program including the kernel's dispatch, next to everything else trueroot attaches. `udpout` minus `off` is the same without the daemon. Open question 4 of the design (kill switch or test flag) did not need answering for the measurement.

**Workload** `net_storm` (`crates/trueroot-vmtest/src/bench/workloads/net_storm.rs`), on loopback, phases as in design section 7:

- (a) TCP ping-pong, 200,000 round trips of 1 byte, `TCP_NODELAY`, two threads;
- (b) one connected UDP socket, 2,000,000 sends of 64 B to a sink;
- (c) the same with unconnected `sendto`.

Only each phase's loop is timed (not socket setup). The sink never reads; once its buffer is full the kernel drops at the receiving socket, after both cgroup hooks ran. Identical in every arm.

**Two kinds of figure, never mixed:**

1. **End to end, including dispatch** ("e2e"): wall time per phase from the timed loops, with BPF statistics **off**. Converted to ns per send (b, c) or ns per round trip (a). Per egress skb: a round trip in (a) is 2 egress skbs (from `run_cnt`: 100,009 runs per 50,000 round trips), a send in (b)/(c) is 1. This is everything the program adds on that path: the cgroup dispatch (`__cgroup_bpf_run_filter_skb`), the program, and any cache effects on the rest of the stack.
2. **Program body** ("bpf_stats"): after the timed phases, the harness turns statistics on (`BPF_ENABLE_STATS`, released when the run ends), runs the three phases again at 1/4 of the counts, and reads `run_time_ns` and `run_cnt` of each trueroot program before and after each phase. Mean = delta `run_time_ns` / delta `run_cnt`. This is the JITed program and its helper calls, timed by the kernel around the program only: it **excludes the dispatch** and **includes** the cost of the timing itself (two clock reads per run, size not measured here). It is the figure the design's "mean body" threshold names.

10 runs per arm, the four arms interleaved and rotated per round (`stats::run_order`), every run starts from a fresh daemon or a fresh `off` state with page caches dropped. Each leg was run in two independent sessions (`r1`, `r2`).

**Rig.** Host: 12th Gen Intel Core i5-12600K, 16 logical CPUs, Linux 7.3.6. Guests: Lima/QEMU, 4 vCPUs, 4 GiB, instances `trueroot-bench-{debian12,alma9}-knet3`. Loopback in a VM: no NIC, no RPS, no real wire. **The host was shared**: two other `trueroot-debian12-*` vmtest VMs were running for the whole time (the 1-minute load average was 3.56 at the start of r1, 1.46 at its end, and 2.74 at the end of r2, when the 5-minute average was 5.07). Code: commit `a712388` plus this branch's then-uncommitted changes (`dirty: true` in the result files). Command: the one under [Reproduce](#reproduce), run with `--label r1` and then `--label r2`.

Result files: `target/bench/{debian12,alma9}-{r1,r2}.json` (not committed; `target/` is ignored). Tables below were computed from them by a throwaway script (median, min, max per arm; paired = per round, `on - off` of the two runs of the same round).

**Context per leg** (design 7.3). `bpftool` is absent on both guests. Instead the harness lists loaded `cgroup_skb` programs that are not trueroot's before the first arm: debian12 has 3 `sd_fw_egress` (and 3 `sd_fw_ingress`), alma9 has 5 of each. These are systemd's per-unit IP accounting/filter programs, so **the egress dispatch static key was already on on both legs before any trueroot program** (inferred from the names; attachment points not listed). The bench's sockets live in the Lima user session, not in those units' cgroups.

## Numbers

Every figure is a median over 10 runs per arm, with `[min .. max]`.

- **Noise** is the bench's rule: `(max - min) / median` of the baseline arm of the pair.
- **Paired** is the per-round difference: `on - off` for the two runs of the same round, which ran minutes apart, not at the same time. It is given per egress skb, as median `[min .. max]`, with the number of the 10 rounds that came out positive.

### End to end, phase (b): connected UDP, ns per send (one send = one egress skb)

| Leg / session | `off` | `udpout` | `audit` | `audit+udpout` |
|---|---|---|---|---|
| debian12 r1 | 1003.4 [987.3 .. 1041.0] | 1020.1 [1005.8 .. 1053.8] | 1057.4 [1035.9 .. 1091.1] | 1104.4 [1083.9 .. 1137.9] |
| debian12 r2 | 1008.2 [988.3 .. 1086.3] | 1029.5 [1011.0 .. 1097.7] | 1074.0 [1049.2 .. 1147.8] | 1121.8 [1094.3 .. 1179.4] |
| alma9 r1 | 1007.9 [1003.2 .. 1037.5] | 1021.0 [1013.4 .. 1042.6] | 1069.5 [1056.8 .. 1075.6] | 1120.0 [1103.0 .. 1173.9] |
| alma9 r2 | 1017.1 [1013.2 .. 1110.2] | 1039.2 [1028.1 .. 1046.3] | 1092.3 [1077.3 .. 1099.1] | 1147.3 [1137.0 .. 1169.2] |

### End to end, phase (c): unconnected `sendto`, ns per send (one send = one egress skb)

| Leg / session | `off` | `udpout` | `audit` | `audit+udpout` |
|---|---|---|---|---|
| debian12 r1 | 1120.6 [1106.7 .. 1156.0] | 1149.1 [1123.3 .. 1167.2] | 1285.2 [1262.6 .. 1301.9] | 1344.2 [1320.4 .. 1372.0] |
| debian12 r2 | 1137.9 [1118.7 .. 1219.4] | 1138.9 [1123.8 .. 1353.9] | 1308.4 [1292.8 .. 1574.0] | 1351.4 [1332.1 .. 1448.9] |
| alma9 r1 | 1113.7 [1104.8 .. 1142.1] | 1143.5 [1125.4 .. 1162.8] | 1263.6 [1245.3 .. 1280.0] | 1308.4 [1269.7 .. 1367.8] |
| alma9 r2 | 1129.9 [1119.0 .. 1224.4] | 1143.2 [1139.3 .. 1175.6] | 1275.1 [1257.8 .. 1285.7] | 1333.3 [1323.3 .. 1367.3] |

### End to end, phase (a): TCP ping-pong, µs per round trip (2 egress skbs)

| Leg / session | `off` | `udpout` | `audit` | `audit+udpout` |
|---|---|---|---|---|
| debian12 r1 | 9.29 [9.09 .. 9.50] | 9.24 [9.07 .. 9.79] | 9.38 [9.17 .. 9.50] | 9.43 [9.15 .. 9.54] |
| debian12 r2 | 9.22 [8.98 .. 10.75] | 9.43 [9.04 .. 11.55] | 9.43 [9.15 .. 12.58] | 9.63 [9.25 .. 14.15] |
| alma9 r1 | 10.89 [10.79 .. 11.11] | 10.99 [10.91 .. 11.21] | 10.65 [10.48 .. 10.75] | 10.82 [10.57 .. 11.14] |
| alma9 r2 | 10.91 [10.78 .. 11.55] | 10.94 [10.78 .. 11.33] | 10.76 [10.61 .. 10.84] | 10.77 [10.65 .. 10.97] |

Two thread wake-ups dominate each round trip. Two egress skbs at about 50 ns each come to about 1 % of it, which is below this phase's noise.

### Deltas: what the egress program adds

| Leg / session | Phase | `audit+udpout` vs `audit` | Noise (`audit`) | Paired, ns per egress skb | `udpout` vs `off`, paired ns per egress skb |
|---|---|---|---|---|---|
| debian12 r1 | a | +0.59 % | 3.51 % | -1.9 [-164.8 .. +170.1], 4/10 | -2.6 [-141.0 .. +192.9], 5/10 |
| debian12 r2 | a | +2.10 % | 36.30 % | +20.7 [-783.0 .. +2446.4], 6/10 | +21.9 [-565.4 .. +1182.6], 5/10 |
| alma9 r1 | a | +1.59 % | 2.57 % | +114.8 [-90.0 .. +261.0], 9/10 | +14.4 [-33.5 .. +208.6], 8/10 |
| alma9 r2 | a | +0.09 % | 2.17 % | +4.2 [-77.3 .. +132.2], 5/10 | -4.3 [-107.9 .. +110.5], 4/10 |
| debian12 r1 | b | +4.44 % | 5.23 % | +48.4 [+14.1 .. +78.8], 10/10 | +15.6 [+3.6 .. +43.7], 10/10 |
| debian12 r2 | b | +4.45 % | 9.18 % | +53.3 [+13.6 .. +92.3], 10/10 | +20.9 [-20.3 .. +82.8], 8/10 |
| alma9 r1 | b | +4.73 % | 1.76 % | +52.3 [+36.5 .. +99.7], 10/10 | +12.7 [-7.3 .. +38.5], 9/10 |
| alma9 r2 | b | **+5.04 %** | 1.99 % | +58.0 [+47.5 .. +72.5], 10/10 | +17.7 [-74.0 .. +31.9], 8/10 |
| debian12 r1 | c | +4.59 % | 3.06 % | +59.4 [+22.7 .. +75.6], 10/10 | +20.7 [-15.6 .. +50.9], 8/10 |
| debian12 r2 | c | +3.28 % | 21.49 % | +38.7 [-181.5 .. +135.4], 9/10 | +3.1 [-22.0 .. +134.5], 5/10 |
| alma9 r1 | c | +3.55 % | 2.75 % | +45.2 [+0.4 .. +103.4], 10/10 | +26.7 [-4.1 .. +50.5], 9/10 |
| alma9 r2 | c | +4.56 % | 2.19 % | +59.3 [+40.0 .. +96.1], 10/10 | +14.1 [-48.7 .. +40.4], 8/10 |

For scale, today's daemon against `off` in the same sessions (`audit` minus `off`, difference of medians): +54 to +75 ns per send in phase (b), and +145 to +171 ns per send in phase (c), where `trueroot_send4` runs on every `sendto`.

### Program body (bpf_stats pass), ns per run

`trueroot_udpout`, median [min .. max] over the 10 runs of each arm:

| Leg / session | Arm | (a) TCP | (b) connected UDP | (c) `sendto` |
|---|---|---|---|---|
| debian12 r1 | `udpout` | 30.4 [29.7 .. 32.0] | 19.4 [19.0 .. 23.1] | 19.7 [19.3 .. 20.2] |
| debian12 r1 | `audit+udpout` | 31.0 [29.9 .. 33.2] | 31.7 [31.2 .. 32.3] | 31.4 [31.0 .. 33.2] |
| debian12 r2 | `udpout` | 30.0 [29.6 .. 31.7] | 19.7 [18.8 .. 20.6] | 19.7 [19.3 .. 20.6] |
| debian12 r2 | `audit+udpout` | 30.5 [29.7 .. 39.8] | 32.0 [31.5 .. 36.0] | 32.1 [31.1 .. 33.7] |
| alma9 r1 | `udpout` | 30.4 [29.7 .. 31.7] | 19.5 [19.0 .. 19.9] | 19.5 [19.2 .. 19.8] |
| alma9 r1 | `audit+udpout` | 30.6 [29.6 .. 32.8] | 31.6 [30.5 .. 32.6] | 32.1 [31.5 .. 32.8] |
| alma9 r2 | `udpout` | 30.2 [30.0 .. 31.1] | 19.7 [19.3 .. 20.3] | 19.6 [19.4 .. 20.0] |
| alma9 r2 | `audit+udpout` | 33.4 [29.9 .. 36.8] | 37.7 [33.2 .. 38.3] | 37.5 [33.1 .. 37.9] |

Run counts per stats pass (1/4 of the timed counts) were the same in every arm and session:

- (a) 100,009 runs for 50,000 round trips: 2 egress skbs per round trip, plus a few;
- (b) 500,001 runs for 500,000 sends;
- (c) 500,001 runs for 500,000 sends.

The extra runs are other traffic in the VM, for example the Lima SSH channel (assumed, not checked).

**`trueroot_dnsin`** (ingress, K-EG-3's program) in the same passes, median ns per run, `audit` → `audit+udpout`:

| Leg | Phase (b), r1 | Phase (b), r2 |
|---|---|---|
| debian12 | 41.8 → 53.8 | 41.7 → 55.8 |
| alma9 | 40.4 → 57.4 | 47.4 → 57.9 |

In phase (a), `trueroot_dnsin` ran 47.6 to 56.1 ns in `audit`. `trueroot_send4` ran 73.4 to 77.1 ns in phase (c), unchanged by `udpout`.

**Observed, not explained.** When both programs are on the path, each one's measured body is 10 to 18 ns higher than when it runs alone: udpout goes from 19.6 to 31–38 ns, and dnsin from about 42 to 54–58 ns. This is why the end-to-end cost with the daemon (about 50 ns) is more than twice the cost without it (about 13 to 21 ns). Two candidates, neither tested:

- cache or branch-predictor pressure from two programs per packet in the same softirq chain;
- an interaction with the kernel's per-program timing.

## Verdict against the thresholds

The design proposes (section 7.4, "owner sets the numbers"), and this report applies them unchanged:

- **Fires if** the mean body is over 50 ns on any leg;
- **or** `net_storm` phase (a) or (b) overhead is over 5 % **and** outside noise. Overhead = `audit+udpout` median over `audit` median, minus 1. Noise = the bench's own rule: the relative spread `(max - min) / median` of the baseline arm (`audit`) in the same session.

| Rule | debian12 (6.1) | alma9 (5.14) | Result |
|---|---|---|---|
| Mean body > 50 ns | highest median 32.1 ns (r2); highest single run 39.8 ns | highest median 37.7 ns (r2); highest single run 38.3 ns | **does not fire** |
| Phase (a) > 5 % and outside noise | +0.59 %, +2.10 % (both within noise) | +1.59 %, +0.09 % (both within noise) | **does not fire** |
| Phase (b) > 5 % and outside noise | +4.44 % (noise 5.23 %), +4.45 % (noise 9.18 %) | +4.73 % (noise 1.76 %), **+5.04 % (noise 1.99 %)** | **fires once, by 0.04 points** |
| Phase (c) (reported, not a rule) | +4.59 %, +3.28 % | +3.55 %, +4.56 % | n/a |

Where the design left the rules open, this report chose:

- **The pair.** Overhead is `audit+udpout` against `audit`, the design's "audit-minus-refused".
- **Noise.** "Outside noise" uses the bench's existing rule.
- **Sessions.** Each session is its own reading; sessions are not pooled.

Averaging the two sessions' phase (b) percentages would give about +4.4 % on debian12 and +4.9 % on alma9. Both are under the line, but by less than the spread between sessions. That is why the verdict is "at the threshold": on this rig, the 5 % line does not separate pass from fail.

## Verified, concluded, assumed

**Verified (by a run or a check in this work):**

- **The prototype loads and attaches on both kernels.** It is a `cgroup_skb/egress` program that reads the packet directly, reads `skb->sk`, and calls `bpf_sk_storage_get` on a BTF-defined `SK_STORAGE` map with a 48-byte value, with no `bpf_sk_fullsock` call first. It attached on the root cgroup on alma9's RHEL kernel (5.14.0-687.61.1.el9_8) and on debian12 (6.1.0-54), loaded by the harness as root, beside the daemon's programs and systemd's.
  - For the egress side on alma9 this confirms two assumptions in the design's section 8: "RHEL 9 5.14 offers everything above", and "`SK_STORAGE` map creation needs only object BTF".
- The shipped daemon binary does not contain the prototype: `grep -c -a trueroot_udpout` gives 0 on the dist `trueroot` and on `trueroot.unstripped`.
- Egress invocations per packet on loopback, from `run_cnt`: 2 per TCP round trip, 1 per UDP send.
- No run was invalid or lossy. Every daemon arm ran at tier T2 on both legs.
- Every figure in the tables comes from the four result files named above.

**Concluded (inferred from the numbers):**

- A2's fast path costs about 50 ns per egress UDP skb, end to end, on loopback, with the daemon attached. This reproduced across two legs, two kernels and two sessions; the paired delta was positive in 40 of 40 rounds.
- The kernel version (RHEL 5.14 vs 6.1) makes little difference to the body: 19.5 to 19.7 ns alone on both.
- **The measured cost does not include the "first egress program on the host" cost** of design 5.A2.5. Both legs had systemd's `sd_fw_egress` programs loaded before any trueroot program, so the egress static key was already on.
  - This is inferred from the program names only; `bpftool` is absent, so the attach points were not listed.
  - On a host with no egress program at all, the first one may add more than measured here.

**Assumed or not verified:**

- **That TCP packets take the early return.** The phase (a) body (about 30 ns) is not lower than the UDP lookup path alone (about 19.6 ns).
  - Phase (a) also raises `trueroot_dnsin` by a similar amount, so the likely cause is cold caches after the ping-pong's wake-ups. The branch itself was not instrumented.
  - The two paths differ by one helper call that returns after a NULL check, which is below what this measurement can separate.
- The cost of the promotion (once per connected UDP socket that sends) and of the connect-side `F_CREATE`: not built, not measured.
- How much of the bpf_stats figure is the timer itself (two clock reads per run, in a KVM guest).
- The cause of the body-cost interaction noted under the bpf_stats table (each program is slower when both run).
- Anything about a real NIC, RPS, GSO-heavy TCP, other CPU models, or bare metal. Loopback in a Lima VM on a shared host (two other VMs running) shows the cost class, as the design says, not a production figure.
- The fedora (7.2) leg the design asks for, and the ubuntu legs: not run, by the scope of this task.

## Reproduce

```
TRUEROOT_VM_TAG=knet3 nix develop -c cargo xtask bench --distro debian12,alma9 \
  --workload net_storm --arms off,udpout,audit,audit+udpout --reps 10 --label r1
```

This takes about 8 minutes per leg after the build. Each `target/bench/<leg>-<label>.json` holds:

- the per-arm medians;
- the harness's own summary relative to `off`;
- every run's `extra`: wall time per phase, and `*_ns` / `*_runs` per program and phase.

`net_storm` is in no workload group, so CI's `--workload all` and `calibration` runs do not pick it up.
