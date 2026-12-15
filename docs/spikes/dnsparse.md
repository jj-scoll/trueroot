# Spike 0.5: verifier cost of an in-kernel DNS answer parser (K-NET-2)

**Verdict: PASS (Step 4 "Pass").** The `cgroup_skb/ingress` parser passed the verifier and learned all 16 A records
under the final name of an 8-CNAME chain on all three kernels. That includes AlmaLinux 9.8's
`5.14.0-687.61.1.el9_8`. The verifier processed **172,165 insns** there (17 % of the 1M limit), and loading
took **46 ms**.
**Decision:** W4 learns in-kernel (report 10 §1.2 option B). K-NET-2 does not fire, so it does not force egress
enforcement to audit-only.

**Scope.** In this file, "5.14" means **RHEL 9.8's backported 5.14 verifier**, not upstream 5.14. Spike 0.6 found
that this verifier accepts code that 6.1 rejects (results/bprmargv.md "Verifier history"). These kernels were
**not** tested: upstream 5.14, RHEL 9.0–9.7, Ubuntu 22.04 (5.15), and SLES 15 SP4/5.

The parser handles IPv4/UDP with source port 53 and A records only. It does **not** handle TCP 53, IPv6, AAAA or
EDNS-specific content. See "What Phase 1 must carry" for those gaps, for the step budget, which is the real
design parameter, and for the resolver-source condition W4 needs before it can trust what is learned.

## Rig
- Host build only: `dnsparse/build.sh` uses the toolchain recipe of spikes 0.3/0.6.
  - eBPF: fenix nightly (pinned rev in build.sh) and nixpkgs `bpf-linker`.
  - Userspace: nixpkgs rustc and cargo-zigbuild, with a glibc 2.34 floor.
  - Crates: aya 0.16.0, aya-obj 0.6.0, aya-ebpf 0.3.0. Licence `Dual MIT/GPL`; bpftool shows `gpl`.
- VMs: Lima, created one at a time with
  `limactl start --name=sp-05-<d> --cpus=4 --memory=4 --mount-none --tty=false template:<almalinux-9|debian-12|fedora>`.
  Each one was then run with `dnsparse/host-run.sh sp-05-<d> <d>`, which copies `target/stage/*` in and runs
  `vm-run.sh`, and then deleted with `limactl delete -f`.
  - `vm-run.sh` prints `sha256sum` of the staged loader and objects **inside the guest**. All three final raw
    files show loader `97ef7d76…b15b`, object `c01445a5…b697` and 512-step object `3aee74c0…e60d3a`, which
    match the host build.
  - It then sets `kernel.bpf_stats_enabled=1` and runs `sudo ./dnsparse dnsparse.bpf.o`, followed by
    `./dnsparse dnsparse-steps512.bpf.o --load-only`.
- Guests (from the raw files):

  | label | OS | `uname -r` |
  |---|---|---|
  | alma9 | AlmaLinux 9.8 | `5.14.0-687.61.1.el9_8.x86_64` |
  | debian12 | Debian 12 | `6.1.0-54-cloud-amd64` |
  | fedora | Fedora 45 | `7.2.11-300.fc45.x86_64` |

  All three guests use cgroup2.

## What was built (`dnsparse/`)
- **`dnsparse-ebpf/src/main.rs`**: one program, `dns_in`, in section `cgroup_skb/ingress`.
  - Input checks: IPv4, no fragment, UDP, source port 53. The parse length is min(skb len, IP header + UDP
    length). DNS header checks: QR=1, opcode 0, RCODE 0, QDCOUNT=1, ANCOUNT>0.
  - It reads the packet only with `bpf_skb_load_bytes` and uses **one bounded `while` loop of `MAX_STEPS` = 256**.
    There is no `bpf_loop` and no iterator.
  - Each step consumes one name element:
    - a label: 1–63 bytes are copied into a zeroed 64-byte buffer and hashed branch-free;
    - a compression pointer;
    - or the end of a name. At the end of a name the step finishes the question, or reads the RR's fixed 10
      bytes and then handles the CNAME target or the A RDATA.
  - All loop-carried state sits in a per-CPU map (`ST`), read and written with volatile accesses. The verifier
    sees map values as unknown scalars, so the branch paths of one step converge at the loop head instead of
    multiplying (the lesson of spike 0.6).
- **CNAME chain.** `cur` starts as the hash of the question name. A CNAME whose owner hashes to `cur` moves
  `cur` to the hash of its target. An A record (class IN, RDLENGTH 4) is learned only if its owner hashes to
  `cur`, as `LEARNED[(cur, ip)] = bpf_ktime_get_ns()`. **The key is therefore the hash of the chain name current
  at that RR (the final name for well-ordered answers).** In an invalid answer where an A record for the qname or
  an intermediate name comes before the next CNAME, that IP is learned under the non-final name. No case covers
  such interleaving. A records owned by any other name are counted as `offchain` and not learned.
- **Name hash.** This is a word-wise FNV-1a-64 variant, **not** standard byte-wise FNV-1a.
  - Start with h = `0xcbf29ce484222325`; P = `0x100000001b3`.
  - For each label of length L, h = (h ^ L)·P. Then take the label zero-padded to 64 bytes, with ASCII A–Z
    folded to a–z, as 8 little-endian u64 words w, and for each w set h = (h ^ w)·P.
  - At the root label, h = (h ^ 0)·P.
  - The input is the uncompressed, lowercased wire-format name. Userspace mirrors it in
    `dnsparse/src/main.rs:name_hash`, and the kernel's value matched it in every case.
- **Compression-pointer safety.** A pointer must point strictly below the start of the segment it is in, meaning
  the name start or the previous pointer's target. Segment starts therefore strictly decrease, so a pointer
  loop cannot form. Further bounds: at most 16 hops per name (`MAX_HOPS`), a 255-byte name length limit, and the
  step budget.
  - The name-length check is off by one (nit, left unchanged): `dnsparse-ebpf/src/main.rs` checks `nlen > 255`
    over the label octets only, before the root octet. RFC 1035 §2.3.4 counts the root in the 255, so a
    256-octet wire name is accepted. This does not affect safety.
- Error codes: E_TRUNC −1, E_PTR −2, E_HOPS −3, E_LABEL −4, E_NAMELEN −5, E_RDLEN −6 (CNAME target does not
  fill RDATA exactly), E_BUDGET −7.
- **`dnsparse/src/responder.rs`** builds the responses and runs a UDP responder on `127.0.0.1:53`. It sends the
  selected response back with the query's ID. Nothing in the spike contacts a real DNS server.
- **Brief's response** (`chain("start.example.test", 8, 16)`, 428 bytes): 8 CNAMEs,
  `start.example.test → c1.example.test → … → c8.example.test`, then 16 A records for `c8.example.test`
  (10.0.0.1–10.0.0.16). It is compressed the way a real server compresses:
  - each owner is a pointer to the previous CNAME's target;
  - each target is the label `cN` plus a pointer to `example.test` in the question.

  The parser needs 187 steps for it. Step accounting: question 4, RR1 10, each further CNAME 11, each A 6, so
  4 + 10 + 7·11 + 16·6 = 187.
- **`dnsparse/src/main.rs`** is the loader and test driver.
  - **Load.** It loads the program with aya, timing `CgroupSkb::load()`, and reports `verified_insns` from
    `bpf_prog_info`.
  - **Verifier statistics.** aya 0.16 passes no log buffer on the first `BPF_PROG_LOAD` and asks for one only
    after a failure (`aya-0.16.0/src/sys/bpf.rs` `retry_with_verifier_logs`). So a successful aya load never
    returns `processed N insns`, even at `VerifierLogLevel::VERBOSE|STATS`; that setting is used only if the
    load is rejected.
    - To get the line anyway, the driver loads the same instructions a second time with a raw `BPF_PROG_LOAD`
      at `log_level = 4` (BPF_LOG_STATS). It relocates them with `aya-obj` against the maps aya already
      created, then closes the program.
    - Both loads gave the same insn count on every kernel.
  - **Cgroup setup.** It creates `/sys/fs/cgroup/dnsparse-spike`, attaches the program at ingress, and binds the
    **responder socket before** moving the process into the cgroup. It creates the **client socket after** the
    move. A socket keeps the cgroup it was created in, so only the client's incoming packets run the program.
    The evidence: Δrun_cnt was exactly 1 per exchange in every case and exactly 10,000 per 10,000 exchanges.
  - **Run.** It runs 12 cases, then two timing workloads, then detaches, leaves the cgroup and removes it.

## Results (final runs: `raw/dnsparse-{alma9,debian12,fedora}.txt`)

| | AlmaLinux 9.8 (5.14 RHEL backport) | Debian 12 (6.1) | Fedora 45 (7.2) |
|---|---|---|---|
| loads? | **yes** | yes | yes |
| `processed N insns` (raw reload, BPF_LOG_STATS) | **172165** | 172183 | 172157 |
| `verified_insns` (bpf_prog_info of aya's load) | 172165 | 172183 | 172157 |
| max_states_per_insn / total_states / peak_states | 31 / 6301 / 416 | 31 / 6302 / 419 | 31 / 6302 / 407 |
| load time: aya `load()` wall | **46.4 ms** | 27.6 ms | 69.6 ms |
| kernel "verification time" (stats line of raw reload) | 46.2 ms | 27.2 ms | 84.2 ms |
| xlated / jited size (bpftool) | 5992 B / 3209 B | 5928 B / 3173 B | 5992 B / 3217 B |
| full 8-CNAME+16-A: ns/run | 5020 | 3987 | 4468 |
| simple 1-A: ns/run | 324 | 299 | 351 |
| 16/16 learned under hash(final name)? | **yes** | yes | yes |
| cases (incl. negative controls) | 12/12 | 12/12 | 12/12 |
| 512-step variant (load only): processed insns | 343561 | 343579 | 343553 |
| 512-step variant: aya `load()` wall / verification time | 106.3 / 90.6 ms | 61.6 / 57.4 ms | 115.3 / 113.1 ms |

How each number was measured:
- **processed N insns.** This is the verifier's `processed … insns (limit 1000000)` line. The raw reload in the
  same run produced it (`RAWLOAD log_level=4`, `stats|` lines). `verified_insns` comes from aya's own load of
  the program that was then attached and timed. The two are separate loads, and their counts are equal on each
  kernel.
- **Load time.** `aya load() wall` is a `std::time::Instant` around `CgroupSkb::load()`. That covers aya's attr
  setup plus one `BPF_PROG_LOAD` with no log buffer. "verification time" is the kernel's own figure from the
  stats line of the separate raw reload, whose syscall wall time is also in the raw files. One load per kernel
  per object, so these are single samples. The earlier alma run (`raw/dnsparse-alma9-try1.txt`, an object that
  compiles to the same program: same bpftool tag `1a3a283ae9513aac`, same 172165 insns) took 50.9 ms.
- **ns/run.** Δ`run_time_ns` / Δ`run_cnt` from `bpf_prog_info`, the counters `bpftool prog show` prints. Settings:
  `kernel.bpf_stats_enabled=1`, one program attached, 10,000 back-to-back loopback exchanges of the stated
  response. Δrun_cnt was exactly 10,000 in every window. The figure covers the BPF program body only, including
  the stats bookkeeping, and not the cgroup hook around it.
  - The full response takes 187 steps, which works out to about 21–27 ns per step (derived: ns/run ÷ 187).
  - Run-to-run spread is large: the alma `try1` run measured 4091 and 478 ns for the same program, against
    5020 and 324 ns in the final run (23 % and 48 % apart). Treat these as orders of magnitude (a few µs for
    a 24-RR answer, a few hundred ns for a 1-RR answer), not precise figures.
  - Not measured: the cost for a non-DNS packet that bails early. Only the client socket was in the cgroup, and
    it received nothing but port-53 replies.
- **512-step variant.** Same source, built with `--features steps512` (`MAX_STEPS = 512`), and only loaded. Doubling
  the budget multiplied processed insns by 1.995 on every kernel, so verifier cost is linear in the budget at
  about **670 insns per step**. By linear extrapolation (arithmetic, not measured) about 1,490 steps would reach
  the 1M limit: (343561 − 172165) / 256 = 669.5 insns/step and an intercept of 769 insns on alma9, so
  (1,000,000 − 769) / 669.5 ≈ 1,492 (the same to the step on the other two kernels).

### Cases and negative controls (identical outcome on all three kernels)
For a case to pass, all of the following had to hold: the reply was delivered intact (the program returns 1);
the program ran exactly once; the error code matched; the chain length matched; and LEARNED held exactly the
expected entries, all under hash(final name) with the expected IPs and nothing else.

| case | what it is | err | steps | chain | learned (all under final-name hash) |
|---|---|---|---|---|---|
| `full_8cname_16a` | brief's response | ok | 187 | 8 | **16/16** (10.0.0.1–16), offchain 0 |
| `simple_1a` | 1 A, no CNAME | ok | 9 | 0 | 1 |
| `mixed_case` | `START.Example.TEST` chain | ok | 187 | 8 | 16, same hash as lowercase |
| `trunc_in_chain` | datagram cut inside the 4th CNAME (ANCOUNT still 24) | E_TRUNC | 42 | 3 | 0 |
| `trunc_in_6th_a` | cut inside the 6th A record | E_TRUNC | 127 | 8 | **5** (the 5 complete A RRs before the cut) |
| `ptr_self` | owner = pointer to itself | E_PTR | 5 | 0 | 0 |
| `ptr_label_loop` | owner `x` + pointer back to its own start | E_PTR | 6 | 0 | 0 |
| `ptr_mutual` | two pointers pointing at each other | E_PTR | 10 | 0 | 0 |
| `ptr_ladder_20` | 20 legal backward pointers in a skipped RR, then an owner using them (21 hops) | E_HOPS | 26 | 0 | 0 |
| `bad_label_type` | reserved label type `0b10` | E_LABEL | 5 | 0 | 0 |
| `offchain_a` | 8-CNAME chain, but the 16 A RRs are owned by the query name | ok | 171 | 8 | 0 (offchain 16) |
| `over_budget_8c_40a` | 8 CNAMEs + 40 A | E_BUDGET | 256 | 8 | 27 (predicted ⌊(256−91)/6⌋ = 27) |

- None of these 12 cases crashed, hung, or learned anything outside its expected set. Malformed input cannot
  raise the verifier cost: that is fixed at load time, and at runtime every case stopped at or before 256 steps.
- **Inspected, not tested.** These guards have no case; they look safe by reading `dnsparse-ebpf/src/main.rs`,
  but nothing exercised them:
  - E_NAMELEN (name over 255 octets) and E_RDLEN (CNAME target not filling RDATA exactly);
  - the `rdend > end` branch (RDLENGTH past the datagram). Both truncation cases cut inside an RR's 10-byte
    fixed fields, so they stop at the fixed-field read, not here;
  - the header filters QDCOUNT≠1 and RCODE≠0, and the IPv4 fragment filter (MF or fragment offset set);
  - skipping an AAAA RR specifically. The generic non-A skip via RDLENGTH is exercised by the type-16 RR in
    `ptr_ladder_20`.
- A loop of pointers that each point strictly backward cannot exist. Any loop needs at least one forward pointer,
  and the "below the segment start" rule rejects it at that pointer.
- STATS at the end of each run: [runs, udp53, parsed_ok, err, budget] = [20012, 20012, 20004, 7, 1].

## Verifier attempt history
No restructuring was needed. The first object that compiled loaded on all three kernels. The design applied
spike 0.6's fix from the start: loop state in a per-CPU map rather than in registers.

One pre-run change: the first build contained three bpf-to-bpf calls to a byte-loop `memset`. LLVM emitted them
for zero-initialised stack arrays. I replaced those arrays with uninitialised buffers (`ld::<N>`); the helper
writes them in full or fails. That build is the one that ran. No build was ever rejected.

## What Phase 1 must carry (conditions on the Pass)
- **The step budget is the design parameter, not the verifier.**
  - Steps per name = labels + pointers + 1. The brief's response used 187 of 256 steps.
  - Longer or less compressed real-world answers can exceed the budget. A CDN chain with 5–6-label names, plus
    AAAA in a dual-stack answer, is the likely case (my guess, not measured).
  - When the budget runs out, the parser keeps what it learned so far and stops with E_BUDGET. It never learns
    garbage (`over_budget_8c_40a`).
  - At 670 insns per step, a budget of 512 (34 % of the limit, measured) or about 1,000 (arithmetic) still fits
    the 1M limit on all three kernels.
  - Phase 1 should size the budget from real captures, and count E_BUDGET in health telemetry (P4).
- **Partial learning.** A packet that fails part-way keeps the A records it learned before the failure
  (`trunc_in_6th_a`: 5). Those RRs were complete and on-chain, so this is defensible. But Phase 1 should decide
  explicitly, for example to learn nothing on a TC=1 response or after any error. Doing that needs a two-pass or
  buffered design, which would cost verifier budget (not measured).
- **No resolver source check (condition on the Pass).** The parser trusts any IPv4/UDP datagram with source port
  53 that reaches a socket in the cgroup. The main adversary is the tagged lineage itself, and it needs no
  privilege. For example, a malicious postinstall script:
  1. sends a UDP "query" straight to an attacker-run server on port 53;
  2. gets a genuine reply from sport 53, delivered to its own socket in the cgroup;
  3. the reply carries `qname = registry.npmjs.org, A = <C2 IP>`, so the C2 IP is learned under an allowlisted
     name;
  4. it connects to the C2 host on 443, and egress allows it.

  Matching replies against outstanding queries or transaction IDs does not stop this, because the socket really
  did send the query. It works on nss-resolve hosts too, since a script that does its own DNS bypasses resolved.
  Phase 1 must therefore learn only from replies whose source IP:53 is a configured system resolver
  (resolv.conf, the resolved upstreams, or the resolved stub), and/or the W4 egress profile must allow port 53
  for tagged lineages only to those resolvers. Query and txid matching (recorded at `sendmsg4`/egress per
  socket cookie) then covers only off-path and local spoofing. This is a design condition, not a verifier
  question; the verifier-cost verdict above is unchanged.
- **Hash collisions.** The key is a 64-bit non-cryptographic hash. Someone who controls answers, and can find an
  FNV-variant collision with an allowlisted name, could get IPs learned under that name. I have not assessed how
  hard that is; this is inference. Options: a keyed hash (e.g. SipHash with a per-boot key), or storing the name.
  Collisions also affect chain following, not only the allowlist lookup: a CNAME is spliced into the chain when
  `hash(owner) == cur` (`main.rs`, `owner == cur`), using the same hash. This matters once the resolver source
  check is in place: through the real resolver an attacker can only put IPs under names it controls, unless a
  hash collides.
- **Key semantics conflict with report 10 §2.2 rule 5.** Rule 5 matches the allowlist on the *queried* name.
  LEARNED is keyed by the chain's final (CDN) name, and the qname→final link is discarded (`qhash` lives only in
  per-CPU state). So W4 cannot evaluate a queried-name allowlist from this map. The brief mandated final-name
  keying, so this is a design gap, not an implementation error. Phase 1 should key by `(qhash, ip)` or store
  both; `qhash` is already computed, so this costs nothing in verifier terms (inferred, not measured).
- **Map and fail semantics.** LEARNED is a plain 4096-entry `HashMap`, not the LRU map report 10 §2.2 rule 3
  requires; Phase 1 must use an LRU map. The insert result is ignored while the `learned` counter still
  increments, so a full map silently drops entries (the cases are unaffected because they read the map itself).
  The program always returns 1, so DNS traffic is never dropped. A parse error therefore means "not learned",
  which means deny for tagged lineages (fail-closed).
- **Reentrancy (inferred, not measured).** The per-CPU `ST` state assumes one invocation per CPU at a time.
  Ingress can run in softirq context, and also from socket-backlog processing in process context. If the
  second can be interrupted by the first on the same CPU, two packets would interleave on one `ST`. The result
  could be an IP learned under another packet's name hash. Fix: a per-CPU busy flag that skips the packet when
  set (fails open, no learning), or a nonce re-checked after the loop.
- **Not covered:** TCP 53, IPv6, AAAA (one more branch at the RR end; similar cost, inferred), EDNS (OPT sits in
  the additional section, which the parser never reaches), and DoH/DoT (out of scope per report 10).
  The TC (truncated) bit is not checked: the header mask `0xf8` covers QR and opcode only, and no case tests
  TC=1. A truncated response is parsed and its complete RRs are learned. The rest of the answer comes back over
  TCP 53, which is not parsed, so enforcement under-learns and fails closed.
  `nss-resolve` hosts route lookups through systemd-resolved, so learning there is host-wide, not per-socket
  (report 10 §1.2 B). Per-socket attribution by socket cookie was not part of this spike.
- **Kernel tiers** (same caveat as spike 0.6):

  | kernel | status |
  |---|---|
  | RHEL/Alma 9.8 (5.14.0-687) | verified (172165 insns, 16/16) |
  | Debian 12 (6.1) | verified |
  | Fedora 45 (7.2) | verified |
  | upstream 5.14, RHEL 9.0–9.7, Ubuntu 22.04 (5.15), SLES 15 SP4/5 | untested |

  The program needs only bounded loops (5.3), `bpf_skb_load_bytes` in `cgroup_skb` (available before 5.3; from memory, not checked), and hash and
  array maps. It needs no BTF-typed helpers, no LSM, no `bpf_loop` and no iterators. So older verifiers are a
  smaller risk here than in spike 0.6. That is an inference; it has not been checked.

## Reproduce
```
dnsparse/build.sh
limactl start --name=sp-05-alma9 --cpus=4 --memory=4 --mount-none --tty=false template:almalinux-9
dnsparse/host-run.sh sp-05-alma9 alma9          # -> results/raw/dnsparse-alma9.txt
limactl delete -f sp-05-alma9                   # then the same for debian-12 / fedora
```
