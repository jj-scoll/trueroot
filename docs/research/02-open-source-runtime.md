# 02 — Open-source Linux runtime detection, enforcement and telemetry

**Reader:** the person designing a Rust, single-binary, open-source Linux endpoint agent. **Doc type:** landscape audit + gap analysis. **Out of scope:** commercial EDRs, kernel primitives as such (IMA/fapolicyd/LSM internals), threat landscape, operator stories, AI-agent security. Those belong to the other five reports.

**Date of research:** 2026-11-24. **Method:** I pulled GitHub API metadata (licence, language, last push, latest release, contributor count) for 45 repos in one scripted pass on 2026-11-24. I read READMEs and licence files through `gh api`, read project docs with WebFetch, and used web search to find tools.

**Labels:** **[V]** means verified: I read the source. **[I]** means inferred: my reasoning, or a search snippet I did not open. Contributor counts come from the GitHub contributors API with `anon=1`, so they include anonymous committers and are upper bounds. Footprint (CPU and RAM) was **not measured** for any tool, and I quote no footprint numbers.

---

## 1. Landscape table

D/E/C = Detect / Enforce (block before or during the operation) / Collect (telemetry only). Health uses the latest release and last push as of 2026-11-24, from the GitHub API [S1] unless noted.

### 1a. eBPF and kernel runtime-security agents

| Tool | D/E/C | Sensor tech | Lang | Licence | Single binary? | Target | Rule language / offline testable? | Health | Can't do | Source |
|---|---|---|---|---|---|---|---|---|---|---|
| **Falco** (CNCF graduated, Sysdig-originated) | D + C | modern eBPF (CO-RE) or kmod. The legacy eBPF probe and gVisor engine were **removed in 0.44** [V][S3]. Plugins add other sources (CloudTrail, k8s audit, Okta) [V][S2] | C++ / C (libs) | Apache-2.0 [V] | Yes, but the kmod path needs a driver matching the kernel. The 0.43 drivers are **incompatible** with 0.44 userspace [V][S3] | K8s first; host packages exist [I] | Falco YAML rules plus macros. **Partly testable offline:** a `replay` engine reads `.scap` captures (`engine.kind=replay`) [V][S4]. There is **no official rule-unit-test harness**: `falcosecurity/testing` is a live end-to-end suite [I][S5] | 0.45.2 (2026-10-29), 284 contributors, very active | No blocking. Response is delegated to **Falco Talon**, whose last release was v0.3.0 (2025-02-05), so it looks stale [V][S1] | S1–S5 |
| **Tetragon** (Cilium / Isovalent → Cisco) | D + E + C | eBPF kprobes, tracepoints, uprobes and LSM hooks | Go + C | Apache-2.0 [V] | Agent + `tetra` CLI. A systemd tarball package exists [V][S6] | K8s first. In standalone mode some filters rely on pod/namespace concepts [I][S6] | `TracingPolicy` YAML (CRD in K8s, files on bare hosts) [V][S6]. No offline replay found [I] | v1.8.0 (2026-10-30), 212 contributors | Enforcement is **Override** (return an error from a syscall or security function) and **Signal** (SIGKILL). A SIGKILL during `write()` does not guarantee the data is not written [V][S7]. The threat model says root can unload or disable it, and it **does not state fail-open/closed behaviour** [V][S8] | S6–S8 |
| **Tracee** (Aqua) | D + C | eBPF | Go + C | Apache-2.0 [V] | Yes (also Docker / Helm) | Containers and K8s first: the quickstart is Docker then Helm [V][S9] | Signatures in Go (Rego historically) [I]. A 2025 thesis built a pySigma→Tracee backend [I][S10] | **Last release v0.24.1 (2025-11-19): a year with no release**, though there were 100+ commits in 2026 [V][S1] | No enforcement [I] | S1, S9, S10 |
| **KubeArmor** (CNCF sandbox, AccuKnox) | E + D | Enforcement through AppArmor, SELinux or **BPF-LSM**; telemetry through eBPF [V][S11] | Go | Apache-2.0 | Daemon; systemd mode for VMs and bare metal [V][S12] | K8s first (it is in the name). VM/bare-metal mode exists, with "limited support for viewing loaded policies" [I][S12] | KubeArmorPolicy / HostPolicy YAML. No offline test found [I] | v1.7.7 (2026-11-24), 152 contributors | BPF-LSM needs kernel 5.8+ with LSM enabled at boot. AppArmor is the fallback [I][S12] | S11, S12 |
| **Kubescape node-agent** (CNCF) | D | eBPF, using Inspektor Gadget image-based gadgets [V][S13] | Go | Apache-2.0 | DaemonSet | **K8s only** ("Kubernetes runtime security agent") [V][S13] | CEL-style rules plus app profiles [I] | v0.3.358 (2026-11-24) | No bare host, no desktop | S13 |
| **Inspektor Gadget** (CNCF sandbox, Microsoft) | C (framework) | eBPF gadgets packaged as **OCI images**, with WASM post-processing [V][S14] | Go + C | Apache-2.0 | `ig` binary runs on a bare Linux host [V][S14] | K8s and standalone | Not a rule engine | v0.58.0 (2026-11-04). First CNCF security audit published 2026-06 [V][S14] | Toolkit only: no detection content | S14 |
| **bpftrace** | C (ad hoc) | eBPF | C++ | Apache-2.0 | Yes | Any | One-liner DSL | v0.27.1 (2026-10-24) | Not a security agent: no rules, no outputs pipeline | S1 |
| **Kunai** (CIRCL) | D + C (+ kill) | eBPF via Aya. The probes and userland ship as **one static binary** [V][S15] | **Rust** | GPL-3.0 | **Yes** [V][S15] | Bare hosts; container-aware | Own YAML detection/filter rules, IoC matching, YARA, and actions such as killing a process [V][S16] | **v0.7.0-rc.1 (2026-03-11)**, only 5 contributors: small bus factor [V][S1] | No pre-execution blocking (kill only) [I] | S15, S16 |
| **Rustinel** (one maintainer: 458 of ~600 commits) | D (+ kill) | eBPF on Linux, ETW on Windows, ES on macOS [V][S17] | **Rust** | Apache-2.0 | Yes | Windows, Linux, macOS endpoints | **Sigma + YARA + IOC** on Sysmon-style fields. ECS NDJSON alerts. **`capture` / `replay` offline rule testing**, plus `sigma doctor` [V][S17] | v1.11.0 (2026-11-08), created 2026-01 | Linux telemetry is process, network, file and DNS only. "No anti-tamper, no pre-execution blocking." BPF-LSM blocking is **rejected by design**. Kill is post-hoc SIGKILL through a pidfd [V][S18] | S17, S18 |
| **owLSM** (Cybereason / LevelBlue) | **E** + D | **eBPF LSM, stateful across consecutive hooks** [V][S19] | C | GPL-2.0 | Binary + `rules_generator`. 10–50 s startup while the verifier runs [V][S19] | Linux hosts ("cloud support will come") | **Sigma-structured rules** with `action: BLOCK_EVENT / KILL_PROCESS` and owLSM event types, so it reads as a Sigma dialect rather than drop-in SigmaHQ rules [I][S19]. Has unit and integration tests, but no replay of recorded telemetry found [I] | v0.13.0 (2026-11-18), created 2026-01, about 3 contributors, all from the vendor [V][S1] | Kernel ≥5.14 (x86_64) or ≥6.4 (arm64). Anti-tamper covers a list of protected PIDs only [V][S19] | S19 |
| **Bombini** | E + D | BPF-LSM via Aya. Rules are compiled into eBPF maps and filtered in the kernel. It sees io_uring and BPF-program activity [V][S20] | **Rust** | Apache-2.0 | **Static musl binary** + BPF objects [V][S20] | Hosts and K8s | Own YAML "detectors" with one language for detection and sandboxing [V][S20] | v1.2.0 (2026-11-07), 6 contributors | Linux 6.2+ with BPF-LSM. Docs don't say what happens when the agent stops [V][S21] | S20, S21 |
| **AegisBPF** | E | BPF-LSM; audit-only fallback [V][S22] | C++20 | Apache-2.0 | Yes | Hosts and K8s | Own policy format | v0.9.0 (2026-07-03). Self-declared "substantial generative AI assistance" and no external audit [V][S22] | Maturity unproven | S22 |
| **Pulsar** (Exein) | D | eBPF | **Rust** | Apache-2.0 (userspace) / GPL-2.0 (eBPF) [V][S23] | `pulsard` + `pulsar` CLI | IoT / embedded focus | TOML rules with a condition DSL [V][S23] | rolling "dev" tag, 25 contributors | No enforcement | S23 |
| **SeaBee** (NSA) | E (self-protection) | BPF-LSM protecting *other* eBPF tools' maps and programs from root [V][S24] | **Rust** | NOASSERTION in the API | daemon + `seabeectl` | Hosts | Key-signed policy | v1.2.0 (2025-11-03), last push 2026-09 | A framework, not an agent. Its policy API is unstable [V][S24] | S24 |
| **Sysmon for Linux** (Microsoft) | C | eBPF via SysinternalsEBPF. BTF, or offset autodiscovery when BTF is absent [V][S25] | C | MIT (SysinternalsEBPF: LGPL-2.1) | Package | Linux servers | Sysmon XML config. Output goes to **syslog**, and large events need syslog tuning [V][S25] | 1.6.0 (2026-11-06), 19 contributors | Narrower event set than Windows Sysmon [I][S26]. No detection, no blocking | S25, S26 |
| **Elastic eBPF** (`elastic/ebpf`) | C | eBPF (5.10.16+) or tracefs fallback. Also host-isolation eBPF [V][S27] | C | GPL-2.0 / BSD (eBPF code) + non-GPL userspace [V][S27] | Library | Feeds Elastic Defend, which is **closed** [I] | n/a | repo active, but no tagged release since 2022 [V][S1] | Only the sensor parts are open | S27 |
| **Red Canary eBPF sensor** | C | eBPF | C | GPL-2.0 | Library | — | — | last push 2026-06 [V][S1]. `oxidebpf` (Rust) is **archived** [V][S1]. Red Canary became part of **Zscaler on 2025-08-01** [V][S28] | Sensor parts only | S1, S28 |
| **Datadog Workload Protection (CWS)** | D + E (kill) | eBPF, with a ptrace mode for environments without eBPF [V][S29] | Go + C | **Apache-2.0** (whole `datadog-agent`) [V][S1] | Agent | Hosts and K8s | **SECL** rule language with a parser, model and validators under `pkg/security/secl` [V][S29]. Kill needs enforcement enabled [I][S30] | 7.86.0 (2026-11-23), 983 contributors | In practice needs the Datadog SaaS for rules and signals [I] | S29, S30 |
| **Elkeid** (ByteDance) | D + C (+ RASP) | **Kernel module** (GPLv2) + agent plugins [V][S31] | Go / C / Rust plugins | Apache-2.0 + GPLv2 driver [V][S31] | No: agent + plugins + server + message queue | Large server fleets | Server-side | **Last release 2024-12** (marked a test build), last commit 2026-04 [V][S1] | Needs a heavy backend; kernel-module risk | S31 |

### 1b. Host telemetry, query and DFIR platforms

| Tool | D/E/C | Sensor tech | Lang | Licence | Target | Rules / offline? | Health | Can't do | Source |
|---|---|---|---|---|---|---|---|---|---|
| **osquery** | C (+ D via scheduled SQL) | Polling tables. Evented tables use **Audit** (default on Linux) or **BPF** (`--enable_bpf_events`, kernel ≥4.18) [V][S32] | C++ | Apache-2.0 **OR** GPL-2.0 [V][S1] | Servers and desktops (Linux, macOS, Windows) | SQL packs. Queries can be run locally [I] | 5.24.1 (2026-10-29), 557 contributors | The audit backend **conflicts with auditd** [V][S32]. BPF covers only process and socket events [I][S32]. No blocking | S32 |
| **Fleet** | management for osquery | — | Go | Mixed: `ee/` under a commercial licence, other portions open [V][S1] | Desktops and servers, MDM | — | v4.96.0 (2026-11-24) | Needs MySQL + Redis backend [I] | S1 |
| **Wazuh agent 4.x** | C (+ D via rootcheck/SCA) + scripted active response | inotify / auditd who-data FIM, logcollector, syscollector, rootcheck, SCA [V][S33] | C / C++ | GPL-2.0; the **5.0 engine is AGPL-3.0** [V][S34] | Servers and desktops | Rule evaluation happens on the **manager** (analysisd/engine) [I] | 4.14.11-rc2 (2026-11-18) | Multiple daemons, not a single binary (src tree has `syscheckd`, `logcollector`, `os_execd`, `rootcheck`, `remoted` …) [V][S35]. Prevention is post-hoc active-response scripts | S33–S35 |
| **Wazuh agent 5.0** | as 4.x | New **HTTPS transport on 1517/TCP** with signed bearer tokens and local queueing [V][S33]. Beta 5 changelog says FIM who-data now defaults to **eBPF** [I][S36]. Filebeat replaced by a shared-library indexer connector [I][S36] | C / C++ | as above | as above | Engine on the manager | **Still pre-release:** v5.0.0-rc2 (2026-10-30). No GA found [V][S1]. The standalone `wazuh-agent` rewrite repo says "**not functional**" and its last real commit was 2025-06 [V][S37] | Same multi-daemon C agent, still in `wazuh/wazuh` | S1, S33, S36, S37 |
| **Velociraptor** (Rapid7 since 2021) | C + DFIR hunts (+ D via event artifacts) | VQL. `watch_ebpf` uses an **embedded Tracee fork** [V][S38] | Go | AGPL-3.0 [V][S1] | Hosts and desktops | VQL artifacts | v0.77.4 (2026-11-23), 146 contributors. Acquired by Rapid7 2021-04 [V][S39] | Needs its server for fleet use. Not a blocking agent | S38, S39 |
| **auditd / audit-userspace** | C | kernel audit subsystem | C | GPL-2.0 | Any | audit rules (no detection logic) | v4.2.1 (2026-07-29) | Raw format is hard to use; load on busy hosts [I] | S1 |
| **laurel** | C (enrichment) | auditd plugin → enriched JSON with parent-process context [V][S40] | **Rust** | GPL-3.0 | Any | — | v0.8.2 (2026-07-17) | Inherits auditd's limits | S40 |
| **go-audit** (Slack) | C | audit netlink, replacing auditd | Go | MIT | Any | — | v1.2.2 (2026-06-22), 18 contributors | Same | S1 |
| **Auditbeat / Elastic Agent** | C | auditd netlink, FIM, system module | Go | Apache-2.0 outside `x-pack`, Elastic License inside [V][S41] | Hosts | — | Beats v9.4.10 | Needs the Elastic stack. Elastic Defend (the actual EDR) is closed [I] | S41 |
| **LKRG** (Openwall) | D + E (kernel integrity) | **Loadable kernel module** checking kernel integrity and exploit indicators (credentials, task tree) [V][S42] | C | GPL-2.0 [V] | Any kernel (DKMS) | Module parameters. Default enforcement is **kernel panic**, and the docs recommend `profile_enforce=0` (log only) when testing [V][S42] | 1.0.0 (2025-09-02); 1.0.1 (2026-04-23) adds Linux 6.19 / 7.0 [V][S43] | Out-of-tree module: breaks on new kernels until it is ported | S42, S43 |
| **ClamAV** (Cisco Talos) | D + E (files) | `clamonacc`, which blocks through **fanotify permission events** [V][S44] | C (+ Rust parts) | GPL-2.0 | Desktops and mail/file servers | Signatures + YARA subset | 1.5.5 (2026-11-18) | Docs warn whole-filesystem watches **can lock up the system**. It needs a self-exclusion to avoid scan loops. Prevention is disabled if inotify is on, and blocking fails above 4 GB on some kernels [V/I][S44][S45] | S44, S45 |
| **YARA / YARA-X** (VirusTotal) | D (content) | library + CLI | C / **Rust** | BSD-3 | Any | YARA rules. YARA-CI exists | **YARA-X 1.0 stable 2025-06-04; YARA moved to maintenance mode** [V][S46]. YARA-X v1.24.0 (2026-11-20) | Pattern matching only; needs a host agent to drive it | S46 |
| **Atomic Red Team** (Red Canary / Zscaler) | test content | — | — | MIT | Any | Atomic tests | active (pushed 2026-11-23) [V][S1] | Emulation, not defence | S1, S28 |
| **Network app firewalls** (OpenSnitch, Portmaster, Little Snitch for Linux) | E (network only) | eBPF / nfqueue | Go+Python / Go / Rust | GPL-3.0 / GPL-3.0 / **eBPF + UI GPL-2.0, backend closed** [V][S47] | **Desktops** | per-app allow/deny | OpenSnitch v1.8.0 (2025-12); Portmaster v2.2.9 (2026-11); Little Snitch Linux released 2026-04 [V][S1][S47] | Network only. Little Snitch says it "is not a security tool" and can be bypassed by flooding eBPF tables [V][S47] | S1, S47 |

---

## 2. What the open-source ecosystem does well

1. **eBPF collection is solved and well documented.** At least ten maintained projects stream process, file and network events with CO-RE (Falco, Tetragon, Tracee, Kunai, Rustinel, Bombini, Pulsar, Sysmon for Linux, IG, Datadog CWS) [V][S1]. A new agent does not need to invent its sensor. Aya-based Rust sensors (Kunai, Bombini, Rustinel) prove the **Rust single-static-binary** shape works [V][S15][S17][S20].
2. **Kubernetes runtime detection is mature.** Falco (graduated), Tetragon, KubeArmor and Kubescape all ship pod-aware enrichment and Helm installs [V][S2][S6][S11][S13].
3. **Fleet query and DFIR are strong.** osquery + Fleet and Velociraptor give SQL/VQL interrogation of desktops and servers with large communities (557 and 146 contributors) [V][S1].
4. **Content scanning has a modern core.** YARA-X is stable, in Rust, and the primary YARA line [V][S46]. It embeds naturally in a Rust agent.
5. **BPF-LSM enforcement went from idea to multiple implementations in 2025–26.** KubeArmor, Tetragon (override), owLSM, Bombini, AegisBPF and SeaBee all exist [V][S11][S7][S19][S20][S22][S24].
6. **Sigma is the de facto shared detection format**, and three runtime tools now consume Sigma or something Sigma-shaped on Linux: Rustinel (stock Sigma), owLSM (Sigma dialect) and a Tracee backend from academia [V][S17][S19][I][S10].

## 3. Structural shortfalls (with evidence)

**3.1 Kubernetes bias; desktops are neglected.**
- Kubescape node-agent is K8s-only [V][S13]. KubeArmor's VM mode has limited policy visibility [I][S12]. Some of Tetragon's standalone filtering relies on pod/namespace concepts [I][S6]. Tracee's quickstart is Docker then Helm [V][S9]. Falco's response companion Talon targets K8s and has been stale since 2025-02 [V][S1].
- The only open-source tools that explicitly target **Linux desktops** are network firewalls (OpenSnitch, Portmaster, Little Snitch) and ClamAV [V][S47][S44]. None of the eBPF security agents I found documents a desktop profile: interactive users, browsers, IDEs, Flatpak or suspend/resume [I].

**3.2 Detection without prevention is the norm.**
- Falco, Tracee, Sysmon for Linux, osquery, Velociraptor, Kunai and Pulsar detect or collect. Kunai and Rustinel only kill **after** the fact [V][S16][S18].
- Rustinel documents that it **chose not to** use BPF-LSM even though it is available [V][S18].
- Tetragon's enforcement is override/SIGKILL, and its docs warn that SIGKILL alone doesn't stop a `write()` [V][S7].
- Wazuh "prevention" is active-response scripts run after the manager correlates [I][S33].
- owLSM's own README says the founders built it because Falco, Tetragon and KubeArmor offer "little to no prevention", and enforcement policies lack substring, regex and command-line matching [V][S19]. That is a vendor claim, but it matches the table.

**3.3 Tools that need a big backend.**
- Wazuh needs manager + indexer + dashboard, and rule evaluation happens on the manager [I][S33][S36].
- Fleet needs MySQL + Redis [I]. Elkeid needs AgentCenter + MQ [V][S31]. Elastic needs Elasticsearch/Kibana [I]. Datadog CWS is open code, but its practical use is SaaS [I][S29].
- Local-first tools exist (Kunai, Rustinel, Falco, Tetragon JSON export, laurel) but have no fleet story.

**3.4 No shared *enforcement* format, and Linux Sigma content is thin.**
- Every enforcement tool has its own language: TracingPolicy, KubeArmorPolicy, Bombini detectors, AegisBPF policies, owLSM's Sigma dialect, SECL [V][S6][S11][S19][S20][S22][S29].
- There is no pySigma backend for Falco, Tetragon or osquery [I][S10].
- **SigmaHQ ships 211 Linux rules against 2,427 Windows rules (about 11.5×)**, by my count of `rules/linux/**.yml` vs `rules/windows/**.yml` in SigmaHQ/sigma master on 2026-11-24 [V][S48]. The Linux set breaks down as process_creation 123, auditd 53, builtin 22, file_event 8, network_connection 5. Only 13 rules cover file and network behaviour.

**3.5 Offline rule testing is rare and enforcement testing is absent.**
- Rustinel has first-class `capture` / `replay` with cross-platform replay [V][S17]. Falco can replay `.scap` files but has no official rule-assertion harness [V][S4][I][S5]. YARA has YARA-CI [V][S46].
- I found **no tool that lets you replay recorded telemetry against an *enforcement* policy** to see what it would have blocked (Tetragon, KubeArmor, owLSM, Bombini, AegisBPF) [I]. LKRG's own advice is to run with enforcement downgraded to logging first, which shows the gap from the operator's side [V][S42].

**3.6 Poor or undeclared fail-safety.**
- Tetragon's threat model concedes root can unload it, and it does not say whether enforcement fails open or closed [V][S8].
- Bombini's docs don't state agent-stop behaviour [V][S21]. Rustinel: "no anti-tamper", and queues shed events [V][S18].
- ClamAV's on-access blocking can lock up a system if scoped wrong [V][S44]. LKRG defaults to **kernel panic** [V][S42].
- Falco 0.44 requires redeploying drivers in lockstep with userspace [V][S3].
- eBPF itself loses events under load, truncates data, has TOCTOU races and misses probes, per Trail of Bits [V][S49].
- Self-protection exists only as a separate NSA framework (SeaBee) or as owLSM's PID list [V][S24][S19].

**3.7 Project-health and bus-factor risk in the newest, most relevant tools.**
- Rustinel is mostly one maintainer. Kunai has 5 contributors and its latest release is an rc from March 2026. owLSM has about 3 vendor contributors. Bombini has 6 [V][S1].
- Tracee has had no release for 12 months [V][S1]. `oxidebpf` and `ebpfguard` (Rust) are archived [V][S1].
- Wazuh 5.0 is still RC, and its standalone agent rewrite is non-functional [V][S1][S37].

---

## 4. Gaps we could fill

**Conventional approach (the thing to beat):** stack Falco or Tetragon for runtime, osquery or a Wazuh agent for inventory/FIM, auditd + laurel for audit, and ClamAV for files, then ship everything to a SIEM. This is essentially the requester's current desktop. It yields five agents, five rule languages, detection without prevention, and nobody owning failure modes.

**Closest prior art:** Rustinel (Rust, Sigma+YARA, local, replay, but **no prevention by design**) and owLSM (Sigma-dialect prevention in BPF-LSM, but C, a vendor dialect, no replay, desktop not a goal). The requester's agent is only differentiated if it lands in the space between those two.

Each gap lists the generation move that produced it, an evidence label (SHIPPED / PROVEN-PARTS / EXPERIMENTAL / THEORETICAL) and a kill criterion.

### G1. One Sigma rule → userspace detection **and** in-kernel prevention, with semantics proven equal
- **Gap.** No tool takes stock SigmaHQ-format rules and enforces a provably equivalent subset in BPF-LSM while evaluating the full rule in userspace. owLSM uses a dialect and compiles through its own generator. Rustinel refuses to block. Bombini and Tetragon have their own languages.
- **Who suffers.** Teams that write detections once in Sigma and then must hand-translate them into TracingPolicy or KubeArmor YAML, losing regex, command-line and parent context [V][S19].
- **Evidence.** §3.2 and §3.4.
- **Why unfilled.** Kernel-side evaluation has hard limits: instruction caps, 512-byte stack, no locks [V][S49]. Full Sigma (regex, `|contains|all`, correlation) does not fit. Everyone either restricts the language (Bombini, Tetragon) or forks it (owLSM).
- **Origin: Combination + cross-domain transfer.** Compilers use translation validation and differential testing (CompCert, Csmith) to prove an optimised lowering matches a reference. Here the **reference interpreter already exists**: the requester's Rust Sigma engine, parity-tested against Wazuh 5.0. The plan:
  - Lower the decidable-at-hook subset (exact, prefix, suffix, small `contains` sets on image, parent image, command line and path) into BPF-map lookups. Bombini already proves rules-as-maps works [V][S20].
  - Differentially test the kernel verdict against the userspace verdict on every captured event in CI.
  - Rules or fields outside the subset are automatically tagged "detect-only" with a reason, in the style of `sigma doctor`.
- **Fit with assets.** Very high. It reuses the Sigma engine as the oracle and the CI parity discipline. Kernel 7.3 with BPF-LSM active on the requester's desktop is a ready testbed.
- **Label:** PROVEN-PARTS. BPF-LSM blocking, rules-in-maps and the Sigma engine all exist. The novel part is the **verified lowering with automatic subset classification**.
- **Kill criterion (cheap).** Take SigmaHQ `rules/linux/process_creation` (123 rules [V][S48]) and classify how many are expressible at `bprm_check_security` with fields available at that hook. If fewer than ~30% fit, G1 shrinks to a niche.
- **Difficulty:** L.

### G2. "Plan before apply" for enforcement: replay a week of real telemetry against a block policy
- **Gap.** No enforcement tool shows what a policy *would have blocked* on this machine's recorded history [I]. Rustinel replays detection only [V][S17]. Falco replays captures but has no enforcement [V][S4].
- **Who suffers.** Anyone afraid to flip enforcement on, especially on desktops, where one bad rule breaks the browser or IDE. LKRG and ClamAV both push operators into log-only first because the blast radius is unknown [V][S42][S44].
- **Origin: Cross-domain transfer.**
  - `terraform plan`, from infra-as-code, which the requester already uses daily.
  - Feature-flag "shadow mode" and database `EXPLAIN`.
  - Enforcement becomes a reviewed diff: "this rule would have denied 14 events from 3 binaries; here they are".
- **Fit.** High. It is the same capture format and engine as G1, and the parity-in-CI culture extends naturally to "policy PRs show a block diff".
- **Label:** PROVEN-PARTS. Capture/replay exists (Rustinel); the novel part is replay **against the lowered kernel subset** with a diff output.
- **Kill criterion.** Record 7 days of exec/open/connect on the requester's desktop and replay one 20-rule policy. If the event volume makes replay take longer than about a minute per day of data, the UX fails. Measure end to end, not just the evaluator.
- **Difficulty:** M.

### G3. Declared, tested failure semantics plus self-protection
- **Gap.** No open-source agent publishes a failure-mode table (agent crash, OOM, ring-buffer overflow, verifier rejection after a kernel update, config corruption, root tamper) with the expected behaviour for each and a test proving it.
- **Who suffers.** Everyone, after the CrowdStrike 2024 episode. On Linux specifically: ClamAV lockups, LKRG's default panic, Falco's driver lockstep [V][S44][S42][S3].
- **Evidence.** Tetragon and Bombini docs are silent on fail-open/closed [V][S8][S21]. eBPF event loss is unavoidable under load [V][S49].
- **Why unfilled.** It is unglamorous, and K8s tools assume the orchestrator restarts them.
- **Origin: Cross-domain transfer + revival.**
  - Safety-critical engineering (IEC 61508 "defined safe state") and avionics BITE (built-in test equipment) suggest:
    - every failure maps to a declared state;
    - continuous **self-test canaries**: the agent fires a benign synthetic exec, open and connect every N seconds and alarms if it doesn't see its own events. That is Atomic Red Team turned into a heartbeat.
  - Revival: hardware watchdog / dead-man timers.
  - Compose with SeaBee-style BPF-LSM protection of the agent's own maps and programs [V][S24].
  - Kernel fact [I]: BPF links pinned in bpffs survive their loader exiting. Pinning makes enforcement persist through an agent crash (fail-closed for policy, fail-open for new rules), which is a choice the agent should **declare**.
- **Fit.** Medium-high. Rust helps with the crash class. The requester's guardrail philosophy (broodhall) is the same idea at the AI-agent layer.
- **Label:** PROVEN-PARTS. Canary self-tests on endpoints are, as far as I found, not shipped in open source [I].
- **Kill criterion.** On kernel 7.3, `kill -9` a BPF-LSM agent whose links are pinned and check whether denials continue. If they do not, the persistence design needs a separate pinned "warden" process. This is cheap: about an hour.
- **Difficulty:** L.

### G4. Desktop on-access file prevention that does not lock up the machine
- **Gap.** ClamAV is the only open-source on-access blocker. It uses fanotify permission events with documented lockup, loop and 4 GB caveats [V][S44][S45]. Rustinel scans executables at process creation, which is after exec [V][S17]. No Rust agent embeds YARA-X behind a pre-exec gate.
- **Who suffers.** Linux desktop users who want "AV that blocks" (the requester runs ClamAV fanotify today) and compliance regimes that require it.
- **Origin: First-principles decomposition.**
  - The requirement isn't "scan every open". It is "never execute or map executable content that matches a signature".
  - So gate only `bprm_check_security` and `mmap_file(PROT_EXEC)` via BPF-LSM, plus a first-open-after-write check.
  - Cache verdicts keyed on (dev, inode, i_version) or an fs-verity/IMA digest.
  - Scan in-process with YARA-X [V][S46], so no clamd socket round-trip.
  - Revival: Windows AV's old "scan-on-close" trick, so content is scanned when written rather than when read.
- **Fit.** High for the desktop target; it replaces ClamAV's on-access path and keeps ClamAV signatures optional.
- **Label:** PROVEN-PARTS. BPF-LSM can't sleep, so it can't wait for a userspace scan. The novel part is the **deny-until-cached-clean** protocol: deny with EPERM or EAGAIN on cache miss, scan asynchronously, let the caller retry. That needs UX proof [I].
- **Kill criterion.** Prototype the exec gate. Measure the cold-cache latency of `code` or `firefox` starting under deny-on-miss with async YARA-X scan, end to end from exec to window. If it exceeds about 1 s, fall back to a fanotify permission path for exec only.
- **Difficulty:** M–L.

### G5. Linux detection content and a common field taxonomy (a reframe: not a sensor gap)
- **Gap.** Linux Sigma rules are about 8.7% of the Windows count. Only 13 cover file or network behaviour [V][S48]. Field names diverge across Sysmon-for-Linux, auditd, ECS, Falco and Tetragon.
- **Who suffers.** Every Linux SOC: a perfect sensor fires nothing without rules.
- **Origin: Reframe.** The biggest detection gap may be content plus a shared mapping, not another agent.
- **Fit.** Very high: the detection-as-code repo with CI parity is exactly the vehicle. Rustinel and owLSM consumers would benefit too.
- **Label:** SHIPPED (pattern). This is SigmaHQ's own model; the gap is volume and a Linux taxonomy.
- **Kill criterion.** None needed. The count is the evidence.
- **Difficulty:** M (ongoing).

### G6. Local detection that also speaks the Wazuh 5.0 agent protocol
- **Gap.** Wazuh's agent does no local rule evaluation [I]. Its standalone rewrite is marked non-functional [V][S37]. 5.0 introduces a new, documented HTTPS/1517 agent API [V][S33]. A Rust agent that detects and prevents locally, and enrols to a Wazuh manager as a first-class agent, would give Wazuh shops a migration path without new backend infrastructure.
- **Origin: Combination.**
- **Fit.** High: Wazuh 5.0 manager, a parity-proven engine, and ECS export are already in place.
- **Label:** EXPERIMENTAL. 5.0 is still RC2, so the protocol may move [V][S1].
- **Kill criterion.** Read the 5.0 agent API spec and find out whether enrolment and event ingest work without proprietary steps. If the manager expects 4.x-style module messages (syscheck, syscollector schemas) for its dashboards to work, the scope grows.
- **Licence caution.** The Wazuh 5.0 engine is **AGPL-3.0** [V][S34]. A clean-room reimplementation is fine; code derived from the engine would pull AGPL into the agent [I].
- **Difficulty:** M.

### G7. (Edge of scope) Process provenance from AI-agent tool calls into kernel telemetry
None of the runtime tools carries "which agent session or tool call spawned this process tree" [I]. broodhall already sees tool calls at the user layer. Stamping a cgroup or env marker that the kernel sensor propagates would let one rule say "block `curl | sh` only when the ancestor is an AI-agent tool call". The dev-workstation report covers this space, so this is listed only for fit. **Difficulty:** M.

### Recommendation (on fit, not evidence)
Build **G1 + G2 as one product core**: one capture format, one Sigma engine as oracle, a kernel-lowering pass, and a replay-diff. Wrap it in **G3**'s declared failure model. Ship **G4** as the first desktop-visible feature, and **G5** continuously.

- **What would change my mind:** if the G1 kill test shows fewer than ~30% of Linux Sigma process rules are hook-expressible, prevention via Sigma is a niche. In that case, contribute replay-diff and failure semantics to Rustinel or owLSM rather than starting a new agent.
- **Fallback if BPF-LSM lowering stalls:** userspace Sigma + post-hoc pidfd kill (Rustinel's pattern [V][S18]), with fanotify exec permission events for the file path.

First milestone:

```
capture (Aya eBPF: exec/open/connect)  ──►  NDJSON corpus (7 days, desktop)
                                              │
            SigmaHQ linux rules ──► Rust engine (oracle) ──► verdicts A
                                │
                                └─► lowering pass ──► map-encoded subset ──► BPF-LSM sim (userspace) ──► verdicts B
                                                                          │
                                         CI: assert A==B on lowered rules; report "detect-only: <reason>" for the rest
                                         CLI: `plan` = diff of B vs. allow-all over the corpus
```

---

## 5. Sources

- S1. GitHub REST API pulls (repo metadata, releases, contributors, licence, README) run 2026-11-24 for all repos named in §1, e.g. https://api.github.com/repos/falcosecurity/falco , https://github.com/wazuh/wazuh/releases , https://github.com/aquasecurity/tracee/releases , https://github.com/falcosecurity/falco-talon/releases
- S2. Falco event sources: https://falco.org/docs/concepts/event-sources/
- S3. Falco 0.44.0 release blog: https://falco.org/blog/falco-0-44-0/ (and 0.43.0: https://falco.org/blog/falco-0-43-0/)
- S4. Falco default config showing the `replay` engine: https://github.com/falcosecurity/falco/blob/master/falco.yaml
- S5. falcosecurity/testing: https://github.com/falcosecurity/testing (search snippet, not opened)
- S6. Tetragon package install: https://tetragon.cilium.io/docs/installation/package/ ; Thoughtworks radar: https://thoughtworks.com/en-au/radar/tools/tetragon (search snippets)
- S7. Tetragon enforcement concepts: https://tetragon.io/docs/concepts/enforcement/
- S8. Tetragon threat model: https://tetragon.io/docs/threat-model/
- S9. Tracee README: https://github.com/aquasecurity/tracee
- S10. pySigma→Tracee thesis (TH Köln 2025): https://www.dn.th-koeln.de/wp-content/uploads/2025/04/Masterarbeit-Henrik-Wittemeier.pdf (snippet)
- S11. KubeArmor README: https://github.com/kubearmor/KubeArmor
- S12. KubeArmor deployment models / support matrix: https://github.com/kubearmor/KubeArmor/blob/main/getting-started/deployment_models.md ; https://github.com/kubearmor/KubeArmor/blob/main/getting-started/support_matrix.md (snippets)
- S13. Kubescape node-agent README: https://github.com/kubescape/node-agent
- S14. Inspektor Gadget: https://github.com/inspektor-gadget/inspektor-gadget ; CNCF project page https://www.cncf.io/projects/inspektor-gadget/ ; audit blog https://cncf.io/blog/2026/06/03/inspektor-gadget-results-from-the-first-security-audit/
- S15. Kunai README: https://github.com/kunai-project/kunai
- S16. Kunai docs landing: https://why.kunai.rocks/
- S17. Rustinel README: https://github.com/Karib0u/rustinel ; Help Net Security 2026-05-11: https://www.helpnetsecurity.com/2026/05/11/rustinel-open-source-endpoint-detection-windows-linux/
- S18. Rustinel docs: coverage.md, active-response.md, limitations.md in https://github.com/Karib0u/rustinel/tree/main/docs
- S19. owLSM README and Rules/README: https://github.com/Cybereason-Public/owLSM ; https://cybereason-public.github.io/owLSM/
- S20. Bombini README: https://github.com/bombinisecurity/bombini
- S21. Bombini book: https://bombinisecurity.github.io/bombini/
- S22. AegisBPF README: https://github.com/ErenAri/Aegis-BPF
- S23. Pulsar README: https://github.com/exein-io/pulsar
- S24. SeaBee README: https://github.com/NationalSecurityAgency/seabee ; https://code.nsa.gov/seabee
- S25. Sysmon for Linux README: https://github.com/microsoft/SysmonForLinux
- S26. Sysmon for Linux launch / event list: https://linuxsecurity.com/features/lead-microsoft-engineer-kevin-sheldrake-brings-sysmon-to-linux (snippet)
- S27. elastic/ebpf README: https://github.com/elastic/ebpf
- S28. Zscaler on Red Canary joining: https://www.zscaler.com/blogs/product-insights/redcanary-joining-zscaler
- S29. datadog-agent `pkg/security` tree: https://github.com/DataDog/datadog-agent/tree/main/pkg/security
- S30. Datadog Workload Protection actions: https://docs.datadoghq.com/security/workload_protection/detect_and_monitor/agent_rules/variables_and_actions/ (snippet)
- S31. Elkeid README: https://github.com/bytedance/Elkeid
- S32. osquery process auditing: https://osquery.readthedocs.io/en/stable/deployment/process-auditing/ (snippet)
- S33. Wazuh 5.0-rc agent docs: https://documentation.wazuh.com/5.0-rc/getting-started/components/wazuh-agent.html
- S34. Wazuh LICENSE (main): https://github.com/wazuh/wazuh/blob/main/LICENSE
- S35. Wazuh `src/` tree (main): https://github.com/wazuh/wazuh/tree/main/src
- S36. Wazuh docs v5.0.0-beta5 changelog: https://newreleases.io/project/github/wazuh/wazuh-documentation/release/v5.0.0-beta5 ; architecture: https://documentation.wazuh.com/5.0-rc/getting-started/architecture.html (snippets)
- S37. wazuh/wazuh-agent README: https://github.com/wazuh/wazuh-agent
- S38. Velociraptor `watch_ebpf`: https://docs.velociraptor.app/vql_reference/linux/watch_ebpf (snippet)
- S39. Rapid7 acquires Velociraptor (2021-04-21): https://www.rapid7.com/about/press-releases/rapid7-acquires-digital-forensics-and-incident-response-open-source-project-velociraptor
- S40. laurel README: https://github.com/threathunters-io/laurel
- S41. elastic/beats LICENSE.txt: https://github.com/elastic/beats/blob/main/LICENSE.txt
- S42. LKRG README: https://github.com/lkrg-org/lkrg
- S43. LKRG 1.0.0 announcement: https://openwall.com/lists/announce/2025/09/02/1 ; 1.0.1: https://openwall.com/lists/announce/2026/04/23/1 (snippets)
- S44. ClamAV On-Access manual: https://docs.clamav.net/manual/OnAccess.html (snippet)
- S45. Arch wiki ClamAV: https://wiki.archlinux.org/title/Clam_AntiVirus (snippet)
- S46. YARA-X stable / YARA maintenance: https://virustotal.github.io/yara-x/blog/yara-x-is-stable ; https://blog.virustotal.com/2025/06/yara-x-100-stable-release-and-its.html ; YARA README https://github.com/VirusTotal/yara
- S47. Little Snitch for Linux: https://www.helpnetsecurity.com/2026/04/10/little-snitch-for-linux-privacy/ ; https://obdev.at/products/littlesnitch-linux (snippets); OpenSnitch https://github.com/evilsocket/opensnitch ; Portmaster https://github.com/safing/portmaster
- S48. SigmaHQ rule counts via the git tree API on master, 2026-11-24: https://github.com/SigmaHQ/sigma/tree/master/rules
- S49. Trail of Bits, "Pitfalls of relying on eBPF for security monitoring": https://blog.trailofbits.com/2023/09/25/pitfalls-of-relying-on-ebpf-for-security-monitoring-and-some-solutions
