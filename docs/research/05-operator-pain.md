# 05: Operator pain, incidents and failure modes ("what 'less shit' should mean")

Researcher slice 5 of 6. Compiled 2026-11-24.

**Evidence labels used on every claim**
- **V**: verified. I read the source myself, either the fetched page, the PDF text, or the comment text from the HN API.
- **VS**: verified from a snippet only. I saw the claim in a search-engine summary of the named source but did not open the page; often it was paywalled (Red Hat KB) or returned 403. Treat VS as weaker than V.
- **I**: inferred. My reasoning, not a sourced fact.
- **Anecdote vs widespread** is marked separately in the pain catalogue.

Bracketed numbers such as [1] point to section 5.

---

## 0. Headline findings

1. **The worst EDR failures are deployment failures, not detection failures.** CrowdStrike's Channel File 291 was a *content* (data) update, not new code. It went to every host at once and was read by an in-kernel interpreter that had no bounds check [1]. The fixes CrowdStrike adopted were all standard SRE practice: bounds checks, testing every content instance, canary rings, and letting customers pin or delay content [1][4]. Microsoft now *requires* the same practices for Windows security vendors under MVI 3.0 [11]. (V)
2. **On Linux, "it uses eBPF" has not meant "it cannot crash the host."** The 2024 RHEL 9.4 Falcon panics came from the *user-mode/eBPF* backend hitting a kernel BPF bug. The documented workaround was to switch back to the kernel-module backend [5][6][7]. Separately, fanotify permission-event agents can hang a whole server when the userspace daemon stops answering [20]. (V/VS)
3. **Kernel-version lag is a design choice that vendors push onto operators.** CrowdStrike's guidance is to *disable automatic kernel updates* [26]. Trend Micro currently cannot ship a driver for one RHEL 10.2 kernel series [25]. Defender's documentation names specific kernels that hang or panic [21]. (V/VS)
4. **Overhead complaints are loud, but there are almost no published Linux numbers.** AV-Comparatives' performance tests are Windows-only [41]. The Linux evidence is anecdotes, mostly about builds and databases [23][28], and vendor troubleshooting pages that boil down to "add exclusions" [22][45]. The missing benchmark is itself a gap. (V/VS)
5. **Developers and AI coding agents are now the main source of false positives.** Over 7 days in June 2026, Sophos saw Claude Code, Cursor and Codex trip blocking rules. Credential-access rules made up 56% of the blocks [34]. Allowlisting by binary name is the wrong fix [34]. (V)

---

## 1. Incident table

| Incident | Date | Scope | Root cause | Design lesson | Source / label |
|---|---|---|---|---|---|
| **CrowdStrike Channel File 291 (Windows)** | 2024-07-19 | ~8.5M Windows devices (<1% of all Windows) [2]. Fortune 500 direct losses est. $5.4B, only 10–20% insured [3] | The new IPC Template Type defined 21 input fields, but the sensor passed only 20. Earlier test instances used a *wildcard* for field 21, so nobody noticed. The Content Validator had a logic error, and the in-kernel Content Interpreter had no runtime bounds check, so it read out of bounds. Every host received the content at once with no rings [1] | (a) Treat content as untrusted input: parse and bound-check it in memory-safe code, outside the kernel. (b) Test every content instance, not just the template. (c) Roll content out in rings with bake time and auto-halt. (d) Let the customer pin, delay or pause content [1][4] | [1] V, [2] VS, [3] VS, [4] VS |
| **CrowdStrike Falcon on Debian 12** | 2024-04-19 | A civic-tech organisation reported *all* its Debian servers unbootable. HN story got 294 points [8] | Per the HN poster as relayed by press, the Debian config was not in CrowdStrike's test matrix, and the RCA took weeks [8] | Publish the support/test matrix and test it in CI against distro kernels. A kernel-specific incompatibility should leave the host degraded but bootable, never unbootable | [8] VS (press); HN story metadata V |
| **CrowdStrike Falcon on RHEL 9.4 / Rocky 9.4** | 2024-05 → 06 | RHEL 9.4 users, kernel 5.14.0-427.x [6]. Rocky users reported freezes after upgrading [7] | A kernel BPF bug triggered by the Falcon **user-mode (eBPF)** backend. The kernel-mode code was *not* affected [5]. The workaround was `falconctl -s --backend=kernel` or booting the previous kernel [7] | eBPF moves the blast radius but does not eliminate it. Kernel BPF bugs are real. Keep a fallback event source, auto-detect bad kernels, and *fail open* to reduced telemetry instead of panicking | [5] V, [6] VS, [7] VS |
| **CrowdStrike user-mode sensor blocked on 6.5/6.6 kernels** | KB dated 2024-04-11 | Ubuntu/Debian 6.5, 6.6 and other distros 6.5.0–6.5.12 / 6.6.0–6.6.2 [9] | The vendor deny-listed kernel ranges to avoid a kernel bug [9] | A deny-list of known-bad kernels is good practice, but it should ship as *data* that operators can see, together with a pre-upgrade check | [9] V (KB text quoted in an HN comment) |
| **Falcon `falcon_lsm_serviceable` / `cshook_*` panics on RHEL** | 2022–2025 (multiple KBs) | Multiple RHEL KB articles: mutex_lock panic, NULL deref in memcpy, vmalloc BUG [5][6] | A third-party kernel module | Kernel modules turn every vendor bug into a host crash. Avoid them | [5] V, KB titles VS |
| **Microsoft Defender for Endpoint (Linux): eBPF hang/panic on specific kernels** | ongoing doc caveats | Oracle Linux 8.8 UEK 5.15.0-0.30.20 hangs with eBPF. RHEL 8.1 + SAP can panic with eBPF [21]. OL 7.9 hangs with ksplice [21] | Kernel-specific interactions | Maintain a kernel compatibility matrix as data, and auto-switch event source on known-bad kernels | [21] VS |
| **Defender for Endpoint (Linux) + other fanotify AV** | ongoing | Microsoft says coexistence with other blocking-fanotify products is unsupported and can cause hangs or kernel panics [19] | Two blocking fanotify listeners. A permission event waits for userspace, so if a daemon stalls the system stalls [19][20] | Never block on a userspace verdict without a timeout and fail-open. Detect co-resident agents and step down automatically | [19] VS, [20] VS |
| **Generic fanotify permission hang (RHEL 7.9–10)** | KBs 2023–2025 | Red Hat names VMware's endpoint product, Trend Micro, McAfee and Symantec [20] | Tasks block in `fanotify_handle_event()` waiting for the security daemon's answer. With `hung_task_panic` set, the host crashes [20] | Same as above. A file-access verdict path is a liveness hazard | [20] VS |
| **Trend Micro Deep Security / Vision One on RHEL 10.2** | 2026 (current KB) | Hosts on kernel 6.12.0-211.22.1.el10_2 get *no driver*, only "basic functions" [25] | A Red Hat kernel issue prevents a Kernel Support Package. The vendor ships per-kernel modules, normally within about 2 weeks of a new kernel (JP doc) [25] | The per-kernel module model creates a protection gap on every kernel update. CO-RE/BTF removes the per-kernel build | [25] VS |
| **Carbon Black Enterprise EDR: dev build jobs fail** | sensor 3.5.0.1627–1786 | Windows developer build jobs hit high CPU and *failed* [30] | Sensor defect, triggered by "upload all new binaries" | Builds create thousands of new binaries. Any per-new-binary action (hash, upload, ML scan) multiplies by build size | [30] V |
| **Elastic Defend (Linux) memory growth** | fixed in 8.16.0 | Linux hosts with session data plus terminal output capture enabled [27] | Memory growth bug | Rich capture features need memory caps and back-pressure | [27] VS |
| **Falco kernel module NULL deref** | fixed in Falco 0.18.0 | Kernels >5.1.8 [24] | Driver bug when a process is killed mid-syscall | OSS is not immune either; this was the kmod driver | [24] VS |
| **SentinelOne console outage** | 2025-05-29 | ~6h, most regions. Agents kept protecting, but SOCs were blind [15] | Loss of network connectivity to critical cloud components [15] | Cloud dependence is a SOC-visibility risk. The agent must keep working *and stay locally inspectable* without the cloud | [15] VS |
| **Microsoft Defender ASR rule deletes shortcuts** | 2023-01-13 | Windows estates with the ASR rule "Block Win32 API calls from Office macro". Start menu, taskbar and desktop shortcuts deleted. Fixed in about a day, but deletions were not restored automatically [16] | A bad signature update (1.381.2140.0) made the rule over-match [16] | Destructive response actions (delete, quarantine) need a canary, a blast-radius cap and an *undo* | [16] VS |
| **McAfee DAT 5958** | 2010-04-21 | XP SP3 machines rebooting in a loop. Estimated 30k–60k [17] | svchost.exe quarantined as W32/Wecorl.a [17] | Never quarantine OS-critical binaries. Keep a "protected system files" list as a hard guard | [17] VS |
| **Datadog fleet outage (not EDR; fleet-agent lesson)** | 2023-03-08 | ~50–60% of production K8s nodes lost connectivity [18] | unattended-upgrades applied a systemd patch to every node between 06:00 and 07:00 UTC. The systemd-networkd restart flushed Cilium routes [18] | Simultaneous fleet-wide updates of *anything privileged* are the outage. Jitter and rings are mandatory, including for the agent's own dependencies | [18] VS |

### Microsoft's response, and what it means on Linux

- **Windows Resiliency Initiative.** Announced November 2024. The June 2025 update did three things: it previewed a user-mode **Windows Endpoint Security Platform (WESP)** to MVI partners; it added **MVI 3.0** requirements (tested incident response, safe deployment practices, gradual ring rollout with monitoring); and it shipped **Quick Machine Recovery** for unbootable PCs [11]. (V)
- **WESP status.** WESP reached GA on 2026-11-17. Vendor dates: Sophos and Bitdefender Q4 2026, ESET Feb 2027, CrowdStrike Q1 2027, SentinelOne and Trend H1 2027. Vendors *may keep kernel components*, and CrowdStrike calls WESP an addition to its kernel driver, not a replacement [12]. (V)
- **WESP limits.** Elastic analysed the preview (2026-10-26). WESP is one Microsoft-maintained driver (`wesp.sys`) plus a user-mode API. The preview appeared to have *no reply path to block process creation*, so it supported detection, not prevention [13]. Microsoft later said enforcement is available [12]. (V)
- **Linux analogue (I).** There is no single vendor-neutral platform, but the pieces exist:
  - eBPF with the verifier for telemetry [14]
  - BPF LSM for deny decisions (programs can return `-EPERM`) [43]
  - fanotify for content scanning (with the liveness hazard above)
  - CO-RE/BTF to avoid per-kernel builds

  Gregg's "No More Blue Fridays" makes the case (HN: 481 points) and concedes the caveats: verifier and kernel bugs still happen (citing the Falcon panic), and the verifier does not stop CPU or memory waste [14]. (V)

  **Lesson (I):** the Linux equivalent of WRI is eBPF/BPF-LSM plus memory-safe userspace content evaluation, plus fail-open timeouts, plus staged rollout. Being "out of the kernel" is necessary but not sufficient.

---

## 2. Pain catalogue

"How widespread" scale: **Widespread** means vendor docs or KBs acknowledge it *and* multiple independent reports exist. **Recurring** means several independent reports. **Anecdote** means a single report.

| Pain | How widespread | Evidence | Source / label |
|---|---|---|---|
| **Host crashes/hangs caused by the agent** | Widespread | Falcon RHEL 9.4 and Debian incidents. At least 3 Falcon-related RHEL KB crash signatures. Defender documents eBPF hangs/panics on named kernels. Red Hat KBs on fanotify hangs name 4+ vendors | [5][6][8][20][21] V/VS |
| **Kernel-version lag blocks OS patching** | Widespread | CrowdStrike recommends disabling automatic kernel updates. Unsupported kernels drop the host into Reduced Functionality Mode [26]. Trend Micro has no driver for a RHEL 10.2 kernel series and normally ships within about 2 weeks [25]. CrowdStrike blocked its user-mode sensor on 6.5/6.6 kernels [9] | [9] V, [25] VS, [26] V |
| **Narrow distro support** | Recurring | Fedora is not officially supported by Falcon ("may" work in user mode) [26-search]. Defender did not support openSUSE (2021 HN complaint) [28] | VS / V |
| **CPU/IO overhead on builds** | Recurring (anecdotes, no Linux benchmark) | Corporate Ubuntu laptop with CrowdStrike "chews all the CPU" during Yocto builds (2026-03) [28]. Carbon Black install made compiles 10–15% slower (benchmarker; the WPA traces imply Windows) [28]. Carbon Black build jobs failing [30]. Microsoft built Dev Drive plus Defender performance mode claiming up to 30% faster builds, which is effectively a vendor admission that on-access scanning costs builds that much (Windows) [29] | [28] V, [30] V, [29] VS |
| **Overhead on databases/servers** | Recurring | Defender `wdavdaemon` took most of the CPU during Postgres WAL recovery (pgsql-general, 2025-12) [23]. Microsoft documents `mdatp_audisp_plugin` high CPU plus audit.log growth "in certain server workloads" and suggests `disp_qos=lossy` [22] | [23] V, [22] VS |
| **Overhead in Kubernetes** | Anecdote | "Falcon sensor is the most CPU intensive app running in the cluster", with constant disk activity [28] | [28] V |
| **CI runners: cost without value** | Recurring | Bitrise does not run EDR on hosted CI. It says EDR is built for long-lived endpoints and adds CPU/IO on runners already near full CPU [31]. CloudBees and Azure DevOps say to exclude build workspaces [32] | [31] V, [32] VS |
| **"Fix" = exclusions, which are blunt and dangerous** | Widespread | Defender perf troubleshooting is basically "find the top contributor, add an exclusion" [22]. A Falcon sensor-visibility exclusion on Linux applies to the host *and all containers* [46]. Exclusions guide says "use with extreme caution" [46] | [22][46] VS |
| **Exclusion lists that slow the agent down** | Anecdote | SentinelOne filtering "scaled like linear search", so the longer the ignore list, the slower everything got (Linux) [28] | [28] V |
| **False positives on developer toolchains** | Widespread | Go's official FAQ: AV flagging Go binaries "is a common occurrence… almost always a false positive" [35]. Coding agents trip blocking rules: credential access 56.2%, execution 28.8% of blocking hits (Sophos, Windows, June 2026) [34]. Cursor documents that EDR can exceed its startup timeout and break the Agent [33] | [33][34][35] V |
| **Opaque detections / you must justify yourself** | Recurring | Developer `curl`'d a file from GitHub, security asked them to "explain my intent", and they realised every command is logged [28]. Malwarebytes "MachineLearning/Anomalous.100%" on a developer's own build, fixed by cloud allowlisting with no explanation (analogy, not EDR) [47] | [28] V, [47] VS |
| **Multiple agents conflict** | Widespread | Defender: blocking-fanotify coexistence unsupported, risk of hangs or kernel panics [19]. Only one process can own the audit unicast socket, so osquery vs auditd, and Auditbeat says to stop other daemons [37]. Defender audisp plugin plus auditd CPU [22] | [19][22][37] VS |
| **Alert fatigue** | Widespread (vendor-sponsored surveys) | Average of 960 alerts/day, 3,000+ for large enterprises. 40% never investigated. 61% ignored alerts that later proved critical. Full investigation averages 70 min (n=282, Prophet-sponsored) [36] | [36] V (sponsor bias noted) |
| **Cloud dependence** | Recurring | SentinelOne 6h console outage left SOCs blind [15]. Falcon RRC content arrives from the cloud [1] | [15] VS, [1] V |
| **Licensing cost per endpoint** | Widespread (structural) | CrowdStrike list prices per device-year: Falcon Go $59.99 (max 100 devices), Pro $99.99, Enterprise $184.99, Complete by quote [39]. On a 1,000-host Linux fleet, Enterprise list is about $185k/yr (I: arithmetic) | [39] VS |
| **Bought for insurance/compliance, not fit** | Recurring | "Insurance mandated crowdstrike. Still. Even now." [28] | [28] V (anecdote, but consistent with trade press; I) |
| **Privacy / employee monitoring** | Recurring (legal) | Developer realised every command is logged [28]. In Germany, works councils have co-determination over technical monitoring systems. A works agreement is necessary but does not override GDPR [40] | [28] V, [40] VS |
| **Painful/hostile uninstall** | Recurring | Falcon ≥5.10 needs a maintenance token for uninstall. Only console admins can retrieve it, and Dell's KB says not to give policy tokens to end users [38] | [38] VS |
| **Vendor lock-in of detections** | Structural | Rules are written in proprietary languages (CQL, custom IOA, KQL) and the content cannot move between products (I). The user's Sigma parity engine is the counter-example | I |
| **Vendors quietly admitting the pain** | — | Defender for Linux added "antivirus audit mode" (GA Oct 2026) explicitly so customers can "evaluate… performance on sensitive workloads before enabling enforcement", plus tamper protection *audit mode* (Aug 2026 preview) [44] | [44] V |

**Quantification caveat (I):** every overhead number above is either a vendor claim (Dev Drive's "up to 30%") or an anecdote (10–15%, "most of the CPU"). I found no independent, reproducible Linux EDR overhead benchmark [41]. Any "lightweight" claim from the new agent should come with a harness so it can be checked.

---

## 3. Design principles: the "less shit" spec

Each principle carries **HARD** (open technical problem, real trade-off) or **NEGLECTED** (known how to do it; incumbents just haven't) and the pain it answers.

| # | Principle / product property | Answers | Hard vs neglected |
|---|---|---|---|
| P1 | **The agent cannot take the host down.** No out-of-tree kernel module. eBPF via CO-RE/BTF plus BPF LSM only. All content parsing and evaluation in memory-safe Rust userspace. Each event source probes on start and falls back to a lesser one instead of panicking | CF-291, Falcon kmod panics, RHEL 9.4 | **HARD**. Kernel BPF bugs can still panic the host (RHEL 9.4 [5]). Prevention from userspace adds latency. BPF LSM needs `lsm=bpf` on some distros (I) |
| P2 | **Fail open, with a liveness budget.** Every blocking verdict (fanotify permission, LSM deny-by-userspace-policy) has a hard timeout and falls back to allow+alert. The agent watches its own lag and steps down | fanotify hangs [19][20] | **HARD-ish**. fanotify permission events have no kernel-side timeout as far as I found (I, unverified); the agent must self-enforce |
| P3 | **Boot-loop self-protection.** If the host fails to reach "boot good" N times after an agent or content change, the agent starts in observe-only mode with the last-known-good content. Reuse systemd's Automatic Boot Assessment, where any unit can gate `boot-complete.target` [42] | CF-291-style boot loops | **NEGLECTED**. The primitive ships in systemd [42] |
| P4 | **Content is data, staged and pinnable *by the customer*.** Signed, versioned rule packs. Ring rollout by host label with bake time. Auto-halt on crash, CPU or alert-spike signals. Pin/delay/pause per ring. No "silent instant global push" | CF-291, ASR deletion, Datadog | **NEGLECTED**. CrowdStrike only added customer controls after the outage [1][4]. MVI 3.0 now mandates rings [11] |
| P5 | **Shadow-evaluate new content locally before arming it.** Replay a new rule pack against the last N minutes of buffered events on the host and compare CPU, match volume and errors to the current pack. Promote only if within bounds | CF-291 (the instance was never exercised against real input [1]) | **NEGLECTED** (I). Novel assembly of known pieces |
| P6 | **Kernel-agnostic by construction.** No per-kernel build. Ship a published, machine-readable kernel/feature matrix plus a `preflight --kernel <ver>` check, hooked into dnf/apt post-transaction so a new kernel is validated *before* reboot. Known-bad kernels ship as a data deny-list | RFM, Trend KSP gap, "disable kernel updates" | **HARD** for RHEL 8 (4.18 with backports) and pre-BTF kernels. **NEGLECTED** for the preflight/hook part |
| P7 | **Overhead is a contract, not a hope.** The agent runs in its own cgroup v2 slice with CPU/IO/memory limits. Filter in kernel (BPF maps) before events reach userspace. When over budget, degrade by sampling or dropping low-value event classes, and *count and report every dropped event*. Publish a reproducible benchmark harness (kernel build, cargo build, pgbench, fio) | Builds, DBs, K8s | Budget enforcement: **NEGLECTED**. Making it cheap under syscall-heavy load: **HARD** |
| P8 | **Every alert explains itself.** The alert carries the Sigma rule ID, the rule text or a link, the matched fields and values, the process lineage, and a `explain <alert>` command that re-runs the match locally. Rules are open; no ML black box without feature attribution | Opaque detections, "justify your curl" | **NEGLECTED**. The user's Sigma parity engine already does the hard part |
| P9 | **Developer feedback loop.** `agent test -- <cmd>` runs a command and reports which rules *would* fire. Rule CI with ATT&CK test fixtures. Suppressions are code-reviewed files with expiry dates | FPs on toolchains, exclusions sprawl | **NEGLECTED** |
| P10 | **Scoped exclusions by context, not by binary.** Exclude by (process lineage × path × rule × time window), e.g. "children of `cargo` writing under `~/src/*/target`, rule X only, 30 days". Never "exclude cursor.exe". Exclusion lookup in O(1)/O(log n) data structures | SentinelOne linear-scan, Sophos agent findings [34] | **NEGLECTED**. Lineage tracking is standard EDR plumbing |
| P11 | **Coexistence mode.** On start, enumerate other blocking fanotify holders, the audit netlink owner, and attached BPF programs/LSMs. If found, automatically take observe-only, multicast audit, and no fanotify blocking, and report why | Defender coexistence warnings, auditd socket fights | **NEGLECTED** |
| P12 | **Local-first, privacy-ledgered telemetry.** Evaluate on host. Ship detections plus minimal context by default. Redact secrets in argv/env (token patterns) before egress. Keep a local, user-readable ledger of exactly what left the host. Per-field collection policy that can be shown to a works council | Privacy, GDPR/works councils, cost | **NEGLECTED** |
| P13 | **Works without the cloud.** Full local CLI/TUI to query alerts and state. Sinks are pluggable (ECS JSON to file, syslog, OTLP, Wazuh) | SentinelOne outage, lock-in | **NEGLECTED** |
| P14 | **Sane tamper protection and clean uninstall.** Tamper attempts are *audited*, not made impossible for root. Uninstall needs a signed token *or* local root plus an emitted attestation event. An orphan timer self-removes the agent after N days without valid enrollment. The package removes cleanly with no residue | Token hell [38] | **NEGLECTED** (with a real policy trade-off vs attacker tamper) |
| P15 | **Destructive response needs a canary and an undo.** Quarantine moves files rather than deleting them, with a restore manifest. Hard-coded protected-path list (e.g. /usr/lib/systemd, the dynamic loader, the agent itself). Blast-radius cap per rule per hour | ASR shortcut deletion, McAfee svchost | **NEGLECTED** |
| P16 | **Portable detections.** Sigma in, Sigma out. No proprietary rule language | Lock-in | **NEGLECTED** (user already has this) |
| P17 | **Ephemeral-host mode.** For CI and short-lived nodes: a record-only ring buffer with post-hoc evaluation, plus a signed run summary, instead of real-time blocking | CI cost-without-value [31] | **NEGLECTED** (I) |

---

## 4. Gaps we could fill

Conventional approach, named as context: a commercial EDR (Falcon, MDE, S1) that pushes cloud content instantly to a kernel- or eBPF-resident sensor, with per-vendor rule languages and exclusion lists as the overhead escape valve. It has been tried, and it fails in the ways listed in section 1. The open-source default is Falco, Tetragon or osquery plus a SIEM. That stack is safer, but it puts all the integration, explanation and rollout work on the operator (I).

Generation moves used are named per gap: **XD** cross-domain transfer, **FP** first principles, **CB** combination, **RV** revival, **RF** reframe.

### G1. Host-safety envelope: "the agent can't brick you" as a tested, demonstrable property
- **Gap:** No Linux agent ships the complete envelope: no kmod, fail-open timeouts, boot-loop self-protection, a published kernel matrix with pre-reboot preflight, and local shadow-evaluation of new content.
- **Who suffers:** Every ops team running Falcon/Trend/MDE on RHEL/Debian/Ubuntu, and anyone told to "disable automatic kernel updates" [26].
- **Evidence:** Section 1, rows 1–9 [1][5][8][19][20][21][25][26].
- **Origin:** XD from aviation and automotive A/B firmware with boot counters (ChromeOS/Android A/B), whose primitive already exists in systemd Automatic Boot Assessment [42]. XD from database query "shadow traffic" testing, applied to rule packs (P5). RV of package-manager post-transaction hooks for kernel preflight.
- **Why unfilled:** Incumbents carry kernel-module heritage and cloud-first content pipelines. OSS tools (Falco/Tetragon) are detection-only components, so nobody owns the whole-host liveness story (I).
- **Fit with assets:** The Rust single binary is a natural fit. The Sigma engine evaluates in userspace, so content stays data and never reaches kernel code. That is the exact CF-291 inversion.
- **Evidence label:** `PROVEN-PARTS`. eBPF CO-RE, BPF LSM [43], systemd boot assessment [42] and cgroup v2 are all documented. The novel part is the assembly plus local shadow-eval.
- **Kill criterion:** Load a deliberately broken rule pack and a deliberately CPU-pathological rule (catastrophic regex) on a VM fleet of RHEL 8/9/10, Debian 12/13 and Ubuntu 22.04/24.04. If any host hangs, panics or exceeds its CPU budget for more than 5 s instead of rejecting or rolling back, the envelope is broken. Cost: about 1–2 days with existing VM tooling.
- **Difficulty:** **L.** The hard core is the RHEL 8 4.18 eBPF feature gaps and kernel BPF bug exposure.

### G2. Explainable, reproducible detections with a developer dry-run loop
- **Gap:** Alerts that show their work (rule, fields, lineage, local re-run) and a pre-flight `agent test -- make build` that tells a developer what would fire *before* security pings them.
- **Who suffers:** Developers asked to "explain intent" [28]. Go/Rust authors hit by FPs [35]. SOCs drowning in 960 alerts/day with 70-min investigations [36].
- **Evidence:** [28][34][35][36].
- **Origin:** XD from compiler diagnostics and linters (rustc/clippy explain codes, `--explain E0499`). XD from feature-flag "dry-run" evaluation. CB of a Sigma engine with process-lineage capture.
- **Why unfilled:** Proprietary rules are the incumbents' moat, and explaining a detection exposes it. ML verdicts often cannot be explained (I).
- **Fit:** **Excellent.** The Sigma engine with Wazuh-5.0 parity tests already produces deterministic matches, so explain is a re-run with match tracing. ECS export lines up with broodhall.
- **Label:** `PROVEN-PARTS`. Sigma and match tracing are trivial. The novel part is the dev-facing dry-run UX.
- **Kill criterion:** Run 10 developers' normal week under the agent in audit mode. If more than 50% of fired alerts cannot be closed by the developer from the `explain` output alone, without a SOC conversation, the explanation format is insufficient. Cost: 1 week of a small pilot.
- **Difficulty:** **M.**

### G3. Intent-aware developer and AI-agent context (broodhall × kernel lineage)
- **Gap:** Join the *intent* layer (which AI-agent tool call or which build step started this) with kernel-level process, file and network events. Exclusions and detections can then be scoped to "this tool call in this workspace", never "this binary".
- **Who suffers:** Teams adopting Claude Code/Cursor/Codex, which trip credential-access and LOLBin rules [34] and break on EDR startup scanning [33]. Security teams forced into binary-wide allowlists that blind them [34].
- **Evidence:** [33][34]. Microsoft is also shipping AI-agent runtime protection and discovery for Windows/macOS, *not Linux* [44].
- **Origin:** CB of two boring primitives nobody composes: agent-hook telemetry (broodhall's ECS events with a tool-call ID) plus eBPF process lineage keyed by PID/start-time. XD from distributed tracing: propagate a trace ID (tool-call ID) through `execve` via an env var or cgroup, as OpenTelemetry propagates context across RPCs.
- **Why unfilled:** EDR vendors see kernel events but not agent intent. Agent-guardrail tools see intent but not the kernel. Microsoft's version is Windows/macOS-first [44] (I).
- **Fit:** **Unique.** The user owns both halves (broodhall plus the Rust/Sigma agent).
- **Label:** `PROVEN-PARTS` for the join mechanism. `EXPERIMENTAL` for the product category (agent runtime protection is <1 year old [44]).
- **Kill criterion:** Check that a broodhall tool-call ID can be reliably attributed to all descendant processes of a Claude Code Bash tool call, including double-forked and setsid'd children. Use a cgroup-per-tool-call or an inherited env var, verified by eBPF lineage. If attribution is below 99% on a scripted corpus of 200 tool calls, scoping by intent is unreliable. Cost: 2–3 days.
- **Difficulty:** **M.**

### G4. Overhead contract plus an open benchmark harness
- **Gap:** A self-enforced CPU/IO/memory budget (cgroup v2), in-kernel pre-filtering, honest drop counters, *and* the first public reproducible Linux EDR overhead benchmark.
- **Who suffers:** Builds [28][30], DBs [23], K8s [28], CI [31].
- **Evidence:** No independent Linux performance testing exists [41]. Vendors fall back to exclusions [22][45] or audit modes [44].
- **Origin:** XD from game engines and real-time audio (a fixed frame budget, degrade quality not latency). XD from TCP/telemetry pipelines (explicit, counted lossy mode, like `disp_qos=lossy` [22] but surfaced).
- **Why unfilled:** Incumbents avoid publishing numbers that sales can't control (I).
- **Fit:** Good. Rust plus eBPF ring buffers plus the Sigma engine's prefilter.
- **Label:** `PROVEN-PARTS`.
- **Kill criterion:** Measure `make -j$(nproc)` of the Linux kernel and `pgbench` with and without the agent at default rules. If overhead exceeds 5% wall-clock with budget enforcement on, the cheap-under-load claim fails and needs in-kernel aggregation work. Cost: 1 day.
- **Difficulty:** **M** for the harness and budget. **L** to hit low single digits on syscall-heavy loads.

### G5. Coexistence-first agent
- **Gap:** An agent that auto-detects other security agents (fanotify blockers, audit owner, attached BPF LSMs) and steps down instead of fighting.
- **Who suffers:** Orgs mid-migration or with mandated dual agents [19][37].
- **Origin:** FP: most "conflicts" come from two exclusive resources (the audit unicast socket, blocking fanotify), and both can be enumerated (I). XD from the network-stack DHCP-client and NetworkManager "unmanaged device" convention.
- **Fit:** Good. It enables "run alongside Falcon/MDE as a second opinion with open rules", a low-friction adoption path.
- **Label:** `PROVEN-PARTS`.
- **Kill criterion:** On hosts with MDE and with Falcon installed, start the agent. If either incumbent reports degraded health or the host shows hung tasks within 24 h of load testing, coexistence fails. Cost: licences plus about 2 days.
- **Difficulty:** **S–M.**

### G6. Privacy ledger and redaction for workstations
- **Gap:** A per-host, human-readable record of what telemetry left the machine, argv/env secret redaction before egress, and a field-level collection policy fit for a works council.
- **Who suffers:** Developers on corporate Linux [28], EU employers [40].
- **Origin:** XD from Certificate Transparency and Apple privacy labels (transparency as a product feature). RF: the stated requirement is "monitor endpoints", but the real one is "detect attacks with defensible proportionality".
- **Fit:** Good. Local Sigma evaluation means you can ship only detections.
- **Label:** `PROVEN-PARTS`.
- **Kill criterion:** Show the field policy plus the ledger to one EU works council or DPO. If they still require a full DPIA-level exception equal to a commercial EDR's, the differentiation is weak. Cost: one meeting.
- **Difficulty:** **S–M.**

### G7. Ephemeral-host "flight recorder" mode (reframe for CI and short-lived nodes)
- **Gap:** Instead of real-time EDR on CI runners (which Bitrise says isn't worth it [31]), keep a low-overhead record-only buffer, run post-hoc Sigma evaluation at job end, and emit a signed run summary (a supply-chain-style attestation).
- **Origin:** RF (the problem is "prove the build wasn't tampered with", not "block in real time") plus RV of BSM/process accounting. XD from aviation flight data recorders.
- **Fit:** Good. The same Sigma engine runs offline on a recorded stream, and parity testing transfers.
- **Label:** `THEORETICAL` as a product, `PROVEN-PARTS` as components.
- **Kill criterion:** Record a 20-minute CI job's exec/file/net events. If the recording costs more than 3% runtime or more than 200 MB, or if replaying known CI-compromise TTPs (e.g. tj-actions-style secret dumping) is not caught post-hoc, kill it. Cost: 2 days.
- **Difficulty:** **M.**

### Recommendation
**Lead with G1 + G2 as the core identity, and G3 as the differentiator nobody else can copy.** The choice is driven by fit, not evidence level. G1 is the one property every operator in section 1 wanted. G2 is cheap given the existing Sigma parity engine. G3 is unique to this asset combination. G4 is how the claims get proven, so it should run as CI from day one rather than as a feature.

- **What would change my mind:** If G1's kill test shows RHEL 8 or older enterprise kernels can't be covered with CO-RE eBPF, the "universal" claim breaks. I would then scope down to "BTF kernels (≥5.8, RHEL 8.2+ backports)" and say so loudly. If the G3 attribution test fails, G3 falls back to time-window correlation and becomes weaker.
- **Fallback for G1 (PROVEN-PARTS):** If any piece fails (e.g. BPF LSM unavailable without a reboot on some distros), fall back to detect-only on that host and say so in health output. Never fall back to a kernel module.

**Build path, first milestone (about 2–3 weeks; I):**

```
 kernel                 userspace (Rust, single binary, own cgroup v2 slice)
 ------                 ------------------------------------------------------
 eBPF CO-RE probes ──►  ringbuf ──► prefilter (BPF map of rule-relevant fields)
 (exec, open, connect)              │
                                    ▼
                        Sigma engine (existing, parity-tested)
                          │ active pack vN      │ shadow pack vN+1 (replay last 5 min)
                          ▼                     ▼
                        alerts (ECS) ──► local ledger + `explain <id>`
                                          sinks: file / Wazuh / OTLP
 systemd: agent.service  Requires/Before boot-complete.target
          (3 failed boots ⇒ start with --observe-only --pack=last-good)
```

Milestone 1 acceptance:
1. Exec, open and connect telemetry on RHEL 9, Debian 12 and Ubuntu 24.04 → verify: `bpftool prog list` shows the probes, and events reach the engine.
2. The existing Sigma rules match, with `explain` output → verify: the parity test corpus passes through the live path.
3. A broken pack is rejected and a pathological pack is rolled back by shadow-eval → verify: the G1 kill test.
4. Kernel build overhead is reported by the harness → verify: the G4 kill test number is recorded (pass or fail).

---

## 5. Sources

Labels: V = read by me; VS = search summary only.

1. CrowdStrike, *Channel File 291 Incident Root Cause Analysis*, 2024-08-06. https://crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf (V; PDF text extracted)
2. Microsoft, *Helping our customers through the CrowdStrike outage*, 2024-07-20. https://blogs.microsoft.com/blog/2024/07/20/helping-our-customers-through-the-crowdstrike-outage/ (VS); TechCrunch coverage https://techcrunch.com/2024/07/20/microsoft-says-8-5m-windows-devices-were-affected-by-crowdstrike-outage/ (VS)
3. Fortune on the Parametrix estimate. https://fortune.com/2024/08/03/crowdstrike-outage-fortune-500-companies-5-4-billion-damages-uninsured-losses/ ; Axios https://www.axios.com/2024/07/24/fortune-500-crowdstrike-outage-impact (VS)
4. CrowdStrike Terraform provider, content update policy (ga/ea/pause rings, delay, pinning). https://developer.crowdstrike.com/cac/terraform/provider/content-update-policy/resources/content-update-policy/ (VS)
5. The Register, *CrowdStrike's Falcon Sensor also linked to Linux kernel panics*, 2024-07-21 (updated 07-24). https://www.theregister.com/2024/07/21/crowdstrike_linux_crashes_restoration_tools/ (V). HN discussion https://news.ycombinator.com/item?id=41030352 (158 pts, V via API)
6. Red Hat KB: falcon-sensor panic on 5.14.0-427.13.1.el9_4. https://access.redhat.com/solutions/7068083 , https://access.redhat.com/node/7069894 ; falcon_lsm_serviceable panics https://access.redhat.com/node/6983273 , https://access.redhat.com/node/7110394 ; cshook crash https://access.redhat.com/solutions/6971903 (VS, paywalled)
7. Rocky Linux forum, *Crowdstrike - freezing RockyLinux After 9.4 upgrade*. https://forums.rockylinux.org/t/crowdstrike-freezing-rockylinux-after-9-4-upgrade/14041 (VS)
8. Debian bug #1069642. https://lists.debian.org/debian-kernel/2024/05/msg00168.html (VS); HN story *CrowdStrike broke Debian and Rocky Linux months ago* https://news.ycombinator.com/item?id=41018029 (294 pts, V via API); TechSpot https://www.techspot.com/news/103899-crowdstrike-also-broke-debian-rocky-linux-earlier-year.html (VS, 403 on fetch)
9. HN comment quoting the CrowdStrike KB "Linux Sensor operating in user mode will be blocked from loading on specific 6.x kernel versions" (2024-04-11). https://news.ycombinator.com/item?id=41040278 (V)
10. HN comment: the eBPF version caused the RHEL/Rocky panics. https://news.ycombinator.com/item?id=41123619 (V; opinion)
11. Microsoft, *The Windows Resiliency Initiative: building resilience…*, 2025-06-26. https://blogs.windows.com/windowsexperience/2025/06/26/the-windows-resiliency-initiative-building-resilience-for-a-future-ready-enterprise/ (V)
12. TechRepublic, WESP GA 2026-11-17 and vendor timelines. https://www.techrepublic.com/article/news-windows-11-antivirus-security-platform/ (V)
13. Elastic Security Labs, *Windows Endpoint Security Platform (WESP)*, 2026-10-26. https://www.elastic.co/security-labs/blog/windows-endpoint-security-platform-wesp (V)
14. Brendan Gregg, *No More Blue Fridays*, 2024-07-22. https://www.brendangregg.com/blog/2024-07-22/no-more-blue-fridays.html (V); HN https://news.ycombinator.com/item?id=41033579 (481 pts, V via API)
15. SentinelOne, *Update on May 29 Outage*. https://www.sentinelone.com/blog/update-on-may-29-outage/ ; The Register https://www.theregister.com/2025/05/30/sentinelone_outage/ (VS)
16. Microsoft Tech Community, *Recovering from ASR rule shortcut deletions*. https://techcommunity.microsoft.com/blog/microsoftdefenderatpblog/recovering-from-attack-surface-reduction-rule-shortcut-deletions/3716011 ; BleepingComputer https://www.bleepingcomputer.com/news/microsoft/microsoft-script-recreates-shortcuts-deleted-by-bad-defender-asr-rule/ (VS)
17. SANS ISC, *McAfee DAT 5958 Update Issues*. https://isc.sans.edu/diary/McAfee+DAT+5958+Update+Issues/8656 ; Computerworld https://www.computerworld.com/article/2757313/flawed-mcafee-update-paralyzes-corporate-pcs.html (VS)
18. Datadog, *2023-03-08 Incident: deep dive into platform-level impact*. https://www.datadoghq.com/blog/engineering/2023-03-08-deep-dive-into-platform-level-impact/ (VS)
19. Microsoft Learn, MDE Linux prerequisites (fanotify coexistence). https://learn.microsoft.com/en-us/defender-endpoint/mde-linux-prerequisites ; advanced deployment guidance https://learn.microsoft.com/en-gb/defender-endpoint/comprehensive-guidance-on-linux-deployment (VS)
20. Red Hat KB, *Server hang caused by tasks waiting in fanotify_handle_event()*. https://access.redhat.com/node/7100588 , https://access.redhat.com/node/7147822 (VS)
21. Microsoft Learn, *Use eBPF-based sensor for MDE on Linux* (OL 8.8 hang, RHEL 8.1 SAP panic, ksplice). https://learn.microsoft.com/en-us/defender-endpoint/linux-support-ebpf (VS)
22. Microsoft Learn, *Troubleshoot performance issues for MDE on Linux*. https://learn.microsoft.com/en-gb/defender-endpoint/linux-support-perf (VS)
23. pgsql-general, *wdavdaemon / Microsoft Defender for Endpoint on Linux and slow Postgres recovery?*, 2025-12-02. https://www.postgresql.org/message-id/CAMon-aQz20Mv12T1RNL1T0eaWg-%3Dnqu0WZuwVsh587rKbdf8aA%40mail.gmail.com (V)
24. Falco libs advisory GHSA-x4hx-7mm8-8w9j. https://github.com/falcosecurity/libs/security/advisories/GHSA-x4hx-7mm8-8w9j (VS)
25. Trend Micro KA-0023605 (RHEL 10.2 no KSP). https://success.trendmicro.com/en-US/solution/KA-0023605 ; kernel support docs https://help.deepsecurity.trendmicro.com/agent-linux-kernel-support.html (VS)
26. Duke OIT, *CrowdStrike Reduced Functionality Mode*. https://oit.duke.edu/help/articles/kb0038677/ (V); Fedora discussion https://discussion.fedoraproject.org/t/crowdstrike-falcon-sensor-support/26788 (VS)
27. Elastic Security 8.16.0 release notes (Linux memory growth fix). https://www.elastic.co/guide/en/security/current/release-notes-header-8.16.0.html (VS); Elastic forum *Linux agent system hang / disk IO stall* https://discuss.elastic.co/t/linux-agent-system-hang-disk-io-stall/338873 (VS, anecdote)
28. Hacker News comments (all V via HN Algolia API):
    - CrowdStrike plus Yocto CPU, 2026-03-13: https://news.ycombinator.com/item?id=47371150
    - Carbon Black 10–15% compile slowdown, 2025-05-13: https://news.ycombinator.com/item?id=43978638
    - Falcon in K8s, plus curl → "explain my intent", 2024-07-19: https://news.ycombinator.com/item?id=41004599
    - SentinelOne linear-scan ignore list, 2023-10-02: https://news.ycombinator.com/item?id=37734191
    - "Insurance mandated crowdstrike", 2025-10-09: https://news.ycombinator.com/item?id=45529937
    - MDE no openSUSE support, 2021-06-02: https://news.ycombinator.com/item?id=27370623
29. Windows Developer Blog, *Dev Drive: performance, security and control for developers*, 2023-06-01. https://blogs.windows.com/windowsdeveloper/2023/06/01/dev-drive-performance-security-and-control-for-developers/ ; Defender performance mode https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-endpoint-antivirus-performance-mode (VS)
30. Broadcom KB 289576, *Enterprise EDR: developer build jobs experience elevated CPU usage or fail*. https://knowledge.broadcom.com/external/article/289576/enterprise-edr-developer-build-jobs-expe.html (V)
31. Bitrise docs, *Endpoint detection and response*. https://docs.bitrise.io/en/bitrise-platform/integrations/endpoint-detection-and-response (V)
32. CloudBees, *Antivirus best practices*. https://docs.cloudbees.com/d/kb-360056219011 ; Microsoft, Azure DevOps AV exclusions https://support.microsoft.com/kb/2636507 (VS)
33. Cursor docs, *Endpoint Security Configuration*. https://cursor.com/docs/enterprise/endpoint-security (V)
34. Sophos, *Agents vs telemetry* (June 2026 data). https://www.sophos.com/en-us/blog/2607_agents_vs_telemetry (V); TerminalBlog write-up https://terminalblog.com/blog/beware-coding-agents-trip-edr-rules-like-attackers/ (V)
35. Go FAQ, virus-scanner false positives. https://go.dev/doc/faq (V)
36. The Hacker News (Prophet Security-sponsored), *State of AI in the SOC 2025*. https://thehackernews.com/2025/09/the-state-of-ai-in-soc-2025-insights.html (V)
37. Elastic Auditbeat auditd module (unicast single consumer). https://www.elastic.co/guide/en/beats/auditbeat/current/auditbeat-module-auditd.html ; osquery community https://chat.osquery.io/t/561865/so-just-to-be-clear-you-cannot-run-auditd-and-osquery-with-a (VS)
38. Dell KB, *How to manage the CrowdStrike Falcon Sensor maintenance token*. https://www.dell.com/support/kbdoc/en-us/000130591/how-to-manage-the-crowdstrike-falcon-sensor-maintenance-token ; uninstall https://www.dell.com/support/kbdoc/en-us/000126135/how-to-uninstall-crowdstrike-falcon-sensor (VS)
39. CrowdStrike pricing. https://www.crowdstrike.com/en-us/pricing/ (VS)
40. Taylor Wessing, *10 pitfalls in EU employee privacy law* (2026-03). https://www.taylorwessing.com/-/media/taylor-wessing/files/germany/2026/03/260313_tw26_10-pitfalls-in-eu-employee-privacy-law--what-employers-need-to-know-(1).pdf ; Ogletree on CJEU works agreements https://ogletree.com/insights-resources/blog-posts/european-court-of-justice-ruling-on-works-agreements-reinforcing-gdpr-compliance-in-the-workplace/ (VS)
41. AV-Comparatives performance tests (Windows-only). https://av-comparatives.org/tests/performance-test-april-2026/ ; https://av-comparatives.org/latest-tests/ (VS)
42. systemd, *Automatic Boot Assessment*. https://systemd.io/AUTOMATIC_BOOT_ASSESSMENT/ (V)
43. Linux kernel docs, *LSM BPF Programs*. https://docs.kernel.org/bpf/prog_lsm.html (V)
44. Microsoft Learn, *New features in Microsoft Defender for Endpoint* (updated 2026-11-17): Linux AV audit mode GA Oct 2026, tamper protection audit mode Aug 2026, Linux desktop preview Sept 2026, AI agent runtime protection on Windows/macOS. https://learn.microsoft.com/en-us/defender-endpoint/whats-new-in-microsoft-defender-endpoint (V)
45. Inventive HQ, *falcon-sensor-bpf high CPU usage*. https://inventivehq.com/knowledge-base/crowdstrike/falcon-sensor-bpf-high-cpu-usage (VS)
46. Red Canary support (Linux sensor visibility exclusions apply to host and containers). https://support.redcanary.com/hc/en-us/articles/4413344754071 ; SonicWall CrowdStrike exclusions https://www.sonicwall.com/support/knowledge-base/crowdstrike-cs-exclusions/241205150736753 (VS)
47. Malwarebytes forum, *MachineLearning/Anomalous.100% false positive*. https://forums.malwarebytes.com/topic/248954-machinelearninganomalous100-false-positive-im-the-software-developer/ (VS)

### Open items / unverified
- Whether fanotify permission events have any kernel-side timeout on current kernels. I assumed not and found nothing saying otherwise; it needs a check against kernel `fs/notify/fanotify` source.
- Linux-specific EDR overhead numbers. None independent were found; the G4 harness is the remedy.
- The exact Debian 2024-04 mechanism. The CrowdStrike RCA was not public; only press relays of the HN poster exist.
- Reddit r/sysadmin threads did not surface via search tooling, so practitioner sentiment here leans on HN, vendor KBs and mailing lists.
