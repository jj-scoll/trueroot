# 01 — Commercial Linux EDR/XDR agents (as of 2026-11-24)

**Reader:** the person designing an open-source, single-binary Rust Linux endpoint agent. **Doc type:** landscape audit and gap analysis. **Out of scope:** open-source tools, kernel primitives in depth, threat landscape, incident deep-dives, dev/AI-agent security (other researchers cover these).

**Evidence labels**
- **verified**: I fetched and read the vendor or primary page.
- **verified-x**: the claim comes from a vendor or primary page as excerpted by search. I did not open the full page, so it is weaker than *verified*.
- **secondary**: a third-party write-up (reseller, university IT, blog) that I read, but I could not check the vendor original.
- **inferred**: my own reasoning or prior knowledge with no source checked this session.

Most vendor documentation sits behind a login: the CrowdStrike support portal, SentinelOne's portal, and Trend's full kernel lists. Those gaps are flagged inline rather than filled from memory.

---

## 1. Landscape table

| Product | Sensor architecture | Prevents on Linux? | Distros / kernels | Rules readable / writable? | Pricing model | Sources |
|---|---|---|---|---|---|---|
| **CrowdStrike Falcon (Linux)** | Two backends: a kernel module ("kernel mode") and eBPF ("user mode"). The backend setting is auto, bpf or kernel. Since 7.30 (Oct 2025) you cannot force kernel mode on a host that can run user mode, except for DaemonSet deployments (secondary). If neither backend fits the kernel, the sensor drops to **Reduced Functionality Mode**: no event processing and no detections, but heartbeats continue (secondary: Duke IT) | Yes. Custom IOA process-creation rules can take a "Kill"/"block execution" action on Linux (verified-x: Terraform provider docs). Which actions are valid for Linux file and network rules is not documented publicly. RTR live response exists (inferred) | Kernel list requires a login. New LTS kernels usually are not supported on release day, and Duke IT relays CrowdStrike's advice to pin kernels until support ships (secondary). User mode on custom kernels needs 5.8+ with BTF (secondary: CrowdStrike doc quoted on a forum). User mode reached kernels up to 6.16 by 7.29 (Sep 2025) (secondary: Macnica) | Built-in detection logic is closed. Customers can write Custom IOAs scoped to the Linux platform covering process, file, network and domain (verified-x) | Per device: Go $59.99/yr (maximum 100 devices), Pro $99.99, Enterprise $184.99. Complete (MDR) is quote-only (verified: pricing page). Whether Linux servers are covered per tier is not stated (verified) | crowdstrike.com/pricing; oit.duke.edu kb0038677; macnica 202510; developer.crowdstrike.com ioa-rule-group; technologymatch.com |
| **SentinelOne Singularity (Linux / CWS)** | User-space agent with eBPF probes and no kernel module, since the v22.x line (verified-x: S1 v22.3 blog) | Yes, partially. Response actions are kill, quarantine (created files only) and remote shell. Remediate is Windows and macOS only; rollback is Windows only (secondary). Network isolation is listed (verified-x: S1 Linux datasheet) | "New kernel versions only". Kernel Lockdown=confidentiality is unsupported (verified-x: SonicWall relay of S1 requirements). 24.1 added Debian 12.4, AL2023, Azure Linux and SUSE 11 (verified-x: N-able) | Engine is closed. STAR custom rules in S1QL let customers write detect/kill rules (inferred) | Per endpoint, tiered (Core/Control/Complete). The pricing page returned 429, so this is unverified | sentinelone.com v22.3 blog; sonicwall.com KB; status.n-able.com; technologymatch.com |
| **Microsoft Defender for Endpoint (Linux)** | eBPF supplementary event provider, default since 101.23082.0006, with no kernel module. Auditd was removed in 101.2408. Fallback is Netlink, which keeps process events but **loses file and socket events**. On-access AV uses **fanotify** (verified) | Yes. Real-time AV blocking, behaviour monitoring that "detects and blocks", file-indicator blocking, device isolation (needs iptables/nft) and live response with process termination (verified). Targeted memory inspection is in public preview (Oct 2026) (verified). DNS visibility arrived Oct 2026 with status unstated (verified) | RHEL 7.2–10, Ubuntu 16.04–26.04, Debian 9–13, SLES 12–16, Fedora 33–44, AL2/2023, Rocky, Alma, Oracle, Azure Linux, on x64 and ARM64. Kernel ≥3.10.0-327. Unlisted distros are "custom OS" with best-effort support. Builds **expire after 9 months**. **Linux desktops: public preview** (Oct 2026) (verified) | Closed engine. Exclusions migrated from auditd require Microsoft support (verified). Custom detections run in KQL in the cloud, plus IoCs (inferred) | Servers: Defender for Servers P1/P2 or MDE for servers. Desktops: MDE P2 or M365 E5/E7 (verified). Dollar prices not retrieved | learn.microsoft.com linux-support-ebpf; mde-linux-prerequisites; microsoft-defender-endpoint-linux; techcommunity 4557210, 4560822 |
| **Elastic Defend** | eBPF event sourcing on kernels ≥5.10.16, **tracefs fallback** on older kernels. eBPF-based host isolation firewall. eBPF code is open source in `elastic/ebpf` (GPL/BSD for kernel code, ELv2 for userspace) (verified). Malware on-access uses **fanotify**, which cannot see Btrfs subvolumes unless the root is mounted (verified-x: Elastic docs). BPF-LSM is used only in Defend for Containers (D4C) (verified-x) | Yes. Malware prevention with quarantine (verified-x: 8.19 notes), malicious-behaviour protection (inferred, named in 8.5 crash note), and host isolation (verified). D4C can block files and processes in containers (EKS/GKE only) (verified-x) | Matrix updated 2026-10-27. Linux ARM needs a 5.4+ kernel. An OS is dropped 6 months after vendor EOL. The full distro table was not retrieved (verified) | **Most transparent of the big vendors.** `protections-artifacts` publishes the EQL behaviour rules, YARA and ransomware artifact under Elastic License 2.0 (verified). SIEM rules are open (inferred). Endpoint behaviour rules cannot be customer-authored on the agent (inferred) | Resource-based (cloud) or subscription tier (self-managed) (inferred) | github.com/elastic/ebpf; github.com/elastic/protections-artifacts; elastic.co support/matrix; elastic linux-file-monitoring; offline-endpoint |
| **Sophos Protection for Linux (SPL) + Linux Sensor (SLS)** | Plugin agent: Runtime Detection 5.23.2.3, Response Actions, Device Isolation and Live Response plugins in 2026.4 (Nov 2026). Release notes give a ftrace-related known issue on 5.10.133–142, which **suggests kprobe/ftrace instrumentation** (verified, mechanism inferred). Runtime detection comes from the Capsule8 acquisition (verified-x) | Yes. On-access scanning is **off by default** (verified-x). SLS detections can be set to "enforcing", which kills violating processes (verified-x). Device isolation since 2024.1 (verified) | Tested on AL2023, CentOS Stream 9/10, Debian 12/13, Oracle 8–10, RHEL 8–10, SLES 15/16, Ubuntu 22.04–26.04. Kernels up to 7.1 (2026.3). ARM64 needs glibc ≥2.18 and kernel ≥5.3 (verified) | **Partly.** Custom detections go in `/etc/sophos/runtimedetections-rules.yaml` and the merged content is visible in `/var/run/sophos/cache_analytics.yaml`. Sophos supports only unmodified content; custom rules need Professional Services (verified-x) | Per server, via Central (inferred) | docs.sophos.com linux_protection_rn; docs.sophos.com/esg/sls KB0010017 |
| **Trend Vision One — Server & Workload Protection (Deep Security lineage)** | **Kernel module per kernel**, shipped as Kernel Support Packages (KSPs). With no matching KSP, engines go "offline" and the agent falls back to basic functions. Secure Boot needs a key enrolled. XDR features don't run below kernel 5.9 (verified-x: Trend KA articles) | Yes, on supported kernels: AM, IPS, integrity monitoring and application control (inferred from product lineage). Mar 2026: IPS detection is now possible on endpoints **without kernel support** (detection only) (verified-x) | A KSP is released after each new kernel and auto-updates on restart (verified-x). Full list not retrieved | IPS/IM rules can be viewed and tuned in console; the engine is closed (inferred) | Per workload / credits (inferred). The on-prem Deep Security manager still has LTS lifecycle dates (verified-x) | docs.trendmicro.com activity-monitoring-basic; success.trendmicro.com KA-0018412; help.deepsecurity.trendmicro.com dates-lts |
| **Palo Alto Cortex XDR (Linux)** | **Kernel mode**: kernel module, Secure Boot cert enrollment. **User Space**: eBPF, needs agent 7.7+ and kernel ≥5.0. **Asynchronous** mode when neither fits (verified) | Yes. Exploit and malware protection in both modes. **User Space loses kernel integrity monitoring, kernel-module examination and local-privilege-escalation protection** (verified). Asynchronous mode loses BTP continuous monitoring and LPE protection. Reverse-shell protection disabled since 7.5 (verified-x) | Per-distro kernel-module version tables. 9.1 was the last release for kernels <3.10 (verified-x) | Closed engine. Customer-writable BIOC/IOC rules (inferred) | Per endpoint, quote (inferred) | cortex-docs.paloaltonetworks.com linux-operation-modes; supported-kernel-module-versions |
| **Sysdig Secure** | Drivers: universal eBPF (preferred, ≥5.8 with BTF and ringbuf, embedded, no headers), kmod (≥3.10, needs headers) and legacy eBPF (retired **2026-12-04**) (verified). Falco-derived | Yes, in a container/workload sense. `drift_killer` and Malware Control need agent ≥13.0.1 and kernel ≥5.0. Kill/pause/stop container actions (verified-x) | Kernel ≥3.10 for kmod, ≥5.8 for universal eBPF (verified) | **Yes**: Falco-syntax rules are readable and customer-writable (verified-x / inferred for licence) | Per node / host (inferred) | docs.sysdig.com classic-agent-drivers; classic-secure-agent-configuration |
| **Uptycs** | eBPF sensor that filters and dedups in-kernel ("up to 95%" less telemetry). One binary covers 3.10 through current kernels. Custom kernels without BTF are handled by cloud-delivered memory-layout data. x86, ARM64, POWER, s390x (verified: Jul 2025 blog) | **Not documented**: the source describes detection and response, not blocking (verified) | 3.10+ (verified) | osquery-style SQL plus YARA (inferred, not in the source read) | Quote (inferred) | uptycs.com blog unleashing-ebpf-capabilities-linux-security |
| **Newcomers / notable 2024–2026** | **Huntress Managed EDR for Linux**: GA (date per board 2026-01-21, verified-x), eBPF process telemetry (verified-x: Huntress blog), "sub-1% CPU" (verified). **Wiz Runtime Sensor**: eBPF, Linux and K8s (verified-x). **Datadog Workload Protection**: eBPF, kernels 4.15–6.18 CI-tested, kill by signal with process/container/cgroup scope (verified). **LimaCharlie**: eBPF sensor (≥4.4), CN_PROC fallback, D&R rules evaluated in the cloud (verified-x). **Oligo**: eBPF library-call runtime appsec, $50M (Jan 2025) and $60M (Aug 2026) (verified-x) | Huntress: no explicit block claim (verified). Wiz: "in-sensor response policies terminate malicious processes" (verified-x, marketing). Datadog: SIGKILL/SIGTERM rule actions, off by default (verified-x). LimaCharlie: response tasks (inferred) | Datadog 4.15+ (verified). The others are not public | Datadog: rules are documented (licence unverified). **LimaCharlie: customer-authored D&R rules are first-class** (verified-x). Huntress and Wiz: closed | LimaCharlie **$3/sensor/month** for Linux (verified-x). Huntress flat bundle (verified, no figures). Others quote-based | huntress.com; feedback.huntress.com; wiz.io; datadoghq.com blog (Jan 2026); docs.limacharlie.io; siliconangle.com |

---

## 2. What they do well

- **eBPF won as the telemetry path, and kmod is in retreat.** Microsoft removed auditd in favour of eBPF with no kernel module (verified). SentinelOne has been user-space eBPF since 22.x (verified-x). Sysdig names universal eBPF as preferred and retires legacy eBPF on 2026-12-04 (verified). CrowdStrike removed "force kernel mode" in 7.30 (secondary). The reasons given are stability and no kernel-module panics.
- **Operational maturity at scale.** MDE documents mass deployment (Ansible, Chef, Puppet, Salt, golden image), offline signature updates and passive mode for coexistence (verified). CrowdStrike offers N-1/N-2 sensor pinning and staged content rings after July 2024 (secondary).
- **Real-world eBPF hardening knowledge.** Datadog's Jan 2026 write-up lists hard-won lessons (verified):
  - 32-bit compat syscalls.
  - io_uring.
  - binfmt_misc and shebang exec paths.
  - kretprobe maxactive drops.
  - CO-RE with offset-guessing fallbacks.
  - In-kernel filtering that drops 95% of events.
  - Detection of BPF tampering.
  - A TC priority clash with Cilium.

  This is the bar any new agent must clear.
- **Elastic is the transparency outlier.** It publishes its kernel eBPF code and its production-style behaviour rules and YARA, though under ELv2 rather than OSI licences (verified). It also documents a real air-gapped path through an artifact mirror (verified-x).
- **Response primitives exist everywhere.** Network isolation, process kill, live shell and quarantine are standard across MDE, S1, Sophos, Elastic and Cortex (verified for MDE, Elastic and Sophos).

---

## 3. Structural shortfalls on Linux (with evidence)

1. **Kernel churn degrades protection, often silently.**
   - CrowdStrike RFM keeps sending heartbeats while doing no detection, and the official advice is to pin kernels (secondary: Duke IT).
   - MDE's Netlink fallback silently drops file and socket events (verified).
   - Cortex User Space loses LPE protection and kernel integrity checks. Asynchronous mode loses more (verified).
   - Trend engines go "offline" without a KSP (verified-x).

   Every vendor has a "degraded but green" state, and the host still looks enrolled.
2. **Prevention on Linux trails Windows.**
   - SentinelOne remediate and rollback are not on Linux (secondary).
   - Cortex user mode lacks LPE protection (verified).
   - Sophos on-access scanning is off by default (verified-x).
   - MDE memory inspection is only preview in late 2026 (verified).
   - Uptycs and Huntress make no documented blocking claim (verified).
   - Where "kill" exists in eBPF-only designs (Datadog, likely others), it is a **post-hoc signal**, not a synchronous deny (verified for Datadog).

   Datadog itself notes that only kernel modules, fanotify and BPF-LSM can actually enforce (verified). In the docs I read, no host-EDR vendor says it uses BPF-LSM for host enforcement. Elastic uses it only in D4C containers (verified-x). Absence of a claim is not proof of absence; this is **inferred**.
3. **Distribution allow-lists exclude rolling, custom and immutable systems.**
   - MDE treats unlisted distros as unsupported "custom OS" (verified).
   - CrowdStrike user mode on custom kernels needs 5.8+ with BTF (secondary).
   - Kernel-module modes need Secure Boot key enrollment (Cortex verified, Trend verified-x).
   - NixOS and Arch appear in **no** commercial support matrix I found (inferred from absence).
4. **fanotify is single-tenant in practice.** MDE warns that running alongside other blocking fanotify tools is unsupported and may hang the system. The only exception is fapolicyd on RHEL and Fedora (verified). A host with ClamAV on-access plus a commercial EDR is therefore an unsupported configuration.
5. **Cloud dependence and closed rules.**
   - MDE EDR needs cloud connectivity and rejects PAC, WPAD, authenticated and TLS-inspecting proxies (verified).
   - MDE builds expire after 9 months (verified).
   - Exclusions migrated from auditd require a Microsoft ticket (verified).
   - LimaCharlie evaluates D&R rules in the cloud (verified-x).
   - Detection logic is closed at CrowdStrike, S1, Microsoft, Palo Alto and Trend. Sophos permits custom rules but won't support them (verified-x).
6. **Workstations and small fleets are an afterthought.**
   - MDE Linux desktop support only reached public preview in Oct 2026, and it needs MDE P2 or E5/E7 (verified). Microsoft's own pitch names developer workstations as a target-rich gap (verified).
   - CrowdStrike's self-serve tier caps at 100 devices (verified).
   - The commercial Linux story is servers, Kubernetes and cloud workloads (Sysdig, Wiz, Datadog, Oligo).
7. **Fragmented sensors.** Elastic splits Defend from D4C. Sophos splits SPL plugins from SLS. Sysdig ships three drivers. Cortex has three modes. Users get a feature matrix rather than one agent.

---

## 4. Gaps we could fill

Ordered by fit × severity. Difficulty: S, M, L, XL.

### G1. Coverage attestation: honest degraded mode
- **Gap:** No vendor exports a signed, per-hook statement of what is actually instrumented right now. RFM, Netlink fallback, Cortex async mode and Trend "engine offline" all look enrolled.
- **Who suffers:** SOC teams and auditors who assume green means protected. Anyone running new kernels.
- **Evidence:** §3.1 (Duke IT, MS Learn, Cortex docs, Trend KA).
- **Why unfilled:** Admitting partial coverage hurts the sales narrative, and per-kernel QA is the vendor's internal cost.
- **Fit:** The Rust agent can emit ECS `agent.coverage` events to Wazuh 5.0. The CI parity harness extends naturally to "this Sigma rule's required event fields are live on this kernel."
- **Difficulty:** S–M.

### G2. Day-0 kernel support for any distro, NixOS included
- **Gap:** A CO-RE/BTF-only design that runs on whatever kernel boots (rc and rolling included), refuses loudly rather than degrading quietly, and is CI-tested against mainline and rc weekly. Datadog's practice of supporting only what is CI-tested is the model (verified).
- **Who suffers:** Rolling-release users, NixOS, Arch, Fedora early adopters, custom-kernel shops, and anyone told to pin kernels.
- **Evidence:** §3.1 and §3.3. CrowdStrike's "pin your kernel" advice (secondary).
- **Why unfilled:** Enterprise revenue sits on RHEL and Ubuntu LTS. Rolling users don't pay.
- **Fit:** Excellent. The requester runs kernel 7.3 on NixOS with BPF-LSM active, which no vendor matrix lists. A NixOS module plus Nix-built reproducible binaries are a direct differentiator.
- **Difficulty:** M. CO-RE is mature. The hard part is the CI kernel matrix (e.g. virtme-ng or vmtest; inferred tooling).

### G3. Open Sigma rules enforced locally, including synchronous BPF-LSM deny
- **Gap:** Detection-as-code that customers can read, diff and test, evaluated **on the endpoint**. A subset compiles to BPF-LSM hooks (`bprm_check_security`, `file_open`, `socket_connect`) so the action is a deny, not a SIGKILL after the fact. No commercial host EDR documents this (inferred, §3.2). Elastic's open rules are ELv2 and not customer-extensible on-agent. Sophos custom rules are unsupported.
- **Who suffers:** Detection engineers, regulated shops that must justify every rule, and MSSPs.
- **Evidence:** §3.2 and §3.5. Datadog: only kmod, fanotify and LSM enforce (verified).
- **Why unfilled:** Detection content is the vendor moat. BPF-LSM needs `lsm=bpf` at boot, which many distros don't enable by default. That is an install-friction problem, not a technical one (inferred).
- **Fit:** Strongest asset match. The Sigma engine with proven Wazuh 5.0 parity becomes the on-host evaluator. The same rule then fires identically at the manager and at the edge. CI parity tests become a selling point.
- **Difficulty:** L. The deny path is the novel part. Sigma semantics don't map cleanly onto synchronous hooks, so prevention would be a restricted Sigma subset plus a userspace verdict cache.

### G4. fanotify broker and coexistence
- **Gap:** One agent owns the fanotify permission-event fd and fans verdicts out to pluggable scanners: ClamAV (clamd socket), YARA-X and hash allowlists. That removes the "two blocking fanotify listeners hang the box" problem.
- **Who suffers:** Anyone layering open-source AV with EDR. MDE explicitly calls this unsupported (verified).
- **Why unfilled:** Each vendor wants to be the only blocker.
- **Fit:** Direct. The desktop already runs ClamAV on-access via fanotify.
- **Difficulty:** M. Latency budgets and deadlock avoidance are the hard parts. Elastic shipped an SSSD deadlock fix in 8.19 that shows the risk (verified-x).

### G5. Offline-first / air-gapped by default
- **Gap:** Full detection and prevention with zero cloud. Signed rule and IOC bundles move by file or OCI artifact. Telemetry stays local or goes to your own SIEM.
- **Who suffers:** Air-gapped, OT and defence sites, privacy-sensitive developers, and hosts behind TLS-inspecting proxies (MDE refuses these, verified).
- **Evidence:** §3.5. Elastic's mirror workflow exists but is manual and monthly (verified-x).
- **Why unfilled:** Cloud ML and data lakes are the vendors' margin.
- **Fit:** High. Wazuh 5.0 manager as backend plus local Sigma evaluation.
- **Difficulty:** M.

### G6. Developer and AI-agent-aware workstation EDR
- **Gap:** Process lineage and policy that understand `claude`/agent → shell → tool chains, dev toolchains (cargo, npm postinstall, nix build sandboxes) and secrets access, with false-positive tuning for build storms.
- **Who suffers:** Developer workstations, which Microsoft itself calls a gap. Its desktop support is preview only and needs E5 (verified).
- **Why unfilled:** It is not a fleet buyer's priority, and per-seat enterprise licensing doesn't fit individuals.
- **Fit:** broodhall already exports ECS for agent tool calls. The EDR can join those events to kernel process trees.
- **Difficulty:** M. Overlaps researcher 06; coordinate.

### G7. Small-fleet economics plus own-your-telemetry
- **Gap:** Usable for 1–50 Linux hosts at $0, emitting ECS/OCSF to the user's own SIEM instead of a vendor lake.
- **Who suffers:** Small companies, homelabs, startups, and MSPs with Linux tails.
- **Evidence:** CrowdStrike costs $60–185 per device per year and Go caps at 100 devices (verified). LimaCharlie at $3/sensor/month is the cheapest commercial option (verified-x).
- **Why unfilled:** Customer-acquisition cost exceeds lifetime value for vendors.
- **Fit:** High. Open source plus the existing Wazuh pipeline.
- **Difficulty:** S for export, plus the cost of the rest of the agent.

### G8. Declarative and immutable-OS deployment
- **Gap:** A NixOS module, systemd-sysext or OCI install, no DKMS or MOK enrollment, and config as code that is reproducible and diffable.
- **Who suffers:** NixOS, Fedora Atomic, Talos and Bottlerocket-style hosts, and Secure Boot shops tired of enrolling keys (Cortex verified, Trend verified-x).
- **Why unfilled:** It is a niche.
- **Fit:** Direct (NixOS).
- **Difficulty:** S.

---

## 5. Sources

Vendor and primary:
- https://learn.microsoft.com/en-us/defender-endpoint/linux-support-ebpf (verified; ms.date 2026-07-02)
- https://learn.microsoft.com/en-us/defender-endpoint/mde-linux-prerequisites (verified; updated 2026-11-23)
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-endpoint-linux (verified; updated 2026-11-17)
- https://techcommunity.microsoft.com/blog/microsoftdefenderatpblog/defending-linux-in-the-age-of-ai-operated-attacks/4557210 (verified; Oct 2026)
- https://techcommunity.microsoft.com/blog/microsoftdefenderatpblog/secure-linux-desktops-with-microsoft-defender/4560822 (verified; Oct 2026)
- https://www.crowdstrike.com/en-us/pricing/ (verified)
- https://developer.crowdstrike.com/cac/terraform/provider/endpoint-security/resources/ioa-rule-group/ (verified-x)
- https://www.sentinelone.com/blog/feature-spotlight-announcing-general-availability-ga-of-linux-and-k8s-agents-v22-3-for-cloud-workload-security/ (verified-x)
- https://go.sentinelone.com/rs/327-MNM-087/images/Linux.pdf (verified-x; the PDF did not parse when fetched)
- https://github.com/elastic/ebpf (verified)
- https://github.com/elastic/protections-artifacts (verified)
- https://www.elastic.co/support/matrix (verified; updated 2026-10-27)
- https://www.elastic.co/guide/en/security/current/linux-file-monitoring.html (verified-x)
- https://www.elastic.co/guide/en/security/current/offline-endpoint.html (verified-x)
- https://www.elastic.co/guide/en/security/8.19/release-notes-header-8.19.0.html (verified-x)
- https://www.elastic.co/guide/en/security/current/d4c-overview.html (verified-x)
- https://docs.sophos.com/releasenotes/output/en-us/esg/linux_protection_rn.html (verified; 2026.4)
- https://docs.sophos.com/esg/sls/help/en-us/detectionKnowledge/detectionSetup/KB0010017-Creating_Custom_Detection_Policies/ (verified-x)
- https://docs.sophos.com/esg/sls/help/en-us/detectionKnowledge/tuning/KB0010249-Adjusting_Individual_Detections/ (verified-x)
- https://docs.trendmicro.com/en-us/documentation/article/trend-vision-one-activity-monitoring-basic (verified-x)
- https://success.trendmicro.com/ja-JP/solution/KA-0018412 (verified-x)
- https://help.deepsecurity.trendmicro.com/dates-lts.html (verified-x)
- https://cortex-docs.paloaltonetworks.com/cortex-xdr/insights-and-tips-cortex-xdr/endpoint-and-cortex-xdr-agent-management/cortex-xdr-agent-linux-operation-modes (verified)
- https://cortex-docs.paloaltonetworks.com/cortex-xdr-agent/9.4-cortex-xdr-agent-admin-guide/cortex-xdr-agent-for-linux/cortex-xdr-supported-kernel-module-versions-by-distribution (verified-x)
- https://docs.sysdig.com/en/sysdig-secure/classic-agent-drivers/ (verified)
- https://docs.sysdig.com/en/sysdig-secure/classic-secure-agent-configuration/ (verified-x)
- https://www.uptycs.com/blog/unleashing-ebpf-capabilities-linux-security (verified; Jul 2025)
- https://www.datadoghq.com/blog/engineering/ebpf-workload-protection-lessons/ (verified; 2026-01-07)
- https://docs.datadoghq.com/security/workload_protection/detect_and_monitor/agent_rules/variables_and_actions/ (verified-x)
- https://www.huntress.com/platform/managed-edr-for-linux (verified)
- https://feedback.huntress.com/changelog/managed-edr-for-linux-is-now-generally-available (verified; no date on page)
- https://www.huntress.com/blog/pursuing-parity-cross-platform-unity (verified-x)
- https://www.wiz.io/solutions/runtime-sensor (verified-x)
- https://docs.limacharlie.io/docs/billing (verified-x)
- https://docs.limacharlie.io/v1/docs/linux (verified-x)

Secondary:
- https://oit.duke.edu/help/articles/kb0038677/ (CrowdStrike RFM; read)
- https://www.macnica.co.jp/en/business/security/manufacturers/crowdstrike/202510_update.html (Falcon 7.30 notes; read)
- https://www.macnica.co.jp/en/business/security/manufacturers/crowdstrike/202506_update.html (Falcon 7.26; search excerpt)
- https://technologymatch.com/blog/extending-edr-to-linux-servers (CS, S1 and MDE claims; read)
- https://forums.unraid.net/topic/137188-kernel-enable-config_debug_info_btf-needed-for-crowdstrike-agent/ (CS user-mode BTF quote; search excerpt)
- https://www.sonicwall.com/support/knowledge-base/capture-client-agent-os-requirements-linux/241022161505123 (S1 Linux requirements relay)
- https://status.n-able.com/2024/07/03/advance-notice-edr-agents-release-24-1-ga-update-july-8th/ (S1 24.1 distros)
- https://siliconangle.com/2025/01/29/oligo-security-raises-50m-ebpf-powered-application-security-platform ; https://siliconangle.com/2026/08/04/oligo-security-raises-60m-ai-speeds-exploit-development/

Unverified items to chase if they matter:
- SentinelOne pricing (429 error) and STAR rule details.
- CrowdStrike's official kernel list and the Linux response-action matrix (login required).
- Dollar prices for Defender for Servers.
- Whether any host EDR uses BPF-LSM for enforcement. Absence in docs is not proof.
