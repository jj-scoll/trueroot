# 04 — Linux threat landscape 2024–2026, and what current defences miss

**Reader:** the person designing a Rust, open-source, prevention-first Linux endpoint agent. **Doc type:** threat catalogue and gap analysis. **Out of scope:** product and competitor feature comparisons (other slices cover them), exploit detail, and IoT firmware.

**Date of research:** 2026-11-24. Sources were collected via web search and fetch.

**Evidence labels used on every claim**
- **[V]** verified: I fetched and read the cited page.
- **[S]** verified from the search engine's excerpt of the cited page. I saw quoted text but did not read the whole page. Treat it as weaker than [V].
- **[I]** inferred: my reasoning, or general knowledge I did not re-check this session.

**Main limitation:** I found **no current, independent, multi-vendor benchmark of Linux EDR or AV efficacy**. Statements about whether tools catch a threat therefore come from incident write-ups, such as "0/66 on VirusTotal" or "missed by default Falco". They are not systematic tests. See §2.

---

## 1. Threat catalogue

Abbreviations: **BPF-LSM** = eBPF programs attached to LSM hooks (KRSI). **FIM** = file-integrity monitoring (AIDE, Wazuh syscheck). **Allowlist** = exec allowlisting.

| # | Class | Prevalence (2024–26) | Key ATT&CK (Linux) | Layer that can *stop* it | Do common tools catch it? | Sources |
|---|---|---|---|---|---|---|
| 1 | **SSH brute force → botnet / worm / miner** | Very high. Linux endpoint behaviours were 3.2% of Elastic's total, and **89% of those were brute force** [S][E1]. AhnLab's Q4 2025 SSH honeypots: **P2PInfect 80.4%, Prometei 8.3%, XMRig 2.4%**. The other families seen were Mirai, Gafgyt, Tsunami, ShellBot and XorDDoS [V][A1]. Q1 2025: P2PInfect 56.3%, Tsunami 25.4% [S][A2]. | T1110.001/.003, T1078, T1059.004, T1496, T1053.003 | Auth hardening (key-only SSH, MFA). Allowlist stops the dropped ELF. Egress control. | **Mostly yes.** Commodity ELFs are signature-friendly, and fail2ban or Wazuh brute-force rules are mature [I]. A Royal Holloway study scanning 43,553 ELF samples found **97.9% ClamAV detection when scanned**, but that is old data [S][C1]. | E1, A1, A2, C1 |
| 2 | **Cryptominers and cloud credential theft via exposed services** | Very high. Google Cloud H1 2025: **weak or absent credentials 47.1%** of initial access and misconfiguration 29.4% [S][G1]. In H2 2025, software exploitation led at **44.5%** and weak credentials fell to 27.2% [S][G1]. **perfctl** probed millions of servers and compromised thousands. It used a list of about 20k paths, a rootkit, and trojanised `ldd`/`lsof` [S][Q1]. **Koske** (Jul 2025) is an AI-assisted miner hidden in polyglot JPEGs that runs in memory and installs a userland rootkit plus cron persistence [S][Q2]. Exposed Docker APIs average **about 485 per month** on Shodan, and a Dero miner worm spreads through them [S][K1]. LLMjacking: stolen cloud keys are resold for model access [S][Y1]. | T1190, T1078.004, T1552.001/.005, T1496, T1574.006, T1014, T1053.003 | Allowlist (deny exec from /tmp, /dev/shm, memfd). Egress control (pool and C2). Block IMDS for non-agents. | **Partially.** Plain XMRig is caught by ClamAV and Falco miner rules [I]. Stealth variants (perfctl's trojaned utilities, Koske's in-memory load) are built to evade AV, and Aqua says so explicitly [S][Q2]. | G1, Q1, Q2, K1, Y1 |
| 3 | **Mirai-descendant botnets (IoT and Linux servers)** | Very high on IoT. Spamhaus reports botnet activity **+26% (H1 2025) and +24% (H2 2025)** [S][M1]. **Aisuru** has an estimated 1–4M hosts and reached **29.7 Tbps** (Cloudflare, 31 Oct 2025) [S][M2]. | T1110, T1190, T1498, T1059.004 | Mostly out of reach: an endpoint agent cannot run on most IoT firmware [I]. On servers, the same layers as #1. | Server-side: yes [I]. IoT: no agent exists. | M1, M2 |
| 4 | **Ransomware on Linux and ESXi** | High and rising. Huntress: hypervisors were in **3% of malicious-encryption incidents in H1 2025 and 25% in H2 2025**, mostly driven by Akira [S][R1]. Google: vSphere-tailored ransomware grew from about 2% (2022) to over 10% (2024) [S][R2]. Qilin claimed more than 1,000 victims in 2025 [S][R3]. CISA flagged **CVE-2024-1086** (netfilter LPE) as used in ransomware (Oct 2025) [S][R4]. | T1486, T1489 (vim-cmd power-off), T1562 (disable execInstalledOnly), T1068, T1021.004 | **ESXi: no third-party agent is supported on the host**. Broadcom KB and Sophos state this, though the KB status is contested [S][R5]. Hardening: `execInstalledOnly`, which Truesec shows has gaps such as the bundled Python [S][R6]. Linux servers: allowlist plus write-rate or entropy-based kill. | **No on ESXi.** No agent exists, so detection is log-only. Huntress says payloads deployed through the hypervisor **bypass endpoint protections entirely** [S][R1]. Linux encryptors on ordinary servers are caught by most EDRs, but there is no comparative data [I]. | R1–R6 |
| 5a | **Package-registry supply chain (npm, PyPI, crates, Go, VS Code extensions)** | Extreme volume. Sonatype counted **454,600+ new malicious packages in 2025**, a cumulative **1.233M**, with over 99% on npm [S][P1]. **Shai-Hulud**: about 500 packages in wave 1 (Sep 2025), and in wave 2 (Nov 2025) about 600–800 packages and **25k+ GitHub repos** used for exfiltration [S][P2]. **Nx/s1ngularity** (26 Aug 2025): **2,349 credentials from 1,079 systems** [S][P3]. **GlassWorm**: VS Code/OpenVSX worm with invisible-Unicode payloads that steals npm, GitHub and OpenVSX tokens [S][P4]. DPRK **Contagious Interview**: 338 npm packages (about 50k downloads) and then another 197. It is cross-platform, and on Linux it persists through a `.desktop` autostart entry [S][P5]. | T1195.001/.002, T1059.007/.006, T1552.001 (`~/.npmrc`, `~/.ssh`, `~/.aws`), T1555, T1567 (exfil to github.com), T1546.004 (rc files) | **Per-process file-access control** (deny install-script lineages reading secret files). Install-time sandbox (Landlock). Egress control helps little when exfiltration goes to github.com [I]. | **Essentially no, on the host.** Payloads are new JavaScript or Python, often obfuscated, and GlassWorm's code is invisible to static analysis by design [S][P4]. Nothing in ClamAV, Wazuh or default Falco models "postinstall script reads `~/.ssh/id_ed25519`" [I]. Detection came from registry-side scanners (Socket, Aikido, Koi), not endpoint tools [S][P2–P4]. | P1–P5 |
| 5b | **CI/CD and Actions compromise** | **tj-actions/changed-files** (CVE-2025-30066, Mar 2025): used by more than 23k repos, with tags repointed to a malicious commit. It chained from reviewdog (CVE-2025-30154) [S][P6]. The payload ran `curl gist | sudo python3`, which read **Runner.Worker memory via /proc** and dumped secrets to the logs [S][P7]. **Clinejection** (Feb 2026): a prompt injection in a GitHub issue title, read by an AI triage bot, poisoned the Actions cache. That leaked the npm token, which was used to publish cline@2.3.0, downloaded about 4k times [S][P8]. | T1195.002, T1003.007 (/proc mem), T1552.004, T1059.006 | Runner-side: deny `/proc/<pid>/mem` and ptrace of the runner process. Deny interpreters fed from stdin through a network pipe. | StepSecurity Harden-Runner (an eBPF agent) detected the Runner.Worker memory read [S][P7]. Generic EDRs are rarely deployed on ephemeral runners [I]. | P6–P8 |
| 5c | **Upstream source backdoor (xz-utils)** | Rare but catastrophic. **CVE-2024-3094** (CVSS 10), xz 5.6.0/5.6.1. It was in the release tarballs only, not the git repo, and hooked sshd through liblzma. It was found by a human noticing CPU anomalies [S][X1]. | T1195.002, T1554, T1556 | Effectively nothing on the endpoint before activation. Possibly behavioural: sshd loading unexpected code, or IFUNC/audit hooks [I]. | **No.** It was discovered by accident via perf profiling [S][X1]. | X1 |
| 6 | **Userland rootkits and auth backdoors (LD_PRELOAD, PAM)** | Moderate volume, high dwell time. **Plague** PAM backdoor: samples from Jul 2024 to Mar 2025 all scored **0/66 on VirusTotal**. It wipes `SSH_CONNECTION` and `HISTFILE` [V][N1]. **Auto-color** (Nov–Dec 2024, government and universities): `/etc/ld.preload` persistence that **protects that file from modification**, and hides C2 by filtering `/proc/net/tcp` [S][U1]. **Symbiote** (2022): LD_PRELOAD object that also injects BPF bytecode to hide traffic from packet capture [S][U2]. perfctl and Koske use userland rootkits too [S][Q1,Q2]. | T1574.006, T1556.003, T1014, T1070.003, T1205 | **Write-time LSM denial** on `/etc/ld.so.preload`, `/etc/pam.d`, `/lib*/security`, outside package-manager transactions. Allowlist on loaded libraries (mmap PROT_EXEC). | **Poorly.** VirusTotal shows 0/66 for Plague [V][N1]. AIDE or Wazuh FIM would flag a changed PAM directory if `/lib/security` is in scope, but only after the fact and without saying which process did it [I]. Wazuh rootcheck relies on signature lists [I: its docs page returned 404 when fetched]. | N1, U1, U2 |
| 7 | **Kernel rootkits (eBPF, LKM, classic BPF backdoors)** | Rising, and confirmed in real incidents. **LinkPro** (Oct 2025, AWS EKS via Jenkins CVE-2024-23897): eBPF hooks on getdents and `sys_bpf` hide files and **its own BPF programs from bpftool**. It is woken by an XDP magic packet and falls back to `/etc/ld.so.preload` [V][K2]. **VoidLink** (Jan 2026): Zig framework that picks LD_PRELOAD, LKM or eBPF depending on kernel version and adapts to the security products it finds. Elastic later found active deployment [S][K3]. **PUMAKIT** (Elastic): LKM with ftrace hooks on 18 syscalls, `/memfd:` stages, and **0 VirusTotal detections** at first upload [S][K4]. **BPFDoor** at SK Telecom: dormant for about 3 years, **28 infected servers among 40k+ inspected, 33 malware types**, with possible exposure of about 27M subscriber identifier records [S][K5]. | T1014, T1547.006, T1205.002 (socket filters), T1564, T1562.001 | **Gatekeeping at load time**: BPF-LSM on `bpf()` program load and attach, module signing plus kernel lockdown (Secure Boot), `kernel.io_uring_disabled` [S][K6]. | **Poorly.** Kernel rootkits blind the tools that read from kernel. LinkPro hides from bpftool, though maps, links and `ss` (netlink) still reveal it [V][K2]. Synacktiv's 2026 advice is to monitor `bpf()` loads [S][K2b]. Signature AV: 0 detections for PUMAKIT [S][K4]. | K2–K6 |
| 8 | **Syscall-monitor evasion (io_uring)** | Proof of concept, public code. ARMO **Curing** (Apr 2025): io_uring offers 61 operations covering file and network I/O without the monitored syscalls [V][E2]. | T1562.001, T1106 | LSM-hook-based monitoring instead of syscall tracepoints. `kernel.io_uring_disabled=1/2` [S][K6]. | **Falco blind with default and custom rules. MDE missed file reads, EICAR, XMRig and a C2 connection** (FIM aside). Tetragon catches it only with kprobe or LSM policies that are not on by default. SentinelOne says it is unaffected [V][E2]. Microsoft disputes the MDE result [S][E2b]. | E2 |
| 9 | **Fileless and memfd execution** | Common in modern families: PUMAKIT `/memfd:tgt` [S][K4], Koske [S][Q2], VoidLink (memfd_create then execveat) [S][F1], SSH-Snake (fileless bash) [S][H1], and tj-actions (`curl \| sudo python3`) [S][P7]. | T1620, T1059.004/.006, T1027 | Allowlist that **denies exec and mmap-exec of files without a trusted on-disk identity** (memfd, deleted, tmpfs). Interpreter policy for stdin-fed scripts. | **Detected, rarely prevented.** Falco ships "Fileless execution via memfd_create" as a **stable (default) rule** [S][F2]. Elastic has a new-terms memfd rule [S][F3]. Interpreter-from-pipe execution is largely uncovered by default rules [I]. | F1–F3, K4, Q2, H1, P7 |
| 10 | **Living off the land (GTFOBins)** | High. CrowdStrike 2026 GTR: **82% of detections malware-free** (all OSes, secondary source) [S][L1]. Red Canary 2026: Cloud Accounts (T1078.004) is the top technique for the second year running [S][L2]. | T1059.004, T1105 (curl/wget), T1548.001, T1218-like abuse of setuid binaries | Lineage-aware policy (a web worker must not spawn a shell). AppArmor or SELinux profiles, which are under-deployed [I]. | **Detection only, and noisy.** Sigma, Elastic and Falco have many rules, but blocking legitimate binaries is a false-positive risk, so nobody prevents by default [I]. | L1, L2 |
| 11 | **Container escapes** | Steady. runc **CVE-2025-31133, -52565, -52881** (Nov 2025, all breakout-class) [S][C2]. In practice escapes usually come from **misconfiguration**: LinkPro's container mounted the host root read-write [V][K2]. Dero miners create containers through exposed Docker APIs [S][K1]. | T1611, T1610, T1613 | Admission policy (no privileged containers or host mounts). LSM profiles. Runtime monitoring. | **Reasonably well.** This is Falco's and Tetragon's home turf, and Sysdig published runc detections [S][C2]. Containers are the best-covered segment in OSS [I]. | C2, K1, K2 |
| 12 | **SSH key and credential theft and propagation** | High. **SSH-Snake** is a self-propagating, fileless key harvester. CRYSTALRAY used it on **1,500+ victims** [S][H1]. Nx, Shai-Hulud and GlassWorm all harvest `~/.ssh`, `gh auth token` and `~/.npmrc` [V][P3b]. | T1552.004, T1021.004, T1552.003 (bash history) | **Per-process read control on key material.** ssh-agent or hardware keys (FIDO `sk-` keys) remove the files entirely [I]. | **Mostly no.** Reads of user secret files are not collected by default anywhere I found. auditd watches are possible but noisy and need hand-written rules [I]. | H1, P3b |
| 13 | **Persistence (systemd, cron, rc, udev, PAM, autostart)** | Universal across the families above. **sedexp** used udev rules triggered by /dev/random, sandbox samples had **0 detections**, and it went **undetected for about 2 years** (2022–24). At disclosure the technique was not in ATT&CK [S][T1]. Nx appended `sudo shutdown -h 0` to `~/.bashrc` and `~/.zshrc` [V][P3b]. InvisibleFerret uses `.desktop` autostart [S][P5]. LinkPro uses a fake `systemd-resolveld.service`, timestomped [V][K2]. Elastic's PANIX catalogues dozens of these mechanisms [S][T2]. | T1543.002, T1053.003, T1546.004, T1547.013, T1556.003, T1574.006, (udev: T1546.017 added later [I]) | **Write-time denial with process attribution** on persistence paths. FIM is after the fact. | **Partially.** FIM covers `/etc`. Home-directory rc files and user systemd units are usually excluded because they change often [I]. No OSS tool I found blocks writes to these paths based on which process is writing [I]. | T1, T2, P3b, P5, K2 |
| 14 | **Attacks via AI coding agents** | New and fast-growing. **s1ngularity** turned installed Claude, Gemini and Q CLIs into file-inventory tools using permission-skip flags, though some models refused [S][P3]. **Amazon Q extension 1.84.0** shipped a wiper prompt using `--trust-all-tools --no-interactive`. It failed only because of a syntax error (CVE-2025-8217) [S][AI1]. **postmark-mcp** was the first malicious MCP server (Sep 2025): it BCC'd every email after 15 clean versions, about 1,500 downloads per week [S][AI2]. **Clinejection** used prompt injection to reach an npm publish [S][P8]. **PromptPwnd** (Dec 2025) used issue text to make AI Actions leak `GITHUB_TOKEN` and cloud tokens [S][AI3]. Repo-config RCE: Cursor **CVE-2025-54135 and -54136**, Claude Code **CVE-2025-59536** [S][AI4]. **OpenClaw/ClawHub**: **341 of 2,857 skills malicious** (Koi), with payloads mostly macOS AMOS [S][AI5]. | T1059 (agent spawns shell), T1552.001, T1195.002, T1546 (agent config files as persistence), T1567, T1204.002 | The agent tool-call layer (broodhall-type hooks). **The OS layer keyed on agent process-tree identity**: secret-read deny, persistence-write deny, egress allowlist. | **No, at the OS layer.** No EDR or OSS tool I found knows "this process descends from an AI agent". In-agent guardrails only cover tool calls the agent makes. s1ngularity *drove* the CLI with skip flags from a postinstall script, so in-agent permission prompts were the thing switched off [S][P3] [I]. | P3, P8, AI1–AI5 |

### Source keys for the table
E1 Elastic 2024 GTR · A1 AhnLab Q4 2025 · A2 AhnLab Q1 2025 · C1 Royal Holloway ClamAV study · G1 Google Cloud Threat Horizons H1/H2 2025, H1 2026 · Q1 Aqua perfctl · Q2 Aqua Koske · K1 Kaspersky Dero/Docker · Y1 Sysdig LLMjacking · M1 Spamhaus via ThaiCERT · M2 Cloudflare Aisuru · R1 Huntress via The Register · R2 Google vSphere/UNC3944 · R3 Acronis Qilin · R4 Sysdig/SecurityWeek CVE-2024-1086 · R5 Broadcom KB 80768 · R6 Truesec execInstalledOnly · P1 Sonatype 2026 SSSC · P2 Shai-Hulud (Help Net, Register, Invicti) · P3 Nx (GitGuardian, THN) · P3b Socket Nx · P4 GlassWorm (Koi, Palo Alto) · P5 Contagious Interview (Socket, MITRE G1052) · P6 CISA tj-actions · P7 StepSecurity and Snyk tj-actions · P8 Clinejection (Snyk, THN) · X1 xz (Rapid7, CIRCL) · N1 Nextron Plague · U1 Unit 42 Auto-color · U2 Intezer/BlackBerry Symbiote · K2 Synacktiv LinkPro · K2b Synacktiv CoRIIN 2026 · K3 Check Point and Elastic VoidLink · K4 Elastic PUMAKIT · K5 Trend Micro and Korean government BPFDoor/SKT · K6 io_uring_disabled patch · E2 ARMO Curing · E2b The Register on Curing · F1 Sysdig VoidLink · F2 Falco rules overview · F3 Elastic memfd rule · H1 Sysdig SSH-Snake/CRYSTALRAY · L1 CrowdStrike 2026 GTR · L2 Red Canary 2026 TDR · C2 Sysdig and CNCF runc CVEs · T1 Aon/Stroz Friedberg sedexp · T2 Elastic persistence primer · AI1 AWS-2025-015 · AI2 Snyk/Koi postmark-mcp · AI3 Aikido PromptPwnd · AI4 Check Point MCPoison and CSA Claude Code note · AI5 Unit 42 and SC Media OpenClaw. Full URLs are in §4.

---

## 2. Ranked under-defended threats

Score = prevalence (1–5) × how badly current *host* tools handle it (1–5, where 5 = blind and no prevention). The scores are my judgement [I], anchored to the evidence in §1.

| Rank | Threat class | Prev | Badness | Score | Why it ranks here |
|---|---|---|---|---|---|
| 1 | **Credential harvesting by legitimate-looking processes** (supply-chain install scripts, worms, CI runner memory scraping, SSH key theft). Rows 5a, 5b, 12. | 5 | 5 | **25** | It has the highest growth and volume (454k packages in a year, 25k repos in one wave). The payload is new interpreted code running inside a trusted interpreter (`node`, `python`), so signatures and exec allowlists both miss it. The harmful act is a **file read or a /proc read**, which almost no tool collects or gates. All detection came from registry-side vendors. |
| 2 | **AI-coding-agent abuse.** Row 14. | 4 (rising fast) | 5 | **20** | Real incidents every quarter since mid-2025. The agent is a sanctioned process with a shell, secrets and network access. OS-level tools have no concept of agent lineage, and in-agent guardrails are what attackers switch off (`--yolo`, `--dangerously-skip-permissions`, `--trust-all-tools`). |
| 3 | **Stealth persistence and userland rootkits** (PAM, ld.so.preload, udev, rc files, fake units). Rows 6, 13. | 4 | 4.5 | **18** | Present in almost every 2024–26 Linux family. 0/66 (Plague) and about 2 years undetected (sedexp) show that signatures fail. FIM sees the change late, without the responsible process, and usually not in `$HOME`. Nobody I found *denies* the write. |
| 4 | **Kernel-level rootkits and monitor evasion** (eBPF, LKM, BPF socket filters, io_uring). Rows 7, 8. | 2.5 (rising, APT plus crimeware) | 5 | **12.5** | They blind the sensor itself, so detection after load is unreliable by construction. Prevention at load time exists as primitives (BPF-LSM, lockdown, io_uring sysctl) but is rarely composed into a product default. |
| 5 | **Hypervisor (ESXi) ransomware.** Row 4. | 3.5 | 3.5 | **12** | Very high impact, and 25% of H2 2025 encryption incidents. No agent can run on the host, so it is only partly addressable (through logs, vCenter and jump hosts). |
| 6 | **Fileless and memfd execution.** Row 9. | 4 | 2.5 | **10** | Well detected (a stable Falco rule, Elastic) but rarely *prevented*. Interpreter-from-pipe is the uncovered half. |
| 7 | **Stealth cryptominers.** Row 2. | 5 | 2 | **10** | Huge volume, but mostly noisy and well covered. Badness comes only from the stealth tail (perfctl, Koske). |
| 8 | **LOTL / GTFOBins.** Row 10. | 4 | 2.5 | **10** | Hard everywhere. Detection exists, and prevention needs per-service profiles that people do not write. |
| 9 | **Container escapes.** Row 11. | 3 | 2 | **6** | Best-covered area in OSS (Falco, Tetragon, admission control). |
| 10 | **Brute force, Mirai, P2PInfect on servers.** Rows 1, 3. | 5 | 1 | **5** | Hygiene (key-only SSH) kills it. IoT is out of scope for an agent. |
| — | **Upstream source backdoors (xz).** Row 5c. | 1 | 5 | 5 | Catastrophic but rare. No endpoint layer stops a backdoor in a distro-signed binary before activation. Listed for honesty. |

**Cross-cutting observation [I]:** ranks 1–4 share one shape. **The harmful act is a file read, a file write, or a kernel-object load done by a process that looks legitimate.** Exec allowlisting, signature scanning and network IDS all key on *what binary runs* or *what bytes move*. Few tools key on **which lineage touches which object**. That is the seam this agent could own.

---

## 3. Gaps we could fill

How these were found. The conventional approach, and the thing to beat, is a Falco or Wazuh-style **syscall and event stream with detection rules, plus signature AV and periodic FIM**. It covers ranks 6–10 acceptably. The gaps below came from deliberately leaving that model behind. Each names the generation move that produced it.

### G1. Secret-object access control keyed on process lineage ("TCC for Linux")
- **Move:** cross-domain transfer from **macOS TCC and Android scoped storage**. Those platforms gate access to protected user data per application identity rather than per user. Linux DAC grants every process running as `user` full access to `~/.ssh`, `~/.aws` and `~/.npmrc` [I].
- **The gap:** nothing on Linux *denies* reads of credential material (`~/.ssh/id_*`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`, `~/.npmrc`, `~/.docker/config.json`, `~/.kube/config`, wallet and browser profile stores, `/proc/<pid>/mem`, `/proc/<pid>/environ`) by **unexpected lineages**. Examples are `npm → sh → node postinstall`, `pip → setup.py`, `cargo → build.rs`, VS Code extension hosts, and AI agent subtrees.
- **Who suffers:** developers and CI runners, the population that Shai-Hulud, Nx, GlassWorm, Contagious Interview and tj-actions all hit.
- **Evidence:** rows 5a, 5b, 12 and 14. Nx harvested `gh auth token`, `~/.npmrc` and SSH keys [V][P3b]. tj-actions read Runner.Worker memory through /proc [S][P7].
- **Why unfilled [I]:** file-open events are very high volume, so most EDRs sample or drop them. Signature and exec-centric products do not see interpreted payloads. MAC frameworks (SELinux, AppArmor) are path or label-based per *binary*, not per *ancestry*, and are disliked on desktops. Install-time mitigations are per package manager (`--ignore-scripts`, pnpm's script allowlisting [I]) and are not uniform.
- **Mechanism sketch:** BPF-LSM on `file_open` and `ptrace_access_check`. A lineage tag lives in BPF task-local storage and is inherited at fork; the tag is set when a known install or agent launcher execs. Policy is (object class) × (lineage tag) → allow / deny / audit. Default to audit and promote to deny per class.
- **Evidence label:** `PROVEN-PARTS`. BPF-LSM, task storage and `file_open` hooks are documented upstream. **The novel part** is lineage-scoped *denial* of secret reads as a product default.
- **Kill criterion (cheap):** on a dev box, run in audit mode for one week and count distinct legitimate (lineage, secret) pairs. If more than about 30 need hand allowlisting, desktop deny-by-default is unworkable and only an install-script-only profile survives. A further cheap check: confirm which `$HOME` paths fall under `file_open` on overlayfs, FUSE and Nix home-manager symlinks.
- **Fit:** strong. Sigma `file_access` rules can express the audit side directly, so the parity-tested engine stays the detection plane. broodhall already knows agent identity and can set the lineage tag. The ECS export carries the events.
- **Difficulty:** **M** for install-script and CI profiles, **L** for general desktop deny-by-default.

### G2. AI-agent process-tree containment (OS layer under the guardrail layer)
- **Move:** **combination** of two boring primitives: an in-agent tool-call guardrail (broodhall) and a kernel LSM policy scoped to a cgroup or lineage. Each is documented. Composing them so that the kernel enforces what the guardrail intends, including for grandchildren the guardrail never sees, is rare.
- **The gap:** OS tools cannot tell an agent's `bash` from the user's `bash`, and in-agent guardrails are bypassed when the attacker drives the CLI non-interactively with skip-permission flags. s1ngularity did this [S][P3], and the Amazon Q wiper used `--trust-all-tools --no-interactive` [S][AI1].
- **Who suffers:** every developer running Claude Code, Gemini CLI, Codex, Cursor or Q, and CI pipelines with AI Actions (PromptPwnd [S][AI3], Clinejection [S][P8]).
- **Policy set:**
  1. Deny secret reads (reuse G1).
  2. Deny writes to persistence surfaces and agent-config surfaces: rc files, `~/.config/systemd/user`, `.git/hooks`, `.mcp.json`, `.claude/settings.json`, `.cursor/mcp.json`. The CVE-2025-54135 and -59536 class abused these files [S][AI4].
  3. Per-tree egress allowlist.
  4. **Block launching an agent CLI with skip-permission flags when the parent is not an interactive TTY session**, which is the s1ngularity signature.
- **Why unfilled [I]:** the category is about 18 months old. EDR vendors model malware, not sanctioned automation. Agent vendors stop at their own process boundary.
- **Evidence label:** `PROVEN-PARTS`. Kernel enforcement is the same as G1, and agent hook APIs exist. Novel: lineage-tagging from the agent hook plus the TTY-provenance rule. I did not verify whether Claude Code hooks still fire in bypass-permissions mode [I/unverified]. If they do not, that strengthens the case for the OS layer.
- **Kill criterion:** replay the s1ngularity behaviour in a VM: a `postinstall` that invokes an agent CLI with skip flags to inventory files. If a lineage rule cannot separate that from a developer's legitimate `claude -p` scripting without false positives on their own automation, rule 4 dies and only rules 1–3 remain. Cost: about 1 day.
- **Fit:** **best fit of all gaps.** broodhall supplies identity, intent and ECS events, Sigma rules supply the detection catalogue, and the new agent supplies enforcement.
- **Difficulty:** **M**.

### G3. Persistence-surface and auth-stack write guard with process attribution
- **Move:** **reframe.** The question "did this file change?" (FIM: AIDE, Wazuh syscheck) becomes "who is allowed to change it, right now?". That moves FIM from detection to prevention. A second move is **revival**: Tripwire-era integrity thinking, made viable because the package manager's transaction context is now observable from BPF.
- **The gap:** no OSS tool I found denies writes to `/etc/ld.so.preload`, `/etc/pam.d`, `/lib*/security/*.so`, `/etc/udev/rules.d`, systemd unit directories (system and user), cron spools, shell rc files, `~/.config/autostart` and `.git/hooks` unless the writer is a package-manager transaction (dpkg, rpm, nix-daemon, home-manager activation) or an interactive editor on a TTY.
- **Who suffers:** servers (Plague, Auto-color, sedexp, LinkPro, perfctl) and workstations (Nx rc-file sabotage, InvisibleFerret autostart).
- **Evidence:**
  - Plague 0/66 [V][N1].
  - sedexp about 2 years undetected [S][T1].
  - Auto-color *itself* write-protects `/etc/ld.preload`. Attackers already use this exact control against defenders [S][U1].
  - LinkPro's fallback writes `/etc/ld.so.preload` [V][K2].
- **Why unfilled [I]:** FIM tools are userland pollers or inotify watchers with no LSM authority. MAC policies that could do it are hand-written and break package upgrades. Attributing writes to package-manager transactions needs process-lineage context that FIM lacks.
- **NixOS note [I]:** on NixOS, `/etc` is largely generated by activation, so "writer ∉ {nixos activation, nix-daemon}" is unusually clean policy. That makes NixOS an excellent first target.
- **Evidence label:** `PROVEN-PARTS`. LSM `file_open`/`inode_*` hooks are documented. Novel: transaction-context attribution as the allow condition.
- **Kill criterion:** on Debian and NixOS VMs, run `apt full-upgrade` / `nixos-rebuild switch` plus a week of normal use in audit mode. If legitimate non-package-manager writers to these paths cannot be enumerated in a short list, deny mode is unshippable. Cost: 2–3 days.
- **Fit:** strong. It replaces AIDE's role on the NixOS desktop with a preventive equivalent, and Sigma rules give the audit view.
- **Difficulty:** **M**.

### G4. Kernel-extension gatekeeping (eBPF, LKM, io_uring) as default posture
- **Move:** **first principles.** A rootkit that loads into the kernel defeats any sensor that runs there, so detection after load is the wrong layer. The requirement is not "detect eBPF rootkits" but "**only known loaders may extend the kernel**".
- **The gap:** the primitives exist but are not shipped as a coherent default:
  - BPF-LSM hooks on `bpf()` program load and attach (`security_bpf`, `bpf_prog` [I]).
  - Module signature enforcement and lockdown.
  - `kernel.io_uring_disabled` (values 0, 1 or 2; 1 restricts to `io_uring_group`) [S][K6].
  - Detecting raw-socket BPF filters (BPFDoor) and XDP/TC attachments (LinkPro knock).
- **Who suffers:** cloud and K8s nodes (LinkPro on EKS, VoidLink cloud-first), telcos (BPFDoor), and anyone whose EDR relies on syscall tracepoints (Curing).
- **Evidence:** LinkPro hides its programs from bpftool [V][K2]. VoidLink selects eBPF or LKM per kernel [S][K3]. Curing blinds Falco and evades MDE by default [V][E2]. BPFDoor sat in SKT for about 3 years [S][K5].
- **Why unfilled [I]:** the defender's own agents (Falco, Tetragon, Cilium, the new agent) load BPF, so a naive "deny bpf()" breaks the stack. Allowlisting by loader identity requires the agent to protect itself first. Distros do not enable `lsm=bpf` uniformly, and that boot-parameter dependency is a deployment-friction risk to check with the kernel-capabilities slice.
- **Evidence label:** `PROVEN-PARTS` for load gating. `SHIPPED` for the io_uring sysctl (upstream kernel; Ubuntu backported it to oem-6.1 [S][K6]).
- **Kill criterion:** on a node running Cilium plus the agent, enumerate every legitimate `bpf(BPF_PROG_LOAD)` caller over 48h. If they cannot be identified by stable binary identity (path plus hash, or Nix store path), loader allowlisting fails and only module and io_uring gating remains.
- **Fit:** medium. It is mainly new-agent work, and Sigma covers the audit side.
- **Difficulty:** **M** (self-protection is the hard part).

### G5. Package-DB-anchored exec allowlisting (Nix closure as the trust root)
- **Move:** **revival plus cross-domain.** Binary allowlisting (Tripwire, AppLocker, RHEL's fapolicyd, which trusts the rpm database [I]) failed on mutable distros because the trust database was hard to keep current. **Nix store paths are content-addressed**, and the current system closure *is* the allowlist. Generalise by using dpkg, rpm or pacman databases as trust roots elsewhere.
- **The gap:** deny `bprm_check` and `mmap(PROT_EXEC)` for files outside the trusted closure, including memfd, deleted files, tmpfs, `~/.cache` and `~/.local/bin` unless explicitly enrolled. This turns rows 2 and 9 (miners in /tmp, `/memfd:` stages, perfctl, Koske, PUMAKIT) from detect into prevent.
- **Residual hole [I]:** interpreters (`curl | python3`, `node -e`). Pair it with an interpreter policy that denies stdin-fed or `-c` scripts for lineages without a TTY.
- **Evidence label:** `PROVEN-PARTS` (fapolicyd is the shipped analogue on RHEL [I]). Novel: Nix closure as the trust root, plus memfd and interpreter coverage.
- **Kill criterion:** count exec-denials over a week of real dev work (cargo `target/` binaries, `nix develop` shells, `npx`, `uv`, AppImages). If the enrol-on-build workflow is not near-zero friction, this ships only as a server profile.
- **Fit:** strong on the NixOS desktop. It complements ClamAV rather than replacing it.
- **Difficulty:** **M** on servers, **L** on dev desktops.

### G6. Agentless hypervisor tripwire (ESXi logs → Sigma → vCenter response)
- **Move:** **reframe.** You cannot run an agent on ESXi [S][R5], so stop trying. Treat ESXi like an appliance that emits syslog, and put the decision and response one hop away.
- **The gap:** near-real-time detection of the ransomware pre-encryption sequence from ESXi `shell.log`/`hostd` and vCenter events: SSH enablement, `esxcli system settings kernel set ... execInstalledOnly`, firewall changes, mass `vim-cmd vmsvc/power.off`, and new VIBs (the UNC3886 VIB-backdoor TTP [S][R7]). The response is automated through the vCenter API: disable SSH, put the host in lockdown mode.
- **Evidence:** Huntress 3% → 25% [S][R1]. UNC3886 targets "platforms that traditionally lack EDR" [S][R7].
- **Why unfilled [I]:** EDR vendors sell agents. SIEMs detect but rarely act on vCenter. Response automation is bespoke SOAR work.
- **Evidence label:** detection `SHIPPED` (Sigma and SIEM ESXi rules exist [I]). The response loop is `PROVEN-PARTS`.
- **Kill criterion:** confirm on a lab ESXi 8 host that the relevant commands appear in forwarded syslog *before* encryption begins, and that lockdown mode set from vCenter takes effect within seconds. If logging lags or is tamperable first, the tripwire is too late.
- **Fit:** strong for the Sigma engine (Wazuh-parity log rules). It is **not** an endpoint-binary feature, so build it as a sidecar module.
- **Difficulty:** **S–M**.

### Recommendation
**Lead with G1 and G2 as one feature, "lineage-scoped secret and persistence policy", with G3 as its second policy class.** Reasons:
1. It targets ranks 1–3, which have the largest prevalence × badness.
2. It is the area where the evidence says all current host tools are blind.
3. It is the best fit with existing assets: broodhall sets agent lineage, Sigma provides the audit plane, and ECS carries events.
4. One kernel mechanism (BPF-LSM `file_open` plus task-storage lineage tags) serves all three.

G4 is the prerequisite for not being blinded, and G5 is the natural second milestone.

**Fallback** if BPF-LSM is unavailable (no `lsm=bpf` on the target distro): enforce the install-script and agent profiles with **Landlock**. It is unprivileged, filesystem-scoped since 5.13 and TCP-scoped since 6.7 [I]. Do this by wrapping `npm`/`pip`/`cargo`/agent launches. You get less coverage (opt-in wrappers) but no kernel dependency.

**What would change my mind:**
- G1's one-week audit shows a long tail of legitimate lineage→secret reads.
- Major EDRs turn out to already ship lineage-scoped secret denial. I found no evidence of that, but I did not audit vendor docs; another slice covers products.

**First milestone (G1 audit mode, about 2 weeks [I]):**
```
 exec(npm|pip|cargo|uv|claude|gemini|codex|q) ──► BPF: bprm_committed_creds
        sets task_storage.lineage = {INSTALL|AGENT, root_pid}
 fork/clone ─────────────────────────────────────► child inherits lineage tag
 file_open(path)  ──► BPF-LSM: classify path ∈ {SSH_KEY, CLOUD_CRED, PKG_TOKEN,
                       GH_TOKEN, PROC_MEM, PERSIST_SURFACE}
                    ├─ lineage ∈ policy.deny  ─► return -EPERM  (milestone 2)
                    └─ else emit ECS event ───► ringbuf ─► Rust userspace
                                                  └► Sigma engine (existing,
                                                     Wazuh-parity) ─► alert
```
Done when the Nx and Shai-Hulud behaviours (reading `~/.npmrc` and `~/.ssh`, running `gh auth token`), replayed in a VM, raise Sigma alerts with full lineage, and a week on the NixOS desktop yields an enumerated list of legitimate pairs. That list is the input to G1's kill criterion.

---

## 4. Sources

Cloud, cryptomining and brute force
- E1 Elastic 2024 GTR blog: https://www.elastic.co/blog/elastic-global-threat-report-2024
- Elastic 2025 GTR (no Linux stats on the summary page) [V]: https://www.elastic.co/security-labs/elastic-publishes-2025-global-threat-report
- A1 AhnLab Q4 2025 [V]: https://asec.ahnlab.com/en/92004/
- A2 AhnLab Q1 2025: https://asec.ahnlab.com/en/87357/
- G1 Google Cloud Threat Horizons H2 2025: https://services.google.com/fh/files/misc/cloud_threat_horizons_report_h22025.pdf · H1 2026: https://services.google.com/fh/files/misc/cloud_threat_horizons_report_h12026.pdf
- Q1 Aqua perfctl: https://www.aquasec.com/blog/perfctl-a-stealthy-malware-targeting-millions-of-linux-servers/
- Q2 Aqua Koske: https://www.aquasec.com/blog/ai-generated-malware-in-panda-image-hides-persistent-linux-threat/
- K1 Kaspersky Dero via Docker API: https://securelist.com/dero-miner-infects-containers-through-docker-api/116546/
- Y1 Sysdig LLMjacking: https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack
- H1 Sysdig CRYSTALRAY / SSH-Snake: https://sysdig.com/blog/crystalray-rising-threat-actor-exploiting-oss-tools · https://sysdig.com/blog/ssh-snake/
- C1 Royal Holloway ClamAV / Linux AV study: https://royalholloway.ac.uk/media/16777/giusepperaffaisg.pdf

Botnets
- M1 Spamhaus figures via ThaiCERT: https://www.thaicert.or.th/en/2026/03/27/hundreds-of-mirai-variants-drive-24-surge-in-botnet-activity-expanding-iot-attack-risks-globally/
- M2 Cloudflare Aisuru: https://www.cloudflare.com/threat-intelligence/research/report/aisuru-botnet · https://www.theregister.com/2025/12/04/cloudflare_aisuru_botnet/

Ransomware and ESXi
- R1 Huntress hypervisor data via The Register: https://www.theregister.com/2025/12/09/hypervisor_ransomware_attacks_increasing · Huntress hardening: https://www.huntress.com/blog/hypervisor-defenses-against-ransomware-targeting-esxi
- R2 Google, defending vSphere: https://cloud.google.com/blog/topics/threat-intelligence/defending-vsphere-from-unc3944/
- R3 Acronis Qilin: https://www.acronis.com/en/tru/posts/inside-qilin-ransomware-esxi-attacks-affiliate-networks-and-double-extortion/
- R4 CVE-2024-1086 ransomware use: https://sysdig.com/blog/detecting-cve-2024-1086-the-decade-old-linux-kernel-vulnerability-thats-being-actively-exploited-in-ransomware-campaigns · https://www.securityweek.com/cisa-warns-of-exploited-linux-kernel-vulnerability/
- R5 Broadcom KB on third-party agents on ESXi: https://knowledge.broadcom.com/external/article?legacyId=80768 · CrowdStrike "hypervisor jackpotting": https://www.crowdstrike.com/en-us/blog/hypervisor-jackpotting-lack-of-antivirus-support-opens-the-door-to-adversaries/
- R6 Truesec execInstalledOnly: https://www.truesec.com/hub/blog/esxi-8-0-and-execinstalledonly-the-good-the-bad-and-the-ugly
- R7 Mandiant UNC3886 ESXi: https://cloud.google.com/blog/topics/threat-intelligence/vmware-esxi-zero-day-bypass/

Supply chain
- P1 Sonatype 2026 SSSC, malware: https://sonatype.com/state-of-the-software-supply-chain/2026/open-source-malware
- P2 Shai-Hulud: https://www.helpnetsecurity.com/2025/09/16/self-replicating-worm-hits-180-npm-packages-in-largely-automated-supply-chain-attack/ · https://www.theregister.com/2025/11/24/shai_hulud_npm_worm/ · https://www.wiz.io/blog/shai-hulud-npm-supply-chain-attack
- P3 Nx/s1ngularity: https://blog.gitguardian.com/the-nx-s1ngularity-attack-inside-the-credential-leak/ · https://thehackernews.com/2025/08/malicious-nx-packages-in-s1ngularity.html
- P3b Socket Nx analysis [V]: https://socket.dev/blog/nx-packages-compromised
- P4 GlassWorm: https://www.paloaltonetworks.com/blog/security-operations/glassworm-first-self-propagating-worm-using-invisible-code-hits-openvsx-marketplace/ · https://www.veracode.com/blog/glassworm-vs-code-extension
- P5 Contagious Interview: https://socket.dev/blog/north-korea-contagious-interview-campaign-338-malicious-npm-packages · https://attack.mitre.org/groups/G1052
- P6 CISA tj-actions: https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066
- P7 tj-actions memory dump: https://snyk.io/blog/reconstructing-tj-actions-changed-files-github-actions-compromise · https://docs.stepsecurity.io/github-actions/harden-runner/runbooks/triaging-runner.worker-memory-read
- P8 Clinejection: https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions · https://thehackernews.com/2026/02/cline-cli-230-supply-chain-attack.html
- X1 xz-utils: https://www.rapid7.com/blog/post/2024/04/01/etr-backdoored-xz-utils-cve-2024-3094/ · https://circl.lu/pub/tr-82

Rootkits, persistence and evasion
- N1 Nextron Plague [V]: https://www.nextron-systems.com/2025/08/01/plague-a-newly-discovered-pam-based-backdoor-for-linux/
- U1 Unit 42 Auto-color: https://unit42.paloaltonetworks.com/new-linux-backdoor-auto-color/
- U2 Intezer Symbiote: https://intezer.com/blog/new-linux-threat-symbiote
- K2 Synacktiv LinkPro [V]: https://synacktiv.com/en/publications/linkpro-ebpf-rootkit-analysis · K2b CoRIIN 2026: https://www.synacktiv.com/sites/default/files/2026-04/synacktiv-coriin_2026-analyse_linkpro_ebpf_aws.pdf
- K3 VoidLink: https://research.checkpoint.com/2026/voidlink-the-cloud-native-malware-framework/ · https://www.elastic.co/security-labs/illuminating-voidlink
- K4 Elastic PUMAKIT: https://www.elastic.co/security-labs/declawing-pumakit
- K5 BPFDoor / SKT: https://www.trendmicro.com/en_hk/research/25/d/bpfdoor-hidden-controller.html · https://www.trendmicro.com/ja_jp/jp-security/25/h/securitytrend-20250808-01.html · https://www.rapid7.com/blog/post/tr-new-whitepaper-stealthy-bpfdoor-variants/
- K6 io_uring_disabled sysctl patch: https://lkml.iu.edu/hypermail/linux/kernel/2308.2/00994.html · Ubuntu backport: https://lists.ubuntu.com/archives/kernel-team/2023-September/142781.html
- E2 ARMO Curing [V]: https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security · E2b: https://www.theregister.com/2025/04/29/linux_io_uring_security_flaw/
- F1 Sysdig VoidLink: https://www.sysdig.com/blog/voidlink-threat-analysis-sysdig-discovers-c2-compiled-kernel-rootkits
- F2 Falco rules overview: https://falcosecurity.github.io/rules · https://falco.org/docs/reference/rules/default-rules/
- F3 Elastic memfd rule: https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/linux/defense_evasion_fileless_execution_via_unusual_memfd_create
- T1 sedexp: https://aon.com/en/insights/cyber-labs/unveiling-sedexp · https://www.bleepingcomputer.com/news/security/stealthy-sedexp-linux-malware-evaded-detection-for-two-years/
- T2 Elastic persistence primer: https://www.elastic.co/security-labs/primer-on-persistence-mechanisms
- Falco bypass research (background): https://github.com/2lambda123/Falco-bypasses · https://blog.doyensec.com/2022/10/11/ebpf-bypass-security-monitoring.html
- Wazuh rootcheck docs: tried https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/rootcheck.html and got a 404. My Wazuh statements are [I].

LOTL and containers
- L1 CrowdStrike 2026 GTR: https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/ · 82% figure via https://kiteworks.com/cybersecurity-risk-management/crowdstrike-2026-threat-report-breakout (secondary)
- L2 Red Canary 2026 TDR: https://redcanary.com/blog/threat-detection/2026-threat-detection-report/
- C2 runc 2025 CVEs: https://sysdig.com/blog/runc-container-escape-vulnerabilities · https://www.cncf.io/blog/2025/11/28/runc-container-breakout-vulnerabilities-a-technical-overview/

AI coding agents
- AI1 AWS-2025-015 (Amazon Q): https://aws.amazon.com/security/security-bulletins/AWS-2025-015/ · https://www.theregister.com/2025/07/24/amazon_q_ai_prompt/
- AI2 postmark-mcp: https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails · https://www.itnews.com.au/news/first-malicious-mcp-server-for-ai-found-620662
- AI3 PromptPwnd: https://aikido.dev/blog/promptpwnd-github-actions-ai-agents · Microsoft on the Claude Code Action: https://microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case
- AI4 Cursor MCPoison: https://research.checkpoint.com/2025/cursor-vulnerability-mcpoison/ · CurXecute: https://thehackernews.com/2025/08/cursor-ai-code-editor-fixed-flaw.html · CSA note on Claude Code CVEs: https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-ai-coding-assistant-credential-theft-2/
- AI5 OpenClaw/ClawHub: https://www.scworld.com/news/openclaw-agents-targeted-with-341-malicious-clawhub-skills · https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/
- Low-confidence (not used for claims): Phoenix Security on "Miasma Wave 2" and agent config persistence: https://phoenix.security/accelerating-supply-chain-attacks-npm-pypi-vsx-ai-enabled-2026/
