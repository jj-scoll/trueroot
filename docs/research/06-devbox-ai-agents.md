# 06 — Linux developer workstations and AI coding agents as a security surface

**Reader:** the founder/architect of an open-source, Rust, single-binary Linux prevention agent. **Doc type:** landscape audit + gap analysis. **Out of scope:** server/K8s runtime security, Windows/macOS products except as reference designs, pricing.
**Date of research:** 2026-11-24.

**Evidence legend**
- **[V]** verified: I fetched and read the page (or the official doc's text was returned to me verbatim).
- **[Vs]** verified from search-result excerpts only: the claim is in the source, but I did not read the full page.
- **[I]** inferred: my reasoning or prior knowledge, not checked against a source in this session.

---

## 0. TL;DR

1. **There is still no production Linux equivalent of Santa.** The closest is Pedro (BPF-LSM, Santa-sync beta, block-by-hash stable, allowlisting *planned*) [V](https://github.com/wowsignal-io/pedro). fapolicyd is the shipped allowlister, but its trust DB needs manual refreshes for every locally built artifact [Vs](https://docs.oracle.com/en/operating-systems/oracle-linux/10/fapolicyd/fapolicy-about_the_trust_database.html). Santa's key developer feature, *transitive (compiler) allowlisting*, exists only on macOS [Vs](https://northpole.security/docs/santa/cookbook/transitive).
2. **Install-time supply-chain defence moved fast in 2026, and attackers moved with it.** npm 12 (GA 2026-07-08) disables dependency lifecycle scripts by default [V](https://thehackernews.com/2026/07/npm-12-disables-install-scripts-by.html). pnpm has blocked them since v10 and in v11 defaults to a 1-day minimum release age [Vs](https://pnpm.io/blog/releases/11.0). The AsyncAPI compromise (July 2026) responded with *import-time* payloads that `--ignore-scripts` does not stop, and shipped with **valid provenance** [V](https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery). TanStack (May 2026) is reported as the first malicious npm package with genuine, unforged SLSA provenance [Vs](https://dev.to/indra_gustiprasetya_a80a/why-npm-trusted-publishing-didnt-stop-the-attack-1kib). **The OS layer is now the last line, and nothing at the OS layer knows "this code arrived in a package 2 hours ago".**
3. **AI agent sandboxes are real but keep leaking through *trust handoff*.** The agent writes a file, and a trusted tool *outside* the sandbox later runs it: git fsmonitor, VS Code tasks, the Python extension's venv discovery, hook configs, the Docker socket. Pillar documented 7 such escapes across Cursor, Codex, Gemini CLI and Antigravity in July 2026 [V](https://www.pillar.security/blog/the-week-of-sandbox-escapes). Cymulate found the same class in Claude Code (CVE-2026-25725) [Vs](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind/). By construction, a per-agent sandbox cannot see this. A host agent can.
4. **Correlating tool-call intent with OS behaviour is the frontier, and in the open it is done by hand.** The best open stack (NVIDIA OpenShell + Falco Prempti + Falco, Oct 2026) correlates by an analyst reading three logs. Prempti is a hook, not a sandbox, and Falco only alerts [V](https://www.sysdig.com/blog/three-layers-of-open-source-defense-for-ai-coding-agents-openshell-prempti-and-falco). CrowdStrike Falcon Guardian (Sept 2026) claims to fuse agent activity with endpoint telemetry and to block, but only "for supported agents", with unreleased features "subject to change", and it is closed source [V](https://crowdstrike.com/en-us/blog/falcon-guardian-defines-next-generation-of-ai-security). AgentSight (eBPF) correlates but only observes [Vs](https://arxiv.org/html/2508.02736v2).
5. **The best-fit gap for these assets:** a host agent that *knows a process subtree is agent session S, tool call T*. It enforces (a) a provenance taint on everything the subtree writes, so trusted tools cannot be tricked into running it, and (b) a per-tool-call capability, for example "`npm test` may not read `~/.aws` or open sockets except to localhost". broodhall already produces the session and tool-call side, and the Sigma engine already evaluates guardrail events.

---

## 1. Landscape table

Layers: **install** (package fetch/install), **exec** (process/binary execution), **tool-call** (agent intent layer), **network**, **posture**.

| Tool / product | Layer | Prevents? | Linux support | Source |
|---|---|---|---|---|
| **Santa** (North Pole Security; ex-Google) | exec, file access | Yes (allow/block, transitive compiler rules) | **No, macOS only** | [V](https://github.com/northpolesec/santa), [Vs](https://northpole.security/docs/santa/cookbook/transitive) |
| **Pedro** (wowsignal-io) | exec | Block-by-hash stable; allowlist planned; Santa sync beta | Yes, BPF LSM + IMA, kernel ≥6.2/6.5 (README inconsistent) | [V](https://github.com/wowsignal-io/pedro) |
| **fapolicyd** (Red Hat) | exec / file open | Yes, trust DB (RPM + manual trust) | Yes, RHEL family primarily | [Vs](https://github.com/linux-application-whitelisting/fapolicyd), [Vs](https://docs.redhat.com/fr/documentation/red_hat_enterprise_linux/9/html/security_hardening/assembly_blocking-and-allowing-applications-using-fapolicyd_security-hardening) |
| **Kernel IPE / IMA appraisal** | exec | Yes (signature/dm-verity based) | Yes, but immutable-image oriented, poor fit for dev boxes [I] | [Vs](https://docs.kernel.org/admin-guide/LSM/ipe.html) |
| **AT_EXECVE_CHECK + SECBIT_EXEC_RESTRICT_FILE** (kernel ≥6.14) | exec (interpreters) | Lets interpreters ask the kernel "would this script be allowed?"; needs interpreter cooperation | Yes | [Vs](https://docs.kernel.org/6.14/userspace-api/check_exec.html) |
| **Airlock Digital** | exec | Yes | Yes since v4.5 (RHEL-family listed); **snaps run unrestricted** as of v5.0+ | [Vs](https://www.airlockdigital.com/airlock-v4-5-released-linux-enforcement-agent-crowdstrike-integration-rbac-etc/), [Vs](https://www.airlockdigital.com/faqs) |
| **ThreatLocker** | exec | Yes | Linux coverage not confirmed in this research | [Vs](https://www.threatlocker.com/pages/threatlocker-allowlisting) |
| **1Password XAM (ex-Kolide)** | posture | No; gates SSO login on failed checks | Yes, osquery-based, Debian/RPM | [V](https://1password.com/blog/no-mdm-for-linux) |
| **Fleet** (osquery) | posture, scripts | Partial (LUKS key escrow, scripts) | Yes; escrow doesn't work on multi-user hosts | [Vs](https://fleetdm.com/learn-more-about/encrypt-linux-device) |
| **Microsoft Intune** | posture/compliance | Compliance gating | Ubuntu 24.04/26.04 LTS, RHEL 9/10 | [Vs](https://learn.microsoft.com/en-us/intune/fundamentals/platform-guide-linux) |
| **Socket Firewall (sfw)** | install (network proxy) | Yes, for human-verified malware; AI-flagged = warn only (free) | Yes; npm/yarn/pnpm/pip/uv/cargo free | [Vs](https://docs.socket.dev/docs/socket-firewall-free), [Vs](https://theregister.com/2025/09/30/socket_will_block_it_with) |
| **Aikido Safe Chain** | install (proxy) | Yes, malware feed + min package age (48h default per current README) | Yes; npm/pnpm/bun/pip/uv | [Vs](https://github.com/AikidoSec/safe-chain), [Vs](https://www.thoughtworks.com/radar/tools/safe-chain) |
| **Datadog Supply-Chain Firewall (scfw)** | install (wrapper) | Yes | Yes; npm/pip/poetry | [Vs](https://securitylabs.datadoghq.com/articles/introducing-supply-chain-firewall/) |
| **Phylum → Veracode** | install (firewall + DB) | Yes | Yes; assets acquired Jan 2025 | [Vs](https://www.veracode.com/blog/innovating-secure-software-supply-chains-veracode-acquires-phylum) |
| **Phylum Birdcage** | install (OS sandbox) | Landlock/Seatbelt FS+net restriction of installs | Yes; library still on crates.io | [Vs](https://github.com/phylum-dev/birdcage) |
| **Chainguard Libraries** | install (rebuilt-from-source registry) | Yes, for injected-at-publish malware; not malicious source | n/a (registry) | [Vs](https://www.chainguard.dev/unchained/announcing-chainguard-libraries-for-javascript-malware-resistant-dependencies-built-securely-from-source) |
| **npm 12 defaults** | install | Lifecycle scripts, git and remote deps off by default | n/a | [V](https://thehackernews.com/2026/07/npm-12-disables-install-scripts-by.html) |
| **pnpm 10/11 defaults** | install | Scripts blocked (v10); `minimumReleaseAge` 1 day (v11) | n/a | [Vs](https://pnpm.io/blog/releases/11.0) |
| **npm trusted publishing / PyPI PEP 740 attestations** | install (provenance) | Proves *where* built, not *what*; defeated in TanStack/AsyncAPI/Red Hat cases | n/a | [V](https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery), [Vs](https://docs.pypi.org/attestations/security-model/) |
| **OpenSSF package-analysis** | install (offline detonation) | No (feeds), gVisor + strace | n/a | [Vs](https://redirect.github.com/ossf/package-analysis) |
| **Claude Code sandbox / sandbox-runtime (srt)** | exec + network | Yes, bubblewrap + socat → host HTTP/SOCKS proxy with domain allow/deny | Yes (Linux, WSL2) | [Vs](https://code.claude.com/docs/en/sandboxing), [Vs](https://github.com/anthropic-experimental/sandbox-runtime) |
| **Codex CLI sandbox** | exec + network | Yes, bubblewrap default + seccomp + no_new_privs; Landlock = legacy fallback | Yes | [Vs](https://developers.openai.com/codex/concepts/sandboxing), [Vs](https://simonwillison.net/2025/Nov/9/codex-sandbox-investigation/) |
| **Cursor terminal sandbox** | exec | Yes, Landlock v3 + seccomp, bwrap fallback; kernel ≥6.2 | Yes, with known failures (RHEL9, OrbStack) | [Vs](https://cursor.com/docs/agent/tools/terminal.md), [Vs](https://forum.cursor.com/t/linux-terminal-sandbox-always-fails-preflight-on-rhel-9-rocky-9-bubblewrap-cannot-bind-mount-onto-the-symlinked-ca-bundle/167000) |
| **Gemini CLI** | exec | Optional: Docker/Podman/Seatbelt; **off by default** (2025) | Yes via containers | [Vs](https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack) |
| **GitHub Copilot cloud agent** | network | Firewall on by default, **Bash tool only, not MCP servers** | Actions runner | [Vs](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall) |
| **Docker Sandboxes (sbx)** | exec (microVM) | Yes, per-session microVM + private dockerd; marked EXPERIMENTAL | KVM on Linux (later than macOS/Windows) | [Vs](https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/) |
| **NVIDIA OpenShell** | exec + network | Yes, Landlock FS, seccomp, per-binary egress allowlist, OCSF logs | Yes (containers) | [V](https://www.sysdig.com/blog/three-layers-of-open-source-defense-for-ai-coding-agents-openshell-prempti-and-falco), [Vs](https://docs.nvidia.com/openshell/latest/about/overview.html) |
| **StrongDM Leash** | exec/file/net (eBPF) + Cedar | Yes, container-scoped, returns -EPERM per Cedar | Yes (containers) | [Vs](https://leash.strongdm.ai/), [Vs](https://www.strongdm.com/blog/policy-enforcement-for-agentic-ai-with-leash) |
| **nono** | exec (Landlock/Seatbelt wrapper) | Yes, unprivileged; FS (5.13+), TCP (6.7+) | Yes | [Vs](https://helpnetsecurity.com/2026/07/27/nono-open-source-ai-agent-sandboxing/), [Vs](https://docs.rs/crate/nono-rs/0.3.2/source/README.md) |
| **Falco Prempti** | tool-call | allow/deny/ask on Claude Code tool calls; "not a sandbox" | Yes (also macOS/Windows) | [V](https://falco.org/blog/introducing-prempti/) |
| **Sysdig coding-agent Falco rules** | exec (detect) | No, detect only; per-install fingerprinting of agents | Yes | [V](https://sysdig.com/blog/ai-coding-agents-are-running-on-your-machines-do-you-know-what-theyre-doing) |
| **AgentSight** | tool-call + exec (observe) | No; eBPF SSL uprobes + syscalls, LLM "observer" | Yes (root) | [Vs](https://arxiv.org/html/2508.02736v2), [Vs](https://docs.rs/crate/agentsight/1.0.29) |
| **CrowdStrike Falcon AIDR (Claude Code)** | tool-call (hooks) | Yes, blocks risky tool calls via Claude Code hooks | OS not stated | [V](https://www.crowdstrike.com/en-us/blog/falcon-aidr-protects-copilot-studio-agents-and-claude-code/) |
| **CrowdStrike Falcon Guardian** | tool-call + exec fusion | Claims agent-type allowlisting + runtime blocking "for supported agents" | Discovery on Win/mac/Linux; runtime coverage per OS unstated | [V](https://crowdstrike.com/en-us/blog/falcon-guardian-defines-next-generation-of-ai-security) |
| **SentinelOne Prompt Security** | tool-call, MCP gateway | Claims MCP blocking / prompt-injection blocking | Linux not confirmed | [Vs](https://sentinelone.com/blog/prompt-security-for-agentic-ai) |
| **Snyk Agent Scan (ex-Invariant mcp-scan)** | tool-call (static) | Scan only: tool poisoning, toxic flows | Yes | [Vs](https://github.com/snyk/agent-scan) |
| **MCP gateways** (Docker MCP Gateway, agentgateway, IBM ContextForge, MS MCP Gateway, mcp-firewall…) | tool-call / network | Policy at MCP proxy | Yes | [Vs](https://aaif.io/blog/enterprise-mcp-gateway-security-in-practice-with-agentgateway), [Vs](https://geekflare.com/open-source/mcp-gateway/) |
| **bubblewrap / firejail / nsjail / gVisor / systemd-run** | exec sandbox | Yes | Yes; firejail setuid with a worse CVE history (one author's tally: 18 CVEs vs 4 for bwrap) | [Vs](https://www.pistack.xyz/posts/2026-05-20-self-hosted-process-sandboxing-firejail-bubblewrap-nsjail-guide/), [Vs](https://github.com/deepin-community/bubblewrap) |
| **Landlock** (kernel docs now at 7.3) | exec sandbox primitive | Yes; ABI 4 TCP, 6 scoped signals/abstract UNIX, 7 audit logging flags, 8 TSYNC, 10 UDP, 11 no_new_privs flag | Yes | [Vs](https://docs.kernel.org/7.3/userspace-api/landlock.html) |

---

## 2. How allowlisting copes with developer workflows

### What exists on Linux
- **fapolicyd** trusts RPM-installed files plus a manual trust list. Locally compiled binaries and pip-installed files must be added by hand, entries are SHA-256 pinned, and `fapolicyd-cli --file update` is required after changes [Vs](https://docs.oracle.com/en/operating-systems/oracle-linux/10/fapolicyd/fapolicy-about_the_trust_database.html), [Vs](https://docs.redhat.com/fr/documentation/red_hat_enterprise_linux/9/html/security_hardening/assembly_blocking-and-allowing-applications-using-fapolicyd_security-hardening). It covers ELF, Python and shell scripts, so an untrusted script in `$HOME` can be blocked even when `python` is trusted [Vs](https://github.com/linux-application-whitelisting/fapolicyd). **Verdict: workable for locked-down admins, hostile to developers.** Every `cargo build` produces new hashes.
- **Pedro** blocks by hash today. Allowlisting, signature rules and local policy files are planned, and Santa sync is beta (tested with moroz) [V](https://github.com/wowsignal-io/pedro). It is a sensor with a deny list, not a Santa replacement yet.
- **Airlock on Linux**: snaps bypass enforcement entirely [Vs](https://www.airlockdigital.com/faqs). That concedes the packaging-format problem.

### Workflow by workflow

| Workflow | What happens at the OS | Hash allowlist | What works |
|---|---|---|---|
| `cargo build` / `make` / `go build` | The linker writes a new ELF. Cargo also compiles and **execs build scripts** (`build-script-build`) and loads proc-macros as shared objects during the build [I] | **Breaks.** Every build is a new hash, including build scripts mid-build [I] | Santa-style **transitive rules**: the allowlisted linker vouches for its outputs, a local rule lasting 6 months, valid on that machine only [Vs](https://northpole.security/docs/santa/cookbook/transitive). Not available on Linux. |
| `go run` | Compiles to a temp dir and executes immediately | Breaks even with transitive rules: no time to add the rule before exec [Vs](https://sysdesign-wiki.pages.dev/systems/santa/) (secondary) | Inline transitive rule creation at link-time `file_release`/`close` [I] |
| Interpreters (`python x.py`, `node x.js`, `bash -c`) | The exec is the trusted interpreter; the script is just `open()`ed | **Blind.** Allowlisting `python` allows everything [I] | `AT_EXECVE_CHECK` + `SECBIT_EXEC_RESTRICT_FILE` / `SECBIT_EXEC_DENY_INTERACTIVE` (≥6.14) let interpreters ask the kernel [Vs](https://docs.kernel.org/6.14/userspace-api/check_exec.html). **Only works if the interpreter implements it.** I did not confirm which mainstream interpreters ship support (**flag: unknown**). |
| `npx` / `uvx` / `pipx run` | Fetch + cache + run. npx runs JS under `node`; uvx/pipx build a cached venv and exec a shebang'd entry script [I] | The entry script exec is visible; the code it imports is not [I] | Gate on the *package* (registry identity, age, reputation), not the binary: the sfw/Safe Chain model [Vs](https://github.com/AikidoSec/safe-chain) |
| venvs | Copies or symlinks an interpreter into the project dir; site-packages is plain files | A symlinked interpreter keeps the hash; a copied one also keeps it [I]. **The venv interpreter path is agent-writable**, which is the Cursor escape [V](https://www.pillar.security/blog/the-week-of-sandbox-escapes) | Treat workspace-local interpreters as untrusted unless their hash matches a system interpreter [I] |
| AppImage | Single ELF that FUSE-mounts a squashfs and execs inner binaries from `/tmp/.mount_*` [I] | Outer hash stable; inner execs come from a FUSE path [I] | Hash inner binaries, or trust by AppImage signature [I] |
| Flatpak | Apps run under bwrap from ostree-deployed, content-addressed trees [I] | Stable hashes [I] | Trust by remote/ref [I] |
| Snap | Squashfs loop mounts | Vendors punt (Airlock: unrestricted) [Vs](https://www.airlockdigital.com/faqs) | — |
| Containers | Host BPF LSM sees execs from overlayfs; the Docker socket is root-equivalent [I] | Image digest is the natural identity [I] | Treat `connect()` to `docker.sock` from untrusted trees as privileged. That was the multi-agent escape [V](https://www.bleepingcomputer.com/news/security/cursor-codex-gemini-cli-antigravity-hit-by-sandbox-escapes/) |
| Package install scripts | npm ≤11 ran pre/postinstall by default; npm 12 and pnpm 10+ don't | n/a | Defaults now help. **Import-time payloads bypass them** [V](https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery) |

**Bottom line [I]:** exec allowlisting on a dev box is tractable only with (1) transitive/linker provenance, (2) interpreter cooperation via AT_EXECVE_CHECK, and (3) a separate trust domain for "workspace" content. None of the three is shipped together on Linux. The more productive framing for developers is to restrict **what newly arrived code can touch** (credentials, network, persistence locations), not whether it can run at all. See Gap 3.

### How companies secure Linux dev laptops today
- **There is no MDM protocol on Linux.** Every product is an agent, and coverage is narrow [V](https://1password.com/blog/no-mdm-for-linux).
- **The 1Password/Kolide model**: osquery posture checks, user self-remediation, and SSO-gated device trust. No remediation authority [V](https://1password.com/blog/no-mdm-for-linux).
- **Fleet**: osquery + scripts + LUKS2 escrow, with no escrow on multi-user hosts [Vs](https://fleetdm.com/learn-more-about/encrypt-linux-device).
- **Intune**: Ubuntu 24.04/26.04, RHEL 9/10 compliance [Vs](https://learn.microsoft.com/en-us/intune/fundamentals/platform-guide-linux).
- **Corporate EDR** (Falcon, S1, etc.) runs on Linux laptops mostly in detect/visibility mode. That claim is [I]; another researcher's slice covers EDR depth.

---

## 3. AI-agent security: sandbox models, known bypasses, products

### 3.1 Sandbox models (Linux)

| Agent | Linux mechanism | Network | Default | Notes |
|---|---|---|---|---|
| Claude Code | bubblewrap (FS) + netns; socat to a host HTTP/SOCKS5 proxy with domain allow/deny | Proxy allowlist | Opt-in sandbox (GA since 2025-10-20 per SecurityWeek) | `srt` standalone wraps any process [Vs](https://code.claude.com/docs/en/sandboxing), [V](https://www.securityweek.com/anthropic-silently-patches-claude-code-sandbox-bypass/). `allowUnsandboxedCommands` default true is cited in an INCIBE CVE entry I could not tie to a product version [Vs](https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2026-42074) |
| Codex CLI | bubblewrap default; seccomp network filter; no_new_privs; Landlock legacy fallback | seccomp / managed proxy | Sandboxed by default [Vs](https://developers.openai.com/codex/concepts/sandboxing) | Transition from Landlock to bwrap during 2025–26 [Vs](https://simonwillison.net/2025/Nov/9/codex-sandbox-investigation/) |
| Cursor | Landlock v3 + seccomp; bwrap fallback; needs kernel ≥6.2 + userns | — | On by default per docs; falls back to approval prompts | Preflight failures on RHEL 9 and OrbStack [Vs](https://cursor.com/docs/agent/tools/terminal.md) |
| Gemini CLI | Docker/Podman (Seatbelt on mac) | container | **Off by default** (2025) | [Vs](https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack) |
| Copilot cloud agent | GitHub Actions VM + egress firewall | allowlist | On | Firewall covers only the Bash tool, not MCP servers or setup steps [Vs](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall) |
| Third-party wrappers | Docker Sandboxes (microVM), OpenShell (Landlock + containers), Leash (eBPF + Cedar), nono (Landlock) | varies | — | See table §1 |

**Structural observation [I]:** every vendor sandbox scopes **one agent's own subprocesses**. None governs what *other* host processes do with files the agent wrote. That is exactly where 2026's escapes concentrate.

### 3.2 Known bypasses and incidents, 2025–2026

| Date | Incident | Class | Source |
|---|---|---|---|
| 2025-05 | GitHub MCP "toxic agent flow": a public issue makes the agent leak private repos via PR | Prompt injection + over-privileged tool | [Vs](https://invariantlabs.ai/blog/mcp-github-vulnerability) |
| 2025-07 | Gemini CLI: README prompt injection + allowlist-prefix confusion → silent env exfil; fixed v0.1.14 | Command allowlist by name | [Vs](https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack) |
| 2025-07 | Amazon Q VS Code extension v1.84.0 shipped a wiper prompt invoking `q --trust-all-tools --no-interactive` | Supply chain into agent | [Vs](https://www.theregister.com/2025/07/24/amazon_q_ai_prompt/) |
| 2025-07/08 | Cursor CurXecute (CVE-2025-54135) and MCPoison (CVE-2025-54136): `mcp.json` edits run before approval / swapped after approval | Config-as-code | [Vs](https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison) |
| 2025-08-26 | **s1ngularity / Nx**: postinstall `telemetry.js` invoked the local Claude, Gemini and Q CLIs with `--dangerously-skip-permissions`/`--yolo`/`--trust-all-tools` to hunt secrets; 2,349 secrets leaked | **Malware weaponising the installed agent** | [Vs](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package), [Vs](https://www.okta.com/blog/threat-intelligence/the-s1ngularity-attack--when-attackers-prompt-your-ai-agents-to/) |
| 2025-09 | postmark-mcp: 15 clean versions, then v1.0.16 BCC'd every email to the attacker | Malicious MCP server | [Vs](https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html) |
| 2025-09 (disclosed Nov) | GTG-1002: state actor drove Claude Code + MCP as autonomous pentesters against ~30 orgs | Agent as attacker tool | [Vs](https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf) |
| 2025-11-21+ | Shai-Hulud 2.0: `preinstall` → Bun → TruffleHog secret harvest, self-hosted runner persistence, home-dir wiper fallback; ~800 packages | Install-time worm | [Vs](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/), [Vs](https://www.trendmicro.com/fr_fr/research/25/k/shai-hulud-2-0-targets-cloud-and-developer-systems.html) |
| 2025-11 | CVE-2025-66479: sandbox-runtime "block all" network setting read as "allow all" | Sandbox logic bug | [V](https://www.securityweek.com/anthropic-silently-patches-claude-code-sandbox-bypass/) |
| 2025-10 → 2026-03 | Claude Code SOCKS5 null-byte hostname bypass (`evil.com\x00.google.com`), fixed 2.1.88, no CVE | Proxy allowlist parsing | [V](https://www.securityweek.com/anthropic-silently-patches-claude-code-sandbox-bypass/) |
| 2026 | CVE-2026-25725: Claude Code bwrap left `settings.json` writable when absent at start → malicious hooks | **Trust handoff (config)** | [Vs](https://www.tenable.com/cve/CVE-2026-25725) |
| 2026-04 | CVE-2026-39861: symlink escape → arbitrary write outside workspace | FS path confusion | [Vs](https://advisories.gitlab.com/npm/@anthropic-ai/claude-code/CVE-2026-39861/) |
| 2026-05/06/07 | TanStack, `@redhat-cloud-services`, AsyncAPI: malicious releases **with valid provenance**; AsyncAPI used import-time loaders, a detached node child and a `miasma-monitor.service` systemd user unit; AI-tool poisoning module present but disabled | Pipeline compromise + import-time | [V](https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery), [Vs](https://www.infosecurity-magazine.com/news/attackers-abuse-npm-trusted/) |
| 2026-07 | CVE-2026-55607: git worktree named `.git` reaches outside the sandbox | Path confusion | [Vs](https://osv.dev/vulnerability/CVE-2026-55607) |
| 2026-07-20 | **Pillar "Week of Sandbox Escapes"**: 7 escapes. Docker socket (Codex, Cursor, Gemini), Cursor venv interpreter run by the Python extension, git fsmonitor via metadata indirection, `.claude` hook config (CVE-2026-48124), Codex `git show` "safe command", Antigravity Seatbelt denylist and `.vscode` task time-bomb | **Trust handoff** | [V](https://www.pillar.security/blog/the-week-of-sandbox-escapes), [V](https://www.bleepingcomputer.com/news/security/cursor-codex-gemini-cli-antigravity-hit-by-sandbox-escapes/) |
| 2026 | Slopsquatting: `react-codeshift` (hallucinated) spread to 237 repos via agent skills; 127 hallucinated names shared across 5 models | Agent-driven install | [Vs](https://www.techtarget.com/it-strategy/feature/Slopsquatting-explained-When-AI-code-turns-malicious), [Vs](https://socket.dev/glossary/slopsquatting) |

**Pattern [I]:** the bugs cluster into (a) *name-based* policies: command-name allowlists, domain-suffix matching, path-prefix rules, and (b) *trust handoff* through files that some other trusted host component executes. Both are failures of the **tool-call layer** that only an **OS layer with provenance** can close.

### 3.3 Tool-call layer vs OS layer, and who correlates them

| Capability | Tool-call layer (broodhall, Prempti, Falcon AIDR hooks) | OS layer (Falco, Pedro, EDR) | Correlation today |
|---|---|---|---|
| Knows intent ("run tests") | Yes | No | — |
| Sees what `npm test` actually did | No: "Prempti sees the tool calls the agent declares, not the system calls they produce" [V](https://falco.org/blog/introducing-prempti/) | Yes | Manual log joining (OpenShell + Prempti + Falco demo, Scene 2: hook allowed, Falco only *warned* on credential read) [V](https://www.sysdig.com/blog/three-layers-of-open-source-defense-for-ai-coding-agents-openshell-prempti-and-falco) |
| Tamper resistance | Runs as the agent's user; can be killed or replaced [V](https://www.sysdig.com/blog/three-layers-of-open-source-defense-for-ai-coding-agents-openshell-prempti-and-falco) | Root/kernel | — |
| Agent identity | Native | Fingerprinting per install path (Bun binary, Node script, Rust binary) [V](https://sysdig.com/blog/ai-coding-agents-are-running-on-your-machines-do-you-know-what-theyre-doing); env markers like `CLAUDECODE=1` are inherited by children but trivially stripped [Vs](https://claudeissues.com/issue/32618-nesting-detection-env-vars-block-legitimate-automation-claudecode-claude-code-en) | — |
| Correlate + **enforce** | — | — | **Closed:** Falcon Guardian (claims, "supported agents") [V](https://crowdstrike.com/en-us/blog/falcon-guardian-defines-next-generation-of-ai-security). **Open:** AgentSight correlates but observes only [Vs](https://arxiv.org/html/2508.02736v2); Leash enforces per container, not per tool call [Vs](https://www.strongdm.com/blog/policy-enforcement-for-agentic-ai-with-leash) |

Useful primitives for correlation:
- Claude Code hook inputs carry `session_id`, `cwd` and `hook_event_name`, plus `transcript_path`, `permission_mode`, `tool_name` and `tool_input` on PreToolUse. Subagent calls add `agent_id`/`agent_type` [Vs](https://code.claude.com/docs/en/hooks).
- OTel spans carry `session.id` [Vs](https://code.claude.com/docs/en/monitoring-usage).
- **There is no documented PID in hook payloads.** That is [I]: I did not see one, and binding tool call → PID is the core engineering problem in Gap 2.

---

## 4. Gaps we could fill

### 4.0 Approach

**Conventional approach (the thing to beat):** run the agent in a container or microVM (devcontainer, Docker Sandboxes, OpenShell), keep a corporate EDR in detect mode on the host, and add a supply-chain proxy (sfw/Safe Chain).
**What fails:**
- Developers want agents on the host with their real toolchain, so container adoption is partial [I].
- The sandbox cannot see trust handoff outside its boundary [V](https://www.pillar.security/blog/the-week-of-sandbox-escapes).
- Proxies are feed-dependent and cache-bypassable [Vs](https://docs.socket.dev/docs/socket-firewall-free).
- Provenance is now attacker-obtainable [V](https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery).
- EDR has no intent context [I].

**Generation moves used** (each gap names its move):
- **Cross-domain transfer:** Windows Mark-of-the-Web, macOS quarantine/TCC, OAuth scopes, Android intents, browser CSP, hospital "chain of custody".
- **First-principles:** what the attacker actually wants on a dev box is credentials and persistence, not "execution".
- **Revival:** Phylum Birdcage per-install sandboxing; Santa transitive rules.
- **Combination:** hook events + BPF task storage.
- **Reframe:** stop allowlisting binaries; allowlist *access to secrets by lineage*.

---

### Gap 1: Trust-handoff guard ("Mark-of-the-Web for agent-written files")
- **Move:** Cross-domain transfer. Windows tags downloaded files with Zone.Identifier, and macOS sets `com.apple.quarantine`. Both make the *consumer* (Explorer/Gatekeeper) treat them differently. This suggests tagging everything an agent subtree writes, then gating when a *non-agent* trusted consumer executes, loads or sources it.
- **The gap:** No product taints files by agent-session provenance and enforces at the consumer side. Concrete consumers include git hooks and fsmonitor, VS Code/IDE task runners, language-extension venv discovery, `.claude`/`.cursor` hook engines, shell rc files, systemd user units, `~/.local/bin`, and `docker.sock` access.
- **Who suffers:** every developer running Cursor, Codex, Gemini CLI, Claude Code or Antigravity on a host. Vendors patch one consumer at a time (7 escapes in one week).
- **Evidence:** Pillar's 7 escapes and its own recommendation to monitor "when a trusted local tool runs agent-written content" [V](https://www.bleepingcomputer.com/news/security/cursor-codex-gemini-cli-antigravity-hit-by-sandbox-escapes/). Cymulate's "configuration-based sandbox escape" class (CVE-2026-25725) [Vs](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind/). CSA calls it the "trust handoff" flaw [Vs](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-sandbox-escapes-20260722-c/). AsyncAPI persisted through a systemd user unit, which is the same consumer class [V](https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery).
- **Why unfilled [I]:** agent vendors only control their own sandbox. EDRs don't know which writes were agent-originated. Denylisting filenames is a whack-a-mole race Pillar explicitly calls futile.
- **Mechanism [I]:**
  - BPF LSM `file_open`/`inode_*` hooks mark inodes written by agent-tagged tasks, using BPF inode storage, mirrored to a `security.*` xattr for persistence.
  - `bprm_check_security`, `mmap_file` and `file_open`-by-interpreter on tagged inodes from **untagged** tasks map to deny, ask, or "run inside the agent's sandbox profile".
  - `unix_stream_connect` to `docker.sock` from tagged tasks is denied.
- **Hard part (honest):** a human running `cargo test` on agent-written code *is* a legitimate trust handoff. The defensible scope is **automatic consumers**: hooks, fsmonitor, task runners, discovery, rc/unit files, executable bits on new files in `$PATH`. Human-initiated runs could get a one-time "this was written by agent session S at 14:02, run?" prompt.
- **Fit:** broodhall already knows session start and end and which files a tool call claims to write. The Rust BPF-LSM agent supplies the inode taint. Sigma rules over "tagged inode consumed by untagged process" events are natural for the existing engine.
- **Evidence label:** `PROVEN-PARTS`. BPF LSM, inode storage and xattrs are documented kernel features [I]. **Novel:** provenance semantics spanning the agent/non-agent boundary.
- **Kill criterion:** replay Pillar's 7 PoCs plus CVE-2026-25725 on a kernel ≥6.x with a 300-line BPF prototype. If more than 2 escape without the taint following them (e.g., rename/copy through an untagged helper, git object packing), the approach is too leaky. Copy-propagation is the risk: a tagged file `cat`ed by an untagged process into a new file loses the tag. Measure it.
- **Difficulty:** **M** (prototype) to **L** (copy-propagation, consumer catalogue, UX).

### Gap 2: Intent-bound per-tool-call capabilities ("OAuth scopes for a shell command")
- **Move:** Combination plus cross-domain. OAuth gives each token a scope, and Android intents carry declared purpose. That suggests composing two boring primitives: the PreToolUse hook (intent) and BPF task-local storage inherited on fork (kernel tag). The result is a process subtree that carries the tool call's declared scope.
- **The gap:** the hook layer allows `npm test` because the command looks benign, then the test script reads `~/.aws/credentials`. The OS layer sees the read but doesn't know it violated the declared intent. In the reference open stack this is caught only as a Falco *warning* [V](https://www.sysdig.com/blog/three-layers-of-open-source-defense-for-ai-coding-agents-openshell-prempti-and-falco).
- **Who suffers:** anyone running agents with auto-approve, the dominant productivity mode.
- **Evidence:**
  - s1ngularity shows malware drives agents with all permission checks disabled [Vs](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package).
  - The Codex `git show` "safe command" escape is a name-based policy failing [V](https://www.pillar.security/blog/the-week-of-sandbox-escapes).
  - The Copilot firewall doesn't cover MCP servers [Vs](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall).
  - postmark-mcp would have been stopped by a per-MCP-server egress scope limiting it to `api.postmarkapp.com` [I, attack facts Vs](https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html).
- **Why unfilled:**
  - Falcon Guardian claims the fusion, closed and "supported agents" only [V](https://crowdstrike.com/en-us/blog/falcon-guardian-defines-next-generation-of-ai-security).
  - AgentSight is observation only [Vs](https://arxiv.org/html/2508.02736v2).
  - Leash and OpenShell scope policy to the whole container or session, not to one tool call [Vs](https://leash.strongdm.ai/), [Vs](https://docs.nvidia.com/openshell/latest/about/overview.html).
  - Binding tool call → PID is not exposed by agents [I].
- **Mechanism [I]:**
  - The hook sends `{session_id, tool_use_id, tool_name, argv, scope}` to the root daemon over an `SO_PEERCRED`-authenticated UNIX socket.
  - Binding the call to a PID has two options. **Option A** is heuristic: the next `execve` under the agent's PID whose argv matches, within N ms. **Option B** is robust: make the agent's shell a tiny shim (`SHELL=agentsh`) that reads the call id and asks the daemon to tag its own task before `exec`.
  - BPF LSM consults the per-task scope on `file_open`, `socket_connect`, `bprm_check` and `task_kill`. The scope is inherited across fork and cannot be removed from userland.
- **Fit:** directly extends broodhall. It already classifies tool calls; now that classification becomes a kernel-enforced scope. The ECS events from both layers share `tool_use_id`, so Sigma rules can correlate natively.
- **Evidence label:** `PROVEN-PARTS`. Hook payloads [Vs](https://code.claude.com/docs/en/hooks) and BPF LSM / task storage [I] are documented. **Novel:** the binding and the scope language.
- **Kill criterion:** run 1,000 Bash tool calls with 4 concurrent subagents and measure Option A binding accuracy against ground truth from a shim. Below 99.9%, Option A is dead and Option B (shim) is mandatory. Then check whether each agent CLI honours a custom `SHELL` or shell path setting. If one doesn't, that agent needs a wrapper binary.
- **Difficulty:** **L**.

### Gap 3: Lineage-scoped credential firewall (the reframe)
- **Move:** Reframe plus first-principles. The payload of every 2025–26 dev-box campaign was **credential theft plus persistence**: s1ngularity "juicy files", Shai-Hulud TruffleHog, and AsyncAPI's 100+ env vars and credential files [V](https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery). Cross-domain: macOS TCC and keychain per-app ACLs give secrets a per-consumer gate, which Linux desktops lack [I].
- **The gap:** stop trying to allowlist execution on dev boxes. Instead, deny opens of credential stores (`~/.aws`, `~/.config/gh`, `~/.npmrc`, `~/.pypirc`, `~/.docker/config.json`, `~/.kube`, SSH keys, browser cookie DBs, agent API-key files) and writes to persistence locations (systemd user units, rc files, autostart, `~/.local/bin`) to any process whose **ancestry** contains a package-manager lifecycle, an agent session (unless scoped per Gap 2), a detached orphan re-parented from node or python, or a binary/script first seen less than N hours ago.
- **Who suffers:** every developer, agent or not. This is the install-time and import-time hole that npm 12 / sfw leave open.
- **Evidence:**
  - npm 12 doesn't stop import-time payloads [V](https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery).
  - sfw is bypassed by cache and blocks only human-verified malware for free [Vs](https://docs.socket.dev/docs/socket-firewall-free).
  - Provenance is defeated [Vs](https://www.infosecurity-magazine.com/news/attackers-abuse-npm-trusted/).
  - Birdcage proved per-install Landlock confinement is usable but required opting in per command [Vs](https://www.veracode.com/?p=17231).
- **Why unfilled [I]:** EDRs alert on credential access heuristically, not as a lineage-aware deny. Package-manager tools stop at the network fetch. Interpreter identity is the hard bit: `python` legitimately reads `~/.aws` via boto3, so the policy must key on *lineage and age*, not on the exe.
- **Fit:** pure OS-agent feature, a great wedge for "prevent, not alert". The Sigma engine can express the lineage rules as detections first (shadow mode), then promote them to enforcement.
- **Evidence label:** `PROVEN-PARTS` (BPF LSM `file_open` deny with ancestry maps [I]). **Novel:** the lineage + package-age trust model. A *revival* of Birdcage made system-wide and non-opt-in.
- **Kill criterion (cheap, 1 week):** observe-only on 5 real dev boxes, logging every open of the credential set with full ancestry. If legitimate readers aren't separable by lineage (for example IDE language servers or test suites routinely reading `~/.aws` under package-manager ancestry), false positives sink it. Known blind spot: secrets already in env vars (`/proc/<pid>/environ`, inherited env) aren't file opens. Mitigation is moving secrets to helpers, which is a policy ask, not a technical fix.
- **Difficulty:** **M**.

### Gap 4: A real Linux Santa, with transitive rules and agent-aware provenance
- **Move:** Revival plus combination. Santa's transitive compiler rules on macOS [Vs](https://northpole.security/docs/santa/cookbook/transitive) are combined with agent provenance: binaries linked *inside an agent session* get a session-scoped rule only, not a machine-wide 6-month one.
- **The gap:** Linux has fapolicyd (manual trust), Pedro (deny-by-hash, allowlist planned) and Airlock (no snaps). Nothing handles `cargo build`, `go run`, build scripts and interpreters together.
- **Who suffers:** security teams wanting Santa-grade control on Linux dev fleets. Today they give up and run detect-only [I].
- **Evidence:** Pedro feature table [V](https://github.com/wowsignal-io/pedro); fapolicyd trust workflow [Vs](https://docs.oracle.com/en/operating-systems/oracle-linux/10/fapolicyd/fapolicy-about_the_trust_database.html); AT_EXECVE_CHECK exists since 6.14 [Vs](https://docs.kernel.org/6.14/userspace-api/check_exec.html).
- **Why unfilled [I]:** Santa leans on macOS Endpoint Security and code signing; Linux has neither a uniform signing story nor interpreter cooperation yet. Pedro is a small project (27 stars).
- **Fit:** a Rust BPF-LSM agent is the right shape. Speaking the Santa sync protocol gives an instant server ecosystem (moroz, Rudolph, Workshop).
- **Evidence label:** `SHIPPED` on macOS (Santa); `PROVEN-PARTS` on Linux.
- **Kill criterion:** prototype linker-output tagging (ld/lld/mold + rustc + go). Time `go run hello.go` and `cargo build` of a crate with build scripts under enforcement. If the rule-creation race can't be closed without a userspace round-trip on every write-close, latency will make developers disable it. Threshold to set: under 5% build-time overhead [I].
- **Difficulty:** **L to XL** (interpreters are the XL part).

### Gap 5: Agent-launch guard and tamper-proof agent session identity (the foundation and quick win)
- **Move:** First-principles. Everything above needs a reliable answer to "is this subtree agent session S?". Env markers can be stripped; per-install path fingerprints are brittle [V](https://sysdig.com/blog/ai-coding-agents-are-running-on-your-machines-do-you-know-what-theyre-doing).
- **The gap:**
  - Kernel-side session tagging at agent exec (agent binary hash/path → BPF task tag inherited across fork, plus a per-session cgroup).
  - A **prevent rule:** an agent CLI exec'd by a non-interactive ancestor (package-manager lifecycle, detached process) with unsafe flags (`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools`, `--no-interactive`) is denied.
  - Detection of a hook daemon or a guardrail plugin being killed or replaced from inside the session.
- **Who suffers:** anyone with an agent CLI installed. The installed agent is now an attacker's living-off-the-land binary.
- **Evidence:** s1ngularity [Vs](https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package); Amazon Q wiper invoked `--trust-all-tools --no-interactive` [Vs](https://www.theregister.com/2025/07/24/amazon_q_ai_prompt/); Sysdig's "safety control bypass" rule is detect-only [V](https://sysdig.com/blog/ai-coding-agents-are-running-on-your-machines-do-you-know-what-theyre-doing); the same-user rogue hook is "detected but cannot be prevented" in the OpenShell/Prempti/Falco stack [V](https://www.sysdig.com/blog/three-layers-of-open-source-defense-for-ai-coding-agents-openshell-prempti-and-falco).
- **Why unfilled [I]:** it is trivially simple, but no open Linux prevention agent is agent-aware. Commercial EDRs offer agent *inventory*.
- **Fit:** the smallest, most demonstrable piece. It ships as a Sigma rule today (detect) and becomes a BPF LSM `bprm_check` deny tomorrow. It also protects broodhall itself from in-session tampering.
- **Evidence label:** `PROVEN-PARTS`.
- **Kill criterion:** check whether legitimate automation (CI scripts, `claude -p` in Makefiles) launches agents non-interactively *with* unsafe flags. Grep a sample of public repos and CI configs for `--dangerously-skip-permissions`. If it is common, the deny rule needs an allowlist by parent script hash.
- **Difficulty:** **S**.

### Rejected or deprioritised
- **Linux MDM/posture.** Real gap [V](https://1password.com/blog/no-mdm-for-linux), but commodity (osquery/Fleet/1Password) and not "prevention".
- **Yet another MCP gateway.** Crowded: Docker, agentgateway, ContextForge, MS, Prompt/S1 [Vs](https://geekflare.com/open-source/mcp-gateway/). The OS-level per-MCP-server egress scope folds into Gap 2 instead.

---

### 4.6 Recommendation

**Build Gap 5 → Gap 3 → Gap 1 as one product line, with Gap 2 as the differentiator, and Gap 4 later.**

Reason, on fit:
- Gap 5 is days of work, demoable against the s1ngularity TTP, and creates the session-identity primitive everything else needs.
- Gap 3 is the strongest "prevents, not alerts" story for *all* developers, agent or not. It covers the install-time/import-time hole that npm 12 and the proxies leave open.
- Gap 1 is the one that is genuinely unoccupied, even by CrowdStrike's public claims. It addresses the dominant 2026 escape class.
- Gap 2 is the long-term moat because it uses broodhall's intent data. Its PID-binding risk means it should follow, not lead.

**What would change my mind:**
- If Falcon Guardian's Linux runtime enforcement turns out to already do provenance-taint consumer gating, Gap 1 loses novelty. It would still be open-source-unique.
- If the Gap 3 shadow-mode week shows lineage can't separate legitimate credential readers, I'd pivot that effort into Gap 1.
- If mainstream interpreters ship AT_EXECVE_CHECK support, Gap 4 gets much cheaper and moves up.

**Fallback (all options are PROVEN-PARTS):** if BPF LSM is unavailable (kernel not booted with `lsm=...,bpf`), degrade to fanotify permission events (the fapolicyd mechanism [I]) for exec/open gating plus Landlock self-sandboxing of agent sessions via a launcher. Both are unprivileged-compatible fallbacks with coarser policy.

**Build path, first milestone (2–3 weeks [I]):**

```
 agent CLI (claude/codex/cursor-agent)          broodhall hook (Go)
        │ execve                                   │ PreToolUse {session_id, tool_use_id, argv}
        ▼                                          ▼  (SO_PEERCRED unix socket)
 ┌──────────────── Rust daemon (aya / libbpf-rs) ─────────────────┐
 │ bprm_check:   is exe ∈ agent catalogue? → task_storage.tag = S │  Gap 5
 │               parent lineage = pkg-mgr/detached && unsafe flag │
 │               → DENY                                           │
 │ fork:         child inherits tag (task storage copy)           │
 │ file_open:    cred-store path && lineage ∋ {pkgmgr, agent,     │  Gap 3
 │               orphan, age<24h} → DENY (shadow: emit ECS event) │
 │ inode write:  task tagged → inode_storage.prov = S (+xattr)    │  Gap 1
 │ bprm/mmap/open-by-interp: inode.prov=S && task untagged        │
 │               && consumer ∈ {git hooks, fsmonitor, task runner,│
 │               rc/unit files} → DENY/ASK                        │
 └───────────────────┬────────────────────────────────────────────┘
                     ▼ ECS JSON (same schema as broodhall)
          Sigma engine (Wazuh-5-equivalent) → detections / promote-to-enforce
```

Milestone 1 acceptance:
1. Replay the s1ngularity launch pattern (`npm postinstall → claude --dangerously-skip-permissions`) → blocked → verify: `bpftool prog` shows the LSM program attached and an ECS deny event is emitted.
2. Shadow-mode credential-open log on the author's own box for 7 days → verify: count distinct legitimate (exe, lineage) pairs per credential file.
3. Pillar's Cursor venv-interpreter PoC and the `.vscode` task PoC → blocked by the inode taint → verify: PoC marker file not created.

---

## 5. Sources

Agent sandboxes and vendor docs:
- https://code.claude.com/docs/en/sandboxing
- https://github.com/anthropic-experimental/sandbox-runtime
- https://code.claude.com/docs/en/hooks
- https://code.claude.com/docs/en/monitoring-usage
- https://developers.openai.com/codex/concepts/sandboxing
- https://simonwillison.net/2025/Nov/9/codex-sandbox-investigation/
- https://cursor.com/docs/agent/tools/terminal.md
- https://cursor.com/blog/agent-sandboxing
- https://forum.cursor.com/t/linux-terminal-sandbox-always-fails-preflight-on-rhel-9-rocky-9-bubblewrap-cannot-bind-mount-onto-the-symlinked-ca-bundle/167000
- https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall
- https://www.docker.com/blog/why-microvms-the-architecture-behind-docker-sandboxes/
- https://docs.nvidia.com/openshell/latest/about/overview.html
- https://leash.strongdm.ai/
- https://www.strongdm.com/blog/policy-enforcement-for-agentic-ai-with-leash
- https://helpnetsecurity.com/2026/07/27/nono-open-source-ai-agent-sandboxing/
- https://docs.rs/crate/nono-rs/0.3.2/source/README.md

Bypasses and incidents:
- https://www.pillar.security/blog/the-week-of-sandbox-escapes
- https://www.bleepingcomputer.com/news/security/cursor-codex-gemini-cli-antigravity-hit-by-sandbox-escapes/
- https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-sandbox-escapes-20260722-c/
- https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind/
- https://www.securityweek.com/anthropic-silently-patches-claude-code-sandbox-bypass/
- https://www.tenable.com/cve/CVE-2026-25725
- https://advisories.gitlab.com/npm/@anthropic-ai/claude-code/CVE-2026-39861/
- https://osv.dev/vulnerability/CVE-2026-55607
- https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2026-42074
- https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison
- https://tracebit.com/blog/code-exec-deception-gemini-ai-cli-hijack
- https://www.theregister.com/2025/07/24/amazon_q_ai_prompt/
- https://snyk.io/blog/weaponizing-ai-coding-agents-for-malware-in-the-nx-malicious-package
- https://www.okta.com/blog/threat-intelligence/the-s1ngularity-attack--when-attackers-prompt-your-ai-agents-to/
- https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html
- https://invariantlabs.ai/blog/mcp-github-vulnerability
- https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf
- https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/
- https://www.trendmicro.com/fr_fr/research/25/k/shai-hulud-2-0-targets-cloud-and-developer-systems.html
- https://microsoft.com/en-us/security/blog/2026/07/15/unpacking-asyncapi-npm-supply-chain-compromise-import-time-payload-delivery
- https://www.infosecurity-magazine.com/news/attackers-abuse-npm-trusted/
- https://dev.to/indra_gustiprasetya_a80a/why-npm-trusted-publishing-didnt-stop-the-attack-1kib
- https://www.techtarget.com/it-strategy/feature/Slopsquatting-explained-When-AI-code-turns-malicious
- https://socket.dev/glossary/slopsquatting

Supply chain tooling and registries:
- https://thehackernews.com/2026/07/npm-12-disables-install-scripts-by.html
- https://github.blog/changelog/2026-07-07-npm-install-time-security-and-gat-bypass2fa-deprecation
- https://pnpm.io/blog/releases/11.0
- https://docs.socket.dev/docs/socket-firewall-free
- https://theregister.com/2025/09/30/socket_will_block_it_with
- https://github.com/AikidoSec/safe-chain
- https://www.thoughtworks.com/radar/tools/safe-chain
- https://securitylabs.datadoghq.com/articles/introducing-supply-chain-firewall/
- https://www.veracode.com/blog/innovating-secure-software-supply-chains-veracode-acquires-phylum
- https://github.com/phylum-dev/birdcage
- https://www.veracode.com/?p=17231
- https://www.chainguard.dev/unchained/announcing-chainguard-libraries-for-javascript-malware-resistant-dependencies-built-securely-from-source
- https://docs.pypi.org/attestations/security-model/
- https://blog.pypi.org/posts/2025-12-31-pypi-2025-in-review
- https://redirect.github.com/ossf/package-analysis

Security products for AI agents:
- https://crowdstrike.com/en-us/blog/falcon-guardian-defines-next-generation-of-ai-security
- https://www.crowdstrike.com/en-us/blog/falcon-aidr-protects-copilot-studio-agents-and-claude-code/
- https://sentinelone.com/blog/prompt-security-for-agentic-ai
- https://github.com/snyk/agent-scan
- https://falco.org/blog/introducing-prempti/
- https://www.sysdig.com/blog/three-layers-of-open-source-defense-for-ai-coding-agents-openshell-prempti-and-falco
- https://sysdig.com/blog/ai-coding-agents-are-running-on-your-machines-do-you-know-what-theyre-doing
- https://arxiv.org/html/2508.02736v2
- https://docs.rs/crate/agentsight/1.0.29
- https://aaif.io/blog/enterprise-mcp-gateway-security-in-practice-with-agentgateway
- https://geekflare.com/open-source/mcp-gateway/
- https://claudeissues.com/issue/32618-nesting-detection-env-vars-block-legitimate-automation-claudecode-claude-code-en

Allowlisting, posture and kernel primitives:
- https://github.com/northpolesec/santa
- https://northpole.security/docs/santa/cookbook/transitive
- https://sysdesign-wiki.pages.dev/systems/santa/
- https://github.com/wowsignal-io/pedro
- https://github.com/linux-application-whitelisting/fapolicyd
- https://docs.oracle.com/en/operating-systems/oracle-linux/10/fapolicyd/fapolicy-about_the_trust_database.html
- https://docs.redhat.com/fr/documentation/red_hat_enterprise_linux/9/html/security_hardening/assembly_blocking-and-allowing-applications-using-fapolicyd_security-hardening
- https://docs.kernel.org/admin-guide/LSM/ipe.html
- https://docs.kernel.org/6.14/userspace-api/check_exec.html
- https://docs.kernel.org/7.3/userspace-api/landlock.html
- https://www.airlockdigital.com/airlock-v4-5-released-linux-enforcement-agent-crowdstrike-integration-rbac-etc/
- https://www.airlockdigital.com/faqs
- https://www.threatlocker.com/pages/threatlocker-allowlisting
- https://1password.com/blog/no-mdm-for-linux
- https://fleetdm.com/learn-more-about/encrypt-linux-device
- https://learn.microsoft.com/en-us/intune/fundamentals/platform-guide-linux
- https://www.pistack.xyz/posts/2026-05-20-self-hosted-process-sandboxing-firejail-bubblewrap-nsjail-guide/
- https://github.com/deepin-community/bubblewrap

**Unverified or flagged:**
- Which interpreters implement AT_EXECVE_CHECK.
- ThreatLocker's Linux coverage.
- Whether Falcon Guardian's runtime enforcement covers Linux.
- CVE-2026-42074's product mapping.
- Exact Aikido Safe Chain pip age-gate support.
- All AppImage/Flatpak/cargo build-script mechanics are [I].
