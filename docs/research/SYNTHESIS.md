# Linux endpoint security: gap map (synthesis of 6 reports, 2026-11-24)

Sources: `agent-reports/01..06-*.md`. Labels: **[V]** I verified this myself in this session; **[R]** report claim with cited source, not re-checked by me; **[I]** my inference.

> **Correction, 2026-12-22.** Row A in section 2 says "No OS tool knows agent lineage". That is no longer true. [Tetragon](https://tetragon.io/docs/concepts/tracing-policy/selectors/) (`followChildren`), [ActPlane](https://github.com/eunomia-bpf/ActPlane), [KernelEye](https://github.com/rxhtt/kerneleye) and [agent-lock](https://github.com/yeet-src/agent-lock) apply policy to the descendants of a chosen process, and the last three are built for AI agents. Elastic has [detection rules](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/initial_access_elastic_defend_alert_genai_utility_descendant.toml) for descendants of AI tools. ActPlane's labels also flow through files, which overlaps with row C. The current claim is in the [design spec](../spec.md), section 1. The text below is unchanged.

## 1. What's occupied (don't build these as the headline)

| Space | Who already does it | Evidence |
|---|---|---|
| eBPF telemetry + detection | Falco, Tetragon, Tracee, every commercial EDR | [R] 01, 02 |
| Sigma + YARA detection on the host, in Rust, no cloud | **Rustinel**: 541 stars, pushed 2026-11-23. Deliberately does not block | [V] GitHub; [R] 02 |
| Sigma-syntax rules **enforced in BPF-LSM**, stateful across hooks, READ/WRITE/EXEC/CHMOD events, BLOCK_EVENT/KILL_PROCESS actions | **owLSM** (Cybereason-Public): 282 stars, pushed 2026-11-24, in production with Cybereason and LevelBlue customers. C plus a Python rules generator. x86_64 ≥5.14, aarch64 ≥6.4 | [V] README and Rules/README |
| BPF-LSM exec allowlisting by hash | Pedro (Rust, 27 stars, last push 2026-06); Ona Veto (early access) | [V] Pedro on GitHub; [R] Veto |
| fanotify allowlisting from the rpm DB | fapolicyd | [R] 03 |
| Container runtime security | Falco, Tetragon, KubeArmor, Sysdig | [R] 02, 04 |

**Consequence:** "CrowdStrike for Linux, open source, Sigma-driven, blocks in BPF-LSM" is no longer an empty space. owLSM is that, minus Rust. The reports' G1 "one Sigma rule → kernel prevention" (02-G1, 01-G3) is mostly taken. All that's left of it is *verified* kernel-vs-userspace equivalence plus standard Sigma instead of a dialect, which is a narrow differentiator. [I]

## 2. What's still open (converged on by ≥2 independent reports)

| # | Gap | Reports | Why still open | Size |
|---|---|---|---|---|
| A | **Agent-session identity in the kernel.** Tag the process tree of `claude`/`codex`/`cursor`/`gemini` at exec. Deny an agent CLI launched by a non-interactive parent with skip-permission flags (the s1ngularity and Amazon Q pattern) | 04-G2, 06-G5, 05-G3 | No OS tool knows agent lineage. Falcon Guardian claims it, but closed, "supported agents" only, and Linux enforcement is unverified [R] | S |
| B | **Lineage-scoped credential and persistence firewall.** Deny reads of `~/.ssh`, `~/.aws`, `~/.npmrc`, `gh` tokens and `/proc/*/mem`, and writes to rc files, systemd units, `ld.so.preload`, PAM, udev and `.git/hooks`, by install-script, agent or new-code *lineage* | 04-G1/G3, 06-G3, 01-G6 | Ranked #1 and #3 under-defended threats (Nx, Shai-Hulud, tj-actions, Plague 0/66, sedexp). **Partly expressible in owLSM** (READ/WRITE plus parent fields). Lineage tags (install/agent/age) beyond the immediate parent are not documented there [V/I] | M |
| C | **Provenance taint / trust-handoff guard ("Linux Mark-of-the-Web").** Files written by an agent or untrusted lineage carry a tag. Automatic consumers (git hooks, fsmonitor, IDE tasks, venv discovery, unit files, docker.sock) are denied from running them | 06-G1, 03-opt C | Pillar reports 7 sandbox escapes of this class (Jul 2026) and CVE-2026-25725 [R, not re-checked]. Vendor sandboxes can't see outside themselves. `bpf_set_dentry_xattr` (6.15+) makes persistent tags possible [R] | M–L |
| D | **broodhall tool-call intent → kernel scope.** `npm test` may not read `~/.aws` or open non-localhost sockets. Per-MCP-server egress | 06-G2, 05-G3, 02-G7 | Nobody binds tool-call ID to PID. The binding is the hard engineering (a shell shim is likely needed) | L |

## 3. "Less shit" properties (from 01, 02, 05): differentiators as *properties*, not features

1. **Declared failure semantics, tested.** Pinned BPF links (fail-static) vs fail-open per hook, written down and covered by a kill-test. Tetragon, Bombini and Rustinel don't document this [R].
2. **Honest coverage.** Per-hook "what's live right now" events, never "degraded but green" (CrowdStrike RFM, MDE Netlink fallback) [R].
3. **Plan before enforce.** Replay recorded telemetry against a block policy and show what it would have denied. No enforcement tool offers this [R].
4. **`explain <alert>`** and **`agent test -- <cmd>`**. The existing Sigma engine already does the hard part [I].
5. **Never block on a userspace verdict without a deadline.** fanotify has no kernel timeout [R]. Prefer in-kernel verdicts.
6. Boot-loop self-protection (systemd boot assessment), content staged in rings, one cgroup budget with counted drops [R].

## 4. "Universal Linux": feasibility [R: 03, distro configs]

- BPF-LSM works out of the box: Fedora, RHEL/Alma/Rocky 9–10, Debian 12–13, Ubuntu 26.04, openSUSE/SLES, Arch, NixOS, AL2023 6.1.
- Needs a one-time `lsm=…,bpf` boot change plus reboot: Ubuntu 22.04, Ubuntu 24.04 (GA), Alpine 3.23+.
- No BPF-LSM at all: Alpine 3.22, which gets the fanotify floor (fail-open on deadline) or detect-only.
- Persistent file tags (6.15+) only on newer kernels. Debian 13, RHEL 10, SLES 16 and Ubuntu 24.04 need an inode-storage plus userspace-shadow fallback.
- Tier probe at start (T3…T0, Tx) with a loud health signal, as in report 03 §4.3.

## 5. Open risks / unverified

- owLSM's licence and whether it supports multi-level lineage: unchecked.
- Pillar's escapes, CVE-2026-25725, Falcon Guardian's Linux scope, Ubuntu 26.04's LSM list: report claims only.
- **No independent Linux EDR overhead benchmark exists.** Any "lightweight" claim needs our own harness.
- AGPL: the Wazuh 5.0 engine is AGPL. The detection repo's evaluator is clean-room (behaviour parity). `schema/wcs-fields.txt` is vendored from an AGPL repo, so review it before compiling it into a distributed agent binary.
- Kill-tests named in the reports (cheap, run before committing): a 7-day audit of credential reads by lineage on a dev box (B); `kill -9` the agent with pinned links (property 1); tag survives `cargo build` rename (C); tool-call→PID binding accuracy over 1,000 calls (D).
