# Design: an open-source, lineage-aware Linux desktop EDR: `trueroot`

Status: **draft for approval, rev 2, 2026-11-24.** Rev 1 was a narrow agent-aware prevention layer. Rev 2 expands it to a full desktop EDR (antivirus, file integrity, network, response) after the owner chose full scope with parallel agent build-out.

Research behind it:
- `research/SYNTHESIS.md`
- `research/01`–`06` (landscape, kernel, threats, operator pain, AI agents)
- `research/07-prior-art-reuse.md`, `research/08-antivirus.md`, `research/09-file-integrity.md`, `research/10-network-response.md`

Labels used below:
- *builder's call*: decided here, open to objection.
- *Open*: blocks the plan until the owner answers (§12).

## 1. Intent

The owner wants a **free, open-source** Linux endpoint-security tool that *prevents* rather than only alerts. It should stay "less shit" than CrowdStrike over the long term, and it should **replace the ClamAV + AIDE + auditd→Wazuh patchwork** on the desktop with one binary. Money is not a goal. It is the owner's own open-source project, built on a personal machine (§12).

What the research found:
- Open eBPF *collection* is solved (report 02).
- Open BPF-LSM *blocking* exists: owLSM, Bombini, Tetragon.
- **Policy on inherited process lineage exists, but starts from a narrower choice of process.** (Corrected 2026-12-22; this said that no project does it.)
  - [Tetragon](https://tetragon.io/docs/concepts/tracing-policy/selectors/) applies a rule to the descendants of a binary path (`followChildren`). For a script it matches the interpreter, not the script. It can filter on the current process's arguments (`matchCmdArgs`), but descendants do not inherit that condition.
  - [ActPlane](https://github.com/eunomia-bpf/ActPlane/blob/master/docs/rule-language.md) labels a process by its executable's name or path, passes the label on at fork and blocks through BPF-LSM. Its labels also flow through files.
  - [KernelEye](https://github.com/rxhtt/kerneleye) fences a PID it is given, or a command it launches, and all descendants.
  - [agent-lock](https://github.com/yeet-src/agent-lock) limits a process, matched by name, and its descendants to one directory.
  - [Elastic's detection rules](https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/initial_access_elastic_defend_alert_genai_utility_descendant.toml) pick out Elastic Defend alerts from descendants of AI tools. This is detection on recorded events, not a kernel verdict.
  - Bombini rules see only self and parent. owLSM sees self and parent, plus the grandparent's PID. Leash works per container (report 07, checked in source).
- **What we did not find in these projects** is the combination: one host-wide tag set decided from the script, its arguments and whether a person is at a terminal, which also covers package installs, orphans and web-server children. Not finding it does not prove that nobody has it.
- The research found no project with replay-before-enforce for a blocking policy, or a tested failure table.

So the product is a full desktop EDR whose **differentiator is lineage**. The kernel knows which process trees belong to an AI-agent session, a package install or freshly arrived code. It applies prevention, scanning strictness, egress and response to those trees, without ever being able to freeze or brick the machine.

The owner already owns two assets that feed this:
- broodhall, which judges AI-agent tool calls;
- a clean-room Rust Sigma evaluator with proven Wazuh 5.0 parity (`~/src/wazuh-detection-as-code`).

## 2. Goals

### Core (everything else depends on it)
- **G1. Lineage identity in the kernel.** Tags set at exec and inherited across fork and exec, including setuid exec:
  - `AGENT(session)`
  - `PKG_INSTALL` (npm/pnpm/yarn/pip/uv/cargo build scripts/gem lifecycle)
  - `AGENT_UNSAFE_LAUNCH`
  - `ORPHAN_OF(tag)`
  - `PKG_MANAGER` (dpkg/rpm/pacman/apk/nix-daemon/activation; nix-daemon is a symlink to the multicall `nix` binary, so resolution rejects it and it is not tagged, see `limitations.md`)
  - `WEB_RUNTIME` (php-fpm, php-cgi, apache2/httpd, nginx, lighttpd, uwsgi, unitd and the workers they fork) and `WEB_SPAWN` (anything such a process execs that is not itself a web runtime). Added by the web-runtime lineage design (2026-12-04, slice 1: audit only). Slice 2 adds audit-only policy on them: `<class>.web` rules on the foreign credential and persistence classes (`cred.tokens.web` on `WEB_SPAWN` only), `web.appcfg` (app config under the policy's `[web] roots`, matched for `WEB_SPAWN` only) and `persist.php`; web server accounts' homes count as homes. Slice 3 adds the audit-only burst detector. Slice 4: java and node are `WEB_RUNTIME` only as the executable inside a catalogued systemd unit (`units`, the `WEB_UNITS` map, match kind `unit`; Tomcat, Jetty, Solr, ActiveMQ, Openfire, Elasticsearch and Grafana ship), and every web lineage carries `web_session`, the runtime master, in `TaskLineage` (`RAW_VERSION` 3) and in ECS `lineage.web_session`; the burst detector keys on it. Slice 5 (all audit, owner ruling D1; deny proven only by VM test policies): the `file_exec` hook bit (a `file_open` with `__FMODE_EXEC`, the open of the file an exec runs), `exec.web-deny` (payload tools in `/usr/bin`) and `web.staged` (`/tmp`, `/var/tmp`, `/dev/shm`) for `WEB_SPAWN` execs (slice 5b: `exec.web-deny` also for the runtime's own `WEB_RUNTIME` exec), and `web.docroot`/`web.uploads` under `[web] roots`: `WEB_SPAWN` writing there, and the runtime writing a name with a script suffix (an object class's `suffixes`, a rule's `suffix_only`; suffix rows live in `NAMED` under device `u64::MAX`). Issue #86 adds the `exec_target` hook bit (the program an exec round runs, `bprm->file` at `bprm_check_security`, so never the ELF interpreter `PT_INTERP` names) and `exec.web-loader` (the ELF loader at its ABI paths, audit, for `WEB_SPAWN` and `WEB_RUNTIME`): `ld.so <payload>`.
  - `HANDOFF` (bit 128): the process came from an unattended exec of a file a tagged lineage wrote, and so do its descendants (handoff-tag addendum, 2026-12-09). **Reserved, not set yet.** The preparatory slice ships the contract only: the bit, `Tag::Handoff` (policy and ECS spelling `"HANDOFF"`), match kind `handoff` (the exec that added it is its own `tag_origin`, with no catalogue id), the reserved drop slot 13 (`HANDOFF_SCRATCH`), an audit `<class>.handoff` rule on ten `cred.*` and six `persist.*` classes, `audit.canary.handoff` (audit) on the canary and `handoff-egress` (loopback only, audit). `policy check` refuses `mode = "enforce"` on a rule naming it. A reparented process holding only `HANDOFF` does not become `ORPHAN_OF` (a forking service daemonises by design), and an orphan keeps `HANDOFF` in `orphan_of`. The kernel side (Phase 3's `taint_bprm` passing the hit to the exec program, and the exec program setting the tag) waits for Phase 3 slice 1; until then no process holds the tag and these rules match nothing.

  A process can carry several tags.
  - *Builder's call:* identification is best-effort. The catalogue matches:
    - exe (dev, inode) for native binaries;
    - the script path for shebang launches;
    - argv[1] for known interpreters (`node`, `bun`, `deno`, `python`) plus `npx`/`pnpm dlx`;
    - the executable's file name (`basename`: cargo's `build-script-build`).

    There is no content hashing in v1. A renamed copy evades `AGENT`, and the docs say so. Tags are a union, so code that arrived through an install script stays `PKG_INSTALL`/`ORPHAN_OF` whatever it renames.
  - When a tagged lineage execs a package manager, the inherited tag wins: deny overrides allow.
- **G5. Universal Linux, honestly.** One static binary (x86_64, aarch64). A capability probe picks a tier (§7) and reports it loudly.

### Prevention (rev 1 scope, unchanged in substance)
- **G2. Launch guard.** Deny an agent CLI exec that carries permission-skip flags (`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools`, …) when no ancestor holds an interactive TTY session.
  - *Builder's call:* a parent allowlist keyed on the parent's exe (dev, inode) or systemd unit name. It is empty by default and filled from the audit period.
- **G3. Credential firewall by lineage.** Deny reads of credential objects to tagged lineages. Per-credential policy (accepted, §12; based on an inventory of this desktop):
  - **SSH private keys:** all of `~/.ssh/*` except `*.pub`, `known_hosts*`, `config*` and `authorized_keys`. The `id_*` glob missed 15 keys on this desktop.
  - **Other key files:** `~/.aws/terraform-identity`, `.npmrc`, `.pypirc`, `/proc/<pid>/mem`, and `/proc/<pid>/environ` of non-descendants.
  - **Rule for those two groups:** denied to every tagged lineage, except their real consumers (`ssh`, `ssh-keygen`, `npm`, `uv`/`twine`). The shipped policy excepts `ssh`, `ssh-keygen`, `ssh-add`, `ssh-agent`, `scp` and `sftp` for SSH keys, and `uv`, `twine`, `gh`, `docker`, `psql` and `mysql` for the token files; `npm` is not excepted. The `/proc/<pid>/mem` and `environ` rows are not in the shipped policy (only the daemon's own `/proc` files are guarded, by self-protection).
  - **AWS SSO config and cache, and `~/.aws/credentials`:** readable by `AGENT`, so `tofu` and boto3 keep working. Denied to `PKG_INSTALL` and `ORPHAN_OF`. (`~/.aws/credentials` added by owner ruling, 2026-12-02.)
  - **Not coverable in v1:** gpg-agent/ssh-agent sockets and the Secret Service keyring (gh token, Docker creds). Reported as a coverage gap (P3), never shown as green.
- **G4. Persistence firewall by lineage.** Deny writes by tagged lineages to:
  - shell rc files;
  - `~/.config/systemd/user/`, `~/.config/autostart/`;
  - `.git/hooks/`;
  - agent config files (`.claude/settings*.json`, `.mcp.json`, `.cursor/`);
  - system surfaces: `/etc/ld.so.preload`, `/etc/pam.d/`, `/lib*/security/`, `/etc/udev/rules.d/`, unit directories and cron spools.

  The shipped policy guards the home-level agent config (`persist.agent-config`) by path, and per-repository files by name in any directory: `.git/hooks/`, `.mcp.json`, `.vscode/tasks.json`, `.cursor/{mcp,hooks}.json`, `.git/config` and a project's `.claude/settings.json` and `.claude/settings.local.json`, for agents and installs. What the system's git writes is excepted, except hooks (W1 open item 7).

  *Builder's call:* untagged, non-package-manager writers to system surfaces are **audited, not denied**, so admins, Ansible and NixOS activation aren't blocked.

### Full-EDR modules (new in rev 2)
- **G6. Antivirus (replaces ClamAV). Source: report 08.**
  - **Engine:** YARA-X (BSD-3) embedded in a **separate unprivileged, landlocked scanner worker**. It receives fds over SCM_RIGHTS and runs with a timeout, a size cap and explicit "skipped" reporting.
  - **clamd:** optional, async-only backend for archives and deep formats. **libclamav is never linked** (GPL-2.0, C parsers handling hostile input in a root daemon).
  - **Kernel side:** **only looks up verdicts that are already known**: a `(dev, ino, change-cookie)` verdict map, or a `security.bpf.scan` xattr stamp on 6.15+.
    - Deny only on known-bad or quarantine-pending.
    - An unscanned exec is allowed and triggers a priority scan.
    - Any write, truncate or setattr invalidates the stamp.
  - **Async scan triggers:** close-after-write, first exec of an unstamped file, rule-set update, scheduled sweep.
  - **On a match:** write the deny entry, pidfd-SIGKILL the holders, then quarantine.
  - **Strict mode:** files written by a browser or a tagged lineage, or sitting in `~/Downloads`, `/tmp` or `/dev/shm`, get `-EACCES` until a clean stamp exists. It never waits. `/nix/store` and package-manager writes are exempt.
  - **Accepted hole:** the first exec of a new malicious file can happen before its scan finishes. The hole is documented and its window measured.
  - **Signatures** (*builder's call*):
    - Bundled: ReversingLabs (MIT), ESET and Volexity (BSD-2), bartblaze (MIT).
    - User-downloaded through `trueroot sigs fetch` (planned, not built: `sigs` has `list`, `add` and `remove`), never shipped: Elastic (ELv2, the richest Linux set), YARA Forge (mixed or no licence), ClamAV CVDs via freshclam (no stated database licence), MalwareBazaar (auth key).
  - **Honesty clause:** no current Linux detection-rate measurement exists for free rule sets. Signatures are hygiene; the behaviour layer is the product.
  - **Lessons from a live false positive (2026-11-24).** ClamAV flagged downloaded YARA Forge rule zips (two `.UNOFFICIAL` signatures) and re-detected them every ~3 s, 350 times, until the files were deleted. Two requirements follow:
    - The scanner never scans its own rule store or rule downloads; they live under a scanner-owned, excluded path.
    - Repeated detections of the same (dev, ino, rule) collapse into one event with a counter. Dedup belongs in the agent, not in an alert script.
  - **Quarantine:** `/var/lib/trueroot/quarantine`, root 0700. The payload is encoded so it can't run, with a JSON sidecar. `quarantine restore <id>` uses `RENAME_NOREPLACE`, never restores setuid, and adds an allow entry.
- **G7. File integrity (replaces AIDE). Source: report 09.** The same hooks and event stream as G4. G4 is the *deny* view for tagged lineages; FIM is the *ledger + reconcile* view for everyone else, and never denies.
  1. **Real-time change capture:** `file.change` events carrying the writer's lineage, plus a SHA-256 hasher on last `file_release` running at `SCHED_IDLE`. Queue overflow marks a subtree dirty and triggers a rescan plus a coverage event.
  2. **Package-manager or Nix metadata as truth where it exists.** Order: Nix NAR hash and bootspec, rpm header, pacman mtree SHA-256, then dpkg hashes re-anchored to the signed `.deb`.
  3. **A small hash-chained baseline** only for files nothing else vouches for: real `/etc` files, the ESP, `~/.ssh`.
  - **Acceptance:** auto-accept per file only for a `PKG_MANAGER` writer whose new content verifies at transaction end. Everything else is a finding with a named writer. There is **no global rebaseline command**. That replaces the current 62-silent-accepts-in-20-days behaviour (verified in the journal).
  - **Reconcile scan** at agent start, before reporting "covered".
  - IMA and fs-verity are opportunistic inputs, never dependencies. This NixOS kernel has no IMA appraisal and no EVM.
  - *Builder's call:* findings fail a `trueroot-fim-alert` oneshot, so the existing `notify-failure@` path keeps working. `~/.local/bin` and `~/.cargo/bin` are recorded only, with no baseline.
- **G8. Network telemetry and egress by lineage. Source: report 10.**
  - **Hooks:** `cgroup/connect4/6` and `cgroup/sendmsg4/6` on the root cgroup are the attribution and enforcement point **at every tier** (audit only for now, see the egress allowlist below), with a tgid-keyed lineage map below T2. LSM `socket_*` hooks are the richer T2 path.
  - **DNS:** parsed passively from `cgroup_skb` ingress.
  - **Egress allowlist:** (lineage × learned IP × port), with IPs learned from observed DNS answers. Audit only for now: `policy check` rejects an enforce-mode egress rule until kill-tests K-EG-1 and K-EG-2 pass. Example: install scripts may reach only their registries.
  - **Honesty clause:** shared CDN IPs make this weak against deliberate exfiltration. `pypi.org` and `files.pythonhosted.org` resolve to the same 4 IPs (verified). No NFQUEUE-to-userspace verdicts (P1).
- **G9. Response. Source: report 10.**
  - *Built so far:* kill and quarantine. Freeze, thaw and host isolation are planned: the commands exist, but they are dry runs or refused (`docs/usage.md`).
  - **Kill a lineage:** mark it doomed, deny fork/exec in the LSM, then pidfd-SIGKILL until a BPF task iterator finds no members. `cgroup.kill` only when the target really is a cgroup.
  - **Freeze:** a short, lease-bound hold. *Builder's call:* **kill when the lease expires.**
  - **Host isolation:** a pinned `cgroup_skb` program plus an LSM deny on raw/packet sockets. The lease expiry is checked inside the program, and the management/Wazuh channel is kept open. It survives an agent crash and ends by itself. *Builder's call:* **not restored across a reboot.** Known gaps: forwarded VM/bridge traffic and some VPN paths.
  - **Quarantine:** as in G6.
- **G10. Detection and investigation.**
  - **Sigma:** the evaluator crate runs detections over the same ECS events.
  - **Local store:** SQLite (WAL), one file per day, deleted whole for retention, with a size cap; at the cap, telemetry rows of the current day are deleted for alerts.
  - **Wazuh** receives alerts, response actions and coverage events, never the firehose. Its default cap is 500 events/s, and this desktop averages ~15 outbound TCP connects/s on its own.
  - **auditd** is replaced by this telemetry.

## 3. The "less shit" properties (non-negotiable, part of v1)

| # | Property | Concrete requirement |
|---|---|---|
| P1 | Can't hang or brick the host | No kernel module. **No verdict ever waits on userspace**: decisions are in-kernel map lookups. **fanotify permission events are never used**, because the kernel has no timeout for them (report 08). A boot-assessment hook drops to observe-only after N failed boots. Isolation and freeze always carry an in-kernel lease |
| P2 | Declared failure semantics | A published table covering agent crash, OOM, ring-buffer overflow, verifier rejection after a kernel update, corrupt policy, scanner-worker crash, quarantine of a killed holder, isolation-lease expiry and root tamper. For each: the resulting state and a test that proves it |
| P3 | Honest coverage | Periodic `coverage` events: attached hooks, tier, scan backlog, skipped-by-size files, uncovered credential stores. Never "degraded but green" |
| P4 | Explainable | Every deny, alert, kill or quarantine carries the rule id, object class, full lineage chain, reason and (for signatures) the rule source and licence. `trueroot explain <event-id>` |
| P5 | Plan before enforce | Every rule ships in `audit` first. `trueroot plan --since 7d` replays recorded policy matches against a policy and lists what *would* have been denied, per rule, and says where the record is incomplete. Not replayed: kill, isolate, egress and the launch guard, and opens that no rule matched at the time (`docs/limitations.md`, "Plan (replay)") |
| P6 | Local-first | Works with no network or backend. Sinks: an ECS JSON-lines file, the SQLite store, optional forwarding via Wazuh agent or Fluent Bit. No telemetry leaves the host by default |
| P7 | Overhead is measured | A reproducible benchmark harness (kernel build, `cargo build`, `npm ci`, pgbench, `nixos-rebuild switch`, cold Firefox start) runs in CI. No "lightweight" claim without its number |

## 4. Non-goals and anti-goals

- **Non-goals:**
  - a fleet console (Wazuh is the console);
  - Windows, macOS, ESXi;
  - a Kubernetes focus;
  - general exec allowlisting (Santa-for-Linux);
  - commercial-grade signatures or threat intel;
  - TLS interception;
  - kernel-module sensors.
- **Later, not v1:**
  - trust-handoff provenance taint (§9 phase 3);
  - broodhall tool-call scopes (phase 4).
- **Anti-goals (failure even if it "works"):**
  - it ever freezes a desktop or blocks boot;
  - it denies or kills something without being able to say why;
  - it silently runs with less coverage than it reports;
  - it needs a vendor or cloud account;
  - it ships content it has no licence to redistribute.

## 5. Constraints

- **Threat model (builder's call).** The adversary is code running in a tagged lineage, at any uid; tags survive `sudo`. Untagged root is a trusted admin and out of scope as an adversary.
  - Self-protection covers `AGENT`, `PKG_INSTALL`, `AGENT_UNSAFE_LAUNCH`, `ORPHAN_OF` and `HANDOFF` (not `PKG_MANAGER`, which upgrades trueroot, and not the web tags; `HANDOFF` is reserved and not set yet). The `task_kill`, `ptrace_access_check`, `bpf`, `bpf_map` and `bpf_prog` hooks deny those lineages signals and ptrace access to the daemon and to what it starts (scan workers, helpers), and new fds for its maps, programs and links; the `trueroot.self` file class denies them writes to the state directory (baseline log and quarantine), the run directory (pid file, lock) and the event feeds (`ecs_dir`, `forward_dir`); the `bpf`, `kernel_read_file`, `kernel_load_data` and `kernel_module_request` hooks deny them tracing BPF programs, kernel modules (loaded or autoloaded) and kexec images, which could drop events before userspace sees them; `proc_file_open` denies them the `/proc` memory-map and environment files of the same processes and any `/proc` write open of them; `cgroup_file_open` denies them write opens of the control files of the daemon's cgroup and those below and above it, and `cgroup_attach_task` records a move of the daemon, or of one thread of it, and keeps that guard on the daemon's new cgroup; `file_send_sigiotask` refuses, to every lineage, a signal the kernel would send the daemon or what it starts for a file; `task_setrlimit` denies them setting a resource limit on the daemon or what it starts; `sb_umount`, `move_mount` and `sb_mount` deny them unmounting, moving or mounting onto the bpffs holding the pins; and the `trueroot.self` file class covers the tracefs `kprobe_events`, `uprobe_events` and `dynamic_events`.
  - Untagged root is never refused, except the kernel-sent file signal above, whose sender cannot be told. Its kernel module, kexec and kernel-type BPF program loads, its signals that stop the daemon, and its moves of the daemon to another cgroup, are recorded (`lineage.self_protection.record_only`), as an indicator: rate-limited, with what is over the limit counted. Severity is low, except medium for such a signal from anything but the host's PID 1 or the watchdog.
  - The heartbeat watchdog fires only on a real crash or when an untagged admin stops the agent.
  - "Root tamper" in P2 *documents* the resulting state. For FIM, the baseline's chain head is optionally forwarded off-host so a rollback is at least evident.
- **Language and licence.**
  - Rust (edition 2024), no Python. eBPF via **aya**.
  - Kernel programs carry `Dual MIT/GPL`, which the kernel treats as GPL-compatible [re-verify against `include/linux/license.h`]. Userspace is MIT. Accepted (§12).
  - aya has **no TaskStorage map type** (PR #1485 open since 2026-02, #1161 closed unmerged; verified with `gh`). Hand-declare the map until upstream support lands, and contribute it upstream.
- **Kernel support.** BTF/CO-RE only, with no per-kernel builds. Enforcement minimum is 5.14 [verify per helper]. Feature-gated helpers:
  - `bpf_set_dentry_xattr`: 6.15+ (scan stamps, phase-3 taint); fall back to the verdict map below that.
  - `task_storage_get` from all program types: [version to pin].
  - `bpf_send_signal_task`: [version to pin].
- **Distro reality (report 03):**
  - BPF-LSM out of the box on Fedora, RHEL 9–10, Debian 12–13, Ubuntu 26.04, openSUSE, Arch, NixOS, AL2023.
  - Needs `lsm=…,bpf` plus a reboot on Ubuntu 22.04/24.04 and Alpine 3.23+.
- **Reuse rules.**
  - The Sigma evaluator becomes a workspace crate inside `wazuh-detection-as-code` (MIT, separate PR there), consumed as a git dependency pinned by rev. `schema/wcs-fields.txt` (AGPL-derived) is never compiled in.
  - From Bombini (Apache-2.0): borrow loader patterns and the Lima kernel-CI matrix with notice. **Reimplement its eBPF code rather than copy it**, because its Apache-licensed eBPF code is loaded under a GPL licence string.
  - From Tetragon: borrow designs (inherited bitset, pinned-link persistent enforcement), not code.
- **Static build.** A static musl build of YARA-X with wasmtime is unverified. It is the first spike of the AV workstream. If it fails, the scanner worker ships as a second binary in the same package.

## 6. Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| **1. Own Rust agent on aya, lineage as the policy subject, full desktop EDR modules** | Lineage tags no other project was found to combine (§1), plus quality properties. Biggest build | **Chosen** |
| 2. Fork Bombini (Rust, aya, Apache-2.0) | Right stack, but the parts `trueroot` exists for differ: an 8192-slot process cache that fails open, unpinned links, restart-to-change-policy (its issues #357/#360), self+parent only. One active human committer (report 07) | Rejected. Borrow patterns and CI |
| 3. Build on owLSM | GPL-2.0 C, vendor roadmap, parent-only context | Rejected. Later interop look |
| 4. Tetragon policies | Can do "descendants of binary X can't open Y" today. Can't express inherited argv, script or TTY tags; Go/K8s-first | Rejected as the product. **Used as a throwaway rig for K1 and K3** |

Enforcement uses a **small typed policy** (object class × lineage tag × action, plus an opener-exe dimension for G3) compiled to BPF maps. Sigma stays the detection language. `plan` checks that a policy does what its audit-mode counterpart predicted.

## 7. Architecture

```
 kernel (BPF-LSM + cgroup + tracepoints, CO-RE, links pinned in bpffs)
   bprm_check_security ── lineage tagging, launch guard ([launch_guard] policy table) (AV verdict lookup: planned, not built)
   sched_process_fork ─── inherit lineage (task storage; tgid map below T2)
   file_open ─ credential firewall (AV verdict/strict mode: planned, not built)
   mmap_file ─ AV deny table on executable file mappings, attached only while av_enabled (strict mode: planned, not built)
   inode_* / file_release ─ persistence firewall + FIM change events (W1: inode_* only, no path_*)
   cgroup connect/sendmsg/skb ─ net telemetry, DNS learn, egress audit (egress enforcement: refused by `policy check` for now; isolation lease: planned, not built)
   iterator ─ kill-lineage member listing
   task_alloc ─ fork deny for a session being killed, lineage for the new task (exec deny, freeze: planned, not built)
   bpf / task_kill / ptrace / kernel_read_file / kernel_load_data /
   kernel_module_request / proc_file_open (file_open) / sb_umount /
   move_mount / sb_mount / file_send_sigiotask / task_setrlimit /
   cgroup_file_open (file_open) / cgroup_attach_task (tracepoint) ─ self-protection
        │ ringbuf (events) / maps (policy, catalogue, verdicts, leases)
 userspace: `trueroot` daemon (root, small)
   probe → tier → load/attach → policy compiler (atomic map swap)
   event decode → lineage graph → Sigma → SQLite store + ECS sink → Wazuh
   FIM hasher + truth sources · response executor · quarantine
   ├── scanner worker (unprivileged, landlock+seccomp, YARA-X; optional clamd socket)
   CLI: status | coverage | explain | plan | policy | enforce | fim | sigma | sigs | quarantine
        | kill-lineage | freeze | thaw | isolate | enable-bpf-lsm
   optional: broodhall bridge (UNIX socket, SO_PEERCRED), phase 4
```

**Tiers** (probed at start and re-probed after a kernel change):
- **T2:** BPF-LSM plus BTF → full enforcement, except egress (audit only for now).
- **T1:** BPF-LSM built but inactive → network telemetry and egress audit via cgroup hooks (egress enforcement: refused by `policy check` for now; isolation: planned, not built); everything else detect-only; offer `enable-bpf-lsm`.
- **T0:** no BPF-LSM → cgroup network telemetry and egress audit (enforcement as for T1), plus tracepoint detection.
- **Tx:** nothing usable → "prevention unavailable".

**Failure defaults:**
- Pinned links keep enforcing if userspace dies.
- The watchdog unpins after T seconds without a heartbeat (fail open, loud). Isolation and freeze leases expire on their own (planned, not built).
- Policy load is an atomic map swap, gated by `policy check`.
- A scanner-worker crash means "unscanned", not "clean".

## 8. Build structure for parallel agents

Parallel work only pays once the shared contracts are frozen. Otherwise agents write parts that don't fit.

**Phase 0: kill-tests and spikes** (parallel, days):
- K1/K3 on the Tetragon rig;
- hand-declared TaskStorage map on aya;
- YARA-X static musl build;
- the in-kernel DNS-parser verifier cost.

**Phase 1: Core** (mostly serial, one owner; freezes the contracts):
1. ECS event schema and Rust types (`trueroot-events` crate).
2. Lineage engine: tags, inheritance, catalogue.
3. Policy model, compiler and atomic swap (`trueroot-policy`).
4. Probe, tiers, loader, pinning, watchdog.
5. Failure-table test harness and VM CI matrix: Fedora, Debian 12, Ubuntu 24.04 with the `lsm=` edit, RHEL 9, NixOS.
6. SQLite store, ECS sink, coverage events.
7. CLI skeleton and `explain`.
8. NixOS module.

**Phase 2: workstreams** (parallel, one agent or team each, against frozen contracts; each ships audit-first with its own kill-tests):

| WS | Scope | Kill-tests |
|---|---|---|
| W1 Prevention | G2, G3, G4 | K2, K3 |
| W2 Antivirus | G6 + quarantine | report 08 §8 |
| W3 File integrity | G7 | K-F1…K-F8 (report 09 §6) |
| W4 Network | G8 | report 10 |
| W5 Response | G9 kill, freeze, isolation | report 10 |
| W6 Detection and plan | Sigma crate extraction, `plan` replay | report 02 G1/G2 kill criteria |
| W7 Benchmarks | P7 harness in CI | — |

**Phase 3:** trust handoff (provenance taint on files written by tagged lineages; deny automatic consumers). **Phase 4:** broodhall intent scopes.

**Migration on the owner's desktop:**
1. Run each module in audit next to ClamAV and AIDE for ≥2 weekly cycles and compare findings.
2. Enforce.
3. Remove `clamav.nix`, `aide-check`/`aide-rebaseline` and the auditd rules.
4. Keep `nix store verify` until K-F5 passes.

**What parallelism doesn't shorten:** soak periods (K3 is 7 days, K-F2 is 14), the VM kernel matrix, detection quality, and the owner's review of kernel code.

## 9. Kill-tests (cheapest first; module-specific ones live in reports 08–10)

- **K1 (phase 0):** `kill -9` the agent with pinned links. Do denials continue, and does the watchdog unpin?
- **K2 (phase 2):** grep public CI configs for agent CLIs launched non-interactively with skip flags. This sizes the default G2 allowlist.
- **K3 (phase 0, Tetragon rig):** a 7-day audit on the owner's desktop of credential opens and persistence writes by lineage. If more than ~30 legitimate pairs need allowlisting, narrow the default profile to install scripts only.
- **K4 (phase 3):** does the taint survive `cargo build`'s write-then-rename and git object packing?

## 10. Left to the builder

- crate layout beyond the two contract crates;
- ECS field details;
- which bootloaders `enable-bpf-lsm` supports first (GRUB drop-ins and systemd-boot);
- the exact path catalogues (seeded from reports 04, 06 and 09, then K3);
- benchmark and CI VM tooling (vmtest / virtme-ng / Lima);
- retention defaults;
- the final project name.

## 11. Verified vs not

- **Verified this session:**
  - aya PR states;
  - AIDE journal counts (3/3 failed checks, 62 rebaseline runs since 11-04);
  - ClamAV on-access 100M size cap in `clamav.nix`;
  - PyPI CDN IP sharing;
  - the credential locations on this desktop.
- **Agent-verified from source, not re-checked by me:** report 07 project internals, report 08 licences and YARA-X timing, report 10 nixpkgs firewall-flush behaviour.
- **Still unverified:**
  - Pillar "Week of Sandbox Escapes";
  - CVE-2026-25725;
  - Ubuntu 26.04 `CONFIG_LSM`;
  - the helper kernel versions above;
  - every hook-behaviour claim marked [I] in reports 08–10 (each has a K-test).

## 12. Decisions from the owner (2026-11-24)

1. **Ownership:** built on the owner's personal machine, as a personal open-source project. Work stays outside work hours. Upstream contributions (aya TaskStorage) are allowed.
2. **Licence:** accepted. eBPF programs `Dual MIT/GPL`, userspace MIT.
3. **Credentials:** keep agent workflows working. The per-credential G3 policy is accepted, and the `gh auth token` / keyring / gpg-agent limits are stated in coverage.
