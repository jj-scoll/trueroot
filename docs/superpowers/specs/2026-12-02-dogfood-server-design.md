# Dogfood server: trueroot on a live internet-facing host

Reader: the builder of this deployment (and the owner reviewing it).
Type: design. Out of scope: per-push CI speed (PR #31 covers that), honeypots.

## Why

The owner has Hetzner Cloud credit (EUR 50-200) to use, and wants trueroot
running full-time the way a user would run it: on a real host, unattended,
on the internet. After a month the owner wants to be able to show all four:

1. **It runs for real**: installed like a user would, weeks of uptime, crash
   and memory history.
2. **Real attacks it saw**: alerts from real scanners and attackers, kept.
3. **Bugs found before users**: false positives, crashes and gaps, turned
   into issues and VM scenarios.
4. **Something to demo**: a page to show others what it saw.

**Revised after the builder check (owner ruling, 2026-12-02): a workhorse
box, not an idle one.** trueroot sees what programs on a host do (execs and
their lineage, file changes, outbound connections, malware on disk); it has
no inbound or accept hooks (`trueroot-ebpf/src/main.rs:225-242`), so an idle
internet-facing box would give it almost nothing. The box is therefore used
for real work under trueroot, and goal 2's attacker data comes from sshd's
journal, labelled in the report as sshd's, not trueroot's.

## Goals

- One Hetzner Cloud server, Debian 12, running `trueroot daemon` under
  systemd from repo-owned files, surviving reboots and upgrades.
- Real activity on it: the owner's remote build machine (Nix remote builder
  and `cargo xtask dist`/`cargo test` over ssh), dev shells, and AI coding
  agents run there, so lineage, FIM, AV and egress see real workloads.
- A weekly private report page (owner's choice): uptime, restarts, memory,
  tier, alert counts by rule, top sources, notable events.
- Every crash, false positive or gap found becomes a GitHub issue; the ones
  a VM can reproduce become scenarios.

## Non-goals

- A honeypot (deliberately weak entry so attackers get in). It would yield
  richer alerts but risks the box attacking others; a separate decision.
- A live public dashboard (owner picked the weekly report instead).
- `.deb`/`.rpm` packaging, auto-deploy on every merge, shipping events to an
  external SIEM.
- Infrastructure-as-code (owner picked approach A, below).

## Anti-goals (a failure even if it works)

- The box is used to attack or scan others, or draws abuse reports to the
  owner's Hetzner account.
- The owner is locked out of the box by trueroot (an enforce rule, a bad
  upgrade).
- Anything on the box unlocks more than the box's own work: only scoped
  credentials (a fine-grained GitHub token limited to jj-scoll/trueroot,
  an AI-agent API key with a spend cap), no cloud or account credentials,
  no copy of the desktop's SSH key. *Builder's call; owner may tighten.*
- Raw events in public places: issues filed in the public repo carry no
  server IP, attacker IPs or raw command lines. *Builder's call.*
- Audit-mode counts presented as "blocked" in the report.

## Approaches (owner picked A)

- **A. Repo setup script + systemd unit, server created by the owner in the
  Hetzner console** (picked). Least to build; the unit and install script
  are pieces real users need anyway.
- B. A plus OpenTofu + cloud-init for one-command rebuild. More setup and a
  Hetzner API token to guard; rebuild-after-compromise is the main gain.
- C. NixOS with the existing `nix/module.nix`. Dogfoods the less common
  path; most users run Debian/Ubuntu.

## Constraints and facts (from the code, 2026-12-02)

- Start: `trueroot daemon --config /etc/trueroot/config.toml`, root, foreground
  (`crates/trueroot/src/main.rs:41-44`). No sd_notify.
- Config: every key optional; defaults `state_dir=/var/lib/trueroot`,
  `ecs_dir=/var/log/trueroot/ecs`, `enforce_enabled=false`
  (`config.rs:164-234`). Policy: `state_dir/policy/active.toml`, else the
  shipped policy (all `mode = "audit"`).
- Events: ECS JSONL `ecs_dir/events-YYYY-MM-DD.N.jsonl`, 0600, capped at
  512 MiB, **`ecs_retention_days` default 3**, so a weekly pull needs it
  raised (14 proposed). Store: SQLite `state_dir/store`, 30 days.
- Health: `/run/trueroot/status.json` every 1 s; `trueroot status --json`
  exits 0 (T2, fresh), 1 (degraded/stale), 3 (not running).
- Template: `nix/module.nix:126-186` has `trueroot.service` (Restart=always,
  ExecStartPost `policy apply`, ExecReload SIGHUP), a `trueroot-watchdog`
  oneshot + 10 s timer, and a FIM path unit. Self-protection expects the unit
  at `/etc/systemd/system/trueroot.service` (`policy_maps.rs:752-754`).
- Fail-open: a stopped/crashed daemon leaves BPF hooks pinned until
  `trueroot watchdog --once` unpins them; Debian has no watchdog timer today,
  so the port must include it.
- la57: on a la57 CPU the daemon runs but the launch guard is not armed.
  Hetzner CPX showed la57; the probe fixed it with
  `/etc/default/grub.d/99-no5lvl.cfg` + reboot. Debian 12 has BPF-LSM on,
  so tier T2 is expected.
- Self-protection only denies tagged lineages; an untagged root ssh session
  is a trusted admin (`docs/spec.md:150-152`).

## Design

### Server (owner creates; nothing bought without the owner)

Hetzner Cloud, Debian 12, sized for Rust and Nix builds: at least 4 vCPU /
8 GB (e.g. CPX32 shared or CCX23 dedicated; the 2-vCPU CPX22 only proved
the suite runs). Owner checks the price against the credit. Dedicated new SSH key (not the desktop key). Hetzner Cloud
Firewall: inbound TCP 22 and ICMP only. sshd key-only, root login by key.
`unattended-upgrades` on with automatic reboot in a weekly window, plus a
post-boot check (tier T2, no5lvl still on the cmdline, `trueroot status`
0) whose result the report shows. *Builder's call: it is the real test of
"survives kernel updates".* Nothing else listens.

What trueroot will see: the box's own work (builds, shells, agents, their
downloads and outbound connections). Inbound SSH brute force is visible only
in sshd's journal; the report shows it separately and says so.

### Repo files

- `packaging/systemd/trueroot.service`, `trueroot-watchdog.service`,
  `trueroot-watchdog.timer`: ported from `nix/module.nix`, paths under
  `/usr/local/bin`. Usable by any Debian/Ubuntu user, not only dogfood.
- `deploy/dogfood/config.toml`: audit everywhere (shipped policy),
  `ecs_retention_days = 14`, FIM and AV on in audit, `net_enabled = true`.
- `deploy/dogfood/setup.sh <host>` (run from the owner's machine, idempotent):
  checks Debian 12; applies the no5lvl drop-in and reboots if `la57` is
  visible; copies binaries from `cargo xtask dist --target
  x86_64-unknown-linux-musl`, the config and units; enables the units;
  waits for `trueroot status` exit 0.
- Upgrade = `setup.sh` again: keeps the previous binary as `trueroot.prev`;
  if `trueroot status` is not 0 within 60 s after restart, restores `.prev`
  and restarts.
- `cargo xtask dogfood-report --host <user@ip> [--since 7d]`: over plain ssh
  (not RTK's wrapper, which truncates), reads `trueroot status --json`,
  `systemctl show -p NRestarts,MemoryPeak,ActiveEnterTimestamp`,
  boot/journal error lines, the post-boot check results, sshd's failed-login
  lines, and the ECS files; prints a JSON summary (trueroot: counts by rule
  and mode, top executables and lineages, outbound destinations, FIM and AV
  hits, restarts, memory; sshd: failed logins and top source IPs, labelled
  as sshd's). Parsing is pure functions with fixture tests.

### Reporting

Weekly, on request at first: run `dogfood-report`, publish a private page,
file issues for crashes/false positives/gaps. Scheduling it (a cloud
scheduled task) is a later choice. Report labels every count audit vs
enforce.

### Phases

1. Units + setup script, proven on the Lima debian12 VM (not the real box).
2. Owner creates the server; `setup.sh`; one day of audit; first report.
3. Owner points real work at it: Nix remote builder entry on the desktop,
   ssh dev shells, agents.
4. Out of this plan (*builder's call*): switching rules to enforce. After a
   week of audit the owner decides; the report already counts audit and
   enforce separately. Way back in: Hetzner web console, `systemctl stop
   trueroot`, `trueroot watchdog --once`.

## Left to the builder

- Unit hardening directives beyond the NixOS template (must not break BPF
  loading; verify on Lima first).
- Exact report JSON fields and page layout.
- Whether the FIM path unit is ported now or later.
- Tests: fixture tests for report parsing; `shellcheck` for `setup.sh`;
  units checked with `systemd-analyze verify` and a Lima run.

## Phase 1 result (2026-12-02, Lima debian12, kernel 6.1.0-54-cloud-amd64)

Everything in Phase 1 ran on a fresh `vm/lima/debian12.yaml` instance with
the x86_64 musl dist build (sha256 `9413dd38…`).

| Check | Command | Result |
|---|---|---|
| Install | `deploy/dogfood/setup.sh -F <lima ssh.config> <host>` | exit 0, twice (idempotent) |
| Tier | `trueroot status --json` | `"tier": "T2"` |
| Units | `systemd-analyze verify` on the installed units | exit 0, no output |
| Crash | `kill -9` the daemon | healthy again after 6 s, `NRestarts=1` |
| Fail-open | `systemctl stop trueroot` | 30 links unpinned after 40 s; the watchdog logged `host UNPROTECTED (fail open)` |
| Reboot | `systemctl reboot` | status 0 at boot, watchdog timer active |
| sshd | `sshd -T` | `passwordauthentication no`, `permitrootlogin without-password` |
| Bad upgrade | `TRUEROOT_BIN=<exits 1> setup.sh …` | exit 1, rolled back, healthy on the previous sha256 |
| Late crash | `TRUEROOT_BIN=<daemon reaches T2, dies after 8 s> setup.sh …` | exit 1, rolled back (before the fix: exit 0, crash loop kept) |
| Interrupted upgrade | a step after the binary push fails, then `setup.sh` re-run | exit 1 "re-run", then exit 1 rolled back to the kept `trueroot.prev`, healthy |
| Empty apt lists | `unattended-upgrades` removed, `/var/lib/apt/lists` emptied | exit 0, package installed |
| Post-boot | `tail -1 /var/log/trueroot-dogfood/postboot.jsonl` after a reboot | `"tier":"T2"`, `"ok":true` |
| Report | `cargo xtask dogfood-report --since 1d` | exit 0; 4785 events, 6 FIM findings, `deb.debian.org:443`, 1 post-boot record |

Not runnable on Lima: the la57 → `no5lvl` → reboot path (the Lima
templates mask la57). Its first run is on the real box in Phase 2, and
`setup.sh` exits 1 if `no5lvl` is missing after the reboot.

What the builder changed from the plan (see the plan for the rest):

- FIM in audit mode reports findings as `event.kind: "event"`, so the
  report counts a `file_change` with a rule as a finding whatever its
  kind.
- Only `av_hit` and `av_match` count as AV detections; `av_skip` is not
  one.
- Memory is read from the unit cgroup's `memory.peak`, because systemd
  252 has no `MemoryPeak` property.

First dogfood findings (for issues, from one day on Lima):

- `net_flow` reports egress to `0.0.0.0:22` and `:::22`, which looks like
  sshd's listening socket counted as egress.
- `av_skip` on `/usr/local/bin/trueroot` itself after each install, and
  on Lima's own boot scripts under `/mnt/lima-cidata`.
- `net_flow` events with an empty `process.executable` and port 0.
