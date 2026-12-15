# Dogfood Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run `trueroot daemon` full-time on a Debian 12 Hetzner box from repo-owned units and a setup script, and pull a weekly summary of what it saw.

**Architecture:** Plain systemd units ported from `nix/module.nix` (usable by any Debian/Ubuntu user) plus a dogfood-only config, setup/upgrade script and post-boot check under `deploy/dogfood/`. Everything is proven on the Lima debian12 VM before the real box exists. A new `cargo xtask dogfood-report` streams the box's ECS files and journals over ssh and summarises them with pure, fixture-tested functions.

**Tech Stack:** systemd units, POSIX sh (shellcheck-clean), Rust (xtask, serde_json), Lima (`vm/lima/debian12.yaml`).

**Spec:** `docs/superpowers/specs/2026-12-02-dogfood-server-design.md`

## Global Constraints

- Debian 12 only for `setup.sh`; it refuses anything else.
- Binaries: `cargo xtask dist --target x86_64-unknown-linux-musl` → `target/x86_64-unknown-linux-musl/release/trueroot`; installed to `/usr/local/bin/trueroot`.
- Unit path is exactly `/etc/systemd/system/trueroot.service` (self-protection expects it, `policy_maps.rs:752-754`).
- Config at `/etc/trueroot/config.toml`; no catalogue or policy file installed (the daemon uses the shipped ones; every shipped rule is `mode = "audit"`).
- `enforce_enabled` stays `false`; nothing in this plan switches a rule to enforce.
- `ecs_retention_days = 14`.
- Watchdog: `trueroot watchdog --once` every 10 s (`OnBootSec=10s`, `OnUnitActiveSec=10s`, `AccuracySec=1s`).
- Upgrade health gate: `trueroot status` exit 0 within 60 s of restart, else restore `trueroot.prev`.
- Report counts "blocked" only where `lineage.effective == "denied"`; `"audit"` is counted as audit, never as blocked.
- Report reads over plain `ssh` (never RTK's wrapper). sshd data is labelled as sshd's, not trueroot's.
- Nothing bought or created on Hetzner by the builder; issues filed in the public repo carry no server IP, attacker IPs or raw command lines.

## Review Focus

1. **Config key typo silently ignored.** `Config::parse` ignores unknown keys (`config.rs:280`), so `ecs_retenton_days = 14` would quietly leave 3 days. Task 1's test asserts every dogfood key differs from its default.
2. **A bad upgrade.** A new binary that crashes, or never reaches T2, must be rolled back with the box still reachable. Task 3 runs the rollback against a deliberately broken binary on Lima.
3. **Daemon dead, hooks still pinned.** After `systemctl stop trueroot` (or a crash loop), `/sys/fs/bpf/trueroot/links` must be empty within `heartbeat_timeout_s` (30 s) plus one timer tick (10 s), about 40 s. Task 2 checks this on Lima.
4. **A truncated or garbled ECS line.** The newest file is being written while the report reads it; a partial last line or non-JSON line must be skipped and counted, not abort the report. Task 5 test.
5. **A kernel update re-enables 5-level paging or drops BPF-LSM.** The post-boot check must record the failure, not just the success. Task 4 test feeds it a cmdline without `no5lvl` and a tier other than `T2`.

---

### Task 1: Dogfood config

**Files:**
- Create: `deploy/dogfood/config.toml`
- Test: `crates/trueroot/tests/dogfood_config.rs`

**Interfaces:**
- Consumes: `trueroot::config::Config::parse(&str) -> Result<Config, ConfigError>`.
- Produces: `deploy/dogfood/config.toml`, installed by Task 2 to `/etc/trueroot/config.toml`.

- [ ] **Step 1: Write the failing test**

```rust
// crates/trueroot/tests/dogfood_config.rs
use trueroot::config::{AvMode, Config, FimMode};

const DOGFOOD: &str = include_str!("../../../deploy/dogfood/config.toml");

#[test]
fn dogfood_config_sets_every_key_it_names() {
    let c = Config::parse(DOGFOOD).expect("dogfood config parses");
    let d = Config::default();
    assert_eq!(c.ecs_retention_days, 14);
    assert_ne!(c.ecs_retention_days, d.ecs_retention_days);
    assert!(c.fim_enabled && !d.fim_enabled);
    assert!(c.av_enabled && !d.av_enabled);
    assert_eq!(c.fim_mode, FimMode::Audit);
    assert_eq!(c.av_mode, AvMode::Audit);
    assert!(c.net_enabled);
    assert!(!c.enforce_enabled);
    assert!(!c.response_enabled);
}
```

Each non-default key is asserted against its default, so a misspelled one fails here. A misspelled default-valued key (`net_enabled`, the two modes, `enforce_enabled`) changes nothing at run time. (`Config` is `Deserialize` only, so there is no key list to diff against.)

- [ ] **Step 2: Run it and confirm it fails because the file is missing**

Run: `nix develop -c cargo test -p trueroot --test dogfood_config`
Expected: compile error, `couldn't read .../deploy/dogfood/config.toml`.

- [ ] **Step 3: Write `deploy/dogfood/config.toml`**

Keys: `ecs_retention_days = 14`, `fim_enabled = true`, `fim_mode = "audit"`, `av_enabled = true`, `av_mode = "audit"`, `net_enabled = true`, `enforce_enabled = false`. A header comment names the spec and says every rule stays audit. Nothing else.

- [ ] **Step 4: Run the test and confirm it passes**

Run: `nix develop -c cargo test -p trueroot --test dogfood_config`
Expected: 1 passed.

- [ ] **Step 5: Commit** — `feat(deploy): dogfood config (audit everywhere, 14-day ECS)`

---

### Task 2: systemd units and first install on Lima

**Files:**
- Create: `packaging/systemd/trueroot.service`, `packaging/systemd/trueroot-watchdog.service`, `packaging/systemd/trueroot-watchdog.timer`
- Create: `deploy/dogfood/setup.sh`
- Modify: `flake.nix:97-110` (add `pkgs.shellcheck` to the dev shell)
- Modify: `.github/workflows/ci.yml` check job (add `nix develop -c shellcheck deploy/dogfood/*.sh` after the clippy step, line ~94)

**Interfaces:**
- Consumes: `deploy/dogfood/config.toml` (Task 1).
- Produces: `setup.sh [-F <ssh_config>] <user@host>`. It exits 0 only when `trueroot status` exits 0 on the host. Task 3 extends it, Task 4 adds files to it, Task 7 documents it.

Units, ported from `nix/module.nix:126-186` with `/usr/local/bin/trueroot`:
- `trueroot.service`: `ExecStart=/usr/local/bin/trueroot daemon --config /etc/trueroot/config.toml`, `ExecReload=/bin/kill -HUP $MAINPID`, `Restart=always`, `RestartSec=1`, `WantedBy=multi-user.target`. No `ExecStartPost` policy apply (no policy file is installed). No hardening directives in this task; any added later must be proven on Lima first (spec, "Left to the builder").
- `trueroot-watchdog.service`: `Type=oneshot`, `ExecStart=/usr/local/bin/trueroot watchdog --once`.
- `trueroot-watchdog.timer`: values from Global Constraints, `WantedBy=timers.target`.
- The FIM path unit is **not** ported: FIM runs in audit, where it never touches `run_dir/fim/alert` (`nix/module.nix` comment). Port it when FIM goes to alert mode.

`setup.sh` steps, in order, each idempotent:
1. `ssh` (with `-F` when given) and check `/etc/os-release` has `ID=debian` and `VERSION_ID="12"`; else exit 2 with a message.
1b. sshd: write `/etc/ssh/sshd_config.d/50-dogfood.conf` (`PasswordAuthentication no`, `PermitRootLogin prohibit-password`), run `sshd -t`, and reload `ssh` only if that passes.
2. If `grep -qw la57 /proc/cpuinfo` and `/proc/cmdline` lacks `no5lvl`: write `/etc/default/grub.d/99-no5lvl.cfg` (`GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT no5lvl"`), `update-grub`, reboot, wait for ssh to return (poll every 5 s, give up at 300 s).
3. `scp` the binary to `/usr/local/bin/trueroot.new`, then `mv` it into place (atomic). Copy `config.toml` to `/etc/trueroot/` (0644) and the units to `/etc/systemd/system/` (0644).
4. `systemctl daemon-reload && systemctl enable --now trueroot.service trueroot-watchdog.timer`; then `systemctl restart trueroot.service` (picks up a new binary on re-runs).
5. Poll `trueroot status` once a second up to 60 s; exit 0 on its exit 0, else print `trueroot status --json` and `journalctl -u trueroot -n 50` and exit 1.

The binary path is read from `TRUEROOT_BIN` (default `target/x86_64-unknown-linux-musl/release/trueroot`), so Task 3 can feed a broken one.

- [ ] **Step 1: Lint gate first.** Create an empty executable `deploy/dogfood/setup.sh` with only `#!/bin/sh` and `set -eu`; add shellcheck to the flake and CI. Run `nix develop -c shellcheck deploy/dogfood/setup.sh`. Expected: no output, exit 0.
- [ ] **Step 2: Write the three units.** Run `systemd-analyze verify --man=no packaging/systemd/*.service packaging/systemd/*.timer` on the host. Expected: only "Command /usr/local/bin/trueroot is not executable" style lines (the binary is not on the host), no syntax errors.
- [ ] **Step 3: Write `setup.sh` steps 1-5.** shellcheck clean.
- [ ] **Step 4: Bring up a fresh Lima debian12 instance.** `limactl start --name=trueroot-dogfood --tty=false vm/lima/debian12.yaml`, then `nix develop -c cargo xtask dist --target x86_64-unknown-linux-musl`.
- [ ] **Step 5: Run it on Lima.** `deploy/dogfood/setup.sh -F ~/.lima/trueroot-dogfood/ssh.config lima-trueroot-dogfood`. Expected: exit 0.
- [ ] **Step 6: Check the live state on the VM** (all via `limactl shell trueroot-dogfood sudo ...`):
  - `trueroot status --json` → `tier` is `"T2"`.
  - `systemd-analyze verify /etc/systemd/system/trueroot*.{service,timer}` → no output.
  - `systemctl show -p NRestarts trueroot` → `NRestarts=0`.
  - `sshd -T | grep -E 'passwordauthentication|permitrootlogin'` → `passwordauthentication no`, `permitrootlogin without-password`.
  - Re-run `setup.sh` → exit 0 again (idempotent; ssh still connects).
- [ ] **Step 7: Crash and fail-open checks** (Review Focus 3).
  - `kill -9 $(systemctl show -p MainPID --value trueroot)`; within 5 s `trueroot status` exits 0 again and `NRestarts=1`.
  - `systemctl stop trueroot`; within 45 s (heartbeat timeout 30 s + timer 10 s) `ls /sys/fs/bpf/trueroot/links` is empty or absent. Then `systemctl start trueroot` and status exits 0.
  - Reboot the VM; after boot `trueroot status` exits 0 and the timer is active (`systemctl is-active trueroot-watchdog.timer` → `active`).
- [ ] **Step 8: Commit** — `feat(packaging): systemd units and dogfood setup.sh, proven on Lima debian12`

---

### Task 3: Upgrade with rollback

**Files:**
- Modify: `deploy/dogfood/setup.sh`

**Interfaces:**
- Consumes: `setup.sh` from Task 2.
- Produces: the same CLI. On a re-run it keeps `/usr/local/bin/trueroot.prev`; if the health gate fails it restores `.prev`, restarts, re-checks, and exits 1 either way (the upgrade failed even if the rollback worked). It exits 3 if the rollback is also unhealthy.

- [ ] **Step 1: Write the rollback check (Review Focus 2).** With Task 2's VM healthy, make a broken binary: `printf '#!/bin/sh\nexit 1\n' > $SCRATCH/broken && chmod +x $SCRATCH/broken`. Run `TRUEROOT_BIN=$SCRATCH/broken deploy/dogfood/setup.sh -F ... lima-trueroot-dogfood`. Expected now: exit 1, and the VM is left running the broken binary (`trueroot status` exits non-zero). This is the failing case.
- [ ] **Step 2: Implement.** Before step 3's `mv`, `cp -p /usr/local/bin/trueroot /usr/local/bin/trueroot.prev` when the installed binary exists and differs (`cmp -s`). On a failed gate: `mv trueroot.prev trueroot`, restart, poll again up to 60 s. Print which binary is running at the end (`sha256sum`).
- [ ] **Step 3: Re-run step 1's command.** Expected: exit 1, message says rolled back, and `trueroot status` on the VM exits 0 with the good binary's sha256.
- [ ] **Step 4: Re-run with the good binary.** Expected: exit 0, and `trueroot.prev` is the previous good binary.
- [ ] **Step 5: Commit** — `feat(deploy): setup.sh keeps trueroot.prev and rolls back a failed upgrade`

---

### Task 4: Unattended upgrades, weekly reboot and post-boot check

**Files:**
- Create: `deploy/dogfood/postboot-check.sh`, `deploy/dogfood/trueroot-postboot.service`
- Create: `deploy/dogfood/52trueroot-dogfood` (apt.conf.d), `deploy/dogfood/trueroot-weekly-reboot.service`, `deploy/dogfood/trueroot-weekly-reboot.timer`
- Create: `deploy/dogfood/test-postboot.sh` (fixture test runner)
- Modify: `deploy/dogfood/setup.sh` (install and enable the above; `apt-get install -y unattended-upgrades`)

**Interfaces:**
- Produces: `/var/log/trueroot-dogfood/postboot.jsonl`, one line per boot:
  `{"boot_id":"…","at":"<RFC3339>","kernel":"<uname -r>","tier":"T2","no5lvl":true,"la57_cpu":true,"status_exit":0,"ok":true}`.
  Task 6 reads this file. `ok` is true only when `tier == "T2"`, `status_exit == 0`, and `no5lvl` is true or the CPU has no `la57`.

Decision (builder's, from the spec's "weekly window"): Debian's daily security-only unattended upgrades stay as they are, with `Unattended-Upgrade::Automatic-Reboot "false"`. A separate timer, `OnCalendar=Sun *-*-* 04:00 UTC`, reboots only if `/run/reboot-required` exists. Patches land daily; reboots happen at most weekly.

`postboot-check.sh` takes its inputs as overridable paths (`PROC_CMDLINE`, `PROC_CPUINFO`, `STATUS_CMD`) so the test can feed fixtures. The unit is `Type=oneshot`, `After=trueroot.service`, `WantedBy=multi-user.target`. It waits up to 120 s for `trueroot status` to exit 0, then appends one line either way.

- [ ] **Step 1: Write the failing fixture test** `test-postboot.sh`, with three cases, each asserting the `ok` and named fields of the appended line (Review Focus 5):
  - cmdline with `no5lvl`, la57 CPU, status prints `T2` and exits 0 → `ok: true`.
  - cmdline **without** `no5lvl`, la57 CPU → `no5lvl: false`, `ok: false`.
  - status reports tier `T1` and exits 1 → `tier: "T1"`, `status_exit: 1`, `ok: false`.
- [ ] **Step 2: Run** `sh deploy/dogfood/test-postboot.sh`. Expected: fails (script missing).
- [ ] **Step 3: Implement** `postboot-check.sh` (POSIX sh; build the JSON with `printf`; read the tier with `sed` from `trueroot status --json`, since jq is not on a minimal Debian).
- [ ] **Step 4: Run** the fixture test and `shellcheck deploy/dogfood/*.sh`. Expected: 3 cases pass, shellcheck clean. Add `sh deploy/dogfood/test-postboot.sh` to the CI check job next to shellcheck.
- [ ] **Step 5: Install on Lima.** Extend `setup.sh`, re-run it on the VM, reboot the VM, then `tail -1 /var/log/trueroot-dogfood/postboot.jsonl`. Expected: `"ok":true`. Check `systemctl list-timers trueroot-weekly-reboot.timer` shows the next Sunday 04:00 UTC.
- [ ] **Step 6: Commit** — `feat(deploy): post-boot check and weekly reboot window for the dogfood box`

---

### Task 5: Report core: summarise ECS lines (pure, fixture-tested)

**Files:**
- Create: `xtask/src/dogfood_report.rs` (module; tests in `#[cfg(test)]` at the bottom, the xtask convention)
- Modify: `xtask/src/main.rs` (`mod dogfood_report;` only; the CLI comes in Task 6)

**Interfaces:**
- Produces:
  - `pub struct EcsSummary { pub lines: u64, pub skipped: u64, pub first: Option<String>, pub last: Option<String>, pub by_action: BTreeMap<String, ModeCounts>, pub by_rule: BTreeMap<String, ModeCounts>, pub top_executables: Vec<(String, u64)>, pub top_alert_lineages: Vec<(String, u64)>, pub top_destinations: Vec<(String, u64)>, pub fim_alerts: u64, pub av_alerts: u64 }`
  - `pub struct ModeCounts { pub audit: u64, pub denied: u64, pub other: u64 }`, keyed on `lineage.effective`: `"audit"` → audit, `"denied"` → denied, absent or anything else → other.
  - `pub fn summarise_ecs<R: BufRead>(input: R, since: &str, top_n: usize) -> EcsSummary`. `since` is an RFC3339 string compared lexically with `@timestamp` (both UTC `Z`). Only `event.kind == "alert"` lines go into `by_action`/`by_rule`; every in-window line counts toward `top_executables` (`process.executable`) and, for `event.action` `connect` or `net_flow`, toward `top_destinations` (`destination.domain`, else `destination.ip`, plus `:port`). `top_alert_lineages` counts alerts by `lineage.tags` joined with `+` (`lineage.chain` holds entity IDs, not names; untagged → `"untagged"`). `fim_alerts` counts alert `file_change` events; `av_alerts` counts alert actions starting `av_`.
  - All types derive `serde::Serialize`.

- [ ] **Step 1: Write the failing tests**, built from `crates/trueroot-events/tests/golden/*.json` (read with `include_str!`, flattened to one line each):
  - `counts_audit_and_denied_separately`: `egress_match` + `policy_match` + `launch_guard` → `by_rule["pkg-install-egress"] == {audit:1,denied:0,other:0}`, `by_rule["Agent reads credential store"].denied == 1`, `by_action["launch_guard"].denied == 1`, and the `top_alert_lineages` counts sum to 3.
  - `audit_is_never_counted_as_denied`: 5 × `egress_match` → total `denied` across `by_action` is 0.
  - `non_alerts_feed_tops_not_rule_counts`: `process_exec` + `connect` + `net_flow` → `by_rule` is empty, `top_executables` is non-empty, `top_destinations[0].0` ends in `:<port from connect.json>`.
  - `fim_and_av_counted`: `file_change` (alert) + `file_change_reconcile` (event) + `av_hit` → `fim_alerts == 1`, `av_alerts == 1`.
  - `bad_lines_are_skipped_and_counted` (Review Focus 4): input `egress_match\n{"truncated\nnot json\n\n` → `lines == 1`, `skipped == 2` (blank lines are neither).
  - `since_filters_by_timestamp`: two copies of `egress_match` with `@timestamp` rewritten before and after `since` → `lines == 1`.
- [ ] **Step 2: Run** `nix develop -c cargo test -p xtask dogfood_report`. Expected: compile failure on the missing `summarise_ecs`.
- [ ] **Step 3: Implement** with `serde_json::Value` (the xtask already depends on serde_json; check `xtask/Cargo.toml`, add it if not). Top-N: sort by count descending, then by name, so output is stable.
- [ ] **Step 4: Run** the tests and `nix develop -c cargo clippy -p xtask -- -D warnings`. Expected: 6 passed, clippy clean.
- [ ] **Step 5: Commit** — `feat(xtask): dogfood-report ECS summary with audit and denied counted apart`

---

### Task 6: Report CLI: collect over ssh, sshd and health sections

**Files:**
- Modify: `xtask/src/dogfood_report.rs`, `xtask/src/main.rs` (USAGE line plus a `"dogfood-report"` arm)

**Interfaces:**
- Consumes: `summarise_ecs` (Task 5); `/var/log/trueroot-dogfood/postboot.jsonl` (Task 4).
- Produces: `cargo xtask dogfood-report --host <user@host> [--since 7d] [--ssh-config <path>]`, which prints one JSON object to stdout:
  `{ "host_label": "dogfood", "window": {"since","until"}, "trueroot": EcsSummary, "health": Health, "postboot": [ … lines … ], "sshd": SshdSummary, "notes": ["sshd counts come from sshd's journal, not trueroot"] }`.
  It never prints the host address into the JSON (the page may be shared later).
  - `pub struct Health { pub status_exit: i32, pub tier: Option<String>, pub n_restarts: u64, pub memory_peak_bytes: Option<u64>, pub active_since: Option<String>, pub journal_errors: Vec<String> }` from `pub fn parse_health(status_json: &str, status_exit: i32, systemctl_show: &str, journal: &str) -> Health`. `systemctl show` prints `[not set]` or `infinity` when it has no value; both map to `None`.
  - `pub struct SshdSummary { pub failed: u64, pub invalid_users: u64, pub top_sources: Vec<(String, u64)>, pub top_usernames: Vec<(String, u64)> }` from `pub fn summarise_sshd<R: BufRead>(journal: R, top_n: usize) -> SshdSummary`. It matches `Invalid user <u> from <ip>`, `Failed (password|publickey) for (invalid user )?<u> from <ip>`, and `Connection closed by (invalid|authenticating) user <u> <ip>`.

Collection: one `std::process::Command::new("ssh")` per source (never through RTK), as root:
- `trueroot status --json; echo "exit=$?"`
- `systemctl show -p NRestarts,MemoryPeak,ActiveEnterTimestamp trueroot`
- `journalctl -u trueroot -p err --since=-<since> -o short-iso --no-pager`
- `cat /var/log/trueroot-dogfood/postboot.jsonl`
- `journalctl -u ssh --since=-<since> -o cat --no-pager` (Debian's unit is `ssh`, not `sshd`)
- `find /var/log/trueroot/ecs -name 'events-*.jsonl' -mtime -<days+1> -print0 | xargs -0r cat`, streamed straight into `summarise_ecs` through the child's stdout `BufReader` (files can total hundreds of MiB, so it is never buffered whole).

- [ ] **Step 1: Write the failing tests**: `parse_health` on a captured `status --json` string and `NRestarts=2\nMemoryPeak=[not set]\nActiveEnterTimestamp=…`, giving `n_restarts == 2` and `memory_peak_bytes == None`; `summarise_sshd` on 6 fixture lines (two of each pattern plus a noise line), giving `failed`, `invalid_users` and `top_sources[0]`. Write the fixture lines with RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`).
- [ ] **Step 2: Run** `nix develop -c cargo test -p xtask dogfood_report`. Expected: the new tests fail to compile.
- [ ] **Step 3: Implement** the two parsers, then the ssh collection and the CLI arm. A failed ssh exits non-zero with the command that failed. A failed single source, other than the ECS stream, becomes an entry in `notes` and the report still prints.
- [ ] **Step 4: Run** the unit tests and clippy. Then the end-to-end run on Lima: `cargo xtask dogfood-report --host lima-trueroot-dogfood --ssh-config ~/.lima/trueroot-dogfood/ssh.config --since 1d | jq '.trueroot.lines, .health.tier, (.postboot|length)'`. Expected: lines > 0, `"T2"`, ≥ 1. Before running, generate activity on the VM (`curl -sI https://deb.debian.org`, `touch /etc/hosts`) and check it appears in `top_destinations` and as a `fim_alerts` entry.
- [ ] **Step 5: Commit** — `feat(xtask): dogfood-report collects health, ECS and sshd over ssh`

---

### Task 7: Owner runbook and Phase 1 close-out

**Files:**
- Create: `deploy/dogfood/README.md`
- Modify: `docs/superpowers/specs/2026-12-02-dogfood-server-design.md` (append a "Phase 1 result" section with the Lima evidence from Tasks 2-6: command, exit code, tier)

The README states its reader (the owner), its type (runbook) and what is out of scope (enforce mode). It covers, in order:
1. **Create the server** (owner, Hetzner console): CPX32 or CCX23, Debian 12, a new ed25519 key generated for this box only (`ssh-keygen -t ed25519 -f ~/.ssh/trueroot-dogfood`). Add a Cloud Firewall: inbound TCP 22 and ICMP only.
2. **Install:** `cargo xtask dist --target x86_64-unknown-linux-musl && deploy/dogfood/setup.sh root@<ip>` (a reboot is expected the first time on a la57 CPU).
3. **What `setup.sh` changes on the box:** sshd key-only (`/etc/ssh/sshd_config.d/50-dogfood.conf`), the no5lvl grub drop-in on la57 CPUs, `/usr/local/bin/trueroot{,.prev}`, `/etc/trueroot/config.toml`, the units, unattended-upgrades and the weekly reboot timer.
4. **Weekly report:** `cargo xtask dogfood-report --host root@<ip> > report.json`; Claude turns it into a private page. Rules for issues filed in the public repo: no server IP, attacker IPs or raw command lines; describe the program and rule only.
5. **Point real work at it** (Phase 3): a Nix remote-builder entry on the desktop (`nix.buildMachines` in `<nix-config>`, a separate change in that repo), `ssh root@<ip>` dev shells, agents with a spend-capped API key and a fine-grained GitHub token scoped to `jj-scoll/trueroot`. No cloud credentials and no copy of the desktop key on the box.
6. **Way back in:** Hetzner web console → `systemctl stop trueroot && trueroot watchdog --once`.
7. **Upgrade:** re-run `setup.sh`; exit 1 means it rolled back (Task 3).

- [ ] **Step 1: Write the README and the spec's Phase 1 result section.** Every command in the README must have been run in Tasks 2-6 or in this task.
- [ ] **Step 2: Full check.** `nix develop -c cargo fmt --check && nix develop -c cargo clippy --workspace -- -D warnings && nix develop -c cargo test --workspace && nix develop -c shellcheck deploy/dogfood/*.sh && sh deploy/dogfood/test-postboot.sh`. Expected: all green; paste the output.
- [ ] **Step 3: Stop the Lima VM** (`limactl stop trueroot-dogfood`; deleting it is the owner's call).
- [ ] **Step 4: Commit** — `docs(deploy): dogfood runbook and Phase 1 result`

Phase 2 (owner creates the server, `setup.sh`, one day of audit, first report) and Phase 3 (real work) follow the README and need the owner. Phase 4 (enforce) is outside this plan.
