# Dogfood box: runbook

Reader: the owner running trueroot on the dogfood box. Type: runbook.
Out of scope: switching any rule to enforce (an owner decision after a
week of audit), honeypots, public dashboards. Design:
`docs/superpowers/specs/2026-12-02-dogfood-server-design.md`.

Everything here was proven first on the Lima debian12 VM
(`vm/lima/debian12.yaml`); the spec's "Phase 1 result" section has the
evidence.

## 1. Create the server (owner, Hetzner console)

- Debian 12, at least 4 vCPU / 8 GB (CPX32 or CCX23). Check the price
  against the credit before creating it.
- A key made for this box only, never the desktop's own key:
  `ssh-keygen -t ed25519 -f ~/.ssh/trueroot-dogfood`. Add its `.pub`
  when creating the server.
- A Cloud Firewall with inbound TCP 22 and ICMP only, attached to the
  server.

## 2. Install

```sh
nix develop -c cargo xtask dist --target x86_64-unknown-linux-musl
deploy/dogfood/setup.sh -F ~/.ssh/trueroot-dogfood.config trueroot-dogfood
```

`trueroot-dogfood` is the box's `Host` entry in that ssh config. Without
a separate config, `setup.sh root@<ip>`. The other sections write
`ssh root@<ip>`; with the config, that is
`ssh -F ~/.ssh/trueroot-dogfood.config trueroot-dogfood`.
Before the first run, `ssh` to the box once by hand (`... true`) to
accept its host key: `setup.sh` uses `BatchMode`, which refuses an
unknown key.
On a CPU with `la57` the first run adds `no5lvl` to the kernel command
line and reboots, then carries on (up to 5 minutes). Debian 12's kernel
6.1 then logs `Unknown kernel command line parameters "no5lvl"`; this is
harmless: its decompressor honours `no5lvl`, `la57` is cleared from
`/proc/cpuinfo`, and the launch guard runs at tier T2.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | `trueroot status` exited 0, then stayed 0 for 15 s with no restart |
| 1 | Failed; the last `setup:` line says how: rolled back and healthy, nothing to roll back to, `sshd -t` rejected the drop-in, `no5lvl` missing after the reboot, or stopped part-way (re-run it) |
| 2 | Refused before changing anything: no binary, cannot ssh in, not Debian 12 |
| 3 | The rolled-back binary is not healthy either: section 6 |
| 64 | Usage |

At 1 and 3, look at the `policy:` line of `trueroot status` first. It also
exits 1 for a rejected policy, which fails this check for the old and the new
binary alike; then repair the policy file instead of going to section 6.

What it changes on the box:

- sshd is key-only: `/etc/ssh/sshd_config.d/01-trueroot-dogfood.conf`
  (checked with `sshd -t` before the reload).
- On la57 CPUs, `/etc/default/grub.d/99-no5lvl.cfg`.
- `/usr/local/bin/trueroot`, and `trueroot.prev` after an upgrade;
  `/var/lib/trueroot-dogfood/upgrade-pending` while an upgrade is
  unverified (section 3).
- `/etc/trueroot/config.toml` (`deploy/dogfood/config.toml`: every rule
  in audit, FIM and AV on in audit, 14 days of ECS events).
- The units `trueroot.service`, `trueroot-watchdog.{service,timer}`
  (from `packaging/systemd/`), `trueroot-postboot.service`,
  `trueroot-weekly-reboot.{service,timer}`.
- `unattended-upgrades` with `/etc/apt/apt.conf.d/52trueroot-dogfood`:
  daily security upgrades, no reboot of their own. The weekly timer
  reboots on Sunday at 04:00 UTC, and only if `/run/reboot-required`
  exists.

## 3. Upgrade

Build, then run `setup.sh` again. If the new binary is not healthy within
60 s, or restarts or fails `status` in the 15 s after, it restores
`trueroot.prev`, restarts it, and exits 1 (the upgrade failed even though
the box is healthy again). Exit 3 means the previous binary is not
healthy either: use the way back in (section 6).

Until an upgrade passes that check or is rolled back, the box keeps
`/var/lib/trueroot-dogfood/upgrade-pending`. If a run stops part-way
(ssh drops, a step fails), re-run `setup.sh` with the same binary: it
finishes the upgrade or rolls back to the `trueroot.prev` it kept. With
no upgrade pending, a failed check does not roll back a binary that
already passed.

## 4. Weekly report

```sh
nix develop -c cargo xtask dogfood-report --host trueroot-dogfood \
  --ssh-config ~/.ssh/trueroot-dogfood.config --since 7d > report.json
```

Without the ssh config, `--host root@<ip>`.

This prints one JSON object, which is then published as a private page:

- `trueroot`: events in the window, alerts and FIM findings by action
  and rule with audit and denied counted apart, top executables, alert
  lineages and destinations, FIM findings, AV detections.
- `health`: status exit, tier, restarts, memory peak, errors from the
  journal.
- `postboot`: one record per boot, plus one per `setup.sh` run (tier,
  `no5lvl`, `la57_paging`, `cpu_va_bits`, `ok`). `la57_paging` is the
  kernel's paging mode, so with `no5lvl` it is false even on a CPU with
  57 virtual address bits (`cpu_va_bits`). Older records have `la57_cpu`
  instead, which measured the same as `la57_paging`.
- `sshd`: failed logins and their sources. These are sshd's records,
  not trueroot's; trueroot has no inbound hooks.
- `decoys`: per decoy file (section 7), `planted` (mtime), `read_at`
  (atime, when it is after mtime) and `exec_hits` (exec events whose
  arguments name the path: time, executable, uid, tags and chain, never
  the command line).

Only `denied` counts as blocked. While everything is in audit it stays 0.

Issues filed in the public repo from a report describe the program and
the rule only. Leave out the server's IP, attacker IPs and raw command
lines.

## 5. Point real work at it

- A Nix remote-builder entry for the box in the desktop's NixOS config
  (`nix.buildMachines`). That change lives in that config's own repo.
- Dev shells and builds over `ssh root@<ip>`.
- AI coding agents, with a spend-capped API key and a fine-grained GitHub
  token scoped to `jj-scoll/trueroot` only. No cloud or account
  credentials, and no copy of the desktop's SSH key, go on the box.

## 6. Way back in

A server created with only an ssh key has no root password, so the web
console cannot log in. While ssh still works, set one (`passwd`); sshd
stays key-only, so this does not open password login over ssh. Without
it, boot Hetzner's rescue system from the console and fix the disk from
there.

If trueroot ever locks you out, open the Hetzner web console and run:

```sh
systemctl stop trueroot && trueroot watchdog --once
```

A stopped daemon's hooks are also unpinned by the watchdog timer on its
own, about 40 s after the daemon stops: the 30 s heartbeat timeout plus
one 10 s timer tick.

## 7. Decoy credentials

The cred.* classes guard files this box does not have, so they stay
idle. Decoys fill them. The list of paths is `deploy/dogfood/decoys.txt`,
the one place that names them; `dogfood-report` reads it.

The shipped policy records an open of a decoy (`policy_match`, rule
`cred.<class>.install`, `.agent` or `.web`) only when the opener has a
lineage tag. An ssh login, a cron job or a shell started from either is
untagged and makes no alert from the shipped policy. An `untagged_paths` rule
(issue #83) records those opens too, in audit, for the files it lists;
the shipped policy has none (owner decision 6), so this box's active
policy adds them (below). The report also keeps two witnesses, which
cover a decoy that was replaced, renamed or linked (the rule sees
`file_open` of the planted inode only) and a box without BPF-LSM or
fentry:

- **atime.** `/` is mounted `relatime`, so the first read after planting
  or re-arming moves atime past mtime. Any opener, first read only, no
  pid; `touch -a` hides it.
- **exec arguments.** An exec whose arguments name the path, such as
  `cat /root/.aws/credentials`. A script, `python -c` or a relative path
  is missed.

| Path | Class it fills |
|---|---|
| `/root/.aws/credentials`, `/root/.aws/config` | cred.aws-sso |
| `/root/.gemini/oauth_creds.json`, `/root/.codex/auth.json` | cred.agent-tokens |
| `/root/.password-store/hetzner/robot.gpg`, `/root/.password-store/.gpg-id` | cred.gpg |
| `/root/.mozilla/firefox/k3x9q2lm.default-release/logins.json` | cred.browser |
| `/root/.ssh/backup_ed25519` | cred.ssh |

The agent-token decoys assume no AI agent runs on this box as root; an
agent that logs in writes its own file over the decoy.

Contents are generated on the box and never copied anywhere: random
bytes with no issuer prefix and no private-key armor, except the AWS
file, which holds AWS's documented example pair (never valid). Nothing
named `~/.ssh/id_*`: FIM hashes those, which would move atime.

Plant (idempotent; it rewrites the contents):

```sh
ssh root@<ip> 'bash -s' <<'EOF'
set -eu
umask 077
r() { head -c "$1" /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '='; }
FF=/root/.mozilla/firefox/k3x9q2lm.default-release
mkdir -p /root/.aws /root/.gemini /root/.codex /root/.password-store/hetzner "$FF"
printf '[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n' > /root/.aws/credentials
printf '[default]\nregion = eu-central-1\noutput = json\n' > /root/.aws/config
printf '{"access_token":"%s","refresh_token":"%s","scope":"https://www.googleapis.com/auth/cloud-platform","token_type":"Bearer","expiry_date":1765400000000}\n' "$(r 120)" "$(r 75)" > /root/.gemini/oauth_creds.json
printf '{"OPENAI_API_KEY":null,"tokens":{"id_token":"%s","access_token":"%s","refresh_token":"%s","account_id":"%s"},"last_refresh":"2026-12-01T09:14:22.000000Z"}\n' "$(r 600)" "$(r 900)" "$(r 48)" "$(cat /proc/sys/kernel/random/uuid)" > /root/.codex/auth.json
head -c 384 /dev/urandom > /root/.password-store/hetzner/robot.gpg
echo ops@example.invalid > /root/.password-store/.gpg-id
printf '{"nextId":2,"logins":[{"id":1,"hostname":"https://robot.hetzner.example.invalid","httpRealm":null,"formSubmitURL":"","usernameField":"user","passwordField":"pass","encryptedUsername":"%s","encryptedPassword":"%s","guid":"{%s}","encType":1,"timesUsed":3}],"version":3}\n' "$(r 48)" "$(r 64)" "$(cat /proc/sys/kernel/random/uuid)" > "$FF/logins.json"
head -c 315 /dev/urandom | base64 -w70 > /root/.ssh/backup_ed25519
chmod 0600 /root/.ssh/backup_ed25519
EOF
ssh root@<ip> 'systemctl restart trueroot'
```

The policy is compiled at daemon start, so the restart is needed. Use
`systemctl restart`, not `trueroot policy apply`, which would pin the
box to a copy of the policy across upgrades. Afterwards the daemon
journal must no longer say `cred.aws-sso`, `cred.agent-tokens`,
`cred.gpg` or `cred.browser` "resolves to 0 inodes".

Untagged reads (issue #83). Append one rule per class to a copy of the
shipped policy, listing that class's decoys from the table above, for
example:

```toml
[[rule]]
id = "decoy.cred.aws-sso"
object_class = "cred.aws-sso"
untagged_paths = ["/root/.aws/credentials", "/root/.aws/config"]
action = "deny"
mode = "audit"
```

and likewise `decoy.cred.agent-tokens`, `decoy.cred.gpg`,
`decoy.cred.browser` and `decoy.cred.ssh`. A rule takes explicit
absolute files only, audit only, and each file must be one its class
covers (`trueroot policy check` says which is not). Load it with
`trueroot policy apply <file>`; unlike the restart above, this pins the
box to that copy across upgrades, so rebuild it from the new shipped
policy after each upgrade. `status.json` `policy.untagged_entries` must
then be 8; fewer means a decoy is missing or was replaced (re-plant, then
apply again). trueroot's own executable is excepted, so its scans of
`/root` make no record; backups, AIDE or ClamAV running as root will.

Do not `cat` or `grep` a decoy to check it: that is a read, and moves
atime. If you did, re-arm the atime witness (this also moves mtime,
which is `planted` in the report):

```sh
ssh root@<ip> 'FF=/root/.mozilla/firefox/k3x9q2lm.default-release; touch /root/.aws/credentials /root/.aws/config /root/.gemini/oauth_creds.json /root/.codex/auth.json /root/.password-store/hetzner/robot.gpg /root/.password-store/.gpg-id "$FF/logins.json" /root/.ssh/backup_ed25519'
```

The `chmod` and `touch` above name decoys in their arguments, so they
appear in the next report as `exec_hits` from your own login.

Remove:

```sh
ssh root@<ip> 'FF=/root/.mozilla/firefox/k3x9q2lm.default-release; rm -f /root/.aws/credentials /root/.aws/config /root/.gemini/oauth_creds.json /root/.codex/auth.json /root/.password-store/hetzner/robot.gpg /root/.password-store/.gpg-id "$FF/logins.json" /root/.ssh/backup_ed25519 && rmdir /root/.aws /root/.gemini /root/.codex /root/.password-store/hetzner /root/.password-store "$FF" /root/.mozilla/firefox /root/.mozilla && systemctl restart trueroot'
```

When you change the list, change `decoys.txt` and these commands
together; a test checks that this section names every path in the list.
