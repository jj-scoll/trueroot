# Install and use

How to build trueroot from source, install it on a host and run its
commands. Check [requirements.md](requirements.md) first for what your
kernel supports.

## Build

The dev shell from `flake.nix` provides the Rust toolchains, `bpf-linker`,
`cargo-zigbuild` and `zig`:

```sh
nix develop -c cargo xtask dist --target x86_64-unknown-linux-musl
```

This writes a static binary to
`target/x86_64-unknown-linux-musl/release/trueroot`. Without `--target` it
builds both targets.

## Install and run (systemd)

The units in `packaging/systemd/` expect the binary at
`/usr/local/bin/trueroot`. The daemon unit must sit at exactly
`/etc/systemd/system/trueroot.service`, because self-protection expects it
there.

```sh
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/trueroot /usr/local/bin/trueroot
sudo install -m 0644 packaging/systemd/trueroot.service \
  packaging/systemd/trueroot-watchdog.service \
  packaging/systemd/trueroot-watchdog.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now trueroot.service trueroot-watchdog.timer
```

Every 10 seconds the watchdog unpins trueroot's BPF links if the daemon is
dead and its heartbeat stale, so the host fails open. No file under
`/etc/trueroot` is required: without one the daemon uses its built-in
config, tag catalogue and policy.

On NixOS, use the flake's module:

```nix
imports = [ trueroot.nixosModules.default ];
services.trueroot.enable = true;
```

It writes `services.trueroot.settings` to `/etc/trueroot/config.toml`.

## Commands

Every subcommand of `trueroot --help`. Run `trueroot <command> --help` for
options and exit codes.

| Command | What it does |
|---|---|
| `daemon` | Run the agent in the foreground (systemd runs this) |
| `watchdog` | Unpin trueroot's links if the daemon is dead and its heartbeat stale |
| `status` | Show the running daemon's tier and counters |
| `coverage` | Show the latest coverage report from the event store |
| `explain` | Explain one event: its rule, lineage chain and tags |
| `bundle` | Collect a support and triage bundle, also when the daemon is dead |
| `plan` | Replay recorded policy matches against a policy and list what it would have denied |
| `policy` | Validate (`check`) or load (`apply`) a policy file |
| `enforce` | Boot assessment of enforcement; `rearm` clears the observe-only latch |
| `enable-bpf-lsm` | Add `bpf` to the kernel's LSM list (Ubuntu GRUB only; dry run unless `--apply`) |
| `sigma` | Check a directory of Sigma rules |
| `sigs` | List, import or remove antivirus (YARA) rule files |
| `quarantine` | List, add, restore or purge quarantined files |
| `fim` | File integrity: findings, the watch set and the baseline |
| `kill-lineage` | Kill every process of an agent session |
| `freeze` / `thaw` | Freeze, or thaw, every process of an agent session |
| `isolate` | Isolate the host from the network, renew the isolation or release it |

The response commands (`kill-lineage`, `freeze`, `isolate`) are dry runs
until the config sets `response_enabled = true`. `sudo trueroot status` exits
0 when the daemon is alive at T2, 1 below T2 or with a stale heartbeat, and 3
when it is not running.

## Explain an event

`trueroot explain <event-id>` prints the rule an event matched and the chain
of processes behind it, from the root down to the process itself. This is
the unedited output for one event in the Ubuntu 24.04 VM test in CI.
`lt-agent` is the test's stand-in for an agent binary and the file is the
test's canary. Step 7 is where the `AGENT` tag was set; `cat` in step 8
inherited it.

```console
$ sudo trueroot explain 01a27d36-8e03-7309-b23a-2c5acc3a9518
Event
  id:       01a27d36-8e03-7309-b23a-2c5acc3a9518
  time:     2026-12-16T04:57:37.027725384Z
  action:   policy_match
  outcome:  success

Rule
  id:       audit.canary
  name:     audit.canary
  class:    trueroot-canary
  mode:     audit (effective: audit)
  reason:   audit by rule audit.canary on class trueroot-canary; mode audit
  hook:     file_open
  file:     /var/lib/trueroot/canary
  directory: /var/lib/trueroot

Lineage chain (root to self)
  1. 79349b71-1-130000000  (process not in store)
  2. 79349b71-1110-16660000000  (process not in store)
  3. 79349b71-1111-16670000000  (process not in store)
  4. 79349b71-1203-16910000000  (process not in store)
  5. 79349b71-1208-17000000000  (process not in store)
  6. 79349b71-1212-17020000000  (process not in store)
  7. 79349b71-1480-57904947384  /usr/local/bin/lt-agent  /usr/local/bin/lt-agent -c cat /var/lib/trueroot/canary >/dev/null; exit $?
       +AGENT: exe match, catalogue lt-agent
  8. 79349b71-1481-57906120598  /usr/bin/cat  cat /var/lib/trueroot/canary

Tags
  AGENT
```

## Collect a support bundle

For a bug report, or a first look at a suspicious host:

```sh
sudo trueroot bundle --since 4h
```

This creates `trueroot-bundle-<UTC time>.tar.gz` in the current directory
(`--output` names another file), readable by root only. It sends nothing and
works when the daemon is dead or hung. The archive holds the daemon's status
and latest coverage report, probe results, the effective config, which policy
is loaded, trueroot's programs and pins, processes with their lineage tags,
listening and established sockets with their owners, enabled units and timers,
and the journal lines and alerts of the window (`--since`, default 24h).
`manifest.json` gives each section's status: `ok`, `incomplete` (cut to its
size limit, or a note says what could not be read), `failed` or `timeout`. The
exit code is 0 when all are `ok` and 1 otherwise. Two things are shortened in
place and do not count as incomplete: a command line over 2 KiB ends in
`[cut]`, and a socket lists 16 owners and the number of others.

**Look through a bundle before you share it.** The environment of a process is
never read, but variables set on a command line are part of it. Passwords,
tokens and keys are masked where they look like one, but that is pattern
matching and can miss a secret. Host paths, user
ids, addresses and command lines are in there as they are.

Run it from an ordinary root shell. From an agent's session, self-protection
reports the reads of the daemon's `/proc` entries, and refuses them when it
enforces. Sockets are those of the host's network namespace, not of
containers.

## Where events land

| What | Default path | Retention |
|---|---|---|
| ECS JSON lines | `/var/log/trueroot/ecs/events-YYYY-MM-DD.N.jsonl` | 3 days, 512 MiB cap, 64 MiB chunks |
| SQLite event store | `/var/lib/trueroot/store/events-YYYY-MM-DD.db` | 30 days |
| Daemon status | `/run/trueroot/status.json` | rewritten every heartbeat |

Each line in the ECS feed is one event. Process events carry `lineage.tags`,
and policy matches carry `rule.id`:

```sh
sudo sh -c 'cat /var/log/trueroot/ecs/events-*.jsonl' \
  | jq -c 'select(.rule) | {id: .event.id, action: .event.action, rule: .rule.id, tags: .lineage.tags}'
```

The ECS feed is rate-limited and lossy by design. The SQLite store keeps what
the feed drops. See [docs/limitations.md](limitations.md#ecs-feed).

## Configuration

The daemon reads `/etc/trueroot/config.toml` (override with
`trueroot daemon --config <path>`). Every key is optional and unknown keys
are ignored. The key defaults are in `crates/trueroot/src/config.rs`.
[docs/config.md](config.md) covers the timing keys, their units and
their clamps.
