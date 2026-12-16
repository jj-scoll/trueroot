# trueroot

trueroot is a lineage-aware endpoint detection and response (EDR) agent for
Linux, written in Rust with eBPF programs built on [aya](https://aya-rs.dev).
It tags process trees in the kernel at exec time. The tags are `AGENT`,
`PKG_INSTALL`, `AGENT_UNSAFE_LAUNCH`, `ORPHAN_OF`, `PKG_MANAGER`,
`WEB_RUNTIME` and `WEB_SPAWN`, and they follow every fork and exec, including
setuid exec. Policy is keyed on those tags and enforced through BPF-LSM.
Every shipped rule is in audit mode, and enforcement must be switched on
deliberately. Events are written as ECS JSON lines.

Status: pre-release (workspace version `0.0.0`). One static binary,
`trueroot`, holds the daemon, the watchdog and the CLI.

## Why lineage

Open eBPF collection and BPF-LSM blocking already exist (Falco, Tetragon,
Tracee, owLSM, Bombini). The research behind trueroot found no tool that keys
policy on inherited process lineage. Existing rule engines see the process
itself, its parent and at most the grandparent's PID
([docs/spec.md](docs/spec.md) §1).

That gap matters on developer machines and machines running AI agents:

- **Agent sessions.** The process tree of an agent CLI (`claude`, `codex`,
  `cursor`, `gemini`, …) is tagged `AGENT`. trueroot can then flag an agent
  launched with permission-skip flags by a parent that has no person at a
  terminal: the launch guard.
- **Install scripts.** npm, pnpm, yarn, pip, uv, cargo build scripts and gem
  lifecycle hooks run as `PKG_INSTALL`. A tagged process that detaches from
  its tree (is reparented) also gets `ORPHAN_OF`, so a backgrounded payload
  keeps its history.
- **Credentials and persistence.** Reads of `~/.ssh`, `~/.aws`, `~/.npmrc` and
  similar files, and writes to shell rc files, systemd units, `.git/hooks`,
  PAM and `ld.so.preload`, are judged by the lineage of the process doing
  them, not by its name.

See [docs/research/SYNTHESIS.md](docs/research/SYNTHESIS.md) §2, gaps A and B.

## Coverage tiers and kernel requirements

At start the daemon probes the kernel and picks a tier. It reports the tier
in `trueroot status` and in periodic `coverage` events. The rules are applied
in this order (`crates/trueroot/src/probe.rs`):

| Tier | Condition | What you get |
|---|---|---|
| `Tx` | No BTF at `/sys/kernel/btf/vmlinux`, kernel below 5.8, or missing privilege (`CAP_SYS_ADMIN`, or `CAP_BPF` with `CAP_PERFMON`) | Prevention unavailable |
| `T0` | Kernel built without BPF-LSM, or `lockdown=confidentiality`, or no cgroup2 at `/sys/fs/cgroup` | Degraded: observation only |
| `T1` | BPF-LSM built in but not in the active LSM list, or active on a kernel below 5.14 | Degraded: rules are audited, not enforced |
| `T2` | `bpf` in `/sys/kernel/security/lsm` and kernel 5.14 or later | Enforcement available |

Below T2 an enforce rule is recorded as "audited only" with the reason
(`crates/trueroot/src/coverage.rs`). If BPF-LSM is built in but inactive, add
`bpf` to the `lsm=` kernel parameter and reboot. On Ubuntu with GRUB,
trueroot can write that change for you:

```sh
sudo trueroot enable-bpf-lsm           # dry run: prints what it would change
sudo trueroot enable-bpf-lsm --apply   # writes /etc/default/grub.d/99-trueroot-lsm.cfg, runs update-grub
```

On other bootloaders it refuses and prints the parameter to add by hand.

### Tested distributions

CI runs the VM test suite on these legs (`.github/workflows/ci.yml`,
`xtask/src/vmtest.rs`):

| Leg | Notes | Runs on |
|---|---|---|
| `ubuntu2404` | BPF-LSM switched on with `trueroot enable-bpf-lsm --apply` and one reboot | every PR, push to main, nightly |
| `debian12` | Kernel 6.1 | push to main, nightly |
| `alma9` | RHEL 9 family | push to main, nightly |
| `fedora` | | nightly |
| `ubuntu2404-nolsm` | Same image with BPF-LSM left off: the T1 leg | nightly |
| `nixos` | NixOS VM test through `nix flake check`, two shards | nightly |

Builds target x86_64 and aarch64 (musl); the VM legs run x86_64.

## Quick start

### Build

The dev shell from `flake.nix` provides the Rust toolchains, `bpf-linker`,
`cargo-zigbuild` and `zig`:

```sh
nix develop -c cargo xtask dist --target x86_64-unknown-linux-musl
```

This writes a static binary to
`target/x86_64-unknown-linux-musl/release/trueroot`. Without `--target` it
builds both targets.

### Install and run (systemd)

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

### Commands

Every subcommand of `trueroot --help`. Run `trueroot <command> --help` for
options and exit codes.

| Command | What it does |
|---|---|
| `daemon` | Run the agent in the foreground (systemd runs this) |
| `watchdog` | Unpin trueroot's links if the daemon is dead and its heartbeat stale |
| `status` | Show the running daemon's tier and counters |
| `coverage` | Show the latest coverage report from the event store |
| `explain` | Explain one event: its rule, lineage chain and tags |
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

### Where events land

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
the feed drops. See [docs/limitations.md](docs/limitations.md#ecs-feed).

### Configuration

The daemon reads `/etc/trueroot/config.toml` (override with
`trueroot daemon --config <path>`). Every key is optional and unknown keys
are ignored. The key defaults are in `crates/trueroot/src/config.rs`.
[docs/config.md](docs/config.md) covers the timing keys, their units and
their clamps.

## Policy

The shipped policy is `crates/trueroot/assets/policy.toml`. It is compiled
into the binary and loaded when `/var/lib/trueroot/policy/active.toml` does
not exist. It defines object classes (credential files, persistence paths,
web-app paths) and rules that pair a class with lineage tags. Every rule in
it is `mode = "audit"`: it records, it never denies.

One credential class and one of its rules:

```toml
[[object_class]]
id = "cred.ssh"
hooks = ["file_open", "inode_rename", "inode_link"]
paths = ["~/.ssh/"]
exclude = ["*.pub", "known_hosts*", "config*", "authorized_keys"]

[[rule]]
id = "cred.ssh.install"
object_class = "cred.ssh"
tags = ["PKG_INSTALL", "ORPHAN_OF"]
action = "deny"
mode = "audit"
except_openers = ["ssh", "ssh-keygen", "ssh-add", "ssh-agent", "scp", "sftp"]
```

To change policy, edit a copy, then check and load it:

```sh
trueroot policy check my-policy.toml        # parse, check and compile; loads nothing
sudo trueroot policy apply my-policy.toml   # the running daemon swaps it in atomically
```

Before a rule goes from audit to enforce, replay the record against it:

```sh
sudo trueroot plan --since 7d                         # the policy in force, every deny rule as enforce
sudo trueroot plan --since 7d --policy my-policy.toml # a candidate, as written
```

`plan` reads the event store and changes nothing. It lists, per rule, the
recorded operations the policy would have denied, grouped by executable,
file, tags and hook, with one event id each for `trueroot explain`. It
exits 1 and says where when the record cannot speak for the whole window
(the daemon was not running, records were dropped or a loss counter rose,
a coverage report carries tamper or a failed hook, a rule of the policy
was not being recorded then, an excepted program was replaced or removed
since). Only matches are recorded, so a rule with tags or exceptions the
recording policy did not have is reported as not recorded. So is every rule
once any class or `[web] roots` differs from the recording policy, because
any class can take a file from another one: `plan` confirms a change of
mode, not a change of what is guarded. A store written before this command
existed reads as incomplete: see `docs/limitations.md`, "Plan (replay)".

A rule denies only when all of these hold:

1. The host is at tier T2.
2. The config sets `enforce_enabled = true` (default `false`).
3. The rule says `mode = "enforce"`.
4. Boot assessment has not latched to observe-only. That latch trips after
   3 boots in a row that never confirmed healthy. `trueroot enforce rearm`
   clears it.

The shipped `AGENT` rules are meant to stay audit-only. A day of audit on a
real desktop found 65 legitimate lineage, class and opener combinations.
The `PKG_INSTALL` and `ORPHAN_OF` rules are the enforce-ready part of the
policy. The web-runtime rules ship audit-only and are not yet meant to be
switched to enforce ([docs/limitations.md](docs/limitations.md)).

## Development

Run everything inside the dev shell. CI's `check` job runs these five gates
on every PR, next to `cargo deny check licenses sources` and shellcheck:

```sh
nix develop -c cargo fmt --check
nix develop -c cargo clippy --workspace -- -D warnings
nix develop -c cargo test --workspace
nix develop -c cargo xtask failure-table-check
nix develop -c cargo xtask sigma-boundary-check
```

The kernel-facing behaviour is tested in VMs. The Lima legs need `limactl`,
which the dev shell provides:

```sh
nix develop -c cargo xtask vmtest --distro ubuntu2404 --scenario all
nix develop -c cargo xtask vmtest --distro all --changed   # only scenarios the diff can affect
nix flake check -L                                         # the NixOS VM test
```

Run `cargo xtask` with no arguments for the full usage, including `bench`.

## Documentation

- [docs/spec.md](docs/spec.md): the design. Goals, threat model, the
  "can't hang or brick the host" properties, architecture and tiers.
- [docs/limitations.md](docs/limitations.md): what trueroot does not catch,
  and why. For example: a renamed agent binary runs untagged, containers
  are out of scope, and DNS over HTTPS, TLS or TCP is never learned. Read it
  before you rely on any rule.
- [docs/config.md](docs/config.md): the timing keys of
  `/etc/trueroot/config.toml`, with units, defaults and clamps.
- [docs/failure-table.md](docs/failure-table.md): what happens when each part
  of trueroot fails (crash, OOM, ring-buffer overflow, verifier rejection and
  more), with the VM test that proves each row.
- [docs/benchmarks.md](docs/benchmarks.md): measured overhead. Any
  performance claim must point at a row there.

## Licence

Userspace crates are MIT ([LICENSE-MIT](LICENSE-MIT)). The eBPF programs in
`crates/trueroot-ebpf` are dual MIT or GPL-2.0-only
([LICENSE-GPL-2.0](LICENSE-GPL-2.0)), and the compiled object carries the
licence string `Dual MIT/GPL`. [NOTICE](NOTICE) lists third-party code
compiled into the binary.
