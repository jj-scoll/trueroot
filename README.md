# trueroot

[![ci](https://github.com/jj-scoll/trueroot/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jj-scoll/trueroot/actions/workflows/ci.yml)

trueroot is a security agent for Linux that remembers where every process
came from. When something reads your SSH keys or writes to your shell startup
files, trueroot knows whether that process descends from an AI coding agent
or a package install script, however many forks and execs lie in between. It
records the access, or blocks it, on that basis.

Status: pre-release (version `0.0.0`). Every shipped rule only records.
Blocking must be switched on deliberately.

## What it looks like

A rule matched when `cat` opened a watched file. `trueroot explain` shows
why:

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
  ...
  7. 79349b71-1480-57904947384  /usr/local/bin/lt-agent  /usr/local/bin/lt-agent -c cat /var/lib/trueroot/canary >/dev/null; exit $?
       +AGENT: exe match, catalogue lt-agent
  8. 79349b71-1481-57906120598  /usr/bin/cat  cat /var/lib/trueroot/canary

Tags
  AGENT
```

Nothing about `cat` is suspicious by name. The rule matched because of step
7: the process that started it was tagged `AGENT` when it was executed, and
`cat` inherited the tag.

This output comes from the Ubuntu 24.04 VM test in CI. `lt-agent` is the
test's stand-in for an agent binary and the file is the test's canary. The
six ancestor lines above the agent are cut.

## What it catches

- **AI agent sessions.** The process tree of an agent CLI (`claude`, `codex`,
  `cursor`, `gemini`, …) is tagged `AGENT`. trueroot can also flag an agent
  launched with permission-skip flags by a parent that has no person at a
  terminal.
- **Install scripts.** npm, pnpm, yarn, pip, uv, cargo build scripts and gem
  lifecycle hooks run as `PKG_INSTALL`. A tagged process that detaches from
  its tree also gets `ORPHAN_OF`, so a backgrounded payload keeps its
  history.
- **Credentials and persistence.** Reads of `~/.ssh`, `~/.aws`, `~/.npmrc` and
  similar files, and writes to shell rc files, systemd units, `.git/hooks`,
  PAM and `ld.so.preload`, are judged by the lineage of the process doing
  them, not by its name.

[docs/limitations.md](docs/limitations.md) lists what it does not catch. For
example, a renamed agent binary runs untagged and containers are out of
scope. Read it before you rely on any rule.

## How it differs

Open eBPF collection and BPF-LSM blocking already exist (Falco, Tetragon,
Tracee, owLSM, Bombini). The research behind trueroot found no tool that keys
policy on inherited process lineage. Existing rule engines see the process
itself, its parent and at most the grandparent's PID
([docs/spec.md](docs/spec.md) §1,
[docs/research/SYNTHESIS.md](docs/research/SYNTHESIS.md) §2).

## How it works

trueroot is written in Rust, with eBPF programs built on
[aya](https://aya-rs.dev). It tags process trees in the kernel at exec time.
The tags are `AGENT`, `PKG_INSTALL`, `AGENT_UNSAFE_LAUNCH`, `ORPHAN_OF`,
`PKG_MANAGER`, `WEB_RUNTIME` and `WEB_SPAWN`, and they follow every fork and
exec, including setuid exec. Policy is keyed on those tags and enforced
through BPF-LSM. Events are written as ECS JSON lines. One static binary,
`trueroot`, holds the daemon, the watchdog and the CLI.

## Safe by default

- Every rule in the shipped policy is in audit mode: it records and never
  denies. A rule denies only when the kernel supports it, the config sets
  `enforce_enabled = true`, the rule itself says `mode = "enforce"` and the
  boot assessment has not fallen back to observe-only
  ([docs/policy.md](docs/policy.md)).
- The host fails open. Every 10 seconds a watchdog unpins trueroot's BPF
  links if the daemon is dead and its heartbeat stale.
- The response commands (`kill-lineage`, `freeze`, `isolate`) are dry runs
  until the config sets `response_enabled = true`.
- [docs/failure-table.md](docs/failure-table.md) says what happens when each
  part of trueroot fails, with the VM test that proves each row.

## Try it

You need Linux on x86_64 or aarch64, a kernel of 5.8 or later with BTF, and
[Nix](https://nixos.org) for the build. Blocking also needs BPF-LSM active
and kernel 5.14 or later; without it trueroot still records
([docs/requirements.md](docs/requirements.md)).

Build a static binary:

```sh
nix develop -c cargo xtask dist --target x86_64-unknown-linux-musl
```

Install it with its systemd units and start it:

```sh
sudo install -m 0755 target/x86_64-unknown-linux-musl/release/trueroot /usr/local/bin/trueroot
sudo install -m 0644 packaging/systemd/trueroot.service \
  packaging/systemd/trueroot-watchdog.service \
  packaging/systemd/trueroot-watchdog.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now trueroot.service trueroot-watchdog.timer
```

Check that it runs, then look at what matched a rule:

```sh
sudo trueroot status
sudo sh -c 'cat /var/log/trueroot/ecs/events-*.jsonl' \
  | jq -c 'select(.rule) | {id: .event.id, action: .event.action, rule: .rule.id, tags: .lineage.tags}'
```

Pass any `id` from that list to `sudo trueroot explain`. No config file is
needed. On NixOS, use the flake's module instead
([docs/usage.md](docs/usage.md)).

## Documentation

- [docs/usage.md](docs/usage.md): installing, every command, where events
  land and the config file.
- [docs/policy.md](docs/policy.md): the shipped policy, how to change it and
  how to replay recorded events against a rule before you enforce it.
- [docs/requirements.md](docs/requirements.md): kernel requirements, coverage
  tiers and the distributions CI tests.
- [docs/limitations.md](docs/limitations.md): what trueroot does not catch,
  and why.
- [docs/development.md](docs/development.md): the CI gates and how to run
  the VM tests.
- [docs/spec.md](docs/spec.md): the design. Goals, threat model, the
  "can't hang or brick the host" properties, architecture and tiers.
- [docs/config.md](docs/config.md): the timing keys of
  `/etc/trueroot/config.toml`, with units, defaults and clamps.
- [docs/failure-table.md](docs/failure-table.md): what happens when each part
  of trueroot fails (crash, OOM, ring-buffer overflow, verifier rejection and
  more).
- [docs/benchmarks.md](docs/benchmarks.md): measured overhead. Any
  performance claim must point at a row there.

## Licence

Userspace crates are MIT ([LICENSE-MIT](LICENSE-MIT)). The eBPF programs in
`crates/trueroot-ebpf` are dual MIT or GPL-2.0-only
([LICENSE-GPL-2.0](LICENSE-GPL-2.0)), and the compiled object carries the
licence string `Dual MIT/GPL`. [NOTICE](NOTICE) lists third-party code
compiled into the binary.
