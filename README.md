# trueroot

**Know when the process reading your SSH keys was started by an AI agent or
an install script.**

[![ci](https://github.com/jj-scoll/trueroot/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jj-scoll/trueroot/actions/workflows/ci.yml)

trueroot is a security agent for Linux. It marks a process when it starts as
an AI coding agent (`claude`, `codex`, `gemini`, `cursor-agent` and others)
or as a package install script (npm, pip, cargo and others). Everything that
process starts carries the mark too. When a marked process touches your
credentials or your startup files, trueroot records it, and can block it.

```mermaid
flowchart LR
  A["npm install"] --> B["postinstall script<br/>marked PKG_INSTALL"]
  B --> C["sh"]
  C --> D["cat ~/.aws/credentials<br/>still PKG_INSTALL"]
  D -.-> E["rule matches the mark:<br/>recorded, or blocked"]
```

*An illustration of the idea, not captured output.*

> [!NOTE]
> Pre-release (`0.1.0-rc.6`). Every shipped rule only records, and nothing is
> blocked until you turn blocking on. Nothing leaves the host by default.
> [What it misses](docs/limitations.md).

## What it looks like

An install script ran `cat ~/.aws/credentials`. trueroot refused the read and
wrote this event. `cat` is not suspicious by name: the rule matched because
an install script started it.

```text
{
  "@timestamp": "2026-12-16T04:58:20.925251009Z",
  "event": { "type": ["denied"], "action": "policy_match", "outcome": "failure", … },
  "process": { "executable": "/usr/bin/cat", … },
  "file": { "path": "/root/.aws/credentials", … },
  "rule": { "id": "cred.aws-sso.install", … },
  "lineage": {
    "tags": ["PKG_INSTALL"],
    "tag_origin": [{ "tag": "PKG_INSTALL", …, "match_kind": "child_tags", "catalogue_id": "lt-npm" }],
    "effective": "denied",
    "reason": "deny by rule cred.aws-sso.install on class cred.aws-sso; mode enforce",
    …
  }
}
```

These fields are from one event line of the Ubuntu 24.04 VM test in CI; `…`
marks what is cut. `lt-npm` is the test's stand-in for npm, and the test
switches this rule to enforce. As shipped, the rule records the read and
lets it through. [docs/usage.md](docs/usage.md#explain-an-event) shows
`trueroot explain` walking the chain of processes behind an event.

## What it catches

- **AI agent sessions.** Everything an agent CLI starts is tagged `AGENT`.
  trueroot can also flag an agent launched with permission-skip flags by a
  parent that has no person at a terminal.
- **Install scripts.** npm, pnpm, yarn, pip, uv, cargo build scripts and gem
  hooks run as `PKG_INSTALL`. A process that detaches from its tree keeps
  its history, so a payload left running in the background is still known.
- **Credentials and startup files.** Reads of `~/.ssh`, `~/.npmrc`, cloud
  credentials and similar files, and writes to shell rc files, systemd
  units, PAM and `ld.so.preload`, are judged by who started the process,
  not only by its name.

It misses things. A renamed agent binary runs untagged, work handed to
another service (`systemd-run`, D-Bus, the Docker socket) loses its tags,
and containers are out of scope. Some rules cover install scripts only: an
agent's read of `~/.aws/credentials` is not recorded, so that the aws CLI
keeps working under an agent. Read
[docs/limitations.md](docs/limitations.md) before you rely on a rule.

**At the defaults, an intruder who logs in over SSH is barely watched.** The
shipped rules cover agents, install scripts, web servers and what those
start. A login shell has none of these tags: trueroot records the programs
it runs and the addresses it connects to, but no shipped rule matches them.
File integrity, antivirus, Sigma rules and the alert feed for a log shipper
are built in but off until you turn them on
([docs/usage.md](docs/usage.md#off-by-default)).

## Will it break my machine?

- **Nothing is blocked unless you turn it on.** All shipped rules record
  only. A policy rule blocks only when four conditions hold at once
  ([docs/policy.md](docs/policy.md)).
- **`enforce_enabled = true` blocks some things at once.** Where blocking
  is supported (tier T2), it also turns on self-protection. That stops
  agents, install scripts and what they start from loading kernel modules
  or tampering with trueroot, even if every rule still only records
  ([what it refuses](docs/limitations.md#self-protection)).
- **If trueroot dies, it lets go.** A watchdog runs every 10 seconds and
  detaches trueroot from the kernel when the daemon is dead.
- **Only one response command acts, and it is off by default.**
  `kill-lineage` is a dry run until the config sets
  `response_enabled = true`. `freeze`, `thaw` and `isolate` are planned:
  today they change nothing, whatever the config says
  ([docs/usage.md](docs/usage.md#response-commands)).
- **Nothing phones home.** It works with no network or backend. Events go
  to local files.
- **Its cost is not measured yet.** The benchmark runs so far are within
  noise and support no claim either way
  ([docs/benchmarks.md](docs/benchmarks.md)).

[docs/failure-table.md](docs/failure-table.md) lists what happens when each
part fails, with the VM test that proves each row. Two rows have no
test yet: quarantining the file of a killed process, and network isolation.

## How it differs

Falco, Tetragon and Tracee already collect events with eBPF, and Tetragon,
owLSM and Bombini already block with BPF-LSM. Applying policy to every
descendant of a process is not new either. Tetragon does it for a binary
path, [ActPlane](https://github.com/eunomia-bpf/ActPlane) for an executable
name or path, [KernelEye](https://github.com/rxhtt/kerneleye) for a process
ID you give it or a command it launches, and
[agent-lock](https://github.com/yeet-src/agent-lock) for a process name.

trueroot also decides the tag from the script a process runs, its arguments
and whether a person is at a terminal, and uses the same tags for agents,
package installs, orphaned processes and web servers. We did not find that
combination in the projects we read, which does not prove that nobody has it
([docs/spec.md](docs/spec.md) §1,
[prior art](docs/research/07-prior-art-reuse.md)).

It is written in Rust, with eBPF programs built on
[aya](https://aya-rs.dev). Tags are set in the kernel at exec time and
rules are enforced through BPF-LSM. One static binary holds the daemon, the
watchdog and the CLI.

## Try it

You need a Linux kernel of 5.13 or later with BTF. Blocking also needs
BPF-LSM active and kernel 5.14 or later; without it trueroot still records
([docs/requirements.md](docs/requirements.md)).

CI tests x86_64 only. There is an ARM64 (aarch64) build too, but it has
never been run in a test. Serverless container platforms such as AWS Fargate
cannot be covered: trueroot has to load programs into the host's kernel, and
they do not allow that.

Download a [pre-release archive](https://github.com/jj-scoll/trueroot/releases),
check it, and install it on a host with systemd:

```sh
name=trueroot-0.1.0-rc.6-x86_64-unknown-linux-musl
url=https://github.com/jj-scoll/trueroot/releases/download/v0.1.0-rc.6
curl -fLO "$url/$name.tar.gz" -fLO "$url/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS &&
  sudo tar -C /root -xzf "$name.tar.gz" &&
  sudo "/root/$name/install.sh"
```

`sudo "/root/$name/uninstall.sh"` removes it and keeps the config and event
data. [docs/usage.md](docs/usage.md) covers the server profile, upgrades and
how to verify where an archive was built.

Or build it from source, which needs [Nix](https://nixos.org):

```sh
nix develop -c cargo xtask dist --target x86_64-unknown-linux-musl

sudo install -m 0755 target/x86_64-unknown-linux-musl/release/trueroot /usr/local/bin/trueroot
sudo install -m 0644 packaging/systemd/trueroot.service \
  packaging/systemd/trueroot.slice \
  packaging/systemd/trueroot-watchdog.service \
  packaging/systemd/trueroot-watchdog.timer /etc/systemd/system/
sudo install -D -m 0644 packaging/systemd/init.scope.d/10-trueroot.conf \
  /etc/systemd/system/init.scope.d/10-trueroot.conf
sudo systemctl daemon-reload
sudo systemctl enable --now trueroot.service trueroot-watchdog.timer
```

Check that it runs, then list what matched a rule:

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
  how to test a rule against recorded events before you enforce it.
- [docs/limitations.md](docs/limitations.md): what trueroot does not catch,
  and why.
- [docs/spec.md](docs/spec.md): the design, the threat model and the
  "can't hang or brick the host" properties.

More in [docs/](docs/): kernel requirements, timing config, the failure
table, benchmarks and the development guide.

## Licence

Userspace crates are MIT ([LICENSE-MIT](LICENSE-MIT)). The eBPF programs in
`crates/trueroot-ebpf` are dual MIT or GPL-2.0-only
([LICENSE-GPL-2.0](crates/trueroot-ebpf/LICENSE-GPL-2.0)). [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES)
has the licence texts of the third-party code compiled into the binary; see also
[NOTICE](NOTICE).
