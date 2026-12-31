# Kernel requirements and coverage tiers

What trueroot needs from the kernel, and what it can do on kernels that
lack some of it.

At start the daemon probes the kernel and picks a tier. It reports the tier
in `trueroot status` and in periodic `coverage` events. The rules are applied
in this order (`crates/trueroot/src/probe.rs`):

| Tier | Condition | What you get |
|---|---|---|
| `Tx` | No BTF at `/sys/kernel/btf/vmlinux`, kernel below 5.13, `lockdown=confidentiality`, missing privilege (`CAP_SYS_ADMIN`, or `CAP_BPF` with `CAP_PERFMON`), a kernel without the fix for CVE-2026-72110 (below), or a failed fentry test attach (below) | Prevention unavailable |
| `T0` | Kernel built without BPF-LSM, or no cgroup2 at `/sys/fs/cgroup` | Degraded: observation only |
| `T1` | BPF-LSM built in but not in the active LSM list, or active on a kernel below 5.14, or a failed LSM test attach (below) | Degraded: rules are audited, not enforced |
| `T2` | `bpf` in `/sys/kernel/security/lsm` and kernel 5.14 or later | Enforcement available |

Below T2 an enforce rule is recorded as "audited only" with the reason
(`crates/trueroot/src/coverage.rs`). If BPF-LSM is built in but inactive, add
`bpf` to the `lsm=` kernel parameter and reboot. On Ubuntu with GRUB,
trueroot can write that change for you:

```sh
sudo trueroot enable-bpf-lsm           # dry run: prints what it would change
sudo trueroot enable-bpf-lsm --apply   # writes /etc/default/grub.d/99-trueroot-lsm.cfg, runs update-grub
```

On other bootloaders it refuses and prints the parameter to add by hand. It
also refuses when an `lsm=` is set somewhere else already (GRUB's settings, a
boot entry, the running kernel's command line), or when it cannot tell: the
kernel uses only the last `lsm=`, so a second one could switch off a module
that the first one names.

At T2 on an upstream kernel before 6.1.54 `trueroot status` adds a reason:
those kernels can skip an LSM program that is preempted, so a deny can silently
not happen ([limitations](limitations.md)). It is not shown where the kernel's
strings do not carry the upstream version, as on Ubuntu, RHEL and SUSE.

### Test attach

Before it announces a tier the daemon attaches a minimal program of each kind
the tier depends on, and detaches it at once: fentry at every tier, and an
LSM program at T2. If fentry fails the tier is `Tx`; if only the LSM program
fails it is `T1`. The reason names the architecture, the kernel and the error.
The facts in the table do not show this: on arm64 before 6.4, for example,
these programs load and then fail to attach.

### Kernels without the fix for CVE-2026-72110

On these kernels a failed fork can corrupt BPF task storage, which trueroot
uses for every task ([limitations](limitations.md)). At start the daemon looks
up the kernel's release and version strings and the distribution in a table
taken from the distributions' own trackers
(`crates/trueroot/src/kernel_fix.rs`, with the sources):

| Result | What the daemon does |
|---|---|
| fixed | Loads |
| affected | Loads no program, removes everything an earlier daemon left pinned, and stays at `Tx`. One error in the log names the CVE and the first fixed build |
| unknown | Loads, and warns once in the log |

`trueroot status` shows the result as `kernel check`, and `status.json` has it
as `kernel_check`. `unknown` covers every kernel the table does not list:
other distributions, Ubuntu flavours other than generic, aws, azure and gcp,
rebuilt or self-built kernels, a container whose distribution is not the
host's, and the RHEL 9 family, where Red Hat lists the fix as deferred. The
RHEL 10 family is `affected` until a release of trueroot lists a fixed build.
A live patch does not change the kernel's strings, so a kernel with the fix
applied that way is still `affected`.

To load on an affected kernel anyway, set this in the config file and restart
the daemon:

```toml
allow_affected_kernel = true
```

The setting then shows in the log, in the reasons of `trueroot status` and in
the `tier_reasons` of every coverage event.

## Checking the tier from a script

`trueroot status` exits 0 only at T2. With `--expect-tier <T0|T1|T2>` it exits
0 when the daemon is alive and healthy at that tier or better, 1 when it is
not (also before the first heartbeat), and 3 when it is not running:

```sh
trueroot status --expect-tier T1
```

## Tested distributions

CI runs the VM test suite on these legs (`.github/workflows/ci.yml`,
`xtask/src/vmtest.rs`):

| Leg | Notes | Runs on |
|---|---|---|
| `ubuntu2404` | BPF-LSM switched on with `trueroot enable-bpf-lsm --apply` and one reboot | every PR, push to main, nightly |
| `debian12` | Kernel 6.1 | push to main, nightly |
| `alma9` | RHEL 9 family | push to main, nightly |
| `fedora` | | nightly |
| `ubuntu2404-nolsm` | Same image with BPF-LSM left off: the T1 leg | nightly |
| `ubuntu2604` | New, no fully passing run recorded yet: 3 of 188 scenarios failed in its one full run; those three tests have been changed since and pass there now. Kernel 7.0; `bpf` is in the kernel's default LSM list | nightly |
| `al2023` | Amazon Linux 2023 with kernel 6.1; its 6.12 and 6.18 kernels are not tested | nightly |
| `debian13` | Kernel 6.12 | nightly |
| `nixos` | NixOS VM test through `nix flake check`, two shards | nightly |

**Ubuntu 22.04 is not supported today.** With its 5.15 kernel the daemon did
not finish starting in the VM tests: a normal start wrote no `status.json`
within 60 seconds, and 132 of 137 scenarios failed. The cause is not known,
and CI has no Ubuntu 22.04 leg. The tier table above gives the rules the probe
applies; it does not promise that the daemon starts on every kernel it covers.

Builds target x86_64 and ARM64 (aarch64), both musl. Every VM leg runs
x86_64: the ARM64 build has never been run in a test.

## Where the daemon runs

The daemon must run in the host's pid namespace. In a container or a system
container (LXC, systemd-nspawn) it has another pid than the one the host's
kernel knows it by, and would guard another process in its own place. It
refuses to start there: it logs the reason and exits with status 1, before it
writes a file or loads anything into the kernel. A container that is given the
host's pid namespace passes this check, but no such setup is tested.

## Platforms that cannot be covered

Serverless container platforms, such as AWS Fargate, cannot be covered.
trueroot loads eBPF programs into the host's kernel, which needs the
privileges listed for `Tx` above. Fargate allows neither privileged
containers nor `CAP_SYS_ADMIN`, and gives no access to the host
([AWS documentation](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-security-considerations.html)).
