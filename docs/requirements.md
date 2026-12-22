# Kernel requirements and coverage tiers

What trueroot needs from the kernel, and what it can do on kernels that
lack some of it.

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
| `ubuntu2604` | New, no fully passing run recorded yet: 3 of 188 scenarios failed in its one run, and those three tests have been changed since. Kernel 7.0; `bpf` is in the kernel's default LSM list | nightly |
| `al2023` | Amazon Linux 2023 with kernel 6.1; its 6.12 and 6.18 kernels are not tested | nightly |
| `debian13` | Kernel 6.12 | nightly |
| `nixos` | NixOS VM test through `nix flake check`, two shards | nightly |

**Ubuntu 22.04 is not supported today.** With its 5.15 kernel the daemon did
not finish starting in the VM tests: a normal start wrote no `status.json`
within 60 seconds, and 132 of 137 scenarios failed. The cause is not known,
and CI has no Ubuntu 22.04 leg. The tier table above gives the rules the probe
applies; it does not promise that the daemon starts on every kernel it covers.

Builds target x86_64 and aarch64 (musl); the VM legs run x86_64.
