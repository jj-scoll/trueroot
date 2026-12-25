# W1 inode hooks: what attaches where (plan Task 6, G-1 to G-6)

Source: `cargo xtask vmtest` runs of the Task 6 build. The daemon logs each
function's prototype from kernel BTF (`prototype <func>(<name>: <struct>,
...)`, `loader::log_prototypes`), each program's verifier count and the
`hooks attached` line.

## G-1, G-5: attach

Every one of the eleven LSM programs attaches on the four T2 legs (alma9
5.14 included), and no twin is attached there. On `ubuntu2404-nolsm` (T1)
every `security_inode_*` fentry twin attaches. Scenario
`w1_hooks_attach_all_legs` asserts both. No hook is listed as failed on any
leg.

## G-2: prototypes are in kernel BTF

True on every leg: `bpf_lsm_<hook>` and `security_<hook>` are BTF functions
with named parameters. The eight hooks read at fixed positions have the same
prototype on every leg:

| hook | parameters (both functions) |
|---|---|
| inode_create | dir: inode, dentry: dentry, mode |
| inode_mknod | dir: inode, dentry: dentry, mode, dev |
| inode_mkdir | dir: inode, dentry: dentry, mode |
| inode_symlink | dir: inode, dentry: dentry, old_name |
| inode_unlink | dir: inode, dentry: dentry |
| inode_rmdir | dir: inode, dentry: dentry |
| inode_link | old_dentry: dentry, dir: inode, new_dentry: dentry |
| inode_rename | old_dir: inode, old_dentry: dentry, new_dir: inode, new_dentry: dentry (`security_inode_rename` adds a trailing `flags`) |

The loader does not check these eight against BTF; the fixed positions in
`crates/trueroot-ebpf/src/hooks.rs` rest on this table.

## G-3: the leading parameter of setattr, setxattr, removexattr

True, and the hook and its `security_` function do not always agree.

| function | alma9 5.14.0-687 | fedora 7.2.11 | debian12 6.1.0 | ubuntu2404 6.8.0 |
|---|---|---|---|---|
| bpf_lsm_inode_setattr | dentry, attr | idmap, dentry, attr | dentry, attr | dentry, attr |
| security_inode_setattr | idmap, dentry, attr | idmap, dentry, attr | mnt_userns, dentry, attr | idmap, dentry, attr |
| bpf_lsm_inode_setxattr | idmap, dentry, name, value, size, flags | same | mnt_userns, dentry, name, value, size, flags | same as fedora |
| security_inode_setxattr | idmap, dentry, name, value, size, flags | same | mnt_userns, dentry, name, value, size, flags | same as fedora |
| bpf_lsm_inode_removexattr | idmap, dentry, name | same | mnt_userns, dentry, name | same as fedora |
| security_inode_removexattr | idmap, dentry, name | same | mnt_userns, dentry, name | same as fedora |

alma9's `inode_setattr` hook has no idmap while `security_inode_setattr`
has one, so the LSM program and its twin need different positions on the
same kernel. That is why the twins have their own rows in `btf::LSM_ARGS`
(`ARG_SEC_*`) and their own `twin_requires`.

## POSIX ACL hooks

`inode_set_acl` and `inode_remove_acl` came with Linux 6.2, and some older
kernels have them by backport. A kernel that has them does not ask
`inode_setxattr` or `inode_removexattr` when an ACL changes. They are read at
fixed positions, which the loader checks against kernel BTF
(`ARG_INODE_SET_ACL_*`, `ARG_INODE_REMOVE_ACL_*` and their `ARG_SEC_` rows). A
kernel with neither the hook nor its `security_` function is not missing
anything, and the group is left out there (`loader::absent_groups`).

| function | parameters, from the BTF of a 7.3 kernel |
|---|---|
| bpf_lsm_inode_set_acl, security_inode_set_acl | idmap, dentry: dentry, acl_name, kacl |
| bpf_lsm_inode_remove_acl, security_inode_remove_acl | idmap, dentry: dentry, acl_name |

The prototypes on the VM legs are in each run's log (`prototype
bpf_lsm_inode_set_acl(...)`). A leg whose prototype differs lists the hook as
failed.

## G-4: false. One program cannot pick the position from a rodata global

The first build read the dentry with
`match off(&ARG_..) { 0 => ctx.arg(0), 1 => ctx.arg(1), _ => 0 }`. The
compiler merged the arms into one load at a computed context offset, and
alma9's verifier rejected all three LSM programs and all three twins:

```
verifier rejected inode_setattr: ; T::from_register(unsafe { *ptr as u64 }) @ args.rs:53 | 9: (79) r6 = *(u64 *)(r3 +0) | dereference of modified ctx ptr R3 off=16 disallowed
verifier rejected inode_setxattr: ... | 9: (79) r6 = *(u64 *)(r3 +0) | dereference of modified ctx ptr R3 off=48 disallowed
verifier rejected inode_removexattr: ... | 9: (79) r6 = *(u64 *)(r3 +0) | dereference of modified ctx ptr R3 off=24 disallowed
verifier rejected security_inode_setattr: ... | 6: (79) r1 = *(u64 *)(r1 +0) | dereference of modified ctx ptr R1 off=8 disallowed
verifier rejected security_inode_setxattr: ... | 6: (79) r1 = *(u64 *)(r1 +0) | dereference of modified ctx ptr R1 off=8 disallowed
verifier rejected security_inode_removexattr: ... | 6: (79) r1 = *(u64 *)(r1 +0) | dereference of modified ctx ptr R1 off=8 disallowed
```

(The eight fixed-position hooks attached in that run; the tier stayed T2.)

Taken: the plan's fallback. Each of the three hooks has two LSM programs and
two twins (`trueroot_isat` / `trueroot_isat1`, twins `trueroot_isatf` /
`trueroot_isat1f`, and the same for `isxa`, `irxa`); the `1` variant reads
the dentry at position 1. `loader::program_of` picks by the positions
`btf::resolve_lsm_args` found (`loader::ARG_VARIANTS`). The `ARG_*` names
are no longer globals in the eBPF object. With that build all eleven attach
on alma9.

## G-6: cost of reading the lineage first

`w1_open_cost_reported`, 200,000 opens of an unclassified file by an
untagged process, ns per open:

| leg | daemon stopped | daemon running (T2) |
|---|---:|---:|
| alma9 | 1,734 | 2,213 |
| alma9 (second run) | 1,815 | 2,375 |
| alma9 (inside `--scenario all`) | 1,062 | 1,060 |
| alma9 (after the host restart, inside `--scenario all`, two legs at a time) | 1,141 | 1,655 |
| fedora (same run) | 1,633 | 1,734 |

What was measured: wall time of the open loop inside the guest, with every
trueroot program attached (file_open and the eleven inode hooks) against no
program attached. The host ran other workstreams' VMs at a load average of
25 to 110 during these runs, so the figures are noisy (the third row shows
no difference at all). The Step 3 baseline (class lookup before the lineage
read, daemon running) was not obtained: a temporary build with the lookup
first came up T1 on alma9 and its figures (stopped 2,111 and 1,578, running
1,524 and 1,217) only show the noise. The stop condition (the running
figure more than doubles) is judged against the stricter stopped figure
instead: running is at most 1.45 times stopped (the fourth row; 1.31 before
it), so it cannot have doubled against a baseline that itself costs at
least as much as stopped. Not fired. The first three rows are from runs
before a host restart whose logs were lost; the last two are from the run
whose per-leg results are below.

## Start-up cost on 5.14 (found by `preexisting_tree_seeded`)

On alma9 each LSM program takes about 120 ms to load and attach, whatever
its size (timestamps of the `verifier <hook>` lines: `inode_create` at
+0.94 s, then one line every 115 to 125 ms up to `inode_removexattr` at
+2.14 s; tracepoint and fentry programs take 2 to 4 ms). Eleven more LSM
programs add about 1.3 s between the core group attaching and the daemon
seeding running processes. `preexisting_tree_seeded` starts an agent that
execs 3 s later and expects the daemon to have seeded it by then; on alma9
it failed 4 runs in 5 before the host restart (`true lacks AGENT`: the exec
is reported with a chain and no tags, so it happened after the exec
program attached and before the seed). The scenario was not changed in
Task 6.

`--scenario all` on the five legs with the Task 6 build (tag `w1b1`, two
legs at a time):

| leg | passed | failed |
|---|---:|---|
| fedora | 52 | none |
| alma9 | 51 | `preexisting_tree_seeded` |
| debian12 | 51 | none |
| ubuntu2404 | 50 | `preexisting_tree_seeded` |
| ubuntu2404-nolsm | 44 | `preexisting_tree_seeded` |

So the window is not a 5.14 matter only: ubuntu2404 (6.8) lost the race
too with a second VM running beside it, and so did ubuntu2404-nolsm, where
no LSM program loads at all (eleven fentry twins do). Two ways to close it, for the
owner: seed running processes right after the core group attaches and
before the optional LSM groups load (the loader is one call today, so this
splits it), or give the scenario's agent longer than 3 s (which hides the
longer start-up rather than shortening it). The loader now does the first.

## W1 Task 9: `page_offset_base` (G-24) and the cpuinfo signal (G-16)

G-24, printed by `guard_denies_unattended` (the address from
`/proc/kallsyms`, the 8 bytes there read through `/proc/kcore`):

| leg | `&page_offset_base` | `page_offset_base` |
|---|---|---|
| debian12 | `0xffffffff9cf97880` | `0xffff8ebb80000000` |
| alma9 | `0xffffffff941b1048` | `0xffff8dc4c0000000` |
| fedora | `0xffffffff8b4466a8` | `0xffff89f000000000` |
| ubuntu2404 | `0xffffffffa4f4a5f8` | `0xffff8b84c0000000` |

(Each boot moves both under KASLR: a later debian12 boot read
`0xffffffff86197880` holding `0xffff88dd40000000`.)

The value differs from the address and has its low 30 bits clear, as a
direct-map base should. The guard reads the 8 bytes at the address, and its
walk then finds the flag as argument 20 on both legs
(`guard_flag_position`), which it could not do with the address taken as
the base. So G-24: the kallsyms symbol is the variable, the base is its
value.

G-16 on the build host (Intel i5-12600K) and in all four Lima guests
(fedora, ubuntu2404, debian12, alma9; printed by `guard_denies_unattended`
as `G-16: cpuinfo flags []; dmesg: ""`): no `la57`, `sme` or `sev` in
`/proc/cpuinfo`, and no memory-encryption or 5-level line in `dmesg`.
No AMD machine is available to the executor, so the over-disarm case (`sme`
listed while the kernel does not encrypt) stays unchecked: G-16 remains a
guess and "Open for the owner" item 3 stays open.

## W1 Task 11: self-protection hooks (G-18 to G-22)

Folded into the scenario runs rather than a stub-program spike: the five
programs are the real ones, and `selfprot_tagged_denied` exercises each
fact. Runs `w1t11c` at `951f417` (fedora, alma9, debian12, ubuntu2404),
`selfprot_below_t2` on ubuntu2404-nolsm.

| fact | result |
|---|---|
| G-18: the five hooks exist with the parameters the programs need | holds on all four T2 legs: all five attach and decide (`self_protection.state` is `enforce`, each case has its record) |
| G-19: the `bpf` hook's attribute is a kernel copy | holds: `BPF_OBJ_GET` of a pin is refused, `BPF_LINK_GET_FD_BY_ID` reads the id from it |
| G-20: `ptrace_access_check` covers `/proc/<pid>/mem` and `environ` opens | `mem` (mode 10, `ATTACH \| FSCREDS`): holds on all four. `environ` (mode 9, `READ \| FSCREDS`): holds on alma9 (5.14), debian12 (6.1) and ubuntu2404 (6.8); **false on fedora (7.2)**: the hook runs and returns `-EPERM` (record `effective: denied`), and the open and the read still succeed. The cause on 7.2 is not established. |
| G-21: an fd by id for a map or program always passes `bpf_map` / `bpf_prog` | holds: `BPF_MAP_GET_FD_BY_ID` on a trueroot map is refused, on the scenario's own map allowed |
| G-22: map and program ids are readable in userspace | holds: `SELF_IDS` held 73 ids at start on all four legs |

Verifier counts (`verifier <program>: N insns verified, M insns translated`
from `w1_hooks_attach_all_legs`, `w1t11c`):

| leg (kernel) | task_kill | ptrace_access_check | bpf | bpf_map | bpf_prog |
|---|---|---|---|---|---|
| fedora (7.2.11) | 2462 / 476 | 2472 / 477 | 2352 / 429 | 2416 / 459 | 2424 / 469 |
| alma9 (5.14.0) | 2550 / 475 | 2544 / 476 | 2370 / 428 | 2506 / 458 | 2512 / 468 |
| debian12 (6.1.0) | 4840 / 471 | 4832 / 472 | 4652 / 424 | 4786 / 454 | 4849 / 464 |
| ubuntu2404 (6.8.0) | 2550 / 467 | 2544 / 468 | 2370 / 420 | 2506 / 450 | 2512 / 460 |

## W1 Task 14: NixOS leg (stop condition under "Order")

`nix flake check -L` at `4c7e0f8` (w1-phase2 with origin/main `ee3b1aa`
merged: W4 network, CI speed-up) plus the `agent_oom_same_as_crash`
directory fix. NixOS kernel `6.18.64` (`uname -r` in the test log).
`trueroot-vmtest run all --distro nixos`: 67 passed, 2 failed. Not narrowed,
not skipped; reported to the owner.

| scenario | NixOS result | daemon log (non-routine lines) | Lima at `c378bbe` (before the merge) |
|---|---|---|---|
| `guard_scan_incomplete` | `enforce: want the exec refused with EPERM, got None` | `launch guard self-test passed; armed`; `policy .../active.toml applied: generation 1, coverage []`; no WARN or ERROR | ok on fedora, debian12, alma9 |
| `selfprot_stale_tgid_expires` | `tagged SIGTERM 7.123811ms after the crash: ESRCH` | `self-protection: 95 object ids in SELF_IDS` (73 at `c378bbe`: the W4 maps); no WARN or ERROR | ok on fedora, debian12, alma9 |

Not yet known [C]: whether the cause is the 6.18 kernel or the W1 × W4
merge. The Lima legs passed both scenarios before the merge only; CI's Lima
legs at the merged head separate the two. `ESRCH` means no task held the
old pid when the tagged `kill` ran, so the sleeper from `helper pid-at` was
not on it (the hook is never reached, as in the first version of the
scenario).

Resolved (2026-12-02) [V]: neither the kernel nor the merge; both were the
NixOS environment. A diagnostic run in the nixosTest VM showed a
`systemd-run` unit's PATH holds no coreutils (`command -v head tr` printed
nothing, `${#big}` was empty), so `guard_scan_incomplete` passed two empty
words, and `/bin/sleep` does not exist (`ls`), so the `pid-at` child failed
its exec after `pid-at` had printed `ok`. The scenarios now use the shell's
`printf` builtin and `/usr/bin/sleep`.
