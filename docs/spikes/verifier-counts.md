# Verifier instruction counts (Task 9 core group)

Source: the daemon's `verifier <hook>: N insns verified, M insns translated`
INFO line, which `loader::log_verifier_count` writes after each program
loads. "Verified" is `bpf_prog_info.verified_insns`, the number of
instructions the verifier processed. That is the number checked against the
1,000,000 limit. "Translated" is `xlated_prog_len / 8`, the program size
after verification. The counts come from `cargo xtask vmtest` legs run on
2026-11-25 at the Task 9 review-round-1 fix. Every scenario's daemon start
logged the same numbers.

Changes in that fix, alma9 verified counts: exec 157,134 -> 186,698 (the
4 KiB junk read and the ARGV_TRUNCATED count, review I4; the m1-only class,
I3); fork 975 -> 3,709 (the `RawFork` ring-buffer record, I2). Exit, bprm
and file_open are unchanged.

## alma9 (kernel 5.14.0, RHEL 9; the oldest supported kernel)

| program | hook | verified | translated |
|---|---|---:|---:|
| trueroot_exec | tp_btf/sched_process_exec | 186,698 | 2,052 |
| trueroot_exit | tp_btf/sched_process_exit | 2,251 | 355 |
| trueroot_fork | tp_btf/sched_process_fork | 3,709 | 582 |
| trueroot_bprm | fentry/security_bprm_check | 204 | 145 |
| trueroot_fopen | lsm/file_open | 33 | 49 |

The exec program uses 18.7% of the 1M processed-instruction budget on alma9.

## Other legs (verified / translated)

| program | fedora 7.2.11 | debian12 6.1.0 | ubuntu2404 6.8.0 | ubuntu2404-nolsm 6.8.0 |
|---|---:|---:|---:|---:|
| exec | 146,042 / 2,048 | 124,516 / 2,027 | 197,213 / 2,012 | 197,213 / 2,012 |
| exit | 2,264 / 354 | 3,242 / 347 | 1,381 / 347 | 1,381 / 347 |
| fork | 4,632 / 579 | 3,852 / 570 | 3,704 / 558 | 3,704 / 558 |
| bprm | 204 / 145 | 215 / 145 | 204 / 145 | 204 / 145 |
| file_open | 32 / 49 | 33 / 49 | 33 / 49 | not loaded (T1, no BPF-LSM) |

## Why exec is the large one, and how it is kept down

The first Task 9 build of `trueroot_exec` was rejected on fedora with
"BPF program is too large. Processed 1000001 insn". The cause was path
multiplication. Every optional lookup (m1..m4 hit or miss, id 0 or not,
AGENT or not) and every failed `bpf_probe_read` left a distinct constant
in a register or stack slot. A later branch on that constant made it
precise, so the verifier could not prune, and it explored the rest of the
program once per combination. Two changes, both in
`crates/trueroot-ebpf/src/{exec,argv}.rs`, bring it to the numbers above:

- `on_exec` runs in phases. Each phase stores its results in the per-CPU
  `ARGV_WORK` value (`ExecVars`, volatile writes). The next phase reads them
  back with volatile reads. A load from map memory is an unknown scalar, so
  all of the previous phase's paths reach the boundary in equivalent states
  and are pruned.
- The gate and unsafe-flag lookups loop over the four hit slots, instead of
  being inlined once per hit at four call sites. The npm `@version` strip
  edits the key in place instead of returning a cut index.

A related trap: an `Option<CatalogueEntry>` select (`match m1 { Some(e) if
e.interp_class != 0 => .., _ => .. }`) was compiled branch-free. That
tested the payload register on the `None` path too, where it held a
pointer, and the verifier rejected it ("pointer arithmetic with <<=
operator prohibited"). Each hit is now folded inside its own `Some` arm.

## W1 Task 6: the inode hook entry points (lineage read and `fim_observe` only)

Instructions verified / translated, from the `verifier <hook>` lines of the
daemon log, `--scenario all` with the Task 6 build (tag `w1b1`). The LSM
programs on the four T2 legs:

| program | fedora 7.2.11 | alma9 5.14 | debian12 6.1 | ubuntu2404 6.8 |
|---|---:|---:|---:|---:|
| file_open | 159,222 / 944 | 146,124 / 943 | 422,586 / 943 | 263,843 / 935 |
| sched_process_exec | 146,042 / 2,048 | 186,698 / 2,052 | 124,516 / 2,027 | 197,213 / 2,012 |
| inode_create, mknod, mkdir, symlink | 87 / 78 | 87 / 77 | 93 / 77 | 87 / 77 |
| inode_unlink, rmdir | 129 / 119 | 129 / 118 | 136 / 118 | 129 / 118 |
| inode_link | 153 / 125 | 153 / 124 | 152 / 124 | 153 / 124 |
| inode_rename | 160 / 150 | 160 / 149 | 168 / 149 | 160 / 149 |
| inode_setattr, setxattr, removexattr | 99 / 89 | 99 / 88 | 105 / 88 | 99 / 88 |

The fentry twins, as loaded on a T2 leg by the scenarios that reject or
unresolve a hook (fedora): `security_inode_create` 82 / 73,
`security_inode_setattr` 94 / 84. On ubuntu2404-nolsm (T1), all twins:
`security_file_open` 252,596 / 832; `security_inode_create`, `mknod`,
`mkdir`, `symlink` 82 / 72; `unlink`, `rmdir` 125 / 113; `link` 126 / 114;
`rename` 157 / 144; `setattr`, `setxattr`, `removexattr` 94 / 83.

## W1 Task 7: the policy walk on every hook

Instructions verified / translated on fedora 7.2.11 only (`--scenario all`,
tag `w1b1`); the other four legs are read from CI, not measured here.

| program | first build | with `launder` |
|---|---:|---:|
| file_open | 579,714 / 1,313 | 42,870 / 1,207 |
| inode_create, mknod, mkdir, symlink | 123,414 / 1,221 | 20,885 / 1,093 |
| inode_unlink, rmdir | 275,122 / 1,309 | 25,387 / 1,218 |
| inode_link | 294,705 / 1,749 | 31,004 / 1,976 |
| inode_rename | 294,825 / 1,779 | 31,124 / 2,006 |
| inode_setattr, setxattr, removexattr | 275,005 / 1,279 | 25,270 / 1,188 |
| security_inode_create (twin) | 117,279 / 1,105 | 15,316 / 1,000 |
| security_inode_setattr (twin) | 296,651 / 1,185 | 19,644 / 1,087 |

The first build verified the rule loop and the record fill once per way the
class had been found (object, named child, each of four directory levels,
then the same again for a rename's or link's second name). `file_open` was
at 58% of the 1,000,000 budget on the newest kernel, and the daemon took
2,962 ms to be ready, against 451 ms afterwards (`preexisting_tree_seeded`
prints it). `launder` in `crates/trueroot-ebpf/src/policy.rs` has
`bpf_probe_read_kernel` copy the result struct onto itself on the program's
stack after each class lookup and after each rule: the helper's destination
is unknown to the verifier afterwards, so every path continues as one state.
The exec program gets the same effect from its per-CPU scratch; an LSM hook
can be preempted, so its state stays on the stack.

## W1 Task 8: the 16-ancestor terminal walk

`sched_process_exec` on fedora 7.2.11: 146,042 / 2,048 before, 146,857 /
2,105 with the walk (state in `ARGV_WORK`).
The other legs are read from CI.

## W1 Task 9: the launch guard (`trueroot_guard`) and the allowlist lookup

`bprm_check_security` is the new guard program (48 scan steps, state in a
`GUARD_SCRATCH` entry per pid); `sched_process_exec` now looks each
ancestor's executable up in `LAUNCH_PARENTS` (G-25). Insns verified /
translated, tags `w1b1` (debian12, alma9) and `w1t9` (the others):

| leg | bprm_check_security | sched_process_exec |
|---|---:|---:|
| fedora (7.2.11) | 681,809 / 2,155 | 153,991 / 2,264 |
| ubuntu2404 (6.8.0) | 328,803 / 2,081 | 149,366 / 2,220 |
| ubuntu2404-nolsm (6.8.0) | not loaded (T1) | 149,366 / 2,220 |
| debian12 (6.1) | 704,614 / 2,113 (704,524 at `3c13ec6`) | 132,760 / 2,237 |
| alma9 (5.14) | 334,596 / 2,153 | 194,664 / 2,268 |

G-25 holds on every Lima leg (alma9, the largest, is under 800,000).
NixOS is not a Lima leg and was not read. The guard is at 70% of the
1,000,000 budget on 6.1: a larger `MAX_STEPS` or a heavier step is not free
there.

## W1 Task 10: one scan in the guard, and the exec-time fallback record

The guard now writes its gate's outputs (id, test, mode, selector,
executable) into the scratch entry and reads them back after the gate, so
the verifier walks one scan instead of one per branch; `sched_process_exec`
also emits the exec-time `RawLaunchGuard` when the guard is not armed.
Insns verified / translated, tag `w1t10b`, at `0f54f4d`:

| leg | bprm_check_security | sched_process_exec |
|---|---:|---:|
| fedora (7.2.11) | 333,319 / 2,223 | 155,808 / 2,633 |
| ubuntu2404 (6.8.0) | 314,009 / 2,147 | 151,190 / 2,581 |
| ubuntu2404-nolsm (6.8.0) | not loaded (T1) | 151,190 / 2,581 |
| debian12 (6.1) | 356,661 / 2,164 | 138,053 / 2,602 |
| alma9 (5.14) | 319,685 / 2,219 | 196,538 / 2,637 |

`bprm_check_security` is the count of the five scenario starts with the
real direct-map base; under `--test-withhold-page-offset` the base is the
constant 0 and the program is about 110 instructions shorter. The guard
fell from 70% to 36% of the 1,000,000 budget on 6.1. G-25 still holds:
`sched_process_exec` grew by under 2,000 instructions on every leg.

## W3 Task 13: the `fim_observe` body in every W1 file program

Instructions verified / translated, from the `verifier <hook>` lines of the
daemon log (`--scenario fim_depth_boundary`, tag `w3b2`, local runs). The
other legs are read from CI. "before" is the same leg on `main` before
W3 Task 13 (CI, debian12).

| program | debian12 6.1 before | debian12 6.1 | alma9 5.14 |
|---|---:|---:|---:|
| file_open | 217,283 | 430,294 / 2,380 | 45,732 / 2,149 |
| inode_create, mknod, mkdir, symlink | 95,373 | 159,807 / 2,222 | 31,115 / 2,303 |
| inode_unlink, rmdir | 128,448 | 163,518 / 2,358 | 21,063–21,072 / 2,129 |
| inode_link | 336,410 | 376,429 / 3,678 | 28,172 / 2,947 |
| inode_rename | 336,465 | 376,429 / 3,678 | 28,557 / 3,047 |
| inode_setattr, setxattr, removexattr | 128,387 | 163,518 / 2,358 | 21,065–21,072 / 2,129 |

alma9's 5.14 does report a count. Its verifier prunes these programs far
better than debian12's 6.1, so debian12 is the leg with the least headroom
here; `file_open` there is at 43% of 1,000,000.

What it took on debian12 (each line one build, `--scenario
tier_t2_on_lsm_distros`):

| build | result |
|---|---|
| body inlined into each program, record cleared by `events::reserve` | `inode_link`, `inode_rename`: "BPF program is too large. Processed 1000001 insn"; `file_open` 896,035 |
| `fim_emit` as one BPF-to-BPF call | `file_open`: "combined stack size of 2 calls is 576. Too large" |
| lookups and record split into calls | "combined stack size of 4 calls is 544": `events::reserve`'s `memset` is a call too, and every frame is rounded up to 32 |
| record cleared by one `bpf_probe_read_kernel` from a `.rodata` zero block; `HookArgs.parent`/`parent2` (never read) removed, program frames 360 → 352–360 | loads, `file_open` 754,924 |
| the same, with `fim_observe` after the policy walk instead of before | `file_open` and `security_file_open` too large |
| `fim_observe` first, no longer handed the lineage pointer (the record looks it up itself) | loads, `file_open` 430,294 (the table above) |

Why the lineage pointer mattered (concluded from the counts, not read in
the verifier source): checking the pointer for null inside the call marks
the caller's copy null or non-null as well, so the policy walk after the
call was checked once per way, instead of once.

## W3 Task 14: the close and mount observers (fentry)

Instructions verified / translated, from the `verifier <hook>` lines of the
daemon log (`--scenario fim_owned_hooks_attach`, tag `w3b2`, local runs).
`trueroot_frel` and `trueroot_fput` are not attached on either leg (the
first has no function here, the second is a later candidate); their counts
are the verified-instruction counts of `fim_close_observer_probe`, which
loads each candidate itself. fedora, NixOS and the ubuntu legs are read from
CI.

| program | hook | debian12 6.1 | alma9 5.14 |
|---|---|---:|---:|
| trueroot_ffree | security_file_free | 7,067 / 906 | 3,730 / 910 |
| trueroot_fput | __fput | 7,067 (probe) | 3,730 (probe) |
| trueroot_frel | security_file_release | absent | absent |
| trueroot_sbmnt | security_sb_mount | 7,093 / 911 | 3,749 / 915 |
| trueroot_mvmnt | security_move_mount | 7,093 / 911 | 3,749 / 915 |

Close-observer probe (rulings seventh round, item 2): each candidate the
kernel lists is loaded, attached, triggered (a write and close, or a mount)
and its run count read with `BPF_ENABLE_STATS`.

| leg | security_file_release | security_file_free | __fput | attached |
|---|---|---|---|---|
| debian12 6.1 | absent | verify ok, fires | verify ok, fires | security_file_free |
| alma9 5.14 | absent | verify ok, fires | verify ok, fires | security_file_free |

## W3 Task 15: the `iattr` reads in `inode_setattr`

`--scenario fim_depth_boundary`, tag `w3b2`, local runs; instructions
verified / translated for the LSM program (`trueroot_isat`). Only the
setattr programs changed; the other inode programs and `file_open` are
within a few hundred instructions of the Task 13 table.

| build | debian12 6.1 | alma9 5.14 |
|---|---:|---:|
| before (Task 13) | 163,778 / 2,373 | 21,072 / 2,129 |
| mode, uid, gid each read under its `ATTR_*` bit | 424,564 / 2,476 | 102,857 / 2,491 |
| all three read, zeroed by mask arithmetic | 764,598 / 2,478 | not run |
| bit-guarded reads, then the four values laundered (as built) | 166,632 / 2,498 | 44,274 / 2,514 |

Why (concluded from the counts, the same effect as the class lookup's
`launder` in `policy.rs`): each guarded read leaves a constant 0 on one
path and an unknown value on the other, and the two are not pruned against
each other, so the policy walk after the entry point was verified once per
way through the bits. Reading all three unconditionally made it worse:
each `bpf_probe_read_kernel` result check is a branch of the same kind.
Copying the four values onto themselves with the helper makes every path
continue as one state.

## Web-runtime slice 1: the WEB_SPAWN rule and the orphan trigger

`--scenario web_runtime_tags`, local runs, 2026-12-04; instructions
verified / translated. "Before" is the same tree with `exec.rs` and
`lineage.rs` as on `main` (only the tag constants differ), so the two
rows differ by the slice's kernel change alone: the WEB_SPAWN rule in
`exec.rs` phase 6 and `ORPHAN_TRIGGER` / `ORPHAN_TRACKED` in
`orphan_check` (inlined into both programs).

| program | build | debian12 6.1 | alma9 5.14 |
|---|---|---:|---:|
| `sched_process_exec` | before | 146,633 / 2,807 | 197,101 / 2,842 |
| `sched_process_exec` | after | 146,614 / 2,819 | 197,108 / 2,854 |
| `sched_process_fork` | before | 3,852 / 570 | 3,709 / 582 |
| `sched_process_fork` | after | 3,648 / 553 | 3,510 / 568 |

The exec counts on `main` are already above the Phase 0 table at the top
of this file (124,516 on debian12, 186,698 on alma9); this slice moves them
by under 0.01 %.

## Web-runtime slice 4: web_session and the WEB_UNITS lookup

`--scenario web_runtime_tags` (debian12) and `--scenario
web_unit_runtime` / `web_runtime_tags` (alma9), local runs, 2026-12-09;
instructions verified / translated. "Before" is `main` at 77c720b, run
the same day; it reproduces the slice 1 "after" row exactly, so `main`'s
exec path has not moved since. "After" adds phase 5b (the leaf name read,
one `WEB_UNITS` lookup, and on a hit the parent walk of at most 8 nodes),
`fold_unit`, and the `web_session` store in phase 7 with the 64-byte
`TaskLineage`.

| program | build | debian12 6.1 | alma9 5.14 |
|---|---|---:|---:|
| `sched_process_exec` | before (77c720b) | 146,614 / 2,819 | 197,108 / 2,854 |
| `sched_process_exec` | after | 148,979 / 3,031 | 199,236 / 3,065 |

+2,365 (1.6 %) and +2,128 (1.1 %) verified, +212 and +211 translated.


## Web-runtime slice 5: `file_exec` (S1) and the name-suffix scan (S2)

`--scenario web_app_credentials` (baseline), `web_file_exec` and
`web_docroot`, local runs, 2026-12-09; instructions verified /
translated. "Before" is `main` at 5905248; raising `NAMED` to 512 rows
(`NAMED_MAX`) left every count unchanged. "S1" adds the `file_exec` bit:
`policy_file_open` reads `f_flags` and folds `__FMODE_EXEC` into the hook
mask without a branch (`open_bits`), and the mask is laundered. "S2" adds
`suffix_hit` in `consider`: at most 16 `NAMED` lookups of the name's last
L bytes, for the lengths in the class's suffix set, run only when the
class has gated rules. Its key lived in the per-CPU `SUFFIX_KEY` map: on
the stack it took `file_open`'s three frames to 544 bytes on debian12
(limit 512), and the program did not load. It is on the stack since; see
the last section.

| program | build | debian12 6.1 | alma9 5.14 |
|---|---|---:|---:|
| `file_open` | before | 409,268 / 2,419 | 46,324 / 2,177 |
| `file_open` | S1 | 480,448 | 86,092 |
| `file_open` | S1 + S2 | 538,700 / 2,562 | 105,513 / 2,578 |
| `inode_create` | before | 163,285 / 2,255 | 31,622 / 2,340 |
| `inode_create` | S1 | 167,346 | 31,622 |
| `inode_create` | S1 + S2 | 204,232 / 2,371 | 36,705 / 2,465 |
| `inode_rename` | before | 382,531 / 3,717 | 28,798 / 3,080 |
| `inode_rename` | S1 | 386,298 | 28,798 |
| `inode_rename` | S1 + S2 | 353,696 / 3,919 | 41,940 / 3,227 |
| `inode_unlink` | before | 168,507 / 2,397 | 21,389 / 2,157 |
| `inode_unlink` | S1 + S2 | 202,923 / 2,505 | 26,143 / 2,275 |
| `inode_setattr` | before | 168,987 / 2,518 | 44,518 / 2,534 |
| `inode_setattr` | S1 + S2 | 205,779 / 2,628 | 26,560 / 2,400 |
| `sched_process_exec` | all | 148,979 / 3,031 | 199,236 / 3,065 |

S2's answer: the suffix scan costs debian12 `file_open` +58 k (+12 %) and
`inode_create` +37 k (+22 %), and `inode_rename` fell by 33 k; the
largest program stays near half the 1 M limit. The first S1 build, with a
branch per mask bit, took debian12 `file_open` over 1 M (it fell to T1);
laundering the mask brought it to 768,283 and the branch-free mask to
480,448. On the other legs (`file_open`, `inode_create`, `inode_rename`,
S1 + S2): fedora 7.2.11 108,102, 54,708, 63,544 (S1 alone: 112,585,
45,202, 48,602); ubuntu2404 6.8 125,099, 68,826, 65,503 (S1 alone:
283,677, 51,289, 76,510); ubuntu2404-nolsm is T1 and loads no LSM
program.

## Issue #86: `exec_target` (`trueroot_xtgt`, lsm/bprm_check_security)

`--scenario web_exec_deny`, local runs, 2026-12-10; instructions verified /
translated. A new program: the shared policy walk on `bprm->file`, beside
the launch guard on the same hook (the guard's count is in the
`bprm_check_security` line). On fedora the 34 other `verifier` lines are
identical to the RED run of the same scenario (eBPF of `main`, 39c65cc);
debian12 and alma9 were not run on `main` in this change.

| program | fedora 7.2.11 | debian12 6.1 | alma9 5.14 |
|---|---:|---:|---:|
| `exec_target` | 41,316 / 1,531 | 377,337 / 2,560 | 23,079 / 1,530 |
| `file_open` (for scale) | 108,057 / 2,636 | 539,226 / 2,598 | 105,033 / 2,634 |
| `bprm_check_security` (guard) | 323,127 / 2,370 | 374,449 / 2,290 | 319,155 / 2,366 |

debian12 is again the costly leg, at 38 % of the 1 M limit (its inode
hooks were about 200 k at slice 5; why this walk costs more there is not
measured).

## Issue #83 (B2): untagged decoy reads on `file_open`

Local runs, 2026-12-10; instructions verified / translated. Before is
`main` at 46d3e4a, from a scenario that starts the daemon (the program
set does not depend on it); on debian12 the RED run of this change's
scenario, with the maps added and the kernel branch not yet, gave the
same counts. After is this change, `--scenario
untagged_decoy_read_audited`.
The T1 twin `security_file_open` is from `--scenario
verifier_reject_degrades_tier` on debian12 (the LSM `file_open` is
rejected on purpose there, so the fentry loads).

| program | debian12 6.1 before | debian12 after | ubuntu2404 6.8 before | ubuntu2404 after | alma9 5.14 before | alma9 after |
|---|---:|---:|---:|---:|---:|---:|
| `file_open` | 539,226 / 2,598 | 503,826 / 2,753 | 124,998 / 2,582 | 121,151 / 2,737 | 105,033 / 2,634 | 118,662 / 2,789 |
| `security_file_open` (T1) | 498,252 / 2,508 | 469,421 / 2,656 | | | | |
| `inode_create` | 205,482 / 2,404 | 140,565 / 2,416 | 69,619 / 2,466 | 44,150 / 2,478 | 36,674 / 2,518 | 37,648 / 2,529 |
| `inode_unlink` | 203,256 / 2,541 | 197,432 / 2,561 | 58,226 / 2,533 | 58,916 / 2,553 | 26,148 / 2,331 | 27,172 / 2,350 |
| `inode_link` | 354,506 / 3,959 | 354,606 / 3,977 | 65,831 / 3,298 | 65,788 / 3,316 | 41,938 / 3,184 | 41,929 / 3,202 |
| `inode_setattr` | 206,148 / 2,664 | 200,297 / 2,683 | 58,613 / 2,656 | 59,239 / 2,675 | 26,565 / 2,456 | 27,525 / 2,474 |
| `exec_target` | 377,337 / 2,560 | 284,656 / 2,568 | 94,646 / 2,552 | 71,040 / 2,560 | 23,079 / 1,530 | 24,865 / 1,537 |

`mknod`, `mkdir` and `symlink` equal `inode_create`, `rmdir`, `setxattr`
and `removexattr` equal `inode_unlink`, and `rename` equals `inode_link`,
before and after. ubuntu2404-nolsm (T1) after: `security_file_open`
118,314 / 2,648, `security_inode_create` 41,194, `security_inode_link`
88,849, `security_exec_target` 68,058; not measured on `main`.

Three shapes were measured on debian12 before the one kept:

| shape | `file_open` | `inode_link` | `exec_target` | note |
|---|---:|---:|---:|---|
| own record fill, `hook` read after `fim_observe` | 582,173 | 621,612 | 431,013 | the branch was kept in every program |
| own record fill, `hook` read before `fim_observe` | 578,437 | 354,506 | 377,695 | `security_file_open` 536,306 |
| own record fill as a BPF-to-BPF call | rejected | | | "combined stack size of 3 calls is 544", fell to T1 |
| decoy fills `best`, shared record tail (kept) | 503,826 | 354,606 | 284,656 | |

`a` escapes into `fim_observe` (a BPF-to-BPF call), so `a.hook` read
after it is no longer the entry point's constant and the untagged branch
was compiled into every inode program; reading it into a local first
folds it away. A separate subprogram for the branch hits the 512-byte
stack limit, as slice 5's stamping subprogram did. A diagnostic build
whose branch had the lookup but no record verified `file_open` at
409,552: debian12's count moves by tens of thousands with code layout,
so the deltas above say little about the branch's own cost. The kept
shape is under `main` on every debian12 program and every ubuntu2404
`file_open`; alma9 `file_open` is +13,629 (12 % of the 1 M limit), over
the design's guessed +10,000 budget.

### V8: `untagged_cost_reported`

`--scenario untagged_cost_reported`, local run, 2026-12-10, tag b2v8,
one run per leg. Counts are each program's `verified_insns` as the kernel
reports it for the daemon's own load; `trueroot_fopenf` is from the same
scenario's second daemon, started with `--test-reject-program file_open`
(tier T1). The cost is `BPF_ENABLE_STATS` `run_time_ns / run_cnt` of
`trueroot_fopen` over 100,000 untagged opens of an unclassified file
(`/tmp/trueroot-untagged-cost`) by the harness, first with the shipped
policy only (`untagged_entries` 0), then after `policy apply` of the same
policy plus one untagged rule (`untagged_entries` 1, the lookup misses).

| leg | tier | `trueroot_fopen` | `trueroot_fopenf` (T1) | ns/run, 0 entries | ns/run, 1 entry |
|---|---|---:|---:|---:|---:|
| debian12 6.1 | T2 | 503,826 | 469,421 | 131.0 | 177.6 |
| ubuntu2404 6.8 | T2 | 121,151 | 118,314 | 129.0 | 194.0 |
| alma9 5.14 | T2 | 118,662 | 115,740 | 125.0 | 188.0 |

The counts equal the earlier table's. With one decoy loaded, an untagged
open that misses costs 47 to 65 ns more per run (+36 % to +50 %): the
`CONFIG` read, the opener's executable inode (two kernel reads) and one
`UNTAGGED_OBJ` hash lookup, all before the miss is known. Which of these
dominates is not measured. The owner accepted the alma9 `file_open`
+13,629 on 2026-12-10.

## W5 Task 10: the fork deny (`trueroot_rfork`, lsm/task_alloc)

A new program, alone on its hook: one task storage lookup of the caller,
then (for a caller with lineage) one `RESP_ACTIVE` array read, while an
action is in progress one `RESP_SESSIONS` lookup, `bpf_ktime_get_boot_ns`
and `bpf_send_signal`, and for a creation it lets through one task storage
write for the new task. It has no loop and reads the hook's two arguments
(`task`, `clone_flags`). Its section in the object (`lsm/task_alloc`) is
1280 bytes, 160 instructions before loading (`readelf -S`, local build).

| program | fedora 7.2 |
|---|---:|
| `resp_task_alloc` | 203 / 170 |

The Fedora count is from a local VM run. Before the program wrote the new
task's lineage it was 752 bytes and 94 instructions, and counted 145 / 105
on ubuntu2404 6.8 (the pull request's CI leg) and 144 / 106 on Fedora.

`response_idle_fork_cost_reported` on the local Fedora VM printed a median
`fork` + `wait` of the harness of 64,500 ns with no daemon, 62,315 ns with
the daemon and this program rejected, and 60,640 ns with it attached and
idle: one run, and the differences are below its noise. The harness has no
lineage, so this is the cost of the lookup that misses, not of the write.

## The suffix scan's key back on the stack

A per-CPU value is not private to a hook that can be preempted: BPF
trampolines disable migration, not preemption, and the kernel's recursion
guard is per program (LSM programs have none from 6.1.54). A scan that
preempted another on the same CPU replaced its key between the write and
the lookup. `suffix_hit` now builds the key on its stack, and
`policy_hook` makes the room: it holds the lineage's tags across the walk
and copies the rest only when it writes a record.

Read from the object with `llvm-objdump` (local build, before loading):
instructions, the program's own frame, and its call chain with each frame
rounded up to 32 bytes, as `check_max_stack_depth` adds them (limit 512).
"Key only" is the same change without the room made for it; it would not
load.

| program | before | key only | after |
|---|---:|---:|---:|
| `trueroot_fopen` | 2,772 / 392 / 512 | 2,781 / 432 / 544 | 2,826 / 384 / 480 |
| `trueroot_fopenf` | 2,697 / 392 / 512 | 2,709 / 432 / 544 | 2,742 / 384 / 480 |
| `trueroot_ilnk`, `trueroot_iren` | 2,586 / 392 / 512 | 2,579 / 432 / 544 | 2,618 / 384 / 480 |
| `trueroot_icre` | 1,254 / 376 / 480 | 1,253 / 416 / 512 | 1,287 / 368 / 480 |
| `trueroot_isat1` | 1,440 / 384 / 480 | 1,438 / 424 / 544 | 1,473 / 376 / 480 |
| `trueroot_iunl` | 1,325 / 384 / 480 | 1,323 / 424 / 544 | 1,355 / 376 / 480 |
| `trueroot_xtgt` | 1,330 / 384 / 480 | 1,329 / 424 / 544 | 1,363 / 376 / 480 |

## The overflow ring for alerts (`ALERTS`)

A program that raises an alert tries `EVENTS` and then `ALERTS`. The two
reservations meet in one path that fills the record, so the verifier walks
that path once per ring. Verified counts, before -> after, by hook, from
local VM runs on 2026-12-23 (one daemon start each):

| hook | fedora 7.2 | alma9 5.14 | debian12 6.1 | ubuntu2404 6.8 |
|---|---:|---:|---:|---:|
| `file_open` | 143,090 -> 159,229 | 111,559 -> 115,747 | 472,920 -> 575,084 | 114,052 -> 118,283 |
| `bprm_check_security` | 323,127 -> 313,016 | 319,155 -> 305,871 | 374,449 -> 429,574 | 312,093 -> 293,119 |
| `cgroup_sendmsg6` | 93,136 -> 126,870 | 79,223 -> 80,491 | 401,510 -> 459,372 | 86,362 -> 157,818 |
| `cgroup_connect6` | 127,376 -> 129,228 | 80,230 -> 82,064 | 414,719 -> 436,767 | 166,023 -> 169,284 |
| `inode_rename` | 97,460 -> 109,666 | 46,418 -> 49,177 | 342,697 -> 412,319 | 67,331 -> 70,090 |
| `inode_link` | 97,576 -> 109,574 | 46,102 -> 48,787 | 337,267 -> 405,699 | 64,151 -> 66,836 |
| `exec_target` | 50,684 -> 63,086 | 24,031 -> 26,652 | 282,537 -> 318,758 | 70,331 -> 73,298 |
| `proc_file_open` | 3,432 -> 4,915 | 3,473 -> 4,935 | 163,937 -> 282,053 | 3,473 -> 4,935 |
| `cgroup_connect4` | 125,574 -> 126,926 | 78,791 -> 79,949 | 208,078 -> 240,773 | 164,718 -> 166,611 |
| `cgroup_sendmsg4` | 92,887 -> 127,280 | 78,888 -> 80,218 | 200,557 -> 240,602 | 86,027 -> 166,536 |
| `inode_setattr` | 54,796 -> 66,893 | 27,711 -> 30,239 | 196,096 -> 232,459 | 59,832 -> 62,705 |
| `inode_unlink` | 54,352 -> 66,482 | 27,262 -> 29,828 | 194,687 -> 232,325 | 59,327 -> 62,323 |
| `inode_create` | 62,050 -> 74,051 | 37,390 -> 40,113 | 135,801 -> 209,787 | 43,533 -> 46,603 |
| `sched_process_exec` | 158,747 -> 159,885 | 199,409 -> 200,592 | 146,142 -> 147,877 | 155,698 -> 156,881 |
| `bpf` | 10,547 -> 15,666 | 10,644 -> 15,695 | 44,397 -> 85,062 | 10,644 -> 15,695 |
| `task_kill` | 4,897 -> 7,033 | 4,766 -> 6,905 | 11,283 -> 21,600 | 4,766 -> 6,905 |

`inode_rmdir`, `inode_setxattr` and `inode_removexattr` are as
`inode_unlink`, and `inode_mknod`, `inode_mkdir` and `inode_symlink` as
`inode_create`, each to within two instructions. The other
self-protection programs stay under 22,000, but for `move_mount` (debian12
16,598 -> 31,928). The largest program is now debian12's `file_open`, at
57.5 % of the 1,000,000 limit. The antivirus programs were not loaded in
these runs.

## Excepted opens and foreign code

An excepted open is recorded, and an exception is void once the process has
mapped executable code from a file that not only root can write. Both add
outcomes to the decision.
Each outcome (deny or allow, enforce or audit, `effective`) reached the record
as constants, so the verifier walked the record path once per outcome and per
ring, and debian12 rejected `inode_rename` at the 1,000,000 limit. The outcome
now goes through `launder` (a helper copies it onto itself), which makes it
one unknown state. "Before" is the right-hand value of the table above;
"after" is from local VM runs on 2026-12-23 (one daemon start each):

| hook | fedora 7.2 | alma9 5.14 | debian12 6.1 |
|---|---:|---:|---:|
| `file_open` | 159,229 -> 144,765 | 115,747 -> 117,832 | 575,084 -> 474,082 |
| `inode_rename` | 109,666 -> 83,974 | 49,177 -> 47,367 | 412,319 -> 380,002 |
| `inode_link` | 109,574 -> 83,475 | 48,787 -> 46,961 | 405,699 -> 377,504 |
| `exec_target` | 63,086 -> 47,074 | 26,652 -> 26,338 | 318,758 -> 256,743 |
| `inode_unlink` | 66,482 -> 49,053 | 29,828 -> 28,342 | 232,325 -> 216,203 |
| `inode_setattr` | 66,893 -> 49,480 | 30,239 -> 28,764 | 232,459 -> 181,332 |
| `inode_create` | 74,051 -> 56,063 | 40,113 -> 37,683 | 209,787 -> 119,789 |
| `sched_process_exec` | 159,885 -> 159,930 | 200,592 -> 200,635 | 147,877 -> 158,159 |

ubuntu2404 was not measured. The largest program is still debian12's
`file_open`, at 47.4 % of the limit.

The exception is now void as well for a process whose exe is not the program
it was started as, and for one without a row. The policy programs compare it
in the same map lookup, ahead of the `launder`; exec and fork write the row,
and the `mmap_file` program reads four more fields. Local VM runs on
2026-12-25 with that (one daemon start each):

| hook | fedora 7.2 | alma9 5.14 | debian12 6.1 | ubuntu2604 7.0 |
|---|---:|---:|---:|---:|
| `file_open` | 145,493 | 118,436 | 472,315 | 145,743 |
| `inode_rename` | 83,689 | 47,831 | 352,175 | 85,766 |
| `inode_link` | 83,379 | 47,528 | 376,205 | 85,456 |
| `exec_target` | 47,693 | 26,910 | 257,854 | 48,369 |
| `inode_unlink` | 49,727 | 28,986 | 207,042 | 50,116 |
| `inode_setattr` | 50,123 | 29,382 | 169,816 | 50,512 |
| `inode_create` | 56,464 | 38,426 | 132,543 | 56,968 |
| `sched_process_exec` | 160,415 | 200,858 | 159,003 | 202,043 |
| `sched_process_fork` | 20,472 | 9,815 | 10,555 | 11,109 |
| `mmap_file` | 740 | 633 | 673 | 740 |

## The daemon's cgroup and file signals

Three programs are new. The two that guard opens by file name,
`proc_file_open` and `cgroup_file_open`, built the record's detail (file and
level) from constants, so debian12 walked the verdict and record paths once
per name: a first build of `cgroup_file_open` took 426,216 instructions there.
The detail now goes through `launder` just before the verdict. "Before" is the
value without this change; "after" is from local VM runs on
2026-12-24 (one daemon start each):

| hook | fedora 7.2 | alma9 5.14 | debian12 6.1 | ubuntu2404 6.8 |
|---|---:|---:|---:|---:|
| `proc_file_open` | 4,915 -> 4,891 | 4,935 -> 4,910 | 282,053 -> 16,299 | 4,935 -> 4,910 |
| `cgroup_file_open` | 6,601 | 6,610 | 18,842 | 6,610 |
| `cgroup_attach_task` | 8,477 | 8,759 | 18,575 | 8,759 |
| `file_send_sigiotask` | 8,487 | 8,538 | 15,884 | 4,597 |

`bpf`, `task_kill`, `move_mount` and the largest program of each kernel are
unchanged.

## Resource limits and file signals

`task_setrlimit` is new. `file_send_sigiotask` asks, as `task_kill` does,
whether the target is a process that the daemon started, and counts repeats
from outside the guarded lineages as one.
VM runs on 2026-12-30, one daemon start each; "before" is the table above, of
2026-12-24:

| hook | fedora 7.2 | alma9 5.14 | debian12 6.1 | ubuntu2404 6.8 |
|---|---:|---:|---:|---:|
| `task_setrlimit` | 4,550 | 4,576 | 31,787 | 4,576 |
| `file_send_sigiotask` | 8,487 -> 8,854 | 8,538 -> 8,895 | 15,884 -> 63,866 | 4,597 -> 8,895 |
| `cgroup_attach_task` | 8,477 -> 9,604 | 8,759 -> 9,986 | 18,575 -> 37,221 | 8,759 -> 9,986 |

debian13 takes what alma9 takes and al2023 what debian12 takes. ubuntu2604: 4,550,
8,854 and 10,476.

## Learned names per network namespace

The egress walk looks each name up twice, once for the caller's network
namespace and once for the host's. debian12 (6.1) set the shape of the code;
the other kernels stayed below half of the limit. Local VM runs on 2026-12-25, one
daemon start each:

| hook | fedora 7.2 | alma9 5.14 | debian12 6.1 | ubuntu2604 7.0 |
|---|---:|---:|---:|---:|
| `cgroup_connect4` | 126,926 -> 155,709 | 79,949 -> 114,124 | 240,773 -> 318,581 | 125,111 -> 153,719 |
| `cgroup_connect6` | 129,228 -> 156,036 | 82,064 -> 114,290 | 436,767 -> 469,845 | 127,493 -> 152,891 |
| `cgroup_sendmsg4` | 127,280 -> 155,700 | 80,218 -> 114,186 | 240,602 -> 294,915 | 127,198 -> 208,108 |
| `cgroup_sendmsg6` | 126,870 -> 155,724 | 80,491 -> 114,191 | 459,372 -> 294,920 | 124,325 -> 153,734 |
| `cgroup_skb_ingress` | 199,025 -> 217,242 | 201,855 -> 223,423 | 287,791 -> 307,470 | 215,311 -> 223,604 |

What the builds on the way there showed:

- The namespace as "host, other or unknown" from three branches went over the
  limit on debian12. `netns_scope` computes it without one.
- With each looked-up row as an `Option`, "found" and "not found" stayed apart
  for the rest of the walk. `learned` returns a row in both cases.
- 6.1 seems to walk all of `evaluate` once for each way into it. IPv4-mapped or not,
  and port 0 or not, made `cgroup_connect6` cost 2 times and `cgroup_sendmsg6`
  3 times the IPv4 programs: 946,416 of 1,000,000. `addr_family` and
  `specified` compute both without a branch.
- `launder` is no help here. With the address and port copied through it,
  alma9 took 217,000 instead of 114,000, and debian12 refused both IPv6
  programs.

## Four places per socket in `DNS_SOCK`

`connect` and `sendmsg` look at the four places of a socket before they write
its row, and the reply program looks for the row in them. It then reads the row
again by a key from memory, so that its parser is verified once and not for each
place. The place is then SipHash-1-3 of the whole cookie, no longer a product
of its upper bits, and a row goes into a free place only if no other CPU was
faster. The mark of a row depends on the host's key too. This is the third
number, from 2026-12-30. It is up to 2,000 instructions above the second, but
24,000 for `cgroup_sendmsg6` on 6.1 and 55,000 for the two `connect` hooks on
7.0. Small changes move single counts far: with another formula for the mark
`cgroup_connect6` needed 449,681 on 6.1.
Local VM runs, one daemon start each:

| hook | fedora 7.2 | alma9 5.14 | debian12 6.1 | ubuntu2604 7.0 |
|---|---:|---:|---:|---:|
| `cgroup_connect4` | 155,709 -> 156,015 -> 157,879 | 114,124 -> 114,446 -> 115,803 | 318,581 -> 318,932 -> 320,181 | 153,719 -> 154,246 -> 208,902 |
| `cgroup_connect6` | 156,036 -> 156,089 -> 157,907 | 114,290 -> 114,561 -> 115,827 | 469,845 -> 319,259 -> 320,205 | 152,891 -> 154,297 -> 208,930 |
| `cgroup_sendmsg4` | 155,700 -> 156,249 -> 157,919 | 114,186 -> 114,701 -> 115,771 | 294,915 -> 297,049 -> 296,878 | 208,108 -> 208,930 -> 208,797 |
| `cgroup_sendmsg6` | 155,724 -> 156,799 -> 157,355 | 114,191 -> 114,645 -> 115,835 | 294,920 -> 296,257 -> 320,246 | 153,734 -> 157,214 -> 155,365 |
| `cgroup_skb_ingress` | 217,242 -> 178,531 -> 178,754 | 223,423 -> 179,051 -> 179,315 | 307,470 -> 237,239 -> 236,907 | 223,604 -> 201,367 -> 201,590 |

## The lineage before the first instruction (`bprm_committed_creds`)

`trueroot_xcred` is new: the rule matching of `sched_process_exec`, run once
more from a BPF-LSM program. `trueroot_xtgt` notes one more value for it.
Local VM runs on 2026-12-30 (one daemon start each):

| hook | fedora 7.2 | ubuntu2604 7.0 | alma9 5.14 | debian12 6.1 |
|---|---:|---:|---:|---:|
| `bprm_committed_creds` | 135,154 | 199,644 | 198,765 | 131,881 |
| `sched_process_exec` | 160,513 -> 161,510 | 202,347 -> 203,076 | 200,974 -> 201,961 | 159,032 -> 143,099 |
| its recovery | 160,594 -> 161,636 | 202,463 -> 203,428 | not loaded | not loaded |
| `exec_target` | 47,991 -> 48,298 | 48,669 -> 48,979 | 27,208 -> 27,515 | 258,188 -> 258,633 |

debian13 has the counts of alma9, and its recovery 201,087 -> 202,105; al2023
has the counts of debian12. On ubuntu2404 (6.8) the new program takes 199,603
and the recovery 157,435 -> 214,350. The largest program of each kernel is
unchanged: `file_open` on debian12 and al2023, the launch guard elsewhere.

Later that day the program got a record to send, of the tags it gave, and the
programs that record the exec decide whether to wake the daemon for it. The same
code without the record and with it, one daemon start each, in VMs on an AWS
machine. The first numbers are not those above: the code had changed in between.

| hook | fedora 7.2 | ubuntu2604 7.0 | alma9 5.14 | debian12 6.1 | ubuntu2404 6.8 |
|---|---:|---:|---:|---:|---:|
| `bprm_committed_creds` | 155,085 -> 147,468 | 192,255 -> 196,099 | 191,205 -> 195,058 | 273,775 -> 275,586 | 219,253 -> 199,489 |
| `sched_process_exec` | 161,645 -> 161,627 | 203,272 -> 203,254 | 202,092 -> 202,065 | 166,954 -> 165,703 | 214,359 -> 214,332 |
| its recovery | 162,331 -> 162,342 | 204,227 -> 204,238 | not loaded | not loaded | 201,402 -> 201,365 |

al2023 has the counts of debian12. debian13 has those of alma9 for the first
hook. No other program changed.

The program that records the end of a process then got to wake the daemon if
nothing recorded the process's last exec. One daemon start each on the same
machine, before and after; no other program changed.

| hook | fedora 7.2 | ubuntu2604 7.0 | alma9 5.14, debian13 6.12 | debian12, al2023 6.1 | ubuntu2404 6.8 |
|---|---:|---:|---:|---:|---:|
| `sched_process_exit` | 2,497 -> 2,527 | 3,123 -> 3,153 | 2,522 -> 2,552 | 3,609 -> 3,743 | 1,551 -> 1,581 |

`ORPHAN_OF` has no origin, so an exec that gives this tag alone then got no
early record any more, and no forced wake-up for one. Local VM runs, one daemon
start each, before and after:

| hook | fedora 7.2 | debian12 6.1 | ubuntu2404 6.8 |
|---|---:|---:|---:|
| `bprm_committed_creds` | 147,468 -> 147,470 | 275,586 -> 275,590 | 199,489 -> 199,491 |
| `sched_process_exec` | 161,627 -> 161,631 | 165,703 -> 165,755 | 214,332 -> 214,336 |
| its recovery | 162,342 -> 162,346 | not loaded | 201,365 -> 201,369 |
