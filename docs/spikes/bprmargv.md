# Spike 0.6: argv at `bprm_check_security` (W1 launch-guard feasibility)

**Verdict: PASS (Step 3 "Pass"), scoped to x86_64 with 4-level paging.** Method (a) passed the verifier and
read argv correctly on all three kernels, including AlmaLinux 9.8's 5.14. It reads the argument pages that sit in
`bprm->mm`, from both `lsm/bprm_check_security` and `lsm/bprm_creds_from_file`, and denies with `-EPERM` when
`--dangerously-skip-permissions` appears anywhere in argv[1..8] (the window the brief set; see below, it is the
main bypass and Phase 1 must widen it).
**Scope:** G2 enforces in-kernel on x86_64 hosts with 4-level paging. On la57 (5-level) hosts the loader refuses,
so G2 is audit-only there until a 5-level walk is verified.
**Decision:** W1 G2 denies in-kernel at `bprm_check_security` (preferred over `bprm_creds_from_file`; see "Hook
choice"). It is a deny, not a kill.

The pass comes with conditions. They are part of the decision and are listed under "What Phase 1 must carry".
Briefly: method (a) is an x86_64 4-level page-table walk, not a portable BTF read. It needs `page_offset_base`
from `/proc/kallsyms`. Every error path fails open (see "Failure modes"). The argv[1..8] window and the 100-step
budget are both bypasses as built. And the "5.14" that passed is RHEL 9.8's heavily backported 5.14, not
upstream 5.14.

## Why the brief's literal (a) could not work, and what (a) became
At both hooks the strings have already been copied into the **new** mm, with `bprm->p` as a user virtual
address in it. The layout is `argv[0]\0…argv[argc-1]\0envp…\0filename\0`, packed up to a fixed stack top at
`STACK_TOP_MAX`. At this point `current->mm` is still the old image. That leaves three ways to read the strings:
- `bpf_probe_read_kernel(bprm->p)`: x86 refuses user-range addresses here.
- `bpf_probe_read_user` / `bpf_copy_from_user_task(current, …)`: both read `current->mm`, the wrong mm.
  The `chk_cfut` program measured this. The helper exists and verifies on all three kernels, including
  RHEL 9.8 as a backport, but it failed on every call: STATS[18] (any non-zero return) is 3016 of 3016
  invocations per kernel, and the printed value is `-14` (EFAULT) on each of the 13 recorded cases per kernel.
  The new `bprm->p` (e.g. `0x7fffffffed8b`) is not mapped in the old mm. This failure does not depend on the
  kernel version: the helper takes a task, not an mm. A "success" would not prove it works either: with ASLR off
  the old process's stack can sit in the same `0x7fffffffxxxx` range as `bprm->p`, and the helper would then
  return the old image's bytes, not the new argv.
- **What works:** walk `bprm->mm->pgd` (x86_64 4-level: PGD→PUD→PMD→PTE), turn
  each PFN into its direct-map address using `page_offset_base`, and read that with
  `bpf_probe_read_kernel_str` / `bpf_probe_read_kernel`. Pages are re-translated at each page boundary, so a
  string can span non-contiguous physical pages. This reads the kernel's own copy of argv. Another thread of the
  caller cannot change it after the fact, so there is no TOCTOU, unlike re-reading the execve argv pointers from
  the old mm.
  The walk also has 1G/2M huge-page branches (`bprmargv-ebpf/src/main.rs:135-146`). They are code only and were
  **not** exercised: no counter records which branch ran, and the arg pages of a fresh exec stack are 4 KiB
  pages (my inference).

"CO-RE": aya has no CO-RE field relocations for Rust sources. As in spike 0.3, the loader reads the field offsets
from `/sys/kernel/btf/vmlinux` and passes them in as `.rodata` globals. The values really do differ between kernels.
On Fedora 7.2, `linux_binprm.p` is 48 and `mm_struct.pgd` is 120. On Alma they are 24 and 64; on Debian, 24 and 72.

## Rig
- Host build only; toolchain recipe from spike 0.3 (`bprmargv/build.sh`). eBPF: fenix nightly
  `rustc 1.102.0-nightly (20fe935d5 2026-11-23)` + nixpkgs `bpf-linker 0.13.0`; userspace: nixpkgs rustc 1.99.1 +
  cargo-zigbuild (zig 0.17.1), glibc 2.34 floor. Crates: aya 0.16.0, aya-ebpf 0.3.0. Licence `Dual MIT/GPL`
  (bpftool shows `gpl`; required for LSM and the probe-read helpers, as 0.3 found).
- VMs: Lima 2.3.0, `limactl start --name=sp-06-<d> --cpus=4 --memory=4 --mount-none --tty=false template:<almalinux-9|debian-12|fedora>`,
  one at a time, then `bprmargv/host-run.sh sp-06-<d> <d>` (copies `target/stage/*` in and runs `vm-run.sh`),
  then `limactl delete -f`. `vm-run.sh` installs the distro's `bpftool`, copies `/usr/bin/true` to
  `/usr/local/bin/argvtest` (the target), creates a `#!/usr/local/bin/argvtest` script, and runs
  `sysctl -w kernel.bpf_stats_enabled=1`.
- Provenance (an assertion, not recorded evidence): the host build produced eBPF object sha256 `711daf52…26e2`,
  loader `a94fd8fb…892a`, vm-run.sh `9093a752…19c7`, and I copied those into each guest for the three final
  runs. `vm-run.sh` never hashes the in-guest binary or object, so the raw files do not prove which object ran.
  The only corroboration is partial: the final Alma run verified 82754 insns for `chk_a`, against 86428 in
  `try3` (the pre-Debian-fix object), so the final Alma run did use a different, later object. Phase 1's run
  script should print `sha256sum` of the staged object and loader inside the guest.
- Guests: no `la57` in `/proc/cpuinfo` on any of them, so 4-level paging is in use. The loader refuses to run if
  la57 is present (`bprmargv/src/main.rs:391`). The kernels do support 5-level paging: the Alma and Debian raw
  files show `CONFIG_X86_5LEVEL=y`; the Fedora raw has no such line (I believe the option was made
  unconditional upstream; not checked). `/proc/kallsyms` exposed `page_offset_base` to root on all three.

## What was built (`bprmargv/`)
- `bprmargv-ebpf/src/main.rs`: five LSM programs.

  | prog | hook | method |
  |---|---|---|
  | `chk_a` | `lsm/bprm_check_security` | (a) page walk + direct-map read |
  | `cff_a` | `lsm/bprm_creds_from_file` | (a) |
  | `chk_b` | `lsm/bprm_check_security` | (b) `bprm->filename` + `bprm->argc` |
  | `cff_b` | `lsm/bprm_creds_from_file` | (b) |
  | `chk_cfut` | `lsm.s/bprm_check_security` (sleepable) | (a) via `bpf_copy_from_user_task(current, bprm->p)` |

  Method (a) parses up to 80 argv entries in ≤100 read steps. A step ends at a NUL or at a page boundary.
  For each entry it records the length. For argv[0..8] it also records the first 32 bytes. It returns `-EPERM` when
  an entry argv[1..8] is exactly the 30-byte flag. For execs of the target inode only, it writes a record to a
  hash map.
- `bprmargv/src/main.rs` loads each program separately and reports the verifier result and `verified_insns`.
  It then attaches **one program at a time** and runs 13 exec cases. Each case is checked against what the
  program recorded and against the execve result. For the (a) programs it also runs a page-offset sweep and the
  shebang script. Finally it runs the timing workloads with recording switched off, prints `bpftool prog show`,
  and detaches.

## Results (final runs: `raw/bprmargv-{alma9,debian12,fedora}.txt`)

| | AlmaLinux 9.8 | Debian 12 | Fedora 45 |
|---|---|---|---|
| `uname -r` | `5.14.0-687.61.1.el9_8.x86_64` | `6.1.0-54-cloud-amd64` | `7.2.11-300.fc45.x86_64` |
| `chk_a` / `cff_a` verifier | OK, 82754 / 82757 insns | OK, 78713 / 78716 | OK, 82889 / 82892 |
| `chk_b` / `cff_b` verifier | OK, 237 / 237 | OK, 243 / 243 | OK, 219 / 219 |
| `chk_cfut` verifier | OK, 580 | OK, 586 | OK, 503 |
| (a) cases 1/8/64 args, >page (`chk_a`, `cff_a`) | 13/13, 13/13 | 13/13, 13/13 | 13/13, 13/13 |
| (a) reads past argv[8] | yes: all 65 lengths exact (64-arg), 20000-byte arg over 6 pages | same | same |
| (a) deny works | EPERM exactly where the flag is in argv[1..8] | same | same |
| (a) page-offset sweep, flag / near-miss | denied 4096/4096 / 0/4096 (both hooks) | same | same |
| (a) shebang script with flag / without | EPERM / ok (both hooks) | same | same |
| (a) errors (STATS) | 0 in 11211 `chk_a`, 0 in 11210 `cff_a` runs | same | same |
| (b) cases | 13/13 (argc, filename correct; never denies) | 13/13 | 13/13 |
| `chk_cfut` | 0/13: returns -14 on every call | 0/13, -14 | 0/13, -14 |

Case semantics. "N args" means N arguments after argv[0], so argc = N+1. A case passes only if all of these hold:
argc matches; the program parsed min(argc,80) entries; every recorded length matches; every recorded argv[0..8]
head matches; err=0; the matched index equals the expected one; and the exec was denied exactly when the flag sat
at argv[1..8]. The cases are:
- `args1_{noflag,flag@1}`, `args8_{noflag,flag@8}`;
- `args64_{noflag,flag@8,flag@9,flag@64}`. flag@9 and flag@64 must **not** deny; they didn't;
- `page5000_{noflag,flag@2}` and `page20000_flag@3`. The flag sits after an arg longer than one page, so the reader
  has to find that arg's exact end across pages;
- two near-misses: `FLAG=1` and the 29-byte prefix.

Sweep: argv = `[argvtest, X, "y"*L]` for L = 0..4095. The strings are packed against a fixed top, so each extra byte
in argv[2] moves argv[1] down by one byte. Over the sweep, X visits every page offset, including the 30 offsets
where the flag straddles a page boundary.

Shebang: `chk_a` denies on the first pass, where the script's own argv has the flag at argv[1]. `cff_a` runs
once for the final interpreter. binfmt_script has rewritten argv to `[interp, script, FLAG]` by then, so the
flag is at argv[2], and it is still denied.

### `run_time_ns` per exec
Each figure is Δ`run_time_ns` / Δ`run_cnt`, taken from the kernel's per-program stats (`bpf_prog_info`,
the same counters `bpftool prog show` prints) across one workload. `kernel.bpf_stats_enabled=1` was set; one
program was attached; recording was off. The figure covers the BPF program body only. It leaves out trampoline
cost and includes the stats bookkeeping. In every window Δ`run_cnt` equalled the exec count exactly, so no
background execs got in. Workloads, run on the same VM:
- **small**: 2000 execs of `argvtest --model opus -p hi` (argc 5);
- **args64**: 500 execs of the 64-arg case (argc 65);
- **page5000**: 500 execs of `argvtest <5000-byte arg>`.

| ns/exec (small / args64 / page5000) | Alma 5.14 | Debian 6.1 | Fedora 7.2 |
|---|---|---|---|
| `chk_a` | 497 / 1183 / 2098 | 373 / 1232 / 2183 | 432 / 1163 / 2462 |
| `cff_a` | 464 / 1095 / 2407 | 384 / 1033 / 2150 | 415 / 1133 / 2243 |
| `chk_b` | 232 / 228 / 272 | 189 / 196 / 312 | 163 / 164 / 207 |
| `cff_b` | 224 / 212 / 301 | 185 / 168 / 224 | 159 / 180 / 271 |
| `chk_cfut` | 616 / 539 / 731 | 480 / 471 / 622 | 504 / 513 / 1062 |

The args64 figure is the cost of walking all 65 entries, which these programs do to prove that reads past argv[8]
are correct. A G2 matcher has to walk all of argv too (the argv[1..8] window is a bypass, see "What Phase 1
must carry"), so args64 is the realistic cost for a 65-arg exec, not an upper bound. Page5000 is dominated
by `bpf_probe_read_kernel_str` copying up to 4 KiB per page step. Every program's `bpftool prog show` line is in
the raw files after each workload. Those counts are cumulative since load, so they include the cases and the sweeps.

## Verifier history (how (a) was made to pass; raw files kept)
1. `raw/bprmargv-alma9-try1.txt`. The first version kept the loop state (index, offset, address, page) in
   registers. RHEL 9.8 rejected it: `BPF program is too large. Processed 1000001 insn`, with
   `total_states 20569`. Every combination of branches across the 160 iterations was a distinct state. The file
   is trimmed after the fact: about 68k verifier-log lines were cut, and the head and the totals were kept. The
   (b) and cfut results from that run are intact.
2. The fix was to move the loop state into a per-CPU map (`Cursor`). Values loaded from a map are unknown scalars
   to the verifier, so the states at the loop head differ only in the step counter and get pruned. After this,
   82.7k insns were verified for 100 steps. `raw/bprmargv-alma9-try2.txt` and `-try3.txt` were 13/13 on RHEL 9.8.
3. `raw/bprmargv-debian12-try1.txt`. 6.1 rejected `bpf_probe_read_kernel` into the head buffer with size
   umax 4095. LLVM had deleted my `& 63` because it could prove the value was ≤32, and the 6.1 verifier does
   not narrow a register-vs-register compare. The fix was a volatile round trip before the mask.
4. `raw/bprmargv-debian12-try2.txt`. LLVM folded `i >= 1 && i < 9` into `i-1 < 8` on a copy, and 6.1 did not
   carry that bound back to `i`. The fix was to bounds-check a fresh copy of `i`. The final object passed on
   all three kernels.

These four rejections show what the program depends on. It needs bounded loops (5.3),
`bpf_probe_read_kernel{,_str}` (5.5), BPF-LSM (5.7) and the `bprm_creds_from_file` hook (5.8). It does
**not** need `bpf_loop` or open-coded iterators. Steps 3 and 4 show that a newer verifier, such as RHEL 9.8's,
can hide problems that an older one rejects.

## Failure modes (method (a) as built)
Every error path fails **open**. When an error happens, `match_idx` stays -1 and the exec is allowed. The paths are:
- a translate miss, e.g. an arg page that is not present (swapped out) or a pgd entry that is not present
  (err -11..-18);
- a probe-read fault (err -1..-6, -20);
- running out of budget: the loop stops at 100 steps with `err=0`; the only sign is `nparsed < argc`;
- a wrong or missing `page_offset_base`: the loader fails if the symbol is absent; a wrong value makes every
  direct-map read fault or read garbage.

For garbage to cause a false deny, an entry in argv[1..8] would have to be exactly 30 bytes long and its 30 bytes
would have to equal the flag. I consider that negligible.

The final runs had no errors: STATS[2]/[6] were absent, i.e. 0 errors in 11211 `chk_a` and 11210 `cff_a` runs per
kernel. On a 5-level host the loader refuses (`bprmargv/src/main.rs:391`). That is also fail-open: G2 is simply
absent there, not wrong. Without the refusal the walk would misindex rather than false-deny, because the top-level
index `(va >> 39) & 511` (`bprmargv-ebpf/src/main.rs:127`) picks the wrong PGD slot under 5-level paging. That
gives a translate miss or a garbage read, and so an allow.

## What Phase 1 must carry (conditions on the Pass)
- **la57 scope.** G2 enforces in-kernel on x86_64 hosts with 4-level paging. On la57 (5-level) hosts the loader
  refuses, so G2 is audit-only there until a 5-level walk is verified.
  - It fails open by absence (see "Failure modes"), not by false deny.
  - The tested kernels are built with 5-level support (`CONFIG_X86_5LEVEL=y` in the Alma and Debian raw files).
    So whether G2 enforces is decided by the CPU, not the distro.
  - LA57 CPUs (AMD Zen 4 and later, Intel Ice Lake-SP and later) are a large share of desktops and servers.
    *Unverified claim; not measured here.*
  - Optional follow-up: run the spike in a QEMU TCG guest with `-cpu max,+la57`. This needs a fifth level in
    `translate()`. KVM cannot do it on this host (i5-12600K, no `la57` in `/proc/cpuinfo`). The verifier cost
    of the extra level is unmeasured.
- **Upstream 5.14 is untested.** The 5.14 kernel here is RHEL 9.8's, and its verifier reports types from 6.x
  (spike 0.3 saw `trusted_ptr_`, and it accepted code that 6.1 rejected). Suggested tier table:

  | kernel | status |
  |---|---|
  | RHEL/Alma 9.8 (5.14.0-687) | verified (x86_64, 4-level) |
  | Debian 12 (6.1) | verified (x86_64, 4-level) |
  | Fedora 45 (7.2) | verified (x86_64, 4-level) |
  | Ubuntu 22.04 (5.15) | untested |
  | RHEL 9.0–9.7 (5.14, older backported verifiers than 9.8) | untested |
  | SLES 15 SP4/SP5 (5.14.21) | untested |
  | any la57 host | audit-only (loader refuses) |
  | arm64 | not built (needs its own walk) |

- **Arch and layout:** besides la57, SME/SEV would need the memory-encryption bit masked out of `PFN_MASK`.
  `page_offset_base` comes from `/proc/kallsyms`, which needs root with `kptr_restrict` ≤1 (the agent runs as
  root). If the symbol is missing, the agent must fall back to audit-only.
- **The argv[1..8] window is the dominant bypass.** The window came from the brief. As built, a flag at argv[9]
  needs no padding at all and is allowed: `CASE chk_a args64_flag@9: PASS exec=ok … match=-1` in every final raw
  file. Reads past argv[8] are proven to work: all 65 lengths were exact in the 64-arg cases, within 65 steps.
  Phase 1 must match the flag in **every** argv entry. Cost then scales with argc (see the args64 timing).
- **Step budget = evasion surface.** These programs stop after 100 steps, and running out fails open.
  - Step accounting: one step reads up to the next NUL or page end, so an arg of L bytes plus its NUL costs
    ⌈(offset + L + 1) / 4096⌉ steps. A short arg costs 1 step, or 2 if it straddles a page.
  - The figures below are **arithmetic, not measured**. No raw run came near the budget: the maximum was
    `steps=65`.
    - A 120 KiB arg costs 31 steps whatever its alignment. Three of them before the flag use 1 + 3×31 = 94
      steps, so a flag at argv[4] is still read on step 95 or 96 and denied. Three ~120 KiB args do **not**
      evade.
    - A near-`MAX_ARG_STRLEN` arg (131071 bytes plus NUL, 32 pages) costs 32 steps when page-aligned and 33
      otherwise. Three of them use 97 or 100 steps, so they evade when misaligned, and the attacker controls
      alignment through the lengths of later strings.
    - Four ~120 KiB args use 1 + 4×31 = 125 > 100 steps, so they evade for a flag at argv[5..8].
  - The worst case is about 33 steps per arg. Widening to all of argv makes a fixed budget unworkable: argc can be
    in the thousands. So Phase 1 needs one of two things. Either it **denies or alerts when the budget runs out
    before argc is reached**, or it walks with `bpf_loop` or an open-coded iterator where the kernel supports it.
    The first option fits the deny-on-doubt posture and keeps the 5.3+ feature floor. A budget of ~300 steps
    covers only argv[0..8], which is not enough on its own; my ~250k-insn estimate for it assumes linear
    scaling and is not measured.
- **Reentrancy (inferred, not measured).** The per-CPU `CUR` cursor, `SCRATCH` record and `BUF` assume that one
  invocation finishes before the next one starts on the same CPU.
  - My reading of `bpf_prog_check_recur()` is that non-sleepable LSM programs run under `migrate_disable` + RCU
    with no per-program recursion guard.
  - If that is right, preemption on these kernels can interleave two execs on one CPU. All three have
    `CONFIG_PREEMPT_DYNAMIC=y`, and Fedora also has `CONFIG_PREEMPT_LAZY=y`.
  - The consequences go both ways. Suppose exec A is preempted mid-walk and exec B runs on the same CPU. A
    resumes on B's cursor and returns B's `CUR.match_idx`:
    - If B carried the flag, unrelated A is **falsely denied**.
    - If A carried the flag, B's reset clears it and A is allowed.
  - Fix: hold the cursor and record in task storage (spike 0.3 showed task storage works on all three kernels),
    or prove that this cannot happen.
- **Unchecked head read / stale scratch.** `bprmargv-ebpf/src/main.rs:318` ignores the return value of the
  `bpf_probe_read_kernel` into `heads`, and `SCRATCH.heads` is not zeroed between execs. If that read failed on a
  30-byte entry, a previous exec's flag bytes still in the slot would match, causing a false deny. Phase 1 should
  check the return value, or zero the slot before the read.
- **Test-only counter bug.** `bump()` does a non-atomic `+= 1` on a shared array, so STATS can undercount under
  concurrency. This affects only the test counters; the cases did not depend on it.
- **Hook choice: use `bprm_check_security`.** The two hooks gave identical results on the cases tested, and cost
  about the same. But they do not see the same argv:
  - `bprm_check_security` runs on every binfmt pass, including the first. On that first pass it sees the
    script's own argv.
  - `bprm_creds_from_file` runs once, for the final interpreter. By then binfmt_script has rewritten argv:
    - `#!interp` inserts one entry, so an original argv[8] becomes argv[9];
    - `#!interp arg` inserts two, so original argv[7..8] become argv[9..10].
  - So with the 1..8 window, `cff` misses a flag that `chk` denies on the first pass. Only a flag at argv[1]
    through a script was tested, and the wider-window fix above removes most of this gap. Even so,
    `bprm_check_security` is the right hook for G2, because it sees argv as the caller wrote it. Both hooks give
    a clean `-EPERM` before the point of no return.
- Method (b) cannot see argv. It is useful only for filename/argc gating, not for G2.

## Reproduce
`bprmargv/build.sh` → `limactl start --name=sp-06-<d> --cpus=4 --memory=4 --mount-none --tty=false template:<almalinux-9|debian-12|fedora>`
→ `bprmargv/host-run.sh sp-06-<d> <label>` (writes `results/raw/bprmargv-<label>.txt`) → `limactl delete -f sp-06-<d>`.
