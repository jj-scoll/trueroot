# Spike 0.3: hand-declared TASK_STORAGE on aya, inheritance across fork and exec

**Verdict: PASS on all three kernels (RHEL 5.14, Debian 6.1, Fedora 7.2).** On each one the map was created,
all four program types read or wrote it, and every test process carried bit 1. The unrelated `sh -c id` had 0.
**Decision (from the brief's table, "All pass"):** Phase 1 Task 9 keeps lineage tags in BPF task storage at
T2, T1 and T0, plus the tgid mirror for cgroup programs. aya-obj needed **no patch** (`[patch.crates-io]` not
used). Stock aya 0.16.0 creates the map, but only with `EbpfLoader::allow_unsupported_maps()`.

## Rig
- Host build only (NixOS, no rustup). Nothing was installed system-wide. Commands are in `taskstorage/build.sh`:
  - eBPF: `nix shell github:nix-community/fenix/c0e82cad53833b053f4e1ec2c596cb3b18f00cbf#complete.toolchain nixpkgs#bpf-linker`.
    That gives rustc `1.102.0-nightly (20fe935d5 2026-11-23)` (LLVM 23.1.6) with rust-src, and bpf-linker 0.13.0
    (LLVM 23.1.3). Build command: `cargo build -p taskstorage-ebpf --release --target bpfel-unknown-none -Z build-std=core`,
    with `-C debuginfo=2 -C link-arg=--btf` (`taskstorage/.cargo/config.toml`).
  - Userspace: nixpkgs cargo 1.99.0 / rustc 1.99.1, `nix shell nixpkgs#cargo-zigbuild nixpkgs#zig` (zig 0.17.1),
    `cargo zigbuild --target x86_64-unknown-linux-gnu.2.34`. The binary needs GLIBC_2.34 at most and uses
    `/lib64/ld-linux-x86-64.so.2`.
  - Crates: aya 0.16.0 (aya-obj 0.6.0), aya-ebpf 0.3.0 (aya-ebpf-macros 0.4.0, aya-ebpf-bindings 0.3.0).
- VMs: Lima 2.3.0 (QEMU), 4 CPU / 4 GiB, `--mount-none` (no host mounts), started one at a time and deleted after
  each run. The staged files were copied in with `limactl copy`, and `taskstorage/host-run.sh` ran `vm-run.sh` in the guest.
- Artifacts that ran: eBPF object sha256 `18c33dd4…3609` (the same object in every recorded run). Loader sha256
  `d9e59547…3c68` for Debian and Alma, and `66b129af…6a37` for Fedora. The only difference between the two loaders is
  the `TS_STRICT_MAPS` switch; the default path is identical.
- Workload user: the loader runs under `sudo`. It starts the workloads as `SUDO_UID`/`SUDO_GID` (uid 1000), so
  `sudo -n` and the setuid binary make real uid transitions. `id` output confirms this: `uid=0(root)` for the sudo'd
  id, and `euid=0(root)` for `suid-id`.

## What was built
- `taskstorage-ebpf/src/task_storage.rs`: a hand-declared BTF map in `.maps` (`#[btf_map]` from aya-ebpf 0.3.0).
  aya-ebpf 0.3.0 has a `btf_maps` module (InodeStorage/SkStorage/CgrpStorage), but it has no TaskStorage, and its
  `btf_map_def!` macro is crate-private. So the struct mirrors that macro's flat `#[repr(C)]` layout, which is also
  the layout PR #1485 uses. Values: `type = *const [i32; 29]`, `key = *const i32`, `value = *const Tag`
  (`#[repr(C)] Tag { bits: u32, _pad: u32 }`), `max_entries = *const [i32; 0]`, `map_flags = *const [i32; 1]`.
  The object's BTF was checked with `bpftool btf dump`: `STRUCT 'TaskStorageDef'` has members type→ARRAY nr_elems=29,
  key→i32, value→`Tag` (size 8), max_entries→nr_elems=0, map_flags→nr_elems=1.
  `unsafe fn get_or_create(task)` wraps `bpf_task_storage_get(map, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE=1)`.
  `get(task)` is the same call with flags 0.
- The four programs (`taskstorage-ebpf/src/main.rs`):
  - `tp_btf/sched_process_fork`: `get(parent)`. If bits≠0, it calls `get_or_create(child)` and copies the bits.
  - `fentry/security_bprm_check`: reads `bprm->file->f_inode->i_ino`. If that inode is in `MARKER`, it calls
    `get_or_create(current)` and sets `bits |= 1<<1`.
  - `tp_btf/sched_process_exec`: `get(p)` and writes a SEEN record.
  - `lsm/file_open`: `get(current)` and counts opens by tagged tasks.

  Field offsets are taken from `/sys/kernel/btf/vmlinux` by a small raw-BTF reader in the loader and passed in as
  `.rodata` globals, because aya has no CO-RE field relocations for Rust.
- Deviation from the brief: SEEN is keyed by `bpf_ktime_get_ns()`, not pid, and the value carries pid. Bash
  tail-execs its last command, so `marker-sh` execs `python3` in the same pid; keying by pid lost the marker-sh
  record on the first Debian run. The value also records the parent's tgid, tid and comm, so the report can prove a
  fork came from a non-leader thread.
- Supplementary phase, not in the brief: `true` is a shell builtin in both bash and dash, so the brief's
  thread-spawned process is `sh -c true` and `true` itself is never exec'd. The `marker-extra` phase runs the same
  python line with `os.system("/usr/bin/true; :")`, so a real `true` binary is exec'd from the thread's child.

## Results per kernel (`taskstorage/raw/*.txt`, verbatim)

| | AlmaLinux 9.8 | Debian 12 | Fedora 45 |
|---|---|---|---|
| kernel | `5.14.0-687.61.1.el9_8.x86_64` | `6.1.0-54-cloud-amd64` | `7.2.11-300.fc45.x86_64` |
| `/sys/kernel/security/lsm` | `lockdown,capability,landlock,yama,selinux,bpf` (stock; no cmdline change needed) | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf` | `lockdown,capability,yama,selinux,bpf,landlock,ipe,ima,evm` |
| map created | `TAGS: type=Ok(TaskStorage) key_size=4 value_size=8 max_entries=0 flags=0x1` | same | same |
| tp_btf/sched_process_fork | loaded+attached, `fork_copied=7` | same, 7 | same, 7 |
| fentry/security_bprm_check | loaded+attached, `bprm_marked=1` | same, 1 | same, 1 |
| tp_btf/sched_process_exec | loaded+attached, `exec_tagged=9` | same, 8 | same, 9 |
| lsm/file_open | loaded+attached, `lsm_tagged_opens=328` | same, 237 | same, 298 |
| verifier errors | none | none | none |

Counter values are `STATS[marker]` from the same run. They are cumulative counts since the programs attached:
`*_copied/_marked/_tagged` count non-NULL returns from `bpf_task_storage_get`. Every count is ≥1, so each program
type accessed the map. Alma and Fedora show 9 tagged execs to Debian's 8 because their sudo runs `unix_chkpwd`.

SEEN, marker phase. Each line: pid, bits, comm, parent tgid / parent tid, parent comm.

AlmaLinux 9.8, 5.14:
```
3233 0x2 marker-sh   3232/3232 taskstorage
3234 0x2 sh          3233/3233 marker-sh
3234 0x2 id          3233/3233 marker-sh        (bash tail-exec: same pid)
3235 0x2 sudo        3233/3233 marker-sh
3236 0x2 unix_chkpwd 3235/3235 sudo
3237 0x2 id          3235/3235 sudo             (sudo'd id, uid=0)
3238 0x2 suid-id     3233/3233 marker-sh        (euid=0)
3233 0x2 python3     3232/3232 taskstorage      (marker-sh tail-exec'd python3)
3240 0x2 sh          3233/3239 python3          (forked by non-leader thread 3239: os.system("true"))
extra: 3243 0x2 sh 3241/3242 python3 (thread) -> 3244 0x2 true 3243/3243 sh
unrelated: 3245 0x0 sh 3232/3232 taskstorage ; 3245 0x0 id (tail-exec)
```
Debian 12, 6.1 (sh is dash, which forks instead of tail-exec'ing):
```
5939 0x2 marker-sh; 5940 0x2 sh; 5941 0x2 id (parent sh); 5942 0x2 sudo; 5943 0x2 id (parent sudo, uid=0);
5944 0x2 suid-id; 5939 0x2 python3; 5946 0x2 sh 5939/5945 python3 (non-leader thread)
extra: 5949 0x2 sh 5947/5948 (thread) -> 5950 0x2 true
unrelated: 5951 0x0 sh ; 5952 0x0 id
```
Fedora 45, 7.2: the same shape as Alma (pids 3032–3039). The thread-forked `sh` shows parent comm
`Thread-1 (<lamb`, which is Python's thread name, so the fork came from the worker thread. In the extra phase,
`3043 0x2 true`. Unrelated: `3044 0x0 sh`, `3044 0x0 id`.

## Licence check (open question in the spec)
- With licence `Dual MIT/GPL`, all four programs load on all three kernels. That includes the GPL-only
  `bpf_probe_read_kernel` and an LSM program, which needs a GPL-compatible licence.
- Control run on Alma 5.14: the licence string was patched to `Dual MIT/BSD` (same length, not GPL-compatible) with
  `taskstorage/patch-licence.sh target/stage/taskstorage.bpf.o target/stage/taskstorage-nongpl.bpf.o` (output:
  `results/raw/licence-patch.txt`). Only the 3 bytes `GPL`→`BSD` at the `license` section differ (`cmp -l`):
  - before `18c33dd4faf95622dd407bfa2becc98dbd76dfd4a2fa43ffd42561ebcfc93609`, `readelf -x license` = `Dual MIT/GPL\0`
  - after  `1ef2a552a07a750fe72deec5096e2eacd3bba9c709d531419f9b891a8a3a892f`, `readelf -x license` = `Dual MIT/BSD\0`
  - The staged `taskstorage-nongpl.bpf.o` left over from the original run has the same sha as the script's output, so
    the script reproduces the tested object. Gap: the VM control's raw output does not print the object sha, so the tie
    is "staged file on disk matches", not a kernel-side banner.
  Output is in `raw/alma9-5.14-licence-control-nongpl.txt`:
  - `tp_btf/sched_process_fork` still **loaded**. It calls only `bpf_task_storage_get` and array helpers, so
    **bpf_task_storage_get is not GPL-only** on this kernel. Upstream agrees (checked, torvalds/linux): `.gpl_only = false` for `bpf_task_storage_get_proto` at
    `kernel/bpf/bpf_task_storage.c:324@v5.14` and `:240@master` (4dce97c6c265, fetched 2026-11-25); also `:302@v5.11`, `:324@v5.13`. The brief's premise that it is GPL-only is wrong.
  - fentry and exec failed with `20: (85) call bpf_probe_read_kernel#113` / `cannot call GPL-restricted function from non-GPL compatible program`.
  - lsm failed with `LSM programs must have a GPL compatible license`.
  - So `Dual MIT/GPL` is accepted as GPL-compatible, and it is required for the LSM program and for the probe-read helpers.

## aya behaviour
- With `allow_unsupported_maps()`: aya-obj parses the BTF map def and the kernel creates the map
  (`flags=0x1`, `max_entries=0`). The `.maps`/`.rodata` relocations work.
- Without it (`TS_STRICT_MAPS=1`, Fedora, `raw/fedora-strict-maps.txt`): the object load fails with
  `map error: type of TAGS (BPF_MAP_TYPE_TASK_STORAGE) is unsupported; see EbpfLoader::allow_unsupported_maps`.
  This is aya's map-wrapper check (`parse_map` in `aya/src/bpf.rs`), not a kernel error. The loader prints its
  label as "MAPCREATE FAILED", but the kernel side was not the cause.
- Userspace therefore cannot touch TAGS through a typed aya map. That doesn't matter for this design: only BPF
  reads and writes task storage. Userspace would only need it to dump or seed tags, and that is PR #1161's scope.

## Pin for spec §5 "[version to pin]"
- Measured: on RHEL 9 `5.14.0-687.61.1.el9_8`, `bpf_task_storage_get` works from LSM, fentry and tp_btf programs.
- Upstream source at each tag (read, not measured on upstream kernels; torvalds/linux raw files, 2026-11-25):
  - v5.11 and v5.12: `kernel/bpf/bpf_lsm.c:118-121` (`bpf_lsm_func_proto` cases `BPF_FUNC_task_storage_get/delete`,
    returns at :119/:121 in v5.11). `kernel/trace/bpf_trace.c` has no `task_storage` match at v5.12, so fentry/tp_btf lack it.
  - v5.13: the LSM cases are gone from `bpf_lsm.c`; the helper moved to `bpf_tracing_func_proto` in
    `kernel/trace/bpf_trace.c:1051-1054@v5.13` (:1054-1057@v5.14). `bpf_lsm_func_proto` falls through
    (`default:` at `bpf_lsm.c:124`) to `tracing_prog_func_proto`, which falls to `raw_tp_prog_func_proto`
    (`bpf_trace.c:1470`, `:1414-1424`), which falls to `bpf_tracing_func_proto`; so LSM, fentry and tp_btf all get it at 5.13.
  - master: the case now lives in `kernel/bpf/helpers.c:2239` (enclosing function not checked).
  - Unchecked: whether tp_btf/fentry *attach* paths on 5.13 pass the verifier for `trusted` task pointers (helper
    availability is source-verified, program loading on vanilla 5.13 was not run).
  Proposed pin: **5.13 upstream for all tiers, 5.11 if only the LSM tier is needed** (source-derived, unmeasured on vanilla kernels).
- Caveat: RHEL 9.8's 5.14 carries many BPF backports. Its verifier log uses `trusted_ptr_task_struct`, which comes
  from 6.x. So "works on Alma 9" proves RHEL 9.8, not vanilla 5.14.

## Reproduce
`taskstorage/build.sh` → `limactl start --name=sp-03-<d> --cpus=4 --memory=4 --mount-none --tty=false template:<almalinux-9|debian-12|fedora>`
→ `taskstorage/host-run.sh sp-03-<d> <label>` → `limactl delete -f sp-03-<d>`.
