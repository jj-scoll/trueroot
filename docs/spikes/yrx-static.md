# Spike 0.4: YARA-X static musl build

Verdict: **PASS.** The YARA-X scanner worker can be a mode of the single static `lineage` binary.
Decision: W2's scanner worker becomes a mode of `lineage`, not a second `lineage-scanner` binary.

Caveat on the verdict: this spike scans one literal-string rule over incompressible data, so it
barely exercises the allocator. The observed 1.05 to 1.11x ratio does not rule out a larger musl penalty with heavy
rule sets (see Concerns).

## Toolchain (host, NixOS, kernel 7.3.5, 16 cores)
- Rust: fenix `github:nix-community/fenix/c0e82cad53833b053f4e1ec2c596cb3b18f00cbf`, stable 2026-11-12:
  rustc 1.100.0 (0ef1bc386 2026-11-09), cargo 1.100.0. Combined with `targets.{x86_64,aarch64}-unknown-linux-musl.stable.rust-std`
  (store path `/nix/store/k70qci6w7kwxrwdgw0qkz28f2awsi2zj-rust-mixed`, built by `nix build --impure --expr` with `fenix.combine`).
- x86_64 musl C compiler (needed by wasmtime's build.rs via cc-rs): `nixpkgs#pkgsCross.musl64.stdenv.cc`
  (x86_64-unknown-linux-musl-gcc-wrapper 16.2.0), selected with
  `CC_x86_64_unknown_linux_musl=x86_64-unknown-linux-musl-cc AR_x86_64_unknown_linux_musl=x86_64-unknown-linux-musl-ar`.
  Without it the build fails: `failed to find tool "x86_64-linux-musl-gcc"` (cc-rs default name).
- aarch64: `nix shell nixpkgs#cargo-zigbuild nixpkgs#zig` (zig is the C compiler/linker); run: `nixpkgs#qemu` `qemu-aarch64`.
- Crate: `yrx-static/` (`yara-x = "=1.24.0"`, optional `mimalloc` feature, unused). Release profile: opt-level 3, lto "thin", codegen-units 1, strip off.

## Builds
```
# x86_64 musl (PATH has the fenix toolchain and the musl gcc wrapper, CC/AR vars as above)
RUSTFLAGS='-C target-feature=+crt-static' cargo build --release --target x86_64-unknown-linux-musl
  -> Finished `release` profile [optimized] target(s) in 1m 54s
# aarch64 musl
cargo zigbuild --release --target aarch64-unknown-linux-musl
  -> Finished `release` profile [optimized] target(s) in 2m 33s   (1 linker warning: ignoring deprecated linker optimization setting "1")
# glibc comparison, same profile/source
cargo build --release --target x86_64-unknown-linux-gnu
  -> Finished `release` profile [optimized] target(s) in 2m 15s
```

## Static checks (`file`, `ldd`, `stat -c %s`; binaries not stripped, with debug_info)
| target | bytes | file | ldd |
|---|---|---|---|
| x86_64-unknown-linux-musl | 30504232 | ELF 64-bit LSB pie executable, x86-64, static-pie linked | `statically linked` |
| aarch64-unknown-linux-musl | 28391256 | ELF 64-bit LSB executable, ARM aarch64, statically linked | `not a dynamic executable` |
| x86_64-unknown-linux-gnu (comparison) | 30443816 | dynamically linked, interpreter glibc 2.44 ld-linux | libgcc_s, libm, libc |

Note: for the x86_64 static-pie binary glibc `ldd` prints `statically linked` rather than `not a dynamic executable`
(it is a PIE with a DYNAMIC segment for self-relocation). `readelf -lW` shows a DYNAMIC segment and no INTERP segment,
so there is no dynamic loader dependency. The brief's literal "not a dynamic executable" holds for aarch64 only.

## Match checks (rule `spike_marker`, marker `LINEAGE-SPIKE-MARKER-7f3a`)
- Host, x86_64 musl on the 240 MiB file: `match: spike_marker`
- Host, aarch64 musl under `nix shell nixpkgs#qemu -c qemu-aarch64 target/aarch64-unknown-linux-musl/release/yrx-static data/scan240.bin`: `match: spike_marker`, rc=0
- Lima `sp-04-debian12` (`template:debian-12`, Debian 12.15, kernel 6.1.0-54-cloud-amd64, 2 CPU / 2 GiB): binary copied to `/tmp/yrx-static`,
  `ldd` -> `statically linked`; file containing the marker -> `match: spike_marker`, rc=0; file without it -> `no match`.
  Instance deleted (`limactl delete -f`; `limactl list` afterwards: "No instance found").

## Timing
Scan file: 251658240 bytes (240 MiB) of `os.urandom` with the 25-byte marker placed 4096 bytes before EOF,
generated under `yrx-static/data/` (git-ignored), deleted after the run. Page cache warm (read once with `cat` first).
Wall time of the whole process (rule compile + scan_file + exit), measured on the host (not a VM) with hyperfine 2.0.0:

```
hyperfine -N --warmup 2 --runs 11 \
  './target/x86_64-unknown-linux-musl/release/yrx-static data/scan240.bin' \
  './target/x86_64-unknown-linux-gnu/release/yrx-static data/scan240.bin' \
  './target/x86_64-unknown-linux-musl/release/yrx-static data/tiny.bin' \
  './target/x86_64-unknown-linux-gnu/release/yrx-static data/tiny.bin'     # tiny.bin = 1 KiB zeros
```
| binary | file | median | min | max |
|---|---|---|---|---|
| musl static | 240 MiB | 30.76 ms | 28.78 ms | 33.89 ms |
| glibc dynamic | 240 MiB | 29.15 ms | 27.59 ms | 39.90 ms |
| musl static | 1 KiB | 8.77 ms | 5.24 ms | 18.83 ms |
| glibc dynamic | 1 KiB | 8.58 ms | 4.19 ms | 16.27 ms |

What this figure is: a **warm-page-cache, mmapped, single-literal-rule, whole-process** measurement. Rule compile and process
start-up cost about 9 ms (1 KiB baseline above), so the pure scan is about 22 ms (30.76 - 8.77 ms, musl). It is **NOT scanner
throughput** and must not be quoted as such. A cold-cache run was not done because dropping the page cache needs root on the host.

Ratio musl/glibc on the 240 MiB file: observed range **1.05 to 1.11x** across two passes (11-run medians 30.76 / 29.15 = 1.055x;
earlier 7-run means 32.2 ms vs 29.0 ms = 1.11x). Limit is 1.5x. Peak RSS about 254 MiB (musl) vs 258 MiB (glibc): the file is mmapped. mimalloc was not needed and was not tried.
The 1 KiB rows show rule compile plus process start is about 9 ms and roughly equal in both.

## Decision
All pass criteria met: both targets static, both match (host, qemu-aarch64, Debian 12 VM), musl <= 1.5x glibc.
W2's scanner worker is a mode of the single static `lineage` binary.

W2 must re-measure musl vs glibc (and mimalloc) on a realistic multi-rule set, with regex rules and mixed-content data, before
quoting any throughput or "lightweight" number (P7). The 1.05 to 1.11x range above comes from a single-literal rule on random data only.

## Concerns
- Workload is one literal rule on random data; the scan is dominated by mmap page faults and SIMD literal search, so allocator-heavy
  workloads (many regex rules, large rule sets) are untested. If W2 later sees musl slowness, the `mimalloc` feature is already wired in the crate.
- Binary is ~30 MB unstripped (strip = false); stripped size not measured.
- Building x86_64 musl on NixOS needs a musl C cross compiler for wasmtime's build script; zigbuild avoids that (aarch64 build needed nothing extra).
- aarch64 binary was only run under qemu-user, not on real arm64 hardware or a VM.

## 2026-12-01: K-AV-1, measurement half (W2 Task 13 step 4)

Host: NixOS, kernel 7.3.6, 16 cores, shared with other build agents. During the runs `vmstat` showed 79-87% CPU idle and no
swap traffic (`si`/`so` 0); the 1-minute load average was about 12 from other agents' builds, so treat the times as noisy.
Commit `d490ff4` (branch `w2-build`), default `release` profile for both binaries:

- musl: `target/x86_64-unknown-linux-musl/release/trueroot`, the static binary `cargo xtask vmtest` builds with
  `cargo zigbuild --release` (stripped).
- glibc: `cargo build --release -p trueroot --bin trueroot` (dynamic, glibc 2.44).

**Time.** `hyperfine 2.0.0 -N` of `trueroot scan-worker --self-test` (whole process: start, compile one literal rule, scan two
short buffers, exit). This is start-up plus compile cost, not scan throughput.

| pass | runs | musl mean ± σ | glibc mean ± σ | musl/glibc |
|---|---|---|---|---|
| 1 | 50 (warmup 5) | 4.6 ms ± 0.8 | 4.3 ms ± 0.6 | 1.07 |
| 2 | 200 (warmup 10) | 4.0 ms ± 0.6 | 4.5 ms ± 0.8 | 0.89 |

Within the 1.5× limit on both passes; the two passes disagree on which is faster, so the difference is inside the noise.

**Memory.** `VmHWM` of one real worker (`spawn_worker` from `av::manager`, run as the invoking user, so no uid drop) read from
`/proc/<pid>/status` right after its hello, that is after it compiled the rules it was sent, three starts each. The probe was a
throwaway example program, not committed.

| rules compiled | musl `VmHWM` | glibc `VmHWM` |
|---|---|---|
| (a) bundled rules only (`assets/av/trueroot.yar`, one rule) | 17192-17196 kB | 19044-19084 kB |
| (b) third-party rule set | not measured | not measured |

Third-party rule sets not measured: `TRUEROOT_AV_BENCH_RULES` was unset. aarch64 not measured. K-AV-1 stays open.
