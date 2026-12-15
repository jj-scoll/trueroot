# 03 — Kernel prevention primitives, application allowlisting, and how universal they are

Researcher slice 3 of 6. Date: 2026-11-24.
Reader: the person designing a universal, single-binary, Rust, open-source Linux endpoint agent that blocks rather than only alerts. Doc type: research report with a design recommendation. Out of scope: commercial EDR product comparison, detection content, and userspace telemetry (other slices cover those).

**Evidence labels.** **[V]** = verified: I read the primary source myself, usually the distro's own kernel config file in its packaging git repo, fetched with curl and grepped on 2026-11-24. **[I]** = inferred: my reasoning, or a claim I only saw in a search-engine summary and did not read at the source. Source numbers `[Sn]` point to section 6.

**Method note.** The distro matrix is built from the kernel config files that each distro's packaging repo ships: Arch GitLab, Fedora dist-git, CentOS Stream GitLab, Debian salsa, Ubuntu Launchpad git, openSUSE kernel-source, Alpine aports, and nixpkgs. I cross-checked these against observed `/sys/kernel/security/lsm` values from a community snapshot repo [S14], and against this machine (kernel 7.3.5, NixOS). A config file shows what a distro *builds*. The active LSM list can still be changed by `lsm=` or `security=` on the kernel command line, so where a distro's installer or module system sets the command line, I checked that too (NixOS, openSUSE).

---

## 0. Headline findings (the five things that matter)

1. **The BPF-LSM can be built almost everywhere, and in late 2026 it is active by default on most current releases.** `CONFIG_BPF_LSM=y` is set on every mainstream distro I checked except Alpine 3.22. `bpf` is in the default LSM order on Fedora, RHEL/Alma/Rocky 9 and 10, Debian 12 and 13, Ubuntu **26.04**, openSUSE Tumbleweed, SLES 15 SP7 and 16, Arch, NixOS, and AL2023 (observed on 6.1). **The holdouts are Ubuntu 22.04, Ubuntu 24.04 (GA kernel), and Alpine 3.23 and 3.24.** On those, BPF-LSM is built but needs `lsm=...,bpf` plus a reboot. [V: S1–S14]
2. **Ubuntu added `bpf` to CONFIG_LSM in 26.04** (kernel 7.0.0-39.39, LP #2166235). That removes the biggest single objection to a BPF-LSM-first design, because 24.04 is still the largest installed base. [V: S12]
3. **fanotify permission events are the only exec-blocking primitive that works on literally every distro**, and `FANOTIFY_ACCESS_PERMISSIONS=y` is set everywhere I checked. They have no kernel-side timeout, though: a stalled daemon freezes every process that touches a marked file. If the daemon closes its fd, pending events are *allowed*, so it fails open. [V: S30, S32]
4. **The newest primitives make an in-kernel, content-addressed allowlist possible with no userspace round-trip on the hot path:**
   - `bpf_ima_file_hash` (5.18)
   - `bpf_get_fsverity_digest` (6.8)
   - `bpf_get_file_xattr` (6.8)
   - `bpf_set_dentry_xattr` (6.15)
   - `bpf_verify_pkcs7_signature` (6.1)
   - signed BPF programs (6.18)

   Nobody has productised that combination for general-purpose distros. Ona "Veto" (early access) is the closest: SHA-256 exec enforcement at the BPF-LSM. [V: S24–S26; S50]
5. **The package-manager trust story is uneven:**
   - dpkg stores only **MD5** per file and no sizes. fapolicyd's own source says so.
   - apk stores **SHA-1** (or SHA-256 truncated to 160 bits).
   - pacman stores **SHA-256** in an unsigned mtree.
   - rpm stores SHA-256 inside a **signed header**, and RHEL 9+ also ships per-file IMA signatures.
   - Nix stores a NAR SHA-256 *per store path*, not per file.

   No tool re-anchors all of these to signed repo metadata. [V: S34, S41–S44, S46]

---

## 1. Primitives table

"Fails open / closed" means what happens when the enforcing component (daemon, policy, or key) is missing or dead.

| Primitive | What it can block | Min kernel | Fails open or closed | Notes | Source |
|---|---|---|---|---|---|
| **BPF-LSM** (`BPF_PROG_TYPE_LSM`) | Anything with an LSM hook: exec (`bprm_check_security`, `bprm_creds_for_exec`), `file_open`, `mmap_file`, `file_mprotect`, `kernel_read_file` (modules and firmware), `sb_mount`, `bpf`, `ptrace_access_check`, `task_kill`, socket ops, and more. 277 hooks in 7.3 (229 in 5.7). A short denylist of hooks cannot be attached. | 5.7 [V] | **Depends on lifetime.** Links pinned in bpffs persist after the agent dies, so enforcement continues and fails *static*. Unpinned links detach when the fd closes, so it fails *open*. If `bpf` is not in `lsm=`, nothing attaches at all. | Sleepable hooks (`bprm_check_security`, `file_open`, `mmap_file`, `kernel_read_file`, `sb_mount`, and others) can call `bpf_ima_file_hash` and the xattr kfuncs. `file_mprotect` is *not* sleepable. `BPF_LSM_CGROUP` came in 6.0 [I]. | S24, S21 |
| BPF-LSM helpers and kfuncs for content identity | Lets the program decide on file *content*, not path | `bpf_ima_inode_hash` 5.11, `bpf_ima_file_hash` 5.18, `bpf_verify_pkcs7_signature` 6.1, `bpf_get_fsverity_digest` and `bpf_get_file_xattr` 6.8, `bpf_path_d_path`/`bpf_get_dentry_xattr`/`bpf_get_task_exe_file` by 6.12, `bpf_set_dentry_xattr`/`bpf_remove_dentry_xattr` 6.15 [V] | n/a | The IMA hash helpers need `CONFIG_IMA`, which **Arch and Alpine do not set** [V]. The xattr kfuncs are LSM-only and restricted to `user.*` / `security.bpf.*` names [I: S25 summary]. | S24, S25 |
| **Signed BPF programs** | Unsigned or tampered BPF loads, if an LSM gates on the verdict | 6.18 [V] | The kernel only records a verdict. Unsigned programs still load unless an LSM (BPF-LSM or a future IPE rule) denies them. | The signature covers a libbpf **light-skeleton loader** plus a frozen metadata map, because CO-RE relocation makes the final bytes unsignable. Hornet (the alternative PKCS#7 LSM) was merged to lsm/dev in May 2026 but is **not in mainline as of 7.4-rc4** [V: 404 on `security/hornet`]. | S26, S27, S28 |
| BPF token | Delegating BPF to unprivileged or container contexts | 6.9 [V] | n/a | Relevant to running the agent's loader in a reduced-privilege container. | S24 (token.c presence) |
| **fanotify permission events** (`FAN_OPEN_PERM`, `FAN_ACCESS_PERM`, `FAN_OPEN_EXEC_PERM`) | open, read, and exec of marked files (mount, filesystem, or inode marks) | 2.6.37 for open/access [I]; `FAN_OPEN_EXEC_PERM` **5.0** [V]; `FAN_PRE_ACCESS` (pre-content, HSM) **6.14** [V]; custom deny errno (`FAN_DENY_ERRNO`) 6.13 with `FAN_CLASS_PRE_CONTENT` [V: man page] | **Fails open on fd close or daemon death** ("outstanding permission events will be set to allowed"). **No timeout while the daemon is alive but stalled**, so every process touching marked files blocks and the host effectively hangs. | Real incidents: a Red Hat vmcore with 8,580 tasks stuck on one group [I: S33 summary], and Kubescape's node freeze, where they added a gatekeeper process in its own cgroup with a ~1 s deadline that fails open [V: S32]. No `mmap(PROT_EXEC)` event of its own (only the open). Network filesystems' remote changes are not seen. A mount mark misses access through bind mounts. | S30, S31, S32 |
| **fapolicyd** | exec and open of untrusted files (via fanotify) | needs `FAN_OPEN_EXEC_PERM` (README says 4.20+) | Inherits fanotify behaviour. systemd `WatchdogSec=10s` and `Restart=on-failure`. A permissive mode exists. The README warns that ptrace/strace/gdb on it can deadlock the system. | Trust backends: rpmdb, a file list, **debdb (dpkg MD5)**. Integrity modes: size, IMA xattr, or SHA-256. Latest is v2.0.2 (2026-10-14). | S34 |
| **IMA appraisal** | exec, mmap, or open of files whose `security.ima` hash or signature fails | ~3.7 [I] | **Closed** (EACCES) under `ima_appraise=enforce`, which is the default when appraisal is enabled. `log` and `fix` modes exist. | Needs xattrs, a policy (`ima_policy=appraise_tcb`/`secure_boot`, or a custom one) and keys. RHEL 9+ signs every package file, and `rpm-plugin-ima` writes the xattrs [I: S46]. Practical only where the vendor signs files. | S22, S46 |
| **IPE** (Integrity Policy Enforcement) | EXECUTE, FIRMWARE, KMODULE, KEXEC_IMAGE/INITRAMFS, POLICY, X509_CERT | 6.12 [V via nixpkgs `whenAtLeast "6.12"`] | Policy is enforced by default once activated. Without a boot policy, IPE is inert until one is loaded. Policies must be PKCS#7-signed against the system keyring and cannot roll back. | Properties: `boot_verified`, `dmverity_roothash`/`dmverity_signature`, `fsverity_digest`/`fsverity_signature`. The docs themselves say it is "not suited to general-purpose computing yet", that most packaged executables are unsigned, and that it cannot see JIT/anonymous memory or scripts unless the interpreter uses `AT_EXECVE_CHECK`. | S37 |
| **fs-verity** | Silent modification of a file; reads of tampered blocks return EIO or SIGBUS | ext4/f2fs 5.4, btrfs 5.15 [V] | Closed (I/O errors) | **Not supported on XFS** (not listed in the 7.4-rc docs), and XFS is the default filesystem on RHEL, Alma, Rocky and AL2023. **Not built in AL2023's 6.1 kernel** [V: S14 config]. Can be enabled in place on an existing file, which makes it read-only. | S38, S14 |
| **dm-verity** | Any change to a verified block device | 3.4 [I] | Closed (EIO, or panic/restart if configured) | Only fits immutable or A/B images (Flatcar, Bottlerocket, ChromeOS, Fedora Atomic composefs). Built as a module (`=m`) on every distro checked. | S1–S6 |
| **Landlock** | Self-imposed sandbox: filesystem, TCP, UDP (ABI 10), signals and abstract UNIX sockets, capabilities and namespaces (ABI 12) | ABI 1 = 5.13, 2 = 5.19, 3 = 6.2, 4 = 6.7, 5 = 6.10, 6 = 6.12, 7 = 6.15 (audit), 8 = 7.0 (TSYNC), 9 = 7.1, 10 = 7.2, 11 = 7.3, 12 = 7.4-rc [V: `syscalls.c` per tag] | Closed for the sandboxed process | **A process can only restrict itself**, so it is a launcher primitive, not a host-wide one. Not built on AL2023 6.1, not compiled into RHEL 9 before 9.6 [I: S55], and **compiled but not in the default `CONFIG_LSM` on SLES 15 SP7** [V]. | S23 |
| SELinux / AppArmor | Everything their policies cover | — | Closed in enforcing mode | A good base layer, but policy writing is distro-specific. AL2023 ships SELinux **permissive** by default [I: S16 summary]. Arch and Alpine have no MAC active by default [V]. | S1–S16 |
| **seccomp** (filters, `SECCOMP_RET_USER_NOTIF` since 5.0) | Syscalls of a process tree that installed it | 3.5 / 5.0 [I] | Closed for that process | Per-process only. User-notify has pointer-argument TOCTOU. Useful for sandboxing high-risk children (agent tools, browsers), not host-wide. | — |
| **USBGuard** | USB device authorization | sysfs `authorized_default` [I] | `ImplicitPolicyTarget=block` by default. **`RestoreControllerDeviceState=true` restores permissive defaults on daemon shutdown**, which is an acknowledged bypass. | Packaged in Debian bookworm, trixie and sid [V], and in Fedora/RHEL [I]. | S40, S35 |
| **Lockdown LSM** | integrity mode: module signing, /dev/mem, kexec, `bpf_probe_write_user`, and so on. confidentiality mode additionally: **kprobes, `bpf_probe_read_kernel`, perf, tracefs** | 5.4 [I] | Closed | **`lockdown=confidentiality` breaks kprobe- and probe_read-based EDRs.** BPF-LSM and fentry programs that use BTF-typed pointer access should keep working [I]. Built everywhere checked. | S29 |
| `AT_EXECVE_CHECK` + `SECBIT_EXEC_RESTRICT_FILE` | Lets interpreters ask the kernel "would exec of this script be allowed?" | 6.14 [V] | n/a (cooperative) | The only clean answer to the script-interpreter hole. Needs interpreter adoption; I could not verify which interpreters have adopted it. | S39 |
| **eBPF CO-RE / BTF portability** | — | BTF in vmlinux: `DEBUG_INFO_BTF=y` everywhere checked [V] | — | Rust options: **aya 0.16.0** (2026-10-28, pure Rust, has `Lsm`, `LsmCgroup`, `FEntry` program types [V]) and **libbpf-rs 0.27.2** (2026-09-25) [V]. Signed BPF needs libbpf's light-skeleton generator. I found no gen_loader equivalent in aya [I], so a signed-loader path today means libbpf-rs or bpftool. | S52, S26 |

---

## 2. Distro reality matrix

Legend: **BPF-LSM OOTB** = `bpf` is in the built-in `CONFIG_LSM` (or in the distro's installer or module-set `lsm=`), so it works with no boot-parameter change. "param" means `CONFIG_BPF_LSM=y` but `lsm=...,bpf` plus a reboot is needed. fanotify = `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`.

| Distro (current) | Kernel | `CONFIG_BPF_LSM` | `bpf` in default LSM list? | BTF | fanotify perm | Default major LSM | Other notable | Evidence |
|---|---|---|---|---|---|---|---|---|
| **Ubuntu 22.04 LTS** | 5.15 GA (5.15.0-154) | y | **No → param** (`landlock,lockdown,yama,integrity,apparmor`) | y (amd64) | y | AppArmor | Landlock active | [V] S11; runtime matches S14 |
| **Ubuntu 24.04 LTS** | 6.8 GA (6.8.0-90) | y | **No → param** (same list) | y | y | AppArmor | HWE kernels from 25.10/26.04 probably inherit the newer list [I] | [V] S10; runtime `lockdown,capability,landlock,yama,apparmor` S14 |
| **Ubuntu 26.04 LTS** ("resolute") | **7.0** (7.0.0-45) | y | **Yes** (`landlock,lockdown,yama,integrity,apparmor,bpf`, since 7.0.0-39.39, LP #2166235) | y | y | AppArmor | IPE=y but not in the list | [V] S12 (master-next branch); runtime not observed |
| **Debian 12 bookworm** | 6.1 | y | **Yes** (`…,apparmor,selinux,smack,tomoyo,bpf`) | y (amd64) | y | AppArmor | IMA_APPRAISE=y | [V] S13; runtime `…,apparmor,tomoyo,bpf` S14 |
| **Debian 13 trixie** | 6.12 | y | **Yes** (`…,tomoyo,bpf,ipe`) | y (amd64) | y | AppArmor | IPE in the list | [V] S13 |
| **RHEL 9 / Alma 9 / Rocky 9** | 5.14 + backports | y | **Yes** (`landlock,lockdown,yama,integrity,selinux,bpf`) | y | y | SELinux (enforcing) | `lsm` program type listed in RHEL 9.5's `bpftool feature` table [V]. Red Hat states no explicit support tier for BPF-LSM [I]. Landlock only from 9.6 [I]. | [V] S3 (c9s); runtime 9.2 `lockdown,capability,yama,selinux,bpf` S14; S18 |
| **RHEL 10 / Alma 10 / Rocky 10** | 6.12 | y | **Yes** (`lockdown,yama,integrity,selinux,bpf,landlock`) | y | y | SELinux | IPE not built | [V] S4 (c10s). Kernel version from RHEL 10 GA knowledge [I] |
| **Fedora 43 / 44** | 7.3.6 | y | **Yes** (`lockdown,yama,integrity,selinux,bpf,landlock,ipe`) | y | y | SELinux | IMA_APPRAISE=y, IPE in the list | [V] S2 (f43, f44, rawhide) |
| **Amazon Linux 2023** | 6.1 default; 6.12 and 6.18 optional | y | **Yes** on 6.1 (`…,selinux,smack,tomoyo,apparmor,bpf`); 6.12 and 6.18 **unknown** | y | y (6.1) | SELinux, **permissive** by default | **No Landlock and no fs-verity on 6.1** | [V] S14 config and runtime `lockdown,capability,yama,safesetid,selinux,bpf`; S15 kernel list; S17 shows BPF-LSM code in all three |
| **openSUSE Tumbleweed** | 7.3.6 | y | **Yes** (`…,apparmor,selinux,smack,tomoyo,bpf`) | y | y | Config says AppArmor, but **new installs since 20250211 use SELinux enforcing** via `security=selinux selinux=1`. That does not remove `bpf` [I]. | IMA_APPRAISE=y, no IPE | [V] S6 (stable branch); S19; S20 [I] |
| **SLES 16 / Leap 16** | 6.12 | y | **Yes** (`landlock,lockdown,yama,integrity,selinux,bpf`) | y | y | SELinux | — | [V] S6 (SL-16.0) |
| **SLES 15 SP7 / Leap 15.6** | 6.4 | y | **Yes** (`integrity,apparmor,selinux,bpf`) | y | y | AppArmor | **Landlock and lockdown compiled but not in the list** | [V] S6 (SLE15-SP7) |
| **Arch** | 7.3.6 | y | **Yes** (`landlock,lockdown,yama,integrity,bpf`) | y | y | **None** (DAC) | **No IMA**, so no `bpf_ima_file_hash`. IPE=y but not in the list. | [V] S1; runtime (old 6.2 snapshot) `capability,landlock,lockdown,yama,bpf` S14 |
| **Alpine 3.23 / 3.24** | 6.18 LTS (6.18.64 / .65) | y | **No → param** (`landlock,lockdown,yama,loadpin,safesetid,integrity`) | y | y | None | **No IMA** (`CONFIG_INTEGRITY` not set). musl. | [V] S5 |
| **Alpine 3.22** | 6.12 LTS | **not set** | n/a: **no BPF-LSM at all** | y | y | None | fanotify is the only exec-gating option | [V] S5 |
| **NixOS 25.11 / 26.05** | default 6.12 / 6.18 (7.3 = `linux_latest`) | y (`BPF_LSM = option yes`) | **Yes**, via the NixOS module: `security.lsm` defaults to `landlock,yama` plus `bpf` forced last, emitted as `lsm=` | y | y | None by default (AppArmor if enabled) | IPE=y but not in the default list. The module comment cites an AppArmor/BPF ordering regression between 6.12 and 6.18 (nixpkgs PR 533428). | [V] S7, S8, S9; this host's `/sys/kernel/security/lsm` = `lockdown,capability,landlock,yama,bpf,ima` [V: S54] |
| *Flatcar (ref)* | 6.1 (snapshot) | ? | **No** (runtime `lockdown,capability,selinux`) | ? | ? | SELinux | — | [V] S14 (old snapshot) |
| *Google COS / Talos (ref)* | 6.1 / 6.12 | y | Yes (runtime shows `bpf`) | ? | ? | AppArmor / SELinux | — | [V] S14 |

**Matrix takeaways**

- **A one-time `lsm=` edit is needed on:** Ubuntu 22.04, Ubuntu 24.04 (GA), Alpine 3.23 and 3.24, and Flatcar. **BPF-LSM is not possible on:** Alpine 3.22. Everything else works out of the box. [V]
- **The `lsm=` edit is fiddly to do safely.** It must preserve the existing order and keep the major LSM first, because the 6.12–6.18 AppArmor-before-BPF ordering issue that NixOS hit shows order matters [V: S8]. It also has to be done through each bootloader: grub drop-ins on Debian and Ubuntu, `grubby` on RHEL, systemd-boot or UKI cmdlines, `zipl` on s390x. I found no tool that does this portably. Oracle's UEK notes confirm that people historically had to edit the boot cmdline by hand [I: S53].
- **The baseline for in-kernel content hashing (`bpf_ima_file_hash`, 5.18 plus `CONFIG_IMA`)** is met by Ubuntu 24.04+, Debian 12+, Fedora, Tumbleweed, SLES 16, AL2023 and RHEL 10 [V configs; RHEL 9 backport status I]. It is **not met by Arch or Alpine** (no IMA), or by Ubuntu 22.04 GA (5.15).
- **The baseline for persistent in-kernel file tagging (`bpf_set_dentry_xattr`, 6.15)** is met only by Ubuntu 26.04, Fedora, Tumbleweed, Arch, Alpine 3.23+, NixOS 26.05 and AL2023 with kernel6.18. It is **not met by Debian 13, RHEL 10, SLES 16 or Ubuntu 24.04** (all 6.8 to 6.12). [V kernel versions]

---

## 3. Package-manager trust sources (for an allowlist)

| Package manager | Per-file data stored locally | Hash algorithm | What is signed | Trust as an allowlist anchor | Source |
|---|---|---|---|---|---|
| **dpkg** (Debian, Ubuntu) | `/var/lib/dpkg/info/<pkg>.md5sums` | **MD5 only, no sizes.** fapolicyd's code comment says dpkg provides no SHA-256 or sizes. | Not the .deb itself (debsig is rarely used [I]). Signed `InRelease` → `Packages` (SHA-256 of the .deb) → the .deb contains the md5sums. | **Weak on disk.** Root can rewrite md5sums, and MD5 is collision-broken. fapolicyd's debdb backend checks MD5 and then records local SHA-256 and size, and accepts the residual collision risk. Better: re-derive SHA-256 from .debs fetched by their signed `Packages` hash. | S34 (md5-backend.c, deb-backend.c), S42 |
| **rpm** (RHEL, Fedora, SUSE, AL2023) | rpmdb headers include per-file digests (SHA-256 on modern distros [I]) | SHA-256 | The **header is signed** (OpenPGP), and rpmdb keeps the signature, so it can be re-verified offline. RHEL 9+ and Fedora ship **per-file IMA signatures** in packages, written to `security.ima` only if `rpm-plugin-ima` is installed [I: S46]. RPM 6.0 (Sep 2025; 6.0.1 Dec 2025) adds the v6 format (SHA-512/SHA3-256, multiple signatures) with enforcing checks by default upstream, but **Fedora 43 kept v4 and legacy (non-enforcing) mode** [I: S45]. | **Strongest.** The signed header chains each file hash to the vendor key, and IMA signatures can be checked by the kernel itself. | S45, S46 |
| **pacman** (Arch) | `/var/lib/pacman/local/<pkg>/mtree` (gzip mtree) | **SHA-256** (makepkg emits `sha256` only; md5 is no longer in the options) | The package file has a detached signature checked at install. **The local mtree is not signed.** | Medium. Re-derive by re-fetching the signed package from cache or mirror. | S41 |
| **apk** (Alpine) | `/lib/apk/db/installed`: `Z:` line per file | **SHA-1** (`Q1` base64), or SHA-256 truncated to 160 bits for newer packages; apk v3 ADB holds content hashes | RSA signature over the control segment, which hashes the data. Alpine 3.23 moved to apk-tools v3, but packages and indexes are still v2 format [I]. | Weak to medium (SHA-1 or 160-bit). Re-derive from signed packages. | S43 |
| **Nix** (NixOS) | `/nix/var/nix/db/db.sqlite` `ValidPaths(hash, sigs, ca…)` | SHA-256 of the **NAR of the whole store path**, not per file | Binary-cache narinfo is signed (ed25519); `sigs` is stored locally | **Different model.** Trust the store path: `/nix/store` is a read-only bind mount, only nix-daemon writes, and paths are immutable. Allowlist by store-path prefix plus a verified narHash at registration time, rather than per-file hashes. Per-exec rehashing is pointless. | S44 |
| Flatpak / Snap | OSTree commit (SHA-256 content-addressed, signed); snap squashfs (signed assertions) [I] | SHA-256 | Commit or assertion signatures | Strong but separate; treat as their own trust roots. | — |
| Third-party "known good" feeds | CIRCL hashlookup: NSRL plus Ubuntu, CentOS, EPEL, Kali, openSUSE, Snap (MD5/SHA-1/SHA-256 API; SHA-1 Bloom filter ~700 MB, monthly). **No Debian, Alpine or Arch listed.** | — | — | Useful offline reputation; not an authorisation anchor. | S47 |

**Developer-built binaries.** This is the hard case: no package manager knows them. Options, from weakest to strongest:

1. **Path rules** (`~/.cargo/bin`, `target/`). These are trivially bypassable: Ona showed agents bypassing path deny rules through `/proc/self/root/...` and `ld.so` [V: S50].
2. **User-confirmed hash pinning.** This works but creates prompt fatigue.
3. **Transitive or provenance allowlisting.** Files written by an allowlisted toolchain (linker, `rustc`, `go`, `cc`) are auto-allowed on that host. This is exactly Santa's `ALLOWLIST_COMPILER` plus `EnableTransitiveRules` on macOS (rules are local and expire after 6 months). Santa 2026.9 fixed the `cargo run`/`go run` "exec right after write" case [I: S48 summary]. **Nothing like this exists on Linux** [I: searched; none found]. Section 5, gap G3.
4. **Signing.** Developers sign with a local key enrolled in a keyring, using IMA or fs-verity signatures. Strong, but high friction.

---

## 4. Most portable prevention design (tiered, with graceful degradation)

### 4.1 Conventional approach (the thing to beat)

There are two conventional approaches today:

- **(a) fapolicyd-style:** a userspace fanotify allowlist backed by the rpmdb.
- **(b) Tetragon/Falco-style:** a kprobe or tracepoint sensor that sends SIGKILL after the fact, with optional `bpf_override_return`. Tetragon's own docs say a Signal action must be paired with Override, or the operation still completes [I: S51].

What fails:

- (a) hangs the host when the daemon stalls, cannot see `mmap` of libraries independently, and its trust DB is MD5-based on Debian.
- (b) is post-hoc and path-based, needs `CONFIG_BPF_KPROBE_OVERRIDE`, and dies under `lockdown=confidentiality` [V: S29, kprobes are a confidentiality reason].

### 4.2 Options generated

| # | Option | Move that produced it | Origin chain | Evidence | Kill criterion (cheapest test) |
|---|---|---|---|---|---|
| A | **Trusted Path Execution (TPE) via BPF-LSM.** Exec and `mmap(PROT_EXEC)` are allowed only from files whose directory chain is root-owned and not group- or world-writable, on mounts not writable by users. No hashing on the hot path. | **Revival** | grsecurity TPE (an out-of-tree patch, long abandoned by mainline users) is cheap to express as a ~100-line `bprm_check_security`/`mmap_file` BPF-LSM program. It now runs on stock kernels everywhere `bpf` is in the LSM list. | PROVEN-PARTS. The hooks and `bpf_path_d_path` are documented [V]. The assembly as a product is novel [I]. | Run a 24 h bpftrace or BPF-LSM *audit-only* program on a dev box and a server, counting execs from user-writable paths. If dev boxes show hundreds of distinct binaries per day (venvs, `node_modules/.bin`, `~/.cargo/bin`), TPE alone is unusable on dev machines. Cost: 1 hour. |
| B | **Content-addressed in-kernel allowlist with a signed-provenance trust feed.** The verdict lives in a BPF inode-storage cache. On a miss, the program uses `bpf_get_fsverity_digest` where verity is on, else `bpf_ima_file_hash`. Trust comes from per-file SHA-256 re-derived from *signed repo metadata* for dpkg, rpm, pacman and apk, plus Nix store paths. | **Combination** + **first principles** | fapolicyd proves the policy model; Ona Veto proves SHA-256 at the BPF-LSM. Combining the 5.18 and 6.8 hash kfuncs removes fapolicyd's userspace round-trip, and therefore its hang mode. | PROVEN-PARTS. The novel parts are the cross-distro trust DB and the cold-miss path. | Measure `bpf_ima_file_hash` latency inside `bprm_check_security` for a cold 150–300 MB binary (Electron, a JetBrains JVM). If p99 is over ~200 ms, cold misses need asynchronous pre-hashing at install time (a dpkg/rpm/pacman hook) instead. Cost: half a day. |
| C | **Provenance / transitive allowlisting: a Linux Mark-of-the-Web.** BPF-LSM tracks the process lineage of every *writer*. A file created or modified by an untrusted lineage (browser, `curl`, AI agent, `pip` from a non-index source) gets a `security.bpf.provenance` xattr via `bpf_set_dentry_xattr` (6.15+), or an inode-storage entry plus a userspace-persisted shadow on older kernels. Exec of a quarantined file is denied or requires approval. Files written by allowlisted toolchains (the linker, `rustc`, `go`) inherit "locally built, trusted". | **Cross-domain transfer** (macOS Gatekeeper `com.apple.quarantine`, Windows MotW `Zone.Identifier`, Santa transitive rules) | macOS and Windows both gate execution on *where bytes came from*. Linux browsers once wrote `user.xdg.origin.url`, but Chromium removed it, reportedly because *no security tool used it* [I: S49]. Kernel 6.15 now lets an LSM program write its own xattr namespace. | PROVEN-PARTS (6.15+), EXPERIMENTAL on older kernels | Write a 50-line aya LSM program that tags files on `file_open` with `FMODE_WRITE` from a tagged task, then check two things: the tag survives `cargo build`'s write-to-temp-then-rename and hardlink into `target/`, and the tag survives `cp` (it should not, because a copy is a new write by the copier's lineage, which is the desired behaviour). Cost: 1 day. |
| D | **fanotify tier with fail-static engineering.** A gatekeeper process in its own cgroup with a bounded deadline, the verdict cache keyed on (dev, ino, ctime, i_version), and allow-on-deadline. | Conventional; hardened using Kubescape's lessons | fapolicyd plus ClamAV onaccess plus Kubescape PR #41 | SHIPPED (fapolicyd on RHEL; Kubescape's design is an unmerged PR) | n/a: this is the floor. It covers Alpine 3.22 and any host where `lsm=` cannot be changed. |
| E | **Reframe: contain the risky process trees instead of judging every exec.** The agent launches or adopts browsers, AI agents and package installs inside Landlock (ABI-probed) plus seccomp sandboxes, and BPF-LSM enforces that they cannot exec outside their quarantine. | **Reframe** | The requirement "block bad binaries" becomes "bad binaries can only come from a few process trees, so box those trees". This matches broodhall's existing focus on AI-agent tool calls. | PROVEN-PARTS. Landlock is self-applied, so it needs a launcher or wrapper. | Can the agent apply restrictions to an *already-running* process tree? Landlock cannot [V: S23]. If adoption-after-start is required, this collapses into BPF-LSM per-cgroup policy (`BPF_LSM_CGROUP`, 6.0) rather than Landlock. Cost: a reading exercise. |

### 4.3 Recommendation: C + A on BPF-LSM, B as the trust feed, D as the floor

**Recommend C+A as the differentiated core** ("provenance-gated TPE"). Reasons:

- It matches the threat that actually matters on Linux endpoints: code that *arrived* via a browser, an agent, `curl | sh`, or a dependency.
- It needs no per-exec hashing.
- It degrades cleanly.
- It is the one thing macOS and Windows have and Linux lacks.

B supplies the "is this package-owned" signal and server-mode strict allowlisting. D keeps the agent universal.

**What would change my mind:**

- If the A kill-test shows that dev boxes routinely execute many *root-owned but untrusted* binaries (for example from `sudo make install` into `/usr/local`), TPE's signal is weak. B would then have to be the core, and its cold-miss latency becomes the critical risk.
- If the C kill-test shows cargo or go tooling breaks the tag in ways lineage tracking cannot repair, C falls back to Santa-style "rule created on close-after-write by toolchain" in userspace, which is weaker.

**Fallbacks:** if C is too noisy, B in audit-then-enforce mode. If BPF-LSM is unavailable, D.

**Capability probe and tier selection** (run at agent start, re-run on kernel change):

```
probe():
  bpf_active      = "bpf" in /sys/kernel/security/lsm
  bpf_built       = BTF has bpf_lsm_bprm_check_security    # works w/o /proc/config.gz
  btf             = /sys/kernel/btf/vmlinux exists
  ima_hash        = kernel>=5.18 && "ima"/"integrity" active
  verity_kfunc    = BTF has bpf_get_fsverity_digest        # 6.8
  xattr_tagging   = BTF has bpf_set_dentry_xattr            # 6.15
  signed_bpf      = kernel>=6.18
  landlock_abi    = landlock_create_ruleset(NULL,0,VERSION)
  fanotify_exec   = fanotify_init(FAN_CLASS_CONTENT) && mark FAN_OPEN_EXEC_PERM ok
  lockdown        = /sys/kernel/security/lockdown
  ipe_active      = "ipe" in lsm list

tier:
  T3  bpf_active && xattr_tagging && (verity_kfunc||ima_hash) -> C(persistent)+A+B(in-kernel hash)
  T2  bpf_active && (ima_hash||verity_kfunc)                  -> C(inode-storage + userspace shadow)+A+B
  T1  bpf_active                                              -> A + C(volatile) + B via userspace hash on miss (bounded)
  T0b bpf_built && !bpf_active                                -> D now; offer `agent enable-bpf-lsm` (lsm= edit, reboot)
  T0  fanotify_exec                                           -> D only (fail-open on deadline; loud health signal)
  Tx  nothing                                                 -> detect-only, report "prevention unavailable"
```

**Hot path (T2 and T3):**

```
 execve / mmap(PROT_EXEC)
        |
  [BPF-LSM bprm_check_security | mmap_file]  (pinned link: survives agent crash = fail-static)
        |
  inode_storage[ino] verdict? --hit--> ALLOW / DENY (0 syscalls to userspace)
        | miss
  provenance tag (xattr security.bpf.prov or inode_storage) == QUARANTINED? --> DENY + ringbuf event
        |
  TPE check (dir chain root-owned, not user-writable)? --yes--> ALLOW, cache
        | no
  content id: fsverity digest (6.8) or bpf_ima_file_hash (5.18)
        |
  trust_map[sha256] (fed by userspace from signed repo metadata + local toolchain rules)
        |--hit--> ALLOW, cache
        |--miss-> policy: DENY (strict) | ALLOW+event (learning)    # never wait on userspace
```

**Self-protection, loaded alongside:** BPF-LSM programs on `bpf` (deny `BPF_LINK_DETACH` and pin removal except by the agent's signed loader), `task_kill` and `ptrace_access_check` against the agent PID, `inode_unlink` on `/sys/fs/bpf/agent/*`, and `kernel_read_file` for modules if desired. Root can still reboot with a different cmdline. Only Secure Boot plus a UKI-locked cmdline closes that, and the design should say so honestly. [I]

**First milestone (about 1–2 weeks of work, one engineer):**

1. An aya-based `agentd` that runs `probe()` and prints the tier → verify: run on this NixOS 7.3 box (expect T3) and on an Ubuntu 24.04 VM (expect T0b).
2. A BPF-LSM `bprm_check_security` + `mmap_file` program in **audit mode**, emitting ringbuf events with provenance and TPE verdicts into the existing Rust Sigma engine as ECS process events → verify: a 24 h audit on a dev box gives the A and C kill-test numbers.
3. `agent enable-bpf-lsm`: reads the current `/sys/kernel/security/lsm`, appends `bpf` at the end (the order NixOS chose after the AppArmor regression), and writes a grub drop-in, BLS entry, or `grubby` args → verify: on Ubuntu 22.04, 24.04 and Alpine 3.24 VMs, after reboot the lsm list contains `bpf` and the original order is preserved.

---

## 5. Gaps we could fill

| ID | Gap | Who suffers | Evidence | Why unfilled | Fit with assets | Difficulty |
|---|---|---|---|---|---|---|
| **G1** | **Portable, safe BPF-LSM enablement plus a capability probe.** One command that detects the bootloader and distro, appends `bpf` without reordering the major LSM, and reports exactly which prevention tier the host supports. | Every eBPF security tool user on Ubuntu 22.04/24.04 (the largest server and desktop base), Alpine and Flatcar | Ubuntu ≤24.04 and Alpine lack `bpf` in CONFIG_LSM [V: S10, S11, S5]. NixOS hit an ordering regression [V: S8]. Vendors document manual grub edits [I: S53]. | Each vendor writes a docs page instead of a tool. Bootloader diversity is boring work. | Pure Rust. Can ship as a sub-command of the agent. | **S** |
| **G2** | **A cross-distro, signed-provenance file trust DB.** Per-file SHA-256 for every file in official repos (deb, rpm, pacman, apk) re-derived from *signed* metadata, plus Nix store-path trust. Served as a compact offline set (Bloom or xor filter) to agents. | Anyone allowlisting on Debian or Ubuntu (local trust is MD5), Alpine (SHA-1) or Arch (unsigned local mtree) | fapolicyd's comment that dpkg has only MD5 and no sizes [V: S34]; apk `Z:` SHA-1 [V: S43]; CIRCL lacks Debian, Alpine and Arch [V: S47] | Distros don't ship per-file SHA-256 (except rpm). Building it means mirroring and unpacking every repo. It's infra, not a product. | Fits the user's data-pipeline and AWS skills (S3 plus batch unpack jobs). Agents consume it offline. | **L** |
| **G3** | **Provenance or transitive allowlisting for Linux: a kernel-enforced Mark-of-the-Web.** Quarantine files written by browsers, curl, package installers or AI agents; auto-trust outputs of allowlisted toolchains. | Developer workstations (the hardest allowlisting case), AI-agent users | Santa has had it on macOS for years [I: S48]. Chromium dropped Linux origin xattrs because no tool consumed them [I: S49]. Ona shows path rules fail against agents [V: S50]. `bpf_set_dentry_xattr` only arrived in 6.15 [V: S25]. | The kernel primitive for persistent LSM-owned tags is about a year old. Linux EDRs focus on servers. | **Direct fit with broodhall:** files written by an agent's tool calls get an "agent-authored" tag, and exec requires broodhall approval. ECS export carries provenance. | **M** (6.15+), **L** with an older-kernel fallback |
| **G4** | **Hang-proof prevention: an in-kernel verdict cache plus pinned links so userspace never sits on the exec hot path.** fanotify has no timeout. | Every fapolicyd and fanotify-AV user (including ClamAV onaccess on this NixOS box) | No kernel-side timeout [V: S32]; vmcore with 8,580 blocked tasks [I: S33]; the fapolicyd README warns about deadlock under ptrace [V: S34] | fanotify predates BPF-LSM. fapolicyd's design is tied to fanotify for portability back to RHEL 8. | Rust/aya; same agent. Can also front ClamAV: BPF-LSM denies quarantined files, and ClamAV scans asynchronously instead of blocking. | **M** |
| **G5** | **Agent tamper resistance on Linux:** a BPF-LSM self-protection set plus a signed BPF loader (6.18), plus an honest boot-chain story (Secure Boot, lockdown, UKI). | Anyone whose attacker gets root, which is the attacker every EDR faces | Windows has PPL/ELAM; Linux has no equivalent. Signed BPF landed in 6.18 but only records a verdict [V: S26]. Hornet is not in mainline [V]. | The primitives are new. Signing requires light skeletons, which aya lacks [I]. | Use libbpf-rs for the signed loader, or contribute gen_loader to aya. | **M** (L if contributing to aya) |
| **G6** | **An enforceable Sigma subset:** compile the `process_creation`/`file_event` Sigma rules whose fields are available at LSM hooks (Image, ParentImage, provenance, hash) into BPF-LSM map entries. Rules then *block*, and CI proves block-semantics parity with the detection engine. | Detection engineers who want "prevent mode" for high-confidence rules without writing BPF | Sigma is detection-only by design [I]. No tool I found compiles Sigma to LSM decisions [I: not found]. | It needs both a parity-tested Sigma engine *and* a BPF-LSM backend. Few teams have both. | **Exact fit** with the Rust Sigma engine and its parity CI. | **M–L** (CommandLine matching at exec is hard; Image/ParentImage/hash is easy) |
| **G7** | **Interpreter coverage:** `AT_EXECVE_CHECK` adoption, plus a BPF-LSM heuristic for `python foo.py`-style script loads. | Everyone; scripts are the standard allowlist bypass | IPE docs list scripts as out of scope without `AT_EXECVE_CHECK` [V: S37]; the flag only exists since 6.14 [V: S39] | It needs patches to every interpreter upstream. | Peripheral | **XL** |

---

## 6. Sources

Distro kernel configs (all fetched with curl and grepped on 2026-11-24):

- S1 Arch: https://gitlab.archlinux.org/archlinux/packaging/packages/linux/-/raw/main/config.x86_64 (header shows 7.3.6-arch1)
- S2 Fedora: https://src.fedoraproject.org/rpms/kernel/raw/f43/f/kernel-x86_64-fedora.config, `.../f44/...`, `.../rawhide/...`, plus `kernel.spec` (specversion 7.3.6)
- S3 CentOS Stream 9: https://gitlab.com/redhat/centos-stream/rpms/kernel/-/raw/c9s/kernel-x86_64-rhel.config
- S4 CentOS Stream 10: https://gitlab.com/redhat/centos-stream/rpms/kernel/-/raw/c10s/kernel-x86_64-rhel.config
- S5 Alpine: https://gitlab.alpinelinux.org/alpine/aports/-/raw/3.24-stable/main/linux-lts/lts.x86_64.config (also 3.23-stable, 3.22-stable, master, and each branch's APKBUILD for pkgver)
- S6 openSUSE/SUSE: https://raw.githubusercontent.com/openSUSE/kernel-source/stable/config/x86_64/default (also the `SL-16.0` and `SLE15-SP7` branches)
- S7 NixOS kernel config: https://raw.githubusercontent.com/NixOS/nixpkgs/master/pkgs/os-specific/linux/kernel/common-config.nix
- S8 NixOS `security.lsm`: https://raw.githubusercontent.com/NixOS/nixpkgs/master/nixos/modules/security/default.nix (also the nixos-25.11 and nixos-26.05 branches)
- S9 NixOS default kernel: https://raw.githubusercontent.com/NixOS/nixpkgs/nixos-26.05/pkgs/top-level/linux-kernels.nix (and nixos-25.11, master)
- S10 Ubuntu 24.04: https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/noble/plain/debian.master/config/annotations
- S11 Ubuntu 22.04: https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/jammy/plain/debian.master/config/annotations
- S12 Ubuntu 26.04: https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/resolute/plain/debian.master/config/annotations?h=master-next and `.../debian.master/changelog?h=master-next` (entry "append bpf to CONFIG_LSM (LP: #2166235)" in 7.0.0-39.39). Note: that tree's default branch served a stale noble changelog, so use master-next.
- S13 Debian: https://salsa.debian.org/kernel-team/linux/-/raw/debian/6.1/bookworm/debian/config/config, `.../debian/6.12/trixie/debian/config/config`, and `.../debian/config/amd64/config` (BTF)

Observed state and vendor docs:

- S14 Community runtime and config snapshots: https://github.com/nyrahul/linux-kernel-configs (`lsm.md` and `bootconfig.md` per distro; dates vary; third-party)
- S15 AWS, AL2023 kernel changes (6.1/6.12/6.18): https://docs.aws.amazon.com/linux/al2023/ug/compare-with-al2-kernel.html
- S16 AWS, AL2023 SELinux default permissive: https://docs.aws.amazon.com/linux/al2023/ug/default-SELinux-modes-states.html [search summary]
- S17 ALAS CVE-2026-64192 (BPF inode storage when BPF-LSM is not enabled at boot): https://explore.alas.aws.amazon.com/CVE-2026-64192.html
- S18 RHEL 9.5 release notes, "Available BPF features" (CERN mirror): https://linux.web.cern.ch/rhel/rhel9/Red_Hat_Enterprise_Linux-9-9.5_Release_Notes-en-US.pdf
- S19 openSUSE, Tumbleweed SELinux default: https://news.opensuse.org/2025/02/13/tw-plans-to-adopt-selinux-as-default/ [search summary]
- S20 openSUSE SELinux setup (`security=selinux selinux=1`): https://en.opensuse.org/Portal:SELinux/Setup [search summary; direct fetch failed]

Kernel source and docs:

- S21 Mainline `CONFIG_LSM` defaults: https://raw.githubusercontent.com/torvalds/linux/master/security/Kconfig
- S22 Kernel parameters (`ima_appraise`, `lsm=`, `security=`): https://raw.githubusercontent.com/torvalds/linux/v7.3/Documentation/admin-guide/kernel-parameters.txt
- S23 Landlock: https://docs.kernel.org/userspace-api/landlock.html, plus `security/landlock/syscalls.c` at tags v5.19 to master
- S24 BPF-LSM: https://raw.githubusercontent.com/torvalds/linux/v7.3/kernel/bpf/bpf_lsm.c; `include/linux/lsm_hook_defs.h` (hook counts); `kernel/bpf/token.c` (v6.9); `bpf_lsm.c` presence at v5.7; IMA helpers at v5.11 and v5.18
- S25 fs kfuncs: https://raw.githubusercontent.com/torvalds/linux/v7.3/fs/bpf_fs_kfuncs.c (and v6.12, v6.15); https://docs.kernel.org/bpf/fs_kfuncs.html; `fs/verity/measure.c` at v6.8
- S26 BPF signing: https://docs.kernel.org/bpf/signing.html (v7.3 source); `kernel/bpf/syscall.c` at v6.17 vs v6.18
- S27 LWN on signed BPF disputes: https://lwn.net/Articles/1038961/ [search summary]
- S28 Hornet LSM v7 "merged into lsm/dev": https://lkml.rescloud.iu.edu/hypermail/linux/kernel/2605.1/11436.html [search summary]; absence in mainline checked at https://raw.githubusercontent.com/torvalds/linux/master/security/hornet/Kconfig (404)
- S29 Lockdown reasons: https://raw.githubusercontent.com/torvalds/linux/v7.3/include/linux/security.h
- S30 fanotify(7): https://man7.org/linux/man-pages/man7/fanotify.7.html
- S31 `include/uapi/linux/fanotify.h` at v4.19/v5.0 (`FAN_OPEN_EXEC_PERM`) and v6.13/v6.14 (`FAN_PRE_ACCESS`)
- S32 Kubescape fanotify gatekeeper PR: https://github.com/kubescape/inspektor-gadget/pull/41
- S33 Red Hat, server hang on fanotify permission responses: https://access.redhat.com/solutions/5201171 [search summary]

Allowlisting, integrity and device control:

- S34 fapolicyd: https://github.com/linux-application-whitelisting/fapolicyd; https://raw.githubusercontent.com/linux-application-whitelisting/fapolicyd/main/src/library/md5-backend.c; `.../deb-backend.c`; latest release v2.0.2 (GitHub API)
- S35 Debian sources API: https://sources.debian.org/api/src/fapolicyd/ (bookworm 1.1.7, trixie 1.3.4, sid 2.0); `.../usbguard/`; `.../ima-evm-utils/`; `.../fsverity-utils/`. Arch has fapolicyd only in the AUR: https://aur.archlinux.org/rpc/v5/search/fapolicyd
- S36 (merged into S35)
- S37 IPE: https://docs.kernel.org/admin-guide/LSM/ipe.html
- S38 fs-verity: https://docs.kernel.org/filesystems/fsverity.html
- S39 `AT_EXECVE_CHECK`/`SECBIT_EXEC_RESTRICT_FILE`: `include/uapi/linux/fcntl.h` and `securebits.h` at v6.13 vs v6.14
- S40 USBGuard configuration: https://usbguard.github.io/documentation/configuration.html

Package managers and trust feeds:

- S41 pacman makepkg mtree options: https://gitlab.archlinux.org/pacman/pacman/-/raw/master/scripts/makepkg.sh.in
- S42 dpkg `--verify` uses md5sums: https://raw.githubusercontent.com/guillemj/dpkg/main/man/dpkg.pod
- S43 apk installed-db `Z:` digests: https://gitlab.alpinelinux.org/alpine/apk-tools/-/raw/master/src/database.c; apk v3 in Alpine 3.23: https://7ji.github.io/designdoc/2026/03/03/into-Alpine-APK-v3-format-the-binary-perspective.html [search summary]
- S44 Nix ValidPaths schema: https://raw.githubusercontent.com/NixOS/nix/master/src/libstore/local-store.cc
- S45 RPM 6.0: https://fedoraproject.org/wiki/Changes/RPM-6.0, https://rpm.org/docs/6.0.x/manual/format_v6.html, https://rpm.org/timeline [search summary]
- S46 RPM IMA signatures: https://www.fedoraproject.org/wiki/Changes/Signed_RPM_Contents, https://man7.org/linux/man-pages/man8/rpm-plugin-ima.8.html, https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/managing_monitoring_and_updating_the_kernel/enhancing-security-with-the-kernel-integrity-subsystem [search summary; the Red Hat docs return 403 to fetches]
- S47 CIRCL hashlookup: https://www.circl.lu/services/hashlookup/

Prior art and Rust tooling:

- S48 Santa transitive allowlisting: https://northpole.security/docs/santa/features/binary-authorization, https://northpole.security/docs/santa/cookbook/transitive, https://newreleases.io/project/github/northpolesec/santa/release/2026.9 [search summary]
- S49 Chromium removed Linux download-origin xattrs: https://chromium.googlesource.com/chromium/src/+/a9b4fb70b4318b220deee0da7b1693d16b8ed071, https://bugzilla.mozilla.org/show_bug.cgi?id=1060067 [search summary]
- S50 Ona, agents bypassing path deny rules; content-addressed BPF-LSM ("Veto"): https://ona.com/blog/how-claude-code-escapes-its-own-denylist-and-sandbox
- S51 Tetragon enforcement: https://tetragon.cilium.io/docs/concepts/enforcement/ [search summary]
- S52 Rust crates: https://crates.io/api/v1/crates/aya (0.16.0, 2026-10-28), https://crates.io/api/v1/crates/libbpf-rs (0.27.2, 2026-09-25), https://docs.rs/aya/0.16.0/aya/programs/index.html
- S53 Oracle UEK 7.3, BPF-LSM enabled at boot: https://docs.oracle.com/en/operating-systems/uek/7/relnotes7.3/7.3-feature-bpf-lsm.html [search summary]

Local and other:

- S54 This host: `/sys/kernel/security/lsm` = `lockdown,capability,landlock,yama,bpf,ima`; `/proc/config.gz` shows `CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,selinux,smack,tomoyo,apparmor,ipe,bpf"`, BPF_LSM=y, IPE=y, Landlock=y
- S55 RHEL Landlock in 9.6: https://issues.redhat.com/browse/RHEL-8810 [search summary]

## Unknowns (honest list)

- AL2023 `kernel6.12` and `kernel6.18`: the default LSM list was not observed.
- Ubuntu 24.04 HWE kernels: whether `bpf` is in their CONFIG_LSM was not checked.
- RHEL's official support tier for BPF-LSM (Red Hat docs blocked fetching).
- Which interpreters honour `AT_EXECVE_CHECK` today.
- Whether aya has or plans light-skeleton (gen_loader) support.
- Alpine fapolicyd packaging (the search page was inconclusive; treat it as absent).
- Exact Debian md5sums coverage gaps (packages shipping without md5sums).
