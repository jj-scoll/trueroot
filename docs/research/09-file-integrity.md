Reader: the designer of `lineage` (Rust, aya, BPF-LSM, NixOS-first) | Doc type: research report + FIM design recommendation with kill criteria | Out of scope: exec allowlisting, remote attestation servers (Keylime), YARA/AV content scanning, fleet consoles, and editing the owner's NixOS config.

# 09 — File integrity monitoring: replacing AIDE

Date: 2026-11-24. Researcher slice 9.

**Evidence labels.** **[V]** = verified. I read the primary source myself (URL or file path given), or I ran a read-only command on this host and saw the output. **[I]** = inferred: my reasoning, or a claim I only saw in a search summary. **[guess]** = plausible but unchecked.

**Method.**
- Kernel facts come from v7.3 sources fetched from `raw.githubusercontent.com/torvalds/linux/v7.3/...`: `lsm_hook_defs.h`, `bpf_lsm.c`, `ima_main.c`, `fs/verity/measure.c`, `fs/bpf_fs_kfuncs.c`, the IMA/EVM Kconfig and ABI docs, and `fsverity.rst`.
- Package-manager facts come from upstream man pages and source: the rpm repo, the dpkg man page on manpages.debian.org, pacman `check.c` on gitlab.archlinux.org, alpm-hooks(5), and `src/nix/verify.md`.
- The owner's AIDE behaviour comes from `journalctl` on the dev desktop for 2026-11-04 to 2026-11-24 (read-only).

---

## 0. Verdict (five lines)

1. **AIDE's pain on this desktop is measurable, not hypothetical.** Every weekly `aide-check` since 2026-11-09 (3 of 3) failed, and every finding was legitimate churn. The rebaseline hook ran 62 times in 20 days, and each run accepted *everything* that had changed, without attribution. [V: journal, §1.2]
2. **Replace "scan and diff against a self-made baseline" with three layers.** (a) Record every change in real time from the LSM hooks the agent already attaches, with the writer's lineage attached. (b) Verify against **package-manager / Nix metadata** wherever it exists, so no local baseline is needed for package-owned files. (c) Keep a **small hashed baseline only for files nobody else vouches for**: /etc real files, the ESP, `~/.ssh`, and so on. A short reconcile scan at agent start covers the time the agent was not running. [I: design]
3. **Baselines survive updates when an update is accepted per file, not per day.** A change is auto-accepted when (i) the writer carries `PKG_MANAGER` and (ii) the new content matches that package manager's own record after the transaction. Anything else is a finding with a named writer. This replaces AIDE's "accept everything since the last switch". [I: design; hook availability V, §3]
4. **IMA/EVM and fs-verity are inputs, not foundations.** `bpf_ima_file_hash` works with no IMA policy loaded [V]. IMA *appraisal* and EVM are not even compiled into this NixOS kernel [V]. fs-verity cannot be used on the vfat ESP and does not stop a file from being replaced by rename [V]. Use them opportunistically. Never make them a dependency.
5. **Do not build a second persistence monitor.** G4 (persistence firewall) and FIM must share one hook set and one event stream. G4 is the *deny* view for tagged lineages. FIM is the *ledger + reconcile* view for everyone else: untagged root, offline changes, and changes made while the agent was down. §4 lists which surfaces are new for FIM.

---

## 1. What AIDE gives today, and what it costs

### 1.1 What AIDE is

- A **periodic scanner**. `--init` builds a database of attributes per selected path. `--check` diffs the filesystem against it. `--update` diffs and writes a new database in one pass ("Checks the database and updates the database non-interactively"). [V: `aide.1`, https://raw.githubusercontent.com/aide/aide/master/doc/aide.1]
- **Rich attribute model.** Permissions, ftype, uid/gid, size, link name, ACLs, xattrs, many hashes, and a `growing` modifier for append-only files (added in 0.18). [V: `aide.conf.5`, same repo]
- **No real-time mode and no writer attribution.** Nothing in `aide.1` or `aide.conf.5` describes event capture [V: grep of both]. A finding says *what* changed, never *who* changed it or *when* inside the scan interval. [I]
- **Self-protection is out of its scope by its own admission.** The README says "an attacker could still simply replace the statically linked binary, tamper the database file or use dynamically loaded kernel modules to change the behaviour of AIDE". [V: https://raw.githubusercontent.com/aide/aide/master/README]

### 1.2 The owner's setup and what it actually did (2026-11-04 → 11-24)

**Setup** [V: `<nix-config>/home/profiles/os/file-integrity.nix`]
- `nix-store-verify` runs weekly for `/nix/store`.
- `aide-check` runs weekly for real files in `/etc`, `/boot`, `/root`, `~/.ssh`, the sops age key, `/var/lib/harmonia` and `/var/ossec/etc`.
- `aide-rebaseline` (`aide --update`) is queued from activation on `switch|test`, deliberately *not* on boot.

**Observed** [V: `journalctl -u aide-check -u aide-rebaseline -u nix-store-verify`, `journalctl --list-boots`]

| Run | Result | What it reported | Legitimate? |
|---|---|---|---|
| aide-check 11-04 | pass | — | — |
| aide-check 11-09 | **fail** | +23 / −22 `/boot/loader/entries/nixos-<hash>.conf`, 1 changed | Yes [I]. Boot-entry rotation. No `bootctl` or switch line in the journal between 11-05 14:25 and the check, so **the writer is unknown**. That is exactly the gap. |
| aide-check 11-16 | **fail** | `/etc/subuid`, `/etc/subgid` content hash (H) changed | Yes [I]. Booted 11-16 09:35, check at 15:29. Boot-time activation rewrote them with *different bytes*. This contradicts the module comment that boot rewrites give "same bytes" for these files. |
| aide-check 11-23 | **fail** | +1 boot entry, `loader.conf` hash, `~/.ssh/config` symlink retargeted to a new home-manager store path | Yes [I]. Booted 11-23 02:49. The home-manager link change is not covered by the `NIXOS_ACTION` rebaseline hook. |
| aide-rebaseline | 62 runs on 8 days (21 on 11-04 alone) | `/etc/subuid` and `/etc/subgid` accepted as changed **33 times each**; `/boot/loader/loader.conf` 45 times | Accepted unseen. Any tamper of those files inside the same window would have been accepted with them. |

**Pain points, mapped to the general AIDE complaints**
- **Baseline churn after every update.** On NixOS an "update" is a switch, and the owner's hook already re-baselines on every switch. The churn still leaks out through **reboots** (subuid/subgid, loader entries) and **activations that are not the NixOS switch** (home-manager). [V: rows above] The config's own trade-off comment says the rebaseline accepts tampering "without an alert". [V: file-integrity.nix]
  - The same trade-off is productised elsewhere. OpenShift's File Integrity Operator suspends AIDE scans during a MachineConfig update, then "the database is reinitialized and the scans resume". [V: https://docs.okd.io/4.6/security/file_integrity_operator/file-integrity-operator-advanced-usage.html]
  - Red Hat's RHEL 9/10 guides tell admins to run `aide --update` after verifying package updates. [I: search summary; docs.redhat.com returns 403 to fetches]
- **False positives.** 3 of 3 failing checks were entirely benign, which trains the operator to run `aide-rebaseline` reflexively. [V counts; I on the human effect]
- **Blind windows.**
  - A change made after a check and reverted before the next one is never seen.
  - A change made just before a `switch` is silently accepted.
  - Weekly cadence means a median detection delay of about 3.5 days for anything that does get reported. [I: arithmetic]
- **Cost** [V: systemd's per-run "Consumed" accounting in the journal; this is the whole unit run]

  | Job | Wall time | Read from disk | Peak memory |
  |---|---|---|---|
  | aide-check (≈4.3–4.5k entries) | 2.5–5.9 s | 1.1–1.3 GB | 0.6–0.76 GB |
  | nix-store-verify | 33–66 s | **105–174 GB** | **10.6–17.3 GB** |

  The memory peak is the cgroup's `memory.peak`, which I believe counts page cache [I]. The 17 GB is therefore cache pressure, not heap.

---

## 2. Better designs

### 2.1 Real-time change capture from the hooks `lineage` already has

**Hooks that exist and can be attached** [V: `include/linux/lsm_hook_defs.h` @ v7.3; attachability per `bpf_lsm_disabled_hooks` in `kernel/bpf/bpf_lsm.c` @ v7.3]

| Change class | Hook(s) | Sleepable? | Notes |
|---|---|---|---|
| open for write / O_TRUNC / O_CREAT | `file_open` (check `f_mode & FMODE_WRITE`) | yes | Fires at open. Syscall-agnostic, so it covers io_uring opens as long as they resolve through the VFS open path [I] |
| content changed and writer closed | `file_release` | **no** | Not in the disabled list, so attachable, but not sleepable. You cannot call `bpf_ima_file_hash` there. Emit an event and hash in userspace [V hook; I design] |
| create, mknod, tmpfile | `inode_create`, `path_mknod`, `path_post_mknod`, `inode_post_create_tmpfile` | create: yes; post hooks: no | `O_TMPFILE` + `linkat` shows up as `path_link` |
| rename, rename-over | `path_rename` / `inode_rename` | yes | The usual package-manager and editor pattern (write temp, rename over) |
| unlink, link, symlink | `path_unlink`, `path_link`, `path_symlink` | yes | |
| truncate | `path_truncate`, `file_truncate` | path_truncate: yes | |
| chmod, chown, setuid bit | `path_chmod`, `path_chown`, `inode_setattr` / `inode_post_setattr` | setattr: yes | Catches `chmod u+s` |
| xattrs (`security.capability`, `security.ima`, ACLs) | `inode_setxattr`, `inode_post_setxattr`, `inode_post_removexattr` | yes | Catches `setcap` |
| per-write | `file_permission` (MAY_WRITE) | no | Too hot to attach to every write. Not needed if you use open/release |
| mounts over a monitored path | `sb_mount`, `move_mount` | sb_mount: yes | A bind mount over `/etc/pam.d` is a "change" with no file write |

**Hash where.** Do it in userspace after `file_release` of a write-opened file in the monitored set. Use a debounce: wait for the last writer to close, then hash. `bpf_ima_file_hash` works without any IMA policy. `__ima_inode_hash` computes into a temporary iint when nothing is cached [V: `security/integrity/ima/ima_main.c` @ v7.3]. Two caveats:
- (a) It is only callable from sleepable hooks.
- (b) It uses `ima_hash_algo`, and this host's kernel defaults that to **SHA-1** (`CONFIG_IMA_DEFAULT_HASH="sha1"`) [V: `/proc/config.gz`]. In-kernel hashing on NixOS therefore yields SHA-1 unless the boot line sets `ima_hash=sha256` [I on the parameter].

Userspace SHA-256 avoids both problems.

**What real-time capture misses, so a reconcile scan is still needed**
- Changes made while the agent was not running: before it started at boot, after a crash, or during an untagged admin's `systemctl stop`. [I]
- Offline changes: a live USB, another OS, or a disk mounted elsewhere. The ESP is especially exposed, being vfat that firmware and other OSes can write. [I]
- Raw block-device writes such as `debugfs -w` or `dd` to `/dev/nvme0n1p2`. No inode hook fires for the target file. G4-style policy should deny tagged lineages opening block devices for write, and audit everyone else. [I]
- Ring-buffer overflow. The P3 "honest coverage" rule must turn a lost event into a "dirty" mark that forces a rescan of that subtree. [I]
- Network filesystems changed remotely. These are not relevant to the desktop set. [I, consistent with report 03's fanotify note]

**Precedent.** Wazuh FIM now offers an eBPF who-data provider. It requires ring buffer and BTF, health-checks at start, and falls back to auditd if the check fails ("The eBPF healthcheck has failed. Switching all whodata eBPF configuration to audit."). [V: https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html] So "eBPF + attribution" FIM is shipped practice. What is new here is lineage tags and package-manager-aware acceptance.

**T0 floor (no BPF-LSM).** Use fanotify *notification* events (`FAN_CLOSE_WRITE`, `FAN_MOVED_TO`, `FAN_DELETE` …) on filesystem marks. Notification events never block, so the hang mode from report 03 (permission events) does not apply [I]. Attribution is weaker: you get a pid, not a lineage, unless the process tracker has it.

### 2.2 Verify against package-manager metadata instead of a self-made baseline

| Ecosystem | What is stored per file | Signed? | Verify command | Verdict for FIM |
|---|---|---|---|---|
| **rpm** (Fedora, RHEL, SUSE, AL2023) | Size, digest, mode, owner, group, mtime, link and so on, from the rpmdb. Output shows 9 result characters (S M 5 D L U G T P) [V: rpm.8, https://raw.githubusercontent.com/rpm-software-management/rpm/master/docs/man/rpm.8.scd] | Header is OpenPGP-signed, so each file digest chains to the vendor key. RHEL 9+/Fedora also ship per-file IMA signatures [I: report 03 S46] | `rpm -V` / `rpm -Va` | **Strongest.** Expect `%config` files to differ legitimately (`c` attribute) [I] |
| **dpkg** (Debian, Ubuntu) | **MD5 only**, and only "if the database contains the file md5sum" [V: dpkg(1) `--verify`, https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html] | No per-file signature. dpkg itself: "This is only an integrity check and should not be considered as any kind of security verification." [V, same page] | `dpkg --verify`, `debsums` (reads `/var/lib/dpkg/info/*.md5sums`; `-g` regenerates from .debs; "of limited use as a security tool") [V: https://manpages.debian.org/unstable/debsums/debsums.1.en.html] | **Weak as stored.** Re-anchor by re-hashing files from the cached or re-downloaded `.deb`, whose SHA-256 is pinned by the signed `Release` → `Packages` chain [I]. Treat the local md5sums as a hint |
| **pacman** (Arch) | mtree with SHA-256, mtime, size, perms | Packages are signed; the local mtree is not re-verified against the signature [I: report 03] | `pacman -Qkk` | The **man page understates it**: it lists only "permissions, file sizes, and modification times" [V: https://man.archlinux.org/man/pacman.8.en.txt]. Current `check.c` also compares **SHA-256** against the mtree (`check_file_sha256sum`) [V: https://gitlab.archlinux.org/pacman/pacman/-/raw/master/src/pacman/check.c]. Backup (config) files are flagged as expected-to-differ [V: same file] |
| **Nix / NixOS** | NAR hash per *store path*, not per file, in the Nix DB | Paths count as trusted if "signed by at least one trusted signing key, is content-addressed, or is built locally" [V: https://raw.githubusercontent.com/NixOS/nix/master/src/nix/verify.md] | `nix store verify --all` (exit code: 1 corrupt, 2 untrusted, 4 other) [V: same] | Strong for store contents. Two corrections to the brief follow this table |

**Two corrections on Nix**
- (1) **Most store paths are input-addressed, not content-addressed.** The doc lists "content-addressed" as only one of three trust routes [V]. Integrity rests on the NAR hash in a root-writable SQLite DB, plus binary-cache signatures where they exist. [I]
- (2) **the owner's job runs `--no-trust`** [V: file-integrity.nix]. That is reasonable for a content check. But a root attacker who edits a store file *and* its recorded NAR hash passes that job. Only the signature check (or a comparison against `cache.nixos.org`'s signed narinfo) anchors outside the host [I]. Locally built paths have no external anchor at all [I].

**Making Nix cheap.** Store paths are immutable once registered, so verify each path **once, when it appears** (the eBPF hooks see nix-daemon's writes and the registration). Then re-verify on two triggers: an observed `sb_mount`/remount of `/nix/store` read-write by anything other than nix-daemon, or a write to any store inode by a non-nix-daemon writer. Sample a slice weekly for bit-rot. That replaces the measured weekly 105–174 GB read with roughly the size of new paths. [I: design; the costs are V from §1.2]

**What package metadata cannot cover:** /etc files generated at activation (NixOS) or by postinst scripts, local edits to conffiles, the ESP, `/root`, `$HOME`, `/var/lib/<service>` state, and `/usr/local`. Those need the agent's own baseline (§5). [I]

### 2.3 IMA, EVM, fs-verity: what each proves, and whether `lineage` can use it

| Mechanism | What it proves | Availability | Can a non-root-of-trust agent use it? |
|---|---|---|---|
| **IMA measurement** | A per-boot list of hashes of files *accessed* under policy (exec/mmap/open), extended into TPM PCR 10. Policy rules use `measure func=BPRM_CHECK …` [V: `Documentation/ABI/testing/ima_policy` @ v7.3] | `CONFIG_IMA=y` here, but **no policy is loaded** (no `ima_policy=` on the cmdline) [V: `/proc/cmdline`]. With `CONFIG_IMA_WRITE_POLICY` unset, the policy can be replaced only once [V: Kconfig text + this host's config]. Not built on Arch or Alpine [V: report 03] | **Partly.** It records *loads*, not *writes*, so it is not change detection. Its value is as a ledger that untagged-root userspace cannot rewrite after the fact. That only becomes proof with a TPM quote checked off-host, which is out of scope. **Do not write the IMA policy from the agent.** On kernels without `IMA_WRITE_POLICY` it uses the single write and can collide with distro or admin policy. [I] |
| **`bpf_ima_file_hash` / `bpf_ima_inode_hash`** | "This is the hash of this file now" | 5.18 / 5.11, LSM programs, needs CONFIG_IMA [V: report 03; code path V above] | **Yes.** Useful at `bprm_check_security` (sleepable) for exec-time content identity. Beware SHA-1 defaults (§2.1) |
| **IMA appraisal** | The kernel refuses access when `security.ima` (hash or signature) does not match | `# CONFIG_IMA_APPRAISE is not set` on this NixOS kernel [V]. RHEL/Fedora ship signed file content [I: report 03] | **No as an enforcement dependency.** It needs a boot-time policy and labelled files. A mislabelled file under `enforce` fails closed, which violates P1 "can't brick". **Yes as data:** where `security.ima` signatures exist (RHEL/Fedora with `rpm-plugin-ima`), userspace can verify the signature against the distro IMA cert. That gives a per-file vendor anchor independent of the rpmdb. [I] |
| **EVM** | HMAC or signature over a file's security xattrs, protecting `security.ima` from offline edits [V: `Documentation/ABI/testing/evm`] | `# CONFIG_EVM is not set` here [V]. Bit 31 of the enable mask locks EVM policy [V: same doc] | **No.** It only matters together with appraisal, and needs keys loaded early. Out of the agent's reach [I] |
| **fs-verity** | Constant-time file digest (Merkle root). Reads of corrupted blocks fail. "By itself, fs-verity only provides integrity protection, i.e. detection of accidental (non-malicious) corruption" [V: `Documentation/filesystems/fsverity.rst` @ v7.3] | ext4, f2fs, btrfs [V: same]. ext4 needs `-O verity` / `tune2fs -O verity`, an RO_COMPAT feature [V: same]. Not XFS, not the AL2023 6.1 kernel [V: report 03]. **Not vfat, so not the ESP** [I: vfat is not in the list]. `CONFIG_FS_VERITY=y` here [V] | **Narrowly.** Verity files are read-only, "However … can also still be renamed, deleted, and linked to" [V]. So it cannot stop replace-by-rename, which is the package-manager and attacker pattern. Good uses: (a) freeze the agent's **own** binary, sealed baseline segments and policy, then check them in O(1) with `bpf_get_fsverity_digest` (6.8, returns `-ENODATA` on non-verity files) [V: `fs/verity/measure.c`]; (b) consume digests on composefs/OSTree systems that already use verity [I] |

**Bottom line:** IMA, EVM and fs-verity are root-of-trust tools that need boot-time setup. An agent that starts after boot and treats untagged root as trusted can *read* their outputs. It cannot *establish* them, and must not make enforcement depend on them. [I]

---

## 3. Making baselines survive legitimate updates

**Principle.** Accept per file, with attribution. Never accept "everything since time T".

1. **Know the writer.** `lineage` already tags dpkg/rpm/pacman/apk/nix-daemon/home-manager activation as `PKG_MANAGER` (design §7). Every change event carries that tag, or another tag, or none. [V: design doc]
2. **Know the transaction boundaries.** Package-manager hooks give begin/end and package names. Process-exit of the package-manager root process is the fallback.
   - dpkg: `--pre-invoke` / `--post-invoke` in `dpkg.cfg`, with `DPKG_HOOK_ACTION` set. These run for plain `dpkg -i` too, not only under apt. `--status-fd` streams per-package status. [V: dpkg(1)]
   - APT: `DPkg::Pre-Invoke`, `DPkg::Post-Invoke`, `DPkg::Pre-Install-Pkgs` (version 2+ of the info protocol sends more detail on `APT_HOOK_INFO_FD`). "should any fail APT will abort", so the hook must never fail. [V: https://manpages.debian.org/unstable/apt/apt.conf.5.en.html]
   - rpm: transaction plugins (`%__transaction_NAME` macro; `--noplugins` disables all of them) [V: rpm-plugins(8)]. fapolicyd's trust DB "gets updated whenever packages are installed by dnf or rpm by a rpm plugin", which is direct precedent [V: fapolicyd README].
   - pacman: alpm hooks with `When = PreTransaction|PostTransaction`, `NeedsTargets`. "PostTransaction hooks will not run if the transaction fails to complete". [V: alpm-hooks(5)]
   - NixOS: activation (`NIXOS_ACTION`), as the owner already uses. Plus the **bootspec** at `/run/current-system/boot.json`, which names the exact kernel, initrd and init store paths [V: read on this host]. Plus `/run/current-system/etc` → the store `etc` tree [V].
3. **Verify, then accept.** At transaction end, every file written by the `PKG_MANAGER` lineage is checked against that package manager's record (rpm header digest, pacman mtree SHA-256, re-anchored dpkg hash, Nix NAR).
   - Match → baseline updated silently, with provenance (package, version, transaction id).
   - Mismatch → finding. A package manager wrote bytes its own metadata does not vouch for. [I: design]
   - For generated files (postinst output, NixOS activation output such as subuid/subgid), accept on **writer identity + transaction window** and log a low-severity "accepted-generated" record. That is weaker, but it is attributed. [I]
4. **NixOS-specific: compute expected state instead of remembering it.**
   - Expected `/etc` symlink targets come from the current generation's `etc` tree.
   - Expected ESP kernel and initrd bytes are the store files named in bootspec. Copies on the ESP should be byte-identical [I]. NixOS initrd secrets may be appended [guess; check before relying on it].
   - Expected `loader/entries/*.conf` derive from the system profiles' generations [I].
   - This removes the 33× subuid/subgid and 45× `loader.conf` "accepted" noise. They become "expected given generation N" checks, which can be re-run at every boot without the boot-acceptance hole the owner deliberately avoided. [I]
5. **Tagged lineage running a package manager.** The design rule stands: the inherited tag wins over `PKG_MANAGER` (design G4). An agent's `sudo apt install` is therefore *not* auto-accepted. It produces findings for review. [V: design doc]
6. **Package-manager hook surfaces are themselves persistence.** These are T1546.016 "Installer Packages" in Elastic's series:
   - `/etc/apt/apt.conf.d/`
   - `/etc/dnf/pluginconf.d/` and dnf plugin dirs
   - yum plugin dirs

   [V: https://www.elastic.co/security-labs/sequel-on-persistence-mechanisms] pacman `/etc/pacman.d/hooks/` belongs here too [I]. The FIM's trust channel must be monitored by the FIM, so changes there are always findings, never auto-accepted. [I]

---

## 4. What to monitor on a desktop vs what G4 already covers

**Rule.** One hook set, one event schema. G4 decides *deny/audit for tagged lineages*. FIM *records and reconciles for all writers*, and adds hashes. A surface listed under G4 needs **no new probe**. FIM only adds it to the hashed-baseline set so offline and untagged changes are caught.

| Surface | Example paths | In G4 already? | FIM adds |
|---|---|---|---|
| Shell rc (user + system) | `~/.bashrc`, `~/.zshrc`, `~/.profile`; `/etc/profile`, `/etc/profile.d/`, `/etc/bash.bashrc` (T1546.004) [V: Elastic primer] | User rc yes; system rc **unclear**: G4 says "shell rc files" | Hash baseline; include the system rc paths explicitly |
| systemd units, timers, **generators** | `/etc/systemd/{system,user}/`, `~/.config/systemd/user/`, `~/.local/share/systemd/user/`, `*/system-generators/`, `*/user-generators/` (T1543.002, T1053.006) [V: Elastic primer] | Units yes; **generators and `~/.local/share/systemd/user` not named** | Add to the G4 catalogue *and* the baseline |
| XDG autostart | `~/.config/autostart/`, `/etc/xdg/autostart/`, `~/.config/autostart-scripts/` (T1547.013) [V: Elastic primer] | User yes; system dir not named | Baseline |
| cron / at | `/etc/crontab`, `/etc/cron.*/`, `/var/spool/cron/` (T1053.003) [V: Elastic primer] | Yes (cron spools) | Baseline (the NixOS cron dirs are mostly empty) |
| Dynamic linker, PAM, udev | `/etc/ld.so.preload`, `/etc/ld.so.conf.d/`, `/etc/pam.d/`, `/lib*/security/`, `/etc/udev/rules.d/` | Yes (except `ld.so.conf.d`) | Baseline; on NixOS, `/etc/pam.d` entries are store symlinks, so check the link target |
| **Accounts and privilege** | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/subuid`, `/etc/sudoers`, `/etc/sudoers.d/` (T1098, T1548.003) [V: Elastic primer] | **No** | Hash + diff summary (which user line changed), never the hash value of a shadow line in logs |
| **SSH trust** | `~/.ssh/authorized_keys`, `/root/.ssh/authorized_keys`, `/etc/ssh/` (T1098.004) [V: Elastic primer]; `known_hosts` append-only | **No**: G3 covers *reads* of `id_*`, not writes of `authorized_keys` | Hash; append-only rule for `known_hosts` (AIDE's `growing` equivalent) |
| **TLS trust store** | `/etc/ssl/certs`, `/etc/pki/`, `/usr/local/share/ca-certificates`, NSS DBs in browser profiles | **No** | Baseline. A rogue root CA on a desktop is high-impact [I] |
| Boot chain | ESP: `/boot/EFI/**`, `/boot/loader/**`, UKIs; GRUB config (T1542) [I: Elastic finale, search summary only]; initramfs | **No** | Bootspec-derived expected state (§3.4) + reconcile at every agent start. The ESP is vfat, so no fs-verity and no xattrs [V fs type] |
| Kernel modules | `/etc/modprobe.d/`, `/etc/modules-load.d/`, module dirs | No (modules are a load-time concern) | Baseline; module *loads* belong to `kernel_read_file`, not FIM |
| init / rc / MOTD | `/etc/rc.local`, `/etc/init.d/`, `/etc/update-motd.d/` (T1037, T1037.004) [V: Elastic sequel] | No | Baseline where present (mostly absent on NixOS) |
| Package-manager hooks | §3.6 | No | Always a finding |
| Binaries outside package control | `/usr/local/bin`, `~/.local/bin`, `~/bin`, `~/.cargo/bin`; wrappers like `/usr/bin/ls.original` (T1554) [V: Elastic sequel] | No (G4 is about persistence configs) | Package-owned paths: package verify. `$HOME` bin dirs: a record of new/changed executables with lineage. This feeds phase-3 trust-handoff |
| setuid / file caps | Any `chmod u+s`, `setcap` (T1548.001) [V: Elastic primer/sequel] | No | Event-driven via `inode_setattr` / `inode_setxattr`; no path list needed |
| Git hooks, agent configs | `.git/hooks/`, `.claude/settings*.json`, `.mcp.json` | **Yes** | Nothing extra: too many repos to baseline. G4's events are the record |
| Agent's own state | binary, policy, baseline DB, pinned BPF paths | Self-protection (design §5) | fs-verity seal where the filesystem supports it; §5 |

**Desktop exclusions (from the owner's real noise):**
- `/boot/loader/random-seed`
- `/etc/adjtime`
- `/etc/.clean`, `/etc/.updated`, `/etc/.pwd.lock`
- coolercontrol live state
- `/root/.cache`
- histories
- ssh sockets

[V: file-integrity.nix] Keep this as data in the policy, not as code.

---

## 5. Recommended FIM design for `lineage`

**Name:** `lineage fim`, a policy class beside G3/G4, sharing their hooks.

1. **Event plane (no new kernel work beyond G4).**
   - Extend the G4 path classifier with an `INTEGRITY` object class (§4 table).
   - Emit `file.change` events from the hooks in §2.1 for that class: writer pid, exe (dev, ino), lineage tags, op, old/new mode/owner/xattr, and a transaction id if a `PKG_MANAGER` transaction is open.
   - Deny/allow stays G4's job. FIM never denies.
2. **Hasher (userspace).**
   - Hash SHA-256 on the last `file_release` of a write-opened file, with a debounce queue capped at N MB/s and `SCHED_IDLE`.
   - Queue overflow or ring-buffer loss marks the subtree dirty, which forces a rescan and emits a `coverage` event (P3).
3. **Truth sources, in order.**
   - (a) Nix NAR hash / bootspec-derived expectations.
   - (b) rpm header digests (+ IMA signatures if present).
   - (c) pacman mtree SHA-256.
   - (d) dpkg hashes **re-anchored** to the signed `.deb`.
   - (e) The agent's own baseline, only for files with no other source.

   Every finding names the source it was checked against.
4. **Acceptance.**
   - Per-file auto-accept only for a `PKG_MANAGER` writer with no other tags, where the new content verifies against (a)–(d) at transaction end.
   - Generated files: attributed accept at low severity.
   - Everything else is a finding: `fim.unexpected_change` with the full lineage. `lineage fim accept <event-id>` records who accepted it.
   - No global rebaseline command. A bulk accept has to name a transaction or generation.
5. **Reconcile scan** (covers the blind spots in §2.1).
   - At agent start, before declaring "covered": stat the baseline set (≈4.5k files on this host [V: AIDE entry counts]), and hash only files whose (size, mtime, ctime, inode) changed. Hash the ESP in full; it is small and offline-writable.
   - Emit `fim.offline_change` for anything that differs.
   - Weekly: re-hash a rotating sample of package-owned and Nix files for bit-rot, replacing the full `nix store verify`.
6. **Baseline store.**
   - Append-only log of (path, hash, meta, provenance, event-id), hash-chained.
   - Tagged lineages are denied writes to it by self-protection.
   - Optionally forward the chain head through the existing ECS sink (P6) so an untagged root rollback is at least *evident* off-host.
   - Seal completed segments with fs-verity where the filesystem supports it.
   - Root tamper is documented, not prevented (design §5).
7. **AIDE migration on NixOS.**
   - Run `lineage fim` in audit next to `aide-check` for two weekly cycles and compare findings.
   - Then drop `aide-check` and `aide-rebaseline`.
   - Keep `nix store verify` until K-F5 passes.

**What this deliberately does not do:** load IMA policy, enable appraisal or EVM, require tune2fs, scan `$HOME` broadly, or block anything on its own.

---

## 6. Kill criteria (cheap tests that would prove this design wrong)

| # | Test | Cost | Kills / changes what |
|---|---|---|---|
| K-F1 | **Hook completeness corpus.** On a monitored path, run each of: `write`, `pwrite`, `mmap(MAP_SHARED)`+`msync`, io_uring write, `splice`, `copy_file_range`, `sendfile`, `fallocate(PUNCH_HOLE)`, `truncate`, rename-over, `link`+`unlink`, `O_TMPFILE`+`linkat`, `chmod u+s`, `setcap`, bind-mount over the path, overlayfs upper write. Expect one attributed `file.change` per case | ½ day in a VM (virtme-ng) | Any miss that no hook covers → that class falls back to reconcile. **More than 2 misses → real-time cannot replace scanning; ship "scan with event hints" instead** |
| K-F2 | **Noise replay on the owner's desktop.** Run in audit for 14 days through ≥1 nixos switch, ≥1 home-manager switch and ≥2 reboots. Count findings needing a human | 2 weeks of wall time, ~0 effort | **More than 1 benign finding/week → not better than AIDE.** Baseline today: 3 benign fails in 3 weeks, plus 62 silent accepts |
| K-F3 | **Package-metadata coverage.** On Debian 13, Fedora 44 and Arch VMs: % of files under `/usr`+`/etc` with a package hash (`debsums -l` lists packages without md5sums); % of package-written files that verify at transaction end after `apt full-upgrade` / `dnf upgrade` / `pacman -Syu` | 1 day | <95% verify-at-commit on any distro → per-file auto-accept falls back to writer identity there (weaker, and must be documented) |
| K-F4 | **Hasher throughput during an update.** Measure queue lag p99 and CPU during `nixos-rebuild switch` and `dnf upgrade` writing ≥1 GB | ½ day | p99 lag > 60 s or > 1 core sustained → hash only the `INTEGRITY` class plus package verification, never "all writes" |
| K-F5 | **Incremental Nix verification vs weekly full.** Flip one byte in a store file as root, by remount and by a raw block write. Does the event path, or a 1-week sample, catch it? | ½ day | If the raw block-write case is caught only by the full verify → keep a monthly full `nix store verify` (cost known: 33–66 s, 105–174 GB read [V]) |
| K-F6 | **Offline tamper.** Boot a live USB, edit `/etc/pam.d/login` (real file on non-NixOS), the initrd on the ESP, and `~/.ssh/authorized_keys`, then reboot | ½ day | Not reported before the first graphical login → the reconcile must move earlier (a unit ordered before the display manager), or the ESP check needs measured boot (TPM event log), which is out of scope for v1 |
| K-F7 | **Generated-file determinism on NixOS.** Diff `/etc/subuid`/`subgid` across 5 reboots and 5 switches with no user changes | 1 h | If they churn with no input change (the 11-16 evidence suggests so [I]) → classify them as "generated, compare to the user set" rather than by hash |
| K-F8 | **`bpf_ima_file_hash` algorithm on target distros.** Read `ima_hash` default per distro config | 1 h | If most distros default to SHA-1 → never use the in-kernel hash for FIM identity (exec-time allowlisting is a separate question) |

---

## 7. Open questions for the owner

1. Should FIM findings fail a systemd unit, as today, so `notify-failure@` fires? Or should they go only to the ECS sink plus a desktop notification from the agent? *Recommended:* keep a `lineage-fim-alert` oneshot that fails on a new finding, so `failure-alerts.nix` keeps working unchanged.
2. Should `$HOME` executable dirs (`~/.local/bin`, `~/.cargo/bin`) be FIM-recorded in v1, or left to phase-3 trust handoff? *Recommended:* record only, no baseline.

---

## 8. Sources

Kernel (v7.3, fetched 2026-11-24):
- https://raw.githubusercontent.com/torvalds/linux/v7.3/include/linux/lsm_hook_defs.h
- https://raw.githubusercontent.com/torvalds/linux/v7.3/kernel/bpf/bpf_lsm.c (disabled + sleepable hook sets)
- https://raw.githubusercontent.com/torvalds/linux/v7.3/security/integrity/ima/ima_main.c (`ima_file_hash`, `__ima_inode_hash`)
- https://raw.githubusercontent.com/torvalds/linux/v7.3/security/integrity/ima/Kconfig, .../evm/Kconfig
- https://raw.githubusercontent.com/torvalds/linux/v7.3/Documentation/ABI/testing/ima_policy, .../evm
- https://raw.githubusercontent.com/torvalds/linux/v7.3/Documentation/filesystems/fsverity.rst
- https://raw.githubusercontent.com/torvalds/linux/v7.3/fs/verity/measure.c, .../fs/bpf_fs_kfuncs.c

Tools:
- AIDE: https://raw.githubusercontent.com/aide/aide/master/doc/aide.1, .../aide.conf.5, .../README
- rpm: https://raw.githubusercontent.com/rpm-software-management/rpm/master/docs/man/rpm.8.scd, .../rpm-plugins.8.scd
- dpkg(1): https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html
- debsums(1): https://manpages.debian.org/unstable/debsums/debsums.1.en.html
- apt.conf(5): https://manpages.debian.org/unstable/apt/apt.conf.5.en.html
- pacman(8): https://man.archlinux.org/man/pacman.8.en.txt
- pacman check.c: https://gitlab.archlinux.org/pacman/pacman/-/raw/master/src/pacman/check.c
- alpm-hooks(5): https://man.archlinux.org/man/alpm-hooks.5.en.txt
- nix store verify: https://raw.githubusercontent.com/NixOS/nix/master/src/nix/verify.md
- NixOS etc overlay option: https://raw.githubusercontent.com/NixOS/nixpkgs/nixos-unstable/nixos/modules/system/etc/etc.nix (`system.etc.overlay.{enable,mutable}`; experimental; not enabled on the dev desktop [V: grep of `<nix-config>`]). A mutable overlay's upperdir would *be* the /etc drift set, which is worth revisiting if it leaves experimental status [I]
- fapolicyd README: https://raw.githubusercontent.com/linux-application-whitelisting/fapolicyd/main/README.md
- Wazuh FIM advanced settings: https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/advanced-settings.html
- OKD File Integrity Operator: https://docs.okd.io/4.6/security/file_integrity_operator/file-integrity-operator-advanced-usage.html

Persistence catalogues:
- Elastic primer: https://www.elastic.co/security-labs/primer-on-persistence-mechanisms
- Elastic sequel: https://www.elastic.co/security-labs/sequel-on-persistence-mechanisms
- PAM (T1556.003) and GRUB (T1542) parts: https://www.elastic.co/security-labs/approaching-the-summit-on-persistence and https://www.elastic.co/security-labs/the-grand-finale-on-linux-persistence. [I: search summaries only; fetch was refused]

Local (read-only, 2026-11-24):
- `<nix-config>/home/profiles/os/file-integrity.nix`
- `journalctl -u aide-check -u aide-rebaseline -u nix-store-verify` and `journalctl --list-boots`
- `/proc/config.gz`, `/proc/cmdline`, `/sys/kernel/security/lsm`, `/sys/kernel/security/ima/` (mode bits only; contents are root-only)
- `findmnt` (`/` ext4 on LUKS, `/boot` vfat)
- `/run/current-system/boot.json`

Background: `docs/superpowers/specs/2026-11-24-agent-aware-linux-guard-design.md`, `agent-reports/03-kernel-primitives.md`, `agent-reports/04-threat-landscape.md`.

**Not verified, and flagged where used:**
- The cause of the 11-09 boot-entry churn
- Whether NixOS appends initrd secrets to ESP initrds
- The `ima_hash=` boot parameter name
- Whether io_uring opens hit `file_open` in every path
- Whether rpm re-verifies installed-header signatures during `-V` by default
- Red Hat AIDE doc wording (403)
