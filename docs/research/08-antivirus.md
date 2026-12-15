Reader: the owner, as builder of the agent-aware Linux guard. Doc type: research report with a recommendation. Out of scope: Windows/macOS engines, cloud/sandbox detonation, ML classifiers, legal advice. The licence findings are an engineer's reading, not a lawyer's.

# 08 — Replacing ClamAV: engine, signatures, triggers, quarantine

Labels: **[V]** I read it in a primary source (URL given) or measured it on this box (command and conditions given). **[I]** inferred from verified facts. **[guess]** an educated guess with no direct evidence.

## 0. Verdict

1. **Engine.** Embed **YARA-X** (BSD-3) and run it in a sandboxed worker process. Keep an **optional clamd backend over its socket** for archives and deep formats, async only. **Do not link libclamav.** It is GPL-2.0, it is C, and it would parse hostile input inside a root daemon.
2. **Signatures.** Few sets can be shipped in an MIT/Apache repo: ReversingLabs (MIT), ESET and Volexity (BSD-2), bartblaze (MIT). Several are **user-download only**: the richest Linux set (Elastic, ELv2), YARA Forge (mixed licences, including repos with no licence), the ClamAV CVDs (no stated database licence, and the CDN admits only freshclam/cvdupdate), MalwareBazaar (not-for-profit, auth key). signature-base (DRL 1.1) can be redistributed with attribution, but it is not an OSI licence.
3. **Detection quality.** No reputable, current, Linux-specific measurement exists for free YARA sets. The ClamAV numbers come from 2015 to 2022, are method-dependent and contradict each other. Treat signatures as hygiene. The BPF-LSM behaviour layer is the product.
4. **Triggers.** The kernel decides **only by looking up verdicts that are already known**, and never waits. Scanning is **async** after a write or first exec, then deny, kill and quarantine. An optional strict mode **denies immediately** (no wait) when a high-risk-origin file has not been scanned yet. fanotify permission events have **no kernel timeout** and stay a T0-only fallback.
5. **Quarantine.** Root-only 0700 store under `/var/lib/<agent>/quarantine`. The payload is encoded so it cannot run, with a JSON sidecar, restore by id and an automatic allow-entry on restore. The model is `mdatp threat quarantine`.

## 1. What ClamAV does on the dev desktop today (the thing to replace)

Verified from `<nix-config>/home/profiles/os/clamav.nix` and live `systemctl` [V]:
- clamd 1.5.5 reads a **private "lean" signature container** (Windows families dropped, minisign-verified). freshclam is disabled.
- `clamav-clamonacc`: **blocking** on `~/Downloads` only. `OnAccessMaxFileSize 100M`, `OnAccessCurlTimeout 30000`.
- `clamav-clamonacc-scratch`: **report-only** on `/tmp` and `/dev/shm`. A second process is needed because `OnAccessPrevention` is global per config.
- **Six local patches to clamonacc** (DDD fixes, memory, fd exhaustion), plus nightly delta, weekly and monthly `clamdscan --fdpass` scans and a `VirusEvent` hook that drives desktop alerts.
- clamd RSS with the lean DB: **167 MB** (`ps -o rss= -C clamd`, measured 2026-11-24) [V].
- **Silent coverage gap found while measuring.** `clamdscan --fdpass .../firefox/libxul.so` (240 MB) returns `OK` in ~30 ms. That is too fast to have scanned anything. The cause: `MaxFileSize` defaults to 100M ("Default: 100M", clamd.conf.sample) and `AlertExceedsMax` defaults to no [V]. So files over 100 MB report clean without being scanned [I]. This is a P3 ("honest coverage") failure in the incumbent. The replacement must emit "skipped: size" rather than "OK".

Licence flag on the user's own setup: the lean container redistributes a derived ClamAV database, privately. Section 3.1 explains why the database licence is unclear. Keeping it private is the conservative choice [I].

## 2. Engine choice

| | **YARA-X crate (embedded)** | **libclamav via FFI** | **clamd over socket** |
|---|---|---|---|
| Licence | BSD-3-Clause [V docs.rs, GitHub] | GPL-2.0. "you are not allowed to link commercial, closed-source software against it… must be GPL compliant" [V libclamav doc]. That makes the shipped binary GPL-2.0-only, which is incompatible with Apache-2.0 [I] | Separate process with a wire protocol, so no linking concern [I] |
| API stability | 1.0 on 2025-06-04. Releases 1.0.0 to **1.24.0 (2026-11-20)**, about monthly, with no 2.x [V `gh release list`]. Semver appears to hold [I]. Docs give **no cross-version guarantee for serialized `Rules`** and warn never to deserialize third-party bytes [V Rules docs] | No stability section in the libclamav doc [V] | Protocol long-lived [guess] |
| Rust fit | Pure Rust, but pulls in **wasmtime 48** (rule conditions are JIT-compiled). MSRV **1.95.0** [V Cargo.toml]. A static musl build has not been verified [guess: feasible] | C build plus many C dependencies inside a "one static binary" [I] | Needs a separate daemon on the box |
| Formats | Modules: console, crx, dotnet, elf, dex, hash, lnk, macho, magic, math, pe, string, time [V yara-x-vs-yara]. **No archive extraction, no unpackers.** Process scanning not implemented [V] | Archives (ZIP, RAR, 7z, TAR, gz, bz2, xz, CAB, ISO, DMG, …), PE unpackers (UPX, ASPack, …), OLE2/OOXML/PDF/RTF/HTML, mail, bytecode sigs, Authenticode cert DB [V docs.clamav.net] | Same as libclamav |
| Safety in-process | Rust. Bounded by `Scanner::set_timeout` ("return an ScanError::Timeout once the provided timeout duration has elapsed", may overrun with few patterns) and `max_scan_size` [V Scanner docs]. **`use_mmap` default can raise SIGBUS if the file is truncated mid-scan** [V], which would kill a root daemon. Disable it or isolate the worker | C parsers of hostile formats inside our root daemon [I: CVE history not reviewed here] | Already isolated (runs as `clamav`, sandboxed on this box) [V config] |
| ClamAV signatures? | **No native support** [I: no mention anywhere in YARA-X docs; formats differ]. Converters: `sig2yar` (MIT, Rust, early: hdb/hsb ≈100%, ndb ≈90%, mdb 70–90%, **ldb 0–10%**, self-described "planning-level") [V README]. `clamav_to_yara.py` handles ndb only, per secondary reports [I] | Native | Native |

### Measurements (this box, i5-12600K 16 threads, NixOS kernel 7.3.5, `yr` 1.23.0 from nixpkgs, warm page cache)

All measured with GNU `time` or `date +%s%N` around the CLI [V]. **Caveat:** CLI wall times include about **0.55 s to load the 8.6 MB compiled core rules** (`yr scan` on `/dev/null` = 553 ms). An embedded scanner pays that once. Per-file cost is wall time minus about 0.55 s.

| What | Result |
|---|---|
| Compile YARA Forge **core** 20261122 (5,078 rules) | 2.9 s, peak RSS 207 MB, `.yrx` 8.6 MB. Compiled with warnings only |
| Compile YARA Forge **full** (11,853 rules) | 8.6 s, peak RSS 518 MB, `.yrx` 20.7 MB |
| Scan `libxul.so` (240 MB), core | **6.7 s** (≈6.2 s net, ≈39 MB/s single file) |
| Scan `libmozavcodec.so` (5 MB), core | 606–682 ms CLI, so **≈60–130 ms net** |
| Scan Firefox `lib/firefox` (397 MB, 36 files, multi-threaded), core | 7.2–10.0 s, peak RSS 346–372 MB |
| Same, **full** | 20.4–21.6 s, peak RSS **1.55 GB** |
| clamd (lean DB), same 5 MB lib via `clamdscan --fdpass` | 41–58 ms end to end |
| clamd, libxul 240 MB | 28–30 ms: **not scanned**, over MaxFileSize (see section 1) |

Conclusions [I]:
- A synchronous on-exec scan cannot work for large binaries. Six seconds on Firefox's main library rules out any design where exec waits on YARA-X.
- The **full** Forge set costs too much memory for a desktop agent. Ship profiles: a Linux-focused subset by default, with core optional.
- Thread count multiplies scanner memory, so cap the worker pool at 2–4.

## 3. Signature and rule sources: exact licences

"Ship" means committed to or bundled in an MIT/Apache repo or package. "User-download" means fetched by the user's own command and stored locally, never redistributed by us.

| Source | Licence (exact) | Linux content | Ship in MIT/Apache project? |
|---|---|---|---|
| **ClamAV official CVDs** (main/daily/bytecode) | **No database licence stated** on any page I read. COPYING is GPL-2.0 for code and is silent on databases [V]. The CVD FAQ, general FAQ and docs say nothing about database licensing [V]. CDN policy: "Use of Wget, Curl, or other command line tools that are scripted are explicitly denied". FreshClam and cvdupdate are "the two supported methods" [V freshclam FAQ] | Unix families exist (the user's lean container keeps them) [V config] | **No.** Also our engine cannot read ldb/bytecode semantics. Only via the clamd backend, with the user running freshclam |
| **YARA Forge** packages | The tool repo is GPL-3.0 [V]. The packages are **mixed**. Core 20261122 per-rule `license` meta: CC BY-SA 4.0 (1,621), DRL 1.1 (≈383), BSD-2 (≈192 incl. Volexity), Apache-2.0 (≈27), CC BY 4.0 (5), MIT (1). **About 2,850 of 5,078 rules carry no licence meta, and 17 source-repo headers say "NO LICENSE SET"** [V counted in the downloaded package]. Elastic is excluded "due to licensing concerns" [V yara-forge-config.yml] | full: 68 rules test ELF magic or the elf module, 101 have "LINUX" in the name [V counted, heuristic] | **No** (no-licence content is all-rights-reserved by default [I]). User-download, weekly releases [V] |
| **Neo23x0 signature-base** | **Detection Rule License 1.1**. Permits use, copy, modify, distribute, sell. Requires keeping the author field, a link and a DRL notice, and **match output must retain author identification** [V LICENSE] | 13 of 755 yara files Linux-named [V counted] | **Yes, legally, with attribution**, but DRL is not OSI-approved [I: not on the OSI list]. Keep it in a separate data package. Carrying `author` in alerts fits P4 |
| **Elastic protections-artifacts** | **Elastic License 2.0** [V README]. Bars offering as a hosted/managed service, bars circumventing licence keys, bars stripping notices. Redistribution requires passing on the terms [V elastic.co]. Not OSI. MISP asked for an OSI licence in 2022, 2025 and 2026; no Elastic reply since 2022 [V issue #4] | **248 `Linux_*.yar` files** of 1,057, the richest free Linux set; last commit 2026-11-20 [V GitHub tree] | **No.** One-command opt-in user-download |
| **ReversingLabs yara rules** | **MIT** [V]. Claims "zero false-positive" aim, tested on "over 10B" binaries, no published rate [V] | 22 of 310 files Linux/ELF-named [V counted] | **Yes** |
| **ESET malware-ioc** | BSD-2-Clause [V gh] | some (not counted) | **Yes** |
| **Volexity threat-intel** | BSD-2-Clause (LICENSE.txt) [V] | few [guess] | **Yes** |
| **bartblaze/Yara-rules** | MIT [V gh]. InQuest is MIT but last pushed 2022 [V] | few [guess] | **Yes** |
| **Yara-Rules/rules** | GPL-2.0, last push 2024-04 [V gh] | some | No (keep GPL data out of the repo). User-download |
| **Malpedia signator-rules** | CC BY-SA 4.0 in rule meta (repo has no LICENSE file) [V counted, gh] | mostly Windows families [guess] | Share-alike on the rules. Keep it out of the repo [I] |
| **MalwareBazaar** (hash feeds) | abuse.ch Terms of Use (effective 2025-11-04): MalwareBazaar, URLhaus and ThreatFox are for "not-for-profit purposes". Commercial use "may require a paid subscription… Spamhaus". §7.3 bars copying or derivative works without consent [V]. Exports need an `auth-key`. Recent hashes every 5 min, full dumps hourly [V export page] | ELF subset filterable [I] | **No.** The user supplies their own key; hashes go to a local denylist |
| **YARAify** | CC0 ("Creative Commons principles (CC0) for both commercial and non-commercial purposes", ToU §3.4) [V] | community rules; each author's terms unclear [I] | YARAify *data* yes. Hosted rules: check per rule |

Practical default bundle [I]: ReversingLabs, ESET, Volexity and bartblaze, filtered to ELF/script-relevant rules, plus our own rules. Then an `agent rules fetch {elastic,forge-core,signature-base,malwarebazaar}` command that records each source's licence in the local manifest and in every alert.

## 4. Detection-quality evidence (honest)

- **AV-TEST, 5 Oct 2015**: 900 Linux samples on Ubuntu 12.04 and a 210,000-file false-positive set. Kaspersky 100%, ESET 99.7%, AVG 99%, Symantec 97.2%. ClamAV is in the bottom group, whose rates "ranged between 66.1 and 23 percent" [V av-test.org]. ClamAV's own 66.1% is only in secondary sources [I]. This is **11 years old**.
- **Royal Holloway MSc (G. Raffa, 2020; ISG thesis series 2021)**: 43,553 VirusShare ELF samples, four scans over three weeks. **ClamAV 97.9%, best of four local AVs.** Heuristic detection of Metasploit payloads was "very poor" [V PDF]. Caveat: VirusShare holds known samples, which favours signature engines [I].
- **Splunk, 28 Nov 2022**: 416,561 MalwareBazaar samples. ClamAV **59.94%** overall. It "did well on docx, dlls and elf malware", with no ELF number and no database version stated [V].
- **Public YARA rules**: arXiv 2603.14191 (EASE 2026) mined 8.4 M rules. Benchmarked on 4,026 malware and 2,000 goodware samples, they show "significant noise (false positives) and low recall". The abstract gives no curated-set numbers [V].
- **No reputable measurement found** of YARA Forge, signature-base or Elastic detection on Linux, and no current (2024–2026) AV-TEST/AV-Comparatives Linux comparison that includes a free engine [V: absence after targeted searches].
- **What this means** [I]:
  - Free signatures catch known commodity Linux malware: miners, Mirai/Gafgyt-family bots, known webshells and rootkits.
  - They do not catch new or targeted payloads.
  - The ClamAV numbers swing from 60% to 98% with sample source, so any "% detection" claim we make needs our own reproducible corpus (fits P7).

## 5. Scan triggers under P1

### 5.1 Facts that constrain the design
- **fanotify has no response timeout.** Read permission events wait "until" a response is written or the fd is closed. "Upon close(2), outstanding permission events will be set to allowed" [V fanotify(7)].
  - A 2025-09-11 commit (Szeredi, b8cf8fda522d) adds a **watchdog that only prints a warning**, off by default (`fs.fanotify.watchdog_timeout`) [V commit, LKML fix 2026-07].
  - Waits became killable (2019) and freezable (≈2024) [V LKML/commit threads, secondary mirrors].
  - So a *stuck* (not dead) listener blocks every marked open indefinitely [I].
- `FAN_OPEN_EXEC_PERM` exists since Linux 5.0. It fires only for execve/execveat/uselib, **not for interpreters** reading scripts [V fanotify_mark(2)]. `FAN_DENY_ERRNO` since 6.13 [V].
- **BPF-LSM sleepable hooks** include `bprm_check_security`, `bprm_creds_for_exec`, `file_open`, `mmap_file`, `inode_*` [V kernel/bpf/bpf_lsm.c, master].
- **In-kernel content identity without userspace:**
  - `bpf_ima_file_hash()` "Returns a calculated IMA hash of the file" [V uapi bpf.h]. It computes on demand when IMA has not measured the file or the measurement is stale [V commit msg, Sassu 2022].
  - On this box: `CONFIG_IMA=y`, IMA is in the active LSM list, **`CONFIG_IMA_DEFAULT_HASH="sha1"`** [V `/proc/config.gz`, `/sys/kernel/security/lsm`]. Feeds are SHA-256, so `ima_hash=sha256` would be needed [I].
  - `bpf_get_fsverity_digest` (O(1), verity files only) [V docs.kernel.org].
  - `bpf_get_file_xattr` / **`bpf_set_dentry_xattr` / `bpf_remove_dentry_xattr`**, restricted to `security.bpf.*` [V fs/bpf_fs_kfuncs.c master; first kernel version not checked].
- **`/nix/store` is mounted `ro,nosuid,nodev`** on this box [V findmnt]. Only nix-daemon writes it.

### 5.2 What clamonacc does (for contrast)
- It marks `FAN_ACCESS_PERM | FAN_OPEN_PERM` (not exec-specific), per directory through DDD/inotify or per mount [V fanotif.c].
- Response defaults to `FAN_ALLOW`. It switches to `FAN_DENY` only if infected, or on error when `OnAccessDenyOnError` is set (default no) [V scan/thread.c, clamd.conf.sample].
- Its "deadline" is `OnAccessCurlTimeout` **per connect/send/receive** (default 5 s, 30 s here), so it is not one overall bound. Queueing behind `OnAccessMaxThreads` (default 5) is not bounded by it [I from code].
- It refuses prevention with `OnAccessMountPath` because `/` "would lock up the system" [V OnAccess docs].
- Files over `OnAccessMaxFileSize` (default 5M) pass unscanned [V].

### 5.3 Options compared

| Model | P1 | Coverage | Cost | Verdict |
|---|---|---|---|---|
| **A. Sync scan in kernel path** (BPF-LSM waits for userspace) | **Violates.** Impossible by design anyway: BPF cannot block on userspace | — | — | Rejected |
| **B. fanotify `FAN_OPEN_EXEC_PERM` + userspace deadline** | Only as good as the daemon's own timer. A SIGSTOP'd or deadlocked daemon hangs exec on marked paths [I] | Exec only, no scripts [V] | Scan latency on every miss (libxul 6 s) | **T0 fallback only** (no BPF-LSM). Narrow marks, a responder thread separate from scanners, answer `FAN_ALLOW` at deadline, never mark `/` |
| **C. In-kernel known-verdict lookup + async scan** (recommended) | **Satisfies.** The kernel only reads maps or xattrs | Exec, mmap(PROT_EXEC), open. Scripts via `file_open` by interpreters [I] | Window between write and verdict | **Default** |
| **D. C + strict "deny-unscanned" for high-risk origins** | Satisfies: immediate `-EACCES`, never waits | Closes the window for those origins | UX: "scanning, retry"; FP risk | **Opt-in, audit-first (P5)** |

### 5.4 Recommended model (C + optional D)
1. **Kernel (BPF-LSM).** On `bprm_check_security`, `mmap_file` with `PROT_EXEC`, and `file_open`:
   - Look up `verdict[(dev, ino, change-cookie)]`, or read a `security.bpf.scan` xattr stamp (rule-set epoch + verdict).
   - **Deny only on a positive known-bad** entry, or when the file is in quarantine-pending state.
   - If there is no stamp, allow and emit a ringbuf "unscanned exec" event (priority scan).
   - Invalidate the stamp on any write, truncate or setattr (`file_permission`/`inode_setattr`/`path_truncate`) [I].
   - Optional hash denylist: `bpf_ima_file_hash` in sleepable `bprm_check_security`, **size-capped**. Hashing is in-kernel and bounded by file size, so it does not wait on userspace, but it still adds latency [I].
2. **Triggers for async scan.** Close-after-write (fanotify `FAN_CLOSE_WRITE` *notification*, which never blocks, or an equivalent BPF event), first exec of an unstamped file, rule-set update (rescan stamped files lazily), and a scheduled sweep.
3. **Scanner worker.** A separate unprivileged process with landlock/seccomp. It receives fds over SCM_RIGHTS (the clamd `--fdpass` pattern).
   - YARA-X with `set_timeout` (e.g. 10 s), `max_scan_size`, `use_mmap(false)`, nice and idle IO. It reports "skipped: size/timeout" explicitly (P3).
   - The optional clamd backend handles archives, also async.
4. **On match** (P4 reason: rule id, rule author, source licence):
   - write the deny entry first (kernel blocks new exec/open at once);
   - SIGKILL running holders via pidfd;
   - quarantine.
   - The detection-to-deny latency is the residual window [I].
5. **Strict mode (D).** For files whose writer was a browser or tagged lineage, or that sit in `~/Downloads`, `/tmp` or `/dev/shm`, the kernel returns `-EACCES` until a clean stamp exists. It never waits.
   - Exempt `/nix/store` (read-only, nix-daemon-written) and package-manager-written paths [I].
   - This keeps the report-02 kill criterion (cold Firefox start) safe, because Firefox execs from the store.

Trade-off accepted: model C cannot stop the *first* execution of a new malicious file in the seconds before its scan finishes. clamonacc has its own holes: it fails open on error by default, skips files over 5–100 MB, and does not cover scripts as exec. C's hole is explicit and measurable [I].

## 6. Quarantine

Prior art:
- Microsoft Defender for Endpoint on Linux keeps files in `/var/opt/microsoft/mdatp/quarantine`. Direct file operations are not recommended; you use the CLI. `mdatp threat quarantine list|add|remove|remove-all|restore threat-id --id … --destination-path …|restore threat-path --path … --destination-path …`, plus `threat allowed add --name` [V MS Learn, 2026-04-16].
- clamonacc/clamscan offer only `--move=DIR`, `--copy=DIR` and `--remove`, with no metadata or restore [V OnAccess docs; I for "no restore"].

Recommended practice [I unless marked]:
- **Store.** `/var/lib/<agent>/quarantine/`, `root:root 0700`, excluded from scanning. Never on a user-writable FS. On NixOS declare it via `StateDirectory`.
- **Neutralise first.**
  - Deny entry in the BPF map (in-kernel, immediate).
  - Then act on the **event's fd, not the path** (TOCTOU): `openat2` with `RESOLVE_NO_SYMLINKS`.
  - Copy into the store, `fsync` the file and directory, then unlink the original.
  - Cross-filesystem (`/home` and `/var` are separate here [V findmnt]), so use copy+unlink, not rename.
- **Payload encoding.** XOR or AES-GCM with a per-host key. The aim is not secrecy. It stops accidental execution or opening and stops other scanners (and our sweep) re-detecting it. Mode `0400`, never exec, setuid/setgid stripped.
- **Sidecar JSON.** id (sha256 prefix + timestamp), original path, dev/ino, uid/gid/mode, xattrs, mtime, size, sha256, rule ids + rule-set version + source licence, writer process lineage, the killed PIDs, and the action taken. Append the same record to the ECS log (P6).
- **Restore.**
  - `agent quarantine restore <id> [--to DIR]`. Rescan with current rules and warn if still matching.
  - `renameat2(RENAME_NOREPLACE)`, so it never overwrites.
  - Restore owner and mode, but **never restore setuid/setgid** without `--force`.
  - Add a hash allow-entry so it is not re-quarantined, and log who restored it.
- **Retention.** Size cap + age (e.g. 30 days), plus `purge <id>|--all`. Quarantining a file whose holder was killed must be in the P2 failure table.

## 7. What we lose without ClamAV's engine and database, and mitigations

| Lost | Impact on a Linux desktop | Mitigation |
|---|---|---|
| Archive/container scanning (zip, rar, 7z, tar, gz, iso…) [V docs] | High: downloads arrive zipped [I] | Rust extraction (`zip`/`tar`/`flate2`) with bomb limits in the worker, or the clamd backend |
| PE unpackers, OLE2/PDF/HTML normalisation, mail [V] | Low to medium on Linux (the user already drops Windows families) [V config, I] | clamd backend if wanted |
| Millions of hash sigs (hdb/hsb/mdb) [V formats] | Medium | Own SHA-256 denylist (MalwareBazaar ELF subset, user key) as an in-kernel map or userspace set |
| Bytecode signatures, cert trust DB, phishing/PUA DBs [V] | Low on Linux [I] | None planned |
| Talos's daily curation | Real: no free YARA set has measured Linux recall (section 4) | Opt-in Elastic + Forge downloads; our own corpus to measure |

## 8. Open questions and blockers
- **ClamAV database licence is unresolved.** No official statement found. This affects the user's private lean container too. To resolve it, ask Talos on clamav-users or GitHub [I].
- The kernel version that introduced `bpf_set_dentry_xattr` and `bpf_ima_file_hash` was not checked (both are on master). This gates the xattr-stamp design against the 5.14 floor [I: likely 6.x for xattr set].
- YARA-X static musl + wasmtime build: not verified [guess: works].
- Serialized-rules compatibility across YARA-X minors is undocumented. Compile on host from signed source bundles [I].
- No Linux detection-rate number exists for the recommended rule sets. Building a reproducible ELF/goodware corpus is a prerequisite for any claim (P7).

## Sources
- YARA-X Rust API: https://virustotal.github.io/yara-x/docs/api/rust/ ; docs.rs: https://docs.rs/yara-x/latest/yara_x/ , Scanner: https://docs.rs/yara-x/latest/yara_x/struct.Scanner.html , Rules: https://docs.rs/yara-x/latest/yara_x/struct.Rules.html
- YARA-X vs YARA: https://virustotal.github.io/yara-x/docs/intro/yara-x-vs-yara/ ; repo: https://github.com/VirusTotal/yara-x ; stable blog: https://virustotal.github.io/yara-x/blog/yara-x-is-stable/
- ClamAV On-Access: https://docs.clamav.net/manual/OnAccess.html ; clamd.conf.sample: https://raw.githubusercontent.com/Cisco-Talos/clamav/main/etc/clamd.conf.sample ; clamonacc source: https://github.com/Cisco-Talos/clamav/blob/main/clamonacc/fanotif/fanotif.c , https://github.com/Cisco-Talos/clamav/blob/main/clamonacc/scan/thread.c
- ClamAV docs intro: https://docs.clamav.net/ ; signatures: https://docs.clamav.net/manual/Signatures.html ; YARA in ClamAV: https://docs.clamav.net/manual/Signatures/YaraRules.html ; libclamav: https://docs.clamav.net/manual/Development/libclamav.html ; CVD FAQ: https://docs.clamav.net/faq/faq-cvd.html ; freshclam FAQ: https://docs.clamav.net/faq/faq-freshclam.html ; FAQ: https://docs.clamav.net/faq/faq.html ; COPYING: https://raw.githubusercontent.com/Cisco-Talos/clamav/main/COPYING.txt
- sig2yar: https://github.com/n01e0/sig2yar
- fanotify(7): https://man7.org/linux/man-pages/man7/fanotify.7.html ; fanotify_mark(2): https://man7.org/linux/man-pages/man2/fanotify_mark.2.html ; watchdog commit: https://tangled.org/tjh.dev/kernel/commit/b8cf8fda522d5a37f8948ad8a19a1113cc38710f ; RFC: https://lwn.net/Articles/1028400/ ; fix: https://lkml.iu.edu/2607.3/12841.html ; killable wait thread: https://lkml.iu.edu/hypermail/linux/kernel/1808.2/01883.html ; freezable: https://github.molgen.mpg.de/mariux64/linux/commit/0045fb1bab4eaa8f415c2fd76020bf7b2a3be47a
- BPF: https://raw.githubusercontent.com/torvalds/linux/master/kernel/bpf/bpf_lsm.c ; https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/bpf.h ; https://raw.githubusercontent.com/torvalds/linux/master/fs/bpf_fs_kfuncs.c ; https://docs.kernel.org/bpf/fs_kfuncs.html ; IMA helper commit: https://isrc.iscas.ac.cn/gitlab/mirrors/git.yoctoproject.org/linux-yocto/-/commit/174b16946e39ebd369097e0f773536c91a8c1a4c
- YARA Forge: https://github.com/YARAHQ/yara-forge (config `yara-forge-config.yml`; release 20261122 packages)
- signature-base DRL: https://github.com/Neo23x0/signature-base/blob/master/LICENSE
- Elastic: https://github.com/elastic/protections-artifacts ; ELv2: https://www.elastic.co/licensing/elastic-license ; issue: https://github.com/elastic/protections-artifacts/issues/4
- ReversingLabs: https://github.com/reversinglabs/reversinglabs-yara-rules ; Volexity licence: https://github.com/volexity/threat-intel/blob/main/LICENSE.txt
- abuse.ch ToU: https://abuse.ch/terms-of-use/ ; MalwareBazaar FAQ: https://bazaar.abuse.ch/faq/ ; export: https://bazaar.abuse.ch/export/ ; YARAify: https://yaraify.abuse.ch/about/
- AV-TEST 2015: https://www.av-test.org/en/news/linux-16-security-packages-against-windows-and-linux-malware-put-to-the-test/
- Royal Holloway (Raffa): https://royalholloway.ac.uk/media/16777/giusepperaffaisg.pdf
- Splunk 2022: https://www.splunk.com/en_us/blog/security/how-good-is-clamav-at-detecting-commodity-malware.html
- YARA ecosystem paper: https://arxiv.org/abs/2603.14191
- MDE Linux quarantine: https://learn.microsoft.com/en-us/defender-endpoint/linux-resources
- Local evidence: `<nix-config>/home/profiles/os/clamav.nix`; `/proc/config.gz`; `findmnt`; timing commands in section 2 (scratch: <scratchpad>/yf)
