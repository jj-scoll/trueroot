# W2: Antivirus (G6) — design

Reader: whoever plans and builds W2 in `~/src/trueroot`. Doc type: design (what and why, with the decided parts of the how). Out of scope: the clamd backend, archive extraction, hash denylists, network fetching of rule sets, writer-provenance taint (Phase 3), W5's kill-lineage, W1's hooks.

Labels: **[V]** read in this repo in this session (file:line given). **[C]** concluded from verified facts. **[G]** recalled or guessed, not checked here; each one is a spike or an Open item before code depends on it.

## Intent

Spec G6 (`docs/spec.md:73-91`) replaces ClamAV on the desktop with a YARA-X scanner that can never hang the host. Plan Appendix A (`docs/plans/2026-11-24-lineage-phase0-core.md:826`) binds W2 to: a YARA-X worker (landlock + seccomp, fds over SCM_RIGHTS), a verdict map or xattr stamp, strict mode, quarantine, dedup of repeat detections, and an excluded rule store. W2 also fills the two reserved coverage fields and the two failure-table rows marked `pending:W2`.

The scanner is hygiene, not the product (report 08 §0.3, §4): free rule sets catch known commodity malware and have no measured Linux detection rate. The design therefore spends its effort on the properties, not on recall: no verdict waits (P1), a crash or a skip never reads as "clean" (P2, P3), every match names its rule, source and licence (P4), and nothing denies, kills or quarantines until its audit run has been read (P5).

## Goals

1. Files are scanned asynchronously by YARA-X in a sandboxed worker process. The kernel never waits for a scan.
2. A scan produces one of four results: `clean`, `match`, `skipped(<reason>)`, `failed(<reason>)`. Only `clean` ever counts as clean.
3. Every file that was due a scan and did not get a verdict is counted, by reason, in `status.json`, and `Coverage.scan_backlog` and `Coverage.skipped_by_size` are populated.
4. A match emits one alert with rule id, rule set, licence and author. Repeats of the same (dev, ino, rule) collapse into a counter.
5. In enforce mode a known-bad file is denied in-kernel at exec, executable mmap and open; its holders are killed; it is quarantined and can be restored by id.
6. Strict mode (opt-in) denies exec of a not-yet-scanned file in a high-risk location, immediately and without waiting.
7. The scanner never scans its own rule store, rule imports, quarantine or event files.
8. The two `pending:W2` failure rows get a declared state and a VM scenario each.
9. Everything ships in audit: W2 enabled with defaults scans and alerts, and changes nothing on the host.

## Non-goals

- **clamd backend, archive extraction, unpackers.** Not in the Appendix A row. Archives are an unscanned class and are listed as a permanent gap.
- **Hash denylist (MalwareBazaar, `bpf_ima_file_hash`).** Report 08 §7 lists it as a mitigation; it is not in the row.
- **`trueroot sigs fetch` over the network.** W2 ships `sigs add <local path>` only (see Open items).
- **xattr stamps (`security.bpf.scan`).** The kfunc's first kernel version is unverified (report 08 §8) and setting an xattr changes the ctime the stamp would record. The verdict map works on every T2 kernel. Revisit with Phase 3.
- **Writer-provenance strict mode** ("written by a browser or a tagged lineage"). That is Phase 3's taint (spec §8). W2's strict mode is location-based (Open item 2).
- **Kill-lineage.** W2 kills holders of one inode. Killing a tree is W5.
- **Detection-rate claims.** None without a reproducible corpus (report 08 §8).
- **Memory or process scanning.** YARA-X does not implement it (report 08 §2).

## Anti-goals (a failure even if it "works")

- Any exec, open or mmap waits for a scan, the worker or the daemon.
- A file over the size cap, a timed-out scan or a crashed worker is reported as clean, or reported nowhere. (The incumbent does this: report 08 §1, the 240 MB `libxul.so` returning `OK`.)
- A false positive on a system binary denies or kills it and the desktop stops working or does not boot.
- The scanner detects its own rules, or re-reports one file 350 times (spec G6 lessons, `docs/spec.md:88-90`).
- A rule set is shipped without a licence that allows it, or an alert drops the author a licence requires (DRL 1.1, report 08 §3).
- A golden-file diff in `trueroot-events`.
- A quarantine that removes a file other than the one that was scanned, or that loses the only copy.

## Constraints

- **Frozen contracts** (plan Appendix A): `trueroot-common` v1 and `SCHEMA_VERSION = 1` (`crates/trueroot-events/src/lib.rs:26`). A golden diff needs a version bump.
- **P1 / Global Constraints:** no fanotify permission events, no verdict waits on userspace. fanotify *notification* events are not banned, but W2 does not need them.
- **No async runtime**; std threads. **One static musl binary**, five distro legs, no distro tooling. **The daemon opens no INET sockets.**
- **Malware rules never go to `/tmp` or a scratchpad** (plan Global Constraints): ClamAV on-access watches `/tmp` and `/dev/shm` on the dev box. Tests use self-written marker rules only. No EICAR, no real samples.
- **Enforces nothing by default:** `enforce_enabled = false` (`crates/trueroot/src/config.rs:61`), and in-kernel denies require `enforcing()` (`crates/trueroot-ebpf/src/maps.rs:154`).
- **`InodeKey` is `(s_dev, ino)`** (`crates/trueroot-common/src/lib.rs:168-174`) and is not unique on btrfs/bcachefs (`docs/limitations.md`, "On btrfs and bcachefs").
- **Coverage payload:** `scan_backlog` and `skipped_by_size` are `Option<u64>`, absent while no scanner exists (`crates/trueroot-events/src/coverage.rs:131-155`). `snapshot_from_status` sets both to `None` today (`crates/trueroot/src/coverage.rs:345-346`). W8 treated the payload as closed to new fields.
- **Task 0.4 verdict: one binary.** `docs/spikes/yrx-static.md:3-4` [V]: the worker is a mode of the single static binary (the spike calls it `lineage`, the pre-rename name). The spike measured one literal rule on random data and says W2 must re-measure on a realistic rule set before quoting any number.
- **YARA-X facts** (report 08 §2, not re-checked): BSD-3, MSRV 1.95, pulls in wasmtime (JIT), default `use_mmap` can SIGBUS on truncation, no cross-version guarantee for serialized rules, core rule set compiles in about 2.9 s at about 207 MB peak RSS, 240 MB file scans in about 6 s.

## Approaches considered

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| A | fanotify `FAN_OPEN_EXEC_PERM`, scan before allowing | Closes the first-exec window. The kernel has no timeout for permission events; a stuck daemon hangs exec | Rejected (P1, Global Constraints) |
| B | Verdict map only, strict off; scan on exec and on a sweep | Smallest. No strict mode, which the row requires | Rejected as the end state; it is slice 1 |
| **C** | **Async scan in a sandboxed worker; kernel looks up known verdicts only (`AV_DENY`, `AV_CLEAN` keyed by `InodeKey` with a change cookie); location-based strict mode; three slices, each audit-first** | Accepted hole: the first exec of a new bad file can run before its scan ends. Strict covers locations, not writers | **Chosen** |
| D | C with xattr stamps instead of maps | Stamps survive reboot. Kernel floor unverified; needs write hooks to invalidate; the stamp write changes ctime | Rejected for W2 (non-goal) |
| E | C with write-time `PENDING` marks so strict follows the writer's lineage | Matches spec G6's wording. Needs a mark on every open-for-write by a tagged lineage, a non-LRU map that can fill, and it denies an agent's own build-then-run loop until each binary is scanned | Not chosen; Open item 2 |

Why the cookie instead of write hooks: a hook that invalidates on every write (`file_permission`) sits on the hottest path in the kernel (P7) and W2 would own it. Comparing the inode's current `(ctime, size)` with the pair recorded at scan time costs nothing on write and one extra read at lookup [C].

## Design (decided parts)

Three slices. Each is usable alone, each ships in audit, and a later slice does not change an earlier one's events.

| Slice | Adds | New kernel programs |
|---|---|---|
| 1. Scan and report | Worker, sandbox, rule store, exec and sweep triggers, events, dedup, coverage, "scanner-worker crash" row | none |
| 2. Known-bad response | `AV_DENY` lookup, holder kill, quarantine, restore, "quarantine of a killed holder" row | `av` group |
| 3. Strict mode | `AV_CLEAN`, strict locations, write trigger | extends `av` group |

### Worker process

- **One binary.** Hidden subcommand `trueroot scan-worker`, started by the daemon as `/proc/self/exe scan-worker` with one `AF_UNIX`/`SOCK_SEQPACKET` socket as fd 3. Pool size `av_workers` (default 2; report 08 §2: thread count multiplies scanner memory).
- **Sandbox, in two stages.**
  - Stage 1, before the worker reads one byte of rules: `setgroups([])`, drop to `av_worker_uid`/`av_worker_gid`, clear all capabilities and the bounding set, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_NOFILE`/`RLIMIT_AS`/`RLIMIT_CORE=0`, and a landlock ruleset that handles every filesystem right the running ABI knows and allows none. The worker never opens a path; it only reads fds it was sent.
  - Stage 2, after the rules compile and before the first file fd: a seccomp allowlist with default `KILL_PROCESS`. Denied by category, decided here: `open*`/`creat`, `socket`/`connect`/`bind`, `execve*`, process-creating `clone`/`fork`, `ptrace`, `kill` of other pids, `mount`, `bpf`, `io_uring_*`, `ioctl`. Two stages because wasmtime's JIT needs `mmap`/`mprotect` with exec during compile [G].
  - **Seccomp is mandatory:** if the filter cannot be installed the worker exits and the scanner state is `down`. **Landlock is best-effort and reported:** absent landlock (not in the LSM list, or pre-5.13) is shown as `scanner.sandbox.landlock_abi: null` in status; the worker still runs under seccomp and the uid drop [C: seccomp alone already blocks every path-based call].
- **Rules reach the worker as fds.** The daemon opens the rule files and sends them; the worker compiles on the host at start (report 08 §8: no serialized rules across versions). After compiling it reports its rule table once: index, identifier, namespace, `author`, `license`. The daemon keeps that table; scan replies carry rule **indices** only, so a worker reply is bounded integers, not strings.
- **Scan request:** `{id, size, deadline}` plus one fd. **Reply:** `{id, result, rule_indices[], bytes_scanned, duration_ms}`.
- **Scanner settings:** `use_mmap(false)` (truncation cannot SIGBUS the worker), `set_timeout(av_scan_timeout_s)`, read at most `av_max_scan_bytes`. The daemon also runs its own wall-clock deadline; a worker that misses it by a grace period is SIGKILLed by pidfd and replaced.
- **The daemon opens the file, not the worker:** `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, then `fstat`. Only regular files are sent. The daemon records the key and the cookie `(ctime_ns, size)` from that fd before and after the scan; a change discards the result and re-queues the file. A dedicated opener thread does this, never the heartbeat thread or the pipeline's writer thread (`crates/trueroot/src/pipeline.rs:88`).
- **Filesystems that can hang an open** (FUSE, NFS, CIFS, autofs, by mountinfo type) are not opened. They count in `skipped_fs` and are a permanent gap.

### Rule store and self-exclusion (spec lesson 1)

- Rule sources live under `state_dir/sigs/` (default `/var/lib/trueroot/sigs`), root-only 0700, with `manifest.json`: per source its name, licence (SPDX id or the licence's name), origin, sha256 and import time. `sigs add` stages inside `state_dir/sigs/staging/`, never `/tmp`.
- **Bundled sets** (spec builder's call): ReversingLabs (MIT), ESET and Volexity (BSD-2), bartblaze (MIT), filtered to ELF and script rules, plus trueroot's own. Their notices go in `NOTICE`. They are embedded encoded (not plain text), so another scanner reading the trueroot binary does not match them; a test proves it (K-AV-4).
- **CLI:** `trueroot sigs list | add <path> --licence <id> | remove <name>`. Any change bumps the **rule epoch** (a counter in the manifest) and restarts the workers.
- **Excluded from every trigger:** `state_dir/sigs`, `state_dir/quarantine`, `state_dir/store`, `ecs_dir`. The test is a prefix match on the opened fd's `/proc/self/fd/N` path against those roots. That is sound because each root is root-only 0700, so no other user can link a file in or out [C].
- Rule source text is never written to the ECS feed, the store or the log.

### Triggers and queue

| Trigger | Slice | Source | Priority |
|---|---|---|---|
| Exec of a file with no current verdict | 1 | The existing exec event: `RawExec.exe`, `.script` and their paths (`crates/trueroot-common/src/lib.rs:230`). Needs no new kernel code | high |
| Sweep of `av_watch_dirs` (default: each home's `Downloads`, `/tmp`, `/dev/shm`) at start, every `av_sweep_interval_s`, and after a rule-epoch change | 1 | Userspace walk | low |
| Hit on a strict-unscanned file | 3 | `RawAvHit` from the kernel | high |
| Open-for-write in a strict location | 3 | `RawAvHit` (kind `WRITE_OPEN`); the daemon scans once the cookie has been stable for a short settle time | normal |

- **Getting the fd for an exec:** open `/proc/<tgid>/exe` and check its key equals `RawExec.exe`; this survives relative paths and mount namespaces. If the process is gone, open the recorded path and check the key. If neither matches, count `unresolved`.
- **Verdict cache (userspace):** key → `{ctime_ns, size, epoch, result}`, in memory, LRU. A file is due when it has no entry, or its cookie or the epoch differs. Clean results of an older epoch are rescanned lazily, at low priority.
- **Queue:** bounded (`av_queue_max`), one entry per key. On overflow the lowest priority entry is dropped and counted in `queue_overflow`.
- **Racy-clean rule:** a `clean` result is recorded only when the file's ctime is older than the scan start by a margin above the kernel's coarse clock tick; otherwise the file is re-queued after a short delay. Without it a write in the same tick as the last ctime would go unseen [C, the git "racily clean" case].

### Kernel side (slices 2 and 3)

All new state is in new maps and new programs. No existing map, struct or program changes shape.

- **Programs**, a new loader group `av`, attached only at T2: `lsm/bprm_check_security`, `lsm/mmap_file` (acts only on `PROT_EXEC` file mappings), `lsm/file_open` (slice 2: `AV_DENY` lookup; slice 3: the write-open record). They are separate programs from `trueroot_fopen` (`crates/trueroot-ebpf/src/main.rs:84-93`), so the AV lookup runs for untagged openers too (the policy walk returns early when the opener has no tags, `crates/trueroot-ebpf/src/policy.rs:96-100`) and has its own verifier budget. Each returns the previous LSM's verdict when that is non-zero, as `trueroot_fopen` does.
- **A failed `av` attach** leaves the tier alone: the scanner keeps scanning and alerting, in-kernel deny and strict are off, the hooks appear in `hooks_failed`, coverage reads `degraded` [C: `derive_status` degrades on any failed hook, `crates/trueroot/src/coverage.rs:200`; the loader's group handling for a third LSM group is the builder's to check].
- **Below T2** there is no in-kernel deny. Scanning, alerts, holder kill and quarantine still work; a hit on a known-bad file is detected from the exec event in userspace.
- **Maps:**

| Map | Type | Key → value | Purpose |
|---|---|---|---|
| `AV_DENY` | hash, 4096, never LRU | `InodeKey` → `{ctime_ns, size, rule_ref, flags, hits, last_report_ns}` | Known-bad. A full map fails the insert, which is counted |
| `AV_CLEAN` | LRU hash, 16384 | `InodeKey` → `{ctime_ns, size, epoch}` | Clean stamps, read only for strict. Eviction fails closed (rescan) |
| `AV_STRICT_DEV` | hash, 64 | `s_dev` → `u8` | Whole filesystems that are strict (`/tmp`, `/dev/shm` when they are their own tmpfs) |
| `AV_STRICT_DIR` | hash, 256 | `InodeKey` → `u8` | Strict directories; the program walks at most 16 parent dentries |
| `AV_CONFIG` | array, 8 | index → `u64` | `MODE`, `STRICT` (0 off, 1 audit, 2 enforce), `RULES_EPOCH` |
| `AV_DROPS` | per-CPU array, 8 | index → `u64` | `HIT` record dropped, `DENY_FULL`, `WALK_TRUNCATED` |

  `CONFIG` (`config_idx::LEN = 8`, five used, `lib.rs:55-66`) and `DROPS` (`drop_idx::LEN = 8`, seven used, `lib.rs:80-93`) are left alone so W2 does not compete for their last slots.
- **Lookup (never waits, never sleeps on userspace):**
  1. `AV_DENY[key]` present **and** the entry's `(ctime_ns, size)` equals the inode's now → known-bad. A changed file is no longer the scanned content, so it falls through as unscanned and is rescanned.
  2. Else, on `bprm_check_security` and executable `mmap_file` only, if the file is in a strict location: valid when `AV_CLEAN[key]` matches the inode's `(ctime_ns, size)` and the inode has no writers (`i_writecount <= 0`). Not valid → strict-unscanned.
  3. Else allow.
- **Effect:** `-EACCES` only when the matching mode is `enforce` and `enforcing()` holds. Otherwise allow and report. The record reuses the existing meanings of `effective`: audit, denied, audit-because-stale-heartbeat (`crates/trueroot-events/src/ecs.rs:21-25`).
- **Record:** `RawAvHit { hdr: EventHeader, kind, effective, object: InodeKey, rule_ref, path[256] }`, a new raw kind. The accessor's lineage comes with the header (`crates/trueroot-ebpf/src/events.rs:53`), so every hit carries a chain (P4). The kernel emits at most one record per inode per second and adds the rest to the entry's `hits`; the daemon reads `hits` when it writes the summary.
- **Strict denies exec-like use only.** Denying plain opens in `/tmp` would break every compiler that writes then reads a temp file.
- **The cookie closes the btrfs key collision in practice:** a second file with the same `(s_dev, ino)` in another subvolume would also need the same ctime nanoseconds and size, and a user cannot choose ctime [C].
- **New BTF offsets** (contract `trueroot::btf::OFFSETS`, `crates/trueroot/src/btf.rs:19`): inode ctime, `i_size`, `i_writecount`, `i_mode`, `file.f_mode`, `dentry.d_parent`, `dentry.d_inode`. The ctime field was renamed across kernels (`i_ctime`, `__i_ctime`, `i_ctime_sec`/`i_ctime_nsec`) [G], and the table holds one path per offset today, so it needs alternates. This is spike K-AV-3.

### On a match

- **Audit (default):** the alert, a verdict-cache entry, nothing else.
- **Enforce (`av_mode = "enforce"` and `enforce_enabled`), in this order:**
  1. Insert the `AV_DENY` entry. New exec, mmap and open are refused from here.
  2. Kill holders: processes whose executable or an executable mapping is the inode, found from `/proc/<pid>/exe` and `/proc/<pid>/maps`, each killed through a pidfd after re-checking the key. Repeat until a pass finds none, at most 5 passes. Never pid 1, the daemon, a worker or a kernel thread.
  3. Quarantine.
- **System-file guard:** a match on a file under `av_alert_only_paths` (default `/nix/store`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`) is alert-only in every mode: no deny entry, no kill, no quarantine, until an operator runs `trueroot quarantine add <path>`. A false positive on `bash` must not stop the desktop (Open item 3).
- **Allow list:** `state_dir/av/allow.json`, sha256 entries. A matched file is hashed; if its hash is allowed the match is recorded as `allowed` and nothing else happens.
- **Deny entries after a restart or reboot:** maps are pinned and survive a daemon restart (`crates/trueroot-ebpf/src/maps.rs:3-6`). They do not survive a reboot. Known-bad paths that were not quarantined are kept in `state_dir/av/known-bad.json` and re-queued at high priority at start; until each rescan ends that file is unscanned, and the window is stated in limitations.

### Quarantine

- **Store:** `state_dir/quarantine/` (default `/var/lib/trueroot/quarantine`), root-only 0700. Per item `<id>.bin` (mode 0400, XOR-encoded with a per-host key file; the aim is that it cannot be run or re-detected, not secrecy) and `<id>.json`.
- **Sidecar:** id, original path, key, uid/gid/mode, mtime, size, sha256, link count, rule ids with rule set, licence, author and rule epoch, the triggering process chain when there was one, pids killed, holders remaining, action taken.
- **Order:** copy from the **scan's own fd** (the content that was scanned, not whatever the path names now), fsync payload, sidecar and directory, and only then remove the original name. The removal must never remove another file: rename the name to a random name in the same directory, check the renamed entry is the scanned inode, undo with `RENAME_NOREPLACE` if not, unlink if so.
- **Failure:** if the copy fails (ENOSPC, over `quarantine_max_bytes`) or the name cannot be removed (read-only or immutable), the deny entry stays, the original stays, and the event says `quarantine: failed(<reason>)`. Nothing is reported quarantined that is not in the store.
- **A crash between the fsync and the unlink** leaves both copies. At start the daemon removes `*.tmp`, and a rescan of the known-bad path finds an existing item with the same sha256 and path and only removes the name.
- **Hard links:** only the scanned name is removed. The deny entry covers the inode while it lives; the link count is in the sidecar and the event.
- **CLI:** `trueroot quarantine list | add <path> | restore <id> [--to DIR] | purge <id>|--all`. The CLI acts on the files and the pinned maps directly; W2 adds no control socket (none exists today [V: no `UnixListener` in `crates/`]).
- **Restore:** rescan with the current rules and refuse without `--force` if it still matches; write beside the destination and `renameat2(RENAME_NOREPLACE)`; restore owner and mode with setuid/setgid always stripped (spec `docs/spec.md:91`); add the sha256 to the allow list; emit `av_restore` with the invoking uid.
- **Retention:** `quarantine_retention_days` and `quarantine_max_bytes`. Each purge, automatic or manual, emits an event, because it destroys evidence.

### Events, dedup and explain (spec lesson 2)

- **New `event.action` values**, all `event.category = ["malware"]` and `event.kind = "alert"` except `av_skip`, which is `event.kind = "event"` (amended for #37: a skip found nothing and is not an alert): `av_match` (a scan found a rule), `av_hit` (access to a known-bad or strict-unscanned file), `av_skip` (a file due a scan got no verdict), `av_quarantine`, `av_restore`. None is `exec` or `exit`, so each takes the store's priority queue and bypasses the ECS rate limit with no code change (`crates/trueroot/src/store.rs:100`, `crates/trueroot/src/sink.rs:628`). The store schema needs no change: `events.kind` and `events.rule_id` are free text (`crates/trueroot/src/store/schema.sql`).
- **Fields that exist and are used as they are:** `rule.{id,name,ruleset,license}` (`ecs.rs:112-120`; `ruleset` and `license` have no writer today), `file.{path,inode,device}` (`ecs.rs:103-109`), `lineage.{mode,effective,reason,chain}`. `trueroot explain` already prints the rule's source and licence (`crates/trueroot/src/cli/explain.rs:82-90`).
- **New optional fields, omitted when empty:** `rule.author`, `file.size`, `file.hash.sha256`, and one object `lineage.scan { rules_epoch, trigger, skip_reason, repeat_count, first_event_id, quarantine_id, quarantine_error, killed_pids, holders_remaining }`. Existing goldens do not change; each new action gets a golden. Whether this needs `SCHEMA_VERSION = 2` is Open item 1.
- **Dedup key `(dev, ino, rule)`.** The first occurrence emits at once. Later ones only count. While a key's count is above zero, one summary event per `av_dedup_interval_s` carries `repeat_count` and `first_event_id`. The state is in memory and bounded; an evicted key emits its summary first. `av_skip` is deduped the same way on `(dev, ino, cookie, reason)`.
- **Sweep-triggered matches have no process**, so no chain; `lineage.scan.trigger = "sweep"` says why.

### Coverage and status (P3)

- **`scan_backlog`** = files queued plus in flight, at the tick. **`skipped_by_size`** = files due a scan that were over `av_max_scan_bytes`, since daemon start. Both are `Some` whenever `av_enabled` is true, including `Some(0)`, and stay absent when AV is off, which keeps `scan_backlog_absent_not_zero` true (`crates/trueroot/tests/coverage.rs:85`).
- **`status.json` gains `scanner`** (status.json is daemon-internal, not frozen): `state` (`off`, `starting`, `running`, `down`), `mode`, `strict`, `strict_suspended`, `workers`, `rules_epoch`, `rules`, `sandbox {landlock_abi, seccomp, uid}`, `backlog`, `scanned`, `matches`, `deny_entries`, `quarantine {items, bytes, failed}`, and `unscanned { size, fs, vanished, unresolved, timeout, worker_crash, io_error, queue_overflow, down, kernel_record_drops }`.
- **What reads `degraded`:** a new count in `timeout`, `worker_crash`, `io_error`, `queue_overflow`, `down`, `kernel_record_drops`, `unresolved`, a failed quarantine, a full `AV_DENY`, or `state = down` on that tick. `Snapshot` (`crates/trueroot/src/coverage.rs:37`, internal) gains the inputs; the payload does not change.
- **What does not:** `size`, `fs` and `vanished` are limits by design, as W8's age and cap deletions are. They are counted, `size` is in the payload, each file gets an `av_skip` event, and the classes are added to `PERMANENT_GAPS` (`coverage.rs:29`): archives, files over the size cap, network and FUSE filesystems, scripts passed to an interpreter as an argument, libraries outside the watch directories.
- **A change in either coverage field, or in `scanner.state`, emits a coverage event at once**, as a drop does today (`coverage.rs:100`).
- **`trueroot status` exits 1** while AV is enabled and `scanner.state` is not `running`, by W8's rule of current state only (`crates/trueroot/src/cli/status.rs:74-81`). Counters never change the exit code.

### Failure rows (replace the two `pending:W2` rows, `docs/failure-table.md:21-22`)

| Condition | Resulting state | Test |
|---|---|---|
| Scanner-worker crash | The file in flight has no verdict: counted `unscanned.worker_crash`, never clean. The worker is replaced and the file retried once; a second crash on the same file caches `failed` for that cookie and epoch and emits `av_skip`. Hooks, verdict lookups, store and heartbeat are unaffected. With no worker for `av_strict_grace_s`, `state = down`, coverage `degraded` every tick, `status` exits 1, and strict mode drops to audit (`strict_suspended`); known-bad denies stay | `scanner_worker_crash_is_unscanned` |
| Quarantine of a killed holder | The deny entry is written first, so a killed holder cannot be re-executed. Holders are killed by pidfd, the file is copied from the scan fd, then its name removed. If a holder survives 5 passes, or the copy or removal fails, the deny entry stays, the event records the failure and the remaining holders, and coverage reads `degraded` | `quarantine_of_killed_holder` |

Strict suspends when the scanner is down because a strict deny with no scanner can never clear: every new file in `/tmp` would stay unexecutable until someone repaired the daemon. A file that itself crashes the worker never gets a clean stamp, so it stays denied in strict.

### Config (all `serde(default)`; unknown keys still ignored)

| Key | Default |
|---|---|
| `av_enabled` | `false` until the audit soak (K-AV-8) is read |
| `av_mode` | `"audit"` (`"enforce"` also needs `enforce_enabled`) |
| `av_strict` | `"off"` (`"audit"`, `"enforce"`) |
| `av_workers` | 2 |
| `av_max_scan_bytes` | 256 MiB (provisional) |
| `av_scan_timeout_s` | 10 |
| `av_queue_max` | 4096 |
| `av_watch_dirs` | `["~/Downloads", "/tmp", "/dev/shm"]`; also the strict locations |
| `av_sweep_interval_s` | 3600 |
| `av_dedup_interval_s` | 3600 |
| `av_strict_grace_s` | 30 |
| `av_alert_only_paths` | `/nix/store`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot` |
| `av_worker_uid`, `av_worker_gid` | 65534 (Open item 5) |
| `quarantine_retention_days`, `quarantine_max_bytes` | 30, 1 GiB |

`av_mode` and `av_strict` are enums, so a wrong value is a parse error (`config.rs:3-4`). A misspelt key is ignored and leaves the safer default; `trueroot status` prints the effective mode so that is visible. Sizes and counts are clamped with a warning, as `Config::ecs_limits` does (`config.rs:135`).

## Tests

**Kill-tests** (Appendix A: report 08 §8, the Task 0.4 verdict, spec G6's lessons). Report 08 §8 gives five open questions, not named tests; they are numbered here.

| Id | From | Test | Fails → |
|---|---|---|---|
| K-AV-1 | 08 §8 static build; spike 0.4's own caveat | The worker in the static musl binary compiles and scans with the bundled rule set, x86_64 and aarch64; time within 1.5× glibc; record RSS per worker | Try mimalloc; then two binaries |
| K-AV-2 | 08 §8 serialized rules | Rules compile from source at start; a cache from another build is refused | No cache |
| K-AV-3 | 08 §8 kernel versions | On each T2 leg: the offsets resolve; a write, a truncate by path and a write through an old writable mmap each make a deny entry and a clean stamp stop matching | Strict is unavailable on that leg and says so |
| K-AV-4 | G6 lesson 1 | Importing a rule file that contains its own marker gives zero detections; the dev box's ClamAV reports the trueroot package clean | Change the embedding |
| K-AV-5 | G6 lesson 2 | 350 accesses to one known-bad file give one `av_hit` and one summary with `repeat_count = 349` | — |
| K-AV-6 | 08 §1 (the incumbent's silent 100 MB cap) | A file over the cap increments `skipped_by_size` and emits `av_skip`; no path reports it clean | — |
| K-AV-7 | P1 | With the worker and then the daemon SIGSTOPped: exec of an unscanned file is not delayed; a strict deny returns at once; after the heartbeat timeout denies fall open | Design is wrong |
| K-AV-8 | P5, spec migration step 1 | Audit soak on the desktop beside ClamAV: every match triaged, strict would-denies counted per day | Narrow the watch set or the bundled rules before any enforce |
| — | 08 §8 ClamAV database licence | Not applicable: no CVDs, no clamd backend in W2 | — |
| — | 08 §8 detection rate | No test. W2 makes no detection-rate claim | — |

**Unit:** protocol framing and bounds (oversized, truncated, unknown rule index); cookie compare; the racy-clean rule; queue priority and overflow accounting; dedup counters and summary timing; exclusion prefix test; manifest and epoch; sidecar round trip; restore refuses overwrite and strips setuid; config clamps; `status` exit rule; coverage fields absent when AV is off.

**Golden:** one file per new action. Existing goldens byte-identical.

**VM scenarios** (`Scenario`, `crates/trueroot-vmtest/src/scenarios/mod.rs:41`; marker rule `TRUEROOT-AV-TEST-MARKER`, files created under a test directory outside `/tmp`):

- `av_exec_match_alerts_audit` (all legs): one `av_match` with rule set and licence; the file still runs.
- `scanner_worker_crash_is_unscanned` (all legs): failure row 1.
- `av_oversize_is_skipped_not_clean` (all legs): K-AV-6.
- `av_rule_store_not_scanned`, `av_repeat_hits_collapse` (all legs): K-AV-4 (first half), K-AV-5.
- `av_known_bad_denied_enforce` (`T2_LEGS`): exec, executable mmap and open return `EACCES`; rewriting the file makes the entry stop matching.
- `quarantine_of_killed_holder` (`T2_LEGS`): failure row 2, plus restore by id.
- `av_strict_denies_unscanned_exec` (`T2_LEGS`): immediate `EACCES`, allowed after the scan; worker down past the grace period suspends strict.
- `av_no_verdict_waits` (`T2_LEGS`): K-AV-7.

`cargo xtask failure-table-check` then stops accepting `pending:W2` (`xtask/src/failure_table.rs:14`).

## Shared surfaces touched

| Surface | Change | Conflict to watch |
|---|---|---|
| Policy `Hook` enum, policy `version` | **None** | Open item 4's other option would put `[antivirus]` in the policy and share W1's version 2 |
| `SCHEMA_VERSION` | **Stays 1** if Open item 1 goes as recommended | Every workstream adds actions and fields; one rule for all |
| `trueroot-events` types | New actions `av_match`, `av_hit`, `av_skip`, `av_quarantine`, `av_restore`; optional `rule.author`, `file.size`, `file.hash.sha256`, `lineage.scan`; first writer of `rule.ruleset` and `rule.license` | W3 is likely to want `file.hash` and `file.size` too; W6 (Sigma) reads `rule.*` |
| `Coverage` payload | Populates `scan_backlog`, `skipped_by_size`. No new field | — |
| `PERMANENT_GAPS` | Five AV entries added | W1, W3, W4 may add entries |
| `CoverageTracker` / `Snapshot` | New internal inputs (scanner degraded, state change) | Every workstream extends `Snapshot` and `derive_status`'s inputs |
| `failure-table.md` | Two `pending:W2` rows replaced; `xtask` `PENDING` loses `W2` | W5 edits the same file and constant |
| `limitations.md` | New "Antivirus" section | — |
| eBPF maps | New: `AV_DENY`, `AV_CLEAN`, `AV_STRICT_DEV`, `AV_STRICT_DIR`, `AV_CONFIG`, `AV_DROPS`, added to `maps::ALL`. `CONFIG`, `DROPS`, `EVENTS` layouts untouched | `EVENTS` ring-buffer volume is shared by all |
| `trueroot-common` | New raw kind `KIND_AV_HIT` (next free is 5; `lib.rs:140-144`), `RawAvHit`, the AV map value types. Additive | **W1, W3, W4, W5 will each want kind 5.** Allocate ranges |
| eBPF programs, loader | New group `av`: `lsm/bprm_check_security`, `lsm/mmap_file`, `lsm/file_open`, with pin names `av_bprm_check`, `av_mmap_file`, `av_file_open` | W1 also attaches to `bprm_check_security` and `file_open`; pin names must differ (`crates/trueroot/src/loader.rs:99-104`); attach order between W1 and W2 programs on one hook |
| BTF offsets (`btf::OFFSETS`) | Inode ctime (with alternates), `i_size`, `i_writecount`, `i_mode`, `f_mode`, `d_parent`, `d_inode` | W1 and W3 need several of the same; the alternates mechanism is new |
| `Config` keys | The `av_*` and `quarantine_*` keys above | Prefixes are W2's alone |
| `status.json` | New top-level `scanner` | — |
| `trueroot status` exit code | Also 1 while AV is enabled and the scanner is not running | Other workstreams adding conditions to the same expression |
| CLI | New `sigs`, `quarantine`; hidden `scan-worker` | W5 lists quarantine under G9 "as in G6" |
| `state_dir` layout | New `sigs/`, `quarantine/`, `av/` | W3 baseline directory |
| Cargo | New crates: `yara-x` pinned, a landlock crate, a seccomp crate, a sha2 crate; `deny.toml` licences to check; MSRV 1.95 | W3 needs sha2 too |
| `NOTICE` | Bundled rule sets' notices | — |
| NixOS module | No option needed (`settings` passes through, `nix/module.nix:20`) | Any later unit hardening must leave the worker able to drop uid and install seccomp |

## Left to the builder

- The exact seccomp allowlist, found by running the test corpus under the filter; and which seccomp and landlock crates (licences through `cargo deny`).
- Wire format of the worker protocol; worker respawn backoff; the settle time and the racy-clean margin.
- Where the scanner manager lives and how its counters reach `status.json`.
- How the holder search reads `/proc` and how the loader treats a third LSM group.
- Payload encoding details, id format, the allow-list and known-bad file formats.
- Whether compiled rules are cached under `state_dir/sigs/cache` (keyed by build id and source sha256).
- How the VM tests build a worker-crashing input without a real parser bug (a hidden test flag, as `--test-alloc-balloon` does, `crates/trueroot/src/main.rs:55-56`).

## Open items

1. **Do additive events and fields need `SCHEMA_VERSION = 2`?** The rule says "any later golden change bumps it" (`crates/trueroot-events/src/lib.rs:24-26`); W2 adds goldens and optional fields and changes none. Options: (a) additive and omitted-when-empty needs no bump, the precedent being `Process.exit_code` (`ecs.rs:71-74`); (b) one bump to 2 shared by every Phase-2 workstream. Recommendation: (a), ruled once for all seven.
2. **Strict mode's scope.** Spec G6 says "written by a browser or a tagged lineage, or sitting in `~/Downloads`, `/tmp` or `/dev/shm`". Options: (a) locations only in W2, writer-based strict arrives with Phase 3's taint; (b) W2 adds write-time `PENDING` marks (approach E). Recommendation: (a). Writer-based strict denies an agent's own compile-then-run until each binary is scanned, and K4 (does a taint survive `cargo build`'s write-then-rename) is not answered. This narrows spec G6 and needs the owner's yes.
3. **System-file guard.** Options: (a) matches under `av_alert_only_paths` are alert-only until an operator confirms; (b) treat every path alike. Recommendation: (a); it follows the threat model (untagged root is trusted) and the first anti-goal in spec §4. Cost: malware dropped into `/usr` by root is only alerted on.
4. **Where `av_mode` and `av_strict` live.** Options: (a) config keys, gated by `enforce_enabled`; (b) an `[antivirus]` table in the policy file, which has `deny_unknown_fields` and would go through `policy check`, but needs policy version 2 together with W1. Recommendation: (a) now; move with W1's bump if the owner wants every deny switch in the policy.
5. **Worker identity.** Options: (a) uid/gid 65534 by default, overridable, with the NixOS module creating a dedicated user; (b) stay uid 0 with no capabilities, relying on landlock and seccomp; (c) a user namespace. Recommendation: (a). The static binary cannot create users on the other four legs.
6. **`sigs fetch`.** Spec G6 names it. The daemon may not open INET sockets; a CLI fetch would add an HTTP and TLS stack to the binary, and ClamAV's CDN forbids scripted fetches anyway. Options: (a) `sigs add <path>` only, with the fetch commands documented; (b) built-in fetch in the CLI. Recommendation: (a) for W2.
7. **Verdict cache across restarts.** Not persisted in this design, so every binary is rescanned once after a daemon restart. Options: keep it so and measure with W7; or persist under `state_dir/av/`. Recommendation: measure first.
8. **Coverage has no field for "due a scan, no verdict" other than size.** The other reasons are in `status.json` and turn coverage `degraded`, but the coverage event alone does not say why. Options: (a) leave it; (b) one additive `scan_unscanned: Option<u64>`, subject to item 1. Recommendation: (b) if item 1 is (a).
9. **Bundled rules in the first cut.** Options: (a) bundle the four permissively licensed sets now; (b) ship trueroot's own rules only and import the rest with `sigs add` until K-AV-8 shows their false-positive rate. Recommendation: (b), then (a).
10. **Unverified kernel facts the design leans on [G]:** the inode ctime field names per kernel; that `i_writecount > 0` covers writable shared mappings; that ctime moves on every content change the scanner cares about; that `mmap_file` and `bprm_check_security` are attachable as BPF LSM hooks on the 5.14 leg; the landlock ABI on each leg. K-AV-3 answers these before slice 3 is planned. `AV_CLEAN` and strict depend on them; slices 1 and 2 need only the first.
11. **`av_max_scan_bytes` = 256 MiB and `av_workers` = 2 are guesses.** With `use_mmap(false)` a worker holds the whole file, so worst-case scanner memory is about rules + 2 × 256 MiB. K-AV-1 gives the numbers.
12. **Appendix A wording.** The row says "the store" is consumed; W2 uses it only as the sink for its events and for `explain`. No store table or index is added. If the owner meant verdict or quarantine state in SQLite, that changes item 7.
