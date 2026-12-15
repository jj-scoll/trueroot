# W3: File integrity (G7) — design

Reader: whoever plans and builds W3 in `~/src/trueroot`, and the owner reconciling it with the W1–W7 specs. Doc type: design (what and why, with the decided parts of the how; no code). Out of scope: denying anything (G4 is W1), content scanning (W2), `plan` replay (W6), remote attestation, IMA/EVM/fs-verity setup, editing the owner's NixOS config.

Evidence labels: **[V]** read in this repo this session (file:line given). **[C]** concluded from verified facts. **[G]** guess or from memory, not checked this session. Report 09's own labels are carried as "report 09 [V]/[I]".

## Intent

Replace AIDE's "scan weekly, diff against a self-made baseline, accept everything on every switch" with a ledger that knows who changed a file. On the owner's desktop AIDE failed 3 of 3 weekly checks on benign churn and silently accepted everything 62 times in 20 days (report 09 §1.2 [V]). W3 delivers spec G7 (`docs/spec.md:92-99`): a `file.change` ledger with the writer's lineage, package/Nix metadata as the first truth source, a small hash-chained baseline for the rest, and a reconcile scan at agent start. FIM never denies. G4 (W1) is the deny view of the same hooks for tagged lineages; FIM is the record-and-reconcile view for every writer, including untagged root and changes made while the agent was down.

## Goals

1. Every change to a watched path made while the daemon runs produces one attributed `file_change` event: path, operation, writer process and lineage chain, old and new SHA-256 and metadata, and a verdict that names the source it was checked against (P4).
2. A change is accepted per file with a recorded reason, never "everything since time T". There is no global rebaseline command.
3. Files a package manager or the Nix generation vouches for need no local baseline entry to be judged.
4. Changes made while the daemon was not running are found by a reconcile scan at start. FIM does not report itself covered before that scan finishes.
5. Every lost observation (ring-buffer drop, queue overflow, unresolved path, file too large, unreadable file, truth source unavailable) is counted, turns into a dirty mark that forces a rescan where a rescan can recover it, and is visible in coverage and `trueroot status` (P3).
6. A FIM problem never stops the hooks, the store or the heartbeat, and never delays a syscall or boot (P1).
7. Ships audit-first (P5): default `fim_mode = "audit"`.

## Non-goals

- Denying or delaying any file operation. FIM returns no verdict.
- Watching `$HOME` broadly, or every write on the host. Only the watch set is hashed (K-F4's fallback is the starting design).
- In-kernel hashing (`bpf_ima_file_hash`), IMA policy, appraisal, EVM, `tune2fs -O verity`. Opportunistic use is a later item, never a dependency (spec G7).
- Git hooks and agent config files: too many repos to baseline; W1's G4 events are the record (report 09 §4).
- pacman and apk truth sources in v1: there is no Arch or Alpine VM leg (`crates/trueroot-vmtest/src/scenarios/mod.rs:23-38` [V]), so they could not be tested. The truth-source interface leaves room for them.
- Re-downloading packages to re-anchor dpkg hashes: the daemon opens no INET sockets (plan Global Constraints, line 57).
- Real-time detection of writes inside existing `/nix/store` paths (see Open items 6).
- A fleet view, or forwarding. The chain head rides the existing coverage event.

## Anti-goals (a failure even if it "works")

- A bulk accept that takes a time range, "all", or anything other than named events or one named transaction.
- A change accepted with no record of why and against what.
- FIM reporting `covered` while a watch root is dirty, the start reconcile is unfinished, or a truth source it relies on is unreadable.
- A `file_change` flood (a package upgrade) pushing alerts or coverage events out of the store's priority queue or the ECS feed.
- The hasher keeping a core busy, holding a file open for write, or following a symlink out of the watch set.
- First run or a watch-set edit producing thousands of findings (trains reflexive accepting, the AIDE failure).
- A hash of `/etc/shadow` or a private key leaving the root-only baseline.
- A diff in the four existing golden files.

## Constraints

- **Frozen contracts** (plan Appendix A): `trueroot-common` v1, `trueroot-events` `SCHEMA_VERSION = 1` (`crates/trueroot-events/src/lib.rs:24-26` [V]), `trueroot_policy::{Policy, check, compile, evaluate}`, `PolicyMaps::apply`, `CoverageTracker`, `Ctx`/`Scenario`. A golden diff needs a version bump. W3 cannot ship without a new event action and new optional fields; whether that counts as a contract change is Open item 1.
- **The policy path cannot carry FIM as built** [V]:
  - the kernel walk returns before emitting when the object has no class (`crates/trueroot-ebpf/src/policy.rs:78-80`) and when the opener is untagged (`policy.rs:97-101`). FIM must record untagged writers;
  - `OBJ_CLASS_A/B` hold one class per inode and 4096 entries (`crates/trueroot-ebpf/src/maps.rs:108-111`); an inode in two classes is excluded from both (`docs/limitations.md:90-95`). The AIDE set on the owner's desktop is about 4.3–4.5k entries (report 09 §1.2 [V]) and overlaps G4's paths (`/etc/pam.d`, unit directories);
  - objects are resolved to inodes only at apply, so a rename over a path loses the key (`docs/limitations.md:86-89`). Rename-over is the normal way editors and package managers write.
- **Writer lineage is already in every raw record:** `EventHeader.lineage: TaskLineage` (`crates/trueroot-common/src/lib.rs:213-226`, `:159-166` [V]).
- **There is no package-manager transaction id in the kernel:** `pkg_session` is set only for `PKG_INSTALL` (`crates/trueroot-ebpf/src/exec.rs:350-352` [V]). The transaction has to be derived in userspace.
- **`PKG_MANAGER` is narrower than spec G1 says** [V]: catalogued are dpkg, rpm, pacman, apk, `switch-to-configuration` (`crates/trueroot/assets/catalogue.toml:161-199`). `nix-daemon` is rejected as a multicall binary (`catalogue.toml:184-191`, `docs/limitations.md:73-77`). home-manager activation has no entry. `PKG_MANAGER` is refused on btrfs and bcachefs (`docs/limitations.md:53-66`). NixOS boot-time activation does not run through `switch-to-configuration` [G]. So on NixOS and on btrfs roots, acceptance cannot rest on the writer tag.
- **The event store is not a home for the baseline:** whole day files are deleted after `retention_days` (default 30) or at the size cap (`crates/trueroot/src/store.rs:21-25`, `crates/trueroot/src/config.rs:51-52` [V]). Its `events` table is generic (`event_id, ts, entity_id, kind, rule_id, json`; `crates/trueroot/src/store/schema.sql:26-33` [V]), so `file_change` events need no schema change.
- **Queue classes:** only `exec` and `exit` are telemetry (`store.rs:100-102` [V]). Everything else goes to the 10 000-slot priority queue (`store.rs:51-53`) and bypasses the ECS rate limit (`crates/trueroot/src/sink.rs:628` [V]). Unchanged, a package upgrade's `file_change` events would compete with alerts.
- **Pipeline shape:** the `EntityCache` lives on the decoder thread (`crates/trueroot/src/pipeline.rs:73-86` [V]); host-level events enter through `Pipeline::event_sender()` (`pipeline.rs:122-124` [V]). No async runtime; std threads and channels (plan line 33).
- **One free kernel drop slot:** `drop_idx` uses 0–6 of `LEN = 8` (`trueroot-common/src/lib.rs:80-93` [V]). `config_idx` uses 0–4 of 8 (`lib.rs:55-66` [V]).
- **Tiers:** observe-only capture already has a non-LSM twin: the `audit` group runs the `file_open` walk on `fentry/security_file_open` at T1/T0 (`crates/trueroot/src/loader.rs:161-172`, `crates/trueroot-ebpf/src/main.rs:97-106` [V]).
- One static musl binary on fedora, debian12, ubuntu2404, alma9, NixOS; no reliance on distro tooling being installed beyond the package database files themselves.

## Approaches considered

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| A | FIM as a policy `object_class` with an audit rule, events from `RawPolicyMatch` | No new record type. But untagged writers emit nothing, one class per inode collides with G4, 4096-entry cap, inode keys die on rename-over, no create events | Rejected (each point [V] above) |
| **B** | **Own watch maps and one new raw record, emitted by a shared inline `fim_observe` called from W1's file-hook programs (and their fentry twins); userspace settles, hashes, checks truth, appends to a chained baseline** | One hook set and one ring buffer, as report 09 §4 requires. Works for every writer. Needs W1's hooks to exist and to call it; adds two maps and a record kind to `trueroot-common` | **Chosen** |
| C | W3 attaches its own fentry programs to `security_inode_*` / `security_file_open`, independent of W1 | Not blocked by W1; identical at every tier. But a second program on every hooked operation (P7), and it goes against Appendix A's "consumes W1's file hooks" | Rejected as the design; kept as the interim if W1 lands later (Open item 5). `fim_observe` is written so both attach styles call the same function |
| D | Emit every write on the host and filter in userspace | Simplest kernel side; no watch maps | Rejected: too hot (K-F4), and a ring overflow from unrelated writes would blind FIM |
| E | Scan only (AIDE in Rust) plus fanotify notification hints | No kernel work. No lineage, weak attribution | Rejected as the product; it is the Tx floor and the K-F1 fallback ("scan with event hints") |
| — | Watch set as `[[integrity]]` in the policy file | One file to edit. Couples FIM to W1's policy `version` 2 and to `deny`/tag semantics FIM does not have | Open item 2 (recommendation: separate `fim.toml`) |

## Design (decided parts)

### Watch set (`fim.toml`)

- A typed file with `deny_unknown_fields` (a misspelt `exclude` must fail, as for the policy; plan line 34), its own `version = 1`, shipped default in `crates/trueroot/assets/fim.toml`, active copy at `state_dir/fim/active.toml`. `trueroot fim check <file>` validates; `trueroot fim apply <file>` installs it using the policy's pattern (file drop, then SIGHUP; `crates/trueroot/src/daemon.rs:437-453` [V] shows the SIGHUP path that applies a pending policy).
- Entries are `[[set]]` blocks: `id`, `paths` (absolute or `~/` globs, same resolver rules as policy classes), `exclude`, `recursive`, and attributes:
  - `content = "hash" | "append_only" | "link_target" | "ignore"` (`append_only` is AIDE's `growing`, for `known_hosts`; `ignore` keeps metadata checks only, for generated files K-F7 shows to churn);
  - `judge = "baseline" | "truth" | "record" | "trust_channel"`: compare to the local baseline; compare to a truth source first; record only with no baseline (`~/.local/bin`, `~/.cargo/bin`, spec G7); or always a finding unless the writer is `PKG_MANAGER`-only (package-manager hook directories and the package databases themselves, report 09 §3.6);
  - `redact = true`: the hash stays in the root-only baseline and never appears in an event (`/etc/shadow`, `/etc/gshadow`, anything under `~/.ssh` that is not `*.pub`).
- The shipped default is seeded from report 09 §4 (accounts and privilege, SSH trust, TLS trust store, boot chain, kernel-module config, init/rc, package-manager hooks, system rc and generators, PAM, udev, `ld.so.*`) with its exclusions as data. Exact catalogue: left to the builder (spec §10).
- `fim.toml` and `state_dir/fim/` are in the watch set themselves as `trust_channel`.

### Kernel side

- **Two new maps**, pinned like the rest (added to `trueroot_common::maps::ALL`, `lib.rs:118-137`):
  - `FIM_INODE`: `InodeKey` → watch entry (set id, flags). Watched files by inode: catches in-place write, truncate, setattr, xattr, unlink and rename of the file itself.
  - `FIM_DIR`: `InodeKey` of a directory → watch entry (set id, flags `RECURSIVE` or `ENTRIES`). Catches create, rename-into, link, symlink, mkdir, unlink inside it. `ENTRIES` is set on the parent of a singly-watched file (for example `/etc` for `/etc/passwd`) so the new inode of a rename-over is seen; userspace filters those by leaf name and counts what it discards.
  - They are separate from `OBJ_CLASS_*` for the three [V] reasons under Constraints, and are updated in place (adds before removes). No A/B swap: they decide nothing.
- **`fim_observe`**, one inline function: given the operation, the object's dentry or inode and its parent directory, it looks up `FIM_INODE[object]`, then walks `d_parent` a bounded number of levels looking up `FIM_DIR` (a hit above the direct parent counts only with `RECURSIVE`). On a hit it reserves one `RawFileChange` on `EVENTS`. It returns nothing and never changes a hook's return value. When `CONFIG[FIM_ENABLED]` is 0 it returns at once.
  - The walk stops at the filesystem root, so a mounted filesystem (the ESP) is watched by the key of its own root directory [C].
  - Paths deeper than the walk bound under a recursive root are not captured in real time; userspace knows the depth at build time and reports the count (`too_deep`), and the rescan covers them.
- **`RawFileChange`** (new, `KIND_FILE_CHANGE = 5`, the next free kind after `lib.rs:140-144`): `EventHeader` (so the writer's `TaskLineage` comes with it), `op`, `flags` (inode or dir hit, walk depth), object / parent / matched-watch `InodeKey`, the writer's exe `InodeKey` (as `RawPolicyMatch.opener`), for setattr the changed-attribute mask with new mode/uid/gid, for rename the new parent, and one or two leaf names (the kernel reads only the dentry leaf name today, `policy.rs:169-173` [V]). Layout pinned in `tests/layout.rs` like the others. Exact fields: builder.
- **Operations** (`op`): `open_write` (a watched file opened with `FMODE_WRITE`; carries attribution and covers `O_TRUNC`), `close_write`, `create`, `mkdir`, `unlink`, `rmdir`, `rename`, `link`, `symlink`, `truncate`, `setattr`, `setxattr`, `removexattr`, `mount`.
- **Attribution is taken at open, not at release.** `file_release` runs in whichever task drops the last reference (a different process after fd passing, or a kernel worker) [G], so `close_write` carries only the object and is a "content may have settled" trigger. Userspace joins the two on `InodeKey`. A shared mapping keeps the `struct file` referenced, so `close_write` should arrive after `munmap` [G; K-F1 checks it].
- **Hooks W3 owns** (observe-only, attached at every tier that has fentry, in a new loader group `fim` beside `CORE`/`LSM`/`AUDIT`, `loader.rs:124-165` [V]): `security_file_release`, `security_sb_mount`, `security_move_mount`. W1 has no reason to attach these.
- **Hooks W3 consumes from W1:** see "Assumed from W1".
- **Drops:** a `RawFileChange` the ring has no room for counts in `DROPS[FILE_CHANGE]` (`drop_idx` 7, the last free slot; see Shared surfaces).

### Userspace flow

```
ring buffer → decoder thread (existing): decode RawFileChange, attach process + chain from EntityCache
            → bounded channel → FIM worker thread (new)
                 resolve path (inode→path index of the watch set)
                 journal the observation (fim state, durable)
                 settle: debounce → hasher (SCHED_IDLE) → judge (truth source, baseline, writer)
                 append baseline record → emit one file_change Event via Pipeline::event_sender()
```

- **Decoder:** `decode.rs` gains the record kind (`RawEvent` today has three, `crates/trueroot/src/decode.rs:35-39` [V]); the decoder thread enriches it from the `EntityCache` (chain: `crates/trueroot/src/entity.rs:345` [V]) and hands it to the FIM worker with `try_send`. A full channel is a counted drop and a dirty mark; it never blocks the decoder.
- **Path index:** built by the scan: `(dev, ino)` → path for every watched file and directory. A record's path is parent path + leaf name. A parent not in the index is `unresolved`: counted, and the matched watch root goes dirty. New directories under a recursive root are indexed from their `mkdir` record and rescanned once.
- **Watch upkeep:** after a `create` or `rename` into a watched place, the worker adds the new inode to `FIM_INODE`. An insert that fails (map full) is counted (`watch_overflow`), named in status, and degrades coverage.
- **Settling.** Metadata-only operations settle at once. Content settles when no `open_write` is outstanding for the inode and it has been quiet for `fim_settle_ms`. Then the hasher runs. A change whose content and metadata equal the baseline (a write of identical bytes, or an operation a later LSM denied) emits nothing and counts as `noop`.
- **Hasher.** One thread, `SCHED_IDLE` and idle I/O priority, rate-capped by `fim_hash_bytes_per_s` with the existing `TokenBucket` (`crates/trueroot/src/token_bucket.rs:8-29` [V]). Userspace SHA-256 only. Opens with `O_NOFOLLOW | O_NONBLOCK`, read-only, then `fstat`s and checks the `(dev, ino)` is the one observed; a mismatch re-queues the path as a new state. Size, mtime and ctime are compared before and after; a file that changed while being hashed is retried, then marked dirty. A file larger than `fim_max_hash_bytes` is not hashed: metadata is still compared, the event says `skipped_by_size`, and the count is in coverage. Symlinks are judged by their target string. The hasher's own opens are read-only, so they produce no `open_write`.
- **Transactions.** The transaction id is the `EntityId` of the process where the writer's `PKG_MANAGER` tag originated (`TagOrigin.entity`, `crates/trueroot-events/src/tag.rs:55-63` [V]). Observations by a writer whose only tag is `PKG_MANAGER` are held until that process exits (the decoder forwards the exit), capped by `fim_txn_max_s`, then judged together. Held observations are already journalled, so a daemon crash loses no attribution.

### Judging a change (verdicts)

Order of checks; the first that applies decides. Every verdict is recorded in the baseline and the event.

| # | Condition | Verdict | Finding? |
|---|---|---|---|
| 1 | Set is `record` | `recorded` | no |
| 2 | Set is `trust_channel` and the writer is not `PKG_MANAGER`-only | `finding` (`fim.trust_channel`) | yes |
| 3 | Writer carries any tag other than `PKG_MANAGER` (the inherited tag wins, spec G1: an agent's `sudo apt install` is not accepted) | `finding` (`fim.unexpected_change`) | yes |
| 4 | Writer is `PKG_MANAGER`-only and the new content matches a truth source at transaction end | `accepted_pkg` (source, package, strength) | no |
| 5 | Writer is `PKG_MANAGER`-only, the file has a truth record, and it does not match | `finding` (`fim.truth_mismatch`) | yes |
| 6 | Writer is `PKG_MANAGER`-only and no truth source knows the file (postinst output, activation output) | `accepted_generated` (low severity, attributed) | no |
| 7 | Writer is `PKG_MANAGER`-only but the truth source is unreadable | `accepted_writer_only`, counted in `weak_accepts`, coverage degraded while the source is down | no |
| 8 | Any writer or none (reconcile), and the new state equals what a truth source or the computed NixOS expectation says | `accepted_truth` (low severity) | no (see Open item 4) |
| 9 | Seen by the reconcile scan, differs from baseline, nothing vouches | `finding` (`fim.offline_change`) | yes |
| 10 | Anything else (untagged writer, nothing vouches) | `finding` (`fim.unexpected_change`) | yes |

- Findings are deduplicated: one open finding per (path, resulting state). Seeing the same state again (every restart until it is accepted) bumps a counter and emits nothing (the spec G6 lesson about 350 repeats applies here too).
- The baseline always advances to the observed state, with the verdict. A finding stays open until accepted; later changes to the same path are judged against the new state, and each is its own finding.
- **First run and newly watched paths:** each path gets an `adopted_initial` baseline record (checked against a truth source where one exists, and then recorded as `accepted_truth`). One summary event carries the counts. This is the one accept-what-is-there moment; `docs/limitations.md` says so.

### Truth sources

One interface: "what do you record for this path" → digest and algorithm, mode/owner, flags (config, ghost), package and version, strength; or "unknown"; or "unavailable" with a reason. Order follows spec G7.

| Source | Legs | Reads | Strength | Notes |
|---|---|---|---|---|
| NixOS generation | nixos | `/run/current-system` (the `etc` tree, `boot.json`) and the system profile generations | computed | Expected `/etc` symlink targets and ESP kernel/initrd bytes are derived from the generation, not remembered (report 09 §3.4). Details of the derivation are unverified in this session: report 09 marks the ESP copy equality [I] and initrd secrets [guess] |
| Nix store path | nixos | the Nix DB's NAR hash per store path | strong for content, root-writable DB | Only for the staged store verification (Open item 6) |
| rpm | fedora, alma9 | file digests, modes and `%config`/`%ghost` flags from the rpmdb | strong | `%config` files that differ fall to rule 6, not 5 |
| dpkg | debian12, ubuntu2404 | `/var/lib/dpkg/info/*.md5sums`, conffile list | **weak** (MD5, unsigned; dpkg's own man page calls it not a security check, report 09 §2.2 [V]) | v1 uses it as a labelled hint (Open item 3) |

- Whether these are read in-process or by running the package manager is Open item 7.
- Each source reports its state (`ok`, `absent`, `unavailable: <reason>`) in status and coverage. `absent` on a host without that package manager is normal and not degraded.
- Truth databases are themselves watched as `trust_channel`.

### Baseline (small, hash-chained)

- Lives in `state_dir/fim/` (root 0700, created like the store directory, `store.rs:278-296` [V]). Not in the event store (retention, above).
- An append-only log of records: sequence number, hash of the previous record, time, path, resulting state (SHA-256, type, mode, uid, gid, size, link target, selected xattrs), verdict, truth source and strength, event id, transaction id, and for manual accepts who accepted. Each record's hash covers the previous hash and its own bytes. The head (sequence, hash) is fsynced after each batch.
- Current state is the replay of the log, held in memory (thousands of entries). Segments rotate by size; a new segment starts with a snapshot chained to the previous head. Retention of old segments and the on-disk encoding: builder.
- At start the chain is verified from the oldest kept segment. A break is a finding (`fim.baseline_broken`), sets `baseline_ok = false` and degrades coverage. The daemon does not re-adopt on its own; it keeps comparing against the last valid prefix until an operator runs `trueroot fim accept --rebuild-baseline-after-break <finding-id>` (the one bulk operation, and it names the break).
- The head is reported in every coverage event (below), so it leaves the host on whatever path coverage already takes (spec §5: "optionally forwarded off-host so a rollback is at least evident"). Untagged root rewriting the whole chain consistently is not detected locally; the failure table says so.
- Only the daemon writes it. The CLI asks through a request file plus SIGHUP.

### Reconcile and dirty marks

- **Dirty set:** watch roots (or "all") that need a rescan, persisted in fim state so a crash keeps them. Causes: daemon start (everything), `DROPS[FILE_CHANGE]` rising (all roots: the lost record is unknowable), FIM channel full, hasher queue overflow, unresolved path, undecodable FIM record, file changed while hashing, a `mount` over a watched path, `too_deep` directories (always scanned).
- **Scan:** walk the root, `lstat` every entry, hash only files whose (size, mtime, ctime, inode) differ from the baseline; hash the ESP in full (small, offline-writable, vfat; report 09 §5). Emits `file_change` events with `op = "reconcile"` and no process. Rebuilds the path index and the kernel watch maps for that root.
- **At start:** the watch maps are populated before the scan begins, and records arriving during the scan are queued behind it, so nothing between "maps live" and "scan done" is lost [C]. FIM state is `reconciling` until the first full scan ends; only then `covered`.
- **Never blocks boot or login.** The scan runs in the background after the daemon is up (P1). K-F6's "before the first graphical login" is measured, not enforced by unit ordering (Open item 8).
- **No capture:** at Tx, or when the FIM hooks did not attach, FIM runs `scan_only`: the start scan plus a rescan every `fim_rescan_interval_s`. Coverage says `capture = "scan_only"`.
- **Sample:** a slow rotating re-hash of unchanged baseline files for bit-rot, at idle priority.

### Events, queues, coverage

- **One event per settled change.** `event.action = "file_change"`, `event.category = ["file"]`, `event.type` one of `creation`/`change`/`deletion`/`info`, `event.kind = "alert"` for a finding in `alert` mode and `"event"` otherwise. `process`, `user` and the `lineage` tags, chain and `tag_origin` describe the writer, exactly as for exec events; absent for reconcile.
- **New optional fields, all omitted when absent** (the pattern `exit_code` and `tamper` used: `crates/trueroot-events/src/ecs.rs:71-74`, `crates/trueroot-events/src/coverage.rs:156-164` [V]): on `file`: `hash.sha256`, `mode`, `uid`, `gid`, `size`, `type`, `target_path` (ECS names [G: not checked against ECS 9.5 this session]); on `lineage`: `fim { op, set, verdict, mode, previous {…}, truth { source, strength, package }, txn, baseline_seq, redacted, skipped_by_size }`. For findings `rule.id` is the `fim.*` id above, `lineage.object_class` the set id and `lineage.reason` a sentence (P4). `trueroot explain` must render the action (`cli/explain.rs` not read this session).
- **Queue class:** `file_change` is telemetry unless its verdict is a finding. Telemetry `file_change` shares the telemetry queue and the ECS byte bucket with exec/exit; findings take the priority path. This changes `store::is_telemetry` (`store.rs:100-102`). A telemetry `file_change` the store or ECS drops is counted in `userspace_drops.telemetry` by the existing rules; the baseline still holds the record, so no dirty mark is needed.
- **Coverage:** an additive optional `lineage.coverage.fim` object, absent when FIM is disabled ("absent means not applicable", `coverage.rs:131-132` [V]): `state` (`covered` | `reconciling` | `dirty` | `scan_only`), `capture`, `mode`, `watched_files`, `watched_dirs`, `dirty_roots`, `lost_events`, `hash_backlog`, `skipped_by_size`, `unreadable`, `too_deep`, `weak_accepts`, `findings_open`, `baseline_ok`, `baseline_head { seq, sha256 }`, `truth_sources [{ name, state }]`, `last_reconcile`. `kernel_drops` gains `file_change` (omitted when 0, like `fork`, `coverage.rs:46-50` [V]). W2's reserved `scan_backlog` and `skipped_by_size` at the top level are not touched.
- **Status rule:** `derive_status` (`crates/trueroot/src/coverage.rs:200-212` [V]) gets one more degraded input: FIM enabled and (`state != covered`, or `baseline_ok` false, or a relied-on truth source unavailable, or `watch_overflow`). A change of FIM state or a rise in `lost_events` emits a coverage event at once, like the other change triggers (`coverage.rs:122-141`).
- **`status.json`:** a `fim` object with the same counters plus per-reason loss counts, oldest pending settle age, hasher bytes/s, overflowing paths and truth-source errors (daemon-internal, `#[serde(default)]` like `pipeline` and `store`, `crates/trueroot/src/status.rs:187-192` [V]).
- **Logging:** first loss of each reason, then every 1024th (`pipeline.rs:93`).

### Modes, CLI, alert unit

- `fim_mode = "audit"` (default): findings are recorded, shown by `trueroot fim findings`, emitted as `event.kind = "event"`, and fail nothing. `"alert"`: findings are `event.kind = "alert"` and the daemon touches `run_dir/fim/alert`.
- `trueroot fim` (in the spec's CLI list, `docs/spec.md:199`; not built: `crates/trueroot/src/main.rs:39-113` has daemon, watchdog, status, coverage, explain, policy [V]): `status`, `findings [--open] [--exit-code]`, `accept <event-id>…`, `accept --txn <id>`, `check <file>`, `apply <file>`, `scan [<set>]`, `verify-baseline`. There is no `accept --all` and no time-range accept.
- `trueroot-fim-alert` (spec G7 builder's call): a path unit on `run_dir/fim/alert` starts a oneshot running `trueroot fim findings --open --exit-code`, which exits 1 while a finding is open, so `notify-failure@` keeps working. The NixOS module ships the two units; other distros get the same CLI and no units in v1.

### Config (all `serde(default)`; unknown keys still ignored)

| Key | Default | Meaning |
|---|---|---|
| `fim_enabled` | `true` | Off: no maps populated, no `coverage.fim`, `CONFIG[FIM_ENABLED] = 0` |
| `fim_mode` | `"audit"` | `"audit"` or `"alert"` |
| `fim_max_hash_bytes` | 1 GiB | Larger files are metadata-only and counted |
| `fim_hash_bytes_per_s` | 32 MiB | Hasher rate cap; to be set from K-F4 |
| `fim_settle_ms` | 2000 | Quiet time before hashing |
| `fim_txn_max_s` | 3600 | Longest a transaction's observations wait for its end |
| `fim_rescan_interval_s` | 86400 | `scan_only` rescan period, and the sample cadence base |

Defaults other than `fim_enabled` and `fim_mode` are starting points [G]; K-F4 and K-F2 set them.

### Failure-table rows (each lands with its scenario; `failure-table-check` allows `pending:` only for W2/W5, `docs/failure-table.md:4-7`)

| Condition | Resulting state | Test |
|---|---|---|
| FIM observation lost (ring overflow, queue full, unresolved path) | Hooks and verdicts unaffected; loss counted; affected roots dirty and rescanned; coverage `degraded` with `fim.state = dirty` until the rescan ends | `fim_lost_events_mark_dirty_and_rescan` |
| Files changed while the agent was down | Start reconcile reports `fim.offline_change` for each; `fim.state = reconciling` until then | `fim_offline_change_reported_at_start` |
| FIM state directory full or unwritable | Capture, store and heartbeat continue; baseline frozen, findings still emitted; coverage `degraded`; resumes without restart | `fim_state_full_keeps_running` |
| Baseline chain broken or rolled back | `fim.baseline_broken` finding, `baseline_ok = false`, coverage `degraded`; no automatic re-adopt. Not detected: root rewriting the whole chain consistently | `fim_baseline_break_detected` |
| Truth source unreadable | Package-written files accepted on writer identity only, counted in `weak_accepts`; coverage `degraded` while it lasts | `fim_truth_unavailable_counts_weak_accepts` |
| Hasher overloaded or a file too large | Backlog and `skipped_by_size` counted; overflow marks roots dirty; no syscall waits | `fim_hasher_overflow_rescans` |

## Tests

### Kill-tests (report 09 §6)

| # | How W3 runs it | What a failure changes here |
|---|---|---|
| K-F1 | VM scenario `fim_kf1_hook_corpus`, T2 legs plus `ubuntu2404-nolsm` (fentry path): each operation in the report's list on a watched path, expecting one attributed `file_change`. Needs a small static helper for io_uring, `splice`, `copy_file_range`, `sendfile`, `fallocate`, `O_TMPFILE`+`linkat` | Each miss is listed in `docs/limitations.md` as reconcile-only. More than 2 misses: `capture` is relabelled hints and the periodic rescan becomes default-on (approach E), per the report |
| K-F2 | Not CI: 14 days in audit on the owner's desktop through ≥1 switch, ≥1 home-manager switch, ≥2 reboots; count findings a human had to read | More than 1 benign finding per week: FIM is not better than AIDE; `aide-check` stays. Likely pressure points are the `PKG_MANAGER` gaps under Constraints |
| K-F3 | VM scenario on the rpm and dpkg legs with a locally built test package installed then upgraded (`fim_pkg_upgrade_accepts_per_file`); the ≥95 % figure over a real `dnf upgrade` / `apt full-upgrade` needs network and is a one-off measurement recorded here. Arch: no leg, not run | <95 % on a distro: rule 4 falls back to rule 7 there, documented. dpkg is expected to land here by design (Open item 3) |
| K-F4 | Measured with the W7 harness during `nixos-rebuild switch` and `dnf upgrade`: oldest pending settle age (p99) and hasher CPU from `status.json` | p99 > 60 s or > 1 core: the design already hashes only the watch set; lower `fim_hash_bytes_per_s` or shrink the default set |
| K-F5 | nixos leg: flip a byte in a store file via remount and via a raw block write | Decides Open item 6. Until it passes, `nix store verify` stays (spec §8) |
| K-F6 | VM stand-in `fim_offline_change_reported_at_start` (stop the daemon, edit a PAM file, an ESP file and `authorized_keys`, start). The live-USB run on real hardware is manual | Not reported before first graphical login: Open item 8 |
| K-F7 | nixos leg or desktop: diff `/etc/subuid`/`subgid` across 5 reboots and 5 switches | Churn without input change: those paths ship with `content = "ignore"` |
| K-F8 | Read the IMA default hash per leg's kernel config | Kills nothing here: W3 never uses the in-kernel hash. Result recorded for W2/exec identity |

### Unit

Watch-set parse/check (unknown key rejected, relative path, bad glob); verdict table, one test per row including "AGENT + PKG_MANAGER is a finding"; transaction hold and release on exit and on timeout; settle debounce with overlapping writers; hasher inode-swap, changed-while-hashing, size cap, symlink not followed; `noop` suppression; finding dedup; baseline append, replay, rotation, chain break at each position, head regression; dirty set persistence across restart; path index with rename and mkdir; `ENTRIES` leaf-name filter; redaction never serialises a hash; `is_telemetry` classes; coverage: `fim` absent when disabled, degraded inputs, immediate emit on state change; the four existing goldens byte-identical plus new goldens for `file_change` and coverage-with-`fim`; `RawFileChange` layout.

### VM scenarios (new `scenarios/fim.rs`, registered in `all()`, `scenarios/mod.rs:55-65`)

The six failure-table scenarios and the three K-test scenarios above, plus: `fim_untagged_writer_is_attributed`; `fim_rename_over_tracks_new_inode`; `fim_create_in_watched_dir`; `fim_tagged_pkg_manager_is_finding`; `fim_first_run_adopts_once`; `fim_audit_mode_fails_nothing` and `fim_alert_mode_fails_unit` (nixos); `fim_scan_only_without_hooks`. Existing scenarios that assert a coverage status set `fim_enabled = false` in their per-scenario config so a `reconciling` start does not change what they assert (as W8 did for the rate limit).

## Assumed from W1

W1 is not built and its spec is being written in parallel. W3 depends on each of these; none is verified.

1. W1 attaches BPF-LSM programs that cover: create/mknod/mkdir, unlink/rmdir, rename, link, symlink, truncate, chmod/chown (setattr), setxattr/removexattr, in addition to the existing `file_open`. W3 needs the object and its parent directory at each; either the `inode_*` or the `path_*` family works. `path_*` hooks exist only with `CONFIG_SECURITY_PATH` [G]; if W1 uses them, per-leg availability needs checking.
2. Those hooks are attached whenever the tier allows, whether or not the active policy has a rule on them. If W1 attaches per rule, FIM has no capture on a host with an empty policy.
3. Each W1 hook has an observe-only fentry twin at T1/T0, as `file_open` has today (`loader.rs:161-172`).
4. Each W1 program calls `fim_observe` on its allow path, before any early return for "no class" or "untagged task" (today's walk returns early on both, `policy.rs:78-80`, `:97-101`), and not when W1 itself denies the operation.
5. W1's programs leave enough verifier budget and stack for one extra map lookup plus a bounded parent walk.
6. W1 owns the `Hook` enum additions and policy `version` 2. W3 adds no `Hook` variant and no policy key (unless Open item 2 goes the other way).
7. W1's self-protection denies tagged lineages writes to `state_dir/fim/` (spec §5 names the baseline log). W3 supplies the path.
8. W1's G4 object classes and FIM's watch maps may name the same inode; nothing in W1 assumes it is the only consumer of a hook.
9. W1 takes drop slots and `config_idx` slots of its own; see the contention note below.

## Shared surfaces touched

| Surface | Change by W3 |
|---|---|
| `Hook` enum, policy `version` | None (Open item 2 would add an `[[integrity]]` table under W1's version 2) |
| `trueroot-common` | `KIND_FILE_CHANGE = 5`; `RawFileChange` (+ `Pod`, layout test); `drop_idx::FILE_CHANGE = 7` (**the last free slot**; W1/W2/W4 will want slots too, so `LEN` should grow once for all, which replaces the pinned `DROPS` map on upgrade: incompatible pins are replaced, `loader.rs:445` [V]); `config_idx::FIM_ENABLED = 5`; `maps::FIM_INODE`, `maps::FIM_DIR` added to `maps::ALL` |
| eBPF programs and maps | New maps `FIM_INODE`, `FIM_DIR`; inline `fim_observe` called from W1's file-hook programs and from `trueroot_fopen`/`trueroot_fopenf`; new observe-only programs on `security_file_release`, `security_sb_mount`, `security_move_mount`; new CO-RE offsets (`d_parent`, `d_inode`, `f_mode`); more traffic on the shared `EVENTS` ring |
| Loader | New `fim` hook group; its names appear in `hooks_attached` / `hooks_failed` |
| `SCHEMA_VERSION`, `trueroot-events` | New `Event::file_change`; optional fields on `File` and `Lineage` (`fim`); new goldens. Existing goldens unchanged. Bump or not: Open item 1 |
| `Coverage` fields | Optional `fim` object; `KernelDrops.file_change`. `scan_backlog` / `skipped_by_size` (W2's) untouched |
| `CoverageTracker` | `Snapshot` gains `fim`; `Last` tracks it; one more degraded input to `derive_status`; `file_change` added to the hand-written new-drops comparison (`coverage.rs:122-130`) |
| `failure-table.md` | Six new rows (above) |
| `Config` keys | `fim_enabled`, `fim_mode`, `fim_max_hash_bytes`, `fim_hash_bytes_per_s`, `fim_settle_ms`, `fim_txn_max_s`, `fim_rescan_interval_s` |
| `status.json` | New `fim` object; `drops.file_change` |
| Store and ECS sink | `store::is_telemetry` learns `file_change` (telemetry unless a finding), which also puts it under the ECS rate limit. No SQLite schema change |
| Pipeline | Decoder forwards FIM records and `PKG_MANAGER` exits to a new FIM worker; worker emits through `event_sender()` |
| CLI | New `fim` subcommand; `explain` renders `file_change` |
| State and runtime dirs | `state_dir/fim/` (baseline, journal, dirty set, `active.toml`, requests); `run_dir/fim/alert` |
| `nix/module.nix` | `trueroot-fim-alert.path` and `.service` |
| `assets/` | New `fim.toml`. `catalogue.toml` unchanged, but FIM's noise depends on its `PKG_MANAGER` entries |
| `docs/limitations.md` | New "File integrity" section (first-run adoption, dpkg strength, capture misses from K-F1, store scope, root can rewrite the chain) |
| `trueroot-vmtest` | New `scenarios/fim.rs`; a helper binary for the K-F1 corpus; existing coverage-status scenarios set `fim_enabled = false` |

## Left to the builder

- `RawFileChange` layout, the parent-walk bound, map capacities (start: the watch set on the owner's desktop is about 4.5k files).
- Baseline encoding, segment size and retention, journal format, how requests reach the daemon.
- The default `fim.toml` catalogue per distro.
- How the decoder tells the worker about transaction-root exits.
- The K-F1 helper and how scenarios force a FIM ring drop.
- Build order (each step usable alone): capture and ledger in `record` mode → baseline, reconcile, findings in audit → truth sources and per-file accept → alert unit and `accept` → store verification if Open item 6 says so.

## Open items

1. **Does W3's additive event surface need a version bump?** A new `file_change` action, optional `file.*`/`lineage.fim`/`coverage.fim` fields and a new raw kind leave the four goldens byte-identical, and the code has precedent for additive fields (`ecs.rs:71-74`, `coverage.rs:46-50`, `:156-164` [V]); but W8's spec read the freeze as "the coverage payload cannot gain fields". Options: (a) rule that additive-and-omitted-when-absent needs no bump; (b) one coordinated `SCHEMA_VERSION = 2` for all Phase-2 workstreams; (c) each workstream bumps. Recommendation: (a), written into the plan, since every workstream W1–W6 faces the same question. W3 has no design without one of them.
2. **Where the watch set lives.** (a) Separate `fim.toml` with its own version (designed above); (b) an `[[integrity]]` table in the policy file under W1's version 2. Recommendation: (a). FIM has no tag × action dimension, and (b) ties W3's delivery to W1's parser change.
3. **dpkg truth strength.** Spec G7 says "dpkg hashes re-anchored to the signed `.deb`". Re-download is ruled out by "no INET sockets"; the cached `.deb` is often gone. Options: (a) v1 treats `md5sums` as a labelled weak hint (`strength = "weak"`); (b) also re-hash from `/var/cache/apt/archives` when the `.deb` is present, checking it against the apt lists' SHA-256, without verifying the Release signature; (c) full chain with signature verification. Recommendation: (a) now, (b) as a follow-up, and say so in `limitations.md`. This narrows the spec and needs the owner's yes.
4. **Accepting on truth match without a `PKG_MANAGER` writer (rule 8).** Needed on NixOS (nix-daemon and boot activation are untagged, home-manager is uncatalogued) and on btrfs roots, and for anything found by reconcile. Without it K-F2 very likely fails on NixOS [C]. With it, an untagged or unknown writer that puts a file into exactly its vendor or generation state raises no finding. Options: (a) allow, recorded as `accepted_truth`; (b) allow only for the `computed` and `strong` sources, never dpkg-weak; (c) finding always. Recommendation: (b). Related: should home-manager activation get a `PKG_MANAGER` catalogue entry (owner of the catalogue decides)?
5. **Sequencing against W1.** If W1's hooks land after W3 is ready, may W3 ship first on its own fentry attachments (approach C) and move into W1's programs later? Recommendation: yes; `fim_observe` is the same function either way, and the fentry form is needed at T1/T0 regardless.
6. **`/nix/store` content in v1.** Report 09 proposes verify-once-on-registration, re-verify on a foreign remount, and a weekly sample. nix-daemon cannot be identified by tag or exe (multicall), and a recursive watch of the store is outside the bounded walk. Options: (a) v1 stops at the integrity set (etc links, ESP via bootspec) and leaves the store to the existing `nix store verify` job; (b) add verify-on-registration plus the sample as the last build step, gated by K-F5. Recommendation: (b), with (a) as the shipped state until K-F5 has a result.
7. **Reading truth databases.** (a) In-process readers (rpmdb SQLite header blobs, dpkg info files, Nix DB; the daemon already links `rusqlite`, `store.rs:43` [V]); (b) run `rpm`/`dpkg`/`nix` and parse the output. (a) keeps the static binary self-contained and avoids launching a `PKG_MANAGER`-tagged child from the daemon; the rpmdb format details are from memory [G] and need a spike. Recommendation: (a), rpm spike first, (b) as rpm's fallback.
8. **K-F6 ordering versus P1.** If the start reconcile does not report before the first graphical login, the report's remedy is a unit ordered before the display manager. That can delay login, which P1 forbids unbounded. Recommendation: measure first; if needed, order with a short hard timeout that never fails the boot.
9. **`drop_idx` and `config_idx` contention.** One free drop slot for at least four workstreams. Recommendation: the owner grows `drop_idx::LEN` (and reserves ranges per workstream) in one change before the workstreams start.
10. **`Tamper` variant for a broken baseline.** Designed above as a finding plus `baseline_ok = false`. Appendix A's follow-ups already consider new `Tamper` kinds; adding `fim_baseline_broken` would be a contract change of the same class as item 1. Recommendation: no new variant in v1.
11. **Not verified, flagged where used:** `file_release` task context and mmap reference behaviour; `CONFIG_SECURITY_PATH` per leg; ECS field names for the new `file.*` fields; NixOS `etc`/bootspec derivation details; whether boot activation carries `PKG_MANAGER`; rpmdb layout; `cli/explain.rs` and `nix/module.nix` (not opened this session).
