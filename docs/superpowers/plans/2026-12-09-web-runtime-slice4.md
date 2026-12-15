# Web-runtime slice 4 implementation plan (audit only)

**Goal:** design `docs/superpowers/specs/2026-12-04-web-runtime-lineage-design.md` §7 item 4: `web_session` (the §5.1 contract change, owner Q4 accepted 2026-12-09) and `WEB_UNITS`, systemd-unit runtimes for java and node.

**Owner rulings that bind this slice:** every `.web` rule stays audit (D1); no auto-kill and no response trigger; the NAMED table is at 256/256 worst case, so no NAMED cap raise and no net new NAMED entry; no `web.appcfg2` class (the appcfg name budget is written up as options for the owner instead).

**Out of scope:** the docroot classes, `file_exec` and the name-suffix predicate (slice 5); egress rules and learning (slice 6); auto-response and the enumerator's tag filter (slice 7; this slice only carries the filter field in `SessionMark`).

**Design correction (found while planning).** §5.1 says a unit match sets `WEB_RUNTIME` like a catalogue hit. A server's shells run in its unit's cgroup too, so a unit-only key would make every exec in the unit a runtime image, and the `WEB_SPAWN` rule (`self_tags & WEB_RUNTIME == 0`) would never fire. `WEB_UNITS` is keyed by **(exe inode, unit name)** instead: only the listed runtime image (`java`, `node`) inside a listed unit is a runtime. A `#!` wrapper (`catalina.sh`) in the unit is not; `node` cluster workers and a JVM's child JVM stay runtimes, as a php-fpm re-exec does.

## Tasks

### 1. Contract: `web_session`, `RAW_VERSION` 3, `SessionMark.tag_filter`
- `TaskLineage.web_session: SessionRef` after `pkg_session` (48 → 64 bytes). Every raw record grows by 16 (`EventHeader` 96 → 112). `RAW_VERSION` 2 → 3. `SessionMark._pad` becomes `tag_filter` (0 = every member; same size and offset).
- verify: `crates/trueroot-common/tests/layout.rs` and `net_layout.rs` pin the new sizes and offsets and fail first (sizes still 48/96/...); `const` asserts in `trueroot-ebpf` pin the same values on the kernel side of the boundary; `decode` rejects a version 2 record (new test fails first: the old version still decodes).

### 2. Kernel: set and carry `web_session`
- `exec.rs` phase 7: `wanted & WEB_RUNTIME != 0 && web_session.root_tgid == 0` sets it to the exec'ing process (the runtime master). Fork copies the struct already.
- `net.rs` (the DNS query's session) and `egress.rs` (the own-socket grade) gain it after `pkg_session` and `agent_session`.
- verify: VM `web_runtime_tags` asserts the master's, the worker's, the spawn's and the seeded rows' `web_session` is the master; fails first (zero) then passes.

### 3. Userspace: seed and events
- `seed::compute` sets `web_session` as phase 7 does. `lineage.web_session` (additive ECS field, as `agent_session`) on every event whose lineage has one; goldens unchanged (absent when zero).
- verify: seed unit tests (runtime root, worker, spawn, re-exec keeps the root) and a `contract_web` test fail first, then pass.

### 4. `WEB_UNITS`: java and node under systemd
- Catalogue: `units = [...]` on an entry. Such an entry must be `tags = ["WEB_RUNTIME"]` only, match by `exe`/`scripts` only, and name units that are non-empty, have no `/` or NUL and fit `UNIT_MAX`. Resolved rows `(exe inode, unit) → CatalogueEntry` go to a new `WEB_UNITS` hash map (cap 1024, rows over it rejected), diffed and applied with the other catalogue maps.
- Kernel (`exec.rs` phase 5b, helper in `ancestry.rs`): read the task's cgroup v2 leaf name, look up `(exe, leaf)`; on a hit walk the cgroup parents (at most `MAX_CGROUP_DEPTH`) and refuse a `user.slice` path or one past the bound, as `parent_allow` does. A hit folds like a catalogue hit with `match_kind::UNIT` (new, 7; `MatchKind::Unit` in events).
- Seed parity: the same rule on `/proc/<pid>/cgroup`'s `0::` path (`catalogue::cgroup_unit`).
- Shipped catalogue: `tomcat` (java under `tomcat.service`, `tomcat9.service`, `tomcat10.service`, `tomcat11.service`); node has no standard unit name, so it ships as a commented example.
- NAMED cost: none (units are catalogue rows, not policy names).
- verify: catalogue tests (validation, resolve, diff/apply of the new map) and seed tests fail first, then pass; new VM scenario `web_unit_runtime` (a copy of the vmtest binary started by `systemd-run --unit=…`: runtime, `WEB_SPAWN` for its shell, `web_session`; the same binary outside the unit untagged; a `user.slice` cgroup of the same name refused; seeded parity).

### 5. Burst detector key
- Decide whether `detect::burst` keys on `lineage.web_session` with the slice 3 `tag_origin` key as fallback. Switch only if small; tests first.
- verify: burst unit tests for the kernel key (a spawn whose `tag_origin` is gone still lands in its session) fail first, then pass; VM `web_burst` passes.

### 6. Verifier cost
- `sched_process_exec` (and fork, the net programs) verified/translated counts before and after on debian12 and alma9, from the daemon's `verifier <hook>:` log lines.
- verify: numbers appended to `docs/spikes/verifier-counts.md`.

### 7. Docs and report
- `docs/limitations.md` (web section: units, sessions, the burst key), `docs/spec.md` (G1, the contract), the catalogue header, the design's status line.
- The `web.appcfg` name budget: options and their NAMED cost for the owner (report only).
- verify: the five local gates; targeted VM scenarios on debian12 and alma9 through the slot wrapper.
