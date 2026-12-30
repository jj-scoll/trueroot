For operators and test authors: reference for the timing fields of `/etc/trueroot/config.toml`; it does not cover non-timing keys (paths, byte caps, feature switches) or the CLI.

# Timing configuration

Every timing field is an ordinary key with a production default. A value below its minimum (or above its maximum) is clamped at load, and one warning naming the key is logged (`<key> = <v> is out of range; using <c>`). Config loads through `Config::parse` (`crates/trueroot/src/config.rs`), which the daemon and the watchdog both use. A dash in the Minimum or Maximum column means that bound is not enforced.

| Field | Unit | Default | Minimum | Maximum | Controls |
|---|---|---|---|---|---|
| `heartbeat_timeout_s` | s | 30 | 3 | - | Age of the daemon heartbeat after which in-kernel enforcement falls open and the watchdog may unpin. The heartbeat beats every 1 s, so 3 is three missed beats. |
| `coverage_interval_s` | s | 60 | 1 | - | How often a `coverage` event is emitted. |
| `boot_assess_good_after_s` | s | 300 | - | - | Heartbeat time after which a boot is confirmed good. |
| `kill_lease_s` | s | 60 | 5 | 3600 | Kill-lineage doom-mark lease. A value above `kill_lease_max_s` raises `kill_lease_max_s` to match; it is not lowered to it. |
| `kill_lease_max_s` | s | 600 | `kill_lease_s` | 3600 | Longest one kill can hold its mark, renewals included, counted from its start. `kill-lineage` has no `--for`. |
| `kill_deadline_s` | s | 5 | 1 | `kill_lease_s` | How long one kill keeps signalling before it reports `pending`. |
| `freeze_lease_s` | s | 600 | 5 | `freeze_lease_max_s` | Freeze (hold) lease. No effect yet: `freeze` is not built. |
| `freeze_lease_max_s` | s | 3600 | 5 | 86400 | Ceiling for `--for` on a freeze lease. No effect yet. |
| `isolation_lease_s` | s | 14400 | 5 | `isolation_lease_max_s` | Host isolation lease. No effect yet: `isolate` is not built. |
| `isolation_lease_max_s` | s | 86400 | 5 | 604800 | Ceiling for `--for` on an isolation lease. No effect yet. |
| `av_scan_timeout_s` | s | 10 | 1 | 300 | Per-file scan timeout. |
| `av_sweep_interval_s` | s | 3600 | 60 | 604800 | How often the watch dirs are swept. |
| `av_dedup_interval_s` | s | 3600 | 1 | 604800 | One summary event per repeated match or skip per this interval. |
| `av_strict_grace_s` | s | 30 | 5 | 3600 | With no scan worker alive for this long the scanner reads `down`. |
| `fim_settle_ms` | ms | 2000 | 100 | - | Quiet time before a file whose content changed is read. A file that is never quiet is judged after five times this, at least 10 s. A file whose extended attributes changed is read at once and again after it. |
| `fim_txn_max_s` | s | 3600 | - | - | Longest a package transaction's changes wait for its end. |
| `fim_rescan_interval_s` | s | 86400 | 1 | - | How often everything is rescanned, with or without the kernel hooks. |
| `net_flow_window_s` | s | 60 | 1 | - | How often `NET_FLOWS` is drained into `net_flow` events. |
| `canary_interval_s` | s | 30 | - | - | How often the daemon execs its canary (`/proc/self/exe canary <nonce>`) to prove exec and exit telemetry arrive end to end. 0 turns it off. |
| `canary_deadline_ms` | ms | 5000 | 100 | - | How long a canary's exec and exit records have to come back before the round is judged `late` (a loss or pause in the window) or `missing` (`tamper: canary_missing`). While older records still wait in the pipeline, the verdict waits too, for at most 20 s. After 10 rounds in a row without both records `trueroot status` exits 1. |
| `integrity_interval_s` | s | 300 | - | - | How often the daemon checks the kernel's own views of its hook sites (`enabled_functions`, `kprobes/list`, `/proc/kallsyms`, `bpf_jit_enable`) for tracing of the BPF path and for filtered views (`tamper: trace_view_filtered`, `symbol_view_filtered`); also once at start. Each run reads all of `/proc/kallsyms`. 0 turns it off. |

Retention keys are counted in days and have no minimum: `retention_days` (30), `ecs_retention_days` (3) and `quarantine_retention_days` (30). They have no maximum either: a number larger than any calendar means for ever. What is past its age is deleted only once the wall clock has run evenly for an hour since the daemon started, the clock was last stepped, or the host was last suspended for a day or more ([why](limitations.md#event-store)).

The AV fields are clamped when `av_limits()` is read rather than in `parse`, so they apply to the daemon's scanner and not to a raw `Config` value. Defaults are unchanged by the minimums: a shorter value is opt-in, typically for tests (for example `heartbeat_timeout_s = 3`, `fim_settle_ms = 200`).

Hard-coded timings are not configurable: `policy_maps::GRACE` (`policy_maps.rs`), the heartbeat `INTERVAL` (`heartbeat.rs`), the frozen-daemon limits (`watchdog.rs`), `BALLOON_DELAY` (`daemon.rs`), the fim `RETRY` (`fim/mod.rs`), the waits for a busy file (`fim/settle.rs`) and the catalogue `REFRESH_INTERVAL` (`catalogue.rs`).
