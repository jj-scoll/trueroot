//! Daemon configuration (`/etc/trueroot/config.toml`).
//!
//! Every key is optional and unknown keys are ignored, so an older daemon
//! accepts a newer file. A known key with the wrong type is an error.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use trueroot_events::FimMode;

/// Path both `trueroot daemon` and `trueroot watchdog` read by default.
pub const DEFAULT_PATH: &str = "/etc/trueroot/config.toml";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    /// In-kernel enforcement falls open, and the watchdog may unpin, once the
    /// daemon's heartbeat is older than this.
    pub heartbeat_timeout_s: u64,
    pub coverage_interval_s: u64,
    /// Size of the `EVENTS` ring buffer; the kernel requires a power of two
    /// that is a multiple of the page size.
    pub ringbuf_bytes: u64,
    pub retention_days: u64,
    pub store_max_bytes: u64,
    pub state_dir: PathBuf,
    pub ecs_dir: PathBuf,
    /// Days of ECS chunks kept (by UTC day), independent of the store's
    /// `retention_days`.
    pub ecs_retention_days: u64,
    /// Cap on the total size of the ECS chunks.
    pub ecs_max_bytes: u64,
    /// Size at which a chunk is closed and the next one started.
    pub ecs_chunk_bytes: u64,
    /// Sustained ECS telemetry rate.
    pub ecs_rate_bytes_per_s: u64,
    /// ECS telemetry burst allowance.
    pub ecs_burst_bytes: u64,
    pub run_dir: PathBuf,
    pub enforce_enabled: bool,
    /// Load the kernel programs on a kernel known to lack the fix for
    /// CVE-2026-72110 (`kernel_fix`). Off: the daemon refuses, at Tx.
    pub allow_affected_kernel: bool,
    /// Boots in a row that never confirmed healthy after which configured
    /// enforcement latches to observe-only (`trueroot enforce rearm`).
    pub boot_assess_max_failed: u32,
    /// Seconds of heartbeats with none failed after which a boot confirms.
    pub boot_assess_good_after_s: u64,
    /// Directory of Sigma rules. Unset (the default) means no detection
    /// thread is started and nothing is read. It must be a real directory,
    /// not a symlink, holding regular files (a `/nix/store` link farm is
    /// refused); see `detect::load`.
    pub sigma_rules_dir: Option<PathBuf>,
    /// Directory of the alerts-and-coverage feed for a log shipper. Unset
    /// (the default) means no feed.
    pub forward_dir: Option<PathBuf>,
    /// Cap on the total size of the forward feed's chunks.
    pub forward_max_bytes: u64,
    /// Sustained rate of alert lines on the forward feed. Coverage lines are
    /// never rate limited.
    pub forward_rate_bytes_per_s: u64,
    /// Response actions (kill, freeze, isolate) change anything. While
    /// false every command is a dry run.
    pub response_enabled: bool,
    /// Kill-lineage doom-mark lease, and its ceiling for `--for`.
    pub kill_lease_s: u64,
    pub kill_lease_max_s: u64,
    /// How long one kill keeps signalling before it reports `pending`.
    pub kill_deadline_s: u64,
    /// Freeze (hold) lease, and its ceiling for `--for`.
    pub freeze_lease_s: u64,
    pub freeze_lease_max_s: u64,
    /// Host isolation lease, and its ceiling for `--for`.
    pub isolation_lease_s: u64,
    pub isolation_lease_max_s: u64,
    /// What host isolation still lets through (`[[isolation_allow]]`).
    pub isolation_allow: Vec<IsoAllowCfg>,
    /// Antivirus scanning. Off by default; nothing below acts while it is.
    pub av_enabled: bool,
    pub av_mode: AvMode,
    pub av_strict: AvStrict,
    pub av_workers: u64,
    /// Files larger than this are skipped (and counted), never scanned.
    pub av_max_scan_bytes: u64,
    pub av_scan_timeout_s: u64,
    pub av_queue_max: u64,
    /// Directories swept for files to scan; `~/` stands for every home.
    pub av_watch_dirs: Vec<String>,
    pub av_sweep_interval_s: u64,
    /// One summary event per repeated match or skip per this interval.
    pub av_dedup_interval_s: u64,
    /// With no worker alive for this long the scanner reads `down`.
    pub av_strict_grace_s: u64,
    /// Matches under these paths are reported and never acted on.
    pub av_alert_only_paths: Vec<PathBuf>,
    pub av_worker_uid: u32,
    pub av_worker_gid: u32,
    pub quarantine_retention_days: u64,
    pub quarantine_max_bytes: u64,
    /// File integrity (W3). Off: no worker, no `coverage.fim`. Off by
    /// default until its cost is measured.
    pub fim_enabled: bool,
    /// `"audit"`: findings are recorded and fail nothing. `"alert"`: they
    /// are `event.kind = "alert"` and touch `run_dir/fim/alert`.
    pub fim_mode: FimMode,
    /// Files larger than this are compared by metadata only, and counted.
    pub fim_max_hash_bytes: u64,
    /// The hasher's rate cap.
    pub fim_hash_bytes_per_s: u64,
    /// Quiet time before a changed file is hashed.
    pub fim_settle_ms: u64,
    /// Longest a package transaction's changes wait for its end.
    pub fim_txn_max_s: u64,
    /// How often everything is rescanned, with or without the kernel hooks.
    pub fim_rescan_interval_s: u64,
    /// Load the `net` program group (connect and send attribution, DNS
    /// learning) on the root cgroup.
    pub net_enabled: bool,
    /// How often the daemon drains `NET_FLOWS` into `net_flow` events.
    pub net_flow_window_s: u64,
    /// The resolvers DNS answers are learned from. Empty: the
    /// `nameserver` lines of `/etc/resolv.conf`.
    pub dns_resolvers: Vec<String>,
    /// How often the daemon execs its canary (blinding detection, item 8
    /// D); 0 turns it off.
    pub canary_interval_s: u64,
    /// How long a canary's exec and exit records have to come back.
    pub canary_deadline_ms: u64,
    /// How often the daemon checks the kernel's views of its hook sites
    /// (blinding detection, item 8 E); 0 turns it off.
    pub integrity_interval_s: u64,
}

/// One `[[isolation_allow]]` entry. `proto` is `tcp` or `udp`; it is
/// checked when the entry is resolved into the kernel's allow list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct IsoAllowCfg {
    /// A cgroup path below `/sys/fs/cgroup`; absent means any cgroup.
    pub cgroup: Option<String>,
    /// The remote address or network.
    pub remote: String,
    /// The remote port; 0 (the default) means any port.
    #[serde(default)]
    pub port: u16,
    pub proto: String,
}

/// Floors and ceilings of the response leases (seconds).
const LEASE_MIN_S: u64 = 5;
const KILL_LEASE_CAP_S: u64 = 3600;
const FREEZE_LEASE_CAP_S: u64 = 86400;
const ISOLATION_LEASE_CAP_S: u64 = 604800;

/// What a match does: `audit` reports it, `enforce` also responds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AvMode {
    Audit,
    Enforce,
}

/// Whether an unscanned file may run from a watched directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AvStrict {
    Off,
    Audit,
    Enforce,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            heartbeat_timeout_s: 30,
            coverage_interval_s: 60,
            ringbuf_bytes: 8 << 20,
            retention_days: 30,
            store_max_bytes: 2 << 30,
            state_dir: "/var/lib/trueroot".into(),
            ecs_dir: "/var/log/trueroot/ecs".into(),
            ecs_retention_days: 3,
            ecs_max_bytes: 512 << 20,
            ecs_chunk_bytes: 64 << 20,
            ecs_rate_bytes_per_s: 4 << 20,
            ecs_burst_bytes: 16 << 20,
            run_dir: "/run/trueroot".into(),
            enforce_enabled: false,
            allow_affected_kernel: false,
            boot_assess_max_failed: 3,
            boot_assess_good_after_s: 300,
            sigma_rules_dir: None,
            forward_dir: None,
            forward_max_bytes: 64 << 20,
            forward_rate_bytes_per_s: 64 << 10,
            response_enabled: false,
            kill_lease_s: 60,
            kill_lease_max_s: 600,
            kill_deadline_s: 5,
            freeze_lease_s: 600,
            freeze_lease_max_s: 3600,
            isolation_lease_s: 4 * 3600,
            isolation_lease_max_s: 86400,
            isolation_allow: Vec::new(),
            av_enabled: false,
            av_mode: AvMode::Audit,
            av_strict: AvStrict::Off,
            av_workers: 2,
            av_max_scan_bytes: 256 << 20,
            av_scan_timeout_s: 10,
            av_queue_max: 4096,
            av_watch_dirs: vec!["~/Downloads".into(), "/tmp".into(), "/dev/shm".into()],
            av_sweep_interval_s: 3600,
            av_dedup_interval_s: 3600,
            av_strict_grace_s: 30,
            av_alert_only_paths: [
                "/nix/store",
                "/usr",
                "/bin",
                "/sbin",
                "/lib",
                "/lib64",
                "/boot",
            ]
            .map(PathBuf::from)
            .to_vec(),
            av_worker_uid: 65534,
            av_worker_gid: 65534,
            quarantine_retention_days: 30,
            quarantine_max_bytes: 1 << 30,
            fim_enabled: false,
            fim_mode: FimMode::Audit,
            fim_max_hash_bytes: 1 << 30,
            fim_hash_bytes_per_s: 32 << 20,
            fim_settle_ms: 2000,
            fim_txn_max_s: 3600,
            fim_rescan_interval_s: 86400,
            net_enabled: true,
            net_flow_window_s: 60,
            canary_interval_s: 30,
            canary_deadline_ms: 5000,
            integrity_interval_s: 300,
            dns_resolvers: Vec::new(),
        }
    }
}

/// The scanner's limits, after clamping (see [`Config::av_limits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvLimits {
    pub workers: usize,
    pub max_scan_bytes: u64,
    pub scan_timeout: Duration,
    pub queue_max: usize,
    pub sweep_every: Duration,
    pub dedup_every: Duration,
    pub strict_grace: Duration,
}

/// Limits on the ECS JSON-lines feed, after clamping (see
/// [`Config::ecs_limits`]). The two intervals are not config keys; tests set
/// them to zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcsLimits {
    pub retention_days: u32,
    pub max_bytes: u64,
    pub chunk_bytes: u64,
    pub rate_bytes_per_s: u64,
    pub burst_bytes: u64,
    pub reopen_every: Duration,
    pub full_sweep_every: Duration,
    /// How often a write looks for chunks past their retention.
    pub sweep_every: Duration,
}

/// Three missed one-second heartbeats.
const HEARTBEAT_TIMEOUT_MIN_S: u64 = 3;
const FIM_SETTLE_MIN_MS: u64 = 100;
/// Minimum `canary_deadline_ms`.
const CANARY_DEADLINE_MIN_MS: u64 = 100;
const MIN_CHUNK_BYTES: u64 = 64 << 10;
const MIN_RATE_BYTES_PER_S: u64 = 1 << 10;
const MIN_BURST_BYTES: u64 = 64 << 10;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("parsing config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
}

impl Config {
    /// Parses TOML text. Unknown keys and tables are ignored; out-of-range
    /// response leases are clamped with a warning.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut cfg: Self = toml::from_str(text)?;
        cfg.clamp_response();
        cfg.clamp_intervals();
        Ok(cfg)
    }

    /// Documented minimums for the daemon's timing fields (`docs/config.md`):
    /// `heartbeat_timeout_s` at least 3 (three missed 1 s beats),
    /// `fim_settle_ms` and `canary_deadline_ms` at least 100, and the other
    /// intervals at least 1 (`canary_interval_s` and `integrity_interval_s` 0
    /// are off, not clamped).
    /// Out-of-range values are clamped with a warning; there is no maximum.
    fn clamp_intervals(&mut self) {
        self.heartbeat_timeout_s = clamp_warn(
            "heartbeat_timeout_s",
            self.heartbeat_timeout_s,
            HEARTBEAT_TIMEOUT_MIN_S,
            u64::MAX,
        );
        self.coverage_interval_s =
            clamp_warn("coverage_interval_s", self.coverage_interval_s, 1, u64::MAX);
        self.fim_settle_ms = clamp_warn(
            "fim_settle_ms",
            self.fim_settle_ms,
            FIM_SETTLE_MIN_MS,
            u64::MAX,
        );
        self.fim_rescan_interval_s = clamp_warn(
            "fim_rescan_interval_s",
            self.fim_rescan_interval_s,
            1,
            u64::MAX,
        );
        self.net_flow_window_s =
            clamp_warn("net_flow_window_s", self.net_flow_window_s, 1, u64::MAX);
        self.canary_deadline_ms = clamp_warn(
            "canary_deadline_ms",
            self.canary_deadline_ms,
            CANARY_DEADLINE_MIN_MS,
            u64::MAX,
        );
    }

    /// Every `*_lease_s` to `[5, its *_max_s]`; `kill_lease_max_s` to
    /// `[kill_lease_s, 3600]`; `freeze_lease_max_s` to `[5, 86400]`;
    /// `isolation_lease_max_s` to `[5, 604800]`; `kill_deadline_s` to
    /// `[1, kill_lease_s]`. A kill lease is first held to `[5, 3600]` so the
    /// maximum's range is never empty.
    fn clamp_response(&mut self) {
        let kill = clamp_warn(
            "kill_lease_s",
            self.kill_lease_s,
            LEASE_MIN_S,
            KILL_LEASE_CAP_S,
        );
        self.kill_lease_max_s = clamp_warn(
            "kill_lease_max_s",
            self.kill_lease_max_s,
            kill,
            KILL_LEASE_CAP_S,
        );
        self.kill_lease_s = kill;
        self.kill_deadline_s = clamp_warn("kill_deadline_s", self.kill_deadline_s, 1, kill);
        self.freeze_lease_max_s = clamp_warn(
            "freeze_lease_max_s",
            self.freeze_lease_max_s,
            LEASE_MIN_S,
            FREEZE_LEASE_CAP_S,
        );
        self.freeze_lease_s = clamp_warn(
            "freeze_lease_s",
            self.freeze_lease_s,
            LEASE_MIN_S,
            self.freeze_lease_max_s,
        );
        self.isolation_lease_max_s = clamp_warn(
            "isolation_lease_max_s",
            self.isolation_lease_max_s,
            LEASE_MIN_S,
            ISOLATION_LEASE_CAP_S,
        );
        self.isolation_lease_s = clamp_warn(
            "isolation_lease_s",
            self.isolation_lease_s,
            LEASE_MIN_S,
            self.isolation_lease_max_s,
        );
    }

    /// Reads `path`. A missing file gives the defaults with `false` (so the
    /// caller can log it); any other read error is an error.
    pub fn load(path: &Path) -> Result<(Self, bool), ConfigError> {
        match fs::read_to_string(path) {
            Ok(text) => Ok((Self::parse(&text)?, true)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((Self::default(), false)),
            Err(source) => Err(ConfigError::Read {
                path: path.to_owned(),
                source,
            }),
        }
    }

    /// Refuses a configuration the daemon must not start with:
    /// `forward_dir` naming the same directory as `ecs_dir`, either as a
    /// path (compared by component, so `a/./b/` is `a/b`) or, when both
    /// exist, as the same directory reached by another name. Both sinks
    /// would resume the same `events-*` chunk, lines would be duplicated,
    /// and the forward sweep would cut the ECS history to
    /// `forward_max_bytes`.
    pub fn check(&self) -> Result<(), ConfigError> {
        let Some(fwd) = &self.forward_dir else {
            return Ok(());
        };
        let same_inode = || match (fs::metadata(fwd), fs::metadata(&self.ecs_dir)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        };
        if fwd.as_path() == self.ecs_dir.as_path() || same_inode() {
            return Err(ConfigError::Invalid(format!(
                "forward_dir {} is ecs_dir {}; give the forward feed its own directory",
                fwd.display(),
                self.ecs_dir.display()
            )));
        }
        Ok(())
    }

    /// `state_dir/store`: the SQLite day files (root-only, 0700).
    pub fn store_dir(&self) -> PathBuf {
        self.state_dir.join("store")
    }

    /// `state_dir/fim`: the file-integrity baseline, journal and watch set
    /// (root-only, 0700).
    pub fn fim_dir(&self) -> PathBuf {
        self.state_dir.join("fim")
    }

    /// `run_dir/trueroot.pid`: the running daemon's pid. Still there at the
    /// next start if a crash has to be said then: that daemon did not stop in
    /// order, or it stopped before an event said so of one before it.
    pub fn pid_path(&self) -> PathBuf {
        self.run_dir.join("trueroot.pid")
    }

    /// `run_dir/lock`: the daemon's single-instance `flock`.
    pub fn lock_path(&self) -> PathBuf {
        self.run_dir.join("lock")
    }

    /// `run_dir/response.sock`: the root-only response control socket.
    pub fn response_sock_path(&self) -> PathBuf {
        self.run_dir.join("response.sock")
    }

    /// `state_dir/response/actions.json`: the live response actions.
    pub fn response_state_path(&self) -> PathBuf {
        self.state_dir.join("response").join("actions.json")
    }

    /// `heartbeat_timeout_s` in nanoseconds, as written to
    /// `CONFIG[HEARTBEAT_TIMEOUT_NS]`.
    pub fn heartbeat_timeout_ns(&self) -> u64 {
        self.heartbeat_timeout_s.saturating_mul(1_000_000_000)
    }

    /// The ECS limits, with out-of-range values clamped (and a warning
    /// logged): chunks between 64 KiB and half the cap, at least 1 KiB/s and
    /// a 64 KiB burst.
    pub fn ecs_limits(&self) -> EcsLimits {
        let retention_days = u32::try_from(self.ecs_retention_days).unwrap_or(u32::MAX);
        let chunk_hi = MIN_CHUNK_BYTES.max(self.ecs_max_bytes / 2);
        let chunk_bytes = clamp_warn(
            "ecs_chunk_bytes",
            self.ecs_chunk_bytes,
            MIN_CHUNK_BYTES,
            chunk_hi,
        );
        let rate_bytes_per_s = clamp_warn(
            "ecs_rate_bytes_per_s",
            self.ecs_rate_bytes_per_s,
            MIN_RATE_BYTES_PER_S,
            u64::MAX,
        );
        let burst_bytes = clamp_warn(
            "ecs_burst_bytes",
            self.ecs_burst_bytes,
            MIN_BURST_BYTES,
            u64::MAX,
        );
        EcsLimits {
            retention_days,
            max_bytes: self.ecs_max_bytes,
            chunk_bytes,
            rate_bytes_per_s,
            burst_bytes,
            reopen_every: Duration::from_secs(5),
            full_sweep_every: Duration::from_secs(2),
            sweep_every: Duration::from_secs(300),
        }
    }

    /// The forward feed's limits. Only the cap and the rate are keys; the
    /// rest is derived: chunks of an eighth of the cap (clamped as for ECS),
    /// a burst of 16 seconds of rate but at least 64 KiB (derived, so no
    /// warning), and the ECS retention and intervals.
    pub fn forward_limits(&self) -> EcsLimits {
        let chunk_hi = MIN_CHUNK_BYTES.max(self.forward_max_bytes / 2);
        let chunk_bytes = clamp_warn(
            "forward_max_bytes / 8",
            self.forward_max_bytes / 8,
            MIN_CHUNK_BYTES,
            chunk_hi,
        );
        let rate_bytes_per_s = clamp_warn(
            "forward_rate_bytes_per_s",
            self.forward_rate_bytes_per_s,
            MIN_RATE_BYTES_PER_S,
            u64::MAX,
        );
        let burst_bytes = rate_bytes_per_s.saturating_mul(16).max(MIN_BURST_BYTES);
        EcsLimits {
            retention_days: u32::try_from(self.ecs_retention_days).unwrap_or(u32::MAX),
            max_bytes: self.forward_max_bytes,
            chunk_bytes,
            rate_bytes_per_s,
            burst_bytes,
            reopen_every: Duration::from_secs(5),
            full_sweep_every: Duration::from_secs(2),
            sweep_every: Duration::from_secs(300),
        }
    }

    /// `state_dir/sigs`: the imported rule files and their manifest.
    pub fn sigs_dir(&self) -> PathBuf {
        self.state_dir.join("sigs")
    }

    /// `state_dir/quarantine`: files moved out of the way.
    pub fn quarantine_dir(&self) -> PathBuf {
        self.state_dir.join("quarantine")
    }

    /// `state_dir/av`: the scanner's own state.
    pub fn av_dir(&self) -> PathBuf {
        self.state_dir.join("av")
    }

    /// `av_dir/outbox`: events `trueroot quarantine` spools for the daemon.
    pub fn outbox_dir(&self) -> PathBuf {
        self.av_dir().join("outbox")
    }

    /// The scanner's limits, with out-of-range values clamped (and a warning
    /// logged).
    pub fn av_limits(&self) -> AvLimits {
        const DAY_S: u64 = 86_400;
        let secs = |key, v, lo, hi| Duration::from_secs(clamp_warn(key, v, lo, hi));
        AvLimits {
            workers: clamp_warn("av_workers", self.av_workers, 1, 8) as usize,
            max_scan_bytes: clamp_warn(
                "av_max_scan_bytes",
                self.av_max_scan_bytes,
                1 << 20,
                4 << 30,
            ),
            scan_timeout: secs("av_scan_timeout_s", self.av_scan_timeout_s, 1, 300),
            queue_max: clamp_warn("av_queue_max", self.av_queue_max, 16, 65536) as usize,
            sweep_every: secs(
                "av_sweep_interval_s",
                self.av_sweep_interval_s,
                60,
                7 * DAY_S,
            ),
            dedup_every: secs(
                "av_dedup_interval_s",
                self.av_dedup_interval_s,
                1,
                7 * DAY_S,
            ),
            strict_grace: secs("av_strict_grace_s", self.av_strict_grace_s, 5, 3600),
        }
    }
}

fn clamp_warn(key: &str, v: u64, lo: u64, hi: u64) -> u64 {
    let c = v.clamp(lo, hi);
    if c != v {
        log::warn!("{key} = {v} is out of range; using {c}");
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn av_defaults_enforce_nothing() {
        for c in [Config::default(), Config::parse("").unwrap()] {
            assert!(!c.av_enabled);
            assert_eq!(c.av_mode, AvMode::Audit);
            assert_eq!(c.av_strict, AvStrict::Off);
            assert_eq!(c.av_worker_uid, 65534);
            assert_eq!(c.av_worker_gid, 65534);
            assert_eq!(c.av_watch_dirs, ["~/Downloads", "/tmp", "/dev/shm"]);
            assert!(c.av_alert_only_paths.contains(&PathBuf::from("/nix/store")));
            assert_eq!(c.quarantine_retention_days, 30);
            assert_eq!(c.quarantine_max_bytes, 1 << 30);
            assert_eq!(
                c.av_limits(),
                AvLimits {
                    workers: 2,
                    max_scan_bytes: 256 << 20,
                    scan_timeout: Duration::from_secs(10),
                    queue_max: 4096,
                    sweep_every: Duration::from_secs(3600),
                    dedup_every: Duration::from_secs(3600),
                    strict_grace: Duration::from_secs(30),
                }
            );
            assert_eq!(c.sigs_dir(), Path::new("/var/lib/trueroot/sigs"));
            assert_eq!(
                c.quarantine_dir(),
                Path::new("/var/lib/trueroot/quarantine")
            );
            assert_eq!(c.av_dir(), Path::new("/var/lib/trueroot/av"));
        }
    }

    #[test]
    fn av_keys_parse() {
        let c = Config::parse(
            "av_enabled = true\nav_mode = \"enforce\"\nav_strict = \"audit\"\n\
             av_watch_dirs = [\"/srv\"]\nav_alert_only_paths = [\"/opt\"]\n",
        )
        .unwrap();
        assert!(c.av_enabled);
        assert_eq!(c.av_mode, AvMode::Enforce);
        assert_eq!(c.av_strict, AvStrict::Audit);
        assert_eq!(c.av_watch_dirs, ["/srv"]);
        assert_eq!(c.av_alert_only_paths, [PathBuf::from("/opt")]);
    }

    #[test]
    fn av_mode_wrong_value_is_a_parse_error() {
        assert!(Config::parse("av_mode = \"block\"\n").is_err());
        assert!(Config::parse("av_strict = \"on\"\n").is_err());
        assert!(Config::parse("av_mode = \"Enforce\"\n").is_err());
    }

    #[test]
    fn misspelt_av_key_is_ignored_and_default_kept() {
        let c = Config::parse("av_mod = \"enforce\"\n").unwrap();
        assert_eq!(c.av_mode, AvMode::Audit);
        assert_eq!(c, Config::default());
    }

    #[test]
    fn av_limits_are_clamped() {
        let limits = |text: &str| Config::parse(text).unwrap().av_limits();
        assert_eq!(limits("av_workers = 0\n").workers, 1);
        assert_eq!(limits("av_workers = 99\n").workers, 8);
        assert_eq!(
            limits("av_scan_timeout_s = 0\n").scan_timeout,
            Duration::from_secs(1)
        );
        assert_eq!(
            limits("av_scan_timeout_s = 9999\n").scan_timeout,
            Duration::from_secs(300)
        );
        assert_eq!(limits("av_max_scan_bytes = 1\n").max_scan_bytes, 1 << 20);
        assert_eq!(
            limits("av_max_scan_bytes = 99999999999\n").max_scan_bytes,
            4 << 30
        );
        assert_eq!(limits("av_queue_max = 1\n").queue_max, 16);
        assert_eq!(limits("av_queue_max = 999999\n").queue_max, 65536);
        assert_eq!(
            limits("av_sweep_interval_s = 1\n").sweep_every,
            Duration::from_secs(60)
        );
        assert_eq!(
            limits("av_dedup_interval_s = 0\n").dedup_every,
            Duration::from_secs(1)
        );
        assert_eq!(
            limits("av_strict_grace_s = 1\n").strict_grace,
            Duration::from_secs(5)
        );
        assert_eq!(
            limits("av_strict_grace_s = 99999\n").strict_grace,
            Duration::from_secs(3600)
        );
    }

    /// Captures `log` records process-wide; this is the only test in the lib
    /// that installs a logger, and it filters by exact message.
    struct Capture(std::sync::Mutex<Vec<String>>);

    impl log::Log for Capture {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, r: &log::Record) {
            if r.level() == log::Level::Warn {
                self.0.lock().unwrap().push(r.args().to_string());
            }
        }
        fn flush(&self) {}
    }

    static CAPTURE: Capture = Capture(std::sync::Mutex::new(Vec::new()));

    fn warned(needle: &str) -> usize {
        CAPTURE
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.contains(needle))
            .count()
    }

    #[test]
    fn interval_minimums_clamp_with_warning() {
        let _ = log::set_logger(&CAPTURE);
        log::set_max_level(log::LevelFilter::Warn);
        let c = Config::parse(
            "heartbeat_timeout_s = 1\nfim_settle_ms = 10\nfim_rescan_interval_s = 0\n\
             net_flow_window_s = 0\ncoverage_interval_s = 0\n",
        )
        .unwrap();
        assert_eq!(c.heartbeat_timeout_s, 3);
        assert_eq!(c.fim_settle_ms, 100);
        assert_eq!(c.fim_rescan_interval_s, 1);
        assert_eq!(c.net_flow_window_s, 1);
        assert_eq!(c.coverage_interval_s, 1);
        assert_eq!(warned("heartbeat_timeout_s = 1 is out of range"), 1);
        assert_eq!(warned("fim_settle_ms = 10 is out of range"), 1);
        assert_eq!(warned("fim_rescan_interval_s = 0 is out of range"), 1);
        assert_eq!(warned("net_flow_window_s = 0 is out of range"), 1);
        assert_eq!(warned("coverage_interval_s = 0 is out of range"), 1);
        // At the minimum nothing changes; the defaults are untouched.
        let ok = Config::parse("heartbeat_timeout_s = 3\nfim_settle_ms = 100\n").unwrap();
        assert_eq!((ok.heartbeat_timeout_s, ok.fim_settle_ms), (3, 100));
        assert_eq!(Config::parse("").unwrap(), Config::default());
    }

    /// Item 8 D: a canary every 30 s, judged after 5 s; interval 0 turns it
    /// off (no warning), a deadline under 100 ms is clamped.
    #[test]
    fn canary_defaults_off_switch_and_deadline_minimum() {
        let _ = log::set_logger(&CAPTURE);
        log::set_max_level(log::LevelFilter::Warn);
        let d = Config::parse("").unwrap();
        assert_eq!((d.canary_interval_s, d.canary_deadline_ms), (30, 5000));
        let off = Config::parse("canary_interval_s = 0\n").unwrap();
        assert_eq!(off.canary_interval_s, 0);
        assert_eq!(warned("canary_interval_s"), 0);
        let c = Config::parse("canary_deadline_ms = 10\n").unwrap();
        assert_eq!(c.canary_deadline_ms, 100);
        assert_eq!(warned("canary_deadline_ms = 10 is out of range"), 1);
    }

    /// `integrity_interval_s`: 300 by default; 0 is off, not clamped.
    #[test]
    fn integrity_interval_default_and_off() {
        let _ = log::set_logger(&CAPTURE);
        log::set_max_level(log::LevelFilter::Warn);
        assert_eq!(Config::parse("").unwrap().integrity_interval_s, 300);
        let off = Config::parse("integrity_interval_s = 0\n").unwrap();
        assert_eq!(off.integrity_interval_s, 0);
        assert_eq!(warned("integrity_interval_s"), 0);
        let c = Config::parse("integrity_interval_s = 2\n").unwrap();
        assert_eq!(c.integrity_interval_s, 2);
    }

    #[test]
    fn fim_defaults() {
        let c = Config::parse("").unwrap();
        // Off until the W7 bench measures its cost (rulings, seventh round).
        assert!(!c.fim_enabled);
        assert_eq!(c.fim_mode, FimMode::Audit);
        assert_eq!(c.fim_max_hash_bytes, 1 << 30);
        assert_eq!(c.fim_hash_bytes_per_s, 32 << 20);
        assert_eq!(c.fim_settle_ms, 2000);
        assert_eq!(c.fim_txn_max_s, 3600);
        assert_eq!(c.fim_rescan_interval_s, 86400);
        assert_eq!(c.fim_dir(), PathBuf::from("/var/lib/trueroot/fim"));
        assert_eq!(c, Config::default());
    }

    #[test]
    fn fim_keys_parse() {
        let c = Config::parse("fim_enabled = true\nfim_mode = \"alert\"\nfim_settle_ms = 250\n")
            .unwrap();
        assert!(c.fim_enabled);
        assert_eq!(c.fim_mode, FimMode::Alert);
        assert_eq!(c.fim_settle_ms, 250);
        assert!(Config::parse("fim_mode = \"enforce\"\n").is_err());
    }

    #[test]
    fn unknown_fim_key_is_ignored() {
        let c = Config::parse("fim_no_such_key = 1\n[fim]\nx = 2\n").unwrap();
        assert_eq!(c, Config::default());
    }
}
