//! The arms a workload is run under, and the driver that puts a Lima guest
//! in an arm's state.
//!
//! `off` means zero trueroot BPF programs, checked before every `off` run:
//! stopping the daemon is not enough, because its links stay pinned.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType};
use aya::{Ebpf, EbpfLoader};
use serde_json::Value;
use trueroot::config::Config;
use trueroot::ebpf_obj::KNET3_OBJ;
use trueroot::loader::NET_CGROUP;

use super::procfs;
use super::result::ArmDef;
use super::runner::{ArmDriver, Snapshot};
use super::workloads::nixos;
use crate::ctx::{Ctx, DaemonGuard};
use crate::scenarios::T1_LEGS;
use crate::scenarios::loader::{READY, fresh};

/// `(name, daemon, config, udpout)`. The one place a workstream adds an arm.
pub const ARMS: &[(&str, bool, &str, bool)] = &[
    // No daemon and no trueroot BPF program: the baseline.
    ("off", false, "", false),
    // The shipped default: empty config, shipped policy, no enforcement.
    ("audit", true, "", false),
    // K-NET-3 (`docs/spikes/k-net-3.md`): the prototype egress program
    // `trueroot_udpout` alone, attached by the harness, no daemon.
    ("udpout", false, "", true),
    // K-NET-3: `audit` plus the prototype egress program.
    ("audit+udpout", true, "", true),
];

/// The K-NET-3 prototype egress program (`trueroot-ebpf/src/knet3.rs`).
pub const UDPOUT: &str = "trueroot_udpout";

/// Reserved for the enforcement workstreams; rejected until one lands.
const RESERVED: &[&str] = &["enforce"];

/// The daemon's default `state_dir/policy/active.toml`.
const ACTIVE_POLICY: &str = "/var/lib/trueroot/policy/active.toml";

/// After the last link to a program goes, the kernel frees it after an RCU
/// grace period, so a count can lag the unpin briefly.
const SETTLE: Duration = Duration::from_secs(5);
/// A heartbeat is 1 s; two of them, with headroom for a loaded guest.
const HEARTBEATS: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(50);

/// The arm called `name`.
pub fn arm(name: &str) -> Result<ArmDef> {
    if RESERVED.contains(&name) {
        bail!("arm {name:?} is reserved, not available yet");
    }
    let Some(&(name, daemon, config, udpout)) = ARMS.iter().find(|(n, ..)| *n == name) else {
        let known: Vec<_> = ARMS.iter().map(|(n, ..)| *n).collect();
        bail!("unknown arm {name:?}; expected one of {known:?}");
    };
    Ok(ArmDef {
        name: name.to_owned(),
        daemon,
        config: config.to_owned(),
        policy: None,
        udpout,
    })
}

/// The tier a daemon arm must run at on `distro`.
pub fn expected_tier(distro: &str) -> &'static str {
    if T1_LEGS.contains(&distro) {
        "T1"
    } else {
        "T2"
    }
}

/// `CLOCK_BOOTTIME` in ns, the clock of `status.json`'s `heartbeat_ns`.
pub(crate) fn boottime_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one timespec we own.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    u64::try_from(ts.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(ts.tv_nsec).unwrap_or(0)
}

/// Whether `pid` is a live process (present and not exited).
pub(crate) fn alive(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| stat_alive(&stat))
}

/// Whether a `/proc/<pid>/stat` line is of a process that has not exited:
/// neither `Z` nor `X`, which a zombie shows while its parent reaps it
/// (`wait_task_zombie`), just before the entry is gone.
fn stat_alive(stat: &str) -> bool {
    let state = stat
        .rfind(')')
        .and_then(|i| stat[i + 1..].split_ascii_whitespace().next());
    !matches!(state, None | Some("Z" | "X"))
}

/// Polls `trueroot_prog_count()` down to zero for [`SETTLE`]; `Err` is the
/// `off_arm_programs:<n>` reason.
pub(crate) fn wait_no_programs(ctx: &Ctx) -> Result<(), String> {
    let deadline = Instant::now() + SETTLE;
    loop {
        let n = ctx.trueroot_prog_count();
        if n == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!("off_arm_programs:{n}"));
        }
        sleep(POLL);
    }
}

/// Loads the K-NET-3 prototype object and attaches `trueroot_udpout` to
/// [`NET_CGROUP`] on egress, as the daemon attaches its ingress program
/// (a link, flags 0). Unpinned: the returned object owns program and link.
fn attach_udpout() -> Result<Ebpf> {
    let mut ebpf = EbpfLoader::new()
        .load(KNET3_OBJ)
        .context("loading the K-NET-3 object")?;
    let prog: &mut CgroupSkb = ebpf
        .program_mut(UDPOUT)
        .with_context(|| format!("program {UDPOUT} not found"))?
        .try_into()?;
    prog.load().with_context(|| format!("loading {UDPOUT}"))?;
    let cgroup = fs::File::open(NET_CGROUP).with_context(|| format!("opening {NET_CGROUP}"))?;
    prog.attach(
        &cgroup,
        CgroupSkbAttachType::Egress,
        CgroupAttachMode::Single,
    )
    .with_context(|| format!("attaching {UDPOUT} to {NET_CGROUP} egress"))?;
    Ok(ebpf)
}

/// The status file of `pid` once its `heartbeat_ns` is above `past`. A dead
/// daemon is `daemon_gone`.
fn status_past(ctx: &Ctx, pid: u32, past: u64) -> Result<Value> {
    let deadline = Instant::now() + HEARTBEATS;
    loop {
        if !alive(pid) {
            bail!("daemon_gone");
        }
        // A missing or half-written file is retried.
        if let Ok(v) = ctx.status_json()
            && v["pid"] == pid
            && v["heartbeat_ns"].as_u64().is_some_and(|n| n > past)
        {
            return Ok(v);
        }
        if Instant::now() >= deadline {
            bail!("daemon {pid} wrote no heartbeat past {past} within {HEARTBEATS:?}");
        }
        sleep(POLL);
    }
}

fn heartbeat(status: &Value) -> u64 {
    status["heartbeat_ns"].as_u64().unwrap_or(0)
}

/// Checks a ready daemon's status against the arm's requirements; `Err` is
/// the reason the run is invalid.
pub(crate) fn check_ready(status: &Value, tier: &str) -> Result<(), String> {
    let found = status["tier"].as_str().unwrap_or("absent");
    if found != tier {
        return Err(format!("tier:{found}"));
    }
    if status["hooks_attached"]
        .as_array()
        .is_none_or(|hooks| hooks.is_empty())
    {
        return Err("no_hooks".to_owned());
    }
    Ok(())
}

/// Status, per-thread CPU, peak RSS and store size of daemon `pid`. The
/// status is the one written after its heartbeat passed `past`.
pub(crate) fn snapshot(ctx: &Ctx, pid: u32, store_dir: &Path, past: u64) -> Result<Snapshot> {
    let status = status_past(ctx, pid, past)?;
    let cpu_ticks = procfs::threads_cpu(Path::new("/proc"), pid)
        .with_context(|| format!("reading the threads of pid {pid}"))?;
    let proc_status = fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("reading /proc/{pid}/status"))?;
    let store_bytes = match procfs::store_day_bytes(store_dir) {
        Ok(days) => days.values().sum(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e).with_context(|| format!("reading {}", store_dir.display())),
    };
    Ok(Snapshot {
        status,
        cpu_ticks,
        vm_hwm_kb: procfs::parse_vm_hwm_kb(&proc_status).unwrap_or(0),
        store_bytes,
    })
}

/// The snapshot before a timed region: taken on the next heartbeat.
pub(crate) fn snapshot_before(ctx: &Ctx, pid: u32, store_dir: &Path) -> Result<Snapshot> {
    let now = ctx.status_json().map(|s| heartbeat(&s)).unwrap_or(0);
    snapshot(ctx, pid, store_dir, now)
}

/// The snapshot after a timed region: `status.json` is rewritten once per
/// heartbeat, so it is taken once `heartbeat_ns` has advanced twice past the
/// end of the region.
pub(crate) fn snapshot_after(ctx: &Ctx, pid: u32, store_dir: &Path) -> Result<Snapshot> {
    let first = status_past(ctx, pid, boottime_ns())?;
    snapshot(ctx, pid, store_dir, heartbeat(&first))
}

/// Starts and stops the daemon itself: the Lima legs and the scenarios.
pub struct HarnessDriver<'a> {
    ctx: &'a Ctx,
    daemon: Option<DaemonGuard>,
    /// The K-NET-3 prototype, attached for a `udpout` arm; dropping it
    /// detaches and unloads it (nothing is pinned).
    udpout: Option<Ebpf>,
    store_dir: PathBuf,
    /// Leaves the pins in place when entering an `off` arm. For the
    /// scenario that proves a dirty `off` arm is caught, nothing else.
    pub skip_unpin: bool,
    /// How many `off` runs were entered with zero trueroot programs.
    pub off_entered_clean: usize,
}

impl<'a> HarnessDriver<'a> {
    pub fn new(ctx: &'a Ctx) -> Self {
        Self {
            ctx,
            daemon: None,
            udpout: None,
            store_dir: Config::default().store_dir(),
            skip_unpin: false,
            off_entered_clean: 0,
        }
    }

    fn enter_off(&mut self) -> Result<(), String> {
        self.daemon = None;
        if !self.skip_unpin {
            fresh().map_err(|e| format!("unpin_failed: {e:#}"))?;
        }
        wait_no_programs(self.ctx)?;
        self.off_entered_clean += 1;
        Ok(())
    }

    fn enter_daemon(&mut self, arm: &ArmDef) -> Result<(), String> {
        self.daemon = None;
        let config = Config::parse(&arm.config).map_err(|e| format!("arm_config: {e}"))?;
        self.store_dir = config.store_dir();
        fresh().map_err(|e| format!("unpin_failed: {e:#}"))?;
        // The daemon loads `active.toml` at start; without one it runs the
        // shipped policy, which is what an arm with no policy means.
        let written = match &arm.policy {
            Some(policy) => Path::new(ACTIVE_POLICY)
                .parent()
                .map_or(Ok(()), fs::create_dir_all)
                .and_then(|()| fs::write(ACTIVE_POLICY, policy)),
            None => match fs::remove_file(ACTIVE_POLICY) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        };
        written.map_err(|e| format!("arm_policy: {ACTIVE_POLICY}: {e}"))?;
        let daemon = self.ctx.start_daemon(&arm.config);
        let status = self.ctx.wait_status(daemon.pid(), READY);
        self.daemon = Some(daemon);
        let status = status.map_err(|e| format!("daemon_not_ready: {e:#}"))?;
        check_ready(&status, self.expected_tier())
    }

    fn pid(&self) -> Option<u32> {
        self.daemon.as_ref().map(DaemonGuard::pid)
    }
}

impl ArmDriver for HarnessDriver<'_> {
    fn enter(&mut self, arm: &ArmDef) -> Result<(), String> {
        self.udpout = None;
        if arm.daemon {
            self.enter_daemon(arm)?;
        } else {
            self.enter_off()?;
        }
        if arm.udpout {
            self.udpout = Some(attach_udpout().map_err(|e| format!("udpout_attach: {e:#}"))?);
        }
        Ok(())
    }

    fn before(&mut self) -> Result<Option<Snapshot>> {
        self.pid()
            .map(|pid| snapshot_before(self.ctx, pid, &self.store_dir))
            .transpose()
    }

    fn after(&mut self) -> Result<Option<Snapshot>> {
        self.pid()
            .map(|pid| snapshot_after(self.ctx, pid, &self.store_dir))
            .transpose()
    }

    fn leave(&mut self) {
        self.udpout = None;
        self.daemon = None;
        if !self.skip_unpin
            && let Err(e) = fresh()
        {
            eprintln!("trueroot-vmtest: leaving an arm: {e:#}");
        }
    }

    fn expected_tier(&self) -> &str {
        expected_tier(&self.ctx.distro)
    }
}

/// The NixOS leg: the module owns the daemon, and an arm is entered by
/// switching to its `-a` specialisation (`nix/tests/bench.nix`).
pub struct NixosDriver<'a> {
    ctx: &'a Ctx,
    base: PathBuf,
    /// `MainPID` of `trueroot.service` in a daemon arm.
    pid: Option<u32>,
    store_dir: PathBuf,
}

impl<'a> NixosDriver<'a> {
    /// `base` is the booted system's store path.
    pub fn new(ctx: &'a Ctx, base: &Path) -> Self {
        Self {
            ctx,
            base: base.to_owned(),
            pid: None,
            store_dir: Config::default().store_dir(),
        }
    }

    fn switch(&self, prefix: &str) -> Result<(), String> {
        nixos::switch_to(&nixos::specialisation(&self.base, prefix, "a"))
            .map(drop)
            .map_err(|e| format!("switch_failed: {e:#}"))
    }
}

/// `MainPID` of `trueroot.service`; 0 (no main process) is an error.
fn main_pid() -> Result<u32, String> {
    let out = Command::new("systemctl")
        .args(["show", "-p", "MainPID", "--value", "trueroot.service"])
        .output()
        .map_err(|e| format!("running systemctl: {e}"))?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .ok()
        .filter(|&pid| pid != 0)
        .ok_or_else(|| "daemon_not_running".to_owned())
}

impl ArmDriver for NixosDriver<'_> {
    fn enter(&mut self, arm: &ArmDef) -> Result<(), String> {
        self.pid = None;
        if arm.udpout {
            return Err("udpout_unsupported: the NixOS leg has no udpout arm".to_owned());
        }
        if !arm.daemon {
            // The switch stops the unit; its links stay pinned.
            self.switch(nixos::OFF)?;
            fresh().map_err(|e| format!("unpin_failed: {e:#}"))?;
            return wait_no_programs(self.ctx);
        }
        self.switch(nixos::ON)?;
        let pid = main_pid()?;
        let status = self
            .ctx
            .wait_status(pid, READY)
            .map_err(|e| format!("daemon_not_ready: {e:#}"))?;
        check_ready(&status, self.expected_tier())?;
        self.pid = Some(pid);
        Ok(())
    }

    fn before(&mut self) -> Result<Option<Snapshot>> {
        self.pid
            .map(|pid| snapshot_before(self.ctx, pid, &self.store_dir))
            .transpose()
    }

    fn after(&mut self) -> Result<Option<Snapshot>> {
        self.pid
            .map(|pid| snapshot_after(self.ctx, pid, &self.store_dir))
            .transpose()
    }

    fn leave(&mut self) {
        self.pid = None;
    }

    fn expected_tier(&self) -> &str {
        expected_tier(&self.ctx.distro)
    }
}

#[cfg(test)]
mod tests {
    use super::stat_alive;

    #[test]
    fn an_exited_process_is_not_alive_before_or_while_it_is_reaped() {
        for live in ["7 (sleep) S 1 7", "7 (a) Z b) R 1 7", "7 (sleep) D 1 7"] {
            assert!(stat_alive(live), "{live}");
        }
        for dead in ["7 (sleep) Z 1 7", "7 (sleep) X 0 -1", ""] {
            assert!(!stat_alive(dead), "{dead}");
        }
    }
}
