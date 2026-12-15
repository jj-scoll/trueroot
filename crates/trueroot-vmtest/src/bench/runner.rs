//! Runs one workload over its arms, through traits, so the order and the
//! bookkeeping are tested against fakes.

use std::collections::BTreeMap;
use std::time::Instant;

use serde_json::Value;

use super::classify::{self, at};
use super::procfs;
use super::result::{ArmDef, Cost, Kind, Metric, Run, WorkloadResult, WorkloadStatus, derive};
use super::stats::run_order;

/// What one timed region measured.
pub struct Measurement {
    pub value: f64,
    pub extra: BTreeMap<String, f64>,
}

/// Which arm driver a workload needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverKind {
    /// The harness starts and stops the daemon itself (the Lima legs).
    Harness,
    /// The NixOS module manages the daemon; arms are specialisations.
    Nixos,
}

pub trait Workload {
    fn name(&self) -> &'static str;
    fn kind(&self) -> Kind;
    fn metric(&self) -> Metric;
    fn default_reps(&self) -> usize;
    /// The legs this workload runs on.
    fn legs(&self) -> &'static [&'static str];
    fn driver(&self) -> DriverKind;
    /// Whether the `all`, `p7` and `calibration` groups include it; one that
    /// is not runs only when named.
    fn in_groups(&self) -> bool {
        true
    }
    /// Installs and warms what the workload needs; never timed, and the only
    /// step that may use the network. Returns tool versions, or the reason
    /// the workload cannot run on this leg.
    fn prepare(&mut self) -> Result<BTreeMap<String, String>, String>;
    /// Restores the pre-run state; never timed.
    fn reset(&mut self) -> anyhow::Result<()>;
    /// The timed region.
    fn run(&mut self) -> anyhow::Result<Measurement>;
}

/// The daemon's state at one instant.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    /// `status.json`.
    pub status: Value,
    /// CPU ticks by thread name.
    pub cpu_ticks: BTreeMap<String, u64>,
    pub vm_hwm_kb: u64,
    /// The store's day files, summed.
    pub store_bytes: u64,
}

pub trait ArmDriver {
    /// Puts the machine in the arm's state. `Err` is the reason the run is
    /// invalid (for example trueroot programs still loaded in an `off` arm).
    fn enter(&mut self, arm: &ArmDef) -> Result<(), String>;
    /// The snapshot before the timed region; `None` for an arm without a
    /// daemon.
    fn before(&mut self) -> anyhow::Result<Option<Snapshot>>;
    /// The snapshot after the timed region.
    fn after(&mut self) -> anyhow::Result<Option<Snapshot>>;
    /// Undoes `enter`. Called after every `enter`, failed or not.
    fn leave(&mut self);
    /// The tier a daemon arm must run at on this leg.
    fn expected_tier(&self) -> &str;
}

pub trait Host {
    /// `sync`, then drop the page cache, so every run starts equally cold.
    fn sync_and_drop_caches(&mut self) -> anyhow::Result<()>;
}

/// Runs `w` `reps` times per arm, the arms in [`run_order`], and derives the
/// result. Tool versions from `prepare` are added to `tools`.
///
/// The first arm slot is the baseline and must be an arm without a daemon;
/// otherwise nothing runs and the result is invalid. A workload that cannot
/// be prepared is skipped with its reason. Per run, in this order: `enter`,
/// `sync_and_drop_caches`, `reset`, `before`, `run`, `after`, `leave`. A run
/// whose step fails is recorded with the reason and has no value; the
/// remaining runs still happen, so the report is complete.
pub fn run_workload(
    w: &mut dyn Workload,
    arms: &[ArmDef],
    reps: usize,
    driver: &mut dyn ArmDriver,
    host: &mut dyn Host,
    tools: &mut BTreeMap<String, String>,
) -> WorkloadResult {
    let mut result = WorkloadResult {
        name: w.name().to_owned(),
        kind: w.kind(),
        metric: w.metric(),
        status: WorkloadStatus::Ok,
        reason: None,
        runs: Vec::new(),
        derived: None,
    };
    if arms.first().is_none_or(|a| a.daemon) {
        result.status = WorkloadStatus::Invalid;
        result.reason =
            Some("no baseline: the first arm must be an arm without a daemon".to_owned());
        return result;
    }
    match w.prepare() {
        Ok(versions) => tools.extend(versions),
        Err(reason) => {
            result.status = WorkloadStatus::Skipped;
            result.reason = Some(reason);
            return result;
        }
    }
    for (index, slot) in run_order(arms.len(), reps).into_iter().enumerate() {
        let arm = &arms[slot];
        let mut run = Run {
            index,
            arm: slot,
            value: None,
            extra: BTreeMap::new(),
            invalid: Vec::new(),
            flags: Vec::new(),
            losses: BTreeMap::new(),
            cost: None,
        };
        let entered = driver.enter(arm);
        match entered.and_then(|()| timed(w, arm, driver, host, &mut run)) {
            Ok(()) => {}
            Err(reason) => run.invalid.push(reason),
        }
        driver.leave();
        if !run.invalid.is_empty() {
            run.value = None;
        }
        result.runs.push(run);
    }
    derive(&mut result);
    result
}

/// Everything between `enter` and `leave`. `Err` is the reason the run is
/// invalid; reasons found by comparing the snapshots go straight into `run`.
fn timed(
    w: &mut dyn Workload,
    arm: &ArmDef,
    driver: &mut dyn ArmDriver,
    host: &mut dyn Host,
    run: &mut Run,
) -> Result<(), String> {
    host.sync_and_drop_caches()
        .map_err(|e| format!("drop_caches_failed: {e:#}"))?;
    w.reset().map_err(|e| format!("reset_failed: {e:#}"))?;
    let before = driver
        .before()
        .map_err(|e| format!("snapshot_failed: {e:#}"))?;
    let started = Instant::now();
    let measured = w.run().map_err(|e| format!("workload_failed: {e:#}"))?;
    // Stop the clock before `after`: it waits for heartbeats, and that wait
    // must not dilute the per-second rates derived from `wall_s`.
    let wall_s = started.elapsed().as_secs_f64();
    let after = driver
        .after()
        .map_err(|e| format!("snapshot_failed: {e:#}"))?;
    run.value = Some(measured.value);
    run.extra = measured.extra;

    let (before, after) = match (before, after) {
        (Some(b), Some(a)) => (b, a),
        // A daemon run nobody watched has no loss accounting.
        _ if arm.daemon => return Err("snapshot_missing".to_owned()),
        _ => return Ok(()),
    };
    let delta = classify::delta(&before.status, &after.status, driver.expected_tier());
    run.losses = delta.losses;
    run.flags = delta.flags;
    run.invalid = delta.invalid;
    let ecs = |s: &Snapshot, leaf: &str| {
        at(&s.status, &format!("pipeline.ecs.{leaf}"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    run.cost = Some(Cost {
        wall_s,
        clk_tck: procfs::clk_tck(),
        cpu_ticks: after
            .cpu_ticks
            .iter()
            .map(|(name, &ticks)| {
                let was = before.cpu_ticks.get(name).copied().unwrap_or(0);
                (name.clone(), ticks.saturating_sub(was))
            })
            .collect(),
        vm_hwm_kb: after.vm_hwm_kb,
        store_bytes_added: after.store_bytes.saturating_sub(before.store_bytes),
        ecs_bytes_added: i64::try_from(ecs(&after, "bytes")).unwrap_or(i64::MAX)
            - i64::try_from(ecs(&before, "bytes")).unwrap_or(i64::MAX),
        ecs_chunks_deleted: ecs(&after, "chunks_deleted")
            .saturating_sub(ecs(&before, "chunks_deleted")),
    });
    Ok(())
}
