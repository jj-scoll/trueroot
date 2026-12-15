//! W7 scenarios: the benchmark harness measures what it claims. They assert
//! nothing about the overhead itself.
//!
//! - `bench_harness_smoke`: an `off`/`audit` run end to end.
//! - `bench_harness_flags`: a dirty `off` arm and a daemon that dies during
//!   the timed region are each caught.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail, ensure};

use super::Scenario;
use super::loader::{fresh, start_ready};
use crate::bench::arms::{self, HarnessDriver};
use crate::bench::cli::{RealHost, result_file};
use crate::bench::result::{Kind, Metric, WorkloadResult, WorkloadStatus, validate};
use crate::bench::runner::{ArmDriver, DriverKind, Measurement, Workload, run_workload};
use crate::bench::workloads::storm::ExecStorm;
use crate::ctx::Ctx;

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "bench_harness_smoke",
        distros: &[],
        run: bench_harness_smoke,
    },
    Scenario {
        name: "bench_harness_flags",
        distros: &[],
        run: bench_harness_flags,
    },
];

fn describe(w: &WorkloadResult) -> String {
    serde_json::to_string(w).unwrap_or_else(|e| e.to_string())
}

fn bench_harness_smoke(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let arms = [arms::arm("off")?, arms::arm("audit")?];
    let mut workload = ExecStorm {
        execs: 2000,
        workers: 8,
    };
    let mut driver = HarnessDriver::new(ctx);
    let mut tools = BTreeMap::new();
    let w = run_workload(
        &mut workload,
        &arms,
        2,
        &mut driver,
        &mut RealHost,
        &mut tools,
    );

    ensure!(
        w.status == WorkloadStatus::Ok,
        "the workload is not ok: {}",
        describe(&w)
    );
    ensure!(
        w.runs.len() == 4 && w.runs.iter().all(|r| r.invalid.is_empty()),
        "expected 4 valid runs: {}",
        describe(&w)
    );
    ensure!(
        driver.off_entered_clean == 2,
        "{} of 2 off runs were entered with zero trueroot programs",
        driver.off_entered_clean
    );
    let audit_ticks: u64 = w
        .runs
        .iter()
        .filter(|r| r.arm == 1)
        .filter_map(|r| r.cost.as_ref())
        .flat_map(|c| c.cpu_ticks.values())
        .sum();
    ensure!(
        audit_ticks > 0,
        "the audit runs show no daemon CPU: {}",
        describe(&w)
    );
    // The last audit run's ECS log is still there: `off` starts no daemon.
    let execs = ctx.events_matching(|e| e.event.action == "exec").len();
    ensure!(execs > 0, "no exec event in the ECS log after an audit run");

    let file = result_file(&ctx.distro, "scenario", false, &arms, tools, vec![w]);
    let json = serde_json::to_value(&file).context("serialising the result")?;
    validate(&json).map_err(|errors| anyhow::anyhow!("result file: {}", errors.join("; ")))?;
    println!("audit: {audit_ticks} daemon CPU ticks, {execs} exec events in the last run");
    Ok(())
}

/// Kills the daemon during the timed region of a daemon arm.
struct KillDaemon<'a> {
    ctx: &'a Ctx,
}

impl Workload for KillDaemon<'_> {
    fn name(&self) -> &'static str {
        "kill_daemon"
    }
    fn kind(&self) -> Kind {
        Kind::Calibration
    }
    fn metric(&self) -> Metric {
        ExecStorm::default().metric()
    }
    fn default_reps(&self) -> usize {
        1
    }
    fn legs(&self) -> &'static [&'static str] {
        super::LEGS
    }
    fn driver(&self) -> DriverKind {
        DriverKind::Harness
    }
    fn prepare(&mut self) -> Result<BTreeMap<String, String>, String> {
        Ok(BTreeMap::new())
    }
    fn reset(&mut self) -> Result<()> {
        Ok(())
    }
    fn run(&mut self) -> Result<Measurement> {
        // `leave` removes the status file, so one exists only in a daemon arm.
        if let Ok(status) = self.ctx.status_json() {
            let pid = status["pid"]
                .as_i64()
                .and_then(|p| i32::try_from(p).ok())
                .context("status.json has no pid")?;
            // SAFETY: kill(2) on the pid the status file names; the daemon
            // is our child and not reaped, so the pid cannot be reused.
            ensure!(
                unsafe { libc::kill(pid, libc::SIGKILL) } == 0,
                "kill(SIGKILL, {pid}): {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(Measurement {
            value: 1.0,
            extra: BTreeMap::new(),
        })
    }
}

fn bench_harness_flags(ctx: &Ctx) -> Result<()> {
    // (a) An `off` arm with trueroot programs still loaded is not entered.
    fresh()?;
    let (mut d, _) = start_ready(ctx, "", &[])?;
    d.sigkill();
    let mut driver = HarnessDriver::new(ctx);
    driver.skip_unpin = true;
    let entered = driver.enter(&arms::arm("off")?);
    driver.leave();
    drop(d);
    fresh()?;
    match entered {
        Err(why) if why.starts_with("off_arm_programs:") => println!("(a) {why}"),
        other => bail!("an off arm over pinned links gave {other:?}, not off_arm_programs"),
    }

    // (b) A daemon that dies during the timed region invalidates the run.
    let arms_ab = [arms::arm("off")?, arms::arm("audit")?];
    let mut tools = BTreeMap::new();
    let w = run_workload(
        &mut KillDaemon { ctx },
        &arms_ab,
        1,
        &mut HarnessDriver::new(ctx),
        &mut RealHost,
        &mut tools,
    );
    let killed = w.runs.iter().find(|r| r.arm == 1).context("no audit run")?;
    ensure!(
        w.status == WorkloadStatus::Invalid
            && killed.value.is_none()
            && killed
                .invalid
                .iter()
                .any(|why| why.contains("daemon_gone") || why.contains("pid_changed")),
        "a killed daemon must invalidate the run: {}",
        describe(&w)
    );
    println!("(b) {:?}", killed.invalid);
    // The plan's part (c), a lossy run on a real kernel, is not here: a
    // 64 KiB ring does not overflow under `exec_storm` while the consumer
    // runs (W7 plan, Task 9 Step 4). Loss accounting is covered against
    // fakes only (`tests/bench_runner.rs`) until the owner rules.
    fresh()
}
