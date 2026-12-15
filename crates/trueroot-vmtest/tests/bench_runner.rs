//! The benchmark runner against a fake workload, arm driver and host
//! (W7 Task 8).

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use serde_json::{Value, json};
use trueroot_vmtest::bench::result::{ArmDef, Kind, Metric, WorkloadStatus};
use trueroot_vmtest::bench::runner::{
    ArmDriver, DriverKind, Host, Measurement, Snapshot, Workload, run_workload,
};
use trueroot_vmtest::bench::stats::Direction;

type Log = Rc<RefCell<Vec<String>>>;

fn arm(name: &str) -> ArmDef {
    ArmDef {
        name: name.into(),
        daemon: name != "off",
        config: String::new(),
        policy: None,
        udpout: false,
    }
}

struct FakeWorkload {
    log: Log,
    prepare: Result<BTreeMap<String, String>, String>,
    /// Results of successive `run` calls; 10.0 once exhausted.
    runs: VecDeque<Result<f64, String>>,
}

impl Workload for FakeWorkload {
    fn name(&self) -> &'static str {
        "fake"
    }
    fn kind(&self) -> Kind {
        Kind::Calibration
    }
    fn metric(&self) -> Metric {
        Metric {
            name: "wall".into(),
            unit: "s".into(),
            direction: Direction::LowerIsBetter,
        }
    }
    fn default_reps(&self) -> usize {
        2
    }
    fn legs(&self) -> &'static [&'static str] {
        &["fedora"]
    }
    fn driver(&self) -> DriverKind {
        DriverKind::Harness
    }
    fn prepare(&mut self) -> Result<BTreeMap<String, String>, String> {
        self.log.borrow_mut().push("prepare".into());
        self.prepare.clone()
    }
    fn reset(&mut self) -> anyhow::Result<()> {
        self.log.borrow_mut().push("reset".into());
        Ok(())
    }
    fn run(&mut self) -> anyhow::Result<Measurement> {
        self.log.borrow_mut().push("run".into());
        match self.runs.pop_front().unwrap_or(Ok(10.0)) {
            Ok(value) => Ok(Measurement {
                value,
                extra: [("us_per_exec".to_owned(), value * 2.0)].into(),
            }),
            Err(e) => Err(anyhow::anyhow!(e)),
        }
    }
}

struct FakeDriver {
    log: Log,
    /// `enter` call (counted from 0) that fails, with its reason.
    fail_enter: Option<(usize, String)>,
    enters: usize,
    in_daemon_arm: bool,
    /// What a daemon arm's two snapshots are; `None` is a driver that gives
    /// no snapshot.
    snapshots: Option<(Snapshot, Snapshot)>,
}

impl ArmDriver for FakeDriver {
    fn enter(&mut self, arm: &ArmDef) -> Result<(), String> {
        self.log.borrow_mut().push(format!("enter:{}", arm.name));
        self.in_daemon_arm = arm.daemon;
        let n = self.enters;
        self.enters += 1;
        match &self.fail_enter {
            Some((at, reason)) if *at == n => Err(reason.clone()),
            _ => Ok(()),
        }
    }
    fn before(&mut self) -> anyhow::Result<Option<Snapshot>> {
        self.log.borrow_mut().push("before".into());
        Ok(self
            .snapshots
            .clone()
            .filter(|_| self.in_daemon_arm)
            .map(|s| s.0))
    }
    fn after(&mut self) -> anyhow::Result<Option<Snapshot>> {
        self.log.borrow_mut().push("after".into());
        Ok(self
            .snapshots
            .clone()
            .filter(|_| self.in_daemon_arm)
            .map(|s| s.1))
    }
    fn leave(&mut self) {
        self.log.borrow_mut().push("leave".into());
    }
    fn expected_tier(&self) -> &str {
        "T2"
    }
}

struct FakeHost(Log);

impl Host for FakeHost {
    fn sync_and_drop_caches(&mut self) -> anyhow::Result<()> {
        self.0.borrow_mut().push("drop_caches".into());
        Ok(())
    }
}

fn status(pid: u32, drops_exec: u64, ecs_bytes: u64) -> Value {
    json!({
        "pid": pid,
        "tier": "T2",
        "drops": {"exec": drops_exec, "exit": 2},
        "pipeline": {
            "started": true,
            "alive": true,
            "queue_drops": 0,
            "ecs": {"open": true, "bytes": ecs_bytes, "chunks_deleted": 1},
        },
        "store": {"open": true, "degraded": false},
    })
}

fn snapshot(status: Value, store_ticks: u64, store_bytes: u64) -> Snapshot {
    Snapshot {
        status,
        cpu_ticks: [
            ("trueroot-store".to_owned(), store_ticks),
            ("trueroot".to_owned(), 50),
        ]
        .into(),
        vm_hwm_kb: 30_000,
        store_bytes,
    }
}

/// A healthy daemon that lost nothing between the two snapshots.
fn quiet() -> Option<(Snapshot, Snapshot)> {
    let s = snapshot(status(100, 5, 4096), 20, 8000);
    Some((s.clone(), s))
}

struct Fakes {
    log: Log,
    workload: FakeWorkload,
    driver: FakeDriver,
    host: FakeHost,
    tools: BTreeMap<String, String>,
}

fn fakes() -> Fakes {
    let log: Log = Rc::default();
    Fakes {
        workload: FakeWorkload {
            log: log.clone(),
            prepare: Ok([("sh".to_owned(), "dash 0.5".to_owned())].into()),
            runs: VecDeque::new(),
        },
        driver: FakeDriver {
            log: log.clone(),
            fail_enter: None,
            enters: 0,
            in_daemon_arm: false,
            snapshots: quiet(),
        },
        host: FakeHost(log.clone()),
        tools: BTreeMap::new(),
        log,
    }
}

impl Fakes {
    fn run(
        &mut self,
        arms: &[&str],
        reps: usize,
    ) -> trueroot_vmtest::bench::result::WorkloadResult {
        let arms: Vec<ArmDef> = arms.iter().map(|a| arm(a)).collect();
        run_workload(
            &mut self.workload,
            &arms,
            reps,
            &mut self.driver,
            &mut self.host,
            &mut self.tools,
        )
    }

    fn count(&self, entry: &str) -> usize {
        self.log.borrow().iter().filter(|l| *l == entry).count()
    }
}

#[test]
fn calls_happen_in_the_fixed_order() {
    let mut f = fakes();
    let w = f.run(&["off"], 1);
    assert_eq!(
        *f.log.borrow(),
        [
            "prepare",
            "enter:off",
            "drop_caches",
            "reset",
            "before",
            "run",
            "after",
            "leave"
        ]
    );
    assert_eq!(w.name, "fake");
    assert_eq!(w.kind, Kind::Calibration);
    assert_eq!(w.runs.len(), 1);
    assert_eq!(w.runs[0].value, Some(10.0));
    assert_eq!(w.runs[0].extra["us_per_exec"], 20.0);
    assert_eq!(f.tools["sh"], "dash 0.5");
}

#[test]
fn arms_follow_run_order() {
    let mut f = fakes();
    let w = f.run(&["off", "audit"], 3);
    let slots: Vec<usize> = w.runs.iter().map(|r| r.arm).collect();
    assert_eq!(slots, [0, 1, 1, 0, 0, 1]);
    let indexes: Vec<usize> = w.runs.iter().map(|r| r.index).collect();
    assert_eq!(indexes, [0, 1, 2, 3, 4, 5]);
    let entered: Vec<String> = f
        .log
        .borrow()
        .iter()
        .filter_map(|l| l.strip_prefix("enter:").map(str::to_owned))
        .collect();
    assert_eq!(entered, ["off", "audit", "audit", "off", "off", "audit"]);
    assert_eq!(w.status, WorkloadStatus::Ok, "{:?}", w.reason);
}

#[test]
fn unpreparable_workload_is_skipped_with_reason() {
    let mut f = fakes();
    f.workload.prepare = Err("no compiler".into());
    let w = f.run(&["off", "audit"], 2);
    assert_eq!(w.status, WorkloadStatus::Skipped);
    assert_eq!(w.reason.as_deref(), Some("no compiler"));
    assert!(w.runs.is_empty());
    assert_eq!(w.derived, None);
    assert_eq!(*f.log.borrow(), ["prepare"]);
}

#[test]
fn off_arm_invalid_stops_the_run_being_counted() {
    let mut f = fakes();
    f.driver.fail_enter = Some((0, "off_arm_programs:3".into()));
    let w = f.run(&["off", "audit"], 2);
    assert_eq!(w.runs.len(), 4, "the later runs still happened");
    assert_eq!(w.runs[0].value, None);
    assert_eq!(w.runs[0].invalid, ["off_arm_programs:3"]);
    assert!(
        w.runs[1..]
            .iter()
            .all(|r| r.value.is_some() && r.invalid.is_empty())
    );
    assert_eq!(w.status, WorkloadStatus::Invalid);
    assert_eq!(w.derived, None, "no overhead from a run that was not off");
    assert!(w.reason.as_deref().unwrap().contains("off_arm_programs:3"));
    assert_eq!(f.count("leave"), 4, "leave follows a failed enter too");
    assert_eq!(f.count("run"), 3, "nothing was timed in the failed run");
}

#[test]
fn failed_workload_command_is_invalid() {
    let mut f = fakes();
    f.workload.runs = [Ok(10.0), Err("exit status 2".to_owned())].into();
    let w = f.run(&["off", "audit"], 2);
    assert_eq!(w.runs[1].value, None);
    assert_eq!(w.runs[1].invalid, ["workload_failed: exit status 2"]);
    assert_eq!(w.status, WorkloadStatus::Invalid);
    assert_eq!(f.count("leave"), 4);
    assert_eq!(f.count("run"), 4);
}

#[test]
fn losses_and_cost_come_from_the_two_snapshots() {
    let mut f = fakes();
    f.driver.snapshots = Some((
        snapshot(status(100, 5, 4096), 20, 8000),
        snapshot(status(100, 9, 5120), 27, 9000),
    ));
    let w = f.run(&["off", "audit"], 2);
    assert_eq!(w.status, WorkloadStatus::Ok, "{:?}", w.reason);
    for run in &w.runs {
        if run.arm == 0 {
            assert_eq!(run.cost, None, "an arm without a daemon has no cost");
            assert!(run.losses.is_empty());
            continue;
        }
        let want: BTreeMap<String, u64> = [("drops.exec".to_owned(), 4)].into();
        assert_eq!(run.losses, want);
        assert!(run.flags.is_empty());
        let cost = run.cost.as_ref().unwrap();
        assert_eq!(cost.store_bytes_added, 1000);
        assert_eq!(cost.cpu_ticks["trueroot-store"], 7);
        assert_eq!(cost.cpu_ticks["trueroot"], 0);
        assert_eq!(cost.ecs_bytes_added, 1024);
        assert_eq!(cost.ecs_chunks_deleted, 0);
        assert_eq!(cost.vm_hwm_kb, 30_000);
        assert!(cost.clk_tck > 0);
    }
    let derived = w.derived.unwrap();
    assert_eq!(derived.comparisons.len(), 1);
    assert!(derived.comparisons[0].lossy);
}

#[test]
fn pid_change_between_snapshots_is_invalid() {
    let mut f = fakes();
    f.driver.snapshots = Some((
        snapshot(status(100, 5, 4096), 20, 8000),
        snapshot(status(101, 0, 0), 1, 8000),
    ));
    let w = f.run(&["off", "audit"], 1);
    assert_eq!(w.runs[1].invalid, ["pid_changed"]);
    assert_eq!(w.runs[1].value, None);
    assert_eq!(w.status, WorkloadStatus::Invalid);
}

#[test]
fn daemon_arm_without_snapshots_is_invalid() {
    // A daemon run nobody watched has no loss accounting: it must not pass
    // as a clean measurement.
    let mut f = fakes();
    f.driver.snapshots = None;
    let w = f.run(&["off", "audit"], 1);
    assert_eq!(w.runs[0].invalid, Vec::<String>::new());
    assert_eq!(w.runs[1].invalid, ["snapshot_missing"]);
    assert_eq!(w.status, WorkloadStatus::Invalid);
}

#[test]
fn baseline_must_be_a_daemonless_arm() {
    let mut f = fakes();
    let w = f.run(&["audit", "off"], 2);
    assert_eq!(w.status, WorkloadStatus::Invalid);
    assert!(
        w.reason.as_deref().unwrap().contains("baseline"),
        "{:?}",
        w.reason
    );
    assert!(w.runs.is_empty());
    assert!(f.log.borrow().is_empty(), "{:?}", f.log.borrow());
}

#[test]
fn aa_arms_are_allowed() {
    let mut f = fakes();
    f.workload.runs = [10.0, 10.2, 10.1, 9.9].map(Ok).into();
    let w = f.run(&["off", "off"], 2);
    assert_eq!(w.status, WorkloadStatus::Ok, "{:?}", w.reason);
    assert_eq!(w.derived.unwrap().comparisons.len(), 1);
}
