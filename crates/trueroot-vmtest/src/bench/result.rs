//! The result file: `bench_schema: 1`, one file per leg.
//!
//! Independent of `trueroot-events`' `SCHEMA_VERSION`. The summary is
//! rendered from this file and nothing else.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::stats::{self, Direction, Spread, Verdict};

pub const BENCH_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResultFile {
    pub bench_schema: u32,
    pub commit: String,
    pub dirty: bool,
    pub leg: String,
    /// The guest's kernel release.
    pub kernel: String,
    /// The tier the daemon arms ran at; `None` when no arm has a daemon.
    pub tier: Option<String>,
    pub cpus: u32,
    pub mem_kb: u64,
    /// Tool name to version, as each workload's `prepare` reported them.
    pub tools: BTreeMap<String, String>,
    pub arms: Vec<ArmDef>,
    pub workloads: Vec<WorkloadResult>,
}

/// An arm: whether the daemon runs at all, its config and its policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmDef {
    pub name: String,
    pub daemon: bool,
    /// Config file text; empty is the shipped defaults.
    pub config: String,
    /// Policy file text; `None` is the shipped policy.
    pub policy: Option<String>,
    /// K-NET-3: the harness attaches the prototype egress program
    /// `trueroot_udpout` to the root cgroup for this arm
    /// (`docs/spikes/k-net-3.md`). Absent in older files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub udpout: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkloadResult {
    pub name: String,
    pub kind: Kind,
    pub metric: Metric,
    pub status: WorkloadStatus,
    /// Why the workload was skipped or is invalid.
    pub reason: Option<String>,
    /// In the order they ran.
    pub runs: Vec<Run>,
    pub derived: Option<Derived>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    P7,
    /// Beyond the P7 list; never in the P7 table.
    Calibration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadStatus {
    Ok,
    Skipped,
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metric {
    pub name: String,
    pub unit: String,
    pub direction: Direction,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub index: usize,
    /// The arm slot (an index into `ResultFile::arms`).
    pub arm: usize,
    /// `None` when the run is invalid.
    pub value: Option<f64>,
    pub extra: BTreeMap<String, f64>,
    /// Why the run is not what it claims; empty for a valid run.
    pub invalid: Vec<String>,
    /// Loss flags in their bad state after the timed region.
    pub flags: Vec<String>,
    /// Loss counters that rose during the timed region.
    pub losses: BTreeMap<String, u64>,
    /// `None` for an arm without a daemon.
    pub cost: Option<Cost>,
}

/// What the daemon spent during one timed region.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cost {
    /// The workload's own run time. The counters below span the two
    /// snapshots, which also cover the heartbeat wait after the run.
    pub wall_s: f64,
    pub clk_tck: u64,
    /// CPU ticks (user + system) by thread name.
    pub cpu_ticks: BTreeMap<String, u64>,
    pub vm_hwm_kb: u64,
    pub store_bytes_added: u64,
    /// Negative when the sweep deleted more than the run wrote.
    pub ecs_bytes_added: i64,
    pub ecs_chunks_deleted: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Derived {
    /// By arm slot.
    pub per_arm: Vec<Spread>,
    /// Every slot after the first, against the first.
    pub comparisons: Vec<Comparison>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    pub arm: usize,
    pub overhead: f64,
    pub noise_floor: f64,
    pub verdict: Verdict,
    /// A loss counter rose, or a loss flag was set, in one of this arm's runs.
    pub lossy: bool,
}

/// Fills `derived` from the runs. A workload with an invalid run, a run
/// without a usable value (a number above zero), or an arm slot without
/// runs gets `status: Invalid` and no `derived`.
pub fn derive(w: &mut WorkloadResult) {
    w.derived = None;
    if w.status != WorkloadStatus::Ok {
        return;
    }
    let mut reasons: Vec<String> = Vec::new();
    for r in &w.runs {
        reasons.extend(
            r.invalid
                .iter()
                .map(|why| format!("run {}: {why}", r.index)),
        );
        if r.invalid.is_empty() && !r.value.is_some_and(|v| v.is_finite() && v > 0.0) {
            reasons.push(format!("run {}: no usable value", r.index));
        }
    }
    let arms = w.runs.iter().map(|r| r.arm + 1).max().unwrap_or(0);
    if arms == 0 {
        reasons.push("no runs".into());
    }
    let mut per_arm = Vec::new();
    for slot in 0..arms {
        let values: Vec<f64> = w
            .runs
            .iter()
            .filter(|r| r.arm == slot)
            .filter_map(|r| r.value)
            .collect();
        match stats::spread(&values) {
            Some(s) => per_arm.push(s),
            None => reasons.push(format!("arm slot {slot} has no runs")),
        }
    }
    if !reasons.is_empty() {
        w.status = WorkloadStatus::Invalid;
        w.reason.get_or_insert(reasons.join("; "));
        return;
    }
    let comparisons = (1..arms)
        .map(|arm| {
            let overhead = stats::overhead(&per_arm[0], &per_arm[arm], w.metric.direction);
            let noise_floor = stats::noise_floor(&per_arm[0]);
            Comparison {
                arm,
                overhead,
                noise_floor,
                verdict: stats::verdict(overhead, noise_floor),
                lossy: w
                    .runs
                    .iter()
                    .any(|r| r.arm == arm && (!r.losses.is_empty() || !r.flags.is_empty())),
            }
        })
        .collect();
    w.derived = Some(Derived {
        per_arm,
        comparisons,
    });
}

/// Any workload skipped or invalid, or nothing run at all.
pub fn failed(r: &ResultFile) -> bool {
    r.workloads.is_empty() || r.workloads.iter().any(|w| w.status != WorkloadStatus::Ok)
}

#[derive(Clone, Copy)]
enum Ty {
    Str,
    Bool,
    Uint,
    Num,
    Obj,
    Arr,
}

/// The field `key` of `obj` when it has type `ty`; otherwise records why not
/// under the field's path. `null` passes (as `None`) only when `nullable`.
fn field<'a>(
    errors: &mut Vec<String>,
    obj: &'a Value,
    at: &str,
    key: &str,
    ty: Ty,
    nullable: bool,
) -> Option<&'a Value> {
    let path = if at.is_empty() {
        key.to_owned()
    } else {
        format!("{at}.{key}")
    };
    let Some(v) = obj.get(key) else {
        errors.push(format!("{path}: missing"));
        return None;
    };
    if nullable && v.is_null() {
        return None;
    }
    let (ok, want) = match ty {
        Ty::Str => (v.is_string(), "a string"),
        Ty::Bool => (v.is_boolean(), "a boolean"),
        Ty::Uint => (v.is_u64(), "an unsigned integer"),
        Ty::Num => (v.is_number(), "a number"),
        Ty::Obj => (v.is_object(), "an object"),
        Ty::Arr => (v.is_array(), "an array"),
    };
    if !ok {
        errors.push(format!("{path}: expected {want}"));
        return None;
    }
    Some(v)
}

fn items(v: Option<&Value>) -> impl Iterator<Item = (usize, &Value)> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
}

/// Every required field present and of the right type, and
/// `bench_schema == 1`. Each error starts with the path of its field.
pub fn validate(v: &Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let e = &mut errors;
    if let Some(schema) = field(e, v, "", "bench_schema", Ty::Uint, false)
        && schema.as_u64() != Some(u64::from(BENCH_SCHEMA))
    {
        e.push(format!(
            "bench_schema: expected {BENCH_SCHEMA}, found {schema}"
        ));
    }
    for (key, ty, nullable) in [
        ("commit", Ty::Str, false),
        ("dirty", Ty::Bool, false),
        ("leg", Ty::Str, false),
        ("kernel", Ty::Str, false),
        ("tier", Ty::Str, true),
        ("cpus", Ty::Uint, false),
        ("mem_kb", Ty::Uint, false),
        ("tools", Ty::Obj, false),
    ] {
        field(e, v, "", key, ty, nullable);
    }
    for (i, arm) in items(field(e, v, "", "arms", Ty::Arr, false)) {
        let at = format!("arms[{i}]");
        field(e, arm, &at, "name", Ty::Str, false);
        field(e, arm, &at, "daemon", Ty::Bool, false);
        field(e, arm, &at, "config", Ty::Str, false);
        field(e, arm, &at, "policy", Ty::Str, true);
    }
    for (i, w) in items(field(e, v, "", "workloads", Ty::Arr, false)) {
        let at = format!("workloads[{i}]");
        field(e, w, &at, "name", Ty::Str, false);
        field(e, w, &at, "kind", Ty::Str, false);
        field(e, w, &at, "status", Ty::Str, false);
        field(e, w, &at, "reason", Ty::Str, true);
        if let Some(m) = field(e, w, &at, "metric", Ty::Obj, false) {
            let at = format!("{at}.metric");
            field(e, m, &at, "name", Ty::Str, false);
            field(e, m, &at, "unit", Ty::Str, false);
            field(e, m, &at, "direction", Ty::Str, false);
        }
        for (j, run) in items(field(e, w, &at, "runs", Ty::Arr, false)) {
            let at = format!("{at}.runs[{j}]");
            field(e, run, &at, "index", Ty::Uint, false);
            field(e, run, &at, "arm", Ty::Uint, false);
            field(e, run, &at, "value", Ty::Num, true);
            field(e, run, &at, "extra", Ty::Obj, false);
            field(e, run, &at, "invalid", Ty::Arr, false);
            field(e, run, &at, "flags", Ty::Arr, false);
            field(e, run, &at, "losses", Ty::Obj, false);
            if let Some(c) = field(e, run, &at, "cost", Ty::Obj, true) {
                let at = format!("{at}.cost");
                field(e, c, &at, "wall_s", Ty::Num, false);
                field(e, c, &at, "clk_tck", Ty::Uint, false);
                field(e, c, &at, "cpu_ticks", Ty::Obj, false);
                field(e, c, &at, "vm_hwm_kb", Ty::Uint, false);
                field(e, c, &at, "store_bytes_added", Ty::Uint, false);
                field(e, c, &at, "ecs_bytes_added", Ty::Num, false);
                field(e, c, &at, "ecs_chunks_deleted", Ty::Uint, false);
            }
        }
        if let Some(d) = field(e, w, &at, "derived", Ty::Obj, true) {
            let at = format!("{at}.derived");
            field(e, d, &at, "per_arm", Ty::Arr, false);
            field(e, d, &at, "comparisons", Ty::Arr, false);
        }
    }
    // Whatever the walk above does not look at (enum spellings, the inside
    // of `derived`) is held to the types themselves.
    if errors.is_empty()
        && let Err(err) = serde_json::from_value::<ResultFile>(v.clone())
    {
        errors.push(format!("result file: {err}"));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
