//! The result file (`bench_schema: 1`) and its summary (W7 Task 7).

use std::collections::BTreeMap;

use serde_json::json;
use trueroot_vmtest::bench::result::{
    ArmDef, BENCH_SCHEMA, Cost, Kind, Metric, ResultFile, Run, WorkloadResult, WorkloadStatus,
    derive, failed, validate,
};
use trueroot_vmtest::bench::stats::{Direction, Verdict};
use trueroot_vmtest::bench::summary::render;

const STORE_PROXY: &str = "VM, under benchmark load; not the K-STORE-1 verdict";

fn arm(name: &str) -> ArmDef {
    ArmDef {
        name: name.into(),
        daemon: name != "off",
        config: String::new(),
        policy: None,
        udpout: false,
    }
}

fn run(index: usize, arm: usize, value: f64) -> Run {
    Run {
        index,
        arm,
        value: Some(value),
        extra: BTreeMap::new(),
        invalid: Vec::new(),
        flags: Vec::new(),
        losses: BTreeMap::new(),
        cost: None,
    }
}

/// Runs in alternating order from per-arm values: `off[0], on[0], off[1], …`.
fn interleave(off: &[f64], on: &[f64]) -> Vec<Run> {
    off.iter()
        .zip(on)
        .flat_map(|(a, b)| [(0, *a), (1, *b)])
        .enumerate()
        .map(|(i, (arm, v))| run(i, arm, v))
        .collect()
}

fn workload(name: &str, kind: Kind, direction: Direction, runs: Vec<Run>) -> WorkloadResult {
    let (metric, unit) = match direction {
        Direction::LowerIsBetter => ("wall", "s"),
        Direction::HigherIsBetter => ("throughput", "tps"),
    };
    let mut w = WorkloadResult {
        name: name.into(),
        kind,
        metric: Metric {
            name: metric.into(),
            unit: unit.into(),
            direction,
        },
        status: WorkloadStatus::Ok,
        reason: None,
        runs,
        derived: None,
    };
    derive(&mut w);
    w
}

fn timed(name: &str, off: &[f64], on: &[f64]) -> WorkloadResult {
    workload(
        name,
        Kind::P7,
        Direction::LowerIsBetter,
        interleave(off, on),
    )
}

fn file(arms: &[&str], workloads: Vec<WorkloadResult>) -> ResultFile {
    ResultFile {
        bench_schema: BENCH_SCHEMA,
        commit: "0123abcd".into(),
        dirty: false,
        leg: "fedora".into(),
        kernel: "6.17.1".into(),
        tier: Some("T2".into()),
        cpus: 4,
        mem_kb: 4_000_000,
        tools: [("cc".to_owned(), "gcc 15".to_owned())].into(),
        arms: arms.iter().map(|a| arm(a)).collect(),
        workloads,
    }
}

fn cost() -> Cost {
    Cost {
        wall_s: 10.0,
        clk_tck: 100,
        cpu_ticks: [
            ("trueroot-store".to_owned(), 5),
            ("trueroot".to_owned(), 20),
        ]
        .into(),
        vm_hwm_kb: 30_000,
        store_bytes_added: 20_000,
        ecs_bytes_added: 4096,
        ecs_chunks_deleted: 0,
    }
}

#[test]
fn result_round_trips() {
    let mut w = timed(
        "kernel_build",
        &[96.0, 100.0, 104.0],
        &[125.0, 125.0, 125.0],
    );
    w.runs[1].cost = Some(cost());
    w.runs[1].losses.insert("drops.exec".into(), 4);
    w.runs[1].extra.insert("us_per_exec".into(), 12.5);
    let r = file(&["off", "audit"], vec![w]);
    let derived = r.workloads[0].derived.as_ref().unwrap();
    assert_eq!(derived.per_arm[0].median, 100.0);
    assert_eq!(derived.comparisons.len(), 1);
    assert_eq!(derived.comparisons[0].overhead, 0.25);

    let text = serde_json::to_string_pretty(&r).unwrap();
    let back: ResultFile = serde_json::from_str(&text).unwrap();
    assert_eq!(back, r);
    assert_eq!(validate(&serde_json::from_str(&text).unwrap()), Ok(()));
}

#[test]
fn validate_names_the_missing_field() {
    let r = file(
        &["off", "audit"],
        vec![timed("kernel_build", &[100.0], &[101.0])],
    );
    let good = serde_json::to_value(&r).unwrap();
    assert_eq!(validate(&good), Ok(()));

    let mut v = good.clone();
    v.as_object_mut().unwrap().remove("commit");
    let errors = validate(&v).unwrap_err();
    assert!(
        errors.iter().any(|e| e.starts_with("commit:")),
        "{errors:?}"
    );

    let mut v = good.clone();
    v["workloads"][0].as_object_mut().unwrap().remove("runs");
    let errors = validate(&v).unwrap_err();
    assert!(
        errors.iter().any(|e| e.starts_with("workloads[0].runs:")),
        "{errors:?}"
    );

    let mut v = good.clone();
    v["workloads"][0]["runs"][1]["losses"] = json!("none");
    let errors = validate(&v).unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("workloads[0].runs[1].losses:")),
        "{errors:?}"
    );

    let mut v = good;
    v["bench_schema"] = json!(2);
    let errors = validate(&v).unwrap_err();
    assert!(
        errors.iter().any(|e| e.starts_with("bench_schema:")),
        "{errors:?}"
    );
}

#[test]
fn within_noise_never_prints_as_overhead() {
    let w = timed(
        "kernel_build",
        &[100.0, 98.0, 103.0],
        &[102.0, 101.0, 103.0],
    );
    let c = &w.derived.as_ref().unwrap().comparisons[0];
    assert_eq!(c.verdict, Verdict::WithinNoise);
    let text = render(&file(&["off", "audit"], vec![w]), false);
    assert!(
        text.lines()
            .any(|l| l == "kernel_build  +2.0 %  (noise 5.0 %)  within noise"),
        "{text}"
    );
    assert!(!text.contains("  overhead"), "{text}");
}

#[test]
fn overhead_row() {
    let w = timed(
        "kernel_build",
        &[100.0, 99.0, 101.0],
        &[110.0, 111.0, 109.0],
    );
    let text = render(&file(&["off", "audit"], vec![w]), false);
    assert!(
        text.lines()
            .any(|l| l == "kernel_build  +10.0 %  (noise 2.0 %)  overhead"),
        "{text}"
    );
    assert!(!text.contains("within noise"), "{text}");
}

#[test]
fn throughput_row_uses_one_minus_ratio() {
    let w = workload(
        "pgbench",
        Kind::P7,
        Direction::HigherIsBetter,
        interleave(&[1000.0, 1000.0, 1000.0], &[950.0, 950.0, 950.0]),
    );
    let text = render(&file(&["off", "audit"], vec![w]), false);
    assert!(
        text.lines()
            .any(|l| l == "pgbench  +5.0 %  (noise 0.0 %)  overhead"),
        "{text}"
    );
}

#[test]
fn lossy_rows_name_their_largest_counters() {
    let mut runs = interleave(&[100.0, 99.0, 101.0], &[110.0, 111.0, 109.0]);
    runs[1].losses.insert("pipeline.queue_drops".into(), 3);
    runs[1].losses.insert("drops.exec".into(), 15);
    runs[3].losses.insert("drops.exec".into(), 25);
    let w = workload("kernel_build", Kind::P7, Direction::LowerIsBetter, runs);
    assert!(w.derived.as_ref().unwrap().comparisons[0].lossy);
    assert_eq!(w.status, WorkloadStatus::Ok, "lossy is not invalid");
    let r = file(&["off", "audit"], vec![w]);
    assert!(!failed(&r), "a lossy workload does not fail the command");
    let text = render(&r, false);
    let row = text
        .find("kernel_build  +10.0 %  (noise 2.0 %)  overhead  lossy\n")
        .unwrap_or_else(|| panic!("no lossy row in:\n{text}"));
    let exec = text.find("drops.exec 40").expect("drops.exec 40");
    let queue = text
        .find("pipeline.queue_drops 3")
        .expect("pipeline.queue_drops 3");
    assert!(exec < queue, "largest counter first:\n{text}");
    assert!(queue < row, "the lossy list is above the table:\n{text}");

    // A degraded flag alone is lossy too.
    let mut runs = interleave(&[100.0, 99.0, 101.0], &[110.0, 111.0, 109.0]);
    runs[5].flags.push("store.degraded".into());
    let w = workload("cargo_build", Kind::P7, Direction::LowerIsBetter, runs);
    let text = render(&file(&["off", "audit"], vec![w]), false);
    assert!(text.contains("overhead  lossy\n"), "{text}");
    assert!(text.contains("store.degraded"), "{text}");
}

#[test]
fn skipped_or_invalid_fails_the_exit_code() {
    let ok = timed(
        "kernel_build",
        &[100.0, 99.0, 101.0],
        &[110.0, 111.0, 109.0],
    );
    assert!(!failed(&file(&["off", "audit"], vec![ok.clone()])));
    assert!(failed(&file(&["off", "audit"], vec![])), "nothing ran");

    let skipped = WorkloadResult {
        name: "pgbench".into(),
        status: WorkloadStatus::Skipped,
        reason: Some("no postgresql-server package".into()),
        runs: Vec::new(),
        derived: None,
        ..ok.clone()
    };
    let r = file(&["off", "audit"], vec![ok.clone(), skipped]);
    assert!(failed(&r));
    let text = render(&r, false);
    assert!(
        text.contains("pgbench: no postgresql-server package"),
        "{text}"
    );

    let mut runs = interleave(&[100.0, 99.0, 101.0], &[150.0, 151.0, 149.0]);
    runs[2].value = None;
    runs[2].invalid.push("off_arm_programs:3".into());
    let invalid = workload("npm_ci", Kind::P7, Direction::LowerIsBetter, runs);
    assert_eq!(invalid.status, WorkloadStatus::Invalid);
    assert_eq!(invalid.derived, None);
    let r = file(&["off", "audit"], vec![ok, invalid]);
    assert!(failed(&r));
    let text = render(&r, false);
    assert!(text.contains("off_arm_programs:3"), "{text}");
    for line in text.lines().filter(|l| l.starts_with("npm_ci")) {
        assert!(
            !line.contains('%'),
            "an invalid workload has no overhead: {line}"
        );
    }
    assert!(text.lines().any(|l| l == "npm_ci  invalid"), "{text}");
}

#[test]
fn unusable_values_are_invalid_not_within_noise() {
    // A zero baseline would make the overhead not-a-number, which must
    // never be printed as "within noise".
    let w = timed("kernel_build", &[0.0, 0.0], &[1.0, 1.0]);
    assert_eq!(w.status, WorkloadStatus::Invalid);
    assert_eq!(w.derived, None);
    // An arm slot with no runs has nothing to compare.
    let w = workload(
        "kernel_build",
        Kind::P7,
        Direction::LowerIsBetter,
        vec![run(0, 1, 5.0)],
    );
    assert_eq!(w.status, WorkloadStatus::Invalid);
}

#[test]
fn calibration_is_never_in_the_p7_table() {
    let p7 = timed(
        "kernel_build",
        &[100.0, 99.0, 101.0],
        &[110.0, 111.0, 109.0],
    );
    let storm = workload(
        "exec_storm",
        Kind::Calibration,
        Direction::LowerIsBetter,
        interleave(&[10.0, 10.0, 10.0], &[12.0, 12.0, 12.0]),
    );
    let text = render(&file(&["off", "audit"], vec![storm, p7]), false);
    let p7_at = text.find("P7 workloads").expect("P7 heading");
    let cal_at = text
        .find("calibration workloads (beyond the P7 list)")
        .expect("calibration heading");
    assert!(p7_at < cal_at, "{text}");
    let (p7_table, cal_table) = (&text[p7_at..cal_at], &text[cal_at..]);
    assert!(p7_table.contains("kernel_build  +10.0 %"), "{text}");
    assert!(!p7_table.contains("exec_storm"), "{text}");
    assert!(cal_table.contains("exec_storm  +20.0 %"), "{text}");
    assert!(!cal_table.contains("kernel_build  +"), "{text}");
}

#[test]
fn store_proxy_table_is_labelled() {
    let plain = timed(
        "kernel_build",
        &[100.0, 99.0, 101.0],
        &[110.0, 111.0, 109.0],
    );
    let text = render(&file(&["off", "audit"], vec![plain.clone()]), false);
    assert!(!text.contains(STORE_PROXY), "{text}");

    let mut w = plain;
    w.runs[1].cost = Some(cost());
    w.runs[3].cost = Some(cost());
    for markdown in [false, true] {
        let text = render(&file(&["off", "audit"], vec![w.clone()]), markdown);
        let at = text.find(STORE_PROXY).unwrap_or_else(|| panic!("{text}"));
        // 40 000 bytes over 20 s; 10 ticks at 100 ticks/s over 20 s.
        assert!(text[at..].contains("2000 B/s"), "{text}");
        assert!(text[at..].contains("0.50 % of a core"), "{text}");
    }
}

#[test]
fn aa_run_is_reported_not_failed() {
    let biased = workload(
        "exec_storm",
        Kind::Calibration,
        Direction::LowerIsBetter,
        interleave(&[10.0, 10.1, 9.9], &[12.0, 12.1, 11.9]),
    );
    let r = file(&["off", "off"], vec![biased]);
    assert!(!failed(&r));
    let text = render(&r, false);
    assert!(
        text.contains("A/A outside noise: ordering or cache bias suspected"),
        "{text}"
    );

    let quiet = workload(
        "exec_storm",
        Kind::Calibration,
        Direction::LowerIsBetter,
        interleave(&[10.0, 10.4, 9.6], &[10.1, 10.2, 9.9]),
    );
    let text = render(&file(&["off", "off"], vec![quiet.clone()]), false);
    assert!(text.contains("A/A inside noise"), "{text}");
    assert!(!text.contains("bias suspected"), "{text}");
    // Not an A/A run: no A/A line.
    let text = render(&file(&["off", "audit"], vec![quiet]), false);
    assert!(!text.contains("A/A"), "{text}");
}

#[test]
fn header_and_markdown_form() {
    let w = timed(
        "kernel_build",
        &[100.0, 99.0, 101.0],
        &[110.0, 111.0, 109.0],
    );
    let mut r = file(&["off", "audit"], vec![w]);
    r.dirty = true;
    let text = render(&r, false);
    let header = text.lines().next().unwrap();
    for want in [
        "0123abcd",
        "dirty",
        "fedora",
        "6.17.1",
        "T2",
        "4 CPUs",
        "4000000 kB",
    ] {
        assert!(header.contains(want), "no {want:?} in {header:?}");
    }
    let md = render(&r, true);
    assert!(
        md.contains("| kernel_build | +10.0 % | (noise 2.0 %) | overhead |"),
        "{md}"
    );
}
