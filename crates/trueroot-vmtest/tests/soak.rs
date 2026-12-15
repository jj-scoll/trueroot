//! `soak sample` and `soak report` for K-STORE-1 (W7 Task 6).

use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use trueroot::config::Config;
use trueroot_vmtest::soak::{report, sample};

const DAY: u64 = 86_400;
/// Midnight UTC of an arbitrary day (epoch day 20 000, 2024-10-04).
const T0: u64 = 20_000 * DAY;

/// One sample as `soak sample` writes it, with `clk_tck` 100.
fn s(t: u64, pid: Option<u32>, store_ticks: u64, proc_ticks: u64, days: Value) -> Value {
    json!({
        "soak_schema": 1,
        "t_unix_s": t,
        "pid": pid,
        "clk_tck": 100,
        "proc_ticks": proc_ticks,
        "threads": {"trueroot-store": store_ticks, "trueroot": proc_ticks - store_ticks},
        "store_days": days,
        "losses": {"drops.exec": 0},
        "flags": [],
        "errors": [],
    })
}

/// Once a minute from `from` to `to` inclusive, one daemon, every day file
/// at `mb` megabytes from its first sample on.
fn minutes(from: u64, to: u64, mb: u64) -> Vec<Value> {
    (from..=to)
        .step_by(60)
        .enumerate()
        .map(|(i, t)| {
            let day = jiff::Timestamp::from_second(t as i64).unwrap().to_string()[..10].to_owned();
            let i = i as u64;
            s(t, Some(7), i * 6, i * 12, json!({ day: mb * 1_000_000 }))
        })
        .collect()
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap()
}

#[test]
fn incomplete_soak_says_so_first() {
    let text = report(&minutes(T0, T0 + 3 * DAY, 20));
    assert_eq!(first_line(&text), "K-STORE-1: 3 of 14 complete days");
    assert!(!text.contains("verdict"), "{text}");
}

#[test]
fn complete_and_incomplete_days() {
    // Starts at noon: that day is not complete, the next one is, and the
    // one sampling stops in is not.
    let text = report(&minutes(T0 + DAY / 2, T0 + 2 * DAY + 600, 20));
    assert_eq!(first_line(&text), "K-STORE-1: 1 of 14 complete days");
    assert!(text.contains("  2024-10-05  20.0\n"), "{text}");
    assert!(!text.contains("  2024-10-04  "), "{text}");
    assert!(!text.contains("  2024-10-06  "), "{text}");
}

#[test]
fn mb_per_day_uses_the_largest_size_seen() {
    let mut samples = minutes(T0, T0 + DAY, 20);
    samples[100]["store_days"]["2024-10-04"] = json!(45_500_000);
    let text = report(&samples);
    assert!(text.contains("  2024-10-04  45.5\n"), "{text}");
}

#[test]
fn writer_share_per_window() {
    let days = json!({});
    let samples = [
        s(T0, Some(7), 100, 1000, days.clone()),
        s(T0 + 60, Some(7), 130, 1090, days),
    ];
    let text = report(&samples);
    assert!(
        text.contains(
            "writer (trueroot-store), % of one core: p50 0.50  p95 0.50  max 0.50  (1 windows)"
        ),
        "{text}"
    );
    assert!(
        text.contains("daemon, % of one core: p50 1.50  p95 1.50  max 1.50  (1 windows)"),
        "{text}"
    );
}

#[test]
fn p95_is_nearest_rank() {
    // 20 windows with writer shares 1..=20 %: +60 ticks per percent.
    let mut ticks = 0;
    let mut samples = vec![s(T0, Some(7), 0, 0, json!({}))];
    for i in 1..=20u64 {
        ticks += i * 60;
        samples.push(s(T0 + i * 60, Some(7), ticks, ticks, json!({})));
    }
    let text = report(&samples);
    assert!(
        text.contains(
            "writer (trueroot-store), % of one core: p50 10.00  p95 19.00  max 20.00  (20 windows)"
        ),
        "{text}"
    );
}

#[test]
fn pid_change_is_a_gap_not_a_window() {
    let days = json!({});
    let samples = [
        s(T0, Some(7), 100, 1000, days.clone()),
        s(T0 + 60, Some(7), 130, 1090, days.clone()),
        // A restarted daemon: its counters start again.
        s(T0 + 120, Some(8), 6000, 6000, days.clone()),
        s(T0 + 180, Some(8), 6030, 6090, days),
    ];
    let text = report(&samples);
    assert!(
        text.contains("p50 0.50  p95 0.50  max 0.50  (2 windows)"),
        "{text}"
    );
    assert!(text.contains("gaps: 1\n"), "{text}");
    assert!(
        text.contains("  2024-10-04T00:01:00Z .. 2024-10-04T00:02:00Z  pid changed\n"),
        "{text}"
    );
}

#[test]
fn missing_hour_is_a_gap() {
    let days = json!({});
    let samples = [
        s(T0, Some(7), 100, 1000, days.clone()),
        s(T0 + 3600, Some(7), 130, 1090, days),
    ];
    let text = report(&samples);
    assert!(text.contains("(0 windows)"), "{text}");
    assert!(text.contains("gaps: 1\n"), "{text}");
    assert!(
        text.contains("  2024-10-04T00:00:00Z .. 2024-10-04T01:00:00Z  missing samples\n"),
        "{text}"
    );
}

#[test]
fn fourteen_days_gives_a_verdict() {
    let text = report(&minutes(T0, T0 + 14 * DAY, 120));
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("K-STORE-1: 14 of 14 complete days"));
    let verdict = lines.next().unwrap();
    assert!(verdict.starts_with("verdict: "), "{text}");
    assert!(verdict.contains("store limit exceeded"), "{verdict}");
    assert!(verdict.contains("120.0 MB/day"), "{verdict}");
    // 6 ticks a minute at 100 ticks/s is 0.1 % of a core.
    assert!(verdict.contains("writer limit held"), "{verdict}");

    let text = report(&minutes(T0, T0 + 14 * DAY, 80));
    let verdict = text.lines().nth(1).unwrap();
    assert!(verdict.contains("store limit held"), "{verdict}");
}

#[test]
fn one_day_over_the_limit_exceeds_it() {
    // Thirteen days at 90 MB and one at 200: the mean (97.9) is under the
    // limit, the worst day is not, and the worst day governs.
    let mut samples = minutes(T0, T0 + 14 * DAY, 90);
    for sample in &mut samples[3 * 1440..4 * 1440] {
        sample["store_days"] = json!({"2024-10-07": 200_000_000u64});
    }
    let text = report(&samples);
    let verdict = text.lines().nth(1).unwrap();
    assert!(verdict.contains("store limit exceeded"), "{verdict}");
    assert!(verdict.contains("max 200.0 MB/day"), "{verdict}");
    assert!(verdict.contains("mean 97.9 MB/day"), "{verdict}");
}

#[test]
fn a_day_without_a_store_file_is_not_counted() {
    // Sampled all day but no day file: not a 0 MB day, and not a complete one.
    let mut samples = minutes(T0, T0 + 14 * DAY, 90);
    for sample in &mut samples[3 * 1440..4 * 1440] {
        sample["store_days"] = json!({});
    }
    let text = report(&samples);
    assert_eq!(first_line(&text), "K-STORE-1: 13 of 14 complete days");
    assert!(!text.contains("verdict"), "{text}");
    assert!(
        text.contains("  2024-10-07  no store file, not counted\n"),
        "{text}"
    );
}

#[test]
fn windows_and_days_with_losses_are_listed() {
    let mut samples = minutes(T0, T0 + 600, 20);
    samples[5]["losses"]["drops.exec"] = json!(40);
    for sample in &mut samples[6..] {
        sample["losses"]["drops.exec"] = json!(40);
    }
    samples[8]["flags"] = json!(["store.degraded"]);
    let text = report(&samples);
    assert!(
        text.contains("losses: 2 windows, on 2024-10-04\n"),
        "{text}"
    );
    assert!(text.contains("  drops.exec +40\n"), "{text}");
    assert!(text.contains("  store.degraded in 1 samples\n"), "{text}");
    assert!(report(&minutes(T0, T0 + 600, 20)).contains("losses: none\n"));
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn config(root: &Path) -> Config {
    Config {
        run_dir: root.join("run"),
        state_dir: root.join("state"),
        ..Config::default()
    }
}

#[test]
fn sample_without_a_daemon_has_null_pid() {
    let dir = tempfile::tempdir().unwrap();
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(&proc_root).unwrap();
    let v = sample(&config(dir.path()), &proc_root, T0);
    assert_eq!(v["soak_schema"], 1);
    assert_eq!(v["t_unix_s"], T0);
    assert!(v["pid"].is_null(), "{v}");
    assert!(!v["errors"].as_array().unwrap().is_empty(), "{v}");
    assert!(v["threads"].as_object().unwrap().is_empty());
}

#[test]
fn sample_reads_status_proc_and_store() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    write(
        &cfg.run_dir.join("status.json"),
        r#"{"pid":7,"tier":"T2","drops":{"exec":3},"store":{"open":true,"degraded":true}}"#,
    );
    let stat = |tid: u32, name: &str, ticks: u64| {
        format!("{tid} ({name}) S 1 1 1 0 -1 0 0 0 0 0 {ticks} 0 0 0 20 0 1 0 0 0 0\n")
    };
    let proc_root = dir.path().join("proc");
    write(&proc_root.join("7/task/7/stat"), &stat(7, "trueroot", 5));
    write(
        &proc_root.join("7/task/8/stat"),
        &stat(8, "trueroot-store", 9),
    );
    write(&cfg.store_dir().join("events-2024-10-04.db"), "0123456789");

    let v = sample(&cfg, &proc_root, T0);
    assert_eq!(v["pid"], 7, "{v}");
    assert_eq!(v["proc_ticks"], 14);
    assert_eq!(v["threads"]["trueroot-store"], 9);
    assert_eq!(v["store_days"]["2024-10-04"], 10);
    assert_eq!(v["losses"]["drops.exec"], 3);
    assert_eq!(v["losses"]["pipeline.queue_drops"], 0);
    assert_eq!(v["flags"], json!(["store.degraded"]));
    assert_eq!(v["errors"], json!([]));

    // A status file left by a daemon that is gone: the pid is not reported.
    fs::remove_dir_all(proc_root.join("7")).unwrap();
    let v = sample(&cfg, &proc_root, T0);
    assert!(v["pid"].is_null(), "{v}");
    assert!(!v["errors"].as_array().unwrap().is_empty());
}
