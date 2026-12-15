//! `/proc` and store sampling (W7 Task 5).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use trueroot_vmtest::bench::procfs::{
    clk_tck, parse_task_stat, parse_vm_hwm_kb, store_day_bytes, threads_cpu,
};

/// A `/proc/<pid>/task/<tid>/stat` line with the given name, utime and stime.
fn stat_line(tid: u32, name: &str, utime: u64, stime: u64) -> String {
    format!(
        "{tid} ({name}) S 1 {tid} {tid} 0 -1 4194560 120 0 0 0 {utime} {stime} 0 0 20 0 3 0 100 1000000 200 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 2 0 0 0 0 0\n"
    )
}

fn task(root: &Path, pid: u32, tid: u32, name: &str, utime: u64, stime: u64) {
    let dir = root.join(format!("{pid}/task/{tid}"));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("stat"), stat_line(tid, name, utime, stime)).unwrap();
}

#[test]
fn stat_name_with_spaces_and_parens() {
    assert_eq!(
        parse_task_stat(&stat_line(42, "a (b) c)", 7, 5)),
        Some(("a (b) c)".to_owned(), 12))
    );
}

#[test]
fn stat_rejects_short_lines() {
    assert_eq!(
        parse_task_stat("42 (trueroot) S 1 42 42 0 -1 4194560"),
        None
    );
    assert_eq!(parse_task_stat("42 trueroot S 1"), None);
    assert_eq!(parse_task_stat(""), None);
}

#[test]
fn threads_are_summed_by_name() {
    let dir = tempfile::tempdir().unwrap();
    task(dir.path(), 9, 9, "trueroot", 1, 0);
    task(dir.path(), 9, 10, "trueroot", 1, 1);
    task(dir.path(), 9, 11, "trueroot-store", 2, 1);
    task(dir.path(), 9, 12, "trueroot-sink", 0, 4);
    // A thread that vanished mid-walk: its directory is there, its stat is not.
    fs::create_dir_all(dir.path().join("9/task/13")).unwrap();
    let want: BTreeMap<String, u64> =
        [("trueroot", 3), ("trueroot-sink", 4), ("trueroot-store", 3)]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
    assert_eq!(threads_cpu(dir.path(), 9).unwrap(), want);
    assert!(threads_cpu(dir.path(), 8).is_err(), "no such process");
}

#[test]
fn vm_hwm_is_parsed() {
    let text = "Name:\ttrueroot\nVmPeak:\t  999999 kB\nVmHWM:\t  123456 kB\nVmRSS:\t  100000 kB\n";
    assert_eq!(parse_vm_hwm_kb(text), Some(123456));
    assert_eq!(
        parse_vm_hwm_kb("Name:\tkthreadd\nState:\tS (sleeping)\n"),
        None
    );
}

#[test]
fn store_days_sum_db_wal_shm_and_skip_foreign_files() {
    let dir = tempfile::tempdir().unwrap();
    for (name, len) in [
        ("events-2026-12-01.db", 10),
        ("events-2026-12-01.db-wal", 5),
        ("events-2026-12-01.db-shm", 1),
        ("events-2026-12-02.db", 7),
        ("keep.txt", 100),
        ("events-notaday.db", 100),
    ] {
        fs::write(dir.path().join(name), vec![0u8; len]).unwrap();
    }
    let want: BTreeMap<String, u64> = [("2026-12-01", 16), ("2026-12-02", 7)]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
    assert_eq!(store_day_bytes(dir.path()).unwrap(), want);
    assert!(store_day_bytes(&dir.path().join("missing")).is_err());
}

#[test]
fn clk_tck_is_positive() {
    assert!(clk_tck() > 0);
}
