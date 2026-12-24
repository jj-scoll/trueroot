//! `EcsSink`: size-chunked rotation, age/cap sweep and config limits (W8).

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use jiff::Timestamp;
use trueroot::clock::FakeClock;
use trueroot::config::{Config, EcsLimits};
use trueroot::ecs_chunks::list_chunks;
use trueroot::sink::EcsSink;
use trueroot_events::{
    Coverage, Effective, EntityId, Event, EventId, File, Lineage, Process, Rule, Tag,
};

const CHUNK: u64 = 4096;
const CAP: u64 = 16384;

fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn limits() -> EcsLimits {
    EcsLimits {
        retention_days: 3,
        max_bytes: CAP,
        chunk_bytes: CHUNK,
        rate_bytes_per_s: u64::MAX / 4,
        burst_bytes: u64::MAX / 4,
        reopen_every: Duration::ZERO,
        full_sweep_every: Duration::ZERO,
        sweep_every: Duration::from_secs(300),
    }
}

/// [`limits`] with a sweep at every write, which a fake clock cannot bring
/// about.
fn sweeping() -> EcsLimits {
    EcsLimits {
        sweep_every: Duration::ZERO,
        ..limits()
    }
}

fn euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions.
    unsafe { libc::geteuid() }
}

fn clock_at(s: &str) -> Arc<FakeClock> {
    Arc::new(FakeClock::new(ts(s)))
}

fn event_with_args(pid: u32, args: Vec<String>) -> Event {
    let at = ts("2026-11-25T12:00:00Z");
    Event::process_exec(
        at,
        EventId::new_at(at),
        Process {
            entity_id: EntityId::new("0123456789abcdef", pid, 1_000 + u64::from(pid)),
            pid,
            executable: format!("/usr/bin/p{pid}"),
            args,
            parent: None,
            exit_code: None,
        },
        None,
        Lineage::new(vec![Tag::Agent]),
    )
}

fn event(pid: u32) -> Event {
    event_with_args(pid, vec![format!("p{pid}"), "--flag".into()])
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

fn total(dir: &Path) -> u64 {
    list_chunks(dir).unwrap().iter().map(|c| c.bytes).sum()
}

fn filler(dir: &Path, name: &str, bytes: usize) {
    fs::write(dir.join(name), vec![b'x'; bytes]).unwrap();
}

#[test]
fn writes_go_to_chunk_zero() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock, limits());
    sink.write(&event(1)).unwrap();
    let text = fs::read_to_string(dir.path().join("events-2026-11-25.0.jsonl")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1);
    serde_json::from_str::<Event>(lines[0]).unwrap();
}

#[test]
fn rotates_before_exceeding_chunk_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    // Keep the cap out of the way so no chunk is swept.
    let l = EcsLimits {
        max_bytes: 1 << 30,
        ..limits()
    };
    let mut sink = EcsSink::new(dir.path(), euid(), clock, l);
    let mut pid = 0;
    while total(dir.path()) <= 3 * CHUNK {
        pid += 1;
        sink.write(&event(pid)).unwrap();
    }
    let chunks = list_chunks(dir.path()).unwrap();
    assert!(chunks.len() >= 4, "{chunks:?}");
    for (i, c) in chunks.iter().enumerate() {
        assert_eq!(c.key.n, i as i64);
        if i + 1 < chunks.len() {
            assert!(c.bytes <= CHUNK, "{c:?}");
        }
        let text = fs::read_to_string(&c.path).unwrap();
        for line in text.lines() {
            serde_json::from_str::<Event>(line).unwrap();
        }
    }
}

#[test]
fn oversized_line_written_whole() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock, limits());
    let big = event_with_args(1, vec!["a".repeat(CHUNK as usize * 2)]);
    sink.write(&big).unwrap();
    let c0 = dir.path().join("events-2026-11-25.0.jsonl");
    let text = fs::read_to_string(&c0).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert!(text.len() as u64 > CHUNK);
    assert_eq!(serde_json::from_str::<Event>(text.trim_end()).unwrap(), big);

    sink.write(&event(2)).unwrap();
    assert_eq!(
        fs::read_to_string(&c0).unwrap().len(),
        text.len(),
        "chunk 0 must not grow"
    );
    let text1 = fs::read_to_string(dir.path().join("events-2026-11-25.1.jsonl")).unwrap();
    assert_eq!(text1.lines().count(), 1);
}

#[test]
fn resume_highest_chunk_on_new() {
    let dir = tempfile::tempdir().unwrap();
    filler(dir.path(), "events-2026-11-25.0.jsonl", CHUNK as usize);
    filler(dir.path(), "events-2026-11-25.1.jsonl", 100);
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock.clone(), limits());
    sink.write(&event(1)).unwrap();
    drop(sink);
    let c1 = dir.path().join("events-2026-11-25.1.jsonl");
    let bytes = fs::read(&c1).unwrap();
    assert!(bytes.starts_with(&[b'x'; 100]), "must not truncate");
    assert!(bytes.len() > 100);
    assert_eq!(
        fs::metadata(dir.path().join("events-2026-11-25.0.jsonl"))
            .unwrap()
            .len(),
        CHUNK
    );

    // A full highest chunk starts the next one.
    filler(dir.path(), "events-2026-11-25.1.jsonl", CHUNK as usize);
    let mut sink = EcsSink::new(dir.path(), euid(), clock, limits());
    sink.write(&event(2)).unwrap();
    assert!(dir.path().join("events-2026-11-25.2.jsonl").exists());
    assert_eq!(fs::metadata(&c1).unwrap().len(), CHUNK);
}

#[test]
fn open_sweeps_existing_chunks_to_cap() {
    let dir = tempfile::tempdir().unwrap();
    for n in 0..8 {
        filler(
            dir.path(),
            &format!("events-2026-11-25.{n}.jsonl"),
            CHUNK as usize,
        );
    }
    let clock = clock_at("2026-11-25T12:00:00Z");
    let sink = EcsSink::new(dir.path(), euid(), clock, limits());
    assert!(total(dir.path()) <= CAP, "{}", total(dir.path()));
    assert!(sink.stats().chunks_deleted.load(Ordering::Relaxed) >= 4);
}

#[test]
fn rotation_sweeps_by_age_and_cap() {
    let dir = tempfile::tempdir().unwrap();
    filler(dir.path(), "events-2026-11-20.jsonl", 10);
    filler(dir.path(), "events-2026-11-21.0.jsonl", 10);
    filler(dir.path(), "keep.txt", 10);
    let clock = clock_at("2026-11-25T12:00:00Z");
    let sink = EcsSink::new(dir.path(), euid(), clock, limits());
    drop(sink);
    let n = names(dir.path());
    assert!(!n.contains(&"events-2026-11-20.jsonl".to_owned()), "{n:?}");
    assert!(
        !n.contains(&"events-2026-11-21.0.jsonl".to_owned()),
        "{n:?}"
    );
    assert!(n.contains(&"keep.txt".to_owned()), "{n:?}");
}

fn booted_at(s: &str) -> Arc<FakeClock> {
    Arc::new(FakeClock::booted(ts(s)))
}

/// The rotation to the stepped day must not age out the feed's history, nor
/// must later sweeps age out what was written under the wrong date.
#[test]
fn a_clock_step_there_and_back_deletes_no_chunk() {
    for during in ["2026-12-30T12:00:00Z", "2026-10-25T12:00:00Z"] {
        let dir = tempfile::tempdir().unwrap();
        filler(dir.path(), "events-2026-11-24.0.jsonl", 10);
        let clock = booted_at("2026-11-25T12:00:00Z");
        let mut sink = EcsSink::new(dir.path(), euid(), clock.clone(), sweeping());
        sink.write(&event(1)).unwrap();
        clock.advance(Duration::from_secs(7200));
        sink.write(&event(2)).unwrap();

        clock.set(ts(during));
        sink.write(&event(3)).unwrap();
        clock.advance(Duration::from_secs(5));
        clock.set(ts("2026-11-25T14:00:05Z"));
        sink.write(&event(4)).unwrap();
        for i in 0..4 {
            clock.advance(Duration::from_secs(3600));
            sink.write(&event(5 + i)).unwrap();
        }
        assert_eq!(names(dir.path()).len(), 3, "{:?}", names(dir.path()));
        assert_eq!(sink.stats().chunks_deleted.load(Ordering::Relaxed), 0);
    }
}

/// After a start old chunks wait an hour, and then go without a rotation.
#[test]
fn old_chunks_age_out_an_hour_after_the_start() {
    let dir = tempfile::tempdir().unwrap();
    filler(dir.path(), "events-2026-11-01.0.jsonl", 10);
    let clock = booted_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock.clone(), sweeping());
    sink.write(&event(1)).unwrap();
    assert_eq!(names(dir.path()).len(), 2, "{:?}", names(dir.path()));

    clock.advance(Duration::from_secs(3600));
    sink.write(&event(2)).unwrap();
    assert_eq!(names(dir.path()), ["events-2026-11-25.0.jsonl"]);
    assert_eq!(sink.stats().chunks_deleted.load(Ordering::Relaxed), 1);
}

#[test]
fn a_large_retention_deletes_no_chunk() {
    for retention_days in [7_304_485, u32::MAX] {
        let dir = tempfile::tempdir().unwrap();
        filler(dir.path(), "events-2020-01-01.0.jsonl", 10);
        let l = EcsLimits {
            retention_days,
            ..limits()
        };
        let clock = clock_at("2026-11-25T12:00:00Z");
        let mut sink = EcsSink::new(dir.path(), euid(), clock, l);
        sink.write(&event(1)).unwrap();
        assert_eq!(names(dir.path()).len(), 2);
    }
}

#[test]
fn total_stays_within_cap_plus_one_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock, limits());
    let stats = sink.stats();
    let mut written = 0usize;
    let mut pid = 0;
    while written < 200 * 1024 {
        pid += 1;
        let e = event(pid);
        written += serde_json::to_vec(&e).unwrap().len() + 1;
        sink.write(&e).unwrap();
        if pid % 50 == 0 {
            let t = total(dir.path());
            assert!(t <= CAP + CHUNK, "total {t} after {pid} writes");
            assert_eq!(stats.bytes.load(Ordering::Relaxed), t);
        }
    }
    let t = total(dir.path());
    assert!(t <= CAP + CHUNK);
    assert_eq!(stats.bytes.load(Ordering::Relaxed), t);
    assert!(stats.chunks_deleted.load(Ordering::Relaxed) > 0);
}

#[test]
fn midnight_starts_chunk_zero_and_old_day_is_evictable() {
    let dir = tempfile::tempdir().unwrap();
    filler(dir.path(), "events-2026-11-24.0.jsonl", CHUNK as usize);
    filler(dir.path(), "events-2026-11-24.1.jsonl", CHUNK as usize);
    filler(dir.path(), "events-2026-11-24.2.jsonl", 100);
    let clock = clock_at("2026-11-24T23:59:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock.clone(), limits());
    sink.write(&event(1)).unwrap();
    // Appended to the resumed `.2`, nothing new yet.
    assert!(!dir.path().join("events-2026-11-25.0.jsonl").exists());

    clock.set(ts("2026-11-25T00:00:01Z"));
    sink.write(&event(2)).unwrap();
    assert!(dir.path().join("events-2026-11-25.0.jsonl").exists());

    // Fill today until the cap forces eviction; yesterday goes first.
    let mut pid = 10;
    while sink.stats().chunks_deleted.load(Ordering::Relaxed) < 3 {
        pid += 1;
        sink.write(&event(pid)).unwrap();
        assert!(pid < 2000, "no eviction happened");
    }
    let n = names(dir.path());
    assert!(
        n.iter().all(|f| !f.starts_with("events-2026-11-24")),
        "yesterday must be evicted before any of today: {n:?}"
    );
    assert!(n.contains(&"events-2026-11-25.0.jsonl".to_owned()), "{n:?}");
}

#[test]
fn clock_back_one_day_keeps_writing() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock.clone(), limits());
    sink.write(&event(1)).unwrap();
    clock.set(ts("2026-11-24T12:00:00Z"));
    sink.write(&event(2)).unwrap();
    let n = names(dir.path());
    assert!(
        n.iter().any(|f| f.starts_with("events-2026-11-24.")),
        "{n:?}"
    );
    assert!(sink.stats().open.load(Ordering::Relaxed));
    assert!(sink.stats().error.lock().unwrap().is_none());
    for i in 0..300 {
        sink.write(&event(100 + i)).unwrap();
    }
    assert!(total(dir.path()) <= CAP + CHUNK);
    assert!(sink.stats().open.load(Ordering::Relaxed));
}

#[test]
fn symlink_at_next_chunk_closes_not_follows() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target");
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock, limits());
    sink.write(&event(1)).unwrap();
    let link = dir.path().join("events-2026-11-25.1.jsonl");
    symlink(&target, &link).unwrap();
    let mut pid = 1;
    while sink.stats().open.load(Ordering::Relaxed) {
        pid += 1;
        sink.write(&event(pid)).unwrap();
        assert!(pid < 500, "never rotated");
    }
    assert!(!target.exists(), "symlink was followed");
    let err = sink.stats().error.lock().unwrap().clone().unwrap();
    assert!(err.contains("events-2026-11-25.1.jsonl"), "{err}");
    // A closed sink swallows writes.
    sink.write(&event(9999)).unwrap();
    assert!(!target.exists());
}

#[test]
fn ecs_limits_clamps() {
    let cfg = Config {
        ecs_chunk_bytes: 10 << 30,
        ecs_max_bytes: 512 << 20,
        ecs_rate_bytes_per_s: 0,
        ecs_burst_bytes: 1,
        ..Config::default()
    };
    let l = cfg.ecs_limits();
    assert_eq!(l.chunk_bytes, 256 << 20);
    assert_eq!(l.rate_bytes_per_s, 1024);
    assert_eq!(l.burst_bytes, 64 << 10);
    assert_eq!(l.reopen_every, Duration::from_secs(5));
    assert_eq!(l.full_sweep_every, Duration::from_secs(2));

    let tiny = Config {
        ecs_chunk_bytes: 1,
        ecs_max_bytes: 10,
        ..Config::default()
    };
    assert_eq!(tiny.ecs_limits().chunk_bytes, 64 << 10);

    let d = Config::default().ecs_limits();
    assert_eq!(d.retention_days, 3);
    assert_eq!(d.max_bytes, 512 << 20);
    assert_eq!(d.chunk_bytes, 64 << 20);
    assert_eq!(d.rate_bytes_per_s, 4 << 20);
    assert_eq!(d.burst_bytes, 16 << 20);

    let huge = Config {
        ecs_retention_days: u64::MAX,
        ..Config::default()
    };
    assert_eq!(huge.ecs_limits().retention_days, u32::MAX);
}

fn alert_event(pid: u32) -> Event {
    let at = ts("2026-11-25T12:00:00Z");
    Event::policy_match(
        at,
        EventId::new_at(at),
        Process {
            entity_id: EntityId::new("0123456789abcdef", pid, 1_000 + u64::from(pid)),
            pid,
            executable: format!("/usr/bin/p{pid}"),
            args: vec![],
            parent: None,
            exit_code: None,
        },
        None,
        File {
            path: "/home/u/.ssh/id_ed25519".into(),
            inode: None,
            device: None,
            size: None,
            hash: None,
            directory: None,
            ..File::default()
        },
        Rule {
            id: "audit.canary".into(),
            name: "canary".into(),
            ruleset: None,
            license: None,
            author: None,
        },
        Effective::Audit,
        Lineage::new(vec![Tag::Agent]),
    )
}

fn coverage_event() -> Event {
    let at = ts("2026-11-25T12:00:00Z");
    Event::coverage(at, EventId::new_at(at), Coverage::default())
}

/// Number of lines with `event.action == action` across all chunks.
fn count_action(dir: &Path, action: &str) -> usize {
    list_chunks(dir)
        .unwrap()
        .iter()
        .flat_map(|c| {
            fs::read_to_string(&c.path)
                .unwrap()
                .lines()
                .filter_map(|l| serde_json::from_str::<Event>(l).ok())
                .collect::<Vec<_>>()
        })
        .filter(|e| e.event.action == action)
        .count()
}

/// Three full older chunks, so a sink opens an empty `.3`.
fn three_full_chunks(dir: &Path) {
    for n in 0..3 {
        filler(dir, &format!("events-2026-11-25.{n}.jsonl"), CHUNK as usize);
    }
}

fn roomy() -> EcsLimits {
    EcsLimits {
        max_bytes: 1 << 40,
        ..limits()
    }
}

#[test]
fn rate_limit_drops_telemetry_only() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let l = EcsLimits {
        max_bytes: 1 << 40,
        chunk_bytes: 1 << 30,
        rate_bytes_per_s: 1024,
        burst_bytes: 64 << 10,
        ..limits()
    };
    let mut sink = EcsSink::new(dir.path(), euid(), clock, l);
    let stats = sink.stats();
    let mut sent = 0usize;
    let mut pid = 0;
    while sent < 256 * 1024 {
        pid += 1;
        let e = event(pid);
        sent += trueroot::sink::encode_line(&e).unwrap().len();
        sink.write(&e).unwrap();
    }
    let dropped = stats.dropped_rate.load(Ordering::Relaxed);
    assert!(dropped > 0);
    for i in 0..10 {
        sink.write(&alert_event(i)).unwrap();
        sink.write(&coverage_event()).unwrap();
    }
    assert_eq!(count_action(dir.path(), "policy_match"), 10);
    assert_eq!(count_action(dir.path(), "coverage"), 10);
    assert_eq!(stats.dropped_rate.load(Ordering::Relaxed), dropped);
}

#[test]
fn enospc_evicts_past_cap_then_retries() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock, roomy());
    let stats = sink.stats();
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 0);
    sink.inject_write_error_once_for_test(ErrorKind::StorageFull);
    sink.write(&event(1)).unwrap();
    assert_eq!(count_action(dir.path(), "exec"), 1);
    assert!(stats.chunks_deleted.load(Ordering::Relaxed) >= 1);
    assert!(!dir.path().join("events-2026-11-25.0.jsonl").exists());
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 0);
    assert!(!stats.last_write_full.load(Ordering::Relaxed));
    assert_eq!(stats.bytes.load(Ordering::Relaxed), total(dir.path()));
}

#[test]
fn enospc_with_only_open_chunk_rotates_and_deletes_old() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock, roomy());
    let stats = sink.stats();
    sink.write(&event(1)).unwrap();
    sink.inject_write_error_once_for_test(ErrorKind::StorageFull);
    sink.write(&event(2)).unwrap();
    assert!(!dir.path().join("events-2026-11-25.0.jsonl").exists());
    let text = fs::read_to_string(dir.path().join("events-2026-11-25.1.jsonl")).unwrap();
    assert_eq!(text.lines().count(), 1);
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 0);
    assert!(!stats.last_write_full.load(Ordering::Relaxed));
    assert_eq!(stats.bytes.load(Ordering::Relaxed), total(dir.path()));
}

#[test]
fn enospc_persisting_counts_dropped_full() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock, roomy());
    let stats = sink.stats();
    sink.inject_write_error_for_test(Some(ErrorKind::StorageFull));
    sink.write(&event(1)).unwrap();
    sink.write(&alert_event(2)).unwrap();
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 2);
    assert!(stats.last_write_full.load(Ordering::Relaxed));
    sink.write(&coverage_event()).unwrap();
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 2);
    assert!(stats.last_write_full.load(Ordering::Relaxed));

    sink.inject_write_error_for_test(None);
    sink.write(&event(3)).unwrap();
    assert!(!stats.last_write_full.load(Ordering::Relaxed));
    assert_eq!(count_action(dir.path(), "exec"), 1);
    assert_eq!(stats.bytes.load(Ordering::Relaxed), total(dir.path()));
}

#[test]
fn full_sweep_is_rate_limited() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    let clock = clock_at("2026-11-25T12:00:00Z");
    let l = EcsLimits {
        full_sweep_every: Duration::from_secs(3600),
        ..roomy()
    };
    let mut sink = EcsSink::new(dir.path(), euid(), clock, l);
    let stats = sink.stats();
    sink.inject_write_error_for_test(Some(ErrorKind::StorageFull));
    let mut after_second = 0;
    for i in 1..=10 {
        sink.write(&event(i)).unwrap();
        if i == 2 {
            after_second = stats.chunks_deleted.load(Ordering::Relaxed);
            // Fresh eviction candidates: without the gate, a later write
            // would delete these.
            three_full_chunks(dir.path());
        }
    }
    let after_tenth = stats.chunks_deleted.load(Ordering::Relaxed);
    assert!(after_tenth <= 3, "{after_tenth}");
    assert_eq!(after_second, after_tenth);
    for n in 0..3 {
        let name = format!("events-2026-11-25.{n}.jsonl");
        assert!(dir.path().join(&name).exists(), "{name} was evicted");
    }
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 10);
}

#[test]
fn other_write_errors_count_write_errors() {
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(dir.path(), euid(), clock, roomy());
    let stats = sink.stats();
    sink.inject_write_error_for_test(Some(ErrorKind::PermissionDenied));
    sink.write(&event(1)).unwrap();
    assert_eq!(stats.write_errors.load(Ordering::Relaxed), 1);
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 0);
    sink.write(&coverage_event()).unwrap();
    assert_eq!(stats.write_errors.load(Ordering::Relaxed), 1);
}

#[test]
fn closed_dir_counts_dropped_closed_and_reopens() {
    let base = tempfile::tempdir().unwrap();
    let ecs = base.path().join("ecs");
    fs::write(&ecs, b"not a directory").unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let mut sink = EcsSink::new(&ecs, euid(), clock, limits());
    let stats = sink.stats();
    assert!(!stats.open.load(Ordering::Relaxed));
    assert!(stats.error.lock().unwrap().is_some());
    sink.write(&event(1)).unwrap();
    sink.write(&alert_event(2)).unwrap();
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 2);
    sink.write(&coverage_event()).unwrap();
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 2);

    fs::remove_file(&ecs).unwrap();
    fs::create_dir(&ecs).unwrap();
    sink.write(&event(3)).unwrap();
    assert!(stats.open.load(Ordering::Relaxed));
    assert!(stats.error.lock().unwrap().is_none());
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 2);
    assert_eq!(count_action(&ecs, "exec"), 1);
}

#[test]
fn reopen_is_rate_limited() {
    let base = tempfile::tempdir().unwrap();
    let ecs = base.path().join("ecs");
    fs::write(&ecs, b"not a directory").unwrap();
    let clock = clock_at("2026-11-25T12:00:00Z");
    let l = EcsLimits {
        reopen_every: Duration::from_secs(3600),
        ..limits()
    };
    let mut sink = EcsSink::new(&ecs, euid(), clock, l);
    let stats = sink.stats();
    fs::remove_file(&ecs).unwrap();
    fs::create_dir(&ecs).unwrap();
    sink.write(&event(1)).unwrap();
    sink.write(&event(2)).unwrap();
    assert!(!stats.open.load(Ordering::Relaxed));
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 2);
    assert_eq!(count_action(&ecs, "exec"), 0);
}

#[test]
fn counted_drops_never_err() {
    // Rate drop: a 1-byte burst admits one line, then drops.
    let dir = tempfile::tempdir().unwrap();
    let l = EcsLimits {
        rate_bytes_per_s: 1,
        burst_bytes: 1,
        ..roomy()
    };
    let mut sink = EcsSink::new(dir.path(), euid(), clock_at("2026-11-25T12:00:00Z"), l);
    assert!(sink.write(&event(1)).is_ok());
    assert!(sink.write(&event(2)).is_ok());
    assert_eq!(sink.stats().dropped_rate.load(Ordering::Relaxed), 1);

    // Full drop and other write error.
    let mut sink = EcsSink::new(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
    );
    sink.inject_write_error_for_test(Some(ErrorKind::StorageFull));
    assert!(sink.write(&event(3)).is_ok());
    assert_eq!(sink.stats().dropped_full.load(Ordering::Relaxed), 1);
    sink.inject_write_error_for_test(Some(ErrorKind::PermissionDenied));
    assert!(sink.write(&event(4)).is_ok());
    assert_eq!(sink.stats().write_errors.load(Ordering::Relaxed), 1);

    // Closed drop.
    let base = tempfile::tempdir().unwrap();
    let ecs = base.path().join("ecs");
    fs::write(&ecs, b"x").unwrap();
    let mut sink = EcsSink::new(&ecs, euid(), clock_at("2026-11-25T12:00:00Z"), limits());
    assert!(sink.write(&event(5)).is_ok());
    assert_eq!(sink.stats().dropped_closed.load(Ordering::Relaxed), 1);
}

#[test]
fn enospc_at_rotation_open_evicts_and_keeps_writing() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    let mut sink = EcsSink::new(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
    );
    let stats = sink.stats();
    sink.inject_open_error_once_for_test(ErrorKind::StorageFull);
    let mut pid = 0;
    while stats.chunks_deleted.load(Ordering::Relaxed) == 0 {
        pid += 1;
        sink.write(&event(pid)).unwrap();
        assert!(pid < 500, "never rotated");
        assert!(
            stats.open.load(Ordering::Relaxed),
            "sink closed at pid {pid}"
        );
    }
    assert!(!dir.path().join("events-2026-11-25.0.jsonl").exists());
    assert!(stats.open.load(Ordering::Relaxed));
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 0);
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 0);
    assert!(!stats.last_write_full.load(Ordering::Relaxed));
    // The line that triggered the rotation landed, and so does the next.
    assert_eq!(count_action(dir.path(), "exec"), pid as usize);
    sink.write(&event(pid + 1)).unwrap();
    assert_eq!(count_action(dir.path(), "exec"), pid as usize + 1);
}

#[test]
fn enospc_at_rotation_open_unrecoverable_drops_full_and_stays_open() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    let mut sink = EcsSink::new(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
    );
    let stats = sink.stats();
    sink.inject_open_error_for_test(Some(ErrorKind::StorageFull));
    let mut pid = 0;
    while stats.dropped_full.load(Ordering::Relaxed) == 0 {
        pid += 1;
        sink.write(&event(pid)).unwrap();
        assert!(pid < 500, "never rotated");
        assert!(
            stats.open.load(Ordering::Relaxed),
            "sink closed at pid {pid}"
        );
    }
    assert!(stats.last_write_full.load(Ordering::Relaxed));
    assert!(stats.open.load(Ordering::Relaxed));
    assert!(stats.error.lock().unwrap().is_none());
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 0);
    // The open chunk was never deleted; everything older was evicted.
    assert!(dir.path().join("events-2026-11-25.3.jsonl").exists());
    for n in 0..3 {
        assert!(
            !dir.path()
                .join(format!("events-2026-11-25.{n}.jsonl"))
                .exists()
        );
    }
    // Coverage events are not counted.
    let before = stats.dropped_full.load(Ordering::Relaxed);
    sink.write(&coverage_event()).unwrap();
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), before);

    // Space returns: the next write rotates and clears the flag.
    sink.inject_open_error_for_test(None);
    sink.write(&event(9000)).unwrap();
    assert!(!stats.last_write_full.load(Ordering::Relaxed));
    assert!(stats.open.load(Ordering::Relaxed));
}

#[test]
fn rotation_open_eviction_is_rate_limited() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    let l = EcsLimits {
        full_sweep_every: Duration::from_secs(3600),
        ..roomy()
    };
    let mut sink = EcsSink::new(dir.path(), euid(), clock_at("2026-11-25T12:00:00Z"), l);
    let stats = sink.stats();
    // First rotation open hits ENOSPC: the gate is open, so it evicts once.
    sink.inject_open_error_once_for_test(ErrorKind::StorageFull);
    let mut pid = 0;
    while stats.chunks_deleted.load(Ordering::Relaxed) == 0 {
        pid += 1;
        sink.write(&event(pid)).unwrap();
        assert!(pid < 500, "never rotated");
    }
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 1);
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 0);

    // Fresh eviction candidates, then ENOSPC at every further rotation open:
    // inside the gate nothing more may be deleted.
    three_full_chunks(dir.path());
    sink.inject_open_error_for_test(Some(ErrorKind::StorageFull));
    while stats.dropped_full.load(Ordering::Relaxed) < 3 {
        pid += 1;
        sink.write(&event(pid)).unwrap();
        assert!(pid < 1000, "never dropped");
    }
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 1);
    for n in 0..3 {
        let name = format!("events-2026-11-25.{n}.jsonl");
        assert!(dir.path().join(&name).exists(), "{name} was evicted");
    }
    assert!(stats.last_write_full.load(Ordering::Relaxed));
    assert!(stats.open.load(Ordering::Relaxed));
    assert!(stats.error.lock().unwrap().is_none());
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 0);
}

#[test]
fn other_open_error_at_rotation_still_closes() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    let mut sink = EcsSink::new(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
    );
    let stats = sink.stats();
    sink.inject_open_error_for_test(Some(ErrorKind::PermissionDenied));
    let mut pid = 0;
    while stats.open.load(Ordering::Relaxed) {
        pid += 1;
        sink.write(&event(pid)).unwrap();
        assert!(pid < 500, "never rotated");
    }
    assert!(stats.error.lock().unwrap().is_some());
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 0);
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 0);
    assert!(!stats.last_write_full.load(Ordering::Relaxed));
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 1);
}

fn exists(dir: &Path, n: i64) -> bool {
    dir.join(format!("events-2026-11-25.{n}.jsonl")).exists()
}

fn full_reason(stats: &trueroot::sink::EcsStats) -> String {
    stats.error.lock().unwrap().clone().expect("sink is closed")
}

#[test]
fn enospc_at_startup_open_evicts_oldest_and_opens() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    filler(dir.path(), "notes.txt", 10);
    let sink = EcsSink::new_with_open_error_for_test(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
        ErrorKind::StorageFull,
        true,
    );
    let stats = sink.stats();
    assert!(stats.open.load(Ordering::Relaxed));
    assert!(stats.error.lock().unwrap().is_none());
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 1);
    assert!(!exists(dir.path(), 0));
    assert!(exists(dir.path(), 1) && exists(dir.path(), 2) && exists(dir.path(), 3));
    assert!(dir.path().join("notes.txt").exists());
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 0);
}

#[test]
fn enospc_at_reopen_evicts_oldest_and_opens() {
    let dir = tempfile::tempdir().unwrap();
    let mut sink = EcsSink::new_with_open_error_for_test(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
        ErrorKind::StorageFull,
        false,
    );
    let stats = sink.stats();
    assert!(!stats.open.load(Ordering::Relaxed));
    three_full_chunks(dir.path());
    sink.inject_open_error_once_for_test(ErrorKind::StorageFull);
    sink.write(&event(1)).unwrap();
    assert!(stats.open.load(Ordering::Relaxed));
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 1);
    assert!(!exists(dir.path(), 0));
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 0);
    assert_eq!(count_action(dir.path(), "exec"), 1);
}

#[test]
fn enospc_at_open_with_nothing_evictable_stays_closed_and_says_full() {
    let dir = tempfile::tempdir().unwrap();
    // Only the chunk being opened (it has room, so it is resumed) and a file
    // that is not a chunk: neither may be deleted.
    filler(dir.path(), "events-2026-11-25.0.jsonl", 10);
    filler(dir.path(), "notes.txt", 10);
    let mut sink = EcsSink::new_with_open_error_for_test(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
        ErrorKind::StorageFull,
        false,
    );
    let stats = sink.stats();
    assert!(!stats.open.load(Ordering::Relaxed));
    let why = full_reason(&stats);
    assert!(why.contains("full"), "{why}");
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 0);
    assert!(exists(dir.path(), 0));
    assert!(dir.path().join("notes.txt").exists());
    sink.write(&event(1)).unwrap();
    sink.write(&coverage_event()).unwrap();
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 0);
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 0);
}

#[test]
fn enospc_at_open_evicts_other_chunks_but_never_the_one_being_opened() {
    let dir = tempfile::tempdir().unwrap();
    filler(dir.path(), "events-2026-11-24.0.jsonl", 10);
    filler(dir.path(), "events-2026-11-25.0.jsonl", 10);
    let sink = EcsSink::new_with_open_error_for_test(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
        ErrorKind::StorageFull,
        false,
    );
    let stats = sink.stats();
    assert!(!stats.open.load(Ordering::Relaxed));
    assert!(full_reason(&stats).contains("full"));
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 1);
    assert!(!dir.path().join("events-2026-11-24.0.jsonl").exists());
    assert!(exists(dir.path(), 0));
}

#[test]
fn startup_open_eviction_is_rate_limited_on_reopen() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    let l = EcsLimits {
        full_sweep_every: Duration::from_secs(3600),
        ..roomy()
    };
    let mut sink = EcsSink::new_with_open_error_for_test(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        l,
        ErrorKind::StorageFull,
        false,
    );
    let stats = sink.stats();
    let after_new = stats.chunks_deleted.load(Ordering::Relaxed);
    assert_eq!(after_new, 3);
    three_full_chunks(dir.path());
    sink.write(&event(1)).unwrap();
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), after_new);
    assert!(exists(dir.path(), 0) && exists(dir.path(), 1) && exists(dir.path(), 2));
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 1);
}

#[test]
fn non_space_open_error_at_startup_closes_without_deleting() {
    let dir = tempfile::tempdir().unwrap();
    three_full_chunks(dir.path());
    let mut sink = EcsSink::new_with_open_error_for_test(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        roomy(),
        ErrorKind::PermissionDenied,
        false,
    );
    let stats = sink.stats();
    assert!(!stats.open.load(Ordering::Relaxed));
    assert!(!full_reason(&stats).contains("full"));
    sink.write(&event(1)).unwrap();
    assert_eq!(stats.chunks_deleted.load(Ordering::Relaxed), 0);
    for n in 0..3 {
        assert!(exists(dir.path(), n));
    }
    assert_eq!(stats.dropped_closed.load(Ordering::Relaxed), 1);
    assert_eq!(stats.dropped_full.load(Ordering::Relaxed), 0);
}

/// Captures `log` records process-wide; tests filter by a unique path.
struct Capture(std::sync::Mutex<Vec<(log::Level, String)>>);

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        self.0
            .lock()
            .unwrap()
            .push((r.level(), r.args().to_string()));
    }
    fn flush(&self) {}
}

static CAPTURE: Capture = Capture(std::sync::Mutex::new(Vec::new()));

fn logged(level: log::Level, needle: &str) -> usize {
    CAPTURE
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(l, m)| *l == level && m.contains(needle))
        .count()
}

#[test]
fn failed_reopen_logs_error_once_per_distinct_error() {
    let _ = log::set_logger(&CAPTURE);
    log::set_max_level(log::LevelFilter::Info);
    let base = tempfile::tempdir().unwrap();
    let ecs = base.path().join("ecs-log-once");
    let needle = ecs.to_str().unwrap().to_owned();
    fs::write(&ecs, b"not a directory").unwrap();
    let mut sink = EcsSink::new(&ecs, euid(), clock_at("2026-11-25T12:00:00Z"), limits());
    // `reopen_every` is zero: every write retries the open and fails again.
    for pid in 1..=5 {
        sink.write(&event(pid)).unwrap();
    }
    assert_eq!(logged(log::Level::Error, &needle), 1);

    // A different failure (a symlink where the chunk goes) is logged again.
    fs::remove_file(&ecs).unwrap();
    fs::create_dir(&ecs).unwrap();
    let link = ecs.join("events-2026-11-25.0.jsonl");
    symlink(base.path().join("nowhere"), &link).unwrap();
    for pid in 6..=10 {
        sink.write(&event(pid)).unwrap();
    }
    assert_eq!(logged(log::Level::Error, &needle), 2);

    // Recovery is logged.
    fs::remove_file(&link).unwrap();
    sink.write(&event(11)).unwrap();
    assert!(sink.stats().open.load(Ordering::Relaxed));
    assert_eq!(logged(log::Level::Info, &needle), 1);
}

fn drops(s: &trueroot::sink::EcsStats) -> [u64; 4] {
    [
        s.dropped_rate.load(Ordering::Relaxed),
        s.dropped_full.load(Ordering::Relaxed),
        s.dropped_closed.load(Ordering::Relaxed),
        s.write_errors.load(Ordering::Relaxed),
    ]
}

/// W6 forward feed: an event the filter rejects is neither written nor
/// counted, even when the sink is closed.
#[test]
fn filtered_events_are_not_written_or_counted() {
    let dir = tempfile::tempdir().unwrap();
    let mut sink = EcsSink::new(
        dir.path(),
        euid(),
        clock_at("2026-11-25T12:00:00Z"),
        limits(),
    )
    .with_filters(|e| e.event.action != "exec", |_| false);
    let stats = sink.stats();
    sink.write(&event(1)).unwrap();
    sink.write(&coverage_event()).unwrap();
    let lines: usize = list_chunks(dir.path())
        .unwrap()
        .iter()
        .map(|c| fs::read_to_string(&c.path).unwrap().lines().count())
        .sum();
    assert_eq!(lines, 1);
    assert_eq!(count_action(dir.path(), "coverage"), 1);
    assert_eq!(drops(&stats), [0; 4]);

    // A closed sink: the filtered exec is not a closed drop either.
    let base = tempfile::tempdir().unwrap();
    let ecs = base.path().join("ecs");
    fs::write(&ecs, b"not a directory").unwrap();
    let mut sink = EcsSink::new(&ecs, euid(), clock_at("2026-11-25T12:00:00Z"), limits())
        .with_filters(|e| e.event.action != "exec", |_| false);
    sink.write(&event(2)).unwrap();
    assert_eq!(drops(&sink.stats()), [0; 4]);
}

/// W6 forward feed: alerts are rate limited, coverage never is.
#[test]
fn rate_selector_limits_alerts_not_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let l = EcsLimits {
        rate_bytes_per_s: 1024,
        burst_bytes: 1024,
        ..roomy()
    };
    let mut sink = EcsSink::new(dir.path(), euid(), clock_at("2026-11-25T12:00:00Z"), l)
        .with_filters(trueroot::forward::wanted, trueroot::forward::rate_limited);
    let stats = sink.stats();
    for i in 0..50 {
        sink.write(&alert_event(i)).unwrap();
    }
    for _ in 0..5 {
        sink.write(&coverage_event()).unwrap();
    }
    assert!(stats.dropped_rate.load(Ordering::Relaxed) > 0);
    assert_eq!(count_action(dir.path(), "coverage"), 5);
}

/// Regression guard: with no `with_filters` call the sink rate-limits
/// exec/exit only and writes everything, as before W6.
#[test]
fn default_filters_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let l = EcsLimits {
        rate_bytes_per_s: 1,
        burst_bytes: 1,
        ..roomy()
    };
    let mut sink = EcsSink::new(dir.path(), euid(), clock_at("2026-11-25T12:00:00Z"), l);
    let stats = sink.stats();
    for i in 0..3 {
        sink.write(&event(i)).unwrap();
        sink.write(&alert_event(i)).unwrap();
        sink.write(&coverage_event()).unwrap();
    }
    assert_eq!(count_action(dir.path(), "exec"), 1);
    assert_eq!(count_action(dir.path(), "policy_match"), 3);
    assert_eq!(count_action(dir.path(), "coverage"), 3);
    assert_eq!(drops(&stats), [2, 0, 0, 0]);
}

/// OPS-11: the feed that leaves the host carries no secret the masker knows;
/// a sink that was not asked to mask keeps the command line as typed.
#[test]
fn a_redacting_sink_masks_and_counts_and_the_others_do_not() {
    let mut e = alert_event(1);
    e.process.as_mut().unwrap().args = ["mysqldump", "--password", "hunter2", "db"]
        .map(str::to_owned)
        .to_vec();
    let before = e.clone();
    let text = |dir: &Path| {
        let chunks = list_chunks(dir).unwrap();
        fs::read_to_string(&chunks[0].path).unwrap()
    };
    for redact in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let clock = clock_at("2026-11-25T12:00:00Z");
        let mut sink = EcsSink::new(dir.path(), euid(), clock, limits());
        if redact {
            sink = sink.redacting();
        }
        let stats = sink.stats();
        sink.write(&e).unwrap();
        sink.write(&coverage_event()).unwrap();
        let text = text(dir.path());
        assert_eq!(text.contains("hunter2"), !redact, "{text}");
        assert_eq!(text.contains("[REDACTED]"), redact, "{text}");
        assert!(text.contains("mysqldump"), "{text}");
        assert_eq!(stats.redacted.load(Ordering::Relaxed), u64::from(redact));
        let status = trueroot::status::EcsStatus::from_stats(&stats);
        assert_eq!(status.redacted, u64::from(redact));
    }
    assert_eq!(e, before);
}

/// The count is of secrets in written lines: a dropped line hid nothing.
#[test]
fn a_dropped_line_counts_no_masked_secret() {
    let dir = tempfile::tempdir().unwrap();
    let mut e = alert_event(1);
    e.process.as_mut().unwrap().args = ["x", "--password", "hunter2"].map(str::to_owned).to_vec();
    let mut l = limits();
    // The first line drains the bucket; nothing refills it.
    l.rate_bytes_per_s = 0;
    l.burst_bytes = 1;
    let mut sink = EcsSink::new(dir.path(), euid(), clock_at("2026-11-25T12:00:00Z"), l)
        .with_filters(|_| true, |_| true)
        .redacting();
    let stats = sink.stats();
    sink.write(&e).unwrap();
    sink.write(&e).unwrap();
    assert_eq!(stats.dropped_rate.load(Ordering::Relaxed), 1);
    assert_eq!(stats.redacted.load(Ordering::Relaxed), 1);
}
