//! Chunk naming, sweep planning and the token bucket (W8 building blocks).

use std::time::{Duration, Instant};

use jiff::civil::{Date, date};
use trueroot::clock::past_retention;
use trueroot::ecs_chunks::{
    Chunk, ChunkKey, chunk_name, list_chunks, oldest_evictable, parse_chunk_name, plan_sweep,
};
use trueroot::token_bucket::TokenBucket;

fn key(day: Date, n: i64) -> ChunkKey {
    ChunkKey { day, n }
}

/// On the 25th, with a retention of 3 days.
fn expired(day: Date) -> bool {
    past_retention(day, date(2026, 11, 25), 3)
}

fn chunk(day: Date, n: i64, bytes: u64) -> Chunk {
    Chunk {
        key: key(day, n),
        path: format!("/x/{}", chunk_name(key(day, n.max(0)))).into(),
        bytes,
    }
}

#[test]
fn chunk_name_roundtrip() {
    let day = date(2026, 11, 25);
    for n in [0, 1, 9, 10, 123] {
        let k = key(day, n);
        assert_eq!(parse_chunk_name(&chunk_name(k)), Some(k));
    }
    assert_eq!(chunk_name(key(day, 3)), "events-2026-11-25.3.jsonl");
}

#[test]
fn legacy_name_is_minus_one() {
    assert_eq!(
        parse_chunk_name("events-2026-11-25.jsonl"),
        Some(key(date(2026, 11, 25), -1))
    );
}

#[test]
fn parse_rejects_odd_names() {
    for name in [
        "events-garbage.jsonl",
        "events-2026-11-25.x.jsonl",
        "events-2026-11-25.-2.jsonl",
        "events-2026-11-25.01.jsonl",
        "events-2026-13-01.0.jsonl",
        "keep.txt",
        "events-2026-11-25.0.jsonl.tmp",
    ] {
        assert_eq!(parse_chunk_name(name), None, "{name}");
    }
}

#[test]
fn ordering_is_numeric() {
    let d = date(2026, 11, 25);
    assert!(key(d, 9) < key(d, 10));
    assert!(key(date(2026, 11, 24), 50) < key(d, -1));
    assert!(key(d, -1) < key(d, 0));
}

#[test]
fn list_chunks_skips_dirs_symlinks_and_foreign_files() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("events-2026-11-25.0.jsonl");
    std::fs::write(&file, b"12345").unwrap();
    std::fs::create_dir(dir.path().join("events-2026-11-25.1.jsonl")).unwrap();
    std::os::unix::fs::symlink(&file, dir.path().join("events-2026-11-25.2.jsonl")).unwrap();
    std::fs::write(dir.path().join("keep.txt"), b"x").unwrap();

    let chunks = list_chunks(dir.path()).unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].key, key(date(2026, 11, 25), 0));
    assert_eq!(chunks[0].bytes, 5);
}

#[test]
fn sweep_deletes_by_age_then_cap_never_open() {
    let chunks = [
        chunk(date(2026, 11, 21), 0, 10),
        chunk(date(2026, 11, 22), 0, 10),
        chunk(date(2026, 11, 24), 0, 10),
        chunk(date(2026, 11, 25), 0, 10),
    ];
    let open = key(date(2026, 11, 25), 0);
    let plan = plan_sweep(&chunks, open, expired, 15);
    assert_eq!(
        plan,
        vec![
            key(date(2026, 11, 21), 0),
            key(date(2026, 11, 22), 0),
            key(date(2026, 11, 24), 0)
        ]
    );
}

#[test]
fn sweep_never_returns_open_even_over_cap() {
    let open = key(date(2026, 11, 25), 0);
    let chunks = [chunk(date(2026, 11, 25), 0, 100)];
    assert!(plan_sweep(&chunks, open, expired, 10).is_empty());
}

#[test]
fn sweep_with_future_day_chunks_respects_cap() {
    let open = key(date(2026, 11, 25), 0);
    let chunks = [
        chunk(date(2026, 11, 25), 0, 10),
        chunk(date(2026, 11, 26), 0, 10),
    ];
    // Sorted by key, the future chunk is last; the open chunk is never planned.
    let plan = plan_sweep(&chunks, open, expired, 10);
    assert_eq!(plan, vec![key(date(2026, 11, 26), 0)]);
}

#[test]
fn oldest_evictable_skips_open() {
    let open = key(date(2026, 11, 25), 0);
    let only_open = [chunk(date(2026, 11, 25), 0, 1)];
    assert_eq!(oldest_evictable(&only_open, open), None);
    let two = [
        chunk(date(2026, 11, 24), 0, 1),
        chunk(date(2026, 11, 25), 0, 1),
    ];
    assert_eq!(
        oldest_evictable(&two, open),
        Some(key(date(2026, 11, 24), 0))
    );
}

#[test]
fn bucket_allows_burst_then_refills() {
    let t0 = Instant::now();
    let mut b = TokenBucket::new(100, 1000, t0);
    assert!(b.take(1000, t0));
    assert!(!b.take(1, t0));
    let t1 = t0 + Duration::from_secs(1);
    assert!(b.take(100, t1));
    assert!(!b.take(1, t1));
}

#[test]
fn oversized_take_passes_when_full() {
    let t0 = Instant::now();
    let mut b = TokenBucket::new(100, 1000, t0);
    assert!(b.take(5000, t0));
    assert!(!b.take(1, t0));
    assert!(b.take(5000, t0 + Duration::from_secs(10)));
}
