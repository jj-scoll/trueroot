use std::{path::Path, sync::Arc};

use jiff::Timestamp;
use trueroot::{
    clock::FakeClock,
    store::{Store, StoreConfig, SubmitResult},
};
use trueroot_events::{
    EntityId, Event, EventId, Lineage, Process, Tag,
    ecs::{Effective, File, Rule},
};

fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn entity(pid: u32) -> EntityId {
    EntityId::new("0123456789abcdef", pid, 1_000 + u64::from(pid))
}

fn process(pid: u32) -> Process {
    Process {
        entity_id: entity(pid),
        pid,
        executable: format!("/usr/bin/p{pid}"),
        args: vec![format!("p{pid}"), "--flag".into()],
        parent: None,
        exit_code: None,
    }
}

fn exec_at(at: Timestamp, pid: u32) -> Event {
    Event::process_exec(
        at,
        EventId::new_at(at),
        process(pid),
        None,
        Lineage::new(vec![Tag::Agent]),
    )
}

fn exit_at(at: Timestamp, pid: u32) -> Event {
    Event::process_exit(
        at,
        EventId::new_at(at),
        process(pid),
        None,
        Lineage::new(vec![]),
    )
}

fn alert_at(at: Timestamp, pid: u32) -> Event {
    Event::policy_match(
        at,
        EventId::new_at(at),
        process(pid),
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

struct Fixture {
    dir: tempfile::TempDir,
    clock: Arc<FakeClock>,
    store: Store,
}

fn fixture_with(now: &str, retention_days: u32, max_bytes: u64) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(FakeClock::new(ts(now)));
    let store = Store::open(
        StoreConfig {
            dir: dir.path().join("store"),
            retention_days,
            max_bytes,
        },
        clock.clone(),
    )
    .unwrap();
    Fixture { dir, clock, store }
}

fn fixture(now: &str) -> Fixture {
    fixture_with(now, 30, u64::MAX)
}

fn day_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("events-") && n.ends_with(".db"))
        .collect();
    v.sort();
    v
}

/// Total bytes of one day's db, wal and shm.
fn day_bytes(dir: &Path, day: &str) -> u64 {
    ["", "-wal", "-shm"]
        .iter()
        .filter_map(|sfx| std::fs::metadata(dir.join(format!("events-{day}.db{sfx}"))).ok())
        .map(|m| m.len())
        .sum()
}

/// Writes `n` exec events for `day` (noon UTC) with the clock set to that day.
fn fill_day(f: &Fixture, day: &str, n: u32) -> Vec<EventId> {
    let at = ts(&format!("{day}T12:00:00Z"));
    f.clock.set(at);
    let h = f.store.handle();
    let mut ids = Vec::new();
    for i in 0..n {
        let e = exec_at(at, 100 + i);
        ids.push(e.event.id);
        assert_eq!(h.submit(e), SubmitResult::Queued);
    }
    f.store.flush();
    ids
}

#[test]
fn writes_go_to_utc_day_file() {
    let f = fixture("2026-11-24T23:59:30Z");
    let h = f.store.handle();
    h.submit(exec_at(ts("2026-11-24T23:59:31Z"), 10));
    f.store.flush();
    let sdir = f.dir.path().join("store");
    assert_eq!(day_files(&sdir), ["events-2026-11-24.db"]);

    f.clock.set(ts("2026-11-25T00:00:05Z"));
    h.submit(exec_at(ts("2026-11-25T00:00:05Z"), 11));
    f.store.flush();
    assert_eq!(
        day_files(&sdir),
        ["events-2026-11-24.db", "events-2026-11-25.db"]
    );
}

#[test]
fn wal_mode_enabled() {
    let f = fixture("2026-11-24T10:00:00Z");
    f.store
        .handle()
        .submit(exec_at(ts("2026-11-24T10:00:00Z"), 10));
    f.store.flush();
    let path = f.dir.path().join("store/events-2026-11-24.db");
    let conn = rusqlite::Connection::open(path).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

/// Closes `f`'s store (checkpointing every file) and reopens the same
/// directory with a different retention policy.
fn reopen(f: Fixture, retention_days: u32, max_bytes: u64) -> Fixture {
    let Fixture { dir, clock, store } = f;
    drop(store);
    let store = Store::open(
        StoreConfig {
            dir: dir.path().join("store"),
            retention_days,
            max_bytes,
        },
        clock.clone(),
    )
    .unwrap();
    Fixture { dir, clock, store }
}

#[test]
fn retention_deletes_whole_oldest_files_by_days() {
    let f = fixture("2026-11-15T12:00:00Z");
    let mut ids = Vec::new();
    for d in 15..=25 {
        ids.push(fill_day(&f, &format!("2026-11-{d}"), 2)[0]);
    }
    assert_eq!(day_files(&f.dir.path().join("store")).len(), 11);

    f.clock.set(ts("2026-11-25T13:00:00Z"));
    let f = reopen(f, 3, u64::MAX);
    let deleted = f.store.retention_sweep().unwrap();
    assert_eq!(deleted.len(), 7);

    // Today and the 3 previous days stay; nothing older.
    assert_eq!(
        day_files(&f.dir.path().join("store")),
        [
            "events-2026-11-22.db",
            "events-2026-11-23.db",
            "events-2026-11-24.db",
            "events-2026-11-25.db"
        ]
    );
    assert!(f.store.get_event(&ids[0]).is_none(), "day 15 is gone");
    assert!(f.store.get_event(&ids[10]).is_some(), "today is kept");
    // Whole files only: no -wal/-shm orphans left behind.
    let leftovers: Vec<_> = std::fs::read_dir(f.dir.path().join("store"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains("2026-11-15"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn retention_never_deletes_todays_file() {
    let f = fixture("2026-11-24T12:00:00Z");
    fill_day(&f, "2026-11-24", 2);
    fill_day(&f, "2026-11-25", 2);
    // retention 0 and a 1-byte cap would delete everything but today.
    let f = reopen(f, 0, 1);
    f.store.retention_sweep().unwrap();
    assert_eq!(
        day_files(&f.dir.path().join("store")),
        ["events-2026-11-25.db"]
    );
}

#[test]
fn size_cap_evicts_oldest_day_first() {
    // Fill 5 days with no cap, measure a day, then reopen the same directory
    // with a cap of 2.5 days of data.
    let f = fixture("2026-11-21T12:00:00Z");
    for d in 21..=25 {
        fill_day(&f, &format!("2026-11-{d}"), 300);
    }
    let sdir = f.dir.path().join("store");
    let Fixture { dir, clock, store } = f;
    drop(store); // closes every connection and checkpoints the WAL
    let one_day = day_bytes(&sdir, "2026-11-23");
    assert!(one_day > 0);
    let cap = one_day * 5 / 2;

    clock.set(ts("2026-11-25T13:00:00Z"));
    let store = Store::open(
        StoreConfig {
            dir: sdir.clone(),
            retention_days: 30,
            max_bytes: cap,
        },
        clock.clone(),
    )
    .unwrap();
    let deleted = store.retention_sweep().unwrap();
    assert!(!deleted.is_empty());
    let left = day_files(&sdir);
    assert_eq!(
        left.last().map(String::as_str),
        Some("events-2026-11-25.db"),
        "today survives"
    );
    // Eviction is oldest-first: what remains is a contiguous suffix of days.
    let all = [
        "events-2026-11-21.db",
        "events-2026-11-22.db",
        "events-2026-11-23.db",
        "events-2026-11-24.db",
        "events-2026-11-25.db",
    ];
    assert_eq!(left, all[all.len() - left.len()..]);
    assert!(left.len() < 5);
    let total: u64 = left
        .iter()
        .map(|n| day_bytes(&sdir, &n["events-".len()..n.len() - ".db".len()]))
        .sum();
    assert!(total <= cap, "total {total} > cap {cap}");
    drop(dir);
}

#[test]
fn backpressure_drops_telemetry_never_alerts() {
    let f = fixture("2026-11-24T10:00:00Z");
    let at = ts("2026-11-24T10:00:00Z");
    let h = f.store.handle();
    f.store.pause_writer();

    let mut queued_execs = 0u64;
    let mut dropped = 0u64;
    for i in 0..70_000u32 {
        match h.submit(exec_at(at, i)) {
            SubmitResult::Queued => queued_execs += 1,
            SubmitResult::DroppedTelemetry => dropped += 1,
            SubmitResult::DroppedAlert => panic!("exec reported as alert drop"),
        }
    }
    let mut alert_ids = Vec::new();
    for i in 0..10u32 {
        let e = alert_at(at, 90_000 + i);
        alert_ids.push(e.event.id);
        assert_eq!(h.submit(e), SubmitResult::Queued);
    }
    assert_eq!(queued_execs, 65_536);
    assert_eq!(dropped, 70_000 - 65_536);

    f.store.resume_writer();
    f.store.flush();

    for id in &alert_ids {
        assert!(f.store.get_event(id).is_some(), "alert {id} lost");
    }
    assert_eq!(f.store.dropped_telemetry(), 70_000 - queued_execs);
    assert_eq!(f.store.dropped_alerts(), 0);

    let conn = rusqlite::Connection::open(f.dir.path().join("store/events-2026-11-24.db")).unwrap();
    let execs: i64 = conn
        .query_row("SELECT count(*) FROM events WHERE kind='exec'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let alerts: i64 = conn
        .query_row(
            "SELECT count(*) FROM events WHERE kind='policy_match'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(execs as u64, queued_execs);
    assert_eq!(alerts, 10);
    assert_eq!(f.store.dropped_telemetry(), 70_000 - execs as u64);
}

#[test]
fn alert_queue_overflow_is_counted_not_silent() {
    let f = fixture("2026-11-24T10:00:00Z");
    let at = ts("2026-11-24T10:00:00Z");
    let h = f.store.handle();
    f.store.pause_writer();
    let mut dropped = 0;
    for i in 0..10_005u32 {
        if h.submit(alert_at(at, i)) == SubmitResult::DroppedAlert {
            dropped += 1;
        }
    }
    assert_eq!(dropped, 5);
    assert_eq!(f.store.dropped_alerts(), 5);
    assert_eq!(f.store.dropped_telemetry(), 0);
    f.store.resume_writer();
    f.store.flush();
}

#[test]
fn get_event_by_uuid_v7_finds_day_file() {
    let f = fixture("2026-11-24T10:00:00Z");
    let h = f.store.handle();
    let e1 = exec_at(ts("2026-11-24T10:00:00Z"), 10);
    f.clock.set(ts("2026-11-25T01:00:00Z"));
    let e2 = alert_at(ts("2026-11-25T01:00:00Z"), 11);
    h.submit(e1.clone());
    h.submit(e2.clone());
    f.store.flush();

    assert_eq!(f.store.get_event(&e1.event.id), Some(e1));
    assert_eq!(f.store.get_event(&e2.event.id), Some(e2));
    // A well-formed id for a day with no file, and for a day with a file
    // but no such row.
    let none_day = EventId::new_at(ts("2026-01-01T00:00:00Z"));
    assert_eq!(f.store.get_event(&none_day), None);
    let none_row = EventId::new_at(ts("2026-11-24T10:00:01Z"));
    assert_eq!(f.store.get_event(&none_row), None);
}

#[test]
fn process_lookup_across_midnight() {
    let f = fixture("2026-11-24T23:59:00Z");
    let h = f.store.handle();
    h.submit(exec_at(ts("2026-11-24T23:59:00Z"), 42));
    f.store.flush();

    f.clock.set(ts("2026-11-25T00:01:00Z"));
    h.submit(exit_at(ts("2026-11-25T00:01:00Z"), 42));
    f.store.flush();

    let row = f
        .store
        .process(&entity(42))
        .expect("found in yesterday's file");
    assert_eq!(row.entity_id, entity(42));
    assert_eq!(row.pid, 42);
    assert_eq!(row.start_ns, 1_042);
    assert_eq!(row.exe, "/usr/bin/p42");
    assert_eq!(row.args, ["p42", "--flag"]);
    assert_eq!(row.tags, [Tag::Agent]);
    assert_eq!(row.first_seen, ts("2026-11-24T23:59:00Z"));
    assert!(f.store.process(&entity(43)).is_none());
}

#[test]
fn process_row_last_seen_follows_exit_same_day() {
    let f = fixture("2026-11-24T10:00:00Z");
    let h = f.store.handle();
    h.submit(exec_at(ts("2026-11-24T10:00:00Z"), 7));
    h.submit(exit_at(ts("2026-11-24T10:00:09Z"), 7));
    f.store.flush();
    let row = f.store.process(&entity(7)).unwrap();
    assert_eq!(row.first_seen, ts("2026-11-24T10:00:00Z"));
    assert_eq!(row.last_seen, ts("2026-11-24T10:00:09Z"));
}

fn with_id(mut e: Event, id: &str) -> Event {
    e.event.id = id.parse().unwrap();
    e
}

#[test]
fn old_id_alert_survives_sweep_and_is_retrievable() {
    let f = fixture_with("2026-11-24T12:00:00Z", 30, u64::MAX);
    let h = f.store.handle();
    // 40 days before "today", retention 30.
    let e = alert_at(ts("2026-10-15T12:00:00Z"), 5);
    let id = e.event.id;
    assert_eq!(h.submit(e.clone()), SubmitResult::Queued);
    f.store.flush();
    assert_eq!(f.store.get_event(&id), Some(e.clone()));
    assert_eq!(f.store.dropped_alerts(), 0);
    f.store.retention_sweep().unwrap();
    assert_eq!(
        f.store.get_event(&id),
        Some(e),
        "survives an explicit sweep"
    );
}

#[test]
fn old_id_alert_survives_size_cap_sweep() {
    let f = fixture_with("2026-11-24T12:00:00Z", 30, 1);
    let e = alert_at(ts("2026-01-15T12:00:00Z"), 5);
    let id = e.event.id;
    f.store.handle().submit(e.clone());
    f.store.flush();
    f.store.retention_sweep().unwrap();
    assert_eq!(f.store.get_event(&id), Some(e));
    assert_eq!(f.store.dropped_alerts(), 0);
}

#[test]
fn in_retention_old_id_alert_survives_size_cap_without_recreating_its_day_file() {
    let f = fixture_with("2026-11-24T12:00:00Z", 30, 1);
    let e = alert_at(ts("2026-11-19T12:00:00Z"), 5);
    let id = e.event.id;
    f.store.handle().submit(e.clone());
    f.store.flush();
    f.store.retention_sweep().unwrap();
    assert_eq!(f.store.get_event(&id), Some(e));
    assert_eq!(f.store.dropped_alerts(), 0);
    assert_eq!(
        day_files(&f.dir.path().join("store")),
        ["events-2026-11-24.db"]
    );
}

#[test]
fn future_id_alert_found_after_the_clock_advances_a_day() {
    let f = fixture_with("2026-11-24T12:00:00Z", 30, u64::MAX);
    let e = alert_at(ts("2027-06-01T12:00:00Z"), 5);
    let id = e.event.id;
    f.store.handle().submit(e.clone());
    f.store.flush();
    f.clock.set(ts("2026-11-25T01:00:00Z"));
    assert_eq!(f.store.get_event(&id), Some(e));
    assert_eq!(f.store.handle().writer_failures(), 0);
}

#[test]
fn future_id_alert_is_clamped_to_today_and_retrievable() {
    let f = fixture_with("2026-11-24T12:00:00Z", 0, u64::MAX);
    let e = alert_at(ts("2027-06-01T12:00:00Z"), 5);
    let id = e.event.id;
    f.store.handle().submit(e.clone());
    f.store.flush();
    assert_eq!(f.store.get_event(&id), Some(e));
    assert_eq!(
        day_files(&f.dir.path().join("store")),
        ["events-2026-11-24.db"]
    );
}

#[test]
fn out_of_range_event_id_cannot_panic_or_hang_the_store() {
    let id = "ffffffff-ffff-7fff-bfff-ffffffffffff";
    let f = fixture("2026-11-24T12:00:00Z");
    let e = with_id(alert_at(ts("2026-11-24T12:00:00Z"), 5), id);
    let eid = e.event.id;
    f.store.handle().submit(e.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        f.store.flush();
        let got = f.store.get_event(&eid);
        let _ = tx.send((got, f.store.writer_failures()));
        f
    });
    let (got, failures) = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("flush hung");
    assert_eq!(got, Some(e));
    assert_eq!(failures, 0);
    drop(t.join().unwrap());
}

#[test]
fn symlinked_day_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let sdir = dir.path().join("store");
    std::fs::create_dir(&sdir).unwrap();
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"").unwrap();
    std::os::unix::fs::symlink(&victim, sdir.join("events-2026-11-24.db")).unwrap();
    let clock = Arc::new(FakeClock::new(ts("2026-11-24T12:00:00Z")));
    let r = Store::open(
        StoreConfig {
            dir: sdir,
            retention_days: 30,
            max_bytes: u64::MAX,
        },
        clock,
    );
    assert!(r.is_err(), "symlink must be refused");
    assert_eq!(
        std::fs::metadata(&victim).unwrap().len(),
        0,
        "victim untouched"
    );
}

#[test]
fn existing_loose_store_dir_is_tightened_to_0700() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let sdir = dir.path().join("store");
    std::fs::create_dir(&sdir).unwrap();
    std::fs::set_permissions(&sdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let clock = Arc::new(FakeClock::new(ts("2026-11-24T12:00:00Z")));
    let _s = Store::open(
        StoreConfig {
            dir: sdir.clone(),
            retention_days: 30,
            max_bytes: u64::MAX,
        },
        clock,
    )
    .unwrap();
    let mode = std::fs::metadata(&sdir).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o700);
}
