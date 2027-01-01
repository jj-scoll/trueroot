use std::{path::Path, sync::Arc, time::Duration};

use jiff::{SignedDuration, Timestamp};
use trueroot::{
    clock::{Clock, FakeClock},
    coverage::{CoverageTracker, Snapshot},
    sink_queue::event_bytes,
    store::{QUEUE_BYTES, Store, StoreConfig, SubmitResult},
};
use trueroot_events::{
    EntityId, Event, EventId, Lineage, Process, Tag, UserspaceDrops,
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
    // An ordinary backlog is bounded by number, not by size.
    assert!(65_536 * event_bytes(&exec_at(at, 69_999)) <= QUEUE_BYTES);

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

const MIB: u64 = 1 << 20;
const AT: &str = "2026-11-24T10:00:00Z";
/// What the store may take beyond `max_bytes` for a moment: a WAL of 16 MiB,
/// and a batch, which is in the WAL and in the database until the next reset.
const OVERSHOOT: u64 = 20 * MIB;

/// Every file in the store directory: databases, WALs and shared memory.
fn store_bytes(f: &Fixture) -> u64 {
    std::fs::read_dir(f.dir.path().join("store"))
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum()
}

fn padded(mut e: Event) -> Event {
    e.process.as_mut().unwrap().args.push("x".repeat(1_000));
    e
}

/// Submits `n` events with about 1 KiB of arguments each in batches of at most
/// 200, and returns the largest store size seen after a batch.
fn submit_all(f: &Fixture, n: u32, event: impl Fn(u32) -> Event) -> u64 {
    let h = f.store.handle();
    let mut peak = 0;
    for i in 0..n {
        h.submit(padded(event(i)));
        if i % 200 == 199 || i + 1 == n {
            f.store.flush();
            peak = peak.max(store_bytes(f));
        }
    }
    peak
}

/// A telemetry flood: execs of processes 1 000 and up, a millisecond apart.
fn flood(f: &Fixture, n: u32) -> u64 {
    let at = f.clock.now_utc();
    submit_all(f, n, |i| {
        exec_at(at + SignedDuration::from_millis(i.into()), 1_000 + i)
    })
}

/// `n` alerts, about processes 100 000 and up.
fn alerts(f: &Fixture, n: u32) -> u64 {
    let at = f.clock.now_utc();
    submit_all(f, n, |i| alert_at(at, 100_000 + i))
}

/// Stored events of `kind` in one day's file, read as a second connection.
fn count(f: &Fixture, day: &str, kind: &str) -> u64 {
    let db = f.dir.path().join(format!("store/events-{day}.db"));
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row("SELECT count(*) FROM events WHERE kind = ?1", [kind], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap() as u64
}

/// Pages of one day's database, those still in the WAL included.
fn pages(f: &Fixture, day: &str) -> u64 {
    let db = f.dir.path().join(format!("store/events-{day}.db"));
    rusqlite::Connection::open(db)
        .unwrap()
        .pragma_query_value(None, "page_count", |r| r.get::<_, i64>(0))
        .unwrap() as u64
}

/// SQLite keeps at most 1,002 bytes of a row in the tree of a `WITHOUT ROWID`
/// table with 4 KiB pages. The rest goes to an overflow page that no other row
/// shares, so each event of more than that cost a whole page, on disk and in
/// every write.
#[test]
fn an_event_over_1_kib_does_not_take_a_page_of_its_own() {
    let f = fixture(AT);
    let at = f.clock.now_utc();
    let event = |i: u32| exit_at(at + SignedDuration::from_millis(i.into()), 1);
    let json = serde_json::to_string(&padded(event(0))).unwrap().len();
    assert!((1_002..2_000).contains(&json), "{json} bytes");
    submit_all(&f, 2_000, event);
    assert_eq!(count(&f, "2026-11-24", "exit"), 2_000);
    let pages = pages(&f, "2026-11-24");
    assert!(pages < 2_000, "{pages} pages for 2000 events");
}

#[test]
fn one_busy_day_stays_within_the_size_limit() {
    let f = fixture_with(AT, 30, 16 * MIB);
    let peak = flood(&f, 10_000);
    println!("peak {peak}, limit {}", 16 * MIB);
    assert!(
        peak <= 16 * MIB + OVERSHOOT,
        "store reached {peak} bytes with a limit of {}",
        16 * MIB
    );
    assert!(f.store.store_degraded(), "the loss is visible");
    // Every event is either stored or counted, and the oldest are the ones
    // stored: a flood does not erase what came before it.
    let stored = count(&f, "2026-11-24", "exec");
    assert!(stored > 0 && f.store.dropped_telemetry() > 0);
    assert_eq!(stored + f.store.dropped_telemetry(), 10_000);
    assert!(f.store.process(&entity(1_000)).is_some());
}

/// Alerts keep being stored past the point where telemetry stopped, then at
/// the expense of stored telemetry, newest first; only with none left are new
/// alerts dropped, and the stored ones stay.
#[test]
fn alerts_outlast_telemetry_at_the_size_limit() {
    let f = fixture_with(AT, 30, 16 * MIB);
    let h = f.store.handle();
    let at = ts(AT);
    let early = alert_at(at, 1);
    h.submit(early.clone());
    // The process of the early alert, and one no alert is about.
    h.submit(exec_at(at, 1));
    h.submit(exec_at(at, 2));
    f.store.flush();
    let mut peak = flood(&f, 5_000);
    let flooded = count(&f, "2026-11-24", "exec");

    let (mut sent, mut telemetry_left, mut partly) = (1, flooded, false);
    while f.store.dropped_alerts() == 0 {
        assert!(sent < 20_000, "alerts are never refused: is there a limit?");
        peak = peak.max(alerts(&f, 100));
        sent += 100;
        let left = count(&f, "2026-11-24", "exec");
        if left < telemetry_left && !partly {
            let db = pages(&f, "2026-11-24") * 4096;
            assert!(
                db + MIB / 8 >= 16 * MIB,
                "deleted at {db}: the WAL had room"
            );
        }
        if left < telemetry_left && left > 0 {
            partly = true;
            assert!(f.store.dropped_alerts() == 0, "telemetry gives way first");
            assert!(
                f.store.process(&entity(1_000)).is_some(),
                "the newest telemetry goes first"
            );
        }
        telemetry_left = left;
    }
    println!("peak {peak}, limit {}, alerts sent {sent}", 16 * MIB);
    assert!(partly, "telemetry went in steps");
    assert_eq!(
        telemetry_left, 0,
        "no alert is lost while telemetry is left"
    );
    assert!(peak <= 16 * MIB + OVERSHOOT, "store reached {peak} bytes");

    // Nothing is lost uncounted, and readers still work.
    assert_eq!(
        count(&f, "2026-11-24", "policy_match") + f.store.dropped_alerts(),
        sent
    );
    assert_eq!(f.store.dropped_telemetry(), 5_002);
    assert_eq!(f.store.get_event(&early.event.id), Some(early));
    assert!(f.store.process(&entity(1)).is_some(), "an alert's process");
    assert!(f.store.process(&entity(2)).is_none());
    assert_eq!(f.store.writer_failures(), 0);

    // The next day has room: the full day goes, telemetry resumes.
    f.clock.set(ts("2026-11-25T00:01:00Z"));
    let next = alert_at(ts("2026-11-25T00:01:00Z"), 7);
    h.submit(next.clone());
    f.store.flush();
    f.store.retention_sweep().unwrap();
    assert!(!f.store.store_degraded());
    let e = exec_at(ts("2026-11-25T00:01:01Z"), 8);
    assert_eq!(h.submit(e.clone()), SubmitResult::Queued);
    f.store.flush();
    assert!(f.store.get_event(&e.event.id).is_some());
    assert!(f.store.get_event(&next.event.id).is_some());
}

/// Alerts alone can fill the store. Deleting telemetry for them is a loss, so
/// the store reads degraded even if no new telemetry was refused.
#[test]
fn telemetry_deleted_for_alerts_degrades_the_store() {
    let f = fixture_with(AT, 30, 16 * MIB);
    flood(&f, 500);
    while f.store.dropped_telemetry() == 0 {
        assert!(!f.store.store_degraded());
        assert_eq!(f.store.dropped_alerts(), 0, "telemetry goes first");
        alerts(&f, 200);
    }
    assert!(f.store.store_degraded());
}

#[test]
fn older_day_files_go_before_todays_telemetry_is_refused() {
    let f = fixture_with(AT, 30, 32 * MIB);
    let files = || day_files(&f.dir.path().join("store"));
    flood(&f, 500);
    f.clock.set(ts("2026-11-25T10:00:00Z"));
    flood(&f, 500);
    assert_eq!(files().len(), 2);
    let mut n = 500;
    while files().len() == 2 {
        assert!(n < 20_000, "the older file is never deleted");
        flood(&f, 200);
        n += 200;
    }
    assert_eq!(files(), ["events-2026-11-25.db"]);
    assert_eq!(f.store.dropped_telemetry(), 0);
    assert_eq!(count(&f, "2026-11-25", "exec"), n);
}

/// A clock set back leaves a file dated in the future. It counts, and gives
/// way like an old one, or it would keep telemetry off until its day.
#[test]
fn a_future_dated_file_gives_way_to_today() {
    let f = fixture_with("2026-11-28T10:00:00Z", 30, 16 * MIB);
    flood(&f, 4_000);
    assert!(f.store.store_degraded());
    f.clock.set(ts(AT));
    f.store.retention_sweep().unwrap();
    assert!(!f.store.store_degraded(), "telemetry resumes");
    let peak = flood(&f, 4_000);
    assert!(peak <= 16 * MIB + OVERSHOOT, "store reached {peak} bytes");
    assert_eq!(
        day_files(&f.dir.path().join("store")),
        ["events-2026-11-24.db"]
    );
    assert!(count(&f, "2026-11-24", "exec") > 500);
}

#[test]
fn a_store_opened_over_the_limit_does_not_grow() {
    let f = fixture_with(AT, 30, u64::MAX);
    flood(&f, 2_000);
    let f = reopen(f, 30, 4 * MIB);
    let before = pages(&f, "2026-11-24");
    assert!(store_bytes(&f) > 4 * MIB);
    let h = f.store.handle();
    h.submit(exec_at(ts(AT), 5));
    f.store.flush();
    assert_eq!(f.store.dropped_telemetry(), 1);
    alerts(&f, 1_000);
    assert_eq!(f.store.dropped_alerts(), 0);
    assert_eq!(count(&f, "2026-11-24", "policy_match"), 1_000);
    // The new rows went into the space of deleted ones.
    assert!(f.store.dropped_telemetry() > 1);
    assert_eq!(pages(&f, "2026-11-24"), before);
}

/// A reader keeps the WAL from being reset. The limit still holds, and
/// telemetry resumes the same day once the reader is gone.
#[test]
fn a_reader_holding_the_wal_cannot_push_the_store_past_the_limit() {
    let f = fixture_with(AT, 30, 24 * MIB);
    let h = f.store.handle();
    h.submit(exec_at(ts(AT), 5));
    f.store.flush();
    let reader = hold_snapshot(&f, "2026-11-24");
    let held = |r: &rusqlite::Connection| {
        r.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(held(&reader), 1);

    // Telemetry until it stops, then alerts until they do.
    let mut peak = flood(&f, 6_000);
    assert!(f.store.store_degraded());
    peak = peak.max(alerts(&f, 6_000));
    println!("peak {peak}, limit {}", 24 * MIB);
    assert!(peak <= 24 * MIB + OVERSHOOT, "store reached {peak} bytes");
    assert_eq!(held(&reader), 1, "the reader keeps its snapshot");
    drop(reader);

    let stored = count(&f, "2026-11-24", "policy_match");
    assert_eq!(stored + f.store.dropped_alerts(), 6_000);
    f.store.retention_sweep().unwrap();
    let after = store_bytes(&f);
    assert!(after < peak, "the WAL is given back: {peak} -> {after}");
}

/// Runs the daemon's coverage loop against the store for `secs` seconds, one
/// tick a second, with `load` before each. Returns the events it emitted.
fn coverage_loop(f: &Fixture, secs: u32, load: impl Fn(u32)) -> u64 {
    let h = f.store.handle();
    let clock: Arc<dyn Clock> = f.clock.clone();
    let mut tracker = CoverageTracker::new(std::time::Duration::from_secs(60), clock);
    let mut emitted = 0;
    for i in 0..secs {
        f.clock
            .set(f.clock.now_utc() + SignedDuration::from_secs(1));
        load(i);
        let event = tracker.tick(Snapshot {
            tier: "T2".into(),
            store_degraded: h.store_degraded(),
            store_full: h.store_degraded(),
            userspace_drops: UserspaceDrops {
                telemetry: h.dropped_telemetry(),
                alerts: h.dropped_alerts(),
                processes_forgotten: 0,
            },
            ..Snapshot::default()
        });
        if let Some(e) = event {
            h.submit(e);
            emitted += 1;
        }
        f.store.flush();
    }
    emitted
}

/// While telemetry is refused, the daemon's own reports must not use up the
/// space kept for alerts.
#[test]
fn coverage_of_a_degraded_store_leaves_the_alert_reserve() {
    let f = fixture_with(AT, 30, 16 * MIB);
    flood(&f, 5_000);
    assert!(f.store.store_degraded());
    let h = f.store.handle();
    let stored = count(&f, "2026-11-24", "exec");
    let emitted = coverage_loop(&f, 600, |i| {
        h.submit(exec_at(f.clock.now_utc(), 50_000 + i));
    });
    assert_eq!(emitted, 10, "one a minute");
    assert_eq!(count(&f, "2026-11-24", "coverage"), emitted);
    assert_eq!(count(&f, "2026-11-24", "exec"), stored);
}

/// While the store cannot write, its queue is bounded by memory too: large
/// telemetry fills it before 65,536 events do. Alerts then take the place of
/// queued telemetry, so none is refused.
#[test]
fn the_queue_is_bounded_by_bytes_and_alerts_go_first() {
    let f = fixture(AT);
    f.store.pause_writer();
    let h = f.store.handle();
    let mut big = exec_at(ts(AT), 1);
    big.process.as_mut().unwrap().args = vec![String::new(); 512];
    let size = event_bytes(&big);
    let room = QUEUE_BYTES / size;
    let mut oldest = big.clone();
    oldest.event.id = EventId::new_at(ts(AT));
    let queued = (0..room + 100)
        .filter(|i| {
            let e = if *i == 0 { &oldest } else { &big };
            h.submit(e.clone()) == SubmitResult::Queued
        })
        .count();
    assert_eq!(queued, room, "{size} bytes each");
    assert_eq!(f.store.dropped_telemetry(), 100);
    for _ in 0..500 {
        assert_eq!(h.submit(alert_at(ts(AT), 2)), SubmitResult::Queued);
    }
    assert_eq!(f.store.dropped_alerts(), 0);
    let made_way = f.store.dropped_telemetry() - 100;
    let need = 500 * event_bytes(&alert_at(ts(AT), 2)) / size;
    assert!((1..=need as u64 + 1).contains(&made_way), "{made_way}");
    f.store.resume_writer();
    f.store.flush();
    assert_eq!(count(&f, "2026-11-24", "policy_match"), 500);
    assert!(
        f.store.get_event(&oldest.event.id).is_none(),
        "it went first"
    );
}

/// A store full of alerts refuses coverage events too. That is no lost alert,
/// and it must not make the next event due.
#[test]
fn refused_coverage_does_not_feed_itself() {
    let f = fixture_with(AT, 30, 4 * MIB);
    let mut sent = 0;
    while f.store.dropped_alerts() == 0 {
        assert!(sent < 20_000, "alerts are never refused");
        alerts(&f, 200);
        sent += 200;
    }
    // Fill what a batch of alerts no longer fits into.
    let h = f.store.handle();
    let full = f.store.dropped_alerts();
    while f.store.dropped_alerts() < full + 3 {
        h.submit(padded(alert_at(ts(AT), 7)));
        f.store.flush();
    }
    let before = f.store.dropped_alerts();
    let emitted = coverage_loop(&f, 600, |_| {});
    assert_eq!(emitted, 10, "one a minute");
    assert_eq!(f.store.dropped_alerts(), before, "no alert was lost");
    assert!(
        f.store.dropped_coverage() > 0,
        "but the refusals are counted"
    );
    assert_eq!(
        count(&f, "2026-11-24", "coverage") + f.store.dropped_coverage(),
        emitted
    );
}

/// Opens a second connection on a day's file and starts a read, so that the
/// WAL cannot be reset until the connection is dropped.
fn hold_snapshot(f: &Fixture, day: &str) -> rusqlite::Connection {
    let db = f.dir.path().join(format!("store/events-{day}.db"));
    let reader = rusqlite::Connection::open(db).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    reader
        .query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0))
        .unwrap();
    reader
}

/// While a reader holds a snapshot the WAL grows; when it leaves, the WAL is
/// copied into the database and counts twice until it is emptied. That must
/// cost neither an older day nor today's telemetry.
fn end_of_a_long_read(limit: u64, older_alerts: u32, read_until: u64) {
    let f = fixture_with(AT, 30, limit);
    if older_alerts > 0 {
        alerts(&f, older_alerts);
        f.clock.set(ts("2026-11-25T10:00:00Z"));
    }
    let days = day_files(&f.dir.path().join("store"));
    let today = f.clock.now_utc().to_string()[..10].to_string();
    let mut n = 200;
    flood(&f, n);
    let reader = hold_snapshot(&f, &today);
    while store_bytes(&f) < read_until {
        flood(&f, 200);
        n += 200;
    }
    let wal = f.dir.path().join(format!("store/events-{today}.db-wal"));
    let twice = store_bytes(&f) + wal.metadata().unwrap().len();
    assert!(
        twice > limit / 8 * 7,
        "the test must reach the limit: {twice}"
    );
    drop(reader);
    for _ in 0..4 {
        flood(&f, 40);
        n += 40;
    }
    println!("limit {limit}, {twice} at most, now {}", store_bytes(&f));
    // The content fits, so nothing has to go.
    let kept = day_files(&f.dir.path().join("store"));
    assert!(
        days.iter().all(|d| kept.contains(d)),
        "{days:?} -> {kept:?}"
    );
    assert_eq!(
        count(&f, "2026-11-24", "policy_match"),
        u64::from(older_alerts)
    );
    assert_eq!(f.store.dropped_telemetry(), 0);
    assert!(!f.store.store_degraded());
    assert_eq!(count(&f, &today, "exec"), u64::from(n));
}

#[test]
fn an_older_day_survives_the_end_of_a_long_read() {
    end_of_a_long_read(64 * MIB, 3_500, 44 * MIB);
}

#[test]
fn telemetry_goes_on_after_the_end_of_a_long_read() {
    end_of_a_long_read(48 * MIB, 0, 32 * MIB);
}

/// Making room tries to empty the WAL. With a reader still open that cannot
/// work, and the writer must not wait for it (SQLite's busy timeout is 5 s).
#[test]
fn an_open_reader_does_not_block_making_room() {
    let f = fixture_with(AT, 30, 24 * MIB);
    alerts(&f, 200);
    f.clock.set(ts("2026-11-25T10:00:00Z"));
    flood(&f, 200);
    let reader = hold_snapshot(&f, "2026-11-25");
    flood(&f, 6_000);
    assert!(f.store.store_degraded());
    while f.store.dropped_alerts() == 0 {
        alerts(&f, 200);
    }
    let start = std::time::Instant::now();
    for _ in 0..20 {
        alerts(&f, 1);
    }
    let took = start.elapsed();
    println!("20 batches at the limit: {took:?}");
    assert!(took.as_secs() < 25, "the writer waited: {took:?}");
    drop(reader);
}

/// Three alerts on the 21st, telemetry and coverage on the 22nd, two alerts on
/// the 23rd, and today, the 25th. Reopened with a limit that asks for all
/// three older days.
fn older_days_with_alerts(retention_days: u32) -> Fixture {
    let f = fixture("2026-11-21T10:00:00Z");
    let h = f.store.handle();
    fill_day(&f, "2026-11-21", 50);
    alerts(&f, 3);
    fill_day(&f, "2026-11-22", 50);
    let mut tracker = CoverageTracker::new(std::time::Duration::from_secs(60), f.clock.clone());
    h.submit(tracker.tick(Snapshot::default()).unwrap());
    f.store.flush();
    f.clock.set(ts("2026-11-23T10:00:00Z"));
    alerts(&f, 2);
    fill_day(&f, "2026-11-25", 1);
    let f = reopen(f, retention_days, 1);
    assert_eq!(day_files(&f.dir.path().join("store")).len(), 4);
    f
}

/// Alerts that go with a day file deleted for size are counted: over several
/// days at once, without telemetry and coverage, and not as dropped.
#[test]
fn alerts_evicted_for_size_are_counted() {
    let f = older_days_with_alerts(30);
    assert_eq!(f.store.evicted_alerts(), 0);
    assert_eq!(f.store.retention_sweep().unwrap().len(), 3);
    assert_eq!(f.store.evicted_alerts(), 5);
    assert_eq!(f.store.dropped_alerts(), 0);
    f.store.retention_sweep().unwrap();
    assert_eq!(f.store.evicted_alerts(), 5, "counted once");
}

/// Old age is no loss, also when the size limit gets to the file before the
/// sweep does: a new day's first event makes room before it.
#[test]
fn alerts_past_their_retention_are_not_counted_as_evicted() {
    let f = older_days_with_alerts(2);
    // The 21st and the 22nd are too old, the 23rd is not.
    assert_eq!(f.store.retention_sweep().unwrap().len(), 3);
    assert_eq!(f.store.evicted_alerts(), 2);

    let f = older_days_with_alerts(2);
    f.store
        .handle()
        .submit(exec_at(ts("2026-11-25T12:00:01Z"), 9));
    f.store.flush();
    assert_eq!(
        day_files(&f.dir.path().join("store")),
        ["events-2026-11-25.db"]
    );
    assert_eq!(f.store.evicted_alerts(), 2);
}

/// A day that cannot be deleted still has its alerts. It is counted when it
/// goes, and the days before it are counted already.
#[test]
fn alerts_of_a_day_that_cannot_be_deleted_are_not_counted() {
    let f = older_days_with_alerts(30);
    // Deleting a directory as if it were a file fails, as root too.
    let shm = f.dir.path().join("store/events-2026-11-23.db-shm");
    std::fs::create_dir(&shm).unwrap();
    assert_eq!(f.store.retention_sweep().unwrap().len(), 2);
    assert_eq!(
        day_files(&f.dir.path().join("store")),
        ["events-2026-11-23.db", "events-2026-11-25.db"]
    );
    assert_eq!(f.store.evicted_alerts(), 3);
    std::fs::remove_dir(&shm).unwrap();
    assert_eq!(f.store.retention_sweep().unwrap().len(), 1);
    assert_eq!(f.store.evicted_alerts(), 5);
}

/// A file SQLite cannot read is deleted all the same, or the store would stay
/// over its limit. The other days are still counted.
#[test]
fn an_unreadable_day_is_evicted_uncounted() {
    let f = older_days_with_alerts(30);
    let db = f.dir.path().join("store/events-2026-11-21.db");
    std::fs::write(db, "x".repeat(20_000)).unwrap();
    assert_eq!(f.store.retention_sweep().unwrap().len(), 3);
    assert_eq!(f.store.evicted_alerts(), 2);
}

/// A day file left by a crash has its last events in the WAL only.
#[test]
fn evicted_alerts_in_a_leftover_wal_are_counted() {
    let f = fixture_with(AT, 30, 1);
    alerts(&f, 3);
    let day = |d: &str, sfx: &str| f.dir.path().join(format!("store/events-{d}.db{sfx}"));
    for sfx in ["", "-wal"] {
        std::fs::copy(day("2026-11-24", sfx), day("2026-11-20", sfx)).unwrap();
    }
    assert!(day("2026-11-20", "-wal").metadata().unwrap().len() > 0);
    assert_eq!(f.store.retention_sweep().unwrap().len(), 1);
    assert_eq!(f.store.evicted_alerts(), 3);
}

const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

/// A store that was in use on the 24th and starts again on the 25th, on a
/// clock that has boot time too. Returns the alert of the 24th.
fn restarted(retention_days: u32) -> (Fixture, EventId) {
    let f = fixture_with(AT, retention_days, u64::MAX);
    let id = store_alert(&f);
    let clock = Arc::new(FakeClock::booted(ts("2026-11-25T10:00:00Z")));
    (reopen(Fixture { clock, ..f }, retention_days, u64::MAX), id)
}

/// Stores one alert stamped with the clock's time.
fn store_alert(f: &Fixture) -> EventId {
    let e = alert_at(f.clock.now_utc(), 7);
    let id = e.event.id;
    assert_eq!(f.store.handle().submit(e), SubmitResult::Queued);
    f.store.flush();
    id
}

/// Steps the wall clock by `days` and stores an alert there, which opens that
/// day's file and sweeps.
fn step(f: &Fixture, days: i64) -> EventId {
    f.clock
        .set(f.clock.now_utc() + SignedDuration::from_hours(24 * days));
    let id = store_alert(f);
    f.store.retention_sweep().unwrap();
    id
}

fn has(f: &Fixture, id: &EventId) -> bool {
    f.store.get_event(id).is_some()
}

#[test]
fn a_clock_step_there_and_back_deletes_nothing() {
    for days in [32, -32] {
        let (f, yesterday) = restarted(30);
        let now = store_alert(&f);
        f.clock.advance(2 * HOUR);
        f.store.retention_sweep().unwrap();

        let during = step(&f, days);
        f.clock.advance(Duration::from_secs(5));
        let back = step(&f, -days);
        for _ in 0..4 {
            f.clock.advance(HOUR);
            f.store.retention_sweep().unwrap();
        }
        assert_eq!(f.store.days_deleted(), 0, "{days}");
        for id in [yesterday, now, during, back] {
            assert!(has(&f, &id), "{days}");
        }
    }
}

/// A clock that was wrong and is set right: what was stored since the start
/// under the old date is kept, older files go once the new time has lasted.
#[test]
fn a_clock_step_for_good_ages_out_only_what_is_old() {
    let (f, yesterday) = restarted(30);
    let now = store_alert(&f);
    step(&f, 40);
    f.clock.advance(HOUR - Duration::from_secs(1));
    f.store.retention_sweep().unwrap();
    assert!(has(&f, &yesterday), "kept for the first hour");

    f.clock.advance(Duration::from_secs(1));
    assert_eq!(f.store.retention_sweep().unwrap().len(), 1);
    assert_eq!(f.store.days_deleted(), 1);
    assert!(!has(&f, &yesterday));
    assert!(has(&f, &now), "an hour old, whatever its date");

    f.clock.advance(31 * DAY);
    f.store.retention_sweep().unwrap();
    assert!(!has(&f, &now), "31 days old");
}

/// Started while the clock is wrong, which nothing in the daemon can see.
#[test]
fn a_start_during_a_clock_step_deletes_nothing() {
    let f = fixture(AT);
    let id = store_alert(&f);
    let clock = Arc::new(FakeClock::booted(ts("2027-01-24T10:00:00Z")));
    let f = reopen(Fixture { clock, ..f }, 30, u64::MAX);
    step(&f, 0);
    f.clock.advance(Duration::from_secs(1800));
    step(&f, -61);
    f.clock.advance(2 * HOUR);
    f.store.retention_sweep().unwrap();
    assert_eq!(f.store.days_deleted(), 0);
    assert!(has(&f, &id));
}

#[test]
fn a_start_after_weeks_off_ages_out_after_an_hour() {
    let f = fixture(AT);
    let id = store_alert(&f);
    let clock = Arc::new(FakeClock::booted(ts("2027-01-24T10:00:00Z")));
    let f = reopen(Fixture { clock, ..f }, 30, u64::MAX);
    assert!(f.store.retention_sweep().unwrap().is_empty());
    f.clock.advance(HOUR);
    assert_eq!(f.store.retention_sweep().unwrap().len(), 1);
    assert_eq!(f.store.days_deleted(), 1);
    assert!(!has(&f, &id));
}

#[test]
fn files_age_out_on_time_on_a_host_suspended_every_night() {
    let (f, yesterday) = restarted(3);
    let now = store_alert(&f);
    for _ in 0..3 {
        assert!(f.store.retention_sweep().unwrap().is_empty());
        f.clock.advance(12 * HOUR);
        f.store.retention_sweep().unwrap();
        f.clock.suspend(12 * HOUR);
    }
    // The 28th: the 24th is four days back.
    assert_eq!(f.store.retention_sweep().unwrap().len(), 1);
    assert!(!has(&f, &yesterday) && has(&f, &now));

    f.clock.advance(40 * DAY);
    assert_eq!(f.store.retention_sweep().unwrap().len(), 1);
    assert!(!has(&f, &now));
    assert_eq!(f.store.days_deleted(), 2);
}

/// After a suspend the kernel can set both clocks ahead by what the RTC says,
/// so a wrong RTC does not show as a step between them.
#[test]
fn a_resume_with_a_wrong_rtc_deletes_nothing() {
    let (f, yesterday) = restarted(30);
    let now = store_alert(&f);
    f.clock.advance(2 * HOUR);
    f.store.retention_sweep().unwrap();

    f.clock.suspend(40 * DAY);
    f.store.retention_sweep().unwrap();
    f.clock.advance(HOUR / 2);
    step(&f, -40);
    f.clock.advance(HOUR);
    f.store.retention_sweep().unwrap();
    assert_eq!(f.store.days_deleted(), 0);
    assert!(has(&f, &yesterday) && has(&f, &now));
}

#[test]
fn files_age_out_an_hour_after_a_long_suspend() {
    let (f, yesterday) = restarted(30);
    f.clock.advance(2 * HOUR);
    f.store.retention_sweep().unwrap();
    f.clock.suspend(40 * DAY);
    assert!(f.store.retention_sweep().unwrap().is_empty());
    f.clock.advance(HOUR);
    f.store.retention_sweep().unwrap();
    assert!(!has(&f, &yesterday));
}

/// Two steps, each too small to be one, across the midnight that ages a file
/// out.
#[test]
fn small_clock_steps_add_up() {
    let (f, yesterday) = restarted(3);
    // To the 27th, 23:59.
    f.clock.advance(62 * HOUR - Duration::from_secs(60));
    for _ in 0..2 {
        assert!(f.store.retention_sweep().unwrap().is_empty());
        f.clock
            .set(f.clock.now_utc() + SignedDuration::from_secs(40));
    }
    assert!(f.store.retention_sweep().unwrap().is_empty());
    assert!(has(&f, &yesterday));
    f.clock.advance(HOUR);
    assert_eq!(f.store.retention_sweep().unwrap().len(), 1);
}

/// The size limit still deletes during a step. What it takes is recent, not
/// expired, and counted so.
#[test]
fn alerts_evicted_during_a_clock_step_are_counted() {
    let f = fixture(AT);
    alerts(&f, 3);
    f.store.flush();
    let clock = Arc::new(FakeClock::booted(ts("2026-11-25T10:00:00Z")));
    let f = reopen(Fixture { clock, ..f }, 30, 1);
    f.clock.set(ts("2027-01-24T10:00:00Z"));
    f.store.retention_sweep().unwrap();
    assert_eq!(f.store.evicted_alerts(), 3);
    assert!(f.store.days_deleted() >= 1);
}

/// "For ever", written as a number of days larger than a calendar has.
#[test]
fn an_event_is_stored_with_a_large_retention() {
    for days in [7_304_485, u32::MAX] {
        let f = fixture_with(AT, days, u64::MAX);
        let old = alert_at(ts("2020-01-01T10:00:00Z"), 1);
        f.store.handle().submit(old.clone());
        let id = store_alert(&f);
        f.store.retention_sweep().unwrap();
        assert_eq!(f.store.writer_failures(), 0);
        assert!(has(&f, &id));
        assert_eq!(f.store.get_event(&old.event.id), Some(old));
    }
}
