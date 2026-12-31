//! An event store that cannot open when the daemon starts, or whose file is
//! damaged or deleted later: it says so, keeps trying, and keeps a file that may
//! still hold events for as long as there is room.

use std::fs;
use std::os::unix::fs::{FileExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trueroot::clock::{Clock, FakeClock};
use trueroot::config::Config;
use trueroot::coverage::open_store;
use trueroot::store::{Store, StoreConfig};
use trueroot_events::{EntityId, Event, EventId, Lineage, Process};

const DAY: &str = "events-2026-12-01.db";
/// Longer than the store waits between two tries.
const LATER: Duration = Duration::from_secs(60);

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::booted("2026-12-01T10:00:00Z".parse().unwrap()))
}

fn config(state_dir: &Path) -> Config {
    Config {
        state_dir: state_dir.to_path_buf(),
        ..Config::default()
    }
}

fn exec(clock: &FakeClock, pid: u32) -> Event {
    let at = clock.now_utc();
    let process = Process {
        entity_id: EntityId::new("0123456789abcdef", pid, u64::from(pid)),
        pid,
        executable: "/usr/bin/true".into(),
        args: vec!["true".into()],
        parent: None,
        exit_code: None,
    };
    Event::process_exec(at, EventId::new_at(at), process, None, Lineage::new(vec![]))
}

/// Submits one event; whether the store has it afterwards.
fn stores(store: &Store, clock: &FakeClock, pid: u32) -> bool {
    let e = exec(clock, pid);
    let id = e.event.id;
    store.handle().submit(e);
    store.flush();
    store.get_event(&id).is_some()
}

/// The files of `dir` whose name starts with `prefix`, sorted.
fn named(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(prefix))
        .collect();
    v.sort();
    v
}

/// A day file whose first page is garbage, beside a WAL with a commit that is
/// in no other file. Returns the bytes of both.
fn corrupt_day(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let live = dir.join("live.db");
    let c = rusqlite::Connection::open(&live).unwrap();
    c.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE t (x TEXT); INSERT INTO t VALUES ('old');",
    )
    .unwrap();
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    c.execute("UPDATE t SET x = 'only in the WAL'", []).unwrap();
    // Copied while it is open, as a crash leaves it.
    let wal = fs::read(dir.join("live.db-wal")).unwrap();
    let mut db = fs::read(&live).unwrap();
    db[..4096].fill(0x5a);
    drop(c);
    for f in named(dir, "live.db") {
        fs::remove_file(f).unwrap();
    }
    assert!(wal.windows(15).any(|w| w == b"only in the WAL"));
    fs::write(dir.join(DAY), &db).unwrap();
    fs::write(dir.join(format!("{DAY}-wal")), &wal).unwrap();
    (db, wal)
}

#[test]
fn a_corrupt_day_file_is_kept_aside_and_a_new_one_started() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let dir = cfg.store_dir();
    fs::create_dir(&dir).unwrap();
    let (db, wal) = corrupt_day(&dir);
    let clock = clock();

    let (store, status) = open_store(&cfg, clock.clone());
    let store = store.unwrap_or_else(|| panic!("no event store: {:?}", status.error));
    assert!(status.open, "{:?}", status.error);
    assert!(stores(&store, &clock, 1));

    // Both files are there under a name that SQLite can open as a pair, to
    // the byte, and the status says where.
    let kept = dir.join(format!("{DAY}.corrupt-1"));
    let kept_wal = dir.join(format!("{DAY}.corrupt-1-wal"));
    assert!(fs::read(&kept).unwrap() == db, "the database was changed");
    assert!(fs::read(&kept_wal).unwrap() == wal, "the WAL was changed");
    let status = serde_json::to_value(&status).unwrap();
    assert_eq!(status["set_aside"], kept.to_str().unwrap());
}

#[test]
fn a_store_that_could_not_open_at_the_start_opens_later() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state"); // not there yet
    let clock = clock();
    let (store, status) = open_store(&config(&state), clock.clone());
    assert!(!status.open);
    let error = status.error.unwrap_or_default();
    let store = store.unwrap_or_else(|| panic!("never tried again: {error}"));
    assert!(error.contains("nothing is stored"), "{error}");
    assert!(error.contains("No such file"), "{error}");

    assert!(!stores(&store, &clock, 1));
    assert_eq!(store.dropped_telemetry(), 1, "the loss is counted");

    // The cause is gone, but tries are spaced.
    fs::create_dir(&state).unwrap();
    assert!(!stores(&store, &clock, 2));
    clock.advance(LATER);
    assert!(stores(&store, &clock, 3));
    assert_eq!(store.dropped_telemetry(), 2);
}

/// What is no corrupt database is left alone, whatever keeps it from opening.
#[test]
fn only_a_corrupt_database_is_moved() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    let dir = cfg.store_dir();
    fs::create_dir(&dir).unwrap();
    let day = dir.join(DAY);
    let clock = clock();

    // A symlink, and a directory of that name.
    let target = tmp.path().join("target");
    fs::write(&target, [0x5a; 8192]).unwrap();
    symlink(&target, &day).unwrap();
    let (store, status) = open_store(&cfg, clock.clone());
    assert!(!status.open);
    let store = store.expect("a store that tries again");
    assert!(!stores(&store, &clock, 1));
    assert_eq!(named(&dir, "events-"), [day.clone()]);
    assert_eq!(fs::read(&target).unwrap(), [0x5a; 8192]);

    fs::remove_file(&day).unwrap();
    fs::create_dir(&day).unwrap();
    clock.advance(LATER);
    assert!(!stores(&store, &clock, 2));
    assert_eq!(named(&dir, "events-"), [day.clone()]);

    fs::remove_dir(&day).unwrap();
    clock.advance(LATER);
    assert!(stores(&store, &clock, 3));
}

/// Nothing waits for a store that does not open: neither who submits nor the
/// stop, with a queue still full.
#[test]
fn a_store_that_does_not_open_holds_nobody_up() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let (store, _) = open_store(&config(&tmp.path().join("missing")), clock.clone());
    let store = store.expect("a store that tries again");
    let events: Vec<Event> = (0..20_000).map(|n| exec(&clock, n)).collect();
    let h = store.handle();
    let started = Instant::now();
    for e in events {
        h.submit(e);
    }
    drop(store);
    let took = started.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(h.dropped_telemetry(), 20_000);
}

/// A first try that a full disk ended leaves a file with a header only.
#[test]
fn a_half_made_day_file_still_gets_its_index() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = config(tmp.path());
    fs::create_dir(cfg.store_dir()).unwrap();
    let day = cfg.store_dir().join(DAY);
    let c = rusqlite::Connection::open(&day).unwrap();
    c.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
    drop(c);
    assert!(fs::metadata(&day).unwrap().len() > 0);
    drop(open_store(&cfg, clock()));
    let c = rusqlite::Connection::open(&day).unwrap();
    let n: i64 = c
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name = 'events_alert'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1);
}

fn store_config(dir: &Path, max_bytes: u64) -> StoreConfig {
    StoreConfig {
        dir: dir.to_path_buf(),
        retention_days: 7,
        max_bytes,
    }
}

/// An event whose command line has `pad` bytes.
fn big(clock: &FakeClock, pid: u32, pad: usize) -> Event {
    let mut e = exec(clock, pid);
    if let Some(p) = e.process.as_mut() {
        p.args = vec!["x".repeat(pad)];
    }
    e
}

/// Overwrites `len` bytes of `db` from `at`, in the file itself.
fn damage(db: &Path, at: u64, len: u64) {
    let f = fs::OpenOptions::new().write(true).open(db).unwrap();
    f.write_all_at(&vec![0x5a; len as usize], at).unwrap();
}

/// Everything but the first page, which is all that opening a file reads.
/// The WAL is emptied first: SQLite would read the pages from there.
fn damage_open_file(db: &Path) {
    let c = rusqlite::Connection::open(db).unwrap();
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    // This connection must not write to the file when it closes.
    let len = fs::metadata(db).unwrap().len();
    damage(db, 4096, len - 4096);
}

fn root_page(db: &Path, name: &str) -> u64 {
    let c = rusqlite::Connection::open(db).unwrap();
    let sql = "SELECT rootpage FROM sqlite_schema WHERE name = ?1";
    let page: i64 = c.query_row(sql, [name], |r| r.get(0)).unwrap();
    page as u64
}

/// SQLite opens a file with a damaged table, and says so only when it writes
/// to that table. A restart changes nothing about that.
#[test]
fn a_damaged_table_costs_no_later_event() {
    for table in ["events", "processes", "events_ts"] {
        let tmp = tempfile::tempdir().unwrap();
        let clock = clock();
        let cfg = || store_config(tmp.path(), 1 << 30);
        let store = Store::start(cfg(), clock.clone()).unwrap();
        for n in 0..500 {
            store.handle().submit(big(&clock, n, 500));
        }
        drop(store);
        let day = tmp.path().join(DAY);
        damage(&day, (root_page(&day, table) - 1) * 4096, 4096);
        let damaged = fs::read(&day).unwrap();

        let store = Store::start(cfg(), clock.clone()).unwrap();
        assert!(store.handle().status().open, "{table}: SQLite opens it");
        for n in 0..5 {
            assert!(stores(&store, &clock, 1000 + n), "{table}: event {n}");
        }
        let kept = tmp.path().join(format!("{DAY}.corrupt-1"));
        assert!(fs::read(&kept).unwrap() == damaged, "{table}: kept as is");
        let status = store.handle().status();
        assert!(status.open, "{table}: {:?}", status.error);
        assert_eq!(status.dropped_telemetry, 0, "{table}");
        assert_eq!(status.set_aside.as_deref(), kept.to_str(), "{table}");
        let gap = serde_json::to_value(&status).unwrap()["gap"].clone();
        if table == "events_ts" {
            // Read as the file is opened: there was no time without a store.
            assert!(gap.is_null(), "{table}: {gap:?}");
            continue;
        }
        let gap = gap.as_str().unwrap_or_default();
        assert!(gap.contains("damaged"), "{table}: {gap:?}");
        assert!(gap.contains("0 events not stored"), "{table}: {gap:?}");
    }
}

/// A file that is damaged under the running daemon. The first time the event
/// at hand goes into a new file; again within 30 s, something keeps breaking
/// them, and nothing is stored for as long.
#[test]
fn damage_under_a_running_store_ends_within_30_s() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let store = Store::start(store_config(tmp.path(), 1 << 30), clock.clone()).unwrap();
    let day = tmp.path().join(DAY);
    for n in 0..500 {
        store.handle().submit(big(&clock, n, 500));
    }
    store.flush();
    damage_open_file(&day);
    assert!(stores(&store, &clock, 1000), "stored in a new file");
    assert_eq!(named(tmp.path(), &format!("{DAY}.corrupt-1")).len(), 3);

    clock.advance(Duration::from_secs(1));
    damage_open_file(&day);
    assert!(!stores(&store, &clock, 1001));
    let status = store.handle().status();
    assert!(!status.open);
    let error = status.error.unwrap_or_default();
    assert!(error.contains("nothing is stored"), "{error}");
    assert!(error.contains("malformed"), "{error}");
    assert_eq!(status.dropped_telemetry, 1);
    assert!(!stores(&store, &clock, 1002));

    clock.advance(Duration::from_secs(30));
    assert!(stores(&store, &clock, 1003));
    let status = store.handle().status();
    assert!(status.open);
    assert_eq!(status.dropped_telemetry, 2);
    let gap = serde_json::to_value(&status).unwrap()["gap"].clone();
    let gap = gap.as_str().unwrap_or_default();
    assert!(
        gap.starts_with("2026-12-01T10:00:01Z to 2026-12-01T10:00:31Z, 2 events not stored: "),
        "{gap:?}"
    );
}

/// A lock another process holds is no damage.
#[test]
fn a_locked_file_is_not_moved() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let store = Store::start(store_config(tmp.path(), 1 << 30), clock.clone()).unwrap();
    assert!(stores(&store, &clock, 1));
    let c = rusqlite::Connection::open(tmp.path().join(DAY)).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(!stores(&store, &clock, 2));
    c.execute_batch("ROLLBACK").unwrap();
    assert!(stores(&store, &clock, 3));
    assert!(named(tmp.path(), &format!("{DAY}.corrupt")).is_empty());
    let status = store.handle().status();
    assert!(status.open);
    assert_eq!((status.set_aside, status.dropped_telemetry), (None, 1));
}

/// Corrupt files count toward the one size limit, and go first, the oldest of
/// them before the others.
/// Only what the store itself named is ever deleted.
#[test]
fn kept_corrupt_files_stay_in_the_size_limit() {
    const MAX: u64 = 16 << 20;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("store");
    fs::create_dir(&dir).unwrap();
    let clock = clock();
    // Not the store's: what a repair writes, other spellings, and things of
    // the right name that are no regular files.
    let older = "events-2026-11-28.db.corrupt";
    let foreign = [
        format!("{older}-1.recovered"),
        format!("{older}-01"),
        format!("{older}-2-journal"),
        format!("{older}-3.db"),
        "events-2026-11-28.db.bak".to_owned(),
    ];
    for f in &foreign {
        fs::write(dir.join(f), vec![0; 100_000]).unwrap();
    }
    let (link, folder) = (
        dir.join(format!("{older}-7")),
        dir.join(format!("{older}-8")),
    );
    symlink(tmp.path().join("elsewhere"), &link).unwrap();
    fs::create_dir(&folder).unwrap();
    // The store's own, from an earlier day.
    let own = dir.join(format!("{older}-4"));
    fs::write(&own, vec![0; 100_000]).unwrap();

    let mut round = 0;
    for day in ["2026-12-01", "2026-12-02"] {
        clock.set(format!("{day}T10:00:00Z").parse().unwrap());
        for _ in 0..12 {
            round += 1;
            clock.advance(LATER);
            let store = Store::start(store_config(&dir, MAX), clock.clone()).unwrap();
            assert!(store.handle().status().open, "start {round}");
            for n in 0..300 {
                store.handle().submit(big(&clock, n, 2000));
            }
            store.flush();
            assert_eq!(store.dropped_telemetry(), 0, "start {round}");
            store.retention_sweep().unwrap();
            drop(store);
            let kept = named(&dir, "events-2026-12-0");
            let bytes: u64 = kept.iter().map(|f| fs::metadata(f).unwrap().len()).sum();
            assert!(bytes <= MAX, "start {round}: {bytes} bytes in {kept:?}");
            damage(&dir.join(format!("events-{day}.db")), 0, 100);
        }
    }
    assert!(!own.exists(), "the oldest of them goes first");
    for f in &foreign {
        assert!(dir.join(f).exists(), "{f} is not the store's");
    }
    assert!(link.symlink_metadata().is_ok() && folder.is_dir());
    // The newest are left, and a number is not given twice. The last file of
    // the day before was never opened again, so nothing has called it corrupt.
    let day_before = named(&dir, "events-2026-12-01.db");
    assert_eq!(day_before, [dir.join("events-2026-12-01.db")]);
    assert!(dir.join("events-2026-12-02.db.corrupt-11").exists());
    assert!(!dir.join("events-2026-12-02.db.corrupt-1").exists());
}

/// `status` does not send anyone to a file that is gone.
#[test]
fn status_forgets_a_corrupt_file_that_was_deleted() {
    const MAX: u64 = 4 << 20;
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    fs::write(tmp.path().join(DAY), vec![0x5a; 3 << 20]).unwrap();
    let store = Store::start(store_config(tmp.path(), MAX), clock.clone()).unwrap();
    let kept = PathBuf::from(store.handle().status().set_aside.unwrap());
    assert!(kept.exists());
    // Room is made before a batch that finds the store too large.
    for _ in 0..2 {
        for n in 0..100 {
            store.handle().submit(big(&clock, n, 2000));
        }
        store.flush();
    }
    assert!(!kept.exists());
    assert_eq!(store.handle().status().set_aside, None);
    assert_eq!(store.dropped_telemetry(), 0);
    // But it still says of which day events are missing.
    assert_eq!(corrupt_deleted(&store), "2026-12-01 (1 file)");
}

/// Captures `log` records process-wide; tests filter by a unique path.
struct Capture(std::sync::Mutex<Vec<(log::Level, String)>>);

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        let line = (r.level(), r.args().to_string());
        self.0.lock().unwrap().push(line);
    }
    fn flush(&self) {}
}

static CAPTURE: Capture = Capture(std::sync::Mutex::new(Vec::new()));

/// The log line is the only place that names the file and says why it went.
#[test]
fn the_log_names_a_corrupt_file_that_is_deleted() {
    let _ = log::set_logger(&CAPTURE);
    // As in `main`.
    log::set_max_level(log::LevelFilter::Info);
    let tmp = tempfile::tempdir().unwrap();
    let kept = tmp.path().join("events-2026-11-30.db.corrupt-1");
    fs::write(&kept, vec![0; 6 << 20]).unwrap();
    let store = Store::start(store_config(tmp.path(), 4 << 20), clock()).unwrap();
    assert!(stores(&store, &clock(), 1));
    assert!(!kept.exists());
    // A copy: a failure here must not poison the lock for the other tests.
    let lines = CAPTURE.0.lock().unwrap().clone();
    let name = kept.to_str().unwrap();
    let about: Vec<_> = lines.iter().filter(|(_, m)| m.contains(name)).collect();
    let [(level, line)] = about[..] else {
        panic!("one line about {name}: {about:?}");
    };
    assert_eq!(*level, log::Level::Warn, "{line}");
    assert!(line.contains("deleting the corrupt file"), "{line}");
    assert!(line.contains("(6291456 bytes)"), "{line}");
}

/// What `status.json` says about corrupt files that were deleted.
fn corrupt_deleted(store: &Store) -> String {
    let status = serde_json::to_value(store.handle().status()).unwrap();
    status["corrupt_deleted"]
        .as_str()
        .unwrap_or("nothing")
        .to_owned()
}

/// Damage that keeps coming back costs corrupt files, not the good history.
#[test]
fn good_days_outlive_corrupt_files() {
    // The good days, the live file and one or two corrupt ones.
    const MAX: u64 = 16 << 20;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let clock = clock();
    let fill = |store: &Store| {
        for n in 0..300 {
            store.handle().submit(big(&clock, n, 2000));
        }
        store.flush();
        assert_eq!(store.dropped_telemetry(), 0);
    };
    let good = ["2026-12-01", "2026-12-02"].map(|day| {
        clock.set(format!("{day}T10:00:00Z").parse().unwrap());
        fill(&Store::start(store_config(dir, MAX), clock.clone()).unwrap());
        dir.join(format!("events-{day}.db"))
    });
    clock.set("2026-12-03T10:00:00Z".parse().unwrap());
    let live = dir.join("events-2026-12-03.db");
    let store = Store::start(store_config(dir, MAX), clock.clone()).unwrap();
    for round in 0..15 {
        clock.advance(LATER);
        fill(&store);
        assert!(good.iter().all(|f| f.exists()), "round {round}");
        assert!(live.exists(), "round {round}");
        damage_open_file(&live);
    }
    let gone = corrupt_deleted(&store);
    assert!(gone.starts_with("2026-12-03 ("), "{gone}");
    let newest = store.handle().status().set_aside.unwrap();
    assert!(Path::new(&newest).exists(), "{newest}");
}

/// However much room there is, a day keeps its last nine corrupt files.
#[test]
fn a_day_keeps_nine_corrupt_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let clock = clock();
    let other = dir.join("events-2026-11-30.db.corrupt-1");
    fs::write(&other, "of another day").unwrap();
    let store = Store::start(store_config(dir, 1 << 30), clock.clone()).unwrap();
    let kept = |n: u32| dir.join(format!("{DAY}.corrupt-{n}"));
    for n in 1..=12 {
        for pid in 0..50 {
            store.handle().submit(big(&clock, pid, 500));
        }
        store.flush();
        damage_open_file(&dir.join(DAY));
        clock.advance(LATER);
        assert!(stores(&store, &clock, 1000 + n), "file {n}");
        assert!(kept(n).exists(), "file {n}");
        assert_eq!(kept(1).exists(), n < 10, "file {n}");
    }
    let there: Vec<u32> = (1..=12).filter(|n| kept(*n).exists()).collect();
    assert_eq!(there, (4..=12).collect::<Vec<u32>>());
    assert!(other.exists());
    assert_eq!(corrupt_deleted(&store), "2026-12-01 (3 files)");
    assert_eq!(store.handle().status().days_deleted, 3);
}

/// Corrupt files go first, so one that cannot be deleted must not keep the
/// others, and the older days, from making room.
#[test]
fn a_corrupt_file_that_cannot_be_deleted_stops_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let [stays, goes] = ["2026-11-29", "2026-11-30"].map(|day| {
        let f = tmp.path().join(format!("events-{day}.db.corrupt-1"));
        fs::write(&f, vec![0; 2 << 20]).unwrap();
        f
    });
    // Root can delete any file, but not a folder this way.
    fs::create_dir(format!("{}-wal", stays.display())).unwrap();
    let store = Store::start(store_config(tmp.path(), 4 << 20), clock.clone()).unwrap();
    assert!(stores(&store, &clock, 1));
    assert!(stays.exists() && !goes.exists());
    assert_eq!(store.dropped_telemetry(), 0);
    assert_eq!(corrupt_deleted(&store), "2026-11-30 (1 file)");
}

/// An event that comes late finds the file of its day damaged. It is stored in
/// today's; a new file for the day before would hold hardly anything.
#[test]
fn a_late_event_does_not_start_a_past_day_again() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let cfg = || store_config(tmp.path(), 1 << 30);
    let store = Store::start(cfg(), clock.clone()).unwrap();
    for n in 0..500 {
        store.handle().submit(big(&clock, n, 500));
    }
    drop(store);
    let past = tmp.path().join(DAY);
    damage(&past, (root_page(&past, "events") - 1) * 4096, 4096);
    let late = exec(&clock, 1000);
    let id = serde_json::to_string(&late.event.id).unwrap();
    clock.set("2026-12-02T10:00:00Z".parse().unwrap());
    let store = Store::start(cfg(), clock.clone()).unwrap();
    store.handle().submit(late);
    store.flush();
    let kept = tmp.path().join(format!("{DAY}.corrupt-1"));
    assert!(kept.exists() && !past.exists());
    drop(store);
    let today = tmp.path().join("events-2026-12-02.db");
    let c = rusqlite::Connection::open(&today).unwrap();
    let sql = "SELECT count(*) FROM events WHERE instr(json, ?1)";
    let n: i64 = c.query_row(sql, [&id], |r| r.get(0)).unwrap();
    assert_eq!(n, 1);
}

/// The folder, or the day file alone, is deleted under a running store.
#[test]
fn a_deleted_store_is_started_again() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let dir = state.join("store");
    fs::create_dir(&state).unwrap();
    let clock = clock();
    let store = Store::start(store_config(&dir, 1 << 30), clock.clone()).unwrap();
    let gap = || {
        let status = serde_json::to_value(store.handle().status()).unwrap();
        status["gap"].as_str().unwrap_or_default().to_owned()
    };
    for n in 0..3 {
        assert!(stores(&store, &clock, n));
    }

    fs::remove_dir_all(&dir).unwrap();
    assert!(stores(&store, &clock, 10), "the folder is made again");
    assert!(store.handle().status().open);
    assert_eq!(store.dropped_telemetry(), 0);
    assert!(gap().contains("0 events not stored"), "{}", gap());
    assert!(gap().contains("with 3 events in it"), "{}", gap());

    // Another file under that name is not the open one either.
    fs::remove_file(dir.join(DAY)).unwrap();
    fs::write(dir.join(DAY), "").unwrap();
    assert!(stores(&store, &clock, 11));
    assert!(gap().contains("with 1 events in it"), "{}", gap());

    // It cannot be made again: said, counted, and tried again.
    fs::remove_dir_all(&state).unwrap();
    assert!(!stores(&store, &clock, 12));
    let status = store.handle().status();
    assert!(!status.open);
    assert!(status.error.unwrap().contains("nothing is stored"));
    assert_eq!(status.dropped_telemetry, 1);
    fs::create_dir(&state).unwrap();
    clock.advance(LATER);
    assert!(stores(&store, &clock, 13));
    assert!(store.handle().status().open);
    assert!(gap().contains("1 events not stored"), "{}", gap());
}

/// Two day files, the older of which cannot be deleted: root can delete any
/// file, but not a folder this way.
fn one_day_that_stays(dir: &Path, clock: &Arc<FakeClock>) -> [PathBuf; 2] {
    let days = ["2026-11-29", "2026-11-30"].map(|day| {
        clock.set(format!("{day}T10:00:00Z").parse().unwrap());
        let store = Store::start(store_config(dir, 1 << 30), clock.clone()).unwrap();
        for n in 0..500 {
            store.handle().submit(big(clock, n, 2000));
        }
        store.flush();
        drop(store);
        dir.join(format!("events-{day}.db"))
    });
    fs::create_dir(format!("{}-wal", days[0].display())).unwrap();
    clock.set("2026-12-01T10:00:00Z".parse().unwrap());
    days
}

/// `[days_deleted, delete_errors]` of `status.json`.
fn deletions(store: &Store) -> [u64; 2] {
    let status = serde_json::to_value(store.handle().status()).unwrap();
    ["days_deleted", "delete_errors"].map(|k| status[k].as_u64().unwrap_or(0))
}

/// The oldest day goes first, so one that cannot be deleted must not keep the
/// next from making room, or nothing new is stored.
#[test]
fn a_day_that_cannot_be_deleted_stops_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let [stays, goes] = one_day_that_stays(tmp.path(), &clock);
    let bytes = |f: &Path| fs::metadata(f).unwrap().len();
    let max = bytes(&stays) + bytes(&goes);
    let store = Store::start(store_config(tmp.path(), max), clock.clone()).unwrap();
    assert!(stores(&store, &clock, 1));
    assert!(stays.exists() && !goes.exists());
    assert_eq!(store.dropped_telemetry(), 0);
    let [deleted, errors] = deletions(&store);
    assert_eq!(deleted, 1);
    assert!(errors > 0, "the failure is not counted");
}

/// No other day makes the room that is taken by what stays: the good days are
/// kept, older or newer, until what is in the way can go.
#[test]
fn a_day_that_stays_and_leaves_no_room_costs_no_other_day() {
    const MIB: usize = 1 << 20;
    let good = ["2026-11-27", "2026-11-29"].map(|day| format!("events-{day}.db"));
    for (stay, size) in [
        (&["events-2026-11-26.db"][..], 5),
        (&["events-2026-11-28.db"], 5),
        (&["events-2026-11-30.db"], 5),
        (&["events-2026-11-30.db.corrupt-1"], 5),
        // Each of them alone would leave room.
        (&["events-2026-11-25.db", "events-2026-11-26.db"], 3),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name);
        for name in &good {
            fs::write(at(name), vec![0; MIB / 4]).unwrap();
        }
        // Root can delete any file, but not a folder this way.
        for name in stay {
            fs::write(at(name), vec![0; size * MIB]).unwrap();
            fs::create_dir(at(&format!("{name}-wal"))).unwrap();
        }
        let clock = clock();
        let store = Store::start(store_config(tmp.path(), 4 << 20), clock.clone()).unwrap();
        assert!(!stores(&store, &clock, 1), "{stay:?}: the test's own check");
        let mut alert = exec(&clock, 3);
        alert.event.action = "signature_match".into();
        let id = alert.event.id;
        store.handle().submit(alert);
        store.flush();
        assert!(store.get_event(&id).is_none(), "{stay:?}");
        assert_eq!(store.handle().dropped_alerts(), 1, "{stay:?}");
        let deleted = store.retention_sweep().unwrap();
        assert!(deleted.is_empty(), "{stay:?}: {deleted:?}");
        assert!(good.iter().all(|f| at(f).exists()), "{stay:?}");
        for name in stay {
            fs::remove_dir(at(&format!("{name}-wal"))).unwrap();
        }
        store.retention_sweep().unwrap();
        assert!(good.iter().all(|f| at(f).exists()), "{stay:?}, deleted");
        assert!(stores(&store, &clock, 2), "{stay:?}");
    }
}

/// Two small older days, and a file of today of some MiB, whose size is
/// returned with them.
fn a_large_today(dir: &Path, clock: &Arc<FakeClock>) -> ([PathBuf; 2], u64) {
    let store = Store::start(store_config(dir, 1 << 30), clock.clone()).unwrap();
    for _ in 0..3 {
        for n in 0..500 {
            store.handle().submit(big(clock, n, 2000));
        }
        store.flush();
    }
    drop(store);
    let good = ["2026-11-27", "2026-11-29"].map(|day| dir.join(format!("events-{day}.db")));
    for day in &good {
        fs::write(day, vec![0; 1 << 18]).unwrap();
    }
    (good, fs::metadata(dir.join(DAY)).unwrap().len())
}

/// Today's file is over the limit by itself after the limit was lowered. It
/// stays until the day ends, and no other day makes room beside it. Then it is
/// the one that goes.
#[test]
fn a_file_of_today_over_the_limit_costs_no_other_day() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let (good, size) = a_large_today(tmp.path(), &clock);
    let max = 2 << 20;
    assert!(size > max, "the test's own check: {size}");
    let store = Store::start(store_config(tmp.path(), max), clock.clone()).unwrap();
    assert!(!stores(&store, &clock, 1), "the test's own check");
    // Alerts take the room of today's telemetry.
    let mut alert = exec(&clock, 3);
    alert.event.action = "signature_match".into();
    let id = alert.event.id;
    store.handle().submit(alert);
    store.flush();
    assert!(store.get_event(&id).is_some());
    let deleted = store.retention_sweep().unwrap();
    assert!(deleted.is_empty(), "{deleted:?}");
    assert!(good.iter().all(|day| day.exists()));

    clock.advance(Duration::from_secs(24 * 3600));
    assert_eq!(store.retention_sweep().unwrap(), [tmp.path().join(DAY)]);
    assert!(good.iter().all(|day| day.exists()));
    assert!(stores(&store, &clock, 2));
}

/// Older days that are over the limit without it go, the oldest first, until
/// the rest is below the size at which telemetry stops.
#[test]
fn a_file_of_today_over_the_limit_keeps_the_older_days_that_fit() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let (good, size) = a_large_today(tmp.path(), &clock);
    let max = 2 << 20;
    assert!(size > max, "the test's own check: {size}");
    // With the two of `good` 9/8 of the limit, and 5/8 without the oldest.
    let [oldest, newer] = [("2026-11-26", 1 << 20), ("2026-11-28", 3 << 18)].map(|(day, bytes)| {
        let path = tmp.path().join(format!("events-{day}.db"));
        fs::write(&path, vec![0; bytes]).unwrap();
        path
    });
    let store = Store::start(store_config(tmp.path(), max), clock.clone()).unwrap();
    store.retention_sweep().unwrap();
    assert!(!oldest.exists(), "the older days are over the limit");
    assert!(newer.exists() && good.iter().all(|day| day.exists()));
}

/// Telemetry that has stopped resumes at three quarters of the limit, and the
/// older days have to be below that too.
#[test]
fn a_file_of_today_over_the_limit_keeps_less_once_telemetry_has_stopped() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let (good, size) = a_large_today(tmp.path(), &clock);
    let max = 2 << 20;
    assert!(size > max, "the test's own check: {size}");
    // With the two of `good` 13/16 of the limit.
    let oldest = tmp.path().join("events-2026-11-26.db");
    fs::write(&oldest, vec![0; 9 << 17]).unwrap();
    let store = Store::start(store_config(tmp.path(), max), clock.clone()).unwrap();
    assert!(store.retention_sweep().unwrap().is_empty());
    assert!(!stores(&store, &clock, 1), "telemetry has stopped");
    assert_eq!(store.retention_sweep().unwrap(), [oldest]);
    assert!(good.iter().all(|day| day.exists()));
}

/// One that leaves room below the limit costs them: the limit is kept where it
/// can be.
#[test]
fn a_file_of_today_within_the_limit_still_costs_the_older_days() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let (good, size) = a_large_today(tmp.path(), &clock);
    // Between where telemetry stops, 7/8 of it, and the limit.
    let max = size + size / 16;
    let store = Store::start(store_config(tmp.path(), max), clock.clone()).unwrap();
    store.retention_sweep().unwrap();
    assert!(!good[0].exists());
    let files = fs::read_dir(tmp.path()).unwrap();
    let all: u64 = files.map(|f| f.unwrap().metadata().unwrap().len()).sum();
    assert!(all < max, "{all} bytes with a limit of {max}");
}

/// The same for the files that are deleted for their age.
#[test]
fn an_expired_day_that_cannot_be_deleted_stops_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = clock();
    let [stays, goes] = one_day_that_stays(tmp.path(), &clock);
    let store = Store::start(store_config(tmp.path(), 1 << 30), clock.clone()).unwrap();
    // The clock is believed after an hour.
    clock.advance(Duration::from_secs(400 * 24 * 3600));
    store.retention_sweep().unwrap();
    assert!(stays.exists() && !goes.exists());
    // With the day the store was started on.
    assert_eq!(deletions(&store), [2, 1]);
}
