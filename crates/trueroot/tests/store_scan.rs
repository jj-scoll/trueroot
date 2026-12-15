//! `StoreReader::scan`: the range read `trueroot plan` replays from.
//! Every time is derived from the clock.

use std::{fs, sync::Arc, time::Duration};

use jiff::Timestamp;
use trueroot::{
    clock::FakeClock,
    store::{Store, StoreConfig, StoreReader},
};
use trueroot_events::{
    Coverage, EntityId, Event, EventId, Lineage, Process, Tag,
    ecs::{Effective, File, Rule},
};

const HOUR: Duration = Duration::from_secs(3600);

fn process(pid: u32) -> Process {
    Process {
        entity_id: EntityId::new("0123456789abcdef", pid, 1_000 + u64::from(pid)),
        pid,
        executable: format!("/usr/bin/p{pid}"),
        args: vec![],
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

fn match_at(at: Timestamp, pid: u32) -> Event {
    Event::policy_match(
        at,
        EventId::new_at(at),
        process(pid),
        None,
        File {
            path: "/srv/secret".into(),
            ..File::default()
        },
        Rule {
            id: "r".into(),
            name: "r".into(),
            ruleset: None,
            license: None,
            author: None,
        },
        Effective::Audit,
        Lineage::new(vec![Tag::Agent]),
    )
}

fn coverage_at(at: Timestamp) -> Event {
    Event::coverage(at, EventId::new_at(at), Coverage::default())
}

struct Fixture {
    dir: tempfile::TempDir,
    now: Timestamp,
    clock: Arc<FakeClock>,
}

/// A store holding, at `now - 50 h`, `now - 26 h` and `now - 1 h`, one exec,
/// one policy match and one coverage event each (so at least two day files).
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let now = Timestamp::now();
    let clock = Arc::new(FakeClock::new(now));
    let store = Store::open(
        StoreConfig {
            dir: dir.path().join("store"),
            retention_days: 30,
            max_bytes: u64::MAX,
        },
        clock.clone(),
    )
    .unwrap();
    let h = store.handle();
    for (i, hours) in [50u32, 26, 1].into_iter().enumerate() {
        let at = now - HOUR * hours;
        let pid = 100 + i as u32;
        // A past day gets its own file only while it is the clock's today.
        clock.set(at + Duration::from_secs(3));
        h.submit(exec_at(at, pid));
        h.submit(match_at(at + Duration::from_secs(1), pid));
        h.submit(coverage_at(at + Duration::from_secs(2)));
        store.flush();
    }
    clock.set(now);
    drop(store);
    Fixture { dir, now, clock }
}

fn reader(f: &Fixture) -> StoreReader {
    StoreReader::open(f.dir.path().join("store"), 30, f.clock.clone()).unwrap()
}

fn actions(f: &Fixture, since: Timestamp, kinds: &[&str]) -> (Vec<(String, u32)>, u64, usize) {
    let mut seen = Vec::new();
    let stats = reader(f)
        .scan(since, f.now, kinds, &mut |json| {
            let e: Event = serde_json::from_str(json).unwrap();
            let pid = e.process.as_ref().map_or(0, |p| p.pid);
            seen.push((e.event.action.clone(), pid));
        })
        .unwrap();
    let rows = stats.days.iter().map(|d| d.rows).sum();
    let failed = stats.days.iter().filter(|d| d.error.is_some()).count();
    (seen, rows, failed)
}

#[test]
fn scan_returns_only_the_kinds_and_range_asked_for_oldest_first() {
    let f = fixture();
    // Everything in the window, both kinds, across the day files, in order.
    let (seen, rows, failed) = actions(&f, f.now - HOUR * 60, &["policy_match", "coverage"]);
    assert_eq!(
        seen,
        [
            ("policy_match".to_string(), 100),
            ("coverage".to_string(), 0),
            ("policy_match".to_string(), 101),
            ("coverage".to_string(), 0),
            ("policy_match".to_string(), 102),
            ("coverage".to_string(), 0),
        ]
    );
    assert_eq!((rows, failed), (6, 0));

    // The range cuts the oldest pair off; one kind only.
    let (seen, rows, _) = actions(&f, f.now - HOUR * 30, &["policy_match"]);
    assert_eq!(
        seen,
        [
            ("policy_match".to_string(), 101),
            ("policy_match".to_string(), 102)
        ]
    );
    assert_eq!(rows, 2);
}

#[test]
fn scan_names_a_day_file_it_cannot_read_and_reads_the_rest() {
    let f = fixture();
    let store = f.dir.path().join("store");
    let mut days: Vec<_> = fs::read_dir(&store)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "db"))
        .collect();
    days.sort();
    assert!(days.len() >= 2, "{days:?}");
    // The oldest day file becomes something SQLite cannot read.
    let broken = days[0].clone();
    for sfx in ["-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{sfx}", broken.display()));
    }
    fs::write(
        &broken,
        b"not a database, and long enough to be read as one",
    )
    .unwrap();

    let (seen, _, failed) = actions(&f, f.now - HOUR * 60, &["policy_match"]);
    assert_eq!(failed, 1);
    assert!(
        seen.contains(&("policy_match".to_string(), 102)),
        "the newest day is still read: {seen:?}"
    );
    assert!(!seen.contains(&("policy_match".to_string(), 100)));
}
