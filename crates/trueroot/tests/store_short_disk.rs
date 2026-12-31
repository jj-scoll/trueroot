//! The event store on a disk that is nearly full, beside a file of today that is
//! over the limit by itself. Only root can make a small disk. So this file
//! answers `statvfs` in place of the C library, and that for its whole binary:
//! other tests do not belong here.

use std::ffi::{CStr, OsStr, c_char, c_int};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use trueroot::clock::{Clock, FakeClock};
use trueroot::store::{Store, StoreConfig};
use trueroot_events::{EntityId, Event, EventId, Lineage, Process};

/// The size of the disk. What the files in the store's folder leave of it is
/// free.
static DISK: AtomicU64 = AtomicU64::new(u64::MAX);

fn used(dir: &Path) -> u64 {
    let files = fs::read_dir(dir).unwrap().flatten();
    files
        .filter_map(|f| f.metadata().ok())
        .map(|m| m.len())
        .sum()
}

/// # Safety
/// As for the function of the C library.
#[unsafe(no_mangle)]
unsafe extern "C" fn statvfs(dir: *const c_char, out: *mut libc::statvfs) -> c_int {
    // SAFETY: the caller gives a NUL-terminated path, and room for the answer
    // that it has filled with zeros.
    let (dir, out) = unsafe { (CStr::from_ptr(dir), &mut *out) };
    let used = used(Path::new(OsStr::from_bytes(dir.to_bytes())));
    out.f_frsize = 1;
    out.f_bavail = DISK.load(Ordering::Relaxed).saturating_sub(used);
    0
}

/// An exec event of some 2 KB.
fn exec(clock: &FakeClock, pid: u32) -> Event {
    let at = clock.now_utc();
    let process = Process {
        entity_id: EntityId::new("0123456789abcdef", pid, u64::from(pid)),
        pid,
        executable: "/usr/bin/true".into(),
        args: vec!["x".repeat(2000)],
        parent: None,
        exit_code: None,
    };
    Event::process_exec(at, EventId::new_at(at), process, None, Lineage::new(vec![]))
}

/// Older days are kept beside such a file, but not at the cost of new alerts:
/// with less than an eighth of the limit free the oldest go, until there is as
/// much again.
#[test]
fn a_short_disk_costs_the_oldest_day_beside_a_large_file_of_today() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let start = |max_bytes| {
        let clock = FakeClock::booted("2026-12-01T10:00:00Z".parse().unwrap());
        let clock = Arc::new(clock);
        let config = StoreConfig {
            dir: dir.to_path_buf(),
            retention_days: 7,
            max_bytes,
        };
        (Store::start(config, clock.clone()).unwrap(), clock)
    };
    let (store, clock) = start(1 << 30);
    for _ in 0..3 {
        for n in 0..500 {
            store.handle().submit(exec(&clock, n));
        }
        store.flush();
    }
    drop(store);
    let days = ["2026-11-27", "2026-11-28", "2026-11-29"];
    let days = days.map(|day| dir.join(format!("events-{day}.db")));
    for day in &days {
        fs::write(day, vec![0; 1 << 18]).unwrap();
    }
    let max = 2 << 20;
    let today = fs::metadata(dir.join("events-2026-12-01.db")).unwrap();
    assert!(today.len() > max, "the test's own check: {today:?}");

    let (store, _) = start(max);
    let sweep = |free: u64| {
        DISK.store(used(dir) + free, Ordering::Relaxed);
        store.retention_sweep().unwrap()
    };
    assert!(sweep(u64::MAX / 2).is_empty(), "the test's own check");
    assert!(sweep(max / 8).is_empty(), "there is room");
    assert_eq!(sweep(max / 8 - 1), days[..1], "a byte is missing");
    assert!(days[1..].iter().all(|day| day.exists()));
}
