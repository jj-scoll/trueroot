//! Event store: one SQLite file per UTC day, WAL, one writer thread.
//!
//! # Durability
//!
//! Every day file runs `journal_mode=WAL` and `synchronous=NORMAL`
//! (`schema.sql`). A commit reaches the WAL without an fsync; the WAL is
//! fsynced when SQLite checkpoints.
//!
//! - Process crash or SIGKILL: committed rows survive. Events still in the
//!   in-memory queues are lost (at most 65 536 telemetry + 10 000 alerts).
//! - Power loss or kernel panic: the database stays consistent (WAL never
//!   corrupts under NORMAL), but the commits since the last checkpoint can
//!   roll back, plus the queued events above.
//!
//! # Which file an event lands in
//!
//! The file is chosen by the UTC day embedded in the event's UUIDv7 id, not by
//! the clock at write time. That keeps [`Store::get_event`], which only has the
//! id, deterministic even for an event written just after midnight.
//!
//! # Retention
//!
//! [`Store::retention_sweep`] deletes whole day files, oldest first: those past
//! `retention_days`, then as many as the size limit asks for. Today's file is
//! never deleted. The first hour after a start or a step of the wall clock
//! nothing is deleted for its age (see [`RetentionClock`]).
//!
//! # A file that does not open
//!
//! The daemon starts without it ([`Store::start`]). The writer tries again
//! when events arrive, at most every [`REOPEN_EVERY`]; until then events are
//! counted as dropped and [`StoreHandle::status`] has the reason. A file that
//! SQLite calls corrupt is renamed, with its WAL, and a new one started
//! ([`set_aside`]). It counts toward the size limit and is the first to go when
//! that asks for room ([`Inner::evict`]); a day keeps the last
//! [`KEPT_PER_DAY`]. Its age is no reason. The log and
//! [`StoreStatus::corrupt_deleted`] say what was deleted.
//!
//! SQLite reads one page of a file to open it, so it can also find the damage
//! at any later write. The file is then renamed in the same way and the events
//! at hand go into a new one; when that happens twice within
//! [`REOPEN_EVERY`], the new one waits for as long
//! ([`Inner::close_damaged`]). Only what SQLite calls corrupt counts: a lock, a
//! full or read-only disk and a failed read leave the file where it is.
//!
//! # A file that is deleted
//!
//! SQLite goes on writing to a file that no longer has its name, where nobody
//! can read it. So the writer looks before each group of events whether the name
//! still leads to the open file, and otherwise starts a new one
//! ([`Inner::close_deleted`]).
//!
//! # Size limit
//!
//! `max_bytes` covers every day file with its WAL and index, today's included,
//! and the corrupt files that were kept.
//!
//! - **Corrupt files** go first, the oldest of them before the others, also
//!   those of today: damage that keeps coming back must not cost the good days.
//! - **Older day files** go next, whole, with the alerts in them. Those are
//!   counted as evicted, not as dropped.
//! - **Telemetry** stops an eighth of the limit below it (at most 256 MiB),
//!   once no older day file is left to delete. The store is then degraded and
//!   counts what it refuses. What is already stored stays.
//! - **Alerts and coverage** may use that reserve. At the limit itself, telemetry
//!   rows of the open day are deleted to make room, newest first and counted as
//!   dropped. SQLite reuses the freed pages, so the file stops growing; it does
//!   not shrink. With no telemetry left, new alerts are dropped and counted.
//!
//! Sizes are checked before a batch is written, so without a long read the
//! total can pass the limit by [`WAL_SLACK`] and one batch. A reader keeps the
//! WAL from being reset; it grows, within the limit. When the reader leaves,
//! the next commit copies the WAL into the database before anything can empty
//! it, so the total can reach almost twice the limit until the batch after
//! that, whose size check empties the WAL ([`Inner::evict`]).
//!
//! While a reader keeps a WAL of [`WAL_SLACK`] from being reset at the limit,
//! alerts are dropped (and counted) even if telemetry is left: deleting it
//! would only make the WAL grow.
//!
//! Telemetry resumes when a sweep finds the total an eighth below the point
//! where it stopped, which the next UTC day's first sweep brings about by
//! deleting the full day.

use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::ErrorKind,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use jiff::{Timestamp, civil::Date};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, config::DbConfig, params};
use trueroot_events::{EntityId, Event, EventId, Tag};

use crate::clock::{Clock, RetentionClock, day_of, past_retention};
use crate::sink_queue::event_bytes;
use crate::status::StoreStatus;

const SCHEMA: &str = include_str!("store/schema.sql");

/// Bounded queue for exec/exit events; overflow is dropped and counted.
pub const TELEMETRY_QUEUE: usize = 65_536;
/// Bounded queue for alerts and coverage; overflow is counted as
/// `dropped_alerts` and `dropped_coverage`.
pub const PRIORITY_QUEUE: usize = 10_000;
/// Bound on the memory of both queues together, by [`event_bytes`]. As many
/// alerts as [`PRIORITY_QUEUE`] allows fit in it, however large
/// (`tests/event_size.rs`).
pub const QUEUE_BYTES: usize = 320 << 20;
const BATCH: usize = 1_024;
/// The largest buffer, in events, that a drained queue keeps.
const QUEUE_KEEP: usize = 4 * BATCH;
/// How often the writer re-runs the retention sweep while the daemon is up.
const SWEEP_EVERY: Duration = Duration::from_secs(300);
/// The most of `max_bytes` kept free of telemetry, for alerts.
const MAX_RESERVE: u64 = 256 << 20;
/// Alerts are not refused for size below this, whatever `max_bytes` says: an
/// empty store already takes some 100 KiB.
const MIN_ALERT_LIMIT: u64 = 1 << 20;
/// At the size limit, a WAL this large that cannot be reset (a reader holds
/// it) stops alert writes too: deleting rows only makes it grow.
const WAL_SLACK: u64 = 16 << 20;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// How many corrupt files of one day are kept.
const KEPT_PER_DAY: usize = 9;
/// How long the writer waits after a day file did not open.
pub const REOPEN_EVERY: Duration = Duration::from_secs(30);
/// Telemetry rows deleted per transaction when alerts need room.
const PURGE_ROWS: usize = 512;
/// Disk space one event can take beyond its JSON: a partly used overflow page
/// and its share of the table and index pages.
const ROW_OVERHEAD: u64 = 6 << 10;

#[derive(Clone, Debug)]
pub struct StoreConfig {
    pub dir: PathBuf,
    /// Day files older than this many days before today are deleted (today
    /// plus this many previous days are kept).
    pub retention_days: u32,
    /// Size limit over all day files (db + wal + shm), today's and the kept
    /// corrupt ones included.
    pub max_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitResult {
    Queued,
    /// An exec/exit event was dropped (queue full, store degraded or shut down).
    DroppedTelemetry,
    /// The priority queue overflowed; counted in `dropped_alerts()`, or in
    /// `dropped_coverage()` for a coverage event.
    DroppedAlert,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessRow {
    pub entity_id: EntityId,
    pub pid: u32,
    pub parent_entity_id: Option<EntityId>,
    pub start_ns: u64,
    pub exe: String,
    pub args: Vec<String>,
    pub tags: Vec<Tag>,
    pub orphan_of: Vec<EntityId>,
    pub agent_session: Option<String>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait<'a, T>(cv: &Condvar, g: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(g).unwrap_or_else(PoisonError::into_inner)
}

/// Event kinds that are always telemetry; see [`is_telemetry`].
const TELEMETRY_KINDS: [&str; 4] = ["exec", "exit", "net_flow", "connect"];

/// What may be dropped when the store is under pressure: process
/// telemetry, and file changes that are not findings.
pub(crate) fn is_telemetry(e: &Event) -> bool {
    match e.event.action.as_str() {
        a if TELEMETRY_KINDS.contains(&a) => true,
        "file_change" => !e
            .lineage
            .as_ref()
            .and_then(|l| l.fim.as_ref())
            .is_some_and(|f| f.verdict.is_finding()),
        _ => false,
    }
}

/// SQL for the stored events that are alerts: neither telemetry nor coverage.
/// A file change has a rule only if it is a finding, so no JSON is read.
fn alert_sql() -> String {
    format!(
        "kind NOT IN ('{}', 'coverage') AND (kind <> 'file_change' OR rule_id IS NOT NULL)",
        TELEMETRY_KINDS.join("', '")
    )
}

fn ts_ns(ts: Timestamp) -> i64 {
    // i64 nanoseconds cover years 1677..2262.
    ts.as_nanosecond() as i64
}

fn ns_ts(ns: i64) -> Timestamp {
    Timestamp::from_nanosecond(i128::from(ns)).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// `SQLITE_FULL`, or an I/O error while the filesystem holding the store has
/// no free blocks: a real ENOSPC on the WAL can surface as `SQLITE_IOERR_*`,
/// which carries no errno.
fn is_disk_full(e: &rusqlite::Error, fs_full: impl FnOnce() -> bool) -> bool {
    match e {
        rusqlite::Error::SqliteFailure(f, _) => match f.code {
            rusqlite::ErrorCode::DiskFull => true,
            rusqlite::ErrorCode::SystemIoFailure => fs_full(),
            _ => false,
        },
        _ => false,
    }
}

/// Bytes `dir`'s filesystem has available to non-root.
fn fs_free(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c` is a valid NUL-terminated path and `st` is writable.
    if unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: statvfs returned 0, so it filled `st`.
    let st = unsafe { st.assume_init() };
    Some(st.f_bavail.saturating_mul(st.f_frsize))
}

/// Whether deleting older files, `untried` bytes in all, makes no room below
/// `limit` beside the `stays` bytes that cannot go now. `stuck`: one of them
/// could not be deleted.
///
/// If it is today's file alone that is too large, that is so until the day ends.
/// The older ones are kept meanwhile if they are within the limit without it, so
/// that the store is never larger than that file and the limit; and only while
/// the disk has `room`, or today's alerts would have none for the sake of old
/// ones. Below `max`, what is configured, the store is brought in any case.
fn in_vain(stays: u64, untried: u64, limit: u64, max: u64, stuck: bool, room: bool) -> bool {
    let today_alone = stays >= max && untried < limit && room;
    stays >= limit && (stuck || today_alone)
}

fn fs_full(dir: &Path) -> bool {
    fs_free(dir) == Some(0)
}

/// The file a day's events are written to: the id's day clamped to
/// `[today - retention_days, today]`. An id with no day, a future id, or an id
/// older than retention would otherwise create a file the sweep deletes (or
/// never deletes) behind the producer's back.
fn clamp_day(day: Option<Date>, today: Date, retention_days: u32) -> Date {
    // Older than retention goes to *today*, not to the oldest retained file:
    // that is the first one the size cap evicts.
    day.filter(|d| !past_retention(*d, today, retention_days))
        .map_or(today, |d| d.min(today))
}

/// An event and its [`event_bytes`].
type Queued = (Box<Event>, usize);

#[derive(Default)]
struct Queues {
    prio: VecDeque<Queued>,
    tele: VecDeque<Queued>,
    /// Memory of both, by [`event_bytes`].
    bytes: usize,
    paused: bool,
    shutdown: bool,
    busy: bool,
}

struct Shared {
    q: Mutex<Queues>,
    /// Signalled when work arrives, on resume and on shutdown.
    work: Condvar,
    /// Signalled when the writer finishes a batch.
    idle: Condvar,
    dropped_telemetry: AtomicU64,
    dropped_alerts: AtomicU64,
    dropped_coverage: AtomicU64,
    evicted_alerts: AtomicU64,
    days_deleted: AtomicU64,
    delete_errors: AtomicU64,
    degraded: AtomicBool,
    /// None while a file is open.
    closed: Mutex<Option<Closed>>,
    /// The last time in which nothing was stored, once it is over.
    gap: Mutex<Option<String>>,
    /// The last corrupt day file that was renamed, by its new name.
    set_aside: Mutex<Option<String>>,
    /// How many corrupt files of each day were deleted.
    corrupt_deleted: Mutex<BTreeMap<Date, u64>>,
    /// Writer batches that panicked. Non-zero means events were lost and the
    /// daemon should report the store as unhealthy.
    writer_failures: AtomicU64,
}

/// A time in which nothing is stored.
struct Closed {
    /// Why, for the status: the last failure.
    error: String,
    since: Timestamp,
    /// What began it.
    cause: String,
    /// [`Shared::lost`] when it began.
    lost: u64,
}

impl Shared {
    /// Every event counted as lost so far.
    fn lost(&self) -> u64 {
        [
            &self.dropped_telemetry,
            &self.dropped_alerts,
            &self.dropped_coverage,
        ]
        .iter()
        .map(|n| n.load(Ordering::Relaxed))
        .sum()
    }

    /// Counts one lost event. The daemon's own coverage events are not
    /// alerts, and have a counter that coverage does not report: a refused
    /// one would otherwise be the loss that makes the next one due.
    fn count_lost(&self, e: &Event) {
        let ctr = if is_telemetry(e) {
            &self.dropped_telemetry
        } else if e.event.action == "coverage" {
            &self.dropped_coverage
        } else {
            &self.dropped_alerts
        };
        ctr.fetch_add(1, Ordering::Relaxed);
    }
}

struct Inner {
    cfg: StoreConfig,
    clock: Arc<dyn Clock>,
    shared: Arc<Shared>,
    /// The writer's open day file. Shared with the sweep so a file is closed
    /// before it is deleted.
    open: Mutex<Open>,
}

struct Open {
    file: Option<(Date, Connection)>,
    /// Device and inode of that file.
    id: Option<(u64, u64)>,
    /// Bytes of every other day file and of the corrupt ones that are kept, as
    /// of the last [`Open::recount`].
    closed: u64,
    /// Event ids from here up hold no telemetry in the open file, so the next
    /// [`purge_telemetry`] starts below. `None`: not known.
    purged_to: Option<String>,
    /// Boot time of the last failed try to open a file, in ns.
    failed_at: Option<u64>,
    /// Boot time at which a file was last found damaged after it had opened.
    damaged_at: Option<u64>,
    ages: RetentionClock,
}

impl Open {
    fn day(&self) -> Option<Date> {
        self.file.as_ref().map(|(d, _)| *d)
    }

    /// Size of the whole store.
    fn bytes(&self, dir: &Path) -> u64 {
        self.closed + self.day().map_or(0, |d| day_bytes(dir, d))
    }

    /// Re-reads the sizes of the files that are not open.
    fn recount(&mut self, dir: &Path) {
        let open = self.day();
        self.closed = list_days(dir)
            .iter()
            .filter(|(d, _)| Some(*d) != open)
            .map(|(_, b)| b)
            .chain(list_kept(dir).values())
            .sum();
    }

    /// Checkpoints the open file and empties its WAL, unless a reader is
    /// using it: that is not waited for.
    fn truncate_wal(&self) {
        let Some((_, conn)) = &self.file else { return };
        let r = conn
            .busy_timeout(Duration::ZERO)
            .and_then(|()| conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())));
        if let Err(e) = r.and(conn.busy_timeout(BUSY_TIMEOUT)) {
            log::debug!("store: WAL checkpoint: {e}");
        }
    }
}

/// Cheap handle producers use to enqueue events.
#[derive(Clone)]
pub struct StoreHandle {
    shared: Arc<Shared>,
}

pub struct Store {
    inner: Arc<Inner>,
    writer: Option<JoinHandle<()>>,
}

impl StoreHandle {
    pub fn submit(&self, e: Event) -> SubmitResult {
        let s = &*self.shared;
        let telemetry = is_telemetry(&e);
        let bytes = event_bytes(&e);
        if telemetry && s.degraded.load(Ordering::Relaxed) {
            s.dropped_telemetry.fetch_add(1, Ordering::Relaxed);
            return SubmitResult::DroppedTelemetry;
        }
        let mut q = lock(&s.q);
        if q.shutdown {
            drop(q);
            return count_drop(s, &e);
        }
        if telemetry {
            if q.tele.len() >= TELEMETRY_QUEUE || q.bytes + bytes > QUEUE_BYTES {
                drop(q);
                return count_drop(s, &e);
            }
            q.tele.push_back((Box::new(e), bytes));
        } else {
            if q.prio.len() >= PRIORITY_QUEUE {
                drop(q);
                return count_drop(s, &e);
            }
            // Never refused for its size: the oldest telemetry makes room.
            while q.bytes + bytes > QUEUE_BYTES
                && let Some((old, n)) = q.tele.pop_front()
            {
                q.bytes -= n;
                s.count_lost(&old);
            }
            q.prio.push_back((Box::new(e), bytes));
        }
        q.bytes += bytes;
        drop(q);
        s.work.notify_one();
        SubmitResult::Queued
    }

    pub fn dropped_telemetry(&self) -> u64 {
        self.shared.dropped_telemetry.load(Ordering::Relaxed)
    }

    pub fn dropped_alerts(&self) -> u64 {
        self.shared.dropped_alerts.load(Ordering::Relaxed)
    }

    /// The daemon's own coverage events that were not stored.
    pub fn dropped_coverage(&self) -> u64 {
        self.shared.dropped_coverage.load(Ordering::Relaxed)
    }

    /// Stored alerts deleted with their day file to make room, before
    /// `retention_days` was up. Not in [`StoreHandle::dropped_alerts`].
    pub fn evicted_alerts(&self) -> u64 {
        self.shared.evicted_alerts.load(Ordering::Relaxed)
    }

    /// Day files deleted, for their age or to make room.
    pub fn days_deleted(&self) -> u64 {
        self.shared.days_deleted.load(Ordering::Relaxed)
    }

    /// See `Store::store_degraded`.
    pub fn store_degraded(&self) -> bool {
        self.shared.degraded.load(Ordering::Relaxed)
    }

    /// Writer batches that panicked; see `Store::writer_failures`.
    pub fn writer_failures(&self) -> u64 {
        self.shared.writer_failures.load(Ordering::Relaxed)
    }

    /// The `store` part of `status.json`.
    pub fn status(&self) -> StoreStatus {
        let error = lock(&self.shared.closed).as_ref().map(|c| c.error.clone());
        StoreStatus {
            open: error.is_none(),
            error,
            set_aside: lock(&self.shared.set_aside).clone(),
            corrupt_deleted: days_and_files(&lock(&self.shared.corrupt_deleted)),
            gap: lock(&self.shared.gap).clone(),
            degraded: self.store_degraded(),
            dropped_telemetry: self.dropped_telemetry(),
            dropped_alerts: self.dropped_alerts(),
            dropped_coverage: self.dropped_coverage(),
            evicted_alerts: self.evicted_alerts(),
            days_deleted: self.days_deleted(),
            delete_errors: self.shared.delete_errors.load(Ordering::Relaxed),
        }
    }
}

/// The store as a pipeline sink. A refused event is already counted in the
/// store's own drop counters (reported in coverage), so it is not also a
/// sink failure here.
impl crate::pipeline::EventSink for StoreHandle {
    fn write(&mut self, event: &Event) -> std::io::Result<()> {
        self.submit(event.clone());
        Ok(())
    }
}

fn count_drop(s: &Shared, e: &Event) -> SubmitResult {
    s.count_lost(e);
    if is_telemetry(e) {
        SubmitResult::DroppedTelemetry
    } else {
        SubmitResult::DroppedAlert
    }
}

impl Store {
    /// [`Store::start`], but an error when today's file does not open.
    pub fn open(cfg: StoreConfig, clock: Arc<dyn Clock>) -> Result<Store> {
        let store = Self::start(cfg, clock)?;
        match store.handle().status().error {
            Some(e) => Err(anyhow::anyhow!(e)),
            None => Ok(store),
        }
    }

    /// Creates `cfg.dir` (mode 0700) if needed, opens today's file and starts
    /// the writer thread, which keeps trying if that failed. An error only
    /// when there is no thread.
    pub fn start(cfg: StoreConfig, clock: Arc<dyn Clock>) -> Result<Store> {
        let today = day_of(clock.now_utc());
        let shared = Arc::new(Shared {
            q: Mutex::new(Queues::default()),
            work: Condvar::new(),
            idle: Condvar::new(),
            dropped_telemetry: AtomicU64::new(0),
            dropped_alerts: AtomicU64::new(0),
            dropped_coverage: AtomicU64::new(0),
            evicted_alerts: AtomicU64::new(0),
            days_deleted: AtomicU64::new(0),
            delete_errors: AtomicU64::new(0),
            degraded: AtomicBool::new(false),
            closed: Mutex::new(None),
            gap: Mutex::new(None),
            set_aside: Mutex::new(None),
            corrupt_deleted: Mutex::new(BTreeMap::new()),
            writer_failures: AtomicU64::new(0),
        });
        let open = Open {
            file: None,
            id: None,
            closed: 0,
            purged_to: None,
            failed_at: None,
            damaged_at: None,
            ages: RetentionClock::new(clock.clone(), "store"),
        };
        let inner = Arc::new(Inner {
            cfg,
            clock,
            shared,
            open: Mutex::new(open),
        });
        inner.open_file(&mut lock(&inner.open), today);
        let w = inner.clone();
        let writer = std::thread::Builder::new()
            .name("trueroot-store".into())
            .spawn(move || w.writer_loop())
            .context("spawning store writer")?;
        Ok(Store {
            inner,
            writer: Some(writer),
        })
    }

    pub fn handle(&self) -> StoreHandle {
        StoreHandle {
            shared: self.inner.shared.clone(),
        }
    }

    pub fn dropped_telemetry(&self) -> u64 {
        self.handle().dropped_telemetry()
    }

    pub fn dropped_alerts(&self) -> u64 {
        self.handle().dropped_alerts()
    }

    /// See [`StoreHandle::dropped_coverage`].
    pub fn dropped_coverage(&self) -> u64 {
        self.handle().dropped_coverage()
    }

    /// See [`StoreHandle::evicted_alerts`].
    pub fn evicted_alerts(&self) -> u64 {
        self.handle().evicted_alerts()
    }

    /// See [`StoreHandle::days_deleted`].
    pub fn days_deleted(&self) -> u64 {
        self.handle().days_deleted()
    }

    /// True while telemetry writes are stopped, by the size limit or a full
    /// disk. A sweep clears it once the store is below the limit with room to
    /// spare and the disk has as much free; the daemon keeps running.
    pub fn store_degraded(&self) -> bool {
        self.handle().store_degraded()
    }

    /// Number of writer batches that panicked (their events are counted in
    /// the drop counters). Non-zero means the store needs attention.
    pub fn writer_failures(&self) -> u64 {
        self.inner.shared.writer_failures.load(Ordering::Relaxed)
    }

    /// Blocks until everything queued so far is written. Hangs if the writer
    /// is paused with events queued: call `resume_writer` first.
    pub fn flush(&self) {
        let s = &*self.inner.shared;
        let mut q = lock(&s.q);
        while !q.prio.is_empty() || !q.tele.is_empty() || q.busy {
            q = wait(&s.idle, q);
        }
    }

    /// Test hook: stops the writer from draining the queues.
    #[cfg(feature = "test-hooks")]
    pub fn pause_writer(&self) {
        lock(&self.inner.shared.q).paused = true;
    }

    /// Test hook: undo `pause_writer`.
    #[cfg(feature = "test-hooks")]
    pub fn resume_writer(&self) {
        lock(&self.inner.shared.q).paused = false;
        self.inner.shared.work.notify_all();
    }

    /// Looks the event up in the day file named by its UUIDv7 timestamp. An
    /// id whose day was clamped on write (older than retention, in the
    /// future, or out of range) is also looked for in the clamped file and
    /// in today's.
    pub fn get_event(&self, id: &EventId) -> Option<Event> {
        self.view()
            .get_event(id)
            .inspect_err(|e| log::warn!("store: get_event {id}: {e}"))
            .ok()
            .flatten()
    }

    /// Searches today's file, then each earlier file still on disk.
    pub fn process(&self, id: &EntityId) -> Option<ProcessRow> {
        let mut unread = BTreeMap::new();
        let found = self.view().process(id, &mut unread);
        for why in unread.values() {
            log::warn!("store: process {id}: {why}");
        }
        found
            .inspect_err(|e| log::warn!("store: process {id}: {e}"))
            .ok()
            .flatten()
    }

    fn view(&self) -> StoreReader {
        StoreReader {
            dir: self.inner.cfg.dir.clone(),
            retention_days: self.inner.cfg.retention_days,
            clock: self.inner.clock.clone(),
        }
    }

    /// Deletes whole day files, oldest first, while the oldest is more than
    /// `retention_days` old or the total is over the size at which telemetry
    /// stops (see the module's "Size limit"). Today's file is never deleted;
    /// the writer keeps that one within the limit. Returns the day-file paths
    /// removed.
    pub fn retention_sweep(&self) -> Result<Vec<PathBuf>> {
        self.inner.sweep()
    }
}

/// Why a read-only store query could not be answered. Distinct from "not
/// found", so a caller never reports an unreadable store as an empty one.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error(
        "permission denied reading {}: the store is root-only (dir 0700, day files 0600); run as root, e.g. with sudo",
        .0.display()
    )]
    PermissionDenied(PathBuf),
    #[error("store {} does not exist (has the daemon run on this host?)", .0.display())]
    Missing(PathBuf),
    #[error("{0}")]
    Other(String),
}

/// What one [`StoreReader::scan`] read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanStats {
    /// Every day file, oldest first.
    pub days: Vec<DayScan>,
}

/// One day file of a [`StoreReader::scan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DayScan {
    pub day: Date,
    /// Size of the day file with its WAL.
    pub bytes: u64,
    /// Rows handed to the callback.
    pub rows: u64,
    /// Why the file could not be read (in full).
    pub error: Option<String>,
}

/// Read-only access to a store directory: opens nothing for writing and
/// creates nothing, so an unprivileged CLI can use it. Reads the day files
/// the writer produced.
pub struct StoreReader {
    dir: PathBuf,
    retention_days: u32,
    clock: Arc<dyn Clock>,
}

impl StoreReader {
    /// Fails with [`ReadError::PermissionDenied`] or [`ReadError::Missing`]
    /// when `dir` cannot be listed.
    pub fn open(
        dir: PathBuf,
        retention_days: u32,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ReadError> {
        match fs::read_dir(&dir) {
            Ok(_) => Ok(Self {
                dir,
                retention_days,
                clock,
            }),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                Err(ReadError::PermissionDenied(dir))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Err(ReadError::Missing(dir)),
            Err(e) => Err(ReadError::Other(format!("reading {}: {e}", dir.display()))),
        }
    }

    /// The store the daemon writes: `cfg.store_dir()` with its retention.
    pub fn from_config(cfg: &crate::config::Config) -> Result<Self, ReadError> {
        Self::open(
            cfg.store_dir(),
            u32::try_from(cfg.retention_days).unwrap_or(u32::MAX),
            Arc::new(crate::clock::SystemClock),
        )
    }

    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// See [`Store::get_event`]. `Ok(None)` only when every day file was
    /// searched without error; an unreadable day file is an `Err`.
    pub fn get_event(&self, id: &EventId) -> Result<Option<Event>, ReadError> {
        let today = day_of(self.clock.now_utc());
        let first = id
            .day()
            .into_iter()
            .chain([clamp_day(id.day(), today, self.retention_days), today]);
        // Clamped events may sit in a file the clock has since moved past:
        // fall back to every remaining day file, newest first. Built lazily,
        // only once the first three probes have missed.
        let rest = std::iter::once(()).flat_map(|()| {
            let mut rest: Vec<Date> = list_days(&self.dir).into_iter().map(|(d, _)| d).collect();
            rest.sort_unstable_by(|a, b| b.cmp(a));
            rest
        });
        let mut seen = Vec::new();
        let mut first_err = None;
        for d in first.chain(rest) {
            if seen.contains(&d) {
                continue;
            }
            seen.push(d);
            let found = self.reader(d).and_then(|conn| {
                let Some(conn) = conn else { return Ok(None) };
                let json: Option<String> = conn
                    .query_row(
                        "SELECT json FROM events WHERE event_id = ?1",
                        [id.to_string()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| ReadError::Other(format!("querying {d}: {e}")))?;
                json.map(|j| {
                    serde_json::from_str(&j)
                        .map_err(|e| ReadError::Other(format!("event {id} does not parse: {e}")))
                })
                .transpose()
            });
            match found {
                Ok(Some(e)) => return Ok(Some(e)),
                Ok(None) => {}
                Err(e) => first_err = first_err.or(Some(e)),
            }
        }
        first_err.map_or(Ok(None), Err)
    }

    /// See [`Store::process`]. A day file that cannot be read goes into
    /// `unread`, with the reason, and the search goes on; one that this user
    /// may not read is an `Err`.
    pub fn process(
        &self,
        id: &EntityId,
        unread: &mut BTreeMap<Date, String>,
    ) -> Result<Option<ProcessRow>, ReadError> {
        for d in self.days_today_first() {
            let found = self.reader(d).and_then(|conn| {
                let Some(conn) = conn else { return Ok(None) };
                query_process(&conn, id).map_err(|e| ReadError::Other(format!("reading {d}: {e}")))
            });
            match found {
                Ok(Some(p)) => return Ok(Some(p)),
                Ok(None) => {}
                Err(e @ ReadError::PermissionDenied(_)) => return Err(e),
                Err(e) => {
                    unread.insert(d, e.to_string());
                }
            }
        }
        Ok(None)
    }

    /// The newest `coverage` event (by event time) across all day files.
    pub fn latest_coverage(&self) -> Result<Option<Event>, ReadError> {
        let mut days: Vec<Date> = list_days(&self.dir).into_iter().map(|(d, _)| d).collect();
        days.sort_unstable_by(|a, b| b.cmp(a));
        let mut first_err = None;
        for d in days {
            let found = self.reader(d).and_then(|conn| {
                let Some(conn) = conn else { return Ok(None) };
                let json: Option<String> = conn
                    .query_row(
                        "SELECT json FROM events WHERE kind = 'coverage' \
                         ORDER BY ts DESC LIMIT 1",
                        [],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| ReadError::Other(format!("querying {d}: {e}")))?;
                json.map(|j| {
                    serde_json::from_str(&j).map_err(|e| {
                        ReadError::Other(format!("coverage event does not parse: {e}"))
                    })
                })
                .transpose()
            });
            match found {
                Ok(Some(e)) => return Ok(Some(e)),
                Ok(None) => {}
                Err(e) => first_err = first_err.or(Some(e)),
            }
        }
        first_err.map_or(Ok(None), Err)
    }

    /// Hands `f` the JSON of every event whose kind (`event.action`) is one
    /// of `kinds` and whose time is in `since..=until`: every day file,
    /// oldest first, in time order within a file. Every day file is read
    /// because a clamped event sits in a file its own time does not name.
    ///
    /// A day file that cannot be read (corrupt, or removed by the retention
    /// sweep mid-scan) is named in the result and the scan goes on; a file
    /// this user may not read is an `Err`.
    pub fn scan(
        &self,
        since: Timestamp,
        until: Timestamp,
        kinds: &[&str],
        f: &mut dyn FnMut(&str),
    ) -> Result<ScanStats, ReadError> {
        let mut days = list_days(&self.dir);
        days.sort_unstable();
        let sql = format!(
            "SELECT json FROM events WHERE ts >= ?1 AND ts <= ?2 AND kind IN ({}) ORDER BY ts",
            vec!["?"; kinds.len()].join(", ")
        );
        let mut stats = ScanStats::default();
        for (day, bytes) in days {
            let mut rows = 0;
            let read = self.reader(day).and_then(|conn| {
                let Some(conn) = conn else { return Ok(()) };
                use rusqlite::types::Value;
                let params = [since, until]
                    .into_iter()
                    .map(|t| Value::Integer(ts_ns(t)))
                    .chain(kinds.iter().map(|k| Value::Text((*k).to_owned())));
                let run = || -> rusqlite::Result<()> {
                    let mut stmt = conn.prepare(&sql)?;
                    let mut found = stmt.query(rusqlite::params_from_iter(params))?;
                    while let Some(row) = found.next()? {
                        f(row.get_ref(0)?.as_str()?);
                        rows += 1;
                    }
                    Ok(())
                };
                run().map_err(|e| ReadError::Other(format!("reading {day}: {e}")))
            });
            let error = match read {
                Ok(()) => None,
                Err(e @ ReadError::PermissionDenied(_)) => return Err(e),
                Err(e) => Some(e.to_string()),
            };
            stats.days.push(DayScan {
                day,
                bytes,
                rows,
                error,
            });
        }
        Ok(stats)
    }

    /// Today first, then newest to oldest.
    fn days_today_first(&self) -> Vec<Date> {
        let mut days: Vec<Date> = list_days(&self.dir).into_iter().map(|(d, _)| d).collect();
        days.sort_unstable_by(|a, b| b.cmp(a));
        let today = day_of(self.clock.now_utc());
        days.sort_by_key(|d| if *d == today { 0 } else { 1 });
        days
    }

    /// `Ok(None)` when the day has no file.
    fn reader(&self, day: Date) -> Result<Option<Connection>, ReadError> {
        let path = day_path(&self.dir, day);
        // A plain open first, so a root-only file is reported as such rather
        // than as a SQLite "unable to open".
        match fs::File::open(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                return Err(ReadError::PermissionDenied(path));
            }
            Err(e) => return Err(ReadError::Other(format!("opening {}: {e}", path.display()))),
        }
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|e| ReadError::Other(format!("opening {}: {e}", path.display())))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| ReadError::Other(format!("opening {}: {e}", path.display())))?;
        Ok(Some(conn))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        {
            let mut q = lock(&self.inner.shared.q);
            q.shutdown = true;
            q.paused = false;
        }
        self.inner.shared.work.notify_all();
        if let Some(w) = self.writer.take() {
            let _ = w.join();
        }
    }
}

fn query_process(conn: &Connection, id: &EntityId) -> rusqlite::Result<Option<ProcessRow>> {
    conn.query_row(
        "SELECT pid, parent_entity_id, start_ns, exe, args_json, tags, orphan_of, \
                agent_session, first_seen, last_seen \
         FROM processes WHERE entity_id = ?1",
        [id.as_str()],
        |r| {
            let json = |i: usize| -> rusqlite::Result<String> { r.get(i) };
            let parse = |s: String| {
                serde_json::from_str::<serde_json::Value>(&s).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        e.into(),
                    )
                })
            };
            let args: Vec<String> = serde_json::from_value(parse(json(4)?)?).unwrap_or_default();
            let tags: Vec<Tag> = serde_json::from_value(parse(json(5)?)?).unwrap_or_default();
            let orphan_of: Vec<EntityId> =
                serde_json::from_value(parse(json(6)?)?).unwrap_or_default();
            let parent: Option<String> = r.get(1)?;
            Ok(ProcessRow {
                entity_id: id.clone(),
                pid: r.get::<_, i64>(0)? as u32,
                parent_entity_id: parent.and_then(|p| serde_json::from_value(p.into()).ok()),
                start_ns: r.get::<_, i64>(2)? as u64,
                exe: r.get(3)?,
                args,
                tags,
                orphan_of,
                agent_session: r.get(7)?,
                first_seen: ns_ts(r.get(8)?),
                last_seen: ns_ts(r.get(9)?),
            })
        },
    )
    .optional()
}

/// Device and inode of what `path` names; none when there is nothing.
fn file_id(path: &Path) -> std::io::Result<Option<(u64, u64)>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some((m.dev(), m.ino()))),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(e),
    }
}

fn day_path(dir: &Path, day: Date) -> PathBuf {
    dir.join(format!("events-{day}.db"))
}

/// Bytes of one day's db + wal + shm.
fn day_bytes(dir: &Path, day: Date) -> u64 {
    let db = day_path(dir, day);
    ["", "-wal", "-shm"]
        .iter()
        .filter_map(|sfx| fs::metadata(format!("{}{sfx}", db.display())).ok())
        .map(|m| m.len())
        .sum()
}

/// `(day, bytes of db + wal + shm)` for every `events-YYYY-MM-DD.db` in `dir`.
fn list_days(dir: &Path) -> Vec<(Date, u64)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<(Date, u64)> = rd
        .filter_map(|e| {
            let name = e.ok()?.file_name().into_string().ok()?;
            let day: Date = name
                .strip_prefix("events-")?
                .strip_suffix(".db")?
                .parse()
                .ok()?;
            Some((day, day_bytes(dir, day)))
        })
        .collect();
    out.sort_unstable();
    out
}

/// The day and the number in the name of a kept corrupt file or its WAL or
/// index, as [`set_aside`] writes it. None for every other name.
fn kept_name(name: &str) -> Option<(Date, u64)> {
    let (day, n) = name.strip_prefix("events-")?.split_once(".db.corrupt-")?;
    let n = n
        .strip_suffix("-wal")
        .or_else(|| n.strip_suffix("-shm"))
        .unwrap_or(n);
    let kept = (day.parse().ok()?, n.parse().ok()?);
    name.starts_with(&kept_file(kept)).then_some(kept)
}

fn kept_file((day, n): (Date, u64)) -> String {
    format!("events-{day}.db.corrupt-{n}")
}

/// The corrupt files in `dir` that [`set_aside`] kept, oldest first, each with
/// the bytes of db + wal + shm. Regular files only: nothing else is its work.
fn list_kept(dir: &Path) -> BTreeMap<(Date, u64), u64> {
    let mut out = BTreeMap::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name();
        // Not followed: `metadata` of an entry is the entry's own.
        if let Some(kept) = name.to_str().and_then(kept_name)
            && let Ok(m) = e.metadata()
            && m.is_file()
        {
            *out.entry(kept).or_default() += m.len();
        }
    }
    out
}

/// `<day> (<n> files), ...`; none without any.
fn days_and_files(days: &BTreeMap<Date, u64>) -> Option<String> {
    let each: Vec<String> = days
        .iter()
        .map(|(day, n)| format!("{day} ({n} file{})", if *n == 1 { "" } else { "s" }))
        .collect();
    (!each.is_empty()).then(|| each.join(", "))
}

/// Creates the store directory if needed and checks that it is safe to use.
fn prepare_dir(dir: &Path) -> Result<()> {
    // The daemon runs as root, so the directory must be root-owned (the
    // effective uid); a symlink or a directory owned by someone else is
    // refused. Day files hold command lines, so tighten to 0700.
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    // Only the leaf is created here; a missing parent is the operator's
    // (or the unit's StateDirectory=) to provide.
    crate::secure::create_dir(dir, 0o700)
        .with_context(|| format!("creating store dir {}", dir.display()))?;
    crate::secure::ensure_private_dir(dir, owner)
        .with_context(|| format!("securing store dir {}", dir.display()))
}

/// Whether SQLite says that the file is no database, or a damaged one. Not a
/// full disk, a failed read, a lock or a missing permission.
fn is_corrupt(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt)
    )
}

/// Whether less than [`REOPEN_EVERY`] passed since `at`, both boot times.
fn within_reopen(now: Option<u64>, at: Option<u64>) -> bool {
    let since = now.zip(at).map(|(n, at)| n.saturating_sub(at));
    since.is_some_and(|ns| u128::from(ns) < REOPEN_EVERY.as_nanos())
}

/// Renames a corrupt day file to `<name>.corrupt-<n>`, and its WAL and index
/// to match, so that SQLite's tools find them together. `n` counts up, so the
/// highest is the newest.
fn set_aside(dir: &Path, day: Date) -> Result<PathBuf> {
    let from = day_path(dir, day);
    let with = |p: &Path, sfx: &str| PathBuf::from(format!("{}{sfx}", p.display()));
    // The database last: after a crash in between, what is left is still
    // corrupt and gets the same number. A new database beside the old WAL
    // would make SQLite delete the WAL.
    let parts: Vec<&str> = ["-wal", "-shm", ""]
        .into_iter()
        .filter(|sfx| with(&from, sfx).symlink_metadata().is_ok())
        .collect();
    let last = fs::read_dir(dir)?
        .flatten()
        .filter_map(|e| kept_name(e.file_name().to_str()?))
        .filter_map(|(d, n)| (d == day).then_some(n))
        .max();
    let last = last.unwrap_or(0);
    // The last number again only when such a crash left it without a database.
    let to = [last, last.saturating_add(1)]
        .map(|n| dir.join(kept_file((day, n))))
        .into_iter()
        .skip(usize::from(last == 0))
        .find(|to| {
            let mut parts = parts.iter().chain(&[""]);
            parts.all(|sfx| with(to, sfx).symlink_metadata().is_err())
        })
        .with_context(|| format!("no name is left to keep {} under", from.display()))?;
    for sfx in parts {
        fs::rename(with(&from, sfx), with(&to, sfx))
            .with_context(|| format!("renaming {}{sfx}", from.display()))?;
    }
    Ok(to)
}

/// Opens (creating, mode 0600) one day's database and applies the schema.
fn open_day(dir: &Path, day: Date) -> Result<Connection> {
    let path = day_path(dir, day);
    // SQLite copies the main file's mode to -wal/-shm, so creating it 0600
    // first keeps command lines out of group/world reach.
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .with_context(|| format!("creating {}", path.display()))?;
    let conn = Connection::open_with_flags(
        &path,
        OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .with_context(|| format!("opening {}", path.display()))?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // Closing copies the WAL into the database and deletes it. Not into a
    // file that turns out to be corrupt.
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.execute_batch(SCHEMA)
        .with_context(|| format!("applying schema to {}", path.display()))?;
    // Not the file's length: a try that a full disk ended leaves a header.
    let empty: bool = conn
        .query_row("SELECT NOT EXISTS (SELECT 1 FROM events)", [], |r| r.get(0))
        .with_context(|| format!("reading {}", path.display()))?;
    if empty {
        // For `stored_alerts`. Not in a file that has none: building it reads
        // the whole file, at start-up, and fails on a full disk.
        conn.execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS events_alert ON events (kind, rule_id) WHERE {}",
            alert_sql()
        ))
        .with_context(|| format!("indexing {}", path.display()))?;
    }
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
    Ok(conn)
}

/// The number of alerts in a day file that is not open. Without the index, in
/// a file from an older version, this reads much of the file.
fn stored_alerts(dir: &Path, day: Date) -> rusqlite::Result<u64> {
    let mut uri = format!("file:{}", day_path(dir, day).display())
        .replace('%', "%25")
        .replace('?', "%3f")
        .replace('#', "%23");
    // Reading a WAL database creates a `-shm` file, which a full disk refuses.
    // Without a WAL none is needed: only the store writes to its files.
    if wal_bytes(dir, Some(day)) == 0 {
        uri.push_str("?immutable=1");
    }
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let sql = format!("SELECT count(*) FROM events WHERE {}", alert_sql());
    conn.query_row(&sql, [], |r| r.get::<_, i64>(0))
        .map(|n| n as u64)
}

impl Inner {
    fn writer_loop(&self) {
        let s = &*self.shared;
        let mut last_sweep = Instant::now();
        loop {
            let mut drained = Vec::new();
            let batch = {
                let mut q = lock(&s.q);
                loop {
                    let has_work = !q.prio.is_empty() || !q.tele.is_empty();
                    if q.shutdown && !has_work {
                        return;
                    }
                    if has_work && !q.paused {
                        break;
                    }
                    q = wait(&s.work, q);
                }
                q.busy = true;
                let mut batch = Vec::with_capacity(BATCH.min(q.prio.len() + q.tele.len()));
                while batch.len() < BATCH {
                    match q.prio.pop_front().or_else(|| q.tele.pop_front()) {
                        Some((e, n)) => {
                            q.bytes -= n;
                            batch.push(*e);
                        }
                        None => break,
                    }
                }
                // A VecDeque never shrinks after a backlog. These are empty,
                // so nothing is copied.
                let Queues { prio, tele, .. } = &mut *q;
                for queue in [prio, tele] {
                    if queue.is_empty() && queue.capacity() > QUEUE_KEEP {
                        drained.push(std::mem::take(queue));
                    }
                }
                batch
            };
            // Freed here, not under the lock `submit` takes.
            drop(drained);
            // A panic must not leave `busy` set (flush() would hang) or kill
            // the thread (persistence would silently stop).
            let opened_new = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.write_batch(&batch)
            })) {
                Ok(v) => v,
                Err(_) => {
                    log::error!("store: writer panicked; batch counted as dropped");
                    s.writer_failures.fetch_add(1, Ordering::Relaxed);
                    // Upper bound: part of the batch may have committed.
                    batch.iter().for_each(|e| s.count_lost(e));
                    false
                }
            };
            {
                let mut q = lock(&s.q);
                q.busy = false;
            }
            s.idle.notify_all();
            if opened_new || last_sweep.elapsed() >= SWEEP_EVERY {
                last_sweep = Instant::now();
                if let Err(e) = self.sweep() {
                    log::warn!("store: retention sweep failed: {e:#}");
                }
            }
        }
    }

    /// Writes a batch, switching day files as needed. Returns true when a new
    /// day file was opened.
    fn write_batch(&self, batch: &[Event]) -> bool {
        let mut opened_new = false;
        let today = lock(&self.open).ages.today();
        let retention = self.cfg.retention_days;
        // A past day whose file is gone (evicted, or never written) is not
        // re-created: it would be the oldest file and the next sweep would
        // delete it with the alert inside. Write to today instead; `get_event`
        // falls back to scanning every day file.
        let day_for = |e: &Event| {
            let day = clamp_day(e.event.id.day(), today, retention);
            if day < today && !day_path(&self.cfg.dir, day).exists() {
                today
            } else {
                day
            }
        };
        let mut rest = batch;
        while let Some(first) = rest.first() {
            let day = day_for(first);
            let n = rest.iter().take_while(|e| day_for(e) == day).count();
            let (group, tail) = rest.split_at(n);
            rest = tail;
            self.write_group(day, today, group, &mut opened_new);
        }
        opened_new
    }

    fn write_group(&self, mut day: Date, today: Date, group: &[Event], opened_new: &mut bool) {
        let mut guard = lock(&self.open);
        let open = &mut *guard;
        let mut group: Vec<&Event> = group.iter().collect();
        self.close_deleted(open);
        // Once more when the open file turns out to be damaged.
        let mut again = true;
        loop {
            if open.day() != Some(day) {
                if !self.open_file(open, day) {
                    self.account_lost(group.into_iter());
                    return;
                }
                *opened_new = true;
            }
            match self.write_to_open(open, group) {
                Ok(()) => return self.opened(),
                Err((e, unwritten)) => {
                    self.close_damaged(open, &e);
                    if !std::mem::take(&mut again) {
                        self.account_lost(unwritten.into_iter());
                        return;
                    }
                    group = unwritten;
                    // As in `write_batch`: the past day has no file now.
                    day = today;
                }
            }
        }
    }

    /// Writes what there is room for, and counts the rest as lost. When SQLite
    /// calls the file corrupt, returns the events that are not in it.
    fn write_to_open<'a>(
        &self,
        open: &mut Open,
        group: Vec<&'a Event>,
    ) -> Result<(), (rusqlite::Error, Vec<&'a Event>)> {
        let (tele, mut alerts): (Vec<&Event>, Vec<&Event>) =
            group.into_iter().partition(|e| is_telemetry(e));
        let mut to_write: Vec<&Event> = Vec::with_capacity(tele.len() + alerts.len());
        if !alerts.is_empty() {
            match self.room_for_alerts(open, &alerts) {
                Ok(true) => to_write.extend(alerts),
                Ok(false) => {
                    self.degrade("size limit reached with no telemetry left to delete");
                    self.account_lost(alerts.into_iter());
                }
                Err(e) => {
                    alerts.extend(tele);
                    return Err((e, alerts));
                }
            }
        }
        if !tele.is_empty() {
            let degraded = self.shared.degraded.load(Ordering::Relaxed);
            if !degraded && self.room_for_telemetry(open) {
                to_write.extend(tele);
                open.purged_to = None;
            } else {
                self.degrade("size limit reached");
                self.account_lost(tele.into_iter());
            }
        }
        let Some((_, conn)) = open.file.as_mut() else {
            self.account_lost(to_write.into_iter());
            return Ok(());
        };
        if to_write.is_empty() {
            return Ok(());
        }
        match insert_events(conn, &to_write) {
            Ok(()) => {}
            Err(e) if is_corrupt(&e) => return Err((e, to_write)),
            Err(e) if is_disk_full(&e, || fs_full(&self.cfg.dir)) => {
                log::error!("store: disk full ({e}); telemetry writes stopped, store_degraded");
                self.shared.degraded.store(true, Ordering::Relaxed);
                // Alerts get one more try on their own.
                let (t, a): (Vec<&Event>, Vec<&Event>) =
                    to_write.into_iter().partition(|e| is_telemetry(e));
                self.account_lost(t.into_iter());
                if !a.is_empty()
                    && let Err(e2) = insert_events(conn, &a)
                {
                    if is_corrupt(&e2) {
                        return Err((e2, a));
                    }
                    log::error!("store: alert write failed while degraded: {e2}");
                    self.account_lost(a.into_iter());
                }
            }
            Err(e) => {
                log::error!("store: write failed: {e}");
                self.account_lost(to_write.into_iter());
            }
        }
        Ok(())
    }

    /// Closes the open file, which SQLite found damaged, and renames it. The
    /// next event starts a new one; only after [`REOPEN_EVERY`] when the file
    /// cannot be renamed or was itself started within that time.
    fn close_damaged(&self, open: &mut Open, e: &rusqlite::Error) {
        let Some((day, conn)) = open.file.take() else {
            return;
        };
        // The WAL is kept with the file, not copied into it.
        if let Err(e) = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true) {
            log::debug!("store: closing a damaged file: {e}");
        }
        drop(conn);
        open.purged_to = None;
        let now = self.clock.boot_ns();
        let again = within_reopen(now, open.damaged_at);
        open.damaged_at = now;
        let dir = &self.cfg.dir;
        let cause = format!("{} is damaged: {e}", day_path(dir, day).display());
        let kept = self.keep_aside(day, &cause);
        if again || kept.is_err() {
            open.failed_at = now;
        }
        open.recount(dir);
        self.not_open(match kept {
            Ok(()) => cause,
            Err(e) => format!("{e:#}"),
        });
    }

    /// Closes the open file when its name is gone or names another file: with
    /// it go the events that were in it.
    fn close_deleted(&self, open: &mut Open) {
        let Some(path) = open.day().map(|d| day_path(&self.cfg.dir, d)) else {
            return;
        };
        match file_id(&path) {
            Ok(Some(id)) if Some(id) == open.id => return,
            Ok(_) => {}
            // Says nothing about the file.
            Err(_) => return,
        }
        let Some((_, conn)) = open.file.take() else {
            return;
        };
        let events = conn.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, i64>(0));
        // Closing would delete the WAL by its name, which may be another's.
        if let Err(e) = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true) {
            log::debug!("store: closing a deleted file: {e}");
        }
        drop(conn);
        open.purged_to = None;
        open.recount(&self.cfg.dir);
        self.not_open(format!(
            "{} was deleted or replaced, with {} events in it",
            path.display(),
            events.map_or_else(|_| "an unknown number of".to_owned(), |n| n.to_string())
        ));
    }

    /// [`set_aside`], logged and named in the status. Of the day's corrupt files
    /// only the last [`KEPT_PER_DAY`] stay.
    fn keep_aside(&self, day: Date, why: &str) -> Result<()> {
        let kept = set_aside(&self.cfg.dir, day).with_context(|| why.to_owned())?;
        log::error!(
            "event store: {why}; the file is kept as {}, and a new one started",
            kept.display()
        );
        *lock(&self.shared.set_aside) = Some(kept.display().to_string());
        let mut files: Vec<_> = list_kept(&self.cfg.dir)
            .into_iter()
            .filter(|((d, _), _)| *d == day)
            .collect();
        // Not the one just kept, whatever becomes of the others.
        files.pop();
        let mut over = (files.len() + 1).saturating_sub(KEPT_PER_DAY);
        for (file, bytes) in files {
            if over == 0 {
                break;
            }
            let why = format!("only the last {KEPT_PER_DAY} of a day are kept");
            over -= usize::from(self.delete_kept(file, bytes, &why).is_some());
        }
        Ok(())
    }

    /// Nothing is stored from now on, or still not.
    fn not_open(&self, cause: String) {
        let error = format!(
            "nothing is stored until the event store opens (tried at most every {} s): {cause}",
            REOPEN_EVERY.as_secs()
        );
        let mut closed = lock(&self.shared.closed);
        match &mut *closed {
            Some(c) if c.error == error => {}
            Some(c) => {
                log::error!("{error}");
                c.error = error;
            }
            None => {
                log::error!("{error}");
                *closed = Some(Closed {
                    error,
                    since: self.clock.now_utc(),
                    cause,
                    lost: self.shared.lost(),
                });
            }
        }
    }

    /// Events are stored (again).
    fn opened(&self) {
        let Some(c) = lock(&self.shared.closed).take() else {
            return;
        };
        let gap = format!(
            "{:.0} to {:.0}, {} events not stored: {}",
            c.since,
            self.clock.now_utc(),
            self.shared.lost() - c.lost,
            c.cause
        );
        log::warn!("event store open; events are stored again; {gap}");
        *lock(&self.shared.gap) = Some(gap);
    }

    /// Makes `day`'s file the open one. When that fails the file open now
    /// stays, and for [`REOPEN_EVERY`] nothing is tried.
    fn open_file(&self, open: &mut Open, day: Date) -> bool {
        let now = self.clock.boot_ns();
        if within_reopen(now, open.failed_at) {
            return false;
        }
        let dir = &self.cfg.dir;
        let opened = prepare_dir(dir).and_then(|()| {
            open_day(dir, day).or_else(|e| {
                if !e.downcast_ref().is_some_and(is_corrupt) {
                    return Err(e);
                }
                self.keep_aside(day, &format!("{e:#}"))?;
                open_day(dir, day)
            })
        });
        match opened {
            Ok(c) => {
                // Closes (and checkpoints) the previous file.
                open.file = Some((day, c));
                open.id = file_id(&day_path(dir, day)).ok().flatten();
                open.purged_to = None;
                open.failed_at = None;
                open.recount(dir);
                true
            }
            Err(e) => {
                open.failed_at = now;
                // An event of an earlier day does not stop today's.
                if open.day().is_some_and(|d| d > day) {
                    log::error!("store: {e:#}");
                    return false;
                }
                self.not_open(format!("{e:#}"));
                false
            }
        }
    }

    fn account_lost<'a>(&self, events: impl Iterator<Item = &'a Event>) {
        events.for_each(|e| self.shared.count_lost(e));
    }

    /// Stops telemetry writes; a sweep resumes them.
    fn degrade(&self, why: &str) {
        if !self.shared.degraded.swap(true, Ordering::Relaxed) {
            log::error!("store: {why}; telemetry writes stopped, store_degraded");
        }
    }

    /// The part of the limit telemetry leaves to alerts.
    fn reserve(&self) -> u64 {
        (self.cfg.max_bytes / 8).min(MAX_RESERVE)
    }

    /// The store size at which telemetry stops.
    fn telemetry_limit(&self) -> u64 {
        self.cfg.max_bytes - self.reserve()
    }

    fn room_for_telemetry(&self, open: &mut Open) -> bool {
        let limit = self.telemetry_limit();
        if open.bytes(&self.cfg.dir) >= limit {
            self.evict_or_log(open, limit);
        }
        open.bytes(&self.cfg.dir) < limit
    }

    /// Whether `alerts` can be written within the limit, after deleting older
    /// day files and then as much of the open file's telemetry as it takes. An
    /// error only when SQLite calls the open file corrupt.
    fn room_for_alerts(&self, open: &mut Open, alerts: &[&Event]) -> rusqlite::Result<bool> {
        let dir = &self.cfg.dir;
        let limit = self.cfg.max_bytes.max(MIN_ALERT_LIMIT);
        if open.bytes(dir) < limit {
            return Ok(true);
        }
        self.evict_or_log(open, limit);
        let need: u64 = alerts
            .iter()
            .map(|e| ROW_OVERHEAD + serde_json::to_string(e).map_or(0, |j| j.len() as u64))
            .sum();
        let mut emptied = false;
        while open.bytes(dir) >= limit {
            if wal_bytes(dir, open.day()) >= WAL_SLACK {
                open.truncate_wal();
                if wal_bytes(dir, open.day()) >= WAL_SLACK {
                    return Ok(false);
                }
                continue; // that may have been enough
            }
            let Some((_, conn)) = open.file.as_mut() else {
                return Ok(false);
            };
            match free_bytes(conn) {
                Ok(free) if free >= need => return Ok(true),
                Ok(_) => {}
                Err(e) if is_corrupt(&e) => return Err(e),
                Err(e) => {
                    log::error!("store: reading the free page count: {e}");
                    return Ok(false);
                }
            }
            if !emptied {
                // The WAL counts too; see `evict`.
                emptied = true;
                open.truncate_wal();
                continue;
            }
            match purge_telemetry(conn, &mut open.purged_to) {
                Ok(Some(n)) => {
                    self.degrade("size limit reached, stored telemetry deleted for alerts");
                    self.shared
                        .dropped_telemetry
                        .fetch_add(n, Ordering::Relaxed);
                }
                Ok(None) => {
                    open.truncate_wal();
                    return Ok(open.bytes(dir) < limit);
                }
                Err(e) if is_corrupt(&e) => return Err(e),
                Err(e) => {
                    log::error!("store: deleting telemetry to make room for alerts: {e}");
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Deletes files until the store is smaller than `limit`: kept corrupt files
    /// first, oldest first, then whole day files other than today's and the open
    /// one, oldest first, so that future-dated ones (left by a clock that was set
    /// back) go last.
    ///
    /// What a checkpoint copied from the WAL counts twice until the WAL is
    /// emptied, and after a long read that can be most of the store. So it is
    /// emptied before anything is given up for good. While a reader still
    /// holds it that does nothing, without waiting.
    ///
    /// A file that cannot be deleted does not protect the next one, unless what
    /// stays is `limit` or more without it: then nothing is gained by deleting
    /// it. So a file that is that large by itself comes before all others. The
    /// same for today's file; see [`in_vain`].
    fn evict(&self, open: &mut Open, limit: u64) -> Result<Vec<PathBuf>> {
        let dir = &self.cfg.dir;
        if open.bytes(dir) < limit {
            return Ok(Vec::new());
        }
        let today = day_of(self.clock.now_utc());
        // Each with the number of a corrupt file; none for a day's own file.
        let mut files: Vec<(Date, Option<u64>, u64)> = list_days(dir)
            .into_iter()
            .filter(|(d, _)| *d != today && Some(*d) != open.day())
            .map(|(d, bytes)| (d, None, bytes))
            .collect();
        let kept = list_kept(dir).into_iter();
        files.extend(kept.map(|((d, n), bytes)| (d, Some(n), bytes)));
        if !files.is_empty() || wal_bytes(dir, open.day()) >= WAL_SLACK {
            open.truncate_wal();
        }
        files.sort_unstable_by_key(|&(d, n, bytes)| (bytes < limit, n.is_none(), d, n));
        let expired = self.expired_days(open);
        let mut untried: u64 = files.iter().map(|(_, _, bytes)| bytes).sum();
        let mut stuck = false;
        let mut deleted = Vec::new();
        for (day, kept, bytes) in files {
            let all = open.bytes(dir);
            let stays = all.saturating_sub(untried);
            let room = fs_free(dir).is_some_and(|free| free >= self.reserve());
            if all < limit || in_vain(stays, untried, limit, self.cfg.max_bytes, stuck, room) {
                break;
            }
            untried -= bytes;
            if let Some(n) = kept {
                let gone = self.delete_kept((day, n), bytes, "making room");
                stuck |= gone.is_none();
                deleted.extend(gone);
                open.recount(dir);
                continue;
            }
            // A file past its retention goes anyway; that is no loss.
            let alerts = if expired.contains(&day) {
                Ok(0)
            } else {
                stored_alerts(dir, day)
            };
            // Logged first, so that a kill in between leaves a trace.
            log::warn!(
                "store: making room: deleting {day} ({bytes} bytes), {}",
                match &alerts {
                    Ok(n) => format!("{n} unexpired alerts included"),
                    Err(e) => format!("alerts included but not counted: {e}"),
                }
            );
            if let Some(path) = self.delete_day(day) {
                deleted.push(path);
                self.shared
                    .evicted_alerts
                    .fetch_add(alerts.unwrap_or(0), Ordering::Relaxed);
            } else {
                stuck = true;
            }
            open.recount(dir);
        }
        Ok(deleted)
    }

    /// The days whose files `retention_days` alone is reason to delete.
    fn expired_days(&self, open: &mut Open) -> Vec<Date> {
        let expired = open.ages.expired(self.cfg.retention_days);
        list_days(&self.cfg.dir)
            .into_iter()
            .map(|(d, _)| d)
            .filter(|d| expired(*d))
            .collect()
    }

    /// Deletes and counts one day file. The caller logs why. None, a log line
    /// and a count of its own, when it cannot be deleted.
    fn delete_day(&self, day: Date) -> Option<PathBuf> {
        let path = day_path(&self.cfg.dir, day);
        self.delete_db(&path).then_some(path)
    }

    /// Whether the database is gone now. Counts either way.
    fn delete_db(&self, db: &Path) -> bool {
        let done = remove_db(db);
        let count = match &done {
            Ok(()) => &self.shared.days_deleted,
            Err(e) => {
                log::error!("store: {} is still there: {e:#}", db.display());
                &self.shared.delete_errors
            }
        };
        count.fetch_add(1, Ordering::Relaxed);
        done.is_ok()
    }

    /// Deletes and counts one kept corrupt file. None, and a log line, when it
    /// cannot be deleted.
    fn delete_kept(&self, kept: (Date, u64), bytes: u64, why: &str) -> Option<PathBuf> {
        let path = self.cfg.dir.join(kept_file(kept));
        log::warn!(
            "store: {why}: deleting the corrupt file {} ({bytes} bytes); its events were \
             in no other file",
            path.display()
        );
        if !self.delete_db(&path) {
            return None;
        }
        *lock(&self.shared.corrupt_deleted)
            .entry(kept.0)
            .or_default() += 1;
        let mut named = lock(&self.shared.set_aside);
        if named.as_deref() == path.to_str() {
            *named = None;
        }
        Some(path)
    }

    fn evict_or_log(&self, open: &mut Open, limit: u64) {
        if let Err(e) = self.evict(open, limit) {
            log::warn!("store: making room: {e:#}");
        }
    }

    fn sweep(&self) -> Result<Vec<PathBuf>> {
        let dir = &self.cfg.dir;
        let today = day_of(self.clock.now_utc());
        let mut guard = lock(&self.open);
        let open = &mut *guard;
        if open.day() != Some(today) {
            open.file = None;
        }
        let mut deleted = Vec::new();
        for day in self.expired_days(open) {
            log::info!(
                "store: deleting {day}, older than retention_days = {}",
                self.cfg.retention_days
            );
            deleted.extend(self.delete_day(day));
        }
        open.recount(dir);
        if !self.shared.degraded.load(Ordering::Relaxed) {
            deleted.extend(self.evict(open, self.telemetry_limit())?);
            return Ok(deleted);
        }
        // Resume well below the point where telemetry stops, and on a disk
        // with room, so that the flag does not flap.
        let resume = self.telemetry_limit() - self.reserve();
        open.truncate_wal();
        deleted.extend(self.evict(open, resume)?);
        if open.bytes(dir) < resume && fs_free(dir).is_some_and(|f| f >= self.reserve()) {
            self.shared.degraded.store(false, Ordering::Relaxed);
            log::info!("store: there is room again; telemetry writes resume");
        }
        Ok(deleted)
    }
}

fn wal_bytes(dir: &Path, day: Option<Date>) -> u64 {
    day.and_then(|d| fs::metadata(format!("{}-wal", day_path(dir, d).display())).ok())
        .map_or(0, |m| m.len())
}

/// Bytes of the pages SQLite has free for new rows without growing the file.
fn free_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    let pragma = |name| conn.pragma_query_value(None, name, |r| r.get::<_, i64>(0));
    Ok((pragma("freelist_count")? * pragma("page_size")?) as u64)
}

/// Deletes up to [`PURGE_ROWS`] telemetry events, newest first, and the
/// process rows no remaining event refers to. Returns how many events went,
/// or `None` when no telemetry is left. `purged_to` carries the position
/// between calls, so that alerts already passed are not read again.
fn purge_telemetry(
    conn: &mut Connection,
    purged_to: &mut Option<String>,
) -> rusqlite::Result<Option<u64>> {
    let tx = conn.transaction()?;
    // "~" sorts after every UUID.
    let rows = tx
        .prepare(&format!(
            "SELECT event_id, entity_id, CASE kind WHEN 'file_change' THEN json END \
             FROM events WHERE event_id < ?1 AND kind IN ('{}', 'file_change') \
             ORDER BY event_id DESC LIMIT {PURGE_ROWS}",
            TELEMETRY_KINDS.join("', '")
        ))?
        .query_map([purged_to.as_deref().unwrap_or("~")], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<Vec<(String, Option<String>, Option<String>)>>>()?;
    let Some(last) = rows.last().map(|(id, ..)| id.clone()) else {
        *purged_to = Some(String::new()); // nothing sorts below: no more scans
        return Ok(None);
    };
    let mut n = 0;
    {
        let mut del_event = tx.prepare("DELETE FROM events WHERE event_id = ?1")?;
        let mut del_proc = tx.prepare(
            "DELETE FROM processes WHERE entity_id = ?1 \
             AND NOT EXISTS (SELECT 1 FROM events WHERE entity_id = ?1)",
        )?;
        for (id, entity, file_change) in &rows {
            // A finding is an alert; one that does not parse is kept too.
            if file_change
                .as_ref()
                .is_some_and(|j| !serde_json::from_str(j).is_ok_and(|e| is_telemetry(&e)))
            {
                continue;
            }
            n += del_event.execute([id])? as u64;
            if let Some(entity) = entity {
                del_proc.execute([entity])?;
            }
        }
    }
    tx.commit()?;
    *purged_to = Some(last);
    Ok(Some(n))
}

/// Deletes a database with its WAL and index.
fn remove_db(db: &Path) -> Result<()> {
    for sfx in ["-wal", "-shm"] {
        remove_if_present(Path::new(&format!("{}{sfx}", db.display())))?;
    }
    remove_if_present(db)
}

fn remove_if_present(p: &Path) -> Result<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", p.display()))
        }
        _ => Ok(()),
    }
}

fn insert_events(conn: &mut Connection, events: &[&Event]) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut ins_event = tx.prepare(
            "INSERT OR IGNORE INTO events (event_id, ts, entity_id, kind, rule_id, json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        let mut upsert_proc = tx.prepare(
            "INSERT INTO processes (entity_id, pid, parent_entity_id, start_ns, exe, args_json, \
                                    tags, orphan_of, agent_session, first_seen, last_seen) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10) \
             ON CONFLICT(entity_id) DO UPDATE SET \
                 exe = excluded.exe, args_json = excluded.args_json, tags = excluded.tags, \
                 orphan_of = excluded.orphan_of, agent_session = excluded.agent_session, \
                 last_seen = max(last_seen, excluded.last_seen)",
        )?;
        let mut touch_proc =
            tx.prepare("UPDATE processes SET last_seen = max(last_seen, ?1) WHERE entity_id = ?2")?;
        for e in events {
            let body = serde_json::to_string(e)
                .map_err(|err| rusqlite::Error::ToSqlConversionFailure(err.into()))?;
            let at = ts_ns(e.timestamp);
            let entity = e.process.as_ref().map(|p| p.entity_id.as_str());
            ins_event.execute(params![
                e.event.id.to_string(),
                at,
                entity,
                e.event.action,
                e.rule.as_ref().map(|r| r.id.as_str()),
                body,
            ])?;
            let Some(p) = &e.process else { continue };
            if e.event.action == "exec" {
                let lin = e.lineage.as_ref();
                let args = json(&p.args);
                let tags = lin
                    .and_then(|l| l.tags.as_ref())
                    .cloned()
                    .unwrap_or_default();
                let orphan = lin.map(|l| l.orphan_of.clone()).unwrap_or_default();
                let start_ns: u64 = p
                    .entity_id
                    .as_str()
                    .rsplit('-')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                upsert_proc.execute(params![
                    p.entity_id.as_str(),
                    i64::from(p.pid),
                    p.parent.as_ref().map(|x| x.entity_id.as_str()),
                    start_ns as i64,
                    p.executable,
                    args,
                    json(&tags),
                    json(&orphan),
                    lin.and_then(|l| l.agent_session.as_deref()),
                    at,
                ])?;
            } else {
                touch_proc.execute(params![at, p.entity_id.as_str()])?;
            }
        }
    }
    tx.commit()
}

fn json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".into())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use trueroot_events::{Lineage, Process};

    use super::*;
    use crate::clock::FakeClock;

    fn exec(at: Timestamp, pid: u32, pad: usize) -> Event {
        Event::process_exec(
            at,
            EventId::new_at(at),
            Process {
                entity_id: EntityId::new("0123456789abcdef", pid, 1),
                pid,
                executable: "x".repeat(pad),
                args: vec![],
                parent: None,
                exit_code: None,
            },
            None,
            Lineage::new(vec![]),
        )
    }

    /// W4: flows and allowed connects are rate-limited telemetry; a
    /// would-deny is an alert.
    #[test]
    fn net_flow_and_connect_are_telemetry_and_egress_match_is_not() {
        let mut e = exec(Timestamp::UNIX_EPOCH, 1, 1);
        assert!(is_telemetry(&e));
        for (action, telemetry) in [
            ("exit", true),
            ("net_flow", true),
            ("connect", true),
            ("egress_match", false),
            ("policy_match", false),
            ("coverage", false),
        ] {
            e.event.action = action.to_string();
            assert_eq!(is_telemetry(&e), telemetry, "{action}");
        }
    }

    /// Older files stay only where the limit cannot be kept without them, where
    /// they are within it by themselves, and where the disk does not need them
    /// gone for the alerts of today.
    #[test]
    fn older_files_are_kept_only_beside_what_is_over_the_limit_alone() {
        // Telemetry stops at 70, alerts at 80. (stays, untried, limit, room)
        for (case, want) in [
            ((80, 10, 70, true), true),
            ((80, 10, 80, true), true),
            ((80, 69, 70, true), true),
            ((80, 70, 70, true), false),
            // Without them the store is below what is configured.
            ((79, 10, 70, true), false),
            ((79, 10, 80, true), false),
            ((80, 10, 70, false), false),
        ] {
            let (stays, untried, limit, room) = case;
            let vain = in_vain(stays, untried, limit, 80, false, room);
            assert_eq!(vain, want, "{case:?}");
        }
        // Beside one that could not be deleted, whatever else holds.
        assert!(in_vain(70, 70, 70, 80, true, false));
        assert!(!in_vain(69, 10, 70, 80, true, true));
    }

    /// The capacity of the telemetry and the priority queue once the writer,
    /// stalled while `n` such events arrived, has caught up.
    fn capacity_after(n: u32, action: &str) -> (usize, usize) {
        let dir = tempfile::tempdir().unwrap();
        let at: Timestamp = "2026-11-24T12:00:00Z".parse().unwrap();
        let cfg = StoreConfig {
            dir: dir.path().join("store"),
            retention_days: 3,
            max_bytes: 1 << 30,
        };
        let store = Store::open(cfg, Arc::new(FakeClock::new(at))).unwrap();
        store.pause_writer();
        let h = store.handle();
        for pid in 0..n {
            let mut e = exec(at, pid, 1);
            e.event.action = action.to_string();
            assert_eq!(h.submit(e), SubmitResult::Queued);
        }
        store.resume_writer();
        store.flush();
        assert_eq!(h.dropped_telemetry(), 0);
        let q = lock(&h.shared.q);
        (q.tele.capacity(), q.prio.capacity())
    }

    /// A queue does not keep the buffer of one long stall for good.
    #[test]
    fn a_drained_backlog_gives_the_queue_memory_back() {
        let (kept, _) = capacity_after(20_000, "exec");
        assert!(kept <= QUEUE_KEEP, "kept room for {kept} events");
    }

    /// The same for alerts.
    #[test]
    fn a_drained_alert_flood_gives_the_queue_memory_back() {
        let (_, kept) = capacity_after(PRIORITY_QUEUE as u32, "policy_match");
        assert!(kept <= QUEUE_KEEP, "kept room for {kept} alerts");
    }

    /// A burst within `QUEUE_KEEP` must not cost a new buffer every time.
    #[test]
    fn a_small_burst_keeps_the_queue_buffer() {
        let (kept, _) = capacity_after(QUEUE_KEEP as u32, "exec");
        assert!(kept >= QUEUE_KEEP, "kept room for {kept} events");
    }

    #[test]
    fn day_file_is_wal_synchronous_normal_and_mode_0600() {
        let dir = tempfile::tempdir().unwrap();
        let day: Date = "2026-11-24".parse().unwrap();
        let conn = open_day(dir.path(), day).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!((mode.as_str(), sync), ("wal", 1), "1 = NORMAL");
        let perm = fs::metadata(day_path(dir.path(), day))
            .unwrap()
            .permissions();
        assert_eq!(perm.mode() & 0o777, 0o600);
    }

    #[test]
    fn io_error_counts_as_disk_full_only_when_the_filesystem_is_full() {
        let io = |code| rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None);
        // 10 = SQLITE_IOERR, 13 = SQLITE_FULL, 1 = SQLITE_ERROR.
        assert!(is_disk_full(&io(13), || false));
        assert!(is_disk_full(&io(10), || true));
        assert!(!is_disk_full(&io(10), || false));
        assert!(!is_disk_full(&io(1), || true));
        assert!(!is_disk_full(&rusqlite::Error::QueryReturnedNoRows, || {
            true
        }));
    }

    #[test]
    fn clamp_day_bounds_the_write_day() {
        let d = |s: &str| -> Date { s.parse().unwrap() };
        let today = d("2026-11-24");
        assert_eq!(clamp_day(Some(d("2026-11-20")), today, 30), d("2026-11-20"));
        assert_eq!(clamp_day(Some(d("2026-10-25")), today, 30), d("2026-10-25"));
        assert_eq!(clamp_day(Some(d("2026-10-24")), today, 30), today);
        assert_eq!(clamp_day(Some(d("2027-06-01")), today, 30), today);
        assert_eq!(clamp_day(None, today, 30), today);
        assert_eq!(clamp_day(Some(d("2026-11-23")), today, 0), today);
    }

    /// Of all the errors SQLite has, two say that the file is damaged.
    #[test]
    fn only_two_sqlite_errors_mean_a_corrupt_file() {
        use rusqlite::ffi;
        let corrupt: Vec<i32> = (1..=ffi::SQLITE_NOTADB)
            .filter(|&code| {
                is_corrupt(&rusqlite::Error::SqliteFailure(ffi::Error::new(code), None))
            })
            .collect();
        assert_eq!(corrupt, [ffi::SQLITE_CORRUPT, ffi::SQLITE_NOTADB]);
        for code in [
            ffi::SQLITE_IOERR_READ,
            ffi::SQLITE_IOERR_CORRUPTFS,
            ffi::SQLITE_READONLY_DBMOVED,
            ffi::SQLITE_BUSY_SNAPSHOT,
        ] {
            let e = rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
            assert!(!is_corrupt(&e), "{code}");
        }
    }

    /// Damage that shows only while telemetry is deleted to make room for an
    /// alert: the alert goes into the new file.
    #[test]
    fn damage_found_while_making_room_costs_no_alert() {
        let at: Timestamp = "2026-11-24T10:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path(), at, 2 << 20);
        let fill: Vec<Event> = (0..1500).map(|i| exec(at, i, 2000)).collect();
        for batch in fill.chunks(100) {
            store.inner.write_batch(batch);
        }
        let day = day_path(dir.path(), day_of(at));
        {
            let open = lock(&store.inner.open);
            open.truncate_wal();
            // SQLite would go on with the pages it has in memory.
            let (_, conn) = open.file.as_ref().unwrap();
            conn.execute_batch("PRAGMA shrink_memory").unwrap();
        }
        let len = fs::metadata(&day).unwrap().len();
        let garbage = vec![0x5a; (len - 4096) as usize];
        let f = fs::OpenOptions::new().write(true).open(&day).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&f, &garbage, 4096).unwrap();

        let mut alert = exec(at, 9999, 10);
        alert.event.action = "policy_match".into();
        let mut open = lock(&store.inner.open);
        open.closed = store.inner.cfg.max_bytes; // full, whatever the WAL held
        let e = store
            .inner
            .room_for_alerts(&mut open, &[&alert])
            .unwrap_err();
        assert!(is_corrupt(&e), "{e}");
        open.closed = store.inner.cfg.max_bytes;
        drop(open);
        let dropped = store.dropped_alerts();
        store.inner.write_batch(std::slice::from_ref(&alert));
        assert_eq!(store.dropped_alerts(), dropped);
        assert!(store.get_event(&alert.event.id).is_some());
    }

    /// The first try to store the alert finds no room, the second one the
    /// damage: the alert goes into the new file, and what was given up for want
    /// of room stays counted.
    #[test]
    fn damage_found_while_alerts_are_retried_keeps_the_alert() {
        let at: Timestamp = "2026-11-24T10:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path(), at, 1 << 30);
        let fill: Vec<Event> = (0..200).map(|i| exec(at, i, 2000)).collect();
        store.inner.write_batch(&fill);
        let day = day_path(dir.path(), day_of(at));
        {
            let open = lock(&store.inner.open);
            open.truncate_wal();
            let (_, conn) = open.file.as_ref().unwrap();
            let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
            // The pages stay in memory for the first try.
            assert!(count("SELECT count(*) + sum(length(json)) FROM events") > 0);
            let pages = count("PRAGMA page_count");
            conn.pragma_update(None, "max_page_count", pages).unwrap();
        }
        let len = fs::metadata(&day).unwrap().len();
        let garbage = vec![0x5a; len as usize - 4096];
        let f = fs::OpenOptions::new().write(true).open(&day).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&f, &garbage, 4096).unwrap();

        let mut alert = exec(at, 9999, 50_000);
        alert.event.action = "policy_match".into();
        store
            .inner
            .write_batch(&[alert.clone(), exec(at, 10_000, 10)]);
        assert!(dir.path().join("events-2026-11-24.db.corrupt-1").exists());
        assert!(
            store.store_degraded(),
            "the first try was refused for want of room"
        );
        assert_eq!((store.dropped_alerts(), store.dropped_telemetry()), (0, 1));
        assert!(store.get_event(&alert.event.id).is_some());
    }

    #[test]
    fn disk_full_degrades_and_stops_telemetry() {
        let at: Timestamp = "2026-11-24T10:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cfg = StoreConfig {
            dir: dir.path().to_path_buf(),
            retention_days: 30,
            max_bytes: u64::MAX,
        };
        let store = Store::open(cfg, Arc::new(FakeClock::new(at))).unwrap();
        // Cap the database a few pages above its current size: a stand-in for
        // a full disk that raises the same SQLITE_FULL.
        {
            let g = lock(&store.inner.open);
            let (_, conn) = g.file.as_ref().unwrap();
            let pages: i64 = conn
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .unwrap();
            conn.pragma_update(None, "max_page_count", pages + 4)
                .unwrap();
        }
        let batch: Vec<Event> = (0..400).map(|i| exec(at, i, 400)).collect();
        store.inner.write_batch(&batch);
        assert!(store.store_degraded());
        assert!(store.dropped_telemetry() > 0);
        let dropped = store.dropped_telemetry();

        // Further telemetry is refused at submit, and counted.
        assert_eq!(
            store.handle().submit(exec(at, 999, 10)),
            SubmitResult::DroppedTelemetry
        );
        assert_eq!(store.dropped_telemetry(), dropped + 1);

        // A sweep that frees a file clears the flag.
        let old = at - jiff::SignedDuration::from_hours(24 * 40);
        drop(open_day(dir.path(), day_of(old)).unwrap());
        assert_eq!(store.retention_sweep().unwrap().len(), 1);
        assert!(!store.store_degraded());

        // So does one that has nothing to delete, once the disk has room.
        store.inner.degrade("test");
        assert!(store.retention_sweep().unwrap().is_empty());
        assert!(!store.store_degraded());
    }

    fn open_store(dir: &Path, at: Timestamp, max_bytes: u64) -> Store {
        let cfg = StoreConfig {
            dir: dir.to_path_buf(),
            retention_days: 30,
            max_bytes,
        };
        Store::open(cfg, Arc::new(FakeClock::new(at))).unwrap()
    }

    #[test]
    fn a_store_exactly_at_a_limit_is_full() {
        let at: Timestamp = "2026-11-24T10:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path(), at, 8 << 20);
        let mut open = lock(&store.inner.open);
        open.truncate_wal();
        let file = day_bytes(dir.path(), day_of(at));
        let alert = exec(at, 1, 1);
        for (total, telemetry, alerts) in [
            ((7 << 20) - 1, true, true),
            (7 << 20, false, true),
            ((8 << 20) - 1, false, true),
            (8 << 20, false, false),
        ] {
            open.closed = total - file;
            assert_eq!(store.inner.room_for_telemetry(&mut open), telemetry);
            assert_eq!(
                store.inner.room_for_alerts(&mut open, &[&alert]).unwrap(),
                alerts
            );
        }
    }

    /// Of two processes only the one with an event left keeps its row, and a
    /// file change that is a finding is not telemetry.
    #[test]
    fn purge_takes_telemetry_only_and_keeps_the_processes_of_alerts() {
        let at: Timestamp = "2026-11-24T10:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut conn = open_day(dir.path(), day_of(at)).unwrap();
        let mut alert = exec(at, 1, 1);
        alert.event.action = "policy_match".into();
        let (finding, recorded) = (
            file_change(at, trueroot_events::FimVerdict::Finding),
            file_change(at, trueroot_events::FimVerdict::Recorded),
        );
        let (one, two) = (exec(at, 1, 1), exec(at, 2, 1));
        insert_events(&mut conn, &[&alert, &finding, &one, &two, &recorded]).unwrap();

        let mut to = None;
        assert_eq!(purge_telemetry(&mut conn, &mut to).unwrap(), Some(3));
        assert_eq!(purge_telemetry(&mut conn, &mut to).unwrap(), None);
        let left = |sql: &str| -> Vec<String> {
            let mut st = conn.prepare(sql).unwrap();
            let rows = st.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<rusqlite::Result<_>>().unwrap()
        };
        assert_eq!(
            left("SELECT kind FROM events ORDER BY kind"),
            ["file_change", "policy_match"]
        );
        assert_eq!(
            left("SELECT entity_id FROM processes"),
            [alert.process.unwrap().entity_id.as_str()]
        );
    }

    /// The SQL and [`Shared::count_lost`] agree on what an alert is; the
    /// index holds just those, and a file without it gives the same count.
    #[test]
    fn stored_alerts_counts_what_would_count_as_a_dropped_alert() {
        use trueroot_events::{FimVerdict, Rule};
        let at: Timestamp = "2026-11-24T10:00:00Z".parse().unwrap();
        let dir = tempfile::tempdir().unwrap();
        // Characters with a meaning in a SQLite URI.
        let dir = dir.path().join("50%25?#");
        let store = open_store(&dir, at, u64::MAX);
        let mut events: Vec<Event> = TELEMETRY_KINDS
            .into_iter()
            .chain(["coverage", "policy_match", "egress_match", "av_match"])
            .map(|kind| {
                let mut e = exec(at, 1, 1);
                e.event.action = kind.into();
                e
            })
            .collect();
        let mut finding = file_change(at, FimVerdict::Finding);
        finding.rule = Some(Rule {
            id: "fim.unexpected_change".into(),
            name: "x".into(),
            ruleset: None,
            license: None,
            author: None,
        });
        events.extend([finding, file_change(at, FimVerdict::Recorded)]);
        events.iter().for_each(|e| store.inner.shared.count_lost(e));
        assert_eq!(store.dropped_alerts(), 4);

        let day = "2026-11-20".parse().unwrap();
        let mut conn = open_day(&dir, day).unwrap();
        insert_events(&mut conn, &events.iter().collect::<Vec<_>>()).unwrap();
        let plan: String = conn
            .query_row(
                &format!(
                    "EXPLAIN QUERY PLAN SELECT count(*) FROM events WHERE {}",
                    alert_sql()
                ),
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert_eq!(plan, "SCAN events USING COVERING INDEX events_alert");
        drop(conn);
        assert_eq!(stored_alerts(&dir, day).unwrap(), 4);
        // It made no file, which it could not on a full disk.
        assert!(!dir.join("events-2026-11-20.db-shm").exists());

        let conn = open_day(&dir, day).unwrap();
        conn.execute_batch("DROP INDEX events_alert").unwrap();
        drop(conn);
        drop(open_day(&dir, day).unwrap());
        assert_eq!(stored_alerts(&dir, day).unwrap(), 4);
    }

    fn file_change(at: Timestamp, verdict: trueroot_events::FimVerdict) -> Event {
        use trueroot_events::{File, Fim, FimMode, FimOp};
        let fim = Fim {
            op: FimOp::CloseWrite,
            set: "accounts".into(),
            verdict,
            mode: FimMode::Audit,
            previous: None,
            truth: None,
            txn: None,
            baseline_seq: None,
            redacted: false,
            skipped_by_size: false,
            adopted: None,
        };
        Event::file_change(
            at,
            EventId::new_at(at),
            None,
            File::default(),
            fim,
            None,
            None,
        )
    }

    /// Under pressure the store drops telemetry first: a file change is
    /// telemetry unless it is a finding.
    #[test]
    fn file_change_is_telemetry_unless_finding() {
        use trueroot_events::FimVerdict;
        let at: Timestamp = "2026-12-01T12:00:00Z".parse().unwrap();
        let change = |verdict| file_change(at, verdict);
        assert!(is_telemetry(&change(FimVerdict::AcceptedPkg)));
        assert!(is_telemetry(&change(FimVerdict::AdoptedInitial)));
        assert!(is_telemetry(&change(FimVerdict::Recorded)));
        assert!(!is_telemetry(&change(FimVerdict::Finding)));
    }

    /// Only what `set_aside` writes is the store's to count and delete.
    #[test]
    fn other_names_are_no_kept_files() {
        let day: Date = "2026-12-01".parse().unwrap();
        for sfx in ["", "-wal", "-shm"] {
            let name = format!("events-2026-12-01.db.corrupt-12{sfx}");
            assert_eq!(kept_name(&name), Some((day, 12)), "{name}");
        }
        for n in ["01", "+1", "1-journal", "1.recovered", "1-wal-wal", ""] {
            let name = format!("events-2026-12-01.db.corrupt-{n}");
            assert_eq!(kept_name(&name), None, "{name}");
        }
        assert_eq!(kept_name("events-2026-12-01.db"), None);
    }
}
