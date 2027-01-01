//! The scanner manager: takes scan jobs, opens the files, hands them to the
//! sandboxed workers and turns the answers into verdicts, counters and
//! events.
//!
//! Threads: `trueroot-avopen` opens files and keeps the clocks (delayed
//! retries, repeat summaries, the rule epoch, the `down` state);
//! `trueroot-avw<N>` each own one worker process; `trueroot-avsweep` walks
//! the watch directories. None of them is the heartbeat thread or the
//! pipeline writer, and whoever queues a job never waits for any of them.
//!
//! Files and directories of ordinary users may never answer, and not even a
//! kill ends a call that waits. So these threads do not make such calls:
//! a helper process does ([`files`]), and what it gives no answer about is
//! counted and reported like any other file without a verdict.
//!
//! Only a `clean` answer for bytes that provably did not change is recorded
//! as clean. Everything else is counted under a [`SkipReason`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use jiff::Timestamp;
use sha2::{Digest, Sha256};
use trueroot_common::InodeKey;
use trueroot_common::fsid::{Mounts, statx_fd};
use trueroot_events::{Event, EventId, Rule};

use super::cache::{Cookie, Due, Ident, LeftAlone, SkipReason, Verdict, VerdictCache, racy_clean};
use super::dedup::{Dedup, DedupKey, Seen};
use super::files::{self, Entry, Looker};
use super::holders::{self, KillOutcome, Never};
use super::kernel::{DenyMap, NoDenyMap};
use super::opener::{self, MountView, Opened};
use super::proto::{self, FromWorker, ToWorker, WireResult};
use super::quarantine::{AllowList, KnownBad, QuarantineStore};
use super::queue::{Job, Place, Priority, ScanQueue, Trigger, place};
use super::report::PurgeTrigger;
use super::respond::{self, Action, FileMeta, MatchCtx, Outcome, OwnExe};
use super::rules::{RuleStore, Source, excluded_roots, open_rules, path_is_excluded};
use super::worker::{self, Hello};
use super::{outbox, report, sweep};
use crate::clock::{Clock, RetentionClock, day_of};
use crate::config::{AvLimits, AvMode, Config};
use crate::helper::{self, NoAnswer};
use crate::procfs::Procfs;

/// How long past the scan deadline the manager waits for a worker's answer
/// before it kills the worker.
const REPLY_GRACE: Duration = Duration::from_secs(2);
/// How long a new worker gets to compile the rules.
const HELLO_TIMEOUT: Duration = Duration::from_secs(60);
const BACKOFF_MIN: Duration = Duration::from_millis(100);
const BACKOFF_MAX: Duration = Duration::from_secs(5);
/// A file that changed under its scan is tried again this much later, at
/// most [`REQUEUE_MAX`] times.
const REQUEUE_DELAY: Duration = Duration::from_millis(200);
const REQUEUE_MAX: u8 = 3;
/// The longest wait for a file whose answer only waits for the rule store to
/// be readable, in [`HOUSEKEEPING`]s: each try is a whole scan.
const STORE_WAIT_MAX: u32 = 64;
/// The longest any thread sleeps without looking at the shared state.
const TICK: Duration = Duration::from_millis(100);
/// How often summaries are emitted and the rule store is looked at.
const HOUSEKEEPING: Duration = Duration::from_secs(1);
/// How often expired quarantine items are looked for, in boot time. Not left
/// to the sweeps: the one at start is too early for the [`RetentionClock`],
/// and the next can be a week away.
const PURGE_EVERY: Duration = Duration::from_secs(300);
/// How long a helper process with nothing to do is kept.
const HELPER_IDLE: Duration = Duration::from_secs(10);
/// Once the directories of one owner kept a sweep waiting for this long in all,
/// each further one has only [`LATE_LIMIT`] to answer.
const LATE_MAX: Duration = Duration::from_secs(30);
const LATE_LIMIT: Duration = Duration::from_millis(100);
/// How long a stop waits for the threads. More than a scan takes by default.
const STOP_WAIT: Duration = Duration::from_secs(15);
const CACHE_CAP: usize = 65_536;
const DEDUP_CAP: usize = 4096;
/// Most dropped jobs waiting for their `av_skip`; past that they are only
/// counted.
const OVERFLOW_CAP: usize = 256;
const NO_COOKIE: Cookie = Cookie {
    ctime_sec: 0,
    ctime_nsec: 0,
    size: 0,
};

/// VM tests only (`trueroot daemon --test-av-crash-marker`): a link made
/// with the flag sends `ToWorker::Crash` instead of `Scan` for a file that
/// starts with these bytes.
pub const TEST_CRASH_MARKER: &[u8; 32] = b"TRUEROOT-AV-TEST-CRASH-MARKER\n\n\n";

/// What a worker said about one file, or how it failed to say anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkResult {
    Clean,
    /// Indices into the worker's rule table.
    Match(Vec<u32>),
    /// The worker gave up at the deadline.
    Timeout,
    TooLarge,
    IoError,
    /// No answer within the deadline and [`REPLY_GRACE`].
    Hung,
    /// The worker is gone, or its answer was not a valid one.
    Crash,
}

/// One scan worker, as the manager sees it.
pub trait WorkerLink {
    /// What the worker said once it was confined, with its rule table.
    fn info(&self) -> &Hello;
    /// The imported rule sets it has to do without: their files are gone.
    fn missing(&self) -> &[String] {
        &[]
    }
    /// The same for sets whose file does not hold what was imported.
    fn damaged(&self) -> &[String] {
        &[]
    }
    /// Its clean answer speaks for every imported rule set.
    fn complete(&self) -> bool {
        self.missing().is_empty() && self.damaged().is_empty()
    }
    /// Scans the open file `fd`; returns within `deadline` and a grace.
    fn scan(&mut self, fd: BorrowedFd, size: u64, deadline: Duration) -> LinkResult;
    /// Ends the worker. Called once, after which the link is dropped.
    fn kill(&mut self);
    /// The worker's process id, when it is a process.
    fn pid(&self) -> Option<u32> {
        None
    }
}

/// A worker behind a `SOCK_SEQPACKET` socket: the real one.
pub struct SocketLink {
    sock: OwnedFd,
    hello: Hello,
    child: Option<Child>,
    missing: Vec<String>,
    damaged: Vec<String>,
    next_id: u64,
    /// Whose file it was given last ([`files::owner_of_file`]).
    owner: u32,
    /// See [`TEST_CRASH_MARKER`].
    test_crash_marker: bool,
}

impl SocketLink {
    /// `child` is the worker process, killed with the link.
    pub fn new(sock: OwnedFd, hello: Hello, child: Option<Child>) -> Self {
        Self {
            sock,
            hello,
            child,
            missing: Vec::new(),
            damaged: Vec::new(),
            next_id: 1,
            owner: helper::SCANNER,
            test_crash_marker: false,
        }
    }
}

impl WorkerLink for SocketLink {
    fn info(&self) -> &Hello {
        &self.hello
    }

    fn missing(&self) -> &[String] {
        &self.missing
    }

    fn damaged(&self) -> &[String] {
        &self.damaged
    }

    fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    fn scan(&mut self, fd: BorrowedFd, size: u64, deadline: Duration) -> LinkResult {
        let id = self.next_id;
        self.next_id += 1;
        self.owner = files::owner_of_file(fd);
        let mut head = [0u8; TEST_CRASH_MARKER.len()];
        let msg = if self.test_crash_marker
            && fd
                .try_clone_to_owned()
                .is_ok_and(|f| File::from(f).read_exact_at(&mut head, 0).is_ok())
            && head == *TEST_CRASH_MARKER
        {
            ToWorker::Crash
        } else {
            ToWorker::Scan {
                id,
                size,
                deadline_ms: u32::try_from(deadline.as_millis()).unwrap_or(u32::MAX),
            }
        };
        let sock = self.sock.as_fd();
        if proto::set_recv_timeout(sock, deadline + REPLY_GRACE).is_err()
            || proto::send(sock, &msg.encode(), &[fd]).is_err()
        {
            return LinkResult::Crash;
        }
        let mut buf = vec![0u8; proto::MAX_FRAME];
        let n = match proto::recv(sock, &mut buf) {
            Ok((0, _)) => return LinkResult::Crash,
            Ok((n, _)) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return LinkResult::Hung;
            }
            Err(_) => return LinkResult::Crash,
        };
        // Anything but a well-formed answer to this request is a crash: a
        // worker that cannot be understood is not believed.
        match proto::decode_from_worker(&buf[..n], self.hello.rules.len() as u32) {
            Ok(FromWorker::Result {
                id: got,
                result,
                rule_indices,
                ..
            }) if got == id => match result {
                WireResult::Clean => LinkResult::Clean,
                WireResult::Match => LinkResult::Match(rule_indices),
                WireResult::Timeout => LinkResult::Timeout,
                WireResult::IoError => LinkResult::IoError,
                WireResult::TooLarge => LinkResult::TooLarge,
            },
            _ => LinkResult::Crash,
        }
    }

    fn kill(&mut self) {
        if let Some(child) = self.child.take() {
            helper::end(child, self.owner);
        }
    }
}

impl Drop for SocketLink {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Starts `cmd scan-worker`, gives it the rule files of the store in
/// `sigs_dir` and waits for it to compile them. A rule file that is gone
/// or damaged does not stop it ([`WorkerLink::missing`],
/// [`WorkerLink::damaged`]). `test_crash_marker` is the
/// daemon's VM-test flag (see [`TEST_CRASH_MARKER`]); false everywhere else.
pub fn spawn_worker(
    cmd: Command,
    uid: u32,
    gid: u32,
    sigs_dir: &Path,
    test_crash_marker: bool,
) -> io::Result<Box<dyn WorkerLink + Send>> {
    let rules = open_rules(sigs_dir)?;
    let (child, sock) = worker::spawn(cmd, uid, gid)?;
    // The link owns the child from here, so an error below ends it.
    let mut link = SocketLink::new(
        sock,
        Hello {
            landlock_abi: None,
            seccomp: false,
            uid,
            rules: Vec::new(),
        },
        Some(child),
    );
    proto::set_recv_timeout(link.sock.as_fd(), HELLO_TIMEOUT)?;
    link.hello = worker::hello(link.sock.as_fd(), &rules.files)?;
    link.missing = rules.missing;
    link.damaged = rules.damaged;
    link.test_crash_marker = test_crash_marker;
    Ok(Box::new(link))
}

/// The scanner's counters. Each only ever rises.
#[derive(Debug, Default)]
pub struct ScannerCounters {
    /// Files scanned to a verdict (clean or match).
    pub scanned: AtomicU64,
    pub matches: AtomicU64,
    pub skipped_by_size: AtomicU64,
    /// Files that got no verdict, by reason, in [`SkipReason::ALL`] order.
    pub unscanned: [AtomicU64; SkipReason::ALL.len()],
    pub kernel_record_drops: AtomicU64,
}

impl ScannerCounters {
    fn count(&self, reason: SkipReason) {
        self.unscanned[reason as usize].fetch_add(1, Ordering::Relaxed);
        if reason == SkipReason::Size {
            self.skipped_by_size.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScannerState {
    Off,
    /// No worker has come up yet.
    Starting,
    Running,
    /// No worker for `av_strict_grace_s`: nothing is being scanned.
    Down,
}

impl ScannerState {
    pub fn as_str(self) -> &'static str {
        match self {
            ScannerState::Off => "off",
            ScannerState::Starting => "starting",
            ScannerState::Running => "running",
            ScannerState::Down => "down",
        }
    }
}

/// A point-in-time copy of the scanner's state and counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannerSnapshot {
    pub state: ScannerState,
    /// Workers alive now.
    pub workers: u64,
    pub rules_epoch: u64,
    /// Rules the newest worker compiled.
    pub rules: u64,
    /// Imported rule sets that files are scanned without, sorted.
    pub rules_missing: Vec<String>,
    /// The same for sets whose file does not hold what was imported.
    pub rules_damaged: Vec<String>,
    pub landlock_abi: Option<i32>,
    pub seccomp: bool,
    pub uid: u32,
    /// Files queued, delayed, opened or being scanned; not those dropped.
    pub backlog: u64,
    pub scanned: u64,
    pub matches: u64,
    pub skipped_by_size: u64,
    /// In [`SkipReason::ALL`] order; see [`Self::unscanned`].
    pub unscanned_by_reason: [u64; SkipReason::ALL.len()],
    pub kernel_record_drops: u64,
    pub deny_entries: u64,
    pub quarantine_items: u64,
    pub quarantine_bytes: u64,
    /// Responses that did not finish (`Outcome::failed`), without those of
    /// `quarantine_unsettled`.
    pub quarantine_failed: u64,
    /// Those whose search for holders did not settle (`Outcome::unsettled`).
    pub quarantine_unsettled: u64,
    /// Outbox events the last drain left for the next one.
    pub outbox_pending: u64,
    /// Outbox files set aside since start.
    pub outbox_refused: u64,
}

impl ScannerSnapshot {
    pub fn unscanned(&self, reason: SkipReason) -> u64 {
        self.unscanned_by_reason[reason as usize]
    }
}

/// A file opened and due, waiting for a worker.
struct Prepared {
    job: Job,
    fd: OwnedFd,
    id: Ident,
    cookie: Cookie,
    /// A worker already died on it once.
    crashed: bool,
}

/// What a worker answers with.
struct Scanner<'a> {
    info: &'a Hello,
    epoch: u64,
    generation: u64,
    /// It has every imported rule set.
    complete: bool,
}

struct Inner {
    stop: bool,
    state: ScannerState,
    /// Workers alive.
    up: usize,
    no_worker_since: Instant,
    /// Rises when the rules change; a worker of an older one restarts. The
    /// verdict cache goes by it, not by `epoch`: a store that was put back or
    /// written anew can have other rules under a number seen before.
    generation: u64,
    epoch: u64,
    sources: Vec<Source>,
    /// Rule sets a worker of this generation had to do without. Kept until
    /// the rules change: the verdicts since then lack them, too.
    rules_missing: BTreeSet<String>,
    rules_damaged: BTreeSet<String>,
    /// What the newest worker said about itself.
    info: Option<Hello>,
    queue: ScanQueue,
    ready: VecDeque<Prepared>,
    delayed: Vec<(Instant, Job)>,
    overflowed: Vec<Job>,
    /// Jobs a thread holds: being opened, being scanned, carried over a
    /// worker restart, or done with an event still to send. The opener's
    /// events of one pass count as one.
    busy: usize,
    requeues: BTreeMap<InodeKey, u8>,
    /// Execs of each entry of the queue, which has one job for all of them;
    /// this keeps the count, so every exec of a known-bad file is a hit.
    execs: BTreeMap<Place, u64>,
    cache: VerdictCache,
    dedup: Dedup,
    /// The first event of each key `dedup` knows, for its summaries.
    bases: BTreeMap<DedupKey, Event>,
    sweep_wanted: bool,
    /// The matches that are being responded to: a stop that gives up sends them.
    responding: BTreeMap<InodeKey, Vec<Event>>,
}

impl Inner {
    fn backlog(&self) -> usize {
        self.queue.len() + self.ready.len() + self.delayed.len() + self.busy
    }

    /// Queues `job`; the job the full queue dropped for it, if any.
    fn push(&mut self, job: Job) -> Option<Job> {
        if job.trigger == Trigger::Exec {
            *self.execs.entry(place(&job)).or_insert(0) += 1;
        }
        let dropped = self.queue.push(job)?;
        self.execs.remove(&place(&dropped));
        Some(dropped)
    }

    /// The next job and how many execs asked for it.
    fn pop(&mut self) -> Option<(Job, u64)> {
        let job = self.queue.pop()?;
        let execs = self.execs.remove(&place(&job)).unwrap_or(0);
        Some((job, execs))
    }

    /// Whether `p` is known to match under the rules of `generation`.
    fn matched(&self, p: &Prepared, generation: u64) -> bool {
        let known = self.cache.get(p.job.key);
        self.cache.due(p.job.key, &p.id, p.cookie, generation) == Due::No
            && known.is_some_and(|e| matches!(e.verdict, Verdict::Match(_)))
    }

    /// Emits `event` if it is the first for `key`, else counts it.
    fn emit(&mut self, key: DedupKey, event: Event, now: Timestamp, out: &mut Vec<Event>) {
        let mut evicted = Vec::new();
        if self.dedup.observe(key, event.event.id, now, &mut evicted) == Seen::First {
            self.bases.insert(key, event.clone());
            out.push(event);
        }
        for s in evicted {
            if let Some(base) = self.bases.remove(&s.key) {
                out.push(report::summary_event(now, &s, &base));
            }
        }
        if self.bases.len() > DEDUP_CAP {
            self.prune_bases();
        }
    }

    fn prune_bases(&mut self) {
        let Inner { bases, dedup, .. } = self;
        bases.retain(|key, _| dedup.contains(key));
    }
}

type Spawn = Box<dyn Fn() -> io::Result<Box<dyn WorkerLink + Send>> + Send + Sync>;

struct Shared {
    inner: Mutex<Inner>,
    /// Signalled on every change of `inner` another thread may wait for.
    cv: Condvar,
    counters: ScannerCounters,
    limits: AvLimits,
    excluded: Vec<PathBuf>,
    watch_dirs: Vec<String>,
    sigs_dir: PathBuf,
    /// `None` once the manager is shut down.
    events: Mutex<Option<SyncSender<Event>>>,
    clock: Arc<dyn Clock>,
    /// Which quarantined items are old enough to purge.
    ages: Mutex<RetentionClock>,
    spawn: Spawn,
    /// What `respond` reads: mode, enforce switch, alert-only paths.
    cfg: Config,
    resp: Mutex<Resp>,
    /// `None` when the store could not be opened: matches are alerts only.
    store: Option<QuarantineStore>,
    deny_entries: AtomicU64,
    quarantine_failed: AtomicU64,
    quarantine_unsettled: AtomicU64,
    outbox_dir: PathBuf,
    outbox_pending: AtomicU64,
    outbox_refused: AtomicU64,
}

/// The response's mutable state; one response at a time.
struct Resp {
    deny: Box<dyn DenyMap + Send>,
    allow: AllowList,
    bad: KnownBad,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait<'a>(&self, g: MutexGuard<'a, Inner>, at_most: Duration) -> MutexGuard<'a, Inner> {
        self.cv
            .wait_timeout(g, at_most)
            .unwrap_or_else(|e| e.into_inner())
            .0
    }

    fn events(&self) -> MutexGuard<'_, Option<SyncSender<Event>>> {
        self.events.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Lets go of the event channel. Of a response that is given up there is at
    /// least the match.
    fn let_go(&self) {
        let open = std::mem::take(&mut self.lock().responding);
        if let Some(tx) = self.events().take() {
            for event in open.into_values().flatten() {
                let _ = tx.try_send(event);
            }
        }
    }

    /// Sends finished events. Never called with `inner` locked: the channel
    /// is bounded and its reader may be slow.
    fn send(&self, events: Vec<Event>) {
        if events.is_empty() {
            return;
        }
        let tx = self.events().clone();
        if let Some(tx) = tx {
            for e in events {
                let _ = tx.send(e);
            }
        }
    }

    /// Queues `job`. False when it is not wanted: its path is the
    /// scanner's own, or the manager has stopped. For an exec the first
    /// is asked once the job is taken up.
    fn submit(&self, job: Job) -> bool {
        if job.trigger != Trigger::Exec && path_is_excluded(&job.path, &self.excluded) {
            return false;
        }
        let mut g = self.lock();
        if g.stop {
            return false;
        }
        if let Some(dropped) = g.push(job) {
            self.counters.count(SkipReason::QueueOverflow);
            if g.overflowed.len() < OVERFLOW_CAP {
                g.overflowed.push(dropped);
            }
        }
        drop(g);
        self.cv.notify_all();
        true
    }

    /// The one `av_skip` for a file that got no verdict.
    fn report_skip(
        &self,
        g: &mut Inner,
        job: &Job,
        reason: SkipReason,
        cookie: Option<Cookie>,
        out: &mut Vec<Event>,
    ) {
        let now = self.clock.now_utc();
        let event = report::skip_event(now, job, reason, cookie.map(|c| c.size), g.epoch);
        let key = DedupKey::Skip {
            key: job.key,
            cookie: cookie.unwrap_or(NO_COOKIE),
            reason,
        };
        g.emit(key, event, now, out);
    }

    /// Counts and reports a file or directory that could not be looked up.
    fn unseen(&self, path: &Path, reason: SkipReason) {
        self.counters.count(reason);
        let mut h = DefaultHasher::new();
        path.hash(&mut h);
        // Its key is not known. This one only tells it from the others.
        let key = InodeKey {
            dev: 0,
            ino: h.finish(),
        };
        let job = sweep_job(key, path, Priority::Low);
        let mut out = Vec::new();
        let mut g = self.lock();
        g.busy += 1;
        self.report_skip(&mut g, &job, reason, None, &mut out);
        drop(g);
        self.send(out);
        self.lock().busy -= 1;
        self.cv.notify_all();
    }

    /// `execs` execs of a file whose verdict is current. When that verdict
    /// is a match, each is a hit on a known-bad file: one `av_hit` per rule
    /// for the first, the rest counted for the summary.
    fn report_hits(
        &self,
        g: &mut Inner,
        job: &Job,
        execs: u64,
        cookie: Cookie,
        out: &mut Vec<Event>,
    ) {
        if execs == 0 {
            return;
        }
        let Some(known) = g.cache.get(job.key) else {
            return;
        };
        let Verdict::Match(indices) = known.verdict.clone() else {
            return;
        };
        let file = known.id.mark(cookie);
        let now = self.clock.now_utc();
        let epoch = g.epoch;
        for rule in indices {
            let named = {
                let Some(meta) = g.info.as_ref().and_then(|i| i.rules.get(rule as usize)) else {
                    continue;
                };
                let src = g.sources.iter().find(|s| s.name == meta.namespace);
                report::rule_of(meta, src)
            };
            let event = report::hit_event(now, job, cookie.size, named, epoch);
            let key = DedupKey::Hit {
                key: job.key,
                file,
                rule,
            };
            let id = event.event.id;
            g.emit(key, event, now, out);
            // `emit` counted one; the key is now known, so these only count.
            for _ in 1..execs {
                g.dedup.observe(key, id, now, &mut Vec::new());
            }
        }
    }

    /// Whether `job`'s file, whose verdict is current, needs a response all the
    /// same: it was started (`execs`) or its last scan was put off, it matches, no
    /// deny entry refuses it, and the last response did not leave it alone.
    fn unanswered(&self, g: &Inner, job: &Job, execs: u64, cookie: Cookie) -> bool {
        let Some(e) = g.cache.get(job.key) else {
            return false;
        };
        if execs == 0 && !g.requeues.contains_key(&job.key) {
            return false;
        }
        let cfg = &self.cfg;
        if self.store.is_none()
            || cfg.av_mode != AvMode::Enforce
            || !cfg.enforce_enabled
            || !matches!(e.verdict, Verdict::Match(_))
        {
            return false;
        }
        let alert_only = |path: &Path| cfg.av_alert_only_paths.iter().any(|p| path.starts_with(p));
        match e.left_alone {
            LeftAlone::Always => return false,
            LeftAlone::ForItsPath if alert_only(&job.path) => return false,
            LeftAlone::ForItsPath | LeftAlone::No => {}
        }
        // Not `resp()`, which could wait for a response, and that for `inner`.
        // Not known because of one counts as no entry.
        let refused = match self.resp.try_lock() {
            Ok(resp) => resp.deny.holds(job.key, cookie),
            Err(TryLockError::Poisoned(e)) => e.into_inner().deny.holds(job.key, cookie),
            Err(TryLockError::WouldBlock) => false,
        };
        !refused
    }

    /// Ends the wait for a scanned file with "no verdict", cached so that
    /// the same bytes under the same rules are not tried again.
    fn fail(&self, p: Prepared, reason: SkipReason, generation: u64) {
        self.counters.count(reason);
        let mut out = Vec::new();
        let mut g = self.lock();
        g.requeues.remove(&p.job.key);
        // A known match that was scanned again stays one.
        if !g.matched(&p, generation) {
            g.cache.record(
                p.job.key,
                &p.id,
                p.cookie,
                generation,
                Verdict::Failed(reason),
            );
        }
        self.report_skip(&mut g, &p.job, reason, Some(p.cookie), &mut out);
        drop(g);
        // As in `finish`: busy until the event is out.
        self.send(out);
        self.lock().busy -= 1;
        self.cv.notify_all();
    }

    /// A match in a file that no helper hashed, for `reason`: somebody may keep
    /// whoever reads it waiting. The hash decides whether the file is allowed,
    /// so there is only an alert for now, and the file is due again.
    fn hash_later(&self, p: Prepared, indices: &[u32], reason: SkipReason, by: &Scanner) {
        self.counters.count(reason);
        let key = p.job.key;
        let now = self.clock.now_utc();
        let mut out = Vec::new();
        let mut g = self.lock();
        let tries = g.requeues.entry(key).or_insert(0);
        *tries = tries.saturating_add(1);
        let delay = HOUSEKEEPING * 2u32.saturating_pow((*tries).into()).min(STORE_WAIT_MAX);
        let first = indices.first().and_then(|&i| by.info.rules.get(i as usize));
        if let Some(meta) = first {
            let src = g.sources.iter().find(|s| s.name == meta.namespace);
            let rule = report::rule_of(meta, src);
            let event = report::match_event(now, &p.job, p.cookie.size, None, rule, by.epoch);
            // Not the key of the match: the response is still to be reported.
            let key = DedupKey::Skip {
                key,
                cookie: p.cookie,
                reason,
            };
            g.emit(key, event, now, &mut out);
        }
        drop(g);
        self.send(out);
        let mut g = self.lock();
        g.busy -= 1;
        g.delayed.retain(|(_, job)| job.key != key);
        g.delayed.push((Instant::now() + delay, p.job));
        drop(g);
        self.cv.notify_all();
    }

    /// Records a worker's answer about `p`.
    fn finish(&self, p: Prepared, result: LinkResult, started: SystemTime, by: &Scanner) {
        let &Scanner {
            info,
            epoch,
            generation,
            complete,
        } = by;
        let key = p.job.key;
        let mut out = Vec::new();
        match result {
            LinkResult::Clean => {
                // The answer is about the bytes the worker read. It stands
                // only if those are provably the bytes still there.
                let trusted =
                    opener::unchanged(p.fd.as_fd(), &p.cookie) && !racy_clean(&p.cookie, started);
                // This state of the file matched under these rules, so a clean
                // answer is no verdict. If they changed, the file is due again.
                let known = trusted && self.lock().matched(&p, generation);
                if known && self.rules_are_of(generation) {
                    return self.fail(p, SkipReason::IoError, generation);
                }
                // Fewer rules than imported cannot clear what the missing
                // ones may have flagged. The worker that answered decides:
                // the rules may have changed since it started.
                let outdated =
                    known || trusted && complete && !self.clear_if_flagged(&p.job, generation);
                let mut g = self.lock();
                if trusted && !outdated {
                    g.busy -= 1;
                    g.requeues.remove(&key);
                    g.cache
                        .record(key, &p.id, p.cookie, generation, Verdict::Clean);
                    self.counters.scanned.fetch_add(1, Ordering::Relaxed);
                } else {
                    let tries = g.requeues.entry(key).or_insert(0);
                    *tries = tries.saturating_add(1);
                    let over = tries.checked_sub(REQUEUE_MAX).unwrap_or(0);
                    if over > 0 && !outdated {
                        drop(g);
                        return self.fail(p, SkipReason::IoError, generation);
                    }
                    let delay = if outdated {
                        // By then the daemon has the new rules, too. If not, the
                        // store cannot be read. A failure kept in the cache
                        // would leave the file denied when it can be again.
                        if over == 1 {
                            self.counters.count(SkipReason::IoError);
                            self.report_skip(
                                &mut g,
                                &p.job,
                                SkipReason::IoError,
                                Some(p.cookie),
                                &mut out,
                            );
                        }
                        HOUSEKEEPING * 2u32.saturating_pow(over.into()).min(STORE_WAIT_MAX)
                    } else {
                        REQUEUE_DELAY
                    };
                    g.busy -= 1;
                    // One wait for each file, however often it is asked for.
                    g.delayed.retain(|(_, job)| job.key != key);
                    g.delayed.push((Instant::now() + delay, p.job));
                }
            }
            LinkResult::Match(indices) => {
                let sha256 = sha256_of(p.fd.as_fd(), p.cookie.size);
                if let Err(e) = &sha256 {
                    log::warn!(
                        "scanner: hashing {}, which matched: {e}",
                        p.job.path.display()
                    );
                    if opener::no_answer(e).is_some() {
                        return self.hash_later(p, &indices, opener::why_not(e), by);
                    }
                }
                let sha256 = sha256.ok();
                let mut g = self.lock();
                g.requeues.remove(&key);
                self.counters.scanned.fetch_add(1, Ordering::Relaxed);
                self.counters.matches.fetch_add(1, Ordering::Relaxed);
                let rules: Vec<_> = indices
                    .iter()
                    .filter_map(|&i| Some((i, info.rules.get(i as usize)?)))
                    .map(|(i, meta)| {
                        let src = g.sources.iter().find(|s| s.name == meta.namespace);
                        (i, report::rule_of(meta, src))
                    })
                    .collect();
                g.cache
                    .record(key, &p.id, p.cookie, generation, Verdict::Match(indices));
                drop(g);
                // The job stays busy until its events are out, so an idle
                // scanner has reported everything.
                let named: Vec<Rule> = rules.iter().map(|(_, r)| r.clone()).collect();
                let alert = |(_, rule): &(u32, Rule)| {
                    let (now, hash) = (self.clock.now_utc(), sha256.clone());
                    report::match_event(now, &p.job, p.cookie.size, hash, rule.clone(), epoch)
                };
                self.lock()
                    .responding
                    .insert(key, rules.iter().map(alert).collect());
                let outcome = sha256
                    .as_deref()
                    .and_then(|sha| self.respond(&p, sha, &named, epoch, started));
                let left_alone = match &outcome {
                    Some(o) if o.action == Action::Allowed => LeftAlone::Always,
                    Some(o) if o.action == Action::AlertOnly => match o.reason {
                        Some("own executable") => LeftAlone::Always,
                        _ => LeftAlone::ForItsPath,
                    },
                    _ => LeftAlone::No,
                };
                let file = p.id.mark(p.cookie);
                let now = self.clock.now_utc();
                let mut g = self.lock();
                g.responding.remove(&key);
                g.cache.responded(key, &p.id, p.cookie, left_alone);
                match outcome {
                    Some(o) if !matches!(o.action, Action::AlertOnly | Action::Allowed) => {
                        let first = rules.first().map(|(i, _)| *i).unwrap_or(0);
                        let event = report::quarantine_event(
                            now,
                            &p.job,
                            p.cookie.size,
                            sha256.clone(),
                            named.first().cloned(),
                            epoch,
                            &o,
                        );
                        let item = match o.action {
                            Action::Quarantined => o.quarantine_id.and_then(|id| id.parse().ok()),
                            _ => None,
                        };
                        let key = DedupKey::Rule {
                            key,
                            file,
                            rule: first,
                            done: o.action,
                            item,
                        };
                        g.emit(key, event, now, &mut out);
                    }
                    _ => {
                        for (rule, named) in rules {
                            let event = report::match_event(
                                now,
                                &p.job,
                                p.cookie.size,
                                sha256.clone(),
                                named,
                                epoch,
                            );
                            let key = DedupKey::Rule {
                                key,
                                file,
                                rule,
                                done: Action::AlertOnly,
                                item: None,
                            };
                            g.emit(key, event, now, &mut out);
                        }
                    }
                }
                drop(g);
                // Sent before the job stops counting as busy: an idle
                // scanner has nothing left to report.
                self.send(std::mem::take(&mut out));
                self.lock().busy -= 1;
            }
            LinkResult::Timeout => return self.fail(p, SkipReason::Timeout, generation),
            LinkResult::TooLarge => return self.fail(p, SkipReason::Size, generation),
            LinkResult::IoError => return self.fail(p, SkipReason::IoError, generation),
            // The caller deals with a worker that is gone; if one gets
            // here, it is still not a verdict.
            LinkResult::Hung => return self.fail(p, SkipReason::Timeout, generation),
            LinkResult::Crash => return self.fail(p, SkipReason::WorkerCrash, generation),
        }
        self.cv.notify_all();
        self.send(out);
    }

    fn resp(&self) -> MutexGuard<'_, Resp> {
        self.resp.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The response to a match of `p` (deny, kill, quarantine, or an alert
    /// only). `None` when there is nothing to respond with: no store, or
    /// the file's hash or metadata could not be read.
    fn respond(
        &self,
        p: &Prepared,
        sha256: &str,
        rules: &[Rule],
        epoch: u64,
        started: SystemTime,
    ) -> Option<Outcome> {
        let store = self.store.as_ref()?;
        let md = File::from(p.fd.try_clone().ok()?).metadata().ok()?;
        let meta = FileMeta {
            uid: md.uid(),
            gid: md.gid(),
            mode: md.mode(),
            mtime_ns: i128::from(md.mtime()) * 1_000_000_000 + i128::from(md.mtime_nsec()),
            size: md.size(),
            nlink: md.nlink(),
        };
        let chain = p
            .job
            .context
            .as_ref()
            .and_then(|c| c.lineage.as_ref())
            .map(|l| l.chain.clone())
            .unwrap_or_default();
        let own = own_exe(p.job.key, p.fd.as_fd(), &p.cookie, started, || {
            let proc = Procfs::own()?;
            Ok((proc.open(process::id(), "exe")?, proc.mounts()?))
        });
        let m = MatchCtx {
            scan_fd: p.fd.as_fd(),
            key: p.job.key,
            cookie: p.cookie,
            path: &p.job.path,
            sha256,
            md: meta,
            rules,
            rule_ref: rules.first().map_or(0, |r| respond::rule_ref(&r.id)),
            rules_epoch: epoch,
            chain: &chain,
            // Read when holders are about to be killed, not on every match.
            never: &Never::default(),
            own: own.as_ref(),
            operator: false,
        };
        let mut g = self.resp();
        let Resp { deny, allow, bad } = &mut *g;
        let o = respond::respond_with(
            &m,
            &self.cfg,
            deny.as_mut(),
            store,
            allow,
            bad,
            &mut |key, _| kill_holders(p.fd.as_fd(), key),
        );
        self.deny_entries.store(deny.len(), Ordering::Relaxed);
        drop(g);
        if o.failed {
            let count = if o.unsettled {
                &self.quarantine_unsettled
            } else {
                &self.quarantine_failed
            };
            count.fetch_add(1, Ordering::Relaxed);
        }
        Some(o)
    }

    /// A clean verdict for `job` from a worker of `generation`: a deny entry
    /// or known-bad listing it had is stale (the rule was removed, or the
    /// content is clean now). False when there is one and the rules have
    /// changed since that worker started: it stays, and the file is due again.
    ///
    /// `resp` is held from the check to the removal, and a match writes its
    /// entry under it. So an entry that newer rules made is either there with
    /// the check failing, or written after the removal. `inner` is locked
    /// inside `resp` here, and nowhere the other way round: `unanswered` only
    /// tries.
    fn clear_if_flagged(&self, job: &Job, generation: u64) -> bool {
        let mut g = self.resp();
        let Resp { deny, bad, .. } = &mut *g;
        if !deny.contains(job.key) && !bad.all().iter().any(|i| i.path == job.path) {
            return true;
        }
        if !self.rules_are_of(generation) {
            return false;
        }
        respond::clear(job.key, &job.path, deny.as_mut(), bad);
        self.deny_entries.store(deny.len(), Ordering::Relaxed);
        true
    }

    /// Whether the rules are still those of `generation`, in the store too: a
    /// change there is noticed only every [`HOUSEKEEPING`].
    fn rules_are_of(&self, generation: u64) -> bool {
        let store = RuleStore::load(&self.sigs_dir);
        let g = self.lock();
        g.generation == generation
            && store.is_ok_and(|s| s.epoch() == g.epoch && s.list() == g.sources)
    }

    /// Hands every spooled CLI event to the pipeline without blocking. It
    /// keeps no sender of its own: reading the spool can take for ever.
    fn drain_outbox(&self) {
        if self.events().is_none() {
            return;
        }
        let mut send = |e| {
            let tx = self.events();
            tx.as_ref().is_some_and(|tx| tx.try_send(e).is_ok())
        };
        // SAFETY: geteuid has no failure mode.
        let owner = unsafe { libc::geteuid() };
        let d = outbox::drain(&self.outbox_dir, owner, &mut send);
        self.outbox_pending.store(d.pending, Ordering::Relaxed);
        self.outbox_refused.fetch_add(d.refused, Ordering::Relaxed);
    }

    fn ages(&self) -> MutexGuard<'_, RetentionClock> {
        self.ages.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Deletes quarantined items past `quarantine_retention_days`, one
    /// `av_purge` each. An item is the only copy of its file, so the wall
    /// clock alone is not believed ([`RetentionClock`]).
    fn purge_expired(&self) {
        let Some(store) = &self.store else { return };
        let days = self.cfg.quarantine_retention_days;
        let expired = self.ages().expired(u32::try_from(days).unwrap_or(u32::MAX));
        let now = self.clock.now_utc();
        let mut out = Vec::new();
        for id in store.expired(now, days) {
            if !store.get(&id).is_some_and(|sc| expired(day_of(sc.at))) {
                continue;
            }
            match store.purge(&id) {
                Ok(sc) => out.push(report::purge_event(
                    now,
                    EventId::new_at(now),
                    &sc,
                    PurgeTrigger::Retention,
                    None,
                )),
                Err(e) => log::warn!("quarantine: purging expired item {id}: {e}"),
            }
        }
        self.send(out);
    }

    /// Waits `d`. True when the manager stopped meanwhile.
    fn pause(&self, d: Duration) -> bool {
        let until = Instant::now() + d;
        let mut g = self.lock();
        loop {
            if g.stop {
                return true;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            g = self.wait(g, left);
        }
    }

    /// The next file for a worker of `generation`; `None` when the worker
    /// should end (the manager stopped, or the rules changed).
    fn take(&self, generation: u64) -> Option<Prepared> {
        let mut g = self.lock();
        loop {
            if g.stop || g.generation != generation {
                return None;
            }
            if let Some(p) = g.ready.pop_front() {
                g.busy += 1;
                drop(g);
                self.cv.notify_all();
                return Some(p);
            }
            g = self.wait(g, TICK);
        }
    }
}

/// Kills the processes that hold the file `fd` is open on, as the daemon.
fn kill_holders(fd: BorrowedFd, key: InodeKey) -> KillOutcome {
    let kill = |proc: &Path| holders::kill_holders(proc, fd, key, &Never::here(proc, None), 5);
    Procfs::own()
        .and_then(|own| own.within(kill))
        .unwrap_or_else(|e| KillOutcome {
            undecided: Some(holders::no_search(&e)),
            ..KillOutcome::default()
        })
}

/// The running binary, which `exe` opens (the inode this process runs, also
/// after its file was replaced or unlinked) with the mount table for its key,
/// when the scanned file `key` has its key and its change time and size are
/// those from before its scan: `fd` is that file, `cookie` its state before the
/// scan and
/// `started` when the scan began. Call it after hashing `fd`; the caller
/// compares the hashes. `None`, and so the normal response, in every other
/// case.
///
/// The change check sees a `write(2)`, a truncate and a replacement. It
/// does not see a write through a shared writable mapping whose page was
/// already dirty before the scan: that moves neither value until
/// writeback. The check on a clean verdict has the same gap.
pub fn own_exe(
    key: InodeKey,
    fd: BorrowedFd,
    cookie: &Cookie,
    started: SystemTime,
    exe: impl FnOnce() -> io::Result<(File, Mounts)>,
) -> Option<OwnExe> {
    let (exe, own) = exe()
        .and_then(|(exe, mounts)| {
            let own = mounts.key(&statx_fd(exe.as_fd())?)?;
            Ok((exe, own))
        })
        .inspect_err(|e| log::warn!("av: resolving the running binary: {e}"))
        .ok()?;
    if own != key {
        return None;
    }
    // The worker matched the bytes it read, and the manager hashed the file
    // after that. If the file's change time or size moved since before the
    // scan, the two may be different bytes: a forged-key file can be given
    // the binary's content in between. A rewrite through an already dirty
    // shared mapping moves neither and is not caught here.
    if !opener::unchanged(fd, cookie) || racy_clean(cookie, started) {
        log::warn!("av: a file with the running binary's key changed around its scan");
        return None;
    }
    let sha256 = exe
        .metadata()
        .and_then(|md| sha256_of(exe.as_fd(), md.len()))
        .inspect_err(|e| {
            log::warn!("av: hashing the running binary: {e}; responding as to any file");
        })
        .ok()?;
    Some(OwnExe { key, sha256 })
}

/// SHA-256 of the first `size` bytes of `fd`, see [`files::read`].
fn sha256_of(fd: BorrowedFd, size: u64) -> io::Result<String> {
    let mut hasher = Sha256::new();
    files::read(fd, size, &mut |part| {
        hasher.update(part);
        Ok(())
    })?;
    let hash = hasher.finalize();
    Ok(hash.iter().map(|b| format!("{b:02x}")).collect())
}

fn next_backoff(last: Option<Duration>) -> Duration {
    last.map_or(BACKOFF_MIN, |d| (d * 2).min(BACKOFF_MAX))
}

/// One worker slot: keeps a worker process alive and feeds it.
fn worker_thread(sh: &Shared) {
    let mut backoff: Option<Duration> = None;
    // The file a worker died on, for the one retry on a fresh worker.
    let mut carry: Option<Prepared> = None;
    loop {
        if let Some(d) = backoff
            && sh.pause(d)
        {
            return;
        }
        let (generation, epoch) = {
            let g = sh.lock();
            if g.stop {
                return;
            }
            (g.generation, g.epoch)
        };
        let mut link = match (sh.spawn)() {
            Ok(link) => link,
            Err(e) => {
                if backoff.is_none() {
                    log::warn!("scanner: starting a worker: {e}");
                }
                backoff = Some(next_backoff(backoff));
                // Another slot may have a worker; let it have the retry.
                if let Some(p) = carry.take() {
                    let mut g = sh.lock();
                    g.busy -= 1;
                    g.ready.push_front(p);
                    drop(g);
                    sh.cv.notify_all();
                }
                continue;
            }
        };
        let info = link.info().clone();
        let by = Scanner {
            info: &info,
            epoch,
            generation,
            complete: link.complete(),
        };
        {
            let mut g = sh.lock();
            g.up += 1;
            if g.state != ScannerState::Running {
                log::info!("scanner: running, {} rules", info.rules.len());
            }
            g.state = ScannerState::Running;
            g.info = Some(info.clone());
            // A worker of an older generation is replaced at once.
            if g.generation == generation {
                let known = g.rules_missing.len();
                g.rules_missing.extend(link.missing().iter().cloned());
                if g.rules_missing.len() > known {
                    let names: Vec<&str> = g.rules_missing.iter().map(String::as_str).collect();
                    log::error!(
                        "scanner: RULE FILES MISSING from {}: {}; files are scanned without \
                         them. Import each again (trueroot sigs add) or remove it (trueroot \
                         sigs remove)",
                        sh.sigs_dir.display(),
                        names.join(", ")
                    );
                }
                let known = g.rules_damaged.len();
                g.rules_damaged.extend(link.damaged().iter().cloned());
                if g.rules_damaged.len() > known {
                    let names: Vec<&str> = g.rules_damaged.iter().map(String::as_str).collect();
                    log::error!(
                        "scanner: RULE FILES DAMAGED in {0}: {1}; they do not hold what was \
                         imported, and files are scanned without them. Import each again: \
                         trueroot sigs add --licence <SPDX id> <file>, where <file> can be \
                         {0}/<name>.yar to accept what it holds now. Or remove it: trueroot \
                         sigs remove <name>",
                        sh.sigs_dir.display(),
                        names.join(", ")
                    );
                }
            }
        }
        sh.cv.notify_all();
        let failed = loop {
            let Some(mut p) = carry.take().or_else(|| sh.take(generation)) else {
                break false;
            };
            let started = SystemTime::now();
            match link.scan(p.fd.as_fd(), p.cookie.size, sh.limits.scan_timeout) {
                LinkResult::Crash if !p.crashed => {
                    sh.counters.count(SkipReason::WorkerCrash);
                    p.crashed = true;
                    carry = Some(p);
                    break true;
                }
                LinkResult::Crash => {
                    sh.fail(p, SkipReason::WorkerCrash, generation);
                    break true;
                }
                LinkResult::Hung => {
                    sh.fail(p, SkipReason::Timeout, generation);
                    break true;
                }
                result => {
                    sh.finish(p, result, started, &by);
                    backoff = None;
                }
            }
        };
        link.kill();
        drop(link);
        {
            let mut g = sh.lock();
            g.up -= 1;
            if g.up == 0 {
                g.no_worker_since = Instant::now();
            }
        }
        if failed {
            backoff = Some(next_backoff(backoff));
        }
    }
}

/// Identifies one writing of the manifest.
fn manifest_id(sigs_dir: &Path) -> Option<(u64, i64, i64, u64)> {
    let md = fs::metadata(RuleStore::manifest_path(sigs_dir)).ok()?;
    Some((md.ino(), md.mtime(), md.mtime_nsec(), md.len()))
}

enum Step {
    /// Only events to send.
    Flush,
    Housekeep,
    /// A job and the number of execs that asked for it.
    Open(Job, u64),
}

/// The opener: turns queued jobs into open, due files for the workers.
fn opener_thread(sh: &Shared) {
    let mut view = MountView::read().unwrap_or_default();
    let mut view_read = Instant::now();
    let mut looker = Looker::default();
    // None seen yet: the store was read before this thread ran, and a `sigs`
    // command may have changed it since.
    let mut manifest = None;
    let mut unread = false;
    let mut housekept = Instant::now();
    loop {
        let mut out = Vec::new();
        let step = {
            let mut g = sh.lock();
            loop {
                if g.stop {
                    return;
                }
                let now = Instant::now();
                let mut i = 0;
                while i < g.delayed.len() {
                    if g.delayed[i].0 > now {
                        i += 1;
                        continue;
                    }
                    let (_, job) = g.delayed.swap_remove(i);
                    // Straight to the queue: a requeue is not another exec.
                    if let Some(dropped) = g.queue.push(job) {
                        sh.counters.count(SkipReason::QueueOverflow);
                        g.execs.remove(&place(&dropped));
                        g.overflowed.push(dropped);
                    }
                }
                if g.up == 0
                    && g.state != ScannerState::Down
                    && now.duration_since(g.no_worker_since) >= sh.limits.strict_grace
                {
                    g.state = ScannerState::Down;
                    log::error!(
                        "scanner: down, no worker for {} s; files are not being scanned",
                        sh.limits.strict_grace.as_secs()
                    );
                }
                for job in std::mem::take(&mut g.overflowed) {
                    sh.report_skip(&mut g, &job, SkipReason::QueueOverflow, None, &mut out);
                }
                let down = g.state == ScannerState::Down;
                if down {
                    // Nothing will scan these; say so instead of holding them.
                    while let Some(p) = g.ready.pop_front() {
                        sh.counters.count(SkipReason::Down);
                        sh.report_skip(&mut g, &p.job, SkipReason::Down, Some(p.cookie), &mut out);
                    }
                    if let Some((job, _)) = g.pop() {
                        sh.counters.count(SkipReason::Down);
                        sh.report_skip(&mut g, &job, SkipReason::Down, None, &mut out);
                    }
                }
                if !out.is_empty() {
                    g.busy += 1;
                    break Step::Flush;
                }
                if now.duration_since(housekept) >= HOUSEKEEPING {
                    housekept = now;
                    break Step::Housekeep;
                }
                // No more files are held open than there are workers.
                if g.ready.len() < sh.limits.workers
                    && let Some((job, execs)) = g.pop()
                {
                    g.busy += 1;
                    break Step::Open(job, execs);
                }
                g = sh.wait(g, TICK);
            }
        };
        match step {
            Step::Flush => {}
            Step::Housekeep => {
                looker.end_idle(HELPER_IDLE);
                // Notes the day, for items stored now, by the CLI too.
                sh.ages().today();
                let now = sh.clock.now_utc();
                let mut g = sh.lock();
                for s in g.dedup.due_summaries(now) {
                    if let Some(base) = g.bases.get(&s.key) {
                        out.push(report::summary_event(now, &s, base));
                    }
                }
                g.prune_bases();
                if !out.is_empty() {
                    g.busy += 1;
                }
                drop(g);
                let id = Some(manifest_id(&sh.sigs_dir));
                if id != manifest {
                    // Until it could be read, it is looked at every time.
                    match rules_changed(sh) {
                        Ok(()) => (manifest, unread) = (id, false),
                        Err(e) if !unread => {
                            unread = true;
                            log::warn!(
                                "scanner: reading the rule store: {e}; keeping the rules \
                                 in use until it can be read"
                            );
                        }
                        Err(_) => {}
                    }
                }
            }
            Step::Open(job, execs) => {
                let excluded = &sh.excluded;
                let mut look = |path: &Path, follow: bool| match job.trigger {
                    Trigger::Exec => looker.look_started(path, follow),
                    _ => looker.look(path, follow),
                };
                let mut open = |view: &MountView| match (job.trigger, job.tgid) {
                    (Trigger::Exec, Some(tgid)) => {
                        opener::open_exec(tgid, job.key, &job.path, view, excluded, &mut look)
                    }
                    _ => opener::open_path(&job.path, Some(job.key), view, excluded, &mut look),
                };
                let mut opened = open(&view);
                // A file on a mount newer than the table cannot be keyed.
                if matches!(opened, Opened::Skip(SkipReason::Unresolved))
                    && view_read.elapsed() >= HOUSEKEEPING
                {
                    if let Ok(fresh) = MountView::read() {
                        view = fresh;
                    }
                    view_read = Instant::now();
                    opened = open(&view);
                }
                let id = match &opened {
                    Opened::File { fd, .. } => Ident::of(fd.as_fd()),
                    Opened::Skip(_) => Ident::Unknown,
                };
                let mut g = sh.lock();
                match opened {
                    Opened::Skip(reason) => {
                        g.requeues.remove(&job.key);
                        sh.counters.count(reason);
                        sh.report_skip(&mut g, &job, reason, None, &mut out);
                    }
                    Opened::File { fd, cookie, .. } => {
                        let generation = g.generation;
                        let known = g.cache.due(job.key, &id, cookie, generation) == Due::No;
                        if known {
                            sh.report_hits(&mut g, &job, execs, cookie, &mut out);
                        }
                        if known && !sh.unanswered(&g, &job, execs, cookie) {
                            g.requeues.remove(&job.key);
                        } else if cookie.size > sh.limits.max_scan_bytes {
                            sh.counters.count(SkipReason::Size);
                            g.cache.record(
                                job.key,
                                &id,
                                cookie,
                                generation,
                                Verdict::Failed(SkipReason::Size),
                            );
                            sh.report_skip(&mut g, &job, SkipReason::Size, Some(cookie), &mut out);
                        } else if files::reads_refused(fd.as_fd()) {
                            // Several workers did not come back from such files.
                            g.requeues.remove(&job.key);
                            let reason = SkipReason::Timeout;
                            sh.counters.count(reason);
                            sh.report_skip(&mut g, &job, reason, Some(cookie), &mut out);
                        } else {
                            g.ready.push_back(Prepared {
                                job,
                                fd,
                                id,
                                cookie,
                                crashed: false,
                            });
                        }
                    }
                }
                if out.is_empty() {
                    g.busy -= 1;
                }
                drop(g);
                sh.cv.notify_all();
            }
        }
        // Every step that leaves an event to send also leaves `busy` raised:
        // an idle scanner has reported everything.
        if !out.is_empty() {
            sh.send(out);
            sh.lock().busy -= 1;
            sh.cv.notify_all();
        }
    }
}

/// The manifest was rewritten: if it says anything new, every worker starts
/// again with the new rules and every watched file is due. The epoch alone
/// does not tell: two writers can have given the same one.
fn rules_changed(sh: &Shared) -> io::Result<()> {
    let store = RuleStore::load(&sh.sigs_dir)?;
    let mut g = sh.lock();
    if store.epoch() == g.epoch && store.list() == g.sources {
        return Ok(());
    }
    log::info!("scanner: rules epoch {} -> {}", g.epoch, store.epoch());
    g.epoch = store.epoch();
    g.sources = store.list().to_vec();
    g.rules_missing.clear();
    g.rules_damaged.clear();
    g.generation += 1;
    g.sweep_wanted = true;
    drop(g);
    sh.cv.notify_all();
    Ok(())
}

fn sweep_job(key: InodeKey, path: &Path, priority: Priority) -> Job {
    Job {
        key,
        path: path.to_owned(),
        trigger: Trigger::Sweep,
        priority,
        tgid: None,
        context: None,
    }
}

/// Queues the files at `paths`, which were known to be bad, before others.
/// Leaves those that it got no answer about.
fn requeue_known_bad(sh: &Shared, paths: &mut Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    let view = match MountView::read() {
        Ok(view) => view,
        Err(e) => return log::warn!("scanner: known-bad files: reading the mount table: {e}"),
    };
    let mut looker = Looker::default();
    paths.retain(|path| {
        if sh.lock().stop {
            return false;
        }
        if view.hang.is_hang(path) {
            sh.unseen(path, SkipReason::Fs);
            return false;
        }
        let stx = looker.look(path, false).and_then(|fd| statx_fd(fd.as_fd()));
        let reason = match stx.map(|stx| view.mounts.key(&stx)) {
            Ok(Ok(key)) => {
                sh.submit(sweep_job(key, path, Priority::High));
                return false;
            }
            Ok(Err(_)) => SkipReason::Unresolved,
            Err(e) => opener::why_not(&e),
        };
        if reason == SkipReason::Vanished {
            return false;
        }
        sh.unseen(path, reason);
        true
    });
}

/// The sweeper: every file under the watch directories, at start, after a
/// rule change and every `av_sweep_interval_s`. It also purges expired
/// quarantine items, before each sweep and every [`PURGE_EVERY`]. Before all
/// that, once: it queues what was known to be bad, and removes the deny entries
/// of files that went away while no daemon ran.
fn sweep_thread(sh: &Shared) {
    let mut known_bad: Vec<PathBuf> = {
        let resp = sh.resp();
        resp.bad.all().iter().map(|i| i.path.clone()).collect()
    };
    requeue_known_bad(sh, &mut known_bad);
    {
        let mut resp = sh.resp();
        let gone = resp.deny.collect();
        if gone > 0 {
            log::info!("antivirus: {gone} deny entries of files that are gone were removed");
        }
        sh.deny_entries.store(resp.deny.len(), Ordering::Relaxed);
    }
    let homes = trueroot_common::fsid::read_lossy("/etc/passwd")
        .map(|passwd| trueroot_policy::homes_from_passwd(&passwd))
        .unwrap_or_default();
    let boot = || sh.clock.boot_ns().map(Duration::from_nanos);
    let mut next = Instant::now();
    let mut purged = boot();
    loop {
        let mut g = sh.lock();
        let sweep = loop {
            if g.stop {
                return;
            }
            let running = g.state == ScannerState::Running && g.up > 0;
            if running && (g.sweep_wanted || Instant::now() >= next) {
                g.sweep_wanted = false;
                break true;
            }
            if boot()
                .zip(purged)
                .is_some_and(|(now, at)| now >= at + PURGE_EVERY)
            {
                break false;
            }
            g = sh.wait(g, TICK);
        };
        drop(g);
        purged = boot();
        sh.purge_expired();
        requeue_known_bad(sh, &mut known_bad);
        if !sweep {
            continue;
        }
        next = Instant::now() + sh.limits.sweep_every;
        let view = match MountView::read() {
            Ok(view) => view,
            Err(e) => {
                log::warn!("scanner: sweep skipped, reading the mount table: {e}");
                continue;
            }
        };
        let mut looker = Looker::default();
        // How long each owner's directories kept this sweep waiting.
        let mut late: BTreeMap<u32, Duration> = BTreeMap::new();
        let mut list = |dir: &Path, f: &mut dyn FnMut(Entry)| {
            if sh.lock().stop {
                return false;
            }
            let owner = files::owner_of(dir);
            let late = late.entry(owner).or_default();
            let limit = match *late < LATE_MAX {
                true => files::LIST_LIMIT,
                false => LATE_LIMIT,
            };
            if let Err(e) = looker.list(owner, dir, limit, f) {
                if matches!(opener::no_answer(&e), Some(NoAnswer::Late)) {
                    *late += limit;
                }
                match (opener::why_not(&e), e.raw_os_error()) {
                    // Not there, or no directory (any more).
                    (_, Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)) => {}
                    (SkipReason::Vanished, _) => sh.unseen(dir, SkipReason::IoError),
                    (reason, _) => sh.unseen(dir, reason),
                }
            }
            true
        };
        for root in sweep::expand_watch_dirs(&sh.watch_dirs, &homes) {
            sweep::walk(&root, &sh.excluded, &view.hang, &mut list, |path, entry| {
                sweep_file(sh, &view, path, entry);
            });
        }
    }
}

fn sweep_file(sh: &Shared, view: &MountView, path: &Path, entry: &Entry) {
    // The sweep yields to everything else: it adds nothing while the
    // backlog is half the queue.
    let mut g = sh.lock();
    while !g.stop && g.backlog() >= sh.limits.queue_max / 2 {
        g = sh.wait(g, TICK);
    }
    if g.stop {
        return;
    }
    drop(g);
    let Some(dev) = view.mounts.dev(entry.mnt_id) else {
        sh.counters.count(SkipReason::Unresolved);
        return;
    };
    let key = InodeKey {
        dev,
        ino: entry.ino,
    };
    let g = sh.lock();
    let due = g.cache.due_unopened(key, entry.cookie, g.generation);
    drop(g);
    if due != Due::No {
        sh.submit(sweep_job(key, path, Priority::Low));
    }
}

/// Queues scan jobs. Cheap to clone; never blocks on a scan.
#[derive(Clone)]
pub struct JobSender(Arc<Shared>);

impl JobSender {
    /// Queues `job` and returns at once. A full queue drops its newest
    /// lowest-priority job, which is counted `queue_overflow` and reported.
    /// False when the job is not wanted at all: the manager has shut down, or its
    /// path is one of the scanner's own directories (an exec is not asked here).
    pub fn try_send(&self, job: Job) -> bool {
        self.0.submit(job)
    }
}

pub struct Manager {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl Manager {
    /// Starts the scanner's threads. `store` says which rules are current;
    /// `spawn` starts one worker with them and is called again whenever a
    /// worker has to be replaced.
    pub fn start(
        cfg: &Config,
        store: RuleStore,
        events: SyncSender<Event>,
        clock: Arc<dyn Clock>,
        spawn: impl Fn() -> io::Result<Box<dyn WorkerLink + Send>> + Send + Sync + 'static,
    ) -> Manager {
        Self::start_with_deny(cfg, store, events, clock, Box::new(NoDenyMap), spawn)
    }

    /// [`Self::start`] with the kernel deny table to respond through. At
    /// start it drains the CLI outbox, before any thread runs.
    pub fn start_with_deny(
        cfg: &Config,
        store: RuleStore,
        events: SyncSender<Event>,
        clock: Arc<dyn Clock>,
        deny: Box<dyn DenyMap + Send>,
        spawn: impl Fn() -> io::Result<Box<dyn WorkerLink + Send>> + Send + Sync + 'static,
    ) -> Manager {
        let limits = cfg.av_limits();
        let av_dir = cfg.av_dir();
        let allow = AllowList::open(&av_dir.join("allow.json")).unwrap_or_else(|e| {
            log::error!("scanner: allow list unreadable, treated as empty: {e}");
            AllowList::default()
        });
        let bad = KnownBad::open(&av_dir.join("known-bad.json")).unwrap_or_else(|e| {
            log::error!("scanner: known-bad list unreadable, treated as empty: {e}");
            KnownBad::default()
        });
        let quarantine = QuarantineStore::open(&cfg.quarantine_dir(), cfg.quarantine_max_bytes)
            .inspect_err(|e| {
                log::error!("scanner: quarantine store unavailable; matches only alert: {e}");
            })
            .map(QuarantineStore::by_helper)
            .ok();
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                stop: false,
                state: ScannerState::Starting,
                up: 0,
                no_worker_since: Instant::now(),
                generation: 0,
                epoch: store.epoch(),
                sources: store.list().to_vec(),
                rules_missing: BTreeSet::new(),
                rules_damaged: BTreeSet::new(),
                info: None,
                queue: ScanQueue::new(limits.queue_max),
                ready: VecDeque::new(),
                delayed: Vec::new(),
                overflowed: Vec::new(),
                busy: 0,
                requeues: BTreeMap::new(),
                execs: BTreeMap::new(),
                cache: VerdictCache::new(CACHE_CAP),
                dedup: Dedup::new(DEDUP_CAP, limits.dedup_every),
                bases: BTreeMap::new(),
                sweep_wanted: false,
                responding: BTreeMap::new(),
            }),
            cv: Condvar::new(),
            counters: ScannerCounters::default(),
            limits,
            excluded: excluded_roots(cfg),
            watch_dirs: cfg.av_watch_dirs.clone(),
            sigs_dir: store.dir().to_owned(),
            events: Mutex::new(Some(events)),
            ages: Mutex::new(RetentionClock::new(clock.clone(), "quarantine")),
            clock,
            spawn: Box::new(spawn),
            cfg: cfg.clone(),
            deny_entries: AtomicU64::new(deny.len()),
            resp: Mutex::new(Resp { deny, allow, bad }),
            store: quarantine,
            quarantine_failed: AtomicU64::new(0),
            quarantine_unsettled: AtomicU64::new(0),
            outbox_dir: cfg.outbox_dir(),
            outbox_pending: AtomicU64::new(0),
            outbox_refused: AtomicU64::new(0),
        });
        shared.drain_outbox();
        let mut threads = Vec::new();
        let mut start = |name: String, run: fn(&Shared)| {
            let sh = shared.clone();
            threads.push(
                thread::Builder::new()
                    .name(name)
                    .spawn(move || run(&sh))
                    .expect("spawning a scanner thread"),
            );
        };
        start("trueroot-avopen".into(), opener_thread);
        for n in 0..limits.workers {
            start(format!("trueroot-avw{n}"), worker_thread);
        }
        start("trueroot-avsweep".into(), sweep_thread);
        Manager { shared, threads }
    }

    pub fn job_sender(&self) -> JobSender {
        JobSender(self.shared.clone())
    }

    pub fn counters(&self) -> &ScannerCounters {
        &self.shared.counters
    }

    /// The cached verdict for `key`, whatever cookie and epoch it is for.
    pub fn verdict(&self, key: InodeKey) -> Option<Verdict> {
        self.shared.lock().cache.get(key).map(|e| e.verdict.clone())
    }

    /// Whether the deny table holds `key`.
    pub fn denied(&self, key: InodeKey) -> bool {
        self.shared.resp().deny.contains(key)
    }

    /// Drains the CLI outbox; the daemon calls it on every status tick.
    pub fn drain_outbox(&self) {
        self.shared.drain_outbox();
    }

    /// [`Self::snapshot`] without a look at the quarantine, which can be large.
    pub fn state(&self) -> ScannerSnapshot {
        let g = self.shared.lock();
        let c = &self.shared.counters;
        let info = g.info.as_ref();
        ScannerSnapshot {
            state: g.state,
            workers: g.up as u64,
            rules_epoch: g.epoch,
            rules: info.map_or(0, |i| i.rules.len() as u64),
            rules_missing: g.rules_missing.iter().cloned().collect(),
            rules_damaged: g.rules_damaged.iter().cloned().collect(),
            landlock_abi: info.and_then(|i| i.landlock_abi),
            seccomp: info.is_some_and(|i| i.seccomp),
            uid: info.map_or(0, |i| i.uid),
            backlog: g.backlog() as u64,
            scanned: c.scanned.load(Ordering::Relaxed),
            matches: c.matches.load(Ordering::Relaxed),
            skipped_by_size: c.skipped_by_size.load(Ordering::Relaxed),
            unscanned_by_reason: std::array::from_fn(|i| c.unscanned[i].load(Ordering::Relaxed)),
            kernel_record_drops: c.kernel_record_drops.load(Ordering::Relaxed),
            deny_entries: self.shared.deny_entries.load(Ordering::Relaxed),
            quarantine_items: 0,
            quarantine_bytes: 0,
            quarantine_failed: self.shared.quarantine_failed.load(Ordering::Relaxed),
            quarantine_unsettled: self.shared.quarantine_unsettled.load(Ordering::Relaxed),
            outbox_pending: self.shared.outbox_pending.load(Ordering::Relaxed),
            outbox_refused: self.shared.outbox_refused.load(Ordering::Relaxed),
        }
    }

    pub fn snapshot(&self) -> ScannerSnapshot {
        let (quarantine_items, quarantine_bytes) =
            self.shared.store.as_ref().map_or((0, 0), |q| q.usage());
        ScannerSnapshot {
            quarantine_items,
            quarantine_bytes,
            ..self.state()
        }
    }

    /// Tells every thread to stop and lets go of the event channel now, for a
    /// manager that another thread does not give back.
    pub fn give_up(&self) {
        self.shared.lock().stop = true;
        self.shared.cv.notify_all();
        self.shared.let_go();
    }

    /// Stops every thread and worker and lets go of the event channel. A
    /// worker in the middle of a file is given up to the scan deadline, but no
    /// thread more than [`STOP_WAIT`]: one that takes longer is not waited for,
    /// and ends with this process.
    pub fn shutdown(self) {
        self.shared.lock().stop = true;
        self.shared.cv.notify_all();
        let until = Instant::now() + STOP_WAIT;
        for t in self.threads {
            while !t.is_finished() && Instant::now() < until {
                thread::sleep(Duration::from_millis(10));
            }
            if !t.is_finished() {
                let name = t.thread().name().unwrap_or("a thread");
                log::error!("scanner: {name} does not end; not waiting for it");
            } else if t.join().is_err() {
                log::error!("a scanner thread panicked");
            }
        }
        self.shared.let_go();
    }
}

#[cfg(test)]
mod retry_tests;
