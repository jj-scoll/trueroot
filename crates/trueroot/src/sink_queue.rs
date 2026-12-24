//! A bounded queue and a thread of its own for a sink that can block.
//!
//! Every sink is written from one thread (`pipeline.rs`). A file write that
//! does not return (a frozen file system, a hung mount), or a feed that
//! writes slower than events come, would hold back the other sinks, the
//! decoder and the coverage events with it, while the heartbeat went on.
//! Behind a [`QueuedSink`] it stops only its own feed. The store and the
//! detection tap have queues already.

use std::collections::VecDeque;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use trueroot_events::Event;

use crate::pipeline::EventSink;
use crate::sink::{EcsStats, EventFilter};
use crate::store::is_telemetry;

/// A single write under way for longer than this is stuck, not slow.
pub const STALL_AFTER: Duration = Duration::from_secs(2);

/// How long a feed may hold its caller back, in all, until it has caught up:
/// written everything that was queued. One that needs more does not keep up,
/// however short each write is.
pub const BEHIND_AFTER: Duration = Duration::from_secs(10);

/// What a stop gives a feed to write its queue and close its file. The feeds
/// stop one after the other. The units let a stop take 90 s
/// (`TimeoutStopSec=`), then systemd kills. That is no guarantee: the store's
/// queue has no time limit.
pub const STOP_AFTER: Duration = Duration::from_secs(5);

/// What a [`QueuedSink`] holds, and how long it holds the caller back.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Telemetry events in the queue.
    pub depth: usize,
    /// Memory of the queue when telemetry is added, by [`event_bytes`].
    pub bytes: usize,
    /// See [`STALL_AFTER`].
    pub stall: Duration,
    /// See [`BEHIND_AFTER`].
    pub behind: Duration,
    /// See [`STOP_AFTER`].
    pub stop: Duration,
}

/// Events other than telemetry that fit on top of a full queue, and their
/// memory.
const PRIORITY_ROOM: usize = 1024;
pub const PRIORITY_BYTES: usize = 16 << 20;

/// The largest buffer, in events, that a drained queue keeps.
const QUEUE_KEEP: usize = 1024;

/// Memory that a queued copy of `e` takes: the event itself, what can grow
/// large in it, and a margin for the rest (`tests/event_size.rs` measures it).
pub fn event_bytes(e: &Event) -> usize {
    /// Short strings and lists that every event has, or that are rare.
    const REST: usize = 640;
    /// A coverage or response report.
    const REPORT: usize = 16 << 10;
    /// An allocation of `n` bytes, as the allocator rounds it up.
    fn alloc(n: usize) -> usize {
        match n {
            0 => 0,
            1..=128 => n.next_multiple_of(16),
            _ => n.next_multiple_of(n.next_power_of_two() / 8),
        }
    }
    fn text(s: Option<&str>) -> usize {
        alloc(s.map_or(0, str::len))
    }
    fn list<T>(v: &[T], each: impl Fn(&T) -> usize) -> usize {
        alloc(size_of_val(v)) + v.iter().map(each).sum::<usize>()
    }
    let mut n = alloc(size_of::<Event>()) + REST;
    if let Some(p) = &e.process {
        n += text(Some(&p.executable)) + list(&p.args, |a| text(Some(a)));
    }
    if let Some(f) = &e.file {
        n += text(Some(&f.path)) + text(f.directory.as_deref()) + text(f.target_path.as_deref());
    }
    if let Some(l) = &e.lineage {
        n += list(&l.chain, |id| text(Some(id.as_str())))
            + list(&l.orphan_of, |id| text(Some(id.as_str())))
            + list(&l.tag_origin, |o| {
                text(Some(o.entity.as_str())) + text(o.catalogue_id.as_deref())
            })
            + text(l.reason.as_deref())
            + text(l.fs_directory.as_ref().map(|d| d.path.as_str()));
        if let Some(b) = &l.burst {
            n += list(&b.sample, |s| text(Some(s)))
                + text(Some(&b.first_command_line))
                + text(Some(&b.last_command_line));
        }
        if l.coverage.is_some() || l.response.is_some() {
            n += REPORT;
        }
    }
    n
}

struct Queued {
    event: Box<Event>,
    bytes: usize,
    telemetry: bool,
}

#[derive(Default)]
struct Queue {
    events: VecDeque<Queued>,
    /// Sum over `events`.
    bytes: usize,
    /// How many of `events` are telemetry.
    telemetry: usize,
    /// How long the caller has waited for room since the queue was last empty.
    waited: Duration,
    /// An event is being written; whether it is a coverage event.
    under_way: Option<bool>,
    closed: bool,
    /// The writer has written everything and closed the sink.
    done: bool,
}

impl Queue {
    fn push(&mut self, q: Queued) {
        self.bytes += q.bytes;
        self.telemetry += usize::from(q.telemetry);
        self.events.push_back(q);
    }

    fn remove(&mut self, at: usize) -> Option<Queued> {
        let q = self.events.remove(at)?;
        self.bytes -= q.bytes;
        self.telemetry -= usize::from(q.telemetry);
        Some(q)
    }

    fn remove_oldest_telemetry(&mut self) -> Option<Queued> {
        if self.telemetry == 0 {
            return None;
        }
        let at = self.events.iter().position(|q| q.telemetry)?;
        self.remove(at)
    }
}

struct Shared {
    /// The writer thread's.
    name: String,
    limits: Limits,
    queue: Mutex<Queue>,
    /// An event was queued, or the queue was closed.
    work: Condvar,
    /// An event was taken, or the writer is done.
    room: Condvar,
    stats: Arc<EcsStats>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn writing(&self) -> MutexGuard<'_, Option<Instant>> {
        self.stats
            .writing_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The writer thread: until the queue is closed and empty.
    fn run(&self, mut inner: impl EventSink) {
        let mut q = self.lock();
        loop {
            let Some(next) = q.remove(0) else {
                q.waited = Duration::ZERO;
                self.stats.behind.store(false, Ordering::Relaxed);
                if q.closed {
                    break;
                }
                q.events.shrink_to(QUEUE_KEEP);
                q = self.work.wait(q).unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            // With the wait used up, a full queue drops until it was empty.
            if q.waited < self.limits.behind
                && q.events.len() <= self.limits.depth / 2
                && q.bytes <= self.limits.bytes / 2
            {
                self.stats.behind.store(false, Ordering::Relaxed);
            }
            q.under_way = Some(is_coverage(&next.event));
            *self.writing() = Some(Instant::now());
            drop(q);
            self.room.notify_one();
            // A panic must not end the thread: the feed would be dead, and
            // what is queued lost without a count.
            match catch_unwind(AssertUnwindSafe(|| inner.write(&next.event))) {
                Ok(Ok(())) => {}
                Ok(Err(e)) => self.failed(&e.to_string()),
                Err(_) => self.failed("the sink panicked"),
            }
            *self.writing() = None;
            q = self.lock();
            q.under_way = None;
        }
        drop(q);
        // Closing a file can block as a write can: a stop waits for `done`.
        if catch_unwind(AssertUnwindSafe(move || drop(inner))).is_err() {
            log::error!("{}: the sink panicked when it was closed", self.name);
        }
        self.lock().done = true;
        self.room.notify_one();
    }

    fn failed(&self, why: &str) {
        let n = self.stats.write_errors.fetch_add(1, Ordering::Relaxed) + 1;
        if n % 1024 == 1 {
            log::warn!("{}: write failed ({n} so far): {why}", self.name);
        }
    }

    /// Counts an event that does not reach the sink.
    fn lost(&self, coverage: bool) {
        if coverage {
            self.stats.dropped_coverage.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let n = self.stats.dropped_queue.fetch_add(1, Ordering::Relaxed) + 1;
        if n % 1024 == 1 {
            log::warn!(
                "{}: the feed is stuck or too slow, event dropped ({n} so far)",
                self.name
            );
        }
    }

    fn fits(&self, q: &Queue, telemetry: bool, bytes: usize) -> bool {
        let (events, room) = if telemetry {
            (self.limits.depth, self.limits.bytes)
        } else {
            (
                self.limits.depth + PRIORITY_ROOM,
                self.limits.bytes + PRIORITY_BYTES,
            )
        };
        q.events.is_empty() || (q.events.len() < events && q.bytes + bytes <= room)
    }

    /// How long a full queue is worth waiting for; `None` when the feed is
    /// stuck or does not keep up.
    fn patience(&self, q: &Queue) -> Option<Duration> {
        let writing = self.writing().map_or(Duration::ZERO, |t| t.elapsed());
        let write = self.limits.stall.checked_sub(writing)?;
        let left = self.limits.behind.checked_sub(q.waited)?.min(write);
        Some(left).filter(|d| !d.is_zero())
    }
}

fn is_coverage(e: &Event) -> bool {
    e.event.action == "coverage"
}

/// Writes to `inner` from a thread of its own, through a bounded queue.
///
/// A full queue holds the caller back at first, so a burst that the sink works
/// off in time loses nothing here. Once the write under way is older than
/// `stall`, or the caller has waited `behind` in all since the queue was last
/// empty, an event that finds no room is dropped and counted instead: telemetry
/// first, the oldest that is queued when the new event is an alert. So a stuck
/// write costs the caller at most `stall`, and a slow sink at most `behind`
/// until it has caught up, however long that takes.
///
/// What is lost counts in [`EcsStats::dropped_queue`], a coverage event in
/// [`EcsStats::dropped_coverage`].
///
/// Dropping it writes what is queued and closes the sink, for at most `stop`.
/// Then the rest counts as lost, with the event being written (which can still
/// arrive), and the thread is left behind.
pub struct QueuedSink {
    shared: Arc<Shared>,
    keep: EventFilter,
    writer: Option<JoinHandle<()>>,
}

impl QueuedSink {
    /// `name` is the thread's. `limits` bounds the telemetry in the queue;
    /// alerts and coverage events have [`PRIORITY_ROOM`] and
    /// [`PRIORITY_BYTES`] more. An event `keep` rejects is neither queued nor
    /// counted.
    pub fn spawn(
        name: &str,
        inner: impl EventSink + Send + 'static,
        keep: EventFilter,
        stats: Arc<EcsStats>,
        limits: Limits,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            name: name.to_owned(),
            limits: Limits {
                depth: limits.depth.max(1),
                ..limits
            },
            queue: Mutex::default(),
            work: Condvar::new(),
            room: Condvar::new(),
            stats,
        });
        let sh = shared.clone();
        let writer = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || sh.run(inner))?;
        Ok(Self {
            shared,
            keep,
            writer: Some(writer),
        })
    }
}

impl EventSink for QueuedSink {
    /// Always `Ok`: what the sink does not get is counted in its own
    /// [`EcsStats`].
    fn write(&mut self, event: &Event) -> io::Result<()> {
        if !(self.keep)(event) {
            return Ok(());
        }
        let sh = &*self.shared;
        let telemetry = is_telemetry(event);
        let bytes = event_bytes(event);
        let mut q = sh.lock();
        while !sh.fits(&q, telemetry, bytes) {
            let Some(left) = sh.patience(&q) else {
                sh.stats.behind.store(true, Ordering::Relaxed);
                if !telemetry && q.remove_oldest_telemetry().is_some() {
                    sh.lost(false);
                    continue;
                }
                drop(q);
                sh.lost(is_coverage(event));
                return Ok(());
            };
            let begun = Instant::now();
            q = sh
                .room
                .wait_timeout(q, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            q.waited += begun.elapsed();
        }
        q.push(Queued {
            event: Box::new(event.clone()),
            bytes,
            telemetry,
        });
        drop(q);
        sh.work.notify_one();
        Ok(())
    }
}

impl Drop for QueuedSink {
    fn drop(&mut self) {
        let sh = &*self.shared;
        let begun = Instant::now();
        let mut q = sh.lock();
        q.closed = true;
        sh.work.notify_one();
        while !q.done {
            let left = sh.limits.stop.saturating_sub(begun.elapsed());
            if left.is_zero() {
                let under_way = q.under_way.take();
                log::error!(
                    "{}: not done {:?} after the stop; {} events count as lost",
                    sh.name,
                    sh.limits.stop,
                    q.events.len() + usize::from(under_way.is_some())
                );
                if let Some(coverage) = under_way {
                    sh.lost(coverage);
                }
                while let Some(e) = q.remove(0) {
                    sh.lost(is_coverage(&e.event));
                }
                return;
            }
            q = sh
                .room
                .wait_timeout(q, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        drop(q);
        if let Some(t) = self.writer.take()
            && t.join().is_err()
        {
            log::error!("{}: writer thread panicked", sh.name);
        }
    }
}
