//! A bounded queue and a thread of its own for a sink that can block.
//!
//! Every sink is written from one thread (`pipeline.rs`). A file write that
//! does not return (a frozen file system, a hung mount) would stop the other
//! sinks, the decoder and the coverage events with it, while the heartbeat
//! went on. Behind a [`QueuedSink`] it stops only its own feed. The store and
//! the detection tap have queues already.

use std::collections::VecDeque;
use std::io;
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

/// Events other than telemetry that fit on top of a full queue.
const PRIORITY_ROOM: usize = 1024;

/// The largest buffer, in events, that a drained queue keeps.
const QUEUE_KEEP: usize = 1024;

#[derive(Default)]
struct Queue {
    events: VecDeque<Event>,
    closed: bool,
}

struct Shared {
    queue: Mutex<Queue>,
    /// An event was queued, or the queue was closed.
    work: Condvar,
    /// An event was taken.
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
            let Some(event) = q.events.pop_front() else {
                if q.closed {
                    return;
                }
                q.events.shrink_to(QUEUE_KEEP);
                q = self.work.wait(q).unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            *self.writing() = Some(Instant::now());
            drop(q);
            self.room.notify_one();
            if let Err(e) = inner.write(&event) {
                let n = self.stats.write_errors.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 1024 == 1 {
                    log::warn!("event sink write failed ({n} so far): {e}");
                }
            }
            *self.writing() = None;
            q = self.lock();
        }
    }
}

/// Writes to `inner` from a thread of its own, through a bounded queue.
///
/// A full queue holds the caller back for as long as the sink makes
/// progress, so a slow disk loses nothing here and the pipeline's own limits
/// apply. Once the write under way is older than `stall`, an event that
/// finds no room is dropped instead and counted in
/// [`EcsStats::dropped_queue`] (a coverage event is never counted), so one
/// stuck write costs the caller at most `stall`.
///
/// Dropping it writes what is queued first, however long that takes.
pub struct QueuedSink {
    name: String,
    shared: Arc<Shared>,
    keep: EventFilter,
    depth: usize,
    stall: Duration,
    writer: Option<JoinHandle<()>>,
}

impl QueuedSink {
    /// `name` is the thread's. `depth` bounds the telemetry in the queue;
    /// alerts and coverage events have [`PRIORITY_ROOM`] more. An event `keep`
    /// rejects is neither queued nor counted.
    pub fn spawn(
        name: &str,
        inner: impl EventSink + Send + 'static,
        keep: EventFilter,
        stats: Arc<EcsStats>,
        depth: usize,
        stall: Duration,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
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
            name: name.to_owned(),
            shared,
            keep,
            depth: depth.max(1),
            stall,
            writer: Some(writer),
        })
    }

    /// How long a full queue is worth waiting for; `None` when the write
    /// under way is stuck.
    fn patience(&self) -> Option<Duration> {
        let spent = self
            .shared
            .writing()
            .map_or(Duration::ZERO, |t| t.elapsed());
        self.stall.checked_sub(spent).filter(|d| !d.is_zero())
    }
}

impl EventSink for QueuedSink {
    /// Always `Ok`: what the sink does not get is counted in its own
    /// [`EcsStats`].
    fn write(&mut self, event: &Event) -> io::Result<()> {
        if !(self.keep)(event) {
            return Ok(());
        }
        let limit = if is_telemetry(event) {
            self.depth
        } else {
            self.depth + PRIORITY_ROOM
        };
        let mut q = self.shared.lock();
        while q.events.len() >= limit {
            let Some(left) = self.patience() else {
                drop(q);
                if event.event.action != "coverage" {
                    let stats = &self.shared.stats;
                    let n = stats.dropped_queue.fetch_add(1, Ordering::Relaxed) + 1;
                    if n % 1024 == 1 {
                        log::warn!(
                            "{}: a write is stuck, event dropped ({n} so far)",
                            self.name
                        );
                    }
                }
                return Ok(());
            };
            q = self
                .shared
                .room
                .wait_timeout(q, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        q.events.push_back(event.clone());
        drop(q);
        self.shared.work.notify_one();
        Ok(())
    }
}

impl Drop for QueuedSink {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.work.notify_one();
        if let Some(t) = self.writer.take()
            && t.join().is_err()
        {
            log::error!("{}: writer thread panicked", self.name);
        }
    }
}
