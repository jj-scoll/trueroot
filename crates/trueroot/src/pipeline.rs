//! Two-thread event pipeline: raw bytes in, decoded and enriched events out
//! to every sink.
//!
//! ```text
//! ring-buffer reader --raw bytes--> [decode -> entity cache] --Event--> [sinks]
//!   (Task 9, caller's thread)            thread 1                       thread 2
//! ```
//!
//! Both hand-offs are bounded (`SyncSender`), so a slow sink applies
//! backpressure to the decoder and then to the producer, which must use
//! `try_send` rather than block the ring buffer: on a full queue it drops and
//! counts telemetry, and holds alerts (`kernel_maps.rs`). Each sink is
//! independent: one failing does not skip the others. All are written from
//! one thread, so a sink that can block belongs behind a
//! [`crate::sink_queue::QueuedSink`].
//! Decode drops, sink failures and clock fallbacks are counted in shared
//! atomics and readable while running via [`Pipeline::stats`].

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use trueroot_common::RawExec;
use trueroot_common::tags;
use trueroot_events::Event;

use crate::clock::Clock;
use crate::decode::{DecodeCounters, DecodeStats, RawEvent, Record, decode_record_counted};
use crate::entity::EntityCache;
use crate::fim::{FimHandle, FimMsg};
use crate::identity::Identity;

/// How long after a stop began the decoder is waited for, and so whatever waits
/// for room in its queue. The ring reader may use 10 s of it for the rings, and
/// two feeds that are slow, not stuck, hold the decoder back for 10 s each
/// ([`crate::sink_queue::BEHIND_AFTER`]). The sinks have as long after that.
/// The units let a stop take 90 s (`TimeoutStopSec=`).
pub const STOP_MAX: Duration = Duration::from_secs(30);

/// What a thread has at least, when the rest of the stop took that long.
const STOP_LEAST: Duration = Duration::from_secs(5);

/// Whether `thread` ends by `until`, or within [`STOP_LEAST`].
fn ends(thread: &JoinHandle<()>, until: Instant) -> bool {
    let until = until.max(Instant::now() + STOP_LEAST);
    while !thread.is_finished() {
        if Instant::now() >= until {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Waits for `thread`, but not for one that hangs: that one ends with the
/// process. Whether it has ended.
pub fn end_by(thread: JoinHandle<()>, until: Instant) -> bool {
    let name = thread.thread().name().unwrap_or("a thread").to_owned();
    if !ends(&thread, until) {
        log::error!("{name} hangs: the stop goes on, and what it still had to do is lost");
        return false;
    }
    if thread.join().is_err() {
        log::error!("{name} panicked");
    }
    true
}

/// A destination for finished events (the JSON-lines file, the store).
pub trait EventSink {
    fn write(&mut self, event: &Event) -> io::Result<()>;
}

/// A point-in-time copy of the pipeline's counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PipelineSnapshot {
    /// Raw records dropped by `decode`, by reason.
    pub decode: DecodeStats,
    /// Failed `EventSink::write` calls, summed over all sinks.
    pub sink_failures: u64,
    /// Events stamped with `now` because `CLOCK_BOOTTIME` was unreadable.
    pub clock_fallbacks: u64,
    /// See [`EntityCache::live_evicted`].
    pub live_evicted: u64,
    /// See [`EntityCache::parents_unchecked`].
    pub parents_unchecked: u64,
    /// Both worker threads are still running. False after [`Pipeline::shutdown`]
    /// and when either thread has died (panicked) while the pipeline is live.
    pub alive: bool,
}

pub struct Pipeline {
    tx: SyncSender<Vec<u8>>,
    events: SyncSender<Event>,
    decode: Arc<DecodeCounters>,
    sink_failures: Arc<AtomicU64>,
    clock_fallbacks: Arc<AtomicU64>,
    live_evicted: Arc<AtomicU64>,
    parents_unchecked: Arc<AtomicU64>,
    /// See [`Pipeline::decoded_ns`].
    decoded_ns: Arc<AtomicU64>,
    decoder: JoinHandle<()>,
    writer: JoinHandle<()>,
    /// The writer ends with the last event it has, whoever has a sender.
    closing: Arc<AtomicBool>,
}

/// Called in the decoder thread for each exec, with the raw record and the
/// event made from it, before the event goes to the sinks. It must not
/// block: every record waits behind it.
pub type ExecTap = Box<dyn FnMut(&RawExec, &Event) + Send>;

/// Called in the decoder thread for each raw exec and exit record, before
/// the entity cache. Returning true consumes the record: it reaches neither
/// the cache, the exec tap nor any sink (the canary, item 8 D). It must not
/// block.
pub type CanaryTap = Box<dyn FnMut(&RawEvent) -> bool + Send>;

/// The ring reader sends this once, behind the last record that waited in the
/// ring at start. No ring record is empty.
pub const START_DONE: Vec<u8> = Vec::new();

/// Observers of the decoded stream. The default has none.
#[derive(Default)]
pub struct Taps {
    /// The decoder sleeps this long before its first record, so the queue in
    /// front of it fills (VM tests only: `--test-pause-decoder-ms`).
    pub pause: Duration,
    pub exec: Option<ExecTap>,
    pub canary: Option<CanaryTap>,
    /// Cleared when the decoder takes [`START_DONE`].
    pub catching_up: Option<Arc<AtomicBool>>,
    /// Stamped on every event before the first sink sees it, whoever made
    /// the event. `None` (tests only) leaves events without host and agent.
    pub identity: Option<Identity>,
}

impl Pipeline {
    /// Starts both threads. `queue` bounds each channel. File-change
    /// records and the exits of package managers go to `fim`, never
    /// blocking; without it file-change records are dropped.
    pub fn start(
        cache: EntityCache,
        sinks: Vec<Box<dyn EventSink + Send>>,
        clock: Arc<dyn Clock>,
        queue: usize,
        fim: Option<FimHandle>,
    ) -> Self {
        Self::start_with_taps(cache, sinks, clock, queue, fim, Taps::default())
    }

    /// [`Self::start`] with observers.
    pub fn start_with_taps(
        mut cache: EntityCache,
        mut sinks: Vec<Box<dyn EventSink + Send>>,
        clock: Arc<dyn Clock>,
        queue: usize,
        fim: Option<FimHandle>,
        mut taps: Taps,
    ) -> Self {
        let queue = queue.max(1);
        let (tx, raw_rx) = sync_channel::<Vec<u8>>(queue);
        let (ev_tx, ev_rx) = sync_channel::<Event>(queue);
        let decode = Arc::new(DecodeCounters::default());
        let sink_failures = Arc::new(AtomicU64::new(0));
        let clock_fallbacks = cache.clock_fallbacks();
        let live_evicted = cache.live_evicted();
        let parents_unchecked = cache.parents_unchecked();
        let decoded_ns = Arc::new(AtomicU64::new(0));
        let events = ev_tx.clone();
        let c = decode.clone();
        let marked = decoded_ns.clone();
        let identity = taps.identity.take();
        let decoder = thread::Builder::new()
            .name("trueroot-decode".into())
            .spawn(move || {
                thread::sleep(taps.pause);
                for buf in raw_rx {
                    if buf == START_DONE {
                        if let Some(c) = &taps.catching_up {
                            c.store(false, Ordering::Relaxed);
                        }
                        continue;
                    }
                    // A mark: no ring record is as short as a time.
                    if let Ok(at) = buf.as_slice().try_into() {
                        marked.store(u64::from_ne_bytes(at), Ordering::Release);
                        continue;
                    }
                    match decode_record_counted(&buf, &c) {
                        // A fork only updates the cache; it is not an event.
                        Some(Record::Fork(f)) => cache.fork(&f),
                        Some(Record::ExecTags(t)) => cache.exec_tags(&t),
                        // Nor is a learned name (W4).
                        Some(Record::DnsLearn(r)) => cache.dns_learn(&r),
                        Some(Record::Event(RawEvent::FileChange(r))) => {
                            if let Some(f) = &fim {
                                let writer =
                                    (r.hdr.start_ns != 0).then(|| Box::new(cache.writer(&r.hdr)));
                                f.try_send(FimMsg::Change {
                                    raw: Box::new(r),
                                    writer,
                                });
                            }
                        }
                        Some(Record::Event(raw)) => {
                            if matches!(raw, RawEvent::Exec(_) | RawEvent::Exit(_))
                                && taps.canary.as_mut().is_some_and(|tap| tap(&raw))
                            {
                                continue;
                            }
                            // The record is copied only when a tap wants it.
                            let exec = match (&taps.exec, &raw) {
                                (Some(_), RawEvent::Exec(e)) => Some(*e),
                                _ => None,
                            };
                            // The end of a package manager is the end of its
                            // transaction: what the worker holds for it goes.
                            let pkg_exit = matches!(&raw, RawEvent::Exit(e)
                                if e.hdr.lineage.tags & tags::PKG_MANAGER != 0);
                            let Some(ev) = cache.observe(raw, &*clock) else {
                                continue;
                            };
                            if let (Some(tap), Some(e)) = (&mut taps.exec, &exec) {
                                tap(e, &ev);
                            }
                            if pkg_exit && let (Some(f), Some(p)) = (&fim, &ev.process) {
                                f.try_send(FimMsg::Exit(p.entity_id.clone()));
                            }
                            if ev_tx.send(ev).is_err() {
                                break;
                            }
                        }
                        None => {}
                    }
                }
            })
            .expect("spawning the pipeline decoder thread");
        let failures = sink_failures.clone();
        let closing = Arc::new(AtomicBool::new(false));
        let close = closing.clone();
        let writer = thread::Builder::new()
            .name("trueroot-sink".into())
            .spawn(move || {
                loop {
                    let mut ev = match ev_rx.recv_timeout(Duration::from_secs(1)) {
                        Ok(ev) => ev,
                        Err(RecvTimeoutError::Timeout) if !close.load(Ordering::Relaxed) => {
                            continue;
                        }
                        Err(_) => break,
                    };
                    if let Some(i) = &identity {
                        i.stamp(&mut ev);
                    }
                    for s in &mut sinks {
                        if let Err(e) = s.write(&ev) {
                            let n = failures.fetch_add(1, Ordering::Relaxed) + 1;
                            // Log the first and then every 1024th, not every one.
                            if n % 1024 == 1 {
                                log::warn!("event sink write failed ({n} so far): {e}");
                            }
                        }
                    }
                }
            })
            .expect("spawning the pipeline writer thread");
        Self {
            tx,
            events,
            decode,
            sink_failures,
            clock_fallbacks,
            live_evicted,
            parents_unchecked,
            decoded_ns,
            decoder,
            writer,
            closing,
        }
    }

    /// Every record from before `read_ns` is in the queue
    /// (`RingCounters::read_ns`). Puts that time behind them, for
    /// [`Self::decoded_ns`]. Never blocks: a full queue takes no mark.
    pub fn mark(&self, read_ns: u64) {
        let _ = self.tx.try_send(read_ns.to_ne_bytes().to_vec());
    }

    /// The last [`Self::mark`] the decoder has reached: it has taken every
    /// record from before that time.
    pub fn decoded_ns(&self) -> u64 {
        self.decoded_ns.load(Ordering::Acquire)
    }

    /// Where the ring-buffer reader sends each record's bytes. The
    /// pipeline stops once every sender, including [`Self::shutdown`]'s own,
    /// is dropped, or [`STOP_MAX`] after that.
    pub fn raw_sender(&self) -> SyncSender<Vec<u8>> {
        self.tx.clone()
    }

    /// Where the daemon injects host-level events (coverage) so they reach
    /// every sink. Like [`Self::raw_sender`], every clone must be dropped, or
    /// [`Self::shutdown`] waits until its time is up.
    pub fn event_sender(&self) -> SyncSender<Event> {
        self.events.clone()
    }

    pub fn stats(&self) -> PipelineSnapshot {
        PipelineSnapshot {
            decode: self.decode.snapshot(),
            sink_failures: self.sink_failures.load(Ordering::Relaxed),
            clock_fallbacks: self.clock_fallbacks.load(Ordering::Relaxed),
            live_evicted: self.live_evicted.load(Ordering::Relaxed),
            parents_unchecked: self.parents_unchecked.load(Ordering::Relaxed),
            alive: !self.decoder.is_finished() && !self.writer.is_finished(),
        }
    }

    /// Closes the pipeline's own sender and waits for both threads to drain,
    /// which they do once every clone from [`Self::raw_sender`] is dropped.
    pub fn shutdown(self) -> PipelineSnapshot {
        self.shutdown_by(Instant::now() + STOP_MAX)
    }

    /// [`Self::shutdown`] in a stop that waits for the decoder until `until`.
    /// Whoever hangs is left behind. The sinks still get every event that was
    /// delivered, and are dropped.
    pub fn shutdown_by(self, until: Instant) -> PipelineSnapshot {
        let Self {
            tx,
            events,
            decoder,
            writer,
            closing,
            decode,
            sink_failures,
            clock_fallbacks,
            live_evicted,
            parents_unchecked,
            decoded_ns: _,
        } = self;
        drop(tx);
        drop(events);
        // A decoder that hangs keeps its sender, and the writer waits for it.
        if end_by(decoder, until) && !ends(&writer, until) {
            log::error!("a thread that can send events hangs: the stop does not wait for it");
        }
        closing.store(true, Ordering::Relaxed);
        end_by(writer, Instant::now() + STOP_MAX);
        PipelineSnapshot {
            decode: decode.snapshot(),
            sink_failures: sink_failures.load(Ordering::Relaxed),
            clock_fallbacks: clock_fallbacks.load(Ordering::Relaxed),
            live_evicted: live_evicted.load(Ordering::Relaxed),
            parents_unchecked: parents_unchecked.load(Ordering::Relaxed),
            alive: false,
        }
    }
}
