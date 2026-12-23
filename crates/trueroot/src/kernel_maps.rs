//! Userspace handles on the loaded object's maps: the catalogue maps
//! ([`BpfCatalogueMaps`], the daemon's `catalogue::CatalogueMaps`), the
//! per-CPU drop counters ([`DropCounters`]), the ring sequence counters
//! ([`SeqCounters`]) and the ring-buffer reader ([`RingReader`]) that feeds
//! the event pipeline.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::maps::ring_buf::RingBufItem;
use aya::maps::{Array, HashMap as BpfHashMap, Map, MapData, MapError, PerCpuArray, RingBuf};
use trueroot_common::{
    ArgKey, CatalogueEntry, FlagKey, InodeKey, WebUnitKey, drop_idx, maps, xcount,
};

use crate::catalogue::{CatalogueKeys, CatalogueMaps};
use crate::decode::seq_of;
use crate::pipeline::START_DONE;
use crate::ring_seq::{CHECK_EVERY, SeqCheck};
use crate::status::Drops;

fn take(ebpf: &mut Ebpf, name: &'static str) -> io::Result<Map> {
    ebpf.take_map(name)
        .ok_or_else(|| io::Error::other(format!("map {name} missing from the loaded object")))
}

fn map_err(name: &'static str) -> impl Fn(MapError) -> io::Error {
    move |e| io::Error::other(format!("map {name}: {e}"))
}

/// `remove` that treats a missing key as success, as `CatalogueMaps` asks.
fn removed(r: Result<(), MapError>) -> io::Result<()> {
    match r {
        Err(MapError::KeyNotFound) | Ok(()) => Ok(()),
        Err(MapError::SyscallError(s)) if s.io_error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(io::Error::other(e.to_string())),
    }
}

fn keys_of<K: aya::Pod + Ord, V: aya::Pod>(
    m: &BpfHashMap<MapData, K, V>,
    name: &'static str,
) -> io::Result<std::collections::BTreeSet<K>> {
    m.keys().map(|k| k.map_err(map_err(name))).collect()
}

/// The pinned `CATALOGUE_INODE`, `CATALOGUE_ARGV`, `UNSAFE_FLAGS` and
/// `WEB_UNITS`.
pub struct BpfCatalogueMaps {
    inode: BpfHashMap<MapData, InodeKey, CatalogueEntry>,
    argv: BpfHashMap<MapData, ArgKey, CatalogueEntry>,
    flags: BpfHashMap<MapData, FlagKey, u8>,
    web_units: BpfHashMap<MapData, WebUnitKey, CatalogueEntry>,
}

impl BpfCatalogueMaps {
    pub fn take(ebpf: &mut Ebpf) -> io::Result<Self> {
        Ok(Self {
            inode: BpfHashMap::try_from(take(ebpf, maps::CATALOGUE_INODE)?)
                .map_err(map_err(maps::CATALOGUE_INODE))?,
            argv: BpfHashMap::try_from(take(ebpf, maps::CATALOGUE_ARGV)?)
                .map_err(map_err(maps::CATALOGUE_ARGV))?,
            flags: BpfHashMap::try_from(take(ebpf, maps::UNSAFE_FLAGS)?)
                .map_err(map_err(maps::UNSAFE_FLAGS))?,
            web_units: BpfHashMap::try_from(take(ebpf, maps::WEB_UNITS)?)
                .map_err(map_err(maps::WEB_UNITS))?,
        })
    }
}

impl CatalogueMaps for BpfCatalogueMaps {
    fn put_inode(&mut self, key: &InodeKey, value: &CatalogueEntry) -> io::Result<()> {
        self.inode
            .insert(key, value, 0)
            .map_err(map_err(maps::CATALOGUE_INODE))
    }

    fn put_argv(&mut self, key: &ArgKey, value: &CatalogueEntry) -> io::Result<()> {
        self.argv
            .insert(key, value, 0)
            .map_err(map_err(maps::CATALOGUE_ARGV))
    }

    fn put_flag(&mut self, key: &FlagKey) -> io::Result<()> {
        self.flags
            .insert(key, &1u8, 0)
            .map_err(map_err(maps::UNSAFE_FLAGS))
    }

    fn remove_inode(&mut self, key: &InodeKey) -> io::Result<()> {
        removed(self.inode.remove(key))
    }

    fn remove_argv(&mut self, key: &ArgKey) -> io::Result<()> {
        removed(self.argv.remove(key))
    }

    fn remove_flag(&mut self, key: &FlagKey) -> io::Result<()> {
        removed(self.flags.remove(key))
    }

    fn put_web_unit(&mut self, key: &WebUnitKey, value: &CatalogueEntry) -> io::Result<()> {
        self.web_units
            .insert(key, value, 0)
            .map_err(map_err(maps::WEB_UNITS))
    }

    fn remove_web_unit(&mut self, key: &WebUnitKey) -> io::Result<()> {
        removed(self.web_units.remove(key))
    }

    fn keys(&self) -> io::Result<CatalogueKeys> {
        Ok(CatalogueKeys {
            inode: keys_of(&self.inode, maps::CATALOGUE_INODE)?,
            argv: keys_of(&self.argv, maps::CATALOGUE_ARGV)?,
            flags: keys_of(&self.flags, maps::UNSAFE_FLAGS)?,
            web_units: keys_of(&self.web_units, maps::WEB_UNITS)?,
        })
    }
}

/// `DROPS`, summed over CPUs.
pub struct DropCounters(PerCpuArray<MapData, u64>);

impl DropCounters {
    pub fn take(ebpf: &mut Ebpf) -> io::Result<Self> {
        Ok(Self(
            PerCpuArray::try_from(take(ebpf, maps::DROPS)?).map_err(map_err(maps::DROPS))?,
        ))
    }

    /// The pinned `DROPS`, for a reader that has no `Ebpf` of its own.
    pub fn from_pin(path: &std::path::Path) -> io::Result<Self> {
        let data = MapData::from_pin(path).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self(
            PerCpuArray::try_from(Map::PerCpuArray(data)).map_err(map_err(maps::DROPS))?,
        ))
    }

    fn sum(&self, idx: u32) -> u64 {
        self.0
            .get(&idx, 0)
            .map(|v| v.iter().copied().fold(0u64, u64::wrapping_add))
            .unwrap_or(0)
    }

    pub fn read(&self) -> Drops {
        Drops {
            exec: self.sum(drop_idx::EXEC),
            exit: self.sum(drop_idx::EXIT),
            policy_match: self.sum(drop_idx::POLICY_MATCH),
            scratch_miss: self.sum(drop_idx::SCRATCH_MISS),
            tgid_map_full: self.sum(drop_idx::TGID_MAP_FULL),
            fork: self.sum(drop_idx::FORK),
            argv_truncated: self.sum(drop_idx::ARGV_TRUNCATED),
            guard_scan_incomplete: self.sum(drop_idx::GUARD_SCAN_INCOMPLETE),
            guard_argv_unreadable: self.sum(drop_idx::GUARD_ARGV_UNREADABLE),
            ancestor_walk_truncated: self.sum(drop_idx::ANCESTOR_WALK_TRUNCATED),
            dir_walk_truncated: self.sum(drop_idx::DIR_WALK_TRUNCATED),
            file_change: self.sum(drop_idx::FILE_CHANGE),
            record_only_limited: self.sum(drop_idx::RECORD_ONLY_LIMITED),
            // Not a kernel counter: the ring reader's (`RingReader::seq_gap`).
            seq_gap: 0,
        }
    }
}

/// `SEQ`: per CPU, the records stamped with a ring sequence (EDR item 4).
pub struct SeqCounters(PerCpuArray<MapData, u64>);

impl SeqCounters {
    pub fn take(ebpf: &mut Ebpf) -> io::Result<Self> {
        Ok(Self(
            PerCpuArray::try_from(take(ebpf, maps::SEQ)?).map_err(map_err(maps::SEQ))?,
        ))
    }

    /// One value per possible CPU, indexed by CPU id.
    pub fn read(&self) -> io::Result<Vec<u64>> {
        let v = self
            .0
            .get(&0, 0)
            .map_err(|e| io::Error::other(format!("map {}: {e}", maps::SEQ)))?;
        Ok(v.iter().copied().collect())
    }
}

/// `XCOUNT`: the cross-hook counts (item 8 C, [`crate::xcheck`]).
pub struct XCounters(Array<MapData, u64>);

impl XCounters {
    pub fn take(ebpf: &mut Ebpf) -> io::Result<Self> {
        Ok(Self(
            Array::try_from(take(ebpf, maps::XCOUNT)?).map_err(map_err(maps::XCOUNT))?,
        ))
    }

    /// `(EXEC_OK, EXEC_TP)`. `EXEC_OK` is read first, so an exec that
    /// completes between the two reads lowers the gap and never raises it.
    pub fn read(&self) -> io::Result<(u64, u64)> {
        let get = |idx| {
            self.0
                .get(&idx, 0)
                .map_err(|e| io::Error::other(format!("map {}: {e}", maps::XCOUNT)))
        };
        let exec_ok = get(xcount::EXEC_OK)?;
        Ok((exec_ok, get(xcount::EXEC_TP)?))
    }
}

/// The pipeline is gone: nothing takes records any more.
#[derive(Debug)]
struct Disconnected;

/// Hands records to the pipeline queue without ever waiting for room.
///
/// The hooks run for seconds before the reader does (the rest of the loader,
/// the catalogue, the seeding), so the first drain can find more records than
/// the queue has slots. Until the reader has caught up, what does not fit is
/// held here, at most `budget` bytes of records, and goes first. It has
/// caught up the first time the ring is empty and nothing is held: it then
/// sends [`START_DONE`] behind the backlog, and from then on a full queue
/// drops the record, also while the mark itself waits for room. Every drop
/// counts a `queue_drops`.
struct Feed {
    tx: SyncSender<Vec<u8>>,
    queue_drops: Arc<AtomicU64>,
    held: VecDeque<Vec<u8>>,
    held_bytes: usize,
    /// 0 once caught up: no record is held any more.
    budget: usize,
    /// [`START_DONE`] is sent, or held.
    done: bool,
}

impl Feed {
    fn new(tx: SyncSender<Vec<u8>>, queue_drops: Arc<AtomicU64>, budget: usize) -> Self {
        Self {
            tx,
            queue_drops,
            held: VecDeque::new(),
            held_bytes: 0,
            budget,
            done: false,
        }
    }

    fn send(&mut self, rec: &[u8]) -> Result<(), Disconnected> {
        self.flush()?;
        let rec = if self.held.is_empty() {
            match self.tx.try_send(rec.to_vec()) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Full(rec)) => rec,
                Err(TrySendError::Disconnected(_)) => return Err(Disconnected),
            }
        } else {
            rec.to_vec()
        };
        if self.held_bytes + rec.len() > self.budget {
            self.queue_drops.fetch_add(1, Ordering::Relaxed);
        } else {
            self.held_bytes += rec.len();
            self.held.push_back(rec);
        }
        Ok(())
    }

    /// Moves held records into the queue while it has room.
    fn flush(&mut self) -> Result<(), Disconnected> {
        while let Some(rec) = self.held.pop_front() {
            let len = rec.len();
            match self.tx.try_send(rec) {
                Ok(()) => self.held_bytes -= len,
                Err(TrySendError::Full(rec)) => {
                    self.held.push_front(rec);
                    break;
                }
                Err(TrySendError::Disconnected(_)) => return Err(Disconnected),
            }
        }
        Ok(())
    }

    /// Call each time the ring is empty. True while anything is held.
    fn drained(&mut self) -> Result<bool, Disconnected> {
        self.flush()?;
        if self.held.is_empty() && !self.done {
            // The budget closes even if the queue is full and the mark has
            // to wait: a record held behind the mark would still be held,
            // uncounted, when the mark ends the catch-up.
            self.done = true;
            self.budget = 0;
            self.held = VecDeque::from([START_DONE]);
            self.flush()?;
        }
        Ok(!self.held.is_empty())
    }

    /// The end, at a stop. Hands over what is still held (it is out of the
    /// ring, so nothing else would deliver or count it), then what `next`
    /// takes from the ring, such as the record of the signal behind the
    /// stop. Both wait for room, so nothing is dropped and nothing more is
    /// held.
    ///
    /// Other processes may keep filling the ring. It ends all the same after
    /// `ring_bytes` of it, which covers all that was there at the call, or
    /// at `until`; the rest stays in the pinned ring for the next start.
    fn finish(
        self,
        ring_bytes: usize,
        until: Instant,
        mut next: impl FnMut() -> Option<Vec<u8>>,
    ) -> Result<(), Disconnected> {
        for rec in self.held {
            self.tx.send(rec).map_err(|_| Disconnected)?;
        }
        let mut taken = 0;
        while taken < ring_bytes && Instant::now() < until {
            let Some(rec) = next() else { break };
            taken += (RING_HDR + rec.len()).next_multiple_of(8);
            self.tx.send(rec).map_err(|_| Disconnected)?;
        }
        Ok(())
    }
}

/// How long one `poll` on the ring waits before re-checking `stop`.
const POLL_MS: libc::c_int = 100;

/// The same while records are held: how soon the queue is tried again when
/// no new record arrives.
const HELD_POLL_MS: libc::c_int = 5;

/// How long after a stop the reader still takes records from the ring. The
/// pipeline and the store write their queues after that, and systemd kills
/// after 90 s by default.
const STOP_DRAIN_MAX: Duration = Duration::from_secs(10);

/// The kernel's header before each ring record; both together are rounded up
/// to 8 bytes.
const RING_HDR: usize = 8;

/// Waits up to `ms` for the ring to have a record, committed or only
/// reserved.
fn poll_ring(fd: RawFd, ms: libc::c_int) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd for the call's duration.
    unsafe { libc::poll(&mut pfd, 1, ms) > 0 }
}

/// The next record, its sequence checked.
fn read_ring<'a>(
    ring: &'a mut RingBuf<MapData>,
    check: &mut Option<SeqCheck>,
) -> Option<RingBufItem<'a>> {
    let item = ring.next()?;
    if let (Some(c), Some(q)) = (check, seq_of(&item)) {
        c.observe(q);
    }
    Some(item)
}

/// The thread that drains `EVENTS` into the pipeline.
///
/// It never waits for the pipeline: a full queue counts a `queue_drops` and
/// drops the record rather than stall the ring (which would make the kernel
/// drop instead, uncounted per kind). Only the backlog found at the start is
/// held until the queue has room, bounded by the ring's size ([`Feed`]), and
/// only a stop waits for room ([`Feed::finish`]). A disconnected pipeline is
/// fatal: the reader sets `fatal` and exits.
///
/// Before sending, it checks each record's ring sequence (EDR item 4,
/// [`crate::ring_seq`]) and keeps the count of records reserved and never
/// delivered in `seq_gap`. Without the `SEQ` map, or with more CPUs than the
/// sequence can name, it logs why and does not check.
pub struct RingReader {
    handle: JoinHandle<()>,
    stop: Arc<AtomicBool>,
}

/// What the reader keeps the ring sequence check's count in.
pub struct RingCounters {
    pub queue_drops: Arc<AtomicU64>,
    pub seq_gap: Arc<AtomicU64>,
    pub fatal: Arc<AtomicBool>,
}

impl RingReader {
    pub fn start(
        ebpf: &mut Ebpf,
        tx: SyncSender<Vec<u8>>,
        counters: RingCounters,
        ring_bytes: usize,
    ) -> io::Result<Self> {
        Self::start_paused(ebpf, tx, counters, ring_bytes, Duration::ZERO)
    }

    /// [`Self::start`], but the thread first sleeps `pause` without draining
    /// the ring, so the kernel's reserve fails and counts drops (VM tests
    /// only: `--test-pause-consumer-ms`).
    pub fn start_paused(
        ebpf: &mut Ebpf,
        tx: SyncSender<Vec<u8>>,
        counters: RingCounters,
        ring_bytes: usize,
        pause: Duration,
    ) -> io::Result<Self> {
        let RingCounters {
            queue_drops,
            seq_gap,
            fatal,
        } = counters;
        let mut feed = Feed::new(tx, queue_drops, ring_bytes);
        let mut ring =
            RingBuf::try_from(take(ebpf, maps::EVENTS)?).map_err(map_err(maps::EVENTS))?;
        let seq = SeqCounters::take(ebpf)
            .inspect_err(|e| log::warn!("ring sequence check off: {e}"))
            .ok();
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let handle = thread::Builder::new()
            .name("ring-reader".into())
            .spawn(move || {
                let fd = ring.as_raw_fd();
                // Before the first drain: what is in the ring already was
                // stamped before this reading and is not checked.
                let mut check = seq.as_ref().and_then(|m| match m.read() {
                    Ok(k) => SeqCheck::new(&k, Instant::now(), CHECK_EVERY).or_else(|| {
                        log::warn!(
                            "ring sequence check off: {} CPUs, the sequence names {}",
                            k.len(),
                            trueroot_common::seq::MAX_CPUS
                        );
                        None
                    }),
                    Err(e) => {
                        log::warn!("ring sequence check off: {e}");
                        None
                    }
                });
                let gone = || {
                    log::error!("event pipeline disconnected; ring reader stopping");
                    fatal.store(true, Ordering::Relaxed);
                };
                let resume = Instant::now() + pause;
                while !s.load(Ordering::Acquire) && Instant::now() < resume {
                    thread::sleep(Duration::from_millis(20));
                }
                while !s.load(Ordering::Acquire) {
                    while let Some(item) = read_ring(&mut ring, &mut check) {
                        if feed.send(&item).is_err() {
                            return gone();
                        }
                    }
                    // Drained: everything committed is consumed.
                    if let (Some(c), Some(m)) = (check.as_mut(), seq.as_ref()) {
                        c.drained(Instant::now(), || m.read());
                        seq_gap.store(c.gaps(), Ordering::Relaxed);
                    }
                    let Ok(held) = feed.drained() else {
                        return gone();
                    };
                    poll_ring(fd, if held { HELD_POLL_MS } else { POLL_MS });
                }
                // The stop can be seen before the records that came just
                // ahead of it were read.
                let mut waits = 0;
                // The loader rounds the ring's size up to a power of two.
                let size = ring_bytes.checked_next_power_of_two().unwrap_or(ring_bytes);
                let last = feed.finish(size, Instant::now() + STOP_DRAIN_MAX, || {
                    loop {
                        if let Some(item) = read_ring(&mut ring, &mut check) {
                            return Some(item.to_vec());
                        }
                        // Not empty: a hook has reserved a record and not
                        // committed it yet, and hides those behind it.
                        if waits == POLL_MS || !poll_ring(fd, 0) {
                            return None;
                        }
                        waits += 1;
                        thread::sleep(Duration::from_millis(1));
                    }
                });
                if last.is_err() {
                    gone();
                }
            })?;
        Ok(Self { handle, stop })
    }

    /// Stops the thread and waits for it, which drops its sender. What was
    /// recorded before this call is delivered first ([`STOP_DRAIN_MAX`]).
    pub fn stop(self) {
        self.stop.store(true, Ordering::Release);
        if self.handle.join().is_err() {
            log::error!("ring reader thread panicked");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, sync_channel};

    struct Rig {
        feed: Feed,
        rx: Receiver<Vec<u8>>,
        drops: Arc<AtomicU64>,
        /// [`START_DONE`] was not taken yet.
        catching_up: bool,
    }

    /// A feed into a queue of `queue` records that may hold `budget` bytes.
    fn rig(queue: usize, budget: usize) -> Rig {
        let (tx, rx) = sync_channel(queue);
        let drops = Arc::new(AtomicU64::new(0));
        Rig {
            feed: Feed::new(tx, drops.clone(), budget),
            rx,
            drops,
            catching_up: true,
        }
    }

    impl Rig {
        fn send(&mut self, ids: std::ops::Range<u32>) {
            for i in ids {
                self.feed.send(&i.to_le_bytes()).unwrap();
            }
        }

        /// Takes what is queued, as the decoder would.
        fn take(&mut self) -> Vec<u32> {
            let mut got = Vec::new();
            for r in self.rx.try_iter() {
                if r == START_DONE {
                    assert!(self.catching_up, "sent twice");
                    self.catching_up = false;
                } else {
                    got.push(u32::from_le_bytes(r.try_into().unwrap()));
                }
            }
            got
        }

        /// Empty drains, with the decoder taking records between them,
        /// until nothing is held.
        fn settle(&mut self) -> Vec<u32> {
            let mut got = Vec::new();
            while self.feed.drained().unwrap() {
                got.extend(self.take());
            }
            got.extend(self.take());
            got
        }

        fn drops(&self) -> u64 {
            self.drops.load(Ordering::Relaxed)
        }
    }

    /// The defect: the first drain finds more records than the queue has
    /// slots, and the decoder has not taken one yet.
    #[test]
    fn a_start_backlog_larger_than_the_queue_arrives_whole_and_in_order() {
        let mut r = rig(4, 1024);
        r.send(0..100);
        assert_eq!(r.drops(), 0, "records of the start backlog were dropped");
        assert!(r.catching_up);
        assert_eq!(r.settle(), (0..100).collect::<Vec<_>>());
        assert!(!r.catching_up);
    }

    #[test]
    fn records_that_arrive_while_catching_up_stay_behind_the_backlog() {
        let mut r = rig(4, 1024);
        r.send(0..50);
        let mut got = r.take();
        r.send(50..100);
        got.extend(r.settle());
        assert_eq!(got, (0..100).collect::<Vec<_>>());
        assert_eq!(r.drops(), 0);
    }

    /// Memory is bounded: past the budget a record is dropped and counted,
    /// and the oldest ones, the backlog, are the ones kept.
    #[test]
    fn past_the_budget_the_newest_are_dropped_and_counted() {
        let mut r = rig(4, 10 * 4);
        r.send(0..100);
        assert_eq!(r.drops(), 100 - 4 - 10);
        assert_eq!(r.settle(), (0..14).collect::<Vec<_>>());
    }

    /// Steady state is as it was: a full queue drops and counts at once.
    #[test]
    fn once_caught_up_a_full_queue_drops_and_counts() {
        let mut r = rig(4, 1024);
        r.send(0..10);
        r.settle();
        assert!(!r.catching_up);
        r.send(10..20);
        assert_eq!(r.drops(), 6);
        assert!(!r.feed.drained().unwrap(), "nothing may be held any more");
        assert_eq!(r.take(), vec![10, 11, 12, 13]);
    }

    #[test]
    fn an_empty_first_drain_ends_the_catch_up() {
        let mut r = rig(4, 1024);
        assert!(!r.feed.drained().unwrap());
        assert!(r.take().is_empty());
        assert!(!r.catching_up);
    }

    /// The exec canary has no excuse once this ends, and a round issued now
    /// waits behind every queued record: queued is not caught up, taken is.
    #[test]
    fn the_catch_up_lasts_until_the_decoder_took_the_backlog() {
        let mut r = rig(4, 1024);
        r.send(0..4);
        r.feed.drained().unwrap();
        assert!(r.catching_up, "the backlog is still queued");
        r.settle();
        assert!(!r.catching_up);
    }

    /// The defect: the queue is full when the reader has caught up, so the
    /// mark has to wait, and a burst follows. Records held behind the mark
    /// would delay a canary round issued after it, with no catch-up and no
    /// loss to excuse the delay.
    #[test]
    fn nothing_is_held_behind_a_mark_that_waits_for_room() {
        let mut r = rig(4, 1 << 20);
        r.send(0..4);
        assert!(r.feed.drained().unwrap(), "the mark waits for room");
        r.send(4..2000);
        r.take();
        r.feed.drained().unwrap();
        r.take();
        let (held, drops) = (r.feed.held.len(), r.drops());
        assert_eq!(
            (r.catching_up, held, drops),
            (false, 0, 1996),
            "catching_up {}, still held {held}, drops {drops}",
            r.catching_up
        );
    }

    /// The mark that waits takes the first free slot, ahead of newer
    /// records: a host that keeps the queue full cannot keep the catch-up,
    /// and with it the canary's excuse, open.
    #[test]
    fn a_mark_that_waits_goes_in_before_newer_records() {
        let mut r = rig(4, 1024);
        r.send(0..4);
        assert!(r.feed.drained().unwrap(), "the mark waits for room");
        for i in 4..8u32 {
            // The decoder takes one, one arrives: the queue stays full.
            assert_eq!(r.rx.try_recv().unwrap(), (i - 4).to_le_bytes());
            r.send(i..i + 1);
            r.feed.drained().unwrap();
        }
        assert_eq!(r.rx.try_recv().unwrap(), START_DONE);
    }

    #[test]
    fn a_gone_pipeline_is_seen_while_sending_and_while_catching_up() {
        let mut r = rig(4, 1024);
        r.send(0..10);
        drop(r.rx);
        assert!(r.feed.drained().is_err());
        assert!(r.feed.send(&[0; 4]).is_err());
    }

    /// Stops `r` with `ring` still to be read and `ring_bytes` as the
    /// ring's size: what the decoder got, and the result.
    fn stop(
        r: Rig,
        ring_bytes: usize,
        until: Instant,
        mut ring: impl Iterator<Item = u32> + Send + 'static,
    ) -> (Vec<u32>, Result<(), Disconnected>) {
        let Rig { feed, rx, .. } = r;
        let t = thread::spawn(move || {
            feed.finish(ring_bytes, until, || {
                ring.next().map(|i| i.to_le_bytes().to_vec())
            })
        });
        let got = rx
            .iter()
            .filter(|r| *r != START_DONE)
            .map(|r| u32::from_le_bytes(r.try_into().unwrap()))
            .collect();
        (got, t.join().unwrap())
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    /// A stop while catching up hands over what is held (it is out of the
    /// ring, and nothing would count it), then what the ring still has.
    #[test]
    fn a_stop_while_catching_up_hands_over_what_is_held_and_then_the_ring() {
        let mut r = rig(4, 1024);
        r.send(0..50);
        let (got, end) = stop(r, 1 << 20, soon(), 50..100);
        assert_eq!(got, (0..100).collect::<Vec<_>>());
        end.unwrap();
    }

    /// The defect: a record committed just before the stop, such as the one
    /// of the signal that caused it, was left in the ring. More of them than
    /// the queue has slots wait for room; none is dropped.
    #[test]
    fn a_stop_once_caught_up_delivers_what_the_ring_still_has() {
        let mut r = rig(4, 1024);
        r.settle();
        let drops = r.drops.clone();
        let (got, end) = stop(r, 1 << 20, soon(), 0..100);
        assert_eq!(got, (0..100).collect::<Vec<_>>());
        end.unwrap();
        assert_eq!(drops.load(Ordering::Relaxed), 0);
    }

    /// Other processes keep filling the ring: the stop ends after a ring's
    /// worth, which is all that was in it when the stop was seen. A 4-byte
    /// record takes 16 bytes there.
    #[test]
    fn a_stop_ends_while_the_ring_keeps_filling() {
        let mut r = rig(4, 1024);
        r.settle();
        let (got, end) = stop(r, 16 * 64, soon(), 0..);
        assert_eq!(got, (0..64).collect::<Vec<_>>());
        end.unwrap();
    }

    /// Past the time limit the ring is left alone (the next start reads it),
    /// but what is held has no other way out.
    #[test]
    fn a_stop_past_its_time_leaves_the_ring_and_still_hands_over_what_is_held() {
        let mut r = rig(4, 1024);
        r.send(0..50);
        let (got, end) = stop(r, 1 << 20, Instant::now(), 50..);
        assert_eq!(got, (0..50).collect::<Vec<_>>());
        end.unwrap();
    }

    #[test]
    fn a_stop_with_the_pipeline_gone_ends_and_says_so() {
        let mut r = rig(4, 1024);
        r.settle();
        let Rig { feed, rx, .. } = r;
        drop(rx);
        let mut taken = 0;
        let end = feed.finish(1 << 20, soon(), || {
            taken += 1;
            Some(vec![0; 4])
        });
        assert!(end.is_err());
        assert_eq!(taken, 1);
    }
}
