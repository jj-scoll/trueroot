//! Userspace handles on the loaded object's maps: the catalogue maps
//! ([`BpfCatalogueMaps`], the daemon's `catalogue::CatalogueMaps`), the
//! per-CPU drop counters ([`DropCounters`]), the ring sequence counters
//! ([`SeqCounters`]) and the ring-buffer reader ([`RingReader`]) that feeds
//! the event pipeline.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::maps::{Array, HashMap as BpfHashMap, Map, MapData, MapError, PerCpuArray, RingBuf};
use trueroot_common::net::{RawNetConn, verdict};
use trueroot_common::{
    ALERT_RING_BYTES, ArgKey, CatalogueEntry, FlagKey, InodeKey, KIND_AV_HIT, KIND_LAUNCH_GUARD,
    KIND_NET_CONN, KIND_POLICY_MATCH, KIND_SELF_PROTECTION, WebUnitKey, drop_idx, maps, xcount,
};

use crate::catalogue::{CatalogueKeys, CatalogueMaps};
use crate::clock::boottime_ns;
use crate::decode::seq_of;
use crate::pipeline::{START_DONE, STOP_MAX};
use crate::ring_merge::{Merge, Ring, Step};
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
    /// By their pins in `dir`: the loaded object keeps its own handles, which
    /// the programs that load after this, and the launch guard's self-test, use.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let open = |name: &'static str| {
            MapData::from_pin(dir.join(name))
                .map(Map::HashMap)
                .map_err(map_err(name))
        };
        Ok(Self {
            inode: BpfHashMap::try_from(open(maps::CATALOGUE_INODE)?)
                .map_err(map_err(maps::CATALOGUE_INODE))?,
            argv: BpfHashMap::try_from(open(maps::CATALOGUE_ARGV)?)
                .map_err(map_err(maps::CATALOGUE_ARGV))?,
            flags: BpfHashMap::try_from(open(maps::UNSAFE_FLAGS)?)
                .map_err(map_err(maps::UNSAFE_FLAGS))?,
            web_units: BpfHashMap::try_from(open(maps::WEB_UNITS)?)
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

    fn inode(&self, key: &InodeKey) -> io::Result<Option<CatalogueEntry>> {
        match self.inode.get(key, 0) {
            Ok(row) => Ok(Some(row)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(e) => Err(map_err(maps::CATALOGUE_INODE)(e)),
        }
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
            // Nor are these: a program that is skipped counts nothing.
            exec_skipped: 0,
            fork_skipped: 0,
            exit_skipped: 0,
        }
    }
}

/// `SEQ` or `ALERT_SEQ`: per CPU, the records stamped with a ring sequence
/// (EDR item 4).
pub struct SeqCounters {
    map: PerCpuArray<MapData, u64>,
    name: &'static str,
}

impl SeqCounters {
    pub fn take(ebpf: &mut Ebpf, name: &'static str) -> io::Result<Self> {
        let map = PerCpuArray::try_from(take(ebpf, name)?).map_err(map_err(name))?;
        Ok(Self { map, name })
    }

    /// One value per possible CPU, indexed by CPU id.
    pub fn read(&self) -> io::Result<Vec<u64>> {
        let v = self.map.get(&0, 0).map_err(map_err(self.name))?;
        Ok(v.iter().copied().collect())
    }
}

/// `XCOUNT`'s count of recovered execs.
pub fn exec_recovered<M: std::borrow::Borrow<MapData>>(xcount: &Array<M, u64>) -> io::Result<u64> {
    xcount
        .get(&xcount::EXEC_RECOVERED, 0)
        .map_err(|e| io::Error::other(format!("map {}: {e}", maps::XCOUNT)))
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

    /// Execs the recovery program recorded, since the map was made.
    pub fn recovered(&self) -> io::Result<u64> {
        exec_recovered(&self.0)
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
/// drops telemetry, also while the mark itself waits for room.
///
/// A kernel alert ([`is_alert`]) is held at any time, up to [`ALERT_ROOM`]
/// bytes on top of the budget. Telemetry never goes past the budget, so that
/// room is the alerts' alone. Records leave in the order they came: an alert
/// is named after the last exec record read for its process.
///
/// What finds no room is dropped, the newest first, and counted: an alert in
/// `queue_dropped_alerts`, anything else in `queue_drops`.
struct Feed {
    tx: SyncSender<Vec<u8>>,
    queue_drops: Arc<AtomicU64>,
    queue_dropped_alerts: Arc<AtomicU64>,
    held: VecDeque<Vec<u8>>,
    held_bytes: usize,
    /// For telemetry. 0 once caught up: only alerts are held from then on.
    budget: usize,
    /// [`START_DONE`] is sent, or held.
    done: bool,
    /// `RingCounters::read_ns`.
    read_ns: Arc<AtomicU64>,
    /// How many held records have to leave before `read_ns` may be the time.
    mark: Option<(usize, u64)>,
}

/// Bytes of alerts [`Feed`] may hold on top of its budget: about 1,000 policy
/// matches.
const ALERT_ROOM: usize = 1 << 20;

/// Whether a ring record is an alert the kernel raised. Policy matches that
/// allowed the access are included. Of the connects, which share one kind,
/// only those the egress rules would deny are; a file change is not, since
/// userspace decides later whether it is a finding.
fn is_alert(rec: &[u8]) -> bool {
    let Some(kind) = rec.first_chunk() else {
        return false;
    };
    match u16::from_ne_bytes(*kind) {
        KIND_POLICY_MATCH | KIND_LAUNCH_GUARD | KIND_SELF_PROTECTION | KIND_AV_HIT => true,
        KIND_NET_CONN => {
            rec.get(std::mem::offset_of!(RawNetConn, verdict)) == Some(&verdict::WOULD_DENY)
        }
        _ => false,
    }
}

/// The queue at a stop: it waits for room, but not for a decoder that hangs.
struct Last {
    tx: SyncSender<Vec<u8>>,
    /// How long it waits. What finds no room then is lost, and counted here.
    room: Instant,
    telemetry: u64,
    alerts: u64,
}

impl Last {
    /// Whether there was room.
    fn put(&mut self, mut rec: Vec<u8>) -> Result<bool, Disconnected> {
        loop {
            rec = match self.tx.try_send(rec) {
                Ok(()) => return Ok(true),
                Err(TrySendError::Full(rec)) => rec,
                Err(TrySendError::Disconnected(_)) => return Err(Disconnected),
            };
            if Instant::now() >= self.room {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        if is_alert(&rec) {
            self.alerts += 1;
        } else if rec != START_DONE {
            self.telemetry += 1;
        }
        Ok(false)
    }
}

impl Feed {
    fn new(
        tx: SyncSender<Vec<u8>>,
        queue_drops: Arc<AtomicU64>,
        queue_dropped_alerts: Arc<AtomicU64>,
        read_ns: Arc<AtomicU64>,
        budget: usize,
    ) -> Self {
        Self {
            tx,
            queue_drops,
            queue_dropped_alerts,
            held: VecDeque::new(),
            held_bytes: 0,
            budget,
            done: false,
            read_ns,
            mark: None,
        }
    }

    fn send(&mut self, rec: Vec<u8>) -> Result<(), Disconnected> {
        self.flush()?;
        let rec = if self.held.is_empty() {
            match self.tx.try_send(rec) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Full(rec)) => rec,
                Err(TrySendError::Disconnected(_)) => return Err(Disconnected),
            }
        } else {
            rec
        };
        let (room, lost) = if is_alert(&rec) {
            (
                self.budget.saturating_add(ALERT_ROOM),
                &self.queue_dropped_alerts,
            )
        } else {
            (self.budget, &self.queue_drops)
        };
        if self.held_bytes + rec.len() > room {
            lost.fetch_add(1, Ordering::Relaxed);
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
                Ok(()) => {
                    self.held_bytes -= len;
                    if let Some((ahead, ns)) = &mut self.mark {
                        *ahead -= 1;
                        if *ahead == 0 {
                            self.read_ns.store(*ns, Ordering::Release);
                            self.mark = None;
                        }
                    }
                }
                Err(TrySendError::Full(rec)) => {
                    self.held.push_front(rec);
                    break;
                }
                Err(TrySendError::Disconnected(_)) => return Err(Disconnected),
            }
        }
        Ok(())
    }

    /// Every record from before `ns` was given to [`Self::send`]. Says so in
    /// `read_ns` as soon as none of them is held. While one such time waits,
    /// newer ones are passed over: a feed that always holds some gets on.
    fn read_until(&mut self, ns: u64) {
        if self.held.is_empty() {
            self.read_ns.store(ns, Ordering::Release);
        } else if self.mark.is_none() {
            self.mark = Some((self.held.len(), ns));
        }
    }

    /// Call each time the ring is empty. True while anything is held.
    fn drained(&mut self) -> Result<bool, Disconnected> {
        self.flush()?;
        if self.held.is_empty() && !self.done {
            // The budget closes even if the queue is full and the mark has
            // to wait: telemetry held behind the mark would still be held,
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
    /// takes from the rings, such as the record of the signal behind the
    /// stop. Both wait for room until `room`, so nothing is dropped before
    /// that and nothing more is held. Returns the queue, for what the caller
    /// still has.
    ///
    /// Other processes may keep filling the rings. It ends all the same after
    /// `ring_bytes` of them, which covers all that was there at the call, or
    /// at `until`, or with the first that finds no room; the rest stays in the
    /// pinned rings for the next start.
    fn finish(
        self,
        ring_bytes: usize,
        until: Instant,
        room: Instant,
        mut next: impl FnMut() -> Option<Vec<u8>>,
    ) -> Result<Last, Disconnected> {
        let mut last = Last {
            tx: self.tx,
            room,
            telemetry: 0,
            alerts: 0,
        };
        let mut taken = 0;
        for rec in self.held {
            if !last.put(rec)? {
                taken = ring_bytes;
            }
        }
        while taken < ring_bytes && Instant::now() < until {
            let Some(rec) = next() else { break };
            taken += ring_len(&rec);
            if !last.put(rec)? {
                break;
            }
        }
        Ok(last)
    }
}

/// How long one `poll` on the ring waits before re-checking `stop`.
const POLL_MS: libc::c_int = 100;

/// The same while records are held: how soon the queue is tried again when
/// no new record arrives.
const HELD_POLL_MS: libc::c_int = 5;

/// How long after a stop the reader still takes records from the ring. The
/// pipeline and the store write their queues after that. The units let a stop
/// take 90 s (`TimeoutStopSec=`), then systemd kills. That is no guarantee:
/// the store's queue has no time limit.
const STOP_DRAIN_MAX: Duration = Duration::from_secs(10);

/// The kernel's header before each ring record; both together are rounded up
/// to 8 bytes.
const RING_HDR: usize = 8;

/// The room `rec` took in its ring.
fn ring_len(rec: &[u8]) -> usize {
    (RING_HDR + rec.len()).next_multiple_of(8)
}

/// Waits up to `ms` for one of the rings to have a record, committed or only
/// reserved.
fn poll_rings<const N: usize>(fds: [RawFd; N], ms: libc::c_int) -> bool {
    let mut pfds = fds.map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    // SAFETY: `N` valid pollfds for the call's duration.
    unsafe { libc::poll(pfds.as_mut_ptr(), N as libc::nfds_t, ms) > 0 }
}

/// `EVENTS` or `ALERTS`.
struct KernelRing(RingBuf<MapData>);

impl Ring for KernelRing {
    fn next(&mut self) -> Option<Vec<u8>> {
        self.0.next().map(|item| item.to_vec())
    }

    fn pending(&self) -> bool {
        poll_rings([self.0.as_raw_fd()], 0)
    }
}

/// A ring whose records' sequences are checked as they leave it (EDR item 4,
/// [`crate::ring_seq`]).
struct Checked<R> {
    ring: R,
    /// Bytes that have left the ring, without the records it discarded.
    out: u64,
    check: Option<GapCheck>,
}

struct GapCheck {
    seqs: SeqCheck,
    /// Reads the ring's own counters, `SEQ` or `ALERT_SEQ`.
    read: Box<dyn Fn() -> io::Result<Vec<u64>>>,
}

impl<R: Ring> Checked<R> {
    /// Reads the counters once. Call it before the first record is taken:
    /// what is in the ring already was stamped before this reading and is not
    /// checked. When the reading fails, or with more CPUs than the sequence
    /// can name, it logs why and does not check.
    fn new(ring: R, read: impl Fn() -> io::Result<Vec<u64>> + 'static, now: Instant) -> Self {
        let check = match read() {
            Ok(k) => SeqCheck::new(&k, now, CHECK_EVERY).or_else(|| {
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
        };
        let check = check.map(|seqs| GapCheck {
            seqs,
            read: Box::new(read),
        });
        Self {
            ring,
            out: 0,
            check,
        }
    }

    /// Records reserved and never delivered. Call it when the ring is empty.
    fn missing(&mut self, now: Instant) -> u64 {
        let Some(GapCheck { seqs, read }) = &mut self.check else {
            return 0;
        };
        seqs.drained(now, read);
        seqs.gaps()
    }
}

impl<R: Ring> Ring for Checked<R> {
    fn next(&mut self) -> Option<Vec<u8>> {
        let rec = self.ring.next()?;
        self.out += ring_len(&rec) as u64;
        if let (Some(c), Some(q)) = (&mut self.check, seq_of(&rec)) {
            c.seqs.observe(q);
        }
        Some(rec)
    }

    fn pending(&self) -> bool {
        self.ring.pending()
    }
}

/// [`Checked::missing`] of both rings. Call it when both are empty.
fn missing<E: Ring, A: Ring>(rings: &mut Merge<Checked<E>, Checked<A>>, now: Instant) -> u64 {
    let (events, alerts) = rings.rings();
    events.missing(now) + alerts.missing(now)
}

/// A time that [`turn`] could not give out yet.
struct Open {
    ns: u64,
    /// [`Checked::out`] of `EVENTS` then.
    out: u64,
}

/// One pass of the reader: hands `feed` what is in the rings, but ends after
/// twice `size`, the size of `EVENTS`, for rings that are filled as fast as
/// they are read. True while `feed` holds anything.
///
/// It also moves `read_ns`. A pass that leaves the rings empty has handed over
/// all from before it began. Any other leaves that time in `open`, for as many
/// passes as it takes until twice `size` has left `EVENTS`. The ring held at
/// most `size` at that time, and records leave it in the order in which they
/// were reserved. So the last one to leave was reserved later, and with it the
/// one that the merge may keep. A record that is reserved and not committed
/// lets none past it: while it is there, nothing is added to the count.
///
/// What leaves `ALERTS` does not count, or alerts could make up for an exec
/// record that is still being written. An alert that was itself still being
/// written at that time may come later than `read_ns` says. No process is
/// named after one.
fn turn<E: Ring, A: Ring>(
    rings: &mut Merge<Checked<E>, Checked<A>>,
    feed: &mut Feed,
    size: usize,
    open: &mut Option<Open>,
    seq_gap: &AtomicU64,
) -> Result<bool, Disconnected> {
    // The reader's clock, not the records': the kernel stamps some after it
    // reserved them, so their order in the ring is not that of their times.
    let began = boottime_ns().ok();
    if open.is_none() {
        let out = rings.rings().0.out;
        *open = began.map(|ns| Open { ns, out });
    }
    let mut taken = 0;
    let mut empty = false;
    while taken < 2 * size {
        match rings.step() {
            Step::Record(rec) => {
                taken += ring_len(&rec);
                feed.send(rec)?;
            }
            Step::Wait => thread::sleep(Duration::from_millis(1)),
            // Everything committed is consumed.
            Step::Empty => {
                seq_gap.store(missing(rings, Instant::now()), Ordering::Relaxed);
                feed.drained()?;
                empty = !rings.pending();
                break;
            }
        }
    }
    let read = if empty {
        *open = None;
        began
    } else {
        let out = rings.rings().0.out;
        open.take_if(|o| out - o.out >= 2 * size as u64)
            .map(|o| o.ns)
    };
    if let Some(ns) = read {
        feed.read_until(ns);
    }
    Ok(!feed.held.is_empty())
}

/// The reader's passes until `stop`, with a `wait` of so many ms at most for
/// the next record between them.
fn read<E: Ring, A: Ring>(
    rings: &mut Merge<Checked<E>, Checked<A>>,
    feed: &mut Feed,
    size: usize,
    seq_gap: &AtomicU64,
    stop: &AtomicBool,
    wait: impl Fn(libc::c_int),
) -> Result<(), Disconnected> {
    let mut open = None;
    while !stop.load(Ordering::Acquire) {
        let held = turn(rings, feed, size, &mut open, seq_gap)?;
        wait(if held { HELD_POLL_MS } else { POLL_MS });
    }
    Ok(())
}

/// The thread that drains `EVENTS` and `ALERTS` into the pipeline, merged by
/// time ([`Merge`]).
///
/// It never waits for the pipeline, which would stall the rings and make the
/// kernel drop instead, uncounted per kind. When the queue is full, telemetry
/// is dropped and counted in `queue_drops`. Held until there is room are only
/// the backlog found at the start, bounded by the ring's size, and the
/// kernel's alerts, bounded by [`ALERT_ROOM`] ([`Feed`]). Only a stop waits
/// for room ([`Feed::finish`]). A disconnected pipeline is fatal: the reader
/// sets `fatal` and exits.
///
/// Before sending, it checks each record's ring sequence, per ring
/// ([`Checked`]), and keeps the count of records reserved and never delivered
/// in `seq_gap`.
pub struct RingReader {
    handle: JoinHandle<()>,
    stop: Arc<AtomicBool>,
}

/// What the reader counts in, and how it says that it ended early.
pub struct RingCounters {
    /// Telemetry dropped because the pipeline queue was full.
    pub queue_drops: Arc<AtomicU64>,
    /// Alerts dropped because the queue and their room behind it were full.
    pub queue_dropped_alerts: Arc<AtomicU64>,
    /// The ring sequence check's count.
    pub seq_gap: Arc<AtomicU64>,
    /// Boot time up to which every record of `EVENTS`, so every exec, fork and
    /// exit, is read and handed to the pipeline (or dropped, and counted); 0
    /// at first.
    pub read_ns: Arc<AtomicU64>,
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
            queue_dropped_alerts,
            seq_gap,
            read_ns,
            fatal,
        } = counters;
        let mut feed = Feed::new(tx, queue_drops, queue_dropped_alerts, read_ns, ring_bytes);
        let events = RingBuf::try_from(take(ebpf, maps::EVENTS)?).map_err(map_err(maps::EVENTS))?;
        let alerts = RingBuf::try_from(take(ebpf, maps::ALERTS)?).map_err(map_err(maps::ALERTS))?;
        let seq = SeqCounters::take(ebpf, maps::SEQ);
        let alert_seq = SeqCounters::take(ebpf, maps::ALERT_SEQ);
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let handle = thread::Builder::new()
            .name("ring-reader".into())
            .spawn(move || {
                let fds = [events.as_raw_fd(), alerts.as_raw_fd()];
                let counters = |m: io::Result<SeqCounters>| {
                    move || match &m {
                        Ok(m) => m.read(),
                        Err(e) => Err(io::Error::other(e.to_string())),
                    }
                };
                let now = Instant::now();
                let mut rings = Merge::new(
                    Checked::new(KernelRing(events), counters(seq), now),
                    Checked::new(KernelRing(alerts), counters(alert_seq), now),
                );
                let gone = || {
                    log::error!("event pipeline disconnected; ring reader stopping");
                    fatal.store(true, Ordering::Relaxed);
                };
                let resume = Instant::now() + pause;
                while !s.load(Ordering::Acquire) && Instant::now() < resume {
                    thread::sleep(Duration::from_millis(20));
                }
                // The loader rounds the size of `EVENTS` up to a power of two.
                let size = ring_bytes.checked_next_power_of_two().unwrap_or(ring_bytes);
                let wait = |ms| {
                    poll_rings(fds, ms);
                };
                if read(&mut rings, &mut feed, size, &seq_gap, &s, wait).is_err() {
                    return gone();
                }
                // The stop can be seen before the records that came just
                // ahead of it were read.
                let mut waits = 0;
                let both = size + ALERT_RING_BYTES as usize;
                let now = Instant::now();
                let last = feed.finish(both, now + STOP_DRAIN_MAX, now + STOP_MAX, || {
                    loop {
                        match rings.step() {
                            Step::Record(rec) => return Some(rec),
                            Step::Wait => {}
                            // Not empty: a hook has reserved a record and not
                            // committed it yet, and hides those behind it.
                            Step::Empty if waits < POLL_MS && rings.pending() => waits += 1,
                            Step::Empty => return None,
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                });
                // Out of the rings, so nothing else would deliver or count
                // them.
                let handed = last.and_then(|mut last| {
                    for rec in rings.into_held() {
                        last.put(rec)?;
                    }
                    Ok((last.telemetry, last.alerts))
                });
                match handed {
                    Ok((0, 0)) => {}
                    Ok((telemetry, alerts)) => log::error!(
                        "the decoder has no room {STOP_MAX:?} after the stop: {alerts} alerts \
                         and {telemetry} other records that were read are lost"
                    ),
                    Err(_) => gone(),
                }
            })?;
        Ok(Self { handle, stop })
    }

    /// Stops the thread and waits for it, which drops its sender. What was
    /// recorded before this call is delivered first ([`STOP_DRAIN_MAX`]), if
    /// the decoder takes it ([`STOP_MAX`]).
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
    use trueroot_common::{
        KIND_DNS_LEARN, KIND_EXEC, KIND_EXIT, KIND_FILE_CHANGE, KIND_FORK, RawAvHit,
        RawLaunchGuard, RawPolicyMatch, RawSelfProtection,
    };

    struct Rig {
        feed: Feed,
        rx: Receiver<Vec<u8>>,
        drops: Arc<AtomicU64>,
        lost_alerts: Arc<AtomicU64>,
        read_ns: Arc<AtomicU64>,
        /// [`START_DONE`] was not taken yet.
        catching_up: bool,
    }

    /// A feed into a queue of `queue` records that may hold `budget` bytes.
    fn rig(queue: usize, budget: usize) -> Rig {
        let (tx, rx) = sync_channel(queue);
        let drops = Arc::new(AtomicU64::new(0));
        let lost_alerts = Arc::new(AtomicU64::new(0));
        let read_ns = Arc::new(AtomicU64::new(0));
        let (d, l, n) = (drops.clone(), lost_alerts.clone(), read_ns.clone());
        Rig {
            feed: Feed::new(tx, d, l, n, budget),
            rx,
            drops,
            lost_alerts,
            read_ns,
            catching_up: true,
        }
    }

    /// A feed that has caught up, into an empty queue of 4 records.
    fn settled() -> Rig {
        let mut r = rig(4, 1024);
        r.settle();
        assert!(!r.catching_up);
        r
    }

    /// A record of `len` bytes: its kind, where `EventHeader` has it, then
    /// `id`, which tells it from the others.
    fn rec(kind: u16, id: u16, len: usize) -> Vec<u8> {
        let mut r = vec![0; len];
        r[..2].copy_from_slice(&kind.to_ne_bytes());
        r[2..4].copy_from_slice(&id.to_ne_bytes());
        r
    }

    fn id(rec: &[u8]) -> u16 {
        u16::from_ne_bytes([rec[2], rec[3]])
    }

    impl Rig {
        /// Telemetry, 4 bytes each.
        fn send(&mut self, ids: std::ops::Range<u16>) {
            for i in ids {
                self.feed.send(rec(KIND_EXIT, i, 4)).unwrap();
            }
        }

        fn alert(&mut self, id: u16, len: usize) {
            self.feed.send(rec(KIND_POLICY_MATCH, id, len)).unwrap();
        }

        /// Takes what is queued, as the decoder would.
        fn take(&mut self) -> Vec<u16> {
            let mut got = Vec::new();
            for r in self.rx.try_iter() {
                if r == START_DONE {
                    assert!(self.catching_up, "sent twice");
                    self.catching_up = false;
                } else {
                    got.push(id(&r));
                }
            }
            got
        }

        /// Empty drains, with the decoder taking records between them,
        /// until nothing is held.
        fn settle(&mut self) -> Vec<u16> {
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

        fn lost_alerts(&self) -> u64 {
            self.lost_alerts.load(Ordering::Relaxed)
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
        for i in 4..8 {
            // The decoder takes one, one arrives: the queue stays full.
            assert_eq!(id(&r.rx.try_recv().unwrap()), i - 4);
            r.send(i..i + 1);
            r.feed.drained().unwrap();
        }
        assert_eq!(r.rx.try_recv().unwrap(), START_DONE);
    }

    #[test]
    fn what_counts_as_an_alert() {
        let zeroed = |kind, len| is_alert(&rec(kind, 0, len));
        for (kind, len) in [
            (KIND_POLICY_MATCH, size_of::<RawPolicyMatch>()),
            (KIND_LAUNCH_GUARD, size_of::<RawLaunchGuard>()),
            (KIND_SELF_PROTECTION, size_of::<RawSelfProtection>()),
            (KIND_AV_HIT, size_of::<RawAvHit>()),
        ] {
            assert!(zeroed(kind, len), "kind {kind}");
        }
        for kind in [
            KIND_EXEC,
            KIND_EXIT,
            KIND_FORK,
            KIND_FILE_CHANGE,
            KIND_DNS_LEARN,
        ] {
            assert!(!zeroed(kind, 4096), "kind {kind}");
        }

        // Allowed connects are ordinary traffic and share the kind.
        let conn = |v: u8| {
            // SAFETY: `RawNetConn` is integers and arrays of them; all
            // zeroes is a value of it.
            let mut c: RawNetConn = unsafe { std::mem::zeroed() };
            c.hdr.kind = KIND_NET_CONN;
            c.verdict = v;
            crate::net_flows::record_bytes(&c)
        };
        assert!(is_alert(&conn(verdict::WOULD_DENY)));
        assert!(!is_alert(&conn(verdict::NO_RULE)));
        assert!(!is_alert(&conn(verdict::ALLOWED)));
        let cut = std::mem::offset_of!(RawNetConn, verdict);
        assert!(!is_alert(&conn(verdict::WOULD_DENY)[..cut]));

        assert!(!is_alert(&[]));
        assert!(!is_alert(&KIND_POLICY_MATCH.to_ne_bytes()[..1]));
    }

    /// The defect: once caught up, a full queue dropped a record of any
    /// kind, the kernel's alerts among them.
    #[test]
    fn a_full_queue_keeps_alerts_and_drops_telemetry() {
        let mut r = settled();
        r.send(0..6);
        r.alert(6, 960);
        r.send(7..8);
        r.alert(8, 960);
        assert_eq!(r.settle(), [0, 1, 2, 3, 6, 8]);
        assert_eq!((r.drops(), r.lost_alerts()), (3, 0));
    }

    /// An alert is named after the last exec record read for its process, so
    /// it must stay where it was between the others.
    #[test]
    fn nothing_overtakes_a_held_alert() {
        let mut r = settled();
        r.send(0..4);
        r.alert(4, 960);
        let mut got = vec![id(&r.rx.try_recv().unwrap())];
        r.send(5..6);
        got.extend(r.take());
        r.send(6..7);
        got.extend(r.settle());
        assert_eq!(got, [0, 1, 2, 3, 4, 6]);
        assert_eq!((r.drops(), r.lost_alerts()), (1, 0));
    }

    /// Telemetry that used the whole start budget leaves the alerts theirs.
    #[test]
    fn a_start_backlog_past_its_budget_still_keeps_alerts() {
        let mut r = rig(4, 10 * 4);
        r.send(0..15);
        r.alert(15, 960);
        let want: Vec<_> = (0..14).chain([15]).collect();
        assert_eq!(r.settle(), want);
        assert_eq!((r.drops(), r.lost_alerts()), (1, 0));
    }

    /// Memory is bounded for alerts too, and what is lost past it is not
    /// counted as telemetry.
    #[test]
    fn past_their_room_the_newest_alerts_are_dropped_and_counted() {
        let mut r = settled();
        r.send(0..4);
        for i in 4..4 + 1030 {
            r.alert(i, 1024);
        }
        assert_eq!((r.drops(), r.lost_alerts()), (0, 6));
        assert_eq!(r.settle(), (0..4 + 1024).collect::<Vec<_>>());
    }

    /// The mark must still end the catch-up, or a missing canary is excused
    /// for ever.
    #[test]
    fn an_alert_behind_the_start_mark_is_kept_and_the_mark_still_goes_out() {
        let mut r = rig(4, 1024);
        r.send(0..4);
        assert!(r.feed.drained().unwrap(), "the mark waits for room");
        r.send(4..5);
        r.alert(5, 960);
        assert_eq!(r.settle(), [0, 1, 2, 3, 5]);
        assert!(!r.catching_up);
        assert_eq!((r.drops(), r.lost_alerts()), (1, 0));
    }

    /// A held alert is out of the ring: only the stop can hand it over.
    #[test]
    fn a_stop_hands_over_held_alerts() {
        let mut r = settled();
        r.send(0..4);
        r.alert(4, 960);
        let (got, end) = stop(r, 1 << 20, soon(), 5..7);
        assert_eq!(got, (0..7).collect::<Vec<_>>());
        end.unwrap();
    }

    #[test]
    fn a_gone_pipeline_is_seen_while_sending_and_while_catching_up() {
        let mut r = rig(4, 1024);
        r.send(0..10);
        drop(r.rx);
        assert!(r.feed.drained().is_err());
        assert!(r.feed.send(vec![0; 4]).is_err());
    }

    /// Stops `r` with `ring` still to be read and `ring_bytes` as the
    /// ring's size: what the decoder got, and the result.
    fn stop(
        r: Rig,
        ring_bytes: usize,
        until: Instant,
        mut ring: impl Iterator<Item = u16> + Send + 'static,
    ) -> (Vec<u16>, Result<(), Disconnected>) {
        let Rig { feed, rx, .. } = r;
        let t = thread::spawn(move || {
            let end = feed.finish(ring_bytes, until, soon(), || {
                ring.next().map(|i| rec(KIND_EXIT, i, 4))
            });
            // The queue must close, or `rx` below never ends.
            end.map(drop)
        });
        let got = rx
            .iter()
            .filter(|r| *r != START_DONE)
            .map(|r| id(&r))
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

    /// A decoder that hangs never makes room. What is held is lost then, and
    /// counted; the ring is left alone.
    #[test]
    fn a_stop_gives_up_on_a_queue_that_stays_full() {
        let mut r = rig(4, 1024);
        r.send(0..10);
        r.alert(10, 960);
        let room = Instant::now() + Duration::from_millis(50);
        let mut taken = 0;
        let last = r.feed.finish(1 << 20, soon(), room, || {
            taken += 1;
            Some(vec![0; 4])
        });
        let last = last.unwrap();
        assert_eq!((last.telemetry, last.alerts, taken), (6, 1, 0));
        assert!(Instant::now() >= room);
    }

    /// Nor is more than one record taken out of the ring for nothing.
    #[test]
    fn a_stop_that_finds_no_room_leaves_the_ring_to_the_next_start() {
        let r = settled();
        let room = Instant::now() + Duration::from_millis(50);
        let mut taken = 0;
        let last = r.feed.finish(1 << 20, soon(), room, || {
            taken += 1;
            Some(rec(KIND_EXIT, taken, 4))
        });
        assert_eq!((last.unwrap().telemetry, taken), (1, 5));
    }

    /// Records of one ring, all from CPU 0, by their sequence counters.
    struct Fake(std::vec::IntoIter<u64>);

    impl Ring for Fake {
        fn next(&mut self) -> Option<Vec<u8>> {
            let mut r = rec(KIND_EXIT, trueroot_common::RAW_VERSION, 64);
            let at = std::mem::offset_of!(trueroot_common::EventHeader, seq);
            let seq = trueroot_common::seq::pack(0, self.0.next()?);
            r[at..at + 4].copy_from_slice(&seq.to_ne_bytes());
            Some(r)
        }
        fn pending(&self) -> bool {
            !self.0.as_slice().is_empty()
        }
    }

    /// The gaps counted when `events` and `alerts` arrive from two rings with
    /// the given counters at the start and `(102, 9)` afterwards.
    fn gaps(events: &[u64], alerts: &[u64]) -> u64 {
        let ring = |ctrs: &[u64], start: u64, end: u64, now| {
            let reads = std::cell::Cell::new(0);
            let read = move || Ok(vec![if reads.replace(1) == 0 { start } else { end }]);
            Checked::new(Fake(ctrs.to_vec().into_iter()), read, now)
        };
        let t0 = Instant::now();
        let mut rings = Merge::new(ring(events, 100, 102, t0), ring(alerts, 7, 9, t0));
        while let Step::Record(_) = rings.step() {}
        // The first check only takes the reading the second one flushes to.
        assert_eq!(missing(&mut rings, t0 + CHECK_EVERY), 0);
        missing(&mut rings, t0 + 2 * CHECK_EVERY)
    }

    /// Alerts left in `ALERTS` by the previous daemon are older than the
    /// reading of `ALERT_SEQ` at the start, whatever `SEQ` says.
    #[test]
    fn both_rings_are_checked_from_their_own_baseline() {
        assert_eq!(gaps(&[100, 101], &[5, 6, 7, 8]), 0);
        assert_eq!(gaps(&[100], &[5, 6, 7, 8]), 1, "101 never arrived");
        assert_eq!(gaps(&[100, 101], &[5, 6, 8]), 1, "alert 7 never arrived");
    }

    /// A ring that hands out the records of its closure, and is empty or
    /// blocked by an uncommitted record at each `None`.
    struct Live<F>(F, bool);

    impl<F: FnMut() -> Option<Vec<u8>>> Ring for Live<F> {
        fn next(&mut self) -> Option<Vec<u8>> {
            (self.0)()
        }
        fn pending(&self) -> bool {
            self.1
        }
    }

    /// One [`turn`] over an `EVENTS` ring of 64 records of 64 bytes.
    fn one_turn(r: &mut Rig, pending: bool, next: impl FnMut() -> Option<Vec<u8>>) {
        let off = || Err(io::Error::other("no counters"));
        let now = Instant::now();
        let mut rings = Merge::new(
            Checked::new(Live(next, pending), off, now),
            Checked::new(Live(|| None, false), off, now),
        );
        let gap = AtomicU64::new(0);
        turn(&mut rings, &mut r.feed, 64 * 64, &mut None, &gap).unwrap();
    }

    /// `ids` as alerts of 56 bytes, 64 with the ring's header.
    fn alerts(mut ids: std::ops::Range<u16>) -> impl FnMut() -> Option<Vec<u8>> {
        move || ids.next().map(|i| rec(KIND_POLICY_MATCH, i, 56))
    }

    /// Alerts arrive faster than the decoder takes them, so some are held at
    /// the end of every turn. The time still moves, and never ahead of a
    /// record from before it that is not in the queue yet.
    #[test]
    fn held_alerts_do_not_stop_the_read_time() {
        let mut r = settled();
        let mut got = Vec::new();
        let mut said = 0;
        // The time of each turn's start is after `before` of that turn.
        let mut before = Vec::new();
        for turn in 0..100u16 {
            before.push(boottime_ns().unwrap());
            one_turn(&mut r, false, alerts(turn * 8..turn * 8 + 8));
            assert!(!r.feed.held.is_empty(), "turn {turn} held nothing");
            let read = r.read_ns.load(Ordering::Acquire);
            let whole = before.iter().filter(|b| **b <= read).count();
            // The queue has 4 places, all taken.
            let queued = got.len() + 4;
            // Of the last of these turns, `read` is the start: all that came
            // before it is from the turns before.
            assert!(
                queued >= whole.saturating_sub(1) * 8,
                "turn {turn}: {whole} turns said to be read, {queued} records queued"
            );
            said = said.max(whole);
            got.extend(r.take());
        }
        assert!(said > 20, "the read time stood still: {said} of 100 turns");
        assert_eq!(r.lost_alerts(), 0);
    }

    /// A ring that is refilled as fast as it is read. What was in it when the
    /// turn began is read after twice the ring's size.
    #[test]
    fn a_ring_that_never_empties_does_not_stop_the_read_time() {
        let mut r = rig(1000, 0);
        r.settle();
        let start = boottime_ns().unwrap();
        // Ends after ten times the ring's size, or the test would hang.
        one_turn(&mut r, true, alerts(0..640));
        assert!(r.read_ns.load(Ordering::Acquire) >= start);
        assert_eq!(r.take(), (0..128).collect::<Vec<_>>());
    }

    /// The merge keeps a record it took out of one ring until those of the
    /// other are past its time. With the other ring full, that is one record
    /// more than the rings have room for.
    #[test]
    fn a_record_kept_by_the_merge_is_read_before_the_time_says_so() {
        let mut r = rig(1000, 0);
        r.settle();
        let left = std::cell::Cell::new(1000_u32);
        let events = || {
            left.set(left.get().checked_sub(1)?);
            Some(rec(KIND_EXIT, 1, 56))
        };
        let mut kept = rec(KIND_POLICY_MATCH, 2, 56);
        let at = std::mem::offset_of!(trueroot_common::EventHeader, ts_boot_ns);
        kept[at..at + 8].copy_from_slice(&1u64.to_ne_bytes());
        let mut kept = Some(kept);
        let off = || Err(io::Error::other("no counters"));
        let now = Instant::now();
        let mut rings = Merge::new(
            Checked::new(Live(events, false), off, now),
            Checked::new(Live(|| kept.take(), false), off, now),
        );
        let gap = AtomicU64::new(0);
        let mut open = None;
        turn(&mut rings, &mut r.feed, 64 * 64, &mut open, &gap).unwrap();
        assert!(!r.take().contains(&2), "kept while there are older ones");
        left.set(64);
        let start = boottime_ns().unwrap();
        turn(&mut rings, &mut r.feed, 64 * 64, &mut open, &gap).unwrap();
        assert!(r.read_ns.load(Ordering::Acquire) >= start);
        assert!(r.take().contains(&2), "said to be read, and is not queued");
    }

    #[test]
    fn an_uncommitted_record_stops_the_read_time() {
        let mut r = settled();
        let start = boottime_ns().unwrap();
        one_turn(&mut r, true, alerts(0..2));
        assert!(r.read_ns.load(Ordering::Acquire) < start);
        one_turn(&mut r, false, alerts(2..3));
        assert!(r.read_ns.load(Ordering::Acquire) >= start);
    }

    /// Every pass ends at a record that is still being written, each time
    /// another one. The time moves all the same.
    #[test]
    fn passes_that_never_find_the_ring_empty_do_not_stop_the_read_time() {
        let mut r = rig(1000, 0);
        r.settle();
        let mut n = 0_u32;
        let events = || {
            n += 1;
            (!n.is_multiple_of(9)).then(|| rec(KIND_EXIT, 1, 56))
        };
        let off = || Err(io::Error::other("no counters"));
        let now = Instant::now();
        let mut rings = Merge::new(
            Checked::new(Live(events, true), off, now),
            Checked::new(Live(|| None, false), off, now),
        );
        let (gap, mut open) = (AtomicU64::new(0), None);
        let start = boottime_ns().unwrap();
        // 8 records each, of a ring with room for 64.
        for _ in 0..15 {
            turn(&mut rings, &mut r.feed, 64 * 64, &mut open, &gap).unwrap();
        }
        assert!(r.read_ns.load(Ordering::Acquire) < start, "too early");
        turn(&mut rings, &mut r.feed, 64 * 64, &mut open, &gap).unwrap();
        assert!(r.read_ns.load(Ordering::Acquire) >= start);
    }

    /// The first record of `EVENTS` is still being written, while many times
    /// the size of that ring comes out of `ALERTS`.
    #[test]
    fn alerts_do_not_make_up_for_an_uncommitted_record() {
        let mut r = rig(1000, 0);
        r.settle();
        let off = || Err(io::Error::other("no counters"));
        let now = Instant::now();
        let mut rings = Merge::new(
            Checked::new(Live(|| None, true), off, now),
            Checked::new(Live(alerts(0..12), false), off, now),
        );
        let (gap, mut open) = (AtomicU64::new(0), None);
        let start = boottime_ns().unwrap();
        for _ in 0..8 {
            turn(&mut rings, &mut r.feed, 2 * 64, &mut open, &gap).unwrap();
        }
        assert_eq!(r.take().len(), 12);
        assert!(r.read_ns.load(Ordering::Acquire) < start);
    }

    /// A ring as the kernel has it: room is given out in order, filled in any
    /// order, and read in order up to the first place that is not filled.
    #[derive(Default)]
    struct Model {
        /// Each place's number, and whether it is filled.
        ring: std::collections::VecDeque<(u16, bool)>,
        /// When each number was given out.
        reserved: Vec<u64>,
        random: u64,
    }

    impl Model {
        const ROOM: usize = 8;

        fn random(&mut self, below: usize) -> usize {
            // xorshift64
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            (self.random >> 33) as usize % below
        }

        /// What other CPUs do between two looks at the ring.
        fn others(&mut self) {
            for _ in 0..self.random(4) {
                if self.ring.len() < Self::ROOM {
                    self.ring.push_back((self.reserved.len() as u16, false));
                    self.reserved.push(boottime_ns().unwrap());
                }
            }
            for _ in 0..self.random(4) {
                let i = self.random(Self::ROOM);
                if let Some(place) = self.ring.get_mut(i) {
                    place.1 = true;
                }
            }
        }

        fn next(&mut self) -> Option<Vec<u8>> {
            self.others();
            let (n, _) = self.ring.pop_front_if(|place| place.1)?;
            Some(rec(KIND_EXEC, n, 56))
        }
    }

    struct Shared<'a>(&'a std::cell::RefCell<Model>);

    impl Ring for Shared<'_> {
        fn next(&mut self) -> Option<Vec<u8>> {
            self.0.borrow_mut().next()
        }
        fn pending(&self) -> bool {
            !self.0.borrow().ring.is_empty()
        }
    }

    /// Whatever the order in which records are reserved, written and read: no
    /// record that was reserved before the read time is still to come. The
    /// time keeps moving, though records are being written nearly always.
    #[test]
    fn the_read_time_is_never_ahead_of_a_record() {
        for seed in 1..=20 {
            let model = std::cell::RefCell::new(Model {
                random: seed,
                ..Model::default()
            });
            let mut r = rig(1000, 0);
            r.settle();
            let off = || Err(io::Error::other("no counters"));
            let now = Instant::now();
            // An alert the merge keeps for a while, and then the next one.
            let mut n = 0_u64;
            let kept = || {
                n += 1;
                n.is_multiple_of(500)
                    .then(|| rec(KIND_POLICY_MATCH, u16::MAX, 56))
            };
            let mut rings = Merge::new(
                Checked::new(Shared(&model), off, now),
                Checked::new(Live(kept, false), off, now),
            );
            let (gap, mut open) = (AtomicU64::new(0), None);
            let (mut got, mut moved, mut last) = (0, 0, 0);
            for pass in 0..1000 {
                let size = Model::ROOM * 64;
                turn(&mut rings, &mut r.feed, size, &mut open, &gap).unwrap();
                got += r.take().iter().filter(|n| **n != u16::MAX).count();
                let read = r.read_ns.load(Ordering::Acquire);
                if let Some(next) = model.borrow().reserved.get(got) {
                    assert!(*next >= read, "seed {seed}, pass {pass}: record {got}");
                }
                moved += usize::from(read > last);
                last = read;
            }
            assert_eq!(r.drops(), 0);
            assert!(moved > 50, "seed {seed}: moved {moved} times");
        }
    }

    /// The reader's loop, the real [`Feed`] and the real delivery of flow
    /// rows, on their own threads, with a stand-in for the ring only. It is
    /// kept full, is never seen empty, and more alerts come than the decoder
    /// takes. Each row still has its name, and comes after the record from
    /// before it.
    #[test]
    fn flow_rows_keep_their_names_in_a_flood() {
        use crate::net_flows::{deliver, row_to_record};
        use trueroot_common::net::{FlowKey, FlowVal, RawNetConn, op};

        const ROOM: usize = 1024;
        const ROWS: u16 = 10;
        let (tx, rx) = sync_channel::<Vec<u8>>(64);
        let read_ns = Arc::new(AtomicU64::new(0));
        let lost_alerts = Arc::new(AtomicU64::new(0));
        let counter = || Arc::new(AtomicU64::new(0));
        let (lost, time) = (lost_alerts.clone(), read_ns.clone());
        let mut feed = Feed::new(tx.clone(), counter(), lost, time, 1024);
        let ring = std::sync::Mutex::new(std::collections::VecDeque::new());
        let push = |rec: Vec<u8>| {
            let mut ring = ring.lock().unwrap();
            let room = ring.len() < ROOM;
            if room {
                ring.push_back(rec);
            }
            room
        };
        let stop = AtomicBool::new(false);
        // Alerts given to the ring and not decoded yet.
        let behind = AtomicU64::new(0);
        let seen = thread::scope(|s| {
            s.spawn(|| {
                while !stop.load(Ordering::Acquire) {
                    // Far more than the queue has places, far less than
                    // `ALERT_ROOM`.
                    let kind = if behind.load(Ordering::Acquire) < 2000 {
                        KIND_POLICY_MATCH
                    } else {
                        KIND_EXIT
                    };
                    if push(rec(kind, u16::MAX, 56)) && kind == KIND_POLICY_MATCH {
                        behind.fetch_add(1, Ordering::AcqRel);
                    }
                }
            });
            let (ring, stop) = (&ring, &stop);
            s.spawn(move || {
                let mut n = 0_u32;
                let events = || {
                    n += 1;
                    if n.is_multiple_of(32) {
                        return None;
                    }
                    ring.lock().unwrap().pop_front()
                };
                let off = || Err(io::Error::other("no counters"));
                let now = Instant::now();
                let mut rings = Merge::new(
                    Checked::new(Live(events, true), off, now),
                    Checked::new(Live(|| None, false), off, now),
                );
                let gap = AtomicU64::new(0);
                read(&mut rings, &mut feed, ROOM * 64, &gap, stop, |_| {
                    thread::yield_now();
                })
                .unwrap();
            });
            let behind = &behind;
            let decoder = s.spawn(move || {
                let at = std::mem::offset_of!(RawNetConn, op);
                let tgid = std::mem::offset_of!(trueroot_common::EventHeader, tgid);
                let mut seen = Vec::new();
                for (i, r) in rx.iter().enumerate() {
                    if r == START_DONE {
                        continue;
                    }
                    let kind = u16::from_ne_bytes([r[0], r[1]]);
                    if kind == trueroot_common::KIND_NET_CONN {
                        seen.push((u16::from_ne_bytes([r[tgid], r[tgid + 1]]), Some(r[at])));
                    } else if kind == KIND_POLICY_MATCH && id(&r) != u16::MAX {
                        seen.push((id(&r), None));
                    } else if kind == KIND_POLICY_MATCH {
                        behind.fetch_sub(1, Ordering::AcqRel);
                    }
                    if i % 64 == 0 {
                        thread::sleep(Duration::from_millis(1));
                    }
                }
                seen
            });
            for i in 0..ROWS {
                while !push(rec(KIND_POLICY_MATCH, i, 56)) {
                    thread::yield_now();
                }
                let (k, v) = (
                    FlowKey {
                        tgid: i.into(),
                        dport: 443,
                        family: 4,
                        proto: 6,
                        daddr: [0; 16],
                    },
                    FlowVal {
                        count: 1,
                        first_ns: 1,
                        last_ns: 1,
                        tags: 0,
                        connects: 1,
                    },
                );
                let limit = Duration::from_secs(5);
                deliver(vec![row_to_record(&k, &v, 0)], &tx, &read_ns, limit, stop);
            }
            stop.store(true, Ordering::Release);
            drop(tx);
            decoder.join().unwrap()
        });
        let want = (0..ROWS).flat_map(|i| [(i, None), (i, Some(op::FLOW_ROW))]);
        assert_eq!(seen, want.collect::<Vec<_>>());
        assert_eq!(lost_alerts.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_stop_with_the_pipeline_gone_ends_and_says_so() {
        let mut r = rig(4, 1024);
        r.settle();
        let Rig { feed, rx, .. } = r;
        drop(rx);
        let mut taken = 0;
        let end = feed.finish(1 << 20, soon(), soon(), || {
            taken += 1;
            Some(vec![0; 4])
        });
        assert!(end.is_err());
        assert_eq!(taken, 1);
    }
}
