//! Userspace handles on the loaded object's maps: the catalogue maps
//! ([`BpfCatalogueMaps`], the daemon's `catalogue::CatalogueMaps`), the
//! per-CPU drop counters ([`DropCounters`]), the ring sequence counters
//! ([`SeqCounters`]) and the ring-buffer reader ([`RingReader`]) that feeds
//! the event pipeline.

use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::maps::{Array, HashMap as BpfHashMap, Map, MapData, MapError, PerCpuArray, RingBuf};
use trueroot_common::{
    ArgKey, CatalogueEntry, FlagKey, InodeKey, WebUnitKey, drop_idx, maps, xcount,
};

use crate::catalogue::{CatalogueKeys, CatalogueMaps};
use crate::decode::seq_of;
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

/// How long one `poll` on the ring waits before re-checking `stop`.
const POLL_MS: libc::c_int = 100;

/// The thread that drains `EVENTS` into the pipeline.
///
/// It sends each record with `try_send`: a full pipeline queue counts a
/// `queue_drops` and drops the record rather than stall the ring (which
/// would make the kernel drop instead, uncounted per kind). A disconnected
/// pipeline is fatal: the reader sets `fatal` and `stop` and exits.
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
    ) -> io::Result<Self> {
        Self::start_paused(ebpf, tx, counters, Duration::ZERO)
    }

    /// [`Self::start`], but the thread first sleeps `pause` without draining
    /// the ring, so the kernel's reserve fails and counts drops (VM tests
    /// only: `--test-pause-consumer-ms`).
    pub fn start_paused(
        ebpf: &mut Ebpf,
        tx: SyncSender<Vec<u8>>,
        counters: RingCounters,
        pause: Duration,
    ) -> io::Result<Self> {
        let RingCounters {
            queue_drops,
            seq_gap,
            fatal,
        } = counters;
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
                let resume = Instant::now() + pause;
                while !s.load(Ordering::Relaxed) && Instant::now() < resume {
                    thread::sleep(Duration::from_millis(20));
                }
                while !s.load(Ordering::Relaxed) {
                    while let Some(item) = ring.next() {
                        if let (Some(c), Some(q)) = (check.as_mut(), seq_of(&item)) {
                            c.observe(q);
                        }
                        match tx.try_send(item.to_vec()) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                queue_drops.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(TrySendError::Disconnected(_)) => {
                                log::error!("event pipeline disconnected; ring reader stopping");
                                fatal.store(true, Ordering::Relaxed);
                                return;
                            }
                        }
                    }
                    // Drained: everything committed is consumed.
                    if let (Some(c), Some(m)) = (check.as_mut(), seq.as_ref()) {
                        c.drained(Instant::now(), || m.read());
                        seq_gap.store(c.gaps(), Ordering::Relaxed);
                    }
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: one valid pollfd for the call's duration.
                    unsafe { libc::poll(&mut pfd, 1, POLL_MS) };
                }
            })?;
        Ok(Self { handle, stop })
    }

    /// Stops the thread and waits for it, which drops its sender.
    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        if self.handle.join().is_err() {
            log::error!("ring reader thread panicked");
        }
    }
}
