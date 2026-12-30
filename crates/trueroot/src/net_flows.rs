//! W4: the `NET_FLOWS` drain.
//!
//! The kernel keeps one row per (process, destination, port, protocol);
//! once per window the thread here reads each row, deletes it and sends it
//! down the raw channel as a `RawNetConn` with `op = FLOW_ROW`, so a flow
//! row takes the same decode and entity path as a ring-buffer record.
//!
//! A call that lands between the read and the delete of its row is lost
//! from the count (the map has no read-and-delete on the 5.14 floor).
//!
//! The rows wait for the ring reader first ([`deliver`]).
//!
//! The same thread sweeps the DNS maps once per window ([`DnsSweep`]):
//! `DNS_LEARNED` rows past their expiry and the `DNS_SOCK` rows that an
//! earlier release left.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};

use std::path::Path;

use aya::maps::{HashMap, Map, MapData};
use trueroot_common::maps;
use trueroot_common::net::{
    DnsKey, DnsSockVal, DnsVal, FlowKey, FlowVal, RawNetConn, netns_id, op,
};
use trueroot_common::{EventHeader, KIND_NET_CONN, RAW_VERSION, SessionRef, TaskLineage};

use crate::clock::{Clock, SystemClock};
use crate::net_names::Inherited;

/// How long drained rows wait for the ring reader. It is behind by its poll
/// interval, 0.1 s, unless the host makes records faster than it reads them.
const RING_WAIT_MAX: Duration = Duration::from_secs(5);

const NO_SESSION: SessionRef = SessionRef {
    root_tgid: 0,
    _pad: 0,
    root_start_ns: 0,
};

/// The record a drained row becomes. `now_boot_ns` stands in for a row
/// with no last-call time.
pub fn row_to_record(k: &FlowKey, v: &FlowVal, now_boot_ns: u64) -> RawNetConn {
    RawNetConn {
        hdr: EventHeader {
            kind: KIND_NET_CONN,
            version: RAW_VERSION,
            len: size_of::<RawNetConn>() as u32,
            ts_boot_ns: if v.last_ns == 0 {
                now_boot_ns
            } else {
                v.last_ns
            },
            tgid: k.tgid,
            pid: k.tgid,
            ppid: 0,
            uid: 0,
            euid: 0,
            // Built here, never in the ring: no ring sequence.
            seq: 0,
            start_ns: 0,
            lineage: TaskLineage {
                tags: v.tags,
                orphan_of: 0,
                child_tags: 0,
                parent_tgid_at_fork: 0,
                agent_session: NO_SESSION,
                pkg_session: NO_SESSION,
                web_session: NO_SESSION,
            },
        },
        daddr: k.daddr,
        dport: k.dport,
        family: k.family,
        proto: k.proto,
        op: op::FLOW_ROW,
        grade: 0,
        verdict: 0,
        reason: 0,
        rule_idx: 0,
        mode: 0,
        effective: 0,
        policy_gen: 0,
        name_hash: 0,
        first_ns: v.first_ns,
        count: u32::try_from(v.count).unwrap_or(u32::MAX),
        connects: v.connects,
    }
}

/// The record's bytes, as the ring buffer would carry them.
pub fn record_bytes(r: &RawNetConn) -> Vec<u8> {
    // SAFETY: `RawNetConn` is `Pod`: `repr(C)`, no padding, so all of its
    // `size_of` bytes are initialised.
    unsafe {
        std::slice::from_raw_parts(std::ptr::from_ref(r).cast::<u8>(), size_of::<RawNetConn>())
    }
    .to_vec()
}

/// Reads then deletes every row: the records they become.
fn drain(flows: &mut HashMap<MapData, FlowKey, FlowVal>) -> Vec<RawNetConn> {
    let keys: Vec<FlowKey> = flows.keys().filter_map(Result::ok).collect();
    let now = SystemClock.boot_ns().unwrap_or(0);
    let mut rows = Vec::with_capacity(keys.len());
    for k in keys {
        let Ok(v) = flows.get(&k, 0) else { continue };
        let _ = flows.remove(&k);
        rows.push(row_to_record(&k, &v, now));
    }
    rows
}

/// Sends `rows`, just drained, once the ring reader has handed over every
/// exec, fork and exit record from before this call. The exec of the program
/// that connected is one of them, and so is the exit of the pid's last holder:
/// a row that overtook them would be named after the program or process from
/// before.
/// After `limit`, or at a stop, the rows go as [`op::FLOW_ROW_LATE`], which
/// names nobody.
///
/// A full raw channel blocks; a closed one ends it.
pub(crate) fn deliver(
    mut rows: Vec<RawNetConn>,
    raw: &SyncSender<Vec<u8>>,
    ring_read_ns: &AtomicU64,
    limit: Duration,
    stop: &AtomicBool,
) {
    if rows.is_empty() {
        return;
    }
    // Later than every call in the rows.
    let drained_ns = SystemClock.boot_ns().unwrap_or(u64::MAX);
    let began = Instant::now();
    while ring_read_ns.load(Ordering::Acquire) < drained_ns {
        if stop.load(Ordering::Relaxed) || began.elapsed() >= limit {
            for r in &mut rows {
                r.op = op::FLOW_ROW_LATE;
            }
            break;
        }
        sleep(Duration::from_millis(10));
    }
    for r in rows {
        if raw.send(record_bytes(&r)).is_err() {
            break;
        }
    }
}

/// Whether a learned row's time is up.
pub fn expired(v: &DnsVal, now_boot_ns: u64) -> bool {
    v.expires_ns < now_boot_ns
}

/// Whether a `DNS_SOCK` key is the plain socket cookie of 0.1.0-rc.4 and
/// before. Nothing reads those rows, and they take the room of new ones. The
/// others stay until a new one replaces them: a long-lived socket needs its
/// row, and `DNS_SOCK_FULL` is told from `DNS_NO_QUERY` by it.
pub fn sock_old(key: u64) -> bool {
    key >> 63 == 0
}

/// The pinned `DNS_LEARNED` and `DNS_SOCK`, for the sweep.
pub struct DnsSweep {
    learned: HashMap<MapData, DnsKey, DnsVal>,
    socks: HashMap<MapData, u64, DnsSockVal>,
}

impl DnsSweep {
    pub fn open(maps_dir: &Path) -> std::io::Result<Self> {
        let pin = |name: &'static str| {
            MapData::from_pin(maps_dir.join(name))
                .map(Map::HashMap)
                .map_err(|e| std::io::Error::other(format!("{name}: {e}")))
        };
        let other = |e: aya::maps::MapError| std::io::Error::other(e.to_string());
        Ok(Self {
            learned: HashMap::try_from(pin(maps::DNS_LEARNED)?).map_err(other)?,
            socks: HashMap::try_from(pin(maps::DNS_SOCK)?).map_err(other)?,
        })
    }

    /// Deletes what [`expired`] and [`sock_old`] name.
    fn sweep(&mut self) {
        let Some(now) = SystemClock.boot_ns() else {
            return;
        };
        let old: Vec<DnsKey> = self
            .learned
            .iter()
            .filter_map(Result::ok)
            .filter(|(_, v)| expired(v, now))
            .map(|(k, _)| k)
            .collect();
        for k in old {
            let _ = self.learned.remove(&k);
        }
        let keys = self.socks.keys().filter_map(Result::ok);
        let old: Vec<u64> = keys.filter(|k| sock_old(*k)).collect();
        for k in old {
            let _ = self.socks.remove(&k);
        }
    }
}

/// The addresses in the pinned `DNS_LEARNED`, each with the [`netns_id`] of
/// the sockets that asked: what the daemon before this one left there. The
/// kernel sends no record for a pair the map holds.
pub fn learned_addrs(maps_dir: &Path) -> std::io::Result<Inherited> {
    let learned = DnsSweep::open(maps_dir)?.learned;
    let mut all = Inherited::new();
    for (k, v) in learned.iter().filter_map(Result::ok) {
        let netns = netns_id(v.q_session._pad);
        all.entry(k.addr).or_default().insert(netns);
    }
    Ok(all)
}

/// Starts the `trueroot-net` thread: one sweep of `dns` at once, then a
/// drain and a sweep per `window` until `stop`. `ring_read_ns` is the ring reader's
/// (`RingCounters::read_ns`).
pub fn spawn_drain(
    mut flows: HashMap<MapData, FlowKey, FlowVal>,
    mut dns: Option<DnsSweep>,
    raw: SyncSender<Vec<u8>>,
    ring_read_ns: Arc<AtomicU64>,
    window: Duration,
    stop: Arc<AtomicBool>,
) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("trueroot-net".into())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Some(d) = dns.as_mut() {
                    d.sweep();
                }
                let began = Instant::now();
                while !stop.load(Ordering::Relaxed) && began.elapsed() < window {
                    sleep(Duration::from_millis(50));
                }
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let rows = drain(&mut flows);
                deliver(rows, &raw, &ring_read_ns, RING_WAIT_MAX, &stop);
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{RawEvent, decode};
    use trueroot_common::net::{DnsHashKey, sock_row, v4_mapped};
    use trueroot_common::tags;

    #[test]
    fn sweep_rules() {
        let learned = DnsVal {
            expires_ns: 1_000,
            q_tgid: 1,
            q_tags: 0,
            q_session: NO_SESSION,
        };
        assert!(!expired(&learned, 1_000));
        assert!(expired(&learned, 1_001));
        let key = DnsHashKey { k0: 1, k1: 2 };
        assert!(sock_old(4097) && !sock_old(sock_row(4097, &key)));
    }

    /// Delivers one row. The ring reader has read up to just before that, and
    /// after 100 ms, when it `catches_up`, up to then. The ops that arrived,
    /// and whether they came after those 100 ms.
    fn delivered(catches_up: bool, limit: Duration, stopped: bool) -> (Vec<u8>, bool) {
        let (k, v) = row();
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let now = || SystemClock.boot_ns().unwrap();
        let read = AtomicU64::new(now());
        let changed = AtomicBool::new(false);
        let stop = AtomicBool::new(stopped);
        thread::scope(|s| {
            s.spawn(|| {
                sleep(Duration::from_millis(100));
                changed.store(true, Ordering::SeqCst);
                if catches_up {
                    read.store(now(), Ordering::SeqCst);
                }
            });
            let rows = vec![row_to_record(&k, &v, 0)];
            deliver(rows, &tx, &read, limit, &stop);
            let after = changed.load(Ordering::SeqCst);
            let ops = rx.try_iter().map(|b| match decode(&b) {
                Ok(RawEvent::NetConn(n)) => n.op,
                other => panic!("not a net record: {other:?}"),
            });
            (ops.collect(), after)
        })
    }

    /// The exec records from before the drain go first, or the row says
    /// that they may be missing.
    #[test]
    fn rows_wait_for_the_ring_reader() {
        let long = Duration::from_secs(60);
        assert_eq!(delivered(true, long, false), (vec![op::FLOW_ROW], true));
        let short = Duration::from_millis(300);
        let late = vec![op::FLOW_ROW_LATE];
        assert_eq!(delivered(false, short, false), (late.clone(), true));
        assert_eq!(delivered(true, long, true), (late, false), "a stop");
    }

    fn row() -> (FlowKey, FlowVal) {
        (
            FlowKey {
                tgid: 4242,
                dport: 443,
                family: 4,
                proto: 6,
                daddr: v4_mapped([127, 0, 0, 9]),
            },
            FlowVal {
                count: 17,
                first_ns: 1_000,
                last_ns: 59_000,
                tags: tags::PKG_INSTALL,
                connects: 5,
            },
        )
    }

    #[test]
    fn row_to_record_carries_key_and_window() {
        let (k, v) = row();
        let bytes = record_bytes(&row_to_record(&k, &v, 99_000));
        let Ok(RawEvent::NetConn(n)) = decode(&bytes) else {
            panic!("a flow row must decode as a net record");
        };
        assert_eq!(n.op, op::FLOW_ROW);
        assert_eq!(n.count, 17);
        assert_eq!(n.connects, 5);
        assert_eq!(n.first_ns, 1_000);
        assert_eq!(n.hdr.ts_boot_ns, 59_000);
        assert_eq!(n.hdr.tgid, 4242);
        assert_eq!(n.hdr.lineage.tags, tags::PKG_INSTALL);
        assert_eq!((n.daddr, n.dport, n.family, n.proto), (k.daddr, 443, 4, 6));
    }

    #[test]
    fn row_to_record_is_176_bytes() {
        let (k, v) = row();
        let r = row_to_record(&k, &v, 0);
        assert_eq!(r.hdr.len, 176);
        assert_eq!(record_bytes(&r).len(), 176);
    }
}
