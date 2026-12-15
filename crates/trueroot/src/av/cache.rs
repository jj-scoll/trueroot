//! The verdict cache: what the last scan of a file found, keyed by the
//! kernel's inode key and valid for one change cookie and one rules epoch.

use std::collections::BTreeMap;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trueroot_common::InodeKey;

/// What changes when a file's content may have: its change time and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cookie {
    pub ctime_sec: u64,
    pub ctime_nsec: u32,
    pub size: u64,
}

impl Cookie {
    pub fn of(md: &Metadata) -> Cookie {
        Cookie {
            ctime_sec: md.ctime().max(0) as u64,
            ctime_nsec: md.ctime_nsec() as u32,
            size: md.len(),
        }
    }
}

/// Why a file was not scanned to a result. Only [`Verdict::Clean`] counts
/// as clean; every one of these is a gap that is counted and reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SkipReason {
    Size,
    Fs,
    Vanished,
    Unresolved,
    Timeout,
    WorkerCrash,
    IoError,
    QueueOverflow,
    Down,
}

impl SkipReason {
    pub const ALL: [SkipReason; 9] = [
        SkipReason::Size,
        SkipReason::Fs,
        SkipReason::Vanished,
        SkipReason::Unresolved,
        SkipReason::Timeout,
        SkipReason::WorkerCrash,
        SkipReason::IoError,
        SkipReason::QueueOverflow,
        SkipReason::Down,
    ];

    /// The key under `scanner.skipped` in `status.json`.
    pub fn as_str(self) -> &'static str {
        match self {
            SkipReason::Size => "size",
            SkipReason::Fs => "fs",
            SkipReason::Vanished => "vanished",
            SkipReason::Unresolved => "unresolved",
            SkipReason::Timeout => "timeout",
            SkipReason::WorkerCrash => "worker_crash",
            SkipReason::IoError => "io_error",
            SkipReason::QueueOverflow => "queue_overflow",
            SkipReason::Down => "down",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    /// Indices into the engine's rule list.
    Match(Vec<u32>),
    Failed(SkipReason),
}

/// Whether a file needs a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    No,
    Yes,
    /// Clean under an older rule set: scan again, behind everything else.
    LowPriority,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub cookie: Cookie,
    pub epoch: u64,
    pub verdict: Verdict,
    /// Position in the eviction order; larger is more recent.
    tick: u64,
}

pub struct VerdictCache {
    cap: usize,
    entries: BTreeMap<InodeKey, Entry>,
    /// tick → key, oldest first.
    order: BTreeMap<u64, InodeKey>,
    next_tick: u64,
}

impl VerdictCache {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: BTreeMap::new(),
            order: BTreeMap::new(),
            next_tick: 0,
        }
    }

    pub fn due(&self, key: InodeKey, c: Cookie, epoch: u64) -> Due {
        match self.entries.get(&key) {
            Some(e) if e.cookie == c && e.epoch == epoch => Due::No,
            Some(e) if e.cookie == c && e.verdict == Verdict::Clean => Due::LowPriority,
            _ => Due::Yes,
        }
    }

    /// Records the result of a scan; the least recently recorded entry goes
    /// when the cache is full.
    pub fn record(&mut self, key: InodeKey, c: Cookie, epoch: u64, v: Verdict) {
        let tick = self.next_tick;
        self.next_tick += 1;
        let entry = Entry {
            cookie: c,
            epoch,
            verdict: v,
            tick,
        };
        if let Some(old) = self.entries.insert(key, entry) {
            self.order.remove(&old.tick);
        }
        self.order.insert(tick, key);
        while self.entries.len() > self.cap {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    pub fn get(&self, key: InodeKey) -> Option<&Entry> {
        self.entries.get(&key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A file changed this close to the start of its scan may change again
/// within the same timestamp tick, so its change time cannot vouch for it.
pub const RACY_MARGIN: Duration = Duration::from_millis(50);

/// True when a `clean` result must not be trusted because the file's change
/// time is within [`RACY_MARGIN`] of the scan's start, or after it.
pub fn racy_clean(c: &Cookie, scan_start: SystemTime) -> bool {
    let ctime = UNIX_EPOCH + Duration::new(c.ctime_sec, c.ctime_nsec);
    ctime + RACY_MARGIN > scan_start
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(ino: u64) -> InodeKey {
        InodeKey { dev: 1, ino }
    }

    fn cookie(sec: u64, size: u64) -> Cookie {
        Cookie {
            ctime_sec: sec,
            ctime_nsec: 0,
            size,
        }
    }

    #[test]
    fn no_entry_is_due() {
        let c = VerdictCache::new(4);
        assert_eq!(c.due(key(1), cookie(1, 1), 1), Due::Yes);
        assert!(c.get(key(1)).is_none());
    }

    #[test]
    fn same_cookie_and_epoch_is_not_due() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), cookie(1, 1), 1, Verdict::Clean);
        assert_eq!(c.due(key(1), cookie(1, 1), 1), Due::No);
        c.record(key(2), cookie(1, 1), 1, Verdict::Match(vec![0]));
        assert_eq!(c.due(key(2), cookie(1, 1), 1), Due::No);
        assert_eq!(c.get(key(2)).unwrap().verdict, Verdict::Match(vec![0]));
    }

    #[test]
    fn changed_size_or_ctime_is_due() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), cookie(1, 1), 1, Verdict::Clean);
        assert_eq!(c.due(key(1), cookie(1, 2), 1), Due::Yes);
        assert_eq!(c.due(key(1), cookie(2, 1), 1), Due::Yes);
        let nsec = Cookie {
            ctime_nsec: 1,
            ..cookie(1, 1)
        };
        assert_eq!(c.due(key(1), nsec, 1), Due::Yes);
    }

    #[test]
    fn clean_of_older_epoch_is_low_priority() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), cookie(1, 1), 1, Verdict::Clean);
        assert_eq!(c.due(key(1), cookie(1, 1), 2), Due::LowPriority);
    }

    #[test]
    fn match_of_older_epoch_is_due() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), cookie(1, 1), 1, Verdict::Match(vec![3]));
        assert_eq!(c.due(key(1), cookie(1, 1), 2), Due::Yes);
    }

    #[test]
    fn failed_is_cached_for_that_cookie_and_epoch_only() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), cookie(1, 1), 1, Verdict::Failed(SkipReason::Size));
        assert_eq!(c.due(key(1), cookie(1, 1), 1), Due::No);
        assert_eq!(c.due(key(1), cookie(1, 2), 1), Due::Yes);
        assert_eq!(c.due(key(1), cookie(1, 1), 2), Due::Yes);
    }

    #[test]
    fn lru_evicts_oldest() {
        let mut c = VerdictCache::new(2);
        c.record(key(1), cookie(1, 1), 1, Verdict::Clean);
        c.record(key(2), cookie(1, 1), 1, Verdict::Clean);
        // Recording key 1 again makes key 2 the oldest.
        c.record(key(1), cookie(1, 1), 1, Verdict::Clean);
        c.record(key(3), cookie(1, 1), 1, Verdict::Clean);
        assert!(c.get(key(1)).is_some());
        assert!(c.get(key(2)).is_none());
        assert!(c.get(key(3)).is_some());
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn racy_clean_within_margin_is_true() {
        let start = UNIX_EPOCH + Duration::from_secs(1000);
        let at = |d: Duration| Cookie {
            ctime_sec: d.as_secs(),
            ctime_nsec: d.subsec_nanos(),
            size: 1,
        };
        assert!(racy_clean(&at(Duration::from_millis(999_990)), start));
        assert!(!racy_clean(&at(Duration::from_secs(999)), start));
        assert!(racy_clean(&at(Duration::from_secs(1001)), start));
    }

    #[test]
    fn skip_reasons_name_their_status_keys() {
        let all = [
            (SkipReason::Size, "size"),
            (SkipReason::Fs, "fs"),
            (SkipReason::Vanished, "vanished"),
            (SkipReason::Unresolved, "unresolved"),
            (SkipReason::Timeout, "timeout"),
            (SkipReason::WorkerCrash, "worker_crash"),
            (SkipReason::IoError, "io_error"),
            (SkipReason::QueueOverflow, "queue_overflow"),
            (SkipReason::Down, "down"),
        ];
        for (r, s) in all {
            assert_eq!(r.as_str(), s);
        }
    }
}
