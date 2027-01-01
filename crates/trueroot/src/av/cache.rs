//! The verdict cache: what the last scan of a file found, keyed by the
//! kernel's inode key and valid for one file ([`Ident`]), one change cookie
//! and one rules epoch.

use std::collections::BTreeMap;
use std::fs::Metadata;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trueroot_common::InodeKey;

use super::deny_gc::{FileHandle, handle_of};

/// What changes when a file's content may have: its change time and size.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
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

/// What tells a file from another one with its [`InodeKey`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ident {
    Handle(FileHandle),
    /// Its file system gives no handles. There the key is enough: btrfs and
    /// bcachefs, where it is not unique, give them.
    Key,
    /// Nothing: the kernel did not say.
    Unknown,
}

impl Ident {
    /// Asks the kernel for what it has in memory: no file system is waited for.
    pub fn of(file: BorrowedFd) -> Ident {
        match handle_of(file) {
            Ok(handle) => Ident::Handle(handle),
            Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => Ident::Key,
            Err(e) => {
                log::debug!("scanner: asking for a file handle: {e}");
                Ident::Unknown
            }
        }
    }

    /// What tells the file from others with its key in a
    /// [`DedupKey`](super::dedup::DedupKey). One that is not known counts as
    /// another file in each state `c`: rather a report too many than none.
    pub fn mark(&self, c: Cookie) -> u64 {
        let mut h = DefaultHasher::new();
        match self {
            Ident::Handle(handle) => handle.hash(&mut h),
            Ident::Key => {}
            Ident::Unknown => c.hash(&mut h),
        }
        h.finish()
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

/// Whether the response to a match left the file alone. Then no deny entry is
/// missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftAlone {
    No,
    /// For the path it had then. It can have others.
    ForItsPath,
    Always,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: Ident,
    pub cookie: Cookie,
    pub epoch: u64,
    pub verdict: Verdict,
    /// [`LeftAlone::No`] until there was a response. Another scan of the file as
    /// it is keeps it: hashing and responding start helpers, and where the match
    /// is the daemon's own executable, those starts must not ask for more scans.
    pub left_alone: LeftAlone,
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

    pub fn due(&self, key: InodeKey, id: &Ident, c: Cookie, epoch: u64) -> Due {
        match self.entries.get(&key) {
            Some(e) if e.id != *id => Due::Yes,
            Some(e) if e.cookie == c && e.epoch == epoch => Due::No,
            Some(e) if e.cookie == c && e.verdict == Verdict::Clean => Due::LowPriority,
            _ => Due::Yes,
        }
    }

    /// [`Self::due`] for a file that is not open. Where its key can be that of
    /// another one, it has to be opened to know.
    pub fn due_unopened(&self, key: InodeKey, c: Cookie, epoch: u64) -> Due {
        match self.entries.get(&key) {
            Some(Entry {
                id: Ident::Handle(h),
                ..
            }) if h.has_subvolume() => Due::Yes,
            Some(e) => self.due(key, &e.id, c, epoch),
            None => Due::Yes,
        }
    }

    /// Records the result of a scan; the least recently recorded entry goes
    /// when the cache is full. Nothing is kept for an [`Ident::Unknown`].
    pub fn record(&mut self, key: InodeKey, id: &Ident, c: Cookie, epoch: u64, v: Verdict) {
        if *id == Ident::Unknown {
            self.forget(key);
            return;
        }
        let tick = self.next_tick;
        self.next_tick += 1;
        let left_alone = match self.entries.get(&key) {
            Some(e) if e.id == *id && e.cookie == c => e.left_alone,
            _ => LeftAlone::No,
        };
        let entry = Entry {
            id: id.clone(),
            cookie: c,
            epoch,
            verdict: v,
            left_alone,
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

    /// Notes what the response to the recorded match was.
    pub fn responded(&mut self, key: InodeKey, id: &Ident, c: Cookie, left_alone: LeftAlone) {
        if let Some(e) = self.entries.get_mut(&key)
            && e.id == *id
            && e.cookie == c
        {
            e.left_alone = left_alone;
        }
    }

    pub fn forget(&mut self, key: InodeKey) {
        if let Some(old) = self.entries.remove(&key) {
            self.order.remove(&old.tick);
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
    use std::os::fd::AsFd;

    const ID: &Ident = &Ident::Key;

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
        assert_eq!(c.due(key(1), ID, cookie(1, 1), 1), Due::Yes);
        assert!(c.get(key(1)).is_none());
    }

    #[test]
    fn same_cookie_and_epoch_is_not_due() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), ID, cookie(1, 1), 1, Verdict::Clean);
        assert_eq!(c.due(key(1), ID, cookie(1, 1), 1), Due::No);
        c.record(key(2), ID, cookie(1, 1), 1, Verdict::Match(vec![0]));
        assert_eq!(c.due(key(2), ID, cookie(1, 1), 1), Due::No);
        assert_eq!(c.get(key(2)).unwrap().verdict, Verdict::Match(vec![0]));
    }

    #[test]
    fn changed_size_or_ctime_is_due() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), ID, cookie(1, 1), 1, Verdict::Clean);
        assert_eq!(c.due(key(1), ID, cookie(1, 2), 1), Due::Yes);
        assert_eq!(c.due(key(1), ID, cookie(2, 1), 1), Due::Yes);
        let nsec = Cookie {
            ctime_nsec: 1,
            ..cookie(1, 1)
        };
        assert_eq!(c.due(key(1), ID, nsec, 1), Due::Yes);
    }

    #[test]
    fn clean_of_older_epoch_is_low_priority() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), ID, cookie(1, 1), 1, Verdict::Clean);
        assert_eq!(c.due(key(1), ID, cookie(1, 1), 2), Due::LowPriority);
    }

    #[test]
    fn match_of_older_epoch_is_due() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), ID, cookie(1, 1), 1, Verdict::Match(vec![3]));
        assert_eq!(c.due(key(1), ID, cookie(1, 1), 2), Due::Yes);
    }

    #[test]
    fn failed_is_cached_for_that_cookie_and_epoch_only() {
        let mut c = VerdictCache::new(4);
        c.record(
            key(1),
            ID,
            cookie(1, 1),
            1,
            Verdict::Failed(SkipReason::Size),
        );
        assert_eq!(c.due(key(1), ID, cookie(1, 1), 1), Due::No);
        assert_eq!(c.due(key(1), ID, cookie(1, 2), 1), Due::Yes);
        assert_eq!(c.due(key(1), ID, cookie(1, 1), 2), Due::Yes);
    }

    fn handle(kind: i32, n: u8) -> Ident {
        Ident::Handle(FileHandle::of_kind(kind, &[n]))
    }

    #[test]
    fn a_verdict_is_for_one_file() {
        for v in [Verdict::Clean, Verdict::Match(vec![0])] {
            let mut c = VerdictCache::new(4);
            c.record(key(1), &handle(1, 1), cookie(1, 1), 1, v);
            assert_eq!(c.due(key(1), &handle(1, 1), cookie(1, 1), 1), Due::No);
            for other in [&handle(1, 2), &handle(2, 1), ID, &Ident::Unknown] {
                for epoch in [1, 2] {
                    let due = c.due(key(1), other, cookie(1, 1), epoch);
                    assert_eq!(due, Due::Yes, "{other:?}, epoch {epoch}");
                }
            }
        }
    }

    #[test]
    fn no_verdict_is_kept_for_a_file_that_is_not_known() {
        let mut c = VerdictCache::new(4);
        c.record(key(1), ID, cookie(1, 1), 1, Verdict::Clean);
        c.record(key(1), &Ident::Unknown, cookie(1, 1), 1, Verdict::Clean);
        assert!(c.is_empty());
        let due = c.due(key(1), &Ident::Unknown, cookie(1, 1), 1);
        assert_eq!(due, Due::Yes);
    }

    /// Where the key is not unique, only the open file says which one it is.
    #[test]
    fn a_file_that_is_not_open_is_due_if_its_key_is_not_enough() {
        let (btrfs, bcachefs, ext4) = (0x4d, 0xb1, 1);
        for (kind, due) in [(btrfs, Due::Yes), (bcachefs, Due::Yes), (ext4, Due::No)] {
            let mut c = VerdictCache::new(4);
            c.record(key(1), &handle(kind, 1), cookie(1, 1), 1, Verdict::Clean);
            let unopened = c.due_unopened(key(1), cookie(1, 1), 1);
            assert_eq!(unopened, due, "{kind:#x}");
        }
        let mut c = VerdictCache::new(4);
        c.record(key(1), ID, cookie(1, 1), 1, Verdict::Clean);
        assert_eq!(c.due_unopened(key(1), cookie(1, 1), 1), Due::No);
    }

    #[test]
    fn what_was_left_alone_stays_so_while_it_is_the_same() {
        let of = |c: &VerdictCache| c.get(key(1)).unwrap().left_alone;
        let found = || Verdict::Match(vec![0]);
        let mut c = VerdictCache::new(4);
        c.record(key(1), &handle(1, 1), cookie(1, 1), 1, found());
        assert_eq!(of(&c), LeftAlone::No);
        // The response was to another file, or to another state of it.
        c.responded(key(1), &handle(1, 2), cookie(1, 1), LeftAlone::Always);
        c.responded(key(1), &handle(1, 1), cookie(2, 1), LeftAlone::Always);
        assert_eq!(of(&c), LeftAlone::No);
        c.responded(key(1), &handle(1, 1), cookie(1, 1), LeftAlone::Always);
        c.record(key(1), &handle(1, 1), cookie(1, 1), 2, found());
        assert_eq!(of(&c), LeftAlone::Always, "scanned again");
        c.record(key(1), &handle(1, 1), cookie(2, 1), 2, found());
        assert_eq!(of(&c), LeftAlone::No, "changed");
        c.responded(key(1), &handle(1, 1), cookie(2, 1), LeftAlone::Always);
        c.record(key(1), &handle(1, 2), cookie(2, 1), 2, found());
        assert_eq!(of(&c), LeftAlone::No, "another file");
    }

    #[test]
    fn an_open_file_is_told_from_another_one() {
        let [a, b] = [0, 1].map(|_| tempfile::tempfile().unwrap());
        let [one, again, other] = [&a, &a, &b].map(|f| Ident::of(f.as_fd()));
        assert_ne!(one, Ident::Unknown);
        assert_eq!(one, again);
        // Without handles, the key tells them apart.
        assert!(one != other || one == Ident::Key, "{one:?}");
    }

    #[test]
    fn lru_evicts_oldest() {
        let mut c = VerdictCache::new(2);
        c.record(key(1), ID, cookie(1, 1), 1, Verdict::Clean);
        c.record(key(2), ID, cookie(1, 1), 1, Verdict::Clean);
        // Recording key 1 again makes key 2 the oldest.
        c.record(key(1), ID, cookie(1, 1), 1, Verdict::Clean);
        c.record(key(3), ID, cookie(1, 1), 1, Verdict::Clean);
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
