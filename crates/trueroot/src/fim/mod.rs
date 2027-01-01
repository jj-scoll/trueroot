//! File integrity (W3): a ledger of changes to a small watch set.
//!
//! One worker owns everything here, in a process of its own ([`apart`]). It
//! scans the watch set against the baseline at start and on an interval, takes
//! file-change records from the pipeline's decoder when the kernel reports
//! them, lets each changed inode settle, reads it, judges it and writes one
//! baseline record and at most one event per change. It never answers the
//! kernel: nothing here denies or delays a write.
//!
//! The pipeline talks to it through [`FimHandle::try_send`], which never
//! blocks: a full queue is counted as a loss and everything is scanned
//! again.

pub mod apart;
pub mod baseline;
pub mod hasher;
pub mod journal;
pub mod judge;
pub mod maps;
pub mod scan;
pub mod settle;
pub mod truth;
pub mod watch;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use trueroot_common::{FimWatch, InodeKey, RawFileChange, attr_bit, fim_flag, fim_op};
use trueroot_events::{
    EntityId, Event, EventId, File, FileHash, Fim, FimAdopted, FimHead, FimMode, FimOp, FimState,
    FimStrength, FimTruthSource, FimVerdict, Rule, Tag,
};

use crate::clock::Clock;
use crate::config::Config;
use crate::fim::baseline::{Baseline, ChainError, Record, RecordKind};
use crate::fim::hasher::HashOutcome;
use crate::fim::journal::{
    DirtySet, Journal, Journalled, Request, RequestAction, RequestResult, Who,
};
use crate::fim::judge::{TruthAnswer, Writer};
use crate::fim::maps::FimMaps;
use crate::fim::scan::{Observed, PathIndex, ScanResult, Within};
use crate::fim::settle::{Pending, Settler};
use crate::fim::truth::TruthSource;
use crate::fim::watch::{Content, Judge, WatchFile};
use crate::token_bucket::TokenBucket;
use crate::{helper, secure};

/// Bound of the queue between the pipeline's decoder and the worker.
pub const FIM_QUEUE: usize = 16_384;
/// Inodes that may wait to settle at once.
const SETTLE_CAP: usize = 65_536;
/// Baseline records kept in memory while the state directory cannot be
/// written.
const UNWRITTEN_CAP: usize = 4_096;

/// The least names of one pending inode at which those it lost are dropped.
const NAMES_MIN: usize = 64;
/// How many of the largest files that are read while busy a second's worth
/// of hashing covers: larger ones are read when they are quiet.
const BUSY_READS_PER_S: u64 = 8;
/// How long busy files are judged in one go, and how many times as long as
/// that took it is until the next go.
const BUSY_SLICE: Duration = Duration::from_millis(100);
const BUSY_SHARE: u32 = 5;

/// Entries of a new directory taken one by one; more and it is scanned.
const NEW_DIR_CAP: usize = 1_024;
/// How long the worker waits for a message before it looks at the clock.
const POLL: Duration = Duration::from_millis(200);
/// How long a record waits for its operation to be done (see [`Unmade`]).
/// Past it the operation has failed, was undone or still runs: a later scan
/// tells ([`LATE_SCAN`]).
const UNMADE_WAIT: Duration = Duration::from_secs(1);
/// Records that may wait at once; for more, what is not done yet is left to
/// a scan.
const UNMADE_CAP: usize = 256;
/// How long after a wait that ended undecided the scan that looks for the
/// operation runs: long enough for a slow one to be done. However many are
/// left, no more than two such scans run in this time.
const LATE_SCAN: Duration = Duration::from_secs(60);
/// The most objects of unresolved records that are looked for by themselves;
/// with more, everything is scanned.
const UNRESOLVED_CAP: usize = 4096;
/// `iattr.ia_valid`: the change also drops the file's capabilities. The
/// kernel sets it only for a file that has some.
const ATTR_KILL_PRIV: u32 = 1 << 14;
/// The key of an object the record does not name: a create's has no inode.
const NO_INODE: InodeKey = InodeKey { dev: 0, ino: 0 };
/// The least time between two scans the dirty set asks for, and between
/// two attempts to write what could not be written.
const RETRY: Duration = Duration::from_secs(5);
/// The baseline record that holds the digest of the watch set the baseline
/// was last reconciled against. Not an absolute path, so no file has it.
const WATCH_DIGEST: &[u8] = b"trueroot:watch-set";
/// `lineage.fim.set` of an adoption summary: it covers every set.
const ALL_SETS: &str = "*";
/// The alert file's name under `run_dir/fim`.
pub const ALERT: &str = "alert";
/// What `trueroot fim apply` leaves for the daemon under `fim_dir()`.
pub const PENDING: &str = "pending.toml";

/// Why a change was not seen as it happened. Each one ends in a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LossReason {
    /// The kernel's ring buffer was full.
    RingDrop,
    /// The worker's queue was full.
    ChannelFull,
    /// A record with an operation this build does not know.
    Undecodable,
    /// Neither the object nor its directory is in the path index, or what a
    /// create made was gone again.
    Unresolved,
    /// More inodes were waiting to settle than fit.
    HasherOverflow,
    /// The file kept changing while it was read.
    ChangedWhileHashing,
    /// Something was mounted over a watched path.
    MountOver,
    /// The kernel's watch maps were full.
    WatchOverflow,
    /// A rename was not done when its record's wait ended, or could not
    /// wait: it failed, was undone, or is done later.
    RenameUnfinished,
    /// The same for any other operation.
    Unfinished,
}

impl LossReason {
    pub const ALL: [LossReason; 10] = [
        Self::RingDrop,
        Self::ChannelFull,
        Self::Undecodable,
        Self::Unresolved,
        Self::HasherOverflow,
        Self::ChangedWhileHashing,
        Self::MountOver,
        Self::WatchOverflow,
        Self::RenameUnfinished,
        Self::Unfinished,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RingDrop => "ring_drop",
            Self::ChannelFull => "channel_full",
            Self::Undecodable => "undecodable",
            Self::Unresolved => "unresolved",
            Self::HasherOverflow => "hasher_overflow",
            Self::ChangedWhileHashing => "changed_while_hashing",
            Self::MountOver => "mount_over",
            Self::WatchOverflow => "watch_overflow",
            Self::RenameUnfinished => "rename_unfinished",
            Self::Unfinished => "unfinished",
        }
    }
}

/// How changes reach the worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Capture {
    /// No kernel hooks: changes are found by scanning.
    ScanOnly,
    Hooks,
}

impl Capture {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScanOnly => "scan_only",
            Self::Hooks => "hooks",
        }
    }
}

pub enum FimMsg {
    /// One kernel record; `writer` is the process in its header, `None`
    /// when the header names none.
    Change {
        raw: Box<RawFileChange>,
        writer: Option<Box<Who>>,
    },
    /// A process tagged as a package manager exited.
    Exit(EntityId),
    Lost(LossReason),
    /// SIGHUP: look for requests from `trueroot fim`.
    Request,
    Shutdown,
}

/// `status.json` `fim`: the worker's state and counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FimStatus {
    /// `"reconciling"`, `"dirty"`, `"covered"` or `"scan_only"`.
    pub state: String,
    /// `"hooks"` or `"scan_only"`.
    pub capture: String,
    /// The kernel function the close observer is attached to; `None` when
    /// none of the candidates attached.
    pub close_observer: Option<String>,
    pub mode: FimMode,
    /// Watched objects that are not directories, and directories.
    pub watched_files: u64,
    pub watched_dirs: u64,
    pub dirty_roots: u64,
    /// Changes not seen as they happened, by [`LossReason`].
    pub lost: BTreeMap<String, u64>,
    /// Inodes waiting to settle.
    pub hash_backlog: u64,
    pub oldest_settle_ms: u64,
    /// Inodes judged with a write open still outstanding.
    pub expired_opens: u64,
    pub hasher_bytes_per_s: u64,
    /// The worker thread runs at idle CPU and I/O priority.
    pub hasher_idle: bool,
    pub skipped_by_size: u64,
    pub unreadable: u64,
    pub too_deep: u64,
    /// Records for an entry of a directory watched for some of its
    /// entries only that named none of them: dropped.
    pub entries_discarded: u64,
    /// Observations that matched the baseline: nothing was recorded.
    pub noop: u64,
    /// Observations an open finding already reports.
    pub repeats: u64,
    pub weak_accepts: u64,
    pub findings_open: u64,
    pub events: u64,
    pub scans: u64,
    /// The watch set names more than the kernel's maps hold.
    pub watch_overflow: u64,
    /// The active watch file is invalid; the default set is used.
    pub watch_error: Option<String>,
    pub truth_errors: u64,
    pub truth_sources: Vec<FimTruthSource>,
    /// Failed writes under `fim_dir()`.
    pub state_write_errors: u64,
    /// Baseline records waiting in memory for the state directory.
    pub unwritten: u64,
    /// Paths the broken baseline does not know, held until it is rebuilt.
    pub held: u64,
    pub baseline_ok: bool,
    pub baseline_head: Option<FimHead>,
    /// The `fim.baseline_broken` finding a rebuild must name.
    pub broken_finding: Option<String>,
    pub last_reconcile: Option<Timestamp>,
    pub last_request: Option<RequestResult>,
}

impl FimStatus {
    pub fn lost_events(&self) -> u64 {
        self.lost.values().sum()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the worker shares with the threads that feed and read it.
#[derive(Default)]
pub struct FimShared {
    lost: [AtomicU64; LossReason::ALL.len()],
    /// A loss the worker has not turned into a scan yet.
    dirty_all: AtomicBool,
    stop: AtomicBool,
    status: Mutex<FimStatus>,
    /// What workers in a process of their own have counted.
    worker_lost: Mutex<BTreeMap<String, u64>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl FimShared {
    /// Counts one loss: everything is scanned again.
    fn lose(&self, why: LossReason) {
        self.dirty_all.store(true, Ordering::Relaxed);
        self.count(why);
    }

    /// Counts one loss; the caller sees to the scan. Whether it was logged.
    fn count(&self, why: LossReason) -> bool {
        let n = self.lost[why as usize].fetch_add(1, Ordering::Relaxed) + 1;
        // The first and then every 1024th, not every one.
        let logged = n % 1024 == 1;
        if logged {
            let what = match why {
                LossReason::RenameUnfinished => {
                    "a rename failed or is not done yet; a scan follows in a minute"
                }
                LossReason::Unfinished => {
                    "an operation failed or is not done yet; a scan follows in a minute"
                }
                _ => "a change was not seen as it happened; scanning",
            };
            log::warn!("fim: {what} ({}, {n} so far)", why.as_str());
        }
        logged
    }

    fn lost(&self) -> BTreeMap<String, u64> {
        LossReason::ALL
            .iter()
            .map(|r| (*r, self.lost[*r as usize].load(Ordering::Relaxed)))
            .filter(|(_, n)| *n > 0)
            .map(|(r, n)| (r.as_str().to_owned(), n))
            .collect()
    }
}

/// The pipeline's and the daemon's end of the worker.
#[derive(Clone)]
pub struct FimHandle {
    tx: SyncSender<FimMsg>,
    shared: Arc<FimShared>,
}

impl FimHandle {
    /// Never blocks. A full queue is a loss: counted, and everything is
    /// scanned again.
    pub fn try_send(&self, m: FimMsg) {
        match self.tx.try_send(m) {
            Ok(()) | Err(TrySendError::Disconnected(_)) => {}
            Err(TrySendError::Full(_)) => self.shared.lose(LossReason::ChannelFull),
        }
    }

    pub fn snapshot(&self) -> FimStatus {
        let mut s = lock(&self.shared.status).clone();
        s.lost = self.shared.lost();
        for (why, n) in lock(&self.shared.worker_lost).iter() {
            *s.lost.entry(why.clone()).or_default() += n;
        }
        s
    }

    /// Stops the worker and waits for it, no longer than
    /// [`apart::STOP_WAIT`] and a kill. It holds a pipeline sender, so this
    /// comes before the pipeline's own shutdown.
    pub fn shutdown(&self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        let _ = self.tx.try_send(FimMsg::Shutdown);
        if let Some(t) = lock(&self.shared.thread).take()
            && t.join().is_err()
        {
            log::error!("file-integrity worker thread panicked");
        }
    }
}

/// A queue of `queue` messages and the handle that feeds it. The handle
/// goes to the pipeline first; [`spawn`] then starts the worker on the
/// receiver with the pipeline's event sender.
pub fn channel(queue: usize) -> (FimHandle, Receiver<FimMsg>) {
    let (tx, rx) = sync_channel(queue.max(1));
    (
        FimHandle {
            tx,
            shared: Arc::new(FimShared::default()),
        },
        rx,
    )
}

/// Where the worker looks. Everything but `capture` exists for tests.
#[derive(Clone, Serialize, Deserialize)]
pub struct Options {
    pub capture: Capture,
    /// The root the truth sources read below.
    #[serde(with = "trueroot_policy::wire::path")]
    pub root: PathBuf,
    /// Add the daemon's own two trust-channel sets to the watch set.
    pub built_ins: bool,
    /// What `~/` stands for; `None` for the homes of this host.
    pub homes: Option<Vec<PathBuf>>,
    /// The function the loader attached the close observer to
    /// (`Loaded::close_observer`), for `status.json`.
    pub close_observer: Option<String>,
}

impl Options {
    pub fn host(capture: Capture, close_observer: Option<String>) -> Self {
        Self {
            capture,
            root: PathBuf::from("/"),
            built_ins: true,
            homes: None,
            close_observer,
        }
    }
}

/// What the worker keeps for an inode waiting to settle, beside the
/// settler's own entry: enough to journal it and to write its event.
#[derive(Clone, Default)]
struct Side {
    ops: Vec<u8>,
    paths: BTreeSet<PathBuf>,
    who: Option<Who>,
    /// The first task with an identity that opened it for writing: the
    /// settler's `opener`, with what the event shows of it.
    opener: Option<Who>,
    writer: Option<Writer>,
    txn: Option<EntityId>,
    /// A writer that was not a package manager alone has been seen.
    mixed: bool,
}

impl Side {
    fn journalled(&self, key: InodeKey) -> Journalled {
        Journalled {
            pending: Pending {
                key,
                ops: self.ops.clone(),
                writer: self.writer.clone(),
                txn: self.txn.clone(),
                opener: self.opener.as_ref().map(|(p, _, _)| p.entity_id.clone()),
            },
            paths: self.paths.clone(),
            // With an opener, the opener is who the event names.
            who: self.opener.clone().or_else(|| self.who.clone()),
        }
    }
}

/// The event of one judged change, less the baseline sequence number.
struct Emit {
    ts: Timestamp,
    id: EventId,
    who: Option<Who>,
    file: File,
    fim: Fim,
    rule: Option<Rule>,
    reason: String,
}

/// One baseline record and, unless it is a quiet one, its event.
struct Judged {
    record: Record,
    emit: Option<Emit>,
}

#[derive(Default)]
struct Counters {
    watched_files: u64,
    watched_dirs: u64,
    skipped_by_size: u64,
    unreadable: u64,
    too_deep: u64,
    entries_discarded: u64,
    noop: u64,
    repeats: u64,
    weak_accepts: u64,
    events: u64,
    scans: u64,
    watch_overflow: u64,
    truth_errors: u64,
    state_write_errors: u64,
    held: u64,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn c_bytes(buf: &[u8]) -> &[u8] {
    &buf[..buf.iter().position(|b| *b == 0).unwrap_or(buf.len())]
}

/// A package manager's transaction is the process that brought the tag. When
/// the exec that did has no record, the tag has no origin: then the process is
/// a transaction of its own, and what it writes still waits for its exit.
fn writer_of((p, _, l): &Who) -> Writer {
    let tags = l.tags.clone().unwrap_or_default();
    let origin = l.tag_origin.iter().find(|o| o.tag == Tag::PkgManager);
    let txn = match origin {
        Some(o) => Some(&o.entity),
        None => tags.contains(&Tag::PkgManager).then_some(&p.entity_id),
    };
    Writer {
        txn: txn.cloned(),
        tags,
        entity: Some(p.entity_id.clone()),
    }
}

/// The operation an event names when several were seen on one inode.
fn headline(ops: &[u8]) -> FimOp {
    const ORDER: [u8; 13] = [
        fim_op::RENAME,
        fim_op::CREATE,
        fim_op::MKDIR,
        fim_op::SYMLINK,
        fim_op::LINK,
        fim_op::UNLINK,
        fim_op::RMDIR,
        fim_op::CLOSE_WRITE,
        fim_op::TRUNCATE,
        fim_op::OPEN_WRITE,
        fim_op::SETATTR,
        fim_op::SETXATTR,
        fim_op::REMOVEXATTR,
    ];
    ORDER
        .iter()
        .find(|op| ops.contains(op))
        .and_then(|op| FimOp::from_raw(*op))
        .unwrap_or(FimOp::Reconcile)
}

/// `state` as an event shows it: without the hash for a `redact` set.
fn shown(state: Option<&FimState>, redact: bool) -> Option<FimState> {
    state.map(|s| FimState {
        sha256: s.sha256.clone().filter(|_| !redact),
        ..s.clone()
    })
}

fn file_of(path: &Path, key: Option<InodeKey>, state: Option<&FimState>, redact: bool) -> File {
    let s = shown(state, redact).unwrap_or_default();
    File {
        path: path.to_string_lossy().into_owned(),
        inode: key.map(|k| k.ino.to_string()),
        device: key.map(|k| k.dev.to_string()),
        hash: s.sha256.map(|sha256| FileHash { sha256 }),
        mode: s.mode,
        uid: s.uid,
        gid: s.gid,
        size: s.size,
        r#type: s.r#type,
        target_path: s.target_path,
        ..File::default()
    }
}

fn rule(id: &str) -> Rule {
    Rule {
        id: id.to_owned(),
        name: id.to_owned(),
        ruleset: None,
        license: None,
        author: None,
    }
}

/// The active watch set, the digest of its text and why the active file
/// was not used. An invalid or unreadable active file means the default
/// set: the paths that matter most stay watched.
fn load_watch(cfg: &Config, built_ins: bool) -> (WatchFile, String, Option<String>) {
    const DEFAULT: &str = include_str!("../../assets/fim.toml");
    let path = cfg.fim_dir().join(watch::ACTIVE);
    let (w, text, err) = match fs::read_to_string(&path) {
        Ok(text) => match watch::parse(&text) {
            Ok(w) => (w, text, None),
            Err(e) => (
                watch::default_watch(),
                DEFAULT.to_owned(),
                Some(format!("{}: {e}", path.display())),
            ),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            (watch::default_watch(), DEFAULT.to_owned(), None)
        }
        Err(e) => (
            watch::default_watch(),
            DEFAULT.to_owned(),
            Some(format!("reading {}: {e}", path.display())),
        ),
    };
    let w = if built_ins {
        watch::with_built_ins(w, cfg)
    } else {
        w
    };
    (w, hex(&Sha256::digest(text.as_bytes())), err)
}

/// A record read before its operation was done. The LSM hooks run before
/// the filesystem does what they report, so the worker can read the record
/// first (seen with XFS on alma9). Read then, the file is as it was, and
/// nothing would look again; a directory just made has no key yet and would
/// never be indexed. The record is taken again before the next record or
/// tick once the operation is done.
struct Unmade {
    raw: Box<RawFileChange>,
    who: Option<Who>,
    /// The name the operation takes away or changes. For a rename only the
    /// name the record gives, when its directory is indexed, and not the name
    /// the index has for the object: that can be another one, and gone.
    from: Option<PathBuf>,
    /// The name the operation makes; `None` for a rename to a place that is
    /// not watched.
    to: Option<PathBuf>,
    since: Instant,
    /// The package transaction it belongs to, once that has exited.
    exited: Option<EntityId>,
}

impl Unmade {
    fn ahead(&self) -> bool {
        ahead(&self.raw, self.from.as_deref(), self.to.as_deref())
    }

    /// Whether `later` could only be recorded once this operation was over,
    /// done or not. The kernel holds the directory's lock from the hook to
    /// the end of an operation on a name, and the inode's for one on its
    /// attributes. Not so for a rename: an exchange is two records, both
    /// before the one operation.
    fn over_by(&self, later: &RawFileChange) -> bool {
        match self.raw.op {
            fim_op::RENAME => false,
            fim_op::SETATTR => {
                later.object == self.raw.object
                    && matches!(
                        later.op,
                        fim_op::SETATTR
                            | fim_op::TRUNCATE
                            | fim_op::SETXATTR
                            | fim_op::REMOVEXATTR
                            | fim_op::UNLINK
                            | fim_op::RMDIR
                    )
            }
            _ => {
                let name = changed_names(&self.raw)[0];
                name.is_some() && changed_names(later).contains(&name)
            }
        }
    }
}

/// Which look at a record this is ([`Worker::apply`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// The first: it may wait.
    First,
    /// Its operation looks done, or its wait has ended.
    Last,
    /// A later record says its operation is over ([`Unmade::over_by`]).
    Over,
}

/// How [`Worker::settle_one`] read an inode.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Read {
    Whole,
    /// It changed meanwhile: not judged yet.
    Changed,
    /// Judged without its content. Whether that reported something.
    Judged(bool),
}

/// `keys` with the first of each owner's files first, then the second of
/// each, beginning with the owner after `last`, whose file was judged last:
/// nobody's many files make another's wait for all of them, also when there
/// is time for only one.
fn in_turn(
    keys: Vec<InodeKey>,
    owner: impl Fn(InodeKey) -> Option<u32>,
    last: Option<u32>,
) -> Vec<InodeKey> {
    let mut seen: BTreeMap<Option<u32>, usize> = BTreeMap::new();
    let mut turns = Vec::with_capacity(keys.len());
    for key in keys {
        let owner = owner(key);
        let n = seen.entry(owner).or_default();
        turns.push(((*n, owner <= last, owner), key));
        *n += 1;
    }
    turns.sort_by_key(|(turn, _)| *turn);
    turns.into_iter().map(|(_, k)| k).collect()
}

/// The names (directory and leaf) an operation makes or takes away.
fn changed_names(r: &RawFileChange) -> [Option<(InodeKey, &[u8])>; 2] {
    let known = |dir: InodeKey| dir != NO_INODE;
    let old = known(r.parent).then(|| (r.parent, c_bytes(&r.name)));
    let new = known(r.new_parent).then(|| (r.new_parent, c_bytes(&r.new_name)));
    match r.op {
        fim_op::CREATE | fim_op::MKDIR | fim_op::SYMLINK | fim_op::UNLINK | fim_op::RMDIR => {
            [old, None]
        }
        fim_op::LINK => [new, None],
        fim_op::RENAME => [old, new],
        _ => [None, None],
    }
}

/// Whether the operation of `r` is still to be done, as far as `from` and
/// `to` (see [`Unmade`]) show. An operation whose result the record does not
/// tell (an extended attribute) is never ahead: the settler waits for it.
fn ahead(r: &RawFileChange, from: Option<&Path>, to: Option<&Path>) -> bool {
    let object = || from.filter(|p| hasher::lstat_key(p).is_ok_and(|k| k == r.object));
    match r.op {
        fim_op::RENAME => rename_ahead(r.object, from, to),
        // The kernel refuses these before the hook when the name is taken.
        fim_op::CREATE | fim_op::MKDIR | fim_op::SYMLINK | fim_op::LINK => to.is_some_and(|p| {
            fs::symlink_metadata(p).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        }),
        fim_op::UNLINK | fim_op::RMDIR => object().is_some(),
        fim_op::SETATTR => object()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .is_some_and(|m| {
                let asked = |bit: u32| r.attr_mask & bit != 0;
                (asked(attr_bit::MODE) && (r.mode ^ m.mode()) & 0o7777 != 0)
                    || (asked(attr_bit::UID) && r.uid != m.uid())
                    || (asked(attr_bit::GID) && r.gid != m.gid())
            }),
        _ => false,
    }
}

/// Whether the rename of `object` is still to be done: the new name is not
/// the object, and the old one still is (or is not known). When neither is,
/// something later moved the object on.
fn rename_ahead(object: InodeKey, from: Option<&Path>, to: Option<&Path>) -> bool {
    let is_object = |p: &Path| hasher::lstat_key(p).is_ok_and(|k| k == object);
    (from.is_some() || to.is_some()) && !to.is_some_and(is_object) && from.is_none_or(is_object)
}

pub struct Worker {
    cfg: Config,
    opts: Options,
    homes: Vec<PathBuf>,
    clock: Arc<dyn Clock>,
    events: SyncSender<Event>,
    shared: Arc<FimShared>,
    watch: WatchFile,
    /// Digest of the watch set's text.
    digest: String,
    watch_error: Option<String>,
    baseline: Baseline,
    broken_finding: Option<String>,
    /// The next scan adopts what the rebuilt baseline does not know.
    adopt_after_rebuild: bool,
    index: PathIndex,
    /// Records waiting for their operation to be done, oldest first.
    unmade: Vec<Unmade>,
    /// When the scan for operations left undecided is due, and when the last
    /// of them was left ([`Worker::leave_to_late_scan`]).
    late: Option<(Instant, Instant)>,
    /// Operations left undecided that make a name, and that no package
    /// transaction answers for: the object ([`NO_INODE`] when the record
    /// has none), the name it may yet take, and when it was left. What is
    /// held for a transaction does not vouch for an object that came this
    /// way.
    undecided: BTreeMap<(InodeKey, PathBuf), Instant>,
    /// When a loss was last noticed, until a scan.
    lost_at: Option<Instant>,
    /// The watched directories below which records were that named nothing
    /// known, with the key each had and when the last one came, until a scan
    /// has covered them ([`Worker::lose_unresolved`]).
    unresolved: BTreeMap<PathBuf, (InodeKey, Instant)>,
    /// The objects of those records. One can have a name elsewhere.
    unresolved_objects: BTreeSet<InodeKey>,
    /// The time since boot when the last scan of only those was over.
    scanned_within: Option<u64>,
    /// The time since boot when a directory was last moved.
    dir_moved: Option<u64>,
    /// A scan of one set saw [`Worker::root_gone`]: the next is of everything.
    root_was_gone: bool,
    settler: Settler,
    side: BTreeMap<InodeKey, Side>,
    journal: Journal,
    dirty: DirtySet,
    /// Paths that changed while they were read: scanned again.
    unstable: BTreeSet<PathBuf>,
    /// Those a scan leaves to the settler at the next tick.
    doubted: Vec<(InodeKey, PathBuf)>,
    /// Busy files were read: no more of them before this.
    busy_after: Instant,
    /// Whose busy file was judged last: the next owner's turn comes first.
    turn: Option<u32>,
    sources: Vec<Box<dyn TruthSource>>,
    /// The truth databases' sizes and times when they were last read.
    truth_stamp: Vec<Option<(u64, i128)>>,
    bucket: TokenBucket,
    /// Records the state directory would not take; written first by the
    /// next batch.
    unwritten: Vec<Record>,
    frozen: bool,
    started: bool,
    hasher_idle: bool,
    next_rescan: Instant,
    next_retry: Instant,
    last_reconcile: Option<Timestamp>,
    last_request: Option<RequestResult>,
    /// The kernel's watch maps; `None` when nothing was loaded (or in
    /// tests that do not ask for them).
    maps: Option<FimMaps>,
    c: Counters,
}

impl Worker {
    /// Loads the watch set, opens the baseline (a broken chain emits one
    /// `fim.baseline_broken` finding), marks everything dirty and replays
    /// the journal. Nothing is scanned until [`Worker::start`].
    pub fn new(
        cfg: &Config,
        events: SyncSender<Event>,
        clock: Arc<dyn Clock>,
        shared: Arc<FimShared>,
        opts: Options,
        now: Instant,
    ) -> Self {
        let dir = cfg.fim_dir();
        let (baseline, opened) = Baseline::open(&dir);
        let (watch, digest, watch_error) = load_watch(cfg, opts.built_ins);
        if let Some(e) = &watch_error {
            log::error!("fim: the active watch set is not used: {e}");
        }
        let settle = Duration::from_millis(cfg.fim_settle_ms);
        let rate = cfg.fim_hash_bytes_per_s.max(1);
        let mut w = Self {
            cfg: cfg.clone(),
            sources: truth::sources(&opts.root),
            homes: opts.homes.clone().unwrap_or_else(watch::system_homes),
            opts,
            clock,
            events,
            shared,
            watch,
            digest,
            watch_error,
            baseline,
            broken_finding: None,
            adopt_after_rebuild: false,
            index: PathIndex::default(),
            unmade: Vec::new(),
            late: None,
            undecided: BTreeMap::new(),
            lost_at: None,
            unresolved: BTreeMap::new(),
            unresolved_objects: BTreeSet::new(),
            scanned_within: None,
            dir_moved: None,
            root_was_gone: false,
            settler: Settler::new(settle, Duration::from_secs(cfg.fim_txn_max_s), SETTLE_CAP),
            side: BTreeMap::new(),
            journal: Journal::new(&dir),
            // Whatever the last run left: this start scans everything.
            dirty: DirtySet {
                all: true,
                roots: DirtySet::load(&dir).roots,
            },
            unstable: BTreeSet::new(),
            doubted: Vec::new(),
            busy_after: now,
            turn: None,
            truth_stamp: Vec::new(),
            bucket: TokenBucket::new(rate, rate, now),
            unwritten: Vec::new(),
            frozen: false,
            started: false,
            hasher_idle: false,
            next_rescan: now,
            next_retry: now,
            last_reconcile: None,
            last_request: None,
            maps: None,
            c: Counters::default(),
        };
        w.truth_stamp = w.stamp_truth();
        match opened {
            Ok(()) => {}
            Err(e @ ChainError::Io(_)) => {
                w.c.state_write_errors += 1;
                log::error!("fim: {e}; the baseline is not written until it can be opened");
            }
            Err(e) => w.report_break(&e),
        }
        for j in Journal::replay(&dir) {
            let key = j.pending.key;
            // The transaction's process cannot be watched for any more:
            // what was held for it goes when it has settled.
            let txn = j.pending.txn.clone();
            w.settler.restore(j.pending.clone(), now);
            if let Some(t) = &txn {
                w.settler.exit(t, now);
            }
            w.side.insert(
                key,
                Side {
                    ops: j.pending.ops,
                    paths: j.paths,
                    opener: j.pending.opener.as_ref().and(j.who.clone()),
                    who: j.who,
                    mixed: txn.is_none(),
                    writer: j.pending.writer,
                    txn,
                },
            );
        }
        w.publish(now);
        w
    }

    /// Judges what the journal held, then the first scan: it adopts on a
    /// first run and reports what changed while the daemon was not running.
    pub fn start(&mut self, now: Instant) {
        // What the last run saw and did not judge has long settled. Judged
        // before the scan, it keeps its writer; the scan would report it
        // as changed while nobody watched.
        self.settle(now + Duration::from_millis(self.cfg.fim_settle_ms));
        self.enable_capture();
        self.rescan(now, None);
        self.started = true;
        self.publish(now);
    }

    /// Hands the worker the kernel's watch maps; [`Worker::start`] fills
    /// them and turns the hooks' records on.
    pub fn set_maps(&mut self, maps: FimMaps) {
        self.maps = Some(maps);
    }

    /// Writes the watch set's directories and singly-watched files into
    /// the kernel maps, then sets `CONFIG[FIM_ENABLED]`. When they do not
    /// fit, the switch stays off: the set is watched by scanning only.
    fn enable_capture(&mut self) {
        let Some(maps) = &mut self.maps else {
            return;
        };
        let expanded =
            match watch::expand_in(&self.watch, &self.homes, watch::CAP_FILES, watch::CAP_DIRS) {
                Ok(e) => e,
                Err(e) => {
                    log::error!("fim: {e}; the kernel hooks stay off");
                    return;
                }
            };
        let stats = maps.sync_roots(&expanded);
        if stats.overflow > 0 {
            log::error!(
                "fim: {} watched roots do not fit the kernel's watch maps; \
                 the kernel hooks stay off",
                stats.overflow
            );
            self.c.watch_overflow += stats.overflow;
            self.shared.lose(LossReason::WatchOverflow);
            return;
        }
        if let Err(e) = maps.set_enabled(true) {
            log::error!("fim: turning the kernel hooks on: {e}");
        }
    }

    /// Brings the kernel maps to what the scan found.
    fn sync_maps(&mut self, expanded: &watch::Expanded) {
        let Some(maps) = &mut self.maps else {
            return;
        };
        let stats = maps.sync(expanded, &self.index);
        if stats.overflow > 0 {
            log::warn!(
                "fim: {} watched objects do not fit the kernel's watch maps",
                stats.overflow
            );
            self.c.watch_overflow += stats.overflow;
            self.shared.lose(LossReason::WatchOverflow);
        }
    }

    /// Adds an object a record found to `FIM_INODE`.
    fn watch_inode(&mut self, key: InodeKey, path: &Path) {
        let (Some(maps), Some(set)) = (&mut self.maps, self.watch.set_for(path, &self.homes))
        else {
            return;
        };
        let w = FimWatch {
            set_id: u32::try_from(set).unwrap_or(u32::MAX),
            flags: 0,
        };
        if maps.add_inode(key, w).is_err() {
            self.c.watch_overflow += 1;
            self.shared.lose(LossReason::WatchOverflow);
        }
    }

    /// Takes a gone or replaced object out of `FIM_INODE`.
    fn unwatch_inode(&mut self, key: InodeKey) {
        if let Some(maps) = &mut self.maps {
            maps.remove_inode(key);
        }
    }

    fn now(&self) -> Timestamp {
        self.clock.now_utc()
    }

    fn report_break(&mut self, e: &ChainError) {
        log::error!("fim: {e}; nothing is adopted until the baseline is rebuilt");
        let ts = self.now();
        let id = EventId::new_at(ts);
        self.broken_finding = Some(id.to_string());
        let dir = self.cfg.fim_dir();
        let emit = Emit {
            ts,
            id,
            who: None,
            file: file_of(&dir, None, None, false),
            fim: self.fim(FimOp::Reconcile, watch::STATE_SET, FimVerdict::Finding),
            rule: Some(rule("fim.baseline_broken")),
            reason: e.to_string(),
        };
        self.emit(vec![emit]);
    }

    fn fim(&self, op: FimOp, set: &str, verdict: FimVerdict) -> Fim {
        Fim {
            op,
            set: set.to_owned(),
            verdict,
            mode: self.cfg.fim_mode,
            previous: None,
            truth: None,
            txn: None,
            baseline_seq: None,
            redacted: false,
            skipped_by_size: false,
            adopted: None,
        }
    }

    /// Sends the events; a finding in alert mode touches the alert file.
    fn emit(&mut self, emits: Vec<Emit>) {
        let mut alert = None;
        for e in emits {
            if e.fim.verdict.is_finding() && e.fim.mode == FimMode::Alert {
                alert = Some(e.id.to_string());
            }
            let ev = Event::file_change(e.ts, e.id, e.who, e.file, e.fim, e.rule, Some(e.reason));
            self.c.events += 1;
            // A closed pipeline is the daemon stopping.
            let _ = self.events.send(ev);
        }
        if let Some(id) = alert {
            let dir = self.cfg.run_dir.join("fim");
            // SAFETY: geteuid(2) cannot fail.
            let r = secure::ensure_unlisted_dir(&dir, unsafe { libc::geteuid() })
                .and_then(|()| fs::write(dir.join(ALERT), format!("{id}\n")));
            if let Err(e) = r {
                log::error!("fim: touching {}: {e}", dir.join(ALERT).display());
            }
        }
    }

    /// The newest record for `path`: one not written yet, else the
    /// baseline's.
    fn current(&self, path: &[u8]) -> Option<&Record> {
        self.unwritten
            .iter()
            .rev()
            .find(|r| r.kind == RecordKind::State && r.path == path)
            .or_else(|| self.baseline.current(path))
    }

    fn is_repeat(&self, path: &[u8], new: Option<&FimState>, deleted: bool) -> bool {
        let mut open = self.baseline.open_findings();
        open.extend(self.unwritten.iter().filter(|r| r.is_finding()));
        judge::is_repeat(&open, path, new, deleted)
    }

    fn mark_dirty(&mut self, root: Option<PathBuf>) {
        match root {
            Some(r) => {
                self.dirty.roots.insert(r);
            }
            None => self.dirty.all = true,
        }
        self.store_dirty();
    }

    fn store_dirty(&mut self) {
        if let Err(e) = self.dirty.store(&self.cfg.fim_dir()) {
            self.write_failed("the dirty set", &e.to_string());
        }
    }

    fn write_failed(&mut self, what: &str, why: &str) {
        self.c.state_write_errors += 1;
        if !self.frozen {
            log::error!("fim: writing {what}: {why}; findings are still reported");
        }
        self.frozen = true;
    }

    fn stamp_truth(&self) -> Vec<Option<(u64, i128)>> {
        self.sources
            .iter()
            .flat_map(|s| s.db_paths())
            .map(|p| {
                let md = fs::metadata(p).ok()?;
                let mtime = md.modified().ok()?;
                let ns = mtime
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as i128);
                Some((md.len(), ns))
            })
            .collect()
    }

    /// Reads the truth databases again when one of them changed.
    fn refresh_truth(&mut self) {
        let stamp = self.stamp_truth();
        if stamp != self.truth_stamp {
            for s in &mut self.sources {
                s.refresh();
            }
            self.truth_stamp = stamp;
        }
    }

    /// Judges one observation. `None` when there is nothing to record.
    fn judge_obs(
        &mut self,
        obs: Observed,
        op: FimOp,
        who: Option<Who>,
        writer: Option<&Writer>,
        txn: Option<&EntityId>,
        reconcile: bool,
    ) -> Option<Judged> {
        let set = self.watch.set.get(obs.set)?.clone();
        let path = obs.path.as_os_str().as_bytes().to_vec();
        let deleted = obs.new.is_none();
        let mut md5 = None;
        let mut skipped = false;
        let mut unread = false;
        let mut stamp = None;
        let state = match &obs.new {
            None => None,
            Some((meta, outcome)) => {
                let Some(st) = scan::state_of(meta, outcome) else {
                    self.shared.lose(LossReason::ChangedWhileHashing);
                    self.unstable.insert(obs.path.clone());
                    return None;
                };
                let read_at = match outcome {
                    HashOutcome::Hashed { meta, md5: sum, .. } => {
                        md5.clone_from(sum);
                        meta
                    }
                    HashOutcome::SkippedBySize(m) => {
                        skipped = true;
                        m
                    }
                    HashOutcome::Unread(m) => {
                        unread = true;
                        m
                    }
                    HashOutcome::MetaOnly(m) | HashOutcome::Symlink { meta: m, .. } => m,
                    _ => meta,
                };
                if unread
                    && (obs.grew_only
                        || self
                            .current(&path)
                            .is_some_and(|r| scan::unwritten_since(r, read_at)))
                {
                    // The baseline keeps the hash it has.
                    self.c.noop += 1;
                    return None;
                }
                // Without times, every scan reads it until it has a hash.
                stamp = (!unread).then(|| read_at.stamp());
                Some(st)
            }
        };
        let prev = self.current(&path).cloned();
        let ts = self.now();
        let mut record = Record::new(RecordKind::State, ts);
        record.path = path;
        record.state.clone_from(&state);
        record.deleted = deleted;
        record.redacted = set.redact;
        record.stat = stamp;
        if judge::is_noop(prev.as_ref(), state.as_ref(), deleted) {
            self.c.noop += 1;
            // Same state, read at another time: keep the times current so
            // the next scan does not read the file again.
            let moved = !deleted && prev.is_some_and(|p| p.stat != stamp);
            return moved.then_some(Judged { record, emit: None });
        }
        if self.is_repeat(&record.path, state.as_ref(), deleted) {
            self.c.repeats += 1;
            return None;
        }
        if obs.grew_only {
            // An append-only file that only grew: not a change to report.
            record.verdict = Some(FimVerdict::Recorded);
            return Some(Judged { record, emit: None });
        }
        let truth = if matches!(set.judge, Judge::Truth | Judge::TrustChannel) {
            let asked = state.clone().unwrap_or_default();
            truth::ask(&self.sources, &obs.path, &asked, md5.as_deref())
        } else {
            TruthAnswer::Unknown
        };
        if matches!(truth, TruthAnswer::Unavailable(_)) {
            self.c.truth_errors += 1;
        }
        let mut d = judge::judge(&set, writer, reconcile, &truth);
        if unread {
            d.reason
                .push_str("; it is being written and its content is not known yet");
        }
        if d.weak_accept {
            self.c.weak_accepts += 1;
        }
        let id = EventId::new_at(ts);
        let txn = txn.map(|t| t.as_str().to_owned());
        record.verdict = Some(d.verdict);
        record.rule = d.rule.map(str::to_owned);
        record.truth.clone_from(&d.truth);
        record.event_id = Some(id.to_string());
        record.txn.clone_from(&txn);
        let emit = Emit {
            ts,
            id,
            who,
            file: file_of(&obs.path, obs.key, state.as_ref(), set.redact),
            fim: Fim {
                previous: shown(prev.as_ref().and_then(|p| p.state.as_ref()), set.redact),
                truth: d.truth,
                txn,
                redacted: set.redact,
                skipped_by_size: skipped,
                ..self.fim(op, &set.id, d.verdict)
            },
            rule: d.rule.map(rule),
            reason: d.reason,
        };
        Some(Judged {
            record,
            emit: Some(emit),
        })
    }

    /// Writes the batch's records (after any that are still unwritten) and
    /// sends its events. A failed write keeps the records in memory and
    /// the events are sent all the same.
    fn commit(&mut self, mut batch: Vec<Judged>) {
        let mut recs = std::mem::take(&mut self.unwritten);
        recs.extend(batch.iter().map(|j| j.record.clone()));
        if recs.is_empty() {
            return;
        }
        match self.baseline.append(recs.clone()) {
            Ok(head) => {
                let n = batch.len() as u64;
                for (i, j) in batch.iter_mut().enumerate() {
                    if let Some(e) = &mut j.emit {
                        e.fim.baseline_seq = Some(head.seq + 1 + i as u64 - n);
                    }
                }
                if self.frozen {
                    log::info!("fim: the state directory is writable again");
                }
                self.frozen = false;
            }
            Err(e) => {
                if self.baseline.ok() {
                    self.write_failed("the baseline", &e.to_string());
                }
                let extra = recs.len().saturating_sub(UNWRITTEN_CAP);
                recs.drain(..extra);
                self.unwritten = recs;
            }
        }
        self.emit(batch.into_iter().filter_map(|j| j.emit).collect());
    }

    /// What `path` is now, when that differs from the baseline. A file of
    /// more than `max_bytes` is not read.
    fn read(&mut self, path: &Path, max_bytes: u64) -> Option<Observed> {
        let set = self.watch.set_for(path, &self.homes)?;
        let mut out = ScanResult::default();
        let md5 = truth::wants_md5(&self.sources, path);
        let there = scan::observe_one(
            path,
            set,
            &self.watch,
            &self.baseline,
            max_bytes,
            &mut self.bucket,
            true,
            md5,
            None,
            &mut out,
        );
        let was = self.index.key_of(path);
        if !there {
            if let Some(key) = was {
                self.index.remove(key);
                self.unwatch_inode(key);
            }
            return self
                .current(path.as_os_str().as_bytes())
                .is_some_and(|r| !r.deleted)
                .then(|| Observed {
                    path: path.to_owned(),
                    key: None,
                    new: None,
                    set,
                    grew_only: false,
                });
        }
        if let Some(key) = out.index.key_of(path) {
            self.index.insert(key, path.to_owned());
            if let Some(old) = was.filter(|old| *old != key) {
                self.unwatch_inode(old);
            }
        }
        out.changes.pop()
    }

    /// The root a scan must cover for a record that was not understood:
    /// the watched object its kernel key names, else everything.
    fn root_of(&self, raw: &RawFileChange) -> Option<PathBuf> {
        self.index.path_of(raw.watch).map(Path::to_owned)
    }

    /// A record that was read but names nothing that can be judged. The kernel
    /// says below which watched directory it was: only that is scanned, and the
    /// rest goes on as if nothing had been lost. Everything is scanned when
    /// there is no such directory, for a rename or a link, which have two
    /// places and one key, and right after a directory was moved: what ran in
    /// it meanwhile is recorded later, below where it was.
    fn lose_unresolved(&mut self, raw: &RawFileChange, now: Instant) {
        let dir = self.root_of(raw).filter(|_| {
            let since = |t| Duration::from_nanos(raw.hdr.ts_boot_ns.saturating_sub(t));
            !matches!(raw.op, fim_op::RENAME | fim_op::LINK)
                && self.unresolved_objects.len() < UNRESOLVED_CAP
                && self.dir_moved.is_none_or(|t| since(t) >= UNMADE_WAIT)
        });
        if let Some(d) = &dir {
            self.unresolved.insert(d.clone(), (raw.watch, now));
            if raw.object != NO_INODE {
                self.unresolved_objects.insert(raw.object);
            }
        } else {
            self.shared.dirty_all.store(true, Ordering::Relaxed);
        }
        if self.shared.count(LossReason::Unresolved) {
            // The name is any user's to choose: escaped.
            log::warn!(
                "fim: the unresolved record: {:?} of {:?}, name {:?} in {:?}, below {dir:?}",
                FimOp::from_raw(raw.op),
                raw.object,
                String::from_utf8_lossy(c_bytes(&raw.name)),
                raw.parent,
            );
        }
        self.mark_dirty(dir);
    }

    /// A directory was moved: what an unresolved record was about can have
    /// gone with it, out of the directory that is scanned for it. A move made
    /// after that scan was over took nothing along that the scan had not seen.
    fn moved(&mut self, raw: &RawFileChange, to: Option<&Path>) {
        let meta = to.and_then(|p| hasher::lstat_meta(p).ok());
        let dir = meta.map(|m| m.kind == hasher::Kind::Dir);
        if dir == Some(true) {
            // One that had to wait can be judged after a later one.
            self.dir_moved = self.dir_moved.max(Some(raw.hdr.ts_boot_ns));
        }
        let before = self.scanned_within.is_some_and(|t| raw.hdr.ts_boot_ns <= t);
        // Gone again: moved on, with a record of its own.
        if (before || !self.unresolved.is_empty()) && dir != Some(false) {
            self.mark_dirty(None);
        }
    }

    fn change(&mut self, raw: &RawFileChange, who: Option<Who>, now: Instant) {
        self.take_unmade(now, Some(raw));
        self.apply(raw, who, now, Turn::First);
    }

    /// An operation that failed or still runs. A scan now could be too early
    /// again, and a scan for each would let failed ones keep the worker
    /// scanning: one [`LATE_SCAN`] from now looks for all left until then.
    fn leave_to_late_scan(&mut self, op: u8, now: Instant) {
        self.shared.count(if op == fim_op::RENAME {
            LossReason::RenameUnfinished
        } else {
            LossReason::Unfinished
        });
        let due = self.late.map_or(now + LATE_SCAN, |(due, _)| due);
        self.late = Some((due, now));
    }

    /// Whether the late scan is to run now. Asks for another when an
    /// operation was left too recently for this one.
    fn take_late(&mut self, now: Instant) -> bool {
        let Some((due, last)) = self.late else {
            return false;
        };
        if now < due.max(self.next_retry) {
            return false;
        }
        let next = last + LATE_SCAN;
        self.late = (next > now).then_some((next, last));
        true
    }

    /// What an operation left undecided may still change is judged with its
    /// writer, as if it were done: now, or at the exit of its package
    /// manager. The index stays, because the names are what they were.
    fn note_undecided(
        &mut self,
        raw: &RawFileChange,
        from: Option<PathBuf>,
        to: Option<PathBuf>,
        who: Option<Who>,
        now: Instant,
    ) {
        let held = if raw.object == NO_INODE {
            // A create: there is no inode to judge, only a name to remember.
            who.is_some_and(|w| raw.hdr.start_ns != 0 && writer_of(&w).pkg_only())
        } else {
            self.note_names(raw, from, to.clone(), who, now);
            self.side.get(&raw.object).is_some_and(|s| s.txn.is_some())
        };
        if let Some(to) = to.filter(|_| !held && self.undecided.len() < SETTLE_CAP) {
            self.undecided.insert((raw.object, to), now);
        }
    }

    /// Notes a record whose operation cannot be seen, by its watched names.
    fn note_names(
        &mut self,
        raw: &RawFileChange,
        from: Option<PathBuf>,
        to: Option<PathBuf>,
        who: Option<Who>,
        now: Instant,
    ) {
        let mut paths: Vec<PathBuf> = from.into_iter().chain(to).collect();
        paths.retain(|p| self.watch.set_for(p, &self.homes).is_some());
        self.note(raw, raw.object, raw.op, paths, who, now);
    }

    /// Applies the waiting records whose operation is now done, is over by
    /// what the next record says, or whose wait has ended, in the order they
    /// came.
    fn take_unmade(&mut self, now: Instant, next: Option<&RawFileChange>) {
        if self.unmade.is_empty() {
            return;
        }
        let mut ready = Vec::new();
        for mut u in std::mem::take(&mut self.unmade) {
            if let Some(r) = next.filter(|r| u.over_by(r)) {
                // A rename of what a create made has the inode it lacks.
                if u.raw.object == NO_INODE
                    && r.op == fim_op::RENAME
                    && changed_names(r)[0] == changed_names(&u.raw)[0]
                {
                    u.raw.object = r.object;
                }
                ready.push((u, Turn::Over));
            } else if now >= u.since + UNMADE_WAIT || !u.ahead() {
                ready.push((u, Turn::Last));
            } else {
                self.unmade.push(u);
            }
        }
        for (u, turn) in ready {
            self.apply(&u.raw, u.who, now, turn);
            if let Some(txn) = u.exited {
                // Its exit has been: nothing else would release it.
                self.settler.exit(&txn, now);
            }
        }
    }

    /// The names an operation is waited for by, when one of them is watched.
    fn awaited(
        &self,
        raw: &RawFileChange,
        named: Option<&PathBuf>,
        known: Option<&PathBuf>,
    ) -> Option<(Option<PathBuf>, Option<PathBuf>)> {
        let (from, to) = match raw.op {
            fim_op::RENAME => (
                named.cloned(),
                self.index.resolve(raw.new_parent, c_bytes(&raw.new_name)),
            ),
            fim_op::LINK => (
                None,
                self.index.resolve(raw.new_parent, c_bytes(&raw.new_name)),
            ),
            fim_op::CREATE | fim_op::MKDIR | fim_op::SYMLINK => (None, named.or(known).cloned()),
            // The path the object is known by can be another name of it.
            fim_op::UNLINK | fim_op::RMDIR => {
                let leaf = Some(OsStr::from_bytes(c_bytes(&raw.name)));
                let known = known.filter(|p| p.file_name() == leaf);
                (named.or(known).cloned(), None)
            }
            _ => (named.or(known).cloned(), None),
        };
        let old = named.or(known).filter(|_| raw.op == fim_op::RENAME);
        let watched = [old, from.as_ref(), to.as_ref()]
            .into_iter()
            .flatten()
            .any(|p| self.watch.set_for(p, &self.homes).is_some());
        watched.then_some((from, to))
    }

    /// One record. On its first turn, one whose operation is not done yet
    /// waits for it ([`Unmade`]).
    fn apply(&mut self, raw: &RawFileChange, who: Option<Who>, now: Instant, turn: Turn) {
        let op = raw.op;
        if op == fim_op::MOUNT {
            self.shared.lose(LossReason::MountOver);
            return;
        }
        if FimOp::from_raw(op).is_none() {
            self.shared.lose(LossReason::Undecodable);
            return;
        }
        let known = self.index.path_of(raw.object).map(Path::to_owned);
        let named = self.index.resolve(raw.parent, c_bytes(&raw.name));
        if let Some((from, to)) = self.awaited(raw, named.as_ref(), known.as_ref())
            && ahead(raw, from.as_deref(), to.as_deref())
        {
            // The directory is locked while it is removed: one that still
            // holds something was refused.
            let refused = op == fim_op::RMDIR
                && from
                    .as_deref()
                    .and_then(|d| fs::read_dir(d).ok())
                    .is_some_and(|mut d| d.next().is_some());
            let over = refused || turn == Turn::Over;
            if !over {
                if turn == Turn::First && self.unmade.len() < UNMADE_CAP {
                    self.unmade.push(Unmade {
                        raw: Box::new(*raw),
                        who,
                        from,
                        to,
                        since: now,
                        exited: None,
                    });
                    return;
                }
                self.leave_to_late_scan(op, now);
                if turn == Turn::First && raw.object == NO_INODE {
                    // A new directory is not indexed until a scan, and what
                    // is made in it cannot be named: one now too.
                    self.mark_dirty(self.root_of(raw));
                }
            }
            // Attributes may be neither the old ones nor the ones asked for
            // (the kernel can drop a bit): they are read below.
            if op != fim_op::SETATTR {
                if !over {
                    self.note_undecided(raw, named.or(known), to, who, now);
                } else if !refused && raw.object != NO_INODE {
                    // The names are still what they were, or another record
                    // says what they are. It may be a package manager's,
                    // which must not vouch for what this writer did.
                    self.note_names(raw, named.or(known), to, who, now);
                }
                return;
            }
        }
        let mut paths: Vec<PathBuf> = Vec::new();
        // The name the operation creates, when it creates one.
        let mut dest = None;
        match op {
            fim_op::RENAME | fim_op::LINK => {
                let new_name = c_bytes(&raw.new_name);
                let to = self.index.resolve(raw.new_parent, new_name);
                let from = named.or(known);
                paths.extend(from);
                if op == fim_op::RENAME {
                    self.moved(raw, to.as_deref());
                    // The object a rename replaces is gone.
                    let over = to
                        .as_deref()
                        .and_then(|t| self.index.key_of(t))
                        .filter(|k| *k != raw.object);
                    self.index.rename(raw.object, raw.new_parent, new_name);
                    if let Some(to) = &to {
                        self.index.insert(raw.object, to.clone());
                    }
                    if let Some(k) = over {
                        self.unwatch_inode(k);
                    }
                }
                dest.clone_from(&to);
                paths.extend(to);
            }
            _ => {
                let p = named.or(known);
                if matches!(op, fim_op::CREATE | fim_op::MKDIR | fim_op::SYMLINK) {
                    dest.clone_from(&p);
                }
                paths.extend(p);
            }
        }
        if paths.is_empty() {
            self.lose_unresolved(raw, now);
            return;
        }
        // A directory watched for one of its entries reports all of them.
        paths.retain(|p| self.watch.set_for(p, &self.homes).is_some());
        if paths.is_empty() {
            if raw.flags & fim_flag::DIR_HIT != 0 {
                self.c.entries_discarded += 1;
            }
            return;
        }
        // A create's record has no inode (the kernel had none yet): the
        // name it made is looked up now, and that key is the one settled.
        let made = dest
            .as_deref()
            .and_then(|d| hasher::lstat_meta(d).ok())
            .map(|m| m.key);
        let key = match made {
            Some(k) => k,
            // No inode: keyed by the record's empty object, every such
            // create would share one entry, and a file would be read again
            // under the key its writes carry. The name went after it was
            // seen: the scan finds what stays.
            None if raw.object == NO_INODE => {
                if turn == Turn::First {
                    self.lose_unresolved(raw, now);
                }
                return;
            }
            None => raw.object,
        };
        if let (Some(k), Some(d)) = (made, dest.clone()) {
            if op != fim_op::RENAME {
                self.index.insert(k, d.clone());
            }
            self.watch_inode(k, &d);
            if op == fim_op::MKDIR {
                self.entries_of_new_dir(raw, &d, now);
            }
        }
        if op == fim_op::SETATTR && raw.attr_mask & ATTR_KILL_PRIV != 0 {
            // The owner or mode asked for can be there before the
            // capabilities are gone, and those are an extended attribute.
            self.note(raw, key, op, paths.clone(), who.clone(), now);
            self.note(raw, key, fim_op::REMOVEXATTR, paths, who, now);
            return;
        }
        self.note(raw, key, op, paths, who, now);
    }

    /// What a new directory already holds when its record arrives: each
    /// entry is indexed, watched and judged once, as if created now.
    fn entries_of_new_dir(&mut self, raw: &RawFileChange, dir: &Path, now: Instant) {
        let mut stack = vec![dir.to_owned()];
        let mut seen = 0usize;
        while let Some(d) = stack.pop() {
            let Ok(rd) = fs::read_dir(&d) else {
                continue;
            };
            for entry in rd.flatten() {
                seen += 1;
                if seen > NEW_DIR_CAP {
                    // Too many to take one by one: the scan does it.
                    self.mark_dirty(Some(dir.to_owned()));
                    return;
                }
                let p = entry.path();
                if self.watch.set_for(&p, &self.homes).is_none() {
                    continue;
                }
                let Ok(m) = hasher::lstat_meta(&p) else {
                    continue;
                };
                if m.kind == hasher::Kind::Dir {
                    stack.push(p.clone());
                }
                self.index.insert(m.key, p.clone());
                self.watch_inode(m.key, &p);
                // Nobody is known to have made it: no writer.
                self.note(raw, m.key, fim_op::CREATE, vec![p], None, now);
            }
        }
    }

    /// Hands one inode's operation to the settler and the journal.
    fn note(
        &mut self,
        raw: &RawFileChange,
        key: InodeKey,
        op: u8,
        paths: Vec<PathBuf>,
        who: Option<Who>,
        now: Instant,
    ) {
        // A close can run in a task with no identity: it names no writer.
        let who = who.filter(|_| raw.hdr.start_ns != 0);
        let writer = who.as_ref().map(writer_of);
        let seen = match &writer {
            Some(_) => self.settler.observe(key, op, writer.clone(), now),
            None => self.settler.observe_anon(key, op, now),
        };
        if seen.is_err() {
            self.shared.lose(LossReason::HasherOverflow);
            self.mark_dirty(self.root_of(raw));
            return;
        }
        self.forget_old_names(key, &paths);
        let side = self.side.entry(key).or_default();
        let fresh = side.ops.is_empty() && !side.mixed;
        if !side.ops.contains(&op) {
            side.ops.push(op);
        }
        side.paths.extend(paths);
        if op == fim_op::OPEN_WRITE && side.opener.is_none() {
            side.opener.clone_from(&who);
        }
        // The settler's own rules for whose change this is, mirrored so
        // the journal holds what the settler would hand out.
        match writer {
            Some(w) if w.pkg_only() => {
                if fresh {
                    side.txn.clone_from(&w.txn);
                    side.writer = Some(w);
                    side.who = who;
                }
            }
            Some(w) => {
                let keep = side.mixed && side.writer.as_ref().is_some_and(|w| !w.tags.is_empty());
                if !keep {
                    side.writer = Some(w);
                    side.who = who;
                }
                side.mixed = true;
                side.txn = None;
            }
            None => side.mixed |= fresh,
        }
        let line = side.journalled(key);
        if let Err(e) = self.journal.append(&line) {
            self.write_failed("the journal", &e.to_string());
        }
        if self.journal.grown() {
            self.compact_journal();
        }
    }

    /// Before `more` names are added to a pending inode that has many: those
    /// it lost again and that the baseline does not have are nothing to judge.
    fn forget_old_names(&mut self, key: InodeKey, more: &[PathBuf]) {
        let Some(side) = self.side.get_mut(&key) else {
            return;
        };
        // Past 64, 128, ...: what stays is not looked at for each one added.
        let n = side.paths.len();
        let new = more.iter().filter(|p| !side.paths.contains(*p)).count();
        if n + new <= n.max(NAMES_MIN).next_power_of_two() {
            return;
        }
        let mut paths = std::mem::take(&mut side.paths);
        paths.retain(|p| {
            hasher::lstat_key(p).is_ok_and(|k| k == key)
                || self
                    .current(p.as_os_str().as_bytes())
                    .is_some_and(|r| !r.deleted)
        });
        self.side.entry(key).or_default().paths = paths;
    }

    /// Leaves in the journal only what is still pending.
    fn compact_journal(&mut self) {
        let left: Vec<Journalled> = self.side.iter().map(|(k, s)| s.journalled(*k)).collect();
        if let Err(e) = self.journal.compact(&left) {
            self.write_failed("the journal", &e.to_string());
        }
    }

    /// Reads and judges every inode that has settled, then those that were
    /// busy for too long.
    fn settle(&mut self, now: Instant) {
        let began = Instant::now();
        let due = self.settler.due(now);
        let none = due.is_empty();
        // What was held for a package manager comes last: what another
        // writer did to the same name is recorded by then, and not accepted.
        let (held, free): (Vec<_>, Vec<_>) = due.into_iter().partition(|p| p.txn.is_some());
        self.settle_these(free, now);
        self.settle_these(held, now + began.elapsed());
        if self.settle_busy(now + began.elapsed()) || !none {
            self.compact_journal();
        }
    }

    fn settle_these(&mut self, due: Vec<Pending>, now: Instant) {
        let began = Instant::now();
        let others = self.names_of_others(due.iter().any(|p| p.txn.is_some()));
        let mut batch = Vec::new();
        for p in due {
            let key = p.key;
            let later = self.settler.has(key); // read once more later
            let side = if later {
                self.side.get(&key).cloned()
            } else {
                self.side.remove(&key)
            }
            .unwrap_or_default();
            let start = Instant::now();
            let read = self.settle_one(&p, &side, &others, Some(now + began.elapsed()), &mut batch);
            let at = now + began.elapsed();
            self.settler.judged(key, start.elapsed(), at);
            match read {
                Read::Whole => self.settler.read(key),
                Read::Judged(reported) => self.settler.judged_busy(key, reported, at),
                Read::Changed => {}
            }
            if read != Read::Whole && !later {
                let rest = (read != Read::Changed).then_some(fim_op::OPEN_WRITE);
                self.carry(p, side, 0, rest, at);
            }
        }
        self.commit(batch);
    }

    /// Judges those that were not quiet for too long, whoever's files they
    /// are in turn. Whether there were any. One read is short, and they get a
    /// part of the time: what settles does not wait for them.
    fn settle_busy(&mut self, now: Instant) -> bool {
        if now < self.busy_after {
            return false;
        }
        let began = Instant::now();
        let keys = in_turn(self.settler.busy(now), |k| self.owner(k), self.turn);
        if keys.is_empty() {
            return false;
        }
        let others = self.names_of_others(true);
        let mut batch = Vec::new();
        for key in keys {
            let undone = self.settler.undone(key, now);
            let Some((p, opens)) = self.settler.take(key) else {
                continue;
            };
            self.turn = self.owner(key);
            let side = self.side.remove(&key).unwrap_or_default();
            let (start, before) = (Instant::now(), batch.len());
            let read = self.settle_one(&p, &side, &others, None, &mut batch);
            let at = now + began.elapsed();
            self.settler.judged(key, start.elapsed(), at);
            let reported = batch[before..].iter().any(|j: &Judged| j.emit.is_some());
            self.settler.judged_busy(key, reported, at);
            if read == Read::Whole {
                self.settler.read(key);
            }
            // Written on through a descriptor it has: still that opener's.
            if read != Read::Whole || opens > 0 {
                self.carry(p, side, opens, Some(fim_op::OPEN_WRITE), at);
            } else if undone.is_some() {
                self.carry(p, side, opens, undone, at);
            }
            if began.elapsed() >= BUSY_SLICE {
                break;
            }
        }
        self.commit(batch);
        let spent = began.elapsed();
        if spent >= BUSY_SLICE {
            self.busy_after = now + spent * BUSY_SHARE;
        }
        true
    }

    /// Who owns the file of a pending inode.
    fn owner(&self, key: InodeKey) -> Option<u32> {
        let paths = &self.side.get(&key)?.paths;
        let meta = paths.iter().find_map(|p| fs::symlink_metadata(p).ok())?;
        Some(meta.uid())
    }

    /// The names of what is pending and not held for a package manager alone:
    /// one does not vouch for what is there. Empty unless `wanted`.
    fn names_of_others(&self, wanted: bool) -> BTreeSet<PathBuf> {
        self.side
            .values()
            .filter(|s| wanted && s.txn.is_none())
            .flat_map(|s| s.paths.iter().cloned())
            .collect()
    }

    /// Puts an inode back that has to be read again when it is quiet; once it
    /// was judged, only for what operation `rest` does from now on.
    fn carry(
        &mut self,
        mut p: Pending,
        mut side: Side,
        opens: u32,
        rest: Option<u8>,
        now: Instant,
    ) {
        if let Some(op) = rest {
            side.paths
                .retain(|path| hasher::lstat_key(path).is_ok_and(|k| k == p.key));
            if side.paths.is_empty() {
                return;
            }
            p.ops = vec![op];
            side.ops.clone_from(&p.ops);
        }
        side.mixed = p.txn.is_none();
        side.txn.clone_from(&p.txn);
        self.side.insert(p.key, side);
        self.settler.carry(p, opens, now);
    }

    /// Reads and judges the names of one inode. With `settled` (the time) it
    /// is read whole, and judged as it is only when that failed for long;
    /// without, it is busy, and judged as it is unless it is small.
    fn settle_one(
        &mut self,
        p: &Pending,
        side: &Side,
        others: &BTreeSet<PathBuf>,
        settled: Option<Instant>,
        batch: &mut Vec<Judged>,
    ) -> Read {
        let most = self.cfg.fim_max_hash_bytes;
        let max_bytes = match settled {
            Some(_) => most,
            None => most.min(self.cfg.fim_hash_bytes_per_s / BUSY_READS_PER_S),
        };
        let op = headline(&p.ops);
        let mut read = Read::Whole;
        for path in &side.paths {
            let Some(mut obs) = self.read(path, max_bytes) else {
                self.c.noop += 1;
                continue;
            };
            if p.txn.is_some() && obs.key != Some(p.key) && others.contains(path) {
                continue; // judged for the other
            }
            if p.txn.is_some() && self.came_undecided(&obs) {
                // Another process put it there: the late scan reports it.
                continue;
            }
            let unread = match &obs.new {
                Some((m, HashOutcome::ChangedWhileHashing)) => Some(*m),
                Some((_, HashOutcome::SkippedBySize(m))) if m.size <= most => Some(*m),
                _ => None,
            };
            if let Some(m) = unread {
                if settled.is_some_and(|now| !self.settler.unread(p.key, now)) {
                    read = Read::Changed;
                    continue;
                }
                obs.grew_only = self.grew_only(&obs, &m);
                obs.new = Some((m, HashOutcome::Unread(m)));
            }
            // Attribution is at open (`Pending::opener`).
            let who = match p.opener {
                Some(_) => side.opener.clone().or_else(|| side.who.clone()),
                None => side.who.clone(),
            };
            let judged = self.judge_obs(obs, op, who, p.writer.as_ref(), p.txn.as_ref(), false);
            if unread.is_some() {
                let reported = judged.as_ref().is_some_and(|j| j.emit.is_some());
                read = match read {
                    Read::Whole => Read::Judged(reported),
                    Read::Judged(before) => Read::Judged(before || reported),
                    Read::Changed => Read::Changed,
                };
            }
            batch.extend(judged);
        }
        read
    }

    /// Whether a file of an `append_only` set that is not read whole begins
    /// as the baseline has it. One that was not written is not looked into.
    fn grew_only(&mut self, obs: &Observed, meta: &hasher::Meta) -> bool {
        let set = self.watch.set.get(obs.set);
        let Some(prev) = self.current(obs.path.as_os_str().as_bytes()) else {
            return false;
        };
        let (same, state) = (scan::unwritten_since(prev, meta), prev.state.clone());
        set.is_some_and(|s| s.content == Content::AppendOnly)
            && (same || scan::begins_as(&obs.path, meta.size, state.as_ref(), &mut self.bucket))
    }

    /// Hands the settler what a scan could not read whole.
    fn settle_doubted(&mut self, now: Instant) {
        for (key, path) in std::mem::take(&mut self.doubted) {
            if self.settler.doubt(key, now).is_err() {
                self.shared.lose(LossReason::HasherOverflow);
                return;
            }
            let side = self.side.entry(key).or_default();
            side.paths.insert(path);
            if !side.mixed {
                (side.writer, side.who, side.opener) = (None, None, None);
            }
            side.mixed = true;
            side.txn = None;
        }
    }

    /// Whether what is at the path now is there by an operation left undecided
    /// ([`Worker::undecided`]). With more of those than are remembered, any
    /// object may be.
    fn came_undecided(&self, obs: &Observed) -> bool {
        self.undecided.len() >= SETTLE_CAP
            || obs.key.is_some_and(|k| {
                [k, NO_INODE]
                    .iter()
                    .any(|k| self.undecided.contains_key(&(*k, obs.path.clone())))
            })
    }

    /// The digest of the watch set the baseline was last reconciled with.
    fn recorded_digest(&self) -> Option<String> {
        self.current(WATCH_DIGEST)
            .and_then(|r| r.state.as_ref())
            .and_then(|s| s.sha256.clone())
    }

    /// Scans the watch set (or one set of it) against the baseline.
    ///
    /// A path the baseline does not know is adopted when the watch set is
    /// not the one the baseline was last reconciled with (a first run, a
    /// changed set): its state is recorded and one summary event counts
    /// them. With the same watch set it was created while nobody watched,
    /// and it is a finding. The active watch file itself is never adopted
    /// after the first run: changing it outside `trueroot fim apply` is a
    /// finding.
    ///
    /// With `leave_pending`, what the settler still has is left to it: it is
    /// judged there with its writer. Only for a scan no lost record asked
    /// for, since a lost one could name another writer.
    fn scan(&mut self, only: Option<usize>, full: bool, leave_pending: bool) -> Result<(), String> {
        self.scan_within(None, only, full, leave_pending)
    }

    /// [`Worker::scan`]; with `within`, only what is below the directories
    /// with those keys is read and judged, and the objects of the unresolved
    /// records.
    fn scan_within(
        &mut self,
        within: Option<&BTreeSet<InodeKey>>,
        only: Option<usize>,
        full: bool,
        leave_pending: bool,
    ) -> Result<(), String> {
        self.c.scans += 1;
        self.refresh_truth();
        let expanded =
            match watch::expand_in(&self.watch, &self.homes, watch::CAP_FILES, watch::CAP_DIRS) {
                Ok(e) => e,
                Err(e) => {
                    self.c.watch_overflow += 1;
                    log::error!("fim: {e}; nothing is scanned");
                    return Err(e.to_string());
                }
            };
        let recorded = self.recorded_digest();
        let changed_set = recorded.as_deref() != Some(&self.digest);
        let adopt = self.baseline.ok() && (changed_set || self.adopt_after_rebuild);
        // After a scan of one set the index knows nothing of it any more.
        let gone = self.root_was_gone || self.root_gone(&expanded);
        self.root_was_gone = gone && only.is_some();
        // What is adopted is everything, and so is what is held.
        let within = within
            .filter(|_| self.baseline.ok() && !adopt && !gone)
            .and_then(|keys| self.below(keys, &expanded));
        let sources = &self.sources;
        let res = scan::scan(
            &expanded,
            &self.watch,
            &self.homes,
            &self.baseline,
            self.cfg.fim_max_hash_bytes,
            &mut self.bucket,
            &|_| full,
            &|p| truth::wants_md5(sources, p),
            within.as_ref(),
        );
        self.c.watched_files = res.files;
        self.c.watched_dirs = res.dirs;
        self.c.too_deep = res.too_deep;
        self.c.unreadable = res.unreadable;
        self.c.skipped_by_size = res.skipped_by_size;
        self.c.held = 0;
        self.index = res.index;
        self.sync_maps(&expanded);

        let active = self.cfg.fim_dir().join(watch::ACTIVE);
        let ts = self.now();
        let summary = EventId::new_at(ts);
        let mut adopted = FimAdopted {
            files: 0,
            accepted_truth: 0,
        };
        let mut batch = Vec::new();
        let pending: BTreeSet<PathBuf> = if leave_pending {
            self.side.values().flat_map(|s| s.paths.clone()).collect()
        } else {
            BTreeSet::new()
        };
        for obs in res.changes {
            if only.is_some_and(|s| s != obs.set) {
                continue;
            }
            // Only the object the settler has at that name, or no object. One an
            // undecided operation left there can have a removed file's number.
            if pending.contains(&obs.path)
                && !self.came_undecided(&obs)
                && obs.key.is_none_or(|k| {
                    self.side
                        .get(&k)
                        .is_some_and(|s| s.paths.contains(&obs.path))
                })
            {
                continue;
            }
            let known = self.current(obs.path.as_os_str().as_bytes()).is_some();
            if !known && !self.baseline.ok() {
                self.c.held += 1;
                continue;
            }
            // Scans of a file that is written all the time would never end.
            if self.started
                && !adopt
                && let (Some(key), Some((_, HashOutcome::ChangedWhileHashing))) =
                    (obs.key, &obs.new)
            {
                self.doubted.push((key, obs.path));
                continue;
            }
            let own = obs.path == active && recorded.is_some();
            if known || !adopt || own {
                batch.extend(self.judge_obs(obs, FimOp::Reconcile, None, None, None, true));
                continue;
            }
            let Some(mut j) = self.judge_obs(obs.clone(), FimOp::Adopt, None, None, None, true)
            else {
                continue;
            };
            let vouched = j.emit.as_ref().is_some_and(|e| {
                e.fim
                    .truth
                    .as_ref()
                    .is_some_and(|t| t.strength != FimStrength::Weak)
                    && j.record.verdict == Some(FimVerdict::AcceptedTruth)
            });
            j.record.verdict = Some(if vouched {
                FimVerdict::AcceptedTruth
            } else {
                FimVerdict::AdoptedInitial
            });
            if !vouched {
                j.record.truth = None;
            }
            j.record.rule = None;
            j.record.event_id = Some(summary.to_string());
            j.emit = None;
            let is_dir = obs
                .new
                .as_ref()
                .is_some_and(|(m, _)| m.kind == hasher::Kind::Dir);
            if !is_dir {
                adopted.files += 1;
                adopted.accepted_truth += u64::from(vouched);
            }
            batch.push(j);
        }
        if adopt && changed_set && only.is_none() {
            // Paths the new watch set no longer names are forgotten.
            let gone: Vec<Vec<u8>> = self
                .baseline
                .records()
                .filter(|r| r.path.first() == Some(&b'/'))
                .filter(|r| {
                    let p = Path::new(OsStr::from_bytes(&r.path));
                    self.watch.set_for(p, &self.homes).is_none()
                })
                .map(|r| r.path.clone())
                .collect();
            for path in gone {
                let mut r = Record::new(RecordKind::Forget, ts);
                r.path = path;
                batch.push(Judged {
                    record: r,
                    emit: None,
                });
            }
            let mut r = Record::new(RecordKind::State, ts);
            r.path = WATCH_DIGEST.to_vec();
            r.state = Some(FimState {
                sha256: Some(self.digest.clone()),
                ..FimState::default()
            });
            r.verdict = Some(FimVerdict::Recorded);
            batch.push(Judged {
                record: r,
                emit: None,
            });
        }
        if adopted.files > 0 {
            // Last, so its sequence number is the batch's head.
            let mut r = Record::new(RecordKind::State, ts);
            r.path = b"trueroot:adopted".to_vec();
            r.verdict = Some(FimVerdict::AdoptedInitial);
            r.event_id = Some(summary.to_string());
            let dir = self.cfg.fim_dir();
            batch.push(Judged {
                record: r,
                emit: Some(Emit {
                    ts,
                    id: summary,
                    who: None,
                    file: file_of(&dir, None, None, false),
                    fim: Fim {
                        adopted: Some(adopted),
                        ..self.fim(FimOp::Adopt, ALL_SETS, FimVerdict::AdoptedInitial)
                    },
                    rule: None,
                    reason: format!(
                        "{} paths were watched for the first time; their state is the baseline",
                        adopted.files
                    ),
                }),
            });
        }
        self.commit(batch);
        if only.is_none() {
            self.adopt_after_rebuild = false;
            // Where a record was that may not be done yet: one more scan.
            let mut roots = std::mem::take(&mut self.unstable);
            roots.extend(self.unresolved.keys().cloned());
            self.dirty = DirtySet { all: false, roots };
            self.store_dirty();
            if within.is_none() {
                self.last_reconcile = Some(ts);
            }
        }
        Ok(())
    }

    /// The keys of the directories to scan when only `unresolved` asks for a
    /// scan.
    fn within(&self) -> Option<BTreeSet<InodeKey>> {
        let key = |d: &PathBuf| self.unresolved.get(d).map(|(k, _)| *k);
        let roots = &self.dirty.roots;
        (!self.dirty.all).then(|| roots.iter().map(key).collect())?
    }

    /// Whether a watched directory of the last scan is not there any more, or
    /// is another one. When one above it was renamed, no record tells of it.
    fn root_gone(&self, expanded: &watch::Expanded) -> bool {
        let now: BTreeSet<&Path> = expanded.dirs.iter().map(|(d, _, _)| d.as_path()).collect();
        self.index
            .roots()
            .any(|(d, was)| !now.contains(d) || hasher::lstat_key(d).ok() != was)
    }

    /// What of `expanded` is in the directories `keys`: one can be watched by
    /// several paths. `None` when one is not there any more.
    fn below(&self, keys: &BTreeSet<InodeKey>, expanded: &watch::Expanded) -> Option<Within> {
        let mut found = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        for (dir, _, _) in expanded.dirs.iter().chain(&expanded.subdirs) {
            if let Ok(key) = hasher::lstat_key(dir)
                && keys.contains(&key)
            {
                found.insert(key);
                dirs.insert(dir.clone());
            }
        }
        (found.len() == keys.len()).then(|| Within {
            dirs,
            objects: self.unresolved_objects.clone(),
        })
    }

    /// Scans everything, or only `within` ([`Worker::scan_within`]).
    fn rescan(&mut self, now: Instant, within: Option<&BTreeSet<InodeKey>>) {
        // What a lost record names may not be done yet either: one more scan.
        let early = self.lost_at.take().is_some_and(|t| now < t + UNMADE_WAIT);
        self.unresolved.retain(|_, (_, t)| now < *t + UNMADE_WAIT);
        let failed = self.scan_within(within, None, false, false).is_err();
        // The records a failed one was for may be forgotten below. One that
        // only the interval asked for waits for the next.
        if early || (failed && !self.dirty.is_clean()) {
            self.mark_dirty(None);
        }
        if self.unresolved.is_empty() {
            self.unresolved_objects.clear();
        }
        if within.is_some() {
            self.scanned_within = Some(self.clock.boot_ns().unwrap_or(u64::MAX));
        } else {
            self.next_rescan = now + Duration::from_secs(self.cfg.fim_rescan_interval_s);
        }
        self.next_retry = now + RETRY;
    }

    /// The interval's scan stays due when it was: this one leaves things out.
    fn late_scan(&mut self, now: Instant) {
        if self.scan(None, false, true).is_err() {
            self.mark_dirty(None);
        }
        self.next_retry = now + RETRY;
    }

    /// False when the worker should stop.
    pub fn handle(&mut self, msg: FimMsg, now: Instant) -> bool {
        match msg {
            FimMsg::Change { raw, writer } => self.change(&raw, writer.map(|w| *w), now),
            FimMsg::Exit(entity) => {
                // What the process did is done: a record of its that waits
                // must not be held for an exit that has already come.
                self.take_unmade(now, None);
                for u in &mut self.unmade {
                    if u.who.as_ref().and_then(|w| writer_of(w).txn).as_ref() == Some(&entity) {
                        u.exited = Some(entity.clone());
                    }
                }
                self.settler.exit(&entity, now);
            }
            FimMsg::Lost(why) => self.shared.lose(why),
            FimMsg::Request => self.requests(now),
            FimMsg::Shutdown => return false,
        }
        true
    }

    /// What is due at `now`: settled inodes, a scan the dirty set or the
    /// interval asks for, records still to be written.
    pub fn tick(&mut self, now: Instant) {
        if self.shared.dirty_all.swap(false, Ordering::Relaxed) {
            self.mark_dirty(None);
            self.lost_at = Some(now);
        }
        self.take_unmade(now, None);
        self.settle_doubted(now);
        let late = self.take_late(now);
        self.settle(now);
        let dirty = !self.dirty.is_clean() && now >= self.next_retry;
        // Hooks see a directory only within `DIR_WALK_DEPTH` of its root:
        // deeper ones are scanned on the interval in every capture mode.
        let interval = (self.opts.capture == Capture::ScanOnly || self.c.too_deep > 0)
            && now >= self.next_rescan;
        if dirty || interval {
            let within = self.within().filter(|_| !interval && !late);
            self.rescan(now, within.as_ref());
        } else if late {
            self.late_scan(now);
        } else if !self.unwritten.is_empty() && now >= self.next_retry && self.baseline.ok() {
            self.next_retry = now + RETRY;
            self.commit(Vec::new());
        }
        if late {
            self.undecided.retain(|_, left| *left + LATE_SCAN > now);
        }
        self.publish(now);
    }

    fn requests(&mut self, now: Instant) {
        for req in Request::take_all(&self.cfg.fim_dir()) {
            let res = self.request(&req, now);
            if let Err(e) = &res {
                log::warn!("fim: request {} refused: {e}", req.id);
            }
            self.last_request = Some(RequestResult {
                id: req.id,
                ok: res.is_ok(),
                message: res.unwrap_or_else(|e| e),
            });
        }
        self.publish(now);
    }

    fn append_one(&mut self, r: Record) -> Result<(), String> {
        self.baseline.append(vec![r]).map(|_| ()).map_err(|e| {
            if self.baseline.ok() {
                self.write_failed("the baseline", &e.to_string());
            }
            e.to_string()
        })
    }

    fn request(&mut self, req: &Request, now: Instant) -> Result<String, String> {
        match &req.action {
            RequestAction::Scan { set } => {
                let only = match set {
                    Some(id) => Some(
                        self.watch
                            .index_of(id)
                            .ok_or_else(|| format!("no watch set `{id}`"))?,
                    ),
                    None => None,
                };
                let before = self.c.events;
                self.scan(only, true, false)?;
                Ok(format!("scanned; {} events", self.c.events - before))
            }
            RequestAction::Accept { event_ids } => {
                // All or nothing: one unknown id and nothing is accepted.
                let open: Vec<String> = self
                    .baseline
                    .open_findings()
                    .iter()
                    .filter_map(|r| r.event_id.clone())
                    .collect();
                if event_ids.is_empty() {
                    return Err("no finding named".to_owned());
                }
                if let Some(id) = event_ids.iter().find(|id| !open.contains(id)) {
                    return Err(format!("{id} is not an open finding; nothing accepted"));
                }
                let mut r = Record::new(RecordKind::Accept, self.now());
                r.accepts.clone_from(event_ids);
                r.accepted_by = Some(req.by);
                self.append_one(r)?;
                Ok(format!("accepted {} findings", event_ids.len()))
            }
            RequestAction::AcceptTxn { txn } => {
                let n = self
                    .baseline
                    .open_findings()
                    .iter()
                    .filter(|r| r.txn.as_ref() == Some(txn))
                    .count();
                if n == 0 {
                    return Err(format!("no open finding belongs to transaction {txn}"));
                }
                let mut r = Record::new(RecordKind::Accept, self.now());
                r.txn = Some(txn.clone());
                r.accepted_by = Some(req.by);
                self.append_one(r)?;
                Ok(format!("accepted {n} findings"))
            }
            RequestAction::RebuildAfterBreak { finding } => {
                if self.broken_finding.as_ref() != Some(finding) {
                    return Err(match &self.broken_finding {
                        Some(id) => format!("the break is finding {id}, not {finding}"),
                        None => "the baseline is not broken".to_owned(),
                    });
                }
                self.baseline
                    .rebuild(finding, req.by)
                    .map_err(|e| e.to_string())?;
                self.broken_finding = None;
                self.adopt_after_rebuild = true;
                self.rescan(now, None);
                Ok("the baseline chain was restarted".to_owned())
            }
            RequestAction::Apply => {
                let dir = self.cfg.fim_dir();
                let pending = dir.join(PENDING);
                let text = fs::read_to_string(&pending)
                    .map_err(|e| format!("reading {}: {e}", pending.display()))?;
                watch::parse(&text).map_err(|e| e.to_string())?;
                let active = dir.join(watch::ACTIVE);
                secure::write_atomic(&active, text.as_bytes())
                    .map_err(|e| format!("writing {}: {e}", active.display()))?;
                let _ = fs::remove_file(&pending);
                let (w, digest, err) = load_watch(&self.cfg, self.opts.built_ins);
                (self.watch, self.digest, self.watch_error) = (w, digest, err);
                // The new active file is what root asked for, not a finding.
                if let Some(obs) = self.read(&active, self.cfg.fim_max_hash_bytes)
                    && let Some(mut j) =
                        self.judge_obs(obs, FimOp::Reconcile, None, None, None, true)
                {
                    j.record.verdict = Some(FimVerdict::AdoptedInitial);
                    j.record.rule = None;
                    j.record.accepted_by = Some(req.by);
                    j.emit = None;
                    self.commit(vec![j]);
                }
                self.rescan(now, None);
                Ok(format!("watching {} sets", self.watch.set.len()))
            }
        }
    }

    fn state(&self) -> &'static str {
        if !self.started {
            "reconciling"
        } else if !self.dirty.is_clean()
            || self.shared.dirty_all.load(Ordering::Relaxed)
            || self.late.is_some()
            // What was seen is not in the baseline on disk: after a
            // crash only a scan would find it again.
            || !self.unwritten.is_empty()
        {
            "dirty"
        } else {
            match self.opts.capture {
                Capture::Hooks => "covered",
                Capture::ScanOnly => "scan_only",
            }
        }
    }

    pub fn status(&self, now: Instant) -> FimStatus {
        FimStatus {
            state: self.state().to_owned(),
            capture: self.opts.capture.as_str().to_owned(),
            close_observer: self.opts.close_observer.clone(),
            mode: self.cfg.fim_mode,
            watched_files: self.c.watched_files,
            watched_dirs: self.c.watched_dirs,
            dirty_roots: self.dirty.roots.len() as u64 + u64::from(self.dirty.all),
            lost: self.shared.lost(),
            hash_backlog: self.settler.len() as u64,
            oldest_settle_ms: self
                .settler
                .oldest_age(now)
                .map_or(0, |d| d.as_millis() as u64),
            expired_opens: self.settler.expired_opens(),
            hasher_bytes_per_s: self.cfg.fim_hash_bytes_per_s,
            hasher_idle: self.hasher_idle,
            skipped_by_size: self.c.skipped_by_size,
            unreadable: self.c.unreadable,
            too_deep: self.c.too_deep,
            entries_discarded: self.c.entries_discarded,
            noop: self.c.noop,
            repeats: self.c.repeats,
            weak_accepts: self.c.weak_accepts,
            findings_open: self.baseline.open_findings().len() as u64
                + self.unwritten.iter().filter(|r| r.is_finding()).count() as u64
                + u64::from(self.broken_finding.is_some()),
            events: self.c.events,
            scans: self.c.scans,
            watch_overflow: self.c.watch_overflow,
            watch_error: self.watch_error.clone(),
            truth_errors: self.c.truth_errors,
            truth_sources: truth::states(&self.sources),
            state_write_errors: self.c.state_write_errors,
            unwritten: self.unwritten.len() as u64,
            held: self.c.held,
            baseline_ok: self.baseline.ok(),
            baseline_head: self.baseline.head().map(|h| FimHead {
                seq: h.seq,
                sha256: h.sha256,
            }),
            broken_finding: self.broken_finding.clone(),
            last_reconcile: self.last_reconcile,
            last_request: self.last_request.clone(),
        }
    }

    fn publish(&self, now: Instant) {
        *lock(&self.shared.status) = self.status(now);
    }

    fn run(mut self, rx: &Receiver<FimMsg>) {
        self.hasher_idle = hasher::set_idle_priority()
            .inspect_err(|e| log::warn!("fim: the worker does not run at idle priority: {e}"))
            .is_ok();
        self.start(Instant::now());
        while !self.shared.stop.load(Ordering::Relaxed) {
            match rx.recv_timeout(POLL) {
                Ok(first) => {
                    let mut next = Some(first);
                    let mut n = 0;
                    while let Some(msg) = next {
                        if !self.handle(msg, Instant::now()) {
                            return;
                        }
                        n += 1;
                        next = (n < 1024).then(|| rx.try_recv().ok()).flatten();
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.tick(Instant::now());
        }
    }
}

/// Starts the worker. `events` is the pipeline's event sender: the worker must
/// be shut down ([`FimHandle::shutdown`]) before the pipeline. Where no process
/// can be started for it, it is a thread of the daemon, and `clock` is its own.
pub fn spawn(
    handle: &FimHandle,
    rx: Receiver<FimMsg>,
    cfg: &Config,
    events: SyncSender<Event>,
    clock: Arc<dyn Clock>,
    opts: Options,
    maps: Option<FimMaps>,
) -> io::Result<()> {
    let (cfg, shared) = (cfg.clone(), handle.shared.clone());
    *lock(&handle.shared.status) = FimStatus {
        state: "reconciling".to_owned(),
        capture: opts.capture.as_str().to_owned(),
        close_observer: opts.close_observer.clone(),
        mode: cfg.fim_mode,
        ..FimStatus::default()
    };
    let t = thread::Builder::new()
        .name("trueroot-fim".into())
        .spawn(move || {
            if let Err(e) = helper::own_procfs() {
                log::warn!("fim: no helper process: {e}; a user can hold up the worker and a stop");
            } else {
                let io = maps.map(FimMaps::into_io);
                let maps = io.is_some();
                let setup = apart::Setup { cfg, opts, maps };
                return apart::relay(&setup, &rx, &events, &shared, io);
            }
            let mut w = Worker::new(&cfg, events, clock, shared, opts, Instant::now());
            if let Some(m) = maps {
                w.set_maps(m);
            }
            w.run(&rx);
        })?;
    *lock(&handle.shared.thread) = Some(t);
    Ok(())
}

#[cfg(test)]
mod tests;
