//! The file-integrity baseline: a hash-chained JSON-lines log (plan D7).

//!
//! Each line is `<64 hex> <json>\n`; the hex is SHA-256 over the previous
//! line's hex (as ASCII) followed by the JSON bytes. Segments are named
//! `baseline-<first seq, 20 digits>.log`; `head` holds `<seq> <hex>\n` and is
//! written after the segment is synced. Sequence numbers start at 1.
//!
//! A new segment starts with a snapshot: one record per path the baseline
//! knows and per open finding, so the newest segment alone gives the whole
//! state and older ones can be deleted. The first record of every segment
//! names the hash it chains from (`prev`), so a segment verifies without its
//! predecessor.
//!
//! What the chain proves: nobody changed, removed or reordered records
//! without also rewriting every later hash and the head. Someone with root
//! who rewrites all of it consistently is not detected (see
//! `docs/limitations.md`).

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use trueroot_events::{FimState, FimTruth, FimVerdict};

use crate::secure;

/// A segment at least this large is closed before the next batch.
pub const SEGMENT_BYTES: u64 = 16 << 20;
/// Segments kept; older ones are deleted at rotation.
pub const SEGMENTS_KEPT: usize = 4;

const HEAD: &str = "head";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// The state of one path after a change (or after its deletion).
    State,
    /// A person accepted the findings in `accepts`, or every open finding
    /// of `txn`.
    Accept,
    /// A copy of an earlier `State` record at the start of a segment.
    Snapshot,
    /// The chain was restarted after a break; `accepts` names the
    /// `fim.baseline_broken` finding and `accepted_by` who did it.
    Rebuild,
    /// The path is no longer watched and its state is dropped.
    Forget,
}

/// One baseline record. `seq` and `prev` are assigned by
/// [`Baseline::append`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Wire", try_from = "Wire")]
pub struct Record {
    pub seq: u64,
    pub ts: Timestamp,
    pub kind: RecordKind,
    /// The watched path's bytes; empty for `Accept` and `Rebuild`.
    pub path: Vec<u8>,
    /// The state after the change. The hash is always stored here, also for
    /// a `redact` set: this file is root-only.
    pub state: Option<FimState>,
    pub deleted: bool,
    pub verdict: Option<FimVerdict>,
    pub rule: Option<String>,
    pub truth: Option<FimTruth>,
    /// The `event.id` of the event that reported this record.
    pub event_id: Option<String>,
    pub txn: Option<String>,
    pub accepts: Vec<String>,
    /// The uid that asked for an `Accept` or `Rebuild`.
    pub accepted_by: Option<u32>,
    pub redacted: bool,
    /// What `stat` said when the state was read; a scan hashes a file again
    /// only when this differs.
    pub stat: Option<Stamp>,
    /// The hash this record chains from; set on a segment's first record.
    pub prev: Option<String>,
}

impl Record {
    /// An empty record of `kind`.
    pub fn new(kind: RecordKind, ts: Timestamp) -> Self {
        Self {
            seq: 0,
            ts,
            kind,
            path: Vec::new(),
            state: None,
            deleted: false,
            verdict: None,
            rule: None,
            truth: None,
            event_id: None,
            txn: None,
            accepts: Vec::new(),
            accepted_by: None,
            redacted: false,
            stat: None,
            prev: None,
        }
    }

    pub fn is_finding(&self) -> bool {
        self.verdict.is_some_and(FimVerdict::is_finding)
    }
}

/// `Record` on disk: `path` as a string when that is lossless and holds no
/// control character, else `path_hex`.
#[derive(Serialize, Deserialize)]
struct Wire {
    seq: u64,
    ts: Timestamp,
    kind: RecordKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<FimState>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verdict: Option<FimVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    truth: Option<FimTruth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    txn: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    accepts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted_by: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stat: Option<Stamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev: Option<String>,
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16)?;
            let lo = (p[1] as char).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

impl From<Record> for Wire {
    fn from(r: Record) -> Self {
        let (path, path_hex) = match String::from_utf8(r.path) {
            Ok(s) if s.is_empty() => (None, None),
            Ok(s) if !s.chars().any(char::is_control) => (Some(s), None),
            Ok(s) => (None, Some(to_hex(s.as_bytes()))),
            Err(e) => (None, Some(to_hex(e.as_bytes()))),
        };
        Self {
            seq: r.seq,
            ts: r.ts,
            kind: r.kind,
            path,
            path_hex,
            state: r.state,
            deleted: r.deleted,
            verdict: r.verdict,
            rule: r.rule,
            truth: r.truth,
            event_id: r.event_id,
            txn: r.txn,
            accepts: r.accepts,
            accepted_by: r.accepted_by,
            redacted: r.redacted,
            stat: r.stat,
            prev: r.prev,
        }
    }
}

impl TryFrom<Wire> for Record {
    type Error = String;

    fn try_from(w: Wire) -> Result<Self, String> {
        let path = match (w.path, w.path_hex) {
            (Some(_), Some(_)) => return Err("both path and path_hex".into()),
            (Some(s), None) => s.into_bytes(),
            (None, Some(h)) => from_hex(&h).ok_or("path_hex is not hex")?,
            (None, None) => Vec::new(),
        };
        Ok(Self {
            seq: w.seq,
            ts: w.ts,
            kind: w.kind,
            path,
            state: w.state,
            deleted: w.deleted,
            verdict: w.verdict,
            rule: w.rule,
            truth: w.truth,
            event_id: w.event_id,
            txn: w.txn,
            accepts: w.accepts,
            accepted_by: w.accepted_by,
            redacted: w.redacted,
            stat: w.stat,
            prev: w.prev,
        })
    }
}

/// The inode and times a state was read at. Times are nanoseconds since the
/// epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stamp {
    pub dev: u64,
    pub ino: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

/// The newest record: its sequence number and line hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub seq: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// The record that should have sequence number `seq` is missing or does
    /// not hash to what its line says.
    #[error("the baseline chain breaks at record {seq}: {why}")]
    Break { seq: u64, why: String },
    /// `head` names a record the log does not hold: the log was cut short.
    #[error("the baseline head names record {head} but the log ends at {log}")]
    HeadAhead { head: u64, log: u64 },
    #[error("baseline i/o: {0}")]
    Io(String),
}

fn io_err(what: &str, path: &Path, e: &io::Error) -> ChainError {
    ChainError::Io(format!("{what} {}: {e}", path.display()))
}

fn chain_hash(prev: &str, json: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(json);
    to_hex(&h.finalize())
}

fn segment_name(first_seq: u64) -> String {
    format!("baseline-{first_seq:020}.log")
}

/// The segments in `dir`, oldest first, with the sequence number each is
/// named for.
pub fn segments(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let Some(digits) = name
            .to_str()
            .and_then(|n| n.strip_prefix("baseline-"))
            .and_then(|n| n.strip_suffix(".log"))
        else {
            continue;
        };
        if digits.len() == 20
            && let Ok(seq) = digits.parse::<u64>()
        {
            out.push((seq, e.path()));
        }
    }
    out.sort();
    Ok(out)
}

/// The replayed state: the newest record per path and the open findings.
#[derive(Default)]
struct View {
    cur: BTreeMap<Vec<u8>, Record>,
    /// Open findings by the sequence number of their record.
    open: BTreeMap<u64, Record>,
}

impl View {
    fn apply(&mut self, r: &Record) {
        if !r.accepts.is_empty() {
            self.open
                .retain(|_, f| !f.event_id.as_ref().is_some_and(|id| r.accepts.contains(id)));
        }
        match r.kind {
            RecordKind::Accept => {
                if let Some(txn) = &r.txn {
                    self.open.retain(|_, f| f.txn.as_ref() != Some(txn));
                }
            }
            RecordKind::Rebuild => {}
            RecordKind::Forget => {
                self.cur.remove(&r.path);
            }
            RecordKind::State | RecordKind::Snapshot => {
                if r.is_finding() {
                    // A snapshot copy replaces the record it copies.
                    self.open.retain(|_, f| f.event_id != r.event_id);
                    let closed = r.event_id.as_ref().is_some_and(|id| r.accepts.contains(id));
                    if !closed {
                        self.open.insert(r.seq, r.clone());
                    }
                } else if r.verdict.is_some() {
                    self.open.retain(|_, f| {
                        !(f.path == r.path && f.state == r.state && f.deleted == r.deleted)
                    });
                }
                self.cur.insert(r.path.clone(), r.clone());
            }
        }
    }

    /// The records a new segment starts with, in their original order.
    fn snapshot(&self, ts: Timestamp) -> Vec<Record> {
        let mut all: BTreeMap<u64, &Record> = self.cur.values().map(|r| (r.seq, r)).collect();
        all.extend(self.open.iter().map(|(seq, r)| (*seq, r)));
        all.into_iter()
            .map(|(seq, r)| {
                let mut copy = r.clone();
                copy.kind = RecordKind::Snapshot;
                copy.ts = ts;
                copy.accepts.clear();
                if r.is_finding()
                    && !self.open.contains_key(&seq)
                    && let Some(id) = &r.event_id
                {
                    // Closed already: the copy closes itself on replay.
                    copy.accepts.push(id.clone());
                }
                copy
            })
            .collect()
    }
}

/// The newest segment and the length of its valid part.
struct Tail {
    path: PathBuf,
    good_len: u64,
}

struct Replay {
    view: View,
    head: Option<Head>,
    /// The larger of the log's last sequence number and the head file's.
    seq_max: u64,
    tail: Option<Tail>,
    err: Option<ChainError>,
}

fn read_head(dir: &Path) -> Result<Option<Head>, ChainError> {
    let path = dir.join(HEAD);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("reading", &path, &e)),
    };
    let bad = || ChainError::Break {
        seq: 0,
        why: "the head file is malformed".into(),
    };
    let (seq, hex) = text
        .strip_suffix('\n')
        .and_then(|t| t.split_once(' '))
        .ok_or_else(bad)?;
    let seq = seq.parse::<u64>().map_err(|_| bad())?;
    if hex.len() != 64 || from_hex(hex).is_none() {
        return Err(bad());
    }
    Ok(Some(Head {
        seq,
        sha256: hex.to_owned(),
    }))
}

/// Checks one line against the chain. `prev` is `None` for the first line of
/// the oldest segment, which is anchored by its own `prev` field.
fn check_line(line: &[u8], prev: Option<&str>, expected: u64) -> Result<(Record, String), String> {
    if line.len() < 66 || line[64] != b' ' {
        return Err("not a record line".into());
    }
    let hex = std::str::from_utf8(&line[..64]).map_err(|_| "the hash is not text")?;
    let json = &line[65..];
    let rec: Record = serde_json::from_slice(json).map_err(|e| format!("not a record: {e}"))?;
    if rec.seq != expected {
        return Err(format!("found record {} instead", rec.seq));
    }
    let from = match (prev, &rec.prev) {
        (Some(p), Some(named)) if p != named => {
            return Err("the segment does not chain from the one before it".into());
        }
        (Some(p), _) => p,
        (None, Some(named)) => named.as_str(),
        (None, None) => return Err("the first record names no hash to chain from".into()),
    };
    if chain_hash(from, json) != hex {
        return Err("the record does not match its hash".into());
    }
    Ok((rec, hex.to_owned()))
}

fn replay(dir: &Path) -> Replay {
    let mut out = Replay {
        view: View::default(),
        head: None,
        seq_max: 0,
        tail: None,
        err: None,
    };
    let segs = match segments(dir) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            out.err = Some(io_err("listing", dir, &e));
            return out;
        }
    };
    let head_file = match read_head(dir) {
        Ok(h) => h,
        Err(e) => {
            out.err = Some(e);
            None
        }
    };
    out.seq_max = head_file.as_ref().map_or(0, |h| h.seq);
    let head_seq = out.seq_max;

    let mut prev: Option<String> = None;
    let mut last = 0u64;
    let mut brk: Option<ChainError> = None;
    'segments: for (i, (first, path)) in segs.iter().enumerate() {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                brk = Some(io_err("reading", path, &e));
                break;
            }
        };
        let mut off = 0usize;
        let mut tail = Tail {
            path: path.clone(),
            good_len: 0,
        };
        while off < bytes.len() {
            let expected = if prev.is_none() { *first } else { last + 1 };
            if off == 0 && prev.is_some() && *first != expected {
                brk = Some(ChainError::Break {
                    seq: expected,
                    why: format!("the next segment starts at record {first}"),
                });
                break 'segments;
            }
            let Some(n) = bytes[off..].iter().position(|b| *b == b'\n') else {
                // A line the daemon was still writing when it died, unless
                // the head says it was finished.
                if i + 1 != segs.len() || expected <= head_seq {
                    brk = Some(ChainError::Break {
                        seq: expected,
                        why: "the record is incomplete".into(),
                    });
                    break 'segments;
                }
                break;
            };
            match check_line(&bytes[off..off + n], prev.as_deref(), expected) {
                Ok((rec, hex)) => {
                    if head_file
                        .as_ref()
                        .is_some_and(|h| h.seq == rec.seq && h.sha256 != hex)
                    {
                        brk = Some(ChainError::Break {
                            seq: rec.seq,
                            why: "the head file names a different hash".into(),
                        });
                        break 'segments;
                    }
                    out.view.apply(&rec);
                    last = rec.seq;
                    prev = Some(hex);
                    off += n + 1;
                    tail.good_len = off as u64;
                }
                Err(why) => {
                    brk = Some(ChainError::Break { seq: expected, why });
                    break 'segments;
                }
            }
        }
        out.tail = Some(tail);
    }
    out.seq_max = out.seq_max.max(last);
    out.head = prev.map(|sha256| Head { seq: last, sha256 });
    if out.err.is_none() {
        out.err = brk.or_else(|| {
            (head_seq > last).then_some(ChainError::HeadAhead {
                head: head_seq,
                log: last,
            })
        });
    }
    out
}

/// Verifies the chain in `dir` without keeping state or writing anything.
/// An empty or absent baseline verifies, with sequence number 0.
pub fn verify(dir: &Path) -> Result<Head, ChainError> {
    let r = replay(dir);
    match r.err {
        Some(e) => Err(e),
        None => Ok(r.head.unwrap_or(Head {
            seq: 0,
            sha256: GENESIS.to_owned(),
        })),
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn private_file(path: &Path, create: bool) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(create)
        .mode(FILE_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn write_head(dir: &Path, head: &Head) -> io::Result<()> {
    let tmp = dir.join(".head.tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    f.write_all(format!("{} {}\n", head.seq, head.sha256).as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, dir.join(HEAD))?;
    sync_dir(dir)
}

/// The baseline, replayed into memory, with the one writer of its log.
pub struct Baseline {
    dir: PathBuf,
    segment_bytes: u64,
    view: View,
    head: Option<Head>,
    seq_max: u64,
    tail: Option<Tail>,
    err: Option<ChainError>,
    read_only: bool,
}

impl Baseline {
    /// Opens (creating it 0700) the baseline in `dir` and replays it. On an
    /// error the value holds the last valid prefix and refuses appends until
    /// [`Baseline::rebuild`].
    pub fn open(dir: &Path) -> (Self, Result<(), ChainError>) {
        Self::open_with(dir, SEGMENT_BYTES)
    }

    /// [`Baseline::open`] with another rotation size.
    pub fn open_with(dir: &Path, segment_bytes: u64) -> (Self, Result<(), ChainError>) {
        let prepared = Self::prepare(dir);
        let mut b = Self::load(dir, segment_bytes, false);
        if let Err(e) = prepared {
            b.err = Some(io_err("preparing", dir, &e));
        } else if b.err.is_none()
            && let Some(t) = &b.tail
            && let Err(e) = Self::cut(t)
        {
            b.err = Some(io_err("truncating", &t.path, &e));
        }
        let r = b.err.clone().map_or(Ok(()), Err);
        (b, r)
    }

    /// Replays `dir` for reading only: nothing is created or repaired and
    /// appends are refused.
    pub fn read(dir: &Path) -> (Self, Result<(), ChainError>) {
        let b = Self::load(dir, SEGMENT_BYTES, true);
        let r = b.err.clone().map_or(Ok(()), Err);
        (b, r)
    }

    fn load(dir: &Path, segment_bytes: u64, read_only: bool) -> Self {
        let r = replay(dir);
        Self {
            dir: dir.to_owned(),
            segment_bytes,
            view: r.view,
            head: r.head,
            seq_max: r.seq_max,
            tail: r.tail,
            err: r.err,
            read_only,
        }
    }

    fn prepare(dir: &Path) -> io::Result<()> {
        // SAFETY: geteuid(2) cannot fail.
        secure::ensure_dir(dir, unsafe { libc::geteuid() })?;
        if fs::metadata(dir)?.mode() & 0o7777 != DIR_MODE {
            fs::set_permissions(dir, Permissions::from_mode(DIR_MODE))?;
        }
        Ok(())
    }

    /// Drops whatever follows the valid part of the newest segment.
    fn cut(t: &Tail) -> io::Result<()> {
        let f = private_file(&t.path, false)?;
        if f.metadata()?.len() != t.good_len {
            f.set_len(t.good_len)?;
            f.sync_all()?;
        }
        Ok(())
    }

    /// True while the chain verified and no rebuild is needed.
    pub fn ok(&self) -> bool {
        self.err.is_none()
    }

    /// Why the baseline is not [`Baseline::ok`].
    pub fn error(&self) -> Option<&ChainError> {
        self.err.as_ref()
    }

    pub fn head(&self) -> Option<Head> {
        self.head.clone()
    }

    /// True when the baseline has never held a record.
    pub fn is_empty(&self) -> bool {
        self.head.is_none() && self.view.cur.is_empty()
    }

    /// The newest record for `path`. A deleted path still has one
    /// (`deleted`); a forgotten or never-seen path has none.
    pub fn current(&self, path: &[u8]) -> Option<&Record> {
        self.view.cur.get(path)
    }

    /// The newest record of every path, in path order.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.view.cur.values()
    }

    /// Findings nobody accepted and no later clean record of the same state
    /// closed, oldest first.
    pub fn open_findings(&self) -> Vec<&Record> {
        self.view.open.values().collect()
    }

    /// Appends `recs` in order, assigning their sequence numbers, syncs the
    /// segment and then writes the head. Nothing is applied on an error.
    pub fn append(&mut self, recs: Vec<Record>) -> Result<Head, ChainError> {
        if let Some(e) = &self.err {
            return Err(e.clone());
        }
        let from = self.head.clone().unwrap_or(Head {
            seq: 0,
            sha256: GENESIS.to_owned(),
        });
        let rotate = self
            .tail
            .as_ref()
            .is_none_or(|t| t.good_len >= self.segment_bytes);
        self.write(recs, rotate, from)
    }

    /// Restarts the chain after a break: the unverifiable segments are set
    /// aside as `*.broken`, and a new segment records who rebuilt, for which
    /// `fim.baseline_broken` finding, followed by the valid prefix.
    pub fn rebuild(&mut self, finding: &str, by: u32) -> Result<Head, ChainError> {
        match &self.err {
            None => return Err(ChainError::Io("the baseline is not broken".into())),
            Some(e @ ChainError::Io(_)) => return Err(e.clone()),
            Some(_) => {}
        }
        if self.read_only {
            return Err(ChainError::Io("the baseline is open read-only".into()));
        }
        let segs = segments(&self.dir).map_err(|e| io_err("listing", &self.dir, &e))?;
        for (_, p) in segs {
            let mut to = p.clone().into_os_string();
            to.push(".broken");
            fs::rename(&p, &to).map_err(|e| io_err("setting aside", &p, &e))?;
        }
        let rec = Record {
            accepts: vec![finding.to_owned()],
            accepted_by: Some(by),
            ..Record::new(RecordKind::Rebuild, Timestamp::now())
        };
        let from = Head {
            seq: self.seq_max,
            sha256: GENESIS.to_owned(),
        };
        let broken = self.err.take();
        self.tail = None;
        self.write(vec![rec], true, from).inspect_err(|_| {
            self.err = broken;
        })
    }

    fn write(&mut self, recs: Vec<Record>, rotate: bool, from: Head) -> Result<Head, ChainError> {
        if self.read_only {
            return Err(ChainError::Io("the baseline is open read-only".into()));
        }
        let Some(first) = recs.first() else {
            return Err(ChainError::Io("nothing to append".into()));
        };
        if recs.iter().any(|r| r.is_finding() && r.event_id.is_none()) {
            return Err(ChainError::Io("a finding record needs an event id".into()));
        }
        let rebuild = first.kind == RecordKind::Rebuild;
        let mut all = Vec::new();
        if rotate && !rebuild {
            all = self.view.snapshot(first.ts);
        }
        let ts = first.ts;
        all.extend(recs);
        if rebuild {
            all.extend(self.view.snapshot(ts));
        }

        let mut seq = from.seq;
        let mut prev = from.sha256;
        let mut buf = Vec::new();
        for (i, r) in all.iter_mut().enumerate() {
            seq += 1;
            r.seq = seq;
            r.prev = (rotate && i == 0).then(|| prev.clone());
            let json = serde_json::to_vec(r).map_err(|e| ChainError::Io(e.to_string()))?;
            prev = chain_hash(&prev, &json);
            buf.extend_from_slice(prev.as_bytes());
            buf.push(b' ');
            buf.extend_from_slice(&json);
            buf.push(b'\n');
        }
        let head = Head { seq, sha256: prev };

        let tail = match (&self.tail, rotate) {
            (Some(t), false) => Tail {
                path: t.path.clone(),
                good_len: t.good_len,
            },
            _ => Tail {
                path: self.dir.join(segment_name(from.seq + 1)),
                good_len: 0,
            },
        };
        let put = || -> io::Result<()> {
            let mut f = private_file(&tail.path, rotate)?;
            // A failed batch may have left bytes behind.
            if f.metadata()?.len() != tail.good_len {
                f.set_len(tail.good_len)?;
            }
            f.write_all(&buf)?;
            f.sync_all()?;
            if rotate {
                sync_dir(&self.dir)?;
            }
            Ok(())
        };
        put().map_err(|e| io_err("writing", &tail.path, &e))?;
        write_head(&self.dir, &head).map_err(|e| io_err("writing the head in", &self.dir, &e))?;

        if rebuild {
            // The copies replace the records they were made from.
            let mut view = View::default();
            for r in &all {
                view.apply(r);
            }
            self.view = view;
        } else {
            for r in &all {
                self.view.apply(r);
            }
        }
        self.head = Some(head.clone());
        self.seq_max = seq;
        self.tail = Some(Tail {
            path: tail.path,
            good_len: tail.good_len + buf.len() as u64,
        });
        if rotate && let Ok(segs) = segments(&self.dir) {
            let extra = segs.len().saturating_sub(SEGMENTS_KEPT);
            for (_, p) in &segs[..extra] {
                let _ = fs::remove_file(p);
            }
        }
        Ok(head)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn ts() -> Timestamp {
        Timestamp::from_second(1_800_000_000).unwrap()
    }

    fn state(sha: &str) -> FimState {
        FimState {
            sha256: Some(sha.repeat(64)),
            r#type: Some("file".into()),
            mode: Some("0644".into()),
            size: Some(3),
            ..FimState::default()
        }
    }

    fn rec(path: &[u8], sha: &str, verdict: FimVerdict) -> Record {
        Record {
            path: path.to_vec(),
            state: Some(state(sha)),
            verdict: Some(verdict),
            ..Record::new(RecordKind::State, ts())
        }
    }

    fn finding(path: &[u8], sha: &str, id: &str) -> Record {
        Record {
            event_id: Some(id.into()),
            rule: Some("fim.unexpected_change".into()),
            ..rec(path, sha, FimVerdict::Finding)
        }
    }

    fn accept(ids: &[&str]) -> Record {
        Record {
            accepts: ids.iter().map(|s| (*s).to_owned()).collect(),
            accepted_by: Some(1000),
            ..Record::new(RecordKind::Accept, ts())
        }
    }

    /// Five records, one per append, paths `p1`..`p5`.
    fn five(dir: &Path) -> Head {
        let (mut b, r) = Baseline::open(dir);
        r.unwrap();
        let mut head = None;
        for i in 1..=5 {
            let p = format!("/w/p{i}");
            head = Some(
                b.append(vec![rec(p.as_bytes(), "a", FimVerdict::AdoptedInitial)])
                    .unwrap(),
            );
        }
        head.unwrap()
    }

    fn only_segment(dir: &Path) -> PathBuf {
        let s = segments(dir).unwrap();
        assert_eq!(s.len(), 1, "{s:?}");
        s[0].1.clone()
    }

    fn lines(p: &Path) -> Vec<String> {
        fs::read_to_string(p)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn put_lines(p: &Path, l: &[String]) {
        let mut s = l.join("\n");
        s.push('\n');
        fs::write(p, s).unwrap();
    }

    fn open_ids(b: &Baseline) -> Vec<String> {
        b.open_findings()
            .iter()
            .map(|r| r.event_id.clone().unwrap())
            .collect()
    }

    #[test]
    fn append_then_replay_gives_current_state() {
        let d = tempfile::tempdir().unwrap();
        let (mut b, r) = Baseline::open(d.path());
        r.unwrap();
        assert!(b.ok() && b.head().is_none() && b.is_empty());
        let h1 = b
            .append(vec![
                rec(b"/w/a", "a", FimVerdict::AdoptedInitial),
                rec(b"/w/b", "b", FimVerdict::AdoptedInitial),
            ])
            .unwrap();
        assert_eq!(h1.seq, 2);
        let h2 = b
            .append(vec![rec(b"/w/a", "c", FimVerdict::AcceptedPkg)])
            .unwrap();
        assert_eq!(h2.seq, 3);
        assert_ne!(h1.sha256, h2.sha256);
        let gone = Record {
            state: None,
            deleted: true,
            ..rec(b"/w/b", "b", FimVerdict::AcceptedPkg)
        };
        let h3 = b.append(vec![gone]).unwrap();
        drop(b);

        let (b, r) = Baseline::open(d.path());
        r.unwrap();
        assert_eq!(b.head(), Some(h3.clone()));
        let a = b.current(b"/w/a").unwrap();
        assert_eq!((a.seq, a.state.clone()), (3, Some(state("c"))));
        assert!(b.current(b"/w/b").unwrap().deleted);
        assert!(b.current(b"/w/none").is_none());
        assert_eq!(b.records().count(), 2);
        assert_eq!(verify(d.path()).unwrap(), h3);
        assert_eq!(
            fs::read_to_string(d.path().join("head")).unwrap(),
            format!("{} {}\n", h3.seq, h3.sha256)
        );
    }

    #[test]
    fn chain_break_is_found_at_each_position() {
        // Flip one byte in record 0, a middle record and the last record.
        for i in [0usize, 2, 4] {
            let d = tempfile::tempdir().unwrap();
            five(d.path());
            let seg = only_segment(d.path());
            let mut l = lines(&seg);
            let name = format!("p{}", i + 1);
            assert!(l[i].contains(&name));
            l[i] = l[i].replace(&name, "pX");
            put_lines(&seg, &l);

            let want = i as u64 + 1;
            let (mut b, r) = Baseline::open(d.path());
            assert!(
                matches!(r, Err(ChainError::Break { seq, .. }) if seq == want),
                "{i}: {r:?}"
            );
            assert!(!b.ok());
            assert!(matches!(verify(d.path()), Err(ChainError::Break { seq, .. }) if seq == want));
            // The valid prefix is served.
            for j in 1..=5u64 {
                let p = format!("/w/p{j}");
                assert_eq!(b.current(p.as_bytes()).is_some(), j < want, "{i} {j}");
            }
            assert!(
                b.append(vec![rec(b"/w/z", "a", FimVerdict::AdoptedInitial)])
                    .is_err()
            );
        }

        // Delete a middle line.
        let d = tempfile::tempdir().unwrap();
        five(d.path());
        let seg = only_segment(d.path());
        let mut l = lines(&seg);
        l.remove(2);
        put_lines(&seg, &l);
        let (b, r) = Baseline::open(d.path());
        assert!(matches!(r, Err(ChainError::Break { seq: 3, .. })), "{r:?}");
        assert!(b.current(b"/w/p2").is_some() && b.current(b"/w/p4").is_none());
    }

    #[test]
    fn head_ahead_of_log_is_a_break() {
        let d = tempfile::tempdir().unwrap();
        five(d.path());
        let seg = only_segment(d.path());
        let mut l = lines(&seg);
        l.pop();
        put_lines(&seg, &l);
        let (b, r) = Baseline::open(d.path());
        assert_eq!(r, Err(ChainError::HeadAhead { head: 5, log: 4 }));
        assert!(!b.ok());
        assert!(b.current(b"/w/p4").is_some());

        // Every segment gone, the head still there.
        fs::remove_file(&seg).unwrap();
        let (_, r) = Baseline::open(d.path());
        assert_eq!(r, Err(ChainError::HeadAhead { head: 5, log: 0 }));
    }

    #[test]
    fn head_with_the_wrong_hash_is_a_break() {
        let d = tempfile::tempdir().unwrap();
        five(d.path());
        fs::write(d.path().join("head"), format!("5 {}\n", "0".repeat(64))).unwrap();
        let (_, r) = Baseline::open(d.path());
        assert!(matches!(r, Err(ChainError::Break { seq: 5, .. })), "{r:?}");
    }

    #[test]
    fn head_behind_log_is_not_a_break() {
        let d = tempfile::tempdir().unwrap();
        let h5 = five(d.path());
        fs::remove_file(d.path().join("head")).unwrap();
        let (b, r) = Baseline::open(d.path());
        r.unwrap();
        assert_eq!(b.head(), Some(h5.clone()));
        drop(b);

        // An older head: the record it names is in the log with that hash.
        let seg = only_segment(d.path());
        let third = lines(&seg)[2].clone();
        fs::write(d.path().join("head"), format!("3 {}\n", &third[..64])).unwrap();
        let (mut b, r) = Baseline::open(d.path());
        r.unwrap();
        assert_eq!(b.head(), Some(h5));
        // And the next append continues the log.
        let h6 = b
            .append(vec![rec(b"/w/p6", "a", FimVerdict::AdoptedInitial)])
            .unwrap();
        assert_eq!(h6.seq, 6);
        assert_eq!(verify(d.path()).unwrap(), h6);
    }

    #[test]
    fn torn_tail_past_the_head_is_dropped() {
        let d = tempfile::tempdir().unwrap();
        let h5 = five(d.path());
        let seg = only_segment(d.path());
        let mut bytes = fs::read(&seg).unwrap();
        bytes.extend_from_slice(b"0123abcd {\"seq\":6,\"ts");
        fs::write(&seg, bytes).unwrap();
        assert_eq!(verify(d.path()).unwrap(), h5);
        let (mut b, r) = Baseline::open(d.path());
        r.unwrap();
        let h6 = b
            .append(vec![rec(b"/w/p6", "a", FimVerdict::AdoptedInitial)])
            .unwrap();
        assert_eq!(h6.seq, 6);
        assert_eq!(verify(d.path()).unwrap(), h6);
    }

    #[test]
    fn rotation_starts_with_chained_snapshot() {
        use sha2::{Digest, Sha256};
        let d = tempfile::tempdir().unwrap();
        let (mut b, r) = Baseline::open_with(d.path(), 4096);
        r.unwrap();
        let mut heads = Vec::new();
        let mut n = 0;
        while segments(d.path()).unwrap().len() < 2 {
            n += 1;
            let p = format!("/w/file-{n}");
            heads.push(
                b.append(vec![rec(p.as_bytes(), "a", FimVerdict::AdoptedInitial)])
                    .unwrap(),
            );
            assert!(n < 100);
        }
        let segs = segments(d.path()).unwrap();
        let old_head = &heads[heads.len() - 2];
        let first = lines(&segs[1].1)[0].clone();
        let (hex, json) = first.split_at(64);
        let json = &json[1..];
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(v["kind"], "snapshot");
        assert_eq!(v["seq"], old_head.seq + 1);
        assert_eq!(segs[1].0, old_head.seq + 1);
        assert_eq!(v["prev"], old_head.sha256.as_str());
        let mut h = Sha256::new();
        h.update(old_head.sha256.as_bytes());
        h.update(json.as_bytes());
        let want: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, want);

        // The oldest segment can go: the next one holds every path.
        fs::remove_file(&segs[0].1).unwrap();
        let head = verify(d.path()).unwrap();
        assert_eq!(&head, heads.last().unwrap());
        let (mut b, r) = Baseline::open_with(d.path(), 4096);
        r.unwrap();
        for i in 1..=n {
            let p = format!("/w/file-{i}");
            assert!(b.current(p.as_bytes()).is_some(), "{p}");
        }

        // Only the newest SEGMENTS_KEPT stay.
        for i in 0..400 {
            let p = format!("/w/file-{}", i % 7);
            let sha = ["a", "b", "c"][i % 3];
            b.append(vec![rec(p.as_bytes(), sha, FimVerdict::AcceptedPkg)])
                .unwrap();
        }
        assert_eq!(segments(d.path()).unwrap().len(), SEGMENTS_KEPT);
        let head = verify(d.path()).unwrap();
        assert_eq!(Some(head), b.head());
        drop(b);
        let (b, r) = Baseline::open_with(d.path(), 4096);
        r.unwrap();
        assert!(b.current(format!("/w/file-{n}").as_bytes()).is_some());
    }

    #[test]
    fn snapshot_keeps_open_findings_open_and_closed_ones_closed() {
        let d = tempfile::tempdir().unwrap();
        let (mut b, r) = Baseline::open_with(d.path(), 4096);
        r.unwrap();
        b.append(vec![
            finding(b"/w/x", "a", "ev-open-old"),
            finding(b"/w/x", "b", "ev-open-new"),
            finding(b"/w/y", "a", "ev-closed"),
        ])
        .unwrap();
        b.append(vec![accept(&["ev-closed"])]).unwrap();
        let start = segments(d.path()).unwrap().len();
        let mut i = 0;
        while segments(d.path()).unwrap().len() < start + 2 {
            i += 1;
            let p = format!("/w/fill-{}", i % 3);
            b.append(vec![rec(
                p.as_bytes(),
                ["a", "b"][i % 2],
                FimVerdict::AcceptedPkg,
            )])
            .unwrap();
        }
        let segs = segments(d.path()).unwrap();
        for (_, p) in &segs[..segs.len() - 1] {
            fs::remove_file(p).unwrap();
        }
        let (b, r) = Baseline::open_with(d.path(), 4096);
        r.unwrap();
        assert_eq!(open_ids(&b), ["ev-open-old", "ev-open-new"]);
        assert_eq!(b.current(b"/w/x").unwrap().state, Some(state("b")));
        assert_eq!(
            b.current(b"/w/y").unwrap().event_id.as_deref(),
            Some("ev-closed")
        );
    }

    #[test]
    fn appends_are_refused_after_break_until_rebuild() {
        let d = tempfile::tempdir().unwrap();
        five(d.path());
        let seg = only_segment(d.path());
        let mut l = lines(&seg);
        l[3] = l[3].replace("p4", "pX");
        put_lines(&seg, &l);
        let (mut b, r) = Baseline::open(d.path());
        assert!(r.is_err());
        let e = b
            .append(vec![rec(b"/w/z", "a", FimVerdict::AdoptedInitial)])
            .unwrap_err();
        assert!(matches!(e, ChainError::Break { seq: 4, .. }), "{e:?}");
        assert!(b.current(b"/w/z").is_none());

        let h = b.rebuild("ev-break", 0).unwrap();
        assert!(b.ok());
        assert_eq!(b.head(), Some(h));
        // The valid prefix survives the rebuild; the rest is gone.
        assert!(b.current(b"/w/p3").is_some() && b.current(b"/w/p4").is_none());
        let h = b
            .append(vec![rec(b"/w/z", "a", FimVerdict::AdoptedInitial)])
            .unwrap();
        assert_eq!(verify(d.path()).unwrap(), h);
        drop(b);
        let (b, r) = Baseline::open(d.path());
        r.unwrap();
        assert!(b.current(b"/w/p3").is_some() && b.current(b"/w/z").is_some());
    }

    #[test]
    fn rebuild_records_the_finding_id_and_who() {
        let d = tempfile::tempdir().unwrap();
        five(d.path());
        let seg = only_segment(d.path());
        let mut l = lines(&seg);
        l.pop();
        put_lines(&seg, &l);
        let (mut b, r) = Baseline::open(d.path());
        assert!(r.is_err());
        let h = b.rebuild("ev-break-7", 1234).unwrap();
        // Past the old head, so no sequence number is reused.
        assert!(h.seq > 5, "{}", h.seq);
        let segs = segments(d.path()).unwrap();
        assert_eq!(segs.len(), 1);
        let first = lines(&segs[0].1)[0].clone();
        let v: serde_json::Value = serde_json::from_str(&first[65..]).unwrap();
        assert_eq!(v["kind"], "rebuild");
        assert_eq!(v["accepts"][0], "ev-break-7");
        assert_eq!(v["accepted_by"], 1234);
        // The broken segment is kept for whoever investigates.
        assert!(
            fs::read_dir(d.path())
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().ends_with(".broken"))
        );
        // A healthy baseline is not rebuilt.
        assert!(b.rebuild("again", 0).is_err());
    }

    #[test]
    fn accept_closes_only_named_findings() {
        let d = tempfile::tempdir().unwrap();
        let (mut b, r) = Baseline::open(d.path());
        r.unwrap();
        let t = |id: &str, txn: &str, p: &[u8]| Record {
            txn: Some(txn.into()),
            ..finding(p, "a", id)
        };
        b.append(vec![
            finding(b"/w/a", "a", "ev-1"),
            finding(b"/w/b", "a", "ev-2"),
            t("ev-3", "txn-1", b"/w/c"),
            t("ev-4", "txn-1", b"/w/d"),
            t("ev-5", "txn-2", b"/w/e"),
        ])
        .unwrap();
        assert_eq!(open_ids(&b), ["ev-1", "ev-2", "ev-3", "ev-4", "ev-5"]);
        b.append(vec![accept(&["ev-2"])]).unwrap();
        assert_eq!(open_ids(&b), ["ev-1", "ev-3", "ev-4", "ev-5"]);
        let by_txn = Record {
            txn: Some("txn-1".into()),
            ..accept(&[])
        };
        b.append(vec![by_txn]).unwrap();
        assert_eq!(open_ids(&b), ["ev-1", "ev-5"]);
        drop(b);
        let (b, r) = Baseline::open(d.path());
        r.unwrap();
        assert_eq!(open_ids(&b), ["ev-1", "ev-5"]);
        // The accepted record is still the path's current state.
        assert_eq!(
            b.current(b"/w/b").unwrap().event_id.as_deref(),
            Some("ev-2")
        );
    }

    #[test]
    fn same_state_with_clean_verdict_closes_finding() {
        let d = tempfile::tempdir().unwrap();
        let (mut b, r) = Baseline::open(d.path());
        r.unwrap();
        b.append(vec![
            finding(b"/w/a", "a", "ev-1"),
            finding(b"/w/b", "a", "ev-2"),
        ])
        .unwrap();
        // A different state does not close it; nor does another finding.
        b.append(vec![rec(b"/w/a", "b", FimVerdict::AcceptedPkg)])
            .unwrap();
        b.append(vec![finding(b"/w/b", "a", "ev-3")]).unwrap();
        assert_eq!(open_ids(&b), ["ev-1", "ev-2", "ev-3"]);
        // Nor does a record without a verdict (a refreshed `stat`), which
        // round-trips its stamp.
        let stamp = Stamp {
            dev: 1,
            ino: 2,
            mtime_ns: 3,
            ctime_ns: -4,
        };
        let silent = Record {
            verdict: None,
            stat: Some(stamp),
            ..rec(b"/w/b", "a", FimVerdict::Recorded)
        };
        b.append(vec![silent]).unwrap();
        assert_eq!(open_ids(&b), ["ev-1", "ev-2", "ev-3"]);
        drop(b);
        let (mut b, r) = Baseline::open(d.path());
        r.unwrap();
        assert_eq!(b.current(b"/w/b").unwrap().stat, Some(stamp));
        assert_eq!(open_ids(&b), ["ev-1", "ev-2", "ev-3"]);
        b.append(vec![rec(b"/w/a", "a", FimVerdict::AcceptedTruth)])
            .unwrap();
        assert_eq!(open_ids(&b), ["ev-2", "ev-3"]);
    }

    #[test]
    fn forget_drops_a_path() {
        let d = tempfile::tempdir().unwrap();
        five(d.path());
        let (mut b, _) = Baseline::open(d.path());
        let forget = Record {
            path: b"/w/p2".to_vec(),
            ..Record::new(RecordKind::Forget, ts())
        };
        b.append(vec![forget]).unwrap();
        assert!(b.current(b"/w/p2").is_none());
        drop(b);
        let (b, r) = Baseline::open(d.path());
        r.unwrap();
        assert!(b.current(b"/w/p2").is_none() && b.current(b"/w/p3").is_some());
    }

    #[test]
    fn non_utf8_and_newline_paths_round_trip() {
        let d = tempfile::tempdir().unwrap();
        let (mut b, r) = Baseline::open(d.path());
        r.unwrap();
        let paths: [&[u8]; 4] = [
            b"/w/a\nb",
            b"/w/\xff\xfe",
            b"/w/plain",
            b"/w/caf\xc3\xa9 \"q\"",
        ];
        for p in paths {
            b.append(vec![rec(p, "a", FimVerdict::AdoptedInitial)])
                .unwrap();
        }
        drop(b);
        let seg = only_segment(d.path());
        let l = lines(&seg);
        assert_eq!(l.len(), 4, "one line per record");
        assert!(l[0].contains("path_hex") && l[1].contains("path_hex"));
        assert!(l[2].contains("\"path\":\"/w/plain\""));
        assert!(!l[3].contains("path_hex"));
        let (b, r) = Baseline::open(d.path());
        r.unwrap();
        for p in paths {
            assert_eq!(b.current(p).unwrap().path, p);
        }
    }

    #[test]
    fn directory_is_created_0700() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("state/fim");
        let (mut b, r) = Baseline::open(&dir);
        r.unwrap();
        b.append(vec![rec(b"/w/a", "a", FimVerdict::AdoptedInitial)])
            .unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        for e in fs::read_dir(&dir).unwrap().flatten() {
            assert_eq!(
                e.metadata().unwrap().mode() & 0o7777,
                0o600,
                "{:?}",
                e.path()
            );
        }
        // An existing, wider directory is narrowed.
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let (_, r) = Baseline::open(&dir);
        r.unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700);
    }

    #[test]
    fn read_does_not_create_or_write() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("absent");
        let (mut b, r) = Baseline::read(&dir);
        r.unwrap();
        assert!(b.is_empty() && !dir.exists());
        assert!(
            b.append(vec![rec(b"/w/a", "a", FimVerdict::AdoptedInitial)])
                .is_err()
        );
        assert!(!dir.exists());
    }
}
