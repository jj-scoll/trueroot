//! What the worker must not forget over a restart, under `fim_dir()`:
//!
//! - `journal.jsonl`: changes seen and not yet judged. One line per
//!   observation, each the whole pending state of its inode; the newest line
//!   for an inode wins. Not synced: a line lost in a crash is found again by
//!   the scan every start begins with.
//! - `dirty.json`: the roots a scan still has to cover.
//! - `requests/<id>.json`: what `trueroot fim` asks the daemon to do. The
//!   directory is root-only, so a request is from root.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use trueroot_common::InodeKey;
use trueroot_events::{EntityId, Lineage, Process, Tag, User};

use crate::fim::judge::Writer;
use crate::fim::settle::Pending;
use crate::secure;

const JOURNAL: &str = "journal.jsonl";
const DIRTY: &str = "dirty.json";
const REQUESTS: &str = "requests";

/// The process that made a change, as its event will describe it.
pub type Who = (Process, User, Lineage);

/// One inode waiting to settle, with what the settler does not keep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journalled {
    pub pending: Pending,
    /// The watched paths the change touched.
    pub paths: BTreeSet<PathBuf>,
    pub who: Option<Who>,
}

#[derive(Serialize, Deserialize)]
struct Line {
    dev: u64,
    ino: u64,
    ops: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tags: Option<Vec<Tag>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    writer_txn: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    writer_entity: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    opener: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    txn: Option<EntityId>,
    paths: Vec<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    who: Option<Who>,
}

impl From<&Journalled> for Line {
    fn from(j: &Journalled) -> Self {
        Self {
            dev: j.pending.key.dev,
            ino: j.pending.key.ino,
            ops: j.pending.ops.clone(),
            tags: j.pending.writer.as_ref().map(|w| w.tags.clone()),
            writer_txn: j.pending.writer.as_ref().and_then(|w| w.txn.clone()),
            writer_entity: j.pending.writer.as_ref().and_then(|w| w.entity.clone()),
            opener: j.pending.opener.clone(),
            txn: j.pending.txn.clone(),
            paths: j
                .paths
                .iter()
                .map(|p| p.as_os_str().as_bytes().to_vec())
                .collect(),
            who: j.who.clone(),
        }
    }
}

impl From<Line> for Journalled {
    fn from(l: Line) -> Self {
        Self {
            pending: Pending {
                key: InodeKey {
                    dev: l.dev,
                    ino: l.ino,
                },
                ops: l.ops,
                writer: l.tags.map(|tags| Writer {
                    tags,
                    txn: l.writer_txn,
                    entity: l.writer_entity,
                }),
                txn: l.txn,
                opener: l.opener,
            },
            paths: l
                .paths
                .into_iter()
                .map(|p| PathBuf::from(std::ffi::OsString::from_vec(p)))
                .collect(),
            who: l.who,
        }
    }
}

fn private(path: &Path, truncate: bool) -> io::Result<fs::File> {
    OpenOptions::new()
        .create(true)
        .append(!truncate)
        .write(true)
        .truncate(truncate)
        .mode(0o600)
        .open(path)
}

/// How much the journal may grow before it is rewritten, when what is
/// pending takes less than this.
const SLACK: u64 = 256 << 10;

pub struct Journal {
    path: PathBuf,
    /// Its size, and what that was when it was last rewritten.
    len: u64,
    compacted: u64,
}

impl Journal {
    pub fn new(dir: &Path) -> Self {
        let path = dir.join(JOURNAL);
        Self {
            len: fs::metadata(&path).map_or(0, |m| m.len()),
            compacted: 0,
            path,
        }
    }

    pub fn append(&mut self, j: &Journalled) -> io::Result<()> {
        let mut line = serde_json::to_vec(&Line::from(j)).map_err(io::Error::other)?;
        line.push(b'\n');
        self.len += line.len() as u64;
        private(&self.path, false)?.write_all(&line)
    }

    /// Whether most of it is lines a newer one replaced: time to compact.
    pub fn grown(&self) -> bool {
        self.len - self.compacted > self.compacted.max(SLACK)
    }

    /// What was pending when the journal was last written, in inode order.
    /// A line that does not parse (a torn last line) is skipped.
    pub fn replay(dir: &Path) -> Vec<Journalled> {
        let Ok(text) = fs::read(dir.join(JOURNAL)) else {
            return Vec::new();
        };
        let mut by_key = BTreeMap::new();
        for line in text.split(|b| *b == b'\n') {
            if let Ok(l) = serde_json::from_slice::<Line>(line) {
                let j = Journalled::from(l);
                by_key.insert(j.pending.key, j);
            }
        }
        by_key.into_values().collect()
    }

    /// Rewrites the journal to hold only `still_pending`.
    pub fn compact(&mut self, still_pending: &[Journalled]) -> io::Result<()> {
        let mut buf = Vec::new();
        for j in still_pending {
            serde_json::to_writer(&mut buf, &Line::from(j)).map_err(io::Error::other)?;
            buf.push(b'\n');
        }
        // Also when the write fails: the next try is after as much again.
        self.compacted = buf.len() as u64;
        self.len = self.compacted;
        private(&self.path, true)?.write_all(&buf)
    }
}

/// What a scan still has to cover before the baseline is current.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtySet {
    /// Everything: a record was lost and its place is unknown.
    pub all: bool,
    pub roots: BTreeSet<PathBuf>,
}

impl DirtySet {
    pub fn is_clean(&self) -> bool {
        !self.all && self.roots.is_empty()
    }

    /// A missing or unreadable file is everything dirty: nothing says the
    /// last run ended clean.
    pub fn load(dir: &Path) -> Self {
        fs::read(dir.join(DIRTY))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Self {
                all: true,
                roots: BTreeSet::new(),
            })
    }

    pub fn store(&self, dir: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        secure::write_atomic(&dir.join(DIRTY), &bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestAction {
    /// Close the named findings. All or nothing.
    Accept { event_ids: Vec<String> },
    /// Close every open finding of one package-manager transaction.
    AcceptTxn { txn: String },
    /// Restart the chain after a break; `finding` is the
    /// `fim.baseline_broken` event.
    RebuildAfterBreak { finding: String },
    /// Scan now: one set, or everything.
    Scan { set: Option<String> },
    /// Promote `pending.toml` to the active watch set.
    Apply,
}

/// One thing `trueroot fim` asks the running daemon to do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// The file's name and what `fim.last_request.id` answers with:
    /// letters, digits and `-` only.
    pub id: String,
    /// The uid that asked.
    pub by: u32,
    pub action: RequestAction,
}

/// How the daemon answered a [`Request`], in `status.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestResult {
    pub id: String,
    pub ok: bool,
    pub message: String,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Request {
    /// Writes the request where the daemon looks on SIGHUP.
    pub fn write(&self, dir: &Path) -> io::Result<()> {
        if !valid_id(&self.id) {
            return Err(io::Error::other("request id is not letters, digits and -"));
        }
        let dir = dir.join(REQUESTS);
        // SAFETY: geteuid(2) cannot fail.
        secure::ensure_dir(&dir, unsafe { libc::geteuid() })?;
        let bytes = serde_json::to_vec(self).map_err(io::Error::other)?;
        secure::write_atomic(&dir.join(format!("{}.json", self.id)), &bytes)
    }

    /// Removes and returns every waiting request, in name order. A file
    /// that is not a request is removed and skipped.
    pub fn take_all(dir: &Path) -> Vec<Request> {
        let dir = dir.join(REQUESTS);
        let Ok(entries) = fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut names: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        names.sort();
        let mut out = Vec::new();
        for path in names {
            if path.extension().is_none_or(|e| e != "json") {
                continue; // a write in progress
            }
            let req = fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice::<Request>(&b).ok())
                .filter(|r| valid_id(&r.id));
            let _ = fs::remove_file(&path);
            out.extend(req);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journalled(ino: u64, ops: &[u8]) -> Journalled {
        Journalled {
            pending: Pending {
                key: InodeKey { dev: 1, ino },
                ops: ops.to_vec(),
                writer: Some(Writer {
                    tags: vec![Tag::PkgManager],
                    txn: Some(EntityId::new("b", 5, 6)),
                    entity: Some(EntityId::new("b", 9, 9)),
                }),
                txn: Some(EntityId::new("b", 5, 6)),
                opener: Some(EntityId::new("b", 8, 8)),
            },
            paths: [PathBuf::from("/etc/x"), PathBuf::from("/etc/y")].into(),
            who: None,
        }
    }

    #[test]
    fn newest_line_per_inode_wins_and_a_torn_line_is_skipped() {
        let d = tempfile::tempdir().unwrap();
        let mut j = Journal::new(d.path());
        j.append(&journalled(1, &[1])).unwrap();
        j.append(&journalled(2, &[3])).unwrap();
        j.append(&journalled(1, &[1, 2])).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(d.path().join(JOURNAL))
            .unwrap()
            .write_all(b"{\"dev\":1,\"ino\":9,\"op")
            .unwrap();
        assert_eq!(
            Journal::replay(d.path()),
            [journalled(1, &[1, 2]), journalled(2, &[3])]
        );
        j.compact(&[journalled(2, &[3])]).unwrap();
        assert_eq!(Journal::replay(d.path()), [journalled(2, &[3])]);
        j.compact(&[]).unwrap();
        assert!(Journal::replay(d.path()).is_empty());
    }

    #[test]
    fn a_journal_that_doubled_or_outgrew_its_slack_is_to_be_compacted() {
        let d = tempfile::tempdir().unwrap();
        let one = journalled(1, &[1]);
        let mut j = Journal::new(d.path());
        j.append(&one).unwrap();
        let line = j.len;
        while !j.grown() {
            j.append(&one).unwrap();
        }
        assert!((SLACK..=SLACK + line).contains(&j.len));
        assert!(
            Journal::new(d.path()).grown(),
            "what a last run left counts"
        );
        // As much as is still pending may be appended.
        let many = vec![one.clone(); 2 * j.len as usize / line as usize];
        j.compact(&many).unwrap();
        let live = j.len;
        assert!(live > SLACK && !j.grown());
        while !j.grown() {
            j.append(&one).unwrap();
        }
        assert!((2 * live..=2 * live + line).contains(&j.len));
        let size = fs::metadata(d.path().join(JOURNAL)).unwrap().len();
        assert_eq!(size, j.len);
    }

    #[test]
    fn a_path_that_is_not_utf8_survives() {
        let d = tempfile::tempdir().unwrap();
        let mut one = journalled(1, &[1]);
        one.paths = [PathBuf::from(std::ffi::OsString::from_vec(vec![
            b'/', 0xff, b'a',
        ]))]
        .into();
        Journal::new(d.path()).append(&one).unwrap();
        assert_eq!(Journal::replay(d.path()), [one]);
    }

    #[test]
    fn dirty_set_defaults_to_everything_and_round_trips() {
        let d = tempfile::tempdir().unwrap();
        assert!(DirtySet::load(d.path()).all);
        let s = DirtySet {
            all: false,
            roots: [PathBuf::from("/etc")].into(),
        };
        s.store(d.path()).unwrap();
        assert_eq!(DirtySet::load(d.path()), s);
        assert!(!s.is_clean());
        assert!(DirtySet::default().is_clean());
        fs::write(d.path().join(DIRTY), "junk").unwrap();
        assert!(DirtySet::load(d.path()).all);
    }

    #[test]
    fn requests_are_taken_once_in_name_order() {
        let d = tempfile::tempdir().unwrap();
        assert!(Request::take_all(d.path()).is_empty());
        let req = |id: &str| Request {
            id: id.to_owned(),
            by: 0,
            action: RequestAction::Scan { set: None },
        };
        req("b-2").write(d.path()).unwrap();
        req("a-1").write(d.path()).unwrap();
        assert!(req("../x").write(d.path()).is_err());
        fs::write(d.path().join(REQUESTS).join("junk.json"), "{").unwrap();
        let got = Request::take_all(d.path());
        assert_eq!(got, [req("a-1"), req("b-2")]);
        assert!(Request::take_all(d.path()).is_empty());
    }
}
