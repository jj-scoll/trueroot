//! Settling: when a changed inode is quiet enough to read and judge.
//!
//! Metadata-only operations are due at once: the worker hands them over when
//! they are done. Content is due when no write open is outstanding and the
//! inode has been quiet for the settle time. An extended attribute is due
//! both at once and after the settle time: its hook runs before the change,
//! and the record does not say what to look for.
//! What a package manager alone wrote is held until its transaction's
//! process exits, or the transaction cap passes.
//!
//! An `OPEN_WRITE` whose `CLOSE_WRITE` has not arrived when the settle time
//! has passed is expired: the inode is handed out and judged as it is, and
//! `expired_opens` counts it. A close that comes later is a new change.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use trueroot_common::{InodeKey, fim_op};
use trueroot_events::EntityId;

use crate::fim::judge::Writer;

/// The settler is full: the caller marks the root dirty for a scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overflow;

/// One inode ready to be read and judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub key: InodeKey,
    /// The distinct operations seen, in order of first appearance.
    pub ops: Vec<u8>,
    pub writer: Option<Writer>,
    /// The transaction it was held for; `None` unless every writer was
    /// that one package-manager transaction.
    pub txn: Option<EntityId>,
    /// The first task seen opening it for writing: the change is
    /// attributed to it, whichever task wrote or closed.
    pub opener: Option<EntityId>,
}

#[derive(Debug)]
struct Entry {
    ops: Vec<u8>,
    writer: Option<Writer>,
    hold: Option<EntityId>,
    /// The first task with an identity seen opening it for writing.
    opener: Option<EntityId>,
    /// A writer that was not a package manager alone has been seen.
    mixed: bool,
    released: bool,
    opens: u32,
    /// Content was written or may be: nothing is read before the settle time.
    quiet: bool,
    /// An extended attribute changed: read again after the settle time.
    again: bool,
    /// Something was seen since it was last handed out.
    fresh: bool,
    first: Instant,
    last: Instant,
}

fn needs_quiet(op: u8) -> bool {
    matches!(
        op,
        fim_op::OPEN_WRITE | fim_op::CLOSE_WRITE | fim_op::TRUNCATE
    )
}

fn read_again(op: u8) -> bool {
    matches!(op, fim_op::SETXATTR | fim_op::REMOVEXATTR)
}

impl Entry {
    fn saw(&mut self, op: u8, now: Instant) {
        if !self.ops.contains(&op) {
            self.ops.push(op);
        }
        self.last = now;
        self.fresh = true;
        self.quiet |= needs_quiet(op);
        self.again |= read_again(op);
    }
}

#[derive(Debug)]
pub struct Settler {
    settle: Duration,
    txn_max: Duration,
    cap: usize,
    entries: BTreeMap<InodeKey, Entry>,
    expired_opens: u64,
}

impl Settler {
    pub fn new(settle: Duration, txn_max: Duration, cap: usize) -> Self {
        Self {
            settle,
            txn_max,
            cap,
            entries: BTreeMap::new(),
            expired_opens: 0,
        }
    }

    /// How many inodes were handed out with a write open still
    /// outstanding (its close never arrived within the settle time).
    pub fn expired_opens(&self) -> u64 {
        self.expired_opens
    }

    /// Whether the inode is still to be handed out.
    pub fn has(&self, key: InodeKey) -> bool {
        self.entries.contains_key(&key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn entry(&mut self, key: InodeKey, now: Instant) -> Result<&mut Entry, Overflow> {
        if !self.entries.contains_key(&key) && self.entries.len() >= self.cap {
            return Err(Overflow);
        }
        Ok(self.entries.entry(key).or_insert(Entry {
            ops: Vec::new(),
            writer: None,
            hold: None,
            opener: None,
            mixed: false,
            released: false,
            opens: 0,
            quiet: false,
            again: false,
            fresh: true,
            first: now,
            last: now,
        }))
    }

    pub fn observe(
        &mut self,
        key: InodeKey,
        op: u8,
        writer: Option<Writer>,
        now: Instant,
    ) -> Result<(), Overflow> {
        let e = self.entry(key, now)?;
        let fresh = e.ops.is_empty();
        e.saw(op, now);
        match op {
            fim_op::OPEN_WRITE => e.opens = e.opens.saturating_add(1),
            fim_op::CLOSE_WRITE => e.opens = e.opens.saturating_sub(1),
            _ => {}
        }
        // Attribution is at open: a later opener, or a task that writes
        // or closes through an fd it was passed, does not replace the
        // first opener. Judging still weighs every writer (below).
        if op == fim_op::OPEN_WRITE && e.opener.is_none() {
            e.opener = writer.as_ref().and_then(|w| w.entity.clone());
        }
        if writer.as_ref().is_some_and(Writer::pkg_only) {
            if fresh {
                e.hold = writer.as_ref().and_then(|w| w.txn.clone());
                e.writer = writer;
            }
        } else {
            // Any other writer ends the hold; one that carries tags is
            // kept over one that carries none.
            let keep = e.mixed && e.writer.as_ref().is_some_and(|w| !w.tags.is_empty());
            if !keep {
                e.writer = writer;
            }
            e.mixed = true;
            e.hold = None;
        }
        Ok(())
    }

    /// An operation from a task with no usable identity (a close, a mount):
    /// it is recorded and says nothing about who wrote. On an inode nothing
    /// else was seen on, the writer is unknown.
    pub fn observe_anon(&mut self, key: InodeKey, op: u8, now: Instant) -> Result<(), Overflow> {
        let e = self.entry(key, now)?;
        if e.ops.is_empty() {
            e.mixed = true;
        }
        e.saw(op, now);
        if op == fim_op::CLOSE_WRITE {
            e.opens = e.opens.saturating_sub(1);
        }
        Ok(())
    }

    /// Puts back an observation journalled before a restart. The count of
    /// outstanding write opens is not restored.
    pub fn restore(&mut self, p: Pending, now: Instant) {
        self.entries.insert(
            p.key,
            Entry {
                quiet: p.ops.iter().any(|op| needs_quiet(*op)),
                again: p.ops.iter().any(|op| read_again(*op)),
                fresh: true,
                ops: p.ops,
                mixed: p.txn.is_none(),
                hold: p.txn,
                opener: p.opener,
                writer: p.writer,
                released: false,
                opens: 0,
                first: now,
                last: now,
            },
        );
    }

    /// The transaction's process has exited: what was held for it may go.
    pub fn exit(&mut self, entity: &EntityId, _now: Instant) {
        for e in self.entries.values_mut() {
            if e.hold.as_ref() == Some(entity) {
                e.released = true;
            }
        }
    }

    /// Returns what is ready, in key order, and removes it unless it is to
    /// be read again.
    pub fn due(&mut self, now: Instant) -> Vec<Pending> {
        let (settle, txn_max) = (self.settle, self.txn_max);
        let settled = |e: &Entry| now.saturating_duration_since(e.last) >= settle;
        let ready: Vec<InodeKey> = self
            .entries
            .iter()
            .filter(|(_, e)| {
                let held = e.hold.is_some()
                    && !e.released
                    && now.saturating_duration_since(e.first) < txn_max;
                !held && (settled(e) || (e.fresh && !e.quiet))
            })
            .map(|(k, _)| *k)
            .collect();
        ready
            .into_iter()
            .filter_map(|key| {
                let e = self.entries.get_mut(&key)?;
                if e.again && !settled(e) {
                    e.fresh = false;
                    return Some(Pending {
                        key,
                        ops: e.ops.clone(),
                        writer: e.writer.clone(),
                        txn: e.hold.clone(),
                        opener: e.opener.clone(),
                    });
                }
                let e = self.entries.remove(&key)?;
                if e.opens > 0 {
                    self.expired_opens += 1;
                }
                Some(Pending {
                    key,
                    ops: e.ops,
                    writer: e.writer,
                    txn: e.hold,
                    opener: e.opener,
                })
            })
            .collect()
    }

    /// How long the oldest observation has waited.
    pub fn oldest_age(&self, now: Instant) -> Option<Duration> {
        self.entries
            .values()
            .map(|e| now.saturating_duration_since(e.first))
            .max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trueroot_common::fim_op as op;
    use trueroot_events::Tag;

    const SETTLE: Duration = Duration::from_millis(2000);
    const TXN_MAX: Duration = Duration::from_secs(3600);
    const MS: Duration = Duration::from_millis(1);

    fn settler() -> Settler {
        Settler::new(SETTLE, TXN_MAX, 8)
    }

    fn key(n: u64) -> InodeKey {
        InodeKey { dev: 1, ino: n }
    }

    fn txn(n: u32) -> EntityId {
        EntityId::new("boot0000", n, 1)
    }

    fn pkg(n: u32) -> Option<Writer> {
        Some(Writer {
            tags: vec![Tag::PkgManager],
            txn: Some(txn(n)),
            entity: None,
        })
    }

    fn plain() -> Option<Writer> {
        Some(Writer {
            tags: Vec::new(),
            txn: None,
            entity: None,
        })
    }

    fn keys(p: &[Pending]) -> Vec<u64> {
        p.iter().map(|p| p.key.ino).collect()
    }

    /// An untagged task with its own identity.
    fn task(n: u32) -> Option<Writer> {
        Some(Writer {
            tags: Vec::new(),
            txn: None,
            entity: Some(EntityId::new("boot0000", n, 2)),
        })
    }

    fn id(n: u32) -> Option<EntityId> {
        Some(EntityId::new("boot0000", n, 2))
    }

    #[test]
    fn a_close_by_another_task_is_attributed_to_the_opener() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::OPEN_WRITE, task(1), t).unwrap();
        s.observe(key(1), op::CLOSE_WRITE, task(2), t + MS).unwrap();
        let due = s.due(t + MS + SETTLE);
        assert_eq!(keys(&due), [1]);
        assert_eq!(due[0].opener, id(1), "the opener, not the closer");
    }

    #[test]
    fn the_first_opener_names_the_change() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::OPEN_WRITE, task(1), t).unwrap();
        s.observe(key(1), op::OPEN_WRITE, task(3), t + MS).unwrap();
        s.observe(key(1), op::CLOSE_WRITE, task(3), t + 2 * MS)
            .unwrap();
        s.observe(key(1), op::CLOSE_WRITE, task(1), t + 3 * MS)
            .unwrap();
        let due = s.due(t + 3 * MS + SETTLE);
        assert_eq!(due[0].opener, id(1));
    }

    #[test]
    fn an_open_with_no_identity_names_no_opener_and_a_later_one_does() {
        let t = Instant::now();
        let mut s = settler();
        s.observe_anon(key(1), op::OPEN_WRITE, t).unwrap();
        s.observe(key(1), op::OPEN_WRITE, task(4), t + MS).unwrap();
        let due = s.due(t + MS + SETTLE);
        assert_eq!(due[0].opener, id(4));
    }

    #[test]
    fn without_a_write_open_there_is_no_opener() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::SETATTR, task(5), t).unwrap();
        let due = s.due(t);
        assert_eq!(due[0].opener, None);
        assert_eq!(due[0].writer, task(5));
    }

    #[test]
    fn the_opener_survives_a_restore() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::OPEN_WRITE, task(1), t).unwrap();
        let mut before = s.due(t + SETTLE);
        let p = before.remove(0);
        assert_eq!(p.opener, id(1));
        let mut s = settler();
        s.restore(p, t);
        s.observe(key(1), op::OPEN_WRITE, task(6), t + MS).unwrap();
        let due = s.due(t + MS + SETTLE);
        assert_eq!(due[0].opener, id(1), "restored opener kept");
    }

    #[test]
    fn metadata_ops_settle_at_once() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::SETATTR, plain(), t).unwrap();
        s.observe(key(2), op::UNLINK, None, t).unwrap();
        let due = s.due(t);
        assert_eq!(keys(&due), [1, 2]);
        assert_eq!(due[0].ops, [op::SETATTR]);
        assert_eq!(due[0].writer, plain());
        assert!(s.due(t).is_empty(), "handed out once");
        assert_eq!(s.oldest_age(t), None);
    }

    /// Their hooks run before the change, and the record does not say what
    /// the attribute becomes: a read at once can be too early, and one after
    /// the settle time too late to see what was taken back.
    #[test]
    fn xattr_ops_are_due_at_once_and_after_the_settle_time() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::SETXATTR, plain(), t).unwrap();
        s.observe(key(2), op::REMOVEXATTR, None, t).unwrap();
        assert_eq!(keys(&s.due(t)), [1, 2]);
        assert!(s.due(t + MS).is_empty(), "nothing new");
        s.observe(key(2), op::SETATTR, None, t + MS).unwrap();
        assert_eq!(keys(&s.due(t + MS)), [2], "a chmod does not wait");
        assert_eq!(keys(&s.due(t + SETTLE)), [1]);
        assert_eq!(keys(&s.due(t + MS + SETTLE)), [2]);
        assert!(s.is_empty());
        assert_eq!(s.expired_opens(), 0);

        // Content is not read while it is written, and a hold is kept.
        s.observe(key(3), op::OPEN_WRITE, plain(), t).unwrap();
        s.observe(key(3), op::SETXATTR, plain(), t).unwrap();
        s.observe(key(4), op::SETXATTR, pkg(7), t).unwrap();
        assert!(s.due(t + SETTLE - MS).is_empty());
        assert_eq!(keys(&s.due(t + SETTLE)), [3]);
        s.exit(&txn(7), t + SETTLE);
        let due = s.due(t + SETTLE);
        assert_eq!((keys(&due), due[0].txn.clone()), (vec![4], Some(txn(7))));
        assert!(s.is_empty());
    }

    #[test]
    fn content_waits_for_quiet() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::OPEN_WRITE, plain(), t).unwrap();
        s.observe(key(1), op::CLOSE_WRITE, plain(), t).unwrap();
        assert!(s.due(t + SETTLE - MS).is_empty());
        assert_eq!(s.oldest_age(t + SETTLE - MS), Some(SETTLE - MS));
        let due = s.due(t + SETTLE);
        assert_eq!(keys(&due), [1]);
        assert_eq!(due[0].ops, [op::OPEN_WRITE, op::CLOSE_WRITE]);

        // Each new write restarts the wait; a truncate is content too.
        s.observe(key(2), op::TRUNCATE, plain(), t).unwrap();
        s.observe(key(2), op::SETATTR, plain(), t + SETTLE - MS)
            .unwrap();
        assert!(
            s.due(t + SETTLE).is_empty(),
            "metadata waits with the content"
        );
        s.observe(key(2), op::TRUNCATE, plain(), t + SETTLE)
            .unwrap();
        assert!(s.due(t + SETTLE + SETTLE - MS).is_empty());
        assert_eq!(keys(&s.due(t + SETTLE + SETTLE)), [2]);
    }

    #[test]
    fn overlapping_writers_hold_until_last_close() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::OPEN_WRITE, plain(), t).unwrap();
        s.observe(key(1), op::OPEN_WRITE, plain(), t).unwrap();
        s.observe(key(1), op::CLOSE_WRITE, plain(), t + MS).unwrap();
        // One writer is still open: its close restarts the quiet time.
        s.observe(key(1), op::CLOSE_WRITE, plain(), t + SETTLE - MS)
            .unwrap();
        assert!(s.due(t + SETTLE).is_empty());
        assert_eq!(keys(&s.due(t + SETTLE + SETTLE - MS)), [1]);
        assert_eq!(s.expired_opens(), 0, "every open was closed");
    }

    /// Rulings, fourth round item 4: a write-open whose close never comes
    /// is judged after the normal settle delay, and counted.
    #[test]
    fn unmatched_open_write_expires_after_settle() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::OPEN_WRITE, plain(), t).unwrap();
        assert!(s.due(t + SETTLE - MS).is_empty());
        assert_eq!(s.expired_opens(), 0);
        let due = s.due(t + SETTLE);
        assert_eq!(keys(&due), [1]);
        assert_eq!(due[0].ops, [op::OPEN_WRITE]);
        assert_eq!(s.expired_opens(), 1);
        assert!(s.is_empty(), "the slot is freed");

        // The close arriving later is a change of its own, not an expiry.
        s.observe(key(1), op::CLOSE_WRITE, plain(), t + SETTLE * 3)
            .unwrap();
        assert_eq!(keys(&s.due(t + SETTLE * 4)), [1]);
        assert_eq!(s.expired_opens(), 1);

        // A package transaction's hold still comes first.
        s.observe(key(2), op::OPEN_WRITE, pkg(7), t).unwrap();
        assert!(s.due(t + SETTLE * 9).is_empty());
        s.exit(&txn(7), t + SETTLE * 9);
        assert_eq!(keys(&s.due(t + SETTLE * 9)), [2]);
        assert_eq!(s.expired_opens(), 2);

        // A close that was never opened does not underflow.
        s.observe(key(3), op::CLOSE_WRITE, plain(), t).unwrap();
        assert_eq!(keys(&s.due(t + SETTLE)), [3]);
        assert_eq!(s.expired_opens(), 2);
    }

    #[test]
    fn pkg_only_holds_until_exit() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::OPEN_WRITE, pkg(7), t).unwrap();
        s.observe(key(1), op::CLOSE_WRITE, pkg(7), t).unwrap();
        s.observe(key(2), op::SETATTR, pkg(7), t).unwrap();
        s.observe(key(3), op::SETATTR, pkg(8), t).unwrap();
        assert!(s.due(t + SETTLE * 5).is_empty());
        s.exit(&txn(7), t + SETTLE * 5);
        let due = s.due(t + SETTLE * 5);
        assert_eq!(keys(&due), [1, 2], "transaction 8 is still running");
        assert_eq!(due[0].txn, Some(txn(7)));
        assert_eq!(due[0].writer, pkg(7));
    }

    #[test]
    fn pkg_only_released_at_txn_max() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::SETATTR, pkg(7), t).unwrap();
        assert!(s.due(t + TXN_MAX - MS).is_empty());
        let due = s.due(t + TXN_MAX);
        assert_eq!(keys(&due), [1]);
        assert_eq!(due[0].txn, Some(txn(7)));
    }

    #[test]
    fn non_pkg_writer_is_not_held() {
        let t = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::SETATTR, plain(), t).unwrap();
        s.observe(key(2), op::SETATTR, None, t).unwrap();
        let agent = Some(Writer {
            tags: vec![Tag::Agent, Tag::PkgManager],
            txn: Some(txn(7)),
            entity: None,
        });
        s.observe(key(3), op::SETATTR, agent.clone(), t).unwrap();
        let due = s.due(t);
        assert_eq!(keys(&due), [1, 2, 3]);
        assert_eq!(due[2].txn, None, "not a clean transaction");

        // A second, untagged writer of a held inode ends the hold and is
        // the writer the change is judged by.
        s.observe(key(4), op::SETATTR, pkg(7), t).unwrap();
        s.observe(key(4), op::SETXATTR, plain(), t).unwrap();
        let due = s.due(t + SETTLE);
        assert_eq!(keys(&due), [4]);
        assert_eq!((due[0].writer.clone(), due[0].txn.clone()), (plain(), None));
        assert_eq!(due[0].ops, [op::SETATTR, op::SETXATTR]);
    }

    #[test]
    fn overflow_is_reported() {
        let t = Instant::now();
        let mut s = settler();
        for i in 0..8 {
            s.observe(key(i), op::OPEN_WRITE, plain(), t).unwrap();
        }
        assert_eq!(s.observe(key(99), op::SETATTR, plain(), t), Err(Overflow));
        // A key already pending is still accepted.
        s.observe(key(3), op::CLOSE_WRITE, plain(), t).unwrap();
        assert_eq!(s.len(), 8);
    }

    #[test]
    fn restored_pending_is_due_by_the_same_rules() {
        let t = Instant::now();
        let mut s = settler();
        s.restore(
            Pending {
                key: key(1),
                ops: vec![op::OPEN_WRITE],
                writer: pkg(7),
                txn: Some(txn(7)),
                opener: None,
            },
            t,
        );
        // The open count does not survive a restart; the hold does.
        assert!(s.due(t + SETTLE).is_empty());
        s.exit(&txn(7), t + SETTLE);
        assert_eq!(keys(&s.due(t + SETTLE)), [1]);
    }

    /// A close carries no identity: it must not end a package manager's
    /// hold or replace its writer.
    #[test]
    fn anonymous_close_keeps_the_hold_and_the_writer() {
        let t0 = Instant::now();
        let mut s = settler();
        s.observe(key(1), op::OPEN_WRITE, pkg(7), t0).unwrap();
        s.observe_anon(key(1), op::CLOSE_WRITE, t0 + MS).unwrap();
        assert!(
            s.due(t0 + SETTLE * 2).is_empty(),
            "held for the transaction"
        );
        s.exit(&txn(7), t0 + SETTLE * 2);
        let due = s.due(t0 + SETTLE * 2);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].writer, pkg(7));
        assert_eq!(due[0].txn, Some(txn(7)));
        assert_eq!(s.expired_opens(), 0);

        // Alone, it has no writer and is held for nobody.
        s.observe_anon(key(2), op::CLOSE_WRITE, t0).unwrap();
        let due = s.due(t0 + SETTLE);
        assert_eq!((due[0].writer.clone(), due[0].txn.clone()), (None, None));
    }
}
