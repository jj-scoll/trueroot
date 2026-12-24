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
//!
//! A file that is written again and again is never quiet. It is judged all
//! the same, after [`BUSY_SETTLES`] settle times ([`Settler::busy`]). So is
//! one that looks quiet, held open, and changes whenever it is read
//! ([`Settler::unread`]). While each judgement reports another state, the
//! next waits twice as long, up to [`BUSY_MAX`]. An inode that took long to
//! read rests before it is read again, busy or not, so that one file cannot
//! keep the worker to itself.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use trueroot_common::{InodeKey, fim_op};
use trueroot_events::EntityId;

use crate::fim::judge::Writer;

/// How many settle times a file may go without a quiet moment before it is
/// judged as it is, and the least time for that.
const BUSY_SETTLES: u32 = 5;
const BUSY_MIN: Duration = Duration::from_secs(10);
/// The longest a busy file waits between two judgements.
const BUSY_MAX: Duration = Duration::from_secs(300);
/// An inode that took this long to judge rests for [`REST`] times as long.
const LONG_READ: Duration = Duration::from_millis(100);
const REST: u32 = 3;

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
    /// Since when it could have been judged but for not being quiet: `first`,
    /// or the end of its hold.
    since: Instant,
    /// The last [`early`] operation, and when it was seen.
    early: Option<(u8, Instant)>,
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

/// Its record comes before what it does, and nothing tells when that is done:
/// the settle time is what it gets.
fn early(op: u8) -> bool {
    op == fim_op::TRUNCATE || read_again(op)
}

impl Entry {
    fn saw(&mut self, op: u8, now: Instant) {
        if !self.ops.contains(&op) {
            self.ops.push(op);
        }
        if early(op) {
            self.early = Some((op, now));
        }
        self.last = now;
        self.fresh = true;
        self.quiet |= needs_quiet(op);
        self.again |= read_again(op);
    }

    /// Another writer than the one package manager may have written it.
    fn end_hold(&mut self, now: Instant) {
        self.mixed = true;
        if self.hold.take().is_some() {
            self.since = now;
        }
    }

    fn held(&self, txn_max: Duration, now: Instant) -> bool {
        self.hold.is_some() && !self.released && now.saturating_duration_since(self.first) < txn_max
    }
}

/// When an inode that was judged may be judged again.
#[derive(Debug)]
struct Pace {
    /// It took long to read: not before this, quiet or not.
    rests_until: Instant,
    /// While it is busy: not before this.
    busy_at: Instant,
    /// How long the last wait for `busy_at` was.
    wait: Duration,
    /// Since when no read of it was of one state.
    unread: Option<Instant>,
}

#[derive(Debug)]
pub struct Settler {
    settle: Duration,
    txn_max: Duration,
    cap: usize,
    entries: BTreeMap<InodeKey, Entry>,
    pace: BTreeMap<InodeKey, Pace>,
    expired_opens: u64,
}

impl Settler {
    pub fn new(settle: Duration, txn_max: Duration, cap: usize) -> Self {
        Self {
            settle,
            txn_max,
            cap,
            entries: BTreeMap::new(),
            pace: BTreeMap::new(),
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
            since: now,
            early: None,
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
        let fresh = e.ops.is_empty() && !e.mixed;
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
            e.end_hold(now);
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
                since: now,
                early: None,
            },
        );
    }

    /// Puts back an inode that was just judged but not for the last time:
    /// it is read again when it is quiet, or still busy. `opens` is how many
    /// write opens are outstanding.
    pub fn carry(&mut self, p: Pending, opens: u32, now: Instant) {
        let key = p.key;
        self.restore(p, now);
        if let Some(e) = self.entries.get_mut(&key) {
            e.released = true;
            e.quiet = true;
            e.opens = opens;
        }
    }

    /// A scan saw the inode change while it was read: it is judged here. No
    /// package manager vouches for it, since the scan may be for a writer
    /// that was not seen.
    pub fn doubt(&mut self, key: InodeKey, now: Instant) -> Result<(), Overflow> {
        let e = self.entry(key, now)?;
        if !e.mixed {
            (e.writer, e.opener) = (None, None);
        }
        e.end_hold(now);
        e.quiet = true;
        e.last = now;
        Ok(())
    }

    /// The transaction's process has exited: what was held for it may go.
    pub fn exit(&mut self, entity: &EntityId, now: Instant) {
        for e in self.entries.values_mut() {
            if e.hold.as_ref() == Some(entity) && !e.released {
                e.released = true;
                e.since = now;
            }
        }
    }

    /// Notes at `now` that judging the inode took `took`.
    pub fn judged(&mut self, key: InodeKey, took: Duration, now: Instant) {
        if took >= LONG_READ {
            self.pace_of(key, now).rests_until = now + took * REST;
        }
    }

    /// Notes that the inode changed while it was read. Whether it has done so
    /// for as long as a busy one waits, and is to be judged as it is.
    pub fn unread(&mut self, key: InodeKey, now: Instant) -> bool {
        let after = self.busy_after();
        let p = self.pace_of(key, now);
        let since = *p.unread.get_or_insert(now);
        now.saturating_duration_since(since) >= after && now >= p.busy_at
    }

    /// Notes that the inode was read whole.
    pub fn read(&mut self, key: InodeKey) {
        if let Some(p) = self.pace.get_mut(&key) {
            p.unread = None;
        }
    }

    /// Notes at `now` that the inode was judged while busy, and whether that
    /// reported something.
    pub fn judged_busy(&mut self, key: InodeKey, reported: bool, now: Instant) {
        let least = self.busy_after();
        let p = self.pace_of(key, now);
        p.wait = if reported {
            (p.wait * 2).min(BUSY_MAX.max(least))
        } else {
            least
        };
        p.busy_at = now + p.wait;
    }

    fn pace_of(&mut self, key: InodeKey, now: Instant) -> &mut Pace {
        let wait = self.busy_after();
        if self.pace.len() >= self.cap && !self.pace.contains_key(&key) {
            // Forgotten, one is judged sooner than it had to be.
            self.pace.pop_first();
        }
        self.pace.entry(key).or_insert(Pace {
            rests_until: now,
            busy_at: now,
            wait,
            unread: None,
        })
    }

    fn busy_after(&self) -> Duration {
        (self.settle * BUSY_SETTLES).max(BUSY_MIN)
    }

    /// The inodes that have waited too long for a quiet moment, the longest
    /// wait first.
    pub fn busy(&self, now: Instant) -> Vec<InodeKey> {
        let after = self.busy_after();
        let mut keys: Vec<(Instant, InodeKey)> = self
            .entries
            .iter()
            .filter(|(k, e)| {
                e.quiet
                    && !e.held(self.txn_max, now)
                    && now.saturating_duration_since(e.since) >= after
                    && self
                        .pace
                        .get(k)
                        .is_none_or(|p| now >= p.rests_until && now >= p.busy_at)
            })
            .map(|(k, e)| (e.since, *k))
            .collect();
        keys.sort_unstable();
        keys.into_iter().map(|(_, k)| k).collect()
    }

    /// The operation on the inode that may still be under way at `now`.
    pub fn undone(&self, key: InodeKey, now: Instant) -> Option<u8> {
        let (op, at) = self.entries.get(&key)?.early?;
        (now.saturating_duration_since(at) < self.settle).then_some(op)
    }

    /// Takes one of [`Settler::busy`] out, with how many write opens are
    /// outstanding.
    pub fn take(&mut self, key: InodeKey) -> Option<(Pending, u32)> {
        let e = self.entries.remove(&key)?;
        let p = Pending {
            key,
            ops: e.ops,
            writer: e.writer,
            txn: e.hold,
            opener: e.opener,
        };
        Some((p, e.opens))
    }

    /// Returns what is ready, in key order, and removes it unless it is to
    /// be read again.
    pub fn due(&mut self, now: Instant) -> Vec<Pending> {
        let entries = &self.entries;
        self.pace.retain(|k, p| {
            entries.contains_key(k) || now < p.rests_until || now < p.busy_at + p.wait
        });
        let (settle, txn_max) = (self.settle, self.txn_max);
        let settled = |e: &Entry| now.saturating_duration_since(e.last) >= settle;
        let ready: Vec<InodeKey> = self
            .entries
            .iter()
            .filter(|(k, e)| {
                let rests = self.pace.get(k).is_some_and(|p| now < p.rests_until);
                !e.held(txn_max, now) && !rests && (settled(e) || (e.fresh && !e.quiet))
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

    /// Written again and again, with a close for each open.
    fn write(s: &mut Settler, n: u64, w: Option<Writer>, now: Instant) {
        s.observe(key(n), op::OPEN_WRITE, w, now).unwrap();
        s.observe_anon(key(n), op::CLOSE_WRITE, now).unwrap();
    }

    #[test]
    fn what_is_never_quiet_is_busy_after_a_while() {
        let t = Instant::now();
        let mut s = settler();
        let mut now = t;
        while now < t + BUSY_MIN {
            assert!(s.busy(now).is_empty());
            write(&mut s, 1, task(1), now);
            assert!(s.due(now).is_empty());
            now += SETTLE / 2;
        }
        // Another that has waited less long, and one that is held.
        write(&mut s, 0, task(1), t + MS);
        write(&mut s, 2, pkg(7), t);
        assert_eq!(s.busy(t + BUSY_MIN), [key(1)]);
        assert_eq!(s.busy(t + BUSY_MIN + MS), [key(1), key(0)]);
        let (p, opens) = s.take(key(1)).unwrap();
        assert_eq!((p.opener, opens), (id(1), 0));
        assert!(!s.has(key(1)));
        // A longer settle time makes it longer.
        let mut s = Settler::new(BUSY_MIN, TXN_MAX, 8);
        write(&mut s, 1, None, t);
        assert!(s.busy(t + BUSY_MIN * BUSY_SETTLES - MS).is_empty());
        assert_eq!(s.busy(t + BUSY_MIN * BUSY_SETTLES), [key(1)]);
    }

    #[test]
    fn a_hold_ends_before_the_wait_of_a_busy_inode_begins() {
        let t = Instant::now();
        let later = t + BUSY_MIN * 9;
        let mut s = settler();
        write(&mut s, 1, pkg(7), t);
        write(&mut s, 2, pkg(8), t);
        s.exit(&txn(7), later);
        write(&mut s, 2, plain(), later);
        assert!(s.busy(later + BUSY_MIN - MS).is_empty());
        // A second exit does not start it again.
        s.exit(&txn(7), later + MS);
        assert_eq!(s.busy(later + BUSY_MIN), [key(1), key(2)]);
    }

    #[test]
    fn each_report_of_a_busy_inode_doubles_the_wait_for_the_next() {
        let t = Instant::now();
        let mut s = settler();
        let mut waits = Vec::new();
        let mut now = t;
        for reported in [true, true, true, true, true, true, false, true] {
            write(&mut s, 1, task(1), now);
            let from = now;
            while s.busy(now).is_empty() {
                now += Duration::from_secs(1);
            }
            waits.push((now - from).as_secs());
            let (p, opens) = s.take(key(1)).unwrap();
            s.judged_busy(key(1), reported, now);
            s.carry(p, opens, now);
        }
        assert_eq!(waits, [10, 20, 40, 80, 160, 300, 300, 10]);
        // Quiet, it does not wait for that; forgotten when it is long past.
        assert_eq!(keys(&s.due(now + SETTLE)), [1]);
        assert_eq!(s.pace.len(), 1);
        s.due(now + BUSY_MAX);
        assert!(s.pace.is_empty());
    }

    #[test]
    fn an_inode_that_took_long_to_read_rests_and_others_do_not() {
        let t = Instant::now();
        let mut s = settler();
        write(&mut s, 1, task(1), t);
        write(&mut s, 2, task(1), t);
        s.judged(key(1), Duration::from_secs(30), t);
        s.judged(key(2), LONG_READ - MS, t);
        assert_eq!(keys(&s.due(t + SETTLE)), [2]);
        let rested = t + Duration::from_secs(90);
        assert!(s.due(rested - MS).is_empty());
        assert!(s.busy(rested - MS).is_empty());
        assert_eq!(s.busy(rested), [key(1)]);
        assert_eq!(keys(&s.due(rested)), [1]);
    }

    #[test]
    fn what_is_carried_waits_for_quiet_and_is_not_held_again() {
        let t = Instant::now();
        let mut s = settler();
        write(&mut s, 1, pkg(7), t);
        s.observe(key(1), op::OPEN_WRITE, pkg(7), t).unwrap();
        s.exit(&txn(7), t);
        let (p, opens) = s.take(key(1)).unwrap();
        assert_eq!(opens, 1);
        s.carry(p, opens, t);
        assert!(s.due(t + SETTLE - MS).is_empty());
        let due = s.due(t + SETTLE);
        assert_eq!((keys(&due), due[0].txn.clone()), (vec![1], Some(txn(7))));
        assert_eq!(s.expired_opens(), 1);
    }

    #[test]
    fn what_may_still_be_under_way_is_known_for_the_settle_time() {
        let t = Instant::now();
        let mut s = settler();
        write(&mut s, 1, task(1), t);
        assert_eq!(s.undone(key(1), t), None);
        for op in [op::TRUNCATE, op::SETXATTR, op::REMOVEXATTR] {
            s.observe_anon(key(1), op, t).unwrap();
            assert_eq!(s.undone(key(1), t + SETTLE - MS), Some(op));
        }
        // Written on since: that does not make it later.
        write(&mut s, 1, task(1), t + SETTLE);
        assert_eq!(s.undone(key(1), t + SETTLE), None);
        assert_eq!(s.undone(key(2), t), None);
    }

    /// It looks quiet, held open, and changes under every read.
    #[test]
    fn an_inode_no_read_of_which_is_whole_is_judged_as_it_is_after_a_while() {
        let t = Instant::now();
        let mut s = settler();
        assert!(!s.unread(key(1), t));
        assert!(!s.unread(key(1), t + BUSY_MIN - MS));
        assert!(s.unread(key(1), t + BUSY_MIN));
        // Reported: the next is later, however often it is read.
        s.judged_busy(key(1), true, t + BUSY_MIN);
        assert!(!s.unread(key(1), t + BUSY_MIN * 3 - MS));
        assert!(s.unread(key(1), t + BUSY_MIN * 3));
        s.read(key(1));
        assert!(!s.unread(key(1), t + BUSY_MIN * 4), "read in between");
    }

    #[test]
    fn what_is_remembered_of_judged_inodes_is_bounded() {
        let t = Instant::now();
        let mut s = settler();
        for n in 0..100 {
            s.judged_busy(key(n), true, t);
        }
        assert_eq!(s.pace.len(), 8);
    }

    /// A package manager must not vouch for what a scan found.
    #[test]
    fn an_inode_in_doubt_has_no_package_manager_as_its_writer() {
        let t = Instant::now();
        let mut s = settler();
        write(&mut s, 1, pkg(7), t);
        s.doubt(key(1), t).unwrap();
        s.doubt(key(2), t).unwrap();
        write(&mut s, 2, pkg(7), t);
        assert!(s.due(t + SETTLE - MS).is_empty());
        let due = s.due(t + SETTLE);
        assert_eq!(keys(&due), [1, 2]);
        assert!(due.iter().all(|p| p.writer.is_none() && p.txn.is_none()));
    }
}
