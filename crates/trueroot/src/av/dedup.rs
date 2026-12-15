//! Repeat suppression: the first event for a key is emitted, later ones are
//! counted, and each interval with repeats ends in one summary.

use std::collections::BTreeMap;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use trueroot_common::InodeKey;
use trueroot_events::EventId;

use super::cache::{Cookie, SkipReason};

/// What makes two scanner events "the same".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DedupKey {
    /// A rule matching a file; `rule` is the index in the engine's list.
    Rule { key: InodeKey, rule: u32 },
    /// An access to a file `rule` is already known to match.
    Hit { key: InodeKey, rule: u32 },
    /// A file not scanned, for one state of the file and one reason.
    Skip {
        key: InodeKey,
        cookie: Cookie,
        reason: SkipReason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// Emit the event.
    First,
    /// Counted; emit nothing.
    Repeat,
}

/// One interval's repeats of one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub key: DedupKey,
    pub repeat_count: u64,
    pub first_event_id: EventId,
}

struct Slot {
    first_event_id: EventId,
    repeats: u64,
    interval_start: Timestamp,
    /// Insertion order; the smallest goes first when the table is full.
    seq: u64,
}

pub struct Dedup {
    cap: usize,
    every: SignedDuration,
    slots: BTreeMap<DedupKey, Slot>,
    order: BTreeMap<u64, DedupKey>,
    next_seq: u64,
}

impl Dedup {
    /// Remembers up to `cap` keys and reports repeats once per `every`.
    pub fn new(cap: usize, every: Duration) -> Self {
        Self {
            cap: cap.max(1),
            every: SignedDuration::try_from(every).unwrap_or(SignedDuration::MAX),
            slots: BTreeMap::new(),
            order: BTreeMap::new(),
            next_seq: 0,
        }
    }

    /// Notes one occurrence of `key`. `first_id` is the id the event gets if
    /// this is the first. A key pushed out to make room goes to `evicted`
    /// when it has repeats to report.
    pub fn observe(
        &mut self,
        key: DedupKey,
        first_id: EventId,
        now: Timestamp,
        evicted: &mut Vec<Summary>,
    ) -> Seen {
        if let Some(slot) = self.slots.get_mut(&key) {
            slot.repeats += 1;
            return Seen::Repeat;
        }
        while self.slots.len() >= self.cap {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            if let Some(slot) = self.slots.remove(&oldest)
                && slot.repeats > 0
            {
                evicted.push(Summary {
                    key: oldest,
                    repeat_count: slot.repeats,
                    first_event_id: slot.first_event_id,
                });
            }
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.order.insert(seq, key);
        self.slots.insert(
            key,
            Slot {
                first_event_id: first_id,
                repeats: 0,
                interval_start: now,
                seq,
            },
        );
        Seen::First
    }

    /// True while `key` is remembered: a summary for it may still come.
    pub fn contains(&self, key: &DedupKey) -> bool {
        self.slots.contains_key(key)
    }

    /// Ends every interval that has run for `every`: one summary per key
    /// with repeats, whose count then starts over; a key with none is
    /// forgotten, so its next occurrence is a first again.
    pub fn due_summaries(&mut self, now: Timestamp) -> Vec<Summary> {
        let mut out = Vec::new();
        let mut quiet = Vec::new();
        for (key, slot) in &mut self.slots {
            if now.duration_since(slot.interval_start) < self.every {
                continue;
            }
            if slot.repeats == 0 {
                quiet.push((*key, slot.seq));
                continue;
            }
            out.push(Summary {
                key: *key,
                repeat_count: slot.repeats,
                first_event_id: slot.first_event_id,
            });
            slot.repeats = 0;
            slot.interval_start = now;
        }
        for (key, seq) in quiet {
            self.slots.remove(&key);
            self.order.remove(&seq);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + s).unwrap()
    }

    fn rule(ino: u64) -> DedupKey {
        DedupKey::Rule {
            key: InodeKey { dev: 1, ino },
            rule: 0,
        }
    }

    fn id(s: i64) -> EventId {
        EventId::new_at(ts(s))
    }

    const EVERY: Duration = Duration::from_secs(60);

    #[test]
    fn first_emits_repeats_count() {
        let mut d = Dedup::new(8, EVERY);
        let mut out = Vec::new();
        assert_eq!(d.observe(rule(1), id(0), ts(0), &mut out), Seen::First);
        assert_eq!(d.observe(rule(1), id(1), ts(1), &mut out), Seen::Repeat);
        assert_eq!(d.observe(rule(2), id(2), ts(2), &mut out), Seen::First);
        assert!(out.is_empty());
    }

    #[test]
    fn k_av_5_350_hits_one_event_and_one_summary_of_349() {
        let mut d = Dedup::new(8, EVERY);
        let mut out = Vec::new();
        let first = id(0);
        let mut firsts = 0;
        for i in 0..350 {
            if d.observe(rule(1), if i == 0 { first } else { id(1) }, ts(1), &mut out)
                == Seen::First
            {
                firsts += 1;
            }
        }
        assert_eq!(firsts, 1);
        assert!(d.due_summaries(ts(59)).is_empty(), "interval not over");
        let s = d.due_summaries(ts(61));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].repeat_count, 349);
        assert_eq!(s[0].first_event_id, first);
        assert_eq!(s[0].key, rule(1));
        assert!(out.is_empty());
    }

    #[test]
    fn no_summary_while_count_is_zero() {
        let mut d = Dedup::new(8, EVERY);
        let mut out = Vec::new();
        d.observe(rule(1), id(0), ts(0), &mut out);
        assert!(d.due_summaries(ts(61)).is_empty());
        // A quiet interval forgets the key: the next one is a first again.
        assert_eq!(d.observe(rule(1), id(62), ts(62), &mut out), Seen::First);
        // An interval with repeats keeps it, and the count starts over.
        d.observe(rule(1), id(63), ts(63), &mut out);
        assert_eq!(d.due_summaries(ts(123))[0].repeat_count, 1);
        assert_eq!(d.observe(rule(1), id(124), ts(124), &mut out), Seen::Repeat);
        assert_eq!(d.due_summaries(ts(184))[0].repeat_count, 1);
    }

    #[test]
    fn eviction_flushes_its_summary_first() {
        let mut d = Dedup::new(2, EVERY);
        let mut out = Vec::new();
        let first = id(0);
        d.observe(rule(1), first, ts(0), &mut out);
        d.observe(rule(1), id(1), ts(1), &mut out);
        d.observe(rule(2), id(2), ts(2), &mut out);
        assert!(out.is_empty());
        // A third key evicts the oldest, which has one repeat to report.
        assert_eq!(d.observe(rule(3), id(3), ts(3), &mut out), Seen::First);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].key, rule(1));
        assert_eq!(out[0].repeat_count, 1);
        assert_eq!(out[0].first_event_id, first);
        // Evicting a key with no repeats reports nothing.
        out.clear();
        d.observe(rule(4), id(4), ts(4), &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn skip_dedup_key_includes_cookie_and_reason() {
        let mut d = Dedup::new(8, EVERY);
        let mut out = Vec::new();
        let key = InodeKey { dev: 1, ino: 1 };
        let cookie = Cookie {
            ctime_sec: 1,
            ctime_nsec: 0,
            size: 1,
        };
        let skip = |cookie, reason| DedupKey::Skip {
            key,
            cookie,
            reason,
        };
        let size = SkipReason::Size;
        assert_eq!(
            d.observe(skip(cookie, size), id(0), ts(0), &mut out),
            Seen::First
        );
        assert_eq!(
            d.observe(skip(cookie, size), id(1), ts(1), &mut out),
            Seen::Repeat
        );
        let grown = Cookie { size: 2, ..cookie };
        assert_eq!(
            d.observe(skip(grown, size), id(2), ts(2), &mut out),
            Seen::First
        );
        assert_eq!(
            d.observe(skip(cookie, SkipReason::Timeout), id(3), ts(3), &mut out),
            Seen::First
        );
    }
}
