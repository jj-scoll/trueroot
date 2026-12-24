//! Ring-buffer records reserved and never delivered (EDR item 4).
//!
//! Every record the kernel reserves carries `(cpu << 22) | counter` in
//! `EventHeader.seq`, from that CPU's `SEQ[0]`, taken only after the
//! reserve succeeded ([`trueroot_common::seq`], `events::stamp_seq`). A
//! record in the overflow ring for alerts takes it from `ALERT_SEQ` instead,
//! and each ring has a [`SeqCheck`] of its own: `SEQ` below stands for
//! either. The
//! ring reader feeds each record's sequence to its check before
//! anything can drop it in userspace, so a sequence that never arrives is a
//! record that was reserved and then discarded (a rootkit's hook on
//! `bpf_ringbuf_submit`) or edited out of the ring. Each is counted once in
//! `drops.seq_gap`.
//!
//! A sequence is counted missing in one of two ways:
//! - **window:** [`WINDOW`] later sequences of the same CPU have arrived.
//!   Records of one CPU arrive out of order only when a program is
//!   interrupted between its reserve and its stamp, and the ring holds back
//!   everything reserved after it until it submits, so the reordering is a
//!   few records, far below the window.
//! - **flush:** every [`CHECK_EVERY`], after the reader drained both rings
//!   empty, it reads `SEQ` and resolves every CPU up to the *previous*
//!   check's reading. What was stamped before that reading has had a whole
//!   interval, and a drain, to arrive; what was stamped since is the
//!   in-flight allowance. This catches the case a per-record check misses:
//!   every record of a CPU discarded, so no later one shows the gap.
//!
//! What it does not catch: a reserve refused outright (`reserve` -> NULL,
//! counted as an ordinary drop), a program that never runs, a rootkit that
//! also rewrites `seq` or the `SEQ` read, and DNS answers, which are not
//! stamped. See `docs/limitations.md`.

use std::time::{Duration, Instant};

use trueroot_common::seq::{CTR_BITS, CTR_MASK, MAX_CPUS, unpack};

/// Later sequences of a CPU that may arrive before an earlier one is
/// counted missing without waiting for a flush.
pub const WINDOW: u32 = 16384;

/// How often the reader compares the kernel's `SEQ` with what arrived.
pub const CHECK_EVERY: Duration = Duration::from_secs(2);

/// A counter this far behind the next expected one is old (from before the
/// reader started, or a duplicate), not 2^22 ahead.
const HALF: u32 = 1 << (CTR_BITS - 1);

const WORDS: usize = (WINDOW / 64) as usize;

/// One CPU: the oldest counter not yet resolved, and which of the
/// [`WINDOW`] counters from it have arrived (bit `c % WINDOW`).
struct Cpu {
    next: u32,
    seen: Box<[u64; WORDS]>,
}

impl Cpu {
    fn bit(c: u32) -> (usize, u64) {
        let i = c % WINDOW;
        ((i / 64) as usize, 1 << (i % 64))
    }

    /// Resolves the `n` counters from `next`: each that has not arrived is a
    /// gap. Returns the gaps.
    fn advance(&mut self, n: u32) -> u64 {
        let mut gaps = 0;
        for _ in 0..n.min(WINDOW) {
            let (w, b) = Self::bit(self.next);
            if self.seen[w] & b == 0 {
                gaps += 1;
            }
            self.seen[w] &= !b;
            self.next = (self.next + 1) & CTR_MASK;
        }
        // Past the window nothing can have been marked.
        let rest = n.saturating_sub(WINDOW);
        self.next = (self.next + rest) & CTR_MASK;
        gaps + u64::from(rest)
    }

    /// Distance from `next` to `c`, modulo the counter.
    fn ahead(&self, c: u32) -> u32 {
        c.wrapping_sub(self.next) & CTR_MASK
    }
}

/// Sequence gap tracking for every CPU.
pub struct SeqTracker {
    cpus: Vec<Cpu>,
    gaps: u64,
}

impl SeqTracker {
    /// Starts from `kernel`, the `SEQ` reading per CPU: anything stamped
    /// before it (still in the ring from before the start) is ignored.
    /// `None` with more CPUs than the sequence can name.
    pub fn new(kernel: &[u64]) -> Option<Self> {
        if kernel.len() > MAX_CPUS as usize {
            return None;
        }
        let cpus = kernel
            .iter()
            .map(|&k| Cpu {
                next: k as u32 & CTR_MASK,
                seen: Box::new([0; WORDS]),
            })
            .collect();
        Some(Self { cpus, gaps: 0 })
    }

    /// One record's sequence, as it left the ring.
    pub fn observe(&mut self, packed: u32) {
        let (cpu, c) = unpack(packed);
        let Some(s) = self.cpus.get_mut(cpu as usize) else {
            return;
        };
        let d = s.ahead(c);
        if d >= HALF {
            return;
        }
        if d >= WINDOW {
            // Slide the window so `c` is its last slot.
            self.gaps += s.advance(d - WINDOW + 1);
        }
        let (w, b) = Cpu::bit(c);
        s.seen[w] |= b;
        // Pop what has arrived in order.
        loop {
            let (w, b) = Cpu::bit(s.next);
            if s.seen[w] & b == 0 {
                break;
            }
            s.seen[w] &= !b;
            s.next = (s.next + 1) & CTR_MASK;
        }
    }

    /// Resolves every CPU up to `kernel` (a `SEQ` reading): whatever below
    /// it has not arrived is a gap. A CPU already past it is left alone.
    pub fn flush_to(&mut self, kernel: &[u64]) {
        for (s, &k) in self.cpus.iter_mut().zip(kernel) {
            let d = s.ahead(k as u32 & CTR_MASK);
            if d < HALF {
                self.gaps += s.advance(d);
            }
        }
    }

    /// Sequences counted missing since the start.
    pub fn gaps(&self) -> u64 {
        self.gaps
    }
}

/// The ring reader's side: a [`SeqTracker`] plus the periodic flush.
pub struct SeqCheck {
    tracker: SeqTracker,
    /// The previous check's `SEQ` reading, flushed to on the next check.
    prev: Option<Vec<u64>>,
    last: Instant,
    every: Duration,
}

impl SeqCheck {
    /// `kernel` is `SEQ` read before the first drain; see
    /// [`SeqTracker::new`].
    pub fn new(kernel: &[u64], now: Instant, every: Duration) -> Option<Self> {
        Some(Self {
            tracker: SeqTracker::new(kernel)?,
            prev: None,
            last: now,
            every,
        })
    }

    pub fn observe(&mut self, packed: u32) {
        self.tracker.observe(packed);
    }

    /// Call each time the reader has drained the ring empty. Once per
    /// interval it flushes to the previous reading and takes a new one with
    /// `read`; a failed read skips the next flush.
    pub fn drained(&mut self, now: Instant, read: impl FnOnce() -> std::io::Result<Vec<u64>>) {
        if now.saturating_duration_since(self.last) < self.every {
            return;
        }
        self.last = now;
        if let Some(p) = self.prev.take() {
            self.tracker.flush_to(&p);
        }
        match read() {
            Ok(k) => self.prev = Some(k),
            Err(e) => log::warn!("ring sequence: {e}"),
        }
    }

    pub fn gaps(&self) -> u64 {
        self.tracker.gaps()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use trueroot_common::seq::{CTR_MASK, pack};

    fn feed(t: &mut SeqTracker, cpu: u32, ctrs: impl IntoIterator<Item = u64>) {
        for c in ctrs {
            t.observe(pack(cpu, c));
        }
    }

    #[test]
    fn in_order_records_leave_no_gap() {
        let mut t = SeqTracker::new(&[0, 0]).unwrap();
        feed(&mut t, 0, 0..100);
        feed(&mut t, 1, 0..5);
        t.flush_to(&[100, 5]);
        assert_eq!(t.gaps(), 0);
    }

    #[test]
    fn a_missing_record_is_counted_at_the_flush() {
        let mut t = SeqTracker::new(&[0]).unwrap();
        feed(&mut t, 0, [0, 1, 3, 4]);
        assert_eq!(t.gaps(), 0, "within the window it may still arrive");
        t.flush_to(&[5]);
        assert_eq!(t.gaps(), 1);
        // Counted once: a second flush to the same point adds nothing.
        t.flush_to(&[5]);
        assert_eq!(t.gaps(), 1);
    }

    /// A program preempted between its reservation and its stamp takes a
    /// later sequence than the records reserved after it.
    #[test]
    fn reordering_within_the_window_is_not_a_gap() {
        let mut t = SeqTracker::new(&[0]).unwrap();
        feed(&mut t, 0, [1, 0, 3, 2, 9, 4, 5, 6, 7, 8]);
        t.flush_to(&[10]);
        assert_eq!(t.gaps(), 0);
    }

    #[test]
    fn a_record_a_window_ahead_counts_without_a_flush() {
        let w = u64::from(WINDOW);
        let mut t = SeqTracker::new(&[0]).unwrap();
        feed(&mut t, 0, [0, w + 5]);
        // 1..=5 fell out of the window.
        assert_eq!(t.gaps(), 5);
        t.flush_to(&[w + 6]);
        // Everything but 0 and w + 5.
        assert_eq!(t.gaps(), w + 4);
    }

    /// The case a per-record check alone misses: every record of one CPU
    /// discarded. The kernel counter moved; nothing arrived.
    #[test]
    fn a_cpu_that_delivers_nothing_is_all_gap() {
        let mut t = SeqTracker::new(&[10, 10]).unwrap();
        feed(&mut t, 0, 10..20);
        t.flush_to(&[20, 30]);
        assert_eq!(t.gaps(), 20);
    }

    #[test]
    fn records_from_before_the_start_are_ignored() {
        let mut t = SeqTracker::new(&[100]).unwrap();
        feed(&mut t, 0, 90..100);
        feed(&mut t, 0, 100..105);
        t.flush_to(&[105]);
        assert_eq!(t.gaps(), 0);
    }

    #[test]
    fn the_counter_wraps_at_22_bits() {
        let m = u64::from(CTR_MASK);
        let mut t = SeqTracker::new(&[m - 2]).unwrap();
        feed(&mut t, 0, m - 2..m + 3);
        t.flush_to(&[m + 3]);
        assert_eq!(t.gaps(), 0);
        // Skip m + 3 (counter 2).
        feed(&mut t, 0, [m + 4]);
        t.flush_to(&[m + 5]);
        assert_eq!(t.gaps(), 1);
    }

    #[test]
    fn a_flush_behind_the_tracker_changes_nothing() {
        let mut t = SeqTracker::new(&[0]).unwrap();
        feed(&mut t, 0, 0..10);
        t.flush_to(&[5]);
        feed(&mut t, 0, 10..12);
        t.flush_to(&[12]);
        assert_eq!(t.gaps(), 0);
    }

    #[test]
    fn duplicates_and_unknown_cpus_are_ignored() {
        let mut t = SeqTracker::new(&[0]).unwrap();
        feed(&mut t, 0, [0, 0, 1, 1]);
        feed(&mut t, 5, [0, 7]);
        t.flush_to(&[2]);
        assert_eq!(t.gaps(), 0);
    }

    #[test]
    fn more_cpus_than_the_sequence_holds_turn_the_check_off() {
        assert!(SeqTracker::new(&[0; 1024]).is_some());
        assert!(SeqTracker::new(&[0; 1025]).is_none());
    }

    /// The reader flushes to the snapshot it took on the previous check,
    /// after which it has drained the ring: what was stamped before that
    /// snapshot has had a whole interval to arrive.
    #[test]
    fn the_check_flushes_to_the_previous_snapshot() {
        let t0 = Instant::now();
        let every = Duration::from_secs(2);
        let mut c = SeqCheck::new(&[0], t0, every).unwrap();
        c.observe(pack(0, 0));
        c.observe(pack(0, 2));
        let reads = Cell::new(0);
        let read = || {
            reads.set(reads.get() + 1);
            Ok(vec![3])
        };
        c.drained(t0 + Duration::from_secs(1), read);
        assert_eq!(reads.get(), 0, "not due yet");
        c.drained(t0 + every, read);
        assert_eq!(reads.get(), 1);
        assert_eq!(c.gaps(), 0, "the first snapshot is only taken");
        c.drained(t0 + 2 * every, read);
        assert_eq!(c.gaps(), 1, "1 was stamped before that snapshot");
    }

    #[test]
    fn a_failed_snapshot_skips_one_flush() {
        let t0 = Instant::now();
        let every = Duration::from_secs(2);
        let mut c = SeqCheck::new(&[0], t0, every).unwrap();
        c.observe(pack(0, 1));
        c.drained(t0 + every, || Err(std::io::Error::other("gone")));
        c.drained(t0 + 2 * every, || Ok(vec![2]));
        assert_eq!(c.gaps(), 0, "no snapshot to flush to yet");
        c.drained(t0 + 3 * every, || Ok(vec![2]));
        assert_eq!(c.gaps(), 1);
    }
}
