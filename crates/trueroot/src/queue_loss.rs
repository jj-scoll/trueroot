//! Says in plain words what the pipeline's queue had no room for: in the log
//! and in `trueroot status`.
//!
//! The ring reader only counts such a record (`kernel_maps::Feed`): it is short
//! of time just then. The main loop looks at the counters at every tick and
//! logs at once when a loss begins, but at most one line per
//! [`STUCK`]`.every`, however long it lasts and however often it comes back.
//! What came after a line is in the next one, or in the one at a stop. A daemon
//! that is killed or crashes writes neither: up to a minute of losses is then in
//! no line, and the next daemon counts from 0.

use std::fmt;
use std::time::Instant;

use jiff::Timestamp;

use crate::side::STUCK;

/// What the queue refused since the daemon started: `pipeline.queue_drops` and
/// `pipeline.queue_dropped_alerts`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lost {
    pub records: u64,
    pub alerts: u64,
}

impl Lost {
    fn since(self, before: Self) -> Self {
        Self {
            records: self.records.saturating_sub(before.records),
            alerts: self.alerts.saturating_sub(before.alerts),
        }
    }
}

/// Only the kinds that were lost.
impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = |n| if n == 1 { "" } else { "s" };
        let Self { records, alerts } = *self;
        if records > 0 {
            let s = s(records);
            write!(f, "{records} record{s} of processes, files and connections")?;
        }
        if records > 0 && alerts > 0 {
            f.write_str(", and ")?;
        }
        if alerts > 0 {
            write!(f, "{alerts} alert{}", s(alerts))?;
        }
        Ok(())
    }
}

const WHY: &str = "The daemon's queue was full. They are in no feed and not in the event store, \
                   and no Sigma rule saw them.";

/// The line of `trueroot status`; `None` without a loss. `started` is when the
/// daemon did, from when on it counts. A counter that is missing in the file of
/// an older daemon reads as 0, so nothing here says that nothing was lost.
pub fn status_line(lost: Lost, started: Option<Timestamp>) -> Option<String> {
    if lost == Lost::default() {
        return None;
    }
    let at = started.map_or(String::new(), |t| format!(" ({t:.0})"));
    Some(format!(
        "LOST since the daemon started{at}: {lost}. {WHY} For the times see its journal"
    ))
}

/// What the log says, and when.
pub struct QueueLoss {
    /// Of the last look.
    seen: Lost,
    looked: Timestamp,
    /// Of the last line.
    said: Lost,
    said_at: Option<Instant>,
    /// Between which two looks what is not logged yet was lost.
    unsaid: Option<(Timestamp, Timestamp)>,
}

impl QueueLoss {
    /// `now` is before the queue can have lost anything.
    pub fn new(now: Timestamp) -> Self {
        Self {
            seen: Lost::default(),
            looked: now,
            said: Lost::default(),
            said_at: None,
            unsaid: None,
        }
    }

    /// The line to log now, if any.
    pub fn check(&mut self, lost: Lost, at: Instant, now: Timestamp) -> Option<String> {
        if lost != self.seen {
            let from = self.unsaid.map_or(self.looked, |(from, _)| from);
            self.unsaid = Some((from, now));
            self.seen = lost;
        }
        self.looked = now;
        if self.said_at.is_some_and(|t| at - t < STUCK.every) {
            return None;
        }
        let line = self.line()?;
        self.said_at = Some(at);
        Some(line)
    }

    /// The last line, for what no line has said yet.
    pub fn finish(&mut self, lost: Lost, now: Timestamp) -> Option<String> {
        self.said_at = None;
        self.check(lost, Instant::now(), now)
    }

    /// Of what is not logged yet, which is then logged.
    fn line(&mut self) -> Option<String> {
        let (from, to) = self.unsaid.take()?;
        let before = std::mem::replace(&mut self.said, self.seen);
        let new = self.seen.since(before);
        let mut line = format!("LOST between {from:.0} and {to:.0}: {new}. {WHY}");
        if before != Lost::default() {
            line += &format!(" Since the daemon started: {}", self.seen);
        }
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const TAIL: &str = "The daemon's queue was full. They are in no feed and not in the event \
                        store, and no Sigma rule saw them.";

    fn ts(s: u64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + i64::try_from(s).unwrap()).unwrap()
    }

    fn lost(records: u64, alerts: u64) -> Lost {
        Lost { records, alerts }
    }

    /// The daemon's loop: one look a second from second 1 on.
    struct Loop {
        loss: QueueLoss,
        began: Instant,
        s: u64,
    }

    impl Loop {
        fn new() -> Self {
            Self {
                loss: QueueLoss::new(ts(0)),
                began: Instant::now(),
                s: 0,
            }
        }

        fn tick(&mut self, l: Lost) -> Option<String> {
            self.s += 1;
            let at = self.began + Duration::from_secs(self.s);
            self.loss.check(l, at, ts(self.s))
        }

        /// The lines of `n` ticks without a new loss, with their second.
        fn quiet(&mut self, l: Lost, n: u64) -> Vec<(u64, String)> {
            (0..n)
                .filter_map(|_| self.tick(l).map(|line| (self.s, line)))
                .collect()
        }
    }

    #[test]
    fn without_a_loss_nothing_is_said() {
        assert_eq!(status_line(lost(0, 0), Some(ts(0))), None);
        let mut l = Loop::new();
        assert!(l.quiet(lost(0, 0), 7200).is_empty());
        assert_eq!(l.loss.finish(lost(0, 0), ts(7201)), None);
    }

    #[test]
    fn status_says_how_much_of_each_kind_and_since_when() {
        let head = |lost, started| {
            let line = status_line(lost, started).expect("a line");
            let rest = format!(". {TAIL} For the times see its journal");
            line.strip_suffix(&rest).expect(&line).to_owned()
        };
        assert_eq!(
            head(lost(2086, 0), Some(ts(0))),
            "LOST since the daemon started (2027-01-15T08:00:00Z): 2086 records of processes, \
             files and connections"
        );
        assert_eq!(
            head(lost(1, 0), None),
            "LOST since the daemon started: 1 record of processes, files and connections"
        );
        assert_eq!(
            head(lost(0, 1), None),
            "LOST since the daemon started: 1 alert"
        );
        assert_eq!(
            head(lost(2086, 408), None),
            "LOST since the daemon started: 2086 records of processes, files and connections, \
             and 408 alerts"
        );
    }

    /// A burst of two seconds: a line at once, and one for the rest. Then
    /// silence until the next loss, which is said at once again.
    #[test]
    fn a_loss_is_said_when_it_begins_and_then_whole() {
        let mut l = Loop::new();
        assert!(l.quiet(lost(0, 0), 9).is_empty());
        assert_eq!(
            l.tick(lost(300, 0)).unwrap(),
            format!(
                "LOST between 2027-01-15T08:00:09Z and 2027-01-15T08:00:10Z: 300 records of \
                 processes, files and connections. {TAIL}"
            )
        );
        let lines = [l.quiet(lost(900, 0), 1), l.quiet(lost(2086, 0), 24 * 3600)].concat();
        let want = format!(
            "LOST between 2027-01-15T08:00:10Z and 2027-01-15T08:00:12Z: 1786 records of \
             processes, files and connections. {TAIL} Since the daemon started: 2086 records of \
             processes, files and connections"
        );
        assert_eq!(lines, [(70, want)]);
        let again = l.tick(lost(2087, 0)).unwrap();
        assert!(
            again.contains(": 1 record of ") && again.contains("started: 2087 records of "),
            "{again}"
        );
    }

    /// Lost while the daemon started, before the first look.
    #[test]
    fn a_loss_before_the_first_look_is_said_by_it() {
        let mut l = QueueLoss::new(ts(0));
        let line = l.check(lost(5, 0), Instant::now(), ts(14)).unwrap();
        let from_to = "LOST between 2027-01-15T08:00:00Z and 2027-01-15T08:00:14Z: 5 records";
        assert!(line.starts_with(from_to), "{line}");
    }

    #[test]
    fn records_and_alerts_are_told_apart() {
        let mut l = Loop::new();
        let line = l.tick(lost(7, 2)).unwrap();
        assert!(
            line.contains(": 7 records of processes, files and connections, and 2 alerts. "),
            "{line}"
        );
        // Only the kind that was lost since.
        let lines = l.quiet(lost(7, 3), 60);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].1.contains("Z: 1 alert. ")
                && lines[0].1.ends_with(
                    "started: 7 records of processes, files and connections, and 3 alerts"
                ),
            "{lines:?}"
        );
    }

    /// However fast it loses and however often it stops and begins again: at
    /// most a line a minute, and the last one has every record.
    #[test]
    fn the_log_is_not_flooded_and_misses_nothing() {
        for pause in [1, 2, 7, 59, 61] {
            let mut l = Loop::new();
            let mut n = 0;
            let mut lines = Vec::new();
            for s in 0..3600 {
                if s % pause == 0 {
                    n += 100_000;
                }
                lines.extend(l.tick(lost(n, 0)).map(|line| (l.s, line)));
            }
            lines.extend(l.quiet(lost(n, 0), 3600));
            assert!(lines.len() <= 61, "every {pause} s: {} lines", lines.len());
            assert!(
                lines.windows(2).all(|w| w[1].0 - w[0].0 >= 60),
                "every {pause} s: {lines:?}"
            );
            let last = &lines.last().expect("a line").1;
            assert!(
                last.contains(&format!("started: {n} records")),
                "every {pause} s: {last}"
            );
        }
    }

    /// The counters end with the daemon.
    #[test]
    fn a_stop_says_what_no_line_has_said() {
        let mut l = Loop::new();
        assert!(l.tick(lost(300, 0)).is_some());
        assert_eq!(l.tick(lost(900, 0)), None);
        let line = l.loss.finish(lost(1000, 1), ts(3)).unwrap();
        assert!(
            line.starts_with(
                "LOST between 2027-01-15T08:00:01Z and 2027-01-15T08:00:03Z: 700 records of \
                 processes, files and connections, and 1 alert. "
            ),
            "{line}"
        );
        assert_eq!(l.loss.finish(lost(1000, 1), ts(4)), None);
    }
}
