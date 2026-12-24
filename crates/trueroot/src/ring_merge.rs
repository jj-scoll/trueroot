//! Two kernel rings read as one, in the order of their records' times.
//!
//! An alert that finds no room in `EVENTS` goes into `ALERTS`. It has to reach
//! the pipeline between the exec records of its process that came before and
//! after it: an alert is named after the last exec record read for its
//! process. [`Merge`] holds at most one record of each ring and hands over the
//! older one.

use std::mem::offset_of;

use trueroot_common::EventHeader;

/// One ring, read a record at a time.
pub trait Ring {
    /// The next committed record, or none: the ring is empty, or its first
    /// record is reserved and not committed yet.
    fn next(&mut self) -> Option<Vec<u8>>;
    /// Whether the ring holds a record, committed or only reserved.
    fn pending(&self) -> bool;
}

/// What [`Merge::step`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Record(Vec<u8>),
    /// An alert waits for an uncommitted `EVENTS` record: sleep 1 ms, call
    /// again.
    Wait,
    /// Nothing is held and neither ring gave a record.
    Empty,
}

/// How often an alert lets the reader try `EVENTS` again, 1 ms apart.
const COMMIT_TRIES: u32 = 10;

pub struct Merge<E, A> {
    events: E,
    alerts: A,
    event: Option<Vec<u8>>,
    alert: Option<Vec<u8>>,
    /// Waits so far for the held alert.
    tries: u32,
}

impl<E: Ring, A: Ring> Merge<E, A> {
    pub fn new(events: E, alerts: A) -> Self {
        Self {
            events,
            alerts,
            event: None,
            alert: None,
            tries: 0,
        }
    }

    /// The next record in the order of the times. Records of one ring keep
    /// their ring's order.
    ///
    /// A lone alert may have an older `EVENTS` record behind it that is
    /// reserved and not committed: while there is one, the alert waits, at
    /// most [`COMMIT_TRIES`] times.
    pub fn step(&mut self) -> Step {
        if self.event.is_none() {
            self.event = self.events.next();
        }
        if self.alert.is_none() {
            self.alert = self.alerts.next();
            self.tries = 0;
        }
        let event_first = match (&self.event, &self.alert) {
            (None, None) => return Step::Empty,
            (Some(_), None) => true,
            (Some(e), Some(a)) => time(e) <= time(a),
            (None, Some(_)) if self.tries < COMMIT_TRIES && self.events.pending() => {
                self.tries += 1;
                return Step::Wait;
            }
            (None, Some(_)) => false,
        };
        let next = if event_first {
            self.event.take()
        } else {
            self.alert.take()
        };
        next.map_or(Step::Empty, Step::Record)
    }

    /// Whether either ring holds a record, committed or only reserved.
    pub fn pending(&self) -> bool {
        self.events.pending() || self.alerts.pending()
    }

    /// `EVENTS` and `ALERTS`.
    pub fn rings(&mut self) -> (&mut E, &mut A) {
        (&mut self.events, &mut self.alerts)
    }

    /// What was taken from the rings and not handed over, oldest first.
    pub fn into_held(self) -> Vec<Vec<u8>> {
        let mut held: Vec<Vec<u8>> = self.event.into_iter().chain(self.alert).collect();
        held.sort_by_key(|r| time(r));
        held
    }
}

/// `ts_boot_ns` of a record; 0 when it is too short to have one.
fn time(rec: &[u8]) -> u64 {
    rec.get(offset_of!(EventHeader, ts_boot_ns)..)
        .and_then(|r| r.first_chunk())
        .map_or(0, |t| u64::from_ne_bytes(*t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const EVENT: u8 = 1;
    const ALERT: u8 = 2;

    /// A header-sized record of one ring at one time.
    fn rec(ring: u8, ts: u64) -> Vec<u8> {
        let mut r = vec![0; size_of::<EventHeader>()];
        r[0] = ring;
        let at = offset_of!(EventHeader, ts_boot_ns);
        r[at..at + 8].copy_from_slice(&ts.to_ne_bytes());
        r
    }

    /// `event 10`, `alert 20`; a record without a time by its length.
    fn name(r: &[u8]) -> String {
        let at = offset_of!(EventHeader, ts_boot_ns);
        let Some(ts) = r.get(at..at + 8) else {
            return format!("{} bytes", r.len());
        };
        let ring = if r[0] == EVENT { "event" } else { "alert" };
        format!("{ring} {}", u64::from_ne_bytes(ts.try_into().unwrap()))
    }

    /// `None` is one read that finds the first record reserved and not
    /// committed.
    struct Fake(VecDeque<Option<Vec<u8>>>);

    impl Ring for Fake {
        fn next(&mut self) -> Option<Vec<u8>> {
            self.0.pop_front().flatten()
        }
        fn pending(&self) -> bool {
            !self.0.is_empty()
        }
    }

    fn events(times: &[u64]) -> Fake {
        Fake(times.iter().map(|t| Some(rec(EVENT, *t))).collect())
    }

    fn alerts(times: &[u64]) -> Fake {
        Fake(times.iter().map(|t| Some(rec(ALERT, *t))).collect())
    }

    /// The first `n` steps.
    fn steps(m: &mut Merge<Fake, Fake>, n: usize) -> Vec<String> {
        (0..n)
            .map(|_| match m.step() {
                Step::Record(r) => name(&r),
                Step::Wait => "wait".into(),
                Step::Empty => "empty".into(),
            })
            .collect()
    }

    #[test]
    fn an_alert_goes_between_the_execs_of_its_process() {
        let mut m = Merge::new(events(&[10, 30]), alerts(&[20]));
        assert_eq!(
            steps(&mut m, 4),
            ["event 10", "alert 20", "event 30", "empty"]
        );
    }

    #[test]
    fn without_alerts_records_pass_in_ring_order() {
        let mut m = Merge::new(events(&[30, 10, 20]), alerts(&[]));
        assert_eq!(
            steps(&mut m, 4),
            ["event 30", "event 10", "event 20", "empty"]
        );
    }

    #[test]
    fn at_the_same_time_the_event_goes_first() {
        let mut m = Merge::new(events(&[10]), alerts(&[10]));
        assert_eq!(steps(&mut m, 3), ["event 10", "alert 10", "empty"]);
    }

    #[test]
    fn an_uncommitted_event_delays_the_alert() {
        let mut ring = events(&[10]);
        ring.0.push_front(None);
        let mut m = Merge::new(ring, alerts(&[20]));
        assert_eq!(steps(&mut m, 4), ["wait", "event 10", "alert 20", "empty"]);
    }

    #[test]
    fn an_event_that_is_never_committed_delays_it_ten_times() {
        let stuck = Fake(VecDeque::from(vec![None; 100]));
        let mut m = Merge::new(stuck, alerts(&[20, 21]));
        let mut want = vec!["wait"; 22];
        want[10] = "alert 20";
        want[21] = "alert 21";
        assert_eq!(steps(&mut m, 22), want);
    }

    /// A full `ALERTS` ring behind an empty `EVENTS`: at 10 ms each it would
    /// take 11 s, longer than a stop may.
    #[test]
    fn an_empty_events_ring_does_not_delay_alerts() {
        let times: Vec<u64> = (1..=1083).collect();
        let mut m = Merge::new(events(&[]), alerts(&times));
        let want: Vec<String> = times.iter().map(|t| format!("alert {t}")).collect();
        assert!(steps(&mut m, 1083) == want, "a wait, or out of order");
        assert_eq!(steps(&mut m, 1), ["empty"]);
    }

    #[test]
    fn what_is_held_comes_out_at_a_stop() {
        let mut m = Merge::new(events(&[30]), alerts(&[20, 40]));
        assert_eq!(steps(&mut m, 1), ["alert 20"]);
        let held: Vec<String> = m.into_held().iter().map(|r| name(r)).collect();
        assert_eq!(held, ["event 30"]);
    }

    #[test]
    fn a_record_too_short_for_a_time_goes_first() {
        let short = Fake(VecDeque::from([Some(vec![7; 4])]));
        let mut m = Merge::new(short, alerts(&[20]));
        assert_eq!(steps(&mut m, 3), ["4 bytes", "alert 20", "empty"]);
    }
}
