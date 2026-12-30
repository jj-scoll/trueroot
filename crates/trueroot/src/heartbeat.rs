//! The userspace half of the in-kernel watchdog: `HEARTBEAT[0]` holds the
//! `CLOCK_BOOTTIME` ns of the daemon's last beat, and the kernel's
//! `enforcing()` treats a beat older than `CONFIG[HEARTBEAT_TIMEOUT_NS]` as a
//! dead daemon and falls open.

use std::io;
use std::sync::Mutex;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aya::maps::{Array, MapData};

use crate::clock::boottime_ns;

/// Beat interval. The daemon's main loop calls [`Heartbeat::beat`] this often,
/// and [`Beating`] during a stop.
pub const INTERVAL: Duration = Duration::from_secs(1);

/// When work that takes too long is reported: first `after` its start, then
/// `every` so often.
#[derive(Clone, Copy, Debug)]
pub struct Overdue {
    pub after: Duration,
    pub every: Duration,
}

/// For the first policy load, whose time has no bound: it grows with the files
/// on the host.
pub const LOAD_OVERDUE: Overdue = Overdue {
    after: Duration::from_secs(90),
    every: Duration::from_secs(60),
};

/// Runs `work` with `beat` called every `interval` until it returns: for work
/// before the main loop that can take longer than the kernel waits for a beat.
/// `report` gets the time since the start whenever `overdue` says so. The
/// beats go on: what is in force from before stays so.
pub fn beating<T>(
    interval: Duration,
    beat: impl Fn() + Send,
    overdue: Overdue,
    report: impl Fn(Duration) + Send,
    work: impl FnOnce() -> T,
) -> T {
    thread::scope(|s| {
        // Dropped when `work` returns or panics, which ends the thread.
        let (_working, done) = channel::<()>();
        s.spawn(move || {
            let begun = Instant::now();
            let mut next = overdue.after;
            while done.recv_timeout(interval) == Err(RecvTimeoutError::Timeout) {
                beat();
                let since = begun.elapsed();
                if since >= next {
                    report(since);
                    next = since + overdue.every;
                }
            }
        });
        work()
    })
}

pub struct Heartbeat {
    map: Mutex<Array<MapData, u64>>,
}

impl Heartbeat {
    pub fn new(map: Array<MapData, u64>) -> Self {
        Self {
            map: Mutex::new(map),
        }
    }

    /// Writes the current `CLOCK_BOOTTIME` ns into `HEARTBEAT[0]` and
    /// returns it.
    pub fn beat(&self) -> io::Result<u64> {
        let now = boottime_ns()?;
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        map.set(0, &now, 0).map_err(io::Error::other)?;
        Ok(now)
    }
}

/// How long a stop goes on beating: the stop timeout of the units, for a
/// daemon that nothing kills after it.
pub const STOP_MAX: Duration = Duration::from_secs(90);

/// Beats from a thread of its own until it is dropped.
///
/// A stop does not end enforcement: the pinned links go on until the last beat
/// is older than the timeout, which leaves a restart that long. Writing what
/// is queued can take longer, so the beats go on meanwhile.
pub struct Beating {
    /// Dropped to end the thread.
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Beating {
    /// Calls `beat` at once and then `every` so often, for `at_most` in all: a
    /// stop that hangs must go silent, or the watchdog never reports it.
    pub fn start(
        mut beat: impl FnMut() -> io::Result<u64> + Send + 'static,
        every: Duration,
        at_most: Duration,
    ) -> io::Result<Self> {
        let (stop, stopped) = channel::<()>();
        let thread = thread::Builder::new()
            .name("trueroot-beat".into())
            .spawn(move || {
                let begun = Instant::now();
                while begun.elapsed() < at_most {
                    if let Err(e) = beat() {
                        log::error!("heartbeat: {e}");
                    }
                    if stopped.recv_timeout(every) != Err(RecvTimeoutError::Timeout) {
                        return;
                    }
                }
                log::error!("still stopping after {at_most:?}; the heartbeat ends");
            })?;
        Ok(Self {
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for Beating {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(t) = self.thread.take()
            && t.join().is_err()
        {
            log::error!("heartbeat thread panicked");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    use super::*;

    const EVERY: Duration = Duration::from_millis(5);
    /// Longer than anything here takes, on a busy machine too.
    const LONG: Duration = Duration::from_secs(60);

    fn eventually(mut ok: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + LONG;
        while !ok() {
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(EVERY);
        }
        true
    }

    /// A beat that is counted. Every second one fails: that must not end it.
    fn counted(n: &Arc<AtomicU64>) -> impl FnMut() -> io::Result<u64> + Send + 'static {
        let n = n.clone();
        move || match n.fetch_add(1, Ordering::Relaxed) {
            i if i % 2 == 0 => Ok(i),
            _ => Err(io::Error::other("no beat")),
        }
    }

    #[test]
    fn a_stop_beats_until_it_is_done() {
        let n = Arc::new(AtomicU64::new(0));
        let beating = Beating::start(counted(&n), EVERY, LONG).unwrap();
        assert!(eventually(|| n.load(Ordering::Relaxed) >= 5), "no beats");
        drop(beating);
        let at_end = n.load(Ordering::Relaxed);
        std::thread::sleep(10 * EVERY);
        assert_eq!(n.load(Ordering::Relaxed), at_end);
    }

    /// A stop that hangs goes silent, so the watchdog can see it.
    #[test]
    fn a_stop_that_hangs_does_not_beat_for_ever() {
        let n = Arc::new(AtomicU64::new(0));
        let beating = Beating::start(counted(&n), EVERY, 10 * EVERY).unwrap();
        // The closure, and its count, go when the thread ends by itself.
        assert!(eventually(|| Arc::strong_count(&n) == 1));
        assert!(n.load(Ordering::Relaxed) > 0, "no beats");
        drop(beating);
    }

    #[test]
    fn beats_until_the_work_is_done() {
        let beats = AtomicU32::new(0);
        let count = || beats.load(Ordering::Relaxed);
        let beat = || {
            beats.fetch_add(1, Ordering::Relaxed);
        };
        let start = Instant::now();
        let reports = AtomicU32::new(0);
        let overdue = Overdue {
            after: LONG,
            every: LONG,
        };
        let report = |_| {
            reports.fetch_add(1, Ordering::Relaxed);
        };
        let seen = beating(Duration::from_millis(1), beat, overdue, report, || {
            while count() < 3 && start.elapsed() < Duration::from_secs(10) {
                thread::sleep(Duration::from_millis(1));
            }
            count()
        });
        assert!(seen >= 3, "{seen} beats");
        let after = count();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(count(), after, "still beating");
        assert_eq!(reports.into_inner(), 0, "reported before it was overdue");
    }

    /// Work that hangs, such as a first policy load, is reported again and
    /// again, and the beats go on meanwhile.
    #[test]
    fn work_that_hangs_is_reported_and_goes_on_beating() {
        let overdue = Overdue {
            after: 20 * EVERY,
            every: 4 * EVERY,
        };
        let beats = AtomicU32::new(0);
        let beat = || {
            beats.fetch_add(1, Ordering::Relaxed);
        };
        let reports = Mutex::new(Vec::new());
        let report = |since| {
            let beats = beats.load(Ordering::Relaxed);
            reports.lock().unwrap().push((since, beats));
        };
        let start = Instant::now();
        let hung = || {
            while reports.lock().unwrap().len() < 3 && start.elapsed() < Duration::from_secs(10) {
                thread::sleep(EVERY);
            }
        };
        beating(EVERY, beat, overdue, report, hung);
        let reports = reports.into_inner().unwrap();
        assert!(reports.len() >= 3, "{reports:?}");
        assert!(reports[0].0 >= overdue.after, "{reports:?}");
        for two in reports.windows(2) {
            assert!(two[1].0 >= two[0].0 + overdue.every, "{reports:?}");
            assert!(two[1].1 > two[0].1, "no beats between: {reports:?}");
        }
    }
}
