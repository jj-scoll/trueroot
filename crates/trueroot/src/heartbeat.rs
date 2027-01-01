//! The userspace half of the in-kernel watchdog: `HEARTBEAT[0]` holds the
//! `CLOCK_BOOTTIME` ns of the daemon's last beat, and the kernel's
//! `enforcing()` treats a beat older than `CONFIG[HEARTBEAT_TIMEOUT_NS]` as a
//! dead daemon and falls open.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use aya::maps::{Array, Map, MapData, MapError};

use crate::clock::boottime_ns;

/// Beat interval. The daemon's main loop calls [`Heartbeat::beat`] this often,
/// [`Starting`] before it and [`Beating`] during a stop.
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
    /// The one pinned at `pin`, by an earlier daemon.
    pub fn pinned(pin: &Path) -> Result<Self, MapError> {
        Ok(Self::new(Array::try_from(Map::Array(MapData::from_pin(
            pin,
        )?))?))
    }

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
        end(&mut self.stop, &mut self.thread);
    }
}

/// How long one step of a start may take before its beats end, such as reading
/// the kernel's types or attaching a program. That is milliseconds, and many
/// seconds while the host has no memory left.
pub const STEP_MAX: Duration = Duration::from_secs(90);

type Beat = Box<dyn FnMut() -> io::Result<u64> + Send>;

/// Beats for a daemon that has not reached its main loop yet, from a thread of
/// its own, until it is dropped.
///
/// What the last daemon left attached refuses until this one has attached its
/// own programs, but only while there are beats, and attaching them all can
/// take minutes on a host without free memory. A start that hangs must go
/// silent, or the watchdog never reports it: when [`step`](Self::step) has not
/// been called for `step_max`, the beats end until it is.
pub struct Starting {
    beat: Arc<Mutex<Option<Beat>>>,
    steps: Arc<AtomicU64>,
    /// Dropped to end the thread.
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Starting {
    /// Silent until [`beat_with`](Self::beat_with). Without a thread it stays
    /// so: the start itself beats now and then.
    pub fn new(every: Duration, step_max: Duration) -> Self {
        let beat: Arc<Mutex<Option<Beat>>> = Arc::default();
        let steps = Arc::new(AtomicU64::new(0));
        let (stop, stopped) = channel::<()>();
        let (shared, counted) = (beat.clone(), steps.clone());
        let thread = thread::Builder::new()
            .name("trueroot-start".into())
            .spawn(move || {
                let (mut seen, mut since, mut silent) = (0, Instant::now(), false);
                while stopped.recv_timeout(every) == Err(RecvTimeoutError::Timeout) {
                    let steps = counted.load(Ordering::Relaxed);
                    if steps != seen {
                        (seen, since, silent) = (steps, Instant::now(), false);
                    }
                    let mut beat = shared.lock().unwrap_or_else(|p| p.into_inner());
                    let Some(beat) = beat.as_mut() else { continue };
                    if since.elapsed() < step_max {
                        if let Err(e) = beat() {
                            log::error!("heartbeat: {e}");
                        }
                    } else if !silent {
                        silent = true;
                        log::error!(
                            "the start has made no progress for {step_max:?}; no heartbeat until \
                             it does"
                        );
                    }
                }
            })
            .inspect_err(|e| log::error!("no thread that beats during the start: {e}"))
            .ok();
        Self {
            beat,
            steps,
            stop: Some(stop),
            thread,
        }
    }

    pub fn beat_with(&self, beat: impl FnMut() -> io::Result<u64> + Send + 'static) {
        self.step();
        *self.beat() = Some(Box::new(beat));
    }

    /// The start has got further.
    pub fn step(&self) {
        self.steps.fetch_add(1, Ordering::Relaxed);
    }

    /// No beat after this returns, until the next [`beat_with`](Self::beat_with).
    pub fn silence(&self) {
        *self.beat() = None;
    }

    fn beat(&self) -> MutexGuard<'_, Option<Beat>> {
        self.beat.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Drop for Starting {
    fn drop(&mut self) {
        end(&mut self.stop, &mut self.thread);
    }
}

/// Ends a thread that waits for `stop` to be dropped.
fn end(stop: &mut Option<Sender<()>>, thread: &mut Option<JoinHandle<()>>) {
    stop.take();
    if let Some(t) = thread.take()
        && t.join().is_err()
    {
        log::error!("heartbeat thread panicked");
    }
}

/// In `run_dir`, empty: a daemon has reached its main loop, and none has
/// started since.
pub const RAN_FILE: &str = "ran";

/// Whether a daemon that has just started beats for what the last one left
/// attached, before it has attached anything itself. `age` is that of the last
/// beat and `timeout` the kernel's limit for it, in ns.
///
/// Only when that still refuses, and only once after each daemon that wrote
/// `ran`: daemons that die while they load, one after the other, must not keep
/// in force what nobody can change any more.
pub fn goes_on(ran: &Path, age: Option<u64>, timeout: Option<u64>) -> bool {
    let last_ran = match std::fs::remove_file(ran) {
        Ok(()) => true,
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                log::warn!("removing {}: {e}", ran.display());
            }
            false
        }
    };
    last_ran && age.zip(timeout).is_some_and(|(age, limit)| age < limit)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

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

    /// All its steps together take longer than one may.
    #[test]
    fn a_start_beats_as_long_as_it_gets_on() {
        let n = Arc::new(AtomicU64::new(0));
        let step_max = 20 * EVERY;
        let starting = Starting::new(EVERY, step_max);
        starting.beat_with(counted(&n));
        let begun = Instant::now();
        while begun.elapsed() < 4 * step_max {
            let before = n.load(Ordering::Relaxed);
            starting.step();
            assert!(
                eventually(|| n.load(Ordering::Relaxed) > before),
                "no beat {:?} after the start began",
                begun.elapsed()
            );
        }
    }

    /// The watchdog can see it, and one that was only slow goes on beating.
    #[test]
    fn a_start_that_hangs_goes_silent_until_its_next_step() {
        let n = Arc::new(AtomicU64::new(0));
        let starting = Starting::new(EVERY, 4 * EVERY);
        starting.beat_with(counted(&n));
        assert!(eventually(|| n.load(Ordering::Relaxed) > 0), "no beats");
        let silent = || {
            let before = n.load(Ordering::Relaxed);
            std::thread::sleep(10 * EVERY);
            n.load(Ordering::Relaxed) == before
        };
        assert!(eventually(silent), "a start that hangs beats for ever");
        let before = n.load(Ordering::Relaxed);
        starting.step();
        assert!(
            eventually(|| n.load(Ordering::Relaxed) > before),
            "silent for good"
        );
    }

    /// A daemon that dies while it loads leaves no such right to the next: they
    /// would keep in force for ever what nobody can change any more.
    #[test]
    fn a_start_beats_for_the_last_daemon_once() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join(RAN_FILE);
        let goes_on = |age, timeout| goes_on(&ran, age, timeout);
        assert!(!goes_on(Some(1), Some(30)), "no daemon has run");
        std::fs::write(&ran, "").unwrap();
        assert!(goes_on(Some(1), Some(30)));
        assert!(!goes_on(Some(1), Some(30)), "the one before did not run");
    }

    #[test]
    fn a_start_does_not_bring_back_what_refuses_no_more() {
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join(RAN_FILE);
        for (age, timeout) in [
            (Some(31), Some(30)),
            (None, Some(30)),
            (Some(1), None),
            (None, None),
        ] {
            std::fs::write(&ran, "").unwrap();
            assert!(!goes_on(&ran, age, timeout), "{age:?} {timeout:?}");
            assert!(!ran.exists(), "{age:?} {timeout:?}: left for the next");
        }
    }

    /// The main loop's beats are its own, and a daemon whose load failed must
    /// not keep in force what it is about to remove.
    #[test]
    fn a_start_that_is_over_or_failed_does_not_beat() {
        for failed in [false, true] {
            let n = Arc::new(AtomicU64::new(0));
            let mut starting = Some(Starting::new(EVERY, LONG));
            starting.as_ref().unwrap().beat_with(counted(&n));
            assert!(eventually(|| n.load(Ordering::Relaxed) > 0), "no beats");
            if failed {
                starting.as_ref().unwrap().silence();
            } else {
                starting = None;
            }
            let at_end = n.load(Ordering::Relaxed);
            std::thread::sleep(10 * EVERY);
            assert_eq!(n.load(Ordering::Relaxed), at_end, "failed: {failed}");
            drop(starting);
        }
    }
}
