//! The userspace half of the in-kernel watchdog: `HEARTBEAT[0]` holds the
//! `CLOCK_BOOTTIME` ns of the daemon's last beat, and the kernel's
//! `enforcing()` treats a beat older than `CONFIG[HEARTBEAT_TIMEOUT_NS]` as a
//! dead daemon and falls open.

use std::io;
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use aya::maps::{Array, MapData};

use crate::clock::boottime_ns;

/// Beat interval. The daemon's main loop calls [`Heartbeat::beat`] this often.
pub const INTERVAL: Duration = Duration::from_secs(1);

/// Runs `work` with `beat` called every `interval` until it returns: for work
/// before the main loop that can take longer than the kernel waits for a beat.
pub fn beating<T>(interval: Duration, beat: impl Fn() + Send, work: impl FnOnce() -> T) -> T {
    thread::scope(|s| {
        // Dropped when `work` returns or panics, which ends the thread.
        let (_working, done) = mpsc::channel::<()>();
        s.spawn(move || {
            while done.recv_timeout(interval) == Err(RecvTimeoutError::Timeout) {
                beat();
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Instant;

    use super::*;

    #[test]
    fn beats_until_the_work_is_done() {
        let beats = AtomicU32::new(0);
        let count = || beats.load(Ordering::Relaxed);
        let beat = || {
            beats.fetch_add(1, Ordering::Relaxed);
        };
        let start = Instant::now();
        let seen = beating(Duration::from_millis(1), beat, || {
            while count() < 3 && start.elapsed() < Duration::from_secs(10) {
                thread::sleep(Duration::from_millis(1));
            }
            count()
        });
        assert!(seen >= 3, "{seen} beats");
        let after = count();
        thread::sleep(Duration::from_millis(20));
        assert_eq!(count(), after, "still beating");
    }
}
