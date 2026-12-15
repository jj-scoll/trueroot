//! `CLOCK_BOOTTIME`, the clock `bpf_ktime_get_boot_ns()` reads in the kernel,
//! and the [`Clock`] seam that maps it to wall-clock time.

use std::io;

use jiff::Timestamp;

/// Nanoseconds since boot, including suspend.
pub fn boottime_ns() -> io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Both fields are non-negative for CLOCK_BOOTTIME.
    Ok((ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64)
}

/// Source of wall-clock and boot time; tests substitute a fake.
pub trait Clock: Send + Sync + 'static {
    fn now_utc(&self) -> Timestamp;
    /// `CLOCK_BOOTTIME` in nanoseconds, the base of every kernel timestamp;
    /// `None` when it cannot be read.
    ///
    /// The default is `None`, so a clock that only knows wall time (a test
    /// fake) needs no extra method; [`Clock::wall`] is then `None` too.
    fn boot_ns(&self) -> Option<u64> {
        None
    }

    /// Wall-clock time of a kernel `ts_boot_ns`:
    /// `now_utc - (boot_ns - ts_boot_ns)`. A timestamp from the future
    /// (clock skew between the two reads) maps to `now_utc`. `None` when
    /// the boot clock is unreadable; callers must count that and decide a
    /// fallback (the entity cache stamps `now_utc` and counts it).
    fn wall(&self, ts_boot_ns: u64) -> Option<Timestamp> {
        let now = self.now_utc();
        let age = self.boot_ns()?.saturating_sub(ts_boot_ns) as i128;
        Some(Timestamp::from_nanosecond(now.as_nanosecond() - age).unwrap_or(now))
    }
}

/// The real clocks.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> Timestamp {
        Timestamp::now()
    }

    fn boot_ns(&self) -> Option<u64> {
        boottime_ns().ok()
    }
}

/// A settable clock for tests. Wall time only: `boot_ns` keeps the trait
/// default (`None`).
#[derive(Debug)]
pub struct FakeClock(std::sync::Mutex<Timestamp>);

impl FakeClock {
    pub fn new(at: Timestamp) -> Self {
        Self(std::sync::Mutex::new(at))
    }

    pub fn set(&self, at: Timestamp) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = at;
    }
}

impl Clock for FakeClock {
    fn now_utc(&self) -> Timestamp {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}
