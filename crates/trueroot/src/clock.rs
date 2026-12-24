//! `CLOCK_BOOTTIME`, the clock `bpf_ktime_get_boot_ns()` reads in the kernel,
//! the [`Clock`] seam that maps it to wall-clock time, and the
//! [`RetentionClock`] that says which stored days are old enough to delete.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

/// Nanoseconds since boot, including suspend.
pub fn boottime_ns() -> io::Result<u64> {
    clock_ns(libc::CLOCK_BOOTTIME)
}

/// Reads `CLOCK_BOOTTIME` or `CLOCK_MONOTONIC`.
fn clock_ns(id: libc::clockid_t) -> io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // Both fields are non-negative for these clocks.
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

    /// How long the host has been suspended since it booted, as far as known.
    fn suspended(&self) -> Duration {
        Duration::ZERO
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

    fn suspended(&self) -> Duration {
        // The monotonic clock stands still in a suspend, the boot clock not.
        let awake = clock_ns(libc::CLOCK_MONOTONIC);
        boottime_ns()
            .and_then(|boot| Ok(Duration::from_nanos(boot.saturating_sub(awake?))))
            .unwrap_or_default()
    }
}

/// The UTC day of `ts`.
pub fn day_of(ts: Timestamp) -> Date {
    TimeZone::UTC.to_datetime(ts).date()
}

/// Whether `day` is more than `retention_days` before `today`.
pub fn past_retention(day: Date, today: Date, retention_days: u32) -> bool {
    today
        .since(day)
        .is_ok_and(|age| i64::from(age.get_days()) > i64::from(retention_days))
}

/// How long the wall clock must have run evenly with the boot clock before
/// anything is deleted for its age. Longer than the longest usual interval
/// between two NTP polls (2048 s), so that a wrong time can be put right.
pub const STEADY_FOR: Duration = Duration::from_secs(3600);
/// Wall and boot clock drifting apart by less than this is not a step.
const STEP_NS: u128 = 60 * 1_000_000_000;
/// A suspend this long is not believed at once. Shorter ones are, so that a
/// host suspended every night still deletes on time.
const LONG_SUSPEND: Duration = Duration::from_secs(86_400);

/// Decides which days of stored data are past their retention, without
/// believing a wall clock that has just been stepped.
///
/// Files are named by the wall clock's day, so a clock that is wrong for a
/// few seconds would age out everything stored. Two rules prevent that:
///
/// - Nothing is past its retention until the wall clock has run evenly with
///   the boot clock for [`STEADY_FOR`], counted from the start of the daemon
///   (it cannot see a step before that), from the last step or from the last
///   suspend of [`LONG_SUSPEND`]. The boot clock counts suspend, so a suspend
///   is not a step; but its length can come from the RTC, and a wrong one sets
///   both clocks ahead.
/// - A day that was today while this process ran is as old as the boot clock
///   says. What was stored under a wrong date is not old when the date is put
///   right.
///
/// Without a boot clock (see [`Clock::boot_ns`]) the wall clock is believed.
pub struct RetentionClock {
    clock: Arc<dyn Clock>,
    /// Whose files these are, for the log.
    what: &'static str,
    /// Wall minus boot time, and the boot time it was first seen at, in ns.
    steady: Option<(i128, u64)>,
    /// [`Clock::suspended`] at the last look.
    suspended: Duration,
    /// When each day was last today, in boot time ns.
    seen: BTreeMap<Date, u64>,
}

impl RetentionClock {
    pub fn new(clock: Arc<dyn Clock>, what: &'static str) -> Self {
        let mut c = Self {
            clock,
            what,
            steady: None,
            suspended: Duration::ZERO,
            seen: BTreeMap::new(),
        };
        c.today();
        let _ = c.expired(0);
        c
    }

    /// The UTC day to store something under now.
    pub fn today(&mut self) -> Date {
        let day = day_of(self.clock.now_utc());
        if let Some(boot) = self.clock.boot_ns() {
            self.seen.insert(day, boot);
        }
        day
    }

    /// Reads the clocks once and returns the test for days that
    /// `retention_days` alone is reason to delete.
    pub fn expired(&mut self, retention_days: u32) -> impl Fn(Date) -> bool + use<> {
        let now = self.clock.now_utc();
        let boot = self.clock.boot_ns();
        let steady = boot.is_none_or(|boot| self.is_steady(now, boot));
        let seen = self.seen.clone();
        move |day| {
            let recent = boot.zip(seen.get(&day)).is_some_and(|(boot, at)| {
                let age = Duration::from_nanos(boot.saturating_sub(*at));
                age.as_secs() < u64::from(retention_days) * 86_400
            });
            steady && !recent && past_retention(day, day_of(now), retention_days)
        }
    }

    fn is_steady(&mut self, now: Timestamp, boot: u64) -> bool {
        let offset = now.as_nanosecond() - i128::from(boot);
        let suspended = self.clock.suspended();
        let slept = suspended.saturating_sub(self.suspended);
        self.suspended = suspended;
        if let Some((was, since)) = self.steady {
            let step = offset - was;
            let (what, hold) = (self.what, STEADY_FOR.as_secs());
            if step.unsigned_abs() >= STEP_NS {
                log::warn!(
                    "{what}: the wall clock was stepped by {} s; nothing is deleted for its age \
                     until it has been steady for {hold} s",
                    step / 1_000_000_000
                );
            } else if slept >= LONG_SUSPEND {
                log::info!(
                    "{what}: the host was suspended for {} s; nothing is deleted for its age \
                     until the wall clock has been steady for {hold} s",
                    slept.as_secs()
                );
            } else {
                return u128::from(boot.saturating_sub(since)) >= STEADY_FOR.as_nanos();
            }
        }
        self.steady = Some((offset, boot));
        false
    }
}

/// A settable clock for tests: wall time, and boot time when made by
/// [`FakeClock::booted`]; last the time suspended.
#[derive(Debug)]
pub struct FakeClock(std::sync::Mutex<(Timestamp, Option<u64>, Duration)>);

impl FakeClock {
    /// Wall time only: `boot_ns` is `None`.
    pub fn new(at: Timestamp) -> Self {
        Self(std::sync::Mutex::new((at, None, Duration::ZERO)))
    }

    /// The clock of a host that booted at `at`.
    pub fn booted(at: Timestamp) -> Self {
        Self(std::sync::Mutex::new((at, Some(0), Duration::ZERO)))
    }

    /// Steps the wall clock; boot time stays.
    pub fn set(&self, at: Timestamp) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).0 = at;
    }

    /// Lets time pass on both clocks.
    pub fn advance(&self, by: Duration) {
        let mut t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        t.0 += by;
        if let Some(boot) = &mut t.1 {
            *boot += by.as_nanos() as u64;
        }
    }

    /// Suspends the host for `by`, by its RTC.
    pub fn suspend(&self, by: Duration) {
        self.advance(by);
        self.0.lock().unwrap_or_else(|e| e.into_inner()).2 += by;
    }
}

impl Clock for FakeClock {
    fn now_utc(&self) -> Timestamp {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).0
    }

    fn boot_ns(&self) -> Option<u64> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).1
    }

    fn suspended(&self) -> Duration {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).2
    }
}
