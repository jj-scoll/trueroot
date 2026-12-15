//! Lease arithmetic in `CLOCK_BOOTTIME` nanoseconds, the clock the kernel
//! programs compare against.

/// The shortest lease, in seconds.
pub const MIN_S: u64 = 5;

/// The end of a lease that starts at `now_boot_ns`: the asked length, or
/// `default_s`, clamped to `[5, max_s]`, saturating.
pub fn until(now_boot_ns: u64, asked_s: Option<u64>, default_s: u64, max_s: u64) -> u64 {
    let s = asked_s.unwrap_or(default_s).clamp(MIN_S, max_s.max(MIN_S));
    now_boot_ns.saturating_add(s.saturating_mul(1_000_000_000))
}

/// A lease is live while `now <= until`, as the programs compare.
pub fn live(until: u64, now: u64) -> bool {
    now <= until
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;

    #[test]
    fn lease_is_clamped_and_saturates() {
        assert_eq!(until(100, None, 60, 600), 100 + 60 * S);
        assert_eq!(until(100, Some(90), 60, 600), 100 + 90 * S);
        assert_eq!(until(100, Some(1), 60, 600), 100 + 5 * S);
        assert_eq!(until(100, Some(0), 60, 600), 100 + 5 * S);
        assert_eq!(until(100, Some(9999), 60, 600), 100 + 600 * S);
        assert_eq!(until(u64::MAX - 1, Some(60), 60, 600), u64::MAX);
        assert_eq!(until(0, Some(u64::MAX), 60, u64::MAX), u64::MAX);
    }

    #[test]
    fn lease_live_is_inclusive() {
        assert!(live(10, 9));
        assert!(live(10, 10));
        assert!(!live(10, 11));
        assert!(!live(0, 1));
    }
}
