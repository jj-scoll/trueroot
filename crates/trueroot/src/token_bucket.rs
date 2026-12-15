//! Byte-rate limiter for the ECS sink.
//!
//! Time is passed in rather than read, so tests need no sleeping.

use std::time::Instant;

/// Token bucket: `rate_per_s` tokens accrue per second up to `capacity`.
pub struct TokenBucket {
    rate_per_s: u64,
    capacity: u64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    /// A full bucket as of `now`.
    pub fn new(rate_per_s: u64, capacity: u64, now: Instant) -> Self {
        Self {
            rate_per_s,
            capacity,
            tokens: capacity as f64,
            last: now,
        }
    }

    /// Try to spend `n` tokens at `now`. A request larger than `capacity`
    /// would never fit, so it is admitted when the bucket is full (and drains
    /// it to zero) rather than being refused forever.
    pub fn take(&mut self, n: u64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = self.last.max(now);
        self.tokens = (self.tokens + elapsed * self.rate_per_s as f64).min(self.capacity as f64);
        if self.tokens >= n as f64 || self.tokens >= self.capacity as f64 {
            self.tokens = (self.tokens - n as f64).max(0.0);
            true
        } else {
            false
        }
    }
}
