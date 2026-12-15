//! The cross-hook exec count (blinding detection, item 8 C).
//!
//! The kernel counts every exec twice, on two dispatch paths
//! ([`trueroot_common::xcount`]): `EXEC_OK` in an fexit program on
//! `bprm_execve` (or `begin_new_exec`), which a BPF trampoline runs, and
//! `EXEC_TP` at the top of the `sched_process_exec` tracepoint program,
//! which `bpf_trace_run3` runs. An exec that succeeded fired the
//! tracepoint, so the two advance together. [`XCheck`] is fed both once a
//! tick and watches `gap = EXEC_OK - EXEC_TP`:
//!
//! - the gap rising and staying up is execs whose tracepoint program never
//!   ran ([`Tamper::HookStarved`]): a hook that keeps tracepoint programs
//!   from running for some processes, or the exec program detached while
//!   its pin remains;
//! - the gap falling and staying down is the trampoline program not
//!   running ([`Tamper::TrampolineStarved`]).
//!
//! A sample is noisy. An exec in flight between the two count points has
//! bumped one counter alone: on `bprm_execve` the tracepoint fires before
//! the function returns, so the sample is low; on `begin_new_exec` the
//! function returns before the tracepoint, so the sample is high. The two
//! map reads are not atomic either (the reader takes `EXEC_OK` first, so an
//! exec that completes between them lowers the sample). Noise passes; a
//! loss moves every later sample. So the check never judges one sample: it
//! is tamper only when *every* one of the last [`WINDOW`] samples is at
//! least K above the highest sample of the reference window, or at least K
//! below its lowest. The reference is the first full window, then the
//! window at each verdict, so one loss is reported once.
//!
//! What it does not catch: a hook on both paths, a rootkit that rewrites
//! `XCOUNT`, BPF run by the interpreter, and anything in place before the
//! first full window. See `docs/limitations.md`.

use std::collections::VecDeque;

use trueroot_events::Tamper;

/// Samples (ticks) the verdict looks back over.
pub const WINDOW: usize = 10;

/// The rise or fall that is tamper, by the function the trampoline count
/// is attached to. `bprm_execve` returning 0 is exactly when the
/// tracepoint fired; `begin_new_exec` also counts the rare exec whose
/// binary loader fails after it, with no tracepoint.
pub fn threshold(variant: &str) -> u64 {
    if variant == "bprm_execve" { 3 } else { 5 }
}

/// `exec_ok - exec_tp`, signed; the counters may wrap.
fn gap(exec_ok: u64, exec_tp: u64) -> i64 {
    exec_ok.wrapping_sub(exec_tp).cast_signed()
}

/// What `status.json` `cross_hook` shows of the check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub exec_ok: u64,
    pub exec_tp: u64,
    /// The last sample: `exec_ok - exec_tp`.
    pub gap: i64,
    /// The lowest sample in the window.
    pub window_min_gap: i64,
    /// The highest gap of the first full window; `None` until then, and no
    /// verdict before that.
    pub baseline: Option<i64>,
    /// How far the window's lowest sample is above the baseline: execs
    /// that succeeded and that the tracepoint program never counted.
    pub lost_execs: u64,
}

/// The state machine; one [`XCheck::observe`] per tick.
#[derive(Debug)]
pub struct XCheck {
    k: i64,
    window: VecDeque<i64>,
    baseline: Option<i64>,
    /// What a rise or fall is measured from: the lowest and highest sample
    /// of the first full window, then of the window at each verdict.
    reference: (i64, i64),
    last: (u64, u64),
}

impl XCheck {
    pub fn new(k: u64) -> Self {
        Self {
            k: i64::try_from(k).unwrap_or(i64::MAX),
            window: VecDeque::with_capacity(WINDOW),
            baseline: None,
            reference: (0, 0),
            last: (0, 0),
        }
    }

    /// One reading of the two counters. The tamper this reading completes,
    /// if any.
    pub fn observe(&mut self, exec_ok: u64, exec_tp: u64) -> Option<Tamper> {
        self.last = (exec_ok, exec_tp);
        if self.window.len() == WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(gap(exec_ok, exec_tp));
        if self.window.len() < WINDOW {
            return None;
        }
        let (min, max) = self.range();
        if self.baseline.is_none() {
            self.baseline = Some(max);
            self.reference = (min, max);
            return None;
        }
        let (low, high) = self.reference;
        let tamper = if min.saturating_sub(high) >= self.k {
            Tamper::HookStarved
        } else if low.saturating_sub(max) >= self.k {
            Tamper::TrampolineStarved
        } else {
            return None;
        };
        self.reference = (min, max);
        Some(tamper)
    }

    /// The lowest and highest sample in the window; (0, 0) when empty.
    fn range(&self) -> (i64, i64) {
        let min = self.window.iter().copied().min().unwrap_or(0);
        let max = self.window.iter().copied().max().unwrap_or(0);
        (min, max)
    }

    pub fn snapshot(&self) -> Snapshot {
        let (exec_ok, exec_tp) = self.last;
        let (min, _) = self.range();
        let lost = self.baseline.map_or(0, |b| min.saturating_sub(b).max(0));
        Snapshot {
            exec_ok,
            exec_tp,
            gap: gap(exec_ok, exec_tp),
            window_min_gap: min,
            baseline: self.baseline,
            lost_execs: lost.unsigned_abs(),
        }
    }
}

/// The `status.json` block for a check on `variant`.
pub fn status(variant: &str, snap: &Snapshot) -> crate::status::CrossHookStatus {
    crate::status::CrossHookStatus {
        variant: variant.to_owned(),
        exec_ok: snap.exec_ok,
        exec_tp: snap.exec_tp,
        gap: snap.gap,
        window_min_gap: snap.window_min_gap,
        baseline: snap.baseline,
        lost_execs: snap.lost_execs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{CrossHookStatus, Status};

    #[test]
    fn the_status_block_carries_the_snapshot() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        feed(&mut x, &[4; WINDOW]);
        assert_eq!(
            status("bprm_execve", &x.snapshot()),
            CrossHookStatus {
                variant: "bprm_execve".into(),
                exec_ok: 104,
                exec_tp: 100,
                gap: 4,
                window_min_gap: 4,
                baseline: Some(0),
                lost_execs: 4,
            }
        );
    }

    #[test]
    fn the_status_block_is_additive() {
        let old = serde_json::to_value(Status::default()).unwrap();
        assert!(old.get("cross_hook").is_none(), "absent when off");
        let back: Status = serde_json::from_value(old).unwrap();
        assert_eq!(back.cross_hook, None);
        let mut x = XCheck::new(5);
        x.observe(7, 9);
        let s = Status {
            cross_hook: Some(status("begin_new_exec", &x.snapshot())),
            ..Status::default()
        };
        let json = serde_json::to_string(&s).unwrap();
        assert!(
            json.contains(
                r#""cross_hook":{"variant":"begin_new_exec","exec_ok":7,"exec_tp":9,"gap":-2,"window_min_gap":-2,"lost_execs":0}"#
            ),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<Status>(&json).unwrap(), s);
    }

    /// Feeds `gaps` as (`100 + gap`, 100) readings; the verdict of each.
    fn feed(x: &mut XCheck, gaps: &[i64]) -> Vec<Option<Tamper>> {
        gaps.iter()
            .map(|g| x.observe(100u64.wrapping_add_signed(*g), 100))
            .collect()
    }

    fn fired(v: &[Option<Tamper>]) -> Vec<Tamper> {
        v.iter().flatten().copied().collect()
    }

    #[test]
    fn nothing_before_the_first_full_window() {
        let mut x = XCheck::new(3);
        // Even a gap far over K: the daemon has no baseline yet.
        let v = feed(&mut x, &[0, 0, 0, 0, 50, 50, 50, 50, 50]);
        assert!(fired(&v).is_empty());
        assert_eq!(x.snapshot().baseline, None);
        feed(&mut x, &[50]);
        assert_eq!(x.snapshot().baseline, Some(50));
        assert_eq!(x.snapshot().lost_execs, 0);
    }

    #[test]
    fn an_in_flight_dip_does_not_fire() {
        let mut x = XCheck::new(3);
        let mut v = feed(&mut x, &[0; WINDOW]);
        // Execs between the tracepoint and the return: TP ahead for a
        // sample or two, by more than K at once.
        v.extend(feed(&mut x, &[-1, 0, -4, 0, 0, -2, -5, 0, 0, 0, -1, 0]));
        assert!(fired(&v).is_empty(), "{v:?}");
        let s = x.snapshot();
        assert_eq!((s.baseline, s.lost_execs), (Some(0), 0));
        assert_eq!(s.window_min_gap, -5);
    }

    #[test]
    fn a_dip_in_the_first_window_does_not_lower_the_baseline() {
        let mut x = XCheck::new(3);
        let v = feed(&mut x, &[-2, 0, 0, -1, 0, 0, 0, 0, 0, -3]);
        assert!(fired(&v).is_empty());
        assert_eq!(x.snapshot().baseline, Some(0));
        let v = feed(&mut x, &[0; 2 * WINDOW]);
        assert!(fired(&v).is_empty(), "{v:?}");
        assert_eq!(x.snapshot().lost_execs, 0);
    }

    #[test]
    fn noise_in_the_first_window_is_not_a_later_verdict() {
        // `begin_new_exec`: execs in flight read high. A busy first window
        // must not make the quiet ones after it look like a fall.
        let mut x = XCheck::new(5);
        let mut v = feed(&mut x, &[0, 0, 6, 0, 0, 2, 0, 7, 0, 0]);
        v.extend(feed(&mut x, &[0; 3 * WINDOW]));
        assert!(fired(&v).is_empty(), "{v:?}");
        // `bprm_execve`: they read low, and quiet windows are not a rise.
        let mut x = XCheck::new(3);
        let mut v = feed(&mut x, &[0, -6, 0, 0, -2, 0, 0, -7, 0, 0]);
        v.extend(feed(&mut x, &[0; 3 * WINDOW]));
        assert!(fired(&v).is_empty(), "{v:?}");
    }

    #[test]
    fn a_step_of_k_fires_hook_starved_once() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        // Three execs the tracepoint program never ran for: every later
        // sample is 3 higher. The floor reaches 3 when the last sample from
        // before the loss leaves the window.
        let v = feed(&mut x, &[3; WINDOW - 1]);
        assert!(fired(&v).is_empty(), "fired before the window settled");
        let v = feed(&mut x, &[3]);
        assert_eq!(v, [Some(Tamper::HookStarved)]);
        assert_eq!(x.snapshot().lost_execs, 3);
        let v = feed(&mut x, &[3; 3 * WINDOW]);
        assert!(fired(&v).is_empty(), "the same loss fired again: {v:?}");
        assert_eq!(x.snapshot().lost_execs, 3);
    }

    #[test]
    fn below_k_is_quiet_and_a_later_rise_to_k_fires() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        let v = feed(&mut x, &[2; 2 * WINDOW]);
        assert!(fired(&v).is_empty(), "{v:?}");
        assert_eq!(x.snapshot().lost_execs, 2);
        let v = feed(&mut x, &[3; WINDOW]);
        assert_eq!(fired(&v), [Tamper::HookStarved]);
        assert_eq!(x.snapshot().lost_execs, 3);
    }

    #[test]
    fn a_burst_reports_its_size() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        // 20 hidden execs inside one tick, with in-flight noise after.
        let v = feed(&mut x, &[20, 19, 20, 20, 18, 20, 20, 20, 20, 20, 20, 20]);
        assert_eq!(fired(&v), [Tamper::HookStarved]);
        feed(&mut x, &[20; WINDOW]);
        let s = x.snapshot();
        assert_eq!(s.lost_execs, 20);
        assert_eq!((s.gap, s.window_min_gap), (20, 20));
    }

    #[test]
    fn a_second_loss_fires_again() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        assert_eq!(fired(&feed(&mut x, &[5; WINDOW])), [Tamper::HookStarved]);
        assert_eq!(fired(&feed(&mut x, &[9; WINDOW])), [Tamper::HookStarved]);
        assert_eq!(x.snapshot().lost_execs, 9);
    }

    #[test]
    fn a_negative_step_of_k_fires_trampoline_starved_once() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        // The tracepoint program counts execs the trampoline program never
        // saw: every later sample is 3 lower, whatever the noise.
        let v = feed(&mut x, &[-3, -4, -3, -3, -3, -5, -3, -3, -3]);
        assert!(fired(&v).is_empty(), "fired before the window settled");
        let v = feed(&mut x, &[-3]);
        assert_eq!(v, [Some(Tamper::TrampolineStarved)]);
        let v = feed(&mut x, &[-3; 3 * WINDOW]);
        assert!(fired(&v).is_empty(), "{v:?}");
        assert_eq!(x.snapshot().lost_execs, 0);
    }

    #[test]
    fn counter_wrap_does_not_fire() {
        let mut x = XCheck::new(3);
        let start = u64::MAX - 4;
        let mut v = Vec::new();
        for i in 0..3 * WINDOW as u64 {
            // Both counters cross u64::MAX together, one exec a tick.
            v.push(x.observe(start.wrapping_add(i), start.wrapping_add(i)));
        }
        assert!(fired(&v).is_empty(), "{v:?}");
        let s = x.snapshot();
        assert_eq!((s.gap, s.lost_execs), (0, 0));
        assert!(s.exec_ok < 100, "the counters wrapped: {}", s.exec_ok);
    }

    #[test]
    fn counters_apart_at_start_are_the_baseline() {
        // A restart: the map is pinned, so the counters kept running while
        // the old and new programs were both attached, in any order.
        for apart in [57i64, -57] {
            let mut x = XCheck::new(3);
            let v = feed(&mut x, &[apart; 3 * WINDOW]);
            assert!(fired(&v).is_empty(), "{apart}: {v:?}");
            let s = x.snapshot();
            assert_eq!((s.baseline, s.lost_execs), (Some(apart), 0));
        }
    }

    #[test]
    fn the_snapshot_carries_the_last_reading() {
        let mut x = XCheck::new(3);
        x.observe(1000, 998);
        let s = x.snapshot();
        assert_eq!((s.exec_ok, s.exec_tp, s.gap), (1000, 998, 2));
        assert_eq!(s.window_min_gap, 2);
    }

    #[test]
    fn the_threshold_follows_the_variant() {
        assert_eq!(threshold("bprm_execve"), 3);
        assert_eq!(threshold("begin_new_exec"), 5);
    }
}
