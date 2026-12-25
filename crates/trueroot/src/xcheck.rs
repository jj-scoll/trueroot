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
//! least K above, or K below, where the gap was within the last hour.
//!
//! K is a rate, not a budget for the daemon's life. A healthy kernel
//! loses a count now and then: it skips a trampoline program that is
//! already running on the CPU (a task preempted inside it), and on
//! `begin_new_exec` an exec whose loader fails afterwards is counted with
//! no tracepoint. So the check keeps a reference every [`EPOCH`] readings,
//! [`HISTORY`] of them, and measures a rise from the lowest and a fall from
//! the highest: fewer than K in an hour is forgiven as the references age
//! out. A verdict moves the references of its own direction only, so one
//! loss is reported once and the gap coming back is not the opposite
//! verdict.
//!
//! Runs the kernel says it skipped (each program's `recursion_misses`)
//! are explained and are no verdict, as far as they go: the trampoline
//! program's explain a fall, the tracepoint program's a rise (on a kernel
//! that runs tracepoint programs preemptibly; nobody hid those execs, and
//! [`Skipped`] counts the ones that left no record). So are execs a tracer
//! is holding. A
//! traced exec stops (`PTRACE_EVENT_EXEC`) after the tracepoint and
//! before `bprm_execve` returns, for as long as the tracer likes, so a
//! fall of K is weighed against the tasks in a tracing stop.
//! A window that may be held execs is never a reference: the first one is
//! not taken while any task is in a tracing stop (the check is not armed,
//! and says so: [`Snapshot::arming_deferred`]), and later, while the gap
//! is below the newest reference and a task is in a tracing stop, none is
//! taken or dropped (the hour stops running).
//!
//! What it does not catch: a hook on both paths, a rootkit that rewrites
//! `XCOUNT`, BPF run by the interpreter, anything in place before the
//! first full window, and a loss slower than K an hour. See
//! `docs/limitations.md`.

use std::collections::VecDeque;

use trueroot_events::Tamper;

/// How the loader's reason starts when no exec count program attached
/// and the check is off. Coverage reads `degraded` by it
/// (`coverage::snapshot_from_status`).
pub const OFF_REASON: &str = "the cross-hook exec count is off";

/// Samples (ticks) the verdict looks back over.
pub const WINDOW: usize = 10;

/// Readings between two references kept.
pub const EPOCH: usize = 60;

/// References kept: with [`EPOCH`], the hour K is counted over.
pub const HISTORY: usize = 60;

/// Runs the kernel skipped because the program was already running on
/// that CPU (`bpf_prog_info.recursion_misses`), for each of the two
/// counting programs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Misses {
    /// The fexit program: each is a count `EXEC_OK` may lack.
    pub trampoline: u64,
    /// The `sched_process_exec` program: each is an exec `EXEC_TP` lacks.
    pub tracepoint: u64,
}

/// Where the gap was at one time: the lowest and highest sample of that
/// window, and the two programs' skipped runs by then.
#[derive(Debug, Clone, Copy)]
struct Reference {
    low: i64,
    high: i64,
    misses: Misses,
}

/// The rise or fall that is tamper, by the function the trampoline count
/// is attached to. `bprm_execve` returning 0 is exactly when the
/// tracepoint fired; `begin_new_exec` also counts the rare exec whose
/// binary loader fails after it, with no tracepoint.
pub fn threshold(variant: &str) -> u64 {
    if variant == "bprm_execve" { 3 } else { 5 }
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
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
    /// The highest gap of the window the first reference was taken from;
    /// `None` until then (the first full window with no task in a tracing
    /// stop), and no verdict before that.
    pub baseline: Option<i64>,
    /// How far the window's lowest sample is above the baseline: execs
    /// that succeeded and that the tracepoint program never counted.
    pub lost_execs: u64,
    /// Runs of the trampoline program the kernel skipped.
    pub recursion_misses: u64,
    /// Runs of the `sched_process_exec` program the kernel skipped.
    pub tp_recursion_misses: u64,
    /// Tasks in a tracing stop that keep the check from taking its first
    /// reference; 0 once it has one.
    pub arming_deferred: u64,
}

/// The state machine; one [`XCheck::observe`] per tick.
#[derive(Debug)]
pub struct XCheck {
    k: i64,
    window: VecDeque<i64>,
    baseline: Option<i64>,
    /// What a rise or fall is measured from, oldest first.
    history: VecDeque<Reference>,
    /// Readings since the newest reference; before the first one,
    /// readings until it is tried again.
    since: usize,
    /// Tasks in a tracing stop when the first reference was last tried.
    deferred: u64,
    last: (u64, u64),
    misses: Misses,
}

impl XCheck {
    pub fn new(k: u64) -> Self {
        Self {
            k: i64::try_from(k).unwrap_or(i64::MAX),
            window: VecDeque::with_capacity(WINDOW),
            baseline: None,
            history: VecDeque::with_capacity(HISTORY),
            since: 0,
            deferred: 0,
            last: (0, 0),
            misses: Misses::default(),
        }
    }

    /// One reading of the two counters, with `misses`, the runs of the two
    /// programs the kernel has skipped so far. `held` counts the
    /// tasks in a tracing stop; it is called for the first reference
    /// (again every [`EPOCH`] readings until it counts none) and then only
    /// when the gap has fallen.
    /// The tamper this reading completes, if any.
    pub fn observe(
        &mut self,
        exec_ok: u64,
        exec_tp: u64,
        misses: Misses,
        held: impl FnOnce() -> u64,
    ) -> Option<Tamper> {
        self.last = (exec_ok, exec_tp);
        // The kernel's counts only grow: a reading that failed (0) is the
        // last one again.
        let misses = Misses {
            trampoline: self.misses.trampoline.max(misses.trampoline),
            tracepoint: self.misses.tracepoint.max(misses.tracepoint),
        };
        self.misses = misses;
        if self.window.len() == WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(gap(exec_ok, exec_tp));
        if self.window.len() < WINDOW {
            return None;
        }
        let (min, max) = self.range();
        let now = Reference {
            low: min,
            high: max,
            misses,
        };
        let Some(newest) = self.history.back().copied() else {
            // Tasks in a tracing stop now may be execs parked since before
            // the daemon started, each holding the gap one down, or other
            // stops that hold it nowhere: with any there, where the gap
            // belongs is not known, so no reference is taken. Asked again
            // an epoch on.
            if self.since > 0 {
                self.since -= 1;
                return None;
            }
            self.deferred = held();
            if self.deferred > 0 {
                self.since = EPOCH - 1;
                return None;
            }
            self.baseline = Some(max);
            self.history.push_back(now);
            return None;
        };
        self.since += 1;
        let from = |f: fn(&Reference) -> i64| self.history.iter().map(f);
        let rise = min.saturating_sub(from(|r| r.high).min().unwrap_or(max));
        let fall = from(|r| r.low).max().unwrap_or(min).saturating_sub(max);
        let since = |now: u64, f: fn(&Reference) -> u64| {
            let then = self.history.iter().map(f).min().unwrap_or(now);
            signed(now.saturating_sub(then))
        };
        let skipped = since(misses.trampoline, |r| r.misses.trampoline);
        let unseen = since(misses.tracepoint, |r| r.misses.tracepoint);
        let mut ask = Some(held);
        let mut count = None;
        let mut held = || *count.get_or_insert_with(|| ask.take().map_or(0, |f| signed(f())));
        let tamper = if rise.saturating_sub(unseen) >= self.k {
            for r in &mut self.history {
                r.high = r.high.max(min);
                r.misses.tracepoint = misses.tracepoint;
            }
            Some(Tamper::HookStarved)
        } else if fall.saturating_sub(skipped) >= self.k
            && fall.saturating_sub(skipped).saturating_sub(held()) >= self.k
        {
            for r in &mut self.history {
                r.low = r.low.min(max);
                r.misses.trampoline = misses.trampoline;
            }
            Some(Tamper::TrampolineStarved)
        } else {
            None
        };
        if self.since >= EPOCH {
            self.since = 0;
            // A window below the last reference with a task in a tracing
            // stop may be held execs: measured from, the resume would be
            // a rise.
            if max >= newest.low || held() == 0 {
                if self.history.len() == HISTORY {
                    self.history.pop_front();
                }
                self.history.push_back(now);
            }
        }
        tamper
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
            recursion_misses: self.misses.trampoline,
            tp_recursion_misses: self.misses.tracepoint,
            arming_deferred: self.deferred,
        }
    }
}

/// Readings an exec may take from the skip to the end of its recovery: a
/// skip without one for this long is a loss.
pub const SETTLE: usize = 3;

/// Execs that left no record because the kernel skipped the exec program.
#[derive(Debug, Default)]
pub struct Skipped {
    misses: u64,
    recovered: u64,
    /// The last [`SETTLE`] readings of the skips without a recovery.
    open: VecDeque<u64>,
    lost: u64,
}

impl Skipped {
    /// One reading, `misses` taken before `recovered`: runs of the exec
    /// program the kernel skipped, and execs the recovery program recorded,
    /// both since this daemon attached them. The execs lost so far.
    ///
    /// The recovery program also records an exec that was kept from the
    /// exec program without a skip. Those are [`Tamper::HookStarved`]; they
    /// make this count too low by as many.
    pub fn observe(&mut self, misses: u64, recovered: u64) -> u64 {
        // Both only grow: a reading that failed (0) is the last one again.
        self.misses = self.misses.max(misses);
        self.recovered = self.recovered.max(recovered);
        if self.open.len() == SETTLE {
            self.open.pop_front();
        }
        self.open
            .push_back(self.misses.saturating_sub(self.recovered));
        if self.open.len() == SETTLE {
            let settled = self.open.iter().copied().min().unwrap_or(0);
            self.lost = self.lost.max(settled);
        }
        self.lost
    }
}

/// Tasks stopped under ptrace, from `proc` (`/proc`): what [`XCheck`] is
/// given as the execs a tracer may be holding.
pub fn traced_stops(proc: &std::path::Path) -> u64 {
    let Ok(dir) = std::fs::read_dir(proc) else {
        return 0;
    };
    let traced = |e: std::fs::DirEntry| {
        let name = e.file_name();
        if !name.as_encoded_bytes().first()?.is_ascii_digit() {
            return None;
        }
        // `pid (comm) state ...`; the comm may hold anything, so the state
        // is what follows the last `)`.
        let stat = std::fs::read(e.path().join("stat")).ok()?;
        let close = stat.iter().rposition(|b| *b == b')')?;
        (stat.get(close + 2) == Some(&b't')).then_some(())
    };
    dir.flatten().filter_map(traced).count() as u64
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
        recursion_misses: snap.recursion_misses,
        tp_recursion_misses: snap.tp_recursion_misses,
        arming_deferred: snap.arming_deferred,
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
                recursion_misses: 0,
                tp_recursion_misses: 0,
                arming_deferred: 0,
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
        x.observe(7, 9, Misses::default(), || 0);
        let s = Status {
            cross_hook: Some(status("begin_new_exec", &x.snapshot())),
            ..Status::default()
        };
        let json = serde_json::to_string(&s).unwrap();
        assert!(
            json.contains(
                r#""cross_hook":{"variant":"begin_new_exec","exec_ok":7,"exec_tp":9,"gap":-2,"window_min_gap":-2,"lost_execs":0,"recursion_misses":0,"tp_recursion_misses":0,"arming_deferred":0}"#
            ),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<Status>(&json).unwrap(), s);
    }

    #[test]
    fn a_skipped_exec_nobody_recovered_is_lost() {
        let mut s = Skipped::default();
        assert_eq!(s.observe(0, 0), 0);
        let seen: Vec<u64> = (0..SETTLE + 1).map(|_| s.observe(2, 0)).collect();
        assert_eq!(seen, [0, 0, 2, 2]);
        // Two more, one of them recovered.
        let seen: Vec<u64> = (0..SETTLE).map(|_| s.observe(4, 1)).collect();
        assert_eq!(seen, [2, 2, 3]);
    }

    #[test]
    fn a_recovered_exec_is_never_lost() {
        let mut s = Skipped::default();
        // Read between the skip and the recovery, again and again.
        for n in 1..50 {
            assert_eq!(s.observe(n, n - 1), 0, "reading {n}");
            assert_eq!(s.observe(n, n), 0, "reading {n}");
        }
    }

    #[test]
    fn a_loss_is_not_taken_back() {
        let mut s = Skipped::default();
        for _ in 0..SETTLE {
            s.observe(5, 0);
        }
        // A recovery that came late, then a reading that failed.
        for _ in 0..2 * SETTLE {
            assert_eq!(s.observe(5, 5), 5);
        }
        assert_eq!(s.observe(0, 0), 5);
    }

    #[test]
    fn more_recovered_than_skipped_is_no_loss() {
        let mut s = Skipped::default();
        for _ in 0..2 * SETTLE {
            assert_eq!(s.observe(1, 9), 0);
        }
    }

    /// Feeds `gaps` as (`100 + gap`, 100) readings; the verdict of each.
    fn feed(x: &mut XCheck, gaps: &[i64]) -> Vec<Option<Tamper>> {
        gaps.iter()
            .map(|g| x.observe(100u64.wrapping_add_signed(*g), 100, Misses::default(), || 0))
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
            v.push(x.observe(
                start.wrapping_add(i),
                start.wrapping_add(i),
                Misses::default(),
                || 0,
            ));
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
        x.observe(1000, 998, Misses::default(), || 0);
        let s = x.snapshot();
        assert_eq!((s.exec_ok, s.exec_tp, s.gap), (1000, 998, 2));
        assert_eq!(s.window_min_gap, 2);
    }

    #[test]
    fn the_threshold_follows_the_variant() {
        assert_eq!(threshold("bprm_execve"), 3);
        assert_eq!(threshold("begin_new_exec"), 5);
    }

    /// `n` readings at `gap`, with `held` tasks stopped under ptrace.
    fn hold(x: &mut XCheck, gap: i64, held: u64, n: usize) -> Vec<Tamper> {
        (0..n)
            .filter_map(|_| {
                x.observe(
                    100u64.wrapping_add_signed(gap),
                    100,
                    Misses::default(),
                    || held,
                )
            })
            .collect()
    }

    /// Review finding 1: K is a rate, not a lifetime budget. One exec
    /// drifting every half hour (a trampoline run the kernel skipped, a
    /// loader failing after `begin_new_exec`) never adds up to a verdict.
    #[test]
    fn slow_drift_is_forgiven() {
        for step in [1i64, -1] {
            let mut x = XCheck::new(3);
            let mut fired = Vec::new();
            for i in 0..10 {
                fired.extend(hold(&mut x, i * step, 0, 1800));
            }
            assert!(fired.is_empty(), "{step}: {fired:?}");
        }
    }

    /// The same K inside the hour is still a verdict, raised once.
    #[test]
    fn k_within_the_hour_fires() {
        let mut x = XCheck::new(3);
        let mut fired = Vec::new();
        for i in 0..=3 {
            fired.extend(hold(&mut x, i, 0, 600));
        }
        fired.extend(hold(&mut x, 3, 0, 2 * HISTORY * EPOCH));
        assert_eq!(fired, [Tamper::HookStarved]);
    }

    /// Review finding 2: execs held in their ptrace exec-stop (after the
    /// tracepoint, before `bprm_execve` returns) across many readings are
    /// neither verdict, held or resumed.
    #[test]
    fn execs_held_under_ptrace_then_resumed_are_no_verdict() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        let mut fired = hold(&mut x, -4, 4, 3 * WINDOW);
        fired.extend(hold(&mut x, 0, 0, 3 * WINDOW));
        assert!(fired.is_empty(), "{fired:?}");
        // Held for hours: the low gap is never taken as the reference.
        fired.extend(hold(&mut x, -4, 4, 3 * HISTORY * EPOCH));
        fired.extend(hold(&mut x, 0, 0, 3 * HISTORY * EPOCH));
        assert!(fired.is_empty(), "{fired:?}");
    }

    /// Stopped tasks explain only as many execs as there are of them.
    #[test]
    fn a_fall_beyond_the_held_execs_fires() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        assert!(hold(&mut x, -6, 4, 2 * WINDOW).is_empty());
        assert_eq!(hold(&mut x, -6, 3, 1), [Tamper::TrampolineStarved]);
        assert!(hold(&mut x, -6, 0, 3 * WINDOW).is_empty(), "fired again");
    }

    /// The stopped tasks are counted for the first reference, and after
    /// that only when a fall is otherwise due.
    #[test]
    fn held_is_asked_once_to_arm_and_not_without_a_fall() {
        let mut x = XCheck::new(3);
        let mut asked = Vec::new();
        for (i, gap) in [0; WINDOW]
            .into_iter()
            .chain([-2])
            .chain([5; 11])
            .enumerate()
        {
            x.observe(
                100u64.wrapping_add_signed(gap),
                100,
                Misses::default(),
                || {
                    asked.push(i);
                    0
                },
            );
        }
        assert_eq!(asked, [WINDOW - 1]);
    }

    /// A verdict in one direction does not arm the other: the gap coming
    /// back to where it was is the first change undone, not a second one.
    #[test]
    fn catch_up_after_a_verdict_is_not_the_opposite_verdict() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        assert_eq!(hold(&mut x, -4, 0, 2 * WINDOW), [Tamper::TrampolineStarved]);
        assert!(hold(&mut x, 0, 0, 3 * WINDOW).is_empty());

        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        assert_eq!(hold(&mut x, 4, 0, 2 * WINDOW), [Tamper::HookStarved]);
        assert!(hold(&mut x, 0, 0, 3 * WINDOW).is_empty());
        // A further loss from the new level is still one.
        assert_eq!(hold(&mut x, 7, 0, 2 * WINDOW), [Tamper::HookStarved]);
    }

    #[test]
    fn traced_stops_counts_tasks_in_tracing_stop() {
        let proc = tempfile::tempdir().unwrap();
        let stat = |pid: &str, text: &str| {
            std::fs::create_dir(proc.path().join(pid)).unwrap();
            std::fs::write(proc.path().join(pid).join("stat"), text).unwrap();
        };
        stat("10", "10 (make) S 1 10 10 0 -1 4194304 100\n");
        stat("11", "11 (cc1) t 10 10 10 0 -1 4194304 100\n");
        // A comm with spaces and a parenthesis; `T` is a job-control stop.
        stat("12", "12 (a) t (b) t 10 10 10 0 -1 0 0\n");
        stat("13", "13 (t) T 10 10 10 0 -1 0 0\n");
        stat("14", "14 (sh) R 10 10 10 0 -1 0 0\n");
        std::fs::create_dir(proc.path().join("15")).unwrap();
        std::fs::create_dir(proc.path().join("sys")).unwrap();
        std::fs::write(proc.path().join("uptime"), "1 1\n").unwrap();
        assert_eq!(traced_stops(proc.path()), 2);
        assert_eq!(traced_stops(&proc.path().join("missing")), 0);
    }

    /// Runs the kernel says it skipped explain a fall, and no more of it.
    #[test]
    fn skipped_trampoline_runs_are_not_a_fall() {
        let at = |x: &mut XCheck, gap: i64, misses: u64, n: usize| -> Vec<Tamper> {
            (0..n)
                .filter_map(|_| {
                    let misses = Misses {
                        trampoline: misses,
                        tracepoint: 0,
                    };
                    x.observe(100u64.wrapping_add_signed(gap), 100, misses, || 0)
                })
                .collect()
        };
        let mut x = XCheck::new(3);
        assert!(at(&mut x, 0, 5, WINDOW).is_empty());
        assert!(at(&mut x, -4, 9, 3 * WINDOW).is_empty(), "4 skipped");
        assert_eq!(at(&mut x, -7, 9, WINDOW), [Tamper::TrampolineStarved]);
        assert!(at(&mut x, -7, 9, 3 * WINDOW).is_empty(), "fired again");
        assert_eq!(x.snapshot().recursion_misses, 9);
    }

    /// Review round 2, item 2: execs parked in a ptrace exec-stop when the
    /// daemon starts are not the baseline; their release is no rise.
    #[test]
    fn execs_held_at_start_then_released_are_no_verdict() {
        for held_for in [WINDOW, 3 * WINDOW, 3 * EPOCH, 2 * HISTORY * EPOCH] {
            let mut x = XCheck::new(3);
            let mut fired = hold(&mut x, -4, 4, held_for);
            assert_eq!(x.snapshot().baseline, None, "held for {held_for}");
            assert_eq!(x.snapshot().arming_deferred, 4);
            fired.extend(hold(&mut x, 0, 0, 2 * HISTORY * EPOCH));
            assert!(fired.is_empty(), "held for {held_for}: {fired:?}");
            assert_eq!(x.snapshot().baseline, Some(0), "held for {held_for}");
            assert_eq!(x.snapshot().arming_deferred, 0);
            assert_eq!(x.snapshot().lost_execs, 0);
        }
    }

    /// Review round 4: tasks in a tracing stop at start that are not exec
    /// stops (a debugger's, `strace` in a syscall stop) hold the gap
    /// nowhere. Them resuming is no verdict, and no reference is taken
    /// while they are there.
    #[test]
    fn other_stops_at_start_then_resumed_are_no_verdict() {
        for held_for in [WINDOW, 3 * WINDOW, 3 * EPOCH, 2 * HISTORY * EPOCH] {
            let mut x = XCheck::new(3);
            let mut fired = hold(&mut x, 0, 3, held_for);
            let deferred = x.snapshot();
            fired.extend(hold(&mut x, 0, 0, 2 * EPOCH));
            assert!(fired.is_empty(), "held for {held_for}: {fired:?}");
            assert_eq!(deferred.baseline, None, "held for {held_for}");
            assert_eq!(deferred.arming_deferred, 3);
            assert_eq!(x.snapshot().baseline, Some(0));
            assert_eq!(x.snapshot().arming_deferred, 0);
            // Armed on the gap as it is: the full threshold, no more.
            assert!(hold(&mut x, 2, 0, 2 * WINDOW).is_empty());
            assert_eq!(hold(&mut x, 3, 0, 2 * WINDOW), [Tamper::HookStarved]);
        }
    }

    /// While the first reference is put off, `/proc` is read once an
    /// epoch, not every tick.
    #[test]
    fn a_deferred_arming_asks_once_an_epoch() {
        let mut x = XCheck::new(3);
        let mut asked = Vec::new();
        for i in 0..WINDOW + 2 * EPOCH {
            x.observe(100, 100, Misses::default(), || {
                asked.push(i);
                1
            });
        }
        assert_eq!(
            asked,
            [WINDOW - 1, WINDOW - 1 + EPOCH, WINDOW - 1 + 2 * EPOCH]
        );
    }

    /// Round 2, item 1: while the gap is below the newest reference and a
    /// task is in a tracing stop, no reference is taken or dropped. The
    /// one from before the hold is still measured from two hours on.
    #[test]
    fn references_freeze_while_a_low_gap_may_be_held_execs() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        assert!(hold(&mut x, -1, 1, 2 * HISTORY * EPOCH).is_empty());
        // From -1 this would be a rise of 3; from the kept 0 it is 2.
        assert!(hold(&mut x, 2, 0, 2 * WINDOW).is_empty());
        assert_eq!(hold(&mut x, 3, 0, 2 * WINDOW), [Tamper::HookStarved]);
    }

    /// The same low gap with no task stopped is kept and ages the old
    /// reference out: the frozen state needs the tracing stop.
    #[test]
    fn a_low_gap_with_nothing_held_becomes_the_reference() {
        let mut x = XCheck::new(3);
        feed(&mut x, &[0; WINDOW]);
        assert!(hold(&mut x, -1, 0, 2 * HISTORY * EPOCH).is_empty());
        assert_eq!(hold(&mut x, 2, 0, 2 * WINDOW), [Tamper::HookStarved]);
    }

    /// A reading of the skipped runs that failed (0) neither takes the
    /// allowance away nor is kept as a reference to measure later ones
    /// from.
    #[test]
    fn a_failed_reading_of_the_skipped_runs_changes_nothing() {
        let at = |x: &mut XCheck, gap: i64, misses: u64, n: usize| -> Vec<Tamper> {
            (0..n)
                .filter_map(|_| {
                    let misses = Misses {
                        trampoline: misses,
                        tracepoint: 0,
                    };
                    x.observe(100u64.wrapping_add_signed(gap), 100, misses, || 0)
                })
                .collect()
        };
        let mut x = XCheck::new(3);
        assert!(at(&mut x, 0, 5, WINDOW).is_empty());
        assert!(at(&mut x, -4, 9, 2 * WINDOW).is_empty());
        assert!(at(&mut x, -4, 0, 2 * HISTORY * EPOCH).is_empty(), "0 read");
        assert_eq!(x.snapshot().recursion_misses, 9);
        // Every reference is now from the failed readings: 9 is still 9
        // skipped, not 9 more.
        assert!(at(&mut x, -4, 9, WINDOW).is_empty());
        assert_eq!(at(&mut x, -7, 9, WINDOW), [Tamper::TrampolineStarved]);
    }

    /// The hour, to the reading: a reference is dropped 3,600 readings
    /// after it was taken, and the reading that drops it still measures
    /// from it.
    #[test]
    fn the_hour_ends_at_3600_readings() {
        for (before_step, want) in [(3590, 1), (3591, 0)] {
            let mut x = XCheck::new(3);
            feed(&mut x, &[0; WINDOW]);
            let mut fired = hold(&mut x, 2, 0, before_step);
            fired.extend(hold(&mut x, 3, 0, 2 * WINDOW));
            assert_eq!(fired.len(), want, "{before_step}: {fired:?}");
        }
    }

    /// Seen on the fedora leg under an exec flood: a kernel that runs
    /// tracepoint programs preemptibly skips the exec program when it is
    /// already running on the CPU. Those skips explain a rise, and no
    /// more of it.
    #[test]
    fn skipped_tracepoint_runs_are_not_a_rise() {
        let at = |x: &mut XCheck, gap: i64, tracepoint: u64, n: usize| -> Vec<Tamper> {
            (0..n)
                .filter_map(|_| {
                    let misses = Misses {
                        trampoline: 0,
                        tracepoint,
                    };
                    x.observe(100u64.wrapping_add_signed(gap), 100, misses, || 0)
                })
                .collect()
        };
        let mut x = XCheck::new(3);
        assert!(at(&mut x, 0, 2, WINDOW).is_empty());
        // Long enough for that window to become a reference.
        assert!(at(&mut x, 18, 20, 2 * EPOCH).is_empty(), "18 skipped");
        assert!(at(&mut x, 18, 0, WINDOW).is_empty(), "a failed reading");
        assert_eq!(at(&mut x, 21, 20, WINDOW), [Tamper::HookStarved]);
        assert!(at(&mut x, 21, 20, 3 * WINDOW).is_empty(), "fired again");
        assert_eq!(x.snapshot().tp_recursion_misses, 20);
        assert_eq!(x.snapshot().lost_execs, 21);
    }
}
