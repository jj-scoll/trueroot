//! Canary (EDR item 8, part D; spec `2026-12-09-blinding-detection-design.md`
//! section 3): the daemon execs itself as `trueroot canary <nonce>` every
//! `canary_interval_s` and expects the exec record back within
//! `canary_deadline_ms`. A round that never comes back, while nothing that
//! could explain the loss moved, is `Tamper::CanaryMissing`.
//!
//! This module holds the round state machine ([`Rounds`]). It takes the time
//! (`CLOCK_BOOTTIME` nanoseconds) as an argument, so tests drive it with a
//! fake clock; the thread that spawns and the decoder-side matcher feed it.

use std::sync::{Arc, Mutex, PoisonError};

use trueroot_common::InodeKey;

use crate::decode::RawEvent;

/// A 96-bit round nonce.
pub type Nonce = [u8; 12];

/// The argv the daemon gives the canary child: `<exe> canary <nonce hex>`.
pub const CMD: &str = "canary";

/// How an exec record carrying a canary nonce relates to the rounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecMatch {
    /// It belongs to the round in flight.
    Current,
    /// It belongs to the round judged last, `delay_ms` after its issue:
    /// logged, clears nothing.
    Late { delay_ms: u64 },
    /// Neither.
    No,
}

/// How long past its deadline the round may be judged. A later poll means
/// the canary thread itself overslept (a paused VM, a suspended host), so the
/// round is issued again instead of judged.
pub const OVERSLEEP_NS: u64 = 2_000_000_000;

/// What can explain a missing record without tamper, sampled when a round
/// is issued and when it is judged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Noise {
    /// Sum of the loss counters: `DROPS.exec`, the ring reader's
    /// `queue_drops` and the pipeline's decode failures. Not its
    /// `queue_dropped_alerts`: a canary's records are telemetry, so losing
    /// one never counts there.
    pub losses: u64,
    /// The consumer is paused (`--test-pause-consumer-ms`), or the
    /// pipeline is still taking the records that waited in the ring at start.
    pub paused: bool,
    /// When the counters were read (`CLOCK_BOOTTIME` ns). The daemon's tick
    /// reads them once a second, so a round is only judged missing on a
    /// sample from its deadline or later: a loss in the last second must
    /// count.
    pub sampled_ns: u64,
}

/// The outcome of one round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The exec record came back in time, after `rtt_ms`, and so did the
    /// exit.
    Ok { rtt_ms: u64 },
    /// Not back in time, but losses moved or the consumer was paused:
    /// inconclusive, no tamper.
    Late,
    /// Not back in time and nothing moved: tamper.
    Missing,
    /// The exec came back, the exit did not (one round; two in a row is
    /// [`Verdict::Missing`]).
    ExitMissing,
    /// Judged more than [`OVERSLEEP_NS`] past the deadline: discarded.
    Reissue,
}

/// The status view (`status.json` `canary`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// `ok`, `late`, `missing`, or `pending` before the first verdict.
    pub state: &'static str,
    /// Boot time of the last `ok` round.
    pub last_ok_ns: Option<u64>,
    pub rtt_ms: Option<u64>,
    pub missed: u64,
    pub late: u64,
    pub exit_missing: u64,
    pub spawn_errors: u64,
    /// Records of an earlier round that arrived after it was judged.
    pub late_arrivals: u64,
}

struct Round {
    nonce: Nonce,
    /// The spawned child; `None` until the spawn returns.
    pid: Option<u32>,
    /// The process whose exec matched, before `pid` is known.
    exec_pid: Option<u32>,
    issued_ns: u64,
    noise: Noise,
    exec_ns: Option<u64>,
    exit_seen: bool,
}

/// The round state machine: at most one round in flight.
pub struct Rounds {
    deadline_ns: u64,
    pending: Option<Round>,
    /// The last judged round, to recognise its late records.
    previous: Option<Round>,
    exit_missing_run: u32,
    snap: Snapshot,
}

impl Rounds {
    pub fn new(deadline_ns: u64) -> Self {
        Self {
            deadline_ns,
            pending: None,
            previous: None,
            exit_missing_run: 0,
            snap: Snapshot {
                state: "pending",
                ..Snapshot::default()
            },
        }
    }

    /// A round was spawned: `pid` runs `trueroot canary <nonce>`. A round
    /// still in flight is dropped unjudged.
    pub fn issue(&mut self, nonce: Nonce, pid: u32, now_ns: u64, noise: Noise) {
        self.begin(nonce, now_ns, noise);
        self.spawned(pid);
    }

    /// Registers a round before its child is spawned, so an exec record
    /// that arrives before the spawn returns still matches.
    pub fn begin(&mut self, nonce: Nonce, now_ns: u64, noise: Noise) {
        self.pending = Some(Round {
            nonce,
            pid: None,
            exec_pid: None,
            issued_ns: now_ns,
            noise,
            exec_ns: None,
            exit_seen: false,
        });
    }

    /// The round's child is `pid`. Records matched from another process
    /// before the spawn returned are unbound.
    pub fn spawned(&mut self, pid: u32) {
        let Some(r) = self.pending.as_mut().filter(|r| r.pid.is_none()) else {
            return;
        };
        r.pid = Some(pid);
        if r.exec_pid.is_some_and(|p| p != pid) {
            r.exec_pid = None;
            r.exec_ns = None;
            r.exit_seen = false;
        }
    }

    /// A round is registered and not yet judged.
    pub fn in_flight(&self) -> bool {
        self.pending.is_some()
    }

    /// The spawn failed (EAGAIN, ENOMEM, an LSM refusing the exec).
    pub fn spawn_failed(&mut self) {
        self.pending = None;
        self.snap.spawn_errors += 1;
    }

    /// The matcher saw the exec record carrying `nonce`.
    pub fn on_exec(&mut self, nonce: Nonce, tgid: u32, now_ns: u64) -> ExecMatch {
        let ours = |r: &Round| r.nonce == nonce && r.pid.unwrap_or(tgid) == tgid;
        if let Some(r) = self.pending.as_mut().filter(|r| ours(r)) {
            if r.exec_ns.is_none() {
                r.exec_ns = Some(now_ns);
                r.exec_pid = Some(tgid);
            }
            return ExecMatch::Current;
        }
        match self.previous.as_mut() {
            Some(r) if ours(r) && r.exec_ns.is_none() => {
                r.exec_ns = Some(now_ns);
                self.snap.late_arrivals += 1;
                ExecMatch::Late {
                    delay_ms: now_ns.saturating_sub(r.issued_ns) / 1_000_000,
                }
            }
            _ => ExecMatch::No,
        }
    }

    /// The matcher saw an exit record for `tgid`. True when it is the exit
    /// of a round whose exec was matched (once per round).
    pub fn on_exit(&mut self, tgid: u32) -> bool {
        let round = [self.pending.as_mut(), self.previous.as_mut()]
            .into_iter()
            .flatten()
            .find(|r| r.pid.or(r.exec_pid) == Some(tgid) && r.exec_ns.is_some() && !r.exit_seen);
        round.map(|r| r.exit_seen = true).is_some()
    }

    /// Judges the round in flight: at once when both records are back,
    /// else once its deadline has passed and `noise` was sampled at or after
    /// it (or the poll overslept). `None` before that or with no round in
    /// flight. A loss or pause in the window makes a miss `Late`.
    pub fn poll(&mut self, now_ns: u64, noise: Noise) -> Option<Verdict> {
        let r = self.pending.as_ref()?;
        let complete = r.exec_ns.is_some() && r.exit_seen;
        let due = r.issued_ns.saturating_add(self.deadline_ns);
        let overslept = now_ns > due.saturating_add(OVERSLEEP_NS);
        if !complete && (now_ns < due || (noise.sampled_ns < due && !overslept)) {
            return None;
        }
        let r = self.pending.take()?;
        let moved = noise.losses != r.noise.losses || noise.paused || r.noise.paused;
        let verdict = if complete {
            Verdict::Ok {
                rtt_ms: r.exec_ns.unwrap_or(r.issued_ns).saturating_sub(r.issued_ns) / 1_000_000,
            }
        } else if overslept {
            Verdict::Reissue
        } else if moved {
            Verdict::Late
        } else if r.exec_ns.is_some() {
            self.exit_missing_run += 1;
            self.snap.exit_missing += 1;
            if self.exit_missing_run >= 2 {
                Verdict::Missing
            } else {
                Verdict::ExitMissing
            }
        } else {
            Verdict::Missing
        };
        match verdict {
            Verdict::Ok { rtt_ms } => {
                self.exit_missing_run = 0;
                self.snap.state = "ok";
                self.snap.last_ok_ns = r.exec_ns;
                self.snap.rtt_ms = Some(rtt_ms);
            }
            Verdict::Late => {
                self.exit_missing_run = 0;
                self.snap.late += 1;
                self.snap.state = "late";
            }
            Verdict::Missing => {
                self.exit_missing_run = 0;
                self.snap.missed += 1;
                self.snap.state = "missing";
            }
            Verdict::ExitMissing | Verdict::Reissue => {}
        }
        self.previous = Some(r);
        Some(verdict)
    }

    /// Whether the last verdict leaves the canary in tamper.
    pub fn tamper(&self) -> bool {
        self.snap.state == "missing"
    }

    pub fn snapshot(&self) -> Snapshot {
        self.snap.clone()
    }
}

/// Recognises the canary's own records in the decoder thread, on the raw
/// record before the entity cache, and feeds them to the [`Rounds`]. A
/// consumed record is dropped: canaries are not telemetry.
pub struct Matcher {
    rounds: Arc<Mutex<Rounds>>,
    exe: InodeKey,
}

impl Matcher {
    /// `exe` is the inode key of the daemon's own executable.
    pub fn new(rounds: Arc<Mutex<Rounds>>, exe: InodeKey) -> Self {
        Self { rounds, exe }
    }

    /// Whether `raw` is a canary record (then fed to the rounds, and to be
    /// dropped). `now_ns` is `CLOCK_BOOTTIME` at arrival.
    pub fn consume(&self, raw: &RawEvent, now_ns: u64) -> bool {
        let rounds = || self.rounds.lock().unwrap_or_else(PoisonError::into_inner);
        match raw {
            RawEvent::Exec(e) if e.exe == self.exe => {
                let Some(nonce) = nonce_of(&e.args, e.argc) else {
                    return false;
                };
                match rounds().on_exec(nonce, e.hdr.tgid, now_ns) {
                    ExecMatch::Current => true,
                    ExecMatch::Late { delay_ms } => {
                        log::warn!(
                            "canary: a judged round's exec arrived {delay_ms} ms after issue"
                        );
                        true
                    }
                    ExecMatch::No => false,
                }
            }
            RawEvent::Exit(x) => rounds().on_exit(x.hdr.tgid),
            _ => false,
        }
    }
}

/// The nonce of a canary argv (`<exe> canary <24 hex>`), from the kernel's
/// NUL-separated buffer.
pub fn nonce_of(args: &[u8], argc: u32) -> Option<Nonce> {
    if argc != 3 {
        return None;
    }
    let mut parts = args.split(|&b| b == 0).skip(1);
    if parts.next()? != CMD.as_bytes() {
        return None;
    }
    let h = parts.next()?;
    if h.len() != 24 {
        return None;
    }
    let mut n = [0u8; 12];
    for (i, pair) in h.chunks(2).enumerate() {
        n[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(n)
}

/// How a round's child is launched; the daemon's is [`ProcLaunch`].
pub trait Launch {
    /// A fresh unguessable nonce.
    fn nonce(&mut self) -> std::io::Result<Nonce>;
    /// Starts `<exe> canary <hex>`; returns its pid.
    fn spawn(&mut self, nonce: &Nonce) -> std::io::Result<u32>;
    /// Reaps an exited child; called every tick.
    fn reap(&mut self) {}
}

/// Launches `/proc/self/exe canary <hex>` with null stdio, the nonce from
/// `/dev/urandom`.
#[derive(Default)]
pub struct ProcLaunch {
    child: Option<std::process::Child>,
}

impl Launch for ProcLaunch {
    fn nonce(&mut self) -> std::io::Result<Nonce> {
        use std::io::Read;
        let mut n = [0; 12];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut n)?;
        Ok(n)
    }

    fn spawn(&mut self, nonce: &Nonce) -> std::io::Result<u32> {
        use std::process::{Command, Stdio};
        self.reap();
        if let Some(mut old) = self.child.take() {
            log::warn!(
                "canary: the last round's child {} is still running; killing it",
                old.id()
            );
            let _ = old.kill();
            let _ = old.wait();
        }
        let child = Command::new("/proc/self/exe")
            .arg(CMD)
            .arg(hex(nonce))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id();
        self.child = Some(child);
        Ok(pid)
    }

    fn reap(&mut self) {
        if let Some(c) = &mut self.child
            && !matches!(c.try_wait(), Ok(None))
        {
            self.child = None;
        }
    }
}

impl Drop for ProcLaunch {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// The daemon side: one round every `interval_ns`, judged on the 1 s tick.
pub struct Canary<L: Launch> {
    rounds: Arc<Mutex<Rounds>>,
    launch: L,
    interval_ns: u64,
    next_ns: u64,
}

impl<L: Launch> Canary<L> {
    /// The first round is issued on the first tick.
    pub fn new(rounds: Arc<Mutex<Rounds>>, launch: L, interval_ns: u64) -> Self {
        Self {
            rounds,
            launch,
            interval_ns,
            next_ns: 0,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Rounds> {
        self.rounds.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Judges the round in flight on `noise` and issues the next one when
    /// it is due. Returns the verdict, if one was reached.
    pub fn tick(&mut self, now_ns: u64, noise: Noise) -> Option<Verdict> {
        self.launch.reap();
        let verdict = self.lock().poll(now_ns, noise);
        match verdict {
            Some(Verdict::Missing) => log::warn!(
                "canary: a round's exec never came back and no loss explains it: exec \
                 telemetry may be blind (tamper canary_missing)"
            ),
            Some(Verdict::ExitMissing) => {
                log::warn!("canary: a round's exec came back but its exit did not")
            }
            Some(Verdict::Reissue) => {
                log::warn!("canary: the daemon overslept a round's deadline; reissuing");
                self.next_ns = now_ns;
            }
            Some(Verdict::Late) => {
                log::info!("canary: a round missed its deadline while records were lost")
            }
            Some(Verdict::Ok { .. }) | None => {}
        }
        if now_ns >= self.next_ns && !self.lock().in_flight() {
            self.next_ns = now_ns.saturating_add(self.interval_ns);
            self.issue(now_ns, noise);
        }
        verdict
    }

    fn issue(&mut self, now_ns: u64, noise: Noise) {
        let nonce = match self.launch.nonce() {
            Ok(n) => n,
            Err(e) => {
                log::warn!("canary: no nonce: {e}");
                self.lock().spawn_failed();
                return;
            }
        };
        // Registered first: the exec record can beat the spawn's return.
        self.lock().begin(nonce, now_ns, noise);
        match self.launch.spawn(&nonce) {
            Ok(pid) => self.lock().spawned(pid),
            Err(e) => {
                log::warn!("canary: spawn failed: {e}");
                self.lock().spawn_failed();
            }
        }
    }

    pub fn rounds(&self) -> &Arc<Mutex<Rounds>> {
        &self.rounds
    }
}

/// The `status.json` view of `snap`; `last_ok` is mapped to wall time.
pub fn status(snap: &Snapshot, clock: &dyn crate::clock::Clock) -> crate::status::CanaryStatus {
    crate::status::CanaryStatus {
        state: snap.state.to_owned(),
        last_ok: snap.last_ok_ns.and_then(|ns| clock.wall(ns)),
        rtt_ms: snap.rtt_ms,
        missed: snap.missed,
        late: snap.late,
        exit_missing: snap.exit_missing,
        spawn_errors: snap.spawn_errors,
        late_arrivals: snap.late_arrivals,
    }
}

/// The nonce as the child's argument.
pub fn hex(n: &Nonce) -> String {
    n.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;
    const S: u64 = 1_000 * MS;
    const DEADLINE: u64 = 5 * S;
    const N1: Nonce = [1; 12];
    const N2: Nonce = [2; 12];
    const QUIET: Noise = Noise {
        losses: 7,
        paused: false,
        sampled_ns: 0,
    };

    /// [`QUIET`] sampled at `at`.
    fn quiet(at: u64) -> Noise {
        Noise {
            sampled_ns: at,
            ..QUIET
        }
    }

    /// Losses moved, sampled at `at`.
    fn moved(at: u64) -> Noise {
        Noise {
            losses: QUIET.losses + 1,
            sampled_ns: at,
            ..QUIET
        }
    }

    fn rounds() -> Rounds {
        Rounds::new(DEADLINE)
    }

    #[test]
    fn exec_and_exit_back_in_time_is_ok_with_rtt() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        assert_eq!(r.on_exec(N1, 100, 10 * S + 40 * MS), ExecMatch::Current);
        r.on_exit(100);
        assert_eq!(
            r.poll(10 * S + 50 * MS, quiet(10 * S + 50 * MS)),
            Some(Verdict::Ok { rtt_ms: 40 })
        );
        let s = r.snapshot();
        assert_eq!(
            (s.state, s.last_ok_ns, s.rtt_ms),
            ("ok", Some(10 * S + 40 * MS), Some(40))
        );
        assert!(!r.tamper());
    }

    #[test]
    fn a_round_still_in_its_deadline_is_not_judged() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        assert_eq!(
            r.poll(10 * S + DEADLINE - 1, quiet(10 * S + DEADLINE - 1)),
            None
        );
        assert_eq!(r.snapshot().state, "pending");
    }

    #[test]
    fn nothing_in_flight_gives_no_verdict() {
        let mut r = rounds();
        assert_eq!(r.poll(100 * S, quiet(100 * S)), None);
    }

    #[test]
    fn missing_with_nothing_moved_is_tamper() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::Missing)
        );
        assert!(r.tamper());
        let s = r.snapshot();
        assert_eq!((s.state, s.missed), ("missing", 1));
    }

    #[test]
    fn missing_while_losses_moved_is_late_not_tamper() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        assert_eq!(
            r.poll(10 * S + DEADLINE, moved(10 * S + DEADLINE)),
            Some(Verdict::Late)
        );
        assert!(!r.tamper());
        let s = r.snapshot();
        assert_eq!((s.state, s.late, s.missed), ("late", 1, 0));
    }

    #[test]
    fn missing_while_the_consumer_is_paused_is_late() {
        let mut r = rounds();
        let paused = Noise {
            paused: true,
            ..QUIET
        };
        r.issue(N1, 100, 10 * S, paused);
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::Late)
        );
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        let paused_now = Noise {
            sampled_ns: 10 * S + DEADLINE,
            ..paused
        };
        assert_eq!(r.poll(10 * S + DEADLINE, paused_now), Some(Verdict::Late));
    }

    #[test]
    fn exit_missing_once_counts_twice_in_a_row_is_tamper() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        r.on_exec(N1, 100, 10 * S + MS);
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::ExitMissing)
        );
        assert!(!r.tamper());
        r.issue(N2, 101, 40 * S, QUIET);
        r.on_exec(N2, 101, 40 * S + MS);
        assert_eq!(
            r.poll(40 * S + DEADLINE, quiet(40 * S + DEADLINE)),
            Some(Verdict::Missing)
        );
        assert!(r.tamper());
        let s = r.snapshot();
        assert_eq!((s.exit_missing, s.missed), (2, 1));
    }

    #[test]
    fn an_ok_round_breaks_the_exit_missing_run() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        r.on_exec(N1, 100, 10 * S + MS);
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::ExitMissing)
        );
        r.issue(N2, 101, 40 * S, QUIET);
        r.on_exec(N2, 101, 40 * S + MS);
        r.on_exit(101);
        assert!(matches!(
            r.poll(40 * S + DEADLINE, quiet(40 * S + DEADLINE)),
            Some(Verdict::Ok { .. })
        ));
        r.issue(N1, 102, 70 * S, QUIET);
        r.on_exec(N1, 102, 70 * S + MS);
        assert_eq!(
            r.poll(70 * S + DEADLINE, quiet(70 * S + DEADLINE)),
            Some(Verdict::ExitMissing)
        );
        assert!(!r.tamper());
    }

    #[test]
    fn a_late_round_breaks_the_exit_missing_run() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        r.on_exec(N1, 100, 10 * S + MS);
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::ExitMissing)
        );
        r.issue(N2, 101, 40 * S, QUIET);
        assert_eq!(
            r.poll(40 * S + DEADLINE, moved(40 * S + DEADLINE)),
            Some(Verdict::Late)
        );
        let m = moved(70 * S);
        r.issue(N1, 102, 70 * S, m);
        r.on_exec(N1, 102, 70 * S + MS);
        assert_eq!(
            r.poll(
                70 * S + DEADLINE,
                Noise {
                    sampled_ns: 70 * S + DEADLINE,
                    ..m
                }
            ),
            Some(Verdict::ExitMissing)
        );
        assert!(!r.tamper());
    }

    #[test]
    fn a_stale_noise_sample_holds_the_verdict_until_a_fresh_one() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        // Past the deadline, but the counters were read before it.
        assert_eq!(
            r.poll(10 * S + DEADLINE + 500 * MS, quiet(10 * S + DEADLINE - MS)),
            None
        );
        assert_eq!(r.snapshot().state, "pending");
        // The next tick's sample shows a loss in that last second.
        assert_eq!(
            r.poll(
                10 * S + DEADLINE + 900 * MS,
                moved(10 * S + DEADLINE + 800 * MS)
            ),
            Some(Verdict::Late)
        );
    }

    #[test]
    fn exit_missing_while_losses_moved_is_late() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        r.on_exec(N1, 100, 10 * S + MS);
        assert_eq!(
            r.poll(10 * S + DEADLINE, moved(10 * S + DEADLINE)),
            Some(Verdict::Late)
        );
        assert_eq!(r.snapshot().exit_missing, 0);
    }

    #[test]
    fn an_exit_for_another_pid_does_not_count() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        r.on_exec(N1, 100, 10 * S + MS);
        r.on_exit(999);
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::ExitMissing)
        );
    }

    #[test]
    fn an_exec_with_another_nonce_does_not_match() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        assert_eq!(r.on_exec(N2, 101, 10 * S + MS), ExecMatch::No);
        r.on_exit(100);
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::Missing)
        );
    }

    #[test]
    fn an_exec_seen_before_the_spawn_returns_binds_the_pid() {
        // std's spawn returns after the child's exec, so the decoder may see
        // the record first: the round is registered before the spawn.
        let mut r = rounds();
        r.begin(N1, 10 * S, QUIET);
        assert_eq!(r.on_exec(N1, 100, 10 * S + MS), ExecMatch::Current);
        assert!(r.on_exit(100));
        r.spawned(100);
        assert_eq!(
            r.poll(10 * S + 2 * MS, quiet(10 * S + 2 * MS)),
            Some(Verdict::Ok { rtt_ms: 1 })
        );
    }

    #[test]
    fn an_exec_of_the_nonce_from_another_pid_is_unbound_at_spawn() {
        let mut r = rounds();
        r.begin(N1, 10 * S, QUIET);
        assert_eq!(r.on_exec(N1, 555, 10 * S + MS), ExecMatch::Current);
        r.spawned(100);
        assert!(!r.on_exit(555));
        assert!(!r.on_exit(100), "no exec of pid 100 was seen");
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::Missing)
        );
    }

    #[test]
    fn once_spawned_another_pid_cannot_claim_the_round() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        assert_eq!(r.on_exec(N1, 555, 10 * S + MS), ExecMatch::No);
    }

    #[test]
    fn a_failed_spawn_drops_its_round() {
        let mut r = rounds();
        r.begin(N1, 10 * S, QUIET);
        r.spawn_failed();
        assert!(!r.in_flight());
        assert_eq!(r.poll(100 * S, quiet(100 * S)), None);
    }

    #[test]
    fn spawn_failure_counts_and_is_not_tamper() {
        let mut r = rounds();
        r.spawn_failed();
        assert_eq!(r.poll(100 * S, quiet(100 * S)), None);
        assert!(!r.tamper());
        assert_eq!(r.snapshot().spawn_errors, 1);
    }

    #[test]
    fn a_late_arrival_of_a_judged_round_clears_nothing() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        assert_eq!(
            r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
            Some(Verdict::Missing)
        );
        assert_eq!(
            r.on_exec(N1, 100, 10 * S + 7 * S),
            ExecMatch::Late { delay_ms: 7_000 }
        );
        assert!(r.tamper());
        let s = r.snapshot();
        assert_eq!((s.state, s.late_arrivals), ("missing", 1));
    }

    #[test]
    fn an_ok_round_clears_missing() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE));
        r.issue(N2, 101, 40 * S, QUIET);
        r.on_exec(N2, 101, 40 * S + MS);
        r.on_exit(101);
        r.poll(40 * S + DEADLINE, quiet(40 * S + DEADLINE));
        assert!(!r.tamper());
        assert_eq!(r.snapshot().missed, 1);
    }

    #[test]
    fn judged_after_an_oversleep_is_reissued_not_fired() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        assert_eq!(
            r.poll(
                10 * S + DEADLINE + OVERSLEEP_NS + 1,
                quiet(10 * S + DEADLINE + OVERSLEEP_NS + 1)
            ),
            Some(Verdict::Reissue)
        );
        assert!(!r.tamper());
        assert_eq!(r.snapshot().missed, 0);
        assert_eq!(r.poll(100 * S, quiet(100 * S)), None);
    }

    #[test]
    fn a_reissue_keeps_the_previous_state() {
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        r.poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE));
        r.issue(N2, 101, 40 * S, QUIET);
        r.poll(
            40 * S + DEADLINE + OVERSLEEP_NS + 1,
            quiet(40 * S + DEADLINE + OVERSLEEP_NS + 1),
        );
        assert!(r.tamper());
    }

    #[test]
    fn a_new_issue_judges_nothing_and_replaces_an_unjudged_round() {
        // The thread polls before it issues; a round still pending when the
        // next one is issued (a poll skipped) is dropped, not judged late.
        let mut r = rounds();
        r.issue(N1, 100, 10 * S, QUIET);
        r.issue(N2, 101, 11 * S, QUIET);
        r.on_exec(N2, 101, 11 * S + MS);
        r.on_exit(101);
        assert_eq!(
            r.poll(11 * S + DEADLINE, quiet(11 * S + DEADLINE)),
            Some(Verdict::Ok { rtt_ms: 1 })
        );
    }

    mod daemon_side {
        use super::*;

        #[derive(Default)]
        struct Fake {
            spawned: Vec<Nonce>,
            next_nonce: u8,
            fail_spawn: bool,
            fail_nonce: bool,
        }

        impl Launch for &mut Fake {
            fn nonce(&mut self) -> std::io::Result<Nonce> {
                if self.fail_nonce {
                    return Err(std::io::ErrorKind::NotFound.into());
                }
                self.next_nonce += 1;
                Ok([self.next_nonce; 12])
            }
            fn spawn(&mut self, nonce: &Nonce) -> std::io::Result<u32> {
                if self.fail_spawn {
                    return Err(std::io::ErrorKind::PermissionDenied.into());
                }
                self.spawned.push(*nonce);
                Ok(1000 + self.spawned.len() as u32)
            }
        }

        const EVERY: u64 = 30 * S;

        fn canary(f: &mut Fake) -> Canary<&mut Fake> {
            Canary::new(Arc::new(Mutex::new(rounds())), f, EVERY)
        }

        #[test]
        fn issues_on_the_first_tick_then_once_per_interval() {
            let mut f = Fake::default();
            let mut c = canary(&mut f);
            assert_eq!(c.tick(10 * S, quiet(10 * S)), None);
            assert_eq!(c.tick(11 * S, quiet(11 * S)), None, "one round in flight");
            let n1 = [1; 12];
            c.rounds()
                .lock()
                .unwrap()
                .on_exec(n1, 1001, 10 * S + 4 * MS);
            c.rounds().lock().unwrap().on_exit(1001);
            assert_eq!(
                c.tick(12 * S, quiet(12 * S)),
                Some(Verdict::Ok { rtt_ms: 4 })
            );
            assert_eq!(c.tick(39 * S, quiet(39 * S)), None, "not due before 40 s");
            c.tick(40 * S, quiet(40 * S));
            drop(c);
            assert_eq!(f.spawned, [[1; 12], [2; 12]]);
        }

        #[test]
        fn a_missed_round_is_judged_and_the_next_issued_on_time() {
            let mut f = Fake::default();
            let mut c = canary(&mut f);
            c.tick(10 * S, quiet(10 * S));
            assert_eq!(c.tick(15 * S, quiet(15 * S)), Some(Verdict::Missing));
            assert!(c.rounds().lock().unwrap().tamper());
            c.tick(40 * S, quiet(40 * S));
            drop(c);
            assert_eq!(f.spawned.len(), 2);
        }

        #[test]
        fn an_overslept_round_is_reissued_at_once() {
            let mut f = Fake::default();
            let mut c = canary(&mut f);
            c.tick(10 * S, quiet(10 * S));
            assert_eq!(c.tick(60 * S, quiet(60 * S)), Some(Verdict::Reissue));
            drop(c);
            assert_eq!(f.spawned.len(), 2, "reissued on the same tick");
        }

        #[test]
        fn spawn_and_nonce_failures_count_and_retry_next_interval() {
            let mut f = Fake {
                fail_spawn: true,
                ..Fake::default()
            };
            let mut c = canary(&mut f);
            c.tick(10 * S, quiet(10 * S));
            assert!(!c.rounds().lock().unwrap().in_flight());
            c.tick(11 * S, quiet(11 * S));
            assert_eq!(c.rounds().lock().unwrap().snapshot().spawn_errors, 1);
            drop(c);
            let mut f = Fake {
                fail_nonce: true,
                ..Fake::default()
            };
            let mut c = canary(&mut f);
            c.tick(10 * S, quiet(10 * S));
            c.tick(40 * S, quiet(40 * S));
            let snap = c.rounds().lock().unwrap().snapshot();
            assert_eq!(snap.spawn_errors, 2);
            assert!(!c.rounds().lock().unwrap().tamper());
        }
    }

    mod status {
        use jiff::Timestamp;

        use super::*;
        use crate::clock::Clock;
        use crate::status::{CanaryStatus, Status};

        /// Wall 2026-12-09T22:00:00Z at boot time 1000 s.
        struct At;
        impl Clock for At {
            fn now_utc(&self) -> Timestamp {
                "2026-12-09T22:00:00Z".parse().unwrap()
            }
            fn boot_ns(&self) -> Option<u64> {
                Some(1_000 * S)
            }
        }

        #[test]
        fn status_maps_last_ok_to_wall_time_and_copies_counters() {
            let mut r = rounds();
            r.issue(N1, 100, 990 * S, QUIET);
            r.on_exec(N1, 100, 990 * S + 12 * MS);
            r.on_exit(100);
            r.poll(990 * S + 13 * MS, quiet(990 * S + 13 * MS));
            r.spawn_failed();
            let st = status(&r.snapshot(), &At);
            assert_eq!(
                st,
                CanaryStatus {
                    state: "ok".into(),
                    last_ok: Some("2026-12-09T21:59:50.012Z".parse().unwrap()),
                    rtt_ms: Some(12),
                    spawn_errors: 1,
                    ..CanaryStatus::default()
                }
            );
        }

        #[test]
        fn the_status_block_is_additive() {
            let old = serde_json::to_value(Status::default()).unwrap();
            assert!(old.get("canary").is_none(), "absent when off");
            let back: Status = serde_json::from_value(old).unwrap();
            assert_eq!(back.canary, None);
            let s = Status {
                canary: Some(CanaryStatus {
                    state: "missing".into(),
                    missed: 2,
                    ..CanaryStatus::default()
                }),
                ..Status::default()
            };
            let json = serde_json::to_string(&s).unwrap();
            assert!(
                json.contains(r#""canary":{"state":"missing","missed":2,"#),
                "{json}"
            );
            assert_eq!(serde_json::from_str::<Status>(&json).unwrap(), s);
        }
    }

    mod matcher {
        use trueroot_common::{RawExec, RawExit};

        use super::*;

        const EXE: InodeKey = InodeKey { dev: 7, ino: 11 };

        fn exec(tgid: u32, exe: InodeKey, argv: &[&str]) -> RawEvent {
            // SAFETY: RawExec is a padding-free repr(C) POD; all-zero is valid.
            let mut e: RawExec = unsafe { std::mem::zeroed() };
            e.hdr.tgid = tgid;
            e.exe = exe;
            e.argc = argv.len() as u32;
            let joined: Vec<u8> = argv.iter().flat_map(|a| a.bytes().chain([0])).collect();
            e.args[..joined.len()].copy_from_slice(&joined);
            RawEvent::Exec(e)
        }

        fn exit(tgid: u32) -> RawEvent {
            // SAFETY: as above.
            let mut x: RawExit = unsafe { std::mem::zeroed() };
            x.hdr.tgid = tgid;
            RawEvent::Exit(x)
        }

        fn setup() -> (Arc<Mutex<Rounds>>, Matcher) {
            let r = Arc::new(Mutex::new(rounds()));
            r.lock().unwrap().issue(N1, 100, 10 * S, QUIET);
            let m = Matcher::new(r.clone(), EXE);
            (r, m)
        }

        #[test]
        fn hex_and_nonce_of_round_trip() {
            let n: Nonce = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xab, 0xff];
            let h = hex(&n);
            assert_eq!(h, "00010203040506070809abff");
            let buf: Vec<u8> = ["/proc/self/exe", CMD, &h]
                .iter()
                .flat_map(|a| a.bytes().chain([0]))
                .collect();
            assert_eq!(nonce_of(&buf, 3), Some(n));
        }

        #[test]
        fn nonce_of_rejects_other_argv() {
            let b = |argv: &[&str]| -> Vec<u8> {
                argv.iter().flat_map(|a| a.bytes().chain([0])).collect()
            };
            let h = hex(&N1);
            assert_eq!(nonce_of(&b(&["x", "guard-selftest", &h]), 3), None);
            assert_eq!(nonce_of(&b(&["x", CMD, "zz"]), 3), None);
            assert_eq!(nonce_of(&b(&["x", CMD, &h[..22]]), 3), None);
            assert_eq!(nonce_of(&b(&["x", CMD]), 2), None);
            assert_eq!(nonce_of(&b(&["x", CMD, &h, "extra"]), 4), None);
        }

        #[test]
        fn an_exec_before_the_spawn_returns_is_consumed() {
            let r = Arc::new(Mutex::new(rounds()));
            r.lock().unwrap().begin(N1, 10 * S, QUIET);
            let m = Matcher::new(r.clone(), EXE);
            assert!(m.consume(
                &exec(100, EXE, &["/proc/self/exe", CMD, &hex(&N1)]),
                10 * S + MS
            ));
            assert!(m.consume(&exit(100), 10 * S + 2 * MS));
            r.lock().unwrap().spawned(100);
            assert_eq!(
                r.lock()
                    .unwrap()
                    .poll(10 * S + 2 * MS, quiet(10 * S + 2 * MS)),
                Some(Verdict::Ok { rtt_ms: 1 })
            );
        }

        #[test]
        fn the_round_exec_and_exit_are_consumed_and_judged_ok() {
            let (r, m) = setup();
            assert!(m.consume(
                &exec(100, EXE, &["/proc/self/exe", CMD, &hex(&N1)]),
                10 * S + 3 * MS
            ));
            assert!(m.consume(&exit(100), 10 * S + 4 * MS));
            let v = r
                .lock()
                .unwrap()
                .poll(10 * S + 5 * MS, quiet(10 * S + 5 * MS));
            assert_eq!(v, Some(Verdict::Ok { rtt_ms: 3 }));
        }

        #[test]
        fn records_of_other_processes_pass_through() {
            let (r, m) = setup();
            let argv = ["/proc/self/exe", CMD, &hex(&N1)];
            // Same argv from another pid: a forgery is telemetry, not a canary.
            assert!(!m.consume(&exec(555, EXE, &argv), 10 * S + MS));
            // The round's pid running another executable.
            assert!(!m.consume(&exec(100, InodeKey { dev: 7, ino: 12 }, &argv), 10 * S + MS));
            // The round's pid with another nonce.
            assert!(!m.consume(
                &exec(100, EXE, &["/proc/self/exe", CMD, &hex(&N2)]),
                10 * S + MS
            ));
            assert!(!m.consume(&exit(555), 10 * S + MS));
            assert_eq!(
                r.lock()
                    .unwrap()
                    .poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE)),
                Some(Verdict::Missing)
            );
        }

        #[test]
        fn an_exit_before_the_exec_matched_passes_through() {
            let (_, m) = setup();
            assert!(!m.consume(&exit(100), 10 * S + MS));
        }

        #[test]
        fn a_late_exec_and_its_exit_are_still_consumed() {
            let (r, m) = setup();
            r.lock()
                .unwrap()
                .poll(10 * S + DEADLINE, quiet(10 * S + DEADLINE));
            assert!(m.consume(&exec(100, EXE, &["/proc/self/exe", CMD, &hex(&N1)]), 16 * S));
            assert!(m.consume(&exit(100), 16 * S));
            // Only once: a reused pid's exit later is telemetry.
            assert!(!m.consume(&exit(100), 17 * S));
            assert_eq!(r.lock().unwrap().snapshot().late_arrivals, 1);
        }
    }
}
