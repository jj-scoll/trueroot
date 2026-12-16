//! The kill-lineage round loop.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use trueroot_common::SessionRef;
use trueroot_events::{Closure, Enumeration, Outcome};

use super::{Enumerator, MemberRec, SignalResult, Signaller};

/// The result of one [`run`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KillResult {
    pub outcome: Outcome,
    /// Distinct members a SIGKILL was sent to.
    pub killed: u64,
    /// Listed numbers that named a process outside the session; never
    /// signalled.
    pub reused: u64,
    /// Members alive at the last listing, with their `/proc` state.
    pub survivors: Vec<(MemberRec, char)>,
    pub rounds: u32,
    /// The rounds of [`Stop::rounds`] this run used.
    pub stop_rounds: u32,
    /// Without closure: the live members of the last listing, for the
    /// next run's [`Stop::previous`]. `None` when that listing failed.
    pub listed: Option<HashSet<MemberRec>>,
    pub enumeration: Enumeration,
    /// Without closure: what `fork_skipped` said after the last round.
    /// `None` with closure (not asked), or when it could not say.
    pub fork_skipped: Option<u64>,
}

/// What a run without closure may spend on stopping the members before it
/// kills them. Not read with closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stop {
    /// Rounds that may send SIGSTOP and no SIGKILL.
    pub rounds: u32,
    /// With a member still running at the deadline: SIGKILL what is listed
    /// all the same (`true`), or send no SIGKILL and leave the members
    /// stopped so far to the next run (`false`).
    pub kill_at_deadline: bool,
    /// The live members of the last listing of the run before, when this
    /// run goes on with a kill that one left `Pending`: its first listing
    /// is compared with them. `None` on a first run.
    pub previous: Option<HashSet<MemberRec>>,
}

impl Stop {
    /// A kill's first run.
    pub const FIRST: Self = Self {
        rounds: MAX_STOP_ROUNDS,
        kill_at_deadline: true,
        previous: None,
    };
}

/// Kills every member of `target`.
///
/// With fork closure (`closure != None`), each round lists the members,
/// SIGKILLs every one whose state is not `Z` or `X` and sleeps 5 ms; the
/// kill is done after two consecutive rounds with no live member. At
/// `deadline` the outcome is `Pending`, with the survivors.
///
/// Without closure, stop-the-world. A SIGKILL frees a place under the
/// session's task limit and a member that still runs forks into it, so
/// nothing is killed while a listing is not quiet. A listing is quiet when
/// every live member is stopped (state `T` or `t`) or already has a
/// SIGKILL from this run, and none is new since the listing before. A
/// round whose listing is not quiet SIGSTOPs the members that are not
/// stopped and sends no SIGKILL: before the first SIGKILL, and again when
/// a later listing shows a member that runs. `stop.rounds` bounds those
/// rounds; a quiet listing costs none. When they run out, or at the
/// deadline with `stop.kill_at_deadline`, the round SIGSTOPs the members
/// that are not stopped and then SIGKILLs every listed member all the
/// same, and the outcome is `Partial` at best. With
/// `stop.kill_at_deadline` a run does not end `Pending` on a round that
/// sent no SIGKILL: it makes one more round, which kills what it lists.
///
/// In both: a `Reused` member is counted and never retried; `Mirror`
/// enumeration with `mirror_lossy` (`drops.tgid_map_full > 0`), or any
/// reused number, caps the outcome at `Partial`.
///
/// Without closure, `fork_skipped` is asked once after the last round how
/// many forks the kernel ran without the fork program since the kill
/// began (host-wide). Any, or no answer, caps the outcome at `Partial`.
#[allow(clippy::too_many_arguments)]
pub fn run(
    e: &mut dyn Enumerator,
    s: &mut dyn Signaller,
    target: SessionRef,
    closure: Closure,
    stop: Stop,
    mirror_lossy: bool,
    fork_skipped: &dyn Fn() -> Option<u64>,
    deadline: Instant,
    sleep: &dyn Fn(Duration),
) -> KillResult {
    let mut k = Kill {
        killed: HashSet::new(),
        reused: HashSet::new(),
        rounds: 0,
        enumeration: Enumeration::Iterator,
        refused_pid: false,
        previous: stop.previous,
        stop_left: stop.rounds,
        kill_at_deadline: stop.kill_at_deadline,
        forced: false,
    };
    let stw = closure == Closure::None;
    let mut settled = true;
    if stw {
        settled = k.stop_the_world(e, s, target, deadline, sleep);
    }
    // `None`: the listings failed up to the deadline, so nothing is known.
    let done = k.kill_rounds(e, s, target, stw, deadline, sleep);
    let mut outcome = match &done {
        Some(alive) if alive.is_empty() => Outcome::Complete,
        _ => Outcome::Pending,
    };
    let survivors = done.unwrap_or_default();
    let lossy = k.enumeration == Enumeration::Mirror && mirror_lossy;
    // Without closure a member can fork during the kill, and a fork the
    // fork program was skipped for may be a member no round saw. Where an
    // inherit-only program is attached it may have written that child's
    // lineage all the same; the count does not know, and stays the bound.
    let fork_skipped = if stw { fork_skipped() } else { None };
    let unseen = stw && fork_skipped != Some(0);
    if outcome == Outcome::Complete
        && (!settled || k.forced || lossy || !k.reused.is_empty() || k.refused_pid || unseen)
    {
        outcome = Outcome::Partial;
    }
    KillResult {
        outcome,
        killed: k.killed.len() as u64,
        reused: k.reused.len() as u64,
        survivors,
        rounds: k.rounds,
        stop_rounds: stop.rounds - k.stop_left,
        listed: k.previous,
        enumeration: k.enumeration,
        fork_skipped,
    }
}

/// Rounds without closure that may stop the set instead of killing it.
pub const MAX_STOP_ROUNDS: u32 = 10;
/// Pause between rounds.
const ROUND_PAUSE: Duration = Duration::from_millis(5);

struct Kill {
    killed: HashSet<MemberRec>,
    reused: HashSet<MemberRec>,
    rounds: u32,
    enumeration: Enumeration,
    /// A listing named pid 0 or 1: never signalled, so never `Complete`.
    refused_pid: bool,
    /// Without closure: the live members of the listing before
    /// ([`Stop::previous`] at first). `None` before a first run's first
    /// listing and after a failed one.
    previous: Option<HashSet<MemberRec>>,
    /// What is left of [`Stop::rounds`].
    stop_left: u32,
    kill_at_deadline: bool,
    /// A SIGKILL was sent on a listing that was not quiet.
    forced: bool,
}

impl Kill {
    /// One listing: the members that are live and may be signalled, each
    /// with its state. A failed listing is `None`.
    fn list(
        &mut self,
        e: &mut dyn Enumerator,
        s: &mut dyn Signaller,
        target: SessionRef,
    ) -> Option<Vec<(MemberRec, char)>> {
        self.rounds += 1;
        let (members, how) = match e.members(target) {
            Ok(l) => l,
            Err(err) => {
                log::warn!("kill-lineage: listing failed: {err}");
                return None;
            }
        };
        self.enumeration = how;
        let mut live = Vec::new();
        for m in members {
            if m.tgid <= 1 {
                self.refused_pid = true;
                continue;
            }
            if self.reused.contains(&m) {
                continue;
            }
            match s.state(&m) {
                None | Some('Z' | 'X') => {}
                Some(st) => live.push((m, st)),
            }
        }
        Some(live)
    }

    /// Sends `sig` to `m`; true when the member is still to be counted live.
    fn send(&mut self, s: &mut dyn Signaller, m: &MemberRec, sig: i32) -> bool {
        match s.signal(m, sig) {
            SignalResult::Sent => {
                if sig == libc::SIGKILL {
                    self.killed.insert(*m);
                }
                true
            }
            SignalResult::Gone | SignalResult::Zombie => false,
            SignalResult::Reused => {
                self.reused.insert(*m);
                false
            }
            SignalResult::Failed(err) => {
                log::warn!("kill-lineage: signal {sig} to {}: {err}", m.tgid);
                true
            }
        }
    }

    /// True when no member of `live` can fork: each is stopped and was in
    /// the listing before, or already has a SIGKILL from this run. A
    /// member that is new is not quiet even when it reads stopped: its
    /// parent ran after the listing before, and may have forked again.
    fn quiet(&self, live: &[(MemberRec, char)]) -> bool {
        live.iter().all(|(m, st)| {
            self.killed.contains(m)
                || matches!(st, 'T' | 't') && self.previous.as_ref().is_some_and(|p| p.contains(m))
        })
    }

    /// SIGSTOPs every member of `live` that is not stopped by a signal and
    /// has no SIGKILL from this run.
    fn stop(&mut self, s: &mut dyn Signaller, live: &[(MemberRec, char)]) {
        for (m, st) in live {
            if *st != 'T' && !self.killed.contains(m) {
                self.send(s, m, libc::SIGSTOP);
            }
        }
    }

    fn remember(&mut self, live: &[(MemberRec, char)]) {
        self.previous = Some(live.iter().map(|(m, _)| *m).collect());
    }

    /// Lists and SIGSTOPs the members that are not stopped until a listing
    /// is quiet ([`Self::quiet`]). False when none was within the stop
    /// rounds or the deadline.
    fn stop_the_world(
        &mut self,
        e: &mut dyn Enumerator,
        s: &mut dyn Signaller,
        target: SessionRef,
        deadline: Instant,
        sleep: &dyn Fn(Duration),
    ) -> bool {
        while self.stop_left > 0 {
            let Some(live) = self.list(e, s, target) else {
                self.stop_left -= 1;
                self.previous = None;
                sleep(ROUND_PAUSE);
                continue;
            };
            let quiet = self.quiet(&live);
            if !quiet {
                self.stop_left -= 1;
                self.stop(s, &live);
            }
            self.remember(&live);
            if quiet {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            sleep(ROUND_PAUSE);
        }
        false
    }

    /// SIGKILLs every live member each round until two consecutive rounds
    /// find none (`Some(empty)`). At the deadline: the members still alive
    /// at the last listing, or `None` when that listing failed.
    ///
    /// With `stw` (no closure) a round whose listing is not quiet
    /// SIGSTOPs instead, while stop rounds are left; see [`run`]. With
    /// `kill_at_deadline` such a round is never the last one.
    fn kill_rounds(
        &mut self,
        e: &mut dyn Enumerator,
        s: &mut dyn Signaller,
        target: SessionRef,
        stw: bool,
        deadline: Instant,
        sleep: &dyn Fn(Duration),
    ) -> Option<Vec<(MemberRec, char)>> {
        let mut empty = 0;
        loop {
            let held;
            let alive = match self.list(e, s, target) {
                Some(live) => {
                    let quiet = !stw || self.quiet(&live);
                    let hold = !quiet
                        && self.stop_left > 0
                        && !(self.kill_at_deadline && Instant::now() >= deadline);
                    if stw {
                        self.remember(&live);
                    }
                    held = hold;
                    if hold {
                        self.stop_left -= 1;
                        self.stop(s, &live);
                        live
                    } else {
                        if !quiet {
                            // Out of stop rounds or of time: what can
                            // still be stopped is, before the SIGKILLs
                            // free its place.
                            self.forced = true;
                            self.stop(s, &live);
                        }
                        let mut alive = Vec::new();
                        for (m, st) in live {
                            if self.send(s, &m, libc::SIGKILL) {
                                alive.push((m, st));
                            }
                        }
                        alive
                    }
                }
                // A failed listing proves nothing: it is not an empty round.
                None => {
                    empty = 0;
                    self.previous = None;
                    if Instant::now() >= deadline {
                        return None;
                    }
                    sleep(ROUND_PAUSE);
                    continue;
                }
            };
            if alive.is_empty() {
                empty += 1;
                if empty >= 2 {
                    return Some(Vec::new());
                }
            } else {
                empty = 0;
                // A round that held its kill and ran past the deadline is
                // followed by one that kills.
                if Instant::now() >= deadline && !(held && self.kill_at_deadline) {
                    return Some(alive);
                }
            }
            sleep(ROUND_PAUSE);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const KILL: i32 = libc::SIGKILL;
    const STOP: i32 = libc::SIGSTOP;

    fn m(tgid: u32) -> MemberRec {
        MemberRec {
            tgid,
            start_ns: u64::from(tgid) * 1000,
            threads: 1,
        }
    }

    fn target() -> SessionRef {
        SessionRef {
            root_tgid: 4200,
            _pad: 0,
            root_start_ns: 4_200_000,
        }
    }

    /// Scripted listings; after the script runs out it repeats `tail`.
    struct Script {
        listings: Vec<Vec<MemberRec>>,
        tail: Vec<MemberRec>,
        how: Enumeration,
        calls: usize,
    }

    impl Script {
        fn new(listings: Vec<Vec<u32>>, tail: Vec<u32>) -> Self {
            Self {
                listings: listings
                    .into_iter()
                    .map(|l| l.into_iter().map(m).collect())
                    .collect(),
                tail: tail.into_iter().map(m).collect(),
                how: Enumeration::Iterator,
                calls: 0,
            }
        }
    }

    impl Enumerator for Script {
        fn members(&mut self, _s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
            let l = self
                .listings
                .get(self.calls)
                .cloned()
                .unwrap_or_else(|| self.tail.clone());
            self.calls += 1;
            Ok((l, self.how))
        }
    }

    /// Records every signal; a member reads `T` from its first SIGSTOP
    /// on and `S` before it, unless `states` says otherwise.
    #[derive(Default)]
    struct Fake {
        sent: Vec<(u32, i32)>,
        reused: HashSet<u32>,
        states: HashMap<u32, char>,
        /// A signal to this member takes this long to send.
        slow: Option<(u32, Duration)>,
    }

    impl Signaller for Fake {
        fn signal(&mut self, m: &MemberRec, sig: i32) -> SignalResult {
            if self.reused.contains(&m.tgid) {
                return SignalResult::Reused;
            }
            self.sent.push((m.tgid, sig));
            if let Some((_, d)) = self.slow.filter(|(t, _)| *t == m.tgid) {
                std::thread::sleep(d);
            }
            SignalResult::Sent
        }

        fn state(&mut self, m: &MemberRec) -> Option<char> {
            let stopped = self.sent.contains(&(m.tgid, STOP));
            let st = if stopped { 'T' } else { 'S' };
            Some(self.states.get(&m.tgid).copied().unwrap_or(st))
        }
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn no_sleep(_: Duration) {}

    fn signalled(f: &Fake, sig: i32) -> Vec<u32> {
        let mut v: Vec<u32> = f
            .sent
            .iter()
            .filter(|(_, s)| *s == sig)
            .map(|(t, _)| *t)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    #[test]
    fn shrinking_set_completes_after_two_empty_rounds() {
        let mut e = Script::new(vec![vec![10, 11, 12], vec![11], vec![]], vec![]);
        let mut f = Fake::default();
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::Full,
            Stop::FIRST,
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        assert!(r.rounds >= 3, "rounds {}", r.rounds);
        assert_eq!(r.rounds, 4);
        assert_eq!(r.outcome, Outcome::Complete);
        assert_eq!(signalled(&f, KILL), vec![10, 11, 12]);
        assert_eq!(signalled(&f, STOP), Vec::<u32>::new());
        assert_eq!(r.killed, 3);
        assert!(r.survivors.is_empty());
    }

    #[test]
    fn one_empty_round_is_not_enough() {
        let mut e = Script::new(vec![vec![10], vec![], vec![20], vec![]], vec![]);
        let mut f = Fake::default();
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::Full,
            Stop::FIRST,
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        assert_eq!(
            signalled(&f, KILL),
            vec![10, 20],
            "the late child was missed"
        );
        assert_eq!(r.rounds, 5);
        assert_eq!(r.outcome, Outcome::Complete);
    }

    #[test]
    fn reused_pid_is_never_signalled_and_caps_partial() {
        let mut e = Script::new(vec![vec![10, 66], vec![66], vec![66]], vec![]);
        let mut f = Fake::default();
        f.reused.insert(66);
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::Full,
            Stop::FIRST,
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        assert!(f.sent.iter().all(|(t, _)| *t != 66), "{:?}", f.sent);
        assert_eq!(r.reused, 1, "counted once, never retried");
        assert_eq!(r.outcome, Outcome::Partial);
        assert_eq!(r.killed, 1);
    }

    #[test]
    fn zombie_is_not_signalled_and_counts_dead() {
        let mut e = Script::new(vec![vec![10, 11]], vec![11]);
        let mut f = Fake::default();
        f.states.insert(11, 'Z');
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::Full,
            Stop::FIRST,
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        assert_eq!(signalled(&f, KILL), vec![10]);
        assert_eq!(r.outcome, Outcome::Complete);
        assert!(r.survivors.is_empty());
        assert_eq!(r.rounds, 3);
    }

    #[test]
    fn survivor_at_deadline_is_pending_with_state() {
        let mut e = Script::new(vec![], vec![10]);
        let mut f = Fake::default();
        f.states.insert(10, 'D');
        let deadline = Instant::now() + Duration::from_millis(30);
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::Full,
            Stop::FIRST,
            false,
            &|| Some(0),
            deadline,
            &|d| std::thread::sleep(d),
        );
        assert_eq!(r.outcome, Outcome::Pending);
        assert_eq!(r.survivors, vec![(m(10), 'D')]);
        assert!(r.rounds >= 2, "rounds {}", r.rounds);
        assert_eq!(r.killed, 1, "one member, however many rounds");
    }

    /// Two listings that agree, then nothing: a kill that is `Complete`
    /// without closure when no fork was skipped.
    fn settled() -> Script {
        Script::new(vec![vec![10], vec![10], vec![10], vec![]], vec![])
    }

    #[test]
    fn no_closure_and_a_skipped_fork_is_partial() {
        for (skipped, want) in [
            (Some(0), Outcome::Complete),
            (Some(3), Outcome::Partial),
            // Unknown counts as skipped.
            (None, Outcome::Partial),
        ] {
            let r = run(
                &mut settled(),
                &mut Fake::default(),
                target(),
                Closure::None,
                Stop::FIRST,
                false,
                &|| skipped,
                far(),
                &no_sleep,
            );
            assert_eq!(r.outcome, want, "{skipped:?}");
            assert_eq!(r.fork_skipped, skipped);
        }
    }

    #[test]
    fn with_closure_the_skipped_forks_are_not_asked_about() {
        for closure in [Closure::Full, Closure::ForkOnly] {
            let r = run(
                &mut settled(),
                &mut Fake::default(),
                target(),
                closure,
                Stop::FIRST,
                false,
                &|| panic!("asked with {closure:?}"),
                far(),
                &no_sleep,
            );
            assert_eq!(r.outcome, Outcome::Complete);
            assert_eq!(r.fork_skipped, None);
        }
    }

    #[test]
    fn stop_the_world_stops_before_it_kills() {
        let mut e = Script::new(
            vec![vec![10], vec![10, 11], vec![10, 11], vec![10, 11], vec![]],
            vec![],
        );
        let mut f = Fake::default();
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::None,
            Stop::FIRST,
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        let first_kill = f.sent.iter().position(|(_, s)| *s == KILL).unwrap();
        let last_stop = f.sent.iter().rposition(|(_, s)| *s == STOP).unwrap();
        assert!(last_stop < first_kill, "{:?}", f.sent);
        assert_eq!(signalled(&f, STOP), vec![10, 11]);
        assert_eq!(signalled(&f, KILL), vec![10, 11]);
        assert_eq!(r.outcome, Outcome::Complete);
    }

    #[test]
    fn never_settling_set_is_partial_after_ten_rounds() {
        let growing: Vec<Vec<u32>> = (0..10)
            .map(|i| (0..=i).map(|j| 100 + j).collect())
            .collect();
        let mut e = Script::new(growing, vec![]);
        let mut f = Fake::default();
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::None,
            Stop::FIRST,
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        assert_eq!(r.outcome, Outcome::Partial);
        assert_eq!(signalled(&f, STOP).len(), 10);
        assert_eq!(r.rounds, 12, "ten stop rounds, then two empty kill rounds");
    }

    #[test]
    fn lossy_mirror_is_never_complete() {
        for (lossy, how, want) in [
            (true, Enumeration::Mirror, Outcome::Partial),
            (false, Enumeration::Mirror, Outcome::Complete),
            (true, Enumeration::Iterator, Outcome::Complete),
        ] {
            let mut e = Script::new(vec![vec![10]], vec![]);
            e.how = how;
            let mut f = Fake::default();
            let r = run(
                &mut e,
                &mut f,
                target(),
                Closure::Full,
                Stop::FIRST,
                lossy,
                &|| Some(0),
                far(),
                &no_sleep,
            );
            assert_eq!(r.outcome, want, "lossy {lossy}, {how:?}");
            assert_eq!(r.enumeration, how);
        }
    }

    struct Broken;

    impl Enumerator for Broken {
        fn members(&mut self, _s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
            Err("no pin".into())
        }
    }

    #[test]
    fn failed_listings_until_the_deadline_are_pending_not_complete() {
        let mut f = Fake::default();
        let deadline = Instant::now() + Duration::from_millis(20);
        let r = run(
            &mut Broken,
            &mut f,
            target(),
            Closure::Full,
            Stop::FIRST,
            false,
            &|| Some(0),
            deadline,
            &|d| std::thread::sleep(d),
        );
        assert_eq!(r.outcome, Outcome::Pending);
        assert!(f.sent.is_empty());
    }

    #[test]
    fn pid_one_is_never_signalled() {
        let mut e = Script::new(vec![vec![1, 10]], vec![1]);
        let mut f = Fake::default();
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::None,
            Stop::FIRST,
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        assert!(f.sent.iter().all(|(t, _)| *t != 1), "{:?}", f.sent);
        assert_eq!(r.outcome, Outcome::Partial);
    }

    /// A session that is slow to stop and forks into every freed slot, as
    /// a fork bomb at its task limit does: a member reads `T` only at the
    /// `lag`-th listing after its first SIGSTOP, and each SIGKILL that
    /// lands while a member still runs lets that member fork once.
    struct World {
        /// tgid to the listings since its first SIGSTOP (`None`: none yet).
        live: std::collections::BTreeMap<u32, Option<u32>>,
        lag: u32,
        /// Members that never stop and never fork: state `D`.
        stuck: HashSet<u32>,
        next: u32,
        /// Forks left; a bound, so a kill that never wins still ends.
        forks_left: u32,
        listings: u32,
        /// The listing each SIGKILL followed.
        kills: Vec<u32>,
        /// SIGKILLs sent while a member that could fork was running.
        kills_with_a_runner: u32,
        stops: Vec<u32>,
    }

    impl World {
        fn new(members: u32, lag: u32) -> std::rc::Rc<std::cell::RefCell<Self>> {
            std::rc::Rc::new(std::cell::RefCell::new(Self {
                live: (0..members).map(|i| (100 + i, None)).collect(),
                lag,
                stuck: HashSet::new(),
                next: 1000,
                forks_left: 500,
                listings: 0,
                kills: Vec::new(),
                kills_with_a_runner: 0,
                stops: Vec::new(),
            }))
        }

        fn state(&self, tgid: u32) -> Option<char> {
            let since = self.live.get(&tgid)?;
            Some(if self.stuck.contains(&tgid) {
                'D'
            } else if since.is_some_and(|n| n >= self.lag) {
                'T'
            } else {
                'R'
            })
        }

        fn has_runner(&self) -> bool {
            self.live.keys().any(|t| self.state(*t) == Some('R'))
        }
    }

    type Shared = std::rc::Rc<std::cell::RefCell<World>>;

    struct WorldList(Shared);

    impl Enumerator for WorldList {
        fn members(&mut self, _s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
            let mut w = self.0.borrow_mut();
            w.listings += 1;
            for n in w.live.values_mut().flatten() {
                *n += 1;
            }
            Ok((
                w.live.keys().copied().map(m).collect(),
                Enumeration::Iterator,
            ))
        }
    }

    struct WorldSig(Shared);

    impl Signaller for WorldSig {
        fn signal(&mut self, m: &MemberRec, sig: i32) -> SignalResult {
            let mut w = self.0.borrow_mut();
            if !w.live.contains_key(&m.tgid) {
                return SignalResult::Gone;
            }
            if sig == STOP {
                w.stops.push(m.tgid);
                w.live.entry(m.tgid).and_modify(|n| {
                    n.get_or_insert(0);
                });
            } else if sig == KILL {
                let at = w.listings;
                w.kills.push(at);
                w.live.remove(&m.tgid);
                if w.has_runner() {
                    w.kills_with_a_runner += 1;
                    if w.forks_left > 0 {
                        w.forks_left -= 1;
                        let child = w.next;
                        w.next += 1;
                        w.live.insert(child, None);
                    }
                }
            }
            SignalResult::Sent
        }

        fn state(&mut self, m: &MemberRec) -> Option<char> {
            self.0.borrow().state(m.tgid)
        }
    }

    /// One run without closure on `w`. `rounds` and `kill_at_deadline` are
    /// the run's [`Stop`]; no listing from a run before.
    fn run_world(w: &Shared, deadline: Instant, rounds: u32, kill_at_deadline: bool) -> KillResult {
        run_world_after(w, deadline, rounds, kill_at_deadline, None)
    }

    /// As [`run_world`], going on from a run whose last listing was
    /// `previous`.
    fn run_world_after(
        w: &Shared,
        deadline: Instant,
        rounds: u32,
        kill_at_deadline: bool,
        previous: Option<HashSet<MemberRec>>,
    ) -> KillResult {
        run(
            &mut WorldList(w.clone()),
            &mut WorldSig(w.clone()),
            target(),
            Closure::None,
            Stop {
                rounds,
                kill_at_deadline,
                previous,
            },
            false,
            &|| Some(0),
            deadline,
            &no_sleep,
        )
    }

    #[test]
    fn nothing_is_killed_while_a_member_still_runs() {
        // Stopped at the third listing after the SIGSTOP: two listings
        // that agree on the set come first.
        let w = World::new(8, 3);
        let r = run_world(&w, far(), MAX_STOP_ROUNDS, true);
        let w = w.borrow();
        assert_eq!(
            w.kills_with_a_runner,
            0,
            "first SIGKILL after listing {:?}, {} SIGKILLs, {} forks",
            w.kills.first(),
            w.kills.len(),
            500 - w.forks_left
        );
        assert!(w.live.is_empty(), "alive: {:?}", w.live);
        assert_eq!(r.outcome, Outcome::Complete);
        assert_eq!(r.killed, 8);
        assert!(r.survivors.is_empty());
    }

    #[test]
    fn a_member_that_never_stops_is_killed_when_the_stop_rounds_run_out() {
        let w = World::new(3, 1);
        w.borrow_mut().stuck.insert(101);
        let r = run_world(&w, far(), MAX_STOP_ROUNDS, true);
        let w = w.borrow();
        // Ten listings may stop; the eleventh kills what it lists.
        assert_eq!(
            w.kills.first().copied(),
            Some(MAX_STOP_ROUNDS + 1),
            "SIGKILLs after listings {:?}",
            w.kills
        );
        assert!(w.live.is_empty(), "alive: {:?}", w.live);
        assert_eq!(r.outcome, Outcome::Partial, "the set never stopped");
        assert_eq!(r.killed, 3);
    }

    #[test]
    fn a_member_born_in_the_kill_rounds_is_stopped_before_more_kills() {
        // 11 is born running after the set stopped (a fork that got
        // through), and is listed by the first kill round.
        let mut e = Script::new(
            vec![vec![10], vec![10], vec![10, 11], vec![10, 11], vec![]],
            vec![],
        );
        let mut f = Fake::default();
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::None,
            Stop::FIRST,
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        let first_kill = f.sent.iter().position(|(_, s)| *s == KILL).unwrap();
        let stop_11 = f.sent.iter().position(|x| *x == (11, STOP));
        assert!(
            stop_11.is_some_and(|i| i < first_kill),
            "11 was not stopped before the first SIGKILL: {:?}",
            f.sent
        );
        assert_eq!(signalled(&f, KILL), vec![10, 11]);
        assert_eq!(r.outcome, Outcome::Complete);
    }

    /// The pending retry: runs whose deadline has already passed, each
    /// with the stop rounds the ones before left and the last listing of
    /// the one before, until one is not `Pending`. The outcome and the
    /// number of runs.
    fn retries(w: &Shared) -> (Outcome, u32) {
        let mut left = MAX_STOP_ROUNDS;
        let mut previous = None;
        for n in 1..=50 {
            let r = run_world_after(w, Instant::now(), left, false, previous);
            left -= r.stop_rounds;
            previous = r.listed;
            if r.outcome != Outcome::Pending {
                return (r.outcome, n);
            }
        }
        panic!("still pending after 50 runs");
    }

    #[test]
    fn a_retry_holds_its_kill_until_every_member_is_stopped() {
        let w = World::new(8, 5);
        let (outcome, runs) = retries(&w);
        let w = w.borrow();
        assert_eq!(
            w.kills_with_a_runner,
            0,
            "first SIGKILL after listing {:?}, {} SIGKILLs, {} forks",
            w.kills.first(),
            w.kills.len(),
            500 - w.forks_left
        );
        assert!(w.live.is_empty(), "alive: {:?}", w.live);
        assert_eq!(outcome, Outcome::Complete);
        assert!(runs <= 5, "{runs} runs");
    }

    #[test]
    fn a_retry_kills_a_member_that_never_stops_when_its_stop_rounds_run_out() {
        let w = World::new(3, 1);
        w.borrow_mut().stuck.insert(101);
        let (outcome, runs) = retries(&w);
        let w = w.borrow();
        assert_eq!(
            w.kills.first().copied(),
            Some(MAX_STOP_ROUNDS + 1),
            "SIGKILLs after listings {:?}",
            w.kills
        );
        assert!(w.live.is_empty(), "alive: {:?}", w.live);
        assert_eq!(outcome, Outcome::Partial);
        assert!(runs <= 8, "{runs} runs");
    }

    #[test]
    fn a_forced_round_stops_the_running_members_before_it_kills() {
        // No stop rounds left: the listing is killed as it is.
        let mut e = Script::new(vec![vec![10, 11]], vec![]);
        let mut f = Fake::default();
        run(
            &mut e,
            &mut f,
            target(),
            Closure::None,
            Stop {
                rounds: 0,
                kill_at_deadline: false,
                previous: None,
            },
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        assert_eq!(
            f.sent,
            [(10, STOP), (11, STOP), (10, KILL), (11, KILL)],
            "every SIGSTOP goes out before the first SIGKILL"
        );
    }

    #[test]
    fn a_first_run_is_never_pending_without_a_kill_of_what_it_listed() {
        // 11 is born in the kill rounds, and the round that stops it ends
        // after the deadline.
        let mut e = Script::new(vec![vec![10], vec![10], vec![10, 11]], vec![10, 11]);
        let mut f = Fake::default();
        f.states.insert(11, 'R');
        f.slow = Some((11, Duration::from_millis(60)));
        let r = run(
            &mut e,
            &mut f,
            target(),
            Closure::None,
            Stop::FIRST,
            false,
            &|| Some(0),
            Instant::now() + Duration::from_millis(30),
            &no_sleep,
        );
        assert_eq!(r.outcome, Outcome::Pending);
        assert_eq!(
            signalled(&f, KILL),
            vec![10, 11],
            "pending, and the last listing was not killed: {:?}",
            f.sent
        );
    }

    #[test]
    fn a_retry_compares_its_first_listing_with_the_last_of_the_run_before() {
        // Stopped at the second listing after the SIGSTOP. The first run,
        // out of time, makes those two listings and sends no SIGKILL.
        let w = World::new(4, 2);
        let first = run_world(&w, Instant::now(), MAX_STOP_ROUNDS, false);
        assert_eq!(first.outcome, Outcome::Pending);
        assert!(w.borrow().kills.is_empty());
        assert_eq!(first.stop_rounds, 2);
        // Listing 3 finds the members of listing 2, all stopped: the stop
        // phase is over, and listing 4 is killed.
        let second = run_world_after(
            &w,
            Instant::now(),
            MAX_STOP_ROUNDS - first.stop_rounds,
            false,
            first.listed,
        );
        let w = w.borrow();
        assert_eq!(w.kills.first().copied(), Some(4), "{:?}", w.kills);
        assert_eq!(w.kills_with_a_runner, 0);
        assert_eq!(second.stop_rounds, 0, "a quiet listing costs no stop round");
    }
}
