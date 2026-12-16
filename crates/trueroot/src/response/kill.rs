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
    pub enumeration: Enumeration,
    /// Without closure: what `fork_skipped` said after the last round.
    /// `None` with closure (not asked), or when it could not say.
    pub fork_skipped: Option<u64>,
}

/// Kills every member of `target`.
///
/// With fork closure (`closure != None`), each round lists the members,
/// SIGKILLs every one whose state is not `Z` or `X` and sleeps 5 ms; the
/// kill is done after two consecutive rounds with no live member. At
/// `deadline` the outcome is `Pending`, with the survivors.
///
/// Without closure, stop-the-world: SIGSTOP every member and re-list until
/// two listings agree on the set (at most 10 rounds; a set that never
/// settles makes the outcome `Partial`), then the rounds above.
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
    };
    let mut settled = true;
    if closure == Closure::None {
        settled = k.stop_the_world(e, s, target, deadline, sleep);
    }
    // `None`: the listings failed up to the deadline, so nothing is known.
    let done = k.kill_rounds(e, s, target, deadline, sleep);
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
    let fork_skipped = if closure == Closure::None {
        fork_skipped()
    } else {
        None
    };
    let unseen = closure == Closure::None && fork_skipped != Some(0);
    if outcome == Outcome::Complete
        && (!settled || lossy || !k.reused.is_empty() || k.refused_pid || unseen)
    {
        outcome = Outcome::Partial;
    }
    KillResult {
        outcome,
        killed: k.killed.len() as u64,
        reused: k.reused.len() as u64,
        survivors,
        rounds: k.rounds,
        enumeration: k.enumeration,
        fork_skipped,
    }
}

/// Rounds without closure that stop the set before it is killed.
const MAX_STOP_ROUNDS: u32 = 10;
/// Pause between rounds.
const ROUND_PAUSE: Duration = Duration::from_millis(5);

struct Kill {
    killed: HashSet<MemberRec>,
    reused: HashSet<MemberRec>,
    rounds: u32,
    enumeration: Enumeration,
    /// A listing named pid 0 or 1: never signalled, so never `Complete`.
    refused_pid: bool,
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

    /// SIGSTOPs every member until two listings agree on the set. False
    /// when the set did not settle within [`MAX_STOP_ROUNDS`] or the
    /// deadline.
    fn stop_the_world(
        &mut self,
        e: &mut dyn Enumerator,
        s: &mut dyn Signaller,
        target: SessionRef,
        deadline: Instant,
        sleep: &dyn Fn(Duration),
    ) -> bool {
        let mut previous: Option<HashSet<MemberRec>> = None;
        for _ in 0..MAX_STOP_ROUNDS {
            let Some(live) = self.list(e, s, target) else {
                previous = None;
                sleep(ROUND_PAUSE);
                continue;
            };
            let mut set = HashSet::new();
            for (m, _) in &live {
                if self.send(s, m, libc::SIGSTOP) {
                    set.insert(*m);
                }
            }
            if previous.as_ref() == Some(&set) {
                return true;
            }
            previous = Some(set);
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
    fn kill_rounds(
        &mut self,
        e: &mut dyn Enumerator,
        s: &mut dyn Signaller,
        target: SessionRef,
        deadline: Instant,
        sleep: &dyn Fn(Duration),
    ) -> Option<Vec<(MemberRec, char)>> {
        let mut empty = 0;
        loop {
            let alive = match self.list(e, s, target) {
                Some(live) => {
                    let mut alive = Vec::new();
                    for (m, st) in live {
                        if self.send(s, &m, libc::SIGKILL) {
                            alive.push((m, st));
                        }
                    }
                    alive
                }
                // A failed listing proves nothing: it is not an empty round.
                None => {
                    empty = 0;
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
                if Instant::now() >= deadline {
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

    /// Records every signal; answers from per-tgid overrides.
    #[derive(Default)]
    struct Fake {
        sent: Vec<(u32, i32)>,
        reused: HashSet<u32>,
        states: HashMap<u32, char>,
    }

    impl Signaller for Fake {
        fn signal(&mut self, m: &MemberRec, sig: i32) -> SignalResult {
            if self.reused.contains(&m.tgid) {
                return SignalResult::Reused;
            }
            self.sent.push((m.tgid, sig));
            SignalResult::Sent
        }

        fn state(&mut self, m: &MemberRec) -> Option<char> {
            Some(self.states.get(&m.tgid).copied().unwrap_or('S'))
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
            false,
            &|| Some(0),
            far(),
            &no_sleep,
        );
        assert!(f.sent.iter().all(|(t, _)| *t != 1), "{:?}", f.sent);
        assert_eq!(r.outcome, Outcome::Partial);
    }
}
