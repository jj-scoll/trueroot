//! File system calls with a time limit.
//!
//! A call on a directory can wait without an end: a lookup there, or the
//! listing of what is in it. No signal ends such a
//! wait, so [`Calls`] with [`Limits`] makes each call on a thread and goes on
//! without the ones that do not return. Those threads keep the process they are
//! in from ending: only for one that can be left behind.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use trueroot_common::fsid::{self, Handle};

/// After this long it is looked up where a call is. In a directory that is
/// known to be held it does not get longer: what the kernel has at hand it
/// answers at once, and for the rest it would wait.
const BRIEF: Duration = Duration::from_millis(20);

/// How long the calls of one compile may take. They are counted for each home
/// and for everything outside the homes, so that whoever keeps a directory uses
/// up the time of nobody else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// One call, until one there has not returned.
    pub call: Duration,
    /// One call after that.
    pub again: Duration,
    /// All calls for one home.
    pub home: Duration,
    /// All calls for homes. When they have taken that long, each home still
    /// gets `last`, until they have taken twice as long.
    pub homes: Duration,
    pub last: Duration,
    /// All calls for what is in no home.
    pub rest: Duration,
}

impl Limits {
    /// While nothing else goes on until the policy is applied.
    pub const START: Self = Self {
        call: Duration::from_secs(3),
        again: Duration::from_millis(250),
        home: Duration::from_secs(4),
        homes: Duration::from_secs(8),
        last: Duration::from_millis(100),
        rest: Duration::from_secs(10),
    };
    /// Beside the running daemon: for a disk that is slow, not held.
    pub const LATER: Self = Self {
        call: Duration::from_secs(10),
        again: Duration::from_millis(250),
        home: Duration::from_secs(60),
        homes: Duration::from_secs(240),
        last: Duration::from_millis(500),
        rest: Duration::from_secs(120),
    };
}

/// Where a call is, for whoever gives up on it.
#[derive(Default)]
pub(crate) struct Spot(Mutex<At>);

enum At {
    /// In the directory at this path.
    Path(PathBuf),
    /// In the directory open as this.
    Open(RawFd),
}

impl Default for At {
    fn default() -> Self {
        Self::Path("/".into())
    }
}

impl Spot {
    /// The next call looks something up in `dir`.
    pub fn at(&self, dir: &Path) {
        self.set(At::Path(dir.to_owned()));
    }

    /// The same for a directory that stays open until the call returns.
    pub fn below(&self, dir: &Handle) {
        self.set(At::Open(dir.as_raw_fd()));
    }

    fn set(&self, at: At) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = at;
    }

    fn dir(&self) -> PathBuf {
        match &*self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            At::Path(dir) => dir.clone(),
            At::Open(fd) => {
                fsid::read_proc_link(&format!("self/fd/{fd}")).unwrap_or_else(|_| "/".into())
            }
        }
    }
}

type Job = Box<dyn FnOnce(&Spot) + Send>;

/// A thread that makes one call after the other.
struct Worker {
    jobs: mpsc::Sender<Job>,
    spot: Arc<Spot>,
    thread: JoinHandle<()>,
}

impl Worker {
    fn start() -> io::Result<Self> {
        let (jobs, todo) = mpsc::channel::<Job>();
        let spot = Arc::new(Spot::default());
        let here = spot.clone();
        let thread = thread::Builder::new()
            .name("files".into())
            .stack_size(256 << 10)
            .spawn(move || {
                for job in todo {
                    job(&here);
                }
            })?;
        Ok(Self { jobs, spot, thread })
    }
}

/// What the calls for one home, or for the rest, have taken.
#[derive(Clone, Copy, Default)]
struct Spent {
    time: Duration,
    /// One has not returned.
    late: bool,
}

#[derive(Default)]
struct State {
    idle: Option<Worker>,
    /// The threads that calls did not return to.
    waiting: Vec<JoinHandle<()>>,
    /// The directories they are in.
    held: BTreeSet<PathBuf>,
    /// Where there was no answer, since somebody last asked.
    unread: BTreeSet<PathBuf>,
    spent: BTreeMap<Option<PathBuf>, Spent>,
    /// By all homes.
    homes: Duration,
}

/// Makes the calls of one compile: with no [`Limits`] on the calling thread,
/// for as long as they take.
#[derive(Default)]
pub(crate) struct Calls {
    limits: Option<Limits>,
    state: RefCell<State>,
}

impl Calls {
    pub fn within(limits: Limits) -> Self {
        Self {
            limits: Some(limits),
            state: RefCell::default(),
        }
    }

    /// What `f` returns, which is for something in `home` or in none. Nothing
    /// if that takes too long; then [`Self::unread`] has the directory.
    pub fn make<T: Send + 'static>(
        &self,
        home: Option<&Path>,
        f: impl FnOnce(&Spot) -> T + Send + 'static,
    ) -> Option<T> {
        self.make_for(home, false, f)
    }

    /// The same for a call that itself makes many: it gets all the time that is
    /// left.
    pub fn make_long<T: Send + 'static>(
        &self,
        home: Option<&Path>,
        f: impl FnOnce(&Spot) -> T + Send + 'static,
    ) -> Option<T> {
        self.make_for(home, true, f)
    }

    fn make_for<T: Send + 'static>(
        &self,
        home: Option<&Path>,
        long: bool,
        f: impl FnOnce(&Spot) -> T + Send + 'static,
    ) -> Option<T> {
        let Some(limits) = &self.limits else {
            return Some(f(&Spot::default()));
        };
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let spent = state.spent.entry(home.map(Path::to_owned)).or_default();
        let all = match home {
            None => limits.rest,
            Some(_) if state.homes < limits.homes => limits.home,
            Some(_) if state.homes < 2 * limits.homes => limits.last,
            Some(_) => Duration::ZERO,
        };
        let one = match () {
            () if long => Duration::MAX,
            () if spent.late => limits.again,
            () => limits.call,
        };
        let limit = one.min(all.saturating_sub(spent.time));
        let worker = match state.idle.take() {
            _ if limit.is_zero() => None,
            Some(worker) => Some(worker),
            None => Worker::start().ok(),
        };
        let Some(worker) = worker else {
            state
                .unread
                .insert(home.unwrap_or(Path::new("/")).to_owned());
            return None;
        };

        let began = Instant::now();
        let (tx, rx) = mpsc::channel();
        let job: Job = Box::new(move |spot| {
            // Nobody waits for the answer of a call that was given up.
            let _ = tx.send(f(spot));
        });
        let _ = worker.jobs.send(job);
        let mut got = rx.recv_timeout(BRIEF.min(limit));
        if matches!(got, Err(RecvTimeoutError::Timeout)) && !state.held.contains(&worker.spot.dir())
        {
            got = rx.recv_timeout(limit.saturating_sub(began.elapsed()));
        }
        let took = began.elapsed();
        spent.time += took;
        if home.is_some() {
            state.homes += took;
        }
        if let Ok(answer) = got {
            state.idle = Some(worker);
            return Some(answer);
        }
        spent.late = true;
        let dir = worker.spot.dir();
        // One that makes many calls may be anywhere below.
        if !long {
            state.held.insert(dir.clone());
        }
        state.unread.insert(dir);
        state.waiting.push(worker.thread);
        None
    }

    /// Whether `dir` is known to be held. Listing it would wait for certain. If
    /// so it counts as not read.
    pub fn held(&self, dir: &Path) -> bool {
        let mut state = self.state.borrow_mut();
        let held = state.held.contains(dir);
        if held {
            state.unread.insert(dir.to_owned());
        }
        held
    }

    /// No more calls for `home`.
    pub fn give_up(&self, home: &Path) {
        let mut state = self.state.borrow_mut();
        let spent = state.spent.entry(Some(home.to_owned())).or_default();
        spent.time = Duration::MAX;
    }

    /// Where there was no answer since this was last called.
    pub fn unread(&self) -> BTreeSet<PathBuf> {
        std::mem::take(&mut self.state.borrow_mut().unread)
    }

    /// Whether `f` met something that did not answer. [`Self::unread`] still
    /// has it.
    pub fn misses(&self, f: impl FnOnce()) -> bool {
        let before = self.unread();
        f();
        let mut state = self.state.borrow_mut();
        let missed = !state.unread.is_empty();
        state.unread.extend(before);
        missed
    }

    /// How many calls have still not returned.
    pub fn waiting(&self) -> usize {
        let mut state = self.state.borrow_mut();
        state.waiting.retain(|thread| !thread.is_finished());
        state.waiting.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT: Limits = Limits {
        call: Duration::from_millis(200),
        again: Duration::from_millis(50),
        home: Duration::from_millis(400),
        homes: Duration::from_millis(600),
        last: Duration::from_millis(40),
        rest: Duration::from_millis(400),
    };

    /// A call in `dir` that returns when the sender is dropped.
    fn hang(calls: &Calls, home: Option<&Path>, dir: &str) -> mpsc::Sender<()> {
        let (tx, rx) = mpsc::channel::<()>();
        let dir = PathBuf::from(dir);
        let got = calls.make(home, move |spot| {
            spot.at(&dir);
            rx.recv().is_ok()
        });
        assert_eq!(got, None);
        tx
    }

    #[test]
    fn a_call_that_does_not_return_is_given_up_and_named() {
        let calls = Calls::within(SHORT);
        assert_eq!(calls.make(None, |_| 7), Some(7));
        assert!(calls.unread().is_empty());

        let start = Instant::now();
        let first = hang(&calls, None, "/held");
        assert!(start.elapsed() >= SHORT.call);
        assert!(calls.held(Path::new("/held")) && !calls.held(Path::new("/other")));
        assert_eq!(calls.unread(), BTreeSet::from(["/held".into()]));

        // What is known to be held gets no more than a moment, the rest goes on.
        let start = Instant::now();
        let second = hang(&calls, None, "/held");
        assert!(start.elapsed() < SHORT.again, "{:?}", start.elapsed());
        assert_eq!(calls.make(None, |_| 8), Some(8));
        assert_eq!(calls.waiting(), 2);
        drop((first, second));
        let until = Instant::now() + Duration::from_secs(20);
        while calls.waiting() > 0 {
            assert!(Instant::now() < until, "the threads end when the calls do");
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn whoever_holds_up_one_home_uses_up_no_other_time() {
        let calls = Calls::within(SHORT);
        let home = |i: usize| PathBuf::from(format!("/home/u{i}"));
        let (mut kept, start) = (Vec::new(), Instant::now());
        for i in 0..100 {
            kept.push(hang(&calls, Some(&home(0)), &format!("/home/u0/{i}")));
        }
        let took = start.elapsed();
        assert!(took < SHORT.home + Duration::from_millis(300), "{took:?}");
        assert_eq!(calls.make(Some(&home(0)), |_| ()), None);
        assert_eq!(calls.make(Some(&home(1)), |_| ()), Some(()));
        assert_eq!(calls.make(None, |_| ()), Some(()));

        // Others do the same: a home where nobody does still gets an answer.
        for i in 1..4 {
            kept.push(hang(&calls, Some(&home(i)), &format!("/home/u{i}/x")));
        }
        assert_eq!(calls.make(Some(&home(9)), |_| ()), Some(()));
        assert_eq!(calls.make(None, |_| ()), Some(()));
    }

    #[test]
    fn misses_tells_of_its_own_and_loses_none() {
        let calls = Calls::within(SHORT);
        let _a = hang(&calls, None, "/a");
        assert!(!calls.misses(|| {
            calls.make(None, |_| ());
        }));
        let mut b = None;
        assert!(calls.misses(|| b = Some(hang(&calls, None, "/b"))));
        assert_eq!(calls.unread(), BTreeSet::from(["/a".into(), "/b".into()]));
    }

    #[test]
    fn without_limits_a_call_is_made_here() {
        let here = thread::current().id();
        let calls = Calls::default();
        let there = calls.make(None, |_| thread::current().id());
        assert_eq!(there, Some(here));
    }
}
