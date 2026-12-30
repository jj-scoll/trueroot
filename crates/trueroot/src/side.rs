//! Work the main loop needs done but must not wait for.
//!
//! The main loop beats, and without a beat the kernel stops denying. A call
//! that changes a directory, or looks up a name in one, can take for ever:
//! whoever may list that directory can keep it busy. So no such call is made
//! by the loop. It gives the job to a thread, goes on, and takes the result at
//! a later tick. The beat itself stays in the loop, so it still ends when the
//! loop does.
//!
//! There is one thread for each kind of work, with one job at a time and no
//! queue: work that hangs costs that thread and nothing else, and what it was
//! to find out stays as it was last known. [`Watch`] says that it hangs.

use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::heartbeat;
use crate::status::Stuck;

/// From when on a job is stuck, and how often that is logged. More than any of
/// them takes on a busy host, less than the heartbeat timeout.
pub const STUCK: heartbeat::Overdue = heartbeat::Overdue {
    after: Duration::from_secs(10),
    every: Duration::from_secs(60),
};

struct State<J, R> {
    job: Option<J>,
    /// When the job was given, until it is done.
    since: Option<Instant>,
    done: Option<R>,
    closed: bool,
}

struct Shared<J, R> {
    state: Mutex<State<J, R>>,
    given: Condvar,
}

impl<J, R> Shared<J, R> {
    /// Never held during the work.
    fn lock(&self) -> MutexGuard<'_, State<J, R>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A thread that does one kind of work.
pub struct Side<J, R> {
    shared: Arc<Shared<J, R>>,
}

impl<J: Send + 'static, R: Send + 'static> Side<J, R> {
    /// `thread` is its name, of which the kernel keeps 15 bytes. Should `work`
    /// panic, that job is never done.
    pub fn start(thread: &str, mut work: impl FnMut(J) -> R + Send + 'static) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                job: None,
                since: None,
                done: None,
                closed: false,
            }),
            given: Condvar::new(),
        });
        let theirs = shared.clone();
        thread::Builder::new().name(thread.into()).spawn(move || {
            loop {
                let mut state = theirs.lock();
                let job = loop {
                    if state.closed {
                        return;
                    }
                    if let Some(job) = state.job.take() {
                        break job;
                    }
                    state = theirs
                        .given
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                };
                drop(state);
                let done = work(job);
                let mut state = theirs.lock();
                state.done = Some(done);
                state.since = None;
            }
        })?;
        Ok(Self { shared })
    }

    /// Hands over `job`; the last result, if nobody took it, is gone. False
    /// while the job before is not done: this one is then dropped.
    pub fn give(&self, job: J) -> bool {
        let mut state = self.shared.lock();
        if state.since.is_some() {
            return false;
        }
        state.job = Some(job);
        state.since = Some(Instant::now());
        state.done = None;
        self.shared.given.notify_one();
        true
    }

    /// What the last job came to, once.
    pub fn take(&self) -> Option<R> {
        self.shared.lock().done.take()
    }

    /// How long ago the job was given that is not done yet.
    pub fn busy_for(&self) -> Option<Duration> {
        self.shared.lock().since.map(|t| t.elapsed())
    }
}

/// The thread ends with the job it has. It is not waited for.
impl<J, R> Drop for Side<J, R> {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.given.notify_one();
    }
}

/// Says which work is stuck.
#[derive(Default)]
pub struct Watch {
    /// The stuck work, and how long it had been going on when last logged.
    said: Vec<(&'static str, Duration)>,
}

impl Watch {
    /// `work` is every kind of work and how long its job has been going on. The
    /// ones that are stuck, which are logged when they get stuck, now and then
    /// after that, and when they are done.
    pub fn check(&mut self, work: &[(&'static str, Option<Duration>)]) -> Vec<Stuck> {
        let mut stuck = Vec::new();
        for &(what, since) in work {
            let said = self.said.iter().position(|(w, _)| *w == what);
            let Some(since) = since.filter(|s| *s >= STUCK.after) else {
                if let Some(i) = said {
                    self.said.swap_remove(i);
                    log::warn!("{what} is no longer stuck");
                }
                continue;
            };
            stuck.push(Stuck {
                work: what.to_owned(),
                seconds: since.as_secs(),
            });
            match said.map(|i| &mut self.said[i].1) {
                // A later job that is stuck too starts again from zero.
                Some(last) if since >= *last && since - *last < STUCK.every => continue,
                Some(last) => *last = since,
                None => self.said.push((what, since)),
            }
            log::error!(
                "{what} is stuck for {} s: a file system does not answer or somebody keeps a \
                 directory busy; the daemon goes on without it",
                since.as_secs()
            );
        }
        stuck
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;

    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    fn eventually<T>(mut f: impl FnMut() -> Option<T>) -> T {
        let end = Instant::now() + LONG;
        loop {
            if let Some(t) = f() {
                return t;
            }
            assert!(Instant::now() < end, "never");
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_job_is_done_and_its_result_taken_once() {
        let s = Side::start("test", |n: u32| n + 1).unwrap();
        assert_eq!((s.take(), s.busy_for()), (None, None));
        assert!(s.give(1));
        assert_eq!(eventually(|| s.take()), 2);
        assert_eq!((s.take(), s.busy_for()), (None, None));
        assert!(s.give(2));
        assert_eq!(eventually(|| s.take()), 3);
    }

    /// Work that hangs holds nobody up, no second job waits behind it, and it
    /// is done when it returns.
    #[test]
    fn work_that_hangs_is_not_waited_for_and_nothing_piles_up() {
        let (let_go, held) = channel::<()>();
        let (began, begun) = channel::<u32>();
        let s = Side::start("test", move |n: u32| {
            began.send(n).unwrap();
            held.recv().unwrap();
            n
        })
        .unwrap();
        assert!(s.give(1));
        assert_eq!(begun.recv().unwrap(), 1);
        for n in 2..100 {
            assert!(!s.give(n), "a job was queued");
        }
        assert_eq!(s.take(), None);
        let busy = s.busy_for().unwrap();
        eventually(|| (s.busy_for().unwrap() > busy).then_some(()));
        let_go.send(()).unwrap();
        assert_eq!(eventually(|| s.take()), 1);
        assert!(begun.try_recv().is_err(), "a dropped job ran");
        assert!(s.give(100), "free again");
        assert_eq!(begun.recv().unwrap(), 100);
        // Dropped with a job that hangs: that does not wait either.
        drop(s);
        let_go.send(()).unwrap();
    }

    #[test]
    fn work_that_panics_is_never_done() {
        let s = Side::start("test", |()| panic!("on purpose")).unwrap();
        assert!(s.give(()));
        eventually(|| (Arc::strong_count(&s.shared) == 1).then_some(()));
        assert!(!s.give(()) && s.busy_for().is_some());
        assert!(s.take().is_none());
    }

    #[test]
    fn stuck_work_is_listed_from_the_limit_until_it_is_done() {
        let secs = |n| Some(Duration::from_secs(n));
        let mut w = Watch::default();
        let mut at = |a, b| -> Vec<(String, u64)> {
            w.check(&[("a", a), ("b", b)])
                .into_iter()
                .map(|s| (s.work, s.seconds))
                .collect()
        };
        assert!(at(None, secs(9)).is_empty());
        assert_eq!(at(None, secs(10)), [("b".to_owned(), 10)]);
        let both = [("a".to_owned(), 11), ("b".to_owned(), 90)];
        assert_eq!(at(secs(11), secs(90)), both);
        assert_eq!(at(secs(12), None), [("a".to_owned(), 12)]);
        assert!(at(None, None).is_empty());
        assert!(w.said.is_empty());
    }
}
