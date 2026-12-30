//! Reads the arguments of running processes, in a helper process
//! ([`crate::helper`]): the kernel takes them from the memory of the process,
//! so how long that takes is up to its user.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::time::{Duration, Instant};

use super::tree::Id;
use crate::catalogue;
use crate::helper::{self, Helper, NoAnswer, Reply, Task, Wait};
use crate::procfs::Procfs;

/// How many arguments the matches look at (`catalogue::argv_token`).
pub(super) const ARGS: usize = 5;
/// As much of a command line as is read for them: more than the kernel's walk
/// gets to (`argv.rs`, 48 steps of 4 KiB).
pub(super) const CMDLINE_MAX: usize = 256 << 10;

/// The first [`ARGS`] arguments in the `/proc/<pid>/cmdline` text `r`. One that
/// is longer than any key stays so, but is not kept whole.
pub(super) fn head_args(r: impl Read) -> io::Result<Vec<Vec<u8>>> {
    let mut r = BufReader::new(r.take(CMDLINE_MAX as u64));
    let mut argv = Vec::new();
    while argv.len() < ARGS {
        let mut arg = Vec::new();
        if r.read_until(0, &mut arg)? == 0 {
            break;
        }
        if arg.last() == Some(&0) {
            arg.pop();
        } else if r.get_ref().limit() == 0 {
            // Cut off here: it could pass for another argument.
            break;
        }
        arg.truncate(catalogue::ARG_MAX + 1);
        arg.shrink_to_fit();
        argv.push(arg);
    }
    Ok(argv)
}

/// How long the arguments of one process may take.
const EACH: Duration = Duration::from_secs(1);
/// How long those of one user's processes may take together. Then no more of
/// theirs are read.
const TOGETHER: Duration = Duration::from_secs(2);
/// How long all of it may take, with the start of each helper.
const IN_ALL: Duration = Duration::from_secs(5);
/// After so much of that nobody gets more than [`LITTLE`], so that what a few
/// users hold up does not cost the others theirs.
const MOST: Duration = Duration::from_secs(4);
/// As [`TOGETHER`], from then on. What was waited before still counts for those
/// who took [`MUCH`] of it.
const LITTLE: Duration = Duration::from_millis(100);
/// Less than one process that does not answer takes ([`EACH`]).
const MUCH: Duration = Duration::from_millis(500);
/// What does not count for these: how long it takes when nobody holds it up.
const FREE: Duration = Duration::from_millis(5);
/// How often the helper may fail before it is not started again.
const FAILURES: u32 = 3;

/// What is known of the arguments of one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Args {
    Read(Vec<Vec<u8>>),
    /// They did not come, which its user can bring about.
    Withheld,
    /// Reading them is an error, as when the process has ended.
    Unreadable,
}

/// Asks the helper, each process that did not answer once only.
#[derive(Default)]
pub(super) struct Asked {
    withheld: BTreeSet<Id>,
    /// How long was waited for the processes of each owner.
    waited: BTreeMap<u32, Duration>,
    in_all: Duration,
    failures: u32,
}

/// How long the helper took to start, if it had to, and to answer; without an
/// answer, until the next one was there.
#[derive(Clone, Copy, Default)]
struct Took {
    start: Duration,
    answer: Duration,
}

impl Asked {
    /// The arguments of `id`, a process of `uid`. `ask` is told for whom it
    /// is and how long the start and the answer may take.
    fn args(
        &mut self,
        id: Id,
        uid: u32,
        ask: impl FnOnce(u32, Took) -> (Result<Vec<u8>, NoAnswer>, Took),
    ) -> Args {
        let owner = helper::owner(uid);
        let waited = self.waited.entry(owner).or_default();
        let (together, in_all) = match self.in_all + FREE {
            used if used < MOST => (TOGETHER, MOST),
            _ => (LITTLE, IN_ALL),
        };
        let start = IN_ALL.saturating_sub(self.in_all);
        let answer = in_all.saturating_sub(self.in_all).min(EACH);
        let answer = answer.min(together.saturating_sub(*waited));
        if answer <= FREE || self.failures >= FAILURES || self.withheld.contains(&id) {
            return Args::Withheld;
        }
        let (answer, took) = ask(owner, Took { start, answer });
        *waited += took.answer.saturating_sub(FREE);
        self.in_all += (took.start + took.answer).saturating_sub(FREE);
        match answer {
            Err(NoAnswer::Refused) => *waited = TOGETHER,
            Err(NoAnswer::Failed(_)) => self.failures += 1,
            Ok(_) | Err(NoAnswer::Late) => {}
        }
        // The first line below comes once for each user at most, the next once.
        const TAGS: &str =
            "gets every restricting tag that they could have given it, if its program is known";
        if *waited + FREE >= together {
            log::warn!(
                "seed: the arguments of further processes of uid {uid} are not read: each {TAGS}"
            );
        }
        if together == TOGETHER && self.in_all + FREE >= MOST {
            self.waited.retain(|_, waited| *waited >= MUCH);
            log::warn!(
                "seed: the arguments of processes took {MOST:?}: from now on those of one user \
                 may take {LITTLE:?}, and each process whose do not come {TAGS}"
            );
        }
        if self.failures >= FAILURES || self.in_all + FREE >= IN_ALL {
            log::error!("seed: no arguments of further processes are read: each {TAGS}");
        }
        match answer {
            Ok(answer) => match answer.split_first() {
                Some((0, args)) => Args::Read(
                    args.split_inclusive(|&b| b == 0)
                        .map(|a| a[..a.len() - 1].to_vec())
                        .collect(),
                ),
                _ => Args::Unreadable,
            },
            Err(e) => {
                log::warn!(
                    "seed: the arguments of process {} (uid {uid}) could not be read ({e}): it {TAGS}",
                    id.tgid
                );
                self.withheld.insert(id);
                Args::Withheld
            }
        }
    }
}

/// The user that started the process with this `/proc/<pid>/status`: it keeps
/// that one whatever it runs with.
fn uid(status: &[u8]) -> Option<u32> {
    status.split(|&b| b == b'\n').find_map(|line| {
        let ids = std::str::from_utf8(line.strip_prefix(b"Uid:")?).ok()?;
        ids.split_whitespace().next()?.parse().ok()
    })
}

/// [`Asked`] and the helper that it asks.
pub(super) struct ArgReader<'a> {
    proc: &'static Procfs,
    asked: Asked,
    helper: Helper,
    /// Called every now and then while it waits.
    beat: &'a dyn Fn(),
}

impl<'a> ArgReader<'a> {
    pub fn new(proc: &'static Procfs, beat: &'a dyn Fn()) -> Self {
        Self {
            proc,
            asked: Asked::default(),
            helper: Helper::new(Task::Args),
            beat,
        }
    }

    /// The arguments in `cmdline`, the open file of `id`.
    pub fn read(&mut self, id: Id, cmdline: &File) -> Args {
        // Its status waits for nobody.
        let status = self.proc.read(id.tgid, "status").unwrap_or_default();
        let Some(uid) = uid(&status) else {
            return Args::Unreadable;
        };
        let (helper, meanwhile) = (&mut self.helper, self.beat);
        self.asked.args(id, uid, |owner, may| {
            let wait = |limit| Wait { limit, meanwhile };
            let began = Instant::now();
            let asked = helper.ask(owner, b"args", &[cmdline.as_fd()], wait(may.start));
            let start = began.elapsed();
            let began = Instant::now();
            let answer = asked.and_then(|()| helper.answer(owner, wait(may.answer)));
            if matches!(answer, Err(NoAnswer::Late)) {
                // Its end and the next one's start are for the same user too.
                let left = may.start.saturating_sub(began.elapsed());
                let _ = helper.ready(wait(left));
            }
            let answer_took = began.elapsed();
            let took = Took {
                start,
                answer: answer_took,
            };
            (answer.map(|(answer, _)| answer), took)
        })
    }
}

/// The helper's side: [`head_args`] of the one open file. The answer is a zero
/// byte and each argument with a NUL after it, or an error number.
pub fn serve(_: &[u8], fds: Vec<OwnedFd>, reply: Reply) -> io::Result<()> {
    let file = fds.into_iter().next().map(File::from);
    let args = file
        .ok_or(io::ErrorKind::InvalidData.into())
        .and_then(head_args);
    let answer = match args {
        Ok(args) => args.iter().fold(vec![0], |mut out, arg| {
            out.extend(arg);
            out.push(0);
            out
        }),
        Err(e) => e.raw_os_error().unwrap_or(libc::EIO).to_le_bytes().to_vec(),
    };
    reply(&answer, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(tgid: u32) -> Id {
        Id {
            tgid,
            start_ticks: 1,
        }
    }

    fn took(answer: Duration) -> Took {
        Took {
            answer,
            ..Took::default()
        }
    }

    /// Whoever holds up the reading of their processes holds up only that, and
    /// not for long.
    #[test]
    fn what_does_not_come_is_waited_for_once_and_not_for_every_process() {
        let mut asked = Asked::default();
        let mut times = 0;
        for pid in 0..100 {
            for _ in 0..2 {
                let args = asked.args(id(pid), 1000, |owner, may| {
                    assert_eq!((owner, may.answer), (1000, EACH));
                    times += 1;
                    (Err(NoAnswer::Late), took(may.answer + FREE))
                });
                assert_eq!(args, Args::Withheld);
            }
        }
        assert_eq!(times, 2);
        // The others are read, and quick ones cost nobody anything.
        for pid in 100..2100 {
            let args = asked.args(id(pid), 1001, |_, may| {
                assert_eq!(may.answer, EACH);
                (Ok(b"\0node\0\0cli.js\0".to_vec()), took(FREE))
            });
            let want = [&b"node"[..], b"", b"cli.js"].map(<[u8]>::to_vec);
            assert_eq!(args, Args::Read(want.to_vec()));
        }
        // Nor is anybody asked again who has left too many helpers behind.
        let mut times = 0;
        for pid in 2100..2200 {
            asked.args(id(pid), 1002, |_, _| {
                times += 1;
                (Err(NoAnswer::Refused), Took::default())
            });
        }
        assert_eq!(times, 1);
    }

    /// A few users who hold up theirs together do not get the processes of the
    /// others refused.
    #[test]
    fn what_some_hold_does_not_cost_the_others_theirs() {
        let mut asked = Asked::default();
        for pid in 0..50 {
            let held = asked.args(id(pid), 1000 + pid % 5, |_, may| {
                (Err(NoAnswer::Late), took(may.answer + FREE))
            });
            assert_eq!(held, Args::Withheld);
        }
        for pid in 100..2100 {
            let args = asked.args(id(pid), pid % 2, |_, _| (Ok(vec![0]), took(FREE)));
            assert_eq!(args, Args::Read(vec![]), "{pid}");
        }
    }

    /// One user is two of these with the ids that a user namespace gives them,
    /// and what they hold up has to be ended and started again. The others may
    /// have been a little slow before.
    #[test]
    fn one_user_alone_does_not_cost_the_others_theirs() {
        let again = helper::END_WAIT + Duration::from_millis(200);
        let mut asked = Asked::default();
        for pid in 200..220 {
            let slow = Duration::from_millis(10);
            let args = asked.args(id(pid), 1001, |_, _| (Ok(vec![0]), took(slow)));
            assert_eq!(args, Args::Read(vec![]));
        }
        for pid in 0..50 {
            let uid = [1000, 100_000][pid as usize % 2];
            let held = asked.args(id(pid), uid, |_, may| {
                (Err(NoAnswer::Late), took(may.answer + again))
            });
            assert_eq!(held, Args::Withheld);
        }
        let args = asked.args(id(100), 1001, |_, may| {
            let start = Duration::from_millis(200);
            assert!(may.start > start && may.answer > FREE);
            (
                Ok(vec![0]),
                Took {
                    start,
                    answer: FREE,
                },
            )
        });
        assert_eq!(args, Args::Read(vec![]));
    }

    /// Answers that come late add up too, and so do the starts of a helper:
    /// it all has an end, whoever they belong to.
    #[test]
    fn all_of_it_together_has_a_limit() {
        let mut asked = Asked::default();
        let mut spent = Duration::ZERO;
        for pid in 0..1000 {
            asked.args(id(pid), pid, |_, may| {
                let start = Duration::from_millis(100).min(may.start);
                let answer = (EACH - Duration::from_millis(100)).min(may.answer);
                spent += start + answer;
                (Ok(vec![0]), Took { start, answer })
            });
        }
        assert!(spent >= IN_ALL && spent <= IN_ALL + EACH, "{spent:?}");
        let args = asked.args(id(1000), 1000, |_, _| panic!("asked"));
        assert_eq!(args, Args::Withheld);
    }

    /// A user can bring that about too, by the load they put on the host.
    #[test]
    fn a_helper_that_fails_is_not_started_for_ever() {
        let mut asked = Asked::default();
        let mut times = 0;
        for pid in 0..10 {
            let args = asked.args(id(pid), 0, |_, _| {
                times += 1;
                let e = io::Error::from_raw_os_error(libc::ENOMEM);
                (Err(NoAnswer::Failed(e)), Took::default())
            });
            assert_eq!(args, Args::Withheld);
        }
        assert_eq!(times, FAILURES);
        // An error that the kernel gives is an answer.
        let mut asked = Asked::default();
        let args = asked.args(id(1), 0, |_, _| (Ok(vec![13, 0, 0, 0]), Took::default()));
        assert_eq!(args, Args::Unreadable);
    }
}
