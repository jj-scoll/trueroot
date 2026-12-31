//! What a policy names on this host, looked up in a process of its own
//! ([`Task::Files`]).
//!
//! A lookup in a directory can wait without an end, also in a directory of the
//! system. So the daemon
//! looks up nothing itself: it could then neither start nor stop. The helper
//! makes each call on a thread and goes on without those that do not return
//! ([`FsResolver::system_within`]): what is there counts as it was at the last
//! apply, a file that the policy names is guarded by its name if its directory
//! could be looked up in time, and `policy.last_error` says so
//! ([`trueroot_policy::Warning::NotRead`]). Such a helper is kept, and once a
//! call has returned the policy is applied again.

use std::cell::RefCell;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use trueroot_policy::{CompiledPolicy, FsResolver, Limits, SelfPaths, Warning, wire};

use crate::av::memfd;
use crate::helper::{self, FILES, Helper, NOBODY, NoAnswer, Reply, Task, Wait};
use crate::policy_maps::{SourceError, unit_files};
use crate::watched::Watched;

/// How long the first compile may take in all, with the start of the helper.
/// More than [`Limits::START`] adds up to: past this no part of the answer
/// counts. `packaging/install.sh` gives a start 60 s.
pub const START_MAX: Duration = Duration::from_secs(35);
/// The same for a later one ([`Limits::LATER`]).
const LATER_MAX: Duration = Duration::from_secs(700);
/// How often it is asked whether calls have returned.
const LOOK_EVERY: Duration = Duration::from_secs(10);
/// Between two tries that both had no answer somewhere, at the most.
const TRY_EVERY_MAX: Duration = Duration::from_secs(600);
/// With this many calls that did not return, all have to before the next try:
/// each one can add to them.
const MANY: usize = 256;

#[derive(Serialize, Deserialize)]
enum Ask {
    Compile(Source),
    /// How many calls have not returned.
    Waiting,
}

/// What to compile.
#[derive(Clone, Serialize, Deserialize)]
pub struct Source {
    pub text: String,
    /// Without the unit files ([`unit_files`]): where they are has to be looked
    /// up as well. If it has files they are added.
    pub own: SelfPaths,
    /// Where the [`Watched`] of the last apply is.
    #[serde(with = "wire::path")]
    pub dir: PathBuf,
    /// Whether the daemon waits for it to get ready.
    pub first: bool,
}

#[derive(Serialize, Deserialize)]
enum Answer {
    Compiled(Box<Compiled>),
    /// The policy or this host does not allow it.
    Invalid(String),
    /// Something that all depends on had no answer, or could not be read.
    Late(String),
    Waiting(usize),
}

/// A policy compiled against this host.
#[derive(Serialize, Deserialize)]
pub struct Compiled {
    pub policy: CompiledPolicy,
    /// To be kept once it is applied, or why there is none.
    pub watched: Result<Watched, String>,
}

/// Why there is nothing compiled.
#[derive(Debug, PartialEq, Eq)]
pub enum Failed {
    /// It would fail again.
    Invalid(String),
    /// It is to be tried again.
    NoAnswer(String),
}

impl Failed {
    pub fn why(&self) -> &str {
        match self {
            Self::Invalid(why) | Self::NoAnswer(why) => why,
        }
    }
}

/// Compiles `source` with `files`.
fn compile(source: &Source, files: &FsResolver) -> Result<Compiled, SourceError> {
    let policy = trueroot_policy::parse(&source.text)?;
    let mut own = source.own.clone();
    if !own.files.is_empty() {
        // Without an answer it may be there.
        let unsure = RefCell::new(Vec::new());
        own.files.extend(unit_files(|unit| {
            files.look(unit, Path::exists).unwrap_or_else(|| {
                unsure.borrow_mut().push(unit.to_owned());
                false
            })
        }));
        own.files.extend(unsure.into_inner());
    }
    let compiled = trueroot_policy::compile_with(&policy, files, &own)?;
    let watched = Watched::next(&source.dir, &policy, &compiled, files);
    Ok(Compiled {
        policy: compiled,
        watched: watched.map_err(|e| e.to_string()),
    })
}

/// Whether something had no answer.
fn missed(c: &CompiledPolicy) -> bool {
    let mut all = c.warnings.iter();
    all.any(|w| matches!(w, Warning::NotRead { .. }))
}

thread_local! {
    /// In the helper: those with calls that have not returned.
    static WAITING: RefCell<Vec<FsResolver>> = const { RefCell::new(Vec::new()) };
}

/// Answers one request in the helper.
pub(crate) fn serve(_: &[u8], mut fds: Vec<OwnedFd>, reply: Reply) -> io::Result<()> {
    let ask = fds.pop().ok_or(io::ErrorKind::InvalidInput)?;
    let answer = match helper::read_json(ask)? {
        Ask::Compile(source) => {
            let limits = if source.first {
                Limits::START
            } else {
                Limits::LATER
            };
            let known = Watched::read(&source.dir).ok().and_then(|w| w.known());
            match FsResolver::system_within(limits, known.unwrap_or_default()) {
                Ok(files) => {
                    let compiled = compile(&source, &files);
                    WAITING.with_borrow_mut(|all| all.push(files));
                    match compiled {
                        Ok(c) => Answer::Compiled(c.into()),
                        Err(e) => Answer::Invalid(e.to_string()),
                    }
                }
                Err(e) => Answer::Late(SourceError::Host(e).to_string()),
            }
        }
        Ask::Waiting => Answer::Waiting(WAITING.with_borrow_mut(|all| {
            all.retain(|files| files.waiting() > 0);
            all.iter().map(FsResolver::waiting).sum()
        })),
    };
    reply(b"answer", &[memfd(&serde_json::to_vec(&answer)?)?.as_fd()])
}

/// When what had no answer is tried again.
pub struct Again {
    /// How many calls had not returned when it was last tried.
    waiting: usize,
    look: Instant,
    /// Not before this, and how long after the last try that is.
    try_at: Instant,
    every: Duration,
}

/// Asks the helper.
pub struct HostFiles {
    helper: Helper,
    again: Option<Again>,
    /// Whether the daemon has to stop: it then waits for no answer.
    stop: fn() -> bool,
}

impl HostFiles {
    pub fn new(stop: fn() -> bool) -> Self {
        Self {
            helper: Helper::new(Task::Files),
            again: None,
            stop,
        }
    }

    /// For a command ([`Helper::quiet`]).
    pub fn quiet(mut self) -> Self {
        self.helper = self.helper.quiet();
        self
    }

    /// Compiles `source`. Where no helper can run at all, the daemon looks for
    /// itself, for as long as that takes.
    pub fn compile(&mut self, source: Source) -> Result<Compiled, Failed> {
        if let Err(e) = helper::own_procfs() {
            log::warn!("no helper process: {e}; a user can hold up the compile of the policy");
            return FsResolver::system()
                .map_err(SourceError::Host)
                .and_then(|files| compile(&source, &files))
                .map_err(|e| match e {
                    SourceError::Host(_) => Failed::NoAnswer(e.to_string()),
                    SourceError::Policy(_) => Failed::Invalid(e.to_string()),
                });
        }
        let limit = if source.first { START_MAX } else { LATER_MAX };
        let answer = self.ask(&Ask::Compile(source), limit);
        let (result, again) = match answer {
            Ok(Answer::Compiled(c)) => {
                let missed = missed(&c.policy);
                (Ok(Ok(*c)), missed)
            }
            Ok(Answer::Invalid(why)) => (Ok(Err(Failed::Invalid(why))), false),
            Ok(Answer::Late(why)) => (Err(why), true),
            Ok(_) => (Err("not what was asked".into()), true),
            Err(e) => (Err(e.to_string()), true),
        };
        let no_answer = |why| Failed::NoAnswer(format!("looking up what it names: {why}"));
        self.asked(again);
        result.map_err(no_answer)?
    }

    /// Whether to ask again now for what had no answer: a call has returned
    /// since.
    pub fn again(&mut self) -> bool {
        let now = Instant::now();
        let Some(again) = self.again.as_mut().filter(|again| now >= again.look) else {
            return false;
        };
        again.look = now + LOOK_EVERY;
        let (before, due) = (again.waiting, now >= again.try_at);
        // One that is gone holds nothing up.
        let left = match self.helper.pid() {
            Some(_) => self.waiting(),
            None => 0,
        };
        due && (left == 0 || (left < before && left < MANY))
    }

    /// Before another policy than the last one is compiled: what is to be tried
    /// again of the last one, for [`Self::put_back`].
    pub fn take_again(&mut self) -> Option<Again> {
        self.again.take()
    }

    /// The other policy did not come into force, so the one before it is still
    /// to be tried again. The calls for the other one say nothing about that:
    /// the helper goes.
    pub fn put_back(&mut self, again: Option<Again>) {
        self.asked(false);
        self.again = again;
    }

    /// How many calls have not returned.
    fn waiting(&mut self) -> usize {
        match self.ask(&Ask::Waiting, LOOK_EVERY) {
            Ok(Answer::Waiting(n)) => n,
            _ => 0,
        }
    }

    /// Keeps the helper only if something had no answer.
    fn asked(&mut self, again: bool) {
        if !again {
            self.again = None;
            self.helper.end(NOBODY);
            return;
        }
        let every = self.again.as_ref().map_or(LOOK_EVERY, |a| a.every * 2);
        let every = every.min(TRY_EVERY_MAX);
        let waiting = match self.helper.pid() {
            Some(_) => self.waiting(),
            None => 0,
        };
        let now = Instant::now();
        self.again = Some(Again {
            waiting,
            look: now + LOOK_EVERY,
            try_at: now + every,
            every,
        });
    }

    fn ask(&mut self, ask: &Ask, limit: Duration) -> Result<Answer, NoAnswer> {
        let until = Instant::now() + limit;
        let had_one = self.helper.pid().is_some();
        match self.ask_once(ask, until) {
            // One that was kept may have ended meanwhile.
            Err(NoAnswer::Failed(_)) if had_one => self.ask_once(ask, until),
            answer => answer,
        }
    }

    fn ask_once(&mut self, ask: &Ask, until: Instant) -> Result<Answer, NoAnswer> {
        let ask = memfd(&serde_json::to_vec(ask).map_err(io::Error::from)?)?;
        let left = || until.saturating_duration_since(Instant::now());
        self.helper
            .ask(FILES, b"ask", &[ask.as_fd()], Wait::only(left()))?;
        while !(self.stop)()
            && !left().is_zero()
            && !self.helper.answered(FILES, left().min(helper::TICK))?
        {}
        let (_, mut fds) = self.helper.answer(FILES, Wait::only(Duration::ZERO))?;
        let answer = fds
            .pop()
            .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
        Ok(helper::read_json(answer)?)
    }
}
