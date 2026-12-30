//! A process of this program (`trueroot helper`) for the calls that can take
//! as long as an ordinary user likes, because they depend on a file system, a
//! directory or a process of theirs. A thread in such a call cannot be ended,
//! and with it the daemon could not even stop. A process can be left behind.
//!
//! The daemon sends one request at a time over a socket and waits for the
//! answer no longer than a limit. Without one the helper is killed. If it does
//! not end even then, nobody waits for it: it is left behind until its call
//! returns, and the next request gets a new one. How many are left behind has a
//! limit: for what belongs to one user ([`PER_OWNER`]), so that nobody can use
//! up the rest, and in all ([`IN_ALL`]). Past it such requests are refused at
//! once.
//!
//! The helper has no file open but its socket and what it was asked about, and
//! keeps only the capabilities its task needs. It ends when the socket closes,
//! or, if the daemon is gone while it is in a call, when that call returns. One
//! that was left behind does nothing more then: the kill is waiting for it there.
//! The daemon counts only its own: a daemon that starts knows nothing of those
//! that an earlier one left behind.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::av::worker::{SOCK_FD, spawn_with_socket};
use crate::av::{proto, sandbox};
use crate::procfs::{self, Procfs};
use crate::{catalogue, seed};

/// Most processes left behind for one owner ([`owner`]).
pub const PER_OWNER: usize = 4;
/// Most processes left behind in all.
pub const IN_ALL: usize = 32;
/// How long a killed process gets to end before it is left behind.
pub const END_WAIT: Duration = Duration::from_millis(500);
/// How long a helper may take to start, if whoever asks has that long.
const START_LIMIT: Duration = Duration::from_secs(10);
/// How often [`Wait::meanwhile`] is called.
const TICK: Duration = Duration::from_millis(500);

/// `linux/capability.h`.
const CAP_DAC_READ_SEARCH: libc::c_int = 2;

/// What a helper is for, which decides what it may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Task {
    /// The arguments of a running process, for seeding.
    Args,
    /// The files that the catalogue names, some of them in users' homes.
    Catalogue,
}

/// Sends a part of an answer.
pub type Reply<'a> = &'a dyn Fn(&[u8], &[BorrowedFd]) -> io::Result<()>;

impl Task {
    /// The capabilities it keeps of the daemon's.
    fn caps(self) -> &'static [libc::c_int] {
        match self {
            // It gets the open file.
            Task::Args => &[],
            // To look below homes that only their owner may enter.
            Task::Catalogue => &[CAP_DAC_READ_SEARCH],
        }
    }

    /// Whether this program's own code opens anything in `/proc` by path for it,
    /// and so needs one of its own. (Its allocator does so once at the start, and
    /// a link in a home can lead there.) It cannot give the daemon a file it
    /// opened then, or a mount id: its mounts are copies, and the daemon's mount
    /// table does not have them.
    fn goes_by_proc(self) -> bool {
        match self {
            Task::Args | Task::Catalogue => false,
        }
    }

    /// Answers one request.
    fn serve(self, msg: &[u8], fds: Vec<OwnedFd>, reply: Reply) -> io::Result<()> {
        match self {
            Task::Args => seed::serve_args(msg, fds, reply),
            Task::Catalogue => catalogue::gather::serve(msg, fds, reply),
        }
    }
}

/// For whom the processes left behind are counted: the user, but one number for
/// all that a user namespace can give to an ordinary user besides their own.
pub fn owner(uid: u32) -> u32 {
    const SUBORDINATE: u32 = 1 << 16;
    uid.min(SUBORDINATE)
}

/// For what no user has a part in: no [`owner`].
const NOBODY: u32 = (1 << 16) + 1;

/// Killed, but still in the call that did not return, and for whom.
static LEFT: Mutex<Vec<(Child, u32)>> = Mutex::new(Vec::new());

/// Those that are still there.
fn left() -> MutexGuard<'static, Vec<(Child, u32)>> {
    let mut left = LEFT.lock().unwrap_or_else(PoisonError::into_inner);
    left.retain_mut(|(child, _)| matches!(child.try_wait(), Ok(None)));
    left
}

/// How many are left behind now.
pub fn stuck() -> usize {
    left().len()
}

/// Whether this process ([`Helper::pid`]) is left behind and still there.
pub fn is_left(pid: u32) -> bool {
    left().iter().any(|(child, _)| child.id() == pid)
}

/// Whether nothing more is started for `owner`.
pub fn refused(owner: u32) -> bool {
    let left = left();
    left.len() >= IN_ALL || left.iter().filter(|(_, o)| *o == owner).count() >= PER_OWNER
}

/// Kills `child`, and leaves it behind if it does not end.
pub(crate) fn end(mut child: Child, owner: u32) {
    let _ = child.kill();
    let until = Instant::now() + END_WAIT;
    while matches!(child.try_wait(), Ok(None)) {
        if Instant::now() >= until {
            log::warn!(
                "process {} does not end: a file system or another process keeps it \
                 waiting; left behind",
                child.id()
            );
            left().push((child, owner));
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Why there is no answer.
#[derive(Debug)]
pub enum NoAnswer {
    /// It did not come in time.
    Late,
    /// Not asked: too many helpers are left behind.
    Refused,
    /// No helper could be started, or it failed.
    Failed(io::Error),
}

impl fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Late => f.write_str("no answer in time"),
            Self::Refused => f.write_str("not asked: too many such calls did not return"),
            Self::Failed(e) => write!(f, "the helper process: {e}"),
        }
    }
}

impl std::error::Error for NoAnswer {}

impl From<io::Error> for NoAnswer {
    fn from(e: io::Error) -> Self {
        Self::Failed(e)
    }
}

impl From<NoAnswer> for io::Error {
    fn from(e: NoAnswer) -> Self {
        io::Error::new(io::ErrorKind::TimedOut, e)
    }
}

/// How long an answer may take, and what is done every [`TICK`] until it is
/// there: whoever beats the heartbeat goes on beating.
#[derive(Clone, Copy)]
pub struct Wait<'a> {
    pub limit: Duration,
    pub meanwhile: &'a dyn Fn(),
}

impl Wait<'_> {
    pub fn only(limit: Duration) -> Self {
        Self {
            limit,
            meanwhile: &|| {},
        }
    }
}

static EXE: OnceLock<PathBuf> = OnceLock::new();

/// The procfs to start a helper through, and to open what it is given. By way of
/// the shared one a user could keep the daemon waiting.
pub fn own_procfs() -> io::Result<&'static Procfs> {
    let own = Procfs::own()?;
    if !own.is_own() && EXE.get().is_none() {
        return Err(io::Error::other("no procfs to start it through"));
    }
    Ok(own)
}

/// For tests, whose own binary has no `helper`: the `trueroot` to run.
pub fn set_exe(exe: &Path) {
    let _ = EXE.set(exe.to_owned());
}

/// A helper process, started with the first request and again after each one
/// that had no answer.
pub struct Helper {
    task: Task,
    process: Option<(Child, OwnedFd)>,
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.end(NOBODY);
    }
}

impl Helper {
    pub fn new(task: Task) -> Self {
        Self {
            task,
            process: None,
        }
    }

    /// The process that runs now, if any.
    pub fn pid(&self) -> Option<u32> {
        self.process.as_ref().map(|(child, _)| child.id())
    }

    /// Sends a request about something of `owner`'s ([`owner`]). `msg` must
    /// not be empty: the helper would take that for the end. `wait` is for the
    /// start of a helper, if there is none.
    pub fn ask(
        &mut self,
        owner: u32,
        msg: &[u8],
        fds: &[BorrowedFd],
        wait: Wait,
    ) -> Result<(), NoAnswer> {
        if msg.is_empty() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        if refused(owner) {
            return Err(NoAnswer::Refused);
        }
        self.ready(wait)?;
        self.exchange(owner, |sock| Ok(proto::send(sock, msg, fds)?))
    }

    /// The answer to what was asked last, or the next part of it.
    pub fn answer(&mut self, owner: u32, wait: Wait) -> Result<(Vec<u8>, Vec<OwnedFd>), NoAnswer> {
        self.exchange(owner, |sock| {
            let until = Instant::now() + wait.limit;
            loop {
                (wait.meanwhile)();
                let left = until.saturating_duration_since(Instant::now());
                if readable(sock, left.min(TICK))? {
                    break;
                }
                if left.is_zero() {
                    return Err(NoAnswer::Late);
                }
            }
            let mut buf = vec![0u8; proto::MAX_FRAME];
            let (n, fds) = proto::recv(sock, &mut buf)?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            buf.truncate(n);
            Ok((buf, fds))
        })
    }

    /// Starts a process if none runs, so that the next request need not wait
    /// for that.
    pub fn ready(&mut self, wait: Wait) -> Result<(), NoAnswer> {
        match self.process {
            Some(_) => Ok(()),
            None => self.start(wait),
        }
    }

    fn start(&mut self, wait: Wait) -> Result<(), NoAnswer> {
        let own = own_procfs()?;
        let mut cmd = EXE.get().map_or_else(|| own.command(), Command::new);
        let task = clap::ValueEnum::to_possible_value(&self.task);
        cmd.args(["helper", "--task"])
            .args(task.map(|t| t.get_name().to_owned()));
        self.process = Some(spawn_with_socket(cmd)?);
        let limit = wait.limit.min(START_LIMIT);
        match self.answer(NOBODY, Wait { limit, ..wait }) {
            Ok(_) => Ok(()),
            Err(NoAnswer::Late) => Err(io::Error::other("it did not start in time").into()),
            Err(e) => Err(e),
        }
    }

    /// A process that did not do as asked is not used again.
    fn exchange<T>(
        &mut self,
        owner: u32,
        f: impl FnOnce(BorrowedFd) -> Result<T, NoAnswer>,
    ) -> Result<T, NoAnswer> {
        let Some((_, sock)) = &self.process else {
            return Err(io::Error::from(io::ErrorKind::NotConnected).into());
        };
        let r = f(sock.as_fd());
        if r.is_err() {
            self.end(owner);
        }
        r
    }

    fn end(&mut self, owner: u32) {
        if let Some((child, _)) = self.process.take() {
            end(child, owner);
        }
    }
}

/// Whether there is something to read, or the other end is closed.
fn readable(sock: BorrowedFd, timeout: Duration) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd: sock.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `p` is one live pollfd.
    match unsafe { libc::poll(&mut p, 1, timeout.as_millis() as libc::c_int) } {
        -1 => match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => Ok(false),
            e => Err(e),
        },
        n => Ok(n > 0),
    }
}

/// Answers requests on [`SOCK_FD`] until the daemon closes it.
pub fn run(task: Task) -> ExitCode {
    // SAFETY: F_GETFD only reads the descriptor table.
    if unsafe { libc::fcntl(SOCK_FD, libc::F_GETFD) } < 0 {
        eprintln!("trueroot: helper is started by the daemon");
        return ExitCode::FAILURE;
    }
    // SAFETY: the daemon started this process with the socket on `SOCK_FD`
    // (checked open above) and nothing else here owns it.
    let sock = unsafe { OwnedFd::from_raw_fd(SOCK_FD) };
    match answer_all(task, sock.as_fd()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trueroot: helper: {e}");
            ExitCode::FAILURE
        }
    }
}

fn answer_all(task: Task, sock: BorrowedFd) -> io::Result<()> {
    // Started in the daemon's own procfs ([`Procfs::command`]).
    std::env::set_current_dir("/")?;
    if task.goes_by_proc() && !procfs::private()? {
        return Err(io::Error::other("no /proc of its own"));
    }
    sandbox::keep_only(task.caps())?;
    proto::send(sock, b"started", &[])?;
    let mut buf = vec![0u8; proto::MAX_FRAME];
    loop {
        let (n, fds) = proto::recv(sock, &mut buf)?;
        if n == 0 {
            return Ok(());
        }
        task.serve(&buf[..n], fds, &|msg, fds| proto::send(sock, msg, fds))?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The daemon waits for the exec of what it starts, without a limit.
    #[test]
    fn none_is_started_by_way_of_a_proc_that_others_can_hold() {
        if Procfs::own().unwrap().is_own() {
            println!("SKIPPED: root has a procfs of its own");
            return;
        }
        // Nor is anything opened there for one.
        assert!(own_procfs().is_err());
        let mut helper = Helper::new(Task::Args);
        let r = helper.start(Wait::only(Duration::from_secs(10)));
        let Err(NoAnswer::Failed(e)) = r else {
            panic!("{r:?}");
        };
        assert!(e.to_string().contains("no procfs"), "{e}");
    }

    /// Whoever keeps their own helpers waiting uses up nobody else's.
    #[test]
    fn a_fixed_number_is_left_behind() {
        let leave = |owner, n| {
            for _ in 0..n {
                let child = Command::new("sleep").arg("60").spawn().unwrap();
                left().push((child, owner));
            }
        };
        leave(1000, PER_OWNER - 1);
        assert!(!refused(1000));
        leave(1000, 1);
        assert!(refused(1000));
        let pid = LEFT.lock().unwrap()[0].0.id();
        assert!(is_left(pid) && !is_left(std::process::id()));
        assert!(!refused(1001) && !refused(0));
        assert_eq!(stuck(), PER_OWNER);
        leave(owner(100_000), PER_OWNER);
        assert!(refused(owner(165_535)) && !refused(owner(1001)));
        leave(0, IN_ALL - 2 * PER_OWNER);
        assert!(refused(1001));
        for (child, _) in LEFT.lock().unwrap().iter_mut() {
            child.kill().unwrap();
        }
        let until = Instant::now() + Duration::from_secs(20);
        while stuck() > 0 {
            assert!(Instant::now() < until, "{} still there", stuck());
        }
        assert!(!refused(1000) && !is_left(pid));
    }
}
