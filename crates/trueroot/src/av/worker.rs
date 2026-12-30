//! The scan worker process (`trueroot scan-worker`) and the daemon's side of
//! starting one. The worker is handed descriptors, never paths: it compiles
//! the rule files it is sent, confines itself, and then answers one `Scan`
//! at a time until the socket closes.

use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use super::engine::{Engine, RuleMeta, ScanOutcome};
use super::proto::{self, FromWorker, MAX_FRAME, MAX_INDICES, READY_CHUNK, ToWorker, WireResult};
use super::sandbox;

/// The descriptor the worker finds its socket on.
pub const SOCK_FD: RawFd = 3;
/// Rule files per `Rules` frame: fewer than the worker's open-file limit.
pub const RULES_PER_FRAME: usize = 16;
/// Largest rule file a worker reads.
const MAX_RULE_BYTES: u64 = 64 << 20;
/// Most rules a worker may announce.
const MAX_RULES: u32 = 1_000_000;

/// A `Scan` with this id makes a test build open a path first, which the
/// sandbox must answer by killing the worker.
#[cfg(feature = "test-hooks")]
pub const TEST_OPEN_ID: u64 = u64::MAX;

/// Gives up what the unit's `OOMScoreAdjust=` does for the daemon, and what each
/// of its children inherits: a worker holds what strangers wrote, and a lost
/// one is replaced. Best effort.
///
/// For the child to do itself, before anything else, and not between fork and
/// exec: every user can make a lookup under `/proc/self` wait as long as they
/// like, and until the exec the daemon waits with the child.
pub fn share_oom_risk() {
    let _ = std::fs::write("/proc/self/oom_score_adj", "0");
}

/// Runs the worker on `sock_fd`. Exit 0 when the daemon closes the socket,
/// 1 after a `Fatal`.
pub fn run(sock_fd: RawFd, uid: u32, gid: u32) -> ExitCode {
    share_oom_risk();
    // SAFETY: F_GETFD only reads the descriptor table.
    if unsafe { libc::fcntl(sock_fd, libc::F_GETFD) } < 0 {
        eprintln!("trueroot: scan-worker is started by the daemon");
        return ExitCode::FAILURE;
    }
    // SAFETY: the daemon started this process with the socket on `sock_fd`
    // (checked open above) and nothing else here owns it.
    let sock = unsafe { OwnedFd::from_raw_fd(sock_fd) };
    match serve(sock.as_fd(), uid, gid) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            let _ = proto::send(sock.as_fd(), &FromWorker::Fatal { reason }.encode(), &[]);
            ExitCode::from(1)
        }
    }
}

/// The error is the `Fatal` reason. It never carries rule text: a compile
/// error is reported as such and no more.
fn serve(sock: BorrowedFd, uid: u32, gid: u32) -> Result<(), String> {
    let stage1 = sandbox::stage1(uid, gid).map_err(|e| format!("sandbox stage 1: {e}"))?;
    let mut buf = vec![0u8; MAX_FRAME];
    let mut sources = Vec::new();
    loop {
        let (n, fds) = proto::recv(sock, &mut buf).map_err(|e| format!("receive: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        match ToWorker::decode(&buf[..n]).map_err(|e| e.to_string())? {
            ToWorker::Rules { names } => {
                if names.len() != fds.len() {
                    return Err("rule names and rule files differ in number".into());
                }
                for (name, fd) in names.into_iter().zip(fds) {
                    let mut file = File::from(fd);
                    let mut text = String::new();
                    file.rewind()
                        .and_then(|()| file.take(MAX_RULE_BYTES).read_to_string(&mut text))
                        .map_err(|e| format!("rule file unreadable: {}", e.kind()))?;
                    sources.push((name, text));
                }
            }
            ToWorker::RulesDone => break,
            ToWorker::Scan { .. } | ToWorker::Crash => {
                return Err("scan before the rules".into());
            }
        }
    }
    let engine = Engine::compile(&sources).map_err(|_| "rules do not compile".to_owned())?;
    drop(sources);
    // The first scan with a timeout starts the engine's one timer thread;
    // that must happen before thread creation is forbidden.
    engine.scan(b"trueroot scan-worker warm-up", Duration::from_secs(1));
    sandbox::stage2().map_err(|e| format!("sandbox stage 2: {e}"))?;

    let total = engine.rules().len() as u32;
    let ready = |rules: &[RuleMeta]| FromWorker::Ready {
        landlock_abi: stage1.landlock_abi.unwrap_or(-1),
        seccomp: true,
        uid: stage1.uid,
        total,
        rules: rules.to_vec(),
    };
    let reply =
        |msg: FromWorker| proto::send(sock, &msg.encode(), &[]).map_err(|e| format!("send: {e}"));
    if engine.rules().is_empty() {
        reply(ready(&[]))?;
    }
    for chunk in engine.rules().chunks(READY_CHUNK) {
        reply(ready(chunk))?;
    }

    loop {
        let (n, mut fds) = proto::recv(sock, &mut buf).map_err(|e| format!("receive: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        match ToWorker::decode(&buf[..n]).map_err(|e| e.to_string())? {
            ToWorker::Scan {
                id,
                size,
                deadline_ms,
            } => {
                #[cfg(feature = "test-hooks")]
                if id == TEST_OPEN_ID {
                    // SAFETY: a NUL-terminated literal path.
                    unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY) };
                }
                let start = Instant::now();
                let deadline = Duration::from_millis(u64::from(deadline_ms.max(1)));
                let (result, rule_indices, bytes_scanned) = match (fds.pop(), fds.is_empty()) {
                    (Some(fd), true) => scan_fd(&engine, File::from(fd), size, deadline),
                    _ => (WireResult::IoError, Vec::new(), 0),
                };
                reply(FromWorker::Result {
                    id,
                    result,
                    rule_indices,
                    bytes_scanned,
                    duration_ms: u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX),
                })?;
            }
            ToWorker::Crash => std::process::abort(),
            ToWorker::Rules { .. } | ToWorker::RulesDone => {
                return Err("rules after ready".into());
            }
        }
    }
}

/// Reads exactly `size` bytes of `file` from its start and scans them. A
/// file that is not regular, is shorter than `size` or cannot be read is an
/// I/O error; one that is longer was not wholly read and is `TooLarge`.
/// Neither is clean.
fn scan_fd(
    engine: &Engine,
    file: File,
    size: u64,
    deadline: Duration,
) -> (WireResult, Vec<u32>, u64) {
    let fail = |r| (r, Vec::new(), 0);
    if !file.metadata().is_ok_and(|md| md.is_file()) {
        return fail(WireResult::IoError);
    }
    let Ok(len) = usize::try_from(size) else {
        return fail(WireResult::TooLarge);
    };
    let mut data = Vec::new();
    if data.try_reserve_exact(len).is_err() {
        return fail(WireResult::IoError);
    }
    data.resize(len, 0u8);
    let mut got = 0;
    while got < len {
        match file.read_at(&mut data[got..], got as u64) {
            Ok(0) => return fail(WireResult::IoError),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return fail(WireResult::IoError),
        }
    }
    match file.read_at(&mut [0u8], size) {
        Ok(0) => {}
        Ok(_) => return fail(WireResult::TooLarge),
        Err(_) => return fail(WireResult::IoError),
    }
    match engine.scan(&data, deadline) {
        ScanOutcome::Clean => (WireResult::Clean, Vec::new(), size),
        ScanOutcome::Match(mut hits) => {
            hits.truncate(MAX_INDICES);
            (WireResult::Match, hits, size)
        }
        ScanOutcome::Timeout => fail(WireResult::Timeout),
        ScanOutcome::Error(_) => fail(WireResult::IoError),
    }
}

// ---------------------------------------------------------------------------
// The daemon's side.

/// Starts `exe scan-worker`, see [`spawn_with_socket`].
pub fn spawn(exe: &Path, uid: u32, gid: u32) -> io::Result<(Child, OwnedFd)> {
    let mut cmd = Command::new(exe);
    cmd.arg("scan-worker")
        .arg("--uid")
        .arg(uid.to_string())
        .arg("--gid")
        .arg(gid.to_string());
    spawn_with_socket(cmd)
}

/// Starts `cmd` with one end of a new socketpair as its [`SOCK_FD`] and
/// returns the other end. The child gets an empty environment and no
/// descriptor of the caller's but stderr.
pub(crate) fn spawn_with_socket(mut cmd: Command) -> io::Result<(Child, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: `fds` is a valid array of two ints.
    let r = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just created and nothing else owns them.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let raw = theirs.as_raw_fd();
    cmd.env_clear().stdin(Stdio::null()).stdout(Stdio::null());
    // SAFETY: the closure runs between fork and exec and makes only
    // async-signal-safe calls (dup2, fcntl, close_range).
    unsafe {
        cmd.pre_exec(move || {
            let r = if raw == SOCK_FD {
                libc::fcntl(raw, libc::F_SETFD, 0)
            } else {
                libc::dup2(raw, SOCK_FD)
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            // Whatever else is open does not survive the exec. Best effort:
            // everything this program opens is close-on-exec already.
            libc::syscall(
                libc::SYS_close_range,
                SOCK_FD + 1,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    Ok((child, ours))
}

/// What a worker says about itself once it is confined.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub landlock_abi: Option<i32>,
    pub seccomp: bool,
    pub uid: u32,
    pub rules: Vec<RuleMeta>,
}

/// Sends `rules` (namespace and open file) and waits for the whole rule
/// table. A `Fatal`, a closed socket or a malformed frame is an error. Set
/// a receive timeout on `sock` first: this waits for the compile.
pub fn hello(sock: BorrowedFd, rules: &[(String, File)]) -> io::Result<Hello> {
    for chunk in rules.chunks(RULES_PER_FRAME) {
        let names = chunk.iter().map(|(n, _)| n.clone()).collect();
        let fds: Vec<BorrowedFd> = chunk.iter().map(|(_, f)| f.as_fd()).collect();
        proto::send(sock, &ToWorker::Rules { names }.encode(), &fds)?;
    }
    proto::send(sock, &ToWorker::RulesDone.encode(), &[])?;
    let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    let mut buf = vec![0u8; MAX_FRAME];
    let mut table = Vec::new();
    loop {
        let (n, _) = proto::recv(sock, &mut buf)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "worker exited before it was ready",
            ));
        }
        match proto::decode_from_worker(&buf[..n], 0).map_err(|e| bad(&e.to_string()))? {
            FromWorker::Ready {
                landlock_abi,
                seccomp,
                uid,
                total,
                rules,
            } => {
                if total > MAX_RULES || (rules.is_empty() && total != 0) {
                    return Err(bad("worker announced an impossible rule table"));
                }
                table.extend(rules);
                if table.len() >= total as usize {
                    table.truncate(total as usize);
                    return Ok(Hello {
                        landlock_abi: (landlock_abi >= 0).then_some(landlock_abi),
                        seccomp,
                        uid,
                        rules: table,
                    });
                }
            }
            FromWorker::Fatal { reason } => {
                return Err(io::Error::other(format!("worker: {reason}")));
            }
            FromWorker::Result { .. } => return Err(bad("result before ready")),
        }
    }
}
