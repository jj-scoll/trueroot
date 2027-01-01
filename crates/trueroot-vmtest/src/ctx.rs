//! `Ctx`: what a scenario uses to drive the daemon and observe it.
//!
//! Scenarios run as root inside a Lima guest (`sudo trueroot-vmtest run`),
//! never on the host. Paths and argv below are the contract with the daemon;
//! the tasks named on each constant implement the daemon side. Until they land,
//! only `smoke` runs, and it uses none of the daemon helpers.
//!
//! Helpers whose signatures return no `Result` panic on harness errors (for
//! example the daemon binary is missing); the runner catches the panic and
//! reports `FAIL <name>: <panic message>`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use trueroot::ecs_chunks::{ChunkKey, parse_chunk_name};
use trueroot_events::{Event, Tag};

use crate::hold;

use crate::bench::classify::{Class, TABLE, at};

/// The agent binary; `cargo xtask vmtest` installs it here.
pub const TRUEROOT_BIN: &str = "/usr/local/bin/trueroot";

/// Daemon config file that [`Ctx::start_daemon`] writes. Task 6 defines
/// `Config` (unknown keys ignored); Task 16 uses the same path on NixOS.
pub const CONFIG_PATH: &str = "/etc/trueroot/config.toml";

/// argv after [`TRUEROOT_BIN`] that starts the daemon in the foreground.
/// Task 6 adds the `daemon` subcommand (clap skeleton) and its `--config` flag.
pub const DAEMON_ARGS: &[&str] = &["daemon", "--config", CONFIG_PATH];

/// Task 6 `Config::ecs_dir` default. `EcsSink` writes one JSON line per event
/// to size-capped chunks `events-YYYY-MM-DD.N.jsonl` (UTC day, `N` from 0)
/// here, starting a new chunk at `ecs_chunk_bytes` and at midnight; a legacy
/// `events-YYYY-MM-DD.jsonl` reads as chunk -1 of its day. The sweep deletes
/// whole chunks, oldest first.
pub const ECS_DIR: &str = "/var/log/trueroot/ecs";
const ECS_FILE_PREFIX: &str = "events-";
const ECS_FILE_SUFFIX: &str = ".jsonl";

/// Task 6 `Config::run_dir` default: the daemon's pid file, `lock` and
/// `status.json` live here.
pub const RUN_DIR: &str = "/run/trueroot";

/// Task 6 `StatusFile`: rewritten by the daemon every heartbeat (1 s).
pub const STATUS_PATH: &str = "/run/trueroot/status.json";

/// Task 6 `PinLayout::root`: pinned maps under `maps/`, pinned links under
/// `links/`.
pub const PIN_ROOT: &str = "/sys/fs/bpf/trueroot";

/// Catalogue file that [`Ctx::install_test_catalogue`] writes. Task 7 defines
/// the format (`CatalogueFile`); Tasks 7/9 make the daemon read it at start
/// and on SIGHUP.
pub const CATALOGUE_PATH: &str = "/etc/trueroot/catalogue.toml";

/// Kernel program-name prefix of every trueroot BPF program. The kernel keeps
/// 15 bytes of a program name (`BPF_OBJ_NAME_LEN` 16 with the NUL; aya
/// truncates to fit), so after `trueroot_` only 6 bytes stay distinct.
pub const PROG_PREFIX: &[u8] = b"trueroot_";

const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Polls `pred` every [`POLL_INTERVAL`] until it returns true and returns how
/// long that took. Errors with `timeout waiting for <what> after <timeout>`
/// when it is still false at the deadline (checked after a final call, so a
/// predicate that is slow to run still gets its last look).
pub fn wait_until(
    what: &str,
    timeout: Duration,
    mut pred: impl FnMut() -> bool,
) -> Result<Duration> {
    let start = Instant::now();
    loop {
        if pred() {
            return Ok(start.elapsed());
        }
        if start.elapsed() >= timeout {
            bail!("timeout waiting for {what} after {timeout:?}");
        }
        sleep(POLL_INTERVAL);
    }
}

/// How long work that is waited for by its progress may stand still.
pub const STALLED: Duration = Duration::from_secs(20);
/// How long it may take in all, however steadily it goes on.
const PROGRESS_CEILING: Duration = Duration::from_secs(300);
/// How often [`wait_progress`] counts.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

/// Judges work by whether it goes on, not by how long it takes: that depends
/// on how busy the host is.
struct Progress {
    goal: u64,
    /// See [`wait_progress`].
    stall: Duration,
    best: u64,
    /// When the last sample was taken, and how long there has been no
    /// progress, both by the samples alone.
    last: Duration,
    still: Duration,
}

impl Progress {
    fn new(goal: u64, stall: Duration) -> Self {
        Self {
            goal,
            stall,
            best: 0,
            last: Duration::ZERO,
            still: Duration::ZERO,
        }
    }

    /// Takes the `count` read at `at` (since the start). True once the goal
    /// is reached; an error when the work stands still or is at the ceiling.
    fn sample(&mut self, at: Duration, count: u64) -> Result<bool> {
        if count >= self.goal {
            return Ok(true);
        }
        // A guest that was not run for a while, or an observer that was not,
        // says nothing about the work: a gap counts as one second at most.
        self.still += at.saturating_sub(self.last).min(Duration::from_secs(1));
        self.last = at;
        if count > self.best {
            (self.best, self.still) = (count, Duration::ZERO);
        }
        let (best, goal) = (self.best, self.goal);
        ensure!(
            self.still < self.stall,
            "stopped at {best} of {goal}: no progress for {:?}, {:.1} s after the start",
            self.stall,
            at.as_secs_f64()
        );
        ensure!(
            at < PROGRESS_CEILING,
            "still going on at {best} of {goal} after {PROGRESS_CEILING:?} ({:.0}/s)",
            rate(best, at)
        );
        Ok(false)
    }
}

fn rate(count: u64, took: Duration) -> f64 {
    count as f64 / took.as_secs_f64()
}

/// Waits until `count` is at `goal`, for as long as it keeps growing: an
/// error when it has not grown for `stall`, and after five minutes in all.
/// Prints how long it took and the rate.
pub fn wait_progress(
    what: &str,
    goal: u64,
    stall: Duration,
    mut count: impl FnMut() -> u64,
) -> Result<()> {
    let start = Instant::now();
    let mut progress = Progress::new(goal, stall);
    loop {
        let now = count();
        let at = start.elapsed();
        if progress
            .sample(at, now)
            .with_context(|| format!("waiting for {what}"))?
        {
            println!("{what}: {now} in {at:.1?} ({:.0}/s)", rate(now, at));
            return Ok(());
        }
        sleep(PROGRESS_INTERVAL);
    }
}

/// The work of a scenario took longer than a setting of the daemon (a pause,
/// an interval) left for it. Such a run says nothing about the daemon.
#[derive(Debug)]
pub struct TooSlow {
    took: Duration,
    usable: Duration,
}

impl std::fmt::Display for TooSlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (took, usable) = (self.took, self.usable);
        write!(
            f,
            "the host was too slow: the work took {took:.1?} and had to be done in {usable:.1?}"
        )
    }
}

impl std::error::Error for TooSlow {}

/// [`TooSlow`] unless what began at `start` was done within `usable`.
pub fn in_time(start: Instant, usable: Duration) -> Result<()> {
    let took = start.elapsed();
    if took < usable {
        return Ok(());
    }
    Err(TooSlow { took, usable }.into())
}

/// How often [`with_window`] tries, each time with twice the window.
const WINDOWS: u32 = 3;

/// Runs `attempt` with `first` as the pause or interval of the daemon that its
/// work has to fit in, and again, from the start and with twice as long a
/// one, when the work did not ([`TooSlow`]). Any other end is the scenario's.
/// If the work never fits, that is an error too: nothing was tested.
pub fn with_window(first: Duration, attempt: impl Fn(Duration) -> Result<()>) -> Result<()> {
    let (mut n, mut window) = (1, first);
    loop {
        let end = attempt(window);
        match &end {
            Err(e) if e.is::<TooSlow>() => {
                println!("attempt {n} of {WINDOWS}, window {window:?}: {e:#}");
            }
            _ => return end,
        }
        if n == WINDOWS {
            return end.with_context(|| format!("nothing was tested in {WINDOWS} attempts"));
        }
        (n, window) = (n + 1, window * 2);
    }
}

pub struct Ctx {
    /// The leg name passed with `--distro`.
    pub distro: String,
    bin: PathBuf,
    daemon_args: Vec<OsString>,
    config_path: PathBuf,
    ecs_dir: PathBuf,
    catalogue_path: PathBuf,
    status_path: PathBuf,
    ready: Mutex<ReadyClock>,
}

/// Spawn times of the daemons this run started, and which have already
/// reported `daemon-ready`, so the line counts daemons that became ready.
#[derive(Default)]
struct ReadyClock {
    spawned: HashMap<u32, Instant>,
    reported: HashSet<u32>,
}

impl ReadyClock {
    fn spawn(&mut self, pid: u32, at: Instant) {
        self.spawned.insert(pid, at);
        self.reported.remove(&pid);
    }

    /// Milliseconds from `pid`'s spawn (else from `call_start`) to `now`, the
    /// first time it is asked for `pid`; `None` afterwards.
    fn ready_ms(&mut self, pid: u32, call_start: Instant, now: Instant) -> Option<u128> {
        if !self.reported.insert(pid) {
            return None;
        }
        let from = self.spawned.get(&pid).copied().unwrap_or(call_start);
        Some(now.saturating_duration_since(from).as_millis())
    }
}

/// A running daemon. Dropping the guard SIGKILLs and reaps it, so a failing
/// scenario never leaks a daemon into the next one.
pub struct DaemonGuard {
    pid: u32,
    child: Option<Child>,
}

impl DaemonGuard {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Sends SIGKILL and reaps the process. Idempotent; `pid()` stays valid.
    pub fn sigkill(&mut self) {
        if let Some(mut child) = self.child.take() {
            // kill() fails only if the child was already reaped; wait() reaps.
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Sends SIGTERM and waits up to `timeout` for the process to exit, then
    /// reaps it. On timeout the process is SIGKILLed and an error returned.
    pub fn sigterm_and_wait(&mut self, timeout: Duration) -> Result<std::process::ExitStatus> {
        self.sigterm()?;
        self.wait_exit(timeout).context("after SIGTERM")
    }

    /// Sends SIGTERM and returns at once. When that fails the process is
    /// SIGKILLed.
    pub fn sigterm(&mut self) -> Result<()> {
        ensure!(self.child.is_some(), "daemon {} already reaped", self.pid);
        let pid = i32::try_from(self.pid).context("pid out of range")?;
        // SAFETY: kill(2) with a pid we spawned and have not reaped yet, so
        // the pid cannot have been reused.
        if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
            let e = io::Error::last_os_error();
            self.sigkill();
            bail!("kill(SIGTERM, {pid}): {e}");
        }
        Ok(())
    }

    /// False once the process has ended, reaped or not.
    pub fn is_running(&mut self) -> Result<bool> {
        match &mut self.child {
            Some(child) => Ok(child.try_wait()?.is_none()),
            None => Ok(false),
        }
    }

    /// Waits up to `timeout` for the process to exit without a signal from
    /// here, then reaps it. On timeout it is SIGKILLed and an error returned.
    pub fn wait_exit(&mut self, timeout: Duration) -> Result<std::process::ExitStatus> {
        let Some(mut child) = self.child.take() else {
            bail!("daemon {} already reaped", self.pid);
        };
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                bail!("daemon {} did not exit within {timeout:?}", self.pid);
            }
            sleep(POLL_INTERVAL);
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.sigkill();
    }
}

impl Ctx {
    pub fn new(distro: &str) -> Self {
        Self {
            distro: distro.to_owned(),
            bin: TRUEROOT_BIN.into(),
            daemon_args: DAEMON_ARGS.iter().map(OsString::from).collect(),
            config_path: CONFIG_PATH.into(),
            ecs_dir: ECS_DIR.into(),
            catalogue_path: CATALOGUE_PATH.into(),
            status_path: STATUS_PATH.into(),
            ready: Mutex::default(),
        }
    }

    /// This context with `bin` as the daemon binary, e.g. an earlier build
    /// for an upgrade scenario. Paths and daemon arguments are the same.
    pub fn with_bin(&self, bin: &Path) -> Self {
        Self {
            distro: self.distro.clone(),
            bin: bin.into(),
            daemon_args: self.daemon_args.clone(),
            config_path: self.config_path.clone(),
            ecs_dir: self.ecs_dir.clone(),
            catalogue_path: self.catalogue_path.clone(),
            status_path: self.status_path.clone(),
            ready: Mutex::default(),
        }
    }

    /// Prints `daemon-ready <ms> ms` the first time it is called for `pid`:
    /// ms since the daemon's spawn, or since `call_start` if this run did not
    /// spawn it. Call on the success path of a status wait. Whether this was
    /// the first time.
    pub fn note_ready(&self, pid: u32, call_start: Instant) -> bool {
        let ms = self
            .ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ready_ms(pid, call_start, Instant::now());
        if let Some(ms) = ms {
            println!("daemon-ready {ms} ms");
        }
        ms.is_some()
    }

    /// Writes `cfg` to [`CONFIG_PATH`], removes earlier `events-*.jsonl` so
    /// [`Ctx::wait_event`] only sees this run's events, and spawns
    /// `trueroot daemon --config <CONFIG_PATH>` with inherited stdout/stderr.
    /// Returns once the process is spawned; it does not wait for readiness,
    /// so only a scenario that runs without placeholders may use it
    /// ([`hold`]). [`Ctx::start_daemon_ready`] waits.
    pub fn start_daemon(&self, cfg: &str) -> DaemonGuard {
        self.start_daemon_with(cfg, &[])
    }

    /// [`Ctx::start_daemon`] with `extra` appended to the daemon argv, e.g.
    /// `["--test-reject-program", "file_open"]`.
    pub fn start_daemon_with(&self, cfg: &str, extra: &[&str]) -> DaemonGuard {
        hold::bare(NO_WAIT);
        self.spawn_daemon(cfg, extra, Stdio::inherit())
    }

    /// [`Ctx::start_daemon_with`] with the daemon's stderr (its log) written
    /// to `log` instead of inherited, so a scenario can assert on log lines.
    pub fn start_daemon_logged(&self, cfg: &str, extra: &[&str], log: &Path) -> DaemonGuard {
        hold::bare(NO_WAIT);
        let f = fs::File::create(log).unwrap_or_else(|e| panic!("creating {}: {e}", log.display()));
        self.spawn_daemon(cfg, extra, Stdio::from(f))
    }

    /// [`Ctx::start_daemon_with`] and [`Ctx::wait_status`], with nothing in
    /// between.
    pub fn start_daemon_ready(
        &self,
        cfg: &str,
        extra: &[&str],
        timeout: Duration,
    ) -> Result<(DaemonGuard, serde_json::Value)> {
        let d = self.spawn_daemon(cfg, extra, Stdio::inherit());
        let status = self.wait_status(d.pid(), timeout)?;
        Ok((d, status))
    }

    /// [`Ctx::start_daemon_ready`] with the daemon's log in `log`.
    pub fn start_daemon_logged_ready(
        &self,
        cfg: &str,
        extra: &[&str],
        log: &Path,
        timeout: Duration,
    ) -> Result<(DaemonGuard, serde_json::Value)> {
        let f = fs::File::create(log).with_context(|| format!("creating {}", log.display()))?;
        let d = self.spawn_daemon(cfg, extra, Stdio::from(f));
        let status = self.wait_status(d.pid(), timeout)?;
        Ok((d, status))
    }

    fn spawn_daemon(&self, cfg: &str, extra: &[&str], stderr: Stdio) -> DaemonGuard {
        hold::bare_start(extra, &Path::new(PIN_ROOT).join("links"));
        self.write_config(cfg);
        let child = Command::new(&self.bin)
            .args(&self.daemon_args)
            .args(extra)
            .stdin(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap_or_else(|e| {
                panic!(
                    "spawning {} {:?}: {e}",
                    self.bin.display(),
                    self.daemon_args
                )
            });
        let pid = child.id();
        self.ready
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .spawn(pid, Instant::now());
        println!("daemon-start");
        DaemonGuard {
            pid,
            child: Some(child),
        }
    }

    /// What [`Ctx::start_daemon`] does before the spawn, for a daemon that
    /// something else starts.
    pub fn prepare_daemon(&self, cfg: &str) {
        hold::bare("leaves the start of the daemon to something else");
        self.write_config(cfg);
    }

    fn write_config(&self, cfg: &str) {
        write_file(&self.config_path, &without_fim(cfg))
            .unwrap_or_else(|e| panic!("writing {}: {e}", self.config_path.display()));
        let old = ecs_files(&self.ecs_dir)
            .unwrap_or_else(|e| panic!("listing {}: {e}", self.ecs_dir.display()));
        for f in old {
            fs::remove_file(&f).unwrap_or_else(|e| panic!("removing {}: {e}", f.display()));
        }
    }

    /// Tails the ECS JSON-lines in [`ECS_DIR`] (every `events-*.jsonl`, in
    /// chunk order, so rotation is followed) from the beginning, and returns
    /// the first event for which `pred` is true. Errors with `timeout waiting
    /// for event` after `timeout`, with the daemon's loss counters at the
    /// start and the end of the wait. Malformed lines (a write cut short by
    /// a full disk) are skipped and logged to stderr.
    pub fn wait_event(&self, pred: impl Fn(&Event) -> bool, timeout: Duration) -> Result<Event> {
        let mut tail = EcsTail::new(&self.ecs_dir);
        let deadline = Instant::now() + timeout;
        let start = self.status_json().ok();
        loop {
            if let Some(ev) = tail.poll()?.into_iter().find(|e| pred(e)) {
                return Ok(ev);
            }
            if Instant::now() >= deadline {
                bail!(
                    "timeout waiting for event after {timeout:?} ({} events read from {}, {} malformed lines skipped); {}",
                    tail.seen,
                    self.ecs_dir.display(),
                    tail.malformed,
                    losses_text(start.as_ref(), self.status_json().ok().as_ref())
                );
            }
            sleep(POLL_INTERVAL);
        }
    }

    /// Every event currently in the ECS JSON-lines for which `pred` is true,
    /// in file order. Malformed lines are skipped; an unreadable directory
    /// or file panics.
    pub fn events_matching(&self, pred: impl Fn(&Event) -> bool) -> Vec<Event> {
        let mut events = EcsTail::new(&self.ecs_dir)
            .poll()
            .unwrap_or_else(|e| panic!("{e:#}"));
        events.retain(|e| pred(e));
        events
    }

    /// A reader that gives the events that came since its last call, the first
    /// time those since this one. What it takes does not depend on how much the
    /// log had before.
    pub fn new_events(&self) -> Result<impl FnMut() -> Result<Vec<Event>> + use<>> {
        let mut tail = EcsTail::new(&self.ecs_dir);
        tail.poll()?;
        Ok(move || tail.poll())
    }

    /// [`Ctx::events_matching`] once there are `n`, or fewer when no more have
    /// come for `stall` ([`wait_progress`]): the caller says what is missing.
    pub fn wait_events(
        &self,
        what: &str,
        n: usize,
        stall: Duration,
        pred: impl Fn(&Event) -> bool,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        let waited = wait_progress(what, n as u64, stall, || {
            events = self.events_matching(&pred);
            events.len() as u64
        });
        if let Err(e) = waited {
            println!("{e:#}");
        }
        events
    }

    /// Runs `trueroot <args>` to completion and captures its output.
    pub fn trueroot_cli(&self, args: &[&str]) -> Output {
        bare_command(args);
        Command::new(&self.bin)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("running {} {args:?}: {e}", self.bin.display()))
    }

    /// As [`Ctx::trueroot_cli`], but gives the command `limit` to end.
    /// `None` when it did not; it has then been killed.
    pub fn trueroot_cli_within(&self, args: &[&str], limit: Duration) -> Option<Output> {
        bare_command(args);
        let child = Command::new(&self.bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("running {} {args:?}: {e}", self.bin.display()));
        let pid = child.id();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        if let Ok(out) = rx.recv_timeout(limit) {
            return Some(out.unwrap_or_else(|e| panic!("waiting for {args:?}: {e}")));
        }
        // SAFETY: plain kill of the child just spawned, which the thread
        // above has not reaped (it is still waiting).
        unsafe { libc::kill(pid.cast_signed(), libc::SIGKILL) };
        let _ = rx.recv_timeout(Duration::from_secs(5));
        None
    }

    /// Waits for an exec event whose executable's file name is `name` and
    /// whose lineage carries `tag` (`trueroot-vmtest expect-tag`). On
    /// timeout the error lists every exec of `name` seen, with its tags.
    pub fn expect_tag(&self, name: &str, tag: Tag, timeout: Duration) -> Result<Event> {
        let exec_of = |e: &Event| {
            e.event.action == "exec"
                && e.process.as_ref().is_some_and(|p| {
                    Path::new(&p.executable).file_name() == Some(std::ffi::OsStr::new(name))
                })
        };
        let tags = |e: &Event| e.lineage.as_ref().and_then(|l| l.tags.clone());
        self.wait_event(
            |e| exec_of(e) && tags(e).is_some_and(|t| t.contains(&tag)),
            timeout,
        )
        .with_context(|| {
            let seen: Vec<String> = self
                .events_matching(exec_of)
                .iter()
                .map(|e| {
                    let pid = e.process.as_ref().map_or(0, |p| p.pid);
                    let t = serde_json::to_string(&tags(e).unwrap_or_default())
                        .unwrap_or_default()
                        .replace('"', "");
                    format!("pid {pid} tags {t}")
                })
                .collect();
            let tag = serde_json::to_string(&tag)
                .unwrap_or_default()
                .replace('"', "");
            format!("no exec of {name} tagged {tag}; execs of {name} seen: {seen:?}")
        })
    }

    /// Writes `toml` to [`CATALOGUE_PATH`]. Call before
    /// [`Ctx::start_daemon`]; a running daemon picks it up on SIGHUP.
    pub fn install_test_catalogue(&self, toml: &str) {
        write_file(&self.catalogue_path, toml)
            .unwrap_or_else(|e| panic!("writing {}: {e}", self.catalogue_path.display()));
    }

    /// The daemon's [`STATUS_PATH`], parsed as JSON.
    pub fn status_json(&self) -> Result<serde_json::Value> {
        let raw = fs::read_to_string(&self.status_path)
            .with_context(|| format!("reading {}", self.status_path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("parsing {}", self.status_path.display()))
    }

    /// Polls [`STATUS_PATH`] until it was written by `pid` with a non-zero
    /// `heartbeat_ns` (the daemon finished loading and beat once), and
    /// returns it. A missing or half-written file is retried.
    pub fn wait_status(&self, pid: u32, timeout: Duration) -> Result<serde_json::Value> {
        let call_start = Instant::now();
        let deadline = call_start + timeout;
        loop {
            let last = match self.status_json() {
                Ok(v) if v["pid"] == pid && v["heartbeat_ns"].as_u64().is_some_and(|n| n > 0) => {
                    if self.note_ready(pid, call_start) {
                        println!("{}", hooks_line(&v));
                    }
                    return Ok(v);
                }
                Ok(v) => v.to_string(),
                Err(e) => format!("{e:#}"),
            };
            if Instant::now() >= deadline {
                bail!("daemon {pid} not ready within {timeout:?}; last status: {last}");
            }
            sleep(POLL_INTERVAL);
        }
    }

    /// Number of loaded BPF programs whose kernel name starts with
    /// [`PROG_PREFIX`], via `aya::programs::loaded_programs()`. Programs
    /// that vanish while being listed are skipped; any other error panics,
    /// so a permissions problem never reads as "0 programs loaded".
    pub fn trueroot_prog_count(&self) -> usize {
        hold::bare("counts the loaded programs");
        let names = aya::programs::loaded_programs().filter_map(|r| match r {
            Ok(info) => Some(info.name().to_vec()),
            Err(aya::programs::ProgramError::SyscallError(e))
                if e.io_error.kind() == io::ErrorKind::NotFound =>
            {
                None
            }
            Err(e) => panic!("listing loaded BPF programs: {e}"),
        });
        count_trueroot(names)
    }
}

/// What the daemon runs with, on one line, to compare two runs by: the tier,
/// how many hooks are attached and a hash of their names in order, those that
/// failed, and how many reasons the tier has.
fn hooks_line(status: &serde_json::Value) -> String {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let attached = status["hooks_attached"].to_string();
    let mut hash = DefaultHasher::new();
    attached.hash(&mut hash);
    let count = |key: &str| status[key].as_array().map_or(0, Vec::len);
    format!(
        "daemon-hooks tier {}, {} attached ({:016x}), failed {}, {} reasons",
        status["tier"],
        count("hooks_attached"),
        hash.finish(),
        status["hooks_failed"],
        count("reasons"),
    )
}

const NO_WAIT: &str = "starts a daemon without waiting for it";

/// The watchdog removes the pins of a dead daemon ([`hold::bare`]).
fn bare_command(args: &[&str]) {
    if args.first() == Some(&"watchdog") {
        hold::bare("runs the watchdog");
    }
}

/// The `status.json` counters of work the daemon did not do ([`TABLE`]'s
/// `Loss` entries), by path. Not each one is a lost event: some count a walk
/// that stopped early, or a loss in another output such as the store.
fn loss_counters(status: &serde_json::Value) -> BTreeMap<String, u64> {
    TABLE
        .iter()
        .filter(|(_, class)| *class == Class::Loss)
        .filter_map(|(path, _)| Some(((*path).to_owned(), at(status, path)?.as_u64()?)))
        .collect()
}

/// What the daemon lost, for a wait that timed out: each counter above 0 at
/// the end, with its value at the start. One that did not move is listed
/// too, since a record can be lost before the wait for it begins. `?` is a
/// start value that was not read from the same daemon.
///
/// Both sides are the last status file written, not the instant the wait
/// began or ended: the daemon writes it about once a second, and one that
/// died or hung leaves its last file behind.
pub(crate) fn losses_text(
    start: Option<&serde_json::Value>,
    end: Option<&serde_json::Value>,
) -> String {
    let Some(end) = end else {
        return "daemon losses unknown: no readable status.json".into();
    };
    let start = start.filter(|s| s["pid"] == end["pid"]).map(loss_counters);
    let lost: Vec<String> = loss_counters(end)
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(name, n)| {
            let from = start.as_ref().map_or("?".into(), |s| {
                s.get(&name).copied().unwrap_or(0).to_string()
            });
            format!("{name} {from} -> {n}")
        })
        .collect();
    format!(
        "daemon {} losses, start -> end of the wait: {}",
        end["pid"],
        if lost.is_empty() {
            "none".into()
        } else {
            lost.join(", ")
        }
    )
}

/// Counts names starting with [`PROG_PREFIX`].
pub(crate) fn count_trueroot<B: AsRef<[u8]>>(names: impl IntoIterator<Item = B>) -> usize {
    names
        .into_iter()
        .filter(|n| n.as_ref().starts_with(PROG_PREFIX))
        .count()
}

/// `cfg` with `fim_enabled = false` in front unless it names the key: a
/// scenario that is not about file integrity (W3) runs without it,
/// whatever the daemon's default becomes. In front, so the key is never
/// read as part of a table.
pub fn without_fim(cfg: &str) -> String {
    if cfg.contains("fim_enabled") {
        cfg.to_owned()
    } else {
        format!("fim_enabled = false\n{cfg}")
    }
}

/// Writes `contents` to `path`, creating parent directories.
pub(crate) fn write_file(path: &Path, contents: &str) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, contents)
}

/// The `events-*.jsonl` files in `dir`, in chunk order: by [`ChunkKey`] (day,
/// then index numerically, the legacy per-day file first), then by name.
/// Names that are not chunks sort before every chunk.
fn ecs_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let is_ecs = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(ECS_FILE_PREFIX) && n.ends_with(ECS_FILE_SUFFIX));
        if is_ecs {
            files.push(path);
        }
    }
    files.sort_by_cached_key(|p| {
        let key: Option<ChunkKey> = p
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(parse_chunk_name);
        (key, p.clone())
    });
    Ok(files)
}

/// Incremental reader over the ECS directory: each `poll` returns only the
/// complete lines appended since the previous one. A trailing line without
/// its newline is held back until the rest arrives.
#[derive(Default)]
struct EcsTail {
    dir: PathBuf,
    cursors: BTreeMap<PathBuf, Cursor>,
    seen: usize,
    /// Lines skipped because they do not parse as an event.
    malformed: usize,
}

#[derive(Default)]
struct Cursor {
    offset: u64,
    partial: Vec<u8>,
}

impl EcsTail {
    fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            ..Self::default()
        }
    }

    fn poll(&mut self) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        let files =
            ecs_files(&self.dir).with_context(|| format!("listing {}", self.dir.display()))?;
        for path in files {
            let mut f = match fs::File::open(&path) {
                Ok(f) => f,
                // Removed between listing and opening.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
            };
            let cur = self.cursors.entry(path.clone()).or_default();
            let len = f.metadata()?.len();
            if len < cur.offset {
                // Truncated or replaced: start over.
                *cur = Cursor::default();
            }
            f.seek(SeekFrom::Start(cur.offset))?;
            let mut buf = Vec::new();
            f.read_to_end(&mut buf)
                .with_context(|| format!("reading {}", path.display()))?;
            cur.offset += buf.len() as u64;
            cur.partial.extend_from_slice(&buf);
            // Complete lines are cut off the front once, after the walk:
            // draining each line from the front moved the rest of the
            // buffer every time, and a first poll over the tens of MB a
            // net flood leaves took minutes.
            let done = cur
                .partial
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |nl| nl + 1);
            let complete: Vec<u8> = cur.partial.drain(..done).collect();
            for line in complete.split(|&b| b == b'\n') {
                let line = line.trim_ascii();
                if line.is_empty() {
                    continue;
                }
                // A write cut short (ENOSPC) leaves a fragment; skip it.
                match serde_json::from_slice::<Event>(line) {
                    Ok(ev) => events.push(ev),
                    Err(e) => {
                        self.malformed += 1;
                        eprintln!(
                            "{}: skipping malformed ECS line ({e}): {:?}",
                            path.display(),
                            String::from_utf8_lossy(line)
                        );
                    }
                }
            }
        }
        self.seen += events.len();
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A fresh, empty directory under the system temp dir.
    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "trueroot-vmtest-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ready_ms_is_from_spawn_and_once_per_pid() {
        let t = Instant::now();
        let mut c = ReadyClock::default();
        c.spawn(7, t);
        let later = t + Duration::from_millis(900);
        // Measured from the spawn, not from the (later) call start.
        assert_eq!(
            c.ready_ms(7, t + Duration::from_millis(400), later),
            Some(900)
        );
        assert_eq!(c.ready_ms(7, t, later), None);
        // Unknown pid: from the call start.
        assert_eq!(
            c.ready_ms(8, t + Duration::from_millis(100), later),
            Some(800)
        );
        // A respawn that reuses the pid reports again.
        c.spawn(7, later);
        assert_eq!(
            c.ready_ms(7, later, later + Duration::from_millis(5)),
            Some(5)
        );
    }

    /// A Ctx whose files live under `root`, running `bin daemon_args...`.
    fn ctx(root: &Path, bin: &str, daemon_args: &[&str]) -> Ctx {
        Ctx {
            distro: "test".into(),
            bin: bin.into(),
            daemon_args: daemon_args.iter().map(OsString::from).collect(),
            config_path: root.join("etc/config.toml"),
            ecs_dir: root.join("ecs"),
            catalogue_path: root.join("etc/catalogue.toml"),
            status_path: root.join("run/status.json"),
            ready: Mutex::default(),
        }
    }

    /// One compact JSON line: the golden exec event with `pid` replaced.
    fn line(pid: u32) -> String {
        let golden = include_str!("../../trueroot-events/tests/golden/process_exec.json");
        let mut ev: Event = serde_json::from_str(golden).unwrap();
        ev.process.as_mut().unwrap().pid = pid;
        let mut s = serde_json::to_string(&ev).unwrap();
        s.push('\n');
        s
    }

    fn pid_of(ev: &Event) -> u32 {
        ev.process.as_ref().map_or(0, |p| p.pid)
    }

    fn append(path: &Path, s: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(s.as_bytes()).unwrap();
    }

    #[test]
    fn tail_returns_only_new_complete_lines() {
        let root = temp_dir("tail");
        let f = root.join("events-a.jsonl");
        let mut tail = EcsTail::new(&root);
        assert!(tail.poll().unwrap().is_empty(), "no files yet");

        append(&f, &line(1));
        let l2 = line(2);
        let (head, rest) = l2.split_at(l2.len() / 2);
        append(&f, head);
        let got: Vec<_> = tail.poll().unwrap().iter().map(pid_of).collect();
        assert_eq!(got, [1], "half-written line is held back");

        append(&f, rest);
        append(&f, &line(3));
        let got: Vec<_> = tail.poll().unwrap().iter().map(pid_of).collect();
        assert_eq!(got, [2, 3]);
        assert!(tail.poll().unwrap().is_empty());
    }

    #[test]
    fn tail_follows_rotation_and_ignores_other_files() {
        let root = temp_dir("rotate");
        append(&root.join("events-2000-01-01.jsonl"), &line(1));
        append(&root.join("notes.txt"), "not json\n");
        append(&root.join("events-2000-01-01.jsonl.gz"), "not json\n");
        let mut tail = EcsTail::new(&root);
        let got: Vec<_> = tail.poll().unwrap().iter().map(pid_of).collect();
        assert_eq!(got, [1]);

        append(&root.join("events-2000-01-02.jsonl"), &line(2));
        append(&root.join("events-2000-01-01.jsonl"), &line(3));
        let mut got: Vec<_> = tail.poll().unwrap().iter().map(pid_of).collect();
        got.sort();
        assert_eq!(got, [2, 3]);
    }

    #[test]
    fn tail_restarts_a_truncated_file() {
        let root = temp_dir("trunc");
        let f = root.join("events-a.jsonl");
        append(&f, &line(1));
        append(&f, &line(2));
        let mut tail = EcsTail::new(&root);
        assert_eq!(tail.poll().unwrap().len(), 2);
        fs::write(&f, line(9)).unwrap();
        let got: Vec<_> = tail.poll().unwrap().iter().map(pid_of).collect();
        assert_eq!(got, [9]);
    }

    #[test]
    fn tail_skips_malformed_lines_and_counts_them() {
        // A write cut short by ENOSPC leaves a partial line; the sink starts
        // the next line with `\n`, so the fragment is a line of its own.
        let root = temp_dir("bad");
        let f = root.join("events-a.jsonl");
        append(&f, &line(1));
        append(&f, "{\"not\":\"an event\"}\n");
        append(&f, "{\"@timestamp\":\"20\n");
        append(&f, &line(2));
        let mut tail = EcsTail::new(&root);
        let got: Vec<_> = tail.poll().unwrap().iter().map(pid_of).collect();
        assert_eq!(got, [1, 2]);
        assert_eq!(tail.malformed, 2);
        assert_eq!(tail.seen, 2);
    }

    #[test]
    fn ecs_files_orders_chunks_by_day_then_index() {
        let root = temp_dir("order");
        for name in [
            "events-2000-01-02.0.jsonl",
            "events-2000-01-01.10.jsonl",
            "events-2000-01-01.9.jsonl",
            "events-2000-01-01.jsonl",
            "events-2000-01-01.0.jsonl",
        ] {
            append(&root.join(name), "");
        }
        let got: Vec<_> = ecs_files(&root)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            got,
            [
                "events-2000-01-01.jsonl",
                "events-2000-01-01.0.jsonl",
                "events-2000-01-01.9.jsonl",
                "events-2000-01-01.10.jsonl",
                "events-2000-01-02.0.jsonl",
            ]
        );
    }

    #[test]
    fn wait_event_sees_a_line_written_later() {
        let root = temp_dir("wait");
        let c = ctx(&root, "true", &[]);
        let f = c.ecs_dir.join("events-a.jsonl");
        append(&f, &line(1));
        let writer = std::thread::spawn(move || {
            sleep(Duration::from_millis(200));
            append(&f, &line(7));
        });
        let ev = c
            .wait_event(|e| pid_of(e) == 7, Duration::from_secs(5))
            .unwrap();
        assert_eq!(pid_of(&ev), 7);
        writer.join().unwrap();
    }

    #[test]
    fn wait_until_returns_when_pred_turns_true() {
        let mut calls = 0;
        let took = wait_until("third call", Duration::from_secs(5), || {
            calls += 1;
            calls == 3
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn wait_until_times_out_naming_what() {
        let start = Instant::now();
        let err = wait_until("pins gone", Duration::from_millis(100), || false).unwrap_err();
        assert!(start.elapsed() >= Duration::from_millis(100));
        let msg = err.to_string();
        assert!(msg.contains("timeout waiting for pins gone"), "{msg}");
        assert!(msg.contains("100ms"), "{msg}");
    }

    /// Feeds `count` of the time to a [`Progress`] for 300,000, every
    /// `every`; when and how it ended.
    fn judge(every: Duration, count: impl Fn(Duration) -> u64) -> (Duration, Result<(), String>) {
        let mut p = Progress::new(300_000, STALLED);
        let mut at = Duration::ZERO;
        loop {
            match p.sample(at, count(at)) {
                Ok(true) => return (at, Ok(())),
                Err(e) => return (at, Err(e.to_string())),
                Ok(false) => at += every,
            }
        }
    }

    const TICK: Duration = Duration::from_millis(200);

    #[test]
    fn progress_on_a_slow_host_is_waited_for() {
        // 2,000 a second: 150 s for what a quiet host does in 12 s.
        let (at, end) = judge(TICK, |at| at.as_secs() * 2_000);
        assert_eq!(end, Ok(()));
        assert_eq!(at, Duration::from_secs(150));
    }

    #[test]
    fn work_that_stops_or_never_starts_is_an_error() {
        // As fast as on a quiet host, until it hangs.
        let (at, end) = judge(TICK, |at| (at.as_secs() * 25_000).min(100_000));
        assert_eq!(at, Duration::from_secs(4) + STALLED);
        assert_eq!(
            end.unwrap_err(),
            "stopped at 100000 of 300000: no progress for 20s, 24.0 s after the start"
        );
        let (at, end) = judge(TICK, |_| 0);
        assert_eq!(at, STALLED);
        assert!(end.unwrap_err().starts_with("stopped at 0 of 300000"));
    }

    #[test]
    fn steady_work_ends_at_the_ceiling() {
        let (at, end) = judge(TICK, |at| at.as_secs());
        assert_eq!(at, PROGRESS_CEILING);
        assert_eq!(
            end.unwrap_err(),
            "still going on at 300 of 300000 after 300s (1/s)"
        );
        // The goal reached by then counts, however late the last look.
        let late = PROGRESS_CEILING + STALLED;
        assert!(Progress::new(9, STALLED).sample(late, 9).unwrap());
    }

    /// While the guest does not run, neither does the work.
    #[test]
    fn a_pause_of_the_whole_guest_is_no_stall() {
        let mut p = Progress::new(300_000, STALLED);
        assert!(!p.sample(TICK, 5_000).unwrap());
        assert!(!p.sample(TICK + 3 * STALLED, 5_000).unwrap());
        assert!(p.sample(TICK * 2 + 3 * STALLED, 300_000).unwrap());
    }

    fn too_slow() -> Result<()> {
        in_time(Instant::now(), Duration::ZERO)
    }

    /// The windows `attempt` was given, and how it ended.
    fn windows(attempt: impl Fn(usize) -> Result<()>) -> (Vec<u64>, Result<(), String>) {
        let given = std::cell::RefCell::new(Vec::new());
        let end = with_window(Duration::from_secs(10), |window| {
            given.borrow_mut().push(window.as_secs());
            attempt(given.borrow().len())
        });
        (given.into_inner(), end.map_err(|e| format!("{e:#}")))
    }

    #[test]
    fn work_that_fits_its_window_is_done_once() {
        in_time(Instant::now(), Duration::from_secs(60)).unwrap();
        assert_eq!(windows(|_| Ok(())), (vec![10], Ok(())));
    }

    #[test]
    fn a_missed_window_is_tried_again_with_a_longer_one() {
        let slow_once = |n| if n == 1 { too_slow() } else { Ok(()) };
        assert_eq!(windows(slow_once), (vec![10, 20], Ok(())));
        // Also when the caller said what it was doing.
        let named = |n| slow_once(n).context("filling the queue");
        assert_eq!(windows(named), (vec![10, 20], Ok(())));
    }

    #[test]
    fn a_window_that_is_always_missed_is_an_error_about_the_host() {
        let (given, end) = windows(|_| too_slow());
        assert_eq!(given, [10, 20, 40]);
        let e = end.unwrap_err();
        assert!(
            e.starts_with("nothing was tested in 3 attempts: the host was too slow: "),
            "{e}"
        );
    }

    /// What the scenario finds wrong is never tried again, whatever came
    /// before it.
    #[test]
    fn a_finding_ends_the_attempts() {
        let (given, end) = windows(|_| bail!("an alert was lost"));
        assert_eq!((given, end), (vec![10], Err("an alert was lost".into())));
        let (given, end) = windows(|n| {
            if n == 1 {
                too_slow()
            } else {
                bail!("an alert was lost")
            }
        });
        assert_eq!(
            (given, end),
            (vec![10, 20], Err("an alert was lost".into()))
        );
    }

    #[test]
    fn wait_event_times_out() {
        let root = temp_dir("timeout");
        let c = ctx(&root, "true", &[]);
        append(&c.ecs_dir.join("events-a.jsonl"), &line(1));
        let start = Instant::now();
        let err = c
            .wait_event(|e| pid_of(e) == 2, Duration::from_millis(300))
            .unwrap_err();
        assert!(start.elapsed() >= Duration::from_millis(300));
        assert!(
            err.to_string().contains("timeout waiting for event"),
            "{err:#}"
        );
    }

    fn status_of(pid: u32, exec: u64, queue: u64) -> serde_json::Value {
        serde_json::json!({
            "pid": pid,
            "drops": { "exec": exec, "exit": 0 },
            "pipeline": {
                "started": true,
                "queue_drops": queue,
                "sink_failures": 0,
                "decode_drops": { "truncated": 0 },
                "ecs": { "bytes": 4096, "chunks_deleted": 2, "dropped_rate": 0, "write_errors": 0 },
            },
        })
    }

    #[test]
    fn wait_event_timeout_reports_the_daemon_losses() {
        let root = temp_dir("losses");
        let c = ctx(&root, "true", &[]);
        append(&c.ecs_dir.join("events-a.jsonl"), &line(1));
        write_file(&c.status_path, &status_of(7, 0, 25).to_string()).unwrap();
        // The daemon's next status is written by the wait's own look at the
        // event: after it read the start and before it reads the end, however
        // slow the host is.
        let write_and_look = |e: &Event| {
            write_file(&c.status_path, &status_of(7, 3, 25).to_string()).unwrap();
            pid_of(e) == 2
        };
        let err = c
            .wait_event(write_and_look, Duration::from_millis(100))
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("1 events read"), "{msg}");
        // One that rose during the wait, one that was lost before it.
        assert!(msg.contains("drops.exec 0 -> 3"), "{msg}");
        assert!(msg.contains("pipeline.queue_drops 25 -> 25"), "{msg}");
    }

    #[test]
    fn losses_text_names_only_counters_that_lost_something() {
        let (a, b) = (status_of(7, 0, 0), status_of(7, 0, 9));
        assert_eq!(
            losses_text(Some(&a), Some(&b)),
            "daemon 7 losses, start -> end of the wait: pipeline.queue_drops 0 -> 9"
        );
        assert_eq!(
            losses_text(Some(&a), Some(&a)),
            "daemon 7 losses, start -> end of the wait: none"
        );
    }

    #[test]
    fn losses_text_names_every_loss_counter_of_the_table() {
        let losses = TABLE.iter().filter(|(_, class)| *class == Class::Loss);
        let missing: Vec<&str> = losses
            .map(|(path, _)| *path)
            .filter(|path| {
                // A status in which only this counter is above 0.
                let v = path
                    .rsplit('.')
                    .fold(serde_json::json!(5), |v, key| serde_json::json!({ key: v }));
                !losses_text(None, Some(&v)).ends_with(&format!(": {path} ? -> 5"))
            })
            .collect();
        assert!(missing.is_empty(), "not shown: {missing:#?}");
    }

    #[test]
    fn losses_text_does_not_compare_two_daemons() {
        // The wait began on an earlier daemon's status file, or on none.
        let end = status_of(8, 0, 9);
        let want = "daemon 8 losses, start -> end of the wait: pipeline.queue_drops ? -> 9";
        assert_eq!(losses_text(Some(&status_of(7, 0, 50)), Some(&end)), want);
        assert_eq!(losses_text(None, Some(&end)), want);
    }

    #[test]
    fn losses_text_says_when_there_is_no_status() {
        assert_eq!(
            losses_text(Some(&status_of(7, 0, 0)), None),
            "daemon losses unknown: no readable status.json"
        );
    }

    /// The golden exec event (tags AGENT, PKG_INSTALL) with `executable`,
    /// `pid` and `tags` replaced.
    fn exec_line(executable: &str, pid: u32, tags: Option<Vec<Tag>>) -> String {
        let golden = include_str!("../../trueroot-events/tests/golden/process_exec.json");
        let mut ev: Event = serde_json::from_str(golden).unwrap();
        let p = ev.process.as_mut().unwrap();
        p.executable = executable.into();
        p.pid = pid;
        ev.lineage.as_mut().unwrap().tags = tags;
        let mut s = serde_json::to_string(&ev).unwrap();
        s.push('\n');
        s
    }

    #[test]
    fn expect_tag_finds_an_exec_of_that_name_with_the_tag() {
        let root = temp_dir("expect");
        let c = ctx(&root, "true", &[]);
        let f = c.ecs_dir.join("events-a.jsonl");
        append(&f, &exec_line("/bin/sh", 1, None));
        append(&f, &exec_line("/bin/shx", 2, Some(vec![Tag::Agent])));
        append(&f, &exec_line("/bin/sh", 3, Some(vec![Tag::Agent])));
        let ev = c
            .expect_tag("sh", Tag::Agent, Duration::from_secs(5))
            .unwrap();
        assert_eq!(pid_of(&ev), 3);
    }

    #[test]
    fn expect_tag_times_out_listing_the_untagged_execs() {
        let root = temp_dir("expect-miss");
        let c = ctx(&root, "true", &[]);
        let f = c.ecs_dir.join("events-a.jsonl");
        append(&f, &exec_line("/bin/sh", 7, Some(vec![Tag::PkgInstall])));
        append(
            &f,
            &exec_line("/usr/bin/lt-agent", 8, Some(vec![Tag::Agent])),
        );
        let err = c
            .expect_tag("sh", Tag::Agent, Duration::from_millis(200))
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("no exec of sh tagged AGENT"), "{msg}");
        assert!(msg.contains("pid 7 tags [PKG_INSTALL]"), "{msg}");
        assert!(!msg.contains("pid 8"), "{msg}");
    }

    #[test]
    fn events_matching_filters_in_file_order() {
        let root = temp_dir("matching");
        let c = ctx(&root, "true", &[]);
        assert!(c.events_matching(|_| true).is_empty(), "no ecs dir yet");
        let f = c.ecs_dir.join("events-a.jsonl");
        for pid in [1, 2, 3, 4] {
            append(&f, &line(pid));
        }
        let got: Vec<_> = c
            .events_matching(|e| pid_of(e).is_multiple_of(2))
            .iter()
            .map(pid_of)
            .collect();
        assert_eq!(got, [2, 4]);
    }

    #[test]
    fn start_daemon_writes_config_clears_events_and_sigkill_reaps() {
        let root = temp_dir("daemon");
        let c = ctx(&root, "sleep", &["30"]);
        append(&c.ecs_dir.join("events-old.jsonl"), &line(1));
        append(&c.ecs_dir.join("keep.txt"), "x\n");

        let mut d = c.start_daemon("ecs_dir = \"x\"\n");
        assert_eq!(
            fs::read_to_string(&c.config_path).unwrap(),
            "fim_enabled = false\necs_dir = \"x\"\n"
        );
        assert_eq!(
            without_fim("a = 1\nfim_enabled = true\n"),
            "a = 1\nfim_enabled = true\n"
        );
        assert!(!c.ecs_dir.join("events-old.jsonl").exists());
        assert!(c.ecs_dir.join("keep.txt").exists());
        let pid = d.pid();
        assert!(pid > 0);
        assert!(Path::new(&format!("/proc/{pid}")).exists());

        d.sigkill();
        d.sigkill(); // idempotent
        assert_eq!(d.pid(), pid);
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "killed and reaped"
        );
    }

    #[test]
    fn dropping_the_guard_kills_the_daemon() {
        let root = temp_dir("drop");
        let c = ctx(&root, "sleep", &["30"]);
        let pid = c.start_daemon("").pid();
        assert!(pid > 0);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn cli_runs_the_binary_with_args() {
        let root = temp_dir("cli");
        let out = ctx(&root, "echo", &[]).trueroot_cli(&["status", "--json"]);
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "status --json\n");
    }

    #[test]
    fn install_test_catalogue_writes_the_file() {
        let root = temp_dir("cat");
        let c = ctx(&root, "true", &[]);
        c.install_test_catalogue("[[entry]]\nid = \"lt-agent\"\n");
        assert_eq!(
            fs::read_to_string(&c.catalogue_path).unwrap(),
            "[[entry]]\nid = \"lt-agent\"\n"
        );
    }

    #[test]
    fn wait_status_waits_for_this_pid_and_a_heartbeat() {
        let root = temp_dir("status");
        let c = ctx(&root, "true", &[]);
        let short = Duration::from_millis(200);
        assert!(c.wait_status(7, short).is_err(), "no file yet");
        write_file(&c.status_path, r#"{"pid":6,"heartbeat_ns":5}"#).unwrap();
        assert!(c.wait_status(7, short).is_err(), "other pid");
        write_file(&c.status_path, r#"{"pid":7,"heartbeat_ns":0}"#).unwrap();
        assert!(c.wait_status(7, short).is_err(), "no beat yet");
        write_file(&c.status_path, r#"{"pid":7,"heartbeat_ns":5,"tier":"T2"}"#).unwrap();
        assert_eq!(c.wait_status(7, short).unwrap()["tier"], "T2");
    }

    #[test]
    fn sigterm_and_wait_reaps() {
        let root = temp_dir("term");
        let c = ctx(&root, "sleep", &["30"]);
        let mut d = c.start_daemon("");
        let pid = d.pid();
        let st = d.sigterm_and_wait(Duration::from_secs(5)).unwrap();
        assert!(!st.success(), "killed by SIGTERM");
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert!(
            d.sigterm_and_wait(Duration::from_secs(1)).is_err(),
            "already reaped"
        );
    }

    /// An ended child that nobody has waited for is a zombie, which a
    /// `kill(pid, 0)` would still find.
    #[test]
    fn a_zombie_is_not_running() {
        let root = temp_dir("zombie");
        let c = ctx(&root, "sleep", &["30"]);
        let mut d = c.start_daemon("");
        assert!(d.is_running().unwrap());
        d.sigterm().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let stat = format!("/proc/{}/stat", d.pid());
        while !fs::read_to_string(&stat).unwrap().contains(") Z ") {
            assert!(Instant::now() < deadline, "no zombie");
            sleep(POLL_INTERVAL);
        }
        assert!(!d.is_running().unwrap());
        assert!(!d.wait_exit(Duration::from_secs(1)).unwrap().success());
    }

    #[test]
    fn prog_count_filters_on_prefix() {
        let names: [&[u8]; 6] = [
            b"trueroot_exec",
            b"trueroot_lsm_fo", // 15 bytes: a truncated kernel name still counts
            b"trueroot",        // no underscore: not ours
            b"tetragon_exec",
            b"",
            b"xtrueroot_a",
        ];
        assert_eq!(count_trueroot(names), 2);
    }

    #[test]
    fn defaults_are_the_documented_paths() {
        let c = Ctx::new("fedora");
        assert_eq!(c.distro, "fedora");
        assert_eq!(c.bin, Path::new(TRUEROOT_BIN));
        assert_eq!(c.config_path, Path::new(CONFIG_PATH));
        assert_eq!(c.ecs_dir, Path::new(ECS_DIR));
        assert_eq!(c.catalogue_path, Path::new(CATALOGUE_PATH));
        assert_eq!(c.status_path, Path::new(STATUS_PATH));
        assert_eq!(c.daemon_args, ["daemon", "--config", CONFIG_PATH]);
    }
}
