//! The out-of-process watchdog layer: `trueroot watchdog --once`, run from a
//! systemd timer. It unpins trueroot's links once the daemon is confirmed
//! dead, and gets a daemon that is alive but frozen running again.
//!
//! Pinned links keep every program attached across `kill -9` (K1), so
//! without this layer a crashed daemon would leave its hooks attached
//! indefinitely. The in-kernel layer (`enforcing()` checks the heartbeat)
//! already stops enforcement after `heartbeat_timeout_s`; this layer then
//! removes the hooks entirely. Both fail open.
//!
//! A frozen daemon (SIGSTOP, its cgroup, a tracer, a hang) sends nothing and
//! is not dead, so it is reported from here: the journal at ERR on every
//! pass, and a coverage event in the feeds. A stopped daemon is resumed, and
//! one in a frozen cgroup is thawed. A restart detaches and reattaches the
//! programs, so it is the last resort and limited to one per
//! [`RESTART_EVERY`].

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use aya::maps::{Array, Map, MapData};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};
use trueroot_common::{config_idx, maps};
use trueroot_events::{Coverage, CoverageStatus, Event, EventId, Tamper};

use crate::clock::boottime_ns;
use crate::config::Config;
use crate::ecs_chunks::{ChunkKey, list_chunks};
use crate::loader::{NET_CGROUP, PinLayout, remove_dir_if_exists};
use crate::procfs::{ExeId, Procfs};
use crate::{cgroup, heartbeat, secure, sink, status};

/// How long a suspicious daemon is watched before the verdict. A running one
/// beats in this time, however old its last beat looks after a suspend, a
/// paused VM or a clock jump.
const LOOK: Duration = Duration::from_secs(3 * heartbeat::INTERVAL.as_secs());
/// Resumes within [`THAW_WINDOW`] before a stopped daemon is restarted
/// instead: something keeps stopping it.
const MAX_THAWS: usize = 3;
const THAW_WINDOW: Duration = Duration::from_secs(600);
/// Consecutive passes that find a daemon silent but not stopped before it is
/// restarted: about 5 minutes on the 10 s timer. Passes, not elapsed time,
/// so a clock jump cannot use them up. A daemon starved of CPU for a minute
/// is well inside it.
const MAX_STALLED_PASSES: u32 = 30;
const RESTART_EVERY: Duration = Duration::from_secs(3600);
/// At most one feed event per this long; the journal gets every pass.
const EVENT_EVERY: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    Nothing,
    /// Remove the link pins of a dead daemon.
    Unpin,
    /// Thaw and SIGCONT a frozen daemon, and report it.
    Resume,
    /// Report a daemon that is silent or cannot be watched, and leave it be.
    Alert,
    /// SIGKILL the daemon, for its service manager to start again, and
    /// report it.
    Restart,
}

/// What `/proc/<pid>/stat`, and its cgroup, say of the recorded daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonState {
    /// Any state not below.
    Running,
    /// Its cgroup v2 is frozen, itself or from above.
    CgroupFrozen,
    /// `T`: stopped by a signal.
    Stopped,
    /// `t`: held by a tracer.
    Traced,
    /// Exited and not yet reaped.
    Zombie,
    /// No such process, or its pid now names another one.
    Dead,
}

impl DaemonState {
    fn is_dead(self) -> bool {
        matches!(self, Self::Zombie | Self::Dead)
    }

    /// Held until somebody lets it go on, which a pass does.
    fn is_held(self) -> bool {
        matches!(self, Self::Stopped | Self::CgroupFrozen)
    }
}

/// What one pass saw.
#[derive(Debug, Clone, Copy)]
pub struct Look {
    /// A link directory is pinned.
    pub links: bool,
    /// The state, the same at both ends of the look.
    pub daemon: DaemonState,
    /// Time since the last beat (for a live daemon, since its start if that
    /// is later); `None` when there is no heartbeat to read.
    pub silent: Option<Duration>,
    /// The heartbeat moved while looking.
    pub beating: bool,
    /// The system slept since the last pass.
    pub resumed: bool,
}

/// What earlier passes did and saw.
#[derive(Debug, Clone, Copy, Default)]
pub struct Recent {
    /// Resumes within [`THAW_WINDOW`].
    pub thaws: usize,
    /// Consecutive passes before this one that found the daemon silent.
    pub stalled_passes: u32,
    /// A restart within [`RESTART_EVERY`].
    pub restarted: bool,
}

/// The verdict on one look; see `docs/failure-table.md`.
///
/// - A dead daemon is unpinned once its last beat is older than `timeout`,
///   whether or not the system slept.
/// - A live daemon is left alone on the first pass after a suspend.
/// - A stopped daemon, or one in a frozen cgroup, is resumed whatever its
///   heartbeat says: waiting for
///   `timeout` would let each resume buy the next stop another `timeout`,
///   and a beat during the look only shows that it ran in between.
/// - Any other beating daemon is left alone.
/// - A silent daemon that is not stopped may only be slow, so it is
///   reported for [`MAX_STALLED_PASSES`] before it is restarted. Without a
///   heartbeat to read, only a traced one counts as silent.
pub fn decide(look: &Look, timeout: Duration, recent: &Recent) -> WatchdogAction {
    use WatchdogAction::*;
    if look.daemon.is_dead() {
        let stale = !look.beating && look.silent.is_none_or(|s| s > timeout);
        return if look.links && stale { Unpin } else { Nothing };
    }
    if look.resumed {
        return Nothing;
    }
    if look.daemon.is_held() {
        return if recent.thaws >= MAX_THAWS && !recent.restarted {
            Restart
        } else {
            Resume
        };
    }
    let silent = look
        .silent
        .map_or(look.daemon == DaemonState::Traced, |s| s > timeout);
    if look.beating || !silent {
        return Nothing;
    }
    if recent.stalled_passes >= MAX_STALLED_PASSES && !recent.restarted {
        Restart
    } else {
        Alert
    }
}

/// `run_dir/watchdog.json`: what a pass leaves for the next. Times are
/// `CLOCK_BOOTTIME` ns; the run directory does not outlive the boot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct History {
    /// Total time the system had been suspended.
    suspended_ns: Option<u64>,
    thaws: Vec<u64>,
    stalled_passes: u32,
    /// Consecutive passes that found the lock held by an unknown process.
    unknown_passes: u32,
    restarted: Option<u64>,
    event: Option<u64>,
}

impl History {
    fn path(cfg: &Config) -> PathBuf {
        cfg.run_dir.join("watchdog.json")
    }

    /// An absent or unreadable file is an empty history.
    fn load(path: &Path) -> Self {
        match fs::read(path) {
            Ok(raw) => serde_json::from_slice(&raw).unwrap_or_else(|e| {
                log::warn!("trueroot watchdog: {}: {e}; starting over", path.display());
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    /// In place: a busy run directory does not hold up the pass.
    fn save(&self, path: &Path) -> io::Result<()> {
        secure::write_json_in_place(path, &serde_json::to_vec(self).map_err(io::Error::other)?)
    }

    /// Records the suspended time; true when it grew since the last pass.
    /// The two clocks are read one after the other, so less than a second
    /// is noise.
    fn slept(&mut self, suspended_ns: u64) -> bool {
        let last = *self.suspended_ns.get_or_insert(suspended_ns);
        let slept = suspended_ns.saturating_sub(last) > 1_000_000_000;
        if slept {
            self.suspended_ns = Some(suspended_ns);
        }
        slept
    }

    fn recent(&self, now: u64) -> Recent {
        Recent {
            thaws: self
                .thaws
                .iter()
                .filter(|&&t| within(Some(t), now, THAW_WINDOW))
                .count(),
            stalled_passes: self.stalled_passes,
            restarted: within(self.restarted, now, RESTART_EVERY),
        }
    }

    /// Records a pass that found the lock held, but no live daemon in the pid
    /// file; true after more than [`MAX_STALLED_PASSES`] of them.
    fn unknown(&mut self) -> bool {
        self.unknown_passes = self.unknown_passes.saturating_add(1);
        self.unknown_passes > MAX_STALLED_PASSES
    }

    /// True when a feed event is due, which is then on record.
    fn event_due(&mut self, now: u64) -> bool {
        let due = !within(self.event, now, EVENT_EVERY);
        if due {
            self.event = Some(now);
        }
        due
    }

    /// Records `action`; true when a feed event is due with it.
    fn note(&mut self, action: WatchdogAction, stopped: bool, now: u64) -> bool {
        self.thaws.retain(|&t| within(Some(t), now, THAW_WINDOW));
        self.unknown_passes = 0;
        match action {
            WatchdogAction::Nothing | WatchdogAction::Unpin => {
                self.stalled_passes = 0;
                return false;
            }
            WatchdogAction::Resume => self.thaws.push(now),
            WatchdogAction::Alert => {}
            WatchdogAction::Restart => {
                self.thaws.clear();
                self.restarted = Some(now);
                self.event = None;
            }
        }
        self.stalled_passes = if stopped || action == WatchdogAction::Restart {
            0
        } else {
            self.stalled_passes.saturating_add(1)
        };
        self.event_due(now)
    }
}

/// Makes the file that the passes write to, so that none of them has to create
/// one in the run directory.
pub fn make_history(cfg: &Config) -> io::Result<()> {
    let path = History::path(cfg);
    if path.exists() {
        return Ok(());
    }
    History::default().save(&path)
}

/// `then` is at most `window` before `now`. A time in the future is not.
fn within(then: Option<u64>, now: u64, window: Duration) -> bool {
    then.and_then(|t| now.checked_sub(t))
        .is_some_and(|age| u128::from(age) <= window.as_nanos())
}

/// One watchdog pass over the default [`PinLayout`].
///
/// Holds `run_dir/lock` while it decides on a dead daemon and unpins, so a
/// daemon cannot start (and adopt links) in the middle. A running daemon
/// holds the lock, and a starting one waits for it only so long, so a live
/// daemon is looked at without it. Liveness is `pidfd_open` on the pid in
/// `run_dir/trueroot.pid`, whose recorded starttime must match the process
/// (see [`Daemon`]), or on the pinned one when that file is wrong
/// ([`watched`]).
///
/// On unpin it removes every link directory and logs at ERR
/// `trueroot watchdog: daemon dead for {N}s; links unpinned; host UNPROTECTED (fail open)`.
pub fn run_once(cfg: &Config) -> io::Result<WatchdogAction> {
    use_own_procfs();
    let pins = PinLayout::default();
    let links = pins.link_dirs().iter().any(|d| d.exists());
    let pid_path = cfg.pid_path();
    let no_links = || {
        log::info!("trueroot watchdog: no pinned links");
        Ok(WatchdogAction::Nothing)
    };
    // No lock file: no daemon has run since the boot.
    if !links && !cfg.lock_path().exists() && !daemon_alive(&pid_path) {
        return no_links();
    }

    // One that is there keeps its read bits: to take them off can wait for
    // whoever is listing it. The daemon does that at its start.
    let prepare = if cfg.run_dir.exists() {
        secure::ensure_dir
    } else {
        secure::ensure_unlisted_dir
    };
    prepare(&cfg.run_dir, secure::ROOT_UID)?;
    let lock = secure::open_lock(&cfg.lock_path(), secure::ROOT_UID)?;
    match lock.try_lock() {
        Ok(()) => {
            let daemon = find_daemon(cfg, &pins).map_or(DaemonState::Dead, |w| w.daemon.state());
            if daemon.is_dead() {
                if !links {
                    return no_links();
                }
                return check_dead(cfg, &pins, links, daemon);
            }
            drop(lock);
        }
        Err(fs::TryLockError::WouldBlock) => {}
        Err(fs::TryLockError::Error(e)) => return Err(e),
    }
    check_live(cfg, &pins, links)
}

/// The caller holds `run_dir/lock`.
fn check_dead(
    cfg: &Config,
    pins: &PinLayout,
    links: bool,
    daemon: DaemonState,
) -> io::Result<WatchdogAction> {
    let timeout = Duration::from_secs(cfg.heartbeat_timeout_s);
    // An unreadable map reads as "never beat": silent since boot.
    let read = || {
        read_heartbeat(&pins.maps().join(maps::HEARTBEAT)).unwrap_or_else(|e| {
            log::warn!("trueroot watchdog: reading {}: {e}", maps::HEARTBEAT);
            0
        })
    };
    let first = read();
    let beat = read();
    let silent = Duration::from_nanos(boottime_ns()?.saturating_sub(beat));
    let look = Look {
        links,
        daemon,
        silent: Some(silent),
        beating: beat != first,
        resumed: false,
    };
    let action = decide(&look, timeout, &Recent::default());
    log::info!(
        "trueroot watchdog: heartbeat age {}s, timeout {}s, daemon {daemon:?}: {action:?}",
        silent.as_secs(),
        timeout.as_secs()
    );
    if action == WatchdogAction::Unpin {
        for dir in pins.link_dirs() {
            remove_dir_if_exists(&dir)?;
        }
        log::error!(
            "trueroot watchdog: daemon dead for {}s; links unpinned; host UNPROTECTED (fail open)",
            silent.as_secs()
        );
    }
    Ok(action)
}

/// A daemon that is alive: is it frozen? Sleeps for [`LOOK`] only when the
/// first glance is suspicious.
fn check_live(cfg: &Config, pins: &PinLayout, links: bool) -> io::Result<WatchdogAction> {
    let Some(Watched { daemon, misnamed }) = find_daemon(cfg, pins) else {
        return Ok(check_unknown(cfg));
    };
    let timeout = Duration::from_secs(cfg.heartbeat_timeout_s);
    // Without links (tier Tx) nothing beats, and a map left by an earlier
    // daemon says nothing about this one.
    let beat = || {
        if !links {
            return None;
        }
        read_heartbeat(&pins.maps().join(maps::HEARTBEAT))
            .inspect_err(|e| log::warn!("trueroot watchdog: reading {}: {e}", maps::HEARTBEAT))
            .ok()
    };
    let started = daemon.started_ns();
    let silent = |beat: Option<u64>| -> io::Result<Option<Duration>> {
        let now = boottime_ns()?;
        Ok(beat.map(|b| Duration::from_nanos(now.saturating_sub(b.max(started)))))
    };

    let path = History::path(cfg);
    let before = History::load(&path);
    let mut history = before.clone();

    // Something mounted over the daemon's cgroup can hide a freeze.
    let in_v2 = in_cgroup_v2(|map, slot| pinned_slot(pins, map, slot));
    let hidden = || {
        in_v2
            .then(|| cgroup::frozen(&daemon.cgroups()).err())
            .flatten()
    };

    let first = beat();
    let mut unseen = hidden();
    let mut look = Look {
        links,
        daemon: daemon.state(),
        silent: silent(first)?,
        beating: false,
        resumed: false,
    };
    let suspicious = match (look.daemon, look.silent) {
        (d, _) if d.is_held() => true,
        (DaemonState::Traced, None) => true,
        _ if unseen.is_some() => true,
        (_, silent) => silent.is_some_and(|s| s > timeout),
    };
    if suspicious {
        std::thread::sleep(LOOK);
        let last = beat();
        let then = daemon.state();
        if then != look.daemon && !then.is_dead() {
            look.daemon = DaemonState::Running;
        } else {
            look.daemon = then;
        }
        // A pin that came or went in between is not a beat.
        look.beating = first.is_some() && last.is_some() && last != first;
        look.silent = silent(last)?;
        // A thread that was just moved or has just exited is no reason.
        unseen = unseen.and_then(|_| hidden());
    }
    if look.daemon.is_dead() {
        // Unpinning needs the lock: the next pass's business.
        return Ok(check_unknown(cfg));
    }
    look.resumed = history.slept(suspended_ns()?);

    let now = boottime_ns()?;
    let mut action = decide(&look, timeout, &history.recent(now));
    let held = look.daemon.is_held();
    let mut event_due = history.note(action, held, now);
    let mut also = Vec::new();
    if misnamed {
        also.push(format!(
            "trueroot.pid does not name the running daemon, pid {}",
            daemon.pid
        ));
    }
    if let Some(e) = unseen {
        also.push(format!(
            "the daemon's cgroup cannot be read, a freeze would not be seen: {e}"
        ));
    }
    if !also.is_empty() && action == WatchdogAction::Nothing {
        event_due = history.event_due(now);
    }
    if action != WatchdogAction::Nothing {
        also.insert(0, report(look.daemon, action, look.silent));
    }
    let mut what = also.join("; ");
    // Said before anything is written: a write can fail or take for ever.
    if what.is_empty() {
        log::info!(
            "trueroot watchdog: daemon {:?}, {}, timeout {}s: {action:?}",
            look.daemon,
            last_beat(look.silent),
            timeout.as_secs()
        );
    } else {
        log::error!("trueroot watchdog: {what}");
    }
    let act = |signal| {
        // A restarted daemon would start in the same frozen slice.
        if let Err(e) = cgroup::thaw(&daemon.cgroups()) {
            log::error!("trueroot watchdog: thawing the daemon's cgroup failed: {e}");
        }
        if let Err(e) = daemon.signal(signal) {
            log::error!("trueroot watchdog: signal {signal} to the daemon failed: {e}");
        }
    };
    if action == WatchdogAction::Resume {
        act(libc::SIGCONT);
    }
    if history != before
        && let Err(e) = history.save(&path)
    {
        log::warn!("trueroot watchdog: writing {}: {e}", path.display());
        // A restart that is not on record would be repeated on every pass.
        if action == WatchdogAction::Restart {
            let instead;
            (action, instead) = if held {
                act(libc::SIGCONT);
                (WatchdogAction::Resume, "resuming it")
            } else {
                (WatchdogAction::Alert, "leaving it to recover")
            };
            let instead = format!("no restart, since it cannot be put on record; {instead}");
            log::error!("trueroot watchdog: {instead}");
            what = format!("{what}; {instead}");
        }
    }
    if what.is_empty() {
        return Ok(action);
    }
    if action == WatchdogAction::Nothing {
        action = WatchdogAction::Alert;
    }
    if action == WatchdogAction::Restart {
        // Not SIGTERM: a stopped or hung daemon does not handle it.
        act(libc::SIGKILL);
    }
    // Last: whoever may list the feed directory can hold this up.
    if event_due {
        let mut tamper = match look.daemon {
            d if d.is_held() || d == DaemonState::Traced => vec![Tamper::DaemonFrozen],
            _ => Vec::new(),
        };
        tamper.extend(misnamed.then_some(Tamper::PidFileWrong));
        publish(cfg, what, tamper);
    }
    Ok(action)
}

/// The lock is held, but the pid file names no live daemon: one is starting
/// or has just exited. That takes a pass or two; if it lasts, the daemon
/// cannot be watched, and that is reported.
fn check_unknown(cfg: &Config) -> WatchdogAction {
    let what = "the lock is held, but trueroot.pid names no running daemon";
    let path = History::path(cfg);
    let mut history = History::load(&path);
    let report = history.unknown();
    let event_due = report && boottime_ns().is_ok_and(|now| history.event_due(now));
    let what = if report {
        let passes = history.unknown_passes;
        format!("{what} for {passes} passes; it cannot be watched")
    } else {
        format!("{what}: starting or just exited")
    };
    if report {
        log::error!("trueroot watchdog: {what}");
    } else {
        log::info!("trueroot watchdog: {what}");
    }
    if let Err(e) = history.save(&path) {
        log::warn!("trueroot watchdog: writing {}: {e}", path.display());
    }
    if !report {
        return WatchdogAction::Nothing;
    }
    if event_due {
        publish(cfg, what, Vec::new());
    }
    WatchdogAction::Alert
}

fn last_beat(silent: Option<Duration>) -> String {
    silent.map_or("no heartbeat to read".into(), |s| {
        format!("last heartbeat {}s ago", s.as_secs())
    })
}

/// What the journal and the feed event say.
fn report(daemon: DaemonState, action: WatchdogAction, silent: Option<Duration>) -> String {
    let what = match daemon {
        DaemonState::Stopped => "daemon frozen (stopped by a signal)",
        DaemonState::CgroupFrozen => "daemon frozen (its cgroup is frozen)",
        DaemonState::Traced => "daemon frozen (held by a tracer)",
        _ => "daemon stalled (running or waiting, but not beating)",
    };
    let then = match action {
        WatchdogAction::Resume => "resuming it",
        WatchdogAction::Restart => "killing it for a restart",
        _ => "leaving it to recover",
    };
    format!("{what}; {}; {then}", last_beat(silent))
}

/// Appends a coverage event to the ECS feed and, when it is configured, the
/// forward feed. The daemon may be writing them: every line is one
/// `O_APPEND` write, there as here.
fn publish(cfg: &Config, reason: String, tamper: Vec<Tamper>) {
    let tier = fs::read(cfg.run_dir.join(status::FILE_NAME))
        .ok()
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .and_then(|s| s["tier"].as_str().map(String::from))
        .unwrap_or_default();
    let now = Timestamp::now();
    let event = Event::coverage(
        now,
        EventId::new_at(now),
        Coverage {
            status: CoverageStatus::Degraded,
            tier,
            tier_reasons: vec![reason],
            tamper,
            ..Coverage::default()
        },
    );
    for dir in std::iter::once(&cfg.ecs_dir).chain(&cfg.forward_dir) {
        if let Err(e) = append_event(dir, &event) {
            log::warn!(
                "trueroot watchdog: no event written to {}: {e}",
                dir.display()
            );
        }
    }
}

/// Appends `event` to the newest chunk of its (UTC) day in `dir`, which the
/// daemon created. Starts a new line first when a full disk cut the last one
/// short.
fn append_event(dir: &Path, event: &Event) -> io::Result<()> {
    let day = TimeZone::UTC.to_datetime(event.timestamp).date();
    let n = list_chunks(dir)?
        .iter()
        .filter(|c| c.key.day == day)
        .map(|c| c.key.n)
        .max()
        .unwrap_or(0)
        .max(0);
    let key = ChunkKey { day, n };
    let (mut chunk, len) = sink::open_chunk(dir, key)?;
    let mut line = sink::encode_line(event)?;
    if len > 0 {
        let mut last = [0u8];
        File::open(dir.join(crate::ecs_chunks::chunk_name(key)))?
            .read_exact_at(&mut last, len - 1)?;
        if last[0] != b'\n' {
            line.insert(0, b'\n');
        }
    }
    chunk.write_all(&line)
}

/// How long the system has been suspended since boot: the difference between
/// the clock that counts it and the one that does not.
fn suspended_ns() -> io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec for the duration of the call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let awake = (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64;
    Ok(boottime_ns()?.saturating_sub(awake))
}

fn read_heartbeat(pin: &Path) -> Result<u64, Box<dyn std::error::Error>> {
    let data = MapData::from_pin(pin)?;
    let arr: Array<MapData, u64> = Array::try_from(Map::Array(data))?;
    Ok(arr.get(&0, 0)?)
}

/// The pid file's contents for process `pid`: `"<pid> <starttime>\n"`,
/// where starttime is field 22 of `/proc/<pid>/stat` (clock ticks since
/// boot). Together they name one process even after the pid is recycled.
pub fn pid_record(pid: u32) -> io::Result<String> {
    let start = proc_starttime(pid)?;
    Ok(format!("{pid} {start}\n"))
}

/// The procfs that a watchdog pass and the daemon read, which no other user can
/// cover or hold up. Unset, as in every other command, `/proc` is read.
static PROC: OnceLock<&Procfs> = OnceLock::new();

pub fn use_own_procfs() {
    match Procfs::own() {
        Ok(proc) => {
            let _ = PROC.set(proc);
            trueroot_common::fsid::read_proc_from(proc.root());
        }
        Err(e) => log::warn!("opening /proc: {e}"),
    }
}

fn proc_read(pid: u32, name: &str) -> io::Result<Vec<u8>> {
    match PROC.get() {
        Some(proc) => proc.read(pid, name),
        None => Procfs::mounted()?.read(pid, name),
    }
}

/// The ids of `pid`'s threads.
fn proc_threads(pid: u32) -> io::Result<Vec<u32>> {
    match PROC.get() {
        Some(proc) => proc.threads(pid),
        None => Procfs::mounted()?.threads(pid),
    }
}

/// The file `pid` runs.
fn proc_exe(pid: u32) -> io::Result<ExeId> {
    match PROC.get() {
        Some(proc) => proc.exe(pid),
        None => Procfs::mounted()?.exe(pid),
    }
}

/// `/proc/<pid>/stat`: the state (field 3) and the starttime (field 22). The
/// name in it can hold any byte; every other field is ASCII.
fn proc_stat(pid: u32) -> io::Result<(char, u64)> {
    let stat = proc_read(pid, "stat")?;
    parse_stat(&String::from_utf8_lossy(&stat))
        .ok_or_else(|| io::Error::other(format!("unparsable /proc/{pid}/stat")))
}

fn proc_starttime(pid: u32) -> io::Result<u64> {
    Ok(proc_stat(pid)?.1)
}

/// The fields are counted after the last `)`, since `comm` may contain
/// spaces and parentheses.
fn parse_stat(stat: &str) -> Option<(char, u64)> {
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    Some((state, fields.nth(18)?.parse().ok()?))
}

/// The process the pid file names. A `pidfd_open` pidfd pins its identity:
/// `/proc/<pid>/stat` is read while holding it, and if the pidfd then
/// reports the process still running, what was read belongs to that process;
/// the starttime must match the recorded one.
struct Daemon {
    pid: u32,
    /// `None` when `pidfd_open` failed other than with "no such process".
    pidfd: Option<OwnedFd>,
    /// `None` in a pid file without a starttime.
    recorded: Option<u64>,
}

impl Daemon {
    /// `None` when the file names no process, or one that is gone.
    fn open(pid_path: &Path) -> Option<Self> {
        Self::parse(&fs::read_to_string(pid_path).ok()?)
    }

    /// The process a [`pid_record`] names.
    fn parse(raw: &str) -> Option<Self> {
        let mut fields = raw.split_whitespace();
        let pid = fields
            .next()?
            .parse::<u32>()
            .ok()
            .filter(|&p| p > 0 && i32::try_from(p).is_ok())?;
        let recorded = fields.next().and_then(|s| s.parse().ok());

        // SAFETY: pidfd_open(2) takes a pid and flags and returns a new fd or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        let pidfd = if fd >= 0 {
            // SAFETY: `fd` is a fresh pidfd that nothing else owns.
            Some(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
        } else if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return None;
        } else {
            None
        };
        Some(Self {
            pid,
            pidfd,
            recorded,
        })
    }

    fn exited(&self) -> bool {
        let Some(pidfd) = &self.pidfd else {
            return false;
        };
        let mut pfd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd, zero timeout. A pidfd polls readable once
        // the process has exited.
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
        ready == 1 && pfd.revents & libc::POLLIN != 0
    }

    /// What cannot be read or compared counts as running, which only defers
    /// the unpin.
    fn state(&self) -> DaemonState {
        let stat = proc_stat(self.pid);
        if self.exited() {
            return match stat {
                Ok(('Z', start)) if self.recorded.is_none_or(|want| want == start) => {
                    DaemonState::Zombie
                }
                _ => DaemonState::Dead,
            };
        }
        match (stat, self.recorded) {
            (Ok((_, got)), Some(want)) if got != want => DaemonState::Dead,
            (Ok(('T', _)), _) => DaemonState::Stopped,
            (Ok(('t', _)), _) => DaemonState::Traced,
            _ if matches!(cgroup::frozen(&self.cgroups()), Ok(true)) => DaemonState::CgroupFrozen,
            _ => DaemonState::Running,
        }
    }

    /// The cgroup v2 directories its threads are in, and those above; none
    /// when unreadable. One thread can be moved to a cgroup of its own.
    fn cgroups(&self) -> Vec<PathBuf> {
        let mut all = Vec::new();
        for tid in proc_threads(self.pid).unwrap_or_default() {
            let text = proc_read(self.pid, &format!("task/{tid}/cgroup")).unwrap_or_default();
            for dir in cgroup::dirs(Path::new(NET_CGROUP), &text) {
                if !all.contains(&dir) {
                    all.push(dir);
                }
            }
        }
        // The pid can be another process's by now.
        if self.exited() {
            all.clear();
        }
        all
    }

    /// When the process started, in `CLOCK_BOOTTIME` ns; 0 when unknown.
    fn started_ns(&self) -> u64 {
        // SAFETY: sysconf(3) has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        match (self.recorded, u64::try_from(hz)) {
            (Some(ticks), Ok(hz)) if hz > 0 => ticks.saturating_mul(1_000_000_000 / hz),
            _ => 0,
        }
    }

    /// Signals the process only when it is certain to be the daemon.
    fn signal(&self, sig: libc::c_int) -> io::Result<()> {
        let pidfd = match &self.pidfd {
            Some(fd) if self.recorded.is_some() && !self.state().is_dead() => fd,
            _ => {
                return Err(io::Error::other(
                    "the process is not known to be the daemon",
                ));
            }
        };
        // SAFETY: pidfd_send_signal(2) with a valid pidfd, no siginfo and no
        // flags.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// The daemon a pass watches.
struct Watched {
    daemon: Daemon,
    /// The pid file does not name it.
    misnamed: bool,
}

/// `pinned` is the daemon's pid in `CONFIG`, `own` this executable. `CONFIG`
/// outranks the pid file, which is easier to write to; but a crash leaves its
/// pid there for another process to get, so it counts only while it runs
/// trueroot's own executable. A pid file without the start time is wrong too:
/// no signal is sent on its word.
fn watched(pid_path: &Path, pinned: Option<u32>, own: Option<ExeId>) -> Option<Watched> {
    let named = Daemon::open(pid_path).filter(|d| !d.state().is_dead());
    if let Some(pid) = pinned
        && named
            .as_ref()
            .is_none_or(|d| d.pid != pid || d.recorded.is_none())
        && own.is_some()
        && let Ok(record) = pid_record(pid)
        && let Some(daemon) = Daemon::parse(&record)
        && proc_exe(pid).ok() == own
        && !daemon.state().is_dead()
    {
        return Some(Watched {
            daemon,
            misnamed: true,
        });
    }
    named.map(|daemon| Watched {
        daemon,
        misnamed: false,
    })
}

/// [`watched`] on this host.
fn find_daemon(cfg: &Config, pins: &PinLayout) -> Option<Watched> {
    let pinned = pinned_pid(pins);
    let own = proc_exe(std::process::id()).ok();
    watched(&cfg.pid_path(), pinned, own)
}

/// The running daemon's pid in the pinned `CONFIG`; `None` without the pin,
/// and after a clean exit.
fn pinned_pid(pins: &PinLayout) -> Option<u32> {
    u32::try_from(pinned_slot(pins, maps::CONFIG, config_idx::DAEMON_TGID)?).ok()
}

/// A slot of a pinned array of `u64`, unless it is 0.
pub(crate) fn pinned_slot(pins: &PinLayout, map: &str, slot: u32) -> Option<u64> {
    let map = Map::Array(MapData::from_pin(pins.maps().join(map)).ok()?);
    let slots: Array<MapData, u64> = Array::try_from(map).ok()?;
    slots.get(&slot, 0).ok().filter(|&v| v != 0)
}

/// Whether the daemon found itself in a cgroup v2 directory at its start, by
/// the pinned maps that `slot` reads. One that did not has nothing there in
/// which a freeze could be hidden.
fn in_cgroup_v2(slot: impl Fn(&str, u32) -> Option<u64>) -> bool {
    slot(maps::DAEMON_CGROUP, 0).is_some()
}

/// When the daemon that wrote the pid file started, in `CLOCK_BOOTTIME` ns;
/// `None` without a pid file that says so.
pub(crate) fn daemon_started_ns(pid_path: &Path) -> Option<u64> {
    let ns = Daemon::open(pid_path)?.started_ns();
    (ns > 0).then_some(ns)
}

/// True when the pid file names a live process that is the one that wrote
/// it.
pub(crate) fn daemon_alive(pid_path: &Path) -> bool {
    Daemon::open(pid_path).is_some_and(|d| !d.state().is_dead())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid_file(contents: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("trueroot.pid");
        fs::write(&p, contents).unwrap();
        (d, p)
    }

    #[test]
    fn a_process_whose_name_is_not_utf8_has_state_and_start_time() {
        let c = crate::entity::process_called(b"agent\xff");
        let (state, start) = proc_stat(c.0.id()).unwrap();
        assert!(matches!(state, 'S' | 'R'), "{state}");
        assert_ne!(start, 0);
    }

    /// `CONFIG` has a value in every slot here: none of them says that the
    /// daemon is on cgroup v2.
    #[test]
    fn only_the_daemons_cgroup_map_says_it_is_on_cgroup_v2() {
        let config = |map: &str, _| (map == maps::CONFIG).then_some(7);
        assert!(!in_cgroup_v2(config));
        let own = |map: &str, slot| ((map, slot) == ("DAEMON_CGROUP", 0)).then_some(7);
        assert!(in_cgroup_v2(own));
        let above = |map: &str, slot| ((map, slot) == ("DAEMON_CGROUP", 1)).then_some(7);
        assert!(!in_cgroup_v2(above));
    }

    #[test]
    fn cgroups_are_the_daemons_only_while_it_runs() {
        let mut c = crate::entity::process_called(b"cgroups");
        let d = Daemon::parse(&pid_record(c.0.id()).unwrap()).unwrap();
        let text = fs::read("/proc/self/cgroup").unwrap();
        let own = cgroup::dirs(Path::new(NET_CGROUP), &text);
        assert_eq!(d.cgroups(), own);
        c.0.kill().unwrap();
        while !d.exited() {
            std::thread::yield_now();
        }
        // Not waited for: its `/proc` entry is still there.
        assert!(proc_read(d.pid, "cgroup").is_ok());
        assert!(d.cgroups().is_empty());
    }

    #[test]
    fn missing_garbage_or_zero_pid_is_dead() {
        let d = tempfile::tempdir().unwrap();
        assert!(!daemon_alive(&d.path().join("absent")));
        for c in ["", "garbage\n", "0 123\n", "-5 1\n", "4294967295 1\n"] {
            let (_d, p) = pid_file(c);
            assert!(!daemon_alive(&p), "{c:?}");
        }
    }

    #[test]
    fn own_pid_alive_only_with_matching_starttime() {
        let me = std::process::id();
        let (_d, p) = pid_file(&pid_record(me).unwrap());
        assert!(daemon_alive(&p), "own record");

        let start = proc_starttime(me).unwrap();
        let (_d, p) = pid_file(&format!("{me} {}\n", start + 1));
        assert!(!daemon_alive(&p), "recycled pid (starttime mismatch)");

        let (_d, p) = pid_file(&format!("{me}\n"));
        assert!(daemon_alive(&p), "no starttime recorded: assume alive");
    }

    #[test]
    fn exited_pid_is_dead() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let (_d, p) = pid_file(&format!("{pid} 1\n"));
        assert!(!daemon_alive(&p));
    }

    #[test]
    fn starttime_parsing_survives_odd_comm() {
        // comm with spaces and a ')' must not shift the fields.
        let stat = "42 (a b) c) S 1 42 42 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 98765 0 0";
        assert_eq!(parse_stat(stat), Some(('S', 98765)));
        assert_eq!(parse_stat("42 (x"), None);
    }

    /// The lock is held and the pid file names nobody: a daemon starting, for
    /// a while. A pass that finds the daemon starts the count again.
    #[test]
    fn a_daemon_that_stays_unknown_is_reported() {
        let mut h = History::default();
        for n in 1..=MAX_STALLED_PASSES {
            assert!(!h.unknown(), "pass {n}");
        }
        assert!(h.unknown(), "past the limit");
        assert!(h.unknown(), "and on every pass after it");
        h.note(WatchdogAction::Nothing, false, 0);
        assert!(!h.unknown(), "the daemon was seen in between");
    }

    /// Kills and reaps the child however the test ends.
    struct Child(std::process::Child);

    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn wait_state(d: &Daemon, want: DaemonState) {
        for _ in 0..500 {
            if d.state() == want {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("state stayed {:?}, want {want:?}", d.state());
    }

    #[test]
    fn a_stopped_process_is_seen_resumed_and_killed() {
        let sleeper = std::process::Command::new("sleep").arg("60").spawn();
        let child = Child(sleeper.unwrap());
        let (_dir, p) = pid_file(&pid_record(child.0.id()).unwrap());
        let d = Daemon::open(&p).unwrap();
        wait_state(&d, DaemonState::Running);
        d.signal(libc::SIGSTOP).unwrap();
        wait_state(&d, DaemonState::Stopped);
        assert!(daemon_alive(&p), "a stopped daemon is alive");
        d.signal(libc::SIGCONT).unwrap();
        wait_state(&d, DaemonState::Running);
        d.signal(libc::SIGSTOP).unwrap();
        wait_state(&d, DaemonState::Stopped);
        d.signal(libc::SIGKILL).unwrap();
        wait_state(&d, DaemonState::Zombie);
        assert!(!daemon_alive(&p), "a zombie is dead");
        assert!(d.signal(libc::SIGCONT).is_err());
        drop(child);
        assert_eq!(d.state(), DaemonState::Dead);
    }

    #[test]
    fn only_the_recorded_process_is_signalled() {
        let me = std::process::id();
        let start = proc_starttime(me).unwrap();
        for record in [format!("{me}\n"), format!("{me} {}\n", start + 1)] {
            let (_dir, p) = pid_file(&record);
            // Signal 0 only checks, so a failure here is harmless.
            assert!(Daemon::open(&p).unwrap().signal(0).is_err(), "{record:?}");
        }
        let (_dir, p) = pid_file(&pid_record(me).unwrap());
        let d = Daemon::open(&p).unwrap();
        d.signal(0).unwrap();
        let age = boottime_ns().unwrap().checked_sub(d.started_ns()).unwrap();
        assert!(age < 3_600_000_000_000, "this test started {age} ns ago");
    }

    /// `CONFIG` is guarded and the pid file is not at every tier, so a pid
    /// file that names nobody, or somebody else, does not hide the daemon.
    #[test]
    fn the_pinned_pid_outranks_a_wrong_pid_file() {
        let spawn = |exe: &str| Child(std::process::Command::new(exe).arg("60").spawn().unwrap());
        let (daemon, other) = (spawn("sleep"), spawn("sleep"));
        let pid = daemon.0.id();
        let exe = |pid: u32| proc_exe(pid).ok();
        let mine = exe(std::process::id());
        // The child has run `sleep` once its executable is not this test's.
        while exe(pid) == mine {
            std::thread::sleep(Duration::from_millis(5));
        }
        let own = exe(pid);
        assert!(own.is_some());
        let right = pid_record(pid).unwrap();
        let wrong = pid_record(other.0.id()).unwrap();
        let bare = format!("{pid}\n");
        let mut gone = spawn("sleep");
        let dead = gone.0.id();
        gone.0.kill().unwrap();
        gone.0.wait().unwrap();

        // What the pid file says, the pinned pid, trueroot's executable; the
        // pid that is watched and whether the file was wrong about it.
        type Row<'a> = (&'a str, Option<u32>, Option<ExeId>, Option<(u32, bool)>);
        let rows: [Row; 10] = [
            (&right, Some(pid), own, Some((pid, false))),
            ("1 1\n", Some(pid), own, Some((pid, true))),
            ("", Some(pid), own, Some((pid, true))),
            (&wrong, Some(pid), own, Some((pid, true))),
            // Without its start time no signal would be sent to it.
            (&bare, Some(pid), own, Some((pid, true))),
            // An upgrade replaced the file the running daemon was started from.
            (&right, Some(pid), mine, Some((pid, false))),
            // A pinned pid that went to another program, or to nobody.
            (&wrong, Some(pid), mine, Some((other.0.id(), false))),
            (&right, Some(dead), own, Some((pid, false))),
            // No pins (tier Tx), or a clean exit.
            (&right, None, own, Some((pid, false))),
            ("", None, own, None),
        ];
        for (file, pinned, own, want) in rows {
            let (_dir, p) = pid_file(file);
            let got = watched(&p, pinned, own);
            let got = got.map(|w| (w.daemon.pid, w.misnamed));
            assert_eq!(got, want, "file {file:?}, pinned {pinned:?}");
        }
        // It is certain enough to be signalled.
        let (_dir, p) = pid_file("1 1\n");
        let w = watched(&p, Some(pid), own).unwrap();
        w.daemon.signal(libc::SIGSTOP).unwrap();
        wait_state(&w.daemon, DaemonState::Stopped);
    }

    const S: u64 = 1_000_000_000;

    #[test]
    fn history_counts_only_what_is_recent() {
        use WatchdogAction::*;
        let mut h = History::default();
        for t in [100, 110, 120] {
            h.note(Resume, true, t * S);
        }
        assert_eq!(h.recent(121 * S).thaws, 3);
        assert_eq!(h.recent(715 * S).thaws, 1, "two are over 10 minutes old");
        assert_eq!(h.recent(50 * S).thaws, 0, "a time in the future is ignored");

        h.note(Restart, true, 130 * S);
        let r = h.recent(131 * S);
        assert!(r.restarted && r.thaws == 0, "{r:?}");
        assert!(!h.recent(130 * S + 3601 * S).restarted);

        let mut h = History::default();
        for i in 1..=5 {
            h.note(Alert, false, i * 10 * S);
            assert_eq!(h.recent(i * 10 * S).stalled_passes, i as u32);
        }
        h.note(Nothing, false, 60 * S);
        assert_eq!(
            h.recent(60 * S).stalled_passes,
            0,
            "one good pass resets it"
        );
    }

    #[test]
    fn events_are_limited_but_a_restart_is_always_reported() {
        use WatchdogAction::*;
        let mut h = History::default();
        assert!(!h.note(Nothing, false, 0));
        assert!(h.note(Resume, true, 100 * S));
        assert!(!h.note(Resume, true, 110 * S));
        assert!(h.note(Restart, true, 120 * S));
        assert!(!h.note(Alert, false, 130 * S));
        assert!(h.note(Alert, false, 181 * S));
    }

    #[test]
    fn sleep_is_noticed_once() {
        let mut h = History::default();
        assert!(!h.slept(500 * S), "the first pass has nothing to compare");
        assert!(!h.slept(500 * S + 1000), "clock read noise");
        assert!(h.slept(560 * S));
        assert!(!h.slept(560 * S));
    }

    #[test]
    fn a_history_that_is_there_is_not_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config {
            run_dir: dir.path().into(),
            ..Config::default()
        };
        let path = History::path(&cfg);
        make_history(&cfg).unwrap();
        assert_eq!(History::load(&path), History::default());
        let mut h = History::default();
        h.thaws.push(7);
        h.save(&path).unwrap();
        make_history(&cfg).unwrap();
        assert_eq!(History::load(&path), h);
    }

    #[test]
    fn history_survives_a_round_trip_and_a_broken_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("watchdog.json");
        assert_eq!(History::load(&p), History::default());
        let mut h = History::default();
        h.note(WatchdogAction::Resume, true, 7);
        h.save(&p).unwrap();
        assert_eq!(History::load(&p), h);
        fs::write(&p, "{\"thaws\": 3").unwrap();
        assert_eq!(History::load(&p), History::default());
    }

    fn feed_cfg(dir: &Path) -> Config {
        let cfg = Config {
            run_dir: dir.join("run"),
            ecs_dir: dir.join("ecs"),
            forward_dir: Some(dir.join("forward")),
            ..Config::default()
        };
        for d in [
            &cfg.run_dir,
            &cfg.ecs_dir,
            cfg.forward_dir.as_ref().unwrap(),
        ] {
            fs::create_dir(d).unwrap();
        }
        cfg
    }

    #[test]
    fn a_report_reaches_both_feeds() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = feed_cfg(dir.path());
        fs::write(cfg.run_dir.join(status::FILE_NAME), r#"{"tier":"T2"}"#).unwrap();
        publish(&cfg, "why".into(), vec![Tamper::DaemonFrozen]);
        for d in [&cfg.ecs_dir, cfg.forward_dir.as_ref().unwrap()] {
            let chunks = list_chunks(d).unwrap();
            let raw = fs::read_to_string(&chunks[0].path).unwrap();
            let e: Event = serde_json::from_str(raw.trim_end()).unwrap();
            let c = e.lineage.unwrap().coverage.unwrap();
            assert_eq!(c.status, CoverageStatus::Degraded);
            assert_eq!((c.tier.as_str(), &c.tier_reasons[0][..]), ("T2", "why"));
            assert_eq!(c.tamper, [Tamper::DaemonFrozen]);
        }
    }

    #[test]
    fn a_report_goes_to_the_newest_chunk_on_a_line_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let at: Timestamp = "2001-02-03T04:05:06Z".parse().unwrap();
        let event = Event::coverage(at, EventId::new_at(at), Coverage::default());
        for (name, body) in [
            ("events-2001-02-02.7.jsonl", ""),
            ("events-2001-02-03.9.jsonl", ""),
            ("events-2001-02-03.10.jsonl", "{}\n{\"cut\":"),
        ] {
            fs::write(dir.path().join(name), body).unwrap();
        }
        append_event(dir.path(), &event).unwrap();
        append_event(dir.path(), &event).unwrap();
        let raw = fs::read_to_string(dir.path().join("events-2001-02-03.10.jsonl")).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 4, "{raw}");
        assert_eq!(lines[1], "{\"cut\":");
        for l in &lines[2..] {
            serde_json::from_str::<Event>(l).unwrap();
        }
        assert!(raw.ends_with('\n'));
    }
}
