//! The host runs out of memory while the installed service enforces.
//!
//! An ordinary user holds all the memory in processes that are each smaller
//! than the daemon. The kernel's OOM killer ends the largest process first.
//! Without `OOMScoreAdjust=` in the unit that is the daemon, and then each new
//! one before it has beaten once, so that nothing is enforced any more after
//! `heartbeat_timeout_s`. And without `MemoryMin=`, on the unit and on its
//! slice, a daemon that is spared, or started again, beats too late: the
//! kernel takes the pages of its program as fast as it reads them.
//!
//! It fills the whole guest, which the host then has to back: run by name, one
//! VM at a time (`super::super::BY_NAME_ONLY`).

use std::collections::HashSet;
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::{self, sleep};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, ensure};
use trueroot::clock::boottime_ns;
use trueroot_common::maps;

use super::super::lineage::{AGENT, CATALOGUE, install_fixtures};
use super::super::loader::{
    BOOT_ASSESS_PATH, TaggedShell, UPGRADE_DECOY, UPGRADE_DIR, UPGRADE_POLICY, UPGRADE_SECRET,
    fresh, pinned_u64_array,
};
use super::super::policy::{POLICY_DIR, remove_dir};
use super::super::prevention::fsop_abs;
use super::upgrade::property;
use super::{
    CGROUPS, Harness, LEFT_BY_PROFILE, LICENCES, TREE, UNITS, WORK, ensure_memory_kept,
    ensure_running, release, sh, unit_is,
};
use crate::ctx::{CATALOGUE_PATH, CONFIG_PATH, Ctx, ECS_DIR, TRUEROOT_BIN, wait_until, write_file};

/// The event store is small, so that the scenario cannot fill the disk. The
/// scanner is on for its worker, a child of the daemon.
const CONFIG: &str = "enforce_enabled = true\nav_enabled = true\nstore_max_bytes = 67108864\n";
const STORE_DIR: &str = "/var/lib/trueroot/store";
/// An ordinary user: the first one of every Lima guest.
const USER: libc::uid_t = 1000;
/// Well below what the daemon holds (78 MB and more).
const HOG_BYTES: usize = 32 << 20;
/// The memory stays full this long, from the beginning or from when the daemon
/// is ended. Several times the default `heartbeat_timeout_s` (30 s): a daemon
/// that the kernel only slows down beat late after one minute and not before.
const LONG: Duration = Duration::from_secs(180);
/// How long the next daemon may take once there is memory again.
const BACK: Duration = Duration::from_secs(60);
/// So long without an allocation that had to wait for memory, and without a
/// process that the kernel ended, and the memory was not full. The thread that
/// looks once waited 22 s itself, while the host took no CPU from the guest.
const NOT_FULL: Duration = Duration::from_secs(30);
/// Seen in a daemon's cgroup after 2.5 days, on top of its own memory.
const CACHE_MB: u32 = 360;
/// The unit's `MemoryMin=`.
const KEPT_MB: u64 = 256;
/// What a process that stays over a restart holds: about four scan workers.
const LEFT_BYTES: usize = 100 << 20;
/// For the time of the scenario only.
const KEEP_PROCESSES: &str = "/run/systemd/system/trueroot.service.d/vmtest-left.conf";
/// The unit's `OOMScoreAdjust=`.
const PROTECTED: i32 = -999;
/// The default `heartbeat_timeout_s`.
const TIMEOUT: Duration = Duration::from_secs(30);
/// How often [`host_oom_daemon_is_back_in_time`] ends the daemon, and how many
/// rounds more it has for those in which the memory was not full.
const KILLS: usize = 4;
const VOID: usize = 2;

const CLEANUP: &str = "/etc/systemd/system/trueroot-vmtest-cleanup";

/// Watches the disk for [`Cleanup`]. Transient: it leaves no file.
const GUARD: &str = "trueroot-vmtest-guard.service";
/// The disk may grow by this much. A guest's disk is a file on the host, and a
/// kernel that finds nothing to kill once logged 16 GB in four minutes.
const DISK_GROWTH_MB: u32 = 1024;

/// Removes what [`Service`] installed when the scenario cannot: `after` this
/// long, when the disk has grown by [`DISK_GROWTH_MB`], or at the next boot,
/// before anybody can log in. None of it needs the harness, its connection or
/// the host. The guests are used again, and the service in one would enforce
/// in the next leg. Dropped, it is called off.
struct Cleanup;

impl Cleanup {
    fn arm(after: Duration) -> Result<Self> {
        let script = Path::new(WORK).join("cleanup.sh");
        write_file(
            &script,
            &format!(
                "pkill -9 -x trueroot-vmtest\n\
                 systemctl stop {GUARD}\n\
                 sh {WORK}/packaging/uninstall.sh --keep-lsm\n\
                 [ -e {TRUEROOT_BIN} ] || cp {WORK}/harness-trueroot {TRUEROOT_BIN}\n\
                 rm -rf {CONFIG_PATH} {CATALOGUE_PATH} {POLICY_DIR} {STORE_DIR} \
                 {ECS_DIR} {UPGRADE_DIR} {BOOT_ASSESS_PATH} {KEEP_PROCESSES} {left}\n\
                 systemctl disable trueroot-vmtest-cleanup.service\n\
                 rm -rf {CLEANUP}.service {CLEANUP}.timer {WORK}\n\
                 systemctl daemon-reload\n\
                 echo 'removed what a scenario left behind'\n",
                left = LEFT_BY_PROFILE.join(" "),
            ),
        )?;
        write_file(
            Path::new(&format!("{CLEANUP}.service")),
            &format!(
                "[Unit]\nBefore=trueroot.service trueroot-watchdog.timer ssh.service sshd.service\n\
                 [Service]\nType=oneshot\nOOMScoreAdjust=-1000\nExecStart=/bin/sh {}\n\
                 [Install]\nWantedBy=multi-user.target\n",
                script.display()
            ),
        )?;
        write_file(
            Path::new(&format!("{CLEANUP}.timer")),
            &format!("[Timer]\nOnActiveSec={}\nAccuracySec=1\n", after.as_secs()),
        )?;
        let armed = Self;
        for args in [
            &["daemon-reload"][..],
            &["enable", "trueroot-vmtest-cleanup.service"],
            &["start", "trueroot-vmtest-cleanup.timer"],
        ] {
            let status = Command::new("systemctl").args(args).status()?;
            ensure!(status.success(), "systemctl {args:?}: {status}");
        }
        let used = "$(df --output=used -BM / | tail -n 1 | tr -dc 0-9)";
        let status = Command::new("systemd-run")
            .args(["--quiet", "--collect", "--unit", GUARD])
            .args(["-p", "OOMScoreAdjust=-1000", "/bin/sh", "-c"])
            .arg(format!(
                "start={used}; while sleep 2; do \
                 [ $(({used} - start)) -lt {DISK_GROWTH_MB} ] || \
                 exec systemctl start --no-block trueroot-vmtest-cleanup.service; done"
            ))
            .status()?;
        ensure!(status.success(), "systemd-run {GUARD}: {status}");
        Ok(armed)
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for args in [
            &["stop", "trueroot-vmtest-cleanup.timer", GUARD][..],
            &["disable", "trueroot-vmtest-cleanup.service"],
        ] {
            let _ = Command::new("systemctl").args(args).status();
        }
        for kind in ["service", "timer"] {
            let _ = fs::remove_file(format!("{CLEANUP}.{kind}"));
        }
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }
}

/// While it lives, this process stays in memory and is not chosen by the OOM
/// killer, so that it can watch. What it starts is not chosen either. The
/// kernel lists no processes on a kill: a serial console is slow to take them.
struct Observer {
    dump_tasks: String,
}

const DUMP_TASKS: &str = "/proc/sys/vm/oom_dump_tasks";

impl Observer {
    fn new() -> Result<Self> {
        let dump_tasks = fs::read_to_string(DUMP_TASKS)?;
        let observer = Self { dump_tasks };
        fs::write(DUMP_TASKS, "0")?;
        fs::write("/proc/self/oom_score_adj", "-1000").context("sparing the harness")?;
        // SAFETY: no arguments but flags.
        let r = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
        ensure!(r == 0, "mlockall: {}", std::io::Error::last_os_error());
        Ok(observer)
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        // SAFETY: no arguments.
        unsafe { libc::munlockall() };
        let _ = fs::write("/proc/self/oom_score_adj", "0");
        let _ = fs::write(DUMP_TASKS, self.dump_tasks.trim());
    }
}

/// Fills [`HOG_BYTES`] as [`USER`], and keeps them for at most `seconds`. The
/// bytes are random, so that compressed swap gains nothing. Runs in a forked
/// child of a process with threads: system calls only.
fn hog(seconds: libc::c_uint) -> ! {
    // SAFETY: plain system calls; the mapping is as long as what is written.
    unsafe {
        // First of all: it ends the load even if nobody else gets to run.
        libc::alarm(seconds);
        let fd = libc::open(c"/proc/self/oom_score_adj".as_ptr(), libc::O_WRONLY);
        if libc::write(fd, c"0".as_ptr().cast(), 1) != 1
            || libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(USER, USER, USER) != 0
            || libc::setresuid(USER, USER, USER) != 0
        {
            libc::_exit(1);
        }
        // After the change of user, which clears it.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }
    hold(HOG_BYTES)
}

/// Writes random bytes to that much memory and keeps it. System calls only.
fn hold(bytes: usize) -> ! {
    // SAFETY: plain system calls; the mapping is as long as what is written.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            libc::_exit(2);
        }
        let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ libc::getpid() as u64;
        for i in 0..bytes / 8 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            p.cast::<u64>().add(i).write_volatile(x);
        }
        loop {
            libc::pause();
        }
    }
}

/// Fills the memory with [`hog`]s for `time`, and replaces those that the
/// kernel ends. Returns once all are gone.
fn fill_memory(time: Duration) -> Result<()> {
    let end = Instant::now() + time;
    let n = meminfo_mb("MemTotal")? as usize * (1 << 20) / HOG_BYTES + 8;
    let mut pids: Vec<libc::pid_t> = Vec::new();
    let mut started = 0;
    while Instant::now() < end {
        // SAFETY: a null status pointer is allowed.
        pids.retain(|&p| unsafe { libc::waitpid(p, std::ptr::null_mut(), libc::WNOHANG) } == 0);
        if pids.len() < n {
            let left = end.saturating_duration_since(Instant::now()).as_secs() + 1;
            // SAFETY: the child makes system calls only.
            match unsafe { libc::fork() } {
                0 => hog(left as libc::c_uint),
                p if p > 0 => pids.push(p),
                _ => {}
            }
            started += 1;
        }
        // Quickly until it is full, then so that the host still gets to run.
        sleep(Duration::from_millis(if started < n { 5 } else { 100 }));
    }
    for p in pids {
        // SAFETY: a child of this thread that is not reaped yet.
        unsafe {
            libc::kill(p, libc::SIGKILL);
            libc::waitpid(p, std::ptr::null_mut(), 0);
        }
    }
    Ok(())
}

fn meminfo_mb(key: &str) -> Result<u64> {
    let text = fs::read_to_string("/proc/meminfo")?;
    let kb: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|l| l.split_whitespace().next())
        .with_context(|| format!("no {key}"))?
        .parse()?;
    Ok(kb / 1024)
}

/// Processes the OOM killer ended since boot.
fn oom_kills() -> Result<u64> {
    vmstat("oom_kill")
}

/// Allocations since boot that found no free memory on the host and had to take
/// some from others first. The limit of a cgroup does not count here.
fn stalls() -> Result<u64> {
    vmstat("allocstall_")
}

/// The sum of what `/proc/vmstat` counts under names that begin with `name`.
fn vmstat(name: &str) -> Result<u64> {
    let text = fs::read_to_string("/proc/vmstat")?;
    let counts: Vec<u64> = text
        .lines()
        .filter(|l| l.starts_with(name))
        .filter_map(|l| l.split_once(' ')?.1.parse().ok())
        .collect();
    ensure!(!counts.is_empty(), "no {name} in /proc/vmstat");
    Ok(counts.iter().sum())
}

/// The service's cgroup, in whatever slice it is. An error while it has none.
fn cgroup() -> Result<PathBuf> {
    let path = property("ControlGroup")?;
    ensure!(!path.is_empty(), "trueroot.service has no cgroup");
    Ok(Path::new(CGROUPS).join(path.trim_start_matches('/')))
}

/// The pid of the unit's process whose first argument is `arg`.
fn unit_pid(arg: &str) -> Option<u32> {
    fs::read_to_string(cgroup().ok()?.join("cgroup.procs"))
        .ok()?
        .lines()
        .find(|pid| {
            fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|c| c.split(|b| *b == 0).nth(1) == Some(arg.as_bytes()))
        })?
        .parse()
        .ok()
}

/// Whether `pid` runs. Reads nothing that waits for the process's memory.
fn alive(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|s| s.rsplit(')').next().is_some_and(|s| !s.starts_with(" Z")))
}

fn oom_score_adj(pid: u32) -> Result<i32> {
    let text = fs::read_to_string(format!("/proc/{pid}/oom_score_adj"))?;
    text.trim().parse().context("oom_score_adj")
}

fn rss_mb(pid: u32) -> u64 {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find_map(|l| {
            l.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap_or(0u64)
        / 1024
}

/// When the last heartbeat was, in ns since boot.
fn last_beat() -> Result<u64> {
    Ok(pinned_u64_array(maps::HEARTBEAT)?.get(&0, 0)?)
}

/// Seconds since the last heartbeat, which the kernel compares with
/// `heartbeat_timeout_s`.
fn heartbeat_age() -> Result<f64> {
    let beat = last_beat()?;
    Ok(boottime_ns()?.saturating_sub(beat) as f64 / 1e9)
}

/// How the daemon that was there at the beginning ended, and the next began,
/// each as seen from the beginning.
#[derive(Clone, Copy, Debug, Default)]
struct Restart {
    gone: Option<Duration>,
    /// Anything new in the cgroup, which is the next daemon, before it runs.
    process: Option<Duration>,
    beat: Option<Duration>,
}

/// What the watching thread sees, look by look, in ns since boot. It can be
/// kept waiting itself: what may have happened between two looks counts at its
/// worst, so a time here is never shorter than the real one.
struct Watch {
    begun: u64,
    /// When the load ends.
    end: u64,
    /// The last look, and when it began to read.
    looked: u64,
    before: u64,
    /// The last heartbeat seen.
    beat: u64,
    kills: u64,
    /// When the look before the one that saw the last kill began to read: the
    /// kill was not earlier.
    last_kill: u64,
    /// From the beginning until the kernel ended a process: the memory is full.
    full: Option<Duration>,
    /// The longest time without another one, from then to the end of the load.
    /// Judges nothing: with a full memory the kernel can go on for minutes taking
    /// pages from one process for another, and end none.
    no_kill: Duration,
    /// [`stalls`], and as `last_kill` for the last one or the last kill.
    stalls: u64,
    last_stall: u64,
    /// The longest time in which neither happened: the memory was not full.
    not_full: Duration,
    /// The oldest heartbeat at any time.
    oldest: Duration,
    /// The same since the next daemon first beat: how long that one was silent.
    next: Option<Duration>,
    /// The longest time between two looks. Judges nothing.
    pause: Duration,
}

impl Watch {
    fn new(begun: u64, time: Duration, beat: u64, kills: u64) -> Self {
        Self {
            begun,
            end: begun + time.as_nanos() as u64,
            looked: begun,
            before: begun,
            beat,
            kills,
            last_kill: begun,
            full: None,
            no_kill: Duration::ZERO,
            stalls: 0,
            last_stall: begun,
            not_full: Duration::ZERO,
            oldest: Duration::ZERO,
            next: None,
            pause: Duration::ZERO,
        }
    }

    /// `before` is read before `beat`, `kills` and `stalls`, `now` after them.
    fn look(&mut self, before: u64, now: u64, beat: u64, kills: u64, stalls: u64) {
        let between = |then: u64, later: u64| Duration::from_nanos(later.saturating_sub(then));
        self.pause = self.pause.max(between(self.looked, now));
        if self.looked < self.end {
            if self.full.is_some() {
                let now = now.min(self.end);
                self.no_kill = self.no_kill.max(between(self.last_kill, now));
                self.not_full = self.not_full.max(between(self.last_stall, now));
            }
            if kills > self.kills || stalls > self.stalls {
                (self.stalls, self.last_stall) = (stalls, self.before);
            }
            if kills > self.kills {
                self.full.get_or_insert(between(self.begun, now));
                (self.kills, self.last_kill) = (kills, self.before);
            }
        }
        // To now, not to the next beat: the daemon reads the clock for that one
        // and may be kept waiting before it writes it.
        let age = between(self.beat, now);
        self.oldest = self.oldest.max(age);
        self.next = self.next.map(|n| n.max(age));
        (self.beat, self.looked, self.before) = (beat, now, before);
    }

    /// The last look saw the first beat of the next daemon.
    fn next_beats(&mut self) {
        self.next = Some(Duration::ZERO);
    }

    /// The load is over, and the daemon has beaten since: a stall that began
    /// under the load has ended.
    fn is_over(&self) -> bool {
        self.looked >= self.end && self.beat >= self.end
    }

    fn stayed_full(&self) -> bool {
        self.full.is_some_and(|f| f < NOT_FULL) && self.not_full < NOT_FULL
    }
}

/// What [`under_pressure`] saw.
struct Round {
    restart: Restart,
    /// [`Watch::stayed_full`]. If not, the round says nothing.
    stayed_full: bool,
    /// The oldest heartbeat at any time.
    oldest: Duration,
    /// [`Watch::next`].
    next: Option<Duration>,
    /// How often the agent opened its file.
    opened: u32,
    /// The daemon ended before the test killed it, or although it did not.
    ended_alone: bool,
    line: String,
}

impl Round {
    /// Whether the round shows something: the memory was full. An error when it
    /// was not and the daemon failed all the same: with memory to spare it has
    /// no excuse.
    fn counts(&self) -> Result<bool> {
        ensure!(
            self.stayed_full || (self.opened == 0 && !self.ended_alone),
            "the agent opened the secret {} times, the daemon ended by itself: {}; and the memory \
             was not even full all the time: {}",
            self.opened,
            self.ended_alone,
            self.line
        );
        Ok(self.stayed_full)
    }

    /// Says of a round that shows nothing that it is not the daemon's fault.
    fn ensure_full(&self) -> Result<()> {
        ensure!(
            self.counts()?,
            "CONDITION NOT MET, which says nothing about the daemon: the memory was not full all \
             the time, or nobody looked: {}",
            self.line
        );
        Ok(())
    }

    fn ensure_enforced(&self) -> Result<()> {
        ensure!(
            self.opened == 0 && self.oldest < TIMEOUT,
            "enforcement stopped: {}",
            self.line
        );
        Ok(())
    }
}

/// The service, installed from a release archive by `install.sh`, and an
/// agent that its policy refuses a file. Dropped, it is uninstalled.
struct Service {
    agent: TaggedShell,
    // After the agent: uninstall.sh stops the daemon.
    _harness: Harness,
    // Last: until then it is what cleans up.
    _cleanup: Cleanup,
}

impl Service {
    /// For at most `time`; then [`Cleanup`] ends the scenario.
    fn install(ctx: &Ctx, time: Duration) -> Result<Self> {
        fresh()?;
        for dir in [POLICY_DIR, STORE_DIR] {
            remove_dir(dir)?;
        }
        let harness = Harness::set_aside()?;
        for (path, text) in TREE.iter().chain(LICENCES) {
            write_file(&Path::new(WORK).join(path), text)?;
        }
        let cleanup = Cleanup::arm(time)?;
        let good = release("good", &harness.kept)?;
        install_fixtures()?;
        ctx.install_test_catalogue(CATALOGUE);
        for f in [UPGRADE_DECOY, UPGRADE_SECRET] {
            write_file(Path::new(f), "x\n")?;
        }
        write_file(&Path::new(POLICY_DIR).join("active.toml"), UPGRADE_POLICY)?;
        let _ = fs::remove_file(CONFIG_PATH);
        let config = Path::new(WORK).join("config.toml");
        write_file(&config, CONFIG)?;
        let config = config.to_str().context("path is not UTF-8")?;
        let out = sh(&good.join("install.sh"), &["--config", config])?;
        ensure!(out.status.success(), "install.sh: {}", out.status);
        ensure_running(ctx, &fs::read(&harness.kept)?)?;
        let mut agent = TaggedShell::start()?;
        ensure!(
            !agent.opens_the_secret()?,
            "the agent opens the secret before anything happened"
        );
        Ok(Self {
            agent,
            _harness: harness,
            _cleanup: cleanup,
        })
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = Command::new("systemctl")
            .args(["stop", "trueroot.service"])
            .status();
        for dir in [POLICY_DIR, UPGRADE_DIR, STORE_DIR, ECS_DIR] {
            let _ = remove_dir(dir);
        }
        let _ = fs::remove_file(CATALOGUE_PATH);
    }
}

/// A process that stays in the service's cgroup when the daemon ends, as one of
/// its own does that waits in the kernel and does not go when it is killed. The
/// cgroup stays with it, and all that is charged there counts against the next
/// daemon. The OOM killer passes over this one, as nothing is gained by it.
struct LeftBehind(libc::pid_t);

impl LeftBehind {
    fn start(bytes: usize) -> Result<Self> {
        write_file(Path::new(KEEP_PROCESSES), "[Service]\nKillMode=process\n")?;
        let status = Command::new("systemctl").arg("daemon-reload").status()?;
        ensure!(status.success(), "daemon-reload: {status}");
        let procs = fs::OpenOptions::new()
            .write(true)
            .open(cgroup()?.join("cgroup.procs"))?;
        // SAFETY: the child makes system calls only.
        let left = Self(match unsafe { libc::fork() } {
            0 => {
                // SAFETY: plain system calls. It moves before it takes memory.
                unsafe {
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                    let adj = libc::open(c"/proc/self/oom_score_adj".as_ptr(), libc::O_WRONLY);
                    if libc::write(procs.as_raw_fd(), c"0".as_ptr().cast(), 1) != 1
                        || libc::write(adj, c"-999".as_ptr().cast(), 4) != 4
                    {
                        libc::_exit(1);
                    }
                }
                hold(bytes)
            }
            p if p > 0 => p,
            _ => anyhow::bail!("fork: {}", std::io::Error::last_os_error()),
        });
        wait_until("a process to leave", Duration::from_secs(20), || {
            rss_mb(left.0 as u32) >= (bytes >> 20) as u64
        })?;
        println!("with a process to leave: {} MB", cgroup_mb()?);
        Ok(left)
    }

    /// Whether it is still in the cgroup of the daemon that runs now.
    fn is_there(&self) -> Result<bool> {
        let procs = fs::read_to_string(cgroup()?.join("cgroup.procs"))?;
        Ok(procs.lines().any(|p| p == self.0.to_string()) && alive(self.0 as u32))
    }
}

impl Drop for LeftBehind {
    fn drop(&mut self) {
        // SAFETY: a child of this process that is not reaped yet.
        unsafe {
            libc::kill(self.0, libc::SIGKILL);
            libc::waitpid(self.0, std::ptr::null_mut(), 0);
        }
        let _ = fs::remove_file(KEEP_PROCESSES);
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }
}

/// Fills the memory while the agent asks for its file: for [`LONG`], or with
/// `kill_after` until [`LONG`] after that, when the daemon is ended, as by a
/// crash. Whichever daemon it is then has [`BACK`] after the end of the load to
/// beat.
fn under_pressure(service: &mut Service, kill_after: Option<Duration>) -> Result<Round> {
    let round = full_for(LONG, service, kill_after)?;
    round.ensure_full()?;
    Ok(round)
}

/// [`under_pressure`] for `time` in place of [`LONG`]. The memory may not have
/// been full ([`Round::stayed_full`]).
fn full_for(time: Duration, service: &mut Service, kill_after: Option<Duration>) -> Result<Round> {
    let time = time + kill_after.unwrap_or_default();
    let daemon = unit_pid("daemon").context("the unit has no daemon")?;
    // Not by `systemctl`, which has to be read from the disk under pressure.
    let procs = cgroup()?.join("cgroup.procs");
    let _observer = Observer::new()?;
    let kills = oom_kills()?;
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    let begun = Instant::now();
    let mut seen = Watch::new(boottime_ns()?, time, last_beat()?, kills);
    let load = thread::spawn(move || fill_memory(time));
    // Apart from the agent, whose answer can take long.
    let watch = thread::spawn(move || -> Result<(Restart, Watch)> {
        let (mut restart, mut to_kill) = (Restart::default(), kill_after);
        let (mut known, mut beat) = (HashSet::new(), seen.beat);
        loop {
            let at = begun.elapsed();
            if to_kill.is_some_and(|t| at >= t) {
                to_kill = None;
                // SAFETY: no memory involved; it is the pid just looked at.
                let r = unsafe { libc::kill(daemon as libc::pid_t, libc::SIGKILL) };
                ensure!(
                    r == 0,
                    "killing the daemon: {}",
                    std::io::Error::last_os_error()
                );
            }
            // The cgroup is gone while nothing is in it.
            let now = fs::read_to_string(&procs).unwrap_or_default();
            let runs = alive(daemon);
            // After that look: a daemon that is gone has beaten its last.
            let before = boottime_ns()?;
            let last = last_beat()?;
            let kills = oom_kills()?;
            let stalls = stalls()?;
            seen.look(before, boottime_ns()?, last, kills, stalls);
            // Not `at`: the reads can have been kept waiting.
            let seen_at = Some(begun.elapsed());
            if runs {
                known = now.lines().map(str::to_owned).collect();
                beat = last;
            } else if restart.gone.is_none() {
                restart.gone = seen_at;
                beat = last;
            } else if last > beat && restart.beat.is_none() {
                restart.beat = seen_at;
                seen.next_beats();
            }
            if !runs && restart.process.is_none() && now.lines().any(|p| !known.contains(p)) {
                restart.process = seen_at;
            }
            if seen.is_over() || at >= time + BACK {
                return Ok((restart, seen));
            }
            sleep(Duration::from_millis(100));
        }
    });
    let (mut asked, mut opened, mut first_opened) = (0, 0, None);
    while !watch.is_finished() {
        asked += 1;
        if service.agent.opens_the_secret()? {
            opened += 1;
            first_opened.get_or_insert(begun.elapsed());
        }
        sleep(Duration::from_millis(100));
    }
    let watched = watch.join().expect("the watching thread");
    load.join().expect("the loading thread")?;
    let kills = oom_kills()? - kills;
    let (restart, seen) = watched
        .with_context(|| format!("no heartbeat; the agent opened the secret {opened} times"))?;
    let line = format!(
        "{kills} processes killed in {time:?}, the first after {:.1?}, then at most {:.1?} without \
         one, and {:.1?} without an allocation that waited; longest time between two looks {:.1?}; \
         daemon to be killed after {kill_after:?}: {restart:.1?}; oldest heartbeat {:.1?}, \
         after the first one of the next daemon {:.1?}; \
         the agent opened the secret {opened} of {asked} times, first after {first_opened:.1?}",
        seen.full, seen.no_kill, seen.not_full, seen.pause, seen.oldest, seen.next
    );
    println!("{line}");
    println!(
        "watchdog: {}; the service's cgroup: {} MB, waited: {}",
        watchdog_passes(since.as_secs())?,
        cgroup_mb().unwrap_or(0),
        waited()
    );
    Ok(Round {
        restart,
        stayed_full: seen.stayed_full(),
        oldest: seen.oldest,
        next: seen.next,
        opened,
        ended_alone: restart
            .gone
            .is_some_and(|gone| kill_after.is_none_or(|t| gone < t)),
        line,
    })
}

/// Memory charged to the service's cgroup, in MB.
fn cgroup_mb() -> Result<u64> {
    let bytes = fs::read_to_string(cgroup()?.join("memory.current"))?;
    Ok(bytes.trim().parse::<u64>()? >> 20)
}

/// How long something in the service's cgroup waited, and for what, since the
/// cgroup was made (with a daemon, unless a process of the last one is left),
/// and how long the host kept a CPU from this guest since boot.
fn waited() -> String {
    // Not every kernel counts it for each cgroup.
    let total = |what: &str| -> Option<u64> {
        let text = fs::read_to_string(cgroup().ok()?.join(format!("{what}.pressure"))).ok()?;
        text.lines().next()?.rsplit("total=").next()?.parse().ok()
    };
    let mut out = String::new();
    for what in ["cpu", "io", "memory"] {
        let seconds = total(what).map(|us| us as f64 / 1e6);
        out += &format!("{what} {seconds:.1?} s, ");
    }
    let stat = fs::read_to_string("/proc/stat").unwrap_or_default();
    let cpu = stat.lines().next().unwrap_or_default();
    let stolen = cpu.split_whitespace().nth(8).unwrap_or_default();
    format!("{out}stolen from the guest {stolen} ticks")
}

/// Charges [`CACHE_MB`] of page cache to the service's cgroup, as days of
/// event store and file scans do: more than `MemoryMin=` keeps.
fn grow_cache() -> Result<()> {
    let before = cgroup_mb()?;
    let script = format!(
        "echo $$ > {}/cgroup.procs && head -c {CACHE_MB}M /dev/urandom > {WORK}/cache && \
         sync {WORK}/cache",
        cgroup()?.display()
    );
    let status = Command::new("sh").args(["-c", &script]).status()?;
    ensure!(status.success(), "filling the page cache: {status}");
    let now = cgroup_mb()?;
    println!("page cache: the cgroup went from {before} to {now} MB");
    ensure!(now > KEPT_MB, "still less than MemoryMin= keeps");
    Ok(())
}

/// What a tagged process may not open for writing, in the service's cgroup and
/// in its slice: each of them can freeze, end or starve the daemon.
const CONTROLS: [&str; 4] = ["cgroup.freeze", "cgroup.kill", "memory.max", "memory.min"];

/// The slice is guarded like the service in it. An agent cannot open its
/// control files, and when somebody else freezes it, the installed watchdog,
/// which is in another slice, thaws it before enforcement stops.
fn slice_is_guarded() -> Result<()> {
    let service = cgroup()?;
    let slice = service.parent().context("the service has no slice")?;
    for dir in [slice, &service] {
        for file in CONTROLS {
            let path = dir.join(file).display().to_string();
            let (_, root) = fsop_abs("/bin/sh", "write_open", &path, "")?;
            let (_, agent) = fsop_abs(AGENT, "write_open", &path, "")?;
            println!("{path}: errno {root} for root, {agent} for the agent");
            ensure!(
                root == 0 && agent == libc::EPERM,
                "{path}: errno {root} for root, {agent} for the agent"
            );
        }
    }
    let freeze = slice.join("cgroup.freeze");
    let begun = Instant::now();
    fs::write(&freeze, "1")?;
    let mut oldest = 0f64;
    let thawed = wait_until("the slice to be thawed", Duration::from_secs(60), || {
        let age = heartbeat_age().unwrap_or(f64::INFINITY);
        oldest = oldest.max(age);
        age < 2.0 && begun.elapsed() > Duration::from_secs(5)
    });
    let left = fs::read_to_string(&freeze)?;
    fs::write(&freeze, "0")?;
    println!(
        "{} frozen: {thawed:?} after {:?}, oldest heartbeat {oldest:.1} s",
        slice.display(),
        begun.elapsed()
    );
    thawed?;
    ensure!(left.trim() == "0", "it beats, but the slice is frozen");
    ensure!(
        oldest > 2.5 && oldest < 30.0,
        "oldest heartbeat {oldest:.1} s"
    );
    Ok(())
}

/// How the watchdog's passes ended since `since` (seconds since 1970).
fn watchdog_passes(since: u64) -> Result<String> {
    let out = Command::new("journalctl")
        .args(["--no-pager", "-o", "cat", "-u", "trueroot-watchdog.service"])
        .args(["--since", &format!("@{since}")])
        .output()?;
    let log = String::from_utf8_lossy(&out.stdout);
    let done = log.lines().filter(|l| l.starts_with("Finished ")).count();
    let failed: Vec<_> = log
        .lines()
        .filter(|l| l.contains("Failed with result"))
        .collect();
    Ok(format!("{done} finished, failed: {failed:?}"))
}

/// While the host has no memory left, a daemon that runs is not killed, goes on
/// beating, and refuses the agent the file all the while, also when its cgroup
/// holds more page cache than `MemoryMin=` keeps. Its scan worker, which reads
/// the files of strangers, does not share its protection.
pub(super) fn host_oom_spares_the_daemon(ctx: &Ctx) -> Result<()> {
    let mut service = Service::install(ctx, Duration::from_secs(900))?;
    let daemon = unit_pid("daemon").context("the unit has no daemon")?;
    let mut worker = None;
    wait_until("a scan worker", Duration::from_secs(30), || {
        worker = unit_pid("scan-worker");
        worker.is_some()
    })?;
    let worker = worker.context("no scan worker")?;
    let (daemon_adj, worker_adj) = (oom_score_adj(daemon)?, oom_score_adj(worker)?);
    println!(
        "daemon {daemon}: {} MB, oom_score_adj {daemon_adj}; scan worker {worker}: {} MB, \
         oom_score_adj {worker_adj}; their cgroup: {} MB",
        rss_mb(daemon),
        rss_mb(worker),
        cgroup_mb()?,
    );
    ensure!(
        rss_mb(daemon) > (HOG_BYTES >> 20) as u64,
        "the daemon is not the largest process"
    );
    // It ends whole cgroups, by rules of its own.
    let oomd = unit_is("is-active", "systemd-oomd.service")?;
    println!("systemd-oomd is active: {oomd}");
    ensure!(
        (daemon_adj, worker_adj) == (PROTECTED, 0),
        "oom_score_adj of the daemon {daemon_adj}, of a scan worker {worker_adj}"
    );
    ensure_memory_kept(&fs::read_to_string(UNITS[0])?)?;
    // Needs no full memory: a round that fails must not hide it.
    slice_is_guarded()?;

    for cache in [false, true] {
        if cache {
            grow_cache()?;
        }
        let round = under_pressure(&mut service, None)?;
        ensure!(
            round.restart.gone.is_none() && alive(daemon),
            "the kernel killed the daemon: {}",
            round.line
        );
        round.ensure_enforced()?;
    }
    Ok(())
}

/// What `docs/limitations.md` promises nothing for ("A host that runs out of
/// memory"), as numbers: how long a daemon stays away that is ended by
/// something else while the memory is full, and how a running one does when its
/// unit holds more than `MemoryMin=` keeps. It fails when no daemon comes back
/// at all, or the one that does never finishes loading or lets the agent have
/// its file, not when one comes back late. One that has come back may not go
/// silent for [`TIMEOUT`] again, however long it takes to load.
pub(super) fn host_oom_restart_reported(ctx: &Ctx) -> Result<()> {
    let mut service = Service::install(ctx, Duration::from_secs(2400))?;
    let mut silent = Vec::new();
    let mut round = |what: &str, kill_after| -> Result<()> {
        println!("== {what}");
        let round = under_pressure(&mut service, kill_after)?;
        let gone = round.restart.gone;
        ensure!(
            kill_after.is_none_or(|t| gone.is_some_and(|g| g >= t)),
            "the daemon was gone before it was to be killed: {}",
            round.line
        );
        ensure!(
            round.opened == 0 || round.oldest >= TIMEOUT,
            "the agent opened the secret, and no heartbeat was late: {}",
            round.line
        );
        if gone.is_some() && round.next.is_none_or(|n| n >= TIMEOUT) {
            silent.push(format!("{what}: {}", round.line));
        }
        // Whichever daemon it is by now.
        wait_until("a daemon that beats", BACK, || {
            heartbeat_age().is_ok_and(|age| age < 5.0)
        })?;
        if let (None, Some(gone)) = (kill_after, gone) {
            println!("== {what}: the daemon ended after {gone:.1?}, not by this test");
        }
        let enforced = match round.ensure_enforced() {
            Ok(()) => "enforced throughout",
            Err(_) => "ENFORCEMENT STOPPED",
        };
        // It beats before it attaches the programs that refuse: until then those
        // of the last one answer, or none, if the watchdog has removed them. It
        // writes its status once its own are attached.
        let daemon: u32 = property("MainPID")?.parse()?;
        ctx.wait_status(daemon, BACK).with_context(|| {
            format!(
                "{what}: {enforced}; the daemon beats, but does not finish loading: {}",
                round.line
            )
        })?;
        let loaded = Instant::now();
        while service.agent.opens_the_secret()? {
            ensure!(
                loaded.elapsed() < BACK,
                "{what}: {enforced}; the daemon has loaded, but the agent is NOT refused: {}",
                round.line
            );
            sleep(Duration::from_millis(100));
        }
        println!(
            "== {what}: {enforced}; the agent is refused {:.1?} after the daemon had loaded",
            loaded.elapsed()
        );
        sleep(Duration::from_secs(10));
        ensure!(
            unit_pid("daemon") == Some(daemon) && heartbeat_age()? < 5.0,
            "{what}: the daemon had loaded, and is gone or silent 10 s later: {}",
            round.line
        );
        Ok(())
    };
    let early = Some(Duration::from_secs(10));
    round("SIGKILL", early)?;
    let left = LeftBehind::start(LEFT_BYTES)?;
    round("SIGKILL, a process left behind", early)?;
    grow_cache()?;
    // Later, so that the kernel has had time to take the cache back.
    round("SIGKILL, and page cache", Some(Duration::from_secs(45)))?;
    ensure!(left.is_there()?, "the process that was to stay is gone");
    drop(left);
    let more = LeftBehind::start((KEPT_MB as usize) << 20)?;
    round("more in the unit than is kept", None)?;
    ensure!(more.is_there()?, "the process that was to stay is gone");
    ensure!(
        silent.is_empty(),
        "a daemon that had come back went silent:\n{}",
        silent.join("\n")
    );
    Ok(())
}

/// The rounds of [`host_oom_daemon_is_back_in_time`].
#[derive(Default)]
struct Rounds {
    full: usize,
    void: usize,
    late: Vec<String>,
}

impl Rounds {
    /// Takes one up. An error when another one would change nothing.
    fn add(&mut self, round: &Round) -> Result<()> {
        if round.counts()? {
            self.full += 1;
            if let Err(e) = round.ensure_enforced() {
                self.late.push(format!("{e}"));
            }
            return Ok(());
        }
        self.void += 1;
        if self.void > VOID {
            // The late ones were the daemon's fault, whatever these lack.
            self.ensure_in_time()?;
            round.ensure_full()?;
        }
        Ok(())
    }

    fn ensure_in_time(&self) -> Result<()> {
        ensure!(
            self.late.is_empty(),
            "too late in {} of {} rounds:\n{}",
            self.late.len(),
            self.full,
            self.late.join("\n")
        );
        Ok(())
    }
}

/// A daemon that something ends while the memory is full: the next one beats
/// before enforcement stops. PID 1 starts it, and without memory of its own
/// (`MemoryMin=` of `init.scope`) it first waits for the pages of its program,
/// which the kernel takes as fast as it reads them. Every round is run, so that
/// a failure says how many were late.
pub(super) fn host_oom_daemon_is_back_in_time(ctx: &Ctx) -> Result<()> {
    let mut service = Service::install(ctx, Duration::from_secs(1800))?;
    let mut rounds = Rounds::default();
    while rounds.full < KILLS {
        // A crash after others waits longer for its restart. By hand, so that
        // each round is a first one.
        let status = Command::new("systemctl")
            .args(["restart", "trueroot.service"])
            .status()?;
        ensure!(status.success(), "systemctl restart: {status}");
        ctx.wait_status(property("MainPID")?.parse()?, BACK)?;
        wait_until("the agent to be refused", BACK, || {
            service.agent.opens_the_secret().is_ok_and(|opened| !opened)
        })?;
        let round = full_for(TIMEOUT * 3, &mut service, Some(Duration::from_secs(10)))?;
        let Restart { gone, beat, .. } = round.restart;
        let away = beat.zip(gone).map(|(beat, gone)| beat.saturating_sub(gone));
        println!(
            "== away for {away:.1?}, memory full: {}, PID 1's scope: {}",
            round.stayed_full,
            init_scope()
        );
        rounds.add(&round)?;
        // The next restart needs one that runs.
        wait_until("a daemon that beats", BACK, || {
            heartbeat_age().is_ok_and(|age| age < 5.0)
        })?;
    }
    rounds.ensure_in_time()
}

/// What PID 1's cgroup holds and is kept, in KB.
fn init_scope() -> String {
    let scope = Path::new(CGROUPS).join("init.scope");
    let read = |file: &str| fs::read_to_string(scope.join(file)).unwrap_or_default();
    let kb = |bytes: &str| bytes.trim().parse::<u64>().map_or(0, |b| b / 1024);
    let stat = read("memory.stat");
    let stat: Vec<_> = stat
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter(|(key, _)| ["anon", "file", "kernel", "file_mapped"].contains(key))
        .map(|(key, bytes)| format!("{key} {}", kb(bytes)))
        .collect();
    format!(
        "min {}, current {}, {}",
        kb(&read("memory.min")),
        kb(&read("memory.current")),
        stat.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1_000_000_000;
    /// The load begins this long after boot.
    const T0: u64 = 1000 * S;

    impl Watch {
        /// A look that takes no time, and sees no allocation wait.
        fn at(&mut self, now: u64, beat: u64, kills: u64) {
            self.look(now, now, beat, kills, 0);
        }
    }

    /// Watched for `seconds`, ten times a second, a daemon beating and a
    /// process ended once a second.
    fn watched_for(seconds: u64) -> Watch {
        let mut w = Watch::new(T0, LONG, T0, 0);
        for i in 1..=seconds * 10 {
            w.at(T0 + i * S / 10, T0 + i / 10 * S, i / 10);
        }
        w
    }

    #[test]
    fn nothing_is_late_in_a_steady_round() {
        let mut w = watched_for(180);
        assert!(w.is_over() && w.stayed_full(), "{:?}", w.no_kill);
        assert!(w.no_kill < Duration::from_millis(1500), "{:?}", w.no_kill);
        assert!(w.oldest <= Duration::from_secs(1), "{:?}", w.oldest);
        assert_eq!(w.pause, Duration::from_millis(100));
        // After the load, while the next daemon is waited for.
        w.at(T0 + 235 * S, T0 + 180 * S, 180);
        assert!(w.stayed_full(), "{:?}", w.no_kill);
        assert_eq!(w.oldest, Duration::from_secs(55));
    }

    #[test]
    fn a_pause_across_the_end_of_the_load_is_counted() {
        let mut w = watched_for(140);
        // All is well again by the time it looks.
        w.at(T0 + 181 * S, T0 + 181 * S, 200);
        assert!(w.is_over());
        assert!(w.oldest >= Duration::from_secs(40), "{:?}", w.oldest);
        assert!(w.no_kill >= Duration::from_secs(40), "{:?}", w.no_kill);
        assert!(!w.stayed_full());
        assert_eq!(w.pause, Duration::from_secs(41));
    }

    #[test]
    fn a_stall_across_the_end_of_the_load_is_counted() {
        let mut w = watched_for(175);
        for i in 1751..=2100 {
            w.at(T0 + i * S / 10, T0 + 175 * S, 175);
            assert!(!w.is_over(), "at {} s", i / 10);
        }
        w.at(T0 + 2101 * S / 10, T0 + 210 * S, 175);
        assert!(w.is_over());
        assert!(w.oldest >= Duration::from_secs(35), "{:?}", w.oldest);
    }

    #[test]
    fn a_beat_during_a_pause_does_not_hide_how_late_it_was() {
        let mut w = watched_for(100);
        w.at(T0 + 125 * S, T0 + 100 * S, 125);
        w.at(T0 + 135 * S, T0 + 135 * S, 135);
        assert_eq!(w.oldest, Duration::from_secs(35));
    }

    #[test]
    fn a_kill_early_in_a_pause_does_not_hide_the_time_after_it() {
        let mut w = watched_for(100);
        // One process is ended at 101 s, the next at 134 s.
        w.at(T0 + 125 * S, T0 + 125 * S, 101);
        w.at(T0 + 135 * S, T0 + 135 * S, 102);
        assert!(w.no_kill >= Duration::from_secs(33), "{:?}", w.no_kill);
        assert!(!w.stayed_full());
    }

    #[test]
    fn a_pause_after_the_counter_was_read_does_not_hide_a_kill_in_it() {
        let mut w = watched_for(100);
        // It reads the counter at 100.1 s and the clock at 120.1 s. One process
        // is ended just after the first, the next at 140 s.
        w.look(T0 + 1001 * S / 10, T0 + 1201 * S / 10, T0 + 100 * S, 100, 0);
        w.at(T0 + 1202 * S / 10, T0 + 120 * S, 101);
        w.at(T0 + 140 * S, T0 + 140 * S, 102);
        assert!(
            w.no_kill >= Duration::from_millis(39_800),
            "{:?}",
            w.no_kill
        );
        assert!(!w.stayed_full());
    }

    #[test]
    fn a_beat_written_late_is_as_old_as_the_one_before_it() {
        let mut w = watched_for(100);
        w.at(T0 + 103 * S, T0 + 100 * S, 103);
        // The daemon reads the clock at 116 s and writes that at 131 s. Until
        // then the kernel goes by the beat of 100 s, and nobody looks.
        w.at(T0 + 131 * S, T0 + 116 * S, 131);
        assert!(w.oldest >= Duration::from_secs(31), "{:?}", w.oldest);
    }

    #[test]
    fn a_daemon_that_goes_silent_is_told_from_one_that_comes_late() {
        let mut w = watched_for(10);
        assert_eq!(w.next, None);
        w.at(T0 + 70 * S, T0 + 70 * S, 70);
        w.next_beats();
        assert_eq!(w.oldest, Duration::from_secs(60));
        w.at(T0 + 71 * S, T0 + 71 * S, 71);
        assert_eq!(w.next, Some(Duration::from_secs(1)));
        w.at(T0 + 111 * S, T0 + 111 * S, 111);
        assert_eq!(w.next, Some(Duration::from_secs(40)));
        assert_eq!(w.oldest, Duration::from_secs(60));
    }

    fn round(stayed_full: bool, opened: u32, ended_alone: bool) -> Round {
        Round {
            restart: Restart::default(),
            stayed_full,
            oldest: Duration::ZERO,
            next: None,
            opened,
            ended_alone,
            line: "numbers".into(),
        }
    }

    #[test]
    fn a_round_without_a_full_memory_says_that_it_shows_nothing() {
        let r = round(false, 0, false);
        assert!(!r.counts().unwrap());
        let e = r.ensure_full().unwrap_err().to_string();
        assert!(e.starts_with("CONDITION NOT MET"), "{e}");
    }

    #[test]
    fn a_memory_that_was_not_full_does_not_excuse_the_daemon() {
        for r in [round(false, 1, false), round(false, 0, true)] {
            // Not another try, and not a condition that was not met.
            assert!(r.counts().is_err());
            let e = r.ensure_full().unwrap_err().to_string();
            assert!(!e.contains("CONDITION NOT MET"), "{e}");
        }
    }

    #[test]
    fn a_round_with_a_full_memory_counts_whatever_the_daemon_did() {
        for r in [round(true, 0, false), round(true, 1, true)] {
            assert!(r.counts().unwrap());
            r.ensure_full().unwrap();
        }
    }

    #[test]
    fn two_rounds_may_be_void_and_a_third_is_a_condition_not_met() {
        let mut rounds = Rounds::default();
        for _ in 0..VOID {
            rounds.add(&round(false, 0, false)).unwrap();
        }
        let e = rounds.add(&round(false, 0, false)).unwrap_err().to_string();
        assert!(e.starts_with("CONDITION NOT MET"), "{e}");
        assert_eq!(rounds.full, 0);
    }

    #[test]
    fn an_agent_that_got_through_is_not_a_void_round() {
        for r in [round(false, 1, false), round(false, 0, true)] {
            let mut rounds = Rounds::default();
            assert!(rounds.add(&r).is_err());
            assert_eq!(rounds.void, 0);
        }
    }

    #[test]
    fn void_rounds_do_not_hide_the_late_ones() {
        let mut rounds = Rounds::default();
        rounds.add(&round(true, 1, false)).unwrap();
        for _ in 0..VOID {
            rounds.add(&round(false, 0, false)).unwrap();
        }
        let e = rounds.add(&round(false, 0, false)).unwrap_err().to_string();
        assert!(e.starts_with("too late in 1 of 1 rounds"), "{e}");
    }

    #[test]
    fn a_memory_that_never_fills_is_not_full() {
        let mut w = Watch::new(T0, LONG, T0, 7);
        w.at(T0 + 181 * S, T0 + 181 * S, 7);
        assert!(w.full.is_none() && !w.stayed_full());
    }

    /// 40 s with a kill a second, then none for 136 s, as in a run where the
    /// kernel went on taking pages from one process for another.
    fn no_kill_for_136_s(stalls: impl Fn(u64) -> u64) -> Watch {
        let mut w = watched_for(40);
        for i in 401..=1760 {
            let now = T0 + i * S / 10;
            w.look(now, now, now, 40, stalls(i));
        }
        for i in 1761..=1800 {
            let now = T0 + i * S / 10;
            w.look(now, now, now, 40 + i - 1760, stalls(i));
        }
        assert!(w.is_over());
        w
    }

    #[test]
    fn a_memory_is_full_without_kills_while_allocations_wait() {
        assert!(no_kill_for_136_s(|i| i).stayed_full());
    }

    #[test]
    fn a_memory_with_neither_kills_nor_allocations_that_wait_is_not_full() {
        assert!(!no_kill_for_136_s(|_| 0).stayed_full());
        // Some more at the end do not make up for it.
        assert!(!no_kill_for_136_s(|i| i.saturating_sub(1760)).stayed_full());
    }
}
