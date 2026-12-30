//! Task 15 scenarios: the rows of `docs/failure-table.md` that no earlier
//! task proves. An OOM-killed daemon, root removing the link pins, and a
//! full store disk.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use jiff::{ToSpan, civil::Date};
use trueroot::heartbeat;
use trueroot::loader::pinned_link_id;
use trueroot_events::{CoverageStatus, Tamper};

use super::Scenario;
use super::coverage::{coverage, is_coverage};
use super::ecs::{Owner, beating, status_cli, wait_status_where};
use super::loader::{NO_DROP_WINDOW, READY, entries, fresh, links_dir, print_log, settle};
use super::policy::{agent_opens_canary, begin, end, remove_dir, rule_id};
use crate::ctx::{CONFIG_PATH, Ctx, TRUEROOT_BIN, write_file};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "agent_oom_same_as_crash",
        distros: &[],
        run: agent_oom_same_as_crash,
    },
    Scenario {
        name: "crash_loop_backs_off",
        distros: &[],
        run: crash_loop_backs_off,
    },
    Scenario {
        name: "root_tamper_unpin_detected",
        distros: &[],
        run: root_tamper_unpin_detected,
    },
    Scenario {
        name: "store_disk_full_keeps_running",
        distros: &[],
        run: store_disk_full_keeps_running,
    },
    Scenario {
        name: "store_failed_at_start_recovers",
        distros: &[],
        run: store_failed_at_start_recovers,
    },
    Scenario {
        name: "store_damaged_after_open_recovers",
        distros: &[],
        run: store_damaged_after_open_recovers,
    },
    Scenario {
        name: "store_deleted_recovers",
        distros: &[],
        run: store_deleted_recovers,
    },
    Scenario {
        name: "store_day_that_stays_stops_nothing",
        distros: &[],
        run: store_day_that_stays_stops_nothing,
    },
    Scenario {
        name: "explain_names_a_store_full_before_the_alert",
        distros: &[],
        run: explain_names_a_store_full_before_the_alert,
    },
];

/// A coverage event must appear this soon after its cause.
const WITHIN: Duration = Duration::from_secs(10);

/// Runs `cmd args` to completion; its trimmed stdout, or an error with its
/// stderr when it exits non-zero.
fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {cmd} {args:?}"))?;
    ensure!(
        out.status.success(),
        "{cmd} {args:?} exited {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

pub(super) fn alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// The lowest trueroot program count seen while sampling for `window`,
/// starting at once, and the number of samples.
fn min_count_over(ctx: &Ctx, window: Duration) -> (usize, usize) {
    let start = Instant::now();
    let (mut min, mut samples) = (usize::MAX, 0usize);
    while start.elapsed() < window {
        min = min.min(ctx.trueroot_prog_count());
        samples += 1;
        sleep(Duration::from_millis(50));
    }
    (min, samples)
}

/// Samples the trueroot program count every 10 ms on its own thread until
/// [`Sampler::stop`].
struct Sampler {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<(usize, usize)>,
}

impl Sampler {
    fn start(ctx: &Ctx) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = Arc::clone(&stop);
            let distro = ctx.distro.clone();
            thread::spawn(move || {
                let c = Ctx::new(&distro);
                let (mut min, mut samples) = (usize::MAX, 0usize);
                while !stop.load(Ordering::Relaxed) {
                    min = min.min(c.trueroot_prog_count());
                    samples += 1;
                    sleep(Duration::from_millis(10));
                }
                (min, samples)
            })
        };
        Self { stop, thread }
    }

    /// (lowest count, samples).
    fn stop(self) -> Result<(usize, usize)> {
        self.stop.store(true, Ordering::Relaxed);
        self.thread
            .join()
            .map_err(|_| anyhow::anyhow!("sampler panicked"))
    }
}

// ---------------------------------------------------------------------------
// agent_oom_same_as_crash

const OOM_UNIT: &str = "trueroot-vmtest-oom";
/// The balloon starts 3 s after the daemon does (`BALLOON_DELAY`); the
/// memcg OOM kill follows within a second. Headroom for slow legs.
const OOM_WITHIN: Duration = Duration::from_secs(60);
/// What the daemon logs before its balloon takes the first block.
const BALLOON_BEGINS: &str = "--test-alloc-balloon: allocating";

/// The transient systemd unit the daemon runs in. Dropping it stops the unit
/// and forgets its failed state, so the next run can reuse the name.
struct Unit(&'static str);

impl Unit {
    fn clear(name: &str) {
        for verb in ["stop", "reset-failed"] {
            let _ = Command::new("systemctl")
                .args([verb, name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    fn property(&self, name: &str) -> Result<String> {
        run("systemctl", &["show", "-p", name, "--value", self.0])
    }

    /// The unit's last journal lines, for failure messages.
    fn journal(&self) -> String {
        run(
            "journalctl",
            &["-u", self.0, "--no-pager", "-o", "cat", "-n", "30"],
        )
        .unwrap_or_else(|e| format!("(journal unavailable: {e:#})"))
    }
}

impl Drop for Unit {
    fn drop(&mut self) {
        Self::clear(self.0);
    }
}

/// What the kernel counts for the memory of the unit, and the state of its
/// daemon. Taken while the daemon runs: the cgroup goes with it.
struct Usage {
    state: String,
    current: String,
    events: String,
    stat: String,
}

impl Usage {
    /// The lines of `memory.stat` that tell a kill that is due from reclaim
    /// that goes on.
    const STAT: [&str; 5] = [
        "anon",
        "file",
        "workingset_refault_file",
        "pgscan",
        "pgsteal",
    ];

    fn read(cgroup: &Path, pid: u32) -> Result<Self> {
        let read = |path: PathBuf| {
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))
        };
        let process = read(format!("/proc/{pid}/stat").into())?;
        Ok(Self {
            state: process
                .rsplit(')')
                .next()
                .and_then(|rest| rest.split_whitespace().next())
                .context("no state in /proc/PID/stat")?
                .to_owned(),
            current: read(cgroup.join("memory.current"))?,
            events: read(cgroup.join("memory.events"))?,
            stat: read(cgroup.join("memory.stat"))?,
        })
    }

    /// The value of `key` in the text of `memory.events` or `memory.stat`.
    fn value(text: &str, key: &str) -> Result<u64> {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
            .with_context(|| format!("the kernel gives no {key}"))?
            .parse()
            .with_context(|| format!("parsing {key}"))
    }
}

impl fmt::Display for Usage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "state {}; memory.current {}; memory.events {}; memory.stat",
            self.state,
            self.current.trim(),
            self.events.trim().replace('\n', " ")
        )?;
        self.stat
            .lines()
            .filter(|l| l.split(' ').next().is_some_and(|k| Self::STAT.contains(&k)))
            .try_for_each(|l| write!(f, " {l}"))
    }
}

/// The daemon runs in a transient unit with `MemoryMax=256M` (no swap) and
/// `--test-alloc-balloon`; the cgroup's OOM killer ends it, and every
/// program must stay attached, as after `kill -9` (`links_survive_sigkill`).
/// The balloon must be what ends it, so the start has to stay clear of the
/// cap: with transparent huge pages (the default on alma9 and debian13) a
/// start can need more than 128M, and a 128M unit was at times OOM-killed
/// while loading, before any status.
///
/// The test reads the program file before the start. A file's pages count
/// towards the unit that brings them into memory, and after a fresh boot that
/// would be this one. The kill then at times came later than `OOM_WITHIN`.
/// Read by the test first, they are not the unit's, and the kill comes when
/// the balloon reaches the cap. What is tested here is what a kill leaves
/// attached, not how long one takes to come.
fn agent_oom_same_as_crash(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let _panic = PanicOnOom::confine()?;
    // Defaults: an earlier scenario's config must not leak into this run.
    // `write_file` creates /etc/trueroot: run alone on a fresh VM, no earlier
    // scenario has.
    write_file(Path::new(CONFIG_PATH), "").with_context(|| format!("writing {CONFIG_PATH}"))?;
    Unit::clear(OOM_UNIT);
    let program = fs::read(TRUEROOT_BIN)
        .with_context(|| format!("the test could not read {TRUEROOT_BIN} before the start"))?
        .len() as u64;
    run(
        "systemd-run",
        &[
            "--unit",
            OOM_UNIT,
            "-p",
            "MemoryMax=256M",
            "-p",
            "MemorySwapMax=0",
            TRUEROOT_BIN,
            "daemon",
            "--config",
            CONFIG_PATH,
            "--test-alloc-balloon",
        ],
    )?;
    let unit = Unit(OOM_UNIT);
    let pid: u32 = unit
        .property("MainPID")?
        .parse()
        .context("parsing MainPID")?;
    ensure!(
        pid > 0,
        "{OOM_UNIT} has no main process\n{}",
        unit.journal()
    );
    let cgroup =
        Path::new("/sys/fs/cgroup").join(unit.property("ControlGroup")?.trim_start_matches('/'));
    ctx.wait_status(pid, READY)
        .with_context(|| unit.journal())?;
    let ready = Instant::now();
    let at_ready = Usage::read(&cgroup, pid).with_context(|| unit.journal())?;
    // Taken before the journal: without the balloon's line in it, only the
    // start can have reached the cap.
    ensure!(
        Usage::value(&at_ready.events, "max")? == 0 || unit.journal().contains(BALLOON_BEGINS),
        "the start reached the cap before the balloon did, so the balloon is not what is \
         tested here; when ready: {at_ready}\n{}",
        unit.journal()
    );
    let held = Usage::value(&at_ready.stat, "file")?;
    let before = ctx.trueroot_prog_count();
    ensure!(
        alive(pid),
        "daemon {pid} died before the programs were counted\n{}",
        unit.journal()
    );
    ensure!(
        before > 0,
        "no trueroot programs loaded before the OOM kill"
    );

    let deadline = Instant::now() + OOM_WITHIN;
    let mut last = None;
    while alive(pid) {
        last = Usage::read(&cgroup, pid).ok().or(last);
        ensure!(
            Instant::now() < deadline,
            "daemon {pid} still alive {OOM_WITHIN:?} after start: no OOM kill{}\n\
             when ready: {at_ready}\nnow: {}",
            if held > program / 2 {
                format!(
                    "\nThe set-up of the test did not hold: the unit had {held} bytes of file \
                     pages when ready, and the program file has {program}. The test reads that \
                     file before the start to keep its pages out of the unit."
                )
            } else {
                String::new()
            },
            last.as_ref().unwrap_or(&at_ready)
        );
        sleep(Duration::from_millis(10));
    }
    println!(
        "gone {:.1?} after it was ready\nwhen ready: {at_ready}\nlast look: {}",
        ready.elapsed(),
        last.as_ref().unwrap_or(&at_ready)
    );
    let (min, samples) = min_count_over(ctx, NO_DROP_WINDOW);
    let result = unit.property("Result")?;
    println!(
        "unit Result: {result}; prog count before the OOM kill: {before}; \
         min over {samples} samples in {NO_DROP_WINDOW:?} after it: {min}"
    );
    ensure!(
        result == "oom-kill",
        "unit Result {result:?}, want oom-kill\n{}",
        unit.journal()
    );
    ensure!(
        min == before,
        "trueroot program count fell from {before} to {min} after the OOM kill"
    );
    drop(unit);
    fresh()?;
    let after = settle(ctx, |n| n == 0);
    ensure!(
        after == 0,
        "{after} programs still loaded after removing every pin"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// crash_loop_backs_off

const LOOP_UNIT: &str = "trueroot-vmtest-loop.service";
const SHIPPED_UNIT: &str = include_str!("../../../../packaging/systemd/trueroot.service");
/// Past the default start limit (5 starts in 10 s).
const LOOP_RESTARTS: u32 = 6;

/// Without a growing delay the restarts take about 1 s each; with it, about
/// 25 s together.
const LOOP_SLOWER_THAN: Duration = Duration::from_secs(20);

/// Removes the unit file when dropped, which must be after its [`Unit`], and
/// the shipped unit's slice, which has no file here.
struct UnitFile<'a>(&'a Path);

impl Drop for UnitFile<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
        let _ = run("systemctl", &["stop", "trueroot.slice"]);
        let _ = run("systemctl", &["daemon-reload"]);
    }
}

pub(super) const SHIPPED_AS: &str = "trueroot-vmtest-shipped.service";
const SHIPPED_FILE: &str = "/run/systemd/system/trueroot-vmtest-shipped.service";

/// The daemon in the shipped unit, not one word of it changed but its name.
pub(super) struct ShippedUnit {
    // Dropped in this order.
    unit: Unit,
    _file: UnitFile<'static>,
}

impl ShippedUnit {
    /// After [`Ctx::prepare_daemon`].
    pub(super) fn start() -> Result<Self> {
        Unit::clear(SHIPPED_AS);
        let path = Path::new(SHIPPED_FILE);
        let file = UnitFile(path);
        write_file(path, SHIPPED_UNIT)?;
        run("systemctl", &["daemon-reload"])?;
        let unit = Unit(SHIPPED_AS);
        run("systemctl", &["start", SHIPPED_AS])?;
        Ok(Self { unit, _file: file })
    }

    pub(super) fn pid(&self) -> Result<u32> {
        let pid = self.unit.property("MainPID")?.parse()?;
        ensure!(pid > 0, "no main process");
        Ok(pid)
    }

    pub(super) fn journal(&self) -> String {
        self.unit.journal()
    }
}

/// The shipped unit, with a main process that fails at once, is still being
/// restarted after more failures than systemd's default start limit allows,
/// more and more slowly where systemd knows `RestartSteps=` (254).
/// `MemoryMax=`, `MemoryMin=` and `OOMScoreAdjust=` are in force as shipped.
fn crash_loop_backs_off(_ctx: &Ctx) -> Result<()> {
    let exec = SHIPPED_UNIT
        .lines()
        .find(|l| l.starts_with("ExecStart="))
        .context("the shipped unit has no ExecStart=")?;
    let path = Path::new("/run/systemd/system").join(LOOP_UNIT);
    let file = UnitFile(&path);
    Unit::clear(LOOP_UNIT);
    // An unknown option is refused before anything is loaded.
    let failing = format!("ExecStart={TRUEROOT_BIN} daemon --no-such-option");
    write_file(&path, &SHIPPED_UNIT.replace(exec, &failing))?;
    run("systemctl", &["daemon-reload"])?;
    let unit = Unit(LOOP_UNIT);
    run("systemctl", &["start", LOOP_UNIT])?;

    let version = run("systemctl", &["--version"])?;
    let version: u32 = version
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|v| v.parse().ok())
        .with_context(|| format!("no systemd version in {version:?}"))?;
    // 1 s, then up to 15 s in 6 steps: 6 restarts take about 25 s.
    let start = Instant::now();
    let deadline = start + Duration::from_secs(120);
    let restarts = loop {
        let state = unit.property("ActiveState")?;
        ensure!(
            state != "failed",
            "the unit gave up: {state}\n{}",
            unit.journal()
        );
        let n: u32 = unit.property("NRestarts")?.parse()?;
        if n >= LOOP_RESTARTS {
            break n;
        }
        ensure!(
            Instant::now() < deadline,
            "only {n} restarts\n{}",
            unit.journal()
        );
        sleep(Duration::from_millis(200));
    };
    let took = start.elapsed();
    let (memory, kept) = (unit.property("MemoryMax")?, unit.property("MemoryMin")?);
    let adj = unit.property("OOMScoreAdjust")?;
    println!(
        "systemd {version}: {restarts} restarts in {took:?}, \
         MemoryMax {memory}, MemoryMin {kept}, OOMScoreAdjust {adj}"
    );
    ensure!(
        version < 254 || took > LOOP_SLOWER_THAN,
        "{restarts} restarts in only {took:?}: the delay does not grow"
    );
    ensure!(
        memory == (1u64 << 30).to_string() && kept == (256u64 << 20).to_string() && adj == "-999",
        "limits not in force"
    );
    drop(unit);
    drop(file);
    Ok(())
}

// ---------------------------------------------------------------------------
// root_tamper_unpin_detected

/// Root removes `links/` under a running daemon. The daemon must pin every
/// link again within two heartbeats, no program may detach meanwhile (the
/// daemon holds the link fds), the coverage event must carry
/// `tamper: links_removed` and read `degraded`, the log must say so at
/// ERROR, and the new pins must keep the links after `kill -9`. Then root
/// replaces one pin with an impostor: the same again with `links_replaced`,
/// and `status.json` keeps the latest tamper.
fn root_tamper_unpin_detected(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let log = Path::new("/tmp/trueroot-vmtest-tamper.log");
    // An hour: any coverage event after the first is change-triggered.
    let mut d = ctx.start_daemon_logged("coverage_interval_s = 3600\n", &[], log);
    let status = ctx.wait_status(d.pid(), READY)?;
    let mut want: Vec<String> = status["hooks_attached"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|h| h.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    want.sort();
    let pinned = entries(&links_dir())?;
    ensure!(
        !want.is_empty() && pinned == want,
        "pinned links {pinned:?}, want the attached hooks {want:?}"
    );
    let before = ctx.trueroot_prog_count();
    ensure!(before > 0, "nothing loaded");

    let sampler = Sampler::start(ctx);
    let removed = Instant::now();
    // A daemon tick landing mid-removal re-pins into the directory being
    // emptied (ENOTEMPTY); like `rm -rf` run again, retry.
    let rm = (0..3)
        .map(|_| fs::remove_dir_all(links_dir()))
        .find(Result::is_ok)
        .unwrap_or_else(|| fs::remove_dir_all(links_dir()))
        .context("removing the link pins");
    let limit = 2 * heartbeat::INTERVAL;
    let mut repinned = None;
    while rm.is_ok() && removed.elapsed() < limit + Duration::from_secs(5) {
        if entries(&links_dir()).is_ok_and(|e| e == want) {
            repinned = Some(removed.elapsed());
            break;
        }
        sleep(Duration::from_millis(10));
    }
    let (min, samples) = sampler.stop()?;
    rm?;
    // Guards against a regression, not the detection: the daemon holds every
    // link fd, so removing pins alone cannot detach a program. The check
    // that the re-pins are real is the `kill -9` at the end.
    println!(
        "pins removed; re-pinned after {repinned:?} (limit {limit:?}); \
         prog count {before}, min over {samples} samples: {min}"
    );
    ensure!(
        min == before,
        "trueroot program count fell from {before} to {min} after the pins were removed"
    );
    let Some(repinned) = repinned else {
        bail!(
            "links not re-pinned within {:?}; {} holds {:?}",
            limit + Duration::from_secs(5),
            links_dir().display(),
            entries(&links_dir()).unwrap_or_default()
        );
    };
    ensure!(
        repinned <= limit,
        "links re-pinned after {repinned:?}, want within 2 heartbeats ({limit:?})"
    );

    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| c.tamper.contains(&Tamper::LinksRemoved))
            },
            WITHIN,
        )
        .context("no coverage event with tamper links_removed")?;
    let c = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        c.status == CoverageStatus::Degraded,
        "a tamper must read degraded, got {}",
        c.status.as_str()
    );
    let text = print_log(log);
    ensure!(
        text.lines()
            .any(|l| l.starts_with("<3>ERROR") && l.contains("links_removed")),
        "no ERROR log line names links_removed"
    );

    // A pin replaced by something that is not the daemon's link. bpffs has
    // no `create`, so root cannot normally put a regular file there; try one
    // anyway, else use a symlink. `rename` over the pin swaps it in one step,
    // leaving no window for a re-pin to land first. bpffs refuses dots.
    let hook = want[0].clone();
    let pin = links_dir().join(&hook);
    let fake = links_dir().join("impostor");
    let held = pinned_link_id(&pin).context("the pin is not a BPF link before the replacement")?;
    let kind = match fs::write(&fake, b"not a link") {
        Ok(()) => "regular file".to_owned(),
        Err(e) => {
            std::os::unix::fs::symlink("/dev/null", &fake)
                .context("creating the impostor symlink")?;
            format!("symlink (a regular file was refused: {e})")
        }
    };
    let replaced = Instant::now();
    fs::rename(&fake, &pin)
        .with_context(|| format!("renaming the impostor over {}", pin.display()))?;
    let mut restored = None;
    while replaced.elapsed() < limit + Duration::from_secs(5) {
        let real = fs::symlink_metadata(&pin).is_ok_and(|m| !m.file_type().is_symlink())
            && pinned_link_id(&pin) == Some(held);
        if real {
            restored = Some(replaced.elapsed());
            break;
        }
        sleep(Duration::from_millis(10));
    }
    println!("{hook} pin replaced by a {kind}; link {held} pinned again after {restored:?}");
    let Some(restored) = restored else {
        bail!(
            "{} still not link {held} after {:?}: the impostor was not replaced",
            pin.display(),
            limit + Duration::from_secs(5)
        );
    };
    ensure!(
        restored <= limit,
        "impostor replaced after {restored:?}, want within 2 heartbeats ({limit:?})"
    );
    let pinned = entries(&links_dir())?;
    ensure!(
        pinned == want,
        "pins after the repair {pinned:?}, want {want:?}"
    );
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| c.tamper.contains(&Tamper::LinksReplaced))
            },
            WITHIN,
        )
        .context("no coverage event with tamper links_replaced")?;
    let c = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        c.status == CoverageStatus::Degraded,
        "a replaced pin must read degraded, got {}",
        c.status.as_str()
    );
    let text = print_log(log);
    ensure!(
        text.lines()
            .any(|l| l.starts_with("<3>ERROR") && l.contains("links_replaced")),
        "no ERROR log line names links_replaced"
    );
    let deadline = Instant::now() + WITHIN;
    let last = loop {
        let last = ctx.status_json()?["last_tamper"].clone();
        if last["kinds"]
            .as_array()
            .is_some_and(|k| k.iter().any(|k| k == "links_replaced"))
            || Instant::now() > deadline
        {
            break last;
        }
        sleep(Duration::from_millis(100));
    };
    ensure!(
        last["kinds"]
            .as_array()
            .is_some_and(|k| k.iter().any(|k| k == "links_replaced")),
        "status.json last_tamper does not record links_replaced: {last}"
    );

    // The re-pinned links are real pins: they outlive the daemon (the
    // replaced hook's included, else its program detaches here).
    d.sigkill();
    let (min, samples) = min_count_over(ctx, Duration::from_secs(2));
    println!("after SIGKILL: min over {samples} samples: {min}");
    ensure!(
        min == before,
        "trueroot program count fell from {before} to {min} after SIGKILL (re-pin did not hold)"
    );
    fresh()?;
    let after = settle(ctx, |n| n == 0);
    ensure!(
        after == 0,
        "{after} programs still loaded after removing every pin"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// store_disk_full_keeps_running

/// The daemon's default `state_dir`: the store, the canary and the policy
/// live here, so a tmpfs mounted on it fills the store's disk.
const STATE_DIR: &str = "/var/lib/trueroot";
/// An hour between coverage ticks, and the ECS telemetry rate limit
/// effectively off (1 GiB/s, 1 GiB burst) for scenarios that flood execs and
/// then wait for an exec event.
const FLOOD_CFG: &str = "coverage_interval_s = 3600\n\
     ecs_rate_bytes_per_s = 1073741824\n\
     ecs_burst_bytes = 1073741824\n";
/// The store has filled 4 MiB long before this on every leg.
const FILL_BUDGET: Duration = Duration::from_secs(180);

const PANIC_ON_OOM: &str = "/proc/sys/vm/panic_on_oom";

/// `vm.panic_on_oom=2` panics the kernel even on a cgroup-confined OOM
/// (the NixOS test VM sets it: `nixos/modules/testing/test-instrumentation.nix`).
/// For the OOM scenario it becomes 1 (still panics on a system-wide OOM);
/// the old value comes back on drop.
struct PanicOnOom(Option<String>);

impl PanicOnOom {
    fn confine() -> Result<Self> {
        let old =
            fs::read_to_string(PANIC_ON_OOM).with_context(|| format!("reading {PANIC_ON_OOM}"))?;
        if old.trim() != "2" {
            return Ok(Self(None));
        }
        fs::write(PANIC_ON_OOM, "1").with_context(|| format!("writing {PANIC_ON_OOM}"))?;
        println!("vm.panic_on_oom 2 -> 1 for this scenario");
        Ok(Self(Some(old)))
    }
}

impl Drop for PanicOnOom {
    fn drop(&mut self) {
        if let Some(old) = &self.0 {
            let _ = fs::write(PANIC_ON_OOM, old.trim());
        }
    }
}

/// A small tmpfs of `size` (`mount -o size=`, e.g. `4m`) mounted over `dir`;
/// dropping it unmounts it (lazily if busy), which brings back what was there
/// before.
pub(super) struct Tmpfs(&'static str);

impl Tmpfs {
    pub(super) fn mount(dir: &'static str, size: &str) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating {dir}"))?;
        let opts = format!("size={size},mode=0755");
        run(
            "mount",
            &["-t", "tmpfs", "-o", &opts, "trueroot-vmtest", dir],
        )?;
        Ok(Self(dir))
    }
}

impl Drop for Tmpfs {
    fn drop(&mut self) {
        if run("umount", &[self.0]).is_err() {
            let _ = run("umount", &["-l", self.0]);
        }
    }
}

/// Runs `/bin/true` `n` times.
pub(super) fn exec_true(n: u32) -> Result<()> {
    for _ in 0..n {
        let status = Command::new("/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("running /bin/true")?;
        ensure!(status.success(), "/bin/true exited {status}");
    }
    Ok(())
}

/// Execs until `status.json` reports the store degraded; returns the count.
fn fill_store(ctx: &Ctx) -> Result<u32> {
    let start = Instant::now();
    let mut n = 0;
    loop {
        exec_true(200)?;
        n += 200;
        let status = ctx.status_json()?;
        if status["store"]["degraded"] == true {
            return Ok(n);
        }
        ensure!(
            start.elapsed() < FILL_BUDGET,
            "store not degraded after {n} execs in {FILL_BUDGET:?}; store status: {}",
            status["store"]
        );
    }
}

/// `state_dir` (and so the store) on a 4 MiB tmpfs; the ECS sink stays on
/// the root filesystem. Flooding execs fills the store: telemetry is then
/// dropped and counted, coverage reads `store_degraded`, the daemon keeps
/// beating, and the canary's audit event still reaches the ECS sink.
fn store_disk_full_keeps_running(ctx: &Ctx) -> Result<()> {
    // Declared before the daemon, so the daemon is gone before the unmount.
    let _tmpfs = Tmpfs::mount(STATE_DIR, "4m")?;
    // The ECS rate limit off: the canary check waits for lt-agent's exec,
    // which the flood would otherwise have rate-limited away.
    let d = begin(ctx, FLOOD_CFG, None)?;
    let n = fill_store(ctx)?;
    println!("store degraded after {n} execs");

    ctx.wait_event(
        |e| is_coverage(e) && coverage(e).is_some_and(|c| c.store_degraded),
        WITHIN,
    )
    .context("no coverage event with store_degraded")?;

    // Telemetry after the fill is dropped and counted.
    exec_true(200)?;
    let deadline = Instant::now() + WITHIN;
    let status = loop {
        let s = ctx.status_json()?;
        if s["store"]["dropped_telemetry"].as_u64() > Some(0) {
            break s;
        }
        ensure!(
            Instant::now() < deadline,
            "no telemetry drop counted while degraded: {}",
            s["store"]
        );
        sleep(Duration::from_millis(100));
    };
    println!("store status: {}", status["store"]);
    // A full disk is no damage.
    ensure!(
        status["store"]["set_aside"].is_null(),
        "a file was set aside: {}",
        status["store"]
    );

    // Alive: the same daemon still beats.
    let beat = status["heartbeat_ns"].as_u64().unwrap_or(0);
    sleep(2 * heartbeat::INTERVAL);
    let later = ctx.status_json()?;
    ensure!(
        alive(d.pid()) && later["pid"] == d.pid(),
        "daemon {} is gone: status {}",
        d.pid(),
        later
    );
    let beat_later = later["heartbeat_ns"].as_u64().unwrap_or(0);
    ensure!(
        beat_later > beat,
        "heartbeat stuck at {beat} (now {beat_later})"
    );

    // Verdicts and the ECS sink are unaffected.
    let e = agent_opens_canary(ctx)?;
    ensure!(
        rule_id(&e) == Some("audit.canary"),
        "canary event has rule {:?}",
        rule_id(&e)
    );
    end(d)
}

// ---------------------------------------------------------------------------
// store_failed_at_start_recovers

const STORE_DIR: &str = "/var/lib/trueroot/store";

/// A store directory that root does not own is refused: the daemon starts,
/// says that nothing is stored, and opens the store by itself once the owner
/// is right. A day file that is no database any more is kept under another
/// name, and a new one takes the events.
fn store_failed_at_start_recovers(ctx: &Ctx) -> Result<()> {
    // An earlier scenario can leave it at its size limit.
    remove_dir(STORE_DIR)?;
    // Declared before the daemon, so the daemon is gone before the restore.
    let owner = Owner::refuse(STORE_DIR)?;
    let mut d = begin(ctx, "", None)?;
    exec_true(50)?;
    let s = wait_status_where(ctx, WITHIN, "store.dropped_telemetry > 0", |s| {
        s["store"]["dropped_telemetry"].as_u64() > Some(0)
    })?;
    println!("refused at start: store {}", s["store"]);
    ensure!(s["store"]["open"] == false, "store open: {}", s["store"]);
    let (_, text) = status_cli(ctx);
    ensure!(
        text.contains("store: NOT OPEN: nothing is stored"),
        "trueroot status does not say `store: NOT OPEN`:\n{text}"
    );
    beating(ctx, d.pid())?;

    owner.restore()?;
    let restored = Instant::now();
    let reopen_within = trueroot::store::REOPEN_EVERY + WITHIN;
    // It is tried on a write: keep events flowing.
    while ctx.status_json()?["store"]["open"] != true {
        exec_true(5)?;
        ensure!(
            restored.elapsed() < reopen_within,
            "store still closed {reopen_within:?} after root owns {STORE_DIR} again: {}",
            ctx.status_json()?["store"]
        );
        sleep(Duration::from_millis(200));
    }
    println!("opened {:?} after the restore", restored.elapsed());
    stores_events(ctx)?;
    let (_, text) = status_cli(ctx);
    ensure!(
        !text.contains("NOT OPEN"),
        "trueroot status still says so after the store opened:\n{text}"
    );
    // Not killed: that leaves the WAL, and SQLite reads the header from there.
    let status = d.sigterm_and_wait(WITHIN)?;
    ensure!(status.success(), "the daemon exited {status} on SIGTERM");
    end(d)?;

    let day = newest_day()?;
    ensure!(
        !Path::new(&format!("{day}-wal")).exists(),
        "{day} still has its WAL after a clean stop"
    );
    let mut bytes = fs::read(&day).with_context(|| format!("reading {day}"))?;
    bytes[..100].fill(0x5a);
    fs::write(&day, &bytes)?;
    let d = begin(ctx, "", None)?;
    let s = ctx.status_json()?;
    println!("corrupt at start: store {}", s["store"]);
    ensure!(s["store"]["open"] == true, "store not open: {}", s["store"]);
    let kept = s["store"]["set_aside"]
        .as_str()
        .context("status.json does not name the kept file")?
        .to_owned();
    ensure!(
        kept.starts_with(&format!("{day}.corrupt-")),
        "{day} is kept as {kept}"
    );
    ensure!(fs::read(&kept)? == bytes, "{kept} was changed");
    let (_, text) = status_cli(ctx);
    ensure!(text.contains(&kept), "status does not name {kept}:\n{text}");
    stores_events(ctx)?;
    fs::remove_file(&kept)?;
    end(d)
}

/// The newest day file of the store.
fn newest_day() -> Result<String> {
    let mut days = Vec::new();
    for e in fs::read_dir(STORE_DIR).context("listing the store")? {
        let p = e?.path().display().to_string();
        if p.ends_with(".db") {
            days.push(p);
        }
    }
    days.sort();
    days.pop().context("no day file in the store")
}

/// Runs a command and waits until the store counts no loss for it and
/// `trueroot explain` finds its exec.
fn stores_events(ctx: &Ctx) -> Result<()> {
    let mark = Instant::now();
    let pid = Command::new("/bin/true")
        .spawn()
        .context("running /bin/true")
        .and_then(|mut c| {
            let pid = c.id();
            c.wait()?;
            Ok(pid)
        })?;
    let e = ctx.wait_event(
        |e| e.event.action == "exec" && e.process.as_ref().is_some_and(|p| p.pid == pid),
        WITHIN,
    )?;
    let id = e.event.id.to_string();
    loop {
        let out = ctx.trueroot_cli(&["explain", &id, "--config", CONFIG_PATH]);
        if out.status.success() {
            return Ok(());
        }
        ensure!(
            mark.elapsed() < WITHIN,
            "explain {id} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        sleep(Duration::from_millis(200));
    }
}

// ---------------------------------------------------------------------------
// store_damaged_after_open_recovers

/// Events are stored, and the status names a gap whose cause has `what`.
fn stores_after_a_gap(ctx: &Ctx, what: &str) -> Result<serde_json::Value> {
    stores_events(ctx)?;
    let mut s = wait_status_where(ctx, WITHIN, what, |s| {
        s["store"]["gap"].as_str().is_some_and(|g| g.contains(what))
    })?;
    println!("store {}", s["store"]);
    ensure!(s["store"]["open"] == true, "not open: {}", s["store"]);
    let (_, text) = status_cli(ctx);
    ensure!(
        text.contains("store: gap: "),
        "status names no gap:\n{text}"
    );
    Ok(s["store"].take())
}

/// SQLite opens a file with a damaged table and refuses the first write to it.
/// The file is kept as it is, and a new one takes the events.
fn store_damaged_after_open_recovers(ctx: &Ctx) -> Result<()> {
    remove_dir(STORE_DIR)?;
    let mut d = begin(ctx, "", None)?;
    exec_true(50)?;
    stores_events(ctx)?;
    // Not killed: that leaves the WAL, and SQLite reads the pages from there.
    let status = d.sigterm_and_wait(WITHIN)?;
    ensure!(status.success(), "the daemon exited {status} on SIGTERM");
    end(d)?;

    // The second page is the root of `processes`, the first table made.
    let day = newest_day()?;
    let mut bytes = fs::read(&day).with_context(|| format!("reading {day}"))?;
    ensure!(bytes.len() > 8192, "{day} has {} bytes", bytes.len());
    bytes[4096..8192].fill(0x5a);
    fs::write(&day, &bytes)?;

    let d = begin(ctx, "", None)?;
    exec_true(50)?;
    let store = stores_after_a_gap(ctx, "is damaged")?;
    let kept = store["set_aside"]
        .as_str()
        .context("status.json does not name the kept file")?;
    ensure!(fs::read(kept)? == bytes, "{kept} was changed");
    beating(ctx, d.pid())?;
    end(d)
}

/// The store's folder is deleted under the running daemon: it is made again,
/// and takes the next events.
fn store_deleted_recovers(ctx: &Ctx) -> Result<()> {
    remove_dir(STORE_DIR)?;
    let d = begin(ctx, "", None)?;
    exec_true(50)?;
    stores_events(ctx)?;
    fs::remove_dir_all(STORE_DIR)?;
    exec_true(50)?;
    stores_after_a_gap(ctx, "was deleted or replaced")?;
    let day = newest_day()?;
    ensure!(fs::metadata(&day)?.len() > 0, "{day} is empty");
    beating(ctx, d.pid())?;
    end(d)
}

// ---------------------------------------------------------------------------
// store_day_that_stays_stops_nothing

/// Keeps even root from deleting a file, until it is dropped.
struct Immutable<'a>(&'a str);

impl<'a> Immutable<'a> {
    fn make(path: &'a str) -> Result<Self> {
        run("chattr", &["+i", path])?;
        Ok(Self(path))
    }
}

impl Drop for Immutable<'_> {
    fn drop(&mut self) {
        let _ = run("chattr", &["-i", self.0]);
    }
}

/// The store is over its limit and the oldest day cannot be deleted: the next
/// one goes, new events are stored, and the failure is counted.
fn store_day_that_stays_stops_nothing(ctx: &Ctx) -> Result<()> {
    const DAY_BYTES: u64 = 32 << 20;
    remove_dir(STORE_DIR)?;
    let mut d = begin(ctx, "", None)?;
    exec_true(50)?;
    stores_events(ctx)?;
    // Not killed: that leaves the WAL.
    let status = d.sigterm_and_wait(WITHIN)?;
    ensure!(status.success(), "the daemon exited {status} on SIGTERM");
    end(d)?;

    // Two earlier days with the rows of this one. SQLite does not look at what
    // follows its last page.
    let day = newest_day()?;
    let date: Date = day
        .strip_prefix(&format!("{STORE_DIR}/events-"))
        .and_then(|d| d.strip_suffix(".db"))
        .with_context(|| format!("no day in {day}"))?
        .parse()?;
    let [stays, goes] =
        [2, 1].map(|n| format!("{STORE_DIR}/events-{}.db", date.saturating_sub(n.days())));
    for old in [&stays, &goes] {
        fs::copy(&day, old).with_context(|| format!("copying {day} to {old}"))?;
        fs::OpenOptions::new()
            .write(true)
            .open(old)?
            .set_len(DAY_BYTES)?;
    }
    fs::remove_file(&day)?;
    let held = Immutable::make(&stays)?;
    ensure!(
        fs::remove_file(&stays).is_err(),
        "root can delete {stays} in spite of chattr +i"
    );

    let d = begin(ctx, &format!("store_max_bytes = {}\n", 2 * DAY_BYTES), None)?;
    exec_true(50)?;
    stores_events(ctx).context("nothing is stored beside a day that cannot be deleted")?;
    ensure!(
        Path::new(&stays).exists() && !Path::new(&goes).exists(),
        "want {stays} there and {goes} gone"
    );
    // The status is written once a second, so the one there now can be older
    // than the deletion.
    let what = "one day deleted and the failure counted";
    wait_status_where(ctx, WITHIN, what, |s| {
        s["store"]["days_deleted"] == 1 && s["store"]["delete_errors"].as_u64() > Some(0)
    })?;
    beating(ctx, d.pid())?;
    let store = ctx.status_json()?["store"].take();
    println!("store {store}");
    ensure!(
        store["days_deleted"] == 1 && store["degraded"] == false && store["dropped_telemetry"] == 0,
        "more than one day or events were lost: {store}"
    );
    end(d)?;
    drop(held);
    remove_dir(STORE_DIR)
}

// ---------------------------------------------------------------------------
// explain_names_a_store_full_before_the_alert

/// The store is at its limit when an agent starts, so its ancestors are not in
/// it, but the alert is. No coverage report follows for an hour: `explain`
/// goes by the one before the alert.
fn explain_names_a_store_full_before_the_alert(ctx: &Ctx) -> Result<()> {
    remove_dir(STORE_DIR)?;
    let cfg = format!("{FLOOD_CFG}store_max_bytes = {}\n", 4 << 20);
    let d = begin(ctx, &cfg, None)?;
    let n = fill_store(ctx)?;
    println!("store at its limit after {n} execs");
    let full = |e: &trueroot_events::Event| coverage(e).is_some_and(|c| c.store_degraded);
    ctx.wait_event(|e| is_coverage(e) && full(e), WITHIN)
        .context("no coverage event with store_degraded")?;

    let alert = agent_opens_canary(ctx)?;
    let id = alert.event.id.to_string();
    let deadline = Instant::now() + WITHIN;
    let text = loop {
        let out = ctx.trueroot_cli(&["explain", &id, "--config", CONFIG_PATH]);
        if out.status.success() {
            break String::from_utf8_lossy(&out.stdout).into_owned();
        }
        ensure!(
            Instant::now() < deadline,
            "explain {id} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        sleep(Duration::from_millis(200));
    };
    println!("{text}");
    let reports = ctx.events_matching(is_coverage);
    let (before, after): (Vec<_>, Vec<_>) =
        reports.iter().partition(|e| e.timestamp < alert.timestamp);
    ensure!(
        after.is_empty(),
        "{} coverage reports after the alert: this run says nothing about the one before",
        after.len()
    );
    let last = before.last().context("no coverage report")?;
    ensure!(full(last), "the last report does not say full");
    ensure!(
        text.contains("(process not in store)"),
        "every ancestor is in the full store"
    );
    let note = format!("note: the store was full at {};", last.timestamp);
    ensure!(text.contains(&note), "explain lacks {note:?}");
    end(d)?;
    // Full, it would take no rows of processes from the next scenario.
    remove_dir(STORE_DIR)
}
