//! Task 15 scenarios: the rows of `docs/failure-table.md` that no earlier
//! task proves. An OOM-killed daemon, root removing the link pins, and a
//! full store disk.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use trueroot::heartbeat;
use trueroot::loader::pinned_link_id;
use trueroot_events::{CoverageStatus, Tamper};

use super::Scenario;
use super::coverage::{coverage, is_coverage};
use super::loader::{NO_DROP_WINDOW, READY, entries, fresh, links_dir, print_log, settle};
use super::policy::{agent_opens_canary, begin, end, rule_id};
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

/// The daemon runs in a transient unit with `MemoryMax=128M` (no swap) and
/// `--test-alloc-balloon`; the cgroup's OOM killer ends it, and every
/// program must stay attached, as after `kill -9` (`links_survive_sigkill`).
/// 128M, not 64M: with the W4 maps and programs the daemon's start peaks at
/// 76 MB on fedora 7.2, where the verifier's memory is charged to the
/// cgroup, and a 64M unit was OOM-killed while loading, before any status.
fn agent_oom_same_as_crash(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let _panic = PanicOnOom::confine()?;
    // Defaults: an earlier scenario's config must not leak into this run.
    // `write_file` creates /etc/trueroot: run alone on a fresh VM, no earlier
    // scenario has.
    write_file(Path::new(CONFIG_PATH), "").with_context(|| format!("writing {CONFIG_PATH}"))?;
    Unit::clear(OOM_UNIT);
    run(
        "systemd-run",
        &[
            "--unit",
            OOM_UNIT,
            "-p",
            "MemoryMax=128M",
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
    ctx.wait_status(pid, READY)
        .with_context(|| unit.journal())?;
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
    while alive(pid) {
        ensure!(
            Instant::now() < deadline,
            "daemon {pid} still alive {OOM_WITHIN:?} after start: no OOM kill"
        );
        sleep(Duration::from_millis(10));
    }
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

/// Without a growing delay the restarts take about 1 s each; with it, 30 s
/// or more together.
const LOOP_SLOWER_THAN: Duration = Duration::from_secs(20);

/// Removes the unit file when dropped, which must be after its [`Unit`].
struct UnitFile<'a>(&'a Path);

impl Drop for UnitFile<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
        let _ = run("systemctl", &["daemon-reload"]);
    }
}

/// The shipped unit, with a main process that fails at once, is still being
/// restarted after more failures than systemd's default start limit allows,
/// more and more slowly where systemd knows `RestartSteps=` (254).
/// `MemoryMax=` and `CPUWeight=` are in force as shipped.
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
    // 1 s, then up to 60 s in 6 steps: 6 restarts take about 60 s.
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
    let (memory, weight) = (unit.property("MemoryMax")?, unit.property("CPUWeight")?);
    println!(
        "systemd {version}: {restarts} restarts in {took:?}, \
         MemoryMax {memory}, CPUWeight {weight}"
    );
    ensure!(
        version < 254 || took > LOOP_SLOWER_THAN,
        "{restarts} restarts in only {took:?}: the delay does not grow"
    );
    ensure!(
        memory == (1u64 << 30).to_string() && weight == "200",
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
