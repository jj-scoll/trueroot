//! Task 6 scenarios: bpffs pinning, link survival across SIGKILL, the
//! out-of-process watchdog, restart adoption, verifier-reject degradation,
//! and the Task 5 tier checks that read `status.json`.
//!
//! Every scenario starts from a clean slate ([`fresh`]): no daemon, nothing
//! pinned under [`PIN_ROOT`], no status file. Each removes its pins again on
//! the way out so the next scenario's program counts start at zero.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use aya::maps::{MapError, MapInfo, MapType};
use aya_obj::generated::bpf_map_type;
use trueroot::config::Config;
use trueroot::ebpf_obj::EBPF_OBJ;
use trueroot_common::{SelfId, config_idx, maps, self_kind};
use trueroot_events::{Effective, Event, Tag, Tamper};

use super::coverage::{coverage, is_coverage};
use super::lineage::{AGENT, CATALOGUE, EV, command, install_fixtures, show, tags};
use super::policy::{POLICY_DIR, effective, file_path, is_policy, remove_dir, rule_id, write};
use super::{LEGS, Scenario, T1_LEGS, T2_LEGS};
use crate::ctx::{CONFIG_PATH, Ctx, DaemonGuard, PIN_ROOT, RUN_DIR, STATUS_PATH, wait_until};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "tier_t2_on_lsm_distros",
        distros: T2_LEGS,
        run: tier_t2_on_lsm_distros,
    },
    Scenario {
        name: "tier_ubuntu_nolsm_is_t1",
        distros: T1_LEGS,
        run: tier_ubuntu_nolsm_is_t1,
    },
    Scenario {
        name: "expect_tier_exit_codes",
        distros: &[],
        run: expect_tier_exit_codes,
    },
    Scenario {
        name: "pins_exist_after_start",
        distros: &[],
        run: pins_exist_after_start,
    },
    Scenario {
        name: "links_survive_sigkill",
        distros: &[],
        run: links_survive_sigkill,
    },
    Scenario {
        name: "watchdog_unpins_after_crash",
        distros: &[],
        run: watchdog_unpins_after_crash,
    },
    Scenario {
        name: "watchdog_spares_live_daemon",
        distros: &[],
        run: watchdog_spares_live_daemon,
    },
    Scenario {
        name: "watchdog_resumes_frozen_daemon",
        distros: &[],
        run: watchdog_resumes_frozen_daemon,
    },
    Scenario {
        name: "restart_adopts_links_without_gap",
        distros: &[],
        run: restart_adopts_links_without_gap,
    },
    Scenario {
        name: "verifier_reject_degrades_tier",
        distros: T2_LEGS,
        run: verifier_reject_degrades_tier,
    },
    Scenario {
        name: "optional_lsm_reject_keeps_tier",
        distros: T2_LEGS,
        run: optional_lsm_reject_keeps_tier,
    },
    Scenario {
        name: "incompatible_map_pin_is_reset",
        distros: &[],
        run: incompatible_map_pin_is_reset,
    },
    Scenario {
        name: "drops_pin_of_8_slots_is_replaced",
        distros: &[],
        run: drops_pin_of_8_slots_is_replaced,
    },
    Scenario {
        name: "core_reject_is_tx_and_unpins_old_links",
        distros: &[],
        run: core_reject_is_tx_and_unpins_old_links,
    },
    Scenario {
        name: "refused_kernel_removes_all_pins",
        distros: &[],
        run: refused_kernel_removes_all_pins,
    },
    // By name only (`super::BY_NAME_ONLY`): needs TRUEROOT_VMTEST_PREV_BIN.
    Scenario {
        name: "upgrade_over_prev_pins",
        distros: LEGS,
        run: upgrade_over_prev_pins,
    },
];

/// Loading under QEMU on the 5.14 leg takes a few seconds; leave headroom.
pub(crate) const READY: Duration = Duration::from_secs(60);
/// After the last link to a program goes, the kernel frees it after an RCU
/// grace period, so a count can lag the unpin briefly. Many at once go one
/// after another: 36 took 3.4 s on ubuntu2404. See [`settle`].
const SETTLE: Duration = Duration::from_secs(5);
/// `heartbeat_timeout_s` for the scenarios that run `watchdog --once` after
/// killing the daemon: the config's load-time minimum (three missed 1 s beats).
pub(crate) const HEARTBEAT_TIMEOUT_S: u64 = 3;
/// How long a "links stay pinned after the daemon dies" check must keep
/// sampling. No watchdog runs in these scenarios (its timer is only in the
/// NixOS module and is stopped in the VM; Lima legs have none). What the
/// window catches is an unpinned link dropped when the dead daemon's fds
/// close at exit, plus the kernel's RCU free of the program: [`SETTLE`].
pub(crate) const NO_DROP_WINDOW: Duration = SETTLE;
/// The config body that sets [`HEARTBEAT_TIMEOUT_S`].
pub(crate) fn heartbeat_cfg() -> String {
    format!("heartbeat_timeout_s = {HEARTBEAT_TIMEOUT_S}\n")
}

pub(super) fn links_dir() -> std::path::PathBuf {
    crate::hold::bare("looks at the link pins");
    Path::new(PIN_ROOT).join("links")
}

pub(super) fn maps_dir() -> std::path::PathBuf {
    Path::new(PIN_ROOT).join("maps")
}

/// The daemon's default `state_dir/boot-assess.json`.
pub(super) const BOOT_ASSESS_PATH: &str = "/var/lib/trueroot/boot-assess.json";

/// Removes every pin, the status file, the pid file and `boot-assess.json`.
/// The last is removed because every daemon start on one VM counts as a boot
/// assessment, and after 3 of them enforcement latches off, so later enforce
/// scenarios fail. The pid file, because a scenario mostly ends its daemon
/// with SIGKILL, and the next one's first coverage event would then have
/// `after_crash` and read degraded. Runs with no daemon alive.
pub(crate) fn fresh() -> Result<()> {
    fresh_in(
        Path::new(PIN_ROOT),
        Path::new(STATUS_PATH),
        &Path::new(RUN_DIR).join("trueroot.pid"),
        Path::new(BOOT_ASSESS_PATH),
    )
}

pub(super) fn remove_file_if_present(p: &Path) -> Result<()> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).context(format!("removing {}", p.display())),
    }
}

/// [`fresh`] on explicit paths (the host test's seam).
fn fresh_in(pin_root: &Path, status: &Path, pid: &Path, boot_assess: &Path) -> Result<()> {
    match fs::remove_dir_all(pin_root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context(format!("removing {}", pin_root.display())),
    }
    remove_file_if_present(status)?;
    remove_file_if_present(pid)?;
    remove_file_if_present(boot_assess)
}

/// Starts the daemon with `cfg` and waits until it has written a status
/// file with a heartbeat.
pub(super) fn start_ready(
    ctx: &Ctx,
    cfg: &str,
    extra: &[&str],
) -> Result<(DaemonGuard, serde_json::Value)> {
    ctx.start_daemon_ready(cfg, extra, READY)
}

/// Starts the daemon with its stderr in `log` and waits until it has
/// written a status file (with or without a heartbeat: a Tx daemon never
/// beats).
fn start_logged(
    ctx: &Ctx,
    cfg: &str,
    extra: &[&str],
    log: &Path,
) -> Result<(DaemonGuard, serde_json::Value)> {
    let d = ctx.start_daemon_logged(cfg, extra, log);
    let deadline = Instant::now() + READY;
    loop {
        if let Ok(v) = ctx.status_json()
            && v["pid"] == d.pid()
        {
            return Ok((d, v));
        }
        ensure!(
            Instant::now() < deadline,
            "daemon {} wrote no status within {READY:?}; log:\n{}",
            d.pid(),
            fs::read_to_string(log).unwrap_or_default()
        );
        sleep(Duration::from_millis(50));
    }
}

pub(super) fn print_log(log: &Path) -> String {
    let text = fs::read_to_string(log).unwrap_or_default();
    for line in text.lines() {
        println!("daemon log: {line}");
    }
    text
}

pub(super) fn pinned_u64_array(name: &str) -> Result<aya::maps::Array<aya::maps::MapData, u64>> {
    use aya::maps::{Array, Map, MapData};
    let pin = maps_dir().join(name);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    Array::try_from(Map::Array(data)).with_context(|| format!("{name} as Array<u64>"))
}

pub(super) fn entries(dir: &Path) -> Result<Vec<String>> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .with_context(|| format!("listing {}", dir.display()))?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<io::Result<_>>()?;
    names.sort();
    Ok(names)
}

fn reasons(status: &serde_json::Value) -> Vec<String> {
    status["reasons"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Polls the trueroot program count until `pred` holds, or it has not fallen
/// for [`SETTLE`].
pub(crate) fn settle(ctx: &Ctx, pred: impl Fn(usize) -> bool) -> usize {
    settle_on(|| ctx.trueroot_prog_count(), SETTLE, pred)
}

/// [`settle`] on any count (the host test's seam).
fn settle_on(count: impl Fn() -> usize, limit: Duration, pred: impl Fn(usize) -> bool) -> usize {
    let (mut least, mut since) = (usize::MAX, Instant::now());
    loop {
        let n = count();
        if n < least {
            (least, since) = (n, Instant::now());
        }
        if pred(n) || since.elapsed() >= limit {
            return n;
        }
        sleep(Duration::from_millis(50));
    }
}

fn print_tier(status: &serde_json::Value) {
    let uname = Command::new("uname")
        .arg("-r")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|e| format!("uname failed: {e}"));
    println!("uname -r: {uname}");
    println!("tier: {}", status["tier"]);
    println!("reasons: {}", status["reasons"]);
    println!("hooks_attached: {}", status["hooks_attached"]);
}

fn tier_t2_on_lsm_distros(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, status) = start_ready(ctx, "", &[])?;
    print_tier(&status);
    ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
    drop(d);
    fresh()
}

fn tier_ubuntu_nolsm_is_t1(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, status) = start_ready(ctx, "", &[])?;
    print_tier(&status);
    ensure!(status["tier"] == "T1", "tier {} (want T1)", status["tier"]);
    ensure!(
        reasons(&status).iter().any(|r| r.contains("lsm=")),
        "no reason mentions lsm=: {:?}",
        reasons(&status)
    );
    drop(d);
    fresh()
}

/// `trueroot status --expect-tier`: 0 at the leg's tier and below it, 1 above
/// it, 3 with no daemon. T2 on the LSM legs, T1 on `ubuntu2404-nolsm`. Also
/// that the leg's kernel is not one the kernel check refuses.
fn expect_tier_exit_codes(ctx: &Ctx) -> Result<()> {
    let code = |want: &str| {
        let args = ["status", "--config", CONFIG_PATH, "--expect-tier", want];
        ctx.trueroot_cli(&args).status.code().unwrap_or(-1)
    };
    fresh()?;
    ensure!(
        code("T0") == 3,
        "exit {} with no daemon (want 3)",
        code("T0")
    );
    let (d, status) = start_ready(ctx, "", &[])?;
    print_tier(&status);
    println!("kernel_check: {}", status["kernel_check"]);
    let verdict = &status["kernel_check"]["verdict"];
    ensure!(
        verdict == "fixed" || verdict == "unknown",
        "kernel check says {verdict}"
    );
    let t2 = T2_LEGS.contains(&ctx.distro.as_str());
    // The feeds may still be opening at the first heartbeat.
    wait_until("--expect-tier T0 to exit 0", READY, || code("T0") == 0)?;
    for (want, exit) in [("T0", 0), ("T1", 0), ("T2", i32::from(!t2))] {
        let got = code(want);
        println!("--expect-tier {want}: exit {got}");
        ensure!(
            got == exit,
            "--expect-tier {want}: exit {got} (want {exit})"
        );
    }
    drop(d);
    fresh()
}

fn pins_exist_after_start(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, "", &[])?;
    let links = entries(&links_dir())?;
    let maps = entries(&maps_dir())?;
    println!("links: {links:?}");
    println!("maps: {maps:?}");
    let status = ctx.status_json()?;
    let mut want: Vec<String> = status["hooks_attached"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|h| h.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    want.sort();
    ensure!(
        !want.is_empty() && links == want,
        "pinned links {links:?}, want exactly the attached hooks {want:?}"
    );
    ensure!(!maps.is_empty(), "{} is empty", maps_dir().display());
    drop(d);
    fresh()
}

fn links_survive_sigkill(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (mut d, _) = start_ready(ctx, "", &[])?;
    let before = ctx.trueroot_prog_count();
    ensure!(before > 0, "no trueroot programs loaded before the kill");

    d.sigkill();
    // Sample from t+0: the first read happens right after sigkill() returns.
    let start = Instant::now();
    let (mut min, mut samples) = (usize::MAX, 0usize);
    while start.elapsed() < NO_DROP_WINDOW {
        min = min.min(ctx.trueroot_prog_count());
        samples += 1;
        sleep(Duration::from_millis(50));
    }
    println!(
        "prog count before kill: {before}; min over {samples} samples in {NO_DROP_WINDOW:?} after SIGKILL: {min}"
    );
    // K1's failure mode was an unpinned exec tracker beside a pinned LSM
    // link: on a T2 leg the count drops 2 -> 1, so require no drop at all.
    ensure!(
        min == before,
        "trueroot program count fell from {before} to {min} after SIGKILL (a link was not pinned)"
    );
    fresh()?;
    let after = settle(ctx, |n| n == 0);
    ensure!(
        after == 0,
        "{after} programs still loaded after removing every pin"
    );
    Ok(())
}

/// The line `trueroot watchdog --once` logs when it unpins the links.
const UNPIN_LINE: &str = "links unpinned; host UNPROTECTED (fail open)";

/// True once a `watchdog --once` pass is worth stopping on: it logged the
/// unpin, or it exited non-zero (the caller's exit-status check then fails
/// with that pass's output instead of the loop retrying past an error).
pub(super) fn watchdog_settled(out: &std::process::Output) -> bool {
    !out.status.success() || String::from_utf8_lossy(&out.stderr).contains(UNPIN_LINE)
}

fn watchdog_unpins_after_crash(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (mut d, _) = start_ready(ctx, &heartbeat_cfg(), &[])?;
    ensure!(ctx.trueroot_prog_count() > 0, "nothing loaded");
    d.sigkill();
    // Run the watchdog until it unpins (it does nothing while the heartbeat
    // is younger than the timeout); the last pass's output is what is checked.
    let mut out = ctx.trueroot_cli(&["watchdog", "--once"]);
    wait_until(
        "pins gone",
        3 * Duration::from_secs(HEARTBEAT_TIMEOUT_S),
        || {
            if watchdog_settled(&out) {
                return true;
            }
            out = ctx.trueroot_cli(&["watchdog", "--once"]);
            watchdog_settled(&out)
        },
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!("watchdog stdout: {}", stdout.trim());
    println!("watchdog stderr: {}", stderr.trim());
    ensure!(
        out.status.success(),
        "watchdog --once exited {}",
        out.status
    );
    ensure!(
        stderr.contains(UNPIN_LINE),
        "watchdog did not log the unpin"
    );
    let n = settle(ctx, |n| n == 0);
    ensure!(
        n == 0,
        "{n} trueroot programs still loaded after the watchdog ran"
    );
    fresh()
}

fn watchdog_spares_live_daemon(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, "", &[])?;
    let before = ctx.trueroot_prog_count();
    let out = ctx.trueroot_cli(&["watchdog", "--once"]);
    println!(
        "watchdog stdout: {}",
        String::from_utf8_lossy(&out.stdout).trim()
    );
    ensure!(
        out.status.success(),
        "watchdog --once exited {}",
        out.status
    );
    let after = ctx.trueroot_prog_count();
    ensure!(
        before > 0 && after == before,
        "prog count {before} -> {after}"
    );
    ensure!(!entries(&links_dir())?.is_empty(), "links were unpinned");
    drop(d);
    fresh()
}

/// Where [`watchdog_resumes_frozen_daemon`] puts the forward feed.
const FROZEN_FORWARD_DIR: &str = "/var/log/trueroot/frozen-forward";

/// A SIGSTOPped daemon is reported in the journal and both feeds and runs on
/// as the same process. Stopped again after every resume, it is killed for a
/// restart at the fourth pass; with nothing to restart it here, it is then a
/// dead daemon, whose links the watchdog removes in time.
fn watchdog_resumes_frozen_daemon(ctx: &Ctx) -> Result<()> {
    let forward = Path::new(FROZEN_FORWARD_DIR);
    let clean = || -> Result<()> {
        fresh()?;
        remove_file_if_present(Path::new("/run/trueroot/watchdog.json"))?;
        match fs::remove_dir_all(forward) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Err(e).context(format!("removing {FROZEN_FORWARD_DIR}"))
            }
            _ => Ok(()),
        }
    };
    clean()?;
    let cfg = format!(
        "{}forward_dir = \"{FROZEN_FORWARD_DIR}\"\n",
        heartbeat_cfg()
    );
    let (mut d, _) = start_ready(ctx, &cfg, &[])?;
    let pid = d.pid();
    let stop = || -> Result<()> {
        // SAFETY: kill(2) on the daemon this scenario started and has not
        // reaped.
        let rc = unsafe { libc::kill(pid.cast_signed(), libc::SIGSTOP) };
        ensure!(rc == 0, "SIGSTOP: {}", io::Error::last_os_error());
        wait_until("the daemon to stop", SETTLE, || {
            fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, f)| f.starts_with('T')))
        })?;
        Ok(())
    };
    // One watchdog pass: its stdout and stderr.
    let pass = || -> Result<(String, String)> {
        let out = ctx.trueroot_cli(&["watchdog", "--once"]);
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        println!("watchdog: {stdout}\n{stderr}");
        ensure!(
            out.status.success(),
            "watchdog --once exited {}",
            out.status
        );
        Ok((stdout, stderr))
    };
    let beat = || Ok::<_, anyhow::Error>(pinned_u64_array("HEARTBEAT")?.get(&0, 0)?);

    // Past the timeout, so that enforcement has fallen open.
    stop()?;
    sleep(Duration::from_secs(HEARTBEAT_TIMEOUT_S + 1));
    let frozen_at = beat()?;
    let (stdout, stderr) = pass()?;
    ensure!(stdout.contains("Resume"), "want a resume, got {stdout:?}");
    ensure!(
        stderr
            .lines()
            .any(|l| l.contains("ERROR") && l.contains("daemon frozen (stopped by a signal)")),
        "the freeze was not logged at ERROR"
    );
    wait_until("the heartbeat to move again", SETTLE, || {
        beat().is_ok_and(|b| b > frozen_at)
    })?;
    ensure!(
        ctx.status_json()?["pid"] == pid,
        "the daemon is another process"
    );
    let frozen = |e: &Event| coverage(e).is_some_and(|c| c.tamper == [Tamper::DaemonFrozen]);
    let e = ctx.wait_event(frozen, SETTLE)?;
    println!("event: {}", serde_json::to_string(&e)?);
    let raw: String = fs::read_dir(forward)?
        .map(|f| Ok(fs::read_to_string(f?.path())?))
        .collect::<Result<_>>()?;
    ensure!(
        raw.contains("\"daemon_frozen\""),
        "the forward feed lacks the event"
    );

    // The heartbeat is fresh each time now, and that must not matter.
    for n in 2..=4 {
        stop()?;
        let (stdout, _) = pass()?;
        let want = if n < 4 { "Resume" } else { "Restart" };
        ensure!(
            stdout.contains(want),
            "stop {n}: want {want}, got {stdout:?}"
        );
    }
    // The kill is the watchdog's own, and leaves the links to the next daemon.
    let status = d.wait_exit(SETTLE)?;
    ensure!(
        status.signal() == Some(libc::SIGKILL),
        "the daemon ended with {status}, want SIGKILL from the watchdog"
    );
    ensure!(
        !entries(&links_dir())?.is_empty(),
        "the restart unpinned the links"
    );
    let limit = 3 * Duration::from_secs(HEARTBEAT_TIMEOUT_S);
    wait_until("the dead daemon's links to go", limit, || {
        ctx.trueroot_cli(&["watchdog", "--once"]);
        !links_dir().exists()
    })?;
    let n = settle(ctx, |n| n == 0);
    ensure!(n == 0, "{n} trueroot programs still loaded after the unpin");
    clean()
}

fn restart_adopts_links_without_gap(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (mut a, _) = start_ready(ctx, "", &[])?;
    let initial = ctx.trueroot_prog_count();
    ensure!(initial > 0, "nothing loaded");

    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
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

    let restart = (|| -> Result<DaemonGuard> {
        let st = a.sigterm_and_wait(Duration::from_secs(10))?;
        println!("first daemon exited: {st}");
        let (b, _) = start_ready(ctx, "", &[])?;
        // Keep sampling across the adopt and the removal of the old links.
        sleep(Duration::from_secs(2));
        Ok(b)
    })();
    stop.store(true, Ordering::Relaxed);
    let (min, samples) = sampler
        .join()
        .map_err(|_| anyhow::anyhow!("sampler panicked"))?;
    let b = restart?;
    println!("restart: initial count {initial}; min over {samples} samples: {min}");
    ensure!(
        min >= initial,
        "trueroot program count fell from {initial} to {min} during the restart (gap)"
    );

    // The old links are gone once the new set is adopted: back to one set.
    let settled = settle(ctx, |n| n == initial);
    ensure!(
        settled == initial,
        "after adopt {settled} programs loaded, want {initial} (old links leaked?)"
    );
    ensure!(
        !entries(&links_dir())?.is_empty(),
        "no links pinned after restart"
    );
    drop(b);
    fresh()
}

fn verifier_reject_degrades_tier(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, status) = start_ready(ctx, "", &["--test-reject-program", "file_open"])?;
    print_tier(&status);
    ensure!(status["tier"] == "T1", "tier {} (want T1)", status["tier"]);
    let r = reasons(&status);
    ensure!(
        r.iter().any(|r| r.contains("verifier rejected file_open")),
        "no `verifier rejected file_open` reason: {r:?}"
    );
    ensure!(
        status["hooks_failed"]
            .as_array()
            .is_some_and(|a| a.iter().any(|h| h == "file_open")),
        "hooks_failed {}",
        status["hooks_failed"]
    );
    // At T1 no LSM program is on `task_alloc`, so the fentry twin is what
    // gives a new task its lineage there. Before Linux 6.4 it is held back:
    // in neither hook list, and one reason says so. From 6.4 no reason does.
    const TWIN: &str = "security_task_alloc";
    let kernel = trueroot::probe::running_kernel();
    let old = kernel < (6, 4, 0);
    let said = r.iter().any(|r| {
        r.starts_with(&format!(
            "{TWIN} is not attached (tier unchanged): trueroot attaches it from Linux 6.4 only"
        ))
    });
    ensure!(
        said == old,
        "kernel {kernel:?}: {TWIN} said to be held back: {said} (want {old}); reasons {r:?}"
    );
    if old {
        for list in ["hooks_attached", "hooks_failed"] {
            ensure!(
                !status[list]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|h| h == TWIN)),
                "kernel {kernel:?}: {TWIN} in {list} {}",
                status[list]
            );
        }
    }
    drop(d);
    fresh()
}

/// Phase 2 rulings (2026-12-01), rulings 2 and 5: a program in an optional
/// LSM group that the verifier rejects leaves the tier at T2 with the core
/// `file_open` program attached; the hook is in `hooks_failed` and coverage
/// reads `degraded`. The rejected program stands in for W1's `inode_create`
/// one.
fn optional_lsm_reject_keeps_tier(ctx: &Ctx) -> Result<()> {
    const HOOK: &str = "inode_create";
    fresh()?;
    let (d, status) = start_ready(ctx, "", &["--test-reject-program", HOOK])?;
    print_tier(&status);
    ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
    let r = reasons(&status);
    ensure!(
        r.iter()
            .any(|r| r.contains(&format!("verifier rejected {HOOK}"))),
        "no `verifier rejected {HOOK}` reason: {r:?}"
    );
    ensure!(
        status["hooks_failed"] == serde_json::json!([HOOK]),
        "hooks_failed {}",
        status["hooks_failed"]
    );
    ensure!(
        status["hooks_attached"]
            .as_array()
            .is_some_and(|a| a.iter().any(|h| h == "file_open")),
        "file_open not attached: {}",
        status["hooks_attached"]
    );
    ensure!(
        entries(&links_dir())?.iter().any(|l| l == "file_open"),
        "file_open link not pinned"
    );
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| c.hooks_failed.iter().any(|h| h.hook == HOOK))
            },
            READY,
        )
        .with_context(|| format!("no coverage event listing {HOOK} in hooks_failed"))?;
    let c = coverage(&e).context("coverage event without coverage")?;
    println!("coverage: tier {} status {}", c.tier, c.status.as_str());
    ensure!(c.tier == "T2", "coverage tier {} (want T2)", c.tier);
    ensure!(
        c.status.as_str() == "degraded",
        "a failed optional hook must read degraded, got {}",
        c.status.as_str()
    );
    drop(d);
    fresh()
}

/// Pins a `HEARTBEAT` map whose value size (4) differs from the object's
/// (8). The daemon must replace it with a fresh, compatible map.
fn incompatible_map_pin_is_reset(ctx: &Ctx) -> Result<()> {
    use aya::maps::MapData;
    use aya_obj::EbpfSectionKind;
    use aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_ARRAY;
    use aya_obj::maps::{LegacyMap, bpf_map_def};

    fresh()?;
    let pin = maps_dir().join("HEARTBEAT");
    fs::create_dir_all(maps_dir())?;
    let def = bpf_map_def {
        map_type: BPF_MAP_TYPE_ARRAY as u32,
        key_size: 4,
        value_size: 4,
        max_entries: 1,
        ..Default::default()
    };
    let obj = aya_obj::Map::Legacy(LegacyMap {
        def,
        inner_def: None,
        section_index: 0,
        section_kind: EbpfSectionKind::Maps,
        symbol_index: None,
        data: Vec::new(),
    });
    let wrong = MapData::create(obj, "HEARTBEAT", None).context("creating the wrong map")?;
    wrong.pin(&pin).context("pinning the wrong map")?;
    drop(wrong);

    let log = Path::new("/tmp/trueroot-vmtest-incompatible.log");
    let d = ctx.start_daemon_logged("", &[], log);
    ctx.wait_status(d.pid(), READY)?;
    let text = print_log(log);
    ensure!(
        text.contains("coverage trueroot_state_reset: HEARTBEAT"),
        "daemon did not log `coverage trueroot_state_reset: HEARTBEAT`"
    );
    let info = MapData::from_pin(&pin)
        .context("opening the HEARTBEAT pin")?
        .info()
        .context("HEARTBEAT map info")?;
    println!(
        "HEARTBEAT pin after start: value_size {}",
        info.value_size()
    );
    ensure!(
        info.value_size() == 8,
        "HEARTBEAT pin still has value_size {} (want 8)",
        info.value_size()
    );
    drop(d);
    fresh()
}

/// The upgrade across the Phase 2 preparatory change: a `DROPS` pin left by
/// a daemon from before it has 8 slots (`drop_idx::LEN` was 8), the object
/// wants 16. The daemon must replace the pin (the counters reset once) and
/// start at its usual tier.
fn drops_pin_of_8_slots_is_replaced(ctx: &Ctx) -> Result<()> {
    use aya::maps::MapData;
    use aya_obj::EbpfSectionKind;
    use aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_PERCPU_ARRAY;
    use aya_obj::maps::{LegacyMap, bpf_map_def};
    use trueroot_common::drop_idx;

    fresh()?;
    let pin = maps_dir().join("DROPS");
    fs::create_dir_all(maps_dir())?;
    let def = bpf_map_def {
        map_type: BPF_MAP_TYPE_PERCPU_ARRAY as u32,
        key_size: 4,
        value_size: 8,
        max_entries: 8,
        ..Default::default()
    };
    let obj = aya_obj::Map::Legacy(LegacyMap {
        def,
        inner_def: None,
        section_index: 0,
        section_kind: EbpfSectionKind::Maps,
        symbol_index: None,
        data: Vec::new(),
    });
    let old = MapData::create(obj, "DROPS", None).context("creating the 8-slot DROPS")?;
    old.pin(&pin).context("pinning the 8-slot DROPS")?;
    drop(old);

    let log = Path::new("/tmp/trueroot-vmtest-drops-upgrade.log");
    let d = ctx.start_daemon_logged("", &[], log);
    let status = ctx.wait_status(d.pid(), READY)?;
    let text = print_log(log);
    ensure!(
        text.contains("coverage trueroot_state_reset: DROPS"),
        "daemon did not log `coverage trueroot_state_reset: DROPS`"
    );
    let info = MapData::from_pin(&pin)
        .context("opening the DROPS pin")?
        .info()
        .context("DROPS map info")?;
    println!("DROPS pin after start: max_entries {}", info.max_entries());
    ensure!(
        info.max_entries() == drop_idx::LEN,
        "DROPS pin still has max_entries {} (want {})",
        info.max_entries(),
        drop_idx::LEN
    );
    print_tier(&status);
    // The leg's usual tier: T2 with BPF-LSM, T1 on `T1_LEGS`.
    let want = if T2_LEGS.contains(&ctx.distro.as_str()) {
        "T2"
    } else {
        "T1"
    };
    ensure!(
        status["tier"] == want,
        "the replaced DROPS pin cost the tier: {} (want {want}), reasons {}",
        status["tier"],
        status["reasons"]
    );
    drop(d);
    fresh()
}

/// What the loader compares before it takes over a pinned map (aya's
/// `create_pinned_by_name`): all but `map_extra`, which [`MapInfo`] does not
/// give and no map of the object sets.
#[derive(Clone, Debug, PartialEq)]
struct MapDef {
    ty: MapType,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
}

/// The maps of this build, as its daemon asks the kernel for them.
fn build_maps() -> Result<BTreeMap<String, MapDef>> {
    let obj = aya_obj::Object::parse(EBPF_OBJ).context("parsing the eBPF object")?;
    let ring = u32::try_from(Config::default().ringbuf_bytes)?;
    maps::ALL
        .iter()
        .map(|&name| {
            let m = obj
                .maps
                .get(name)
                .with_context(|| format!("{name} is not in the object"))?;
            let ty = bpf_map_type::try_from(m.map_type())
                .map_err(MapError::from)
                .and_then(MapType::try_from)
                .with_context(|| format!("the type of {name}"))?;
            // The kernel takes no value size for a ring, and aya passes none.
            let value = if ty == MapType::RingBuf {
                0
            } else {
                m.value_size()
            };
            let entries = if name == maps::EVENTS {
                ring
            } else {
                m.max_entries()
            };
            let def = MapDef {
                ty,
                key: m.key_size(),
                value,
                entries,
                flags: m.map_flags(),
            };
            Ok((name.to_owned(), def))
        })
        .collect()
}

/// A pinned map: which one the kernel has there, and its definition.
#[derive(Clone, Debug)]
struct Pin {
    id: u32,
    def: MapDef,
}

/// Every pinned map, as the kernel describes it.
fn pinned_maps() -> Result<BTreeMap<String, Pin>> {
    entries(&maps_dir())?
        .into_iter()
        .map(|name| {
            let info = MapInfo::from_pin(maps_dir().join(&name))
                .with_context(|| format!("reading the pin {name}"))?;
            let def = MapDef {
                ty: info
                    .map_type()
                    .with_context(|| format!("the type of the pin {name}"))?,
                key: info.key_size(),
                value: info.value_size(),
                entries: info.max_entries(),
                flags: info.map_flags(),
            };
            Ok((name, Pin { id: info.id(), def }))
        })
        .collect()
}

/// What a start over other pins changes, as sorted map names.
#[derive(Debug, Default, PartialEq)]
struct MapChanges {
    /// Pinned with another definition: the daemon has to reset them.
    replaced: Vec<String>,
    /// Not pinned yet.
    created: Vec<String>,
}

/// What a build with the maps `wanted` has to change when it starts over
/// `pins`. Worked out from the two sets of definitions at every run, so that
/// a map changed later is expected without anybody adding it to a list.
fn map_changes(pins: &BTreeMap<String, Pin>, wanted: &BTreeMap<String, MapDef>) -> MapChanges {
    let mut c = MapChanges::default();
    for (name, def) in wanted {
        match pins.get(name) {
            None => c.created.push(name.clone()),
            Some(pin) if pin.def != *def => c.replaced.push(name.clone()),
            Some(_) => {}
        }
    }
    c
}

/// The work maps among `pins` that the last daemon has no `SELF_IDS` row for:
/// this build makes them anew, since anyone could write to them.
fn unguarded_work_maps(pins: &BTreeMap<String, Pin>) -> Result<Vec<String>> {
    let rows = super::prevention::self_id_rows()?;
    let guarded = |id| {
        rows.contains(&SelfId {
            kind: self_kind::MAP,
            id,
        })
    };
    let work = [
        maps::ARGV_WORK,
        maps::RECOVER_WORK,
        maps::EXEC_EARLY,
        maps::EXEC_WORK,
    ];
    Ok(work
        .into_iter()
        .filter(|name| pins.get(*name).is_some_and(|pin| !guarded(pin.id)))
        .map(str::to_owned)
        .collect())
}

/// The maps a daemon's log reports as reset, sorted.
fn logged_resets(log: &str) -> Vec<String> {
    let mut names: Vec<String> = log
        .lines()
        .filter_map(|l| l.split_once("coverage trueroot_state_reset: "))
        .map(|(_, name)| name.trim().to_owned())
        .collect();
    names.sort();
    names
}

/// Where `cargo xtask vmtest` installs `TRUEROOT_VMTEST_PREV_BIN`: the
/// `trueroot` of an earlier release, the build an upgrade replaces
/// (`deploy/dogfood/setup.sh` keeps it as `trueroot.prev`).
pub(super) const PREV_BIN: &str = "/usr/local/bin/trueroot-prev";

/// The ring reader's `SEQ` check interval (`ring_seq::CHECK_EVERY`).
const SEQ_CHECK_EVERY: Duration = Duration::from_secs(2);

/// Starts `ctx`'s daemon with [`UPGRADE_CFG`] and its log in `log`, waits for
/// its first beat and checks it runs at the leg's usual tier: T2, or T1 on the
/// legs without BPF LSM.
fn start_at_usual_tier(ctx: &Ctx, what: &str, log: &Path) -> Result<DaemonGuard> {
    let d = ctx.start_daemon_logged(UPGRADE_CFG, &[], log);
    let status = ctx.wait_status(d.pid(), READY).with_context(|| {
        format!(
            "starting {what}; log:\n{}",
            fs::read_to_string(log).unwrap_or_default()
        )
    })?;
    println!("{what}:");
    print_tier(&status);
    let want = if T2_LEGS.contains(&ctx.distro.as_str()) {
        "T2"
    } else {
        "T1"
    };
    ensure!(
        status["tier"] == want,
        "{what} runs at {} (want {want}), reasons {}",
        status["tier"],
        status["reasons"]
    );
    Ok(d)
}

/// `CONFIG[idx]`, as pinned.
pub(super) fn pinned_config(idx: u32) -> Result<u64> {
    pinned_u64_array(maps::CONFIG)?
        .get(&idx, 0)
        .with_context(|| format!("reading CONFIG[{idx}]"))
}

/// [`start_at_usual_tier`], and what `CONFIG` held is still there: the
/// daemon did not replace the map, and its policy has a generation above
/// `generation`, the last one seen, which is then the new one. Alerts name
/// their rule by it, and an empty map starts again at 1.
fn start_with_config_kept(
    ctx: &Ctx,
    what: &str,
    log: &Path,
    generation: &mut u64,
) -> Result<DaemonGuard> {
    let d = start_at_usual_tier(ctx, what, log)?;
    let now = pinned_config(config_idx::POLICY_GEN)?;
    println!("{what}: policy generation {generation} -> {now}");
    let text = fs::read_to_string(log).with_context(|| format!("reading {}", log.display()))?;
    ensure!(
        !text.contains("trueroot_state_reset: CONFIG"),
        "{what} replaced the pinned CONFIG; log:\n{text}"
    );
    ensure!(
        now > *generation,
        "{what} has policy generation {now} after {generation}"
    );
    *generation = now;
    Ok(d)
}

/// [`start_with_config_kept`] over the pins another build left, for a build
/// with the maps `wanted`. The pins whose definition differs are replaced, and
/// each is reported as `trueroot_state_reset`; every other pin is still the
/// same map (its id says so), and each wanted map is pinned as wanted.
fn start_over_pins(
    ctx: &Ctx,
    what: &str,
    log: &Path,
    generation: &mut u64,
    wanted: &BTreeMap<String, MapDef>,
) -> Result<DaemonGuard> {
    let before = pinned_maps()?;
    let want = map_changes(&before, wanted);
    let mut anew = want.replaced.clone();
    anew.extend(unguarded_work_maps(&before)?);
    anew.sort();
    anew.dedup();
    let d = start_with_config_kept(ctx, what, log, generation)?;
    let after = pinned_maps()?;
    let replaced: Vec<String> = before
        .iter()
        .filter(|(name, old)| after.get(*name).is_none_or(|new| new.id != old.id))
        .map(|(name, _)| name.clone())
        .collect();
    let text = fs::read_to_string(log).with_context(|| format!("reading {}", log.display()))?;
    let logged = logged_resets(&text);
    println!(
        "{what}: maps replaced {replaced:?}, reported as reset {logged:?}, created {:?}",
        want.created
    );
    ensure!(
        replaced == anew,
        "{what} replaced the maps {replaced:?}, not {anew:?}; {:?} have another definition",
        want.replaced
    );
    ensure!(
        logged == want.replaced,
        "{what} reports the maps {logged:?} as reset, not {:?}",
        want.replaced
    );
    for (name, def) in wanted {
        let now = after.get(name).map(|p| &p.def);
        ensure!(
            now == Some(def),
            "{what}: the pin {name} is {now:?}, not {def:?}"
        );
    }
    Ok(d)
}

/// SIGTERM, as `systemctl stop` / `restart` sends it, and a clean exit.
fn stop_cleanly(mut d: DaemonGuard, what: &str, log: &Path) -> Result<()> {
    let st = d.sigterm_and_wait(Duration::from_secs(20))?;
    let text = print_log(log);
    ensure!(st.success(), "{what} exited {st} on SIGTERM");
    ensure!(
        !text.contains("panicked"),
        "{what} panicked; see its log above"
    );
    Ok(())
}

/// `POLICY_SEL[0]`: 0 while policy set A is live, 1 while B is.
fn live_policy_set() -> Result<u32> {
    use aya::maps::{Array, Map, MapData};
    let data =
        MapData::from_pin(maps_dir().join(maps::POLICY_SEL)).context("opening POLICY_SEL")?;
    let sel: Array<_, u32> = Array::try_from(Map::Array(data)).context("POLICY_SEL")?;
    Ok(sel.get(&0, 0).context("reading POLICY_SEL")? & 1)
}

/// Runs `/bin/true` `n` times.
fn run_true(n: u32) -> Result<()> {
    for _ in 0..n {
        let st = Command::new("/bin/true")
            .status()
            .context("running /bin/true")?;
        ensure!(st.success(), "/bin/true exited {st}");
    }
    Ok(())
}

/// The records the programs have stamped: the pinned `SEQ[0]`, summed
/// over CPUs.
fn seq_stamped() -> Result<u64> {
    use aya::maps::{Map, MapData, PerCpuArray};
    let pin = maps_dir().join(maps::SEQ);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    let seq: PerCpuArray<MapData, u64> =
        PerCpuArray::try_from(Map::PerCpuArray(data)).context("SEQ as PerCpuArray<u64>")?;
    Ok(seq.get(&0, 0).context("reading SEQ[0]")?.iter().sum())
}

/// Under this build's daemon: 20 execs are stamped, and once two `SEQ`
/// checks have passed (the second resolves everything stamped before the
/// first) nothing reads as a gap: `drops.seq_gap` 0 and no coverage event
/// with `tamper: ring_gap`. The check must be on, or 0 proves nothing.
fn sequenced_without_gap(ctx: &Ctx, what: &str, log: &Path) -> Result<()> {
    let text = fs::read_to_string(log).unwrap_or_default();
    ensure!(
        !text.contains("ring sequence check off"),
        "{what}: the ring sequence check is off; log:\n{text}"
    );
    let before = seq_stamped()?;
    run_true(20)?;
    let stamped = seq_stamped()?.wrapping_sub(before);
    ensure!(
        stamped >= 20,
        "{what}: SEQ moved by {stamped} over 20 execs"
    );
    sleep(SEQ_CHECK_EVERY * 2 + Duration::from_millis(500));
    // A status write after the second check.
    let beat = ctx.status_json()?["heartbeat_ns"].as_u64().unwrap_or(0);
    let mut status = serde_json::Value::Null;
    wait_until(
        "a heartbeat after two SEQ checks",
        SEQ_CHECK_EVERY * 5,
        || match ctx.status_json() {
            Ok(s) if s["heartbeat_ns"].as_u64() > Some(beat) => {
                status = s;
                true
            }
            _ => false,
        },
    )
    .context(what.to_owned())?;
    println!(
        "{what}: SEQ moved by {stamped} over 20 execs, drops.seq_gap {}",
        status["drops"]["seq_gap"]
    );
    ensure!(
        status["drops"]["seq_gap"].as_u64() == Some(0),
        "{what} reads as a ring gap: drops.seq_gap {}",
        status["drops"]["seq_gap"]
    );
    let tampered = ctx.events_matching(|e| {
        is_coverage(e) && coverage(e).is_some_and(|c| c.tamper.contains(&Tamper::RingGap))
    });
    ensure!(
        tampered.is_empty(),
        "{what}: {} coverage events with tamper ring_gap",
        tampered.len()
    );
    Ok(())
}

const UPGRADE_CFG: &str = "enforce_enabled = true\n";
pub(super) const UPGRADE_DIR: &str = "/var/tmp/trueroot-upgrade";
/// A file that no tagged process has to open; the policy audits it.
pub(super) const UPGRADE_DECOY: &str = "/var/tmp/trueroot-upgrade/decoy";
/// A file that the policy denies to an agent.
pub(super) const UPGRADE_SECRET: &str = "/var/tmp/trueroot-upgrade/secret";
/// In the words of v0.1.0-rc.2, which does not know all of today's.
pub(super) const UPGRADE_POLICY: &str = r#"version = 1

[[object_class]]
id = "decoy"
hook = "file_open"
paths = ["/var/tmp/trueroot-upgrade/decoy"]

[[rule]]
id = "decoy.test"
object_class = "decoy"
untagged_paths = ["/var/tmp/trueroot-upgrade/decoy"]
action = "deny"
mode = "audit"

[[object_class]]
id = "secret"
hook = "file_open"
paths = ["/var/tmp/trueroot-upgrade/secret"]

[[rule]]
id = "secret.agent"
object_class = "secret"
tags = ["AGENT"]
action = "deny"
mode = "enforce"
"#;

/// A process that was started as an agent and is a plain shell since. That it
/// is tagged is then written only in the sensor's maps: its program, its
/// arguments and its parent say nothing, so a daemon that lost the tag cannot
/// seed it again from `/proc`.
pub(super) struct TaggedShell {
    child: Child,
    ask: ChildStdin,
    answers: BufReader<ChildStdout>,
}

impl TaggedShell {
    pub(super) fn start() -> Result<Self> {
        let script = format!(
            "exec /bin/sh -c 'while read -r _; do \
             if true < {UPGRADE_SECRET}; then echo opened; \
             elif true < /dev/null; then echo refused; else echo no file opens; fi; done'"
        );
        let mut child = command(&[AGENT, "-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("spawning lt-agent")?;
        let ask = child.stdin.take().context("child stdin not piped")?;
        let answers = BufReader::new(child.stdout.take().context("child stdout not piped")?);
        Ok(Self {
            child,
            ask,
            answers,
        })
    }

    pub(super) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The shell itself, not a child of it, opens [`UPGRADE_SECRET`]. Whether
    /// it could.
    pub(super) fn opens_the_secret(&mut self) -> Result<bool> {
        self.ask
            .write_all(b"\n")
            .context("asking the tagged shell")?;
        let mut answer = String::new();
        self.answers.read_line(&mut answer)?;
        match answer.trim() {
            "opened" => Ok(true),
            "refused" => Ok(false),
            other => Err(anyhow!("the tagged shell answered {other:?}")),
        }
    }
}

impl Drop for TaggedShell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Under the daemon just started, `agent` still has its tag and
/// [`UPGRADE_POLICY`] is in force: [`UPGRADE_SECRET`] is denied to it (on
/// `T1_LEGS`, which cannot deny, the open is recorded) and to nobody else.
/// The daemon has replaced the links of the one before it by its first beat,
/// so the answer is from its own programs.
fn policy_holds(ctx: &Ctx, agent: &mut TaggedShell, what: &str) -> Result<()> {
    let status = ctx.status_json()?;
    ensure!(
        status["policy"]["last_error"].is_null(),
        "{what}: policy {}",
        status["policy"]
    );
    fs::read(UPGRADE_SECRET)
        .with_context(|| format!("{what}: an untagged read of {UPGRADE_SECRET}"))?;
    let opened = agent.opens_the_secret()?;
    let pid = agent.pid();
    let e = ctx
        .wait_event(
            |e| {
                is_policy(e)
                    && file_path(e) == Some(UPGRADE_SECRET)
                    && e.process.as_ref().is_some_and(|p| p.pid == pid)
            },
            EV,
        )
        .with_context(|| {
            format!("{what}: no record of the tagged shell's open (opened: {opened})")
        })?;
    println!(
        "{what}: tagged shell {pid} opened the secret: {opened}; rule {:?}, effective {:?}, tags {:?}",
        rule_id(&e),
        effective(&e),
        tags(&e)
    );
    ensure!(
        rule_id(&e) == Some("secret.agent") && tags(&e).contains(&Tag::Agent),
        "{what}: the record of the open: {}",
        show(&e)
    );
    if T2_LEGS.contains(&ctx.distro.as_str()) {
        ensure!(
            !opened && effective(&e) == Some(Effective::Denied),
            "{what}: the open was not denied (opened: {opened}): {}",
            show(&e)
        );
    } else {
        ensure!(opened, "{what}: the open failed on a leg that cannot deny");
    }
    Ok(())
}

/// What `trueroot --version` prints: the release, and the commit.
fn version(ctx: &Ctx) -> Result<String> {
    let out = ctx.trueroot_cli(&["--version"]);
    ensure!(out.status.success(), "--version exited {}", out.status);
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// `ctx` with the daemon of [`PREV_BIN`], its version, and this build's.
pub(super) fn earlier_release(ctx: &Ctx) -> Result<(Ctx, String, String)> {
    ensure!(
        Path::new(PREV_BIN).exists(),
        "{PREV_BIN} is missing: run with TRUEROOT_VMTEST_PREV_BIN=<the musl trueroot of an earlier release>"
    );
    let prev = ctx.with_bin(Path::new(PREV_BIN));
    let (from, to) = (version(&prev)?, version(ctx)?);
    ensure!(from != to, "{PREV_BIN} is this build: {to}");
    Ok((prev, from, to))
}

/// The dogfood upgrade (`deploy/dogfood/setup.sh` step 4: install the new
/// binary, `systemctl restart`) over the pins of an earlier release, then the
/// downgrade and the upgrade back. Each start must reach the leg's usual tier
/// and each SIGTERM exit cleanly.
///
/// Any release will do that this build differs from in at least one pinned
/// map; without such a map the run would be a restart, and is refused. Which
/// maps differ is worked out ([`map_changes`]). From v0.1.0-rc.2, which has no
/// `ALERTS` ring, several are new.
///
/// Through all four starts:
/// - exactly the maps with another definition are reset, and reported;
///   besides them only a work map that the last daemon did not guard is made
///   anew ([`unguarded_work_maps`]): `RECOVER_WORK` after 0.1.0-rc.3, from
///   which only the upgrade is promised;
/// - a process tagged under the first daemon stays tagged, and the policy
///   keeps the protected file from it ([`policy_holds`]);
/// - `CONFIG` is kept: the policy generation goes on from build to build, and
///   the decoy count of the earlier build's policy is still there after the
///   upgrade, which writes only the other set.
///
/// The earlier build runs over pins it may not know, while this build's
/// programs, still attached after its clean stop, may stamp records it
/// reads. After the upgrade back those records, and whatever the earlier
/// build's programs left in the ring, must not read as a gap.
fn upgrade_over_prev_pins(ctx: &Ctx) -> Result<()> {
    let (prev, from, to) = earlier_release(ctx)?;
    println!("upgrade from {from} to {to}");
    let log = Path::new("/tmp/trueroot-upgrade.log");
    let mut generation = 0;
    fresh()?;

    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    write(UPGRADE_DECOY, "x\n")?;
    write(UPGRADE_SECRET, "x\n")?;
    write(&format!("{POLICY_DIR}/active.toml"), UPGRADE_POLICY)?;
    let what = "the earlier build";
    let old = start_with_config_kept(&prev, what, log, &mut generation)?;
    let mut agent = TaggedShell::start()?;
    policy_holds(&prev, &mut agent, what)?;
    run_true(5)?;
    stop_cleanly(old, what, log)?;
    let set = live_policy_set()?;
    let decoys = config_idx::UNTAGGED_N_A + set;
    ensure!(
        pinned_config(decoys)? == 1,
        "the earlier build counts {} decoys, not 1",
        pinned_config(decoys)?
    );

    let pins = pinned_maps()?;
    let ours = build_maps()?;
    let changes = map_changes(&pins, &ours);
    println!("maps that differ from {from} to {to}: {changes:?}");
    ensure!(
        changes != MapChanges::default(),
        "no pinned map is new or changed from {from} to {to}: this would test a restart, not an upgrade"
    );
    let theirs = pins.into_iter().map(|(name, p)| (name, p.def)).collect();

    let what = "this build over the earlier pins";
    let d = start_over_pins(ctx, what, log, &mut generation, &ours)?;
    ensure!(
        live_policy_set()? != set && pinned_config(decoys)? == 1,
        "{what}: policy set {} is live after {set}, and the decoy count of the earlier policy is {}, not 1",
        live_policy_set()?,
        pinned_config(decoys)?
    );
    policy_holds(ctx, &mut agent, what)?;
    sequenced_without_gap(ctx, what, log)?;
    stop_cleanly(d, what, log)?;

    let what = "the earlier build after the downgrade";
    let old = start_over_pins(&prev, what, log, &mut generation, &theirs)?;
    policy_holds(&prev, &mut agent, what)?;
    run_true(5)?;
    stop_cleanly(old, what, log)?;

    let what = "this build after the upgrade back";
    let d = start_over_pins(ctx, what, log, &mut generation, &ours)?;
    policy_holds(ctx, &mut agent, what)?;
    sequenced_without_gap(ctx, what, log)?;
    stop_cleanly(d, what, log)?;
    drop(agent);
    remove_dir(POLICY_DIR)?;
    remove_dir(UPGRADE_DIR)?;
    fresh()
}

/// A `core` group failure (Tx) after a previous daemon left its links
/// pinned: the Tx daemon must not beat `HEARTBEAT`, must not write
/// `CONFIG`, and must remove the old links (logging the fail-open). After a
/// daemon that enforced it may beat while it loads, not once it is at Tx.
fn core_reject_is_tx_and_unpins_old_links(ctx: &Ctx) -> Result<()> {
    core_reject_after(ctx, "")?;
    core_reject_after(ctx, "enforce_enabled = true\n")
}

fn core_reject_after(ctx: &Ctx, cfg: &str) -> Result<()> {
    crate::hold::bare("reads which programs are attached");
    println!("config: {cfg:?}");
    fresh()?;
    let (mut a, _) = start_ready(ctx, cfg, &[])?;
    let initial = ctx.trueroot_prog_count();
    ensure!(initial > 0, "nothing loaded");
    a.sigterm_and_wait(Duration::from_secs(10))?;
    ensure!(
        ctx.trueroot_prog_count() == initial,
        "links did not survive SIGTERM"
    );

    // A sentinel the Tx daemon must leave alone, and the last beat.
    const SENTINEL: u64 = 7;
    pinned_u64_array("CONFIG")?.set(config_idx::ENFORCE_ENABLED, &SENTINEL, 0)?;
    let beat_before = pinned_u64_array("HEARTBEAT")?.get(&0, 0)?;

    let log = Path::new("/tmp/trueroot-vmtest-core-reject.log");
    let reject = &["--test-reject-program", "sched_process_exec"];
    let (b, status) = start_logged(ctx, cfg, reject, log)?;
    let beat_at_tx = pinned_u64_array("HEARTBEAT")?.get(&0, 0)?;
    print_tier(&status);
    let text = print_log(log);
    ensure!(status["tier"] == "Tx", "tier {} (want Tx)", status["tier"]);
    ensure!(
        reasons(&status)
            .iter()
            .any(|r| r.contains("verifier rejected sched_process_exec")),
        "no `verifier rejected sched_process_exec` reason: {:?}",
        reasons(&status)
    );
    ensure!(
        status["hooks_failed"] == serde_json::json!(["sched_process_exec"]),
        "hooks_failed {}",
        status["hooks_failed"]
    );
    // Give a wrongly beating daemon time to show itself.
    sleep(Duration::from_secs(2));
    let beat_after = pinned_u64_array("HEARTBEAT")?.get(&0, 0)?;
    let enforce = pinned_u64_array("CONFIG")?.get(&config_idx::ENFORCE_ENABLED, 0)?;
    println!(
        "HEARTBEAT {beat_before} -> {beat_at_tx} -> {beat_after}; \
         CONFIG[ENFORCE_ENABLED] = {enforce}"
    );
    ensure!(beat_after == beat_at_tx, "the Tx daemon beat HEARTBEAT");
    ensure!(
        !cfg.is_empty() || beat_at_tx == beat_before,
        "beat for a daemon that did not enforce"
    );
    ensure!(enforce == SENTINEL, "the Tx daemon rewrote CONFIG");
    ensure!(
        !Path::new(PIN_ROOT).join("links").exists()
            && !Path::new(PIN_ROOT).join("links_new").exists()
            && !Path::new(PIN_ROOT).join("links_old").exists(),
        "old link pins still present"
    );
    ensure!(
        text.contains("host UNPROTECTED (fail open)"),
        "the Tx daemon did not log the fail-open unpin"
    );
    let n = settle(ctx, |n| n == 0);
    ensure!(n == 0, "{n} trueroot programs still loaded at Tx");
    drop(b);
    fresh()
}

/// Loaded maps with the name of the task storage map, pinned or not.
fn task_storage_maps() -> Result<usize> {
    let mut n = 0;
    for info in aya::maps::loaded_maps() {
        match info {
            Ok(i) => n += usize::from(i.name_as_str() == Some(maps::TASK_LINEAGE)),
            // Freed between listing and reading.
            Err(aya::maps::MapError::SyscallError(e))
                if e.io_error.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).context("listing maps"),
        }
    }
    Ok(n)
}

/// `--test-affected-kernel` stands in for a kernel without the fix. The
/// refusal removes every link and map an earlier daemon left pinned, and does
/// so again when nothing is pinned. With `allow_affected_kernel = true` the
/// daemon loads, and its coverage events say that the setting is in use.
fn refused_kernel_removes_all_pins(ctx: &Ctx) -> Result<()> {
    const AFFECTED: &[&str] = &["--test-affected-kernel"];

    fresh()?;
    let (mut a, _) = start_ready(ctx, "", &[])?;
    a.sigterm_and_wait(Duration::from_secs(10))?;
    ensure!(ctx.trueroot_prog_count() > 0, "no pinned program was left");
    ensure!(
        task_storage_maps()? > 0,
        "no task storage map was left, so this proves nothing"
    );

    let log = Path::new("/tmp/trueroot-vmtest-refused-kernel.log");
    for pass in ["over an earlier daemon's pins", "with nothing pinned"] {
        let (mut b, status) = start_logged(ctx, "", AFFECTED, log)?;
        print_tier(&status);
        print_log(log);
        ensure!(
            status["tier"] == "Tx" && status["kernel_check"]["verdict"] == "affected",
            "{pass}: tier {}, kernel_check {}",
            status["tier"],
            status["kernel_check"]
        );
        let n = settle(ctx, |n| n == 0);
        ensure!(n == 0, "{pass}: {n} trueroot programs still loaded");
        let left: Vec<_> = match fs::read_dir(PIN_ROOT) {
            Ok(dir) => dir.collect::<io::Result<_>>()?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).context("listing the pins"),
        };
        ensure!(left.is_empty(), "{pass}: still pinned: {left:?}");
        wait_until("the task storage map to be freed", SETTLE, || {
            matches!(task_storage_maps(), Ok(0))
        })?;
        b.sigterm_and_wait(Duration::from_secs(10))?;
    }

    let (d, status) = start_ready(ctx, "allow_affected_kernel = true\n", AFFECTED)?;
    print_tier(&status);
    ensure!(status["tier"] != "Tx", "the override did not load");
    let e = ctx
        .wait_event(is_coverage, Duration::from_secs(10))
        .context("no coverage event")?;
    let why = &coverage(&e).context("no coverage data")?.tier_reasons;
    ensure!(
        why.iter().any(|r| r.contains("allow_affected_kernel")),
        "the coverage event does not name the override: {why:?}"
    );
    drop(d);
    fresh()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_removes_pins_status_pid_file_and_the_boot_assessment_state() {
        let d = tempfile::tempdir().unwrap();
        let pins = d.path().join("bpf");
        fs::create_dir_all(pins.join("links")).unwrap();
        let status = d.path().join("status.json");
        let pid = d.path().join("trueroot.pid");
        let ba = d.path().join("boot-assess.json");
        fs::write(&status, "{}").unwrap();
        fs::write(&pid, "1 1").unwrap();
        fs::write(&ba, "{\"latched\":true}").unwrap();
        fresh_in(&pins, &status, &pid, &ba).unwrap();
        assert!(!pins.exists() && !status.exists());
        assert!(!pid.exists(), "the next daemon would say after_crash");
        assert!(!ba.exists(), "boot-assess.json survived the reset");
        // Nothing left to remove is not an error.
        fresh_in(&pins, &status, &pid, &ba).unwrap();
    }

    /// This build's maps, pinned as they are.
    fn own_pins() -> BTreeMap<String, Pin> {
        (1..)
            .zip(build_maps().unwrap())
            .map(|(id, (name, def))| (name, Pin { id, def }))
            .collect()
    }

    #[test]
    fn a_start_over_the_same_maps_changes_none() {
        let ours = build_maps().unwrap();
        assert_eq!(ours.len(), maps::ALL.len());
        assert_eq!(map_changes(&own_pins(), &ours), MapChanges::default());
    }

    #[test]
    fn the_rollback_scenario_knows_the_size_of_a_work_map() {
        let size = build_maps().unwrap()[maps::RECOVER_WORK].value;
        assert_eq!(size as usize, super::super::prevention::WORK_BYTES);
    }

    /// Each property the loader compares makes a map one to reset, and a map
    /// that no pin exists for is one to create.
    #[test]
    fn a_map_that_differs_is_replaced_and_a_missing_one_created() {
        let ours = build_maps().unwrap();
        let edits: [fn(&mut MapDef); 5] = [
            |d| d.ty = MapType::LruHash,
            |d| d.key += 4,
            |d| d.value += 24,
            |d| d.entries += 1,
            |d| d.flags ^= 1,
        ];
        for (i, edit) in edits.iter().enumerate() {
            let mut pins = own_pins();
            edit(&mut pins.get_mut(maps::FOREIGN_CODE).unwrap().def);
            pins.remove(maps::ALERTS);
            // A map only the earlier build has is left alone.
            let gone = pins[maps::CONFIG].clone();
            pins.insert("GONE".to_owned(), gone);
            let want = MapChanges {
                replaced: vec![maps::FOREIGN_CODE.to_owned()],
                created: vec![maps::ALERTS.to_owned()],
            };
            assert_eq!(map_changes(&pins, &ours), want, "edit {i}");
        }
    }

    /// The daemon's ring size is the config's, and `MapDef` leaves out
    /// `map_extra`, which the loader compares too.
    #[test]
    fn build_maps_are_what_the_loader_asks_for() {
        let ours = build_maps().unwrap();
        let ring = &ours[maps::EVENTS];
        assert_eq!(u64::from(ring.entries), Config::default().ringbuf_bytes);
        assert_eq!((ring.key, ring.value), (0, 0));
        let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
        for name in maps::ALL {
            assert_eq!(obj.maps[*name].map_extra(), 0, "{name}");
        }
    }

    #[test]
    fn logged_resets_are_read_from_the_daemon_log() {
        let log = "<6>INFO started\n\
                   <4>WARN coverage trueroot_state_reset: NET_STATS\n\
                   <4>WARN pinned map NET_STATS has max_entries 18, the object wants 19\n\
                   <4>WARN coverage trueroot_state_reset: DROPS\n";
        assert_eq!(logged_resets(log), ["DROPS", "NET_STATS"]);
        assert!(logged_resets("<6>INFO started\n").is_empty());
    }

    #[test]
    fn the_upgrade_policy_counts_one_decoy_and_guards_the_secret() {
        let p = trueroot_policy::parse(UPGRADE_POLICY).unwrap();
        trueroot_policy::check(&p).unwrap();
        assert_eq!(p.rule[0].untagged_paths, [UPGRADE_DECOY]);
        assert_eq!(p.object_class[1].paths, [UPGRADE_SECRET]);
        for file in [UPGRADE_DECOY, UPGRADE_SECRET] {
            assert!(Path::new(file).starts_with(UPGRADE_DIR), "{file}");
        }
    }

    #[test]
    fn settle_waits_for_as_long_as_the_count_falls() {
        let limit = Duration::from_millis(200);
        let start = Instant::now();
        let falling = || 10_usize.saturating_sub((start.elapsed().as_millis() / 60) as usize);
        assert_eq!(settle_on(falling, limit, |n| n == 0), 0);
        assert!(start.elapsed() > limit, "the count fell too fast to tell");
    }

    #[test]
    fn settle_gives_up_on_a_count_that_does_not_fall() {
        let limit = Duration::from_millis(200);
        assert_eq!(settle_on(|| 6, limit, |n| n == 0), 6);
        // Up and down again is no progress.
        let calls = std::cell::Cell::new(0);
        let wavers = || {
            calls.set(calls.get() + 1);
            6 + calls.get() % 2
        };
        assert!(settle_on(wavers, limit, |n| n == 0) >= 6);
    }
}
