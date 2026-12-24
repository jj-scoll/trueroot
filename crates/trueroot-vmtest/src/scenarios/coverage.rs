//! Task 11 scenario: a ring-buffer overflow is reported, at once, in a
//! coverage event that agrees with `status.json`. EDR item 4 scenario: ring
//! records that never arrive are `drops.seq_gap` and `tamper: ring_gap`.
//! EDR item 8 C scenarios: the two exec counts stay level under load, and a
//! count that runs ahead of the other is `tamper: hook_starved` or
//! `trampoline_starved`.
//! Item 8 D scenarios: the exec canary. Item 8 E scenarios: hook-site
//! integrity (`integrity_*`).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use aya::maps::{Array, Map, MapData, PerCpuArray, PerCpuValues};
use trueroot_common::{maps, xcount};
use trueroot_events::{Coverage, CoverageStatus, Event, Tag, Tamper};

use super::Scenario;
use super::lineage::{
    AGENT, CATALOGUE, entity, exec_by_pid, in_chain, install_fixtures, run, show, tags,
};
use super::loader::{READY, fresh, start_ready};
use super::policy::in_pause;
use crate::ctx::{Ctx, DaemonGuard, PIN_ROOT, STALLED, with_window};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "ringbuf_overflow_emits_coverage",
        distros: &[],
        run: ringbuf_overflow_emits_coverage,
    },
    Scenario {
        name: "start_backlog_reaches_the_pipeline",
        distros: &[],
        run: start_backlog_reaches_the_pipeline,
    },
    Scenario {
        name: "stop_delivers_what_the_ring_holds",
        distros: &[],
        run: stop_delivers_what_the_ring_holds,
    },
    Scenario {
        name: "ring_gap_detected",
        distros: &[],
        run: ring_gap_detected,
    },
    Scenario {
        name: "canary_round_trips",
        distros: &[],
        run: canary_round_trips,
    },
    Scenario {
        name: "canary_late_under_consumer_pause",
        distros: &[],
        run: canary_late_under_consumer_pause,
    },
    Scenario {
        name: "canary_missing_when_exec_blinded",
        distros: &[],
        run: canary_missing_when_exec_blinded,
    },
    Scenario {
        name: "canary_quiet_under_ring_flood",
        distros: &[],
        run: canary_quiet_under_ring_flood,
    },
    Scenario {
        name: "cross_hook_balanced",
        distros: &[],
        run: cross_hook_balanced,
    },
    Scenario {
        name: "cross_hook_fallback_balanced",
        distros: &[],
        run: cross_hook_fallback_balanced,
    },
    Scenario {
        name: "cross_hook_starved_detected",
        distros: &[],
        run: cross_hook_starved_detected,
    },
    Scenario {
        name: "cross_hook_trampoline_starved_detected",
        distros: &[],
        run: cross_hook_trampoline_starved_detected,
    },
    Scenario {
        name: "skipped_exec_is_recorded",
        distros: &[],
        run: skipped_exec_is_recorded,
    },
    Scenario {
        name: "exec_burst_recorded_or_counted",
        distros: &[],
        run: exec_burst_recorded_or_counted,
    },
    Scenario {
        name: "integrity_clean",
        distros: &[],
        run: integrity_clean,
    },
    Scenario {
        name: "integrity_kprobe_is_finding",
        distros: &[],
        run: integrity_kprobe_is_finding,
    },
    Scenario {
        name: "integrity_filtered_views_tamper",
        distros: &[],
        run: integrity_filtered_views_tamper,
    },
];

/// At most this many `/bin/true` execs.
const EXECS: u32 = 20_000;
/// The helper gives up after this long even if it has not run [`EXECS`]
/// (a slow emulated guest); overflow only needs the first few hundred.
pub(super) const FLOOD_BUDGET: Duration = Duration::from_secs(60);
/// The consumer pause (`--test-pause-consumer-ms`).
const PAUSE: Duration = Duration::from_millis(3000);
/// A coverage event must appear this soon after the drops.
const WITHIN: Duration = Duration::from_secs(10);

pub(super) fn coverage(e: &Event) -> Option<&Coverage> {
    e.lineage.as_ref()?.coverage.as_ref()
}

pub(super) fn is_coverage(e: &Event) -> bool {
    e.event.action == "coverage"
}

/// Runs `/bin/true` up to [`EXECS`] times (or until [`FLOOD_BUDGET`]),
/// stopping early once `done()` holds (checked every 100 execs).
pub(super) fn flood(done: impl Fn() -> bool) -> Result<u32> {
    let start = Instant::now();
    let mut n = 0;
    while n < EXECS && start.elapsed() < FLOOD_BUDGET {
        if n % 100 == 0 && n > 0 && done() {
            break;
        }
        let status = Command::new("/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("running /bin/true")?;
        ensure!(status.success(), "/bin/true exited {status}");
        n += 1;
    }
    Ok(n)
}

/// More exit records than the pipeline's raw queue (`PIPELINE_QUEUE`, 4096)
/// has slots, and few enough for the default 8 MiB ring to hold them all
/// (under 1 MiB of it).
const BACKLOG: usize = 8000;
/// The consumer pause the backlog has to be made in, in the first attempt
/// ([`with_window`]).
const BACKLOG_PAUSE: Duration = Duration::from_secs(10);

/// Forks a child that exits at once: one exit record. Returns its pid.
pub(super) fn fork_and_exit() -> Result<u32> {
    // SAFETY: the child calls only `_exit`, which is async-signal-safe.
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => Err(std::io::Error::last_os_error()).context("fork"),
        // SAFETY: as above.
        0 => unsafe { libc::_exit(0) },
        _ => {
            // SAFETY: a null status pointer is allowed.
            let r = unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
            ensure!(r == pid, "waitpid: {}", std::io::Error::last_os_error());
            Ok(pid.cast_unsigned())
        }
    }
}

/// A daemon whose consumer, paused for `pause`, has [`BACKLOG`] exits of this
/// process's children in front of it, all still in the ring. And when it was
/// ready.
fn start_with_backlog(ctx: &Ctx, pause: Duration) -> Result<(DaemonGuard, Instant)> {
    fresh()?;
    let (d, _) = start_ready(
        ctx,
        "coverage_interval_s = 3600\n",
        &["--test-pause-consumer-ms", &pause.as_millis().to_string()],
    )?;
    let ready = Instant::now();
    for _ in 0..BACKLOG {
        fork_and_exit()?;
    }
    println!("{BACKLOG} exits in {:?}", ready.elapsed());
    in_pause(ready, pause)?;
    Ok((d, ready))
}

/// The exit of a child of this process.
fn mine(e: &Event) -> bool {
    e.event.action == "exit"
        && e.process
            .as_ref()
            .and_then(|p| p.parent.as_ref())
            .is_some_and(|p| p.pid == std::process::id())
}

/// Records that were in the ring before the reader's first drain all reach
/// the ECS file, although they are more than the pipeline queue takes at
/// once. The hooks run before the reader does, so a busy host makes such a
/// backlog at every start; here the paused consumer does.
fn start_backlog_reaches_the_pipeline(ctx: &Ctx) -> Result<()> {
    with_window(BACKLOG_PAUSE, |pause| start_backlog_arrives(ctx, pause))
}

fn start_backlog_arrives(ctx: &Ctx, pause: Duration) -> Result<()> {
    let (d, _) = start_with_backlog(ctx, pause)?;
    // Nothing arrives before the pause is over.
    let got = ctx
        .wait_events("exits in the feed", BACKLOG, pause + STALLED, mine)
        .len();
    // Two status writes later the counters cover the whole drain.
    std::thread::sleep(Duration::from_secs(2));
    let s = ctx.status_json()?;
    println!(
        "{got} of {BACKLOG} exits arrived; drops {}; queue_drops {}; canary {}",
        s["drops"], s["pipeline"]["queue_drops"], s["canary"]
    );
    ensure!(
        s["pipeline"]["queue_drops"].as_u64() == Some(0),
        "the start backlog was dropped: queue_drops {}, {got} of {BACKLOG} exits arrived",
        s["pipeline"]["queue_drops"]
    );
    ensure!(got == BACKLOG, "{got} of {BACKLOG} exits arrived");
    ensure!(
        s["drops"]["exit"].as_u64() == Some(0) && s["drops"]["seq_gap"].as_u64() == Some(0),
        "the ring itself lost records: {}",
        s["drops"]
    );
    ensure!(
        s["canary"]["missed"].as_u64() == Some(0),
        "a canary round read as missing: {}",
        s["canary"]
    );
    drop(d);
    fresh()
}

/// A daemon stopped before its reader took one record (here the consumer is
/// still paused) delivers what the ring holds before it exits. The record of
/// the signal that stops it can be such a one.
fn stop_delivers_what_the_ring_holds(ctx: &Ctx) -> Result<()> {
    with_window(BACKLOG_PAUSE, |pause| stop_delivers_backlog(ctx, pause))
}

fn stop_delivers_backlog(ctx: &Ctx, pause: Duration) -> Result<()> {
    let (mut d, ready) = start_with_backlog(ctx, pause)?;
    let before = ctx.events_matching(mine).len();
    // Once the pause is over the reader delivers them without a stop.
    in_pause(ready, pause)?;
    ensure!(
        before == 0,
        "{before} exits arrived during the pause: nothing is tested"
    );
    let stop = Instant::now();
    let st = d.sigterm_and_wait(Duration::from_secs(60))?;
    ensure!(st.success(), "the daemon exited {st} on SIGTERM");
    let got = ctx.events_matching(mine).len();
    println!(
        "{got} of {BACKLOG} exits arrived; the stop took {:?}",
        stop.elapsed()
    );
    ensure!(got == BACKLOG, "{got} of {BACKLOG} exits arrived");
    fresh()
}

/// A 64 KiB ring with a consumer paused for 3 s overflows under the flood.
/// `coverage_interval_s` is an hour, so every event after the first can only
/// be the immediate, change-triggered one.
fn ringbuf_overflow_emits_coverage(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(
        ctx,
        "ringbuf_bytes = 65536\ncoverage_interval_s = 3600\n",
        &["--test-pause-consumer-ms", &PAUSE.as_millis().to_string()],
    )?;
    let ready = Instant::now();

    // The 3 s pause starts when the reader thread starts, which is before the
    // first status write `start_ready` waits for, so the flood begins inside
    // the window with ~2.9 s to spare; overflow needs only the first few
    // hundred execs. The flood runs until the pause is surely over and
    // `status.json` (read from the kernel counters each heartbeat) shows
    // exec drops, not for a fixed count.
    let ran = flood(|| {
        ready.elapsed() >= PAUSE
            && ctx
                .status_json()
                .is_ok_and(|s| s["drops"]["exec"].as_u64() > Some(0))
    })?;
    println!("ran {ran} execs of /bin/true");

    let first = ctx
        .wait_event(
            |e| is_coverage(e) && coverage(e).is_some_and(|c| c.kernel_drops.exec > 0),
            WITHIN,
        )
        .context("no coverage event with kernel_drops.exec > 0")?;
    let c = coverage(&first).context("coverage event without coverage data")?;
    ensure!(
        c.status == CoverageStatus::Degraded,
        "new drops must read degraded, got {}",
        c.status.as_str()
    );

    // The drops have stopped (the consumer resumed and the flood is over):
    // wait until two heartbeats' status writes agree on drops.exec, so the
    // last change has been reported, then compare with the status file the
    // same daemon writes.
    let deadline = Instant::now() + WITHIN;
    let mut last = (0u64, None::<u64>);
    let exec = loop {
        let status = ctx.status_json()?;
        let beat = status["heartbeat_ns"].as_u64().unwrap_or(0);
        let exec = status["drops"]["exec"]
            .as_u64()
            .context("status.json has no drops.exec")?;
        if beat > last.0 {
            if last.1 == Some(exec) {
                break exec;
            }
            last = (beat, Some(exec));
        }
        ensure!(
            Instant::now() < deadline,
            "status.json drops.exec still changing after {WITHIN:?}: {exec}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    ensure!(exec > 0, "status.json drops.exec is {exec}");
    // A refused reserve stamps no sequence (EDR item 4): an overflow is not
    // a ring gap.
    let status = ctx.status_json()?;
    ensure!(
        status["drops"]["seq_gap"].as_u64() == Some(0),
        "an overflow must not read as a ring gap: drops.seq_gap {}",
        status["drops"]["seq_gap"]
    );
    let matching = ctx
        .wait_event(
            |e| is_coverage(e) && coverage(e).is_some_and(|c| c.kernel_drops.exec == exec),
            WITHIN,
        )
        .with_context(|| format!("no coverage event with kernel_drops.exec == {exec}"))?;
    println!(
        "coverage event {} reports kernel_drops.exec {exec}, as status.json does",
        matching.event.id
    );

    // The same event reached the store: `trueroot coverage` reads it there.
    let deadline = Instant::now() + WITHIN;
    loop {
        let out = ctx.trueroot_cli(&["coverage", "--json"]);
        if out.status.success()
            && let Ok(e) = serde_json::from_slice::<Event>(&out.stdout)
            && coverage(&e).is_some_and(|c| c.kernel_drops.exec > 0)
        {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "`trueroot coverage` shows no event with drops within {WITHIN:?}: exit {:?}, {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        std::thread::sleep(Duration::from_millis(200));
    }

    drop(d);
    fresh()
}

/// Counters each CPU's `SEQ` skips in [`ring_gap_detected`].
const SKIP: u64 = 1000;

/// EDR item 4: stands in for a rootkit that discards reserved records (a
/// hook on `bpf_ringbuf_submit`) by moving every CPU's pinned `SEQ` counter
/// [`SKIP`] ahead, so [`SKIP`] sequences per CPU are never delivered. The
/// reader's flush to a later `SEQ` reading counts them: `status.json`
/// `drops.seq_gap` reaches at least [`SKIP`] / 2 and an immediate coverage
/// event reads degraded with `tamper: ring_gap`.
fn ring_gap_detected(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, "coverage_interval_s = 3600\n", &[])?;
    // The reader takes its baseline `SEQ` reading when its thread starts,
    // before the first status write `start_ready` waits for.
    let status = ctx.status_json()?;
    ensure!(
        status["drops"]["seq_gap"].as_u64() == Some(0),
        "a fresh daemon reads drops.seq_gap {}",
        status["drops"]["seq_gap"]
    );

    let pin = std::path::Path::new(PIN_ROOT).join("maps").join(maps::SEQ);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    let mut seq: PerCpuArray<MapData, u64> =
        PerCpuArray::try_from(Map::PerCpuArray(data)).context("SEQ as PerCpuArray<u64>")?;
    let now = seq.get(&0, 0).context("reading SEQ[0]")?;
    let ahead: Vec<u64> = now.iter().map(|v| v + SKIP).collect();
    println!("moving SEQ on {} CPUs by {SKIP}", ahead.len());
    seq.set(0, PerCpuValues::try_from(ahead)?, 0)
        .context("writing SEQ[0]")?;
    // Some records after the skip (the flush does not need them: it counts
    // a CPU that delivers nothing).
    let ran = flood(|| true)?;
    println!("ran {ran} execs of /bin/true");

    // A stamp racing the read and the write above can shrink one CPU's skip
    // only by the few records it stamped in between.
    let deadline = Instant::now() + WITHIN;
    let gap = loop {
        let gap = ctx.status_json()?["drops"]["seq_gap"].as_u64().unwrap_or(0);
        if gap >= SKIP / 2 {
            break gap;
        }
        ensure!(
            Instant::now() < deadline,
            "status.json drops.seq_gap still {gap} after {WITHIN:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    println!("status.json drops.seq_gap {gap}");

    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| {
                        c.kernel_drops.seq_gap >= SKIP / 2 && c.tamper.contains(&Tamper::RingGap)
                    })
            },
            WITHIN,
        )
        .context("no coverage event with kernel_drops.seq_gap and tamper ring_gap")?;
    let c = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        c.status == CoverageStatus::Degraded,
        "a ring gap must read degraded, got {}",
        c.status.as_str()
    );
    println!(
        "coverage event {} reports seq_gap {} with tamper ring_gap",
        e.event.id, c.kernel_drops.seq_gap
    );

    drop(d);
    fresh()
}

/// A canary every 2 s, judged after 1 s (item 8 D).
const CANARY_CFG: &str =
    "canary_interval_s = 2\ncanary_deadline_ms = 1000\ncoverage_interval_s = 3600\n";
/// How long each canary scenario watches.
const CANARY_WATCH: Duration = Duration::from_secs(25);

/// `status.json` `canary`, printed.
fn canary_status(ctx: &Ctx) -> Result<serde_json::Value> {
    let c = ctx.status_json()?["canary"].clone();
    ensure!(c.is_object(), "status.json has no canary block");
    Ok(c)
}

/// Watches [`CANARY_WATCH`]: `canary_missing` must never be in
/// `status.json` `tamper`. Returns the last `canary` block.
fn watch_no_missing(ctx: &Ctx) -> Result<serde_json::Value> {
    let end = Instant::now() + CANARY_WATCH;
    while Instant::now() < end {
        let s = ctx.status_json()?;
        let tamper = s["tamper"].to_string();
        ensure!(
            !tamper.contains("canary_missing"),
            "tamper {tamper} with canary {}",
            s["canary"]
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    let c = canary_status(ctx)?;
    println!("canary: {c}");
    Ok(c)
}

fn field(c: &serde_json::Value, k: &str) -> u64 {
    c[k].as_u64().unwrap_or(0)
}

/// Item 8 D, healthy: about a dozen rounds come back, every one judged ok
/// with `rtt_ms` under 500, and no canary reaches the ECS file (the
/// matcher drops them before the sinks).
fn canary_round_trips(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, CANARY_CFG, &[])?;
    let c = watch_no_missing(ctx)?;
    ensure!(c["state"] == "ok", "canary state {}, want ok", c["state"]);
    for k in ["missed", "late", "exit_missing", "spawn_errors"] {
        ensure!(field(&c, k) == 0, "canary.{k} is {}, want 0", c[k]);
    }
    let rtt = field(&c, "rtt_ms");
    ensure!(rtt < 500, "canary rtt_ms {rtt}, want under 500");
    ensure!(c["last_ok"].is_string(), "no canary.last_ok");
    let leaked = ctx.events_matching(|e| {
        e.process
            .as_ref()
            .is_some_and(|p| p.args.get(1).is_some_and(|a| a == "canary"))
    });
    ensure!(
        leaked.is_empty(),
        "{} canary exec(s) reached the ECS file, first {:?}",
        leaked.len(),
        leaked[0].event.id
    );
    drop(d);
    fresh()
}

/// Item 8 D: rounds issued while the consumer is paused
/// (`--test-pause-consumer-ms 8000`) are late, never missing, and rounds
/// come back ok once it resumes.
fn canary_late_under_consumer_pause(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, CANARY_CFG, &["--test-pause-consumer-ms", "8000"])?;
    let c = watch_no_missing(ctx)?;
    ensure!(
        field(&c, "late") >= 1,
        "no late round during the pause: {c}"
    );
    ensure!(field(&c, "missed") == 0, "a missed round: {c}");
    ensure!(
        c["state"] == "ok",
        "canary state {} after the pause, want ok",
        c["state"]
    );
    drop(d);
    fresh()
}

/// Parallel flood threads in [`canary_quiet_under_ring_flood`]: twice the
/// legs' 4 vCPUs. One serial flooder never overflowed even a 16 KiB ring.
const FLOODERS: usize = 8;

/// Item 8 D: an exec flood into a 16 KiB ring (`drops.exec` may move) never
/// reads as `canary_missing`; a round it delays is late. Nor (item 8 C) as
/// `hook_starved` or `trampoline_starved`. One flooder into
/// 64 KiB never overflowed (20,000 execs, `drops.exec` 0 on fedora and
/// ubuntu2404).
fn canary_quiet_under_ring_flood(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let cfg = format!("ringbuf_bytes = 16384\n{CANARY_CFG}");
    let log = std::path::Path::new("/tmp/trueroot-vmtest-flood.log");
    let d = ctx.start_daemon_logged(&cfg, &[], log);
    ctx.wait_status(d.pid(), READY)?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flooders: Vec<_> = (0..FLOODERS)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || flood(|| stop.load(std::sync::atomic::Ordering::Relaxed)))
        })
        .collect();
    let watched = watch_no_missing(ctx);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut ran = 0;
    for f in flooders {
        ran += f.join().map_err(|_| anyhow::anyhow!("flood panicked"))??;
    }
    let c = watched?;
    let drops = ctx.status_json()?["drops"]["exec"].clone();
    println!("ran {ran} execs; drops.exec {drops}; canary {c}");
    ensure!(field(&c, "missed") == 0, "a missed round under load: {c}");
    // Item 8 C: load is not tamper. A verdict needs a full window of
    // readings, so one the flood's last second caused is in by now.
    std::thread::sleep(Duration::from_secs(12));
    // Not armed, the check raises nothing and this would pass for nothing.
    xc_armed(ctx)?;
    let s = ctx.status_json()?;
    let last = s["last_tamper"].to_string();
    println!(
        "cross_hook after the flood: {}; last_tamper {last}",
        s["cross_hook"]
    );
    // `last_tamper` is the newest tamper only; the log has every verdict.
    let text = std::fs::read_to_string(log)
        .with_context(|| format!("reading the daemon log {}", log.display()))?;
    ensure!(
        !text.is_empty(),
        "the daemon log {} is empty",
        log.display()
    );
    let verdicts: Vec<_> = text
        .lines()
        .inspect(|l| println!("daemon log: {l}"))
        .filter(|l| l.contains("cross-hook exec count:"))
        .collect();
    ensure!(
        !last.contains("starved") && verdicts.is_empty(),
        "an exec flood read as tamper: last_tamper {last}, cross_hook {}, log {verdicts:?}",
        s["cross_hook"]
    );
    drop(d);
    fresh()
}

/// Item 8 D: with exec and exit records swallowed and no loss counted
/// (`--test-blind-exec`, standing in for a detached or no-op exec program,
/// which cannot be staged: a `tp_btf` link has no detach), the first round
/// is `missing`: `tamper: canary_missing` in `status.json` and a degraded
/// coverage event, while `drops.exec` and `drops.seq_gap` stay 0.
fn canary_missing_when_exec_blinded(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, CANARY_CFG, &["--test-blind-exec"])?;
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| c.tamper.contains(&Tamper::CanaryMissing))
            },
            WITHIN,
        )
        .context("no coverage event with tamper canary_missing")?;
    let cov = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        cov.status == CoverageStatus::Degraded,
        "a missing canary must read degraded, got {}",
        cov.status.as_str()
    );
    let s = ctx.status_json()?;
    let c = &s["canary"];
    println!("canary: {c}; tamper {}", s["tamper"]);
    ensure!(
        c["state"] == "missing",
        "canary state {}, want missing",
        c["state"]
    );
    ensure!(field(c, "missed") >= 1, "canary.missed is {}", c["missed"]);
    for k in ["exec", "seq_gap"] {
        ensure!(
            s["drops"][k].as_u64() == Some(0),
            "drops.{k} {}: the blind must not read as loss",
            s["drops"][k]
        );
    }
    drop(d);
    fresh()
}

/// How long a cross-hook scenario waits for the check's first window (ten
/// one-second readings) or for a verdict (ten more, for the window to hold
/// nothing from before the change).
const XC_WITHIN: Duration = Duration::from_secs(30);
/// How far the staged scenarios move one count.
const XC_BURST: u64 = 20;
/// Where [`cross_hook_balanced`] keeps its script and its non-binary.
const XC_WORK: &str = "/var/tmp/trueroot-xc";

/// `status.json` `cross_hook` once it has a baseline: before that the
/// check gives no verdict, and a change would be taken as the start state.
fn xc_armed(ctx: &Ctx) -> Result<serde_json::Value> {
    let deadline = Instant::now() + XC_WITHIN;
    loop {
        let s = ctx.status_json()?;
        let x = &s["cross_hook"];
        ensure!(
            x.is_object(),
            "status.json has no cross_hook block; hooks_failed {}",
            s["hooks_failed"]
        );
        if x["baseline"].is_i64() {
            println!("cross_hook armed: {x}");
            return Ok(x.clone());
        }
        ensure!(
            Instant::now() < deadline,
            "cross_hook has no baseline after {XC_WITHIN:?}: {x}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Item 8 C, healthy: 1,200 `/bin/true` execs from four threads, 100 `#!`
/// script execs (two binfmt rounds each) and 50 execs of a file that is no
/// binary (`ENOEXEC`) leave the two counts level: both grew by at least the 1,300
/// that succeeded, `lost_execs` is 0, and neither `hook_starved` nor
/// `trampoline_starved` was raised. Runs of the exec program that the
/// kernel counts as skipped are allowed for ([`xc_level`]).
fn cross_hook_balanced(ctx: &Ctx) -> Result<()> {
    // The loader's rule, from this kernel's BTF: a program reads
    // `bprm_execve`'s return value after one parameter or after four.
    let params = trueroot::btf::kernel_btf()
        .and_then(|btf| btf.func_proto("bprm_execve"))
        .map(|proto| proto.params.len());
    println!("bprm_execve parameters in kernel BTF: {params:?}");
    let want = match params {
        Ok(1 | 4) => "bprm_execve",
        _ => "begin_new_exec",
    };
    xc_balanced(ctx, &[], want)
}

/// Item 8 C on the fallback: with the `bprm_execve` program rejected
/// (`--test-reject-program bprm_execve`) the count attaches to
/// `begin_new_exec`, nothing is reported as failed, and the same load
/// leaves the two counts level.
fn cross_hook_fallback_balanced(ctx: &Ctx) -> Result<()> {
    xc_balanced(
        ctx,
        &["--test-reject-program", "bprm_execve"],
        "begin_new_exec",
    )
}

/// [`cross_hook_balanced`] with the daemon started with `args`; the count
/// must be attached to `want_variant`.
fn xc_balanced(ctx: &Ctx, args: &[&str], want_variant: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    const THREADS: u64 = 4;
    const EACH: u64 = 300;
    const SCRIPTS: u64 = 100;

    fresh()?;
    let (d, _) = start_ready(ctx, "coverage_interval_s = 3600\n", args)?;
    let s = ctx.status_json()?;
    let before = xc_armed(ctx)?;
    let variant = before["variant"].as_str().unwrap_or_default().to_owned();
    ensure!(
        variant == want_variant,
        "cross_hook.variant is {}, want {want_variant}",
        before["variant"]
    );
    ensure!(
        !["bprm_execve", "begin_new_exec"]
            .iter()
            .any(|v| s["hooks_failed"].to_string().contains(v)),
        "hooks_failed {} names an exec count candidate",
        s["hooks_failed"]
    );
    ensure!(
        s["hooks_attached"].to_string().contains(&variant),
        "{variant} is not in hooks_attached {}",
        s["hooks_attached"]
    );

    let _ = std::fs::remove_dir_all(XC_WORK);
    std::fs::create_dir_all(XC_WORK)?;
    let script = format!("{XC_WORK}/ok.sh");
    let bad = format!("{XC_WORK}/not-a-binary");
    for (path, text) in [(&script, "#!/bin/sh\nexit 0\n"), (&bad, "not a binary\n")] {
        std::fs::write(path, text)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    let run = |path: &str| {
        Command::new(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };
    std::thread::scope(|scope| -> Result<()> {
        let floods: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| -> Result<()> {
                    for _ in 0..EACH {
                        let status = run("/bin/true").context("running /bin/true")?;
                        ensure!(status.success(), "/bin/true exited {status}");
                    }
                    Ok(())
                })
            })
            .collect();
        for _ in 0..SCRIPTS {
            let status = run(&script).with_context(|| format!("running {script}"))?;
            ensure!(status.success(), "{script} exited {status}");
        }
        // Counted by neither side whichever way it goes: the kernel refuses
        // it (`ENOEXEC`), unless the libc falls back to a shell, which is
        // one more exec that succeeds.
        let refused = (0..50).filter(|_| run(&bad).is_err()).count();
        println!("{refused} of 50 execs of {bad} were refused");
        for f in floods {
            f.join().expect("a flood thread panicked")?;
        }
        Ok(())
    })?;

    // Twelve more readings: a verdict on the load would have come by now.
    let end = Instant::now() + Duration::from_secs(12);
    while Instant::now() < end {
        let tamper = ctx.status_json()?["tamper"].to_string();
        ensure!(!tamper.contains("starved"), "tamper {tamper}");
        std::thread::sleep(Duration::from_millis(250));
    }
    let s = ctx.status_json()?;
    let after = &s["cross_hook"];
    println!("cross_hook after the load: {after}");
    let want = THREADS * EACH + SCRIPTS;
    let grew = |count| field(after, count).saturating_sub(field(&before, count));
    let ok = grew("exec_ok");
    ensure!(ok >= want, "exec_ok grew by {ok}, want at least {want}");
    xc_level(
        want,
        grew("exec_tp"),
        grew("tp_recursion_misses"),
        field(after, "lost_execs"),
    )?;
    let last = s["last_tamper"].to_string();
    ensure!(!last.contains("starved"), "last_tamper {last}");

    drop(d);
    let _ = std::fs::remove_dir_all(XC_WORK);
    fresh()
}

/// The most runs of the exec program the kernel may skip, by its own count,
/// under [`xc_balanced`]'s load.
const XC_SKIPS: u64 = 3;

/// The balanced load's rule for the tracepoint side: `exec_tp` grew by
/// `want` and `lost_execs` is 0, but for the runs the kernel counts as
/// skipped (`misses`, the growth of `tp_recursion_misses`), which the
/// daemon forgives too (`xcheck`). More than [`XC_SKIPS`] of them fail.
fn xc_level(want: u64, grew: u64, misses: u64, lost: u64) -> Result<()> {
    let seen =
        format!("exec_tp grew by {grew}, tp_recursion_misses by {misses}, lost_execs {lost}");
    ensure!(
        misses <= XC_SKIPS,
        "the kernel skipped the exec program more than {XC_SKIPS} times: {seen}"
    );
    ensure!(
        grew + misses >= want,
        "{seen}: want exec_tp and the skips to reach {want}"
    );
    ensure!(
        lost <= misses,
        "{seen}: want no lost exec beyond the skips on a healthy host"
    );
    Ok(())
}

/// The pinned `XCOUNT`.
fn xcount_map() -> Result<Array<MapData, u64>> {
    let pin = std::path::Path::new(PIN_ROOT)
        .join("maps")
        .join(maps::XCOUNT);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    Array::try_from(Map::Array(data)).context("XCOUNT as Array<u64>")
}

/// Adds [`XC_BURST`] to the pinned `XCOUNT[idx]`.
fn xc_bump(idx: u32) -> Result<()> {
    let mut x = xcount_map()?;
    let now = x.get(&idx, 0).context("reading XCOUNT")?;
    x.set(idx, &(now + XC_BURST), 0).context("writing XCOUNT")?;
    println!("moved XCOUNT[{idx}] from {now} by {XC_BURST}");
    Ok(())
}

/// Moves one count [`XC_BURST`] ahead of the other once the check has its
/// baseline, and expects an immediate degraded coverage event with `want`
/// and `lost_execs` within `lost`. An exec racing the read and the write
/// in [`xc_bump`] shrinks the move by one.
fn xc_starved(
    ctx: &Ctx,
    idx: u32,
    want: Tamper,
    lost: std::ops::RangeInclusive<u64>,
) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, "coverage_interval_s = 3600\n", &[])?;
    xc_armed(ctx)?;
    xc_bump(idx)?;

    let e = ctx
        .wait_event(
            |e| is_coverage(e) && coverage(e).is_some_and(|c| c.tamper.contains(&want)),
            XC_WITHIN,
        )
        .with_context(|| format!("no coverage event with tamper {}", want.as_str()))?;
    let c = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        c.status == CoverageStatus::Degraded,
        "{} must read degraded, got {}",
        want.as_str(),
        c.status.as_str()
    );
    let s = ctx.status_json()?;
    let x = &s["cross_hook"];
    println!(
        "coverage event {} reports tamper {}; cross_hook {x}",
        e.event.id,
        want.as_str()
    );
    ensure!(
        lost.contains(&field(x, "lost_execs")),
        "lost_execs {}, want {lost:?}",
        x["lost_execs"]
    );
    let last = s["last_tamper"]["kinds"].to_string();
    ensure!(last.contains(want.as_str()), "last_tamper.kinds {last}");

    drop(d);
    fresh()
}

/// Item 8 C: stands in for a hook that keeps the `sched_process_exec`
/// program from running for some execs (a filter in `bpf_trace_run3`, or
/// the program detached while its pin remains) by moving the pinned
/// trampoline count [`XC_BURST`] ahead, which is what those execs leave
/// behind: `tamper: hook_starved`, with the execs counted in
/// `cross_hook.lost_execs`.
fn cross_hook_starved_detected(ctx: &Ctx) -> Result<()> {
    xc_starved(
        ctx,
        xcount::EXEC_OK,
        Tamper::HookStarved,
        XC_BURST - 5..=XC_BURST,
    )
}

/// Item 8 C, the reverse: the tracepoint program's count moved ahead, as
/// when trampoline programs are kept from running:
/// `tamper: trampoline_starved`, and no exec is counted lost.
fn cross_hook_trampoline_starved_detected(ctx: &Ctx) -> Result<()> {
    xc_starved(ctx, xcount::EXEC_TP, Tamper::TrampolineStarved, 0..=0)
}

/// The hook of the program that records an exec whose `sched_process_exec`
/// run the kernel skipped.
const RECOVER_HOOK: &str = "bprm_execve_recover";

/// Whether this kernel has the `bprm_execve` prototype the recovery program
/// reads; elsewhere a skipped exec is only counted.
fn recovers() -> bool {
    let params = trueroot::btf::kernel_btf()
        .and_then(|btf| btf.func_proto("bprm_execve"))
        .map(|proto| proto.params.len());
    println!("bprm_execve parameters in kernel BTF: {params:?}");
    matches!(params, Ok(1))
}

/// `status` lists the recovery program as attached exactly where it fits,
/// and never as failed.
fn recovery_attached(status: &serde_json::Value, want: bool) -> Result<()> {
    let attached = status["hooks_attached"].to_string().contains(RECOVER_HOOK);
    ensure!(
        attached == want,
        "{RECOVER_HOOK} attached: {attached}, want {want}; reasons {}",
        status["reasons"]
    );
    Ok(())
}

/// With the exec program not attached (`--test-no-exec-program`, standing
/// in for a kernel that skips every run of it), an exec is still recorded:
/// once, with the tag it gains, the tag its child inherits, and the script
/// behind a `#!` line.
fn skipped_exec_is_recorded(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    if !recovers() {
        // Nothing to record it with. The normal daemon says so by not
        // listing the hook.
        let (d, status) = start_ready(ctx, "", &[])?;
        recovery_attached(&status, false)?;
        drop(d);
        return fresh();
    }
    let (d, status) = start_ready(ctx, "", &["--test-no-exec-program"])?;
    recovery_attached(&status, true)?;
    ensure!(
        !status["hooks_attached"]
            .to_string()
            .contains("sched_process_exec"),
        "the exec program is attached: {}",
        status["hooks_attached"]
    );

    let agent = run(&[AGENT, "-c", "/bin/true; exit 0"])?;
    let e = exec_by_pid(ctx, agent, "lt-agent")?;
    ensure!(tags(&e).contains(&Tag::Agent), "no AGENT: {}", show(&e));
    let root = entity(&e)?;
    let child = ctx
        .wait_event(
            |e| {
                e.event.action == "exec"
                    && in_chain(e, &root)
                    && e.process
                        .as_ref()
                        .is_some_and(|p| p.executable.ends_with("/true"))
            },
            WITHIN,
        )
        .context("the agent's child")?;
    ensure!(
        tags(&child).contains(&Tag::Agent),
        "the child did not inherit AGENT: {}",
        show(&child)
    );

    // Two binary-handler rounds: the script is what the event names.
    let script = run(&["/opt/lt/agent.sh"])?;
    let e = exec_by_pid(ctx, script, "agent.sh")?;
    ensure!(
        tags(&e).contains(&Tag::Agent),
        "the script's catalogue entry did not match: {}",
        show(&e)
    );

    for pid in [agent, script] {
        let n = execs_of(ctx, |p| p.pid == pid).len();
        ensure!(n == 1, "{n} exec events of process {pid}, want 1");
    }
    let s = ctx.status_json()?;
    ensure!(
        s["drops"]["exec_skipped"].as_u64() == Some(0),
        "drops.exec_skipped {} with every exec recorded",
        s["drops"]["exec_skipped"]
    );
    drop(d);
    fresh()
}

/// The pids of the exec events whose process fits `pred`, one per event.
fn execs_of(ctx: &Ctx, pred: impl Fn(&trueroot_events::Process) -> bool) -> Vec<u32> {
    ctx.events_matching(|e| e.event.action == "exec" && e.process.as_ref().is_some_and(&pred))
        .iter()
        .filter_map(|e| Some(e.process.as_ref()?.pid))
        .collect()
}

/// What the burst says about recovery: `skipped` runs of the exec program,
/// of which `recovered` execs were recorded by the other program. `fits` is
/// whether this kernel has that program.
fn recovery_shown(fits: bool, skipped: u64, recovered: u64) -> Result<String> {
    if !fits {
        return Ok("NOT TESTED: recovery (this kernel has no program for it)".into());
    }
    if recovered > 0 {
        return Ok(format!(
            "recovery tested: {recovered} execs recovered, {skipped} runs skipped"
        ));
    }
    ensure!(
        skipped == 0,
        "the kernel skipped {skipped} runs and not one exec was recovered"
    );
    Ok("NOT TESTED: recovery (the kernel skipped no run of the exec program)".into())
}

/// Several hundred execs at once: each has an exec event, exactly one, or
/// is in a loss count of `status.json`. Whether any was recovered is up to
/// the kernel, so the last line says it ([`recovery_shown`]).
fn exec_burst_recorded_or_counted(ctx: &Ctx) -> Result<()> {
    const PROCS: usize = 600;
    const ROUNDS: usize = 5;
    /// Longer than the daemon takes to call a skipped exec lost.
    const COUNTED: Duration = Duration::from_secs(20);

    fresh()?;
    let (d, status) = start_ready(ctx, "", &[])?;
    let fits = recovers();
    recovery_attached(&status, fits)?;
    let recovered_before = xcount_map()?.get(&xcount::EXEC_RECOVERED, 0)?;
    let mut skipped = 0;
    for round in 1..=ROUNDS {
        let before = ctx.status_json()?;
        // They share one pipe: closing it ends every `read`.
        let (gate, held) = std::io::pipe()?;
        let mut procs = Vec::with_capacity(PROCS);
        for _ in 0..PROCS {
            let child = Command::new("/bin/sh")
                .args(["-c", "read -r _; exec /bin/true"])
                .stdin(gate.try_clone()?)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            procs.push(child.context("starting a process of the burst")?);
        }
        drop(gate);
        drop(held);
        let mut failed = 0;
        for p in &mut procs {
            failed += usize::from(!p.wait()?.success());
        }
        ensure!(failed == 0, "{failed} of {PROCS} processes failed");

        let pids: std::collections::HashSet<u32> =
            procs.iter().map(std::process::Child::id).collect();
        let deadline = Instant::now() + COUNTED;
        let (mut seen, mut missing);
        loop {
            seen = execs_of(ctx, |p| {
                p.executable.ends_with("/true") && pids.contains(&p.pid)
            });
            seen.sort_unstable();
            let events = seen.len();
            seen.dedup();
            ensure!(
                events == seen.len(),
                "{events} exec events for {} processes",
                seen.len()
            );
            missing = pids.len() - seen.len();
            if missing == 0 || Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let after = ctx.status_json()?;
        let grew = |block: &str, count: &str| {
            field(&after[block], count).saturating_sub(field(&before[block], count))
        };
        let counted = grew("drops", "exec_skipped")
            + grew("drops", "exec")
            + grew("drops", "seq_gap")
            + grew("pipeline", "queue_drops")
            + field(&after["pipeline"]["ecs"], "dropped_rate")
                .saturating_sub(field(&before["pipeline"]["ecs"], "dropped_rate"));
        let skips = grew("cross_hook", "tp_recursion_misses");
        skipped += skips;
        println!(
            "round {round}: {} of {} execs recorded, {missing} missing, {counted} counted; \
             skipped runs {skips}, exec_skipped {}",
            seen.len(),
            pids.len(),
            grew("drops", "exec_skipped"),
        );
        ensure!(
            missing as u64 <= counted,
            "{missing} execs have no event and only {counted} are counted as lost; drops {}, \
             cross_hook {}",
            after["drops"],
            after["cross_hook"]
        );
    }
    let recovered = xcount_map()?.get(&xcount::EXEC_RECOVERED, 0)? - recovered_before;
    println!("{}", recovery_shown(fits, skipped, recovered)?);
    drop(d);
    fresh()
}

/// A hook-site integrity run every 2 s (item 8 E).
const INTEGRITY_CFG: &str = "integrity_interval_s = 2\ncoverage_interval_s = 3600\n";

/// `status.json` `integrity.checks`, once the first run has finished.
fn integrity_checks(ctx: &Ctx) -> Result<Vec<serde_json::Value>> {
    crate::ctx::wait_until("status.json integrity", WITHIN, || {
        ctx.status_json().is_ok_and(|s| s["integrity"].is_object())
    })?;
    let s = ctx.status_json()?;
    s["integrity"]["checks"]
        .as_array()
        .cloned()
        .context("status.json integrity has no checks")
}

fn check_named<'a>(checks: &'a [serde_json::Value], name: &str) -> Result<&'a serde_json::Value> {
    checks
        .iter()
        .find(|c| c["name"] == name)
        .with_context(|| format!("no integrity check {name}"))
}

/// Neither view-filtered tamper is in `status.json` `tamper`.
fn ensure_views_unfiltered(ctx: &Ctx) -> Result<()> {
    let tamper = ctx.status_json()?["tamper"].to_string();
    ensure!(
        !tamper.contains("view_filtered"),
        "tamper {tamper} on unfiltered views"
    );
    Ok(())
}

/// Item 8 E, healthy: over several runs no check is a finding, the two
/// sentinels are `clean` (the daemon's own trampoline sites are listed in
/// `enabled_functions`, and every BTF keyword function is in kallsyms), and
/// no view reads as filtered.
fn integrity_clean(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, INTEGRITY_CFG, &[])?;
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let checks = integrity_checks(ctx)?;
        for c in &checks {
            ensure!(
                c["state"] == "clean" || c["state"] == "unknown",
                "integrity check {c} on a clean host"
            );
        }
        for name in ["self_sentinel", "kallsyms_sentinel"] {
            let c = check_named(&checks, name)?;
            ensure!(c["state"] == "clean", "{c}, want clean");
        }
        ensure_views_unfiltered(ctx)?;
        if Instant::now() >= end {
            println!("integrity: {}", serde_json::Value::from(checks));
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    drop(d);
    fresh()
}

const KPROBE_EVENTS: &str = "/sys/kernel/tracing/kprobe_events";
const KPROBE_ENABLE: &str = "/sys/kernel/tracing/events/kprobes/trtest/enable";

fn append(path: &str, text: &str) -> Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .with_context(|| format!("writing {text:?} to {path}"))
}

/// Disables and removes the `trtest` kprobe when dropped, pass or fail.
struct TestKprobe;

impl Drop for TestKprobe {
    fn drop(&mut self) {
        let _ = std::fs::write(KPROBE_ENABLE, "0\n");
        let _ = append(KPROBE_EVENTS, "-:trtest\n");
    }
}

/// Item 8 E, a legitimate tracer: a tracefs kprobe on
/// `bpf_map_update_elem` (a watch-list function) is a `watch_list`
/// finding within a few runs, reported in a coverage event, and never a
/// view-filtered tamper.
fn integrity_kprobe_is_finding(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, _) = start_ready(ctx, INTEGRITY_CFG, &[])?;
    let before = integrity_checks(ctx)?;
    let was = check_named(&before, "watch_list")?;
    ensure!(was["state"] == "clean", "{was} before the kprobe");
    let probe = TestKprobe;
    append(KPROBE_EVENTS, "p:trtest bpf_map_update_elem\n")?;
    std::fs::write(KPROBE_ENABLE, "1\n").with_context(|| format!("writing {KPROBE_ENABLE}"))?;
    let found = |checks: &[serde_json::Value]| {
        checks.iter().any(|c| {
            c["name"] == "watch_list"
                && c["state"] == "finding"
                && c["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("bpf_map_update_elem"))
        })
    };
    crate::ctx::wait_until(
        "a watch_list finding on bpf_map_update_elem",
        WITHIN,
        || integrity_checks(ctx).is_ok_and(|c| found(&c)),
    )?;
    let checks = integrity_checks(ctx)?;
    println!("integrity: {}", check_named(&checks, "watch_list")?);
    ensure_views_unfiltered(ctx)?;
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e)
                        .and_then(|c| c.integrity.as_ref())
                        .is_some_and(|i| {
                            i.checks
                                .iter()
                                .any(|c| c.name == "watch_list" && c.state == "finding")
                        })
            },
            WITHIN,
        )
        .context("no coverage event with the watch_list finding")?;
    let cov = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        !cov.tamper.contains(&Tamper::TraceViewFiltered)
            && !cov.tamper.contains(&Tamper::SymbolViewFiltered),
        "a tracer read as tamper: {:?}",
        cov.tamper
    );
    drop(probe);
    drop(d);
    fresh()
}

/// Item 8 E, filtered views (`--test-integrity-root`, standing in for a
/// rootkit's read filters, which cannot be staged without one): a kallsyms
/// with every `hook` line removed and an empty `enabled_functions` are
/// `tamper: symbol_view_filtered` and `trace_view_filtered` in a degraded
/// coverage event.
fn integrity_filtered_views_tamper(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let root = PathBuf::from(format!("/tmp/trueroot-integrity-{}", std::process::id()));
    let write = |rel: &str, text: &str| -> Result<()> {
        let path = root.join(rel);
        let dir = path.parent().context("fixture path without a parent")?;
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))
    };
    let live = std::fs::read_to_string("/proc/kallsyms").context("reading /proc/kallsyms")?;
    let filtered: String = live
        .lines()
        .filter(|l| !l.contains("hook"))
        .flat_map(|l| [l, "\n"])
        .collect();
    ensure!(
        filtered.len() < live.len(),
        "no hook line in /proc/kallsyms"
    );
    write("proc/kallsyms", &filtered)?;
    write("sys/kernel/tracing/enabled_functions", "")?;
    write("proc/sys/net/core/bpf_jit_enable", "1\n")?;
    let root_arg = root.to_str().context("fixture root is not UTF-8")?;
    let (d, _) = start_ready(ctx, INTEGRITY_CFG, &["--test-integrity-root", root_arg])?;
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| {
                        c.tamper.contains(&Tamper::SymbolViewFiltered)
                            && c.tamper.contains(&Tamper::TraceViewFiltered)
                    })
            },
            WITHIN,
        )
        .context("no coverage event with both view-filtered tampers")?;
    let cov = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        cov.status == CoverageStatus::Degraded,
        "filtered views must read degraded, got {}",
        cov.status.as_str()
    );
    let s = ctx.status_json()?;
    println!("integrity: {}; tamper {}", s["integrity"], s["tamper"]);
    for name in ["self_sentinel", "kallsyms_sentinel"] {
        let checks = integrity_checks(ctx)?;
        let c = check_named(&checks, name)?;
        ensure!(c["state"] == "finding", "{c}, want finding");
    }
    drop(d);
    std::fs::remove_dir_all(&root).with_context(|| format!("removing {}", root.display()))?;
    fresh()
}

#[cfg(test)]
mod tests {
    use super::{recovery_shown, xc_level};

    /// A burst in which nothing was recovered must not read as proof that
    /// recovery works, and one in which skips stayed unrecovered fails.
    #[test]
    fn a_burst_says_whether_recovery_was_tested() {
        let says = |fits, skipped, recovered| recovery_shown(fits, skipped, recovered).unwrap();
        assert!(says(true, 11, 9).starts_with("recovery tested: 9 "));
        assert!(says(true, 0, 0).starts_with("NOT TESTED: recovery"));
        assert!(says(false, 0, 0).starts_with("NOT TESTED: recovery"));
        assert!(says(false, 4, 0).starts_with("NOT TESTED: recovery"));
        assert!(recovery_shown(true, 4, 0).is_err(), "none of 4 recovered");
    }

    /// The fedora failures (kernel 7.2): one kernel-counted skip of the exec
    /// program in 1,300 execs is the kernel's doing, as the daemon has it;
    /// a loss the kernel did not count, or many skips, still fails.
    #[test]
    fn xc_level_allows_only_kernel_counted_skips() {
        // (grew, misses, lost) for a load of 1,300.
        for (grew, misses, lost, pass) in [
            (1300, 0, 0, true),
            (1299, 1, 1, true),
            (1297, 3, 3, true),
            (1299, 0, 1, false),
            (1299, 0, 0, false),
            (1299, 1, 2, false),
            (1298, 1, 1, false),
            (1296, 4, 4, false),
            (1300, 4, 0, false),
        ] {
            let got = xc_level(1300, grew, misses, lost);
            assert_eq!(
                got.is_ok(),
                pass,
                "grew {grew}, misses {misses}, lost {lost}: {got:?}"
            );
        }
    }
}
