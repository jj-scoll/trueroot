//! W8 scenarios: the ECS JSON-lines feed stays bounded under an exec burst
//! and a full disk, and an unwritable ECS directory leaves the store and the
//! hooks running while the feed reports itself closed.

use std::fs;
use std::os::unix::fs::chown;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use trueroot::ecs_chunks::list_chunks;
use trueroot::heartbeat;
use trueroot_events::{CoverageStatus, Event};

use super::Scenario;
use super::coverage::{coverage, is_coverage};
use super::failure::{Tmpfs, alive, exec_true};
use super::lineage::{AGENT, EV, command, copy_exe};
use super::policy::{begin, end, rule_id};
use crate::ctx::{CONFIG_PATH, Ctx, ECS_DIR};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "ecs_burst_bounded",
        distros: &[],
        run: ecs_burst_bounded,
    },
    Scenario {
        name: "ecs_disk_full_evicts_past_cap",
        distros: &[],
        run: ecs_disk_full_evicts_past_cap,
    },
    Scenario {
        name: "ecs_dir_unwritable_store_continues",
        distros: &[],
        run: ecs_dir_unwritable_store_continues,
    },
];

/// A coverage event or a status change must show up this soon.
const WITHIN: Duration = Duration::from_secs(10);
/// The shipped policy's audited object (`audit.canary`).
const CANARY: &str = "/var/lib/trueroot/canary";

/// `status.json` → `pipeline.ecs`.
fn ecs(status: &serde_json::Value) -> &serde_json::Value {
    &status["pipeline"]["ecs"]
}

/// Polls `status.json` until `pred` holds; errors after `timeout` with the
/// last `pipeline.ecs` and `store` seen.
pub(super) fn wait_status_where(
    ctx: &Ctx,
    timeout: Duration,
    what: &str,
    pred: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value> {
    let call_start = Instant::now();
    let deadline = call_start + timeout;
    loop {
        let s = ctx.status_json()?;
        if pred(&s) {
            if let Some(pid) = s["pid"].as_u64().and_then(|p| u32::try_from(p).ok()) {
                ctx.note_ready(pid, call_start);
            }
            return Ok(s);
        }
        ensure!(
            Instant::now() < deadline,
            "{what}: not within {timeout:?}; ecs {} store {}",
            ecs(&s),
            s["store"]
        );
        sleep(Duration::from_millis(100));
    }
}

/// The daemon `pid` is alive and still beating.
pub(super) fn beating(ctx: &Ctx, pid: u32) -> Result<()> {
    let beat = ctx.status_json()?["heartbeat_ns"].as_u64().unwrap_or(0);
    sleep(2 * heartbeat::INTERVAL);
    let later = ctx.status_json()?;
    ensure!(
        alive(pid) && later["pid"] == pid,
        "daemon {pid} is gone: status {later}"
    );
    let beat_later = later["heartbeat_ns"].as_u64().unwrap_or(0);
    ensure!(
        beat_later > beat,
        "heartbeat stuck at {beat} (now {beat_later})"
    );
    Ok(())
}

/// `trueroot status`: (exit code, stdout).
pub(super) fn status_cli(ctx: &Ctx) -> (i32, String) {
    let out = ctx.trueroot_cli(&["status", "--config", CONFIG_PATH]);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// The exit code of `trueroot status` for a healthy pipeline: 0 at T2, 1 on
/// a leg below T2 (`T1_LEGS`), which exits 1 regardless.
fn healthy_code(ctx: &Ctx) -> Result<i32> {
    Ok(i32::from(ctx.status_json()?["tier"] != "T2"))
}

fn exe_is(e: &Event, path: &str) -> bool {
    e.event.action == "exec" && e.process.as_ref().is_some_and(|p| p.executable == path)
}

/// A uniquely named copy of `/bin/sh` at `/tmp/trueroot-ecs-<pid>-<what>`,
/// run once; returns its path once its exec event is in the ECS feed.
fn marker_lands(ctx: &Ctx, what: &str) -> Result<String> {
    let path = format!("/tmp/trueroot-ecs-{}-{what}", std::process::id());
    copy_exe("/bin/sh", &path, 0o755)?;
    let ran = command(&[path.as_str(), "-c", ":"])
        .status()
        .with_context(|| format!("running {path}"));
    let seen = ran.and_then(|_| {
        ctx.wait_event(|e| exe_is(e, &path), EV)
            .with_context(|| format!("exec of {path} not in the ECS feed"))
    });
    let _ = fs::remove_file(&path);
    seen.map(|_| path)
}

// ---------------------------------------------------------------------------
// ecs_burst_bounded

/// 64 KiB cap in 64 KiB chunks (the clamp minimum), 16 KiB/s with a 64 KiB
/// burst. A 3000-exec flood drains the bucket: telemetry is dropped and
/// counted, coverage reads degraded, the feed rotates and the cap sweep
/// deletes chunks so it stays within the cap plus one chunk, the store keeps
/// everything, and an alert raised mid-flood still lands (alerts bypass the
/// limit).
fn ecs_burst_bounded(ctx: &Ctx) -> Result<()> {
    let cfg = "coverage_interval_s = 3600\n\
               ecs_max_bytes = 65536\n\
               ecs_chunk_bytes = 65536\n\
               ecs_rate_bytes_per_s = 16384\n\
               ecs_burst_bytes = 65536\n";
    let d = begin(ctx, cfg, None)?;

    exec_true(1500)?;
    // Mid-flood, with the bucket empty: lt-agent opens the canary.
    let st = command(&[AGENT, "-c", &format!("cat {CANARY} >/dev/null; exit $?")])
        .status()
        .context("running lt-agent")?;
    ensure!(st.success(), "lt-agent's cat of the canary exited {st}");
    // Look for the alert now, while its chunk is still the open one: the cap
    // sweep below deletes older chunks, alerts included (spec: deletions by
    // age/cap are expected operation, not drops), so after it the alert may
    // legitimately be gone from disk.
    let alert = ctx
        .wait_event(
            |e| {
                e.event.action == "policy_match"
                    && e.file.as_ref().is_some_and(|f| f.path == CANARY)
                    && rule_id(e) == Some("audit.canary")
            },
            EV,
        )
        .context("the canary alert raised mid-flood is not in the ECS feed")?;
    let agent_exec_landed = !ctx.events_matching(|e| exe_is(e, AGENT)).is_empty();
    println!(
        "canary alert {} landed; lt-agent's exec in the feed: {agent_exec_landed}",
        alert.event.id
    );
    exec_true(1500)?;

    let status = wait_status_where(ctx, WITHIN, "ecs.dropped_rate > 0", |s| {
        ecs(s)["dropped_rate"].as_u64() > Some(0)
    })?;
    println!("after 3000 execs: ecs {}", ecs(&status));
    // The cap path must have run, or the size bound below proves nothing. A
    // sweep runs when a chunk is opened, so the feed has to rotate twice (the
    // first sweep still sees a total under the cap): keep offering telemetry
    // until it has.
    let start = Instant::now();
    let budget = Duration::from_secs(30);
    let status = loop {
        let s = ctx.status_json()?;
        if ecs(&s)["chunks_deleted"].as_u64() > Some(0) {
            break s;
        }
        ensure!(
            start.elapsed() < budget,
            "no ECS chunk deleted within {budget:?}: the feed never swept; ecs {}",
            ecs(&s)
        );
        exec_true(500)?;
    };
    let e = ctx
        .wait_event(
            |e| is_coverage(e) && coverage(e).is_some_and(|c| c.userspace_drops.telemetry > 0),
            WITHIN,
        )
        .context("no coverage event with userspace_drops.telemetry > 0")?;
    let c = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        c.status == CoverageStatus::Degraded,
        "ECS rate drops must read degraded, got {}",
        c.status.as_str()
    );

    let chunks = list_chunks(ECS_DIR.as_ref()).with_context(|| format!("listing {ECS_DIR}"))?;
    let total: u64 = chunks.iter().map(|c| c.bytes).sum();
    println!(
        "{} chunks, {total} bytes on disk, chunks_deleted {}",
        chunks.len(),
        ecs(&status)["chunks_deleted"]
    );
    ensure!(
        total <= 65_536 + 65_536,
        "ECS chunks hold {total} bytes, over the cap plus one chunk"
    );

    let status = ctx.status_json()?;
    ensure!(
        status["store"]["degraded"] == false && status["store"]["dropped_telemetry"] == 0,
        "the store was affected by the ECS limit: {}",
        status["store"]
    );
    beating(ctx, d.pid())?;
    let (code, text) = status_cli(ctx);
    let want = healthy_code(ctx)?;
    ensure!(
        code == want,
        "trueroot status exited {code}, want {want} (rate drops never change it):\n{text}"
    );
    // On a leg below T2 the code is 1 regardless; the text shows the sink.
    ensure!(
        text.contains("ecs: open"),
        "trueroot status does not report the ECS sink open:\n{text}"
    );
    end(d)
}

// ---------------------------------------------------------------------------
// ecs_disk_full_evicts_past_cap

/// The ECS directory on a 2 MiB tmpfs with a 64 MiB cap: the disk fills
/// long before the cap, so only ENOSPC can make the sink evict. It must
/// delete its own oldest chunks and keep writing the newest events.
fn ecs_disk_full_evicts_past_cap(ctx: &Ctx) -> Result<()> {
    // Declared before the daemon, so the daemon is gone before the unmount.
    let _tmpfs = Tmpfs::mount(ECS_DIR, "2m")?;
    let cfg = "coverage_interval_s = 3600\n\
               ecs_max_bytes = 67108864\n\
               ecs_chunk_bytes = 262144\n\
               ecs_rate_bytes_per_s = 1073741824\n\
               ecs_burst_bytes = 1073741824\n";
    let d = begin(ctx, cfg, None)?;

    let start = Instant::now();
    let budget = Duration::from_secs(30);
    let mut n = 0u32;
    let (status, why) = loop {
        exec_true(100)?;
        n += 100;
        let s = ctx.status_json()?;
        // Two ways to see the sink evict on ENOSPC and keep writing, because
        // which one shows depends on the exec rate:
        // - fast execs refill the disk inside the sweep gate
        //   (`full_sweep_every`, 2 s), so after the first eviction lines are
        //   counted (`dropped_full`) or the last write failed for lack of
        //   space;
        // - slow execs take longer than the gate to refill it, so every
        //   ENOSPC evicts at once and nothing is ever dropped. Then the
        //   second eviction shows the disk filled again and was freed again.
        let deleted = ecs(&s)["chunks_deleted"].as_u64().unwrap_or(0);
        let full = ecs(&s)["dropped_full"].as_u64() > Some(0) || ecs(&s)["last_write_full"] == true;
        if deleted > 0 && full {
            break (s, "an eviction and a full signal");
        }
        if deleted >= 2 {
            break (s, "two evictions and no full signal");
        }
        ensure!(
            start.elapsed() < budget,
            "after {n} execs in {budget:?}: chunks deleted {deleted}, full signal {full}; ecs {}",
            ecs(&s)
        );
    };
    let e = ecs(&status);
    println!(
        "stopped after {n} execs on {why}: bytes {}, chunks_deleted {}, dropped_full {}, \
         last_write_full {}, write_errors {}",
        e["bytes"], e["chunks_deleted"], e["dropped_full"], e["last_write_full"], e["write_errors"]
    );
    let bytes = e["bytes"].as_u64().context("ecs.bytes missing")?;
    // A sanity bound only (a 2 MiB tmpfs cannot hold more). The proof of
    // ENOSPC eviction is `chunks_deleted > 0` with a 64 MiB cap that the
    // disk can never reach.
    ensure!(
        bytes <= 2 << 20,
        "ecs.bytes {bytes} exceeds the 2 MiB tmpfs: the size accounting is wrong"
    );

    beating(ctx, d.pid())?;
    let path = marker_lands(ctx, "marker")?;
    // `status.json` is rewritten once per heartbeat, so a read right after
    // the marker can predate its write. The next heartbeat cannot.
    let seen = ctx.status_json()?["heartbeat_ns"].as_u64().unwrap_or(0);
    let s = wait_status_where(ctx, WITHIN, "a heartbeat after the marker", |s| {
        s["heartbeat_ns"].as_u64() > Some(seen)
    })?;
    println!("{path} landed after eviction; ecs {}", ecs(&s));
    ensure!(
        ecs(&s)["last_write_full"] == false,
        "last_write_full still set after the marker was written: {}",
        ecs(&s)
    );
    end(d)
}

// ---------------------------------------------------------------------------
// ecs_dir_unwritable_store_continues

/// A directory owned by uid 65534: `secure::ensure_dir` refuses it, so the
/// sink (or the store) starts closed. Dropping (or [`Owner::restore`]) gives it back to
/// root, even when the scenario fails.
pub(super) struct Owner(&'static str);

impl Owner {
    pub(super) fn refuse(dir: &'static str) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("creating {dir}"))?;
        chown(dir, Some(65534), None).with_context(|| format!("chown 65534 {dir}"))?;
        Ok(Self(dir))
    }

    pub(super) fn restore(&self) -> Result<()> {
        chown(self.0, Some(0), None).with_context(|| format!("chown 0 {}", self.0))
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// The sink starts closed on a directory it refuses. The pipeline, the store
/// and the heartbeat carry on; ECS lines are counted in `dropped_closed`;
/// `trueroot status` exits 1. Once root owns the directory again the sink
/// reopens by itself, events land, and `status` is healthy.
fn ecs_dir_unwritable_store_continues(ctx: &Ctx) -> Result<()> {
    // Declared before the daemon, so the daemon is gone before the restore.
    let owner = Owner::refuse(ECS_DIR)?;
    let d = begin(ctx, "coverage_interval_s = 3600\n", None)?;

    let status = ctx.status_json()?;
    println!("closed at start: ecs {}", ecs(&status));
    ensure!(
        status["pipeline"]["started"] == true,
        "pipeline not started: {}",
        status["pipeline"]
    );
    ensure!(
        ecs(&status)["open"] == false,
        "ECS sink open on a directory owned by uid 65534: {}",
        ecs(&status)
    );
    let (code, text) = status_cli(ctx);
    ensure!(
        code == 1 && text.contains("ecs: CLOSED"),
        "trueroot status exited {code}, want 1 with `ecs: CLOSED`:\n{text}"
    );

    exec_true(50)?;
    let status = wait_status_where(ctx, WITHIN, "ecs.dropped_closed > 0", |s| {
        ecs(s)["dropped_closed"].as_u64() > Some(0)
    })?;
    println!(
        "after 50 execs: ecs {} store {}",
        ecs(&status),
        status["store"]
    );
    ensure!(
        status["store"]["dropped_telemetry"] == 0,
        "the store dropped telemetry: {}",
        status["store"]
    );
    beating(ctx, d.pid())?;

    owner.restore()?;
    let restored = Instant::now();
    let reopen_within = Duration::from_secs(10);
    // The sink retries on a write, at most every 5 s: keep events flowing.
    loop {
        exec_true(5)?;
        let s = ctx.status_json()?;
        if ecs(&s)["open"] == true {
            println!("reopened {:?} after the restore", restored.elapsed());
            break;
        }
        ensure!(
            restored.elapsed() < reopen_within,
            "ECS sink still closed {reopen_within:?} after root owns {ECS_DIR} again: {}",
            ecs(&s)
        );
        sleep(Duration::from_millis(200));
    }
    marker_lands(ctx, "reopened")?;
    let (code, text) = status_cli(ctx);
    let want = healthy_code(ctx)?;
    ensure!(
        code == want,
        "trueroot status exited {code} after the reopen, want {want}:\n{text}"
    );
    ensure!(
        text.contains("ecs: open"),
        "trueroot status does not report the ECS sink open after the reopen:\n{text}"
    );
    end(d)
}
