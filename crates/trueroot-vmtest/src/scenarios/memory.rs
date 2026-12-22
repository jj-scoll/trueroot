//! The daemon's anonymous memory under a steady exec load.
//!
//! `av_exec_load_anon_bounded` starts the daemon with the scanner on and runs
//! `/bin/true` [`RATE`] times a second. The scanner matters: with it on, the
//! decoder thread copies each exec's event into a scan job for the scanner's
//! opener thread (or drops the copy, if that file is already queued). In a
//! userspace copy of the pipeline (same threads, queues and cache sizes) that
//! is what made musl's mallocng grow far past jemalloc; with the scanner off,
//! the same load moved the two much less apart.
//!
//! The growth is measured from [`WARM`] execs, when the entity cache (65,536
//! entries) has filled, to [`END`] execs, and must stay within [`LIMIT_KB`].
//! Counted in execs, not seconds, so a slow VM applies the same load. A pass
//! means the heap does not fragment under this load. It does not mean the
//! daemon's memory is flat over days: that takes a soak on a real host.

use std::fs;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::Scenario;
use super::av::av_begin;
use super::policy::remove_dir;
use crate::ctx::Ctx;

pub const SCENARIOS: &[Scenario] = &[Scenario {
    name: "av_exec_load_anon_bounded",
    // Two of the legs only the nightly runs: about 7 minutes is too long for
    // a pull request, and the daemon is the same static binary on every leg.
    distros: &["fedora", "debian13"],
    run: av_exec_load_anon_bounded,
}];

/// Execs a second on average: after a stall the load runs faster to catch up.
const RATE: u64 = 1_000;
const WARM: u64 = 120_000;
const END: u64 = 360_000;
const SAMPLE_EVERY: u64 = 40_000;
const LIMIT_KB: u64 = 40 * 1024;

/// The event store under the daemon's default `state_dir`; this load fills it.
const STORE_DIR: &str = "/var/lib/trueroot/store";

/// The anonymous memory in a `/proc/<pid>/status` text, in kB: `RssAnon` plus
/// `VmSwap`, since a page swapped out leaves `RssAnon` without being freed.
fn anon_kb(status: &str) -> Option<u64> {
    let field = |name: &str| -> Option<u64> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))?
            .split_ascii_whitespace()
            .next()?
            .parse()
            .ok()
    };
    Some(field("RssAnon")? + field("VmSwap")?)
}

fn daemon_anon_kb(pid: u32) -> Result<u64> {
    let path = format!("/proc/{pid}/status");
    let text = fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    anon_kb(&text).with_context(|| format!("no RssAnon and VmSwap in {path}"))
}

/// Records lost on the way to the decoder, from `status.json`: execs the
/// kernel ring had no room for, and records of any kind the ring reader
/// discarded because the pipeline queue was full.
fn lost_records(status: &Value) -> Result<(u64, u64)> {
    let count = |section: &str, key: &str| {
        status[section][key]
            .as_u64()
            .with_context(|| format!("no {section}.{key} in the status file"))
    };
    Ok((count("drops", "exec")?, count("pipeline", "queue_drops")?))
}

fn av_exec_load_anon_bounded(ctx: &Ctx) -> Result<()> {
    let d = av_begin(ctx, "", &[])?;
    let t0 = Instant::now();
    let (mut warm_kb, mut end_kb) = (0, 0);
    for execs in 0..=END {
        if execs % SAMPLE_EVERY == 0 {
            let kb = daemon_anon_kb(d.pid())?;
            println!(
                "t={:>3}s {execs} execs: anon {kb} kB",
                t0.elapsed().as_secs()
            );
            if execs == WARM {
                warm_kb = kb;
            }
            end_kb = kb;
        }
        let status = Command::new("/bin/true")
            .status()
            .context("running /bin/true")?;
        ensure!(status.success(), "/bin/true exited {status}");
        let due = Duration::from_micros(execs * 1_000_000 / RATE);
        if let Some(early) = due.checked_sub(t0.elapsed()) {
            sleep(early);
        }
    }
    let status = ctx.status_json()?;
    drop(d);
    remove_dir(STORE_DIR)?;

    // With the scanner down or the execs lost before the decoder saw them, a
    // pass would say nothing.
    ensure!(
        status["scanner"]["state"] == "running",
        "scanner not running after the load: {}",
        status["scanner"]
    );
    let (ring, queue) = lost_records(&status)?;
    println!("lost records: drops.exec {ring}, pipeline.queue_drops {queue}");
    ensure!(
        ring + queue <= END / 10,
        "{ring} execs lost in the ring and {queue} records in the pipeline queue, of {END} execs: the load did not reach the scanner"
    );
    let grew = end_kb.saturating_sub(warm_kb);
    let line = format!(
        "daemon anonymous memory grew {grew} kB ({warm_kb} -> {end_kb}) from {WARM} to {END} execs, limit {LIMIT_KB} kB"
    );
    println!("{line}");
    ensure!(grew <= LIMIT_KB, "{line}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{anon_kb, lost_records};

    #[test]
    fn anon_counts_swapped_pages() {
        let s = "VmRSS:\t  900 kB\nRssAnon:\t  700 kB\nRssFile:\t  200 kB\nVmSwap:\t   50 kB\n";
        assert_eq!(anon_kb(s), Some(750));
        assert_eq!(anon_kb("RssAnon:\t700 kB\n"), None);
    }

    #[test]
    fn lost_records_needs_both_counters() {
        let both = json!({"drops": {"exec": 3}, "pipeline": {"queue_drops": 7}});
        assert_eq!(lost_records(&both).unwrap(), (3, 7));
        let no_queue = json!({"drops": {"exec": 3}, "pipeline": {}});
        assert!(lost_records(&no_queue).is_err());
        let no_ring = json!({"drops": {}, "pipeline": {"queue_drops": 7}});
        assert!(lost_records(&no_ring).is_err());
    }
}
