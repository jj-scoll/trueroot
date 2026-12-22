//! The daemon's anonymous memory under a steady exec load.
//!
//! `av_exec_load_anon_bounded` starts the daemon with the scanner on and runs
//! `/bin/true` [`RATE`] times a second. The scanner matters: with it on, every
//! exec hands a copy of its event from the decoder thread to the scanner's
//! opener thread. In a userspace copy of the pipeline (same threads, queues
//! and cache sizes) that hand-off is what made musl's mallocng grow far past
//! jemalloc; with it off, the same load moved the two much less apart.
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

use super::Scenario;
use super::av::av_begin;
use crate::ctx::Ctx;

pub const SCENARIOS: &[Scenario] = &[Scenario {
    name: "av_exec_load_anon_bounded",
    // Two of the legs only the nightly runs: about 7 minutes is too long for
    // a pull request, and the daemon is the same static binary on every leg.
    distros: &["fedora", "debian13"],
    run: av_exec_load_anon_bounded,
}];

/// At most this many execs a second.
const RATE: u64 = 1_000;
const WARM: u64 = 120_000;
const END: u64 = 360_000;
const SAMPLE_EVERY: u64 = 40_000;
const LIMIT_KB: u64 = 40 * 1024;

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
    // With the scanner down or the execs dropped before the daemon read them,
    // a pass would say nothing.
    let status = ctx.status_json()?;
    ensure!(
        status["scanner"]["state"] == "running",
        "scanner not running after the load: {}",
        status["scanner"]
    );
    let dropped = status["drops"]["exec"]
        .as_u64()
        .context("no drops.exec in the status file")?;
    println!("{dropped} exec events dropped");
    ensure!(
        dropped <= END / 10,
        "{dropped} of {END} exec events dropped: the load did not reach the daemon"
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
    use super::anon_kb;

    #[test]
    fn anon_counts_swapped_pages() {
        let s = "VmRSS:\t  900 kB\nRssAnon:\t  700 kB\nRssFile:\t  200 kB\nVmSwap:\t   50 kB\n";
        assert_eq!(anon_kb(s), Some(750));
        assert_eq!(anon_kb("RssAnon:\t700 kB\n"), None);
    }
}
