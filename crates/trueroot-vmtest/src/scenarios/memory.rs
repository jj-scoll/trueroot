//! The daemon's anonymous memory under a steady exec load.
//!
//! `av_exec_load_anon_bounded` starts the daemon with the scanner on and runs
//! `/bin/true` [`RATE`] times a second. The scanner matters: with it on, the
//! decoder thread copies each exec's event into a scan job for the scanner's
//! opener thread (or drops the copy, if that file is already queued). In a
//! userspace copy of the pipeline (same threads, queues and cache sizes) that
//! is what made the static build's libc malloc grow far past jemalloc; with
//! the scanner off, the same load moved the two much less apart.
//!
//! The growth is measured from [`WARM`] execs, when the entity cache (65,536
//! entries) has filled, to [`END`] execs, and must stay within [`LIMIT_KB`].
//! Counted in execs, not seconds, so a slow VM applies the same load. The
//! memory after the load has absolute limits too, for a step before [`WARM`]:
//! [`TOTAL_LIMIT_KB`], and [`OTHER_LIMIT_KB`] for what is not jemalloc's. A pass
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
/// Growth from [`WARM`] misses a step before it, so the memory after the load
/// has limits of its own. The daemon held 63 to 173 MB here, the most on
/// debian13, where huge pages are always on. A telemetry queue that kept the
/// buffer of a full backlog would add 247 MB to that.
const TOTAL_LIMIT_KB: u64 = 256 * 1024;
/// Thread stacks, up to 20 MB with huge pages. With SQLite on libc's malloc
/// this stepped to between 71 and 297 MB in 8 of 12 runs.
const OTHER_LIMIT_KB: u64 = 48 * 1024;
/// How long a backlog left when the load ends may take to drain.
const SETTLE: Duration = Duration::from_secs(30);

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

/// The anonymous memory in a `/proc/<pid>/smaps` text by allocator, in kB:
/// jemalloc's (the Rust code), then everything else (libc's malloc and the
/// thread stacks). jemalloc alone maps with `MAP_NORESERVE`, which the kernel
/// shows as `nr` in `VmFlags`.
fn anon_split_kb(smaps: &str) -> (u64, u64) {
    let (mut jemalloc, mut other, mut map) = (0, 0, 0);
    for l in smaps.lines() {
        let mut w = l.split_ascii_whitespace();
        match w.next() {
            Some("Anonymous:" | "Swap:") => {
                map += w.next().and_then(|n| n.parse::<u64>().ok()).unwrap_or(0);
            }
            // The last line of each mapping.
            Some("VmFlags:") => {
                let kb = std::mem::take(&mut map);
                if w.any(|f| f == "nr") {
                    jemalloc += kb;
                } else {
                    other += kb;
                }
            }
            _ => {}
        }
    }
    (jemalloc, other)
}

/// The daemon's anonymous memory, in kB.
struct Sample {
    anon: u64,
    jemalloc: u64,
    other: u64,
}

impl Sample {
    fn take(pid: u32) -> Result<Sample> {
        let read = |name: &str| {
            let path = format!("/proc/{pid}/{name}");
            fs::read_to_string(&path).with_context(|| format!("reading {path}"))
        };
        let anon = anon_kb(&read("status")?).context("no RssAnon and VmSwap in the status")?;
        let (jemalloc, other) = anon_split_kb(&read("smaps")?);
        Ok(Sample {
            anon,
            jemalloc,
            other,
        })
    }

    /// The limits this sample, taken after the load, is past.
    fn past_limits(&self, warm_kb: u64) -> Vec<String> {
        [
            (
                "grew since the warm sample",
                self.anon.saturating_sub(warm_kb),
                LIMIT_KB,
            ),
            ("in all", self.anon, TOTAL_LIMIT_KB),
            ("in libc and stacks", self.other, OTHER_LIMIT_KB),
        ]
        .into_iter()
        .filter(|(_, kb, limit)| kb > limit)
        .map(|(what, kb, limit)| {
            format!("daemon anonymous memory {what}: {kb} kB, limit {limit} kB")
        })
        .collect()
    }
}

impl std::fmt::Display for Sample {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let Sample {
            anon,
            jemalloc,
            other,
        } = self;
        write!(
            f,
            "anon {anon} kB (jemalloc {jemalloc}, libc and stacks {other})"
        )
    }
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
    let mut warm_kb = 0;
    for execs in 0..=END {
        if execs % SAMPLE_EVERY == 0 {
            let s = Sample::take(d.pid())?;
            println!(
                "t={:>3}s {execs} execs: {s}, store.dropped_telemetry {}",
                t0.elapsed().as_secs(),
                ctx.status_json()?["store"]["dropped_telemetry"]
            );
            if execs == WARM {
                warm_kb = s.anon;
            }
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
    let ended = Instant::now();
    let (end, past) = loop {
        let s = Sample::take(d.pid())?;
        let past = s.past_limits(warm_kb);
        if past.is_empty() || ended.elapsed() >= SETTLE {
            break (s, past);
        }
        sleep(Duration::from_secs(1));
    };
    println!(
        "{:.1} s after the load: {end}; {warm_kb} kB at {WARM} execs",
        ended.elapsed().as_secs_f64()
    );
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
    ensure!(past.is_empty(), "{}", past.join("; "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Sample, anon_kb, anon_split_kb, lost_records};

    #[test]
    fn anon_counts_swapped_pages() {
        let s = "VmRSS:\t  900 kB\nRssAnon:\t  700 kB\nRssFile:\t  200 kB\nVmSwap:\t   50 kB\n";
        assert_eq!(anon_kb(s), Some(750));
        assert_eq!(anon_kb("RssAnon:\t700 kB\n"), None);
    }

    #[test]
    fn anon_split_tells_jemalloc_by_noreserve() {
        let map = |range: &str, tail: &str, anon: u32, swap: u32, flags: &str| {
            format!(
                "{range} rw-p 00000000 00:00 0 {tail}\nRss:  9000 kB\nAnonymous:  {anon} kB\nAnonHugePages:  2048 kB\nSwap:  {swap} kB\nSwapPss:  1 kB\nVmFlags: rd wr mr mw me {flags}\n"
            )
        };
        let s = [
            map("7f00-7f10", "", 4000, 8, "nr sd"),
            map("7f20-7f30", "", 300, 4, "ac sd"),
            map("7f40-7f50", "[stack]", 20, 0, "gd ac"),
            // A file's private pages that were written to: `.data`.
            map("0040-0050", "/usr/bin/trueroot", 5, 0, "ac sd"),
            map("7f60-7f70", "", 1000, 0, "nr sd hg"),
        ]
        .concat();
        assert_eq!(anon_split_kb(&s), (5008, 329));
    }

    #[test]
    fn a_step_before_the_warm_sample_is_past_a_limit() {
        let past = |jemalloc, other, warm| {
            let anon = jemalloc + other;
            let s = Sample {
                anon,
                jemalloc,
                other,
            };
            s.past_limits(warm).len()
        };
        // The highest of the fixed daemon, on debian13.
        assert_eq!(past(153_000, 20_000, 164_000), 0);
        // SQLite on libc's malloc, on fedora: flat from the warm sample on.
        assert_eq!(past(79_416, 71_260, 152_608), 1);
        // A kept queue buffer, also flat.
        assert_eq!(past(325_000, 7_000, 332_000), 1);
        // Growth after the warm sample, within the other two.
        assert_eq!(past(130_000, 7_000, 90_000), 1);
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
