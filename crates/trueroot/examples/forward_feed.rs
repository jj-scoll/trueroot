//! Writes a forward feed without the daemon, for `deploy/wazuh/test-delivery.sh`:
//! the events of the golden files, each with a fresh time and id, through the
//! daemon's own sink, filters, masking, limits and host identity. Prints the id
//! of every event that must be on the feed, so a test can compare what arrived.
//!
//! Every run is a new sink on the same directory, as after a daemon restart.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, ensure};
use clap::Parser;
use jiff::Timestamp;
use trueroot::clock::{Clock, FakeClock, SystemClock};
use trueroot::config::Config;
use trueroot::forward;
use trueroot::identity::Identity;
use trueroot::response::exec::SAMPLE as MEMBERS;
use trueroot::sink::EcsSink;
use trueroot_events::{Event, EventId, Member};

macro_rules! golden {
    ($($name:literal),* $(,)?) => {
        [$(include_str!(concat!("../../trueroot-events/tests/golden/", $name, ".json"))),*]
    };
}

/// One of each kind of line the feed carries, and one it must leave out.
const GOLDEN: [&str; 13] = golden![
    "sigma_match",
    "policy_match",
    "file_change",
    "av_match",
    "web_burst",
    "self_protection",
    "launch_guard",
    "egress_match",
    "response_kill_lineage",
    "coverage",
    "coverage_fim",
    "coverage_network",
    "process_exec",
];

#[derive(Parser)]
struct Args {
    /// The feed's directory (`forward_dir`).
    dir: PathBuf,
    /// How many events to write.
    #[arg(long, default_value_t = 12)]
    count: usize,
    /// `forward_max_bytes`; a chunk is an eighth of it, at least 64 KiB.
    #[arg(long, default_value_t = 64 << 20)]
    max_bytes: u64,
    /// Pause after each event.
    #[arg(long, default_value_t = 0)]
    interval_ms: u64,
    /// The time to write at, in place of now: a feed file is named after it.
    #[arg(long)]
    at: Option<Timestamp>,
    /// Write kill reports in place of the mix, each line this many bytes long
    /// before its newline: 64 members, the most a report lists, with paths as
    /// long as that takes.
    #[arg(long)]
    line_bytes: Option<usize>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let mut events = GOLDEN
        .iter()
        .map(|g| serde_json::from_str::<Event>(g))
        .collect::<Result<Vec<_>, _>>()?;
    if args.line_bytes.is_some() {
        events.retain(|e| e.event.action == "kill_lineage");
    }

    let cfg = Config::parse(&format!("forward_max_bytes = {}", args.max_bytes))?;
    let clock: Arc<dyn Clock> = match args.at {
        Some(at) => Arc::new(FakeClock::new(at)),
        None => Arc::new(SystemClock),
    };
    // SAFETY: `geteuid` has no preconditions.
    let owner = unsafe { libc::geteuid() };
    let mut sink = EcsSink::new(&args.dir, owner, clock.clone(), cfg.forward_limits())
        .with_filters(forward::wanted, forward::rate_limited)
        .redacting();
    let stats = sink.stats();
    let identity = Identity::load(std::path::Path::new("/"), &args.dir);

    let mut out = std::io::stdout().lock();
    for i in 0..args.count {
        let mut e = events[i % events.len()].clone();
        e.timestamp = clock.now_utc();
        e.event.id = EventId::new_at(e.timestamp);
        identity.stamp(&mut e);
        if let Some(n) = args.line_bytes {
            pad(&mut e, n)?;
        }
        sink.write(&e)?;
        if forward::wanted(&e) {
            writeln!(out, "{}", e.event.id)?;
        }
        std::thread::sleep(Duration::from_millis(args.interval_ms));
    }
    let dropped = [
        &stats.dropped_rate,
        &stats.dropped_full,
        &stats.dropped_closed,
    ]
    .iter()
    .map(|n| n.load(Ordering::Relaxed))
    .sum::<u64>();
    ensure!(dropped == 0, "the sink dropped {dropped} events");
    Ok(())
}

/// Fills the member sample of kill report `e` until its line has `want` bytes.
fn pad(e: &mut Event, want: usize) -> anyhow::Result<()> {
    let sample = |e: &mut Event, paths: &dyn Fn(usize) -> usize| {
        let r = e.lineage.as_mut().and_then(|l| l.response.as_mut());
        let r = r.context("not a response event")?;
        let one = r.member_sample.first().context("no member")?.clone();
        r.member_sample = (0..MEMBERS)
            .map(|i| Member {
                executable: format!("/{}", "x".repeat(paths(i))),
                ..one.clone()
            })
            .collect();
        anyhow::Ok(())
    };
    sample(e, &|_| 0)?;
    let room = want
        .checked_sub(serde_json::to_string(e)?.len())
        .context("too short for a kill report")?;
    sample(e, &|i| room / MEMBERS + usize::from(i < room % MEMBERS))
}
