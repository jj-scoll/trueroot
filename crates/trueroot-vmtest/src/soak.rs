//! `soak sample` and `soak report`: the K-STORE-1 instrument.
//!
//! K-STORE-1 is a 14-day measurement on a real host: store above 100 MB per
//! day, or the store writer above 1 % of a core at p95, means "aggregate
//! harder". `sample` appends one JSON line per call (from a timer, once a
//! minute, as root); `report` reads them back. Both only read files and
//! `/proc`; neither loads BPF.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use trueroot::config::{self, Config};

use crate::bench::classify::{Class, TABLE, at};
use crate::bench::procfs;

pub const SOAK_SCHEMA: u64 = 1;

/// The store's writer thread (`crates/trueroot/src/store.rs`).
const WRITER_THREAD: &str = "trueroot-store";
/// Two samples further apart than this are a gap, not a window; a day whose
/// first sample comes later than this after midnight is not complete.
const MAX_WINDOW_S: u64 = 150;
const DAY_S: u64 = 86_400;
const DAYS_NEEDED: usize = 14;
const STORE_LIMIT_MB: f64 = 100.0;
const WRITER_LIMIT_PCT: f64 = 1.0;

const USAGE: &str = "usage: trueroot-vmtest soak sample --out <file> [--config <path>]\n       \
                     trueroot-vmtest soak report <file>";

/// One sample. A daemon that does not answer gives `pid: null` and the
/// reason under `errors`, so the gap is on record.
pub fn sample(cfg: &Config, proc_root: &Path, now_unix_s: u64) -> Value {
    let mut errors: Vec<String> = Vec::new();

    let status_path = cfg.run_dir.join(trueroot::status::FILE_NAME);
    let status: Option<Value> = fs::read_to_string(&status_path)
        .map_err(|e| e.to_string())
        .and_then(|text| serde_json::from_str(&text).map_err(|e| e.to_string()))
        .map_err(|e| errors.push(format!("{}: {e}", status_path.display())))
        .ok();

    let mut pid = status
        .as_ref()
        .and_then(|s| s.get("pid"))
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok());
    let mut threads = BTreeMap::new();
    if let Some(p) = pid {
        match procfs::threads_cpu(proc_root, p) {
            // The status file outlives its daemon, and pids are reused.
            Ok(t) if t.keys().any(|name| name.starts_with("trueroot")) => threads = t,
            Ok(_) => {
                errors.push(format!("pid {p} is not a trueroot daemon"));
                pid = None;
            }
            Err(e) => {
                errors.push(format!("pid {p}: {e}"));
                pid = None;
            }
        }
    }

    let mut losses = BTreeMap::new();
    let mut flags = Vec::new();
    if let Some(s) = &status {
        for &(path, class) in TABLE {
            match class {
                Class::Loss => {
                    let n = at(s, path).and_then(Value::as_u64).unwrap_or(0);
                    losses.insert(path, n);
                }
                Class::LossFlag { bad } => {
                    if at(s, path).and_then(Value::as_bool) == Some(bad) {
                        flags.push(path);
                    }
                }
                Class::Health | Class::Ignore => {}
            }
        }
    }

    let store_dir = cfg.store_dir();
    let store_days = procfs::store_day_bytes(&store_dir).unwrap_or_else(|e| {
        errors.push(format!("{}: {e}", store_dir.display()));
        BTreeMap::new()
    });

    json!({
        "soak_schema": SOAK_SCHEMA,
        "t_unix_s": now_unix_s,
        "pid": pid,
        "clk_tck": procfs::clk_tck(),
        "proc_ticks": threads.values().sum::<u64>(),
        "threads": threads,
        "store_days": store_days,
        "losses": losses,
        "flags": flags,
        "errors": errors,
    })
}

fn u(v: &Value, path: &str) -> u64 {
    at(v, path).and_then(Value::as_u64).unwrap_or(0)
}

fn stamp(t: u64) -> String {
    i64::try_from(t)
        .ok()
        .and_then(|t| jiff::Timestamp::from_second(t).ok())
        .map_or_else(|| format!("@{t}"), |ts| ts.to_string())
}

/// The UTC day (`YYYY-MM-DD`) with epoch day index `day`.
fn day_name(day: u64) -> String {
    let mut s = stamp(day * DAY_S);
    s.truncate(10);
    s
}

/// Nearest-rank percentile of a sorted slice.
fn percentile(sorted: &[f64], q: f64) -> Option<f64> {
    let rank = (q / 100.0 * sorted.len() as f64).ceil() as usize;
    sorted.get(rank.max(1) - 1).copied()
}

fn shares_line(label: &str, shares: &mut [f64]) -> String {
    shares.sort_by(f64::total_cmp);
    let p = |q| percentile(shares, q).map_or_else(|| "n/a".to_owned(), |v| format!("{v:.2}"));
    format!(
        "{label}, % of one core: p50 {}  p95 {}  max {}  ({} windows)\n",
        p(50.0),
        p(95.0),
        p(100.0),
        shares.len()
    )
}

/// The K-STORE-1 report over samples in any order. Its rules:
///
/// - a UTC day is complete when a sample exists within 150 s after its start
///   and another at or after its end, and its store file was seen;
/// - MB per day is the largest size seen for that day's store file, divided
///   by 1,000,000; the store limit is exceeded when any complete day is over
///   it (the mean is printed for context);
/// - a window is two consecutive samples with the same pid at most 150 s
///   apart; a share is the thread's CPU time over the window, as a
///   percentage of one core; percentiles are nearest-rank.
pub fn report(samples: &[Value]) -> String {
    let mut samples: Vec<&Value> = samples.iter().collect();
    samples.sort_by_key(|s| u(s, "t_unix_s"));
    let times: Vec<u64> = samples.iter().map(|s| u(s, "t_unix_s")).collect();

    // Complete days, and each day file's largest size.
    let mut peak: BTreeMap<String, u64> = BTreeMap::new();
    for s in &samples {
        for (day, bytes) in s["store_days"].as_object().into_iter().flatten() {
            let bytes = bytes.as_u64().unwrap_or(0);
            let p = peak.entry(day.clone()).or_insert(0);
            *p = (*p).max(bytes);
        }
    }
    let mut complete: Vec<(String, f64)> = Vec::new();
    // Sampled start to end but with no day file: not a 0 MB day.
    let mut no_file: Vec<String> = Vec::new();
    if let (Some(&first), Some(&last)) = (times.first(), times.last()) {
        for day in first / DAY_S..=last / DAY_S {
            let start = day * DAY_S;
            let seen_at_start = times
                .get(times.partition_point(|&t| t < start))
                .is_some_and(|&t| t <= start + MAX_WINDOW_S);
            if seen_at_start && last >= start + DAY_S {
                let name = day_name(day);
                match peak.get(&name) {
                    Some(&bytes) => complete.push((name, bytes as f64 / 1e6)),
                    None => no_file.push(name),
                }
            }
        }
    }

    // Windows, gaps and losses.
    let (mut writer, mut daemon): (Vec<f64>, Vec<f64>) = (Vec::new(), Vec::new());
    let mut gaps: Vec<(u64, u64, &str)> = Vec::new();
    let mut loss_windows = 0usize;
    let mut loss_days: BTreeSet<String> = BTreeSet::new();
    let mut loss_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut flag_samples: BTreeMap<String, usize> = BTreeMap::new();
    for s in &samples {
        for flag in s["flags"].as_array().into_iter().flatten() {
            *flag_samples
                .entry(flag.as_str().unwrap_or("?").to_owned())
                .or_insert(0) += 1;
        }
    }
    for pair in samples.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let (ta, tb) = (u(a, "t_unix_s"), u(b, "t_unix_s"));
        let (pa, pb) = (a["pid"].as_u64(), b["pid"].as_u64());
        let same_daemon = pa.is_some() && pa == pb;

        if same_daemon {
            let mut lost = b["flags"].as_array().is_some_and(|f| !f.is_empty());
            for (path, after) in b["losses"].as_object().into_iter().flatten() {
                let before = a["losses"][path.as_str()].as_u64().unwrap_or(0);
                let rise = after.as_u64().unwrap_or(0).saturating_sub(before);
                if rise > 0 {
                    *loss_totals.entry(path.clone()).or_insert(0) += rise;
                    lost = true;
                }
            }
            if lost {
                loss_windows += 1;
                loss_days.insert(day_name(tb / DAY_S));
            }
        }

        let writer_ticks = |s: &Value| s["threads"][WRITER_THREAD].as_u64().unwrap_or(0);
        let tck = u(b, "clk_tck");
        let kind = if tb - ta > MAX_WINDOW_S {
            "missing samples"
        } else if pa != pb {
            "pid changed"
        } else if pa.is_none() {
            "no daemon"
        } else if tb == ta
            || tck == 0
            || writer_ticks(b) < writer_ticks(a)
            || u(b, "proc_ticks") < u(a, "proc_ticks")
        {
            "unusable samples"
        } else {
            let share = |ticks: u64| ticks as f64 / tck as f64 / (tb - ta) as f64 * 100.0;
            writer.push(share(writer_ticks(b) - writer_ticks(a)));
            daemon.push(share(u(b, "proc_ticks") - u(a, "proc_ticks")));
            continue;
        };
        match gaps.last_mut() {
            // Consecutive gaps of one kind print as one span.
            Some(last) if last.2 == kind && last.1 == ta => last.1 = tb,
            _ => gaps.push((ta, tb, kind)),
        }
    }

    let mut out = format!(
        "K-STORE-1: {} of {DAYS_NEEDED} complete days\n",
        complete.len()
    );
    let writer_line = shares_line("writer (trueroot-store)", &mut writer);
    let daemon_line = shares_line("daemon", &mut daemon);
    if complete.len() >= DAYS_NEEDED {
        let mean = complete.iter().map(|(_, mb)| mb).sum::<f64>() / complete.len() as f64;
        let max = complete.iter().map(|(_, mb)| *mb).fold(0.0, f64::max);
        let held = |over: bool| if over { "exceeded" } else { "held" };
        let _ = write!(
            out,
            "verdict: store limit {} (mean {mean:.1} MB/day, max {max:.1} MB/day, limit {STORE_LIMIT_MB} MB/day); ",
            held(max > STORE_LIMIT_MB)
        );
        let _ = match percentile(&writer, 95.0) {
            Some(p95) => writeln!(
                out,
                "writer limit {} (p95 {p95:.2} % of one core, limit {WRITER_LIMIT_PCT} %)",
                held(p95 > WRITER_LIMIT_PCT)
            ),
            None => writeln!(out, "writer not measured (no windows)"),
        };
    }
    match (times.first(), times.last()) {
        (Some(&first), Some(&last)) => {
            let _ = writeln!(
                out,
                "samples: {} from {} to {}",
                samples.len(),
                stamp(first),
                stamp(last)
            );
        }
        _ => out.push_str("samples: 0\n"),
    }
    out.push_str("store, MB per complete UTC day:\n");
    for (day, mb) in &complete {
        let _ = writeln!(out, "  {day}  {mb:.1}");
    }
    for day in &no_file {
        let _ = writeln!(out, "  {day}  no store file, not counted");
    }
    out.push_str(&writer_line);
    out.push_str(&daemon_line);
    if loss_windows == 0 && flag_samples.is_empty() {
        out.push_str("losses: none\n");
    } else {
        let days: Vec<&str> = loss_days.iter().map(String::as_str).collect();
        let _ = writeln!(
            out,
            "losses: {loss_windows} windows, on {}",
            days.join(", ")
        );
        for (path, rise) in &loss_totals {
            let _ = writeln!(out, "  {path} +{rise}");
        }
        for (flag, n) in &flag_samples {
            let _ = writeln!(out, "  {flag} in {n} samples");
        }
    }
    let _ = writeln!(out, "gaps: {}", gaps.len());
    for (from, to, kind) in &gaps {
        let _ = writeln!(out, "  {} .. {}  {kind}", stamp(*from), stamp(*to));
    }
    out
}

/// `trueroot-vmtest soak ...`.
pub fn cli(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["sample", "--out", out] => append_sample(Path::new(out), Path::new(config::DEFAULT_PATH)),
        ["sample", "--out", out, "--config", cfg] | ["sample", "--config", cfg, "--out", out] => {
            append_sample(Path::new(out), Path::new(cfg))
        }
        ["report", file] => print_report(Path::new(file)),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trueroot-vmtest: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Appends one line. A daemon that is down is still exit 0: the sample
/// records the gap.
fn append_sample(out: &Path, config_path: &Path) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let (cfg, _) = Config::load(config_path)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let line = sample(&cfg, Path::new("/proc"), now);
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(out)
        .with_context(|| format!("opening {}", out.display()))?;
    writeln!(f, "{line}").with_context(|| format!("writing {}", out.display()))
}

fn print_report(file: &Path) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let text = fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let mut samples = Vec::new();
    for (i, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        let v: Value = serde_json::from_str(line)
            .with_context(|| format!("{}:{}: not a sample", file.display(), i + 1))?;
        anyhow::ensure!(
            v["soak_schema"] == SOAK_SCHEMA,
            "{}:{}: soak_schema is not {SOAK_SCHEMA}",
            file.display(),
            i + 1
        );
        samples.push(v);
    }
    print!("{}", report(&samples));
    Ok(())
}
