//! The summary, rendered from a result file and nothing else.
//!
//! No figure is averaged across workloads or legs, and a difference inside
//! the noise floor prints as `within noise`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::process::ExitCode;

use super::result::{Kind, ResultFile, Run, WorkloadResult, WorkloadStatus, failed, validate};
use super::stats::Verdict;

const USAGE: &str = "usage: trueroot-vmtest bench summary <file> [--markdown]";

/// How many loss counters a `lossy` line names, largest first.
const LARGEST_COUNTERS: usize = 5;
/// The store's writer thread (`crates/trueroot/src/store.rs`).
const WRITER_THREAD: &str = "trueroot-store";

/// Text or Markdown output of headed lists and tables.
struct Out {
    text: String,
    markdown: bool,
}

impl Out {
    fn heading(&mut self, heading: &str) {
        let _ = if self.markdown {
            writeln!(self.text, "\n### {heading}\n")
        } else {
            writeln!(self.text, "\n{heading}:")
        };
    }

    fn list(&mut self, heading: &str, items: &[String]) {
        if items.is_empty() {
            return;
        }
        self.heading(heading);
        for item in items {
            let _ = if self.markdown {
                writeln!(self.text, "- {item}")
            } else {
                writeln!(self.text, "  {item}")
            };
        }
    }

    fn table(&mut self, heading: &str, columns: &[&str], rows: &[Vec<String>]) {
        if rows.is_empty() {
            return;
        }
        self.heading(heading);
        if self.markdown {
            let _ = writeln!(self.text, "| {} |", columns.join(" | "));
            let _ = writeln!(self.text, "|{}", "---|".repeat(columns.len()));
        }
        for row in rows {
            let _ = if self.markdown {
                let mut cells = row.clone();
                cells.resize(columns.len(), String::new());
                writeln!(self.text, "| {} |", cells.join(" | "))
            } else {
                writeln!(self.text, "{}", row.join("  "))
            };
        }
    }
}

/// A fraction as a signed percentage, `+2.0 %`.
fn pct(fraction: f64) -> String {
    let p = fraction * 100.0;
    // Not "-0.0 %".
    let p = if p.abs() < 0.05 { 0.0 } else { p };
    format!("{p:+.1} %")
}

fn arm_name(r: &ResultFile, slot: usize) -> &str {
    r.arms.get(slot).map_or("?", |a| a.name.as_str())
}

/// The arm slots that have runs, in order.
fn slots(w: &WorkloadResult) -> impl Iterator<Item = usize> {
    let n = w.runs.iter().map(|r| r.arm + 1).max().unwrap_or(0);
    0..n
}

fn runs_of(w: &WorkloadResult, slot: usize) -> impl Iterator<Item = &Run> {
    w.runs.iter().filter(move |r| r.arm == slot)
}

/// `workload [arm]: counter n, counter n, flag` for every arm that lost
/// something, the largest counters first.
fn lossy_items(r: &ResultFile) -> Vec<String> {
    let mut out = Vec::new();
    for w in &r.workloads {
        for slot in slots(w) {
            let mut totals: BTreeMap<&str, u64> = BTreeMap::new();
            let mut flags: Vec<&str> = Vec::new();
            for run in runs_of(w, slot) {
                for (counter, n) in &run.losses {
                    *totals.entry(counter).or_insert(0) += n;
                }
                for flag in &run.flags {
                    if !flags.contains(&flag.as_str()) {
                        flags.push(flag);
                    }
                }
            }
            if totals.is_empty() && flags.is_empty() {
                continue;
            }
            let mut counters: Vec<(&str, u64)> = totals.into_iter().collect();
            counters.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            let more = counters.len().saturating_sub(LARGEST_COUNTERS);
            let mut parts: Vec<String> = counters
                .iter()
                .take(LARGEST_COUNTERS)
                .map(|(counter, n)| format!("{counter} {n}"))
                .collect();
            if more > 0 {
                parts.push(format!("and {more} smaller counters"));
            }
            parts.extend(flags.iter().map(|f| (*f).to_owned()));
            out.push(format!(
                "{} [{}]: {}",
                w.name,
                arm_name(r, slot),
                parts.join(", ")
            ));
        }
    }
    out
}

fn reasons(r: &ResultFile, status: WorkloadStatus) -> Vec<String> {
    r.workloads
        .iter()
        .filter(|w| w.status == status)
        .map(|w| {
            format!(
                "{}: {}",
                w.name,
                w.reason.as_deref().unwrap_or("no reason recorded")
            )
        })
        .collect()
}

/// One row per comparison; a workload without a result still gets its row.
fn overhead_rows(r: &ResultFile, kind: Kind) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for w in r.workloads.iter().filter(|w| w.kind == kind) {
        let comparisons = match (&w.status, &w.derived) {
            (WorkloadStatus::Ok, Some(d)) if !d.comparisons.is_empty() => &d.comparisons,
            (WorkloadStatus::Ok, _) => {
                rows.push(vec![w.name.clone(), "no comparison".into()]);
                continue;
            }
            (WorkloadStatus::Skipped, _) => {
                rows.push(vec![w.name.clone(), "skipped".into()]);
                continue;
            }
            (WorkloadStatus::Invalid, _) => {
                rows.push(vec![w.name.clone(), "invalid".into()]);
                continue;
            }
        };
        for c in comparisons {
            let name = if comparisons.len() == 1 {
                w.name.clone()
            } else {
                format!("{} [{}]", w.name, arm_name(r, c.arm))
            };
            let mut row = vec![
                name,
                pct(c.overhead),
                format!("(noise {:.1} %)", c.noise_floor * 100.0),
                match c.verdict {
                    Verdict::Overhead => "overhead".to_owned(),
                    Verdict::WithinNoise => "within noise".to_owned(),
                },
            ];
            if c.lossy {
                row.push("lossy".into());
            }
            rows.push(row);
        }
    }
    rows
}

/// Store growth and writer CPU per workload and arm, from the runs' `Cost`.
fn store_rows(r: &ResultFile) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    for w in &r.workloads {
        for slot in slots(w) {
            let (mut wall, mut bytes, mut writer_s) = (0.0, 0u64, 0.0);
            for cost in runs_of(w, slot).filter_map(|run| run.cost.as_ref()) {
                wall += cost.wall_s;
                bytes += cost.store_bytes_added;
                if cost.clk_tck > 0 {
                    let ticks = cost.cpu_ticks.get(WRITER_THREAD).copied().unwrap_or(0);
                    writer_s += ticks as f64 / cost.clk_tck as f64;
                }
            }
            if wall > 0.0 {
                rows.push(vec![
                    format!("{} [{}]", w.name, arm_name(r, slot)),
                    format!("store {:.0} B/s", bytes as f64 / wall),
                    format!("writer {:.2} % of a core", writer_s / wall * 100.0),
                ]);
            }
        }
    }
    rows
}

/// An A/A run: every arm is `off`, so any "overhead" is the harness's own.
fn aa_items(r: &ResultFile) -> Vec<String> {
    if r.arms.len() < 2 || r.arms.iter().any(|a| a.daemon) {
        return Vec::new();
    }
    r.workloads
        .iter()
        .filter_map(|w| Some((w, w.derived.as_ref()?)))
        .map(|(w, d)| {
            let inside = d
                .comparisons
                .iter()
                .all(|c| c.verdict == Verdict::WithinNoise);
            if inside {
                format!("{}: A/A inside noise", w.name)
            } else {
                format!(
                    "{}: A/A outside noise: ordering or cache bias suspected",
                    w.name
                )
            }
        })
        .collect()
}

pub fn render(r: &ResultFile, markdown: bool) -> String {
    let mut out = Out {
        text: String::new(),
        markdown,
    };
    let _ = writeln!(
        out.text,
        "trueroot benchmark: leg {}, commit {}{}, kernel {}, tier {}, {} CPUs, {} kB memory",
        r.leg,
        r.commit,
        if r.dirty { " (dirty)" } else { "" },
        r.kernel,
        r.tier.as_deref().unwrap_or("none"),
        r.cpus,
        r.mem_kb,
    );
    out.list(
        "lossy (the agent shed load while it was measured)",
        &lossy_items(r),
    );
    out.list("invalid", &reasons(r, WorkloadStatus::Invalid));
    out.list("skipped", &reasons(r, WorkloadStatus::Skipped));
    let columns = ["workload", "overhead", "noise floor", "verdict", "flags"];
    out.table("P7 workloads", &columns, &overhead_rows(r, Kind::P7));
    out.table(
        "calibration workloads (beyond the P7 list)",
        &columns,
        &overhead_rows(r, Kind::Calibration),
    );
    out.table(
        "VM, under benchmark load; not the K-STORE-1 verdict",
        &["workload [arm]", "store growth", "writer CPU"],
        &store_rows(r),
    );
    out.list("A/A run (every arm is off)", &aa_items(r));
    out.text
}

/// `trueroot-vmtest bench summary <file> [--markdown]`: prints the summary;
/// exit 1 when a workload was skipped or is invalid, 2 when the file is not
/// a result file.
pub fn cli(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (file, markdown) = match args.as_slice() {
        [file] => (file, false),
        [file, "--markdown"] | ["--markdown", file] => (file, true),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match load(Path::new(file)) {
        Ok(r) => {
            print!("{}", render(&r, markdown));
            if failed(&r) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("trueroot-vmtest: {file}: {e}");
            ExitCode::from(2)
        }
    }
}

fn load(file: &Path) -> Result<ResultFile, String> {
    let text = std::fs::read_to_string(file).map_err(|e| e.to_string())?;
    let v = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    validate(&v).map_err(|errors| errors.join("; "))?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}
