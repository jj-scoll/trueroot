//! `trueroot sigma check <dir> [--json]`: load a rules directory the way
//! the daemon does, but with the caller as the required owner, and report
//! each file's class and how many rules the kernel hook could express.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::sanitize;
use crate::detect::check::{self, Expressible, MAX_VALUE_LEN, MAX_VALUES};
use crate::detect::engine;
use crate::detect::load::{self, Class, RuleSet};

/// A file failed, or the directory itself was refused.
pub const EXIT_FAILED: u8 = 2;

const NO_LICENCE: &str = "no licence (rule key or ruleset.toml)";

#[derive(Serialize)]
struct RuleLine {
    path: PathBuf,
    class: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ruleset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<&'static str>,
}

#[derive(Default, Serialize)]
struct Totals {
    loaded: usize,
    skipped: usize,
    unsupported: usize,
    failed: usize,
}

#[derive(Serialize)]
struct Report {
    owner_uid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    load_error: Option<String>,
    rules: Vec<RuleLine>,
    totals: Totals,
    expressible: Expressible,
}

pub fn check(dir: &Path, json: bool) -> u8 {
    // SAFETY: geteuid(2) cannot fail.
    let owner = unsafe { libc::geteuid() };
    let set = load::load_dir_with(dir, &*engine::default(), owner);
    let report = build(&set, owner);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("trueroot: {e}");
                return super::EXIT_ERROR;
            }
        }
    } else {
        print!("{}", render(&report));
    }
    if let Some(e) = &report.load_error {
        eprintln!("trueroot: {}", sanitize(e));
    }
    if report.load_error.is_some() || report.totals.failed > 0 {
        EXIT_FAILED
    } else {
        0
    }
}

fn build(set: &RuleSet, owner: u32) -> Report {
    let mut totals = Totals::default();
    let rules = set
        .report
        .per_file
        .iter()
        .map(|(path, class)| {
            let (label, reason) = match class {
                Class::Loaded => {
                    totals.loaded += 1;
                    ("loaded", None)
                }
                Class::SkippedLogsource => {
                    totals.skipped += 1;
                    ("skipped", Some("not linux process_creation".to_owned()))
                }
                Class::Unsupported(r) => {
                    totals.unsupported += 1;
                    ("unsupported", Some(r.clone()))
                }
                Class::Failed(r) => {
                    totals.failed += 1;
                    ("failed", Some(r.clone()))
                }
            };
            let loaded = set.rules.iter().find(|l| &l.path == path);
            let info = loaded.map(|l| l.rule.info());
            RuleLine {
                path: path.clone(),
                class: label,
                reason,
                ruleset: loaded.map(|l| l.ruleset.clone()),
                license: loaded.and_then(|l| l.license.clone()),
                id: info.and_then(|i| i.id.clone()),
                title: info.map(|i| i.title.clone()),
                warning: loaded.filter(|l| l.license.is_none()).map(|_| NO_LICENCE),
            }
        })
        .collect();
    Report {
        owner_uid: owner,
        load_error: set.report.load_error.clone(),
        rules,
        totals,
        expressible: check::summarize(set),
    }
}

fn render(r: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "ownership checked against uid {}", r.owner_uid);
    for l in &r.rules {
        let _ = write!(
            out,
            "{:<11} {}",
            l.class,
            sanitize(&l.path.display().to_string())
        );
        if let Some(reason) = &l.reason {
            let _ = write!(out, ": {}", sanitize(reason));
        }
        if l.class == "loaded" {
            let opt = |o: &Option<String>| sanitize(o.as_deref().unwrap_or("-"));
            let _ = write!(
                out,
                " [ruleset {}, licence {}, id {}] {}",
                opt(&l.ruleset),
                opt(&l.license),
                opt(&l.id),
                opt(&l.title)
            );
        }
        out.push('\n');
        if let Some(w) = l.warning {
            let _ = writeln!(out, "  warning: {w}");
        }
    }
    let t = &r.totals;
    let _ = writeln!(
        out,
        "totals: {} loaded, {} skipped (logsource), {} unsupported, {} failed",
        t.loaded, t.skipped, t.unsupported, t.failed
    );
    let e = &r.expressible;
    let _ = writeln!(
        out,
        "expressible at bprm_check (<= {MAX_VALUES} values, <= {MAX_VALUE_LEN} bytes each): \
         {} of {} rule files",
        e.headline, e.denominator
    );
    let _ = writeln!(out, "  without CommandLine: {}", e.without_commandline);
    let _ = writeln!(
        out,
        "  value cap 8 / 16 / none: {} / {} / {}",
        e.cap8, e.cap16, e.uncapped
    );
    let _ = writeln!(
        out,
        "  loaded rules with upper-case values (matching is case-sensitive): {}",
        e.has_upper
    );
    out
}
