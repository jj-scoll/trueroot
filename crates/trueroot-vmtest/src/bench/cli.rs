//! `trueroot-vmtest bench <workload|all|p7|calibration> --distro <leg>
//! --out <file> [--arms a,b] [--reps N] [--commit <sha>] [--dirty]
//! [--nixos-base <system>]`: runs
//! inside a guest as root, writes the result file (also on failure), prints
//! the summary, and exits 0 only when nothing was skipped or invalid.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result, bail, ensure};

use super::arms::{self, HarnessDriver, NixosDriver};
use super::result::{ArmDef, BENCH_SCHEMA, ResultFile, WorkloadResult, failed};
use super::runner::{DriverKind, Host, run_workload};
use super::summary;
use super::workloads::{nixos, workloads_for};
use crate::ctx::Ctx;

const USAGE: &str = "usage: trueroot-vmtest bench <workload|all|p7|calibration> --distro <leg> \
                     --out <file> [--arms a,b] [--reps N] [--commit <sha>] [--dirty] \
                     [--nixos-base <system>]";

/// The arms a run uses when `--arms` is not given.
const DEFAULT_ARMS: &str = "off,audit";

/// `sync`, then drop the page cache, dentries and inodes.
pub struct RealHost;

impl Host for RealHost {
    fn sync_and_drop_caches(&mut self) -> Result<()> {
        // SAFETY: sync(2) takes no arguments and cannot fail.
        unsafe { libc::sync() };
        fs::write("/proc/sys/vm/drop_caches", "3\n").context("writing /proc/sys/vm/drop_caches")
    }
}

struct Args {
    selector: String,
    distro: String,
    out: String,
    arms: String,
    reps: Option<usize>,
    commit: String,
    dirty: bool,
    /// The booted NixOS system, for `nixos_switch`.
    nixos_base: Option<String>,
}

fn parse(args: &[String]) -> Result<Args> {
    let mut it = args.iter();
    let selector = it.next().context("no workload given")?.clone();
    ensure!(!selector.starts_with('-'), "no workload given");
    let (mut distro, mut out, mut arms, mut reps, mut commit) = (None, None, None, None, None);
    let mut dirty = false;
    let mut nixos_base = None;
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .with_context(|| format!("{flag} needs a value"))
        };
        match flag.as_str() {
            "--distro" => distro = Some(value()?),
            "--out" => out = Some(value()?),
            "--arms" => arms = Some(value()?),
            "--reps" => {
                let n: usize = value()?.parse().context("--reps is not a number")?;
                ensure!(n >= 1, "--reps must be at least 1");
                reps = Some(n);
            }
            "--commit" => commit = Some(value()?),
            "--dirty" => dirty = true,
            "--nixos-base" => nixos_base = Some(value()?),
            other => bail!("unknown argument {other:?}"),
        }
    }
    Ok(Args {
        selector,
        distro: distro.context("--distro is required")?,
        out: out.context("--out is required")?,
        arms: arms.unwrap_or_else(|| DEFAULT_ARMS.to_owned()),
        reps,
        commit: commit.unwrap_or_else(|| "unknown".to_owned()),
        dirty,
        nixos_base,
    })
}

/// The first number on the `key` line of a `/proc` file such as `meminfo`.
fn proc_number(text: &str, key: &str) -> u64 {
    text.lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|rest| {
            rest.trim_start_matches(':')
                .split_ascii_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// The result file for `workloads` run on this machine as leg `distro`.
pub fn result_file(
    distro: &str,
    commit: &str,
    dirty: bool,
    arms: &[ArmDef],
    tools: BTreeMap<String, String>,
    workloads: Vec<WorkloadResult>,
) -> ResultFile {
    let read = |p: &str| fs::read_to_string(p).unwrap_or_default();
    ResultFile {
        bench_schema: BENCH_SCHEMA,
        commit: commit.to_owned(),
        dirty,
        leg: distro.to_owned(),
        kernel: read("/proc/sys/kernel/osrelease").trim().to_owned(),
        tier: arms
            .iter()
            .any(|a| a.daemon)
            .then(|| arms::expected_tier(distro).to_owned()),
        cpus: std::thread::available_parallelism()
            .map_or(0, |n| u32::try_from(n.get()).unwrap_or(u32::MAX)),
        mem_kb: proc_number(&read("/proc/meminfo"), "MemTotal"),
        tools,
        arms: arms.to_vec(),
        workloads,
    }
}

fn run(a: &Args) -> Result<ResultFile> {
    let mut workloads = workloads_for(&a.distro, &a.selector)?;
    let arms: Vec<ArmDef> = a.arms.split(',').map(arms::arm).collect::<Result<_>>()?;
    let ctx = Ctx::new(&a.distro);
    let mut tools = BTreeMap::new();
    let mut results = Vec::new();
    for w in &mut workloads {
        let reps = a.reps.unwrap_or_else(|| w.default_reps());
        eprintln!("trueroot-vmtest: bench {} ({reps} runs per arm)", w.name());
        let result = match w.driver() {
            DriverKind::Harness => {
                let mut driver = HarnessDriver::new(&ctx);
                run_workload(
                    w.as_mut(),
                    &arms,
                    reps,
                    &mut driver,
                    &mut RealHost,
                    &mut tools,
                )
            }
            DriverKind::Nixos => {
                let Some(base) = a.nixos_base.as_deref().map(Path::new) else {
                    bail!("workload {} needs --nixos-base", w.name());
                };
                nixos::set_base(base);
                let mut driver = NixosDriver::new(&ctx, base);
                run_workload(
                    w.as_mut(),
                    &arms,
                    reps,
                    &mut driver,
                    &mut RealHost,
                    &mut tools,
                )
            }
        };
        results.push(result);
    }
    Ok(result_file(
        &a.distro, &a.commit, a.dirty, &arms, tools, results,
    ))
}

fn write(out: &Path, r: &ResultFile) -> Result<()> {
    if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut text = serde_json::to_string_pretty(r).context("serialising the result")?;
    text.push('\n');
    fs::write(out, text).with_context(|| format!("writing {}", out.display()))
}

pub fn cli(args: &[String]) -> ExitCode {
    let a = match parse(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("trueroot-vmtest: {e:#}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let r = match run(&a).and_then(|r| write(Path::new(&a.out), &r).map(|()| r)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("trueroot-vmtest: {e:#}");
            return ExitCode::from(2);
        }
    };
    print!("{}", summary::render(&r, false));
    if failed(&r) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
