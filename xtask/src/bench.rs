//! `cargo xtask bench`: run benchmark workloads inside Lima VMs.
//!
//! Each leg runs on its own instance `trueroot-bench-<distro>-<tag>`, never
//! on a `cargo xtask vmtest` instance, and legs run one at a time: two
//! guests timing workloads at once would measure each other. The guest
//! writes a result file; it is copied to `target/bench/` and summarised on
//! the host by the dist `trueroot-vmtest` binary.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};

use crate::vmtest::{self, Leg, Sink, capture, check, guest, guest_ok, limactl, run_logged, stage};
use crate::{dist, workspace_root};

/// Where the guest writes its result file.
const GUEST_RESULT: &str = "/var/tmp/trueroot-bench/result.json";

/// `trueroot-bench-<distro>-<tag>`; `tag` must pass `vmtest::validate_tag`.
pub fn instance(leg: &Leg, tag: &str) -> String {
    format!("trueroot-bench-{}-{tag}", leg.distro)
}

/// What `run` will do.
#[derive(Debug, PartialEq, Eq)]
pub struct BenchPlan {
    pub legs: Vec<Leg>,
    pub workload: String,
    pub arms: Option<String>,
    pub reps: Option<usize>,
    pub label: Option<String>,
    pub tag: String,
}

fn lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// Pure front half of `run`. `distro` is one leg, a comma-separated list or
/// `all`. `workload` and `arms` are interpolated into a guest command, so
/// `workload` must pass `vmtest::validate_scenario` and `arms` must match
/// `[a-z0-9+-]+(,[a-z0-9+-]+)*`; `reps` is 1..=100; `label` matches
/// `[a-z0-9-]{1,16}`.
pub fn plan(
    distro: &str,
    workload: &str,
    arms: Option<&str>,
    reps: Option<usize>,
    label: Option<&str>,
    tag: &str,
) -> Result<BenchPlan> {
    // Validates the workload name and the tag, and resolves the legs.
    let legs = vmtest::plan(distro, workload, 1, 1, tag)?.legs;
    if let Some(arms) = arms {
        let ok = arms
            .split(',')
            .all(|a| !a.is_empty() && a.bytes().all(|b| lower_alnum(b) || b == b'+' || b == b'-'));
        ensure!(
            ok,
            "invalid --arms {arms:?}: expected [a-z0-9+-]+(,[a-z0-9+-]+)*"
        );
    }
    if let Some(reps) = reps {
        ensure!(
            (1..=100).contains(&reps),
            "invalid --reps {reps}: expected 1..=100"
        );
    }
    if let Some(label) = label {
        let ok =
            (1..=16).contains(&label.len()) && label.bytes().all(|b| lower_alnum(b) || b == b'-');
        ensure!(ok, "invalid --label {label:?}: expected [a-z0-9-]{{1,16}}");
    }
    Ok(BenchPlan {
        legs,
        workload: workload.to_owned(),
        arms: arms.map(str::to_owned),
        reps,
        label: label.map(str::to_owned),
        tag: tag.to_owned(),
    })
}

/// `target/bench/<distro>[-<label>].json`, relative to the workspace root.
pub fn out_path(distro: &str, label: Option<&str>) -> PathBuf {
    let name = match label {
        Some(label) => format!("{distro}-{label}.json"),
        None => format!("{distro}.json"),
    };
    Path::new("target/bench").join(name)
}

/// `git <args>` in the workspace, trimmed.
fn git(args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(workspace_root())
        .output()
        .with_context(|| format!("running git {args:?}"))?;
    ensure!(out.status.success(), "git {args:?} failed: {}", out.status);
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Runs the planned workloads, one leg at a time. Returns true when any leg
/// failed; the remaining legs still run so the report is complete.
pub fn run(
    distro: &str,
    workload: &str,
    arms: Option<&str>,
    reps: Option<usize>,
    label: Option<&str>,
    keep: bool,
) -> Result<bool> {
    let root = fs::canonicalize(workspace_root()).context("canonicalizing the repo root")?;
    let tag = vmtest::resolve_tag(vmtest::env_tag()?.as_deref(), &root)?;
    let plan = plan(distro, workload, arms, reps, label, &tag)?;
    let target = dist::host_target()?;
    if target != "x86_64-unknown-linux-musl" {
        bail!("vm/lima/*.yaml pin x86_64 images only; this host builds {target}");
    }
    // Built as vmtest builds it, with the `vm-tests` feature. The
    // workloads pass no `--test-*` switch.
    dist::build(target, true)?;
    let bin_dir = workspace_root().join("target").join(target).join("release");
    let commit = git(&["rev-parse", "HEAD"])?;
    let dirty = !git(&["status", "--porcelain"])?.is_empty();

    let mut failed = Vec::new();
    for leg in &plan.legs {
        let inst = instance(leg, &plan.tag);
        let sink = Sink::new(true);
        sink.line(&format!("=== bench leg {} ({inst})", leg.distro));
        let ran = run_leg(&sink, &plan, leg, &inst, &bin_dir, &commit, dirty);
        let ok = match ran {
            Ok(ok) => ok,
            Err(e) => {
                sink.line(&format!("=== leg {}: harness error: {e:#}", leg.distro));
                false
            }
        };
        let stopped = keep
            || check(&sink, limactl().args(["stop", &inst]), "limactl stop")
                .map_err(|e| sink.line(&format!("=== leg {}: {e:#}", leg.distro)))
                .is_ok();
        if !(ok && stopped) {
            failed.push(leg.distro);
        }
    }
    if failed.is_empty() {
        println!("=== bench: all {} leg(s) passed", plan.legs.len());
    } else {
        println!("=== bench: failed legs: {}", failed.join(", "));
    }
    Ok(!failed.is_empty())
}

/// One leg: stage, run in the guest, fetch the result file, summarise it on
/// the host. `Ok(false)` when the guest exited non-zero or the summary says
/// a workload was skipped or is invalid.
fn run_leg(
    sink: &Sink,
    plan: &BenchPlan,
    leg: &Leg,
    inst: &str,
    bin_dir: &Path,
    commit: &str,
    dirty: bool,
) -> Result<bool> {
    stage(sink, leg, inst, bin_dir)?;
    // A result left by an earlier run must never be read as this one's.
    guest_ok(sink, inst, &["sudo", "rm", "-f", GUEST_RESULT])?;

    // Full path: sudo's secure_path omits /usr/local/bin on Fedora and Alma.
    let mut argv = vec![
        "sudo".to_owned(),
        "/usr/local/bin/trueroot-vmtest".to_owned(),
        "bench".to_owned(),
        plan.workload.clone(),
        "--distro".to_owned(),
        leg.distro.to_owned(),
        "--out".to_owned(),
        GUEST_RESULT.to_owned(),
        "--commit".to_owned(),
        commit.to_owned(),
    ];
    if dirty {
        argv.push("--dirty".to_owned());
    }
    if let Some(arms) = &plan.arms {
        argv.extend(["--arms".to_owned(), arms.clone()]);
    }
    if let Some(reps) = plan.reps {
        argv.extend(["--reps".to_owned(), reps.to_string()]);
    }
    let guest_status = run_logged(sink, guest(inst).args(&argv))
        .context("running trueroot-vmtest bench in the guest")?;

    // The file is root-owned in the guest.
    let fetched = capture(guest(inst).args(["sudo", "cat", GUEST_RESULT]))?;
    ensure!(
        fetched.status.success() && !fetched.stdout.is_empty(),
        "no result file {GUEST_RESULT} in {inst} (guest exited {guest_status})"
    );
    let out = workspace_root().join(out_path(leg.distro, plan.label.as_deref()));
    if let Some(dir) = out.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    fs::write(&out, &fetched.stdout).with_context(|| format!("writing {}", out.display()))?;
    sink.line(&format!("=== result file: {}", out.display()));

    // Exit 0: ok. 1: a workload was skipped or is invalid. 2: not a result file.
    let vmtest_bin = bin_dir.join("trueroot-vmtest");
    let summary = |markdown: bool| -> Result<std::process::Output> {
        let mut cmd = Command::new(&vmtest_bin);
        cmd.args(["bench", "summary"]).arg(&out);
        if markdown {
            cmd.arg("--markdown");
        }
        cmd.output()
            .with_context(|| format!("running {} bench summary", vmtest_bin.display()))
    };
    let text = summary(false)?;
    sink.line(String::from_utf8_lossy(&text.stdout).trim_end());
    match text.status.code() {
        Some(0 | 1) => {}
        _ => bail!(
            "{} is not a result file: {}",
            out.display(),
            String::from_utf8_lossy(&text.stderr).trim()
        ),
    }
    if let Some(step_summary) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        let md = summary(true)?;
        fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&step_summary)
            .and_then(|mut f| f.write_all(&md.stdout))
            .context("appending to GITHUB_STEP_SUMMARY")?;
    }
    Ok(guest_status.success() && text.status.success())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::vmtest::{LEGS, leg};

    #[test]
    fn bench_instances_never_share_a_name_with_vmtest() {
        for tag in ["a", "abc123", "bench", "w7t10a", "000000000000"] {
            for a in LEGS {
                for b in LEGS {
                    let (a, b) = (leg(a).unwrap(), leg(b).unwrap());
                    assert_ne!(instance(&a, tag), b.instance(tag));
                }
            }
        }
        assert_eq!(
            instance(&leg("fedora").unwrap(), "x1"),
            "trueroot-bench-fedora-x1"
        );
    }

    #[test]
    fn plan_validates_workload_arms_reps_and_label() {
        let ok = |w, arms, reps, label| plan("fedora", w, arms, reps, label, "t1");
        assert!(ok("x;id", None, None, None).is_err());
        assert!(ok("-x", None, None, None).is_err());
        assert!(ok("exec_storm", Some("off,AUDIT"), None, None).is_err());
        assert!(ok("exec_storm", Some("off,,audit"), None, None).is_err());
        assert!(ok("exec_storm", None, Some(0), None).is_err());
        assert!(ok("exec_storm", None, Some(101), None).is_err());
        assert!(ok("exec_storm", None, None, Some("A b")).is_err());
        assert!(plan("fedora", "exec_storm", None, None, None, "BAD TAG").is_err());

        let p = ok("exec_storm", Some("off,off"), Some(3), Some("aa")).unwrap();
        assert_eq!(p.workload, "exec_storm");
        assert_eq!(p.arms.as_deref(), Some("off,off"));
        assert_eq!(p.reps, Some(3));
        assert_eq!(p.label.as_deref(), Some("aa"));
        assert_eq!(p.tag, "t1");
        assert!(ok("all", None, Some(100), None).is_ok());
    }

    #[test]
    fn plan_resolves_all_and_lists() {
        let legs = |d| plan(d, "all", None, None, None, "t1").map(|p| p.legs.len());
        assert_eq!(legs("all").unwrap(), LEGS.len());
        assert_eq!(legs("fedora,alma9").unwrap(), 2);
        assert!(legs("fedora,fedora").is_err());
        assert!(legs("nixos").is_err());
    }

    #[test]
    fn out_path_carries_the_label() {
        assert_eq!(
            out_path("fedora", None),
            Path::new("target/bench/fedora.json")
        );
        assert_eq!(
            out_path("fedora", Some("aa")),
            Path::new("target/bench/fedora-aa.json")
        );
    }
}
