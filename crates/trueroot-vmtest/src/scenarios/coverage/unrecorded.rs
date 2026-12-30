//! What is no exec is not recorded as one, and what a daemon without the
//! program that tags an exec early says of it.

use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use trueroot_common::{SessionRef, TaskLineage};
use trueroot_events::{CoverageStatus, Tamper};

use super::super::lineage::{AGENT, CATALOGUE, command, exec_by_pid, install_fixtures, run};
use super::super::loader::{fresh, start_ready};
use super::super::response::stored_lineage;
use super::{Ctx, Execs, IN_VAIN, VMTEST, coverage, is_coverage, same_in_every_run, xc_armed};

const NO_SESSION: SessionRef = SessionRef {
    root_tgid: 0,
    _pad: 0,
    root_start_ns: 0,
};
const NONE: TaskLineage = TaskLineage {
    tags: 0,
    orphan_of: 0,
    child_tags: 0,
    parent_tgid_at_fork: 0,
    agent_session: NO_SESSION,
    pkg_session: NO_SESSION,
    web_session: NO_SESSION,
};

/// The kernel can be asked whether it would run a file, and answers as if it
/// had (`exec_check.rs`). That is no exec: nothing is recorded, the process
/// keeps its lineage, and no exec is missed. Only for the legs whose kernel
/// can be asked (Linux 6.14). The same without the field that tells the two
/// apart: execs are counted elsewhere then, and the status says what is off.
pub(super) fn exec_check_is_no_exec(ctx: &Ctx) -> Result<()> {
    asks(ctx, &[], "bprm_execve")?;
    let withheld = &["--test-unresolve-offset", "OFF_BPRM_MM"];
    asks(ctx, withheld, "begin_new_exec")
}

fn asks(ctx: &Ctx, args: &[&str], counted_on: &str) -> Result<()> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, status) = start_ready(ctx, "coverage_interval_s = 3600\n", args)?;
    println!("{args:?}: reasons {}", status["reasons"]);
    let reasons = status["reasons"].to_string();
    ensure!(
        xc_armed(ctx)?["variant"] == counted_on
            && reasons.contains("not recovered") == (counted_on != "bprm_execve"),
        "execs are not counted on {counted_on}, or it is not said"
    );
    let reported = |ctx: &Ctx| -> Vec<(CoverageStatus, Vec<Tamper>)> {
        let all = ctx.events_matching(is_coverage);
        let all = all.iter().filter_map(coverage);
        all.map(|c| (c.status, c.tamper.clone())).collect()
    };
    let before = reported(ctx);
    // The file is in the catalogue, and the exec of it fails.
    let mut child = command(&[VMTEST, "helper", "exec-check", IN_VAIN, "50"])
        .uid(65534)
        .gid(65534)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut answer = String::new();
    BufReader::new(child.stdout.take().context("stdout")?).read_line(&mut answer)?;
    let lineage = stored_lineage(child.id())?.unwrap_or(NONE);
    drop(child.stdin.take());
    child.wait()?;
    ensure!(answer == "0\n", "the kernel answered {answer:?}");

    // One sample a second, and the verdict is over a window of them.
    std::thread::sleep(Duration::from_secs(trueroot::xcheck::WINDOW as u64 + 5));
    let status = ctx.status_json()?;
    let (count, tamper) = (&status["cross_hook"], &status["last_tamper"]);
    // Events are written in order, so with this one the others are there.
    exec_by_pid(ctx, run(&[AGENT, "-c", "true"])?, "lt-agent")
        .context("the exec after the checks")?;
    let execs = Execs::read(ctx);
    let files: Vec<&str> = execs.by_pid.get(&child.id()).map_or(vec![], |own| {
        let own = own.iter().filter_map(|e| e.process.as_ref());
        own.map(|p| p.executable.as_str()).collect()
    });
    let after = reported(ctx);
    println!("execs {files:?}, {lineage:?}");
    println!("cross_hook {count}; last_tamper {tamper}; coverage {before:?}, then {after:?}");
    let mut faults = Vec::new();
    if files.len() != 1 {
        faults.push("an exec is recorded that never happened");
    }
    if lineage != NONE {
        faults.push("the process has the tags of a file it does not run");
    }
    if count["lost_execs"] != 0 || !tamper.is_null() {
        faults.push("the checks read as execs that were missed");
    }
    if after != before {
        faults.push("the coverage changed");
    }
    ensure!(faults.is_empty(), "{}", faults.join("; "));
    drop(d);
    fresh()
}

/// Without the program that tags an exec early the daemon runs as before, at
/// the same tier, and its status says what is missing.
pub(super) fn exec_tags_program_rejected_is_reported(ctx: &Ctx) -> Result<()> {
    const HOOK: &str = "bprm_committed_creds";
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, status) = start_ready(ctx, "", &["--test-reject-program", HOOK])?;
    let has = |field: &str| {
        let hooks = status[field].as_array();
        hooks.is_some_and(|h| h.iter().any(|h| h == HOOK))
    };
    ensure!(
        status["tier"] == "T2" && has("hooks_failed") && !has("hooks_attached"),
        "{status}"
    );
    let reasons = status["reasons"].to_string();
    ensure!(
        reasons.contains("optional exec_tags hook") && reasons.contains(HOOK),
        "{reasons}"
    );
    let pid = run(&[AGENT, "-c", "true"])?;
    let e = exec_by_pid(ctx, pid, "lt-agent")?;
    println!(
        "agent under a rejected program: {}",
        same_in_every_run(&e, &[&e])?
    );
    drop(d);
    fresh()
}
