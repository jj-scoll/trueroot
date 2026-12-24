//! A wall clock that jumps ahead and comes back must not age out what the
//! store and the ECS feed hold.
//!
//! The scenario steps the guest's clock and stops its time synchronisation
//! meanwhile; both are put back when it ends, also when it fails.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use trueroot::ecs_chunks::list_chunks;

use super::Scenario;
use super::failure::exec_true;
use super::policy::{agent_opens_canary, begin, end, remove_dir};
use crate::ctx::{CONFIG_PATH, Ctx, ECS_DIR};

pub const SCENARIOS: &[Scenario] = &[Scenario {
    name: "clock_step_keeps_alerts",
    // Nothing here depends on the kernel or the distribution.
    distros: &["fedora"],
    run: clock_step_keeps_alerts,
}];

const DAY_S: i64 = 86_400;
/// Two more than the default `retention_days` (30): the step can cross
/// midnight.
const FAR: i64 = 32;
/// `Config::store_dir` with the default `state_dir`.
const STORE_DIR: &str = "/var/lib/trueroot/store";
/// Lima's guest agent sets the clock from the RTC every few seconds. It
/// belongs to the VM, not to the system under test.
const LIMA_AGENT: &str = "lima-guestagent.service";

/// Runs `cmd args`; its trimmed stdout, or an error when it fails.
fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {cmd} {args:?}"))?;
    ensure!(out.status.success(), "{cmd} {args:?} exited {}", out.status);
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn clock_s(id: libc::clockid_t) -> Result<i64> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is a valid out pointer.
    let r = unsafe { libc::clock_gettime(id, &raw mut t) };
    ensure!(r == 0, "clock_gettime: {}", std::io::Error::last_os_error());
    Ok(t.tv_sec)
}

/// Steps the wall clock relative to the boot clock; puts it back on drop.
struct WallClock {
    /// Wall minus boot time in seconds, before the first step.
    base: i64,
    ntp_was_on: bool,
    agent_was_on: bool,
}

impl WallClock {
    fn take() -> Result<Self> {
        let w = Self {
            base: clock_s(libc::CLOCK_REALTIME)? - clock_s(libc::CLOCK_BOOTTIME)?,
            ntp_was_on: run("timedatectl", &["show", "-p", "NTP", "--value"])
                .is_ok_and(|v| v == "yes"),
            agent_was_on: run("systemctl", &["is-active", LIMA_AGENT]).is_ok(),
        };
        if w.ntp_was_on {
            run("timedatectl", &["set-ntp", "false"])?;
        }
        if w.agent_was_on {
            run("systemctl", &["stop", LIMA_AGENT])?;
        }
        Ok(w)
    }

    /// Sets the wall clock `days` ahead of where it was.
    fn ahead(&self, days: i64) -> Result<()> {
        let t = libc::timespec {
            tv_sec: clock_s(libc::CLOCK_BOOTTIME)? + self.base + days * DAY_S,
            tv_nsec: 0,
        };
        // SAFETY: `t` is a valid timespec.
        let r = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const t) };
        ensure!(r == 0, "clock_settime: {}", std::io::Error::last_os_error());
        Ok(())
    }

    /// Days the wall clock is ahead of where it was, rounded.
    fn now_ahead(&self) -> Result<i64> {
        let wall = clock_s(libc::CLOCK_REALTIME)? - clock_s(libc::CLOCK_BOOTTIME)?;
        Ok((wall - self.base + DAY_S / 2).div_euclid(DAY_S))
    }
}

impl Drop for WallClock {
    fn drop(&mut self) {
        if let Err(e) = self.ahead(0) {
            eprintln!("the wall clock was not put back: {e:#}");
        }
        if self.agent_was_on {
            let _ = run("systemctl", &["start", LIMA_AGENT]);
        }
        if self.ntp_was_on {
            let _ = run("timedatectl", &["set-ntp", "true"]);
        }
    }
}

fn store_days() -> Result<Vec<String>> {
    let mut v = Vec::new();
    for e in fs::read_dir(STORE_DIR).with_context(|| format!("listing {STORE_DIR}"))? {
        let name = e?.file_name().to_string_lossy().into_owned();
        if name.ends_with(".db") {
            v.push(name);
        }
    }
    v.sort();
    Ok(v)
}

fn stored(ctx: &Ctx, id: &str) -> bool {
    ctx.trueroot_cli(&["explain", id, "--config", CONFIG_PATH])
        .status
        .success()
}

/// Raises an alert and waits until the store has it; its id.
fn stored_alert(ctx: &Ctx) -> Result<String> {
    let id = agent_opens_canary(ctx)?.event.id.to_string();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !stored(ctx, &id) {
        ensure!(Instant::now() < deadline, "alert {id} was never stored");
        sleep(Duration::from_millis(200));
    }
    Ok(id)
}

/// Prints what a failure is judged by. Never fails, so as not to hide one.
fn print_state(ctx: &Ctx, when: &str, w: &WallClock) {
    let status = ctx.status_json().unwrap_or_default();
    println!(
        "{when} the step: {:?} days ahead, day files {:?}, store {}, chunks_deleted {}",
        w.now_ahead().ok(),
        store_days().unwrap_or_default(),
        status["store"],
        status["pipeline"]["ecs"]["chunks_deleted"]
    );
}

fn clock_step_keeps_alerts(ctx: &Ctx) -> Result<()> {
    // A VM's disk outlives a run, and a run that failed leaves the file of the
    // day it stepped to. The step must make that file itself.
    remove_dir(STORE_DIR)?;
    let d = begin(ctx, "", None)?;
    let id = stored_alert(ctx)?;
    let days = store_days()?;
    let chunks = list_chunks(Path::new(ECS_DIR))?;

    let w = WallClock::take()?;
    print_state(ctx, "before", &w);
    w.ahead(FAR)?;
    // The first event stored under the new date also sweeps.
    let during = stored_alert(ctx);
    sleep(Duration::from_secs(2));
    print_state(ctx, "during", &w);
    let during = during.context("an alert raised during the step")?;
    ensure!(
        store_days()?.iter().any(|x| !days.contains(x)),
        "nothing was stored under the stepped date"
    );
    ensure!(
        w.now_ahead()? == FAR,
        "something else set the clock during the step"
    );
    w.ahead(0)?;
    exec_true(3)?;
    // The status file is rewritten once a second.
    sleep(Duration::from_secs(2));
    print_state(ctx, "after", &w);

    let status = ctx.status_json()?;
    let ecs = &status["pipeline"]["ecs"];
    ensure!(stored(ctx, &id), "alert {id} is gone after the step");
    ensure!(
        stored(ctx, &during),
        "alert {during}, raised during the step, is gone after it"
    );
    ensure!(
        status["store"]["days_deleted"] == 0 && ecs["chunks_deleted"] == 0,
        "deleted for a clock step: store {} ecs {ecs}",
        status["store"]
    );
    for c in &chunks {
        ensure!(c.path.exists(), "{} is gone", c.path.display());
    }
    drop(w);
    end(d)?;
    remove_dir(STORE_DIR)
}
