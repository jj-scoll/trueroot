//! A main loop that hangs: enforcement ends after the heartbeat's limit, and
//! `status` and the watchdog say so.

use std::process::Output;
use std::sync::mpsc;
use std::time::Duration;

use trueroot::clock::{Clock, SystemClock};

use super::super::loader::pinned_u64_array;
use super::*;
use crate::ctx::wait_until;

const ENFORCE: &str = "enforce_enabled = true\n";
/// Longer than any command here takes.
const ANSWER: Duration = Duration::from_secs(10);

/// Whether a tagged process is refused the protected file. `None`: no answer
/// in time.
fn key_refused() -> Result<Option<bool>> {
    let file = w("cred/key");
    let read = format!("{VMTEST} helper fsop read {file}; exit $?");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(sh_in(AGENT, &read)));
    match rx.recv_timeout(ANSWER) {
        Err(_) => Ok(None),
        Ok(ran) => match ran?.1 {
            EACCES => Ok(Some(true)),
            0 => Ok(Some(false)),
            code => anyhow::bail!("INVALID: reading the protected file: errno {code}"),
        },
    }
}

fn show_run(what: &str, out: Option<&Output>) {
    let Some(out) = out else {
        println!("{what}: did not end within {ANSWER:?}");
        return;
    };
    println!("{what}: {}", out.status);
    for (name, text) in [("out", &out.stdout), ("err", &out.stderr)] {
        for line in String::from_utf8_lossy(text).lines().take(12) {
            println!("  {name}: {line}");
        }
    }
}

/// The beat is the main loop's own: when that hangs and all else runs, the
/// kernel stops denying after `heartbeat_timeout_s`, and status and watchdog
/// say so.
pub(super) fn hung_main_loop_ends_enforcement(ctx: &Ctx) -> Result<()> {
    let policy = W1_POLICY.replace("MODE", "enforce");
    let args = ["--test-hang-main-loop-after-s", "20"];
    let mut d = w1_begin_with(ctx, ENFORCE, &policy, &args)?;
    let map = pinned_u64_array("HEARTBEAT")?;
    let age = || -> Result<Duration> {
        let now = SystemClock.boot_ns().context("the boot clock")?;
        Ok(Duration::from_nanos(now.saturating_sub(map.get(&0, 0)?)))
    };
    // Before and after the default `heartbeat_timeout_s` of 30.
    for (since_s, want) in [(5, true), (32, false)] {
        let since = Duration::from_secs(since_s);
        wait_until("the beat to end", Duration::from_secs(40), || {
            age().is_ok_and(|a| a > since)
        })?;
        let (age, refused) = (age()?, key_refused()?);
        println!("last beat {age:.1?} ago: protected file refused: {refused:?}");
        ensure!(refused == Some(want), "{age:?} after the beat: {refused:?}");
    }
    let status = ctx.trueroot_cli_within(&["status"], ANSWER);
    show_run("trueroot status", status.as_ref());
    ensure!(
        status.is_some_and(|s| !s.status.success() && s.stdout.starts_with(b"NOT CURRENT: ")),
        "`trueroot status` shows the old state as the present one"
    );
    let pass = ctx.trueroot_cli_within(&["watchdog", "--once"], ANSWER);
    show_run("watchdog", pass.as_ref());
    ensure!(
        pass.is_some_and(|p| String::from_utf8_lossy(&p.stderr).contains("ERROR")),
        "the watchdog does not report the daemon"
    );
    d.sigkill();
    fresh()?;
    remove_dir(W)
}
