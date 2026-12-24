//! `helper fork-chain <dir> <stay|leave> <step_us> <max>`: a chain of
//! processes in which each forks the next, for the seeding scenarios.
//!
//! It starts when `<dir>/start` exists and grows by one process every
//! `step_us`, until there are `max` or `<dir>/stop` exists. Each process
//! appends its pid to `<dir>/pids`. With `stay` all of them live; with
//! `leave` each one exits once it has forked, so only the tip does. What is
//! left waits for `<dir>/go` and then execs `/bin/true` in place: the only
//! exec in the chain, whose event has the tags the process holds.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::thread::sleep;
use std::time::Duration;

pub fn cli(dir: &str, mode: &str, step_us: &str, max: &str) -> ExitCode {
    let (Ok(step), Ok(max)) = (step_us.parse(), max.parse()) else {
        return ExitCode::from(2);
    };
    match chain(Path::new(dir), mode == "leave", step, max) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trueroot-vmtest: fork-chain: {e}");
            ExitCode::FAILURE
        }
    }
}

fn chain(dir: &Path, leave: bool, step_us: u64, max: u32) -> io::Result<()> {
    let wait = |name: &str, poll_ms| {
        while !dir.join(name).exists() {
            sleep(Duration::from_millis(poll_ms));
        }
    };
    wait("start", 1);
    for n in 1..=max {
        // One short write to a file in append mode: lines stay whole.
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("pids"))?
            .write_all(format!("{}\n", std::process::id()).as_bytes())?;
        if n == max || dir.join("stop").exists() {
            break;
        }
        sleep(Duration::from_micros(step_us));
        // SAFETY: this process has one thread.
        match unsafe { libc::fork() } {
            -1 => return Err(io::Error::last_os_error()),
            0 => {}
            _ if leave => return Ok(()),
            _ => break,
        }
    }
    // Thousands may wait here.
    wait("go", 200);
    Err(Command::new("/bin/true").exec())
}
