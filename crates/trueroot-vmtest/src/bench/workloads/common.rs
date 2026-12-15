//! What the P7 workloads share: the unprivileged user, package installs,
//! and the timed command.
//!
//! Timed commands run as `trbench` under `unshare -n`: a timed region that
//! needs the network fails instead of quietly using it. Only `prepare` may
//! use the network.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use anyhow::{Context, Result, bail};

use super::WORK_ROOT;

/// The user every timed command runs as.
pub const USER: &str = "trbench";
const HOME: &str = "/home/trbench";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// How much of a failed command's output an error carries.
const LOG_TAIL: usize = 2000;

/// `WORK_ROOT/<workload>`.
pub fn work_dir(workload: &str) -> PathBuf {
    Path::new(WORK_ROOT).join(workload)
}

fn tail(text: &str) -> &str {
    let mut from = text.len().saturating_sub(LOG_TAIL);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    text[from..].trim()
}

/// Runs `cmd` to completion; `Err` carries the end of its output.
fn checked(cmd: &mut Command, what: &str) -> Result<String, String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{what}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "{what}: {}: {} {}",
            out.status,
            tail(&stdout),
            tail(&stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `trbench`'s environment on a command that will run as that user.
fn user_env(cmd: &mut Command) -> &mut Command {
    cmd.env("HOME", HOME)
        .env("USER", USER)
        .env("LOGNAME", USER)
        .env("PATH", PATH)
}

/// Creates the `trbench` user if it does not exist.
pub fn ensure_user() -> Result<(), String> {
    if Command::new("id")
        .arg(USER)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Ok(());
    }
    checked(
        Command::new("useradd").args(["--create-home", USER]),
        "useradd",
    )
    .map(drop)
}

/// `dnf -y install <packages>` (the P7 workloads run on fedora only).
pub fn install(packages: &[&str]) -> Result<(), String> {
    checked(
        Command::new("dnf").args(["-y", "install"]).args(packages),
        &format!("dnf -y install {}", packages.join(" ")),
    )
    .map(drop)
}

/// Creates `dir` (emptying it first when `clean`) and gives it to `trbench`.
pub fn user_dir(dir: &Path, clean: bool) -> Result<(), String> {
    ensure_user()?;
    if clean && dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| format!("removing {}: {e}", dir.display()))?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    checked(
        Command::new("chown")
            .arg("-R")
            .arg(format!("{USER}:{USER}"))
            .arg(dir),
        "chown",
    )
    .map(drop)
}

/// Runs `argv` as `trbench` in `cwd`, with the network: for `prepare` only.
/// Returns its stdout.
pub fn as_user(argv: &[&str], cwd: &Path) -> Result<String, String> {
    let mut cmd = Command::new("runuser");
    cmd.args(["-u", USER, "--"]).args(argv).current_dir(cwd);
    checked(user_env(&mut cmd), &argv.join(" "))
}

/// The timed command: `unshare -n runuser -u trbench -- <argv>` in `cwd`.
/// Returns wall seconds; a non-zero exit is an error carrying the end of the
/// command's output, which goes to `log`.
pub fn timed(argv: &[&str], cwd: &Path, log: &Path) -> Result<f64> {
    let out = File::create(log).with_context(|| format!("creating {}", log.display()))?;
    let err = out.try_clone().context("duplicating the log handle")?;
    let mut cmd = Command::new("unshare");
    cmd.args(["-n", "runuser", "-u", USER, "--"])
        .args(argv)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err);
    let started = Instant::now();
    let status = user_env(&mut cmd)
        .status()
        .with_context(|| format!("running {}", argv.join(" ")))?;
    let wall = started.elapsed().as_secs_f64();
    if !status.success() {
        let text = fs::read_to_string(log).unwrap_or_default();
        bail!("{} exited {status}: {}", argv.join(" "), tail(&text));
    }
    Ok(wall)
}

/// The first line `argv` prints, for the result file's tool versions.
pub fn tool_version(argv: &[&str]) -> String {
    let Some((program, args)) = argv.split_first() else {
        return "unknown".to_owned();
    };
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("unknown")
            .trim()
            .to_owned(),
        _ => "unknown".to_owned(),
    }
}

/// The number of CPUs, as `make -j` wants it.
pub fn nproc() -> String {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .to_string()
}
