//! `packaging/install.sh` and `uninstall.sh` on a real host: systemd runs
//! the shipped units, the kernel holds the pins. The scripts' other paths
//! are covered without a VM by `packaging/test-install.sh`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context, Result, ensure};

use super::loader::{fresh, settle};
use super::{LEGS, Scenario};
use crate::ctx::{CONFIG_PATH, Ctx, PIN_ROOT, TRUEROOT_BIN, write_file};

pub const SCENARIOS: &[Scenario] = &[Scenario {
    name: "install_bad_upgrade_uninstall",
    distros: LEGS,
    run: install_bad_upgrade_uninstall,
}];

/// What `pack.sh` packs, laid out as in the repository. The licence texts
/// do not matter here.
const TREE: &[(&str, &str)] = &[
    (
        "packaging/pack.sh",
        include_str!("../../../../packaging/pack.sh"),
    ),
    (
        "packaging/install.sh",
        include_str!("../../../../packaging/install.sh"),
    ),
    (
        "packaging/uninstall.sh",
        include_str!("../../../../packaging/uninstall.sh"),
    ),
    (
        "packaging/systemd/trueroot.service",
        include_str!("../../../../packaging/systemd/trueroot.service"),
    ),
    (
        "packaging/systemd/trueroot-watchdog.service",
        include_str!("../../../../packaging/systemd/trueroot-watchdog.service"),
    ),
    (
        "packaging/systemd/trueroot-watchdog.timer",
        include_str!("../../../../packaging/systemd/trueroot-watchdog.timer"),
    ),
    ("LICENSE-MIT", "MIT\n"),
    ("NOTICE", "notice\n"),
    ("crates/trueroot-ebpf/LICENSE-GPL-2.0", "GPL-2.0\n"),
];

const UNITS: &[&str] = &[
    "/etc/systemd/system/trueroot.service",
    "/etc/systemd/system/trueroot-watchdog.service",
    "/etc/systemd/system/trueroot-watchdog.timer",
];

const WORK: &str = "/var/tmp/trueroot-install-test";

/// A binary that runs but never becomes a healthy daemon.
const BAD: &str = "#!/bin/sh\n[ \"$1\" = --version ] && echo 'trueroot bad' && exit 0\nexit 1\n";

/// Keeps the harness's `trueroot` aside while the scripts own its path, and
/// puts it back however the scenario ends.
struct Harness {
    kept: PathBuf,
}

impl Harness {
    fn set_aside() -> Result<Self> {
        let _ = fs::remove_dir_all(WORK);
        fs::create_dir_all(WORK)?;
        let kept = Path::new(WORK).join("harness-trueroot");
        fs::copy(TRUEROOT_BIN, &kept).context("copying the harness binary")?;
        fs::remove_file(TRUEROOT_BIN)?;
        Ok(Self { kept })
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = Command::new("sh")
            .arg(Path::new(WORK).join("packaging/uninstall.sh"))
            .output();
        if let Err(e) = fs::copy(&self.kept, TRUEROOT_BIN) {
            eprintln!("restoring {TRUEROOT_BIN}: {e}");
        }
        let _ = fs::remove_file(CONFIG_PATH);
        let _ = fresh();
        let _ = fs::remove_dir_all(WORK);
    }
}

fn sh(script: &Path, args: &[&str]) -> Result<Output> {
    let out = Command::new("sh")
        .arg(script)
        .args(args)
        .output()
        .with_context(|| format!("running {}", script.display()))?;
    print!("{}", String::from_utf8_lossy(&out.stderr));
    Ok(out)
}

/// Packs `bin` as release `name`, unpacks it and returns its directory.
fn release(name: &str, bin: &Path) -> Result<PathBuf> {
    let work = Path::new(WORK);
    let bin = bin.to_str().context("path is not UTF-8")?;
    let out = sh(&work.join("packaging/pack.sh"), &[bin, name, WORK])?;
    ensure!(out.status.success(), "pack.sh: {}", out.status);
    let tar = Command::new("tar")
        .args(["-C", WORK, "-xzf", &format!("{WORK}/{name}.tar.gz")])
        .status()?;
    ensure!(tar.success(), "tar: {tar}");
    Ok(work.join(name))
}

fn unit_is(state: &str, unit: &str) -> Result<bool> {
    Ok(Command::new("systemctl")
        .args([state, "--quiet", unit])
        .status()?
        .success())
}

/// The installed version runs under systemd, attached and pinned.
fn ensure_running(ctx: &Ctx, good: &[u8]) -> Result<()> {
    ensure!(
        fs::read(TRUEROOT_BIN)? == good,
        "another binary is installed"
    );
    for unit in ["trueroot.service", "trueroot-watchdog.timer"] {
        ensure!(unit_is("is-active", unit)?, "{unit} is not active");
        ensure!(unit_is("is-enabled", unit)?, "{unit} is not enabled");
    }
    let status = ctx.status_json()?;
    ensure!(status["tier"] != "Tx", "tier Tx: {status}");
    ensure!(
        Path::new(PIN_ROOT).join("links").is_dir(),
        "no pinned links"
    );
    ensure!(ctx.trueroot_prog_count() > 0, "no program is loaded");
    Ok(())
}

fn install_bad_upgrade_uninstall(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let harness = Harness::set_aside()?;
    for (path, text) in TREE {
        write_file(&Path::new(WORK).join(path), text)?;
    }
    let good_bytes = fs::read(&harness.kept)?;
    let good = release("good", &harness.kept)?;
    let bad_bin = Path::new(WORK).join("bad-trueroot");
    write_file(&bad_bin, BAD)?;
    let bad = release("bad", &bad_bin)?;

    // First install, with a config.
    let _ = fs::remove_file(CONFIG_PATH);
    let config = format!("{WORK}/config.toml");
    let config_text = "fim_enabled = false\n";
    fs::write(&config, config_text)?;
    let out = sh(&good.join("install.sh"), &["--config", &config])?;
    ensure!(out.status.success(), "install.sh: {}", out.status);
    ensure!(fs::read_to_string(CONFIG_PATH)? == config_text);
    ensure_running(ctx, &good_bytes)?;

    // An upgrade that never gets healthy goes back to it.
    let out = sh(&bad.join("install.sh"), &[])?;
    ensure!(out.status.code() == Some(1), "bad upgrade: {}", out.status);
    ensure_running(ctx, &good_bytes)?;

    let out = sh(&good.join("uninstall.sh"), &[])?;
    ensure!(out.status.success(), "uninstall.sh: {}", out.status);
    ensure!(!unit_is("is-active", "trueroot.service")?, "still running");
    for path in UNITS.iter().chain(&[TRUEROOT_BIN, PIN_ROOT]) {
        ensure!(!Path::new(path).exists(), "{path} is left");
    }
    ensure!(fs::read_to_string(CONFIG_PATH)? == config_text);
    let left = settle(ctx, |n| n == 0);
    ensure!(left == 0, "{left} programs still loaded after uninstall");
    Ok(())
}
