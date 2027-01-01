//! `packaging/install.sh` and `uninstall.sh` on a real host: systemd runs
//! the shipped units, the kernel holds the pins. The scripts' other paths
//! are covered without a VM by `packaging/test-install.sh`.

mod oom;
pub mod upgrade;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use trueroot::policy_maps::SHIPPED;

use super::loader::{fresh, settle};
use super::policy::POLICY_DIR;
use super::prevention::LSM_DROP_IN;
use super::{LEGS, Scenario};
use crate::ctx::{CONFIG_PATH, Ctx, PIN_ROOT, TRUEROOT_BIN, wait_until, write_file};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "install_bad_upgrade_uninstall",
        distros: LEGS,
        run: install_bad_upgrade_uninstall,
    },
    Scenario {
        name: "install_upgrade_keeps_policy",
        distros: LEGS,
        run: install_upgrade_keeps_policy,
    },
    Scenario {
        name: "install_upgrade_keeps_tier",
        // `T2_LEGS` without NixOS, where `install.sh` refuses.
        distros: &[
            "fedora",
            "debian12",
            "ubuntu2404",
            "alma9",
            "ubuntu2604",
            "al2023",
            "debian13",
        ],
        run: install_upgrade_keeps_tier,
    },
    Scenario {
        name: "host_oom_spares_the_daemon",
        distros: &["fedora", "ubuntu2604", "alma9", "debian12"],
        run: oom::host_oom_spares_the_daemon,
    },
    Scenario {
        name: "host_oom_restart_reported",
        distros: &["fedora", "ubuntu2604", "alma9", "debian12"],
        run: oom::host_oom_restart_reported,
    },
    Scenario {
        name: "host_oom_daemon_is_back_in_time",
        // Every Lima leg with BPF-LSM. Not `ubuntu2404-nolsm` (T1): the daemon
        // refuses an agent nothing there, so there is no enforcement to come
        // back.
        distros: &[
            "fedora",
            "debian12",
            "ubuntu2404",
            "alma9",
            "ubuntu2604",
            "al2023",
            "debian13",
        ],
        run: oom::host_oom_daemon_is_back_in_time,
    },
];

/// `packaging/` and the Sigma packs (`build.rs`): what `pack.sh` reads, laid
/// out as in the repository.
pub(super) const TREE: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/release_tree.rs"));
/// Read by `pack.sh` too. The licence texts do not matter here.
pub(super) const LICENCES: &[(&str, &str)] = &[
    ("LICENSE-MIT", "MIT\n"),
    ("NOTICE", "notice\n"),
    ("THIRD-PARTY-LICENSES", "texts\n"),
    ("crates/trueroot-ebpf/LICENSE-GPL-2.0", "GPL-2.0\n"),
];

const UNITS: &[&str] = &[
    "/etc/systemd/system/trueroot.service",
    "/etc/systemd/system/trueroot-watchdog.service",
    "/etc/systemd/system/trueroot-watchdog.timer",
    "/etc/systemd/system/trueroot.slice",
    PID_1,
];
/// Settings for PID 1's own unit.
const PID_1: &str = "/etc/systemd/system/init.scope.d/10-trueroot.conf";

const CGROUPS: &str = "/sys/fs/cgroup";

pub(super) const WORK: &str = "/var/tmp/trueroot-install-test";

/// `sigma_rules_dir` in the server profile.
const SIGMA_DIR: &str = "/etc/trueroot/sigma";
/// What a daemon with the server profile leaves behind and other scenarios
/// expect not to find.
pub(super) const LEFT_BY_PROFILE: &[&str] = &[
    SIGMA_DIR,
    "/var/log/trueroot/forward",
    "/var/lib/trueroot/fim",
    "/var/lib/trueroot/av",
];

/// A binary that runs but never becomes a healthy daemon.
pub(super) const BAD: &str =
    "#!/bin/sh\n[ \"$1\" = --version ] && echo 'trueroot bad' && exit 0\nexit 1\n";

const USER_RULE: &str = "\
title: A rule of the user's own
id: 5b0f6b57-0c0e-4b52-9b43-6f3a5d0f7c11
status: test
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|endswith: /trueroot-install-test-program
    condition: selection
level: low
";

/// Keeps the harness's `trueroot` aside while the scripts own its path, and
/// puts it back however the scenario ends. So it does with the file that the
/// VM got BPF-LSM from, which `uninstall.sh` removes: `enable_bpf_lsm_ubuntu`
/// may come later in the same VM.
pub(super) struct Harness {
    pub(super) kept: PathBuf,
    lsm_drop_in: Option<Vec<u8>>,
}

impl Harness {
    pub(super) fn set_aside() -> Result<Self> {
        let _ = fs::remove_dir_all(WORK);
        fs::create_dir_all(WORK)?;
        let kept = Path::new(WORK).join("harness-trueroot");
        fs::copy(TRUEROOT_BIN, &kept).context("copying the harness binary")?;
        fs::remove_file(TRUEROOT_BIN)?;
        let lsm_drop_in = fs::read(LSM_DROP_IN).ok();
        Ok(Self { kept, lsm_drop_in })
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
        if let Some(text) = &self.lsm_drop_in
            && let Err(e) = fs::write(LSM_DROP_IN, text)
        {
            eprintln!("restoring {LSM_DROP_IN}: {e}");
        }
        let _ = fs::remove_file(CONFIG_PATH);
        for dir in LEFT_BY_PROFILE.iter().chain(&[POLICY_DIR]) {
            let _ = fs::remove_dir_all(dir);
        }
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
pub(super) fn release(name: &str, bin: &Path) -> Result<PathBuf> {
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
pub(super) fn ensure_running(ctx: &Ctx, good: &[u8]) -> Result<()> {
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

/// The running service is in the slice that `unit`, its text, names, and the
/// kernel keeps as much memory for it as `unit` says. That holds only as far
/// as the slice is granted the same.
fn ensure_memory_kept(unit: &str) -> Result<()> {
    let setting = |key: &str| {
        unit.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
    };
    let slice = setting("Slice").unwrap_or("system.slice");
    let min: u64 = match setting("MemoryMin") {
        Some(m) => m.strip_suffix('M').context("not in M")?.parse::<u64>()? << 20,
        None => 0,
    };
    let service = format!("{slice}/trueroot.service");
    let group = upgrade::property("ControlGroup")?;
    ensure!(group == format!("/{service}"), "the service is in {group}");
    for dir in [slice, &service] {
        let kept = fs::read_to_string(Path::new(CGROUPS).join(dir).join("memory.min"))?;
        println!("{dir}: memory.min {}", kept.trim());
        ensure!(kept.trim() == min.to_string(), "{dir}: want {min}");
    }
    Ok(())
}

/// The kernel keeps as much memory for PID 1 as the installed file says, or
/// none without the file.
fn ensure_pid_1_kept() -> Result<()> {
    let min: u64 = match fs::read_to_string(PID_1) {
        Ok(text) => {
            let min = text.lines().find_map(|l| l.strip_prefix("MemoryMin="));
            let mb = min.and_then(|m| m.strip_suffix('M'));
            mb.with_context(|| format!("no MemoryMin= in M in {PID_1}"))?
                .parse::<u64>()?
                << 20
        }
        Err(_) => 0,
    };
    let kept = fs::read_to_string(Path::new(CGROUPS).join("init.scope/memory.min"))?;
    println!("init.scope: memory.min {}", kept.trim());
    ensure!(kept.trim() == min.to_string(), "init.scope: want {min}");
    Ok(())
}

/// Nothing of the installed version is left, nor its slice, which systemd
/// keeps when it is empty, nor what PID 1 was kept.
fn ensure_removed() -> Result<()> {
    ensure!(!Path::new(PID_1).exists(), "{PID_1} is left");
    ensure_pid_1_kept()?;
    for unit in ["trueroot.service", "trueroot.slice"] {
        ensure!(!unit_is("is-active", unit)?, "{unit} is still active");
    }
    let slice = format!("{CGROUPS}/trueroot.slice");
    for path in UNITS.iter().chain(&[TRUEROOT_BIN, PIN_ROOT, &slice]) {
        ensure!(!Path::new(path).exists(), "{path} is left");
    }
    Ok(())
}

/// Every packed rule is in place and loaded, and so is the user's.
fn ensure_rules(ctx: &Ctx) -> Result<()> {
    let mut rules = 0;
    for (path, text) in TREE {
        if let Some(rule) = path.strip_prefix("crates/trueroot/assets/sigma/") {
            let on_host = Path::new(SIGMA_DIR).join(rule);
            ensure!(
                fs::read_to_string(&on_host).is_ok_and(|t| t == *text),
                "{} is not the packed one",
                on_host.display()
            );
            rules += usize::from(rule.ends_with(".yml"));
        }
    }
    // The detection thread loads them after the daemon says it is healthy.
    let mut sigma = Default::default();
    let loaded = wait_until("the rules", Duration::from_secs(20), || {
        sigma = ctx
            .status_json()
            .map(|s| s["pipeline"]["sigma"].clone())
            .unwrap_or_default();
        sigma["rules_loaded"] == rules + 1 && sigma["rules_failed"] == 0
    });
    ensure!(
        loaded.is_ok(),
        "want {rules} packed rules and the user's: {sigma}"
    );
    Ok(())
}

fn install_bad_upgrade_uninstall(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let harness = Harness::set_aside()?;
    for (path, text) in TREE.iter().chain(LICENCES) {
        write_file(&Path::new(WORK).join(path), text)?;
    }
    let good_bytes = fs::read(&harness.kept)?;
    let good = release("good", &harness.kept)?;
    let bad_bin = Path::new(WORK).join("bad-trueroot");
    write_file(&bad_bin, BAD)?;
    // Its packs differ too, so the rollback has some to put back.
    let packs = Path::new(WORK).join("crates/trueroot/assets/sigma");
    write_file(&packs.join("linux/miner.yml"), "not a rule\n")?;
    fs::remove_dir_all(packs.join("web"))?;
    let bad = release("bad", &bad_bin)?;

    // First install with the server profile, which needs the packs, beside a
    // rule of the user's own.
    let _ = fs::remove_file(CONFIG_PATH);
    for dir in LEFT_BY_PROFILE {
        let _ = fs::remove_dir_all(dir);
    }
    let user_rule = Path::new(SIGMA_DIR).join("user.yml");
    write_file(&user_rule, USER_RULE)?;
    fs::set_permissions(SIGMA_DIR, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&user_rule, fs::Permissions::from_mode(0o644))?;
    let profile = good.join("profiles/server.toml");
    let config_text = fs::read_to_string(&profile)?;
    let profile = profile.to_str().context("path is not UTF-8")?;
    let out = sh(&good.join("install.sh"), &["--config", profile])?;
    ensure!(out.status.success(), "install.sh: {}", out.status);
    ensure!(fs::read_to_string(CONFIG_PATH)? == config_text);
    ensure_running(ctx, &good_bytes)?;
    ensure!(Path::new(PID_1).exists(), "no {PID_1}");
    ensure_pid_1_kept()?;
    ensure_rules(ctx)?;

    // An upgrade that never gets healthy goes back to it.
    let out = sh(&bad.join("install.sh"), &[])?;
    ensure!(out.status.code() == Some(1), "bad upgrade: {}", out.status);
    ensure_running(ctx, &good_bytes)?;
    ensure_pid_1_kept()?;
    ensure_rules(ctx)?;

    let out = sh(&good.join("uninstall.sh"), &[])?;
    ensure!(out.status.success(), "uninstall.sh: {}", out.status);
    ensure_removed()?;
    ensure!(fs::read_to_string(CONFIG_PATH)? == config_text);
    ensure!(fs::read_to_string(&user_rule)? == USER_RULE);
    let left = settle(ctx, |n| n == 0);
    ensure!(left == 0, "{left} programs still loaded after uninstall");
    Ok(())
}

/// Releases of the harness's binary that differ in their unit only, which
/// shows the daemon another policy file or hides a file of /sys from it. So the
/// upgrade scenarios do not prove that a real pair of versions disagrees about
/// a policy, only what `install.sh` does when the daemon in the new release
/// refuses the host's.
struct Upgrades {
    harness: Harness,
    active: PathBuf,
    unit: PathBuf,
    unit_text: String,
}

impl Upgrades {
    /// Lays out the tree, and the shipped policy as the host's.
    fn begin() -> Result<Self> {
        fresh()?;
        let harness = Harness::set_aside()?;
        for (path, text) in TREE.iter().chain(LICENCES) {
            write_file(&Path::new(WORK).join(path), text)?;
        }
        let active = Path::new(POLICY_DIR).join("active.toml");
        let unit = Path::new(WORK).join("packaging/systemd/trueroot.service");
        let unit_text = fs::read_to_string(&unit)?;
        let _ = fs::remove_file(CONFIG_PATH);
        let _ = fs::remove_dir_all(POLICY_DIR);
        write_file(&active, SHIPPED)?;
        Ok(Self {
            harness,
            active,
            unit,
            unit_text,
        })
    }

    /// A release whose unit has `setting` too, and the text of that unit.
    fn release_with(&self, name: &str, setting: &str) -> Result<(PathBuf, String)> {
        let service = format!("[Service]\n{setting}\n");
        let text = self.unit_text.replacen("[Service]\n", &service, 1);
        write_file(&self.unit, &text)?;
        Ok((release(name, &self.harness.kept)?, text))
    }
}

/// The installed unit is this one.
fn installed_is(text: &str) -> Result<bool> {
    Ok(fs::read_to_string(UNITS[0])? == text)
}

/// An upgrade whose daemon refuses the policy that the old one takes is
/// undone. A policy that both refuse does not undo one. One whose daemon loads
/// no program (Tx) is undone without a wait: here and not with the tier, since
/// this half runs on every leg.
fn install_upgrade_keeps_policy(ctx: &Ctx) -> Result<()> {
    let up = Upgrades::begin()?;
    let broken = Path::new(WORK).join("broken.toml");
    write_file(&broken, "not a policy\n")?;
    let (good, good_unit) = up.release_with("good", "")?;
    let bind = format!(
        "BindReadOnlyPaths={}:{}",
        broken.display(),
        up.active.display()
    );
    let (refuses, _) = up.release_with("refuses", &bind)?;
    let (blind, _) = up.release_with("blind", "InaccessiblePaths=/sys/kernel/btf/vmlinux")?;
    let (newer, newer_unit) = up.release_with("newer", "# newer")?;
    let policy = || anyhow::Ok(ctx.status_json()?["policy"].clone());

    let out = sh(&good.join("install.sh"), &[])?;
    ensure!(out.status.success(), "install.sh: {}", out.status);
    ensure!(policy()?["rejected"] == false, "{}", policy()?);

    // Only the new release's daemon refuses it.
    let out = sh(&refuses.join("install.sh"), &[])?;
    let err = String::from_utf8_lossy(&out.stderr);
    ensure!(out.status.code() == Some(1), "lost policy: {}", out.status);
    ensure!(
        err.contains("policy error: /var/lib/trueroot/policy/active.toml")
            && err.contains("which the version before it takes"),
        "the reason is not said"
    );
    ensure!(installed_is(&good_unit)?, "not rolled back");
    ensure!(policy()?["rejected"] == false, "{}", policy()?);

    // At Tx nothing is enforced, and it stays so: the 60 s are not used up.
    let began = Instant::now();
    let out = sh(&blind.join("install.sh"), &[])?;
    let took = began.elapsed();
    let err = String::from_utf8_lossy(&out.stderr);
    let journal = Command::new("journalctl")
        .args(["-u", "trueroot.service", "-n", "300", "--no-pager"])
        .args(["-o", "short-precise"])
        .output()?;
    let journal = String::from_utf8_lossy(&journal.stdout);
    for line in journal.lines() {
        if line.contains("host UNPROTECTED") || line.contains("tier: ") {
            println!("  | {line}");
        }
    }
    println!("RESULT tier Tx: install.sh ended after {took:.1?}");
    ensure!(out.status.code() == Some(1), "tier Tx: {}", out.status);
    ensure!(err.contains("(tier Tx)"), "the reason is not said");
    ensure!(err.contains("host UNPROTECTED"), "its journal is not shown");
    ensure!(took < Duration::from_secs(60), "waited for it: {took:.1?}");
    ensure!(installed_is(&good_unit)?, "not rolled back");
    ensure_running(ctx, &fs::read(&up.harness.kept)?)?;

    // Both refuse it: broken on disk since the old daemon read it.
    write_file(&up.active, "not a policy\n")?;
    let out = sh(&newer.join("install.sh"), &[])?;
    let err = String::from_utf8_lossy(&out.stderr);
    ensure!(out.status.success(), "broken file: {}", out.status);
    ensure!(err.contains("refuses it too"), "the reason is not said");
    ensure!(installed_is(&newer_unit)?, "undone for the host's own file");
    ensure!(policy()?["rejected"] == true, "{}", policy()?);
    let code = ctx
        .trueroot_cli(&["status", "--config", CONFIG_PATH, "--expect-tier", "T0"])
        .status
        .code();
    ensure!(code == Some(1), "status: {code:?} with a refused policy");
    Ok(())
}

/// An upgrade that loses the tier is undone, and `--expect-tier T1` accepts
/// the lower tier.
fn install_upgrade_keeps_tier(ctx: &Ctx) -> Result<()> {
    let up = Upgrades::begin()?;
    let (good, good_unit) = up.release_with("good", "")?;
    let (lower, lower_unit) =
        up.release_with("lower", "InaccessiblePaths=/sys/kernel/security/lsm")?;
    fs::remove_file(&up.active)?;
    let out = sh(&good.join("install.sh"), &[])?;
    ensure!(out.status.success(), "install.sh: {}", out.status);
    ensure!(
        ctx.status_json()?["tier"] == "T2",
        "not at T2 to begin with"
    );

    let out = sh(&lower.join("install.sh"), &[])?;
    ensure!(out.status.code() == Some(1), "lower tier: {}", out.status);
    ensure!(installed_is(&good_unit)?, "not rolled back");
    ensure!(ctx.status_json()?["tier"] == "T2", "not back at T2");

    let out = sh(&lower.join("install.sh"), &["--expect-tier", "T1"])?;
    ensure!(out.status.success(), "--expect-tier T1: {}", out.status);
    ensure!(installed_is(&lower_unit)?, "not installed");
    ensure!(ctx.status_json()?["tier"] == "T1", "not at T1");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{NIXOS, T2_LEGS};
    use super::*;

    /// `install.sh` refuses there.
    #[test]
    fn no_installer_scenario_runs_on_nixos() {
        for s in SCENARIOS.iter().chain(upgrade::SCENARIOS) {
            assert!(!s.applies_to(NIXOS), "{} lists it", s.name);
        }
    }

    #[test]
    fn the_tier_is_kept_on_every_other_t2_leg() {
        let named = |s: &&Scenario| s.name == "install_upgrade_keeps_tier";
        let tier = SCENARIOS.iter().find(named).unwrap();
        for leg in T2_LEGS.iter().filter(|l| **l != NIXOS) {
            assert!(tier.applies_to(leg), "not on {leg}");
        }
    }

    /// Without a VM: a file that `pack.sh` reads and the scenario does not
    /// lay out fails here.
    #[test]
    fn pack_sh_finds_all_it_reads() {
        let d = tempfile::tempdir().unwrap();
        for (path, text) in TREE.iter().chain(LICENCES) {
            let path = d.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let bin = d.path().join("bin");
        fs::write(&bin, "binary").unwrap();
        let out = Command::new("sh")
            .arg(d.path().join("packaging/pack.sh"))
            .args([&bin, Path::new("release"), d.path()])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{err}");
        assert!(d.path().join("release.tar.gz").is_file());
    }
}
