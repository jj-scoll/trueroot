//! The server profile (`packaging/profiles/server.toml`) with every shipped
//! Sigma pack: a daemon started from it blocks nothing, and an untagged
//! user reading `/etc/shadow` and an edit under `/etc/cron.d` each put one
//! alert in the forward feed.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::Scenario;
use super::av::remove_sigs;
use super::lineage::command;
use super::loader::{READY, fresh, start_ready};
use crate::ctx::Ctx;

/// The Lima legs with BPF-LSM. Without it no hook reports a file change, and
/// on NixOS `/bin/cat` does not exist.
pub(super) const LEGS: &[&str] = &[
    "fedora",
    "debian12",
    "ubuntu2404",
    "alma9",
    "ubuntu2604",
    "al2023",
    "debian13",
];

pub const SCENARIOS: &[Scenario] = &[Scenario {
    name: "server_profile_alerts_once_each",
    distros: LEGS,
    run: server_profile_alerts_once_each,
}];

pub(super) const PROFILE: &str = include_str!("../../../../packaging/profiles/server.toml");
/// `sigma_rules_dir` and `forward_dir` in [`PROFILE`].
pub(super) const SIGMA_DIR: &str = "/etc/trueroot/sigma";
const FORWARD_DIR: &str = "/var/log/trueroot/forward";
const CRON_DIR: &str = "/etc/cron.d";
const CRON_FILE: &str = "/etc/cron.d/trueroot-vmtest";
/// `nobody`: no login, no lineage tag, and may not read `/etc/shadow`. The
/// rule is about the attempt.
pub(super) const NOBODY: u32 = 65534;
/// `fim_settle_ms` (2 s) and the feed's flush, with room for a slow leg.
const SOON: Duration = Duration::from_secs(20);

macro_rules! packs {
    ($($file:literal),+ $(,)?) => {
        &[$(($file, include_str!(concat!("../../../trueroot/assets/sigma/", $file)))),+]
    };
}

/// Every file of `assets/sigma/`: (path below it, text).
pub(super) const PACKS: &[(&str, &str)] = packs![
    "agent/at_job.yml",
    "agent/bus_call.yml",
    "agent/container_host_access.yml",
    "agent/container_start.yml",
    "agent/crontab_edit.yml",
    "agent/ruleset.toml",
    "agent/systemd_run.yml",
    "linpeas/docker_socket_curl.yml",
    "linpeas/getcap_recursive.yml",
    "linpeas/imds_request.yml",
    "linpeas/known_tool.yml",
    "linpeas/private_key_search.yml",
    "linpeas/ruleset.toml",
    "linpeas/shadow_read_tool.yml",
    "linpeas/sudo_list.yml",
    "linpeas/suid_find.yml",
    "linux/dev_tcp_shell.yml",
    "linux/download_pipe_shell.yml",
    "linux/log_wipe.yml",
    "linux/miner.yml",
    "linux/netcat_shell.yml",
    "linux/ruleset.toml",
    "linux/security_tool_stop.yml",
    "linux/setuid_shell.yml",
    "linux/shared_memory_exec.yml",
    "linux/uid0_account.yml",
    "ransomware/firewall_flush.yml",
    "ransomware/mass_service_stop.yml",
    "ransomware/recovery_target_mask.yml",
    "ransomware/ruleset.toml",
    "ransomware/snapshot_delete.yml",
    "web/marker_batch.yml",
    "web/ruleset.toml",
];

fn remove_dir(dir: &str) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {dir}"))
        }
        _ => Ok(()),
    }
}

/// What the daemon and the scenario leave behind, and the antivirus rules an
/// earlier scenario imported: the profile starts without any.
pub(super) fn clean() -> Result<()> {
    for dir in [
        SIGMA_DIR,
        FORWARD_DIR,
        "/var/lib/trueroot/fim",
        "/var/lib/trueroot/av",
        "/run/trueroot/fim",
    ] {
        remove_dir(dir)?;
    }
    remove_sigs()?;
    if Path::new(CRON_FILE).exists() {
        fs::remove_file(CRON_FILE).with_context(|| format!("removing {CRON_FILE}"))?;
    }
    fresh()
}

/// The packs as the profile's header says to install them: root's, real
/// files 0644 in directories 0755.
pub(super) fn install_packs() -> Result<()> {
    for (file, text) in PACKS {
        let p = Path::new(SIGMA_DIR).join(file);
        let dir = p.parent().context("a pack file has a directory")?;
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        for d in [Path::new(SIGMA_DIR), dir] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
        }
        fs::write(&p, text).with_context(|| format!("writing {}", p.display()))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// Every alert line of the forward feed. A line still being written does
/// not parse and is left for the next read.
fn forwarded_alerts() -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(FORWARD_DIR).with_context(|| format!("listing {FORWARD_DIR}"))? {
        let p = entry?.path();
        if p.extension().is_none_or(|x| x != "jsonl") {
            continue;
        }
        let text = fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        out.extend(
            text.lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .filter(|v| v["event"]["kind"] == "alert"),
        );
    }
    Ok(out)
}

/// The one forwarded alert `pred` holds for: waits for it, then three more
/// seconds for a second one.
fn one_alert(what: &str, pred: impl Fn(&Value) -> bool) -> Result<Value> {
    let deadline = Instant::now() + SOON;
    while !forwarded_alerts()?.iter().any(&pred) {
        ensure!(
            Instant::now() < deadline,
            "{what}: not in the forward feed within {SOON:?}; alerts there: {:#?}",
            forwarded_alerts()?
        );
        sleep(Duration::from_millis(200));
    }
    sleep(Duration::from_secs(3));
    let mut all = forwarded_alerts()?;
    all.retain(&pred);
    ensure!(all.len() == 1, "{what}: {} alerts: {all:#?}", all.len());
    Ok(all.remove(0))
}

fn server_profile_alerts_once_each(ctx: &Ctx) -> Result<()> {
    clean()?;
    install_packs()?;
    let made_cron_dir = !Path::new(CRON_DIR).exists();
    fs::create_dir_all(CRON_DIR).with_context(|| format!("creating {CRON_DIR}"))?;
    fs::write(CRON_FILE, "# trueroot vmtest\n").with_context(|| format!("writing {CRON_FILE}"))?;

    let (d, _) = start_ready(ctx, PROFILE, &[])?;
    let run = alerts_once_each(ctx);
    drop(d);
    let cleaned = clean();
    if made_cron_dir {
        remove_dir(CRON_DIR)?;
    }
    run.and(cleaned)
}

fn alerts_once_each(ctx: &Ctx) -> Result<()> {
    let rules = PACKS.iter().filter(|(f, _)| f.ends_with(".yml")).count();
    let deadline = Instant::now() + READY;
    let status = loop {
        let s = ctx.status_json()?;
        if s["pipeline"]["sigma"]["rules_loaded"] == rules
            && s["scanner"]["state"] == "running"
            && s["fim"]["state"].is_string()
            && s["fim"]["state"] != "reconciling"
        {
            break s;
        }
        ensure!(
            Instant::now() < deadline,
            "want {rules} rules, a running scanner and a finished first scan within {READY:?}; \
             sigma {}, scanner {}, fim {}",
            s["pipeline"]["sigma"],
            s["scanner"],
            s["fim"]
        );
        sleep(Duration::from_millis(200));
    };
    ensure!(
        status["enforcement"]["configured"] == false && status["response"]["enabled"] == false,
        "the profile must block nothing: enforcement {}, response {}",
        status["enforcement"],
        status["response"]["enabled"]
    );

    // Its exit status is cat's, which may not read the file.
    command(&["/bin/cat", "/etc/shadow"])
        .uid(NOBODY)
        .gid(NOBODY)
        .status()
        .context("running cat as nobody")?;
    let e = one_alert("cat /etc/shadow", |v| {
        v["rule"]["id"] == "trueroot.cred.shadow_read_tool" && v["user"]["id"] == "65534"
    })?;
    println!("{e}");
    ensure!(
        e["process"]["executable"] == "/bin/cat" && e["rule"]["ruleset"] == "linpeas",
        "unexpected shadow alert: {e:#}"
    );

    fs::write(CRON_FILE, "# trueroot vmtest, edited\n")
        .with_context(|| format!("editing {CRON_FILE}"))?;
    let e = one_alert("the cron.d edit", |v| v["file"]["path"] == CRON_FILE)?;
    println!("{e}");
    ensure!(
        e["event"]["action"] == "file_change" && e["rule"]["id"] == "fim.unexpected_change",
        "unexpected cron.d alert: {e:#}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_lists_every_shipped_file() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../trueroot/assets/sigma");
        let mut files = Vec::new();
        for pack in fs::read_dir(&root).unwrap() {
            let pack = pack.unwrap();
            for f in fs::read_dir(pack.path()).unwrap() {
                let (p, f) = (pack.file_name(), f.unwrap().file_name());
                files.push(format!("{}/{}", p.display(), f.display()));
            }
        }
        files.sort();
        let listed: Vec<&str> = PACKS.iter().map(|(f, _)| *f).collect();
        assert_eq!(files, listed);
    }

    #[test]
    fn the_profile_names_the_paths_used_here() {
        for line in [
            format!("sigma_rules_dir = \"{SIGMA_DIR}\""),
            format!("forward_dir = \"{FORWARD_DIR}\""),
        ] {
            assert!(PROFILE.contains(&line), "{line}");
        }
    }
}
