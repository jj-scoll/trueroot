//! File integrity (W3).
//!
//! `fim_probe_host_facts` checks the guesses the truth sources and the
//! kernel hooks rest on, and asks the truth source of the leg about one
//! file it must know. The other scenarios run the daemon with
//! `fim_enabled = true`; capture is `scan_only` until the setattr
//! arguments land (Task 15), so the scenarios rely on scans: at
//! start, on `trueroot fim scan`, or on the `fim_rescan_interval_s` timer.
//! The kernel's records arrive and are processed (plan D15); a scenario
//! that must see a scan find a change writes through a descriptor opened
//! before the daemon started, which no open hook sees (and starts the
//! daemon without a close observer, which would see its close).
//!
//! `fim_close_observer_probe` loads each close observer candidate and the
//! two mount observers in the harness, without the daemon, and prints
//! whether each verifies and runs; `fim_owned_hooks_attach` checks what the
//! daemon attached and that each observer is heard.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use trueroot_events::{CoverageStatus, Event, Fim, FimOp, FimVerdict};

use super::coverage::{coverage, is_coverage};
use super::lineage::{AGENT, EV, copy_exe, install_fixtures};
use super::loader::{READY, fresh, start_ready};
use super::net::strings;
use super::policy::{LT_PMSH, catalogue, sh_in};
use super::{LEGS, NIXOS, Scenario};
use crate::ctx::{Ctx, DaemonGuard};

mod busy;

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "fim_probe_host_facts",
        distros: &[],
        run: probe_host_facts,
    },
    Scenario {
        name: "fim_first_run_adopts_once",
        distros: &[],
        run: first_run_adopts_once,
    },
    Scenario {
        name: "fim_offline_change_reported_at_start",
        distros: &[],
        run: offline_change_reported_at_start,
    },
    Scenario {
        name: "fim_baseline_break_detected",
        distros: &[],
        run: baseline_break_detected,
    },
    Scenario {
        name: "fim_state_full_keeps_running",
        distros: &[],
        run: state_full_keeps_running,
    },
    Scenario {
        name: "fim_scan_only_without_hooks",
        distros: &[],
        run: scan_only_without_hooks,
    },
    Scenario {
        name: "fim_depth_boundary",
        distros: &[],
        run: depth_boundary,
    },
    Scenario {
        name: "fim_close_observer_probe",
        distros: &[],
        run: close_observer_probe,
    },
    Scenario {
        name: "fim_owned_hooks_attach",
        distros: &[],
        run: owned_hooks_attach,
    },
    Scenario {
        name: "fim_untagged_writer_is_attributed",
        distros: &[],
        run: untagged_writer_is_attributed,
    },
    Scenario {
        name: "fim_rename_over_tracks_new_inode",
        distros: &[],
        run: rename_over_tracks_new_inode,
    },
    Scenario {
        name: "fim_create_in_watched_dir",
        distros: &[],
        run: create_in_watched_dir,
    },
    // `/etc/update-motd.d` is on Debian, Ubuntu and Amazon Linux only; NixOS
    // has neither path.
    Scenario {
        name: "fim_default_watches_update_motd",
        distros: &[
            "debian12",
            "ubuntu2404",
            "ubuntu2404-nolsm",
            "ubuntu2604",
            "al2023",
            "debian13",
        ],
        run: default_watches_update_motd,
    },
    Scenario {
        name: "fim_default_watches_local_bin",
        distros: LEGS,
        run: default_watches_local_bin,
    },
    Scenario {
        name: "fim_default_watches_php_config",
        distros: LEGS,
        run: default_watches_php_config,
    },
    Scenario {
        name: "fim_tagged_pkg_manager_is_finding",
        distros: &[],
        run: tagged_pkg_manager_is_finding,
    },
    Scenario {
        name: "fim_pam_module_replaced",
        distros: &[],
        run: pam_module_replaced,
    },
    Scenario {
        name: "fim_setattr_values",
        distros: &[],
        run: setattr_values,
    },
    Scenario {
        name: "fim_failed_open_does_not_stick",
        distros: &[],
        run: failed_open_does_not_stick,
    },
    Scenario {
        name: "fim_busy_file_is_still_judged",
        distros: &[],
        run: busy::is_still_judged,
    },
    Scenario {
        name: "fim_journal_bounded_while_busy",
        distros: &[],
        run: busy::journal_is_bounded,
    },
    Scenario {
        name: "fim_kf1_hook_corpus",
        distros: &[],
        run: kf1_hook_corpus,
    },
    Scenario {
        name: "fim_audit_mode_fails_nothing",
        distros: &[NIXOS],
        run: audit_mode_fails_nothing,
    },
    Scenario {
        name: "fim_alert_mode_fails_unit",
        distros: &[NIXOS],
        run: alert_mode_fails_unit,
    },
];

/// `state_dir/fim` with the default config.
pub(super) const FIM_DIR: &str = "/var/lib/trueroot/fim";
/// `run_dir/fim/alert`.
const ALERT: &str = "/run/trueroot/fim/alert";
/// The watched tree every scenario builds.
const WORK: &str = "/var/lib/trueroot-fim-test";
/// The module's unit that fails while a finding is open (NixOS leg).
const ALERT_UNIT: &str = "trueroot-fim-alert.service";
/// A scan of a few small files, with slack for a slow leg.
const SOON: Duration = Duration::from_secs(30);

pub(super) fn watch_toml() -> String {
    format!("version = 1\n\n[[set]]\nid = \"vmtest\"\npaths = [\"{WORK}\"]\nrecursive = true\n")
}

fn remove_dir(dir: &str) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {dir}"))
        }
        _ => Ok(()),
    }
}

pub(super) fn put(rel: &str, body: &[u8]) -> Result<String> {
    let path = format!("{WORK}/{rel}");
    if let Some(dir) = Path::new(&path).parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    fs::write(&path, body).with_context(|| format!("writing {path}"))?;
    Ok(path)
}

/// No file-integrity state, no watched tree, no alert file.
pub(super) fn clean() -> Result<()> {
    remove_dir(FIM_DIR)?;
    remove_dir(WORK)?;
    remove_dir("/run/trueroot/fim")?;
    fresh()
}

pub(super) fn is_file_change(e: &Event) -> bool {
    e.event.action == "file_change"
}

pub(super) fn fim_of(e: &Event) -> &Fim {
    e.lineage
        .as_ref()
        .and_then(|l| l.fim.as_ref())
        .expect("a file_change event carries lineage.fim")
}

fn path_of(e: &Event) -> &str {
    e.file.as_ref().map_or("", |f| f.path.as_str())
}

fn rule_of(e: &Event) -> Option<&str> {
    e.rule.as_ref().map(|r| r.id.as_str())
}

/// A finding about `path`.
pub(super) fn finding_on<'a>(path: &'a str) -> impl Fn(&Event) -> bool + 'a {
    move |e| is_file_change(e) && fim_of(e).verdict == FimVerdict::Finding && path_of(e) == path
}

/// A file change the scenario's own tree caused, or an adoption.
pub(super) fn ours(e: &Event) -> bool {
    is_file_change(e) && (path_of(e).starts_with(WORK) || fim_of(e).op == FimOp::Adopt)
}

/// Polls `status.json` `fim` of the daemon `pid` until `pred` holds.
fn wait_fim(
    ctx: &Ctx,
    pid: u32,
    what: &str,
    timeout: Duration,
    pred: impl Fn(&Value) -> bool,
) -> Result<Value> {
    let deadline = Instant::now() + timeout;
    loop {
        let last = ctx.status_json().ok().filter(|v| v["pid"] == pid);
        if let Some(v) = &last
            && pred(&v["fim"])
        {
            return Ok(v["fim"].clone());
        }
        if Instant::now() >= deadline {
            bail!(
                "status.json fim never read {what} within {timeout:?}; last: {}",
                last.map_or("no status".into(), |v| v["fim"].to_string())
            );
        }
        sleep(Duration::from_millis(100));
    }
}

/// Starts the daemon with file integrity on and waits for its start scan.
pub(super) fn start(ctx: &Ctx, cfg: &str) -> Result<(DaemonGuard, Value)> {
    start_with(ctx, cfg, &[])
}

/// [`start`] with extra daemon arguments.
fn start_with(ctx: &Ctx, cfg: &str, args: &[&str]) -> Result<(DaemonGuard, Value)> {
    let (d, _) = start_ready(ctx, &format!("fim_enabled = true\n{cfg}"), args)?;
    let fim = wait_fim(ctx, d.pid(), "a finished start scan", READY, |f| {
        f["state"].is_string() && f["state"] != "reconciling"
    })?;
    Ok((d, fim))
}

/// Clean slate, `watch` as `state_dir/fim/active.toml`, and a daemon whose
/// first scan (the adoption) is done. The caller creates the watched tree
/// first, after [`clean`].
pub(super) fn begin(ctx: &Ctx, cfg: &str, watch: &str) -> Result<DaemonGuard> {
    begin_with(ctx, cfg, watch, &[])
}

/// [`begin`] with extra daemon arguments.
fn begin_with(ctx: &Ctx, cfg: &str, watch: &str, args: &[&str]) -> Result<DaemonGuard> {
    fs::create_dir_all(FIM_DIR).with_context(|| format!("creating {FIM_DIR}"))?;
    fs::write(format!("{FIM_DIR}/active.toml"), watch).context("writing active.toml")?;
    let (d, fim) = start_with(ctx, cfg, args)?;
    ensure!(
        fim["capture"] == "scan_only" && fim["baseline_ok"] == true,
        "unexpected fim status after the first scan: {fim}"
    );
    Ok(d)
}

fn stop(mut d: DaemonGuard) -> Result<()> {
    let status = d.sigterm_and_wait(Duration::from_secs(20))?;
    ensure!(status.success(), "the daemon exited {status} on SIGTERM");
    Ok(())
}

/// `trueroot fim <args>`: exit code, stdout, stderr.
fn fim_cli(ctx: &Ctx, args: &[&str]) -> (i32, String, String) {
    let mut argv = vec!["fim"];
    argv.extend_from_slice(args);
    let out = ctx.trueroot_cli(&argv);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn expect_cli(ctx: &Ctx, args: &[&str], code: i32) -> Result<String> {
    let (got, out, err) = fim_cli(ctx, args);
    ensure!(
        got == code,
        "trueroot fim {args:?} exited {got}, want {code}\nstdout: {out}\nstderr: {err}"
    );
    Ok(out)
}

/// The `fim_settle_ms` the scenarios below run with (the default is 2000;
/// the load-time minimum is 100). The scenarios that wait for an absence
/// derive their window from it with [`quiet_window`].
pub(super) const SETTLE_MS: u64 = 200;

/// `fim_settle_ms = SETTLE_MS` followed by `extra` config lines.
pub(super) fn settle_cfg(extra: &str) -> String {
    format!("fim_settle_ms = {SETTLE_MS}\n{extra}")
}

/// How long to watch for an event that must not come: three settle periods,
/// never under 500 ms. A change not yet hashed is reported after one settle
/// plus one 200 ms FIM worker tick (`POLL` in trueroot's `fim/mod.rs`) plus
/// the hash and sink write: about 400 ms at `SETTLE_MS`, inside 600 ms.
pub(super) fn quiet_window(settle_ms: u64) -> Duration {
    Duration::from_millis((3 * settle_ms).max(500))
}

/// Nothing of ours is reported for `for_` (after the start scan).
fn quiet(ctx: &Ctx, for_: Duration) -> Result<()> {
    sleep(for_);
    let seen = ctx.events_matching(ours);
    ensure!(
        seen.is_empty(),
        "expected no file_change, got {}: {:?}",
        seen.len(),
        seen.iter()
            .map(|e| (path_of(e).to_owned(), fim_of(e).op, fim_of(e).verdict))
            .collect::<Vec<_>>()
    );
    Ok(())
}

/// The first run adopts what it finds with one summary event and no
/// finding; a restart reports nothing.
fn first_run_adopts_once(ctx: &Ctx) -> Result<()> {
    clean()?;
    put("etc/a", b"one\n")?;
    put("etc/sub/b", b"two\n")?;
    let cfg = settle_cfg("");
    let d = begin(ctx, &cfg, &watch_toml())?;
    let adopt = ctx.wait_event(|e| is_file_change(e) && fim_of(e).op == FimOp::Adopt, SOON)?;
    let f = fim_of(&adopt);
    ensure!(
        f.verdict == FimVerdict::AdoptedInitial && f.adopted.is_some_and(|a| a.files >= 2),
        "unexpected adoption summary: {f:?}"
    );
    // Absence: a second file_change would be a settle-timer report of a
    // change after adoption; the timer fires `fim_settle_ms` after the last
    // write, so the window is a few settles, not a fixed 2 s.
    sleep(quiet_window(SETTLE_MS));
    let all = ctx.events_matching(ours);
    ensure!(
        all.len() == 1,
        "expected the one adoption summary, got {} file_change events",
        all.len()
    );
    let st = wait_fim(ctx, d.pid(), "no finding", SOON, |f| {
        f["findings_open"] == 0
    })?;
    ensure!(st["watched_files"].as_u64() >= Some(2), "{st}");
    expect_cli(ctx, &["findings", "--open", "--exit-code"], 0)?;
    expect_cli(ctx, &["verify-baseline"], 0)?;
    stop(d)?;

    let (d, st) = start(ctx, &cfg)?;
    ensure!(st["scans"].as_u64() >= Some(1), "no scan at restart: {st}");
    // Absence: an unchanged tree reports nothing. The restart scan finishes
    // before `start` returns (coverage is past `reconciling`), so the window
    // only has to cover a late sink write or a settle-timer report.
    quiet(ctx, quiet_window(SETTLE_MS))?;
    drop(d);
    clean()
}

/// A vfat file system mounted where an ESP is: its mount point.
fn esp() -> Option<String> {
    let mounts = fs::read_to_string("/proc/mounts").ok()?;
    mounts.lines().find_map(|l| {
        let mut f = l.split_whitespace();
        let (_, at, ty) = (f.next()?, f.next()?, f.next()?);
        (ty == "vfat" && ["/boot/efi", "/efi", "/boot"].contains(&at)).then(|| at.to_owned())
    })
}

/// Files changed while the daemon was down are findings at the next start,
/// each reported once, with coverage reading `reconciling` meanwhile.
fn offline_change_reported_at_start(ctx: &Ctx) -> Result<()> {
    // Hashing the ballast at 1 MiB/s keeps the start scan going for
    // seconds, so `reconciling` is there to be seen.
    let cfg = &settle_cfg("fim_hash_bytes_per_s = 1048576\n");
    clean()?;
    let pam = put("etc/pam.d/login", b"auth required pam_unix.so\n")?;
    let keys = put("home/u/.ssh/authorized_keys", b"ssh-ed25519 AAAA one\n")?;
    let ballast = put("ballast", &vec![7u8; 6 << 20])?;
    let esp_file = esp().map(|m| format!("{m}/trueroot-vmtest.txt"));
    let mut watch = watch_toml();
    match &esp_file {
        Some(f) => {
            fs::write(f, "stand-in for a boot loader file\n").with_context(|| f.clone())?;
            watch.push_str(&format!(
                "\n[[set]]\nid = \"vmtest-esp\"\npaths = [\"{f}\"]\n"
            ));
        }
        None => println!("no ESP mounted on this leg: two files and the ballast only"),
    }
    let d = begin(ctx, cfg, &watch)?;
    stop(d)?;

    fs::write(&pam, "auth sufficient pam_permit.so\n")?;
    fs::write(&keys, "ssh-ed25519 AAAA one\nssh-ed25519 AAAA intruder\n")?;
    fs::write(&ballast, vec![8u8; 6 << 20])?;
    let mut changed = vec![pam, keys, ballast];
    if let Some(f) = &esp_file {
        fs::write(f, "changed while the daemon was down\n")?;
        changed.push(f.clone());
    }

    let (d, _) = start_ready(ctx, &format!("fim_enabled = true\n{cfg}"), &[])?;
    let with_fim = |e: &Event| is_coverage(e) && coverage(e).is_some_and(|c| c.fim.is_some());
    let first = ctx.wait_event(with_fim, SOON)?;
    let c = coverage(&first).context("coverage")?;
    let state = c.fim.as_ref().map(|f| f.state.clone());
    ensure!(
        state.as_deref() == Some("reconciling") && c.status == CoverageStatus::Degraded,
        "the first coverage event reads {state:?} / {:?}, want reconciling / degraded",
        c.status
    );
    wait_fim(ctx, d.pid(), "a finished start scan", READY, |f| {
        f["state"] == "scan_only"
    })?;
    for path in &changed {
        let e = ctx
            .wait_event(finding_on(path), SOON)
            .with_context(|| format!("no finding for {path}"))?;
        let f = fim_of(&e);
        ensure!(
            rule_of(&e) == Some("fim.offline_change") && f.op == FimOp::Reconcile,
            "{path}: rule {:?}, op {:?}",
            rule_of(&e),
            f.op
        );
        ensure!(
            e.process.is_none(),
            "{path}: an offline change names a process"
        );
    }
    let n = ctx
        .events_matching(|e| is_file_change(e) && changed.iter().any(|p| p == path_of(e)))
        .len();
    ensure!(
        n == changed.len(),
        "{n} events for {} changed files",
        changed.len()
    );
    ctx.wait_event(
        |e| {
            with_fim(e)
                && coverage(e).and_then(|c| c.fim.as_ref()).is_some_and(|f| {
                    f.state == "scan_only" && f.findings_open as usize == changed.len()
                })
        },
        SOON,
    )
    .context("no coverage event after the scan with the open findings")?;
    let open = expect_cli(ctx, &["findings", "--open", "--exit-code"], 1)?;
    for path in &changed {
        ensure!(open.contains(path.as_str()), "{path} not in:\n{open}");
    }
    stop(d)?;

    // Reported once: the same state at the next start is not news.
    let (d, st) = start(ctx, cfg)?;
    ensure!(
        st["findings_open"].as_u64() == Some(changed.len() as u64),
        "the findings did not stay open: {st}"
    );
    // Absence: the same findings at restart are not news. The start scan
    // finishes before `start` returns, so the window only has to cover a
    // late sink write or a settle-timer report.
    quiet(ctx, quiet_window(SETTLE_MS))?;
    drop(d);
    if let Some(f) = esp_file {
        let _ = fs::remove_file(f);
    }
    clean()
}

/// Flips one bit in the first record of the newest baseline segment.
fn flip_baseline_byte() -> Result<()> {
    let mut segments: Vec<_> = fs::read_dir(FIM_DIR)?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("baseline-") && n.ends_with(".log"))
        })
        .collect();
    segments.sort();
    let newest = segments.pop().context("no baseline segment")?;
    let mut bytes = fs::read(&newest)?;
    let at = bytes
        .iter()
        .position(|b| *b == b':')
        .context("no record in the segment")?
        + 2;
    bytes[at] ^= 1;
    fs::write(&newest, bytes).with_context(|| format!("writing {}", newest.display()))
}

/// A baseline that does not verify is one finding and a degraded coverage,
/// never a silent re-adoption; the named rebuild restores it.
fn baseline_break_detected(ctx: &Ctx) -> Result<()> {
    clean()?;
    put("etc/a", b"one\n")?;
    let cfg = settle_cfg("");
    let d = begin(ctx, &cfg, &watch_toml())?;
    stop(d)?;
    flip_baseline_byte()?;
    expect_cli(ctx, &["verify-baseline"], 70)?;

    let (d, st) = start(ctx, &cfg)?;
    ensure!(st["baseline_ok"] == false, "baseline_ok is not false: {st}");
    let id = st["broken_finding"]
        .as_str()
        .context("status names no broken_finding")?
        .to_owned();
    let e = ctx.wait_event(|e| rule_of(e) == Some("fim.baseline_broken"), SOON)?;
    ensure!(
        e.event.id.to_string() == id,
        "the finding is {}, status names {id}",
        e.event.id
    );
    ctx.wait_event(
        |e| {
            coverage(e).is_some_and(|c| {
                c.status == CoverageStatus::Degraded
                    && c.fim.as_ref().is_some_and(|f| !f.baseline_ok)
            })
        },
        SOON,
    )
    .context("no degraded coverage event with baseline_ok = false")?;
    // Absence: re-adoption would be a scan's Adopt event, emitted with the
    // start scan that already ran; the settle timer only adds hashing of
    // changed files, so a few settles cover a late straggler.
    sleep(quiet_window(SETTLE_MS));
    let adopted = ctx.events_matching(|e| is_file_change(e) && fim_of(e).op == FimOp::Adopt);
    ensure!(adopted.is_empty(), "a broken baseline was adopted over");

    // Only the break's own finding rebuilds.
    expect_cli(
        ctx,
        &["accept", "--rebuild-baseline-after-break", "nope"],
        2,
    )?;
    let out = expect_cli(ctx, &["accept", "--rebuild-baseline-after-break", &id], 0)?;
    println!("rebuild: {}", out.trim());
    wait_fim(ctx, d.pid(), "baseline_ok", SOON, |f| {
        f["baseline_ok"] == true
    })?;
    expect_cli(ctx, &["verify-baseline"], 0)?;
    drop(d);
    clean()
}

/// A mounted tmpfs, unmounted on drop.
struct Mount(&'static str);

impl Mount {
    fn tmpfs(at: &'static str, size: &str) -> Result<Self> {
        fs::create_dir_all(at)?;
        let status = Command::new("mount")
            .args([
                "-t",
                "tmpfs",
                "-o",
                &format!("size={size},mode=0700"),
                "tmpfs",
                at,
            ])
            .stdin(Stdio::null())
            .status()
            .context("running mount")?;
        ensure!(status.success(), "mount tmpfs on {at}: {status}");
        Ok(Self(at))
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(self.0).status();
    }
}

/// Writes zeros to `path` until the file system is full.
fn fill(path: &str) -> Result<u64> {
    let mut f = fs::File::create(path).with_context(|| format!("creating {path}"))?;
    let mut total = 0u64;
    for chunk in [4096usize, 1] {
        loop {
            match f.write(&vec![0u8; chunk]) {
                Ok(n) if n > 0 => total += n as u64,
                Ok(_) => break,
                Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => break,
                Err(e) => return Err(e).with_context(|| format!("filling {path}")),
            }
        }
    }
    Ok(total)
}

/// A full state directory freezes the baseline and nothing else: events,
/// the heartbeat and findings go on, and the baseline catches up once there
/// is room, without a restart.
fn state_full_keeps_running(ctx: &Ctx) -> Result<()> {
    clean()?;
    let a = put("etc/a", b"one\n")?;
    // Declared before the daemon, so it is unmounted after the daemon dies.
    let _mount = Mount::tmpfs(FIM_DIR, "1m")?;
    let d = begin(ctx, "fim_rescan_interval_s = 2\n", &watch_toml())?;
    let before = wait_fim(ctx, d.pid(), "a baseline head", SOON, |f| {
        f["baseline_head"]["seq"].as_u64() > Some(0)
    })?;
    let head = before["baseline_head"]["seq"].as_u64().unwrap_or(0);

    let ballast = format!("{FIM_DIR}/vmtest-ballast");
    println!("filled the state directory with {} bytes", fill(&ballast)?);
    fs::write(&a, "one, changed\n")?;
    ctx.wait_event(finding_on(&a), SOON)
        .context("no finding while the state directory is full")?;
    let frozen = wait_fim(ctx, d.pid(), "a failed state write", SOON, |f| {
        f["state_write_errors"].as_u64() > Some(0) && f["unwritten"].as_u64() > Some(0)
    })?;
    ensure!(
        frozen["baseline_head"]["seq"].as_u64() == Some(head) && frozen["baseline_ok"] == true,
        "the baseline moved or broke while full: {frozen}"
    );
    ctx.wait_event(
        |e| {
            coverage(e).is_some_and(|c| {
                c.status == CoverageStatus::Degraded
                    && c.fim.as_ref().is_some_and(|f| f.state == "dirty")
            })
        },
        SOON,
    )
    .context("no degraded coverage event while the state directory is full")?;

    // The rest of the daemon is unaffected.
    let beat = ctx.status_json()?["heartbeat_ns"].as_u64();
    let child = Command::new("/bin/true").stdin(Stdio::null()).spawn()?;
    let pid = child.id();
    child.wait_with_output()?;
    ctx.wait_event(
        |e| e.event.action == "exec" && e.process.as_ref().is_some_and(|p| p.pid == pid),
        SOON,
    )
    .context("no exec event while the state directory is full")?;
    sleep(Duration::from_secs(2));
    ensure!(
        ctx.status_json()?["heartbeat_ns"].as_u64() > beat,
        "the heartbeat stopped"
    );

    fs::remove_file(&ballast)?;
    let after = wait_fim(ctx, d.pid(), "a written baseline", SOON, |f| {
        f["baseline_head"]["seq"].as_u64() > Some(head) && f["unwritten"] == 0
    })?;
    ensure!(after["baseline_ok"] == true, "{after}");
    wait_fim(ctx, d.pid(), "scan_only again", SOON, |f| {
        f["state"] == "scan_only"
    })?;
    expect_cli(ctx, &["verify-baseline"], 0)?;
    drop(d);
    drop(_mount);
    clean()
}

/// Without kernel capture a change is found by `trueroot fim scan` and by
/// the interval rescan, and coverage says which capture is in use.
fn scan_only_without_hooks(ctx: &Ctx) -> Result<()> {
    clean()?;
    let a = put("etc/a", b"one\n")?;
    let b = put("etc/b", b"two\n")?;
    // Opened before the daemon: the writes below pass no hook.
    let mut b_fd = fs::OpenOptions::new().write(true).open(&b)?;

    // An hour between rescans: only the asked-for scan can find `b`. No
    // close observer: closing `b_fd` would otherwise report the change.
    let d = begin_with(
        ctx,
        &settle_cfg("fim_rescan_interval_s = 3600\n"),
        &watch_toml(),
        &["--test-reject-program", "close_observer"],
    )?;
    let st = wait_fim(ctx, d.pid(), "capture", SOON, |f| {
        f["capture"] == "scan_only"
    })?;
    ensure!(
        st["close_observer"].is_null(),
        "a close observer attached under --test-reject-program close_observer: {st}"
    );
    ensure!(
        st["hasher_idle"] == true,
        "the worker does not run at idle I/O priority: {st}"
    );
    ctx.wait_event(
        |e| {
            coverage(e)
                .and_then(|c| c.fim.as_ref())
                .is_some_and(|f| f.capture == "scan_only" && f.state == "scan_only")
        },
        SOON,
    )
    .context("no coverage event with fim.capture = scan_only")?;
    expect_cli(ctx, &["status"], 0)?;
    b_fd.write_all(b"two, changed\n")?;
    // Absence: the write passes no hook and the rescan is an hour away, so
    // nothing may report it. A hook-fed change would be hashed one settle
    // after the write; a few settles is the window for that to show.
    sleep(quiet_window(SETTLE_MS));
    ensure!(
        ctx.events_matching(finding_on(&b)).is_empty(),
        "a change was found with no scan"
    );
    let out = expect_cli(ctx, &["scan", "--set", "vmtest"], 0)?;
    println!("scan: {}", out.trim());
    let e = ctx.wait_event(finding_on(&b), SOON)?;
    drop(b_fd);
    let id = e.event.id.to_string();
    let listed = expect_cli(ctx, &["findings", "--open", "--json"], 0)?;
    let rows: Value = serde_json::from_str(&listed).context("findings --json")?;
    ensure!(
        rows.as_array().is_some_and(|r| r
            .iter()
            .any(|x| x["event_id"] == id.as_str() && x["path"] == b.as_str())),
        "{id} not in {listed}"
    );
    let explained = ctx.trueroot_cli(&["explain", &id]);
    let text = String::from_utf8_lossy(&explained.stdout);
    ensure!(
        explained.status.success() && text.contains("File change") && text.contains(&b),
        "explain {id}: {text}"
    );
    // Each finding is named; an unknown one accepts nothing.
    expect_cli(
        ctx,
        &["accept", &id, "01a20d6d-65b8-7000-8000-0000000000ff"],
        4,
    )?;
    expect_cli(ctx, &["findings", "--open", "--exit-code"], 1)?;
    expect_cli(ctx, &["accept", &id], 0)?;
    expect_cli(ctx, &["findings", "--open", "--exit-code"], 0)?;
    stop(d)?;

    // Two seconds between rescans: nobody asks, the change is found.
    let mut a_fd = fs::OpenOptions::new().write(true).open(&a)?;
    let (d, _) = start_with(
        ctx,
        "fim_rescan_interval_s = 2\n",
        &["--test-reject-program", "close_observer"],
    )?;
    a_fd.write_all(b"one, changed\n")?;
    ctx.wait_event(finding_on(&a), SOON)
        .context("the interval rescan did not find the change")?;
    drop(a_fd);
    drop(d);
    clean()
}

/// A directory at each depth 0 ..= `DIR_WALK_DEPTH + 1` below a recursive
/// root (the root is depth 0), made before the daemon starts; then one
/// file created in each. The kernel reports a create in a directory
/// shallower than `DIR_WALK_DEPTH`; the deeper ones are `too_deep`, found
/// by a scan only.
fn depth_boundary(ctx: &Ctx) -> Result<()> {
    use trueroot_common::DIR_WALK_DEPTH;
    clean()?;
    let mut dirs = vec![WORK.to_owned()];
    for depth in 1..=DIR_WALK_DEPTH + 1 {
        dirs.push(format!("{}/d{depth}", dirs[dirs.len() - 1]));
    }
    fs::create_dir_all(&dirs[dirs.len() - 1])?;
    // No interval rescan within the scenario: only records and the asked
    // for scan find anything.
    let d = begin(ctx, "fim_rescan_interval_s = 3600\n", &watch_toml())?;
    let deep = dirs.len() as u64 - u64::from(DIR_WALK_DEPTH);
    let st = wait_fim(ctx, d.pid(), "too_deep", SOON, |f| f["too_deep"].is_u64())?;
    ensure!(
        st["too_deep"].as_u64() == Some(deep),
        "too_deep is not the {deep} directories at depth >= {DIR_WALK_DEPTH}: {st}"
    );
    let files: Vec<String> = dirs.iter().map(|d| format!("{d}/new")).collect();
    for f in &files {
        fs::write(f, "made while watched\n")?;
    }
    let settle = Duration::from_millis(2000) + Duration::from_secs(5);
    for (depth, f) in files.iter().enumerate() {
        if (depth as u32) < DIR_WALK_DEPTH {
            let e = ctx
                .wait_event(|e| is_file_change(e) && path_of(e) == f, SOON)
                .with_context(|| format!("no record for a create at depth {depth}"))?;
            ensure!(
                fim_of(&e).op == FimOp::Create,
                "depth {depth}: {:?}",
                fim_of(&e)
            );
            println!(
                "depth {depth}: {:?} {:?}",
                fim_of(&e).op,
                fim_of(&e).verdict
            );
        }
    }
    sleep(settle);
    for (depth, f) in files.iter().enumerate().skip(DIR_WALK_DEPTH as usize) {
        ensure!(
            ctx.events_matching(|e| is_file_change(e) && path_of(e) == f)
                .is_empty(),
            "a create at depth {depth} was reported with no scan"
        );
    }
    expect_cli(ctx, &["scan", "--set", "vmtest"], 0)?;
    for (depth, f) in files.iter().enumerate().skip(DIR_WALK_DEPTH as usize) {
        ctx.wait_event(finding_on(f), SOON)
            .with_context(|| format!("the scan did not find the create at depth {depth}"))?;
    }
    drop(d);
    clean()
}

fn systemctl(args: &[&str]) -> Result<(bool, String)> {
    let out = Command::new("systemctl")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .context("running systemctl")?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).trim().to_owned(),
    ))
}

/// When [`ALERT_UNIT`] last started (monotonic microseconds; `0`: never).
fn alert_unit_started() -> Result<String> {
    Ok(systemctl(&[
        "show",
        "-p",
        "ExecMainStartTimestampMonotonic",
        "--value",
        ALERT_UNIT,
    ])?
    .1)
}

/// One file adopted, then changed while the daemon was down; a daemon
/// started with `cfg` that has reported the finding. The finding's id.
fn offline_finding(ctx: &Ctx, cfg: &str) -> Result<(DaemonGuard, String)> {
    clean()?;
    let _ = systemctl(&["reset-failed", ALERT_UNIT]);
    let (active, _) = systemctl(&["is-active", "trueroot-fim-alert.path"])?;
    ensure!(active, "trueroot-fim-alert.path is not active");
    let a = put("etc/a", b"one\n")?;
    let d = begin(ctx, cfg, &watch_toml())?;
    stop(d)?;
    fs::write(&a, "one, changed\n")?;
    let (d, _) = start(ctx, cfg)?;
    let e = ctx.wait_event(finding_on(&a), SOON)?;
    Ok((d, e.event.id.to_string()))
}

/// Audit (the default): a finding is reported and fails nothing.
fn audit_mode_fails_nothing(ctx: &Ctx) -> Result<()> {
    let ran = alert_unit_started()?;
    let (d, _) = offline_finding(ctx, "")?;
    sleep(Duration::from_secs(3));
    ensure!(!Path::new(ALERT).exists(), "{ALERT} exists in audit mode");
    ensure!(
        alert_unit_started()? == ran,
        "{ALERT_UNIT} ran in audit mode"
    );
    let (_, state) = systemctl(&["is-failed", ALERT_UNIT])?;
    ensure!(state != "failed", "{ALERT_UNIT} is {state}");
    expect_cli(ctx, &["findings", "--open", "--exit-code"], 1)?;
    drop(d);
    clean()
}

/// Alert: a finding fails `trueroot-fim-alert.service` until it is
/// accepted.
fn alert_mode_fails_unit(ctx: &Ctx) -> Result<()> {
    let (d, id) = offline_finding(ctx, "fim_mode = \"alert\"\n")?;
    ensure!(Path::new(ALERT).exists(), "{ALERT} was not touched");
    let deadline = Instant::now() + SOON;
    loop {
        let (_, state) = systemctl(&["is-failed", ALERT_UNIT])?;
        if state == "failed" {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "{ALERT_UNIT} is {state:?}, not failed, {SOON:?} after the finding"
        );
        sleep(Duration::from_millis(200));
    }
    expect_cli(ctx, &["accept", &id], 0)?;
    let (started, _) = systemctl(&["start", ALERT_UNIT])?;
    ensure!(started, "{ALERT_UNIT} still fails after the accept");
    let (_, state) = systemctl(&["is-failed", ALERT_UNIT])?;
    ensure!(
        state != "failed",
        "{ALERT_UNIT} is {state} after the accept"
    );
    drop(d);
    let _ = systemctl(&["reset-failed", ALERT_UNIT]);
    clean()
}

/// The truth source of this leg vouches for a file it ships
/// (`trueroot fim truth-check`, hidden).
fn probe_truth(ctx: &Ctx) -> Result<()> {
    let (path, want) = match ctx.distro.as_str() {
        "fedora" | "alma9" | "al2023" => ("/usr/bin/rpm", "match rpm strong"),
        NIXOS => ("/etc/os-release", "match nixos computed"),
        _ => ("/usr/bin/dpkg", "match dpkg weak"),
    };
    let (code, out, err) = fim_cli(ctx, &["truth-check", path]);
    for line in out.lines() {
        println!("truth-check {path}: {line}");
    }
    ensure!(
        code == 0 && out.lines().next().is_some_and(|l| l.starts_with(want)),
        "truth-check {path} exited {code}, want `{want} ...`\nstdout: {out}\nstderr: {err}"
    );
    Ok(())
}

const RPMDB: [&str; 2] = [
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/rpm/rpmdb.sqlite",
];

/// Kernel functions the W3 hooks would attach to. The first three are the
/// plan's; the rest are the candidates for "a file opened for write was
/// released" on kernels without `security_file_release`.
const HOOKS: [&str; 6] = [
    "security_sb_mount",
    "security_move_mount",
    "security_file_release",
    "security_file_free",
    "__fput",
    "ima_file_free",
];

/// Whether `text` (kallsyms or the ftrace function list) names `sym` as a
/// whole symbol.
fn lists(text: &str, sym: &str) -> bool {
    text.lines().any(|l| l.split_whitespace().any(|w| w == sym))
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn probe_rpm() -> Result<()> {
    let mut found = false;
    for path in RPMDB {
        let Ok(mut f) = fs::File::open(path) else {
            println!("rpmdb {path}: absent");
            continue;
        };
        let mut head = [0u8; 16];
        f.read_exact(&mut head)
            .with_context(|| format!("reading {path}"))?;
        let sqlite = &head == b"SQLite format 3\0";
        println!(
            "rpmdb {path}: present, sqlite={} symlink={}",
            yes_no(sqlite),
            yes_no(fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()))
        );
        ensure!(sqlite, "{path} is not SQLite");
        found = true;
    }
    ensure!(found, "no rpmdb.sqlite at {RPMDB:?}");
    Ok(())
}

fn probe_dpkg() -> Result<()> {
    let dir = "/var/lib/dpkg/info";
    let (mut md5sums, mut conffiles, mut first) = (0u32, 0u32, None);
    for entry in fs::read_dir(dir).with_context(|| format!("reading {dir}"))? {
        let path = entry?.path();
        match path.extension().and_then(|e| e.to_str()) {
            Some("md5sums") => {
                md5sums += 1;
                if first.is_none() && fs::metadata(&path).is_ok_and(|m| m.len() > 0) {
                    first = Some(path);
                }
            }
            Some("conffiles") => conffiles += 1,
            _ => {}
        }
    }
    println!("dpkg: {md5sums} md5sums files, {conffiles} conffiles files");
    let first = first.context("no non-empty *.md5sums file")?;
    let bytes = fs::read(&first)?;
    let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
    let ok = line.len() > 34
        && line[..32].iter().all(u8::is_ascii_hexdigit)
        && &line[32..34] == b"  "
        && line[34] != b'/';
    println!(
        "dpkg: first line of {} has {} bytes, format ok={}",
        first.display(),
        line.len(),
        yes_no(ok)
    );
    ensure!(
        ok,
        "md5sums line is not <32 hex><two spaces><relative path>"
    );
    Ok(())
}

fn probe_nixos() -> Result<()> {
    let system = fs::canonicalize("/run/current-system").context("/run/current-system")?;
    println!("nixos: /run/current-system -> {}", system.display());
    for rel in ["etc", "boot.json"] {
        ensure!(
            system.join(rel).exists(),
            "{} missing",
            system.join(rel).display()
        );
    }
    let etc = fs::canonicalize(system.join("etc"))?;
    let stat = fs::canonicalize("/etc/static").context("/etc/static")?;
    println!(
        "nixos: etc -> {}, /etc/static -> {}",
        etc.display(),
        stat.display()
    );
    ensure!(
        etc == stat,
        "/etc/static is not the running generation's etc"
    );
    Ok(())
}

fn probe_host_facts(ctx: &Ctx) -> Result<()> {
    crate::hold::bare("looks up what programs can attach to");
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    println!("uname -r: {}", release.trim());
    match ctx.distro.as_str() {
        "fedora" | "alma9" | "al2023" => probe_rpm()?,
        NIXOS => probe_nixos()?,
        _ => probe_dpkg()?,
    }
    probe_truth(ctx)?;

    let kallsyms = fs::read_to_string("/proc/kallsyms").context("reading /proc/kallsyms")?;
    let ftrace_path = Path::new("/sys/kernel/tracing/available_filter_functions");
    let ftrace = fs::read_to_string(ftrace_path).ok();
    println!(
        "hooks: ftrace list {}",
        if ftrace.is_some() {
            "readable"
        } else {
            "unreadable"
        }
    );
    let mut have = Vec::new();
    for sym in HOOKS {
        let k = lists(&kallsyms, sym);
        let f = ftrace.as_deref().map(|t| lists(t, sym));
        println!(
            "hook {sym}: kallsyms={} ftrace={}",
            yes_no(k),
            f.map_or("unreadable", yes_no)
        );
        if k && f != Some(false) {
            have.push(sym);
        }
    }
    for sym in ["security_sb_mount", "security_move_mount"] {
        ensure!(have.contains(&sym), "{sym} is not attachable");
    }
    // `security_file_release` exists only from Linux 6.9; which of the
    // release candidates a leg has is printed above, and one must exist.
    ensure!(
        HOOKS[2..].iter().any(|s| have.contains(s)),
        "no file-release hook candidate is attachable"
    );
    Ok(())
}

/// The close observer candidates in the owner's order, with their
/// programs (`loader::CLOSE_OBSERVERS`), then the mount observers.
const OBSERVERS: [(&str, &str); 5] = [
    ("security_file_release", "trueroot_frel"),
    ("security_file_free", "trueroot_ffree"),
    ("__fput", "trueroot_fput"),
    ("security_sb_mount", "trueroot_sbmnt"),
    ("security_move_mount", "trueroot_mvmnt"),
];

/// The functions of `syms` that `/proc/kallsyms` lists and the ftrace list
/// does not leave out (unreadable counts as listed).
fn attachable<'a>(syms: impl IntoIterator<Item = &'a str>) -> Result<Vec<&'a str>> {
    crate::hold::bare("looks up what programs can attach to");
    let kallsyms = fs::read_to_string("/proc/kallsyms").context("reading /proc/kallsyms")?;
    let ftrace = fs::read_to_string("/sys/kernel/tracing/available_filter_functions").ok();
    Ok(syms
        .into_iter()
        .filter(|s| lists(&kallsyms, s) && ftrace.as_deref().is_none_or(|t| lists(t, s)))
        .collect())
}

/// The close observer the daemon should attach here: the first attachable
/// candidate.
fn expected_close_observer() -> Result<&'static str> {
    let have = attachable(OBSERVERS[..3].iter().map(|(f, _)| *f))?;
    have.first()
        .copied()
        .context("no close observer candidate is attachable")
}

fn self_exe() -> Result<String> {
    let exe = std::env::current_exe().context("current_exe")?;
    Ok(exe.to_string_lossy().into_owned())
}

/// One run of `trueroot-vmtest helper fim-op`.
struct OpRun {
    code: i32,
    pid: u32,
    out: String,
    err: String,
}

impl OpRun {
    /// The `sha256 <hex>` a content op printed.
    fn sha256(&self) -> Option<&str> {
        self.out.lines().find_map(|l| l.strip_prefix("sha256 "))
    }
}

/// `trueroot-vmtest helper fim-op <op> <path> [<arg>]`, to completion.
fn helper(op: &str, path: &str, arg: Option<&str>) -> Result<OpRun> {
    let mut c = Command::new(self_exe()?);
    c.args(["helper", "fim-op", op, path]);
    c.args(arg);
    let child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running helper fim-op")?;
    let pid = child.id();
    let out = child.wait_with_output()?;
    Ok(OpRun {
        code: out.status.code().unwrap_or(-1),
        pid,
        out: String::from_utf8_lossy(&out.stdout).into_owned(),
        err: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
    })
}

/// `trueroot-vmtest helper fim-op <op> <dir>`: its exit code.
fn fim_op(op: &str, dir: &str) -> Result<i32> {
    let r = helper(op, dir, None)?;
    if r.code != 0 {
        println!("helper fim-op {op} {dir}: exit {}: {}", r.code, r.err);
    }
    Ok(r.code)
}

/// Unmounts its directories (lazily) when dropped.
struct Unmount(Vec<String>);

impl Drop for Unmount {
    fn drop(&mut self) {
        for dir in self.0.iter().rev() {
            if let Ok(d) = std::ffi::CString::new(dir.as_str()) {
                // SAFETY: a NUL-terminated path that outlives the call.
                unsafe { libc::umount2(d.as_ptr(), libc::MNT_DETACH) };
            }
        }
    }
}

/// Makes each observer run once: a file opened for writing and closed;
/// a tmpfs mounted with `mount(2)`, or with the new mount API, and
/// unmounted.
fn trigger(func: &str, dir: &str) -> Result<()> {
    match func {
        "security_sb_mount" | "security_move_mount" => {
            let op = if func == "security_sb_mount" {
                "mount-legacy"
            } else {
                "mount-new"
            };
            let code = fim_op(op, dir)?;
            ensure!(code == 0 || code == 3, "helper fim-op {op} exited {code}");
            if code == 0 {
                ensure!(fim_op("umount", dir)? == 0, "unmounting {dir}");
            }
        }
        _ => {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(format!("{dir}/closed"))?;
            f.write_all(b"probe\n")?;
        }
    }
    Ok(())
}

/// Each close observer candidate and mount observer, loaded and attached
/// by the harness from its own unpinned copy of the object: does the
/// verifier accept it (`verify`), and does it run when the operation
/// happens (`fire`, the program's run count with BPF stats on)? The
/// offset globals stay 0 and `CONFIG` is empty, so each program returns
/// at its first check; the verifier still walks all of it. Every
/// attachable function must verify and fire.
fn close_observer_probe(_ctx: &Ctx) -> Result<()> {
    use aya::programs::FEntry;
    use aya::sys::{Stats, enable_stats};
    use trueroot::ebpf_obj::EBPF_OBJ;

    let dir = "/var/tmp/trueroot-fim-probe";
    fs::create_dir_all(dir)?;
    let have = attachable(OBSERVERS.iter().map(|(f, _)| *f))?;
    let _stats = enable_stats(Stats::RunTime).context("BPF_ENABLE_STATS")?;
    let btf = aya::Btf::from_sys_fs().context("reading kernel BTF")?;
    let mut ebpf = aya::EbpfLoader::new()
        .allow_unsupported_maps()
        .load(EBPF_OBJ)
        .context("loading the eBPF object in the harness")?;
    let mut bad = Vec::new();
    for (func, program) in OBSERVERS {
        if !have.contains(&func) {
            println!("probe {func}: absent");
            continue;
        }
        let p: &mut FEntry = ebpf
            .program_mut(program)
            .with_context(|| format!("program {program} not found"))?
            .try_into()?;
        if let Err(e) = p.load(func, &btf) {
            let text = format!("{e:?}");
            let tail: String = text
                .chars()
                .rev()
                .take(400)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            println!("probe {func}: verify=rejected ({tail})");
            bad.push(func);
            continue;
        }
        let insns = p
            .info()
            .ok()
            .and_then(|i| i.verified_instruction_count())
            .map_or("n/a".to_owned(), |n| n.to_string());
        let link = match p.attach() {
            Ok(l) => l,
            Err(e) => {
                println!("probe {func}: verify=ok ({insns} insns) attach=failed ({e})");
                bad.push(func);
                continue;
            }
        };
        trigger(func, dir)?;
        sleep(Duration::from_millis(200));
        let runs = p.info().map(|i| i.run_count()).unwrap_or(0);
        p.detach(link)?;
        println!(
            "probe {func}: verify=ok ({insns} insns) fire={} ({runs} runs)",
            yes_no(runs > 0)
        );
        if runs == 0 {
            bad.push(func);
        }
    }
    remove_dir(dir)?;
    ensure!(
        bad.is_empty(),
        "attachable observers that did not verify, attach or fire: {bad:?}"
    );
    Ok(())
}

/// `status.json` `fim.lost.mount_over`.
fn mount_over(fim: &Value) -> u64 {
    fim["lost"]["mount_over"].as_u64().unwrap_or(0)
}

/// The daemon attaches both mount observers and the close observer this
/// kernel has first; a shell's append to a watched file is one change
/// with the new content's hash; a mount on, or one level below, a
/// recursive root counts `lost.mount_over` (both mount APIs); a tmpfs
/// mounted before the start and named as a recursive root is keyed by its
/// own root, so a create inside it is one change.
fn owned_hooks_attach(ctx: &Ctx) -> Result<()> {
    crate::hold::bare("reads which programs are attached");
    clean()?;
    let want = expected_close_observer()?;
    let a = put("etc/a", b"one\n")?;
    let sub = format!("{WORK}/etc");
    let pre = format!("{WORK}/premnt");
    fs::create_dir_all(&pre)?;
    ensure!(
        fim_op("mount-legacy", &pre)? == 0,
        "mounting a tmpfs on {pre}"
    );
    let _unmount = Unmount(vec![pre.clone()]);
    // The mountpoint is a recursive root of its own, as `/boot/efi` would
    // be: the walk stops at a filesystem root (`d_parent == self`), so a
    // mount below a root that is not itself named is not reached.
    let watch = format!(
        "version = 1\n\n[[set]]\nid = \"vmtest\"\npaths = [\"{WORK}\", \"{pre}\"]\nrecursive = true\n"
    );
    let d = begin(ctx, "fim_rescan_interval_s = 3600\n", &watch)?;

    let st = ctx.status_json()?;
    let attached = strings(&st["hooks_attached"]);
    for h in ["security_sb_mount", "security_move_mount", want] {
        ensure!(
            attached.iter().any(|x| x == h),
            "{h} not attached: {attached:?}; failed: {}",
            st["hooks_failed"]
        );
    }
    ensure!(
        st["fim"]["close_observer"] == want,
        "fim.close_observer is {}, want {want}",
        st["fim"]["close_observer"]
    );
    println!("close observer: {want}");

    // One append by a shell: one change, hashed after the close.
    let settle = Duration::from_millis(2000) + Duration::from_secs(5);
    let out = Command::new("sh")
        .args(["-c", &format!("echo x >> {a}")])
        .stdin(Stdio::null())
        .output()?;
    ensure!(out.status.success(), "sh: {out:?}");
    let e = ctx
        .wait_event(|e| is_file_change(e) && path_of(e) == a, settle)
        .context("no file_change for the append")?;
    sleep(Duration::from_secs(2));
    let n = ctx
        .events_matching(|e| is_file_change(e) && path_of(e) == a)
        .len();
    ensure!(n == 1, "{n} file_change events for one append");
    let sum = Command::new("sha256sum").arg(&a).output()?;
    let sum = String::from_utf8_lossy(&sum.stdout);
    let want_hash = sum.split_whitespace().next().unwrap_or_default();
    let got_hash = e
        .file
        .as_ref()
        .and_then(|f| f.hash.as_ref())
        .map(|h| h.sha256.as_str());
    ensure!(
        got_hash == Some(want_hash),
        "file.hash.sha256 {got_hash:?}, the file's is {want_hash}"
    );
    let fim = wait_fim(ctx, d.pid(), "the append settled", SOON, |f| {
        f["hash_backlog"] == 0
    })?;
    ensure!(
        fim["expired_opens"] == 0,
        "the write open was judged before its close: {fim}"
    );
    println!(
        "append: {:?} {:?} process={}",
        fim_of(&e).op,
        fim_of(&e).verdict,
        e.process.as_ref().map_or("none", |p| p.executable.as_str())
    );

    // A file made in the tmpfs mounted before the start.
    let inside = format!("{pre}/new");
    fs::write(&inside, "made in the mounted tree\n")?;
    ctx.wait_event(|e| is_file_change(e) && path_of(e) == inside, settle)
        .context("no file_change for a create in the pre-mounted tmpfs")?;
    sleep(Duration::from_secs(2));
    let n = ctx
        .events_matching(|e| is_file_change(e) && path_of(e) == inside)
        .len();
    ensure!(n == 1, "{n} file_change events for one create in the tmpfs");

    // Mounts on the root and one level below it, by both APIs.
    for dir in [WORK, sub.as_str()] {
        for op in ["mount-legacy", "mount-new"] {
            let before = mount_over(&ctx.status_json()?["fim"]);
            match fim_op(op, dir)? {
                0 => {}
                3 => {
                    println!("{op} {dir}: not_run (ENOSYS)");
                    continue;
                }
                code => bail!("helper fim-op {op} {dir} exited {code}"),
            }
            let res = wait_fim(ctx, d.pid(), "lost.mount_over raised", SOON, |f| {
                mount_over(f) > before && f["dirty_roots"] == 0
            });
            ensure!(fim_op("umount", dir)? == 0, "unmounting {dir}");
            res.with_context(|| format!("{op} on {dir}"))?;
            println!("{op} {dir}: mount_over {before} -> raised");
            // The scan the mount caused saw the mounted tree, so the maps
            // hold its keys; nothing observes the unmount. Print whether a
            // create is still captured, then rescan so the next mount is
            // judged against the real tree.
            let probe = format!("{WORK}/after-umount-{op}");
            fs::write(&probe, "x\n")?;
            let seen = ctx
                .wait_event(|e| is_file_change(e) && path_of(e) == probe, settle)
                .is_ok();
            println!("{op} {dir}: capture after unmount: {seen}");
            expect_cli(ctx, &["scan", "--set", "vmtest"], 0)?;
            wait_fim(ctx, d.pid(), "the rescan after unmount", SOON, |f| {
                f["dirty_roots"] == 0 && f["hash_backlog"] == 0
            })?;
        }
    }
    drop(d);
    drop(_unmount);
    clean()
}

// ---- Task 16: capture scenarios and the K-F1 hook corpus ----
//
// Layout: `R` = `WORK/r` watched `recursive = true` (set `vmtest`);
// `WORK/single-dir/one` watched as a single file (set `single`), so its
// directory gets `ENTRIES`. `single-dir` sits beside `R`, not in it: in it,
// `R`'s recursion would cover its other names. `WORK/stage` is in no watch
// (on the same filesystem, for renames and links).

/// No interval rescan within a scenario: what is reported came from a hook.
const NO_RESCAN: &str = "fim_rescan_interval_s = 3600\n";

fn r(name: &str) -> String {
    format!("{WORK}/r/{name}")
}

fn single() -> String {
    format!("{WORK}/single-dir/one")
}

fn stage(name: &str) -> String {
    format!("{WORK}/stage/{name}")
}

fn capture_watch() -> String {
    format!(
        "version = 1\n\n[[set]]\nid = \"vmtest\"\npaths = [\"{WORK}/r\"]\nrecursive = true\n\n\
         [[set]]\nid = \"single\"\npaths = [\"{}\"]\n",
        single()
    )
}

/// `fim_settle_ms` (the default) plus five seconds.
fn settle() -> Duration {
    Duration::from_millis(2000) + Duration::from_secs(5)
}

/// A change to `path` a hook reported (not a scan's).
fn hooked<'a>(path: &'a str) -> impl Fn(&Event) -> bool + 'a {
    move |e| {
        is_file_change(e)
            && path_of(e) == path
            && !matches!(fim_of(e).op, FimOp::Reconcile | FimOp::Adopt)
    }
}

fn hash_of(e: &Event) -> Option<&str> {
    e.file
        .as_ref()
        .and_then(|f| f.hash.as_ref())
        .map(|h| h.sha256.as_str())
}

fn pid_of(e: &Event) -> Option<u32> {
    e.process.as_ref().map(|p| p.pid)
}

fn summary(e: &Event) -> String {
    let f = e.file.as_ref();
    format!(
        "{:?} {:?} {} pid={:?} mode={:?} uid={:?} gid={:?} sha256={:?}",
        fim_of(e).op,
        fim_of(e).verdict,
        path_of(e),
        pid_of(e),
        f.and_then(|f| f.mode.as_deref()),
        f.and_then(|f| f.uid.as_deref()),
        f.and_then(|f| f.gid.as_deref()),
        hash_of(e),
    )
}

/// The one hook-reported change to `path`: waits for it, then two more
/// seconds for a second one.
fn one_change(ctx: &Ctx, path: &str) -> Result<Event> {
    let e = ctx
        .wait_event(hooked(path), settle())
        .with_context(|| format!("no file_change for {path}"))?;
    sleep(Duration::from_secs(2));
    let all = ctx.events_matching(hooked(path));
    ensure!(
        all.len() == 1,
        "{} file_change events for {path}: {:?}",
        all.len(),
        all.iter().map(summary).collect::<Vec<_>>()
    );
    Ok(e)
}

/// Runs a helper op that must succeed.
fn must(op: &str, path: &str, arg: Option<&str>) -> Result<OpRun> {
    let r = helper(op, path, arg)?;
    ensure!(
        r.code == 0,
        "helper fim-op {op} {path}: exit {}: {}",
        r.code,
        r.err
    );
    Ok(r)
}

/// An untagged root shell appends to a watched file: one finding, the
/// shell's entity, a non-empty chain.
fn untagged_writer_is_attributed(ctx: &Ctx) -> Result<()> {
    clean()?;
    let f = put("r/f-untagged", b"one\n")?;
    let d = begin(ctx, NO_RESCAN, &capture_watch())?;
    let (pid, code, err) = sh_in("/bin/sh", &format!("echo x >> {f}; exit 0"))?;
    ensure!(code == 0, "sh exited {code}: {err}");
    let exec = ctx
        .wait_event(|e| e.event.action == "exec" && pid_of(e) == Some(pid), EV)
        .context("no exec event for the shell")?;
    let e = one_change(ctx, &f)?;
    println!("change: {}", summary(&e));
    ensure!(
        rule_of(&e) == Some("fim.unexpected_change") && fim_of(&e).verdict == FimVerdict::Finding,
        "not an unexpected_change finding: {}",
        summary(&e)
    );
    let want = exec.process.as_ref().map(|p| &p.entity_id);
    let got = e.process.as_ref().map(|p| &p.entity_id);
    ensure!(
        got.is_some() && got == want,
        "writer {got:?}, the shell is {want:?}"
    );
    ensure!(
        e.lineage.as_ref().is_some_and(|l| !l.chain.is_empty()),
        "empty lineage.chain"
    );
    stop(d)?;
    clean()
}

/// A file staged outside every watch renamed over a name in `R` and over
/// the single watched file: one `rename` each with the new content's
/// hash; the new inode of the single file is then watched (a write to it
/// is reported); a rename of another name in its directory is discarded.
fn rename_over_tracks_new_inode(ctx: &Ctx) -> Result<()> {
    clean()?;
    let target = put("r/f-rename", b"old\n")?;
    let one = put("single-dir/one", b"old one\n")?;
    let other = put("single-dir/other", b"x\n")?;
    let d = begin(ctx, NO_RESCAN, &capture_watch())?;
    for (i, dst) in [&target, &one].into_iter().enumerate() {
        let src = stage(&format!("rename-src-{i}"));
        put(
            &format!("stage/rename-src-{i}"),
            format!("new {i}\n").as_bytes(),
        )?;
        let run = must("rename-over", dst, Some(&src))?;
        let e = one_change(ctx, dst)?;
        println!("rename over {dst}: {}", summary(&e));
        ensure!(fim_of(&e).op == FimOp::Rename, "op {:?}", fim_of(&e).op);
        ensure!(
            hash_of(&e) == run.sha256(),
            "sha256 {:?}, the file's is {:?}",
            hash_of(&e),
            run.sha256()
        );
    }
    let run = must("write", &one, None)?;
    let e = ctx
        .wait_event(|e| hooked(&one)(e) && hash_of(e) == run.sha256(), settle())
        .context("a write to the renamed-in inode was not reported")?;
    println!("write to the new inode: {}", summary(&e));

    let before = wait_fim(ctx, d.pid(), "settled", SOON, |f| f["hash_backlog"] == 0)?;
    let before = before["entries_discarded"].as_u64().unwrap_or(0);
    let moved = format!("{WORK}/single-dir/other-moved");
    fs::rename(&other, &moved)?;
    wait_fim(ctx, d.pid(), "entries_discarded raised", settle(), |f| {
        f["entries_discarded"].as_u64().unwrap_or(0) > before
    })?;
    let seen =
        ctx.events_matching(|e| is_file_change(e) && (path_of(e) == other || path_of(e) == moved));
    ensure!(
        seen.is_empty(),
        "an unwatched name was reported: {:?}",
        seen.iter().map(summary).collect::<Vec<_>>()
    );
    stop(d)?;
    clean()
}

/// A file, a directory and a file in that directory, made under `R`: one
/// change each, each naming its path.
fn create_in_watched_dir(ctx: &Ctx) -> Result<()> {
    clean()?;
    fs::create_dir_all(format!("{WORK}/r"))?;
    let d = begin(ctx, NO_RESCAN, &capture_watch())?;
    let file = r("new-file");
    let dir = r("new-dir");
    let inner = r("new-dir/inner");
    fs::write(&file, "made\n")?;
    fs::create_dir(&dir)?;
    fs::write(&inner, "made inside\n")?;
    for p in [&file, &dir, &inner] {
        let e = one_change(ctx, p)?;
        println!("create {p}: {}", summary(&e));
    }
    let unnamed = ctx.events_matching(|e| is_file_change(e) && path_of(e).is_empty());
    ensure!(
        unnamed.is_empty(),
        "file_change without a path: {:?}",
        unnamed.iter().map(summary).collect::<Vec<_>>()
    );
    stop(d)?;
    clean()
}

/// linPEAS A3: with no `active.toml`, the shipped default watch set
/// reports a new file at `path` under set `set`. `path`'s directory must
/// exist on the leg and `path` must not; the file is removed after.
fn default_watch_sees_new(ctx: &Ctx, path: &str, set: &str) -> Result<()> {
    clean()?;
    let dir = Path::new(path).parent().context("path has no parent")?;
    ensure!(dir.is_dir(), "{} missing on this leg", dir.display());
    ensure!(
        !Path::new(path).exists(),
        "{path} already exists; not overwriting it"
    );
    let t = Instant::now();
    let (d, _) = start(ctx, NO_RESCAN)?;
    println!("start scan of the default watch set: {:?}", t.elapsed());
    let run = (|| {
        fs::write(path, "# trueroot fim vmtest\n").with_context(|| format!("writing {path}"))?;
        let e = one_change(ctx, path)?;
        println!("create {path}: {}", summary(&e));
        ensure!(
            fim_of(&e).set == set,
            "set {:?}, want {set}",
            fim_of(&e).set
        );
        Ok(())
    })();
    let rm = match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {path}"))
        }
        _ => Ok(()),
    };
    stop(d)?;
    run?;
    rm?;
    clean()
}

fn default_watches_update_motd(ctx: &Ctx) -> Result<()> {
    default_watch_sees_new(ctx, "/etc/update-motd.d/99-trueroot-fim-lp", "init")
}

fn default_watches_local_bin(ctx: &Ctx) -> Result<()> {
    default_watch_sees_new(ctx, "/usr/local/bin/trueroot-fim-lp", "local-bin")
}

/// Web-runtime slice 2: a new PHP ini under `/etc/php` is reported under
/// set `php`. `/etc/php` is made for the run when the leg has no PHP, and
/// removed after only then.
fn default_watches_php_config(ctx: &Ctx) -> Result<()> {
    const DIR: &str = "/etc/php";
    let made = !Path::new(DIR).exists();
    if made {
        fs::create_dir(DIR).with_context(|| format!("creating {DIR}"))?;
    }
    let r = default_watch_sees_new(ctx, "/etc/php/trueroot-fim-lp.ini", "php");
    if made {
        fs::remove_dir_all(DIR).with_context(|| format!("removing {DIR}"))?;
    }
    r
}

/// A package manager run by an agent (tags AGENT and PKG_MANAGER) writes a
/// watched file: a finding by judge rule 3 (a tag other than PKG_MANAGER).
fn tagged_pkg_manager_is_finding(ctx: &Ctx) -> Result<()> {
    clean()?;
    install_fixtures()?;
    copy_exe("/bin/sh", LT_PMSH, 0o755)?;
    ctx.install_test_catalogue(&catalogue());
    let f = put("r/f-pm", b"one\n")?;
    let d = begin(ctx, NO_RESCAN, &capture_watch())?;
    let (_, code, err) = sh_in(AGENT, &format!("{LT_PMSH} -c 'echo x >> {f}'; exit $?"))?;
    ensure!(code == 0, "lt-agent running lt-pmsh exited {code}: {err}");
    let e = one_change(ctx, &f)?;
    let reason = e
        .lineage
        .as_ref()
        .and_then(|l| l.reason.clone())
        .unwrap_or_default();
    println!("change: {} reason={reason:?}", summary(&e));
    ensure!(
        fim_of(&e).verdict == FimVerdict::Finding
            && rule_of(&e) == Some("fim.unexpected_change")
            && reason.contains("carries the tag"),
        "not a rule-3 finding: {} reason={reason:?}",
        summary(&e)
    );
    stop(d)?;
    clean()
}

/// The default `pam-modules` set, moved below the work directory, over fake
/// modules: one that root's shell replaces by rename is a finding, one that a
/// package manager alone replaces is accepted.
fn pam_module_replaced(ctx: &Ctx) -> Result<()> {
    const DIR: &str = "usr/lib/x86_64-linux-gnu/security";
    clean()?;
    install_fixtures()?;
    copy_exe("/bin/sh", LT_PMSH, 0o755)?;
    ctx.install_test_catalogue(&catalogue());
    let by_hand = put(&format!("{DIR}/pam_byhand.so"), b"not a module\n")?;
    let by_pkg = put(&format!("{DIR}/pam_bypkg.so"), b"not a module\n")?;
    let shipped = include_str!("../../../trueroot/assets/fim.toml");
    let watch = shipped.replace("\"/", &format!("\"{WORK}/"));
    let d = begin(ctx, NO_RESCAN, &watch)?;

    let replace = |sh: &str, path: &str| -> Result<()> {
        let cmd = format!("echo replaced > {path}.new && mv {path}.new {path}; exit $?");
        let (_, code, err) = sh_in(sh, &cmd)?;
        ensure!(code == 0, "{sh} replacing {path} exited {code}: {err}");
        Ok(())
    };
    replace("/bin/sh", &by_hand)?;
    let e = one_change(ctx, &by_hand)?;
    println!("by hand: {}", summary(&e));
    ensure!(
        fim_of(&e).set == "pam-modules"
            && fim_of(&e).verdict == FimVerdict::Finding
            && rule_of(&e) == Some("fim.unexpected_change"),
        "a replaced module is not a finding: {}",
        summary(&e)
    );
    replace(LT_PMSH, &by_pkg)?;
    let e = one_change(ctx, &by_pkg)?;
    println!("by package manager: {}", summary(&e));
    ensure!(
        fim_of(&e).set == "pam-modules"
            && fim_of(&e).verdict != FimVerdict::Finding
            && rule_of(&e).is_none(),
        "a package manager's replacement is not accepted: {}",
        summary(&e)
    );
    stop(d)?;
    clean()
}

/// `chmod 0640` then `chown 1234:5678`: two changes carrying the values set,
/// each leaving the other attribute as it was.
fn setattr_values(ctx: &Ctx) -> Result<()> {
    clean()?;
    let f = put("r/f-attr", b"attr\n")?;
    fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    let d = begin(ctx, NO_RESCAN, &capture_watch())?;
    let field = |e: &Event, which: &str| -> Option<String> {
        let f = e.file.as_ref()?;
        match which {
            "mode" => f.mode.clone(),
            "uid" => f.uid.clone(),
            _ => f.gid.clone(),
        }
    };
    must("chmod", &f, Some("0640"))?;
    let first = one_change(ctx, &f)?;
    println!("chmod: {}", summary(&first));
    must("chown", &f, Some("1234:5678"))?;
    let second = ctx
        .wait_event(|e| hooked(&f)(e) && e.event.id != first.event.id, settle())
        .context("no file_change for the chown")?;
    println!("chown: {}", summary(&second));
    let want = [
        (&first, "mode", "0640"),
        (&first, "uid", "0"),
        (&first, "gid", "0"),
        (&second, "mode", "0640"),
        (&second, "uid", "1234"),
        (&second, "gid", "5678"),
    ];
    for (e, which, v) in want {
        ensure!(
            field(e, which).as_deref() == Some(v),
            "file.{which} is {:?}, want {v}: {}",
            field(e, which),
            summary(e)
        );
    }
    stop(d)?;
    clean()
}

/// A write-open that fails after the open hook ran (a FIFO with no reader,
/// `O_WRONLY | O_NONBLOCK`: `ENXIO` from the FIFO's own open): no change;
/// the open expires within `2 × fim_settle_ms + 5 s`; a write afterwards is
/// still reported. An open the hook never saw leaves `expired_opens` at 0:
/// that fails as "not exercised", not as a pass.
fn failed_open_does_not_stick(ctx: &Ctx) -> Result<()> {
    clean()?;
    fs::create_dir_all(format!("{WORK}/r"))?;
    let fifo = r("fifo");
    let c = std::ffi::CString::new(fifo.as_str())?;
    // SAFETY: a NUL-terminated path that outlives the call.
    ensure!(
        unsafe { libc::mkfifo(c.as_ptr(), 0o644) } == 0,
        "mkfifo {fifo}"
    );
    let w = put("r/f-write", b"one\n")?;
    let d = begin(ctx, NO_RESCAN, &capture_watch())?;
    let opened = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo);
    let errno = opened.as_ref().err().and_then(io::Error::raw_os_error);
    ensure!(errno == Some(libc::ENXIO), "opening the fifo: {opened:?}");
    let limit = Duration::from_millis(2 * 2000) + Duration::from_secs(5);
    let fim = wait_fim(ctx, d.pid(), "the failed open expired", limit, |f| {
        f["expired_opens"].as_u64() >= Some(1) && f["oldest_settle_ms"] == 0
    })
    .map_err(|e| {
        let last = ctx.status_json().map(|v| v["fim"].clone()).unwrap_or_default();
        if last["expired_opens"] == 0 {
            anyhow::anyhow!(
                "not exercised: expired_opens stayed 0, the hook did not see the fifo's open ({e:#})"
            )
        } else {
            e
        }
    })?;
    println!(
        "expired_opens={} oldest_settle_ms={}",
        fim["expired_opens"], fim["oldest_settle_ms"]
    );
    let run = must("write", &w, None)?;
    let e = one_change(ctx, &w)?;
    ensure!(hash_of(&e) == run.sha256(), "stale hash: {}", summary(&e));
    let at_fifo = ctx.events_matching(|e| is_file_change(e) && path_of(e) == fifo);
    ensure!(
        at_fifo.is_empty(),
        "the failed open was reported: {:?}",
        at_fifo.iter().map(summary).collect::<Vec<_>>()
    );
    stop(d)?;
    clean()
}

/// What one corpus op came to on this leg.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Got {
    Captured,
    Missed,
    StaleHash,
    Misattributed,
    Duplicated,
    NotRun,
}

/// Ops known not to be captured on a leg (`docs/limitations.md`,
/// "reconcile-only"): (op, legs, what the leg shows).
const RECONCILE_ONLY: &[(&str, &[&str], Got)] = &[];

/// The corpus: (op, file under `R`, needs a fresh file before the start).
const CORPUS: &[(&str, &str, bool)] = &[
    ("write", "f-write", true),
    ("truncate", "f-truncate", true),
    ("ftruncate", "f-ftruncate", true),
    ("otrunc", "f-otrunc", true),
    ("mmap-write", "f-mmap-write", true),
    ("rename-over", "f-rename-over", true),
    ("link", "f-link", false),
    ("symlink", "f-symlink", false),
    ("unlink", "f-unlink", true),
    ("chmod", "f-chmod", true),
    ("chown", "f-chown", true),
    ("setxattr", "f-setxattr", true),
    ("removexattr", "f-removexattr", true),
    ("fallocate", "f-fallocate", true),
    ("splice", "f-splice", true),
    ("sendfile", "f-sendfile", true),
    ("copy-file-range", "f-copy-file-range", true),
    ("io-uring-write", "f-io-uring-write", true),
    ("tmpfile-linkat", "f-tmpfile-linkat", false),
    ("fd-pass-write", "f-fd-pass-write", true),
];

/// `kernel.io_uring_disabled` (Linux 6.6; alma9 boots with 2, disabled for
/// all). Where it exists the scenario, as root, can lift it.
const IO_URING_DISABLED: &str = "/proc/sys/kernel/io_uring_disabled";

/// Whether `got` passes for `op` on `leg`. A refusal passes only where the
/// scenario cannot lift it: `io-uring-write` must run wherever
/// `uring_knob` (the `kernel.io_uring_disabled` knob exists).
fn corpus_ok(op: &str, got: Got, leg: &str, uring_knob: bool) -> bool {
    let known = RECONCILE_ONLY
        .iter()
        .any(|(o, legs, g)| *o == op && legs.contains(&leg) && *g == got);
    let refusal_ok = !(op == "io-uring-write" && uring_knob);
    got == Got::Captured || (got == Got::NotRun && refusal_ok) || known
}

/// `kernel.io_uring_disabled` set to 0 while this lives, where the knob
/// exists. [`UringLifted::restore`] puts back the value it found; drop does
/// too (best effort) if the scenario bails or panics first.
struct UringLifted(Option<String>);

impl UringLifted {
    fn new() -> Result<Self> {
        let Ok(was) = fs::read_to_string(IO_URING_DISABLED) else {
            return Ok(Self(None));
        };
        let was = was.trim().to_owned();
        fs::write(IO_URING_DISABLED, "0").context("lifting kernel.io_uring_disabled")?;
        Ok(Self(Some(was)))
    }

    fn restore(mut self) -> Result<()> {
        let Some(was) = self.0.take() else {
            return Ok(());
        };
        fs::write(IO_URING_DISABLED, &was).context("restoring kernel.io_uring_disabled")?;
        let now = fs::read_to_string(IO_URING_DISABLED)?;
        ensure!(
            now.trim() == was,
            "kernel.io_uring_disabled is {now:?}, not {was}"
        );
        println!("  kernel.io_uring_disabled restored to {was}");
        Ok(())
    }
}

impl Drop for UringLifted {
    fn drop(&mut self) {
        if let Some(was) = self.0.take() {
            let _ = fs::write(IO_URING_DISABLED, was);
        }
    }
}

/// Judges one op's run: its result and what was seen.
fn judge_op(ctx: &Ctx, path: &str, run: &OpRun) -> (Got, String) {
    let Ok(e) = ctx.wait_event(hooked(path), settle()) else {
        return (Got::Missed, "no file_change".into());
    };
    let seen = summary(&e);
    let opener = run
        .out
        .lines()
        .find_map(|l| l.strip_prefix("opener "))
        .and_then(|l| l.split_whitespace().next()?.parse().ok())
        .unwrap_or(run.pid);
    if pid_of(&e) != Some(opener) {
        return (Got::Misattributed, format!("{seen}; opener pid {opener}"));
    }
    if run.sha256().is_some() && hash_of(&e) != run.sha256() {
        return (Got::StaleHash, format!("{seen}; helper {:?}", run.sha256()));
    }
    (Got::Captured, seen)
}

/// Every helper op that the kernel performs is one change to its path,
/// attributed to the helper's process, with the content's hash. The
/// `held-fd-write` op (opened before the daemon started) is printed, never
/// judged: it is the stated limit of open-time attribution. `io-uring-write`
/// runs with `kernel.io_uring_disabled` lifted to 0 (alma9 boots with 2).
fn kf1_hook_corpus(ctx: &Ctx) -> Result<()> {
    clean()?;
    for (op, name, fresh) in CORPUS {
        if *fresh {
            put(&format!("r/{name}"), format!("initial {op}\n").as_bytes())?;
        }
    }
    put("r/f-held-fd-write", b"initial held\n")?;
    put("stage/rename-src", b"renamed in\n")?;
    put("stage/link-src", b"linked in\n")?;
    let rx = std::ffi::CString::new(r("f-removexattr"))?;
    // SAFETY: NUL-terminated strings and a buffer that outlive the call.
    let xattr_ok = unsafe {
        libc::setxattr(
            rx.as_ptr(),
            c"security.trueroot-fim".as_ptr(),
            c"x".as_ptr().cast(),
            1,
            0,
        )
    } == 0;
    let fifo = stage("go");
    let fc = std::ffi::CString::new(fifo.as_str())?;
    // SAFETY: as above.
    ensure!(
        unsafe { libc::mkfifo(fc.as_ptr(), 0o600) } == 0,
        "mkfifo {fifo}"
    );
    // Opened before the daemon starts: no open hook sees it.
    let held_path = r("f-held-fd-write");
    let mut held = Command::new(self_exe()?)
        .args(["helper", "fim-op", "held-fd-write", &held_path, &fifo])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning held-fd-write")?;
    let mut ready = [0u8; 6];
    held.stdout
        .as_mut()
        .context("held-fd-write stdout")?
        .read_exact(&mut ready)
        .context("held-fd-write never said ready")?;
    ensure!(&ready == b"ready\n", "held-fd-write said {ready:?}");

    let d = begin(ctx, NO_RESCAN, &capture_watch())?;
    let mut rows: Vec<(&str, Got, String)> = Vec::new();
    for (op, name, _) in CORPUS {
        let path = r(name);
        let arg = match *op {
            "rename-over" => Some(stage("rename-src")),
            "link" => Some(stage("link-src")),
            "symlink" => Some("f-write".to_owned()),
            _ => None,
        };
        if *op == "removexattr" && !xattr_ok {
            rows.push((op, Got::NotRun, "the fixture's setxattr was refused".into()));
            continue;
        }
        let run = if *op == "io-uring-write" {
            let lifted = UringLifted::new()?;
            let run = helper(op, &path, arg.as_deref());
            lifted.restore()?;
            run?
        } else {
            helper(op, &path, arg.as_deref())?
        };
        match run.code {
            0 => {
                let (got, seen) = judge_op(ctx, &path, &run);
                rows.push((op, got, seen));
            }
            3 => rows.push((op, Got::NotRun, run.err.clone())),
            c => bail!("helper fim-op {op} {path}: exit {c}: {}", run.err),
        }
    }
    let held_pid = held.id();
    fs::write(&fifo, b"g")?;
    let out = held.wait_with_output()?;
    ensure!(out.status.success(), "held-fd-write: {out:?}");
    let held_hash = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let held_seen = ctx
        .wait_event(hooked(&held_path), settle())
        .map_or("no file_change".to_owned(), |e| summary(&e));

    sleep(Duration::from_secs(2));
    for (op, got, seen) in rows.iter_mut() {
        let name = CORPUS.iter().find(|(o, ..)| o == op).map_or("", |c| c.1);
        let n = ctx.events_matching(hooked(&r(name))).len();
        if *got == Got::Captured && n > 1 {
            *got = Got::Duplicated;
            *seen = format!("{n} changes; first {seen}");
        }
    }

    let leg = ctx.distro.as_str();
    let uring_knob = Path::new(IO_URING_DISABLED).exists();
    println!("K-F1 corpus on {leg}:");
    let mut bad = Vec::new();
    for (op, got, seen) in &rows {
        println!("  {op:<16} {got:?}: {seen}");
        if !corpus_ok(op, *got, leg, uring_knob) {
            bad.push(format!("{op}: {got:?}"));
        }
    }
    println!(
        "  {:<16} (not judged): {held_seen}; helper pid {held_pid} {held_hash}",
        "held-fd-write"
    );
    stop(d)?;
    clean()?;
    ensure!(bad.is_empty(), "K-F1 corpus on {leg}: {bad:?}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_matches_whole_symbols() {
        let text = "ffffffff81000000 T security_file_free\n\
                    ffffffff81000010 t __fput.cold\n\
                    ima_file_free [ima]\n";
        assert!(lists(text, "security_file_free"));
        assert!(lists(text, "ima_file_free"));
        assert!(!lists(text, "__fput"), "a compiler-split part is not it");
        assert!(!lists(text, "security_file"));
        assert!(!lists(text, "security_file_release"));
    }

    #[test]
    fn io_uring_refusal_fails_where_the_scenario_can_lift_it() {
        for leg in ["alma9", "debian12"] {
            assert!(!corpus_ok("io-uring-write", Got::NotRun, leg, true));
            assert!(corpus_ok("io-uring-write", Got::NotRun, leg, false));
            assert!(corpus_ok("io-uring-write", Got::Captured, leg, true));
        }
        assert!(corpus_ok("splice", Got::NotRun, "alma9", true));
        assert!(!corpus_ok("write", Got::Missed, "alma9", false));
    }

    #[test]
    fn quiet_window_is_three_settles_with_floor() {
        assert_eq!(quiet_window(200), Duration::from_millis(600));
        assert_eq!(quiet_window(100), Duration::from_millis(500));
        assert_eq!(quiet_window(2000), Duration::from_millis(6000));
    }
}
