//! W2 scenarios: the antivirus scanner in the daemon.
//!
//! Nothing here is malware. The one rule matches a marker string written by
//! these tests, and every file the scenarios make lives under [`DIR`].

use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use trueroot::av::manager::TEST_CRASH_MARKER;
use trueroot::av::rules::{RuleStore, sha256_hex};
use trueroot_events::{Coverage, CoverageStatus, Effective, Event};

use super::coverage::{coverage, is_coverage};
use super::failure::ShippedUnit;
use super::lineage::{EV, command, copy_exe, show, write_exe};
use super::loader::{READY, fresh};
use super::{Scenario, T2_LEGS};
use crate::ctx::{CONFIG_PATH, Ctx, DaemonGuard, STATUS_PATH, in_time, with_window};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "av_exec_match_alerts_audit",
        distros: &[],
        run: av_exec_match_alerts_audit,
    },
    Scenario {
        name: "scanner_worker_crash_is_unscanned",
        distros: &[],
        run: scanner_worker_crash_is_unscanned,
    },
    Scenario {
        name: "av_oversize_is_skipped_not_clean",
        distros: &[],
        run: av_oversize_is_skipped_not_clean,
    },
    Scenario {
        name: "av_rule_store_not_scanned",
        distros: &[],
        run: av_rule_store_not_scanned,
    },
    Scenario {
        name: "av_repeat_hits_collapse",
        distros: &[],
        run: av_repeat_hits_collapse,
    },
    Scenario {
        name: "av_no_verdict_waits_userspace",
        distros: &[],
        run: av_no_verdict_waits_userspace,
    },
    Scenario {
        name: "av_script_interpreter_after_exit",
        distros: &[],
        run: av_script_interpreter_after_exit,
    },
    Scenario {
        name: "av_mmap_exec_denied_enforce",
        distros: T2_LEGS,
        run: av_mmap_exec_denied_enforce,
    },
    Scenario {
        name: "av_mmap_audit_default_allows",
        distros: &[],
        run: av_mmap_audit_default_allows,
    },
    Scenario {
        name: "av_mmap_hook_unresolved_fails_open",
        distros: T2_LEGS,
        run: av_mmap_hook_unresolved_fails_open,
    },
    Scenario {
        name: "av_mmap_hard_link_stays_denied",
        distros: T2_LEGS,
        run: av_mmap_hard_link_stays_denied,
    },
    Scenario {
        name: "av_deny_dead_entry_collected_at_start",
        distros: T2_LEGS,
        run: av_deny_dead_entry_collected_at_start,
    },
    Scenario {
        name: "av_rule_change_unreadable_at_first_is_seen",
        distros: T2_LEGS,
        run: av_rule_change_unreadable_at_first_is_seen,
    },
    Scenario {
        name: "av_denied_file_opens_once_rules_are_readable",
        distros: T2_LEGS,
        run: av_denied_file_opens_once_rules_are_readable,
    },
    Scenario {
        name: "av_off_hook_not_attached",
        distros: T2_LEGS,
        run: av_off_hook_not_attached,
    },
    Scenario {
        name: "av_holder_kill_reaches_every_mount",
        distros: &[],
        run: av_holder_kill_reaches_every_mount,
    },
    Scenario {
        name: "av_holder_on_an_overlay_needs_proof",
        distros: &[],
        run: av_holder_on_an_overlay_needs_proof,
    },
    Scenario {
        name: "av_overlay_holders_under_the_shipped_unit",
        distros: &[],
        run: av_overlay_holders_under_the_shipped_unit,
    },
    Scenario {
        name: "av_users_files_under_the_shipped_unit",
        distros: &[],
        run: av_users_files_under_the_shipped_unit,
    },
];

/// Every file these scenarios create is under here.
pub(super) const DIR: &str = "/var/lib/trueroot-avtest";
/// The daemon's default `state_dir`; its `sigs`, `av` and `quarantine` are
/// reset per run.
const STATE_DIR: &str = "/var/lib/trueroot";
/// What `fixtures/av/marker.yar` matches.
pub(super) const MARKER: &[u8] = b"TRUEROOT-AV-TEST-MARKER";
const RULES: &str = include_str!("../../fixtures/av/marker.yar");

fn remove_tree(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
    }
}

/// Removes the rule store and the copy of its manifest, which would name the
/// rule sets as missing.
pub(super) fn remove_sigs() -> Result<()> {
    let sigs = Path::new(STATE_DIR).join("sigs");
    remove_tree(&sigs)?;
    match fs::remove_file(RuleStore::copy_path(&sigs)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e).context("removing the copy"),
        _ => Ok(()),
    }
}

/// Clean slate, the marker rule imported, and a daemon whose scanner is
/// running. `extra_cfg` is appended to the config, `extra_args` to the
/// daemon's argv.
pub(super) fn av_begin(ctx: &Ctx, extra_cfg: &str, extra_args: &[&str]) -> Result<DaemonGuard> {
    let cfg = av_prepare(ctx, extra_cfg)?;
    av_start(ctx, &cfg, extra_args)
}

/// The first half of [`av_begin`]: everything but the daemon. Returns the
/// config. A scenario that needs files in place for the start sweep makes
/// them between this and [`av_start`]. `extra_cfg` may name its own
/// `av_watch_dirs`; otherwise only `DIR/watch` is watched.
pub(super) fn av_prepare(ctx: &Ctx, extra_cfg: &str) -> Result<String> {
    fresh()?;
    remove_tree(Path::new(DIR))?;
    // The quarantine store too: an item an earlier scenario stored for the
    // same path and content is found again and used instead of a new copy,
    // whatever this scenario's `quarantine_max_bytes` says.
    remove_sigs()?;
    for sub in ["av", "quarantine"] {
        remove_tree(&Path::new(STATE_DIR).join(sub))?;
    }
    fs::create_dir_all(Path::new(DIR).join("watch")).with_context(|| format!("creating {DIR}"))?;
    let watch = if extra_cfg.contains("av_watch_dirs") {
        String::new()
    } else {
        format!("av_watch_dirs = [\"{DIR}/watch\"]\n")
    };
    let cfg = format!("av_enabled = true\n{watch}{extra_cfg}");
    // `sigs add` reads the same config the daemon will.
    if let Some(dir) = Path::new(CONFIG_PATH).parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(CONFIG_PATH, &cfg).with_context(|| format!("writing {CONFIG_PATH}"))?;
    let rules = format!("{DIR}/marker.yar");
    fs::write(&rules, RULES).with_context(|| format!("writing {rules}"))?;
    let out = ctx.trueroot_cli(&["sigs", "add", &rules, "--licence", "MIT"]);
    ensure!(
        out.status.success(),
        "sigs add: {} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(cfg)
}

fn av_start(ctx: &Ctx, cfg: &str, extra_args: &[&str]) -> Result<DaemonGuard> {
    let d = ctx.start_daemon_with(cfg, extra_args);
    wait_scanning(ctx, d.pid())?;
    Ok(d)
}

/// Until the daemon `pid` is ready and its scanner runs.
pub(super) fn wait_scanning(ctx: &Ctx, pid: u32) -> Result<()> {
    ctx.wait_status(pid, READY)?;
    let deadline = Instant::now() + READY;
    loop {
        let status = ctx.status_json()?;
        if status["scanner"]["state"] == "running" {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "scanner not running within {READY:?}: {}",
                status["scanner"]
            );
        }
        sleep(Duration::from_millis(50));
    }
}

/// A copy of `/bin/true` with the marker appended, as `DIR/<name>/true`:
/// it keeps its file name because on NixOS it is a multi-call binary.
pub(super) fn marked_exe(name: &str) -> Result<PathBuf> {
    let path = format!("{DIR}/{name}/true");
    copy_exe("/bin/true", &path, 0o755)?;
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(MARKER))
        .with_context(|| format!("appending the marker to {path}"))?;
    Ok(path.into())
}

pub(super) fn is_av(e: &Event, action: &str, path: &Path) -> bool {
    e.event.action == action && e.file.as_ref().is_some_and(|f| Path::new(&f.path) == path)
}

fn av_exec_match_alerts_audit(ctx: &Ctx) -> Result<()> {
    let d = av_begin(ctx, "", &[])?;
    let exe = marked_exe("m1")?;
    let status = command(&[exe.to_str().context("path")?])
        .status()
        .with_context(|| format!("running {}", exe.display()))?;
    ensure!(status.success(), "audit changes nothing, yet: {status}");

    let e = ctx
        .wait_event(|e| is_av(e, "av_match", &exe), EV)
        .context("av_match for the marked executable")?;
    let shown = show(&e);
    let rule = e.rule.as_ref().context("av_match without a rule")?;
    ensure!(rule.ruleset.is_some(), "no rule.ruleset: {shown}");
    ensure!(rule.license.as_deref() == Some("MIT"), "licence: {shown}");
    ensure!(rule.author.is_some(), "no rule.author: {shown}");
    let file = e.file.as_ref().context("av_match without a file")?;
    ensure!(
        file.hash.as_ref().is_some_and(|h| h.sha256.len() == 64),
        "no file.hash.sha256: {shown}"
    );
    let lineage = e.lineage.as_ref().context("av_match without lineage")?;
    ensure!(!lineage.chain.is_empty(), "empty lineage.chain: {shown}");
    let trigger = lineage.scan.as_ref().and_then(|s| s.trigger.as_deref());
    ensure!(trigger == Some("exec"), "trigger: {shown}");
    let matches = ctx.events_matching(|e| is_av(e, "av_match", &exe));
    ensure!(matches.len() == 1, "{} av_match events", matches.len());

    let sandbox = &ctx.status_json()?["scanner"]["sandbox"];
    ensure!(sandbox["seccomp"] == true, "worker sandbox: {sandbox}");
    ensure!(sandbox["uid"] == 65534, "worker uid: {sandbox}");
    println!(
        "{}: scan worker uid {}, landlock ABI {}",
        ctx.distro, sandbox["uid"], sandbox["landlock_abi"]
    );
    drop(d);
    fresh()
}

/// How long a scanner event or a status change may take to appear.
const SOON: Duration = Duration::from_secs(30);

fn run_exe(exe: &Path) -> Result<()> {
    let status = command(&[exe.to_str().context("path")?])
        .status()
        .with_context(|| format!("running {}", exe.display()))?;
    ensure!(status.success(), "{}: {status}", exe.display());
    Ok(())
}

/// Polls `status.json` until `pred` holds for its `scanner` section.
fn wait_scanner(
    ctx: &Ctx,
    what: &str,
    pred: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value> {
    let deadline = Instant::now() + SOON;
    loop {
        let scanner = ctx.status_json()?["scanner"].take();
        if pred(&scanner) {
            return Ok(scanner);
        }
        ensure!(
            Instant::now() < deadline,
            "{what} not within {SOON:?}: {scanner}"
        );
        sleep(Duration::from_millis(50));
    }
}

/// The daemon's scan workers: its children running `scan-worker`.
pub(super) fn workers(daemon: u32) -> Result<Vec<i32>> {
    let mut pids = Vec::new();
    for entry in fs::read_dir("/proc").context("reading /proc")? {
        let name = entry?.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        // Gone between the listing and the read: not a worker any more.
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // The fields after the parenthesised name: state, then ppid.
        let ppid = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok());
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if ppid == Some(daemon) && cmdline.split(|&b| b == 0).any(|a| a == b"scan-worker") {
            pids.push(pid);
        }
    }
    Ok(pids)
}

fn signal(pids: &[i32], sig: libc::c_int) {
    for &pid in pids {
        // SAFETY: kill(2) on a pid just read from /proc; a pid that has
        // gone gives ESRCH, which is fine here.
        unsafe { libc::kill(pid, sig) };
    }
}

fn skip_reason(e: &Event) -> Option<&str> {
    e.lineage.as_ref()?.scan.as_ref()?.skip_reason.as_deref()
}

fn scan_of(e: &Event) -> Option<&trueroot_events::Scan> {
    e.lineage.as_ref()?.scan.as_ref()
}

fn degraded_events(ctx: &Ctx) -> usize {
    ctx.events_matching(|e| {
        is_coverage(e) && coverage(e).is_some_and(|c| c.status == CoverageStatus::Degraded)
    })
    .len()
}

/// The first heartbeat stamp later than `beat`; an error when none comes.
fn beat_after(ctx: &Ctx, beat: u64) -> Result<u64> {
    let deadline = Instant::now() + SOON;
    loop {
        let now = ctx.status_json()?["heartbeat_ns"].as_u64().unwrap_or(0);
        if now > beat {
            return Ok(now);
        }
        ensure!(Instant::now() < deadline, "heartbeat stood still at {beat}");
        sleep(Duration::from_millis(100));
    }
}

fn scanner_worker_crash_is_unscanned(ctx: &Ctx) -> Result<()> {
    let cfg = av_prepare(ctx, "av_strict_grace_s = 5\n")?;
    // The crash marker has to be the file's first bytes, so the file cannot
    // be a program; the start sweep finds it instead of an exec.
    let crasher = Path::new(DIR).join("watch/crasher");
    let mut body = TEST_CRASH_MARKER.to_vec();
    body.extend_from_slice(b"the rest of the file\n");
    fs::write(&crasher, body).with_context(|| format!("writing {}", crasher.display()))?;
    let d = av_start(ctx, &cfg, &["--test-av-crash-marker"])?;
    let beat = ctx.status_json()?["heartbeat_ns"].as_u64().unwrap_or(0);

    // The first try and the one retry, each on its own worker.
    wait_scanner(ctx, "two worker crashes", |s| {
        s["unscanned"]["worker_crash"] == 2
    })?;
    let skip = ctx
        .wait_event(|e| is_av(e, "av_skip", &crasher), EV)
        .context("av_skip for the file the worker died on")?;
    ensure!(
        skip_reason(&skip) == Some("worker_crash"),
        "skip reason: {}",
        show(&skip)
    );
    ctx.wait_event(
        |e| is_coverage(e) && coverage(e).is_some_and(|c| c.status == CoverageStatus::Degraded),
        EV,
    )
    .context("no degraded coverage event after the crashes")?;

    // The workers were replaced: the next file gets its verdict.
    let exe = marked_exe("m2")?;
    run_exe(&exe)?;
    ctx.wait_event(|e| is_av(e, "av_match", &exe), EV)
        .context("av_match after the crashes")?;
    let skips = ctx.events_matching(|e| is_av(e, "av_skip", &crasher));
    ensure!(skips.len() == 1, "{} av_skip events", skips.len());
    let matched = ctx.events_matching(|e| is_av(e, "av_match", &crasher));
    ensure!(matched.is_empty(), "the crasher matched: {matched:?}");
    let scanner = ctx.status_json()?["scanner"].take();
    ensure!(
        scanner["unscanned"]["worker_crash"] == 2 && scanner["state"] == "running",
        "after the crashes: {scanner}"
    );
    // The crashes can be over within one heartbeat; the next one must come.
    let later = beat_after(ctx, beat)?;

    let down = scanner_without_rule_files(ctx, &d, later);
    drop(d);
    // The store is broken now: with it no later daemon in the same VM could
    // start a worker.
    remove_sigs()?;
    down?;
    fresh()
}

/// Kills the workers and runs new programs: a scan is what notices a dead
/// worker. `tag` keeps the programs of two calls apart.
fn replace_workers(d: &DaemonGuard, tag: &str) -> Result<()> {
    signal(&workers(d.pid())?, libc::SIGKILL);
    for n in 1..=3 {
        let name = format!("{tag}{n}");
        let path = format!("{DIR}/{name}/true");
        copy_exe("/bin/true", &path, 0o755)?;
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut f| f.write_all(name.as_bytes()))?;
        run_exe(Path::new(&path))?;
    }
    Ok(())
}

/// The last part of [`scanner_worker_crash_is_unscanned`]. A rule file that
/// is gone, or does not hold what was imported, leaves a scanner that runs and
/// says so; one that does not compile leaves none. The caller clears the store. `beat` is the last heartbeat
/// seen.
fn scanner_without_rule_files(ctx: &Ctx, d: &DaemonGuard, beat: u64) -> Result<()> {
    let rule = Path::new(STATE_DIR).join("sigs/marker.yar");
    fs::remove_file(&rule).with_context(|| format!("removing {}", rule.display()))?;
    replace_workers(d, "gone")?;
    wait_scanner(ctx, "a scanner that names the missing rule file", |s| {
        s["rules_missing"] == serde_json::json!(["marker"])
    })?;
    // Longer than av_strict_grace_s: it does not go down after all.
    sleep(Duration::from_secs(7));
    let scanner = ctx.status_json()?["scanner"].take();
    ensure!(
        scanner["state"] == "running" && scanner["workers"].as_u64() >= Some(1),
        "without one rule file: {scanner}"
    );
    let out = ctx.trueroot_cli(&["status"]);
    let text = String::from_utf8_lossy(&out.stdout);
    ensure!(
        out.status.code() == Some(1) && text.contains("RULE FILES MISSING: marker"),
        "status with a rule file missing: {} {text}",
        out.status
    );
    let named = |c: &Coverage| {
        c.status == CoverageStatus::Degraded
            && c.tier_reasons
                .iter()
                .any(|r| r == "antivirus rule files missing: marker")
    };
    ctx.wait_event(|e| is_coverage(e) && coverage(e).is_some_and(named), EV)
        .context("no degraded coverage event that names the missing rule file")?;

    // The same for a file that holds something else. `remove` and `add` are how
    // an operator gets out of either.
    let marker = Path::new(DIR).join("marker.yar");
    let marker = marker.to_str().context("a path that is not UTF-8")?;
    let sigs = |args: &[&str]| -> Result<()> {
        let mut all = vec!["sigs"];
        all.extend(args);
        let out = ctx.trueroot_cli(&all);
        ensure!(
            out.status.success(),
            "sigs {args:?}: {} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(())
    };
    let whole = |s: &serde_json::Value| {
        s["state"] == "running" && s["rules_missing"].is_null() && s["rules_damaged"].is_null()
    };
    sigs(&["add", marker, "--licence", "MIT"])?;
    replace_workers(d, "again")?;
    wait_scanner(ctx, "a whole scanner after sigs add", whole)?;
    fs::write(&rule, "").with_context(|| format!("emptying {}", rule.display()))?;
    replace_workers(d, "cut")?;
    wait_scanner(ctx, "a scanner that names the damaged rule file", |s| {
        s["rules_damaged"] == serde_json::json!(["marker"]) && s["state"] == "running"
    })?;
    let out = ctx.trueroot_cli(&["status"]);
    let text = String::from_utf8_lossy(&out.stdout);
    ensure!(
        out.status.code() == Some(1) && text.contains("RULE FILES DAMAGED: marker"),
        "status with a rule file damaged: {} {text}",
        out.status
    );

    // No worker can start any more: the rules are as the manifest says and do
    // not compile, as for rules that only another version understands.
    let manifest = RuleStore::manifest_path(&Path::new(STATE_DIR).join("sigs"));
    let mut m: serde_json::Value = serde_json::from_slice(&fs::read(&manifest)?)?;
    m["sources"][0]["sha256"] = sha256_hex(b"not a rule").into();
    fs::write(&rule, "not a rule").with_context(|| format!("writing {}", rule.display()))?;
    fs::write(&manifest, m.to_string())
        .with_context(|| format!("writing {}", manifest.display()))?;
    let before = degraded_events(ctx);
    replace_workers(d, "plain")?;
    wait_scanner(ctx, "scanner down", |s| s["state"] == "down")?;
    let out = ctx.trueroot_cli(&["status"]);
    ensure!(
        out.status.code() == Some(1),
        "status with the scanner down: {}",
        out.status
    );
    let deadline = Instant::now() + EV;
    while degraded_events(ctx) <= before {
        ensure!(Instant::now() < deadline, "no degraded coverage while down");
        sleep(Duration::from_millis(100));
    }
    beat_after(ctx, beat)?;
    Ok(())
}

fn av_oversize_is_skipped_not_clean(ctx: &Ctx) -> Result<()> {
    let d = av_begin(ctx, "av_max_scan_bytes = 1048576\n", &[])?;
    let exe = marked_exe("big")?;
    fs::OpenOptions::new()
        .append(true)
        .open(&exe)
        .and_then(|mut f| f.write_all(&vec![0u8; 2 << 20]))
        .context("growing the executable past the limit")?;
    run_exe(&exe)?;

    let skip = ctx
        .wait_event(|e| is_av(e, "av_skip", &exe), EV)
        .context("av_skip for the oversize executable")?;
    ensure!(skip_reason(&skip) == Some("size"), "{}", show(&skip));
    let cov = ctx
        .wait_event(
            |e| is_coverage(e) && coverage(e).is_some_and(|c| c.skipped_by_size >= Some(1)),
            EV,
        )
        .context("no coverage event with skipped_by_size >= 1")?;
    ensure!(
        coverage(&cov).is_some_and(|c| c.scan_backlog.is_some()),
        "no scan_backlog: {}",
        show(&cov)
    );
    let matched = ctx.events_matching(|e| is_av(e, "av_match", &exe));
    ensure!(matched.is_empty(), "matched without a scan: {matched:?}");
    drop(d);
    fresh()
}

/// Answers every open of one file while it lives (fanotify), root's too, whom
/// no mode keeps out. The file itself does not change.
struct Gate {
    answer: Arc<AtomicU32>,
    asked: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Besides `FAN_ALLOW` and `FAN_DENY`: whoever opens the file waits.
const HOLD: u32 = 0;

impl Gate {
    fn on(path: &Path, answer: u32) -> Result<Self> {
        let flags = libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK;
        // SAFETY: plain syscall.
        let fd = unsafe { libc::fanotify_init(flags, libc::O_RDONLY as libc::c_uint) };
        ensure!(fd >= 0, "fanotify_init: {}", io::Error::last_os_error());
        // SAFETY: just made, and nobody else's.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let c = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: an open fanotify descriptor and a NUL-terminated path.
        let rc = unsafe {
            libc::fanotify_mark(
                fd.as_raw_fd(),
                libc::FAN_MARK_ADD,
                libc::FAN_OPEN_PERM,
                libc::AT_FDCWD,
                c.as_ptr(),
            )
        };
        ensure!(
            rc == 0,
            "fanotify_mark {}: {}",
            path.display(),
            io::Error::last_os_error()
        );
        let answer = Arc::new(AtomicU32::new(answer));
        let (asked, stop) = (
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let shared = (answer.clone(), asked.clone(), stop.clone());
        let thread = thread::spawn(move || gate_thread(&fd, &shared.0, &shared.1, &shared.2));
        Ok(Self {
            answer,
            asked,
            stop,
            thread: Some(thread),
        })
    }

    fn set(&self, answer: u32) {
        self.answer.store(answer, Ordering::SeqCst);
    }

    /// Waits until somebody has opened the file, or tried to.
    fn wait_asked(&self, what: &str) -> Result<()> {
        let deadline = Instant::now() + SOON;
        while self.asked.load(Ordering::SeqCst) == 0 {
            ensure!(Instant::now() < deadline, "{what} not within {SOON:?}");
            sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Closes `fd` at its end, which lets every open through.
fn gate_thread(fd: &OwnedFd, answer: &AtomicU32, asked: &AtomicU64, stop: &AtomicBool) {
    const PAUSE: Duration = Duration::from_millis(10);
    while !stop.load(Ordering::SeqCst) {
        // SAFETY: all zeroes is a valid value of this plain struct.
        let mut ev: libc::fanotify_event_metadata = unsafe { std::mem::zeroed() };
        let size = size_of_val(&ev);
        // SAFETY: `ev` is writable for `size` bytes, room for one event.
        let n = unsafe { libc::read(fd.as_raw_fd(), (&raw mut ev).cast(), size) };
        if usize::try_from(n) != Ok(size) || ev.fd < 0 {
            sleep(PAUSE);
            continue;
        }
        // SAFETY: the kernel opened it for this event.
        let opened = unsafe { OwnedFd::from_raw_fd(ev.fd) };
        asked.fetch_add(1, Ordering::SeqCst);
        let response = loop {
            match answer.load(Ordering::SeqCst) {
                HOLD if stop.load(Ordering::SeqCst) => break libc::FAN_ALLOW,
                HOLD => sleep(PAUSE),
                answer => break answer,
            }
        };
        let r = libc::fanotify_response {
            fd: opened.as_raw_fd(),
            response,
        };
        // SAFETY: `r` is a whole response.
        unsafe { libc::write(fd.as_raw_fd(), (&raw const r).cast(), size_of_val(&r)) };
    }
}

fn manifest() -> PathBuf {
    RuleStore::manifest_path(&Path::new(STATE_DIR).join("sigs"))
}

/// Whether the kernel refuses an executable mapping of `path`.
fn refused(path: &Path) -> Result<bool> {
    match map_file(path, libc::PROT_READ | libc::PROT_EXEC) {
        Ok(()) => Ok(false),
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => Ok(true),
        Err(e) => Err(e).with_context(|| format!("mapping {}", path.display())),
    }
}

/// A daemon that denies a file of the watch directory, which stays there as
/// the quarantine has no room, and the rules epoch it goes by.
fn denied_by_the_marker_rule(ctx: &Ctx) -> Result<(DaemonGuard, PathBuf, u64)> {
    let cfg = av_prepare(ctx, ENFORCE_NO_ROOM)?;
    let bait = bait()?;
    let d = av_start(ctx, &cfg, &[])?;
    let s = wait_scanner(ctx, "a deny entry", |s| s["deny_entries"] == 1)?;
    ensure!(refused(&bait)?, "a denied file can be mapped");
    Ok((d, bait, s["rules_epoch"].as_u64().context("rules_epoch")?))
}

fn remove_the_marker_rule(ctx: &Ctx) -> Result<()> {
    let out = ctx.trueroot_cli(&["sigs", "remove", "marker"]);
    ensure!(
        out.status.success(),
        "sigs remove: {} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

/// The file is let go without anybody asking for it.
fn let_go(ctx: &Ctx, bait: &Path) -> Result<()> {
    let since = Instant::now();
    let s = wait_scanner(ctx, "no deny entry", |s| s["deny_entries"] == 0)?;
    println!("let go after {:?}: {s}", since.elapsed());
    ensure!(!refused(bait)?, "still refused without a deny entry");
    Ok(())
}

/// The rules change, and the daemon may not read the manifest when it looks.
/// It keeps the old ones, and takes the new ones once it may.
fn av_rule_change_unreadable_at_first_is_seen(ctx: &Ctx) -> Result<()> {
    let (d, bait, old) = denied_by_the_marker_rule(ctx)?;
    // Stopped, so that it cannot look between the change and the gate.
    let pid = [i32::try_from(d.pid())?];
    signal(&pid, libc::SIGSTOP);
    let gate = remove_the_marker_rule(ctx).and_then(|()| Gate::on(&manifest(), libc::FAN_DENY));
    signal(&pid, libc::SIGCONT);
    let gate = gate?;
    gate.wait_asked("a look at the new manifest")?;
    sleep(Duration::from_secs(4));
    let s = ctx.status_json()?["scanner"].take();
    println!("unreadable: {s}");
    ensure!(
        s["rules_epoch"] == old && s["state"] == "running",
        "want the old rules in use: {s}"
    );
    ensure!(refused(&bait)?, "let go by rules nobody could read");

    gate.set(libc::FAN_ALLOW);
    wait_scanner(ctx, "the new rules", |s| {
        s["rules_epoch"].as_u64() > Some(old)
    })?;
    let_go(ctx, &bait)?;
    drop(d);
    fresh()
}

/// The new rules are in use, but the store cannot be read when a scan finds
/// the denied file clean: it stays denied, as nothing shows that the rules are
/// still those. It is let go once the store can be read.
fn av_denied_file_opens_once_rules_are_readable(ctx: &Ctx) -> Result<()> {
    let (d, bait, old) = denied_by_the_marker_rule(ctx)?;
    // The marker rule and those that the binary brings along.
    let rules = ctx.status_json()?["scanner"]["rules"]
        .as_u64()
        .context("rules")?;
    // Holds the scan that the change of the rules asks for.
    let scan = Gate::on(&bait, HOLD)?;
    remove_the_marker_rule(ctx)?;
    scan.wait_asked("a scan after the change")?;
    wait_scanner(ctx, "workers with the new rules", |s| {
        s["rules_epoch"].as_u64() > Some(old)
            && s["rules"].as_u64() == rules.checked_sub(1)
            && s["workers"] == 2
    })?;
    let store = Gate::on(&manifest(), libc::FAN_DENY)?;
    drop(scan);
    let skip = ctx
        .wait_event(|e| is_av(e, "av_skip", &bait), SOON)
        .context("av_skip for the file whose rules cannot be read")?;
    ensure!(
        skip_reason(&skip) == Some("io_error"),
        "skip reason: {}",
        show(&skip)
    );
    sleep(Duration::from_secs(3));
    let s = ctx.status_json()?["scanner"].take();
    println!("unreadable: {s}");
    ensure!(
        s["unscanned"]["io_error"] == 1 && s["deny_entries"] == 1,
        "want one skip and the entry kept: {s}"
    );
    ensure!(refused(&bait)?, "let go without a look at the rules");

    store.set(libc::FAN_ALLOW);
    let_go(ctx, &bait)?;
    let skips = ctx.events_matching(|e| is_av(e, "av_skip", &bait));
    ensure!(skips.len() == 1, "{} av_skip events", skips.len());
    drop(d);
    fresh()
}

fn av_rule_store_not_scanned(ctx: &Ctx) -> Result<()> {
    let sigs = Path::new(STATE_DIR).join("sigs");
    let cfg = av_prepare(
        ctx,
        &format!(
            "av_sweep_interval_s = 60\nav_watch_dirs = [\"{DIR}/watch\", \"{}\"]\n",
            sigs.display()
        ),
    )?;
    // The imported rule file holds the marker; so does this one.
    let bait = Path::new(DIR).join("watch/bait");
    fs::write(&bait, MARKER).with_context(|| format!("writing {}", bait.display()))?;
    let d = av_start(ctx, &cfg, &[])?;

    let e = ctx
        .wait_event(|e| is_av(e, "av_match", &bait), SOON)
        .context("av_match for the file in the watch directory")?;
    let trigger = scan_of(&e).and_then(|s| s.trigger.as_deref());
    ensure!(trigger == Some("sweep"), "trigger: {}", show(&e));
    ensure!(e.process.is_none(), "a sweep has no process: {}", show(&e));
    // Let the sweep finish with whatever else it found.
    wait_scanner(ctx, "an empty backlog", |s| s["backlog"] == 0)?;
    sleep(Duration::from_secs(2));
    let own = ctx.events_matching(|e| {
        e.event.action.starts_with("av_")
            && e.file
                .as_ref()
                .is_some_and(|f| Path::new(&f.path).starts_with(&sigs))
    });
    ensure!(own.is_empty(), "the rule store was scanned: {own:?}");
    drop(d);
    fresh()
}

/// The dedup interval starts at the first exec (`av/dedup.rs`, `interval_start`),
/// so the wait for its `av_match` and the 349-exec storm must both fit inside
/// it for the repeats to make one summary. The storm took 0.30-0.57 s on the
/// Lima legs and 1.54 s on nixos in the 2026-12-02 baseline; 4 s is the
/// smallest whole number of seconds at least twice the slowest. A host that
/// needs more gets a longer interval ([`with_window`]).
const REPEAT_INTERVAL: Duration = Duration::from_secs(4);

fn av_repeat_hits_collapse(ctx: &Ctx) -> Result<()> {
    with_window(REPEAT_INTERVAL, |every| repeat_hits_collapse(ctx, every))
}

fn repeat_hits_collapse(ctx: &Ctx, every: Duration) -> Result<()> {
    let cfg = format!("av_dedup_interval_s = {}\n", every.as_secs());
    let d = av_begin(ctx, &cfg, &[])?;
    let exe = marked_exe("again")?;
    let first = Instant::now();
    run_exe(&exe)?;
    ctx.wait_event(|e| is_av(e, "av_match", &exe), EV)
        .context("av_match for the first exec")?;
    let start = Instant::now();
    for _ in 0..349 {
        run_exe(&exe)?;
    }
    println!("349 execs in {:?}", start.elapsed());
    println!("first exec to last repeat: {:?}", first.elapsed());
    // The other half is for the daemon, which counts an exec after it ran.
    in_time(first, every / 2)?;

    let is_summary = |e: &Event| scan_of(e).is_some_and(|s| s.repeat_count.is_some());
    let summary = ctx
        .wait_event(
            |e| is_av(e, "av_hit", &exe) && is_summary(e),
            2 * every + Duration::from_secs(10),
        )
        .context("no av_hit summary")?;
    let hits = ctx.events_matching(|e| is_av(e, "av_hit", &exe));
    ensure!(hits.len() == 2, "{} av_hit events: {hits:?}", hits.len());
    ensure!(!is_summary(&hits[0]), "the first hit: {}", show(&hits[0]));
    let scan = scan_of(&summary).context("summary without scan")?;
    ensure!(scan.repeat_count == Some(348), "{}", show(&summary));
    ensure!(
        scan.first_event_id == Some(hits[0].event.id),
        "first_event_id: {}",
        show(&summary)
    );
    let matches = ctx.events_matching(|e| is_av(e, "av_match", &exe));
    ensure!(matches.len() == 1, "{} av_match events", matches.len());
    drop(d);
    fresh()
}

/// K-AV-7, first half: with nobody to give a verdict, exec does not wait.
fn av_no_verdict_waits_userspace(ctx: &Ctx) -> Result<()> {
    let mut d = av_begin(ctx, "", &[])?;
    let path = format!("{DIR}/unscanned/true");
    copy_exe("/bin/true", &path, 0o755)?;
    let stopped = workers(d.pid())?;
    ensure!(!stopped.is_empty(), "the daemon has no scan workers");
    signal(&stopped, libc::SIGSTOP);
    signal(&[d.pid() as i32], libc::SIGSTOP);

    let mut slowest = Duration::ZERO;
    let run = (0..100).try_for_each(|_| {
        let start = Instant::now();
        run_exe(Path::new(&path))?;
        slowest = slowest.max(start.elapsed());
        Ok::<(), anyhow::Error>(())
    });
    // Stopped workers outlive a killed daemon unless they are ended too.
    d.sigkill();
    signal(&stopped, libc::SIGKILL);
    run?;
    println!("slowest of 100 execs with the scanner stopped: {slowest:?}");
    ensure!(
        slowest < Duration::from_secs(1),
        "an exec waited {slowest:?}"
    );
    fresh()
}

/// Issue #49: a `#!` script's process is gone before the scanner opens its
/// interpreter, as run-parts' motd scripts are at boot. The interpreter is
/// opened by its own path (argv[0]) and scanned, not skipped as
/// `unresolved` under the script's path.
fn av_script_interpreter_after_exit(ctx: &Ctx) -> Result<()> {
    let d = av_begin(ctx, "", &[])?;
    let interp = marked_exe("interp")?;
    let script = PathBuf::from(format!("{DIR}/interp/script"));
    write_exe(
        script.to_str().context("path")?,
        &format!("#!{}\n", interp.display()),
    )?;
    // With the daemon stopped the script runs and exits before anything
    // can open /proc/<tgid>/exe.
    signal(&[d.pid() as i32], libc::SIGSTOP);
    let run = run_exe(&script);
    signal(&[d.pid() as i32], libc::SIGCONT);
    run?;

    let skipped = |e: &Event| is_av(e, "av_skip", &interp) || is_av(e, "av_skip", &script);
    let e = ctx
        .wait_event(|e| is_av(e, "av_match", &interp) || skipped(e), EV)
        .context("av_match for the interpreter under its own path")?;
    ensure!(!skipped(&e), "skipped: {}", show(&e));
    let trigger = scan_of(&e).and_then(|s| s.trigger.as_deref());
    ensure!(trigger == Some("exec"), "trigger: {}", show(&e));
    let skips = ctx.events_matching(skipped);
    ensure!(skips.is_empty(), "skipped: {skips:?}");
    drop(d);
    fresh()
}

/// The loader's name for the `mmap_file` hook.
const MMAP_HOOK: &str = "av_mmap_file";
/// Enforce mode with a quarantine store too small for any file: the match
/// writes the deny entry, the quarantine fails, and the file stays where
/// it is with the change time the scan saw. (A quarantine that succeeds
/// removes the name, and with it the entry.)
const ENFORCE_NO_ROOM: &str =
    "av_mode = \"enforce\"\nenforce_enabled = true\nquarantine_max_bytes = 1\n";

/// Maps the first page of `path` privately with `prot` and unmaps it.
fn map_file(path: &Path, prot: libc::c_int) -> io::Result<()> {
    let f = fs::File::open(path)?;
    // SAFETY: a new private mapping of an open file at an address the
    // kernel picks; nothing else refers to it.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            prot,
            libc::MAP_PRIVATE,
            f.as_raw_fd(),
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the mapping made above, never read.
    unsafe { libc::munmap(p, 4096) };
    Ok(())
}

/// A file holding the marker in the watch directory, for the start sweep.
fn bait() -> Result<PathBuf> {
    let bait = Path::new(DIR).join("watch/libbait.so");
    fs::write(&bait, MARKER).with_context(|| format!("writing {}", bait.display()))?;
    Ok(bait)
}

fn hooks(status: &serde_json::Value, list: &str) -> Vec<String> {
    status[list]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|h| h.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The kernel's `av_hit` for an executable mapping of the file with inode
/// `ino` by this process.
fn is_mmap_hit(e: &Event, ino: u64) -> bool {
    e.event.action == "av_hit"
        && e.file
            .as_ref()
            .is_some_and(|f| f.inode.as_deref() == Some(ino.to_string().as_str()))
        && e.process
            .as_ref()
            .is_some_and(|p| p.pid == std::process::id())
}

/// W2 Task 18: a file in the deny table cannot be mapped executable in
/// enforce mode, can still be mapped readable, and each refusal is an
/// `av_hit`. After a restart in audit mode the entry (the map is pinned)
/// reports and no longer refuses. A quarantine that succeeds removes it.
fn av_mmap_exec_denied_enforce(ctx: &Ctx) -> Result<()> {
    let cfg = av_prepare(ctx, ENFORCE_NO_ROOM)?;
    let bait = bait()?;
    let ino = fs::metadata(&bait)?.ino();
    let d = av_start(ctx, &cfg, &[])?;
    let attached = hooks(&ctx.status_json()?, "hooks_attached");
    ensure!(
        attached.iter().any(|h| h == MMAP_HOOK),
        "{MMAP_HOOK} not attached: {attached:?}"
    );
    // In enforce mode a match is reported with its response.
    let e = ctx
        .wait_event(|e| is_av(e, "av_quarantine", &bait), SOON)
        .context("av_quarantine for the file in the watch directory")?;
    ensure!(
        scan_of(&e).is_some_and(|s| s.quarantine_error.is_some()),
        "a quarantine with no room: {}",
        show(&e)
    );
    // Every scanner event so far, for the log: the daemon's own binary
    // holds the marker and is scanned when it starts a worker.
    for e in ctx.events_matching(|e| e.event.action.starts_with("av_")) {
        println!("{}", show(&e));
    }
    // The file's entry and no other: none for the daemon's own binary.
    wait_scanner(ctx, "a deny entry", |s| s["deny_entries"] == 1)?;

    let denied = map_file(&bait, libc::PROT_READ | libc::PROT_EXEC);
    ensure!(
        denied.as_ref().err().and_then(io::Error::raw_os_error) == Some(libc::EACCES),
        "an executable mapping of a denied file: {denied:?} (want EACCES)"
    );
    map_file(&bait, libc::PROT_READ).context("a readable mapping is not the hook's business")?;
    let e = ctx
        .wait_event(|e| is_mmap_hit(e, ino), EV)
        .context("av_hit for the refused mapping")?;
    let shown = show(&e);
    let lineage = e.lineage.as_ref().context("av_hit without lineage")?;
    ensure!(
        lineage.reason.as_deref() == Some("known_bad_mmap"),
        "reason: {shown}"
    );
    ensure!(
        lineage.effective == Some(Effective::Denied),
        "effective: {shown}"
    );
    let trigger = scan_of(&e).and_then(|s| s.trigger.as_deref());
    ensure!(trigger == Some("hit"), "trigger: {shown}");
    ensure!(
        e.event.outcome.as_deref() == Some("failure"),
        "outcome: {shown}"
    );

    // The same pinned table under a daemon configured for audit.
    drop(d);
    let cfg = cfg.replace("av_mode = \"enforce\"\n", "");
    let d = av_start(ctx, &cfg, &[])?;
    wait_scanner(ctx, "the pinned deny entry", |s| s["deny_entries"] == 1)?;
    // Past the kernel's report interval for the entry.
    sleep(Duration::from_millis(1500));
    map_file(&bait, libc::PROT_READ | libc::PROT_EXEC)
        .context("audit mode refused an executable mapping")?;
    let e = ctx
        .wait_event(|e| is_mmap_hit(e, ino), EV)
        .context("av_hit for the audited mapping")?;
    ensure!(
        e.lineage.as_ref().and_then(|l| l.effective) == Some(Effective::Audit),
        "effective: {}",
        show(&e)
    );

    // Enforce with room: the quarantine takes the file's only name and the
    // entry goes with it, so the pinned table is empty for the next daemon.
    drop(d);
    let cfg = cfg.replace("quarantine_max_bytes = 1\n", "av_mode = \"enforce\"\n");
    let d = av_start(ctx, &cfg, &[])?;
    ctx.wait_event(
        |e| {
            is_av(e, "av_quarantine", &bait)
                && scan_of(e).is_some_and(|s| s.quarantine_id.is_some())
        },
        SOON,
    )
    .context("av_quarantine with room")?;
    wait_scanner(ctx, "no deny entry after the quarantine", |s| {
        s["deny_entries"] == 0
    })?;
    ensure!(!bait.exists(), "{} is still there", bait.display());
    drop(d);
    fresh()
}

/// The shipped default (audit): a match writes no deny entry, so nothing
/// is refused and the kernel reports nothing, with the hook attached
/// (T2) or not.
fn av_mmap_audit_default_allows(ctx: &Ctx) -> Result<()> {
    let cfg = av_prepare(ctx, "")?;
    let bait = bait()?;
    let ino = fs::metadata(&bait)?.ino();
    let d = av_start(ctx, &cfg, &[])?;
    if T2_LEGS.contains(&ctx.distro.as_str()) {
        let status = ctx.status_json()?;
        let attached = hooks(&status, "hooks_attached");
        ensure!(
            attached.iter().any(|h| h == MMAP_HOOK),
            "{MMAP_HOOK} not attached: {attached:?}; failed {}",
            status["hooks_failed"]
        );
    }
    ctx.wait_event(|e| is_av(e, "av_match", &bait), SOON)
        .context("av_match for the file in the watch directory")?;
    wait_scanner(ctx, "an empty backlog", |s| s["backlog"] == 0)?;
    let entries = ctx.status_json()?["scanner"]["deny_entries"].take();
    ensure!(entries == 0, "audit wrote {entries} deny entries");
    map_file(&bait, libc::PROT_READ | libc::PROT_EXEC)
        .context("audit mode refused an executable mapping")?;
    sleep(Duration::from_secs(2));
    let hits = ctx.events_matching(|e| is_mmap_hit(e, ino));
    ensure!(hits.is_empty(), "av_hit with no deny entry: {hits:?}");
    drop(d);
    fresh()
}

/// Failure table: where the kernel does not give what the hook reads, the
/// hook is not attached. The tier stays T2, the hook is in `hooks_failed`
/// with the reason, the scanner still matches, and nothing is refused,
/// even in enforce mode.
fn av_mmap_hook_unresolved_fails_open(ctx: &Ctx) -> Result<()> {
    const GLOBAL: &str = "OFF_INODE_SIZE";
    let cfg = av_prepare(ctx, ENFORCE_NO_ROOM)?;
    let bait = bait()?;
    let d = av_start(ctx, &cfg, &["--test-unresolve-offset", GLOBAL])?;
    let status = ctx.status_json()?;
    ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
    ensure!(
        status["hooks_failed"] == serde_json::json!([MMAP_HOOK]),
        "hooks_failed {}",
        status["hooks_failed"]
    );
    let reasons = hooks(&status, "reasons");
    ensure!(
        reasons.iter().any(|r| r.contains(MMAP_HOOK)
            && r.contains(GLOBAL)
            && r.contains("is not attached (tier unchanged)")),
        "no reason for {MMAP_HOOK}: {reasons:?}"
    );
    // The scanner still reports the match, with its failed quarantine.
    ctx.wait_event(|e| is_av(e, "av_quarantine", &bait), SOON)
        .context("av_quarantine with the hook unattached")?;
    wait_scanner(ctx, "an empty backlog", |s| s["backlog"] == 0)?;
    let entries = ctx.status_json()?["scanner"]["deny_entries"].take();
    ensure!(entries == 0, "{entries} deny entries with no hook");
    map_file(&bait, libc::PROT_READ | libc::PROT_EXEC)
        .context("an executable mapping was refused with the hook unattached")?;
    drop(d);
    fresh()
}

/// W2 O-4: with the antivirus off (the default) the `av` group is not
/// attached. That is a setting, not a failure: the hook is in neither
/// list, no reason names it, there is no scanner section, and `trueroot
/// status` says the antivirus is disabled.
fn av_off_hook_not_attached(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let d = ctx.start_daemon("");
    let status = ctx.wait_status(d.pid(), READY)?;
    ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
    for list in ["hooks_attached", "hooks_failed"] {
        let names = hooks(&status, list);
        ensure!(
            !names.iter().any(|h| h == MMAP_HOOK),
            "{MMAP_HOOK} in {list} with the antivirus off: {names:?}"
        );
    }
    let reasons = hooks(&status, "reasons");
    ensure!(
        !reasons.iter().any(|r| r.contains(MMAP_HOOK)),
        "a reason names {MMAP_HOOK}: {reasons:?}"
    );
    ensure!(
        status["scanner"].is_null(),
        "a scanner section with the antivirus off: {}",
        status["scanner"]
    );
    let out = ctx.trueroot_cli(&["status"]);
    let text = String::from_utf8_lossy(&out.stdout);
    ensure!(
        text.contains("antivirus: disabled (av_enabled = false)"),
        "status does not say the antivirus is off:\n{text}"
    );
    drop(d);
    fresh()
}

/// Hard-link cover: a known-bad file with two names. The scanner
/// quarantines the name it scanned (the one in the watch directory) and
/// keeps the deny entry, because the inode lives on under its other name.
/// That name must still be refused an executable mapping.
///
/// Taking the scanned name away changes the inode's change time, and the
/// kernel matches an entry on the change time it holds: an entry left as
/// the scan wrote it is in the table and matches nothing.
fn av_mmap_hard_link_stays_denied(ctx: &Ctx) -> Result<()> {
    let cfg = av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    let scanned = Path::new(DIR).join("watch/libtwin.so");
    let mut body = MARKER.to_vec();
    body.extend_from_slice(b" with two names");
    fs::write(&scanned, body).with_context(|| format!("writing {}", scanned.display()))?;
    // The other name is outside the watch directory: nothing scans it.
    let kept = Path::new(DIR).join("kept/libtwin.so");
    fs::create_dir_all(Path::new(DIR).join("kept"))?;
    fs::hard_link(&scanned, &kept)
        .with_context(|| format!("linking {} to {}", kept.display(), scanned.display()))?;
    let md = fs::metadata(&kept)?;
    ensure!(md.nlink() == 2, "{} links (want 2)", md.nlink());
    let ino = md.ino();

    let d = av_start(ctx, &cfg, &[])?;
    let attached = hooks(&ctx.status_json()?, "hooks_attached");
    ensure!(
        attached.iter().any(|h| h == MMAP_HOOK),
        "{MMAP_HOOK} not attached: {attached:?}"
    );
    let e = ctx
        .wait_event(|e| is_av(e, "av_quarantine", &scanned), SOON)
        .context("av_quarantine for the name in the watch directory")?;
    ensure!(
        scan_of(&e).is_some_and(|s| s.quarantine_id.is_some() && s.quarantine_error.is_none()),
        "the quarantine of the scanned name: {}",
        show(&e)
    );
    ensure!(!scanned.exists(), "{} is still there", scanned.display());
    let md = fs::metadata(&kept).with_context(|| format!("{} is gone", kept.display()))?;
    ensure!(
        (md.ino(), md.nlink()) == (ino, 1),
        "the other name: inode {} with {} links (want {ino} with 1)",
        md.ino(),
        md.nlink()
    );
    // The entry stays for the name that is left.
    wait_scanner(ctx, "the deny entry kept for the other name", |s| {
        s["deny_entries"] == 1
    })?;

    let denied = map_file(&kept, libc::PROT_READ | libc::PROT_EXEC);
    ensure!(
        denied.as_ref().err().and_then(io::Error::raw_os_error) == Some(libc::EACCES),
        "an executable mapping of the other name of a quarantined file: {denied:?} (want EACCES)"
    );
    map_file(&kept, libc::PROT_READ).context("a readable mapping is not the hook's business")?;
    let e = ctx
        .wait_event(|e| is_mmap_hit(e, ino), EV)
        .context("av_hit for the refused mapping of the other name")?;
    ensure!(
        e.lineage.as_ref().and_then(|l| l.effective) == Some(Effective::Denied),
        "effective: {}",
        show(&e)
    );
    drop(d);
    fresh()
}

/// A marked file named `name` in the watch directory with a second name
/// in `DIR/kept`, which nothing scans. Returns (scanned name, kept name).
fn twin(name: &str) -> Result<(PathBuf, PathBuf)> {
    let scanned = Path::new(DIR).join("watch").join(name);
    let mut body = MARKER.to_vec();
    body.extend_from_slice(name.as_bytes());
    fs::write(&scanned, body).with_context(|| format!("writing {}", scanned.display()))?;
    let kept = Path::new(DIR).join("kept").join(name);
    fs::create_dir_all(Path::new(DIR).join("kept"))?;
    fs::hard_link(&scanned, &kept)
        .with_context(|| format!("linking {} to {}", kept.display(), scanned.display()))?;
    Ok((scanned, kept))
}

/// The deny table is pinned and its entries are kept for a file's other
/// names, so an entry outlives the daemon and can outlive its file. At
/// start the daemon removes the entries whose file is gone and keeps the
/// ones whose file is still there: of two quarantined files with a second
/// name each, one loses that name while no daemon runs. Its entry goes;
/// the other file's entry stays and still refuses.
fn av_deny_dead_entry_collected_at_start(ctx: &Ctx) -> Result<()> {
    let cfg = av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    let (gone_scanned, gone_kept) = twin("libgone.so")?;
    let (live_scanned, live_kept) = twin("liblive.so")?;
    let d = av_start(ctx, &cfg, &[])?;
    for scanned in [&gone_scanned, &live_scanned] {
        let e = ctx
            .wait_event(|e| is_av(e, "av_quarantine", scanned), SOON)
            .with_context(|| format!("av_quarantine for {}", scanned.display()))?;
        ensure!(
            scan_of(&e).is_some_and(|s| s.quarantine_id.is_some() && s.quarantine_error.is_none()),
            "the quarantine of {}: {}",
            scanned.display(),
            show(&e)
        );
    }
    wait_scanner(ctx, "an entry for each file's other name", |s| {
        s["deny_entries"] == 2
    })?;
    drop(d);

    // No daemon runs: the last name of one file goes, and its inode with it.
    fs::remove_file(&gone_kept).with_context(|| format!("removing {}", gone_kept.display()))?;
    let d = av_start(ctx, &cfg, &[])?;
    wait_scanner(ctx, "the entry of the removed file collected", |s| {
        s["deny_entries"] == 1
    })?;
    let denied = map_file(&live_kept, libc::PROT_READ | libc::PROT_EXEC);
    ensure!(
        denied.as_ref().err().and_then(io::Error::raw_os_error) == Some(libc::EACCES),
        "an executable mapping of the file that is still there: {denied:?} (want EACCES)"
    );
    drop(d);
    fresh()
}

const HOLDER_UNIT: &str = "trueroot-vmtest-holder";

/// Processes that run one file, each found by the kernel's identity of it
/// alone: the path means nothing in their mount namespaces.
struct Holders {
    children: Vec<Child>,
    /// What each is, and its pid. The overlay one is last.
    pids: Vec<(&'static str, u32)>,
}

impl Holders {
    /// `exe` run as it is, in a mount namespace of its own, by a service with
    /// `PrivateTmp=`, and with `layer` also as a container runs it: through an
    /// overlay mounted in a mount and pid namespace.
    fn start(exe: &Path, layer: bool) -> Result<Self> {
        let exe_str = exe.to_str().context("path")?;
        let mut h = Self {
            children: Vec::new(),
            pids: Vec::new(),
        };
        for (what, argv) in [
            ("plain", &[exe_str, "600"][..]),
            ("unshare -m", &["unshare", "-m", exe_str, "600"]),
        ] {
            let c = command(argv).spawn().with_context(|| what.to_owned())?;
            h.pids.push((what, c.id()));
            h.children.push(c);
        }
        // Through a shell: SELinux lets systemd itself run no file from here.
        let ran = command(&[
            "systemd-run",
            "--quiet",
            "--unit",
            HOLDER_UNIT,
            "-p",
            "PrivateTmp=yes",
            "/bin/sh",
            "-c",
            &format!("exec {exe_str} 600"),
        ])
        .stderr(Stdio::piped())
        .output()?;
        ensure!(
            ran.status.success(),
            "systemd-run: {}: {}",
            ran.status,
            String::from_utf8_lossy(&ran.stderr).trim()
        );
        let shown = Command::new("systemctl")
            .args(["show", "-p", "MainPID", "--value", HOLDER_UNIT])
            .output()?;
        let pid = String::from_utf8_lossy(&shown.stdout).trim().parse()?;
        h.pids.push(("PrivateTmp=", pid));
        if layer {
            let lower = exe.parent().context("path")?;
            let dir = Path::new(DIR).join("layer");
            for d in ["upper", "work", "merged"] {
                fs::create_dir_all(dir.join(d))?;
            }
            let script = format!(
                "mount -t overlay overlay -o lowerdir={},upperdir={d}/upper,workdir={d}/work \
                 {d}/merged && exec {d}/merged/sleep 600",
                lower.display(),
                d = dir.display()
            );
            let c = command(&["unshare", "-m", "-p", "-f", "/bin/sh", "-c", &script]).spawn()?;
            let deadline = Instant::now() + SOON;
            let children = format!("/proc/{0}/task/{0}/children", c.id());
            h.children.push(c);
            let pid = loop {
                if let Ok(pid) = fs::read_to_string(&children)?.trim().parse() {
                    break pid;
                }
                ensure!(Instant::now() < deadline, "no process behind unshare -p");
                sleep(Duration::from_millis(20));
            };
            h.pids.push(("overlay", pid));
        }
        for (what, pid) in &h.pids {
            let deadline = Instant::now() + SOON;
            while !runs_sleep(*pid) {
                ensure!(Instant::now() < deadline, "{what} ({pid}) runs no copy");
                sleep(Duration::from_millis(20));
            }
        }
        Ok(h)
    }

    /// Checks the outcome `ok` of a kill that said `text` about these: every
    /// one was ended and named, and that is a success; only the overlay one
    /// may be left, named as such, and then it is a failure.
    fn check(&self, by: &str, ok: bool, killed: &[u32], text: &str) -> Result<()> {
        let mut left = false;
        for (what, pid) in &self.pids {
            let runs = runs_sleep(*pid);
            println!(
                "{by}: {what} ({pid}) {}",
                if runs { "left" } else { "ended" }
            );
            if runs && *what == "overlay" {
                left = true;
                let named = format!("{pid} (runs or maps a file of this size on another layer)");
                ensure!(
                    text.contains(&named),
                    "{by}: {what} {pid} left unnamed: {text}"
                );
            } else {
                ensure!(!runs, "{by}: {what} ({pid}) still runs the file: {text}");
                ensure!(killed.contains(pid), "{by}: {what} {pid} not in {killed:?}");
            }
        }
        ensure!(
            ok != left,
            "{by}: success {ok} with a holder left {left}: {text}"
        );
        Ok(())
    }
}

impl Drop for Holders {
    fn drop(&mut self) {
        let _ = command(&["systemctl", "stop", HOLDER_UNIT]).status();
        // The last one started is not a child of this process.
        if let Some(("overlay", pid)) = self.pids.last()
            && runs_sleep(*pid)
        {
            signal(&[*pid as i32], libc::SIGKILL);
        }
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = command(&["systemctl", "reset-failed", HOLDER_UNIT]).status();
    }
}

/// Whether `pid` runs a `sleep` under [`DIR`]; a zombie has no `exe`.
fn runs_sleep(pid: u32) -> bool {
    fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| p.to_string_lossy().contains("/sleep"))
        && fs::read_to_string(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|c| c.starts_with(DIR) && c.contains("/sleep\0"))
}

/// A quarantine ends every process that runs the file, whatever its mount
/// namespace, by `trueroot quarantine add` and by the daemon alike. One that
/// may run it (the file under an overlay) is not killed unseen: it is named,
/// and the quarantine counts as failed.
fn av_holder_kill_reaches_every_mount(ctx: &Ctx) -> Result<()> {
    for layer in [false, true] {
        let cfg = av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
        let exe = PathBuf::from(format!("{DIR}/watch/sleep"));
        let place = || -> Result<()> {
            copy_exe("/bin/sleep", exe.to_str().context("path")?, 0o755)?;
            fs::OpenOptions::new()
                .append(true)
                .open(&exe)?
                .write_all(MARKER)
                .context("appending the marker")
        };

        place()?;
        let h = Holders::start(&exe, layer)?;
        let path = exe.to_str().context("path")?;
        let out = ctx.trueroot_cli(&["quarantine", "add", path, "--config", CONFIG_PATH]);
        let text = format!(
            "{}: {}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        println!("{text}");
        let killed: Vec<u32> = text
            .split_once("killed [")
            .and_then(|(_, t)| t.split_once(']'))
            .map(|(list, _)| list.split(", ").filter_map(|p| p.parse().ok()).collect())
            .unwrap_or_default();
        h.check("cli", out.status.success(), &killed, &text)?;
        ensure!(!exe.exists(), "{path} is still there");
        drop(h);

        // The daemon finds the file in its watch directory when it starts.
        remove_tree(&Path::new(STATE_DIR).join("quarantine"))?;
        remove_tree(&Path::new(DIR).join("layer"))?;
        place()?;
        let h = Holders::start(&exe, layer)?;
        let d = av_start(ctx, &cfg, &[])?;
        let e = ctx
            // Not the one the command left for the daemon to send.
            .wait_event(
                |e| {
                    is_av(e, "av_quarantine", &exe)
                        && scan_of(e).is_some_and(|s| s.trigger.as_deref() != Some("operator"))
                },
                SOON,
            )
            .context("av_quarantine for the file in the watch directory")?;
        println!("{}", show(&e));
        let scan = scan_of(&e).context("av_quarantine without scan")?;
        let text = scan.quarantine_error.clone().unwrap_or_default();
        // Not `event.outcome`: that is `failure` for all that is denied.
        let ok = scan.quarantine_error.is_none() && scan.holders_remaining == Some(0);
        h.check("daemon", ok, &scan.killed_pids, &text)?;
        let failed = u64::from(!ok);
        wait_scanner(ctx, "the failure counted", |s| {
            s["quarantine"]["failed"] == failed
        })?;
        drop(d);
    }
    holders_that_are_only_reported(ctx)?;
    a_holder_that_is_started_again(ctx)?;
    fresh()
}

/// A supervisor starts the program again after the kill, while the command
/// still copies the file: it is killed as well once the name is gone.
fn a_holder_that_is_started_again(ctx: &Ctx) -> Result<()> {
    let mut in_time = false;
    // How it is started again, after how many ms, and the size in MiB: the
    // command copies the file for longer than the supervisor waits.
    for (by_systemd, wait, size) in [
        (false, 0, 50),
        (false, 10, 20),
        (false, 50, 200),
        (true, 50, 20),
        (true, 100, 200),
    ] {
        let what = format!("systemd {by_systemd}, {wait} ms, {size} MiB");
        in_time |= started_again(ctx, by_systemd, wait, size).context(what)?;
    }
    ensure!(in_time, "no program was started again in time");
    Ok(())
}

/// Whether the program was started again before the command was done.
fn started_again(ctx: &Ctx, by_systemd: bool, wait: u32, size: u64) -> Result<bool> {
    av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    let exe = PathBuf::from(format!("{DIR}/watch/again/sleep"));
    let path = exe.to_str().context("path")?;
    copy_exe("/bin/sleep", path, 0o755)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&exe)?
        .set_len(size << 20)?;
    let m = fs::metadata(&exe)?;
    let running = || -> Result<Vec<u32>> {
        let pids = fs::read_dir("/proc")?.flatten();
        let pids = pids.filter_map(|e| e.file_name().to_str()?.parse().ok());
        let same = |pid: &u32| {
            fs::metadata(format!("/proc/{pid}/exe"))
                .is_ok_and(|e| (e.dev(), e.ino()) == (m.dev(), m.ino()))
        };
        Ok(pids.filter(same).collect())
    };
    let restart = format!("RestartSec={wait}ms");
    let once = format!("exec {path} 600");
    let again = format!("while [ -e {path} ]; do {path} 600; sleep 0.{wait:03}; done");
    let mut supervisor = if by_systemd {
        // Through a shell, as in `Holders::start`.
        command(&[
            "systemd-run",
            "--quiet",
            "--unit",
            HOLDER_UNIT,
            "-p",
            "Restart=always",
            "-p",
            &restart,
            "-p",
            "StartLimitIntervalSec=0",
            "/bin/sh",
            "-c",
            &once,
        ])
        .spawn()?
    } else {
        command(&["/bin/sh", "-c", &again]).spawn()?
    };
    let result = (|| {
        let deadline = Instant::now() + SOON;
        while running()?.is_empty() {
            ensure!(Instant::now() < deadline, "the program does not run");
            sleep(Duration::from_millis(20));
        }
        let out = ctx.trueroot_cli(&["quarantine", "add", path, "--config", CONFIG_PATH]);
        // Longer than the supervisor waits.
        sleep(Duration::from_millis(300));
        let left = running()?;
        let text = String::from_utf8_lossy(&out.stdout);
        println!(
            "{}: {text}{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        ensure!(left.is_empty(), "{left:?} still run the file");
        ensure!(out.status.success(), "it did not end well");
        let killed = text.split_once("killed [").map_or("", |(_, t)| t);
        Ok(killed.contains(", "))
    })();
    if by_systemd {
        let _ = command(&["systemctl", "stop", HOLDER_UNIT]).status();
        let _ = command(&["systemctl", "reset-failed", HOLDER_UNIT]).status();
    }
    for pid in running()? {
        // SAFETY: plain syscall. Only this scenario's supervisor runs it.
        unsafe { libc::kill(i32::try_from(pid)?, libc::SIGKILL) };
    }
    let _ = supervisor.kill();
    let _ = supervisor.wait();
    result
}

/// Maps a file executable, and waits.
const MAP: &str = "import mmap, os, sys, time
f = os.open(sys.argv[1], os.O_RDONLY)
m = mmap.mmap(f, 4096, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC)
os.close(f)
time.sleep(600)
";

/// What `trueroot quarantine add` may leave running, but not in silence: a
/// process with the pid that an old `status.json` gives for the daemon, and one
/// that maps the file through an overlay with `xino=on`, under an inode number
/// that is not the file's own.
fn holders_that_are_only_reported(ctx: &Ctx) -> Result<()> {
    av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    // Ubuntu 26.04's and nixpkgs' `sleep` is one program for every tool: under
    // another name it ends at once.
    let lib = PathBuf::from(format!("{DIR}/lib/sleep"));
    fs::create_dir_all(format!("{DIR}/lib"))?;
    let path = lib.to_str().context("path")?;
    copy_exe("/bin/sleep", path, 0o755)?;
    fs::OpenOptions::new()
        .append(true)
        .open(&lib)?
        .write_all(MARKER)?;
    // Layers on two file systems: only then the numbers differ.
    let shm = "/dev/shm/trueroot-avtest";
    fs::create_dir_all(format!("{shm}/lower"))?;
    fs::create_dir_all(format!("{shm}/merged"))?;
    let script = format!(
        "mount -t overlay overlay -o ro,xino=on,lowerdir={DIR}/lib:{shm}/lower {shm}/merged && \
         exec python3 -c \"$0\" {shm}/merged/sleep"
    );
    // The mount goes with the process.
    let mut mapped = command(&["unshare", "-m", "/bin/sh", "-c", &script, MAP]).spawn()?;
    let mut claimed = command(&[path, "600"]).spawn()?;
    let result = (|| {
        let maps = format!("/proc/{}/maps", mapped.id());
        let deadline = Instant::now() + SOON;
        let line = loop {
            let text = fs::read_to_string(&maps)?;
            if let Some(l) = text.lines().find(|l| l.contains("/merged/sleep")) {
                break l.to_owned();
            }
            ensure!(Instant::now() < deadline, "the library is not mapped");
            sleep(Duration::from_millis(20));
        };
        println!("inode {}, mapped as {line}", fs::metadata(&lib)?.ino());
        let run = Path::new(STATUS_PATH).parent().context("path")?;
        fs::create_dir_all(run)?;
        fs::write(STATUS_PATH, format!("{{\"pid\": {}}}", claimed.id()))?;

        let out = ctx.trueroot_cli(&["quarantine", "add", path, "--config", CONFIG_PATH]);
        let text = format!(
            "{}: {}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        println!("{text}");
        ensure!(out.status.code() == Some(70), "holders are left: {text}");
        let end = claimed.try_wait()?;
        ensure!(
            end.is_none(),
            "the process status.json names has ended, {end:?}: {text}"
        );
        let why = "status.json has this pid for the daemon, but it runs another program";
        ensure!(
            text.contains(&format!("{} ({why})", claimed.id())),
            "it is not named: {text}"
        );
        // Older kernels show the file itself in the mapping: then it is killed.
        let left = mapped.try_wait()?.is_none();
        println!(
            "through the overlay: {}",
            if left { "left" } else { "ended" }
        );
        ensure!(
            !left || text.contains(&format!("{} (", mapped.id())),
            "the holder through the overlay is left unnamed: {text}"
        );
        Ok(())
    })();
    for c in [&mut mapped, &mut claimed] {
        let _ = c.kill();
        let _ = c.wait();
    }
    fs::remove_file(STATUS_PATH)?;
    fs::remove_dir_all(shm)?;
    result
}

/// Why a process is left that has the file's numbers and not the file.
const OTHER_FILE: &str =
    "runs or maps another file, or an earlier content, with this device and inode number";

/// An overlay, unmounted at the end.
struct Overlay {
    merged: PathBuf,
}

impl Overlay {
    /// Over `lower`, under [`DIR`]; `upper` gets a folder `u` and a folder `w`.
    fn mount(lower: &str, upper: &Path, merged: &Path) -> Result<Self> {
        for d in [&upper.join("u"), &upper.join("w"), merged] {
            fs::create_dir_all(d)?;
        }
        let (upper, at) = (upper.display(), merged.to_str().context("path")?);
        let opts = format!("lowerdir={lower},upperdir={upper}/u,workdir={upper}/w");
        run_tool(&["mount", "-t", "overlay", "overlay", "-o", &opts, at])?;
        let merged = merged.to_owned();
        Ok(Self { merged })
    }

    fn file(&self, name: &str) -> String {
        self.merged.join(name).display().to_string()
    }
}

impl Drop for Overlay {
    fn drop(&mut self) {
        let _ = command(&["umount", "-l", &self.merged.to_string_lossy()]).status();
    }
}

fn run_tool(argv: &[&str]) -> Result<()> {
    let status = command(argv).status()?;
    ensure!(status.success(), "{argv:?}: {status}");
    Ok(())
}

/// A process in a mount namespace of its own that has a file mapped.
struct Mapped(Child);

impl Mapped {
    /// Runs the program `file`, which is a copy of `sleep`.
    fn runs(file: &str) -> Result<Self> {
        Self::start(&["unshare", "-m", file, "600"], file)
    }

    /// Maps the first page of `file` executable, as a library.
    fn maps(file: &str) -> Result<Self> {
        Self::start(&["unshare", "-m", "python3", "-c", MAP, file], file)
    }

    fn start(argv: &[&str], file: &str) -> Result<Self> {
        let child = Self(command(argv).spawn()?);
        let deadline = Instant::now() + SOON;
        while !fs::read_to_string(format!("/proc/{}/maps", child.0.id()))?.contains(file) {
            ensure!(Instant::now() < deadline, "{file} is not mapped");
            sleep(Duration::from_millis(20));
        }
        Ok(child)
    }

    fn left(&mut self) -> Result<bool> {
        sleep(Duration::from_millis(200));
        Ok(self.0.try_wait()?.is_none())
    }

    /// Left running, and `text` says so.
    fn named(&mut self, text: &str) -> Result<()> {
        ensure!(self.left()?, "it was killed: {text}");
        let named = format!("{} ({OTHER_FILE})", self.0.id());
        ensure!(text.contains(&named), "left without a word: {text}");
        Ok(())
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The exit code and the output of `trueroot quarantine add`.
pub(super) fn quarantine_add(ctx: &Ctx, file: &str) -> (Option<i32>, String) {
    let out = ctx.trueroot_cli(&["quarantine", "add", file, "--config", CONFIG_PATH]);
    let text = format!(
        "{}: {}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("{text}");
    (out.status.code(), text)
}

/// `path`, a `sleep` that the marker rule matches.
fn marked_sleep(path: &Path) -> Result<()> {
    copy_exe("/bin/sleep", path.to_str().context("path")?, 0o755)?;
    let mut f = fs::OpenOptions::new().append(true).open(path)?;
    f.write_all(MARKER).context("appending the marker")
}

/// A file on an overlay is known by more than its device and inode number: a
/// process that has the file itself is killed, by the command and by the
/// daemon, and one that has another file, or an earlier content, under the same
/// numbers is named and left alone.
fn av_holder_on_an_overlay_needs_proof(ctx: &Ctx) -> Result<()> {
    a_container_on_an_overlay(ctx)?;
    a_library_written_through_an_overlay(ctx)?;
    a_library_mapped_in_part(ctx)?;
    two_files_with_one_number(ctx)?;
    remove_tree(Path::new(DIR))?;
    fresh()
}

/// What a container does: programs and libraries of its image.
fn a_container_on_an_overlay(ctx: &Ctx) -> Result<()> {
    for by_daemon in [false, true] {
        let cfg = av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
        let dir = Path::new(DIR).join("image");
        let lower = dir.join("l");
        marked_sleep(&lower.join("sleep"))?;
        copy_exe(
            "/bin/sleep",
            &format!("{}/other/sleep", lower.display()),
            0o755,
        )?;
        let merged = Path::new(DIR).join("watch/m");
        let ovl = Overlay::mount(&lower.display().to_string(), &dir, &merged)?;
        let file = ovl.file("sleep");
        let mut runs = Mapped::runs(&file)?;
        let mut maps = Mapped::maps(&file)?;
        let mut other = Mapped::runs(&ovl.file("other/sleep"))?;
        if by_daemon {
            let d = av_start(ctx, &cfg, &[])?;
            let e = ctx.wait_event(|e| is_av(e, "av_quarantine", Path::new(&file)), SOON)?;
            let shown = show(&e);
            println!("{shown}");
            let scan = scan_of(&e).context("av_quarantine without scan")?;
            ensure!(scan.quarantine_error.is_none(), "{shown}");
            ensure!(scan.holders_remaining == Some(0), "{shown}");
            drop(d);
        } else {
            let (code, text) = quarantine_add(ctx, &file);
            ensure!(code == Some(0), "exit {code:?}: {text}");
        }
        ensure!(!runs.left()?, "daemon {by_daemon}: the program still runs");
        ensure!(!maps.left()?, "daemon {by_daemon}: the library is in use");
        ensure!(other.left()?, "daemon {by_daemon}: another program is gone");
    }
    Ok(())
}

/// After a write through the overlay the file is another one below it, with
/// the numbers it had; what was mapped before stays mapped. With an appended
/// marker every byte the first process has is also in the file.
fn a_library_written_through_an_overlay(ctx: &Ctx) -> Result<()> {
    for append in [false, true] {
        av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
        let dir = Path::new(DIR).join("lib");
        fs::create_dir_all(dir.join("l"))?;
        fs::write(dir.join("l/lib.so"), [0x90; 8192])?;
        let lower = dir.join("l").display().to_string();
        let ovl = Overlay::mount(&lower, &dir, &dir.join("m"))?;
        let file = ovl.file("lib.so");
        let id = || fs::metadata(&file).map(|m| (m.dev(), m.ino()));
        let before = id()?;
        let mut old = Mapped::maps(&file)?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .append(append)
            .open(&file)?;
        f.write_all(MARKER)?;
        drop(f);
        ensure!(id()? == before, "the numbers changed: nothing to test");
        let mut new = Mapped::maps(&file)?;
        let (code, text) = quarantine_add(ctx, &file);
        ensure!(!new.left()?, "append {append}: the holder is left: {text}");
        old.named(&text)
            .with_context(|| format!("append {append}"))?;
        ensure!(code == Some(70), "append {append}: exit {code:?}: {text}");
    }
    Ok(())
}

/// Maps the file from its second page on, and writes to the first page of that.
const PART: &str = "import mmap, os, sys, time
f = os.open(sys.argv[1], os.O_RDONLY)
p = mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC
m = mmap.mmap(f, 8192, flags=mmap.MAP_PRIVATE, prot=p, offset=4096)
m[0] = 1
os.close(f)
time.sleep(600)
";

/// The code of a library begins further on in the file, and the process can
/// have pages of its own there. The page after them tells, at its own place.
fn a_library_mapped_in_part(ctx: &Ctx) -> Result<()> {
    av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    let dir = Path::new(DIR).join("part");
    fs::create_dir_all(dir.join("l"))?;
    let pages: Vec<u8> = (1..=4).flat_map(|n| [n; 4096]).collect();
    fs::write(dir.join("l/lib.so"), pages)?;
    let lower = dir.join("l").display().to_string();
    let ovl = Overlay::mount(&lower, &dir, &dir.join("m"))?;
    let file = ovl.file("lib.so");
    let mut part = Mapped::start(&["unshare", "-m", "python3", "-c", PART, &file], &file)?;
    ensure!(part.left()?, "it ended by itself");
    let (code, text) = quarantine_add(ctx, &file);
    ensure!(!part.left()?, "the holder is left: {text}");
    ensure!(code == Some(0), "exit {code:?}: {text}");
    Ok(())
}

/// As installed. The comparison needs `CAP_SYS_ADMIN`, without which the
/// daemon still runs and scans: a limit in the shipped unit would leave every
/// holder on an overlay running.
fn av_overlay_holders_under_the_shipped_unit(ctx: &Ctx) -> Result<()> {
    overlay_holders_under_the_shipped_unit(ctx)?;
    remove_tree(Path::new(DIR))?;
    fresh()
}

fn overlay_holders_under_the_shipped_unit(ctx: &Ctx) -> Result<()> {
    let cfg = av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    let dir = Path::new(DIR).join("image");
    let lower = dir.join("l");
    marked_sleep(&lower.join("sleep"))?;
    fs::write(lower.join("lib.so"), [0x90; 8192])?;
    let merged = Path::new(DIR).join("watch/m");
    let ovl = Overlay::mount(&lower.display().to_string(), &dir, &merged)?;
    let [program, lib] = ["sleep", "lib.so"].map(|name| ovl.file(name));
    let id = || fs::metadata(&lib).map(|m| (m.dev(), m.ino()));
    let before = id()?;
    let mut runs = Mapped::runs(&program)?;
    let mut old = Mapped::maps(&lib)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&lib)?
        .write_all(MARKER)?;
    ensure!(id()? == before, "the numbers changed: nothing to test");
    let mut new = Mapped::maps(&lib)?;

    ctx.prepare_daemon(&cfg);
    let unit = ShippedUnit::start()?;
    let pid = unit.pid().with_context(|| unit.journal())?;
    wait_scanning(ctx, pid).with_context(|| unit.journal())?;
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let caps = status.lines().find(|l| l.starts_with("CapEff"));
    println!("the daemon {pid} in the shipped unit: {caps:?}");
    let quarantined = |file: &str| {
        let e = ctx
            .wait_event(|e| is_av(e, "av_quarantine", Path::new(file)), SOON)
            .with_context(|| unit.journal())?;
        println!("{}", show(&e));
        scan_of(&e).cloned().context("av_quarantine without scan")
    };
    let scan = quarantined(&program)?;
    ensure!(!runs.left()?, "the program still runs: {scan:?}");
    ensure!(
        scan.quarantine_error.is_none() && scan.holders_remaining == Some(0),
        "{scan:?}"
    );
    let scan = quarantined(&lib)?;
    ensure!(!new.left()?, "the library is in use: {scan:?}");
    old.named(&scan.quarantine_error.unwrap_or_default())?;
    ensure!(unit.pid()? == pid, "the daemon was started again");
    Ok(())
}

/// The helpers that list a directory and take a name away have few of the
/// daemon's capabilities: enough for a directory that only its owner may enter,
/// and for one with the sticky bit.
fn av_users_files_under_the_shipped_unit(ctx: &Ctx) -> Result<()> {
    const USER: Option<u32> = Some(65534);
    let cfg = av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    let watch = Path::new(DIR).join("watch");
    let mut files = Vec::new();
    for (name, owner, mode) in [("home", USER, 0o700), ("sticky", Some(0), 0o1777)] {
        let (dir, file) = (watch.join(name), watch.join(name).join("bad"));
        fs::create_dir(&dir)?;
        fs::write(&file, [MARKER, name.as_bytes()].concat())?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
        chown(&file, USER, USER)?;
        chown(&dir, owner, owner)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode))?;
        files.push(file);
    }
    // Nothing of them is in the kernel's memory.
    fs::write("/proc/sys/vm/drop_caches", "2")?;
    ctx.prepare_daemon(&cfg);
    let unit = ShippedUnit::start()?;
    let pid = unit.pid().with_context(|| unit.journal())?;
    wait_scanning(ctx, pid).with_context(|| unit.journal())?;
    for file in &files {
        let e = ctx
            .wait_event(|e| is_av(e, "av_quarantine", file), SOON)
            .with_context(|| unit.journal())?;
        println!("{}", show(&e));
        ensure!(
            scan_of(&e).is_some_and(|s| s.quarantine_id.is_some() && s.quarantine_error.is_none()),
            "the quarantine of {}: {}",
            file.display(),
            show(&e)
        );
        ensure!(!file.try_exists()?, "{} is still there", file.display());
    }
    ensure!(unit.pid()? == pid, "the daemon was started again");
    drop(unit);
    remove_tree(Path::new(DIR))?;
    fresh()
}

/// Two btrfs subvolumes as layers: the overlay shows one device for both, and
/// each counts its inodes from the same number. The files are copies.
fn two_files_with_one_number(ctx: &Ctx) -> Result<()> {
    av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    let magic = trueroot_common::fsid::fs_magic(Path::new(DIR))?;
    if magic != trueroot_common::fsid::BTRFS_SUPER_MAGIC {
        println!("{}: no btrfs here, two layers not tested", ctx.distro);
        return Ok(());
    }
    let dir = Path::new(DIR).join("two");
    fs::create_dir_all(&dir)?;
    let [a, b, up] = ["a", "b", "up"].map(|v| dir.join(v).display().to_string());
    let volumes = [&a, &b, &up];
    for v in volumes {
        run_tool(&["btrfs", "subvolume", "create", v])?;
    }
    marked_sleep(&Path::new(&a).join("one"))?;
    marked_sleep(&Path::new(&b).join("two"))?;
    let result = (|| {
        let ovl = Overlay::mount(&format!("{a}:{b}"), Path::new(&up), &dir.join("m"))?;
        let [one, two] = ["one", "two"].map(|name| ovl.file(name));
        let id = |f: &str| fs::metadata(f).map(|m| (m.dev(), m.ino()));
        println!("one {:?}, two {:?}", id(&one)?, id(&two)?);
        ensure!(id(&one)? == id(&two)?, "two numbers: nothing to test");
        let mut target = Mapped::runs(&one)?;
        let mut runs = Mapped::runs(&two)?;
        let mut maps = Mapped::maps(&two)?;
        let (code, text) = quarantine_add(ctx, &one);
        ensure!(!target.left()?, "the holder is left: {text}");
        runs.named(&text).context("runs the other file")?;
        maps.named(&text).context("maps the other file")?;
        ensure!(code == Some(70), "exit {code:?}: {text}");
        Ok(())
    })();
    for v in volumes {
        let _ = command(&["btrfs", "subvolume", "delete", v]).status();
    }
    result
}
