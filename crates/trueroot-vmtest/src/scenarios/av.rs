//! W2 scenarios: the antivirus scanner in the daemon.
//!
//! Nothing here is malware. The one rule matches a marker string written by
//! these tests, and every file the scenarios make lives under [`DIR`].

use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use trueroot::av::manager::TEST_CRASH_MARKER;
use trueroot_events::{CoverageStatus, Effective, Event};

use super::coverage::{coverage, is_coverage};
use super::lineage::{EV, command, copy_exe, show, write_exe};
use super::loader::{READY, fresh};
use super::{Scenario, T2_LEGS};
use crate::ctx::{CONFIG_PATH, Ctx, DaemonGuard, in_time, with_window};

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
        name: "av_off_hook_not_attached",
        distros: T2_LEGS,
        run: av_off_hook_not_attached,
    },
];

/// Every file these scenarios create is under here.
pub(super) const DIR: &str = "/var/lib/trueroot-avtest";
/// The daemon's default `state_dir`; its `sigs`, `av` and `quarantine` are
/// reset per run.
const STATE_DIR: &str = "/var/lib/trueroot";
/// What `fixtures/av/marker.yar` matches.
const MARKER: &[u8] = b"TRUEROOT-AV-TEST-MARKER";
const RULES: &str = include_str!("../../fixtures/av/marker.yar");

fn remove_tree(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", path.display())),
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
fn av_prepare(ctx: &Ctx, extra_cfg: &str) -> Result<String> {
    fresh()?;
    remove_tree(Path::new(DIR))?;
    // The quarantine store too: an item an earlier scenario stored for the
    // same path and content is found again and used instead of a new copy,
    // whatever this scenario's `quarantine_max_bytes` says.
    for sub in ["sigs", "av", "quarantine"] {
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
    ctx.wait_status(d.pid(), READY)?;
    let deadline = Instant::now() + READY;
    loop {
        let status = ctx.status_json()?;
        if status["scanner"]["state"] == "running" {
            return Ok(d);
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
fn workers(daemon: u32) -> Result<Vec<i32>> {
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

    let down = scanner_down_without_rules(ctx, &d, later);
    drop(d);
    // The manifest still names the deleted files: with this store no later
    // daemon in the same VM could start a worker.
    remove_tree(&Path::new(STATE_DIR).join("sigs"))?;
    down?;
    fresh()
}

/// The last part of [`scanner_worker_crash_is_unscanned`]. Deletes the rule
/// files; the caller clears the rest of the store. `beat` is the last
/// heartbeat seen.
fn scanner_down_without_rules(ctx: &Ctx, d: &DaemonGuard, beat: u64) -> Result<()> {
    // No worker can start any more: the rule files are gone and the workers
    // are dead. A scan is what notices a dead worker, so ask for some.
    for entry in fs::read_dir(Path::new(STATE_DIR).join("sigs"))? {
        let path = entry?.path();
        if path.extension().is_some_and(|x| x == "yar") {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    signal(&workers(d.pid())?, libc::SIGKILL);
    let before = degraded_events(ctx);
    for name in ["plain1", "plain2", "plain3"] {
        let path = format!("{DIR}/{name}/true");
        copy_exe("/bin/true", &path, 0o755)?;
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut f| f.write_all(name.as_bytes()))?;
        run_exe(Path::new(&path))?;
    }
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
