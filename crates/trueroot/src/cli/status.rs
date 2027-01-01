//! `trueroot status [--json] [--expect-tier <T0|T1|T2>]`: render
//! `run_dir/status.json`.
//!
//! Exit 0 when the daemon is alive at T2 with a healthy pipeline, 1 when
//! alive below T2 or with an unhealthy pipeline (not started, a thread died,
//! the ECS sink or forward feed closed, stuck or out of space, the detection
//! thread dead, or Sigma rules that failed to load) or with an antivirus
//! scanner that is configured and not running or has to do without imported
//! rules whose file is gone, 3 when it is not running (no
//! status file, or its pid is dead). Drop and scanner counters never affect
//! the exit code, nor does an event store that is not open: that is shown
//! only. Also 1 when the policy asked for last is not in force; one
//! in force without some of its objects is a warning only, unless a directory
//! did not answer. And 1 when the
//! canary has not come back for [`UNPROVEN_MAX`] rounds in a row: losses can
//! explain each of them without tamper, but nothing shows that execs are seen.
//! And 1 when `status.json` is older than [`CURRENT_FOR_S`], or names work of
//! the daemon that is stuck or directories that the catalogue got no answer from.
//! That a daemon before this one crashed is shown only, and so is what a full
//! queue lost ([`queue_loss`]).
//!
//! `--expect-tier` replaces the T2 in that rule: 0 at that tier or better.
//! It also exits 1 until the daemon's first heartbeat.

use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use super::{EXIT_ERROR, EXIT_NOT_RUNNING, EXIT_PERMISSION, sanitize};
use crate::canary::UNPROVEN_MAX;
use crate::clock::{Clock, SystemClock};
use crate::config::Config;
use crate::coverage::AFTER_CRASH;
use crate::kernel_fix::Verdict;
use crate::probe::{self, Tier, TierDecision};
use crate::queue_loss;
use crate::status::{self, EcsStatus, SigmaStatus, Status};
use crate::watchdog;

/// The daemon writes `status.json` every second. One that is older than this no
/// longer says how the daemon is.
const CURRENT_FOR_S: u64 = 10;

pub fn run(cfg: &Config, json: bool, expect_tier: Option<Tier>) -> u8 {
    let path = cfg.run_dir.join(status::FILE_NAME);
    let raw = match fs::read(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return not_running(json, &format!("no status file at {}", path.display()));
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            eprintln!(
                "trueroot: permission denied reading {}: run as root, e.g. with sudo",
                path.display()
            );
            return EXIT_PERMISSION;
        }
        Err(e) => {
            eprintln!("trueroot: reading {}: {e}", path.display());
            return EXIT_ERROR;
        }
    };
    let st: Status = match serde_json::from_slice(&raw) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("trueroot: {} does not parse: {e}", path.display());
            return EXIT_ERROR;
        }
    };
    if !pid_alive(st.pid, &cfg.pid_path()) {
        return not_running(
            json,
            &format!("pid {} from {} is dead", st.pid, path.display()),
        );
    }

    let age_ns = heartbeat_age_ns(&SystemClock, st.heartbeat_ns);
    let (decision, tier) = decision(&st);
    let old = is_old(age_ns);
    if json {
        let v = serde_json::json!({
            "running": true,
            "current": !old,
            "tier_line": probe::status_line(&decision),
            "heartbeat_age_ns": age_ns,
            "status": st,
        });
        match serde_json::to_string_pretty(&v) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("trueroot: {e}");
                return EXIT_ERROR;
            }
        }
    } else {
        let mut text = render(&st, &decision, age_ns, cfg.heartbeat_timeout_s);
        let started =
            watchdog::daemon_started_ns(&cfg.pid_path()).and_then(|ns| SystemClock.wall(ns));
        // Last, so that it stands right above the next prompt.
        if let Some(line) = queue_loss::status_line(st.pipeline.lost_at_queue(), started) {
            let _ = writeln!(text, "{line}");
        }
        // One write: a reader like `head -1` can be gone before a second one,
        // which would then panic.
        print!("{text}");
    }
    // A hung daemon (pid alive, heartbeat older than the timeout) is not
    // healthy: it exits like a daemon below T2.
    let stale = age_ns.map_or(expect_tier.is_some(), |ns| {
        ns / 1_000_000_000 > cfg.heartbeat_timeout_s
    });
    let p = &st.pipeline;
    let ecs_unhealthy = p.ecs.as_ref().is_some_and(feed_unhealthy);
    let forward_unhealthy = p.forward.as_ref().is_some_and(feed_unhealthy);
    // `sigma` is present exactly when `sigma_rules_dir` is configured.
    let sigma_unhealthy = p
        .sigma
        .as_ref()
        .is_some_and(|s| !s.alive || s.rules_failed > 0 || s.load_error.is_some());
    let pipeline_unhealthy =
        !p.started || !p.alive || ecs_unhealthy || forward_unhealthy || sigma_unhealthy;
    // A configured scanner that is not running; its counters never count.
    // `packaging/install.sh` leaves missing and damaged rule files out of its
    // health gate.
    let scanner_unhealthy = st.scanner.as_ref().is_some_and(|s| {
        s.state != "running" || !s.rules_missing.is_empty() || !s.rules_damaged.is_empty()
    });
    let canary_unproven = st
        .canary
        .as_ref()
        .is_some_and(|c| c.unproven >= UNPROVEN_MAX);
    let below = rank(tier) < rank(expect_tier.unwrap_or(Tier::T2));
    let no_policy = st.policy.not_in_force();
    // `packaging/install.sh` leaves it out of its health gate: a user decides
    // whether their directories answer.
    let unanswered = !st.catalogue.unanswered.is_empty()
        || !st.policy.unanswered.is_empty()
        || st.net.as_ref().is_some_and(|n| !n.unanswered.is_empty());
    u8::from(
        below
            || stale
            || old
            || !st.stuck.is_empty()
            || pipeline_unhealthy
            || scanner_unhealthy
            || canary_unproven
            || no_policy
            || unanswered,
    )
}

/// Tiers in order, the best highest.
fn rank(t: Tier) -> u8 {
    match t {
        Tier::T2 => 3,
        Tier::T1 => 2,
        Tier::T0 => 1,
        Tier::Tx => 0,
    }
}

fn not_running(json: bool, why: &str) -> u8 {
    if json {
        println!("{}", serde_json::json!({ "running": false, "reason": why }));
    } else {
        println!("trueroot: not running ({why})");
    }
    EXIT_NOT_RUNNING
}

/// The pid is alive, and when a pid file exists it names the same process
/// (a crashed daemon leaves its status file behind, and the pid may have
/// been recycled).
pub(crate) fn pid_alive(pid: u32, pid_path: &Path) -> bool {
    let Ok(p) = i32::try_from(pid) else {
        return false;
    };
    if p <= 0 {
        return false;
    }
    // SAFETY: signal 0 only checks that the process exists.
    let exists = unsafe { libc::kill(p, 0) } == 0
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    let named = || {
        let record = fs::read_to_string(pid_path).unwrap_or_default();
        record.split_whitespace().next() == Some(pid.to_string().as_str())
    };
    exists && (!pid_path.exists() || named() && watchdog::daemon_alive(pid_path))
}

/// `None` before the first heartbeat or when the boot clock is unreadable.
fn heartbeat_age_ns(clock: &dyn Clock, heartbeat_ns: u64) -> Option<u64> {
    if heartbeat_ns == 0 {
        return None;
    }
    Some(clock.boot_ns()?.saturating_sub(heartbeat_ns))
}

/// Whether a file whose last heartbeat is `age_ns` ago is out of date.
fn is_old(age_ns: Option<u64>) -> bool {
    age_ns.is_some_and(|ns| ns / 1_000_000_000 > CURRENT_FOR_S)
}

fn decision(st: &Status) -> (TierDecision, Tier) {
    let mut reasons = st.reasons.clone();
    let tier = st.tier.parse().unwrap_or_else(|()| {
        reasons.push(format!("unrecognised tier {:?} in status file", st.tier));
        Tier::Tx
    });
    (TierDecision { tier, reasons }, tier)
}

fn names(v: &[String]) -> String {
    if v.is_empty() {
        "none".to_owned()
    } else {
        v.iter().map(|s| sanitize(s)).collect::<Vec<_>>().join(", ")
    }
}

pub fn render(st: &Status, d: &TierDecision, age_ns: Option<u64>, timeout_s: u64) -> String {
    let mut out = String::new();
    if is_old(age_ns) {
        let _ = writeln!(
            out,
            "NOT CURRENT: status.json was written {}s ago, and what follows was so then. The \
             daemon hangs or cannot write the file: see its journal",
            age_ns.unwrap_or(0) / 1_000_000_000
        );
    }
    let _ = writeln!(out, "{}", sanitize(&probe::status_line(d)));
    for s in &st.stuck {
        let work = sanitize(&s.work);
        let _ = writeln!(out, "STUCK: {work}, for {}s", s.seconds);
    }
    for r in &d.reasons {
        let _ = writeln!(out, "reason: {}", sanitize(r));
    }
    if st.after_crash {
        let _ = writeln!(out, "after a crash: {AFTER_CRASH}");
    }
    if let Some(k) = &st.kernel_check {
        let verdict = match k.verdict {
            Verdict::Fixed => "fixed",
            Verdict::Affected => "AFFECTED",
            Verdict::Unknown => "unknown",
        };
        let _ = writeln!(out, "kernel check: {verdict}: {}", sanitize(&k.detail));
    }
    let _ = writeln!(out, "pid: {}", st.pid);
    match age_ns {
        None => {
            let _ = writeln!(out, "heartbeat: none yet");
        }
        Some(ns) => {
            let secs = ns / 1_000_000_000;
            let stale = if secs > timeout_s {
                format!(" STALE (timeout {timeout_s}s)")
            } else {
                String::new()
            };
            let _ = writeln!(out, "heartbeat: {secs}s ago{stale}");
        }
    }
    let err = st
        .policy
        .last_error
        .as_deref()
        .map_or("none".into(), sanitize);
    let _ = writeln!(
        out,
        "policy: generation {}, last error: {err}",
        st.policy.generation
    );
    if st.policy.not_in_force() {
        let _ = writeln!(
            out,
            "policy: REJECTED: the policy asked for last is not in force"
        );
    } else if st.policy.last_error.is_some() {
        let _ = writeln!(out, "policy: warning: in force, but not all of it");
    }
    if !st.policy.unanswered.is_empty() {
        let _ = writeln!(
            out,
            "policy: NOT COMPLETE: no answer from {} when the policy in force was loaded",
            sanitize(&st.policy.unanswered.join(", "))
        );
    }
    if let Some(e) = &st.enforcement {
        let line = match (e.configured, e.armed, e.reason.as_deref()) {
            (false, ..) => "off (enforce_enabled = false)".to_owned(),
            (true, true, _) => "armed".to_owned(),
            (true, false, r) => format!(
                "observe-only ({}; run \"trueroot enforce rearm\")",
                sanitize(r.unwrap_or("no reason recorded"))
            ),
        };
        let _ = writeln!(out, "enforcement: {line}");
    }
    if let Some(s) = &st.self_protection {
        // The reason is among those above.
        let _ = writeln!(out, "self-protection: {}", sanitize(&s.state));
    }
    // Not `!open`, which is also so before the daemon has tried.
    if let Some(e) = &st.store.error {
        let _ = writeln!(out, "store: NOT OPEN: {}", sanitize(e));
    }
    if let Some(p) = &st.store.set_aside {
        let _ = writeln!(out, "store: a corrupt database was kept as {}", sanitize(p));
    }
    if let Some(days) = &st.store.corrupt_deleted {
        let days = sanitize(days);
        let _ = writeln!(
            out,
            "store: events lost with deleted corrupt files of {days}"
        );
    }
    if let Some(gap) = &st.store.gap {
        let _ = writeln!(out, "store: gap: {}", sanitize(gap));
    }
    let _ = writeln!(out, "hooks attached: {}", names(&st.hooks_attached));
    let _ = writeln!(out, "hooks failed: {}", names(&st.hooks_failed));
    if let Some(n) = &st.net {
        let k = &n.kernel;
        let _ = writeln!(
            out,
            "net: {}; dns learning {}; egress {}; resolver grade {}; connects {}, sends {}, unspecified udp connects {}, sends with no address {}, dns replies {}, learned {}, would deny {}",
            sanitize(&n.state),
            sanitize(&n.dns_learning),
            sanitize(&n.egress),
            n.resolver_grade.as_deref().map_or("none".into(), sanitize),
            k.conn_seen,
            k.send_seen,
            k.udp_connect_unspec,
            k.udp_send_unspec,
            k.dns_seen,
            k.dns_learned,
            k.egress_would_deny
        );
        let _ = writeln!(
            out,
            "net drops: ring_full {} flow_full {} dns_full {} dns_budget {} dns_truncated {} dns_malformed {} dns_busy {} dns_sock_full {} would_deny_lost {} unattributed {} name_table_evicted {}",
            k.ring_full,
            k.flow_full,
            k.dns_full,
            k.dns_budget,
            k.dns_truncated,
            k.dns_malformed,
            k.dns_busy,
            k.dns_sock_full,
            k.would_deny_lost,
            n.user.unattributed,
            n.user.name_table_evicted
        );
        if !n.unanswered.is_empty() {
            let _ = writeln!(
                out,
                "resolvers: NOT READ: no answer from {}; in use as before: {}",
                sanitize(&n.unanswered.join(", ")),
                names(&n.resolvers)
            );
        }
    }
    let dr = &st.drops;
    let _ = writeln!(
        out,
        "drops: exec {}, exit {}, policy_match {}, scratch_miss {}, tgid_map_full {}, fork {}, argv_truncated {}, file_change {}",
        dr.exec,
        dr.exit,
        dr.policy_match,
        dr.scratch_miss,
        dr.tgid_map_full,
        dr.fork,
        dr.argv_truncated,
        dr.file_change
    );
    let _ = writeln!(
        out,
        "       guard_scan_incomplete {}, guard_argv_unreadable {}, ancestor_walk_truncated {}, dir_walk_truncated {}, record_only_limited {}",
        dr.guard_scan_incomplete,
        dr.guard_argv_unreadable,
        dr.ancestor_walk_truncated,
        dr.dir_walk_truncated,
        dr.record_only_limited
    );
    let _ = writeln!(
        out,
        "       exec_skipped {}, fork_skipped {}, exit_skipped {}",
        dr.exec_skipped, dr.fork_skipped, dr.exit_skipped
    );
    let _ = writeln!(
        out,
        "catalogue: {} entries, {} unmatchable",
        st.catalogue.entries, st.catalogue.unmatchable
    );
    if !st.catalogue.unanswered.is_empty() {
        let _ = writeln!(
            out,
            "catalogue: NOT COMPLETE: no answer from {}; new programs there are not known",
            sanitize(&st.catalogue.unanswered.join(", "))
        );
    }
    if let Some(c) = &st.canary {
        let run = match c.unproven {
            0 => String::new(),
            n if n < UNPROVEN_MAX => format!(", {n} rounds in a row not proven"),
            n => {
                format!(", NOT PROVEN for {n} rounds in a row: exec telemetry may be blind")
            }
        };
        let _ = writeln!(out, "canary: {}{run}", sanitize(&c.state));
    }
    if let Some(s) = &st.scanner {
        let state = if s.state == "running" {
            sanitize(&s.state)
        } else {
            sanitize(&s.state.to_uppercase())
        };
        let _ = writeln!(
            out,
            "scanner: {state}, mode {}, strict {}, backlog {}, unscanned {}, quarantine failed {}, unsettled {}",
            sanitize(&s.mode),
            sanitize(&s.strict),
            s.backlog,
            s.unscanned.total(),
            s.quarantine.failed,
            s.quarantine.unsettled
        );
        if !s.rules_missing.is_empty() {
            let names: Vec<String> = s.rules_missing.iter().map(|n| sanitize(n)).collect();
            let _ = writeln!(
                out,
                "         RULE FILES MISSING: {}; files are scanned without them (trueroot sigs \
                 add, or sigs remove)",
                names.join(", ")
            );
        }
        if !s.rules_damaged.is_empty() {
            let names: Vec<String> = s.rules_damaged.iter().map(|n| sanitize(n)).collect();
            let _ = writeln!(
                out,
                "         RULE FILES DAMAGED: {}; files are scanned without them (trueroot sigs \
                 add --licence <SPDX id> <file>, with <state_dir>/sigs/<name>.yar as the file \
                 to accept what it holds now, or sigs remove)",
                names.join(", ")
            );
        }
    } else {
        // Off is a setting, not a fault: the `av` group is attached only
        // while the antivirus is enabled.
        let _ = writeln!(
            out,
            "antivirus: disabled (av_enabled = false); its kernel hook is not attached"
        );
    }
    match &st.fim {
        None => {
            let _ = writeln!(out, "fim: disabled");
        }
        Some(f) => {
            let broken = if f.baseline_ok {
                ""
            } else {
                ", BASELINE BROKEN"
            };
            let _ = writeln!(
                out,
                "fim: {}, capture {}, mode {}, {} open findings, watching {} files and {} directories, {} lost, backlog {}{broken}",
                sanitize(&f.state),
                sanitize(&f.capture),
                f.mode.as_str(),
                f.findings_open,
                f.watched_files,
                f.watched_dirs,
                f.lost_events(),
                f.hash_backlog
            );
        }
    }
    render_response(&mut out, st, age_ns);
    let p = &st.pipeline;
    if !p.started {
        let why = p
            .error
            .as_deref()
            .map_or("no reason recorded".into(), sanitize);
        let _ = writeln!(out, "pipeline: NOT STARTED, no event log is written: {why}");
    } else {
        let alive = if p.alive { "running" } else { "A THREAD DIED" };
        let dd = &p.decode_drops;
        let _ = writeln!(
            out,
            "pipeline: {alive}; decode drops truncated {}, unknown_kind {}, version {}; sink failures {}; clock fallbacks {}; live processes forgotten {}; parents not checked {}",
            dd.truncated,
            dd.unknown_kind,
            dd.version,
            p.sink_failures,
            p.clock_fallbacks,
            p.live_evicted,
            p.parents_unchecked
        );
        let Some(e) = &p.ecs else {
            let _ = writeln!(out, "ecs: not reported (older daemon)");
            return out;
        };
        render_feed(&mut out, "ecs", e);
        if let Some(f) = &p.forward {
            render_feed(&mut out, "forward", f);
        }
        if let Some(s) = &p.sigma {
            render_sigma(&mut out, s);
        }
    }
    out
}

/// W5: one line per mark, one for the isolation and one for the last
/// action; nothing while idle with response off. The lease left is
/// measured from the heartbeat plus its age (both `CLOCK_BOOTTIME`).
fn render_response(out: &mut String, st: &Status, age_ns: Option<u64>) {
    let r = &st.response;
    let now = st.heartbeat_ns.saturating_add(age_ns.unwrap_or(0));
    let left = |until: u64| short_duration(until.saturating_sub(now) / 1_000_000_000);
    for m in &r.marks {
        let verb = if m.mode == "doom" { "kill" } else { "freeze" };
        let _ = writeln!(
            out,
            "response: {verb} {} lease {}, {} forks denied",
            sanitize(&m.session),
            left(m.until_boot_ns),
            m.denied_forks
        );
    }
    if let Some(i) = &r.isolation {
        let state = if i.state == "active" {
            String::new()
        } else {
            format!(", {}", sanitize(&i.state).to_uppercase())
        };
        let _ = writeln!(
            out,
            "response: host isolated ({}), {} left, {} in / {} out blocked{state}",
            sanitize(&i.mode),
            left(i.until_boot_ns),
            i.blocked_in,
            i.blocked_out
        );
    }
    if let Some(l) = &r.last {
        let _ = writeln!(
            out,
            "response: last {} {} {}",
            sanitize(&l.action),
            sanitize(&l.phase),
            l.outcome.as_deref().map_or("-".into(), sanitize)
        );
    }
    if r.enabled && r.marks.is_empty() && r.isolation.is_none() && r.last.is_none() {
        let _ = writeln!(out, "response: enabled, nothing live");
    }
}

/// `3h59m`, `10m0s`, `42s`.
fn short_duration(s: u64) -> String {
    match (s / 3600, s % 3600 / 60, s % 60) {
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m{s}s"),
        (h, m, _) => format!("{h}h{m}m"),
    }
}

/// The detection stage's lines.
fn render_sigma(out: &mut String, s: &SigmaStatus) {
    let state = if s.alive { "running" } else { "THREAD DEAD" };
    let _ = writeln!(
        out,
        "sigma: {state}, {} rules loaded, {} skipped (logsource), {} unsupported, {} failed",
        s.rules_loaded, s.rules_skipped, s.rules_unsupported, s.rules_failed
    );
    if let Some(e) = &s.load_error {
        let _ = writeln!(
            out,
            "sigma: RULES NOT LOADED (previous set kept): {}",
            sanitize(e)
        );
    }
    let _ = writeln!(
        out,
        "sigma: evaluated {}, matches {}, dropped input {}, eval panics {}, parent miss {}, \
         command line maybe truncated {}",
        s.evaluated,
        s.matches,
        s.dropped_input,
        s.eval_panics,
        s.parent_miss,
        s.cmdline_maybe_truncated
    );
}

/// A JSON-lines feed that is closed, out of space, stuck or too slow.
fn feed_unhealthy(e: &EcsStatus) -> bool {
    !e.open || e.last_write_full || e.stalled
}

/// The state line of one JSON-lines feed (`ecs`, `forward`).
fn render_feed(out: &mut String, name: &str, e: &EcsStatus) {
    let counters = format!(
        "dropped rate {}, full {}, closed {}, queue {}, coverage {}, write errors {}; chunks deleted {}",
        e.dropped_rate,
        e.dropped_full,
        e.dropped_closed,
        e.dropped_queue,
        e.dropped_coverage,
        e.write_errors,
        e.chunks_deleted
    );
    if !e.open {
        let why = e
            .error
            .as_deref()
            .map_or("no reason recorded".into(), sanitize);
        let _ = writeln!(out, "{name}: CLOSED: {why}");
        let _ = writeln!(out, "{name} drops: {counters}");
    } else if e.stalled {
        let _ = writeln!(
            out,
            "{name}: STUCK: writes to its directory do not return, or are too slow"
        );
        let _ = writeln!(out, "{name} drops: {counters}");
    } else if e.last_write_full {
        let _ = writeln!(out, "{name}: LAST WRITE FAILED: disk full");
        let _ = writeln!(out, "{name} drops: {counters}");
    } else {
        let _ = writeln!(out, "{name}: open, {} bytes; {counters}", e.bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fim::FimStatus;
    use crate::status::SelfProtStatus;

    /// An old file never reads as how the daemon is now.
    #[test]
    fn render_says_first_that_the_file_is_old_and_what_is_stuck() {
        let mut st = Status {
            tier: "T2".into(),
            ..Status::default()
        };
        let (d, _) = decision(&st);
        let at = |st: &Status, s: u64| render(st, &d, Some(s * 1_000_000_000), 30);
        assert!(at(&st, 10).starts_with("tier: T2"), "{}", at(&st, 10));
        let old = at(&st, 11);
        assert!(
            old.starts_with("NOT CURRENT: status.json was written 11s ago"),
            "{old}"
        );
        assert!(!old.contains("STUCK"), "{old}");
        st.stuck = vec![crate::status::Stuck {
            work: "writing\nit".into(),
            seconds: 12,
        }];
        let out = at(&st, 0);
        let line = out.lines().nth(1).unwrap();
        assert!(
            line.starts_with("STUCK: writing") && line.ends_with("it, for 12s"),
            "{out}"
        );
    }

    #[test]
    fn render_shows_skipped_programs() {
        let mut st = Status {
            tier: "T2".into(),
            ..Status::default()
        };
        st.drops.exec_skipped = 3;
        st.drops.fork_skipped = 4;
        st.drops.exit_skipped = 5;
        let (d, _) = decision(&st);
        let out = render(&st, &d, None, 30);
        assert!(
            out.contains("       exec_skipped 3, fork_skipped 4, exit_skipped 5\n"),
            "{out}"
        );
    }

    #[test]
    fn render_shows_fim_line_and_file_change_drop() {
        let mut st = Status {
            tier: "T2".into(),
            ..Status::default()
        };
        st.drops.file_change = 4;
        let (d, _) = decision(&st);
        let off = render(&st, &d, None, 30);
        assert!(off.contains("argv_truncated 0, file_change 4\n"), "{off}");
        assert!(off.contains("fim: disabled\n"), "{off}");

        st.fim = Some(FimStatus {
            state: "dirty".into(),
            capture: "scan_only".into(),
            watched_files: 12,
            watched_dirs: 3,
            findings_open: 2,
            lost: [("ring_drop".to_owned(), 5)].into(),
            hash_backlog: 1,
            baseline_ok: false,
            ..FimStatus::default()
        });
        let on = render(&st, &d, None, 30);
        assert!(
            on.contains(
                "fim: dirty, capture scan_only, mode audit, 2 open findings, \
                 watching 12 files and 3 directories, 5 lost, backlog 1, BASELINE BROKEN\n"
            ),
            "{on}"
        );
    }

    #[test]
    fn render_says_that_nothing_is_stored_and_where_a_corrupt_file_is() {
        let mut st = Status {
            tier: "T2".into(),
            ..Status::default()
        };
        let (d, _) = decision(&st);
        assert!(!render(&st, &d, None, 30).contains("store:"));
        st.store.error = Some("nothing is stored: a\nb".into());
        st.store.set_aside = Some("/s/events-2026-12-01.db.corrupt-1".into());
        let out = render(&st, &d, None, 30);
        assert!(
            out.contains("\nstore: NOT OPEN: nothing is stored: a"),
            "{out}"
        );
        assert!(!out.contains("a\nb"), "{out}");
        assert!(out.contains("kept as /s/events-2026-12-01.db.corrupt-1\n"));
        st.store.error = None;
        st.store.gap = Some("a to b, 2 events not stored: c".into());
        st.store.corrupt_deleted = Some("2026-12-01 (1 file)".into());
        let out = render(&st, &d, None, 30);
        assert!(!out.contains("NOT OPEN"));
        assert!(
            out.contains("\nstore: gap: a to b, 2 events not stored: c\n"),
            "{out}"
        );
        let lost = "\nstore: events lost with deleted corrupt files of 2026-12-01 (1 file)\n";
        assert!(out.contains(lost), "{out}");
    }

    /// The state too, not only the reason of a `partial` one. An older
    /// daemon reports none.
    #[test]
    fn render_shows_the_self_protection_state() {
        let mut st = Status {
            tier: "T2".into(),
            ..Status::default()
        };
        let (d, _) = decision(&st);
        let none = render(&st, &d, None, 30);
        assert!(!none.contains("self-protection:"), "{none}");
        for state in ["enforce", "audit", "partial", "off"] {
            st.self_protection = Some(SelfProtStatus {
                state: state.into(),
                hooks: Vec::new(),
                reason: None,
            });
            let out = render(&st, &d, None, 30);
            assert!(
                out.contains(&format!("\nself-protection: {state}\n")),
                "{out}"
            );
        }
    }

    /// W5 Task 6: one line per mark and isolation, and the last action;
    /// nothing while idle with response off.
    #[test]
    fn status_text_lists_live_actions() {
        use crate::status::{IsoStatus, LastAction, MarkStatus};
        let mut st = Status {
            tier: "T2".into(),
            heartbeat_ns: 100_000_000_000,
            ..Status::default()
        };
        let (d, _) = decision(&st);
        let idle = render(&st, &d, Some(0), 30);
        assert!(!idle.contains("response:"), "{idle}");

        st.response.enabled = true;
        st.response.marks = vec![
            MarkStatus {
                session: "e-1-2".into(),
                mode: "doom".into(),
                until_boot_ns: 142_000_000_000,
                denied_forks: 3,
                ..MarkStatus::default()
            },
            MarkStatus {
                session: "e-3-4".into(),
                mode: "hold".into(),
                until_boot_ns: 700_000_000_000,
                ..MarkStatus::default()
            },
        ];
        st.response.isolation = Some(IsoStatus {
            mode: "enforce".into(),
            until_boot_ns: 100_000_000_000 + (3 * 3600 + 59 * 60) * 1_000_000_000,
            blocked_in: 120,
            blocked_out: 88,
            state: "active".into(),
            ..IsoStatus::default()
        });
        st.response.last = Some(LastAction {
            id: "i".into(),
            action: "kill_lineage".into(),
            phase: "completed".into(),
            outcome: Some("complete".into()),
            at: jiff::Timestamp::UNIX_EPOCH,
        });
        let out = render(&st, &d, Some(0), 30);
        for want in [
            "response: kill e-1-2 lease 42s, 3 forks denied\n",
            "response: freeze e-3-4 lease 10m0s, 0 forks denied\n",
            "response: host isolated (enforce), 3h59m left, 120 in / 88 out blocked\n",
            "response: last kill_lineage completed complete\n",
        ] {
            assert!(out.contains(want), "{want:?} not in:\n{out}");
        }
        // Enabled with nothing live still says so.
        st.response.marks.clear();
        st.response.isolation = None;
        st.response.last = None;
        let on = render(&st, &d, Some(0), 30);
        assert!(on.contains("response: enabled, nothing live\n"), "{on}");
    }
}
