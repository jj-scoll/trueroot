//! `trueroot plan [--since 7d] [--policy FILE] [--json]`: what a policy
//! would have denied, replayed from the stored `policy_match` events with
//! the reference evaluator ([`crate::replay`]).
//!
//! Read-only: it opens the store read-only, reads the candidate, the policy
//! in force and `status.json`, and writes nothing. It never hands a policy
//! to the daemon.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::Instant;

use jiff::Timestamp;
use serde::Serialize;
use trueroot_common::{InodeKey, fsid::Mounts};
use trueroot_events::{Event, Mode};
use trueroot_policy::{
    ACTION_DENY, CompiledPolicy, FsResolver, MODE_ENFORCE, ObjectClass, Policy, PolicyError,
    SelfPaths, Warning,
};

use super::{EXIT_ERROR, EXIT_PERMISSION, label, report_read_error, sanitize};
use crate::config::Config;
use crate::policy_maps::{self, ACTIVE, SHIPPED, SourceError};
use crate::replay::{
    CoveragePoint, Evidence, Replay, Replayed, Tally, Unresolved, WatchedRule, deny_rules, evidence,
};
use crate::status;
use crate::store::{DayScan, StoreReader};
use crate::watched::Watched;

/// The replay ran, and the record does not cover all of it.
pub const EXIT_INCOMPLETE: u8 = 1;
/// The candidate does not parse, check or compile, or `--since` is no
/// duration.
pub const EXIT_INVALID: u8 = 2;

/// What a replay cannot reproduce, printed with every report.
const LIMITS: [&str; 10] = [
    "Only matches are recorded: an open that no rule of the policy then in force matched \
     left no record, so a class, path or tag the candidate adds has nothing to replay.",
    "A rule counts as recorded in a coverage report only when the policy then in force had \
     a rule with the same tags or decoy paths and the same except_openers, on a class with \
     the same hooks and suffixes, and the same id, paths, names and exclusions (with the \
     same [web] roots) for every class: any class can take a file from another one, so a \
     candidate that adds, drops, renames or moves any class has no recorded rule. Reports \
     from a daemon that did not yet write these signatures count as not recorded. What an \
     except_openers name resolved to and the daemon's own files may have changed all the \
     same.",
    "Files are compared as each apply of the policy found them and as they are now: one \
     that was replaced or made in between, or renamed into its class since the last apply, \
     is named above. Not seen: \
     a file that came and went between two applies, one that did not fit the kernel map and is \
     gone, one replaced twice by the same inode number, and what was made between a boot and \
     the daemon's start. In a directory of a class nothing watches what is on another file \
     system mounted below it, or what a link there leads to outside.",
    "except_openers are today's files: where an exception could change the answer, a \
     record whose opener key does not fit today's file at its executable's path, or whose \
     executable is gone, is marked uncertain. A program that still exists and is no longer \
     what an except_openers name resolves to (python3 now pointing at another version), \
     or was replaced and its old inode number reused, is not detected, also when the \
     program was replaced in place as well.",
    "Not checked: a catalogue change during the window changes who is tagged, so earlier \
     opens left no record; a file below the kernel's directory walk bound is in no class \
     (dir_walk_truncated is not counted); an inode that was in two classes is flagged only \
     when one of them had a deny rule then.",
    "Counted as loss: a rise in kernel_drops policy_match, seq_gap, scratch_miss, \
     tgid_map_full, argv_truncated or exec_skipped, or in userspace_drops alerts or telemetry (less the \
     exec events detection did not evaluate; it still counts lines the ECS file refused and \
     telemetry a full queue or the store refused, which are no policy match and cannot be \
     told apart; from a daemon without pipeline.queue_dropped_alerts, what a full queue \
     refused can be a match too); any \
     tamper in a report; a failed hook of a deny rule's class; a report with after_crash (how \
     much was lost is not known); fewer than two reports. Not seen: what was lost before the \
     window's first report or after a daemon's last one, a restart that no counter shows (none \
     went down), and a crash that no report has: the next daemon wrote none yet, came after a \
     reboot, or is from before after_crash.",
    "A record names one hook: a write or exec open recorded as file_open, and the second \
     name of a link or rename, are not replayed.",
    "A record with a bare file name (a file below a tree class's top directory) is placed \
     only by its inode, or by its recorded class when that lists names; inodes and paths are looked up in today's filesystem.",
    "File rules only: egress, the launch guard and response actions (kill, isolate) are \
     not replayed.",
    "Nothing is denied below tier T2 or with enforce_enabled = false, whatever a rule's \
     mode.",
];

#[derive(Serialize)]
struct Candidate {
    /// The file, or `shipped policy`.
    source: String,
    /// Every deny rule was promoted to enforce (no `--policy`).
    promoted: bool,
}

#[derive(Serialize)]
struct Window {
    since: Timestamp,
    until: Timestamp,
    /// `--since` reached past `retention_days` and was shortened.
    clamped: bool,
}

/// The host as it is now, from the config and `status.json`.
#[derive(Serialize)]
struct Host {
    /// `None`: no daemon is running.
    tier: Option<String>,
    enforce_enabled: bool,
}

#[derive(Serialize)]
struct Day {
    day: String,
    bytes: u64,
    rows: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct Scan {
    days: Vec<Day>,
    /// Stored rows that are not an event this build can read.
    unparsed: u64,
    elapsed_ms: u64,
}

/// A file of a deny rule's class that the kernel did not watch.
#[derive(Serialize)]
struct Unwatched {
    class: String,
    path: String,
    /// The apply that still found the file from before.
    from: Timestamp,
    /// The apply that found this one; `None`: it is still not watched.
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<Timestamp>,
}

#[derive(Serialize)]
struct Report {
    candidate: Candidate,
    window: Window,
    host: Host,
    #[serde(flatten)]
    replay: Replayed,
    evidence: Evidence,
    unwatched: Vec<Unwatched>,
    scan: Scan,
    /// Nothing below says a record is missing or an answer assumed.
    complete: bool,
    incomplete: Vec<String>,
    limits: [&'static str; 10],
}

/// `90`, `90s`, `15m`, `4h` or `7d`, in seconds.
pub(crate) fn parse_since(s: &str) -> Result<u64, String> {
    let bad = || format!("{s:?} is not a duration (90s, 15m, 4h, 7d)");
    match s.strip_suffix('d') {
        Some(days) if !days.is_empty() && days.bytes().all(|b| b.is_ascii_digit()) => days
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(86_400))
            .ok_or_else(bad),
        Some(_) => Err(bad()),
        None => super::response::parse_duration(s).map_err(|_| bad()),
    }
}

/// Reads `path`; on failure prints why and returns the exit code.
fn read(path: &Path) -> Result<String, u8> {
    fs::read_to_string(path).map_err(|e| {
        eprintln!("trueroot: reading {}: {e}", path.display());
        if e.kind() == ErrorKind::PermissionDenied {
            EXIT_PERMISSION
        } else {
            EXIT_ERROR
        }
    })
}

/// Compiles the candidate against this host, as `policy check` does and
/// with its messages.
fn compile(shown: &str, src: &str) -> Result<(Policy, CompiledPolicy), u8> {
    match policy_maps::compile_source(src, &SelfPaths::default()) {
        Ok((p, c)) => {
            for w in &c.warnings {
                eprintln!("{shown}: warning: {}", sanitize(&w.to_string()));
            }
            Ok((p, c))
        }
        Err(SourceError::Policy(PolicyError::Parse { line, col, message })) => {
            eprintln!("{shown}:{line}:{col}: {}", sanitize(message.trim_end()));
            Err(EXIT_INVALID)
        }
        Err(SourceError::Policy(PolicyError::Check(errs))) => {
            for e in errs {
                eprintln!("{shown}: {}", sanitize(&e.to_string()));
            }
            Err(EXIT_INVALID)
        }
        Err(SourceError::Policy(e)) => {
            eprintln!("{shown}: {}", sanitize(&e.to_string()));
            Err(EXIT_INVALID)
        }
        Err(e @ SourceError::Host(_)) => {
            eprintln!("trueroot: {e}");
            Err(EXIT_ERROR)
        }
    }
}

/// The candidate: `--policy` as written, else the policy in force (the
/// shipped one when none was ever applied) with every deny rule promoted to
/// enforce.
fn candidate(cfg: &Config, file: Option<&Path>) -> Result<(Candidate, Policy, CompiledPolicy), u8> {
    if let Some(file) = file {
        let shown = file.display().to_string();
        let (p, c) = compile(&shown, &read(file)?)?;
        return Ok((
            Candidate {
                source: shown,
                promoted: false,
            },
            p,
            c,
        ));
    }
    let active = policy_maps::policy_dir(&cfg.state_dir).join(ACTIVE);
    let (shown, src) = if active.exists() {
        (active.display().to_string(), read(&active)?)
    } else {
        ("shipped policy".to_owned(), SHIPPED.to_owned())
    };
    let (p, mut c) = compile(&shown, &src)?;
    // Promoted after the compile: the question is what these rules would
    // deny, and `policy check` on the edited file is where a rule that
    // cannot be enforced on this host is refused.
    for (_, set) in &mut c.rules {
        for e in set.rules.iter_mut().filter(|e| e.action == ACTION_DENY) {
            e.mode = MODE_ENFORCE;
        }
    }
    Ok((
        Candidate {
            source: shown,
            promoted: true,
        },
        p,
        c,
    ))
}

/// The running daemon's tier, from `status.json`.
fn tier(cfg: &Config) -> Option<String> {
    let raw = fs::read(cfg.run_dir.join(status::FILE_NAME)).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    v.get("tier")?.as_str().map(str::to_owned)
}

/// Everything that makes the answer less than the whole truth of the window.
fn incomplete(r: &Replayed, e: &Evidence, days: &[DayScan], unparsed: u64) -> Vec<String> {
    let mut why = Vec::new();
    let mut add = |n: u64, what: &str| {
        if n > 0 {
            why.push(format!("{n} {what}"));
        }
    };
    add(
        r.unresolved.iter().map(|u| u.count).sum(),
        "record(s) could not be placed in the candidate (unresolved)",
    );
    add(
        r.opener_assumed,
        "record(s) decided without the opener, which was not recorded and matters",
    );
    add(
        r.opener_uncertain,
        "record(s) whose recorded opener does not fit today's file at the executable's path, \
         where a rule's except_openers could change the answer",
    );
    add(
        r.skipped.decode_problem + r.skipped.unreadable + unparsed,
        "stored record(s) could not be read",
    );
    add(
        u64::from(e.reports == 0),
        "window without a single coverage report (no coverage report at all)",
    );
    add(
        u64::from(e.reports == 1),
        "coverage report in the window only: a loss shows as a counter's rise between two \
         reports, so none can be read",
    );
    add(
        e.gaps.len() as u64,
        "stretch(es) with no coverage report: the daemon was not running, or the store \
         does not reach back that far",
    );
    add(
        e.kernel_lost,
        "match record(s) the kernel counted as dropped",
    );
    add(e.userspace_lost, "alert(s) the daemon counted as dropped");
    add(
        e.store_degraded_reports,
        "coverage report(s) written while the store was degraded",
    );
    add(
        e.below_t2_reports,
        "coverage report(s) from below tier T2, where no file hook runs",
    );
    add(
        e.after_crash_reports,
        "coverage report(s) with after_crash: a daemon before did not stop in order, and \
         records from before the crash can be missing",
    );
    add(
        days.iter().filter(|d| d.error.is_some()).count() as u64,
        "day file(s) could not be read",
    );
    for c in &e.other_lost {
        why.push(format!(
            "{} {}: {}",
            c.count,
            c.name,
            match c.name.as_str() {
                "kernel_drops.seq_gap" => "record(s) the ring buffer reserved and never delivered",
                "kernel_drops.exec_skipped" =>
                    "exec(s) the kernel skipped trueroot's exec program for, whose processes may \
                     have run untagged",
                "userspace_drops.telemetry" =>
                    "event(s) the daemon dropped, of any kind (ring records the decoder could not \
                     read, telemetry a full queue or the store refused, lines the ECS file \
                     refused), a policy match among them or not; exec events detection did not \
                     evaluate are left out",
                "kernel_drops.tgid_map_full" =>
                    "process(es) with no lineage row, whose threads may have run untagged",
                _ =>
                    "exec(s) decided without all of their inputs, which may have left a \
                      process untagged",
            }
        ));
    }
    for c in &e.tamper {
        why.push(format!(
            "{} coverage report(s) with tamper {}: {}",
            c.count,
            c.name,
            match c.name.as_str() {
                "object_in_two_classes" =>
                    "an inode was in two classes, and one with a deny rule did not hold it, \
                     so its opens left no record of that rule",
                "ring_gap" => "ring records were reserved and never delivered",
                "links_removed" | "links_replaced" =>
                    "a hook's link was gone or replaced, so the hook may not have run",
                "canary_missing" => "the daemon's own canary exec left no record",
                _ => "the kernel's view of the hooks was filtered, so they may not have run",
            }
        ));
    }
    for c in &e.hooks_failed {
        why.push(format!(
            "{} coverage report(s) in which hook {}, which a deny rule's class listens on, \
             was not attached",
            c.count, c.name
        ));
    }
    for w in e.rules.iter().filter(|w| w.recorded_reports < e.reports) {
        why.push(format!(
            "rule {} was being recorded in {} of {} coverage reports; what only it would \
             match was not recorded for the rest and cannot be replayed",
            w.rule, w.recorded_reports, e.reports
        ));
    }
    why
}

/// The files of the deny rules' classes that were not watched for some of
/// the window, by the daemon's list of what each apply keyed; what is not
/// known goes to `why`. Nothing without a coverage report or a deny rule:
/// then there is no evidence to doubt, or none is asked for.
fn unwatched(
    cfg: &Config,
    (model, compiled): (&Policy, &CompiledPolicy),
    rules: &[WatchedRule],
    points: &[CoveragePoint],
    since: Timestamp,
    why: &mut Vec<String>,
) -> Vec<Unwatched> {
    const UNKNOWN: &str = "which files were watched is not known";
    if rules.is_empty() || points.is_empty() {
        return Vec::new();
    }
    let dir = policy_maps::policy_dir(&cfg.state_dir);
    let lists = Watched::read(&dir).and_then(|then| Ok((then, Watched::of(model, compiled)?)));
    let (then, now) = match lists {
        Ok(l) => l,
        Err(e) => {
            why.push(format!(
                "{UNKNOWN}: reading {}: {e} (the daemon writes it when it applies a policy)",
                dir.join(crate::watched::FILE).display()
            ));
            return Vec::new();
        }
    };
    if then.classes != now.classes {
        why.push(format!(
            "{UNKNOWN}: the policy applied at {} has other classes than the candidate",
            then.applied_at
        ));
        return Vec::new();
    }
    let known = rules.iter().map(|r| then.known_since_for(&r.class)).max();
    if let Some(known) = known.filter(|known| points.iter().any(|p| p.at < *known)) {
        why.push(format!("{UNKNOWN} before {known}"));
    }
    let past = then.changed.iter().filter(|c| c.to > since);
    let mut all: Vec<Unwatched> = past
        .map(|c| Unwatched {
            class: c.class.clone(),
            path: c.path.clone(),
            from: c.from,
            to: Some(c.to),
        })
        .collect();
    all.extend(
        now.changed_since(&then)
            .into_iter()
            .map(|(class, path)| Unwatched {
                class,
                path,
                from: then.applied_at,
                to: None,
            }),
    );
    all.retain(|u| rules.iter().any(|r| r.class == u.class));
    all.sort_by(|a, b| (&a.class, a.to, &a.path).cmp(&(&b.class, b.to, &b.path)));
    for files in all.chunk_by(|a, b| a.class == b.class && a.to.is_none() == b.to.is_none()) {
        let shown: Vec<&str> = files.iter().take(3).map(|u| u.path.as_str()).collect();
        let more = match files.len() - shown.len() {
            0 => String::new(),
            n => format!(" and {n} more (all of them with --json)"),
        };
        let shown = format!("{}{more}", shown.join(", "));
        let (n, class) = (files.len(), &files[0].class);
        why.push(if files[0].to.is_none() {
            format!(
                "{n} file(s) of class {class} are not watched: they were replaced, made or \
                 renamed after the policy was applied at {}, and what opens them leaves no record: {shown}. \
                 A daemon restart or `trueroot policy apply <file>` finds them",
                then.applied_at
            )
        } else {
            format!(
                "{n} file(s) of class {class} were not watched for a part of the window: they \
                 were replaced, made or renamed between two applies of the policy, and what opened them \
                 until the second left no record: {shown}"
            )
        });
    }
    all
}

fn render(r: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Plan: replay of recorded policy matches");
    let _ = writeln!(
        out,
        "  candidate: {}, {}",
        sanitize(&r.candidate.source),
        if r.candidate.promoted {
            "every deny rule promoted to enforce"
        } else {
            "as written"
        }
    );
    let _ = writeln!(out, "  window:    {} to {}", r.window.since, r.window.until);
    let _ = writeln!(
        out,
        "  host now:  {}, enforce_enabled = {} (nothing is denied below T2 or with \
         enforcement off)",
        r.host.tier.as_deref().map_or_else(
            || "no daemon running".to_owned(),
            |t| format!("tier {}", sanitize(t))
        ),
        r.host.enforce_enabled
    );
    let _ = writeln!(out, "  records:   {} policy_match", r.replay.records);

    for rule in &r.replay.rules {
        let _ = writeln!(
            out,
            "\nrule {} (class {}, {}): would {} {}",
            sanitize(&rule.rule),
            sanitize(&rule.class),
            label(&rule.mode),
            if rule.mode == Mode::Enforce {
                "deny"
            } else {
                "audit"
            },
            rule.records
        );
        if let Some(w) = r
            .evidence
            .rules
            .iter()
            .find(|w| w.rule == rule.rule && w.recorded_reports < r.evidence.reports)
        {
            let _ = writeln!(
                out,
                "  NOT RECORDED in {} of {} coverage reports: what only this rule would match \
                 is not in the record and cannot be replayed",
                r.evidence.reports - w.recorded_reports,
                r.evidence.reports
            );
        }
        for g in &rule.groups {
            let tags: Vec<String> = g.tags.iter().map(label).collect();
            let _ = writeln!(
                out,
                "  {:>6}  {} -> {}  [{}] {}",
                g.count,
                sanitize(&g.executable),
                sanitize(&g.path),
                tags.join(", "),
                sanitize(&g.hook)
            );
            let then: Vec<String> = g.recorded.iter().map(|(k, n)| format!("{k} {n}")).collect();
            let _ = writeln!(
                out,
                "          {} to {}; recorded then: {}",
                g.first,
                g.last,
                then.join(", ")
            );
            if g.opener_assumed {
                let _ = writeln!(
                    out,
                    "          opener not recorded: assumes it was not one of the rule's \
                     exceptions{}",
                    g.if_opener_is_todays_executable.as_deref().map_or_else(
                        String::new,
                        |o| format!("; with today's file at that path: {}", sanitize(o))
                    )
                );
            }
            if g.opener_uncertain {
                let _ = writeln!(
                    out,
                    "          opener uncertain: the recorded key is not today's file at that \
                     path, and the rule's exceptions are today's files{}",
                    g.if_opener_is_todays_executable.as_deref().map_or_else(
                        String::new,
                        |o| format!("; with today's file at that path: {}", sanitize(o))
                    )
                );
            }
            let _ = writeln!(out, "          e.g. trueroot explain {}", g.example);
        }
    }

    let _ = writeln!(
        out,
        "\nallowed by an allow rule: {}\nexcepted by except_openers: {}\nno rule matched: {}",
        r.replay.allowed, r.replay.excepted, r.replay.no_match
    );
    let unresolved: u64 = r.replay.unresolved.iter().map(|u| u.count).sum();
    let _ = writeln!(out, "unresolved: {unresolved}");
    for u in &r.replay.unresolved {
        let _ = writeln!(
            out,
            "  {:>6}  {}  ({}; e.g. {})",
            u.count,
            sanitize(&u.path),
            match u.reason {
                Unresolved::NameOnly => "name only, inode not in the candidate",
                Unresolved::NotInCandidate => "not in a class of the candidate, or replaced since",
            },
            u.example
        );
    }
    let s = &r.replay.skipped;
    let _ = writeln!(
        out,
        "skipped: {} on trueroot's own files, {} on files opened by handle, {} decode problems, {} \
         unreadable",
        s.self_class,
        s.unplaced,
        s.decode_problem,
        s.unreadable + r.scan.unparsed
    );

    let e = &r.evidence;
    let _ = writeln!(out, "\nEvidence");
    let _ = writeln!(out, "  coverage reports: {}", e.reports);
    for g in &e.gaps {
        let _ = writeln!(out, "  no coverage report from {} to {}", g.from, g.to);
    }
    let _ = writeln!(
        out,
        "  records lost: {} in the kernel, {} in the daemon",
        e.kernel_lost, e.userspace_lost
    );
    if e.walks_cut > 0 {
        let _ = writeln!(
            out,
            "  note: {} exec(s) whose ancestor walk stopped at its bound were taken as having \
             no terminal (AGENT_UNSAFE_LAUNCH): a rule on that tag may list more than it \
             should, nothing is missing",
            e.walks_cut
        );
    }
    for w in &e.rules {
        let _ = writeln!(
            out,
            "  rule {}: recorded in {} of {} reports",
            sanitize(&w.rule),
            w.recorded_reports,
            e.reports
        );
    }
    let rows: u64 = r.scan.days.iter().map(|d| d.rows).sum();
    let bytes: u64 = r.scan.days.iter().map(|d| d.bytes).sum();
    let _ = writeln!(
        out,
        "  store: {} day files, {} bytes, {} rows read in {} ms",
        r.scan.days.len(),
        bytes,
        rows,
        r.scan.elapsed_ms
    );
    for d in &r.scan.days {
        if let Some(err) = &d.error {
            let _ = writeln!(out, "  day {} not read: {}", d.day, sanitize(err));
        }
    }

    if r.complete {
        let _ = writeln!(out, "\nEvidence is complete for this window.");
    } else {
        let _ = writeln!(out, "\nEvidence is INCOMPLETE:");
        for why in &r.incomplete {
            let _ = writeln!(out, "  - {}", sanitize(why));
        }
    }
    let _ = writeln!(out, "\nLimits of this replay");
    for l in &r.limits {
        let _ = writeln!(out, "  - {l}");
    }
    out
}

pub fn run(cfg: &Config, since: &str, policy: Option<&Path>, json: bool) -> u8 {
    let wanted = match parse_since(since) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("trueroot: --since: {e}");
            return EXIT_INVALID;
        }
    };
    let (candidate, model, compiled) = match candidate(cfg, policy) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let reader = match StoreReader::from_config(cfg) {
        Ok(r) => r,
        Err(e) => return report_read_error(&e),
    };
    // The store keeps today's file and `retention_days` days before it.
    let retention = cfg.retention_days.saturating_add(1).saturating_mul(86_400);
    let clamped = wanted > retention;
    if clamped {
        eprintln!(
            "trueroot: note: --since {since} is longer than the store keeps \
             (retention_days = {}); replaying that much",
            cfg.retention_days
        );
    }
    let until = Timestamp::now();
    let span = i64::try_from(wanted.min(retention)).unwrap_or(i64::MAX);
    let since = until
        .checked_sub(jiff::SignedDuration::from_secs(span))
        .unwrap_or(Timestamp::UNIX_EPOCH);

    // The file an executable's path names today, for records without an
    // opener; asked once per path.
    let mounts = Mounts::read().ok();
    let seen: RefCell<HashMap<String, Vec<InodeKey>>> = RefCell::new(HashMap::new());
    let today = |path: &str| -> Vec<InodeKey> {
        seen.borrow_mut()
            .entry(path.to_owned())
            .or_insert_with(|| {
                mounts
                    .as_ref()
                    .and_then(|m| m.inode_key_for(Path::new(path)).ok())
                    .into_iter()
                    .collect()
            })
            .clone()
    };

    let started = Instant::now();
    let mut replay = Replay::new(&compiled);
    let mut tally = Tally::default();
    let mut points = Vec::new();
    let mut unparsed = 0u64;
    let scanned = reader.scan(since, until, &["policy_match", "coverage"], &mut |json| {
        let Ok(e) = serde_json::from_str::<Event>(json) else {
            unparsed += 1;
            return;
        };
        if e.event.action == "coverage" {
            points.extend(CoveragePoint::from_event(&e));
        } else {
            tally.add(&mut replay, &e, &today);
        }
    });
    let scanned = match scanned {
        Ok(s) => s,
        Err(e) => return report_read_error(&e),
    };
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let replayed = tally.finish(&compiled);
    let rules = deny_rules(&model);
    let hooks: Vec<String> = policy_maps::class_hooks(&compiled)
        .into_iter()
        .filter(|(class, _)| rules.iter().any(|r| r.class == *class))
        .flat_map(|(_, hooks)| hooks)
        .collect();
    let evidence = evidence(
        &points,
        since,
        until,
        cfg.coverage_interval_s,
        &rules,
        &hooks,
    );
    let mut incomplete = incomplete(&replayed, &evidence, &scanned.days, unparsed);
    // An exception that names no file today is empty here, whatever it was
    // while the record was made: no recorded opener can be checked against
    // it, and that program's own opens read as denials.
    for w in &compiled.warnings {
        match w {
            Warning::OpenersNotFound { names, rules } => incomplete.push(format!(
                "except_openers entry {} of rule {} names no file today: the exception is \
                 empty in this replay, so what that program opened is counted as denied",
                names
                    .iter()
                    .map(|n| format!("{n:?}"))
                    .collect::<Vec<_>>()
                    .join(", "),
                rules.join(", ")
            )),
            // An excluded file that did not fit is watched as a member.
            Warning::LeftOut {
                class,
                map,
                count,
                max,
                excluded: false,
            } if rules.iter().any(|r| r.class == *class) => incomplete.push(format!(
                "{count} file(s) of class {class} did not fit the kernel map {map}, which holds \
                 {max} for all classes, and are not watched: what opens them leaves no record"
            )),
            _ => {}
        }
    }
    match FsResolver::system() {
        Ok(resolver) => {
            let denied = |c: &&ObjectClass| rules.iter().any(|r| r.class == c.id);
            for c in model.object_class.iter().filter(denied) {
                for dir in resolver.unreadable(&c.paths) {
                    incomplete.push(format!(
                        "{} could not be read: which files of class {} are in it, and whether \
                         they are watched, is not known",
                        dir.display(),
                        c.id
                    ));
                }
            }
        }
        Err(e) => incomplete.push(format!("reading the mount table: {e}")),
    }
    let unwatched = unwatched(
        cfg,
        (&model, &compiled),
        &rules,
        &points,
        since,
        &mut incomplete,
    );
    let report = Report {
        candidate,
        window: Window {
            since,
            until,
            clamped,
        },
        host: Host {
            tier: tier(cfg),
            enforce_enabled: cfg.enforce_enabled,
        },
        replay: replayed,
        evidence,
        unwatched,
        scan: Scan {
            days: scanned
                .days
                .into_iter()
                .map(|d| Day {
                    day: d.day.to_string(),
                    bytes: d.bytes,
                    rows: d.rows,
                    error: d.error,
                })
                .collect(),
            unparsed,
            elapsed_ms,
        },
        complete: incomplete.is_empty(),
        incomplete,
        limits: LIMITS,
    };
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("trueroot: {e}");
                return EXIT_ERROR;
            }
        }
    } else {
        print!("{}", render(&report));
    }
    if report.complete { 0 } else { EXIT_INCOMPLETE }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_takes_seconds_minutes_hours_and_days() {
        assert_eq!(parse_since("90"), Ok(90));
        assert_eq!(parse_since("90s"), Ok(90));
        assert_eq!(parse_since("15m"), Ok(900));
        assert_eq!(parse_since("4h"), Ok(14_400));
        assert_eq!(parse_since("7d"), Ok(604_800));
        for bad in [
            "",
            "d",
            "-1d",
            "1.5d",
            "7 d",
            "soon",
            "99999999999999999999d",
        ] {
            assert!(parse_since(bad).is_err(), "{bad}");
        }
    }
}
