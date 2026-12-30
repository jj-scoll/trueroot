//! `trueroot explain <event-id>`: why an event looks the way it does.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use jiff::{SignedDuration, Timestamp};
use trueroot_events::{EntityId, Event, EventId};

use super::{EXIT_MALFORMED_ID, EXIT_NOT_FOUND, label, report_read_error, sanitize};
use crate::config::Config;
use crate::replay::CoveragePoint;
use crate::store::{ReadError, StoreReader};

pub fn run(cfg: &Config, id: &str) -> u8 {
    let id: EventId = match id.parse() {
        Ok(id) => id,
        Err(e) => {
            eprintln!("trueroot: {e}");
            return EXIT_MALFORMED_ID;
        }
    };
    let reader = match StoreReader::from_config(cfg) {
        Ok(r) => r,
        Err(e) => return report_read_error(&e),
    };
    let event = match reader.get_event(&id) {
        Ok(Some(e)) => e,
        Ok(None) => {
            eprintln!(
                "no event {id} in store (retention {} days)",
                reader.retention_days()
            );
            return EXIT_NOT_FOUND;
        }
        Err(e) => return report_read_error(&e),
    };
    match render(&event, &reader, cfg.coverage_interval_s) {
        Ok(s) => {
            print!("{s}");
            0
        }
        Err(e) => report_read_error(&e),
    }
}

/// When the store was full, by the first coverage report after `at` or, if
/// that says otherwise or is missing, by the last one before. A full store
/// keeps alerts and refuses the rows of processes.
fn store_full_near(
    reader: &StoreReader,
    at: Timestamp,
    interval_s: u64,
) -> Result<Option<Timestamp>, ReadError> {
    let interval = SignedDuration::from_secs(i64::try_from(interval_s).unwrap_or(i64::MAX));
    let near = interval.saturating_mul(2);
    let since = at.checked_sub(near).unwrap_or(Timestamp::MIN);
    let until = at.checked_add(near).unwrap_or(Timestamp::MAX);
    let (mut before, mut after) = (None, None);
    reader.scan(since, until, &["coverage"], &mut |json| {
        let point = serde_json::from_str(json)
            .ok()
            .and_then(|e| CoveragePoint::from_event(&e));
        match point {
            Some(p) if p.at < at => before = Some(p),
            Some(p) if after.is_none() => after = Some(p),
            _ => {}
        }
    })?;
    let mut full = [after, before].into_iter().flatten();
    Ok(full.find(|p| p.store_degraded).map(|p| p.at))
}

fn render(e: &Event, reader: &StoreReader, interval_s: u64) -> Result<String, ReadError> {
    let mut out = String::new();
    let _ = writeln!(out, "Event");
    let _ = writeln!(out, "  id:       {}", e.event.id);
    let _ = writeln!(out, "  time:     {}", e.timestamp);
    let _ = writeln!(out, "  action:   {}", sanitize(&e.event.action));
    let _ = writeln!(
        out,
        "  outcome:  {}",
        e.event.outcome.as_deref().map_or("-".into(), sanitize)
    );

    let lin = e.lineage.as_ref();
    let file_lines = |out: &mut String| {
        let Some(f) = &e.file else { return };
        let _ = writeln!(out, "  file:     {}", sanitize(&f.path));
        if let Some(d) = &f.directory {
            let _ = writeln!(out, "  directory: {}", sanitize(d));
        }
        if let Some(d) = lin.and_then(|l| l.fs_directory.as_ref()) {
            let what = if d.truncated {
                "cut: there are more directories above"
            } else {
                "from the root of its filesystem"
            };
            let _ = writeln!(out, "  fs directory: {} ({what})", sanitize(&d.path));
        }
        if let Some(n) = f.size {
            let _ = writeln!(out, "  size:     {n} bytes");
        }
        if let Some(h) = &f.hash {
            let _ = writeln!(out, "  sha256:   {}", sanitize(&h.sha256));
        }
    };
    out.push_str("\nRule\n");
    match &e.rule {
        // An antivirus event without a rule (a skip, a restore) still has
        // its file.
        None if e.event.action.starts_with("av_") => {
            out.push_str("  (none)\n");
            file_lines(&mut out);
        }
        None if lin.is_some_and(|l| l.fim.is_some()) => {
            out.push_str("  (not a finding)\n");
        }
        None => out.push_str("  (not a policy match)\n"),
        Some(r) => {
            let _ = writeln!(out, "  id:       {}", sanitize(&r.id));
            let _ = writeln!(out, "  name:     {}", sanitize(&r.name));
            if let Some(c) = lin.and_then(|l| l.object_class.as_deref()) {
                let _ = writeln!(out, "  class:    {}", sanitize(c));
            }
            let mode = lin.and_then(|l| l.mode).map(|m| label(&m));
            let eff = lin.and_then(|l| l.effective).map(|x| label(&x));
            match (mode, eff) {
                (Some(m), Some(x)) => {
                    let _ = writeln!(out, "  mode:     {m} (effective: {x})");
                }
                (Some(m), None) => {
                    let _ = writeln!(out, "  mode:     {m}");
                }
                (None, Some(x)) => {
                    let _ = writeln!(out, "  effective: {x}");
                }
                (None, None) => {}
            }
            if let Some(reason) = lin.and_then(|l| l.reason.as_deref()) {
                let _ = writeln!(out, "  reason:   {}", sanitize(reason));
            }
            match (&r.ruleset, &r.license) {
                (Some(s), Some(l)) => {
                    let _ = writeln!(out, "  source:   {} (license {})", sanitize(s), sanitize(l));
                }
                (Some(s), None) => {
                    let _ = writeln!(out, "  source:   {}", sanitize(s));
                }
                (None, Some(l)) => {
                    let _ = writeln!(out, "  license:  {}", sanitize(l));
                }
                (None, None) => {}
            }
            if let Some(a) = &r.author {
                let _ = writeln!(out, "  author:   {}", sanitize(a));
            }
            // W1 fields, each printed only when the event has it.
            if let Some(h) = lin.and_then(|l| l.hook.as_deref()) {
                let _ = writeln!(out, "  hook:     {}", sanitize(h));
            }
            if let Some(g) = lin.and_then(|l| l.launch_guard.as_ref()) {
                let flag = g.flag.as_deref().map_or("(none found)".into(), sanitize);
                let _ = writeln!(out, "  flag:     {flag}");
                let terminal = if g.interactive { "yes" } else { "no" };
                let _ = writeln!(out, "  terminal: {terminal}");
                if let Some(p) = &g.allowed_parent {
                    let _ = writeln!(out, "  parent:   {} (allowlisted)", sanitize(p));
                }
                let scan = if g.scan_complete {
                    "complete"
                } else {
                    "incomplete"
                };
                let _ = writeln!(out, "  scan:     {scan}");
                let _ = writeln!(out, "  argv:     from {}", label(&g.argv_source));
            }
            if let Some(s) = lin.and_then(|l| l.self_protection.as_ref()) {
                let _ = writeln!(out, "  hook:     {}", sanitize(&s.hook));
                let _ = writeln!(out, "  target:   {}", sanitize(&s.target));
            }
            file_lines(&mut out);
        }
    }

    if let Some(s) = lin.and_then(|l| l.scan.as_ref()) {
        out.push_str("\nScan\n");
        if let Some(t) = &s.trigger {
            let _ = writeln!(out, "  trigger:  {}", sanitize(t));
        }
        if let Some(n) = s.rules_epoch {
            let _ = writeln!(out, "  rules epoch: {n}");
        }
        if let Some(r) = &s.skip_reason {
            let _ = writeln!(out, "  skip reason: {}", sanitize(r));
        }
        match (s.repeat_count, &s.first_event_id) {
            (Some(n), Some(id)) => {
                let _ = writeln!(out, "  repeats:  {n} (of event {id})");
            }
            (Some(n), None) => {
                let _ = writeln!(out, "  repeats:  {n}");
            }
            (None, Some(id)) => {
                let _ = writeln!(out, "  repeat of: {id}");
            }
            (None, None) => {}
        }
        if let Some(q) = &s.quarantine_id {
            let _ = writeln!(out, "  quarantine id: {}", sanitize(q));
        }
        if let Some(q) = &s.quarantine_error {
            let _ = writeln!(out, "  quarantine error: {}", sanitize(q));
        }
        if !s.killed_pids.is_empty() {
            let pids: Vec<String> = s.killed_pids.iter().map(u32::to_string).collect();
            let _ = writeln!(out, "  killed pids: {}", pids.join(", "));
        }
        if let Some(n) = s.holders_remaining {
            let _ = writeln!(out, "  holders remaining: {n}");
        }
    }

    if let Some(f) = lin.and_then(|l| l.fim.as_ref()) {
        out.push_str("\nFile change\n");
        let path = e.file.as_ref().map_or("-".into(), |x| sanitize(&x.path));
        let _ = writeln!(out, "  path:     {path}");
        let _ = writeln!(out, "  op:       {}", label(&f.op));
        let _ = writeln!(out, "  verdict:  {}", f.verdict.as_str());
        let _ = writeln!(out, "  set:      {}", sanitize(&f.set));
        let _ = writeln!(out, "  mode:     {}", f.mode.as_str());
        match &f.truth {
            Some(t) => {
                let pkg = t
                    .package
                    .as_deref()
                    .map_or(String::new(), |p| format!(", package {}", sanitize(p)));
                let _ = writeln!(
                    out,
                    "  truth:    {} ({}{pkg})",
                    sanitize(&t.source),
                    t.strength.as_str()
                );
            }
            None => out.push_str("  truth:    (no source knows this path)\n"),
        }
        if let Some(t) = &f.txn {
            let _ = writeln!(out, "  txn:      {}", sanitize(t));
        }
        if let Some(n) = f.baseline_seq {
            let _ = writeln!(out, "  baseline: record {n}");
        }
        if f.redacted {
            out.push_str("  hashes:   redacted (they stay in the root-only baseline)\n");
        }
        if f.skipped_by_size {
            out.push_str("  hashes:   none, the file is larger than fim_max_hash_bytes\n");
        }
        if let Some(reason) = lin
            .and_then(|l| l.reason.as_deref())
            .filter(|_| e.rule.is_none())
        {
            let _ = writeln!(out, "  reason:   {}", sanitize(reason));
        }
        if e.process.is_none() {
            out.push_str("  writer:   unknown (found by a scan, not seen as it happened)\n");
        }
    }

    out.push_str("\nLineage chain (root to self)\n");
    let chain: Vec<EntityId> = match lin {
        Some(l) if !l.chain.is_empty() => l.chain.clone(),
        _ => e.process.iter().map(|p| p.entity_id.clone()).collect(),
    };
    if chain.is_empty() {
        out.push_str("  (event has no process)\n");
    }
    let mut missing = false;
    let mut unread = BTreeMap::new();
    for (i, ent) in chain.iter().enumerate() {
        let n = i + 1;
        let ent_s = sanitize(ent.as_str());
        match reader.process(ent, &mut unread)? {
            Some(p) => {
                let _ = writeln!(
                    out,
                    "  {n}. {ent_s}  {}  {}",
                    sanitize(&p.exe),
                    sanitize(&p.args.join(" "))
                );
            }
            None => {
                missing = true;
                let _ = writeln!(out, "  {n}. {ent_s}  (process not in store)");
            }
        }
        for o in lin.map_or(&[][..], |l| &l.tag_origin[..]) {
            if o.entity == *ent {
                let cat = o
                    .catalogue_id
                    .as_deref()
                    .map_or(String::new(), |c| format!(", catalogue {}", sanitize(c)));
                let _ = writeln!(
                    out,
                    "       +{}: {} match{cat}",
                    label(&o.tag),
                    label(&o.match_kind).replace('_', " ")
                );
            }
        }
    }

    if missing {
        for (day, why) in &unread {
            let _ = writeln!(
                out,
                "  note: the store's file of {day} could not be read, and may have it: {}",
                sanitize(why)
            );
        }
    }
    if missing && let Some(at) = store_full_near(reader, e.timestamp, interval_s)? {
        let _ = writeln!(
            out,
            "  note: the store was full at {at}; what started while it was full is not in it"
        );
    }

    out.push_str("\nTags\n");
    match lin.and_then(|l| l.tags.as_ref()) {
        Some(t) if !t.is_empty() => {
            for tag in t {
                let _ = writeln!(out, "  {}", label(tag));
            }
        }
        _ => out.push_str("  (none)\n"),
    }
    Ok(out)
}
