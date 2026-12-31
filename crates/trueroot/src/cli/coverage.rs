//! `trueroot coverage [--json]`: the latest coverage event in the store.

use std::fmt::Write as _;

use trueroot_events::Event;

use super::{EXIT_ERROR, EXIT_NOT_FOUND, report_read_error, sanitize};
use crate::config::Config;
use crate::coverage::AFTER_CRASH;
use crate::store::StoreReader;

pub fn run(cfg: &Config, json: bool) -> u8 {
    let reader = match StoreReader::from_config(cfg) {
        Ok(r) => r,
        Err(e) => return report_read_error(&e),
    };
    let event = match reader.latest_coverage() {
        Ok(Some(e)) => e,
        Ok(None) => {
            eprintln!(
                "trueroot: no coverage event in store (retention {} days); the daemon writes one every {}s",
                reader.retention_days(),
                cfg.coverage_interval_s
            );
            return EXIT_NOT_FOUND;
        }
        Err(e) => return report_read_error(&e),
    };
    if json {
        match serde_json::to_string_pretty(&event) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("trueroot: {e}");
                return EXIT_ERROR;
            }
        }
    } else {
        print!("{}", render(&event));
    }
    0
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".to_owned()
    } else {
        items
            .iter()
            .map(|s| sanitize(s))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// A missing field means "not reported", never zero.
pub fn render(e: &Event) -> String {
    let cov = e.lineage.as_ref().and_then(|l| l.coverage.as_ref());
    let mut out = String::new();
    let _ = writeln!(out, "coverage at {} (event {})", e.timestamp, e.event.id);
    let Some(c) = cov else {
        out.push_str("  (event carries no coverage data)\n");
        return out;
    };
    let or_na = |v: Option<String>| v.unwrap_or_else(|| "not reported".to_owned());
    let _ = writeln!(out, "  status:               {}", c.status.as_str());
    let _ = writeln!(out, "  tier:                 {}", sanitize(&c.tier));
    let _ = writeln!(out, "  tier reasons:         {}", list(&c.tier_reasons));
    if c.after_crash {
        let _ = writeln!(out, "  after a crash:        {AFTER_CRASH}");
    }
    let _ = writeln!(out, "  attached hooks:       {}", list(&c.hooks_attached));
    let failed: Vec<String> = c
        .hooks_failed
        .iter()
        .map(|h| format!("{} ({})", h.hook, h.reason))
        .collect();
    let _ = writeln!(out, "  failed hooks:         {}", list(&failed));
    let k = &c.kernel_drops;
    let _ = writeln!(
        out,
        "  kernel drops:         exec {} exit {} policy_match {} scratch_miss {} tgid_map_full {} fork {} argv_truncated {}",
        k.exec, k.exit, k.policy_match, k.scratch_miss, k.tgid_map_full, k.fork, k.argv_truncated
    );
    let _ = writeln!(
        out,
        "                        guard_scan_incomplete {} guard_argv_unreadable {} ancestor_walk_truncated {} dir_walk_truncated {} record_only_limited {}",
        k.guard_scan_incomplete,
        k.guard_argv_unreadable,
        k.ancestor_walk_truncated,
        k.dir_walk_truncated,
        k.record_only_limited
    );
    let _ = writeln!(
        out,
        "                        exec_skipped {} fork_skipped {} exit_skipped {}",
        k.exec_skipped, k.fork_skipped, k.exit_skipped
    );
    let _ = writeln!(
        out,
        "  userspace drops:      telemetry {} alerts {} processes forgotten {}",
        c.userspace_drops.telemetry,
        c.userspace_drops.alerts,
        c.userspace_drops.processes_forgotten
    );
    let _ = writeln!(out, "  store degraded:       {}", c.store_degraded);
    let last_tamper = c.last_tamper.as_ref().map_or_else(
        || "(none)".to_owned(),
        |t| {
            let kinds: Vec<&str> = t.kinds.iter().map(|k| k.as_str()).collect();
            format!("{} at {}", kinds.join(", "), t.at)
        },
    );
    let _ = writeln!(out, "  last tamper:          {last_tamper}");
    let objects: Vec<String> = c
        .objects
        .iter()
        .map(|o| format!("{} {} ({})", o.class, o.state.as_str(), o.reason))
        .collect();
    let _ = writeln!(out, "  objects:              {}", list(&objects));
    let _ = writeln!(out, "  permanent gaps:       {}", list(&c.permanent_gaps));
    let _ = writeln!(
        out,
        "  seeded:               {} ({} fix-ups)",
        c.seeded, c.seed_fixups
    );
    let _ = writeln!(
        out,
        "  catalogue unmatchable: {}",
        list(&c.catalogue_unmatchable)
    );
    let _ = writeln!(out, "  policy generation:    {}", c.policy_generation);
    // The scan counts are reported exactly while a scanner exists.
    if c.scan_backlog.is_none() {
        let _ = writeln!(
            out,
            "  antivirus:            disabled (kernel hook not attached)"
        );
    }
    let _ = writeln!(
        out,
        "  scan backlog:         {}",
        or_na(c.scan_backlog.map(|n| n.to_string()))
    );
    let _ = writeln!(
        out,
        "  skipped by size:      {}",
        or_na(c.skipped_by_size.map(|n| n.to_string()))
    );
    match &c.fim {
        None => {
            let _ = writeln!(out, "  file integrity:       disabled");
        }
        Some(f) => {
            let head = f.baseline_head.as_ref().map_or_else(
                || "none".to_owned(),
                |h| format!("{} {}", h.seq, sanitize(&h.sha256)),
            );
            let sources: Vec<String> = f
                .truth_sources
                .iter()
                .map(|s| format!("{} {}", s.name, s.state))
                .collect();
            let _ = writeln!(
                out,
                "  file integrity:       {}, capture {}, mode {}",
                sanitize(&f.state),
                sanitize(&f.capture),
                f.mode.as_str()
            );
            let _ = writeln!(
                out,
                "    watched:            {} files, {} directories",
                f.watched_files, f.watched_dirs
            );
            let _ = writeln!(
                out,
                "    open findings:      {} ({} weak accepts)",
                f.findings_open, f.weak_accepts
            );
            let _ = writeln!(
                out,
                "    lost events:        {} ({} dirty roots, backlog {})",
                f.lost_events, f.dirty_roots, f.hash_backlog
            );
            let _ = writeln!(
                out,
                "    not hashed:         {} by size, {} unreadable, {} too deep",
                f.skipped_by_size, f.unreadable, f.too_deep
            );
            let ok = if f.baseline_ok { "ok" } else { "BROKEN" };
            let _ = writeln!(out, "    baseline:           {ok}, head {head}");
            let _ = writeln!(out, "    truth sources:      {}", list(&sources));
            let _ = writeln!(
                out,
                "    last reconcile:     {}",
                or_na(f.last_reconcile.map(|t| t.to_string()))
            );
        }
    }
    if let Some(n) = &c.network {
        let d = &n.drops;
        let _ = writeln!(
            out,
            "  network:              {}; dns learning {}; egress {}; resolver grade {}",
            sanitize(&n.state),
            sanitize(&n.dns_learning),
            sanitize(&n.egress),
            n.resolver_grade.as_deref().map_or("none".into(), sanitize)
        );
        let _ = writeln!(
            out,
            "  network drops:        ring_full {} flow_full {} dns_full {} dns_budget {} dns_truncated {} dns_malformed {} dns_busy {} dns_sock_full {} unattributed {} name_table_evicted {}",
            d.ring_full,
            d.flow_full,
            d.dns_full,
            d.dns_budget,
            d.dns_truncated,
            d.dns_malformed,
            d.dns_busy,
            d.dns_sock_full,
            d.unattributed,
            d.name_table_evicted
        );
    }
    if let Some(r) = &c.response {
        let _ = writeln!(
            out,
            "  response:             {} doomed, {} held, {} kill pending, {} thawed, {} not frozen",
            r.doomed, r.held, r.kill_pending, r.thawed, r.not_frozen
        );
        if let Some(i) = &r.isolation {
            let gaps: Vec<String> = i.gaps.iter().map(|g| sanitize(g)).collect();
            let _ = writeln!(
                out,
                "  isolation:            {}, {}, {}s left; gaps {}",
                sanitize(&i.mode),
                sanitize(&i.state),
                i.lease_remaining_s,
                list(&gaps)
            );
        }
    }
    out
}
