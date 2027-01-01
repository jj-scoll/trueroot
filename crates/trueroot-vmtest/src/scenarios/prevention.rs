//! W1 (prevention) scenarios: the inode hook surface, its fentry twins,
//! what a hook that cannot attach costs, and the policy walk on every hook
//! (G3, G4).
//!
//! Like the loader scenarios, each starts from [`fresh`] and removes its
//! pins on the way out. The G3/G4 scenarios install their own version 2
//! `active.toml` over a tree under [`W`] and remove both.

use std::fs::{self, File};
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use aya::sys::{Stats, enable_stats};
use trueroot_common::net::{EGRESS_RULES_MAX, EgressRule};
use trueroot_common::{maps, mode, tags as tag};
use trueroot_events::{ArgvSource, Effective, Event, ObjectState};

use super::coverage::{coverage, is_coverage, recovers};
use super::lineage::{
    AGENT, EV, LT_NPM, command, copy_exe, entity, exec_by_pid, in_chain, install_fixtures, show,
    tags,
};
use super::loader::{READY, fresh, settle, start_ready};
use super::net_egress::{Acceptor, acceptor, set, write_egress};
use super::policy::{
    LT_PMSH, apply, begin_with, effective, file_path, is_policy, remove_dir, rule_id, sh_in, write,
};
use super::response::stored_lineage;
use super::seed::{recording, remove_cgroup, slot, until_recording};
use super::{LEGS, Scenario, T1_LEGS, T2_LEGS};
use crate::bench::arms::alive;
use crate::bench::workloads::net_storm::{ns_per_run, read_stats_of};
use crate::ctx::{Ctx, DaemonGuard};

mod daemon;
mod fakes;
pub mod gaps;
mod hung;
pub mod opener;
pub(super) use daemon::Cover;

/// Where the by-id guard is tested over restarts: every T2 leg but NixOS, as
/// the server profile's packs have no test there.
const OWN_IDS_LEGS: &[&str] = &[
    "fedora",
    "debian12",
    "ubuntu2404",
    "alma9",
    "ubuntu2604",
    "al2023",
    "debian13",
];

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "w1_hooks_attach_all_legs",
        distros: &[],
        run: w1_hooks_attach_all_legs,
    },
    Scenario {
        name: "hook_reject_degrades_class",
        distros: T2_LEGS,
        run: hook_reject_degrades_class,
    },
    Scenario {
        name: "optional_offset_unresolved_keeps_tier",
        distros: T2_LEGS,
        run: optional_offset_unresolved_keeps_tier,
    },
    Scenario {
        name: "optional_groups_not_attempted_below_t2",
        distros: T1_LEGS,
        run: optional_groups_not_attempted_below_t2,
    },
    Scenario {
        name: "w1_open_cost_reported",
        distros: &["fedora", "alma9"],
        run: w1_open_cost_reported,
    },
    Scenario {
        name: "g3_cred_read_denied",
        distros: T2_LEGS,
        run: g3_cred_read_denied,
    },
    Scenario {
        name: "foreign_code_voids_an_exception",
        distros: &[],
        run: foreign_code_voids_an_exception,
    },
    Scenario {
        name: "child_of_a_skipped_fork_keeps_its_rules",
        distros: &["fedora", "ubuntu2604"],
        run: child_of_a_skipped_fork_keeps_its_rules,
    },
    Scenario {
        name: "g3_new_key_covered",
        distros: T2_LEGS,
        run: g3_new_key_covered,
    },
    Scenario {
        name: "g3_aws_credentials_by_lineage",
        distros: T2_LEGS,
        run: g3_aws_credentials_by_lineage,
    },
    Scenario {
        name: "untagged_decoy_read_audited",
        distros: &[],
        run: untagged_decoy_read_audited,
    },
    Scenario {
        name: "untagged_cost_reported",
        distros: T2_LEGS,
        run: untagged_cost_reported,
    },
    Scenario {
        name: "cred_system_by_lineage",
        distros: T2_LEGS,
        run: cred_system_by_lineage,
    },
    Scenario {
        name: "cred_tokens_cli_by_lineage",
        distros: T2_LEGS,
        run: cred_tokens_cli_by_lineage,
    },
    Scenario {
        name: "cred_cloud_by_lineage",
        distros: T2_LEGS,
        run: cred_cloud_by_lineage,
    },
    Scenario {
        name: "cred_dev_tokens_by_lineage",
        distros: T2_LEGS,
        run: cred_dev_tokens_by_lineage,
    },
    Scenario {
        name: "cred_agent_tokens_by_lineage",
        distros: T2_LEGS,
        run: cred_agent_tokens_by_lineage,
    },
    Scenario {
        name: "cred_agent_config_dir_by_lineage",
        distros: T2_LEGS,
        run: cred_agent_config_dir_by_lineage,
    },
    Scenario {
        name: "cred_history_by_lineage",
        distros: T2_LEGS,
        run: cred_history_by_lineage,
    },
    Scenario {
        name: "cred_gpg_by_lineage",
        distros: T2_LEGS,
        run: cred_gpg_by_lineage,
    },
    Scenario {
        name: "cred_browser_by_lineage",
        distros: T2_LEGS,
        run: cred_browser_by_lineage,
    },
    Scenario {
        name: "persist_login_by_lineage",
        distros: T2_LEGS,
        run: persist_login_by_lineage,
    },
    Scenario {
        name: "persist_privilege_by_lineage",
        distros: T2_LEGS,
        run: persist_privilege_by_lineage,
    },
    Scenario {
        name: "persist_system_cron_daily_by_lineage",
        distros: T2_LEGS,
        run: persist_system_cron_daily_by_lineage,
    },
    Scenario {
        name: "persist_path_by_lineage",
        distros: T2_LEGS,
        run: persist_path_by_lineage,
    },
    Scenario {
        name: "persist_repo_files_by_lineage",
        distros: T2_LEGS,
        run: persist_repo_files_by_lineage,
    },
    Scenario {
        name: "persist_repo_files_except_git",
        distros: &["ubuntu2404"],
        run: persist_repo_files_except_git,
    },
    Scenario {
        name: "persist_logs_truncate_by_lineage",
        distros: T2_LEGS,
        run: persist_logs_truncate_by_lineage,
    },
    Scenario {
        name: "g4_persist_write_denied",
        distros: T2_LEGS,
        run: g4_persist_write_denied,
    },
    Scenario {
        name: "g4_pkg_manager_untouched",
        distros: T2_LEGS,
        run: g4_pkg_manager_untouched,
    },
    Scenario {
        name: "w1_twins_audit_below_t2",
        distros: T1_LEGS,
        run: w1_twins_audit_below_t2,
    },
    Scenario {
        name: "guard_denies_unattended",
        distros: T2_LEGS,
        run: guard_denies_unattended,
    },
    Scenario {
        name: "default_policy_loads_clean",
        distros: LEGS,
        run: default_policy_loads_clean,
    },
    Scenario {
        name: "guard_unit_allowed",
        distros: T2_LEGS,
        run: guard_unit_allowed,
    },
    Scenario {
        name: "guard_allowlists_past_64",
        distros: T2_LEGS,
        run: guard_allowlists_past_64,
    },
    Scenario {
        name: "guard_flag_position",
        distros: T2_LEGS,
        run: guard_flag_position,
    },
    Scenario {
        name: "guard_scan_incomplete",
        distros: T2_LEGS,
        run: guard_scan_incomplete,
    },
    Scenario {
        name: "guard_reject_keeps_tier",
        distros: T2_LEGS,
        run: guard_reject_keeps_tier,
    },
    Scenario {
        name: "guard_exec_cost_reported",
        distros: T2_LEGS,
        run: guard_exec_cost_reported,
    },
    Scenario {
        name: "guard_selftest_passes",
        distros: T2_LEGS,
        run: guard_selftest_passes,
    },
    Scenario {
        name: "guard_selftest_fails_disarms",
        distros: T2_LEGS,
        run: guard_selftest_fails_disarms,
    },
    Scenario {
        name: "guard_argv_unavailable",
        distros: &[],
        run: guard_argv_unavailable,
    },
    Scenario {
        name: "selfprot_tagged_denied",
        distros: T2_LEGS,
        run: selfprot_tagged_denied,
    },
    Scenario {
        name: "selfprot_own_ids_after_restarts",
        distros: OWN_IDS_LEGS,
        run: selfprot_own_ids_after_restarts,
    },
    // By name only (`super::BY_NAME_ONLY`): needs TRUEROOT_VMTEST_PREV_BIN.
    Scenario {
        name: "selfprot_own_ids_over_rollback",
        distros: OWN_IDS_LEGS,
        run: selfprot_own_ids_over_rollback,
    },
    Scenario {
        name: "selfprot_new_objects_while_seeding",
        distros: T2_LEGS,
        run: selfprot_new_objects_while_seeding,
    },
    Scenario {
        name: "suffix_rule_survives_preemption",
        distros: T2_LEGS,
        run: suffix_rule_survives_preemption,
    },
    Scenario {
        name: "selfprot_stale_tgid_expires",
        distros: T2_LEGS,
        run: selfprot_stale_tgid_expires,
    },
    Scenario {
        name: "selfprot_clean_stop_clears_tgid",
        distros: T2_LEGS,
        run: selfprot_clean_stop_clears_tgid,
    },
    Scenario {
        name: "selfprot_module_request",
        distros: T2_LEGS,
        run: selfprot_module_request,
    },
    Scenario {
        name: "selfprot_untagged_recorded",
        distros: T2_LEGS,
        run: selfprot_untagged_recorded,
    },
    Scenario {
        name: "run_dir_and_feeds_guarded",
        distros: T2_LEGS,
        run: daemon::run_dir_and_feeds_guarded,
    },
    Scenario {
        name: "kernel_sent_signal_refused",
        distros: T2_LEGS,
        run: daemon::kernel_sent_signal_refused,
    },
    Scenario {
        name: "selfprot_covers_a_scan_worker",
        distros: T2_LEGS,
        run: daemon::selfprot_covers_a_scan_worker,
    },
    Scenario {
        name: "other_pid_namespace_refused",
        distros: T2_LEGS,
        run: daemon::other_pid_namespace_refused,
    },
    Scenario {
        name: "kernel_sent_signal_spares_a_scan_worker",
        distros: T2_LEGS,
        run: daemon::kernel_sent_signal_spares_a_scan_worker,
    },
    Scenario {
        name: "file_signal_flood_keeps_guarded_repeats",
        distros: T2_LEGS,
        run: daemon::file_signal_flood_keeps_guarded_repeats,
    },
    Scenario {
        name: "scan_worker_of_a_tagged_daemon_limits_itself",
        distros: T2_LEGS,
        run: daemon::scan_worker_of_a_tagged_daemon_limits_itself,
    },
    Scenario {
        name: "daemon_cgroup_guarded",
        distros: T2_LEGS,
        run: daemon::daemon_cgroup_guarded,
    },
    Scenario {
        name: "watchdog_ignores_wrong_pid_file",
        distros: &[],
        run: daemon::watchdog_ignores_wrong_pid_file,
    },
    Scenario {
        name: "watchdog_thaws_daemon_cgroup",
        distros: &[],
        run: daemon::watchdog_thaws_daemon_cgroup,
    },
    Scenario {
        name: "watchdog_thaws_frozen_thread",
        distros: &[],
        run: daemon::watchdog_thaws_frozen_thread,
    },
    Scenario {
        name: "watchdog_thaws_beside_unfreezable",
        distros: &[],
        run: daemon::watchdog_thaws_beside_unfreezable,
    },
    Scenario {
        name: "watchdog_sees_past_covered_proc",
        distros: &[],
        run: daemon::watchdog_sees_past_covered_proc,
    },
    Scenario {
        name: "watchdog_ignores_covered_cgroup",
        distros: &[],
        run: daemon::watchdog_ignores_covered_cgroup,
    },
    Scenario {
        name: "hung_main_loop_ends_enforcement",
        distros: T2_LEGS,
        run: hung::hung_main_loop_ends_enforcement,
    },
    Scenario {
        name: "stale_heartbeat_fails_open_w1",
        distros: T2_LEGS,
        run: stale_heartbeat_fails_open_w1,
    },
    Scenario {
        name: "restart_enforces_while_it_seeds_slowly",
        distros: T2_LEGS,
        run: restart_enforces_while_it_seeds_slowly,
    },
    Scenario {
        name: "boot_assess_fallback",
        distros: T2_LEGS,
        run: boot_assess_fallback,
    },
    Scenario {
        name: "enable_bpf_lsm_dry_run",
        distros: T1_LEGS,
        run: enable_bpf_lsm_dry_run,
    },
    Scenario {
        name: "enable_bpf_lsm_ubuntu",
        distros: &["ubuntu2404"],
        run: enable_bpf_lsm_ubuntu,
    },
    Scenario {
        name: "selfprot_below_t2",
        distros: T1_LEGS,
        run: selfprot_below_t2,
    },
];

/// The W1 inode hooks; each one's fentry twin is `security_<hook>`.
const HOOKS: [&str; 11] = [
    "inode_create",
    "inode_mknod",
    "inode_mkdir",
    "inode_symlink",
    "inode_unlink",
    "inode_rmdir",
    "inode_link",
    "inode_rename",
    "inode_setattr",
    "inode_setxattr",
    "inode_removexattr",
];

/// The hooks not every kernel has: a kernel without them asks the xattr
/// hooks about a POSIX ACL.
const ACL_HOOKS: [&str; 2] = ["inode_set_acl", "inode_remove_acl"];

/// Whether this kernel has the function `name`.
fn kernel_has(name: &str) -> Result<bool> {
    let symbols = fs::read_to_string("/proc/kallsyms").context("reading /proc/kallsyms")?;
    Ok(symbols
        .lines()
        .any(|l| l.split_whitespace().nth(2) == Some(name)))
}

fn strings(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn print_hooks(status: &serde_json::Value) {
    println!("tier: {}", status["tier"]);
    println!("hooks_attached: {}", status["hooks_attached"]);
    println!("hooks_failed: {}", status["hooks_failed"]);
    println!("reasons: {}", status["reasons"]);
}

/// At T2 every inode hook's LSM program is attached and no twin is; below
/// T2 (no BPF-LSM) every twin is attached instead. An ACL hook the kernel
/// does not have is neither attached nor failed.
fn w1_hooks_attach_all_legs(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, status) = start_ready(ctx, "", &[])?;
    print_hooks(&status);
    let attached = strings(&status["hooks_attached"]);
    let has = |name: &str| attached.iter().any(|h| h == name);
    let t2 = status["tier"] == "T2";
    if t2 {
        ensure!(has("file_open"), "file_open not attached: {attached:?}");
    }
    for hook in HOOKS.into_iter().chain(ACL_HOOKS) {
        let twin = format!("security_{hook}");
        if ACL_HOOKS.contains(&hook) && !kernel_has(&twin)? {
            println!("this kernel has no {twin}");
            ensure!(!has(hook) && !has(&twin), "{hook} attached: {attached:?}");
            continue;
        }
        let (want, not) = if t2 {
            (hook, twin.as_str())
        } else {
            (twin.as_str(), hook)
        };
        ensure!(has(want), "{want} not attached: {attached:?}");
        ensure!(!has(not), "{not} attached at {}", status["tier"]);
    }
    ensure!(
        strings(&status["hooks_failed"]).is_empty(),
        "hooks_failed {}",
        status["hooks_failed"]
    );
    drop(d);
    fresh()
}

/// A W1 hook whose program the verifier rejects costs only that hook: the
/// tier stays T2, the hook is in `hooks_failed`, its fentry twin attaches in
/// its place (owner ruling, third round, item 3) and coverage reads
/// `degraded`. A class that lists the hook reads `audit`, with the hook in
/// the reason: a tagged create goes through and the twin reports it, while
/// the class's other hooks still deny.
fn hook_reject_degrades_class(ctx: &Ctx) -> Result<()> {
    const HOOK: &str = "inode_create";
    const TWIN: &str = "security_inode_create";
    let d = w1_begin(ctx, "enforce", &["--test-reject-program", HOOK])?;
    let status = ctx.status_json()?;
    print_hooks(&status);
    ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
    ensure!(
        status["hooks_failed"] == serde_json::json!([HOOK]),
        "hooks_failed {}",
        status["hooks_failed"]
    );
    let attached = strings(&status["hooks_attached"]);
    ensure!(
        attached.iter().any(|h| h == TWIN),
        "{TWIN} not attached: {attached:?}"
    );
    for hook in HOOKS.iter().filter(|h| **h != HOOK) {
        ensure!(
            attached.iter().any(|h| h == hook),
            "{hook} not attached: {attached:?}"
        );
        ensure!(
            !attached.iter().any(|h| *h == format!("security_{hook}")),
            "security_{hook} attached beside its LSM program"
        );
    }
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| c.hooks_failed.iter().any(|h| h.hook == HOOK))
            },
            READY,
        )
        .with_context(|| format!("no coverage event listing {HOOK} in hooks_failed"))?;
    let c = coverage(&e).context("coverage event without coverage")?;
    println!("coverage: tier {} status {}", c.tier, c.status.as_str());
    ensure!(
        c.status.as_str() == "degraded",
        "a failed W1 hook must read degraded, got {}",
        c.status.as_str()
    );
    let failure = c.hooks_failed.iter().find(|h| h.hook == HOOK);
    let reason = failure.map(|h| h.reason.as_str()).unwrap_or_default();
    ensure!(
        reason.contains(&format!("verifier rejected {HOOK}")),
        "reason of {HOOK}: {reason:?}"
    );

    let class = c.objects.iter().find(|o| o.class == "w1-persist");
    println!("w1-persist: {class:?}");
    ensure!(
        class.is_some_and(|o| o.state == ObjectState::Audit
            && o.reason == format!("enforce rule, audited only on {HOOK}: hook not attached")),
        "w1-persist in coverage: {class:?}"
    );
    let cred = c.objects.iter().find(|o| o.class == "w1-cred");
    ensure!(
        cred.is_some_and(|o| o.state == ObjectState::Enforce),
        "w1-cred (no failed hook) in coverage: {cred:?}"
    );
    run_case(
        ctx,
        &Case {
            name: "create (twin)",
            // Not opened for writing: a write open of the new file is
            // still denied, at `file_open`.
            op: "create_ro",
            a: "guard/twin-new",
            b: "",
            hook: "inode_create",
            rule: "w1.persist",
            path: "guard/twin-new",
            dir: Some("guard"),
        },
        false,
    )?;
    run_case(ctx, &G4_CASES[4], true).context("mkdir beside the rejected hook")?;
    w1_end(d)
}

/// Rulings item 13: an LSM argument position the kernel's BTF does not give
/// costs only the hook that reads it. The tier stays T2 and the reason says
/// so.
fn optional_offset_unresolved_keeps_tier(ctx: &Ctx) -> Result<()> {
    const HOOK: &str = "inode_setattr";
    fresh()?;
    let (d, status) = start_ready(
        ctx,
        "",
        &["--test-unresolve-offset", "ARG_INODE_SETATTR_DENTRY"],
    )?;
    print_hooks(&status);
    ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
    ensure!(
        status["hooks_failed"] == serde_json::json!([HOOK]),
        "hooks_failed {}",
        status["hooks_failed"]
    );
    let reasons = strings(&status["reasons"]);
    ensure!(
        reasons.iter().any(|r| r.contains(HOOK)
            && r.contains("ARG_INODE_SETATTR_DENTRY")
            && r.contains("is not attached (tier unchanged)")),
        "no reason for {HOOK}: {reasons:?}"
    );
    let attached = strings(&status["hooks_attached"]);
    ensure!(
        attached.iter().any(|h| h == "file_open") && !attached.iter().any(|h| h == HOOK),
        "hooks_attached {attached:?}"
    );
    // The twin reads its own position global, so it stands in.
    ensure!(
        attached.iter().any(|h| h == "security_inode_setattr"),
        "security_inode_setattr not attached: {attached:?}"
    );
    drop(d);
    fresh()
}

/// Rulings item 13: below T2 the optional LSM groups are not attempted,
/// which is said once and is not a failed hook.
fn optional_groups_not_attempted_below_t2(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let (d, status) = start_ready(ctx, "", &[])?;
    print_hooks(&status);
    ensure!(status["tier"] == "T1", "tier {} (want T1)", status["tier"]);
    let reasons = strings(&status["reasons"]);
    ensure!(
        reasons
            .iter()
            .any(|r| r.contains("optional LSM groups not attempted")),
        "no `optional LSM groups not attempted` reason: {reasons:?}"
    );
    let failed = strings(&status["hooks_failed"]);
    ensure!(
        !failed.iter().any(|h| HOOKS.contains(&h.as_str())),
        "optional hooks listed as failed below T2: {failed:?}"
    );
    drop(d);
    fresh()
}

/// Prints what an `open` of an unclassified file by an untagged process
/// costs with no trueroot program loaded and with the daemon running.
/// Asserts nothing: the figures are recorded in `docs/spikes/w1-hooks.md`.
fn w1_open_cost_reported(ctx: &Ctx) -> Result<()> {
    const OPENS: u32 = 200_000;
    const PATH: &str = "/tmp/trueroot-w1-open-cost";
    fn ns_per_open() -> Result<u128> {
        let start = Instant::now();
        for _ in 0..OPENS {
            File::open(PATH).with_context(|| format!("opening {PATH}"))?;
        }
        Ok(start.elapsed().as_nanos() / u128::from(OPENS))
    }
    fresh()?;
    fs::write(PATH, b"x").with_context(|| format!("writing {PATH}"))?;
    // One pass to warm the dentry cache, then the measured one.
    ns_per_open()?;
    let stopped = ns_per_open()?;
    let (d, status) = start_ready(ctx, "", &[])?;
    ns_per_open()?;
    let running = ns_per_open()?;
    println!(
        "open cost over {OPENS} opens: daemon stopped {stopped} ns/open, running ({}) {running} ns/open",
        status["tier"]
    );
    drop(d);
    let _ = fs::remove_file(PATH);
    fresh()
}

// ---------------------------------------------------------------------------
// G3, G4: the policy walk on every hook

/// The tree the G3/G4 classes name. Not under the policy scenarios' work
/// directory: `begin` removes that one.
const W: &str = "/var/tmp/trueroot-w1";
pub(super) const VMTEST: &str = "/usr/local/bin/trueroot-vmtest";
/// A copy of `head` on the fixture tmpfs: an enforce rule refuses an
/// `except_openers` executable on btrfs (Fedora's root). Named `head`:
/// nixpkgs coreutils is one multicall binary that dispatches on argv[0]
/// ("unknown program 'lt-head'"); its own directory keeps it off `PATH`.
pub(super) const LT_HEAD: &str = "/run/lt-pm/opener/head";
const EACCES: i32 = libc::EACCES;

/// `MODE` is the rules' mode. `w1-cred` also guards moving or linking its
/// files out (owner ruling, 2026-12-02); `w1-open` is a class whose rules
/// cover `file_open` only. `w1-rc` names one file that exists
/// (`.bashrc`: an `OBJ_CLASS` entry) and one that does not (`.profile`: a
/// `NAMED` entry).
const W1_POLICY: &str = r#"version = 2

[[object_class]]
id = "w1-cred"
hooks = ["file_open", "inode_rename", "inode_link"]
paths = ["/var/tmp/trueroot-w1/cred/"]

[[object_class]]
id = "w1-open"
hooks = ["file_open"]
paths = ["/var/tmp/trueroot-w1/open/", "/var/tmp/trueroot-w1/out/fe22"]

[[object_class]]
id = "w1-persist"
hooks = ["write", "namespace"]
paths = ["/var/tmp/trueroot-w1/guard/"]

[[object_class]]
id = "w1-rc"
hooks = ["write", "namespace"]
paths = ["/var/tmp/trueroot-w1/home/.bashrc", "/var/tmp/trueroot-w1/home/.profile"]

# Audit whatever the run's mode: one name of a rename here and one in
# `guard/` pin that the enforce decision wins in either order.
[[object_class]]
id = "w1-aud"
hooks = ["write", "namespace"]
paths = ["/var/tmp/trueroot-w1/aud/"]

[[rule]]
id = "w1.aud"
object_class = "w1-aud"
tags = ["AGENT"]
action = "deny"
mode = "audit"

[[rule]]
id = "w1.cred"
object_class = "w1-cred"
tags = ["AGENT"]
action = "deny"
mode = "MODE"
except_openers = ["/run/lt-pm/opener/head"]

[[rule]]
id = "w1.open"
object_class = "w1-open"
tags = ["AGENT"]
action = "deny"
mode = "MODE"

[[rule]]
id = "w1.persist"
object_class = "w1-persist"
tags = ["AGENT"]
action = "deny"
mode = "MODE"

[[rule]]
id = "w1.rc"
object_class = "w1-rc"
tags = ["AGENT"]
action = "deny"
mode = "MODE"
"#;

fn w(rel: &str) -> String {
    format!("{W}/{rel}")
}

/// The tree, the policy in `mode` and a daemon with enforcement armed.
/// What the classes name exists before the daemon compiles the policy; the
/// files the cases act on are created after it, so only the directory
/// entry covers them.
fn w1_begin(ctx: &Ctx, mode: &str, args: &[&str]) -> Result<DaemonGuard> {
    w1_begin_with(
        ctx,
        "enforce_enabled = true\n",
        &W1_POLICY.replace("MODE", mode),
        args,
    )
}

/// What is in [`W`] before the daemon starts, and the excepted opener.
fn w1_files() -> Result<()> {
    remove_dir(W)?;
    for dir in ["cred", "open", "guard", "out", "home", "aud"] {
        fs::create_dir_all(w(dir)).with_context(|| format!("creating {dir}"))?;
    }
    write(&w("cred/key"), "secret\n")?;
    write(&w("out/fe22"), "x\n")?;
    write(&w("home/.bashrc"), "# rc\n")?;
    install_fixtures()?;
    copy_exe("/usr/bin/head", LT_HEAD, 0o755)
}

/// [`w1_begin`] with the config and the whole policy given.
fn w1_begin_with(ctx: &Ctx, cfg: &str, policy: &str, args: &[&str]) -> Result<DaemonGuard> {
    w1_files()?;
    let d = begin_with(ctx, cfg, Some(policy), args)?;
    for file in [
        "guard/f1",
        "guard/f2",
        "guard/f3",
        "guard/f9",
        "guard/f10",
        "guard/f11",
        "guard/f12",
        "guard/f14",
        "out/src7",
        "out/src8",
        "out/src9",
        "out/src11",
        "out/src16",
        "open/k17",
        "open/k18",
        "aud/a23",
        "guard/f24",
    ] {
        write(&w(file), "x\n")?;
    }
    std::os::unix::fs::symlink("/tmp/x", w("open/s19")).context("creating open/s19")?;
    fs::create_dir(w("guard/d13")).context("creating guard/d13")?;
    Ok(d)
}

fn w1_end(d: DaemonGuard) -> Result<()> {
    super::policy::end(d)?;
    remove_dir(W)
}

/// One system call by a process under `lt-agent`, and the record of it.
struct Case {
    name: &'static str,
    /// `trueroot-vmtest helper fsop` operation and its paths, under [`W`]
    /// (`b` empty for a one-path call).
    op: &'static str,
    a: &'static str,
    b: &'static str,
    /// `lineage.hook` of the record.
    hook: &'static str,
    rule: &'static str,
    /// `file.path` of the record, under [`W`].
    path: &'static str,
    /// `file.directory` of the record, under [`W`], where the hook acts on
    /// a name.
    dir: Option<&'static str>,
}

const fn case(
    name: &'static str,
    op: &'static str,
    a: &'static str,
    b: &'static str,
    hook: &'static str,
    path: &'static str,
    dir: Option<&'static str>,
) -> Case {
    Case {
        name,
        op,
        a,
        b,
        hook,
        rule: "w1.persist",
        path,
        dir,
    }
}

const GUARD: Option<&str> = Some("guard");

/// Index 4 (`mkdir`) is used by `hook_reject_degrades_class`.
const G4_CASES: &[Case] = &[
    case(
        "write_open",
        "write_open",
        "guard/f1",
        "",
        "file_write",
        "guard/f1",
        None,
    ),
    case(
        "truncate",
        "truncate",
        "guard/f2",
        "",
        "inode_setattr",
        "guard/f2",
        None,
    ),
    case(
        "chmod",
        "chmod",
        "guard/f3",
        "",
        "inode_setattr",
        "guard/f3",
        None,
    ),
    case(
        "create",
        "create",
        "guard/new4",
        "",
        "inode_create",
        "guard/new4",
        GUARD,
    ),
    case(
        "mkdir",
        "mkdir",
        "guard/d5",
        "",
        "inode_mkdir",
        "guard/d5",
        GUARD,
    ),
    case(
        "symlink",
        "symlink",
        "guard/s6",
        "",
        "inode_symlink",
        "guard/s6",
        GUARD,
    ),
    case(
        "link_into",
        "link",
        "out/src7",
        "guard/l7",
        "inode_link",
        "guard/l7",
        GUARD,
    ),
    case(
        "rename_into",
        "rename",
        "out/src8",
        "guard/r8",
        "inode_rename",
        "guard/r8",
        GUARD,
    ),
    case(
        "rename_over",
        "rename",
        "out/src9",
        "guard/f9",
        "inode_rename",
        "guard/f9",
        GUARD,
    ),
    case(
        "rename_out",
        "rename",
        "guard/f10",
        "out/x10",
        "inode_rename",
        "guard/f10",
        GUARD,
    ),
    case(
        "rename_exchange",
        "exchange",
        "out/src11",
        "guard/f11",
        "inode_rename",
        "guard/f11",
        GUARD,
    ),
    case(
        "unlink",
        "unlink",
        "guard/f12",
        "",
        "inode_unlink",
        "guard/f12",
        GUARD,
    ),
    case(
        "rmdir",
        "rmdir",
        "guard/d13",
        "",
        "inode_rmdir",
        "guard/d13",
        GUARD,
    ),
    case(
        "setxattr",
        "setxattr",
        "guard/f14",
        "",
        "inode_setxattr",
        "guard/f14",
        None,
    ),
    // A named file that does not exist yet, in a directory no class names.
    Case {
        name: "named_child",
        op: "create",
        a: "home/.profile",
        b: "",
        hook: "inode_create",
        rule: "w1.rc",
        path: "home/.profile",
        dir: Some("home"),
    },
    // Review point 1: `mv /tmp/x ~/.bashrc`, the file a class names by path.
    Case {
        name: "rename_over_file_entry",
        op: "rename",
        a: "out/src16",
        b: "home/.bashrc",
        hook: "inode_rename",
        rule: "w1.rc",
        path: "home/.bashrc",
        dir: None,
    },
    // Review of w1-build, finding 1: the source is in a class whose rules
    // do not cover the hook (`w1-open` is `file_open` only), which must not
    // hide the guarded destination.
    case(
        "rename_from_classed",
        "rename",
        "open/k17",
        "guard/r17",
        "inode_rename",
        "guard/r17",
        GUARD,
    ),
    case(
        "link_from_classed",
        "link",
        "open/k18",
        "guard/l18",
        "inode_link",
        "guard/l18",
        GUARD,
    ),
    // The same, from a file with an entry of its own (`OBJ_CLASS`): the
    // link hook's first name is the new one, but its inode is the source's.
    case(
        "link_file_entry_into",
        "link",
        "out/fe22",
        "guard/l22",
        "inode_link",
        "guard/l22",
        GUARD,
    ),
    // Owner ruling on finding 3: a credential may not be linked or moved
    // out of its class's directory. The link comes first: in audit mode
    // the rename moves the file away.
    Case {
        name: "link_cred_out",
        op: "link",
        a: "cred/key",
        b: "out/l20",
        hook: "inode_link",
        rule: "w1.cred",
        path: "cred/key",
        dir: Some("cred"),
    },
    Case {
        name: "rename_cred_out",
        op: "rename",
        a: "cred/key",
        b: "out/x21",
        hook: "inode_rename",
        rule: "w1.cred",
        path: "cred/key",
        dir: Some("cred"),
    },
];

/// G4 cases run only where they are refused: let through (below T2), each
/// replaces `home/.bashrc`, which `rename_over_file_entry` has already done,
/// so the inode the file entry names is gone.
const G4_ENFORCED_ONLY: &[Case] = &[
    // A symlink made in `open/`, moved over the file `w1-rc` names.
    Case {
        name: "symlink_over_file_entry",
        op: "rename",
        a: "open/s19",
        b: "home/.bashrc",
        hook: "inode_rename",
        rule: "w1.rc",
        path: "home/.bashrc",
        dir: None,
    },
    // An audit deny on the old name and an enforce deny on the new one: the
    // stricter decision is kept.
    Case {
        name: "rename_audit_then_enforce",
        op: "rename",
        a: "aud/a23",
        b: "guard/r23",
        hook: "inode_rename",
        rule: "w1.persist",
        path: "guard/r23",
        dir: Some("guard"),
    },
    // The reverse: the old name's, though the new one is decided first.
    Case {
        name: "rename_enforce_then_audit",
        op: "rename",
        a: "guard/f24",
        b: "aud/r24",
        hook: "inode_rename",
        rule: "w1.persist",
        path: "guard/f24",
        dir: Some("guard"),
    },
];

const CRED_READ: Case = Case {
    name: "cred_read",
    op: "read",
    a: "cred/key",
    b: "",
    hook: "file_open",
    rule: "w1.cred",
    path: "cred/key",
    dir: None,
};

/// `shell -c "trueroot-vmtest helper fsop ..."`: (shell pid, errno, stderr).
/// The trailing `exit` keeps the shell from exec'ing the helper in place.
fn fsop_in(shell: &str, op: &str, a: &str, b: &str) -> Result<(u32, i32, String)> {
    let b = if b.is_empty() { String::new() } else { w(b) };
    sh_in(
        shell,
        &format!("{VMTEST} helper fsop {op} {} {b}; exit $?", w(a)),
    )
}

/// Runs `c` under `lt-agent`. `denied`: the call fails with `EACCES` and the
/// record says `denied`; otherwise it succeeds and the record says `audit`.
/// Returns the record.
fn run_case(ctx: &Ctx, c: &Case, denied: bool) -> Result<Event> {
    let (pid, code, err) = fsop_in(AGENT, c.op, c.a, c.b)?;
    let want = if denied { EACCES } else { 0 };
    ensure!(
        code == want,
        "{}: want errno {want}, got {code}: {}",
        c.name,
        err.trim()
    );
    let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
    let e = ctx
        .wait_event(
            |e| is_policy(e) && in_chain(e, &root) && hook(e) == Some(c.hook),
            EV,
        )
        .with_context(|| format!("{}: no policy_match on {}", c.name, c.hook))?;
    let directory = e.file.as_ref().and_then(|f| f.directory.clone());
    let (effect, outcome) = if denied {
        (Effective::Denied, "failure")
    } else {
        (Effective::Audit, "success")
    };
    ensure!(
        rule_id(&e) == Some(c.rule)
            && file_path(&e) == Some(w(c.path).as_str())
            && (c.dir.is_none() || directory == c.dir.map(w))
            && effective(&e) == Some(effect)
            && e.event.outcome.as_deref() == Some(outcome),
        "{}: want rule {} path {} directory {:?} {effect:?}, got {}",
        c.name,
        c.rule,
        w(c.path),
        c.dir,
        show(&e)
    );
    Ok(e)
}

/// Every case, whatever fails: prints one line per case and fails with the
/// names of those that did not hold.
fn run_cases(ctx: &Ctx, cases: &[Case], denied: bool) -> Result<()> {
    let mut failed = Vec::new();
    for c in cases {
        match run_case(ctx, c, denied) {
            Ok(_) => println!("case {}: ok ({})", c.name, c.hook),
            Err(e) => {
                println!("case {}: FAILED: {e:#}", c.name);
                failed.push(c.name);
            }
        }
    }
    ensure!(failed.is_empty(), "cases failed: {failed:?}");
    Ok(())
}

fn hook(e: &Event) -> Option<&str> {
    e.lineage.as_ref()?.hook.as_deref()
}

/// The policy records about names under [`W`].
fn w1_events(ctx: &Ctx) -> Vec<Event> {
    ctx.events_matching(|e| is_policy(e) && file_path(e).is_some_and(|p| p.starts_with(W)))
}

/// A copy of the guest's shell that [`foreign_code_voids_an_exception`]
/// excepts beside [`LT_HEAD`]: a program that forks and execs.
const LT_SH: &str = "/run/lt-pm/opener/sh";

/// The guest's `libm`, by where [`LT_HEAD`] has its `libc` from.
fn libm() -> Result<std::path::PathBuf> {
    let maps = std::process::Command::new(LT_HEAD)
        .args(["-n", "500", "/proc/self/maps"])
        .output()?;
    let maps = String::from_utf8_lossy(&maps.stdout).into_owned();
    let libc = maps
        .lines()
        .filter_map(|l| Some(std::path::Path::new(l.get(l.find('/')?..)?)))
        .find(|p| p.file_name().is_some_and(|n| n == "libc.so.6"))
        .with_context(|| format!("no libc.so.6 in\n{maps}"))?;
    Ok(libc.with_file_name("libm.so.6"))
}

/// `except_openers` trusts a program, not what somebody loads into it. An
/// open by an excepted program is let through and is on record as excepted;
/// once the process mapped code from a file that not only root can write,
/// the rule applies to it, and to what it forks, until it execs.
///
/// The library is the guest's own `libm`, copied: what it does is of no
/// interest here, only who can write it.
fn foreign_code_voids_an_exception(ctx: &Ctx) -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, chown};
    let policy = W1_POLICY.replace("MODE", "enforce").replace(
        "except_openers = [\"/run/lt-pm/opener/head\"]",
        &format!("except_openers = [\"{LT_HEAD}\", \"{LT_SH}\"]"),
    );
    install_fixtures()?;
    copy_exe("/bin/sh", LT_SH, 0o755)?;
    let d = w1_begin_with(ctx, "enforce_enabled = true\n", &policy, &[])?;

    let libm = libm()?;
    let library = |name: &str, uid: u32, mode: u32| -> Result<String> {
        let to = w(name);
        fs::copy(&libm, &to).with_context(|| format!("copying {}", libm.display()))?;
        chown(&to, Some(uid), Some(uid))?;
        fs::set_permissions(&to, fs::Permissions::from_mode(mode))?;
        Ok(to)
    };
    let roots = library("roots.so", 0, 0o755)?;
    let users = library("users.so", 1000, 0o755)?;
    let shared = library("shared.so", 0, 0o775)?;

    let key = w("cred/key");
    let head = format!("{LT_HEAD} -c1 {key} >/dev/null");
    let cases = [
        ("the program alone", head.clone(), false),
        (
            "with root's library",
            format!("LD_PRELOAD={roots} {head}"),
            false,
        ),
        (
            "with a user's library",
            format!("LD_PRELOAD={users} {head}"),
            true,
        ),
        (
            "with a library a group can write",
            format!("LD_PRELOAD={shared} {head}"),
            true,
        ),
        (
            "a child it forked",
            format!("LD_PRELOAD={users} {LT_SH} -c '(read x < {key}); exit $?'"),
            true,
        ),
        (
            "a program it became",
            format!("LD_PRELOAD={users} {LT_SH} -c 'unset LD_PRELOAD; exec {head}'"),
            false,
        ),
    ];
    // Below T2 the rule reports and refuses nothing.
    let t2 = ctx.status_json()?["tier"] == "T2";
    let mut failed = Vec::new();
    for (name, script, void) in cases {
        let (pid, code, err) = sh_in(AGENT, &format!("{script}; exit $?"))?;
        let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
        let e = ctx.wait_event(
            |e| is_policy(e) && file_path(e) == Some(key.as_str()) && in_chain(e, &root),
            EV,
        );
        let want = match (void, t2) {
            (false, _) => Effective::Excepted,
            (true, true) => Effective::Denied,
            (true, false) => Effective::Audit,
        };
        let foreign = |e: &Event| {
            let l = e.lineage.as_ref()?;
            Some(l.opener.as_ref()?.foreign_code)
        };
        let held = e.as_ref().is_ok_and(|e| {
            rule_id(e) == Some("w1.cred") && effective(e) == Some(want) && foreign(e) == Some(void)
        }) && (code == 0) == (want != Effective::Denied);
        println!(
            "{name}: exit {code} {:?}, want {want:?}: {}: {}",
            err.trim(),
            if held { "ok" } else { "FAILED" },
            e.as_ref().map_or_else(|e| format!("{e:#}"), show)
        );
        if !held {
            failed.push(name);
        }
    }
    w1_end(d)?;
    ensure!(failed.is_empty(), "did not hold: {failed:?}");
    Ok(())
}

/// A copy of this program that [`fork_try_begin`] excepts, for `helper
/// fork-try`.
const LT_FORK_TRY: &str = "/run/lt-pm/opener/fork-try";

/// What one `helper fork-try` under an agent came to: errnos, 0 for what was
/// let through.
#[derive(Debug, PartialEq, Eq)]
struct ForkTry {
    /// The child, which never execs, has the AGENT tag in its task storage.
    tagged: bool,
    connect: i32,
    open: i32,
    parent_open: i32,
}

/// A daemon that refuses agents every connect, and the read of `cred/key` to
/// all but [`LT_FORK_TRY`]; the port something listens on; and a library that
/// a user can write.
fn fork_try_begin(ctx: &Ctx, args: &[&str]) -> Result<(DaemonGuard, Acceptor, String)> {
    use std::os::unix::fs::chown;
    install_fixtures()?;
    copy_exe(VMTEST, LT_FORK_TRY, 0o755)?;
    let policy = W1_POLICY.replace("MODE", "enforce").replace(
        "except_openers = [\"/run/lt-pm/opener/head\"]",
        &format!("except_openers = [\"{LT_FORK_TRY}\"]"),
    );
    let d = w1_begin_with(ctx, "enforce_enabled = true\n", &policy, args)?;
    let a = acceptor()?;
    // Nothing the scenario connects to is in the one set of the rule.
    let deny = EgressRule {
        tag_mask: tag::AGENT,
        mode: mode::ENFORCE,
        rule_idx: EGRESS_RULES_MAX as u32 - 1,
        set_mask: 1,
    };
    write_egress(&[deny], &[set(&[], &["127.0.0.99"], None)?])?;
    let library = w("users.so");
    copy_exe("/bin/true", &library, 0o755)?;
    chown(&library, Some(1000), Some(1000))?;
    Ok((d, a, library))
}

/// Runs `helper fork-try` under an agent, with `cmd` changed by `with`.
fn fork_try(
    port: u16,
    library: &str,
    with: impl FnOnce(&mut std::process::Command),
) -> Result<ForkTry> {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let script = format!(
        "exec {LT_FORK_TRY} helper fork-try 127.0.0.1:{port} {} {library}",
        w("cred/key")
    );
    let mut cmd = command(&[AGENT, "-c", &script]);
    with(&mut cmd);
    let mut parent = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut line = String::new();
    BufReader::new(parent.stdout.take().context("stdout")?).read_line(&mut line)?;
    let said: Vec<i32> = line
        .split_whitespace()
        .filter_map(|n| n.parse().ok())
        .collect();
    let [child, connect, open, parent_open] = said[..] else {
        anyhow::bail!("fork-try said {line:?}");
    };
    let stored = stored_lineage(child.cast_unsigned())?;
    drop(parent.stdin.take());
    parent.wait()?;
    Ok(ForkTry {
        tagged: stored.is_some_and(|l| l.tags & tag::AGENT != 0),
        connect,
        open,
        parent_open,
    })
}

/// The fork program is not attached (`--test-no-fork-program`), standing in
/// for a kernel that skips it, as those that run tracepoint programs
/// preemptibly can. The child of an agent, which never execs, is refused the
/// connect that an agent is refused.
///
/// Nor may it do the read that its parent is refused for running foreign code,
/// although its program is excepted: without the fork program it has no record
/// of its start, and no exception counts for a process without one.
fn child_of_a_skipped_fork_keeps_its_rules(ctx: &Ctx) -> Result<()> {
    let mut failed = Vec::new();
    for args in [&[][..], &["--test-no-fork-program"][..]] {
        let (d, a, library) = fork_try_begin(ctx, args)?;
        // Below T2 a file rule reports and refuses nothing.
        let file = if ctx.status_json()?["tier"] == "T2" {
            EACCES
        } else {
            0
        };
        let want = ForkTry {
            tagged: true,
            connect: libc::EPERM,
            open: file,
            parent_open: file,
        };
        let got = fork_try(a.port, &library, |_| {})?;
        println!("{args:?}: {got:?}");
        if got != want {
            failed.push(format!("{args:?}: {got:?}, want {want:?}"));
        }
        w1_end(d)?;
    }
    ensure!(failed.is_empty(), "{failed:#?}");
    Ok(())
}

/// G3: a tagged read of a file in a `dir/` class is refused; an untagged
/// reader and an excepted opener are not, and the excepted open is recorded
/// as such; the same rules in audit mode report and let the read through.
fn g3_cred_read_denied(ctx: &Ctx) -> Result<()> {
    let d = w1_begin(ctx, "enforce", &[])?;
    run_case(ctx, &CRED_READ, true)?;

    let (_, code, err) = fsop_in("/bin/sh", "read", "cred/key", "")?;
    ensure!(code == 0, "untagged read: errno {code}: {err}");
    let (_, code, err) = sh_in(
        AGENT,
        &format!("{LT_HEAD} -c1 {} >/dev/null; exit $?", w("cred/key")),
    )?;
    ensure!(code == 0, "excepted opener: exited {code}: {err}");

    let audit = w("audit.toml");
    write(&audit, &W1_POLICY.replace("MODE", "audit"))?;
    let generation = apply(ctx, &audit)?;
    let e = run_case(ctx, &CRED_READ, false)?;
    ensure!(
        e.lineage.as_ref().and_then(|l| l.policy_generation) == Some(generation),
        "audit record not of generation {generation}: {}",
        show(&e)
    );
    let all = w1_events(ctx);
    ensure!(
        all.iter().filter_map(effective).collect::<Vec<_>>()
            == [Effective::Denied, Effective::Excepted, Effective::Audit],
        "want the denied, the excepted and the audited read only, got {}: {}",
        all.len(),
        all.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    w1_end(d)
}

/// G3: a file created in the directory after the policy was applied is
/// covered with no re-apply.
fn g3_new_key_covered(ctx: &Ctx) -> Result<()> {
    let d = w1_begin(ctx, "enforce", &[])?;
    write(&w("cred/new-key"), "secret\n")?;
    run_case(
        ctx,
        &Case {
            name: "new_key",
            a: "cred/new-key",
            path: "cred/new-key",
            ..CRED_READ
        },
        true,
    )?;
    w1_end(d)
}

/// The shipped default policy, `crates/trueroot/assets/policy.toml`.
const SHIPPED_POLICY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../trueroot/assets/policy.toml"
));
const AWS_DIR: &str = "/root/.aws";
const AWS_CREDS: &str = "/root/.aws/credentials";

/// G3: `~/.aws/credentials` is in the shipped `cred.aws-sso` class, here
/// with its install rule switched to enforce. An install lineage's read is
/// refused and recorded; an agent's read and an untagged read go through,
/// and the agent's is not recorded (the class has no AGENT rule).
fn g3_aws_credentials_by_lineage(ctx: &Ctx) -> Result<()> {
    const INSTALL: &str = "id = \"cred.aws-sso.install\"\nobject_class = \"cred.aws-sso\"\n\
                           tags = [\"PKG_INSTALL\", \"ORPHAN_OF\"]\naction = \"deny\"\n\
                           mode = \"audit\"";
    ensure!(
        SHIPPED_POLICY.contains(INSTALL),
        "the shipped cred.aws-sso.install rule is not as this scenario expects"
    );
    let policy = SHIPPED_POLICY.replace(INSTALL, &INSTALL.replace("\"audit\"", "\"enforce\""));
    ensure!(
        !std::path::Path::new(AWS_CREDS).exists(),
        "{AWS_CREDS} exists on this leg; not overwriting it"
    );
    let created_dir = !std::path::Path::new(AWS_DIR).exists();
    write(AWS_CREDS, "[default]\naws_access_key_id = LTNOTAKEY\n")?;
    let result = (|| -> Result<()> {
        let d = begin_with(ctx, "enforce_enabled = true\n", Some(&policy), &[])?;
        let cat = format!("cat {AWS_CREDS} >/dev/null; exit $?");

        let (_, code, err) = sh_in(AGENT, &cat)?;
        ensure!(code == 0, "agent read: exited {code}: {err}");
        let (_, code, err) = sh_in("/bin/sh", &cat)?;
        ensure!(code == 0, "untagged read: exited {code}: {err}");
        let (_, code, err) = sh_in(LT_NPM, &cat)?;
        ensure!(
            code != 0 && err.contains("Permission denied"),
            "install read: want EACCES, exited {code}: {err}"
        );
        let e = ctx
            .wait_event(|e| is_policy(e) && file_path(e) == Some(AWS_CREDS), EV)
            .context("no policy_match for the install read")?;
        println!("install read: {}", show(&e));
        ensure!(
            rule_id(&e) == Some("cred.aws-sso.install")
                && effective(&e) == Some(Effective::Denied)
                && e.event.outcome.as_deref() == Some("failure"),
            "install read: {}",
            show(&e)
        );
        let all = ctx.events_matching(|e| is_policy(e) && file_path(e) == Some(AWS_CREDS));
        ensure!(
            all.len() == 1,
            "want the install read's record only, got {}: {}",
            all.len(),
            all.iter().map(show).collect::<Vec<_>>().join("\n")
        );
        super::policy::end(d)
    })();
    let cleanup = if created_dir {
        fs::remove_dir_all(AWS_DIR)
    } else {
        fs::remove_file(AWS_CREDS)
    };
    result?;
    cleanup.with_context(|| format!("removing {AWS_CREDS}"))
}

/// Issue #83 (B2): the decoy classes and rules the untagged scenario adds
/// to the shipped policy. `decoy.test` audits an untagged read of
/// `decoy/a` only, and excepts [`LT_HEAD`]; `decoy.tagged` is an ordinary
/// rule on the same class.
const DECOY_POLICY: &str = r#"
[[object_class]]
id = "decoy"
hooks = ["file_open", "inode_rename", "inode_link"]
paths = ["/var/tmp/trueroot-w1/decoy/"]

[[object_class]]
id = "decoy-other"
hooks = ["file_open"]
paths = ["/var/tmp/trueroot-w1/other/"]

[[rule]]
id = "decoy.test"
object_class = "decoy"
untagged_paths = ["/var/tmp/trueroot-w1/decoy/a"]
action = "deny"
mode = "audit"
except_openers = ["/run/lt-pm/opener/head"]

[[rule]]
id = "decoy.tagged"
object_class = "decoy"
tags = ["PKG_INSTALL", "ORPHAN_OF"]
action = "deny"
mode = "audit"
"#;

/// Issue #83 (B2), V1-V5 and V7 of the design's test plan, on the shipped
/// policy plus [`DECOY_POLICY`], enforcement armed. An untagged `cat` of
/// the decoy is let through and recorded once under `decoy.test`; an
/// unlisted file of the same class, a file of another class, the excepted
/// opener, and an untagged rename or link of the decoy are not recorded; an
/// install lineage's read is recorded under its tagged rule only. `policy
/// check` refuses the rule in enforce mode. On [`T1_LEGS`] the
/// `security_file_open` fentry (T1) gives the same records (V6).
fn untagged_decoy_read_audited(ctx: &Ctx) -> Result<()> {
    let policy = format!("{SHIPPED_POLICY}{DECOY_POLICY}");
    remove_dir(W)?;
    for dir in ["decoy", "other"] {
        fs::create_dir_all(w(dir)).with_context(|| format!("creating {dir}"))?;
    }
    for file in ["decoy/a", "decoy/b", "other/c"] {
        write(&w(file), "x\n")?;
    }
    install_fixtures()?;
    copy_exe("/usr/bin/head", LT_HEAD, 0o755)?;
    let d = begin_with(ctx, "enforce_enabled = true\n", Some(&policy), &[])?;
    let result = (|| -> Result<()> {
        let status = ctx.status_json()?;
        ensure!(
            status["policy"]["untagged_entries"].as_u64() == Some(1),
            "status.json policy: {}",
            status["policy"]
        );
        let decoy = w("decoy/a");
        let in_tree = |e: &Event| {
            is_policy(e)
                && file_path(e)
                    .is_some_and(|p| p.starts_with(&w("decoy/")) || p.starts_with(&w("other/")))
        };

        // V1: an untagged read of the decoy (`exec`: the record's pid is
        // the one `sh_in` returns).
        let (pid, code, err) = sh_in("/bin/sh", &format!("exec cat {decoy} >/dev/null"))?;
        ensure!(code == 0, "untagged read: exited {code}: {err}");
        let e = ctx
            .wait_event(|e| is_policy(e) && file_path(e) == Some(decoy.as_str()), EV)
            .context("no policy_match for the untagged read of the decoy")?;
        println!("untagged read: {}", show(&e));
        let process = e.process.as_ref();
        let tags = e.lineage.as_ref().and_then(|l| l.tags.as_deref());
        ensure!(
            rule_id(&e) == Some("decoy.test")
                && effective(&e) == Some(Effective::Audit)
                && process.map(|p| p.pid) == Some(pid)
                && process.is_some_and(|p| p.executable.ends_with("/cat"))
                && e.user.as_ref().map(|u| u.id.as_str()) == Some("0")
                && tags.is_none_or(|t| t.is_empty()),
            "untagged read: {}",
            show(&e)
        );

        // V2, V4, V7: no record. These go first so that the install read's
        // record, waited for below, comes after any they made.
        for script in [
            format!("cat {} >/dev/null", w("decoy/b")),
            format!("cat {} >/dev/null", w("other/c")),
            format!("{LT_HEAD} -c1 {decoy} >/dev/null"),
            format!("ln {decoy} {}", w("decoy/a-link")),
            format!("mv {} {}", w("decoy/b"), w("decoy/b2")),
        ] {
            let (_, code, err) = sh_in("/bin/sh", &format!("{script}; exit $?"))?;
            ensure!(code == 0, "{script}: exited {code}: {err}");
        }

        // V3: an install lineage's read gets its tagged rule, not
        // `decoy.test`.
        let (_, code, err) = sh_in(LT_NPM, &format!("cat {decoy} >/dev/null; exit $?"))?;
        ensure!(code == 0, "install read: exited {code}: {err}");
        let e = ctx
            .wait_event(
                |e| {
                    is_policy(e)
                        && file_path(e) == Some(decoy.as_str())
                        && rule_id(e) != Some("decoy.test")
                },
                EV,
            )
            .context("no policy_match for the install read of the decoy")?;
        println!("install read: {}", show(&e));
        ensure!(
            rule_id(&e) == Some("decoy.tagged") && effective(&e) == Some(Effective::Audit),
            "install read: {}",
            show(&e)
        );
        let all = ctx.events_matching(in_tree);
        ensure!(
            all.len() == 2,
            "want the untagged and the install read's records only, got {}: {}",
            all.len(),
            all.iter().map(show).collect::<Vec<_>>().join("\n")
        );

        // V5: an untagged rule is audit only.
        let file = w("enforce.toml");
        write(
            &file,
            &policy.replace(
                "mode = \"audit\"\nexcept_openers = [\"/run/lt-pm",
                "mode = \"enforce\"\nexcept_openers = [\"/run/lt-pm",
            ),
        )?;
        let out = ctx.trueroot_cli(&["policy", "check", &file]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        ensure!(
            out.status.code() == Some(2) && stderr.contains("must be mode = \"audit\""),
            "policy check of an enforce untagged rule: {} {stderr}",
            out.status
        );
        Ok(())
    })();
    let end = w1_end(d);
    result?;
    end
}

/// Issue #83 (B2), V8 of the design's test plan. Asserts that with an
/// untagged rule loaded the daemon still runs at T2 (`trueroot_fopen`
/// loaded) and, with the LSM `file_open` refused on purpose, that the T1
/// twin `trueroot_fopenf` loads. Prints each program's verifier count and
/// the mean `run_time_ns / run_cnt` of `trueroot_fopen` (`BPF_ENABLE_STATS`)
/// over untagged opens of an unclassified file, with the untagged sets
/// empty and then holding one decoy. The figures are recorded in
/// `docs/spikes/verifier-counts.md`.
fn untagged_cost_reported(ctx: &Ctx) -> Result<()> {
    const OPENS: u32 = 100_000;
    const PATH: &str = "/tmp/trueroot-untagged-cost";
    /// Opens `PATH` `OPENS` times, untagged (this process), and returns
    /// `trueroot_fopen`'s mean ns per run and its run count over them.
    fn fopen_cost() -> Result<(f64, u64)> {
        let watched = ["trueroot_fopen"];
        let _on = enable_stats(Stats::RunTime).context("BPF_ENABLE_STATS")?;
        // One pass to warm the dentry cache.
        for _ in 0..OPENS / 10 {
            File::open(PATH).with_context(|| format!("opening {PATH}"))?;
        }
        let before = read_stats_of(&watched)?;
        for _ in 0..OPENS {
            File::open(PATH).with_context(|| format!("opening {PATH}"))?;
        }
        let after = read_stats_of(&watched)?;
        let (b, a) = (
            before.get("trueroot_fopen").copied().unwrap_or_default(),
            after.get("trueroot_fopen").copied().unwrap_or_default(),
        );
        let ns = ns_per_run(b, a).context("trueroot_fopen did not run")?;
        Ok((ns, a.runs - b.runs))
    }
    /// The verifier count of the loaded program named `name`, if the
    /// kernel reports one (`verified_insns`, 5.16 and some backports).
    fn verified(name: &str) -> Option<u32> {
        aya::programs::loaded_programs()
            .filter_map(Result::ok)
            .find(|i| i.name() == name.as_bytes())
            .and_then(|i| i.verified_instruction_count())
    }
    fn show_count(n: Option<u32>) -> String {
        n.map_or("n/a".to_owned(), |n| n.to_string())
    }
    /// Polls `status.json` until `policy.untagged_entries` is `want`.
    fn entries(ctx: &Ctx, want: u64) -> Result<serde_json::Value> {
        let deadline = Instant::now() + READY;
        loop {
            let status = ctx.status_json()?;
            if status["policy"]["untagged_entries"].as_u64() == Some(want) {
                return Ok(status);
            }
            ensure!(
                Instant::now() < deadline,
                "status.json policy.untagged_entries is not {want}: {}",
                status["policy"]
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    let policy = format!("{SHIPPED_POLICY}{DECOY_POLICY}");
    remove_dir(W)?;
    fs::create_dir_all(w("decoy")).context("creating decoy")?;
    fs::create_dir_all(w("other")).context("creating other")?;
    write(&w("decoy/a"), "x\n")?;
    write(PATH, "x\n")?;
    install_fixtures()?;
    copy_exe("/usr/bin/head", LT_HEAD, 0o755)?;

    // The shipped policy alone: no untagged entry.
    let d = begin_with(ctx, "", Some(SHIPPED_POLICY), &[])?;
    let result = (|| -> Result<()> {
        let status = entries(ctx, 0)?;
        ensure!(
            status["tier"] == "T2",
            "tier with no untagged rule: {}",
            status["tier"]
        );
        let (empty_ns, empty_runs) = fopen_cost()?;

        // Then one decoy: the untagged path does the `UNTAGGED_OBJ` lookup
        // (a miss) on every open.
        let file = w("decoy.toml");
        write(&file, &policy)?;
        apply(ctx, &file)?;
        let status = entries(ctx, 1)?;
        ensure!(
            status["tier"] == "T2",
            "tier with an untagged rule loaded: {} ({})",
            status["tier"],
            status["reasons"]
        );
        let fopen = verified("trueroot_fopen");
        ensure!(
            aya::programs::loaded_programs()
                .filter_map(Result::ok)
                .any(|i| i.name() == b"trueroot_fopen"),
            "trueroot_fopen is not loaded at T2"
        );
        let (one_ns, one_runs) = fopen_cost()?;
        println!(
            "untagged cost: tier {} verifier trueroot_fopen {} insns; trueroot_fopen \
             {empty_ns:.1} ns/run with 0 untagged entries ({empty_runs} runs), \
             {one_ns:.1} ns/run with 1 ({one_runs} runs), over {OPENS} untagged opens of {PATH}",
            status["tier"],
            show_count(fopen),
        );
        Ok(())
    })();
    let end = w1_end(d);
    result?;
    end?;

    // The T1 twin: the LSM `file_open` refused on purpose, the decoy rule
    // loaded from the start.
    fs::create_dir_all(w("decoy")).context("creating decoy")?;
    fs::create_dir_all(w("other")).context("creating other")?;
    write(&w("decoy/a"), "x\n")?;
    let d = begin_with(
        ctx,
        "",
        Some(&policy),
        &["--test-reject-program", "file_open"],
    )?;
    let result = (|| -> Result<()> {
        let status = entries(ctx, 1)?;
        ensure!(
            status["tier"] == "T1",
            "tier with file_open refused: {}",
            status["tier"]
        );
        ensure!(
            aya::programs::loaded_programs()
                .filter_map(Result::ok)
                .any(|i| i.name() == b"trueroot_fopenf"),
            "trueroot_fopenf is not loaded at T1"
        );
        println!(
            "untagged cost: tier {} verifier trueroot_fopenf {} insns",
            status["tier"],
            show_count(verified("trueroot_fopenf")),
        );
        Ok(())
    })();
    let end = w1_end(d);
    let _ = fs::remove_file(PATH);
    result?;
    end
}

/// One shipped class, proven on the shipped policy (audit) in a fresh daemon.
struct ClassProof {
    /// The object the action touches.
    path: &'static str,
    seed: Seed,
    /// `sh -c` body; `{p}` is replaced by `path`. Must exit 0.
    script: &'static str,
    /// Each launcher here runs `script` and must give exactly one
    /// `policy_match` on `path` with this rule id and `Effective::Audit`.
    recorded: &'static [(&'static str, &'static str)],
    /// Each launcher here runs `script` too, and gives no record.
    silent: &'static [&'static str],
}

enum Seed {
    /// `path` must already exist (e.g. /etc/shadow); left as found.
    Existing,
    /// `ensure!`d absent, written 0644 (parent dirs created) before the
    /// daemon starts; removed after, with any directory the proof created.
    Write(&'static str),
    /// `ensure!`d absent; parent dirs created before the daemon starts (e.g.
    /// `/etc/update-motd.d` on alma9); the untagged run of `script` creates
    /// it; removed after, with any directory the proof created.
    ByScript,
}

/// The topmost missing ancestor of `path`: what writing it would create.
fn first_missing_dir(path: &str) -> Option<std::path::PathBuf> {
    let mut missing = None;
    let mut at = std::path::Path::new(path).parent();
    while let Some(d) = at.filter(|d| !d.exists()) {
        missing = Some(d.to_path_buf());
        at = d.parent();
    }
    missing
}

/// Proves one class as `g3_aws_credentials_by_lineage` does: untagged and
/// `silent` runs first, then `recorded` ones, then one record per recorded
/// launcher and no other record on `path`. Cleans up whatever happens.
fn prove_class(ctx: &Ctx, p: &ClassProof) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let absent = fs::symlink_metadata(p.path).is_err();
    let created = match p.seed {
        Seed::Existing => {
            ensure!(!absent, "{} is missing on this leg", p.path);
            None
        }
        Seed::Write(_) | Seed::ByScript => {
            ensure!(absent, "{} exists on this leg; not overwriting it", p.path);
            first_missing_dir(p.path)
        }
    };
    let result = (|| -> Result<()> {
        if let Seed::Write(body) = p.seed {
            write(p.path, body)?;
            fs::set_permissions(p.path, fs::Permissions::from_mode(0o644))?;
        }
        if let (Seed::ByScript, Some(dir)) = (&p.seed, &created) {
            let parent = std::path::Path::new(p.path).parent().unwrap_or(dir);
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let d = begin_with(ctx, "", None, &[])?;
        let script = p.script.replace("{p}", p.path);
        let launchers = std::iter::once("/bin/sh").chain(p.silent.iter().copied());
        for l in launchers.chain(p.recorded.iter().map(|&(l, _)| l)) {
            let (_, code, err) = sh_in(l, &script)?;
            ensure!(code == 0, "{l} -c {script:?}: exited {code}: {err}");
        }
        for &(l, id) in p.recorded {
            let e = ctx
                .wait_event(
                    |e| is_policy(e) && file_path(e) == Some(p.path) && rule_id(e) == Some(id),
                    EV,
                )
                .with_context(|| format!("no policy_match on {} for rule {id} ({l})", p.path))?;
            println!("{l}: {}", show(&e));
            ensure!(
                effective(&e) == Some(Effective::Audit),
                "{l}: want audit: {}",
                show(&e)
            );
        }
        let all = ctx.events_matching(|e| is_policy(e) && file_path(e) == Some(p.path));
        ensure!(
            all.len() == p.recorded.len(),
            "want {} records on {}, got {}: {}",
            p.recorded.len(),
            p.path,
            all.len(),
            all.iter().map(show).collect::<Vec<_>>().join("\n")
        );
        super::policy::end(d)
    })();
    let cleanup = match (&p.seed, &created) {
        (Seed::Existing, _) => Ok(()),
        (_, Some(dir)) => fs::remove_dir_all(dir),
        (_, None) => match fs::remove_file(p.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            other => other,
        },
    };
    result?;
    cleanup.with_context(|| format!("removing {}", p.path))
}

fn exe_of(e: &Event) -> Option<&str> {
    e.process.as_ref().map(|p| p.executable.as_str())
}

const SHADOW: &str = "/etc/shadow";
/// The scratch user the rename tail adds and removes.
const LP_USER: &str = "trueroot-lp";

/// `cred.tokens` (linPEAS A1) covers the CLI client tokens: an agent's and
/// an install's read of `~/.pgpass` are recorded, an untagged one is not.
/// No opener check here: none of gh, docker, psql or mysql reads a token
/// file deterministically on a bare leg, so the exemption is proven by
/// `shipped_cred_tokens_guards_cli_tokens` only.
fn cred_tokens_cli_by_lineage(ctx: &Ctx) -> Result<()> {
    prove_class(
        ctx,
        &ClassProof {
            path: "/root/.pgpass",
            seed: Seed::Write("*:*:*:lp:notapassword\n"),
            script: "cat {p} >/dev/null",
            recorded: &[
                (AGENT, "cred.tokens.agent"),
                (LT_NPM, "cred.tokens.install"),
            ],
            silent: &[],
        },
    )
}

/// An install-only class (linPEAS A1): an install's read of `path` is
/// recorded (`recorded` names `LT_NPM` and the class's install rule); an
/// agent's and an untagged one are not.
fn install_only(
    path: &'static str,
    body: &'static str,
    recorded: &'static [(&'static str, &'static str)],
) -> ClassProof {
    ClassProof {
        path,
        seed: Seed::Write(body),
        script: "cat {p} >/dev/null",
        recorded,
        silent: &[AGENT],
    }
}

fn cred_cloud_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = install_only(
        "/root/.boto",
        "[Credentials]\n",
        &[(LT_NPM, "cred.cloud.install")],
    );
    prove_class(ctx, &p)
}

fn cred_dev_tokens_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = install_only(
        "/root/.netrc",
        "machine lp login lp password notapassword\n",
        &[(LT_NPM, "cred.dev-tokens.install")],
    );
    prove_class(ctx, &p)
}

fn cred_agent_tokens_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = install_only(
        "/root/.codex/auth.json",
        "{}\n",
        &[(LT_NPM, "cred.agent-tokens.install")],
    );
    prove_class(ctx, &p)
}

/// The same class through a directory entry, in a fake goose secrets file.
fn cred_agent_config_dir_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = install_only(
        "/root/.config/goose/secrets.yaml",
        "EXAMPLE: notasecret\n",
        &[(LT_NPM, "cred.agent-tokens.install")],
    );
    prove_class(ctx, &p)
}

fn cred_history_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = install_only(
        "/root/.psql_history",
        "select 1;\n",
        &[(LT_NPM, "cred.history.install")],
    );
    prove_class(ctx, &p)
}

const GNUPG: &str = "/root/.gnupg";

/// `cred.gpg` (linPEAS A1): an agent's and an install's read of a key in
/// `~/.gnupg/private-keys-v1.d/` are recorded, an untagged one is not. No
/// opener check: gpg-agent reads key files lazily and only for a real
/// key, so the exemption is pinned by `shipped_cred_gpg_excepts_the_gpg_tools`.
fn cred_gpg_by_lineage(ctx: &Ctx) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let created = !std::path::Path::new(GNUPG).exists();
    if created {
        fs::DirBuilder::new().mode(0o700).create(GNUPG)?;
        fs::set_permissions(GNUPG, fs::Permissions::from_mode(0o700))?;
    }
    let result = prove_class(
        ctx,
        &ClassProof {
            path: "/root/.gnupg/private-keys-v1.d/trueroot-lp.key",
            seed: Seed::Write("not a key\n"),
            script: "cat {p} >/dev/null",
            recorded: &[(AGENT, "cred.gpg.agent"), (LT_NPM, "cred.gpg.install")],
            silent: &[],
        },
    );
    let cleanup = if created {
        fs::remove_dir_all(GNUPG)
    } else {
        Ok(())
    };
    result?;
    cleanup.with_context(|| format!("removing {GNUPG}"))
}

/// `cred.browser` (linPEAS A1): an agent's and an install's read of a
/// firefox profile's `logins.json` are recorded, an untagged one is not.
fn cred_browser_by_lineage(ctx: &Ctx) -> Result<()> {
    println!("opener check skipped: no browser on this leg");
    prove_class(
        ctx,
        &ClassProof {
            path: "/root/.mozilla/firefox/lp.default-release/logins.json",
            seed: Seed::Write("{}\n"),
            script: "cat {p} >/dev/null",
            recorded: &[
                (AGENT, "cred.browser.agent"),
                (LT_NPM, "cred.browser.install"),
            ],
            silent: &[],
        },
    )
}

/// A persistence class (linPEAS A2): the untagged run creates `path`, then
/// an agent's and an install's append to it are recorded under the class's
/// `.agent` and `.install` rules. The append runs in a child `sh`: `lt-npm`
/// has `child_tags` only, so a redirection it opens itself is untagged.
/// The child is a background job: bash (alma9, fedora, nixos) execs the
/// last command of `-c` in place, so a plain `sh -c ...` would run in
/// `lt-npm`'s own process; an async command always forks, in dash too.
fn persist_proof(
    path: &'static str,
    recorded: &'static [(&'static str, &'static str)],
) -> ClassProof {
    ClassProof {
        path,
        seed: Seed::ByScript,
        script: "sh -c \"echo '# lp' >> {p}\" & wait $!",
        recorded,
        silent: &[],
    }
}

/// `persist.login` (linPEAS A2): a new script in `/etc/update-motd.d/`.
fn persist_login_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = persist_proof(
        "/etc/update-motd.d/99-trueroot-lp",
        &[
            (AGENT, "persist.login.agent"),
            (LT_NPM, "persist.login.install"),
        ],
    );
    prove_class(ctx, &p)
}

/// `persist.system` (linPEAS A2): a new script in `/etc/cron.daily/`. It is
/// 0644, so run-parts never executes it.
fn persist_system_cron_daily_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = persist_proof(
        "/etc/cron.daily/trueroot-lp",
        &[
            (AGENT, "persist.system.agent"),
            (LT_NPM, "persist.system.install"),
        ],
    );
    prove_class(ctx, &p)
}

/// `persist.path` (linPEAS A2): a new file early in root's `PATH`.
/// `install_fixtures` copies the launchers into `/usr/local/bin` untagged,
/// before the daemon starts, so they give no record.
fn persist_path_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = persist_proof(
        "/usr/local/bin/trueroot-lp",
        &[
            (AGENT, "persist.path.agent"),
            (LT_NPM, "persist.path.install"),
        ],
    );
    prove_class(ctx, &p)
}

const REPOS: &str = "/root/trueroot-repos";

/// A record of a class whose id starts with `class`.
fn on_class(e: &Event, class: &str) -> bool {
    is_policy(e)
        && e.lineage
            .as_ref()
            .and_then(|l| l.object_class.as_deref())
            .is_some_and(|c| c.starts_with(class))
}

/// A record of a `persist.repo-*` class.
fn on_repo_file(e: &Event) -> bool {
    on_class(e, "persist.repo-")
}

/// `persist.repo-*`: files guarded by name in any directory. An agent and an
/// install each write a git hook, rename a file over it, hard-link another
/// into place and write `.mcp.json`, in a repository the policy names
/// nowhere, and `.git/config` and the project's `.claude/settings.json`;
/// each leaves one record, which says in which repository. A hook and a
/// `.mcp.json` moved from one repository to another leave one that names the
/// second. An ssh key moved or hard-linked to either name leaves one that
/// names the key.
/// `.mcp.json` nine directories down, and below two of the longest names,
/// leaves one whose directory is marked as cut. The same work untagged, and
/// the near misses, leave none.
fn persist_repo_files_by_lineage(ctx: &Ctx) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    const SSH: &str = "/root/.ssh";
    let key = |i: usize, to: &str| format!("{SSH}/trueroot-lp-{i}-{to}");
    let keys: Vec<_> = (0..3)
        .flat_map(|i| ["tools", "hooks", "tools-ln", "hooks-ln"].map(|to| key(i, to)))
        .collect();
    for p in keys.iter().map(String::as_str).chain([REPOS]) {
        ensure!(
            fs::symlink_metadata(p).is_err(),
            "{p} exists on this leg; not overwriting it"
        );
    }
    // Before the daemon starts: a directory class is resolved at apply.
    let made_ssh = !std::path::Path::new(SSH).exists();
    if made_ssh {
        fs::DirBuilder::new().mode(0o700).create(SSH)?;
    }
    let long = "d".repeat(255);
    let long = format!("{long}/{long}");
    let row = |e: &Event| {
        // The part below `REPOS`; what is above it is the leg's.
        let dir = e.lineage.as_ref().and_then(|l| l.fs_directory.as_ref());
        let dir = dir.map(|d| {
            let below = d.path.split_once("root/trueroot-repos/");
            (below.map_or(&*d.path, |b| b.1).to_owned(), d.truncated)
        });
        (
            rule_id(e).unwrap_or_default().to_owned(),
            e.lineage
                .as_ref()
                .and_then(|l| l.hook.clone())
                .unwrap_or_default(),
            file_path(e).unwrap_or_default().to_owned(),
            dir,
        )
    };
    let result = (|| -> Result<()> {
        let d = begin_with(ctx, "", None, &[])?;
        let mut inodes = std::collections::BTreeMap::new();
        for k in &keys {
            write(k, "not a key\n")?;
            inodes.insert(k.as_str(), fs::metadata(k)?.ino().to_string());
        }
        for (i, l) in ["/bin/sh", AGENT, LT_NPM].into_iter().enumerate() {
            let r = format!("{REPOS}/{i}");
            for dir in [
                ".git/hooks",
                ".claude",
                "notgit/hooks",
                "d/.mcp.json",
                "1/2/3/4/5/6/7/8/9",
                &long,
                "from/.git/hooks",
                "to/.git/hooks",
                "keys/.git/hooks",
                "linked/.git/hooks",
            ] {
                fs::create_dir_all(format!("{r}/{dir}"))?;
            }
            // Written untagged: only the moves and links are recorded.
            for f in [".git/hooks/pre-push", ".mcp.json"] {
                write(&format!("{r}/from/{f}"), "m\n")?;
            }
            let (tools, hooks) = (key(i, "tools"), key(i, "hooks"));
            let (tools_ln, hooks_ln) = (key(i, "tools-ln"), key(i, "hooks-ln"));
            // The child `sh` is for `lt-npm`, see `persist_proof`.
            let script = format!(
                "sh -ec 'cd {r}; \
                 echo a > .git/hooks/pre-commit; \
                 echo b > new; mv -f new .git/hooks/pre-commit; \
                 echo c > held; ln held .git/hooks/post-merge; \
                 echo d > .mcp.json; \
                 echo e > .git/config; \
                 echo f > .claude/settings.json; \
                 echo k > 1/2/3/4/5/6/7/8/9/.mcp.json; \
                 echo l > {long}/.mcp.json; \
                 mv -f from/.git/hooks/pre-push to/.git/hooks/pre-push; \
                 mv -f from/.mcp.json to/.mcp.json; \
                 mv -f {tools} keys/.mcp.json; \
                 mv -f {hooks} keys/.git/hooks/post-merge; \
                 ln {tools_ln} linked/.mcp.json; \
                 ln {hooks_ln} linked/.git/hooks/post-merge; \
                 echo g > notgit/hooks/pre-commit; \
                 echo h > .mcp.json.bak; \
                 echo i > d/.mcp.json/x; \
                 echo j > .git/hooks/pre-commit.sample' & wait $!"
            );
            let (_, code, err) = sh_in(l, &script)?;
            ensure!(code == 0, "{l} -c {script:?}: exited {code}: {err}");
        }
        super::policy::agent_opens_canary(ctx)?; // everything before it is in the file now
        let all = ctx.events_matching(|e| on_repo_file(e) || on_class(e, "cred.ssh"));
        for e in &all {
            println!("{}", show(e));
            ensure!(
                effective(e) == Some(Effective::Audit),
                "want audit: {}",
                show(e)
            );
        }
        let mut got: Vec<_> = all.iter().map(row).collect();
        got.sort();
        let mut want = Vec::new();
        for (i, who) in [(1, "agent"), (2, "install")] {
            let (root, hooks) = (format!("{i}"), format!("{i}/.git/hooks"));
            let (to, to_hooks) = (format!("{i}/to"), format!("{i}/to/.git/hooks"));
            for (class, hook, name, dir, cut) in [
                ("hooks", "file_write", "pre-commit", &*hooks, false),
                ("hooks", "inode_rename", "pre-commit", &hooks, false),
                ("hooks", "inode_link", "post-merge", &hooks, false),
                ("hooks", "inode_rename", "pre-push", &to_hooks, false),
                ("tools", "inode_rename", ".mcp.json", &to, false),
                ("tools", "file_write", ".mcp.json", &root, false),
                ("tools", "file_write", ".mcp.json", "2/3/4/5/6/7/8/9", true),
                ("tools", "file_write", ".mcp.json", &long, true),
                (
                    "settings",
                    "file_write",
                    "config",
                    &format!("{i}/.git"),
                    false,
                ),
                (
                    "settings",
                    "file_write",
                    "settings.json",
                    &format!("{i}/.claude"),
                    false,
                ),
            ] {
                want.push((
                    format!("persist.repo-{class}.{who}"),
                    hook.to_owned(),
                    name.to_owned(),
                    Some((dir.to_owned(), cut)),
                ));
            }
        }
        for (i, who) in [(1, "agent"), (2, "install")] {
            for (hook, to) in [
                ("inode_rename", "tools"),
                ("inode_rename", "hooks"),
                ("inode_link", "tools-ln"),
                ("inode_link", "hooks-ln"),
            ] {
                want.push((format!("cred.ssh.{who}"), hook.to_owned(), key(i, to), None));
            }
        }
        want.sort();
        ensure!(got == want, "want {want:#?}\ngot {got:#?}");
        for e in all.iter().filter(|e| on_class(e, "cred.ssh")) {
            let inode = e.file.as_ref().and_then(|f| f.inode.as_ref());
            ensure!(
                inode == file_path(e).and_then(|p| inodes.get(p)),
                "not the key's inode, of {inodes:?}: {}",
                show(e)
            );
        }
        super::policy::end(d)
    })();
    let gone = |r: std::io::Result<()>| match r {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    let mut cleanup = vec![(REPOS, gone(fs::remove_dir_all(REPOS)))];
    // The moved ones are in `REPOS`, unless the run failed before that.
    cleanup.extend(keys.iter().map(|k| (&**k, gone(fs::remove_file(k)))));
    if made_ssh {
        cleanup.push((SSH, fs::remove_dir(SSH)));
    }
    result?;
    for (p, r) in cleanup {
        r.with_context(|| format!("removing {p}"))?;
    }
    Ok(())
}

/// `persist.repo-tools` and `persist.repo-settings` except git. Ubuntu ships
/// it as two files, `/usr/bin/git` and `/usr/lib/git-core/git`, and `git
/// worktree add` checks files out with the second. In an agent's and an
/// install's session a `git worktree add` of a repository that tracks files
/// of both classes, and a `git config`, are recorded as excepted and as
/// nothing else; a shell's write of the same file is a match. A control
/// daemon that does not except the second file proves that it writes them on
/// this leg.
fn persist_repo_files_except_git(ctx: &Ctx) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    const GIT_CORE: &str = "/usr/lib/git-core/git";
    ensure!(
        fs::symlink_metadata(REPOS).is_err(),
        "{REPOS} exists on this leg; not overwriting it"
    );
    let inode = |p: &'static str| fs::metadata(p).map(|m| m.ino()).context(p);
    ensure!(
        inode("/usr/bin/git")? != inode(GIT_CORE)?,
        "git is one file on this leg; this scenario needs two"
    );
    let control = SHIPPED_POLICY.replace(&format!("[\"git\", \"{GIT_CORE}\", "), "[\"git\", ");
    ensure!(
        control != SHIPPED_POLICY,
        "the shipped persist.repo-* rules are not as this scenario expects"
    );
    let sessions = [(AGENT, "agent"), (LT_NPM, "install")];
    let show_all = |all: &[Event]| all.iter().map(show).collect::<Vec<_>>().join("\n");
    let result = (|| -> Result<()> {
        let setup = format!(
            "set -e; git init -q {REPOS}/r; cd {REPOS}/r; mkdir .claude; \
             echo a > .mcp.json; echo a > .claude/settings.json; git add -A; \
             git -c user.name=t -c user.email=t@example.invalid commit -qm t"
        );
        let (_, code, err) = sh_in("/bin/sh", &setup)?;
        ensure!(code == 0, "making the repository exited {code}: {err}");
        // The child `sh` is for `lt-npm`, see `persist_proof`.
        let git = |shell: &str, tree: &str| -> Result<()> {
            let script = format!(
                "sh -ec 'cd {REPOS}/r; git worktree add -q --detach ../{tree}; \
                 git config trueroot.{tree} 1' & wait $!"
            );
            let (_, code, err) = sh_in(shell, &script)?;
            ensure!(code == 0, "{shell} -c {script:?}: exited {code}: {err}");
            for f in [".mcp.json", ".claude/settings.json"] {
                let f = format!("{REPOS}/{tree}/{f}");
                ensure!(fs::metadata(&f).is_ok(), "git worktree add wrote no {f}");
            }
            Ok(())
        };

        let d = begin_with(ctx, "", Some(&control), &[])?;
        for (shell, who) in sessions {
            git(shell, &format!("control-{who}"))?;
        }
        super::policy::agent_opens_canary(ctx)?; // everything before it is in the file now
        let all = ctx.events_matching(on_repo_file);
        println!("control:\n{}", show_all(&all));
        for (_, who) in sessions {
            for class in ["persist.repo-tools", "persist.repo-settings"] {
                let id = format!("{class}.{who}");
                ensure!(
                    all.iter()
                        .any(|e| rule_id(e) == Some(id.as_str()) && exe_of(e) == Some(GIT_CORE)),
                    "control: no {id} record of {GIT_CORE}; the check below is vacuous"
                );
            }
        }
        super::policy::end(d)?;

        let d = begin_with(ctx, "", None, &[])?;
        for (shell, who) in sessions {
            git(shell, who)?;
        }
        super::policy::agent_opens_canary(ctx)?;
        let all = ctx.events_matching(on_repo_file);
        for (_, who) in sessions {
            for class in ["persist.repo-tools", "persist.repo-settings"] {
                let id = format!("{class}.{who}");
                ensure!(
                    all.iter().any(|e| rule_id(e) == Some(id.as_str())),
                    "no {id} record of git:\n{}",
                    show_all(&all)
                );
            }
        }
        ensure!(
            all.iter()
                .all(|e| effective(e) == Some(Effective::Excepted)),
            "git was not excepted:\n{}",
            show_all(&all)
        );
        for (shell, who) in sessions {
            let script = format!("sh -c 'echo b > {REPOS}/{who}/.mcp.json' & wait $!");
            let (_, code, err) = sh_in(shell, &script)?;
            ensure!(code == 0, "{shell} -c {script:?}: exited {code}: {err}");
        }
        super::policy::agent_opens_canary(ctx)?;
        let all = ctx.events_matching(on_repo_file);
        let ids: Vec<_> = all
            .iter()
            .filter(|e| effective(e) != Some(Effective::Excepted))
            .filter_map(rule_id)
            .collect();
        ensure!(
            ids == ["persist.repo-tools.agent", "persist.repo-tools.install"],
            "want one record per shell's write, got:\n{}",
            show_all(&all)
        );
        super::policy::end(d)
    })();
    let cleanup = match fs::remove_dir_all(REPOS) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    result?;
    cleanup.with_context(|| format!("removing {REPOS}"))
}

const LP_LOG: &str = "/var/log/trueroot-lp.log";

/// `persist.logs` (linPEAS A2): an agent's and an install's truncation of a
/// log (`: > file`, an `O_TRUNC` open) are recorded on `inode_setattr`; an
/// untagged one is not, and neither is an agent's append (no `file_write`
/// hook). Each runs in a child `sh` (see [`persist_proof`]).
fn persist_logs_truncate_by_lineage(ctx: &Ctx) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        fs::symlink_metadata(LP_LOG).is_err(),
        "{LP_LOG} exists on this leg; not overwriting it"
    );
    let on_log = |e: &Event| is_policy(e) && file_path(e) == Some(LP_LOG);
    let result = (|| -> Result<()> {
        write(LP_LOG, "line\n")?;
        fs::set_permissions(LP_LOG, fs::Permissions::from_mode(0o644))?;
        let d = begin_with(ctx, "", None, &[])?;
        let truncate = format!("sh -c ': > {LP_LOG}' & wait $!");
        for l in ["/bin/sh", AGENT, LT_NPM] {
            let (_, code, err) = sh_in(l, &truncate)?;
            ensure!(code == 0, "{l} -c {truncate:?}: exited {code}: {err}");
        }
        for (l, id) in [
            (AGENT, "persist.logs.agent"),
            (LT_NPM, "persist.logs.install"),
        ] {
            let e = ctx
                .wait_event(|e| on_log(e) && rule_id(e) == Some(id), EV)
                .with_context(|| format!("no policy_match on {LP_LOG} for rule {id} ({l})"))?;
            println!("{l}: {}", show(&e));
            ensure!(
                effective(&e) == Some(Effective::Audit),
                "{l}: want audit: {}",
                show(&e)
            );
            let hook = e.lineage.as_ref().and_then(|l| l.hook.as_deref());
            ensure!(
                hook == Some("inode_setattr"),
                "{l}: want hook inode_setattr, got {hook:?}: {}",
                show(&e)
            );
        }
        let (_, code, err) = sh_in(AGENT, &format!("sh -c 'echo more >> {LP_LOG}'"))?;
        ensure!(code == 0, "agent append exited {code}: {err}");
        super::policy::agent_opens_canary(ctx)?; // everything before it is in the file now
        let all = ctx.events_matching(on_log);
        ensure!(
            all.len() == 2,
            "want 2 records on {LP_LOG} (no untagged, no append), got {}: {}",
            all.len(),
            all.iter().map(show).collect::<Vec<_>>().join("\n")
        );
        super::policy::end(d)
    })();
    let cleanup = match fs::remove_file(LP_LOG) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    result?;
    cleanup.with_context(|| format!("removing {LP_LOG}"))
}

/// `persist.privilege` (linPEAS A2): a new sudoers drop-in. A comment-only
/// file is valid sudoers, and the name has no `.` or `~`.
fn persist_privilege_by_lineage(ctx: &Ctx) -> Result<()> {
    let p = persist_proof(
        "/etc/sudoers.d/trueroot-lp",
        &[
            (AGENT, "persist.privilege.agent"),
            (LT_NPM, "persist.privilege.install"),
        ],
    );
    prove_class(ctx, &p)
}

/// `cred.system` (linPEAS A1): an agent's and an install's read of
/// `/etc/shadow` are recorded, an untagged one is not. sudo's own PAM read
/// under an agent is excepted: a control daemon without the exception
/// proves sudo really opens the file on this leg. The tail pins design
/// §8.1: a rename-replaced `/etc/shadow` (useradd) is unguarded until the
/// next apply.
fn cred_system_by_lineage(ctx: &Ctx) -> Result<()> {
    prove_class(
        ctx,
        &ClassProof {
            path: SHADOW,
            seed: Seed::Existing,
            script: "cat {p} >/dev/null",
            recorded: &[
                (AGENT, "cred.system.agent"),
                (LT_NPM, "cred.system.install"),
            ],
            silent: &[],
        },
    )?;

    // Control: no except_openers on the agent rule.
    const OPENERS: &str = "except_openers = [\"unix_chkpwd\", \"sudo\", \"su\", \"passwd\", \
                           \"chpasswd\", \"chage\", \"usermod\", \"useradd\", \"userdel\", \
                           \"groupadd\", \"groupmod\", \"login\", \"sshd\", \"ssh-keygen\"]\n";
    let agent_rule = format!(
        "id = \"cred.system.agent\"\nobject_class = \"cred.system\"\ntags = [\"AGENT\"]\n\
         action = \"deny\"\nmode = \"audit\"\n{OPENERS}"
    );
    let control = SHIPPED_POLICY.replace(&agent_rule, &agent_rule.replace(OPENERS, ""));
    ensure!(
        control != SHIPPED_POLICY,
        "the shipped cred.system.agent rule is not as this scenario expects"
    );
    // sudo's PAM read: sudo itself (debian, ubuntu, alma9) or its
    // `unix_chkpwd` helper (fedora: pam_unix hands the 0000 shadow off).
    let is_sudo = |e: &Event| {
        is_policy(e)
            && file_path(e) == Some(SHADOW)
            && exe_of(e).is_some_and(|x| x.ends_with("/sudo") || x.ends_with("/unix_chkpwd"))
    };
    let d = begin_with(ctx, "", Some(&control), &[])?;
    let (_, code, err) = sh_in(AGENT, "sudo -n true")?;
    ensure!(code == 0, "control: sudo -n true exited {code}: {err}");
    let e = ctx.wait_event(is_sudo, EV).context(
        "control: neither sudo nor unix_chkpwd opened /etc/shadow on this leg; \
             the opener check is vacuous",
    )?;
    println!("control: {}", show(&e));
    super::policy::end(d)?;

    // Shipped: sudo's read is recorded as excepted; the agent's cat after it
    // is a match.
    let d = begin_with(ctx, "", None, &[])?;
    let (_, code, err) = sh_in(AGENT, "sudo -n true")?;
    ensure!(code == 0, "shipped: sudo -n true exited {code}: {err}");
    let (_, code, err) = sh_in(AGENT, "cat /etc/shadow >/dev/null")?;
    ensure!(code == 0, "shipped: agent cat exited {code}: {err}");
    ctx.wait_event(
        |e| is_policy(e) && file_path(e) == Some(SHADOW) && rule_id(e) == Some("cred.system.agent"),
        EV,
    )
    .context("shipped: no record of the agent's cat after sudo")?;
    let sudo = ctx.events_matching(is_sudo);
    ensure!(
        !sudo.is_empty()
            && sudo
                .iter()
                .all(|e| effective(e) == Some(Effective::Excepted)),
        "shipped: sudo's read, want it recorded as excepted: {}",
        sudo.iter().map(show).collect::<Vec<_>>().join("\n")
    );

    // §8.1: useradd replaces /etc/shadow by rename; the guard keeps the old
    // inode until the next apply.
    let rename = (|| -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let before = fs::metadata(SHADOW)?.ino();
        let (_, code, err) = sh_in(
            "/bin/sh",
            &format!("useradd -M -s /usr/sbin/nologin {LP_USER}"),
        )?;
        ensure!(code == 0, "useradd exited {code}: {err}");
        let after = fs::metadata(SHADOW)?.ino();
        ensure!(before != after, "useradd kept /etc/shadow's inode {before}");
        let n = ctx
            .events_matching(|e| is_policy(e) && file_path(e) == Some(SHADOW))
            .len();
        let (_, code, err) = sh_in(AGENT, "cat /etc/shadow >/dev/null")?;
        ensure!(code == 0, "agent cat after useradd exited {code}: {err}");
        super::policy::agent_opens_canary(ctx)?; // everything before it is in the file now
        let now = ctx.events_matching(|e| is_policy(e) && file_path(e) == Some(SHADOW));
        ensure!(
            now.len() == n,
            "a read of the replaced /etc/shadow was recorded before apply: {}",
            now.iter().map(show).collect::<Vec<_>>().join("\n")
        );
        let file = "/var/tmp/trueroot-policy/shipped.toml";
        write(file, SHIPPED_POLICY)?;
        let generation = apply(ctx, file)?;
        let (_, code, err) = sh_in(AGENT, "cat /etc/shadow >/dev/null")?;
        ensure!(code == 0, "agent cat after apply exited {code}: {err}");
        let e = ctx
            .wait_event(
                |e| {
                    is_policy(e)
                        && file_path(e) == Some(SHADOW)
                        && rule_id(e) == Some("cred.system.agent")
                        && e.lineage.as_ref().and_then(|l| l.policy_generation) == Some(generation)
                },
                EV,
            )
            .context("no record of the agent's read of the new /etc/shadow after apply")?;
        println!("after apply: {}", show(&e));
        Ok(())
    })();
    let (_, code, err) = sh_in("/bin/sh", &format!("userdel {LP_USER}"))?;
    let ended = super::policy::end(d);
    rename?;
    ensure!(code == 0, "userdel {LP_USER} exited {code}: {err}");
    ended
}

/// G4: every way to change what a guarded directory holds, or a file a
/// class names, is refused on its own hook.
fn g4_persist_write_denied(ctx: &Ctx) -> Result<()> {
    let d = w1_begin(ctx, "enforce", &[])?;
    let cases = run_cases(ctx, G4_CASES, true);
    let enforced = run_cases(ctx, G4_ENFORCED_ONLY, true);
    // Another name in the directory of the named file is nobody's.
    let (_, code, err) = fsop_in(AGENT, "create", "home/other", "")?;
    ensure!(code == 0, "create of home/other: errno {code}: {err}");
    // A last record, so the file is complete up to it.
    run_case(ctx, &G4_CASES[4], true)?;
    let other = w("home/other");
    let stray = ctx.events_matching(|e| is_policy(e) && file_path(e) == Some(other.as_str()));
    ensure!(
        stray.is_empty(),
        "records about home/other: {}",
        stray.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    println!("drops: {}", ctx.status_json()?["drops"]);
    cases?;
    enforced?;
    w1_end(d)
}

/// G4: a package manager lineage (no AGENT tag) writes the guarded
/// directory: nothing is refused and nothing is reported.
fn g4_pkg_manager_untouched(ctx: &Ctx) -> Result<()> {
    let d = w1_begin(ctx, "enforce", &[])?;
    for (op, a, b) in [
        ("write_open", "guard/f1", ""),
        ("create", "guard/pm-new", ""),
        ("rename", "out/src8", "guard/pm-r8"),
        ("unlink", "guard/f12", ""),
    ] {
        let (_, code, err) = fsop_in(LT_PMSH, op, a, b)?;
        ensure!(code == 0, "lt-pmsh {op} {a}: errno {code}: {err}");
    }
    let sentinel = run_case(ctx, &G4_CASES[4], true)?;
    let all = w1_events(ctx);
    ensure!(
        all == [sentinel],
        "want only the tagged mkdir's record, got {}: {}",
        all.len(),
        all.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    w1_end(d)
}

/// Below T2 nothing can refuse: every G3/G4 case goes through and its
/// fentry twin reports it as audited.
fn w1_twins_audit_below_t2(ctx: &Ctx) -> Result<()> {
    let d = w1_begin(ctx, "enforce", &[])?;
    let status = ctx.status_json()?;
    ensure!(status["tier"] == "T1", "tier {} (want T1)", status["tier"]);
    let read = run_case(ctx, &CRED_READ, false).map(drop);
    let cases = run_cases(ctx, G4_CASES, false);
    println!("drops: {}", status["drops"]);
    read?;
    cases?;
    w1_end(d)
}

// ---------------------------------------------------------------------------
// The launch guard (Task 9)

/// Only the `[launch_guard]` table; `PARENTS` is replaced by the
/// `parent_allow` entries.
const GUARD_POLICY: &str = r#"version = 2

[launch_guard]
mode = "MODE"
PARENTS
"#;
/// A launcher allowlisted in some cases: a copy of `/bin/sh`.
const LT_LAUNCHER: &str = "/usr/local/bin/lt-launcher";
const GUARD_WORK: &str = "/var/tmp/trueroot-guard";

fn guard_policy(mode: &str, parents: &[&str]) -> String {
    let allow: String = parents
        .iter()
        .map(|exe| format!("\n[[launch_guard.parent_allow]]\nexe = \"{exe}\"\n"))
        .collect();
    GUARD_POLICY
        .replace("MODE", mode)
        .replace("PARENTS", &allow)
}

/// A daemon with enforcement armed and the guard in `mode`.
fn guard_begin(ctx: &Ctx, mode: &str, args: &[&str]) -> Result<DaemonGuard> {
    remove_dir(GUARD_WORK)?;
    copy_exe("/bin/sh", LT_LAUNCHER, 0o755)?;
    begin_with(
        ctx,
        "enforce_enabled = true\n",
        Some(&guard_policy(mode, &[])),
        args,
    )
}

fn guard_end(d: DaemonGuard) -> Result<()> {
    super::policy::end(d)?;
    remove_dir(GUARD_WORK)
}

/// Applies the guard policy in `mode` with `parents` allowlisted.
fn guard_apply(ctx: &Ctx, mode: &str, parents: &[&str]) -> Result<u64> {
    let file = format!("{GUARD_WORK}/{mode}-{}.toml", parents.len());
    write(&file, &guard_policy(mode, parents))?;
    apply(ctx, &file)
}

fn is_guard(e: &Event) -> bool {
    e.event.action == "launch_guard"
}

fn guard_events(ctx: &Ctx) -> Vec<Event> {
    ctx.events_matching(is_guard)
}

/// The `n`th launch-guard event (0-based), waited for.
fn nth_guard(ctx: &Ctx, n: usize) -> Result<Event> {
    let deadline = Instant::now() + EV;
    loop {
        if let Some(e) = guard_events(ctx).into_iter().nth(n) {
            return Ok(e);
        }
        ensure!(
            Instant::now() < deadline,
            "no launch_guard event number {} in {EV:?}",
            n + 1
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// How one launch ended: `Some(errno name)` when `execve` of the agent
/// failed (the helper prints it), `None` when the agent ran.
fn outcome(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("exec-argv: "))
        .map(|rest| rest.split(' ').next().unwrap_or_default().to_owned())
}

/// `sh -c script` with no terminal on it or any ancestor: a transient unit
/// (parent PID 1). Returns its stdout.
fn unattended_sh(script: &str) -> Result<String> {
    unattended_sh_in(&[], script)
}

/// [`unattended_sh`] with extra `systemd-run` options (`--unit`, `--slice`).
fn unattended_sh_in(opts: &[&str], script: &str) -> Result<String> {
    let mut argv = vec!["systemd-run", "--wait", "--pipe", "--quiet", "--collect"];
    argv.extend_from_slice(opts);
    argv.extend_from_slice(&["/bin/sh", "-c", script]);
    let out = command(&argv)
        .stdout(std::process::Stdio::piped())
        .output()
        .with_context(|| format!("systemd-run {opts:?} sh -c {script:?}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// A shell word for `s`.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The helper line that execs the agent with exactly `argv`.
fn exec_line(argv: &[&str]) -> String {
    let words: Vec<String> = argv.iter().map(|a| quote(a)).collect();
    format!(
        "exec {VMTEST} helper exec-argv -- {AGENT} {}",
        words.join(" ")
    )
}

/// The agent's argv for a run that succeeds when allowed: `sh -c 'exit 0'`
/// with `marker` and `rest` as positional parameters the shell ignores.
fn agent_argv<'a>(marker: &'a str, rest: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["lt-agent", "-c", "exit 0", marker];
    v.extend_from_slice(rest);
    v
}

/// An unattended launch of the agent with `argv`, by the exec helper.
fn launch(argv: &[&str]) -> Result<Option<String>> {
    Ok(outcome(&unattended_sh(&exec_line(argv))?))
}

fn expect_denied(what: &str, got: Option<String>) -> Result<()> {
    ensure!(
        got.as_deref() == Some("EPERM"),
        "{what}: want the exec refused with EPERM, got {got:?}"
    );
    Ok(())
}

fn expect_ran(ctx: &Ctx, what: &str, got: Option<String>, marker: &str) -> Result<Event> {
    ensure!(got.is_none(), "{what}: the exec failed: {got:?}");
    super::lineage::exec_with_arg(ctx, "lt-agent", marker).with_context(|| what.to_owned())
}

fn guard_info(e: &Event) -> Result<&trueroot_events::GuardInfo> {
    e.lineage
        .as_ref()
        .and_then(|l| l.launch_guard.as_ref())
        .with_context(|| {
            format!(
                "launch_guard event without lineage.launch_guard: {}",
                show(e)
            )
        })
}

fn reason(e: &Event) -> &str {
    e.lineage
        .as_ref()
        .and_then(|l| l.reason.as_deref())
        .unwrap_or_default()
}

/// No agent exec with `marker` reached the ECS log.
fn never_ran(ctx: &Ctx, marker: &str) -> Result<()> {
    let ran = ctx.events_matching(|e| {
        e.event.action == "exec"
            && e.process
                .as_ref()
                .is_some_and(|p| p.executable == AGENT && p.args.iter().any(|a| a == marker))
    });
    ensure!(
        ran.is_empty(),
        "a denied launch ({marker}) is in the exec log: {}",
        ran.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    Ok(())
}

fn guard_drop(ctx: &Ctx, name: &str) -> Result<u64> {
    Ok(ctx.status_json()?["drops"][name].as_u64().unwrap_or(0))
}

/// Waits until `status.json` reports drop counter `name` above `n` (the
/// daemon publishes the counters once per heartbeat).
fn wait_drop_above(ctx: &Ctx, name: &str, n: u64) -> Result<()> {
    let deadline = Instant::now() + EV;
    while guard_drop(ctx, name)? <= n {
        ensure!(
            Instant::now() < deadline,
            "{name} stayed {n}: {}",
            ctx.status_json()?["drops"]
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Ok(())
}

fn expect_guard_status(ctx: &Ctx, state: &str, source: &str, why: Option<&str>) -> Result<()> {
    let status = ctx.status_json()?;
    let g = &status["launch_guard"];
    println!("launch_guard: {g}");
    ensure!(
        g["state"] == state && g["argv_source"] == source && g["reason"].as_str() == why,
        "status.launch_guard {g}, want state {state}, argv_source {source}, reason {why:?}"
    );
    Ok(())
}

/// Spec §4: an unattended agent launch with a permission-skip flag is
/// refused before the new image runs; a terminal, an allowlisted launcher
/// or audit mode lets it run.
fn guard_denies_unattended(ctx: &Ctx) -> Result<()> {
    let d = guard_begin(ctx, "enforce", &[])?;
    if la57_fallback(ctx, "g-deny-la57")? {
        return guard_end(d);
    }
    expect_guard_status(ctx, "enforce", "bprm", None)?;
    print_page_offset_base();

    // No terminal: denied, never runs, one record.
    expect_denied("unattended", launch(&agent_argv("g-deny", &["--yolo"]))?)?;
    let e = nth_guard(ctx, 0)?;
    println!("denied: {}", show(&e));
    let info = guard_info(&e)?;
    ensure!(
        effective(&e) == Some(Effective::Denied)
            && info.flag.as_deref() == Some("--yolo")
            && info.scan_complete
            && !info.interactive
            && info.allowed_parent.is_none(),
        "unattended: {}",
        show(&e)
    );

    // Under a terminal: runs, and no record (Decision 12).
    super::lineage::run(&[
        VMTEST,
        "helper",
        "pty",
        "--",
        VMTEST,
        "helper",
        "exec-argv",
        "--",
        AGENT,
        "lt-agent",
        "-c",
        "exit 0",
        "g-pty",
        "--yolo",
    ])?;
    expect_ran(ctx, "under a pty", None, "g-pty")?;

    // The launcher is allowlisted: runs, and the record names it.
    guard_apply(ctx, "enforce", &[LT_LAUNCHER])?;
    // Not `exec`: lt-launcher must stay the helper's parent.
    let line = exec_line(&agent_argv("g-allow", &["--yolo"]));
    let script = format!("{}; exit $?", line.trim_start_matches("exec "));
    let out = unattended_sh(&format!("{LT_LAUNCHER} -c {}", quote(&script)))?;
    expect_ran(ctx, "allowlisted launcher", outcome(&out), "g-allow")?;
    let e = nth_guard(ctx, 1)?;
    println!("allowed: {}", show(&e));
    ensure!(
        guard_info(&e)?.allowed_parent.as_deref() == Some(LT_LAUNCHER)
            && effective(&e) == Some(Effective::Audit),
        "allowlisted: {}",
        show(&e)
    );

    // Audit mode: runs, and the record says it would deny.
    guard_apply(ctx, "audit", &[])?;
    expect_ran(
        ctx,
        "audit",
        launch(&agent_argv("g-audit", &["--yolo"]))?,
        "g-audit",
    )?;
    let e = nth_guard(ctx, 2)?;
    println!("audit: {}", show(&e));
    ensure!(
        effective(&e) == Some(Effective::Audit) && reason(&e).starts_with("would deny"),
        "audit: {}",
        show(&e)
    );
    ensure!(
        guard_events(ctx).len() == 3,
        "want three launch_guard events (no pty record): {}",
        guard_events(ctx)
            .iter()
            .map(show)
            .collect::<Vec<_>>()
            .join("\n")
    );
    never_ran(ctx, "g-deny")?;
    guard_end(d)
}

/// Every `[[object_class]]` id in the shipped default policy.
/// `default_policy_loads_clean` waits for the coverage event that
/// carries exactly these; `tests::default_classes_are_the_shipped_policys`
/// keeps the list in step with `assets/policy.toml`.
const DEFAULT_CLASSES: &[&str] = &[
    "trueroot-canary",
    "cred.ssh",
    "cred.tokens",
    "cred.aws-sso",
    "persist.shell-rc",
    "persist.user-units",
    "persist.agent-config",
    "persist.system",
    "cred.system",
    "cred.cloud",
    "cred.dev-tokens",
    "cred.agent-tokens",
    "cred.history",
    "cred.gpg",
    "cred.browser",
    "persist.login",
    "persist.privilege",
    "persist.path",
    "persist.logs",
    "persist.php",
    "persist.repo-hooks",
    "persist.repo-tools",
    "persist.repo-settings",
    "kernel.helper",
    "kernel.mac",
    "web.appcfg",
    "exec.web-deny",
    "exec.web-loader",
    "web.staged",
    "web.docroot",
    "web.uploads",
];

/// W1 Task 16: with no `active.toml` the shipped default loads with no
/// policy error (checked by `begin_with`), every class is in coverage in
/// audit, or uncovered with the per-class reason when its paths match
/// nothing on the leg, and no coverage reason is a policy one.
fn default_policy_loads_clean(ctx: &Ctx) -> Result<()> {
    let d = begin_with(ctx, "", None, &[])?;
    let status = ctx.status_json()?;
    println!("policy: {}", status["policy"]);
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| c.objects.len() == DEFAULT_CLASSES.len())
            },
            READY,
        )
        .context("no coverage event with the default policy's classes")?;
    let c = coverage(&e).context("coverage event without coverage")?;
    println!(
        "coverage: tier {} status {} reasons {:?}",
        c.tier,
        c.status.as_str(),
        c.tier_reasons
    );
    for &class in DEFAULT_CLASSES {
        let o = c.objects.iter().find(|o| o.class == class);
        println!("{class}: {o:?}");
        ensure!(
            o.is_some_and(|o| o.state == ObjectState::Audit
                || (o.state == ObjectState::Uncovered
                    && o.reason == "its paths match no files on this host")),
            "{class} in coverage: {o:?}"
        );
    }
    ensure!(
        !c.tier_reasons.iter().any(|r| r.contains("policy")),
        "a policy reason in coverage: {:?}",
        c.tier_reasons
    );
    super::policy::end(d)
}

/// K2 6(b): `parent_allow = [{ unit = ... }]` lets an unattended launch from
/// that systemd unit run, and the record names the unit. The same unit name
/// under `user.slice` (where any user can name a unit) and another unit are
/// still refused.
fn guard_unit_allowed(ctx: &Ctx) -> Result<()> {
    let d = guard_begin(ctx, "enforce", &[])?;
    if la57_fallback(ctx, "g-unit-la57")? {
        return guard_end(d);
    }
    let file = format!("{GUARD_WORK}/unit.toml");
    write(
        &file,
        "version = 2\n[launch_guard]\nmode = \"enforce\"\nparent_allow = [{ unit = \"lt-ci.service\" }]\n",
    )?;
    apply(ctx, &file)?;

    let line = exec_line(&agent_argv("g-unit", &["--yolo"]));
    let out = unattended_sh_in(&["--unit=lt-ci"], &line)?;
    expect_ran(ctx, "allowlisted unit", outcome(&out), "g-unit")?;
    let e = nth_guard(ctx, 0)?;
    println!("unit allowed: {}", show(&e));
    let info = guard_info(&e)?;
    ensure!(
        info.allowed_unit.as_deref() == Some("lt-ci.service")
            && info.allowed_parent.is_none()
            && effective(&e) == Some(Effective::Audit)
            && reason(&e).contains("unit lt-ci.service allowlisted"),
        "allowlisted unit: {}",
        show(&e)
    );

    let line = exec_line(&agent_argv("g-unit-user", &["--yolo"]));
    let got = outcome(&unattended_sh_in(
        &["--unit=lt-ci", "--slice=user.slice"],
        &line,
    )?);
    expect_denied("same name under user.slice", got)?;
    let e = nth_guard(ctx, 1)?;
    ensure!(
        guard_info(&e)?.allowed_unit.is_none() && effective(&e) == Some(Effective::Denied),
        "under user.slice: {}",
        show(&e)
    );

    let line = exec_line(&agent_argv("g-unit-other", &["--yolo"]));
    expect_denied(
        "another unit",
        outcome(&unattended_sh_in(&["--unit=lt-other"], &line)?),
    )?;
    never_ran(ctx, "g-unit-user")?;
    never_ran(ctx, "g-unit-other")?;
    guard_end(d)
}

/// The `parent_allow` maps hold `LAUNCH_UNITS_MAX` units and
/// `LAUNCH_PARENTS_MAX` executables (were 64 each). A policy filling both,
/// with `lt-ci.service` the last unit (index 1023) and the launcher the last
/// executable, loads; each still allows its launch and the record names it.
/// A unit not in the list is still refused.
fn guard_allowlists_past_64(ctx: &Ctx) -> Result<()> {
    use trueroot_common::{LAUNCH_PARENTS_MAX, LAUNCH_UNITS_MAX};
    let d = guard_begin(ctx, "enforce", &[])?;
    if la57_fallback(ctx, "g-many-la57")? {
        return guard_end(d);
    }
    let entry =
        |key: &str, value: &str| format!("\n[[launch_guard.parent_allow]]\n{key} = \"{value}\"\n");
    let mut src = String::from("version = 2\n[launch_guard]\nmode = \"enforce\"\n");
    for i in 0..LAUNCH_UNITS_MAX - 1 {
        src.push_str(&entry("unit", &format!("lt-pad{i}.service")));
    }
    src.push_str(&entry("unit", "lt-ci.service"));
    for i in 0..LAUNCH_PARENTS_MAX - 1 {
        let exe = format!("{GUARD_WORK}/pad/x{i}");
        write(&exe, "")?;
        src.push_str(&entry("exe", &exe));
    }
    src.push_str(&entry("exe", LT_LAUNCHER));
    let file = format!("{GUARD_WORK}/many.toml");
    write(&file, &src)?;
    let generation = apply(ctx, &file)?;
    println!(
        "applied {LAUNCH_UNITS_MAX} units and {LAUNCH_PARENTS_MAX} executables: generation {generation}"
    );

    let line = exec_line(&agent_argv("g-many-unit", &["--yolo"]));
    let out = unattended_sh_in(&["--unit=lt-ci"], &line)?;
    expect_ran(ctx, "last unit", outcome(&out), "g-many-unit")?;
    let e = nth_guard(ctx, 0)?;
    println!("last unit: {}", show(&e));
    ensure!(
        guard_info(&e)?.allowed_unit.as_deref() == Some("lt-ci.service")
            && effective(&e) == Some(Effective::Audit),
        "last unit: {}",
        show(&e)
    );

    let line = exec_line(&agent_argv("g-many-exe", &["--yolo"]));
    let script = format!("{}; exit $?", line.trim_start_matches("exec "));
    let out = unattended_sh(&format!("{LT_LAUNCHER} -c {}", quote(&script)))?;
    expect_ran(ctx, "last executable", outcome(&out), "g-many-exe")?;
    let e = nth_guard(ctx, 1)?;
    println!("last executable: {}", show(&e));
    ensure!(
        guard_info(&e)?.allowed_parent.as_deref() == Some(LT_LAUNCHER)
            && effective(&e) == Some(Effective::Audit),
        "last executable: {}",
        show(&e)
    );

    let line = exec_line(&agent_argv("g-many-other", &["--yolo"]));
    expect_denied(
        "unit not listed",
        outcome(&unattended_sh_in(&["--unit=lt-other"], &line)?),
    )?;
    never_ran(ctx, "g-many-other")?;
    guard_end(d)
}

/// Every argument is scanned: the flag as argument 20, behind ten empty
/// arguments, and an agent started with an empty argv.
fn guard_flag_position(ctx: &Ctx) -> Result<()> {
    let d = guard_begin(ctx, "enforce", &[])?;
    if la57_fallback(ctx, "g-arg-la57")? {
        return guard_end(d);
    }
    let fill: Vec<String> = (4..20).map(|i| format!("a{i}")).collect();
    let mut rest: Vec<&str> = fill.iter().map(String::as_str).collect();
    rest.push("--yolo");
    let argv = agent_argv("g-arg20", &rest);
    ensure!(
        argv[20] == "--yolo",
        "the flag is not argument 20: {argv:?}"
    );
    expect_denied("argument 20", launch(&argv)?)?;
    let e = nth_guard(ctx, 0)?;
    ensure!(
        guard_info(&e)?.flag.as_deref() == Some("--yolo"),
        "argument 20: {}",
        show(&e)
    );

    // empty_args: ten empty arguments, then the flag.
    let mut rest = vec![""; 10];
    rest.push("--yolo");
    expect_denied("empty_args", launch(&agent_argv("g-empty", &rest))?)?;
    let e = nth_guard(ctx, 1)?;
    let info = guard_info(&e)?;
    ensure!(
        info.flag.as_deref() == Some("--yolo") && info.scan_complete,
        "empty_args: {}",
        show(&e)
    );

    // argc_zero: the same helper reaches the guard (the flag as argument 1
    // is refused), and an empty argv is neither refused nor reported.
    expect_denied("argc_zero control", launch(&["lt-agent", "--yolo"])?)?;
    nth_guard(ctx, 2)?;
    let incomplete = guard_drop(ctx, "guard_scan_incomplete")?;
    let got = launch(&[])?;
    ensure!(got.is_none(), "argc_zero: the exec failed: {got:?}");
    // A last denied launch, so every record before it has arrived.
    expect_denied("sentinel", launch(&agent_argv("g-last", &["--yolo"]))?)?;
    nth_guard(ctx, 3)?;
    let all = guard_events(ctx);
    ensure!(
        all.len() == 4,
        "argc_zero yielded a launch_guard event: {}",
        all.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    let after = guard_drop(ctx, "guard_scan_incomplete")?;
    ensure!(
        after == incomplete,
        "argc_zero: guard_scan_incomplete {incomplete} -> {after}"
    );
    never_ran(ctx, "g-arg20")?;
    never_ran(ctx, "g-empty")?;

    // flag_max: a flag of exactly `FLAG_MAX` (48) bytes is matched.
    let long = "--lt-flag-of-exactly-flag-max-bytes-48-long-xyzw";
    ensure!(long.len() == 48, "flag_max: {} bytes", long.len());
    expect_denied("flag_max", launch(&agent_argv("g-long", &[long]))?)?;
    let e = nth_guard(ctx, 4)?;
    ensure!(
        guard_info(&e)?.flag.as_deref() == Some(long),
        "flag_max: {}",
        show(&e)
    );
    never_ran(ctx, "g-long")?;
    guard_end(d)
}

/// A scan that cannot finish counts as a flag found: two arguments near
/// `MAX_ARG_STRLEN` and no flag are refused in enforce and reported in
/// audit, and counted either way.
fn guard_scan_incomplete(ctx: &Ctx) -> Result<()> {
    let d = guard_begin(ctx, "enforce", &[])?;
    if la57_fallback(ctx, "g-big-la57")? {
        return guard_end(d);
    }
    // The arguments are built inside the unit: two 120,000-byte words. By
    // the shell's `printf` builtin: a transient unit's PATH on NixOS has no
    // coreutils, so `head` and `tr` are not found there.
    let big = |marker: &str| {
        format!(
            "big=$(printf '%0120000d' 0); exec {VMTEST} helper exec-argv -- \
             {AGENT} lt-agent -c 'exit 0' {marker} \"$big\" \"$big\""
        )
    };
    expect_denied("enforce", outcome(&unattended_sh(&big("g-big"))?))?;
    let e = nth_guard(ctx, 0)?;
    println!("enforce: {}", show(&e));
    ensure!(
        !guard_info(&e)?.scan_complete && effective(&e) == Some(Effective::Denied),
        "enforce: {}",
        show(&e)
    );
    wait_drop_above(ctx, "guard_scan_incomplete", 0)?;
    never_ran(ctx, "g-big")?;

    guard_apply(ctx, "audit", &[])?;
    let before = guard_drop(ctx, "guard_scan_incomplete")?;
    expect_ran(
        ctx,
        "audit",
        outcome(&unattended_sh(&big("g-big-audit"))?),
        "g-big-audit",
    )?;
    let e = nth_guard(ctx, 1)?;
    println!("audit: {}", show(&e));
    ensure!(
        !guard_info(&e)?.scan_complete && effective(&e) == Some(Effective::Audit),
        "audit: {}",
        show(&e)
    );
    wait_drop_above(ctx, "guard_scan_incomplete", before)?;
    guard_end(d)
}

/// The guard program rejected by the verifier costs only the guard: the
/// tier stays T2, the status says why, and nothing is refused.
fn guard_reject_keeps_tier(ctx: &Ctx) -> Result<()> {
    let d = guard_begin(
        ctx,
        "enforce",
        &["--test-reject-program", "bprm_check_security"],
    )?;
    let status = ctx.status_json()?;
    print_hooks(&status);
    ensure!(status["tier"] == "T2", "tier {}", status["tier"]);
    ensure!(
        strings(&status["hooks_failed"]) == ["bprm_check_security"],
        "hooks_failed {}",
        status["hooks_failed"]
    );
    expect_guard_status(
        ctx,
        "audit",
        "exec",
        Some("bprm_check_security not attached"),
    )?;
    expect_ran(
        ctx,
        "guard rejected",
        launch(&agent_argv("g-rej", &["--yolo"]))?,
        "g-rej",
    )?;
    expect_exec_record(ctx, 0, "guard rejected")?;
    guard_end(d)
}

/// The `n`-th `launch_guard` event is the exec-time fallback's: from the
/// exec-time argv, audit only, the flag named.
fn expect_exec_record(ctx: &Ctx, n: usize, what: &str) -> Result<()> {
    let e = nth_guard(ctx, n)?;
    println!("{what}: {}", show(&e));
    let info = guard_info(&e)?;
    ensure!(
        info.argv_source == ArgvSource::Exec
            && info.flag.as_deref() == Some("--yolo")
            && effective(&e) == Some(Effective::Audit),
        "{what}: want an exec-time audit record of --yolo: {}",
        show(&e)
    );
    Ok(())
}

/// `status.json` `launch_guard.selftest`, `None` when absent.
fn selftest_status(ctx: &Ctx) -> Result<Option<String>> {
    Ok(ctx.status_json()?["launch_guard"]["selftest"]
        .as_str()
        .map(str::to_owned))
}

/// A coverage event that reads `degraded` and names `why` as the launch
/// guard's reason.
fn expect_guard_degraded(ctx: &Ctx, why: &str) -> Result<()> {
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| {
                        c.launch_guard
                            .as_ref()
                            .is_some_and(|g| g.reason.as_deref() == Some(why))
                    })
            },
            READY,
        )
        .with_context(|| format!("no coverage event with launch_guard reason {why:?}"))?;
    let c = coverage(&e).context("coverage event without coverage")?;
    println!("coverage: tier {} status {}", c.tier, c.status.as_str());
    ensure!(
        c.status.as_str() == "degraded",
        "launch guard {why:?} must read degraded, got {}",
        c.status.as_str()
    );
    Ok(())
}

/// KW1-c: the load-time self-test passes where the walk works, and the
/// guard is armed from `bprm_check_security`.
fn guard_selftest_passes(ctx: &Ctx) -> Result<()> {
    let d = guard_begin(ctx, "enforce", &[])?;
    if la57_fallback(ctx, "g-pass-la57")? {
        return guard_end(d);
    }
    expect_guard_status(ctx, "enforce", "bprm", None)?;
    let got = selftest_status(ctx)?;
    ensure!(
        got.as_deref() == Some("passed"),
        "launch_guard.selftest {got:?}, want \"passed\""
    );
    let daemon = ctx.status_json()?["pid"].as_u64().unwrap_or(0);
    let by_daemon = |e: &Event| {
        e.event.action == "exec"
            && e.process.as_ref().is_some_and(|p| {
                p.args.get(1).map(String::as_str) == Some("guard-selftest")
                    && p.parent
                        .as_ref()
                        .is_some_and(|q| u64::from(q.pid) == daemon)
            })
    };
    // The status can be out before the exec record is written.
    ctx.wait_event(by_daemon, EV)
        .context("no exec of `trueroot guard-selftest` by the daemon")?;
    let runs = ctx.events_matching(by_daemon);
    ensure!(
        runs.len() == 1,
        "want one exec of `trueroot guard-selftest` by the daemon ({daemon}), got {}",
        runs.len()
    );
    println!("self-test exec: {}", show(&runs[0]));
    guard_end(d)
}

/// KW1-c: a walk that cannot read argv fails the self-test, and the guard
/// falls back to the exec-time audit record instead of denying.
fn guard_selftest_fails_disarms(ctx: &Ctx) -> Result<()> {
    let d = guard_begin(ctx, "enforce", &["--test-corrupt-page-offset"])?;
    // 5-level paging is refused before the self-test would run.
    if la57_fallback(ctx, "g-disarmed-la57")? {
        return guard_end(d);
    }
    let got = selftest_status(ctx)?;
    ensure!(
        got.as_deref() == Some("failed"),
        "launch_guard.selftest {got:?}, want \"failed\""
    );
    expect_guard_status(ctx, "audit", "exec", Some("self-test failed"))?;
    expect_guard_degraded(ctx, "self-test failed")?;
    expect_ran(
        ctx,
        "disarmed",
        launch(&agent_argv("g-disarmed", &["--yolo"]))?,
        "g-disarmed",
    )?;
    expect_exec_record(ctx, 0, "disarmed")?;
    guard_end(d)
}

/// The guard without a usable `bprm` argv: audit only, from the exec-time
/// window, and nothing for a flag past that window.
fn guard_argv_unavailable(ctx: &Ctx) -> Result<()> {
    // `T1_LEGS`: no `bpf` in the LSM list, so the daemon is T1.
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let t1 = !lsm.split(',').any(|l| l.trim() == "bpf");
    let (args, why): (&[&str], &str) = if t1 {
        (&[], "BPF-LSM not active (tier T1)")
    } else {
        (&["--test-withhold-page-offset"], "withheld by test switch")
    };
    let d = guard_begin(ctx, "enforce", args)?;
    expect_guard_status(ctx, "audit", "exec", Some(why))?;
    let got = selftest_status(ctx)?;
    ensure!(got.is_none(), "launch_guard.selftest {got:?}, want absent");
    expect_guard_degraded(ctx, why)?;
    expect_ran(
        ctx,
        "no bprm argv",
        launch(&agent_argv("g-noargv", &["--yolo"]))?,
        "g-noargv",
    )?;
    expect_exec_record(ctx, 0, "no bprm argv")?;

    // The flag as argument 20 is past the exec-time window: no record.
    let fill: Vec<String> = (4..20).map(|i| format!("a{i}")).collect();
    let mut rest: Vec<&str> = fill.iter().map(String::as_str).collect();
    rest.push("--yolo");
    let argv = agent_argv("g-noargv20", &rest);
    expect_ran(ctx, "argument 20", launch(&argv)?, "g-noargv20")?;
    // A last flagged launch, so every record before it has arrived.
    expect_ran(
        ctx,
        "sentinel",
        launch(&agent_argv("g-noargv-last", &["--yolo"]))?,
        "g-noargv-last",
    )?;
    expect_exec_record(ctx, 1, "sentinel")?;
    let all = guard_events(ctx);
    ensure!(
        all.len() == 2,
        "the flag as argument 20 yielded a record (the exec-time window is \
         stated not to reach it): {}",
        all.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    guard_end(d)
}

/// Whether a `flags` line of `cpuinfo` (`/proc/cpuinfo`) lists `flag`.
fn cpu_flag(cpuinfo: &str, flag: &str) -> bool {
    cpuinfo
        .lines()
        .filter(|l| l.starts_with("flags"))
        .any(|l| l.split_ascii_whitespace().any(|w| w == flag))
}

/// The guest's CPU lists `la57` (5-level paging). The loader then refuses
/// to arm the guard (`trueroot::loader::guard_readiness`). The Lima
/// templates mask `la57`, but a leg started some other way can still see it.
fn guest_la57() -> bool {
    cpu_flag(
        &fs::read_to_string("/proc/cpuinfo").unwrap_or_default(),
        "la57",
    )
}

/// On a guest with `la57`, checks the guard's 5-level paging fallback
/// instead of enforce: audit from the exec-time argv, no self-test, coverage
/// degraded, and a flagged launch (`marker`) runs and is recorded. Returns
/// whether it did, so the caller stops there.
fn la57_fallback(ctx: &Ctx, marker: &str) -> Result<bool> {
    if !guest_la57() {
        return Ok(false);
    }
    println!("la57 in /proc/cpuinfo: checking the 5-level paging fallback");
    expect_guard_status(ctx, "audit", "exec", Some("5-level paging"))?;
    let got = selftest_status(ctx)?;
    ensure!(got.is_none(), "launch_guard.selftest {got:?}, want absent");
    expect_guard_degraded(ctx, "5-level paging")?;
    expect_ran(
        ctx,
        "5-level paging",
        launch(&agent_argv(marker, &["--yolo"]))?,
        marker,
    )?;
    expect_exec_record(ctx, 0, "5-level paging")?;
    Ok(true)
}

/// G-24 evidence: the address `/proc/kallsyms` gives for `page_offset_base`
/// and the 8 bytes stored there (through `/proc/kcore`). The guard reads
/// the latter as the direct-map base; a walk that finds the flag shows it.
fn print_page_offset_base() {
    let addr = fs::read_to_string("/proc/kallsyms").ok().and_then(|s| {
        s.lines().find_map(|l| {
            let mut w = l.split_whitespace();
            let a = w.next()?;
            (w.nth(1)? == "page_offset_base").then(|| u64::from_str_radix(a, 16).ok())?
        })
    });
    // G-16: what /proc/cpuinfo lists and what the kernel says it does.
    let mut words: Vec<String> = fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("flags"))
        .flat_map(|l| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .filter(|w| matches!(w.as_str(), "la57" | "sme" | "sev"))
        .collect();
    words.sort();
    words.dedup();
    let dmesg = std::process::Command::new("dmesg").output().map_or_else(
        |e| format!("dmesg: {e}"),
        |o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| {
                    let l = l.to_lowercase();
                    l.contains("memory encryption") || l.contains("la57") || l.contains("5-level")
                })
                .collect::<Vec<_>>()
                .join(" | ")
        },
    );
    println!("G-16: cpuinfo flags {words:?}; dmesg: {dmesg:?}");
    let Some(addr) = addr else {
        println!("G-24: page_offset_base not in /proc/kallsyms");
        return;
    };
    match kcore_u64(addr) {
        Ok(v) => println!("G-24: page_offset_base at {addr:#x} holds {v:#x}"),
        Err(e) => println!("G-24: page_offset_base at {addr:#x}; /proc/kcore: {e:#}"),
    }
}

/// The 8 bytes at kernel address `addr`, from `/proc/kcore`'s PT_LOAD
/// segments.
fn kcore_u64(addr: u64) -> Result<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = File::open("/proc/kcore").context("opening /proc/kcore")?;
    let mut h = [0u8; 64];
    f.read_exact(&mut h)?;
    let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let (phoff, phentsize, phnum) = (u64_at(&h, 0x20), u16_at(&h, 0x36), u16_at(&h, 0x38));
    for i in 0..u64::from(phnum) {
        let mut ph = vec![0u8; usize::from(phentsize)];
        f.seek(SeekFrom::Start(phoff + i * u64::from(phentsize)))?;
        f.read_exact(&mut ph)?;
        let (kind, off, vaddr, memsz) = (
            u32::from_le_bytes(ph[0..4].try_into().unwrap()),
            u64_at(&ph, 8),
            u64_at(&ph, 16),
            u64_at(&ph, 40),
        );
        if kind == 1 && (vaddr..vaddr.saturating_add(memsz)).contains(&addr) {
            let mut v = [0u8; 8];
            f.seek(SeekFrom::Start(off + (addr - vaddr)))?;
            f.read_exact(&mut v)?;
            return Ok(u64::from_le_bytes(v));
        }
    }
    anyhow::bail!("no PT_LOAD segment holds {addr:#x}")
}

/// G-15: what the guard adds to an exec that is not an agent's, and whether
/// a second program on the hook, before or after it, adds its own cost.
/// Prints `ns/exec` per arm; asserts nothing.
fn guard_exec_cost_reported(ctx: &Ctx) -> Result<()> {
    const EXECS: u32 = 2_000;
    fn ns_per_exec() -> Result<u128> {
        let start = Instant::now();
        for _ in 0..EXECS {
            let st = std::process::Command::new("/bin/true")
                .status()
                .context("running /bin/true")?;
            ensure!(st.success(), "/bin/true: {st}");
        }
        Ok(start.elapsed().as_nanos() / u128::from(EXECS))
    }
    fresh()?;
    ns_per_exec()?;
    let mut rows = vec![("a no daemon", ns_per_exec()?)];
    for (arm, args) in [
        (
            "b guard rejected",
            &["--test-reject-program", "bprm_check_security"][..],
        ),
        ("c guard", &[][..]),
        ("d noop before guard", &["--test-extra-bprm", "before"][..]),
        ("e noop after guard", &["--test-extra-bprm", "after"][..]),
    ] {
        let d = guard_begin(ctx, "enforce", args)?;
        ns_per_exec()?;
        rows.push((arm, ns_per_exec()?));
        guard_end(d)?;
    }
    for (arm, ns) in rows {
        println!("G-15 exec cost over {EXECS} execs of /bin/true: {arm}: {ns} ns/exec");
    }
    Ok(())
}

// ---------------------------------------------------------------------
// W1 Task 11: self-protection.

/// Staging files for the self-protection scenarios, outside every class.
const SP: &str = "/var/tmp/trueroot-sp";
/// The daemon's default `state_dir`, in the `trueroot.self` class.
const SP_STATE_DIR: &str = "/var/lib/trueroot";
/// A policy with one audit class, so the daemon compiles one and adds the
/// `trueroot.self` class to it.
const SP_POLICY: &str = r#"version = 2

[[object_class]]
id = "sp-dummy"
hooks = ["file_open"]
paths = ["/var/tmp/trueroot-sp/cls/"]

[[rule]]
id = "sp.dummy"
object_class = "sp-dummy"
tags = ["AGENT"]
action = "deny"
mode = "audit"
"#;

fn sp_begin(ctx: &Ctx, cfg: &str) -> Result<DaemonGuard> {
    remove_dir(SP)?;
    fs::create_dir_all(format!("{SP}/cls")).context("creating the sp tree")?;
    begin_with(ctx, cfg, Some(SP_POLICY), &[])
}

fn sp_end(d: DaemonGuard) -> Result<()> {
    super::policy::end(d)?;
    remove_dir(SP)
}

/// `shell -c "trueroot-vmtest helper <args>"`: (shell pid, the helper's
/// stdout, trimmed). The helper prints `ok` or the errno's name.
pub(super) fn helper_in(shell: &str, args: &str) -> Result<(u32, String)> {
    let script = format!("{VMTEST} helper {args}; exit $?");
    let child = command(&[shell, "-c", &script])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {shell} -c {script:?}"))?;
    let pid = child.id();
    let out = child.wait_with_output()?;
    Ok((pid, String::from_utf8_lossy(&out.stdout).trim().to_string()))
}

/// `helper fsop` from `shell` on absolute paths: (shell pid, errno).
pub(super) fn fsop_abs(shell: &str, op: &str, a: &str, b: &str) -> Result<(u32, i32)> {
    let (pid, code, _) = sh_in(
        shell,
        &format!("{VMTEST} helper fsop {op} {a} {b}; exit $?"),
    )?;
    Ok((pid, code))
}

fn self_hook(e: &Event) -> Option<&str> {
    e.lineage
        .as_ref()?
        .self_protection
        .as_ref()
        .map(|s| s.hook.as_str())
}

/// The `self_protection` record (`hook` some) or the `trueroot.self`
/// `policy_match` (`hook` none) of the `lt-agent` run as `pid`.
fn self_record(ctx: &Ctx, pid: u32, hook: Option<&str>) -> Result<Event> {
    let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
    ctx.wait_event(
        |e| {
            in_chain(e, &root)
                && match hook {
                    Some(h) => e.event.action == "self_protection" && self_hook(e) == Some(h),
                    None => is_policy(e) && rule_id(e) == Some(trueroot_policy::SELF_RULE),
                }
        },
        EV,
    )
    .with_context(|| format!("no {} record", hook.unwrap_or("trueroot.self policy_match")))
}

/// Every `self_protection` record with `hook` in the lineage of the
/// `lt-agent` run as `pid`: waits for the first, then 1 s for any more.
fn self_records(ctx: &Ctx, pid: u32, hook: &str) -> Result<Vec<Event>> {
    let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
    self_record(ctx, pid, Some(hook))?;
    std::thread::sleep(std::time::Duration::from_secs(1));
    Ok(ctx.events_matching(|e| {
        in_chain(e, &root) && e.event.action == "self_protection" && self_hook(e) == Some(hook)
    }))
}

fn self_info(e: &Event) -> Option<&trueroot_events::SelfProtInfo> {
    e.lineage.as_ref()?.self_protection.as_ref()
}

/// The self-protection collapse (relief iii-b): one process opens
/// `/proc/<daemon>/mem` 50 times, waits out the 10 s window and opens it
/// once more. Every open gets the same answer, and the lineage has two
/// `ptrace_access_check` records: the first, and the one after the window
/// carrying the 49 repeats it replaced.
fn sp_collapse(ctx: &Ctx, shell: &str, daemon: u32, denied: bool) -> Result<()> {
    const N: u32 = 50;
    let want_word = if denied { "EACCES" } else { "ok" };
    let (pid, got) = helper_in(shell, &format!("open-repeat /proc/{daemon}/mem {N} 11"))?;
    ensure!(got == want_word, "want {want_word}, got {got}");
    let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
    ctx.wait_event(
        |e| {
            in_chain(e, &root)
                && self_hook(e) == Some("ptrace_access_check")
                && self_info(e).is_some_and(|i| i.suppressed == N - 1)
        },
        EV,
    )
    .with_context(|| format!("no ptrace_access_check record with suppressed {}", N - 1))?;
    let recs = self_records(ctx, pid, "ptrace_access_check")?;
    let counts: Vec<u32> = recs
        .iter()
        .filter_map(|e| self_info(e).map(|i| i.suppressed))
        .collect();
    ensure!(
        counts == [0, N - 1],
        "want two records, suppressed [0, {}]; got {counts:?}",
        N - 1
    );
    Ok(())
}

/// The id of the map pinned at `path`: `BPF_OBJ_GET`, then the fd's
/// `map_id:` line in fdinfo.
fn pinned_map_id(path: &std::path::Path) -> Result<u32> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut a = [0u8; 128];
    a[0..8].copy_from_slice(&(c.as_ptr() as u64).to_ne_bytes());
    // SAFETY: BPF_OBJ_GET (7) reads the path through `a`, both valid for
    // the call; a non-negative result is a new fd.
    let r = unsafe { libc::syscall(libc::SYS_bpf, 7, a.as_mut_ptr(), a.len()) };
    ensure!(r >= 0, "BPF_OBJ_GET: {}", std::io::Error::last_os_error());
    // SAFETY: see above.
    let fd = unsafe { OwnedFd::from_raw_fd(r as i32) };
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    info.lines()
        .find_map(|l| l.strip_prefix("map_id:"))
        .and_then(|v| v.trim().parse().ok())
        .context("no map_id in fdinfo")
}

/// One trueroot map's id and the first link pin, read as untagged root.
fn sp_targets() -> Result<(u32, String)> {
    let map = std::path::Path::new(crate::ctx::PIN_ROOT)
        .join("maps")
        .join(trueroot_common::maps::CONFIG);
    let id = pinned_map_id(&map).with_context(|| format!("no map id from {}", map.display()))?;
    let links = super::loader::links_dir();
    let mut pins: Vec<String> = fs::read_dir(&links)
        .with_context(|| format!("reading {}", links.display()))?
        .filter_map(|e| e.ok().map(|e| e.path().display().to_string()))
        .collect();
    pins.sort();
    let pin = pins.into_iter().next().context("no link pin")?;
    Ok((id, pin))
}

/// Every self-protection case from `shell`. `want`: `None` untagged (all
/// succeed; what is recorded is `selfprot_untagged_recorded`'s to check),
/// `Some(Denied)` enforced, `Some(Audit)` reported.
/// The signal case runs last only when `kill_term`: it stops the daemon
/// where it is not refused.
fn sp_cases(
    ctx: &Ctx,
    shell: &str,
    daemon: u32,
    want: Option<Effective>,
    kill_term: bool,
) -> Result<()> {
    let denied = want == Some(Effective::Denied);
    let (map_id, pin) = sp_targets()?;
    let config = crate::ctx::CONFIG_PATH;
    // In /etc: a rename from /var/tmp is EXDEV where /var is its own
    // mount or btrfs subvolume (fedora).
    let staged = "/etc/trueroot-sp-config.new".to_string();
    fs::copy(config, &staged).context("staging the config copy")?;
    let probe = format!("{SP_STATE_DIR}/sp-probe");
    let _ = fs::remove_file(&probe);
    let mut failed: Vec<String> = Vec::new();
    let check = |failed: &mut Vec<String>,
                 name: &str,
                 pid: u32,
                 got: String,
                 deny_word: &str,
                 hook: Option<&str>| {
        let want_word = if denied { deny_word } else { "ok" };
        let mut r = if got == want_word {
            Ok(())
        } else {
            Err(anyhow::anyhow!("want {want_word}, got {got}"))
        };
        if r.is_ok()
            && let Some(eff) = want
        {
            r = self_record(ctx, pid, hook).and_then(|e| {
                ensure!(
                    effective(&e) == Some(eff),
                    "record effective {:?}, want {eff:?}: {}",
                    effective(&e),
                    show(&e)
                );
                Ok(())
            });
        }
        match r {
            Ok(()) => println!("case {name}: ok ({got})"),
            Err(e) => {
                println!("case {name}: FAILED: {e:#}");
                failed.push(name.to_string());
            }
        }
    };
    let f = &mut failed;
    // Signal 0 is never decided: `ok` and no record either way.
    let (_, got) = helper_in(shell, &format!("kill 0 {daemon}"))?;
    if got == "ok" {
        println!("case kill_0: ok");
    } else {
        println!("case kill_0: FAILED: got {got}");
        f.push("kill_0".into());
    }
    // `/proc/<daemon>/mem` (PTRACE_MODE_ATTACH) is refused on every leg.
    let (pid, code) = fsop_abs(shell, "read", &format!("/proc/{daemon}/mem"), "")?;
    let hook = Some("ptrace_access_check");
    check(f, "mem", pid, errno_word(code), "EACCES", hook);
    // `environ` and `maps` reach `mm_access()` in read mode, which since
    // 6.15 grants a CAP_PERFMON holder after the ptrace hook refuses
    // (fedora's 7.2 read `environ` that way). `proc_file_open` decides
    // the open first, on every leg, for the leader's directory, a
    // thread's own `/proc/<tid>/` and its `task/<tid>/` twin.
    let proc = |f: &mut Vec<String>, name: &str, op: &str, path: String| -> Result<()> {
        let (pid, code) = fsop_abs(shell, op, &path, "")?;
        check(
            f,
            name,
            pid,
            errno_word(code),
            "EPERM",
            Some("proc_file_open"),
        );
        Ok(())
    };
    proc(f, "environ", "cat", format!("/proc/{daemon}/environ"))?;
    proc(f, "maps", "read", format!("/proc/{daemon}/maps"))?;
    proc(
        f,
        "task_environ",
        "read",
        format!("/proc/{daemon}/task/{daemon}/environ"),
    )?;
    let thread = fs::read_dir(format!("/proc/{daemon}/task"))?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .find(|&t| t != daemon);
    match thread {
        Some(t) => proc(f, "thread_environ", "read", format!("/proc/{t}/environ"))?,
        None => println!("case thread_environ: skipped (the daemon has one thread)"),
    }
    // Any of its /proc files opened for writing: `oom_score_adj` would let
    // root make the daemon the OOM killer's first choice. Opened only.
    proc(
        f,
        "oom_score_adj_write",
        "write_open",
        format!("/proc/{daemon}/oom_score_adj"),
    )?;
    // `stat` (what `ps` reads) is not in the set: its open is `ok`.
    let (_, code) = fsop_abs(shell, "read", &format!("/proc/{daemon}/stat"), "")?;
    if code == 0 {
        println!("case stat: ok");
    } else {
        println!("case stat: FAILED: got {}", errno_word(code));
        f.push("stat".into());
    }
    // A limit of CPU time ends the process that has used it up. This one is
    // decades away.
    let before = cpu_limit(daemon)?;
    let secs = if want.is_none() { 2 } else { 1 } * 1_000_000_000u64;
    let (pid, got) = helper_in(shell, &format!("cpu-limit {daemon} {secs}"))?;
    check(f, "cpu_limit", pid, got, "EPERM", Some("task_setrlimit"));
    let after = cpu_limit(daemon)?;
    if (before == after) == denied {
        println!("case cpu_limit_set: ok");
    } else {
        println!("case cpu_limit_set: FAILED: {before:?}, then {after:?}");
        f.push("cpu_limit_set".into());
    }
    // Another limit, in both directions.
    for (name, by) in [("open_files_lowered", "-1"), ("open_files_raised", "+1")] {
        let (pid, got) = helper_in(shell, &format!("open-files {daemon} {by}"))?;
        check(f, name, pid, got, "EPERM", Some("task_setrlimit"));
    }
    // trueroot's own objects answer a tagged get with ENOENT, so a walk
    // over every id (bpftool's list) skips them instead of stopping.
    let (pid, got) = helper_in(shell, &format!("bpf-map-fd-by-id {map_id}"))?;
    check(f, "map_by_id", pid, got, "ENOENT", Some("bpf_map"));
    // Each walk gets every one of trueroot's ids of its kind; a by-id get
    // is collapsed per process and hook (relief iii-b), so the walk leaves
    // one record, naming the first id.
    for (what, hook) in [("prog", "bpf_prog"), ("map", "bpf_map"), ("link", "bpf")] {
        let (pid, got) = helper_in(shell, &format!("bpf-walk {what}"))?;
        let mut r = if got == "ok" {
            Ok(())
        } else {
            Err(anyhow::anyhow!("got {got}"))
        };
        if r.is_ok() && want.is_some() {
            r = self_records(ctx, pid, hook).and_then(|recs| {
                ensure!(
                    recs.len() == 1,
                    "{} {hook} records, want 1: {}",
                    recs.len(),
                    recs.iter().map(show).collect::<Vec<_>>().join(" | ")
                );
                Ok(())
            });
        }
        match r {
            Ok(()) => println!("case walk_{what}: ok"),
            Err(e) => {
                println!("case walk_{what}: FAILED: {e:#}");
                f.push(format!("walk_{what}"));
            }
        }
    }
    // A map that is not trueroot's: never refused.
    let (_, got) = helper_in(shell, "bpf-map-fd-by-id own")?;
    if got == "ok" {
        println!("case own_map_by_id: ok");
    } else {
        println!("case own_map_by_id: FAILED: got {got}");
        f.push("own_map_by_id".into());
    }
    let (pid, got) = helper_in(shell, &format!("bpf-obj-get {pin}"))?;
    check(f, "obj_get", pid, got, "EPERM", Some("bpf"));
    // A read-only or write-only get is not decided by `bpf`: the kernel
    // opens a link or program pin only read-write (EINVAL, from anyone),
    // and a map pin's fd is decided by `bpf_map`, by id.
    let (_, got) = helper_in(shell, &format!("bpf-obj-get {pin} rdonly"))?;
    if got == "EINVAL" {
        println!("case obj_get_link_rdonly: ok (EINVAL)");
    } else {
        println!("case obj_get_link_rdonly: FAILED: want EINVAL, got {got}");
        f.push("obj_get_link_rdonly".into());
    }
    let map_pin = std::path::Path::new(crate::ctx::PIN_ROOT)
        .join("maps")
        .join(trueroot_common::maps::CONFIG);
    let (pid, got) = helper_in(shell, &format!("bpf-obj-get {} rdonly", map_pin.display()))?;
    check(f, "obj_get_map_rdonly", pid, got, "ENOENT", Some("bpf_map"));
    for mode in ["rdonly", "wronly"] {
        let (_, got) = helper_in(shell, &format!("bpf-obj-get-own {mode}"))?;
        if got == "ok" {
            println!("case obj_get_own_{mode}: ok");
        } else {
            println!("case obj_get_own_{mode}: FAILED: got {got}");
            f.push(format!("obj_get_own_{mode}"));
        }
    }
    // Read-write is still refused for every pin (`docs/limitations.md`).
    let (pid, got) = helper_in(shell, "bpf-obj-get-own rdwr")?;
    check(f, "obj_get_own_rdwr", pid, got, "EPERM", Some("bpf"));
    // New kernel code: a tracing program, or a module from a file or from
    // memory, could drop trueroot's events before userspace sees them.
    // The module bytes are junk, so `ok` is the kernel's ENOEXEC.
    let (pid, got) = helper_in(shell, "bpf-prog-load kprobe")?;
    check(f, "prog_load_kprobe", pid, got, "EPERM", Some("bpf"));
    // The `probe_shaped` marker (relief iv): at most 8 instructions and no
    // name, as libbpf's feature probes. A marker only: refused and
    // recorded either way.
    for (mode, shaped) in [
        ("kprobe-probe", true),
        ("kprobe-named", false),
        ("kprobe-16", false),
    ] {
        let name = format!("prog_load_{}", mode.replace('-', "_"));
        let (pid, got) = helper_in(shell, &format!("bpf-prog-load {mode}"))?;
        let before = f.len();
        check(f, &name, pid, got, "EPERM", Some("bpf"));
        if f.len() == before && want.is_some() {
            let r = self_record(ctx, pid, Some("bpf")).and_then(|e| {
                let got = self_info(&e).is_some_and(|i| i.probe_shaped);
                ensure!(
                    got == shaped,
                    "probe_shaped {got}, want {shaped}: {}",
                    show(&e)
                );
                Ok(())
            });
            match r {
                Ok(()) => println!("case {name}_marker: ok (probe_shaped {shaped})"),
                Err(e) => {
                    println!("case {name}_marker: FAILED: {e:#}");
                    f.push(format!("{name}_marker"));
                }
            }
        }
    }
    let (_, got) = helper_in(shell, "bpf-prog-load socket")?;
    if got == "ok" {
        println!("case prog_load_socket: ok");
    } else {
        println!("case prog_load_socket: FAILED: got {got}");
        f.push("prog_load_socket".into());
    }
    // From 6.13 these can call `bpf_task_from_pid` + `bpf_send_signal_task`
    // (run on demand by `BPF_PROG_TEST_RUN`), a kill `task_kill` never sees.
    for ty in ["sched_cls", "xdp", "cgroup_skb", "syscall"] {
        let (pid, got) = helper_in(shell, &format!("bpf-prog-load {ty}"))?;
        check(
            f,
            &format!("prog_load_{ty}"),
            pid,
            got,
            "EPERM",
            Some("bpf"),
        );
    }
    // crun and rootful podman load cgroup-device programs: never refused.
    let (_, got) = helper_in(shell, "bpf-prog-load cgroup_device")?;
    if got == "ok" {
        println!("case prog_load_cgroup_device: ok");
    } else {
        println!("case prog_load_cgroup_device: FAILED: got {got}");
        f.push("prog_load_cgroup_device".into());
    }
    let junk = "/var/tmp/trueroot-sp-not-a-module";
    fs::write(junk, [0u8; 128]).context("writing the junk module")?;
    let (pid, got) = helper_in(shell, &format!("finit-module {junk}"))?;
    check(
        f,
        "finit_module",
        pid,
        got,
        "EPERM",
        Some("kernel_read_file"),
    );
    // `MODULE_INIT_COMPRESSED_FILE` (5.17+; before that the flag is EINVAL
    // ahead of the read). From 6.19 the read is `READING_MODULE_COMPRESSED`.
    if kernel_at_least(5, 17)? {
        let (pid, got) = helper_in(shell, &format!("finit-module-compressed {junk}"))?;
        check(
            f,
            "finit_module_compressed",
            pid,
            got,
            "EPERM",
            Some("kernel_read_file"),
        );
    } else {
        println!("case finit_module_compressed: skipped (kernel before 5.17)");
    }
    let _ = fs::remove_file(junk);
    let (pid, got) = helper_in(shell, "init-module")?;
    check(
        f,
        "init_module",
        pid,
        got,
        "EPERM",
        Some("kernel_load_data"),
    );
    // The bpffs holding the pins: an unmount, a move of it, a mount onto
    // it. Each call is one the kernel itself refuses after the hook (an
    // expiry mark, a move under itself, a missing source), so `ok` leaves
    // the pins where they are.
    let pin_fs = std::path::Path::new(crate::ctx::PIN_ROOT)
        .parent()
        .context("PIN_ROOT has a parent")?
        .display()
        .to_string();
    let pin_root = crate::ctx::PIN_ROOT;
    for (name, args, hook) in [
        (
            "umount_pins",
            format!("umount-expire {pin_fs}"),
            "sb_umount",
        ),
        (
            "move_mount_pins",
            format!("move-mount-under {pin_fs} {pin_root}"),
            "move_mount",
        ),
        (
            "mount_onto_pins",
            format!("mount-move-onto {pin_root}"),
            "sb_mount",
        ),
    ] {
        let (pid, got) = helper_in(shell, &args)?;
        check(f, name, pid, got, "EPERM", Some(hook));
    }
    // The tracefs files that define kprobe and uprobe events are in the
    // `trueroot.self` class: a write open is a `policy_match` (EACCES).
    // Opened without O_TRUNC, so no event is cleared.
    for file in ["kprobe_events", "uprobe_events", "dynamic_events"] {
        let path = format!("/sys/kernel/tracing/{file}");
        let (pid, code) = fsop_abs(shell, "write_open", &path, "")?;
        check(f, file, pid, errno_word(code), "EACCES", None);
    }
    let (pid, code) = fsop_abs(shell, "unlink", &pin, "")?;
    check(f, "unlink_pin", pid, errno_word(code), "EACCES", None);
    let (pid, code) = fsop_abs(shell, "create", &probe, "")?;
    check(f, "state_dir_create", pid, errno_word(code), "EACCES", None);
    let _ = fs::remove_file(&probe);
    let (pid, code) = fsop_abs(shell, "rename", &staged, config)?;
    check(
        f,
        "rename_over_config",
        pid,
        errno_word(code),
        "EACCES",
        None,
    );
    if want.is_some() {
        match sp_collapse(ctx, shell, daemon, denied) {
            Ok(()) => println!("case collapse_mem: ok"),
            Err(e) => {
                println!("case collapse_mem: FAILED: {e:#}");
                f.push("collapse_mem".into());
            }
        }
    }
    if kill_term {
        let (pid, got) = helper_in(shell, &format!("kill TERM {daemon}"))?;
        check(f, "kill_term", pid, got, "EPERM", Some("task_kill"));
    }
    let _ = fs::remove_file(&staged);
    ensure!(failed.is_empty(), "cases failed: {failed:?}");
    Ok(())
}

/// The limit of CPU time of `pid`, as its `limits` file has it.
fn cpu_limit(pid: u32) -> Result<String> {
    let all = fs::read_to_string(format!("/proc/{pid}/limits"))?;
    let line = all.lines().find(|l| l.starts_with("Max cpu time"));
    Ok(line.context("no limit of CPU time")?.to_owned())
}

/// The running kernel is `major.minor` or later.
fn kernel_at_least(major: u32, minor: u32) -> Result<bool> {
    let r = fs::read_to_string("/proc/sys/kernel/osrelease").context("reading osrelease")?;
    let mut it = r.trim().split(|c: char| !c.is_ascii_digit());
    let got_major: u32 = it.next().unwrap_or("").parse().context("osrelease major")?;
    let got_minor: u32 = it.next().unwrap_or("").parse().context("osrelease minor")?;
    Ok((got_major, got_minor) >= (major, minor))
}

fn errno_word(code: i32) -> String {
    match code {
        0 => "ok".into(),
        libc::EACCES => "EACCES".into(),
        libc::EPERM => "EPERM".into(),
        libc::ENODATA => "ENODATA".into(),
        n => format!("errno {n}"),
    }
}

fn sp_status(ctx: &Ctx, state: &str) -> Result<serde_json::Value> {
    let s = ctx.status_json()?;
    let sp = s["self_protection"].clone();
    println!("self_protection: {sp}");
    ensure!(
        sp["state"] == state,
        "self_protection.state, want {state}: {sp}"
    );
    Ok(sp)
}

/// The ids of the running daemon's programs or links (`key` is `prog_id:` or
/// `link_id:`), each with the hook, from its link pins.
pub(super) fn own_ids(key: &str) -> Result<Vec<(u32, String)>> {
    let dir = super::loader::links_dir();
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).with_context(|| format!("listing {}", dir.display()))? {
        let p = entry?.path();
        let id = trueroot::loader::pinned_id(&p, key)
            .with_context(|| format!("no {key} for {}", p.display()))?;
        out.push((id, p.file_name().unwrap_or_default().display().to_string()));
    }
    Ok(out)
}

/// Those of `ids` (`what`: `prog`, `link` or `map`) that `shell` got an fd
/// of, and the shell's pid. An answer other than an fd or `ENOENT` is an
/// error.
fn got_by_id(shell: &str, what: &str, ids: &[u32]) -> Result<(u32, Vec<u32>)> {
    let list: Vec<String> = ids.iter().map(u32::to_string).collect();
    let (pid, got) = helper_in(shell, &format!("bpf-fds-by-id {what} {}", list.join(" ")))?;
    let mut opened = Vec::new();
    for id in ids {
        let answer = got
            .split(' ')
            .find_map(|w| w.strip_prefix(&format!("{id}=")))
            .with_context(|| format!("no answer for {what} {id}: {got:?}"))?;
        if answer == "ok" {
            opened.push(*id);
        } else {
            ensure!(
                answer == libc::ENOENT.to_string(),
                "{what} {id}: errno {answer}"
            );
        }
    }
    Ok((pid, opened))
}

/// The hooks whose `what` (`prog` or `link`) `shell` got an fd of by id, the
/// shell's pid, and how many there are.
pub(super) fn opened_by_id(shell: &str, what: &str) -> Result<(u32, Vec<String>, usize)> {
    let own = own_ids(&format!("{what}_id:"))?;
    let ids: Vec<u32> = own.iter().map(|(id, _)| *id).collect();
    let (pid, got) = got_by_id(shell, what, &ids)?;
    let n = own.len();
    let opened = own.into_iter().filter(|(id, _)| got.contains(id));
    Ok((pid, opened.map(|(_, hook)| hook).collect(), n))
}

/// Every program and link of the daemon stays out of a tagged lineage's
/// reach by id over restarts, with the server profile, which attaches the
/// most hooks: the rows of two daemons do not fit in `SELF_IDS`. The second
/// daemon follows a clean stop, the third a kill, the fourth a clean stop.
fn selfprot_own_ids_after_restarts(ctx: &Ctx) -> Result<()> {
    use super::server_profile::{clean, install_packs};
    let cfg = enforcing_profile()?;
    clean()?;
    install_packs()?;
    let boot_assess = std::path::Path::new(super::loader::BOOT_ASSESS_PATH);
    let mut d = sp_begin(ctx, &cfg)?;
    let mut failed = Vec::new();
    for start in 1..=4 {
        if start > 1 {
            if start == 3 {
                d.sigkill();
            } else {
                d.sigterm_and_wait(std::time::Duration::from_secs(20))?;
            }
            // The starts would count as boots that never confirmed.
            super::loader::remove_file_if_present(boot_assess)?;
            d = start_ready(ctx, &cfg, &[])?.0;
        }
        failed.extend(own_ids_in_reach(ctx, &format!("start {start}"))?);
    }
    ensure!(
        failed.is_empty(),
        "a tagged process reached the daemon's own objects by id: {failed:?}"
    );
    sp_end(d)?;
    clean()
}

/// The server profile with enforcement on.
fn enforcing_profile() -> Result<String> {
    use super::server_profile::PROFILE;
    let cfg = PROFILE.replacen("enforce_enabled = false", "enforce_enabled = true", 1);
    ensure!(
        cfg != PROFILE,
        "the profile sets no enforce_enabled = false"
    );
    Ok(cfg)
}

/// What is wrong with the by-id guard of the running daemon, `at` in each
/// line: its programs and links a tagged process opened by id, and a
/// self-protection state other than `enforce`.
fn own_ids_in_reach(ctx: &Ctx, at: &str) -> Result<Vec<String>> {
    let mut failed = Vec::new();
    let state = ctx.status_json()?["self_protection"]["state"].clone();
    for (what, hook) in [("prog", "bpf_prog"), ("link", "bpf")] {
        let (_, open, n) = opened_by_id("/bin/sh", what)?;
        ensure!(open.len() == n && n > 0, "untagged: {} of {n}", open.len());
        let (pid, open, _) = opened_by_id(AGENT, what)?;
        println!(
            "{at}, {state}: tagged got {} of {n} {what} ids {open:?}",
            open.len()
        );
        if open.is_empty() {
            self_record(ctx, pid, Some(hook))?;
        } else {
            failed.push(format!("{at}: {} of {n} {what}s", open.len()));
        }
    }
    if state != "enforce" {
        failed.push(format!("{at}: self_protection.state is {state}"));
    }
    Ok(failed)
}

/// The keys of the pinned `SELF_IDS`.
pub(super) fn self_id_rows() -> Result<std::collections::BTreeSet<trueroot_common::SelfId>> {
    use aya::maps::{HashMap, Map, MapData};
    use trueroot_common::SelfId;
    let pin = super::loader::maps_dir().join(trueroot_common::maps::SELF_IDS);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    let map: HashMap<_, SelfId, u8> = HashMap::try_from(Map::HashMap(data))?;
    Ok(map.keys().collect::<std::result::Result<_, _>>()?)
}

/// The most rows `SELF_IDS` was seen to have while `body` ran. It looks all
/// the time, but a peak between two looks is not seen.
fn most_self_id_rows<T>(body: impl FnOnce() -> Result<T>) -> Result<(T, usize)> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let look = s.spawn(|| {
            let mut most = 0;
            while !done.load(Ordering::Relaxed) {
                most = most.max(self_id_rows().map_or(0, |r| r.len()));
            }
            most
        });
        let got = body();
        done.store(true, Ordering::Relaxed);
        let most = look.join().expect("the thread that looks");
        Ok((got?, most))
    })
}

/// The same after a rollback: this build with the server profile, then the
/// earlier release twice, whose rows must fit in `SELF_IDS` beside the ones
/// this build left (`rc4_and_this_version_fit_in_self_ids_in_turn` counts them
/// on the host). 0.1.0-rc.4 is the oldest version this holds for.
///
/// Then the upgrade back, without a reboot. A `RECOVER_WORK` of another size
/// (0.1.0-rc.4), or one that the earlier release did not guard, is not this
/// build's: it must make a new one. One that was guarded and has the size of
/// this build's (from 0.1.0-rc.5) it keeps. Either way a restart keeps it.
fn selfprot_own_ids_over_rollback(ctx: &Ctx) -> Result<()> {
    use super::server_profile::{clean, install_packs};
    let (prev, earlier, this) = super::loader::earlier_release(ctx)?;
    println!("rollback from {this} to {earlier}");
    let cfg = enforcing_profile()?;
    clean()?;
    install_packs()?;
    let boot_assess = std::path::Path::new(super::loader::BOOT_ASSESS_PATH);
    let mut d = sp_begin(ctx, &cfg)?;
    let mut failed = own_ids_in_reach(ctx, "this build")?;
    for start in 1..=2 {
        d.sigterm_and_wait(std::time::Duration::from_secs(20))?;
        // The starts would count as boots that never confirmed.
        super::loader::remove_file_if_present(boot_assess)?;
        let before = self_id_rows()?.len();
        let (started, most) = most_self_id_rows(|| start_ready(&prev, &cfg, &[]))?;
        d = started.0;
        println!(
            "rollback start {start}: {before} rows before, {} after, at most {most} seen",
            self_id_rows()?.len()
        );
        failed.extend(own_ids_in_reach(&prev, &format!("rollback start {start}"))?);
    }
    ensure!(
        failed.is_empty(),
        "a tagged process reached the daemon's own objects by id: {failed:?}"
    );

    let pin = super::loader::maps_dir().join(maps::RECOVER_WORK);
    let id = pinned_map_id(&pin)?;
    let row = trueroot_common::SelfId {
        kind: trueroot_common::self_kind::MAP,
        id,
    };
    let guarded = self_id_rows()?.contains(&row);
    println!("{earlier} guards RECOVER_WORK: {guarded}");
    d.sigterm_and_wait(std::time::Duration::from_secs(20))?;
    let marked = || -> Result<bool> {
        let cpus = recover_work()?.get(&0, 0)?;
        Ok(cpus.iter().any(|w| w.windows(16).any(|b| b == [MARK; 16])))
    };
    // Nobody could write to one it guards. This build keeps that one if it has
    // the size of its own, as from 0.1.0-rc.5; `recover_work` refuses another.
    let keeps = guarded && recover_work().is_ok();
    if !guarded {
        let mut work = recover_work()?;
        let cpus = work.get(&0, 0)?.len();
        work.set(0, vec![[MARK; WORK_BYTES]; cpus].try_into()?, 0)?;
        ensure!(marked()?, "RECOVER_WORK does not hold what was written");
    }

    super::loader::remove_file_if_present(boot_assess)?;
    let before = self_id_rows()?.len();
    let (started, most) = most_self_id_rows(|| start_ready(ctx, &cfg, &[]))?;
    d = started.0;
    println!(
        "upgrade back: {before} rows before, {} after, at most {most} seen",
        self_id_rows()?.len()
    );
    let failed = own_ids_in_reach(ctx, "upgrade back")?;
    ensure!(failed.is_empty(), "after the upgrade back: {failed:?}");
    let (new, still) = (pinned_map_id(&pin)?, marked()?);
    println!("upgrade back: RECOVER_WORK {id} -> {new}; what was written is in it: {still}");
    ensure!(
        !still && (new == id) == keeps,
        "RECOVER_WORK that {earlier} left: this build keeps it: {}, expected: {keeps}",
        new == id
    );
    d.sigterm_and_wait(std::time::Duration::from_secs(20))?;
    super::loader::remove_file_if_present(boot_assess)?;
    d = start_ready(ctx, &cfg, &[])?.0;
    let kept = pinned_map_id(&pin)?;
    println!("restart: RECOVER_WORK {new} -> {kept}");
    ensure!(kept == new, "a restart replaced a guarded RECOVER_WORK");
    sp_end(d)?;
    clean()
}

/// The ids of the BPF objects daemon `pid` holds an fd of, by the `key` line
/// of the fdinfo (`link_id:`, `prog_id:`). They have no pin before all of
/// them are attached. A link's fdinfo names its program too.
fn held_ids(pid: u32, key: &str) -> Result<Vec<u32>> {
    let dir = format!("/proc/{pid}/fdinfo");
    let mut out = std::collections::BTreeSet::new();
    for fd in fs::read_dir(&dir).with_context(|| format!("listing {dir}"))? {
        // One that was closed meanwhile.
        let Ok(info) = fs::read_to_string(fd?.path()) else {
            continue;
        };
        let id = info.lines().find_map(|l| l.strip_prefix(key));
        out.extend(id.and_then(|id| id.trim().parse::<u32>().ok()));
    }
    Ok(out.into_iter().collect())
}

/// One of a starting daemon's new BPF objects.
struct NewObject {
    /// `link`, `prog` or `map`.
    what: &'static str,
    id: u32,
    /// The program's name, for a link too; the map's.
    name: String,
    /// Whether a tagged process got an fd of it by id.
    got: bool,
}

/// The program that marks foreign code. It is attached before seeding, ahead of
/// the core group, and guarded by id as they are (`attach_core` in the loader).
const MARKS_PROGRAM: &str = "trueroot_fcode";

/// Those of `new` that a tagged process got while the daemon seeds: there must
/// be none. [`MARKS_PROGRAM`], the first program attached, must be among `new`.
fn open_while_seeding(new: &[NewObject]) -> Result<Vec<String>> {
    let marks = |o: &&NewObject| o.what == "prog" && o.name == MARKS_PROGRAM;
    let n = new.iter().filter(marks).count();
    ensure!(
        n == 1,
        "the daemon holds {n} programs {MARKS_PROGRAM}, not one"
    );
    Ok(new
        .iter()
        .filter(|o| o.got)
        .map(|o| format!("{} {}", o.what, o.name))
        .collect())
}

/// The links and programs daemon `pid` holds, with the names of the programs.
fn new_objects(pid: u32) -> Result<Vec<NewObject>> {
    let names: std::collections::BTreeMap<u32, String> = aya::programs::loaded_programs()
        .filter_map(Result::ok)
        .map(|p| (p.id(), String::from_utf8_lossy(p.name()).into_owned()))
        .collect();
    let programs: std::collections::BTreeMap<u32, u32> = aya::programs::loaded_links()
        .filter_map(Result::ok)
        .map(|l| (l.id(), l.program_id()))
        .collect();
    let object = |what, id, program: Option<&u32>| NewObject {
        what,
        id,
        name: program
            .and_then(|p| names.get(p))
            .map_or_else(|| format!("without a name, id {id}"), String::clone),
        got: false,
    };
    let links = held_ids(pid, "link_id:")?;
    let progs = held_ids(pid, "prog_id:")?;
    Ok(links
        .iter()
        .map(|id| object("link", *id, programs.get(id)))
        .chain(progs.iter().map(|id| object("prog", *id, Some(id))))
        .collect())
}

/// A restarted daemon's new objects are out of a tagged lineage's reach by id
/// from the moment they exist, not only once all hooks are attached: the
/// programs of the daemon before it go on refusing, and need the ids. While
/// it seeds, slowed down, those are the links of the hooks attached so far, the
/// programs of these hooks and a map that did not fit any more (another ring
/// size makes a new `EVENTS`); after that, the links as they come.
fn selfprot_new_objects_while_seeding(ctx: &Ctx) -> Result<()> {
    const CFG: &str = "enforce_enabled = true\n";
    let events = std::path::Path::new(crate::ctx::PIN_ROOT)
        .join("maps")
        .join(maps::EVENTS);
    let events = || trueroot::loader::pinned_id(&events, "map_id:").context("no EVENTS");
    let slow = SlowCgroup::new()?;
    let mut d = sp_begin(ctx, CFG)?;
    let mut failed = std::collections::BTreeSet::new();
    let mut seeding = false;
    for (others, ring) in [(300, 1 << 20), (900, 2 << 20), (1_800, 4 << 20)] {
        let sleepers = Sleepers::new(others)?;
        let st = d.sigterm_and_wait(std::time::Duration::from_secs(20))?;
        ensure!(st.success(), "daemon exit after SIGTERM: {st}");
        let old_links: Vec<u32> = own_ids("link_id:")?.iter().map(|(id, _)| *id).collect();
        let old_events = events()?;
        d = slow.start(ctx, &format!("{CFG}ringbuf_bytes = {ring}\n"))?;
        until_recording()?;
        slow.limit()?;
        let new_events = events()?;
        ensure!(new_events != old_events, "EVENTS was not replaced");
        let mut new = new_objects(d.pid())?;
        new.push(NewObject {
            what: "map",
            id: new_events,
            name: maps::EVENTS.to_string(),
            got: false,
        });
        let mut lines = Vec::new();
        for what in ["link", "prog", "map"] {
            let of = new.iter_mut().filter(|o| o.what == what);
            let mut of: Vec<&mut NewObject> = of.collect();
            let ids: Vec<u32> = of.iter().map(|o| o.id).collect();
            ensure!(!ids.is_empty(), "the daemon holds no {what}");
            let (_, all) = got_by_id("/bin/sh", what, &ids)?;
            ensure!(all == ids, "untagged: {what} {all:?} of {ids:?}");
            let (_, got) = got_by_id(AGENT, what, &ids)?;
            for o in &mut of {
                o.got = got.contains(&o.id);
            }
            let names = of.iter().filter(|o| o.got).map(|o| o.name.as_str());
            let names: Vec<&str> = names.collect();
            let (n, all) = (names.len(), ids.len());
            lines.push(format!("{n} of {all} new {what}s {names:?}"));
        }
        // The guard works and the shell is tagged: the old ids are refused.
        let (_, got) = got_by_id(AGENT, "link", &old_links)?;
        ensure!(got.is_empty(), "tagged: old links {got:?}");
        seeding = recording();
        println!("{others} more processes, seeding {seeding}: tagged got {lines:?}");
        slow.free()?;
        if seeding {
            let open = open_while_seeding(&new)?;
            failed.extend(open.iter().map(|o| format!("seeding: {o}")));
            let began = Instant::now();
            let (mut looks, mut most) = (0, 0);
            let mut names = std::collections::BTreeSet::new();
            loop {
                let ids = held_ids(d.pid(), "link_id:")?;
                let (_, got) = got_by_id(AGENT, "link", &ids)?;
                (looks, most) = (looks + 1, most.max(got.len()));
                if !got.is_empty() {
                    let held = new_objects(d.pid())?.into_iter();
                    let open = held.filter(|o| o.what == "link" && got.contains(&o.id));
                    names.extend(open.map(|o| o.name));
                }
                let up = ctx.status_json().is_ok_and(|s| s["pid"] == d.pid());
                if up {
                    break;
                }
                ensure!(
                    began.elapsed() < std::time::Duration::from_secs(120),
                    "the daemon does not come up"
                );
            }
            println!(
                "until the daemon was up, {:?}: tagged got at most {most} new links \
                 {names:?}, {looks} looks",
                began.elapsed()
            );
            if most > 0 {
                failed.insert("after seeding: link".to_string());
            }
        }
        ctx.wait_status(d.pid(), std::time::Duration::from_secs(120))?;
        drop(sleepers);
        if seeding {
            break;
        }
    }
    sp_status(ctx, "enforce")?;
    for what in ["prog", "link"] {
        let (_, open, n) = opened_by_id(AGENT, what)?;
        ensure!(open.is_empty(), "once up, of {n} {what}s: {open:?}");
    }
    sp_end(d)?;
    slow.remove()?;
    ensure!(seeding, "seeding was always over too soon");
    ensure!(
        failed.is_empty(),
        "a tagged process got the daemon's new objects by id: {failed:?}"
    );
    Ok(())
}

/// What [`selfprot_own_ids_over_rollback`] fills `RECOVER_WORK` with.
const MARK: u8 = 0xa5;
/// The value size of `RECOVER_WORK`; aya refuses another one.
pub(super) const WORK_BYTES: usize = 6160;

/// The pinned `RECOVER_WORK`.
fn recover_work() -> Result<aya::maps::PerCpuArray<aya::maps::MapData, [u8; WORK_BYTES]>> {
    use aya::maps::{Map, MapData};
    let pin = super::loader::maps_dir().join(maps::RECOVER_WORK);
    Ok(Map::PerCpuArray(MapData::from_pin(pin)?).try_into()?)
}

/// G-18..G-22 by use: a tagged lineage is refused every route to the daemon
/// at T2 with enforcement on, and reported with it off; an untagged root
/// shell is not, and the link-pin tamper check still fires for it.
fn selfprot_tagged_denied(ctx: &Ctx) -> Result<()> {
    let mut d = sp_begin(ctx, "enforce_enabled = true\n")?;
    let sp = sp_status(ctx, "enforce")?;
    let hooks = strings(&sp["hooks"]);
    for h in [
        "task_kill",
        "ptrace_access_check",
        "bpf",
        "bpf_map",
        "kernel_read_file",
        "kernel_load_data",
        "sb_umount",
        "move_mount",
        "sb_mount",
        "proc_file_open",
        "kernel_module_request",
        "file_send_sigiotask",
        "cgroup_file_open",
        "cgroup_attach_task",
        "task_setrlimit",
    ] {
        ensure!(hooks.iter().any(|x| x == h), "{h} not attached: {sp}");
    }
    println!("-- enforce, tagged");
    sp_cases(ctx, AGENT, d.pid(), Some(Effective::Denied), true)?;
    ensure!(
        ctx.status_json()?["pid"] == d.pid(),
        "the daemon is gone after the refused SIGTERM"
    );

    println!("-- enforce, untagged");
    sp_cases(ctx, "/bin/sh", d.pid(), None, false)?;
    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let s = ctx.status_json()?;
        if s["last_tamper"]["kinds"]
            .as_array()
            .is_some_and(|k| k.iter().any(|k| k == "links_removed"))
        {
            println!("tamper after the untagged unlink: {}", s["last_tamper"]);
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "no links_removed tamper: {}",
            s["last_tamper"]
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let (_, got) = helper_in("/bin/sh", &format!("kill TERM {}", d.pid()))?;
    ensure!(got == "ok", "untagged SIGTERM: {got}");
    d.sigterm_and_wait(std::time::Duration::from_secs(20))?;
    sp_end(d)?;

    println!("-- audit, tagged");
    let d = sp_begin(ctx, "enforce_enabled = false\n")?;
    sp_status(ctx, "audit")?;
    sp_cases(ctx, AGENT, d.pid(), Some(Effective::Audit), true)?;
    sp_end(d)
}

/// After a crash the old tgid stays in `CONFIG`: whatever takes the pid is
/// covered until the heartbeat goes stale, then nothing is refused.
fn selfprot_stale_tgid_expires(ctx: &Ctx) -> Result<()> {
    let mut d = sp_begin(ctx, "enforce_enabled = true\nheartbeat_timeout_s = 5\n")?;
    let old = d.pid();
    d.sigkill();
    let killed = Instant::now();
    let out = command(&[
        VMTEST,
        "helper",
        "pid-at",
        &old.to_string(),
        "--",
        // Not /bin/sleep: NixOS has no /bin/sleep (nix/tests/vm.nix links
        // /usr/bin/sleep), and pid-at reports `ok` before the child execs.
        "/usr/bin/sleep",
        "60",
    ])
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .output()
    .context("running pid-at")?;
    let said = String::from_utf8_lossy(&out.stdout).trim().to_string();
    ensure!(
        out.status.success() && said == format!("ok {old}"),
        "pid-at {old}: {} {said} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let (_, got) = helper_in(AGENT, &format!("kill TERM {old}"))?;
    let at = killed.elapsed();
    println!("tagged SIGTERM {at:?} after the crash: {got}");
    ensure!(at < std::time::Duration::from_secs(2), "too slow: {at:?}");
    ensure!(got == "EPERM", "tagged SIGTERM to the old pid: {got}");
    ensure!(alive(old), "the sleeper died");
    let (_, got) = helper_in(AGENT, &format!("kill 0 {old}"))?;
    ensure!(got == "ok", "tagged kill -0: {got}");

    std::thread::sleep(std::time::Duration::from_secs(8));
    let (_, got) = helper_in(AGENT, &format!("kill TERM {old}"))?;
    println!(
        "tagged SIGTERM {:?} after the crash: {got}",
        killed.elapsed()
    );
    let deadline = Instant::now() + std::time::Duration::from_secs(2);
    // `gone` is the answer that ended the wait: the process is reaped by
    // someone else, so a second look sees a later state.
    let mut gone = !alive(old);
    while !gone && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
        gone = !alive(old);
    }
    // What held the pid when the SIGTERM did not take: a pending or ignored
    // signal, a kernel wait, or a different process on a reused pid.
    let mut why = String::new();
    if !gone {
        let status = fs::read_to_string(format!("/proc/{old}/status")).unwrap_or_default();
        for l in status.lines().filter(|l| {
            [
                "Name:", "State:", "PPid:", "SigPnd:", "ShdPnd:", "SigBlk:", "SigIgn:", "SigCgt:",
            ]
            .iter()
            .any(|k| l.starts_with(k))
        }) {
            why.push_str(l);
            why.push_str("; ");
        }
        let wchan = fs::read_to_string(format!("/proc/{old}/wchan")).unwrap_or_default();
        let exe = fs::read_link(format!("/proc/{old}/exe"))
            .map(|p| p.display().to_string())
            .unwrap_or_else(|e| e.to_string());
        why.push_str(&format!(
            "wchan: {wchan}; exe: {exe}; after {:?}",
            killed.elapsed()
        ));
        // SAFETY: kill(2); the sleeper is ours.
        unsafe { libc::kill(old as i32, libc::SIGKILL) };
    }
    ensure!(
        got == "ok",
        "tagged SIGTERM after the heartbeat went stale: {got}"
    );
    ensure!(gone, "the sleeper outlived the SIGTERM: {why}");
    sp_end(d)
}

/// Unlike a crash, a clean stop zeroes `CONFIG[DAEMON_TGID]`: the links stay
/// attached, so whatever takes the pid next must not be covered as the
/// daemon. The policy runtime owns `CONFIG` by then, not the loaded object.
fn selfprot_clean_stop_clears_tgid(ctx: &Ctx) -> Result<()> {
    let tgid = || -> Result<u64> {
        Ok(
            super::loader::pinned_u64_array(trueroot_common::maps::CONFIG)?
                .get(&trueroot_common::config_idx::DAEMON_TGID, 0)?,
        )
    };
    let mut d = sp_begin(ctx, "enforce_enabled = false\n")?;
    let before = tgid()?;
    ensure!(
        before == u64::from(d.pid()),
        "CONFIG[DAEMON_TGID] = {before} while daemon {} runs",
        d.pid()
    );
    let st = d.sigterm_and_wait(std::time::Duration::from_secs(10))?;
    ensure!(st.success(), "daemon exit after SIGTERM: {st}");
    let after = tgid()?;
    println!("CONFIG[DAEMON_TGID] {before} -> {after} over a clean stop");
    ensure!(
        after == 0,
        "a clean stop left CONFIG[DAEMON_TGID] = {after}"
    );
    sp_end(d)
}

/// The module the autoload scenario asks for, and the link it adds: no leg
/// loads `dummy` at boot, and `ip link add <dev> type dummy` with it not
/// loaded makes the kernel call `request_module("rtnl-link-dummy")`.
const AUTOLOAD_MOD: &str = "dummy";
const AUTOLOAD_DEV: &str = "trsp0";

fn module_loaded(name: &str) -> Result<bool> {
    let m = fs::read_to_string("/proc/modules").context("reading /proc/modules")?;
    Ok(m.lines().any(|l| l.split(' ').next() == Some(name)))
}

/// Removes the link and unloads [`AUTOLOAD_MOD`], as untagged root.
fn autoload_reset() -> Result<()> {
    let _ = sh_in(
        "/bin/sh",
        &format!("ip link del {AUTOLOAD_DEV} 2>/dev/null; modprobe -r {AUTOLOAD_MOD}"),
    )?;
    ensure!(
        !module_loaded(AUTOLOAD_MOD)?,
        "{AUTOLOAD_MOD} still loaded after modprobe -r"
    );
    Ok(())
}

/// Checks that [`AUTOLOAD_MOD`] is on disk (every T2 leg's kernel, NixOS's
/// included, ships it as a module), then unloads it.
fn autoload_ready() -> Result<()> {
    let (_, code, err) = sh_in("/bin/sh", &format!("modinfo -n {AUTOLOAD_MOD}"))?;
    ensure!(code == 0, "{AUTOLOAD_MOD} is not on disk: {err}");
    autoload_reset()
}

/// `request_module` asks for the module in the requester's context; the
/// `modprobe` it starts is a child of kthreadd, outside every lineage. So a
/// tagged `ip link add ... type dummy` must be refused at
/// `kernel_module_request`, or the module loads with no record. Untagged
/// root is not decided; with enforcement off the tagged request loads and
/// is reported.
fn selfprot_module_request(ctx: &Ctx) -> Result<()> {
    const HOOK: &str = "kernel_module_request";
    let add = format!("ip link add {AUTOLOAD_DEV} type {AUTOLOAD_MOD}");
    autoload_ready()?;
    let mut failed: Vec<String> = Vec::new();
    let mut report = |name: &str, r: Result<()>| match r {
        Ok(()) => println!("case {name}: ok"),
        Err(e) => {
            println!("case {name}: FAILED: {e:#}");
            failed.push(name.to_string());
        }
    };

    let d = sp_begin(ctx, "enforce_enabled = true\n")?;
    let sp = sp_status(ctx, "enforce")?;
    let hooks = strings(&sp["hooks"]);
    println!("-- enforce, tagged");
    let (pid, code, err) = sh_in(AGENT, &add)?;
    println!("tagged {add}: exit {code}: {}", err.trim());
    let loaded = module_loaded(AUTOLOAD_MOD)?;
    report(
        "tagged_refused",
        if code != 0 && !loaded {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "want a failed add and {AUTOLOAD_MOD} not loaded; got exit {code}, loaded {loaded}"
            ))
        },
    );
    let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
    report(
        "tagged_record",
        self_record(ctx, pid, Some(HOOK)).and_then(|e| {
            ensure!(
                effective(&e) == Some(Effective::Denied),
                "record effective {:?}, want Denied: {}",
                effective(&e),
                show(&e)
            );
            println!("record: {}", show(&e));
            Ok(())
        }),
    );
    autoload_reset()?;

    println!("-- enforce, untagged");
    let (_, code, err) = sh_in("/bin/sh", &add)?;
    println!("untagged {add}: exit {code}: {}", err.trim());
    let loaded = module_loaded(AUTOLOAD_MOD)?;
    report(
        "untagged_loads",
        if code == 0 && loaded {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "want exit 0 and {AUTOLOAD_MOD} loaded; got exit {code}, loaded {loaded}"
            ))
        },
    );
    std::thread::sleep(std::time::Duration::from_secs(1));
    let stray = ctx.events_matching(|e| self_hook(e) == Some(HOOK) && !in_chain(e, &root));
    report(
        "untagged_no_record",
        if stray.is_empty() {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "{} {HOOK} records outside the tagged lineage: {}",
                stray.len(),
                show(&stray[0])
            ))
        },
    );
    autoload_reset()?;
    report(
        "hook_attached",
        if hooks.iter().any(|h| h == HOOK) {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{HOOK} not attached: {sp}"))
        },
    );
    sp_end(d)?;

    println!("-- audit, tagged");
    let d = sp_begin(ctx, "enforce_enabled = false\n")?;
    sp_status(ctx, "audit")?;
    let (pid, code, err) = sh_in(AGENT, &add)?;
    println!("tagged {add}: exit {code}: {}", err.trim());
    let loaded = module_loaded(AUTOLOAD_MOD)?;
    report(
        "audit_loads",
        if code == 0 && loaded {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "want exit 0 and {AUTOLOAD_MOD} loaded; got exit {code}, loaded {loaded}"
            ))
        },
    );
    report(
        "audit_record",
        self_record(ctx, pid, Some(HOOK)).and_then(|e| {
            ensure!(
                effective(&e) == Some(Effective::Audit),
                "record effective {:?}, want Audit: {}",
                effective(&e),
                show(&e)
            );
            Ok(())
        }),
    );
    autoload_reset()?;
    sp_end(d)?;
    ensure!(failed.is_empty(), "cases failed: {failed:?}");
    Ok(())
}

/// The `record_only` self-protection records in the lineage of the
/// `/bin/sh` run as `pid`: waits for the first when `want` is not 0, then
/// 1 s for any more.
fn untagged_records(ctx: &Ctx, pid: u32, want: usize) -> Result<Vec<Event>> {
    let root = entity(&exec_by_pid(ctx, pid, "sh")?)?;
    let is = |e: &Event| in_chain(e, &root) && self_info(e).is_some_and(|i| i.record_only);
    if want > 0 {
        ctx.wait_event(is, EV).context("no record_only record")?;
    }
    std::thread::sleep(std::time::Duration::from_secs(1));
    let recs = ctx.events_matching(is);
    ensure!(
        recs.len() == want,
        "{} records, want {want}: {}",
        recs.len(),
        recs.iter().map(show).collect::<Vec<_>>().join(" | ")
    );
    for e in &recs {
        ensure!(
            effective(e) == Some(Effective::Audit) && tags(e).is_empty(),
            "want an untagged audit record: {}",
            show(e)
        );
        // The daemon is stopped by neither systemd nor the watchdog here.
        let want = match self_hook(e) {
            Some("task_kill") => 47,
            _ => 21,
        };
        ensure!(
            e.event.severity == Some(want),
            "severity {:?}, want {want}: {}",
            e.event.severity,
            show(e)
        );
    }
    Ok(recs)
}

/// An untagged root shell with enforcement on: a module load, a kprobe
/// program load and a stop signal to the daemon all succeed, a kexec load
/// of a text file fails as it would without trueroot, and each leaves one
/// `record_only` record. A signal that does not stop the daemon
/// leaves none. A flood of loads is never refused either: what is over the
/// budget is counted, and records and count add up to the loads.
fn selfprot_untagged_recorded(ctx: &Ctx) -> Result<()> {
    /// More than two windows' budget: the flood can straddle one boundary.
    const FLOOD: u64 = 100;
    autoload_ready()?;
    let d = sp_begin(ctx, "enforce_enabled = true\n")?;
    sp_status(ctx, "enforce")?;
    let daemon = d.pid();
    let mut failed: Vec<String> = Vec::new();
    let mut report = |name: &str, r: Result<()>| match r {
        Ok(()) => println!("case {name}: ok"),
        Err(e) => {
            println!("case {name}: FAILED: {e:#}");
            failed.push(name.to_string());
        }
    };

    // The control: the same load is refused in a tagged lineage, so the
    // hooks do refuse while the untagged cases below run.
    let (_, got) = helper_in(AGENT, "bpf-prog-load kprobe-16")?;
    ensure!(got == "EPERM", "tagged program load: {got}");

    let module = || -> Result<()> {
        let (pid, code, err) = sh_in("/bin/sh", &format!("modprobe {AUTOLOAD_MOD}; exit $?"))?;
        ensure!(
            code == 0 && module_loaded(AUTOLOAD_MOD)?,
            "modprobe {AUTOLOAD_MOD}: exit {code}: {err}"
        );
        let recs = untagged_records(ctx, pid, 1)?;
        // A compressed module is read from memory where `modprobe`
        // decompresses it.
        ensure!(
            matches!(
                self_hook(&recs[0]),
                Some("kernel_read_file" | "kernel_load_data")
            ),
            "{}",
            show(&recs[0])
        );
        println!("module: {}", show(&recs[0]));
        Ok(())
    };
    report("module_load", module());
    autoload_reset()?;

    // A text file: read, recorded, then refused as no kernel. No image is
    // ever loaded.
    let kexec = || -> Result<()> {
        let (pid, got) = helper_in("/bin/sh", "kexec-not-an-image /etc/passwd")?;
        let off = fs::read_to_string("/proc/sys/kernel/kexec_load_disabled")
            .is_ok_and(|v| v.trim() == "1");
        if off || got == format!("errno {}", libc::ENOSYS) {
            println!("kexec: not run, the kernel has it off ({got})");
            return Ok(());
        }
        ensure!(got == "ok", "want ok, got {got}");
        let recs = untagged_records(ctx, pid, 1)?;
        ensure!(
            self_info(&recs[0])
                .is_some_and(|i| i.hook == "kernel_read_file" && i.target == "kexec image file"),
            "{}",
            show(&recs[0])
        );
        println!("kexec: {}", show(&recs[0]));
        Ok(())
    };
    report("kexec_load", kexec());

    let prog = || -> Result<()> {
        let (pid, got) = helper_in("/bin/sh", "bpf-prog-load kprobe-16")?;
        ensure!(got == "ok", "want ok, got {got}");
        let recs = untagged_records(ctx, pid, 1)?;
        ensure!(self_hook(&recs[0]) == Some("bpf"), "{}", show(&recs[0]));
        println!("bpf: {}", show(&recs[0]));
        Ok(())
    };
    report("prog_load", prog());

    let stop = || -> Result<()> {
        let (pid, got) = helper_in("/bin/sh", &format!("kill STOP {daemon}"))?;
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        let stopped = loop {
            let st = fs::read_to_string(format!("/proc/{daemon}/status"))?;
            let t = st.lines().any(|l| l.starts_with("State:\tT"));
            if t || Instant::now() > deadline {
                break t;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let (cont, went_on) = helper_in("/bin/sh", &format!("kill {} {daemon}", libc::SIGCONT))?;
        ensure!(
            got == "ok" && went_on == "ok" && stopped,
            "STOP: {got}, CONT: {went_on}, stopped: {stopped}"
        );
        untagged_records(ctx, cont, 0)?;
        let recs = untagged_records(ctx, pid, 1)?;
        ensure!(
            self_info(&recs[0]).is_some_and(|i| i.hook == "task_kill"
                && i.target == format!("daemon pid {daemon}, signal {}", libc::SIGSTOP)),
            "{}",
            show(&recs[0])
        );
        println!("signal: {}", show(&recs[0]));
        Ok(())
    };
    report("signal_stop", stop());

    let quiet = || -> Result<()> {
        let (pid, got) = helper_in("/bin/sh", &format!("kill 0 {daemon}"))?;
        ensure!(got == "ok", "kill -0: {got}");
        untagged_records(ctx, pid, 0)?;
        Ok(())
    };
    report("signal_0", quiet());

    let limited = || -> Result<u64> {
        ctx.status_json()?["drops"]["record_only_limited"]
            .as_u64()
            .context("no drops.record_only_limited in the status")
    };
    let flood = || -> Result<()> {
        // A window of its own.
        std::thread::sleep(std::time::Duration::from_nanos(
            trueroot_common::SELF_SEEN_WINDOW_NS + 1_000_000_000,
        ));
        let before = limited()?;
        let at = Instant::now();
        let (pid, code, err) = sh_in(
            "/bin/sh",
            &format!(
                "i=0; while [ $i -lt {FLOOD} ]; do \
                 [ \"$({VMTEST} helper bpf-prog-load kprobe-16)\" = ok ] || exit 1; \
                 i=$((i+1)); done"
            ),
        )?;
        let took = at.elapsed();
        ensure!(code == 0, "a load in the flood was refused: {err}");
        let root = entity(&exec_by_pid(ctx, pid, "sh")?)?;
        let deadline = Instant::now() + EV;
        loop {
            let n = ctx
                .events_matching(|e| {
                    in_chain(e, &root) && self_info(e).is_some_and(|i| i.record_only)
                })
                .len() as u64;
            let over = limited()? - before;
            // Another program's load over the budget only adds to `over`.
            if n + over >= FLOOD && over > 0 {
                println!("flood: {FLOOD} loads in {took:?}: {n} records, {over} counted");
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "{FLOOD} loads in {took:?}: {n} records and {over} counted; want {FLOOD} or more in all \
                 and some counted"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    };
    report("flood", flood());

    ensure!(alive(daemon), "the daemon is gone");
    // What everything else on the machine left since the daemon started:
    // the daemon's own loads and any service's.
    let mut seen: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    for e in ctx.events_matching(|e| self_info(e).is_some_and(|i| i.record_only)) {
        let exe = e.process.as_ref().map_or("", |p| p.executable.as_str());
        let what = self_info(&e).map_or("", |i| i.target.as_str());
        *seen.entry(format!("{exe}: {what}")).or_default() += 1;
    }
    println!("record_only records by program and target: {seen:#?}");
    ensure!(failed.is_empty(), "cases failed: {failed:?}");
    sp_end(d)
}

/// Below T2 the sixteen hooks are not attached: `off` with the tier, and the
/// self class reports through the inode twins.
fn selfprot_below_t2(ctx: &Ctx) -> Result<()> {
    let d = sp_begin(ctx, "enforce_enabled = true\n")?;
    let sp = sp_status(ctx, "off")?;
    ensure!(
        sp["reason"].as_str().is_some_and(|r| r.contains("tier")),
        "reason does not name the tier: {sp}"
    );
    let (_, pin) = sp_targets()?;
    let probe = format!("{SP_STATE_DIR}/sp-probe");
    let _ = fs::remove_file(&probe);
    let mut failed = Vec::new();
    for (name, op, path) in [
        ("unlink_pin", "unlink", pin.as_str()),
        ("state_dir_create", "create", probe.as_str()),
    ] {
        let (pid, code) = fsop_abs(AGENT, op, path, "")?;
        let r = if code != 0 {
            Err(anyhow::anyhow!("errno {code}"))
        } else {
            self_record(ctx, pid, None).and_then(|e| {
                ensure!(effective(&e) == Some(Effective::Audit), "{}", show(&e));
                Ok(())
            })
        };
        match r {
            Ok(()) => println!("case {name}: ok (audit)"),
            Err(e) => {
                println!("case {name}: FAILED: {e:#}");
                failed.push(name);
            }
        }
    }
    let _ = fs::remove_file(&probe);
    let mut sleeper = command(&["/bin/sleep", "60"]).spawn().context("sleeper")?;
    let (_, got) = helper_in(AGENT, &format!("kill TERM {}", sleeper.id()))?;
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    let n = ctx
        .events_matching(|e| e.event.action == "self_protection")
        .len();
    println!(
        "tagged SIGTERM of a sleeper: {got}; self_protection records: {n} (none expected below T2)"
    );
    ensure!(failed.is_empty(), "cases failed: {failed:?}");
    sp_end(d)
}

// ---------------------------------------------------------------------
// The suffix scan under preemption.

const SFX: &str = "/var/tmp/trueroot-sfx";

/// One suffix of every length: the longest scan, so the widest window. Only
/// the 15-byte one ends a name `helper suffix-race` uses; the 16-byte one
/// makes a scan of any name read a byte more than that key has.
const SFX_POLICY: &str = r#"version = 2

[[object_class]]
id = "sfx"
hooks = ["file_open", "inode_create"]
paths = ["/var/tmp/trueroot-sfx/**"]
suffixes = [
    "%", "%%", "%%%", "%%%%", "%%%%%", "%%%%%%", "%%%%%%%", "%%%%%%%%", "%%%%%%%%%",
    "%%%%%%%%%%", "%%%%%%%%%%%", "%%%%%%%%%%%%", "%%%%%%%%%%%%%", "%%%%%%%%%%%%%%",
    ".suffix-race-15", "%%%%%%%%%%%%%%%%",
]

[[rule]]
id = "sfx.deny"
object_class = "sfx"
tags = ["AGENT"]
action = "deny"
mode = "enforce"
suffix_only = true
"#;

/// The kernel's preemption mode, set to `full` where it can be chosen at
/// run time and put back on drop.
pub(super) struct FullPreemption(Option<String>);

impl FullPreemption {
    const FILE: &str = "/sys/kernel/debug/sched/preempt";

    /// The mode in parentheses: `none voluntary (full)`.
    pub(super) fn mode() -> Option<String> {
        let all = fs::read_to_string(Self::FILE).ok()?;
        Some(all.split_once('(')?.1.split_once(')')?.0.to_string())
    }

    pub(super) fn set() -> Self {
        let before = Self::mode();
        if before.is_some()
            && let Err(e) = fs::write(Self::FILE, "full")
        {
            println!("{} not written: {e}", Self::FILE);
        }
        Self(before)
    }
}

impl Drop for FullPreemption {
    fn drop(&mut self) {
        if let Some(mode) = &self.0 {
            let _ = fs::write(Self::FILE, mode);
        }
    }
}

/// How often the kernel skipped a `file_open` program because the same
/// program was already running on that CPU.
fn file_open_skips() -> Result<u64> {
    use std::os::fd::{AsFd, AsRawFd};
    let mut n = 0;
    for info in aya::programs::loaded_programs().filter_map(Result::ok) {
        if matches!(info.name(), b"trueroot_fopen" | b"trueroot_fopenf") {
            let fd = info.fd().context("opening a file_open program")?;
            let at = format!("/proc/self/fdinfo/{}", fd.as_fd().as_raw_fd());
            let text = fs::read_to_string(&at).with_context(|| format!("reading {at}"))?;
            n += text
                .lines()
                .find_map(|l| {
                    l.strip_prefix("recursion_misses:")?
                        .trim()
                        .parse::<u64>()
                        .ok()
                })
                .with_context(|| format!("no recursion_misses in {text:?}"))?;
        }
    }
    Ok(n)
}

/// Two tagged processes on one CPU, one preempting the other inside its
/// opens, both with names a suffix rule scans: every verdict is the name's
/// own. With the scan's key in a per-CPU map, the preempting scan replaced
/// the other's key, and a refused name could open.
///
/// It proves that only where a hook can be preempted. Without full
/// preemption, a real-time second process and enough preemptions the
/// verdicts are still checked, and the case is reported as skipped.
fn suffix_rule_survives_preemption(ctx: &Ctx) -> Result<()> {
    remove_dir(SFX)?;
    fs::create_dir_all(SFX).with_context(|| format!("creating {SFX}"))?;
    for name in ["main.suffix-race-15", "main-a-plain-name.txt"] {
        write(&format!("{SFX}/{name}"), "x\n")?;
    }
    let d = begin_with(ctx, "enforce_enabled = true\n", Some(SFX_POLICY), &[])?;
    let preemption = FullPreemption::set();
    let mode = FullPreemption::mode().unwrap_or("not readable".into());
    println!(
        "preemption mode: {mode}; kernel {}",
        fs::read_to_string("/proc/sys/kernel/version")
            .unwrap_or_default()
            .trim()
    );
    let skips = file_open_skips()?;
    let (_, out) = helper_in(AGENT, &format!("suffix-race {SFX} 20000"))?;
    let skips = file_open_skips()? - skips;
    drop(preemption);
    println!("{out}; file_open runs skipped: {skips}");
    let r: serde_json::Value =
        serde_json::from_str(&out).with_context(|| format!("suffix-race printed {out:?}"))?;
    let n = |key: &str| r[key].as_u64().with_context(|| format!("no {key} in {r}"));
    ensure!(n("side_wakes")? >= 100, "the second process hardly ran");
    // Runs the kernel skipped are not this scan's doing.
    ensure!(
        n("let_through")? <= skips,
        "a refused name opened {} times; skipped runs: {skips}",
        n("let_through")?
    );
    for key in ["refused", "side_let_through", "side_refused"] {
        ensure!(n(key)? == 0, "{key}: {}", n(key)?);
    }
    let (errno, preempted) = (n("side_sched_errno")?, n("preempted")?);
    if mode == "full" && errno == 0 && preempted >= 100 {
        println!("case preempted_scan: ok");
    } else {
        println!(
            "case preempted_scan: skipped (preemption mode {mode}, real-time errno {errno}, \
             preempted {preempted} times): this pass is no proof against the race"
        );
    }
    super::policy::end(d)?;
    remove_dir(SFX)
}

// ---------------------------------------------------------------------
// W1 Task 12: boot assessment.

const BA: &str = "/var/tmp/trueroot-ba";
const BA_SECRET: &str = "/var/tmp/trueroot-ba/cls/secret";
const BA_STATE: &str = "/var/lib/trueroot/boot-assess.json";
const BA_CFG: &str = "enforce_enabled = true\nboot_assess_good_after_s = 2\n";
const BA_POLICY: &str = r#"version = 2

[[object_class]]
id = "ba-cls"
hooks = ["file_open"]
paths = ["/var/tmp/trueroot-ba/cls/"]

[[rule]]
id = "ba.deny"
object_class = "ba-cls"
tags = ["AGENT"]
action = "deny"
mode = "enforce"
"#;

/// A daemon that stands in for boot `boot`, and its status.
fn ba_start(ctx: &Ctx, boot: &str) -> Result<(DaemonGuard, serde_json::Value)> {
    let (d, s) = start_ready(ctx, BA_CFG, &["--test-boot-id", boot])?;
    println!(
        "boot {boot}: enforcement {} boot_assess {}",
        s["enforcement"], s["boot_assess"]
    );
    Ok((d, s))
}

fn ba_stop(mut d: DaemonGuard) -> Result<()> {
    d.sigterm_and_wait(std::time::Duration::from_secs(20))?;
    Ok(())
}

/// The tagged read of the enforce class: `EACCES` when armed, else 0.
fn ba_read(armed: bool) -> Result<()> {
    let (_, code) = fsop_abs(AGENT, "read", BA_SECRET, "")?;
    let want = if armed { EACCES } else { 0 };
    ensure!(code == want, "tagged read: errno {code}, want {want}");
    Ok(())
}

/// Configured enforcement is armed while boots confirm; three boots that
/// never confirm latch it to observe-only until `trueroot enforce rearm`.
fn boot_assess_fallback(ctx: &Ctx) -> Result<()> {
    remove_dir(BA)?;
    fs::create_dir_all(format!("{BA}/cls")).context("creating the ba tree")?;
    write(BA_SECRET, "x\n")?;
    match fs::remove_file(BA_STATE) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context(format!("removing {BA_STATE}")),
    }
    let d = begin_with(ctx, BA_CFG, Some(BA_POLICY), &["--test-boot-id", "a1"])?;

    println!("-- part 1: a confirmed boot keeps it armed");
    std::thread::sleep(std::time::Duration::from_secs(4));
    let s = ctx.status_json()?;
    ensure!(
        s["boot_assess"]["confirmed"] == true,
        "a1 not confirmed after 4 s: {}",
        s["boot_assess"]
    );
    ba_stop(d)?;
    let (d, s) = ba_start(ctx, "a2")?;
    ensure!(s["enforcement"]["armed"] == true, "a2 not armed");
    ensure!(s["boot_assess"]["unconfirmed"] == 0, "a2 count not reset");
    ba_read(true)?;
    ba_stop(d)?;

    println!("-- part 2: three unconfirmed boots latch");
    for boot in ["b1", "b2", "b3"] {
        let (d, _) = ba_start(ctx, boot)?;
        ba_stop(d)?;
    }
    let (d, s) = ba_start(ctx, "b4")?;
    ensure!(s["enforcement"]["armed"] == false, "b4 armed");
    ensure!(s["boot_assess"]["latched"] == true, "b4 not latched");
    let reason = "enforce rule, audited only: boot assessment fallback after 3 unconfirmed boots";
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e).is_some_and(|c| {
                        c.objects
                            .iter()
                            .any(|o| o.class == "ba-cls" && o.reason == reason)
                    })
            },
            EV,
        )
        .context("no coverage event with the clamp reason")?;
    let c = coverage(&e).context("coverage")?;
    println!(
        "coverage: status {:?}, enforcement {:?}",
        c.status, c.enforcement
    );
    ensure!(
        c.status == trueroot_events::CoverageStatus::Degraded,
        "coverage not degraded: {:?}",
        c.status
    );
    ba_read(false)?;
    ba_stop(d)?;
    let (d, s) = ba_start(ctx, "b4")?;
    ensure!(s["enforcement"]["armed"] == false, "b4 restart armed");
    ba_stop(d)?;
    let (d, _) = ba_start(ctx, "b5")?;
    std::thread::sleep(std::time::Duration::from_secs(4));
    let s = ctx.status_json()?;
    ensure!(s["enforcement"]["armed"] == false, "b5 armed after 4 s");
    ba_stop(d)?;

    println!("-- part 3: rearm");
    let out = ctx.trueroot_cli(&["enforce", "rearm", "--config", crate::ctx::CONFIG_PATH]);
    println!("rearm: {}", String::from_utf8_lossy(&out.stdout).trim());
    ensure!(out.status.success(), "enforce rearm exited {}", out.status);
    let (d, s) = ba_start(ctx, "b5")?;
    ensure!(s["enforcement"]["armed"] == true, "not armed after rearm");
    ba_read(true)?;
    super::policy::end(d)?;
    let _ = fs::remove_file(BA_STATE);
    remove_dir(BA)
}

// ---------------------------------------------------------------------
// W1 Task 13: `trueroot enable-bpf-lsm`.

pub(super) const LSM_DROP_IN: &str = "/etc/default/grub.d/99-trueroot-lsm.cfg";
const LSM_MARKER: &str = "# written by trueroot enable-bpf-lsm";
const GRUB_CFG: &str = "/boot/grub/grub.cfg";
/// The image's list, saved by provisioning before it enabled BPF-LSM.
const LSM_ORIG: &str = "/var/lib/trueroot-test/lsm.orig";

fn lsm_now() -> Result<String> {
    Ok(fs::read_to_string("/sys/kernel/security/lsm")
        .context("reading /sys/kernel/security/lsm")?
        .trim()
        .to_owned())
}

/// Every file in `/etc/default/grub.d` and `grub.cfg`, with their bytes.
fn grub_state() -> Result<Vec<(String, Vec<u8>)>> {
    let mut v = Vec::new();
    for e in fs::read_dir("/etc/default/grub.d").context("listing grub.d")? {
        let p = e?.path();
        v.push((p.display().to_string(), fs::read(&p)?));
    }
    v.push((
        GRUB_CFG.to_owned(),
        fs::read(GRUB_CFG).context("reading grub.cfg")?,
    ));
    v.sort();
    Ok(v)
}

/// `trueroot enable-bpf-lsm <args>`: (exit code, stdout).
fn lsm_cli(ctx: &Ctx, args: &[&str]) -> Result<(i32, String)> {
    let mut argv = vec!["enable-bpf-lsm"];
    argv.extend_from_slice(args);
    let out = ctx.trueroot_cli(&argv);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    println!(
        "$ trueroot {}: {}\n{}{}",
        argv.join(" "),
        out.status,
        stdout,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((out.status.code().unwrap_or(-1), stdout))
}

/// The dry run writes nothing; `--apply` writes the drop-in with the
/// running order plus `bpf` and regenerates `grub.cfg`; `--revert` puts
/// both back byte for byte. No reboot: the leg stays without BPF-LSM.
fn enable_bpf_lsm_dry_run(ctx: &Ctx) -> Result<()> {
    if fs::exists(LSM_DROP_IN)? {
        lsm_cli(ctx, &["--revert"])?;
    }
    // The image's grub.cfg was not written by this host's update-grub (the
    // first run on a fresh w1t11c instance differed after a revert), so
    // the baseline is update-grub's own output.
    let out = command(&["update-grub"])
        .output()
        .context("running update-grub")?;
    ensure!(out.status.success(), "update-grub: {}", out.status);
    let lsm = lsm_now()?;
    let before = grub_state()?;
    let (code, out) = lsm_cli(ctx, &[])?;
    ensure!(code == 0, "dry run exited {code}");
    ensure!(
        out.contains(&format!("current: {lsm}\n"))
            && out.contains(&format!("new:     {lsm},bpf\n")),
        "dry run does not print both lists"
    );
    ensure!(
        grub_state()? == before,
        "the dry run changed grub.d or grub.cfg"
    );
    let applied = (|| -> Result<()> {
        let (code, _) = lsm_cli(ctx, &["--apply"])?;
        ensure!(code == 0, "--apply exited {code}");
        let body = fs::read_to_string(LSM_DROP_IN).context("the drop-in after --apply")?;
        ensure!(body.starts_with(LSM_MARKER), "no marker line: {body:?}");
        ensure!(
            body.contains(&format!(" lsm={lsm},bpf\"")),
            "drop-in does not keep the order: {body:?}"
        );
        let cfg = fs::read_to_string(GRUB_CFG)?;
        ensure!(
            cfg.contains(&format!("lsm={lsm},bpf")),
            "update-grub did not put lsm={lsm},bpf in grub.cfg"
        );
        Ok(())
    })();
    // Always revert: a drop-in left behind would enable BPF-LSM on this
    // leg's next boot.
    let (code, _) = lsm_cli(ctx, &["--revert"])?;
    applied?;
    ensure!(code == 0, "--revert exited {code}");
    ensure!(!fs::exists(LSM_DROP_IN)?, "drop-in still present");
    ensure!(
        grub_state()? == before,
        "--revert did not restore grub.d and grub.cfg byte for byte"
    );
    Ok(())
}

/// The ubuntu2404 leg is provisioned by `trueroot enable-bpf-lsm --apply`
/// and a reboot: the active list is the image's own plus `bpf`.
fn enable_bpf_lsm_ubuntu(ctx: &Ctx) -> Result<()> {
    let body = fs::read_to_string(LSM_DROP_IN).context("the drop-in exists")?;
    ensure!(
        body.starts_with(LSM_MARKER),
        "drop-in not provisioned by the command: {body:?}"
    );
    let orig = fs::read_to_string(LSM_ORIG).context("reading the saved original list")?;
    let lsm = lsm_now()?;
    ensure!(
        lsm == format!("{},bpf", orig.trim()),
        "lsm {lsm:?} is not the original {:?} plus bpf",
        orig.trim()
    );
    let (code, out) = lsm_cli(ctx, &[])?;
    ensure!(
        code == 0 && out.contains("already active"),
        "the command does not report already active (exit {code})"
    );
    Ok(())
}

// ---------------------------------------------------------------------
// W1 Task 14: a stale heartbeat fails open for every W1 deny.

/// Each W1 deny, by a tagged process: `true` when it was refused.
/// `n` keeps the created names and launch markers apart.
fn w1_denies(daemon: u32, map_id: u32, n: u32) -> Result<Vec<(&'static str, bool)>> {
    let (_, read, _) = fsop_in(AGENT, "read", "cred/key", "")?;
    let (_, create, _) = fsop_in(AGENT, "create", &format!("guard/stale-{n}"), "")?;
    let marker = format!("stale-{n}");
    let guard = launch(&agent_argv(&marker, &["--yolo"]))?;
    let (_, mem) = fsop_abs(AGENT, "read", &format!("/proc/{daemon}/mem"), "")?;
    let (_, map) = helper_in(AGENT, &format!("bpf-map-fd-by-id {map_id}"))?;
    Ok(vec![
        ("g3_read", read == EACCES),
        ("g4_create", create == EACCES),
        ("guard_launch", guard.as_deref() == Some("EPERM")),
        ("selfprot_mem", mem == EACCES),
        ("selfprot_map_by_id", map == "ENOENT"),
    ])
}

/// `got` all `denied` (or all let through). On a guest with `la57` the
/// guard is audit-only (5-level paging), so `guard_launch` is wanted let
/// through in every phase.
fn expect_all(phase: &str, got: &[(&str, bool)], denied: bool) -> Result<()> {
    println!("{phase}: {got:?}");
    let la57 = guest_la57();
    let wrong: Vec<&str> = got
        .iter()
        .filter(|(n, d)| *d != (denied && !(la57 && *n == "guard_launch")))
        .map(|(n, _)| *n)
        .collect();
    let want = if denied { "denied" } else { "allowed" };
    ensure!(wrong.is_empty(), "{phase}: want {want}, not so: {wrong:?}");
    Ok(())
}

/// SIGSTOP the daemon: once the heartbeat is older than
/// `heartbeat_timeout_s`, every W1 deny (G3 read, G4 create, the launch
/// guard, self-protection) lets the call through; SIGCONT, and each is
/// refused again within two heartbeats (the guard only where it can arm:
/// see [`expect_all`]). The `environ` read is replaced by
/// the `mem` open: `environ` is not refused on fedora even while armed
/// (G-20, `docs/limitations.md`).
fn stale_heartbeat_fails_open_w1(ctx: &Ctx) -> Result<()> {
    let policy = format!(
        "{}\n[launch_guard]\nmode = \"enforce\"\n",
        W1_POLICY.replace("MODE", "enforce")
    );
    let d = w1_begin_with(
        ctx,
        "enforce_enabled = true\nheartbeat_timeout_s = 3\n",
        &policy,
        &[],
    )?;
    let daemon = d.pid();
    let (map_id, _) = sp_targets()?;
    expect_all("armed", &w1_denies(daemon, map_id, 0)?, true)?;

    // SAFETY: kill(2) on the daemon this scenario started.
    unsafe { libc::kill(daemon as i32, libc::SIGSTOP) };
    let r = (|| -> Result<()> {
        std::thread::sleep(std::time::Duration::from_secs(5));
        expect_all("stale", &w1_denies(daemon, map_id, 1)?, false)
    })();
    // SAFETY: as above.
    unsafe { libc::kill(daemon as i32, libc::SIGCONT) };
    let resumed = Instant::now();
    r?;
    let deadline = resumed + std::time::Duration::from_secs(2);
    let back = loop {
        let (_, code, _) = fsop_in(AGENT, "read", "cred/key", "")?;
        if code == EACCES {
            break resumed.elapsed();
        }
        ensure!(
            Instant::now() < deadline,
            "G3 read not refused within 2 s of SIGCONT"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    println!("refused again {back:?} after SIGCONT");
    expect_all("resumed", &w1_denies(daemon, map_id, 2)?, true)?;
    w1_end(d)
}

/// Sleeping processes, for seeding to look at. Killed on drop.
pub(super) struct Sleepers(Vec<std::process::Child>);

impl Sleepers {
    pub(super) fn new(n: usize) -> Result<Self> {
        let mut all = Self(Vec::new());
        for _ in 0..n {
            let child = std::process::Command::new("sleep").arg("600").spawn();
            all.0.push(child.context("spawning sleep")?);
        }
        Ok(all)
    }
}

impl Drop for Sleepers {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
        }
        for child in &mut self.0 {
            let _ = child.wait();
        }
    }
}

/// A cgroup that gives a daemon a hundredth of a CPU while it seeds. The
/// daemon starts in it, so that only the limit is left to write once it
/// seeds: a move then can take as long as much of the seeding.
struct SlowCgroup {
    max: String,
    procs: String,
    home_procs: String,
}

impl SlowCgroup {
    const DIR: &str = "/sys/fs/cgroup/trueroot-slow";

    fn new() -> Result<Self> {
        const ROOT: &str = "/sys/fs/cgroup";
        let own = fs::read_to_string("/proc/self/cgroup").context("reading the own cgroup")?;
        let home = own.lines().find_map(|l| l.strip_prefix("0::"));
        let slow = Self {
            max: format!("{}/cpu.max", Self::DIR),
            procs: format!("{}/cgroup.procs", Self::DIR),
            home_procs: format!("{ROOT}{}/cgroup.procs", home.context("no cgroup v2")?),
        };
        write(&format!("{ROOT}/cgroup.subtree_control"), "+cpu")?;
        fs::create_dir_all(Self::DIR).with_context(|| format!("creating {}", Self::DIR))?;
        // A run that failed can have left its limit.
        slow.free()?;
        Ok(slow)
    }

    /// A daemon in the cgroup of its parent, this process.
    fn start(&self, ctx: &Ctx, cfg: &str) -> Result<DaemonGuard> {
        let me = std::process::id().to_string();
        write(&self.procs, &me)?;
        let d = ctx.start_daemon_with(cfg, &[]);
        write(&self.home_procs, &me)?;
        Ok(d)
    }

    fn limit(&self) -> Result<()> {
        write(&self.max, "1000 100000")
    }

    fn free(&self) -> Result<()> {
        write(&self.max, "max 100000")
    }

    fn remove(&self) -> Result<()> {
        remove_cgroup(Self::DIR)
    }
}

/// A restart whose seeding takes longer than `heartbeat_timeout_s`: the
/// daemon has a hundredth of a CPU meanwhile ([`SlowCgroup`]). It goes on
/// beating, and the programs of the daemon before it go on refusing.
fn restart_enforces_while_it_seeds_slowly(ctx: &Ctx) -> Result<()> {
    const CFG: &str = "enforce_enabled = true\nheartbeat_timeout_s = 3\n";
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
    let slow_cg = SlowCgroup::new()?;
    let mut d = w1_begin_with(ctx, CFG, &W1_POLICY.replace("MODE", "enforce"), &[])?;
    let read = || fsop_in(AGENT, "read", "cred/key", "").map(|(_, code, _)| code);
    ensure!(
        read()? == EACCES,
        "the read is not refused before the restart"
    );

    let mut slow = false;
    // systemd's default `TasksMax` on a VM of 2 GB is about 2,350.
    for others in [300, 900, 1_800] {
        let sleepers = Sleepers::new(others)?;
        let st = d.sigterm_and_wait(std::time::Duration::from_secs(20))?;
        ensure!(st.success(), "daemon exit after SIGTERM: {st}");
        d = slow_cg.start(ctx, CFG)?;
        until_recording()?;
        let began = Instant::now();
        slow_cg.limit()?;
        // The oldest beat seen while it seeds, and the read once a daemon
        // that does not beat would be taken for dead.
        let mut oldest = std::time::Duration::ZERO;
        let mut late = None;
        while late.is_none() && recording() {
            let beat = slot(maps::HEARTBEAT, 0).context("no HEARTBEAT")?;
            let age = trueroot::clock::boottime_ns()?.saturating_sub(beat);
            oldest = oldest.max(std::time::Duration::from_nanos(age));
            if began.elapsed() > TIMEOUT + std::time::Duration::from_secs(1) {
                let code = read()?;
                late = recording().then_some(code);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        slow_cg.free()?;
        ctx.wait_status(d.pid(), std::time::Duration::from_secs(120))?;
        drop(sleepers);
        println!("{others} more processes: oldest beat {oldest:?}, late read {late:?}");
        ensure!(oldest < TIMEOUT, "no beat for {oldest:?} during seeding");
        if let Some(code) = late {
            ensure!(code == EACCES, "during seeding the read gave {code}");
            slow = true;
            break;
        }
    }
    w1_end(d)?;
    slow_cg.remove()?;
    ensure!(slow, "seeding was never slower than the heartbeat timeout");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{NIXOS, T2_LEGS};
    use super::{
        DEFAULT_CLASSES, MARKS_PROGRAM, NewObject, OWN_IDS_LEGS, SHIPPED_POLICY, cpu_flag,
        open_while_seeding,
    };

    /// What [`open_while_seeding`] says of these objects; `got` are those a
    /// tagged process got.
    fn open(held: &[(&'static str, &str)], got: &[(&str, &str)]) -> Result<Vec<String>, String> {
        let new: Vec<NewObject> = (1..)
            .zip(held)
            .map(|(id, &(what, name))| NewObject {
                what,
                id,
                name: name.to_string(),
                got: got.contains(&(what, name)),
            })
            .collect();
        open_while_seeding(&new).map_err(|e| e.to_string())
    }

    /// A daemon while it seeds: the marking program's hook and one core hook.
    const SEEDING: [(&str, &str); 5] = [
        ("link", MARKS_PROGRAM),
        ("link", "trueroot_exec"),
        ("prog", MARKS_PROGRAM),
        ("prog", "trueroot_exec"),
        ("map", "EVENTS"),
    ];

    /// Each is named, the marking program like the others.
    #[test]
    fn no_object_may_be_open_while_seeding() {
        assert_eq!(open(&SEEDING, &[]), Ok(vec![]));
        let names = SEEDING.map(|(what, name)| format!("{what} {name}"));
        for (one, name) in SEEDING.into_iter().zip(&names) {
            assert_eq!(open(&SEEDING, &[one]), Ok(vec![name.clone()]));
        }
        assert_eq!(open(&SEEDING, &SEEDING), Ok(names.to_vec()));
    }

    /// With none of the name, or two, nothing says which program is meant.
    #[test]
    fn there_is_one_marking_program_while_seeding() {
        let without: Vec<_> = SEEDING.into_iter().filter(|o| *o != SEEDING[2]).collect();
        let mut twice = SEEDING.to_vec();
        twice.push(SEEDING[2]);
        for (held, n) in [(without, 0), (twice, 2)] {
            for got in [vec![], vec![("prog", MARKS_PROGRAM)]] {
                let e = open(&held, &got).unwrap_err();
                assert!(e.contains(&format!("{n} programs {MARKS_PROGRAM}")), "{e}");
            }
        }
    }

    /// A new T2 leg gets the restart and rollback scenarios too.
    #[test]
    fn own_ids_legs_are_the_t2_legs_but_nixos() {
        let t2 = T2_LEGS.iter().filter(|d| **d != NIXOS);
        assert!(t2.eq(OWN_IDS_LEGS), "{OWN_IDS_LEGS:?}");
    }

    /// `default_policy_loads_clean` matches the coverage event by its object
    /// count, so a class added to the shipped policy and not here makes it
    /// time out in every VM (PR #80 shipped four).
    #[test]
    fn default_classes_are_the_shipped_policys() {
        let p = trueroot_policy::parse(SHIPPED_POLICY).expect("the shipped policy parses");
        let mut shipped: Vec<&str> = p.object_class.iter().map(|c| c.id.as_str()).collect();
        let mut ours = DEFAULT_CLASSES.to_vec();
        shipped.sort_unstable();
        ours.sort_unstable();
        assert_eq!(ours, shipped);
    }

    #[test]
    fn cpu_flag_matches_whole_words_on_flags_lines() {
        let info = "processor\t: 0\nflags\t\t: fpu la57 sse\nbugs\t\t: la57x\n";
        assert!(cpu_flag(info, "la57"));
        assert!(cpu_flag(info, "sse"));
        assert!(!cpu_flag(info, "la5"));
        assert!(!cpu_flag(info, "la57x"), "only `flags` lines count");
        assert!(!cpu_flag("flags\t\t: fpu sse\n", "la57"));
        assert!(!cpu_flag("", "la57"));
    }
}
