//! Scenario registry and runner.
//!
//! Each scenario prints `ok <name> (<ms> ms)`, `FAIL <name> (<ms> ms): <why>`
//! or, when it does not apply to the leg, `skip <name>`. A run ends with
//! `vmtest <distro>: N passed, M failed`, and `, K skipped` if any were.

use std::io::{BufRead, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::ctx::Ctx;
use crate::hold;

pub mod atomic;
pub mod av;
pub mod bench;
pub mod bundle;
pub mod claims;
pub mod clock;
pub mod coverage;
pub mod data_rollback;
pub mod ecs;
pub mod failure;
pub mod fim;
pub mod install;
pub mod kernel_settings;
pub mod lineage;
pub mod loader;
pub mod memory;
pub mod net;
pub mod net_dns;
pub mod net_egress;
pub mod net_flows;
pub mod policy;
pub mod prevention;
pub mod response;
pub mod seed;
pub mod server_profile;
pub mod sigma;
pub mod smoke;
pub mod web;

/// Every Lima leg (`cargo xtask vmtest --distro all`).
pub const LEGS: &[&str] = &[
    "fedora",
    "debian12",
    "ubuntu2404",
    "ubuntu2404-nolsm",
    "alma9",
    "ubuntu2604",
    "al2023",
    "debian13",
];

/// The nixosTest leg (`nix flake check`, `nix/tests/vm.nix`). Not a Lima
/// leg, so `cargo xtask vmtest` never starts it. A scenario that cannot run
/// there lists `LEGS` as its distros.
pub const NIXOS: &str = "nixos";

/// Legs with BPF-LSM built in but not active (T1): the stock Ubuntu 24.04
/// image, whose kernel leaves `bpf` out of its default LSM list.
pub const T1_LEGS: &[&str] = &["ubuntu2404-nolsm"];

/// Legs with BPF-LSM active (T2): every leg not in [`T1_LEGS`].
/// NixOS puts `bpf` in `lsm=` by default (`security.lsm`).
pub const T2_LEGS: &[&str] = &[
    "fedora",
    "debian12",
    "ubuntu2404",
    "alma9",
    "ubuntu2604",
    "al2023",
    "debian13",
    NIXOS,
];

#[derive(Clone, Copy)]
pub struct Scenario {
    pub name: &'static str,
    /// Legs this scenario runs on; empty means every leg.
    pub distros: &'static [&'static str],
    pub run: fn(&Ctx) -> anyhow::Result<()>,
}

impl Scenario {
    pub fn applies_to(&self, distro: &str) -> bool {
        self.distros.is_empty() || self.distros.contains(&distro)
    }
}

/// Every registered scenario module with its scenarios, in run order. The
/// names are the keys of [`claims::CLAIMS`] (a unit test keeps them equal).
pub fn by_module() -> Vec<(&'static str, &'static [Scenario])> {
    const SMOKE: &[Scenario] = &[smoke::SCENARIO];
    vec![
        ("smoke", SMOKE),
        ("loader", loader::SCENARIOS),
        ("lineage", lineage::SCENARIOS),
        ("seed", seed::SCENARIOS),
        ("coverage", coverage::SCENARIOS),
        ("policy", policy::SCENARIOS),
        ("failure", failure::SCENARIOS),
        ("ecs", ecs::SCENARIOS),
        ("clock", clock::SCENARIOS),
        ("sigma", sigma::SCENARIOS),
        ("atomic", atomic::SCENARIOS),
        ("av", av::SCENARIOS),
        ("fim", fim::SCENARIOS),
        ("net", net::SCENARIOS),
        ("net_flows", net_flows::SCENARIOS),
        ("net_dns", net_dns::SCENARIOS),
        ("net_egress", net_egress::SCENARIOS),
        ("prevention", prevention::SCENARIOS),
        ("gaps", prevention::gaps::SCENARIOS),
        ("opener", prevention::opener::SCENARIOS),
        ("response", response::SCENARIOS),
        ("web", web::SCENARIOS),
        ("install", install::SCENARIOS),
        ("install_upgrade", install::upgrade::SCENARIOS),
        ("server_profile", server_profile::SCENARIOS),
        ("kernel_settings", kernel_settings::SCENARIOS),
        ("bundle", bundle::SCENARIOS),
        ("bench", bench::SCENARIOS),
        ("memory", memory::SCENARIOS),
        ("data_rollback", data_rollback::SCENARIOS),
    ]
}

/// Scenarios an `all` run leaves out; run them by name.
/// Most need an input the run does not stage.
/// `upgrade_over_prev_pins`,
/// `selfprot_own_ids_over_rollback`, `data_over_rollback`,
/// `store_limit_over_rollback`, `opener_across_an_upgrade` and
/// `opener_exec_cost_reported` need an
/// earlier daemon build (`TRUEROOT_VMTEST_PREV_BIN`, see `xtask vmtest`), the
/// `install_upgrade_*` ones and `install_back_to_release` two release archives
/// (`install::upgrade`). `host_oom_spares_the_daemon`,
/// `host_oom_restart_reported` and `host_oom_daemon_is_back_in_time` make the
/// host back all of a guest's memory, which beside other VMs can be more than
/// it has.
pub const BY_NAME_ONLY: &[&str] = &[
    "upgrade_over_prev_pins",
    "selfprot_own_ids_over_rollback",
    "data_over_rollback",
    "store_limit_over_rollback",
    "opener_across_an_upgrade",
    "opener_exec_cost_reported",
    "install_upgrade_from_release",
    "install_upgrade_short_stall",
    "install_upgrade_lasting_fault",
    "install_upgrade_crash",
    "install_back_to_release",
    "release_check_roundtrip",
    "release_check_cut_off",
    "release_check_fresh_purge",
    "host_oom_spares_the_daemon",
    "host_oom_restart_reported",
    "host_oom_daemon_is_back_in_time",
];

/// Every registered scenario, in run order.
pub fn all() -> Vec<Scenario> {
    by_module()
        .into_iter()
        .flat_map(|(_, s)| s.iter().copied())
        .collect()
}

/// Shard `k` of `n` (1-based) of an `all` run: `--shard K/N`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shard {
    pub k: usize,
    pub n: usize,
}

impl Shard {
    /// The whole run (`1/1`), what `run` does without `--shard`.
    pub const WHOLE: Shard = Shard { k: 1, n: 1 };
}

impl std::str::FromStr for Shard {
    type Err = anyhow::Error;

    /// `K/N` with `1 <= K <= N`, both plain decimal.
    fn from_str(s: &str) -> Result<Self> {
        let num = |x: &str| {
            (!x.is_empty() && x.bytes().all(|b| b.is_ascii_digit()))
                .then(|| x.parse::<usize>().ok())
                .flatten()
        };
        match s.split_once('/').map(|(k, n)| (num(k), num(n))) {
            Some((Some(k), Some(n))) if (1..=n).contains(&k) => Ok(Shard { k, n }),
            _ => bail!("invalid --shard {s:?}: expected K/N with 1 <= K <= N"),
        }
    }
}

/// The scenarios shard `s` of `scenarios` runs on `distro`, in run order.
/// The scenarios that apply to `distro` are dealt by [`weight`], heaviest
/// first, each to the shard with the least weight so far (ties to the lowest
/// shard), so shard loads differ by at most the heaviest weight; the ones
/// that do not apply all go to shard 1, which prints their `skip` lines.
/// Every scenario lands in exactly one shard, and `1/1` is the whole list.
/// With equal weights this is the round-robin deal.
///
/// Weighted because one scenario can outweigh a dozen: on main run
/// 46859849481 the round-robin deal put `guard_exec_cost_reported` (217 s)
/// in debian12 shard 2/3, which finished 120 s after the next one.
pub fn shard<'a>(scenarios: &'a [Scenario], distro: &str, s: Shard) -> Vec<&'a Scenario> {
    deal(scenarios, distro, s, weight)
}

/// Scenarios that take 25 s or more: seconds, the median of six runs of all
/// scenarios on ubuntu2404 on a CI box (78d1a5a0, 30 December 2026), or what
/// another leg took where that is more. Only the shard deal and
/// [`queue_order`] read these; a stale value costs balance, not coverage.
pub const SLOW: &[(&str, u32)] = &[
    // 360,000 execs at 1,000 a second: fedora, run 51166063954.
    ("av_exec_load_anon_bounded", 363),
    // This one and the others marked rc.6: the median of three runs of
    // v0.1.0-rc.6 on ubuntu2404 (53092906813, 53092926837, 53100822395).
    ("denials_continue_during_slow_core_load", 220),
    // Estimates. As one scenario the two took 220 s (rc.6), and the policy
    // half alone 109 s at T1, where each of its five daemon starts is 3 s
    // shorter. The tier half now has an install of 20 s of its own.
    ("install_upgrade_keeps_policy", 125),
    ("install_upgrade_keeps_tier", 115),
    ("net_flow_pid_reuse_not_misnamed", 110), // rc.6
    ("first_policy_load_that_hangs_is_in_the_log", 103),
    ("crash_is_said_by_the_next_daemon", 96), // rc.6
    ("seed_follows_a_growing_tree", 81),
    // fedora, run 46821373933.
    ("fim_offline_change_reported_at_start", 75),
    ("response_failed_fork_frees_storage", 70),
    ("install_bad_upgrade_uninstall", 66),   // rc.6
    ("hung_main_loop_ends_enforcement", 63), // rc.6
    ("fim_owned_hooks_attach", 60),
    ("kill_lineage_fork_bomb_no_survivors", 60),
    ("selfprot_tagged_denied", 53),
    ("guard_exec_cost_reported", 52),
    // The most a leg of run 46859849481 took.
    ("boot_assess_fallback", 51),
    ("denials_continue_during_slow_start", 51), // rc.6
    ("store_failed_at_start_recovers", 48),
    ("canary_quiet_under_ring_flood", 46),
    ("stop_while_the_decoder_hangs", 46), // rc.6
    ("fim_kf1_hook_corpus", 40),
    ("kill_lineage_clone_kinds", 39),
    // Up to 7,200 commands under an exec loop: al2023, for half of them.
    ("preempted_exec_is_recovered", 38),
    ("kill_at_the_cap_comes_at_once", 36), // rc.6
    ("canary_late_under_consumer_pause", 34),
    ("canary_round_trips", 34),
    ("fim_journal_bounded_while_busy", 34),
    ("cross_hook_balanced", 32),
    ("cross_hook_fallback_balanced", 32),
    ("scanner_worker_crash_is_unscanned", 32),
    ("connected_resolver_socket_stays_known", 31),
    ("fim_busy_file_is_still_judged", 31),
    ("policy_alert_survives_full_ring_tags_kept", 31),
    ("cross_hook_trampoline_starved_detected", 30),
    ("net_flow_names_program_before_exec", 30),
    ("policy_swap_no_gap", 30),
    ("alert_overflow_is_counted", 29),
    ("alerts_past_the_queue_room_are_counted", 29),
    ("bench_harness_smoke", 29),
    ("cross_hook_starved_detected", 29),
    ("denials_continue_during_slow_stop", 29),
    ("egress_alert_overflow_is_counted", 29),
    ("egress_alert_survives_full_ring", 29),
    ("policy_alert_survives_full_queue", 29),
    ("policy_deny_holds_in_full_ring", 29),
    ("cred_system_by_lineage", 28),
    ("egress_enforce_branch_is_gated", 27),
    ("response_idle_fork_cost_reported", 27),
    ("selfprot_untagged_recorded", 27),
    ("av_holder_kill_reaches_every_mount", 26),
    ("av_denied_file_opens_once_rules_are_readable", 25),
    ("crash_loop_backs_off", 25),
    // Five rounds of 600 processes. Estimate for the slower distros.
    ("exec_burst_recorded_or_counted", 25),
    ("net_tagged_connect_is_per_event", 25),
    ("policy_loads_past_map_capacity", 25),
    ("watchdog_resumes_frozen_daemon", 25),
];

/// The weight of a scenario [`SLOW`] does not list: about the median.
pub const DEFAULT_SECS: u32 = 10;

/// The shard-deal weight of the scenario called `name`.
pub fn weight(name: &str) -> u32 {
    SLOW.iter()
        .find(|(n, _)| *n == name)
        .map_or(DEFAULT_SECS, |(_, w)| *w)
}

/// [`shard`] with the weights given.
fn deal<'a>(
    scenarios: &'a [Scenario],
    distro: &str,
    s: Shard,
    weight: impl Fn(&str) -> u32,
) -> Vec<&'a Scenario> {
    let mut order: Vec<usize> = (0..scenarios.len())
        .filter(|&i| scenarios[i].applies_to(distro))
        .collect();
    // Stable: equal weights keep run order, which makes this round-robin.
    order.sort_by_key(|&i| std::cmp::Reverse(weight(scenarios[i].name)));
    let mut load = vec![0u32; s.n];
    let mut owner = vec![0; scenarios.len()]; // 0-based shard; skips stay 0
    for i in order {
        let k = (0..s.n).min_by_key(|&k| load[k]).unwrap_or(0);
        load[k] += weight(scenarios[i].name);
        owner[i] = k;
    }
    scenarios
        .iter()
        .zip(owner)
        .filter(|(_, k)| k + 1 == s.k)
        .map(|(sc, _)| sc)
        .collect()
}

/// What a guest prints when it is free, on a line of its own, to be told by
/// the host which scenario of [`queue_order`] to run (`--shard queue`): the
/// answer is a line with a number. `xtask/src/vmtest.rs` has the same text.
pub const NEXT: &str = "vmtest: next?";

/// The order in which the VMs of a leg take the scenarios: the heaviest
/// first, so that a long one never starts last, and those that do not apply
/// to `distro` at the end. With `held`, those that run without placeholders
/// ([`hold::BARE`]) before all others: the numbers a VM gets only rise, so it
/// puts its placeholders on once and has them on until its run ends. Every VM
/// of a leg runs the same binary, so a number means the same scenario in each.
fn queue_order<'a>(scenarios: &'a [Scenario], distro: &str, held: bool) -> Vec<&'a Scenario> {
    let mut order: Vec<&Scenario> = scenarios.iter().collect();
    order.sort_by_key(|s| {
        (
            !s.applies_to(distro),
            held && !hold::is_bare(s.name),
            std::cmp::Reverse(weight(s.name)),
        )
    });
    order
}

/// Puts the placeholders on ([`hold::hold`]).
pub type Hold<'a> = &'a mut dyn FnMut(&mut dyn Write) -> Result<hold::Held>;

/// Runs the scenario called `name` (or every scenario for `all`) on
/// `ctx.distro`, writing one line per scenario and the summary to `out`.
/// Returns the number of failures. Unknown scenario or distro names are
/// errors, so a typo never reads as "0 failed".
pub fn run(
    scenarios: &[Scenario],
    name: &str,
    ctx: &Ctx,
    out: &mut impl Write,
    clock: &mut dyn FnMut() -> Duration,
) -> Result<usize> {
    run_shard(
        &[("", scenarios)],
        name,
        Shard::WHOLE,
        None,
        ctx,
        out,
        clock,
    )
}

/// [`run`] limited to shard `s` of `all` (see [`shard`]) and, with `modules`,
/// to the scenarios of those modules of `groups` (see [`by_module`]); the
/// modules are chosen before the shard deal, so the shards split only what
/// runs. A module name `groups` lacks is an error. `clock` returns
/// monotonic time since an arbitrary origin; each scenario's line carries the
/// difference between two reads around it.
pub fn run_shard(
    groups: &[(&str, &[Scenario])],
    name: &str,
    shard_of: Shard,
    modules: Option<&[&str]>,
    ctx: &Ctx,
    out: &mut impl Write,
    clock: &mut dyn FnMut() -> Duration,
) -> Result<usize> {
    if name != "all" && shard_of != Shard::WHOLE {
        bail!("--shard needs scenario all, not {name:?}");
    }
    let scenarios = chosen(groups, name, modules, ctx)?;
    let selected: Vec<&Scenario> = if name == "all" {
        shard(&scenarios, &ctx.distro, shard_of)
    } else {
        scenarios.iter().filter(|s| s.name == name).collect()
    };
    if selected.is_empty() && name != "all" {
        let known: Vec<_> = scenarios.iter().map(|s| s.name).collect();
        bail!("unknown scenario {name:?}; expected one of {known:?} or all");
    }
    let mut selected = selected.into_iter();
    run_each(&mut |_| Ok(selected.next()), ctx, out, clock)
}

/// [`run_shard`] of `all` where the host deals while the leg runs: before each
/// scenario it asks on `out` ([`NEXT`]) and reads a number from `answers`, and
/// one past the end of [`queue_order`] ends the run. The host gives each number
/// once, so when every VM of a leg has ended well, every scenario ran once.
/// Without an answer the run is an error, never a short one that passes.
/// `hold` is called once, before the first scenario that is not in
/// [`hold::BARE`]; that it fails is an error too.
pub fn run_queue(
    groups: &[(&str, &[Scenario])],
    modules: Option<&[&str]>,
    mut hold: Option<Hold>,
    ctx: &Ctx,
    out: &mut impl Write,
    answers: &mut impl BufRead,
    clock: &mut dyn FnMut() -> Duration,
) -> Result<usize> {
    let scenarios = chosen(groups, "all", modules, ctx)?;
    let order = queue_order(&scenarios, &ctx.distro, hold.is_some());
    let mut held = None;
    let mut next = |out: &mut dyn Write| {
        writeln!(out, "{NEXT}")?;
        out.flush()?;
        let mut line = String::new();
        answers.read_line(&mut line)?;
        let i: usize = line
            .trim_end()
            .parse()
            .with_context(|| format!("the host's answer is not a number: {line:?}"))?;
        let next = order.get(i).copied();
        if next.is_some_and(|s| s.applies_to(&ctx.distro) && !hold::is_bare(s.name))
            && let Some(hold) = hold.take()
        {
            held = Some(hold(out)?);
        }
        Ok(next)
    };
    let failed = run_each(&mut next, ctx, out, clock);
    drop(held);
    failed
}

/// The scenarios that a run of `name` picks from: those of `modules`, without
/// [`BY_NAME_ONLY`] for `all`.
fn chosen(
    groups: &[(&str, &[Scenario])],
    name: &str,
    modules: Option<&[&str]>,
    ctx: &Ctx,
) -> Result<Vec<Scenario>> {
    let distro = ctx.distro.as_str();
    if !LEGS.contains(&distro) && distro != NIXOS {
        bail!("unknown distro {distro:?}; expected one of {LEGS:?} or {NIXOS:?}");
    }
    if name != "all" && modules.is_some() {
        bail!("--modules needs scenario all, not {name:?}");
    }
    let unknown = modules
        .into_iter()
        .flatten()
        .find(|m| !groups.iter().any(|(g, _)| g == *m));
    if let Some(bad) = unknown {
        let known: Vec<_> = groups.iter().map(|(g, _)| *g).collect();
        bail!("unknown module {bad:?}; expected one of {known:?}");
    }
    Ok(groups
        .iter()
        .filter(|(g, _)| modules.is_none_or(|m| m.contains(g)))
        .flat_map(|(_, s)| s.iter().copied())
        .filter(|s| name != "all" || !BY_NAME_ONLY.contains(&s.name))
        .collect())
}

/// Runs what `next` gives until it gives none, and writes the summary.
fn run_each<'a>(
    next: &mut dyn FnMut(&mut dyn Write) -> Result<Option<&'a Scenario>>,
    ctx: &Ctx,
    out: &mut impl Write,
    clock: &mut dyn FnMut() -> Duration,
) -> Result<usize> {
    let distro = ctx.distro.as_str();
    let (mut passed, mut failed, mut skipped) = (0, 0, 0);
    while let Some(s) = next(out)? {
        if !s.applies_to(distro) {
            skipped += 1;
            writeln!(out, "skip {}", s.name)?;
            continue;
        }
        // Flush so the scenario's own output lands after the lines before it.
        out.flush()?;
        let t0 = clock();
        let why = match catch_unwind(AssertUnwindSafe(|| (s.run)(ctx))) {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(format!("{e:#}")),
            Err(payload) => Some(format!("panicked: {}", panic_message(&*payload))),
        };
        let ms = clock().saturating_sub(t0).as_millis();
        match why {
            None => {
                passed += 1;
                writeln!(out, "ok {} ({ms} ms)", s.name)?;
            }
            Some(why) => {
                failed += 1;
                writeln!(out, "FAIL {} ({ms} ms): {why}", s.name)?;
            }
        }
    }
    write!(out, "vmtest {distro}: {passed} passed, {failed} failed")?;
    if skipped > 0 {
        write!(out, ", {skipped} skipped")?;
    }
    writeln!(out)?;
    out.flush()?;
    Ok(failed)
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s
    } else {
        "non-string panic payload"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(_: &Ctx) -> Result<()> {
        Ok(())
    }
    fn fails(_: &Ctx) -> Result<()> {
        bail!("expected 3, got 4")
    }
    fn panics(_: &Ctx) -> Result<()> {
        panic!("daemon binary missing")
    }

    fn fixtures() -> Vec<Scenario> {
        vec![
            Scenario {
                name: "a_ok",
                distros: &[],
                run: ok,
            },
            Scenario {
                name: "b_t2",
                distros: T2_LEGS,
                run: ok,
            },
            Scenario {
                name: "c_fails",
                distros: &[],
                run: fails,
            },
            Scenario {
                name: "d_panics",
                distros: &[],
                run: panics,
            },
            // In BY_NAME_ONLY: `all` leaves it out.
            Scenario {
                name: BY_NAME_ONLY[0],
                distros: &[],
                run: ok,
            },
        ]
    }

    #[test]
    fn all_leaves_out_by_name_only_scenarios() {
        let (r, out) = run_to_string("all", "fedora");
        assert_eq!(r.unwrap(), 2);
        assert!(!out.contains(BY_NAME_ONLY[0]), "{out}");
        let (r, out) = run_to_string(BY_NAME_ONLY[0], "fedora");
        assert_eq!(r.unwrap(), 0);
        assert_eq!(
            out,
            format!(
                "ok {} (0 ms)\nvmtest fedora: 1 passed, 0 failed\n",
                BY_NAME_ONLY[0]
            )
        );
    }

    #[test]
    fn by_name_only_scenarios_are_registered() {
        let names: Vec<_> = all().iter().map(|s| s.name).collect();
        for n in BY_NAME_ONLY {
            assert!(names.contains(n), "{n} is not a registered scenario");
        }
    }

    fn run_to_string(name: &str, distro: &str) -> (Result<usize>, String) {
        let mut out = Vec::new();
        let r = run(&fixtures(), name, &Ctx::new(distro), &mut out, &mut || {
            Duration::ZERO
        });
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn every_leg_is_either_t1_or_t2() {
        let expected: Vec<_> = LEGS
            .iter()
            .copied()
            .chain([NIXOS])
            .filter(|l| !T1_LEGS.contains(l))
            .collect();
        assert_eq!(T2_LEGS, expected);
        assert_eq!(T1_LEGS, ["ubuntu2404-nolsm"]);
        assert!(T1_LEGS.iter().all(|l| LEGS.contains(l)));
    }

    /// A scenario restricted to one tier runs on every leg of that tier, so a
    /// new leg is not left out of a hand-written list.
    #[test]
    fn t1_only_scenarios_run_on_every_t1_leg() {
        for s in all() {
            let on = |legs: &[&str]| legs.iter().filter(|l| s.applies_to(l)).count();
            if on(T2_LEGS) == 0 {
                assert_eq!(on(T1_LEGS), T1_LEGS.len(), "{}", s.name);
            }
        }
    }

    /// The scenarios that run on some of the Lima legs with BPF-LSM but not
    /// on all of them, each with its reason.
    const NOT_ON_EVERY_T2_LEG: &[(&str, &str)] = &[
        ("clock_step_keeps_alerts", "one leg shows it"),
        ("atomic_red_team_linux", "one leg shows it"),
        (
            "av_exec_load_anon_bounded",
            "minutes long; two legs show it",
        ),
        ("fim_default_watches_update_motd", "paths of some systems"),
        ("w1_open_cost_reported", "a cost, printed and not judged"),
        (
            "child_of_a_skipped_fork_keeps_its_rules",
            "needs Linux 7.0 or later",
        ),
        ("exec_check_is_no_exec", "needs Linux 6.14 or later"),
        (
            "opener_that_asks_whether_a_file_would_run",
            "needs Linux 6.14 or later",
        ),
        ("persist_repo_files_except_git", "needs git in the image"),
        ("opener_that_maps_its_data", "needs git in the image"),
        ("enable_bpf_lsm_ubuntu", "the one leg that is set up by it"),
        ("host_oom_spares_the_daemon", "fills the whole guest"),
        ("host_oom_restart_reported", "fills the whole guest"),
    ];

    /// A leg that is added later is missing from every hand-written list of
    /// legs, and a scenario it skips exits 0.
    #[test]
    fn t2_scenarios_run_on_every_t2_lima_leg_or_say_why_not() {
        let lima: Vec<_> = T2_LEGS.iter().filter(|l| **l != NIXOS).collect();
        let partial: Vec<_> = all()
            .iter()
            .filter(|s| {
                let on = lima.iter().filter(|l| s.applies_to(l)).count();
                0 < on && on < lima.len()
            })
            .map(|s| s.name)
            .collect();
        let excused = |n: &str| NOT_ON_EVERY_T2_LEG.iter().any(|(name, _)| *name == n);
        let silent: Vec<_> = partial.iter().filter(|n| !excused(n)).collect();
        assert!(silent.is_empty(), "skipped on some legs: {silent:?}");
        for (name, _) in NOT_ON_EVERY_T2_LEG {
            assert!(partial.contains(name), "{name} needs no reason");
        }
    }

    #[test]
    fn nixos_is_a_distro_but_not_a_lima_leg() {
        assert!(!LEGS.contains(&NIXOS));
        let (r, out) = run_to_string("all", NIXOS);
        assert_eq!(r.unwrap(), 2);
        assert!(out.contains("ok b_t2 (0 ms)\n"), "{out}");
        assert!(out.ends_with("vmtest nixos: 2 passed, 2 failed\n"), "{out}");
    }

    #[test]
    fn empty_distros_means_every_leg() {
        let s = Scenario {
            name: "x",
            distros: &[],
            run: ok,
        };
        assert!(LEGS.iter().all(|l| s.applies_to(l)));
        let t2 = Scenario {
            name: "y",
            distros: T2_LEGS,
            run: ok,
        };
        assert!(t2.applies_to("fedora"));
        assert!(!t2.applies_to("ubuntu2404-nolsm"));
    }

    #[test]
    fn run_all_reports_each_scenario_and_counts() {
        let (r, out) = run_to_string("all", "fedora");
        assert_eq!(r.unwrap(), 2);
        assert_eq!(
            out,
            "ok a_ok (0 ms)\nok b_t2 (0 ms)\nFAIL c_fails (0 ms): expected 3, got 4\n\
             FAIL d_panics (0 ms): panicked: daemon binary missing\n\
             vmtest fedora: 2 passed, 2 failed\n"
        );
    }

    #[test]
    fn run_skips_scenarios_not_for_this_leg() {
        let (r, out) = run_to_string("b_t2", "ubuntu2404-nolsm");
        assert_eq!(r.unwrap(), 0);
        assert_eq!(
            out,
            "skip b_t2\nvmtest ubuntu2404-nolsm: 0 passed, 0 failed, 1 skipped\n"
        );
    }

    #[test]
    fn run_one_scenario_by_name() {
        let (r, out) = run_to_string("a_ok", "alma9");
        assert_eq!(r.unwrap(), 0);
        assert_eq!(out, "ok a_ok (0 ms)\nvmtest alma9: 1 passed, 0 failed\n");
    }

    #[test]
    fn unknown_names_are_errors() {
        assert!(run_to_string("nope", "fedora").0.is_err());
        assert!(run_to_string("all", "ubuntu").0.is_err());
    }

    fn names(v: &[&Scenario]) -> Vec<&'static str> {
        v.iter().map(|s| s.name).collect()
    }

    fn every_distro() -> impl Iterator<Item = &'static str> {
        LEGS.iter().copied().chain([NIXOS])
    }

    #[test]
    fn one_shard_is_the_whole_run_in_order() {
        let all = all();
        let want: Vec<_> = all.iter().map(|s| s.name).collect();
        for d in every_distro() {
            assert_eq!(names(&shard(&all, d, Shard::WHOLE)), want, "{d}");
        }
    }

    #[test]
    fn shards_cover_every_scenario_exactly_once() {
        let all = all();
        let mut want: Vec<_> = all.iter().map(|s| s.name).collect();
        want.sort_unstable();
        for d in every_distro() {
            for n in 1..=5 {
                let mut got: Vec<_> = (1..=n)
                    .flat_map(|k| names(&shard(&all, d, Shard { k, n })))
                    .collect();
                got.sort_unstable();
                assert_eq!(got, want, "{d} n={n}");
            }
        }
    }

    #[test]
    fn shards_are_disjoint() {
        let all = all();
        for d in every_distro() {
            for n in 2..=4 {
                let parts: Vec<_> = (1..=n)
                    .map(|k| names(&shard(&all, d, Shard { k, n })))
                    .collect();
                for (i, a) in parts.iter().enumerate() {
                    assert!(!a.is_empty(), "{d} {}/{n} is empty", i + 1);
                    for b in &parts[i + 1..] {
                        assert!(a.iter().all(|x| !b.contains(x)), "{d} n={n}");
                    }
                }
            }
        }
    }

    #[test]
    fn sharding_is_deterministic_and_keeps_run_order() {
        let all = all();
        let pos = |name: &str| all.iter().position(|s| s.name == name).unwrap();
        for d in every_distro() {
            for k in 1..=3 {
                let s = Shard { k, n: 3 };
                let a = names(&shard(&all, d, s));
                assert_eq!(a, names(&shard(&super::all(), d, s)), "{d} {k}/3");
                let idx: Vec<_> = a.iter().map(|n| pos(n)).collect();
                assert!(idx.is_sorted(), "{d} {k}/3 out of run order");
            }
        }
    }

    #[test]
    fn skips_go_to_shard_one_and_loads_differ_by_at_most_the_heaviest() {
        let all = all();
        let heaviest = all.iter().map(|s| weight(s.name)).max().unwrap();
        for d in every_distro() {
            for n in 2..=4 {
                let loads: Vec<u32> = (1..=n)
                    .map(|k| {
                        let part = shard(&all, d, Shard { k, n });
                        let skipped = part.iter().filter(|s| !s.applies_to(d)).count();
                        if k > 1 {
                            assert_eq!(skipped, 0, "{d} {k}/{n} holds a skip");
                        }
                        part.iter()
                            .filter(|s| s.applies_to(d))
                            .map(|s| weight(s.name))
                            .sum()
                    })
                    .collect();
                let (lo, hi) = (loads.iter().min().unwrap(), loads.iter().max().unwrap());
                assert!(hi - lo <= heaviest, "{d} n={n}: {loads:?}");
            }
        }
    }

    #[test]
    fn heavy_scenarios_are_spread_before_light_ones() {
        // Round-robin would deal h1 l2 h3 | l1 h2 (loads 21 | 11). Weighted,
        // heaviest first to the lightest shard (ties to the lowest):
        // h1 -> 1, h2 -> 2, h3 -> 1, l1 -> 2, l2 -> 2 (loads 20 | 12), and
        // each shard still runs its share in run order.
        let s = [
            named("h1"),
            named("l1"),
            named("l2"),
            named("h2"),
            named("h3"),
        ];
        let w = |n: &str| if n.starts_with('h') { 10 } else { 1 };
        let part = |k| names(&deal(&s, "fedora", Shard { k, n: 2 }, w));
        assert_eq!(part(1), ["h1", "h3"]);
        assert_eq!(part(2), ["l1", "l2", "h2"]);
    }

    #[test]
    fn slow_table_names_are_registered_scenarios() {
        let all: Vec<_> = all().iter().map(|s| s.name).collect();
        for (name, secs) in SLOW {
            assert!(all.contains(name), "SLOW lists unknown scenario {name:?}");
            assert!(*secs > DEFAULT_SECS, "{name}: {secs} s is not slow");
        }
        assert!(!SLOW.is_empty());
    }

    #[test]
    fn shard_spec_parsing() {
        for (s, k, n) in [("1/1", 1, 1), ("1/2", 1, 2), ("2/2", 2, 2), ("3/7", 3, 7)] {
            assert_eq!(s.parse::<Shard>().unwrap(), Shard { k, n }, "{s}");
        }
        for bad in [
            "", "1", "0/2", "3/2", "1/0", "0/0", "a/b", "1/2/3", " 1/2", "-1/2", "1/+2",
        ] {
            assert!(bad.parse::<Shard>().is_err(), "{bad:?} should fail");
        }
    }

    fn run_shard_to_string(name: &str, distro: &str, s: Shard) -> (Result<usize>, String) {
        let mut out = Vec::new();
        let r = run_shard(
            &[("fx", &fixtures())],
            name,
            s,
            None,
            &Ctx::new(distro),
            &mut out,
            &mut || Duration::ZERO,
        );
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn run_shard_prints_elapsed_ms() {
        let fx = vec![
            Scenario {
                name: "a",
                distros: &[],
                run: ok,
            },
            Scenario {
                name: "b",
                distros: &[],
                run: ok,
            },
            Scenario {
                name: "c",
                distros: &[],
                run: |_| bail!("boom"),
            },
        ];
        let mut ticks = [0u64, 1500, 1500, 1750, 1750, 2000]
            .into_iter()
            .map(Duration::from_millis);
        let mut out = Vec::new();
        let r = run_shard(
            &[("fx", &fx)],
            "all",
            Shard::WHOLE,
            None,
            &Ctx::new("fedora"),
            &mut out,
            &mut || ticks.next().unwrap(),
        );
        assert_eq!(r.unwrap(), 1);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("ok a (1500 ms)\n"), "{out}");
        assert!(out.contains("ok b (250 ms)\n"), "{out}");
        assert!(out.contains("FAIL c (250 ms): boom\n"), "{out}");
    }

    #[test]
    fn a_shard_runs_and_counts_only_its_scenarios() {
        let (r, out) = run_shard_to_string("all", "fedora", Shard { k: 1, n: 2 });
        assert_eq!(r.unwrap(), 1);
        assert_eq!(
            out,
            "ok a_ok (0 ms)\nFAIL c_fails (0 ms): expected 3, got 4\nvmtest fedora: 1 passed, 1 failed\n"
        );
        let (r, out) = run_shard_to_string("all", "fedora", Shard { k: 2, n: 2 });
        assert_eq!(r.unwrap(), 1);
        assert_eq!(
            out,
            "ok b_t2 (0 ms)\nFAIL d_panics (0 ms): panicked: daemon binary missing\n\
             vmtest fedora: 1 passed, 1 failed\n"
        );
        // b_t2 does not apply on nolsm: its skip line is shard 1's, and the
        // three that run are dealt a, d | c.
        let (_, out) = run_shard_to_string("all", "ubuntu2404-nolsm", Shard { k: 1, n: 2 });
        assert_eq!(
            out,
            "ok a_ok (0 ms)\nskip b_t2\nFAIL d_panics (0 ms): panicked: daemon binary missing\n\
             vmtest ubuntu2404-nolsm: 1 passed, 1 failed, 1 skipped\n"
        );
        let (_, out) = run_shard_to_string("all", "ubuntu2404-nolsm", Shard { k: 2, n: 2 });
        assert_eq!(
            out,
            "FAIL c_fails (0 ms): expected 3, got 4\nvmtest ubuntu2404-nolsm: 0 passed, 1 failed\n"
        );
    }

    #[test]
    fn only_all_can_be_sharded() {
        let (r, _) = run_shard_to_string("a_ok", "fedora", Shard { k: 1, n: 2 });
        assert!(r.unwrap_err().to_string().contains("--shard"));
        let (r, out) = run_shard_to_string("a_ok", "fedora", Shard::WHOLE);
        assert_eq!(r.unwrap(), 0);
        assert_eq!(out, "ok a_ok (0 ms)\nvmtest fedora: 1 passed, 0 failed\n");
    }

    fn named(name: &'static str) -> Scenario {
        Scenario {
            name,
            distros: &[],
            run: ok,
        }
    }

    /// The VMs of a leg one after another, each with these answers.
    fn run_queue_to_string(distro: &str, answers: &str) -> (Result<usize>, String) {
        let fx = fixtures();
        let mut out = Vec::new();
        let r = run_queue(
            &[("fx", &fx)],
            None,
            None,
            &Ctx::new(distro),
            &mut out,
            &mut answers.as_bytes(),
            &mut || Duration::ZERO,
        );
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn a_guest_runs_what_the_host_deals_it() {
        let (r, out) = run_queue_to_string("fedora", "3\n0\n4\n");
        assert_eq!(r.unwrap(), 1);
        assert_eq!(
            out,
            "vmtest: next?\nFAIL d_panics (0 ms): panicked: daemon binary missing\n\
             vmtest: next?\nok a_ok (0 ms)\nvmtest: next?\n\
             vmtest fedora: 1 passed, 1 failed\n"
        );
        // Nothing was left for it.
        let (r, out) = run_queue_to_string("fedora", "9\n");
        assert_eq!(r.unwrap(), 0);
        assert_eq!(out, "vmtest: next?\nvmtest fedora: 0 passed, 0 failed\n");
    }

    #[test]
    fn a_guest_without_an_answer_does_not_pass() {
        for answers in ["", "0\n", "0\n\n", "one\n", "-1\n"] {
            let (r, _) = run_queue_to_string("fedora", answers);
            assert!(r.is_err(), "{answers:?}");
        }
    }

    #[test]
    fn the_queue_holds_every_scenario_once_heaviest_first_and_skips_last() {
        let all = all();
        for distro in LEGS {
            let order = queue_order(&all, distro, false);
            let names: std::collections::BTreeSet<_> = order.iter().map(|s| s.name).collect();
            assert_eq!((order.len(), names.len()), (all.len(), all.len()));
            let applies = order.iter().filter(|s| s.applies_to(distro)).count();
            assert!(order[..applies].iter().all(|s| s.applies_to(distro)));
            assert!(order[..applies].is_sorted_by_key(|s| std::cmp::Reverse(weight(s.name))));
        }
    }

    #[test]
    fn with_placeholders_the_bare_scenarios_come_first() {
        let all = all();
        for distro in LEGS {
            let order = queue_order(&all, distro, true);
            assert_eq!(order.len(), all.len());
            let applies = order.iter().filter(|s| s.applies_to(distro)).count();
            assert!(order[..applies].iter().all(|s| s.applies_to(distro)));
            let bare = order.iter().take_while(|s| hold::is_bare(s.name)).count();
            assert!(bare > 0);
            for part in [&order[..bare], &order[bare..applies]] {
                assert!(part.is_sorted_by_key(|s| std::cmp::Reverse(weight(s.name))));
            }
            let late = order[bare..applies].iter().find(|s| hold::is_bare(s.name));
            assert!(late.is_none(), "{:?}", late.map(|s| s.name));
        }
    }

    #[test]
    fn a_guest_puts_its_placeholders_on_once_before_the_first_scenario_for_them() {
        let bare = named(hold::BARE[0].1[0]);
        let t2 = Scenario {
            distros: T2_LEGS,
            ..named("t2")
        };
        let fx = [named("a"), t2, bare, named("b")];
        let run = |distro: &str, answers: &str, holds: bool| {
            let (mut out, mut held) = (Vec::new(), 0);
            let mut hold = |out: &mut dyn Write| {
                held += 1;
                writeln!(out, "held")?;
                if holds {
                    Ok(hold::Held::none())
                } else {
                    bail!("no function could be held")
                }
            };
            let r = run_queue(
                &[("fx", &fx)],
                None,
                Some(&mut hold),
                &Ctx::new(distro),
                &mut out,
                &mut answers.as_bytes(),
                &mut || Duration::ZERO,
            );
            let out = String::from_utf8(out).unwrap();
            let lines = out
                .lines()
                .filter(|l| *l != NEXT && !l.starts_with("vmtest "));
            let lines: Vec<String> = lines.map(|l| l.replace(" (0 ms)", "")).collect();
            (r, lines.join(","), held)
        };
        let first = format!("ok {}", bare.name);
        let (r, out, held) = run("fedora", "0\n1\n2\n3\n4\n", true);
        assert_eq!((r.unwrap(), held), (0, 1));
        assert_eq!(out, format!("{first},held,ok a,ok t2,ok b"));
        // Another guest took the rest, or the rest does not run here.
        let (r, out, held) = run("fedora", "0\n4\n", true);
        assert_eq!((r.unwrap(), out, held), (0, first.clone(), 0));
        let (r, out, held) = run("ubuntu2404-nolsm", "0\n3\n4\n", true);
        assert_eq!((r.unwrap(), held), (0, 0));
        assert_eq!(out, format!("{first},skip t2"));
        // It does not go on without them.
        let (r, out, _) = run("fedora", "0\n1\n2\n", false);
        assert!(r.is_err());
        assert_eq!(out, format!("{first},held"));
    }

    /// Two modules of three scenarios each.
    fn two_modules() -> [(&'static str, Vec<Scenario>); 2] {
        [
            ("m1", vec![named("a1"), named("a2"), named("a3")]),
            ("m2", vec![named("b1"), named("b2"), named("b3")]),
        ]
    }

    fn run_modules(modules: Option<&[&str]>, k: usize) -> (Result<usize>, String) {
        let owned = two_modules();
        let groups: Vec<(&str, &[Scenario])> =
            owned.iter().map(|(m, v)| (*m, v.as_slice())).collect();
        let mut out = Vec::new();
        let r = run_shard(
            &groups,
            "all",
            Shard { k, n: 2 },
            modules,
            &Ctx::new("fedora"),
            &mut out,
            &mut || Duration::ZERO,
        );
        (r, String::from_utf8(out).unwrap())
    }

    #[test]
    fn run_shard_filters_modules_before_dealing() {
        // m1 alone, dealt over two shards: a1 a3 | a2 (not b-anything).
        let (r, out) = run_modules(Some(&["m1"]), 1);
        assert_eq!(r.unwrap(), 0);
        assert_eq!(
            out,
            "ok a1 (0 ms)\nok a3 (0 ms)\nvmtest fedora: 2 passed, 0 failed\n"
        );
        let (_, out) = run_modules(Some(&["m1"]), 2);
        assert_eq!(out, "ok a2 (0 ms)\nvmtest fedora: 1 passed, 0 failed\n");
        // No filter: all six, dealt 3 + 3.
        let (_, out) = run_modules(None, 1);
        assert_eq!(
            out,
            "ok a1 (0 ms)\nok a3 (0 ms)\nok b2 (0 ms)\nvmtest fedora: 3 passed, 0 failed\n"
        );
    }

    #[test]
    fn an_unknown_module_is_an_error_not_an_empty_run() {
        let (r, _) = run_modules(Some(&["m1", "m3"]), 1);
        let e = r.unwrap_err().to_string();
        assert!(e.contains("m3") && e.contains("m1"), "{e}");
    }

    #[test]
    fn by_module_concatenates_to_all_and_matches_the_claims() {
        let flat: Vec<_> = by_module()
            .iter()
            .flat_map(|(_, s)| s.iter())
            .map(|s| s.name)
            .collect();
        let all: Vec<_> = all().iter().map(|s| s.name).collect();
        assert_eq!(flat, all);
        let modules: Vec<_> = by_module().iter().map(|(m, _)| *m).collect();
        let claimed: Vec<_> = claims::CLAIMS.iter().map(|(m, _)| *m).collect();
        assert_eq!(modules, claimed);
    }

    #[test]
    fn registry_names_are_unique_and_include_smoke() {
        let names: Vec<_> = all().iter().map(|s| s.name).collect();
        let mut dedup = names.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(names.len(), dedup.len());
        assert!(names.contains(&"smoke"));
    }
}
