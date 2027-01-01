//! Which scenario modules a changed file can affect (`cargo xtask vmtest
//! --changed`).
//!
//! This file has no `crate::` imports on purpose: `xtask` includes it with
//! `#[path]`, so the host tool needs no dependency on the harness crate (aya,
//! the daemon) to pick the modules.
//!
//! Over-running is fine, under-running is not. A path counts as "shared"
//! (every scenario runs) when it is in [`RUN_ALL`], and as "unclaimed" (every
//! scenario runs) when no [`CLAIMS`] entry covers it. A path is only given
//! to a single module when that module's scenarios are the only ones that
//! start the code behind it: `fim`, `av` and `sigma` are off unless their
//! own scenarios enable them (`fim_enabled`, `av_enabled` and
//! `sigma_rules_dir` default to off, and `ctx.rs` forces `fim_enabled =
//! false`). The flow tracker (`net_*.rs`) is on by default, so it is shared.

/// Module name (as `scenarios::by_module` names it, in the same order) to
/// the path prefixes whose change can affect that module's scenarios. A
/// prefix ending in `/` is a directory. A path may be claimed by several
/// modules, and every claiming module runs. A claim that is also in
/// [`RUN_ALL`] never narrows the selection (`RUN_ALL` wins); it is listed
/// so a module still names its own file.
pub const CLAIMS: &[(&str, &[&str])] = &[
    ("smoke", &["crates/trueroot-vmtest/src/scenarios/smoke.rs"]),
    (
        "loader",
        &["crates/trueroot-vmtest/src/scenarios/loader.rs"],
    ),
    (
        "lineage",
        &["crates/trueroot-vmtest/src/scenarios/lineage.rs"],
    ),
    // `seed.rs` and `prevention.rs` import helpers from each other; `seed.rs`
    // also from `web.rs` and `prevention/daemon.rs`.
    (
        "seed",
        &[
            "crates/trueroot-vmtest/src/scenarios/seed.rs",
            "crates/trueroot-vmtest/src/scenarios/prevention.rs",
            "crates/trueroot-vmtest/src/fork_chain.rs",
            "crates/trueroot-vmtest/src/scenarios/web.rs",
            "crates/trueroot-vmtest/src/scenarios/prevention/daemon.rs",
        ],
    ),
    (
        "coverage",
        &[
            "crates/trueroot-vmtest/src/scenarios/coverage.rs",
            "crates/trueroot-vmtest/src/scenarios/coverage/",
            "crates/trueroot-vmtest/src/exec_check.rs",
            "crates/trueroot-vmtest/src/exec_preempt.rs",
            "crates/trueroot-vmtest/src/ring.rs",
        ],
    ),
    // `trueroot plan` runs only in the two `plan_` scenarios.
    (
        "policy",
        &[
            "crates/trueroot-vmtest/src/scenarios/policy.rs",
            "crates/trueroot/src/cli/plan.rs",
            "crates/trueroot/src/replay.rs",
            "crates/trueroot/src/watched.rs",
        ],
    ),
    // `ecs.rs` and `clock.rs` import helpers from `failure.rs`, so they claim it too.
    (
        "failure",
        &["crates/trueroot-vmtest/src/scenarios/failure.rs"],
    ),
    (
        "ecs",
        &[
            "crates/trueroot-vmtest/src/scenarios/ecs.rs",
            "crates/trueroot-vmtest/src/scenarios/failure.rs",
        ],
    ),
    (
        "clock",
        &[
            "crates/trueroot-vmtest/src/scenarios/clock.rs",
            "crates/trueroot-vmtest/src/scenarios/failure.rs",
        ],
    ),
    // The detection thread only runs when `sigma_rules_dir` is set.
    (
        "sigma",
        &[
            "crates/trueroot-vmtest/src/scenarios/sigma.rs",
            "crates/trueroot/src/detect/",
            "crates/trueroot/src/cli/sigma.rs",
            "crates/trueroot/assets/sigma/linpeas/",
        ],
    ),
    // Runs attacks against every shipped Sigma pack.
    (
        "atomic",
        &[
            "crates/trueroot-vmtest/src/scenarios/atomic.rs",
            "crates/trueroot/assets/sigma/",
        ],
    ),
    // The AV manager only runs when `av_enabled` is set.
    (
        "av",
        &[
            "crates/trueroot-vmtest/src/scenarios/av.rs",
            "crates/trueroot/src/av/",
            "crates/trueroot/src/cli/sigs.rs",
            "crates/trueroot/src/cli/quarantine.rs",
        ],
    ),
    // File integrity only runs when `fim_enabled` is set.
    (
        "fim",
        &[
            "crates/trueroot-vmtest/src/scenarios/fim.rs",
            "crates/trueroot-vmtest/src/scenarios/fim/",
            "crates/trueroot-vmtest/src/fim_op.rs",
            "crates/trueroot/src/fim/",
            "crates/trueroot/src/cli/fim.rs",
        ],
    ),
    ("net", &["crates/trueroot-vmtest/src/scenarios/net.rs"]),
    // `net_dns.rs` imports `net_flows.rs`, `net_egress.rs` imports both, and
    // all three start the `net-client` helper (`netclient.rs`).
    (
        "net_flows",
        &[
            "crates/trueroot-vmtest/src/scenarios/net_flows.rs",
            "crates/trueroot-vmtest/src/netclient.rs",
        ],
    ),
    (
        "net_dns",
        &[
            "crates/trueroot-vmtest/src/scenarios/net_dns.rs",
            "crates/trueroot-vmtest/src/scenarios/net_flows.rs",
            "crates/trueroot-vmtest/src/netclient.rs",
        ],
    ),
    (
        "net_egress",
        &[
            "crates/trueroot-vmtest/src/scenarios/net_egress.rs",
            "crates/trueroot-vmtest/src/scenarios/net_dns.rs",
            "crates/trueroot-vmtest/src/scenarios/net_flows.rs",
            "crates/trueroot-vmtest/src/netclient.rs",
        ],
    ),
    (
        "prevention",
        &[
            "crates/trueroot-vmtest/src/scenarios/prevention.rs",
            "crates/trueroot-vmtest/src/scenarios/prevention/",
            "crates/trueroot-vmtest/src/scenarios/seed.rs",
            "crates/trueroot-vmtest/src/suffix_race.rs",
            // `child_of_a_skipped_fork_keeps_its_rules` uses these three.
            "crates/trueroot-vmtest/src/fork_try.rs",
            "crates/trueroot-vmtest/src/scenarios/net_egress.rs",
            "crates/trueroot-vmtest/src/scenarios/response.rs",
            // `alive`, which `response.rs` uses too.
            "crates/trueroot-vmtest/src/bench/arms.rs",
            // `selfprot_own_ids_after_restarts` runs its profile and packs.
            "crates/trueroot-vmtest/src/scenarios/server_profile.rs",
            "packaging/profiles/server.toml",
        ],
    ),
    // `gaps.rs` uses the tree, policy and helpers of `prevention.rs`.
    (
        "gaps",
        &[
            "crates/trueroot-vmtest/src/scenarios/prevention/gaps.rs",
            "crates/trueroot-vmtest/src/scenarios/prevention.rs",
            "crates/trueroot-vmtest/src/gap_op.rs",
        ],
    ),
    // `opener.rs` uses the tree, policy and helpers of `prevention.rs`.
    (
        "opener",
        &[
            "crates/trueroot-vmtest/src/scenarios/prevention/opener.rs",
            "crates/trueroot-vmtest/src/scenarios/prevention/fakes.rs",
            "crates/trueroot-vmtest/src/scenarios/prevention.rs",
            "crates/trueroot-vmtest/src/exe_swap.rs",
        ],
    ),
    // The web scenarios start the `webd` fixture and install the web pack.
    (
        "response",
        &[
            "crates/trueroot-vmtest/src/scenarios/response.rs",
            "crates/trueroot-vmtest/src/bomb.rs",
            "crates/trueroot-vmtest/src/bench/arms.rs",
            "crates/trueroot/src/cli/response.rs",
        ],
    ),
    (
        "web",
        &[
            "crates/trueroot-vmtest/src/scenarios/web.rs",
            "crates/trueroot-vmtest/src/webd.rs",
            "crates/trueroot/assets/sigma/web/",
        ],
    ),
    // The only scenario that runs the shipped units and scripts.
    (
        "install",
        &[
            "crates/trueroot-vmtest/src/scenarios/install.rs",
            "packaging/",
        ],
    ),
    // The only scenarios that run two releases' own archives.
    (
        "install_upgrade",
        &[
            "crates/trueroot-vmtest/src/scenarios/install/",
            "packaging/",
        ],
    ),
    // Starts the daemon from the profile with every pack installed.
    (
        "server_profile",
        &[
            "crates/trueroot-vmtest/src/scenarios/server_profile.rs",
            "packaging/profiles/",
            "crates/trueroot/assets/sigma/",
        ],
    ),
    // The classes it tests are in the shipped policy, which every scenario
    // loads.
    (
        "kernel_settings",
        &["crates/trueroot-vmtest/src/scenarios/kernel_settings.rs"],
    ),
    (
        "bundle",
        &[
            "crates/trueroot-vmtest/src/scenarios/bundle.rs",
            "crates/trueroot/src/cli/bundle.rs",
            "crates/trueroot/src/cli/bundle/",
        ],
    ),
    (
        "bench",
        &[
            "crates/trueroot-vmtest/src/scenarios/bench.rs",
            "crates/trueroot-vmtest/src/bench/",
        ],
    ),
    (
        "memory",
        &["crates/trueroot-vmtest/src/scenarios/memory.rs"],
    ),
    (
        "data_rollback",
        &["crates/trueroot-vmtest/src/scenarios/data_rollback.rs"],
    ),
];

/// Paths whose change runs every scenario: code every scenario starts (the
/// eBPF programs, the daemon core and everything it runs unconditionally),
/// the harness core, scenario files other modules import, and the build and
/// VM inputs. A prefix ending in `/` is a directory.
pub const RUN_ALL: &[&str] = &[
    "crates/trueroot-ebpf/",
    "crates/trueroot-common/",
    "crates/trueroot-events/",
    "crates/trueroot-policy/",
    "crates/trueroot/src/daemon.rs",
    "crates/trueroot/src/main.rs",
    "crates/trueroot/src/lib.rs",
    "crates/trueroot/src/config.rs",
    "crates/trueroot/src/response/",
    // The rest of the daemon: each of these runs in every scenario's daemon
    // (event pipeline, sinks, status, loader, maps, the always-on flow
    // tracker) or is called from `daemon.rs`.
    // Every daemon start writes `AV_CONFIG` and, where the `av` hook
    // attached, takes the deny table, with the antivirus on or off.
    "crates/trueroot/src/av/kernel.rs",
    "crates/trueroot/src/boot_assess.rs",
    "crates/trueroot/src/btf.rs",
    "crates/trueroot/src/canary.rs",
    "crates/trueroot/src/catalogue.rs",
    "crates/trueroot/src/catalogue/gather.rs",
    "crates/trueroot/src/cgroup.rs",
    "crates/trueroot/src/clock.rs",
    "crates/trueroot/src/coverage.rs",
    "crates/trueroot/src/decode.rs",
    "crates/trueroot/src/ebpf_obj.rs",
    "crates/trueroot/src/ecs_chunks.rs",
    "crates/trueroot/src/entity.rs",
    "crates/trueroot/src/forward.rs",
    "crates/trueroot/src/heartbeat.rs",
    "crates/trueroot/src/helper.rs",
    "crates/trueroot/src/host_files.rs",
    "crates/trueroot/src/identity.rs",
    "crates/trueroot/src/integrity.rs",
    "crates/trueroot/src/kallsyms.rs",
    "crates/trueroot/src/kernel_fix.rs",
    "crates/trueroot/src/kernel_maps.rs",
    "crates/trueroot/src/loader.rs",
    "crates/trueroot/src/net_flows.rs",
    "crates/trueroot/src/net_names.rs",
    "crates/trueroot/src/net_resolvers.rs",
    "crates/trueroot/src/net_stats.rs",
    "crates/trueroot/src/pipeline.rs",
    "crates/trueroot/src/policy_maps.rs",
    "crates/trueroot/src/probe.rs",
    "crates/trueroot/src/procfs.rs",
    "crates/trueroot/src/procfs/",
    "crates/trueroot/src/queue_loss.rs",
    "crates/trueroot/src/redact.rs",
    "crates/trueroot/src/resources.rs",
    "crates/trueroot/src/ring_merge.rs",
    "crates/trueroot/src/ring_seq.rs",
    "crates/trueroot/src/secure.rs",
    "crates/trueroot/src/seed.rs",
    "crates/trueroot/src/seed/",
    "crates/trueroot/src/self_ids.rs",
    "crates/trueroot/src/sink.rs",
    "crates/trueroot/src/sink_queue.rs",
    "crates/trueroot/src/side.rs",
    "crates/trueroot/src/status.rs",
    "crates/trueroot/src/store.rs",
    "crates/trueroot/src/task_storage.rs",
    "crates/trueroot/src/token_bucket.rs",
    "crates/trueroot/src/watchdog.rs",
    "crates/trueroot/src/xcheck.rs",
    "crates/trueroot/src/cli/coverage.rs",
    "crates/trueroot/src/cli/enable_lsm.rs",
    "crates/trueroot/src/cli/enforce.rs",
    "crates/trueroot/src/cli/explain.rs",
    "crates/trueroot/src/cli/mod.rs",
    "crates/trueroot/src/cli/policy.rs",
    "crates/trueroot/src/cli/status.rs",
    // The harness core, and the scenario files other modules import.
    "crates/trueroot-vmtest/src/ctx.rs",
    "crates/trueroot-vmtest/src/hold.rs",
    "crates/trueroot-vmtest/src/lib.rs",
    "crates/trueroot-vmtest/src/main.rs",
    "crates/trueroot-vmtest/src/soak.rs",
    "crates/trueroot-vmtest/src/scenarios/mod.rs",
    "crates/trueroot-vmtest/src/scenarios/claims.rs",
    "crates/trueroot-vmtest/src/scenarios/lineage.rs",
    "crates/trueroot-vmtest/src/scenarios/loader.rs",
    "crates/trueroot-vmtest/src/scenarios/policy.rs",
    "crates/trueroot-vmtest/src/scenarios/coverage.rs",
    "crates/trueroot-vmtest/src/scenarios/net.rs",
    "crates/trueroot-vmtest/src/scenarios/av.rs",
    "vm/",
    "nix/",
    "xtask/",
    "flake.nix",
    "flake.lock",
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain.toml",
    ".github/workflows/ci.yml",
];

/// Paths that cannot change what a scenario does: dropped before selection.
pub const IGNORED: &[&str] = &["docs/", "LICENSE-", "NOTICE", ".claude/"];

/// What a changed-file list selects.
#[derive(Debug, PartialEq, Eq)]
pub enum Selection {
    /// Run every scenario; the text says why.
    All(String),
    /// Run these modules (in `by_module` order); empty means nothing to run.
    Modules(Vec<&'static str>),
}

fn under(path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| path.starts_with(p))
}

/// True when `path` is in [`RUN_ALL`] or in some module's claim.
pub fn covered(path: &str) -> bool {
    under(path, RUN_ALL) || CLAIMS.iter().any(|(_, c)| under(path, c))
}

/// The modules to run for `changed` (repo-relative, `/`-separated paths; a
/// rename lists both its old and new path). Ignored paths are dropped, the
/// first shared or unclaimed path selects everything, and the rest select
/// every module that claims one of them.
pub fn select(changed: &[&str]) -> Selection {
    let mut hit = vec![false; CLAIMS.len()];
    for &path in changed {
        if path.is_empty() || under(path, IGNORED) {
            continue;
        }
        if under(path, RUN_ALL) {
            return Selection::All(format!("{path} is shared"));
        }
        let mut claimed = false;
        for (i, (_, prefixes)) in CLAIMS.iter().enumerate() {
            if under(path, prefixes) {
                hit[i] = true;
                claimed = true;
            }
        }
        if !claimed {
            return Selection::All(format!("{path} is unclaimed"));
        }
    }
    Selection::Modules(
        CLAIMS
            .iter()
            .zip(hit)
            .filter_map(|((m, _), h)| h.then_some(*m))
            .collect(),
    )
}

/// The paths in `changed` that make `module` run (why it was selected).
pub fn claiming_paths<'a>(module: &str, changed: &[&'a str]) -> Vec<&'a str> {
    let Some((_, prefixes)) = CLAIMS.iter().find(|(m, _)| *m == module) else {
        return Vec::new();
    };
    changed
        .iter()
        .copied()
        .filter(|p| !under(p, IGNORED) && under(p, prefixes))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn docs_only_selects_nothing() {
        let got = select(&["docs/failure-table.md", ".claude/settings.json", "NOTICE"]);
        assert_eq!(got, Selection::Modules(vec![]));
        assert_eq!(select(&[]), Selection::Modules(vec![]));
    }

    #[test]
    fn fim_source_selects_fim() {
        assert_eq!(
            select(&["crates/trueroot/src/fim/scan.rs"]),
            Selection::Modules(vec!["fim"])
        );
    }

    #[test]
    fn ebpf_change_runs_all() {
        assert_eq!(
            select(&["docs/x.md", "crates/trueroot-ebpf/src/exec.rs"]),
            Selection::All("crates/trueroot-ebpf/src/exec.rs is shared".into())
        );
    }

    #[test]
    fn unclaimed_new_file_runs_all() {
        assert_eq!(
            select(&["crates/trueroot/src/new_thing.rs"]),
            Selection::All("crates/trueroot/src/new_thing.rs is unclaimed".into())
        );
    }

    #[test]
    fn rename_counts_both_paths() {
        // `git diff --no-renames` lists the old and the new path.
        assert_eq!(
            select(&[
                "crates/trueroot/src/av/old.rs",
                "crates/trueroot/src/fim/new.rs"
            ]),
            Selection::Modules(vec!["av", "fim"])
        );
    }

    #[test]
    fn a_file_claimed_by_several_modules_selects_all_in_run_order() {
        assert_eq!(
            select(&["crates/trueroot-vmtest/src/scenarios/failure.rs"]),
            Selection::Modules(vec!["failure", "ecs", "clock"])
        );
    }

    #[test]
    fn root_files_that_nothing_claims_run_all() {
        for p in ["deny.toml", ".cargo/config.toml", "scripts/x.sh"] {
            assert!(matches!(select(&[p]), Selection::All(_)), "{p}");
        }
    }

    #[test]
    fn claiming_paths_names_the_reason() {
        let changed = [
            "crates/trueroot/src/fim/a.rs",
            "docs/x.md",
            "crates/trueroot/src/av/b.rs",
        ];
        assert_eq!(
            claiming_paths("fim", &changed),
            ["crates/trueroot/src/fim/a.rs"]
        );
        assert!(claiming_paths("loader", &changed).is_empty());
    }

    fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                rs_files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }

    #[test]
    fn every_source_file_is_claimed() {
        // `CARGO_MANIFEST_DIR` is `crates/trueroot-vmtest` here and `xtask`
        // when xtask includes this file; the repo root is the nearest
        // ancestor with a `crates/` directory.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .find(|a| a.join("crates").is_dir())
            .expect("repo root");
        let mut files = Vec::new();
        for krate in std::fs::read_dir(root.join("crates")).unwrap() {
            let src = krate.unwrap().path().join("src");
            if src.is_dir() {
                rs_files(&src, &mut files);
            }
        }
        assert!(files.len() > 100, "found only {} files", files.len());
        let missing: Vec<String> = files
            .iter()
            .map(|f| f.strip_prefix(root).unwrap().to_string_lossy().into_owned())
            .filter(|f| !covered(f))
            .collect();
        assert!(
            missing.is_empty(),
            "add these to CLAIMS or RUN_ALL in claims.rs: {missing:#?}"
        );
    }
}
