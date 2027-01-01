//! `cargo xtask vmtest --hold`: empty programs on the kernel functions that the
//! daemon attaches to, so that a start is quick.
//!
//! The kernel waits for every running task when a function gets its first
//! program and when it loses its last, for one function after another. The
//! scenarios remove every pin between two daemons, so each start waits 45
//! times and for the removal before it: 9 s on ubuntu2404, against 2 s while
//! something else keeps the functions attached. A restart in the field, over
//! the pins of the last daemon, has those 2 s too.
//!
//! A placeholder is an fentry program of two instructions that returns 0. The
//! kernel ignores what an fentry program returns, so it cannot answer for an
//! LSM hook. Nothing pins it: it goes with this process, however that ends.
//!
//! # What must not run beside the placeholders
//!
//! A kernel with them is not a user's. A scenario runs without them, as one
//! of [`BARE`], when what it proves could look different:
//!
//! - it looks at loading, attaching, link pins, loaded programs, trampolines
//!   or ftrace, or attaches a program itself;
//! - it acts while the daemon starts or while its programs go, or starts one
//!   over the pins of another;
//! - it measures what the daemon costs;
//! - it installs, upgrades or removes the product, or leaves the start to
//!   systemd.
//!
//! One that takes longer than 100 s runs without them too. Those without
//! come first (`scenarios::queue_order`), and a leg would wait for a long one
//! that starts last.
//!
//! Do not trust the list for that: what such a scenario needs goes through
//! helpers that call [`bare`], and there it fails beside the placeholders,
//! with the reason. A new one has to be added here before it can pass.
//!
//! CI holds the functions on pull requests alone. The runs of main and the
//! nightly ones start every daemon on a kernel as a user has it.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, ensure};
use aya_obj::btf::{Btf, BtfKind};

/// The scenarios that run without the placeholders, by the reason.
pub const BARE: &[(&str, &[&str])] = &[
    (
        "looks at loading, attaching, pins, programs or trampolines",
        &[
            "an_orphans_exec_is_one_record",
            "av_mmap_audit_default_allows",
            "av_mmap_exec_denied_enforce",
            "av_mmap_hard_link_stays_denied",
            "av_mmap_hook_unresolved_fails_open",
            "av_off_hook_not_attached",
            "canary_missing_when_exec_blinded",
            "canary_quiet_under_ring_flood",
            "child_of_a_skipped_fork_keeps_its_rules",
            "core_reject_is_tx_and_unpins_old_links",
            "cross_hook_balanced",
            "cross_hook_fallback_balanced",
            "cross_hook_starved_detected",
            "cross_hook_trampoline_starved_detected",
            "dns_reject_falls_back",
            "drops_pin_of_8_slots_is_replaced",
            "egress_enforce_branch_is_gated",
            "exec_burst_recorded_or_counted",
            "exec_check_is_no_exec",
            "exec_names_login_user",
            "exec_tags_program_rejected_is_reported",
            "expect_tier_exit_codes",
            "fim_close_observer_probe",
            "fim_owned_hooks_attach",
            "fim_probe_host_facts",
            "fim_scan_only_without_hooks",
            "gap_posix_acl",
            "guard_argv_unavailable",
            "guard_reject_keeps_tier",
            "guard_selftest_fails_disarms",
            "hook_reject_degrades_class",
            "hung_main_loop_ends_enforcement",
            "incompatible_map_pin_is_reset",
            "integrity_clean",
            "integrity_filtered_views_tamper",
            "integrity_kprobe_is_finding",
            "kill_lineage_fork_bomb_inherit_only",
            "links_survive_sigkill",
            "net_attach_failure_is_coverage",
            "net_fail_open_on_watchdog",
            "net_ingress_coexists_with_second_program",
            "net_programs_attach_on_root_cgroup",
            "opener_across_a_restart_without_links",
            "opener_after_a_skipped_exec",
            "optional_groups_not_attempted_below_t2",
            "optional_lsm_reject_keeps_tier",
            "optional_offset_unresolved_keeps_tier",
            "other_pid_namespace_refused",
            "pins_exist_after_start",
            "preempted_exec_is_recovered",
            "refused_kernel_removes_all_pins",
            "response_child_inherits_without_fork_program",
            "response_failed_fork_frees_storage",
            "response_hooks_rejected_degrade",
            "response_inherit_only_without_fork_deny",
            "response_inherit_program_rejected",
            "response_inherit_twin_below_t2",
            "root_tamper_unpin_detected",
            "scan_worker_of_a_tagged_daemon_limits_itself",
            "seed_follows_a_growing_tree",
            "selfprot_below_t2",
            "selfprot_tagged_denied",
            "skipped_exec_is_recorded",
            "stale_heartbeat_fails_open_w1",
            "tier_t2_on_lsm_distros",
            "tier_ubuntu_nolsm_is_t1",
            "verifier_reject_degrades_tier",
            "w1_hooks_attach_all_legs",
            "w1_twins_audit_below_t2",
            "watchdog_resumes_frozen_daemon",
            "watchdog_spares_live_daemon",
            "watchdog_unpins_after_crash",
        ],
    ),
    (
        "acts while the daemon starts or its programs go, or starts it over pins",
        &[
            "agent_gone_before_ready_tags_its_child",
            "av_deny_dead_entry_collected_at_start",
            "boot_assess_fallback",
            "daemon_moved_while_it_seeds",
            "data_over_rollback",
            "denials_continue_during_slow_core_load",
            "denials_continue_during_slow_start",
            "dns_chain_parses_on_every_leg",
            "egress_audit_never_learned",
            "fim_baseline_break_detected",
            "fim_first_run_adopts_once",
            "fim_journal_bounded_while_busy",
            "fim_offline_change_reported_at_start",
            "first_policy_load_that_hangs_is_in_the_log",
            "k1_denials_continue_after_sigkill",
            "opener_across_a_restart",
            "opener_across_an_upgrade",
            "opener_after_a_start_that_ended_early",
            "opener_from_before_the_daemon",
            "opener_while_the_daemon_starts",
            "policy_loads_past_map_capacity",
            "response_mark_scope",
            "response_refused_at_tx",
            "restart_adopts_links_without_gap",
            "restart_enforces_while_it_seeds_slowly",
            "restart_protects_the_daemon_while_it_seeds",
            "seed_follows_parents_that_exit",
            "seed_sees_a_covered_proc_entry",
            "selfprot_new_objects_while_seeding",
            "selfprot_own_ids_after_restarts",
            "selfprot_own_ids_over_rollback",
            "stale_mirror_row_not_inherited",
            "start_backlog_reaches_the_pipeline",
            "stop_while_the_decoder_hangs",
            "store_limit_over_rollback",
            "tags_survive_daemon_restart",
            "upgrade_over_prev_pins",
            "watchdog_ignores_covered_cgroup",
            "watchdog_ignores_wrong_pid_file",
            "watchdog_sees_past_covered_proc",
            "watchdog_thaws_beside_unfreezable",
            "watchdog_thaws_daemon_cgroup",
            "watchdog_thaws_frozen_thread",
        ],
    ),
    (
        "measures the cost of the daemon",
        &[
            "av_exec_load_anon_bounded",
            "bench_harness_flags",
            "bench_harness_smoke",
            "guard_exec_cost_reported",
            "opener_exec_cost_reported",
            "response_idle_fork_cost_reported",
            "untagged_cost_reported",
            "w1_open_cost_reported",
        ],
    ),
    (
        "installs or removes the product, or systemd starts the daemon",
        &[
            "agent_oom_same_as_crash",
            "av_overlay_holders_under_the_shipped_unit",
            "av_users_files_under_the_shipped_unit",
            "bundle_daemon_running_then_killed",
            "crash_is_said_by_the_next_daemon",
            "crash_loop_backs_off",
            "host_oom_daemon_is_back_in_time",
            "host_oom_restart_reported",
            "host_oom_spares_the_daemon",
            "install_back_to_release",
            "install_bad_upgrade_uninstall",
            "install_upgrade_crash",
            "install_upgrade_from_release",
            "install_upgrade_keeps_policy",
            "install_upgrade_keeps_tier",
            "install_upgrade_lasting_fault",
            "install_upgrade_short_stall",
            "kill_at_the_cap_comes_at_once",
            "program_stays_in_memory",
            "release_check_cut_off",
            "release_check_fresh_purge",
            "release_check_roundtrip",
            "start_memory_stays_bounded",
        ],
    ),
    (
        "takes longer than 100 s: it must not start last",
        &["net_flow_pid_reuse_not_misnamed"],
    ),
];

/// Whether this process holds the functions.
static HELD: AtomicBool = AtomicBool::new(false);

/// Whether the scenario called `name` runs without the placeholders.
pub fn is_bare(name: &str) -> bool {
    BARE.iter().any(|(_, names)| names.contains(&name))
}

/// For a helper that only a scenario of [`BARE`] may use: fails the scenario
/// that calls it beside the placeholders. `what` says what the scenario does.
pub fn bare(what: &str) {
    assert!(
        !HELD.load(Ordering::SeqCst),
        "this scenario {what}, which placeholders on the daemon's kernel functions can change: \
         add it to hold::BARE"
    );
}

/// The daemon's `--test-*` switches that leave what it loads as it is.
const SAME_PROGRAMS: &[&str] = &[
    "--test-pause-consumer-ms",
    "--test-pause-decoder-ms",
    "--test-sigma-delay-ms",
    "--test-alloc-balloon",
    "--test-av-crash-marker",
];

/// [`bare`] for a daemon that is about to be started with `args`, where
/// `links` is the directory of the link pins.
pub fn bare_start(args: &[&str], links: &Path) {
    let loads_otherwise = |a: &&str| a.starts_with("--test-") && !SAME_PROGRAMS.contains(a);
    if args.iter().any(loads_otherwise) {
        bare("changes what the daemon loads");
    }
    if links.exists() {
        bare("starts a daemon over the pins of another");
    }
}

/// The placeholders. They go when this is dropped.
#[derive(Debug)]
pub struct Held(#[expect(dead_code, reason = "holds the links open")] Vec<OwnedFd>);

impl Held {
    fn new(links: Vec<OwnedFd>) -> Self {
        HELD.store(true, Ordering::SeqCst);
        Self(links)
    }

    #[cfg(test)]
    pub fn none() -> Self {
        Self(Vec::new())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.store(false, Ordering::SeqCst);
    }
}

/// Puts a placeholder on every kernel function that a hook of the daemon can
/// attach to, and says on `out` which it could not: this kernel has no such
/// function, or lets no program on it, and then the daemon has none there
/// either.
pub fn hold(out: &mut dyn Write) -> Result<Held> {
    let btf = Btf::from_sys_fs().context("reading the kernel's BTF")?;
    let sites = trueroot::loader::every_trampoline_site();
    // Side by side: the kernel's waits for different functions overlap.
    let links: Vec<io::Result<OwnedFd>> = std::thread::scope(|s| {
        let threads: Vec<_> = sites
            .iter()
            .map(|site| {
                let id = btf
                    .id_by_type_name_kind(site, BtfKind::Func)
                    .map_err(io::Error::other);
                s.spawn(move || placeholder(id?))
            })
            .collect();
        let joined = threads.into_iter().map(|t| t.join());
        joined
            .map(|r| r.unwrap_or_else(|_| Err(io::Error::other("panicked"))))
            .collect()
    });
    let (mut held, mut not) = (Vec::new(), Vec::new());
    for (site, link) in sites.iter().zip(links) {
        match link {
            Ok(link) => held.push(link),
            Err(e) => not.push(format!("{site} ({e})")),
        }
    }
    writeln!(
        out,
        "hold: {} kernel functions held, not held: {}",
        held.len(),
        if not.is_empty() {
            "none".to_owned()
        } else {
            not.join(", ")
        }
    )?;
    ensure!(!held.is_empty(), "no function could be held");
    Ok(Held::new(held))
}

/// `struct bpf_attr` for `BPF_PROG_LOAD`, as far as it is used here.
#[repr(C)]
#[derive(Default)]
struct ProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
}

/// `struct bpf_attr` for `BPF_RAW_TRACEPOINT_OPEN`, which also attaches an
/// fentry program and gives its link.
#[repr(C)]
#[derive(Default)]
struct RawTracepointOpen {
    name: u64,
    prog_fd: u32,
    pad: u32,
}

const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_RAW_TRACEPOINT_OPEN: libc::c_long = 17;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_TRACE_FENTRY: u32 = 24;
/// `r0 = 0; exit`, as `struct bpf_insn`s.
const RETURN_0: [u64; 2] = [0xb7, 0x95];

/// The link of an empty fentry program on the function with this BTF id.
fn placeholder(btf_id: u32) -> io::Result<OwnedFd> {
    // Not with `PROG_PREFIX`: it is none of the daemon's.
    let mut prog_name = [0; 16];
    prog_name[..11].copy_from_slice(b"vmtest_hold");
    let load = ProgLoad {
        prog_type: BPF_PROG_TYPE_TRACING,
        insn_cnt: 2,
        insns: RETURN_0.as_ptr() as u64,
        license: c"GPL".as_ptr() as u64,
        prog_name,
        expected_attach_type: BPF_TRACE_FENTRY,
        attach_btf_id: btf_id,
        ..Default::default()
    };
    let prog = bpf(BPF_PROG_LOAD, &load)?;
    bpf(
        BPF_RAW_TRACEPOINT_OPEN,
        &RawTracepointOpen {
            prog_fd: prog.as_raw_fd().cast_unsigned(),
            ..Default::default()
        },
    )
}

/// `bpf(cmd, attr)` for a command that gives a descriptor. The kernel sets
/// close-on-exec on it, so no child keeps a placeholder.
fn bpf<T>(cmd: libc::c_long, attr: &T) -> io::Result<OwnedFd> {
    // SAFETY: `attr` is a live `bpf_attr` prefix for `cmd` with its own size,
    // and what it points to outlives the call.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, cmd, std::ptr::from_ref(attr), size_of::<T>()) };
    let fd = i32::try_from(fd).map_err(io::Error::other)?;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::mem::offset_of;

    use super::*;

    #[test]
    fn the_exempt_scenarios_exist_and_are_named_once() {
        let all: BTreeSet<_> = crate::scenarios::all().iter().map(|s| s.name).collect();
        let mut seen = BTreeSet::new();
        for name in BARE.iter().flat_map(|(_, names)| *names) {
            assert!(all.contains(name), "BARE names unknown scenario {name:?}");
            assert!(seen.insert(name), "BARE names {name} twice");
        }
    }

    /// What no helper sees: these measure, drive the product from outside, or
    /// take too long to come last.
    #[test]
    fn whole_kinds_of_scenarios_are_exempt() {
        for (module, scenarios) in crate::scenarios::by_module() {
            for s in scenarios {
                let kind = ["loader", "install", "install_upgrade", "bundle", "bench"];
                let long = crate::scenarios::weight(s.name) > 100;
                if kind.contains(&module) || s.name.contains("_cost_") || long {
                    assert!(is_bare(s.name), "{module}: {} is not in BARE", s.name);
                }
            }
        }
    }

    /// A placeholder could hide that a hook does not attach. So whoever reads
    /// which ones did is exempt, or a helper that calls [`bare`]. To print
    /// them is fine.
    #[test]
    fn whoever_reads_the_hook_lists_is_exempt() {
        let mut paths = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scenarios")];
        let (mut readers, mut open) = (0, Vec::new());
        while let Some(path) = paths.pop() {
            if path.is_dir() {
                let entries = std::fs::read_dir(&path).unwrap();
                paths.extend(entries.map(|e| e.unwrap().path()));
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for item in text.split("\n}\n").filter(|i| !i.contains("mod tests {")) {
                let code = || {
                    item.lines()
                        .filter(|l| !["//", "println!"].iter().any(|p| l.trim().starts_with(p)))
                };
                let lists = ["hooks_attached", "hooks_failed", "hook_reasons"];
                if !code().any(|l| lists.iter().any(|f| l.contains(f))) {
                    continue;
                }
                readers += 1;
                let name = code()
                    .filter(|l| !l.starts_with(' '))
                    .find_map(|l| l.split_once("fn ")?.1.split('(').next())
                    .unwrap_or("?");
                if !is_bare(name) && !item.contains("hold::bare(") {
                    open.push(format!("{}: {name}", path.display()));
                }
            }
        }
        assert!(readers > 30, "found only {readers} readers");
        assert!(
            open.is_empty(),
            "put these into BARE, or call hold::bare in them: {open:#?}"
        );
    }

    /// `include/uapi/linux/bpf.h`.
    #[test]
    fn the_attributes_lie_where_the_kernel_reads_them() {
        assert_eq!(offset_of!(ProgLoad, insns), 8);
        assert_eq!(offset_of!(ProgLoad, license), 16);
        assert_eq!(offset_of!(ProgLoad, prog_name), 48);
        assert_eq!(offset_of!(ProgLoad, expected_attach_type), 68);
        assert_eq!(offset_of!(ProgLoad, attach_btf_id), 108);
        assert_eq!(size_of::<ProgLoad>(), 112);
        assert_eq!(offset_of!(RawTracepointOpen, prog_fd), 8);
        assert_eq!(size_of::<RawTracepointOpen>(), 16);
    }
}
