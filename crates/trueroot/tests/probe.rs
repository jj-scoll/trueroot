use std::fs;
use std::path::Path;

use aya_obj::btf::{Btf, BtfType, Func, FuncLinkage, FuncProto, Int, IntEncoding};
use tempfile::TempDir;
use trueroot::probe::{
    self, AttachKind, ProbeEnv, ProbeResult, Tier, TierDecision, confirm_tier, kernel_changed,
    kernel_changed_reason, read_facts, select_tier,
};

const LSM_FUNC: &str = "bpf_lsm_bprm_check_security";
const CAP_SYS_ADMIN: u64 = 1 << 21;
const CAP_PERFMON: u64 = 1 << 38;
const CAP_BPF: u64 = 1 << 39;

// ---------- fixtures ----------

fn write(root: &Path, rel: &str, contents: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, contents).unwrap();
}

/// A BTF blob (built with aya-obj itself) containing one FUNC named `name`.
fn btf_blob_with_func(name: &str) -> Vec<u8> {
    let mut btf = Btf::new();
    let name_off = btf.add_string(name);
    let proto = btf.add_type(BtfType::FuncProto(FuncProto::new(Vec::new(), 0)));
    btf.add_type(BtfType::Func(Func::new(
        name_off,
        proto,
        FuncLinkage::Static,
    )));
    btf.to_bytes()
}

fn cap_eff_status(cap_eff: u64) -> String {
    format!(
        "Name:\ttest\nCapInh:\t0000000000000000\nCapPrm:\t{cap_eff:016x}\nCapEff:\t{cap_eff:016x}\nCapBnd:\t000001ffffffffff\n"
    )
}

/// A fully capable host fixture: T2-eligible unless a test removes pieces.
fn full_tree() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    write(r, "proc/sys/kernel/osrelease", "6.8.0-147-generic\n");
    write(
        r,
        "sys/kernel/security/lsm",
        "lockdown,capability,landlock,yama,bpf\n",
    );
    write(r, "sys/kernel/btf/vmlinux", btf_blob_with_func(LSM_FUNC));
    write(
        r,
        "sys/kernel/security/lockdown",
        "none [integrity] confidentiality\n",
    );
    write(
        r,
        "sys/fs/cgroup/cgroup.controllers",
        "cpuset cpu io memory pids\n",
    );
    write(r, "proc/self/status", cap_eff_status(CAP_SYS_ADMIN));
    d
}

fn env(d: &TempDir) -> ProbeEnv {
    ProbeEnv {
        root: d.path().to_path_buf(),
    }
}

fn base() -> ProbeResult {
    ProbeResult {
        kernel: (6, 8, 0),
        btf: true,
        lsm_list: ["lockdown", "capability", "landlock", "yama", "bpf"]
            .map(String::from)
            .to_vec(),
        bpf_lsm_built: true,
        cgroup2: true,
        lockdown: Some("integrity".into()),
        privileged: true,
        kernel_release: "6.8.0-147-generic".into(),
        kernel_version: "#147-Ubuntu SMP PREEMPT_DYNAMIC".into(),
        os_id: "ubuntu".into(),
        os_version_id: "24.04".into(),
        arch: "x86_64".into(),
    }
}

fn lsm_without_bpf() -> Vec<String> {
    ["lockdown", "capability", "yama"]
        .map(String::from)
        .to_vec()
}

fn has_reason(d: &TierDecision, needle: &str) -> bool {
    d.reasons.iter().any(|r| r.contains(needle))
}

fn kernel_of(release: &str) -> (u32, u32, u32) {
    let d = full_tree();
    write(d.path(), "proc/sys/kernel/osrelease", release);
    read_facts(&env(&d)).kernel
}

// ---------- tier rules (brief) ----------

#[test]
fn t2_when_bpf_in_lsm_and_btf() {
    let d = select_tier(&base());
    assert_eq!(d.tier, Tier::T2);
    assert!(!d.reasons.is_empty(), "T2 must say why it qualified");
}

#[test]
fn t1_when_built_not_active_mentions_lsm_edit() {
    let mut p = base();
    p.lsm_list = lsm_without_bpf();
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::T1);
    assert!(has_reason(&d, "lsm="), "{:?}", d.reasons);
    assert!(
        has_reason(&d, "lockdown,capability,yama"),
        "current list: {:?}",
        d.reasons
    );
    assert!(has_reason(&d, "reboot"), "{:?}", d.reasons);
}

#[test]
fn t1_when_active_below_floor() {
    let mut p = base();
    p.kernel = (5, 13, 0);
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::T1);
    assert!(
        has_reason(&d, "below enforcement floor 5.14"),
        "{:?}",
        d.reasons
    );
}

#[test]
fn t0_without_bpf_lsm() {
    let mut p = base();
    p.lsm_list = lsm_without_bpf();
    p.bpf_lsm_built = false;
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::T0);
    assert!(!d.reasons.is_empty());
}

#[test]
fn tx_without_btf_says_prevention_unavailable() {
    let mut p = base();
    p.btf = false;
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::Tx);
    assert!(has_reason(&d, "prevention unavailable"), "{:?}", d.reasons);
}

#[test]
fn tx_below_5_13() {
    let mut p = base();
    p.kernel = (5, 4, 0);
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::Tx);
    assert!(has_reason(&d, "below 5.13"), "{:?}", d.reasons);
}

#[test]
fn read_facts_parses_lsm_list_and_release() {
    let d = tempfile::tempdir().unwrap();
    write(
        d.path(),
        "sys/kernel/security/lsm",
        "lockdown,capability,landlock,yama,bpf",
    );
    write(
        d.path(),
        "proc/sys/kernel/osrelease",
        "5.14.0-503.el9.x86_64",
    );
    let f = read_facts(&env(&d));
    assert_eq!(f.kernel, (5, 14, 0));
    assert_eq!(f.kernel_release, "5.14.0-503.el9.x86_64");
    assert_eq!(
        f.lsm_list,
        ["lockdown", "capability", "landlock", "yama", "bpf"]
    );
}

#[test]
fn kernel_changed_detects_new_release() {
    assert!(kernel_changed(
        Some("6.8.0-146-generic"),
        "6.8.0-147-generic"
    ));
    assert!(!kernel_changed(
        Some("6.8.0-147-generic"),
        "6.8.0-147-generic"
    ));
}

#[test]
fn status_line_is_loud_below_t2() {
    let t1 = TierDecision {
        tier: Tier::T1,
        reasons: vec!["x".into()],
    };
    assert!(probe::status_line(&t1).starts_with("tier: T1 — DEGRADED"));
    let tx = TierDecision {
        tier: Tier::Tx,
        reasons: vec!["x".into()],
    };
    assert!(probe::status_line(&tx).starts_with("tier: Tx — PREVENTION UNAVAILABLE"));
}

// ---------- kernel release parsing ----------

#[test]
fn kernel_parses_rhel_release() {
    assert_eq!(kernel_of("5.14.0-503.el9.x86_64"), (5, 14, 0));
}

#[test]
fn kernel_parses_debian_release() {
    assert_eq!(kernel_of("6.1.0-54-amd64"), (6, 1, 0));
}

#[test]
fn kernel_parses_ubuntu_release() {
    assert_eq!(kernel_of("6.8.0-147-generic"), (6, 8, 0));
}

#[test]
fn kernel_parses_fedora_release_with_patch_level() {
    assert_eq!(kernel_of("7.2.11-200.fc43.x86_64"), (7, 2, 11));
}

#[test]
fn kernel_parses_two_component_release() {
    assert_eq!(kernel_of("6.1"), (6, 1, 0));
}

#[test]
fn kernel_parses_trailing_newline() {
    assert_eq!(kernel_of("6.12.4\n"), (6, 12, 4));
}

#[test]
fn kernel_garbage_is_zero_and_lands_in_tx() {
    for junk in ["", "not-a-kernel", "x.y.z", "\n"] {
        assert_eq!(kernel_of(junk), (0, 0, 0), "input {junk:?}");
    }
    let mut p = base();
    p.kernel = (0, 0, 0);
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::Tx);
    assert!(has_reason(&d, "below 5.13"), "{:?}", d.reasons);
}

// ---------- other facts ----------

#[test]
fn full_tree_reads_every_fact_and_selects_t2() {
    let d = full_tree();
    let f = read_facts(&env(&d));
    assert_eq!(f.kernel, (6, 8, 0));
    assert!(f.btf);
    assert!(f.bpf_lsm_built);
    assert!(f.cgroup2);
    assert!(f.privileged);
    assert_eq!(f.lockdown.as_deref(), Some("integrity"));
    assert_eq!(select_tier(&f).tier, Tier::T2);
}

#[test]
fn lockdown_none_selected_and_confidentiality() {
    for (raw, want) in [
        ("[none] integrity confidentiality\n", "none"),
        ("none integrity [confidentiality]\n", "confidentiality"),
    ] {
        let d = full_tree();
        write(d.path(), "sys/kernel/security/lockdown", raw);
        assert_eq!(read_facts(&env(&d)).lockdown.as_deref(), Some(want));
    }
}

#[test]
fn lockdown_missing_or_unbracketed_is_none() {
    let d = full_tree();
    fs::remove_file(d.path().join("sys/kernel/security/lockdown")).unwrap();
    assert_eq!(read_facts(&env(&d)).lockdown, None);
    write(
        d.path(),
        "sys/kernel/security/lockdown",
        "none integrity confidentiality\n",
    );
    assert_eq!(read_facts(&env(&d)).lockdown, None);
}

#[test]
fn cgroup2_false_without_controllers_file() {
    let d = full_tree();
    fs::remove_file(d.path().join("sys/fs/cgroup/cgroup.controllers")).unwrap();
    assert!(!read_facts(&env(&d)).cgroup2);
}

#[test]
fn btf_present_but_without_lsm_hook_func_is_not_bpf_lsm_built() {
    let d = full_tree();
    write(
        d.path(),
        "sys/kernel/btf/vmlinux",
        btf_blob_with_func("some_other_function"),
    );
    let f = read_facts(&env(&d));
    assert!(f.btf, "a parseable BTF blob counts as BTF present");
    assert!(!f.bpf_lsm_built);
}

#[test]
fn corrupt_btf_is_conservative() {
    let d = full_tree();
    write(d.path(), "sys/kernel/btf/vmlinux", b"this is not btf");
    let f = read_facts(&env(&d));
    assert!(!f.btf);
    assert!(!f.bpf_lsm_built);
    assert_eq!(select_tier(&f).tier, Tier::Tx);
}

#[test]
fn missing_btf_file_is_tx_prevention_unavailable() {
    let d = full_tree();
    fs::remove_file(d.path().join("sys/kernel/btf/vmlinux")).unwrap();
    let dec = select_tier(&read_facts(&env(&d)));
    assert_eq!(dec.tier, Tier::Tx);
    assert!(
        has_reason(&dec, "prevention unavailable"),
        "{:?}",
        dec.reasons
    );
}

#[test]
fn privileged_follows_effective_capabilities() {
    let cases = [
        (0x0000_01ff_ffff_ffffu64, true, "root, full set"),
        (CAP_SYS_ADMIN, true, "CAP_SYS_ADMIN alone"),
        (CAP_BPF | CAP_PERFMON, true, "CAP_BPF + CAP_PERFMON"),
        (
            CAP_BPF,
            false,
            "CAP_BPF alone cannot load LSM/tracing progs",
        ),
        (CAP_PERFMON, false, "CAP_PERFMON alone cannot load progs"),
        (0, false, "no caps"),
    ];
    for (caps, want, why) in cases {
        let d = full_tree();
        write(d.path(), "proc/self/status", cap_eff_status(caps));
        assert_eq!(read_facts(&env(&d)).privileged, want, "{why}");
    }
}

#[test]
fn unprivileged_is_tx_with_reason() {
    let mut p = base();
    p.privileged = false;
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::Tx);
    assert!(has_reason(&d, "privilege"), "{:?}", d.reasons);
}

#[test]
fn malformed_status_is_unprivileged() {
    for junk in ["", "CapEff:\n", "CapEff:\tzzzz\n", "Name:\tx\n"] {
        let d = full_tree();
        write(d.path(), "proc/self/status", junk);
        assert!(!read_facts(&env(&d)).privileged, "input {junk:?}");
    }
}

#[test]
fn empty_tree_never_panics_and_lands_in_tx_with_reasons() {
    let d = tempfile::tempdir().unwrap();
    let f = read_facts(&env(&d));
    assert_eq!(f.kernel, (0, 0, 0));
    assert!(!f.btf && !f.bpf_lsm_built && !f.cgroup2 && !f.privileged);
    assert!(f.lsm_list.is_empty());
    assert_eq!(f.lockdown, None);
    let dec = select_tier(&f);
    assert_eq!(dec.tier, Tier::Tx);
    assert!(has_reason(&dec, "prevention unavailable"));
    assert!(has_reason(&dec, "below 5.13"));
    assert!(has_reason(&dec, "privilege"));
}

#[test]
fn nonexistent_root_does_not_panic() {
    let f = read_facts(&ProbeEnv {
        root: "/nonexistent/trueroot-probe-root".into(),
    });
    assert_eq!(select_tier(&f).tier, Tier::Tx);
}

#[test]
fn lsm_list_tolerates_whitespace_and_empty_entries() {
    let d = full_tree();
    write(
        d.path(),
        "sys/kernel/security/lsm",
        " lockdown,, capability ,bpf\n\n",
    );
    assert_eq!(
        read_facts(&env(&d)).lsm_list,
        ["lockdown", "capability", "bpf"]
    );
}

// ---------- tier rule edges ----------

#[test]
fn t2_floor_is_exactly_5_14() {
    let mut p = base();
    p.kernel = (5, 14, 0);
    assert_eq!(select_tier(&p).tier, Tier::T2);
    p.kernel = (5, 13, 99);
    assert_eq!(select_tier(&p).tier, Tier::T1);
}

#[test]
fn kernel_floor_is_exactly_5_13() {
    let mut p = base();
    p.kernel = (5, 13, 0);
    p.lsm_list = lsm_without_bpf();
    p.bpf_lsm_built = false;
    assert_eq!(select_tier(&p).tier, Tier::T0);
    p.kernel = (5, 12, 19);
    assert_eq!(select_tier(&p).tier, Tier::Tx);
}

#[test]
fn tx_reports_every_failing_condition() {
    let mut p = base();
    p.btf = false;
    p.kernel = (5, 4, 0);
    p.privileged = false;
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::Tx);
    assert_eq!(d.reasons.len(), 3, "{:?}", d.reasons);
}

#[test]
fn every_tier_decision_has_a_reason() {
    let mut cases = vec![base()];
    let mut c = base();
    c.lsm_list = lsm_without_bpf();
    cases.push(c.clone());
    c.bpf_lsm_built = false;
    cases.push(c);
    let mut c = base();
    c.kernel = (5, 13, 0);
    cases.push(c);
    cases.push(ProbeResult::default());
    for p in cases {
        assert!(!select_tier(&p).reasons.is_empty(), "{p:?}");
    }
}

#[test]
fn tier_renders_as_short_names() {
    assert_eq!(Tier::T2.to_string(), "T2");
    assert_eq!(Tier::T1.to_string(), "T1");
    assert_eq!(Tier::T0.to_string(), "T0");
    assert_eq!(Tier::Tx.to_string(), "Tx");
}

// ---------- kernel change ----------

#[test]
fn first_run_is_not_a_kernel_change() {
    assert!(!kernel_changed(None, "6.8.0-147-generic"));
}

#[test]
fn kernel_changed_reason_has_the_spec_text() {
    assert_eq!(
        kernel_changed_reason("6.8.0-146-generic", "6.8.0-147-generic"),
        "kernel changed 6.8.0-146-generic → 6.8.0-147-generic; re-probed"
    );
}

// ---------- review round 1 ----------

fn lsm_list_of(entries: &[&str]) -> Vec<String> {
    entries.iter().map(|s| s.to_string()).collect()
}

#[test]
fn bpf_must_match_exactly_not_as_substring() {
    for entry in ["bpfx", "xbpf"] {
        let mut p = base();
        p.lsm_list = lsm_list_of(&["lockdown", "capability", entry]);
        p.bpf_lsm_built = true;
        let d = select_tier(&p);
        assert_eq!(d.tier, Tier::T1, "{entry}: {:?}", d.reasons);
        assert!(has_reason(&d, "lsm="), "{entry}: {:?}", d.reasons);

        p.bpf_lsm_built = false;
        assert_eq!(select_tier(&p).tier, Tier::T0, "{entry}");
    }
}

#[test]
fn kernel_parses_trailing_dot() {
    assert_eq!(kernel_of("6.1."), (6, 1, 0));
}

#[test]
fn zero_filled_btf_is_not_btf() {
    let d = full_tree();
    write(d.path(), "sys/kernel/btf/vmlinux", vec![0u8; 64]);
    let f = read_facts(&env(&d));
    assert!(!f.btf);
    assert!(!f.bpf_lsm_built);
}

#[test]
fn every_tx_reason_says_prevention_unavailable() {
    let d = select_tier(&ProbeResult::default());
    assert_eq!(d.tier, Tier::Tx);
    assert_eq!(d.reasons.len(), 3, "{:?}", d.reasons);
    for r in &d.reasons {
        assert!(r.contains("prevention unavailable"), "{r}");
    }
}

#[test]
fn non_func_type_with_the_hook_name_is_not_bpf_lsm_built() {
    let d = full_tree();
    let mut btf = Btf::new();
    let name_off = btf.add_string(LSM_FUNC);
    btf.add_type(BtfType::Int(Int::new(name_off, 4, IntEncoding::None, 0)));
    write(d.path(), "sys/kernel/btf/vmlinux", btf.to_bytes());
    let f = read_facts(&env(&d));
    assert!(f.btf);
    assert!(!f.bpf_lsm_built);
}

#[test]
fn status_line_t0_is_degraded_and_t2_is_not() {
    let t0 = TierDecision {
        tier: Tier::T0,
        reasons: vec!["x".into()],
    };
    assert!(probe::status_line(&t0).starts_with("tier: T0 — DEGRADED"));
    let t2 = TierDecision {
        tier: Tier::T2,
        reasons: vec!["x".into()],
    };
    let line = probe::status_line(&t2);
    assert!(line.starts_with("tier: T2"), "{line}");
    assert!(!line.contains("DEGRADED"), "{line}");
}

// ---------- lockdown and cgroup2 ----------

#[test]
fn tx_when_lockdown_confidentiality() {
    let mut p = base();
    p.lockdown = Some("confidentiality".into());
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::Tx, "{:?}", d.reasons);
    assert!(has_reason(&d, "prevention unavailable"), "{:?}", d.reasons);
    assert!(
        has_reason(&d, "lockdown=confidentiality"),
        "{:?}",
        d.reasons
    );
    assert!(has_reason(&d, "bpf_probe_read_kernel"), "{:?}", d.reasons);
}

#[test]
fn integrity_lockdown_does_not_demote() {
    for lockdown in [
        Some("integrity".to_string()),
        Some("none".to_string()),
        None,
    ] {
        let mut p = base();
        p.lockdown = lockdown.clone();
        assert_eq!(select_tier(&p).tier, Tier::T2, "{lockdown:?}");
    }
}

#[test]
fn t0_when_no_cgroup2() {
    let mut p = base();
    p.cgroup2 = false;
    let d = select_tier(&p);
    assert_eq!(d.tier, Tier::T0, "{:?}", d.reasons);
    assert!(has_reason(&d, "cgroup2"), "{:?}", d.reasons);
    assert!(has_reason(&d, "DNS"), "{:?}", d.reasons);
    assert!(has_reason(&d, "egress"), "{:?}", d.reasons);
}

/// Lockdown keeps every program from loading, so it wins over the cgroup2
/// demotion and over the T1 conditions, and is listed with the other Tx ones.
#[test]
fn lockdown_wins_over_the_lower_tiers() {
    let mut inactive = base();
    inactive.lsm_list = lsm_without_bpf();
    let mut no_cgroup2 = base();
    no_cgroup2.cgroup2 = false;
    for mut p in [base(), inactive, no_cgroup2] {
        p.lockdown = Some("confidentiality".into());
        assert_eq!(select_tier(&p).tier, Tier::Tx);
        p.btf = false;
        let d = select_tier(&p);
        assert_eq!(d.reasons.len(), 2, "{:?}", d.reasons);
    }
}

#[test]
fn tx_wins_over_the_cgroup2_demotion() {
    let mut p = base();
    p.cgroup2 = false;
    p.btf = false;
    assert_eq!(select_tier(&p).tier, Tier::Tx);
    p.btf = true;
    p.kernel = (5, 4, 0);
    assert_eq!(select_tier(&p).tier, Tier::Tx);
}

#[test]
fn the_cgroup2_demotion_wins_over_t1() {
    let mut inactive = base();
    inactive.lsm_list = lsm_without_bpf();
    let mut below_floor = base();
    below_floor.kernel = (5, 13, 0);
    for mut p in [inactive, below_floor] {
        p.cgroup2 = false;
        let d = select_tier(&p);
        assert_eq!(d.tier, Tier::T0, "{:?}", d.reasons);
        assert!(has_reason(&d, "cgroup2"), "{:?}", d.reasons);
    }
}

// ---------- 6.1 before 6.1.54 can skip LSM programs ----------

#[test]
fn kernels_before_6_1_54_report_that_lsm_programs_can_be_skipped() {
    let at = |id: &str, kernel: (u32, u32, u32), version: &str| {
        let mut p = base();
        p.os_id = id.into();
        p.kernel = kernel;
        p.kernel_version = version.into();
        let d = select_tier(&p);
        assert_eq!(d.tier, Tier::T2, "{:?}", d.reasons);
        has_reason(&d, "can skip an LSM program")
    };
    assert!(at("nixos", (5, 14, 0), "#1-NixOS SMP"));
    assert!(at("nixos", (5, 15, 217), "#1-NixOS SMP"));
    assert!(at("nixos", (6, 0, 19), "#1-NixOS SMP"));
    assert!(at("nixos", (6, 1, 0), "#1-NixOS SMP"));
    assert!(at("nixos", (6, 1, 53), "#1-NixOS SMP"));
    assert!(!at("nixos", (6, 1, 54), "#1-NixOS SMP"));
    assert!(!at("nixos", (6, 2, 0), "#1-NixOS SMP"));
    // Debian's release string reads 6.1.0 on every 6.1 kernel.
    assert!(at(
        "debian",
        (6, 1, 0),
        "#1 SMP Debian 6.1.52-1 (2023-09-07)"
    ));
    assert!(!at(
        "debian",
        (6, 1, 0),
        "#1 SMP Debian 6.1.190-1 (2026-10-01)"
    ));
}

// ---------- test attach ----------

fn on_arch(arch: &str, kernel: (u32, u32, u32)) -> ProbeResult {
    let mut p = base();
    p.arch = arch.into();
    p.kernel = kernel;
    p
}

/// ENOTSUPP, the kernel's own number: what `register_fentry` returns on
/// arm64 without ftrace direct calls.
fn enotsupp() -> std::io::Error {
    std::io::Error::from_raw_os_error(524)
}

#[test]
fn aarch64_that_cannot_attach_is_tx_with_the_reason() {
    for (kernel, hint) in [((6, 1, 0), true), ((6, 12, 0), false)] {
        for active in [true, false] {
            let mut p = on_arch("aarch64", kernel);
            if !active {
                p.lsm_list = lsm_without_bpf();
            }
            let d = confirm_tier(select_tier(&p), &p, |_| Err(enotsupp()));
            assert_eq!(d.tier, Tier::Tx, "{:?}", d.reasons);
            assert_eq!(d.reasons.len(), 1, "{:?}", d.reasons);
            assert!(has_reason(&d, "test attach"), "{:?}", d.reasons);
            assert!(has_reason(&d, "aarch64"), "{:?}", d.reasons);
            assert!(has_reason(&d, "524"), "{:?}", d.reasons);
            assert!(has_reason(&d, "prevention unavailable"), "{:?}", d.reasons);
            assert_eq!(has_reason(&d, "6.4"), hint, "{:?}", d.reasons);
        }
    }
}

#[test]
fn a_successful_test_attach_keeps_the_decision() {
    for arch in ["aarch64", "x86_64"] {
        for kernel in [(6, 1, 0), (6, 12, 0)] {
            let p = on_arch(arch, kernel);
            let want = select_tier(&p);
            assert_eq!(want.tier, Tier::T2);
            assert_eq!(confirm_tier(want.clone(), &p, |_| Ok(())), want);
        }
    }
}

/// T1 needs only fentry, so a kernel that refuses just the LSM program is T1.
#[test]
fn an_lsm_program_that_cannot_attach_is_t1() {
    let p = base();
    let d = confirm_tier(select_tier(&p), &p, |k| match k {
        AttachKind::Fentry => Ok(()),
        AttachKind::Lsm => Err(enotsupp()),
    });
    assert_eq!(d.tier, Tier::T1, "{:?}", d.reasons);
    assert!(has_reason(&d, "test attach"), "{:?}", d.reasons);
}

#[test]
fn only_the_kinds_the_tier_needs_are_attached() {
    let kinds = |p: &ProbeResult| {
        let seen = std::cell::RefCell::new(Vec::new());
        confirm_tier(select_tier(p), p, |k| {
            seen.borrow_mut().push(k);
            Ok(())
        });
        seen.into_inner()
    };
    assert_eq!(kinds(&base()), [AttachKind::Fentry, AttachKind::Lsm]);
    let mut t1 = base();
    t1.lsm_list = lsm_without_bpf();
    assert_eq!(kinds(&t1), [AttachKind::Fentry]);
    let mut tx = base();
    tx.btf = false;
    assert_eq!(kinds(&tx), []);
}

// ---------- distribution facts ----------

#[test]
fn read_facts_reads_the_distribution_and_the_version_string() {
    let d = full_tree();
    write(d.path(), "proc/sys/kernel/version", "#147-Ubuntu SMP\n");
    write(
        d.path(),
        "etc/os-release",
        "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n",
    );
    let f = read_facts(&env(&d));
    assert_eq!(f.kernel_version, "#147-Ubuntu SMP");
    assert_eq!(
        (f.os_id.as_str(), f.os_version_id.as_str()),
        ("ubuntu", "24.04")
    );
    assert_eq!(f.arch, std::env::consts::ARCH);
}

#[test]
fn a_missing_os_release_is_empty() {
    let f = read_facts(&env(&full_tree()));
    assert_eq!((f.os_id.as_str(), f.os_version_id.as_str()), ("", ""));
    assert_eq!(f.kernel_version, "");
}
