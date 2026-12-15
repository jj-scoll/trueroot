//! Hook-site integrity (item 8 E-user): the parsers and the assessment,
//! against the per-leg captures under `fixtures/integrity/`.

use std::collections::BTreeSet;

use trueroot::integrity::{
    FtraceEntry, kallsyms_names, livepatched, parse_enabled_functions, parse_kprobes, watched,
};

/// `(leg, enabled_functions.daemon, enabled_functions.clean,
/// btf_keyword_funcs)`.
const LEGS: &[(&str, &str, &str, &str)] = &[
    (
        "fedora",
        include_str!("fixtures/integrity/fedora/enabled_functions.daemon"),
        include_str!("fixtures/integrity/fedora/enabled_functions.clean"),
        include_str!("fixtures/integrity/fedora/btf_keyword_funcs"),
    ),
    (
        "debian12",
        include_str!("fixtures/integrity/debian12/enabled_functions.daemon"),
        include_str!("fixtures/integrity/debian12/enabled_functions.clean"),
        include_str!("fixtures/integrity/debian12/btf_keyword_funcs"),
    ),
    (
        "alma9",
        include_str!("fixtures/integrity/alma9/enabled_functions.daemon"),
        include_str!("fixtures/integrity/alma9/enabled_functions.clean"),
        include_str!("fixtures/integrity/alma9/btf_keyword_funcs"),
    ),
    (
        "ubuntu2404",
        include_str!("fixtures/integrity/ubuntu2404/enabled_functions.daemon"),
        include_str!("fixtures/integrity/ubuntu2404/enabled_functions.clean"),
        include_str!("fixtures/integrity/ubuntu2404/btf_keyword_funcs"),
    ),
];

/// The daemon's sites are listed on every leg, each owned by a BPF
/// trampoline, whether the kernel writes `direct-->` or `direct(jmp)-->`.
#[test]
fn daemon_fixtures_parse() {
    for (leg, daemon, _, _) in LEGS {
        let entries = parse_enabled_functions(daemon);
        assert!(
            entries.iter().any(|e| e.func == "security_bprm_check"),
            "{leg}"
        );
        let lsm: Vec<&FtraceEntry> = entries
            .iter()
            .filter(|e| e.func.starts_with("bpf_lsm_"))
            .collect();
        assert_eq!(lsm.len(), 24, "{leg}");
        for e in entries
            .iter()
            .filter(|e| e.func.starts_with("bpf_lsm_") || e.func == "security_bprm_check")
        {
            assert!(e.owner.starts_with("bpf_trampoline_"), "{leg}: {e:?}");
            assert_eq!(e.module, None, "{leg}: {e:?}");
        }
    }
}

/// What a clean kernel already lists (another BPF LSM user's
/// `bpf_lsm_file_open`, `__hid_bpf_tail_call`) is not on the watch list.
#[test]
fn clean_fixtures_have_no_watched() {
    for (leg, _, clean, _) in LEGS {
        for e in parse_enabled_functions(clean) {
            assert!(!watched(&e.func), "{leg}: {e:?}");
        }
    }
    assert_eq!(parse_enabled_functions(LEGS[0].2).len(), 1);
    assert_eq!(parse_enabled_functions(LEGS[1].2), []);
}

#[test]
fn watch_list_matches() {
    for f in [
        "bpf_trace_run7",
        "bpf_ringbuf_submit",
        "__bpf_prog_enter_sleepable",
        "__x64_sys_bpf",
    ] {
        assert!(watched(f), "{f}");
    }
    for f in ["bpf_map_lookup_elem_sys", "security_bprm_check", ""] {
        assert!(!watched(f), "{f}");
    }
}

#[test]
fn module_owner() {
    let e = parse_enabled_functions(
        "bpf_ringbuf_submit (1) R   \ttramp: 0xffffffffc0a01000 (fh_ftrace_thunk+0x0/0x30 [singularity])\n",
    );
    assert_eq!(
        e,
        [FtraceEntry {
            func: "bpf_ringbuf_submit".into(),
            owner: "fh_ftrace_thunk".into(),
            module: Some("singularity".into()),
        }]
    );
}

#[test]
fn kprobe_line() {
    let e = parse_kprobes(
        "ffffffff8f3f0d40  k  bpf_map_update_elem+0x0    [FTRACE]\n\
         ffffffff8f3f1000  r  __x64_sys_bpf+0x0    [DISABLED][FTRACE]\n",
    );
    let want = |func: &str| FtraceEntry {
        func: func.into(),
        owner: "kprobe".into(),
        module: None,
    };
    assert_eq!(e, [want("bpf_map_update_elem"), want("__x64_sys_bpf")]);
}

/// Review Focus 1 and 2: a compiler-suffixed symbol counts as its
/// function, and zeroed addresses (`kptr_restrict`) do not matter.
#[test]
fn kallsyms_suffix_and_zeroed() {
    let names = kallsyms_names(
        "0000000000000000 T add_taint.cold\n\
         0000000000000000 t nf_hook_slow\n\
         0000000000000000 t nf_hook_entries_grow\t[nf_tables]\n",
    );
    assert!(names.contains("add_taint"));
    assert!(names.contains("nf_hook_slow"));
    assert!(!names.contains("add_taint.cold"));
    assert!(!names.contains("nf_hook_entries_grow"));
}

#[test]
fn livepatch_names() {
    assert_eq!(
        livepatched(&["bpf_map_update_elem,1".to_string()]),
        BTreeSet::from(["bpf_map_update_elem".to_string()])
    );
}
