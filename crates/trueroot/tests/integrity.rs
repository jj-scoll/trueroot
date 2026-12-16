//! Hook-site integrity (item 8 E-user): the parsers and the assessment,
//! against the per-leg captures under `fixtures/integrity/`.

use std::collections::BTreeSet;

use trueroot::btf::{RawBtf, VMLINUX};
use trueroot::integrity::{
    FtraceEntry, Inputs, IntegrityReport, assess, kallsyms_listed, livepatched,
    parse_enabled_functions, parse_kprobes, read_inputs, sentinel_names, watched,
};
use trueroot_events::Tamper;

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

fn set<const N: usize>(names: [&str; N]) -> BTreeSet<String> {
    names.into_iter().map(str::to_owned).collect()
}

/// Review Focus 1 and 2: a compiler-suffixed symbol counts as its
/// function, and zeroed addresses (`kptr_restrict`) do not matter. A
/// module's line is not the kernel's own symbol.
#[test]
fn kallsyms_suffix_and_zeroed() {
    let wanted = set([
        "add_taint",
        "add_taint.cold",
        "nf_hook_slow",
        "nf_hook_entries_grow",
        "absent",
    ]);
    let view = "0000000000000000 T add_taint.cold\n\
                0000000000000000 t nf_hook_slow\n\
                0000000000000000 t nf_hook_entries_grow\t[nf_tables]\n";
    assert_eq!(
        kallsyms_listed(view.as_bytes(), &wanted).unwrap(),
        set(["add_taint", "nf_hook_slow"])
    );
}

/// The view is read by line, so the lines a text parser never met: one
/// with no newline at the end, one that is not UTF-8, and one longer than
/// any symbol's (skipped whole, and the line after it still read).
#[test]
fn kallsyms_odd_lines() {
    let wanted = set(["add_taint", "nf_hook_slow", "last_hook"]);
    let mut view = b"0000000000000000 T add_taint\n".to_vec();
    view.extend_from_slice(b"0000000000000000 T \xff\xfe_hook\n");
    // Read in pieces, its tail would be a line of its own naming a symbol.
    view.extend(std::iter::repeat_n(b'x', 10_000));
    view.extend_from_slice(b" T nf_hook_slow\n");
    view.extend_from_slice(b"0000000000000000 T last_hook");
    assert_eq!(
        kallsyms_listed(view.as_slice(), &wanted).unwrap(),
        set(["add_taint", "last_hook"])
    );
    assert_eq!(kallsyms_listed(&b""[..], &wanted).unwrap(), set([]));
}

/// A view that fails while it is read is unreadable, not a view with the
/// rest of its names missing.
#[test]
fn kallsyms_read_error_is_an_error() {
    struct Broken(bool);
    impl std::io::Read for Broken {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if std::mem::replace(&mut self.0, true) {
                return Err(std::io::Error::other("gone"));
            }
            let line = b"0000000000000000 T add_taint\n";
            buf[..line.len()].copy_from_slice(line);
            Ok(line.len())
        }
    }
    let view = std::io::BufReader::new(Broken(false));
    assert!(kallsyms_listed(view, &set(["add_taint"])).is_err());
}

#[test]
fn livepatch_names() {
    assert_eq!(
        livepatched(&["bpf_map_update_elem,1".to_string()]),
        BTreeSet::from(["bpf_map_update_elem".to_string()])
    );
}

/// Kernel BTF names the keyword functions; `security_hook_heads` is a
/// variable, so it is no sentinel. Skipped where the host has no BTF.
#[test]
fn btf_sentinel_on_host() {
    let Ok(data) = std::fs::read(VMLINUX) else {
        eprintln!("skipped: {VMLINUX} is unreadable");
        return;
    };
    let btf = RawBtf::parse(data).unwrap();
    let names = sentinel_names(btf.func_names());
    assert!(names.contains("add_taint"));
    assert!(names.contains("nf_hook_slow"));
    assert!(!names.contains("security_hook_heads"));
    assert!(
        names.iter().all(|n| n.contains("hook")
            || n.contains("taint")
            || n.contains("kallsyms_lookup_name"))
    );
}

/// A leg's healthy inputs: its daemon listing, its trampoline sites, its
/// sentinel and a kallsyms that has every sentinel name.
fn leg(daemon: &str, keywords: &str) -> (Inputs, Vec<String>, BTreeSet<String>) {
    let sites = parse_enabled_functions(daemon)
        .into_iter()
        .map(|e| e.func)
        .filter(|f| f == "security_bprm_check" || f.starts_with("bpf_lsm_"))
        .collect();
    let sentinel = sentinel_names(keywords.lines());
    let inp = Inputs {
        enabled_functions: Some(daemon.to_string()),
        kallsyms: Some(sentinel.clone()),
        ..Inputs::default()
    };
    (inp, sites, sentinel)
}

fn state<'a>(r: &'a IntegrityReport, name: &str) -> (&'a str, &'a str) {
    let c = r
        .checks
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no check {name}: {r:?}"));
    (c.state.as_str(), c.detail.as_str())
}

#[test]
fn assess_daemon_fixtures_clean() {
    for (name, daemon, _, keywords) in LEGS {
        let (inp, sites, sentinel) = leg(daemon, keywords);
        assert_eq!(sites.len(), 25, "{name}");
        assert!(sentinel.len() >= 82, "{name}");
        let r = assess(&inp, &sites, &sentinel);
        let names: Vec<&str> = r.checks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "watch_list",
                "self_sentinel",
                "kallsyms_sentinel",
                "kprobes",
                "interpreter"
            ]
        );
        for check in ["watch_list", "self_sentinel", "kallsyms_sentinel"] {
            assert_eq!(state(&r, check).0, "clean", "{name}: {r:?}");
        }
        // Their inputs are `None`: unreadable is never clean.
        for check in ["kprobes", "interpreter"] {
            assert_eq!(state(&r, check).0, "unknown", "{name}: {r:?}");
        }
        assert_eq!(r.tamper, [], "{name}");
    }
}

/// An empty listing while the daemon's own sites are attached is a
/// filtered view (a rootkit's "fake disabled" `enabled_functions`).
#[test]
fn assess_empty_view_is_trace_filtered() {
    for (name, daemon, _, keywords) in LEGS {
        let (mut inp, sites, sentinel) = leg(daemon, keywords);
        inp.enabled_functions = Some(String::new());
        let r = assess(&inp, &sites, &sentinel);
        let (st, detail) = state(&r, "self_sentinel");
        assert_eq!(st, "finding", "{name}");
        assert!(detail.contains("security_bprm_check"), "{detail}");
        assert_eq!(r.tamper, [Tamper::TraceViewFiltered], "{name}");
    }
}

/// Review Focus 3: with no trampoline site to expect (T0 or T1), an empty
/// listing proves nothing.
#[test]
fn assess_no_sites_is_unknown() {
    let (mut inp, _, sentinel) = leg(LEGS[0].1, LEGS[0].3);
    inp.enabled_functions = Some(String::new());
    let r = assess(&inp, &[], &sentinel);
    assert_eq!(state(&r, "self_sentinel").0, "unknown");
    assert_eq!(r.tamper, []);
    // An unreadable listing is unknown too, sites or not.
    let (mut inp, sites, sentinel) = leg(LEGS[0].1, LEGS[0].3);
    inp.enabled_functions = None;
    let r = assess(&inp, &sites, &sentinel);
    assert_eq!(state(&r, "self_sentinel").0, "unknown");
    assert_eq!(state(&r, "watch_list").0, "unknown");
    assert_eq!(r.tamper, []);
}

/// A keyword filter on kallsyms (every `hook` line gone) is a filtered
/// symbol view.
#[test]
fn assess_hook_lines_removed_is_symbol_filtered() {
    for (name, daemon, _, keywords) in LEGS {
        let (mut inp, sites, sentinel) = leg(daemon, keywords);
        // What a view with every `hook` line gone lists.
        let view: String = sentinel
            .iter()
            .filter(|name| !name.contains("hook"))
            .map(|name| format!("ffffffff81000000 T {name}\n"))
            .collect();
        inp.kallsyms = Some(kallsyms_listed(view.as_bytes(), &sentinel).unwrap());
        let r = assess(&inp, &sites, &sentinel);
        let (st, detail) = state(&r, "kallsyms_sentinel");
        assert_eq!(st, "finding", "{name}");
        assert!(detail.contains("hook"), "{detail}");
        // The count and at most five names.
        assert!(detail.matches(", ").count() <= 4, "{detail}");
        assert_eq!(r.tamper, [Tamper::SymbolViewFiltered], "{name}");
    }
    // No kallsyms, or no sentinel to look for: unknown, never tamper.
    let (mut inp, sites, sentinel) = leg(LEGS[0].1, LEGS[0].3);
    let r = assess(&inp, &sites, &BTreeSet::new());
    assert_eq!(state(&r, "kallsyms_sentinel").0, "unknown");
    inp.kallsyms = None;
    let r = assess(&inp, &sites, &sentinel);
    assert_eq!(state(&r, "kallsyms_sentinel").0, "unknown");
    assert_eq!(r.tamper, []);
}

const TRACED: &str =
    "bpf_map_update_elem (1)    \ttramp: ftrace_caller+0x0/0x50 ->function_trace_call+0x0/0x150\n";

/// Review Focus 4: a legitimate tracer on a watch-list function is a
/// finding with its owner, never tamper.
#[test]
fn assess_function_tracer_is_finding_only() {
    let (mut inp, sites, sentinel) = leg(LEGS[1].1, LEGS[1].3);
    inp.enabled_functions.as_mut().unwrap().push_str(TRACED);
    let r = assess(&inp, &sites, &sentinel);
    assert_eq!(
        state(&r, "watch_list"),
        ("finding", "bpf_map_update_elem by function_trace_call")
    );
    assert_eq!(state(&r, "self_sentinel").0, "clean");
    assert_eq!(r.tamper, []);
}

/// A kprobe and a module's hook are findings with what the views say of
/// their owner.
#[test]
fn assess_kprobe_and_module_owner() {
    let (mut inp, sites, sentinel) = leg(LEGS[1].1, LEGS[1].3);
    inp.enabled_functions.as_mut().unwrap().push_str(
        "bpf_ringbuf_submit (1) R   \ttramp: 0xffffffffc0a01000 (fh_ftrace_thunk+0x0/0x30 [singularity])\n",
    );
    inp.kprobes = Some("ffffffff8f3f0d40  k  __x64_sys_bpf+0x0    [FTRACE]\n".into());
    let r = assess(&inp, &sites, &sentinel);
    assert_eq!(
        state(&r, "watch_list"),
        (
            "finding",
            "bpf_ringbuf_submit by fh_ftrace_thunk [singularity]; __x64_sys_bpf by kprobe"
        )
    );
    assert_eq!(state(&r, "kprobes").0, "clean");
    assert_eq!(r.tamper, []);
}

#[test]
fn assess_livepatched_is_not_a_finding() {
    let (mut inp, sites, sentinel) = leg(LEGS[1].1, LEGS[1].3);
    inp.enabled_functions.as_mut().unwrap().push_str(TRACED);
    inp.livepatch = Some(vec!["bpf_map_update_elem,1".into()]);
    let r = assess(&inp, &sites, &sentinel);
    assert_eq!(
        state(&r, "watch_list"),
        ("clean", "livepatched: bpf_map_update_elem")
    );
    assert_eq!(r.tamper, []);
}

#[test]
fn assess_jit_off() {
    let (mut inp, sites, sentinel) = leg(LEGS[1].1, LEGS[1].3);
    inp.jit_enable = Some("0\n".into());
    let r = assess(&inp, &sites, &sentinel);
    let (st, detail) = state(&r, "interpreter");
    assert_eq!(st, "finding");
    assert!(detail.starts_with("BPF interpreter in use"), "{detail}");
    for on in ["1\n", "2\n"] {
        inp.jit_enable = Some(on.into());
        assert_eq!(
            state(&assess(&inp, &sites, &sentinel), "interpreter").0,
            "clean"
        );
    }
    assert_eq!(r.tamper, []);
}

/// Review Focus 5: tracefs is read where it is mounted, the tracefs path
/// first; a view that is not there is `None` (unknown), never empty.
#[test]
fn read_inputs_tree() {
    let t = tempfile::tempdir().unwrap();
    let write = |rel: &str, text: &str| {
        let path = t.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    let sentinel = set(["add_taint", "nf_hook_slow"]);
    let none = read_inputs(t.path(), &sentinel);
    assert_eq!(none.enabled_functions, None);
    assert_eq!(none.kprobes, None);
    assert_eq!(none.livepatch, None);
    assert_eq!(none.kallsyms, None);
    assert_eq!(none.jit_enable, None);
    let r = assess(
        &none,
        &["security_bprm_check".to_string()],
        &BTreeSet::new(),
    );
    assert!(r.checks.iter().all(|c| c.state == "unknown"), "{r:?}");
    assert_eq!(r.tamper, []);

    write("sys/kernel/debug/tracing/enabled_functions", "debugfs\n");
    write("sys/kernel/debug/kprobes/list", "");
    write("proc/kallsyms", "0000000000000000 T add_taint\n");
    write("proc/sys/net/core/bpf_jit_enable", "1\n");
    std::fs::create_dir_all(t.path().join("sys/kernel/livepatch")).unwrap();
    let inp = read_inputs(t.path(), &sentinel);
    assert_eq!(inp.enabled_functions.as_deref(), Some("debugfs\n"));
    assert_eq!(inp.kprobes.as_deref(), Some(""));
    assert_eq!(inp.livepatch, Some(vec![]));
    assert_eq!(inp.kallsyms, Some(set(["add_taint"])));
    assert_eq!(inp.jit_enable.as_deref(), Some("1\n"));

    write("sys/kernel/tracing/enabled_functions", "tracefs\n");
    std::fs::create_dir_all(
        t.path()
            .join("sys/kernel/livepatch/patch1/vmlinux/bpf_map_update_elem,1"),
    )
    .unwrap();
    write("sys/kernel/livepatch/patch1/enabled", "1\n");
    let inp = read_inputs(t.path(), &sentinel);
    assert_eq!(inp.enabled_functions.as_deref(), Some("tracefs\n"));
    assert_eq!(
        inp.livepatch,
        Some(vec!["bpf_map_update_elem,1".to_string()])
    );
}
