use object::{Object, ObjectSection, ObjectSymbol};
use trueroot::ebpf_obj::EBPF_OBJ;
use trueroot_common::maps;

/// Names of the symbols defined in section `name`.
fn symbols_in<'a>(file: &'a object::File<'a>, name: &str) -> Vec<&'a str> {
    let idx = file
        .section_by_name(name)
        .unwrap_or_else(|| panic!("section {name:?} missing from embedded eBPF object"))
        .index();
    file.symbols()
        .filter(|s| s.section_index() == Some(idx) && s.is_definition())
        .filter_map(|s| s.name().ok())
        .collect()
}

#[test]
fn object_declares_every_contract_map() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let defined = symbols_in(&file, ".maps");
    for m in maps::ALL {
        assert!(
            defined.contains(m),
            "map {m} missing from .maps: {defined:?}"
        );
    }
    // 49 + LAUNCH_UNITS_A/B (K2 6(b)) + WEB_UNITS (web-runtime slice 4)
    // + SEQ (EDR item 4) + SELF_SEEN (self-protection
    // relief iii-b) + UNTAGGED_OBJ_A/B (issue #83) + XCOUNT (item 8 C)
    // + AV_DENY, AV_CONFIG and AV_DROPS (W2) + ANY_DIR_A/B (W1 open item 7)
    // + ALERTS and ALERT_SEQ (the overflow ring for alerts) + FOREIGN_CODE.
    assert_eq!(maps::ALL.len(), 65);
    assert!(maps::ALL.contains(&maps::XCOUNT));
    assert!(maps::ALL.contains(&maps::SELF_SEEN));
    assert!(maps::ALL.contains(&maps::WEB_UNITS));
    assert!(maps::ALL.contains(&maps::SEQ));
    // The suffix scan's key is on the stack: in a per-CPU map a scan that
    // preempts another on the same CPU replaces the other's key.
    assert!(!defined.contains(&"SUFFIX_KEY"));
    for m in [maps::FIM_INODE, maps::FIM_DIR] {
        assert!(maps::ALL.contains(&m), "{m} not in maps::ALL");
    }
}

/// The overflow ring for alerts has a size of its own, and its own sequence:
/// an alert in it would read as a gap among the records of `EVENTS`.
#[test]
fn object_has_the_alert_ring() {
    assert_eq!(trueroot_common::ALERT_RING_BYTES, 1 << 20);
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    for (m, want) in [
        (maps::ALERTS, trueroot_common::ALERT_RING_BYTES),
        (maps::ALERT_SEQ, 1),
    ] {
        assert!(maps::ALL.contains(&m), "{m} not in maps::ALL");
        let map = obj.maps.get(m).unwrap_or_else(|| panic!("{m} missing"));
        assert_eq!(map.max_entries(), want, "{m}");
    }
}

/// The launch guard's `parent_allow` maps hold 1024 entries per policy set
/// (was 64), the bounds `policy check` enforces.
#[test]
fn launch_allow_maps_hold_1024_entries() {
    use trueroot_common::{LAUNCH_PARENTS_MAX, LAUNCH_UNITS_MAX};
    assert_eq!((LAUNCH_UNITS_MAX, LAUNCH_PARENTS_MAX), (1024, 1024));
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    for (m, want) in [
        (maps::LAUNCH_UNITS_A, LAUNCH_UNITS_MAX),
        (maps::LAUNCH_UNITS_B, LAUNCH_UNITS_MAX),
        (maps::LAUNCH_PARENTS_A, LAUNCH_PARENTS_MAX),
        (maps::LAUNCH_PARENTS_B, LAUNCH_PARENTS_MAX),
    ] {
        let max = obj
            .maps
            .get(m)
            .unwrap_or_else(|| panic!("{m} missing"))
            .max_entries();
        assert_eq!(max as usize, want, "{m}");
    }
}

/// U10 (issue #83): the untagged decoy maps, one per policy set, each
/// holding `UNTAGGED_OBJ_MAX` (64) inodes, the bound `check` enforces.
#[test]
fn untagged_obj_maps_hold_their_cap() {
    use trueroot_common::{InodeKey, UNTAGGED_OBJ_MAX, UntaggedEntry};
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    for m in [maps::UNTAGGED_OBJ_A, maps::UNTAGGED_OBJ_B] {
        let map = obj.maps.get(m).unwrap_or_else(|| panic!("{m} missing"));
        assert_eq!(map.max_entries() as usize, UNTAGGED_OBJ_MAX, "{m}");
        assert_eq!(map.key_size() as usize, size_of::<InodeKey>(), "{m}");
        assert_eq!(map.value_size() as usize, size_of::<UntaggedEntry>(), "{m}");
    }
}

/// Web-runtime slice 5 (owner ruling 2026-12-09): `NAMED_A` and `NAMED_B`
/// hold `NAMED_MAX` (512) names of files that do not exist yet; the
/// userspace budget tests read the same constant.
#[test]
fn named_maps_hold_their_cap() {
    use trueroot_common::{NAMED_MAX, NameKey};
    assert_eq!(NAMED_MAX, 512);
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    for m in [maps::NAMED_A, maps::NAMED_B] {
        let map = obj.maps.get(m).unwrap_or_else(|| panic!("{m} missing"));
        assert_eq!(map.max_entries() as usize, NAMED_MAX, "{m}");
        assert_eq!(map.key_size() as usize, size_of::<NameKey>(), "{m}");
    }
}

/// Web-runtime slice 4: `WEB_UNITS` holds `WEB_UNITS_MAX` (exe, unit)
/// rows; `resolve` rejects the rows past it.
#[test]
fn web_units_map_holds_its_cap() {
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    let m = obj.maps.get(maps::WEB_UNITS).expect("WEB_UNITS missing");
    assert_eq!(m.max_entries() as usize, trueroot_common::WEB_UNITS_MAX);
    assert_eq!(
        m.key_size() as usize,
        size_of::<trueroot_common::WebUnitKey>()
    );
}

/// `CATALOGUE_INODE` holds two full catalogues: a refresh adds the new rows
/// before it removes the old ones, and `resolve` stops at
/// `INODE_ROWS_MAX`.
#[test]
fn catalogue_inode_map_holds_two_catalogues() {
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    let m = obj.maps.get(maps::CATALOGUE_INODE).expect("map missing");
    let rows = trueroot::catalogue::INODE_ROWS_MAX;
    assert!(m.max_entries() as usize >= 2 * rows);
}

#[test]
fn object_has_the_task6_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let exec = symbols_in(&file, "tp_btf/sched_process_exec");
    assert!(exec.contains(&"trueroot_exec"), "{exec:?}");
    assert!(exec.contains(&"test_reject_exec"), "{exec:?}");
    let lsm = symbols_in(&file, "lsm/file_open");
    assert!(lsm.contains(&"trueroot_fopen"), "{lsm:?}");
    assert!(lsm.contains(&"test_verifier_reject"), "{lsm:?}");
    for name in ["trueroot_exec", "trueroot_fopen"] {
        assert!(
            name.len() <= 15,
            "{name} exceeds the kernel's 15-byte program name"
        );
    }
}

#[test]
fn object_has_the_task9_core_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (sec, prog) in [
        ("tp_btf/sched_process_fork", "trueroot_fork"),
        ("tp_btf/sched_process_exit", "trueroot_exit"),
        ("fentry/security_bprm_check", "trueroot_bprm"),
    ] {
        let syms = symbols_in(&file, sec);
        assert!(syms.contains(&prog), "{sec}: {syms:?}");
        assert!(prog.starts_with("trueroot_") && prog.len() <= 15, "{prog}");
    }
}

/// Item 8 C: the trampoline side of the cross-hook exec count, one program
/// per place the counted function's return value sits in the context.
#[test]
fn object_has_the_cross_hook_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (sec, prog) in [
        ("fexit/bprm_execve", "trueroot_xok"),
        ("fexit/bprm_execve", "trueroot_xok4"),
        ("fexit/begin_new_exec", "trueroot_xbne"),
    ] {
        let syms = symbols_in(&file, sec);
        assert!(syms.contains(&prog), "{sec}: {syms:?}");
        assert!(prog.starts_with("trueroot_") && prog.len() <= 15, "{prog}");
    }
    // `--test-reject-program bprm_execve` loads this in their place.
    let syms = symbols_in(&file, "fexit/bprm_execve");
    assert!(syms.contains(&"test_reject_fexit"), "{syms:?}");
}

/// The mark that voids an opener exception: the program on the LSM hook and
/// its twin, and a map with room for as many processes as the lineage mirror.
#[test]
fn object_has_the_foreign_code_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (sec, prog) in [
        ("lsm/mmap_file", "trueroot_fcode"),
        ("fentry/security_mmap_file", "trueroot_fcodef"),
    ] {
        let syms = symbols_in(&file, sec);
        assert!(syms.contains(&prog), "{sec}: {syms:?}");
        assert!(prog.starts_with("trueroot_") && prog.len() <= 15, "{prog}");
    }
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    let rows = |m: &str| obj.maps.get(m).expect("map missing").max_entries();
    assert_eq!(rows(maps::FOREIGN_CODE), rows(maps::LINEAGE_BY_TGID));
}

/// Every offset the loader writes exists in the object (`override_global`
/// with `must_exist` would otherwise fail every load).
#[test]
fn object_has_every_btf_offset_global() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let names: Vec<&str> = file.symbols().filter_map(|s| s.name().ok()).collect();
    for (global, ..) in trueroot::btf::OFFSETS {
        assert!(
            names.contains(global),
            "{global} missing from the eBPF object"
        );
    }
}

/// W1: each inode hook has an LSM program and an fentry twin on
/// `security_<hook>`, the twin named as the LSM program plus `f`.
#[test]
fn object_has_the_w1_file_hook_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (hook, prog) in [
        ("inode_create", "trueroot_icre"),
        ("inode_mknod", "trueroot_imkn"),
        ("inode_mkdir", "trueroot_imkd"),
        ("inode_symlink", "trueroot_isym"),
        ("inode_unlink", "trueroot_iunl"),
        ("inode_rmdir", "trueroot_irmd"),
        ("inode_link", "trueroot_ilnk"),
        ("inode_rename", "trueroot_iren"),
        ("inode_setattr", "trueroot_isat"),
        ("inode_setxattr", "trueroot_isxa"),
        ("inode_removexattr", "trueroot_irxa"),
        ("inode_set_acl", "trueroot_isac"),
        ("inode_remove_acl", "trueroot_irac"),
    ] {
        let lsm = symbols_in(&file, &format!("lsm/{hook}"));
        assert!(lsm.contains(&prog), "lsm/{hook}: {lsm:?}");
        let twin = format!("{prog}f");
        let fentry = symbols_in(&file, &format!("fentry/security_{hook}"));
        assert!(
            fentry.contains(&twin.as_str()),
            "fentry/security_{hook}: {fentry:?}"
        );
        assert!(twin.len() <= 15, "{twin} exceeds the kernel's 15 bytes");
    }
    // The three hooks whose dentry moved have a second program and twin.
    for (hook, prog) in [
        ("inode_setattr", "trueroot_isat1"),
        ("inode_setxattr", "trueroot_isxa1"),
        ("inode_removexattr", "trueroot_irxa1"),
    ] {
        let lsm = symbols_in(&file, &format!("lsm/{hook}"));
        assert!(lsm.contains(&prog), "lsm/{hook}: {lsm:?}");
        let twin = format!("{prog}f");
        let fentry = symbols_in(&file, &format!("fentry/security_{hook}"));
        assert!(
            fentry.contains(&twin.as_str()),
            "fentry/security_{hook}: {fentry:?}"
        );
        assert!(twin.len() <= 15, "{twin} exceeds the kernel's 15 bytes");
    }
}

fn section<'a>(file: &'a object::File<'a>, name: &str) -> &'a [u8] {
    file.section_by_name(name)
        .unwrap_or_else(|| panic!("section {name:?} missing from embedded eBPF object"))
        .data()
        .unwrap_or_else(|e| panic!("section {name:?} unreadable: {e}"))
}

#[test]
fn license_section_is_dual_mit_gpl() {
    let file = object::File::parse(EBPF_OBJ).expect("embedded eBPF object is a parseable ELF");
    assert_eq!(
        file.architecture(),
        object::Architecture::Bpf,
        "embedded object is not a BPF object (host build mis-wired?)"
    );
    assert_eq!(file.kind(), object::ObjectKind::Relocatable);
    assert_eq!(section(&file, "license"), b"Dual MIT/GPL\0");
}

#[test]
fn object_has_the_task13_policy_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    // T1/T0 audit-only fallback for the LSM `trueroot_fopen`.
    let syms = symbols_in(&file, "fentry/security_file_open");
    assert!(syms.contains(&"trueroot_fopenf"), "{syms:?}");
    assert!("trueroot_fopenf".len() <= 15);
    // `current->mm->exe_file` (the opener) needs this offset.
    let names: Vec<&str> = file.symbols().filter_map(|s| s.name().ok()).collect();
    assert!(
        names.contains(&"OFF_MM_EXE_FILE"),
        "OFF_MM_EXE_FILE missing"
    );
    assert!(
        trueroot::btf::OFFSETS
            .iter()
            .any(|(g, _, alts)| *g == "OFF_MM_EXE_FILE"
                && *alts == [&[("mm_struct", "exe_file")][..]])
    );
}

/// Phase 2 preparatory change: the offsets W1/W2/W3 share have their
/// globals in the object (no program reads them yet, so nothing but the
/// `no_mangle` keeps them).
#[test]
fn object_has_the_phase2_shared_offsets() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let names: Vec<&str> = file.symbols().filter_map(|s| s.name().ok()).collect();
    for g in [
        "OFF_DENTRY_PARENT",
        "OFF_DENTRY_INODE",
        "OFF_DENTRY_FLAGS",
        "OFF_FILE_MODE",
    ] {
        assert!(names.contains(&g), "{g} missing from the eBPF object");
        assert!(
            trueroot::btf::OFFSETS.iter().any(|(o, ..)| *o == g),
            "{g} missing from OFFSETS"
        );
    }
}

/// W1 Task 9: the launch guard and the test-only second program on its hook
/// (`--test-extra-bprm`, the G-15 cost measurement).
#[test]
fn object_has_the_guard_and_the_bprm_noop() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let syms = symbols_in(&file, "lsm/bprm_check_security");
    // `trueroot_xtgt`: the `exec_target` policy walk (issue #86); its twin
    // is on `security_bprm_check` beside the core `trueroot_bprm`.
    let fentry = symbols_in(&file, "fentry/security_bprm_check");
    assert!(fentry.contains(&"trueroot_xtgtf"), "{fentry:?}");
    assert!(fentry.contains(&"trueroot_bprm"), "{fentry:?}");
    for prog in ["trueroot_guard", "test_bprm_noop", "trueroot_xtgt"] {
        assert!(syms.contains(&prog), "{syms:?}");
        assert!(prog.len() <= 15, "{prog}");
    }
    assert!(
        symbols_in(&file, ".rodata").contains(&"PAGE_OFFSET_BASE_ADDR")
            || file
                .symbols()
                .any(|s| object::ObjectSymbol::name(&s) == Ok("PAGE_OFFSET_BASE_ADDR")),
        "PAGE_OFFSET_BASE_ADDR is not a global of the object"
    );
}

/// W4: the five net programs and their always-rejected stand-ins.
#[test]
fn object_has_the_net_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (sec, progs) in [
        (
            "cgroup/connect4",
            &["trueroot_conn4", "test_reject_conn"][..],
        ),
        ("cgroup/connect6", &["trueroot_conn6"]),
        ("cgroup/sendmsg4", &["trueroot_send4"]),
        ("cgroup/sendmsg6", &["trueroot_send6"]),
        ("cgroup_skb/ingress", &["trueroot_dnsin", "test_reject_skb"]),
    ] {
        let syms = symbols_in(&file, sec);
        for prog in progs {
            assert!(syms.contains(prog), "{sec}: {syms:?}");
        }
    }
}

/// W3 Task 14: the close observer candidates, the two mount observers and
/// the always-rejected fentry stand-in. aya names an fentry section after
/// the function the macro was given; the loader attaches each program to
/// the function its `Hook` names.
#[test]
fn object_has_the_fim_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (sec, prog) in [
        ("fentry/security_file_release", "trueroot_frel"),
        ("fentry/security_file_free", "trueroot_ffree"),
        ("fentry/__fput", "trueroot_fput"),
        ("fentry/security_sb_mount", "trueroot_sbmnt"),
        ("fentry/security_move_mount", "trueroot_mvmnt"),
        ("fentry/security_file_free", "test_reject_fentry"),
    ] {
        let syms = symbols_in(&file, sec);
        assert!(syms.contains(&prog), "{sec}: {syms:?}");
    }
    let names: Vec<&str> = file.symbols().filter_map(|s| s.name().ok()).collect();
    assert!(
        names.contains(&"OFF_PATH_DENTRY"),
        "OFF_PATH_DENTRY missing"
    );
}

/// Item 5 self-protection: the bpffs mount guards and the procfs open guard,
/// each an LSM program on its own hook.
#[test]
fn object_has_the_selfprot_mount_and_proc_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (sec, prog) in [
        ("lsm/sb_umount", "trueroot_spum"),
        ("lsm/move_mount", "trueroot_spmv"),
        ("lsm/sb_mount", "trueroot_spmnt"),
        ("lsm/file_open", "trueroot_spfo"),
    ] {
        let syms = symbols_in(&file, sec);
        assert!(syms.contains(&prog), "{sec}: {syms:?}");
        assert!(prog.len() <= 15, "{prog}");
    }
}

/// W5 Task 8: the response task iterator, loaded on demand.
#[test]
fn object_has_the_response_iterator() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let syms = symbols_in(&file, "iter/task");
    assert!(syms.contains(&"trueroot_iter"), "{syms:?}");
    assert!("trueroot_iter".len() <= 15);
}

/// W2: the `av` group's program, and the deny table at the size and
/// layout userspace writes.
#[test]
fn object_has_the_av_mmap_program_and_maps() {
    use trueroot_common::{AvDenyEntry, InodeKey, av_config_idx, av_drop_idx};
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let lsm = symbols_in(&file, "lsm/mmap_file");
    assert!(lsm.contains(&"trueroot_avmmap"), "{lsm:?}");
    assert!("trueroot_avmmap".len() <= 15);
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    let deny = obj.maps.get(maps::AV_DENY).expect("AV_DENY missing");
    assert_eq!(deny.max_entries(), 4096);
    assert_eq!(deny.key_size() as usize, size_of::<InodeKey>());
    assert_eq!(deny.value_size() as usize, size_of::<AvDenyEntry>());
    let config = obj.maps.get(maps::AV_CONFIG).expect("AV_CONFIG missing");
    assert_eq!(config.max_entries(), av_config_idx::LEN);
    let drops = obj.maps.get(maps::AV_DROPS).expect("AV_DROPS missing");
    assert_eq!(drops.max_entries(), av_drop_idx::LEN);
}

/// W5 Task 10: the response group's fork deny.
#[test]
fn object_has_the_response_lsm_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let syms = symbols_in(&file, "lsm/task_alloc");
    assert!(syms.contains(&"trueroot_rfork"), "{syms:?}");
    // The kernel keeps 15 bytes of a program name; the scenarios find the
    // programs by it.
    assert!(syms.iter().all(|s| s.len() <= 15), "{syms:?}");
}

/// The inherit-only programs: lineage at `task_alloc` where the fork deny
/// is not attached, as an LSM program and as its fentry twin.
#[test]
fn object_has_the_inherit_only_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let lsm = symbols_in(&file, "lsm/task_alloc");
    assert!(lsm.contains(&"trueroot_ifork"), "{lsm:?}");
    let fentry = symbols_in(&file, "fentry/security_task_alloc");
    assert_eq!(fentry, ["trueroot_iforkf"]);
    assert!("trueroot_iforkf".len() <= 15);
}

/// The instructions of `program`, eight bytes each.
fn instructions<'a>(file: &'a object::File<'a>, program: &str) -> Vec<&'a [u8]> {
    let sym = file
        .symbols()
        .find(|s| s.name() == Ok(program) && s.is_definition())
        .unwrap_or_else(|| panic!("{program} missing from embedded eBPF object"));
    let section = file
        .section_by_index(sym.section_index().unwrap())
        .unwrap()
        .data()
        .unwrap();
    let start = usize::try_from(sym.address()).unwrap();
    let size = usize::try_from(sym.size()).unwrap();
    section[start..start + size].chunks_exact(8).collect()
}

/// An ACL program is the attribute program for a dentry at position 1: it
/// reads the same argument and has the same hook bit. Only
/// `inode_set_acl` differs, in where the LSM program finds the return value
/// of the program before it: it has four parameters, `inode_setxattr` six.
#[test]
fn acl_programs_are_the_attribute_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (acl, xattr) in [
        ("trueroot_isacf", "trueroot_isxa1f"),
        ("trueroot_irac", "trueroot_irxa1"),
        ("trueroot_iracf", "trueroot_irxa1f"),
    ] {
        assert!(
            instructions(&file, acl) == instructions(&file, xattr),
            "{acl} is not {xattr}"
        );
    }
    let acl = instructions(&file, "trueroot_isac");
    let xattr = instructions(&file, "trueroot_isxa1");
    assert_eq!(acl.len(), xattr.len());
    let differ: Vec<_> = acl.iter().zip(&xattr).filter(|(a, x)| a != x).collect();
    let [(a, x)] = differ[..] else {
        panic!("{} instructions differ", differ.len());
    };
    // Bytes 2 and 3 are the offset of a load: eight bytes a parameter.
    assert_eq!((a[2], x[2]), (4 * 8, 6 * 8));
    assert_eq!((a[0], a[1], &a[3..]), (x[0], x[1], &x[3..]));
}

/// The policy walk tests `DCACHE_DISCONNECTED`, 0x20 in the supported
/// kernels, in the dentry's flags. An attribute program tests no other flag of that value.
#[test]
fn the_policy_walk_tests_the_disconnected_flag() {
    const AND_IMM: [u8; 2] = [0x54, 0x57];
    const JSET_IMM: [u8; 2] = [0x45, 0x46];
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let tests = instructions(&file, "trueroot_isxa1f")
        .into_iter()
        .filter(|i| AND_IMM.contains(&i[0]) || JSET_IMM.contains(&i[0]))
        .filter(|i| i[4..] == 0x20u32.to_le_bytes())
        .count();
    assert_eq!(tests, 1);
}
