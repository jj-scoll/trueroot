use std::collections::BTreeSet;

use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionKind, SymbolKind};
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
    // + ALERTS and ALERT_SEQ (the overflow ring for alerts) + FOREIGN_CODE
    // + RECOVER_WORK.
    // + SEED_FORKS and SEED_CTL (forks during seeding) + DAEMON_CGROUP.
    // + EXEC_EARLY and EXEC_WORK.
    assert_eq!(maps::ALL.len(), 71);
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

/// The maps v0.1.0-rc.2 leaves pinned, as in its released object: name,
/// type, key size, value size, entries, flags. The daemon replaces a pin that
/// differs from its own object with an empty map.
#[rustfmt::skip]
const RC2_PINS: &[(&str, u32, u32, u32, u32, u32)] = &[
    ("ANY_DIR_A", 1, 48, 4, 64, 0),
    ("ANY_DIR_B", 1, 48, 4, 64, 0),
    ("ARGV_WORK", 6, 4, 6152, 1, 0),
    ("AV_CONFIG", 2, 4, 8, 8, 0),
    ("AV_DENY", 1, 16, 40, 4096, 0),
    ("AV_DROPS", 6, 4, 8, 8, 0),
    ("CATALOGUE_ARGV", 1, 136, 16, 1024, 0),
    ("CATALOGUE_INODE", 1, 16, 16, 4096, 0),
    ("CONFIG", 2, 4, 8, 10, 0),
    ("DIR_CLASS_A", 1, 16, 8, 1024, 0),
    ("DIR_CLASS_B", 1, 16, 8, 1024, 0),
    ("DNS_HASH_KEY", 2, 4, 16, 1, 0),
    ("DNS_LEARNED", 1, 24, 32, 65536, 0),
    ("DNS_RESOLVERS", 1, 16, 4, 16, 0),
    ("DNS_SCRATCH", 6, 4, 744, 1, 0),
    ("DNS_SOCK", 1, 8, 32, 4096, 0),
    ("DROPS", 6, 4, 8, 16, 0),
    ("EGRESS_RULES_A", 2, 4, 16, 8, 0),
    ("EGRESS_RULES_B", 2, 4, 16, 8, 0),
    ("EGRESS_SETS_A", 2, 4, 280, 8, 0),
    ("EGRESS_SETS_B", 2, 4, 280, 8, 0),
    ("EVENTS", 27, 0, 112, 8388608, 0),
    ("EXEC_SCRATCH", 9, 4, 40, 16384, 0),
    ("FIM_DIR", 1, 16, 8, 4096, 0),
    ("FIM_INODE", 1, 16, 8, 16384, 0),
    ("GUARD_SCRATCH", 9, 4, 456, 1024, 0),
    ("GUARD_TEST", 2, 4, 56, 1, 0),
    ("HEARTBEAT", 2, 4, 8, 1, 0),
    ("ISOLATION", 2, 4, 16, 1, 0),
    ("ISO_ALLOW", 1, 32, 1, 64, 0),
    ("ISO_SAMPLE", 1, 32, 8, 64, 0),
    ("ISO_STATS", 6, 4, 8, 8, 0),
    ("LAUNCH_CFG_A", 2, 4, 8, 1, 0),
    ("LAUNCH_CFG_B", 2, 4, 8, 1, 0),
    ("LAUNCH_PARENTS_A", 1, 16, 1, 1024, 0),
    ("LAUNCH_PARENTS_B", 1, 16, 1, 1024, 0),
    ("LAUNCH_UNITS_A", 1, 128, 4, 1024, 0),
    ("LAUNCH_UNITS_B", 1, 128, 4, 1024, 0),
    ("LINEAGE_BY_TGID", 1, 4, 64, 65536, 0),
    ("NAMED_A", 1, 48, 4, 512, 0),
    ("NAMED_B", 1, 48, 4, 512, 0),
    ("NET_CTL", 2, 4, 8, 1, 0),
    ("NET_FLOWS", 1, 24, 32, 16384, 0),
    ("NET_STATS", 6, 4, 8, 18, 0),
    ("OBJ_CLASS_A", 1, 16, 4, 4096, 0),
    ("OBJ_CLASS_B", 1, 16, 4, 4096, 0),
    ("OPENERS_A", 1, 24, 1, 1024, 0),
    ("OPENERS_B", 1, 24, 1, 1024, 0),
    ("POLICY_SEL", 2, 4, 4, 1, 0),
    ("RESP_ACTIVE", 2, 4, 4, 1, 0),
    ("RESP_SESSIONS", 1, 16, 40, 64, 0),
    ("RULES_A", 1, 4, 200, 1024, 0),
    ("RULES_B", 1, 4, 200, 1024, 0),
    ("SELF_IDS", 1, 8, 1, 256, 0),
    ("SELF_SEEN", 9, 24, 16, 4096, 0),
    ("SEQ", 6, 4, 8, 1, 0),
    ("TASK_LINEAGE", 29, 4, 64, 0, 1),
    ("UNSAFE_FLAGS", 1, 64, 1, 1024, 0),
    ("UNTAGGED_OBJ_A", 1, 16, 16, 64, 0),
    ("UNTAGGED_OBJ_B", 1, 16, 16, 64, 0),
    ("WEB_UNITS", 1, 144, 16, 1024, 0),
    ("XCOUNT", 2, 4, 8, 8, 0),
];

/// The maps v0.1.0-rc.4 leaves pinned, read from the object in its released
/// binary.
#[rustfmt::skip]
const RC4_PINS: &[(&str, u32, u32, u32, u32, u32)] = &[
    ("ALERTS", 27, 0, 112, 1048576, 0),
    ("ALERT_SEQ", 6, 4, 8, 1, 0),
    ("ANY_DIR_A", 1, 48, 4, 64, 0),
    ("ANY_DIR_B", 1, 48, 4, 64, 0),
    ("ARGV_WORK", 6, 4, 6152, 1, 0),
    ("AV_CONFIG", 2, 4, 8, 8, 0),
    ("AV_DENY", 1, 16, 40, 4096, 0),
    ("AV_DROPS", 6, 4, 8, 8, 0),
    ("CATALOGUE_ARGV", 1, 136, 16, 1024, 0),
    ("CATALOGUE_INODE", 1, 16, 16, 4096, 0),
    ("CONFIG", 2, 4, 8, 10, 0),
    ("DAEMON_CGROUP", 2, 4, 8, 8, 0),
    ("DIR_CLASS_A", 1, 16, 8, 1024, 0),
    ("DIR_CLASS_B", 1, 16, 8, 1024, 0),
    ("DNS_HASH_KEY", 2, 4, 16, 1, 0),
    ("DNS_LEARNED", 1, 24, 32, 65536, 0),
    ("DNS_RESOLVERS", 1, 16, 4, 16, 0),
    ("DNS_SCRATCH", 6, 4, 744, 1, 0),
    ("DNS_SOCK", 1, 8, 32, 4096, 0),
    ("DROPS", 6, 4, 8, 16, 0),
    ("EGRESS_RULES_A", 2, 4, 16, 8, 0),
    ("EGRESS_RULES_B", 2, 4, 16, 8, 0),
    ("EGRESS_SETS_A", 2, 4, 280, 8, 0),
    ("EGRESS_SETS_B", 2, 4, 280, 8, 0),
    ("EVENTS", 27, 0, 112, 8388608, 0),
    ("EXEC_SCRATCH", 9, 4, 40, 16384, 0),
    ("FIM_DIR", 1, 16, 8, 4096, 0),
    ("FIM_INODE", 1, 16, 8, 16384, 0),
    ("FOREIGN_CODE", 1, 4, 8, 65536, 0),
    ("GUARD_SCRATCH", 9, 4, 456, 1024, 0),
    ("GUARD_TEST", 2, 4, 56, 1, 0),
    ("HEARTBEAT", 2, 4, 8, 1, 0),
    ("ISOLATION", 2, 4, 16, 1, 0),
    ("ISO_ALLOW", 1, 32, 1, 64, 0),
    ("ISO_SAMPLE", 1, 32, 8, 64, 0),
    ("ISO_STATS", 6, 4, 8, 8, 0),
    ("LAUNCH_CFG_A", 2, 4, 8, 1, 0),
    ("LAUNCH_CFG_B", 2, 4, 8, 1, 0),
    ("LAUNCH_PARENTS_A", 1, 16, 1, 1024, 0),
    ("LAUNCH_PARENTS_B", 1, 16, 1, 1024, 0),
    ("LAUNCH_UNITS_A", 1, 128, 4, 1024, 0),
    ("LAUNCH_UNITS_B", 1, 128, 4, 1024, 0),
    ("LINEAGE_BY_TGID", 1, 4, 64, 65536, 0),
    ("NAMED_A", 1, 48, 4, 512, 0),
    ("NAMED_B", 1, 48, 4, 512, 0),
    ("NET_CTL", 2, 4, 8, 1, 0),
    ("NET_FLOWS", 1, 24, 32, 16384, 0),
    ("NET_STATS", 6, 4, 8, 19, 0),
    ("OBJ_CLASS_A", 1, 16, 4, 4096, 0),
    ("OBJ_CLASS_B", 1, 16, 4, 4096, 0),
    ("OPENERS_A", 1, 24, 1, 1024, 0),
    ("OPENERS_B", 1, 24, 1, 1024, 0),
    ("POLICY_SEL", 2, 4, 4, 1, 0),
    ("RECOVER_WORK", 6, 4, 6152, 1, 0),
    ("RESP_ACTIVE", 2, 4, 4, 1, 0),
    ("RESP_SESSIONS", 1, 16, 40, 64, 0),
    ("RULES_A", 1, 4, 200, 1024, 0),
    ("RULES_B", 1, 4, 200, 1024, 0),
    ("SEED_CTL", 2, 4, 8, 2, 0),
    ("SEED_FORKS", 1, 16, 32, 16384, 0),
    ("SELF_IDS", 1, 8, 1, 256, 0),
    ("SELF_SEEN", 9, 24, 16, 4096, 0),
    ("SEQ", 6, 4, 8, 1, 0),
    ("TASK_LINEAGE", 29, 4, 64, 0, 1),
    ("UNSAFE_FLAGS", 1, 64, 1, 1024, 0),
    ("UNTAGGED_OBJ_A", 1, 16, 16, 64, 0),
    ("UNTAGGED_OBJ_B", 1, 16, 16, 64, 0),
    ("WEB_UNITS", 1, 144, 16, 1024, 0),
    ("XCOUNT", 2, 4, 8, 8, 0),
];

/// The names of `pins` that this version defines differently and so replaces.
fn replaced(pins: &[(&'static str, u32, u32, u32, u32, u32)]) -> Vec<&'static str> {
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    let mut names = Vec::new();
    for &(name, ty, key, value, entries, flags) in pins {
        let m = obj
            .maps
            .get(name)
            .unwrap_or_else(|| panic!("{name} missing"));
        let now = (
            m.map_type(),
            m.key_size(),
            m.value_size(),
            m.max_entries(),
            m.map_flags(),
        );
        if now != (ty, key, value, entries, flags) {
            println!(
                "{name}: {now:?}, was {:?}",
                (ty, key, value, entries, flags)
            );
            names.push(name);
        }
    }
    names
}

/// An upgrade from rc.2 keeps what its maps hold. In `CONFIG` that is the
/// policy generation: starting again at 1, it would give the alerts of one
/// policy the rule names of another.
#[test]
fn an_upgrade_from_rc2_keeps_its_maps() {
    // Counters, which start at 0 again: `net_stat::WOULD_DENY_LOST` is new.
    assert_eq!(replaced(RC2_PINS), [maps::NET_STATS]);
}

/// The same for rc.4, the version this one can go back to: there the same two
/// are replaced again. Each costs a row of `SELF_IDS` while the daemon loads
/// (`rc4_and_this_version_fit_in_self_ids_in_turn` counts two). Two maps are
/// new, and none is renamed or gone.
#[test]
fn an_upgrade_from_rc4_replaces_two_maps() {
    // What a process was started as is new in the first (docs/usage.md says
    // what its loss means). The second holds nothing between two execs.
    let want = [maps::FOREIGN_CODE, maps::RECOVER_WORK];
    assert_eq!(replaced(RC4_PINS), want);
    let theirs: BTreeSet<_> = RC4_PINS.iter().map(|p| p.0).collect();
    let ours: BTreeSet<_> = maps::ALL.iter().copied().collect();
    assert!(theirs.is_subset(&ours));
    let new: Vec<_> = ours.difference(&theirs).copied().collect();
    assert_eq!(new, [maps::EXEC_EARLY, maps::EXEC_WORK]);
}

/// The daemon's cgroups have a map of their own, so that `CONFIG` keeps its
/// size.
#[test]
fn object_has_the_daemon_cgroup_map() {
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    let m = obj.maps.get("DAEMON_CGROUP").expect("map missing");
    let config = obj.maps.get(maps::CONFIG).expect("map missing");
    assert_eq!(m.map_type(), config.map_type());
    assert_eq!((m.key_size(), m.value_size(), m.max_entries()), (4, 8, 8));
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

/// The fork program records the forks seeding has to know about.
#[test]
fn object_has_the_seeding_fork_record() {
    use trueroot_common::{SEED_FORKS_MAX, seed_ctl};
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    for (m, key, value, max) in [
        (maps::SEED_FORKS, 16, 32, SEED_FORKS_MAX as u32),
        (maps::SEED_CTL, 4, 8, seed_ctl::LEN),
    ] {
        assert!(maps::ALL.contains(&m), "{m} not in maps::ALL");
        let map = obj.maps.get(m).unwrap_or_else(|| panic!("{m} missing"));
        let got = (map.key_size(), map.value_size(), map.max_entries());
        assert_eq!(got, (key, value, max), "{m}");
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

/// The compiler keeps a policy to these, so they have to be the maps' own.
#[test]
fn policy_maps_hold_what_the_compiler_allows() {
    use trueroot_common::{DIR_CLASS_MAX, OBJ_CLASS_MAX, OPENERS_MAX, RULES_MAX};
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    for (map, max) in [
        ("OBJ_CLASS", OBJ_CLASS_MAX),
        ("DIR_CLASS", DIR_CLASS_MAX),
        ("RULES", RULES_MAX),
        ("OPENERS", OPENERS_MAX),
    ] {
        for set in ["A", "B"] {
            let name = format!("{map}_{set}");
            let m = obj.maps.get(&name).expect("map missing");
            assert_eq!(m.max_entries() as usize, max, "{name}");
        }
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

/// The program that makes up for a skipped exec program, with a walk state
/// of its own: the run it stands in for may be on the same CPU, preempted
/// in the middle of the other one.
#[test]
fn object_has_the_exec_recovery_program() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let syms = symbols_in(&file, "fexit/bprm_execve");
    assert!(syms.contains(&"trueroot_xrec"), "{syms:?}");
    let obj = aya_obj::Object::parse(EBPF_OBJ).unwrap();
    let size = |m: &str| obj.maps.get(m).map(aya_obj::Map::value_size);
    // As in 0.1.0-rc.4: a pin of that size may be one that 0.1.0-rc.3 left
    // unguarded and 0.1.0-rc.4 then took again and guarded. Another size makes
    // the loader replace it. ARGV_WORK keeps its size, and with it its pin.
    const RC4: u32 = 6152;
    assert_eq!(size(maps::ARGV_WORK), Some(RC4));
    assert_eq!(size(maps::RECOVER_WORK), Some(RC4 + 8));
}

/// The helper a `call` names, 0 for a call within the object.
fn helper(insn: &[u8]) -> Option<i32> {
    (insn[0] == 0x85).then(|| match insn[1] >> 4 {
        0 => i32::from_le_bytes(insn[4..8].try_into().unwrap()),
        _ => 0,
    })
}

/// The helper calls that can come next after instruction `at`, on any path.
fn next_calls(code: &[[u8; 8]], at: usize) -> Vec<(usize, i32)> {
    let (mut open, mut seen, mut found) = (vec![at + 1], BTreeSet::new(), BTreeSet::new());
    while let Some(i) = open.pop().filter(|i| *i < code.len()) {
        if !seen.insert(i) {
            continue;
        }
        let insn = &code[i];
        let to = |off: i64| usize::try_from(i as i64 + 1 + off).unwrap();
        // Read for jumps only: a store keeps its stack offset in this field.
        let off = || to(i16::from_le_bytes([insn[2], insn[3]]).into());
        match insn[0] {
            0x85 => {
                found.extend(helper(insn).map(|h| (i, h)));
            }
            0x95 => {}
            0x05 => open.push(off()),
            0x06 => open.push(to(i32::from_le_bytes(insn[4..].try_into().unwrap()).into())),
            // A 64-bit constant takes two.
            0x18 => open.push(i + 2),
            op if matches!(op & 7, 5 | 6) => open.extend([off(), i + 1]),
            _ => open.push(i + 1),
        }
    }
    found.into_iter().collect()
}

/// The offset field of a store is no jump: near the start of a program it
/// points in front of it.
#[test]
fn next_calls_reads_offsets_of_jumps_only() {
    let code = [
        // r0 = 0
        [0xb7, 0, 0, 0, 0, 0, 0, 0],
        // *(u64 *)(r10 - 8) = r0
        [0x7b, 0x0a, 0xf8, 0xff, 0, 0, 0, 0],
        // if r0 == 0 goto +1
        [0x15, 0, 1, 0, 0, 0, 0, 0],
        // call 2, call 3, exit
        [0x85, 0, 0, 0, 2, 0, 0, 0],
        [0x85, 0, 0, 0, 3, 0, 0, 0],
        [0x95, 0, 0, 0, 0, 0, 0, 0],
    ];
    assert_eq!(next_calls(&code, 0), [(3, 2), (4, 3)]);
}

/// The map that the helper call at `at` in the program section `sec` gets: the
/// one that was put in the first argument's register last. The instructions
/// before the call are read back to the next jump or call at most.
fn map_of_call(file: &object::File<'_>, sec: &str, at: usize) -> String {
    let insns = section(file, sec);
    let insn = |i: usize| &insns[i * 8..][..8];
    let load = (0..at)
        .rev()
        // The second half of a 64-bit constant has the opcode 0.
        .take_while(|&i| !matches!(insn(i)[0] & 7, 5 | 6))
        .find(|&i| insn(i)[0] != 0 && insn(i)[1] & 0xf == 1 && !matches!(insn(i)[0] & 7, 2 | 3))
        .unwrap_or_else(|| panic!("{sec}: no map before the call at {at}"));
    assert_eq!(insn(load)[0], 0x18, "{sec}: no constant at {load}");
    let code = file.section_by_name(sec).unwrap();
    let (_, reloc) = code
        .relocations()
        .find(|(offset, _)| *offset == load as u64 * 8)
        .unwrap_or_else(|| panic!("{sec}: the constant at {load} is no map"));
    let object::RelocationTarget::Symbol(index) = reloc.target() else {
        panic!("{sec}: {reloc:?}");
    };
    file.symbol_by_index(index).unwrap().name().unwrap().into()
}

/// A new process can get the pid of one whose exit left a lineage row
/// behind. With a parent that has no lineage nothing is written over the
/// row, so the fork program has to remove it.
///
/// Seeding may have written the row for this very child, always after the
/// child's task storage. So the program looks at the storage once the row is
/// gone, and not before, and writes the row again if there is a value. It
/// looks nowhere else for one, and counts a row it could not write.
///
/// The other row it removes is the one in `FOREIGN_CODE`, when the parent has
/// none there. No look at the storage follows that. The exit program removes
/// one row from each.
#[test]
fn the_fork_program_removes_a_map_row() {
    const LOOKUP: i32 = 1;
    const UPDATE: i32 = 2;
    const DELETE: i32 = 3;
    const STORAGE_GET: i32 = 156;
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let code = |sec: &str| -> Vec<[u8; 8]> {
        let insns = section(&file, sec).chunks_exact(8);
        insns.map(|i| i.try_into().unwrap()).collect()
    };
    let deletes = |code: &[[u8; 8]]| -> Vec<usize> {
        let is_delete = |i: &usize| helper(&code[*i]) == Some(DELETE);
        (0..code.len()).filter(is_delete).collect()
    };
    const EXIT: &str = "tp_btf/sched_process_exit";
    const FORK: &str = "tp_btf/sched_process_fork";
    let ended: Vec<_> = deletes(&code(EXIT))
        .into_iter()
        .map(|d| map_of_call(&file, EXIT, d))
        .collect();
    let mut sorted = ended.clone();
    sorted.sort();
    assert_eq!(sorted, [maps::FOREIGN_CODE, maps::LINEAGE_BY_TGID]);
    let fork = code(FORK);
    for d in deletes(&fork) {
        let looks = matches!(next_calls(&fork, d)[..], [(_, STORAGE_GET)]);
        let want = if looks {
            maps::LINEAGE_BY_TGID
        } else {
            maps::FOREIGN_CODE
        };
        assert_eq!(map_of_call(&file, FORK, d), want, "the delete at {d}");
    }
    let after: Vec<_> = deletes(&fork)
        .into_iter()
        .map(|d| next_calls(&fork, d))
        .collect();
    assert_eq!(after.len(), 2, "after the deletes: {after:?}");
    let looks: Vec<usize> = after
        .iter()
        .filter_map(|next| match next[..] {
            [(look, STORAGE_GET)] => Some(look),
            _ => None,
        })
        .collect();
    let [look] = looks[..] else {
        panic!("after the deletes: {after:?}");
    };
    let [(put, UPDATE)] = next_calls(&fork, look)[..] else {
        panic!("after the read: {:?}", next_calls(&fork, look));
    };
    // The counter's slot.
    let [(_, LOOKUP)] = next_calls(&fork, put)[..] else {
        panic!("after the update: {:?}", next_calls(&fork, put));
    };
}

/// The programs whose code refers to the global `name`.
fn programs_that_read<'a>(file: &'a object::File<'a>, name: &str) -> BTreeSet<&'a str> {
    let global = file
        .symbols()
        .find(|s| s.name() == Ok(name) && s.is_definition())
        .unwrap_or_else(|| panic!("{name} missing from embedded eBPF object"));
    let range = global.address()..global.address() + global.size();
    let mut found = BTreeSet::new();
    for code in file.sections().filter(|s| s.kind() == SectionKind::Text) {
        let insns = code.data().unwrap();
        for (at, reloc) in code.relocations() {
            let RelocationTarget::Symbol(index) = reloc.target() else {
                continue;
            };
            let target = file.symbol_by_index(index).unwrap();
            // The symbol can be the section: the instruction has the rest.
            let imm = &insns[at as usize + 4..][..4];
            let imm = i32::from_le_bytes(imm.try_into().unwrap());
            let address = target.address().wrapping_add_signed(imm.into());
            if target.section_index() != global.section_index() || !range.contains(&address) {
                continue;
            }
            found.extend(
                file.symbols()
                    .filter(|s| s.kind() == SymbolKind::Text)
                    .filter(|s| s.section_index() == Some(code.index()))
                    .filter(|s| (s.address()..s.address() + s.size()).contains(&at))
                    .filter_map(|s| s.name().ok()),
            );
        }
    }
    found
}

/// Whether the tags that `trueroot_xcred` left are those of this exec, or of
/// an earlier one that nothing recorded, shows in a mark that no two execs of
/// a process share: the kernel's count of its execs. The program that leaves
/// the mark and both that record an exec have to read that count. So does the
/// one that records the end of a process: it wakes the daemon if nothing
/// recorded the last exec.
///
/// The address of the process's memory is no such mark. Of three execs A, B
/// and C, C can get the memory that A had. If nothing recorded A, and no
/// program ran for B, C would keep A's tags.
#[test]
fn the_mark_of_early_tags_is_the_count_of_execs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let readers = programs_that_read(&file, "OFF_TASK_SELF_EXEC_ID");
    let want = [
        "trueroot_exec",
        "trueroot_exit",
        "trueroot_xcred",
        "trueroot_xrec",
    ];
    assert_eq!(readers, BTreeSet::from(want));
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
    let map = obj.maps.get(maps::FOREIGN_CODE).expect("map missing");
    let want = size_of::<trueroot_common::foreign::StartRow>();
    assert_eq!((map.value_size() as usize, want), (32, 32));
}

/// `trueroot_bprm` makes a `FOREIGN_CODE` row, not only changes one: a
/// process with lineage and none after an exec is one whose exec began before
/// the program was attached.
#[test]
fn the_program_before_an_exec_makes_a_row() {
    const UPDATE: i32 = 2;
    const SEC: &str = "fentry/security_bprm_check";
    let file = object::File::parse(EBPF_OBJ).unwrap();
    let program = file.symbol_by_name("trueroot_bprm").unwrap();
    let first = program.address() as usize / 8;
    let code = section(&file, SEC);
    let updates = (first..first + program.size() as usize / 8)
        .filter(|&i| helper(&code[i * 8..][..8]) == Some(UPDATE));
    let maps: Vec<_> = updates.map(|i| map_of_call(&file, SEC, i)).collect();
    assert!(maps.contains(&maps::FOREIGN_CODE.into()), "{maps:?}");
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

/// The loader writes it; a name it does not find would fail every load.
#[test]
fn object_has_the_net_task_storage_global() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    assert!(file.symbols().any(|s| s.name() == Ok("NET_TASK_STORAGE")));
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
/// the signal and the limit guard, and the cgroup guard with the tracepoint that follows
/// the daemon.
#[test]
fn object_has_the_selfprot_programs() {
    let file = object::File::parse(EBPF_OBJ).unwrap();
    for (sec, prog) in [
        ("lsm/sb_umount", "trueroot_spum"),
        ("lsm/move_mount", "trueroot_spmv"),
        ("lsm/sb_mount", "trueroot_spmnt"),
        ("lsm/file_open", "trueroot_spfo"),
        ("lsm/file_send_sigiotask", "trueroot_sigio"),
        ("lsm/task_setrlimit", "trueroot_rlim"),
        ("lsm/file_open", "trueroot_spcg"),
        ("tp_btf/cgroup_attach_task", "trueroot_spcm"),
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
