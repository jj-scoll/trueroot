use core::mem::{align_of, size_of};
use trueroot_common::{
    DirClass, EventHeader, FLAG_MAX, FlagKey, GuardTest, InodeKey, IsoAllowKey, IsolationState,
    IterTaskRec, LaunchCfg, NameKey, RawExec, RawExecTags, RawFork, RawLaunchGuard, RawPolicyMatch,
    RawSelfProtection, RuleEntry, RuleSet, SelfId, SessionMark, SessionRef, TaskLineage, tags,
};

#[test]
fn tag_bits_are_distinct_powers_of_two_and_or_to_all() {
    let all = [
        tags::AGENT,
        tags::PKG_INSTALL,
        tags::AGENT_UNSAFE_LAUNCH,
        tags::ORPHAN_OF,
        tags::PKG_MANAGER,
        tags::WEB_RUNTIME,
        tags::WEB_SPAWN,
        tags::HANDOFF,
    ];
    let mut acc = 0u32;
    for t in all {
        assert!(t.is_power_of_two(), "{t} is not a power of two");
        assert_eq!(acc & t, 0, "{t} overlaps an earlier tag");
        acc |= t;
    }
    assert_eq!(acc, tags::ALL);
    assert_eq!(tags::HANDOFF, 128);
    assert_eq!(tags::ALL, 255);
}

/// Web-runtime slice 1: the self class still guards the Phase 0 tags
/// (no new deny), and a reparented process holding only PKG_MANAGER still
/// becomes ORPHAN_OF (owner ruling 2026-12-04), but a web runtime does not.
#[test]
fn self_guard_and_orphan_trigger_masks() {
    assert_eq!(
        tags::SELF_GUARDED & !tags::HANDOFF,
        tags::AGENT | tags::PKG_INSTALL | tags::AGENT_UNSAFE_LAUNCH | tags::ORPHAN_OF
    );
    assert_eq!(tags::SELF_GUARDED & !tags::HANDOFF, 31 & !tags::PKG_MANAGER);
    assert_ne!(tags::ORPHAN_TRIGGER & tags::PKG_MANAGER, 0);
    assert_ne!(tags::ORPHAN_TRIGGER & tags::WEB_SPAWN, 0);
    assert_eq!(tags::ORPHAN_TRIGGER & tags::WEB_RUNTIME, 0);
}

/// Phase 3 slice H (owner answers 4 and 5, 2026-12-10): a reparented
/// process holding only HANDOFF does not become ORPHAN_OF (a forking
/// service daemonises by design), and the self class guards HANDOFF.
#[test]
fn orphan_trigger_excludes_handoff() {
    assert_eq!(tags::ORPHAN_TRIGGER & tags::HANDOFF, 0);
    assert_eq!(
        tags::ORPHAN_TRIGGER,
        tags::ALL & !(tags::WEB_RUNTIME | tags::HANDOFF)
    );
}

#[test]
fn self_guarded_includes_handoff() {
    assert_ne!(tags::SELF_GUARDED & tags::HANDOFF, 0);
    assert_eq!(tags::SELF_GUARDED & tags::PKG_MANAGER, 0);
    assert_eq!(
        tags::SELF_GUARDED & (tags::WEB_RUNTIME | tags::WEB_SPAWN),
        0
    );
}

#[test]
fn web_spawn_rule() {
    use tags::{AGENT, WEB_RUNTIME as R, WEB_SPAWN as S, web_spawn};
    // A runtime exec'ing a non-runtime (php-fpm -> sh).
    assert_eq!(web_spawn(R, 0), S);
    assert_eq!(web_spawn(R | AGENT, AGENT), S);
    // A runtime re-exec'ing a runtime (php-fpm reload) stays a runtime.
    assert_eq!(web_spawn(R, R), 0);
    // Already spawned: nothing new to add.
    assert_eq!(web_spawn(R | S, 0), 0);
    // Not a web lineage, or a runtime started outside one.
    assert_eq!(web_spawn(0, 0), 0);
    assert_eq!(web_spawn(AGENT, R), 0);
}

/// Web-runtime slice 4 (owner Q4, 2026-12-09): `web_session` is the third
/// session, after the other two, so the lineage grows by one `SessionRef`
/// and every record by the same 16 bytes through its header. The kernel
/// side pins the same values (`trueroot-ebpf/src/main.rs`).
#[test]
fn task_lineage_carries_web_session() {
    use core::mem::offset_of;
    assert_eq!(size_of::<TaskLineage>(), 64);
    assert_eq!(align_of::<TaskLineage>(), 8);
    assert_eq!(offset_of!(TaskLineage, agent_session), 16);
    assert_eq!(offset_of!(TaskLineage, pkg_session), 32);
    assert_eq!(offset_of!(TaskLineage, web_session), 48);
    assert_eq!(offset_of!(EventHeader, lineage), 48);
    assert_eq!(
        offset_of!(EventHeader, lineage) + offset_of!(TaskLineage, web_session),
        96
    );
}

/// `RAW_VERSION` 4: the header's spare word carries the per-CPU ring
/// sequence, `(cpu << 22) | counter`, without changing the layout.
#[test]
fn event_header_carries_the_ring_sequence() {
    use core::mem::offset_of;
    use trueroot_common::{RAW_VERSION, seq};
    assert_eq!(RAW_VERSION, 5);
    assert_eq!(offset_of!(EventHeader, seq), 36);
    assert_eq!(size_of::<EventHeader>(), 112);
    assert_eq!(seq::CTR_BITS, 22);
    assert_eq!(seq::MAX_CPUS, 1024);
    assert_eq!(seq::pack(0, 0), 0);
    assert_eq!(seq::pack(3, 5), (3 << 22) | 5);
    assert_eq!(
        seq::unpack(seq::pack(1023, u64::from(seq::CTR_MASK))),
        (1023, seq::CTR_MASK)
    );
    // The counter wraps at 2^22 without touching the CPU bits.
    assert_eq!(seq::pack(7, u64::from(seq::CTR_MASK) + 1), 7 << 22);
    assert_eq!(seq::unpack(seq::pack(7, (1 << 22) + 9)), (7, 9));
}

/// Web-runtime slice 4: `WEB_UNITS` is keyed by the runtime's executable
/// and its cgroup leaf name (a systemd unit), and a hit is reported as a
/// match of its own kind.
#[test]
fn web_unit_key_is_pinned() {
    use core::mem::offset_of;
    use trueroot_common::{UNIT_BUF, UNIT_MAX, WEB_UNITS_MAX, WebUnitKey};
    assert_eq!(size_of::<WebUnitKey>(), 16 + UNIT_BUF);
    assert_eq!(align_of::<WebUnitKey>(), 8);
    assert_eq!(offset_of!(WebUnitKey, exe), 0);
    assert_eq!(offset_of!(WebUnitKey, name), 16);
    assert_eq!(WEB_UNITS_MAX, 1024);
    assert_eq!(trueroot_common::match_kind::UNIT, 7);
    let k = WebUnitKey::new(InodeKey { dev: 1, ino: 2 }, "tomcat10.service").unwrap();
    assert_eq!(&k.name[..17], b"tomcat10.service\0");
    assert!(WebUnitKey::new(InodeKey { dev: 1, ino: 2 }, &"x".repeat(UNIT_MAX)).is_some());
    assert!(WebUnitKey::new(InodeKey { dev: 1, ino: 2 }, &"x".repeat(UNIT_MAX + 1)).is_none());
}

#[test]
fn layouts_are_pinned() {
    assert_eq!(size_of::<SessionRef>(), 16);
    assert_eq!(size_of::<TaskLineage>(), 64);
    assert_eq!(size_of::<InodeKey>(), 16);
    assert_eq!(size_of::<EventHeader>(), 112);
    assert_eq!(size_of::<RawExec>(), 1192);
    // Appended (version 5): a version 4 record is its first 1184 bytes.
    assert_eq!(core::mem::offset_of!(RawExec, loginuid), 1184);
    assert_eq!(core::mem::offset_of!(RawExec, sessionid), 1188);
    assert_eq!(size_of::<RawFork>(), 112);
    // Told from a `RawFork` by its length alone.
    assert_eq!(size_of::<RawExecTags>(), 128);
    assert_eq!(align_of::<EventHeader>(), 8);

    // W1. `RawPolicyMatch` was 408 bytes before it gained `hook`, a pad
    // and `parent` (24 bytes); slice 4's header adds 16. `dirs` is appended:
    // the record before it is the first 448 bytes, the pad now `dir_info`.
    assert_eq!(size_of::<RawPolicyMatch>(), 408 + 24 + 16 + 512);
    assert_eq!(core::mem::offset_of!(RawPolicyMatch, dirs), 448);
    assert_eq!(core::mem::offset_of!(RawPolicyMatch, dir_info), 140);
    assert_eq!(align_of::<RawPolicyMatch>(), 8);
    assert_eq!(
        (size_of::<RawLaunchGuard>(), align_of::<RawLaunchGuard>()),
        (224, 8)
    );
    // Self-protection relief (iii-b, iv): `suppressed` and `flags` add 8.
    assert_eq!(
        (
            size_of::<RawSelfProtection>(),
            align_of::<RawSelfProtection>()
        ),
        (128 + 8, 8)
    );
    assert_eq!(core::mem::offset_of!(RawSelfProtection, suppressed), 128);
    assert_eq!(core::mem::offset_of!(RawSelfProtection, flags), 132);
    assert_eq!(trueroot_common::self_flag::PROBE_SHAPED, 1);
    assert_eq!(trueroot_common::self_flag::PROBE_MAX_INSNS, 8);
    assert_eq!(trueroot_common::SELF_SEEN_WINDOW_NS, 10_000_000_000);
    assert_eq!(
        (
            size_of::<trueroot_common::SelfSeenKey>(),
            align_of::<trueroot_common::SelfSeenKey>()
        ),
        (24, 4)
    );
    assert_eq!(
        (
            size_of::<trueroot_common::SelfSeen>(),
            align_of::<trueroot_common::SelfSeen>()
        ),
        (16, 8)
    );
    assert_eq!((size_of::<DirClass>(), align_of::<DirClass>()), (8, 4));
    assert_eq!((size_of::<NameKey>(), align_of::<NameKey>()), (48, 8));
    assert_eq!((size_of::<LaunchCfg>(), align_of::<LaunchCfg>()), (8, 4));
    assert_eq!((size_of::<GuardTest>(), align_of::<GuardTest>()), (56, 8));
    assert_eq!((size_of::<SelfId>(), align_of::<SelfId>()), (8, 4));

    // W5 (response). Slice 4: `tag_filter` is the former `_pad`.
    assert_eq!(size_of::<SessionMark>(), 40);
    assert_eq!(align_of::<SessionMark>(), 8);
    assert_eq!(core::mem::offset_of!(SessionMark, tag_filter), 4);
    assert_eq!(size_of::<IsolationState>(), 16);
    assert_eq!(align_of::<IsolationState>(), 8);
    assert_eq!(size_of::<IsoAllowKey>(), 32);
    assert_eq!(align_of::<IsoAllowKey>(), 8);
    assert_eq!(size_of::<IterTaskRec>(), 32);
    assert_eq!(align_of::<IterTaskRec>(), 8);
}

/// W5: the values the response programs and the daemon must agree on, and
/// the shared slots W5 must not take.
#[test]
fn response_constants_are_pinned() {
    use trueroot_common::{
        ISO_F_AUDIT, RESP_MODE_DOOM, RESP_MODE_HOLD, config_idx, drop_idx, iso_stat, maps,
    };
    assert_eq!(RESP_MODE_DOOM, 1);
    assert_eq!(RESP_MODE_HOLD, 2);
    assert_eq!(ISO_F_AUDIT, 1);
    assert_eq!(iso_stat::LEN, 8);
    assert_eq!(drop_idx::LEN, 16);
    // Issue #83 appended UNTAGGED_N_A/B.
    assert_eq!(config_idx::LEN, 10);
    assert_eq!(
        [
            maps::RESP_ACTIVE,
            maps::RESP_SESSIONS,
            maps::ISOLATION,
            maps::ISO_ALLOW,
            maps::ISO_STATS,
            maps::ISO_SAMPLE,
        ],
        [
            "RESP_ACTIVE",
            "RESP_SESSIONS",
            "ISOLATION",
            "ISO_ALLOW",
            "ISO_STATS",
            "ISO_SAMPLE",
        ]
    );
}

/// `RuleEntry._pad` became the hook mask; the entry, and so every pinned
/// `RULES_*` map, keeps its size.
#[test]
fn rule_entry_size_is_unchanged_by_the_hook_mask() {
    assert_eq!(size_of::<RuleEntry>(), 24);
    assert_eq!(size_of::<RuleSet>(), 200);
    let e = RuleEntry {
        rule_idx: 0,
        tag_mask: 0,
        action: 0,
        mode: 0,
        opener_set: 0,
        hooks: 0,
    };
    assert_eq!(e.hooks, 0, "0 means file_open");
}

#[test]
fn hook_bits_are_fourteen_distinct_powers_of_two() {
    use trueroot_common::hook_bit;
    let bits = [
        hook_bit::FILE_OPEN,
        hook_bit::FILE_WRITE,
        hook_bit::INODE_SETATTR,
        hook_bit::INODE_SETXATTR,
        hook_bit::INODE_REMOVEXATTR,
        hook_bit::INODE_CREATE,
        hook_bit::INODE_MKNOD,
        hook_bit::INODE_MKDIR,
        hook_bit::INODE_SYMLINK,
        hook_bit::INODE_UNLINK,
        hook_bit::INODE_RMDIR,
        hook_bit::INODE_LINK,
        hook_bit::INODE_RENAME,
        hook_bit::FILE_EXEC,
        hook_bit::EXEC_TARGET,
    ];
    for (i, bit) in bits.iter().enumerate() {
        assert_eq!(*bit, 1 << i, "{}", hook_bit::NAMES[i]);
        assert_eq!(hook_bit::name(*bit), Some(hook_bit::NAMES[i]));
    }
    assert_eq!(hook_bit::NAMES.len(), 15);
    assert_eq!(hook_bit::NAMES[0], "file_open");
    assert_eq!(hook_bit::NAMES[12], "inode_rename");
    // Web-runtime slice 5: appended, so every older bit keeps its value.
    assert_eq!(hook_bit::NAMES[13], "file_exec");
    // Issue #86: appended after it.
    assert_eq!(hook_bit::NAMES[14], "exec_target");
    // 0 is what every version 1 writer stored: `file_open`.
    assert_eq!(hook_bit::name(0), Some("file_open"));
    assert_eq!(hook_bit::name(3), None);
    assert_eq!(hook_bit::name(1 << 15), None);
}

/// The W1 values the kernel and the daemon must agree on.
/// The `/proc/<pid>/` files self-protection decides for reading: each
/// is a NUL-padded name in two little-endian words, as the eBPF program
/// compares them, and `self_proc::index` finds it (1-based; 0 is none).
#[test]
fn self_proc_names_pack_as_the_kernel_reads_them() {
    use trueroot_common::self_proc;
    assert_eq!(
        self_proc::NAMES,
        [
            "environ",
            "maps",
            "smaps",
            "smaps_rollup",
            "numa_maps",
            "pagemap",
            "auxv"
        ]
    );
    for (i, name) in self_proc::NAMES.iter().enumerate() {
        let mut b = [0u8; 16];
        b[..name.len()].copy_from_slice(name.as_bytes());
        let want = [
            u64::from_le_bytes(b[..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..].try_into().unwrap()),
        ];
        assert_eq!(self_proc::KEYS[i], want, "{name}");
        assert_eq!(self_proc::key(name), want, "{name}");
        assert_eq!(self_proc::index(want), i as u32 + 1, "{name}");
    }
    for other in ["stat", "status", "cmdline", "mem", "environ2", "map", ""] {
        assert_eq!(self_proc::index(self_proc::key(other)), 0, "{other}");
    }
    assert_eq!(self_proc::WRITE, 0x100);
    assert!(self_proc::NAMES.len() < self_proc::WRITE as usize);
}

#[test]
fn w1_constants_are_pinned() {
    use trueroot_common::{CLASS_EXCLUDED, DIR_WALK_DEPTH, guard_flag, maps, self_hook, self_kind};
    assert_eq!(DIR_WALK_DEPTH, 4);
    assert_eq!(CLASS_EXCLUDED, u32::MAX);
    assert_eq!(
        [
            guard_flag::INTERACTIVE,
            guard_flag::PARENT_ALLOWED,
            guard_flag::SCAN_INCOMPLETE,
            guard_flag::FLAG_FOUND,
            guard_flag::ARGV_FROM_EXEC
        ],
        [1, 2, 4, 8, 16]
    );
    assert_eq!(
        [
            self_hook::TASK_KILL,
            self_hook::PTRACE,
            self_hook::BPF,
            self_hook::BPF_MAP,
            self_hook::BPF_PROG,
            self_hook::KERNEL_READ_FILE,
            self_hook::KERNEL_LOAD_DATA,
            self_hook::SB_UMOUNT,
            self_hook::MOVE_MOUNT,
            self_hook::SB_MOUNT,
            self_hook::PROC_FILE_OPEN,
            self_hook::KERNEL_MODULE_REQUEST,
            self_hook::FILE_SEND_SIGIOTASK,
            self_hook::CGROUP_FILE_OPEN,
            self_hook::CGROUP_ATTACH_TASK,
            self_hook::TASK_SETRLIMIT
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    );
    assert_eq!(self_hook::NAMES[0], "task_kill");
    assert_eq!(self_hook::NAMES[5], "kernel_read_file");
    assert_eq!(self_hook::NAMES[6], "kernel_load_data");
    assert_eq!(
        self_hook::NAMES[7..],
        [
            "sb_umount",
            "move_mount",
            "sb_mount",
            "proc_file_open",
            "kernel_module_request",
            "file_send_sigiotask",
            "cgroup_file_open",
            "cgroup_attach_task",
            "task_setrlimit"
        ]
    );
    assert_eq!(self_hook::NAMES.len(), 16);
    use trueroot_common::{DAEMON_CGROUP_LEVELS, self_cgroup, self_proc};
    assert_eq!(DAEMON_CGROUP_LEVELS, 8);
    // By their first 15 bytes, as the kernel side reads a name.
    for (name, want) in [
        ("cgroup.procs", 1),
        ("cgroup.threads", 2),
        ("cgroup.subtree_control", 3),
        ("cgroup.freeze", 4),
        ("cgroup.kill", 5),
        ("cgroup.max.descendants", 0),
        ("memory.max", 0),
        ("", 0),
    ] {
        assert_eq!(self_cgroup::index(self_proc::key(name)), want, "{name}");
    }
    assert_eq!(self_cgroup::OPEN_ABOVE, 3);
    assert_eq!(
        [
            self_kind::MAP,
            self_kind::PROG,
            self_kind::LINK,
            self_kind::BPFFS
        ],
        [1, 2, 3, 4]
    );
    // Each is the symbol name its map will have in the BPF object. None is
    // in `maps::ALL` until the object declares it.
    assert_eq!(
        [
            maps::DIR_CLASS_A,
            maps::DIR_CLASS_B,
            maps::NAMED_A,
            maps::NAMED_B,
            maps::LAUNCH_CFG_A,
            maps::LAUNCH_CFG_B,
            maps::LAUNCH_PARENTS_A,
            maps::LAUNCH_PARENTS_B,
            maps::SELF_IDS,
            maps::GUARD_SCRATCH,
            maps::GUARD_TEST,
        ],
        [
            "DIR_CLASS_A",
            "DIR_CLASS_B",
            "NAMED_A",
            "NAMED_B",
            "LAUNCH_CFG_A",
            "LAUNCH_CFG_B",
            "LAUNCH_PARENTS_A",
            "LAUNCH_PARENTS_B",
            "SELF_IDS",
            "GUARD_SCRATCH",
            "GUARD_TEST",
        ]
    );
}

#[test]
fn rule_set_fits_hash_value_limit() {
    assert!(size_of::<RuleSet>() <= 4096);
}

/// Phase 2 rulings (2026-12-01), ruling 2: the shared slots every
/// workstream builds on. Reserved raw kinds have no struct yet.
#[test]
fn phase2_reserved_slots_are_pinned() {
    use trueroot_common::{
        KIND_AV_HIT, KIND_DNS_LEARN, KIND_FILE_CHANGE, KIND_FORK, KIND_LAUNCH_GUARD, KIND_NET_CONN,
        KIND_SELF_PROTECTION, RAW_VERSION, config_idx, drop_idx,
    };
    assert_eq!(KIND_FORK, 4);
    assert_eq!(
        [
            KIND_LAUNCH_GUARD,
            KIND_SELF_PROTECTION,
            KIND_AV_HIT,
            KIND_FILE_CHANGE,
            KIND_NET_CONN,
            KIND_DNS_LEARN
        ],
        [5, 6, 7, 8, 9, 10]
    );
    // 3 since web-runtime slice 4 (`TaskLineage.web_session`); 4 since EDR
    // item 4 (`EventHeader.seq`); 5 since `RawExec.loginuid`.
    assert_eq!(RAW_VERSION, 5);

    assert_eq!(drop_idx::ARGV_TRUNCATED, 6);
    assert_eq!(
        [
            drop_idx::GUARD_SCAN_INCOMPLETE,
            drop_idx::GUARD_ARGV_UNREADABLE,
            drop_idx::ANCESTOR_WALK_TRUNCATED,
            drop_idx::DIR_WALK_TRUNCATED,
            drop_idx::FILE_CHANGE
        ],
        [7, 8, 9, 10, 11]
    );
    // Phase 3 slice H reserves 13 (12 is left for Phase 3's `TAINT`).
    assert_eq!(drop_idx::HANDOFF_SCRATCH, 13);
    assert_eq!(drop_idx::LEN, 16);
    assert_eq!(trueroot_common::match_kind::HANDOFF, 8);

    assert_eq!(config_idx::POLICY_GEN_B, 4);
    assert_eq!(config_idx::FIM_ENABLED, 5);
    assert_eq!(config_idx::DAEMON_TGID, 6);
    assert_eq!(config_idx::GUARD_ARMED, 7);
    assert_eq!(config_idx::LEN, 10);
}

/// Issue #83 (B2): the untagged decoy map's value, its capacity, and the
/// per-set entry counts appended to `CONFIG`.
#[test]
fn untagged_decoy_layout_is_pinned() {
    use trueroot_common::{UNTAGGED_OBJ_MAX, UntaggedEntry, config_idx, maps};
    assert_eq!(
        (size_of::<UntaggedEntry>(), align_of::<UntaggedEntry>()),
        (16, 4)
    );
    assert_eq!(UNTAGGED_OBJ_MAX, 64);
    assert_eq!(config_idx::UNTAGGED_N_A, 8);
    assert_eq!(config_idx::UNTAGGED_N_B, 9);
    assert_eq!(config_idx::LEN, 10);
    assert_eq!(
        [maps::UNTAGGED_OBJ_A, maps::UNTAGGED_OBJ_B],
        ["UNTAGGED_OBJ_A", "UNTAGGED_OBJ_B"]
    );
    assert!(maps::ALL.contains(&maps::UNTAGGED_OBJ_A));
    assert!(maps::ALL.contains(&maps::UNTAGGED_OBJ_B));
}

/// W3: the file-change record and the watch-map value.
#[test]
fn raw_file_change_layout_is_pinned() {
    use core::mem::offset_of;
    use trueroot_common::{DIR_WALK_DEPTH, FimWatch, RawFileChange, fim_flag, fim_op, fim_watch};
    // Each 16 more since slice 4's header.
    assert_eq!(size_of::<RawFileChange>(), 728);
    assert_eq!(align_of::<RawFileChange>(), 8);
    assert_eq!(offset_of!(RawFileChange, object), 112);
    assert_eq!(offset_of!(RawFileChange, op), 192);
    assert_eq!(offset_of!(RawFileChange, set_id), 196);
    assert_eq!(offset_of!(RawFileChange, attr_mask), 200);
    assert_eq!(offset_of!(RawFileChange, name), 216);
    assert_eq!(offset_of!(RawFileChange, new_name), 472);
    assert_eq!((size_of::<FimWatch>(), align_of::<FimWatch>()), (8, 4));
    assert_eq!(DIR_WALK_DEPTH, 4);
    assert_eq!(fim_op::OPEN_WRITE, 1);
    assert_eq!(fim_op::MOUNT, 14);
    assert_eq!([fim_flag::INODE_HIT, fim_flag::DIR_HIT], [1, 2]);
    assert_eq!(fim_flag::NEW_SIDE, 4);
    assert_eq!([fim_watch::RECURSIVE, fim_watch::ENTRIES], [1, 2]);
    assert_eq!(
        [
            trueroot_common::maps::FIM_INODE,
            trueroot_common::maps::FIM_DIR
        ],
        ["FIM_INODE", "FIM_DIR"]
    );
}

/// The longest matchable unsafe flag is 48 bytes (codex's
/// `--dangerously-bypass-approvals-and-sandbox` is 41). The key's value and
/// the event's `flag` are 56 bytes: the 48 plus zero padding to whole
/// words, since the kernel copies both 8 bytes at a time.
#[test]
fn flag_key_holds_flag_max_in_whole_words() {
    assert_eq!(FLAG_MAX, 48);
    assert_eq!((size_of::<FlagKey>(), align_of::<FlagKey>()), (64, 4));
    let value = size_of::<FlagKey>() - core::mem::offset_of!(FlagKey, value);
    assert_eq!(value, 56);
    assert!(value > FLAG_MAX && value.is_multiple_of(8));
    let flag = size_of::<RawLaunchGuard>() - core::mem::offset_of!(RawLaunchGuard, flag);
    assert_eq!(flag, value);
}

/// K2 6(b): a unit key holds `UNIT_MAX` bytes and a NUL in whole words,
/// and a launch-guard record names the allowlisted unit by index.
#[test]
fn unit_key_holds_unit_max_and_record_carries_its_index() {
    use trueroot_common::{RawLaunchGuard, UNIT_BUF, UNIT_MAX, UnitKey, guard_flag};
    assert_eq!(UNIT_BUF, 128);
    assert_eq!(UNIT_MAX, UNIT_BUF - 2);
    assert_eq!(size_of::<UnitKey>(), UNIT_BUF);
    assert_eq!(size_of::<RawLaunchGuard>(), 224);
    // The former `_pad` slot: the record keeps its size and layout.
    assert_eq!(
        core::mem::offset_of!(RawLaunchGuard, unit_idx),
        core::mem::offset_of!(RawLaunchGuard, policy_gen) + 4
    );
    assert_eq!(guard_flag::PARENT_UNIT, 32);
}

/// W2 Tasks 17-18: the antivirus deny table and its record. `RawAvHit` is
/// the header (112 bytes) and 288 of its own.
#[test]
fn av_layouts_are_pinned() {
    use core::mem::offset_of;
    use trueroot_common::{
        AV_REPORT_INTERVAL_NS, AvDenyEntry, RawAvHit, av_config_idx, av_drop_idx, av_hit_kind, maps,
    };
    assert_eq!(
        (size_of::<AvDenyEntry>(), align_of::<AvDenyEntry>()),
        (40, 8)
    );
    assert_eq!(offset_of!(AvDenyEntry, last_report_ns), 16);
    assert_eq!(offset_of!(AvDenyEntry, ctime_nsec), 24);
    assert_eq!(offset_of!(AvDenyEntry, hits), 36);
    assert_eq!((size_of::<RawAvHit>(), align_of::<RawAvHit>()), (400, 8));
    assert_eq!(offset_of!(RawAvHit, object), 120);
    assert_eq!(offset_of!(RawAvHit, path), 144);
    assert_eq!(AV_REPORT_INTERVAL_NS, 1_000_000_000);
    assert_eq!(
        (
            av_config_idx::MODE,
            av_config_idx::STRICT,
            av_config_idx::RULES_EPOCH,
            av_config_idx::LEN
        ),
        (0, 1, 2, 8)
    );
    assert_eq!(
        (
            av_drop_idx::HIT,
            av_drop_idx::DENY_FULL,
            av_drop_idx::WALK_TRUNCATED,
            av_drop_idx::LEN
        ),
        (0, 1, 2, 8)
    );
    let names = [
        (av_hit_kind::KNOWN_BAD_EXEC, "known_bad_exec"),
        (av_hit_kind::KNOWN_BAD_MMAP, "known_bad_mmap"),
        (av_hit_kind::KNOWN_BAD_OPEN, "known_bad_open"),
        (av_hit_kind::STRICT_EXEC, "strict_exec"),
        (av_hit_kind::STRICT_MMAP, "strict_mmap"),
        (av_hit_kind::WRITE_OPEN, "write_open"),
    ];
    for (i, (kind, name)) in names.into_iter().enumerate() {
        assert_eq!(kind as usize, i + 1);
        assert_eq!(av_hit_kind::name(kind), Some(name));
    }
    assert_eq!(av_hit_kind::name(0), None);
    assert_eq!(av_hit_kind::name(7), None);
    for m in [maps::AV_DENY, maps::AV_CONFIG, maps::AV_DROPS] {
        assert!(maps::ALL.contains(&m), "{m} not in maps::ALL");
    }
}

/// Untagged root is recorded, never refused. This is the whole verdict: no
/// combination of tags without a guarded one can refuse, whatever
/// `effective` says, and a guarded lineage is refused only as `denied`.
#[test]
fn self_protection_never_refuses_an_unguarded_lineage() {
    use trueroot_common::{self_guarded, self_refuses, tags};
    for t in 0..=tags::ALL {
        let guarded = t & tags::SELF_GUARDED != 0;
        assert_eq!(self_guarded(t), guarded, "tags {t:#x}");
        for effective in 0..=3 {
            assert_eq!(
                self_refuses(t, effective),
                guarded && effective == 1,
                "tags {t:#x}, effective {effective}"
            );
        }
    }
    assert!(!self_refuses(0, 1));
    assert!(!self_refuses(tags::PKG_MANAGER, 1));
    assert!(self_refuses(tags::HANDOFF, 1));
    // A bit no tag has yet is not a guarded one either.
    assert!(!self_refuses(!tags::SELF_GUARDED, 1));
}

/// The signals an unguarded sender is recorded for: those that stop or end
/// the daemon. The rest are routine (a reload, a child's exit, a resize) or
/// harmless to it.
#[test]
fn self_protection_records_the_signals_that_stop_the_daemon() {
    use trueroot_common::self_signal_stops;
    // HUP reloads; PIPE is ignored by the runtime; CHLD, CONT, URG and
    // WINCH do nothing by default. 0 only asks whether the pid exists.
    let quiet = [0, 1, 13, 17, 18, 23, 28];
    for sig in 0..=64 {
        assert_eq!(self_signal_stops(sig), !quiet.contains(&sig), "{sig}");
    }
    for sig in [2, 3, 6, 9, 15, 19, 20] {
        assert!(self_signal_stops(sig), "{sig}");
    }
}

/// The record-only flag, its budget and its drop slot.
#[test]
fn record_only_constants_are_pinned() {
    use trueroot_common::{SELF_RECORD_ONLY_BUDGET, drop_idx, self_flag};
    assert_eq!(self_flag::RECORD_ONLY, 2);
    assert_eq!(self_flag::RECORD_ONLY & self_flag::PROBE_SHAPED, 0);
    assert_eq!(SELF_RECORD_ONLY_BUDGET, 32);
    assert_eq!(drop_idx::RECORD_ONLY_LIMITED, 14);
    assert!(drop_idx::RECORD_ONLY_LIMITED < drop_idx::LEN);
}

/// Two counters in one slot would add up as one. Read from the source, so a
/// counter that no test names is checked too.
#[test]
fn every_drop_counter_has_a_slot_of_its_own() {
    use trueroot_common::drop_idx;
    let src = include_str!("../src/lib.rs");
    let (_, body) = src.split_once("\npub mod drop_idx {").unwrap();
    let (body, _) = body.split_once("\n}").unwrap();
    let mut slots = std::collections::BTreeMap::new();
    for line in body.lines().map(str::trim) {
        let Some(def) = line.strip_prefix("pub const ") else {
            continue;
        };
        let (name, slot) = def.trim_end_matches(';').split_once(": u32 = ").unwrap();
        if name == "LEN" {
            continue;
        }
        let slot: u32 = slot.parse().unwrap();
        assert!(slot < drop_idx::LEN, "{name} is past LEN");
        if let Some(other) = slots.insert(slot, name) {
            panic!("{name} and {other} share slot {slot}");
        }
    }
    assert_eq!(
        slots.get(&drop_idx::RECORD_ONLY_LIMITED),
        Some(&"RECORD_ONLY_LIMITED")
    );
}
