//! `PolicyMaps::apply` (the A/B swap) against the in-memory backend, and
//! `object_coverage`.

use std::path::PathBuf;

use trueroot::policy_maps::{MemBackend, PolicyMaps, object_coverage};
use trueroot_common::net::{DnsHashKey, EGRESS_RULES_MAX, EgressRule, EgressSet};
use trueroot_common::{
    DirClass, InodeKey, MAX_RULES_PER_CLASS, NameKey, OpenerKey, RuleEntry, RuleSet, action,
    config_idx, mode, tags,
};
use trueroot_events::{ObjectCoverage, ObjectState};
use trueroot_policy::{
    CompiledEgress, CompiledPolicy, Found, Hold, Matches, Resolver, compile, compile_egress, parse,
};

/// The Phase 1 default (the canary alone, version 1): a small base policy.
const CANARY: &str = "version = 1\n\
    [[object_class]]\nid = \"trueroot-canary\"\nhook = \"file_open\"\npaths = [\"/var/lib/trueroot/canary\"]\n\
    [[rule]]\nid = \"audit.canary\"\nobject_class = \"trueroot-canary\"\ntags = [\"AGENT\", \"PKG_INSTALL\", \"ORPHAN_OF\"]\naction = \"deny\"\nmode = \"audit\"\n";

fn ik(ino: u64) -> InodeKey {
    InodeKey { dev: 7, ino }
}

fn entry(rule_idx: u32, act: u32, md: u32, opener_set: u32) -> RuleEntry {
    RuleEntry {
        rule_idx,
        tag_mask: tags::AGENT,
        action: act,
        mode: md,
        opener_set,
        hooks: 0,
    }
}

/// Two objects, one class with two rules, one opener: five map entries.
fn compiled() -> CompiledPolicy {
    let mut rules = [entry(0, 0, 0, 0); MAX_RULES_PER_CLASS];
    rules[0] = entry(0, action::DENY, mode::AUDIT, 1);
    rules[1] = entry(1, action::ALLOW, mode::AUDIT, 0);
    CompiledPolicy {
        obj_class: vec![(ik(1), 1), (ik(2), 1)],
        dir_class: vec![],
        named: vec![],
        launch: None,
        class_hooks: vec![(1, 0)],
        rules: vec![(
            1,
            RuleSet {
                n: 2,
                suffix: 0,
                rules,
            },
        )],
        openers: vec![OpenerKey {
            set: 1,
            _pad: 0,
            exe: ik(9),
        }],
        obj_paths: vec![(ik(1), "/a".into()), (ik(2), "/b".into())],
        dir_paths: vec![],
        rule_ids: vec!["deny.a".into(), "allow.a".into()],
        class_ids: vec!["a".into()],
        warnings: vec![],
        egress: CompiledEgress::default(),
        any_dir: vec![],
        untagged_obj: vec![],
        untagged_paths: vec![],
    }
}

/// `file_write` and `file_exec` (web-runtime slice 5) are decided on the
/// `file_open` kernel hook, so coverage names that hook for them.
#[test]
fn class_hooks_fold_write_and_exec_into_file_open() {
    use trueroot::policy_maps::class_hooks;
    use trueroot_common::hook_bit;
    let mut c = compiled();
    c.class_ids = vec!["a".into(), "b".into(), "c".into()];
    c.class_hooks = vec![
        (1, hook_bit::FILE_EXEC),
        (
            2,
            hook_bit::FILE_WRITE | hook_bit::FILE_EXEC | hook_bit::INODE_CREATE,
        ),
        (3, 0),
    ];
    assert_eq!(
        class_hooks(&c),
        vec![
            ("a".to_string(), vec!["file_open".to_string()]),
            (
                "b".to_string(),
                vec!["file_open".to_string(), "inode_create".to_string()]
            ),
            ("c".to_string(), vec!["file_open".to_string()]),
        ]
    );
    // Issue #86: `exec_target` is its own program (the loader group of the
    // same name), so it is not folded and coverage clamps on it alone.
    c.class_ids = vec!["x".into()];
    c.class_hooks = vec![(1, hook_bit::EXEC_TARGET)];
    assert_eq!(
        class_hooks(&c),
        vec![("x".to_string(), vec!["exec_target".to_string()])]
    );
}

#[test]
fn apply_flips_selector_once_and_bumps_generation() {
    let mut maps = PolicyMaps::new(MemBackend::default());
    assert_eq!(maps.backend().sel, 0);
    let c = compiled();

    let g1 = maps.apply(&c).expect("first apply");
    assert_eq!(g1, 1);
    let b = maps.backend();
    assert_eq!(b.sel, 1, "first apply loads set B and flips to it");
    assert_eq!(b.sel_writes, 1, "the selector is written exactly once");
    assert_eq!(b.config[config_idx::POLICY_GEN as usize], 1);
    assert_eq!(b.config[config_idx::POLICY_GEN_B as usize], 1);
    assert_eq!(b.sets[1].obj_class.len(), 2);
    assert_eq!(b.sets[1].rules.len(), 1);
    assert_eq!(b.sets[1].openers.len(), 1);
    assert!(b.sets[0].obj_class.is_empty(), "set A untouched");

    // Second apply: back to A, the stale B left in place, generation 2.
    let g2 = maps.apply(&c).expect("second apply");
    assert_eq!(g2, 2);
    let b = maps.backend();
    assert_eq!(b.sel, 0);
    assert_eq!(b.sel_writes, 2);
    assert_eq!(b.config[config_idx::POLICY_GEN as usize], 2);
    assert_eq!(b.config[config_idx::POLICY_GEN_A as usize], 2);
    assert_eq!(b.sets[0].obj_class.len(), 2);
    assert!(
        maps.since_last_flip().unwrap() < std::time::Duration::from_secs(1),
        "apply returns right after flipping"
    );
}

#[test]
fn apply_clears_the_inactive_set_first() {
    let mut maps = PolicyMaps::new(MemBackend::default());
    maps.backend_mut().sets[1].obj_class.insert(ik(77), 3);
    maps.apply(&compiled()).unwrap();
    assert!(!maps.backend().sets[1].obj_class.contains_key(&ik(77)));
}

#[test]
fn apply_failure_leaves_selector_unchanged() {
    let mut maps = PolicyMaps::new(MemBackend {
        fail_on_insert: Some(3),
        ..MemBackend::default()
    });
    let err = maps.apply(&compiled()).expect_err("3rd insert fails");
    assert!(err.to_string().contains("insert"), "{err}");
    let b = maps.backend();
    assert_eq!(b.sel, 0, "selector untouched");
    assert_eq!(b.sel_writes, 0);
    assert_eq!(
        b.config[config_idx::POLICY_GEN as usize],
        0,
        "generation untouched"
    );
}

#[test]
fn apply_waits_for_the_grace_period_after_a_flip() {
    let mut maps = PolicyMaps::new(MemBackend::default());
    maps.apply(&compiled()).unwrap();
    let t = std::time::Instant::now();
    maps.apply(&compiled()).unwrap();
    assert!(
        t.elapsed() >= std::time::Duration::from_millis(990),
        "second apply within 1 s of a flip must wait: {:?}",
        t.elapsed()
    );
}

fn name_key(dir: InodeKey, name: &str) -> NameKey {
    let mut key = NameKey { dir, name: [0; 32] };
    key.name[..name.len()].copy_from_slice(name.as_bytes());
    key
}

fn dc(class_id: u32, depth: u32) -> DirClass {
    DirClass { class_id, depth }
}

#[test]
fn apply_writes_dir_and_named_entries_into_the_inactive_set() {
    let mut maps = PolicyMaps::new(MemBackend::default());
    // Leftovers from an older generation of the inactive set.
    maps.backend_mut().sets[1]
        .dir_class
        .insert(ik(70), dc(9, 1));
    maps.backend_mut().sets[1]
        .named
        .insert(name_key(ik(70), "old"), 9);
    let c = CompiledPolicy {
        dir_class: vec![(ik(10), dc(1, 1)), (ik(11), dc(1, 4))],
        named: vec![(name_key(ik(12), ".bashrc"), 1)],
        ..compiled()
    };
    maps.apply(&c).unwrap();
    let b = maps.backend();
    assert_eq!(b.sel, 1, "the inactive set went live");
    assert_eq!(
        b.sets[1].dir_class.iter().collect::<Vec<_>>(),
        [(&ik(10), &dc(1, 1)), (&ik(11), &dc(1, 4))]
    );
    assert_eq!(
        b.sets[1].named.iter().collect::<Vec<_>>(),
        [(&name_key(ik(12), ".bashrc"), &1)]
    );
    assert!(b.sets[0].dir_class.is_empty() && b.sets[0].named.is_empty());
}

#[test]
fn apply_over_capacity_fails_and_keeps_old_selector() {
    let mut maps = PolicyMaps::new(MemBackend {
        capacity: Some(2),
        ..MemBackend::default()
    });
    let c = CompiledPolicy {
        dir_class: vec![(ik(10), dc(1, 1)), (ik(11), dc(1, 1)), (ik(12), dc(1, 1))],
        ..compiled()
    };
    let err = maps
        .apply(&c)
        .expect_err("the third directory does not fit");
    assert!(err.to_string().contains("insert"), "{err}");
    let b = maps.backend();
    assert_eq!((b.sel, b.sel_writes), (0, 0), "selector untouched");
    assert_eq!(
        b.config[config_idx::POLICY_GEN as usize],
        0,
        "generation untouched"
    );
}

/// Resolves every pattern to one inode per class (by its first glob), no
/// openers.
struct OnePerClass;

impl Resolver for OnePerClass {
    fn paths(&self, globs: &[String], _exclude: &[String], _hold: &Hold) -> Matches {
        let ino = globs[0].len() as u64;
        Matches {
            objects: vec![Found::new(&globs[0], ik(ino))],
            ..Matches::default()
        }
    }
    fn exe(&self, _name: &str) -> Vec<InodeKey> {
        vec![]
    }
}

#[test]
fn coverage_objects_from_policy() {
    let p = parse(CANARY).unwrap();
    let c = compile(&p, &OnePerClass).unwrap();
    assert_eq!(
        object_coverage(&p, &c),
        vec![ObjectCoverage {
            class: "trueroot-canary".into(),
            state: ObjectState::Audit,
            reason: "audit-mode deny rules only".into(),
        }]
    );

    let src = format!(
        "{CANARY}\n[[object_class]]\nid = \"bare\"\nhook = \"file_open\"\npaths = [\"/nothing-guards-me\"]\n\
         [[object_class]]\nid = \"locked\"\nhook = \"file_open\"\npaths = [\"/l\"]\n\
         [[rule]]\nid = \"enforce.locked\"\nobject_class = \"locked\"\ntags = [\"AGENT\"]\naction = \"deny\"\nmode = \"enforce\"\n"
    );
    let p = parse(&src).unwrap();
    let c = compile(&p, &OnePerClass).unwrap();
    let cov = object_coverage(&p, &c);
    let state = |id: &str| cov.iter().find(|o| o.class == id).map(|o| o.state);
    assert_eq!(state("bare"), Some(ObjectState::Uncovered));
    assert_eq!(state("locked"), Some(ObjectState::Enforce));
    assert_eq!(state("trueroot-canary"), Some(ObjectState::Audit));
    assert!(
        !cov.iter()
            .find(|o| o.class == "bare")
            .unwrap()
            .reason
            .is_empty()
    );
}

/// A class whose entries are a directory, or a named file that does not
/// exist yet, has no `obj_class` entry and is covered all the same.
#[test]
fn coverage_counts_directory_and_named_entries() {
    let src = "version = 2\n\
        [[object_class]]\nid = \"dir\"\nhooks = [\"write\"]\npaths = [\"/d/\"]\n\
        [[object_class]]\nid = \"named\"\nhooks = [\"namespace\"]\npaths = [\"/h/.profile\"]\n\
        [[rule]]\nid = \"r.dir\"\nobject_class = \"dir\"\ntags = [\"AGENT\"]\naction = \"deny\"\nmode = \"enforce\"\n\
        [[rule]]\nid = \"r.named\"\nobject_class = \"named\"\ntags = [\"AGENT\"]\naction = \"deny\"\n";
    let p = parse(src).unwrap();
    let c = CompiledPolicy {
        obj_class: vec![],
        dir_class: vec![(ik(10), dc(1, 1))],
        named: vec![(name_key(ik(12), ".profile"), 2)],
        class_hooks: vec![],
        rules: vec![],
        openers: vec![],
        obj_paths: vec![],
        rule_ids: vec!["r.dir".into(), "r.named".into()],
        class_ids: vec!["dir".into(), "named".into()],
        ..compiled()
    };
    let cov = object_coverage(&p, &c);
    let state = |id: &str| cov.iter().find(|o| o.class == id).map(|o| o.state);
    assert_eq!(state("dir"), Some(ObjectState::Enforce), "{cov:?}");
    assert_eq!(state("named"), Some(ObjectState::Audit), "{cov:?}");
}

/// A class's suffix rows (`dir.dev == SUFFIX_DEV`) name no file: a class
/// with only those resolved to nothing on this host.
#[test]
fn coverage_ignores_suffix_rows() {
    let src = "version = 2\n\
        [[object_class]]\nid = \"up\"\nhooks = [\"namespace\"]\npaths = [\"/up/**\"]\nsuffixes = [\".php\"]\n\
        [[rule]]\nid = \"r.up\"\nobject_class = \"up\"\ntags = [\"WEB_RUNTIME\"]\naction = \"deny\"\nsuffix_only = true\n";
    let p = parse(src).unwrap();
    let suffix_row = InodeKey {
        dev: trueroot_common::SUFFIX_DEV,
        ino: 1,
    };
    let c = CompiledPolicy {
        obj_class: vec![],
        obj_paths: vec![],
        named: vec![(name_key(suffix_row, ".php"), 1)],
        rule_ids: vec!["r.up".into()],
        class_ids: vec!["up".into()],
        ..compiled()
    };
    let cov = object_coverage(&p, &c);
    assert_eq!(cov[0].state, ObjectState::Uncovered, "{cov:?}");
}

/// A class of `names` guards files on every host, whether or not one exists
/// yet; its rows go live with the rest of the set, and the next apply without
/// them empties that map.
#[test]
fn any_dir_rows_are_covered_and_applied() {
    let src = "version = 2\n\
        [[object_class]]\nid = \"repo\"\nhooks = [\"file_write\"]\npaths = []\nnames = [\".mcp.json\"]\n\
        [[rule]]\nid = \"r.repo\"\nobject_class = \"repo\"\ntags = [\"AGENT\"]\naction = \"deny\"\n";
    let row = InodeKey {
        dev: trueroot_common::ANY_DIR_DEV,
        ino: 0,
    };
    let c = CompiledPolicy {
        obj_class: vec![],
        obj_paths: vec![],
        any_dir: vec![(name_key(row, ".mcp.json"), 1)],
        rule_ids: vec!["r.repo".into()],
        class_ids: vec!["repo".into()],
        ..compiled()
    };
    let cov = object_coverage(&parse(src).unwrap(), &c);
    assert_eq!(cov[0].state, ObjectState::Audit, "{cov:?}");

    let mut maps = PolicyMaps::new(MemBackend::default());
    maps.apply(&c).unwrap();
    assert_eq!(maps.backend().sets[1].any_dir.len(), 1);
    maps.apply(&compiled()).unwrap();
    maps.apply(&compiled()).unwrap();
    assert!(maps.backend().sets[1].any_dir.is_empty());
}

/// Issue #83 (B2): the decoys go into the inactive set's `UNTAGGED_OBJ`,
/// and their count into that set's `CONFIG` slot, before the flip; the
/// next apply of a policy without decoys writes 0 for its set.
#[test]
fn apply_writes_untagged_obj_and_count() {
    use trueroot_common::UntaggedEntry;
    let decoy = UntaggedEntry {
        class_id: 1,
        rule_idx: 0,
        opener_set: 1,
        _pad: 0,
    };
    let mut maps = PolicyMaps::new(MemBackend::default());
    let c = CompiledPolicy {
        untagged_obj: vec![(ik(5), decoy)],
        untagged_paths: vec![(ik(5), "/a/decoy".into())],
        ..compiled()
    };
    maps.apply(&c).unwrap();
    let b = maps.backend();
    assert_eq!(b.sel, 1);
    assert_eq!(
        b.sets[1].untagged_obj.iter().collect::<Vec<_>>(),
        [(&ik(5), &decoy)]
    );
    assert_eq!(b.config[config_idx::UNTAGGED_N_B as usize], 1);
    assert_eq!(b.config[config_idx::UNTAGGED_N_A as usize], 0);

    // Set A was never written; the second apply fills it, without decoys.
    maps.apply(&compiled()).unwrap();
    maps.apply(&c).unwrap();
    maps.apply(&compiled()).unwrap();
    let b = maps.backend();
    assert_eq!(b.sel, 0);
    assert!(b.sets[0].untagged_obj.is_empty());
    assert_eq!(b.config[config_idx::UNTAGGED_N_A as usize], 0);
    assert_eq!(b.config[config_idx::UNTAGGED_N_B as usize], 1);
}

/// An untagged rule records untagged reads of its decoys only: it does
/// not make its class `audit` for tagged openers.
#[test]
fn coverage_ignores_untagged_rules() {
    let src = "version = 2\n\
        [[object_class]]\nid = \"d\"\nhooks = [\"file_open\"]\npaths = [\"/d/\"]\n\
        [[rule]]\nid = \"decoy\"\nobject_class = \"d\"\nuntagged_paths = [\"/d/a\"]\naction = \"deny\"\n";
    let p = parse(src).unwrap();
    let c = CompiledPolicy {
        obj_class: vec![],
        obj_paths: vec![],
        dir_class: vec![(ik(10), dc(1, 1))],
        rules: vec![],
        rule_ids: vec!["decoy".into()],
        class_ids: vec!["d".into()],
        ..compiled()
    };
    let cov = object_coverage(&p, &c);
    assert_eq!(cov[0].state, ObjectState::Uncovered, "{cov:?}");
}

/// `GenNames` names a decoy by its full path.
#[test]
fn gen_names_include_untagged_paths() {
    use trueroot::policy_maps::GenNames;
    let c = CompiledPolicy {
        untagged_paths: vec![(ik(5), "/a/decoy".into())],
        ..compiled()
    };
    let names = GenNames::from_compiled(&c);
    assert_eq!(
        names.paths.get(&ik(5)).map(String::as_str),
        Some("/a/decoy")
    );
}

#[test]
fn apply_writes_launch_cfg_and_parents() {
    use trueroot_common::LaunchCfg;
    use trueroot_policy::CompiledLaunch;

    let mut maps = PolicyMaps::new(MemBackend::default());
    let with_guard = CompiledPolicy {
        launch: Some(CompiledLaunch {
            cfg: LaunchCfg {
                mode: mode::ENFORCE,
                enabled: 1,
            },
            parents: vec![("/usr/bin/runner".into(), ik(20))],
            units: vec!["gitlab-runner.service".into(), "ci.service".into()],
            unresolved: vec![],
        }),
        ..compiled()
    };
    maps.apply(&with_guard).unwrap();
    let b = maps.backend();
    assert_eq!(b.sel, 1);
    assert_eq!(
        b.sets[1].launch_cfg,
        LaunchCfg {
            mode: mode::ENFORCE,
            enabled: 1
        }
    );
    assert_eq!(
        b.sets[1].launch_parents.iter().collect::<Vec<_>>(),
        [&ik(20)]
    );
    // K2 6(b): each unit maps to its index in `units`.
    let unit = |n: &str| trueroot_common::UnitKey::new(n).unwrap();
    assert_eq!(
        b.sets[1].launch_units,
        [(unit("ci.service"), 1), (unit("gitlab-runner.service"), 0)].into()
    );
    assert_eq!(b.sets[0].launch_cfg.enabled, 0, "set A untouched");

    // A policy without the table: the guard is off in the new set, and a
    // leftover parent is gone.
    maps.backend_mut().sets[0].launch_parents.insert(ik(21));
    maps.backend_mut().sets[0]
        .launch_units
        .insert(trueroot_common::UnitKey::new("old.service").unwrap(), 0);
    maps.backend_mut().sets[0].launch_cfg = LaunchCfg {
        mode: mode::ENFORCE,
        enabled: 1,
    };
    maps.apply(&compiled()).unwrap();
    let b = maps.backend();
    assert_eq!(b.sel, 0);
    assert_eq!(b.sets[0].launch_cfg.enabled, 0);
    assert!(b.sets[0].launch_parents.is_empty());
    assert!(b.sets[0].launch_units.is_empty());
}

/// A launch-guard record names its allowlisted parent by path: the names
/// published for a generation include each `parent_allow` executable.
#[test]
fn gen_names_include_launch_parents() {
    use trueroot::policy_maps::GenNames;
    use trueroot_common::LaunchCfg;
    use trueroot_policy::CompiledLaunch;

    let c = CompiledPolicy {
        launch: Some(CompiledLaunch {
            cfg: LaunchCfg {
                mode: mode::ENFORCE,
                enabled: 1,
            },
            parents: vec![("/usr/bin/runner".into(), ik(20))],
            units: vec!["gitlab-runner.service".into(), "ci.service".into()],
            unresolved: vec![],
        }),
        ..compiled()
    };
    let names = GenNames::from_compiled(&c);
    assert_eq!(
        names.paths.get(&ik(20)).map(String::as_str),
        Some("/usr/bin/runner")
    );
    assert_eq!(names.units, ["gitlab-runner.service", "ci.service"]);
}

// W4 Task 13a: the egress rules and sets ride the same A/B swap.

const KEY: DnsHashKey = DnsHashKey { k0: 1, k1: 2 };

/// Two rules (`a.agent` on `AGENT`, `b.pkg` on `PKG_INSTALL`) over two
/// sets, version 2.
const EGRESS: &str = "version = 2\n\
    [[dest_set]]\nid = \"lo\"\ncidrs = [\"127.0.0.0/8\"]\nany_port = true\n\
    [[dest_set]]\nid = \"reg\"\nnames = [\"pypi.org\"]\nports = [443]\n\
    [[egress]]\nid = \"b.pkg\"\ntags = [\"PKG_INSTALL\"]\nallow = [\"reg\", \"lo\"]\nmode = \"audit\"\n\
    [[egress]]\nid = \"a.agent\"\ntags = [\"AGENT\"]\nallow = [\"lo\"]\nmode = \"audit\"\n";

/// `compiled()` with `EGRESS`'s rules lowered under `KEY`.
fn with_egress() -> CompiledPolicy {
    let p = parse(EGRESS).unwrap();
    let mut c = compiled();
    c.egress = compile_egress(&p, &KEY).unwrap();
    assert_eq!((c.egress.rules.len(), c.egress.sets.len()), (2, 2));
    c
}

#[test]
fn apply_writes_egress_into_the_inactive_set_and_flips_once() {
    let mut maps = PolicyMaps::new(MemBackend::default());
    let c = with_egress();
    maps.apply(&c).unwrap();
    let b = maps.backend();
    assert_eq!((b.sel, b.sel_writes), (1, 1));
    let want_rules: Vec<(u32, EgressRule)> = (0u32..).zip(c.egress.rules.iter().copied()).collect();
    let want_sets: Vec<(u32, EgressSet)> = (0u32..).zip(c.egress.sets.iter().copied()).collect();
    assert_eq!(
        b.sets[1]
            .egress_rules
            .iter()
            .map(|(i, r)| (*i, *r))
            .collect::<Vec<_>>(),
        want_rules
    );
    assert_eq!(
        b.sets[1]
            .egress_sets
            .iter()
            .map(|(i, s)| (*i, *s))
            .collect::<Vec<_>>(),
        want_sets
    );
    assert!(
        b.sets[0].egress_rules.is_empty() && b.sets[0].egress_sets.is_empty(),
        "the live set was not written"
    );
    // The rule's own index and its set mask, as the kernel reads them.
    let pkg = b.sets[1].egress_rules[&1];
    assert_eq!((pkg.tag_mask, pkg.rule_idx), (tags::PKG_INSTALL, 1));
    assert_eq!(pkg.set_mask, 0b11);
}

#[test]
fn a_failed_egress_insert_leaves_the_live_set() {
    // `compiled()` is five entries plus the launch-guard config: the
    // seventh insert is the first egress rule.
    let mut maps = PolicyMaps::new(MemBackend {
        fail_on_insert: Some(7),
        ..MemBackend::default()
    });
    let err = maps.apply(&with_egress()).expect_err("egress insert fails");
    assert!(err.to_string().contains("insert"), "{err}");
    let b = maps.backend();
    assert_eq!((b.sel, b.sel_writes), (0, 0), "selector untouched");
    assert_eq!(b.config[config_idx::POLICY_GEN as usize], 0);
    assert_eq!(b.inserts, 7, "the failure was an egress insert");
}

#[test]
fn second_apply_with_no_egress_clears_the_old_rules() {
    let mut maps = PolicyMaps::new(MemBackend::default());
    maps.apply(&with_egress()).unwrap();
    maps.apply(&with_egress()).unwrap();
    // Both halves hold rules now; the next apply has none.
    maps.apply(&compiled()).unwrap();
    let b = maps.backend();
    let live = &b.sets[b.sel as usize];
    assert!(
        live.egress_rules.is_empty() && live.egress_sets.is_empty(),
        "the live set still holds egress entries: {:?}",
        live.egress_rules
    );
}

#[test]
fn an_egress_slot_past_the_array_is_refused() {
    let mut maps = PolicyMaps::new(MemBackend::default());
    let mut c = with_egress();
    let extra = c.egress.rules[0];
    c.egress
        .rules
        .extend(std::iter::repeat_n(extra, EGRESS_RULES_MAX));
    let err = maps.apply(&c).expect_err("slot 8 does not exist");
    assert!(err.to_string().contains("insert"), "{err}");
    assert_eq!(maps.backend().sel_writes, 0);
}

/// Item 5 (G5): the tracefs files that create probe events are in the
/// `trueroot.self` class, so a tagged lineage cannot open them for writing:
/// `kprobe_events`, `uprobe_events`, and `dynamic_events`, which takes the
/// same `p:` / `r:` / `u:` definitions.
#[test]
fn self_paths_guard_the_tracefs_probe_files() {
    let cfg = trueroot::config::Config::default();
    let s = trueroot::policy_maps::self_paths(&cfg, std::path::Path::new("/etc/trueroot.toml"));
    for f in [
        "/sys/kernel/tracing/kprobe_events",
        "/sys/kernel/tracing/uprobe_events",
        "/sys/kernel/tracing/dynamic_events",
    ] {
        assert!(s.files.contains(&PathBuf::from(f)), "{f}: {:?}", s.files);
    }
}

/// The unit and the slice that keeps its memory: the slice alone can starve or
/// stop the daemon. Each where it is installed, `/etc` before the packages'.
#[test]
fn self_paths_guard_the_unit_and_its_slice() {
    let found = |installed: &[&str]| {
        trueroot::policy_maps::unit_files(|p| {
            installed.iter().any(|i| p == std::path::Path::new(i))
        })
    };
    let etc = [
        "/etc/systemd/system/trueroot.service",
        "/etc/systemd/system/trueroot.slice",
    ];
    assert_eq!(found(&etc), etc.map(PathBuf::from));
    let mixed = [
        "/usr/lib/systemd/system/trueroot.service",
        "/lib/systemd/system/trueroot.service",
        "/usr/lib/systemd/system/trueroot.slice",
        "/etc/systemd/system/trueroot.slice",
    ];
    assert_eq!(found(&mixed), [mixed[0], mixed[3]].map(PathBuf::from));
    // As with the packages of 0.1.0-rc.4 and before.
    assert_eq!(found(&etc[..1]), [PathBuf::from(etc[0])]);
}

/// The run directory holds what the watchdog goes by (the pid file, the
/// lock, its own history), and the feeds hold what was already reported.
#[test]
fn self_paths_guard_the_run_directory_and_the_feeds() {
    let dirs = |forward_dir: Option<PathBuf>| {
        let cfg = trueroot::config::Config {
            run_dir: "/r".into(),
            ecs_dir: "/e".into(),
            state_dir: "/s".into(),
            forward_dir,
            ..Default::default()
        };
        trueroot::policy_maps::self_paths(&cfg, std::path::Path::new("/c.toml")).dirs
    };
    let pins = PathBuf::from(trueroot::loader::PIN_ROOT);
    let always = [pins, "/s".into(), "/r".into(), "/e".into()];
    assert_eq!(dirs(None), always);
    assert_eq!(
        dirs(Some("/f".into())),
        [&always[..], &["/f".into()]].concat()
    );
}
