//! `PolicyRuntime` (start, `reload_pending`, the coverage hand-off) over the
//! in-memory backend and a temp state dir.

use std::fs;
use std::path::Path;

use trueroot::policy_maps::{
    ACTIVE, MemBackend, MemSet, PENDING, PolicyNames, PolicyRuntime, REJECTED, SHIPPED,
    compile_source, object_coverage, policy_dir,
};
use trueroot_common::net::{DnsHashKey, SET_PORTS_ANY, dns_name_hash};
use trueroot_common::{mode, tags};
use trueroot_events::ObjectCoverage;

const BAD: &str = "[[rule]\nid=";
/// A fixed, non-zero DNS name hash key.
const KEY: DnsHashKey = DnsHashKey { k0: 1, k1: 2 };

/// The shipped policy plus a second class that matches no file here.
fn second() -> String {
    format!(
        "{SHIPPED}\n[[object_class]]\nid = \"second\"\nhook = \"file_open\"\n\
         paths = [\"/nonexistent-trueroot-test/*\"]\n\n[[rule]]\nid = \"audit.second\"\n\
         object_class = \"second\"\ntags = [\"AGENT\"]\naction = \"deny\"\nmode = \"audit\"\n"
    )
}

fn coverage_of(src: &str) -> Vec<ObjectCoverage> {
    let (p, c) = compile_source(src, &Default::default()).unwrap();
    object_coverage(&p, &c)
}

fn runtime(state: &Path) -> (PolicyRuntime<MemBackend>, PolicyNames) {
    let names = PolicyNames::default();
    (
        PolicyRuntime::new(MemBackend::default(), names.clone(), state, KEY),
        names,
    )
}

fn write(state: &Path, file: &str, src: &str) {
    let dir = policy_dir(state);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(file), src).unwrap();
}

#[test]
fn start_without_active_toml_uses_the_shipped_policy() {
    let t = tempfile::tempdir().unwrap();
    let (mut rt, names) = runtime(t.path());
    assert!(rt.object_coverage().is_empty(), "nothing applied yet");
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!((st.generation, st.last_error), (1, None));
    assert_eq!(st.rejected, Some(false));
    assert!(names.get(1).is_some(), "names published for generation 1");
    assert_eq!(rt.object_coverage(), coverage_of(SHIPPED).as_slice());
}

/// `packaging/install.sh` looks for this text.
#[test]
fn a_policy_that_does_not_fit_the_kernel_maps_is_rejected() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ACTIVE, SHIPPED);
    let full = MemBackend {
        capacity: Some(0),
        ..Default::default()
    };
    let mut rt = PolicyRuntime::new(full, PolicyNames::default(), t.path(), KEY);
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!(st.rejected, Some(true));
    let err = st.last_error.unwrap();
    assert!(
        err.contains("active.toml: policy map insert failed"),
        "{err}"
    );
}

#[test]
fn start_does_not_substitute_the_shipped_policy_for_a_broken_active_toml() {
    let t = tempfile::tempdir().unwrap();
    write(t.path(), ACTIVE, BAD);
    let (mut rt, names) = runtime(t.path());
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!(st.generation, 0, "nothing applied");
    assert_eq!(st.rejected, Some(true));
    let err = st.last_error.expect("the failure is reported");
    assert!(
        err.contains("active.toml") && err.contains("line 1"),
        "{err}"
    );
    assert!(names.get(1).is_none());
    assert!(rt.object_coverage().is_empty());
}

#[test]
fn reload_pending_accepts_to_active_and_rejects_to_rejected() {
    let t = tempfile::tempdir().unwrap();
    let dir = policy_dir(t.path());
    let (mut rt, _) = runtime(t.path());
    rt.start();
    let shipped_cov = coverage_of(SHIPPED);
    assert_eq!(rt.object_coverage(), shipped_cov.as_slice());

    // Accepted: pending becomes active; coverage follows the new policy.
    let good = second();
    write(t.path(), PENDING, &good);
    rt.reload_pending();
    assert!(!dir.join(PENDING).exists());
    assert_eq!(fs::read_to_string(dir.join(ACTIVE)).unwrap(), good);
    let st = rt.status().lock().unwrap().clone();
    assert_eq!((st.generation, st.last_error), (2, None));
    let good_cov = coverage_of(&good);
    assert_ne!(good_cov, shipped_cov);
    assert_eq!(rt.object_coverage(), good_cov.as_slice());

    // Rejected: pending becomes rejected; active, generation and coverage
    // stay as they were.
    write(t.path(), PENDING, BAD);
    rt.reload_pending();
    assert!(!dir.join(PENDING).exists());
    assert_eq!(fs::read_to_string(dir.join(REJECTED)).unwrap(), BAD);
    assert_eq!(fs::read_to_string(dir.join(ACTIVE)).unwrap(), good);
    let st = rt.status().lock().unwrap().clone();
    assert_eq!(st.generation, 2);
    assert!(st.last_error.unwrap().contains("pending.toml"));
    assert_eq!(st.rejected, Some(true));
    assert_eq!(rt.object_coverage(), good_cov.as_slice());

    // The next one that applies clears it.
    write(t.path(), PENDING, &good);
    rt.reload_pending();
    assert_eq!(rt.status().lock().unwrap().rejected, Some(false));

    // One that cannot be read was asked for too.
    fs::create_dir(dir.join(PENDING)).unwrap();
    rt.reload_pending();
    assert_eq!(rt.status().lock().unwrap().rejected, Some(true));
}

/// G3: a user hard-linking one file into two classes must not leave the
/// daemon with no policy. The inode is dropped from both, the rest loads,
/// and the collision is in `last_error` and absent from the coverage.
#[test]
fn start_loads_a_policy_whose_classes_share_a_hard_linked_inode() {
    use trueroot_events::ObjectState;
    let t = tempfile::tempdir().unwrap();
    let files = t.path().join("files");
    fs::create_dir(&files).unwrap();
    for f in ["key", "other", "secret"] {
        fs::write(files.join(f), f).unwrap();
    }
    fs::hard_link(files.join("key"), files.join("netrc")).unwrap();
    let f = files.display();
    write(
        t.path(),
        ACTIVE,
        &format!(
            r#"version = 1
[[object_class]]
id = "creds"
hook = "file_open"
paths = ["{f}/netrc", "{f}/secret"]
[[object_class]]
id = "keys"
hook = "file_open"
paths = ["{f}/key", "{f}/other"]
[[object_class]]
id = "linked-only"
hook = "file_open"
paths = ["{f}/netrc"]
[[rule]]
id = "r1"
object_class = "creds"
tags = ["AGENT"]
action = "deny"
[[rule]]
id = "r2"
object_class = "keys"
tags = ["AGENT"]
action = "deny"
"#
        ),
    );
    let (mut rt, names) = runtime(t.path());
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!(st.generation, 1, "the policy applied: {:?}", st.last_error);
    assert_eq!(st.rejected, Some(false), "in force, but not all of it");
    let err = st.last_error.expect("the collision is reported");
    for want in ["creds", "keys", "netrc", "key"] {
        assert!(err.contains(want), "{want:?} not in {err}");
    }
    let n = names.get(1).expect("names published");
    assert_eq!(n.paths.len(), 2, "secret and other only");
    assert!(
        n.paths
            .values()
            .all(|p| !p.ends_with("/netrc") && !p.ends_with("/key")),
        "{:?}",
        n.paths
    );
    // The classes that keep other files stay covered.
    let cov: std::collections::BTreeMap<_, _> = rt
        .object_coverage()
        .iter()
        .map(|c| (c.class.as_str(), c.state))
        .collect();
    assert_eq!(cov["creds"], ObjectState::Audit);
    assert_eq!(cov["keys"], ObjectState::Audit);
    // N2: a class left with nothing says why, not "matches no files".
    assert_eq!(cov["linked-only"], ObjectState::Uncovered);
    let reason = rt
        .object_coverage()
        .iter()
        .find(|c| c.class == "linked-only")
        .map(|c| c.reason.clone())
        .unwrap();
    assert_eq!(
        reason,
        "all matching objects excluded: inode in two classes"
    );
}

/// P3: a class that keeps some files but lost one to a hard-link collision
/// is not fully covered. The excluded inode is guarded by no rule, so an
/// enforce class must not read `enforce`, and every such class names the
/// exclusion in its reason (the coverage event never carries `last_error`).
#[test]
fn a_class_with_an_excluded_inode_does_not_read_fully_covered() {
    use trueroot_events::ObjectState;
    let t = tempfile::tempdir().unwrap();
    let files = t.path().join("files");
    fs::create_dir(&files).unwrap();
    for f in ["clean", "tidy", "key"] {
        fs::write(files.join(f), f).unwrap();
    }
    fs::hard_link(files.join("key"), files.join("netrc")).unwrap();
    let f = files.display();
    write(
        t.path(),
        ACTIVE,
        &format!(
            r#"version = 1
[[object_class]]
id = "locked"
hook = "file_open"
paths = ["{f}/clean", "{f}/key"]
[[object_class]]
id = "watched"
hook = "file_open"
paths = ["{f}/tidy", "{f}/netrc"]
[[rule]]
id = "enforce.locked"
object_class = "locked"
tags = ["AGENT"]
action = "deny"
mode = "enforce"
[[rule]]
id = "audit.watched"
object_class = "watched"
tags = ["AGENT"]
action = "deny"
mode = "audit"
"#
        ),
    );
    let (mut rt, _) = runtime(t.path());
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert!(st.generation > 0, "applied: {:?}", st.last_error);
    let get = |id: &str| {
        rt.object_coverage()
            .iter()
            .find(|c| c.class == id)
            .cloned()
            .unwrap()
    };
    let locked = get("locked");
    assert_ne!(
        locked.state,
        ObjectState::Enforce,
        "an excluded inode is not enforced: {locked:?}"
    );
    for (c, path) in [(&locked, "/key"), (&get("watched"), "/netrc")] {
        assert!(
            c.reason.contains("excluded: inode in two classes") && c.reason.contains(path),
            "{c:?}"
        );
    }
    // The event path sees the same objects.
    assert_eq!(st.objects, rt.object_coverage());
    // And one signature per file rule, sorted: both rules here differ in
    // their class.
    let src = fs::read_to_string(policy_dir(t.path()).join(ACTIVE)).unwrap();
    let mut want: Vec<String> =
        trueroot::replay::watch_signatures(&trueroot_policy::parse(&src).unwrap())
            .into_iter()
            .map(|(_, sig)| sig)
            .collect();
    want.sort();
    assert_eq!(want.len(), 2);
    assert_ne!(want[0], want[1]);
    assert_eq!(st.watched, want);
}

// W4 Task 13a: the egress rules reach the maps through the policy apply.

/// A version-2 file with one audit egress rule over two sets.
fn egress_policy(mode: &str) -> String {
    format!(
        "version = 2\n\
         [[dest_set]]\nid = \"named\"\nnames = [\"allowed.example.test\"]\n\
         cidrs = [\"127.0.0.9/32\"]\nports = [8443]\n\
         [[dest_set]]\nid = \"anyport\"\ncidrs = [\"127.0.0.40/32\"]\nany_port = true\n\
         [[egress]]\nid = \"pkg-test-egress\"\ntags = [\"PKG_INSTALL\"]\n\
         allow = [\"named\", \"anyport\"]\nmode = \"{mode}\"\n"
    )
}

/// The set the selector points at.
fn live(rt: &PolicyRuntime<MemBackend>) -> &MemSet {
    let b = rt.backend();
    &b.sets[b.sel as usize]
}

#[test]
fn start_with_the_shipped_policy_writes_pkg_install_egress() {
    let t = tempfile::tempdir().unwrap();
    let (mut rt, names) = runtime(t.path());
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!((st.generation, st.last_error), (1, None));
    let n = names.get(1).unwrap();
    // Rules are indexed in id order: `handoff-egress`, then this one.
    assert_eq!(n.egress_rule(0), Some("handoff-egress"));
    assert_eq!(n.egress_rule(1), Some("pkg-install-egress"));
    let set = live(&rt);
    assert_eq!(set.egress_rules.len(), 2, "{:?}", set.egress_rules);
    let h = set.egress_rules[&0];
    assert_eq!(
        (h.tag_mask, h.mode, h.rule_idx),
        (tags::HANDOFF, mode::AUDIT, 0)
    );
    assert_eq!(h.set_mask.count_ones(), 1, "loopback only");
    let r = set.egress_rules[&1];
    assert_eq!(
        (r.tag_mask, r.mode, r.rule_idx, r.set_mask),
        (tags::PKG_INSTALL, mode::AUDIT, 1, 0b11),
        "audit stays audit"
    );
    assert_eq!(set.egress_sets.len(), 2, "loopback and registries");
}

#[test]
fn load_publishes_egress_rule_names_and_writes_sets() {
    let t = tempfile::tempdir().unwrap();
    let (mut rt, names) = runtime(t.path());
    rt.start();
    write(t.path(), PENDING, &egress_policy("audit"));
    rt.reload_pending();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!((st.generation, st.last_error), (2, None));
    let n = names.get(2).expect("names published for generation 2");
    assert_eq!(n.egress_rule(0), Some("pkg-test-egress"));
    assert_eq!(n.egress_rule(1), None);
    let set = live(&rt);
    assert_eq!(set.egress_rules.len(), 1);
    assert_eq!(set.egress_sets.len(), 2);
    // Sets sorted by id: `anyport` then `named`.
    let named = set.egress_sets[&1];
    assert_eq!(named.n_names, 1);
    assert_eq!(
        named.names[0],
        dns_name_hash(&KEY, b"\x07allowed\x07example\x04test")
    );
    assert_eq!(set.egress_sets[&0].n_ports, SET_PORTS_ANY);
}

#[test]
fn load_without_a_hash_key_applies_file_rules_and_reports_egress_off() {
    let t = tempfile::tempdir().unwrap();
    let names = PolicyNames::default();
    let zero = DnsHashKey { k0: 0, k1: 0 };
    let mut rt = PolicyRuntime::new(MemBackend::default(), names.clone(), t.path(), zero);
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!(
        st.generation, 1,
        "the file rules applied: {:?}",
        st.last_error
    );
    assert_eq!(st.rejected, Some(false), "in force, but not all of it");
    assert_eq!(rt.object_coverage(), coverage_of(SHIPPED).as_slice());
    assert!(!names.get(1).unwrap().rule_ids.is_empty());
    let err = st
        .last_error
        .expect("the missing egress rules are reported");
    assert_eq!(
        err,
        "<shipped policy.toml>: egress rules not applied: the DNS name hash key is not set"
    );
    let set = live(&rt);
    assert!(set.egress_rules.is_empty() && set.egress_sets.is_empty());
    assert_eq!(names.get(1).unwrap().egress_rule(0), None);
}

#[test]
fn enforce_egress_in_pending_is_rejected_and_active_kept() {
    let t = tempfile::tempdir().unwrap();
    let dir = policy_dir(t.path());
    let (mut rt, _) = runtime(t.path());
    rt.start();
    write(t.path(), PENDING, &egress_policy("enforce"));
    rt.reload_pending();
    assert!(dir.join(REJECTED).exists());
    let st = rt.status().lock().unwrap().clone();
    assert_eq!(st.generation, 1, "generation unchanged");
    let err = st.last_error.expect("the rejection is reported");
    assert!(err.contains("K-EG-1"), "{err}");
    // The shipped rule is still the live one.
    assert_eq!(live(&rt).egress_rules[&1].tag_mask, tags::PKG_INSTALL);
}
