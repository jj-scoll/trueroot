//! `PolicyRuntime` (start, `reload_pending`, the coverage hand-off) over the
//! in-memory backend and a temp state dir.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use trueroot::config::Config;
use trueroot::daemon::start_runtime;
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

    // The same found by the compiler: more suffixes than `NAMED` has room for.
    let mut src = "version = 2\n".to_owned();
    for i in 0..100 {
        let suffixes = [0, 1, 2, 3, 4, 5]
            .map(|s| format!("\".s{i}x{s}\""))
            .join(", ");
        src += &format!(
            "[[object_class]]\nid = \"c{i}\"\nhooks = [\"namespace\"]\n\
             paths = [\"/nonexistent-trueroot-test\"]\nsuffixes = [{suffixes}]\n"
        );
    }
    write(t.path(), ACTIVE, &src);
    let (mut rt, _) = runtime(t.path());
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!((st.generation, st.rejected), (0, Some(true)));
    let err = st.last_error.unwrap();
    // 16 rows are kept for trueroot's own files.
    let max = trueroot_common::NAMED_MAX - 16;
    let want = format!(
        "/active.toml: the policy takes 600 rows of the kernel map NAMED, which has room for {max}"
    );
    assert!(err.ends_with(&want), "{err}");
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

    // Not cleared by the active one, which the daemon loads again at times.
    let refused = rt.status().lock().unwrap().last_error.clone();
    rt.start();
    let st = rt.status().lock().unwrap().clone();
    assert_eq!((st.generation, st.rejected), (3, Some(true)));
    assert_eq!(st.last_error, refused);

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

// A policy that does not fit the kernel maps.

/// A version 2 class `x` over `paths`, with one enforce rule.
fn class_x(paths: &str, extra: &str) -> String {
    format!(
        "version = 2\n[[object_class]]\nid = \"x\"\nhook = \"file_open\"\n\
         paths = [{paths}]\n{extra}\n[[rule]]\nid = \"r\"\nobject_class = \"x\"\n\
         tags = [\"AGENT\"]\naction = \"deny\"\nmode = \"enforce\"\n"
    )
}

/// Starts a runtime on `src` with maps that hold `capacity` rows each.
fn start_with_capacity(state: &Path, src: &str, capacity: usize) -> PolicyRuntime<MemBackend> {
    write(state, ACTIVE, src);
    let backend = MemBackend {
        capacity: Some(capacity),
        ..MemBackend::default()
    };
    let mut rt = PolicyRuntime::new(backend, PolicyNames::default(), state, KEY);
    rt.start();
    rt
}

/// `last_error` and class `x`'s coverage, once a policy has applied.
fn applied(rt: &PolicyRuntime<MemBackend>) -> (String, ObjectCoverage) {
    let st = rt.status().lock().unwrap().clone();
    assert_eq!(st.generation, 1, "not applied: {:?}", st.last_error);
    let err = st.last_error.expect("what was left out is reported");
    // `packaging/install.sh` and `trueroot status` look for this text.
    assert!(
        err.contains("/active.toml: applied with objects left out: "),
        "{err}"
    );
    (err, rt.object_coverage()[0].clone())
}

#[test]
fn excluded_files_that_do_not_fit_are_members() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("d");
    fs::create_dir(&dir).unwrap();
    for i in 0..4100 {
        fs::write(dir.join(format!("{i:04}.pub")), "").unwrap();
    }
    fs::write(dir.join("listed"), "").unwrap();
    let d = dir.display();
    let src = class_x(
        &format!("\"{d}/\", \"{d}/listed\""),
        "exclude = [\"*.pub\"]",
    );
    let rt = start_with_capacity(t.path(), &src, 4096);
    let (err, cov) = applied(&rt);
    assert_eq!(live(&rt).obj_class.len(), 4096);
    assert!(live(&rt).obj_class.values().any(|&c| c == 1), "listed");
    assert!(err.contains("5 excluded file(s)"), "{err}");
    assert!(err.len() < 1000, "one line for all of them: {err}");
    // More is guarded than the file asks for, not less.
    assert_eq!(cov.state, trueroot_events::ObjectState::Enforce, "{cov:?}");
    assert!(cov.reason.contains("5 excluded file(s)"), "{cov:?}");
}

#[test]
fn objects_that_do_not_fit_are_left_out_and_reported() {
    for (what, capacity) in [("OBJ_CLASS", 4096), ("DIR_CLASS", 1024), ("NAMED", 512)] {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("d");
        fs::create_dir(&root).unwrap();
        for i in 0..capacity + 4 {
            let at = root.join(format!("{i:04}"));
            match what {
                "OBJ_CLASS" => fs::write(at, "").unwrap(),
                _ => fs::create_dir(at).unwrap(),
            }
        }
        let paths = match what {
            "OBJ_CLASS" => format!("\"{}/*\"", root.display()),
            "DIR_CLASS" => format!("\"{}/*/\"", root.display()),
            _ => format!("\"{}/*/absent\"", root.display()),
        };
        let rt = start_with_capacity(t.path(), &class_x(&paths, ""), capacity);
        let (err, cov) = applied(&rt);
        let set = live(&rt);
        let rows = set.obj_class.len() + set.dir_class.len() + set.named.len();
        assert_eq!(rows, capacity, "{what}");
        assert!(
            err.contains(what) && err.contains("4 object(s)"),
            "{what}: {err}"
        );
        // Not all of the class is guarded, so it cannot read `enforce`.
        assert_eq!(
            cov.state,
            trueroot_events::ObjectState::Audit,
            "{what}: {cov:?}"
        );
        assert!(cov.reason.contains("4 object(s)"), "{what}: {cov:?}");
    }
}

// A link others than root can make, to what root's own path covers. `/etc`
// and `/etc/passwd` are only looked up (every compile reads the latter).

/// Starts a runtime on class `sys` over `sys_paths` and class `<web>` over
/// `web_paths`, each with an enforce rule.
fn start_two(
    state: &Path,
    web: &str,
    sys_paths: &str,
    web_paths: &str,
) -> PolicyRuntime<MemBackend> {
    let class = |id: &str, paths: &str| {
        format!(
            "[[object_class]]\nid = \"{id}\"\nhooks = [\"file_open\", \"write\"]\n\
             paths = [{paths}]\n[[rule]]\nid = \"r.{id}\"\nobject_class = \"{id}\"\n\
             tags = [\"AGENT\"]\naction = \"deny\"\nmode = \"enforce\"\n"
        )
    };
    let src = format!(
        "version = 2\n{}{}",
        class("sys", sys_paths),
        class(web, web_paths)
    );
    start_with_capacity(state, &src, 4096)
}

#[test]
fn a_link_others_can_make_takes_nothing_out_of_roots_class() {
    link_takes_nothing("/etc/passwd", "/etc/passwd", false);
}

#[test]
fn a_link_others_can_make_takes_no_directory_out_of_roots_class() {
    link_takes_nothing("/etc/", "/etc", true);
}

/// Also where root's class names the directory of the file.
#[test]
fn a_link_others_can_make_takes_nothing_out_of_roots_directory() {
    link_takes_nothing("/etc/", "/etc/passwd", false);
}

/// `sys` is what root's class names, `target` what the link leads to; the
/// other class names the link, as a directory if `tree`.
fn link_takes_nothing(sys: &str, target: &str, tree: bool) {
    use trueroot_events::ObjectState;
    // Before and after `sys` in id order.
    for web in ["app", "web"] {
        let t = tempfile::tempdir().unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(target, &link).unwrap();
        let at = format!("\"{}{}\"", link.display(), if tree { "/" } else { "" });
        let rt = start_two(t.path(), web, &format!("{sys:?}"), &at);
        let what = format!("{sys} with a link to {target} in {web}");
        let st = rt.status().lock().unwrap().clone();
        assert_eq!(st.generation, 1, "{what}: {:?}", st.last_error);

        let sys_id = if web < "sys" { 2 } else { 1 };
        let key = trueroot_common::fsid::inode_key_for(Path::new(target)).unwrap();
        let set = live(&rt);
        let file = set.obj_class.get(&key).copied();
        let dir = |p: &str| {
            let key = trueroot_common::fsid::inode_key_for(Path::new(p)).unwrap();
            set.dir_class.get(&key).map(|d| d.class_id)
        };
        // As the kernel looks: the file's own row, then its directory's.
        let got = if tree {
            dir("/etc")
        } else {
            file.or_else(|| dir("/etc"))
        };
        assert_eq!(got, Some(sys_id), "{what}");

        let cov = |id: &str| {
            let all = rt.object_coverage();
            all.iter().find(|c| c.class == id).cloned().unwrap()
        };
        assert_eq!(cov("sys").state, ObjectState::Enforce, "{what}");
        // The other class lost its object, and says so.
        let link = link.display().to_string();
        assert_ne!(cov(web).state, ObjectState::Enforce, "{what}");
        assert!(cov(web).reason.contains(&link), "{what}: {:?}", cov(web));
        assert!(st.last_error.is_some_and(|e| e.contains(&link)), "{what}");
        assert!(st.collision, "{what}: reported as tamper");
    }
}

/// The same with the shipped policy: `.env` in the document root, linked to
/// a file of `persist.privilege`.
#[test]
fn a_link_in_the_document_root_takes_nothing_out_of_a_shipped_class() {
    let t = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/etc/passwd", t.path().join(".env")).unwrap();
    let roots = format!("roots = [\"{}\"]", t.path().display());
    let src = SHIPPED.replace("roots = [\"/var/www/html\"]", &roots);
    assert_ne!(src, SHIPPED);
    let (_, c) = compile_source(&src, &Default::default()).unwrap();
    let key = trueroot_common::fsid::inode_key_for(Path::new("/etc/passwd")).unwrap();
    let class = c.obj_class.iter().find(|(k, _)| *k == key).map(|e| e.1);
    assert_eq!(
        class.and_then(|id| c.class_name(id)),
        Some("persist.privilege")
    );
}

/// A decoy that audits nothing is reported; the policy is in force.
#[test]
fn a_decoy_that_is_left_out_is_reported() {
    let t = tempfile::tempdir().unwrap();
    let file = t.path().join("elsewhere");
    fs::write(&file, "").unwrap();
    let src = format!(
        "{}[[rule]]\nid = \"decoy\"\nobject_class = \"x\"\nuntagged_paths = [{file:?}]\n\
         action = \"deny\"\n",
        class_x("\"/nonexistent-trueroot-test/\"", "")
    );
    let (err, _) = applied(&start_with_capacity(t.path(), &src, 4096));
    assert!(err.contains("untagged_paths entry"), "{err}");
}

/// As the daemon starts it. The policy file is a pipe that gets its text with
/// the second beat, so the start ends well only if the heartbeat goes on
/// meanwhile.
#[test]
fn a_start_that_takes_long_keeps_the_heartbeat() {
    let t = tempfile::tempdir().unwrap();
    let dir = policy_dir(t.path());
    fs::create_dir_all(&dir).unwrap();
    let active = dir.join(ACTIVE);
    let c = CString::new(active.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is NUL-terminated and outlives the call.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let src = class_x("\"/nothing/here\"", "");
    let cfg = Config {
        state_dir: t.path().into(),
        ..Config::default()
    };
    let beats = AtomicU32::new(0);
    let (started, waiting) = mpsc::channel::<()>();
    let rt = thread::scope(|s| {
        let active = &active;
        s.spawn(move || {
            // Ends a start without beats, which would wait for ever.
            if waiting.recv_timeout(Duration::from_secs(20)) == Err(RecvTimeoutError::Timeout) {
                fs::write(active, "no beats").unwrap();
            }
        });
        let beat = || {
            if beats.fetch_add(1, Ordering::Relaxed) == 1 {
                fs::write(active, &src).unwrap();
            }
        };
        let (backend, names) = (MemBackend::default(), PolicyNames::default());
        let rt = start_runtime(backend, &cfg, &t.path().join("config"), &names, KEY, beat);
        drop(started);
        rt
    });
    let st = rt.status().lock().unwrap().clone();
    assert_eq!(st.generation, 1, "{:?}", st.last_error);
}

/// Issue 1: every apply writes down the files it keyed, for `trueroot plan`,
/// and those that had changed since the one before. A rejected policy does
/// not.
#[test]
fn an_apply_writes_down_what_it_watches() {
    use std::os::unix::fs::PermissionsExt;
    use trueroot::watched::{FILE, Watched};
    let t = tempfile::tempdir().unwrap();
    let secret = t.path().join("secret");
    fs::write(&secret, "s").unwrap();
    let src = format!(
        "version = 2\n[[object_class]]\nid = \"s\"\nhook = \"file_open\"\npaths = [{secret:?}]\n"
    );
    write(t.path(), ACTIVE, &src);
    let (mut rt, _) = runtime(t.path());
    rt.start();
    let dir = policy_dir(t.path());
    let first = Watched::read(&dir).expect("written by the apply");
    assert!(first.changed.is_empty());
    let mode = fs::metadata(dir.join(FILE)).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    fs::write(t.path().join("new"), "n").unwrap();
    fs::rename(t.path().join("new"), &secret).unwrap();
    write(t.path(), "pending.toml", "nonsense");
    rt.reload_pending();
    assert_eq!(Watched::read(&dir).unwrap(), first, "a rejected policy");

    write(t.path(), "pending.toml", &src);
    rt.reload_pending();
    let second = Watched::read(&dir).unwrap();
    assert_eq!(second.known_since, first.applied_at);
    let changed: Vec<_> = second.changed.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(changed, [secret.to_str().unwrap()]);
    assert_eq!(second.changed[0].from, first.applied_at);
    assert_eq!(second.changed[0].to, second.applied_at);
}
