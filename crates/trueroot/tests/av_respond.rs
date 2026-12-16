//! W2 Task 16: the response to a match. The holder kill is a recording
//! fake throughout: nothing here signals a process.

use std::cell::RefCell;
use std::fs::{self, File};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use trueroot::av::cache::Cookie;
use trueroot::av::holders::KillOutcome;
use trueroot::av::kernel::{DenyMap, VecDenyMap};
use trueroot::av::quarantine::{AllowList, KnownBad, QuarantineStore};
use trueroot::av::respond::{
    Action, FileMeta, MatchCtx, Outcome, OwnExe, clear, respond_with, rule_ref,
};
use trueroot::config::{AvMode, Config};
use trueroot_common::InodeKey;
use trueroot_common::fsid::Mounts;
use trueroot_events::Rule;

struct Env {
    _t: tempfile::TempDir,
    dir: PathBuf,
    file: PathBuf,
    sha: String,
    key: InodeKey,
    store: QuarantineStore,
    allow: AllowList,
    bad: KnownBad,
    deny: VecDenyMap,
    cfg: Config,
    /// What the response is told the running trueroot binary is.
    own: Option<OwnExe>,
}

fn env_with_cap(max_bytes: u64) -> Env {
    let t = tempfile::Builder::new()
        .prefix("avr")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let dir = t.path().to_path_buf();
    let file = dir.join("evil");
    fs::write(&file, b"EVIL-MARKER payload").unwrap();
    let sha = Sha256::digest(b"EVIL-MARKER payload")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let key = Mounts::read().unwrap().inode_key_for(&file).unwrap();
    let cfg = Config {
        av_mode: AvMode::Enforce,
        enforce_enabled: true,
        av_alert_only_paths: vec![PathBuf::from("/usr")],
        ..Config::default()
    };
    Env {
        store: QuarantineStore::open(&dir.join("q"), max_bytes).unwrap(),
        allow: AllowList::open(&dir.join("allow.json")).unwrap(),
        bad: KnownBad::open(&dir.join("known-bad.json")).unwrap(),
        deny: VecDenyMap::default(),
        cfg,
        own: None,
        _t: t,
        dir,
        file,
        sha,
        key,
    }
}

fn env() -> Env {
    env_with_cap(1 << 20)
}

fn rules() -> Vec<Rule> {
    vec![Rule {
        id: "test.marker".into(),
        name: "marker".into(),
        ruleset: Some("test".into()),
        license: None,
        author: None,
    }]
}

/// Runs the response with `kill` as the holder kill; the log records
/// `kill` calls.
fn run(e: &mut Env, operator: bool, log: &RefCell<Vec<String>>, kill: KillOutcome) -> Outcome {
    let f = File::open(&e.file).unwrap();
    let rules = rules();
    let m = MatchCtx {
        scan_fd: f.as_fd(),
        key: e.key,
        cookie: Cookie::of(&f.metadata().unwrap()),
        path: &e.file,
        sha256: &e.sha,
        md: FileMeta::default(),
        rules: &rules,
        rule_ref: rule_ref("test.marker"),
        rules_epoch: 4,
        chain: &[],
        never: &[999],
        own: e.own.as_ref(),
        operator,
    };
    let store = &e.store;
    let file = e.file.clone();
    respond_with(
        &m,
        &e.cfg,
        &mut e.deny,
        &e.store,
        &e.allow,
        &mut e.bad,
        &mut |key, never| {
            assert_eq!(never, &[999]);
            let q = store.list().unwrap().len();
            log.borrow_mut().push(format!(
                "kill {} stored={q} name={}",
                key == e.key,
                file.exists()
            ));
            kill.clone()
        },
    )
}

fn untouched(e: &Env, log: &RefCell<Vec<String>>) {
    assert!(e.file.exists(), "file must stay");
    assert!(e.store.list().unwrap().is_empty(), "nothing stored");
    assert!(log.borrow().is_empty(), "no kill: {:?}", log.borrow());
}

fn none() -> KillOutcome {
    KillOutcome::default()
}

#[test]
fn audit_mode_only_alerts() {
    let mut e = env();
    e.cfg.av_mode = AvMode::Audit;
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!((o.action, o.reason), (Action::AlertOnly, Some("audit")));
    assert!(e.deny.is_empty());
    untouched(&e, &log);
}

/// The daemon scans its own binary when it starts a worker from
/// `/proc/self/exe`, a path outside every alert-only prefix.
#[test]
fn own_executable_is_alert_only_in_enforce() {
    let mut e = env();
    e.own = Some(OwnExe {
        key: e.key,
        sha256: e.sha.clone(),
    });
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(
        (o.action, o.reason),
        (Action::AlertOnly, Some("own executable"))
    );
    assert!(!o.failed);
    assert!(e.deny.is_empty(), "no deny entry for the running binary");
    assert!(e.bad.all().is_empty(), "not listed as known bad");
    untouched(&e, &log);
}

/// Identity is the inode, not the name: another file is responded to
/// as usual, and the operator's override does not reach the binary.
#[test]
fn own_executable_guard_is_by_inode_and_holds_for_the_operator() {
    let mut e = env();
    e.own = Some(OwnExe {
        key: InodeKey {
            dev: e.key.dev,
            ino: e.key.ino + 1,
        },
        sha256: e.sha.clone(),
    });
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Quarantined);
    assert!(!e.file.exists());

    let mut e = env();
    e.own = Some(OwnExe {
        key: e.key,
        sha256: e.sha.clone(),
    });
    let log = RefCell::new(vec![]);
    let o = run(&mut e, true, &log, none());
    assert_eq!(
        (o.action, o.reason),
        (Action::AlertOnly, Some("own executable"))
    );
    assert!(e.deny.is_empty());
    untouched(&e, &log);
}

/// On btrfs and bcachefs a user can make a file whose key is the running
/// binary's. It is not the binary: it is denied and quarantined.
#[test]
fn a_file_that_only_shares_the_own_key_is_denied_and_quarantined() {
    let mut e = env();
    e.own = Some(OwnExe {
        key: e.key,
        sha256: "0".repeat(64),
    });
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!((o.action, o.reason), (Action::Quarantined, None));
    assert!(!e.file.exists(), "the name is removed");
    assert_eq!(e.store.list().unwrap().len(), 1);
    // The fake kill ignores the never-list: this shows the step ran, not
    // who a real kill would spare.
    assert_eq!(log.borrow().len(), 1, "the kill step ran");
}

#[test]
fn enforce_without_enforce_enabled_only_alerts() {
    let mut e = env();
    e.cfg.enforce_enabled = false;
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!((o.action, o.reason), (Action::AlertOnly, Some("audit")));
    assert!(e.deny.is_empty());
    untouched(&e, &log);
}

#[test]
fn system_path_is_alert_only_in_enforce() {
    let mut e = env();
    e.cfg.av_alert_only_paths = vec![e.dir.clone()];
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(
        (o.action, o.reason),
        (Action::AlertOnly, Some("system path"))
    );
    assert!(e.deny.is_empty());
    untouched(&e, &log);
}

#[test]
fn operator_overrides_audit_and_system_path() {
    let mut e = env();
    e.cfg.av_mode = AvMode::Audit;
    e.cfg.enforce_enabled = false;
    e.cfg.av_alert_only_paths = vec![e.dir.clone()];
    let log = RefCell::new(vec![]);
    let o = run(&mut e, true, &log, none());
    assert_eq!(o.action, Action::Quarantined);
    assert!(!e.file.exists());
}

#[test]
fn allowed_hash_is_recorded_and_nothing_else() {
    let mut e = env();
    e.allow.add(&e.sha.clone()).unwrap();
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Allowed);
    assert!(!o.failed);
    assert!(e.deny.is_empty());
    untouched(&e, &log);
}

#[test]
fn allowed_hash_removes_an_existing_deny_entry() {
    let mut e = env();
    e.allow.add(&e.sha.clone()).unwrap();
    let c = Cookie::of(&fs::metadata(&e.file).unwrap());
    e.deny.insert(e.key, c, 7).unwrap();
    e.bad.add(&e.file.clone(), &e.sha.clone()).unwrap();
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Allowed);
    assert!(!e.deny.contains(e.key));
    assert!(e.bad.all().is_empty());
    untouched(&e, &log);
}

#[test]
fn order_is_deny_then_kill_then_quarantine() {
    let mut e = env();
    let log = RefCell::new(vec![]);
    let o = run(
        &mut e,
        false,
        &log,
        KillOutcome {
            killed: vec![41, 42],
            remaining: vec![],
        },
    );
    // At kill time: the entry exists (checked below through the fake's
    // contents), nothing is stored yet and the name is still there.
    assert_eq!(*log.borrow(), ["kill true stored=0 name=true"]);
    assert_eq!(o.action, Action::Quarantined);
    assert_eq!(o.killed_pids, vec![41, 42]);
    assert!(!o.failed);
    assert!(!e.file.exists());
    let items = e.store.list().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(o.quarantine_id.as_deref(), Some(items[0].id.as_str()));
    assert_eq!(items[0].killed_pids, vec![41, 42]);
    assert_eq!(items[0].rules, rules());
    assert_eq!(items[0].rules_epoch, 4);
    assert_eq!(items[0].sha256, e.sha);
    // Single link: the entry went away with the inode.
    assert!(e.deny.is_empty());
    assert!(e.bad.all().is_empty());
}

/// A deny map that says whether the entry existed when the kill ran.
#[test]
fn entry_exists_when_holders_are_killed() {
    let mut e = env();
    let f = File::open(&e.file).unwrap();
    let rules = rules();
    let m = MatchCtx {
        scan_fd: f.as_fd(),
        key: e.key,
        cookie: Cookie::of(&f.metadata().unwrap()),
        path: &e.file,
        sha256: &e.sha,
        md: FileMeta::default(),
        rules: &rules,
        rule_ref: 9,
        rules_epoch: 1,
        chain: &[],
        never: &[],
        own: None,
        operator: false,
    };
    let deny = RefCell::new(VecDenyMap::default());
    struct Shared<'a>(&'a RefCell<VecDenyMap>);
    impl DenyMap for Shared<'_> {
        fn insert(&mut self, k: InodeKey, c: Cookie, r: u32) -> std::io::Result<()> {
            self.0.borrow_mut().insert(k, c, r)
        }
        fn remove(&mut self, k: InodeKey) -> std::io::Result<()> {
            self.0.borrow_mut().remove(k)
        }
        fn hits(&self, k: InodeKey) -> std::io::Result<Option<u32>> {
            self.0.borrow().hits(k)
        }
        fn contains(&self, k: InodeKey) -> bool {
            self.0.borrow().contains(k)
        }
        fn len(&self) -> u64 {
            self.0.borrow().len()
        }
    }
    let mut seen = None;
    let o = respond_with(
        &m,
        &e.cfg,
        &mut Shared(&deny),
        &e.store,
        &e.allow,
        &mut e.bad,
        &mut |key, _| {
            seen = Some(deny.borrow().entries.clone());
            assert_eq!(key, e.key);
            KillOutcome::default()
        },
    );
    let seen = seen.expect("the kill ran");
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].0, seen[0].2), (e.key, 9));
    assert_eq!(o.action, Action::Quarantined);
}

#[test]
fn deny_insert_failure_stops_before_kill_and_counts_failed() {
    let mut e = env();
    e.deny.fail_insert = true;
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Denied);
    assert!(o.failed);
    assert!(
        o.quarantine_error
            .as_deref()
            .is_some_and(|s| s.starts_with("deny entry: ")),
        "{o:?}"
    );
    assert_eq!(e.bad.all().len(), 1);
    assert_eq!(e.bad.all()[0].path, e.file);
    untouched(&e, &log);
}

#[test]
fn quarantine_failure_keeps_deny_and_lists_known_bad() {
    let mut e = env_with_cap(1);
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::QuarantineFailed);
    assert!(o.failed);
    assert!(o.quarantine_error.is_some());
    assert!(e.deny.contains(e.key), "the entry stays");
    assert_eq!(e.bad.all().len(), 1);
    assert!(e.file.exists());
    assert_eq!(log.borrow().len(), 1, "holders were killed before the copy");
}

#[test]
fn surviving_holder_counts_failed_and_keeps_the_entry() {
    let mut e = env();
    let log = RefCell::new(vec![]);
    let o = run(
        &mut e,
        false,
        &log,
        KillOutcome {
            killed: vec![],
            remaining: vec![4242],
        },
    );
    assert_eq!(o.action, Action::Quarantined);
    assert_eq!(o.holders_remaining, 1);
    assert!(o.failed);
    assert!(e.deny.contains(e.key));
    assert_eq!(e.store.list().unwrap()[0].holders_remaining, 1);
}

#[test]
fn single_link_quarantine_removes_the_deny_entry() {
    let mut e = env();
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Quarantined);
    assert!(!o.failed);
    assert!(e.deny.is_empty());
    assert!(!e.file.exists());
}

#[test]
fn hard_linked_quarantine_keeps_the_deny_entry() {
    let mut e = env();
    let other = e.dir.join("other-name");
    fs::hard_link(&e.file, &other).unwrap();
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Quarantined);
    assert!(!o.failed);
    assert!(e.deny.contains(e.key), "the entry covers the other name");
    assert!(other.exists());
    assert!(!e.file.exists());
    assert_eq!(e.store.list().unwrap()[0].nlink, 2);
}

#[test]
fn clear_removes_entry_and_known_bad() {
    let mut e = env();
    let c = Cookie::of(&fs::metadata(&e.file).unwrap());
    e.deny.insert(e.key, c, 3).unwrap();
    e.bad.add(&e.file.clone(), &e.sha.clone()).unwrap();
    let key = e.key;
    let path: &Path = &e.file.clone();
    clear(key, path, &mut e.deny, &mut e.bad);
    assert!(!e.deny.contains(key));
    assert!(e.bad.all().is_empty());
    let reread = KnownBad::open(&e.dir.join("known-bad.json")).unwrap();
    assert!(reread.all().is_empty(), "durably removed");
}

#[test]
fn rule_ref_is_stable_and_never_zero() {
    // FNV-1a 32-bit test vectors.
    assert_eq!(rule_ref(""), 0x811c_9dc5);
    assert_eq!(rule_ref("a"), 0xe40c_292c);
    assert_eq!(rule_ref("foobar"), 0xbf9c_f968);
    assert_eq!(rule_ref("test.marker"), rule_ref("test.marker"));
    assert_ne!(rule_ref("test.marker"), rule_ref("test.marker2"));
    for i in 0..10_000 {
        assert_ne!(rule_ref(&format!("ns.rule{i}")), 0);
    }
}
