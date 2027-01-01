//! W2 Task 16: the response to a match. The holder kill is a recording
//! fake throughout: nothing here signals a process.

use std::cell::RefCell;
use std::fs::{self, File};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use trueroot::av::cache::Cookie;
use trueroot::av::holders::{KillOutcome, Never};
use trueroot::av::kernel::{DenyMap, VecDenyMap};
use trueroot::av::quarantine::{AllowList, KnownBad, QuarantineStore};
use trueroot::av::respond::{
    Action, FileMeta, MatchCtx, Outcome, OwnExe, clear, respond_with, rule_ref,
};
use trueroot::config::{AvMode, Config};
use trueroot::helper;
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
    helper::set_exe(Path::new(env!("CARGO_BIN_EXE_trueroot")));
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
    run_fd(e, &f, operator, log, kill)
}

/// [`run`] for a file the scan already has open.
fn run_fd(
    e: &mut Env,
    f: &File,
    operator: bool,
    log: &RefCell<Vec<String>>,
    kill: KillOutcome,
) -> Outcome {
    run_kills(e, f, operator, log, vec![kill])
}

/// [`run_fd`] with one outcome for each holder kill in turn. A further one
/// finds what the last one left, and kills nothing.
fn run_kills(
    e: &mut Env,
    f: &File,
    operator: bool,
    log: &RefCell<Vec<String>>,
    kills: Vec<KillOutcome>,
) -> Outcome {
    let rules = rules();
    let never = Never {
        claimed: Some(999),
        ..Never::default()
    };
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
        never: &never,
        own: e.own.as_ref(),
        operator,
    };
    let store = &e.store;
    let file = e.file.clone();
    let mut kills = kills.into_iter();
    let mut last = none();
    respond_with(
        &m,
        &e.cfg,
        &mut e.deny,
        &e.store,
        &e.allow,
        &mut e.bad,
        &mut |key, given| {
            assert_eq!(given, &never);
            let q = store.list().unwrap().len();
            log.borrow_mut().push(format!(
                "kill {} stored={q} name={}",
                key == e.key,
                file.exists()
            ));
            last = kills.next().unwrap_or(KillOutcome {
                killed: vec![],
                ..last.clone()
            });
            last.clone()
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
    assert_eq!(log.borrow().len(), 2, "the kill steps ran");
}

/// The kernel table refuses an entry for the daemon's own executable, and
/// a refused entry does not stop a response. A match on the running binary
/// must end before the table is asked, or that refusal would carry it on
/// to the kill and the quarantine.
#[test]
fn own_executable_never_reaches_a_table_that_refuses_its_entry() {
    for operator in [false, true] {
        let mut e = env();
        e.own = Some(OwnExe {
            key: e.key,
            sha256: e.sha.clone(),
        });
        e.deny.own = Some(e.key);
        let log = RefCell::new(vec![]);
        let o = run(&mut e, operator, &log, none());
        assert_eq!(
            (o.action, o.reason),
            (Action::AlertOnly, Some("own executable")),
            "{o:?}"
        );
        assert_eq!(e.deny.inserts, 0, "the table was asked for an entry");
        assert!(!o.failed, "{o:?}");
        assert_eq!((&o.quarantine_id, &o.quarantine_error), (&None, &None));
        assert!(o.killed_pids.is_empty());
        assert!(e.deny.is_empty());
        assert!(e.bad.all().is_empty(), "not listed as known bad");
        untouched(&e, &log);
    }
}

/// The table refuses the key and the file is not the running binary by
/// the identity test (no identity read, or other content under a forged
/// key): the normal response, without the entry, and the outcome says the
/// entry is missing. A refusal is not a full table: nothing is collected.
#[test]
fn a_refused_own_key_without_the_identity_gets_the_normal_response() {
    for forged in [false, true] {
        let mut e = env();
        e.own = forged.then(|| OwnExe {
            key: e.key,
            sha256: "0".repeat(64),
        });
        e.deny.own = Some(e.key);
        let other = fake_key(1);
        e.deny.entries.push((other, fake_cookie(), 1));
        e.deny.dead.push(other);
        let log = RefCell::new(vec![]);
        let o = run(&mut e, false, &log, none());
        assert_eq!((o.action, o.reason), (Action::Quarantined, None), "{o:?}");
        assert!(o.failed);
        assert_eq!(
            o.quarantine_error.as_deref(),
            Some("deny entry: the daemon's own executable is never denied")
        );
        assert_eq!(log.borrow().len(), 2, "the kill steps ran");
        assert!(!e.file.exists(), "the name is removed");
        assert_eq!(e.store.list().unwrap().len(), 1);
        assert!(!e.deny.contains(e.key), "no entry for the refused key");
        assert!(e.deny.contains(other), "a refusal collects nothing");
    }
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
            ..none()
        },
    );
    // At the first kill: the entry exists (checked below through the fake's
    // contents), nothing is stored yet and the name is still there. The
    // second one is for what started since.
    assert_eq!(
        *log.borrow(),
        [
            "kill true stored=0 name=true",
            "kill true stored=1 name=false"
        ]
    );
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

/// A supervisor starts the program again after the kill, before its name is
/// gone: it is looked for once more, under the same rules.
#[test]
fn a_holder_that_started_before_the_name_was_gone_is_killed() {
    let mut e = env();
    let f = File::open(&e.file).unwrap();
    let log = RefCell::new(vec![]);
    let kill = |pid| KillOutcome {
        killed: vec![pid],
        ..none()
    };
    let o = run_kills(&mut e, &f, false, &log, vec![kill(41), kill(42)]);
    assert_eq!(o.killed_pids, [41, 42]);
    assert_eq!((o.action, o.failed), (Action::Quarantined, false), "{o:?}");
    assert!(e.deny.is_empty(), "nothing is left that has the file");
}

/// One that the second search finds and does not kill is a failure, like one
/// of the first search.
#[test]
fn a_holder_left_by_the_second_search_counts_failed_and_keeps_the_entry() {
    let left = KillOutcome {
        remaining: vec![4242],
        ..none()
    };
    let maybe = KillOutcome {
        undecided: Some("4242 (why)".into()),
        ..none()
    };
    for (second, remaining, error) in [(left, 1, None), (maybe, 0, Some("4242 (why)"))] {
        let mut e = env();
        let f = File::open(&e.file).unwrap();
        tick();
        let log = RefCell::new(vec![]);
        let o = run_kills(&mut e, &f, false, &log, vec![none(), second]);
        assert_eq!((o.action, o.failed), (Action::Quarantined, true), "{o:?}");
        assert_eq!(o.holders_remaining, remaining);
        assert_eq!(o.quarantine_error.as_deref(), error);
        let now = Cookie::of(&f.metadata().unwrap());
        assert_eq!(entry_cookie(&e), now, "it matches the file as it is");
    }
}

/// A search that did not settle, for which `unsettled` stands, is told from what
/// is known to be wrong: the processes of any user can bring it about.
/// It is no success: the entry stays, and the command exits with 70.
#[test]
fn a_search_that_did_not_settle_is_told_from_a_failure() {
    let unsettled = |remaining: &[u32]| KillOutcome {
        remaining: remaining.to_vec(),
        undecided: Some("no time".into()),
        unsettled: true,
        ..none()
    };
    let maybe = || KillOutcome {
        undecided: Some("4242 (why)".into()),
        ..none()
    };
    // The first search, the second, and `failed` and `unsettled` of both.
    for (first, second, want) in [
        (none(), unsettled(&[]), (true, true)),
        (maybe(), unsettled(&[]), (true, false)),
        (none(), unsettled(&[4242]), (true, false)),
        (unsettled(&[]), maybe(), (true, false)),
        (unsettled(&[]), none(), (false, false)),
    ] {
        let mut e = env();
        let f = File::open(&e.file).unwrap();
        let log = RefCell::new(vec![]);
        let o = run_kills(&mut e, &f, false, &log, vec![first, second]);
        assert_eq!(o.action, Action::Quarantined);
        assert_eq!((o.failed, o.unsettled), want, "{o:?}");
        assert_eq!(e.deny.contains(e.key), o.failed, "{o:?}");
        let error = o.quarantine_error.as_deref();
        assert_eq!(
            error.is_some_and(|e| e.ends_with("no time")),
            o.failed && error != Some("4242 (why)")
        );
    }
    // A step that failed is one, whatever the searches say.
    let both = || vec![unsettled(&[]), unsettled(&[])];
    let log = RefCell::new(vec![]);
    let mut e = env();
    e.deny.fail_insert = true;
    let f = File::open(&e.file).unwrap();
    let o = run_kills(&mut e, &f, false, &log, both());
    let error = o.quarantine_error.as_deref().unwrap();
    assert!(error.starts_with("deny entry: ") && error.contains("no time"));
    assert_eq!((o.failed, o.unsettled), (true, false), "{o:?}");
    let mut e = env_with_cap(1);
    let f = File::open(&e.file).unwrap();
    let o = run_kills(&mut e, &f, false, &log, both());
    assert_eq!(o.action, Action::QuarantineFailed);
    assert_eq!((o.failed, o.unsettled), (true, false), "{o:?}");
}

/// What the first search knew stands when the second had no time to look: it is
/// a failure, and nobody saw the signalled process end.
#[test]
fn what_the_first_search_knew_stands_when_the_second_did_not_settle() {
    let unsettled = || KillOutcome {
        undecided: Some("no time".into()),
        unsettled: true,
        ..none()
    };
    let left = KillOutcome {
        remaining: vec![42],
        ..none()
    };
    let signalled = KillOutcome {
        remaining: vec![42],
        signalled: vec![42],
        ..none()
    };
    let named = KillOutcome {
        undecided: Some("42 (why)".into()),
        ..none()
    };
    for (first, holders) in [(left, 1), (signalled, 1), (named, 0)] {
        let mut e = env();
        let f = File::open(&e.file).unwrap();
        let log = RefCell::new(vec![]);
        let o = run_kills(&mut e, &f, false, &log, vec![first, unsettled()]);
        assert_eq!((o.failed, o.unsettled), (true, false), "{o:?}");
        assert_eq!(o.holders_remaining, holders, "{o:?}");
        assert!(o.killed_pids.is_empty(), "{o:?}");
        let error = o.quarantine_error.as_deref().unwrap_or_default();
        assert_eq!(error.contains("42 (why)"), holders == 0, "{o:?}");
        assert!(e.deny.contains(e.key), "{o:?}");
    }
}

/// What the first search left has ended by the second: nothing holds the file.
#[test]
fn a_holder_that_ended_by_the_second_search_is_no_failure() {
    let mut e = env();
    let f = File::open(&e.file).unwrap();
    let log = RefCell::new(vec![]);
    let left = KillOutcome {
        remaining: vec![4242],
        undecided: Some("4243 (why)".into()),
        ..none()
    };
    let o = run_kills(&mut e, &f, false, &log, vec![left, none()]);
    assert_eq!((o.failed, o.holders_remaining), (false, 0), "{o:?}");
    assert_eq!(o.quarantine_error, None);
    assert!(e.deny.is_empty());
}

/// A signalled process that had not ended by the end of the first search is
/// named, whatever the second one finds. One that was never signalled is not
/// named as killed.
#[test]
fn a_signalled_process_that_ends_between_the_searches_is_named() {
    let left = |pids: &[u32]| KillOutcome {
        remaining: pids.to_vec(),
        signalled: vec![42],
        ..none()
    };
    let ended = KillOutcome {
        killed: vec![42],
        ..none()
    };
    for (second, killed, remaining) in [
        (none(), &[42][..], 0),
        (ended, &[42], 0),
        (left(&[42]), &[], 1),
    ] {
        let mut e = env();
        let f = File::open(&e.file).unwrap();
        let log = RefCell::new(vec![]);
        let o = run_kills(&mut e, &f, false, &log, vec![left(&[42, 43]), second]);
        assert_eq!(
            (&o.killed_pids[..], o.holders_remaining),
            (killed, remaining)
        );
    }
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
        never: &Never::default(),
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
            seen.get_or_insert_with(|| deny.borrow().entries.clone());
            assert_eq!(key, e.key);
            KillOutcome::default()
        },
    );
    let seen = seen.expect("the kill ran");
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].0, seen[0].2), (e.key, 9));
    assert_eq!(o.action, Action::Quarantined);
}

/// A full deny table does not stop the response: the holders are killed
/// and the file is quarantined all the same, and the outcome is failed
/// with the entry's error, so the event says the kernel deny is missing.
#[test]
fn deny_insert_failure_still_kills_and_quarantines_and_counts_failed() {
    let mut e = env();
    e.deny.fail_insert = true;
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Quarantined, "{o:?}");
    assert!(o.failed);
    assert!(
        o.quarantine_error
            .as_deref()
            .is_some_and(|s| s.starts_with("deny entry: ")),
        "{o:?}"
    );
    assert_eq!(log.borrow().len(), 2, "the holders were killed");
    assert!(!e.file.exists(), "the name was removed");
    let items = e.store.list().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(o.quarantine_id.as_deref(), Some(items[0].id.as_str()));
    assert!(e.deny.is_empty());
    assert!(e.bad.all().is_empty(), "nothing left to retry");
}

/// Both failed: the event names both, the entry's error first.
#[test]
fn deny_insert_and_quarantine_failure_reports_both() {
    let mut e = env_with_cap(1);
    e.deny.fail_insert = true;
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::QuarantineFailed);
    assert!(o.failed);
    let err = o.quarantine_error.as_deref().unwrap_or_default();
    assert!(err.starts_with("deny entry: "), "{err}");
    assert!(err.contains("; quarantine: "), "{err}");
    assert_eq!(log.borrow().len(), 1, "the holders were killed");
    assert_eq!(e.bad.all().len(), 1);
    assert!(e.file.exists());
}

fn fake_key(ino: u64) -> InodeKey {
    InodeKey { dev: 1, ino }
}

fn fake_cookie() -> Cookie {
    Cookie {
        ctime_sec: 1,
        ctime_nsec: 2,
        size: 3,
    }
}

/// A full table is first cleared of entries whose file is gone, and the
/// insert tried again; then nothing is missing and nothing failed.
#[test]
fn full_table_collects_dead_entries_and_inserts_again() {
    let mut e = env();
    fs::hard_link(&e.file, e.dir.join("other-name")).unwrap();
    e.deny.insert(fake_key(1), fake_cookie(), 1).unwrap();
    e.deny.insert(fake_key(2), fake_cookie(), 1).unwrap();
    e.deny.cap = Some(2);
    e.deny.dead = vec![fake_key(1)];
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!((o.action, o.failed), (Action::Quarantined, false), "{o:?}");
    assert_eq!(o.quarantine_error, None);
    assert!(e.deny.contains(e.key), "the entry for the other name");
    assert!(!e.deny.contains(fake_key(1)), "the dead entry went");
    assert!(e.deny.contains(fake_key(2)), "the live entry stays");
}

/// Nothing in the full table is dead: the response goes on without the
/// entry and says so.
#[test]
fn full_table_with_nothing_dead_goes_on_without_the_entry() {
    let mut e = env();
    e.deny.insert(fake_key(2), fake_cookie(), 1).unwrap();
    e.deny.cap = Some(1);
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!((o.action, o.failed), (Action::Quarantined, true), "{o:?}");
    assert!(
        o.quarantine_error
            .as_deref()
            .is_some_and(|s| s.starts_with("deny entry: ")),
        "{o:?}"
    );
    assert!(!e.file.exists());
    assert!(e.deny.contains(fake_key(2)));
    assert!(!e.deny.contains(e.key));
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
            ..none()
        },
    );
    assert_eq!(o.action, Action::Quarantined);
    assert_eq!(o.holders_remaining, 1);
    assert!(o.failed);
    assert!(e.deny.contains(e.key));
    assert_eq!(e.store.list().unwrap()[0].holders_remaining, 1);
}

/// A process that may hold the file: the file is taken away all the same,
/// the entry stays, and the outcome is a failure that says so.
#[test]
fn undecided_holder_counts_failed_and_keeps_the_entry() {
    let mut e = env();
    let log = RefCell::new(vec![]);
    let o = run(
        &mut e,
        false,
        &log,
        KillOutcome {
            undecided: Some("4242 (why)".into()),
            ..none()
        },
    );
    assert_eq!((o.action, o.failed), (Action::Quarantined, true));
    assert_eq!(o.quarantine_error.as_deref(), Some("4242 (why)"));
    assert!(e.deny.contains(e.key));
    assert!(!e.file.exists());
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

/// The cookie of the one entry in the table.
fn entry_cookie(e: &Env) -> Cookie {
    let [(key, cookie, _)] = e.deny.entries[..] else {
        panic!("one entry: {:?}", e.deny.entries);
    };
    assert_eq!(key, e.key);
    cookie
}

/// Lets the removal land on a later tick of a coarse file-system clock
/// than the file's creation.
fn tick() {
    std::thread::sleep(std::time::Duration::from_millis(50));
}

/// Taking a name away moves the inode's change time, and the kernel
/// matches an entry on the change time it holds. The entry kept for the
/// other name carries the change time the inode has afterwards, not the
/// one the scan saw, or it would match nothing.
#[test]
fn hard_linked_quarantine_refreshes_the_entry_cookie() {
    let mut e = env();
    let other = e.dir.join("other-name");
    fs::hard_link(&e.file, &other).unwrap();
    let scanned = Cookie::of(&fs::metadata(&other).unwrap());
    tick();
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Quarantined);
    let now = Cookie::of(&fs::metadata(&other).unwrap());
    assert_ne!(
        now, scanned,
        "removing a name did not move the change time on this file system"
    );
    assert_eq!(entry_cookie(&e), now);
}

/// The same for an entry kept because a holder survived: the name is
/// gone and the inode lives on in the holder.
#[test]
fn surviving_holder_entry_cookie_is_refreshed() {
    let mut e = env();
    let held = File::open(&e.file).unwrap();
    let scanned = Cookie::of(&held.metadata().unwrap());
    tick();
    let log = RefCell::new(vec![]);
    let o = run(
        &mut e,
        false,
        &log,
        KillOutcome {
            killed: vec![],
            remaining: vec![4242],
            ..none()
        },
    );
    assert_eq!((o.action, o.failed), (Action::Quarantined, true));
    assert!(!e.file.exists());
    let now = Cookie::of(&held.metadata().unwrap());
    assert_ne!(now, scanned);
    assert_eq!(entry_cookie(&e), now);
}

/// An entry that stays is one the table can find the file of again.
#[test]
fn kept_entry_is_remembered_for_collection() {
    let mut e = env();
    fs::hard_link(&e.file, e.dir.join("other-name")).unwrap();
    let log = RefCell::new(vec![]);
    run(&mut e, false, &log, none());
    assert!(e.deny.contains(e.key));
    // Once for the entry, once more when it is written again.
    assert_eq!(e.deny.remembered, [e.key, e.key]);
}

/// The entry that stays could not be written again after the name went:
/// it holds the old change time and matches nothing, so the outcome is
/// failed and says why.
#[test]
fn refresh_failure_counts_failed() {
    let mut e = env();
    fs::hard_link(&e.file, e.dir.join("other-name")).unwrap();
    e.deny.ok_inserts = Some(1);
    let log = RefCell::new(vec![]);
    let o = run(&mut e, false, &log, none());
    assert_eq!(o.action, Action::Quarantined);
    assert!(o.quarantine_id.is_some());
    assert!(o.failed, "{o:?}");
    assert!(
        o.quarantine_error
            .as_deref()
            .is_some_and(|s| s.starts_with("deny entry: ")),
        "{o:?}"
    );
}

/// Writes the file again at the same path with the same content: another
/// inode, which becomes the environment's key.
fn recreate(e: &mut Env) {
    fs::write(&e.file, b"EVIL-MARKER payload").unwrap();
    e.key = Mounts::read().unwrap().inode_key_for(&e.file).unwrap();
}

/// The link count that decides is the file's own now, not the one a
/// stored item of the same path and content recorded. Here the stored
/// item had one link and the file that came back has two: the entry must
/// stay for the other name.
#[test]
fn stored_single_link_item_does_not_drop_the_entry_of_a_linked_file() {
    let mut e = env();
    let log = RefCell::new(vec![]);
    run(&mut e, false, &log, none());
    assert_eq!(e.store.list().unwrap()[0].nlink, 1);
    recreate(&mut e);
    let other = e.dir.join("other-name");
    fs::hard_link(&e.file, &other).unwrap();
    let o = run(&mut e, false, &log, none());
    assert_eq!((o.action, o.failed), (Action::Quarantined, false));
    assert_eq!(
        e.store.list().unwrap().len(),
        1,
        "the stored item is reused"
    );
    assert!(other.exists());
    assert!(e.deny.contains(e.key), "the entry covers the other name");
}

/// The reverse: the stored item had two links, the file that came back
/// has one. Its entry goes with its only name instead of staying for ever.
#[test]
fn stored_linked_item_does_not_keep_the_entry_of_a_single_link_file() {
    let mut e = env();
    let other = e.dir.join("other-name");
    fs::hard_link(&e.file, &other).unwrap();
    let log = RefCell::new(vec![]);
    run(&mut e, false, &log, none());
    assert_eq!(e.store.list().unwrap()[0].nlink, 2);
    fs::remove_file(&other).unwrap();
    recreate(&mut e);
    let o = run(&mut e, false, &log, none());
    assert_eq!((o.action, o.failed), (Action::Quarantined, false));
    assert_eq!(
        e.store.list().unwrap().len(),
        1,
        "the stored item is reused"
    );
    assert!(!e.file.exists());
    assert!(!e.deny.contains(e.key), "no name is left to cover");
}

/// Two scans of one file can both match (the start sweep and the known-bad
/// retry queue it twice). The second response finds the name gone and the
/// file without a link: that is the first response's work, not a failure,
/// and it leaves no entry for a file that no longer exists.
#[test]
fn second_response_after_the_name_is_gone_leaves_no_entry() {
    let mut e = env();
    let second = File::open(&e.file).unwrap();
    let log = RefCell::new(vec![]);
    let first = run(&mut e, false, &log, none());
    assert_eq!((first.action, first.failed), (Action::Quarantined, false));
    assert!(!e.file.exists());
    let o = run_fd(&mut e, &second, false, &log, none());
    assert_eq!((o.action, o.failed), (Action::Quarantined, false), "{o:?}");
    assert_eq!(o.quarantine_id, first.quarantine_id);
    assert_eq!(o.quarantine_error, None);
    assert!(e.deny.is_empty(), "{:?}", e.deny.entries);
    assert!(e.bad.all().is_empty());
}

/// The file has no name left, and the one that the second response has is that
/// of something else: a symlink that led to the file, or a new file.
#[test]
fn a_name_of_something_else_is_no_failure_when_the_file_has_none_left() {
    for new in [false, true] {
        let mut e = env();
        let second = File::open(&e.file).unwrap();
        let link = e.dir.join("link");
        std::os::unix::fs::symlink(&e.file, &link).unwrap();
        let log = RefCell::new(vec![]);
        let first = run(&mut e, false, &log, none());
        assert_eq!((first.action, first.failed), (Action::Quarantined, false));
        if new {
            fs::write(&e.file, "another file").unwrap();
        } else {
            e.file = link;
        }
        let o = run_fd(&mut e, &second, false, &log, none());
        let got = (o.action, o.failed, o.quarantine_error.as_deref());
        assert_eq!(got, (Action::Quarantined, false, None), "new file: {new}");
        assert!(fs::symlink_metadata(&e.file).is_ok(), "that stays");
        assert!(e.deny.is_empty(), "{:?}", e.deny.entries);
        assert!(e.bad.all().is_empty());
    }
}

/// The name is gone but the file lives on under another: that is a
/// failure (the file was renamed away), and the entry stays.
#[test]
fn name_gone_with_a_link_left_is_a_failure_and_keeps_the_entry() {
    let mut e = env();
    let f = File::open(&e.file).unwrap();
    fs::rename(&e.file, e.dir.join("moved")).unwrap();
    let log = RefCell::new(vec![]);
    let o = run_fd(&mut e, &f, false, &log, none());
    assert_eq!((o.action, o.failed), (Action::QuarantineFailed, true));
    assert!(e.deny.contains(e.key));
    assert_eq!(e.bad.all().len(), 1);
}

/// The name is compared with the scanned file itself, whatever the key says:
/// by the command and by the daemon's helper.
#[test]
fn a_name_goes_only_with_the_scanned_file() {
    for by_helper in [false, true] {
        let mut e = env();
        if by_helper {
            e.store = e.store.by_helper();
        }
        // The key is that of the file at the name; the scan had another open.
        let scanned = e.dir.join("scanned");
        fs::copy(&e.file, &scanned).unwrap();
        let f = File::open(&scanned).unwrap();
        let log = RefCell::new(vec![]);
        let o = run_fd(&mut e, &f, false, &log, none());
        assert!(
            e.file.exists(),
            "the name of another file is gone (by_helper: {by_helper})"
        );
        assert!(scanned.exists());
        assert_eq!((o.action, o.failed), (Action::QuarantineFailed, true));
        assert_eq!(
            o.quarantine_error.as_deref(),
            Some("name removal: the name now holds another file; left in place"),
            "by_helper: {by_helper}"
        );
        assert!(e.deny.contains(e.key), "the entry stays");
        assert_eq!(e.bad.all().len(), 1);
    }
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
