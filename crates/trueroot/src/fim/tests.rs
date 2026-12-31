//! The worker, driven by hand: no thread, a fake wall clock and `Instant`s
//! the tests choose.

use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc::Receiver;

use serde_json::json;
use trueroot_events::{Lineage, Process, User};

use super::*;
use crate::clock::FakeClock;

const SETTLE: Duration = Duration::from_millis(100);

struct Fx {
    _tmp: tempfile::TempDir,
    cfg: Config,
    /// The watched directory.
    root: PathBuf,
    tx: SyncSender<Event>,
    rx: Receiver<Event>,
    shared: Arc<FimShared>,
    t0: Instant,
}

impl Fx {
    /// One watch set `t` over the fixture's root directory, with `extra`
    /// lines in the set.
    fn new(extra: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("w");
        fs::create_dir(&root).unwrap();
        let cfg = Config {
            state_dir: tmp.path().join("state"),
            run_dir: tmp.path().join("run"),
            fim_enabled: true,
            fim_settle_ms: SETTLE.as_millis() as u64,
            fim_rescan_interval_s: 3600,
            ..Config::default()
        };
        fs::create_dir_all(cfg.fim_dir()).unwrap();
        fs::write(
            cfg.fim_dir().join(watch::ACTIVE),
            format!(
                "version = 1\n[[set]]\nid = \"t\"\npaths = [\"{}\"]\nrecursive = true\n{extra}\n",
                root.display()
            ),
        )
        .unwrap();
        let (tx, rx) = sync_channel(1024);
        Self {
            _tmp: tmp,
            cfg,
            root,
            tx,
            rx,
            shared: Arc::new(FimShared::default()),
            t0: Instant::now(),
        }
    }

    /// A worker as a daemon start makes it, not yet scanned.
    fn worker(&self, capture: Capture) -> Worker {
        let clock = Arc::new(FakeClock::new("2026-12-01T12:00:00Z".parse().unwrap()));
        let opts = Options {
            capture,
            // No package database below it: no truth source answers.
            root: self.root.join("no-such-root"),
            built_ins: false,
            homes: Some(Vec::new()),
            close_observer: None,
        };
        Worker::new(
            &self.cfg,
            self.tx.clone(),
            clock,
            self.shared.clone(),
            opts,
            self.t0,
        )
    }

    /// A started worker with `a` and `b` adopted and the events drained.
    fn adopted(&self, capture: Capture) -> Worker {
        self.put("a", "one");
        self.put("b", "two");
        let mut w = self.worker(capture);
        w.start(self.t0);
        assert_eq!(self.events().len(), 1, "the adoption summary");
        w
    }

    fn put(&self, name: &str, text: &str) -> PathBuf {
        let p = self.root.join(name);
        fs::write(&p, text).unwrap();
        p
    }

    fn events(&self) -> Vec<Event> {
        self.rx.try_iter().collect()
    }
}

fn fim_of(e: &Event) -> &Fim {
    e.lineage.as_ref().unwrap().fim.as_ref().unwrap()
}

fn rule_of(e: &Event) -> Option<&str> {
    e.rule.as_ref().map(|r| r.id.as_str())
}

fn path_of(e: &Event) -> &str {
    &e.file.as_ref().unwrap().path
}

fn raw(op: u8, object: InodeKey) -> RawFileChange {
    // SAFETY: RawFileChange is plain integers and byte arrays; all-zero is
    // a valid value.
    let mut r: RawFileChange = unsafe { std::mem::zeroed() };
    r.op = op;
    r.object = object;
    r
}

fn change(r: RawFileChange) -> FimMsg {
    FimMsg::Change {
        raw: Box::new(r),
        writer: None,
    }
}

/// A package manager, as the entity cache would describe it.
fn pkg_manager() -> (EntityId, Who) {
    let id = EntityId::new("boot0000", 77, 1234);
    let process: Process = serde_json::from_value(json!({
        "entity_id": id, "pid": 77, "executable": "/usr/bin/dpkg",
    }))
    .unwrap();
    let lineage: Lineage = serde_json::from_value(json!({
        "schema_version": 1,
        "tags": [Tag::PkgManager],
        "tag_origin": [{"tag": Tag::PkgManager, "entity": id, "match_kind": "exe"}],
    }))
    .unwrap();
    (id, (process, User::new("0", "0"), lineage))
}

/// The same when the exec that made it one has no record.
fn unrecorded_pkg_manager() -> (EntityId, Who) {
    let (id, (process, user, mut lineage)) = pkg_manager();
    lineage.tag_origin.clear();
    (id, (process, user, lineage))
}

#[test]
fn first_run_adopts_with_one_summary_and_a_restart_is_quiet() {
    let fx = Fx::new("");
    fx.put("a", "one");
    fx.put("b", "two");
    let mut w = fx.worker(Capture::ScanOnly);
    assert_eq!(w.status(fx.t0).state, "reconciling");
    w.start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    let f = fim_of(&evs[0]);
    assert_eq!(
        (f.op, f.verdict),
        (FimOp::Adopt, FimVerdict::AdoptedInitial)
    );
    assert_eq!(f.adopted.as_ref().unwrap().files, 2);
    let st = w.status(fx.t0);
    assert_eq!(f.baseline_seq, st.baseline_head.as_ref().map(|h| h.seq));
    assert_eq!(st.state, "scan_only");
    assert_eq!((st.watched_files, st.watched_dirs), (2, 1));
    assert_eq!((st.findings_open, st.dirty_roots), (0, 0));
    assert!(st.baseline_ok && st.last_reconcile.is_some());

    // The interval's scan and a restart find nothing new.
    w.tick(fx.t0 + Duration::from_secs(3601));
    assert_eq!(w.status(fx.t0).scans, 2);
    drop(w);
    fx.worker(Capture::ScanOnly).start(fx.t0);
    assert!(fx.events().is_empty());
}

#[test]
fn changes_while_stopped_are_findings_reported_once() {
    let fx = Fx::new("");
    drop(fx.adopted(Capture::ScanOnly));
    let a = fx.put("a", "one, edited");
    fs::remove_file(fx.root.join("b")).unwrap();
    let c = fx.put("c", "new");

    let mut w = fx.worker(Capture::ScanOnly);
    w.start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs.len(), 3, "{evs:#?}");
    for e in &evs {
        let f = fim_of(e);
        assert_eq!((f.op, f.verdict), (FimOp::Reconcile, FimVerdict::Finding));
        assert_eq!(rule_of(e), Some("fim.offline_change"));
        assert!(f.baseline_seq.is_some());
        assert!(e.process.is_none());
    }
    let of = |p: &Path| evs.iter().find(|e| Path::new(path_of(e)) == p).unwrap();
    let edited = of(&a);
    assert!(fim_of(edited).previous.as_ref().unwrap().sha256.is_some());
    assert!(edited.file.as_ref().unwrap().hash.is_some());
    assert!(fim_of(of(&c)).previous.is_none());
    assert_eq!(w.status(fx.t0).findings_open, 3);

    w.tick(fx.t0 + Duration::from_secs(3601));
    drop(w);
    fx.worker(Capture::ScanOnly).start(fx.t0);
    assert!(fx.events().is_empty(), "an open finding is not repeated");
}

#[test]
fn a_redacted_set_keeps_the_hash_out_of_the_event() {
    let fx = Fx::new("redact = true");
    drop(fx.adopted(Capture::ScanOnly));
    fx.put("a", "one, edited");
    fx.worker(Capture::ScanOnly).start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs.len(), 1);
    let f = fim_of(&evs[0]);
    assert!(f.redacted);
    assert!(evs[0].file.as_ref().unwrap().hash.is_none());
    assert!(f.previous.as_ref().unwrap().sha256.is_none());
    assert!(!serde_json::to_string(&evs[0]).unwrap().contains("sha256"));
}

#[test]
fn alert_mode_touches_the_alert_file_on_a_finding_only() {
    let mut fx = Fx::new("");
    fx.cfg.fim_mode = FimMode::Alert;
    drop(fx.adopted(Capture::ScanOnly));
    let alert = fx.cfg.run_dir.join("fim").join(ALERT);
    assert!(!alert.exists(), "adoption is not a finding");
    fx.put("a", "one, edited");
    fx.worker(Capture::ScanOnly).start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs[0].event.kind, "alert");
    assert_eq!(
        fs::read_to_string(alert).unwrap().trim(),
        evs[0].event.id.to_string()
    );
}

#[test]
fn audit_mode_touches_nothing() {
    let fx = Fx::new("");
    drop(fx.adopted(Capture::ScanOnly));
    fx.put("a", "one, edited");
    fx.worker(Capture::ScanOnly).start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs[0].event.kind, "event");
    assert!(fim_of(&evs[0]).verdict.is_finding());
    assert!(!fx.cfg.run_dir.join("fim").join(ALERT).exists());
}

/// A path the watch set names for the first time is adopted, not reported;
/// one the set no longer names is forgotten.
#[test]
fn a_changed_watch_set_adopts_what_it_newly_names() {
    let fx = Fx::new("");
    drop(fx.adopted(Capture::ScanOnly));
    let other = fx.root.parent().unwrap().join("other");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("x"), "x").unwrap();
    fs::write(
        fx.cfg.fim_dir().join(watch::ACTIVE),
        format!(
            "version = 1\n[[set]]\nid = \"o\"\npaths = [\"{}\"]\nrecursive = true\n",
            other.display()
        ),
    )
    .unwrap();
    let mut w = fx.worker(Capture::ScanOnly);
    w.start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    let f = fim_of(&evs[0]);
    assert_eq!((f.op, f.adopted.as_ref().unwrap().files), (FimOp::Adopt, 1));
    let a = fx.root.join("a");
    assert!(w.current(a.as_os_str().as_bytes()).is_none(), "forgotten");
    assert_eq!(w.status(fx.t0).findings_open, 0);
}

#[test]
fn a_reported_change_settles_then_is_judged() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    assert_eq!(w.status(fx.t0).state, "covered");
    let a = fx.put("a", "one, edited");
    let key = w.index.key_of(&a).unwrap();
    assert!(w.handle(change(raw(fim_op::OPEN_WRITE, key)), fx.t0));
    assert!(w.handle(change(raw(fim_op::CLOSE_WRITE, key)), fx.t0));
    w.tick(fx.t0 + SETTLE / 2);
    assert!(fx.events().is_empty(), "not settled yet");
    assert_eq!(w.status(fx.t0).hash_backlog, 1);

    w.tick(fx.t0 + SETTLE * 2);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    let f = fim_of(&evs[0]);
    assert_eq!((f.op, f.verdict), (FimOp::CloseWrite, FimVerdict::Finding));
    assert_eq!(rule_of(&evs[0]), Some("fim.unexpected_change"));
    assert_eq!(path_of(&evs[0]), a.to_str().unwrap());
    let st = w.status(fx.t0);
    assert_eq!((st.hash_backlog, st.findings_open), (0, 1));
    assert!(Journal::replay(&fx.cfg.fim_dir()).is_empty());

    // A report with nothing behind it is counted, not recorded.
    w.handle(change(raw(fim_op::SETATTR, key)), fx.t0 + SETTLE * 3);
    w.tick(fx.t0 + SETTLE * 5);
    assert!(fx.events().is_empty());
    assert!(w.status(fx.t0).noop + w.status(fx.t0).repeats >= 1);
}

#[test]
fn a_new_file_is_found_by_its_directory_and_name() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let dir = w.index.key_of(&fx.root).unwrap();
    let c = fx.put("c", "new");
    let mut r = raw(fim_op::CREATE, InodeKey { dev: 9, ino: 9 });
    r.parent = dir;
    r.name[..1].copy_from_slice(b"c");
    w.handle(change(r), fx.t0);
    w.tick(fx.t0 + SETTLE * 2);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(&evs[0]).op, FimOp::Create);
    assert_eq!(path_of(&evs[0]), c.to_str().unwrap());
}

#[test]
fn a_package_managers_change_waits_for_its_exit_and_names_it() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let a = fx.put("a", "one, upgraded");
    let key = w.index.key_of(&a).unwrap();
    let (txn, who) = pkg_manager();
    let mut r = raw(fim_op::OPEN_WRITE, key);
    r.hdr.start_ns = 1234;
    w.handle(
        FimMsg::Change {
            raw: Box::new(r),
            writer: Some(Box::new(who)),
        },
        fx.t0,
    );
    // The close runs in a task with no identity.
    w.handle(change(raw(fim_op::CLOSE_WRITE, key)), fx.t0);
    w.tick(fx.t0 + SETTLE * 10);
    assert!(fx.events().is_empty(), "held for the transaction");

    w.handle(FimMsg::Exit(txn.clone()), fx.t0 + SETTLE * 10);
    w.tick(fx.t0 + SETTLE * 10);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(evs[0].process.as_ref().unwrap().entity_id, txn);
    assert_eq!(fim_of(&evs[0]).txn.as_deref(), Some(txn.as_str()));
    assert!(!fim_of(&evs[0]).verdict.is_finding());
}

/// With no origin to name another, a package manager is a transaction of its
/// own: its own exit ends it and no other one, and without that exit the
/// longest time a transaction may take.
#[test]
fn a_package_manager_without_an_origin_is_its_own_transaction() {
    for exit_recorded in [true, false] {
        let fx = Fx::new("");
        let mut w = fx.adopted(Capture::Hooks);
        let a = fx.put("a", "one, upgraded");
        let key = w.index.key_of(&a).unwrap();
        let (id, who) = unrecorded_pkg_manager();
        w.handle(written_by(raw(fim_op::OPEN_WRITE, key), &who), fx.t0);
        w.handle(written_by(raw(fim_op::CLOSE_WRITE, key), &who), fx.t0);
        let (other, _, _) = someone();
        w.handle(FimMsg::Exit(other.entity_id), fx.t0);
        let mut now = fx.t0 + Duration::from_secs(fx.cfg.fim_txn_max_s) - SETTLE;
        w.tick(now);
        let evs = fx.events();
        assert!(evs.is_empty(), "held for the process: {evs:#?}");
        if exit_recorded {
            w.handle(FimMsg::Exit(id.clone()), now);
        } else {
            now += SETTLE;
        }
        w.tick(now);
        let evs = fx.events();
        assert_eq!(evs.len(), 1, "exit recorded {exit_recorded}: {evs:#?}");
        assert_eq!(evs[0].process.as_ref().unwrap().entity_id, id);
        assert_eq!(fim_of(&evs[0]).txn.as_deref(), Some(id.as_str()));
        assert!(!fim_of(&evs[0]).verdict.is_finding());
    }
}

#[test]
fn what_was_seen_before_a_restart_keeps_its_writer() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let a = fx.put("a", "one, upgraded");
    let key = w.index.key_of(&a).unwrap();
    let (txn, who) = pkg_manager();
    let mut r = raw(fim_op::CLOSE_WRITE, key);
    r.hdr.start_ns = 1234;
    w.handle(
        FimMsg::Change {
            raw: Box::new(r),
            writer: Some(Box::new(who)),
        },
        fx.t0,
    );
    drop(w);

    let mut w = fx.worker(Capture::Hooks);
    assert_eq!(w.status(fx.t0).hash_backlog, 1);
    w.start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(&evs[0]).op, FimOp::CloseWrite);
    assert_eq!(evs[0].process.as_ref().unwrap().entity_id, txn);
    assert!(Journal::replay(&fx.cfg.fim_dir()).is_empty());
}

#[test]
fn a_record_that_names_nothing_known_is_a_loss_and_a_scan() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    fx.put("a", "one, edited");
    w.handle(
        change(raw(fim_op::CLOSE_WRITE, InodeKey { dev: 9, ino: 9 })),
        fx.t0,
    );
    let st = w.status(fx.t0);
    assert_eq!(st.lost.get("unresolved"), Some(&1));
    assert_eq!(st.state, "dirty");
    assert!(!DirtySet::load(&fx.cfg.fim_dir()).is_clean());

    w.tick(fx.t0);
    w.tick(fx.t0 + RETRY);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(&evs[0]).op, FimOp::Reconcile);
    assert_eq!(w.status(fx.t0).state, "covered");
    assert!(DirtySet::load(&fx.cfg.fim_dir()).is_clean());
}

#[test]
fn a_mount_and_an_unknown_operation_are_losses() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let key = w.index.key_of(&fx.root).unwrap();
    w.handle(change(raw(fim_op::MOUNT, key)), fx.t0);
    w.handle(change(raw(200, key)), fx.t0);
    w.handle(FimMsg::Lost(LossReason::RingDrop), fx.t0);
    let st = w.status(fx.t0);
    assert_eq!(st.lost.get("mount_over"), Some(&1));
    assert_eq!(st.lost.get("undecodable"), Some(&1));
    assert_eq!(st.lost.get("ring_drop"), Some(&1));
    assert_eq!((st.lost_events(), st.state.as_str()), (3, "dirty"));
    let scans = st.scans;
    w.tick(fx.t0);
    w.tick(fx.t0 + RETRY);
    assert_eq!(w.status(fx.t0).scans, scans + 1);
    assert_eq!(w.status(fx.t0).state, "covered");
}

#[test]
fn a_full_queue_never_blocks_and_is_counted() {
    let (h, rx) = channel(1);
    h.try_send(FimMsg::Request);
    h.try_send(FimMsg::Request);
    h.try_send(FimMsg::Request);
    assert_eq!(h.snapshot().lost.get("channel_full"), Some(&2));
    assert!(h.shared.dirty_all.load(Ordering::Relaxed));
    drop(rx);
    h.try_send(FimMsg::Request); // a stopped worker is not a loss
    assert_eq!(h.snapshot().lost_events(), 2);
    h.shutdown();
}

#[test]
fn a_broken_baseline_is_one_finding_and_adopts_nothing_until_rebuilt() {
    let fx = Fx::new("");
    drop(fx.adopted(Capture::ScanOnly));
    let dir = fx.cfg.fim_dir();
    let segment = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            let n = p.file_name().unwrap().to_str().unwrap();
            p.is_file() && !["head", watch::ACTIVE, "dirty.json", "journal.jsonl"].contains(&n)
        })
        .expect("a baseline segment");
    let mut bytes = fs::read(&segment).unwrap();
    let at = bytes.iter().position(|b| *b == b':').unwrap() + 2;
    bytes[at] ^= 1;
    fs::write(&segment, bytes).unwrap();
    fx.put("c", "new");

    let mut w = fx.worker(Capture::ScanOnly);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(rule_of(&evs[0]), Some("fim.baseline_broken"));
    let finding = evs[0].event.id.to_string();
    w.start(fx.t0);
    let st = w.status(fx.t0);
    assert!(!st.baseline_ok);
    assert_eq!(st.broken_finding.as_deref(), Some(finding.as_str()));
    assert!(st.held >= 1 && st.findings_open >= 1);
    assert!(fx.events().iter().all(|e| fim_of(e).op != FimOp::Adopt));

    let ask = |id: &str, finding: &str| {
        Request {
            id: id.to_owned(),
            by: 0,
            action: RequestAction::RebuildAfterBreak {
                finding: finding.to_owned(),
            },
        }
        .write(&dir)
        .unwrap();
    };
    ask("r-1", "not-the-finding");
    w.handle(FimMsg::Request, fx.t0);
    let st = w.status(fx.t0);
    assert!(!st.last_request.as_ref().unwrap().ok && !st.baseline_ok);

    ask("r-2", &finding);
    w.handle(FimMsg::Request, fx.t0);
    let st = w.status(fx.t0);
    assert_eq!(
        st.last_request.as_ref().map(|r| (r.id.as_str(), r.ok)),
        Some(("r-2", true))
    );
    assert!(st.baseline_ok && st.broken_finding.is_none());
    assert_eq!(st.held, 0);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(&evs[0]).op, FimOp::Adopt);
}

#[test]
fn a_scan_request_is_answered_in_status() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::ScanOnly);
    fx.put("a", "one, edited");
    let ask = |id: &str, set: Option<&str>| {
        Request {
            id: id.to_owned(),
            by: 0,
            action: RequestAction::Scan {
                set: set.map(str::to_owned),
            },
        }
        .write(&fx.cfg.fim_dir())
        .unwrap();
    };
    ask("s-1", Some("no-such-set"));
    w.handle(FimMsg::Request, fx.t0);
    assert!(!w.status(fx.t0).last_request.unwrap().ok);
    assert!(fx.events().is_empty());

    ask("s-2", Some("t"));
    w.handle(FimMsg::Request, fx.t0);
    let last = w.status(fx.t0).last_request.unwrap();
    assert_eq!((last.id.as_str(), last.ok), ("s-2", true));
    assert_eq!(fx.events().len(), 1);
}

#[test]
fn an_unwritable_state_directory_still_reports_and_writes_later() {
    // SAFETY: geteuid(2) cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return; // root writes through any mode
    }
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::ScanOnly);
    let dir = fx.cfg.fim_dir();
    let lock = |mode: u32| {
        for e in fs::read_dir(&dir).unwrap().flatten() {
            if e.path().is_file() {
                fs::set_permissions(e.path(), fs::Permissions::from_mode(mode)).unwrap();
            }
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode | 0o100)).unwrap();
    };
    lock(0o400);
    fx.put("a", "one, edited");
    w.tick(fx.t0 + Duration::from_secs(3601));
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "the finding is still reported: {evs:#?}");
    assert!(fim_of(&evs[0]).baseline_seq.is_none());
    let st = w.status(fx.t0);
    assert!(st.state_write_errors >= 1);
    assert_eq!((st.unwritten, st.findings_open), (1, 1));

    // Not reported again while it waits to be written.
    w.tick(fx.t0 + Duration::from_secs(7300));
    assert!(fx.events().is_empty());

    lock(0o600);
    w.tick(fx.t0 + Duration::from_secs(7400));
    let st = w.status(fx.t0);
    assert_eq!((st.unwritten, st.findings_open), (0, 1));
    assert!(fx.events().is_empty());
}

#[test]
fn an_invalid_active_file_means_the_default_set() {
    let fx = Fx::new("");
    fs::write(fx.cfg.fim_dir().join(watch::ACTIVE), "version = 99\n").unwrap();
    let w = fx.worker(Capture::ScanOnly);
    assert!(w.status(fx.t0).watch_error.is_some());
    assert!(w.watch.index_of("accounts").is_some());
}

#[test]
fn the_thread_starts_scans_and_stops() {
    let fx = Fx::new("");
    fx.put("a", "one");
    let (h, rx) = channel(FIM_QUEUE);
    let clock = Arc::new(FakeClock::new("2026-12-01T12:00:00Z".parse().unwrap()));
    // `spawn` reads the host's package databases; run the same loop on a
    // worker that does not.
    let w = Worker::new(
        &fx.cfg,
        fx.tx.clone(),
        clock,
        h.shared.clone(),
        Options {
            capture: Capture::ScanOnly,
            root: fx.root.join("no-such-root"),
            built_ins: false,
            homes: Some(Vec::new()),
            close_observer: None,
        },
        Instant::now(),
    );
    *lock(&h.shared.thread) = Some(thread::spawn(move || w.run(&rx)));
    let ev = fx.rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(fim_of(&ev).op, FimOp::Adopt);
    let deadline = Instant::now() + Duration::from_secs(20);
    while h.snapshot().state != "scan_only" {
        assert!(Instant::now() < deadline, "{:?}", h.snapshot());
        thread::sleep(Duration::from_millis(20));
    }
    h.shutdown();
    assert!(lock(&h.shared.thread).is_none());
}

// W3 Task 13: the kernel watch maps.

use crate::fim::maps::fake::FakeMaps;
use crate::fim::maps::{FimMaps, Which};

impl Fx {
    /// A worker with `fake` for its watch maps, not yet started.
    fn worker_with(&self, capture: Capture, fake: &FakeMaps) -> Worker {
        let mut w = self.worker(capture);
        w.set_maps(FimMaps::new(Box::new(fake.clone())));
        w
    }
}

/// A `CREATE` (no inode yet) of `name` in the directory `dir`.
fn create_in(dir: InodeKey, name: &str, op: u8) -> RawFileChange {
    let mut r = raw(op, InodeKey { dev: 0, ino: 0 });
    r.parent = dir;
    r.flags = trueroot_common::fim_flag::DIR_HIT;
    r.name[..name.len()].copy_from_slice(name.as_bytes());
    r
}

#[test]
fn worker_populates_roots_and_enables_before_scan() {
    let fx = Fx::new("");
    fx.put("a", "one");
    fx.put("b", "two");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    let calls = fake.calls();
    let enable = calls.iter().position(|c| c == "enable true").unwrap();
    assert_eq!(
        calls[..enable],
        ["put Dir ".to_string() + &w.index.key_of(&fx.root).unwrap().ino.to_string()]
    );
    // The scan's sync adds the two files after the switch is on.
    assert_eq!(calls[enable + 1..].len(), 2, "{calls:?}");
    assert_eq!(fake.count(Which::Inode), 2);
    assert_eq!(*fake.enabled.lock().unwrap(), Some(true));
}

#[test]
fn enable_is_skipped_when_roots_do_not_fit() {
    let fx = Fx::new("");
    fx.put("a", "one");
    let fake = FakeMaps::new(100, 0);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    assert_eq!(*fake.enabled.lock().unwrap(), None);
    let st = w.status(fx.t0);
    assert!(
        st.lost.get("watch_overflow").is_some_and(|n| *n >= 1),
        "{st:?}"
    );
    assert!(st.watch_overflow > 0);
}

#[test]
fn create_record_is_resolved_by_parent_and_name() {
    let fx = Fx::new("");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    fx.put("a", "one");
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    let c = fx.put("c", "new");
    let d = fx.put("d", "new too");
    w.handle(change(create_in(dir, "c", fim_op::CREATE)), fx.t0);
    w.handle(change(create_in(dir, "d", fim_op::CREATE)), fx.t0);
    assert_eq!(w.status(fx.t0).hash_backlog, 2, "two creates, two entries");
    let key_c = hasher::lstat_meta(&c).unwrap().key;
    assert!(
        w.side.contains_key(&key_c),
        "keyed by lstat, not the record"
    );
    w.tick(fx.t0 + SETTLE * 2);
    let mut paths: Vec<String> = fx.events().iter().map(|e| path_of(e).to_owned()).collect();
    paths.sort();
    assert_eq!(paths, [c.to_str().unwrap(), d.to_str().unwrap()]);
}

#[test]
fn create_adds_inode_to_map() {
    let fx = Fx::new("");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    let dir = w.index.key_of(&fx.root).unwrap();
    let c = fx.put("c", "new");
    w.handle(change(create_in(dir, "c", fim_op::CREATE)), fx.t0);
    let key = hasher::lstat_meta(&c).unwrap().key;
    assert!(fake.holds(Which::Inode, key));
    assert_eq!(w.index.key_of(&c), Some(key));
}

#[test]
fn map_full_counts_watch_overflow_and_degrades() {
    let fx = Fx::new("");
    fx.put("a", "one");
    let fake = FakeMaps::new(1, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    assert_eq!(w.status(fx.t0).watch_overflow, 0);
    let dir = w.index.key_of(&fx.root).unwrap();
    fx.put("c", "new");
    w.handle(change(create_in(dir, "c", fim_op::CREATE)), fx.t0);
    let st = w.status(fx.t0);
    assert_eq!(st.lost.get("watch_overflow"), Some(&1));
    assert!(st.watch_overflow > 0);
    assert!(crate::coverage::fim_degraded(
        &crate::coverage::fim_coverage(&st),
        st.watch_overflow
    ));
}

#[test]
fn mkdir_is_indexed_and_scanned_once() {
    let fx = Fx::new("");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let scans = w.status(fx.t0).scans;
    let dir = w.index.key_of(&fx.root).unwrap();
    let m = fx.root.join("m");
    fs::create_dir(&m).unwrap();
    // Written before the record arrived: only the one scan of `m` sees it.
    fs::write(m.join("x"), "early").unwrap();
    w.handle(change(create_in(dir, "m", fim_op::MKDIR)), fx.t0);
    assert!(w.index.key_of(&m).is_some());
    w.tick(fx.t0 + SETTLE * 2);
    let mut paths: Vec<String> = fx.events().iter().map(|e| path_of(e).to_owned()).collect();
    paths.sort();
    assert_eq!(paths, [m.to_str().unwrap(), m.join("x").to_str().unwrap()]);
    assert_eq!(w.status(fx.t0).scans, scans, "no full scan");
}

/// The mkdir hook runs before the filesystem makes the directory, so its
/// record can be read while the name is not there yet: the directory is
/// still indexed, and what is then made in it is resolved by name.
#[test]
fn mkdir_read_before_the_directory_exists_still_indexes_it() {
    let fx = Fx::new("");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    let m = fx.root.join("m");
    w.handle(change(create_in(dir, "m", fim_op::MKDIR)), fx.t0);
    fs::create_dir(&m).unwrap();
    let inner = m.join("inner");
    fs::write(&inner, "made inside").unwrap();
    let m_key = hasher::lstat_meta(&m).unwrap().key;
    w.handle(change(create_in(m_key, "inner", fim_op::CREATE)), fx.t0);
    assert_eq!(w.status(fx.t0).lost.get("unresolved"), None);
    assert_eq!(w.index.key_of(&m), Some(m_key));
    assert!(fake.holds(Which::Inode, m_key));
    w.tick(fx.t0 + SETTLE * 2);
    let evs = fx.events();
    let mut seen: Vec<(String, FimOp)> = evs
        .iter()
        .map(|e| (path_of(e).to_owned(), fim_of(e).op))
        .collect();
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        seen,
        [
            (m.to_str().unwrap().to_owned(), FimOp::Mkdir),
            (inner.to_str().unwrap().to_owned(), FimOp::Create),
        ],
        "{evs:#?}"
    );
}

/// Two creates whose records came before the kernel made the object, when
/// no more records may wait for their names, have no inode to be keyed by.
/// Each is still reported once: they share no entry, the file is not read
/// again under the key its write records carry, and the scan finds the
/// directory.
#[test]
fn two_early_create_records_are_each_reported() {
    let fx = Fx::new("");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    for i in 0..UNMADE_CAP {
        w.handle(
            change(create_in(dir, &format!("p{i}"), fim_op::CREATE)),
            fx.t0,
        );
    }
    let f = fx.root.join("f");
    let m = fx.root.join("m");
    w.handle(change(create_in(dir, "f", fim_op::CREATE)), fx.t0);
    w.handle(change(create_in(dir, "m", fim_op::MKDIR)), fx.t0);
    fs::write(&f, "made").unwrap();
    fs::create_dir(&m).unwrap();
    let fk = hasher::lstat_meta(&f).unwrap().key;
    let mut open = create_in(dir, "f", fim_op::OPEN_WRITE);
    open.object = fk;
    w.handle(change(open), fx.t0);
    let mut close = create_in(dir, "f", fim_op::CLOSE_WRITE);
    close.object = fk;
    w.handle(change(close), fx.t0);
    w.tick(fx.t0 + RETRY);
    let evs = fx.events();
    let mut paths: Vec<&str> = evs.iter().map(path_of).collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [f.to_str().unwrap(), m.to_str().unwrap()],
        "{evs:#?}"
    );
}

/// A temporary file written and renamed into place before its create's
/// record is taken: the name is gone when the wait ends. That is no loss,
/// and the rename's record reports the name that stays, once.
#[test]
fn a_create_renamed_away_while_it_waits_is_no_loss() {
    let fx = Fx::new("");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    let tmp = fx.root.join("f.tmp");
    let f = fx.root.join("f");
    w.handle(change(create_in(dir, "f.tmp", fim_op::CREATE)), fx.t0);
    fs::write(&tmp, "made").unwrap();
    let tk = hasher::lstat_meta(&tmp).unwrap().key;
    fs::rename(&tmp, &f).unwrap();
    let mut r = create_in(dir, "f.tmp", fim_op::RENAME);
    r.object = tk;
    r.new_parent = dir;
    r.new_name[..1].copy_from_slice(b"f");
    w.handle(change(r), fx.t0);
    w.tick(fx.t0 + RETRY);
    assert_eq!(w.status(fx.t0).lost.get("unresolved"), None);
    let evs = fx.events();
    let paths: Vec<&str> = evs.iter().map(path_of).collect();
    assert_eq!(paths, [f.to_str().unwrap()], "{evs:#?}");
}

#[test]
fn entries_filter_keeps_watched_leaf_and_counts_the_rest() {
    let fx = Fx::new("");
    let one = fx.put("one", "1");
    fs::write(
        fx.cfg.fim_dir().join(watch::ACTIVE),
        format!(
            "version = 1\n[[set]]\nid = \"t\"\npaths = [\"{}\"]\n",
            one.display()
        ),
    )
    .unwrap();
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let dir = hasher::lstat_meta(&fx.root).unwrap().key;
    fx.put("one", "1, edited");
    fx.put("x", "x");
    fx.put("y", "y");
    for name in ["one", "x", "y"] {
        let mut r = create_in(dir, name, fim_op::SETATTR);
        r.object = hasher::lstat_meta(&fx.root.join(name)).unwrap().key;
        w.handle(change(r), fx.t0);
    }
    w.tick(fx.t0 + SETTLE * 2);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(path_of(&evs[0]), one.to_str().unwrap());
    assert_eq!(w.status(fx.t0).entries_discarded, 2);
}

#[test]
fn too_deep_dirs_are_rescanned_in_hooks_capture() {
    let interval = |deep: bool| {
        let fx = Fx::new("");
        if deep {
            fs::create_dir_all(fx.root.join("1/2/3/4/5")).unwrap();
        }
        let mut w = fx.worker(Capture::Hooks);
        w.start(fx.t0);
        let before = w.status(fx.t0).scans;
        w.tick(fx.t0 + Duration::from_secs(fx.cfg.fim_rescan_interval_s + 1));
        (w.status(fx.t0).too_deep, w.status(fx.t0).scans - before)
    };
    assert_eq!(interval(false), (0, 0));
    let (too_deep, scans) = interval(true);
    assert!(too_deep >= 1);
    assert_eq!(scans, 1);
}

// W3 Task 14: the close observer the loader attached.

#[test]
fn status_names_the_close_observer() {
    let fx = Fx::new("");
    let mut w = fx.worker(Capture::ScanOnly);
    assert_eq!(w.status(fx.t0).close_observer, None);
    w.opts.close_observer = Some("__fput".to_owned());
    let st = w.status(fx.t0);
    assert_eq!(st.close_observer.as_deref(), Some("__fput"));
    let json = serde_json::to_value(&st).unwrap();
    assert_eq!(json["close_observer"], "__fput");
}

// A freed inode's number is reused (ext4 hands it straight back out): a key
// left in `FIM_INODE` after its file is gone makes an unrelated file a
// watch hit (K-F1 on NixOS: a /var/tmp file took an unlinked file's number,
// its record named nothing known, and the scan it caused swallowed a
// hooked change).

#[test]
fn an_unlinked_files_key_leaves_the_inode_map() {
    let fx = Fx::new("");
    let a = fx.put("a", "one");
    fx.put("b", "two");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    let key = w.index.key_of(&a).unwrap();
    assert!(fake.holds(Which::Inode, key));
    fs::remove_file(&a).unwrap();
    let mut r = create_in(dir, "a", fim_op::UNLINK);
    r.object = key;
    w.handle(change(r), fx.t0);
    w.tick(fx.t0 + SETTLE * 2);
    assert!(!fake.holds(Which::Inode, key), "{:?}", fake.calls());
    let b = w.index.key_of(&fx.root.join("b")).unwrap();
    assert!(fake.holds(Which::Inode, b), "the other file stays watched");
}

#[test]
fn a_replaced_files_old_key_leaves_the_inode_map() {
    let fx = Fx::new("");
    let a = fx.put("a", "one");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let old = w.index.key_of(&a).unwrap();
    // Held open so the new file cannot take the old number.
    let _keep = fs::File::open(&a).unwrap();
    let tmp = fx.root.join("a.new");
    fs::write(&tmp, "replaced").unwrap();
    fs::rename(&tmp, &a).unwrap();
    let new = hasher::lstat_meta(&a).unwrap().key;
    assert_ne!(old, new);
    w.handle(change(raw(fim_op::CLOSE_WRITE, old)), fx.t0);
    w.tick(fx.t0 + SETTLE * 2);
    assert_eq!(w.index.key_of(&a), Some(new));
    assert!(!fake.holds(Which::Inode, old), "{:?}", fake.calls());
}

#[test]
fn a_renamed_over_files_key_leaves_the_inode_map() {
    let fx = Fx::new("");
    let a = fx.put("a", "one");
    let b = fx.put("b", "two");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    let (ka, kb) = (w.index.key_of(&a).unwrap(), w.index.key_of(&b).unwrap());
    fs::rename(&b, &a).unwrap();
    let mut r = create_in(dir, "b", fim_op::RENAME);
    r.object = kb;
    r.new_parent = dir;
    r.new_name[..1].copy_from_slice(b"a");
    w.handle(change(r), fx.t0);
    assert!(!fake.holds(Which::Inode, ka), "{:?}", fake.calls());
    assert!(fake.holds(Which::Inode, kb), "the moved file stays watched");
}

// Gap DET-7: the default `system-bin` and `pam-modules` sets, moved below a
// temporary root that also holds a dpkg database.

const ABC_MD5: &str = "900150983cd24fb0d6963f7d28e17f72";

/// Replaces `rel` by rename, as dpkg and an attacker both do, with content
/// `abc` (what the package database records). Gives the change's event.
fn replaced_by(rel: &str, by_package_manager: bool) -> Event {
    let fx = Fx::new("");
    let path = fx.root.join(rel);
    let dir = path.parent().unwrap();
    fs::create_dir_all(dir).unwrap();
    fs::write(&path, "as installed").unwrap();
    let info = fx.root.join("var/lib/dpkg/info");
    fs::create_dir_all(&info).unwrap();
    let recorded = path.to_str().unwrap().trim_start_matches('/');
    fs::write(info.join("p.md5sums"), format!("{ABC_MD5}  {recorded}\n")).unwrap();
    let shipped = include_str!("../../assets/fim.toml");
    fs::write(
        fx.cfg.fim_dir().join(watch::ACTIVE),
        shipped.replace("\"/", &format!("\"{}/", fx.root.display())),
    )
    .unwrap();
    let mut w = Worker::new(
        &fx.cfg,
        fx.tx.clone(),
        Arc::new(FakeClock::new("2026-12-01T12:00:00Z".parse().unwrap())),
        fx.shared.clone(),
        Options {
            capture: Capture::Hooks,
            root: fx.root.clone(),
            built_ins: false,
            homes: Some(Vec::new()),
            close_observer: None,
        },
        fx.t0,
    );
    w.start(fx.t0);
    fx.events();

    let new = dir.join("new");
    fs::write(&new, "abc").unwrap();
    let object = hasher::lstat_meta(&new).unwrap().key;
    fs::rename(&new, &path).unwrap();
    let leaf = path.file_name().unwrap().to_str().unwrap();
    let mut r = create_in(hasher::lstat_meta(dir).unwrap().key, "new", fim_op::RENAME);
    r.object = object;
    r.new_parent = r.parent;
    r.new_name[..leaf.len()].copy_from_slice(leaf.as_bytes());
    r.hdr.start_ns = 1234;
    let (txn, who) = pkg_manager();
    let writer = by_package_manager.then(|| Box::new(who));
    w.handle(
        FimMsg::Change {
            raw: Box::new(r),
            writer,
        },
        fx.t0,
    );
    w.handle(FimMsg::Exit(txn), fx.t0);
    w.tick(fx.t0 + SETTLE * 2);
    let mut evs = fx.events();
    evs.retain(|e| path_of(e) == path.to_str().unwrap());
    assert_eq!(evs.len(), 1, "{rel}: {evs:#?}");
    evs.remove(0)
}

#[test]
fn a_package_upgrade_of_a_default_watched_binary_is_accepted() {
    for (rel, set) in [
        ("usr/sbin/sshd", "system-bin"),
        (
            "usr/lib/x86_64-linux-gnu/security/pam_unix.so",
            "pam-modules",
        ),
    ] {
        let e = replaced_by(rel, true);
        let f = fim_of(&e);
        assert_eq!(f.set, set);
        assert_eq!(f.verdict, FimVerdict::AcceptedPkg, "{rel}");
        assert_eq!(rule_of(&e), None);
    }
}

/// Even with the content the package database records: dpkg's MD5 is a hint.
#[test]
fn a_manual_replacement_of_a_default_watched_binary_is_a_finding() {
    for (rel, set) in [
        ("usr/sbin/sshd", "system-bin"),
        (
            "usr/lib/x86_64-linux-gnu/security/pam_unix.so",
            "pam-modules",
        ),
    ] {
        let e = replaced_by(rel, false);
        assert_eq!(fim_of(&e).set, set);
        assert_eq!(fim_of(&e).verdict, FimVerdict::Finding, "{rel}");
        assert_eq!(rule_of(&e), Some("fim.unexpected_change"));
    }
}

// The rename hook runs before the filesystem does the rename, so the worker
// can read the record while the destination is still the old file.

/// The rename of `object` from `from` to `to`, both directly in `dir`.
fn rename_in(dir: InodeKey, from: &str, to: &str, object: InodeKey) -> RawFileChange {
    let mut r = create_in(dir, from, fim_op::RENAME);
    r.object = object;
    r.new_parent = dir;
    r.new_name[..to.len()].copy_from_slice(to.as_bytes());
    r
}

fn seen(evs: &[Event]) -> Vec<(&str, FimOp, FimVerdict)> {
    evs.iter()
        .map(|e| (path_of(e), fim_of(e).op, fim_of(e).verdict))
        .collect()
}

#[test]
fn a_rename_read_before_it_lands_reports_the_replaced_file() {
    let fx = Fx::new("");
    let a = fx.put("a", "one");
    let b = fx.put("b", "two");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    let (ka, kb) = (w.index.key_of(&a).unwrap(), w.index.key_of(&b).unwrap());
    w.handle(change(rename_in(dir, "b", "a", kb)), fx.t0);
    w.tick(fx.t0);
    assert!(fx.events().is_empty(), "nothing has changed yet");
    fs::rename(&b, &a).unwrap();
    w.tick(fx.t0 + POLL);
    let evs = fx.events();
    assert_eq!(
        seen(&evs),
        [
            (a.to_str().unwrap(), FimOp::Rename, FimVerdict::Finding),
            (b.to_str().unwrap(), FimOp::Rename, FimVerdict::Finding),
        ],
        "{evs:#?}"
    );
    assert_eq!(w.index.key_of(&a), Some(kb));
    assert!(!fake.holds(Which::Inode, ka), "{:?}", fake.calls());
    assert!(fake.holds(Which::Inode, kb), "{:?}", fake.calls());
    let st = w.status(fx.t0);
    assert_eq!((st.scans, st.lost.len()), (1, 0), "no scan, no loss");
}

/// The source's directory is not watched, so only the new name says whether
/// the rename has landed.
#[test]
fn a_rename_from_an_unwatched_directory_read_before_it_lands_is_reported() {
    let fx = Fx::new("");
    let a = fx.put("a", "one");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    let src = fx.cfg.state_dir.join("src");
    fs::write(&src, "replaced").unwrap();
    let mut r = rename_in(dir, "src", "a", hasher::lstat_meta(&src).unwrap().key);
    r.parent = hasher::lstat_meta(&fx.cfg.state_dir).unwrap().key;
    w.handle(change(r), fx.t0);
    w.tick(fx.t0);
    fs::rename(&src, &a).unwrap();
    w.tick(fx.t0 + POLL);
    let evs = fx.events();
    let want = (a.to_str().unwrap(), FimOp::Rename, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
}

#[test]
fn a_rename_out_of_the_watch_set_read_before_it_lands_is_reported() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let a = fx.root.join("a");
    let dir = w.index.key_of(&fx.root).unwrap();
    let mut r = rename_in(dir, "a", "out", w.index.key_of(&a).unwrap());
    r.new_parent = hasher::lstat_meta(&fx.cfg.state_dir).unwrap().key;
    w.handle(change(r), fx.t0);
    w.tick(fx.t0);
    fs::rename(&a, fx.cfg.state_dir.join("out")).unwrap();
    w.tick(fx.t0 + POLL);
    let evs = fx.events();
    let want = (a.to_str().unwrap(), FimOp::Rename, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
}

/// A rename the filesystem refuses after the hook (here a directory over
/// one that is not empty) changes nothing: the record stops waiting, what
/// is below the directory keeps its path, and the one scan that makes sure
/// reports nothing.
#[test]
fn a_rename_that_fails_gives_no_event_and_one_scan() {
    let fx = Fx::new("");
    for d in ["d", "e"] {
        fs::create_dir(fx.root.join(d)).unwrap();
        fx.put(&format!("{d}/x"), d);
    }
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let paths = ["d", "e", "d/x", "e/x"].map(|p| fx.root.join(p));
    let keys = paths.clone().map(|p| w.index.key_of(&p).unwrap());
    let dir = w.index.key_of(&fx.root).unwrap();
    w.handle(change(rename_in(dir, "d", "e", keys[0])), fx.t0);
    assert!(fs::rename(&paths[0], &paths[1]).is_err());
    w.tick(fx.t0);
    assert_eq!(w.unmade.len(), 1, "it may still land");
    w.tick(fx.t0 + UNMADE_WAIT);
    assert!(w.unmade.is_empty(), "the wait has an end");
    assert_eq!(paths.map(|p| w.index.key_of(&p).unwrap()), keys);
    for k in &keys[2..] {
        assert!(fake.holds(Which::Inode, *k), "{:?}", fake.calls());
    }
    for t in 1..=5 {
        w.tick(fx.t0 + UNMADE_WAIT + LATE_SCAN * t);
    }
    let evs = fx.events();
    assert!(evs.is_empty(), "{evs:#?}");
    let st = w.status(fx.t0);
    assert_eq!((st.scans, st.lost_events()), (2, 1));
    assert_eq!(st.state, "covered");
}

/// The source is not watched: the new name is read, and both the index and
/// the kernel's watch map end as they were.
#[test]
fn a_failed_rename_from_an_unwatched_directory_changes_nothing() {
    let fx = Fx::new("");
    let a = fx.put("a", "one");
    let fake = FakeMaps::new(100, 100);
    let mut w = fx.worker_with(Capture::Hooks, &fake);
    w.start(fx.t0);
    fx.events();
    let ka = w.index.key_of(&a).unwrap();
    let dir = w.index.key_of(&fx.root).unwrap();
    let src = fx.cfg.state_dir.join("src");
    fs::write(&src, "never moved").unwrap();
    let mut r = rename_in(dir, "src", "a", hasher::lstat_meta(&src).unwrap().key);
    r.parent = hasher::lstat_meta(&fx.cfg.state_dir).unwrap().key;
    w.handle(change(r), fx.t0);
    w.tick(fx.t0 + UNMADE_WAIT);
    assert_eq!(w.index.key_of(&a), Some(ka));
    assert!(fake.holds(Which::Inode, ka), "{:?}", fake.calls());
    w.tick(fx.t0 + UNMADE_WAIT + LATE_SCAN);
    let evs = fx.events();
    assert!(evs.is_empty(), "{evs:#?}");
}

/// When the wait ends, a rename that still runs looks like one that failed:
/// it is counted, and a scan reports what it did, from a watched directory
/// or not.
#[test]
fn a_rename_done_after_its_wait_is_counted_and_found_by_a_scan() {
    for watched in [true, false] {
        let fx = Fx::new("");
        let mut w = fx.adopted(Capture::Hooks);
        let a = fx.root.join("a");
        let dir = w.index.key_of(&fx.root).unwrap();
        let from = if watched { &fx.root } else { &fx.cfg.state_dir };
        let src = from.join("b");
        fs::write(&src, "replaced").unwrap();
        let mut r = rename_in(dir, "b", "a", hasher::lstat_meta(&src).unwrap().key);
        r.parent = hasher::lstat_meta(from).unwrap().key;
        w.handle(change(r), fx.t0);
        let ended = fx.t0 + UNMADE_WAIT;
        w.tick(ended);
        let st = w.status(ended);
        assert_eq!(st.lost.get("rename_unfinished"), Some(&1), "{watched}");
        assert_eq!((st.state.as_str(), st.scans), ("dirty", 1), "{watched}");
        w.tick(ended + RETRY);
        fs::rename(&src, &a).unwrap();
        w.tick(ended + LATE_SCAN);
        let evs = fx.events();
        assert!(
            evs.iter().any(|e| path_of(e) == a.to_str().unwrap()),
            "{watched}: {evs:#?}"
        );
        let st = w.status(ended + LATE_SCAN);
        assert_eq!((st.state.as_str(), st.scans), ("covered", 2), "{watched}");
    }
}

/// A rename whose wait ends just before a scan another one asked for still
/// gets a scan a full [`LATE_SCAN`] later.
#[test]
fn each_late_rename_gets_a_scan_long_enough_after_its_wait() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let (a, b) = (fx.root.join("a"), fx.root.join("b"));
    let dir = w.index.key_of(&fx.root).unwrap();
    let r = rename_in(dir, "b", "a", w.index.key_of(&b).unwrap());
    let first = fx.t0 + UNMADE_WAIT;
    w.handle(change(r), fx.t0);
    w.tick(first);
    let second = first + LATE_SCAN - POLL;
    w.handle(change(r), second - UNMADE_WAIT);
    w.tick(second);
    w.tick(first + LATE_SCAN);
    assert_eq!(w.status(second).scans, 2, "the first one's scan");
    fs::rename(&b, &a).unwrap();
    w.tick(second + LATE_SCAN);
    let evs = fx.events();
    assert!(
        evs.iter().any(|e| path_of(e) == a.to_str().unwrap()),
        "{evs:#?}"
    );
}

/// Failed renames that never stop, more at once than may wait, cause a scan
/// each [`LATE_SCAN`] and no more, and none once they stop.
#[test]
fn a_flood_of_failed_renames_does_not_cause_a_flood_of_scans() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let dir = w.index.key_of(&fx.root).unwrap();
    let r = rename_in(dir, "b", "a", w.index.key_of(&fx.root.join("b")).unwrap());
    let waits = 5;
    let secs = LATE_SCAN.as_secs() as u32 * waits;
    for s in 0..secs {
        let now = fx.t0 + Duration::from_secs(1) * s;
        let n = if s % 20 == 0 { UNMADE_CAP + 5 } else { 1 };
        for _ in 0..n {
            w.handle(change(r), now);
        }
        w.tick(now);
    }
    let scans = w.status(fx.t0).scans - 1;
    assert!((1..=u64::from(waits)).contains(&scans), "{scans} scans");
    let end = fx.t0 + Duration::from_secs(1) * secs;
    for t in 1..=10 {
        w.tick(end + LATE_SCAN * t);
    }
    let st = w.status(end);
    assert!(st.scans - 1 <= scans + 2, "{} scans", st.scans);
    assert_eq!(st.state, "covered");
    let evs = fx.events();
    assert!(evs.is_empty(), "{evs:#?}");
}

/// `RENAME_EXCHANGE`, read before it is done: both names are reported.
#[test]
fn an_exchange_read_before_it_is_done_reports_both_names() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let (a, b) = (fx.root.join("a"), fx.root.join("b"));
    let dir = w.index.key_of(&fx.root).unwrap();
    let r = rename_in(dir, "b", "a", w.index.key_of(&b).unwrap());
    w.handle(change(r), fx.t0);
    w.tick(fx.t0);
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    let (ca, cb) = (c(&a), c(&b));
    // SAFETY: both paths are NUL-terminated and outlive the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            cb.as_ptr(),
            libc::AT_FDCWD,
            ca.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    w.tick(fx.t0 + POLL);
    let evs = fx.events();
    assert_eq!(
        seen(&evs),
        [
            (a.to_str().unwrap(), FimOp::Rename, FimVerdict::Finding),
            (b.to_str().unwrap(), FimOp::Rename, FimVerdict::Finding),
        ],
        "{evs:#?}"
    );
}

/// The package manager exits before the worker looks again: its rename is
/// not held for a transaction that has already ended.
#[test]
fn a_waiting_rename_is_taken_before_its_writers_exit() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let (a, b) = (fx.root.join("a"), fx.root.join("b"));
    let dir = w.index.key_of(&fx.root).unwrap();
    let mut r = rename_in(dir, "b", "a", w.index.key_of(&b).unwrap());
    r.hdr.start_ns = 1234;
    let (txn, who) = pkg_manager();
    let msg = FimMsg::Change {
        raw: Box::new(r),
        writer: Some(Box::new(who)),
    };
    w.handle(msg, fx.t0);
    fs::rename(&b, &a).unwrap();
    w.handle(FimMsg::Exit(txn), fx.t0);
    w.tick(fx.t0 + POLL);
    let evs = fx.events();
    assert!(
        evs.iter().any(|e| path_of(e) == a.to_str().unwrap()),
        "{evs:#?}"
    );
}

/// With no room to wait, a scan finds what the rename did, also when it is
/// done only after the next tick.
#[test]
fn an_early_rename_with_no_room_to_wait_is_left_to_the_scan() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let (a, b) = (fx.root.join("a"), fx.root.join("b"));
    let dir = w.index.key_of(&fx.root).unwrap();
    for i in 0..UNMADE_CAP {
        let r = create_in(dir, &format!("p{i}"), fim_op::CREATE);
        w.handle(change(r), fx.t0);
    }
    let r = rename_in(dir, "b", "a", w.index.key_of(&b).unwrap());
    w.handle(change(r), fx.t0);
    w.tick(fx.t0 + RETRY);
    fs::rename(&b, &a).unwrap();
    w.tick(fx.t0 + LATE_SCAN);
    let evs = fx.events();
    assert!(
        evs.iter().any(|e| path_of(e) == a.to_str().unwrap()),
        "{evs:#?}"
    );
}

fn written_by(mut r: RawFileChange, who: &Who) -> FimMsg {
    r.hdr.start_ns = 1234;
    FimMsg::Change {
        raw: Box::new(r),
        writer: Some(Box::new(who.clone())),
    }
}

/// A process that is no package manager.
fn someone() -> Who {
    let (_, (mut p, user, mut l)) = pkg_manager();
    p.entity_id = EntityId::new("boot0000", 88, 1234);
    l.tags = None;
    l.tag_origin.clear();
    (p, user, l)
}

fn of<'a>(evs: &'a [Event], p: &Path) -> Vec<&'a Event> {
    evs.iter().filter(|e| Path::new(path_of(e)) == p).collect()
}

/// A package manager's rename that outlasts its wait, or finds no room to
/// wait, is still judged at the exit and with its writer, whether the late
/// scan comes before the exit or after it.
#[test]
fn a_package_managers_slow_rename_is_judged_with_its_writer() {
    for (room, scan_first) in [(true, false), (true, true), (false, false), (false, true)] {
        let fx = Fx::new("");
        let mut w = fx.adopted(Capture::Hooks);
        let (a, b) = (fx.root.join("a"), fx.root.join("b"));
        let dir = w.index.key_of(&fx.root).unwrap();
        let r = rename_in(dir, "b", "a", w.index.key_of(&b).unwrap());
        let (txn, who) = pkg_manager();
        if !room {
            for i in 0..UNMADE_CAP {
                let c = create_in(dir, &format!("p{i}"), fim_op::CREATE);
                w.handle(change(c), fx.t0);
            }
        }
        w.handle(written_by(r, &who), fx.t0);
        let ended = fx.t0 + UNMADE_WAIT;
        w.tick(ended);
        fs::rename(&b, &a).unwrap();
        w.tick(ended + POLL);
        if scan_first {
            w.tick(ended + LATE_SCAN);
            assert_eq!(w.status(ended).scans, 2, "{room}");
            let evs = fx.events();
            assert!(evs.is_empty(), "{room}: the transaction is open: {evs:#?}");
        }
        w.handle(FimMsg::Exit(txn.clone()), ended + LATE_SCAN);
        w.tick(ended + LATE_SCAN + POLL);
        w.tick(ended + LATE_SCAN * 3);
        let evs = fx.events();
        let want = FimVerdict::AcceptedGenerated;
        assert_eq!(
            seen(&evs),
            [
                (a.to_str().unwrap(), FimOp::Rename, want),
                (b.to_str().unwrap(), FimOp::Rename, want),
            ],
            "{room} {scan_first}: {evs:#?}"
        );
        for e in &evs {
            assert_eq!(e.process.as_ref().unwrap().entity_id, txn);
        }
    }
}

/// A rename of a package manager that failed is not held for an exit that
/// has already come.
#[test]
fn a_failed_rename_is_not_held_after_its_package_managers_exit() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let dir = w.index.key_of(&fx.root).unwrap();
    let r = rename_in(dir, "b", "a", w.index.key_of(&fx.root.join("b")).unwrap());
    let (txn, who) = pkg_manager();
    w.handle(written_by(r, &who), fx.t0);
    w.handle(FimMsg::Exit(txn), fx.t0);
    w.tick(fx.t0 + UNMADE_WAIT);
    w.tick(fx.t0 + UNMADE_WAIT + LATE_SCAN);
    assert_eq!(w.status(fx.t0).hash_backlog, 0);
    let evs = fx.events();
    assert!(evs.is_empty(), "{evs:#?}");
}

/// Another process's failed rename asks for a scan while a package manager
/// still runs: what that one wrote waits for its exit all the same.
#[test]
fn a_late_scan_leaves_what_a_package_manager_wrote_to_its_exit() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let (a, b) = (fx.root.join("a"), fx.root.join("b"));
    let c = fx.put("c", "three");
    let new = fx.put("new", "one, upgraded");
    w.start(fx.t0);
    fx.events();
    let dir = w.index.key_of(&fx.root).unwrap();
    let (txn, who) = pkg_manager();
    // Done before its record is read, as most are.
    fs::rename(&new, &a).unwrap();
    let r = rename_in(dir, "new", "a", hasher::lstat_meta(&a).unwrap().key);
    w.handle(written_by(r, &who), fx.t0);
    let r = rename_in(dir, "c", "b", w.index.key_of(&c).unwrap());
    w.handle(written_by(r, &someone()), fx.t0);
    w.tick(fx.t0 + UNMADE_WAIT);
    let scans = w.status(fx.t0).scans;
    w.tick(fx.t0 + UNMADE_WAIT + LATE_SCAN);
    assert_eq!(w.status(fx.t0).scans, scans + 1);
    let evs = fx.events();
    assert!(evs.is_empty(), "{evs:#?}");
    w.handle(FimMsg::Exit(txn.clone()), fx.t0 + LATE_SCAN * 2);
    w.tick(fx.t0 + LATE_SCAN * 2);
    let evs = fx.events();
    let on_a = of(&evs, &a);
    assert_eq!(on_a.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(on_a[0]).verdict, FimVerdict::AcceptedGenerated);
    assert_eq!(on_a[0].process.as_ref().unwrap().entity_id, txn);
    assert!(of(&evs, &b).is_empty() && of(&evs, &c).is_empty());
}

/// A package manager's open transaction does not vouch for a file that
/// another process's slow rename put in its place, whether the package
/// manager wrote it before that rename's wait ended or after, and whether
/// the late scan or the exit comes first. Nor does one without an origin.
#[test]
fn a_slow_rename_over_a_held_file_is_not_accepted_with_it() {
    let cases = [(true, false), (true, true), (false, false), (false, true)];
    let managers = [pkg_manager(), unrecorded_pkg_manager()];
    for ((written_first, scan_first), (txn, who)) in cases
        .into_iter()
        .flat_map(|case| managers.clone().map(|m| (case, m)))
    {
        let origin = &who.2.tag_origin;
        let case = format!("{written_first} {scan_first} {origin:?}");
        let fx = Fx::new("");
        let mut w = fx.adopted(Capture::Hooks);
        let a = fx.root.join("a");
        let src = fx.cfg.state_dir.join("src");
        fs::write(&src, "planted").unwrap();
        let dir = w.index.key_of(&fx.root).unwrap();
        let ka = w.index.key_of(&a).unwrap();
        let mut r = rename_in(dir, "src", "a", hasher::lstat_meta(&src).unwrap().key);
        r.parent = hasher::lstat_meta(&fx.cfg.state_dir).unwrap().key;
        let upgrade = |w: &mut Worker, now| {
            fs::write(&a, "one, upgraded").unwrap();
            w.handle(written_by(raw(fim_op::OPEN_WRITE, ka), &who), now);
            w.handle(written_by(raw(fim_op::CLOSE_WRITE, ka), &who), now);
        };
        if written_first {
            upgrade(&mut w, fx.t0);
        }
        w.handle(written_by(r, &someone()), fx.t0);
        let ended = fx.t0 + UNMADE_WAIT;
        w.tick(ended);
        // Also when the package manager touches the old file once more.
        upgrade(&mut w, ended);
        w.tick(ended + POLL);
        fx.events();
        fs::rename(&src, &a).unwrap();
        w.tick(ended + POLL * 2);
        let exit = if scan_first { LATE_SCAN * 2 } else { RETRY };
        for s in 1..=180 {
            let now = ended + Duration::from_secs(1) * s;
            if now == ended + exit {
                w.handle(FimMsg::Exit(txn.clone()), now);
            }
            w.tick(now);
        }
        let evs = fx.events();
        let on_a = of(&evs, &a);
        assert_eq!(on_a.len(), 1, "{case}: {evs:#?}");
        assert_eq!(fim_of(on_a[0]).verdict, FimVerdict::Finding, "{case}");
        let size = on_a[0].file.as_ref().unwrap().size;
        assert_eq!(size, Some("planted".len() as u64), "{case}");
    }
}

/// The same when the rename and the exit are read before one tick: the
/// other process's change is judged first, whichever inode number is lower.
#[test]
fn an_exit_does_not_accept_what_another_process_did_just_before_it() {
    for lower in [true, false] {
        let fx = Fx::new("");
        let a = fx.root.join("a");
        // Two files that exist together never share an inode number, so one
        // of them is on the wanted side of the other whatever numbers the
        // filesystem gives out. One becomes `a`, the other is renamed over it.
        let mut two = ["s0", "s1"].map(|name| {
            let p = fx.cfg.state_dir.join(name);
            fs::write(&p, "planted").unwrap();
            (hasher::lstat_meta(&p).unwrap().key, p)
        });
        two.sort();
        if !lower {
            two.reverse();
        }
        let [(key, src), (_, held)] = two;
        fs::rename(&held, &a).unwrap();
        // Writes `a` in place: it keeps its inode.
        let mut w = fx.adopted(Capture::Hooks);
        let dir = w.index.key_of(&fx.root).unwrap();
        let ka = w.index.key_of(&a).unwrap();
        let (txn, who) = pkg_manager();
        fs::write(&a, "one, upgraded").unwrap();
        w.handle(written_by(raw(fim_op::SETATTR, ka), &who), fx.t0);
        assert_eq!(key < ka, lower);
        let mut r = rename_in(dir, "src", "a", key);
        r.parent = hasher::lstat_meta(&fx.cfg.state_dir).unwrap().key;
        fs::rename(&src, &a).unwrap();
        w.handle(written_by(r, &someone()), fx.t0);
        w.handle(FimMsg::Exit(txn), fx.t0);
        w.tick(fx.t0 + POLL);
        let evs = fx.events();
        let want = (a.to_str().unwrap(), FimOp::Rename, FimVerdict::Finding);
        assert_eq!(seen(&evs), [want], "{lower}: {evs:#?}");
    }
}

/// The source is a second name, not watched, of a file whose watched name
/// is gone by the time the rename's record is read: only the name the
/// record gives says whether the rename is done.
#[test]
fn a_rename_of_a_file_whose_watched_name_is_gone_is_waited_for() {
    for late in [false, true] {
        let fx = Fx::new("");
        let mut w = fx.adopted(Capture::Hooks);
        let (a, b) = (fx.root.join("a"), fx.root.join("b"));
        let src = fx.cfg.state_dir.join("src");
        fs::hard_link(&b, &src).unwrap();
        let dir = w.index.key_of(&fx.root).unwrap();
        let kb = w.index.key_of(&b).unwrap();
        fs::remove_file(&b).unwrap();
        let mut gone = create_in(dir, "b", fim_op::UNLINK);
        gone.object = kb;
        w.handle(change(gone), fx.t0);
        let mut r = rename_in(dir, "src", "a", kb);
        r.parent = hasher::lstat_meta(&fx.cfg.state_dir).unwrap().key;
        w.handle(change(r), fx.t0);
        w.tick(fx.t0 + POLL);
        if late {
            w.tick(fx.t0 + UNMADE_WAIT);
        }
        fs::rename(&src, &a).unwrap();
        w.tick(fx.t0 + UNMADE_WAIT);
        w.tick(fx.t0 + UNMADE_WAIT + LATE_SCAN);
        let evs = fx.events();
        assert_eq!(of(&evs, &a).len(), 1, "{late}: {evs:#?}");
        assert_eq!(of(&evs, &b).len(), 1, "{late}: {evs:#?}");
        assert_eq!(w.status(fx.t0).lost_events(), u64::from(late), "{late}");
    }
}

/// A scan someone asks for before the slow rename is done does not replace
/// the late one, and a restart's first scan does its work.
#[test]
fn a_requested_scan_or_a_restart_does_not_lose_a_late_rename() {
    for restart in [false, true] {
        let fx = Fx::new("");
        let mut w = fx.adopted(Capture::Hooks);
        let (a, b) = (fx.root.join("a"), fx.root.join("b"));
        let dir = w.index.key_of(&fx.root).unwrap();
        let r = rename_in(dir, "b", "a", w.index.key_of(&b).unwrap());
        w.handle(change(r), fx.t0);
        let ended = fx.t0 + UNMADE_WAIT;
        w.tick(ended);
        w.scan(None, true, false).unwrap();
        w.tick(ended + RETRY);
        assert!(fx.events().is_empty());
        assert_eq!(w.status(ended).state, "dirty", "{restart}");
        fs::rename(&b, &a).unwrap();
        if restart {
            drop(w);
            w = fx.worker(Capture::Hooks);
            w.start(ended + RETRY);
        } else {
            w.tick(ended + LATE_SCAN);
        }
        let evs = fx.events();
        assert_eq!(of(&evs, &a).len(), 1, "{restart}: {evs:#?}");
        assert_eq!(w.status(ended).state, "covered", "{restart}");
    }
}

/// A late scan leaves out what is pending, so it does not count as the
/// interval's scan.
#[test]
fn a_late_scan_does_not_put_off_the_intervals_scan() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::ScanOnly);
    let dir = w.index.key_of(&fx.root).unwrap();
    let r = rename_in(dir, "b", "a", w.index.key_of(&fx.root.join("b")).unwrap());
    w.handle(change(r), fx.t0);
    w.tick(fx.t0 + UNMADE_WAIT);
    w.tick(fx.t0 + UNMADE_WAIT + LATE_SCAN);
    assert_eq!(w.status(fx.t0).scans, 2);
    w.tick(fx.t0 + Duration::from_secs(fx.cfg.fim_rescan_interval_s));
    assert_eq!(w.status(fx.t0).scans, 3);
}

// The other operations' hooks run first too. Each test hands the worker the
// record, lets it look, and only then does the operation.

/// `op` on `object`, whose name is `name` in `dir`.
fn op_in(dir: InodeKey, name: &str, op: u8, object: InodeKey) -> RawFileChange {
    let mut r = create_in(dir, name, op);
    r.object = object;
    r
}

/// The link of `object`, whose name is `from`, to `to`, both in `dir`.
fn link_in(dir: InodeKey, from: &str, to: &str, object: InodeKey) -> RawFileChange {
    let mut r = rename_in(dir, from, to, object);
    r.op = fim_op::LINK;
    r
}

/// The chmod of `object`, whose name is `name` in `dir`.
fn chmod_in(dir: InodeKey, name: &str, object: InodeKey, mode: u32) -> RawFileChange {
    let mut r = op_in(dir, name, fim_op::SETATTR, object);
    r.attr_mask = trueroot_common::attr_bit::MODE;
    r.mode = u32::from(libc::S_IFREG as u16) | mode;
    r
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

/// A started worker over `a` and `b`, the watched directory's key and `a`'s.
fn hooked(fx: &Fx) -> (Worker, InodeKey, InodeKey) {
    let w = fx.adopted(Capture::Hooks);
    let dir = w.index.key_of(&fx.root).unwrap();
    let a = w.index.key_of(&fx.root.join("a")).unwrap();
    (w, dir, a)
}

/// Reads `r` before `land` does the operation, and gives what is reported.
/// Nothing may be lost or left to a scan.
fn early(fx: &Fx, w: &mut Worker, r: RawFileChange, land: impl FnOnce()) -> Vec<Event> {
    w.handle(change(r), fx.t0);
    w.tick(fx.t0);
    assert!(fx.events().is_empty(), "nothing has changed yet");
    land();
    w.tick(fx.t0 + POLL);
    let st = w.status(fx.t0);
    assert_eq!((st.scans, st.lost.len()), (1, 0), "no scan, no loss");
    fx.events()
}

#[test]
fn an_unlink_read_before_it_lands_is_reported() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    let evs = early(&fx, &mut w, op_in(dir, "a", fim_op::UNLINK, ka), || {
        fs::remove_file(&a).unwrap();
    });
    let want = (a.to_str().unwrap(), FimOp::Unlink, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
    assert_eq!(w.index.key_of(&a), None);
}

#[test]
fn an_rmdir_read_before_it_lands_is_reported() {
    let fx = Fx::new("");
    let d = fx.root.join("d");
    fs::create_dir(&d).unwrap();
    let (mut w, dir, _) = hooked(&fx);
    let kd = w.index.key_of(&d).unwrap();
    let evs = early(&fx, &mut w, op_in(dir, "d", fim_op::RMDIR, kd), || {
        fs::remove_dir(&d).unwrap();
    });
    let want = (d.to_str().unwrap(), FimOp::Rmdir, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
}

#[test]
fn a_chmod_read_before_it_lands_is_reported() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    let evs = early(&fx, &mut w, chmod_in(dir, "a", ka, 0o4755), || {
        chmod(&a, 0o4755);
    });
    let want = (a.to_str().unwrap(), FimOp::Setattr, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
    let mode = evs[0].file.as_ref().unwrap().mode.as_deref();
    assert!(mode.is_some_and(|m| m.ends_with("4755")), "{mode:?}");
}

#[test]
fn a_link_read_before_it_lands_is_reported() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let (a, c) = (fx.root.join("a"), fx.root.join("c"));
    let evs = early(&fx, &mut w, link_in(dir, "a", "c", ka), || {
        fs::hard_link(&a, &c).unwrap();
    });
    let want = (c.to_str().unwrap(), FimOp::Link, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
}

/// The record does not say what an extended attribute becomes, so the file
/// is read after the settle time. A test cannot set a `security.*`
/// attribute unprivileged: a chmod stands in for the change.
#[test]
fn an_xattr_change_read_before_it_lands_is_reported() {
    for op in [fim_op::SETXATTR, fim_op::REMOVEXATTR] {
        let fx = Fx::new("");
        let (mut w, dir, ka) = hooked(&fx);
        let a = fx.root.join("a");
        w.handle(change(op_in(dir, "a", op, ka)), fx.t0);
        w.tick(fx.t0);
        chmod(&a, 0o600);
        w.tick(fx.t0 + SETTLE);
        let evs = fx.events();
        let want = (
            a.to_str().unwrap(),
            FimOp::from_raw(op).unwrap(),
            FimVerdict::Finding,
        );
        assert_eq!(seen(&evs), [want], "{evs:#?}");
    }
}

/// Taken back within the settle time, an extended attribute's change is
/// reported all the same, and so is a chmod beside it. One that stays is
/// reported once.
#[test]
fn an_xattr_change_taken_back_at_once_is_reported() {
    for stays in [false, true] {
        let fx = Fx::new("");
        let (mut w, dir, ka) = hooked(&fx);
        let a = fx.root.join("a");
        let mode = hasher::lstat_meta(&a).unwrap().mode & 0o7777;
        chmod(&a, 0o4755); // stands in for the attribute
        w.handle(change(op_in(dir, "a", fim_op::SETXATTR, ka)), fx.t0);
        w.tick(fx.t0);
        let evs = fx.events();
        let want = (a.to_str().unwrap(), FimOp::Setxattr, FimVerdict::Finding);
        assert_eq!(seen(&evs), [want], "at once: {evs:#?}");
        if !stays {
            chmod(&a, mode);
        }
        w.tick(fx.t0 + POLL);
        w.tick(fx.t0 + SETTLE);
        w.tick(fx.t0 + SETTLE * 2);
        let evs = fx.events();
        assert_eq!(evs.len(), usize::from(!stays), "{stays}: {evs:#?}");
        assert_eq!(w.settler.len() + w.side.len(), 0);
    }

    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    let mode = hasher::lstat_meta(&a).unwrap().mode & 0o7777;
    w.handle(change(op_in(dir, "a", fim_op::SETXATTR, ka)), fx.t0);
    w.tick(fx.t0);
    for (i, m) in (1..).zip([0o4755, mode]) {
        chmod(&a, m);
        w.handle(change(chmod_in(dir, "a", ka, m)), fx.t0 + POLL * i);
        w.tick(fx.t0 + POLL * i);
        let evs = fx.events();
        assert_eq!(evs.len(), 1, "chmod {m:o}: {evs:#?}");
    }
}

/// A chown to the owner the file has already changes only what it drops:
/// the file's capabilities.
#[test]
fn a_chown_that_drops_capabilities_is_read_after_it_lands() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    let mut r = op_in(dir, "a", fim_op::SETATTR, ka);
    r.attr_mask = trueroot_common::attr_bit::UID | 1 << 14;
    r.uid = hasher::lstat_meta(&a).unwrap().uid;
    w.handle(change(r), fx.t0);
    w.tick(fx.t0);
    chmod(&a, 0o600); // stands in for the dropped capabilities
    w.tick(fx.t0 + SETTLE);
    let evs = fx.events();
    let want = (a.to_str().unwrap(), FimOp::Setattr, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
}

/// A scan that a loss asks for can also run before the operation is done.
#[test]
fn a_scan_right_after_a_loss_is_done_once_more() {
    let fx = Fx::new("");
    let (mut w, _, _) = hooked(&fx);
    let t = fx.t0 + RETRY * 2;
    w.handle(FimMsg::Lost(LossReason::RingDrop), t);
    w.tick(t);
    assert_eq!(w.status(t).scans, 2, "scanned at once");
    assert!(fx.events().is_empty());
    let a = fx.root.join("a");
    fs::remove_file(&a).unwrap();
    for i in 1..=4 {
        w.tick(t + RETRY * i);
    }
    let evs = fx.events();
    let want = (a.to_str().unwrap(), FimOp::Reconcile, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
    assert_eq!(w.status(t).scans, 3, "one more scan, not one after another");
}

/// Every operation above, refused after its hook ran: nothing is reported.
/// The wait cannot tell a refused operation from a slow one, so its end is
/// counted and followed by one scan.
#[test]
fn an_operation_that_never_lands_gives_no_event_and_one_scan() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let none = InodeKey { dev: 0, ino: 0 };
    for r in [
        op_in(dir, "a", fim_op::UNLINK, ka),
        link_in(dir, "a", "c", ka),
        op_in(dir, "m", fim_op::MKDIR, none),
        chmod_in(dir, "a", ka, 0o4755),
    ] {
        w.handle(change(r), fx.t0);
    }
    w.tick(fx.t0 + UNMADE_WAIT / 2);
    assert_eq!(w.unmade.len(), 4, "each may still land");
    let end = fx.t0 + UNMADE_WAIT;
    w.tick(end);
    assert!(w.unmade.is_empty(), "the wait has an end");
    let st = w.status(end);
    assert_eq!(st.lost.get("unfinished"), Some(&4));
    assert_eq!((st.state.as_str(), st.scans), ("dirty", 1));
    for s in 1..=200 {
        w.tick(end + Duration::from_secs(s));
    }
    let evs = fx.events();
    assert!(evs.is_empty(), "{evs:#?}");
    let st = w.status(end);
    assert_eq!((st.state.as_str(), st.scans), ("covered", 2));
}

/// Slower than the wait, and no other record names the file: the scan after
/// the wait reports it.
#[test]
fn an_operation_slower_than_the_wait_is_found_by_the_scan() {
    type Land = fn(&Path);
    let slow: [(&str, u8, Land); 3] = [
        ("a", fim_op::UNLINK, |r| {
            fs::remove_file(r.join("a")).unwrap()
        }),
        ("a", fim_op::SETATTR, |r| chmod(&r.join("a"), 0o4755)),
        ("c", fim_op::LINK, |r| {
            fs::hard_link(r.join("a"), r.join("c")).unwrap();
        }),
    ];
    for (name, op, land) in slow {
        let fx = Fx::new("");
        let (mut w, dir, ka) = hooked(&fx);
        let r = match op {
            fim_op::LINK => link_in(dir, "a", name, ka),
            fim_op::SETATTR => chmod_in(dir, name, ka, 0o4755),
            _ => op_in(dir, name, op, ka),
        };
        w.handle(change(r), fx.t0);
        w.tick(fx.t0 + UNMADE_WAIT);
        land(&fx.root);
        w.tick(fx.t0 + UNMADE_WAIT + LATE_SCAN);
        let evs = fx.events();
        let p = fx.root.join(name);
        let want = (p.to_str().unwrap(), FimOp::Reconcile, FimVerdict::Finding);
        assert_eq!(seen(&evs), [want], "{evs:#?}");
    }
}

/// However many operations fail, and for however long, the scans they cause
/// stay `LATE_SCAN` apart, and the last one is followed by one more.
#[test]
fn a_run_of_failing_operations_causes_few_scans() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    for s in 0..300 {
        let t = fx.t0 + Duration::from_secs(s);
        w.handle(change(link_in(dir, "a", &format!("c{s}"), ka)), t);
        w.tick(t);
    }
    let scans = w.status(fx.t0).scans - 1;
    assert!((4..=5).contains(&scans), "{scans}");
    for s in 300..600 {
        w.tick(fx.t0 + Duration::from_secs(s));
    }
    let st = w.status(fx.t0);
    assert!(st.scans - 1 <= scans + 2, "{}", st.scans);
    assert_eq!(st.state, "covered");
    assert!(fx.events().is_empty());
}

/// More waiting records than fit: the change is counted, and a scan late
/// enough for the operation to be done finds it.
#[test]
fn with_the_wait_list_full_an_early_operation_is_still_found() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let t = fx.t0 + RETRY * 2;
    let none = InodeKey { dev: 0, ino: 0 };
    for i in 0..UNMADE_CAP {
        w.handle(
            change(op_in(dir, &format!("p{i}"), fim_op::CREATE, none)),
            t,
        );
    }
    assert_eq!(w.unmade.len(), UNMADE_CAP);
    w.handle(change(chmod_in(dir, "a", ka, 0o4755)), t);
    assert_eq!(w.unmade.len(), UNMADE_CAP);
    assert_eq!(w.status(t).lost.get("unfinished"), Some(&1));
    w.tick(t);
    assert_eq!(w.status(t).state, "dirty");
    let a = fx.root.join("a");
    chmod(&a, 0o4755);
    w.tick(t + LATE_SCAN);
    let evs = fx.events();
    let want = (a.to_str().unwrap(), FimOp::Reconcile, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
}

/// The inode number is free once the file is gone, and a new file under the
/// same name can take it: the old name then still looks like the old file.
/// The create's record says the unlink is over, and the new file is read.
#[test]
fn an_unlink_and_a_create_that_reuses_the_inode_are_decided_at_once() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    w.handle(change(op_in(dir, "a", fim_op::UNLINK, ka)), fx.t0);
    assert_eq!(w.unmade.len(), 1);
    fs::write(&a, "another file").unwrap(); // the same inode, as if reused
    let none = InodeKey { dev: 0, ino: 0 };
    w.handle(change(op_in(dir, "a", fim_op::CREATE, none)), fx.t0);
    assert!(w.unmade.is_empty());
    w.tick(fx.t0);
    let evs = fx.events();
    let want = (a.to_str().unwrap(), FimOp::Create, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
    assert!(w.status(fx.t0).lost.is_empty());
}

#[test]
fn an_unlink_and_a_new_file_both_early_report_the_new_file() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    let keep = fs::File::open(&a).unwrap(); // the number is not reused
    w.handle(change(op_in(dir, "a", fim_op::UNLINK, ka)), fx.t0);
    fs::remove_file(&a).unwrap();
    let none = InodeKey { dev: 0, ino: 0 };
    w.handle(change(op_in(dir, "a", fim_op::CREATE, none)), fx.t0);
    fs::write(&a, "another file").unwrap();
    w.tick(fx.t0);
    drop(keep);
    let evs = fx.events();
    assert_eq!(evs.last().map(path_of), a.to_str(), "{evs:#?}");
    let last = evs.last().unwrap().file.as_ref().unwrap();
    assert_eq!(last.size, Some(12), "what is there now");
    assert!(w.unmade.is_empty() && w.status(fx.t0).lost.is_empty());
}

/// An operation that a later record ends is still its writer's: what the
/// package manager does to the same inode next does not vouch for it.
#[test]
fn an_operation_a_later_record_ends_keeps_its_writer() {
    let (txn, who) = pkg_manager();
    // Another process's link, moved over `a` by the package manager.
    let fx = Fx::new("");
    let (mut w, dir, _) = hooked(&fx);
    let (a, new) = (fx.root.join("a"), fx.root.join("a.new"));
    let src = fx.cfg.state_dir.join("src");
    fs::write(&src, "planted").unwrap();
    let k = hasher::lstat_meta(&src).unwrap().key;
    let mut link = link_in(dir, "src", "a.new", k);
    link.parent = hasher::lstat_meta(&fx.cfg.state_dir).unwrap().key;
    fs::hard_link(&src, &new).unwrap();
    fs::rename(&new, &a).unwrap();
    w.handle(written_by(link, &someone()), fx.t0);
    assert_eq!(w.unmade.len(), 1);
    w.handle(written_by(rename_in(dir, "a.new", "a", k), &who), fx.t0);
    w.handle(FimMsg::Exit(txn.clone()), fx.t0);
    w.tick(fx.t0);
    let evs = fx.events();
    let verdicts: Vec<_> = of(&evs, &a).iter().map(|e| fim_of(e).verdict).collect();
    assert_eq!(verdicts, [FimVerdict::Finding], "link: {evs:#?}");

    // Another process's unlink of `a`, whose number a new `a` gets.
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    fs::write(&a, "another file").unwrap(); // the same inode, as if reused
    let unlink = op_in(dir, "a", fim_op::UNLINK, ka);
    w.handle(written_by(unlink, &someone()), fx.t0);
    assert_eq!(w.unmade.len(), 1);
    w.handle(written_by(create_in(dir, "a", fim_op::CREATE), &who), fx.t0);
    w.handle(FimMsg::Exit(txn), fx.t0);
    w.tick(fx.t0);
    let evs = fx.events();
    let verdicts: Vec<_> = of(&evs, &a).iter().map(|e| fim_of(e).verdict).collect();
    assert_eq!(verdicts, [FimVerdict::Finding], "unlink: {evs:#?}");
}

/// The record of a create names no inode; that of the rename which ends its
/// wait does. A package manager's own create stays accepted.
#[test]
fn a_create_that_a_rename_ends_keeps_its_writer() {
    for (own, want) in [
        (false, FimVerdict::Finding),
        (true, FimVerdict::AcceptedGenerated),
    ] {
        let fx = Fx::new("");
        let (mut w, dir, _) = hooked(&fx);
        let (a, new) = (fx.root.join("a"), fx.root.join("a.new"));
        let (txn, who) = pkg_manager();
        std::os::unix::fs::symlink("b", &new).unwrap();
        let k = hasher::lstat_meta(&new).unwrap().key;
        fs::rename(&new, &a).unwrap();
        let maker = if own { who.clone() } else { someone() };
        let r = create_in(dir, "a.new", fim_op::SYMLINK);
        w.handle(written_by(r, &maker), fx.t0);
        assert_eq!(w.unmade.len(), 1);
        w.handle(written_by(rename_in(dir, "a.new", "a", k), &who), fx.t0);
        w.handle(FimMsg::Exit(txn), fx.t0);
        w.tick(fx.t0);
        let evs = fx.events();
        let got = seen(&evs);
        assert_eq!(
            got,
            [(a.to_str().unwrap(), FimOp::Rename, want)],
            "{evs:#?}"
        );
        assert!(w.status(fx.t0).lost.is_empty());
    }
}

/// Two mode changes, both done before the first record is read: the first
/// one's mode is never seen, and the second record says it is over.
#[test]
fn two_quick_chmods_are_one_change_and_no_loss() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    chmod(&a, 0o4755);
    w.handle(change(chmod_in(dir, "a", ka, 0o600)), fx.t0);
    w.handle(change(chmod_in(dir, "a", ka, 0o4755)), fx.t0);
    assert!(w.unmade.is_empty());
    w.tick(fx.t0 + UNMADE_WAIT);
    let evs = fx.events();
    let want = (a.to_str().unwrap(), FimOp::Setattr, FimVerdict::Finding);
    assert_eq!(seen(&evs), [want], "{evs:#?}");
    assert!(w.status(fx.t0).lost.is_empty());
}

/// A directory that holds something cannot be removed (package managers try
/// that often), and an exchange is two rename records before one operation.
#[test]
fn a_refused_rmdir_does_not_wait_and_an_exchange_does() {
    let fx = Fx::new("");
    fs::create_dir(fx.root.join("d")).unwrap();
    fx.put("d/x", "x");
    let (mut w, dir, ka) = hooked(&fx);
    let kd = w.index.key_of(&fx.root.join("d")).unwrap();
    w.handle(change(op_in(dir, "d", fim_op::RMDIR, kd)), fx.t0);
    assert!(w.unmade.is_empty());
    let kb = w.index.key_of(&fx.root.join("b")).unwrap();
    w.handle(change(rename_in(dir, "b", "a", kb)), fx.t0);
    w.handle(change(rename_in(dir, "a", "b", ka)), fx.t0);
    assert_eq!(w.unmade.len(), 2);
    w.tick(fx.t0);
    assert!(fx.events().is_empty() && w.status(fx.t0).lost.is_empty());
}

/// What asks for nothing new, or names a hard link that is not watched,
/// has nothing to wait for.
#[test]
fn an_operation_with_no_visible_change_does_not_wait() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let a = fx.root.join("a");
    let mode = hasher::lstat_meta(&a).unwrap().mode;
    let mut touch = op_in(dir, "a", fim_op::SETATTR, ka);
    touch.attr_mask = 1 << 5; // ATTR_MTIME
    let mut other = op_in(dir, "other", fim_op::UNLINK, ka);
    other.parent = InodeKey { dev: 9, ino: 9 };
    for r in [chmod_in(dir, "a", ka, mode), touch, other] {
        w.handle(change(r), fx.t0);
        assert!(w.unmade.is_empty(), "op {}", r.op);
    }
    w.tick(fx.t0);
    assert!(fx.events().is_empty() && w.status(fx.t0).lost.is_empty());
}

/// The package manager exits while its record waits: once the operation is
/// done it is judged, not held for an exit that has been.
#[test]
fn a_record_that_outwaits_its_writers_exit_is_not_held() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let mut r = chmod_in(dir, "a", ka, 0o4755);
    r.hdr.start_ns = 1234;
    let (txn, who) = pkg_manager();
    let msg = FimMsg::Change {
        raw: Box::new(r),
        writer: Some(Box::new(who)),
    };
    w.handle(msg, fx.t0);
    w.handle(FimMsg::Exit(txn.clone()), fx.t0);
    let a = fx.root.join("a");
    chmod(&a, 0o4755);
    w.tick(fx.t0 + POLL);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(&evs[0]).txn.as_deref(), Some(txn.as_str()));
}

/// How dpkg replaces a file, read after it is all done: no record waits.
#[test]
fn a_package_upgrade_read_late_leaves_nothing_waiting() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = hooked(&fx);
    let none = InodeKey { dev: 0, ino: 0 };
    for n in 0..UNMADE_CAP + 10 {
        let new = fx.put("a.dpkg-new", &format!("version {n}"));
        let old = w.index.key_of(&fx.root.join("a")).unwrap_or(ka);
        let k = hasher::lstat_meta(&new).unwrap().key;
        chmod(&new, 0o755);
        fs::rename(&new, fx.root.join("a")).unwrap();
        for r in [
            op_in(dir, "a.dpkg-new", fim_op::CREATE, none),
            op_in(dir, "a.dpkg-new", fim_op::OPEN_WRITE, k),
            op_in(dir, "a.dpkg-new", fim_op::CLOSE_WRITE, k),
            chmod_in(dir, "a.dpkg-new", k, 0o755),
            link_in(dir, "a", "a.dpkg-tmp", old),
            rename_in(dir, "a.dpkg-new", "a", k),
            op_in(dir, "a.dpkg-tmp", fim_op::UNLINK, old),
        ] {
            w.handle(change(r), fx.t0);
        }
        assert!(w.unmade.is_empty(), "{n}: {}", w.unmade.len());
    }
    let st = w.status(fx.t0);
    assert_eq!((st.scans, st.lost.len()), (1, 0));
}

/// The unlink of `a`, the chmod of `a` and the link of `a` to `c`: the
/// record, the operation and the name it changes.
type Slow = (RawFileChange, fn(&Path), &'static str);

fn slow_ones(dir: InodeKey, ka: InodeKey) -> [Slow; 3] {
    [
        (
            op_in(dir, "a", fim_op::UNLINK, ka),
            |r| fs::remove_file(r.join("a")).unwrap(),
            "a",
        ),
        (
            chmod_in(dir, "a", ka, 0o4755),
            |r| chmod(&r.join("a"), 0o4755),
            "a",
        ),
        (
            link_in(dir, "a", "c", ka),
            |r| fs::hard_link(r.join("a"), r.join("c")).unwrap(),
            "c",
        ),
    ]
}

/// As for a rename: what a package manager's slow operation changed is
/// judged at the exit and with its writer, whether or not there was room to
/// wait and whether the late scan comes before the exit or after it.
#[test]
fn a_package_managers_slow_operation_is_judged_with_its_writer() {
    for (i, room, scan_first) in (0..3).flat_map(|i| {
        [(true, false), (true, true), (false, false), (false, true)].map(|(r, s)| (i, r, s))
    }) {
        let fx = Fx::new("");
        let (mut w, dir, ka) = hooked(&fx);
        let (r, land, name) = slow_ones(dir, ka)[i];
        let case = format!("op {} {room} {scan_first}", r.op);
        let (txn, who) = pkg_manager();
        if !room {
            for i in 0..UNMADE_CAP {
                let c = create_in(dir, &format!("p{i}"), fim_op::CREATE);
                w.handle(change(c), fx.t0);
            }
        }
        w.handle(written_by(r, &who), fx.t0);
        let ended = fx.t0 + UNMADE_WAIT;
        w.tick(ended);
        land(&fx.root);
        w.tick(ended + POLL);
        if scan_first {
            w.tick(ended + LATE_SCAN);
            assert_eq!(w.status(ended).scans, 2, "{case}");
            let evs = fx.events();
            assert!(evs.is_empty(), "{case}: the transaction is open: {evs:#?}");
        }
        w.handle(FimMsg::Exit(txn.clone()), ended + LATE_SCAN);
        w.tick(ended + LATE_SCAN + POLL);
        w.tick(ended + LATE_SCAN * 3);
        let evs = fx.events();
        let p = fx.root.join(name);
        let want = (
            p.to_str().unwrap(),
            FimOp::from_raw(r.op).unwrap(),
            FimVerdict::AcceptedGenerated,
        );
        assert_eq!(seen(&evs), [want], "{case}: {evs:#?}");
        assert_eq!(evs[0].process.as_ref().unwrap().entity_id, txn, "{case}");
    }
}

/// One that failed is not held for an exit that has already come.
#[test]
fn a_failed_operation_is_not_held_after_its_package_managers_exit() {
    for i in 0..3 {
        let fx = Fx::new("");
        let (mut w, dir, ka) = hooked(&fx);
        let (r, ..) = slow_ones(dir, ka)[i];
        let (txn, who) = pkg_manager();
        w.handle(written_by(r, &who), fx.t0);
        w.handle(FimMsg::Exit(txn), fx.t0);
        w.tick(fx.t0 + UNMADE_WAIT);
        w.tick(fx.t0 + UNMADE_WAIT + LATE_SCAN);
        assert_eq!(w.status(fx.t0).hash_backlog, 0, "op {}", r.op);
        let evs = fx.events();
        assert!(evs.is_empty(), "{evs:#?}");
    }
}

/// A package manager removed a file and still runs: its transaction does
/// not vouch for what another process's slow link or symlink puts there.
#[test]
fn a_slow_link_over_a_held_name_is_not_accepted_with_it() {
    for (symlink, scan_first) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("{symlink} {scan_first}");
        let fx = Fx::new("");
        let (mut w, dir, ka) = hooked(&fx);
        let a = fx.root.join("a");
        let src = fx.cfg.state_dir.join("src");
        fs::write(&src, "planted").unwrap();
        let (txn, who) = pkg_manager();
        fs::remove_file(&a).unwrap();
        w.handle(written_by(op_in(dir, "a", fim_op::UNLINK, ka), &who), fx.t0);
        let r = if symlink {
            create_in(dir, "a", fim_op::SYMLINK)
        } else {
            let mut r = link_in(dir, "src", "a", hasher::lstat_meta(&src).unwrap().key);
            r.parent = hasher::lstat_meta(&fx.cfg.state_dir).unwrap().key;
            r
        };
        w.handle(written_by(r, &someone()), fx.t0);
        let ended = fx.t0 + UNMADE_WAIT;
        w.tick(ended);
        // The end of the link's wait can report the removed file already.
        fx.events();
        if symlink {
            std::os::unix::fs::symlink(&src, &a).unwrap();
        } else {
            fs::hard_link(&src, &a).unwrap();
        }
        let exit = if scan_first { LATE_SCAN * 2 } else { RETRY };
        for s in 1..=180 {
            let now = ended + Duration::from_secs(1) * s;
            if now == ended + exit {
                w.handle(FimMsg::Exit(txn.clone()), now);
            }
            w.tick(now);
        }
        let evs = fx.events();
        let want = (a.to_str().unwrap(), FimOp::Reconcile, FimVerdict::Finding);
        assert_eq!(seen(&evs), [want], "{case}: {evs:#?}");
    }
}

/// The same when the new file gets the inode number the package manager's
/// removal set free: the number does not make it the package manager's.
#[test]
fn a_slow_create_that_reuses_a_held_inode_is_not_accepted_with_it() {
    for scan_first in [false, true] {
        let fx = Fx::new("");
        let (mut w, dir, ka) = hooked(&fx);
        let a = fx.root.join("a");
        // Moved out of sight, so that the same inode can come back.
        let gone = fx.cfg.state_dir.join("gone");
        let (txn, who) = pkg_manager();
        fs::rename(&a, &gone).unwrap();
        w.handle(written_by(op_in(dir, "a", fim_op::UNLINK, ka), &who), fx.t0);
        let r = create_in(dir, "a", fim_op::CREATE);
        w.handle(written_by(r, &someone()), fx.t0);
        let ended = fx.t0 + UNMADE_WAIT;
        w.tick(ended);
        // The end of the create's wait can report the removed file already.
        fx.events();
        fs::write(&gone, "planted").unwrap();
        fs::rename(&gone, &a).unwrap();
        assert_eq!(hasher::lstat_meta(&a).unwrap().key, ka);
        let exit = if scan_first { LATE_SCAN * 2 } else { RETRY };
        for s in 1..=180 {
            let now = ended + Duration::from_secs(1) * s;
            if now == ended + exit {
                w.handle(FimMsg::Exit(txn.clone()), now);
            }
            w.tick(now);
        }
        let evs = fx.events();
        let want = (a.to_str().unwrap(), FimOp::Reconcile, FimVerdict::Finding);
        assert_eq!(seen(&evs), [want], "{scan_first}: {evs:#?}");
    }
}

/// A create's record has no inode to hold, so a later record of the package
/// manager has to name what was slow to appear: it is then its own change.
#[test]
fn a_package_managers_slow_symlink_is_accepted_when_it_names_it_again() {
    let fx = Fx::new("");
    let (mut w, dir, _) = hooked(&fx);
    let l = fx.root.join("l");
    let (txn, who) = pkg_manager();
    w.handle(
        written_by(create_in(dir, "l", fim_op::SYMLINK), &who),
        fx.t0,
    );
    let ended = fx.t0 + UNMADE_WAIT;
    w.tick(ended);
    std::os::unix::fs::symlink("b", &l).unwrap();
    let mut chown = op_in(
        dir,
        "l",
        fim_op::SETATTR,
        hasher::lstat_meta(&l).unwrap().key,
    );
    chown.attr_mask = trueroot_common::attr_bit::UID;
    chown.uid = hasher::lstat_meta(&l).unwrap().uid;
    w.handle(written_by(chown, &who), ended);
    w.handle(FimMsg::Exit(txn), ended + RETRY);
    w.tick(ended + RETRY);
    w.tick(ended + LATE_SCAN);
    let evs = fx.events();
    let want = (
        l.to_str().unwrap(),
        FimOp::Setattr,
        FimVerdict::AcceptedGenerated,
    );
    assert_eq!(seen(&evs), [want], "{evs:#?}");
}

/// [`hooked`], with a directory `t` that holds `c`, and the key of `t`.
fn with_dir(fx: &Fx) -> (Worker, InodeKey, InodeKey) {
    fs::create_dir(fx.root.join("t")).unwrap();
    fx.put("t/c", "three");
    let (w, _, ka) = hooked(fx);
    let t = w.index.key_of(&fx.root.join("t")).unwrap();
    (w, t, ka)
}

/// A record of `x`, made in a directory below `watch` that nothing knows.
fn unknown_in(watch: InodeKey, op: u8) -> FimMsg {
    let mut r = op_in(InodeKey { dev: 9, ino: 9 }, "x", op, NO_INODE);
    r.watch = watch;
    change(r)
}

/// How each finding for `path` came out: its rule, and whether it names a
/// process.
fn told(evs: &[Event], path: &Path) -> Vec<(String, bool)> {
    evs.iter()
        .filter(|e| Path::new(path_of(e)) == path)
        .map(|e| (rule_of(e).unwrap_or("none").to_owned(), e.process.is_some()))
        .collect()
}

fn ticks(w: &mut Worker, t: Instant) {
    for x in [Duration::ZERO, SETTLE, RETRY, RETRY * 2, RETRY * 3] {
        w.tick(t + x);
    }
}

/// A short-lived directory in one watched directory asks for a scan of that
/// one: a change settling in another keeps the name of who made it.
#[test]
fn an_unresolved_record_scans_only_the_directory_it_was_in() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    let a = fx.put("a", "one, edited");
    w.handle(written_by(raw(fim_op::CLOSE_WRITE, ka), &someone()), t);
    // Changes in `t` that no record tells of.
    let c = fx.put("t/c", "three, edited");
    let n = fx.put("t/n", "new");
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    ticks(&mut w, t);
    let evs = fx.events();
    let named = [("fim.unexpected_change".to_owned(), true)];
    let unnamed = [("fim.offline_change".to_owned(), false)];
    assert_eq!(told(&evs, &a), named, "{evs:#?}");
    assert_eq!(told(&evs, &c), unnamed, "{evs:#?}");
    assert_eq!(told(&evs, &n), unnamed, "{evs:#?}");
    let st = w.status(t);
    assert_eq!(st.lost.get("unresolved"), Some(&1));
    assert_eq!((st.dirty_roots, st.scans), (0, 3), "one scan and one more");
}

/// What the record was about may be done only after the first scan.
#[test]
fn the_directory_of_an_unresolved_record_is_scanned_once_more() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    w.tick(t);
    assert_eq!(w.status(t).scans, 2);
    let n = fx.put("t/n", "new");
    w.tick(t + RETRY);
    let evs = fx.events();
    assert_eq!(told(&evs, &n).len(), 1, "{evs:#?}");
}

/// Everything is scanned when the record does not say where it was, when
/// something else asks for a scan too, and after a restart.
#[test]
fn an_unresolved_record_without_one_directory_scans_everything() {
    let hows = [
        "no key", "a rename", "a link", "a file", "a loss", "too late", "restart",
    ];
    for how in hows {
        let fx = Fx::new("");
        let (mut w, dir, ka) = with_dir(&fx);
        let t = fx.t0 + RETRY * 2;
        let b = fx.put("b", "two, edited");
        let (key, op) = match how {
            "no key" => (NO_INODE, fim_op::CREATE),
            "a rename" => (dir, fim_op::RENAME),
            "a link" => (dir, fim_op::LINK),
            "a file" => (ka, fim_op::CREATE),
            _ => (dir, fim_op::CREATE),
        };
        w.handle(unknown_in(key, op), t);
        match how {
            "a loss" => {
                w.handle(FimMsg::Lost(LossReason::RingDrop), t);
            }
            // The directory at that name is another one by the scan, and the
            // one it was is not watched any more.
            "too late" => {
                fs::rename(fx.root.join("t"), fx.root.with_file_name("u")).unwrap();
                fs::create_dir(fx.root.join("t")).unwrap();
            }
            "restart" => {
                drop(w);
                w = fx.worker(Capture::Hooks);
                w.start(t);
            }
            _ => {}
        }
        w.tick(t);
        let evs = fx.events();
        assert_eq!(told(&evs, &b).len(), 1, "{how}: {evs:#?}");
    }
}

/// The directory the record was in is moved to another watched one, with
/// what no record names in it. The move may be read before the scan or after,
/// and long after when the scan took long.
#[test]
fn a_directory_moved_away_from_an_unresolved_record_is_scanned() {
    for how in ["before", "after", "long after"] {
        let fx = Fx::new("");
        fs::create_dir(fx.root.join("v")).unwrap();
        let (mut w, dir, _) = with_dir(&fx);
        let v = w.index.key_of(&fx.root.join("v")).unwrap();
        let mut t = fx.t0 + RETRY * 2;
        let (from, to) = (fx.root.join("t/n"), fx.root.join("v/n"));
        fs::create_dir(&from).unwrap();
        fx.put("t/n/x", "new");
        let moved = hasher::lstat_meta(&from).unwrap().key;
        fs::rename(&from, &to).unwrap();

        w.handle(unknown_in(dir, fim_op::CREATE), t);
        if how != "before" {
            w.tick(t);
        }
        if how == "long after" {
            // The one more scan is over too.
            w.tick(t + RETRY);
            t += LATE_SCAN * 2;
        }
        let mut r = op_in(dir, "n", fim_op::RENAME, moved);
        r.new_parent = v;
        r.new_name[..1].copy_from_slice(b"n");
        r.watch = dir;
        w.handle(change(r), t);
        ticks(&mut w, t);
        let evs = fx.events();
        assert_eq!(told(&evs, &to.join("x")).len(), 1, "{how}: {evs:#?}");
    }
}

/// Outside that directory nothing differs from no loss at all: a package
/// manager's change is accepted, and so is what it writes meanwhile.
#[test]
fn an_unresolved_record_elsewhere_leaves_a_package_managers_change_accepted() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    let (txn, who) = pkg_manager();
    let a = fx.put("a", "one, upgraded");
    w.handle(written_by(raw(fim_op::CLOSE_WRITE, ka), &who), t);
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    w.tick(t);
    w.handle(FimMsg::Exit(txn), t + SETTLE);
    ticks(&mut w, t + SETTLE);
    let evs = fx.events();
    let want = (
        a.to_str().unwrap(),
        FimOp::CloseWrite,
        FimVerdict::AcceptedGenerated,
    );
    assert_eq!(seen(&evs), [want], "{evs:#?}");
}

/// The scan a minute after a record that was not done covers everything, also
/// when it falls together with an unresolved record.
#[test]
fn a_due_late_scan_is_not_narrowed_by_an_unresolved_record() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    let b = fx.put("b", "two, edited");
    w.late = Some((t, fx.t0));
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    w.tick(t);
    let evs = fx.events();
    assert_eq!(told(&evs, &b).len(), 1, "{evs:#?}");
}

/// A scan of one directory is not the scan of everything that the interval
/// asks for, nor one that the status may show as such.
#[test]
fn a_scan_of_one_directory_does_not_count_as_one_of_everything() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    w.opts.capture = Capture::ScanOnly;
    w.last_reconcile = None;
    let interval = Duration::from_secs(fx.cfg.fim_rescan_interval_s);
    let b = fx.put("b", "two, edited");
    let t = fx.t0 + interval / 2;
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    ticks(&mut w, t);
    assert_eq!(told(&fx.events(), &b), []);
    assert_eq!(w.status(t).last_reconcile, None);
    w.tick(fx.t0 + interval);
    let evs = fx.events();
    assert_eq!(told(&evs, &b).len(), 1, "{evs:#?}");
    assert!(w.status(t).last_reconcile.is_some());
}

/// What a new baseline takes in is everything, also when the first scan after
/// it is one that an unresolved record asks for.
#[test]
fn an_unresolved_record_does_not_narrow_an_adoption() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    let n = fx.put("n", "new");
    w.adopt_after_rebuild = true;
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    ticks(&mut w, t);
    w.scan(None, false, false).unwrap();
    let evs = fx.events();
    assert_eq!(told(&evs, &n), [], "adopted, not a finding: {evs:#?}");
}

/// A clock whose time since boot is set by hand.
struct BootClock(std::sync::atomic::AtomicU64);

impl Clock for BootClock {
    fn now_utc(&self) -> Timestamp {
        "2026-12-01T12:00:00Z".parse().unwrap()
    }

    fn boot_ns(&self) -> Option<u64> {
        Some(self.0.load(Ordering::Relaxed))
    }
}

/// Only a move made before the scan of one directory was over can have taken
/// something out of it unseen, whenever its record is read. The directory can
/// be gone from where it was moved to by then.
#[test]
fn a_move_made_after_the_scan_of_one_directory_scans_nothing() {
    for (made, gone, scans) in [(99, false, 4), (99, true, 4), (101, false, 3)] {
        let fx = Fx::new("");
        let (mut w, dir, _) = with_dir(&fx);
        w.clock = Arc::new(BootClock(100.into()));
        let t = fx.t0 + RETRY * 2;
        w.handle(unknown_in(dir, fim_op::CREATE), t);
        w.tick(t);
        w.tick(t + RETRY);
        assert_eq!(w.status(t).scans, 3);
        fs::create_dir(fx.root.join("n")).unwrap();
        let moved = hasher::lstat_meta(&fx.root.join("n")).unwrap().key;
        let mut r = op_in(dir, "n", fim_op::RENAME, moved);
        r.new_parent = w.index.key_of(&fx.root).unwrap();
        r.new_name[..1].copy_from_slice(b"n");
        r.hdr.ts_boot_ns = made;
        if gone {
            fs::remove_dir(fx.root.join("n")).unwrap();
        }
        w.handle(change(r), t + LATE_SCAN * 2);
        w.tick(t + LATE_SCAN * 2);
        assert_eq!(w.status(t).scans, scans, "{made} {gone}");
    }
}

/// What the record's object is by another name is judged wherever that is,
/// also when the index has forgotten the object.
#[test]
fn an_unresolved_write_through_a_hard_link_is_found_elsewhere() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    let (a, b) = (fx.put("a", "one, edited"), fx.put("b", "two, edited"));
    w.index.remove(ka);
    let FimMsg::Change { mut raw, .. } = unknown_in(dir, fim_op::CLOSE_WRITE) else {
        unreachable!()
    };
    raw.object = ka;
    w.handle(change(*raw), t);
    ticks(&mut w, t);
    let evs = fx.events();
    assert_eq!(told(&evs, &a).len(), 1, "{evs:#?}");
    assert_eq!(told(&evs, &b), [], "{evs:#?}");
}

/// Only so many objects are looked for: with more, everything is scanned.
#[test]
fn many_unresolved_objects_scan_everything() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    let b = fx.put("b", "two, edited");
    for ino in 0..=UNRESOLVED_CAP as u64 {
        let mut r = op_in(InodeKey { dev: 9, ino: 9 }, "x", fim_op::CLOSE_WRITE, dir);
        r.object = InodeKey { dev: 8, ino };
        r.watch = dir;
        w.handle(change(r), t);
    }
    w.tick(t);
    let evs = fx.events();
    assert_eq!(told(&evs, &b).len(), 1, "{evs:#?}");
}

/// The directory of the record is found by what it is, not by its name.
#[test]
fn a_directory_renamed_before_its_scan_is_scanned_under_its_new_name() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    fs::rename(fx.root.join("t"), fx.root.join("u")).unwrap();
    let n = fx.put("u/n", "new");
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    w.tick(t);
    let evs = fx.events();
    assert_eq!(told(&evs, &n).len(), 1, "{evs:#?}");
}

/// A directory can be watched by two paths: each set judges its own.
#[test]
fn a_directory_with_two_paths_is_scanned_by_both() {
    let fx = Fx::new("");
    let top = fx.root.parent().unwrap().to_owned();
    fs::create_dir_all(top.join("real/x/n")).unwrap();
    std::os::unix::fs::symlink("real", top.join("lnk")).unwrap();
    let set = |id: &str, dir: &str, more: &str| {
        let p = top.join(dir);
        format!(
            "[[set]]\nid = \"{id}\"\npaths = [\"{}\"]\nrecursive = true\n{more}\n",
            p.display()
        )
    };
    let sets = set("a", "lnk/x", "") + &set("b", "real/x", "judge = \"record\"");
    fs::write(
        fx.cfg.fim_dir().join(watch::ACTIVE),
        format!("version = 1\n{sets}"),
    )
    .unwrap();
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let t = fx.t0 + RETRY * 2;
    fs::write(top.join("real/x/n/f"), "new").unwrap();
    let key = hasher::lstat_meta(&top.join("real/x")).unwrap().key;
    w.handle(unknown_in(key, fim_op::CREATE), t);
    ticks(&mut w, t);
    let evs = fx.events();
    let want = [("fim.offline_change".to_owned(), false)];
    assert_eq!(told(&evs, &top.join("lnk/x/n/f")), want, "{evs:#?}");
    assert_eq!(told(&evs, &top.join("real/x/n/f")).len(), 1, "{evs:#?}");
}

/// A scan the user asks for between the record and the end of what it is
/// about does not stand in for the one more scan.
#[test]
fn a_requested_scan_does_not_cancel_the_one_after_an_unresolved_record() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    w.scan(None, false, false).unwrap();
    let n = fx.put("t/n", "new");
    ticks(&mut w, t);
    let evs = fx.events();
    assert_eq!(told(&evs, &n).len(), 1, "{evs:#?}");
}

/// While the baseline is broken every scan counts what is held.
#[test]
fn an_unresolved_record_keeps_the_count_of_what_a_broken_baseline_holds() {
    let fx = Fx::new("");
    drop(with_dir(&fx));
    let not = ["head", watch::ACTIVE, "dirty.json", "journal.jsonl"];
    let segment = fs::read_dir(fx.cfg.fim_dir())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_file() && !not.iter().any(|n| p.ends_with(n)))
        .expect("a baseline segment");
    let mut bytes = fs::read(&segment).unwrap();
    // Only the last line: the rest is still known.
    let at = bytes.len() - 3;
    bytes[at] ^= 1;
    fs::write(&segment, bytes).unwrap();
    fx.put("n", "new");
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    let t = fx.t0 + RETRY * 2;
    let st = w.status(t);
    assert!(!st.baseline_ok && st.held >= 1, "{st:?}");
    let dir = w.index.key_of(&fx.root.join("t")).unwrap();
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    w.tick(t);
    assert_eq!(w.status(t).held, st.held);
}

/// Has the set `a` watch `a` and the set `b` watch `b`, both below the
/// directory that is returned.
fn two_sets(fx: &Fx, a: &str, b: &str) -> PathBuf {
    let top = fx.root.parent().unwrap().to_owned();
    let set = |id: &str, dir: &str| {
        let p = top.join(dir);
        format!(
            "[[set]]\nid = \"{id}\"\npaths = [\"{}\"]\nrecursive = true\n",
            p.display()
        )
    };
    let sets = set("a", a) + &set("b", b);
    let file = fx.cfg.fim_dir().join(watch::ACTIVE);
    fs::write(file, format!("version = 1\n{sets}")).unwrap();
    top
}

/// A directory above the watched one is renamed: no record tells of that, and
/// what was there has to be reported gone, whichever scan sees it first.
#[test]
fn a_watched_directory_that_is_gone_unseen_has_everything_scanned() {
    let hows = [
        "a record in it",
        "another in its place",
        "a scan of another directory first",
        "a scan of another set first",
    ];
    for how in hows {
        let fx = Fx::new("");
        let top = two_sets(&fx, "app*/conf", "w");
        fs::create_dir_all(top.join("app1/conf")).unwrap();
        fs::write(top.join("app1/conf/f"), "one").unwrap();
        let mut w = fx.worker(Capture::Hooks);
        w.start(fx.t0);
        fx.events();
        let conf = w.index.key_of(&top.join("app1/conf")).unwrap();
        let mut t = fx.t0 + RETRY * 2;
        fs::rename(top.join("app1"), top.join("app2")).unwrap();
        match how {
            "another in its place" => fs::create_dir_all(top.join("app1/conf")).unwrap(),
            "a scan of another directory first" => {
                let other = w.index.key_of(&fx.root).unwrap();
                w.handle(unknown_in(other, fim_op::CREATE), t);
                ticks(&mut w, t);
                t += RETRY * 4;
            }
            "a scan of another set first" => {
                let b = w.watch.index_of("b");
                w.scan(b, true, false).unwrap();
            }
            _ => {}
        }
        w.handle(unknown_in(conf, fim_op::CREATE), t);
        ticks(&mut w, t);
        let evs = fx.events();
        for f in ["app1/conf/f", "app2/conf/f"] {
            assert_eq!(told(&evs, &top.join(f)).len(), 1, "{how}, {f}: {evs:#?}");
        }
    }
}

/// While scans fail, what the records were about is not forgotten: the next
/// that succeeds covers everything.
#[test]
fn a_failed_scan_after_an_unresolved_record_has_everything_scanned() {
    let fx = Fx::new("");
    let (mut w, dir, ka) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    let many = fx.root.join("many");
    fs::create_dir(&many).unwrap();
    for n in 0..=watch::CAP_FILES {
        fs::write(many.join(n.to_string()), "").unwrap();
    }
    let a = fx.put("a", "one, edited");
    w.index.remove(ka);
    let mut r = op_in(InodeKey { dev: 9, ino: 9 }, "x", fim_op::CLOSE_WRITE, ka);
    r.watch = dir;
    w.handle(change(r), t);
    w.tick(t);
    w.tick(t + RETRY);
    assert_eq!(told(&fx.events(), &a), [], "the scans failed");
    fs::remove_dir_all(&many).unwrap();
    w.handle(unknown_in(dir, fim_op::CREATE), t + RETRY * 2);
    ticks(&mut w, t + RETRY * 2);
    let evs = fx.events();
    assert_eq!(told(&evs, &a).len(), 1, "{evs:#?}");
}

/// A create that ran while its directory was being moved is recorded after
/// the move, below the directory it was moved out of. Neither a move of a
/// file nor one that is long over has everything scanned.
#[test]
fn an_unresolved_record_right_after_a_directory_moved_scans_everything() {
    const SEC: u64 = 1_000_000_000;
    for (what, after, found) in [("dir", 0, 1), ("dir", 2 * SEC, 0), ("file", 0, 0)] {
        let fx = Fx::new("");
        fs::create_dir(fx.root.join("v")).unwrap();
        let (mut w, dir, _) = with_dir(&fx);
        let v = w.index.key_of(&fx.root.join("v")).unwrap();
        let t = fx.t0 + RETRY * 2;
        let (from, to) = (fx.root.join("t/n"), fx.root.join("v/n"));
        if what == "dir" {
            fs::create_dir(&from).unwrap();
        } else {
            fs::write(&from, "new").unwrap();
        }
        let b = fx.put("b", "two, edited");
        let moved = hasher::lstat_meta(&from).unwrap().key;
        fs::rename(&from, &to).unwrap();
        let mut r = op_in(dir, "n", fim_op::RENAME, moved);
        r.new_parent = v;
        r.new_name[..1].copy_from_slice(b"n");
        r.watch = dir;
        r.hdr.ts_boot_ns = SEC;
        w.handle(change(r), t);
        let mut r = op_in(InodeKey { dev: 9, ino: 9 }, "x", fim_op::CREATE, NO_INODE);
        r.watch = dir;
        r.hdr.ts_boot_ns = SEC + after;
        w.handle(change(r), t);
        ticks(&mut w, t);
        let evs = fx.events();
        assert_eq!(told(&evs, &b).len(), found, "{what} {after}: {evs:#?}");
    }
}

/// The objects are forgotten with their records, or the cap would be reached
/// once and for all.
#[test]
fn unresolved_objects_are_forgotten_after_their_scans() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    for ino in 0..UNRESOLVED_CAP as u64 {
        let object = InodeKey { dev: 8, ino };
        let mut r = op_in(
            InodeKey { dev: 9, ino: 9 },
            "x",
            fim_op::CLOSE_WRITE,
            object,
        );
        r.watch = dir;
        w.handle(change(r), t);
    }
    ticks(&mut w, t);
    let b = fx.put("b", "two, edited");
    let t = t + RETRY * 4;
    w.handle(unknown_in(dir, fim_op::CREATE), t);
    ticks(&mut w, t);
    let evs = fx.events();
    assert_eq!(told(&evs, &b), [], "{evs:#?}");
}

/// One of the two paths of a watched directory leads to another directory
/// now. No record tells of that either.
#[test]
fn a_watched_path_that_leads_elsewhere_has_everything_scanned() {
    let fx = Fx::new("");
    let top = two_sets(&fx, "current/conf", "releases/*/conf");
    for n in ["1", "2"] {
        fs::create_dir_all(top.join("releases").join(n).join("conf")).unwrap();
        fs::write(top.join("releases").join(n).join("conf/f"), n).unwrap();
    }
    let link = |to: &str| std::os::unix::fs::symlink(to, top.join("current")).unwrap();
    link("releases/1");
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let first = top.join("releases/1/conf");
    let first = hasher::lstat_meta(&first).unwrap().key;
    fs::remove_file(top.join("current")).unwrap();
    link("releases/2");
    let t = fx.t0 + RETRY * 2;
    w.handle(unknown_in(first, fim_op::CREATE), t);
    ticks(&mut w, t);
    let evs = fx.events();
    let f = top.join("current/conf/f");
    assert_eq!(told(&evs, &f).len(), 1, "{evs:#?}");
}

/// The records of a move and of a new directory in its place change what is
/// known of the paths, but nothing was scanned since: what was in the old one
/// is still to be reported gone.
#[test]
fn a_watched_directory_moved_and_made_anew_has_everything_scanned() {
    const SEC: u64 = 1_000_000_000;
    let fx = Fx::new("");
    let top = two_sets(&fx, "w/x", "w");
    fs::create_dir(top.join("w/x")).unwrap();
    fs::write(top.join("w/x/f"), "one").unwrap();
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let (kw, kx) = (
        w.index.key_of(&fx.root).unwrap(),
        w.index.key_of(&top.join("w/x")).unwrap(),
    );
    let t = fx.t0 + RETRY * 2;
    fs::rename(top.join("w/x"), top.join("w/y")).unwrap();
    fs::create_dir(top.join("w/x")).unwrap();
    let mut r = rename_in(kw, "x", "y", kx);
    r.hdr.ts_boot_ns = SEC;
    w.handle(change(r), t);
    w.handle(change(create_in(kw, "x", fim_op::MKDIR)), t);
    w.tick(t);
    w.tick(t + RETRY);
    let t = t + RETRY * 2;
    let mut r = op_in(InodeKey { dev: 9, ino: 9 }, "x", fim_op::CREATE, NO_INODE);
    r.watch = kx;
    r.hdr.ts_boot_ns = 11 * SEC;
    w.handle(change(r), t);
    ticks(&mut w, t);
    let evs = fx.events();
    assert_eq!(told(&evs, &top.join("w/x/f")).len(), 1, "{evs:#?}");
}

/// A move that had to wait is judged after a later one: the later one counts.
#[test]
fn an_older_directory_move_does_not_hide_a_newer_one() {
    let fx = Fx::new("");
    let (mut w, dir, _) = with_dir(&fx);
    let t = fx.t0 + RETRY * 2;
    fs::create_dir(fx.root.join("n")).unwrap();
    let key = hasher::lstat_meta(&fx.root.join("n")).unwrap().key;
    for ms in [1900, 1000] {
        let mut r = op_in(dir, "n", fim_op::RENAME, key);
        r.hdr.ts_boot_ns = ms * 1_000_000;
        w.moved(&r, Some(&fx.root.join("n")));
    }
    let b = fx.put("b", "two, edited");
    let mut r = op_in(InodeKey { dev: 9, ino: 9 }, "x", fim_op::CREATE, NO_INODE);
    r.watch = dir;
    r.hdr.ts_boot_ns = 2_100_000_000;
    w.handle(change(r), t);
    ticks(&mut w, t);
    let evs = fx.events();
    assert_eq!(told(&evs, &b).len(), 1, "{evs:#?}");
}

/// A scan that nothing asked for but the interval is not tried again before
/// the next interval when it fails.
#[test]
fn a_failed_scan_of_the_interval_waits_for_the_next() {
    let fx = Fx::new("");
    let mut w = fx.worker(Capture::ScanOnly);
    w.start(fx.t0);
    w.tick(fx.t0 + RETRY);
    for n in 0..=watch::CAP_FILES {
        fx.put(&n.to_string(), "");
    }
    let t = fx.t0 + Duration::from_secs(fx.cfg.fim_rescan_interval_s);
    let before = w.status(t).scans;
    ticks(&mut w, t);
    assert_eq!(w.status(t).scans - before, 1);
}

/// A scan of one set that finds a watched directory gone asks for no scan of
/// the others: what settles there keeps the name of who made it.
#[test]
fn a_scan_of_one_set_leaves_the_others_to_their_writer() {
    let fx = Fx::new("");
    let top = two_sets(&fx, "app*/conf", "w");
    fs::create_dir_all(top.join("app1/conf")).unwrap();
    let f = fx.put("f", "one");
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let t = fx.t0 + RETRY * 2;
    fs::rename(top.join("app1"), top.join("app2")).unwrap();
    let key = w.index.key_of(&f).unwrap();
    fx.put("f", "one, edited");
    w.handle(written_by(raw(fim_op::CLOSE_WRITE, key), &someone()), t);
    let a = w.watch.index_of("a");
    w.scan(a, true, false).unwrap();
    ticks(&mut w, t);
    let evs = fx.events();
    let named = [("fim.unexpected_change".to_owned(), true)];
    assert_eq!(told(&evs, &f), named, "{evs:#?}");
}

/// The directory of a file that is watched by itself is watched no more once
/// the file is gone, though it is still the same one: the scan that notices
/// has to report the file.
#[test]
fn a_watched_file_that_is_gone_unseen_has_everything_scanned() {
    let fx = Fx::new("");
    let top = two_sets(&fx, "etc/one.conf", "w");
    fs::create_dir(top.join("etc")).unwrap();
    let f = top.join("etc/one.conf");
    fs::write(&f, "one").unwrap();
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let other = w.index.key_of(&fx.root).unwrap();
    let t = fx.t0 + RETRY * 2;
    fs::remove_file(&f).unwrap();
    w.handle(unknown_in(other, fim_op::CREATE), t);
    ticks(&mut w, t);
    let evs = fx.events();
    assert_eq!(told(&evs, &f).len(), 1, "{evs:#?}");
}

/// Once everything was scanned for a watched directory that is gone, the next
/// unresolved record has only its own directory scanned again.
#[test]
fn a_watched_directory_that_is_gone_has_everything_scanned_only_once() {
    let fx = Fx::new("");
    let top = two_sets(&fx, "app*/conf", "w");
    fs::create_dir_all(top.join("app1/conf")).unwrap();
    fs::write(top.join("app1/conf/f"), "one").unwrap();
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    let other = w.index.key_of(&fx.root).unwrap();
    let t = fx.t0 + RETRY * 2;
    fs::rename(top.join("app1"), top.join("app2")).unwrap();
    w.handle(unknown_in(other, fim_op::CREATE), t);
    ticks(&mut w, t);
    fx.events();
    let t = t + RETRY * 10;
    let f = top.join("app2/conf/f");
    let key = w.index.key_of(&f).unwrap();
    fs::write(&f, "one, edited").unwrap();
    w.handle(written_by(raw(fim_op::CLOSE_WRITE, key), &someone()), t);
    w.handle(unknown_in(other, fim_op::CREATE), t);
    ticks(&mut w, t);
    let evs = fx.events();
    let named = [("fim.unexpected_change".to_owned(), true)];
    assert_eq!(told(&evs, &f), named, "{evs:#?}");
}

/// Untagged process `n`, as the entity cache would describe it.
fn person(n: u32) -> Who {
    let id = EntityId::new("boot0000", n, 1234);
    let process: Process = serde_json::from_value(json!({
        "entity_id": id, "pid": n, "executable": "/usr/bin/tee",
    }))
    .unwrap();
    let lineage: Lineage = serde_json::from_value(json!({"schema_version": 1})).unwrap();
    (process, User::new("1000", "1000"), lineage)
}

/// Opens `key` for writing and closes it, as process `n`.
fn touch(w: &mut Worker, key: InodeKey, n: u32, now: Instant) {
    open_write(w, key, n, now);
    w.handle(change(raw(fim_op::CLOSE_WRITE, key)), now);
}

fn open_write(w: &mut Worker, key: InodeKey, n: u32, now: Instant) {
    let mut r = raw(fim_op::OPEN_WRITE, key);
    r.hdr.start_ns = 1234;
    let writer = Some(Box::new(person(n)));
    let raw = Box::new(r);
    w.handle(FimMsg::Change { raw, writer }, now);
}

fn sha(text: &[u8]) -> String {
    hex(&Sha256::digest(text))
}

fn hash_of(e: &Event) -> Option<&str> {
    let hash = e.file.as_ref()?.hash.as_ref()?;
    Some(&hash.sha256)
}

fn journal_len(fx: &Fx) -> u64 {
    fs::metadata(fx.cfg.fim_dir().join("journal.jsonl")).map_or(0, |m| m.len())
}

/// Less than [`SETTLE`]: a file touched this often is never quiet.
const STEP: Duration = Duration::from_millis(50);

#[test]
fn a_change_put_back_while_the_file_stays_busy_is_reported() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let a = fx.put("a", "changed");
    let key = w.index.key_of(&a).unwrap();
    let mut now = fx.t0;
    let mut seen = Vec::new();
    while now < fx.t0 + Duration::from_secs(12) {
        now += STEP;
        touch(&mut w, key, 41, now);
        w.tick(now);
        seen.extend(fx.events());
    }
    assert_eq!(seen.len(), 1, "judged while busy, once: {seen:#?}");
    assert_eq!(hash_of(&seen[0]), Some(sha(b"changed").as_str()));
    assert_eq!(fim_of(&seen[0]).op, FimOp::CloseWrite);
    assert_eq!(rule_of(&seen[0]), Some("fim.unexpected_change"));
    assert_eq!(seen[0].process.as_ref().unwrap().pid, 41);

    // Put back while it is busy, and quiet at last: that is seen too.
    fx.put("a", "one");
    touch(&mut w, key, 41, now);
    now += SETTLE;
    w.tick(now);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(hash_of(&evs[0]), Some(sha(b"one").as_str()));

    // The next change is its own writer's, and nothing is left.
    fx.put("a", "last");
    touch(&mut w, key, 42, now);
    w.tick(now + SETTLE);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(evs[0].process.as_ref().unwrap().pid, 42);
    assert_eq!(w.status(now).hash_backlog, 0);
    assert!(w.side.is_empty());
    assert!(Journal::replay(&fx.cfg.fim_dir()).is_empty());
}

#[test]
fn a_short_burst_of_writes_is_one_finding() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let key = w.index.key_of(&fx.root.join("a")).unwrap();
    let mut now = fx.t0;
    for i in 0..100 {
        now += STEP;
        fx.put("a", &format!("write {i}"));
        touch(&mut w, key, 41, now);
        w.tick(now);
    }
    w.tick(now + SETTLE);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(hash_of(&evs[0]), Some(sha(b"write 99").as_str()));
}

/// An hour of writes, each with other content.
#[test]
fn a_constantly_written_file_is_a_bounded_number_of_findings() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let key = w.index.key_of(&fx.root.join("a")).unwrap();
    let mut now = fx.t0;
    let (mut at, mut i) = (Vec::new(), 0);
    while now < fx.t0 + Duration::from_secs(3500) {
        now += STEP;
        i += 1;
        if i % 10 == 0 {
            fx.put("a", &format!("write {i}"));
        }
        touch(&mut w, key, 41, now);
        w.tick(now);
        at.extend(fx.events().iter().map(|_| now - fx.t0));
    }
    assert!((10..=20).contains(&at.len()), "{at:?}");
    assert!(at[0] <= Duration::from_secs(11), "{at:?}");
    let widest = at.windows(2).map(|w| w[1] - w[0]).max().unwrap();
    assert!(widest <= Duration::from_secs(301), "{at:?}");
}

#[test]
fn the_journal_of_one_busy_file_is_bounded() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let key = w.index.key_of(&fx.root.join("a")).unwrap();
    let mut peak = 0;
    for i in 0..5_000 {
        // Another process each time: each line differs.
        touch(&mut w, key, i, fx.t0);
        peak = peak.max(journal_len(&fx));
    }
    assert!(peak < 512 << 10, "{peak} bytes for one pending inode");
    let left = Journal::replay(&fx.cfg.fim_dir());
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].pending.opener, Some(person(0).0.entity_id));
}

/// Killed while the file is busy: the next start judges it, with its writer.
#[test]
fn a_busy_file_is_judged_after_a_restart() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let key = w.index.key_of(&fx.root.join("a")).unwrap();
    let mut now = fx.t0;
    for text in ["changed", "changed again"] {
        fx.put("a", text);
        // Past the first judgement, and short of the second.
        for _ in 0..220 {
            now += STEP;
            touch(&mut w, key, 41, now);
            w.tick(now);
        }
    }
    assert_eq!(fx.events().len(), 1, "the second has not been judged");
    drop(w);
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(hash_of(&evs[0]), Some(sha(b"changed again").as_str()));
    assert_eq!(evs[0].process.as_ref().unwrap().pid, 41);
}

#[test]
fn a_busy_file_that_is_removed_is_reported_while_it_is_written() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let a = fx.root.join("a");
    let (key, dir) = (
        w.index.key_of(&a).unwrap(),
        w.index.key_of(&fx.root).unwrap(),
    );
    open_write(&mut w, key, 41, fx.t0);
    fs::remove_file(&a).unwrap();
    let mut r = raw(fim_op::UNLINK, key);
    r.parent = dir;
    r.name[..1].copy_from_slice(b"a");
    w.handle(change(r), fx.t0);
    let mut now = fx.t0;
    while now < fx.t0 + Duration::from_secs(11) {
        now += STEP;
        // It is still open, and written through another name of its.
        w.handle(change(raw(fim_op::TRUNCATE, key)), now);
        w.tick(now);
    }
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(&evs[0]).op, FimOp::Unlink);
    assert!(evs[0].file.as_ref().unwrap().hash.is_none());
}

/// A file that is renamed again and again while it is written: names it no
/// longer has, and that the baseline never had, are not kept.
#[test]
fn the_names_of_a_busy_file_do_not_pile_up() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let dir = w.index.key_of(&fx.root).unwrap();
    let key = w.index.key_of(&fx.root.join("a")).unwrap();
    open_write(&mut w, key, 41, fx.t0);
    let mut name = "a".to_owned();
    for i in 0..1_000 {
        let next = format!("n{i}");
        fs::rename(fx.root.join(&name), fx.root.join(&next)).unwrap();
        let mut r = raw(fim_op::RENAME, key);
        (r.parent, r.new_parent) = (dir, dir);
        r.name[..name.len()].copy_from_slice(name.as_bytes());
        r.new_name[..next.len()].copy_from_slice(next.as_bytes());
        w.handle(change(r), fx.t0);
        name = next;
    }
    let paths = &w.side[&key].paths;
    assert!(paths.len() <= 64, "{} names", paths.len());
    assert!(paths.contains(&fx.root.join("a")), "the baseline has it");
    assert!(paths.contains(&fx.root.join("n999")), "it has it now");
    w.tick(fx.t0 + SETTLE);
    let mut got: Vec<String> = fx.events().iter().map(|e| path_of(e).to_owned()).collect();
    got.sort();
    let want = ["a", "n999"].map(|n| fx.root.join(n).to_string_lossy().into_owned());
    assert_eq!(got, want);
}

/// Another link of it, made before, is renamed whenever one more name would
/// reach a power of two: that record adds two, and no count is skipped.
#[test]
fn two_names_at_once_do_not_get_past_the_limit() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let dir = w.index.key_of(&fx.root).unwrap();
    let key = w.index.key_of(&fx.root.join("a")).unwrap();
    for i in 0..20 {
        fs::hard_link(fx.root.join("a"), fx.root.join(format!("l{i}"))).unwrap();
    }
    open_write(&mut w, key, 41, fx.t0);
    let (mut name, mut links, mut most) = ("a".to_owned(), 0, 0);
    for i in 0..1_000 {
        let n = w.side[&key].paths.len();
        let (from, to) = if n > 60 && (n + 1).is_power_of_two() && links < 20 {
            links += 1;
            (format!("l{}", links - 1), format!("m{links}"))
        } else {
            let to = format!("n{i}");
            (std::mem::replace(&mut name, to.clone()), to)
        };
        fs::rename(fx.root.join(&from), fx.root.join(&to)).unwrap();
        let mut r = raw(fim_op::RENAME, key);
        (r.parent, r.new_parent) = (dir, dir);
        r.name[..from.len()].copy_from_slice(from.as_bytes());
        r.new_name[..to.len()].copy_from_slice(to.as_bytes());
        w.handle(change(r), fx.t0);
        most = most.max(w.side[&key].paths.len());
    }
    assert!(links > 0);
    assert!(most <= 64, "{most} names");
}

/// Touches `key` until `until`, and returns what was reported.
fn keep_busy(
    fx: &Fx,
    w: &mut Worker,
    key: InodeKey,
    now: &mut Instant,
    until: Instant,
) -> Vec<Event> {
    let mut seen = Vec::new();
    while *now < until {
        *now += STEP;
        touch(w, key, 41, *now);
        w.tick(*now);
        seen.extend(fx.events());
    }
    seen
}

/// Reads of up to 8 KiB while a file is busy.
fn slow_hashing() -> Fx {
    let mut fx = Fx::new("");
    fx.cfg.fim_hash_bytes_per_s = 64 << 10;
    fx
}

#[test]
fn a_large_busy_file_is_reported_unread_and_read_when_it_is_quiet() {
    let fx = slow_hashing();
    let a = fx.put("a", &"x".repeat(12 << 10));
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let key = w.index.key_of(&a).unwrap();
    let mut now = fx.t0;

    // Opened for writing, not written: nothing to report.
    let until = now + Duration::from_secs(11);
    assert!(keep_busy(&fx, &mut w, key, &mut now, until).is_empty());

    let text = "y".repeat(13 << 10);
    fs::write(&a, &text).unwrap();
    let until = now + Duration::from_secs(60);
    let evs = keep_busy(&fx, &mut w, key, &mut now, until);
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(hash_of(&evs[0]), None);
    let file = evs[0].file.as_ref().unwrap();
    assert_eq!(file.size, Some(13 << 10));
    let reason = evs[0].lineage.as_ref().unwrap().reason.as_deref().unwrap();
    assert!(reason.contains("not known yet"), "{reason}");
    assert!(!fim_of(&evs[0]).skipped_by_size);

    now += Duration::from_secs(5);
    w.tick(now);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(hash_of(&evs[0]), Some(sha(text.as_bytes()).as_str()));
    assert!(w.side.is_empty());
    assert_eq!(w.status(now).scans, 1, "none but the first");
}

/// The look at it while it was busy came after its last write.
#[test]
fn a_large_busy_file_is_read_when_no_write_follows_its_report() {
    let fx = slow_hashing();
    let mut w = fx.adopted(Capture::Hooks);
    let text = "y".repeat(13 << 10);
    let a = fx.put("a", &text);
    let key = w.index.key_of(&a).unwrap();
    let mut now = fx.t0;
    let mut evs = Vec::new();
    while evs.is_empty() && now < fx.t0 + Duration::from_secs(20) {
        let until = now + STEP;
        evs = keep_busy(&fx, &mut w, key, &mut now, until);
    }
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(hash_of(&evs[0]), None);
    w.tick(now + Duration::from_secs(5));
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(hash_of(&evs[0]), Some(sha(text.as_bytes()).as_str()));
    assert_eq!(evs[0].process.as_ref().unwrap().pid, 41);
}

/// Judged while a process has it open: what that one writes afterwards comes
/// without a record, and is read all the same.
#[test]
fn a_busy_file_that_is_still_open_is_read_again_when_it_is_quiet() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let a = fx.put("a", "changed");
    let key = w.index.key_of(&a).unwrap();
    open_write(&mut w, key, 41, fx.t0);
    let mut now = fx.t0;
    let mut evs = Vec::new();
    while evs.is_empty() && now < fx.t0 + Duration::from_secs(20) {
        now += STEP;
        w.handle(change(raw(fim_op::TRUNCATE, key)), now);
        w.tick(now);
        evs = fx.events();
    }
    assert_eq!(evs.len(), 1, "{evs:#?}");
    fs::write(&a, "through the same descriptor").unwrap();
    w.tick(now + Duration::from_secs(5));
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(evs[0].process.as_ref().unwrap().pid, 41);
}

/// Its content is not read, so nobody can tell that it is what it was.
#[test]
fn a_large_busy_file_rewritten_with_the_same_content_is_reported() {
    let fx = slow_hashing();
    let text = "x".repeat(12 << 10);
    let a = fx.put("a", &text);
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let key = w.index.key_of(&a).unwrap();
    thread::sleep(Duration::from_millis(20));
    fs::write(&a, &text).unwrap();
    let mut now = fx.t0;
    let until = now + Duration::from_secs(60);
    let evs = keep_busy(&fx, &mut w, key, &mut now, until);
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(hash_of(&evs[0]), None);
}

/// Its hash is asked for by every scan until it is there, also after a stop.
#[test]
fn a_file_reported_unread_is_read_by_the_next_start() {
    let fx = slow_hashing();
    let a = fx.put("a", "small");
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let key = w.index.key_of(&a).unwrap();
    fs::write(&a, "y".repeat(13 << 10)).unwrap();
    let mut now = fx.t0;
    let until = now + Duration::from_secs(11);
    assert_eq!(keep_busy(&fx, &mut w, key, &mut now, until).len(), 1);
    drop(w);
    fs::remove_file(fx.cfg.fim_dir().join("journal.jsonl")).unwrap();
    fx.worker(Capture::Hooks).start(fx.t0);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert!(hash_of(&evs[0]).is_some());
}

#[test]
fn a_large_busy_append_only_file_is_reported_when_its_beginning_changes() {
    let mut fx = Fx::new("content = \"append_only\"");
    fx.cfg.fim_hash_bytes_per_s = 64 << 10;
    let a = fx.put("a", &"x".repeat(9 << 10));
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let key = w.index.key_of(&a).unwrap();
    let mut now = fx.t0;

    fs::write(&a, "x".repeat(10 << 10)).unwrap();
    let until = now + Duration::from_secs(25);
    let evs = keep_busy(&fx, &mut w, key, &mut now, until);
    assert!(evs.is_empty(), "it only grew: {evs:#?}");

    fs::write(&a, "y".repeat(10 << 10)).unwrap();
    let until = now + Duration::from_secs(25);
    let evs = keep_busy(&fx, &mut w, key, &mut now, until);
    assert_eq!(evs.len(), 1, "{evs:#?}");
}

/// Opened and closed, never written: its old content is not read again.
#[test]
fn a_large_busy_append_only_file_that_is_not_written_is_not_read() {
    let mut fx = Fx::new("content = \"append_only\"");
    let rate = 64 << 10;
    fx.cfg.fim_hash_bytes_per_s = rate;
    let a = fx.put("a", &"x".repeat(40 << 10));
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let key = w.index.key_of(&a).unwrap();
    w.bucket = TokenBucket::new(rate, rate, Instant::now());
    let mut now = fx.t0;
    let until = now + Duration::from_secs(11);
    assert!(keep_busy(&fx, &mut w, key, &mut now, until).is_empty());
    assert!(w.bucket.take(rate, Instant::now()), "some of it was read");
}

/// The record of `op` comes before what it does, and the look at a busy file
/// falls in between. Returns the event of the change.
fn done_after_the_busy_look(op: u8) -> Event {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let a = fx.root.join("a");
    let key = w.index.key_of(&a).unwrap();
    let mut now = fx.t0;
    let until = now + Duration::from_secs(10);
    assert!(keep_busy(&fx, &mut w, key, &mut now, until).is_empty());
    now += STEP;
    w.handle(change(raw(op, key)), now);
    w.tick(now);
    assert!(fx.events().is_empty());
    assert!(w.settler.busy(now).is_empty(), "it was looked at");

    // Stands in for what `op` does: it writes no record.
    fs::write(&a, "done now").unwrap();
    w.tick(now + Duration::from_secs(5));
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(w.status(now).scans, 1, "none but the first");
    assert!(w.side.is_empty());
    evs[0].clone()
}

#[test]
fn a_truncate_that_is_done_after_the_busy_look_is_reported() {
    let e = done_after_the_busy_look(fim_op::TRUNCATE);
    assert_eq!(fim_of(&e).op, FimOp::Truncate);
}

#[test]
fn an_attribute_change_that_is_done_after_the_busy_look_is_reported() {
    let e = done_after_the_busy_look(fim_op::SETXATTR);
    assert_eq!(fim_of(&e).op, FimOp::Setxattr);
    let e = done_after_the_busy_look(fim_op::REMOVEXATTR);
    assert_eq!(fim_of(&e).op, FimOp::Removexattr);
}

/// Writes to `path` through one descriptor, now and during every read of a
/// file by this thread, until it is dropped. A thread that writes all the time
/// would not do: on a busy machine a read can end before it runs again.
struct Scribbler;

impl Scribbler {
    fn new(path: &Path) -> Self {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new().append(true).open(path).unwrap();
        let mut write = move || f.write_all(b"z").unwrap();
        write();
        hasher::AFTER_READ.set(Some(Box::new(write)));
        Self
    }
}

impl Drop for Scribbler {
    fn drop(&mut self) {
        hasher::AFTER_READ.set(None);
    }
}

/// Held open and written: no record tells of it, and every read fails.
#[test]
fn a_file_that_changes_under_every_read_is_reported_without_scans() {
    let fx = Fx::new("");
    let a = fx.put("a", "x");
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    let key = w.index.key_of(&a).unwrap();
    let scribbler = Scribbler::new(&a);
    open_write(&mut w, key, 41, fx.t0);
    let mut now = fx.t0;
    let mut at = Vec::new();
    while now < fx.t0 + Duration::from_secs(25) {
        now += Duration::from_millis(500);
        w.tick(now);
        at.extend(
            fx.events()
                .iter()
                .map(|e| (now - fx.t0, hash_of(e).is_some())),
        );
    }
    assert_eq!(at.len(), 1, "{at:?}");
    assert!(at[0].0 <= Duration::from_secs(13) && !at[0].1, "{at:?}");
    let st = w.status(now);
    assert_eq!(st.scans, 1, "no scan for it");
    assert!(st.lost.is_empty(), "{:?}", st.lost);

    drop(scribbler);
    now += Duration::from_secs(5);
    w.tick(now);
    let evs = fx.events();
    assert_eq!(evs.len(), 1, "{evs:#?}");
    let text = fs::read(&a).unwrap();
    assert_eq!(hash_of(&evs[0]), Some(sha(&text).as_str()));
    assert_eq!(evs[0].process.as_ref().unwrap().pid, 41);
    assert!(w.side.is_empty());
}

/// The scan leaves it to the settler, and does not scan again and again.
#[test]
fn a_scan_does_not_repeat_for_a_file_that_is_written_all_the_time() {
    let fx = Fx::new("");
    let a = fx.put("a", "x");
    let mut w = fx.worker(Capture::Hooks);
    w.start(fx.t0);
    fx.events();
    thread::sleep(Duration::from_millis(20));
    let scribbler = Scribbler::new(&a);
    w.mark_dirty(None);
    let mut now = fx.t0 + RETRY;
    w.tick(now);
    assert_eq!(w.doubted.len(), 1);
    let mut seen = Vec::new();
    for _ in 0..50 {
        now += Duration::from_millis(500);
        w.tick(now);
        seen.extend(fx.events());
    }
    drop(scribbler);
    assert_eq!(seen.len(), 1, "{seen:#?}");
    assert_eq!(rule_of(&seen[0]), Some("fim.unexpected_change"));
    let st = w.status(now);
    assert_eq!(st.scans, 2);
    assert!(st.lost.is_empty(), "{:?}", st.lost);
}

#[test]
fn many_busy_files_are_all_judged_and_a_quiet_one_does_not_wait() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let quiet = w.index.key_of(&fx.root.join("b")).unwrap();
    let keys: Vec<InodeKey> = (0..200)
        .map(|n| {
            let p = fx.put(&format!("n{n}"), "busy");
            hasher::lstat_key(&p).unwrap()
        })
        .collect();
    for (n, k) in keys.iter().enumerate() {
        w.index.insert(*k, fx.root.join(format!("n{n}")));
    }
    let mut now = fx.t0;
    let mut seen = BTreeMap::new();
    let (mut steps, mut goes) = (0, 0);
    while now < fx.t0 + Duration::from_secs(15) || (seen.len() < 201 && steps < 1000) {
        steps += 1;
        now += STEP;
        // On a slow machine they take many goes, and each puts off the next.
        if goes > 0 {
            now = now.max(w.busy_after);
        }
        for k in &keys {
            touch(&mut w, *k, 41, now);
        }
        if now == fx.t0 + Duration::from_secs(10) - STEP {
            fx.put("b", "changed");
            touch(&mut w, quiet, 42, now);
        }
        w.tick(now);
        let evs = fx.events();
        goes += usize::from(!evs.is_empty());
        for e in evs {
            seen.entry(path_of(&e).to_owned())
                .or_insert_with(Vec::new)
                .push(goes);
        }
    }
    assert_eq!(seen.len(), 201);
    assert!(seen.values().all(|at| at.len() == 1), "{seen:?}");
    let b = &seen[&*fx.root.join("b").to_string_lossy()];
    assert!(b[0] <= 2, "{seen:?}");
}

/// Reading a busy file takes long: they are read a few at a time, and one that
/// settles meanwhile is judged in between.
#[test]
fn busy_files_that_are_slow_to_read_get_a_part_of_the_time() {
    let fx = slow_hashing();
    let mut w = fx.adopted(Capture::Hooks);
    let quiet = w.index.key_of(&fx.root.join("b")).unwrap();
    let mut keys = Vec::new();
    for n in 0..8 {
        let p = fx.put(&format!("n{n}"), &"x".repeat(7 << 10));
        keys.push(hasher::lstat_key(&p).unwrap());
        w.index.insert(keys[n], p);
    }
    let mut now = fx.t0;
    let mut ticks: Vec<Vec<String>> = Vec::new();
    while ticks.iter().flatten().count() < 9 && now < fx.t0 + Duration::from_secs(300) {
        now += STEP;
        for k in &keys {
            touch(&mut w, *k, 41, now);
        }
        // Quiet one step after the first of the others are due.
        if now == fx.t0 + Duration::from_secs(10) + 2 * STEP - SETTLE {
            fx.put("b", "changed");
            touch(&mut w, quiet, 42, now);
        }
        // Nothing saved up: each read of one waits.
        while w.bucket.take(1 << 10, Instant::now()) {}
        w.tick(now);
        let evs = fx.events();
        if !evs.is_empty() || !ticks.is_empty() {
            ticks.push(evs.iter().map(|e| path_of(e).to_owned()).collect());
        }
    }
    assert!(ticks[0].len() <= 2, "{ticks:?}");
    assert_eq!(w.turn, Some(fs::metadata(&fx.root).unwrap().uid()));
    let b = fx.root.join("b").to_string_lossy().into_owned();
    assert_eq!(ticks[1], [b], "{ticks:?}");
    let all: BTreeSet<&String> = ticks.iter().flatten().collect();
    assert_eq!(all.len(), 9, "{ticks:?}");
}

#[test]
fn the_files_of_each_owner_take_turns() {
    let key = |ino| InodeKey { dev: 1, ino };
    // 1 to 5 are one user's, the last two others'.
    let owner = |k: InodeKey| (k.ino > 5).then_some(k.ino as u32);
    let got = in_turn((1..=7).map(key).collect(), owner, Some(7));
    assert_eq!(got, [1, 6, 7, 2, 3, 4, 5].map(key));

    // One at a time, when each takes long: the others' do not wait for all five.
    let mut left: Vec<InodeKey> = (1..=7).map(key).collect();
    let (mut got, mut last) = (Vec::new(), Some(7));
    while let Some(k) = in_turn(left.clone(), owner, last).first().copied() {
        last = owner(k);
        left.retain(|l| *l != k);
        got.push(k);
    }
    assert_eq!(got, [1, 6, 7, 2, 3, 4, 5].map(key));
}

/// Another writer's object is at the name a package manager's was: what the
/// package manager did does not vouch for it, also when it is not quiet.
#[test]
fn a_package_manager_does_not_vouch_for_anothers_busy_file() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let (a, dir) = (fx.root.join("a"), w.index.key_of(&fx.root).unwrap());
    let old = w.index.key_of(&a).unwrap();
    let (id, who) = pkg_manager();
    let mut r = raw(fim_op::OPEN_WRITE, old);
    r.hdr.start_ns = 1234;
    let writer = Some(Box::new(who));
    let msg = FimMsg::Change {
        raw: Box::new(r),
        writer,
    };
    w.handle(msg, fx.t0);

    let new = hasher::lstat_key(&fx.put("n", "not the package's")).unwrap();
    w.index.insert(new, fx.root.join("n"));
    open_write(&mut w, new, 41, fx.t0);
    fs::rename(fx.root.join("n"), &a).unwrap();
    let mut r = raw(fim_op::RENAME, new);
    (r.parent, r.new_parent, r.hdr.start_ns) = (dir, dir, 1234);
    (r.name[0], r.new_name[0]) = (b'n', b'a');
    let writer = Some(Box::new(person(41)));
    let msg = FimMsg::Change {
        raw: Box::new(r),
        writer,
    };
    w.handle(msg, fx.t0);
    w.handle(FimMsg::Exit(id), fx.t0);

    let mut now = fx.t0;
    let until = now + Duration::from_secs(11);
    let evs = keep_busy(&fx, &mut w, new, &mut now, until);
    let of_a: Vec<_> = evs.iter().filter(|e| path_of(e).ends_with("/a")).collect();
    assert_eq!(of_a.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(of_a[0]).verdict, FimVerdict::Finding);
    assert_eq!(of_a[0].process.as_ref().unwrap().pid, 41);
}

/// The other way round: the package manager's own object is at the name, and
/// the one it replaced is still busy.
#[test]
fn a_package_managers_file_is_accepted_while_the_one_it_replaced_is_busy() {
    let fx = Fx::new("");
    let mut w = fx.adopted(Capture::Hooks);
    let (a, dir) = (fx.root.join("a"), w.index.key_of(&fx.root).unwrap());
    let old = w.index.key_of(&a).unwrap();
    open_write(&mut w, old, 41, fx.t0);

    let (id, who) = pkg_manager();
    let new = hasher::lstat_key(&fx.put("n", "the package's")).unwrap();
    w.index.insert(new, fx.root.join("n"));
    fs::rename(fx.root.join("n"), &a).unwrap();
    let mut r = raw(fim_op::RENAME, new);
    (r.parent, r.new_parent, r.hdr.start_ns) = (dir, dir, 1234);
    (r.name[0], r.new_name[0]) = (b'n', b'a');
    let writer = Some(Box::new(who));
    let msg = FimMsg::Change {
        raw: Box::new(r),
        writer,
    };
    w.handle(msg, fx.t0);
    w.handle(FimMsg::Exit(id), fx.t0);

    let mut now = fx.t0;
    let until = now + Duration::from_secs(11);
    let evs = keep_busy(&fx, &mut w, old, &mut now, until);
    assert_eq!(evs.len(), 1, "{evs:#?}");
    assert_eq!(fim_of(&evs[0]).verdict, FimVerdict::AcceptedGenerated);
    assert_eq!(evs[0].process.as_ref().unwrap().pid, 77);
}
