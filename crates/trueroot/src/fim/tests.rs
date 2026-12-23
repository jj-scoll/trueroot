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
            homes: Vec::new(),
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
            homes: Vec::new(),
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
            homes: Vec::new(),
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
/// the late scan or the exit comes first.
#[test]
fn a_slow_rename_over_a_held_file_is_not_accepted_with_it() {
    for (written_first, scan_first) in [(true, false), (true, true), (false, false), (false, true)]
    {
        let case = format!("{written_first} {scan_first}");
        let fx = Fx::new("");
        let mut w = fx.adopted(Capture::Hooks);
        let a = fx.root.join("a");
        let src = fx.cfg.state_dir.join("src");
        fs::write(&src, "planted").unwrap();
        let dir = w.index.key_of(&fx.root).unwrap();
        let ka = w.index.key_of(&a).unwrap();
        let (txn, who) = pkg_manager();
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
