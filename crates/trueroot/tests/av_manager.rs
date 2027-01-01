//! The scanner manager against fake workers, a worker that replies garbage
//! and one real worker. Every file here, rule files and marked files alike,
//! lives under the build's own temporary directory.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use trueroot::av::cache::{Cookie, SkipReason, Verdict};
use trueroot::av::engine::RuleMeta;
use trueroot::av::files::{self, Entry};
use trueroot::av::kernel::{DenyMap, NoDenyMap, VecDenyMap};
use trueroot::av::manager::{
    LinkResult, Manager, ScannerSnapshot, ScannerState, SocketLink, TEST_CRASH_MARKER, WorkerLink,
    own_exe, spawn_worker,
};
use trueroot::av::opener::HangFs;
use trueroot::av::outbox;
use trueroot::av::proto;
use trueroot::av::quarantine::{AllowList, KnownBad, QuarantineStore, Sidecar};
use trueroot::av::queue::{Job, Priority, Trigger};
use trueroot::av::rules::{RuleStore, sha256_hex};
use trueroot::av::sweep::{expand_watch_dirs, walk};
use trueroot::av::worker::Hello;
use trueroot::clock::{Clock, FakeClock, SystemClock};
use trueroot::config::Config;
use trueroot::helper;
use trueroot_common::fsid::Mounts;
use trueroot_common::{InodeKey, fsid};
use trueroot_events::Event;

const MARKER: &str = "TRUEROOT-AV-TEST-MARKER";
const RULE: &str = "rule marker_rule { meta: author = \"trueroot tests\" license = \"MIT\" \
     strings: $m = \"TRUEROOT-AV-TEST-MARKER\" condition: $m }\n";

type Link = Box<dyn WorkerLink + Send>;

fn hello() -> Hello {
    Hello {
        landlock_abi: Some(4),
        seccomp: true,
        uid: 65534,
        rules: vec![RuleMeta {
            identifier: "marker".into(),
            namespace: "testset".into(),
            author: Some("trueroot tests".into()),
            license: Some("MIT".into()),
        }],
    }
}

/// What the fake workers of one test share. A fake worker decides by the
/// file's text: `CRASH` dies, `HANG` never answers, the marker matches rule
/// 0, anything else is clean.
#[derive(Clone, Default)]
struct Fake {
    spawn_fails: Arc<AtomicBool>,
    /// Rule sets a new worker has to do without.
    missing: Arc<Mutex<Vec<String>>>,
    damaged: Arc<Mutex<Vec<String>>>,
    spawns: Arc<AtomicU64>,
    kills: Arc<AtomicU64>,
    /// Scans seen, by the file's first line.
    scans: Arc<Mutex<BTreeMap<String, u64>>>,
    /// Called with the file's first line when a scan starts.
    on_scan: Arc<Mutex<Option<Box<dyn FnMut(&str) + Send>>>>,
}

impl Fake {
    fn spawn(&self) -> io::Result<Link> {
        if self.spawn_fails.load(Ordering::SeqCst) {
            return Err(io::Error::other("no worker in this test"));
        }
        self.spawns.fetch_add(1, Ordering::SeqCst);
        let missing = self.missing.lock().unwrap().clone();
        let damaged = self.damaged.lock().unwrap().clone();
        Ok(Box::new(FakeLink(self.clone(), hello(), missing, damaged)))
    }

    fn scans_of(&self, tag: &str) -> u64 {
        self.scans.lock().unwrap().get(tag).copied().unwrap_or(0)
    }

    fn total(&self) -> u64 {
        self.scans.lock().unwrap().values().sum()
    }

    fn spawns(&self) -> u64 {
        self.spawns.load(Ordering::SeqCst)
    }
}

struct FakeLink(Fake, Hello, Vec<String>, Vec<String>);

impl WorkerLink for FakeLink {
    fn info(&self) -> &Hello {
        &self.1
    }

    fn missing(&self) -> &[String] {
        &self.2
    }

    fn damaged(&self) -> &[String] {
        &self.3
    }

    fn scan(&mut self, fd: BorrowedFd, _size: u64, _deadline: Duration) -> LinkResult {
        let mut buf = vec![0u8; 4096];
        let n = File::from(fd.try_clone_to_owned().unwrap())
            .read_at(&mut buf, 0)
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let tag = text.lines().next().unwrap_or("").to_owned();
        *self.0.scans.lock().unwrap().entry(tag.clone()).or_default() += 1;
        if let Some(hook) = self.0.on_scan.lock().unwrap().as_mut() {
            hook(&tag);
        }
        if text.contains("CRASH") {
            LinkResult::Crash
        } else if text.contains("HANG") {
            LinkResult::Hung
        } else if text.contains(MARKER) {
            LinkResult::Match(vec![0])
        } else {
            LinkResult::Clean
        }
    }

    fn kill(&mut self) {
        self.0.kills.fetch_add(1, Ordering::SeqCst);
    }
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

fn config(dir: &Path, extra: &str) -> Config {
    helper::set_exe(Path::new(env!("CARGO_BIN_EXE_trueroot")));
    let mut text = format!(
        "state_dir = {:?}\necs_dir = {:?}\nav_enabled = true\n{extra}",
        dir.join("state"),
        dir.join("ecs"),
    );
    for (key, default) in [("av_workers", "1"), ("av_watch_dirs", "[]")] {
        if !extra.contains(key) {
            text.push_str(&format!("{key} = {default}\n"));
        }
    }
    Config::parse(&text).unwrap()
}

fn wait(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out: {what}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn skip_reason(e: &Event) -> Option<&str> {
    e.lineage.as_ref()?.scan.as_ref()?.skip_reason.as_deref()
}

fn trigger(e: &Event) -> Option<&str> {
    e.lineage.as_ref()?.scan.as_ref()?.trigger.as_deref()
}

struct Rig {
    dir: tempfile::TempDir,
    mgr: Option<Manager>,
    rx: Receiver<Event>,
    fake: Fake,
    seen: Vec<Event>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        if let Some(m) = self.mgr.take() {
            m.shutdown();
        }
    }
}

impl Rig {
    fn start(
        dir: tempfile::TempDir,
        cfg: Config,
        fake: Fake,
        spawn: impl Fn() -> io::Result<Link> + Send + Sync + 'static,
    ) -> Rig {
        Self::start_full(
            dir,
            cfg,
            fake,
            Arc::new(SystemClock),
            Box::new(NoDenyMap),
            spawn,
        )
    }

    fn start_full(
        dir: tempfile::TempDir,
        cfg: Config,
        fake: Fake,
        clock: Arc<dyn Clock>,
        deny: Box<dyn DenyMap + Send>,
        spawn: impl Fn() -> io::Result<Link> + Send + Sync + 'static,
    ) -> Rig {
        Self::start_queue(dir, cfg, fake, clock, deny, 4096, spawn)
    }

    /// `queue` events fit between the manager and the test.
    fn start_queue(
        dir: tempfile::TempDir,
        cfg: Config,
        fake: Fake,
        clock: Arc<dyn Clock>,
        deny: Box<dyn DenyMap + Send>,
        queue: usize,
        spawn: impl Fn() -> io::Result<Link> + Send + Sync + 'static,
    ) -> Rig {
        fs::create_dir_all(dir.path().join("files")).unwrap();
        let store = RuleStore::load(&cfg.sigs_dir()).unwrap();
        let (tx, rx) = sync_channel(queue);
        let mgr = Manager::start_with_deny(&cfg, store, tx, clock, deny, spawn);
        Rig {
            dir,
            mgr: Some(mgr),
            rx,
            fake,
            seen: Vec::new(),
        }
    }

    /// A manager over fake workers.
    fn new(extra: &str) -> Rig {
        Self::with(extra, Fake::default())
    }

    fn with(extra: &str, fake: Fake) -> Rig {
        let dir = tmp();
        let cfg = config(dir.path(), extra);
        let f = fake.clone();
        Self::start(dir, cfg, fake, move || f.spawn())
    }

    fn mgr(&self) -> &Manager {
        self.mgr.as_ref().unwrap()
    }

    /// A file whose first line is `tag`.
    fn file(&self, tag: &str, body: &str) -> PathBuf {
        let p = self.dir.path().join("files").join(tag);
        fs::write(&p, format!("{tag}\n{body}\n")).unwrap();
        p
    }

    fn submit(&self, path: &Path) -> bool {
        self.mgr().job_sender().try_send(Job {
            key: fsid::inode_key_for(path).unwrap(),
            path: path.to_owned(),
            trigger: Trigger::Write,
            priority: Priority::Normal,
            tgid: None,
            context: None,
        })
    }

    /// Waits until nothing is queued, delayed or being scanned.
    fn idle(&self) {
        wait("the scanner to go idle", || {
            self.mgr().snapshot().backlog == 0
        });
    }

    fn scan(&self, path: &Path) {
        assert!(self.submit(path));
        self.idle();
    }

    fn verdict(&self, path: &Path) -> Option<Verdict> {
        self.mgr().verdict(fsid::inode_key_for(path).unwrap())
    }

    fn events(&mut self, action: &str) -> Vec<Event> {
        self.seen.extend(self.rx.try_iter());
        self.seen
            .iter()
            .filter(|e| e.event.action == action)
            .cloned()
            .collect()
    }

    fn unscanned(&self, reason: SkipReason) -> u64 {
        self.mgr().snapshot().unscanned(reason)
    }
}

#[test]
fn oversize_is_skipped_not_clean_and_counted() {
    let mut r = Rig::new("av_max_scan_bytes = 1048576\n");
    let p = r.file("big", "");
    let len = (1 << 20) + 1;
    File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(len)
        .unwrap();
    r.scan(&p);
    let s = r.mgr().snapshot();
    assert_eq!((s.skipped_by_size, s.scanned), (1, 0));
    assert_eq!(s.unscanned(SkipReason::Size), 1);
    assert_eq!(r.fake.total(), 0, "never handed to a worker");
    assert_eq!(r.verdict(&p), Some(Verdict::Failed(SkipReason::Size)));
    let skips = r.events("av_skip");
    assert_eq!(skips.len(), 1);
    assert_eq!(skip_reason(&skips[0]), Some("size"));
    assert_eq!(skips[0].file.as_ref().unwrap().size, Some(len));
    // Asked again, unchanged: still failed, not rescanned, not re-reported.
    r.scan(&p);
    assert_eq!(r.events("av_skip").len(), 1);
    assert_eq!(r.mgr().snapshot().skipped_by_size, 1);
    assert_eq!(r.verdict(&p), Some(Verdict::Failed(SkipReason::Size)));
}

fn socketpair() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    // SAFETY: `fds` is a valid array of two ints.
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0);
    // SAFETY: both descriptors were just created and nothing else owns them.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// A worker that answers every request with bytes that are not a frame.
fn garbage_worker() -> io::Result<Link> {
    let (ours, theirs) = socketpair();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; proto::MAX_FRAME];
        while let Ok((n, _fds)) = proto::recv(theirs.as_fd(), &mut buf) {
            if n == 0 || proto::send(theirs.as_fd(), &[0xff; 9], &[]).is_err() {
                break;
            }
        }
    });
    Ok(Box::new(SocketLink::new(ours, hello(), None)))
}

#[test]
fn bad_reply_counts_worker_crash_never_clean() {
    let dir = tmp();
    let cfg = config(dir.path(), "");
    let mut r = Rig::start(dir, cfg, Fake::default(), garbage_worker);
    let p = r.file("plain", "nothing to see");
    r.scan(&p);
    let s = r.mgr().snapshot();
    assert_eq!(
        s.unscanned(SkipReason::WorkerCrash),
        2,
        "the try and the retry"
    );
    assert_eq!(s.scanned, 0);
    assert_eq!(
        r.verdict(&p),
        Some(Verdict::Failed(SkipReason::WorkerCrash)),
        "a reply that does not decode is never clean"
    );
    let skips = r.events("av_skip");
    assert_eq!(skips.len(), 1);
    assert_eq!(skip_reason(&skips[0]), Some("worker_crash"));
}

#[test]
fn crash_retries_once_then_caches_failed() {
    let mut r = Rig::new("");
    let p = r.file("poison", "CRASH");
    r.scan(&p);
    assert_eq!(r.fake.scans_of("poison"), 2, "retried once");
    assert_eq!(r.unscanned(SkipReason::WorkerCrash), 2);
    assert_eq!(
        r.verdict(&p),
        Some(Verdict::Failed(SkipReason::WorkerCrash))
    );
    let skips = r.events("av_skip");
    assert_eq!(skips.len(), 1);
    assert_eq!(skip_reason(&skips[0]), Some("worker_crash"));
    // Cached for this cookie and epoch: not tried a third time.
    r.scan(&p);
    assert_eq!(r.fake.scans_of("poison"), 2);
    // The worker was replaced each time, and its replacement works.
    let marked = r.file("marked", MARKER);
    r.scan(&marked);
    assert!(r.fake.spawns() >= 3, "spawns: {}", r.fake.spawns());
    assert_eq!(r.events("av_match").len(), 1);
    assert_eq!(r.mgr().snapshot().state, ScannerState::Running);
}

#[test]
fn timeout_kills_and_replaces_the_worker() {
    let mut r = Rig::new("");
    let p = r.file("stuck", "HANG");
    r.scan(&p);
    assert_eq!(r.fake.scans_of("stuck"), 1, "a timeout is not retried");
    assert_eq!(r.unscanned(SkipReason::Timeout), 1);
    assert_eq!(r.verdict(&p), Some(Verdict::Failed(SkipReason::Timeout)));
    assert!(r.fake.kills.load(Ordering::SeqCst) >= 1);
    let skips = r.events("av_skip");
    assert_eq!(skips.len(), 1);
    assert_eq!(skip_reason(&skips[0]), Some("timeout"));
    let plain = r.file("plain", "nothing to see");
    r.scan(&plain);
    assert_eq!(r.verdict(&plain), Some(Verdict::Clean));
    assert!(r.fake.spawns() >= 2);
}

/// Idle means reported: while the event of a file that was not scanned
/// waits for its reader, the scanner is not idle. The queue has no room, so
/// the event is out only once the test takes it.
#[test]
fn the_scanner_is_busy_until_a_skip_is_reported() {
    for (tag, reason, down) in [
        ("big", SkipReason::Size, false),     // the opener skips it
        ("HANG", SkipReason::Timeout, false), // a worker gives up on it
        ("plain", SkipReason::Down, true),    // nothing is there to scan it
    ] {
        let fake = Fake::default();
        fake.spawn_fails.store(down, Ordering::SeqCst);
        let dir = tmp();
        let cfg = config(
            dir.path(),
            "av_max_scan_bytes = 1048576\nav_strict_grace_s = 5\n",
        );
        let f = fake.clone();
        let spawn = move || f.spawn();
        let clock = Arc::new(SystemClock);
        let deny = Box::new(NoDenyMap);
        let r = Rig::start_queue(dir, cfg, fake, clock, deny, 0, spawn);
        if down {
            wait("the scanner to be down", || {
                r.mgr().snapshot().state == ScannerState::Down
            });
        }
        let p = r.file(tag, "");
        if reason == SkipReason::Size {
            let f = File::options().write(true).open(&p).unwrap();
            f.set_len((1 << 20) + 1).unwrap();
        }
        assert!(r.submit(&p));
        wait("the skip to be counted", || r.unscanned(reason) == 1);
        let unreported = r.mgr().snapshot().backlog;
        // Taken before any assert: a stop waits for the send.
        let event = r.rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(event.event.action, "av_skip");
        assert_eq!(unreported, 1, "{reason:?}");
        r.idle();
    }
}

#[test]
fn no_worker_for_grace_is_down() {
    let fake = Fake::default();
    fake.spawn_fails.store(true, Ordering::SeqCst);
    // The five seconds, the least the config allows, begin inside `with`.
    let started = Instant::now();
    let mut r = Rig::with("av_strict_grace_s = 5\n", fake);
    assert_eq!(r.mgr().snapshot().state, ScannerState::Starting);
    wait("the scanner to be down", || {
        r.mgr().snapshot().state == ScannerState::Down
    });
    assert!(started.elapsed() >= Duration::from_millis(4900));
    assert_eq!(r.mgr().snapshot().workers, 0);
    let p = r.file("plain", "nothing to see");
    r.scan(&p);
    assert_eq!(r.unscanned(SkipReason::Down), 1);
    assert_eq!(r.verdict(&p), None, "no verdict of any kind while down");
    let skips = r.events("av_skip");
    assert_eq!(skips.len(), 1);
    assert_eq!(skip_reason(&skips[0]), Some("down"));
    // A worker that starts brings it back.
    r.fake.spawn_fails.store(false, Ordering::SeqCst);
    wait("the scanner to be running", || {
        r.mgr().snapshot().state == ScannerState::Running
    });
    wait("the file to be scanned", || {
        r.scan(&p);
        r.verdict(&p) == Some(Verdict::Clean)
    });
}

#[test]
fn queue_overflow_is_counted_and_skipped() {
    let fake = Fake::default();
    fake.spawn_fails.store(true, Ordering::SeqCst);
    let mut r = Rig::with("av_queue_max = 16\n", fake);
    let files: Vec<PathBuf> = (0..40)
        .map(|i| r.file(&format!("f{i}"), "nothing to see"))
        .collect();
    for p in &files {
        assert!(r.submit(p));
    }
    // 16 stay queued and at most two more are with the opener.
    wait("the overflow to be counted", || {
        r.unscanned(SkipReason::QueueOverflow) >= 22
    });
    let overflowed = r.unscanned(SkipReason::QueueOverflow);
    assert!(overflowed <= 24, "{overflowed}");
    assert!(r.mgr().snapshot().backlog <= 18);
    wait("one av_skip per file dropped", || {
        r.events("av_skip").len() as u64 == overflowed
    });
    for e in r.events("av_skip") {
        assert_eq!(skip_reason(&e), Some("queue_overflow"));
    }
    for p in &files {
        assert_eq!(r.verdict(p), None);
    }
    assert_eq!(r.mgr().snapshot().scanned, 0);
}

#[test]
fn changed_during_scan_is_requeued_not_clean() {
    let r = Rig::new("");
    let p = r.file("changing", "one");
    let (path, mut changed) = (p.clone(), false);
    *r.fake.on_scan.lock().unwrap() = Some(Box::new(move |tag| {
        if tag == "changing" && !changed {
            changed = true;
            let mut f = File::options().append(true).open(&path).unwrap();
            f.write_all(b"two\n").unwrap();
        }
    }));
    r.scan(&p);
    assert!(
        r.fake.scans_of("changing") >= 2,
        "the first clean was for bytes that are gone"
    );
    assert_eq!(r.verdict(&p), Some(Verdict::Clean));
    assert_eq!(r.mgr().snapshot().scanned, 1, "one result was recorded");
}

/// What a thread waits for may not end while the daemon lives.
#[test]
fn a_stop_does_not_wait_for_a_thread_that_does_not_end() {
    let mut r = Rig::new("");
    let p = r.file("endless", "one");
    let scanning = Arc::new(AtomicBool::new(false));
    let began = scanning.clone();
    *r.fake.on_scan.lock().unwrap() = Some(Box::new(move |_| {
        began.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_secs(40));
    }));
    assert!(r.submit(&p));
    wait("the scan", || scanning.load(Ordering::SeqCst));
    let start = Instant::now();
    r.mgr.take().unwrap().shutdown();
    let took = start.elapsed();
    assert!(took < Duration::from_secs(20), "the stop took {took:?}");
}

#[test]
fn racy_clean_is_requeued() {
    let r = Rig::new("");
    // A file scanned within 50 ms of its last change is scanned again. A
    // loaded machine can take longer than that to reach the first scan, so
    // any one of several fresh files showing it is enough.
    let twice = (0..20).any(|i| {
        let tag = format!("fresh{i}");
        let p = r.file(&tag, "nothing to see");
        r.scan(&p);
        assert_eq!(r.verdict(&p), Some(Verdict::Clean));
        r.fake.scans_of(&tag) >= 2
    });
    assert!(twice, "no fresh file was scanned a second time");
}

#[test]
fn match_emits_once_and_repeats_collapse() {
    let mut r = Rig::new("av_dedup_interval_s = 2\n");
    let p = r.file("marked", MARKER);
    r.scan(&p);
    let first = r.events("av_match");
    assert_eq!(first.len(), 1);
    let e = &first[0];
    let rule = e.rule.as_ref().unwrap();
    assert_eq!(rule.id, "testset.marker");
    assert_eq!(rule.ruleset.as_deref(), Some("testset"));
    assert_eq!(rule.license.as_deref(), Some("MIT"));
    assert_eq!(rule.author.as_deref(), Some("trueroot tests"));
    let file = e.file.as_ref().unwrap();
    assert_eq!(file.path, p.display().to_string());
    assert_eq!(file.size, Some(fs::metadata(&p).unwrap().len()));
    assert_eq!(
        file.hash.as_ref().unwrap().sha256,
        sha256_hex(&fs::read(&p).unwrap())
    );
    assert_eq!(trigger(e), Some("write"));
    assert!(e.process.is_none());
    assert_eq!(r.verdict(&p), Some(Verdict::Match(vec![0])));
    // Unchanged: nothing to do.
    r.scan(&p);
    assert_eq!(r.fake.scans_of("marked"), 1);
    // Changed: scanned and matched again, reported as a repeat.
    File::options()
        .append(true)
        .open(&p)
        .unwrap()
        .write_all(b"more\n")
        .unwrap();
    r.scan(&p);
    let s = r.mgr().snapshot();
    assert_eq!((s.matches, s.scanned), (2, 2));
    assert_eq!(r.events("av_match").len(), 1);
    wait("the summary", || r.events("av_match").len() == 2);
    let summary = &r.events("av_match")[1];
    let scan = summary.lineage.as_ref().unwrap().scan.as_ref().unwrap();
    assert_eq!(scan.repeat_count, Some(1));
    assert_eq!(scan.first_event_id, Some(first[0].event.id));
    assert_eq!(r.events("av_skip").len(), 0);
}

#[test]
fn epoch_change_restarts_workers_and_queues_sweep() {
    let dir = tmp();
    let watch = dir.path().join("watch");
    fs::create_dir_all(&watch).unwrap();
    fs::write(watch.join("watched"), format!("watched\n{MARKER}\n")).unwrap();
    let cfg = config(dir.path(), &format!("av_watch_dirs = [{watch:?}]\n"));
    fs::create_dir_all(&cfg.state_dir).unwrap();
    let mut store = RuleStore::open(&cfg.sigs_dir()).unwrap();
    let fake = Fake::default();
    let f = fake.clone();
    let mut r = Rig::start(dir, cfg, fake, move || f.spawn());
    // The sweep at start finds the file.
    wait("the first sweep", || r.events("av_match").len() == 1);
    let found = &r.events("av_match")[0];
    assert_eq!(trigger(found), Some("sweep"));
    assert!(found.process.is_none());
    r.idle();
    assert_eq!((r.fake.spawns(), r.fake.scans_of("watched")), (1, 1));
    assert_eq!(r.mgr().snapshot().rules_epoch, store.epoch());
    // A new rule set: every worker starts again with it and every watched
    // file is due again.
    let rules = r.dir.path().join("testset.yar");
    fs::write(&rules, RULE).unwrap();
    let before = store.epoch();
    store.add(&rules, "MIT").unwrap();
    assert_ne!(store.epoch(), before);
    wait("the workers to restart", || {
        r.fake.spawns() >= 2 && r.mgr().snapshot().rules_epoch == store.epoch()
    });
    wait("the sweep after the change", || {
        r.fake.scans_of("watched") == 2
    });
    r.idle();
    assert_eq!(r.events("av_match").len(), 1, "the same match is a repeat");
}

/// The epoch is a number in a file, and that file can be put back from a copy.
/// Other rules under a number seen before are a change like any other.
#[test]
fn other_rules_under_the_same_epoch_are_a_change() {
    let dir = tmp();
    let watch = dir.path().join("watch");
    fs::create_dir_all(&watch).unwrap();
    // A match: a clean file this new can be scanned twice.
    fs::write(watch.join("watched"), format!("watched\n{MARKER}\n")).unwrap();
    let cfg = config(dir.path(), &format!("av_watch_dirs = [{watch:?}]\n"));
    fs::create_dir_all(&cfg.state_dir).unwrap();
    let sigs = cfg.sigs_dir();
    let rules = dir.path().join("testset.yar");
    fs::write(&rules, RULE).unwrap();
    RuleStore::open(&sigs).unwrap().add(&rules, "MIT").unwrap();
    let fake = Fake::default();
    let r = Rig::start(dir, cfg, fake.clone(), fake_spawn(&fake));
    wait("the first sweep", || r.fake.scans_of("watched") == 1);
    r.idle();
    assert_eq!((r.fake.spawns(), r.mgr().snapshot().rules_epoch), (1, 1));

    let manifest = RuleStore::manifest_path(&sigs);
    let text = fs::read_to_string(&manifest).unwrap();
    fs::rename(sigs.join("testset.yar"), sigs.join("another.yar")).unwrap();
    let copy = sigs.join("copy");
    fs::write(&copy, text.replace("\"testset\"", "\"another\"")).unwrap();
    fs::rename(&copy, &manifest).unwrap();
    wait("the workers to restart", || r.fake.spawns() >= 2);
    wait("the sweep after the change", || {
        r.fake.scans_of("watched") == 2
    });
    assert_eq!(r.mgr().snapshot().rules_epoch, 1);
}

/// The daemon's event pipeline ends when nobody can send any more.
#[test]
fn a_manager_that_is_given_up_lets_go_of_the_event_channel() {
    let (dir, cfg) = prepared("");
    let fake = Fake::default();
    let r = Rig::start(dir, cfg, fake.clone(), fake_spawn(&fake));
    r.mgr().give_up();
    let end = loop {
        match r.rx.recv_timeout(Duration::from_secs(10)) {
            Ok(_) => {}
            Err(e) => break e,
        }
    };
    assert_eq!(end, RecvTimeoutError::Disconnected);
}

/// A `sigs add` between the daemon's read of the store and the manager's
/// first look at it.
#[test]
fn rules_imported_while_the_manager_starts_are_seen() {
    let (dir, cfg) = prepared("");
    let early = RuleStore::load(&cfg.sigs_dir()).unwrap();
    add_set(&cfg, dir.path(), "s");
    let (tx, _rx) = sync_channel(16);
    let fake = Fake::default();
    let mgr = Manager::start(&cfg, early, tx, Arc::new(SystemClock), fake_spawn(&fake));
    std::thread::sleep(Duration::from_secs(3));
    let epoch = mgr.snapshot().rules_epoch;
    mgr.shutdown();
    assert_eq!(
        epoch,
        RuleStore::load(&cfg.sigs_dir()).unwrap().epoch(),
        "the manager stays on the old rules"
    );
}

#[test]
fn excluded_roots_are_never_queued() {
    let dir = tmp();
    let cfg = config(dir.path(), "");
    let state = cfg.state_dir.clone();
    let cfg = config(dir.path(), &format!("av_watch_dirs = [{state:?}]\n"));
    for sub in ["sigs", "quarantine", "store", "elsewhere"] {
        fs::create_dir_all(state.join(sub)).unwrap();
        fs::write(state.join(sub).join("f"), format!("in-{sub}\n{MARKER}\n")).unwrap();
    }
    let fake = Fake::default();
    let f = fake.clone();
    let mut r = Rig::start(dir, cfg, fake, move || f.spawn());
    // The sweep covers the whole state directory but for the scanner's own.
    wait("the sweep", || r.events("av_match").len() == 1);
    r.idle();
    let found = &r.events("av_match")[0];
    assert_eq!(
        found.file.as_ref().unwrap().path,
        state.join("elsewhere/f").display().to_string()
    );
    assert_eq!(r.fake.total(), 1);
    // Nor does asking by name queue one.
    for sub in ["sigs", "quarantine", "store"] {
        assert!(!r.submit(&state.join(sub).join("f")), "{sub}");
    }
    r.idle();
    assert_eq!(r.fake.total(), 1);
    let s = r.mgr().snapshot();
    assert_eq!((s.scanned, s.matches), (1, 1));
    assert_eq!(r.events("av_skip").len(), 0);
}

#[test]
fn walk_skips_symlinks_and_hang_mounts() {
    let dir = tmp();
    let root = dir.path().join("root");
    let deep16 = (1..=15).fold(root.join("deep"), |p, i| p.join(i.to_string()));
    let deep17 = deep16.join("16");
    for d in [
        root.join("sub"),
        root.join("net/inner"),
        root.join("own"),
        deep17.clone(),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    for f in [
        root.join("a"),
        root.join("sub/b"),
        root.join("net/c"),
        root.join("net/inner/d"),
        root.join("own/e"),
        deep16.join("at-the-cap"),
        deep17.join("past-the-cap"),
    ] {
        fs::write(f, b"x").unwrap();
    }
    symlink(root.join("a"), root.join("link-to-file")).unwrap();
    symlink(root.join("sub"), root.join("link-to-dir")).unwrap();
    let fifo = std::ffi::CString::new(root.join("fifo").to_str().unwrap()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let hang = HangFs::from_mountinfo(&format!(
        "22 1 8:2 / / rw - ext4 /dev/sda2 rw\n\
         30 22 0:40 / {} rw - nfs4 server:/export rw\n",
        root.join("net").display()
    ));
    let list = |dir: &Path, f: &mut dyn FnMut(Entry)| {
        let _ = files::list(dir, f);
        true
    };
    let mut seen = Vec::new();
    walk(&root, &[root.join("own")], &hang, list, |path, entry| {
        assert!(!entry.is_dir);
        seen.push(path.strip_prefix(&root).unwrap().to_owned());
    });
    seen.sort();
    let mut want = vec![
        PathBuf::from("a"),
        deep16.strip_prefix(&root).unwrap().join("at-the-cap"),
        PathBuf::from("sub/b"),
    ];
    want.sort();
    assert_eq!(seen, want);
    // A root that is itself excluded, on a hang-prone mount, a symlink or
    // missing is not walked at all.
    let mut none = 0;
    for bad in [
        root.join("own"),
        root.join("net"),
        root.join("link-to-dir"),
        root.join("missing"),
    ] {
        walk(&bad, &[root.join("own")], &hang, list, |_, _| none += 1);
    }
    assert_eq!(none, 0);
}

#[test]
fn watch_dirs_expand_per_home() {
    let homes = [PathBuf::from("/root"), PathBuf::from("/home/a")];
    let dirs: Vec<String> = ["~/Downloads", "/tmp", "~", "relative", "/tmp"]
        .map(String::from)
        .into();
    assert_eq!(
        expand_watch_dirs(&dirs, &homes),
        [
            "/root/Downloads",
            "/home/a/Downloads",
            "/tmp",
            "/root",
            "/home/a"
        ]
        .map(PathBuf::from)
    );
    assert!(expand_watch_dirs(&dirs[..1], &[]).is_empty());
}

/// The real thing: `trueroot scan-worker` processes behind the manager.
#[test]
fn real_worker_scans_through_the_manager() {
    let dir = tmp();
    let cfg = config(dir.path(), "");
    fs::create_dir_all(&cfg.state_dir).unwrap();
    let mut store = RuleStore::open(&cfg.sigs_dir()).unwrap();
    let rules = dir.path().join("testset.yar");
    fs::write(&rules, RULE).unwrap();
    store.add(&rules, "MIT").unwrap();
    let sigs = cfg.sigs_dir();
    // SAFETY: no arguments, no side effects.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut r = Rig::start(dir, cfg, Fake::default(), move || {
        spawn_worker(
            Command::new(env!("CARGO_BIN_EXE_trueroot")),
            uid,
            gid,
            &sigs,
            false,
        )
    });
    let marked = r.file("marked", MARKER);
    let plain = r.file("plain", "nothing to see");
    r.scan(&marked);
    r.scan(&plain);
    assert_eq!(r.verdict(&plain), Some(Verdict::Clean));
    let found = r.events("av_match");
    assert_eq!(found.len(), 1);
    let rule = found[0].rule.as_ref().unwrap();
    assert_eq!(rule.id, "testset.marker_rule");
    assert_eq!(rule.license.as_deref(), Some("MIT"));
    assert_eq!(rule.author.as_deref(), Some("trueroot tests"));
    let s = r.mgr().snapshot();
    assert_eq!(s.state, ScannerState::Running);
    assert_eq!(s.workers, 1);
    assert_eq!(s.uid, uid);
    assert!(s.seccomp);
    assert!(s.rules >= 2, "the bundled rules and the imported one");
    assert_eq!(s.rules_epoch, store.epoch());
    assert_eq!((s.scanned, s.matches), (2, 1));
    assert_eq!(r.events("av_skip").len(), 0);
}

/// A rule file that is gone or damaged does not switch the scanner off, and it
/// is said which one it is until the store is put right.
#[test]
fn lost_rule_files_are_reported_and_the_rest_still_scans() {
    let dir = tmp();
    let cfg = config(dir.path(), "av_strict_grace_s = 5\n");
    fs::create_dir_all(&cfg.state_dir).unwrap();
    let mut store = RuleStore::open(&cfg.sigs_dir()).unwrap();
    let (kept, gone) = (dir.path().join("testset.yar"), dir.path().join("gone.yar"));
    fs::write(&kept, RULE).unwrap();
    fs::write(&gone, "rule other { condition: false }").unwrap();
    store.add(&kept, "MIT").unwrap();
    store.add(&gone, "MIT").unwrap();
    let cut = dir.path().join("cut.yar");
    fs::write(&cut, "rule cut { condition: false }").unwrap();
    store.add(&cut, "MIT").unwrap();
    let sigs = cfg.sigs_dir();
    fs::remove_file(sigs.join("gone.yar")).unwrap();
    fs::write(sigs.join("cut.yar"), "rule cut {").unwrap();
    // A worker that finds a set missing waits for the store's lock.
    drop(store);
    let at = sigs.clone();
    // SAFETY: no arguments, no side effects.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut r = Rig::start(dir, cfg, Fake::default(), move || {
        spawn_worker(
            Command::new(env!("CARGO_BIN_EXE_trueroot")),
            uid,
            gid,
            &sigs,
            false,
        )
    });
    wait("a scanner that runs or is down", || {
        !matches!(r.mgr().snapshot().state, ScannerState::Starting)
    });
    let s = r.mgr().snapshot();
    assert_eq!(s.state, ScannerState::Running);
    assert_eq!(s.rules_missing, ["gone"]);
    assert_eq!(s.rules_damaged, ["cut"]);
    let marked = r.file("marked", MARKER);
    r.scan(&marked);
    assert_eq!(r.events("av_match").len(), 1);

    let mut store = RuleStore::open(&at).unwrap();
    store.remove("gone").unwrap();
    store.add(&cut, "MIT").unwrap();
    wait("a store that is whole", || {
        let s = r.mgr().snapshot();
        s.rules_epoch == store.epoch()
            && s.workers == 1
            && s.rules_missing.is_empty()
            && s.rules_damaged.is_empty()
    });
}

impl Rig {
    fn submit_exec(&self, path: &Path) -> bool {
        self.mgr().job_sender().try_send(Job {
            key: fsid::inode_key_for(path).unwrap(),
            path: path.to_owned(),
            trigger: Trigger::Exec,
            priority: Priority::High,
            tgid: None,
            context: None,
        })
    }
}

/// Whether the file of an exec is one of the scanner's own, the open file
/// decides.
#[test]
fn an_exec_is_scanned_whatever_its_path_says() {
    let dir = tmp();
    let cfg = config(dir.path(), "");
    let sigs = cfg.sigs_dir();
    fs::create_dir_all(&sigs).unwrap();
    for path in [sigs.join("../../files/tool"), sigs.join("tool")] {
        let fake = Fake::default();
        let f = fake.clone();
        let r = Rig::start(tmp(), cfg.clone(), fake, move || f.spawn());
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let exe = format!("/proc/{}/exe", child.id());
        let key = fsid::inode_key_for(Path::new(&exe)).unwrap();
        let queued = r.mgr().job_sender().try_send(Job {
            key,
            path: path.clone(),
            trigger: Trigger::Exec,
            priority: Priority::High,
            tgid: Some(child.id()),
            context: None,
        });
        r.idle();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(queued, "{}", path.display());
        assert!(r.fake.total() >= 1, "{}", path.display());
        assert_eq!(r.mgr().verdict(key), Some(Verdict::Clean));
    }
}

/// A script is opened by its path, and then the open file decides.
#[test]
fn a_script_whose_path_passes_an_excluded_root_is_scanned() {
    let dir = tmp();
    let cfg = config(dir.path(), "");
    let sigs = cfg.sigs_dir();
    fs::create_dir_all(&sigs).unwrap();
    let fake = Fake::default();
    let f = fake.clone();
    let mut r = Rig::start(dir, cfg, fake, move || f.spawn());
    r.file("script", MARKER);
    assert!(r.submit_exec(&sigs.join("../../files/script")));
    r.idle();
    assert_eq!(r.fake.scans_of("script"), 1);
    assert_eq!(r.events("av_match").len(), 1);
}

/// A program that has ended, by a name through the process that looks. That is
/// its file where a key names one file, and else may be another one.
#[test]
fn a_start_by_a_name_through_its_process() {
    let r = Rig::new("");
    let file = r.file("program", "plain").canonicalize().unwrap();
    let below = file.strip_prefix("/").unwrap();
    assert!(r.mgr().job_sender().try_send(Job {
        key: key_of(&file),
        path: Path::new("/proc/self/cwd").join(below),
        trigger: Trigger::Exec,
        priority: Priority::High,
        tgid: Some(u32::MAX - 1),
        context: None,
    }));
    r.idle();
    let magic = fsid::file_magic(&File::open(&file).unwrap()).unwrap();
    let one = fsid::inode_key_is_unique(magic) && magic != fsid::OVERLAYFS_SUPER_MAGIC;
    // A file this new is scanned again before its clean answer is believed.
    assert_eq!(r.fake.scans_of("program") > 0, one, "{magic:#x}");
    assert_eq!(r.unscanned(SkipReason::Unresolved), u64::from(!one));
}

/// Slice 1's known-bad hit: every exec of a file whose match is current is
/// counted as a hit, and none of them scans the file again.
#[test]
fn exec_of_a_known_bad_file_is_a_hit_not_a_rescan() {
    let mut r = Rig::new("av_dedup_interval_s = 2\n");
    let bad = r.file("bad", MARKER);
    let good = r.file("good", "nothing to see");
    assert!(r.submit_exec(&bad));
    assert!(r.submit_exec(&good));
    r.idle();
    assert_eq!(r.events("av_match").len(), 1);
    assert_eq!(r.events("av_hit").len(), 0, "the first exec is the match");
    // A file this new is scanned again before its clean answer is believed.
    let good_scans = r.fake.scans_of("good");
    assert_eq!(r.verdict(&good), Some(Verdict::Clean));

    // Six execs in a burst: the queue keeps one job, the count keeps six.
    for _ in 0..6 {
        assert!(r.submit_exec(&bad));
        assert!(r.submit_exec(&good));
    }
    r.idle();
    assert_eq!(r.fake.scans_of("bad"), 1, "not scanned again");
    assert_eq!(
        r.fake.scans_of("good"),
        good_scans,
        "a clean verdict stands"
    );
    assert_eq!(r.events("av_match").len(), 1);
    let hits = r.events("av_hit");
    assert_eq!(hits.len(), 1, "one event, the rest counted");
    assert_eq!(hits[0].rule.as_ref().unwrap().id, "testset.marker");
    assert_eq!(trigger(&hits[0]), Some("exec"));
    let file = hits[0].file.as_ref().unwrap();
    assert_eq!(file.path, bad.display().to_string());
    assert!(file.size.is_some());

    wait("the summary", || r.events("av_hit").len() == 2);
    let summary = &r.events("av_hit")[1];
    let scan = summary.lineage.as_ref().unwrap().scan.as_ref().unwrap();
    assert_eq!(scan.repeat_count, Some(5));
    assert_eq!(scan.first_event_id, Some(hits[0].event.id));

    // A sweep or a write of the same file is not an access: no hit.
    r.scan(&bad);
    assert_eq!(r.events("av_hit").len(), 2);

    // Rewritten clean, the next exec is a scan and no hit.
    fs::write(&bad, "bad\nnow harmless, and longer than before\n").unwrap();
    assert!(r.submit_exec(&bad));
    r.idle();
    assert!(r.fake.scans_of("bad") >= 2, "scanned again, as it changed");
    assert_eq!(r.verdict(&bad), Some(Verdict::Clean));
    assert_eq!(r.events("av_hit").len(), 2);
}

/// A file that matches, in enforce mode, after its first start. It is still
/// there: the quarantine has no room for it. `set` comes before the scanner.
fn stays(deny: VecDenyMap, set: impl FnOnce(&Path, &mut Config)) -> (Rig, PathBuf) {
    let (dir, mut cfg) =
        prepared("av_mode = \"enforce\"\nenforce_enabled = true\nquarantine_max_bytes = 1\n");
    let p = plain_file(dir.path(), "bad", MARKER);
    set(&p, &mut cfg);
    let fake = Fake::default();
    let rig = Rig::start_full(
        dir,
        cfg,
        fake.clone(),
        Arc::new(SystemClock),
        Box::new(deny),
        fake_spawn(&fake),
    );
    assert!(rig.submit_exec(&p));
    rig.idle();
    assert_eq!(rig.fake.scans_of("bad"), 1, "the first start");
    (rig, p)
}

/// Each start leads to one response, and nothing else does.
#[test]
fn a_known_match_without_a_deny_entry_is_responded_to_at_each_start() {
    let full = VecDenyMap {
        fail_insert: true,
        ..VecDenyMap::default()
    };
    let (mut rig, p) = stays(full, |_, _| {});
    for start in 2..5 {
        assert!(rig.submit_exec(&p));
        rig.idle();
        assert_eq!(rig.fake.scans_of("bad"), start, "start {start}");
        assert_eq!(rig.mgr().snapshot().quarantine_failed, start);
    }
    assert_eq!(rig.events("av_hit").len(), 1, "one event, the rest counted");
    rig.scan(&p);
    assert_eq!(rig.fake.scans_of("bad"), 4, "a write is no start");
}

/// The entry refuses it: there is nothing more to do, however often it is tried.
#[test]
fn a_known_match_with_a_deny_entry_is_a_hit_only() {
    let (mut rig, p) = stays(VecDenyMap::default(), |_, _| {});
    assert!(rig.mgr().denied(key_of(&p)));
    for _ in 0..3 {
        assert!(rig.submit_exec(&p));
        rig.idle();
    }
    assert_eq!(rig.fake.scans_of("bad"), 1, "not scanned again");
    assert_eq!(rig.mgr().snapshot().quarantine_failed, 1);
    assert_eq!(rig.events("av_hit").len(), 1);
}

/// No entry is missing for a file that the response leaves alone.
#[test]
fn a_match_that_is_only_reported_is_a_hit_only() {
    let system = |p: &Path, cfg: &mut Config| {
        cfg.av_alert_only_paths = vec![p.parent().unwrap().to_owned()];
    };
    let allowed = |p: &Path, cfg: &mut Config| {
        let mut allow = AllowList::open(&cfg.av_dir().join("allow.json")).unwrap();
        allow.add(&sha256_hex(&fs::read(p).unwrap())).unwrap();
    };
    for (mut rig, p) in [
        stays(VecDenyMap::default(), system),
        stays(VecDenyMap::default(), allowed),
    ] {
        assert!(!rig.mgr().denied(key_of(&p)));
        for _ in 0..3 {
            assert!(rig.submit_exec(&p));
            rig.idle();
        }
        assert_eq!(rig.fake.scans_of("bad"), 1, "not scanned again");
        assert_eq!(rig.events("av_hit").len(), 1);
    }
}

/// In a system path it is only reported. That says nothing of its other names.
#[test]
fn a_match_that_is_only_reported_for_its_path_is_due_under_another() {
    let mut other = PathBuf::new();
    let (mut rig, _) = stays(VecDenyMap::default(), |p, cfg| {
        let dir = p.parent().unwrap();
        other = dir.with_file_name("other");
        fs::hard_link(p, &other).unwrap();
        cfg.av_alert_only_paths = vec![dir.to_owned()];
    });
    assert!(rig.submit_exec(&other));
    rig.idle();
    assert_eq!(rig.fake.scans_of("bad"), 2);
    assert!(rig.mgr().denied(key_of(&other)));
    assert_eq!(rig.events("av_match").len(), 1);
    let done = rig.events("av_quarantine").len();
    assert_eq!(done, 1, "the alert before it is another event");
}

/// `--test-av-crash-marker`: only a link made with the flag turns the crash
/// marker into `ToWorker::Crash`; without it the file is an ordinary one.
#[test]
fn crash_marker_crashes_a_real_worker_only_when_asked() {
    for (asked, want) in [
        (false, Verdict::Clean),
        (true, Verdict::Failed(SkipReason::WorkerCrash)),
    ] {
        let dir = tmp();
        let cfg = config(dir.path(), "");
        fs::create_dir_all(&cfg.state_dir).unwrap();
        RuleStore::open(&cfg.sigs_dir()).unwrap();
        let sigs = cfg.sigs_dir();
        // SAFETY: no arguments, no side effects.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let mut r = Rig::start(dir, cfg, Fake::default(), move || {
            spawn_worker(
                Command::new(env!("CARGO_BIN_EXE_trueroot")),
                uid,
                gid,
                &sigs,
                asked,
            )
        });
        let p = r.dir.path().join("files").join("crasher");
        let mut body = TEST_CRASH_MARKER.to_vec();
        body.extend_from_slice(b"the rest of the file\n");
        fs::write(&p, body).unwrap();
        r.scan(&p);
        assert_eq!(r.verdict(&p), Some(want.clone()), "asked: {asked}");
        let crashes = r.unscanned(SkipReason::WorkerCrash);
        assert_eq!(crashes, if asked { 2 } else { 0 }, "asked: {asked}");
        assert_eq!(r.events("av_skip").len(), usize::from(asked));
        // The worker was replaced: the next file gets its verdict.
        let plain = r.file("plain", "nothing to see");
        r.scan(&plain);
        assert_eq!(r.verdict(&plain), Some(Verdict::Clean));
    }
}

/// `status.json`'s `scanner` is the manager's snapshot plus the configured
/// mode; every unscanned reason lands under its own name.
#[test]
fn scanner_status_is_the_snapshot_and_the_configured_mode() {
    use trueroot::status::ScannerStatus;

    let cfg = Config::parse("av_enabled = true\nav_strict = \"audit\"\n").unwrap();
    let snap = ScannerSnapshot {
        state: ScannerState::Running,
        workers: 2,
        rules_epoch: 7,
        rules: 3,
        rules_missing: vec!["gone".into()],
        rules_damaged: vec!["cut".into()],
        landlock_abi: Some(4),
        seccomp: true,
        uid: 65534,
        backlog: 5,
        scanned: 100,
        matches: 9,
        skipped_by_size: 11,
        unscanned_by_reason: [11, 12, 13, 14, 15, 16, 17, 18, 19],
        kernel_record_drops: 20,
        deny_entries: 21,
        quarantine_items: 22,
        quarantine_bytes: 23,
        quarantine_failed: 24,
        quarantine_unsettled: 27,
        outbox_pending: 25,
        outbox_refused: 26,
    };
    let s = ScannerStatus::from_snapshot(&snap, &cfg);
    assert_eq!(s.state, "running");
    assert_eq!((s.mode.as_str(), s.strict.as_str()), ("audit", "audit"));
    assert!(!s.strict_suspended);
    assert_eq!((s.workers, s.rules_epoch, s.rules), (2, 7, 3));
    assert_eq!(s.rules_missing, ["gone"]);
    assert_eq!(s.rules_damaged, ["cut"]);
    assert_eq!(s.sandbox.landlock_abi, Some(4));
    assert!(s.sandbox.seccomp);
    assert_eq!(s.sandbox.uid, 65534);
    assert_eq!((s.backlog, s.scanned, s.matches), (5, 100, 9));
    assert_eq!(s.skipped_by_size, 11);
    let u = &s.unscanned;
    assert_eq!(
        [
            u.size,
            u.fs,
            u.vanished,
            u.unresolved,
            u.timeout,
            u.worker_crash,
            u.io_error,
            u.queue_overflow,
            u.down,
            u.kernel_record_drops
        ],
        [11, 12, 13, 14, 15, 16, 17, 18, 19, 20]
    );
    assert_eq!(s.deny_entries, 21);
    assert_eq!(
        (s.quarantine.items, s.quarantine.bytes, s.quarantine.failed),
        (22, 23, 24)
    );
    assert_eq!(s.quarantine.unsettled, 27);
    assert_eq!((s.outbox.pending, s.outbox.refused), (25, 26));

    // A scanner that could not start: down, and nothing else claimed.
    let down = ScannerStatus::down(&Config::parse("av_mode = \"enforce\"\n").unwrap());
    assert_eq!(down.state, "down");
    assert_eq!(
        (down.mode.as_str(), down.strict.as_str()),
        ("enforce", "off")
    );
    assert_eq!(down.workers, 0);
    assert!(!down.sandbox.seccomp);
}

// ---- W2 Task 16: response, retention and outbox wiring ----

fn euid() -> u32 {
    // SAFETY: geteuid has no failure mode.
    unsafe { libc::geteuid() }
}

fn key_of(p: &Path) -> trueroot_common::InodeKey {
    fsid::inode_key_for(p).unwrap()
}

/// A temp dir with its `files/` and the config the rig would use.
fn prepared(extra: &str) -> (tempfile::TempDir, Config) {
    let dir = tmp();
    fs::create_dir_all(dir.path().join("files")).unwrap();
    let cfg = config(dir.path(), extra);
    fs::create_dir_all(cfg.av_dir()).unwrap();
    (dir, cfg)
}

fn plain_file(dir: &Path, tag: &str, body: &str) -> PathBuf {
    let p = dir.join("files").join(tag);
    fs::write(&p, format!("{tag}\n{body}\n")).unwrap();
    p
}

fn fake_spawn(fake: &Fake) -> impl Fn() -> io::Result<Link> + Send + Sync + 'static {
    let f = fake.clone();
    move || f.spawn()
}

#[test]
fn known_bad_is_requeued_high_at_start() {
    let (dir, cfg) = prepared("");
    let p = plain_file(dir.path(), "kb", "clean now");
    KnownBad::open(&cfg.av_dir().join("known-bad.json"))
        .unwrap()
        .add(&p, &"0".repeat(64))
        .unwrap();
    let fake = Fake::default();
    let rig = Rig::start(dir, cfg, fake.clone(), fake_spawn(&fake));
    wait("the known-bad path to be scanned", || {
        fake.scans_of("kb") == 1
    });
    rig.idle();
}

#[test]
fn clean_rescan_of_a_denied_key_clears_it() {
    let (dir, cfg) = prepared("");
    let p = plain_file(dir.path(), "was-bad", "rule removed");
    let kb = cfg.av_dir().join("known-bad.json");
    KnownBad::open(&kb)
        .unwrap()
        .add(&p, &"0".repeat(64))
        .unwrap();
    let key = key_of(&p);
    let mut deny = VecDenyMap::default();
    let cookie = trueroot::av::cache::Cookie::of(&fs::metadata(&p).unwrap());
    deny.insert(key, cookie, 7).unwrap();
    let fake = Fake::default();
    let rig = Rig::start_full(
        dir,
        cfg,
        fake.clone(),
        Arc::new(SystemClock),
        Box::new(deny),
        fake_spawn(&fake),
    );
    wait("the deny entry to be cleared", || !rig.mgr().denied(key));
    assert_eq!(rig.mgr().snapshot().deny_entries, 0);
    assert!(KnownBad::open(&kb).unwrap().all().is_empty());
}

/// A clean answer from fewer rules says nothing about a file that a rule set
/// now missing may have flagged: its deny entry and its listing stay. They go
/// once the rules are whole again.
#[test]
fn a_clean_rescan_with_rules_missing_keeps_the_deny_entry() {
    let (dir, cfg) = prepared("");
    let p = plain_file(dir.path(), "was-bad", "matched by a rule set now gone");
    let kb = cfg.av_dir().join("known-bad.json");
    KnownBad::open(&kb)
        .unwrap()
        .add(&p, &"0".repeat(64))
        .unwrap();
    let key = key_of(&p);
    let mut deny = VecDenyMap::default();
    let cookie = trueroot::av::cache::Cookie::of(&fs::metadata(&p).unwrap());
    deny.insert(key, cookie, 7).unwrap();
    let mut store = RuleStore::open(&cfg.sigs_dir()).unwrap();
    let rules = dir.path().join("testset.yar");
    fs::write(&rules, RULE).unwrap();
    let fake = Fake::default();
    fake.missing.lock().unwrap().push("gone".into());
    let rig = Rig::start_full(
        dir,
        cfg,
        fake.clone(),
        Arc::new(SystemClock),
        Box::new(deny),
        fake_spawn(&fake),
    );
    wait("a clean verdict", || {
        rig.verdict(&p) == Some(Verdict::Clean)
    });
    rig.idle();
    assert!(rig.mgr().denied(key), "the deny entry is gone");
    assert_eq!(KnownBad::open(&kb).unwrap().all().len(), 1);

    // A worker started after the file is back: this epoch's verdicts still
    // lack the rules, so it stays reported.
    fake.missing.lock().unwrap().clear();
    rig.scan(&rig.file("crasher", "CRASH"));
    wait("the next worker", || rig.mgr().snapshot().workers == 1);
    assert_eq!(rig.mgr().snapshot().rules_missing, ["gone"]);

    store.add(&rules, "MIT").unwrap();
    wait("the new rules", || {
        let s = rig.mgr().snapshot();
        s.rules_epoch == store.epoch() && s.rules_missing.is_empty()
    });
    rig.scan(&p);
    wait("the deny entry to be cleared", || !rig.mgr().denied(key));
}

/// The rules can change while a worker that lacks a set is still scanning.
/// Its clean answer lacks that set all the same: the worker that gave the
/// answer decides, not what the store says by the time it comes.
#[test]
fn a_rule_change_during_a_scan_with_rules_missing_keeps_the_deny_entry() {
    rule_change_during_a_scan(|f| &f.missing, |s| s.rules_missing);
}

/// The same for a set whose file does not hold what was imported.
#[test]
fn a_rule_change_during_a_scan_with_rules_damaged_keeps_the_deny_entry() {
    rule_change_during_a_scan(|f| &f.damaged, |s| s.rules_damaged);
}

fn rule_change_during_a_scan(
    lost: fn(&Fake) -> &Mutex<Vec<String>>,
    named: fn(ScannerSnapshot) -> Vec<String>,
) {
    let (dir, cfg) = prepared("");
    let p = plain_file(dir.path(), "was-bad", "matched by a rule set now gone");
    // Past the margin in which a clean answer is not believed.
    std::thread::sleep(Duration::from_millis(100));
    KnownBad::open(&cfg.av_dir().join("known-bad.json"))
        .unwrap()
        .add(&p, &"0".repeat(64))
        .unwrap();
    let key = key_of(&p);
    let mut deny = VecDenyMap::default();
    let cookie = Cookie::of(&fs::metadata(&p).unwrap());
    deny.insert(key, cookie, 7).unwrap();
    let mut store = RuleStore::open(&cfg.sigs_dir()).unwrap();
    let rules = dir.path().join("testset.yar");
    fs::write(&rules, RULE).unwrap();
    let fake = Fake::default();
    lost(&fake).lock().unwrap().push("gone".into());
    let (scanning, go) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    let (s, g) = (scanning.clone(), go.clone());
    *fake.on_scan.lock().unwrap() = Some(Box::new(move |_| {
        s.store(true, Ordering::SeqCst);
        while !g.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }));
    let rig = Rig::start_full(
        dir,
        cfg,
        fake.clone(),
        Arc::new(SystemClock),
        Box::new(deny),
        fake_spawn(&fake),
    );
    wait("the scan", || scanning.load(Ordering::SeqCst));
    assert_eq!(named(rig.mgr().snapshot()), ["gone"]);
    store.add(&rules, "MIT").unwrap();
    wait("the new epoch", || {
        rig.mgr().snapshot().rules_epoch == store.epoch()
    });
    go.store(true, Ordering::SeqCst);
    wait("a clean verdict", || {
        rig.verdict(&p) == Some(Verdict::Clean)
    });
    wait("the next worker, which lacks the set too", || {
        named(rig.mgr().snapshot()) == ["gone"]
    });
    rig.idle();
    assert_eq!(
        rig.fake.scans_of("was-bad"),
        1,
        "the first answer was taken"
    );
    assert!(rig.mgr().denied(key), "the deny entry is gone");
}

/// A worker that knows the sets the store held when it started. With the set
/// `s` it finds the marker; without, it waits for `go` and answers clean.
struct DatedLink {
    hello: Hello,
    has_s: bool,
    gate: Gate,
}

#[derive(Clone, Default)]
struct Gate {
    /// Scans without `s` that have started.
    old_scans: Arc<AtomicU64>,
    go: Arc<AtomicBool>,
}

impl Gate {
    fn open(&self) {
        self.go.store(true, Ordering::SeqCst);
    }

    fn wait_for_the_old_scan(&self) {
        wait("the scan without `s`", || {
            self.old_scans.load(Ordering::SeqCst) == 1
        });
    }
}

impl WorkerLink for DatedLink {
    fn info(&self) -> &Hello {
        &self.hello
    }

    fn scan(&mut self, fd: BorrowedFd, size: u64, _deadline: Duration) -> LinkResult {
        let mut buf = vec![0u8; size as usize];
        File::from(fd.try_clone_to_owned().unwrap())
            .read_exact_at(&mut buf, 0)
            .unwrap();
        if self.has_s {
            return match String::from_utf8_lossy(&buf).contains(MARKER) {
                true => LinkResult::Match(vec![0]),
                false => LinkResult::Clean,
            };
        }
        self.gate.old_scans.fetch_add(1, Ordering::SeqCst);
        wait("the gate", || self.gate.go.load(Ordering::SeqCst));
        LinkResult::Clean
    }

    fn kill(&mut self) {}
}

fn dated_rig(dir: tempfile::TempDir, cfg: Config, deny: Box<dyn DenyMap + Send>) -> (Rig, Gate) {
    let gate = Gate::default();
    let (sigs, g) = (cfg.sigs_dir(), gate.clone());
    let clock = Arc::new(SystemClock);
    let rig = Rig::start_full(dir, cfg, Fake::default(), clock, deny, move || {
        Ok(Box::new(DatedLink {
            hello: hello(),
            has_s: RuleStore::load(&sigs)?.list().iter().any(|s| s.name == "s"),
            gate: g.clone(),
        }) as Link)
    });
    (rig, gate)
}

fn add_set(cfg: &Config, dir: &Path, name: &str) {
    let rules = dir.join(format!("{name}.yar"));
    fs::write(&rules, RULE).unwrap();
    let mut store = RuleStore::open(&cfg.sigs_dir()).unwrap();
    store.add(&rules, "MIT").unwrap();
}

fn wait_for_the_new_rules(rig: &Rig, cfg: &Config) {
    let epoch = RuleStore::load(&cfg.sigs_dir()).unwrap().epoch();
    wait("the new epoch", || {
        rig.mgr().snapshot().rules_epoch == epoch
    });
}

/// Two workers. One still scans the file with the rules from before `sigs add
/// s`; the other has `s`, matches and denies it (the quarantine is full, so
/// the file stays). The clean answer that comes last changes nothing.
#[test]
fn an_answer_from_older_rules_keeps_a_newer_deny_entry() {
    let (dir, cfg) = prepared(
        "av_workers = 2\nav_mode = \"enforce\"\nenforce_enabled = true\n\
         quarantine_max_bytes = 1\n",
    );
    let root = dir.path().to_owned();
    let p = plain_file(&root, "bad", MARKER);
    std::thread::sleep(Duration::from_millis(100));
    let deny = Box::new(VecDenyMap::default());
    let (rig, gate) = dated_rig(dir, cfg.clone(), deny);
    rig.submit(&p);
    gate.wait_for_the_old_scan();
    add_set(&cfg, &root, "s");
    wait_for_the_new_rules(&rig, &cfg);
    rig.submit(&p);
    wait("the match", || {
        rig.mgr().denied(key_of(&p)) && rig.mgr().snapshot().quarantine_failed == 1
    });
    gate.open();
    rig.idle();
    assert!(rig.mgr().denied(key_of(&p)), "the deny entry is gone");
    let kb = KnownBad::open(&cfg.av_dir().join("known-bad.json")).unwrap();
    assert_eq!(kb.all().len(), 1);
    assert_eq!(rig.verdict(&p), Some(Verdict::Match(vec![0])));
}

/// A deny table that can stop whoever asks it for an entry.
struct SlowDeny {
    map: VecDenyMap,
    stop: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
}

impl DenyMap for SlowDeny {
    fn insert(&mut self, key: InodeKey, c: Cookie, rule_ref: u32) -> io::Result<()> {
        self.map.insert(key, c, rule_ref)
    }
    fn remove(&mut self, key: InodeKey) -> io::Result<()> {
        self.map.remove(key)
    }
    fn hits(&self, key: InodeKey) -> io::Result<Option<u32>> {
        self.map.hits(key)
    }
    fn contains(&self, key: InodeKey) -> bool {
        if self.stop.load(Ordering::SeqCst) {
            self.stopped.store(true, Ordering::SeqCst);
            wait("the deny table", || !self.stop.load(Ordering::SeqCst));
        }
        self.map.contains(key)
    }
    fn len(&self) -> u64 {
        self.map.len()
    }
}

/// When the clean answer comes, relative to `sigs add s`.
enum Answer {
    AfterTheDaemonSawTheRules,
    BeforeTheDaemonSawTheRules,
    /// It came first, and was about to lift the entry.
    WhileTheRulesChange,
}

/// The file is denied because of `s`. `sigs remove s`, a scan of it starts,
/// `sigs add s`, the scan ends clean: the store has `s`, so the entry stays.
fn remove_and_add_around_a_scan(answer: Answer) {
    let (dir, cfg) = prepared("");
    let root = dir.path().to_owned();
    let p = plain_file(&root, "bad", MARKER);
    std::thread::sleep(Duration::from_millis(100));
    let key = key_of(&p);
    let (stop, stopped) = (Arc::<AtomicBool>::default(), Arc::<AtomicBool>::default());
    let mut deny = SlowDeny {
        map: VecDenyMap::default(),
        stop: stop.clone(),
        stopped: stopped.clone(),
    };
    let cookie = Cookie::of(&fs::metadata(&p).unwrap());
    deny.insert(key, cookie, 7).unwrap();
    add_set(&cfg, &root, "s");
    let (rig, gate) = dated_rig(dir, cfg.clone(), Box::new(deny));
    let mut store = RuleStore::open(&cfg.sigs_dir()).unwrap();
    store.remove("s").unwrap();
    drop(store);
    wait_for_the_new_rules(&rig, &cfg);
    rig.submit(&p);
    gate.wait_for_the_old_scan();
    match answer {
        Answer::AfterTheDaemonSawTheRules => {
            add_set(&cfg, &root, "s");
            wait_for_the_new_rules(&rig, &cfg);
            gate.open();
        }
        Answer::BeforeTheDaemonSawTheRules => {
            add_set(&cfg, &root, "s");
            gate.open();
        }
        Answer::WhileTheRulesChange => {
            stop.store(true, Ordering::SeqCst);
            gate.open();
            wait("the answer", || stopped.load(Ordering::SeqCst));
            add_set(&cfg, &root, "s");
            wait_for_the_new_rules(&rig, &cfg);
            stop.store(false, Ordering::SeqCst);
        }
    }
    wait("the scan with `s`", || {
        rig.verdict(&p) == Some(Verdict::Match(vec![0])) || !rig.mgr().denied(key)
    });
    assert!(rig.mgr().denied(key), "the deny entry is gone");
}

#[test]
fn remove_and_add_around_a_scan_keep_the_deny_entry() {
    remove_and_add_around_a_scan(Answer::AfterTheDaemonSawTheRules);
}

/// The daemon looks at the store once a second; the rules count from the
/// moment `sigs add` wrote them.
#[test]
fn rules_the_daemon_has_not_seen_yet_keep_the_deny_entry() {
    remove_and_add_around_a_scan(Answer::BeforeTheDaemonSawTheRules);
}

#[test]
fn rules_that_change_while_an_entry_is_lifted_keep_it() {
    remove_and_add_around_a_scan(Answer::WhileTheRulesChange);
}

/// The answer from older rules is not used, so the file is scanned again. It
/// is in no watched directory: no sweep would do it.
#[test]
fn a_file_that_is_clean_under_the_new_rules_too_is_let_go() {
    let (dir, cfg) = prepared("");
    let root = dir.path().to_owned();
    let p = plain_file(&root, "was-bad", "clean by every rule");
    std::thread::sleep(Duration::from_millis(100));
    let key = key_of(&p);
    let mut deny = VecDenyMap::default();
    let cookie = Cookie::of(&fs::metadata(&p).unwrap());
    deny.insert(key, cookie, 7).unwrap();
    let (rig, gate) = dated_rig(dir, cfg.clone(), Box::new(deny));
    rig.submit(&p);
    gate.wait_for_the_old_scan();
    add_set(&cfg, &root, "s");
    wait_for_the_new_rules(&rig, &cfg);
    gate.open();
    rig.idle();
    assert_eq!(rig.verdict(&p), Some(Verdict::Clean));
    assert!(!rig.mgr().denied(key), "denied for ever");
}

/// Answers by the rules its store had when it started; by what the worker
/// before it had, if the store cannot be read.
struct RulesLink {
    hello: Hello,
    has_s: bool,
    scans: Arc<AtomicU64>,
}

impl WorkerLink for RulesLink {
    fn info(&self) -> &Hello {
        &self.hello
    }

    fn scan(&mut self, _: BorrowedFd, _: u64, _: Duration) -> LinkResult {
        self.scans.fetch_add(1, Ordering::SeqCst);
        match self.has_s {
            true => LinkResult::Match(vec![0]),
            false => LinkResult::Clean,
        }
    }

    fn kill(&mut self) {}
}

/// The rule set `s` flagged the file, which is denied and stays, as the
/// quarantine is full. Also gives the number of scans, and whether the worker
/// has `s`.
fn denied_by_s() -> (Rig, Config, PathBuf, Arc<AtomicU64>, Arc<AtomicBool>) {
    let (dir, cfg) =
        prepared("av_mode = \"enforce\"\nenforce_enabled = true\nquarantine_max_bytes = 1\n");
    let root = dir.path().to_owned();
    let p = plain_file(&root, "bad", MARKER);
    std::thread::sleep(Duration::from_millis(100));
    add_set(&cfg, &root, "s");
    let scans = Arc::new(AtomicU64::new(0));
    let has_s = Arc::new(AtomicBool::new(true));
    let (sigs, count, last) = (cfg.sigs_dir(), scans.clone(), has_s.clone());
    let clock = Arc::new(SystemClock);
    let deny = Box::new(VecDenyMap::default());
    let rig = Rig::start_full(dir, cfg.clone(), Fake::default(), clock, deny, move || {
        if let Ok(store) = RuleStore::load(&sigs) {
            last.store(!store.list().is_empty(), Ordering::SeqCst);
        }
        Ok(Box::new(RulesLink {
            hello: hello(),
            has_s: last.load(Ordering::SeqCst),
            scans: count.clone(),
        }) as Link)
    });
    rig.scan(&p);
    assert!(rig.mgr().denied(key_of(&p)));
    (rig, cfg, p, scans, has_s)
}

fn remove_s(cfg: &Config) {
    let mut store = RuleStore::open(&cfg.sigs_dir()).unwrap();
    store.remove("s").unwrap();
}

/// Lets the daemon read the rule store, or not. False for root, which no mode
/// keeps out.
fn readable(cfg: &Config, yes: bool) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::Permissions::from_mode(if yes { 0o600 } else { 0 });
    fs::set_permissions(RuleStore::manifest_path(&cfg.sigs_dir()), mode).unwrap();
    RuleStore::load(&cfg.sigs_dir()).is_ok() == yes
}

/// While the store cannot be read, nothing shows that no rule flags the file:
/// it stays denied. Once it can be read again that ends, without another scan
/// being asked for.
#[test]
fn a_file_is_let_go_once_the_rule_store_can_be_read_again() {
    let (mut rig, cfg, p, scans, has_s) = denied_by_s();
    let key = key_of(&p);
    remove_s(&cfg);
    // The epoch is known before the worker that goes by it has read the store.
    wait("a worker without s", || !has_s.load(Ordering::SeqCst));
    if !readable(&cfg, false) {
        println!("SKIPPED: root reads every file");
        return;
    }
    let before = scans.load(Ordering::SeqCst);
    assert!(rig.submit(&p));
    wait("the skip", || rig.unscanned(SkipReason::IoError) == 1);
    std::thread::sleep(Duration::from_secs(5));
    assert!(rig.mgr().denied(key), "let go without a look at the rules");
    let tries = scans.load(Ordering::SeqCst) - before;
    assert!(tries <= 7, "{tries} scans in some 8 s");
    assert_eq!(rig.unscanned(SkipReason::IoError), 1, "counted once");
    let skips = rig.events("av_skip");
    assert_eq!(skips.len(), 1, "{skips:?}");
    assert_eq!(skip_reason(&skips[0]), Some("io_error"));

    readable(&cfg, true);
    wait("the file to be let go", || !rig.mgr().denied(key));
    rig.idle();
    assert_eq!(rig.verdict(&p), Some(Verdict::Clean));
}

/// The rules changed, and the one look at them that follows fails.
#[test]
fn a_rule_change_that_could_not_be_read_at_first_is_seen_later() {
    let (rig, cfg, ..) = denied_by_s();
    let epoch = || rig.mgr().snapshot().rules_epoch;
    let old = epoch();
    // The change and its mode come between two looks, or nearly always: the
    // other order is no failure of this test.
    std::thread::sleep(Duration::from_millis(1200));
    remove_s(&cfg);
    if !readable(&cfg, false) {
        println!("SKIPPED: root reads every file");
        return;
    }
    std::thread::sleep(Duration::from_millis(2500));
    if epoch() != old {
        println!("SKIPPED: the daemon looked before the mode was changed");
        return;
    }
    readable(&cfg, true);
    wait_for_the_new_rules(&rig, &cfg);
}

fn stored_item(cfg: &Config, dir: &Path, at: jiff::Timestamp) -> String {
    let p = plain_file(dir, "old-item", "quarantined long ago");
    let store = QuarantineStore::open(&cfg.quarantine_dir(), cfg.quarantine_max_bytes).unwrap();
    let sc = Sidecar {
        id: String::new(),
        path: p.clone(),
        key: key_of(&p),
        uid: 0,
        gid: 0,
        mode: 0,
        mtime_ns: 0,
        size: 0,
        sha256: String::new(),
        nlink: 0,
        rules: vec![trueroot_events::Rule {
            id: "testset.marker".into(),
            name: "marker".into(),
            ruleset: Some("testset".into()),
            license: None,
            author: None,
        }],
        rules_epoch: 1,
        chain: Vec::new(),
        killed_pids: vec![],
        holders_remaining: 0,
        action: "quarantined".into(),
        at,
    };
    let f = File::open(&p).unwrap();
    store.put(f.as_fd(), sc).unwrap()
}

/// A manager whose clock is 31 days past an item's quarantine time.
fn retention_rig() -> (Rig, String, Config) {
    let (dir, cfg) = prepared("");
    let at: jiff::Timestamp = "2026-11-01T00:00:00Z".parse().unwrap();
    let id = stored_item(&cfg, dir.path(), at);
    let later = at + jiff::SignedDuration::from_hours(31 * 24);
    let fake = Fake::default();
    let rig = Rig::start_full(
        dir,
        cfg.clone(),
        fake.clone(),
        Arc::new(FakeClock::new(later)),
        Box::new(NoDenyMap),
        fake_spawn(&fake),
    );
    (rig, id, cfg)
}

#[test]
fn expired_items_are_purged_on_the_sweep_tick() {
    let (mut rig, id, cfg) = retention_rig();
    wait("one av_purge", || rig.events("av_purge").len() == 1);
    let store = QuarantineStore::open(&cfg.quarantine_dir(), cfg.quarantine_max_bytes).unwrap();
    assert!(store.get(&id).is_none(), "the item is gone");
    assert_eq!(store.usage(), (0, 0));
}

const HOUR: Duration = Duration::from_secs(3600);

/// A manager on a host that booted at 2026-11-01, `off_by` hours wrong, and
/// two items: one quarantined a day before that, one 40 days before. A day, so
/// that the manager has not seen the item's date as today.
struct ClockRig {
    rig: Rig,
    cfg: Config,
    clock: Arc<FakeClock>,
    store: QuarantineStore,
    rules: RuleStore,
    boot: jiff::Timestamp,
    recent: String,
    old: String,
}

impl ClockRig {
    fn start(off_by: i64) -> ClockRig {
        let (dir, mut cfg) = prepared("");
        cfg.av_watch_dirs = vec![dir.path().join("files").display().to_string()];
        let boot: jiff::Timestamp = "2026-11-01T12:00:00Z".parse().unwrap();
        let hours = jiff::SignedDuration::from_hours;
        let recent = stored_item(&cfg, dir.path(), boot - hours(24));
        let old = stored_item(&cfg, dir.path(), boot - hours(40 * 24));
        let clock = Arc::new(FakeClock::booted(boot + hours(off_by)));
        let store = QuarantineStore::open(&cfg.quarantine_dir(), cfg.quarantine_max_bytes).unwrap();
        let rules = RuleStore::open(&cfg.sigs_dir()).unwrap();
        let fake = Fake::default();
        let rig = Rig::start_full(
            dir,
            cfg.clone(),
            fake.clone(),
            clock.clone(),
            Box::new(NoDenyMap),
            fake_spawn(&fake),
        );
        let r = ClockRig {
            rig,
            cfg,
            clock,
            store,
            rules,
            boot,
            recent,
            old,
        };
        wait("the first sweep", || r.rig.fake.scans_of("old-item") == 1);
        r
    }

    /// Sweeps again; the purge comes before the files. Idle first: a scan
    /// under way is run again by the restarted workers, sweep or not.
    fn sweep(&mut self) {
        self.rig.idle();
        let n = self.rig.fake.scans_of("old-item");
        let set = self.rig.dir.path().join(format!("set{n}.yar"));
        fs::write(&set, RULE).unwrap();
        self.rules.add(&set, "MIT").unwrap();
        wait("another sweep", || self.rig.fake.scans_of("old-item") > n);
    }

    fn set(&self, hours: i64) {
        self.clock
            .set(self.boot + jiff::SignedDuration::from_hours(hours));
    }

    fn kept(&self, id: &str) -> bool {
        self.store.get(id).is_some()
    }

    /// Waits until `id` is purged, which no sweep is due for.
    fn purged(&self, id: &str) {
        wait("the item to be purged", || !self.kept(id));
    }
}

#[test]
fn a_clock_step_purges_nothing_from_quarantine() {
    let mut r = ClockRig::start(0);
    r.clock.advance(HOUR);
    r.purged(&r.old);
    r.set(32 * 24);
    r.sweep();
    assert!(r.kept(&r.recent), "purged a day after its quarantine");
    r.set(1);
    r.sweep();
    r.clock.advance(HOUR);
    r.sweep();
    assert!(r.kept(&r.recent), "purged after the step was undone");
}

#[test]
fn a_start_during_a_clock_step_purges_nothing_from_quarantine() {
    let mut r = ClockRig::start(32 * 24);
    r.sweep();
    assert!(r.kept(&r.recent), "purged at start by a wrong clock");
    r.set(0);
    r.sweep();
    r.clock.advance(HOUR);
    r.purged(&r.old);
    assert!(r.kept(&r.recent));
}

/// Without waiting for a sweep, which may be a week away.
#[test]
fn quarantine_ages_out_an_hour_after_the_start() {
    let r = ClockRig::start(0);
    assert!(r.kept(&r.old), "purged before the clock was known steady");
    r.clock.advance(HOUR);
    r.purged(&r.old);
    r.clock.advance(HOUR * 24 * 32);
    r.purged(&r.recent);
}

#[test]
fn an_item_quarantined_under_a_wrong_date_outlives_its_correction() {
    let mut r = ClockRig::start(-400 * 24);
    // A day the manager did not start on, and an item the CLI adds. After
    // the second sweep the manager has seen the day for certain.
    r.set(-300 * 24);
    r.sweep();
    r.sweep();
    let id = stored_item(&r.cfg, r.rig.dir.path(), r.clock.now_utc());
    r.set(0);
    r.sweep();
    r.clock.advance(HOUR);
    r.purged(&r.old);
    assert!(r.kept(&id), "purged an hour after its quarantine");
    r.clock.advance(HOUR * 24 * 32);
    r.purged(&id);
}

#[test]
fn retention_purge_event_is_av_purge_with_retention_trigger() {
    let (mut rig, id, _) = retention_rig();
    wait("one av_purge", || rig.events("av_purge").len() == 1);
    let e = &rig.events("av_purge")[0];
    let scan = e.lineage.as_ref().unwrap().scan.as_ref().unwrap();
    assert_eq!(scan.quarantine_id.as_deref(), Some(id.as_str()));
    assert_eq!(trigger(e), Some("retention"));
    assert!(scan.quarantine_error.is_none());
    assert!(e.user.is_none());
    assert_eq!(e.rule.as_ref().unwrap().id, "testset.marker");
}

fn purge_at(secs: i64) -> Event {
    let now = jiff::Timestamp::from_second(1_765_000_000 + secs).unwrap();
    let mut l = trueroot_events::Lineage::new(vec![]);
    l.tags = None;
    l.scan = Some(trueroot_events::Scan {
        quarantine_id: Some(format!("q-{secs}")),
        trigger: Some("operator".into()),
        ..Default::default()
    });
    Event::av(
        now,
        trueroot_events::EventId::new_at(now),
        trueroot_events::AvAction::Purge,
        None,
        None,
        trueroot_events::File {
            path: "/x".into(),
            ..Default::default()
        },
        None,
        trueroot_events::Effective::Audit,
        l,
    )
}

#[test]
fn file_left_before_start_is_picked_up_by_the_first_drain() {
    let (dir, cfg) = prepared("");
    let es = [purge_at(3), purge_at(1), purge_at(2)];
    for e in &es {
        outbox::write(&cfg.outbox_dir(), euid(), e).unwrap();
    }
    let mut want: Vec<_> = es.iter().map(|e| e.event.id.to_string()).collect();
    want.sort();
    let outbox_dir = cfg.outbox_dir();
    let fake = Fake::default();
    let rig = Rig::start(dir, cfg, fake.clone(), fake_spawn(&fake));
    // Drained in `start`, before any thread ran: the first three events.
    let got: Vec<String> = (0..3)
        .map(|_| {
            rig.rx
                .recv_timeout(Duration::from_secs(10))
                .unwrap()
                .event
                .id
                .to_string()
        })
        .collect();
    assert_eq!(got, want);
    assert_eq!(fs::read_dir(&outbox_dir).unwrap().count(), 0);
}

#[test]
fn outbox_counts_reach_status() {
    use trueroot::status::ScannerStatus;
    let (dir, cfg) = prepared("");
    let ob = cfg.outbox_dir();
    fs::create_dir_all(&ob).unwrap();
    let id = trueroot_events::EventId::new_at(jiff::Timestamp::now());
    fs::write(ob.join(format!("{id}.json")), b"{not json").unwrap();
    fs::set_permissions(
        ob.join(format!("{id}.json")),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let fake = Fake::default();
    let rig = Rig::start(dir, cfg.clone(), fake.clone(), fake_spawn(&fake));
    let s = ScannerStatus::from_snapshot(&rig.mgr().snapshot(), &cfg);
    assert_eq!((s.outbox.refused, s.outbox.pending), (1, 0));
    // A later tick drains a newly spooled event.
    outbox::write(&ob, euid(), &purge_at(5)).unwrap();
    rig.mgr().drain_outbox();
    assert_eq!(rig.mgr().snapshot().outbox_refused, 1, "cumulative");
}

/// Enforce mode with the response enabled: a match under a non-system
/// path is denied, quarantined and its name removed. Nothing holds the
/// file (the test only wrote it), so no process is signalled.
#[test]
fn enforce_match_is_quarantined_and_reported() {
    let (dir, cfg) = prepared("av_mode = \"enforce\"\nenforce_enabled = true\n");
    let p = plain_file(dir.path(), "bad", MARKER);
    let key = key_of(&p);
    let fake = Fake::default();
    let mut rig = Rig::start_full(
        dir,
        cfg.clone(),
        fake.clone(),
        Arc::new(SystemClock),
        Box::new(VecDenyMap::default()),
        fake_spawn(&fake),
    );
    rig.scan(&p);
    wait("one av_quarantine", || {
        rig.events("av_quarantine").len() == 1
    });
    assert!(
        rig.events("av_match").is_empty(),
        "a quarantine is not also a match"
    );
    let e = &rig.events("av_quarantine")[0];
    let scan = e.lineage.as_ref().unwrap().scan.as_ref().unwrap();
    let id = scan.quarantine_id.clone().expect("quarantine id");
    assert_eq!(scan.holders_remaining, Some(0));
    // Another user than root cannot look into every process: then the holders
    // are not known, which is a failure, and the entry stays.
    let undecided = u64::from(euid() != 0 && scan.quarantine_error.is_some());
    if undecided == 1 {
        let e = scan.quarantine_error.as_deref().unwrap();
        assert!(e.contains("that could not be read"), "{e}");
        // The daemon has the file open itself, to scan it.
        assert!(!e.contains(&format!("{} (", std::process::id())), "{e}");
    } else {
        assert_eq!(scan.quarantine_error, None);
    }
    assert_eq!(e.event.types, vec!["denied".to_owned()]);
    assert!(!p.exists(), "the name is removed");
    let store = QuarantineStore::open(&cfg.quarantine_dir(), cfg.quarantine_max_bytes).unwrap();
    assert_eq!(store.get(&id).unwrap().key, key);
    let snap = rig.mgr().snapshot();
    assert_eq!(snap.quarantine_items, 1);
    let state = rig.mgr().state();
    assert_eq!((state.quarantine_items, state.state), (0, snap.state));
    assert_eq!(snap.quarantine_failed, undecided);
    assert_eq!(snap.quarantine_unsettled, 0);
    assert_eq!(
        snap.deny_entries as u64, undecided,
        "single link: the entry leaves"
    );
}

/// Each name that was taken away has its event. The same name again is a repeat.
#[test]
fn each_name_of_a_quarantined_file_is_reported_once() {
    let (dir, cfg) = prepared("av_mode = \"enforce\"\nenforce_enabled = true\n");
    let p = plain_file(dir.path(), "bad", MARKER);
    let [other, kept] = ["other", "kept"].map(|name| p.with_file_name(name));
    fs::hard_link(&p, &other).unwrap();
    fs::hard_link(&p, &kept).unwrap();
    let fake = Fake::default();
    let mut rig = Rig::start_full(
        dir,
        cfg,
        fake.clone(),
        Arc::new(SystemClock),
        Box::new(VecDenyMap::default()),
        fake_spawn(&fake),
    );
    for name in [&p, &other] {
        // Its change time moves on.
        std::thread::sleep(Duration::from_millis(20));
        rig.scan(name);
        assert!(!name.exists());
    }
    fs::hard_link(&kept, &p).unwrap();
    rig.scan(&p);
    assert!(!p.exists());
    let done = rig.events("av_quarantine");
    let paths: Vec<_> = done
        .iter()
        .map(|e| &e.file.as_ref().unwrap().path)
        .collect();
    let names = [&p, &other].map(|p| p.display().to_string());
    assert_eq!(paths, names.iter().collect::<Vec<_>>());
    let item = |e: &Event| e.lineage.as_ref()?.scan.as_ref()?.quarantine_id.clone();
    assert!(item(&done[0]).is_some());
    assert_ne!(item(&done[0]), item(&done[1]));
}

/// Audit mode (the default): a match is an alert only, nothing moves.
#[test]
fn audit_match_is_an_alert_only() {
    let (dir, cfg) = prepared("");
    let p = plain_file(dir.path(), "bad", MARKER);
    let fake = Fake::default();
    let mut rig = Rig::start(dir, cfg.clone(), fake.clone(), fake_spawn(&fake));
    rig.scan(&p);
    wait("one av_match", || rig.events("av_match").len() == 1);
    assert!(rig.events("av_quarantine").is_empty());
    assert!(p.exists());
    assert_eq!(rig.mgr().snapshot().quarantine_items, 0);
}

// ---- The running binary: not excepted when its file changed around the scan ----

/// One small file standing in for both the running binary and the scanned
/// file, opened as the scan had it, with the scan starting an hour from now
/// so that the file's age is not in question.
fn own_exe_case() -> (tempfile::TempDir, PathBuf, File, Cookie, SystemTime) {
    let dir = tmp();
    let exe = dir.path().join("exe");
    fs::write(&exe, b"the running binary").unwrap();
    let fd = File::open(&exe).unwrap();
    let cookie = Cookie::of(&fd.metadata().unwrap());
    let started = SystemTime::now() + Duration::from_secs(3600);
    (dir, exe, fd, cookie, started)
}

fn opened(exe: &Path) -> io::Result<(File, Mounts)> {
    Ok((File::open(exe)?, Mounts::read()?))
}

#[test]
fn own_exe_is_the_scanned_file_with_the_same_key() {
    let (_dir, exe, fd, cookie, started) = own_exe_case();
    let key = key_of(&exe);
    let own = own_exe(key, fd.as_fd(), &cookie, started, || opened(&exe)).expect("its own");
    assert_eq!(own.key, key);
    assert_eq!(own.sha256, sha256_hex(b"the running binary"));
    let other = trueroot_common::InodeKey {
        ino: key.ino + 1,
        ..key
    };
    let not = own_exe(other, fd.as_fd(), &cookie, started, || opened(&exe));
    assert_eq!(not, None);
}

/// A file that changed after the scan opened it may have matched as other
/// bytes; what it hashes to now says nothing about what was scanned.
#[test]
fn own_exe_is_not_granted_for_a_file_changed_since_the_scan() {
    let (_dir, exe, fd, cookie, started) = own_exe_case();
    // The bytes are the same again, as after a rewrite of the differing
    // ones; the inode's change time, a clock tick later, is not.
    std::thread::sleep(Duration::from_millis(50));
    fs::write(&exe, b"the running binary").unwrap();
    let own = own_exe(key_of(&exe), fd.as_fd(), &cookie, started, || opened(&exe));
    assert_eq!(own, None);
}

/// A change within the timestamp tick of the scan's start would not show
/// in the change time, so such a file is not vouched for either.
#[test]
fn own_exe_is_not_granted_for_a_file_changed_just_before_the_scan() {
    let (_dir, exe, fd, cookie, _) = own_exe_case();
    let started = SystemTime::UNIX_EPOCH + Duration::new(cookie.ctime_sec, cookie.ctime_nsec);
    let own = own_exe(key_of(&exe), fd.as_fd(), &cookie, started, || opened(&exe));
    assert_eq!(own, None);
}
