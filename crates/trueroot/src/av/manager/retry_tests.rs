//! The waits of a file whose scan does not count, on the manager's own state.

use std::sync::mpsc::sync_channel;

use trueroot_common::fsid;

use super::*;
use crate::av::kernel::VecDenyMap;
use crate::clock::SystemClock;

struct Rig {
    dir: tempfile::TempDir,
    mgr: Manager,
    file: PathBuf,
}

impl Rig {
    /// A manager without a worker, and a file that is denied.
    fn new() -> Rig {
        Self::with("")
    }

    fn with(extra: &str) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let text = format!(
            "state_dir = {:?}\necs_dir = {:?}\nav_enabled = true\nav_watch_dirs = []\n{extra}",
            dir.path().join("state"),
            dir.path().join("ecs"),
        );
        let cfg = Config::parse(&text).unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "content").unwrap();
        let mut deny = VecDenyMap::default();
        let cookie = Cookie::of(&fs::metadata(&file).unwrap());
        deny.insert(fsid::inode_key_for(&file).unwrap(), cookie, 0)
            .unwrap();
        let store = RuleStore::load(&cfg.sigs_dir()).unwrap();
        let mgr = Manager::start_with_deny(
            &cfg,
            store,
            sync_channel(64).0,
            Arc::new(SystemClock),
            Box::new(deny),
            || Err(io::Error::other("no worker in this test")),
        );
        Rig { dir, mgr, file }
    }

    fn job(&self) -> Job {
        Job {
            key: fsid::inode_key_for(&self.file).unwrap(),
            path: self.file.clone(),
            trigger: Trigger::Write,
            priority: Priority::Normal,
            tgid: None,
            context: None,
        }
    }
}

/// The file is asked for again while it waits and the rules that flagged it
/// changed: `tries` times before, all without a scan that counts.
fn waits_after(tries: u8) -> Vec<Duration> {
    let rig = Rig::new();
    let (sh, job, waiting) = (rig.mgr.shared.clone(), rig.job(), rig.job());
    let _dir = rig.dir;
    rig.mgr.shutdown();
    let generation = {
        let mut g = sh.lock();
        g.busy += 1;
        g.requeues.insert(job.key, tries);
        let due = Instant::now() + Duration::from_secs(1000);
        g.delayed.push((due, waiting));
        g.generation
    };
    let file = File::open(&job.path).unwrap();
    let p = Prepared {
        id: Ident::of(file.as_fd()),
        cookie: Cookie::of(&file.metadata().unwrap()),
        fd: file.into(),
        job,
        crashed: false,
    };
    let by = Scanner {
        info: &Hello {
            landlock_abi: None,
            seccomp: false,
            uid: 0,
            rules: Vec::new(),
        },
        epoch: 0,
        // The rules of the worker are not those of now.
        generation: generation + 1,
        complete: true,
    };
    let before = Instant::now();
    // Long after the file was changed.
    let started = SystemTime::now() + Duration::from_secs(60);
    sh.finish(p, LinkResult::Clean, started, &by);
    let g = sh.lock();
    let waits = g.delayed.iter();
    waits
        .map(|(at, _)| at.saturating_duration_since(before))
        .collect()
}

/// However often it was tried, a file that stays denied is looked at again
/// soon after its rules can be read.
#[test]
fn the_wait_for_the_rule_store_has_a_ceiling() {
    let ceiling = HOUSEKEEPING * STORE_WAIT_MAX;
    for tries in [REQUEUE_MAX + 6, 40, u8::MAX] {
        let [wait] = waits_after(tries)[..] else {
            panic!("one wait for one file");
        };
        assert!(wait >= ceiling, "{tries}: {wait:?}");
        assert!(
            wait < ceiling + Duration::from_secs(30),
            "{tries}: {wait:?}"
        );
    }
}

#[test]
fn a_file_that_is_asked_for_again_waits_once() {
    let waits = waits_after(0);
    let [wait] = waits[..] else {
        panic!("one wait for one file: {waits:?}");
    };
    assert!(wait < Duration::from_secs(60), "the new one: {wait:?}");
}

/// A file that is skipped has its tries before it again, should it come back.
#[test]
fn a_skipped_file_leaves_no_count_of_its_tries() {
    let rig = Rig::new();
    let (sh, job) = (rig.mgr.shared.clone(), rig.job());
    let key = job.key;
    sh.lock().requeues.insert(key, REQUEUE_MAX);
    fs::remove_file(&rig.file).unwrap();
    // In memory, so no helper process is asked for it.
    fs::create_dir(&rig.file).unwrap();
    assert!(rig.mgr.job_sender().try_send(job));
    let start = Instant::now();
    while rig.mgr.snapshot().backlog > 0 {
        assert!(start.elapsed() < Duration::from_secs(30), "not looked at");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(rig.mgr.snapshot().unscanned(SkipReason::Vanished), 1);
    assert!(!sh.lock().requeues.contains_key(&key));
    rig.mgr.shutdown();
}

/// Another scan of a known match, which has no deny entry, gave `result`.
fn scanned_again(result: LinkResult) -> (Arc<Shared>, Job, Cookie) {
    scanned_again_while(false, result)
}

/// The same for a match that is `denied`, or not.
fn scanned_again_while(denied: bool, result: LinkResult) -> (Arc<Shared>, Job, Cookie) {
    let rig = Rig::with("av_mode = \"enforce\"\nenforce_enabled = true\n");
    let (sh, job, next) = (rig.mgr.shared.clone(), rig.job(), rig.job());
    let _dir = rig.dir;
    rig.mgr.shutdown();
    if !denied {
        sh.resp().deny.remove(job.key).unwrap();
    }
    let file = File::open(&job.path).unwrap();
    let id = Ident::of(file.as_fd());
    let cookie = Cookie::of(&file.metadata().unwrap());
    let generation = {
        let mut g = sh.lock();
        g.busy += 1;
        let generation = g.generation;
        let found = Verdict::Match(vec![0]);
        g.cache.record(job.key, &id, cookie, generation, found);
        generation
    };
    let p = Prepared {
        id,
        cookie,
        fd: file.into(),
        job,
        crashed: false,
    };
    let by = Scanner {
        info: &Hello {
            landlock_abi: None,
            seccomp: false,
            uid: 0,
            rules: Vec::new(),
        },
        epoch: 0,
        generation,
        complete: true,
    };
    // Long after the file was changed.
    let started = SystemTime::now() + Duration::from_secs(60);
    sh.finish(p, result, started, &by);
    (sh, next, cookie)
}

/// Whoever can make a scan fail does not get rid of a match that way.
#[test]
fn a_scan_that_fails_leaves_a_known_match() {
    for result in [
        LinkResult::Timeout,
        LinkResult::Crash,
        LinkResult::IoError,
        LinkResult::TooLarge,
    ] {
        let (sh, job, cookie) = scanned_again(result);
        let g = sh.lock();
        let verdict = g.cache.get(job.key).map(|e| &e.verdict);
        assert_eq!(verdict, Some(&Verdict::Match(vec![0])));
        assert!(!sh.unanswered(&g, &job, 0, cookie), "not started");
        assert!(sh.unanswered(&g, &job, 1, cookie), "the next start");
    }
}

/// One state of a file has one verdict under the same rules: a clean answer
/// about a known match is none, and is counted.
#[test]
fn a_clean_answer_leaves_a_known_match() {
    for denied in [false, true] {
        let (sh, job, cookie) = scanned_again_while(denied, LinkResult::Clean);
        let counted = sh.counters.unscanned[SkipReason::IoError as usize].load(Ordering::Relaxed);
        assert_eq!(sh.resp().deny.contains(job.key), denied, "the deny entry");
        let g = sh.lock();
        let verdict = g.cache.get(job.key).map(|e| &e.verdict);
        assert_eq!(verdict, Some(&Verdict::Match(vec![0])), "denied: {denied}");
        assert_eq!((counted, g.delayed.len()), (1, 0));
        assert_eq!(
            sh.unanswered(&g, &job, 1, cookie),
            !denied,
            "the next start"
        );
    }
}

/// Starts are counted for the entry that they asked for.
#[test]
fn each_name_of_a_waiting_file_has_its_own_starts() {
    let rig = Rig::new();
    let sh = rig.mgr.shared.clone();
    let started = |name: &str| Job {
        path: rig.dir.path().join(name),
        trigger: Trigger::Exec,
        ..rig.job()
    };
    let jobs = ["a", "b", "a"].map(started);
    rig.mgr.shutdown();
    let mut g = sh.lock();
    for job in jobs {
        assert!(g.push(job).is_none());
    }
    let waiting = std::iter::from_fn(|| g.pop());
    let starts: Vec<u64> = waiting.map(|(_, starts)| starts).collect();
    assert_eq!(starts, [2, 1]);
    assert!(g.execs.is_empty());
}

/// A match that nobody hashed has no response yet. What an earlier scan found
/// does not end the next try, though that is no start.
#[test]
fn a_known_match_that_was_not_hashed_is_tried_again() {
    // The test binary has no `helper` to hash it with.
    let (sh, job, cookie) = scanned_again(LinkResult::Match(vec![0]));
    let g = sh.lock();
    assert_eq!(g.delayed.len(), 1, "not put off");
    assert!(sh.unanswered(&g, &job, 0, cookie));
}
