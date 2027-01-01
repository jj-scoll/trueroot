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
        let dir = tempfile::tempdir().unwrap();
        let text = format!(
            "state_dir = {:?}\necs_dir = {:?}\nav_enabled = true\nav_watch_dirs = []\n",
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
