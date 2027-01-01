//! What the scanner logs while it cannot read its rule store. In a process of
//! its own, as the log is one for all threads and the lines name no store.

use std::fs;
use std::io;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use trueroot::av::manager::Manager;
use trueroot::av::rules::RuleStore;
use trueroot::clock::SystemClock;
use trueroot::config::Config;

struct Capture(Mutex<Vec<String>>);

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        self.0.lock().unwrap().push(r.args().to_string());
    }
    fn flush(&self) {}
}

static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));

/// The store is looked at every second for as long as that lasts.
#[test]
fn a_rule_store_that_cannot_be_read_is_logged_once() {
    log::set_logger(&CAPTURE).unwrap();
    // As in `main`.
    log::set_max_level(log::LevelFilter::Info);
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "state_dir = {:?}\necs_dir = {:?}\nav_enabled = true\nav_watch_dirs = []\n",
        dir.path().join("state"),
        dir.path().join("ecs"),
    );
    let cfg = Config::parse(&text).unwrap();
    let store = RuleStore::load(&cfg.sigs_dir()).unwrap();
    // Root can list any folder, but not a file.
    fs::create_dir_all(cfg.sigs_dir().parent().unwrap()).unwrap();
    fs::write(cfg.sigs_dir(), "").unwrap();
    assert!(RuleStore::load(&cfg.sigs_dir()).is_err());
    let (tx, _rx) = sync_channel(64);
    let mgr = Manager::start(&cfg, store, tx, Arc::new(SystemClock), || {
        Err(io::Error::other("no worker in this test"))
    });
    let lines = || {
        let all = CAPTURE.0.lock().unwrap();
        let about = all.iter().filter(|l| l.contains("reading the rule store"));
        about.cloned().collect::<Vec<_>>()
    };
    let start = Instant::now();
    while lines().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(30), "not logged");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(3500));
    assert_eq!(lines().len(), 1, "{:?}", lines());
    mgr.shutdown();
}
