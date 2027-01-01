//! Sigma detection over exec events (W6).
//!
//! Off unless `sigma_rules_dir` is set. A tap on the writer thread hands exec
//! events to a detection thread through a bounded queue; the thread evaluates
//! every loaded rule against a field view of each event and writes a
//! `sigma_match` alert. The web burst detector ([`burst`]) runs on the same
//! thread over the same execs (and a web runtime's own exit), writing
//! `web_burst`. Nothing here denies anything.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use trueroot_events::{Event, EventId, Rule, Threat, WebBurst};

use crate::clock::Clock;
use crate::pipeline::{EventSink, Pipeline, PipelineSnapshot};

use burst::Bursts;
use engine::Engine;
use load::{Class, Loaded, RuleSet};
use view::{Parents, Users};

pub mod burst;
pub mod check;
pub mod engine;
#[cfg(test)]
mod linpeas_pack;
pub mod load;
#[cfg(test)]
mod server_packs;
pub mod view;
#[cfg(test)]
mod web_pack;

/// Events the tap may queue for the detection thread.
pub const QUEUE: usize = 1024;
/// Entries in the detection thread's parent table.
pub const PARENTS: usize = 16_384;

/// Set by the daemon's SIGHUP handler; swapped by the detection thread only.
pub static RELOAD: AtomicBool = AtomicBool::new(false);

/// The detection stage's counters, read by the heartbeat for `status.json`.
#[derive(Debug, Default)]
pub struct SigmaStats {
    pub rules_loaded: AtomicU64,
    pub rules_skipped: AtomicU64,
    pub rules_unsupported: AtomicU64,
    pub rules_failed: AtomicU64,
    /// Why the rules directory was refused, on the latest load.
    pub load_error: Mutex<Option<String>>,
    /// Exec events every loaded rule evaluated without a panic.
    pub evaluated: AtomicU64,
    pub matches: AtomicU64,
    /// Exec events that never reached the detection thread: queue full,
    /// thread gone, or left in the queue when it stopped.
    pub dropped_input: AtomicU64,
    /// Rule evaluations that panicked.
    pub eval_panics: AtomicU64,
    pub parent_miss: AtomicU64,
    pub cmdline_maybe_truncated: AtomicU64,
    /// `web_burst` alerts raised (`burst`).
    pub web_bursts: AtomicU64,
    /// Web spawn execs whose session could not be told.
    pub web_burst_unattributed: AtomicU64,
    /// Web sessions dropped at the burst detector's cap.
    pub web_burst_sessions_evicted: AtomicU64,
    pub alive: AtomicBool,
}

/// The writer-thread end of the detection queue. Exec events, and the exit
/// of a web runtime that is its own session root, never blocking: a full or
/// closed queue, or a stopping detector, counts `dropped_input`.
pub struct TapSink {
    tx: SyncSender<Event>,
    stats: Arc<SigmaStats>,
    /// The detector's stop flag. Once set nothing more is queued, so the
    /// thread's count of what is left ends however fast execs arrive.
    stop: Arc<AtomicBool>,
}

impl EventSink for TapSink {
    /// Always `Ok`: detection losing an event is counted here, never a sink
    /// failure, and never slows the writer.
    fn write(&mut self, event: &Event) -> io::Result<()> {
        // Only execs and session-ending exits, so the alerts detection
        // writes are never fed back.
        if event.event.action != "exec" && !burst::is_root_exit(event) {
            return Ok(());
        }
        // `try_send` fails only on a full or closed queue.
        if self.stop.load(Ordering::Relaxed) || self.tx.try_send(event.clone()).is_err() {
            let n = self.stats.dropped_input.fetch_add(1, Ordering::Relaxed) + 1;
            if n % 1024 == 1 {
                log::warn!("sigma: exec event not evaluated, queue full or closed ({n} so far)");
            }
        }
        Ok(())
    }
}

/// The detection-thread end of the queue.
pub struct DetectInput {
    rx: Receiver<Event>,
    stats: Arc<SigmaStats>,
    stop: Arc<AtomicBool>,
}

/// A tap and the input it feeds, sharing one [`SigmaStats`] and stop flag.
pub fn channel(queue: usize) -> (TapSink, DetectInput) {
    let (tx, rx) = sync_channel(queue.max(1));
    let stats = Arc::new(SigmaStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    (
        TapSink {
            tx,
            stats: stats.clone(),
            stop: stop.clone(),
        },
        DetectInput { rx, stats, stop },
    )
}

pub struct DetectOpts {
    pub rules_dir: PathBuf,
    /// Sleep per event (`--test-sigma-delay-ms`); zero in production.
    pub delay: Duration,
    /// Read at every load, for the `User` field.
    pub passwd: PathBuf,
    /// Who must own the rules: 0 in the daemon, the euid in tests.
    pub owner: u32,
    /// `&RELOAD` in the daemon; a flag of its own in each test.
    pub reload: &'static AtomicBool,
}

pub struct Detector {
    thread: JoinHandle<()>,
    stop: Arc<AtomicBool>,
    stats: Arc<SigmaStats>,
}

impl Detector {
    pub fn spawn(
        input: DetectInput,
        alerts: SyncSender<Event>,
        engine: Box<dyn Engine + Send>,
        clock: Arc<dyn Clock>,
        opts: DetectOpts,
    ) -> Detector {
        let stats = input.stats.clone();
        let stop = input.stop.clone();
        let worker = Worker {
            input,
            alerts,
            engine,
            clock,
            opts,
            stop: stop.clone(),
            set: RuleSet::default(),
            ids: Vec::new(),
            users: Users::default(),
            parents: Parents::new(PARENTS),
            bursts: Bursts::new(burst::SESSIONS),
        };
        let thread = thread::Builder::new()
            .name("trueroot-detect".into())
            .spawn(move || worker.run())
            .expect("spawning the detection thread");
        Detector {
            thread,
            stop,
            stats,
        }
    }

    pub fn stats(&self) -> Arc<SigmaStats> {
        self.stats.clone()
    }

    /// Sets the stop flag and joins. The thread counts what is left in the
    /// queue as `dropped_input` on its way out.
    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        if self.thread.join().is_err() {
            log::error!("sigma: detection thread panicked");
        }
    }
}

/// Clears `alive` however the thread ends, a panic included.
struct AliveGuard(Arc<SigmaStats>);

impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.alive.store(false, Ordering::Relaxed);
    }
}

/// The detection thread's state.
struct Worker {
    input: DetectInput,
    alerts: SyncSender<Event>,
    engine: Box<dyn Engine + Send>,
    clock: Arc<dyn Clock>,
    opts: DetectOpts,
    stop: Arc<AtomicBool>,
    set: RuleSet,
    /// `rule.id` of each loaded rule, in `set.rules` order.
    ids: Vec<String>,
    users: Users,
    parents: Parents,
    bursts: Bursts,
}

/// Longest single sleep of `--test-sigma-delay-ms`, so a stop is seen soon.
const DELAY_SLICE: Duration = Duration::from_millis(10);
/// How long the thread waits for an event before checking its flags again.
const POLL: Duration = Duration::from_millis(100);

impl Worker {
    fn run(mut self) {
        let stats = self.input.stats.clone();
        stats.alive.store(true, Ordering::Relaxed);
        let _alive = AliveGuard(stats.clone());
        self.load();
        // Both flags are checked on every pass, so neither a stop nor a
        // reload waits for the queue to empty.
        while !self.stop.load(Ordering::Relaxed) {
            if self.opts.reload.swap(false, Ordering::Relaxed) {
                log::info!("SIGHUP: reloading the Sigma rules");
                self.load();
            }
            let event = match self.input.rx.recv_timeout(POLL) {
                Ok(e) => e,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            };
            if event.event.action == "exit" {
                self.bursts.exit(&event);
                continue;
            }
            if !self.evaluate(&event) {
                log::warn!("sigma: the pipeline is gone; detection stops");
                break;
            }
            self.pause();
        }
        let mut left = 0u64;
        while self.input.rx.try_recv().is_ok() {
            left += 1;
        }
        stats.dropped_input.fetch_add(left, Ordering::Relaxed);
    }

    /// Loads the rules directory. A load whose directory is refused keeps
    /// the previous set (none at start) and records why.
    fn load(&mut self) {
        let stats = &self.input.stats;
        let set = load::load_dir_with(&self.opts.rules_dir, &*self.engine, self.opts.owner);
        if let Some(e) = &set.report.load_error {
            log::error!(
                "sigma: rules not loaded, keeping the previous {} rules: {e}",
                self.set.rules.len()
            );
            *lock(&stats.load_error) = Some(e.clone());
            return;
        }
        let mut n = [0u64; 4];
        for (path, class) in &set.report.per_file {
            match class {
                Class::Loaded => n[0] += 1,
                Class::SkippedLogsource => n[1] += 1,
                Class::Unsupported(_) => n[2] += 1,
                Class::Failed(why) => {
                    n[3] += 1;
                    log::warn!("sigma: {} failed to load: {why}", path.display());
                }
            }
        }
        let root = std::path::absolute(&self.opts.rules_dir).unwrap_or_default();
        self.ids = set.rules.iter().map(|l| rule_id(l, &root)).collect();
        self.set = set;
        self.users = match trueroot_common::fsid::read_lossy(&self.opts.passwd) {
            Ok(t) => Users::parse(&t),
            Err(e) => {
                log::warn!(
                    "sigma: reading {}: {e}; User is the numeric uid",
                    self.opts.passwd.display()
                );
                Users::default()
            }
        };
        for (stat, v) in [
            &stats.rules_loaded,
            &stats.rules_skipped,
            &stats.rules_unsupported,
            &stats.rules_failed,
        ]
        .into_iter()
        .zip(n)
        {
            stat.store(v, Ordering::Relaxed);
        }
        *lock(&stats.load_error) = None;
        log::info!(
            "sigma: {} rules loaded, {} skipped (logsource), {} unsupported, {} failed",
            n[0],
            n[1],
            n[2],
            n[3]
        );
    }

    /// Evaluates every rule on one exec event. False when the pipeline's
    /// event channel is gone.
    fn evaluate(&mut self, event: &Event) -> bool {
        let stats = &self.input.stats;
        self.parents.record(event);
        let built = view::build(event, &self.parents, &self.users);
        if built.parent_miss {
            stats.parent_miss.fetch_add(1, Ordering::Relaxed);
        }
        if built.maybe_truncated {
            stats
                .cmdline_maybe_truncated
                .fetch_add(1, Ordering::Relaxed);
        }
        let mut panicked = false;
        let mut marker = false;
        for (l, id) in self.set.rules.iter().zip(&self.ids) {
            match catch_unwind(AssertUnwindSafe(|| l.rule.matches(&built.view))) {
                Ok(false) => {}
                Ok(true) => {
                    stats.matches.fetch_add(1, Ordering::Relaxed);
                    marker |= id == burst::MARKER_RULE;
                    let info = l.rule.info();
                    let ts = self.clock.now_utc();
                    let mut alert = Event::sigma_match(
                        ts,
                        EventId::new_at(ts),
                        event,
                        Rule {
                            id: id.clone(),
                            name: info.title.clone(),
                            ruleset: Some(l.ruleset.clone()),
                            license: l.license.clone(),
                            author: None,
                        },
                        info.level.as_deref().unwrap_or("unknown"),
                    );
                    alert.threat = Threat::from_sigma_tags(&info.tags);
                    if self.alerts.send(alert).is_err() {
                        return false;
                    }
                }
                Err(_) => {
                    panicked = true;
                    let n = stats.eval_panics.fetch_add(1, Ordering::Relaxed) + 1;
                    if n % 1024 == 1 {
                        log::error!(
                            "sigma: rule {} panicked; the event is counted as not evaluated ({n} so far)",
                            l.path.display()
                        );
                    }
                }
            }
        }
        if !panicked {
            stats.evaluated.fetch_add(1, Ordering::Relaxed);
        }
        let found = self.bursts.exec(event, marker);
        stats
            .web_burst_unattributed
            .store(self.bursts.unattributed, Ordering::Relaxed);
        stats
            .web_burst_sessions_evicted
            .store(self.bursts.evicted, Ordering::Relaxed);
        found.into_iter().all(|b| self.send_burst(event, b))
    }

    /// Writes one `web_burst` alert about `event`. False when the pipeline's
    /// event channel is gone.
    fn send_burst(&self, event: &Event, b: WebBurst) -> bool {
        self.input.stats.web_bursts.fetch_add(1, Ordering::Relaxed);
        let ts = self.clock.now_utc();
        let rule = Rule {
            id: burst::RULE_ID.to_owned(),
            name: burst::RULE_NAME.to_owned(),
            ruleset: None,
            license: None,
            author: None,
        };
        let alert = Event::web_burst(ts, EventId::new_at(ts), event, rule, b);
        self.alerts.send(alert).is_ok()
    }

    /// `--test-sigma-delay-ms`, in slices so a stop is seen within one.
    fn pause(&self) {
        let end = Instant::now() + self.opts.delay;
        while !self.stop.load(Ordering::Relaxed) {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(DELAY_SLICE));
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The rule's Sigma `id`, else `<ruleset>/<path below the rule set's
/// directory>`, since `rule.id` is required in the event.
fn rule_id(l: &Loaded, root: &Path) -> String {
    if let Some(id) = &l.rule.info().id {
        return id.clone();
    }
    let base = if l.ruleset == load::LOCAL {
        root.to_owned()
    } else {
        root.join(&l.ruleset)
    };
    let rel = l.path.strip_prefix(&base).unwrap_or(&l.path);
    format!("{}/{}", l.ruleset, rel.display())
}

/// The only place either is stopped: the detector first (it holds a
/// pipeline sender, so the writer cannot end before it), then the pipeline.
pub fn shutdown(
    detector: Option<Detector>,
    pipeline: Pipeline,
    until: Instant,
) -> PipelineSnapshot {
    if let Some(d) = detector {
        d.stop();
    }
    pipeline.shutdown_by(until)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Instant;
    use trueroot_events::{
        EntityId, EventId, Lineage, MatchKind, Mode, Process, Tag, TagOrigin, User,
    };

    use engine::FakeEngine;

    const BOOT: &str = "0123456789abcdef0123456789abcdef";
    const MARKER: &str = "/bin/marker";

    fn me() -> u32 {
        // SAFETY: geteuid(2) cannot fail.
        unsafe { libc::geteuid() }
    }

    fn ts() -> jiff::Timestamp {
        "2026-12-01T00:00:00Z".parse().unwrap()
    }

    fn clock() -> Arc<dyn Clock> {
        Arc::new(FakeClock::new(ts()))
    }

    fn exec(pid: u32, exe: &str) -> Event {
        let process = Process {
            entity_id: EntityId::new(BOOT, pid, u64::from(pid) * 1000),
            pid,
            executable: exe.into(),
            args: vec![exe.into()],
            parent: None,
            exit_code: None,
        };
        Event::process_exec(
            ts(),
            EventId::new_at(ts()),
            process,
            Some(User::new("0", "0")),
            Lineage::new(vec![]),
        )
    }

    fn exit(pid: u32) -> Event {
        let mut e = exec(pid, "/bin/x");
        e.event.action = "exit".into();
        e
    }

    fn put(p: &Path, text: &str) {
        fs::write(p, text).unwrap();
        fs::set_permissions(p, Permissions::from_mode(0o644)).unwrap();
    }

    fn marker_rule(id: &str, extra: &str) -> String {
        format!(
            "id: {id}\ntitle: Marker {id}\nlevel: high\nlicense: MIT\n{extra}\
             logsource:\n  category: process_creation\n  product: linux\n\
             fields: Image\nmatch: {MARKER}\n"
        )
    }

    /// A rules directory with `rules` as `<name>.yml` files.
    fn rules_dir(rules: &[(&str, String)]) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("rules");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        for (name, text) in rules {
            put(&dir.join(format!("{name}.yml")), text);
        }
        put(&d.path().join("passwd"), "root:x:0:0::/root:/bin/sh\n");
        (d, dir)
    }

    fn opts(dir: &Path, delay: Duration) -> DetectOpts {
        DetectOpts {
            rules_dir: dir.to_owned(),
            delay,
            passwd: dir.parent().unwrap().join("passwd"),
            owner: me(),
            reload: Box::leak(Box::new(AtomicBool::new(false))),
        }
    }

    fn load(stat: &AtomicU64) -> u64 {
        stat.load(Ordering::Relaxed)
    }

    /// Polls `cond` for up to `within`.
    fn eventually(within: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + within;
        while Instant::now() < end {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        cond()
    }

    /// A detector over `dir` with its tap and alert receiver.
    fn start(
        dir: &Path,
        delay: Duration,
        queue: usize,
    ) -> (Detector, TapSink, Receiver<Event>, &'static AtomicBool) {
        let (tap, input) = channel(queue);
        let (atx, arx) = sync_channel(64);
        let o = opts(dir, delay);
        let reload = o.reload;
        let d = Detector::spawn(input, atx, Box::new(FakeEngine), clock(), o);
        (d, tap, arx, reload)
    }

    #[test]
    fn tap_forwards_exec_only() {
        let (mut tap, input) = channel(QUEUE);
        let alert = Event::sigma_match(
            ts(),
            EventId::new_at(ts()),
            &exec(2, MARKER),
            trueroot_events::Rule {
                id: "x".into(),
                name: "x".into(),
                ruleset: None,
                license: None,
                author: None,
            },
            "high",
        );
        for e in [exec(1, "/bin/a"), exit(1), alert] {
            tap.write(&e).unwrap();
        }
        let got = input.rx.recv_timeout(Duration::from_millis(200)).unwrap();
        assert_eq!(got.event.action, "exec");
        assert_eq!(
            input.rx.recv_timeout(Duration::from_millis(50)).err(),
            Some(RecvTimeoutError::Timeout)
        );
        assert_eq!(load(&input.stats.dropped_input), 0);
    }

    /// A spawn of web session `root` (WEB_RUNTIME origin) running `args`.
    fn spawn(pid: u32, root: u32, exe: &str, args: &[&str]) -> Event {
        let mut e = exec(pid, exe);
        e.process.as_mut().unwrap().args = args.iter().map(|a| (*a).to_owned()).collect();
        let mut l = Lineage::new(vec![Tag::WebRuntime, Tag::WebSpawn]);
        l.tag_origin = vec![TagOrigin {
            tag: Tag::WebRuntime,
            entity: EntityId::new(BOOT, root, u64::from(root) * 1000),
            match_kind: MatchKind::Exe,
            catalogue_id: None,
        }];
        e.lineage = Some(l);
        e
    }

    /// The exit of web runtime `pid`, its own WEB_RUNTIME origin.
    fn root_exit(pid: u32) -> Event {
        let mut e = spawn(pid, pid, "/usr/sbin/webd", &["webd"]);
        e.event.action = "exit".into();
        e.lineage.as_mut().unwrap().tags = Some(vec![Tag::WebRuntime]);
        e
    }

    const WORDS: [&str; 20] = [
        "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
        "sierra", "tango",
    ];

    /// The tap hands a web runtime's own exit to the detector too, so its
    /// burst state ends with it; other exits stay out.
    #[test]
    fn tap_forwards_a_web_root_exit() {
        let (mut tap, input) = channel(QUEUE);
        let mut worker_exit = spawn(11, 10, "/usr/sbin/webd", &["webd"]);
        worker_exit.event.action = "exit".into();
        for e in [worker_exit, exit(1), root_exit(10)] {
            tap.write(&e).unwrap();
        }
        let got = input.rx.recv_timeout(Duration::from_millis(200)).unwrap();
        assert_eq!(got.event.action, "exit");
        assert_eq!(got.process.unwrap().pid, 10);
        assert!(input.rx.recv_timeout(Duration::from_millis(50)).is_err());
    }

    /// Twenty distinct command lines from one web session: one `web_burst`
    /// alert naming the session, with no Sigma rule loaded.
    #[test]
    fn burst_raises_web_burst() {
        let (_d, dir) = rules_dir(&[]);
        let (det, mut tap, alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        for (i, w) in WORDS.iter().enumerate() {
            let cmd = format!("echo {w}");
            tap.write(&spawn(100 + i as u32, 10, "/bin/sh", &["sh", "-c", &cmd]))
                .unwrap();
        }
        let a = alerts.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(a.event.action, "web_burst");
        let r = a.rule.as_ref().unwrap();
        assert_eq!(r.id, burst::RULE_ID);
        let b = a.lineage.as_ref().unwrap().burst.as_ref().unwrap();
        assert_eq!(b.session, Some(EntityId::new(BOOT, 10, 10_000)));
        assert_eq!(b.count, 20);
        assert_eq!(b.last_command_line, "sh -c echo tango");
        assert_eq!(a.process.as_ref().unwrap().pid, 119);
        assert!(eventually(Duration::from_secs(1), || load(&s.web_bursts) == 1));
        assert!(alerts.recv_timeout(Duration::from_millis(100)).is_err());
        det.stop();
    }

    /// The marker half counts the marker rule's matches: the fifth batch
    /// raises a `web_burst` after its `sigma_match`.
    #[test]
    fn marker_matches_feed_the_marker_half() {
        let (_d, dir) = rules_dir(&[("m", marker_rule(burst::MARKER_RULE, ""))]);
        let (det, mut tap, alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || load(&s.rules_loaded) == 1));
        for i in 0..5 {
            tap.write(&spawn(100 + i, 10, MARKER, &["sh", "-c", "echo ==="]))
                .unwrap();
        }
        let got: Vec<String> = (0..6)
            .map(|_| alerts.recv_timeout(Duration::from_secs(2)).unwrap())
            .map(|a| a.event.action)
            .collect();
        assert_eq!(got[..5], ["sigma_match"; 5]);
        assert_eq!(got[5], "web_burst");
        det.stop();
    }

    /// A web runtime's exit drops its session: nineteen spawns before it
    /// and one after are not a burst.
    #[test]
    fn root_exit_ends_the_burst_state() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("sentinel", ""))]);
        let (det, mut tap, alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || load(&s.rules_loaded) == 1));
        for (i, w) in WORDS.iter().enumerate() {
            if i == 19 {
                tap.write(&root_exit(10)).unwrap();
            }
            let cmd = format!("echo {w}");
            tap.write(&spawn(100 + i as u32, 10, "/bin/sh", &["sh", "-c", &cmd]))
                .unwrap();
        }
        // Processed in order: the sentinel's alert comes after them all.
        tap.write(&exec(1, MARKER)).unwrap();
        let a = alerts.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(a.event.action, "sigma_match");
        assert_eq!(load(&s.web_bursts), 0);
        det.stop();
    }

    #[test]
    fn full_queue_counts_and_never_blocks() {
        let (mut tap, input) = channel(1);
        let e = exec(1, "/bin/a");
        let t = Instant::now();
        for _ in 0..100 {
            tap.write(&e).unwrap();
        }
        assert!(
            t.elapsed() < Duration::from_millis(100),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(load(&input.stats.dropped_input), 99);
    }

    #[test]
    fn match_emits_sigma_match() {
        let tags = "tags: attack.execution, attack.t1059.004\n";
        let (_d, dir) = rules_dir(&[("m", marker_rule("7f0c", tags))]);
        let (det, mut tap, alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || load(&s.rules_loaded) == 1));
        let e = exec(1, MARKER);
        tap.write(&e).unwrap();
        let a = alerts.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(a.event.action, "sigma_match");
        let r = a.rule.as_ref().unwrap();
        assert_eq!(r.id, "7f0c");
        assert_eq!(r.name, "Marker 7f0c");
        assert_eq!(r.ruleset.as_deref(), Some("local"));
        assert_eq!(r.license.as_deref(), Some("MIT"));
        let l = a.lineage.as_ref().unwrap();
        assert_eq!(l.mode, Some(Mode::Audit));
        assert_eq!(l.reason.as_deref(), Some("sigma high: Marker 7f0c"));
        assert_eq!(a.event.severity, Some(73));
        let t = a.threat.as_ref().unwrap();
        assert_eq!(t.technique.id, ["T1059"]);
        assert_eq!(t.technique.subtechnique.as_ref().unwrap().id, ["T1059.004"]);
        assert_eq!(a.process, e.process);
        assert!(eventually(Duration::from_secs(1), || load(&s.evaluated) == 1));
        assert_eq!(load(&s.matches), 1);
        det.stop();
    }

    #[test]
    fn rule_without_id_gets_ruleset_path() {
        let (_d, dir) = rules_dir(&[]);
        let acme = dir.join("acme");
        fs::create_dir(&acme).unwrap();
        fs::set_permissions(&acme, Permissions::from_mode(0o755)).unwrap();
        let text = marker_rule("x", "").replace("id: x\n", "");
        put(&acme.join("noid.yml"), &text);
        put(&dir.join("top.yml"), &text);
        let (det, mut tap, alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || load(&s.rules_loaded) == 2));
        tap.write(&exec(1, MARKER)).unwrap();
        let mut ids: Vec<String> = (0..2)
            .map(|_| {
                let a = alerts.recv_timeout(Duration::from_secs(2)).unwrap();
                a.rule.unwrap().id
            })
            .collect();
        ids.sort();
        assert_eq!(ids, ["acme/noid.yml", "local/top.yml"]);
        det.stop();
    }

    #[test]
    fn panicking_rule_counted_next_evaluated() {
        let (_d, dir) = rules_dir(&[("p", marker_rule("p", "panic: once\n"))]);
        let (det, mut tap, alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || load(&s.rules_loaded) == 1));
        tap.write(&exec(1, MARKER)).unwrap();
        tap.write(&exec(2, MARKER)).unwrap();
        let a = alerts.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(a.process.unwrap().pid, 2);
        assert_eq!(load(&s.eval_panics), 1);
        assert!(alerts.recv_timeout(Duration::from_millis(100)).is_err());
        assert!(eventually(Duration::from_secs(1), || load(&s.evaluated) == 1));
        det.stop();
    }

    #[test]
    fn stop_counts_leftover() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("m", ""))]);
        let (det, mut tap, _alerts, _) = start(&dir, Duration::from_secs(1), 8);
        let s = det.stats();
        for i in 0..5 {
            tap.write(&exec(i, "/bin/a")).unwrap();
        }
        let t = Instant::now();
        det.stop();
        assert!(
            t.elapsed() < Duration::from_millis(1500),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(load(&s.evaluated) + load(&s.dropped_input), 5);
    }

    /// A thread that writes execs into `tap` until `done`.
    fn feeder(mut tap: TapSink, done: Arc<AtomicBool>) -> JoinHandle<()> {
        std::thread::spawn(move || {
            let e = exec(1, "/bin/a");
            while !done.load(Ordering::Relaxed) {
                tap.write(&e).unwrap();
            }
        })
    }

    #[test]
    fn stop_under_steady_input() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("m", ""))]);
        let (det, tap, _alerts, _) = start(&dir, Duration::ZERO, 16);
        let s = det.stats();
        let done = Arc::new(AtomicBool::new(false));
        let f = feeder(tap, done.clone());
        assert!(eventually(Duration::from_secs(2), || load(&s.evaluated) > 100));
        let t = Instant::now();
        det.stop();
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        done.store(true, Ordering::Relaxed);
        f.join().unwrap();
    }

    /// Once a stop is asked for, the tap queues nothing more, so the
    /// thread's count of what is left ends however fast execs arrive.
    #[test]
    fn tap_queues_nothing_once_stopping() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("m", ""))]);
        let (det, mut tap, alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || load(&s.rules_loaded) == 1));
        // 64 alerts fill the unread alert channel; the 65th match blocks the
        // thread in its send, and the 66th exec stays queued.
        for i in 0..66 {
            tap.write(&exec(i, MARKER)).unwrap();
        }
        assert!(eventually(Duration::from_secs(2), || load(&s.matches) == 65));
        det.stop.store(true, Ordering::Relaxed);
        tap.write(&exec(100, "/bin/a")).unwrap();
        assert_eq!(load(&s.dropped_input), 1);
        drop(alerts);
        det.stop();
        assert_eq!(load(&s.dropped_input), 2);
    }

    #[test]
    fn a_user_name_that_is_not_utf8_leaves_the_others_known() {
        let by_name = "\
title: By user name
id: 7c0a4f0e-3f55-4a0e-9d8f-2b1f6f0f7a11
status: test
level: high
license: MIT
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    User: root
  condition: selection
";
        let (d, dir) = rules_dir(&[("u", by_name.into())]);
        fs::write(
            d.path().join("passwd"),
            b"root:x:0:0::/root:/bin/sh\nbob:x:1001:1001:\xff:/home/bob:/bin/sh\n",
        )
        .unwrap();
        let (mut tap, input) = channel(16);
        let (atx, alerts) = sync_channel(64);
        let engine = Box::new(engine::SigmaEval);
        let det = Detector::spawn(input, atx, engine, clock(), opts(&dir, Duration::ZERO));
        tap.write(&exec(1, "/bin/a")).unwrap();
        let got = alerts.recv_timeout(Duration::from_secs(2));
        det.stop();
        assert_eq!(got.unwrap().event.action, "sigma_match");
    }

    #[test]
    fn reload_under_steady_input() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("m", ""))]);
        let (det, tap, _alerts, reload) = start(&dir, Duration::ZERO, 16);
        let s = det.stats();
        let done = Arc::new(AtomicBool::new(false));
        let f = feeder(tap, done.clone());
        assert!(eventually(Duration::from_secs(2), || load(&s.evaluated) > 100));
        put(&dir.join("n.yml"), &marker_rule("n", ""));
        reload.store(true, Ordering::Relaxed);
        assert!(
            eventually(Duration::from_millis(500), || load(&s.rules_loaded) == 2),
            "rules_loaded {}",
            load(&s.rules_loaded)
        );
        done.store(true, Ordering::Relaxed);
        f.join().unwrap();
        det.stop();
    }

    #[test]
    fn failed_reload_keeps_previous_set() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("m", ""))]);
        let (det, mut tap, alerts, reload) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || load(&s.rules_loaded) == 1));
        fs::set_permissions(&dir, Permissions::from_mode(0o775)).unwrap();
        reload.store(true, Ordering::Relaxed);
        assert!(eventually(Duration::from_secs(2), || s
            .load_error
            .lock()
            .unwrap()
            .is_some()));
        assert_eq!(load(&s.rules_loaded), 1);
        tap.write(&exec(1, MARKER)).unwrap();
        let a = alerts.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(a.rule.unwrap().id, "m");
        det.stop();
    }

    #[test]
    fn load_error_at_start_is_recorded() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("m", ""))]);
        fs::set_permissions(&dir, Permissions::from_mode(0o775)).unwrap();
        let (det, _tap, _alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || s
            .load_error
            .lock()
            .unwrap()
            .is_some()));
        assert_eq!(load(&s.rules_loaded), 0);
        assert!(s.alive.load(Ordering::Relaxed));
        det.stop();
    }

    #[test]
    fn alive_false_after_thread_exit() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("m", ""))]);
        let (det, _tap, _alerts, _) = start(&dir, Duration::ZERO, QUEUE);
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || s
            .alive
            .load(Ordering::Relaxed)));
        det.stop();
        assert!(!s.alive.load(Ordering::Relaxed));
    }

    /// Collects every event the writer hands it.
    struct Capture(Arc<Mutex<Vec<Event>>>);

    impl EventSink for Capture {
        fn write(&mut self, event: &Event) -> io::Result<()> {
            lock(&self.0).push(event.clone());
            Ok(())
        }
    }

    /// Task 8: the detector holds a pipeline sender, so it must stop first;
    /// `shutdown` returns, and the exec and its alert both reached the sinks.
    #[test]
    fn pipeline_shutdown_returns_with_detector() {
        let (_d, dir) = rules_dir(&[("m", marker_rule("7f0c", ""))]);
        let (tap, input) = channel(QUEUE);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sinks: Vec<Box<dyn EventSink + Send>> =
            vec![Box::new(tap), Box::new(Capture(seen.clone()))];
        let pipeline = Pipeline::start(
            crate::entity::EntityCache::new(BOOT.into(), 64),
            sinks,
            clock(),
            64,
            None,
        );
        let det = Detector::spawn(
            input,
            pipeline.event_sender(),
            Box::new(FakeEngine),
            clock(),
            opts(&dir, Duration::ZERO),
        );
        let s = det.stats();
        assert!(eventually(Duration::from_secs(2), || load(&s.rules_loaded) == 1));
        let host = pipeline.event_sender();
        host.send(exec(1, MARKER)).unwrap();
        drop(host);
        assert!(eventually(Duration::from_secs(2), || load(&s.matches) == 1));

        let (done_tx, done_rx) = sync_channel(1);
        thread::spawn(move || {
            let _ = done_tx.send(shutdown(Some(det), pipeline, Instant::now()));
        });
        if let Err(RecvTimeoutError::Timeout) = done_rx.recv_timeout(Duration::from_secs(2)) {
            panic!("shutdown did not return in 2s");
        }
        let actions: Vec<String> = lock(&seen).iter().map(|e| e.event.action.clone()).collect();
        assert!(actions.iter().any(|a| a == "exec"), "{actions:?}");
        assert!(actions.iter().any(|a| a == "sigma_match"), "{actions:?}");
    }
}
