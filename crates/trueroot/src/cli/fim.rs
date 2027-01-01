//! `trueroot fim status | findings | accept | check | apply | scan |
//! verify-baseline`.
//!
//! Reading (`status`, `findings`, `verify-baseline`, `check`) needs no
//! daemon: the baseline under `fim_dir()` is read directly. Changing
//! anything (`accept`, `apply`, `scan`) is the daemon's: the command writes
//! a request file under `fim_dir()/requests`, sends SIGHUP and waits for the
//! answer in `status.json` (`fim.last_request`). There is no way to accept
//! every finding at once: each one, or one package transaction, is named.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use trueroot_events::{EventId, FimState};

use super::{
    EXIT_ERROR, EXIT_MALFORMED_ID, EXIT_NOT_FOUND, EXIT_NOT_RUNNING, EXIT_PERMISSION, sanitize,
};
use crate::config::Config;
use crate::fim::baseline::{self, Baseline, ChainError, Record};
use crate::fim::hasher::{self, HashOutcome};
use crate::fim::journal::{Request, RequestAction, RequestResult};
use crate::fim::judge::TruthAnswer;
use crate::fim::{self, scan, truth, watch};
use crate::secure;
use crate::status::{self, Status};
use crate::token_bucket::TokenBucket;

/// `findings --exit-code`: a finding is open. `accept`, `apply`, `scan`:
/// the daemon refused.
pub const EXIT_OPEN_OR_REFUSED: u8 = 1;
/// `check` / `apply`: the watch file is invalid.
pub const EXIT_INVALID: u8 = 2;
/// How long a request waits for the daemon. A scan of the whole watch set
/// is rate-limited, so this is generous.
pub const REQUEST_WAIT: Duration = Duration::from_secs(120);

fn io_code(e: &std::io::Error) -> u8 {
    if e.kind() == ErrorKind::PermissionDenied {
        EXIT_PERMISSION
    } else {
        EXIT_ERROR
    }
}

/// The daemon's status, when it is running.
fn live_status(cfg: &Config) -> Result<Status, u8> {
    let path = cfg.run_dir.join(status::FILE_NAME);
    let raw = match fs::read(&path) {
        Ok(r) => r,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            eprintln!("trueroot: permission denied reading {}", path.display());
            return Err(EXIT_PERMISSION);
        }
        Err(e) => {
            eprintln!(
                "trueroot: daemon not running: reading {}: {e}",
                path.display()
            );
            return Err(EXIT_NOT_RUNNING);
        }
    };
    let st: Status = serde_json::from_slice(&raw).map_err(|e| {
        eprintln!("trueroot: {} does not parse: {e}", path.display());
        EXIT_ERROR
    })?;
    if !super::status::pid_alive(st.pid, &cfg.pid_path()) {
        eprintln!("trueroot: daemon not running (pid {} is dead)", st.pid);
        return Err(EXIT_NOT_RUNNING);
    }
    Ok(st)
}

pub fn status(cfg: &Config, json: bool) -> u8 {
    let st = match live_status(cfg) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let Some(f) = st.fim else {
        if json {
            println!("null");
        } else {
            println!("file integrity: disabled (fim_enabled = false)");
        }
        return 0;
    };
    if json {
        return match serde_json::to_string_pretty(&f) {
            Ok(s) => {
                println!("{s}");
                0
            }
            Err(e) => {
                eprintln!("trueroot: {e}");
                EXIT_ERROR
            }
        };
    }
    let lost: Vec<String> = f.lost.iter().map(|(k, n)| format!("{k} {n}")).collect();
    let head = f.baseline_head.as_ref().map_or_else(
        || "none".to_owned(),
        |h| format!("{} {}", h.seq, sanitize(&h.sha256)),
    );
    let sources: Vec<String> = f
        .truth_sources
        .iter()
        .map(|s| format!("{} {}", sanitize(&s.name), sanitize(&s.state)))
        .collect();
    let or_none = |v: &[String]| {
        if v.is_empty() {
            "none".to_owned()
        } else {
            v.join(", ")
        }
    };
    println!("state:          {}", sanitize(&f.state));
    println!("capture:        {}", sanitize(&f.capture));
    println!("mode:           {}", f.mode.as_str());
    println!(
        "watched:        {} files, {} directories",
        f.watched_files, f.watched_dirs
    );
    println!("open findings:  {}", f.findings_open);
    println!(
        "baseline:       {}, head {head}",
        if f.baseline_ok { "ok" } else { "BROKEN" }
    );
    if let Some(id) = &f.broken_finding {
        println!(
            "                rebuild with: trueroot fim accept --rebuild-baseline-after-break {}",
            sanitize(id)
        );
    }
    println!("lost:           {}", or_none(&lost));
    println!(
        "waiting:        {} to settle (oldest {} ms), {} dirty roots, {} held",
        f.hash_backlog, f.oldest_settle_ms, f.dirty_roots, f.held
    );
    println!(
        "not hashed:     {} by size, {} unreadable, {} too deep",
        f.skipped_by_size, f.unreadable, f.too_deep
    );
    println!(
        "hasher:         {} bytes/s, idle priority {}",
        f.hasher_bytes_per_s,
        if f.hasher_idle { "yes" } else { "no" }
    );
    println!(
        "counters:       {} events, {} scans, {} unchanged, {} repeats, {} weak accepts, {} expired opens",
        f.events, f.scans, f.noop, f.repeats, f.weak_accepts, f.expired_opens
    );
    println!(
        "errors:         {} state writes ({} records waiting), {} truth lookups, {} watch overflows",
        f.state_write_errors, f.unwritten, f.truth_errors, f.watch_overflow
    );
    if let Some(e) = &f.watch_error {
        println!("watch set:      DEFAULT IN USE: {}", sanitize(e));
    }
    println!("truth sources:  {}", or_none(&sources));
    println!(
        "last reconcile: {}",
        f.last_reconcile
            .map_or("never".to_owned(), |t| t.to_string())
    );
    0
}

/// One finding the baseline still holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub event_id: String,
    pub open: bool,
    pub seq: u64,
    pub at: String,
    pub rule: Option<String>,
    pub path: String,
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<FimState>,
}

fn row(r: &Record, open: bool) -> Row {
    Row {
        event_id: r.event_id.clone().unwrap_or_default(),
        open,
        seq: r.seq,
        at: r.ts.to_string(),
        rule: r.rule.clone(),
        path: String::from_utf8_lossy(&r.path).into_owned(),
        deleted: r.deleted,
        txn: r.txn.clone(),
        // A `redact` set's hash stays in the baseline.
        state: r.state.clone().map(|s| FimState {
            sha256: s.sha256.filter(|_| !r.redacted),
            ..s
        }),
    }
}

fn read_baseline(cfg: &Config) -> Result<Baseline, u8> {
    let dir = cfg.fim_dir();
    if let Err(e) = fs::read_dir(&dir)
        && e.kind() == ErrorKind::PermissionDenied
    {
        eprintln!(
            "trueroot: permission denied reading {}: run as root, e.g. with sudo",
            dir.display()
        );
        return Err(EXIT_PERMISSION);
    }
    let (b, r) = Baseline::read(&dir);
    match r {
        Ok(()) => Ok(b),
        Err(e @ ChainError::Io(_)) => {
            eprintln!("trueroot: {e}");
            Err(EXIT_ERROR)
        }
        Err(e) => {
            eprintln!(
                "trueroot: the baseline does not verify: {e}\n\
                 what follows is its last valid part; see `trueroot fim status`"
            );
            Ok(b)
        }
    }
}

/// The findings the baseline holds: the open ones, and accepted ones whose
/// path has not changed since. An accepted finding that a later change
/// replaced is in the event store only.
pub fn list(cfg: &Config, open_only: bool) -> Result<Vec<Row>, u8> {
    let b = read_baseline(cfg)?;
    let open = b.open_findings();
    let mut rows: Vec<Row> = open.iter().map(|r| row(r, true)).collect();
    if !open_only {
        rows.extend(
            b.records()
                .filter(|r| r.is_finding() && !open.iter().any(|o| o.event_id == r.event_id))
                .map(|r| row(r, false)),
        );
    }
    rows.sort_by_key(|r| r.seq);
    Ok(rows)
}

pub fn findings(cfg: &Config, open_only: bool, exit_code: bool, json: bool) -> u8 {
    let rows = match list(cfg, open_only) {
        Ok(r) => r,
        Err(code) => return code,
    };
    if json {
        match serde_json::to_string_pretty(&rows) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("trueroot: {e}");
                return EXIT_ERROR;
            }
        }
    } else if rows.is_empty() {
        println!("no findings");
    } else {
        for r in &rows {
            let what = if r.deleted { " (deleted)" } else { "" };
            let txn = r
                .txn
                .as_deref()
                .map_or(String::new(), |t| format!("  txn {}", sanitize(t)));
            println!(
                "{}  {}  {}  {}  {}{what}{txn}",
                sanitize(&r.event_id),
                if r.open { "open    " } else { "accepted" },
                r.at,
                r.rule.as_deref().map_or("-".into(), sanitize),
                sanitize(&r.path),
            );
        }
    }
    if exit_code && rows.iter().any(|r| r.open) {
        EXIT_OPEN_OR_REFUSED
    } else {
        0
    }
}

/// How a request reaches the daemon and comes back answered.
pub type Deliver<'a> = &'a dyn Fn(&Config, &Request) -> Result<RequestResult, u8>;

/// The uid a request is recorded under: the login uid the kernel keeps
/// across `sudo`, else the real uid.
fn asking_uid() -> u32 {
    fs::read_to_string("/proc/self/loginuid")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|uid| *uid != u32::MAX)
        // SAFETY: getuid(2) cannot fail.
        .unwrap_or_else(|| unsafe { libc::getuid() })
}

fn new_request(action: RequestAction) -> Request {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    Request {
        id: format!("{}-{ns}", std::process::id()),
        by: asking_uid(),
        action,
    }
}

/// Writes the request, signals the daemon and waits for its answer.
pub fn signal_daemon(cfg: &Config, req: &Request) -> Result<RequestResult, u8> {
    let st = live_status(cfg)?;
    if st.fim.is_none() {
        eprintln!(
            "trueroot: file integrity is disabled in the running daemon (fim_enabled = false)"
        );
        return Err(EXIT_ERROR);
    }
    let dir = cfg.fim_dir();
    req.write(&dir).map_err(|e| {
        eprintln!("trueroot: writing the request under {}: {e}", dir.display());
        io_code(&e)
    })?;
    let Ok(pid) = i32::try_from(st.pid) else {
        return Err(EXIT_NOT_RUNNING);
    };
    // SAFETY: plain kill(2) on the daemon's pid, checked alive above.
    if unsafe { libc::kill(pid, libc::SIGHUP) } != 0 {
        eprintln!(
            "trueroot: signalling pid {pid}: {}",
            std::io::Error::last_os_error()
        );
        return Err(EXIT_ERROR);
    }
    let deadline = Instant::now() + REQUEST_WAIT;
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read(cfg.run_dir.join(status::FILE_NAME))
            && let Ok(s) = serde_json::from_slice::<Status>(&raw)
            && let Some(last) = s.fim.and_then(|f| f.last_request)
            && last.id == req.id
        {
            return Ok(last);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    eprintln!(
        "trueroot: the daemon did not answer within {}s; see `trueroot fim status`",
        REQUEST_WAIT.as_secs()
    );
    Err(EXIT_ERROR)
}

fn send(cfg: &Config, action: RequestAction, deliver: Deliver) -> u8 {
    match deliver(cfg, &new_request(action)) {
        Ok(r) if r.ok => {
            println!("{}", sanitize(&r.message));
            0
        }
        Ok(r) => {
            eprintln!("trueroot: refused: {}", sanitize(&r.message));
            EXIT_OPEN_OR_REFUSED
        }
        Err(code) => code,
    }
}

/// What `accept` closes. Exactly one form per call (clap enforces it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptForm {
    Events(Vec<String>),
    Txn(String),
    RebuildAfterBreak(String),
}

pub fn accept(cfg: &Config, form: AcceptForm) -> u8 {
    accept_via(cfg, form, &signal_daemon)
}

/// All or nothing: every named id must be an open finding, or nothing is
/// asked of the daemon (which checks again).
pub fn accept_via(cfg: &Config, form: AcceptForm, deliver: Deliver) -> u8 {
    let action = match form {
        AcceptForm::RebuildAfterBreak(finding) => {
            if finding.parse::<EventId>().is_err() {
                eprintln!("trueroot: {} is not an event id", sanitize(&finding));
                return EXIT_MALFORMED_ID;
            }
            RequestAction::RebuildAfterBreak { finding }
        }
        AcceptForm::Events(event_ids) => {
            if let Some(bad) = event_ids.iter().find(|id| id.parse::<EventId>().is_err()) {
                eprintln!("trueroot: {} is not an event id", sanitize(bad));
                return EXIT_MALFORMED_ID;
            }
            let open = match list(cfg, true) {
                Ok(o) => o,
                Err(code) => return code,
            };
            let unknown: Vec<&String> = event_ids
                .iter()
                .filter(|id| !open.iter().any(|r| r.event_id == **id))
                .collect();
            if !unknown.is_empty() {
                for id in unknown {
                    eprintln!("trueroot: {} is not an open finding", sanitize(id));
                }
                eprintln!("trueroot: nothing was accepted");
                return EXIT_NOT_FOUND;
            }
            RequestAction::Accept { event_ids }
        }
        AcceptForm::Txn(txn) => {
            let open = match list(cfg, true) {
                Ok(o) => o,
                Err(code) => return code,
            };
            if !open.iter().any(|r| r.txn.as_ref() == Some(&txn)) {
                eprintln!(
                    "trueroot: no open finding belongs to transaction {}",
                    sanitize(&txn)
                );
                return EXIT_NOT_FOUND;
            }
            RequestAction::AcceptTxn { txn }
        }
    };
    send(cfg, action, deliver)
}

/// Reads and validates a watch file; on failure prints why and returns the
/// exit code.
fn validate(file: &Path) -> Result<(String, watch::WatchFile, watch::Expanded), u8> {
    let shown = file.display();
    let text = fs::read_to_string(file).map_err(|e| {
        eprintln!("trueroot: reading {shown}: {e}");
        io_code(&e)
    })?;
    let invalid = |e: watch::WatchError| {
        eprintln!("{shown}: {}", sanitize(&e.to_string()));
        EXIT_INVALID
    };
    let w = watch::parse(&text).map_err(invalid)?;
    let x = watch::expand(&w, watch::CAP_FILES, watch::CAP_DIRS).map_err(invalid)?;
    Ok((text, w, x))
}

pub fn check(file: &Path) -> u8 {
    match validate(file) {
        Ok((_, w, x)) => {
            println!(
                "watch set OK: {} sets, {} files and {} directories on this host",
                w.set.len(),
                x.files.len(),
                x.dirs.len() + x.subdirs.len()
            );
            for id in &x.empty_sets {
                println!("note: set {:?} matches nothing on this host", sanitize(id));
            }
            0
        }
        Err(code) => code,
    }
}

pub fn apply(cfg: &Config, file: &Path) -> u8 {
    apply_via(cfg, file, &signal_daemon)
}

pub fn apply_via(cfg: &Config, file: &Path, deliver: Deliver) -> u8 {
    let text = match validate(file) {
        Ok((text, _, _)) => text,
        Err(code) => return code,
    };
    let pending = cfg.fim_dir().join(fim::PENDING);
    let hand_over = |cfg: &Config, req: &Request| {
        // SAFETY: geteuid(2) cannot fail.
        secure::ensure_dir(&cfg.fim_dir(), unsafe { libc::geteuid() })
            .and_then(|()| secure::write_atomic(&pending, text.as_bytes()))
            .map_err(|e| {
                eprintln!("trueroot: writing {}: {e}", pending.display());
                io_code(&e)
            })?;
        // Unanswered (no daemon, say), the file must not wait for whoever
        // signals next.
        deliver(cfg, req).inspect_err(|_| {
            let _ = fs::remove_file(&pending);
        })
    };
    send(cfg, RequestAction::Apply, &hand_over)
}

pub fn scan(cfg: &Config, set: Option<String>) -> u8 {
    send(cfg, RequestAction::Scan { set }, &signal_daemon)
}

pub fn verify_baseline(cfg: &Config) -> u8 {
    let dir = cfg.fim_dir();
    if let Err(e) = fs::read_dir(&dir) {
        eprintln!("trueroot: reading {}: {e}", dir.display());
        return io_code(&e);
    }
    match baseline::verify(&dir) {
        Ok(h) => {
            println!("baseline OK: {} records, head {}", h.seq, h.sha256);
            0
        }
        Err(e) => {
            eprintln!("trueroot: the baseline does not verify: {e}");
            EXIT_ERROR
        }
    }
}

/// Hidden, for the VM tests: what the truth sources say about `path` as it
/// is now. Prints `match <source> <strength>`, `mismatch ...`,
/// `config_differs ...`, `owned ...`, `unknown` or `unavailable: <why>`.
pub fn truth_check(path: &Path) -> u8 {
    let sources = truth::sources(Path::new("/"));
    let md5 = truth::wants_md5(&sources, path);
    let meta = match hasher::lstat_meta(path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("trueroot: {}: {e}", path.display());
            return io_code(&e);
        }
    };
    let mut bucket = TokenBucket::new(u64::MAX / 4, u64::MAX / 4, Instant::now());
    let outcome = hasher::hash_path(path, None, u64::MAX, &mut bucket, md5);
    let sum = match &outcome {
        HashOutcome::Hashed { md5, .. } => md5.clone(),
        _ => None,
    };
    let Some(state) = scan::state_of(&meta, &outcome) else {
        eprintln!("trueroot: {} changed while it was read", path.display());
        return EXIT_ERROR;
    };
    let named = |word: &str, t: &trueroot_events::FimTruth| {
        format!(
            "{word} {} {}{}",
            t.source,
            t.strength.as_str(),
            t.package
                .as_deref()
                .map_or(String::new(), |p| format!(" {}", sanitize(p)))
        )
    };
    let (line, code) = match truth::ask(&sources, path, &state, sum.as_deref()) {
        TruthAnswer::Match(t) => (named("match", &t), 0),
        TruthAnswer::Mismatch(t) => (named("mismatch", &t), 1),
        TruthAnswer::ConfigDiffers(t) => (named("config_differs", &t), 1),
        TruthAnswer::Owned(t) => (named("owned", &t), 1),
        TruthAnswer::Unknown => ("unknown".to_owned(), 1),
        TruthAnswer::Unavailable(why) => (format!("unavailable: {}", sanitize(&why)), 1),
    };
    println!("{line}");
    for s in truth::states(&sources) {
        println!("source {} {}", s.name, sanitize(&s.state));
    }
    code
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::mpsc::{Receiver, sync_channel};

    use jiff::Timestamp;
    use trueroot_events::{Event, FimVerdict};

    use super::*;
    use crate::clock::FakeClock;
    use crate::fim::baseline::RecordKind;
    use crate::fim::{Capture, FimMsg, FimShared, Options, Worker};

    /// A state directory, one watched directory and the daemon's side as a
    /// worker driven by hand.
    struct Fx {
        tmp: tempfile::TempDir,
        cfg: Config,
        root: PathBuf,
        events: Receiver<Event>,
        worker: RefCell<Option<Worker>>,
        tx: std::sync::mpsc::SyncSender<Event>,
    }

    fn watch_text(root: &Path) -> String {
        format!(
            "version = 1\n[[set]]\nid = \"t\"\npaths = [\"{}\"]\nrecursive = true\n",
            root.display()
        )
    }

    impl Fx {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("w");
            fs::create_dir(&root).unwrap();
            let cfg = Config {
                state_dir: tmp.path().join("state"),
                run_dir: tmp.path().join("run"),
                fim_enabled: true,
                ..Config::default()
            };
            fs::create_dir_all(cfg.fim_dir()).unwrap();
            fs::write(cfg.fim_dir().join(watch::ACTIVE), watch_text(&root)).unwrap();
            let (tx, events) = sync_channel(1024);
            Self {
                tmp,
                cfg,
                root,
                events,
                worker: RefCell::new(None),
                tx,
            }
        }

        /// (Re)starts the daemon side: a start scans.
        fn start(&self) {
            let clock = Arc::new(FakeClock::new("2026-12-01T12:00:00Z".parse().unwrap()));
            let now = Instant::now();
            let mut w = Worker::new(
                &self.cfg,
                self.tx.clone(),
                clock,
                Arc::new(FimShared::default()),
                Options {
                    capture: Capture::ScanOnly,
                    root: self.root.join("no-such-root"),
                    built_ins: false,
                    homes: Some(Vec::new()),
                    close_observer: None,
                },
                now,
            );
            w.start(now);
            *self.worker.borrow_mut() = Some(w);
        }

        /// `a` adopted, then changed while stopped: one open finding. Its
        /// event id.
        fn with_finding(&self) -> String {
            fs::write(self.root.join("a"), "one").unwrap();
            self.start();
            fs::write(self.root.join("a"), "one, edited").unwrap();
            self.start();
            let open = list(&self.cfg, true).unwrap();
            assert_eq!(open.len(), 1);
            open[0].event_id.clone()
        }

        /// The request as the daemon takes it on SIGHUP.
        fn deliver(&self, cfg: &Config, req: &Request) -> Result<RequestResult, u8> {
            req.write(&cfg.fim_dir()).unwrap();
            let mut w = self.worker.borrow_mut();
            let w = w.as_mut().expect("the daemon side is started");
            let now = Instant::now();
            w.handle(FimMsg::Request, now);
            let last = w.status(now).last_request.expect("an answer");
            assert_eq!(last.id, req.id);
            Ok(last)
        }

        fn accept(&self, form: AcceptForm) -> u8 {
            accept_via(&self.cfg, form, &|c, r| self.deliver(c, r))
        }

        fn head_seq(&self) -> u64 {
            baseline::verify(&self.cfg.fim_dir()).unwrap().seq
        }
    }

    fn some_id() -> String {
        EventId::new_at("2026-12-01T11:00:00Z".parse().unwrap()).to_string()
    }

    #[test]
    fn check_reports_first_error_and_exits_2() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("w.toml");
        fs::write(
            &f,
            "version = 1\n[[set]]\nid = \"a\"\npaths = [\"relative\"]\n",
        )
        .unwrap();
        assert_eq!(check(&f), EXIT_INVALID);
        fs::write(&f, "version = 2\n").unwrap();
        assert_eq!(check(&f), EXIT_INVALID);
        assert_eq!(check(&d.path().join("absent.toml")), EXIT_ERROR);
    }

    #[test]
    fn check_ok_exits_0() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("w.toml");
        fs::write(&f, watch_text(d.path())).unwrap();
        assert_eq!(check(&f), 0);
        let (_, w, x) = validate(&f).unwrap();
        assert_eq!((w.set.len(), x.files.len()), (1, 1));
    }

    #[test]
    fn findings_exit_code_is_1_while_open() {
        let fx = Fx::new();
        assert_eq!(findings(&fx.cfg, false, true, false), 0, "none yet");
        let id = fx.with_finding();
        assert_eq!(findings(&fx.cfg, false, true, false), EXIT_OPEN_OR_REFUSED);
        assert_eq!(findings(&fx.cfg, true, true, true), EXIT_OPEN_OR_REFUSED);
        assert_eq!(
            findings(&fx.cfg, true, false, false),
            0,
            "only with --exit-code"
        );
        assert_eq!(fx.accept(AcceptForm::Events(vec![id])), 0);
        assert_eq!(findings(&fx.cfg, false, true, false), 0);
    }

    #[test]
    fn findings_open_filters_accepted() {
        let fx = Fx::new();
        let id = fx.with_finding();
        assert_eq!(fx.accept(AcceptForm::Events(vec![id.clone()])), 0);
        assert!(list(&fx.cfg, true).unwrap().is_empty());
        let all = list(&fx.cfg, false).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(
            (all[0].event_id.as_str(), all[0].open),
            (id.as_str(), false)
        );
        assert_eq!(all[0].rule.as_deref(), Some("fim.offline_change"));
        assert!(all[0].path.ends_with("/w/a"));
    }

    #[test]
    fn accept_named_events_closes_them() {
        let fx = Fx::new();
        let id = fx.with_finding();
        let before = fx.head_seq();
        assert_eq!(fx.accept(AcceptForm::Events(vec![id.clone()])), 0);
        assert_eq!(fx.head_seq(), before + 1, "one Accept record");
        let (b, r) = Baseline::read(&fx.cfg.fim_dir());
        r.unwrap();
        assert!(b.open_findings().is_empty());
        // Accepted, the changed file is the baseline: a restart is quiet.
        while fx.events.try_recv().is_ok() {}
        fx.start();
        assert!(fx.events.try_recv().is_err());
        assert!(list(&fx.cfg, true).unwrap().is_empty());
    }

    #[test]
    fn accept_is_all_or_nothing() {
        let fx = Fx::new();
        let id = fx.with_finding();
        let before = fx.head_seq();
        // One valid id and one nobody knows.
        let both = AcceptForm::Events(vec![id.clone(), some_id()]);
        assert_eq!(fx.accept(both), EXIT_NOT_FOUND);
        // An event that is not a finding: the adoption summary.
        let (b, _) = Baseline::read(&fx.cfg.fim_dir());
        let adopted = b
            .records()
            .find(|r| r.verdict == Some(FimVerdict::AdoptedInitial))
            .and_then(|r| r.event_id.clone())
            .expect("an adopted record");
        let with_adopt = AcceptForm::Events(vec![id.clone(), adopted]);
        assert_eq!(fx.accept(with_adopt), EXIT_NOT_FOUND);
        assert_eq!(
            fx.accept(AcceptForm::Events(vec!["not-an-id".into()])),
            EXIT_MALFORMED_ID
        );
        assert_eq!(fx.head_seq(), before, "no Accept record was written");
        assert_eq!(list(&fx.cfg, true).unwrap().len(), 1, "still open");

        // The daemon checks too: a request that bypasses the CLI's check.
        let req = new_request(RequestAction::Accept {
            event_ids: vec![id.clone(), some_id()],
        });
        assert!(!fx.deliver(&fx.cfg, &req).unwrap().ok);
        assert_eq!(fx.head_seq(), before);

        assert_eq!(fx.accept(AcceptForm::Events(vec![id.clone()])), 0);
        // Already accepted.
        assert_eq!(fx.accept(AcceptForm::Events(vec![id])), EXIT_NOT_FOUND);
        assert_eq!(fx.head_seq(), before + 1);
    }

    #[test]
    fn accept_txn_closes_only_that_txn() {
        let fx = Fx::new();
        let ts: Timestamp = "2026-12-01T11:00:00Z".parse().unwrap();
        let finding = |name: &str, txn: &str| Record {
            path: fx.root.join(name).into_os_string().into_encoded_bytes(),
            deleted: true,
            verdict: Some(FimVerdict::Finding),
            rule: Some("fim.truth_mismatch".into()),
            event_id: Some(EventId::new_at(ts).to_string()),
            txn: Some(txn.into()),
            ..Record::new(RecordKind::State, ts)
        };
        let (mut b, r) = Baseline::open(&fx.cfg.fim_dir());
        r.unwrap();
        b.append(vec![
            finding("x", "txn-1"),
            finding("y", "txn-1"),
            finding("z", "txn-2"),
        ])
        .unwrap();
        drop(b);
        fx.start();
        assert_eq!(list(&fx.cfg, true).unwrap().len(), 3);

        assert_eq!(fx.accept(AcceptForm::Txn("txn-9".into())), EXIT_NOT_FOUND);
        assert_eq!(fx.accept(AcceptForm::Txn("txn-1".into())), 0);
        let open = list(&fx.cfg, true).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].txn.as_deref(), Some("txn-2"));
    }

    fn break_chain(dir: &Path) {
        let (_, segment) = baseline::segments(dir).unwrap().remove(0);
        let mut bytes = fs::read(&segment).unwrap();
        let at = bytes.iter().position(|b| *b == b':').unwrap() + 2;
        bytes[at] ^= 1;
        fs::write(&segment, bytes).unwrap();
    }

    #[test]
    fn verify_baseline_exits_70_on_break() {
        let fx = Fx::new();
        fx.with_finding();
        assert_eq!(verify_baseline(&fx.cfg), 0);
        break_chain(&fx.cfg.fim_dir());
        assert_eq!(verify_baseline(&fx.cfg), EXIT_ERROR);
        let mut gone = fx.cfg.clone();
        gone.state_dir = fx.tmp.path().join("no-such-state");
        assert_eq!(verify_baseline(&gone), EXIT_ERROR);
    }

    #[test]
    fn rebuild_requires_the_break_finding_id() {
        let fx = Fx::new();
        fx.with_finding();
        // Not broken: there is nothing to rebuild.
        let rebuild = |id: String| fx.accept(AcceptForm::RebuildAfterBreak(id));
        assert_eq!(rebuild(some_id()), EXIT_OPEN_OR_REFUSED);

        break_chain(&fx.cfg.fim_dir());
        while fx.events.try_recv().is_ok() {}
        fx.start();
        let broken = fx
            .events
            .try_iter()
            .find(|e| {
                e.rule
                    .as_ref()
                    .is_some_and(|r| r.id == "fim.baseline_broken")
            })
            .expect("the break is reported")
            .event
            .id
            .to_string();
        assert_eq!(rebuild("nope".into()), EXIT_MALFORMED_ID);
        assert_eq!(rebuild(some_id()), EXIT_OPEN_OR_REFUSED);
        assert_eq!(verify_baseline(&fx.cfg), EXIT_ERROR, "still broken");
        assert_eq!(rebuild(broken), 0);
        assert_eq!(verify_baseline(&fx.cfg), 0);
    }

    #[test]
    fn apply_promotes_the_file_and_adopts_what_it_names() {
        let fx = Fx::new();
        fx.with_finding();
        let other = fx.tmp.path().join("other");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("x"), "x").unwrap();
        let file = fx.tmp.path().join("new.toml");
        fs::write(
            &file,
            "version = 1\n[[set]]\nid = \"o\"\npaths = [\"relative\"]\n",
        )
        .unwrap();
        let deliver = |c: &Config, r: &Request| fx.deliver(c, r);
        assert_eq!(apply_via(&fx.cfg, &file, &deliver), EXIT_INVALID);
        assert!(!fx.cfg.fim_dir().join(fim::PENDING).exists());

        fs::write(&file, watch_text(&other)).unwrap();
        while fx.events.try_recv().is_ok() {}
        assert_eq!(apply_via(&fx.cfg, &file, &deliver), 0);
        assert_eq!(
            fs::read_to_string(fx.cfg.fim_dir().join(watch::ACTIVE)).unwrap(),
            watch_text(&other)
        );
        assert!(!fx.cfg.fim_dir().join(fim::PENDING).exists());
        let evs: Vec<Event> = fx.events.try_iter().collect();
        assert_eq!(evs.len(), 1, "one adoption summary, no finding: {evs:#?}");
        let (b, r) = Baseline::read(&fx.cfg.fim_dir());
        r.unwrap();
        let x = other.join("x").into_os_string().into_encoded_bytes();
        assert!(b.current(&x).is_some(), "the new path is tracked");
        let a = fx.root.join("a").into_os_string().into_encoded_bytes();
        assert!(b.current(&a).is_none(), "the old one is forgotten");
    }

    #[test]
    fn not_running_exits_3() {
        let fx = Fx::new();
        let id = fx.with_finding();
        // No status.json: nobody to ask.
        assert_eq!(
            accept(&fx.cfg, AcceptForm::Events(vec![id])),
            EXIT_NOT_RUNNING
        );
        assert_eq!(scan(&fx.cfg, None), EXIT_NOT_RUNNING);
        let file = fx.tmp.path().join("new.toml");
        fs::write(&file, watch_text(&fx.root)).unwrap();
        assert_eq!(apply(&fx.cfg, &file), EXIT_NOT_RUNNING);
        assert!(!fx.cfg.fim_dir().join(fim::PENDING).exists());
        assert_eq!(status(&fx.cfg, false), EXIT_NOT_RUNNING);

        // A status file whose pid is dead.
        fs::create_dir_all(&fx.cfg.run_dir).unwrap();
        let st = Status {
            pid: u32::MAX / 2,
            ..Status::default()
        };
        fs::write(
            fx.cfg.run_dir.join(status::FILE_NAME),
            serde_json::to_vec(&st).unwrap(),
        )
        .unwrap();
        assert_eq!(scan(&fx.cfg, Some("t".into())), EXIT_NOT_RUNNING);
        assert!(
            Request::take_all(&fx.cfg.fim_dir()).is_empty(),
            "nothing queued"
        );
    }
}
