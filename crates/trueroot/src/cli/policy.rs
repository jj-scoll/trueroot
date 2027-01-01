//! `trueroot policy check <file>` and `trueroot policy apply <file>`.
//!
//! `check` parses, checks and compiles the file against this host (so
//! host-dependent errors such as a btrfs opener on
//! an enforce rule fail here, not only in the daemon). `apply` runs the same
//! check, hands the file to the daemon as `state_dir/policy/pending.toml`,
//! sends SIGHUP and waits until the daemon has moved that file, to
//! `active.toml` or `rejected.toml`; `status.json` then has the generation or
//! the reason.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use trueroot_events::Mode;
use trueroot_policy::{Policy, PolicyError, SelfPaths};

use super::{EXIT_ERROR, EXIT_NOT_RUNNING, EXIT_PERMISSION, sanitize};
use crate::config::Config;
use crate::host_files::{Failed, HostFiles, Source};
use crate::policy_maps::{self, ACTIVE, PENDING, REJECTED};
use crate::secure;
use crate::status::{self, Status};

/// `check` / `apply`: the file does not parse, check or compile.
pub const EXIT_INVALID: u8 = 2;
/// `apply`: the daemon did not apply the policy.
pub const EXIT_NOT_APPLIED: u8 = 1;
/// How long `apply` waits for the daemon to load the policy: longer than a
/// single directory that does not answer can take (`Limits::LATER`). The unit
/// of nix/module.nix has no time for more.
pub const APPLY_WAIT: Duration = Duration::from_secs(15);
/// And then for its next status, which it writes every second.
const STATUS_WAIT: Duration = Duration::from_secs(3);

/// Reads and validates `file`; on failure prints the errors and returns the
/// exit code.
fn validate(file: &Path) -> Result<(String, Policy), u8> {
    let shown = file.display();
    let src = match fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("trueroot: reading {shown}: {e}");
            return Err(if e.kind() == ErrorKind::PermissionDenied {
                EXIT_PERMISSION
            } else {
                EXIT_ERROR
            });
        }
    };
    let invalid = |errs: Vec<String>| {
        for e in errs {
            eprintln!("{shown}: {}", sanitize(&e));
        }
        Err(EXIT_INVALID)
    };
    let policy = match trueroot_policy::parse(&src) {
        Ok(p) => p,
        Err(PolicyError::Parse { line, col, message }) => {
            eprintln!("{shown}:{line}:{col}: {}", sanitize(message.trim_end()));
            return Err(EXIT_INVALID);
        }
        Err(e) => return invalid(vec![e.to_string()]),
    };
    // Semantic and host errors carry no position.
    if let Err(errs) = trueroot_policy::check(&policy) {
        return invalid(errs.iter().map(ToString::to_string).collect());
    }
    // As at the daemon's start, and no longer than that takes: install.sh and
    // the NixOS module wait for this, and a directory may not answer.
    let source = Source {
        text: src.clone(),
        own: SelfPaths::default(),
        dir: PathBuf::new(),
        first: true,
    };
    match HostFiles::new(|| false).quiet().compile(source) {
        Ok(c) => {
            for w in &c.policy.warnings {
                eprintln!("{shown}: warning: {}", sanitize(&w.to_string()));
            }
            Ok((src, policy))
        }
        Err(Failed::Invalid(why)) => invalid(vec![why]),
        Err(Failed::NoAnswer(why)) => {
            eprintln!("trueroot: {}", sanitize(&why));
            Err(EXIT_ERROR)
        }
    }
}

/// `policy OK: ...` plus a note per class that uses `~/` or `/home/`, and
/// per rule with `untagged_paths`.
fn summary(p: &Policy) -> String {
    let enforce = p.rule.iter().filter(|r| r.mode == Mode::Enforce).count();
    let mut out = format!(
        "policy OK: {} classes, {} rules ({} audit, {} enforce)\n",
        p.object_class.len(),
        p.rule.len(),
        p.rule.len() - enforce,
        enforce
    );
    for class in &p.object_class {
        let id = sanitize(&class.id);
        if let Some(g) = class.paths.iter().find(|g| g.starts_with("~/")) {
            out.push_str(&format!(
                "note: object_class {id:?}: {:?} expands once per home (users with \
                 uid >= 1000, web server accounts such as www-data, and /root) when \
                 the policy is applied; a match that resolves outside its home is \
                 dropped with a warning\n",
                sanitize(g)
            ));
        }
        if let Some(g) = class.paths.iter().find(|g| g.starts_with("/home/")) {
            out.push_str(&format!(
                "note: object_class {id:?}: {:?} is an absolute pattern: it misses \
                 /root and homes outside /home, and follows symlinks out of a home; \
                 \"~/...\" is the per-user form\n",
                sanitize(g)
            ));
        }
    }
    for rule in p.rule.iter().filter(|r| !r.untagged_paths.is_empty()) {
        out.push_str(&format!(
            "note: rule {:?} audits a read of its untagged_paths by a process with no \
             lineage tag (file_open only); trueroot's own executable is excepted, as it \
             reads the files it guards\n",
            sanitize(&rule.id)
        ));
    }
    out
}

pub fn check(file: &Path) -> u8 {
    match validate(file) {
        Ok((_, p)) => {
            print!("{}", summary(&p));
            0
        }
        Err(code) => code,
    }
}

/// The daemon's status, if it is running.
fn read_status(cfg: &Config) -> Result<Status, String> {
    let path = cfg.run_dir.join(status::FILE_NAME);
    let raw = fs::read(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    serde_json::from_slice(&raw).map_err(|e| format!("{} does not parse: {e}", path.display()))
}

fn modified(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Why writing `path` failed. A kernel `EACCES`/`EPERM` there is most
/// likely self-protection refusing a tagged shell (the `trueroot.self`
/// class guards `state_dir`), so the message says how to get past it.
fn write_error(path: &Path, e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => format!(
            "denied writing {}: if this shell descends from an agent or a package \
             install, trueroot self-protection blocks it; run from an untagged shell",
            path.display()
        ),
        _ => format!("writing {}: {e}", path.display()),
    }
}

pub fn apply(cfg: &Config, file: &Path) -> u8 {
    let src = match validate(file) {
        Ok((src, _)) => src,
        Err(code) => return code,
    };
    let before = match read_status(cfg) {
        Ok(s) if super::status::pid_alive(s.pid, &cfg.pid_path()) => s,
        Ok(s) => {
            eprintln!("trueroot: daemon not running (pid {} is dead)", s.pid);
            return EXIT_NOT_RUNNING;
        }
        Err(e) => {
            eprintln!("trueroot: daemon not running: {e}");
            return EXIT_NOT_RUNNING;
        }
    };
    let dir = policy_maps::policy_dir(&cfg.state_dir);
    let pending = dir.join(PENDING);
    let written = secure::ensure_unlisted_dir(&dir, secure::ROOT_UID)
        .and_then(|()| secure::write_atomic_kept(&pending, src.as_bytes()));
    let asked = match written {
        Ok(file) => file,
        Err(e) => {
            eprintln!("trueroot: {}", write_error(&pending, &e));
            return if e.kind() == ErrorKind::PermissionDenied {
                EXIT_PERMISSION
            } else {
                EXIT_ERROR
            };
        }
    };
    let Ok(pid) = i32::try_from(before.pid) else {
        return EXIT_NOT_RUNNING;
    };
    // SAFETY: plain kill(2) on the daemon's pid, checked alive above.
    if unsafe { libc::kill(pid, libc::SIGHUP) } != 0 {
        eprintln!(
            "trueroot: signalling pid {pid}: {}",
            std::io::Error::last_os_error()
        );
        let _ = fs::remove_file(&pending);
        return EXIT_ERROR;
    }

    let kept = pending.display();
    let why = match outcome(cfg, &asked, &before, APPLY_WAIT) {
        Outcome::InForce(generation) => {
            match generation {
                Some(g) => println!("applied generation {g}"),
                None => println!("applied; the daemon has not reported its generation yet"),
            }
            return 0;
        }
        Outcome::Refused(Some(why)) => format!("policy not applied: {}", sanitize(&why)),
        Outcome::Refused(None) => {
            "policy not applied: the daemon did not report a reason".to_string()
        }
        Outcome::Loading => format!(
            "policy still being applied after {} s: until that is done, the daemon keeps the one \
             it has and {kept} is there; `trueroot status` shows the outcome",
            APPLY_WAIT.as_secs()
        ),
        Outcome::Ended => {
            format!("policy not applied: the daemon (pid {pid}) has ended; {kept} left in place")
        }
        Outcome::Gone => "policy not known to be in force: a later one was asked for, or the \
                          daemon could not store it; `trueroot status` shows the outcome"
            .to_string(),
    };
    eprintln!("trueroot: {why}");
    EXIT_NOT_APPLIED
}

/// What became of a policy that was handed over.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// With its generation, if the daemon has reported one in time.
    InForce(Option<u64>),
    /// With the reason, likewise.
    Refused(Option<String>),
    /// Not loaded in time.
    Loading,
    /// The daemon ended before.
    Ended,
    /// It is in none of the daemon's places any more.
    Gone,
}

/// Follows `asked`, the file handed over as [`PENDING`]. The daemon moves it to
/// [`ACTIVE`] or [`REJECTED`] once it has the outcome, and another policy is
/// another file. The generation alone does not tell: it goes up as well when
/// the daemon loads the policy before this one again.
fn outcome(cfg: &Config, asked: &fs::File, before: &Status, wait: Duration) -> Outcome {
    let dir = policy_maps::policy_dir(&cfg.state_dir);
    let id = |m: fs::Metadata| (m.dev(), m.ino());
    let asked = asked.metadata().map(id).ok();
    let is = |name: &str| asked.is_some() && fs::metadata(dir.join(name)).map(id).ok() == asked;
    let deadline = Instant::now() + wait;
    loop {
        // Asked first: it may move the file and end right after that.
        let alive = super::status::pid_alive(before.pid, &cfg.pid_path());
        if !is(PENDING) {
            break;
        }
        if !alive {
            return Outcome::Ended;
        }
        if Instant::now() >= deadline {
            return Outcome::Loading;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let refused = is(REJECTED);
    if !refused && !is(ACTIVE) {
        return Outcome::Gone;
    }
    // The daemon knows the outcome before it moves the file, so each status
    // that it writes from now on has it.
    let moved = SystemTime::now();
    let status_path = cfg.run_dir.join(status::FILE_NAME);
    let (mut generation, mut why) = (None, None);
    let deadline = Instant::now() + STATUS_WAIT;
    while generation.is_none() && why.is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        if modified(&status_path).is_some_and(|m| m > moved)
            && let Ok(s) = read_status(cfg)
        {
            let new = s.policy.generation > before.policy.generation;
            generation = (!refused && new).then_some(s.policy.generation);
            why = s.policy.last_error.filter(|_| refused);
        }
    }
    if refused {
        Outcome::Refused(why)
    } else {
        Outcome::InForce(generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_maps::policy_dir;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    const SOON: Duration = Duration::from_millis(200);
    const WAIT: Duration = Duration::from_secs(2);

    /// One directory that does not answer is not to end the wait, and systemd is
    /// not to end the command of nix/module.nix (`DefaultTimeoutStartSec`).
    #[test]
    fn the_wait_is_longer_than_one_call_and_fits_the_unit() {
        let call = trueroot_policy::Limits::LATER.call;
        assert!(APPLY_WAIT > call, "{APPLY_WAIT:?}, {call:?}");
        let status = Duration::from_secs(30);
        let all = status + crate::host_files::START_MAX + APPLY_WAIT + STATUS_WAIT;
        assert!(all < Duration::from_secs(90), "{all:?}");
    }

    /// A daemon's directories, with a policy handed over, and the status that
    /// was there before.
    struct Host {
        _dir: tempfile::TempDir,
        cfg: Config,
        asked: fs::File,
        before: Status,
    }

    impl Host {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let cfg = Config {
                state_dir: dir.path().join("state"),
                run_dir: dir.path().join("run"),
                ..Default::default()
            };
            fs::create_dir_all(policy_dir(&cfg.state_dir)).unwrap();
            fs::create_dir(&cfg.run_dir).unwrap();
            let pending = policy_dir(&cfg.state_dir).join(PENDING);
            let asked = secure::write_atomic_kept(&pending, b"asked").unwrap();
            let mut before = Status {
                pid: std::process::id(),
                ..Default::default()
            };
            before.policy.generation = 7;
            let host = Self {
                _dir: dir,
                cfg,
                asked,
                before,
            };
            host.says(7, None);
            host
        }

        /// The daemon writes its status, as it does all the time.
        fn says(&self, generation: u64, error: Option<&str>) {
            let mut status = self.before.clone();
            status.policy.generation = generation;
            status.policy.last_error = error.map(str::to_owned);
            let path = self.cfg.run_dir.join(status::FILE_NAME);
            for _ in 0..5 {
                secure::write_atomic(&path, &serde_json::to_vec(&status).unwrap()).unwrap();
                thread::sleep(Duration::from_millis(20));
            }
        }

        fn moves(&self, from: &str, to: &str) {
            let dir = policy_dir(&self.cfg.state_dir);
            fs::rename(dir.join(from), dir.join(to)).unwrap();
        }

        /// What `apply` finds while `daemon` does its part, and then goes on
        /// with its last status.
        fn outcome(&self, daemon: impl FnOnce() + Send) -> Outcome {
            let (done, path) = (
                AtomicBool::new(false),
                self.cfg.run_dir.join(status::FILE_NAME),
            );
            thread::scope(|s| {
                s.spawn(|| {
                    daemon();
                    while !done.load(Ordering::Relaxed) {
                        secure::write_atomic(&path, &fs::read(&path).unwrap()).unwrap();
                        thread::sleep(Duration::from_millis(20));
                    }
                });
                let found = outcome(&self.cfg, &self.asked, &self.before, WAIT);
                done.store(true, Ordering::Relaxed);
                found
            })
        }
    }

    #[test]
    fn a_policy_is_in_force_once_the_daemon_keeps_it() {
        let host = Host::new();
        let found = host.outcome(|| {
            thread::sleep(SOON);
            host.moves(PENDING, ACTIVE);
            host.says(8, None);
        });
        assert_eq!(found, Outcome::InForce(Some(8)));
    }

    /// The daemon loads the policy before it again while this one waits.
    #[test]
    fn another_load_is_not_taken_for_the_policy_asked_for() {
        let host = Host::new();
        let found = host.outcome(|| host.says(8, None));
        assert_eq!(found, Outcome::Loading, "nothing has read it");

        let host = Host::new();
        let why = "pending.toml: refused";
        let found = host.outcome(|| {
            host.says(8, None);
            host.moves(PENDING, REJECTED);
            host.says(8, Some(why));
        });
        assert_eq!(found, Outcome::Refused(Some(why.into())));

        let host = Host::new();
        let found = host.outcome(|| {
            host.says(8, None);
            host.moves(PENDING, ACTIVE);
            host.says(9, None);
        });
        assert_eq!(found, Outcome::InForce(Some(9)));
    }

    /// The same mistake twice has the same reason twice.
    #[test]
    fn a_policy_refused_again_has_its_reason() {
        let mut host = Host::new();
        let why = "pending.toml: refused";
        host.before.policy.last_error = Some(why.into());
        let found = host.outcome(|| {
            thread::sleep(SOON);
            host.moves(PENDING, REJECTED);
            host.says(7, Some(why));
        });
        assert_eq!(found, Outcome::Refused(Some(why.into())));
    }

    #[test]
    fn a_later_policy_takes_the_place_of_one_that_waits() {
        let host = Host::new();
        let next = policy_dir(&host.cfg.state_dir).join(PENDING);
        secure::write_atomic(&next, b"next").unwrap();
        let found = host.outcome(|| {
            host.moves(PENDING, ACTIVE);
            host.says(8, None);
        });
        assert_eq!(found, Outcome::Gone);
    }

    #[test]
    fn a_daemon_that_has_ended_applies_nothing() {
        let mut host = Host::new();
        let mut child = Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        host.before.pid = child.id();
        assert_eq!(host.outcome(|| {}), Outcome::Ended);
    }

    /// A tagged shell's write under `state_dir/policy` is refused by the
    /// self class (EACCES from the policy hooks; EPERM is taken the same
    /// way). As a non-root test cannot get past `ensure_dir`'s root-owner
    /// check to a real refused write, the message is tested directly.
    #[test]
    fn policy_apply_denied_names_self_protection() {
        let p = Path::new("/var/lib/trueroot/policy/pending.toml");
        for errno in [libc::EACCES, libc::EPERM] {
            assert_eq!(
                write_error(p, &std::io::Error::from_raw_os_error(errno)),
                "denied writing /var/lib/trueroot/policy/pending.toml: if this shell \
                 descends from an agent or a package install, trueroot self-protection \
                 blocks it; run from an untagged shell"
            );
        }
        // `ensure_dir`'s own refusal is not a kernel deny: its message stays.
        let own = std::io::Error::new(ErrorKind::PermissionDenied, "owned by uid 1000");
        assert_eq!(
            write_error(p, &own),
            "writing /var/lib/trueroot/policy/pending.toml: owned by uid 1000"
        );
    }
}
