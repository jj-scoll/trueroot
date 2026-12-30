//! `trueroot policy check <file>` and `trueroot policy apply <file>`.
//!
//! `check` parses, checks and compiles the file against this host (so
//! host-dependent errors such as a btrfs opener on
//! an enforce rule fail here, not only in the daemon). `apply` runs the same
//! check, hands the file to the daemon as `state_dir/policy/pending.toml`,
//! sends SIGHUP and waits for the daemon's answer in `status.json`.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use trueroot_events::Mode;
use trueroot_policy::{Policy, PolicyError};

use super::{EXIT_ERROR, EXIT_NOT_RUNNING, EXIT_PERMISSION, sanitize};
use crate::config::Config;
use crate::policy_maps::{self, PENDING, SourceError};
use crate::secure;
use crate::status::{self, Status};

/// `check` / `apply`: the file does not parse, check or compile.
pub const EXIT_INVALID: u8 = 2;
/// `apply`: the daemon did not apply the policy.
pub const EXIT_NOT_APPLIED: u8 = 1;
/// How long `apply` waits for the daemon.
pub const APPLY_WAIT: Duration = Duration::from_secs(5);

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
    match policy_maps::compile_source(&src, &trueroot_policy::SelfPaths::default()) {
        Ok((p, c)) => {
            for w in &c.warnings {
                eprintln!("{shown}: warning: {}", sanitize(&w.to_string()));
            }
            Ok((src, p))
        }
        Err(SourceError::Policy(PolicyError::Parse { line, col, message })) => {
            eprintln!("{shown}:{line}:{col}: {}", sanitize(message.trim_end()));
            Err(EXIT_INVALID)
        }
        // Semantic and host errors carry no position.
        Err(SourceError::Policy(PolicyError::Check(errs))) => {
            for e in errs {
                eprintln!("{shown}: {}", sanitize(&e.to_string()));
            }
            Err(EXIT_INVALID)
        }
        Err(SourceError::Policy(e)) => {
            eprintln!("{shown}: {}", sanitize(&e.to_string()));
            Err(EXIT_INVALID)
        }
        Err(e @ SourceError::Host(_)) => {
            eprintln!("trueroot: {e}");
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
    if let Err(e) = secure::ensure_unlisted_dir(&dir, secure::ROOT_UID)
        .and_then(|()| secure::write_atomic(&pending, src.as_bytes()))
    {
        eprintln!("trueroot: {}", write_error(&pending, &e));
        return if e.kind() == ErrorKind::PermissionDenied {
            EXIT_PERMISSION
        } else {
            EXIT_ERROR
        };
    }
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

    // Success: the generation goes up. Failure: the daemon records
    // `last_error` and then moves `pending.toml` away, so the first status
    // write after that carries the error.
    let status_path = cfg.run_dir.join(status::FILE_NAME);
    let deadline = Instant::now() + APPLY_WAIT;
    let mut consumed: Option<SystemTime> = None;
    let mut last = before.clone();
    while Instant::now() < deadline {
        if let Ok(s) = read_status(cfg) {
            last = s;
        }
        if last.policy.generation > before.policy.generation {
            println!("applied generation {}", last.policy.generation);
            return 0;
        }
        match consumed {
            None if !pending.exists() => consumed = Some(SystemTime::now()),
            Some(t) if modified(&status_path).is_some_and(|m| m > t) => {
                if let Ok(s) = read_status(cfg) {
                    last = s;
                }
                if last.policy.generation > before.policy.generation {
                    println!("applied generation {}", last.policy.generation);
                    return 0;
                }
                break;
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Only an error this apply produced: one left over from an earlier
    // apply says nothing about this file.
    let fresh = last
        .policy
        .last_error
        .filter(|e| before.policy.last_error.as_ref() != Some(e));
    let why = match fresh {
        Some(e) => sanitize(&e),
        None if consumed.is_some() => "the daemon did not report a reason".to_string(),
        None => format!(
            "not applied yet within {APPLY_WAIT:?}; {} left in place",
            pending.display()
        ),
    };
    eprintln!("trueroot: policy not applied: {why}");
    EXIT_NOT_APPLIED
}

#[cfg(test)]
mod tests {
    use super::*;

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
