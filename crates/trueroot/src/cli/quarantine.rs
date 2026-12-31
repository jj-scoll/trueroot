//! `trueroot quarantine list | add | restore | purge`: the operator's side
//! of the antivirus response. The CLI never opens the event store: every
//! event it makes is spooled to `state_dir/av/outbox`, which the daemon
//! drains into its pipeline. A rescan before a restore runs in a sandboxed
//! `scan-worker`, never in this process.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

use jiff::Timestamp;
use sha2::{Digest, Sha256};
use trueroot_common::fsid;
use trueroot_events::{Event, EventId, User};

use super::{EXIT_ERROR, EXIT_NOT_FOUND, EXIT_PERMISSION, sanitize};
use crate::av::cache::Cookie;
use crate::av::holders::Never;
use crate::av::kernel::NoDenyMap;
use crate::av::manager::{LinkResult, spawn_worker};
use crate::av::outbox;
use crate::av::quarantine::{self, AllowList, KnownBad, QuarantineStore, RestoreError};
use crate::av::queue::{Job, Priority, Trigger};
use crate::av::report::{self, PurgeTrigger};
use crate::av::respond::{self, Action, FileMeta, MatchCtx};
use crate::config::Config;
use crate::status;

/// `restore`: the rescan still matches, or failed; `--force` overrides.
pub const EXIT_STILL_MATCHES: u8 = 1;
/// `add` of the trueroot binary, a symlink or a non-regular file; `restore`
/// onto an existing file.
pub const EXIT_REFUSED: u8 = 2;

fn io_exit(what: &str, e: &io::Error) -> u8 {
    eprintln!("trueroot: {what}: {e}");
    if e.kind() == io::ErrorKind::PermissionDenied {
        EXIT_PERMISSION
    } else {
        EXIT_ERROR
    }
}

fn open_store(cfg: &Config) -> Result<QuarantineStore, u8> {
    let dir = cfg.quarantine_dir();
    QuarantineStore::open(&dir, cfg.quarantine_max_bytes)
        .map_err(|e| io_exit(&dir.display().to_string(), &e))
}

/// `av_dir`, where the allow and known-bad lists are written.
fn prepare_av_dir(cfg: &Config) -> Result<(), u8> {
    let dir = cfg.av_dir();
    crate::secure::ensure_dir(&dir, euid()).map_err(|e| io_exit(&dir.display().to_string(), &e))
}

fn euid() -> u32 {
    // SAFETY: geteuid has no failure mode.
    unsafe { libc::geteuid() }
}

/// Who ran the command: `SUDO_UID` when it is set and parses, else the
/// real uid.
fn invoker() -> User {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        // SAFETY: getuid has no failure mode.
        .unwrap_or_else(|| unsafe { libc::getuid() })
        .to_string();
    User::new(uid.clone(), uid)
}

/// Spools `e` for the daemon.
pub fn emit(cfg: &Config, e: &Event) -> io::Result<()> {
    outbox::write(&cfg.outbox_dir(), euid(), e)
}

/// [`emit`], as an exit code: the action already happened and stands.
fn emitted(cfg: &Config, e: &Event) -> u8 {
    match emit(cfg, e) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("trueroot: event not recorded: {err}");
            EXIT_ERROR
        }
    }
}

pub fn list(cfg: &Config) -> u8 {
    let store = match open_store(cfg) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let items = match store.list() {
        Ok(v) => v,
        Err(e) => return io_exit("listing the quarantine", &e),
    };
    for sc in items {
        let rules: Vec<&str> = sc.rules.iter().map(|r| r.id.as_str()).collect();
        let rules = if rules.is_empty() {
            "-".to_owned()
        } else {
            rules.join(",")
        };
        println!(
            "{}  {}  {}  {}  {} bytes",
            sc.id,
            sanitize(&sc.path.display().to_string()),
            sanitize(&rules),
            sc.at,
            sc.size
        );
    }
    0
}

fn sha256_of(f: &File) -> io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut at = 0u64;
    loop {
        let n = f.read_at(&mut buf, at)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        at += n as u64;
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The daemon's pid from `status.json`, when there is one.
fn daemon_pid(cfg: &Config) -> Option<u32> {
    let text = fs::read(cfg.run_dir.join(status::FILE_NAME)).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&text).ok()?;
    u32::try_from(v.get("pid")?.as_u64()?).ok()
}

/// The operator's confirmation: the full response (deny entry, holder
/// kill, quarantine) in every mode and under every path.
pub fn add(cfg: &Config, path: &Path) -> u8 {
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            eprintln!(
                "trueroot: {} is a symlink; name the file itself",
                sanitize(&path.display().to_string())
            );
            return EXIT_REFUSED;
        }
        Err(e) => return io_exit(&sanitize(&path.display().to_string()), &e),
    };
    let md = match f.metadata() {
        Ok(md) => md,
        Err(e) => return io_exit("fstat", &e),
    };
    if !md.is_file() {
        eprintln!(
            "trueroot: {} is not a regular file",
            sanitize(&path.display().to_string())
        );
        return EXIT_REFUSED;
    }
    // Of the file that is open: `path` can lead to another one by now, and
    // the processes that hold the file with this key are killed.
    let key = match fsid::Mounts::read().and_then(|m| m.key(&fsid::statx_fd(f.as_fd())?)) {
        Ok(k) => k,
        Err(e) => return io_exit("resolving the file's mount", &e),
    };
    let own = fsid::inode_key_for(Path::new("/proc/self/exe")).ok();
    if own == Some(key) {
        eprintln!("trueroot: refusing to quarantine the trueroot binary itself");
        return EXIT_REFUSED;
    }
    let sha = match sha256_of(&f) {
        Ok(s) => s,
        Err(e) => return io_exit("hashing", &e),
    };
    let store = match open_store(cfg) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if let Err(code) = prepare_av_dir(cfg) {
        return code;
    }
    let av = cfg.av_dir();
    let allow = match AllowList::open(&av.join("allow.json")) {
        Ok(a) => a,
        Err(e) => return io_exit("allow list", &e),
    };
    let mut bad = match KnownBad::open(&av.join("known-bad.json")) {
        Ok(b) => b,
        Err(e) => return io_exit("known-bad list", &e),
    };
    let m = MatchCtx {
        scan_fd: f.as_fd(),
        key,
        cookie: Cookie::of(&md),
        path,
        sha256: &sha,
        md: FileMeta {
            uid: md.uid(),
            gid: md.gid(),
            mode: md.mode(),
            mtime_ns: i128::from(md.mtime()) * 1_000_000_000 + i128::from(md.mtime_nsec()),
            size: md.size(),
            nlink: md.nlink(),
        },
        rules: &[],
        rule_ref: 0,
        rules_epoch: 0,
        chain: &[],
        never: &Never::here(Path::new("/proc"), daemon_pid(cfg)),
        // Refused above; the daemon's own check is for scans.
        own: None,
        operator: true,
    };
    // Task 18 gives the CLI the pinned deny map.
    let o = respond::respond(&m, cfg, &mut NoDenyMap, &store, &allow, &mut bad);
    let shown = sanitize(&path.display().to_string());
    if o.action == Action::Allowed {
        eprintln!("trueroot: {shown}: its content hash is on the allow list; nothing done");
        return EXIT_REFUSED;
    }
    match &o.quarantine_id {
        Some(id) => println!("quarantined {shown} as {id}"),
        None => println!("{shown} was not quarantined"),
    }
    if !o.killed_pids.is_empty() {
        println!("killed {:?}", o.killed_pids);
    }
    let now = Timestamp::now();
    let job = Job {
        key,
        path: path.to_path_buf(),
        trigger: Trigger::Sweep,
        priority: Priority::High,
        tgid: None,
        context: None,
    };
    let mut e = report::quarantine_event(now, &job, md.size(), Some(sha), None, 0, &o);
    e.user = Some(invoker());
    if let Some(scan) = e.lineage.as_mut().and_then(|l| l.scan.as_mut()) {
        scan.trigger = Some("operator".into());
    }
    let code = emitted(cfg, &e);
    if o.failed {
        if let Some(err) = &o.quarantine_error {
            eprintln!("trueroot: {}", sanitize(err));
        }
        if o.holders_remaining > 0 {
            eprintln!(
                "trueroot: {} process(es) still hold the file",
                o.holders_remaining
            );
        }
        return EXIT_ERROR;
    }
    code
}

/// The rescan before a restore, in a sandboxed worker of this binary.
fn rescan(cfg: &Config, fd: BorrowedFd) -> Result<bool, String> {
    let (uid, gid) = if euid() == 0 {
        (cfg.av_worker_uid, cfg.av_worker_gid)
    } else {
        // SAFETY: getegid has no failure mode.
        (euid(), unsafe { libc::getegid() })
    };
    let mut link = spawn_worker(
        Command::new("/proc/self/exe"),
        uid,
        gid,
        &cfg.sigs_dir(),
        false,
    )
    .map_err(|e| format!("starting a scan worker: {e}"))?;
    if let (Some(to), Some(pid)) = (
        std::env::var_os("TRUEROOT_TEST_WORKER_PID_FILE"),
        link.pid(),
    ) {
        let _ = fs::write(to, pid.to_string());
    }
    // The rule set that flagged the file may be one of these.
    for (what, names) in [("missing", link.missing()), ("damaged", link.damaged())] {
        if !names.is_empty() {
            return Err(format!("rule files {what}: {}", names.join(", ")));
        }
    }
    let size = fd
        .try_clone_to_owned()
        .map(File::from)
        .and_then(|f| f.metadata())
        .map(|m| m.len())
        .map_err(|e| format!("fstat: {e}"))?;
    let r = link.scan(fd, size, cfg.av_limits().scan_timeout);
    link.kill();
    match r {
        LinkResult::Clean => Ok(false),
        LinkResult::Match(_) => Ok(true),
        other => Err(format!("{other:?}").to_lowercase()),
    }
}

pub fn restore(cfg: &Config, id: &str, to: Option<&Path>, force: bool) -> u8 {
    let store = match open_store(cfg) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let Some(sc) = store.get(id) else {
        eprintln!("trueroot: no quarantine item {}", sanitize(id));
        return EXIT_NOT_FOUND;
    };
    if let Err(code) = prepare_av_dir(cfg) {
        return code;
    }
    let av = cfg.av_dir();
    let mut allow = match AllowList::open(&av.join("allow.json")) {
        Ok(a) => a,
        Err(e) => return io_exit("allow list", &e),
    };
    let dest = match quarantine::restore(&store, &mut allow, id, to, force, |fd| rescan(cfg, fd)) {
        Ok(dest) => dest,
        Err(e @ (RestoreError::StillMatches | RestoreError::RescanFailed(_))) => {
            eprintln!("trueroot: {e}");
            return EXIT_STILL_MATCHES;
        }
        Err(RestoreError::NotFound) => {
            eprintln!("trueroot: no quarantine item {}", sanitize(id));
            return EXIT_NOT_FOUND;
        }
        Err(e @ RestoreError::Exists) => {
            eprintln!("trueroot: {e}");
            return EXIT_REFUSED;
        }
        Err(RestoreError::Io(e)) => return io_exit("restoring", &e),
    };
    if let Err(e) = KnownBad::open(&av.join("known-bad.json")).and_then(|mut b| b.remove(&sc.path))
    {
        eprintln!("trueroot: known-bad list: {e}");
    }
    println!("restored {id} to {}", sanitize(&dest.display().to_string()));
    let now = Timestamp::now();
    emitted(
        cfg,
        &report::restore_event(now, EventId::new_at(now), &sc, &dest, invoker()),
    )
}

/// Deletes one item, or every item with `all`; one `av_purge` each.
pub fn purge(cfg: &Config, id: Option<&str>, all: bool) -> u8 {
    let store = match open_store(cfg) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let ids: Vec<String> = match (id, all) {
        (_, true) => match store.list() {
            Ok(v) => v.into_iter().map(|sc| sc.id).collect(),
            Err(e) => return io_exit("listing the quarantine", &e),
        },
        (Some(id), false) => vec![id.to_owned()],
        (None, false) => {
            eprintln!("trueroot: name an id or --all");
            return EXIT_REFUSED;
        }
    };
    let user = invoker();
    let mut code = 0;
    for id in ids {
        let sc = match store.purge(&id) {
            Ok(sc) => sc,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                eprintln!("trueroot: no quarantine item {}", sanitize(&id));
                return EXIT_NOT_FOUND;
            }
            Err(e) => return io_exit("purging", &e),
        };
        println!("purged {id}");
        let now = Timestamp::now();
        let e = report::purge_event(
            now,
            EventId::new_at(now),
            &sc,
            PurgeTrigger::Operator,
            Some(user.clone()),
        );
        code = code.max(emitted(cfg, &e));
    }
    code
}
