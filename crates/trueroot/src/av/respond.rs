//! W2 Task 16: what happens after a scan matched (or an operator ran
//! `trueroot quarantine add`): deny entry, then holder kill, then
//! quarantine, then a second holder kill for what started meanwhile, in that
//! order, or an alert only. A deny table with no room costs the entry, not the
//! kill or the quarantine.

use std::fs::{File, Metadata};
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use jiff::Timestamp;
use trueroot_common::InodeKey;
use trueroot_events::{EntityId, Rule};

use crate::av::cache::Cookie;
use crate::av::holders::{KillOutcome, Never};
use crate::av::kernel::DenyMap;
use crate::av::quarantine::{AllowList, KnownBad, QuarantineStore, RemoveError, Sidecar};
use crate::config::{AvMode, Config};

/// FNV-1a (32-bit) of `"<namespace>.<identifier>"`, with 0 mapped to 1:
/// what a deny entry stores to name its rule across epochs and restarts.
/// `0` means "operator, no rule".
pub fn rule_ref(rule_id: &str) -> u32 {
    let h = rule_id.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    if h == 0 { 1 } else { h }
}

/// The matched file's metadata, read from the scanned descriptor.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub mtime_ns: i128,
    pub size: u64,
    pub nlink: u64,
}

/// The running trueroot binary: the file behind `/proc/self/exe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnExe {
    pub key: InodeKey,
    /// Of its content. On btrfs and bcachefs a user can give another file
    /// the same key (`trueroot_common::fsid::inode_key_is_unique`), so the
    /// key alone does not identify the binary.
    pub sha256: String,
}

/// One match to respond to.
pub struct MatchCtx<'a> {
    pub scan_fd: BorrowedFd<'a>,
    pub key: InodeKey,
    pub cookie: Cookie,
    pub path: &'a Path,
    pub sha256: &'a str,
    pub md: FileMeta,
    pub rules: &'a [Rule],
    pub rule_ref: u32,
    pub rules_epoch: u64,
    pub chain: &'a [EntityId],
    pub never: &'a Never,
    /// The running trueroot binary, when it could be resolved. A match on
    /// it is an alert only, always.
    pub own: Option<&'a OwnExe>,
    /// `trueroot quarantine add`: overrides audit mode and system paths.
    pub operator: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    AlertOnly,
    Allowed,
    Quarantined,
    QuarantineFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub action: Action,
    /// `"own executable"`, `"system path"` or `"audit"` for an alert only.
    pub reason: Option<&'static str>,
    pub killed_pids: Vec<u32>,
    pub holders_remaining: u32,
    pub quarantine_id: Option<String>,
    pub quarantine_error: Option<String>,
    /// Not all of it is done, or that is not known. Adds 1 to
    /// `scanner.quarantine.failed`, or to `unsettled` there.
    pub failed: bool,
    /// `failed` only because the last search for holders did not settle: the
    /// file is quarantined, and no process is known to be left.
    pub unsettled: bool,
}

impl Outcome {
    fn of(action: Action) -> Self {
        Self {
            action,
            reason: None,
            killed_pids: Vec::new(),
            holders_remaining: 0,
            quarantine_id: None,
            quarantine_error: None,
            failed: false,
            unsettled: false,
        }
    }
}

/// [`respond_with`] killing holders through [`crate::av::holders::kill_holders`]
/// (5 passes).
pub fn respond(
    m: &MatchCtx,
    cfg: &Config,
    deny: &mut dyn DenyMap,
    q: &QuarantineStore,
    allow: &AllowList,
    bad: &mut KnownBad,
) -> Outcome {
    respond_with(m, cfg, deny, q, allow, bad, &mut |key, never| {
        crate::av::holders::kill_holders(Path::new("/proc"), m.scan_fd, key, never, 5)
    })
}

/// The response, with the holder kill passed in (tests record it).
pub fn respond_with(
    m: &MatchCtx,
    cfg: &Config,
    deny: &mut dyn DenyMap,
    q: &QuarantineStore,
    allow: &AllowList,
    bad: &mut KnownBad,
    kill: &mut dyn FnMut(InodeKey, &Never) -> KillOutcome,
) -> Outcome {
    // 1. An allowed hash: drop any entry for it and nothing else.
    if allow.contains(m.sha256) {
        if deny.contains(m.key)
            && let Err(e) = deny.remove(m.key)
        {
            log::warn!(
                "av: removing the deny entry of allowed {}: {e}",
                m.path.display()
            );
        }
        known_bad_remove(bad, m.path);
        return Outcome::of(Action::Allowed);
    }
    // The running trueroot binary, under any name: an alert only. Denying,
    // killing its holders or removing its name would take the daemon down.
    // The key can be forged where it is not unique, so the content must be
    // the binary's too; anything else gets the normal response.
    if m.own
        .is_some_and(|own| own.key == m.key && own.sha256 == m.sha256)
    {
        log::warn!(
            "av: {} (sha256 {}) is the running trueroot binary and matched a rule: \
             alert only, no deny entry, kill or quarantine",
            m.path.display(),
            m.sha256
        );
        return Outcome {
            reason: Some("own executable"),
            ..Outcome::of(Action::AlertOnly)
        };
    }
    if !m.operator {
        // 2. Audit: an alert only.
        if cfg.av_mode == AvMode::Audit || !cfg.enforce_enabled {
            return Outcome {
                reason: Some("audit"),
                ..Outcome::of(Action::AlertOnly)
            };
        }
        // 3. A system path: an alert only.
        if cfg
            .av_alert_only_paths
            .iter()
            .any(|p| m.path.starts_with(p))
        {
            return Outcome {
                reason: Some("system path"),
                ..Outcome::of(Action::AlertOnly)
            };
        }
    }
    // 4. The deny entry first: without it a killed holder can start again.
    //    A table with no room for it does not stop the response: the
    //    holders are still killed and the file is still quarantined, and
    //    the outcome says the entry is missing. The same holds for a key
    //    the table refuses as the daemon's own: the running binary itself
    //    ended above, so this is a file that has its key and failed the
    //    identity test, and it gets the rest of the normal response.
    let mut deny_error = write_entry(m, deny, m.cookie).err();
    // 5. The holders. Those that were not decided or not killed are a failure:
    //    the file may still run.
    let killed = kill(m.key, m.never);
    let mut undecided = killed.undecided;
    let known = !killed.unsettled;
    let mut out = Outcome {
        killed_pids: killed.killed,
        holders_remaining: count(&killed.remaining),
        ..Outcome::of(Action::Quarantined)
    };
    let failed_with =
        |mut out: Outcome, bad: &mut KnownBad, deny_error: Option<String>, err: String| {
            known_bad_add(bad, m.path, m.sha256);
            out.action = Action::QuarantineFailed;
            out.quarantine_error = joined([deny_error, Some(err), undecided.clone()]);
            out.failed = true;
            out
        };
    // 6. The copy, or the one an earlier attempt left.
    let id = match q.find(m.sha256, m.path) {
        Some(id) => id,
        None => match q.put(m.scan_fd, sidecar(m, &out)) {
            Ok(id) => id,
            Err(e) => return failed_with(out, bad, deny_error, format!("quarantine: {e}")),
        },
    };
    out.quarantine_id = Some(id);
    // 7. The name.
    let removed = q.remove_name(m.path, m.scan_fd);
    // The file as it is now: the names it has left and the change time
    // the removal gave it. Read from the scanned descriptor, so it is this
    // file's own count and not the one a stored item of the same path and
    // content recorded for an earlier file.
    let now = m
        .scan_fd
        .try_clone_to_owned()
        .and_then(|fd| File::from(fd).metadata());
    let no_name_left = now.as_ref().is_ok_and(|md| md.nlink() == 0);
    if let Err(e) = removed {
        // Two scans of one file can both match; the second response finds
        // the name already taken away by the first, or something else at
        // its own: a symlink to that name, or a new file. With no name left
        // anywhere that is the work done, not a failure.
        let already_gone = no_name_left
            && match &e {
                RemoveError::Swapped => true,
                RemoveError::Io(io) => io.kind() == io::ErrorKind::NotFound,
                _ => false,
            };
        if !already_gone {
            // It may have moved the name before it failed.
            if let Err(r) = refresh_entry(m, deny, &now) {
                deny_error.get_or_insert(r);
            }
            return failed_with(out, bad, deny_error, format!("name removal: {e}"));
        }
    }
    // 8. The holders again: until the name was gone a supervisor could start
    //    the program anew, which nothing refuses without an entry (a full
    //    table, `trueroot quarantine add`). The entry is made to match first,
    //    for the file's other names. What the first search left is found
    //    again if it still holds the file, so this answer replaces that one.
    //    But one that was signalled and is not found again was killed. A
    //    search that did not settle may not have come to it: then what the
    //    first one knew stands.
    let refreshed = refresh_entry(m, deny, &now);
    let again = kill(m.key, m.never);
    let new = |pid: &u32| !again.killed.contains(pid) && !again.remaining.contains(pid);
    let mut left = again.remaining.clone();
    let mut first = None;
    if again.unsettled {
        left.extend(killed.remaining.into_iter().filter(new));
        first = undecided.filter(|_| known);
    } else {
        out.killed_pids
            .extend(killed.signalled.into_iter().filter(new));
    }
    out.killed_pids.extend(again.killed);
    out.holders_remaining = count(&left);
    let unsettled = again.unsettled && first.is_none();
    undecided = joined([first, again.undecided]);
    // 9. Done.
    known_bad_remove(bad, m.path);
    let held = out.holders_remaining > 0 || undecided.is_some();
    if held || !no_name_left {
        // Another name, or a process that holds or may hold it, still has
        // the file (or its link count could not be read): the entry stays.
        if let Err(r) = refreshed {
            deny_error.get_or_insert(r);
        }
    } else if let Err(e) = deny.remove(m.key) {
        log::warn!("av: removing the deny entry of {}: {e}", m.path.display());
    }
    out.unsettled = unsettled && out.holders_remaining == 0 && deny_error.is_none();
    out.quarantine_error = joined([deny_error, undecided]);
    out.failed = held || out.quarantine_error.is_some();
    out
}

fn count(pids: &[u32]) -> u32 {
    u32::try_from(pids.len()).unwrap_or(u32::MAX)
}

fn joined<const N: usize>(errors: [Option<String>; N]) -> Option<String> {
    let all: Vec<String> = errors.into_iter().flatten().collect();
    (!all.is_empty()).then(|| all.join("; "))
}

/// Writes `m`'s deny entry with `cookie`, as `"deny entry: <error>"` when
/// the table refuses it. A full table is asked once to drop the entries
/// whose file is gone ([`DenyMap::collect`]) and then asked again.
fn write_entry(m: &MatchCtx, deny: &mut dyn DenyMap, cookie: Cookie) -> Result<(), String> {
    let mut r = deny.insert(m.key, cookie, m.rule_ref);
    if r.as_ref()
        .is_err_and(|e| e.raw_os_error() == Some(libc::E2BIG))
        && deny.collect() > 0
    {
        r = deny.insert(m.key, cookie, m.rule_ref);
    }
    match r {
        Ok(()) => {
            deny.remember(m.key, m.scan_fd);
            Ok(())
        }
        Err(e) => {
            log::warn!("av: deny entry of {}: {e}", m.path.display());
            Err(format!("deny entry: {e}"))
        }
    }
}

/// Writes `m`'s deny entry again with the change time its inode has `now`.
///
/// The kernel matches an entry on the change time and size it holds, and
/// taking a name away ([`crate::av::quarantine::remove_name`] renames, then
/// unlinks) moves the inode's change time. An entry that stays after that (other hard links,
/// a holder that would not die, a removal that failed part-way) would be
/// in the table and match nothing, so it is written again. Between the
/// removal and this write the file's other names pass the hook. An error
/// means the entry in the table, if any, matches nothing.
///
/// The size stays the scan's: a file whose size changed since is another
/// file, for its next scan.
fn refresh_entry(
    m: &MatchCtx,
    deny: &mut dyn DenyMap,
    now: &io::Result<Metadata>,
) -> Result<(), String> {
    let md = now.as_ref().map_err(|e| {
        log::warn!("av: refreshing the deny entry of {}: {e}", m.path.display());
        format!("deny entry: {e}")
    })?;
    let cookie = Cookie {
        size: m.cookie.size,
        ..Cookie::of(md)
    };
    write_entry(m, deny, cookie)
}

/// The sidecar `put` completes from the descriptor.
fn sidecar(m: &MatchCtx, out: &Outcome) -> Sidecar {
    Sidecar {
        id: String::new(),
        path: m.path.to_path_buf(),
        key: m.key,
        uid: m.md.uid,
        gid: m.md.gid,
        mode: m.md.mode,
        mtime_ns: m.md.mtime_ns,
        size: m.md.size,
        sha256: m.sha256.to_owned(),
        nlink: m.md.nlink,
        rules: m.rules.to_vec(),
        rules_epoch: m.rules_epoch,
        chain: m.chain.to_vec(),
        killed_pids: out.killed_pids.clone(),
        holders_remaining: out.holders_remaining,
        action: "quarantined".into(),
        at: Timestamp::now(),
    }
}

fn known_bad_add(bad: &mut KnownBad, path: &Path, sha256: &str) {
    if let Err(e) = bad.add(path, sha256) {
        log::warn!("av: known-bad list: {e}");
    }
}

fn known_bad_remove(bad: &mut KnownBad, path: &Path) {
    if let Err(e) = bad.remove(path) {
        log::warn!("av: known-bad list: {e}");
    }
}

/// Removes `key`'s deny entry and `path` from the known-bad list.
pub fn clear(key: InodeKey, path: &Path, deny: &mut dyn DenyMap, bad: &mut KnownBad) {
    if let Err(e) = deny.remove(key) {
        log::warn!("av: removing the deny entry of {}: {e}", path.display());
    }
    known_bad_remove(bad, path);
}
