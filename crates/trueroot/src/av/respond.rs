//! W2 Task 16: what happens after a scan matched (or an operator ran
//! `trueroot quarantine add`): deny entry, then holder kill, then
//! quarantine, in that order, or an alert only.

use std::fs::File;
use std::os::fd::BorrowedFd;
use std::path::Path;

use jiff::Timestamp;
use trueroot_common::InodeKey;
use trueroot_events::{EntityId, Rule};

use crate::av::cache::Cookie;
use crate::av::holders::KillOutcome;
use crate::av::kernel::DenyMap;
use crate::av::quarantine::{AllowList, KnownBad, QuarantineStore, Sidecar, remove_name};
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
    pub never: &'a [u32],
    /// `trueroot quarantine add`: overrides audit mode and system paths.
    pub operator: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    AlertOnly,
    Allowed,
    /// The entry is written; the quarantine was not done.
    Denied,
    Quarantined,
    QuarantineFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub action: Action,
    /// `"system path"` or `"audit"` for an alert only.
    pub reason: Option<&'static str>,
    pub killed_pids: Vec<u32>,
    pub holders_remaining: u32,
    pub quarantine_id: Option<String>,
    pub quarantine_error: Option<String>,
    /// Adds 1 to `scanner.quarantine.failed`.
    pub failed: bool,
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
        crate::av::holders::kill_holders(key, never, 5)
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
    kill: &mut dyn FnMut(InodeKey, &[u32]) -> KillOutcome,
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
    if let Err(e) = deny.insert(m.key, m.cookie, m.rule_ref) {
        known_bad_add(bad, m.path, m.sha256);
        return Outcome {
            quarantine_error: Some(format!("deny entry: {e}")),
            failed: true,
            ..Outcome::of(Action::Denied)
        };
    }
    // 5. The holders.
    let killed = kill(m.key, m.never);
    let mut out = Outcome {
        killed_pids: killed.killed,
        holders_remaining: u32::try_from(killed.remaining.len()).unwrap_or(u32::MAX),
        ..Outcome::of(Action::Quarantined)
    };
    let failed_with = |mut out: Outcome, bad: &mut KnownBad, err: String| {
        known_bad_add(bad, m.path, m.sha256);
        out.action = Action::QuarantineFailed;
        out.quarantine_error = Some(err);
        out.failed = true;
        out
    };
    // 6. The copy, or the one an earlier attempt left.
    let id = match q.find(m.sha256, m.path) {
        Some(id) => id,
        None => match q.put(m.scan_fd, sidecar(m, &out)) {
            Ok(id) => id,
            Err(e) => return failed_with(out, bad, format!("quarantine: {e}")),
        },
    };
    out.quarantine_id = Some(id.clone());
    // 7. The name.
    if let Err(e) = remove_name(m.path, m.key) {
        // It may have moved the name before it failed.
        refresh_entry(m, deny);
        return failed_with(out, bad, format!("name removal: {e}"));
    }
    // 8. Done.
    known_bad_remove(bad, m.path);
    if out.holders_remaining > 0 {
        out.failed = true;
        refresh_entry(m, deny);
    } else if q.get(&id).is_some_and(|sc| sc.nlink == 1) {
        if let Err(e) = deny.remove(m.key) {
            log::warn!("av: removing the deny entry of {}: {e}", m.path.display());
        }
    } else {
        refresh_entry(m, deny);
    }
    out
}

/// Writes `m`'s deny entry again with the change time its inode has now.
///
/// The kernel matches an entry on the change time and size it holds, and
/// taking a name away ([`remove_name`] renames, then unlinks) moves the
/// inode's change time. An entry that stays after that (other hard links,
/// a holder that would not die, a removal that failed part-way) would be
/// in the table and match nothing, so it is written again. Between the
/// removal and this write the file's other names pass the hook.
///
/// The size stays the scan's: a file whose size changed since is another
/// file, for its next scan.
fn refresh_entry(m: &MatchCtx, deny: &mut dyn DenyMap) {
    let refreshed = m
        .scan_fd
        .try_clone_to_owned()
        .and_then(|fd| File::from(fd).metadata())
        .and_then(|md| {
            let cookie = Cookie {
                size: m.cookie.size,
                ..Cookie::of(&md)
            };
            deny.insert(m.key, cookie, m.rule_ref)
        });
    if let Err(e) = refreshed {
        log::warn!("av: refreshing the deny entry of {}: {e}", m.path.display());
    }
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
