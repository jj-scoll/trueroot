//! W2 Task 16: the CLI's event outbox. `trueroot quarantine` runs as a
//! separate process with no pipeline; it spools each event it emits into
//! `state_dir/av/outbox`, and the daemon drains the directory into its
//! pipeline, so a CLI event reaches the store and the ECS feed like any
//! other. The directory is root's and 0700, but every file is still
//! checked on its descriptor before it is believed.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

use trueroot_events::Event;

use crate::secure;

/// What one [`drain`] pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Drained {
    pub sent: u64,
    pub refused: u64,
    /// Accepted files left for the next pass (the channel was full).
    pub pending: u64,
}

/// The largest spooled event read.
const MAX_BYTES: u64 = 64 * 1024;
/// A `.tmp` older than this was abandoned by a CLI that died mid-write.
const TMP_MAX_AGE: Duration = Duration::from_secs(60);
/// Refused files kept for inspection; past this they are unlinked.
const REFUSED_CAP: usize = 100;
/// The only actions the CLI emits.
const ACTIONS: [&str; 3] = ["av_restore", "av_purge", "av_quarantine"];

fn ensure_private_dir(dir: &Path, owner: u32) -> io::Result<()> {
    secure::ensure_dir(dir, owner)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

/// Spools `e` as `dir/<event id>.json`, durably: `.tmp` (exclusive, no
/// symlink, 0600), fsync, rename, fsync of the directory. The event keeps
/// the time the caller gave it.
pub fn write(dir: &Path, owner: u32, e: &Event) -> io::Result<()> {
    ensure_private_dir(dir, owner)?;
    let name = format!("{}.json", e.event.id);
    let tmp = dir.join(format!("{name}.tmp"));
    let body = serde_json::to_vec(e).map_err(io::Error::other)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let done = f
        .write_all(&body)
        .and_then(|()| f.sync_all())
        .and_then(|()| fs::rename(&tmp, dir.join(&name)))
        .and_then(|()| File::open(dir)?.sync_all());
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done
}

/// Why an entry was refused; logged with its name, never its content.
fn check(dir: &Path, name: &str, owner: u32) -> Result<Event, &'static str> {
    let Some(id) = name.strip_suffix(".json") else {
        return Err("name is not <id>.json");
    };
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dir.join(name))
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                "symlink"
            } else {
                "unopenable"
            }
        })?;
    let md = f.metadata().map_err(|_| "fstat failed")?;
    if !md.file_type().is_file() {
        return Err("not a regular file");
    }
    if md.uid() != owner {
        return Err("wrong owner");
    }
    if md.mode() & 0o077 != 0 {
        return Err("group or other permission bits");
    }
    if md.nlink() != 1 {
        return Err("hard-linked");
    }
    if md.size() > MAX_BYTES {
        return Err("over 64 KiB");
    }
    let mut body = Vec::new();
    Read::by_ref(&mut f)
        .take(MAX_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|_| "unreadable")?;
    if body.len() as u64 > MAX_BYTES {
        return Err("over 64 KiB");
    }
    let e: Event = serde_json::from_slice(&body).map_err(|_| "not an event")?;
    if e.event.id.to_string() != id {
        return Err("event id does not match the name");
    }
    if !ACTIONS.contains(&e.event.action.as_str()) {
        return Err("action the CLI does not emit");
    }
    Ok(e)
}

/// Moves a refused entry aside, or unlinks it once `refused/` is full.
fn set_aside(dir: &Path, name: &str, owner: u32) {
    let aside = dir.join("refused");
    let full = DirBuilder::new()
        .mode(0o700)
        .create(&aside)
        .or_else(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Ok(())
            } else {
                Err(e)
            }
        })
        .and_then(|()| secure::check_owned(&aside, secure::Kind::Dir, owner))
        .map(|()| fs::read_dir(&aside).map_or(REFUSED_CAP, |rd| rd.count()) >= REFUSED_CAP)
        .unwrap_or(true);
    let from = dir.join(name);
    if full || fs::rename(&from, aside.join(name)).is_err() {
        let _ = fs::remove_file(&from);
    }
}

/// Sends every valid spooled event to `send`, in name order (event ids
/// sort by time), and removes it once `send` took it. `send` returning
/// false (the channel is full) ends the pass; the rest wait. A `.tmp` is
/// skipped, and removed once it is older than 60 s. Anything else that
/// fails [`check`] is moved to `refused/` and counted.
pub fn drain(dir: &Path, owner: u32, send: &mut dyn FnMut(Event) -> bool) -> Drained {
    let mut out = Drained::default();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != "refused")
        .collect();
    names.sort();
    let mut stopped = false;
    for name in names {
        if name.ends_with(".tmp") {
            let path = dir.join(&name);
            let old = fs::symlink_metadata(&path)
                .and_then(|m| m.modified())
                .is_ok_and(|t| {
                    SystemTime::now()
                        .duration_since(t)
                        .is_ok_and(|age| age > TMP_MAX_AGE)
                });
            if old {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if stopped {
            out.pending += 1;
            continue;
        }
        match check(dir, &name, owner) {
            Ok(e) => {
                if send(e) {
                    let _ = fs::remove_file(dir.join(&name));
                    out.sent += 1;
                } else {
                    stopped = true;
                    out.pending += 1;
                }
            }
            Err(why) => {
                log::warn!("av outbox: refused {name}: {why}");
                set_aside(dir, &name, owner);
                out.refused += 1;
            }
        }
    }
    out
}
