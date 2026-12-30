//! Boot assessment (W1 Task 12): enforcement that is configured is armed
//! only while recent boots have confirmed the host came up healthy with it
//! on. A boot confirms after `boot_assess_good_after_s` of heartbeats with
//! none failed; after `boot_assess_max_failed` boots in a row that never
//! confirmed, the daemon latches to observe-only until `trueroot enforce
//! rearm`. A restart within one boot does not count.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::secure;

/// Under `state_dir`.
pub const STATE_FILE: &str = "boot-assess.json";

/// What `STATE_FILE` holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootState {
    /// The boot the state was last written in.
    pub boot_id: String,
    /// Boots in a row, before this one, that were armed and never confirmed.
    pub unconfirmed: u32,
    /// This boot runs with enforcement armed.
    pub armed: bool,
    /// This boot confirmed.
    pub confirmed: bool,
    /// Observe-only until `trueroot enforce rearm`.
    pub latched: bool,
}

/// The outcome of [`on_start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arm {
    /// `enforce_enabled = false`: nothing read or written.
    NotConfigured,
    Armed,
    /// Latched after `unconfirmed` boots that never confirmed.
    Fallback {
        unconfirmed: u32,
    },
    /// The state file exists and cannot be read or parsed: observe-only.
    StateUnreadable(String),
}

fn read(path: &Path) -> Result<Option<BootState>, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn write(path: &Path, s: &BootState) -> io::Result<()> {
    let body = serde_json::to_vec_pretty(s).map_err(io::Error::other)?;
    secure::write_private(path, &body)
}

/// Decides this start and records it. `Armed` is persisted before it is
/// returned, so a boot that dies before confirming counts at the next one.
/// A state that cannot be written is observe-only too.
pub fn on_start(path: &Path, boot_id: &str, enforce_enabled: bool, max_failed: u32) -> Arm {
    if !enforce_enabled {
        return Arm::NotConfigured;
    }
    let prev = match read(path) {
        Ok(p) => p,
        Err(e) => return Arm::StateUnreadable(e),
    };
    let mut s = prev.clone().unwrap_or_default();
    if s.latched {
        if s.boot_id != boot_id {
            s.boot_id = boot_id.to_owned();
            if let Err(e) = write(path, &s) {
                return Arm::StateUnreadable(format!("{}: {e}", path.display()));
            }
        }
        return Arm::Fallback {
            unconfirmed: s.unconfirmed,
        };
    }
    if prev.is_some() && s.boot_id == boot_id && s.armed {
        return Arm::Armed;
    }
    if prev.is_some() && s.boot_id != boot_id {
        if s.armed && !s.confirmed {
            s.unconfirmed += 1;
        } else if s.confirmed {
            s.unconfirmed = 0;
        }
    }
    s.boot_id = boot_id.to_owned();
    s.confirmed = false;
    if s.unconfirmed >= max_failed {
        s.latched = true;
        s.armed = false;
    } else {
        s.armed = true;
    }
    if let Err(e) = write(path, &s) {
        return Arm::StateUnreadable(format!("{}: {e}", path.display()));
    }
    if s.latched {
        Arm::Fallback {
            unconfirmed: s.unconfirmed,
        }
    } else {
        Arm::Armed
    }
}

/// This boot came up healthy with enforcement armed: the count resets.
pub fn confirm(path: &Path) -> io::Result<()> {
    let mut s = read(path).map_err(io::Error::other)?.unwrap_or_default();
    if s.latched {
        return Ok(());
    }
    s.confirmed = true;
    s.unconfirmed = 0;
    write(path, &s)
}

/// Clears the latch and the count (and an unreadable state); the next
/// daemon start arms again.
pub fn rearm(path: &Path) -> io::Result<()> {
    write(path, &BootState::default())
}

/// The state as last written, for `status.json`; `None` when absent or
/// unreadable.
pub fn load(path: &Path) -> Option<BootState> {
    read(path).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn first_start_arms_and_records_it() {
        let d = dir();
        let p = d.path().join(STATE_FILE);
        assert_eq!(on_start(&p, "a1", true, 3), Arm::Armed);
        let s = load(&p).unwrap();
        assert_eq!(
            s,
            BootState {
                boot_id: "a1".into(),
                unconfirmed: 0,
                armed: true,
                confirmed: false,
                latched: false,
            }
        );
    }

    #[test]
    fn confirmed_boot_resets_the_count() {
        let d = dir();
        let p = d.path().join(STATE_FILE);
        on_start(&p, "b1", true, 3);
        on_start(&p, "b2", true, 3);
        assert_eq!(load(&p).unwrap().unconfirmed, 1);
        confirm(&p).unwrap();
        assert_eq!(on_start(&p, "b3", true, 3), Arm::Armed);
        assert_eq!(load(&p).unwrap().unconfirmed, 0);
    }

    #[test]
    fn three_unconfirmed_boots_latch() {
        let d = dir();
        let p = d.path().join(STATE_FILE);
        for b in ["b1", "b2", "b3"] {
            assert_eq!(on_start(&p, b, true, 3), Arm::Armed, "{b}");
        }
        assert_eq!(
            on_start(&p, "b4", true, 3),
            Arm::Fallback { unconfirmed: 3 }
        );
        assert!(load(&p).unwrap().latched);
    }

    #[test]
    fn restart_in_the_same_boot_does_not_count() {
        let d = dir();
        let p = d.path().join(STATE_FILE);
        for _ in 0..5 {
            assert_eq!(on_start(&p, "b1", true, 3), Arm::Armed);
        }
        assert_eq!(load(&p).unwrap().unconfirmed, 0);
    }

    #[test]
    fn clean_shutdown_before_confirm_counts() {
        // A clean stop writes nothing: the boot is armed and unconfirmed.
        let d = dir();
        let p = d.path().join(STATE_FILE);
        on_start(&p, "b1", true, 3);
        on_start(&p, "b2", true, 3);
        assert_eq!(load(&p).unwrap().unconfirmed, 1);
    }

    #[test]
    fn latch_survives_restarts_and_new_boots() {
        let d = dir();
        let p = d.path().join(STATE_FILE);
        for b in ["b1", "b2", "b3", "b4"] {
            on_start(&p, b, true, 3);
        }
        assert!(matches!(on_start(&p, "b4", true, 3), Arm::Fallback { .. }));
        assert!(matches!(on_start(&p, "b5", true, 3), Arm::Fallback { .. }));
        confirm(&p).unwrap();
        assert!(matches!(on_start(&p, "b6", true, 3), Arm::Fallback { .. }));
        assert!(load(&p).unwrap().latched);
    }

    #[test]
    fn rearm_clears_the_latch_and_the_count() {
        let d = dir();
        let p = d.path().join(STATE_FILE);
        for b in ["b1", "b2", "b3", "b4"] {
            on_start(&p, b, true, 3);
        }
        rearm(&p).unwrap();
        assert_eq!(on_start(&p, "b4", true, 3), Arm::Armed);
        let s = load(&p).unwrap();
        assert!(!s.latched && s.unconfirmed == 0 && s.armed);
    }

    #[test]
    fn unreadable_or_corrupt_state_is_observe_only() {
        let d = dir();
        let p = d.path().join(STATE_FILE);
        std::fs::write(&p, b"{not json").unwrap();
        assert!(matches!(
            on_start(&p, "b1", true, 3),
            Arm::StateUnreadable(_)
        ));
        let q = d.path().join("dir-not-file");
        std::fs::create_dir(&q).unwrap();
        assert!(matches!(
            on_start(&q, "b1", true, 3),
            Arm::StateUnreadable(_)
        ));
    }

    #[test]
    fn not_configured_writes_nothing() {
        let d = dir();
        let p = d.path().join(STATE_FILE);
        assert_eq!(on_start(&p, "b1", false, 3), Arm::NotConfigured);
        assert!(!p.exists());
    }
}
