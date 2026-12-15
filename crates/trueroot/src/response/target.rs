//! Resolving and checking the target of a lineage action.

use std::fmt;

use trueroot_common::SessionRef;
use trueroot_events::EntityId;

/// Why a request is refused. `Display` is the reason sentence the reply and
/// the `refused` event carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    ZeroSession,
    /// A session id that is not `<boot prefix>-<pid>-<start_ns>`.
    BadSessionId(String),
    OtherBoot,
    DaemonSession,
    NoLiveMember,
    TaggedRequester,
    /// The requester was gone before its lineage could be read.
    RequesterExited,
    NotRoot,
    /// The action exists on the wire but this build does not do it yet.
    NotImplemented,
    Disabled(String),
    Unavailable(String),
    /// A member's cgroup cannot hold a freeze cgroup; names the member.
    Placement(String),
    /// A live doom mark: the id of the kill that holds it.
    AlreadyRunning(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSession => f.write_str("the target is not in an agent session"),
            Self::BadSessionId(id) => write!(
                f,
                "{id:?} is not a session id (<boot prefix>-<pid>-<start_ns>)"
            ),
            Self::OtherBoot => f.write_str("the session id is from another boot"),
            Self::DaemonSession => f.write_str("the target is the daemon's own session"),
            Self::NoLiveMember => f.write_str("the session has no live member"),
            Self::TaggedRequester => f.write_str("requester is inside a tagged session"),
            Self::RequesterExited => f.write_str("requester exited"),
            Self::NotRoot => f.write_str("requester is not root"),
            Self::NotImplemented => f.write_str("not implemented in this build"),
            Self::Disabled(why) => write!(f, "disabled: {why}"),
            Self::Unavailable(why) => write!(f, "unavailable: {why}"),
            Self::Placement(why) => write!(f, "cannot freeze: {why}"),
            Self::AlreadyRunning(id) => {
                write!(f, "kill_lineage {id} is already running for this session")
            }
        }
    }
}

/// Parses a session id as events print it (`lineage.agent_session`,
/// `<boot prefix>-<pid>-<start_ns>`, `trueroot_events::EntityId`).
pub fn parse_session(id: &str, boot_id: &str) -> Result<SessionRef, Refusal> {
    let bad = || Refusal::BadSessionId(id.to_owned());
    let mut parts = id.rsplitn(3, '-');
    let (Some(start), Some(pid), Some(prefix)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad());
    };
    let root_start_ns: u64 = start.parse().map_err(|_| bad())?;
    let root_tgid: u32 = pid.parse().map_err(|_| bad())?;
    // The prefix is what `EntityId::new` keeps of the boot id.
    let ours = EntityId::new(boot_id, 0, 0);
    let ours = ours.as_str().strip_suffix("-0-0").unwrap_or_default();
    if prefix != ours {
        return Err(Refusal::OtherBoot);
    }
    if root_tgid == 0 || root_start_ns == 0 {
        return Err(Refusal::ZeroSession);
    }
    Ok(SessionRef {
        root_tgid,
        _pad: 0,
        root_start_ns,
    })
}

/// The checks every lineage action makes on its target.
pub fn check(s: SessionRef, daemon: SessionRef, live_members: usize) -> Result<(), Refusal> {
    if s.root_tgid == 0 {
        return Err(Refusal::ZeroSession);
    }
    if daemon.root_tgid != 0 && s == daemon {
        return Err(Refusal::DaemonSession);
    }
    if live_members == 0 {
        return Err(Refusal::NoLiveMember);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "0a1b2c3d-4e5f-6789-abcd-ef0123456789";

    fn sref(tgid: u32, start: u64) -> SessionRef {
        SessionRef {
            root_tgid: tgid,
            _pad: 0,
            root_start_ns: start,
        }
    }

    #[test]
    fn parse_session_round_trips_an_entity_id() {
        let id = EntityId::new(BOOT, 4200, 900_000_000).to_string();
        assert_eq!(parse_session(&id, BOOT), Ok(sref(4200, 900_000_000)));
        for bad in ["", "4200-900", "0a1b2c3d-x-900", "0a1b2c3d-4200-", "junk"] {
            assert!(
                matches!(parse_session(bad, BOOT), Err(Refusal::BadSessionId(_))),
                "{bad:?}: {:?}",
                parse_session(bad, BOOT)
            );
        }
        let zero = EntityId::new(BOOT, 0, 0).to_string();
        assert_eq!(parse_session(&zero, BOOT), Err(Refusal::ZeroSession));
    }

    #[test]
    fn parse_session_refuses_another_boot() {
        let id = EntityId::new("ffffffff-0000", 4200, 900_000_000).to_string();
        assert_eq!(parse_session(&id, BOOT), Err(Refusal::OtherBoot));
        assert_eq!(
            Refusal::OtherBoot.to_string(),
            "the session id is from another boot"
        );
    }

    #[test]
    fn check_refuses_zero_daemon_and_empty() {
        let daemon = sref(812, 5);
        assert_eq!(check(sref(0, 0), daemon, 3), Err(Refusal::ZeroSession));
        assert_eq!(check(daemon, daemon, 3), Err(Refusal::DaemonSession));
        assert_eq!(check(sref(4200, 9), daemon, 0), Err(Refusal::NoLiveMember));
        assert_eq!(check(sref(4200, 9), daemon, 1), Ok(()));
        // A daemon outside any session (zero) is no reason to refuse.
        assert_eq!(check(sref(4200, 9), sref(0, 0), 1), Ok(()));
        assert_eq!(
            Refusal::TaggedRequester.to_string(),
            "requester is inside a tagged session"
        );
        assert_eq!(
            Refusal::Unavailable("no sensor (Tx)".into()).to_string(),
            "unavailable: no sensor (Tx)"
        );
    }
}
