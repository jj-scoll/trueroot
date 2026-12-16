//! Response actions (W5): kill-lineage, freeze and thaw, host isolation.
//!
//! The pieces here are pure: they act through the [`Enumerator`],
//! [`Signaller`], [`Marks`] and `freeze::CgroupFs` traits, so the round
//! loops are tested against fakes. The real implementations (pidfds, the
//! task iterator, the pinned maps, `/sys/fs/cgroup`) come with the response
//! thread.

pub mod enumerate;
pub mod exec;
pub mod freeze;
pub mod kill;
pub mod lease;
pub mod marks;
pub mod pidfd;
pub mod skips;
pub mod sock;
pub mod state;
pub mod target;

use trueroot_common::{SessionMark, SessionRef};
use trueroot_events::Enumeration;

/// One member of an agent session, as an enumeration listed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct MemberRec {
    pub tgid: u32,
    /// The process start time the listing recorded; 0 when the listing has
    /// none (the `LINEAGE_BY_TGID` mirror).
    pub start_ns: u64,
    pub threads: u32,
}

/// Lists the live members of a session.
pub trait Enumerator {
    fn members(&mut self, s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String>;

    /// The action is over: drop anything loaded for it (the iterator
    /// program is on demand, never held between actions).
    fn release(&mut self) {}
}

/// What happened when a member was signalled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignalResult {
    Sent,
    /// The process is gone.
    Gone,
    /// The number now names a process outside the session: never signalled.
    Reused,
    /// Already dead, not yet reaped.
    Zombie,
    Failed(String),
}

/// Signals members. The real implementation goes through a pidfd whose
/// lineage was checked; it never signals by pid number.
pub trait Signaller {
    fn signal(&mut self, m: &MemberRec, sig: i32) -> SignalResult;
    /// Field 3 of `/proc/<pid>/stat`; `None` when the process is gone.
    fn state(&mut self, m: &MemberRec) -> Option<char>;
}

/// The `RESP_SESSIONS` marks. `put` and `remove` keep `RESP_ACTIVE[0]`
/// equal to the number of rows.
pub trait Marks {
    fn put(&mut self, s: SessionRef, mode: u32, until: u64) -> Result<(), String>;
    fn remove(&mut self, s: SessionRef) -> Option<SessionMark>;
    fn get(&self, s: SessionRef) -> Option<SessionMark>;
    fn all(&self) -> Vec<(SessionRef, SessionMark)>;
}
