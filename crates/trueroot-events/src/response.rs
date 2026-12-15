//! `lineage.response`: one response action's request, completion, expiry,
//! refusal or interruption (W5). Additive: absent from every other event.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{ecs::Mode, id::EntityId};

/// `event.action` of a response event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseAction {
    KillLineage,
    FreezeLineage,
    ThawLineage,
    IsolateHost,
    ReleaseHost,
}

impl ResponseAction {
    /// The `event.action` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KillLineage => "kill_lineage",
            Self::FreezeLineage => "freeze_lineage",
            Self::ThawLineage => "thaw_lineage",
            Self::IsolateHost => "isolate_host",
            Self::ReleaseHost => "release_host",
        }
    }

    /// `event.category`: the three lineage actions are about processes, the
    /// two host actions about the network.
    pub fn category(self) -> &'static str {
        match self {
            Self::KillLineage | Self::FreezeLineage | Self::ThawLineage => "process",
            Self::IsolateHost | Self::ReleaseHost => "network",
        }
    }
}

impl Response {
    /// `event.outcome`: `success` for a completion whose outcome is
    /// `complete` or absent; `failure` for a refusal, an interruption, an
    /// expiry, or a completion that is `partial`, `pending` or `abandoned`;
    /// absent for a request.
    pub fn event_outcome(&self) -> Option<&'static str> {
        match (self.phase, self.outcome) {
            (Phase::Requested, _) => None,
            (Phase::Completed, None | Some(Outcome::Complete)) => Some("success"),
            _ => Some("failure"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Requested,
    Completed,
    Expired,
    Refused,
    Interrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Complete,
    Partial,
    Pending,
    Abandoned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Closure {
    Full,
    ForkOnly,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enumeration {
    Iterator,
    Mirror,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requester {
    pub pid: u32,
    pub uid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub pid: u32,
    pub entity_id: EntityId,
    pub executable: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkCounters {
    pub denied_forks: u64,
    pub denied_execs: u64,
    pub self_kills: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezerReport {
    pub cgroups: u64,
    pub frozen: u64,
    pub not_frozen: u64,
    pub died_while_frozen: u64,
    pub thawed: u64,
    pub left_in_child: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationReport {
    pub blocked_in: u64,
    pub blocked_out: u64,
    pub would_block_in: u64,
    pub would_block_out: u64,
    pub passed_rule: u64,
    pub unparsable: u64,
    pub raw_denied: u64,
    pub allow_entries: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: String,
    pub phase: Phase,
    pub mode: Mode,
    pub requester: Requester,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_sample: Vec<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub killed: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub survivors: Vec<Member>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counters: Option<MarkCounters>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure: Option<Closure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enumeration: Option<Enumeration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_until: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freezer: Option<FreezerReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<IsolationReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
