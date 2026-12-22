use serde::{Deserialize, Serialize};
use trueroot_common::tags;

use crate::id::EntityId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Tag {
    Agent,
    PkgInstall,
    AgentUnsafeLaunch,
    OrphanOf,
    PkgManager,
    WebRuntime,
    WebSpawn,
    /// Additive (Phase 3 slice H): an unattended exec of a file a tagged
    /// lineage wrote, and its descendants.
    Handoff,
}

impl Tag {
    pub const ALL: [Tag; 8] = [
        Tag::Agent,
        Tag::PkgInstall,
        Tag::AgentUnsafeLaunch,
        Tag::OrphanOf,
        Tag::PkgManager,
        Tag::WebRuntime,
        Tag::WebSpawn,
        Tag::Handoff,
    ];

    pub fn bit(self) -> u32 {
        match self {
            Tag::Agent => tags::AGENT,
            Tag::PkgInstall => tags::PKG_INSTALL,
            Tag::AgentUnsafeLaunch => tags::AGENT_UNSAFE_LAUNCH,
            Tag::OrphanOf => tags::ORPHAN_OF,
            Tag::PkgManager => tags::PKG_MANAGER,
            Tag::WebRuntime => tags::WEB_RUNTIME,
            Tag::WebSpawn => tags::WEB_SPAWN,
            Tag::Handoff => tags::HANDOFF,
        }
    }

    /// Tags set in `bits`, in bit order; unknown bits are ignored.
    pub fn from_bits(bits: u32) -> Vec<Tag> {
        Self::ALL
            .into_iter()
            .filter(|t| bits & t.bit() != 0)
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    Exe,
    Script,
    Argv,
    ChildTags,
    Seed,
    Basename,
    /// Additive (web slice 4): the executable inside a catalogued systemd
    /// unit (`WEB_UNITS`).
    Unit,
    /// Additive: the web-spawn rule (`tags::web_spawn`) at this exec. It
    /// names `WEB_SPAWN` only, which no catalogue entry sets.
    WebSpawn,
    /// Additive (Phase 3 slice H): the exec that added `HANDOFF`, an
    /// unattended exec of a file a tagged lineage wrote. It names
    /// `HANDOFF` only, which no catalogue entry sets.
    Handoff,
}

/// Why `tag` is on a process: which ancestor earned it and by what match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagOrigin {
    pub tag: Tag,
    pub entity: EntityId,
    pub match_kind: MatchKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalogue_id: Option<String>,
}
