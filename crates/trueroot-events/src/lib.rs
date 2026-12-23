//! Frozen userspace event contract: ECS-shaped JSON with a `lineage.*`
//! namespace. Golden files in `tests/golden/` pin the byte-exact output.
//! Version 1 is the shape frozen at the Phase 0 merge; after that merge a
//! golden diff requires a `SCHEMA_VERSION` bump, unless all it does is add
//! optional fields that older events omit (host, agent, severity, threat and
//! `coverage.resources` were added so). The `coverage` payload was
//! never emitted before Task 11 gave it this shape, so that change did not
//! bump it.

pub mod coverage;
pub mod ecs;
pub mod fim;
pub mod id;
pub mod response;
pub mod tag;

pub use coverage::{
    Coverage, CoverageStatus, Detection, EnforcementCoverage, GuardCoverage, HookFailure,
    KernelDrops, ObjectCoverage, ObjectState, Resources, SelfProtCoverage, Tamper, TamperRecord,
    UserspaceDrops,
};
pub use ecs::FileHash;
pub use ecs::{Agent, Host, HostOs, Subtechnique, Technique, Threat, severity};
pub use ecs::{
    ArgvSource, AuditUser, BurstTrigger, Ecs, Effective, EffectiveUser, Event, EventMeta, File,
    FsDirectory, GuardInfo, Lineage, Mode, Opener, Parent, Process, Rule, SelfProtInfo, User,
    WebBurst,
};
pub use ecs::{AvAction, Scan};
pub use fim::{
    Fim, FimAdopted, FimCoverage, FimHead, FimMode, FimOp, FimState, FimStrength, FimTruth,
    FimTruthSource, FimVerdict,
};
// W4 (network).
pub use coverage::{NetDrops, NetworkCoverage};
// Item 8 E (hook-site integrity).
pub use coverage::{IntegrityCheck, IntegrityCoverage};
// W5 (response).
pub use coverage::{IsolationCoverage, ResponseCoverage};
pub use ecs::{Destination, EgressMatch, NetConnect, NetCount, NetFlow, Network};
pub use id::{EntityId, EventId, EventIdError};
pub use response::{
    Closure, Enumeration, FreezerReport, IsolationReport, MarkCounters, Member, Outcome, Phase,
    Requester, Response, ResponseAction,
};
pub use tag::{MatchKind, Tag, TagOrigin};

/// Version of the `lineage.*` contract. 1 is the shape frozen at the Phase 0
/// merge; a later change to an existing field bumps it. 2 since the
/// self-protection relief: `lineage.self_protection.suppressed` and
/// `.probe_shaped` (golden `self_protection_probe`), both omitted when 0 or
/// false.
pub const SCHEMA_VERSION: u32 = 2;

/// Elastic Common Schema version emitted in `ecs.version`.
///
/// Source: `gh api repos/elastic/ecs/releases/latest --jq .tag_name` returned
/// `v9.5.0` on 2026-11-25; stored without the leading `v`, the form ECS
/// documents use for `ecs.version`.
pub const ECS_VERSION: &str = "9.5.0";
