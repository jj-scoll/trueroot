//! W3 (file integrity): the event-side types of a `file_change` event
//! (`lineage.fim`) and of the FIM part of a coverage report
//! (`lineage.coverage.fim`). All additive: absent from every other event.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// What happened to the file. The first fourteen mirror
/// `trueroot_common::fim_op`; `Reconcile` is a change found by a scan and
/// `Adopt` the summary of a first run or of newly watched paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FimOp {
    OpenWrite,
    CloseWrite,
    Create,
    Mkdir,
    Unlink,
    Rmdir,
    Rename,
    Link,
    Symlink,
    Truncate,
    Setattr,
    Setxattr,
    Removexattr,
    Mount,
    Reconcile,
    Adopt,
}

impl FimOp {
    /// Decode `RawFileChange.op`; `None` for an unknown value.
    pub fn from_raw(raw: u8) -> Option<Self> {
        use trueroot_common::fim_op as op;
        Some(match raw {
            op::OPEN_WRITE => Self::OpenWrite,
            op::CLOSE_WRITE => Self::CloseWrite,
            op::CREATE => Self::Create,
            op::MKDIR => Self::Mkdir,
            op::UNLINK => Self::Unlink,
            op::RMDIR => Self::Rmdir,
            op::RENAME => Self::Rename,
            op::LINK => Self::Link,
            op::SYMLINK => Self::Symlink,
            op::TRUNCATE => Self::Truncate,
            op::SETATTR => Self::Setattr,
            op::SETXATTR => Self::Setxattr,
            op::REMOVEXATTR => Self::Removexattr,
            op::MOUNT => Self::Mount,
            _ => return None,
        })
    }
}

/// How a change was judged. Only `Finding` needs a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FimVerdict {
    /// A `record` set: noted, never compared.
    Recorded,
    Finding,
    /// A package manager wrote it and a truth source agrees.
    AcceptedPkg,
    /// A package manager wrote it and no truth source knows the file.
    AcceptedGenerated,
    /// A package manager wrote it and the truth source could not be read.
    AcceptedWriterOnly,
    /// The new state is what a truth source says, whoever wrote it.
    AcceptedTruth,
    /// What was there when the path was first watched.
    AdoptedInitial,
}

impl FimVerdict {
    pub fn is_finding(self) -> bool {
        self == Self::Finding
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recorded => "recorded",
            Self::Finding => "finding",
            Self::AcceptedPkg => "accepted_pkg",
            Self::AcceptedGenerated => "accepted_generated",
            Self::AcceptedWriterOnly => "accepted_writer_only",
            Self::AcceptedTruth => "accepted_truth",
            Self::AdoptedInitial => "adopted_initial",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FimMode {
    /// Findings are recorded and fail nothing.
    #[default]
    Audit,
    /// Findings are `event.kind = "alert"`.
    Alert,
}

impl FimMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Alert => "alert",
        }
    }
}

/// How much a truth source's answer is worth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FimStrength {
    /// Derived from the running NixOS generation.
    Computed,
    /// A package database with a strong digest (rpm).
    Strong,
    /// An unsigned MD5 list (dpkg): a hint.
    Weak,
}

impl FimStrength {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Computed => "computed",
            Self::Strong => "strong",
            Self::Weak => "weak",
        }
    }
}

/// The state of a file: what the baseline holds for it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `"file"`, `"dir"`, `"symlink"` or `"other"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    /// Octal permission bits, as ECS `file.mode`: `"0644"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// A symlink's target string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    /// SHA-256, hex, over the object's `security.*` extended attributes
    /// (`security.capability`, `security.selinux`, `security.ima`, ...):
    /// names and values, sorted by name. Absent when it has none. `user.*`
    /// and `trusted.*` attributes are not covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xattr_sha256: Option<String>,
}

/// The truth source a change was checked against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimTruth {
    /// `"nixos"`, `"rpm"` or `"dpkg"`.
    pub source: String,
    pub strength: FimStrength,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

/// The counts of one adoption (`FimOp::Adopt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimAdopted {
    /// Paths that got a first baseline record.
    pub files: u64,
    /// How many of them a truth source vouched for.
    pub accepted_truth: u64,
}

/// `lineage.fim`: one settled change to a watched path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fim {
    pub op: FimOp,
    /// The watch set's id.
    pub set: String,
    pub verdict: FimVerdict,
    pub mode: FimMode,
    /// The state the baseline held before this change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<FimState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truth: Option<FimTruth>,
    /// The package-manager transaction the change belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txn: Option<String>,
    /// The baseline record that holds this change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_seq: Option<u64>,
    /// The set is `redact`: hashes stay in the root-only baseline.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
    /// The file is larger than `fim_max_hash_bytes`: metadata only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skipped_by_size: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopted: Option<FimAdopted>,
}

/// One truth source and whether it can be read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimTruthSource {
    pub name: String,
    /// `"ok"`, `"absent"` or `"unavailable: <reason>"`.
    pub state: String,
}

/// The head of the baseline's hash chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimHead {
    pub seq: u64,
    pub sha256: String,
}

/// `lineage.coverage.fim`. Absent when file integrity is disabled.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimCoverage {
    /// `"covered"`, `"reconciling"`, `"dirty"` or `"scan_only"`.
    pub state: String,
    /// `"hooks"` or `"scan_only"`.
    pub capture: String,
    pub mode: FimMode,
    pub watched_files: u64,
    pub watched_dirs: u64,
    pub dirty_roots: u64,
    pub lost_events: u64,
    pub hash_backlog: u64,
    pub skipped_by_size: u64,
    pub unreadable: u64,
    pub too_deep: u64,
    pub weak_accepts: u64,
    pub findings_open: u64,
    pub baseline_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_head: Option<FimHead>,
    pub truth_sources: Vec<FimTruthSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reconcile: Option<Timestamp>,
}
