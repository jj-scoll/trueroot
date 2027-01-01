use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    ECS_VERSION, SCHEMA_VERSION,
    coverage::Coverage,
    fim::{Fim, FimMode, FimOp, FimVerdict},
    id::{EntityId, EventId},
    response::{Response, ResponseAction},
    tag::{Tag, TagOrigin},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Audit,
    Enforce,
}

/// What a policy match actually did; mirrors `RawPolicyMatch.effective`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effective {
    Audit,
    Denied,
    AuditStaleHeartbeat,
    /// W4, egress only: a name rule missed while DNS learning was not
    /// running, so the miss says nothing about the destination.
    DnsUnavailable,
    /// A policy match only: a deny rule covers the operation, and its
    /// `except_openers` let this program do it.
    Excepted,
}

impl Effective {
    /// Decode `RawPolicyMatch.effective` (0, 1, 2 and 4) or
    /// `RawNetConn.effective` (0 to 3); `None` for unknown values.
    pub fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Audit),
            1 => Some(Self::Denied),
            2 => Some(Self::AuditStaleHeartbeat),
            3 => Some(Self::DnsUnavailable),
            4 => Some(Self::Excepted),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ecs {
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventMeta {
    pub id: EventId,
    pub kind: String,
    /// ECS `event.severity`: one of the [`severity`] values. Additive: on
    /// alerts only, and absent from a Sigma match whose rule has no level
    /// Sigma defines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<u32>,
    pub category: Vec<String>,
    #[serde(rename = "type")]
    pub types: Vec<String>,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// ECS `event.start` and `event.end`. Additive (W4): on `net_flow`
    /// events only, the first and the last connect of the window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Timestamp>,
}

/// The `event.severity` values: the four Elastic Security gives low, medium,
/// high and critical, and 1 for what needs no attention.
pub mod severity {
    pub const INFORMATIONAL: u32 = 1;
    pub const LOW: u32 = 21;
    pub const MEDIUM: u32 = 47;
    pub const HIGH: u32 = 73;
    pub const CRITICAL: u32 = 99;

    /// A rule's decision has no level of its own, so it follows what
    /// happened: high for a denial, or one that failed open on a stale
    /// heartbeat; low for a miss that says nothing (DNS learning was off);
    /// informational for what an exception let through; medium for the rest.
    /// The daemon lowers an allow to informational.
    pub(super) fn of_effective(effective: Option<super::Effective>) -> u32 {
        use super::Effective::*;
        match effective {
            Some(Denied | AuditStaleHeartbeat) => HIGH,
            Some(DnsUnavailable) => LOW,
            Some(Excepted) => INFORMATIONAL,
            Some(Audit) | None => MEDIUM,
        }
    }

    /// The severity of a Sigma `level`; `None` for one Sigma does not define.
    pub fn of_sigma_level(level: &str) -> Option<u32> {
        match level {
            "informational" => Some(INFORMATIONAL),
            "low" => Some(LOW),
            "medium" => Some(MEDIUM),
            "high" => Some(HIGH),
            "critical" => Some(CRITICAL),
            _ => None,
        }
    }
}

/// ECS `host`: the machine the event is about. Additive: the daemon sets it
/// on every event it writes; absent from older stored events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    /// The host name when the event was written.
    pub name: String,
    /// Derived from the machine id, which it does not reveal; the same
    /// across restarts and host name changes.
    pub id: String,
    /// On coverage events only, as is `os`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<HostOs>,
}

/// ECS `host.os`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostOs {
    /// The kernel release (`uname -r`).
    pub kernel: String,
}

/// ECS `agent`: the program that wrote the event. Additive, as [`Host`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    pub r#type: String,
    pub version: String,
}

/// ECS `threat`: the MITRE ATT&CK techniques a Sigma rule names. Additive:
/// on `sigma_match` alerts whose rule has valid technique tags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Threat {
    pub technique: Technique,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Technique {
    /// `T1059`; a sub-technique's parent is listed too.
    pub id: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtechnique: Option<Subtechnique>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subtechnique {
    /// `T1059.004`.
    pub id: Vec<String>,
}

impl Threat {
    /// The techniques among a Sigma rule's `tags` (`attack.t1059`,
    /// `attack.t1059.004`), in order and without repeats. A tag of any other
    /// form is skipped; `None` when none is left.
    pub fn from_sigma_tags<S: AsRef<str>>(tags: &[S]) -> Option<Self> {
        let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
        let add = |list: &mut Vec<String>, id: String| {
            if !list.contains(&id) {
                list.push(id);
            }
        };
        let (mut techniques, mut subs) = (Vec::new(), Vec::new());
        for tag in tags {
            let tag = tag.as_ref().to_ascii_lowercase();
            let Some(id) = tag.strip_prefix("attack.t") else {
                continue;
            };
            match id.split_once('.') {
                None if digits(id, 4) => add(&mut techniques, format!("T{id}")),
                Some((t, sub)) if digits(t, 4) && digits(sub, 3) => {
                    add(&mut techniques, format!("T{t}"));
                    add(&mut subs, format!("T{id}"));
                }
                _ => {}
            }
        }
        (!techniques.is_empty()).then(|| Self {
            technique: Technique {
                id: techniques,
                subtechnique: (!subs.is_empty()).then_some(Subtechnique { id: subs }),
            },
        })
    }
}

/// ECS `destination`. Additive (W4): on network events only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    pub ip: String,
    pub port: u16,
    /// A name a trusted resolver gave for the address, when one is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

/// ECS `network`. Additive (W4): on network events only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    /// `tcp` or `udp`.
    pub transport: String,
    /// `ipv4` or `ipv6`.
    #[serde(rename = "type")]
    pub ty: String,
    /// `egress`; on a connect-only `net_flow` row ([`NetCount::connect_only`]),
    /// `unknown` (#42).
    pub direction: String,
}

/// `lineage.net`: how many connects and sends a `net_flow` event stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetCount {
    pub count: u64,
    /// Additive (#42): every call of a `udp` row was a `connect`, so no
    /// hook saw a packet leave. glibc's `getaddrinfo` probe (connect, send
    /// nothing) and a connected socket that did send (its sends run no
    /// hook) both look like this; `network.direction` is then `unknown`.
    /// Omitted when false.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub connect_only: bool,
}

/// One drained flow row ([`Event::net_flow`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetFlow {
    pub dest: Destination,
    pub network: Network,
    pub count: u64,
    pub start: Timestamp,
    pub end: Timestamp,
    /// [`NetCount::connect_only`].
    pub connect_only: bool,
}

/// One connect or send by a tagged lineage ([`Event::connect`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetConnect {
    pub dest: Destination,
    pub network: Network,
}

/// One connect or send an egress rule would deny ([`Event::egress_match`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressMatch {
    pub dest: Destination,
    pub network: Network,
    pub rule_id: String,
    pub mode: Mode,
    pub effective: Effective,
    pub policy_generation: u64,
    /// `never_learned`, `expired`, `port`, `literal_ip` or
    /// `dns_unavailable`, with `,shared_address` where it applies.
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parent {
    pub entity_id: EntityId,
    pub pid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    pub entity_id: EntityId,
    pub pid: u32,
    pub executable: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Parent>,
    /// ECS `process.exit_code`, on exit events only. Additive: absent from
    /// every other event, so the golden files are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveUser {
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective: Option<EffectiveUser>,
    /// Additive: on `exec` events, who logged in, by the kernel's audit
    /// login uid. Absent when no login set it (a service), when the kernel
    /// has no audit, and from older events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditUser>,
}

/// The login a process descends from. It outlives `su` and `sudo`; root
/// with `CAP_AUDIT_CONTROL` can change it. Not ECS: `user.audit.id` is the
/// name Auditbeat uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditUser {
    pub id: String,
    /// The kernel's audit session number of that login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

impl User {
    pub fn new(id: impl Into<String>, effective_id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            effective: Some(EffectiveUser {
                id: effective_id.into(),
            }),
            audit: None,
        }
    }
}

/// `inode` and `device` are strings, as in ECS, so 64-bit values survive JSON
/// consumers that read numbers as f64.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// ECS `file.directory`: the directory the name is in, on a policy match
    /// from a hook that acts on a name (create, rename, unlink and the
    /// like). Additive (W1): absent from every other event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    /// Additive (W3), on `file_change` events only: the file's state after
    /// the change. ECS `file.hash.sha256`, `file.mode` (octal, `"0644"`),
    /// `file.uid`, `file.gid`, `file.size`, `file.type` (`"file"`, `"dir"`,
    /// `"symlink"`) and `file.target_path`. On `av_*` events (W2), `hash`
    /// and `size` (in bytes) are set when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<FileHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
}

/// ECS `file.hash`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHash {
    /// Lower-case hex.
    pub sha256: String,
}

/// Where the launch guard read the arguments from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgvSource {
    /// `bprm_check_security`, before the program runs: the guard can deny.
    Bprm,
    /// The exec-time read, after the fact: the guard can only report.
    Exec,
}

/// The inputs of one launch-guard decision (`lineage.launch_guard`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardInfo {
    /// The permission-skip flag that was found; absent when none was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag: Option<String>,
    /// The process or a near ancestor has a terminal.
    pub interactive: bool,
    /// The allowlisted ancestor executable, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_parent: Option<String>,
    /// The allowlisted systemd unit the process ran in, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_unit: Option<String>,
    /// False when the argument scan stopped before the last argument.
    pub scan_complete: bool,
    pub argv_source: ArgvSource,
}

/// The directory of a file on its filesystem (`lineage.fs_directory`), read
/// from the kernel's names while the operation ran.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsDirectory {
    /// From the root of the filesystem the file is on, not of the host: the
    /// mountpoint is not in it, so it never starts with `/`. `.` is that root
    /// itself. Names the process chose, unescaped.
    pub path: String,
    /// There are more directories above `path`. Every name in it is whole,
    /// up to 255 bytes.
    pub truncated: bool,
}

/// What a self-protection event was about (`lineage.self_protection`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfProtInfo {
    /// The kernel hook: `task_kill`, `ptrace_access_check`, `bpf`, `bpf_map`
    /// or `bpf_prog`.
    pub hook: String,
    /// What was acted on, in words.
    pub target: String,
    /// Repeats of this record (same process, hook and target; for
    /// `file_send_sigiotask` outside every guarded lineage, any process) the
    /// kernel counted instead of recording, since the previous record. Omitted
    /// when 0. `SCHEMA_VERSION` 2.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub suppressed: u32,
    /// A program load shaped like a libbpf feature probe (at most 8
    /// instructions, no name): still refused and recorded. Omitted when
    /// false. `SCHEMA_VERSION` 2.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub probe_shaped: bool,
    /// The process' lineage has no guarded tag: its action was recorded and
    /// never refused, whatever the enforce setting. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_only: bool,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// ECS `rule.author`. Additive (W2): absent unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
}

/// `lineage.scan`: what the antivirus scanner adds to an `av_*` event. Every
/// field is omitted when empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scan {
    /// The rule-set generation the verdict was made under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_epoch: Option<u64>,
    /// Why the file was scanned: `exec`, `sweep`, `hit`, `write`, `restore`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    /// Why a file due a scan got no verdict (`av_skip`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    /// On a summary: how many repeats the interval collapsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_count: Option<u64>,
    /// On a summary: the event the repeats are repeats of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub killed_pids: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holders_remaining: Option<u32>,
}

/// What raised a `web_burst` alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BurstTrigger {
    /// Distinct normalised command lines from one web session's spawns.
    DistinctCommands,
    /// Marker-batch rule matches in one web session.
    MarkerBatches,
}

/// `lineage.burst`: what the web burst detector adds to a `web_burst` alert
/// (web-runtime design 2026-12-04 §5.5). Additive: absent from every other
/// event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebBurst {
    pub trigger: BurstTrigger,
    /// The web session: the process that earned `WEB_RUNTIME` (the runtime
    /// master). Absent when the spawns' session could not be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<EntityId>,
    /// Distinct command lines, or marker batches, inside the window.
    pub count: u32,
    pub window_s: u32,
    /// The oldest command line inside the window, and the one that raised
    /// the alert.
    pub first_command_line: String,
    pub last_command_line: String,
    /// The window's most recent command lines, oldest first, each clipped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample: Vec<String>,
}

/// The antivirus `event.action` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvAction {
    /// A scan found a rule.
    Match,
    /// Access to a known-bad (or, in strict mode, unscanned) file.
    Hit,
    /// A file due a scan got no verdict.
    Skip,
    Quarantine,
    Restore,
    /// A quarantined item was deleted (retention or operator).
    Purge,
}

impl AvAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "av_match",
            Self::Hit => "av_hit",
            Self::Skip => "av_skip",
            Self::Quarantine => "av_quarantine",
            Self::Restore => "av_restore",
            Self::Purge => "av_purge",
        }
    }
}

/// `lineage.opener`: an executable's inode key, as two strings (as
/// `file.device` and `file.inode`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opener {
    /// Kernel `s_dev`.
    pub device: String,
    pub inode: String,
    /// The rule excepts this program, but the exception was void: the
    /// process had mapped code from a file that not only root can write, was
    /// started as another program and changed its exe to this one, or is one
    /// the sensor does not know the start of.
    /// Additive: absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub foreign_code: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lineage {
    pub schema_version: u32,
    /// Set by every process event (`Some(vec![])` for an untagged process);
    /// `None` where tags do not apply, e.g. the host-level coverage event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<Tag>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphan_of: Vec<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session: Option<String>,
    /// Additive (web slice 4): the web runtime master's entity id, on every
    /// event of a lineage that holds `WEB_RUNTIME`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_session: Option<EntityId>,
    /// Root to self.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<EntityId>,
    /// `process.executable` is a relative `bprm->filename` that could not be
    /// resolved against the process's cwd. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub path_relative: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tag_origin: Vec<TagOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective: Option<Effective>,
    /// Policy generation the kernel decided under (`RawPolicyMatch.policy_gen`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_generation: Option<u64>,
    /// The kernel hook a policy match was made on (`file_open`,
    /// `inode_rename`, ...). Additive (W1): the daemon sets it on every
    /// kernel match; absent from older events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook: Option<String>,
    /// Additive (`plan` replay): on a kernel `policy_match`, the key of the
    /// acting process's executable (`mm->exe_file`), which a rule's
    /// `except_openers` is matched against. Absent from older events and
    /// when the kernel could not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opener: Option<Opener>,
    /// Additive: on a kernel `policy_match` whose `file.path` is a bare name,
    /// where that file is. Absent when the kernel could read no directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_directory: Option<FsDirectory>,
    /// Additive (W1): on `launch_guard` events only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_guard: Option<GuardInfo>,
    /// Additive (W1): on `self_protection` events only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_protection: Option<SelfProtInfo>,
    /// Additive (W3): on `file_change` events only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fim: Option<Fim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<Coverage>,
    /// Additive (W5): on response events only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<Response>,
    /// Additive (W2): on `av_*` events only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<Scan>,
    /// Additive (W4): on `net_flow` events only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetCount>,
    /// Additive (web slice 3): on `web_burst` alerts only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<WebBurst>,
}

impl Lineage {
    pub fn new(tags: Vec<Tag>) -> Self {
        Self {
            tags: Some(tags),
            ..Self::empty()
        }
    }

    /// No tags field at all (not applicable), no optional data.
    fn empty() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            tags: None,
            orphan_of: Vec::new(),
            agent_session: None,
            web_session: None,
            chain: Vec::new(),
            path_relative: false,
            tag_origin: Vec::new(),
            object_class: None,
            mode: None,
            effective: None,
            policy_generation: None,
            hook: None,
            opener: None,
            fs_directory: None,
            launch_guard: None,
            self_protection: None,
            fim: None,
            reason: None,
            tier: None,
            coverage: None,
            response: None,
            scan: None,
            net: None,
            burst: None,
        }
    }
}

/// The ECS-shaped event written by the sink.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    #[serde(rename = "@timestamp")]
    pub timestamp: Timestamp,
    pub ecs: Ecs,
    pub event: EventMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<Host>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<Agent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat: Option<Threat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<User>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<File>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<Rule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<Lineage>,
    /// Additive (W4): on network events only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<Destination>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
}

impl Event {
    fn base(
        timestamp: Timestamp,
        id: EventId,
        kind: &str,
        category: &str,
        ty: &str,
        action: &str,
        outcome: Option<&str>,
    ) -> Self {
        Self {
            timestamp,
            ecs: Ecs {
                version: ECS_VERSION.to_owned(),
            },
            event: EventMeta {
                id,
                kind: kind.to_owned(),
                severity: None,
                category: vec![category.to_owned()],
                types: vec![ty.to_owned()],
                action: action.to_owned(),
                outcome: outcome.map(str::to_owned),
                start: None,
                end: None,
            },
            host: None,
            agent: None,
            threat: None,
            process: None,
            user: None,
            file: None,
            rule: None,
            lineage: None,
            destination: None,
            network: None,
        }
    }

    pub fn process_exec(
        timestamp: Timestamp,
        id: EventId,
        process: Process,
        user: Option<User>,
        lineage: Lineage,
    ) -> Self {
        let mut e = Self::base(timestamp, id, "event", "process", "start", "exec", None);
        e.process = Some(process);
        e.user = user;
        e.lineage = Some(lineage);
        e
    }

    pub fn process_exit(
        timestamp: Timestamp,
        id: EventId,
        process: Process,
        user: Option<User>,
        lineage: Lineage,
    ) -> Self {
        let mut e = Self::base(timestamp, id, "event", "process", "end", "exit", None);
        e.process = Some(process);
        e.user = user;
        e.lineage = Some(lineage);
        e
    }

    /// `event.type` and `event.outcome` follow `effective`, which is also
    /// written to `lineage.effective`: denied is `["denied"]`/`failure`,
    /// anything else is `["info"]`/`success`.
    #[allow(clippy::too_many_arguments)] // flat positional constructor of the frozen contract
    pub fn policy_match(
        timestamp: Timestamp,
        id: EventId,
        process: Process,
        user: Option<User>,
        file: File,
        rule: Rule,
        effective: Effective,
        mut lineage: Lineage,
    ) -> Self {
        lineage.effective = Some(effective);
        let denied = effective == Effective::Denied;
        let (ty, outcome) = if denied {
            ("denied", "failure")
        } else {
            ("info", "success")
        };
        let mut e = Self::base(
            timestamp,
            id,
            "alert",
            "file",
            ty,
            "policy_match",
            Some(outcome),
        );
        e.event.severity = Some(severity::of_effective(Some(effective)));
        e.process = Some(process);
        e.user = user;
        e.file = Some(file);
        e.rule = Some(rule);
        e.lineage = Some(lineage);
        e
    }

    /// An audit alert that a Sigma rule matched `exec`. Process, user and
    /// lineage are the exec's; the Sigma level is `event.severity` (none for
    /// a level Sigma does not define) and, as written, in `lineage.reason`
    /// (`sigma <level>: <rule name>`). The caller sets `threat`. Fields only
    /// a policy decision sets are cleared, so a future exec field cannot leak
    /// into an alert.
    pub fn sigma_match(
        timestamp: Timestamp,
        id: EventId,
        exec: &Event,
        rule: Rule,
        level: &str,
    ) -> Self {
        let mut e = Self::base(
            timestamp,
            id,
            "alert",
            "process",
            "indicator",
            "sigma_match",
            None,
        );
        e.event.severity = severity::of_sigma_level(level);
        e.process = exec.process.clone();
        e.user = exec.user.clone();
        let mut lineage = exec.lineage.clone().unwrap_or_else(|| Lineage::new(vec![]));
        lineage.mode = Some(Mode::Audit);
        lineage.reason = Some(format!("sigma {level}: {}", rule.name));
        lineage.effective = None;
        lineage.policy_generation = None;
        lineage.object_class = None;
        lineage.tier = None;
        lineage.coverage = None;
        e.rule = Some(rule);
        e.lineage = Some(lineage);
        e
    }

    /// An audit alert that one web session's spawns ran a burst of distinct
    /// commands, or of marker batches (web-runtime design §5.5). Process,
    /// user and lineage are those of the exec that raised it, as for
    /// [`Self::sigma_match`]; the burst is in `lineage.burst`.
    pub fn web_burst(
        timestamp: Timestamp,
        id: EventId,
        exec: &Event,
        rule: Rule,
        burst: WebBurst,
    ) -> Self {
        let mut e = Self::sigma_match(timestamp, id, exec, rule, "high");
        e.event.action = "web_burst".to_owned();
        let what = match burst.trigger {
            BurstTrigger::DistinctCommands => "distinct command lines",
            BurstTrigger::MarkerBatches => "marker batches",
        };
        let unknown = if burst.session.is_none() {
            ", session unknown"
        } else {
            ""
        };
        if let Some(l) = e.lineage.as_mut() {
            l.reason = Some(format!(
                "web burst: {} {what} in {} s{unknown}",
                burst.count, burst.window_s
            ));
            l.burst = Some(burst);
        }
        e
    }

    /// An alert that is not about a file. `event.type` and `event.outcome`
    /// follow `lineage.effective` as they do for [`Self::policy_match`].
    #[allow(clippy::too_many_arguments)] // as `policy_match`
    fn decision(
        timestamp: Timestamp,
        id: EventId,
        category: &str,
        action: &str,
        process: Process,
        user: Option<User>,
        lineage: Lineage,
        rule: Rule,
    ) -> Self {
        let (ty, outcome) = if lineage.effective == Some(Effective::Denied) {
            ("denied", "failure")
        } else {
            ("info", "success")
        };
        let mut e = Self::base(timestamp, id, "alert", category, ty, action, Some(outcome));
        e.event.severity = Some(severity::of_effective(lineage.effective));
        e.process = Some(process);
        e.user = user;
        e.rule = Some(rule);
        e.lineage = Some(lineage);
        e
    }

    /// The launch guard's decision on an agent CLI started with a
    /// permission-skip flag. `process` is the one that asked; the inputs are
    /// in `lineage.launch_guard`, the decision in `lineage.effective`.
    pub fn launch_guard(
        timestamp: Timestamp,
        id: EventId,
        process: Process,
        user: Option<User>,
        lineage: Lineage,
        rule: Rule,
    ) -> Self {
        Self::decision(
            timestamp,
            id,
            "process",
            "launch_guard",
            process,
            user,
            lineage,
            rule,
        )
    }

    /// A tagged process acted on the daemon or on its BPF objects, or an
    /// unguarded one did something that is only recorded (`record_only`).
    /// `event.category` follows `lineage.self_protection.hook`: the three
    /// `bpf` hooks and the three mount hooks (on the pins' bpffs) are
    /// `configuration`, the three `kernel_*` hooks (module and kexec loads,
    /// module autoload) `driver`, the rest (with `proc_file_open`) `process`.
    pub fn self_protection(
        timestamp: Timestamp,
        id: EventId,
        process: Process,
        user: Option<User>,
        lineage: Lineage,
        rule: Rule,
    ) -> Self {
        let info = lineage.self_protection.as_ref();
        // Someone acting on the sensor is high whether or not it was
        // denied; a libbpf feature probe only looks like that, and a
        // process outside every guarded lineage is trusted: its record is
        // an indicator. The caller raises one for a signal that stops the
        // daemon, since it knows the sender.
        let severity = match info {
            Some(s) if s.probe_shaped || s.record_only => severity::LOW,
            _ => severity::HIGH,
        };
        let hook = info.map(|s| s.hook.as_str());
        let category = match hook {
            Some(h) if h.starts_with("bpf") => "configuration",
            // The bpffs that holds the sensor's pins.
            Some("sb_umount" | "move_mount" | "sb_mount") => "configuration",
            Some(h) if h.starts_with("kernel_") => "driver",
            _ => "process",
        };
        let mut e = Self::decision(
            timestamp,
            id,
            category,
            "self_protection",
            process,
            user,
            lineage,
            rule,
        );
        e.event.severity = Some(severity);
        e
    }

    /// A response action's request, completion, expiry, refusal or
    /// interruption (W5). An alert with no process: the target is a session
    /// or the host, so `lineage.tags` is absent, as on [`Self::coverage`].
    /// `event.outcome` follows [`Response::event_outcome`].
    pub fn response(
        timestamp: Timestamp,
        id: EventId,
        action: ResponseAction,
        response: Response,
    ) -> Self {
        let mut e = Self::base(
            timestamp,
            id,
            "alert",
            action.category(),
            "info",
            action.as_str(),
            response.event_outcome(),
        );
        e.event.severity = Some(if e.event.outcome.as_deref() == Some("failure") {
            severity::MEDIUM
        } else {
            severity::LOW
        });
        e.lineage = Some(Lineage {
            response: Some(response),
            ..Lineage::empty()
        });
        e
    }

    /// One settled change to a watched path (W3). `writer` is the process
    /// that made it, with its lineage; `None` for a change nobody was seen
    /// making (a reconcile scan, an adoption), and then the event has no
    /// `process`, no `user` and no `lineage.tags`. `event.kind` is `alert`
    /// only for a finding in alert mode. `event.type` is `info` for an
    /// adoption and for any `recorded` change, else it follows the
    /// operation.
    pub fn file_change(
        timestamp: Timestamp,
        id: EventId,
        writer: Option<(Process, User, Lineage)>,
        file: File,
        fim: Fim,
        rule: Option<Rule>,
        reason: Option<String>,
    ) -> Self {
        let kind = if fim.verdict.is_finding() && fim.mode == FimMode::Alert {
            "alert"
        } else {
            "event"
        };
        let ty = if fim.op == FimOp::Adopt || fim.verdict == FimVerdict::Recorded {
            "info"
        } else {
            match fim.op {
                FimOp::Create | FimOp::Mkdir | FimOp::Link | FimOp::Symlink => "creation",
                FimOp::Unlink | FimOp::Rmdir => "deletion",
                _ => "change",
            }
        };
        let mut e = Self::base(timestamp, id, kind, "file", ty, "file_change", None);
        e.event.severity = (kind == "alert").then_some(severity::MEDIUM);
        let mut lineage = match writer {
            Some((process, user, lineage)) => {
                e.process = Some(process);
                e.user = Some(user);
                lineage
            }
            None => Lineage::empty(),
        };
        lineage.object_class = Some(fim.set.clone());
        lineage.fim = Some(fim);
        lineage.reason = reason;
        e.file = Some(file);
        e.rule = rule;
        e.lineage = Some(lineage);
        e
    }

    /// A network event that is not an alert.
    #[allow(clippy::too_many_arguments)] // as `policy_match`
    fn net(
        timestamp: Timestamp,
        id: EventId,
        action: &str,
        process: Process,
        user: Option<User>,
        lineage: Lineage,
        dest: Destination,
        network: Network,
    ) -> Self {
        let mut e = Self::base(
            timestamp,
            id,
            "event",
            "network",
            "connection",
            action,
            None,
        );
        e.process = Some(process);
        e.user = user;
        e.lineage = Some(lineage);
        e.destination = Some(dest);
        e.network = Some(network);
        e
    }

    /// The connects and sends of one process to one destination over one
    /// aggregation window: `lineage.net.count` of them, the first at
    /// `event.start` and the last at `event.end`. A connect-only row says
    /// `network.direction: "unknown"` whatever `f.network` says.
    pub fn net_flow(
        timestamp: Timestamp,
        id: EventId,
        process: Process,
        user: Option<User>,
        mut lineage: Lineage,
        f: NetFlow,
    ) -> Self {
        lineage.net = Some(NetCount {
            count: f.count,
            connect_only: f.connect_only,
        });
        let mut network = f.network;
        if f.connect_only {
            network.direction = "unknown".to_owned();
        }
        let mut e = Self::net(
            timestamp, id, "net_flow", process, user, lineage, f.dest, network,
        );
        e.event.start = Some(f.start);
        e.event.end = Some(f.end);
        e
    }

    /// One connect or unconnected send by a tagged lineage that a rule
    /// allowed or no rule covered.
    pub fn connect(
        timestamp: Timestamp,
        id: EventId,
        process: Process,
        user: Option<User>,
        lineage: Lineage,
        c: NetConnect,
    ) -> Self {
        Self::net(
            timestamp, id, "connect", process, user, lineage, c.dest, c.network,
        )
    }

    /// One connect or unconnected send an egress rule would deny.
    /// `event.type` and `event.outcome` follow `m.effective` as they do for
    /// [`Self::policy_match`]. The rule has no name of its own: `rule.name`
    /// repeats `rule.id`.
    pub fn egress_match(
        timestamp: Timestamp,
        id: EventId,
        process: Process,
        user: Option<User>,
        mut lineage: Lineage,
        m: EgressMatch,
    ) -> Self {
        lineage.mode = Some(m.mode);
        lineage.effective = Some(m.effective);
        lineage.policy_generation = Some(m.policy_generation);
        lineage.reason = Some(m.reason);
        let rule = Rule {
            id: m.rule_id.clone(),
            name: m.rule_id,
            ruleset: None,
            license: None,
            author: None,
        };
        let mut e = Self::decision(
            timestamp,
            id,
            "network",
            "egress_match",
            process,
            user,
            lineage,
            rule,
        );
        e.destination = Some(m.dest);
        e.network = Some(m.network);
        e
    }

    /// Host-level state report. Carries no process, so `lineage.tags` is absent.
    pub fn coverage(timestamp: Timestamp, id: EventId, coverage: Coverage) -> Self {
        let mut e = Self::base(timestamp, id, "state", "host", "info", "coverage", None);
        e.lineage = Some(Lineage {
            coverage: Some(coverage),
            ..Lineage::empty()
        });
        e
    }

    /// An antivirus event: an alert, except `av_skip`, which found nothing
    /// and is `kind = "event"` (a coverage fact, as a FIM change in audit
    /// mode is not an alert). `event.type` and `event.outcome` follow
    /// `effective` as in [`Event::policy_match`], and `effective` is written
    /// to `lineage.effective`. A sweep has no process; a skip has no rule.
    #[allow(clippy::too_many_arguments)] // flat positional constructor, as `policy_match`
    pub fn av(
        timestamp: Timestamp,
        id: EventId,
        action: AvAction,
        process: Option<Process>,
        user: Option<User>,
        file: File,
        rule: Option<Rule>,
        effective: Effective,
        mut lineage: Lineage,
    ) -> Self {
        lineage.effective = Some(effective);
        let (ty, outcome) = if effective == Effective::Denied {
            ("denied", "failure")
        } else {
            ("info", "success")
        };
        let kind = if action == AvAction::Skip {
            "event"
        } else {
            "alert"
        };
        let mut e = Self::base(
            timestamp,
            id,
            kind,
            "malware",
            ty,
            action.as_str(),
            Some(outcome),
        );
        e.event.severity = match action {
            AvAction::Match | AvAction::Hit | AvAction::Quarantine => Some(severity::HIGH),
            AvAction::Restore | AvAction::Purge => Some(severity::LOW),
            AvAction::Skip => None,
        };
        e.process = process;
        e.user = user;
        e.file = Some(file);
        e.rule = rule;
        e.lineage = Some(lineage);
        e
    }
}
