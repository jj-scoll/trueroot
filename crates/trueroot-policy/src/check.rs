//! Semantic validation of a parsed policy.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use trueroot_common::net::{
    EGRESS_RULES_MAX, EGRESS_SETS_MAX, SET_CIDRS_MAX, SET_NAMES_MAX, SET_PORTS_MAX,
};
use trueroot_common::{
    InodeKey, LAUNCH_UNITS_MAX, MAX_RULES_PER_CLASS, MAX_SUFFIXES, SUFFIX_MAX_LEN, UNTAGGED_OBJ_MAX,
};
use trueroot_events::{Mode, Tag};

use crate::compile::{SELF_CLASS, SELF_RULE, UNPLACED_CLASS, UNPLACED_RULE};
use crate::model::{Action, AnyDirName, Hook, ObjectClass, Policy, Rule, WEB_PREFIX, parse_name};
use crate::wire::{self, Text, text};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    #[error("unsupported policy version {0}; this build understands versions 1 and 2")]
    UnsupportedVersion(u32),
    /// `what` is the key or hook as the file wrote it (`hooks`, `hook
    /// inode_create`).
    #[error("{what} in class {class} needs policy version 2")]
    NeedsVersion2 { class: String, what: String },
    #[error("class {class} sets both hook and hooks; use one")]
    HookAndHooks { class: String },
    #[error("class {class} names no hook; set hook or hooks")]
    NoHook { class: String },
    #[error("[launch_guard] needs policy version 2")]
    LaunchGuardNeedsVersion2,
    #[error("[web] needs policy version 2")]
    WebNeedsVersion2,
    /// A `[web] roots` entry `@web/` could not expand safely.
    #[error("[web] root {root:?} {why}")]
    WebRootInvalid { root: String, why: &'static str },
    #[error(
        "hook bprm_check in class {class}: the launch guard is the [launch_guard] table, not an \
         object class"
    )]
    BprmCheckIsATable { class: String },
    #[error("a parent_allow entry names neither exe nor unit")]
    ParentAllowEmpty,
    #[error("a parent_allow entry names both exe and unit; use one entry for each")]
    ParentAllowBoth,
    #[error("parent_allow unit {unit:?} {why}")]
    UnitInvalid { unit: String, why: &'static str },
    #[error("launch_guard parent_allow names {count} units; the kernel holds at most {max}")]
    TooManyParentUnits { count: usize, max: usize },
    /// From `compile`: the count is of resolved executables.
    #[error(
        "launch_guard parent_allow exes resolve to {count} executables; the kernel holds at \
         most {max}"
    )]
    TooManyParentExes { count: usize, max: usize },
    /// The built-in self-protection class cannot be defined by the file.
    #[error("class id {SELF_CLASS} is reserved")]
    ReservedClassId,
    #[error("rule id {SELF_RULE} is reserved")]
    ReservedRuleId,
    /// Nor can the built-in class of files without a place.
    #[error("class id {UNPLACED_CLASS} is reserved")]
    ReservedUnplacedClassId,
    #[error("rule id {UNPLACED_RULE} is reserved")]
    ReservedUnplacedRuleId,
    /// From `compile`: rows the policy needs in a map for what only root can
    /// add. Rows for anything else are left out instead
    /// ([`Warning::LeftOut`]).
    #[error("the policy takes {count} rows of the kernel map {map}, which has room for {max}")]
    TooManyRows {
        map: &'static str,
        count: usize,
        max: usize,
    },
    /// From `compile`: only files that do not exist are guarded by name.
    /// Counts those that only root could create.
    #[error(
        "class {class} names {count} files that do not exist; at most {max} are guarded by name"
    )]
    TooManyNamedChildren {
        class: String,
        count: usize,
        max: usize,
    },
    /// From `compile`: a file that does not exist is guarded by its name,
    /// and the kernel key holds `max` bytes of it.
    #[error(
        "class {class}: {name:?} does not exist and is longer than the {max} bytes a name \
         guarded before it exists may have"
    )]
    NameTooLong {
        class: String,
        name: String,
        max: usize,
    },
    #[error("class {class} lists {count} suffixes; the kernel holds at most {max}")]
    TooManySuffixes {
        class: String,
        count: usize,
        max: usize,
    },
    #[error("class {class}: suffix {suffix:?} {why}")]
    SuffixInvalid {
        class: String,
        suffix: String,
        why: &'static str,
    },
    /// From `compile`: distinct suffix lists, each a set the kernel keys.
    #[error("{count} distinct suffix lists; the rule sets hold at most {max}")]
    TooManySuffixSets { count: usize, max: usize },
    /// From `compile`: the rows of all classes' `names` and exclusions.
    #[error(
        "names and their exclusions take {count} map rows (dir/sub/ takes two); \
         the kernel map holds {max}"
    )]
    TooManyNameRows { count: usize, max: usize },
    #[error("class {class}: names entry {name:?} {why}")]
    NameInvalid {
        class: String,
        name: String,
        why: &'static str,
    },
    #[error("class {class} has names and {what}")]
    NamesWith { class: String, what: String },
    /// A `names` entry, or a name excluded from one, that two classes list.
    #[error("names entry {name:?} is in class {first} and in class {second}")]
    NameInTwoClasses {
        name: String,
        first: String,
        second: String,
    },
    #[error("rule {rule:?} is suffix_only, and its class {class:?} lists no suffixes")]
    SuffixOnlyWithoutSuffixes { rule: String, class: String },
    #[error("duplicate object_class id {0:?}")]
    DuplicateClassId(String),
    #[error("duplicate rule id {0:?}")]
    DuplicateRuleId(String),
    #[error("rule {rule:?} names object_class {class:?}, which is not defined")]
    DanglingObjectClass { rule: String, class: String },
    #[error("rule {rule:?} has no tags")]
    EmptyTags { rule: String },
    #[error("rule {rule:?} sets both tags and untagged_paths; use one")]
    UntaggedWithTags { rule: String },
    #[error("rule {rule:?} has untagged_paths and must be mode = \"audit\": it never denies")]
    UntaggedEnforce { rule: String },
    #[error(
        "rule {rule:?} names the HANDOFF tag and must be mode = \"audit\": enforce is not \
         available until the handoff kill tests are recorded as passed"
    )]
    HandoffEnforce { rule: String },
    #[error("rule {rule:?} has untagged_paths and must be action = \"deny\": it records reads")]
    UntaggedAllow { rule: String },
    #[error("rule {rule:?} has untagged_paths and cannot be suffix_only")]
    UntaggedSuffixOnly { rule: String },
    #[error(
        "rule {rule:?} untagged_paths entry {path:?} must be one absolute file path: \
         no ~, @web, glob character or trailing /"
    )]
    UntaggedPathNotExplicit { rule: String, path: String },
    #[error("{count} untagged_paths in all; the kernel holds at most {max}")]
    TooManyUntaggedPaths { count: usize, max: usize },
    #[error("object_class {class:?} has {count} rules; the kernel holds at most {max} per class")]
    TooManyRules {
        class: String,
        count: usize,
        max: usize,
    },
    #[error("hook {hook} is not available until the prevention module (W1)")]
    HookUnavailable { class: String, hook: String },
    #[error(
        "object_class {class:?} pattern {pattern:?} must be absolute or start with ~/ or @web/"
    )]
    RelativePath { class: String, pattern: String },
    #[error("object_class {class:?} pattern {pattern:?} is not a valid glob: {reason}")]
    InvalidPattern {
        class: String,
        pattern: String,
        reason: String,
    },
    // W4: `[[dest_set]]` and `[[egress]]`.
    /// Reported once, whichever of the two tables a version 1 file has.
    #[error("[[dest_set]] and [[egress]] need policy version 2")]
    EgressNeedsVersion2,
    #[error("duplicate dest_set id {0:?}")]
    DuplicateDestSetId(String),
    #[error("duplicate egress id {0:?}")]
    DuplicateEgressId(String),
    #[error("more than {max} egress rules; the kernel holds at most {max}")]
    TooManyEgressRules { max: usize },
    #[error("more than {max} dest_sets; the kernel holds at most {max}")]
    TooManyDestSets { max: usize },
    #[error("dest_set {set:?} has more than {max} names")]
    TooManyNames { set: String, max: usize },
    #[error("dest_set {set:?} has more than {max} cidrs")]
    TooManyCidrs { set: String, max: usize },
    #[error("dest_set {set:?} has more than {max} ports")]
    TooManyPorts { set: String, max: usize },
    #[error("dest_set {set:?} names no port; list ports or set any_port = true")]
    EmptyPorts { set: String },
    #[error("dest_set {set:?} sets both ports and any_port; use one")]
    PortsAndAnyPort { set: String },
    #[error("dest_set {set:?} lists port 0, which no connection uses")]
    BadPort { set: String },
    #[error("dest_set {set:?} has no names and no cidrs")]
    EmptyDestSet { set: String },
    #[error("dest_set {set:?} cidr {cidr:?} is not <address>/<prefix> with no host bits set")]
    BadCidr { set: String, cidr: String },
    #[error("dest_set {set:?} name {name:?}: {why}")]
    BadName {
        set: String,
        name: String,
        why: &'static str,
    },
    #[error("egress rule {rule:?} allows dest_set {set:?}, which is not defined")]
    DanglingDestSet { rule: String, set: String },
    #[error("egress rule {rule:?} has no tags")]
    EmptyEgressTags { rule: String },
    #[error("egress rule {rule:?} allows no dest_set; it would deny every destination")]
    EmptyEgressAllow { rule: String },
    #[error(
        "egress rule {rule:?}: mode = \"enforce\" is not available until kill-tests K-EG-1 and \
         K-EG-2 are recorded as passed"
    )]
    EgressEnforceUnavailable { rule: String },
}

/// What [`Warning::UntaggedPathSkipped`] says of a path.
pub(crate) const NOT_COVERED: &str = "not a file its object_class covers";
pub(crate) const OF_ANOTHER_RULE: &str = "a file another rule names";

/// Non-fatal findings. `compile` produces these, because they depend on what
/// the patterns resolve to on this host; `check` alone has none to report.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Warning {
    #[error("object_class {class:?} resolves to 0 inodes; its rules can never match")]
    EmptyClass { class: String },
    /// One per compile, however many entries: each distinct name in first
    /// sighting order (rules sorted by id, entries in file order), and the
    /// rules that list any of them.
    #[error(
        "except_openers: {} {} to no executable, so {} nothing: {} (rules {})",
        .names.len(),
        if .names.len() == 1 { "name resolves" } else { "names resolve" },
        if .names.len() == 1 { "it excepts" } else { "they except" },
        quoted(.names),
        quoted(.rules)
    )]
    OpenersNotFound {
        names: Vec<String>,
        rules: Vec<String>,
    },
    #[error(
        "object_class {class:?}: {path:?}{} resolves outside its home; skipped (a symlink \
         out of a user-writable home could add any file to the class)",
        others(*.count)
    )]
    SymlinkEscapesHome {
        class: String,
        /// The first in its home, of `count`.
        #[serde(with = "wire::path")]
        path: PathBuf,
        count: usize,
    },
    #[error(
        "inode {}:{} is in both object classes {first:?} (as {}) and {second:?} (as {}); \
         excluded from both, so neither class guards it",
        .key.dev, .key.ino, .first_path.display(), .second_path.display()
    )]
    ObjectInTwoClasses {
        key: InodeKey,
        first: String,
        #[serde(with = "wire::path")]
        first_path: PathBuf,
        second: String,
        #[serde(with = "wire::path")]
        second_path: PathBuf,
    },
    /// Paths of `class` that others than root can point elsewhere, and that
    /// lead to what `kept` holds by a path they cannot. One warning per pair
    /// of classes; `path` is the first of `count`.
    #[error(
        "object_class {class:?}: {count} path(s) that not only root can change lead to what \
         object_class {kept:?} guards, and are left to it: {}{}",
        .path.display(), if *.count > 1 { ", ..." } else { "" }
    )]
    KeptByOtherClass {
        class: String,
        kept: String,
        count: usize,
        #[serde(with = "wire::path")]
        path: PathBuf,
    },
    /// Paths of `class` that others than root can point elsewhere, and that
    /// lead to what a directory of `from` holds, where the link comes first.
    /// One warning per pair of classes; `path` is the first of `count`.
    #[error(
        "object_class {class:?}: {count} symlink(s) that not only root can change take what they \
         lead to out of object_class {from:?}, which guards the directory it is in: {}{}",
        .path.display(), if *.count > 1 { ", ..." } else { "" }
    )]
    TakenByLink {
        class: String,
        from: String,
        count: usize,
        #[serde(with = "wire::path")]
        path: PathBuf,
    },
    /// A directory entry of `class` that a link others than root can replace
    /// leads to. A class with a path of its own to it comes first.
    #[error(
        "object_class {class:?}: {path:?}{} is a symlink, or behind one, that not only root can \
         replace, so a class that has the directory without a symlink comes before this one; \
         list the directory it leads to as well",
        others(*.count)
    )]
    LinkedDirectory {
        class: String,
        /// The first in its home, of `count`.
        #[serde(with = "wire::path")]
        path: PathBuf,
        count: usize,
    },
    #[error(
        "rule {rule:?} except_openers entry {name:?} is on a filesystem without unique inode \
         keys (btrfs/bcachefs); the exception may also cover another executable with the same \
         inode number (refused if the rule is ever made enforce)"
    )]
    OpenerKeyNotUnique { rule: String, name: String },
    #[error("launch_guard parent_allow exe {exe:?} resolves to no executable; it allows nothing")]
    ParentAllowUnresolved { exe: String },
    #[error("rule {rule:?} untagged_paths entry {path:?} does not exist; it audits nothing")]
    UntaggedPathMissing { rule: String, path: String },
    /// A decoy must be a regular file the rule's own class covers, so that
    /// `policy check` and coverage describe it, and the kernel map holds one
    /// rule per decoy inode.
    #[error("rule {rule:?} untagged_paths entry {path:?} is {what}; it audits nothing")]
    UntaggedPathSkipped {
        rule: String,
        path: String,
        #[serde(deserialize_with = "text")]
        what: Text,
    },
    /// As [`CheckError::NameTooLong`], for a file that not only root could
    /// create.
    #[error(
        "object_class {class:?}: {name:?} does not exist and is longer than the {max} bytes a \
         name guarded before it exists may have; not guarded until it exists and the policy is \
         applied again"
    )]
    NameNotGuarded {
        class: String,
        name: String,
        max: usize,
    },
    /// Rows that did not fit a kernel map, one warning per class and map.
    /// `excluded`: files the class excludes, which are then members of it.
    #[error(
        "object_class {class:?}: {}; the kernel map {map} holds {max}",
        left_out(*.count, *.excluded)
    )]
    LeftOut {
        class: String,
        #[serde(deserialize_with = "text")]
        map: Text,
        count: usize,
        max: usize,
        excluded: bool,
    },
    /// Directories that did not answer in
    /// time. `class` is `launch_guard` for its `parent_allow`.
    #[error(
        "{class}: {path:?}{} did not answer in time, so a user may be holding it up; what was \
         guarded there before in this boot still is; a file that an entry names, also in another \
         directory, is guarded by its name only if its own directory could be looked up in time; \
         nothing else there is guarded, and no exception for it holds",
        and_more(*.count)
    )]
    NotRead {
        class: String,
        /// The first of `count`.
        #[serde(with = "wire::path")]
        path: PathBuf,
        count: usize,
    },
}

/// What [`Warning::SymlinkEscapesHome`] says of the rest of `count` paths.
fn others(count: usize) -> String {
    match count {
        0 | 1 => String::new(),
        _ => format!(", like {} more in that home,", count - 1),
    }
}

/// What [`Warning::NotRead`] says of the rest of `count` directories.
fn and_more(count: usize) -> String {
    match count {
        0 | 1 => String::new(),
        _ => format!(" and {} more", count - 1),
    }
}

/// What [`Warning::LeftOut`] says of `count` rows.
fn left_out(count: usize, excluded: bool) -> String {
    if excluded {
        format!("{count} excluded file(s) did not fit and are guarded as members")
    } else {
        format!("{count} object(s) did not fit and may be unguarded")
    }
}

/// `"a", "b"`, for a list in a one-line message.
fn quoted(items: &[String]) -> String {
    items
        .iter()
        .map(|i| format!("{i:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Validate a policy and return every error found, not just the first.
///
/// Errors:
/// - a `version` other than 1 or 2;
/// - in a version 1 file, anything version 2 added: a `hooks` list, a hook
///   other than `file_open`, a `[launch_guard]` table;
/// - a class with both `hook` and `hooks`, or with neither;
/// - `bprm_check` as a class hook (the launch guard is a table);
/// - a `parent_allow` entry with both or neither of `exe` and `unit`, or a
///   `unit` that is empty, contains `/` or is over `UNIT_MAX` bytes (a
///   cgroup leaf name the kernel can compare whole);
/// - more than `LAUNCH_UNITS_MAX` distinct `parent_allow` units: the kernel
///   map holds that many, and a unit that does not fit is an error, never a
///   failed apply or a dropped unit;
/// - a duplicate class or rule id, or the reserved `trueroot.self` /
///   `self.protect` and `trueroot.unplaced` / `unplaced.file`;
/// - a rule naming an undefined `object_class`;
/// - a rule with empty `tags` and no `untagged_paths`;
/// - a rule with `untagged_paths` (issue #83) that also has `tags`, is not
///   `action = "deny"` and `mode = "audit"`, has `suffix_only`, or lists a
///   path that is not an explicit absolute file (no `~/`, glob, trailing
///   `/` or `@web/`); more than `UNTAGGED_OBJ_MAX` such paths in all;
/// - more than `MAX_RULES_PER_CLASS` tagged rules on one class (an untagged
///   rule takes no slot). The kernel `RuleSet` has that many slots, and a
///   rule that does not fit is an error, never a silent truncation;
/// - a hook name that is no hook and no alias;
/// - a `paths` entry, or an `exclude` entry containing `/`, that is not
///   absolute or `~/`-relative, or any pattern (`paths` or `exclude`) the
///   `glob` crate rejects. `Resolver` cannot report
///   errors, so bad patterns are caught here.
pub fn check(p: &Policy) -> Result<Vec<Warning>, Vec<CheckError>> {
    let mut errs = Vec::new();
    if !matches!(p.version, 1 | 2) {
        errs.push(CheckError::UnsupportedVersion(p.version));
    }
    let v1 = p.version == 1;

    if let Some(web) = &p.web {
        if v1 {
            errs.push(CheckError::WebNeedsVersion2);
        }
        for root in &web.roots {
            if let Some(why) = bad_web_root(root) {
                errs.push(CheckError::WebRootInvalid {
                    root: root.clone(),
                    why,
                });
            }
        }
    }

    if let Some(guard) = &p.launch_guard {
        if v1 {
            errs.push(CheckError::LaunchGuardNeedsVersion2);
        }
        for parent in &guard.parent_allow {
            match (&parent.exe, &parent.unit) {
                (Some(_), Some(_)) => errs.push(CheckError::ParentAllowBoth),
                (None, None) => errs.push(CheckError::ParentAllowEmpty),
                (None, Some(unit)) => {
                    let why = if unit.is_empty() {
                        Some("is empty")
                    } else if unit.contains('/') {
                        Some("contains /")
                    } else if unit.len() > trueroot_common::UNIT_MAX {
                        Some("is over 126 bytes")
                    } else {
                        None
                    };
                    if let Some(why) = why {
                        errs.push(CheckError::UnitInvalid {
                            unit: unit.clone(),
                            why,
                        });
                    }
                }
                (Some(_), None) => {}
            }
        }
        let units: BTreeSet<&str> = guard
            .parent_allow
            .iter()
            .filter_map(|a| a.unit.as_deref())
            .collect();
        if units.len() > LAUNCH_UNITS_MAX {
            errs.push(CheckError::TooManyParentUnits {
                count: units.len(),
                max: LAUNCH_UNITS_MAX,
            });
        }
    }

    let mut classes = BTreeSet::new();
    let mut names = BTreeMap::new();
    for class in &p.object_class {
        if !classes.insert(class.id.as_str()) {
            errs.push(CheckError::DuplicateClassId(class.id.clone()));
        }
        if class.id == SELF_CLASS {
            errs.push(CheckError::ReservedClassId);
        }
        if class.id == UNPLACED_CLASS {
            errs.push(CheckError::ReservedUnplacedClassId);
        }
        match (&class.hook, class.hooks.is_empty()) {
            (Some(_), false) => errs.push(CheckError::HookAndHooks {
                class: class.id.clone(),
            }),
            (None, true) => errs.push(CheckError::NoHook {
                class: class.id.clone(),
            }),
            _ => {}
        }
        if v1 && !class.hooks.is_empty() {
            errs.push(CheckError::NeedsVersion2 {
                class: class.id.clone(),
                what: "hooks".into(),
            });
        }
        for hook in class.hook_set() {
            match &hook {
                Hook::FileOpen => {}
                Hook::Unsupported(name) if name == "bprm_check" => {
                    errs.push(CheckError::BprmCheckIsATable {
                        class: class.id.clone(),
                    });
                }
                Hook::Unsupported(name) => errs.push(CheckError::HookUnavailable {
                    class: class.id.clone(),
                    hook: name.clone(),
                }),
                // A `hooks` list in version 1 is already reported as a whole.
                _ if v1 && class.hooks.is_empty() => errs.push(CheckError::NeedsVersion2 {
                    class: class.id.clone(),
                    what: format!("hook {}", hook.name()),
                }),
                _ => {}
            }
        }
        if v1 && !class.suffixes.is_empty() {
            errs.push(CheckError::NeedsVersion2 {
                class: class.id.clone(),
                what: "suffixes".into(),
            });
        }
        if class.suffixes.len() > MAX_SUFFIXES {
            errs.push(CheckError::TooManySuffixes {
                class: class.id.clone(),
                count: class.suffixes.len(),
                max: MAX_SUFFIXES,
            });
        }
        for s in &class.suffixes {
            let why = if s.is_empty() {
                "is empty"
            } else if s.contains(['/', '\0']) {
                "contains / or NUL"
            } else if s.len() > SUFFIX_MAX_LEN {
                "is longer than 16 bytes"
            } else {
                continue;
            };
            errs.push(CheckError::SuffixInvalid {
                class: class.id.clone(),
                suffix: s.clone(),
                why,
            });
        }
        if !class.names.is_empty() {
            check_names(class, v1, &mut names, &mut errs);
            continue;
        }
        for pattern in &class.paths {
            if !anchored(pattern) {
                errs.push(CheckError::RelativePath {
                    class: class.id.clone(),
                    pattern: pattern.clone(),
                });
                continue;
            }
            check_glob(&class.id, pattern, &mut errs);
        }
        for pattern in &class.exclude {
            // With a `/` it is matched against the whole path, so it must be
            // anchored; without one it matches the file name anywhere.
            if pattern.contains('/') && !anchored(pattern) {
                errs.push(CheckError::RelativePath {
                    class: class.id.clone(),
                    pattern: pattern.clone(),
                });
                continue;
            }
            check_glob(&class.id, pattern, &mut errs);
        }
    }

    let mut rules = BTreeSet::new();
    let mut per_class: BTreeMap<&str, usize> = BTreeMap::new();
    let mut untagged = 0;
    for rule in &p.rule {
        if !rules.insert(rule.id.as_str()) {
            errs.push(CheckError::DuplicateRuleId(rule.id.clone()));
        }
        if rule.id == SELF_RULE {
            errs.push(CheckError::ReservedRuleId);
        }
        if rule.id == UNPLACED_RULE {
            errs.push(CheckError::ReservedUnplacedRuleId);
        }
        if !classes.contains(rule.object_class.as_str()) {
            errs.push(CheckError::DanglingObjectClass {
                rule: rule.id.clone(),
                class: rule.object_class.clone(),
            });
        }
        if !rule.untagged_paths.is_empty() {
            // Issue #83 (B2): takes no RULES slot.
            untagged += rule.untagged_paths.len();
            check_untagged(rule, &mut errs);
        } else {
            if classes.contains(rule.object_class.as_str()) {
                *per_class.entry(rule.object_class.as_str()).or_default() += 1;
            }
            if rule.tags.is_empty() {
                errs.push(CheckError::EmptyTags {
                    rule: rule.id.clone(),
                });
            }
        }
        // Handoff-tag addendum §4.5: audit only until the kill tests pass.
        if rule.mode == Mode::Enforce && rule.tags.contains(&Tag::Handoff) {
            errs.push(CheckError::HandoffEnforce {
                rule: rule.id.clone(),
            });
        }
        if rule.suffix_only
            && p.object_class
                .iter()
                .any(|c| c.id == rule.object_class && c.suffixes.is_empty())
        {
            errs.push(CheckError::SuffixOnlyWithoutSuffixes {
                rule: rule.id.clone(),
                class: rule.object_class.clone(),
            });
        }
    }
    if untagged > UNTAGGED_OBJ_MAX {
        errs.push(CheckError::TooManyUntaggedPaths {
            count: untagged,
            max: UNTAGGED_OBJ_MAX,
        });
    }
    for (class, count) in per_class {
        if count > MAX_RULES_PER_CLASS {
            errs.push(CheckError::TooManyRules {
                class: class.to_string(),
                count,
                max: MAX_RULES_PER_CLASS,
            });
        }
    }

    check_egress(p, &mut errs);

    if errs.is_empty() {
        Ok(Vec::new())
    } else {
        Err(errs)
    }
}

/// W4: the `[[dest_set]]` and `[[egress]]` rules. Each is independent, so a
/// file can break exactly one.
fn check_egress(p: &Policy, errs: &mut Vec<CheckError>) {
    if p.version == 1 && (!p.dest_set.is_empty() || !p.egress.is_empty()) {
        errs.push(CheckError::EgressNeedsVersion2);
    }
    if p.egress.len() > EGRESS_RULES_MAX {
        errs.push(CheckError::TooManyEgressRules {
            max: EGRESS_RULES_MAX,
        });
    }
    if p.dest_set.len() > EGRESS_SETS_MAX {
        errs.push(CheckError::TooManyDestSets {
            max: EGRESS_SETS_MAX,
        });
    }

    let mut sets = BTreeSet::new();
    for set in &p.dest_set {
        let id = || set.id.clone();
        if !sets.insert(set.id.as_str()) {
            errs.push(CheckError::DuplicateDestSetId(id()));
        }
        if set.names.len() > SET_NAMES_MAX {
            errs.push(CheckError::TooManyNames {
                set: id(),
                max: SET_NAMES_MAX,
            });
        }
        if set.cidrs.len() > SET_CIDRS_MAX {
            errs.push(CheckError::TooManyCidrs {
                set: id(),
                max: SET_CIDRS_MAX,
            });
        }
        if set.ports.len() > SET_PORTS_MAX {
            errs.push(CheckError::TooManyPorts {
                set: id(),
                max: SET_PORTS_MAX,
            });
        }
        if set.names.is_empty() && set.cidrs.is_empty() {
            errs.push(CheckError::EmptyDestSet { set: id() });
        } else if set.ports.is_empty() && !set.any_port {
            errs.push(CheckError::EmptyPorts { set: id() });
        }
        if set.any_port && !set.ports.is_empty() {
            errs.push(CheckError::PortsAndAnyPort { set: id() });
        }
        // Fifth-round ruling, W4 item 2: port 0 is a typo, and 0 marks an
        // unused slot in `EgressSet.ports`.
        if set.ports.contains(&0) {
            errs.push(CheckError::BadPort { set: id() });
        }
        for cidr in &set.cidrs {
            if parse_cidr(cidr).is_none() {
                errs.push(CheckError::BadCidr {
                    set: id(),
                    cidr: cidr.clone(),
                });
            }
        }
        for name in &set.names {
            if let Some(why) = bad_name(name) {
                errs.push(CheckError::BadName {
                    set: id(),
                    name: name.clone(),
                    why,
                });
            }
        }
    }

    let mut rules = BTreeSet::new();
    for rule in &p.egress {
        let id = || rule.id.clone();
        if !rules.insert(rule.id.as_str()) {
            errs.push(CheckError::DuplicateEgressId(id()));
        }
        if rule.tags.is_empty() {
            errs.push(CheckError::EmptyEgressTags { rule: id() });
        }
        if rule.allow.is_empty() {
            errs.push(CheckError::EmptyEgressAllow { rule: id() });
        }
        for set in &rule.allow {
            if !sets.contains(set.as_str()) {
                errs.push(CheckError::DanglingDestSet {
                    rule: id(),
                    set: set.clone(),
                });
            }
        }
        if rule.mode == Mode::Enforce {
            errs.push(CheckError::EgressEnforceUnavailable { rule: id() });
        }
    }
}

/// `<address>/<prefix>` with no host bits set (fifth-round ruling, W4 item
/// 3), as the address and the prefix length.
pub(crate) fn parse_cidr(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = text.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix.parse().ok()?;
    let host_bits_clear = match addr {
        IpAddr::V4(a) => {
            prefix <= 32 && u32::from(a).checked_shl(u32::from(prefix)).unwrap_or(0) == 0
        }
        IpAddr::V6(a) => {
            prefix <= 128 && u128::from(a).checked_shl(u32::from(prefix)).unwrap_or(0) == 0
        }
    };
    host_bits_clear.then_some((addr, prefix))
}

/// Why `name` is not an exact host name, the first reason that applies.
fn bad_name(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        Some("empty")
    } else if name.len() > 253 {
        Some("longer than 253 bytes")
    } else if name.split('.').any(|l| l.len() > 63) {
        Some("a label is longer than 63 bytes")
    } else if !name.is_ascii() {
        Some("not ASCII")
    } else if name.contains('*') {
        Some("wildcards are not supported; a name is matched exactly")
    } else if name.starts_with('.') || name.contains("..") {
        Some("empty label")
    } else if name.ends_with('.') {
        Some("trailing dot")
    } else {
        None
    }
}

/// Absolute, or relative to every home (`~/`) or every web root (`@web/`).
/// Issue #83 (B2): a rule with `untagged_paths` records an untagged read
/// of named files: no tags, audit, deny, no suffix gate, and each entry one
/// absolute file path.
fn check_untagged(rule: &Rule, errs: &mut Vec<CheckError>) {
    let id = || rule.id.clone();
    if !rule.tags.is_empty() {
        errs.push(CheckError::UntaggedWithTags { rule: id() });
    }
    if rule.mode != Mode::Audit {
        errs.push(CheckError::UntaggedEnforce { rule: id() });
    }
    if rule.action != Action::Deny {
        errs.push(CheckError::UntaggedAllow { rule: id() });
    }
    if rule.suffix_only {
        errs.push(CheckError::UntaggedSuffixOnly { rule: id() });
    }
    for path in &rule.untagged_paths {
        let explicit = path.starts_with('/')
            && !path.ends_with('/')
            && !path.contains(['~', '*', '?', '[', ']', '{', '}'])
            && !path.starts_with(WEB_PREFIX);
        if !explicit {
            errs.push(CheckError::UntaggedPathNotExplicit {
                rule: id(),
                path: path.clone(),
            });
        }
    }
}

fn anchored(pattern: &str) -> bool {
    pattern.starts_with('/') || pattern.starts_with("~/") || pattern.starts_with(WEB_PREFIX)
}

/// Why `root` cannot be a `[web] roots` entry: it must be absolute, a valid
/// glob, and hold no empty, `.` or `..` component (a trailing `/` is fine).
fn bad_web_root(root: &str) -> Option<&'static str> {
    let Some(rest) = root.strip_prefix('/') else {
        return Some("is not absolute");
    };
    let rest = rest.trim_end_matches('/');
    if !rest.is_empty() && rest.split('/').any(|c| matches!(c, "" | "." | "..")) {
        return Some("has an empty, . or .. component");
    }
    glob::Pattern::new(root)
        .err()
        .map(|_| "is not a valid glob")
}

/// A class with `names` (guarded in any directory). `seen` holds the
/// entries of the classes before it, with their class.
fn check_names<'a>(
    class: &'a ObjectClass,
    v1: bool,
    seen: &mut BTreeMap<&'a str, &'a str>,
    errs: &mut Vec<CheckError>,
) {
    if v1 {
        errs.push(CheckError::NeedsVersion2 {
            class: class.id.clone(),
            what: "names".into(),
        });
    }
    let mut with = |what: &str| {
        errs.push(CheckError::NamesWith {
            class: class.id.clone(),
            what: what.into(),
        });
    };
    if !class.paths.is_empty() {
        with("paths; use one");
    }
    // The kernel looks names up only for a write or a change of names: a
    // lookup on every open of a tagged task would cost too much.
    for hook in class.hook_set() {
        if matches!(hook, Hook::FileOpen | Hook::FileExec | Hook::ExecTarget) {
            with(&format!("hook {}, which does not see them", hook.name()));
        }
    }
    let bad = |name: &str, why| CheckError::NameInvalid {
        class: class.id.clone(),
        name: name.into(),
        why,
    };
    for name in &class.names {
        if let Err(why) = parse_name(name) {
            errs.push(bad(name, why));
        }
    }
    for name in &class.exclude {
        match parse_name(name) {
            Ok(AnyDirName::File(_)) if class.names.contains(name) => {
                errs.push(bad(name, "is excluded as well"));
            }
            Ok(AnyDirName::File(_)) => {}
            Ok(_) => errs.push(bad(name, "in exclude is not a plain file name")),
            Err(why) => errs.push(bad(name, why)),
        }
    }
    let mut own = BTreeSet::new();
    for name in class.names.iter().chain(&class.exclude) {
        // `dir/sub/` also makes the row of `dir/sub`.
        let row = name.trim_end_matches('/');
        if !own.insert(row) {
            continue;
        }
        if let Some(first) = seen.insert(row, &class.id) {
            errs.push(CheckError::NameInTwoClasses {
                name: name.clone(),
                first: first.into(),
                second: class.id.clone(),
            });
        }
    }
}

fn check_glob(class: &str, pattern: &str, errs: &mut Vec<CheckError>) {
    // `~` is expanded by the resolver; validate the rest as a glob.
    let body = pattern.strip_prefix('~').unwrap_or(pattern);
    if let Err(e) = glob::Pattern::new(body) {
        errs.push(CheckError::InvalidPattern {
            class: class.to_string(),
            pattern: pattern.to_string(),
            reason: e.msg.to_string(),
        });
    }
}
