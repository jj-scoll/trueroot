//! Rule engine applied by process lineage. Phase 1 enforces nothing by default.
//!
//! Pipeline: [`parse`] (TOML → [`Policy`], schema errors with line/col) →
//! [`check`] (semantic errors) → [`compile`] (resolve paths and openers to
//! inodes and lower to map entries) → [`evaluate`] (the reference decision
//! the kernel walker must reproduce).
//!
//! Versions: a `version = 1` file means what it meant in Phase 1 (one hook,
//! `file_open`; `paths` are regular files). `version = 2` adds a `hooks` list
//! with the aliases `write` and `namespace` ([`ObjectClass::hook_set`]),
//! directory and tree `paths` entries ([`path_kind`]), the
//! `[launch_guard]` table and the W4 `[[dest_set]]` and `[[egress]]` tables.
//! Any of those in a version 1 file is a [`check`] error that names
//! version 2.
//!
//! Semantics, in one place:
//! - **Matching:** a rule matches when the process carries *any* of its tags
//!   and its `mm->exe_file` is not in the rule's `except_openers`. The
//!   kernel honours no exception for a process that loaded code from a file
//!   that not only root can write, that changed its exe, or that it did not
//!   see starting.
//! - **Precedence:** any matching deny beats every allow. Among denies,
//!   enforce beats audit; within the same mode, the lowest rule index (rule id
//!   order) is reported. See [`evaluate`].
//! - **Excepted:** nothing matched and only `except_openers` kept a deny from
//!   matching → [`Decision::Excepted`]: the open proceeds and is recorded,
//!   without an alert.
//! - **Default:** nothing matched → [`Decision::NoMatch`]: the open proceeds
//!   and no event is emitted. An object in no class is class 0 and never
//!   matches.
//! - **Mode:** a rule without `mode` is audit.
//! - **Overflow:** more than `MAX_RULES_PER_CLASS` rules on one class is a
//!   [`check`] error, and [`compile`] runs `check`, so rules are never
//!   silently truncated. So is a policy that needs more rows than a kernel
//!   map has; what others than root add to it is left out first
//!   ([`Warning::LeftOut`]).
//! - **Inode keys:** the kernel's `(i_sb->s_dev, ino)`, computed by
//!   `trueroot_common::fsid` (shared with the catalogue), never `stat`'s
//!   `st_dev`.
//! - **btrfs/bcachefs openers:** their `(s_dev, ino)` keys are not unique
//!   (inode numbers repeat across subvolumes under one `s_dev`), so an
//!   `except_openers` entry on one is a [`Warning::OpenerKeyNotUnique`] on an
//!   audit rule and a compile error ([`PolicyError::OpenerKeyNotUnique`]) on
//!   an enforce rule.
//! - **Bare opener names** resolve only in root-owned system bin directories;
//!   per-user profiles need absolute paths (see `compile.rs` `EXE_DIRS`).
//! - **Homes:** a `~/` match that resolves (through a symlinked file or
//!   directory) outside its home is dropped and reported as
//!   [`Warning::SymlinkEscapesHome`], one for each entry and home. Absolute
//!   patterns follow links. A directory entry in a home that a link leads to
//!   is a [`Warning::LinkedDirectory`].
//! - **Unknown keys:** rejected at every level of the policy file
//!   (`deny_unknown_fields`, as the plan specifies for this file).

mod calls;
mod check;
mod compile;
mod egress;
mod eval;
mod model;
pub mod wire;

pub use calls::Limits;
pub use check::{CheckError, Warning, check};
pub use compile::{
    CompiledLaunch, CompiledPolicy, Found, FsResolver, Grade, Hold, Known, LinkInfo, Matches,
    Resolver, Route, SELF_CLASS, SELF_RULE, SelfPaths, UNPLACED_CLASS, UNPLACED_RULE,
    WEB_SERVICE_USERS, compile, compile_with, homes_from_passwd,
};
pub use egress::{CompiledEgress, EgressDecision, EgressQuery, compile_egress, evaluate_egress};
pub use eval::{
    ACTION_ALLOW, ACTION_DENY, Decision, MODE_AUDIT, MODE_ENFORCE, class_in_any_dir, evaluate,
    evaluate_name, evaluate_untagged,
};
pub use model::{
    Action, DestSet, Egress, Hook, LaunchGuard, MAX_NAMED_CHILDREN, ObjectClass, ParentAllow,
    PathKind, Policy, PolicyError, Rule, TREE_DEPTH, WEB_PREFIX, Web, expand_web, parse, path_kind,
};
pub use trueroot_common::{action, mode};
