//! The typed policy file and its parser.
//!
//! Every struct rejects unknown keys (`deny_unknown_fields`): a misspelt
//! `exclude`, `mode` or `except_openers` in a file that decides what gets
//! denied must fail loudly, not be ignored.

use serde::{Deserialize, Deserializer};
use trueroot_events::{Mode, Tag};

use crate::check::CheckError;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// 1 or 2; `check` rejects anything else. A version 1 file means what it
    /// meant in Phase 1; everything `check` reports as "needs policy version
    /// 2" is version 2 only.
    pub version: u32,
    #[serde(default)]
    pub object_class: Vec<ObjectClass>,
    #[serde(default)]
    pub rule: Vec<Rule>,
    /// Version 2 only.
    #[serde(default)]
    pub launch_guard: Option<LaunchGuard>,
    /// W4, version 2 only: destination sets an egress rule may allow.
    #[serde(default)]
    pub dest_set: Vec<DestSet>,
    /// W4, version 2 only: egress rules.
    #[serde(default)]
    pub egress: Vec<Egress>,
    /// Web-runtime slice 2, version 2 only: where `@web/` points.
    #[serde(default)]
    pub web: Option<Web>,
}

impl Policy {
    /// `[web] roots`, or none.
    pub fn web_roots(&self) -> &[String] {
        self.web.as_ref().map_or(&[], |w| &w.roots)
    }
}

/// The `[web]` table: this host's document roots. A `paths` or `exclude`
/// entry starting with [`WEB_PREFIX`] expands once per root.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Web {
    /// Absolute paths, globs allowed (`/var/www/vhosts/*/httpdocs`).
    #[serde(default)]
    pub roots: Vec<String>,
}

/// The prefix of a pattern relative to each `[web] roots` entry.
pub const WEB_PREFIX: &str = "@web/";

/// `pattern` with a leading [`WEB_PREFIX`] expanded once per root; any other
/// pattern unchanged. `@web/../x` names `x` in the root's parent (WordPress
/// may keep `wp-config.php` one level above its root); a root of `/` has no
/// parent and gives nothing for it. A trailing `/` on a root is dropped, and
/// `check` refuses roots with empty, `.` or `..` components, so an expansion
/// never holds `//`.
pub fn expand_web(pattern: &str, roots: &[String]) -> Vec<String> {
    let Some(rest) = pattern.strip_prefix(WEB_PREFIX) else {
        return vec![pattern.to_string()];
    };
    roots
        .iter()
        .filter_map(|root| {
            let root = root.trim_end_matches('/');
            // Leading slashes dropped, so no `//` is ever made.
            let rest = rest.trim_start_matches('/');
            match rest.strip_prefix("../") {
                Some(rest) => root
                    .rsplit_once('/')
                    .map(|(parent, _)| format!("{parent}/{}", rest.trim_start_matches('/'))),
                None => Some(format!("{root}/{rest}")),
            }
        })
        .collect()
}

/// A `[[dest_set]]`: destinations named by exact host name or by CIDR, and
/// the ports they may be reached on.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestSet {
    pub id: String,
    /// Exact host names, matched whole (no wildcard, no suffix form).
    #[serde(default)]
    pub names: Vec<String>,
    /// `<address>/<prefix>`, IPv4 or IPv6, with no host bits set.
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Every port. Exclusive with `ports`.
    #[serde(default)]
    pub any_port: bool,
}

/// An `[[egress]]` rule: a process carrying any of `tags` may reach the
/// destinations of the `allow` sets (and the configured resolvers on 53).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    pub id: String,
    pub tags: Vec<Tag>,
    /// `dest_set` ids.
    pub allow: Vec<String>,
    #[serde(default = "default_mode")]
    pub mode: Mode,
}

/// A named set of objects (inodes) a hook guards.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectClass {
    pub id: String,
    /// One hook. Exactly one of `hook` and `hooks` is set (`check`).
    #[serde(default)]
    pub hook: Option<Hook>,
    /// Version 2: hook names and aliases, as written. [`Self::hook_set`]
    /// expands them.
    #[serde(default)]
    pub hooks: Vec<String>,
    /// Globs (`glob` crate syntax). Each is absolute or starts with `~/`,
    /// which expands to every home the resolver knows. In version 2 the
    /// ending decides what an entry names: see [`path_kind`].
    pub paths: Vec<String>,
    /// A pattern without `/` matches a candidate's file name; one with `/`
    /// (absolute or `~/`) matches its full path.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Version 2: name suffixes (`".php"`), for `suffix_only` rules. At
    /// most `MAX_SUFFIXES`, each 1 to `SUFFIX_MAX_LEN` bytes without `/`
    /// or NUL; matched case-sensitively against the end of the name.
    #[serde(default)]
    pub suffixes: Vec<String>,
    /// Version 2: names guarded in every directory, for files whose
    /// location cannot be listed (a repository's, a kernel setting's).
    /// `file` is that name anywhere, `dir/file` that name in a directory
    /// called `dir`, `/file` that name in the root directory of any
    /// filesystem, wherever it is mounted, and `dir/sub/` every name
    /// directly in a `sub` that is in a `dir`, and `sub` itself when it is
    /// renamed or linked into place. Literal and case-sensitive. A path any
    /// class guards by `paths` stays in that class. `paths` must then be
    /// there and empty (`paths = []`), and `exclude` holds plain file names,
    /// left out of the `dir/sub/` entries of every class.
    #[serde(default)]
    pub names: Vec<String>,
}

/// One `names` entry, split. [`parse_name`] makes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnyDirName<'a> {
    /// `file`
    File(&'a str),
    /// `dir/file`, and `/file` with the directory `/`: what the kernel
    /// calls the root of every filesystem.
    In(&'a str, &'a str),
    /// `dir/sub/`
    Children(&'a str, &'a str),
}

/// Split a `names` entry, or say what is wrong with it.
pub fn parse_name(entry: &str) -> Result<AnyDirName<'_>, &'static str> {
    if entry.contains(['*', '?', '[', ']', '\0']) {
        return Err("contains a glob character or NUL; names are literal");
    }
    let parts: Vec<&str> = entry.split('/').collect();
    let name = match parts[..] {
        [file] => AnyDirName::File(file),
        [dir, sub, ""] => AnyDirName::Children(dir, sub),
        ["", file] => AnyDirName::In("/", file),
        [dir, file] => AnyDirName::In(dir, file),
        _ => return Err("is not file, /file, dir/file or dir/sub/"),
    };
    let (dir, last) = match name {
        AnyDirName::File(f) => (None, f),
        AnyDirName::In(d, n) | AnyDirName::Children(d, n) => (Some(d), n),
    };
    if [dir.unwrap_or("x"), last]
        .iter()
        .any(|c| matches!(*c, "" | "." | ".." | "~"))
    {
        return Err("is not file, /file, dir/file or dir/sub/");
    }
    if dir.is_some_and(|d| d.len() > trueroot_common::DIR_WORD_LEN) {
        return Err("has a directory name longer than 8 bytes");
    }
    // One less than a `NameKey` name holds: the kernel cuts a longer name to 31.
    if last.len() > 30 {
        return Err("has a name longer than 30 bytes");
    }
    Ok(name)
}

/// `hooks = ["write"]`.
const ALIAS_WRITE: &[Hook] = &[
    Hook::FileWrite,
    Hook::InodeSetattr,
    Hook::InodeSetxattr,
    Hook::InodeRemovexattr,
];

/// `hooks = ["namespace"]`: every hook that adds, removes or moves a name.
const ALIAS_NAMESPACE: &[Hook] = &[
    Hook::InodeCreate,
    Hook::InodeMknod,
    Hook::InodeMkdir,
    Hook::InodeSymlink,
    Hook::InodeUnlink,
    Hook::InodeRmdir,
    Hook::InodeLink,
    Hook::InodeRename,
];

impl ObjectClass {
    /// The hooks this class listens on: `hook` and every `hooks` entry with
    /// the aliases `write` and `namespace` expanded, sorted in [`Hook::ALL`]
    /// order and deduplicated. A name that is neither a hook nor an alias
    /// comes back as [`Hook::Unsupported`], last; `check` rejects it.
    pub fn hook_set(&self) -> Vec<Hook> {
        let mut set: Vec<Hook> = self.hook.iter().cloned().collect();
        for name in &self.hooks {
            match name.as_str() {
                "write" => set.extend_from_slice(ALIAS_WRITE),
                "namespace" => set.extend_from_slice(ALIAS_NAMESPACE),
                other => set.push(Hook::from_name(other)),
            }
        }
        set.sort();
        set.dedup();
        set
    }
}

/// The kernel hook a class is attached to. The policy name is the kernel
/// hook's name, except `file_write` (an open for writing) and `file_exec`
/// (an open for execution, web-runtime slice 5), seen by the same kernel
/// hook as `file_open`, and `exec_target` (issue #86: the program an exec
/// round runs, decided on `bprm_check_security`, so never the ELF
/// interpreter `PT_INTERP` names). No alias includes `file_exec` or
/// `exec_target`.
///
/// Only `file_open` exists in policy version 1. A name that is no hook parses
/// into `Unsupported` so that `check` can reject it with its own message
/// instead of a bare serde "unknown variant" error.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hook {
    FileOpen,
    FileWrite,
    InodeSetattr,
    InodeSetxattr,
    InodeRemovexattr,
    InodeCreate,
    InodeMknod,
    InodeMkdir,
    InodeSymlink,
    InodeUnlink,
    InodeRmdir,
    InodeLink,
    InodeRename,
    FileExec,
    ExecTarget,
    Unsupported(String),
}

impl Hook {
    /// Every real hook, in the order of `trueroot_common::hook_bit`.
    pub const ALL: &[Hook] = &[
        Hook::FileOpen,
        Hook::FileWrite,
        Hook::InodeSetattr,
        Hook::InodeSetxattr,
        Hook::InodeRemovexattr,
        Hook::InodeCreate,
        Hook::InodeMknod,
        Hook::InodeMkdir,
        Hook::InodeSymlink,
        Hook::InodeUnlink,
        Hook::InodeRmdir,
        Hook::InodeLink,
        Hook::InodeRename,
        Hook::FileExec,
        Hook::ExecTarget,
    ];

    /// The name the policy file and the events use.
    pub fn name(&self) -> &str {
        match self {
            Hook::FileOpen => "file_open",
            Hook::FileWrite => "file_write",
            Hook::InodeSetattr => "inode_setattr",
            Hook::InodeSetxattr => "inode_setxattr",
            Hook::InodeRemovexattr => "inode_removexattr",
            Hook::InodeCreate => "inode_create",
            Hook::InodeMknod => "inode_mknod",
            Hook::InodeMkdir => "inode_mkdir",
            Hook::InodeSymlink => "inode_symlink",
            Hook::InodeUnlink => "inode_unlink",
            Hook::InodeRmdir => "inode_rmdir",
            Hook::InodeLink => "inode_link",
            Hook::InodeRename => "inode_rename",
            Hook::FileExec => "file_exec",
            Hook::ExecTarget => "exec_target",
            Hook::Unsupported(name) => name,
        }
    }

    fn from_name(name: &str) -> Hook {
        Hook::ALL
            .iter()
            .find(|h| h.name() == name)
            .cloned()
            .unwrap_or_else(|| Hook::Unsupported(name.to_string()))
    }
}

impl<'de> Deserialize<'de> for Hook {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Hook::from_name(&String::deserialize(d)?))
    }
}

/// What a `paths` entry names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    /// The regular files the glob matches.
    File,
    /// Every name directly inside the directory, existing or not.
    Dir,
    /// As `Dir`, for descendants down to [`TREE_DEPTH`] levels.
    Tree,
}

/// How deep a `dir/**` entry reaches below `dir`.
pub const TREE_DEPTH: u32 = 4;

/// The most names of files that do not exist yet one class may guard.
pub const MAX_NAMED_CHILDREN: usize = 8;

/// Classify a `paths` entry. In version 2 a trailing `/` names a directory
/// and a trailing `/**` a tree. In version 1 every entry is `File`, as in
/// Phase 1, where such an entry matches no regular file.
pub fn path_kind(version: u32, path: &str) -> PathKind {
    if version < 2 {
        PathKind::File
    } else if path.ends_with("/**") {
        PathKind::Tree
    } else if path.ends_with('/') {
        PathKind::Dir
    } else {
        PathKind::File
    }
}

/// The `[launch_guard]` table (version 2): what happens when an agent CLI is
/// started with a permission-skip flag and nobody is at a terminal. It is not
/// an object class because it is not gated on lineage.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchGuard {
    #[serde(default = "default_mode")]
    pub mode: Mode,
    /// Launchers allowed to start one unattended.
    #[serde(default)]
    pub parent_allow: Vec<ParentAllow>,
}

/// One `parent_allow` entry. Only `exe` is supported; `unit` parses so that
/// `check` can say so.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParentAllow {
    #[serde(default)]
    pub exe: Option<String>,
    #[serde(default)]
    pub unit: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub object_class: String,
    /// The rule matches a process carrying *any* of these tags.
    #[serde(default)]
    pub tags: Vec<Tag>,
    /// Issue #83 (B2): decoy files, each named by its absolute path. A
    /// `file_open` of one by a process with no lineage tag is audited.
    /// A rule sets this or `tags`, not both.
    #[serde(default)]
    pub untagged_paths: Vec<String>,
    pub action: Action,
    #[serde(default = "default_mode")]
    pub mode: Mode,
    /// Executable names or absolute paths. When the opening process's
    /// `mm->exe_file` is one of them, this rule is skipped.
    #[serde(default)]
    pub except_openers: Vec<String>,
    /// The rule applies only to a name ending with one of its class's
    /// `suffixes`: the name the operation is decided on (a create's or
    /// rename's new name, an open's or exec's file).
    #[serde(default)]
    pub suffix_only: bool,
}

fn default_mode() -> Mode {
    Mode::Audit
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Deny,
    Allow,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// TOML syntax or schema error. `line` and `col` are 1-based; callers
    /// print `<file>:<line>:<col>: <message>`.
    #[error("line {line}, column {col}: {message}")]
    Parse {
        line: usize,
        col: usize,
        message: String,
    },
    /// `compile` re-runs `check` and refuses an invalid policy.
    #[error("{}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Check(Vec<CheckError>),
    /// `OBJ_CLASS` maps an inode to one class, so overlapping classes are an
    /// error rather than a silent last-writer-wins.
    ///
    /// An enforce-mode rule's `except_openers` entry resolved to a file on a
    /// filesystem whose `(s_dev, ino)` keys are not unique (btrfs, bcachefs:
    /// inode numbers repeat across subvolumes under one `s_dev`), so the
    /// exception could also cover an unrelated executable. Audit-mode rules
    /// get [`crate::Warning::OpenerKeyNotUnique`] instead.
    #[error(
        "rule {rule:?}: except_openers entry {name:?} is on a filesystem without unique \
         inode keys (btrfs/bcachefs); refused for an enforce-mode rule"
    )]
    OpenerKeyNotUnique { rule: String, name: String },
    /// [`crate::compile_egress`] was given an all-zero key and a set has a
    /// name: every name would hash to a value anyone can compute.
    #[error("the DNS name hash key is not set; egress name rules cannot be compiled")]
    EgressHashKeyUnset,
}

/// Parse a policy file. Schema errors (unknown key, unknown tag, wrong type)
/// are reported here with their position; semantic errors are `check`'s job.
pub fn parse(src: &str) -> Result<Policy, PolicyError> {
    toml::from_str(src).map_err(|e| {
        let (line, col) = e.span().map_or((1, 1), |s| line_col(src, s.start));
        PolicyError::Parse {
            line,
            col,
            message: e.message().trim_end().to_string(),
        }
    })
}

/// 1-based line and column (in characters) of byte `offset` in `src`.
fn line_col(src: &str, offset: usize) -> (usize, usize) {
    let before = src.get(..offset).unwrap_or(src);
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let line = before.matches('\n').count() + 1;
    (line, before[line_start..].chars().count() + 1)
}
