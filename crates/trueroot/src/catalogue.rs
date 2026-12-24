//! The tag catalogue: which executables, scripts, interpreter argv tokens
//! and file names set lineage tags at exec, and the kernel maps that hold
//! them (`CATALOGUE_INODE`, `CATALOGUE_ARGV`, `UNSAFE_FLAGS`, `WEB_UNITS`).
//!
//! **Units (web-runtime slice 4).** An entry with `units` is a web runtime
//! only inside the named systemd units: its executables (`java`, `node`)
//! get one `WEB_UNITS` row per unit, keyed by (exe inode, unit name), and
//! no `CATALOGUE_INODE` row, so the same binary elsewhere (a developer's
//! `node`) stays untagged. The key holds the executable as well as the
//! unit because a server's shells run in its unit too: keyed on the unit
//! alone, every exec in it would be a runtime and none `WEB_SPAWN`.
//!
//! The flow is [`CatalogueFile`] (TOML) → [`resolve`] → [`ResolvedCatalogue`]
//! → [`diff`] against what the kernel holds → [`apply_diff`], which adds
//! every new or changed row before removing any old one, so a binary
//! replaced on disk (package upgrade, NixOS switch) is never untagged
//! between the two writes. [`Refresher`] runs that cycle and decides when
//! it is due.
//!
//! **Daemon hook (Task 9).** The daemon owns a [`Refresher`] and a
//! [`CatalogueMaps`] backed by the pinned aya maps. It calls
//! [`Refresher::refresh`] once after the core group attaches, again on
//! SIGHUP, and whenever [`Refresher::due`] says so (every
//! [`REFRESH_INTERVAL`], and on every tick after a failed apply). The map
//! writer is not in this module because it needs a loaded object.
//!
//! **Encodings inside `CATALOGUE_ARGV`** (no extra maps, no layout change):
//! - class `interp::{NODE, PYTHON, NPX, PNPM}`: an argv token, see
//!   [`argv_token`];
//! - class [`interp::BASENAME`]: an exact `bprm->file` dentry name (cargo's
//!   `build-script-build`), see [`basename_key`];
//! - class [`interp::GATE`]: one `child_tags_when` subcommand of one entry,
//!   see [`gate_key`] and [`ResolvedCatalogue::child_tags`].

use std::collections::btree_map::Entry as MapEntry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;
use trueroot_common::fsid::{self, Mounts};
use trueroot_common::{
    ArgKey, CatalogueEntry, FlagKey, InodeKey, UNIT_MAX, WEB_UNITS_MAX, WebUnitKey, interp, tags,
};

/// Where the daemon reads the catalogue; [`CatalogueFile::load`] falls back
/// to the shipped one when it is missing.
pub const DEFAULT_PATH: &str = "/etc/trueroot/catalogue.toml";

/// The catalogue compiled into the binary.
pub const SHIPPED: &str = include_str!("../assets/catalogue.toml");

/// How often a running daemon re-resolves the catalogue without a SIGHUP.
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Tags that relax policy for the tagged tree (FIM auto-accept). An entry
/// carrying one is only catalogued from root-controlled paths (see
/// [`trusted_path`]), never for a multicall binary, and never on btrfs or
/// bcachefs (see [`fsid::inode_key_is_unique`]). AGENT and PKG_INSTALL only
/// restrict, so they are not.
const TRUST_TAGS: u32 = tags::PKG_MANAGER;

/// Longest value each key type matches: its buffer minus two bytes. One is
/// the NUL; the other lets the kernel's fixed-size
/// `bpf_probe_read_user_str(buf, size, ..)` tell a fitting value from a
/// truncated one, since it returns `size` for both a value that exactly
/// fills `buf` and one it cut short. A return of `size` means "no match".
/// Flags are the exception: the kernel reads them into larger heads (64
/// bytes in the guard, 128 in the exec walk) and copies them into the key,
/// so their limit is `trueroot_common::FLAG_MAX` (48).
pub(crate) const ARG_MAX: usize = 128 - 2;
const FLAG_MAX: usize = trueroot_common::FLAG_MAX;
/// The gate token follows the 4-byte id inside `ArgKey.value`.
const GATE_MAX: usize = 128 - 4 - 2;

/// Most directories one `*` in a search path or script gives per home. Any
/// user can create version directories (`~/.nvm/versions/node/*`), and each
/// one costs a lookup per catalogued name on every refresh.
pub const GLOB_MAX: usize = 128;

/// Most directory entries the `*`s of one search path or script examine per
/// home, all their directories together. [`GLOB_MAX`] limits the result;
/// this limits the work, whatever a user puts in the directory.
pub const GLOB_SCAN_MAX: usize = 1024;

/// Longest time one refresh spends in one user's home. Following a chain of
/// long symlinks takes from a millisecond to a tenth of a second, so limits
/// on numbers alone would not do. An ordinary home takes milliseconds.
pub const HOME_TIME_MAX: Duration = Duration::from_secs(2);

/// Most `CATALOGUE_INODE` rows the files found through one user's home may
/// take, so that one user cannot fill the map for the others.
pub const HOME_ROWS_MAX: usize = 256;

/// Most messages in [`ResolvedCatalogue::rejected`] about single files found
/// through one user's home; each limit that is hit adds one of its own.
/// Every refresh compares them with the last ones.
pub const HOME_REJECTS_MAX: usize = 64;

/// Most `CATALOGUE_INODE` rows in all: half the map (`trueroot-ebpf`
/// `maps.rs`), because [`apply_diff`] adds the new rows before it removes
/// the old ones. A full map would fail every later refresh.
pub const INODE_ROWS_MAX: usize = 2048;

/// The shipped catalogue's `search_paths`, for a file that omits them.
fn default_search_paths() -> Vec<String> {
    [
        "/run/current-system/sw/bin",
        "/etc/profiles/per-user/*/bin",
        "/home/*/.local/bin",
        "/home/*/.npm-global/bin",
        "/home/*/.nix-profile/bin",
        "/home/*/.bun/bin",
        "/home/*/.opencode/bin",
        "/home/*/.nvm/versions/node/*/bin",
        "/home/*/.local/share/fnm/node-versions/*/installation/bin",
        "/home/*/.fnm/node-versions/*/installation/bin",
        "/home/*/.volta/tools/image/node/*/bin",
        "/home/*/.volta/tools/image/packages/*/bin",
        "/home/*/.volta/tools/image/packages/*/*/bin",
        "/home/*/.local/share/pnpm",
        "/home/*/.local/share/pnpm/bin",
        "/home/*/.local/share/mise/installs/node/*/bin",
        "/home/*/.asdf/installs/nodejs/*/bin",
        "/root/.local/bin",
        "/root/.npm-global/bin",
        "/root/.nix-profile/bin",
        "/root/.bun/bin",
        "/root/.opencode/bin",
        "/root/.nvm/versions/node/*/bin",
        "/root/.local/share/fnm/node-versions/*/installation/bin",
        "/root/.fnm/node-versions/*/installation/bin",
        "/root/.volta/tools/image/node/*/bin",
        "/root/.volta/tools/image/packages/*/bin",
        "/root/.volta/tools/image/packages/*/*/bin",
        "/root/.local/share/pnpm",
        "/root/.local/share/pnpm/bin",
        "/root/.local/share/mise/installs/node/*/bin",
        "/root/.asdf/installs/nodejs/*/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/usr/sbin",
    ]
    .map(String::from)
    .to_vec()
}

/// A tag a catalogue file may set. `AGENT_UNSAFE_LAUNCH`, `ORPHAN_OF` and
/// `WEB_SPAWN` are computed by the kernel and rejected here.
/// `WEB_RUNTIME` is a `tags` value only: as a `child_tags` value it would
/// make a runtime's children runtimes, so their own execs would never be
/// `WEB_SPAWN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Tag {
    Agent,
    PkgInstall,
    PkgManager,
    WebRuntime,
}

impl Tag {
    fn bits(tags: &[Tag]) -> u32 {
        tags.iter().fold(0, |acc, t| {
            acc | match t {
                Tag::Agent => tags::AGENT,
                Tag::PkgInstall => tags::PKG_INSTALL,
                Tag::PkgManager => tags::PKG_MANAGER,
                Tag::WebRuntime => tags::WEB_RUNTIME,
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterpClass {
    Node,
    Python,
    Npx,
    Pnpm,
}

impl InterpClass {
    pub fn class(self) -> u32 {
        match self {
            Self::Node => interp::NODE,
            Self::Python => interp::PYTHON,
            Self::Npx => interp::NPX,
            Self::Pnpm => interp::PNPM,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgvSpec {
    pub interp: InterpClass,
    pub value: String,
}

/// One `[[entry]]`. Its numeric catalogue id is its 1-based position in
/// the file (0 means "no entry"), so reordering the file renumbers ids.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntrySpec {
    pub id: String,
    /// Tags set on the process whose exec matched.
    #[serde(default)]
    pub tags: Vec<Tag>,
    /// Tags its children inherit (not the process itself).
    #[serde(default)]
    pub child_tags: Vec<Tag>,
    /// When non-empty, `child_tags` apply only if the first non-flag token
    /// of `argv[1..=3]` is one of these. Empty means always.
    #[serde(default)]
    pub child_tags_when: Vec<String>,
    /// File names looked up in every search path.
    #[serde(default)]
    pub exe: Vec<String>,
    /// Absolute paths (`*` components allowed), for scripts and for
    /// binaries outside the search paths.
    #[serde(default)]
    pub scripts: Vec<String>,
    #[serde(default)]
    pub argv: Vec<ArgvSpec>,
    #[serde(default)]
    pub unsafe_flags: Vec<String>,
    /// Exact `bprm->file` dentry names, matched wherever the file lives.
    #[serde(default)]
    pub basename: Vec<String>,
    /// systemd units (cgroup v2 leaf names) the entry's `exe` and `scripts`
    /// files are web runtimes in, and only there. Such an entry is
    /// `tags = ["WEB_RUNTIME"]` and nothing else (web-runtime slice 4).
    #[serde(default)]
    pub units: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterpreterSpec {
    pub class: InterpClass,
    pub exe: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueFile {
    /// Directories searched for `exe` names. A `*` component matches every
    /// non-hidden subdirectory; unreadable directories are skipped. A `*`
    /// after a `home` component matches a user's home, and a name found
    /// there must resolve inside that home or to a root-controlled file.
    #[serde(default = "default_search_paths")]
    pub search_paths: Vec<String>,
    #[serde(default, rename = "entry")]
    pub entries: Vec<EntrySpec>,
    #[serde(default, rename = "interpreter")]
    pub interpreters: Vec<InterpreterSpec>,
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogueError {
    #[error("reading {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("parsing catalogue: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid catalogue: {0}")]
    Invalid(String),
}

impl CatalogueFile {
    /// Parses and validates TOML text. Unknown keys are errors.
    pub fn parse(text: &str) -> Result<Self, CatalogueError> {
        let file: Self = toml::from_str(text)?;
        file.validate()?;
        Ok(file)
    }

    /// The catalogue compiled into the binary.
    pub fn shipped() -> Self {
        Self::parse(SHIPPED).expect("the shipped catalogue is valid (tests/catalogue.rs)")
    }

    /// Reads `path`. A missing file gives the shipped catalogue with
    /// `false`, so the caller can log it.
    pub fn load(path: &Path) -> Result<(Self, bool), CatalogueError> {
        match fs::read_to_string(path) {
            Ok(text) => Ok((Self::parse(&text)?, true)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((Self::shipped(), false)),
            Err(source) => Err(CatalogueError::Read {
                path: path.to_owned(),
                source,
            }),
        }
    }

    fn validate(&self) -> Result<(), CatalogueError> {
        let bad = |m: String| Err(CatalogueError::Invalid(m));
        for p in &self.search_paths {
            if !p.starts_with('/') {
                return bad(format!("search path {p:?} is not absolute"));
            }
        }
        let mut ids = BTreeSet::new();
        for e in &self.entries {
            if e.id.is_empty() {
                return bad("an entry has an empty id".into());
            }
            if !ids.insert(e.id.as_str()) {
                return bad(format!("duplicate entry id {:?}", e.id));
            }
            if e.child_tags.contains(&Tag::WebRuntime) {
                return bad(format!(
                    "{}: WEB_RUNTIME is a tags value, not a child_tags one",
                    e.id
                ));
            }
            if !e.child_tags_when.is_empty() && e.child_tags.is_empty() {
                return bad(format!("{}: child_tags_when without child_tags", e.id));
            }
            if (Tag::bits(&e.tags) | Tag::bits(&e.child_tags)) & TRUST_TAGS != 0
                && !(e.argv.is_empty() && e.basename.is_empty())
            {
                // Argv tokens and file names are chosen by whoever runs the
                // command, so they cannot carry a policy-relaxing tag.
                return bad(format!(
                    "{}: PKG_MANAGER entries may only match by exe or scripts",
                    e.id
                ));
            }
            for s in &e.scripts {
                if !s.starts_with('/') {
                    return bad(format!("{}: script {s:?} is not absolute", e.id));
                }
            }
            for n in e.exe.iter().chain(&e.basename) {
                check_name(&e.id, n)?;
            }
            if !e.units.is_empty() {
                check_unit_entry(e)?;
            }
        }
        for i in &self.interpreters {
            for n in &i.exe {
                check_name("interpreter", n)?;
            }
        }
        Ok(())
    }
}

/// A `units` entry: WEB_RUNTIME only, matched by its executable only, and
/// unit names a cgroup leaf can have and the kernel key holds.
fn check_unit_entry(e: &EntrySpec) -> Result<(), CatalogueError> {
    let bad = |m: String| Err(CatalogueError::Invalid(format!("{}: {m}", e.id)));
    if e.tags != [Tag::WebRuntime] || !e.child_tags.is_empty() {
        return bad("an entry with units must be tags = [\"WEB_RUNTIME\"] only".into());
    }
    if !(e.argv.is_empty()
        && e.basename.is_empty()
        && e.unsafe_flags.is_empty()
        && e.child_tags_when.is_empty())
    {
        return bad("an entry with units matches by exe or scripts only".into());
    }
    if e.exe.is_empty() && e.scripts.is_empty() {
        return bad("an entry with units names no exe or scripts".into());
    }
    for u in &e.units {
        if u.is_empty() || u.contains('/') || u.contains('\0') {
            return bad(format!("unit {u:?} is not a cgroup name"));
        }
        if u.len() > UNIT_MAX {
            return bad(format!("unit {u:?} is over {UNIT_MAX} bytes"));
        }
        if u == "user.slice" {
            return bad("unit \"user.slice\" never matches: user units are refused".into());
        }
    }
    Ok(())
}

/// The unit the kernel's `WEB_UNITS` lookup would see for a cgroup v2
/// path as `/proc/<pid>/cgroup` prints it after `0::`: the leaf name, when
/// the path has at most seven names (`ancestry::MAX_CGROUP_DEPTH` with
/// the root), none of them `user.slice` (any user can start a user unit
/// of any name), and the leaf fits the key (`UNIT_MAX`). The seed's half
/// of the rule; `ancestry::web_unit_trusted` is the kernel's.
pub fn cgroup_unit(path: &[u8]) -> Option<&[u8]> {
    const MAX_NAMES: usize = 7;
    let names: Vec<&[u8]> = path
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .collect();
    let leaf = *names.last()?;
    if names.len() > MAX_NAMES || names.iter().any(|n| *n == b"user.slice") {
        return None;
    }
    (leaf.len() <= UNIT_MAX).then_some(leaf)
}

fn check_name(owner: &str, n: &str) -> Result<(), CatalogueError> {
    if n.is_empty() || n == "." || n == ".." || n.contains('/') || n.contains('\0') {
        return Err(CatalogueError::Invalid(format!(
            "{owner}: {n:?} is not a plain file name"
        )));
    }
    Ok(())
}

/// The catalogue as kernel map rows, plus what could not be catalogued.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedCatalogue {
    /// `CATALOGUE_INODE`: each row with the canonical path it came from.
    pub inode: BTreeMap<InodeKey, (CatalogueEntry, PathBuf)>,
    /// `CATALOGUE_ARGV`: argv tokens, basenames and gate rows.
    pub argv: BTreeMap<ArgKey, CatalogueEntry>,
    /// `UNSAFE_FLAGS`.
    pub flags: BTreeSet<FlagKey>,
    /// `WEB_UNITS`: the executables of entries with `units`, per unit.
    pub web_units: BTreeMap<WebUnitKey, CatalogueEntry>,
    /// Values too long for their kernel key; they can never match.
    pub unmatchable: Vec<String>,
    /// Files found but not catalogued: a PKG_MANAGER candidate on a path a
    /// non-root user controls, or a file another entry already claimed.
    pub rejected: Vec<String>,
    /// Every entry by numeric id (index `id - 1`), with its file `id`.
    /// A gated entry's `child_tags` is 0; see [`Self::child_tags`].
    pub entries: Vec<(String, CatalogueEntry)>,
}

impl ResolvedCatalogue {
    /// The entry whose file `id` is `name`.
    pub fn entry(&self, name: &str) -> Option<CatalogueEntry> {
        self.entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, e)| *e)
    }

    /// The file `id` of numeric catalogue id `id`.
    pub fn name(&self, id: u32) -> Option<&str> {
        entry_name(&self.entries, id)
    }

    /// The child tags an exec matching `entry` with `argv` hands to its
    /// children: the entry's own `child_tags` (ungated entries) plus the
    /// gate row for the first non-flag token of `argv[1..=3]` (gated ones).
    /// The kernel must compute the same; `argv[0]` is the command as typed.
    pub fn child_tags(&self, entry: &CatalogueEntry, argv: &[&[u8]]) -> u32 {
        let gated = gate_token(argv)
            .and_then(|t| gate_key(entry.id, t))
            .and_then(|k| self.argv.get(&k))
            .map_or(0, |e| e.child_tags);
        entry.child_tags | gated
    }
}

fn entry_name(entries: &[(String, CatalogueEntry)], id: u32) -> Option<&str> {
    let idx = usize::try_from(id).ok()?.checked_sub(1)?;
    entries.get(idx).map(|(n, _)| n.as_str())
}

/// Keys only, as read back from the kernel maps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogueKeys {
    pub inode: BTreeSet<InodeKey>,
    pub argv: BTreeSet<ArgKey>,
    pub flags: BTreeSet<FlagKey>,
    pub web_units: BTreeSet<WebUnitKey>,
}

/// Rows to insert or overwrite.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogueChanges {
    pub inode: BTreeMap<InodeKey, CatalogueEntry>,
    pub argv: BTreeMap<ArgKey, CatalogueEntry>,
    pub flags: BTreeSet<FlagKey>,
    pub web_units: BTreeMap<WebUnitKey, CatalogueEntry>,
}

/// `add` holds new and changed rows; `remove` holds keys absent from the
/// new catalogue. A changed row is only in `add`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogueDiff {
    pub add: CatalogueChanges,
    pub remove: CatalogueKeys,
}

impl CatalogueDiff {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The four catalogue maps. The daemon's implementation writes the pinned
/// BPF maps (a `put` is an upsert; a `remove` of a missing key must
/// succeed); tests use a recording fake.
pub trait CatalogueMaps {
    fn put_inode(&mut self, key: &InodeKey, value: &CatalogueEntry) -> io::Result<()>;
    fn put_argv(&mut self, key: &ArgKey, value: &CatalogueEntry) -> io::Result<()>;
    fn put_flag(&mut self, key: &FlagKey) -> io::Result<()>;
    fn remove_inode(&mut self, key: &InodeKey) -> io::Result<()>;
    fn remove_argv(&mut self, key: &ArgKey) -> io::Result<()>;
    fn remove_flag(&mut self, key: &FlagKey) -> io::Result<()>;
    fn put_web_unit(&mut self, key: &WebUnitKey, value: &CatalogueEntry) -> io::Result<()>;
    fn remove_web_unit(&mut self, key: &WebUnitKey) -> io::Result<()>;
    /// Every key currently in the maps, for a full resync.
    fn keys(&self) -> io::Result<CatalogueKeys>;
}

// ---------------------------------------------------------------------------
// Keys

fn fill<const N: usize>(dst: &mut [u8; N], src: &[u8], max: usize) -> Option<()> {
    if src.is_empty() || src.len() > max || src.contains(&0) {
        return None;
    }
    dst[..src.len()].copy_from_slice(src);
    Some(())
}

/// The `CATALOGUE_ARGV` key for `value` under interpreter `class`, or
/// `None` if it is empty, holds a NUL or exceeds 126 bytes.
pub fn arg_key(class: u32, value: impl AsRef<[u8]>) -> Option<ArgKey> {
    let mut k = ArgKey {
        interp_class: class,
        _pad: 0,
        value: [0; 128],
    };
    fill(&mut k.value, value.as_ref(), ARG_MAX)?;
    Some(k)
}

/// The `CATALOGUE_ARGV` key for an exact `bprm->file` dentry name.
pub fn basename_key(name: impl AsRef<[u8]>) -> Option<ArgKey> {
    arg_key(interp::BASENAME, name)
}

/// The `CATALOGUE_ARGV` gate key: `id` in native byte order, then `token`
/// (at most 122 bytes).
pub fn gate_key(id: u32, token: impl AsRef<[u8]>) -> Option<ArgKey> {
    let token = token.as_ref();
    let mut k = ArgKey {
        interp_class: interp::GATE,
        _pad: 0,
        value: [0; 128],
    };
    k.value[..4].copy_from_slice(&id.to_ne_bytes());
    let mut rest = [0u8; 124];
    fill(&mut rest, token, GATE_MAX)?;
    k.value[4..].copy_from_slice(&rest);
    Some(k)
}

/// The `UNSAFE_FLAGS` key for `flag` on entry `id` (at most 48 bytes).
pub fn flag_key(id: u32, flag: impl AsRef<[u8]>) -> Option<FlagKey> {
    let mut k = FlagKey {
        catalogue_id: id,
        _pad: 0,
        value: [0; trueroot_common::FLAG_BUF],
    };
    fill(&mut k.value, flag.as_ref(), FLAG_MAX)?;
    Some(k)
}

// ---------------------------------------------------------------------------
// Argv matching (the userspace reference for the kernel matcher)

fn is_flag(t: &[u8]) -> bool {
    t.first() == Some(&b'-')
}

/// The token an interpreter exec is looked up by in `CATALOGUE_ARGV`.
///
/// `argv[0]` is the command as typed (for a shebang launch, the script).
/// Only `argv[1..=4]` is scanned, and tokens starting with `-` are skipped:
/// - `NODE` (node, bun, deno): the first remaining token, skipping `run`
///   (`deno run`, `bun run`);
/// - `PYTHON`: the token after `-m`, else the first remaining token;
/// - `NPX`: the first remaining token, npm `@version` stripped;
/// - `PNPM`: the first remaining token must be `dlx`; the next one, npm
///   `@version` stripped.
///
/// Returns `None` for any other class, when no token is found, and for a
/// token whose *raw* argv string (before any `@version` is stripped) is
/// over 126 bytes: the kernel's 128-byte read of it returns 128, which it
/// must treat as truncated and unmatchable.
pub fn argv_token(class: u32, argv: &[&[u8]]) -> Option<Vec<u8>> {
    let window = argv.get(1..argv.len().min(5))?;
    let mut it = window.iter().copied();
    let fits = |t: &[u8]| t.len() <= ARG_MAX;
    let tok = match class {
        interp::NODE => it.find(|t| !is_flag(t) && *t != b"run")?,
        interp::NPX => strip_npm_version(it.find(|t| !is_flag(t)).filter(|t| fits(t))?),
        interp::PNPM => {
            if it.find(|t| !is_flag(t))? != b"dlx" {
                return None;
            }
            strip_npm_version(it.find(|t| !is_flag(t)).filter(|t| fits(t))?)
        }
        interp::PYTHON => loop {
            let t = it.next()?;
            if t == b"-m" {
                break it.next()?;
            }
            if !is_flag(t) {
                break t;
            }
        },
        _ => return None,
    };
    (!tok.is_empty() && tok.len() <= ARG_MAX).then(|| tok.to_vec())
}

/// `@scope/pkg@1.2` → `@scope/pkg`, `pkg@2` → `pkg`: cut at the second `@`
/// when the token starts with `@`, else at the first.
fn strip_npm_version(t: &[u8]) -> &[u8] {
    let from = usize::from(t.first() == Some(&b'@'));
    match t[from..].iter().position(|&b| b == b'@') {
        Some(i) => &t[..from + i],
        None => t,
    }
}

/// The token a `child_tags_when` gate compares: the first token of
/// `argv[1..=3]` that does not start with `-`.
pub fn gate_token<'a>(argv: &[&'a [u8]]) -> Option<&'a [u8]> {
    argv.get(1..argv.len().min(4))?
        .iter()
        .copied()
        .find(|t| !is_flag(t))
}

// ---------------------------------------------------------------------------
// Resolution

/// Filesystem time spent per user's home in one [`resolve`].
#[derive(Default)]
struct HomeTime(BTreeMap<PathBuf, Duration>);

impl HomeTime {
    /// Runs `f`, which reads files in `home`, or returns `None` when that
    /// home has used up [`HOME_TIME_MAX`]. Passing it is reported once.
    /// Paths outside homes (`None`) are root's and have no limit.
    fn run<T>(
        &mut self,
        home: Option<&Path>,
        rejected: &mut Vec<String>,
        f: impl FnOnce() -> T,
    ) -> Option<T> {
        let Some(home) = home else { return Some(f()) };
        let before = self.0.get(home).copied().unwrap_or_default();
        if before > HOME_TIME_MAX {
            return None;
        }
        let started = Instant::now();
        let out = f();
        let spent = before + started.elapsed();
        if spent > HOME_TIME_MAX {
            rejected.push(format!(
                "{}: searching this home took over {} s; the rest is not searched",
                home.display(),
                HOME_TIME_MAX.as_secs()
            ));
        }
        self.0.insert(home.to_owned(), spent);
        Some(out)
    }
}

/// Expands a search path or script pattern. A `*` component matches every
/// subdirectory (following symlinks) whose name does not start with `.`;
/// a directory that cannot be listed contributes nothing.
///
/// A `*` right after a `home` component (`/home/*/.local/bin`) matches a
/// user's home, and each result carries that home: [`resolve`] drops a file
/// found there that resolves outside it unless the target is root-controlled.
/// A later `*` gives at most [`GLOB_MAX`] directories per home, and all of
/// them together read at most [`GLOB_SCAN_MAX`] entries per home; a cut is
/// added to `rejected`.
fn expand(
    pattern: &str,
    time: &mut HomeTime,
    rejected: &mut Vec<String>,
) -> Vec<(PathBuf, Option<PathBuf>)> {
    let mut out = vec![(PathBuf::from("/"), None)];
    let mut prev = "";
    // Entries read per home; one past the limit once the cut is reported.
    let mut scanned: BTreeMap<Option<PathBuf>, usize> = BTreeMap::new();
    for comp in pattern.split('/').filter(|c| !c.is_empty()) {
        if comp != "*" {
            out.iter_mut().for_each(|(p, _)| p.push(comp));
            prev = comp;
            continue;
        }
        let mut next = Vec::new();
        // One directory per user, created by root: not capped.
        let users = matches!(prev, "home" | "per-user");
        let mut given: BTreeMap<&Option<PathBuf>, usize> = BTreeMap::new();
        for (base, home) in &out {
            let scanned = scanned.entry(home.clone()).or_default();
            if *scanned > GLOB_SCAN_MAX {
                continue;
            }
            let rd = match time.run(home.as_deref(), rejected, || fs::read_dir(base)) {
                None => continue,
                Some(Ok(rd)) => rd,
                Some(Err(e)) => {
                    log::debug!("catalogue: skipping {base:?}: {e}");
                    continue;
                }
            };
            // The limit applies before the stat in `is_dir` and the sort.
            let left = if users {
                usize::MAX
            } else {
                GLOB_SCAN_MAX - *scanned
            };
            let mut read: Vec<_> = rd.take(left.saturating_add(1)).collect();
            if !users {
                *scanned += read.len();
            }
            if read.len() > left {
                read.truncate(left);
                rejected.push(format!(
                    "{pattern}: more than {GLOB_SCAN_MAX} entries at {}; the rest are not searched",
                    base.display()
                ));
            }
            let mut names: Vec<_> = read
                .into_iter()
                .filter_map(Result::ok)
                .filter(|d| !d.file_name().as_bytes().starts_with(b"."))
                .map(|d| d.path())
                .filter(|p| time.run(home.as_deref(), rejected, || p.is_dir()) == Some(true))
                .collect();
            names.sort();
            if !users {
                let n = given.entry(home).or_default();
                let before = *n;
                *n += names.len();
                names.truncate(GLOB_MAX.saturating_sub(before));
                if before <= GLOB_MAX && *n > GLOB_MAX {
                    rejected.push(format!(
                        "{pattern}: more than {GLOB_MAX} directories at {}; the rest are not searched",
                        base.display()
                    ));
                }
            }
            next.extend(names.into_iter().map(|p| {
                let home = if prev == "home" {
                    Some(p.clone())
                } else {
                    home.clone()
                };
                (p, home)
            }));
        }
        out = next;
        prev = comp;
    }
    out
}

/// True when no unprivileged user can change what `path` names: `path`
/// and each ancestor are root-owned, checked without following the final
/// component of each (so a symlink must itself be root-owned); a directory
/// is not group/other-writable unless sticky, and a file is not
/// group/other-writable.
///
/// [`resolve`] requires this of both the lookup path and the canonical
/// target before cataloguing a PKG_MANAGER file. The lookup-path check is
/// what rejects `~/.nix-profile/bin/dpkg`: its target is a root-owned
/// store path, but any user can put a store path in their own profile.
pub fn trusted_path(path: &Path) -> bool {
    path.ancestors().all(|p| {
        let Ok(md) = fs::symlink_metadata(p) else {
            return false;
        };
        let mode = md.permissions().mode();
        let ft = md.file_type();
        md.uid() == 0
            && (ft.is_symlink() || mode & 0o022 == 0 || (ft.is_dir() && mode & libc::S_ISVTX != 0))
    })
}

/// True for root's home and everything in it. Its files pass
/// [`trusted_path`], but no system package manager lives there, and an
/// `npm install -g` run by root can put a file named `dpkg` in it, so
/// [`resolve`] never grants PKG_MANAGER there.
pub fn in_root_home(path: &Path) -> bool {
    path.starts_with("/root")
}

/// One file lookup: a name in a search path (or a `scripts` path) and the
/// file it resolves to.
struct Lookup {
    owner: String,
    path: PathBuf,
    canon: PathBuf,
    entry: CatalogueEntry,
    /// The entry carries a [`TRUST_TAGS`] tag.
    trust: bool,
    /// `path` and `canon` are both [`trusted_path`]: no unprivileged user
    /// chose this file.
    rooted: bool,
    /// The user's home the file was found through.
    home: Option<PathBuf>,
    /// The entry's `units`: the file gets `WEB_UNITS` rows instead of a
    /// `CATALOGUE_INODE` row.
    units: Vec<String>,
}

struct Resolver<'a> {
    mounts: &'a Mounts,
    out: ResolvedCatalogue,
    /// Rows a rooted lookup created. An unrooted lookup never changes them.
    rooted: BTreeSet<InodeKey>,
    /// Rows made per home, against [`HOME_ROWS_MAX`].
    home_rows: BTreeMap<PathBuf, usize>,
    time: HomeTime,
    /// Messages per home, against [`HOME_REJECTS_MAX`].
    home_rejects: BTreeMap<PathBuf, usize>,
    /// [`INODE_ROWS_MAX`] was reached and reported.
    full: bool,
}

impl Resolver<'_> {
    /// Canonicalises `path` (following symlinks). `None` when it does not
    /// resolve, or when it was found in `home` but resolves outside it to a
    /// file that is not root-controlled (recorded in `rejected`): a user's
    /// own binaries may be tagged, another user's may not.
    fn lookup(
        &mut self,
        owner: &str,
        path: PathBuf,
        home: Option<&Path>,
        entry: CatalogueEntry,
        trust: bool,
    ) -> Option<Lookup> {
        let (time, rejected) = (&mut self.time, &mut self.out.rejected);
        let found = time.run(home, rejected, || {
            // Most names are absent from most directories. One lstat finds
            // that out; canonicalize would read every parent first.
            fs::symlink_metadata(&path)?;
            let canon = fs::canonicalize(&path)?;
            let canon_trusted = trusted_path(&canon);
            let rooted = canon_trusted && trusted_path(&path);
            Ok::<_, io::Error>((canon, canon_trusted, rooted))
        })?;
        let (canon, canon_trusted, rooted) = match found {
            Ok(f) => f,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    log::debug!("catalogue: {path:?}: {e}");
                }
                return None;
            }
        };
        if let Some(home) = home
            && !canon_trusted
            && !fs::canonicalize(home).is_ok_and(|h| canon.starts_with(h))
        {
            let msg = format!(
                "{owner}: {} -> {} resolves outside {} to a file that is not \
                 root-controlled; skipped",
                path.display(),
                canon.display(),
                home.display()
            );
            self.reject(Some(home), msg);
            return None;
        }
        Some(Lookup {
            owner: owner.to_owned(),
            path,
            canon,
            entry,
            trust,
            rooted,
            home: home.map(Path::to_owned),
            units: Vec::new(),
        })
    }

    /// Catalogues `l`'s file, merging with a row already there. Rooted
    /// lookups must all be added before any unrooted one.
    fn add_file(&mut self, l: &Lookup) {
        let (owner, lookup, canon, entry) = (&l.owner, &l.path, &l.canon, l.entry);
        if l.trust && !l.rooted {
            let msg = format!(
                "{owner}: {} -> {} is on a path a non-root user controls; \
                 PKG_MANAGER is only granted to root-controlled files",
                lookup.display(),
                canon.display()
            );
            self.reject(l.home.as_deref(), msg);
            return;
        }
        if !l.units.is_empty() && !l.rooted {
            // A runtime's own exec is not WEB_SPAWN, so a user's link to a
            // shell would hide that shell inside the unit.
            let msg = format!(
                "{owner}: {} -> {} is on a path a non-root user controls; an entry \
                 with units only takes root-controlled files",
                lookup.display(),
                canon.display()
            );
            self.reject(l.home.as_deref(), msg);
            return;
        }
        if l.trust && (in_root_home(lookup) || in_root_home(canon)) {
            let msg = format!(
                "{owner}: {} -> {} is in root's home; PKG_MANAGER is only granted \
                 to system files",
                lookup.display(),
                canon.display()
            );
            self.reject(l.home.as_deref(), msg);
            return;
        }
        if l.trust && canon.file_name() != lookup.file_name() {
            // A multicall binary (`nix-daemon -> nix`) shares one inode
            // with every sibling command, so the trust would reach them all.
            let msg = format!(
                "{owner}: {} -> {} looks like a multicall binary; PKG_MANAGER \
                 would reach every command sharing its inode",
                lookup.display(),
                canon.display()
            );
            self.reject(l.home.as_deref(), msg);
            return;
        }
        if l.trust {
            // On btrfs/bcachefs a user can mint a file whose (s_dev, ino)
            // equals this one's, so the key cannot carry a grant.
            match fsid::fs_magic(canon) {
                Ok(m) if fsid::inode_key_is_unique(m) => {}
                Ok(m) => {
                    let msg = format!(
                        "{owner}: {} is on a filesystem (f_type {m:#x}, btrfs or bcachefs) \
                         whose inode numbers repeat across subvolumes under one device; \
                         PKG_MANAGER needs a unique (device, inode) key",
                        canon.display()
                    );
                    self.reject(l.home.as_deref(), msg);
                    return;
                }
                Err(e) => {
                    log::warn!("catalogue: statfs {canon:?}: {e}");
                    return;
                }
            }
        }
        let key = match fsid::statx(canon, libc::AT_SYMLINK_NOFOLLOW) {
            Ok(stx) if u32::from(stx.stx_mode) & libc::S_IFMT == libc::S_IFREG => {
                match self.mounts.key(&stx) {
                    Ok(key) => key,
                    Err(e) => {
                        log::warn!("catalogue: {canon:?}: {e}");
                        return;
                    }
                }
            }
            Ok(_) => return,
            Err(e) => {
                log::debug!("catalogue: {canon:?}: {e}");
                return;
            }
        };
        if !l.units.is_empty() {
            self.add_units(l, key);
            return;
        }
        if !self.out.inode.contains_key(&key) && !self.has_room(l) {
            return;
        }
        match self.out.inode.entry(key) {
            MapEntry::Vacant(v) => {
                v.insert((entry, canon.clone()));
                if l.rooted {
                    self.rooted.insert(key);
                }
            }
            MapEntry::Occupied(mut o) => {
                let (cur, cur_path) = o.get_mut();
                let same = if entry.id == 0 {
                    cur.interp_class == entry.interp_class
                } else {
                    cur.id == entry.id
                };
                if same {
                    return;
                }
                // A user's symlink must not retag a file a root-controlled
                // lookup claimed: that would strip PKG_MANAGER from dpkg or
                // give every user's python an interpreter class.
                let protected = !l.rooted && self.rooted.contains(&key);
                if !protected && entry.id == 0 && cur.interp_class == 0 {
                    // An interpreter class on a file an entry claimed
                    // (pnpm is both); entries are resolved first.
                    cur.interp_class = entry.interp_class;
                    return;
                }
                let cur_name = entry_name(&self.out.entries, cur.id).unwrap_or("interpreter");
                let msg = if protected {
                    format!(
                        "{owner}: {} -> {} is on a path a non-root user controls and \
                         names {cur_name}'s root-controlled file; keeping {cur_name}",
                        lookup.display(),
                        canon.display()
                    )
                } else {
                    format!(
                        "{owner}: {} is the same file as {cur_name}'s {}; keeping {cur_name}",
                        canon.display(),
                        cur_path.display()
                    )
                };
                self.reject(l.home.as_deref(), msg);
            }
        }
    }

    /// Reports a file that was found but not catalogued, at most
    /// [`HOME_REJECTS_MAX`] times per home.
    fn reject(&mut self, home: Option<&Path>, msg: String) {
        if let Some(home) = home {
            let n = self.home_rejects.entry(home.to_owned()).or_default();
            *n += 1;
            if *n > HOME_REJECTS_MAX {
                return;
            }
        }
        self.out.rejected.push(msg);
    }

    /// Counts one more `CATALOGUE_INODE` row for `l`, or reports (once per
    /// home, once in all) that there is no room for it.
    fn has_room(&mut self, l: &Lookup) -> bool {
        if self.out.inode.len() >= INODE_ROWS_MAX {
            if !self.full {
                self.full = true;
                self.out.rejected.push(format!(
                    "CATALOGUE_INODE: {INODE_ROWS_MAX} files are catalogued; the rest are left out"
                ));
            }
            return false;
        }
        let Some(home) = &l.home else { return true };
        let n = self.home_rows.entry(home.clone()).or_default();
        *n += 1;
        if *n == HOME_ROWS_MAX + 1 {
            self.out.rejected.push(format!(
                "{}: {HOME_ROWS_MAX} files are catalogued from this home; the rest are left out",
                home.display()
            ));
        }
        *n <= HOME_ROWS_MAX
    }

    /// One `WEB_UNITS` row per unit of `l`'s entry for the file `key`.
    /// Rows past [`WEB_UNITS_MAX`] are reported once and left out.
    fn add_units(&mut self, l: &Lookup, key: InodeKey) {
        for u in &l.units {
            // Validated: every unit fits the key.
            let Some(k) = WebUnitKey::new(key, u) else {
                continue;
            };
            if !self.out.web_units.contains_key(&k) && self.out.web_units.len() >= WEB_UNITS_MAX {
                let msg = format!(
                    "{}: WEB_UNITS holds {WEB_UNITS_MAX} (exe, unit) rows; the rest are left out",
                    l.owner
                );
                if !self.out.rejected.contains(&msg) {
                    self.out.rejected.push(msg);
                }
                return;
            }
            match self.out.web_units.entry(k) {
                MapEntry::Vacant(v) => {
                    v.insert(l.entry);
                }
                MapEntry::Occupied(o) if o.get().id != l.entry.id => {
                    let cur = entry_name(&self.out.entries, o.get().id).unwrap_or("?");
                    self.out.rejected.push(format!(
                        "{}: {} in unit {u:?} is already {cur}'s; keeping {cur}",
                        l.owner,
                        l.canon.display()
                    ));
                }
                MapEntry::Occupied(_) => {}
            }
        }
    }

    fn add_argv(&mut self, owner: &str, key: Option<ArgKey>, entry: CatalogueEntry, what: String) {
        let Some(key) = key else {
            self.out.unmatchable.push(format!(
                "{owner}: {what} cannot be matched (empty, contains NUL, or too long for the kernel key)"
            ));
            return;
        };
        match self.out.argv.entry(key) {
            MapEntry::Vacant(v) => {
                v.insert(entry);
            }
            MapEntry::Occupied(o) if o.get().id != entry.id => {
                let cur = entry_name(&self.out.entries, o.get().id).unwrap_or("?");
                self.out
                    .rejected
                    .push(format!("{owner}: {what} is already {cur}'s; keeping {cur}"));
            }
            MapEntry::Occupied(_) => {}
        }
    }
}

/// Resolves `file` against the filesystem: every `exe` name in every
/// search path and every `scripts` path, canonicalised (symlinks followed
/// to the file the kernel will see as `bprm->file`), keyed by kernel
/// `s_dev` and inode. Missing files are skipped silently.
///
/// Fails only when the mount table cannot be read: without it no file can
/// be keyed, and an empty catalogue applied as a diff would remove every
/// inode row from the kernel.
pub fn resolve(file: &CatalogueFile) -> io::Result<ResolvedCatalogue> {
    let mounts = Mounts::read()?;
    let mut seen = BTreeSet::new();
    let mut cut = Vec::new();
    let mut time = HomeTime::default();
    let mut dirs: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    for pattern in &file.search_paths {
        for (d, home) in expand(pattern, &mut time, &mut cut) {
            if time.run(home.as_deref(), &mut cut, || d.is_dir()) == Some(true)
                && seen.insert(d.clone())
            {
                dirs.push((d, home));
            }
        }
    }
    let mut r = Resolver {
        mounts: &mounts,
        out: ResolvedCatalogue {
            rejected: cut,
            ..ResolvedCatalogue::default()
        },
        rooted: BTreeSet::new(),
        home_rows: BTreeMap::new(),
        time,
        home_rejects: BTreeMap::new(),
        full: false,
    };
    let mut lookups = Vec::new();

    for (idx, e) in file.entries.iter().enumerate() {
        let id = u32::try_from(idx + 1).expect("fewer than 2^32 entries");
        let child = Tag::bits(&e.child_tags);
        let base = CatalogueEntry {
            id,
            self_tags: Tag::bits(&e.tags),
            child_tags: if e.child_tags_when.is_empty() {
                child
            } else {
                0
            },
            interp_class: interp::NONE,
        };
        r.out.entries.push((e.id.clone(), base));
    }

    for (e, &(_, base)) in file.entries.iter().zip(&r.out.entries.clone()) {
        let trust = (base.self_tags | Tag::bits(&e.child_tags)) & TRUST_TAGS != 0;
        let from = lookups.len();
        for name in &e.exe {
            for (d, home) in &dirs {
                lookups.extend(r.lookup(&e.id, d.join(name), home.as_deref(), base, trust));
            }
        }
        for pattern in &e.scripts {
            for (p, home) in expand(pattern, &mut r.time, &mut r.out.rejected) {
                lookups.extend(r.lookup(&e.id, p, home.as_deref(), base, trust));
            }
        }
        for l in &mut lookups[from..] {
            l.units.clone_from(&e.units);
        }
        for a in &e.argv {
            let key = arg_key(a.interp.class(), &a.value);
            r.add_argv(&e.id, key, base, format!("argv value {:?}", a.value));
        }
        for b in &e.basename {
            r.add_argv(&e.id, basename_key(b), base, format!("basename {b:?}"));
        }
        let gate_row = CatalogueEntry {
            child_tags: Tag::bits(&e.child_tags),
            self_tags: 0,
            ..base
        };
        for g in &e.child_tags_when {
            r.add_argv(&e.id, gate_key(base.id, g), gate_row, format!("gate {g:?}"));
        }
        for f in &e.unsafe_flags {
            match flag_key(base.id, f) {
                Some(k) => {
                    r.out.flags.insert(k);
                }
                None => r.out.unmatchable.push(format!(
                    "{}: unsafe flag {f:?} cannot be matched (empty, contains NUL, or over {FLAG_MAX} bytes)",
                    e.id
                )),
            }
        }
    }

    for i in &file.interpreters {
        let row = CatalogueEntry {
            id: 0,
            self_tags: 0,
            child_tags: 0,
            interp_class: i.class.class(),
        };
        for name in &i.exe {
            for (d, home) in &dirs {
                let path = d.join(name);
                lookups.extend(r.lookup("interpreter", path, home.as_deref(), row, false));
            }
        }
    }

    // Two phases: every root-controlled lookup first, so a user's symlink
    // (resolved earlier only because of file order) cannot claim a file
    // first and push the root-controlled entry out.
    let (rooted, user): (Vec<_>, Vec<_>) = lookups.into_iter().partition(|l| l.rooted);
    for l in rooted.iter().chain(&user) {
        r.add_file(l);
    }
    // Users choose these file names, and the messages go to the log.
    for m in &mut r.out.rejected {
        *m = m.replace(char::is_control, "?");
    }
    Ok(r.out)
}

// ---------------------------------------------------------------------------
// Diff and apply

/// Rows in `new` that are absent from or different in `old` go to `add`;
/// keys in `old` absent from `new` go to `remove`.
pub fn diff(old: &ResolvedCatalogue, new: &ResolvedCatalogue) -> CatalogueDiff {
    let mut d = CatalogueDiff::default();
    for (k, (e, _)) in &new.inode {
        if old.inode.get(k).map(|(o, _)| o) != Some(e) {
            d.add.inode.insert(*k, *e);
        }
    }
    for (k, e) in &new.argv {
        if old.argv.get(k) != Some(e) {
            d.add.argv.insert(*k, *e);
        }
    }
    d.add.flags = new.flags.difference(&old.flags).copied().collect();
    for (k, e) in &new.web_units {
        if old.web_units.get(k) != Some(e) {
            d.add.web_units.insert(*k, *e);
        }
    }
    let old_keys = CatalogueKeys {
        inode: old.inode.keys().copied().collect(),
        argv: old.argv.keys().copied().collect(),
        flags: old.flags.clone(),
        web_units: old.web_units.keys().copied().collect(),
    };
    d.remove = stale(&old_keys, new);
    d
}

/// A diff that rewrites every row of `new` and removes every key in
/// `existing` (read from the kernel) that `new` lacks. Used at start, when
/// a previous daemon's rows are still pinned, and after a failed apply.
pub fn full_diff(existing: &CatalogueKeys, new: &ResolvedCatalogue) -> CatalogueDiff {
    CatalogueDiff {
        add: CatalogueChanges {
            inode: new.inode.iter().map(|(k, (e, _))| (*k, *e)).collect(),
            argv: new.argv.clone(),
            flags: new.flags.clone(),
            web_units: new.web_units.clone(),
        },
        remove: stale(existing, new),
    }
}

fn stale(existing: &CatalogueKeys, new: &ResolvedCatalogue) -> CatalogueKeys {
    CatalogueKeys {
        inode: existing
            .inode
            .iter()
            .filter(|k| !new.inode.contains_key(k))
            .copied()
            .collect(),
        argv: existing
            .argv
            .iter()
            .filter(|k| !new.argv.contains_key(k))
            .copied()
            .collect(),
        flags: existing.flags.difference(&new.flags).copied().collect(),
        web_units: existing
            .web_units
            .iter()
            .filter(|k| !new.web_units.contains_key(k))
            .copied()
            .collect(),
    }
}

/// Writes `d` to `maps`: every add first, then every remove, so a file
/// replaced on disk is catalogued under its new inode before its old inode
/// is dropped. Stops at the first error (before any remove if an add
/// failed: stale rows over-tag, missing rows would under-tag).
pub fn apply_diff(maps: &mut dyn CatalogueMaps, d: &CatalogueDiff) -> io::Result<()> {
    for (k, e) in &d.add.inode {
        maps.put_inode(k, e)?;
    }
    for (k, e) in &d.add.argv {
        maps.put_argv(k, e)?;
    }
    for k in &d.add.flags {
        maps.put_flag(k)?;
    }
    for (k, e) in &d.add.web_units {
        maps.put_web_unit(k, e)?;
    }
    for k in &d.remove.inode {
        maps.remove_inode(k)?;
    }
    for k in &d.remove.argv {
        maps.remove_argv(k)?;
    }
    for k in &d.remove.flags {
        maps.remove_flag(k)?;
    }
    for k in &d.remove.web_units {
        maps.remove_web_unit(k)?;
    }
    Ok(())
}

/// Owns the catalogue the kernel holds and runs resolve → diff → apply.
///
/// The first refresh, and the first after a failed apply, is a full resync
/// against the keys read back from the maps, so rows left by a previous
/// daemon (the maps are pinned) or by a half-applied diff are removed.
#[derive(Debug, Default)]
pub struct Refresher {
    current: ResolvedCatalogue,
    resync: bool,
    last: Option<Instant>,
}

impl Refresher {
    pub fn new() -> Self {
        Self {
            resync: true,
            ..Self::default()
        }
    }

    /// True at start, after a failed apply, and [`REFRESH_INTERVAL`] after
    /// the last refresh. A SIGHUP refreshes regardless.
    pub fn due(&self, now: Instant) -> bool {
        self.resync
            || self
                .last
                .is_none_or(|t| now.saturating_duration_since(t) >= REFRESH_INTERVAL)
    }

    /// The catalogue last applied successfully.
    pub fn current(&self) -> &ResolvedCatalogue {
        &self.current
    }

    /// Resolves `file`, applies the difference to `maps` and, on success,
    /// makes it current. If resolution fails, `maps` and the current
    /// catalogue are untouched and the refresh stays due. If the apply
    /// fails, nothing is committed and the next refresh is a full resync.
    pub fn refresh(
        &mut self,
        file: &CatalogueFile,
        maps: &mut dyn CatalogueMaps,
        now: Instant,
    ) -> io::Result<&ResolvedCatalogue> {
        self.refresh_with(resolve(file), maps, now)
    }

    /// [`Self::refresh`] with the resolution already done.
    pub fn refresh_with(
        &mut self,
        new: io::Result<ResolvedCatalogue>,
        maps: &mut dyn CatalogueMaps,
        now: Instant,
    ) -> io::Result<&ResolvedCatalogue> {
        let new = new?;
        self.last = Some(now);
        let d = if self.resync {
            match maps.keys() {
                Ok(existing) => full_diff(&existing, &new),
                Err(e) => {
                    self.resync = true;
                    return Err(e);
                }
            }
        } else {
            diff(&self.current, &new)
        };
        if let Err(e) = apply_diff(maps, &d) {
            self.resync = true;
            return Err(e);
        }
        for msg in new.unmatchable.iter().chain(&new.rejected) {
            if !self.current.unmatchable.contains(msg) && !self.current.rejected.contains(msg) {
                log::warn!("catalogue: {msg}");
            }
        }
        self.resync = false;
        self.current = new;
        Ok(&self.current)
    }
}
