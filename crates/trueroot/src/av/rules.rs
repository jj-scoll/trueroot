//! The rule store: `sigs_dir` holds the rule files an operator imported and
//! a manifest naming each one's licence, origin and hash. trueroot's own
//! rules are compiled into the binary and always loaded first. Third-party
//! rule sets are never bundled.
//!
//! A rule file is only ever opened by a name this module validated, inside
//! the store directory.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, Write};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::engine::Engine;
use crate::config::Config;
use crate::procfs::Procfs;
use crate::secure;

/// The namespace of the rules compiled into the binary.
pub const BUNDLED_NAMESPACE: &str = "trueroot";

/// trueroot's own rules, each byte XORed with [`BUNDLED_XOR`] by `build.rs`,
/// so the binary does not hold rule text that a scanner (this one included)
/// would match.
static BUNDLED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/av_rules.bin"));
/// Must match `build.rs`.
const BUNDLED_XOR: u8 = 0xa5;

/// Largest rule file accepted.
const MAX_RULE_BYTES: u64 = 64 << 20;
const MANIFEST: &str = "manifest.json";
const STAGING: &str = "staging";
/// Held by the one process that may change the store.
const LOCK: &str = ".lock";
/// How long a `sigs` command waits for the one before it, which compiles its
/// rules under the lock.
const LOCK_WAIT: Duration = Duration::from_secs(30);
/// How long a worker's start waits for a `sigs` command that may be half-way.
const SETTLE_WAIT: Duration = Duration::from_secs(2);

/// The encoded bundled rules, as they sit in the binary.
pub fn bundled_encoded() -> &'static [u8] {
    BUNDLED
}

/// The bundled rules' text.
pub fn bundled_text() -> String {
    let bytes: Vec<u8> = BUNDLED.iter().map(|b| b ^ BUNDLED_XOR).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// One imported rule file. `name` is its file stem and its YARA namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub name: String,
    pub license: String,
    /// Where the operator imported it from.
    pub origin: String,
    pub sha256: String,
    pub imported_at: Timestamp,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Rises by one with every change to the rule set.
    pub epoch: u64,
    pub sources: Vec<Source>,
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("{0}")]
    Io(#[from] io::Error),
    /// The compiler's message. It quotes the rule file: show it to the
    /// operator who supplied the file and nowhere else.
    #[error("the rule file does not compile:\n{0}")]
    Compile(String),
    #[error("a licence is required (--licence <SPDX id>)")]
    NoLicence,
    #[error(
        "{0:?} is not a usable rule-set name: 1 to 64 of A-Z a-z 0-9 . _ -, starting with a letter or digit, and not \"trueroot\""
    )]
    BadName(String),
    #[error("no rule set named {0:?}")]
    NotFound(String),
}

/// A name that is safe as a file stem inside the store and is not taken by
/// the bundled rules or the store's own files.
fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && name != BUNDLED_NAMESPACE
}

/// Open rule files, each with its namespace.
pub type RuleFiles = Vec<(String, File)>;

/// The rule files of a store that can be used, and the sets that cannot:
/// whoever scans with the rest has to say so.
#[derive(Debug, Default)]
pub struct Opened {
    /// The bundled rules first, then each imported file.
    pub files: RuleFiles,
    /// Sets whose file is gone.
    pub missing: Vec<String>,
    /// Sets whose file does not hold what was imported.
    pub damaged: Vec<String>,
}

impl Opened {
    /// Every imported set is among the files.
    pub fn complete(&self) -> bool {
        self.missing.is_empty() && self.damaged.is_empty()
    }
}

/// The file of one imported set.
#[derive(Debug)]
pub enum RuleFile {
    Good(File),
    Missing,
    Damaged,
}

pub struct RuleStore {
    dir: PathBuf,
    manifest: Manifest,
    /// Set in a store opened for changes, until it is dropped.
    _lock: Option<File>,
    /// Why the manifest is of no use; the store is what else tells of it.
    lost: Option<String>,
}

fn json(manifest: &Manifest) -> io::Result<Vec<u8>> {
    let mut json = serde_json::to_vec_pretty(manifest).map_err(io::Error::other)?;
    json.push(b'\n');
    Ok(json)
}

/// Puts `path` before an error's text.
fn naming(path: &Path) -> impl Fn(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Whether `e` is about this process and not about the file it asked for: it
/// may not read it, or is out of something.
fn is_ours(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied
        || matches!(
            e.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM)
        )
}

/// The manifest at `path`, or why there is none to go by.
fn read_manifest(path: &Path) -> io::Result<Result<Manifest, String>> {
    let named = |e: String| format!("{}: {e}", path.display());
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if is_ours(&e) => return Err(naming(path)(e)),
        Err(e) => return Ok(Err(named(e.to_string()))),
    };
    let manifest: Manifest = match serde_json::from_slice(&bytes) {
        Ok(manifest) => manifest,
        Err(e) => return Ok(Err(named(format!("not a manifest: {e}")))),
    };
    if let Some(bad) = manifest.sources.iter().find(|s| !valid_name(&s.name)) {
        return Ok(Err(named(format!("unusable rule set name {:?}", bad.name))));
    }
    Ok(Ok(manifest))
}

/// The store in `dir` without its manifest: what the copy says, and every
/// rule file that the copy does not name. Nothing says what such a file should
/// hold, so it counts as damaged until it is imported again. A store that never
/// had a set has neither.
fn rebuild(dir: &Path) -> io::Result<Manifest> {
    let copy = read_manifest(&RuleStore::copy_path(dir))?;
    let copied = copy.is_ok();
    let mut manifest = copy.unwrap_or_default();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(manifest),
        Err(e) => return Err(e),
    };
    let mut found = Vec::new();
    for entry in entries {
        let file = entry?.file_name();
        if let Some(name) = file.to_str().and_then(|f| f.strip_suffix(".yar"))
            && valid_name(name)
            && !manifest.sources.iter().any(|s| s.name == name)
        {
            found.push(name.to_owned());
        }
    }
    // It had sets once, or there would be no manifest to be unreadable.
    if found.is_empty() && !copied && dir.join(MANIFEST).symlink_metadata().is_ok() {
        found.push(MANIFEST.to_owned());
    }
    found.sort_unstable();
    manifest
        .sources
        .extend(found.into_iter().map(|name| Source {
            name,
            license: "unknown".into(),
            origin: "unknown".into(),
            sha256: String::new(),
            imported_at: Timestamp::UNIX_EPOCH,
        }));
    Ok(manifest)
}

fn euid() -> u32 {
    // SAFETY: no arguments, no side effects.
    unsafe { libc::geteuid() }
}

/// Locks the store in `dir` against every other writer, for as long as the
/// result lives.
fn lock(dir: &Path, wait: Duration) -> io::Result<File> {
    let f = secure::open_lock(&dir.join(LOCK), euid())?;
    let deadline = Instant::now() + wait;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "another trueroot command is still changing the rules in {} after {} s; \
                         nothing was changed, try again",
                        dir.display(),
                        wait.as_secs()
                    ),
                ));
            }
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// [`RuleStore::open_all`] on what `dir` holds now. A `sigs` command changes
/// a rule file and the manifest one after the other, so a set that is missing
/// or damaged is looked at again once no such command is at work.
pub fn open_rules(dir: &Path) -> io::Result<Opened> {
    let opened = RuleStore::load(dir)?.open_all()?;
    if opened.complete() {
        return Ok(opened);
    }
    // Where the lock cannot be had, the second look is as good as the first.
    let _lock = lock(dir, SETTLE_WAIT);
    RuleStore::load(dir)?.open_all()
}

impl RuleStore {
    /// `dir/manifest.json`: its modification time changes with every epoch.
    pub fn manifest_path(dir: &Path) -> PathBuf {
        dir.join(MANIFEST)
    }

    /// A second manifest, beside `dir`: with it a store that lost its own, or
    /// all of it, still knows which sets it had.
    pub fn copy_path(dir: &Path) -> PathBuf {
        dir.with_extension("json")
    }

    /// Reads the store without creating or changing anything. A store that
    /// does not exist yet is empty; one without a manifest that can be read is
    /// rebuilt from what is left.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let (manifest, lost) = match read_manifest(&Self::manifest_path(dir))? {
            Ok(manifest) => (manifest, None),
            Err(why) => {
                let manifest = rebuild(dir)?;
                let lost = (manifest != Manifest::default()).then_some(why);
                (manifest, lost)
            }
        };
        Ok(Self {
            dir: dir.to_owned(),
            manifest,
            _lock: None,
            lost,
        })
    }

    /// Opens the store for changes: creates `dir` and `dir/staging`, both
    /// owned by the caller and writable by nobody else, and locks out every
    /// other writer until the store is dropped.
    pub fn open(dir: &Path) -> io::Result<Self> {
        Self::open_within(dir, LOCK_WAIT)
    }

    /// [`Self::open`], waiting at most `wait` for another writer.
    pub fn open_within(dir: &Path, wait: Duration) -> io::Result<Self> {
        secure::ensure_unlisted_dir(dir, euid())?;
        secure::ensure_unlisted_dir(&dir.join(STAGING), euid())?;
        let lock = lock(dir, wait)?;
        // Read under the lock: what is written back must build on it.
        let mut store = Self::load(dir)?;
        store._lock = Some(lock);
        Ok(store)
    }

    /// For the daemon's start: gives a store that lost its manifest a new one,
    /// and one from a version that kept no copy its copy. Changes nothing
    /// while a `sigs` command is at work, which does the same.
    pub fn mend(dir: &Path) -> io::Result<()> {
        let mut store = match Self::open_within(dir, Duration::ZERO) {
            Ok(store) => store,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Ok(()),
            Err(e) => return Err(e),
        };
        if let Some(why) = &store.lost {
            log::warn!(
                "scanner: {why}; writing it anew with {} rule sets",
                store.manifest.sources.len()
            );
            return store.commit(store.manifest.clone(), None);
        }
        if store.manifest == read_manifest(&Self::copy_path(dir))?.unwrap_or_default() {
            return Ok(());
        }
        store.save_copy()
    }

    fn rule_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.yar"))
    }

    /// The next manifest, with `name` taken out.
    fn without(&self, name: &str) -> Manifest {
        let mut next = self.manifest.clone();
        next.sources.retain(|s| s.name != name);
        next.epoch += 1;
        next
    }

    /// Makes `next` the manifest and the staged file the rule file of that
    /// name. Both are on the disk before either is put in its place, and the
    /// rule file goes first: a full disk changes nothing, and a power cut
    /// between the two leaves a set that is named as damaged.
    fn commit(&mut self, next: Manifest, staged: Option<(&Path, &str)>) -> io::Result<()> {
        let path = Self::manifest_path(&self.dir);
        let tmp = secure::write_beside_synced(&path, &json(&next)?).map_err(naming(&path))?;
        if let Some((staged, name)) = staged {
            let rule = self.rule_path(name);
            fs::rename(staged, &rule).map_err(naming(&rule))?;
            secure::sync_dir(&self.dir)?;
        }
        fs::rename(tmp, &path).map_err(naming(&path))?;
        secure::sync_dir(&self.dir)?;
        self.manifest = next;
        self.lost = None;
        // The change is made; the daemon's next start writes the copy.
        if let Err(e) = self.save_copy() {
            log::warn!("{e}");
        }
        Ok(())
    }

    /// Only after the manifest: one of the two is whole at any time.
    fn save_copy(&self) -> io::Result<()> {
        let path = Self::copy_path(&self.dir);
        secure::write_beside_synced(&path, &json(&self.manifest)?)
            .and_then(|tmp| fs::rename(tmp, &path))
            .and_then(|()| path.parent().map_or(Ok(()), secure::sync_dir))
            .map_err(naming(&path))
    }

    /// Imports the rule file at `path` under its file stem. The copy is
    /// compiled in `staging/` first; a file that does not compile changes
    /// nothing. Importing a name again replaces it.
    pub fn add(&mut self, path: &Path, license: &str) -> Result<Source, RuleError> {
        let license = license.trim();
        if license.is_empty() {
            return Err(RuleError::NoLicence);
        }
        let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned());
        let name = match stem {
            Some(s) if valid_name(&s) => s,
            other => return Err(RuleError::BadName(other.unwrap_or_default())),
        };
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_RULE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RULE_BYTES {
            return Err(RuleError::Compile("the file is too large".into()));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| RuleError::Compile("the file is not UTF-8 text".into()))?;

        let staged = self.dir.join(STAGING).join(format!("{name}.yar"));
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&staged)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        let sha256 = sha256_hex(text.as_bytes());
        if let Err(msg) = Engine::compile(&[(name.clone(), text)]) {
            let _ = fs::remove_file(&staged);
            return Err(RuleError::Compile(msg));
        }
        let source = Source {
            name: name.clone(),
            license: license.to_owned(),
            origin: path.display().to_string(),
            sha256,
            imported_at: Timestamp::now(),
        };
        let mut next = self.without(&name);
        next.sources.push(source.clone());
        self.commit(next, Some((&staged, &name)))?;
        Ok(source)
    }

    /// Takes `name` out of the manifest, then deletes its file. In that order
    /// a removal that is cut off leaves at most a file nothing uses, never a
    /// manifest naming a file that is gone.
    pub fn remove(&mut self, name: &str) -> Result<(), RuleError> {
        if !self.manifest.sources.iter().any(|s| s.name == name) {
            return Err(RuleError::NotFound(name.to_owned()));
        }
        self.commit(self.without(name), None)?;
        // `name` was in the manifest, so `load` validated it.
        let path = self.rule_path(name);
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                log::warn!("{} is not used any more but stays: {e}", path.display());
            }
            _ => {}
        }
        Ok(())
    }

    /// The directory the store was read from.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn list(&self) -> &[Source] {
        &self.manifest.sources
    }

    /// Why the manifest is of no use, when [`Self::list`] is what else tells
    /// of the store.
    pub fn lost(&self) -> Option<&str> {
        self.lost.as_deref()
    }

    pub fn epoch(&self) -> u64 {
        self.manifest.epoch
    }

    /// Every rule file that holds what was imported, opened, with its
    /// namespace. The bundled rules are a memfd holding the decoded text.
    pub fn open_all(&self) -> io::Result<Opened> {
        let mut out = Opened::default();
        out.files.push((
            BUNDLED_NAMESPACE.to_owned(),
            super::memfd(bundled_text().as_bytes())?,
        ));
        for s in &self.manifest.sources {
            match self.open_file(s)? {
                RuleFile::Good(f) => out.files.push((s.name.clone(), f)),
                RuleFile::Missing => out.missing.push(s.name.clone()),
                RuleFile::Damaged => out.damaged.push(s.name.clone()),
            }
        }
        Ok(out)
    }

    /// Opens the file of `s` and reads it through. An error says nothing about
    /// the file: this process may not read it, or is out of something.
    pub fn open_file(&self, s: &Source) -> io::Result<RuleFile> {
        let intact = || -> io::Result<Option<File>> {
            let mut f = OpenOptions::new()
                .read(true)
                // Not to wait for a FIFO's writer.
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(self.rule_path(&s.name))?;
            if !f.metadata()?.is_file() {
                return Ok(None);
            }
            let mut hash = Sha256::new();
            let mut buf = vec![0u8; 64 << 10];
            let mut rest = (&f).take(MAX_RULE_BYTES + 1);
            loop {
                match rest.read(&mut buf)? {
                    0 => break,
                    n => hash.update(&buf[..n]),
                }
            }
            f.rewind()?;
            Ok((hex(&hash.finalize()) == s.sha256).then_some(f))
        };
        match intact() {
            Ok(Some(f)) => Ok(RuleFile::Good(f)),
            Ok(None) => Ok(RuleFile::Damaged),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RuleFile::Missing),
            Err(e) if is_ours(&e) => Err(e),
            // A symlink, a socket, a bad sector.
            Err(_) => Ok(RuleFile::Damaged),
        }
    }
}

/// The directories the scanner never scans: its own rule files, quarantined
/// files and the event stores.
pub fn excluded_roots(cfg: &Config) -> Vec<PathBuf> {
    vec![
        cfg.sigs_dir(),
        cfg.quarantine_dir(),
        cfg.store_dir(),
        cfg.ecs_dir.clone(),
    ]
}

/// True when `path` is one of `roots` or under one, component by component
/// (`/a/sigs-old` is not under `/a/sigs`), as far as its text can tell. For a
/// file that is open, [`is_excluded`] asks the kernel.
pub fn path_is_excluded(path: &Path, roots: &[PathBuf]) -> bool {
    let below = |rest: &Path| !rest.components().any(|c| c == Component::ParentDir);
    roots.iter().any(|r| path.strip_prefix(r).is_ok_and(below))
}

/// True when the open file `fd` lives under one of `roots`, going by the
/// path the kernel gives for it. An fd whose path cannot be read is not
/// excluded.
pub fn is_excluded(fd: BorrowedFd, roots: &[PathBuf]) -> bool {
    Procfs::own()
        .and_then(|proc| proc.path_of(fd))
        .is_ok_and(|p| path_is_excluded(&p, roots))
}
