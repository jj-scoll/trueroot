//! The rule store: `sigs_dir` holds the rule files an operator imported and
//! a manifest naming each one's licence, origin and hash. trueroot's own
//! rules are compiled into the binary and always loaded first. Third-party
//! rule sets are never bundled.
//!
//! A rule file is only ever opened by a name this module validated, inside
//! the store directory.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::engine::Engine;
use crate::config::Config;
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
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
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

pub struct RuleStore {
    dir: PathBuf,
    manifest: Manifest,
}

impl RuleStore {
    /// `dir/manifest.json`: its modification time changes with every epoch.
    pub fn manifest_path(dir: &Path) -> PathBuf {
        dir.join(MANIFEST)
    }

    /// Reads the store without creating or changing anything. A store that
    /// does not exist yet is empty.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let manifest = match fs::read(Self::manifest_path(dir)) {
            Ok(bytes) => serde_json::from_slice::<Manifest>(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Manifest::default(),
            Err(e) => return Err(e),
        };
        if let Some(bad) = manifest.sources.iter().find(|s| !valid_name(&s.name)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("manifest names an unusable rule set {:?}", bad.name),
            ));
        }
        Ok(Self {
            dir: dir.to_owned(),
            manifest,
        })
    }

    /// Opens the store for changes: creates `dir` and `dir/staging`, both
    /// owned by the caller and writable by nobody else.
    pub fn open(dir: &Path) -> io::Result<Self> {
        // SAFETY: no arguments, no side effects.
        let me = unsafe { libc::geteuid() };
        secure::ensure_dir(dir, me)?;
        secure::ensure_dir(&dir.join(STAGING), me)?;
        Self::load(dir)
    }

    fn rule_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.yar"))
    }

    fn save(&self) -> io::Result<()> {
        let mut json = serde_json::to_vec_pretty(&self.manifest).map_err(io::Error::other)?;
        json.push(b'\n');
        secure::write_atomic(&Self::manifest_path(&self.dir), &json)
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
        drop(f);
        let sha256 = sha256_hex(text.as_bytes());
        if let Err(msg) = Engine::compile(&[(name.clone(), text)]) {
            let _ = fs::remove_file(&staged);
            return Err(RuleError::Compile(msg));
        }
        fs::rename(&staged, self.rule_path(&name))?;

        let source = Source {
            name: name.clone(),
            license: license.to_owned(),
            origin: path.display().to_string(),
            sha256,
            imported_at: Timestamp::now(),
        };
        self.manifest.sources.retain(|s| s.name != name);
        self.manifest.sources.push(source.clone());
        self.manifest.epoch += 1;
        self.save()?;
        Ok(source)
    }

    pub fn remove(&mut self, name: &str) -> Result<(), RuleError> {
        if !self.manifest.sources.iter().any(|s| s.name == name) {
            return Err(RuleError::NotFound(name.to_owned()));
        }
        // `name` is in the manifest, so `load` validated it.
        match fs::remove_file(self.rule_path(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        self.manifest.sources.retain(|s| s.name != name);
        self.manifest.epoch += 1;
        self.save()?;
        Ok(())
    }

    /// The directory the store was read from.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn list(&self) -> &[Source] {
        &self.manifest.sources
    }

    pub fn epoch(&self) -> u64 {
        self.manifest.epoch
    }

    /// Every rule file, opened, with its namespace: the bundled rules first
    /// (a memfd holding the decoded text), then each imported file.
    pub fn open_all(&self) -> io::Result<Vec<(String, File)>> {
        let mut out = vec![(
            BUNDLED_NAMESPACE.to_owned(),
            super::memfd(bundled_text().as_bytes())?,
        )];
        for s in &self.manifest.sources {
            let f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(self.rule_path(&s.name))?;
            out.push((s.name.clone(), f));
        }
        Ok(out)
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
/// (`/a/sigs-old` is not under `/a/sigs`).
pub fn path_is_excluded(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| path.starts_with(r))
}

/// True when the open file `fd` lives under one of `roots`, going by the
/// path the kernel gives for it. An fd whose path cannot be read is not
/// excluded.
pub fn is_excluded(fd: BorrowedFd, roots: &[PathBuf]) -> bool {
    fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .is_ok_and(|p| path_is_excluded(&p, roots))
}
