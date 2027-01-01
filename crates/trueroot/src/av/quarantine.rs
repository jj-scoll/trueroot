//! Quarantine store (spec G6, W2 Task 14): files moved out of the way.
//!
//! Each item is two files in the store directory (root, 0700): `<id>.bin`,
//! the payload XORed with the store's 32-byte `key` so it cannot run or be
//! matched as it was, and `<id>.json`, the [`Sidecar`]. The id is an
//! [`EventId`] string, so it sorts by time and a caller's id is checked by
//! parsing it before it ever names a file.

use std::ffi::{CString, OsStr};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use trueroot_common::InodeKey;
use trueroot_common::fsid::stat_id;
use trueroot_events::{EntityId, EventId, ecs::Rule};

use super::files;

/// What the store keeps beside each payload. `uid`, `gid`, `mode`,
/// `mtime_ns`, `size`, `nlink` and `sha256` are filled by
/// [`QuarantineStore::put`] from the descriptor it copies, whatever the
/// caller set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sidecar {
    pub id: String,
    #[serde(flatten, with = "path_serde")]
    pub path: PathBuf,
    #[serde(with = "key_serde")]
    pub key: InodeKey,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub mtime_ns: i128,
    pub size: u64,
    pub sha256: String,
    pub nlink: u64,
    pub rules: Vec<Rule>,
    pub rules_epoch: u64,
    pub chain: Vec<EntityId>,
    pub killed_pids: Vec<u32>,
    pub holders_remaining: u32,
    pub action: String,
    pub at: Timestamp,
}

/// A path as the fields `path` and, when it is not UTF-8, `path_hex`: its
/// bytes. `path` is then the readable form, with U+FFFD for what does not
/// decode, and is not read back.
mod path_serde {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    #[derive(Serialize, Deserialize)]
    struct Mirror {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_hex: Option<String>,
    }

    fn unhex(s: &str) -> Option<Vec<u8>> {
        let digit = |b: u8| char::from(b).to_digit(16);
        s.as_bytes()
            .chunks(2)
            .map(|p| match *p {
                [hi, lo] => u8::try_from(digit(hi)? * 16 + digit(lo)?).ok(),
                _ => None,
            })
            .collect()
    }

    pub fn serialize<S: Serializer>(p: &Path, s: S) -> Result<S::Ok, S::Error> {
        Mirror {
            path: p.to_string_lossy().into_owned(),
            path_hex: p
                .to_str()
                .is_none()
                .then(|| super::hex(p.as_os_str().as_bytes())),
        }
        .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PathBuf, D::Error> {
        let m = Mirror::deserialize(d)?;
        Ok(match m.path_hex {
            Some(h) => {
                let bytes = unhex(&h).ok_or_else(|| D::Error::custom("path_hex is not hex"))?;
                OsString::from_vec(bytes).into()
            }
            None => m.path.into(),
        })
    }
}

mod key_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use trueroot_common::InodeKey;

    #[derive(Serialize, Deserialize)]
    struct Mirror {
        dev: u64,
        ino: u64,
    }

    pub fn serialize<S: Serializer>(k: &InodeKey, s: S) -> Result<S::Ok, S::Error> {
        Mirror {
            dev: k.dev,
            ino: k.ino,
        }
        .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<InodeKey, D::Error> {
        let m = Mirror::deserialize(d)?;
        Ok(InodeKey {
            dev: m.dev,
            ino: m.ino,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum QError {
    #[error("no space left for the quarantine copy")]
    NoSpace,
    #[error("the quarantine copy would pass quarantine_max_bytes")]
    OverCap,
    #[error("quarantine: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum RemoveError {
    #[error("the name now holds another file; left in place")]
    Swapped,
    #[error("read-only filesystem")]
    ReadOnly,
    #[error("immutable or append-only file or directory")]
    Immutable,
    #[error("{0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    #[error("the rescan still matches; use --force to restore anyway")]
    StillMatches,
    #[error("the rescan failed ({0}); use --force to restore anyway")]
    RescanFailed(String),
    #[error("the destination exists; nothing was overwritten")]
    Exists,
    #[error("no quarantine item with that id")]
    NotFound,
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// The quarantine directory and its key.
pub struct QuarantineStore {
    dir: PathBuf,
    key: [u8; KEY_LEN],
    max_bytes: u64,
    /// See [`Self::by_helper`].
    by_helper: bool,
}

const KEY_LEN: usize = 32;
const KEY_FILE: &str = "key";
const CHUNK: usize = 64 << 10;

impl QuarantineStore {
    /// Opens (or creates, 0700) `dir`, creates the key (32 random bytes,
    /// 0400) on first use, and removes `*.tmp` left by a crash.
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let md = fs::symlink_metadata(dir)?;
        if !md.file_type().is_dir() {
            return Err(io::Error::other(format!(
                "{} is not a directory",
                dir.display()
            )));
        }
        if md.mode() & 0o7777 != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let key = load_or_create_key(&dir.join(KEY_FILE))?;
        for e in fs::read_dir(dir)? {
            let e = e?;
            if e.file_name().as_bytes().ends_with(b".tmp") {
                fs::remove_file(e.path())?;
            }
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            key,
            max_bytes,
            by_helper: false,
        })
    }

    /// For the daemon, which must not wait for the user whose file or directory
    /// it is: a helper process reads the file and removes the name ([`files`]).
    pub fn by_helper(self) -> Self {
        Self {
            by_helper: true,
            ..self
        }
    }

    /// [`remove_name`].
    pub(super) fn remove_name(&self, path: &Path, file: BorrowedFd) -> Result<(), RemoveError> {
        match self.by_helper {
            true => files::remove_name(path, file),
            false => remove_name(path, file),
        }
    }

    fn bin(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn json(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Copies `scan_fd` from offset 0 into the store and writes its sidecar.
    /// The copy is read with `pread`, so the caller's offset is untouched,
    /// and the stat fields and `sha256` of the sidecar describe the bytes
    /// copied. Both files are fsynced, renamed into place and the directory
    /// fsynced before the id is returned; on any error neither is left.
    pub fn put(&self, scan_fd: BorrowedFd, mut sc: Sidecar) -> Result<String, QError> {
        let src = File::from(scan_fd.try_clone_to_owned()?);
        let md = src.metadata()?;
        if self.usage().1.saturating_add(md.len()) > self.max_bytes {
            return Err(QError::OverCap);
        }
        let id = EventId::new_at(sc.at).to_string();
        let (bin_tmp, json_tmp) = (
            self.dir.join(format!("{id}.bin.tmp")),
            self.dir.join(format!("{id}.json.tmp")),
        );
        let r = self.put_files(&src, &md, &id, &mut sc, &bin_tmp, &json_tmp);
        if let Err(e) = r {
            let _ = fs::remove_file(&bin_tmp);
            let _ = fs::remove_file(&json_tmp);
            return Err(match e.raw_os_error() {
                Some(libc::ENOSPC | libc::EDQUOT) => QError::NoSpace,
                _ if e.kind() == io::ErrorKind::QuotaExceeded => QError::OverCap,
                _ => QError::Io(e),
            });
        }
        Ok(id)
    }

    fn put_files(
        &self,
        src: &File,
        md: &fs::Metadata,
        id: &str,
        sc: &mut Sidecar,
        bin_tmp: &Path,
        json_tmp: &Path,
    ) -> io::Result<()> {
        let mut out = create_new(bin_tmp, 0o400)?;
        let mut hasher = Sha256::new();
        let mut at = 0u64;
        let read = match self.by_helper {
            true => files::read,
            false => files::read_here,
        };
        read(src.as_fd(), u64::MAX, &mut |part| {
            hasher.update(&*part);
            xor(&self.key, at, part);
            out.write_all(part)?;
            at += part.len() as u64;
            if at > self.max_bytes {
                // The file grew past the cap while it was being copied.
                return Err(io::Error::from(io::ErrorKind::QuotaExceeded));
            }
            Ok(())
        })?;
        out.sync_all()?;
        sc.id = id.to_owned();
        sc.uid = md.uid();
        sc.gid = md.gid();
        sc.mode = md.mode();
        sc.mtime_ns = i128::from(md.mtime()) * 1_000_000_000 + i128::from(md.mtime_nsec());
        sc.size = at;
        sc.nlink = md.nlink();
        sc.sha256 = hex(&hasher.finalize());
        let mut j = create_new(json_tmp, 0o400)?;
        j.write_all(&serde_json::to_vec_pretty(sc).map_err(io::Error::other)?)?;
        j.sync_all()?;
        fs::rename(bin_tmp, self.bin(id))?;
        fs::rename(json_tmp, self.json(id))?;
        sync_dir(&self.dir)
    }

    /// The id of an item with this content and original path.
    pub fn find(&self, sha256: &str, path: &Path) -> Option<String> {
        self.list()
            .ok()?
            .into_iter()
            .find(|sc| sc.sha256 == sha256 && sc.path == path)
            .map(|sc| sc.id)
    }

    /// One item's sidecar. `None` for an id that is not a canonical event
    /// id, so a caller's string never names another file.
    pub fn get(&self, id: &str) -> Option<Sidecar> {
        valid_id(id)?;
        let text = fs::read(self.json(id)).ok()?;
        serde_json::from_slice(&text).ok()
    }

    /// Every item, oldest first. A sidecar that does not parse is skipped
    /// with a warning.
    pub fn list(&self) -> io::Result<Vec<Sidecar>> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            let name = e?.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
                continue;
            };
            match self.get(id) {
                Some(sc) => out.push(sc),
                None if valid_id(id).is_some() => {
                    log::warn!("quarantine: sidecar {id}.json does not parse; skipped");
                }
                None => {}
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Removes an item for good and returns its sidecar.
    pub fn purge(&self, id: &str) -> io::Result<Sidecar> {
        let sc = self
            .get(id)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such quarantine id"))?;
        match fs::remove_file(self.bin(id)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        fs::remove_file(self.json(id))?;
        sync_dir(&self.dir)?;
        Ok(sc)
    }

    /// `(items, payload bytes)`.
    pub fn usage(&self) -> (u64, u64) {
        let items = self.list().unwrap_or_default();
        let bytes = items
            .iter()
            .filter_map(|sc| fs::metadata(self.bin(&sc.id)).ok())
            .map(|m| m.len())
            .sum();
        (items.len() as u64, bytes)
    }

    /// Ids of items quarantined more than `days` days before `now`.
    pub fn expired(&self, now: Timestamp, days: u64) -> Vec<String> {
        let age = i64::try_from(days)
            .unwrap_or(i64::MAX)
            .saturating_mul(86_400);
        let cutoff = now.as_second().saturating_sub(age);
        self.list()
            .unwrap_or_default()
            .into_iter()
            .filter(|sc| sc.at.as_second() < cutoff)
            .map(|sc| sc.id)
            .collect()
    }

    /// A sealed memfd holding the decoded payload, at offset 0.
    pub fn decoded(&self, id: &str) -> io::Result<OwnedFd> {
        valid_id(id).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such id"))?;
        let mut bytes = Vec::new();
        File::open(self.bin(id))?.read_to_end(&mut bytes)?;
        xor(&self.key, 0, &mut bytes);
        // SAFETY: the name is a NUL-terminated literal.
        let raw = unsafe {
            libc::memfd_create(
                c"trueroot-quarantine".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` was just created and nothing else owns it.
        let mut f = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        f.write_all(&bytes)?;
        let seals =
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        // SAFETY: `f` is an open memfd created with MFD_ALLOW_SEALING.
        if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
            return Err(io::Error::last_os_error());
        }
        f.rewind()?;
        Ok(f.into())
    }
}

/// Removes the name `path` only if it still names the open `file`.
///
/// A name that holds another file is left as it is. Since that can change up
/// to the last moment, the name is then renamed (`RENAME_NOREPLACE`) to a
/// random hidden name in the same directory, and looked at again. Only when it
/// names `file` is it unlinked; otherwise it is renamed back. In both cases
/// another file is [`RemoveError::Swapped`]. Other hard links to the file are
/// left alone.
pub fn remove_name(path: &Path, file: BorrowedFd) -> Result<(), RemoveError> {
    let (dir, name) = split(path)?;
    let dfd = open_dir(dir)?;
    if !holds(&dfd, name, file)? {
        return Err(RemoveError::Swapped);
    }
    take_name(&dfd, path, file)
}

/// The part of [`remove_name`] that changes the name, in `path`'s directory
/// `dfd`.
fn take_name(dfd: &File, path: &Path, file: BorrowedFd) -> Result<(), RemoveError> {
    let (dir, name) = split(path)?;
    let tmp = hidden_name("trueroot-q")?;
    rename_noreplace(dfd, name, &tmp).map_err(|e| match e.raw_os_error() {
        Some(libc::EROFS) => RemoveError::ReadOnly,
        Some(libc::EPERM) => RemoveError::Immutable,
        _ => RemoveError::Io(e),
    })?;
    let held = holds(dfd, &tmp, file);
    if matches!(held, Ok(true)) {
        unlink_at(dfd, &tmp)?;
        sync_dir(dir)?;
        return Ok(());
    }
    rename_noreplace(dfd, &tmp, name).map_err(|e| {
        RemoveError::Io(io::Error::new(
            e.kind(),
            format!(
                "{} held another file and could not be put back; it is at {}: {e}",
                path.display(),
                dir.join(&tmp).display()
            ),
        ))
    })?;
    match held {
        Ok(_) => Err(RemoveError::Swapped),
        Err(e) => Err(RemoveError::Io(e)),
    }
}

/// Whether `name` in `dfd` is the open `file`. Both are looked at now: the
/// rename can change what an overlay says of a file, and while `file` is open
/// no other file gets its inode number.
fn holds(dfd: &File, name: &OsStr, file: BorrowedFd) -> io::Result<bool> {
    let named = statx_at(dfd.as_fd(), name)?;
    Ok(same_file(&named, &statx_at(file, OsStr::new(""))?))
}

/// Whether two looks were at one file. Device and inode number do not tell
/// files apart on every file system: when a file was made and its subvolume
/// have to be the same too, where both looks have them.
fn same_file(a: &libc::statx, b: &libc::statx) -> bool {
    let both = a.stx_mask & b.stx_mask;
    let made = |s: &libc::statx| (s.stx_btime.tv_sec, s.stx_btime.tv_nsec);
    stat_id(a) == stat_id(b)
        && (both & libc::STATX_BTIME == 0 || made(a) == made(b))
        && (both & libc::STATX_SUBVOL == 0 || a.stx_subvol == b.stx_subvol)
}

/// Puts an item back.
///
/// `rescan` gets the decoded payload (a sealed memfd) and answers whether
/// it still matches; it runs in a sandboxed worker, never here (W2 Task
/// 16). A match or a failed rescan refuses unless `force`. The file is
/// written beside the destination and renamed in with `RENAME_NOREPLACE`,
/// so nothing is overwritten; owner, mode and mtime are restored with
/// setuid and setgid always cleared; the content hash is added to `allow`.
/// The item stays in the store (`purge` removes it).
pub fn restore(
    store: &QuarantineStore,
    allow: &mut AllowList,
    id: &str,
    to: Option<&Path>,
    force: bool,
    rescan: impl FnOnce(BorrowedFd) -> Result<bool, String>,
) -> Result<PathBuf, RestoreError> {
    let sc = store.get(id).ok_or(RestoreError::NotFound)?;
    let payload = File::from(store.decoded(id)?);
    if sha256_of(&payload)? != sc.sha256 {
        return Err(RestoreError::Io(io::Error::other(format!(
            "quarantine item {id} does not match its sidecar's sha256"
        ))));
    }
    match rescan(payload.as_fd()) {
        Ok(true) if !force => return Err(RestoreError::StillMatches),
        Err(e) if !force => return Err(RestoreError::RescanFailed(e)),
        _ => {}
    }
    let name = sc
        .path
        .file_name()
        .ok_or_else(|| io::Error::other(format!("{} has no file name", sc.path.display())))?;
    let dest = match to {
        Some(d) => d.join(name),
        None => sc.path.clone(),
    };
    let (dir, dest_name) = split(&dest)?;
    let dfd = open_dir(dir)?;
    let tmp = hidden_name("trueroot-r")?;
    let written = write_restored(&dfd, &tmp, &payload, &sc)
        .and_then(|()| rename_noreplace(&dfd, &tmp, dest_name));
    if let Err(e) = written {
        let _ = unlink_at(&dfd, &tmp);
        return Err(if e.raw_os_error() == Some(libc::EEXIST) {
            RestoreError::Exists
        } else {
            RestoreError::Io(e)
        });
    }
    sync_dir(dir)?;
    allow.add(&sc.sha256)?;
    Ok(dest)
}

fn write_restored(dfd: &File, tmp: &OsStr, payload: &File, sc: &Sidecar) -> io::Result<()> {
    let out = open_at(dfd, tmp)?;
    let mut buf = vec![0u8; CHUNK];
    let mut at = 0u64;
    loop {
        let n = payload.read_at(&mut buf, at)?;
        if n == 0 {
            break;
        }
        out.write_all_at(&buf[..n], at)?;
        at += n as u64;
    }
    // SAFETY: `out` is an open descriptor.
    if unsafe { libc::fchown(out.as_raw_fd(), sc.uid, sc.gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // After the chown, which may itself clear the two bits.
    out.set_permissions(fs::Permissions::from_mode(
        sc.mode & 0o7777 & !(libc::S_ISUID | libc::S_ISGID),
    ))?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: sc.mtime_ns.div_euclid(1_000_000_000) as libc::time_t,
            tv_nsec: sc.mtime_ns.rem_euclid(1_000_000_000) as libc::c_long,
        },
    ];
    // SAFETY: `out` is open and `times` holds two timespecs.
    if unsafe { libc::futimens(out.as_raw_fd(), times.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    out.sync_all()
}

/// `av_dir/allow.json`: content hashes an operator restored.
#[derive(Debug, Default)]
pub struct AllowList {
    path: PathBuf,
    sha256: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct AllowFile {
    sha256: Vec<String>,
}

impl AllowList {
    /// Reads `path`; a missing file is an empty list.
    pub fn open(path: &Path) -> io::Result<Self> {
        let f: AllowFile = read_json(path)?.unwrap_or_default();
        Ok(Self {
            path: path.to_path_buf(),
            sha256: f.sha256,
        })
    }

    pub fn contains(&self, sha256: &str) -> bool {
        self.sha256.iter().any(|s| s == sha256)
    }

    /// Adds `sha256` and writes the file durably.
    pub fn add(&mut self, sha256: &str) -> io::Result<()> {
        if self.contains(sha256) {
            return Ok(());
        }
        self.sha256.push(sha256.to_owned());
        write_json(
            &self.path,
            &AllowFile {
                sha256: self.sha256.clone(),
            },
        )
    }
}

/// `av_dir/known-bad.json`: paths with a match whose quarantine has not
/// completed.
#[derive(Debug, Default)]
pub struct KnownBad {
    path: PathBuf,
    items: Vec<KnownBadItem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownBadItem {
    #[serde(flatten, with = "path_serde")]
    pub path: PathBuf,
    pub sha256: String,
}

impl KnownBad {
    /// Reads `path`; a missing file is an empty list.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            items: read_json(path)?.unwrap_or_default(),
        })
    }

    /// Adds or replaces the entry for `path`.
    pub fn add(&mut self, path: &Path, sha256: &str) -> io::Result<()> {
        self.items.retain(|i| i.path != path);
        self.items.push(KnownBadItem {
            path: path.to_path_buf(),
            sha256: sha256.to_owned(),
        });
        write_json(&self.path, &self.items)
    }

    pub fn remove(&mut self, path: &Path) -> io::Result<()> {
        let before = self.items.len();
        self.items.retain(|i| i.path != path);
        if self.items.len() == before {
            return Ok(());
        }
        write_json(&self.path, &self.items)
    }

    pub fn all(&self) -> &[KnownBadItem] {
        &self.items
    }
}

/// `Some(())` when `id` is an event id in its canonical form.
fn valid_id(id: &str) -> Option<()> {
    let parsed: EventId = id.parse().ok()?;
    (parsed.to_string() == id).then_some(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// XORs `buf`, which starts at byte `offset` of the payload, with the key.
fn xor(key: &[u8; KEY_LEN], offset: u64, buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= key[((offset + i as u64) % KEY_LEN as u64) as usize];
    }
}

fn sha256_of(f: &File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut at = 0u64;
    loop {
        let n = f.read_at(&mut buf, at)?;
        if n == 0 {
            return Ok(hex(&hasher.finalize()));
        }
        hasher.update(&buf[..n]);
        at += n as u64;
    }
}

fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        // SAFETY: the pointer and length describe the unfilled tail of `buf`.
        let n = unsafe { libc::getrandom(buf[done..].as_mut_ptr().cast(), buf.len() - done, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
            continue;
        }
        done += n as usize;
    }
    Ok(())
}

fn load_or_create_key(path: &Path) -> io::Result<[u8; KEY_LEN]> {
    let mut key = [0u8; KEY_LEN];
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(mut f) => {
            let mut v = Vec::new();
            f.read_to_end(&mut v)?;
            if v.len() != KEY_LEN {
                return Err(io::Error::other(format!(
                    "{} holds {} bytes, want {KEY_LEN}",
                    path.display(),
                    v.len()
                )));
            }
            key.copy_from_slice(&v);
            Ok(key)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            random_bytes(&mut key)?;
            let mut f = create_new(path, 0o400)?;
            f.write_all(&key)?;
            f.sync_all()?;
            sync_dir(path.parent().unwrap_or(Path::new(".")))?;
            Ok(key)
        }
        Err(e) => Err(e),
    }
}

fn create_new(path: &Path, mode: u32) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| io::Error::other(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Writes `v` to `path` through `.<name>.tmp`: write, fsync, rename, fsync
/// the directory. Mode 0600.
fn write_json<T: Serialize>(path: &Path, v: &T) -> io::Result<()> {
    let (dir, name) = split(path)?;
    let tmp = dir.join(format!(".{}.tmp", name.to_string_lossy()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(v).map_err(io::Error::other)?)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    sync_dir(dir)
}

fn split(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other(format!("{} has no file name", path.display())))?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Ok((dir, name))
}

fn open_dir(dir: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
}

/// `.<16 random hex digits>.<suffix>`.
fn hidden_name(suffix: &str) -> io::Result<std::ffi::OsString> {
    let mut r = [0u8; 8];
    random_bytes(&mut r)?;
    Ok(format!(".{}.{suffix}", hex(&r)).into())
}

fn cstr(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(io::Error::other)
}

fn rename_noreplace(dfd: &File, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let (a, b) = (cstr(from)?, cstr(to)?);
    // SAFETY: both names are NUL-terminated and `dfd` is an open directory.
    // musl has no renameat2 wrapper, so the syscall is made directly.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            dfd.as_raw_fd(),
            a.as_ptr(),
            dfd.as_raw_fd(),
            b.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unlink_at(dfd: &File, name: &OsStr) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: `c` is NUL-terminated and `dfd` is an open directory.
    if unsafe { libc::unlinkat(dfd.as_raw_fd(), c.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Creates `name` in `dfd` (`O_EXCL`, `O_NOFOLLOW`, mode 0600).
fn open_at(dfd: &File, name: &OsStr) -> io::Result<File> {
    let c = cstr(name)?;
    // SAFETY: `c` is NUL-terminated and `dfd` is an open directory.
    let fd = unsafe {
        libc::openat(
            dfd.as_raw_fd(),
            c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Of `name` in the directory `dfd`, or of `dfd` itself without a name. What the
/// kernel has of it is enough: none of this changes while the file is there.
fn statx_at(dfd: BorrowedFd, name: &OsStr) -> io::Result<libc::statx> {
    let c = cstr(name)?;
    // SAFETY: an all-zero statx is a valid value (integers and padding).
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated, `dfd` is open and `stx` is writable.
    let rc = unsafe {
        libc::statx(
            dfd.as_raw_fd(),
            c.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC,
            libc::STATX_INO | libc::STATX_BTIME | libc::STATX_SUBVOL,
            &mut stx,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stx)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name got another file after the look at it: that one is put back.
    #[test]
    fn a_name_that_changed_hands_is_put_back() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("evil");
        fs::write(&p, b"bad").unwrap();
        let scanned = File::open(&p).unwrap();
        fs::rename(&p, d.path().join("moved")).unwrap();
        fs::write(&p, b"someone else's file").unwrap();

        let dfd = open_dir(d.path()).unwrap();
        let taken = take_name(&dfd, &p, scanned.as_fd());
        assert!(matches!(taken, Err(RemoveError::Swapped)), "{taken:?}");
        assert_eq!(fs::read(&p).unwrap(), b"someone else's file");
        let mut names: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["evil", "moved"]);
    }

    /// Each of what a look gives tells two files apart. What one of the looks
    /// does not have says nothing.
    #[test]
    fn one_file_is_told_from_another() {
        type Change = fn(&mut libc::statx);
        let f = tempfile::tempfile().unwrap();
        let mut a = statx_at(f.as_fd(), OsStr::new("")).unwrap();
        a.stx_mask |= libc::STATX_BTIME | libc::STATX_SUBVOL;
        assert!(same_file(&a, &a));
        let always: [(&str, Change); 3] = [
            ("device, major", |s| s.stx_dev_major += 1),
            ("device, minor", |s| s.stx_dev_minor += 1),
            ("inode", |s| s.stx_ino += 1),
        ];
        let if_known: [(&str, u32, Change); 3] = [
            ("made, s", libc::STATX_BTIME, |s| s.stx_btime.tv_sec += 1),
            ("made, ns", libc::STATX_BTIME, |s| s.stx_btime.tv_nsec += 1),
            ("subvolume", libc::STATX_SUBVOL, |s| s.stx_subvol += 1),
        ];
        for (what, change) in always {
            let mut b = a;
            change(&mut b);
            assert!(!same_file(&a, &b), "{what}");
        }
        for (what, bit, change) in if_known {
            let mut b = a;
            change(&mut b);
            assert!(!same_file(&a, &b), "{what}");
            b.stx_mask &= !bit;
            assert!(same_file(&a, &b) && same_file(&b, &a), "{what} unknown");
        }
    }
}
