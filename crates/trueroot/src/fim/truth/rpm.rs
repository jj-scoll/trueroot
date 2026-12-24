//! rpm: file digests and flags from the SQLite rpmdb.
//!
//! Nothing is loaded up front. A lookup asks the `Basenames` index for the
//! packages that ship a file of that name, then reads each package's header
//! blob from `Packages` and checks the full path. A header blob is the
//! index count and data length (big-endian `u32`), 16-byte index entries
//! (tag, type, offset, count) and the data they point into.
//!
//! The database is read as untrusted input: every offset is bounds-checked
//! and a header that does not parse makes the answer `Unavailable`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use trueroot_events::{FimState, FimStrength};

use crate::fim::judge::TruthAnswer;
use crate::fim::truth::{SourceState, TruthSource, truth_of, under};

/// Where the database lives: current Fedora, then the older place (alma9).
const DB_PATHS: [&str; 2] = [
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/rpm/rpmdb.sqlite",
];
/// Files that mean an rpmdb of another backend is here.
const OTHER_BACKENDS: [&str; 4] = [
    "/var/lib/rpm/Packages",
    "/var/lib/rpm/Packages.db",
    "/usr/lib/sysimage/rpm/Packages",
    "/usr/lib/sysimage/rpm/Packages.db",
];

const TAG_NAME: u32 = 1000;
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_ARCH: u32 = 1022;
const TAG_FILEDIGESTS: u32 = 1035;
const TAG_FILEFLAGS: u32 = 1037;
const TAG_FILEVERIFYFLAGS: u32 = 1045;
const TAG_DIRINDEXES: u32 = 1116;
const TAG_BASENAMES: u32 = 1117;
const TAG_DIRNAMES: u32 = 1118;
const TAG_FILEDIGESTALGO: u32 = 5011;

const TYPE_INT32: u32 = 4;
const TYPE_STRING: u32 = 6;
const TYPE_STRING_ARRAY: u32 = 8;
const TYPE_I18NSTRING: u32 = 9;

const FLAG_CONFIG: u32 = 1;
const FLAG_GHOST: u32 = 1 << 6;
/// `FILEVERIFYFLAGS`: `rpm -V` compares the file's digest.
const VERIFY_FILEDIGEST: u32 = 1;
/// `FILEDIGESTALGO`; a header without the tag uses MD5.
const ALGO_MD5: u32 = 1;
const ALGO_SHA256: u32 = 8;

/// Larger than any real header's index; refuses a blob that claims more.
const MAX_ENTRIES: usize = 1 << 16;

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// A parsed header blob: its index and the data the index points into.
struct Header<'a> {
    index: &'a [u8],
    data: &'a [u8],
}

impl<'a> Header<'a> {
    fn parse(blob: &'a [u8]) -> Option<Self> {
        let entries = be32(blob, 0)? as usize;
        let data_len = be32(blob, 4)? as usize;
        if entries > MAX_ENTRIES {
            return None;
        }
        let index_end = 8usize.checked_add(entries.checked_mul(16)?)?;
        let data_end = index_end.checked_add(data_len)?;
        Some(Self {
            index: blob.get(8..index_end)?,
            data: blob.get(index_end..data_end)?,
        })
    }

    /// (type, offset, count) of `tag`.
    fn entry(&self, tag: u32) -> Option<(u32, usize, usize)> {
        self.index.as_chunks::<16>().0.iter().find_map(|e| {
            (be32(e, 0)? == tag).then_some((
                be32(e, 4)?,
                be32(e, 8)? as usize,
                be32(e, 12)? as usize,
            ))
        })
    }

    /// String `idx` of a string or string-array tag.
    fn string(&self, tag: u32, idx: usize) -> Option<&'a [u8]> {
        let (ty, off, count) = self.entry(tag)?;
        if !matches!(ty, TYPE_STRING | TYPE_STRING_ARRAY | TYPE_I18NSTRING) {
            return None;
        }
        let count = if ty == TYPE_STRING { 1 } else { count };
        if idx >= count {
            return None;
        }
        let mut strings = self.data.get(off..)?.split(|b| *b == 0);
        let s = strings.nth(idx)?;
        // Nothing after it: the data ended before the string's NUL.
        strings.next().map(|_| s)
    }

    fn int32(&self, tag: u32, idx: usize) -> Option<u32> {
        let (ty, off, count) = self.entry(tag)?;
        if ty != TYPE_INT32 || idx >= count {
            return None;
        }
        be32(self.data, off.checked_add(idx.checked_mul(4)?)?)
    }

    /// `value`, read from `tag`, or `default` when the header has no such
    /// tag. `None` when it has one and the value could not be read.
    fn or_absent<T>(&self, tag: u32, value: Option<T>, default: T) -> Option<T> {
        value.or_else(|| self.entry(tag).is_none().then_some(default))
    }

    /// The full path of file `idx`.
    fn file_path(&self, idx: usize) -> Option<Vec<u8>> {
        let dir = self.int32(TAG_DIRINDEXES, idx)? as usize;
        let mut path = self.string(TAG_DIRNAMES, dir)?.to_vec();
        path.extend_from_slice(self.string(TAG_BASENAMES, idx)?);
        Some(path)
    }

    /// `name-version-release.arch`.
    fn nevra(&self) -> Option<String> {
        let s = |tag| Some(String::from_utf8_lossy(self.string(tag, 0)?).into_owned());
        Some(format!(
            "{}-{}-{}.{}",
            s(TAG_NAME)?,
            s(TAG_VERSION)?,
            s(TAG_RELEASE)?,
            s(TAG_ARCH)?
        ))
    }
}

/// How much one package's answer says, so the best of several wins.
fn rank(a: &TruthAnswer) -> u8 {
    match a {
        TruthAnswer::Match(_) => 5,
        TruthAnswer::ConfigDiffers(_) => 4,
        TruthAnswer::Mismatch(_) => 3,
        TruthAnswer::Owned(_) => 2,
        TruthAnswer::Unavailable(_) => 1,
        TruthAnswer::Unknown => 0,
    }
}

pub struct Rpm {
    root: PathBuf,
    db: Option<PathBuf>,
    state: SourceState,
}

impl Rpm {
    /// Reads nothing until [`TruthSource::refresh`].
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            db: None,
            state: SourceState::Absent,
        }
    }

    fn open(db: &Path) -> rusqlite::Result<Connection> {
        let c = Connection::open_with_flags(
            db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        c.busy_timeout(Duration::from_millis(200))?;
        Ok(c)
    }

    /// The two tables a lookup reads are there.
    fn check(db: &Path) -> rusqlite::Result<bool> {
        let n: i64 = Self::open(db)?.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('Packages', 'Basenames')",
            [],
            |r| r.get(0),
        )?;
        Ok(n == 2)
    }

    /// What one package's header says about file `idx` being `path`.
    fn judge_one(&self, blob: &[u8], idx: usize, path: &Path, new: &FimState) -> TruthAnswer {
        use std::os::unix::ffi::OsStrExt;
        let bad = || TruthAnswer::Unavailable("an rpm header does not parse".to_owned());
        let Some(h) = Header::parse(blob) else {
            return bad();
        };
        let Some(recorded) = h.file_path(idx) else {
            return bad();
        };
        if recorded != path.as_os_str().as_bytes() {
            return TruthAnswer::Unknown;
        }
        let int = |tag, idx, default| h.or_absent(tag, h.int32(tag, idx), default);
        let digest = h.string(TAG_FILEDIGESTS, idx);
        let flags = int(TAG_FILEFLAGS, idx, 0);
        let verify = int(TAG_FILEVERIFYFLAGS, idx, !0);
        let (Some(digest), Some(algo)) = (
            h.or_absent(TAG_FILEDIGESTS, digest, b""),
            int(TAG_FILEDIGESTALGO, 0, ALGO_MD5),
        ) else {
            return bad();
        };
        let damaged = flags.is_none() || verify.is_none();
        let (flags, verify) = (flags.unwrap_or(0), verify.unwrap_or(!0));
        let answer = self.compare(flags, verify, digest, algo, h.nevra(), new);
        // Damaged flags do not hide a difference from a sound digest. Any
        // other answer needs them.
        if damaged && !matches!(answer, TruthAnswer::Mismatch(_)) {
            return bad();
        }
        answer
    }

    /// What a file's flags and digest say about its new state.
    fn compare(
        &self,
        flags: u32,
        verify: u32,
        digest: &[u8],
        algo: u32,
        nevra: Option<String>,
        new: &FimState,
    ) -> TruthAnswer {
        if flags & FLAG_GHOST != 0 || digest.is_empty() {
            return TruthAnswer::Unknown;
        }
        let truth = truth_of(self, nevra);
        if algo != ALGO_SHA256 {
            return TruthAnswer::Owned(truth);
        }
        if new.r#type.as_deref() != Some("file") {
            return TruthAnswer::Mismatch(truth);
        }
        match new.sha256.as_deref() {
            None => TruthAnswer::Owned(truth),
            Some(sha) if sha.as_bytes().eq_ignore_ascii_case(digest) => TruthAnswer::Match(truth),
            Some(_) if flags & FLAG_CONFIG != 0 => TruthAnswer::ConfigDiffers(truth),
            // `%verify(not filedigest)`: the package expects other content.
            Some(_) if verify & VERIFY_FILEDIGEST == 0 => TruthAnswer::Owned(truth),
            Some(_) => TruthAnswer::Mismatch(truth),
        }
    }

    fn query(&self, db: &Path, path: &Path, new: &FimState) -> rusqlite::Result<TruthAnswer> {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Ok(TruthAnswer::Unknown);
        };
        let c = Self::open(db)?;
        let mut owners = c.prepare("SELECT hnum, idx FROM Basenames WHERE key = ?1")?;
        let mut blob = c.prepare("SELECT blob FROM Packages WHERE hnum = ?1")?;
        let mut best = TruthAnswer::Unknown;
        let rows = owners.query_map([name], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (hnum, idx) = row?;
            let Ok(idx) = usize::try_from(idx) else {
                continue;
            };
            let bytes: Vec<u8> = blob.query_row([hnum], |r| r.get(0))?;
            let answer = self.judge_one(&bytes, idx, path, new);
            if rank(&answer) > rank(&best) {
                best = answer;
            }
        }
        Ok(best)
    }
}

impl TruthSource for Rpm {
    fn name(&self) -> &'static str {
        "rpm"
    }

    fn strength(&self) -> FimStrength {
        FimStrength::Strong
    }

    fn state(&self) -> SourceState {
        self.state.clone()
    }

    fn refresh(&mut self) {
        self.db = DB_PATHS
            .iter()
            .map(|p| under(&self.root, p))
            .find(|p| p.exists());
        self.state = match &self.db {
            Some(db) => match Self::check(db) {
                Ok(true) => SourceState::Ok,
                Ok(false) => SourceState::Unavailable(format!(
                    "{} has no Packages and Basenames tables",
                    db.display()
                )),
                Err(e) => SourceState::Unavailable(format!("opening {}: {e}", db.display())),
            },
            None if OTHER_BACKENDS.iter().any(|p| under(&self.root, p).exists()) => {
                SourceState::Unavailable("rpmdb backend not sqlite".to_owned())
            }
            None => SourceState::Absent,
        };
    }

    fn lookup(&self, path: &Path, new: &FimState, _md5: Option<&str>) -> TruthAnswer {
        let (SourceState::Ok, Some(db)) = (&self.state, &self.db) else {
            return TruthAnswer::Unknown;
        };
        self.query(db, path, new)
            .unwrap_or_else(|e| TruthAnswer::Unavailable(format!("reading {}: {e}", db.display())))
    }

    fn db_paths(&self) -> Vec<PathBuf> {
        DB_PATHS.iter().map(|p| under(&self.root, p)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use trueroot_events::FimTruth;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const OTHER: &str = "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589";

    fn strings(v: &[&str]) -> Vec<u8> {
        v.iter()
            .flat_map(|s| s.bytes().chain(std::iter::once(0)))
            .collect()
    }

    fn ints(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|n| n.to_be_bytes()).collect()
    }

    /// A header blob as the rpmdb stores it: index count, data length, the
    /// index entries, the data.
    fn header(entries: &[(u32, u32, u32, Vec<u8>)]) -> Vec<u8> {
        let mut index = Vec::new();
        let mut data = Vec::new();
        for (tag, ty, count, bytes) in entries {
            while *ty == TYPE_INT32 && data.len() % 4 != 0 {
                data.push(0);
            }
            for n in [*tag, *ty, data.len() as u32, *count] {
                index.extend_from_slice(&n.to_be_bytes());
            }
            data.extend_from_slice(bytes);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend(index);
        out.extend(data);
        out
    }

    struct File {
        dir: &'static str,
        name: &'static str,
        digest: &'static str,
        flags: u32,
        verify: u32,
    }

    fn f(dir: &'static str, name: &'static str, digest: &'static str, flags: u32) -> File {
        File {
            dir,
            name,
            digest,
            flags,
            verify: !0,
        }
    }

    fn package(name: &str, algo: Option<u32>, files: &[File]) -> Vec<u8> {
        let mut dirs: Vec<&str> = Vec::new();
        let mut dir_idx = Vec::new();
        for f in files {
            let i = dirs.iter().position(|d| *d == f.dir).unwrap_or_else(|| {
                dirs.push(f.dir);
                dirs.len() - 1
            });
            dir_idx.push(i as u32);
        }
        let n = files.len() as u32;
        let names: Vec<&str> = files.iter().map(|f| f.name).collect();
        let digests: Vec<&str> = files.iter().map(|f| f.digest).collect();
        let flags: Vec<u32> = files.iter().map(|f| f.flags).collect();
        let mut e = vec![
            (TAG_NAME, TYPE_STRING, 1, strings(&[name])),
            (TAG_VERSION, TYPE_STRING, 1, strings(&["1.2"])),
            (TAG_RELEASE, TYPE_STRING, 1, strings(&["3.fc45"])),
            (TAG_ARCH, TYPE_STRING, 1, strings(&["x86_64"])),
            (TAG_FILEDIGESTS, TYPE_STRING_ARRAY, n, strings(&digests)),
            (TAG_FILEFLAGS, TYPE_INT32, n, ints(&flags)),
            (TAG_DIRINDEXES, TYPE_INT32, n, ints(&dir_idx)),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, n, strings(&names)),
            (
                TAG_DIRNAMES,
                TYPE_STRING_ARRAY,
                dirs.len() as u32,
                strings(&dirs),
            ),
        ];
        if files.iter().any(|f| f.verify != !0) {
            let verify: Vec<u32> = files.iter().map(|f| f.verify).collect();
            e.push((TAG_FILEVERIFYFLAGS, TYPE_INT32, n, ints(&verify)));
        }
        if let Some(a) = algo {
            e.push((TAG_FILEDIGESTALGO, TYPE_INT32, 1, ints(&[a])));
        }
        header(&e)
    }

    /// Writes an rpmdb with the two tables the reader uses.
    fn rpmdb(path: &Path, packages: &[(Vec<u8>, &[&str])]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let c = Connection::open(path).unwrap();
        c.execute_batch(
            "CREATE TABLE 'Packages' (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL);
             CREATE TABLE 'Basenames' (key 'TEXT' NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL);",
        )
        .unwrap();
        for (blob, basenames) in packages {
            c.execute("INSERT INTO Packages (blob) VALUES (?1)", [blob])
                .unwrap();
            let hnum = c.last_insert_rowid();
            for (idx, b) in basenames.iter().enumerate() {
                c.execute(
                    "INSERT INTO Basenames (key, hnum, idx) VALUES (?1, ?2, ?3)",
                    rusqlite::params![b, hnum, idx as i64],
                )
                .unwrap();
            }
        }
    }

    fn root() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let tool = package(
            "tool",
            Some(8),
            &[
                f("/usr/bin/", "tool", ABC, 0),
                f("/etc/", "tool.conf", ABC, FLAG_CONFIG),
                f("/var/log/", "tool.log", "", FLAG_GHOST),
                f("/usr/share/", "tool", "", 0),
            ],
        );
        // Same basename in another directory, in another package.
        let other = package("other", Some(8), &[f("/usr/libexec/", "tool", OTHER, 0)]);
        let old = package(
            "old",
            None,
            &[f("/usr/bin/", "old", "900150983cd24fb0d6963f7d28e17f72", 0)],
        );
        rpmdb(
            &d.path().join("var/lib/rpm/rpmdb.sqlite"),
            &[
                (tool, &["tool", "tool.conf", "tool.log", "tool"]),
                (other, &["tool"]),
                (old, &["old"]),
            ],
        );
        d
    }

    fn rpm(root: &Path) -> Rpm {
        let mut s = Rpm::new(root);
        s.refresh();
        s
    }

    fn file(sha: &str) -> FimState {
        FimState {
            r#type: Some("file".into()),
            sha256: Some(sha.into()),
            ..FimState::default()
        }
    }

    fn truth(pkg: &str) -> FimTruth {
        FimTruth {
            source: "rpm".into(),
            strength: FimStrength::Strong,
            package: Some(format!("{pkg}-1.2-3.fc45.x86_64")),
        }
    }

    fn ask(s: &Rpm, path: &str, new: &FimState) -> TruthAnswer {
        s.lookup(Path::new(path), new, None)
    }

    #[test]
    fn rpm_digest_match_is_strong() {
        let d = root();
        let s = rpm(d.path());
        assert_eq!(s.state(), SourceState::Ok);
        assert_eq!(s.strength(), FimStrength::Strong);
        assert!(!s.wants_md5(Path::new("/usr/bin/tool")));
        assert_eq!(
            ask(&s, "/usr/bin/tool", &file(ABC)),
            TruthAnswer::Match(truth("tool"))
        );
        assert_eq!(
            ask(&s, "/usr/bin/tool", &file(OTHER)),
            TruthAnswer::Mismatch(truth("tool"))
        );
        // The basename index names both packages; the directory decides.
        assert_eq!(
            ask(&s, "/usr/libexec/tool", &file(OTHER)),
            TruthAnswer::Match(truth("other"))
        );
        assert_eq!(ask(&s, "/opt/tool", &file(ABC)), TruthAnswer::Unknown);
        assert_eq!(ask(&s, "/usr/bin/absent", &file(ABC)), TruthAnswer::Unknown);
        // No longer a regular file.
        let link = FimState {
            r#type: Some("symlink".into()),
            ..FimState::default()
        };
        assert_eq!(
            ask(&s, "/usr/bin/tool", &link),
            TruthAnswer::Mismatch(truth("tool"))
        );
        // Not hashed: owned, nothing to compare.
        let unhashed = FimState {
            r#type: Some("file".into()),
            ..FimState::default()
        };
        assert_eq!(
            ask(&s, "/usr/bin/tool", &unhashed),
            TruthAnswer::Owned(truth("tool"))
        );
    }

    #[test]
    fn rpm_config_flag_is_config_differs() {
        let d = root();
        let s = rpm(d.path());
        assert_eq!(
            ask(&s, "/etc/tool.conf", &file(ABC)),
            TruthAnswer::Match(truth("tool"))
        );
        assert_eq!(
            ask(&s, "/etc/tool.conf", &file(OTHER)),
            TruthAnswer::ConfigDiffers(truth("tool"))
        );
    }

    /// `%verify(not filedigest)`: the package says its file changes after
    /// the install, and `rpm -V` does not compare its content.
    #[test]
    fn rpm_file_not_verified_is_owned_not_a_mismatch() {
        let d = tempfile::tempdir().unwrap();
        let p = package(
            "tool",
            Some(8),
            &[
                File {
                    verify: !VERIFY_FILEDIGEST,
                    ..f("/var/lib/tool/", "state", ABC, 0)
                },
                f("/usr/bin/", "tool", ABC, 0),
            ],
        );
        rpmdb(
            &d.path().join("var/lib/rpm/rpmdb.sqlite"),
            &[(p, &["state", "tool"])],
        );
        let s = rpm(d.path());
        let state = "/var/lib/tool/state";
        assert_eq!(
            ask(&s, state, &file(OTHER)),
            TruthAnswer::Owned(truth("tool"))
        );
        assert_eq!(
            ask(&s, state, &file(ABC)),
            TruthAnswer::Match(truth("tool"))
        );
        // Only the content is exempt.
        let link = FimState {
            r#type: Some("symlink".into()),
            ..FimState::default()
        };
        assert_eq!(ask(&s, state, &link), TruthAnswer::Mismatch(truth("tool")));
        // The file beside it is compared as before.
        assert_eq!(
            ask(&s, "/usr/bin/tool", &file(OTHER)),
            TruthAnswer::Mismatch(truth("tool"))
        );
    }

    #[test]
    fn rpm_ghost_is_unknown() {
        let d = root();
        let s = rpm(d.path());
        assert_eq!(
            ask(&s, "/var/log/tool.log", &file(ABC)),
            TruthAnswer::Unknown
        );
        // An entry with no digest (a directory or link in the package).
        assert_eq!(ask(&s, "/usr/share/tool", &file(ABC)), TruthAnswer::Unknown);
    }

    /// A package whose digests are not SHA-256 cannot be compared.
    #[test]
    fn rpm_md5_package_is_owned_not_compared() {
        let d = root();
        let s = rpm(d.path());
        assert_eq!(
            ask(&s, "/usr/bin/old", &file(ABC)),
            TruthAnswer::Owned(truth("old"))
        );
    }

    #[test]
    fn rpm_absent_without_db() {
        let d = tempfile::tempdir().unwrap();
        let s = rpm(d.path());
        assert_eq!(s.state(), SourceState::Absent);
        assert_eq!(ask(&s, "/usr/bin/tool", &file(ABC)), TruthAnswer::Unknown);
        assert_eq!(
            s.db_paths(),
            [
                d.path().join("usr/lib/sysimage/rpm/rpmdb.sqlite"),
                d.path().join("var/lib/rpm/rpmdb.sqlite")
            ]
        );
    }

    #[test]
    fn rpm_finds_the_sysimage_path_too() {
        let d = tempfile::tempdir().unwrap();
        let p = package("tool", Some(8), &[f("/usr/bin/", "tool", ABC, 0)]);
        rpmdb(
            &d.path().join("usr/lib/sysimage/rpm/rpmdb.sqlite"),
            &[(p, &["tool"])],
        );
        let s = rpm(d.path());
        assert_eq!(s.state(), SourceState::Ok);
        assert!(matches!(
            ask(&s, "/usr/bin/tool", &file(ABC)),
            TruthAnswer::Match(_)
        ));
    }

    #[test]
    fn rpm_corrupt_db_is_unavailable() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("var/lib/rpm/rpmdb.sqlite");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, vec![0x5a; 8192]).unwrap();
        let s = rpm(d.path());
        assert!(
            matches!(s.state(), SourceState::Unavailable(_)),
            "{:?}",
            s.state()
        );

        // SQLite, but not an rpmdb.
        fs::remove_file(&p).unwrap();
        Connection::open(&p)
            .unwrap()
            .execute_batch("CREATE TABLE t (x)")
            .unwrap();
        let s = rpm(d.path());
        assert!(
            matches!(s.state(), SourceState::Unavailable(_)),
            "{:?}",
            s.state()
        );
    }

    /// The stop condition of the plan's probe: an rpm host whose database
    /// is not SQLite.
    #[test]
    fn rpm_other_backend_is_unavailable() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("var/lib/rpm");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Packages"), "bdb").unwrap();
        assert_eq!(
            rpm(d.path()).state(),
            SourceState::Unavailable("rpmdb backend not sqlite".into())
        );
    }

    /// A tag that is there and points outside the data is damage, not a
    /// file without that tag. Damaged flags still leave a digest to compare:
    /// they do not hide content that differs from it.
    #[test]
    fn rpm_tag_outside_the_header_is_unavailable() {
        let verified = File {
            verify: 1,
            ..f("/usr/bin/", "tool", ABC, 0)
        };
        let good = package("tool", Some(8), &[verified]);
        let entries = be32(&good, 0).unwrap() as usize;
        let end = be32(&good, 4).unwrap();
        for tag in [
            TAG_FILEDIGESTS,
            TAG_FILEFLAGS,
            TAG_FILEVERIFYFLAGS,
            TAG_FILEDIGESTALGO,
        ] {
            let entry = (0..entries)
                .map(|i| 8 + 16 * i)
                .find(|at| be32(&good, *at) == Some(tag))
                .unwrap();
            for offset in [end, u32::MAX] {
                let mut blob = good.clone();
                blob[entry + 8..entry + 12].copy_from_slice(&offset.to_be_bytes());
                let d = tempfile::tempdir().unwrap();
                rpmdb(
                    &d.path().join("var/lib/rpm/rpmdb.sqlite"),
                    &[(blob, &["tool"])],
                );
                let s = rpm(d.path());
                let a = ask(&s, "/usr/bin/tool", &file(ABC));
                assert!(
                    matches!(a, TruthAnswer::Unavailable(_)),
                    "tag {tag} at {offset}: {a:?}"
                );
                let a = ask(&s, "/usr/bin/tool", &file(OTHER));
                if matches!(tag, TAG_FILEFLAGS | TAG_FILEVERIFYFLAGS) {
                    assert_eq!(
                        a,
                        TruthAnswer::Mismatch(truth("tool")),
                        "tag {tag} at {offset}"
                    );
                } else {
                    assert!(
                        matches!(a, TruthAnswer::Unavailable(_)),
                        "tag {tag} at {offset}: {a:?}"
                    );
                }
            }
        }
    }

    /// One flags tag is damaged and the other says new content is expected:
    /// not a mismatch.
    #[test]
    fn rpm_damaged_flags_keep_what_the_other_flag_excuses() {
        for (damaged, flags, verify) in [
            (TAG_FILEFLAGS, 0, !VERIFY_FILEDIGEST),
            (TAG_FILEVERIFYFLAGS, FLAG_CONFIG, VERIFY_FILEDIGEST),
            (TAG_FILEVERIFYFLAGS, FLAG_GHOST, VERIFY_FILEDIGEST),
        ] {
            let mut blob = package(
                "tool",
                Some(8),
                &[File {
                    verify,
                    ..f("/etc/", "tool", ABC, flags)
                }],
            );
            let entry = (8..)
                .step_by(16)
                .find(|at| be32(&blob, *at) == Some(damaged))
                .unwrap();
            blob[entry + 8..entry + 12].copy_from_slice(&u32::MAX.to_be_bytes());
            let d = tempfile::tempdir().unwrap();
            rpmdb(
                &d.path().join("var/lib/rpm/rpmdb.sqlite"),
                &[(blob, &["tool"])],
            );
            let a = ask(&rpm(d.path()), "/etc/tool", &file(OTHER));
            assert!(
                matches!(a, TruthAnswer::Unavailable(_)),
                "tag {damaged}: {a:?}"
            );
        }
    }

    /// A header that lies about its sizes is refused, never read out of
    /// bounds.
    #[test]
    fn rpm_malformed_header_is_unavailable_for_that_path() {
        let d = tempfile::tempdir().unwrap();
        let mut blob = package("tool", Some(8), &[f("/usr/bin/", "tool", ABC, 0)]);
        let cut = blob.len() - 5;
        blob.truncate(cut);
        let mut huge = vec![0xff; 8];
        huge.extend_from_slice(&[0; 64]);
        rpmdb(
            &d.path().join("var/lib/rpm/rpmdb.sqlite"),
            &[(blob, &["tool"]), (huge, &["huge"])],
        );
        let s = rpm(d.path());
        for p in ["/usr/bin/tool", "/usr/bin/huge"] {
            assert!(
                matches!(ask(&s, p, &file(ABC)), TruthAnswer::Unavailable(_)),
                "{p}"
            );
        }
    }
}
