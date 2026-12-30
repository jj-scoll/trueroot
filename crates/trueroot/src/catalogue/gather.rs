//! What [`super::resolve`] needs from the file system, in parts that do not
//! wait for each other: the catalogue file, the list of the users' homes, each
//! home, and each search path outside the homes.
//!
//! An ordinary user can keep the lock of every directory they can list, and
//! whoever looks something up there waits until they let go. So the daemon
//! looks nothing up itself: a [`Gatherer`] asks a helper process
//! ([`crate::helper`]) for all parts and takes those that answer in time. The
//! others are named in [`Round::unanswered`], and are not asked again while the
//! process that waits for them is still there.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use trueroot_common::fsid::{self, Mounts};
use trueroot_policy::homes_from_passwd;

use super::{CatalogueError, CatalogueFile, GLOB_MAX, GLOB_SCAN_MAX, HOME_TIME_MAX, trusted_path};
use crate::av::proto::MAX_FRAME;
use crate::helper::{self, Helper, NoAnswer, Reply, Task, Wait};

/// A round ends when no part has answered for this long. More than
/// [`HOME_TIME_MAX`], so that a home which is only slow still answers.
const QUIET: Duration = Duration::from_secs(3);
/// Longest time of one round, all homes and the start of the helper together.
/// With the half second in which a helper is ended that is 10 s: the daemon's
/// start waits for the first round without a beat of the heartbeat, and the
/// kernel stops enforcing 30 s after the last one.
pub const ROUND_MAX: Duration = Duration::from_millis(9500);
/// Most of the answers the daemon takes in one round, in bytes.
const ROUND_BYTES_MAX: usize = 64 << 20;
/// Most bytes of paths found through one home.
const HOME_PATHS_MAX: usize = 1 << 20;
/// Parts that run at once, and how many more each time none of them has
/// answered for [`TICK`]. The last limit is below the helper's open files.
const AT_ONCE: usize = 16;
const AT_ONCE_MAX: usize = 48;
const TICK: Duration = Duration::from_millis(500);
/// Most parts without an answer that are named one by one.
const MISSING_MAX: usize = 16;
/// For whom a helper is counted that no part keeps waiting ([`helper::owner`]).
const NOBODY: u32 = 1 << 31;

/// A path on the wire, whatever bytes a user has put in it: one char each.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawPath(pub PathBuf);

impl Serialize for RawPath {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let chars = self.0.as_os_str().as_bytes().iter().map(|&b| char::from(b));
        s.serialize_str(&chars.collect::<String>())
    }
}

impl<'de> Deserialize<'de> for RawPath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let bytes: Result<Vec<u8>, _> = text.chars().map(u8::try_from).collect();
        Ok(Self(
            OsString::from_vec(bytes.map_err(D::Error::custom)?).into(),
        ))
    }
}

/// What a [`Part`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum What {
    /// The catalogue file.
    File,
    /// The directory the users' homes are in.
    Homes,
    /// The list of users, asked when [`What::Homes`] does not answer.
    Users,
    /// One user's home.
    Home,
    /// A search path or script outside the homes, as it is in the file.
    Search,
}

/// Something that is asked on its own, because one user can hold it up.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Part {
    pub what: What,
    pub path: RawPath,
}

impl Part {
    pub fn new(what: What, path: impl Into<PathBuf>) -> Self {
        Self {
            what,
            path: RawPath(path.into()),
        }
    }

    /// For whom a helper that waits for this part is counted. One home, or one
    /// directory of the system's, uses up the limit of no other.
    fn owner(&self) -> u32 {
        let mut h = DefaultHasher::new();
        self.hash(&mut h);
        h.finish() as u32 | NOBODY
    }
}

/// One name that was looked up in one directory, and the file it leads to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    /// Which entry; the interpreters follow the entries.
    pub entry: usize,
    /// Which of its names; an entry's scripts follow its names.
    pub name: usize,
    /// Which search path.
    pub dir: usize,
    pub path: RawPath,
    pub canon: RawPath,
    /// `path` and `canon` are both [`trusted_path`].
    pub rooted: bool,
    /// `canon` is.
    pub system: bool,
    /// The user's home it was found through.
    pub home: Option<RawPath>,
    /// It is outside that home, and not root-controlled.
    pub outside: bool,
    /// The kernel's device and inode; `None` if it is not a regular file.
    pub key: Option<(u64, u64)>,
    /// Its file system, for an entry that carries trust.
    pub magic: Option<i64>,
    /// Why `key` or `magic` could not be read.
    pub problem: Option<String>,
}

/// What a home or a search path gave.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub found: Vec<Found>,
    /// The limits that were hit.
    pub cut: Vec<String>,
}

/// The catalogue file as the helper read it.
#[derive(Serialize, Deserialize)]
enum Text {
    Is(String),
    Missing,
    Unreadable(String),
}

impl Text {
    fn read(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(text) => Self::Is(text),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::Missing,
            Err(e) => Self::Unreadable(e.to_string()),
        }
    }

    /// As [`CatalogueFile::load`].
    fn parse(self, path: &Path) -> Result<(CatalogueFile, bool), CatalogueError> {
        match self {
            Self::Is(text) => Ok((CatalogueFile::parse(&text)?, true)),
            Self::Missing => Ok((CatalogueFile::shipped(), false)),
            Self::Unreadable(e) => Err(CatalogueError::Read {
                path: path.to_owned(),
                source: io::Error::other(e),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// The file system's side

/// Filesystem time spent per user's home in one [`search`].
#[derive(Default)]
struct HomeTime(BTreeMap<PathBuf, Duration>);

impl HomeTime {
    /// Runs `f`, which reads files in `home`, or returns `None` when that
    /// home has used up [`HOME_TIME_MAX`]. Passing it is reported once.
    /// Paths outside homes (`None`) are root's and have no limit.
    fn run<T>(
        &mut self,
        home: Option<&Path>,
        cut: &mut Vec<String>,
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
            cut.push(format!(
                "{}: searching this home took over {} s; the rest is not searched",
                home.display(),
                HOME_TIME_MAX.as_secs()
            ));
        }
        self.0.insert(home.to_owned(), spent);
        Some(out)
    }
}

/// A directory or script, and the user's home it is in.
type Place = (PathBuf, Option<PathBuf>);

/// Expands `rest`, the components of `pattern` that follow `from`. A `*`
/// matches every subdirectory (following symlinks) whose name does not start
/// with `.`; a directory that cannot be listed contributes nothing.
///
/// A `*` right after a `home` component (`/home/*/.local/bin`) matches a
/// user's home, and each result carries that home: [`super::resolve`] drops a
/// file found there that resolves outside it unless the target is
/// root-controlled. A later `*` gives at most [`GLOB_MAX`] directories per
/// home, and all of them together read at most [`GLOB_SCAN_MAX`] entries per
/// home; a cut is added to `cut`.
fn expand(
    pattern: &str,
    from: Place,
    rest: &str,
    time: &mut HomeTime,
    cut: &mut Vec<String>,
) -> Vec<Place> {
    let mut out = vec![from];
    let mut prev = "";
    // Entries read per home; one past the limit once the cut is reported.
    let mut scanned: BTreeMap<Option<PathBuf>, usize> = BTreeMap::new();
    for comp in components(rest) {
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
            let rd = match time.run(home.as_deref(), cut, || fs::read_dir(base)) {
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
                cut.push(format!(
                    "{pattern}: more than {GLOB_SCAN_MAX} entries at {}; the rest are not searched",
                    base.display()
                ));
            }
            let mut names: Vec<_> = read
                .into_iter()
                .filter_map(Result::ok)
                .filter(|d| !d.file_name().as_bytes().starts_with(b"."))
                .map(|d| d.path())
                .filter(|p| time.run(home.as_deref(), cut, || p.is_dir()) == Some(true))
                .collect();
            names.sort();
            if !users {
                let n = given.entry(home).or_default();
                let before = *n;
                *n += names.len();
                names.truncate(GLOB_MAX.saturating_sub(before));
                if before <= GLOB_MAX && *n > GLOB_MAX {
                    cut.push(format!(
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

fn components(pattern: &str) -> impl Iterator<Item = &str> {
    pattern.split('/').filter(|c| !c.is_empty())
}

/// For a pattern whose first `*` is the users' homes: the directory they are
/// in, and what follows the `*`.
fn homes_of(pattern: &str) -> Option<(PathBuf, String)> {
    let comps: Vec<_> = components(pattern).collect();
    let star = comps.iter().position(|c| *c == "*")?;
    (star > 0 && comps[star - 1] == "home").then(|| {
        let base = Path::new("/").join(comps[..star].join("/"));
        (base, comps[star + 1..].join("/"))
    })
}

/// Everything `file` says to look at.
fn patterns(file: &CatalogueFile) -> impl Iterator<Item = &String> {
    let scripts = file.entries.iter().flat_map(|e| &e.scripts);
    file.search_paths.iter().chain(scripts)
}

/// Whether every search path and script outside the homes is in `answers`.
pub(super) fn searched(file: &CatalogueFile, answers: &BTreeMap<Part, Answer>) -> bool {
    patterns(file)
        .filter(|p| homes_of(p).is_none())
        .all(|p| answers.contains_key(&Part::new(What::Search, p)))
}

/// The homes in `base`. Whether one is a directory is asked when it is
/// searched: only what belongs to its own user waits for that.
fn homes_in(base: &Path) -> Vec<Part> {
    let rd = match fs::read_dir(base) {
        Ok(rd) => rd,
        Err(e) => {
            log::debug!("catalogue: skipping {base:?}: {e}");
            return Vec::new();
        }
    };
    rd.filter_map(Result::ok)
        .filter(|d| !d.file_name().as_bytes().starts_with(b"."))
        .map(|d| Part::new(What::Home, d.path()))
        .collect()
}

struct Search<'a> {
    part: &'a Part,
    mounts: &'a Mounts,
    time: HomeTime,
    out: Answer,
    /// Bytes of the paths found through a home, against [`HOME_PATHS_MAX`].
    bytes: usize,
}

/// Looks up every name of `file` in `part`, a [`What::Home`] or
/// [`What::Search`].
fn search(file: &CatalogueFile, part: &Part, mounts: &Mounts) -> Answer {
    let mut s = Search {
        part,
        mounts,
        time: HomeTime::default(),
        out: Answer::default(),
        bytes: 0,
    };
    let mut seen = BTreeSet::new();
    let mut dirs = Vec::new();
    for (i, pattern) in file.search_paths.iter().enumerate() {
        for (dir, home) in s.places(pattern) {
            let is_dir = s.time.run(home.as_deref(), &mut s.out.cut, || dir.is_dir());
            if is_dir == Some(true) && seen.insert(dir.clone()) {
                dirs.push((i, dir, home));
            }
        }
    }
    let names = file.entries.iter().map(|e| (&e.exe, e.trusts()));
    let names = names.chain(file.interpreters.iter().map(|i| (&i.exe, false)));
    for (entry, (exe, trust)) in names.enumerate() {
        for (name, exe) in exe.iter().enumerate() {
            for (dir, at, home) in &dirs {
                s.look_up((entry, name, *dir), at.join(exe), home.as_deref(), trust);
            }
        }
    }
    for (entry, e) in file.entries.iter().enumerate() {
        for (i, pattern) in e.scripts.iter().enumerate() {
            for (path, home) in s.places(pattern) {
                let at = (entry, e.exe.len() + i, 0);
                s.look_up(at, path, home.as_deref(), e.trusts());
            }
        }
    }
    s.out
}

impl Search<'_> {
    /// What `pattern` gives in this part.
    fn places(&mut self, pattern: &str) -> Vec<Place> {
        let path = &self.part.path.0;
        let (from, rest) = match (self.part.what, homes_of(pattern)) {
            (What::Home, Some((base, rest))) if path.parent() == Some(&base) => {
                ((path.clone(), Some(path.clone())), rest)
            }
            (What::Search, None) if path == Path::new(pattern) => {
                ((PathBuf::from("/"), None), pattern.to_owned())
            }
            _ => return Vec::new(),
        };
        expand(pattern, from, &rest, &mut self.time, &mut self.out.cut)
    }

    /// Canonicalises `path` (following symlinks) and reads what the file is
    /// catalogued by. A name that does not resolve gives nothing.
    fn look_up(
        &mut self,
        (entry, name, dir): (usize, usize, usize),
        path: PathBuf,
        home: Option<&Path>,
        trust: bool,
    ) {
        if self.bytes > HOME_PATHS_MAX {
            return;
        }
        let mounts = self.mounts;
        let found = self.time.run(home, &mut self.out.cut, || {
            // Most names are absent from most directories. One lstat finds
            // that out; canonicalize would read every parent first.
            fs::symlink_metadata(&path)?;
            let canon = fs::canonicalize(&path)?;
            let system = trusted_path(&canon);
            let rooted = system && trusted_path(&path);
            let outside = home.is_some_and(|h| {
                !system && !fs::canonicalize(h).is_ok_and(|h| canon.starts_with(h))
            });
            let mut problem = None;
            let magic = match (trust && rooted).then(|| fsid::fs_magic(&canon)) {
                Some(Ok(m)) => Some(m),
                Some(Err(e)) => {
                    problem = Some(format!("statfs {canon:?}: {e}"));
                    None
                }
                None => None,
            };
            let stx = fsid::statx(&canon, libc::AT_SYMLINK_NOFOLLOW)?;
            let regular = u32::from(stx.stx_mode) & libc::S_IFMT == libc::S_IFREG;
            let key = match regular.then(|| mounts.key(&stx)) {
                Some(Ok(k)) => Some((k.dev, k.ino)),
                Some(Err(e)) => {
                    problem = Some(format!("{canon:?}: {e}"));
                    None
                }
                None => None,
            };
            Ok::<_, io::Error>(Found {
                entry,
                name,
                dir,
                rooted,
                system,
                outside,
                key,
                magic,
                problem,
                home: home.map(|h| RawPath(h.to_owned())),
                canon: RawPath(canon),
                path: RawPath(path.clone()),
            })
        });
        match found {
            Some(Ok(f)) => {
                if let Some(home) = home {
                    self.bytes += f.path.0.as_os_str().len() + f.canon.0.as_os_str().len();
                    if self.bytes > HOME_PATHS_MAX {
                        self.out.cut.push(format!(
                            "{}: the paths found in this home are over {HOME_PATHS_MAX} bytes; \
                             the rest are left out",
                            home.display()
                        ));
                    }
                }
                self.out.found.push(f);
            }
            Some(Err(e)) if e.kind() != io::ErrorKind::NotFound => {
                log::debug!("catalogue: {path:?}: {e}");
            }
            _ => {}
        }
    }
}

/// Every part of `file`, one after the other, in this process.
pub(super) fn all(file: &CatalogueFile) -> io::Result<Vec<Answer>> {
    let mounts = Mounts::read()?;
    let parts: BTreeSet<Part> = patterns(file)
        .flat_map(|p| match homes_of(p) {
            Some((base, _)) => homes_in(&base),
            None => vec![Part::new(What::Search, p)],
        })
        .collect();
    Ok(parts.iter().map(|p| search(file, p, &mounts)).collect())
}

// ---------------------------------------------------------------------------
// The helper's side

/// The request.
#[derive(Serialize, Deserialize)]
struct Ask {
    /// The catalogue file.
    path: RawPath,
    /// Parts that a helper is still waiting for.
    skip: BTreeSet<Part>,
}

/// Before the JSON in a frame: its kind and the number of the part.
const HEAD: usize = 5;
/// The part, before anything of it is looked at.
const BEGIN: u8 = 0;
/// A piece of the answer that is not its last.
const MORE: u8 = 1;
/// The last piece.
const END: u8 = 2;
/// There are no more parts.
const DONE: u8 = 3;

enum Got {
    Text(Text),
    Homes(Vec<Part>),
    Answer(Answer),
}

struct Parts<'a> {
    reply: Reply<'a>,
    skip: BTreeSet<Part>,
    /// All that were ever added.
    known: BTreeSet<Part>,
    waiting: VecDeque<Part>,
    running: BTreeMap<u32, Part>,
    next: u32,
    path: PathBuf,
    file: Option<Arc<CatalogueFile>>,
    mounts: Arc<Mounts>,
    tx: mpsc::Sender<(u32, Got)>,
}

/// Answers one request of a [`Gatherer`], which comes with its mount table. It
/// does not return while a part has no answer; the daemon ends this process
/// then.
pub fn serve(msg: &[u8], mut fds: Vec<OwnedFd>, reply: Reply) -> io::Result<()> {
    let Ask { path, skip } = serde_json::from_slice(msg)?;
    let table = fds.pop().ok_or(io::ErrorKind::InvalidInput)?;
    let mut mounts = Vec::new();
    fs::File::from(table).read_to_end(&mut mounts)?;
    let (tx, rx) = mpsc::channel();
    let mut p = Parts {
        reply,
        skip,
        known: BTreeSet::new(),
        waiting: VecDeque::new(),
        running: BTreeMap::new(),
        next: 0,
        path: path.0.clone(),
        file: None,
        mounts: Arc::new(Mounts::of_table(&String::from_utf8_lossy(&mounts))?),
        tx,
    };
    p.add(Part::new(What::File, path.0));
    let mut at_once = AT_ONCE;
    loop {
        while p.running.len() < at_once
            && let Some(part) = p.waiting.pop_front()
        {
            p.start(part)?;
        }
        if p.running.is_empty() {
            return p.send(DONE, 0, &[]);
        }
        match rx.recv_timeout(TICK) {
            Ok((id, got)) => p.finish(id, got)?,
            Err(_) => {
                at_once = (at_once + AT_ONCE).min(AT_ONCE_MAX);
                if p.running.values().any(|part| part.what == What::Homes) {
                    p.add_users();
                }
            }
        }
    }
}

impl Parts<'_> {
    fn add(&mut self, part: Part) {
        if !self.known.insert(part.clone()) {
            return;
        }
        if !self.skip.contains(&part) {
            self.waiting.push_back(part);
        } else if part.what == What::Homes {
            self.add_users();
        }
    }

    /// Goes before the others: without it no home is known.
    fn add_users(&mut self) {
        let part = Part::new(What::Users, "/etc/passwd");
        if self.known.insert(part.clone()) && !self.skip.contains(&part) {
            self.waiting.push_front(part);
        }
    }

    fn start(&mut self, part: Part) -> io::Result<()> {
        let id = self.next;
        self.next += 1;
        self.json(BEGIN, id, &part)?;
        self.running.insert(id, part.clone());
        let (tx, mounts) = (self.tx.clone(), self.mounts.clone());
        let (file, path) = (self.file.clone(), self.path.clone());
        thread::Builder::new().spawn(move || {
            let got = match (part.what, &file) {
                (What::Homes, _) => Got::Homes(homes_in(&part.path.0)),
                (What::Users, _) => {
                    let users = fsid::read_lossy(&part.path.0).unwrap_or_default();
                    let homes = homes_from_passwd(&users).into_iter();
                    Got::Homes(homes.map(|h| Part::new(What::Home, h)).collect())
                }
                (What::Home | What::Search, Some(file)) => {
                    Got::Answer(search(file, &part, &mounts))
                }
                (What::File, _) | (_, None) => Got::Text(Text::read(&path)),
            };
            // Nobody listens any more: the process is ending.
            let _ = tx.send((id, got));
        })?;
        Ok(())
    }

    fn finish(&mut self, id: u32, got: Got) -> io::Result<()> {
        self.running.remove(&id);
        match got {
            Got::Answer(a) => self.json(END, id, &a),
            Got::Homes(homes) => {
                for home in homes {
                    // `/etc/passwd` also names homes that no pattern has.
                    if home.path.0.parent().is_some_and(|b| self.has_homes(b)) {
                        self.add(home);
                    }
                }
                self.json(END, id, &())
            }
            Got::Text(text) => {
                self.json(END, id, &text)?;
                // What is wrong with it is for the daemon to say.
                let Ok((file, _)) = text.parse(&self.path) else {
                    return Ok(());
                };
                let file = Arc::new(file);
                self.file = Some(file.clone());
                for p in patterns(&file) {
                    self.add(match homes_of(p) {
                        Some((base, _)) => Part::new(What::Homes, base),
                        None => Part::new(What::Search, p),
                    });
                }
                Ok(())
            }
        }
    }

    fn has_homes(&self, base: &Path) -> bool {
        self.known.contains(&Part::new(What::Homes, base))
    }

    fn json(&self, last: u8, id: u32, value: &impl Serialize) -> io::Result<()> {
        let bytes = serde_json::to_vec(value)?;
        let mut pieces = bytes.chunks(MAX_FRAME - HEAD).peekable();
        while let Some(piece) = pieces.next() {
            let kind = if pieces.peek().is_some() { MORE } else { last };
            self.send(kind, id, piece)?;
        }
        Ok(())
    }

    fn send(&self, kind: u8, id: u32, piece: &[u8]) -> io::Result<()> {
        let mut frame = vec![kind];
        frame.extend(id.to_le_bytes());
        frame.extend(piece);
        (self.reply)(&frame, &[])
    }
}

// ---------------------------------------------------------------------------
// The daemon's side

/// What one round gave.
#[derive(Debug, Default)]
pub struct Round {
    /// The catalogue file, and whether it is there (else it is the shipped
    /// one); `None` if it did not answer.
    pub file: Option<Result<(CatalogueFile, bool), CatalogueError>>,
    pub answers: BTreeMap<Part, Answer>,
    /// The parts that did not answer.
    pub unanswered: BTreeSet<Part>,
    /// Why the round ended before all parts were asked, if it did.
    pub ended: Option<String>,
}

impl Round {
    /// Whether nothing is missing.
    pub fn complete(&self) -> bool {
        self.unanswered.is_empty() && self.ended.is_none()
    }

    /// What did not answer, for the status file and the log.
    pub fn missing(&self) -> Vec<String> {
        // Some of these names are a user's.
        let name = |p: &Part| {
            p.path
                .0
                .display()
                .to_string()
                .replace(char::is_control, "?")
        };
        let mut out: Vec<String> = self.unanswered.iter().map(name).collect();
        out.dedup();
        let more = out.len().saturating_sub(MISSING_MAX);
        out.truncate(MISSING_MAX);
        if more > 0 {
            out.push(format!("{more} more"));
        }
        // Which parts were not asked by then is not known.
        if let Some(e) = &self.ended {
            let more = if out.is_empty() {
                "some or all places"
            } else {
                "maybe others"
            };
            out.push(format!("{more} ({e})"));
        }
        out
    }

    /// Whether `part`, which has no answer in this round, may still be there.
    pub fn may_have(&self, part: &Part) -> bool {
        let in_unanswered =
            |u: &Part| u.what == What::Homes && part.path.0.parent() == Some(u.path.0.as_path());
        self.ended.is_some()
            || self
                .unanswered
                .iter()
                .any(|u| u.what == What::File || u == part)
            || self.unanswered.iter().any(in_unanswered)
    }
}

/// Asks for the parts of a catalogue file.
#[derive(Debug, Default)]
pub struct Gatherer {
    /// The helpers that were left behind, and the parts they wait for.
    held: Vec<(u32, BTreeSet<Part>)>,
}

impl Gatherer {
    /// Asks for the file at `path` and everything it names, but not for the
    /// parts that a helper still waits for. Takes no longer than [`ROUND_MAX`]
    /// and the end of the helper; `beat` is called until then ([`Wait`]).
    pub fn round(&mut self, path: &Path, beat: &dyn Fn()) -> Round {
        self.held.retain(|(pid, _)| helper::is_left(*pid));
        let skip: BTreeSet<Part> = self.held.iter().flat_map(|(_, p)| p.clone()).collect();
        let mut round = Round {
            unanswered: skip.clone(),
            ..Round::default()
        };
        let ask = Ask {
            path: RawPath(path.to_owned()),
            skip,
        };
        let mut open = BTreeMap::new();
        let mut helper = Helper::new(Task::Catalogue);
        let mut pid = None;
        if let Err(e) = fill(&ask, &mut round, &mut open, &mut helper, &mut pid, beat) {
            round.ended = Some(e.to_string());
        }
        drop(helper);
        let late: BTreeSet<Part> = open.into_values().map(|(part, _)| part).collect();
        round.unanswered.extend(late.iter().cloned());
        if let Some(pid) = pid.filter(|p| helper::is_left(*p)) {
            self.held.push((pid, late));
        }
        round
    }
}

/// `open`: the parts that were begun, and the pieces of their answers.
fn fill(
    ask: &Ask,
    round: &mut Round,
    open: &mut BTreeMap<u32, (Part, Vec<u8>)>,
    helper: &mut Helper,
    pid: &mut Option<u32>,
    beat: &dyn Fn(),
) -> Result<(), NoAnswer> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let msg = serde_json::to_vec(ask).map_err(io::Error::from)?;
    let until = Instant::now() + ROUND_MAX;
    let wait = |limit| Wait {
        limit,
        meanwhile: beat,
    };
    // The helper sees the same mounts. In `/proc` it could be kept waiting.
    let mounts = helper::own_procfs()?.open(std::process::id(), "mountinfo")?;
    helper.ask(NOBODY, &msg, &[mounts.as_fd()], wait(ROUND_MAX))?;
    *pid = helper.pid();
    let mut bytes = 0;
    loop {
        let limit = QUIET.min(until.saturating_duration_since(Instant::now()));
        let owner = open.values().next().map_or(NOBODY, |(p, _)| p.owner());
        let (frame, _) = helper.answer(owner, wait(limit))?;
        bytes += frame.len();
        if bytes > ROUND_BYTES_MAX {
            return Err(io::Error::other("the answers are too long").into());
        }
        let (head, piece) = frame.split_at_checked(HEAD).ok_or_else(bad)?;
        let id = u32::from_le_bytes([head[1], head[2], head[3], head[4]]);
        match head[0] {
            DONE => return Ok(()),
            BEGIN => {
                open.insert(id, (json(piece)?, Vec::new()));
            }
            MORE => open.get_mut(&id).ok_or_else(bad)?.1.extend(piece),
            _ => {
                let (part, mut text) = open.remove(&id).ok_or_else(bad)?;
                text.extend(piece);
                match part.what {
                    What::File => {
                        round.file = Some(json::<Text>(&text)?.parse(&ask.path.0));
                    }
                    What::Homes | What::Users => {}
                    What::Home | What::Search => {
                        round.answers.insert(part, json(&text)?);
                    }
                }
            }
        }
    }
}

fn json<T: DeserializeOwned>(text: &[u8]) -> io::Result<T> {
    Ok(serde_json::from_slice(text)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_of_any_bytes_arrives_as_it_was() {
        let all: Vec<u8> = (1..=255).collect();
        let path = RawPath(OsString::from_vec(all).into());
        let text = serde_json::to_vec(&path).unwrap();
        assert_eq!(json::<RawPath>(&text).unwrap(), path);
        assert!(json::<RawPath>("\"\u{100}\"".as_bytes()).is_err());
    }

    /// The helper has no `/proc` that it could read them in without waiting.
    #[test]
    fn files_are_keyed_by_the_mounts_the_helper_is_given() {
        let t = tempfile::tempdir().unwrap();
        let [dir, file, table] = ["bin", "catalogue.toml", "mounts"].map(|n| t.path().join(n));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("agent"), "").unwrap();
        let entry = "[[entry]]\nid = \"agent\"\ntags = [\"AGENT\"]\nexe = [\"agent\"]\n";
        let text = format!("search_paths = [\"{}\"]\n{entry}", dir.display());
        fs::write(&file, text).unwrap();
        let ask = Ask {
            path: RawPath(file),
            skip: BTreeSet::new(),
        };
        let ask = serde_json::to_vec(&ask).unwrap();
        let found = |mounts: &str| {
            fs::write(&table, mounts).unwrap();
            let given = fs::File::open(&table).unwrap().into();
            let answers = std::cell::RefCell::new(Vec::new());
            let reply = |msg: &[u8], _: &[std::os::fd::BorrowedFd]| {
                answers.borrow_mut().extend(json::<Answer>(&msg[HEAD..]));
                Ok(())
            };
            serve(&ask, vec![given], &reply).unwrap();
            answers.take().remove(0).found.remove(0)
        };
        let real = found(&fs::read_to_string("/proc/self/mountinfo").unwrap());
        assert!(real.key.is_some() && real.problem.is_none(), "{real:?}");
        let other = found("0 0 0:99 / / rw - none none rw\n");
        assert!(other.key.is_none(), "{other:?}");
        assert!(other.problem.unwrap().contains("mount id"));
    }

    #[test]
    fn homes_are_the_first_wildcard_after_home() {
        let of = |p: &str| homes_of(p).map(|(base, rest)| (base.display().to_string(), rest));
        let is = |base: &str, rest: &str| Some((base.to_owned(), rest.to_owned()));
        assert_eq!(of("/home/*/.local/bin"), is("/home", ".local/bin"));
        assert_eq!(of("/srv/home/*/x/*/bin"), is("/srv/home", "x/*/bin"));
        assert_eq!(of("/home/*"), is("/home", ""));
        for none in ["/usr/bin", "*/bin", "/opt/*/home/*/bin", "/home/u/*/bin"] {
            assert_eq!(of(none), None, "{none}");
        }
    }

    #[test]
    fn what_may_still_be_there() {
        let home = |p: &str| Part::new(What::Home, p);
        let round = |unanswered: &[Part], ended: Option<&str>| Round {
            unanswered: unanswered.iter().cloned().collect(),
            ended: ended.map(str::to_owned),
            ..Round::default()
        };
        assert!(!round(&[], None).may_have(&home("/home/a")));
        assert!(round(&[], Some("late")).may_have(&home("/home/a")));
        let one = round(&[home("/home/a")], None);
        assert!(one.may_have(&home("/home/a")) && !one.may_have(&home("/home/b")));
        let list = round(&[Part::new(What::Homes, "/home")], None);
        assert!(list.may_have(&home("/home/b")) && !list.may_have(&home("/srv/home/b")));
        assert!(round(&[Part::new(What::File, "/c")], None).may_have(&home("/home/b")));
    }

    #[test]
    fn what_is_missing_is_named_up_to_a_limit() {
        let part = |i: usize| Part::new(What::Home, format!("/home/{i:02}\n"));
        let mut round = Round {
            unanswered: (0..MISSING_MAX + 3).map(part).collect(),
            ..Round::default()
        };
        let missing = round.missing();
        assert_eq!(missing.len(), MISSING_MAX + 1);
        assert_eq!(
            (&*missing[0], &*missing[MISSING_MAX]),
            ("/home/00?", "3 more")
        );
        // A round that ended early did not ask for all of them.
        round.ended = Some("why".into());
        assert_eq!(round.missing()[MISSING_MAX + 1..], ["maybe others (why)"]);
        round.unanswered.clear();
        assert_eq!(round.missing(), ["some or all places (why)"]);
    }
}
