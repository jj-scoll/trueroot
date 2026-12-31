//! The kernel's watch maps (`FIM_INODE`, `FIM_DIR`) and the
//! `CONFIG[FIM_ENABLED]` switch, kept by the worker.
//!
//! [`FimMaps`] mirrors what it wrote, so a sync is a difference: adds
//! first, then removes, so a watched object is never briefly out of both
//! maps. Map access goes through [`WatchMapIo`]; the tests use a fake.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use trueroot_common::{FimWatch, InodeKey, fim_watch};

use crate::fim::hasher;
use crate::fim::scan::PathIndex;
use crate::fim::watch::Expanded;

/// Which of the two watch maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Which {
    Inode,
    Dir,
}

#[derive(Debug)]
pub enum PutError {
    /// The map holds as many entries as it can.
    Full,
    Io(io::Error),
}

/// The kernel map had no room: the object is watched by scanning only.
#[derive(Debug, PartialEq, Eq)]
pub struct WatchOverflow;

/// What one sync did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub added: u64,
    pub removed: u64,
    /// Entries that did not fit.
    pub overflow: u64,
    /// Entries that could not be written or read for another reason.
    pub failed: u64,
}

/// One write or delete on the kernel maps.
pub trait WatchMapIo: Send {
    fn put(&mut self, which: Which, key: InodeKey, w: FimWatch) -> Result<(), PutError>;
    /// A missing key is not an error.
    fn delete(&mut self, which: Which, key: InodeKey) -> io::Result<()>;
    /// What the map holds now (a previous run's entries included).
    fn keys(&mut self, which: Which) -> io::Result<Vec<InodeKey>>;
    fn set_enabled(&mut self, on: bool) -> io::Result<()>;
}

pub struct FimMaps {
    io: Box<dyn WatchMapIo>,
    inodes: BTreeMap<InodeKey, FimWatch>,
    dirs: BTreeMap<InodeKey, FimWatch>,
}

/// The kernel key of `path`, as the scan computes it.
fn key_of(path: &Path) -> Option<InodeKey> {
    hasher::lstat_meta(path).ok().map(|m| m.key)
}

fn watch(set: usize, flags: u32) -> FimWatch {
    FimWatch {
        set_id: u32::try_from(set).unwrap_or(u32::MAX),
        flags,
    }
}

impl FimMaps {
    /// Starts from what the maps hold now: a previous run's entries are
    /// removed by the first [`FimMaps::sync`] that does not name them.
    pub fn new(mut io: Box<dyn WatchMapIo>) -> Self {
        let mut held = |which| {
            io.keys(which)
                .inspect_err(|e| log::warn!("fim: reading the {which:?} watch map: {e}"))
                .unwrap_or_default()
                .into_iter()
                // The value is not known; it is rewritten by the next sync.
                .map(|k| (k, watch(usize::MAX, u32::MAX)))
                .collect::<BTreeMap<_, _>>()
        };
        let inodes = held(Which::Inode);
        let dirs = held(Which::Dir);
        Self { io, inodes, dirs }
    }

    /// The maps, for a worker in a process of its own.
    pub(super) fn into_io(self) -> Box<dyn WatchMapIo> {
        self.io
    }

    /// The loaded object's watch maps, and `CONFIG` opened again from its
    /// pin (the policy maps own the object's handle on it).
    pub fn take(ebpf: &mut aya::Ebpf, pins: &crate::loader::PinLayout) -> io::Result<Self> {
        Ok(Self::new(Box::new(BpfWatchMaps::take(ebpf, pins)?)))
    }

    fn put(&mut self, which: Which, key: InodeKey, w: FimWatch, stats: &mut SyncStats) -> bool {
        let mirror = match which {
            Which::Inode => &mut self.inodes,
            Which::Dir => &mut self.dirs,
        };
        if mirror.get(&key) == Some(&w) {
            return true;
        }
        match self.io.put(which, key, w) {
            Ok(()) => {
                mirror.insert(key, w);
                stats.added += 1;
                true
            }
            Err(PutError::Full) => {
                stats.overflow += 1;
                false
            }
            Err(PutError::Io(e)) => {
                log::warn!("fim: writing the {which:?} watch map: {e}");
                stats.failed += 1;
                false
            }
        }
    }

    /// The watch set's directories (`FIM_DIR`) and its singly-watched
    /// files (`FIM_INODE`: a file whose directory is watched for its
    /// entries only). Adds only; what is below a recursive root is the
    /// walk's, and [`FimMaps::sync`] completes the maps after the scan.
    pub fn sync_roots(&mut self, e: &Expanded) -> SyncStats {
        let mut stats = SyncStats::default();
        let entries_only: BTreeMap<&Path, ()> = e
            .dirs
            .iter()
            .filter(|(_, _, f)| f & fim_watch::RECURSIVE == 0)
            .map(|(p, _, _)| (p.as_path(), ()))
            .collect();
        for (path, set, flags) in &e.dirs {
            match key_of(path) {
                Some(k) => {
                    self.put(Which::Dir, k, watch(*set, *flags), &mut stats);
                }
                None => stats.failed += 1,
            }
        }
        for (path, set) in &e.files {
            if !path.parent().is_some_and(|d| entries_only.contains_key(d)) {
                continue;
            }
            match key_of(path) {
                Some(k) => {
                    self.put(Which::Inode, k, watch(*set, 0), &mut stats);
                }
                None => stats.failed += 1,
            }
        }
        stats
    }

    /// Makes the maps hold exactly the watch set as the scan found it:
    /// every directory of `e.dirs` in `FIM_DIR`, every watched file in
    /// `FIM_INODE`, keyed as `index` has them. Adds before removes.
    pub fn sync(&mut self, e: &Expanded, index: &PathIndex) -> SyncStats {
        let mut stats = SyncStats::default();
        let key = |p: &PathBuf| index.key_of(p).or_else(|| key_of(p));
        let dirs: BTreeMap<InodeKey, FimWatch> = e
            .dirs
            .iter()
            .filter_map(|(p, set, flags)| Some((key(p)?, watch(*set, *flags))))
            .collect();
        let inodes: BTreeMap<InodeKey, FimWatch> = e
            .files
            .iter()
            .filter_map(|(p, set)| Some((index.key_of(p)?, watch(*set, 0))))
            .collect();
        for (which, want) in [(Which::Dir, &dirs), (Which::Inode, &inodes)] {
            for (k, w) in want {
                self.put(which, *k, *w, &mut stats);
            }
        }
        for (which, want) in [(Which::Dir, &dirs), (Which::Inode, &inodes)] {
            let mirror = match which {
                Which::Inode => &mut self.inodes,
                Which::Dir => &mut self.dirs,
            };
            let gone: Vec<InodeKey> = mirror
                .keys()
                .filter(|k| !want.contains_key(k))
                .copied()
                .collect();
            for k in gone {
                match self.io.delete(which, k) {
                    Ok(()) => {
                        mirror.remove(&k);
                        stats.removed += 1;
                    }
                    Err(e) => {
                        log::warn!("fim: removing from the {which:?} watch map: {e}");
                        stats.failed += 1;
                    }
                }
            }
        }
        stats
    }

    /// One object found by a record (a create, a rename into the set).
    pub fn add_inode(&mut self, key: InodeKey, w: FimWatch) -> Result<(), WatchOverflow> {
        let mut stats = SyncStats::default();
        if self.put(Which::Inode, key, w, &mut stats) || stats.overflow == 0 {
            Ok(())
        } else {
            Err(WatchOverflow)
        }
    }

    /// An object that is gone or replaced: its number can be handed to an
    /// unrelated file, which must not be a watch hit.
    pub fn remove_inode(&mut self, key: InodeKey) {
        if !self.inodes.contains_key(&key) {
            return;
        }
        match self.io.delete(Which::Inode, key) {
            Ok(()) => {
                self.inodes.remove(&key);
            }
            Err(e) => log::warn!("fim: removing from the Inode watch map: {e}"),
        }
    }

    pub fn set_enabled(&mut self, on: bool) -> io::Result<()> {
        self.io.set_enabled(on)
    }

    pub fn len(&self, which: Which) -> usize {
        match which {
            Which::Inode => self.inodes.len(),
            Which::Dir => self.dirs.len(),
        }
    }
}

/// The pinned maps of the loaded object.
struct BpfWatchMaps {
    inode: aya::maps::HashMap<aya::maps::MapData, InodeKey, FimWatch>,
    dir: aya::maps::HashMap<aya::maps::MapData, InodeKey, FimWatch>,
    config: aya::maps::Array<aya::maps::MapData, u64>,
}

fn other(name: &str) -> impl Fn(aya::maps::MapError) -> io::Error + '_ {
    move |e| io::Error::other(format!("map {name}: {e}"))
}

impl BpfWatchMaps {
    fn take(ebpf: &mut aya::Ebpf, pins: &crate::loader::PinLayout) -> io::Result<Self> {
        use trueroot_common::maps;
        let take = |ebpf: &mut aya::Ebpf, name: &'static str| {
            let m = ebpf.take_map(name).ok_or_else(|| {
                io::Error::other(format!("map {name} missing from the loaded object"))
            })?;
            aya::maps::HashMap::try_from(m).map_err(other(name))
        };
        let inode = take(ebpf, maps::FIM_INODE)?;
        let dir = take(ebpf, maps::FIM_DIR)?;
        let data = aya::maps::MapData::from_pin(pins.maps().join(maps::CONFIG))
            .map_err(other(maps::CONFIG))?;
        let config =
            aya::maps::Array::try_from(aya::maps::Map::Array(data)).map_err(other(maps::CONFIG))?;
        Ok(Self { inode, dir, config })
    }

    fn map(
        &mut self,
        which: Which,
    ) -> &mut aya::maps::HashMap<aya::maps::MapData, InodeKey, FimWatch> {
        match which {
            Which::Inode => &mut self.inode,
            Which::Dir => &mut self.dir,
        }
    }
}

impl WatchMapIo for BpfWatchMaps {
    fn put(&mut self, which: Which, key: InodeKey, w: FimWatch) -> Result<(), PutError> {
        match self.map(which).insert(&key, &w, 0) {
            Ok(()) => Ok(()),
            Err(aya::maps::MapError::SyscallError(s))
                if s.io_error.raw_os_error() == Some(libc::E2BIG) =>
            {
                Err(PutError::Full)
            }
            Err(e) => Err(PutError::Io(io::Error::other(e.to_string()))),
        }
    }

    fn delete(&mut self, which: Which, key: InodeKey) -> io::Result<()> {
        match self.map(which).remove(&key) {
            Ok(()) | Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            Err(aya::maps::MapError::SyscallError(s))
                if s.io_error.raw_os_error() == Some(libc::ENOENT) =>
            {
                Ok(())
            }
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }

    fn keys(&mut self, which: Which) -> io::Result<Vec<InodeKey>> {
        self.map(which)
            .keys()
            .map(|k| k.map_err(|e| io::Error::other(e.to_string())))
            .collect()
    }

    fn set_enabled(&mut self, on: bool) -> io::Result<()> {
        self.config
            .set(trueroot_common::config_idx::FIM_ENABLED, &u64::from(on), 0)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Records every call; each map holds at most its capacity.
    #[derive(Clone, Default)]
    pub struct FakeMaps {
        pub calls: Arc<Mutex<Vec<String>>>,
        pub held: Arc<Mutex<BTreeMap<(u8, InodeKey), FimWatch>>>,
        pub cap_inode: usize,
        pub cap_dir: usize,
        pub enabled: Arc<Mutex<Option<bool>>>,
    }

    impl FakeMaps {
        pub fn new(cap_inode: usize, cap_dir: usize) -> Self {
            Self {
                cap_inode,
                cap_dir,
                ..Self::default()
            }
        }

        pub fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        pub fn count(&self, which: Which) -> usize {
            let tag = which as u8;
            self.held
                .lock()
                .unwrap()
                .keys()
                .filter(|(t, _)| *t == tag)
                .count()
        }

        pub fn holds(&self, which: Which, key: InodeKey) -> bool {
            self.held.lock().unwrap().contains_key(&(which as u8, key))
        }
    }

    impl WatchMapIo for FakeMaps {
        fn put(&mut self, which: Which, key: InodeKey, w: FimWatch) -> Result<(), PutError> {
            let cap = match which {
                Which::Inode => self.cap_inode,
                Which::Dir => self.cap_dir,
            };
            let mut held = self.held.lock().unwrap();
            let tag = which as u8;
            if !held.contains_key(&(tag, key))
                && held.keys().filter(|(t, _)| *t == tag).count() >= cap
            {
                return Err(PutError::Full);
            }
            held.insert((tag, key), w);
            self.calls
                .lock()
                .unwrap()
                .push(format!("put {which:?} {}", key.ino));
            Ok(())
        }

        fn delete(&mut self, which: Which, key: InodeKey) -> io::Result<()> {
            self.held.lock().unwrap().remove(&(which as u8, key));
            self.calls
                .lock()
                .unwrap()
                .push(format!("del {which:?} {}", key.ino));
            Ok(())
        }

        fn keys(&mut self, which: Which) -> io::Result<Vec<InodeKey>> {
            let tag = which as u8;
            Ok(self
                .held
                .lock()
                .unwrap()
                .keys()
                .filter(|(t, _)| *t == tag)
                .map(|(_, k)| *k)
                .collect())
        }

        fn set_enabled(&mut self, on: bool) -> io::Result<()> {
            *self.enabled.lock().unwrap() = Some(on);
            self.calls.lock().unwrap().push(format!("enable {on}"));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::fake::FakeMaps;
    use super::*;

    /// A recursive root `r` with a file and a subdirectory, and a
    /// singly-watched file `s/one` (its directory watched for entries).
    struct Tree {
        _tmp: tempfile::TempDir,
        e: Expanded,
        index: PathIndex,
    }

    fn tree() -> Tree {
        let tmp = tempfile::tempdir().unwrap();
        let r = tmp.path().join("r");
        let s = tmp.path().join("s");
        fs::create_dir_all(r.join("sub")).unwrap();
        fs::create_dir(&s).unwrap();
        for f in [r.join("f"), r.join("sub/g"), s.join("one")] {
            fs::write(f, "x").unwrap();
        }
        let e = Expanded {
            files: vec![(r.join("f"), 0), (r.join("sub/g"), 0), (s.join("one"), 1)],
            dirs: vec![
                (r.clone(), 0, fim_watch::RECURSIVE),
                (s.clone(), 1, fim_watch::ENTRIES),
            ],
            subdirs: vec![(r.join("sub"), 0, 1)],
            ..Expanded::default()
        };
        let mut index = PathIndex::default();
        for p in [
            r.clone(),
            s.clone(),
            r.join("sub"),
            r.join("f"),
            r.join("sub/g"),
            s.join("one"),
        ] {
            index.insert(key_of(&p).unwrap(), p);
        }
        Tree {
            _tmp: tmp,
            e,
            index,
        }
    }

    #[test]
    fn sync_roots_writes_dirs_and_single_files_only() {
        let t = tree();
        let fake = FakeMaps::new(100, 100);
        let mut m = FimMaps::new(Box::new(fake.clone()));
        let stats = m.sync_roots(&t.e);
        assert_eq!((stats.added, stats.overflow, stats.failed), (3, 0, 0));
        assert_eq!(fake.count(Which::Dir), 2);
        assert_eq!(fake.count(Which::Inode), 1, "only s/one");
        let one = t.index.key_of(&t.e.files[2].0).unwrap();
        assert!(fake.holds(Which::Inode, one));
    }

    #[test]
    fn sync_adds_before_removes() {
        let t = tree();
        let fake = FakeMaps::new(100, 100);
        // A previous run's entry the watch set no longer names.
        let stale = InodeKey { dev: 1, ino: 999 };
        fake.held
            .lock()
            .unwrap()
            .insert((Which::Inode as u8, stale), watch(0, 0));
        let mut m = FimMaps::new(Box::new(fake.clone()));
        let stats = m.sync(&t.e, &t.index);
        assert_eq!((stats.added, stats.removed), (5, 1));
        let calls = fake.calls();
        let first_del = calls.iter().position(|c| c.starts_with("del")).unwrap();
        assert!(
            calls[..first_del].iter().all(|c| c.starts_with("put")),
            "{calls:?}"
        );
        assert_eq!(calls.len(), 6, "{calls:?}");
        assert!(!fake.holds(Which::Inode, stale));
        // A second sync with nothing changed writes nothing.
        assert_eq!(m.sync(&t.e, &t.index), SyncStats::default());
    }

    #[test]
    fn map_full_is_watch_overflow() {
        let t = tree();
        let fake = FakeMaps::new(1, 100);
        let mut m = FimMaps::new(Box::new(fake.clone()));
        let stats = m.sync(&t.e, &t.index);
        assert_eq!(stats.overflow, 2, "three files, room for one");
        assert_eq!(
            m.add_inode(InodeKey { dev: 1, ino: 7 }, watch(0, 0)),
            Err(WatchOverflow)
        );
        let held = *fake
            .held
            .lock()
            .unwrap()
            .keys()
            .find(|(t, _)| *t == Which::Inode as u8)
            .unwrap();
        // Writing what is already there is not an overflow.
        assert_eq!(m.add_inode(held.1, watch(0, 0)), Ok(()));
    }
}
