//! W2 Task 16: the kernel deny table as the response logic sees it.
//! [`BpfDenyMap`] is the kernel's `AV_DENY` (Task 18), which the daemon
//! uses where the `av` hook attached; elsewhere, and in the CLI, it is
//! [`NoDenyMap`].

use std::io;
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::process;
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::maps::{Array, HashMap as BpfHashMap, MapData, MapError, PerCpuArray};
use trueroot_common::{AvDenyEntry, InodeKey, av_config_idx, av_drop_idx, maps};

use crate::av::cache::Cookie;
use crate::av::deny_gc::{self, Handles, Probe};
use crate::config::{AvMode, Config};
use crate::procfs::Procfs;

/// The loader's name for the hook that reads the deny table
/// (`mmap_file`); in `hooks_attached` where it attached.
pub const AV_MMAP_HOOK: &str = "av_mmap_file";

/// The kernel's deny entries, keyed by inode.
pub trait DenyMap {
    fn insert(&mut self, key: InodeKey, c: Cookie, rule_ref: u32) -> io::Result<()>;
    fn remove(&mut self, key: InodeKey) -> io::Result<()>;
    /// Denied accesses counted on `key`'s entry; `None` when there is none.
    fn hits(&self, key: InodeKey) -> io::Result<Option<u32>>;
    fn contains(&self, key: InodeKey) -> bool;
    /// Whether `key` has an entry for the file as it is with `_c`: the hook
    /// lets it through in any other state.
    fn holds(&self, key: InodeKey, _c: Cookie) -> bool {
        self.contains(key)
    }
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Notes how to find the file of `key`'s entry again, from an open
    /// descriptor of it, so [`Self::collect`] can tell when it is gone.
    fn remember(&mut self, _key: InodeKey, _file: BorrowedFd) {}
    /// Removes the entries whose file is provably gone or can no longer
    /// match; how many went. Called at the scanner's start, and when an insert
    /// fails, before the response gives the entry up.
    fn collect(&mut self) -> u64 {
        0
    }
}

/// No deny hook (below T2, or the `av` hook did not attach): inserts
/// succeed and do nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoDenyMap;

impl DenyMap for NoDenyMap {
    fn insert(&mut self, _: InodeKey, _: Cookie, _: u32) -> io::Result<()> {
        Ok(())
    }
    fn remove(&mut self, _: InodeKey) -> io::Result<()> {
        Ok(())
    }
    fn hits(&self, _: InodeKey) -> io::Result<Option<u32>> {
        Ok(None)
    }
    fn contains(&self, _: InodeKey) -> bool {
        false
    }
    fn len(&self) -> u64 {
        0
    }
}

/// The `AV_DENY` value for a file with cookie `c` that `rule_ref` matched.
pub fn entry_of(c: Cookie, rule_ref: u32) -> AvDenyEntry {
    AvDenyEntry {
        ctime_sec: c.ctime_sec,
        size: c.size,
        last_report_ns: 0,
        ctime_nsec: c.ctime_nsec,
        rule_ref,
        flags: 0,
        hits: 0,
    }
}

/// The cookie an `AV_DENY` value holds.
pub fn cookie_of(e: &AvDenyEntry) -> Cookie {
    Cookie {
        ctime_sec: e.ctime_sec,
        ctime_nsec: e.ctime_nsec,
        size: e.size,
    }
}

/// `AV_CONFIG[MODE]` for `cfg`: 1 (refuse) only for the antivirus enabled
/// in enforce mode.
pub fn av_mode_value(cfg: &Config) -> u64 {
    u64::from(cfg.av_enabled && cfg.av_mode == AvMode::Enforce)
}

fn map_err(name: &'static str) -> impl Fn(MapError) -> io::Error {
    move |e| match e {
        // Keeps the errno: a full table is `E2BIG`.
        MapError::SyscallError(s) => s.io_error,
        e => io::Error::other(format!("map {name}: {e}")),
    }
}

/// Writes `AV_CONFIG` for `cfg`. Called at every daemon start: the map is
/// pinned and reused, so an earlier run's enforce mode would otherwise
/// outlive a configuration that turned it off. Strict mode is not built;
/// `STRICT` is written 0.
pub fn write_av_config(ebpf: &mut Ebpf, cfg: &Config) -> io::Result<()> {
    let map = ebpf.map_mut(maps::AV_CONFIG).ok_or_else(|| {
        io::Error::other(format!(
            "map {} missing from the loaded object",
            maps::AV_CONFIG
        ))
    })?;
    let mut config: Array<_, u64> = Array::try_from(map).map_err(map_err(maps::AV_CONFIG))?;
    config
        .set(av_config_idx::MODE, &av_mode_value(cfg), 0)
        .map_err(map_err(maps::AV_CONFIG))?;
    config
        .set(av_config_idx::STRICT, &0, 0)
        .map_err(map_err(maps::AV_CONFIG))
}

/// Refuses a deny entry for the daemon's own executable, `own`. The
/// daemon starts its scan workers from that file, so an entry for it would
/// refuse the workers and the daemon's next start.
///
/// By key alone, and only about the entry: the response does not stop on
/// it. A match on the running binary never asks for an entry
/// (`respond_with` ends it as an alert first, by key and content hash).
fn refuse_own(own: Option<InodeKey>, key: InodeKey) -> io::Result<()> {
    if own == Some(key) {
        return Err(io::Error::other(
            "the daemon's own executable is never denied",
        ));
    }
    Ok(())
}

/// How long after a collection that removed nothing the next one waits: a
/// table full of live entries is not walked for every match.
const COLLECT_EVERY: Duration = Duration::from_secs(60);

/// The kernel's `AV_DENY`.
pub struct BpfDenyMap {
    deny: BpfHashMap<MapData, InodeKey, AvDenyEntry>,
    /// The daemon's own executable; `None` when it could not be read.
    own: Option<InodeKey>,
    /// Where each entry's file handle is saved; `None` when the directory
    /// could not be made, and then nothing is ever collected.
    handles: Option<Handles>,
    /// When a collection last removed nothing.
    fruitless: Option<Instant>,
}

impl BpfDenyMap {
    /// Takes the table from the loaded object. The table is pinned and
    /// outlives the daemon: the scanner collects the entries whose file went
    /// away while no daemon ran ([`DenyMap::collect`]), and without a scanner
    /// the kernel does not use them. `handles_dir` is where the file handles
    /// that decide it are kept.
    pub fn take(ebpf: &mut Ebpf, handles_dir: &Path) -> io::Result<Self> {
        let deny = ebpf.take_map(maps::AV_DENY).ok_or_else(|| {
            io::Error::other(format!(
                "map {} missing from the loaded object",
                maps::AV_DENY
            ))
        })?;
        let mut deny: BpfHashMap<MapData, InodeKey, AvDenyEntry> =
            BpfHashMap::try_from(deny).map_err(map_err(maps::AV_DENY))?;
        let own = Procfs::own()
            .and_then(|proc| proc.exe_key(process::id(), "exe", &proc.mounts()?))
            .ok();
        // The table is pinned: an entry an earlier build wrote goes too.
        if let Some(own) = own {
            let _ = deny.remove(&own);
        }
        let handles = Handles::open(handles_dir, crate::secure::ROOT_UID)
            .inspect_err(|e| {
                log::warn!(
                    "antivirus: {}: {e}; deny entries of removed files are not collected",
                    handles_dir.display()
                );
            })
            .ok();
        Ok(Self {
            deny,
            own,
            handles,
            fruitless: None,
        })
    }

    /// Removes every entry [`deny_gc`] finds dead; how many went.
    fn collect_now(&mut self) -> u64 {
        let Some(handles) = &self.handles else {
            return 0;
        };
        let mut probe = match Probe::read() {
            Ok(probe) => probe,
            Err(e) => {
                log::warn!("antivirus: deny entries not collected, reading the mount table: {e}");
                return 0;
            }
        };
        let entries: Vec<(InodeKey, Cookie)> = self
            .deny
            .iter()
            .filter_map(Result::ok)
            .map(|(key, e)| (key, cookie_of(&e)))
            .collect();
        let dead = deny_gc::dead(&entries, handles, &mut |key, cookie, handle| {
            probe.fate(key, cookie, handle)
        });
        let mut gone = 0;
        for key in dead {
            if matches!(self.deny.remove(&key), Ok(()) | Err(MapError::KeyNotFound)) {
                handles.forget(key);
                gone += 1;
            }
        }
        gone
    }
}

impl DenyMap for BpfDenyMap {
    fn insert(&mut self, key: InodeKey, c: Cookie, rule_ref: u32) -> io::Result<()> {
        refuse_own(self.own, key)?;
        self.deny
            .insert(&key, &entry_of(c, rule_ref), 0)
            .map_err(map_err(maps::AV_DENY))
    }
    fn remove(&mut self, key: InodeKey) -> io::Result<()> {
        match self.deny.remove(&key) {
            Ok(()) | Err(MapError::KeyNotFound) => {}
            Err(MapError::SyscallError(s)) if s.io_error.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(map_err(maps::AV_DENY)(e)),
        }
        if let Some(handles) = &self.handles {
            handles.forget(key);
        }
        Ok(())
    }
    fn hits(&self, key: InodeKey) -> io::Result<Option<u32>> {
        match self.deny.get(&key, 0) {
            Ok(e) => Ok(Some(e.hits)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(MapError::SyscallError(s)) if s.io_error.raw_os_error() == Some(libc::ENOENT) => {
                Ok(None)
            }
            Err(e) => Err(map_err(maps::AV_DENY)(e)),
        }
    }
    fn contains(&self, key: InodeKey) -> bool {
        self.deny.get(&key, 0).is_ok()
    }
    fn holds(&self, key: InodeKey, c: Cookie) -> bool {
        self.deny.get(&key, 0).is_ok_and(|e| cookie_of(&e) == c)
    }
    fn len(&self) -> u64 {
        self.deny.keys().filter(Result::is_ok).count() as u64
    }
    fn remember(&mut self, key: InodeKey, file: BorrowedFd) {
        let Some(handles) = &self.handles else { return };
        // No handle (the file system gives none): the entry is kept until
        // a clean rescan or an allow removes it.
        let handle = deny_gc::handle_of(file).ok();
        if let Err(e) = handles.set(key, handle.as_ref()) {
            log::debug!("antivirus: saving a deny entry's file handle: {e}");
        }
    }
    fn collect(&mut self) -> u64 {
        if self.fruitless.is_some_and(|t| t.elapsed() < COLLECT_EVERY) {
            return 0;
        }
        let gone = self.collect_now();
        self.fruitless = (gone == 0).then(Instant::now);
        gone
    }
}

/// `AV_DROPS`, summed over CPUs.
pub struct AvDrops(PerCpuArray<MapData, u64>);

impl AvDrops {
    pub fn take(ebpf: &mut Ebpf) -> io::Result<Self> {
        let map = ebpf.take_map(maps::AV_DROPS).ok_or_else(|| {
            io::Error::other(format!(
                "map {} missing from the loaded object",
                maps::AV_DROPS
            ))
        })?;
        Ok(Self(
            PerCpuArray::try_from(map).map_err(map_err(maps::AV_DROPS))?,
        ))
    }

    /// Hit records neither ring buffer had room for.
    pub fn hit(&self) -> u64 {
        self.0
            .get(&av_drop_idx::HIT, 0)
            .map(|v| v.iter().copied().fold(0u64, u64::wrapping_add))
            .unwrap_or(0)
    }
}

/// A `Vec`-backed deny table for tests. `fail_insert` makes every insert
/// fail as a full map does; `ok_inserts` lets that many through first;
/// `cap` is the table's size (a new key past it fails); `dead` are the
/// keys [`DenyMap::collect`] finds gone.
#[derive(Debug, Default, Clone)]
pub struct VecDenyMap {
    pub entries: Vec<(InodeKey, Cookie, u32)>,
    pub fail_insert: bool,
    pub ok_inserts: Option<u32>,
    pub cap: Option<usize>,
    pub dead: Vec<InodeKey>,
    pub remembered: Vec<InodeKey>,
    /// Refused as [`BpfDenyMap`] refuses the daemon's own executable.
    pub own: Option<InodeKey>,
    /// Every `insert` call, refused or not.
    pub inserts: u32,
}

impl DenyMap for VecDenyMap {
    fn insert(&mut self, key: InodeKey, c: Cookie, rule_ref: u32) -> io::Result<()> {
        self.inserts += 1;
        refuse_own(self.own, key)?;
        let full = self
            .cap
            .is_some_and(|cap| !self.contains(key) && self.entries.len() >= cap);
        if self.fail_insert || self.ok_inserts == Some(0) || full {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        if let Some(n) = &mut self.ok_inserts {
            *n -= 1;
        }
        self.entries.retain(|(k, _, _)| *k != key);
        self.entries.push((key, c, rule_ref));
        Ok(())
    }
    fn remove(&mut self, key: InodeKey) -> io::Result<()> {
        self.entries.retain(|(k, _, _)| *k != key);
        Ok(())
    }
    fn hits(&self, key: InodeKey) -> io::Result<Option<u32>> {
        Ok(self.contains(key).then_some(0))
    }
    fn contains(&self, key: InodeKey) -> bool {
        self.entries.iter().any(|(k, _, _)| *k == key)
    }
    fn holds(&self, key: InodeKey, c: Cookie) -> bool {
        self.entries.iter().any(|(k, e, _)| *k == key && *e == c)
    }
    fn len(&self) -> u64 {
        self.entries.len() as u64
    }
    fn remember(&mut self, key: InodeKey, _: BorrowedFd) {
        self.remembered.push(key);
    }
    fn collect(&mut self) -> u64 {
        let before = self.entries.len();
        self.entries.retain(|(k, _, _)| !self.dead.contains(k));
        (before - self.entries.len()) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_daemons_own_executable_is_never_denied() {
        let own = InodeKey { dev: 7, ino: 11 };
        let other = InodeKey { dev: 7, ino: 12 };
        let e = refuse_own(Some(own), own).unwrap_err();
        assert!(e.to_string().contains("own executable"), "{e}");
        assert!(refuse_own(Some(own), other).is_ok());
        // The key could not be read: nothing to compare with.
        assert!(refuse_own(None, own).is_ok());
    }

    /// What the kernel compares is exactly what the scan saw; the report
    /// time and the hit count start at 0, so the first access reports.
    #[test]
    fn deny_entry_carries_the_cookie_and_the_rule() {
        let c = Cookie {
            ctime_sec: 1_700_000_000,
            ctime_nsec: 999_999_999,
            size: 4096,
        };
        let e = entry_of(c, 7);
        assert_eq!(
            (e.ctime_sec, e.ctime_nsec, e.size, e.rule_ref),
            (1_700_000_000, 999_999_999, 4096, 7)
        );
        assert_eq!((e.last_report_ns, e.hits, e.flags), (0, 0, 0));
        assert_eq!(cookie_of(&e), c);
    }

    /// The kernel refuses only for `av_enabled` with `av_mode = "enforce"`;
    /// the default configuration, and the antivirus off, write audit.
    #[test]
    fn kernel_mode_is_enforce_only_when_enabled_and_enforcing() {
        let mut cfg = Config::default();
        assert_eq!(av_mode_value(&cfg), 0);
        cfg.av_mode = AvMode::Enforce;
        assert_eq!(av_mode_value(&cfg), 0, "not enabled");
        cfg.av_enabled = true;
        assert_eq!(av_mode_value(&cfg), 1);
        cfg.av_mode = AvMode::Audit;
        assert_eq!(av_mode_value(&cfg), 0);
    }
}
