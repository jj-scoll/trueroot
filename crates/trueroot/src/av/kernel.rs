//! W2 Task 16: the kernel deny table as the response logic sees it. The
//! BPF-backed `AV_DENY` map is Task 18; until then the daemon and the CLI
//! use [`NoDenyMap`].

use std::io;

use trueroot_common::InodeKey;

use crate::av::cache::Cookie;

/// The kernel's deny entries, keyed by inode.
pub trait DenyMap {
    fn insert(&mut self, key: InodeKey, c: Cookie, rule_ref: u32) -> io::Result<()>;
    fn remove(&mut self, key: InodeKey) -> io::Result<()>;
    /// Denied accesses counted on `key`'s entry; `None` when there is none.
    fn hits(&self, key: InodeKey) -> io::Result<Option<u32>>;
    fn contains(&self, key: InodeKey) -> bool;
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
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

/// A `Vec`-backed deny table for tests. `fail_insert` makes every insert
/// fail as a full map does.
#[derive(Debug, Default, Clone)]
pub struct VecDenyMap {
    pub entries: Vec<(InodeKey, Cookie, u32)>,
    pub fail_insert: bool,
}

impl DenyMap for VecDenyMap {
    fn insert(&mut self, key: InodeKey, c: Cookie, rule_ref: u32) -> io::Result<()> {
        if self.fail_insert {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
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
    fn len(&self) -> u64 {
        self.entries.len() as u64
    }
}
