//! Userspace access to `TASK_LINEAGE`, the `BPF_MAP_TYPE_TASK_STORAGE` map.
//!
//! aya has no wrapper for task storage (it loads as an unsupported map), so
//! this issues `BPF_MAP_UPDATE_ELEM` / `BPF_MAP_LOOKUP_ELEM` on aya's
//! `MapData` fd directly. The key of a task-storage element is a pidfd
//! (`pidfd_open(2)`, 5.3+), which names the thread-group leader of a
//! process. This is the userspace half of the upstream aya contribution
//! (Task 0.3).

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};

use aya::maps::MapData;
use trueroot_common::TaskLineage;

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
/// Create only: fail with EEXIST if the task already has a value.
pub const BPF_NOEXIST: u64 = 1;
pub const BPF_ANY: u64 = 0;

/// `union bpf_attr` as `BPF_MAP_*_ELEM` reads it.
#[repr(C)]
struct ElemAttr {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

pub struct TaskStorageMap {
    data: MapData,
}

impl TaskStorageMap {
    pub fn new(data: MapData) -> Self {
        Self { data }
    }

    fn fd(&self) -> BorrowedFd<'_> {
        self.data.fd().as_fd()
    }

    fn call(
        &self,
        cmd: libc::c_long,
        pidfd: RawFd,
        value: *mut TaskLineage,
        flags: u64,
    ) -> io::Result<()> {
        let key: i32 = pidfd;
        let attr = ElemAttr {
            map_fd: self.fd().as_raw_fd() as u32,
            _pad: 0,
            key: &key as *const i32 as u64,
            value: value as u64,
            flags,
        };
        // SAFETY: `attr` points at a live key and value for the call's
        // duration; the size passed is the struct's.
        let r = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                cmd,
                &attr as *const ElemAttr,
                size_of::<ElemAttr>() as u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Stores `v` for the process `pidfd` names. With [`BPF_NOEXIST`] an
    /// existing value is kept and the call fails with `EEXIST`.
    pub fn insert_with(&self, pidfd: RawFd, v: &TaskLineage, flags: u64) -> io::Result<()> {
        let mut copy = *v;
        self.call(BPF_MAP_UPDATE_ELEM, pidfd, &mut copy, flags)
    }

    /// Stores `v` for the process `pidfd` names (create or overwrite).
    pub fn insert(&self, pidfd: RawFd, v: &TaskLineage) -> io::Result<()> {
        self.insert_with(pidfd, v, BPF_ANY)
    }

    /// The value for the process `pidfd` names; `Ok(None)` if it has none.
    pub fn get(&self, pidfd: RawFd) -> io::Result<Option<TaskLineage>> {
        // SAFETY: TaskLineage is plain integers; all-zero is valid.
        let mut v: TaskLineage = unsafe { std::mem::zeroed() };
        match self.call(BPF_MAP_LOOKUP_ELEM, pidfd, &mut v, 0) {
            Ok(()) => Ok(Some(v)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
