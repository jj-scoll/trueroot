//! What voids an opener exception: the decisions of the eBPF side's
//! `foreign.rs`, without its reads.

use crate::InodeKey;

/// [`StartRow::flags`].
pub mod start_flag {
    /// A file that not only root can write was loaded into the process.
    pub const FOREIGN: u64 = 1;
    /// [`StartRow::exe`](super::StartRow::exe) is what the process was
    /// started as. A flag of its own: a FUSE server can give its files inode
    /// number 0, whose key is the one for "no inode".
    pub const KNOWN: u64 = 2;
}

/// A `FOREIGN_CODE` row: how a process was started, and what it loaded.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartRow {
    /// The address space (`mm_struct`) this row is about; 0 in a row that
    /// userspace wrote for a process that was already running, which stands
    /// for the one the process has.
    pub mm: u64,
    /// `start_flag` bits.
    pub flags: u64,
    /// The program the process was started as.
    pub exe: InodeKey,
}

impl StartRow {
    /// Whether the row is about the address space `mm`. One left from before
    /// an exec that nobody saw is not.
    #[inline(always)]
    pub fn is_about(&self, mm: u64) -> bool {
        (self.mm == mm) | (self.mm == 0)
    }

    /// The process, whose address space is `mm`, is about to run another
    /// program. A row from userspace is about `mm` from here on: should nobody
    /// see the exec, it must not vouch for what runs then.
    #[inline(always)]
    pub fn before_exec(&mut self, mm: u64) {
        if self.mm == 0 {
            self.mm = mm;
        }
    }

    /// For a process nobody vouches for, whose address space is `mm`.
    #[inline(always)]
    pub const fn unknown(mm: u64) -> Self {
        Self {
            mm,
            flags: start_flag::FOREIGN,
            exe: InodeKey { dev: 0, ino: 0 },
        }
    }

    /// The exec that made this row has ended. `before` is the row the process
    /// had until now, `had` whether it had lineage. One with lineage gets a
    /// row at the start of an exec, so without one that start was not seen,
    /// nor perhaps what the kernel mapped for the new program.
    #[inline(always)]
    pub fn after_exec(mut self, before: Option<&Self>, had: bool) -> Self {
        self.flags |= match before {
            Some(p) if p.is_about(self.mm) => p.flags & start_flag::FOREIGN,
            None if had => start_flag::FOREIGN,
            _ => 0,
        };
        self
    }

    /// Whether no exception counts for the process of this row, whose
    /// address space is `mm` and whose program is `exe` by now. A row that
    /// does not know enough to vouch for the process voids them too.
    ///
    /// Without short circuits: each would be one more path through the
    /// policy programs.
    #[inline(always)]
    pub fn voids(&self, mm: u64, exe: &InodeKey) -> bool {
        let same = (self.exe.ino == exe.ino) & (self.exe.dev == exe.dev);
        !((self.flags == start_flag::KNOWN) & self.is_about(mm) & same)
    }

    /// The row of a child forked from this row's process: the same code in
    /// its own address space, and the program the parent was started as.
    #[inline(always)]
    pub fn forked(&self, mm: u64) -> Self {
        Self { mm, ..*self }
    }
}

const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;
const MAP_TYPE: u64 = 0xf;
const MAP_PRIVATE: u64 = 0x2;
/// Ignored by the kernel. glibc's loader sets it on every segment it maps
/// from a library, and programs do not on their data. Kernels before 5.15
/// clear it ahead of the hook.
const MAP_DENYWRITE: u64 = 0x800;

/// Set for memory without a file. The kernel makes a file for it when it is
/// of huge pages, which the caller owns.
const MAP_ANONYMOUS: u64 = 0x20;

/// Whether a mapping can be code or part of a library: a library runs code
/// of others through its initializers without having any. A private writable
/// mapping is a library's data segment; [`MAP_DENYWRITE`] is on the segments
/// that are only read. A program's own read-only mapping of a user's file is
/// neither.
#[inline(always)]
pub fn may_load(prot: u64, flags: u64) -> bool {
    let data = prot & PROT_WRITE != 0 && flags & MAP_TYPE == MAP_PRIVATE;
    flags & MAP_ANONYMOUS == 0 && (prot & PROT_EXEC != 0 || flags & MAP_DENYWRITE != 0 || data)
}

const S_IFMT: u16 = 0o170_000;
const S_IFREG: u16 = 0o100_000;

/// Whether such a mapping of a file with this `i_mode` is still one: a
/// device that is not mapped for execution is memory (`/dev/zero`).
#[inline(always)]
pub fn is_loadable(prot: u64, mode: u16) -> bool {
    prot & PROT_EXEC != 0 || mode & S_IFMT == S_IFREG
}

/// Write permission for the group or for everyone, in `inode.i_mode`.
const OTHERS_WRITE: u16 = 0o022;

/// Whether only root can have written a file, by its owner and mode.
#[inline(always)]
pub fn only_root_writes(uid: u32, mode: u16) -> bool {
    uid == 0 && mode & OTHERS_WRITE == 0
}

/// `FUSE_SUPER_MAGIC`; virtiofs has the same.
pub const FUSE_MAGIC: u64 = 0x6573_5546;

/// Whether the owners on a mount are to be believed. On a FUSE mount they
/// are what the mount's server says. On a mount made in a user namespace
/// (`level` is not 0) they can be that at second hand: an overlay there
/// shows the owner its lower layer gives.
#[inline(always)]
pub fn owners_are_real(magic: u64, level: i32) -> bool {
    magic != FUSE_MAGIC && level == 0
}
