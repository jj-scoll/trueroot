//! What the kernel's programs put in the ring `EVENTS`, seen next to the
//! daemon: this reads the ring and takes nothing out of it.

use std::ffi::c_void;
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use aya::maps::MapData;
use trueroot_common::{EventHeader, KIND_FORK, RawFork};

/// What the kernel has before each record: its length, with the two bits
/// below, and four bytes of its own.
const HEAD: u64 = 8;
const BUSY: u32 = 1 << 31;
const DISCARDED: u32 = 1 << 30;

pub struct Ring {
    at: *mut c_void,
    page: usize,
    /// Of the data, which is mapped twice in a row: a record that goes over
    /// the end is whole.
    size: usize,
}

impl Ring {
    pub fn map(ring: &MapData) -> Result<Self> {
        // SAFETY: sysconf takes no pointers.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })?;
        let size = ring.info()?.max_entries() as usize;
        // SAFETY: a new read-only mapping, checked below.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                2 * (page + size),
                libc::PROT_READ,
                libc::MAP_SHARED,
                ring.fd().as_fd().as_raw_fd(),
                0,
            )
        };
        ensure!(
            at != libc::MAP_FAILED,
            "mapping a ring: {}",
            io::Error::last_os_error()
        );
        Ok(Self { at, page, size })
    }

    /// The first page says how far the ring is read, the second how far it is
    /// written.
    fn position(&self, page: usize) -> u64 {
        // SAFETY: both pages are mapped while `self` lives and start with an
        // aligned `unsigned long` that the kernel and the daemon write to.
        let at = unsafe { &*self.at.byte_add(page * self.page).cast::<AtomicU64>() };
        at.load(Ordering::Acquire)
    }

    pub fn read(&self) -> u64 {
        self.position(0)
    }

    pub fn written(&self) -> u64 {
        self.position(1)
    }

    /// The headers of the records written since [`Self::written`] was `from`.
    /// An error once later ones have taken the place of the first.
    pub fn records(&self, from: u64) -> Result<Vec<EventHeader>> {
        let (mut at, to) = (from, self.written());
        let mut all = Vec::new();
        while at < to {
            let offset = 2 * self.page + (at % self.size as u64) as usize;
            // SAFETY: inside the mapping; the kernel aligns a record to 8 and
            // writes this word last.
            let head = unsafe { &*self.at.byte_add(offset).cast::<AtomicU32>() };
            let began = Instant::now();
            while head.load(Ordering::Acquire) & BUSY != 0 {
                ensure!(
                    began.elapsed() < Duration::from_secs(5),
                    "a record stays open"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            let len = head.load(Ordering::Acquire);
            let bytes = u64::from(len & !DISCARDED);
            if len & DISCARDED == 0 {
                ensure!(bytes >= size_of::<EventHeader>() as u64, "{bytes} bytes");
                // SAFETY: every record starts with one, and the second
                // mapping of the data follows the first.
                all.push(unsafe {
                    self.at
                        .byte_add(offset + HEAD as usize)
                        .cast::<EventHeader>()
                        .read_volatile()
                });
            }
            at += (HEAD + bytes).next_multiple_of(8);
        }
        ensure!(
            self.written() - from <= self.size as u64,
            "the ring went round since: {} bytes",
            self.written() - from
        );
        Ok(all)
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `map`; no reference to it outlives
        // `self`.
        unsafe { libc::munmap(self.at, 2 * (self.page + self.size)) };
    }
}

/// Whether `h` is of a `RawExecTags`, which has the kind of a fork.
pub fn is_exec_tags(h: &EventHeader) -> bool {
    h.kind == KIND_FORK && h.len as usize > size_of::<RawFork>()
}
