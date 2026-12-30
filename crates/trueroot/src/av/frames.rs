//! Whether two processes see one file, by the page of memory it is in.
//!
//! The kernel keeps a page of a file in memory once, for all who map that
//! file, and never the page of another file in the same place. So a page in
//! common proves one file where device and inode number do not: an overlay
//! can give two files the same ones, and after a write through the overlay
//! a process goes on with the content it mapped before, under the old
//! number. Nothing is read or compared, so the size does not matter.
//!
//! Needs `CAP_SYS_ADMIN`: for others the kernel hides where a page is.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

/// The fields of an entry of `/proc/<pid>/pagemap`.
const PRESENT: u64 = 1 << 63;
const OF_A_FILE: u64 = 1 << 61;
const FRAME: u64 = (1 << 55) - 1;

/// Pages of one mapping that are looked at. The process has a copy of its own
/// of each page that was written to, by a debugger for example; the first
/// other page decides.
const PAGES: usize = 64;

fn page_size() -> u64 {
    // SAFETY: no pointers; this name is always known.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 }
}

/// The memory of a process, by its folder under `/proc`.
struct Memory<'a> {
    dir: &'a Path,
    pagemap: File,
}

impl<'a> Memory<'a> {
    fn open(dir: &'a Path) -> io::Result<Self> {
        let pagemap = File::open(dir.join("pagemap"))?;
        Ok(Self { dir, pagemap })
    }

    fn entry(&self, addr: u64) -> io::Result<u64> {
        let mut e = [0; 8];
        self.pagemap.read_exact_at(&mut e, addr / page_size() * 8)?;
        Ok(u64::from_ne_bytes(e))
    }

    /// The frame of the page at `addr`, or `None` when it is the process's own
    /// and no longer the file's.
    fn frame(&self, addr: u64) -> io::Result<Option<u64>> {
        let mut e = self.entry(addr)?;
        if e & PRESENT == 0 {
            // Has the kernel fetch it. A read of the address itself would end
            // this process where the file is shorter by now.
            File::open(self.dir.join("mem"))?.read_exact_at(&mut [0], addr)?;
            e = self.entry(addr)?;
        }
        frame_in(e)
    }
}

fn frame_in(entry: u64) -> io::Result<Option<u64>> {
    if entry & PRESENT == 0 {
        return Err(io::Error::other("a page did not stay in memory"));
    }
    if entry & OF_A_FILE == 0 {
        return Ok(None);
    }
    match entry & FRAME {
        0 => Err(io::ErrorKind::PermissionDenied.into()),
        n => Ok(Some(n)),
    }
}

/// One page of a file, mapped into this process.
struct Page(*mut libc::c_void);

impl Page {
    fn map(file: &File, offset: u64) -> io::Result<Self> {
        let offset = libc::off_t::try_from(offset).map_err(io::Error::other)?;
        // SAFETY: a new mapping at an address the kernel picks.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size() as usize,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                offset,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(p))
    }

    fn addr(&self) -> u64 {
        self.0 as u64
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        // SAFETY: the mapping `map` made; nothing borrows from it.
        unsafe { libc::munmap(self.0, page_size() as usize) };
    }
}

/// Whether the page at `addr` of `theirs` is the page at `offset` of `file`;
/// `None` when it is no longer a page of any file.
fn is_page_of(theirs: &Memory, addr: u64, file: &File, offset: u64) -> io::Result<Option<bool>> {
    if theirs.frame(addr)?.is_none() {
        return Ok(None);
    }
    let me = Memory::open(Path::new("/proc/self"))?;
    let page = Page::map(file, offset)?;
    // The kernel can move a page between two looks.
    for _ in 0..3 {
        let before = theirs.frame(addr)?;
        let ours = me.frame(page.addr())?;
        if before.is_some() && before == ours && theirs.frame(addr)? == before {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}

/// Whether `a` and `b`, neither of them empty, are open on one file.
pub fn one_file(a: &File, b: &File) -> io::Result<bool> {
    let me = Memory::open(Path::new("/proc/self"))?;
    let page = Page::map(a, 0)?;
    Ok(is_page_of(&me, page.addr(), b, 0)? == Some(true))
}

/// Whether process `dir` has the content of `file` at `start..end`, where it
/// mapped a file from `offset` on. `size` is that of `file`.
pub fn maps_file(
    dir: &Path,
    (start, end): (u64, u64),
    offset: u64,
    file: &File,
    size: u64,
) -> io::Result<bool> {
    let theirs = Memory::open(dir)?;
    let end = end.min(start.saturating_add(size.saturating_sub(offset)));
    for addr in (start..end).step_by(page_size() as usize).take(PAGES) {
        if let Some(same) = is_page_of(&theirs, addr, file, offset + (addr - start))? {
            return Ok(same);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_of_pagemap() {
        let read = |e| frame_in(e).map_err(|e| e.kind());
        assert_eq!(read(PRESENT | OF_A_FILE | 77), Ok(Some(77)));
        // Bits 55 to 60 say other things.
        assert_eq!(read(PRESENT | OF_A_FILE | 1 << 56 | 77), Ok(Some(77)));
        assert_eq!(read(PRESENT | 77), Ok(None), "a copy of its own");
        assert_eq!(read(OF_A_FILE | 77), Err(io::ErrorKind::Other));
        let hidden = io::ErrorKind::PermissionDenied;
        assert_eq!(read(PRESENT | OF_A_FILE), Err(hidden));
    }

    /// With root the answer; without, that there is none.
    #[test]
    fn one_file_and_a_copy_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let [a, b] = ["a", "b"].map(|name| dir.path().join(name));
        for f in [&a, &b] {
            std::fs::write(f, [7; 5000]).unwrap();
        }
        let same = |x: &Path, y: &Path| {
            one_file(&File::open(x).unwrap(), &File::open(y).unwrap()).map_err(|e| e.kind())
        };
        let hidden = Err(io::ErrorKind::PermissionDenied);
        if same(&a, &a) == hidden {
            println!("SKIPPED: not root");
            assert_eq!(same(&a, &b), hidden);
        } else {
            assert_eq!((same(&a, &a), same(&a, &b)), (Ok(true), Ok(false)));
        }
    }
}
