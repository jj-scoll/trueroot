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
/// `me` is this process's folder.
fn is_page_of(
    me: &Path,
    theirs: &Memory,
    addr: u64,
    file: &File,
    offset: u64,
) -> io::Result<Option<bool>> {
    if theirs.frame(addr)?.is_none() {
        return Ok(None);
    }
    let me = Memory::open(me)?;
    let page = Page::map(file, offset)?;
    one_frame(|| theirs.frame(addr), || me.frame(page.addr())).map(Some)
}

/// Whether two pages are in one frame. The kernel can move a page between two
/// looks, and put the other one in its place.
fn one_frame(
    mut theirs: impl FnMut() -> io::Result<Option<u64>>,
    mut ours: impl FnMut() -> io::Result<Option<u64>>,
) -> io::Result<bool> {
    for _ in 0..3 {
        let before = theirs()?;
        let ours = ours()?;
        if before.is_some() && before == ours && theirs()? == before {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `a` and `b`, neither of them empty, are open on one file.
pub fn one_file(proc_root: &Path, a: &File, b: &File) -> io::Result<bool> {
    let me = proc_root.join("self");
    let page = Page::map(a, 0)?;
    Ok(is_page_of(&me, &Memory::open(&me)?, page.addr(), b, 0)? == Some(true))
}

/// Whether process `dir`, a folder under `/proc`, has the content of `file` at
/// `start..end`, where it mapped a file from `offset` on. `size` is that of
/// `file`.
pub fn maps_file(
    dir: &Path,
    (start, end): (u64, u64),
    offset: u64,
    file: &File,
    size: u64,
) -> io::Result<bool> {
    let theirs = Memory::open(dir)?;
    let me = dir.with_file_name("self");
    let end = end.min(start.saturating_add(size.saturating_sub(offset)));
    for addr in (start..end).step_by(page_size() as usize).take(PAGES) {
        if let Some(same) = is_page_of(&me, &theirs, addr, file, offset + (addr - start))? {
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

    /// Two pages: theirs leaves its frame, and ours is put there.
    #[test]
    fn a_page_that_moved_between_two_looks_is_not_the_same() {
        let looks = |theirs: &[u64], ours: &[u64]| {
            let (mut theirs, mut ours) = (theirs.iter(), ours.iter());
            one_frame(|| Ok(theirs.next().copied()), || Ok(ours.next().copied())).unwrap()
        };
        assert!(looks(&[1, 1], &[1]), "the test's own check");
        assert!(!looks(&[1, 2, 2, 2], &[1, 1, 1]));
        // One page that both have, and that moved meanwhile.
        assert!(looks(&[1, 2, 2], &[2, 2]));
    }

    /// Stands for a process that wrote to the first pages of what it mapped.
    #[test]
    fn a_page_of_its_own_does_not_decide() {
        let dir = tempfile::tempdir().unwrap();
        let file = File::open("/proc/self/exe").unwrap();
        let start = 16 * page_size();
        let looked_at = |own: usize| {
            let own = std::iter::repeat_n(PRESENT, 16 + own);
            // Of a file, and hidden: the look at it ends with an error.
            let map = own.chain(std::iter::repeat_n(PRESENT | OF_A_FILE, 100));
            let map: Vec<u8> = map.flat_map(u64::to_ne_bytes).collect();
            std::fs::write(dir.path().join("pagemap"), map).unwrap();
            let end = start + 100 * page_size();
            maps_file(dir.path(), (start, end), 0, &file, u64::MAX).map_err(|e| e.kind())
        };
        for own in [0, 1, PAGES - 1] {
            assert_eq!(looked_at(own), Err(io::ErrorKind::PermissionDenied));
        }
        assert_eq!(looked_at(PAGES), Ok(false), "no proof");
    }

    /// A program is mapped in parts, each from an offset of its own. With root
    /// the answer; without, that there is none.
    #[test]
    fn a_part_of_a_file_is_known_by_its_offset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("parts");
        let page = page_size();
        std::fs::write(&path, vec![7; 3 * page as usize]).unwrap();
        let file = File::open(&path).unwrap();
        let part = Page::map(&file, page).unwrap();
        let at = (part.addr(), part.addr() + page);
        let from = |offset| {
            maps_file(Path::new("/proc/self"), at, offset, &file, 3 * page).map_err(|e| e.kind())
        };
        let hidden = Err(io::ErrorKind::PermissionDenied);
        if from(page) == hidden {
            println!("SKIPPED: not root");
            assert_eq!(from(0), hidden);
        } else {
            assert_eq!((from(page), from(0)), (Ok(true), Ok(false)));
        }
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
            let [x, y] = [x, y].map(|p| File::open(p).unwrap());
            one_file(Path::new("/proc"), &x, &y).map_err(|e| e.kind())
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
