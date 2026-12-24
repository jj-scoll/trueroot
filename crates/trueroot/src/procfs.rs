//! The watchdog's own view of procfs.
//!
//! Root can mount something over `/proc/<pid>`, and what is read there is
//! then not the process's. A procfs instance that is mounted nowhere has no
//! path to cover.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;

/// `linux/mount.h`.
const FSOPEN_CLOEXEC: libc::c_long = 1;
const FSCONFIG_CMD_CREATE: libc::c_long = 6;
const FSMOUNT_CLOEXEC: libc::c_long = 1;
const MOUNT_ATTR_NOSUID_NODEV_NOEXEC: libc::c_long = 0x2 | 0x4 | 0x8;

/// Where `/proc/<pid>/` files are read from.
pub struct Procfs {
    root: OwnedFd,
}

/// Which file a process runs: device and inode, as stat(2) has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExeId(u64, u64);

impl Procfs {
    /// The one at `/proc`.
    pub fn mounted() -> io::Result<Self> {
        File::open("/proc").map(|f| Self { root: f.into() })
    }

    /// One of its own; needs `CAP_SYS_ADMIN`. Since 5.8 each procfs mount is
    /// an instance with its own options, so this changes nothing for the one
    /// at `/proc`.
    pub fn detached() -> io::Result<Self> {
        // SAFETY: a NUL-terminated string and flags; returns a new fd or -1.
        let ctx = fd(unsafe { libc::syscall(libc::SYS_fsopen, c"proc".as_ptr(), FSOPEN_CLOEXEC) })?;
        // SAFETY: this command takes no key and no value.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                ctx.as_raw_fd(),
                FSCONFIG_CMD_CREATE,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<libc::c_void>(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: integers only; returns a new fd or -1.
        let root = fd(unsafe {
            libc::syscall(
                libc::SYS_fsmount,
                ctx.as_raw_fd(),
                FSMOUNT_CLOEXEC,
                MOUNT_ATTR_NOSUID_NODEV_NOEXEC,
            )
        })?;
        Ok(Self { root })
    }

    /// `<pid>/<name>`, as bytes: a process chooses its own name.
    pub fn read(&self, pid: u32, name: &str) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.at(pid, name, libc::O_RDONLY)?
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// The ids of `pid`'s threads. Read from the descriptor, since std lists
    /// a directory only by its path.
    pub fn threads(&self, pid: u32) -> io::Result<Vec<u32>> {
        let dir = self.at(pid, "task", libc::O_RDONLY | libc::O_DIRECTORY)?;
        // SAFETY: an open directory; on success the stream owns the
        // descriptor.
        let stream = unsafe { libc::fdopendir(dir.as_raw_fd()) };
        if stream.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _ = dir.into_raw_fd();
        let mut tids = Vec::new();
        loop {
            // SAFETY: the stream is open until the end of this function.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                break;
            }
            // SAFETY: an entry, valid until the next readdir(3), whose name
            // is NUL-terminated.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            tids.extend(name.to_str().ok().and_then(|n| n.parse::<u32>().ok()));
        }
        // SAFETY: the stream from above, not used again.
        unsafe { libc::closedir(stream) };
        Ok(tids)
    }

    /// The file `pid` runs.
    pub fn exe(&self, pid: u32) -> io::Result<ExeId> {
        let m = self.at(pid, "exe", libc::O_PATH)?.metadata()?;
        Ok(ExeId(m.dev(), m.ino()))
    }

    fn at(&self, pid: u32, name: &str, flags: libc::c_int) -> io::Result<File> {
        let path = CString::new(format!("{pid}/{name}"))?;
        let path: &CStr = &path;
        // SAFETY: `path` is NUL-terminated and outlives the call; returns a
        // new fd or -1.
        let r = unsafe {
            libc::openat(
                self.root.as_raw_fd(),
                path.as_ptr(),
                flags | libc::O_CLOEXEC,
            )
        };
        fd(r.into()).map(File::from)
    }
}

fn fd(r: libc::c_long) -> io::Result<OwnedFd> {
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller passes what a call that opens a new fd returned.
    Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_this_process() {
        check(&Procfs::mounted().unwrap());
        match Procfs::detached() {
            Ok(own) => check(&own),
            Err(e) => println!("SKIPPED: a procfs of its own: {e}"),
        }
    }

    fn check(proc: &Procfs) {
        let me = std::process::id();
        let stat = proc.read(me, "stat").unwrap();
        assert!(stat.starts_with(format!("{me} (").as_bytes()));
        // SAFETY: gettid(2) has no preconditions.
        let here = unsafe { libc::gettid() }.cast_unsigned();
        let threads = proc.threads(me).unwrap();
        assert!(
            threads.contains(&me) && threads.contains(&here),
            "{threads:?}, not both {me} and {here}"
        );
        assert!(proc.threads(u32::MAX).is_err());
        let exe = std::env::current_exe().unwrap().metadata().unwrap();
        assert_eq!(proc.exe(me).unwrap(), ExeId(exe.dev(), exe.ino()));
        assert_eq!(
            proc.read(u32::MAX, "stat").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
