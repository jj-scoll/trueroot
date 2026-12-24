//! The daemon's own view of procfs.
//!
//! Root can mount something over `/proc/<pid>`, and what is read there is
//! then not the process's. A procfs instance that is mounted nowhere has no
//! path to cover.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

mod walk;

/// `linux/mount.h`.
const FSOPEN_CLOEXEC: libc::c_long = 1;
const FSCONFIG_CMD_CREATE: libc::c_long = 6;
const FSMOUNT_CLOEXEC: libc::c_long = 1;
const MOUNT_ATTR_NOSUID_NODEV_NOEXEC: libc::c_long = 0x2 | 0x4 | 0x8;

/// Where `/proc/<pid>/` files are read from.
pub struct Procfs {
    root: OwnedFd,
}

impl Procfs {
    /// The one at `/proc`.
    pub fn mounted() -> io::Result<Self> {
        File::open("/proc").map(|f| Self { root: f.into() })
    }

    /// A directory that stands in for it.
    #[cfg(test)]
    pub fn under(dir: &std::path::Path) -> io::Result<Self> {
        File::open(dir).map(|f| Self { root: f.into() })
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
        self.open(pid, name)?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// For a file that a process can make as long as it likes.
    pub fn open(&self, pid: u32, name: &str) -> io::Result<File> {
        self.at(pid, name, libc::O_RDONLY)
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
        assert_eq!(
            proc.read(u32::MAX, "stat").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
