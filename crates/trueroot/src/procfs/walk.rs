//! What seeding reads of every process.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, IntoRawFd, OwnedFd};

use trueroot_common::InodeKey;
use trueroot_common::fsid::{Mounts, statx_fd};

use super::{Procfs, fd};

impl Procfs {
    /// Every process's pid.
    pub fn pids(&self) -> io::Result<Vec<u32>> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        // SAFETY: a NUL-terminated string; returns a new fd or -1.
        let r = unsafe { libc::openat(self.root.as_raw_fd(), c".".as_ptr(), flags) };
        numbers(fd(r.into())?)
    }

    /// The ids of `pid`'s threads.
    pub fn threads(&self, pid: u32) -> io::Result<Vec<u32>> {
        let dir = self.at(pid, "task", libc::O_RDONLY | libc::O_DIRECTORY)?;
        numbers(dir.into())
    }

    /// Where below `<pid>/` to read what `pid` runs: there, or in the
    /// directory of another thread when the first one has ended. What the
    /// first one ran is gone then, and any user can have such a process.
    pub fn running(&self, pid: u32) -> String {
        match self.exe_path(pid, "exe") {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return String::new(),
        }
        let threads = self.threads(pid).unwrap_or_default().into_iter();
        let mut dirs = threads.map(|tid| format!("task/{tid}/"));
        dirs.find(|dir| self.exe_path(pid, &format!("{dir}exe")).is_ok())
            .unwrap_or_default()
    }

    /// The path of the file `pid` runs, as the kernel prints it; `exe` is
    /// below `<pid>/`.
    pub fn exe_path(&self, pid: u32, exe: &str) -> io::Result<Vec<u8>> {
        let path = CString::new(format!("{pid}/{exe}"))?;
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: `path` is NUL-terminated and `buf` is writable for its
        // length; both outlive the call.
        let n = unsafe {
            libc::readlinkat(
                self.root.as_raw_fd(),
                path.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        buf.truncate(n);
        Ok(buf)
    }

    /// The kernel's key of the file `pid` runs.
    pub fn exe_key(&self, pid: u32, exe: &str, mounts: &Mounts) -> io::Result<InodeKey> {
        let exe = self.at(pid, exe, libc::O_PATH)?;
        mounts.key(&statx_fd(exe.as_fd())?)
    }
}

/// The entries of `dir` that are numbers.
fn numbers(dir: OwnedFd) -> io::Result<Vec<u32>> {
    // SAFETY: an open directory; on success the stream owns the fd.
    let stream = unsafe { libc::fdopendir(dir.as_raw_fd()) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _ = dir.into_raw_fd();
    let mut found = Vec::new();
    let end = loop {
        // SAFETY: errno is this thread's own.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `stream` is open and used by this thread only.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break io::Error::last_os_error();
        }
        // SAFETY: a non-null entry has a NUL-terminated name and is valid
        // until the next call on `stream`.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        found.extend(name.to_str().ok().and_then(|n| n.parse::<u32>().ok()));
    };
    // SAFETY: `stream` is open and not used again.
    unsafe { libc::closedir(stream) };
    match end.raw_os_error() {
        Some(0) => Ok(found),
        _ => Err(end),
    }
}

#[cfg(test)]
mod tests {
    use trueroot_common::fsid::inode_key_for;

    use super::*;

    #[test]
    fn walks_the_processes() {
        check(&Procfs::mounted().unwrap());
        match Procfs::detached() {
            Ok(own) => check(&own),
            Err(e) => println!("SKIPPED: a procfs of its own: {e}"),
        }
    }

    fn check(proc: &Procfs) {
        let me = std::process::id();
        assert!(proc.pids().unwrap().contains(&me));
        assert!(proc.threads(me).unwrap().contains(&me));
        assert_eq!(proc.running(me), "");
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            proc.exe_path(me, "exe").unwrap(),
            exe.as_os_str().as_encoded_bytes()
        );
        assert_eq!(
            proc.exe_key(me, "exe", &Mounts::read().unwrap()).unwrap(),
            inode_key_for(&exe).unwrap()
        );
    }
}
