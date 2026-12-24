//! `trueroot-vmtest helper gap <op> <path> [<arg>]`: the one action each
//! `scenarios/prevention/gaps.rs` scenario asks about, on a decoy file.
//!
//! - `read <path>`: open and read one byte.
//! - `handle-read <path> cached|dropped`: read the file through
//!   `open_by_handle_at`, with its name still in the kernel's cache or not.
//! - `set-acl <path>`: give uid 1000 read access with a POSIX ACL.
//! - `remove-acl <path>`: remove that ACL.
//!
//! Exit 0: the last step worked; [`SETUP`]: something before it did not, so
//! the run says nothing; any other code is the last step's errno.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::process::ExitCode;

/// Exit code of a run that did not reach the step it is about.
const SETUP: u8 = 250;

pub fn cli(op: &str, path: &str, arg: Option<&str>) -> ExitCode {
    finish(match (op, arg) {
        ("read", None) => Ok(File::open(path).and_then(read_one)),
        ("handle-read", Some(how)) => handle_read(path, how == "dropped"),
        ("set-acl", None) => Ok(set_acl(path)),
        ("remove-acl", None) => Ok(remove_acl(path)),
        _ => Err(io::Error::other("unknown gap op")),
    })
}

/// `Err` is a failed preparation, `Ok(Err)` a failed last step.
fn finish(r: io::Result<io::Result<()>>) -> ExitCode {
    match r {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(e)) => {
            eprintln!("gap: {e}");
            let code = e.raw_os_error().and_then(|n| u8::try_from(n).ok());
            ExitCode::from(code.unwrap_or(SETUP - 1))
        }
        Err(e) => {
            eprintln!("gap: setup: {e}");
            ExitCode::from(SETUP)
        }
    }
}

fn read_one(mut f: File) -> io::Result<()> {
    f.read_exact(&mut [0])
}

fn check(what: &str, r: libc::c_long) -> io::Result<libc::c_long> {
    if r < 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("{what}: {e}")));
    }
    Ok(r)
}

/// `struct file_handle` with room for the longest one.
#[repr(C)]
struct Handle {
    bytes: u32,
    kind: i32,
    data: [u8; 128],
}

/// Reads `path` through its file handle. `dropped`: after the kernel forgot
/// the name, so that the open knows the file and not the directory it is
/// in. Prints the name the open file has.
fn handle_read(path: &str, dropped: bool) -> io::Result<io::Result<()>> {
    let name = std::ffi::CString::new(path)?;
    let mut handle = Handle {
        bytes: 128,
        kind: 0,
        data: [0; 128],
    };
    let mut mount = 0i32;
    // SAFETY: a NUL-terminated path, a `file_handle` whose `bytes` is the
    // room after its header and an int, all outliving the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            libc::AT_FDCWD,
            name.as_ptr(),
            &raw mut handle,
            &raw mut mount,
            0,
        )
    };
    check("name_to_handle_at", r)?;
    if dropped {
        // Twice: the first pass frees what the second one's entries hold.
        for _ in 0..2 {
            // SAFETY: no arguments. A dirty inode is not dropped.
            unsafe { libc::sync() };
            fs::write("/proc/sys/vm/drop_caches", "3")?;
        }
    }
    let dir = File::open("/var/tmp")?;
    // SAFETY: `handle` was filled in above and outlives the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            dir.as_raw_fd(),
            &raw const handle,
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Ok(Err(io::Error::last_os_error()));
    }
    // SAFETY: a descriptor the kernel just returned, owned here.
    let file = unsafe { File::from_raw_fd(fd as i32) };
    let link = fs::read_link(format!("/proc/self/fd/{fd}"))?;
    println!("opened: {}", link.display());
    Ok(read_one(file))
}

/// The access ACL `u::rw-,u:1000:r--,g::r--,m::r--,o::r--` in the kernel's
/// xattr form (`include/uapi/linux/posix_acl_xattr.h`).
fn set_acl(path: &str) -> io::Result<()> {
    const NO_ID: u32 = u32::MAX;
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (0x01u16, 6u16, NO_ID),
        (0x02, 4, 1000),
        (0x04, 4, NO_ID),
        (0x10, 4, NO_ID),
        (0x20, 4, NO_ID),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perm.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    let name = std::ffi::CString::new(path)?;
    // SAFETY: NUL-terminated strings and a buffer of the length given.
    let r = unsafe {
        libc::setxattr(
            name.as_ptr(),
            c"system.posix_acl_access".as_ptr(),
            acl.as_ptr().cast(),
            acl.len(),
            0,
        )
    };
    os(r)
}

fn remove_acl(path: &str) -> io::Result<()> {
    let name = std::ffi::CString::new(path)?;
    // SAFETY: NUL-terminated strings.
    os(unsafe { libc::removexattr(name.as_ptr(), c"system.posix_acl_access".as_ptr()) })
}

fn os(r: libc::c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
