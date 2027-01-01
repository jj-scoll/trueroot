//! Antivirus (W2): a YARA-X scanner in a sandboxed worker process. Nothing
//! here makes an exec, open or mmap wait, and only a `clean` result counts
//! as clean.

use std::fs::File;
use std::io::{self, Seek, Write};
use std::os::fd::{FromRawFd, OwnedFd};

pub mod cache;
pub mod dedup;
pub mod deny_gc;
pub mod engine;
pub mod files;
mod frames;
pub mod holders;
pub mod kernel;
pub mod manager;
pub mod opener;
pub mod outbox;
pub mod proto;
pub mod quarantine;
pub mod queue;
pub mod report;
pub mod respond;
pub mod rules;
pub mod sandbox;
pub mod sweep;
pub mod worker;

/// An anonymous in-memory file holding `bytes`, positioned at its start.
/// Rule text handed to a worker travels this way and never touches a disk.
pub fn memfd(bytes: &[u8]) -> io::Result<File> {
    // SAFETY: the name is a NUL-terminated literal.
    let raw = unsafe { libc::memfd_create(c"trueroot-av".as_ptr(), libc::MFD_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` was just created and nothing else owns it.
    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    file.write_all(bytes)?;
    file.rewind()?;
    Ok(file)
}
