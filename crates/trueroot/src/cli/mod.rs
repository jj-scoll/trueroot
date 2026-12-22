//! The user-facing commands: `status`, `coverage`, `explain`, `plan`,
//! `bundle` (read-only),
//! `policy check | apply`, `sigs list | add | remove`,
//! `quarantine list | add | restore | purge`, `kill-lineage`, `freeze`,
//! `thaw`, `isolate`, `fim`, `sigma check`,
//! `enforce rearm` and `enable-bpf-lsm`.
//! Each returns its process exit code; output goes to stdout, problems to
//! stderr.

use std::fmt::Write as _;

use serde::Serialize;

use crate::store::ReadError;

pub mod bundle;
pub mod coverage;
pub mod enable_lsm;
pub mod enforce;
pub mod explain;
pub mod fim;
pub mod plan;
pub mod policy;
pub mod quarantine;
pub mod response;
pub mod sigma;
pub mod sigs;
pub mod status;

/// `explain`: the id is not a UUID v7.
pub const EXIT_MALFORMED_ID: u8 = 2;
/// `status`: no daemon is running.
pub const EXIT_NOT_RUNNING: u8 = 3;
/// `explain` / `coverage`: nothing in the store.
pub const EXIT_NOT_FOUND: u8 = 4;
/// Anything else that went wrong (corrupt file, SQLite error).
pub const EXIT_ERROR: u8 = 70;
/// A root-only file or directory could not be read (sysexits `EX_NOPERM`).
pub const EXIT_PERMISSION: u8 = 77;

/// Prints a store read failure and picks its exit code.
pub(crate) fn report_read_error(e: &ReadError) -> u8 {
    eprintln!("trueroot: {e}");
    match e {
        ReadError::PermissionDenied(_) => EXIT_PERMISSION,
        // Nothing has ever been written: same answer as an unknown id.
        ReadError::Missing(_) => EXIT_NOT_FOUND,
        ReadError::Other(_) => EXIT_ERROR,
    }
}

/// Escapes control characters, so a hostile command line or path cannot
/// drive the terminal.
pub(crate) fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// The serde name of a unit-like enum value (`Tag::Agent` -> `AGENT`).
pub(crate) fn label<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "?".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_pinned() {
        assert_eq!(
            [
                EXIT_MALFORMED_ID,
                EXIT_NOT_RUNNING,
                EXIT_NOT_FOUND,
                EXIT_ERROR,
                EXIT_PERMISSION
            ],
            [2, 3, 4, 70, 77]
        );
    }

    #[test]
    fn sanitize_escapes_controls_and_keeps_text() {
        assert_eq!(sanitize("a\x1bb"), "a\\u{1b}b");
        assert_eq!(sanitize("\x07\n\r\x7f"), "\\u{7}\\u{a}\\u{d}\\u{7f}");
        assert_eq!(sanitize("\u{9b}31m"), "\\u{9b}31m");
        assert_eq!(sanitize("café ✓ /usr/bin/x"), "café ✓ /usr/bin/x");
    }
}
