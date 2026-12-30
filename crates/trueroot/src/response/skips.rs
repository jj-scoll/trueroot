//! How often the kernel has skipped the fork program.
//!
//! The kernel does not run a tracing program on a CPU where that program
//! is already running, which happens when it was preempted mid-run. It
//! counts each skip as `recursion_misses` in the program's `fdinfo`. A
//! skipped `trueroot_fork` is a fork whose child got no lineage from it.

use std::os::fd::{AsFd, AsRawFd};

use aya::programs::ProgramFd;

use crate::procfs::Procfs;

/// The fork program, as the kernel holds it.
const FORK_PROGRAM: &str = "trueroot_fork";

/// A handle on the loaded fork program.
pub struct ForkSkips(ProgramFd);

impl ForkSkips {
    /// The fork program of `ebpf`, the object this daemon loaded. Not a
    /// lookup by name: after a restart the previous daemon's program can
    /// still be listed, detached, with a count that never moves.
    pub fn of(ebpf: &aya::Ebpf) -> Option<Self> {
        let fd = ebpf.program(FORK_PROGRAM)?.fd().ok()?;
        fd.try_clone().ok().map(Self)
    }

    /// For the test harness, which has no object: the newest loaded
    /// program with the name. `None` when there is none or it cannot be
    /// opened.
    pub fn newest_loaded() -> Option<Self> {
        let info = aya::programs::loaded_programs()
            .flatten()
            .filter(|i| i.name_as_str() == Some(FORK_PROGRAM))
            .max_by_key(aya::programs::ProgramInfo::id)?;
        info.fd().ok().map(Self)
    }

    /// The skips since the program was loaded, host-wide.
    pub fn read(&self) -> Option<u64> {
        let fd = self.0.as_fd().as_raw_fd();
        let own = Procfs::own().ok()?;
        let fdinfo = own.read(std::process::id(), &format!("fdinfo/{fd}")).ok()?;
        parse(std::str::from_utf8(&fdinfo).ok()?)
    }
}

/// The `recursion_misses` line of a program's `fdinfo`.
fn parse(fdinfo: &str) -> Option<u64> {
    fdinfo
        .lines()
        .find_map(|l| l.strip_prefix("recursion_misses:"))?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn reads_the_recursion_misses_line() {
        let text = "pos:\t0\nflags:\t02000002\nprog_type:\t26\nrun_cnt:\t7\nrecursion_misses:\t359\nverified_insns:\t170\n";
        assert_eq!(parse(text), Some(359));
        assert_eq!(parse("pos:\t0\nrun_cnt:\t7\n"), None);
        assert_eq!(parse("recursion_misses:\tmany\n"), None);
    }
}
