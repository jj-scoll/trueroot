//! W5 spike runner. Run as root inside a VM guest:
//! `w5spike s1 | s2 [--daemon] | s3 | s3-clean | s4`.
//! Prints what it observes; it asserts nothing and always tries to clean up.

mod s1;
mod s2;
mod s3;
mod s4;
mod s5;

use std::fs;
use std::io::Read;

use anyhow::{Context, Result, anyhow, bail};
use aya::programs::ProgramError;
use aya::{Ebpf, EbpfLoader};
use trueroot::btf::{RawBtf, VMLINUX};

pub static OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/w5spike"));

/// (global in the spike object, struct, member).
const OFFSETS: &[(&str, &str, &str)] = &[
    ("OFF_TASK_PID", "task_struct", "pid"),
    ("OFF_TASK_TGID", "task_struct", "tgid"),
    ("OFF_TASK_GROUP_LEADER", "task_struct", "group_leader"),
    ("OFF_TASK_START_BOOTTIME", "task_struct", "start_boottime"),
    ("OFF_TASK_EXIT_STATE", "task_struct", "exit_state"),
];

pub fn raw_btf() -> Result<RawBtf> {
    let data = fs::read(VMLINUX).with_context(|| format!("reading {VMLINUX}"))?;
    RawBtf::parse(data).map_err(|e| anyhow!("parsing kernel BTF: {e}"))
}

/// Loads the spike object (maps created, no program loaded yet). `pins`
/// points named maps at existing bpffs pins.
pub fn load(pins: &[(&str, &str)]) -> Result<Ebpf> {
    let btf = raw_btf()?;
    let mut values = Vec::new();
    for (global, strukt, member) in OFFSETS {
        let v = btf
            .offset(strukt, member)
            .map_err(|e| anyhow!("offset {strukt}.{member}: {e}"))?;
        values.push((*global, v));
    }
    let mut loader = EbpfLoader::new();
    loader.allow_unsupported_maps();
    for (name, path) in pins {
        loader.map_pin_path(name, std::path::Path::new(path));
    }
    for (name, v) in &values {
        loader.override_global(name, v, true);
    }
    loader.load(OBJ).context("loading the spike object")
}

/// Prints the verdict of one program load; on a verifier rejection, the
/// tail of the verifier log.
pub fn verdict(what: &str, r: Result<(), ProgramError>) -> bool {
    match r {
        Ok(()) => {
            println!("  load {what}: OK");
            true
        }
        Err(ProgramError::LoadError {
            io_error,
            verifier_log,
        }) => {
            println!("  load {what}: REJECTED: {io_error}");
            let log = verifier_log.to_string();
            let lines: Vec<&str> = log.lines().collect();
            for l in &lines[lines.len().saturating_sub(12)..] {
                println!("    | {l}");
            }
            false
        }
        Err(e) => {
            println!("  load {what}: FAILED: {e:#}");
            false
        }
    }
}

pub fn banner(spike: &str) {
    let read = |p: &str| {
        fs::read_to_string(p)
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|e| format!("<{e}>"))
    };
    println!("=== {spike}");
    println!("kernel: {}", read("/proc/sys/kernel/osrelease"));
    println!("lsm: {}", read("/sys/kernel/security/lsm"));
}

/// `/proc/<pid>/stat` fields after the comm: index 0 is the state letter.
pub fn stat_fields(pid: i32) -> Option<Vec<String>> {
    let s = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &s[s.rfind(')')? + 2..];
    Some(rest.split_whitespace().map(str::to_owned).collect())
}

/// One-letter process state, or `-` when the pid is gone.
pub fn state(pid: i32) -> char {
    stat_fields(pid)
        .and_then(|f| f.first().and_then(|s| s.chars().next()))
        .unwrap_or('-')
}

pub fn pipe() -> Result<(i32, i32)> {
    let mut fds = [0i32; 2];
    // SAFETY: fds is a two-element array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        bail!("pipe: {}", std::io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

/// Reads a pipe to EOF.
pub fn read_all(fd: i32) -> String {
    use std::os::fd::FromRawFd;
    // SAFETY: fd is a pipe read end this process owns; File closes it.
    let mut f = unsafe { fs::File::from_raw_fd(fd) };
    let mut s = String::new();
    let _ = f.read_to_string(&mut s);
    s
}

pub fn write_fd(fd: i32, s: &str) {
    // SAFETY: a plain write of a live buffer.
    unsafe { libc::write(fd, s.as_ptr().cast(), s.len()) };
}

pub fn wait_status(pid: i32) -> String {
    let mut st = 0;
    // SAFETY: waitpid on our own child.
    let r = unsafe { libc::waitpid(pid, &mut st, 0) };
    if r != pid {
        return format!("waitpid: {}", std::io::Error::last_os_error());
    }
    if libc::WIFSIGNALED(st) {
        format!("killed by signal {}", libc::WTERMSIG(st))
    } else {
        format!("exited {}", libc::WEXITSTATUS(st))
    }
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str);
    match arg(0) {
        Some("s1") => s1::run(),
        Some("s2") => s2::run(arg(1) == Some("--daemon")),
        Some("s3") => s3::run(),
        Some("s3-attach") => s3::attach(arg(1).and_then(|s| s.parse().ok()).unwrap_or(30)),
        Some("s3-clean") => {
            s3::clean();
            Ok(())
        }
        Some("s4") => s4::run(),
        Some("s5") => s5::run(),
        _ => bail!("usage: w5spike s1 | s2 [--daemon] | s3 | s3-clean | s4 | s5"),
    }
}
