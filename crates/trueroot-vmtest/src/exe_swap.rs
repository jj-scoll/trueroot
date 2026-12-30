//! Helpers of the `opener` scenarios: a process that does one thing to
//! itself, then opens a file and reads one byte.
//!
//! - `trueroot-vmtest helper exe-swap <path> <exe>`: makes `/proc/self/exe`
//!   name `exe`, which stays another program than the one that runs.
//! - `helper exe-swap-fork <path> <exe>`: the same, and a child reads.
//! - `helper exe-swap-wait <path> <exe> <go>`: the same as the first, and it
//!   reads once there is a file `go`.
//! - `helper exe-swap-check <path> <exe>`: the same as the first, then a
//!   failed exec and a question whether the same file would run
//!   (`exec_check.rs`). Prints the errno of the answer.
//! - `helper map-memory <path>`: gets memory from `/dev/zero` and from the
//!   huge pages.
//! - `helper when-tracked <ready> -- <cmd...>`: waits until the sensor gives
//!   this process lineage, writes its pid to `ready` and runs `cmd` in its
//!   place.
//! - `helper map-tracked <path> <library> <ready> <go> [<when>]`: the same, but
//!   it maps `library` as a loader does, and reads once there is a file `go`.
//!   With `when` it maps once there is that file too.
//!
//! Exit 0: the read worked; [`SETUP`]: the first step did not, so the run
//! says nothing; any other code is the errno of the open or the read.

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::thread::sleep;
use std::time::{Duration, Instant};

use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use trueroot_common::{TaskLineage, maps};
use trueroot_vmtest::ctx::PIN_ROOT;

/// Exit code of a run that did not reach the read.
const SETUP: u8 = 250;

pub fn swap(path: &str, exe: &str, fork: bool) -> ExitCode {
    after(swap_exe(exe), path, fork)
}

pub fn swap_and_wait(path: &str, exe: &str, go: &str) -> ExitCode {
    let setup = swap_exe(exe);
    while setup.is_ok() && !Path::new(go).exists() {
        sleep(Duration::from_millis(100));
    }
    after(setup, path, false)
}

pub fn swap_and_check(path: &str, exe: &str) -> ExitCode {
    let setup = swap_exe(exe).map(|()| {
        // A script without an interpreter line: no exec of it succeeds.
        let answer = crate::exec_check::after_failed_exec(c"/opt/lt/agent-text", 1);
        println!("check: {answer}");
    });
    after(setup, path, false)
}

pub fn memory(path: &str) -> ExitCode {
    after(map_memory(), path, false)
}

pub fn exec_when_tracked(ready: &str, cmd: &str, args: &[String]) -> ExitCode {
    let e = match until_tracked().and_then(|()| tell_pid(ready)) {
        Ok(()) => Command::new(cmd).args(args).exec(),
        Err(e) => e,
    };
    eprintln!("setup: {e}");
    ExitCode::from(SETUP)
}

pub fn map_when_tracked(
    path: &str,
    library: &str,
    ready: &str,
    go: &str,
    when: Option<&str>,
) -> ExitCode {
    let wait = |file: &str| {
        while !Path::new(file).exists() {
            sleep(Duration::from_millis(100));
        }
    };
    let setup = until_tracked()
        .map(|()| when.into_iter().for_each(wait))
        .and_then(|()| map_library(library))
        .and_then(|()| tell_pid(ready));
    if setup.is_ok() {
        wait(go);
    }
    after(setup, path, false)
}

/// Whoever waits for `file` finds it whole.
fn tell_pid(file: &str) -> io::Result<()> {
    let part = format!("{file}.part");
    fs::write(&part, std::process::id().to_string())?;
    fs::rename(part, file)
}

/// Waits for this process's row in `LINEAGE_BY_TGID`, which is written right
/// after its lineage. The daemon may not run yet, so there may be no map.
fn until_tracked() -> io::Result<()> {
    let pin = Path::new(PIN_ROOT).join("maps").join(maps::LINEAGE_BY_TGID);
    let own = std::process::id();
    let tracked = || {
        let map = Map::from_map_data(MapData::from_pin(&pin).ok()?).ok()?;
        let rows: BpfHashMap<_, u32, TaskLineage> = map.try_into().ok()?;
        rows.get(&own, 0).ok()
    };
    let end = Instant::now() + Duration::from_secs(60);
    while tracked().is_none() {
        if Instant::now() > end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn map_library(library: &str) -> io::Result<()> {
    let file = File::open(library)?;
    // SAFETY: a new mapping, which nothing else knows of.
    let at = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    check(library, if at == libc::MAP_FAILED { -1 } else { 0 }).map(drop)
}

fn after(setup: io::Result<()>, path: &str, fork: bool) -> ExitCode {
    if let Err(e) = setup {
        eprintln!("setup: {e}");
        return ExitCode::from(SETUP);
    }
    if fork {
        // SAFETY: one thread runs, so the child can go on as this process.
        let child = unsafe { libc::fork() };
        if child != 0 {
            let mut status = 0;
            // SAFETY: `status` outlives the call; a failed fork (-1) has no
            // child to wait for, which fails too.
            let got = unsafe { libc::waitpid(child, &raw mut status, 0) };
            let code = libc::WEXITSTATUS(status);
            let ended = child > 0 && got == child && libc::WIFEXITED(status);
            return ExitCode::from(if ended { code as u8 } else { SETUP });
        }
    }
    match File::open(path).and_then(|mut f| f.read_exact(&mut [0])) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("read: {e}");
            let code = e.raw_os_error().and_then(|n| u8::try_from(n).ok());
            ExitCode::from(code.unwrap_or(SETUP - 1))
        }
    }
}

/// Private writable memory in the two ways that go through a file: the
/// device, and one the kernel makes for huge pages.
fn map_memory() -> io::Result<()> {
    const LEN: usize = 2 << 20;
    let zero = File::open("/dev/zero")?;
    let huge = libc::MAP_ANONYMOUS | libc::MAP_HUGETLB;
    for (what, fd, flags) in [("/dev/zero", zero.as_raw_fd(), 0), ("huge pages", -1, huge)] {
        // SAFETY: a new mapping, which nothing else knows of.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | flags,
                fd,
                0,
            )
        };
        check(what, if at == libc::MAP_FAILED { -1 } else { 0 })?;
        println!("mapped: {what}");
    }
    Ok(())
}

fn check(what: &str, r: libc::c_long) -> io::Result<libc::c_long> {
    if r < 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(e.kind(), format!("{what}: {e}")));
    }
    Ok(r)
}

/// `struct prctl_mm_map` (`include/uapi/linux/prctl.h`).
#[repr(C)]
struct MmMap {
    start_code: u64,
    end_code: u64,
    start_data: u64,
    end_data: u64,
    start_brk: u64,
    brk: u64,
    start_stack: u64,
    arg_start: u64,
    arg_end: u64,
    env_start: u64,
    env_end: u64,
    auxv: u64,
    auxv_size: u32,
    exe_fd: u32,
}

/// Points `mm->exe_file` at `exe` with what an ordinary user has: a user
/// namespace of its own. Prints how the kernel answers the older call,
/// which asks for `CAP_SYS_RESOURCE` in the first namespace.
fn swap_exe(exe: &str) -> io::Result<()> {
    let file = File::open(exe)?;
    // Fields of `stat` from the third on; the second may hold spaces.
    let stat = fs::read_to_string("/proc/self/stat")?;
    let rest = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or_default();
    let fields: Vec<u64> = rest
        .split_whitespace()
        .map(|f| f.parse().unwrap_or(0))
        .collect();
    let field = |n: usize| fields.get(n - 3).copied().unwrap_or(0);
    let map = MmMap {
        start_code: field(26),
        end_code: field(27),
        start_data: field(45),
        end_data: field(46),
        start_brk: field(47),
        // SAFETY: asks for the current break and changes nothing.
        brk: unsafe { libc::syscall(libc::SYS_brk, 0) } as u64,
        start_stack: field(28),
        arg_start: field(48),
        arg_end: field(49),
        env_start: field(50),
        env_end: field(51),
        auxv: 0,
        auxv_size: 0,
        exe_fd: file.as_raw_fd() as u32,
    };
    release_own_file()?;
    // SAFETY: integer arguments only.
    let old = unsafe {
        libc::prctl(
            libc::PR_SET_MM,
            libc::PR_SET_MM_EXE_FILE as libc::c_ulong,
            file.as_raw_fd() as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    let answer = if old == 0 {
        "allowed".to_string()
    } else {
        io::Error::last_os_error().to_string()
    };
    println!("PR_SET_MM_EXE_FILE: {answer}");
    if old != 0 {
        // SAFETY: no pointers; this process has one thread.
        check(
            "unshare",
            unsafe { libc::unshare(libc::CLONE_NEWUSER) }.into(),
        )?;
        // SAFETY: `map` is a `struct prctl_mm_map` of the size given and
        // outlives the call.
        let r = unsafe {
            libc::prctl(
                libc::PR_SET_MM,
                libc::PR_SET_MM_MAP as libc::c_ulong,
                &raw const map as libc::c_ulong,
                size_of::<MmMap>() as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        check("PR_SET_MM_MAP", r.into())?;
        println!("PR_SET_MM_MAP: allowed");
    }
    println!("exe: {}", fs::read_link("/proc/self/exe")?.display());
    Ok(())
}

/// Puts an anonymous copy in place of every mapping of this program's own
/// file: the kernel swaps `exe_file` only when nothing maps the old one.
fn release_own_file() -> io::Result<()> {
    let own = fs::read_link("/proc/self/exe")?;
    let maps = fs::read("/proc/self/maps")?;
    let mut found = Vec::new();
    for line in maps.split(|b| *b == b'\n') {
        if !line.ends_with(own.as_os_str().as_bytes()) {
            continue;
        }
        let text = String::from_utf8_lossy(line);
        let mut words = text.split_whitespace();
        let range = words.next().and_then(|r| r.split_once('-'));
        let addr = |s: &str| usize::from_str_radix(s, 16).map_err(io::Error::other);
        let (start, end) = range.ok_or_else(|| io::Error::other("unreadable maps line"))?;
        let mode = words.next().unwrap_or_default();
        let prot = [
            ('r', libc::PROT_READ),
            ('w', libc::PROT_WRITE),
            ('x', libc::PROT_EXEC),
        ]
        .iter()
        .filter(|(c, _)| mode.contains(*c))
        .fold(0, |all, (_, bit)| all | bit);
        found.push((addr(start)?, addr(end)?, prot));
    }
    for (start, end, prot) in found {
        let len = end - start;
        // SAFETY: a new private mapping, filled from a mapping of the same
        // length that `maps` listed (readable whenever `prot` says so) and
        // moved over it with the same bytes and protection. One thread runs
        // and nothing is allocated here, so no write to the old pages is
        // lost.
        unsafe {
            let copy = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            if copy == libc::MAP_FAILED {
                return check("mmap", -1).map(drop);
            }
            if prot & libc::PROT_READ != 0 {
                std::ptr::copy_nonoverlapping(start as *const u8, copy.cast(), len);
            }
            check("mprotect", libc::mprotect(copy, len, prot).into())?;
            let moved = libc::mremap(
                copy,
                len,
                len,
                libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                start as *mut libc::c_void,
            );
            if moved == libc::MAP_FAILED {
                return check("mremap", -1).map(drop);
            }
        }
    }
    Ok(())
}
