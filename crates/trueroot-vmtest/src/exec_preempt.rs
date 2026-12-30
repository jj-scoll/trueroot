//! `helper exec-preempt`: execs that preempt another exec on the same CPU,
//! for `preempted_exec_is_recovered`.
//!
//! A kernel that runs tracepoint programs preemptibly (Linux 7.0 on) skips
//! a program that is already running on the CPU. So one process, `helper
//! exec-loop`, does nothing but exec itself, on one CPU: it is inside the
//! exec program for much of its time. For each line on stdin, a command
//! whose words are separated by tabs, a child of this process becomes a
//! real-time task on that CPU, sleeps for a time that differs between
//! lines, and execs the command. When it wakes while the other is inside
//! the program, the kernel skips the program for it, and for what it runs
//! until it sleeps.
//!
//! With a `<file>` no binary handler takes, the process under it is `helper
//! start-loop <file>` instead, which tries to exec that file again and
//! again. It never gets to the exec program and is all the more often inside
//! the programs that note an exec's start.
//!
//! The first word of a line is a file the child tries to exec in vain before
//! it sleeps, or `-`.
//!
//! Prints `<pid> <errno of becoming real-time> <exit code>` for each line
//! once the child is gone. The loop is stopped between lines, so that it
//! does not flood the event log. Ends when stdin does.

use std::ffi::{CStr, CString};
use std::io::{BufRead, Error, Result, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};

/// The child's sleep: at least this, and up to [`SPREAD_NS`] more. Longer
/// than the loop takes to be running again.
const NAP_NS: u64 = 100_000;
/// Several rounds of the loop, so that the child wakes at any point of one.
const SPREAD_NS: u64 = 400_000;

/// `helper exec-loop`: this program again, for ever.
pub fn exec_loop() -> ExitCode {
    let Ok(me) = std::env::current_exe() else {
        return ExitCode::FAILURE;
    };
    let e = Command::new(me).args(["helper", "exec-loop"]).exec();
    eprintln!("trueroot-vmtest: exec-loop: {e}");
    ExitCode::FAILURE
}

/// `helper start-loop <file>`: execs `file`, which fails, for ever.
pub fn start_loop(file: &str) -> ExitCode {
    let Ok(file) = CString::new(file) else {
        return ExitCode::FAILURE;
    };
    let argv = [file.as_ptr(), std::ptr::null()];
    loop {
        // SAFETY: `argv` is a null-terminated array of C strings.
        unsafe { libc::execv(file.as_ptr(), argv.as_ptr()) };
        let e = Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOEXEC) {
            eprintln!("trueroot-vmtest: start-loop: {e}");
            return ExitCode::FAILURE;
        }
    }
}

pub fn cli(file: Option<&str>) -> ExitCode {
    match run(file) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trueroot-vmtest: exec-preempt: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(file: Option<&str>) -> Result<()> {
    // SAFETY: no arguments.
    let cpu = unsafe { libc::sched_getcpu() } as usize;
    let mut the_loop = Command::new(std::env::current_exe()?);
    match file {
        Some(file) => the_loop.args(["helper", "start-loop", file]),
        None => the_loop.args(["helper", "exec-loop"]),
    };
    the_loop.stdin(Stdio::null()).stdout(Stdio::null());
    // SAFETY: only system calls between fork and exec.
    unsafe {
        the_loop.pre_exec(move || {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            stay_on(cpu)
        })
    };
    let mut the_loop = the_loop.spawn()?;
    let r = serve(cpu, the_loop.id() as i32);
    let _ = the_loop.kill();
    let _ = the_loop.wait();
    r
}

fn serve(cpu: usize, the_loop: i32) -> Result<()> {
    signal(the_loop, libc::SIGSTOP)?;
    let mut out = std::io::stdout().lock();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for line in std::io::stdin().lock().lines() {
        let mut words: Vec<CString> = line?
            .split('\t')
            .map(CString::new)
            .collect::<std::result::Result<_, _>>()?;
        let in_vain = Some(words.remove(0)).filter(|w| w.as_bytes() != b"-");
        let argv = words;
        // xorshift64: the same sleeps in every run.
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        signal(the_loop, libc::SIGCONT)?;
        let nap = NAP_NS + seed % SPREAD_NS;
        let ran = preempt(cpu, nap, in_vain.as_deref(), &argv);
        signal(the_loop, libc::SIGSTOP)?;
        let (pid, errno, code) = ran?;
        writeln!(out, "{pid} {errno} {code}")?;
        out.flush()?;
    }
    Ok(())
}

/// Runs `argv` in a child as the module comment says: its pid, the errno of
/// becoming real-time (0 when it did), its exit code (-1: a signal).
fn preempt(
    cpu: usize,
    nap_ns: u64,
    in_vain: Option<&CStr>,
    argv: &[CString],
) -> Result<(i32, i32, i32)> {
    let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let mut pipe = [0; 2];
    // SAFETY: `pipe` holds two ints.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: this process has one thread. The child makes system calls on
    // memory that was ready before the fork, and execs or exits.
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            let mut p: libc::sched_param = std::mem::zeroed();
            p.sched_priority = 1;
            let mut errno = 0;
            // Not `libc::sched_setscheduler`: musl's only returns ENOSYS.
            if stay_on(cpu).is_err()
                || libc::syscall(libc::SYS_sched_setscheduler, 0, libc::SCHED_FIFO, &p) != 0
            {
                errno = Error::last_os_error().raw_os_error().unwrap_or(-1);
            }
            if let Some(file) = in_vain {
                let argv = [file.as_ptr(), std::ptr::null()];
                libc::execv(file.as_ptr(), argv.as_ptr());
            }
            libc::write(pipe[1], (&raw const errno).cast(), size_of::<i32>());
            let nap = libc::timespec {
                tv_sec: 0,
                tv_nsec: nap_ns as i64,
            };
            libc::nanosleep(&nap, std::ptr::null_mut());
            libc::execv(ptrs[0], ptrs.as_ptr());
            libc::_exit(127);
        }
        let forked = if pid < 0 {
            Err(Error::last_os_error())
        } else {
            Ok(pid)
        };
        libc::close(pipe[1]);
        let mut errno = -1;
        libc::read(pipe[0], (&raw mut errno).cast(), size_of::<i32>());
        libc::close(pipe[0]);
        let pid = forked?;
        let mut status = 0;
        if libc::waitpid(pid, &mut status, 0) != pid {
            return Err(Error::last_os_error());
        }
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            -1
        };
        Ok((pid, errno, code))
    }
}

fn signal(pid: i32, sig: libc::c_int) -> Result<()> {
    // SAFETY: kill(2) has no memory arguments.
    if unsafe { libc::kill(pid, sig) } == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}

/// Pins the calling process, and what it forks, to `cpu`.
fn stay_on(cpu: usize) -> Result<()> {
    // SAFETY: `set` is a valid, zeroed cpu_set_t; `cpu` comes from the
    // kernel.
    let r = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set)
    };
    if r == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}
