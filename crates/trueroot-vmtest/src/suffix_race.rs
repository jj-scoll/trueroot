//! `helper suffix-race <dir> <rounds>`: two processes on one CPU whose file
//! names go through a rule's suffix scan, for
//! `suffix_rule_survives_preemption`.
//!
//! The first opens, `rounds` times, a name the rule refuses and one it does
//! not. The second is a real-time task that wakes every 50 us, so it often
//! preempts the first inside its open on a preemptible kernel, and creates
//! a name of its own: another hook, so another program, which the kernel's
//! per-program recursion guard does not skip. Each counts the calls that
//! went against the rule. The files the first one opens must exist.
//!
//! Prints one JSON object and exits 0, whatever it counted; prints the
//! error and exits 1 when a call failed in a way no rule explains.

use std::ffi::CString;
use std::fs::File;
use std::io::{Error, Result};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// The names' last 15 bytes when the rule refuses them.
const REFUSED: &str = ".suffix-race-15";
/// At least 16 bytes, so that a scan of it reads every length.
const PLAIN: &str = "-a-plain-name.txt";
const WAKE_NS: i64 = 50_000;

/// What the second process shares with the first.
#[derive(Default)]
struct Side {
    stop: AtomicU64,
    /// Not 0 when the process could not become real-time.
    sched_errno: AtomicU64,
    wakes: AtomicU64,
    let_through: AtomicU64,
    refused: AtomicU64,
    /// The errno of a call no rule explains.
    failed: AtomicU64,
}

pub fn cli(dir: &str, rounds: &str) -> ExitCode {
    let Ok(rounds) = rounds.parse() else {
        eprintln!("trueroot-vmtest: suffix-race: bad count {rounds:?}");
        return ExitCode::from(2);
    };
    match run(dir, rounds) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(dir: &str, rounds: u64) -> Result<serde_json::Value> {
    stay_on_this_cpu()?;
    let side = shared()?;
    let names = [
        CString::new(format!("{dir}/side{PLAIN}"))?,
        CString::new(format!("{dir}/side{REFUSED}"))?,
    ];
    // SAFETY: this process is single-threaded.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        preempt(side, &names);
    }
    if pid < 0 {
        return Err(Error::last_os_error());
    }
    let opened = open_loop(dir, rounds);
    side.stop.store(1, SeqCst);
    // SAFETY: reaps the child forked above.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    let (let_through, refused) = opened?;
    let n = |c: &AtomicU64| c.load(SeqCst);
    if n(&side.failed) != 0 {
        return Err(Error::from_raw_os_error(n(&side.failed) as i32));
    }
    Ok(serde_json::json!({
        "rounds": rounds,
        "let_through": let_through,
        "refused": refused,
        "preempted": involuntary_switches(),
        "side_wakes": n(&side.wakes),
        "side_let_through": n(&side.let_through),
        "side_refused": n(&side.refused),
        "side_sched_errno": n(&side.sched_errno),
    }))
}

/// (refused names that opened, other names that were refused).
fn open_loop(dir: &str, rounds: u64) -> Result<(u64, u64)> {
    let bad = format!("{dir}/main{REFUSED}");
    let plain = format!("{dir}/main{PLAIN}");
    let (mut let_through, mut refused) = (0, 0);
    for _ in 0..rounds {
        let_through += u64::from(allowed(File::open(&bad).map(drop))?);
        refused += u64::from(!allowed(File::open(&plain).map(drop))?);
    }
    Ok((let_through, refused))
}

/// Whether the call was let through; `Err` when it failed otherwise.
fn allowed(r: Result<()>) -> Result<bool> {
    match r {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The forked child: only system calls and atomics, then `_exit`.
fn preempt(side: &Side, names: &[CString; 2]) -> ! {
    // SAFETY: plain system calls on valid pointers; the child exits here.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        let mut p: libc::sched_param = std::mem::zeroed();
        p.sched_priority = 1;
        // Not `libc::sched_setscheduler`: musl's only returns ENOSYS.
        if libc::syscall(libc::SYS_sched_setscheduler, 0, libc::SCHED_FIFO, &p) != 0 {
            side.sched_errno.store(errno(), SeqCst);
            libc::setpriority(libc::PRIO_PROCESS, 0, -20);
        }
        let nap = libc::timespec {
            tv_sec: 0,
            tv_nsec: WAKE_NS,
        };
        let mut wakes = 0;
        while side.stop.load(SeqCst) == 0 {
            libc::nanosleep(&nap, std::ptr::null_mut());
            let refuse = wakes % 2 == 1;
            let name = names[usize::from(refuse)].as_ptr();
            wakes += 1;
            if libc::mknod(name, libc::S_IFREG | 0o600, 0) == 0 {
                libc::unlink(name);
                if refuse {
                    side.let_through.fetch_add(1, SeqCst);
                }
            } else if errno() != libc::EACCES as u64 {
                side.failed.store(errno(), SeqCst);
                break;
            } else if !refuse {
                side.refused.fetch_add(1, SeqCst);
            }
        }
        side.wakes.store(wakes, SeqCst);
        libc::_exit(0)
    }
}

fn errno() -> u64 {
    Error::last_os_error().raw_os_error().unwrap_or(0) as u64
}

/// A zeroed `Side` that a forked child shares; never unmapped.
fn shared() -> Result<&'static Side> {
    // SAFETY: a new anonymous mapping of at least `Side`'s size, page
    // aligned; all-zero bytes are a valid `Side`.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            size_of::<Side>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return Err(Error::last_os_error());
        }
        Ok(&*p.cast::<Side>())
    }
}

/// Pins this process, and what it forks, to the CPU it is running on.
fn stay_on_this_cpu() -> Result<()> {
    // SAFETY: `set` is a valid, zeroed cpu_set_t; the CPU number comes from
    // the kernel.
    let r = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(libc::sched_getcpu() as usize, &mut set);
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set)
    };
    if r == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}

/// How often the kernel took the CPU from this process.
fn involuntary_switches() -> i64 {
    // SAFETY: `ru` is a valid, zeroed rusage.
    unsafe {
        let mut ru: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut ru);
        ru.ru_nivcsw
    }
}
