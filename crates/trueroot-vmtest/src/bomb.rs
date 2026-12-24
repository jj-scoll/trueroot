//! `helper fork-bomb` and `helper clone-loop <vfork|clone3|thread>`: a
//! process that creates tasks without limit, for the response scenarios
//! (K-RESP-1); `helper fork-probe <file>`, which forks slowly and writes
//! down how each attempt went; and `helper fork-fail <n> <file>`, whose
//! forks all fail. Every task it creates does the same, except under `vfork`,
//! where the child cannot.
//!
//! It refuses to start unless its own cgroup has a numeric `pids.max`: the
//! scenarios run it in a transient scope with `TasksMax`, and without the
//! limit it would take the VM down. A creation that fails (the limit, or
//! the fork deny) is followed by a pause, so a tree at its limit does not
//! spin.

use std::process::ExitCode;
use std::time::Duration;

/// The pause after a creation that failed: 50 to 149 ms, by task id, so
/// that a tree at its limit retries all the time and not in one burst
/// every pause.
fn pause() {
    // SAFETY: gettid takes no argument and cannot fail.
    let tid = unsafe { libc::gettid() };
    std::thread::sleep(Duration::from_millis(50 + tid.unsigned_abs() as u64 % 100));
}

/// `how` is `fork`, `vfork`, `clone3` or `thread`.
pub fn cli(how: &str) -> ExitCode {
    if !matches!(how, "fork" | "vfork" | "clone3" | "thread") {
        eprintln!("trueroot-vmtest: clone-loop: unknown kind {how:?}");
        return ExitCode::from(2);
    }
    if let Err(why) = pids_max() {
        eprintln!("trueroot-vmtest: refusing to create tasks without a limit: {why}");
        return ExitCode::from(3);
    }
    match how {
        "fork" => forks(fork),
        "clone3" => forks(clone3),
        "vfork" => vforks(),
        _ => threads(),
    }
}

/// The `pids.max` of this process's cgroup, when it is a number.
fn pids_max() -> Result<u64, String> {
    let own = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("reading /proc/self/cgroup: {e}"))?;
    let path = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("no cgroup v2 line in /proc/self/cgroup")?;
    let file = format!("/sys/fs/cgroup{path}/pids.max");
    let max = std::fs::read_to_string(&file).map_err(|e| format!("reading {file}: {e}"))?;
    max.trim()
        .parse()
        .map_err(|_| format!("{file} is {:?}", max.trim()))
}

fn fork() -> i64 {
    // SAFETY: the child goes on in the same loop, which makes only system
    // calls.
    i64::from(unsafe { libc::fork() })
}

/// `struct clone_args` (include/uapi/linux/sched.h), its first version.
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
}

/// A fork made with `clone3(2)`, which libc's `fork` does not use.
fn clone3() -> i64 {
    let args = CloneArgs {
        exit_signal: libc::SIGCHLD as u64,
        ..CloneArgs::default()
    };
    // SAFETY: `args` is a live `clone_args` of the size given; with no
    // flags the child is a copy on its own stack, as after fork.
    unsafe { libc::syscall(libc::SYS_clone3, &raw const args, size_of::<CloneArgs>()) }
}

/// Parent and child both go on creating.
fn forks(create: fn() -> i64) -> ! {
    loop {
        if create() < 0 {
            pause();
        }
    }
}

/// `posix_spawn`, which libc makes with `CLONE_VM | CLONE_VFORK`: one
/// short-lived child at a time, reaped before the next.
fn vforks() -> ! {
    let argv = [
        c"/bin/sh".as_ptr(),
        c"-c".as_ptr(),
        c":".as_ptr(),
        std::ptr::null(),
    ];
    let envp = [std::ptr::null::<libc::c_char>()];
    loop {
        let mut pid = 0;
        // SAFETY: `argv` and `envp` are null-terminated arrays of C strings
        // that outlive the call; no file actions, no attributes.
        let rc = unsafe {
            libc::posix_spawn(
                &raw mut pid,
                argv[0],
                std::ptr::null(),
                std::ptr::null(),
                argv.as_ptr().cast(),
                envp.as_ptr().cast(),
            )
        };
        if rc == 0 {
            // SAFETY: plain wait for the child just made.
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        } else {
            pause();
        }
    }
}

/// Every thread goes on creating threads.
fn threads() -> ! {
    loop {
        let made = std::thread::Builder::new().stack_size(64 << 10).spawn(|| {
            threads();
        });
        if made.is_err() {
            pause();
        }
    }
}

/// `helper fork-probe <file>`: forks every 100 ms and appends `ok` or
/// `errno <n>` to `file`, one line per attempt, until it is killed. The
/// child exits at once.
pub fn probe(file: &str) -> ExitCode {
    use std::io::Write;
    loop {
        // SAFETY: the child makes one system call and is gone.
        let pid = unsafe { libc::fork() };
        let line = match pid {
            // SAFETY: `_exit` takes a status and does not return.
            0 => unsafe { libc::_exit(0) },
            -1 => {
                let e = std::io::Error::last_os_error();
                format!("errno {}\n", e.raw_os_error().unwrap_or(0))
            }
            _ => {
                // SAFETY: reaps the child just made; a null status is allowed.
                unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
                "ok\n".to_owned()
            }
        };
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(file)
            .and_then(|mut f| f.write_all(line.as_bytes()));
        if let Err(e) = written {
            eprintln!("trueroot-vmtest: fork-probe: {file}: {e}");
            return ExitCode::from(1);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `helper fork-fail <n> <file>`: makes `n` forks and then sleeps until it is
/// killed. After every 1,000 and the last it appends a line to `file`: how
/// many it has made and how many of them failed with `EAGAIN`. Run it
/// in a scope with `TasksMax=1`: every fork then fails at the cgroup's
/// task limit, which the kernel checks after it has run `task_alloc` for
/// the child. Refuses to start without a numeric `pids.max`, as the bomb
/// does.
pub fn fail(n: &str, file: &str) -> ExitCode {
    use std::io::Write;
    let Ok(n) = n.parse::<u64>() else {
        eprintln!("trueroot-vmtest: fork-fail: {n:?} is not a count");
        return ExitCode::from(2);
    };
    if let Err(why) = pids_max() {
        eprintln!("trueroot-vmtest: refusing to fork without a limit: {why}");
        return ExitCode::from(3);
    }
    let mut out = match std::fs::File::create(file) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("trueroot-vmtest: fork-fail: {file}: {e}");
            return ExitCode::from(1);
        }
    };
    let mut failed = 0u64;
    for made in 1..=n {
        // SAFETY: the child makes one system call and is gone.
        let pid = unsafe { libc::fork() };
        match pid {
            // SAFETY: `_exit` takes a status and does not return.
            0 => unsafe { libc::_exit(0) },
            -1 => {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN) {
                    failed += 1;
                }
            }
            _ => {
                // SAFETY: reaps the child just made; a null status is allowed.
                unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
            }
        }
        if (made % 1000 == 0 || made == n)
            && let Err(e) = out.write_all(format!("{made} {failed}\n").as_bytes())
        {
            eprintln!("trueroot-vmtest: fork-fail: {file}: {e}");
            return ExitCode::from(1);
        }
    }
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
