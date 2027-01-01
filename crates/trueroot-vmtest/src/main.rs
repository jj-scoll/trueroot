//! `trueroot-vmtest run <scenario|all> --distro <leg> [--shard K/N]
//! [--modules a,b]`: runs inside a VM as root; `--shard K/N` runs shard K of
//! N of `all` (`scenarios::shard`), and `--shard queue` what the host deals
//! it as it goes (`scenarios::run_queue`; `queue-held`: beside the
//! placeholders of `hold`); `--modules` limits `all` to those scenario
//! modules (`scenarios::by_module`) before the shards are dealt.
//!
//! `trueroot-vmtest list`: prints every scenario name, one per line (what
//! `cargo xtask failure-table-check` checks `docs/failure-table.md` against).
//!
//! `trueroot-vmtest expect-tag <exe-name> <TAG>`: waits for an exec of
//! `exe-name` tagged `TAG` in the running daemon's ECS log.
//!
//! `trueroot-vmtest bench summary <file> [--markdown]` prints the summary of
//! a benchmark result file; exit 1 when a workload was skipped or is invalid.
//!
//! `trueroot-vmtest bench <workload|all|p7|calibration> --distro <leg> --out
//! <file> [--arms a,b] [--reps N] [--commit <sha>] [--dirty]` runs benchmark
//! workloads inside a VM as root and writes the result file.
//!
//! `trueroot-vmtest soak sample --out <file> [--config <path>]` appends one
//! K-STORE-1 sample (store size, writer CPU, losses) to `file`;
//! `trueroot-vmtest soak report <file>` prints the report. Both run on any
//! host, read only files and `/proc`, and load no BPF.
//!
//! `trueroot-vmtest helper ...` are small process-shape helpers the lineage
//! scenarios run from inside a shell:
//! - `helper thread-exec <path> [args...]`: a second thread execs `path`;
//! - `helper subreaper -- <cmd...>`: becomes a child subreaper, runs `cmd`,
//!   then reaps every orphan reparented to it before exiting with `cmd`'s code;
//! - `helper fsop <op> <path> [<path2>]`: one filesystem system call; exits
//!   with its errno (0 when it succeeded);
//! - `helper fim-op <op> <path> [<path2>]`: one change to `path` through
//!   raw system calls (`fim_op.rs` lists the ops): a tmpfs mounted on or
//!   unmounted from `path`, a content op (which prints `sha256 <hex>` of
//!   the file afterwards), a name op or an attribute op; exits 0, 3 when
//!   the kernel refused the mechanism itself (`ENOSYS`, `EOPNOTSUPP`,
//!   `EPERM` from a disabled io_uring), 1 on any other error;
//! - `helper pty -- <cmd...>`: runs `cmd` in a new session whose controlling
//!   terminal is a fresh pty (what `script -qc` does, without needing
//!   util-linux's `script`, which Fedora cloud images lack).
//! - `helper threads <n> <seconds>`: one process of `n` threads (the main
//!   one included) that all sleep `seconds`, then exits 0;
//! - `helper spawn-many <n> <seconds>`: forks `n` children that each sleep
//!   `seconds` and exit, prints `spawned <n>` once all are forked, reaps
//!   them, exits 0 (1 when a fork failed).
//! - `helper sigio <pipe|pty> <STOP|KILL> <pid>`: has the kernel send the
//!   signal to `pid` for a file that became readable (`F_SETOWN`,
//!   `F_SETSIG`), not through kill(2); prints `ok` or an errno's name.
//! - `helper sigio-flood <pid> <n>`: `n` processes, one after another, that
//!   each do this for every signal; prints `ok` or an errno's name.
//! - `helper cpu-limit <pid> <seconds>`: sets the limit of CPU time of `pid`,
//!   soft and hard (prlimit(2)); prints `ok` or an errno's name.
//! - `helper open-files <pid> <+n|-n>`: raises or lowers the limit of open
//!   files of `pid` by `n`; prints `ok` or an errno's name.
//! - `helper zombie -- <cmd...>`: forks a child that exits at once, then
//!   execs `cmd` without reaping it, so `cmd` holds one zombie child (a
//!   shell's `true & exec cmd` can reap it first: bash does on NixOS).
//! - `helper fork-bomb`, `helper clone-loop <vfork|clone3|thread>`: creates
//!   tasks without limit (`bomb.rs`); refuses to start (exit 3) unless its
//!   cgroup has a `pids.max`.
//! - `helper fork-probe <file>`: forks every 100 ms and appends `ok` or
//!   `errno <n>` to `file` (`bomb.rs`).
//! - `helper fork-fail <n> <file>`: `n` forks that fail at the cgroup's
//!   task limit; appends its progress to `file` (`bomb.rs`).
//! - `helper fork-chain <dir> <stay|leave> <step_us> <max>`: a chain of
//!   processes that each fork the next (`fork_chain.rs`).
//! - `helper fork-try <addr:port> <key> <library>`: what a child that never
//!   execs may do (`fork_try.rs`).
//! - `helper exec-preempt [<file>]`: execs the commands on stdin so that they
//!   preempt another exec on the same CPU, which `helper exec-loop` or
//!   `helper start-loop <file>` keeps up (`exec_preempt.rs`).
//! - `helper exec-check <file> <n>` and `<argument> helper own-check`: ask
//!   whether the kernel would run a file (`exec_check.rs`).
//! - `helper suffix-race <dir> <rounds>`: two processes on one CPU whose
//!   names go through a rule's suffix scan (`suffix_race.rs`).
//! - `helper gap <op> <path> [<arg>]`: the actions of the `gaps` scenarios
//!   (`gap_op.rs`).
//! - `helper exe-swap <path> <exe>`: changes its `/proc/self/exe` to `exe`,
//!   then reads `path`; `exe-swap-fork` has a child read it,
//!   `exe-swap-wait` waits for a file `go` first, and `exe-swap-check` asks
//!   the kernel whether it would run a file (`exe_swap.rs`).
//! - `helper map-memory <path>`: maps memory that is a file to the kernel,
//!   then reads `path` (`exe_swap.rs`).
//! - `helper when-tracked <ready> -- <cmd...>` and `helper map-tracked <path>
//!   <library> <ready> <go>`: run another program, or map a library, as soon as
//!   the sensor tracks the process (`exe_swap.rs`).

use std::ffi::CString;
use std::fs::File;
use std::io::{BufReader, Read};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};

use std::time::Duration;

use trueroot_events::Tag;
use trueroot_vmtest::bench::{self, summary};
use trueroot_vmtest::ctx::Ctx;
use trueroot_vmtest::hold;
use trueroot_vmtest::scenarios::{self, NIXOS};
use trueroot_vmtest::soak;

mod bomb;
mod exe_swap;
mod exec_check;
mod exec_preempt;
mod fim_op;
mod fork_chain;
mod fork_try;
mod gap_op;
mod suffix_race;

/// How long `expect-tag` waits for the exec to reach the ECS log.
const EXPECT_TAG_TIMEOUT: Duration = Duration::from_secs(10);

const USAGE: &str = "usage: trueroot-vmtest run <scenario|all> --distro <leg> [--shard K/N] [--modules a,b]\n       \
                     trueroot-vmtest list\n       \
                     trueroot-vmtest expect-tag <exe-name> <TAG>\n       \
                     trueroot-vmtest bench summary <file> [--markdown]\n       \
                     trueroot-vmtest bench <workload|all|p7|calibration> --distro <leg> --out <file>\n       \
                     \x20   [--arms a,b] [--reps N] [--commit <sha>] [--dirty]\n       \
                     trueroot-vmtest soak sample --out <file> [--config <path>]\n       \
                     trueroot-vmtest soak report <file>\n       \
                     trueroot-vmtest helper thread-exec <path> [args...]\n       \
                     trueroot-vmtest helper subreaper -- <cmd> [args...]\n       \
                     trueroot-vmtest helper pty -- <cmd> [args...]\n       \
                     trueroot-vmtest helper exec-argv -- <path> [argv...]\n       \
                     trueroot-vmtest helper fsop <op> <path> [<path2>]\n       \
                     trueroot-vmtest helper kill <SIG|0> <pid>\n       \
                     trueroot-vmtest helper sigio <pipe|pty> <STOP|KILL> <pid>\n       \
                     trueroot-vmtest helper sigio-flood <pid> <n>\n       \
                     trueroot-vmtest helper cpu-limit <pid> <seconds>\n       \
                     trueroot-vmtest helper open-files <pid> <+n|-n>\n       \
                     trueroot-vmtest helper bpf-map-fd-by-id <id|own>\n       \
                     trueroot-vmtest helper bpf-obj-get <path> [rdwr|rdonly|wronly]\n       \
                     trueroot-vmtest helper bpf-obj-get-own <rdwr|rdonly|wronly>\n       \
                     trueroot-vmtest helper bpf-walk <prog|map|link>\n       \
                     trueroot-vmtest helper bpf-fds-by-id <prog|link|map> <id>...\n       \
                     trueroot-vmtest helper bpf-prog-load <kprobe|kprobe-probe|kprobe-named|kprobe-16|socket|...>\n       \
                     trueroot-vmtest helper open-repeat <path> <n> <pause_s>\n       \
                     trueroot-vmtest helper finit-module <path>\n       \
                     trueroot-vmtest helper finit-module-compressed <path>\n       \
                     trueroot-vmtest helper init-module\n       \
                     trueroot-vmtest helper kexec-not-an-image <path>\n       \
                     trueroot-vmtest helper umount-expire <mountpoint>\n       \
                     trueroot-vmtest helper move-mount-under <mountpoint> <dir>\n       \
                     trueroot-vmtest helper mount-move-onto <dir>\n       \
                     trueroot-vmtest helper pid-at <pid> -- <cmd> [args...]\n       \
                     trueroot-vmtest helper fim-op <op> <path> [<path2>]\n       \
                     trueroot-vmtest helper threads <n> <seconds>\n       \
                     trueroot-vmtest helper spawn-many <n> <seconds>\n       \
                     trueroot-vmtest helper zombie -- <cmd> [args...]\n       \
                     trueroot-vmtest helper <exe-swap|exe-swap-fork|exe-swap-check> <path> <exe>\n       \
                     trueroot-vmtest helper exe-swap-wait <path> <exe> <go>\n       \
                     trueroot-vmtest helper map-memory <path>\n       \
                     trueroot-vmtest helper when-tracked <ready> -- <cmd> [args...]\n       \
                     trueroot-vmtest helper map-tracked <path> <library> <ready> <go> [<when>]\n       \
                     trueroot-vmtest helper fork-bomb\n       \
                     trueroot-vmtest helper clone-loop <vfork|clone3|thread>\n       \
                     trueroot-vmtest helper fork-probe <file>\n       \
                     trueroot-vmtest helper fork-fail <n> <file>\n       \
                     trueroot-vmtest helper fork-chain <dir> <stay|leave> <step_us> <max>\n       \
                     trueroot-vmtest helper fork-try <addr:port> <key> <library>\n       \
                     trueroot-vmtest helper exec-preempt [<file>]\n       \
                     trueroot-vmtest helper exec-loop\n       \
                     trueroot-vmtest helper start-loop <file>\n       \
                     trueroot-vmtest helper suffix-race <dir> <rounds>\n       \
                     trueroot-vmtest helper gap <op> <path> [<arg>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [run, scenario, flag, distro, rest @ ..] if run == "run" && flag == "--distro" => {
            match parse_run_flags(rest) {
                Some((shard, modules)) => {
                    run_scenarios(scenario, distro, &shard, modules.as_deref())
                }
                None => {
                    eprintln!("{USAGE}");
                    ExitCode::from(2)
                }
            }
        }
        [cmd] if cmd == "list" => {
            for s in scenarios::all() {
                println!("{}", s.name);
            }
            ExitCode::SUCCESS
        }
        [cmd, name, tag] if cmd == "expect-tag" => expect_tag(name, tag),
        [cmd, sub, rest @ ..] if cmd == "bench" && sub == "summary" => summary::cli(rest),
        [cmd, rest @ ..] if cmd == "bench" => bench::cli::cli(rest),
        [cmd, rest @ ..] if cmd == "soak" => soak::cli(rest),
        // Hidden: the process the W4 scenarios watch (`netclient.rs`).
        [cmd, rest @ ..] if cmd == "net-client" => trueroot_vmtest::netclient::cli(rest),
        // Hidden: the fake web server of the web-runtime scenarios (`webd.rs`).
        [cmd, rest @ ..] if cmd == "webd" => trueroot_vmtest::webd::cli(rest),
        [helper, kind, path, rest @ ..] if helper == "helper" && kind == "thread-exec" => {
            thread_exec(path, rest)
        }
        [helper, kind, dashes, cmd, rest @ ..]
            if helper == "helper" && kind == "subreaper" && dashes == "--" =>
        {
            subreaper(cmd, rest)
        }
        [helper, kind, dashes, cmd, rest @ ..]
            if helper == "helper" && kind == "pty" && dashes == "--" =>
        {
            pty(cmd, rest)
        }
        [helper, kind, dashes, path, rest @ ..]
            if helper == "helper" && kind == "exec-argv" && dashes == "--" =>
        {
            exec_argv(path, rest)
        }
        [helper, kind, op, path, rest @ ..] if helper == "helper" && kind == "fsop" => {
            fsop(op, path, rest.first().map(String::as_str))
        }
        [helper, kind, sig, pid] if helper == "helper" && kind == "kill" => kill(sig, pid),
        [helper, kind, via, sig, pid] if helper == "helper" && kind == "sigio" => {
            sigio(via, sig, pid)
        }
        [helper, kind, pid, n] if helper == "helper" && kind == "sigio-flood" => {
            match (pid.parse(), n.parse()) {
                (Ok(pid), Ok(n)) => report(sigio_flood(pid, n)),
                _ => usage(),
            }
        }
        [helper, kind, pid, secs] if helper == "helper" && kind == "cpu-limit" => {
            match (pid.parse(), secs.parse()) {
                (Ok(pid), Ok(secs)) => report(cpu_limit(pid, secs)),
                _ => usage(),
            }
        }
        [helper, kind, pid, by] if helper == "helper" && kind == "open-files" => {
            match (pid.parse(), by.parse()) {
                (Ok(pid), Ok(by)) => report(open_files(pid, by)),
                _ => usage(),
            }
        }
        [helper, kind, id] if helper == "helper" && kind == "bpf-map-fd-by-id" => {
            report(map_fd_by_id(id))
        }
        [helper, kind, path] if helper == "helper" && kind == "bpf-obj-get" => {
            report(obj_get(path, "rdwr"))
        }
        [helper, kind, path, mode] if helper == "helper" && kind == "bpf-obj-get" => {
            report(obj_get(path, mode))
        }
        [helper, kind, mode] if helper == "helper" && kind == "bpf-obj-get-own" => {
            report(obj_get_own(mode))
        }
        [helper, kind, what] if helper == "helper" && kind == "bpf-walk" => report(bpf_walk(what)),
        [helper, kind, what, ids @ ..] if helper == "helper" && kind == "bpf-fds-by-id" => {
            bpf_fds_by_id(what, ids)
        }
        [helper, kind, ty] if helper == "helper" && kind == "bpf-prog-load" => {
            report(prog_load(ty))
        }
        [helper, kind, path, n, pause] if helper == "helper" && kind == "open-repeat" => {
            match (n.parse(), pause.parse()) {
                (Ok(n), Ok(pause)) => report(open_repeat(path, n, pause)),
                _ => usage(),
            }
        }
        [helper, kind, path] if helper == "helper" && kind == "finit-module" => {
            report(finit_module(path))
        }
        [helper, kind, path] if helper == "helper" && kind == "finit-module-compressed" => {
            report(finit_module_compressed(path))
        }
        [helper, kind] if helper == "helper" && kind == "init-module" => report(init_module()),
        [helper, kind, path] if helper == "helper" && kind == "kexec-not-an-image" => {
            report(kexec_not_an_image(path))
        }
        [helper, kind, path] if helper == "helper" && kind == "umount-expire" => {
            report(umount_expire(path))
        }
        [helper, kind, from, to] if helper == "helper" && kind == "move-mount-under" => {
            report(move_mount_under(from, to))
        }
        [helper, kind, path] if helper == "helper" && kind == "mount-move-onto" => {
            report(mount_move_onto(path))
        }
        [helper, kind, pid, dashes, cmd, rest @ ..]
            if helper == "helper" && kind == "pid-at" && dashes == "--" =>
        {
            pid_at(pid, cmd, rest)
        }
        [helper, kind, n, secs] if helper == "helper" && kind == "threads" => {
            match (n.parse(), secs.parse()) {
                (Ok(n), Ok(secs)) => threads(n, secs),
                _ => {
                    eprintln!("{USAGE}");
                    ExitCode::from(2)
                }
            }
        }
        [helper, kind, n, secs] if helper == "helper" && kind == "spawn-many" => {
            match (n.parse(), secs.parse()) {
                (Ok(n), Ok(secs)) => spawn_many(n, secs),
                _ => {
                    eprintln!("{USAGE}");
                    ExitCode::from(2)
                }
            }
        }
        [helper, kind, dashes, cmd, rest @ ..]
            if helper == "helper" && kind == "zombie" && dashes == "--" =>
        {
            zombie(cmd, rest)
        }
        [helper, kind, path, exe] if helper == "helper" && kind == "exe-swap" => {
            exe_swap::swap(path, exe, false)
        }
        [helper, kind, path, exe] if helper == "helper" && kind == "exe-swap-fork" => {
            exe_swap::swap(path, exe, true)
        }
        [helper, kind, path, exe] if helper == "helper" && kind == "exe-swap-check" => {
            exe_swap::swap_and_check(path, exe)
        }
        [helper, kind, path, exe, go] if helper == "helper" && kind == "exe-swap-wait" => {
            exe_swap::swap_and_wait(path, exe, go)
        }
        [helper, kind, path] if helper == "helper" && kind == "map-memory" => {
            exe_swap::memory(path)
        }
        [helper, kind, ready, dashes, cmd, rest @ ..]
            if helper == "helper" && kind == "when-tracked" && dashes == "--" =>
        {
            exe_swap::exec_when_tracked(ready, cmd, rest)
        }
        [helper, kind, path, library, ready, go, rest @ ..]
            if helper == "helper" && kind == "map-tracked" =>
        {
            let when = rest.first().map(String::as_str);
            exe_swap::map_when_tracked(path, library, ready, go, when)
        }
        [helper, kind] if helper == "helper" && kind == "fork-bomb" => bomb::cli("fork"),
        [helper, kind, how] if helper == "helper" && kind == "clone-loop" => bomb::cli(how),
        [helper, kind, file] if helper == "helper" && kind == "fork-probe" => bomb::probe(file),
        [helper, kind, dir, mode, step, max] if helper == "helper" && kind == "fork-chain" => {
            fork_chain::cli(dir, mode, step, max)
        }
        [helper, kind, n, file] if helper == "helper" && kind == "fork-fail" => bomb::fail(n, file),
        [helper, kind] if helper == "helper" && kind == "exec-preempt" => exec_preempt::cli(None),
        [helper, kind, file] if helper == "helper" && kind == "exec-preempt" => {
            exec_preempt::cli(Some(file))
        }
        [helper, kind, file] if helper == "helper" && kind == "start-loop" => {
            exec_preempt::start_loop(file)
        }
        [helper, kind] if helper == "helper" && kind == "exec-loop" => exec_preempt::exec_loop(),
        [helper, kind, file, n] if helper == "helper" && kind == "exec-check" => {
            exec_check::cli(file, n)
        }
        [_, helper, kind] if helper == "helper" && kind == "own-check" => exec_check::own_check(),
        [helper, kind, addr, key, library] if helper == "helper" && kind == "fork-try" => {
            fork_try::cli(addr, key, library)
        }
        [helper, kind, dir, rounds] if helper == "helper" && kind == "suffix-race" => {
            suffix_race::cli(dir, rounds)
        }
        [helper, kind, op, path, rest @ ..] if helper == "helper" && kind == "fim-op" => {
            fim_op::cli(op, path, rest.first().map(String::as_str))
        }
        [helper, kind, op, path, rest @ ..] if helper == "helper" && kind == "gap" => {
            gap_op::cli(op, path, rest.first().map(String::as_str))
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// `helper threads`: `n` threads, the main one included, sleeping `secs`.
fn threads(n: usize, secs: u64) -> ExitCode {
    let nap = Duration::from_secs(secs);
    let others: Vec<_> = (1..n)
        .map(|_| std::thread::spawn(move || std::thread::sleep(nap)))
        .collect();
    std::thread::sleep(nap);
    for t in others {
        let _ = t.join();
    }
    ExitCode::SUCCESS
}

/// `helper spawn-many`: `n` forked children that sleep `secs` and exit.
/// The children never return into Rust: they sleep and `_exit`.
fn spawn_many(n: usize, secs: u32) -> ExitCode {
    let mut forked = 0;
    for _ in 0..n {
        // SAFETY: this process is single-threaded here; the child only
        // calls the async-signal-safe sleep and _exit.
        match unsafe { libc::fork() } {
            0 => unsafe {
                libc::sleep(secs);
                libc::_exit(0);
            },
            -1 => {
                eprintln!("fork: {}", std::io::Error::last_os_error());
                break;
            }
            _ => forked += 1,
        }
    }
    println!("spawned {forked}");
    for _ in 0..forked {
        // SAFETY: plain wait for any child.
        unsafe { libc::wait(std::ptr::null_mut()) };
    }
    if forked == n {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// `helper zombie`: a child that exits at once, then `cmd` exec'd over
/// this process. Nothing here waits, and `cmd` inherits the unreaped
/// child, so it stays a zombie for `cmd`'s whole life.
fn zombie(cmd: &str, args: &[String]) -> ExitCode {
    // SAFETY: this process is single-threaded here; the child only calls
    // the async-signal-safe _exit.
    match unsafe { libc::fork() } {
        0 => unsafe { libc::_exit(0) },
        -1 => {
            eprintln!("fork: {}", std::io::Error::last_os_error());
            return ExitCode::from(1);
        }
        _ => {}
    }
    let e = Command::new(cmd).args(args).exec();
    eprintln!("trueroot-vmtest: exec {cmd}: {e}");
    ExitCode::from(127)
}

/// The errno's name for the self-protection helpers: a scenario tells
/// `EPERM` (refused) from `ESRCH` or `ENOENT` (nothing there).
fn errno_name(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EPERM) => "EPERM".into(),
        Some(libc::EACCES) => "EACCES".into(),
        Some(libc::ENOENT) => "ENOENT".into(),
        Some(libc::ESRCH) => "ESRCH".into(),
        Some(libc::EINVAL) => "EINVAL".into(),
        Some(libc::EBADF) => "EBADF".into(),
        Some(n) => format!("errno {n}"),
        None => format!("{e}"),
    }
}

/// Prints `ok` or the errno's name and exits 0: the scenario reads stdout.
fn report(r: std::io::Result<()>) -> ExitCode {
    match r {
        Ok(()) => println!("ok"),
        Err(e) => println!("{}", errno_name(&e)),
    }
    ExitCode::SUCCESS
}

/// `kill(pid, sig)`; `sig` is a number or a name without `SIG`.
fn kill(sig: &str, pid: &str) -> ExitCode {
    let sig = match sig {
        "TERM" => libc::SIGTERM,
        "KILL" => libc::SIGKILL,
        "HUP" => libc::SIGHUP,
        "STOP" => libc::SIGSTOP,
        n => match n.parse() {
            Ok(n) => n,
            Err(_) => return usage(),
        },
    };
    let Ok(pid) = pid.parse::<libc::pid_t>() else {
        return usage();
    };
    // SAFETY: kill(2) has no memory arguments.
    report(if unsafe { libc::kill(pid, sig) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    })
}

/// `F_SETSIG` on Linux.
const F_SETSIG: libc::c_int = 10;

/// `helper sigio`: has the kernel send `sig` to `pid` because a pipe or a
/// terminal became readable, not through kill(2). `ok` means that the calls
/// worked; whether the signal arrived is for the scenario to look at.
fn sigio(via: &str, sig: &str, pid: &str) -> ExitCode {
    let (sig, pid) = match (sig, pid.parse::<libc::c_int>()) {
        ("STOP", Ok(pid)) => (libc::SIGSTOP, pid),
        ("KILL", Ok(pid)) => (libc::SIGKILL, pid),
        _ => return usage(),
    };
    let ok = |r: libc::c_int| {
        if r < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(r)
        }
    };
    // The end to read from, and the one to write to.
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: both write two ints into `fds`; openpty's name, termios and
    // winsize pointers may be null.
    let made = unsafe {
        match via {
            "pipe" => libc::pipe(fds.as_mut_ptr()),
            "pty" => {
                let [slave, master] = &mut fds;
                libc::openpty(
                    master,
                    slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            }
            _ => return usage(),
        }
    };
    // SAFETY: the fcntl calls take integers; the write reads two bytes of a
    // static. A terminal is readable at the newline.
    let r = unsafe {
        ok(made)
            .and_then(|_| ok(libc::fcntl(fds[0], libc::F_SETOWN, pid)))
            .and_then(|_| ok(libc::fcntl(fds[0], F_SETSIG, sig)))
            .and_then(|_| ok(libc::fcntl(fds[0], libc::F_GETFL)))
            .and_then(|fl| ok(libc::fcntl(fds[0], libc::F_SETFL, fl | libc::O_ASYNC)))
            .and_then(|_| {
                if libc::write(fds[1], b"x\n".as_ptr().cast(), 2) == 2 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            })
    };
    // The terminal's worker may still have to run.
    std::thread::sleep(std::time::Duration::from_millis(200));
    report(r)
}

/// `helper sigio-flood`: `n` processes, one after another, that each have the
/// kernel send every signal to `pid` once, for one pipe.
fn sigio_flood(pid: libc::c_int, n: u32) -> std::io::Result<()> {
    let failed = || Err(std::io::Error::last_os_error());
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: pipe writes two ints into `fds`; the fcntl calls take integers.
    let set = unsafe {
        libc::pipe(fds.as_mut_ptr()) == 0
            && libc::fcntl(fds[0], libc::F_SETOWN, pid) == 0
            && libc::fcntl(fds[0], libc::F_SETFL, libc::O_ASYNC) == 0
    };
    if !set {
        return failed();
    }
    for _ in 0..n {
        // SAFETY: this process is single-threaded; the child only makes
        // async-signal-safe calls, on its own `byte`, and does not return.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let mut byte = 0u8;
            for sig in 1..=64 {
                // SAFETY: as above.
                unsafe {
                    if libc::fcntl(fds[0], F_SETSIG, sig) != 0
                        || libc::write(fds[1], (&raw const byte).cast(), 1) != 1
                        || libc::read(fds[0], (&raw mut byte).cast(), 1) != 1
                    {
                        libc::_exit(1);
                    }
                }
            }
            // SAFETY: as above.
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        // SAFETY: `status` outlives the call.
        if child < 0 || unsafe { libc::waitpid(child, &raw mut status, 0) } != child {
            return failed();
        }
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
        }
    }
    // The close of the pipe would send one more.
    // SAFETY: fcntl takes integers.
    match unsafe { libc::fcntl(fds[0], libc::F_SETFL, 0) } {
        0 => Ok(()),
        _ => failed(),
    }
}

fn cpu_limit(pid: libc::pid_t, secs: libc::rlim_t) -> std::io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: secs,
        rlim_max: secs,
    };
    // SAFETY: `lim` outlives the call, and the old limit is not asked for.
    match unsafe { libc::prlimit(pid, libc::RLIMIT_CPU, &raw const lim, std::ptr::null_mut()) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// `helper open-files`: the soft limit, and the hard one where both are the
/// same. Relative to what it is: the kernel itself refuses some large values.
fn open_files(pid: libc::pid_t, by: i64) -> std::io::Result<()> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let done = |r: libc::c_int| match r {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    };
    // SAFETY: `lim` outlives both calls; a null pointer sets or asks for nothing.
    done(unsafe { libc::prlimit(pid, libc::RLIMIT_NOFILE, std::ptr::null(), &raw mut lim) })?;
    let new = lim.rlim_cur.saturating_add_signed(by);
    if lim.rlim_cur == lim.rlim_max {
        lim.rlim_max = new;
    }
    lim.rlim_cur = new;
    // SAFETY: as above.
    done(unsafe {
        libc::prlimit(
            pid,
            libc::RLIMIT_NOFILE,
            &raw const lim,
            std::ptr::null_mut(),
        )
    })
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

/// `bpf(cmd, attr)` with a 128-byte attribute: the kernel zero-fills the
/// rest of its own. Returns the fd a command opens.
fn bpf(cmd: libc::c_long, attr: &mut [u8; 128]) -> std::io::Result<OwnedFd> {
    // SAFETY: `attr` is valid for 128 bytes for the duration of the call.
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len()) };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the commands used here return a new fd, owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(r as i32) })
}

const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_OBJ_GET: libc::c_long = 7;
const BPF_MAP_GET_FD_BY_ID: libc::c_long = 14;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;

/// `BPF_MAP_GET_FD_BY_ID` for `id`; `own` creates a one-entry array map
/// first and opens that one by id (the control: a map that is not
/// trueroot's).
fn map_fd_by_id(id: &str) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut _own = None;
    let id: u32 = if id == "own" {
        let mut a = [0u8; 128];
        a[0..4].copy_from_slice(&2u32.to_ne_bytes()); // BPF_MAP_TYPE_ARRAY
        a[4..8].copy_from_slice(&4u32.to_ne_bytes());
        a[8..12].copy_from_slice(&4u32.to_ne_bytes());
        a[12..16].copy_from_slice(&1u32.to_ne_bytes());
        let fd = bpf(BPF_MAP_CREATE, &mut a)?;
        let mut info = [0u8; 8]; // bpf_map_info: type, id
        let mut a = [0u8; 128];
        a[0..4].copy_from_slice(&(fd.as_raw_fd() as u32).to_ne_bytes());
        a[4..8].copy_from_slice(&8u32.to_ne_bytes());
        a[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
        // SAFETY: `info` is valid for the 8 bytes `info_len` names.
        let r = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_OBJ_GET_INFO_BY_FD,
                a.as_mut_ptr(),
                a.len(),
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        _own = Some(fd);
        u32::from_ne_bytes(info[4..8].try_into().expect("4 bytes"))
    } else {
        id.parse()
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?
    };
    let mut a = [0u8; 128];
    a[0..4].copy_from_slice(&id.to_ne_bytes());
    bpf(BPF_MAP_GET_FD_BY_ID, &mut a).map(drop)
}

/// `BPF_OBJ_GET` of the pin at `path`, opened `rdwr` (no flag), `rdonly`
/// (`BPF_F_RDONLY`) or `wronly` (`BPF_F_WRONLY`).
fn obj_get(path: &str, mode: &str) -> std::io::Result<()> {
    let flags: u32 = match mode {
        "rdwr" => 0,
        "rdonly" => 1 << 3,
        "wronly" => 1 << 4,
        _ => return Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
    };
    let c = CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut a = [0u8; 128];
    a[0..8].copy_from_slice(&(c.as_ptr() as u64).to_ne_bytes());
    a[12..16].copy_from_slice(&flags.to_ne_bytes());
    bpf(BPF_OBJ_GET, &mut a).map(drop)
}

const BPF_OBJ_PIN: libc::c_long = 6;

/// Creates a one-entry array map, pins it under `/sys/fs/bpf` (outside
/// trueroot's pin root) and opens the pin in `mode`: the control for a pin
/// that is not trueroot's. The pin is removed either way.
fn obj_get_own(mode: &str) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut a = [0u8; 128];
    a[0..4].copy_from_slice(&2u32.to_ne_bytes()); // BPF_MAP_TYPE_ARRAY
    a[4..8].copy_from_slice(&4u32.to_ne_bytes());
    a[8..12].copy_from_slice(&4u32.to_ne_bytes());
    a[12..16].copy_from_slice(&1u32.to_ne_bytes());
    let fd = bpf(BPF_MAP_CREATE, &mut a)?;
    let path = format!("/sys/fs/bpf/trueroot-vmtest-own-{}", std::process::id());
    let c = CString::new(path.as_str()).expect("no NUL");
    let mut a = [0u8; 128];
    a[0..8].copy_from_slice(&(c.as_ptr() as u64).to_ne_bytes());
    a[8..12].copy_from_slice(&(fd.as_raw_fd() as u32).to_ne_bytes());
    // SAFETY: `c` outlives the call; the attribute is 128 bytes.
    let r = unsafe { libc::syscall(libc::SYS_bpf, BPF_OBJ_PIN, a.as_mut_ptr(), a.len()) };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let got = obj_get(&path, mode);
    let _ = std::fs::remove_file(&path);
    got
}

/// Walks every program, map or link id as `bpftool prog|map|link list`
/// does: `*_GET_NEXT_ID`, then `*_GET_FD_BY_ID` on each; an id whose get
/// fails with `ENOENT` (gone since the walk saw it) is skipped, any other
/// error ends the walk with that error.
fn bpf_walk(what: &str) -> std::io::Result<()> {
    let (next, get): (libc::c_long, libc::c_long) = match what {
        "prog" => (11, 13),
        "map" => (12, BPF_MAP_GET_FD_BY_ID),
        "link" => (31, 30),
        _ => return Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
    };
    let mut id = 0u32;
    loop {
        let mut a = [0u8; 128];
        a[0..4].copy_from_slice(&id.to_ne_bytes());
        // SAFETY: the attribute is 128 bytes; `*_GET_NEXT_ID` writes
        // `next_id` at offset 4.
        let r = unsafe { libc::syscall(libc::SYS_bpf, next, a.as_mut_ptr(), a.len()) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            return if e.raw_os_error() == Some(libc::ENOENT) {
                Ok(())
            } else {
                Err(e)
            };
        }
        id = u32::from_ne_bytes(a[4..8].try_into().expect("4 bytes"));
        let mut a = [0u8; 128];
        a[0..4].copy_from_slice(&id.to_ne_bytes());
        match bpf(get, &mut a) {
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Opens each program, link or map of `ids` by id and prints one `<id>=ok` or
/// `<id>=<errno>` for each, on one line.
fn bpf_fds_by_id(what: &str, ids: &[String]) -> ExitCode {
    let cmd = match what {
        "prog" => 13,
        "link" => 30,
        "map" => BPF_MAP_GET_FD_BY_ID,
        _ => return usage(),
    };
    let mut out = Vec::new();
    for id in ids {
        let Ok(n) = id.parse::<u32>() else {
            return usage();
        };
        let mut a = [0u8; 128];
        a[0..4].copy_from_slice(&n.to_ne_bytes());
        let got = match bpf(cmd, &mut a) {
            Ok(_) => "ok".to_string(),
            Err(e) => e.raw_os_error().unwrap_or(-1).to_string(),
        };
        out.push(format!("{id}={got}"));
    }
    println!("{}", out.join(" "));
    ExitCode::SUCCESS
}

const BPF_PROG_LOAD: libc::c_long = 5;

/// `BPF_PROG_LOAD` of `r0 = 0; exit` as a kprobe program (type 2: one that
/// can read kernel memory) or a socket filter (type 1: the control, which
/// self-protection does not decide). The fd is closed at once.
///
/// Every type loads two instructions and no name, the shape of a libbpf
/// feature probe (`probe_shaped`; `kprobe-probe` says so by name). The
/// guards: `kprobe-named` has a `prog_name`, `kprobe-16` has 16
/// instructions (`r0 = 0` 15 times, then `exit`).
fn prog_load(ty: &str) -> std::io::Result<()> {
    // `BPF_F_SLEEPABLE`: the verifier takes a syscall program only as one.
    let (ty, flags, n, name): (u32, u32, usize, &[u8]) = match ty {
        "kprobe" | "kprobe-probe" => (2, 0, 2, b""),
        "kprobe-named" => (2, 0, 2, b"trueroot_vmt"),
        "kprobe-16" => (2, 0, 16, b""),
        "socket" => (1, 0, 2, b""),
        "sched_cls" => (3, 0, 2, b""),
        "xdp" => (6, 0, 2, b""),
        "cgroup_skb" => (8, 0, 2, b""),
        "cgroup_device" => (15, 0, 2, b""),
        "syscall" => (31, 1 << 4, 2, b""),
        _ => return Err(std::io::Error::from_raw_os_error(libc::EINVAL)),
    };
    // mov64 r0, 0 (n - 1 times); exit
    let mut insns = [0x0000_0000_0000_00b7_u64; 16];
    insns[n - 1] = 0x0000_0000_0000_0095;
    let license = c"GPL";
    let mut a = [0u8; 128];
    a[0..4].copy_from_slice(&ty.to_ne_bytes());
    a[4..8].copy_from_slice(&(n as u32).to_ne_bytes());
    a[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
    a[16..24].copy_from_slice(&(license.as_ptr() as u64).to_ne_bytes());
    a[44..48].copy_from_slice(&flags.to_ne_bytes());
    // `prog_name`: 16 bytes, NUL-terminated.
    a[48..48 + name.len()].copy_from_slice(name);
    bpf(BPF_PROG_LOAD, &mut a).map(drop)
}

/// Opens `path` read-only `n` times from this one process, then, after
/// `pause_s` seconds (none when 0), once more: the self-protection
/// collapse's repeats and the first record after its window. The result
/// is the last open's.
fn open_repeat(path: &str, n: u32, pause_s: u64) -> std::io::Result<()> {
    let mut last = Ok(());
    for _ in 0..n {
        last = std::fs::File::open(path).map(drop);
    }
    if pause_s > 0 {
        std::thread::sleep(std::time::Duration::from_secs(pause_s));
        last = std::fs::File::open(path).map(drop);
    }
    last
}

/// `ok` when the kernel read the bytes and refused them as a module
/// (`ENOEXEC`): nothing refused the load before the content was read.
fn not_a_module(r: libc::c_long) -> std::io::Result<()> {
    let e = std::io::Error::last_os_error();
    match (r, e.raw_os_error()) {
        (0, _) => Ok(()),
        (_, Some(libc::ENOEXEC)) => Ok(()),
        _ => Err(e),
    }
}

/// `finit_module` of the file at `path` (not a module).
fn finit_module(path: &str) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let f = std::fs::File::open(path)?;
    // SAFETY: a valid fd and a NUL-terminated empty parameter string.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
    not_a_module(r)
}

/// `finit_module(MODULE_INIT_COMPRESSED_FILE)` of the file at `path`: from
/// 6.19 the kernel reads it as `READING_MODULE_COMPRESSED` (7), before 6.19
/// as `READING_MODULE`. The bytes are junk, so past the read the kernel
/// fails with some errno; only `EPERM` (the LSM's answer) is reported as
/// itself, every other result as `ok`.
fn finit_module_compressed(path: &str) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    const MODULE_INIT_COMPRESSED_FILE: libc::c_long = 4;
    let f = std::fs::File::open(path)?;
    // SAFETY: a valid fd and a NUL-terminated empty parameter string.
    let r = unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            f.as_raw_fd(),
            c"".as_ptr(),
            MODULE_INIT_COMPRESSED_FILE,
        )
    };
    let e = std::io::Error::last_os_error();
    match (r, e.raw_os_error()) {
        (0, _) => Ok(()),
        (_, Some(libc::EPERM)) => Err(e),
        _ => Ok(()),
    }
}

/// `init_module` of 128 zero bytes: longer than an ELF header, so the
/// kernel gets as far as the `kernel_load_data` hook before refusing it.
fn init_module() -> std::io::Result<()> {
    let buf = [0u8; 128];
    // SAFETY: `buf` is valid for its length; the parameter string is
    // NUL-terminated.
    let r = unsafe { libc::syscall(libc::SYS_init_module, buf.as_ptr(), buf.len(), c"".as_ptr()) };
    not_a_module(r)
}

/// `kexec_file_load(2)` of `path`, which must not be a kernel: the kernel
/// reads the file (where the LSM decides) and then refuses it (`ENOEXEC`)
/// before it builds an image, so nothing is loaded and nothing can boot.
fn kexec_not_an_image(path: &str) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    const KEXEC_FILE_NO_INITRAMFS: libc::c_long = 4;
    // `libc` leaves this one out for aarch64 musl.
    #[cfg(target_arch = "aarch64")]
    const SYS_KEXEC_FILE_LOAD: libc::c_long = 294;
    #[cfg(not(target_arch = "aarch64"))]
    const SYS_KEXEC_FILE_LOAD: libc::c_long = libc::SYS_kexec_file_load;
    let f = std::fs::File::open(path)?;
    // SAFETY: a valid fd, no initramfs and an empty command line.
    let r = unsafe {
        libc::syscall(
            SYS_KEXEC_FILE_LOAD,
            f.as_raw_fd(),
            -1,
            0usize,
            std::ptr::null::<libc::c_char>(),
            KEXEC_FILE_NO_INITRAMFS,
        )
    };
    not_a_module(r)
}

/// `ok` when the kernel refused the call itself, after the LSM hook ran,
/// with one of `after`: nothing refused it before the kernel's own checks,
/// and nothing changed.
fn refused_after_hook(r: libc::c_long, after: &[i32]) -> std::io::Result<()> {
    let e = std::io::Error::last_os_error();
    match (r, e.raw_os_error()) {
        (0, _) => Ok(()),
        (_, Some(n)) if after.contains(&n) => Ok(()),
        _ => Err(e),
    }
}

/// `umount2(path, MNT_EXPIRE)`, which only marks an idle mount (`EAGAIN`)
/// or finds it busy (`EBUSY`) on the first call; `security_sb_umount` runs
/// before either. An open and close of `path` first clears any mark left
/// by an earlier call (`mntput`), so this call cannot be the second one,
/// which unmounts.
fn umount_expire(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    drop(
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(path)?,
    );
    let c = CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: a NUL-terminated path that outlives the call.
    let r = unsafe { libc::umount2(c.as_ptr(), libc::MNT_EXPIRE) };
    refused_after_hook(r.into(), &[libc::EAGAIN, libc::EBUSY])
}

/// `move_mount(2)` of the mount at `from` to `to`, a directory inside it:
/// the kernel refuses a mount moved under itself (`ELOOP`), or one whose
/// parent is shared (`EINVAL`), after `security_move_mount` runs.
fn move_mount_under(from: &str, to: &str) -> std::io::Result<()> {
    let bad = |_| std::io::Error::from_raw_os_error(libc::EINVAL);
    let (f, t) = (
        CString::new(from).map_err(bad)?,
        CString::new(to).map_err(bad)?,
    );
    // SAFETY: NUL-terminated paths that outlive the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            libc::AT_FDCWD,
            f.as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            0,
        )
    };
    refused_after_hook(r, &[libc::ELOOP, libc::EINVAL])
}

/// `mount(2)` with `MS_MOVE` of a source that does not exist onto `path`:
/// `security_sb_mount` sees the target, then the source lookup fails
/// (`ENOENT`).
fn mount_move_onto(path: &str) -> std::io::Result<()> {
    let t = CString::new(path).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: NUL-terminated strings that outlive the call; no data.
    let r = unsafe {
        libc::mount(
            c"/var/tmp/trueroot-sp-no-such-mount".as_ptr(),
            t.as_ptr(),
            std::ptr::null(),
            libc::MS_MOVE,
            std::ptr::null(),
        )
    };
    refused_after_hook(r.into(), &[libc::ENOENT])
}

/// Starts `cmd` as pid `pid`: writes `pid - 1` to `ns_last_pid` and forks,
/// up to 20 times, until the child gets `pid`. The child detaches from the
/// caller's stdio (so a caller waiting for EOF does not wait for it) and
/// execs `cmd`; this process prints `ok <pid>` and exits 0 without waiting.
/// Exits 1 when the pid is never obtained.
fn pid_at(pid: &str, cmd: &str, rest: &[String]) -> ExitCode {
    let Ok(want) = pid.parse::<libc::pid_t>() else {
        return usage();
    };
    for _ in 0..20 {
        if let Err(e) = std::fs::write("/proc/sys/kernel/ns_last_pid", format!("{}", want - 1)) {
            eprintln!("pid-at: writing ns_last_pid: {e}");
            return ExitCode::from(1);
        }
        // SAFETY: the child only checks its pid, redirects stdio and execs
        // (or exits): no allocation-dependent state is touched after fork.
        let got = unsafe { libc::fork() };
        if got < 0 {
            eprintln!("pid-at: fork: {}", std::io::Error::last_os_error());
            return ExitCode::from(1);
        }
        if got == 0 {
            // SAFETY: getpid has no arguments.
            if unsafe { libc::getpid() } != want {
                // SAFETY: exit without running this process's handlers.
                unsafe { libc::_exit(1) };
            }
            let err = Command::new(cmd)
                .args(rest)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .exec();
            eprintln!("pid-at: exec {cmd}: {err}");
            // SAFETY: as above.
            unsafe { libc::_exit(127) };
        }
        if got == want {
            println!("ok {want}");
            return ExitCode::SUCCESS;
        }
        let mut st = 0;
        // SAFETY: reaps the child just forked.
        unsafe { libc::waitpid(got, &mut st, 0) };
    }
    eprintln!("pid-at: never got pid {want}");
    ExitCode::from(1)
}

/// One filesystem system call on `a` (and `b`), so a scenario can tell which
/// call a hook refused and with what errno: the exit code is the errno, 0
/// for success, 255 for an unknown `op`.
fn fsop(op: &str, a: &str, b: Option<&str>) -> ExitCode {
    use std::ffi::CString;
    use std::fs::{self, OpenOptions};
    use std::io;
    use std::os::unix::fs::PermissionsExt;

    let c = |s: &str| CString::new(s).expect("no NUL in a path");
    let os = |r: libc::c_long| {
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    let b = b.unwrap_or_default();
    let done = match op {
        "read" => fs::File::open(a).map(drop),
        // Open and read to the end; a read of nothing is ENODATA, so a
        // check made at read time (and not at open) shows.
        "cat" => fs::read(a).and_then(|b| {
            if b.is_empty() {
                Err(io::Error::from_raw_os_error(libc::ENODATA))
            } else {
                Ok(())
            }
        }),
        "write_open" => OpenOptions::new().write(true).open(a).map(drop),
        "create" => OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(a)
            .map(drop),
        // SAFETY (this and the three below): NUL-terminated strings that
        // outlive the call.
        // A create that never asks for write access, so only the create
        // hook can refuse it.
        "create_ro" => os(unsafe {
            let fd = libc::open(
                c(a).as_ptr(),
                libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            );
            if fd >= 0 { libc::close(fd) } else { fd }
        }
        .into()),
        "truncate" => os(unsafe { libc::truncate(c(a).as_ptr(), 0) }.into()),
        "chmod" => fs::set_permissions(a, fs::Permissions::from_mode(0o600)),
        "mkdir" => fs::create_dir(a),
        "symlink" => std::os::unix::fs::symlink("/etc/passwd", a),
        "link" => fs::hard_link(a, b),
        "rename" => fs::rename(a, b),
        "exchange" => os(unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                c(a).as_ptr(),
                libc::AT_FDCWD,
                c(b).as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        }),
        "unlink" => fs::remove_file(a),
        "rmdir" => fs::remove_dir(a),
        "setxattr" => os(unsafe {
            libc::setxattr(
                c(a).as_ptr(),
                c"user.trueroot".as_ptr(),
                c"1".as_ptr().cast(),
                1,
                0,
            )
        }
        .into()),
        _ => {
            eprintln!("trueroot-vmtest: unknown fsop {op:?}");
            return ExitCode::from(255);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trueroot-vmtest: fsop {op} {a} {b}: {e}");
            ExitCode::from(
                e.raw_os_error()
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(254),
            )
        }
    }
}

/// The flags after `run <scenario> --distro <leg>`: `--shard K/N` (default
/// `1/1`) and `--modules a,b`, each at most once, in either order. `None`
/// for anything else, including an empty `--modules`.
fn parse_run_flags(rest: &[String]) -> Option<(String, Option<Vec<String>>)> {
    let (mut shard, mut modules) = (None, None);
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let value = it.next()?;
        match flag.as_str() {
            "--shard" if shard.is_none() => shard = Some(value.clone()),
            "--modules" if modules.is_none() && !value.is_empty() => {
                modules = Some(value.split(',').map(str::to_owned).collect());
            }
            _ => return None,
        }
    }
    Some((shard.unwrap_or_else(|| "1/1".to_owned()), modules))
}

/// `--shard queue`, and the same with placeholders ([`hold`]).
const QUEUE: &str = "queue";
const QUEUE_HELD: &str = "queue-held";

/// The host's answers: stdin, read through a descriptor that no child
/// inherits. Descriptor 0 becomes a pipe at its end, which is what the
/// scenarios and all they start find there without a queue.
fn answers() -> anyhow::Result<BufReader<File>> {
    use std::os::fd::AsRawFd;
    let stdin = std::io::stdin().as_fd().try_clone_to_owned()?;
    let (end, _) = std::io::pipe()?;
    // SAFETY: dup2 on two descriptors that are open; nothing has read stdin.
    if unsafe { libc::dup2(end.as_raw_fd(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(BufReader::new(File::from(stdin)))
}

fn run_scenarios(
    scenario: &str,
    distro: &str,
    shard: &str,
    modules: Option<&[String]>,
) -> ExitCode {
    let ctx = Ctx::new(distro);
    let t0 = std::time::Instant::now();
    let modules: Option<Vec<&str>> = modules.map(|m| m.iter().map(String::as_str).collect());
    let (groups, modules) = (scenarios::by_module(), modules.as_deref());
    let (out, clock) = (&mut std::io::stdout(), &mut || t0.elapsed());
    let failed = if [QUEUE, QUEUE_HELD].contains(&shard) && scenario == "all" {
        let mut hold = |out: &mut dyn std::io::Write| hold::hold(out);
        let hold: Option<scenarios::Hold> = (shard == QUEUE_HELD).then_some(&mut hold);
        answers().and_then(|mut a| {
            scenarios::run_queue(&groups, modules, hold, &ctx, out, &mut a, clock)
        })
    } else {
        shard
            .parse()
            .and_then(|s| scenarios::run_shard(&groups, scenario, s, modules, &ctx, out, clock))
    };
    match failed {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("trueroot-vmtest: {e:#}");
            ExitCode::from(2)
        }
    }
}

/// Exits 0 once the ECS log holds an exec of `name` tagged `tag` (e.g.
/// `AGENT`); exits 1 after [`EXPECT_TAG_TIMEOUT`], listing the execs of
/// `name` it saw. The nixosTest's `nixos_switch_refreshes_catalogue` uses it.
fn expect_tag(name: &str, tag: &str) -> ExitCode {
    let tag: Tag = match serde_json::from_value(serde_json::Value::String(tag.to_owned())) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("trueroot-vmtest: unknown tag {tag:?}: {e}");
            return ExitCode::from(2);
        }
    };
    match Ctx::new(NIXOS).expect_tag(name, tag, EXPECT_TAG_TIMEOUT) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trueroot-vmtest: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Execs `path` from a thread other than the group leader.
fn thread_exec(path: &str, rest: &[String]) -> ExitCode {
    let argv: Vec<CString> = std::iter::once(path)
        .chain(rest.iter().map(String::as_str))
        .map(|a| CString::new(a).expect("argv has no NUL"))
        .collect();
    let t = std::thread::spawn(move || {
        let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        // SAFETY: `ptrs` is a NULL-terminated array of pointers into
        // `argv`, which outlives the call; execv only returns on failure.
        unsafe { libc::execv(ptrs[0], ptrs.as_ptr()) };
        std::io::Error::last_os_error()
    });
    match t.join() {
        Ok(e) => eprintln!("trueroot-vmtest: execv {path}: {e}"),
        Err(_) => eprintln!("trueroot-vmtest: exec thread panicked"),
    }
    ExitCode::from(127)
}

/// `execve(path, argv)` with exactly `argv` (which may be empty, so the new
/// image's `argv[0]` is not the path). Only returns when the exec fails: it
/// prints `exec-argv: <errno name>` and exits with the errno, so a scenario
/// can tell `EPERM` (the launch guard) from any other failure.
fn exec_argv(path: &str, argv: &[String]) -> ExitCode {
    let c = |a: &str| CString::new(a).expect("argv has no NUL");
    let path = c(path);
    let argv: Vec<CString> = argv.iter().map(|a| c(a)).collect();
    let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe extern "C" {
        static environ: *const *const libc::c_char;
    }
    // SAFETY: `ptrs` is NULL-terminated and points into `argv`, which
    // outlives the call; `environ` is the process environment.
    unsafe { libc::execve(path.as_ptr(), ptrs.as_ptr(), environ) };
    let e = std::io::Error::last_os_error();
    let errno = e.raw_os_error().unwrap_or(255);
    let name = match errno {
        libc::EPERM => "EPERM",
        libc::EACCES => "EACCES",
        libc::ENOENT => "ENOENT",
        libc::E2BIG => "E2BIG",
        libc::EFAULT => "EFAULT",
        libc::EINVAL => "EINVAL",
        _ => "other",
    };
    println!("exec-argv: {name} ({e})");
    ExitCode::from(u8::try_from(errno).unwrap_or(255))
}

/// Runs `cmd` as a child subreaper and reaps everything reparented to it.
fn subreaper(cmd: &str, rest: &[String]) -> ExitCode {
    // SAFETY: prctl(PR_SET_CHILD_SUBREAPER, 1) has no memory arguments.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        eprintln!(
            "trueroot-vmtest: PR_SET_CHILD_SUBREAPER: {}",
            std::io::Error::last_os_error()
        );
        return ExitCode::from(127);
    }
    let code = match Command::new(cmd).args(rest).status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(e) => {
            eprintln!("trueroot-vmtest: running {cmd}: {e}");
            return ExitCode::from(127);
        }
    };
    // Reap orphans until none are left (ECHILD).
    loop {
        // SAFETY: waitpid with a null status pointer is allowed.
        let r = unsafe { libc::waitpid(-1, std::ptr::null_mut(), 0) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
    }
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// Runs `cmd` with a fresh pty as its controlling terminal and stdio,
/// draining the pty until the child exits.
fn pty(cmd: &str, rest: &[String]) -> ExitCode {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes two fds; the name, termios and winsize
    // pointers may be null.
    let r = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if r != 0 {
        eprintln!(
            "trueroot-vmtest: openpty: {}",
            std::io::Error::last_os_error()
        );
        return ExitCode::from(127);
    }
    // SAFETY: openpty returned two fresh fds that we now own.
    let (master, slave) = unsafe { (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    let stdio = |fd: &OwnedFd| fd.try_clone().map(Stdio::from);
    let (Ok(i), Ok(o), Ok(e)) = (stdio(&slave), stdio(&slave), stdio(&slave)) else {
        eprintln!("trueroot-vmtest: dup of the pty slave failed");
        return ExitCode::from(127);
    };
    let mut c = Command::new(cmd);
    c.args(rest).stdin(i).stdout(o).stderr(e);
    // SAFETY: setsid and ioctl are async-signal-safe; fd 0 is the slave.
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = match c.spawn() {
        Ok(ch) => ch,
        Err(e) => {
            eprintln!("trueroot-vmtest: running {cmd}: {e}");
            return ExitCode::from(127);
        }
    };
    drop(c);
    drop(slave);
    // Drain until the last slave fd closes (EIO), so output never blocks.
    let mut master = master;
    let mut buf = [0u8; 4096];
    while matches!(master.read(&mut buf), Ok(n) if n > 0) {}
    match child.wait() {
        Ok(st) => ExitCode::from(u8::try_from(st.code().unwrap_or(1)).unwrap_or(1)),
        Err(e) => {
            eprintln!("trueroot-vmtest: waiting for {cmd}: {e}");
            ExitCode::from(127)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_run_flags;

    fn flags(v: &[&str]) -> Option<(String, Option<Vec<String>>)> {
        parse_run_flags(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn run_flags_default_to_the_whole_run() {
        assert_eq!(flags(&[]), Some(("1/1".into(), None)));
    }

    #[test]
    fn shard_and_modules_come_in_either_order() {
        let want = Some((
            "2/3".to_owned(),
            Some(vec!["fim".to_owned(), "av".to_owned()]),
        ));
        assert_eq!(flags(&["--shard", "2/3", "--modules", "fim,av"]), want);
        assert_eq!(flags(&["--modules", "fim,av", "--shard", "2/3"]), want);
    }

    #[test]
    fn repeated_missing_or_empty_flags_are_usage_errors() {
        for bad in [
            &["--shard"][..],
            &["--modules"],
            &["--modules", ""],
            &["--shard", "1/2", "--shard", "2/2"],
            &["--modules", "a", "--modules", "b"],
            &["--bogus", "x"],
        ] {
            assert_eq!(flags(bad), None, "{bad:?}");
        }
    }
}
