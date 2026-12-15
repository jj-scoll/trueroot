//! S4: does closing the controlling terminal of a SIGSTOPped session
//! continue its members, and does `lsm/task_kill` see that signal?
//!
//! `lsm/task_kill` and `tp_btf/signal_generate` both log every signal sent
//! to a member, so a signal in the tracepoint log that is missing from the
//! LSM log is one the LSM hook was never asked about.

use std::ffi::CStr;
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use aya::Ebpf;
use aya::maps::{HashMap, RingBuf};
use aya::programs::{BtfTracePoint, Lsm};

use crate::{banner, load, pipe, read_all, stat_fields, state, verdict, write_fd};

fn sig_name(s: u32) -> String {
    match s as i32 {
        libc::SIGHUP => "SIGHUP".into(),
        libc::SIGKILL => "SIGKILL".into(),
        libc::SIGCONT => "SIGCONT".into(),
        libc::SIGSTOP => "SIGSTOP".into(),
        libc::SIGCHLD => "SIGCHLD".into(),
        n => format!("signal {n}"),
    }
}

/// Never returns: the member's whole life.
fn park(ignore_hup: bool) -> ! {
    // SAFETY: plain signal disposition and pause.
    unsafe {
        libc::signal(
            libc::SIGHUP,
            if ignore_hup {
                libc::SIG_IGN
            } else {
                libc::SIG_DFL
            },
        );
        loop {
            libc::pause();
        }
    }
}

/// A session leader with `slave` as its controlling terminal (or none),
/// plus four members. Returns `(label, pid)` with the leader first.
fn spawn_session(
    master: Option<i32>,
    slave: Option<&CStr>,
    leader_ignores_hup: bool,
) -> Result<Vec<(String, i32)>> {
    let (r, w) = pipe()?;
    // SAFETY: the runner is single-threaded.
    let leader = unsafe { libc::fork() };
    if leader < 0 {
        bail!("fork: {}", std::io::Error::last_os_error());
    }
    if leader == 0 {
        let mut pids = String::new();
        // SAFETY: session and terminal setup in the fresh child.
        unsafe {
            libc::close(r);
            if let Some(m) = master {
                libc::close(m);
            }
            libc::setsid();
            if let Some(s) = slave {
                let fd = libc::open(s.as_ptr(), libc::O_RDWR);
                libc::ioctl(fd, libc::TIOCSCTTY, 0);
            }
            // (ignore SIGHUP, own process group)
            for (ign, own) in [(false, false), (true, false), (false, true), (true, true)] {
                let p = libc::fork();
                if p == 0 {
                    libc::close(w);
                    if own {
                        libc::setpgid(0, 0);
                    }
                    park(ign);
                }
                pids.push_str(&format!("{p} "));
            }
        }
        write_fd(w, &pids);
        // SAFETY: our write end.
        unsafe { libc::close(w) };
        park(leader_ignores_hup);
    }
    // SAFETY: the child's end.
    unsafe { libc::close(w) };
    let pids: Vec<i32> = read_all(r)
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect();
    if pids.len() != 4 {
        bail!("leader reported {} members", pids.len());
    }
    let hup = |ign: bool| {
        if ign {
            "SIGHUP ignored"
        } else {
            "SIGHUP default"
        }
    };
    Ok(vec![
        (format!("leader ({})", hup(leader_ignores_hup)), leader),
        (format!("member, leader's pgrp ({})", hup(false)), pids[0]),
        (format!("member, leader's pgrp ({})", hup(true)), pids[1]),
        (format!("member, own pgrp ({})", hup(false)), pids[2]),
        (format!("member, own pgrp ({})", hup(true)), pids[3]),
    ])
}

fn describe(c: char) -> &'static str {
    match c {
        'T' => "STOPPED",
        'S' | 'R' => "RUNNING (continued)",
        'Z' | '-' => "DEAD",
        _ => "?",
    }
}

fn snapshot(label: &str, tree: &[(String, i32)]) {
    println!("    {label}:");
    for (name, pid) in tree {
        let f = stat_fields(*pid).unwrap_or_default();
        let g = |i: usize| f.get(i).cloned().unwrap_or_else(|| "-".into());
        let st = state(*pid);
        println!(
            "      pid {pid} state {st} {:<19} pgrp {} sid {} tty_nr {}  {name}",
            describe(st),
            g(2),
            g(3),
            g(4)
        );
    }
}

pub(crate) fn drain(bpf: &mut Ebpf, label: &str) -> Result<()> {
    let mut rb = RingBuf::try_from(bpf.map_mut("S4_LOG").context("S4_LOG")?)?;
    let mut lines = Vec::new();
    while let Some(item) = rb.next() {
        let b: &[u8] = &item;
        let u = |o: usize| u32::from_ne_bytes(b[o..o + 4].try_into().expect("4 bytes"));
        let src = if u(0) == 1 {
            "lsm/task_kill      "
        } else {
            "tp/signal_generate "
        };
        let info = match u(20) {
            0 => "SEND_SIG_NOINFO".to_owned(),
            1 => "SEND_SIG_PRIV (kernel)".to_owned(),
            _ => format!("siginfo si_code={:#x}", u(24)),
        };
        lines.push(format!(
            "      {src} {:<8} -> pid {} (tgid {}), current tgid {}, {info}",
            sig_name(u(4)),
            u(8),
            u(12),
            u(16)
        ));
    }
    println!("    signals to members during {label}: {}", lines.len());
    for l in lines {
        println!("{l}");
    }
    Ok(())
}

fn set_targets(bpf: &mut Ebpf, tree: &[(String, i32)], on: bool) -> Result<()> {
    let mut t: HashMap<_, u32, u32> =
        HashMap::try_from(bpf.map_mut("S4_TARGETS").context("S4_TARGETS")?)?;
    for (_, pid) in tree {
        if on {
            t.insert(&(*pid as u32), &1, 0)?;
        } else {
            let _ = t.remove(&(*pid as u32));
        }
    }
    Ok(())
}

fn stop_all(tree: &[(String, i32)]) {
    for (_, pid) in tree {
        // SAFETY: signalling our own descendants.
        unsafe { libc::kill(*pid, libc::SIGSTOP) };
    }
    sleep(Duration::from_millis(500));
}

fn reap(bpf: &mut Ebpf, tree: &[(String, i32)]) -> Result<()> {
    set_targets(bpf, tree, false)?;
    for (_, pid) in tree {
        // SAFETY: signalling our own descendants; reaping our own child.
        unsafe {
            libc::kill(*pid, libc::SIGKILL);
            libc::waitpid(*pid, std::ptr::null_mut(), libc::WNOHANG);
        }
    }
    sleep(Duration::from_millis(200));
    // SAFETY: reap the leader if it only died now.
    unsafe { libc::waitpid(tree[0].1, std::ptr::null_mut(), libc::WNOHANG) };
    drain(bpf, "cleanup (discarded)").map(|_| ())
}

fn tty_case(bpf: &mut Ebpf, leader_ignores_hup: bool) -> Result<()> {
    println!(
        "--- controlling-terminal hangup, session leader {} SIGHUP",
        if leader_ignores_hup {
            "ignores"
        } else {
            "does not ignore"
        }
    );
    // SAFETY: standard pty setup; every result is checked or printed.
    let (master, slave) = unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if m < 0 || libc::grantpt(m) != 0 || libc::unlockpt(m) != 0 {
            bail!("pty setup: {}", std::io::Error::last_os_error());
        }
        let mut name = [0 as libc::c_char; 64];
        if libc::ptsname_r(m, name.as_mut_ptr(), name.len()) != 0 {
            bail!("ptsname_r: {}", std::io::Error::last_os_error());
        }
        (m, CStr::from_ptr(name.as_ptr()).to_owned())
    };
    println!("    pty slave {slave:?}");
    let tree = spawn_session(Some(master), Some(slave.as_c_str()), leader_ignores_hup)?;
    sleep(Duration::from_millis(500));
    set_targets(bpf, &tree, true)?;
    snapshot("before", &tree);
    stop_all(&tree);
    snapshot(
        "after SIGSTOP to every member (kill(2) from the runner)",
        &tree,
    );
    drain(bpf, "the SIGSTOP phase")?;
    // SAFETY: closing the only master fd hangs the terminal up.
    unsafe { libc::close(master) };
    sleep(Duration::from_millis(1500));
    snapshot("1.5 s after the pty master was closed", &tree);
    drain(bpf, "the hangup")?;
    reap(bpf, &tree)
}

fn orphan_case(bpf: &mut Ebpf) -> Result<()> {
    println!("--- no terminal: SIGKILL the stopped parent of stopped process groups");
    let tree = spawn_session(None, None, false)?;
    sleep(Duration::from_millis(500));
    set_targets(bpf, &tree, true)?;
    stop_all(&tree);
    snapshot("after SIGSTOP to every member", &tree);
    drain(bpf, "the SIGSTOP phase")?;
    // SAFETY: signalling our own child.
    unsafe { libc::kill(tree[0].1, libc::SIGKILL) };
    sleep(Duration::from_millis(1500));
    snapshot("1.5 s after SIGKILL to the leader only", &tree);
    drain(bpf, "the leader's death")?;
    reap(bpf, &tree)
}

pub fn run() -> Result<()> {
    banner("S4: terminal hangup against a SIGSTOPped session");
    let btf = aya::Btf::from_sys_fs()?;
    let mut bpf = load(&[])?;
    let lsm: &mut Lsm = bpf
        .program_mut("w5_task_kill")
        .context("program")?
        .try_into()?;
    let lsm_ok = verdict("w5_task_kill (lsm/task_kill)", lsm.load("task_kill", &btf));
    if lsm_ok {
        match lsm.attach() {
            Ok(_) => println!("  attach w5_task_kill: OK"),
            Err(e) => println!("  attach w5_task_kill: FAILED: {e:#}"),
        }
    }
    let tp: &mut BtfTracePoint = bpf
        .program_mut("w5_sig_gen")
        .context("program")?
        .try_into()?;
    if verdict(
        "w5_sig_gen (tp_btf/signal_generate)",
        tp.load("signal_generate", &btf),
    ) {
        match tp.attach() {
            Ok(_) => println!("  attach w5_sig_gen: OK"),
            Err(e) => println!("  attach w5_sig_gen: FAILED: {e:#}"),
        }
    }
    tty_case(&mut bpf, false)?;
    tty_case(&mut bpf, true)?;
    orphan_case(&mut bpf)
}
