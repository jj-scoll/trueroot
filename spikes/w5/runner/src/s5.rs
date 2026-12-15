//! S5: the cgroup v2 freezer (`cgroup.freeze`) as the freeze mechanism.
//!
//! Every member bumps a counter in shared memory each few milliseconds, so
//! "did it run" is a counter delta, not a guess from the state letter. The
//! S4 signal log (`lsm/task_kill` + `tp_btf/signal_generate`) is attached.
//!
//! The session leader stands in for a login shell: a session leader with a
//! pty as controlling terminal. It is not a real shell.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use aya::Ebpf;
use aya::maps::HashMap;
use aya::programs::{BtfTracePoint, Lsm};

use crate::s4::drain;
use crate::{banner, errno, load, pipe, read_all, stat_fields, state, verdict, write_fd};

const SLOTS: usize = 64;
static COUNTERS: AtomicPtr<AtomicU64> = AtomicPtr::new(std::ptr::null_mut());

fn slot(i: usize) -> &'static AtomicU64 {
    // SAFETY: COUNTERS points at SLOTS shared, zero-initialised u64s for the
    // life of the process and of every child forked after `init_counters`.
    unsafe { &*COUNTERS.load(Ordering::Relaxed).add(i) }
}

fn init_counters() -> Result<()> {
    // SAFETY: anonymous shared mapping; the result is checked.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            SLOTS * 8,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        bail!("mmap: {}", std::io::Error::last_os_error());
    }
    COUNTERS.store(p.cast(), Ordering::Relaxed);
    Ok(())
}

fn nap(ms: u64) {
    let ts = libc::timespec {
        tv_sec: (ms / 1000) as _,
        tv_nsec: ((ms % 1000) * 1_000_000) as _,
    };
    // SAFETY: plain nanosleep; an interrupted sleep is fine.
    unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
}

/// Slot counting runs of the SIGUSR1 handler, over all members.
const HANDLER_SLOT: usize = 20;

extern "C" fn on_usr1(_: libc::c_int) {
    slot(HANDLER_SLOT).fetch_add(1, Ordering::Relaxed);
}

/// Sets the member's SIGHUP disposition and gives it a SIGUSR1 handler.
fn hup(ignore: bool) {
    // SAFETY: plain signal dispositions; the handler only bumps an atomic.
    unsafe {
        libc::signal(
            libc::SIGUSR1,
            on_usr1 as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            if ignore { libc::SIG_IGN } else { libc::SIG_DFL },
        )
    };
}

/// A member's whole life: bump a counter every 5 ms.
fn work(i: usize) -> ! {
    loop {
        slot(i).fetch_add(1, Ordering::Relaxed);
        nap(5);
    }
}

struct Member {
    label: String,
    pid: i32,
    slots: Vec<usize>,
}

/// Slots: 0 leader, 1..=4 the S4 members, 5..=7 the three threads of the
/// multi-threaded member, 8 the member blocked in `read(2)` on `rd`.
fn spawn_session(
    tty: Option<(i32, &CStr)>,
    leader_ignores_hup: bool,
    uid: Option<u32>,
    rd: i32,
) -> Result<Vec<Member>> {
    for i in 0..SLOTS {
        slot(i).store(0, Ordering::Relaxed);
    }
    let (r, w) = pipe()?;
    // SAFETY: the runner is single-threaded.
    let leader = unsafe { libc::fork() };
    if leader < 0 {
        bail!("fork: {}", std::io::Error::last_os_error());
    }
    if leader == 0 {
        let mut pids = String::new();
        // SAFETY: session, terminal and identity setup in the fresh child.
        unsafe {
            libc::close(r);
            libc::setsid();
            if let Some((master, slave)) = tty {
                libc::close(master);
                let fd = libc::open(slave.as_ptr(), libc::O_RDWR);
                libc::ioctl(fd, libc::TIOCSCTTY, 0);
            }
            if let Some(u) = uid {
                libc::setgroups(0, std::ptr::null());
                libc::setgid(u);
                libc::setuid(u);
            }
            // (ignore SIGHUP, own process group, kind)
            for (n, (ign, own)) in [(false, false), (true, false), (false, true), (true, true)]
                .into_iter()
                .enumerate()
            {
                let p = libc::fork();
                if p == 0 {
                    libc::close(w);
                    if own {
                        libc::setpgid(0, 0);
                    }
                    hup(ign);
                    work(n + 1);
                }
                pids.push_str(&format!("{p} "));
            }
            let p = libc::fork();
            if p == 0 {
                libc::close(w);
                hup(true);
                std::thread::spawn(|| work(6));
                std::thread::spawn(|| work(7));
                work(5);
            }
            pids.push_str(&format!("{p} "));
            let p = libc::fork();
            if p == 0 {
                libc::close(w);
                hup(true);
                let mut b = [0u8; 1];
                loop {
                    if libc::read(rd, b.as_mut_ptr().cast(), 1) == 1 {
                        slot(8).fetch_add(1, Ordering::Relaxed);
                    } else {
                        nap(10);
                    }
                }
            }
            pids.push_str(&format!("{p} "));
        }
        write_fd(w, &pids);
        // SAFETY: our write end.
        unsafe { libc::close(w) };
        hup(leader_ignores_hup);
        work(0);
    }
    // SAFETY: the child's end.
    unsafe { libc::close(w) };
    let pids: Vec<i32> = read_all(r)
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect();
    if pids.len() != 6 {
        bail!("leader reported {} members", pids.len());
    }
    let h = |ign: bool| {
        if ign {
            "SIGHUP ignored"
        } else {
            "SIGHUP default"
        }
    };
    let m = |label: String, pid, slots: &[usize]| Member {
        label,
        pid,
        slots: slots.to_vec(),
    };
    Ok(vec![
        m(format!("leader ({})", h(leader_ignores_hup)), leader, &[0]),
        m(
            format!("member, leader's pgrp ({})", h(false)),
            pids[0],
            &[1],
        ),
        m(
            format!("member, leader's pgrp ({})", h(true)),
            pids[1],
            &[2],
        ),
        m(format!("member, own pgrp ({})", h(false)), pids[2], &[3]),
        m(format!("member, own pgrp ({})", h(true)), pids[3], &[4]),
        m(
            "member, 3 threads (SIGHUP ignored)".into(),
            pids[4],
            &[5, 6, 7],
        ),
        m(
            "member, blocked in read(2) (SIGHUP ignored)".into(),
            pids[5],
            &[8],
        ),
    ])
}

fn open_pty() -> Result<(i32, std::ffi::CString)> {
    // SAFETY: standard pty setup; every result is checked.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if m < 0 || libc::grantpt(m) != 0 || libc::unlockpt(m) != 0 {
            bail!("pty setup: {}", std::io::Error::last_os_error());
        }
        let mut name = [0 as libc::c_char; 64];
        if libc::ptsname_r(m, name.as_mut_ptr(), name.len()) != 0 {
            bail!("ptsname_r: {}", std::io::Error::last_os_error());
        }
        Ok((m, CStr::from_ptr(name.as_ptr()).to_owned()))
    }
}

// ---- cgroup helpers ----

fn cg(name: &str) -> String {
    format!("/sys/fs/cgroup/w5s5-{name}")
}

fn cg_new(name: &str) -> Result<String> {
    let p = cg(name);
    let _ = fs::remove_dir(&p);
    fs::create_dir(&p).with_context(|| format!("mkdir {p}"))?;
    Ok(p)
}

fn cg_move(cgroup: &str, pid: i32) -> std::io::Result<()> {
    fs::write(format!("{cgroup}/cgroup.procs"), pid.to_string())
}

fn cg_pids(cgroup: &str, file: &str) -> BTreeSet<i32> {
    fs::read_to_string(format!("{cgroup}/{file}"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .collect()
}

fn cg_events(cgroup: &str) -> String {
    fs::read_to_string(format!("{cgroup}/cgroup.events"))
        .unwrap_or_else(|e| format!("<{e}>"))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Writes `cgroup.freeze` and waits for `cgroup.events` to agree. Returns
/// the time from before the write to the first read that agrees.
fn cg_freeze(cgroup: &str, on: bool) -> Result<Duration> {
    let want = format!("frozen {}", on as u8);
    let t0 = Instant::now();
    fs::write(
        format!("{cgroup}/cgroup.freeze"),
        if on { "1" } else { "0" },
    )
    .with_context(|| format!("writing {cgroup}/cgroup.freeze"))?;
    loop {
        if cg_events(cgroup).contains(&want) {
            return Ok(t0.elapsed());
        }
        if t0.elapsed() > Duration::from_secs(5) {
            bail!("{cgroup}: no '{want}' after 5 s: {}", cg_events(cgroup));
        }
    }
}

fn move_all(cgroup: &str, tree: &[Member]) {
    for m in tree {
        if let Err(e) = cg_move(cgroup, m.pid) {
            println!("    moving pid {} into {cgroup}: {e}", m.pid);
        }
    }
}

/// Thaws, kills and reaps everything in the cgroup, then removes it.
fn cg_destroy(cgroup: &str, leader: Option<i32>) {
    let _ = fs::write(format!("{cgroup}/cgroup.freeze"), "0");
    for _ in 0..50 {
        let pids = cg_pids(cgroup, "cgroup.procs");
        if pids.is_empty() {
            break;
        }
        for p in pids {
            // SAFETY: signalling fixture processes in the spike's own cgroup.
            unsafe { libc::kill(p, libc::SIGKILL) };
        }
        if let Some(l) = leader {
            // SAFETY: reaping our own child.
            unsafe { libc::waitpid(l, std::ptr::null_mut(), libc::WNOHANG) };
        }
        sleep(Duration::from_millis(50));
    }
    if let Some(l) = leader {
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(l, std::ptr::null_mut(), libc::WNOHANG) };
    }
    if let Err(e) = fs::remove_dir(cgroup) {
        println!("    rmdir {cgroup}: {e}");
    }
}

// ---- observation ----

fn count(m: &Member) -> u64 {
    m.slots
        .iter()
        .map(|i| slot(*i).load(Ordering::Relaxed))
        .sum()
}

fn pending(pid: i32) -> String {
    let s = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let get = |k: &str| {
        s.lines()
            .find(|l| l.starts_with(k))
            .and_then(|l| l.split_whitespace().nth(1))
            .map(|v| v.trim_start_matches('0').to_owned())
            .map(|v| if v.is_empty() { "0".into() } else { v })
            .unwrap_or_else(|| "-".into())
    };
    format!("SigPnd {} ShdPnd {}", get("SigPnd:"), get("ShdPnd:"))
}

/// Watches the members for `window` and prints, per member: state letter,
/// counter delta and cpu tick delta over the window, pending signal masks.
fn observe(label: &str, tree: &[Member], window: Duration) {
    let ticks = |pid| {
        stat_fields(pid)
            .map(|f| {
                let g = |i: usize| f.get(i).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                g(11) + g(12)
            })
            .unwrap_or(0)
    };
    let before: Vec<(u64, u64)> = tree.iter().map(|m| (count(m), ticks(m.pid))).collect();
    sleep(window);
    println!("    {label} (window {window:?}):");
    for (m, (c0, t0)) in tree.iter().zip(before) {
        let st = state(m.pid);
        let dc = count(m) - c0;
        let life = match st {
            'Z' | '-' => "DEAD",
            _ if dc > 0 => "RAN",
            _ => "did not run",
        };
        println!(
            "      pid {} state {st} {life:<11} counter +{dc:<4} cpu ticks +{} {}  {}",
            m.pid,
            ticks(m.pid).saturating_sub(t0),
            pending(m.pid),
            m.label
        );
    }
}

fn targets(bpf: &mut Ebpf, tree: &[Member], on: bool) -> Result<()> {
    let mut t: HashMap<_, u32, u32> =
        HashMap::try_from(bpf.map_mut("S4_TARGETS").context("S4_TARGETS")?)?;
    for m in tree {
        if on {
            t.insert(&(m.pid as u32), &1, 0)?;
        } else {
            let _ = t.remove(&(m.pid as u32));
        }
    }
    Ok(())
}

/// A session in a fresh cgroup, frozen. Returns (cgroup, members).
fn frozen_session(
    bpf: &mut Ebpf,
    name: &str,
    tty: Option<(i32, &CStr)>,
    leader_ignores_hup: bool,
    uid: Option<u32>,
    rd: i32,
) -> Result<(String, Vec<Member>)> {
    let tree = spawn_session(tty, leader_ignores_hup, uid, rd)?;
    sleep(Duration::from_millis(300));
    targets(bpf, &tree, true)?;
    let c = cg_new(name)?;
    move_all(&c, &tree);
    let took = cg_freeze(&c, true)?;
    println!(
        "    cgroup {c}: {} procs, {} threads; freeze took {took:?}; cgroup.events: {}",
        cg_pids(&c, "cgroup.procs").len(),
        cg_pids(&c, "cgroup.threads").len(),
        cg_events(&c)
    );
    drain(bpf, "setup and freeze (expected: none)")?;
    Ok((c, tree))
}

fn finish(bpf: &mut Ebpf, c: &str, tree: &[Member]) -> Result<()> {
    targets(bpf, tree, false)?;
    for m in tree {
        // SAFETY: signalling fixture processes (some were moved out of `c`).
        unsafe { libc::kill(m.pid, libc::SIGKILL) };
    }
    cg_destroy(c, Some(tree[0].pid));
    sleep(Duration::from_millis(100));
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(tree[0].pid, std::ptr::null_mut(), libc::WNOHANG) };
    drain(bpf, "cleanup (discarded)")
}

fn summary(v: &mut [Duration]) -> String {
    v.sort();
    format!(
        "min {:?}, median {:?}, max {:?} (n = {})",
        v[0],
        v[v.len() / 2],
        v[v.len() - 1],
        v.len()
    )
}

// ---- cases ----

fn case_basic(bpf: &mut Ebpf, rd: i32, wr: i32) -> Result<()> {
    println!("--- 1. freeze a session with a controlling terminal, then thaw; timing");
    let (master, slave) = open_pty()?;
    let tree = spawn_session(Some((master, &slave)), false, None, rd)?;
    sleep(Duration::from_millis(300));
    targets(bpf, &tree, true)?;
    observe("before the move", &tree, Duration::from_millis(500));
    let c = cg_new("basic")?;
    println!(
        "    leader's cgroup before: {}",
        fs::read_to_string(format!("/proc/{}/cgroup", tree[0].pid))?.trim()
    );
    move_all(&c, &tree);
    println!(
        "    leader's cgroup after the move: {}; cgroup.procs {}, cgroup.threads {}",
        fs::read_to_string(format!("/proc/{}/cgroup", tree[0].pid))?.trim(),
        cg_pids(&c, "cgroup.procs").len(),
        cg_pids(&c, "cgroup.threads").len()
    );
    observe("moved, not frozen", &tree, Duration::from_millis(500));
    let took = cg_freeze(&c, true)?;
    println!(
        "    wrote 1 to cgroup.freeze; cgroup.events: {} after {took:?}",
        cg_events(&c)
    );
    observe("frozen", &tree, Duration::from_millis(1000));
    write_fd(wr, "abc");
    println!("    wrote 3 bytes to the pipe the blocked reader is reading");
    observe(
        "frozen, data waiting in the pipe",
        &tree,
        Duration::from_millis(500),
    );
    println!(
        "    bytes the blocked reader has read, still frozen: {}",
        count(&tree[6])
    );
    let took = cg_freeze(&c, false)?;
    println!(
        "    wrote 0 to cgroup.freeze; cgroup.events: {} after {took:?}",
        cg_events(&c)
    );
    observe("thawed", &tree, Duration::from_millis(500));
    println!(
        "    bytes the blocked reader has read, after the thaw: {}",
        count(&tree[6])
    );
    drain(bpf, "the whole of case 1")?;

    let n = 20;
    let (mut fr, mut th, mut run) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..n {
        fr.push(cg_freeze(&c, true)?);
        sleep(Duration::from_millis(20));
        let base: u64 = tree.iter().map(count).sum();
        let t0 = Instant::now();
        th.push(cg_freeze(&c, false)?);
        while tree.iter().map(count).sum::<u64>() == base && t0.elapsed() < Duration::from_secs(2) {
        }
        run.push(t0.elapsed());
        sleep(Duration::from_millis(20));
    }
    println!(
        "    timing, {} procs / {} threads, {n} freeze+thaw cycles, measured in the runner:",
        cg_pids(&c, "cgroup.procs").len(),
        cg_pids(&c, "cgroup.threads").len()
    );
    println!(
        "      write 1 -> cgroup.events 'frozen 1': {}",
        summary(&mut fr)
    );
    println!(
        "      write 0 -> cgroup.events 'frozen 0': {}",
        summary(&mut th)
    );
    println!(
        "      write 0 -> first member counter moves: {}",
        summary(&mut run)
    );
    // SAFETY: our pty master.
    unsafe { libc::close(master) };
    finish(bpf, &c, &tree)
}

fn case_hangup(bpf: &mut Ebpf, rd: i32, leader_ignores_hup: bool) -> Result<()> {
    println!(
        "--- 2. terminal hangup while frozen, session leader {} SIGHUP",
        if leader_ignores_hup {
            "ignores"
        } else {
            "does not ignore"
        }
    );
    let (master, slave) = open_pty()?;
    let (c, tree) = frozen_session(
        bpf,
        "hup",
        Some((master, &slave)),
        leader_ignores_hup,
        None,
        rd,
    )?;
    // SAFETY: closing the only master fd hangs the terminal up.
    unsafe { libc::close(master) };
    observe(
        "frozen, 1.5 s after the pty master was closed",
        &tree,
        Duration::from_millis(1500),
    );
    println!("    cgroup.events: {}", cg_events(&c));
    drain(bpf, "the hangup, still frozen")?;
    cg_freeze(&c, false)?;
    observe("1 s after the thaw", &tree, Duration::from_millis(1000));
    drain(bpf, "the thaw")?;
    finish(bpf, &c, &tree)
}

fn case_orphan(bpf: &mut Ebpf, rd: i32) -> Result<()> {
    println!("--- 2/3. no terminal: SIGKILL the frozen leader only");
    let (c, tree) = frozen_session(bpf, "orphan", None, false, None, rd)?;
    // SAFETY: signalling our own child.
    unsafe { libc::kill(tree[0].pid, libc::SIGKILL) };
    observe(
        "frozen, 1.5 s after SIGKILL to the leader",
        &tree,
        Duration::from_millis(1500),
    );
    println!("    cgroup.events: {}", cg_events(&c));
    drain(bpf, "the leader's death, still frozen")?;
    cg_freeze(&c, false)?;
    observe("1 s after the thaw", &tree, Duration::from_millis(1000));
    drain(bpf, "the thaw")?;
    finish(bpf, &c, &tree)
}

fn case_signals(bpf: &mut Ebpf, rd: i32) -> Result<()> {
    println!("--- 2/3. user-space signals from root (outside the cgroup) to frozen members");
    let (master, slave) = open_pty()?;
    let (c, tree) = frozen_session(bpf, "sig", Some((master, &slave)), false, None, rd)?;
    for m in &tree {
        // SAFETY: signalling fixture processes.
        unsafe { libc::kill(m.pid, libc::SIGCONT) };
    }
    observe(
        "frozen, after kill(SIGCONT) to every member",
        &tree,
        Duration::from_millis(1000),
    );
    println!("    cgroup.events: {}", cg_events(&c));
    let handled = || slot(HANDLER_SLOT).load(Ordering::Relaxed);
    for m in &tree {
        // SAFETY: signalling fixture processes.
        unsafe { libc::kill(m.pid, libc::SIGUSR1) };
    }
    observe(
        "frozen, after kill(SIGUSR1) to every member (each has a handler)",
        &tree,
        Duration::from_millis(1000),
    );
    println!(
        "    SIGUSR1 handler runs so far: {} (7 signals sent)",
        handled()
    );
    let threaded = tree[5].pid;
    let single = tree[2].pid;
    // SAFETY: signalling fixture processes.
    unsafe {
        libc::kill(threaded, libc::SIGKILL);
        libc::kill(single, libc::SIGKILL);
    }
    observe(
        &format!("frozen, after kill(SIGKILL) to pids {threaded} (3 threads) and {single}"),
        &tree,
        Duration::from_millis(1000),
    );
    println!(
        "    cgroup.events: {}; cgroup.procs {}, cgroup.threads {}",
        cg_events(&c),
        cg_pids(&c, "cgroup.procs").len(),
        cg_pids(&c, "cgroup.threads").len()
    );
    drain(bpf, "the signals, still frozen")?;
    cg_freeze(&c, false)?;
    observe("1 s after the thaw", &tree, Duration::from_millis(1000));
    println!(
        "    SIGUSR1 handler runs after the thaw: {} (5 members left alive)",
        handled()
    );
    // SAFETY: our pty master.
    unsafe { libc::close(master) };
    finish(bpf, &c, &tree)
}

fn try_write(path: &str, data: &str) -> String {
    use std::io::Write;
    match fs::OpenOptions::new().write(true).open(path) {
        Err(e) => format!("open for write: {e}"),
        Ok(mut f) => match f.write_all(data.as_bytes()) {
            Ok(()) => "WRITE SUCCEEDED".into(),
            Err(e) => format!("write: {e}"),
        },
    }
}

fn case_unprivileged(bpf: &mut Ebpf, rd: i32) -> Result<()> {
    const UID: u32 = 65534;
    println!("--- 4a. a sibling with the members' uid ({UID}), outside the frozen cgroup");
    let (master, slave) = open_pty()?;
    let (c, tree) = frozen_session(bpf, "unpriv", Some((master, &slave)), false, Some(UID), rd)?;
    let own = cg_new("owned")?;
    // SAFETY: chown of the spike's own cgroup directory and its procs file.
    unsafe {
        for p in [own.clone(), format!("{own}/cgroup.procs")] {
            let p = std::ffi::CString::new(p)?;
            libc::chown(p.as_ptr(), UID, UID);
        }
    }
    let victim = tree[2].pid;
    let (r, w) = pipe()?;
    // SAFETY: the runner is single-threaded.
    let sib = unsafe { libc::fork() };
    if sib == 0 {
        // SAFETY: dropping privileges in the fresh child.
        unsafe {
            libc::close(r);
            libc::setgroups(0, std::ptr::null());
            libc::setgid(UID);
            libc::setuid(UID);
        }
        let mut out = format!("      sibling uid {}:\n", unsafe { libc::geteuid() });
        out += &format!(
            "      write 0 to {c}/cgroup.freeze -> {}\n",
            try_write(&format!("{c}/cgroup.freeze"), "0")
        );
        out += &format!(
            "      move pid {victim} to the root cgroup -> {}\n",
            try_write("/sys/fs/cgroup/cgroup.procs", &victim.to_string())
        );
        out += &format!(
            "      move pid {victim} to {own} (owned by uid {UID}) -> {}\n",
            try_write(&format!("{own}/cgroup.procs"), &victim.to_string())
        );
        // SAFETY: plain kill.
        let rc = unsafe { libc::kill(victim, libc::SIGCONT) };
        out += &format!(
            "      kill({victim}, SIGCONT) -> rc {rc} errno {}\n",
            if rc == 0 { 0 } else { errno() }
        );
        write_fd(w, &out);
        // SAFETY: leaving the child without unwinding.
        unsafe { libc::_exit(0) };
    }
    // SAFETY: the child's end; reaping our own child.
    unsafe {
        libc::close(w);
    }
    print!("{}", read_all(r));
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(sib, std::ptr::null_mut(), 0) };
    observe(
        "frozen, after the sibling's attempts",
        &tree,
        Duration::from_millis(1000),
    );
    println!("    cgroup.events: {}", cg_events(&c));
    println!("--- 4a'. root moves frozen pid {victim} out to the root cgroup (no thaw written)");
    match cg_move("/sys/fs/cgroup", victim) {
        Ok(()) => println!("    move: OK"),
        Err(e) => println!("    move: {e}"),
    }
    observe("after that move", &tree, Duration::from_millis(1000));
    println!("    cgroup.events: {}", cg_events(&c));
    drain(bpf, "case 4a")?;
    // SAFETY: our pty master.
    unsafe { libc::close(master) };
    let _ = fs::remove_dir(&own);
    finish(bpf, &c, &tree)
}

/// Every live pid whose session id is `sid`.
fn session_pids(sid: i32) -> BTreeSet<i32> {
    let mut out = BTreeSet::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        if let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok())
            && let Some(f) = stat_fields(pid)
            && f.first().map(String::as_str) != Some("Z")
            && f.get(3).and_then(|s| s.parse::<i32>().ok()) == Some(sid)
        {
            out.insert(pid);
        }
    }
    out
}

/// A session whose leader forks a short-lived child every 2 ms.
fn spawn_forker() -> Result<i32> {
    // SAFETY: the runner is single-threaded.
    let leader = unsafe { libc::fork() };
    if leader < 0 {
        bail!("fork: {}", std::io::Error::last_os_error());
    }
    if leader == 0 {
        // SAFETY: fixture setup in the fresh child.
        unsafe {
            libc::setsid();
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
            loop {
                if libc::fork() == 0 {
                    nap(1500);
                    libc::_exit(0);
                }
                slot(0).fetch_add(1, Ordering::Relaxed);
                nap(2);
            }
        }
    }
    Ok(leader)
}

fn case_race(freeze_first: bool) -> Result<()> {
    println!(
        "--- 4b. fork race: a member forks every 2 ms (children live 1.5 s); {}",
        if freeze_first {
            "freeze the empty cgroup first, then move"
        } else {
            "move one snapshot, then freeze"
        }
    );
    slot(0).store(0, Ordering::Relaxed);
    let leader = spawn_forker()?;
    sleep(Duration::from_millis(2500));
    let c = cg_new("race")?;
    if freeze_first {
        fs::write(format!("{c}/cgroup.freeze"), "1")?;
    }
    let t0 = Instant::now();
    for pass in 1..=10 {
        let snap = session_pids(leader);
        let todo: Vec<i32> = snap
            .difference(&cg_pids(&c, "cgroup.procs"))
            .copied()
            .collect();
        let mut gone = 0;
        for p in &todo {
            if cg_move(&c, *p).is_err() {
                gone += 1;
            }
        }
        if pass == 1 && !freeze_first {
            cg_freeze(&c, true)?;
        }
        let forks = slot(0).load(Ordering::Relaxed);
        let now = session_pids(leader);
        let inside = cg_pids(&c, "cgroup.procs");
        let outside = now.difference(&inside).count();
        println!(
            "    pass {pass} at {:?}: snapshot {} session pids, {} to move ({gone} already gone); afterwards session {} pids, in cgroup {}, OUTSIDE {outside}; forks so far {forks}; cgroup.events: {}",
            t0.elapsed(),
            snap.len(),
            todo.len(),
            now.len(),
            inside.len(),
            cg_events(&c)
        );
        if outside == 0 {
            break;
        }
    }
    let f0 = slot(0).load(Ordering::Relaxed);
    sleep(Duration::from_millis(500));
    println!(
        "    forks in the next 500 ms: {}; session pids outside the cgroup: {}",
        slot(0).load(Ordering::Relaxed) - f0,
        session_pids(leader)
            .difference(&cg_pids(&c, "cgroup.procs"))
            .count()
    );
    for p in session_pids(leader) {
        // SAFETY: signalling fixture processes.
        unsafe { libc::kill(p, libc::SIGKILL) };
    }
    cg_destroy(&c, Some(leader));
    Ok(())
}

pub fn run() -> Result<()> {
    banner("S5: cgroup.freeze as the freeze mechanism");
    let t = fs::read_to_string("/proc/mounts")?;
    for l in t.lines().filter(|l| l.contains(" /sys/fs/cgroup")) {
        println!("mount: {l}");
    }
    println!(
        "root cgroup.controllers: {}",
        fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")
            .unwrap_or_else(|e| format!("<{e}>"))
            .trim()
    );
    println!(
        "runner: euid {}, cgroup {}",
        // SAFETY: no preconditions.
        unsafe { libc::geteuid() },
        fs::read_to_string("/proc/self/cgroup")?.trim()
    );
    init_counters()?;
    let (rd, wr) = pipe()?;
    let btf = aya::Btf::from_sys_fs()?;
    let mut bpf = load(&[])?;
    let lsm: &mut Lsm = bpf
        .program_mut("w5_task_kill")
        .context("program")?
        .try_into()?;
    if verdict("w5_task_kill (lsm/task_kill)", lsm.load("task_kill", &btf)) {
        lsm.attach().context("attach task_kill")?;
    }
    let tp: &mut BtfTracePoint = bpf
        .program_mut("w5_sig_gen")
        .context("program")?
        .try_into()?;
    if verdict(
        "w5_sig_gen (tp_btf/signal_generate)",
        tp.load("signal_generate", &btf),
    ) {
        tp.attach().context("attach signal_generate")?;
    }
    case_basic(&mut bpf, rd, wr)?;
    case_hangup(&mut bpf, rd, false)?;
    case_hangup(&mut bpf, rd, true)?;
    case_orphan(&mut bpf, rd)?;
    case_signals(&mut bpf, rd)?;
    case_unprivileged(&mut bpf, rd)?;
    case_race(false)?;
    case_race(true)?;
    Ok(())
}
