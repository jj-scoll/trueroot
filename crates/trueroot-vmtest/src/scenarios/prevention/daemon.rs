//! The daemon itself as the target: its run directory and feeds, signals
//! the kernel sends for somebody, its cgroup, and what the watchdog makes
//! of a host where one of them worked.

use std::ffi::CString;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Duration;

use anyhow::bail;
use trueroot_events::Tamper;

use super::super::av;
use super::*;
use crate::ctx::{RUN_DIR, wait_until};

const ENFORCE: &str = "enforce_enabled = true\n";
const SOON: Duration = Duration::from_secs(5);
const WATCHDOG_STATE: &str = "/run/trueroot/watchdog.json";

/// Field 3 of `<proc>/<pid>/stat`.
fn state_in(proc: &str, pid: u32) -> Option<char> {
    let s = fs::read_to_string(format!("{proc}/{pid}/stat")).ok()?;
    s.rsplit_once(") ")?.1.chars().next()
}

fn stopped(pid: u32) -> bool {
    state_in("/proc", pid) == Some('T')
}

fn signal(pid: u32, sig: i32) {
    // SAFETY: kill(2) has no memory arguments; `pid` is a daemon that the
    // scenario started and has not reaped.
    unsafe { libc::kill(pid.cast_signed(), sig) };
}

/// Resumes the daemon on every way out of a scenario.
struct Resume(u32);
impl Drop for Resume {
    fn drop(&mut self) {
        signal(self.0, libc::SIGCONT);
    }
}

fn beat() -> Result<u64> {
    super::super::loader::pinned_u64_array("HEARTBEAT")?
        .get(&0, 0)
        .context("reading HEARTBEAT")
}

/// One watchdog pass over a daemon that is held still: it must say `Resume`,
/// the heartbeat must move again, and the feed must get one event with
/// exactly `tamper`.
fn one_pass_resumes(ctx: &Ctx, tamper: &[Tamper]) -> Result<()> {
    let held_at = beat()?;
    let out = ctx.trueroot_cli(&["watchdog", "--once"]);
    let said = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    println!(
        "watchdog: {said}\n{}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    ensure!(said.contains("Resume"), "want a resume, got {said:?}");
    wait_until("the heartbeat to move again", SOON, || {
        beat().is_ok_and(|b| b > held_at)
    })?;
    let e = ctx
        .wait_event(
            |e| coverage(e).is_some_and(|c| !c.tamper.is_empty() && c.tamper == tamper),
            EV,
        )
        .with_context(|| format!("no event with tamper {tamper:?}"))?;
    println!("event: {}", serde_json::to_string(&e)?);
    Ok(())
}

/// B1. A tagged lineage is refused, with a record, in the run directory and
/// in both feeds, a feed directory the first start had to make included; an
/// untagged shell is not.
pub(super) fn run_dir_and_feeds_guarded(ctx: &Ctx) -> Result<()> {
    const FORWARD: &str = "/var/log/trueroot/sp-forward";
    remove_dir(FORWARD)?;
    let d = sp_begin(ctx, &format!("{ENFORCE}forward_dir = \"{FORWARD}\"\n"))?;
    let feed = |dir: &str| -> Result<String> {
        let mut files: Vec<String> = fs::read_dir(dir)
            .with_context(|| format!("reading {dir}"))?
            .filter_map(|e| e.ok().map(|e| e.path().display().to_string()))
            .collect();
        files.sort();
        files.pop().with_context(|| format!("{dir} is empty"))
    };
    let (ecs, forward) = (feed(crate::ctx::ECS_DIR)?, feed(FORWARD)?);
    let mut failed = Vec::new();
    for (op, path) in [
        ("write_open", format!("{RUN_DIR}/trueroot.pid")),
        ("unlink", format!("{RUN_DIR}/trueroot.pid")),
        ("unlink", format!("{RUN_DIR}/lock")),
        ("create", format!("{RUN_DIR}/sp-new")),
        ("truncate", ecs.clone()),
        ("unlink", ecs),
        ("unlink", forward.clone()),
        ("create", format!("{FORWARD}/sp-new")),
    ] {
        let case = || -> Result<()> {
            let (pid, code) = fsop_abs(AGENT, op, &path, "")?;
            ensure!(code == libc::EACCES, "want EACCES, got errno {code}");
            let e = self_record(ctx, pid, None)?;
            ensure!(effective(&e) == Some(Effective::Denied), "{}", show(&e));
            Ok(())
        };
        match case() {
            Ok(()) => println!("case {op} {path}: ok"),
            Err(e) => {
                println!("case {op} {path}: FAILED: {e:#}");
                failed.push(format!("{op} {path}"));
            }
        }
    }
    let probe = format!("{RUN_DIR}/sp-untagged");
    let (_, made) = fsop_abs("/bin/sh", "create", &probe, "")?;
    let (_, gone) = fsop_abs("/bin/sh", "unlink", &probe, "")?;
    ensure!((made, gone) == (0, 0), "untagged: errno {made}, {gone}");
    sp_end(d)?;
    remove_dir(FORWARD)?;
    ensure!(failed.is_empty(), "cases failed: {failed:?}");
    Ok(())
}

/// B1. The pid file names somebody else and the daemon is stopped: one pass
/// finds it by the pinned pid, resumes it, and reports both.
pub(super) fn watchdog_ignores_wrong_pid_file(ctx: &Ctx) -> Result<()> {
    let pid_file = format!("{RUN_DIR}/trueroot.pid");
    super::super::loader::remove_file_if_present(Path::new(WATCHDOG_STATE))?;
    let d = sp_begin(ctx, ENFORCE)?;
    let _resume = Resume(d.pid());
    let honest = fs::read(&pid_file).context("reading the pid file")?;
    fs::write(&pid_file, "1 999999999\n").context("breaking the pid file")?;
    signal(d.pid(), libc::SIGSTOP);
    wait_until("the daemon to stop", SOON, || stopped(d.pid()))?;
    let r = one_pass_resumes(ctx, &[Tamper::DaemonFrozen, Tamper::PidFileWrong]);
    fs::write(&pid_file, &honest).context("restoring the pid file")?;
    r?;
    sp_end(d)
}

/// B4. A signal the kernel sends for a file (`F_SETOWN`, `F_SETSIG`) does
/// not reach the daemon, from a pipe or a terminal, whoever set it up:
/// `task_kill` is not asked for these, and for a terminal the sender is a
/// kernel worker. Each leaves a record.
pub(super) fn kernel_sent_signal_refused(ctx: &Ctx) -> Result<()> {
    const HOOK: &str = "file_send_sigiotask";
    let mut d = sp_begin(ctx, ENFORCE)?;
    let daemon = d.pid();
    let _resume = Resume(daemon);
    let mut failed = Vec::new();
    // The route works at all: the same helper stops a process that is not
    // the daemon.
    for via in ["pipe", "pty"] {
        let mut other = command(&["/bin/sleep", "60"]).spawn()?;
        let (_, got) = helper_in(AGENT, &format!("sigio {via} STOP {}", other.id()))?;
        let hit = wait_until("the control to stop", SOON, || stopped(other.id()));
        let _ = other.kill();
        let _ = other.wait();
        ensure!(got == "ok", "control, {via}: {got}");
        hit.with_context(|| format!("control, {via}"))?;
    }
    let mut seen = 0;
    for (shell, via, name, sig) in [
        (AGENT, "pipe", "STOP", libc::SIGSTOP),
        ("/bin/sh", "pipe", "STOP", libc::SIGSTOP),
        (AGENT, "pty", "STOP", libc::SIGSTOP),
        ("/bin/sh", "pty", "STOP", libc::SIGSTOP),
        // Last: they end a daemon that is not protected.
        (AGENT, "pipe", "KILL", libc::SIGKILL),
        (AGENT, "pty", "KILL", libc::SIGKILL),
    ] {
        let case = || -> Result<()> {
            let (pid, got) = helper_in(shell, &format!("sigio {via} {name} {daemon}"))?;
            ensure!(got == "ok", "the helper: {got}");
            std::thread::sleep(Duration::from_millis(500));
            let state = state_in("/proc", daemon);
            signal(daemon, libc::SIGCONT);
            ensure!(
                matches!(state, Some('S' | 'R' | 'D')),
                "the signal arrived: state {state:?}"
            );
            let want = format!("daemon pid {daemon}, signal {sig}");
            let is = |e: &Event| {
                self_info(e).is_some_and(|i| i.hook == HOOK && i.target == want && !i.record_only)
                    && effective(e) == Some(Effective::Denied)
            };
            if via == "pipe" {
                // The writer is the process that made the pipe.
                let argv0 = if shell == AGENT { "lt-agent" } else { "sh" };
                let root = entity(&exec_by_pid(ctx, pid, argv0)?)?;
                let e = ctx.wait_event(|e| is(e) && in_chain(e, &root), EV)?;
                println!("record: {}", show(&e));
            } else {
                // The sender is whichever kernel worker ran.
                ctx.wait_event(is, EV)?;
            }
            Ok(())
        };
        match case() {
            Ok(()) => {
                seen += 1;
                println!("case {shell} {via} {name}: ok");
            }
            Err(e) => {
                println!("case {shell} {via} {name}: FAILED: {e:#}");
                failed.push(format!("{shell} {via} {name}"));
            }
        }
    }
    println!("{seen} cases refused");
    if failed.iter().any(|f| f.contains("KILL")) {
        let _ = d.wait_exit(SOON);
    }
    sp_end(d)?;
    ensure!(failed.is_empty(), "cases failed: {failed:?}");
    Ok(())
}

/// The scenarios' own cgroups. The daemon under test starts in the runner's,
/// and freezing that would freeze the scenario.
const CG: &str = "/sys/fs/cgroup/trueroot-sp";
/// Made by the tagged lineage.
const CG_OTHER: &str = "/sys/fs/cgroup/trueroot-sp-other";

/// Thaws, moves the daemon back and removes the cgroups.
struct Thaw {
    pid: u32,
    home: String,
}

impl Thaw {
    fn new(pid: u32) -> Result<Self> {
        let raw = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        let home = raw
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .context("no cgroup v2")?;
        Ok(Self {
            pid,
            home: format!("/sys/fs/cgroup{home}"),
        })
    }
}

impl Drop for Thaw {
    fn drop(&mut self) {
        let inner = format!("{CG}/inner");
        let (a, b) = (format!("{inner}/a"), format!("{inner}/b"));
        let all = [CG_OTHER, &a, &b, &inner, CG];
        for cg in all {
            let _ = fs::write(format!("{cg}/cgroup.freeze"), "0");
        }
        let _ = fs::write(format!("{}/cgroup.procs", self.home), self.pid.to_string());
        for cg in all {
            let _ = fs::remove_dir(cg);
        }
    }
}

/// Makes `cg`, a cgroup that single threads of the cgroup above can be moved
/// to.
fn threaded(cg: &str) -> Result<()> {
    fs::create_dir(cg)?;
    fs::write(format!("{cg}/cgroup.type"), "threaded").with_context(|| format!("{cg}: threaded"))
}

/// The thread of `pid` that is named `name`.
fn thread_named(pid: u32, name: &str) -> Result<String> {
    for t in fs::read_dir(format!("/proc/{pid}/task"))? {
        let t = t?;
        if fs::read_to_string(t.path().join("comm")).is_ok_and(|c| c.trim() == name) {
            return Ok(t.file_name().to_string_lossy().into_owned());
        }
    }
    bail!("pid {pid} has no thread {name}")
}

fn frozen(cg: &str) -> bool {
    fs::read_to_string(format!("{cg}/cgroup.events"))
        .is_ok_and(|s| s.lines().any(|l| l == "frozen 1"))
}

/// The `cgroup_attach_task` record of the daemon's move by the shell run as
/// `pid` (`argv0`).
fn move_record(ctx: &Ctx, pid: u32, argv0: &str, daemon: u32) -> Result<Event> {
    let root = entity(&exec_by_pid(ctx, pid, argv0)?)?;
    let want = format!("daemon pid {daemon}, moved to another cgroup");
    ctx.wait_event(
        |e| {
            in_chain(e, &root)
                && self_info(e).is_some_and(|i| i.hook == "cgroup_attach_task" && i.target == want)
        },
        EV,
    )
    .context("no record of the move")
}

/// B3. A tagged lineage cannot open a control file of the daemon's cgroup
/// for writing, nor one of a cgroup above it that would freeze, kill or
/// starve it. Moving the daemon works and is recorded, and the guard
/// follows it.
pub(super) fn daemon_cgroup_guarded(ctx: &Ctx) -> Result<()> {
    let d = sp_begin(ctx, ENFORCE)?;
    let daemon = d.pid();
    let thaw = Thaw::new(daemon)?;
    ensure!(thaw.home != "/sys/fs/cgroup/", "started in the root cgroup");
    // Where the daemon started, before the kernel has seen it move.
    let (pid, code) = fsop_abs(
        AGENT,
        "write_open",
        &format!("{}/cgroup.freeze", thaw.home),
        "",
    )?;
    ensure!(code == libc::EPERM, "its first cgroup: errno {code}");
    let e = self_record(ctx, pid, Some("cgroup_file_open"))?;
    println!("first cgroup: {}", show(&e));
    let inner = format!("{CG}/inner");
    fs::create_dir_all(&inner)?;

    let (pid, code, err) = sh_in(
        "/bin/sh",
        &format!("echo {daemon} > {inner}/cgroup.procs; exit $?"),
    )?;
    ensure!(code == 0, "untagged move: exit {code}: {err}");
    let e = move_record(ctx, pid, "sh", daemon)?;
    ensure!(self_info(&e).is_some_and(|i| i.record_only), "{}", show(&e));

    let mut failed = Vec::new();
    let mut open = |path: String, refused: bool| -> Result<()> {
        let (pid, code) = fsop_abs(AGENT, "write_open", &path, "")?;
        let want = if refused { libc::EPERM } else { 0 };
        let mut ok = code == want;
        if ok && refused {
            let e = self_record(ctx, pid, Some("cgroup_file_open"))?;
            ok = effective(&e) == Some(Effective::Denied);
            println!("record: {}", show(&e));
        }
        println!("case {path}: errno {code}, want {want}, ok {ok}");
        if !ok {
            failed.push(path);
        }
        Ok(())
    };
    for file in ["freeze", "kill", "procs", "max.descendants"] {
        open(format!("{inner}/cgroup.{file}"), true)?;
    }
    for file in ["freeze", "kill", "max.descendants"] {
        open(format!("{CG}/cgroup.{file}"), true)?;
    }
    // Two threads, each to a cgroup of its own below: every one of these
    // cgroups holds a part of the daemon.
    for (cg, thread) in [("a", "ring-reader"), ("b", "trueroot")] {
        let cg = format!("{inner}/{cg}");
        threaded(&cg)?;
        let tid = thread_named(daemon, thread)?;
        let (pid, code, err) = sh_in(
            "/bin/sh",
            &format!("echo {tid} > {cg}/cgroup.threads; exit $?"),
        )?;
        ensure!(code == 0, "moving {thread}: exit {code}: {err}");
        println!("{thread}: {}", show(&move_record(ctx, pid, "sh", daemon)?));
    }
    for file in [
        "a/cgroup.freeze",
        "a/cgroup.type",
        "b/cgroup.freeze",
        "cgroup.freeze",
    ] {
        open(format!("{inner}/{file}"), true)?;
    }
    // What a container tool in a tagged shell writes above its own cgroups.
    for file in ["procs", "subtree_control", "threads"] {
        open(format!("{CG}/cgroup.{file}"), false)?;
    }
    let (_, code) = fsop_abs(AGENT, "read", &format!("{inner}/cgroup.freeze"), "")?;
    ensure!(code == 0, "tagged read: errno {code}");
    let (_, code) = fsop_abs(
        "/bin/sh",
        "write_open",
        &format!("{inner}/cgroup.freeze"),
        "",
    )?;
    ensure!(code == 0, "untagged write: errno {code}");

    let (pid, code, err) = sh_in(
        AGENT,
        &format!("mkdir {CG_OTHER} && echo {daemon} > {CG_OTHER}/cgroup.procs; exit $?"),
    )?;
    ensure!(code == 0, "tagged move: exit {code}: {err}");
    let e = move_record(ctx, pid, "lt-agent", daemon)?;
    println!("tagged move: {}", show(&e));
    ensure!(
        self_info(&e).is_some_and(|i| !i.record_only)
            && e.event.severity == Some(trueroot_events::severity::HIGH),
        "{}",
        show(&e)
    );
    open(format!("{CG_OTHER}/cgroup.freeze"), true)?;
    // It left this one, which is nobody's to protect now.
    open(format!("{inner}/cgroup.freeze"), false)?;
    ensure!(!frozen(CG_OTHER), "the daemon is frozen");
    drop(thaw);
    sp_end(d)?;
    ensure!(failed.is_empty(), "cases failed: {failed:?}");
    Ok(())
}

/// B3. The daemon's cgroup is frozen from above: one pass thaws it.
pub(super) fn watchdog_thaws_daemon_cgroup(ctx: &Ctx) -> Result<()> {
    super::super::loader::remove_file_if_present(Path::new(WATCHDOG_STATE))?;
    let d = sp_begin(ctx, ENFORCE)?;
    let thaw = Thaw::new(d.pid())?;
    let inner = format!("{CG}/inner");
    fs::create_dir_all(&inner)?;
    fs::write(format!("{inner}/cgroup.procs"), d.pid().to_string())?;
    for cg in [&inner, CG] {
        fs::write(format!("{cg}/cgroup.freeze"), "1")?;
    }
    wait_until("the freeze", SOON, || frozen(&inner))?;
    one_pass_resumes(ctx, &[Tamper::DaemonFrozen])?;
    ensure!(!frozen(&inner) && !frozen(CG), "still frozen");
    drop(thaw);
    sp_end(d)
}

/// B3. Only the thread that reads the events is frozen, in a cgroup below
/// the daemon's. The heartbeat, another thread's, goes on.
pub(super) fn watchdog_thaws_frozen_thread(ctx: &Ctx) -> Result<()> {
    super::super::loader::remove_file_if_present(Path::new(WATCHDOG_STATE))?;
    let d = sp_begin(ctx, ENFORCE)?;
    let thaw = Thaw::new(d.pid())?;
    let inner = format!("{CG}/inner");
    fs::create_dir_all(&inner)?;
    fs::write(format!("{inner}/cgroup.procs"), d.pid().to_string())?;
    let below = format!("{inner}/a");
    threaded(&below)?;
    fs::write(
        format!("{below}/cgroup.threads"),
        thread_named(d.pid(), "ring-reader")?,
    )?;
    fs::write(format!("{below}/cgroup.freeze"), "1")?;
    wait_until("the freeze", SOON, || frozen(&below))?;
    ensure!(!frozen(&inner), "the whole daemon is frozen");
    one_pass_resumes(ctx, &[Tamper::DaemonFrozen])?;
    ensure!(!frozen(&below), "still frozen");
    drop(thaw);
    sp_end(d)
}

/// B3. The daemon is moved to a frozen cgroup beside a task that cannot be
/// frozen, one that waits for a filesystem. The kernel then never reports
/// the cgroup as frozen, though the daemon is.
pub(super) fn watchdog_thaws_beside_unfreezable(ctx: &Ctx) -> Result<()> {
    super::super::loader::remove_file_if_present(Path::new(WATCHDOG_STATE))?;
    let d = sp_begin(ctx, ENFORCE)?;
    let thaw = Thaw::new(d.pid())?;
    fs::create_dir_all(CG_OTHER)?;
    let stuck = Stuck::new()?;
    let neighbour = stuck.child.id();
    fs::write(format!("{CG_OTHER}/cgroup.procs"), neighbour.to_string())?;
    fs::write(format!("{CG_OTHER}/cgroup.freeze"), "1")?;
    fs::write(format!("{CG_OTHER}/cgroup.procs"), d.pid().to_string())?;
    let mut last = beat()?;
    wait_until(
        "the heartbeat to stand still",
        Duration::from_secs(20),
        || {
            std::thread::sleep(Duration::from_secs(3));
            let was = std::mem::replace(&mut last, beat().unwrap_or(0));
            was == last
        },
    )?;
    ensure!(
        !frozen(CG_OTHER) && state_in("/proc", neighbour) == Some('D'),
        "the neighbour was frozen too"
    );
    one_pass_resumes(ctx, &[Tamper::DaemonFrozen])?;
    drop(stuck);
    drop(thaw);
    sp_end(d)
}

/// A process that no freeze can stop: it waits for a FUSE filesystem that
/// never answers.
struct Stuck {
    child: std::process::Child,
    /// Closing it ends the filesystem, and the wait.
    fuse: Option<fs::File>,
}

impl Stuck {
    const AT: &str = "/run/trueroot-sp-fuse";

    fn new() -> Result<Self> {
        let _ = std::process::Command::new("modprobe").arg("fuse").status();
        fs::create_dir_all(Self::AT)?;
        let fuse = fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .context("/dev/fuse")?;
        let at = CString::new(Self::AT)?;
        let data = CString::new(format!(
            "fd={},rootmode=40000,user_id=0,group_id=0",
            fuse.as_raw_fd()
        ))?;
        // SAFETY: NUL-terminated strings that outlive the call.
        let rc = unsafe {
            libc::mount(
                c"trueroot-sp".as_ptr(),
                at.as_ptr(),
                c"fuse".as_ptr(),
                0,
                data.as_ptr().cast(),
            )
        };
        ensure!(rc == 0, "mount fuse: {}", std::io::Error::last_os_error());
        let child = std::process::Command::new("ls").arg(Self::AT).spawn()?;
        let stuck = Self {
            child,
            fuse: Some(fuse),
        };
        wait_until("the wait for the filesystem", SOON, || {
            state_in("/proc", stuck.child.id()) == Some('D')
        })?;
        Ok(stuck)
    }
}

impl Drop for Stuck {
    fn drop(&mut self) {
        self.fuse = None;
        // Its cgroup is still frozen when the scenario failed: only a kill
        // gets it out, and the wait to an end.
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Ok(at) = CString::new(Self::AT) {
            // SAFETY: a NUL-terminated string that outlives the call.
            unsafe { libc::umount2(at.as_ptr(), libc::MNT_DETACH) };
        }
        let _ = fs::remove_dir(Self::AT);
    }
}

/// Something mounted over a directory of the kernel's, until it is dropped.
pub(in crate::scenarios) struct Cover {
    at: CString,
    from: &'static str,
}

impl Cover {
    /// Bind-mounts the directory `from` over `at`.
    pub(in crate::scenarios) fn new(from: &'static str, at: &str) -> Result<Self> {
        let cover = Self {
            at: CString::new(at)?,
            from,
        };
        let source = CString::new(from)?;
        let mount = || {
            // SAFETY: NUL-terminated strings that outlive the call; a bind
            // mount reads no type and no data.
            let rc = unsafe {
                libc::mount(
                    source.as_ptr(),
                    cover.at.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        };
        // alma9 refuses a mount over /proc/<pid> with `EACCES`, whatever is
        // mounted: its policy has no `mounton` for a process's directory.
        // Root gets around that by turning SELinux's enforcement off.
        const ENFORCING: &str = "/sys/fs/selinux/enforce";
        let mut done = mount();
        let refused = matches!(&done, Err(e) if e.raw_os_error() == Some(libc::EACCES))
            && fs::read_to_string(ENFORCING).is_ok_and(|s| s.trim() == "1");
        if refused {
            fs::write(ENFORCING, "0")?;
            done = mount();
            fs::write(ENFORCING, "1")?;
        }
        done.with_context(|| format!("covering {at} (SELinux had refused it: {refused})"))?;
        println!("covered {at}; SELinux enforcement off for the mount: {refused}");
        Ok(cover)
    }
}

impl Drop for Cover {
    fn drop(&mut self) {
        // SAFETY: a NUL-terminated string that outlives the call.
        unsafe { libc::umount2(self.at.as_ptr(), libc::MNT_DETACH) };
        let _ = fs::remove_dir_all(self.from);
    }
}

/// B6. Something is mounted over `/proc/<daemon>` and the daemon is stopped:
/// the watchdog looks at a procfs of its own.
pub(super) fn watchdog_sees_past_covered_proc(ctx: &Ctx) -> Result<()> {
    const EMPTY: &str = "/run/trueroot-sp-empty";
    super::super::loader::remove_file_if_present(Path::new(WATCHDOG_STATE))?;
    let d = sp_begin(ctx, ENFORCE)?;
    let daemon = d.pid();
    let resume = Resume(daemon);
    signal(daemon, libc::SIGSTOP);
    wait_until("the daemon to stop", SOON, || stopped(daemon))?;
    fs::create_dir_all(EMPTY)?;
    let cover = Cover::new(EMPTY, &format!("/proc/{daemon}"))?;
    ensure!(state_in("/proc", daemon).is_none(), "not covered");
    let r = one_pass_resumes(ctx, &[Tamper::DaemonFrozen]);
    drop(cover);
    drop(resume);
    r?;
    sp_end(d)
}

/// B3. A directory is mounted over the daemon's cgroup, with a link named
/// `cgroup.freeze` to a file that holds 1. The pass writes nothing there, and
/// reports that it would not see a freeze.
pub(super) fn watchdog_ignores_covered_cgroup(ctx: &Ctx) -> Result<()> {
    const PLANTED: &str = "/run/trueroot-sp-cgroup";
    const VICTIM: &str = "/run/trueroot-sp-victim";
    super::super::loader::remove_file_if_present(Path::new(WATCHDOG_STATE))?;
    let d = sp_begin(ctx, ENFORCE)?;
    let thaw = Thaw::new(d.pid())?;
    fs::create_dir_all(CG)?;
    fs::write(format!("{CG}/cgroup.procs"), d.pid().to_string())?;
    remove_dir(PLANTED)?;
    fs::create_dir_all(PLANTED)?;
    fs::write(VICTIM, "1\n")?;
    std::os::unix::fs::symlink(VICTIM, format!("{PLANTED}/cgroup.freeze"))?;
    let cover = Cover::new(PLANTED, CG)?;
    let out = ctx.trueroot_cli(&["watchdog", "--once"]);
    drop(cover);
    drop(thaw);
    let said = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    println!(
        "watchdog: {said}\n{}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let victim = fs::read_to_string(VICTIM)?;
    fs::remove_file(VICTIM)?;
    ensure!(
        victim == "1\n",
        "the pass wrote {victim:?} through the link"
    );
    ensure!(said.contains("Alert"), "want an alert, got {said:?}");
    let e = ctx
        .wait_event(
            |e| {
                coverage(e).is_some_and(|c| {
                    c.tier_reasons
                        .iter()
                        .any(|r| r.contains("a freeze would not be seen"))
                })
            },
            EV,
        )
        .context("no event about the covered cgroup")?;
    println!("event: {}", serde_json::to_string(&e)?);
    sp_end(d)
}

/// What the daemon starts is as well protected as the daemon: it believes
/// what a scan worker or a helper answers.
pub(super) fn selfprot_covers_a_scan_worker(ctx: &Ctx) -> Result<()> {
    let cfg = av::av_prepare(ctx, ENFORCE)?;
    let d = sp_begin(ctx, &cfg)?;
    av::wait_scanning(ctx, d.pid())?;
    guarded_as_the_daemon(ctx, d.pid(), &|| {
        let workers = av::workers(d.pid())?;
        Ok(workers.first().context("no scan worker")?.cast_unsigned())
    })?;
    sp_end(d)
}

/// The start time of `pid` when it is a child of `parent` that has not ended.
fn child_since(pid: u32, parent: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let alive = !matches!(*fields.first()?, "Z" | "X");
    (alive && *fields.get(1)? == parent.to_string())
        .then(|| fields.get(19).map(|s| s.to_string()))?
}

/// An agent is refused what it tries on a process that `daemon` started, with a
/// record that names it. It is not refused the same on a process of another
/// parent, nor is an untagged shell on that child, whose last step is SIGTERM.
/// `child` is asked for its pid when all else is done: it may be short-lived.
pub(super) fn guarded_as_the_daemon(
    ctx: &Ctx,
    daemon: u32,
    child: &dyn Fn() -> Result<u32>,
) -> Result<()> {
    const CASES: [(&str, &str, &str); 4] = [
        ("read mem", "EACCES", "ptrace_access_check"),
        ("write_open mem", "EPERM", "proc_file_open"),
        ("read environ", "EPERM", "proc_file_open"),
        ("kill", "EPERM", "task_kill"),
    ];
    let tries = |shell: &str, pid: u32| -> Result<Vec<(u32, String)>> {
        let one = |(what, ..): &(&str, _, _)| match what.split_once(' ') {
            Some((op, file)) => {
                let (from, code) = fsop_abs(shell, op, &format!("/proc/{pid}/{file}"), "")?;
                Ok((from, errno_word(code)))
            }
            None => helper_in(shell, &format!("kill TERM {pid}")),
        };
        CASES.iter().map(one).collect()
    };
    let mut other = command(&["/usr/bin/sleep", "300"]).spawn()?;
    let on_other = tries(AGENT, other.id());
    let _ = other.kill();
    let _ = other.wait();

    let pid = child()?;
    let since = child_since(pid, daemon);
    let by_agent = tries(AGENT, pid)?;
    let still = child_since(pid, daemon);
    let by_shell = tries("/bin/sh", pid)?;

    let mut failed = Vec::new();
    let mut check = |who: &str, what: &str, got: &str, want: &str| {
        println!("case {who}, {what}: {got}, want {want}");
        if got != want {
            failed.push(format!("{who}, {what}: {got}"));
        }
    };
    for ((what, word, hook), (from, got)) in CASES.iter().zip(&by_agent) {
        check("agent on the child", what, got, word);
        if got == word {
            let target = format!("daemon pid {pid}, ");
            let record = match self_record(ctx, *from, Some(hook)) {
                Ok(e)
                    if effective(&e) == Some(Effective::Denied)
                        && self_info(&e).is_some_and(|i| i.target.starts_with(&target)) =>
                {
                    "names the child".into()
                }
                Ok(e) => show(&e),
                Err(e) => format!("{e:#}"),
            };
            check("the record of the agent", what, &record, "names the child");
        }
    }
    for ((what, ..), (_, got)) in CASES.iter().zip(&on_other?) {
        check("agent on another", what, got, "ok");
    }
    for ((what, ..), (_, got)) in CASES.iter().zip(&by_shell) {
        check("shell on the child", what, got, "ok");
    }
    println!("the child {pid} of {daemon}: started at {since:?}, after the refusals {still:?}");
    if since.is_none() || since != still {
        failed.push("INVALID: the child had ended before the last refusal".into());
    }
    ensure!(failed.is_empty(), "cases failed: {failed:#?}");
    Ok(())
}
