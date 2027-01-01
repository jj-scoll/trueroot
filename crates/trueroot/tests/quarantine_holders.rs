//! `trueroot quarantine add` against processes that hold the file in ways a
//! path does not show: from another mount namespace, through an overlay, as
//! a mapped library, as a script. Signals only processes this test started.
//!
//! As another user than root the command cannot look into every process of
//! the host and exits with an error for that alone, so the exit code is
//! checked here only where it must not be 0.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use trueroot::av::holders::{Found, Never, Target, holders, kill_holders};
use trueroot_common::InodeKey;
use trueroot_common::fsid::Mounts;

const HOLD: &str = "TRUEROOT_HOLDERS_CHILD";
const READY: &str = "holder ready ";
const ROOT: &str = "TRUEROOT_HOLDERS_ROOT";
const SEARCHED: &str = "searched, and checked";

struct Env(tempfile::TempDir);

impl Env {
    fn new() -> Self {
        let t = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        for d in ["state", "run", "files"] {
            fs::create_dir(t.path().join(d)).unwrap();
        }
        let cfg = format!(
            "state_dir = {:?}\nrun_dir = {:?}\n",
            t.path().join("state"),
            t.path().join("run")
        );
        fs::write(t.path().join("config.toml"), cfg).unwrap();
        Self(t)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join("files").join(name)
    }

    fn sleep_at(&self, name: &str) -> PathBuf {
        let to = self.path(name);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        // Not `fs::copy`: a child that another test forks meanwhile inherits
        // the descriptor, and the copy cannot be run ("Text file busy").
        let mut cp = Command::new("cp");
        let done = cp.arg(on_path("sleep")).arg(&to).status().unwrap();
        assert!(done.success(), "cp: {done}");
        to
    }

    fn add(&self, file: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .args(["quarantine", "add"])
            .arg(file)
            .arg("--config")
            .arg(self.0.path().join("config.toml"))
            .output()
            .unwrap()
    }
}

fn on_path(name: &str) -> PathBuf {
    let path = std::env::var_os("PATH").unwrap();
    let p = std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{name} on PATH"));
    fs::canonicalize(p).unwrap()
}

/// A process of this test; `pid` is the one that holds the file, which can
/// be a child of the one that was started.
struct Holder {
    child: Child,
    pid: u32,
}

impl Holder {
    /// Runs `sh -c <script>` with the arguments; the script prints
    /// `holder ready <pid>` from the process that then execs the holder.
    fn sh(wrap: &[&str], script: &str, args: &[&Path]) -> Self {
        let mut c = match wrap {
            [] => Command::new("sh"),
            [first, rest @ ..] => {
                let mut c = Command::new(first);
                c.args(rest).arg("sh");
                c
            }
        };
        c.arg("-c").arg(script).arg("sh").args(args);
        Self::start(c)
    }

    /// This test binary running [`child_holds`] with `what`.
    fn this(wrap: &[&str], what: &str, file: &Path) -> Self {
        let exe = std::env::current_exe().unwrap();
        let mut c = match wrap {
            [] => Command::new(&exe),
            [first, rest @ ..] => {
                let mut c = Command::new(first);
                c.args(rest).arg(&exe);
                c
            }
        };
        c.args(["--exact", "child_holds", "--nocapture"])
            .env(HOLD, format!("{what}:{}", file.display()));
        Self::start(c)
    }

    fn start(mut c: Command) -> Self {
        let mut child = c.stdout(Stdio::piped()).spawn().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut pid = None;
        let mut line = String::new();
        while pid.is_none() {
            line.clear();
            assert_ne!(out.read_line(&mut line).unwrap(), 0, "no holder: {c:?}");
            pid = line
                .split_once(READY)
                .and_then(|(_, p)| p.trim().parse().ok());
        }
        // Its exec, or what it maps, comes right after the line.
        std::thread::sleep(Duration::from_millis(300));
        std::thread::spawn(move || {
            let _ = out.read_to_end(&mut Vec::new());
        });
        Self {
            child,
            pid: pid.unwrap(),
        }
    }

    /// Whether SIGKILL ended it within two seconds.
    fn killed(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(st) = self.child.try_wait().unwrap() {
                println!("holder ended: {st}");
                return st.signal() == Some(libc::SIGKILL)
                    || st.code() == Some(128 + libc::SIGKILL);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    fn alive(&mut self) -> bool {
        std::thread::sleep(Duration::from_millis(100));
        self.child.try_wait().unwrap().is_none()
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const RUN: &str = "echo holder ready $$; exec \"$1\" 600";
const OTHER_MOUNTS: &[&str] = &["unshare", "-r", "-m"];

/// `None` where this kernel or sandbox lets no ordinary user do it.
fn userns(args: &[&'static str]) -> Option<Vec<&'static str>> {
    let ok = Command::new(args[0])
        .args(&args[1..])
        .arg("true")
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        println!("SKIPPED: {args:?} is not allowed here");
    }
    ok.then(|| args.to_vec())
}

fn text(out: &Output) -> String {
    format!(
        "{}: {}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Not killed, named with `why`, and the command failed.
fn reported(out: &Output, pid: u32, why: &str) {
    let t = text(out);
    assert!(!out.status.success(), "exit 0 with a holder left: {t}");
    assert!(t.contains(&format!("{pid} ({why})")), "{pid} unnamed: {t}");
}

#[test]
fn a_holder_is_killed_in_every_mount_namespace() {
    let e = Env::new();
    for wrap in [&[][..], OTHER_MOUNTS] {
        if !wrap.is_empty() && userns(wrap).is_none() {
            continue;
        }
        let file = e.sleep_at("sleep");
        let mut h = Holder::sh(wrap, RUN, &[&file]);
        let out = e.add(&file);
        assert!(h.killed(), "{wrap:?}: still running; {}", text(&out));
        assert!(text(&out).contains(&format!("killed [{}]", h.pid)));
    }
}

/// The processes that run the file `id` (device, inode).
fn runners(id: (u64, u64)) -> Vec<u32> {
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|pid| {
            fs::metadata(format!("/proc/{pid}/exe")).is_ok_and(|m| (m.dev(), m.ino()) == id)
        })
        .collect()
}

/// A supervisor starts the program again right after the kill, while the
/// command copies the file and before it takes the name away.
#[test]
fn a_program_that_is_started_again_before_the_name_is_gone_is_killed() {
    let e = Env::new();
    let file = e.sleep_at("sleep");
    // Time to copy: longer than the supervisor waits.
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    let f = File::options().write(true).open(&file).unwrap();
    f.set_len(200 << 20).unwrap();
    drop(f);
    let m = fs::metadata(&file).unwrap();
    let id = (m.dev(), m.ino());
    let supervise = "echo holder ready $$; \
        while [ -e \"$1\" ]; do \"$1\" 60; sleep 0.05; done";
    let h = Holder::sh(&[], supervise, &[&file]);
    assert_eq!(runners(id).len(), 1, "the program runs");
    let out = e.add(&file);
    let left = runners(id);
    for pid in &left {
        // SAFETY: plain syscall. Only this test's own shell runs this copy.
        unsafe { libc::kill(*pid as i32, libc::SIGKILL) };
    }
    let t = text(&out);
    assert!(!file.exists(), "{t}");
    assert!(left.is_empty(), "{left:?} still run it: {t}");
    let killed = t
        .split_once("killed [")
        .and_then(|(_, r)| r.split_once(']'));
    let killed = killed.map_or(0, |(pids, _)| pids.split(", ").count());
    assert!(killed >= 2, "it was not started again in time: {t}");
    drop(h);
}

fn key_of(file: &Path) -> InodeKey {
    Mounts::read().unwrap().inode_key_for(file).unwrap()
}

/// A process can go on for a while after the signal. Here a thread of it is
/// traced, which stays until the tracer, this test, asks for it.
#[test]
fn a_killed_process_that_has_not_ended_is_named() {
    let e = Env::new();
    let file = e.path("lib.so");
    fs::write(&file, [0x90u8; 4096]).unwrap();
    let mut h = Holder::this(&[], "map", &file);
    let tid: libc::pid_t = fs::read_dir(format!("/proc/{}/task", h.pid))
        .unwrap()
        .map(|t| t.unwrap().file_name().to_str().unwrap().parse().unwrap())
        .find(|&tid| tid != h.pid as libc::pid_t)
        .expect("a second thread");
    // SAFETY: traces a thread of this test's own child.
    if unsafe { libc::ptrace(libc::PTRACE_SEIZE, tid, 0, 0) } != 0 {
        println!("SKIPPED: {}", std::io::Error::last_os_error());
        return;
    }
    let f = File::open(&file).unwrap();
    let out = kill_holders(
        Path::new("/proc"),
        f.as_fd(),
        key_of(&file),
        &Never::default(),
        5,
    );
    // Before anything can fail: `h` is waited for when it is dropped.
    // SAFETY: waits for that thread; no status is asked for.
    let waited = unsafe { libc::waitpid(tid, std::ptr::null_mut(), libc::__WALL) };
    assert_eq!(waited, tid);
    assert!(h.killed());
    assert_eq!(
        (out.killed.len(), &out.remaining[..]),
        (0, &[h.pid][..]),
        "{out:?}"
    );
    assert_eq!(out.signalled, [h.pid]);
}

/// A thread that was traced stays listed after its end until the tracer asks
/// for it. If the first thread has ended too, the process shows no `exe`, for
/// as long as its owner likes.
#[test]
fn a_dead_thread_that_stays_listed_does_not_keep_the_search_open() {
    let e = Env::new();
    // To trace, where only root may.
    let Some(wrap) = userns(&["unshare", "-r"]) else {
        return;
    };
    let file = e.path("lib.so");
    fs::write(&file, [0x90u8; 4096]).unwrap();
    let h = Holder::this(&wrap, "tracer", &file);
    // That process alone, as others come and go.
    let root = e.path("proc");
    fs::create_dir(&root).unwrap();
    symlink(format!("/proc/{}", h.pid), root.join(h.pid.to_string())).unwrap();
    let f = File::open(&file).unwrap();
    let t = Target::new(f.as_fd(), key_of(&file)).unwrap();
    let found = holders(&root, &t, &Never::default()).unwrap();
    assert_eq!(found, Found::default());
}

/// A list of the processes that fails after the first kill, in a search that had
/// not settled before: that is a failure, no lack of time.
#[test]
fn a_search_that_ends_with_an_error_is_not_unsettled() {
    const MOUNT: &str = "mount --rbind /proc \"$1/real\" && \
        exec \"$2\" --exact child_searches --nocapture";
    let e = Env::new();
    let Some(wrap) = userns(OTHER_MOUNTS) else {
        return;
    };
    let root = e.path("root");
    fs::create_dir_all(root.join("real")).unwrap();
    let out = Command::new(wrap[0])
        .args(&wrap[1..])
        .args(["sh", "-c", MOUNT, "sh"])
        .arg(&root)
        .arg(std::env::current_exe().unwrap())
        .env(ROOT, &root)
        .output()
        .unwrap();
    let t = text(&out);
    assert!(out.status.success() && t.contains(SEARCHED), "{t}");
}

/// Not a test of its own: the search of the one above, in a root folder where
/// `/proc` is the working directory of the holder. It is gone with that process.
#[test]
fn child_searches() {
    let Some(root) = std::env::var_os(ROOT).map(PathBuf::from) else {
        return;
    };
    let fake = root.join("fake");
    fs::create_dir(&fake).unwrap();
    let file = root.join("lib.so");
    fs::write(&file, [0x90u8; 4096]).unwrap();
    let (f, key) = (File::open(&file).unwrap(), key_of(&file));
    let mut sleep = Command::new("sleep");
    let child = sleep.arg("600").current_dir(&fake).spawn().unwrap();
    let pid = child.id();
    let mut h = Holder { child, pid };
    // The other one shows no `maps`, as if it had just ended.
    for (of, exe) in [(pid, "/lib.so"), (1, "/real")] {
        let dir = fake.join(of.to_string());
        fs::create_dir(&dir).unwrap();
        symlink(exe, dir.join("exe")).unwrap();
    }
    symlink(format!("real/{pid}/cwd"), root.join("proc")).unwrap();
    std::os::unix::fs::chroot(&root).unwrap();
    let t = Target::new(f.as_fd(), key).unwrap();
    let first = holders(Path::new("/proc"), &t, &Never::default());
    let out = kill_holders(Path::new("/proc"), f.as_fd(), key, &Never::default(), 5);
    assert!(h.killed(), "{out:?}");
    let first = first.unwrap();
    assert_eq!(first.holders, [pid], "the test's own check");
    let why = first.undecided().unwrap();
    assert!(why.contains("1 (ended"), "the test's own check: {why}");
    assert_eq!(out.killed, [pid], "{out:?}");
    let error = out.undecided.as_deref().unwrap_or_default();
    assert!(error.starts_with("searching for processes"), "{out:?}");
    assert!(!out.unsettled, "{out:?}");
    println!("{SEARCHED}");
}

#[test]
fn a_mapped_library_counts_in_every_mount_namespace() {
    let e = Env::new();
    for wrap in [&[][..], OTHER_MOUNTS] {
        if !wrap.is_empty() && userns(wrap).is_none() {
            continue;
        }
        let file = e.path("lib.so");
        fs::write(&file, [0x90u8; 4096]).unwrap();
        let mut h = Holder::this(wrap, "map", &file);
        let out = e.add(&file);
        assert!(h.killed(), "{wrap:?}: still running; {}", text(&out));
    }
}

/// The first thread of a process can end before the others: `/proc/<pid>`
/// then has no `exe` and no `maps`, as for a zombie.
#[test]
fn a_holder_whose_first_thread_ended_is_killed() {
    let e = Env::new();
    let file = e.path("lib.so");
    fs::write(&file, [0x90u8; 4096]).unwrap();
    let mut h = Holder::this(&[], "map-leader-exits", &file);
    let out = e.add(&file);
    assert!(h.killed(), "still running; {}", text(&out));
}

/// A copy is another file, with the same size here.
#[test]
fn a_process_that_runs_a_copy_is_spared_and_not_named() {
    let e = Env::new();
    let file = e.sleep_at("sleep");
    let copy = e.sleep_at("other/sleep");
    let mut h = Holder::sh(&[], RUN, &[&copy]);
    let out = e.add(&file);
    assert!(h.alive(), "{}", text(&out));
    let named = format!("{} (", h.pid);
    assert!(!text(&out).contains(&named), "{}", text(&out));
}

/// The kernel gives an overlay's file another identity than the file under
/// it, so this one cannot be told from another file of its size.
#[test]
fn a_holder_through_an_overlay_is_reported() {
    const MOUNT: &str = "mkdir -p \"$2/u\" \"$2/w\" \"$2/m\" && \
        mount -t overlay o -o \"lowerdir=$1,upperdir=$2/u,workdir=$2/w\" \"$2/m\"";
    let e = Env::new();
    let Some(wrap) = userns(OTHER_MOUNTS) else {
        return;
    };
    let file = e.sleep_at("lower/sleep");
    let dirs = [file.parent().unwrap().to_owned(), e.path("ovl")];
    let probe = Command::new(wrap[0])
        .args(&wrap[1..])
        .args(["sh", "-c", MOUNT, "sh"])
        .args(&dirs)
        .status()
        .unwrap();
    if !probe.success() {
        println!("SKIPPED: no overlay mount in a user namespace here");
        return;
    }
    let script = format!("{MOUNT} && echo holder ready $$ && exec \"$2/m/sleep\" 600");
    let mut h = Holder::sh(&wrap, &script, &[&dirs[0], &dirs[1]]);
    let out = e.add(&file);
    if h.alive() {
        reported(
            &out,
            h.pid,
            "runs or maps a file of this size on another layer",
        );
    } else {
        // Before Linux 6.8 `maps` shows the file under the overlay.
        assert!(text(&out).contains(&format!("killed [{}]", h.pid)));
    }
}

/// With `xino=on`, and the layers on two file systems, the overlay also gives
/// the file another inode number than the one below it has. Only root may ask
/// for the file behind a mapping; for others the mount alone is the reason.
#[test]
fn a_library_mapped_through_an_overlay_is_reported() {
    let e = Env::new();
    let Some(wrap) = userns(OTHER_MOUNTS) else {
        return;
    };
    let file = e.path("lower/lib.so");
    fs::create_dir(file.parent().unwrap()).unwrap();
    for opt in ["", ",xino=on"] {
        fs::write(&file, [0x90u8; 4096]).unwrap();
        // Not the file system of the layer below.
        let shm = tempfile::tempdir_in("/dev/shm").unwrap();
        let mount = format!(
            "mkdir \"$2/u\" \"$2/w\" \"$2/m\" && mount -t overlay o \
             -o \"lowerdir=$1,upperdir=$2/u,workdir=$2/w{opt}\" \"$2/m\""
        );
        let lower = file.parent().unwrap();
        let probe = tempfile::tempdir_in("/dev/shm").unwrap();
        let mounted = Command::new(wrap[0])
            .args(&wrap[1..])
            .args(["sh", "-c", &mount, "sh"])
            .args([lower, probe.path()])
            .status()
            .unwrap();
        if !mounted.success() {
            println!("SKIPPED: no overlay mount with {opt:?} in a user namespace here");
            continue;
        }
        let script = format!(
            "{mount} && export {HOLD}=\"map:$2/m/lib.so\" && \
             exec \"$3\" --exact child_holds --nocapture"
        );
        let this = std::env::current_exe().unwrap();
        let mut h = Holder::sh(&wrap, &script, &[lower, shm.path(), &this]);
        let out = e.add(&file);
        let t = text(&out);
        if h.alive() {
            assert!(!out.status.success(), "{opt:?}: exit 0: {t}");
            let named = [
                "runs or maps a file of this size on another layer",
                "maps a file on an overlay",
            ]
            .map(|why| format!("{} ({why})", h.pid));
            assert!(named.iter().any(|n| t.contains(n)), "{opt:?}: {t}");
        } else {
            // Before Linux 6.8 `maps` shows the file under the overlay.
            assert!(t.contains(&format!("killed [{}]", h.pid)), "{opt:?}: {t}");
        }
    }
}

#[test]
fn a_copy_in_a_memfd_is_spared_and_reported() {
    let e = Env::new();
    let file = e.sleep_at("sleep");
    let mut h = Holder::this(&[], "memfd", &file);
    let out = e.add(&file);
    assert!(h.alive(), "{}", text(&out));
    reported(
        &out,
        h.pid,
        "runs or maps a file of this size on another layer",
    );
}

#[test]
fn a_script_that_is_still_open_is_reported() {
    let e = Env::new();
    let file = e.path("script");
    fs::write(&file, "#!/bin/sh\nsleep 600\n").unwrap();
    let mut h = Holder::this(&[], "open", &file);
    let out = e.add(&file);
    assert!(h.alive(), "{}", text(&out));
    reported(&out, h.pid, "has the file open");
}

/// A daemon that crashed leaves its pid in `status.json`, and another process
/// can have that pid by now. It is spared, since an updated daemon looks the
/// same from here, but not in silence.
#[test]
fn a_holder_with_the_pid_of_an_old_status_file_is_reported() {
    let e = Env::new();
    let file = e.sleep_at("sleep");
    let mut h = Holder::sh(&[], RUN, &[&file]);
    let status = format!("{{\"pid\": {}}}", h.pid);
    fs::write(e.0.path().join("run/status.json"), status).unwrap();
    let out = e.add(&file);
    assert!(h.alive(), "{}", text(&out));
    let why = "status.json has this pid for the daemon, but it runs another program";
    reported(&out, h.pid, why);
    let t = text(&out);
    assert!(t.contains("1 process(es) still hold the file"), "{t}");
}

fn map_exec(f: &File) {
    // SAFETY: a new private mapping at an address the kernel picks.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            f.as_raw_fd(),
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED);
}

/// Starts a process whose first thread ends, and traces the other until that
/// has ended too. Returns the process, which stays like that.
fn traces_a_thread_to_its_end(path: &str) -> Child {
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args(["--exact", "child_holds", "--nocapture"])
        .env(HOLD, format!("two-threads:{path}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let (mut line, mut tid) = (String::new(), None);
    while tid.is_none() {
        line.clear();
        assert_ne!(out.read_line(&mut line).unwrap(), 0);
        tid = line
            .split_once("thread ")
            .and_then(|(_, n)| n.trim().parse().ok());
    }
    let tid: libc::pid_t = tid.unwrap();
    // SAFETY: traces a thread of this process's own child.
    let r = unsafe { libc::ptrace(libc::PTRACE_SEIZE, tid, 0, 0) };
    assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
    drop(child.stdin.take());
    let pid = child.id();
    let ended = |tid: u32| {
        let stat = fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat"));
        stat.is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, s)| s.starts_with('Z')))
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !(ended(pid) && ended(tid as u32)) {
        assert!(Instant::now() < deadline, "the threads did not end");
        std::thread::sleep(Duration::from_millis(10));
    }
    child
}

/// Goes on with `rest` in a thread of its own, and ends the first thread of
/// this process and the one that calls.
fn end_first_thread(rest: impl FnOnce() + Send + 'static) -> ! {
    extern "C" fn end_thread(_: libc::c_int) {
        // SAFETY: ends the calling thread alone, without unwinding; the
        // process is only killed after this.
        unsafe { libc::syscall(libc::SYS_exit, 0) };
    }
    let first = std::process::id();
    // SAFETY: the handler makes one system call.
    unsafe {
        libc::signal(
            libc::SIGUSR1,
            end_thread as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
    }
    std::thread::spawn(move || {
        // SAFETY: a signal to the first thread of this process.
        unsafe { libc::syscall(libc::SYS_tgkill, first, first, libc::SIGUSR1) };
        rest();
    });
    end_thread(0);
    unreachable!()
}

/// Not a test of its own: the holder process of the others.
#[test]
fn child_holds() {
    let Ok(v) = std::env::var(HOLD) else { return };
    let (what, path) = v.split_once(':').unwrap();
    let f = File::open(path).unwrap();
    let mut pid = std::process::id();
    match what {
        "tracer" => pid = traces_a_thread_to_its_end(path).id(),
        "two-threads" => end_first_thread(|| {
            // SAFETY: plain syscall; no arguments.
            println!("thread {}", unsafe { libc::syscall(libc::SYS_gettid) });
            let _ = std::io::stdin().read(&mut [0]);
            // SAFETY: ends the calling thread alone, the last one.
            unsafe { libc::syscall(libc::SYS_exit, 0) };
        }),
        _ => {}
    }
    println!("{READY}{pid}");
    match what {
        "open" | "tracer" => std::thread::sleep(Duration::from_secs(600)),
        "map" | "map-leader-exits" => {
            map_exec(&f);
            drop(f);
            if what == "map" {
                std::thread::spawn(|| std::thread::sleep(Duration::from_secs(600)));
                std::thread::sleep(Duration::from_secs(600));
            }
            end_first_thread(|| std::thread::sleep(Duration::from_secs(600)));
        }
        "memfd" => {
            // SAFETY: the name is NUL-terminated.
            let fd = unsafe { libc::memfd_create(c"sleep".as_ptr(), 0) };
            assert!(fd >= 0);
            let to = format!("/proc/self/fd/{fd}");
            fs::write(&to, fs::read(path).unwrap()).unwrap();
            // `sleep` can be one name of a program that goes by argv[0].
            let err = Command::new(&to).arg0("sleep").arg("600").exec();
            panic!("{err}");
        }
        _ => panic!("{what}"),
    }
}
