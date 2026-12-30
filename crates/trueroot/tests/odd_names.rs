//! Names that are not UTF-8.
//!
//! A process name, a file name, a mount point and the name field of a user
//! are bytes that somebody else chose. None of them may stop the daemon
//! from reading the rest of the file they stand in.
//!
//! Nothing here needs root, BPF or a daemon. The tests of a whole read of
//! `/proc/self/mountinfo` and `/etc/passwd` run in a user and mount
//! namespace of their own, and say so when the host allows none.

use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use trueroot::av::deny_gc::Probe;
use trueroot::av::holders::{Never, Target, holders, still_holds};
use trueroot::av::opener::{HangFs, MountView};
use trueroot::entity::{stat_start_ticks, verified_cwd};
use trueroot::response::kill::{self, Stop};
use trueroot::response::pidfd::PidfdSignaller;
use trueroot::response::{Enumerator, MemberRec, SignalResult, Signaller};
use trueroot::seed::ns_per_tick;
use trueroot_common::fsid::Mounts;
use trueroot_common::{SessionRef, TaskLineage};
use trueroot_events::{Closure, Enumeration, Outcome};

// ---------------------------------------------------------------------------
// /proc/<pid>/stat: the process name is raw bytes

const NO_SESSION: SessionRef = SessionRef {
    root_tgid: 0,
    _pad: 0,
    root_start_ns: 0,
};
const TARGET: SessionRef = SessionRef {
    root_tgid: 4200,
    _pad: 0,
    root_start_ns: 900,
};

fn in_target() -> TaskLineage {
    TaskLineage {
        tags: 1,
        orphan_of: 0,
        child_tags: 0,
        parent_tgid_at_fork: 1,
        agent_session: TARGET,
        pkg_session: NO_SESSION,
        web_session: NO_SESSION,
    }
}

/// Kills the child when the test ends, however it ends.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn in_path(name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{name} is not in PATH"))
}

/// A shell that waits for input, run through a link called `name`: the
/// kernel takes the process name from the path that was executed. No
/// privilege is needed. (Not `sleep`: the coreutils that are one program
/// set the process name again after they start.)
fn waiter(dir: &Path, name: &[u8]) -> Reaped {
    let link = dir.join(OsStr::from_bytes(name));
    std::os::unix::fs::symlink(in_path("sh"), &link).unwrap();
    let child = Command::new(&link)
        .arg0("sh")
        .args(["-c", "read x"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let child = Reaped(child);
    std::thread::sleep(Duration::from_millis(100));
    assert!(has_name(child.0.id(), name), "the name was set and stays");
    child
}

/// `/proc/<pid>/stat` holds `(name)`, byte for byte.
fn has_name(pid: u32, name: &[u8]) -> bool {
    let stat = fs::read(format!("/proc/{pid}/stat")).unwrap();
    let want = [b"(", name, b")"].concat();
    stat.windows(want.len()).any(|w| w == want)
}

fn start_ns(pid: u32) -> u64 {
    let stat = fs::read(format!("/proc/{pid}/stat")).unwrap();
    stat_start_ticks(&String::from_utf8_lossy(&stat)).unwrap() * ns_per_tick()
}

/// Lists one member for as long as it is there, as the BPF iterator does.
struct One(MemberRec);

impl Enumerator for One {
    fn members(&mut self, _: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
        let alive = fs::read(format!("/proc/{}/stat", self.0.tgid)).is_ok();
        Ok((
            if alive { vec![self.0] } else { Vec::new() },
            Enumeration::Iterator,
        ))
    }
}

/// A signaller whose lineage lookup says every process is in the session:
/// all that BPF task storage would add.
fn signaller() -> PidfdSignaller {
    PidfdSignaller::with_lineage(TARGET, Box::new(|_| Ok(Some(in_target()))))
}

/// Runs the real kill loop on one member with that process name. Returns
/// what it reported and whether the process survived.
fn kill_lineage_of(name: &[u8], closure: Closure, listing_has_start: bool) -> (Outcome, u64, bool) {
    let t = tempfile::tempdir().unwrap();
    let mut child = waiter(t.path(), name);
    let tgid = child.0.id();
    let member = MemberRec {
        tgid,
        // The LINEAGE_BY_TGID mirror has no start time.
        start_ns: if listing_has_start { start_ns(tgid) } else { 0 },
        threads: 1,
    };
    let r = kill::run(
        &mut One(member),
        &mut signaller(),
        TARGET,
        closure,
        Stop::FIRST,
        false,
        &|| Some(0),
        Instant::now() + Duration::from_secs(5),
        &std::thread::sleep,
    );
    std::thread::sleep(Duration::from_millis(100));
    let alive = child.0.try_wait().unwrap().is_none();
    assert!(!alive || has_name(tgid, name));
    (r.outcome, r.killed, alive)
}

#[test]
fn control_kill_lineage_kills_a_member_with_an_ascii_name() {
    for closure in [Closure::Full, Closure::None] {
        for start in [true, false] {
            let got = kill_lineage_of(b"plain", closure, start);
            assert_eq!(got, (Outcome::Complete, 1, false), "{closure:?} {start}");
        }
    }
}

#[test]
fn kill_lineage_kills_a_member_whose_name_is_not_utf8() {
    let mut wrong = Vec::new();
    for closure in [Closure::Full, Closure::None] {
        for start in [true, false] {
            let (outcome, killed, alive) = kill_lineage_of(b"\xff", closure, start);
            if alive {
                wrong.push(format!(
                    "closure {closure:?}, listing with start time {start}: \
                     outcome {outcome:?}, killed {killed}, process still alive"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_live_process_whose_name_is_not_utf8_has_a_state() {
    let t = tempfile::tempdir().unwrap();
    let child = waiter(t.path(), b"\xff");
    let m = MemberRec {
        tgid: child.0.id(),
        start_ns: start_ns(child.0.id()),
        threads: 1,
    };
    assert!(
        signaller().state(&m).is_some(),
        "state() is None: \"the process is gone\", but pid {} runs",
        m.tgid
    );
}

#[test]
fn control_verified_cwd_of_a_process_with_an_ascii_name() {
    let t = tempfile::tempdir().unwrap();
    let child = waiter(t.path(), b"plain");
    let pid = child.0.id();
    assert_eq!(
        verified_cwd(pid, start_ns(pid)),
        Some(t.path().canonicalize().unwrap())
    );
}

#[test]
fn verified_cwd_of_a_process_whose_name_is_not_utf8() {
    let t = tempfile::tempdir().unwrap();
    let child = waiter(t.path(), b"\xff");
    let pid = child.0.id();
    assert_eq!(
        verified_cwd(pid, start_ns(pid)),
        Some(t.path().canonicalize().unwrap())
    );
}

// ---------------------------------------------------------------------------
// /proc/<pid>/maps: file names are raw bytes

/// A private mapping of `path`, for as long as it lives.
struct Mapped(*mut libc::c_void);

impl Mapped {
    fn new(path: &Path, prot: libc::c_int) -> Self {
        let f = File::open(path).unwrap();
        // SAFETY: a new private file mapping at an address the kernel picks.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                prot,
                libc::MAP_PRIVATE,
                f.as_raw_fd(),
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED, "{}", std::io::Error::last_os_error());
        Self(p)
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: the mapping `new` made; nothing refers to it.
        unsafe { libc::munmap(self.0, 4096) };
    }
}

/// Whether the holder search finds this process, which maps a matched file
/// executable (as a library is) and `other` read-only.
fn finds_holder_that_also_maps(other: &[u8]) -> (bool, bool) {
    let t = tempfile::tempdir().unwrap();
    let bad = t.path().join("bad.so");
    let other = t.path().join(OsStr::from_bytes(other));
    for p in [&bad, &other] {
        fs::write(p, [0x90u8; 4096]).unwrap();
    }
    let key = Mounts::read().unwrap().inode_key_for(&bad).unwrap();
    let file = File::open(&bad).unwrap();
    let target = Target::new(std::os::fd::AsFd::as_fd(&file), key).unwrap();
    let _bad = Mapped::new(&bad, libc::PROT_READ | libc::PROT_EXEC);
    let _other = Mapped::new(&other, libc::PROT_READ);
    let me = std::process::id();
    let proc_root = Path::new("/proc");
    (
        holders(proc_root, &target, &Never::default())
            .unwrap()
            .holders
            .contains(&me),
        still_holds(proc_root, me, &target),
    )
}

#[test]
fn a_mapped_file_whose_name_is_not_utf8_does_not_hide_a_holder() {
    // The control is in the same test: both use this process's own maps.
    assert_eq!(finds_holder_that_also_maps(b"data"), (true, true));
    assert_eq!(
        finds_holder_that_also_maps(b"\xff"),
        (true, true),
        "(holders, still_holds) with one more mapping, of a file named \\xff"
    );
}

// ---------------------------------------------------------------------------
// /proc/self/mountinfo: mount points are raw bytes but for space, tab,
// newline and backslash

const IN_CHILD: &str = "TRUEROOT_ODD_NAMES_CHILD";

/// This test binary, to run `test` alone with `value` in [`IN_CHILD`].
fn rerun(test: &str, value: &Path) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", test, "--nocapture"])
        .env(IN_CHILD, value);
    c
}

fn assert_passed(out: &std::process::Output) {
    assert!(
        out.status.success(),
        "in the child:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Runs `test` again in a user and mount namespace of its own, after `mount`
/// ran there. A host that lets this user make no such namespace skips it.
fn rerun_in_namespace(
    test: &str,
    value: &Path,
    mount: impl Fn() -> std::io::Result<()> + Send + Sync + 'static,
) {
    // SAFETY: no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let uid_map = format!("0 {uid} 1");
    let gid_map = format!("0 {gid} 1");
    let mut c = rerun(test, value);
    let setup = move || -> std::io::Result<()> {
        // SAFETY: a plain syscall.
        if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        fs::write("/proc/self/setgroups", "deny")?;
        fs::write("/proc/self/uid_map", &uid_map)?;
        fs::write("/proc/self/gid_map", &gid_map)?;
        mount()
    };
    // SAFETY: this process has threads, but `setup` takes no lock another
    // thread may hold but the allocator's, which the C library resets in a
    // forked child.
    unsafe { c.pre_exec(setup) };
    match c.output() {
        Ok(out) => assert_passed(&out),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("SKIPPED {test}: no user namespace with a mount on this host: {e}");
        }
        Err(e) => panic!("{test}: {e}"),
    }
}

fn mount(
    from: &CString,
    to: &CString,
    fs_type: &CString,
    flags: libc::c_ulong,
) -> std::io::Result<()> {
    // SAFETY: NUL-terminated strings that outlive the call; no data.
    let r = unsafe {
        libc::mount(
            from.as_ptr(),
            to.as_ptr(),
            fs_type.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn c_path(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap()
}

#[test]
fn a_mount_point_that_is_not_utf8_leaves_the_mount_table_readable() {
    let Some(point) = std::env::var_os(IN_CHILD) else {
        let t = tempfile::tempdir().unwrap();
        let point = t
            .path()
            .canonicalize()
            .unwrap()
            .join(OsStr::from_bytes(b"\xff"));
        fs::create_dir(&point).unwrap();
        let (tmpfs, to) = (c"tmpfs".to_owned(), c_path(&point));
        return rerun_in_namespace(
            "a_mount_point_that_is_not_utf8_leaves_the_mount_table_readable",
            &point,
            move || mount(&tmpfs, &to, &tmpfs, 0),
        );
    };
    let raw = fs::read("/proc/self/mountinfo").unwrap();
    let name = point.as_bytes();
    assert!(
        raw.windows(name.len()).any(|w| w == name),
        "the kernel shows the mount point byte for byte"
    );
    let text = |r: std::io::Result<()>| r.map_err(|e| e.to_string());
    assert_eq!(
        (
            text(Mounts::read().map(|_| ())),
            text(MountView::read().map(|_| ())),
            text(Probe::read().map(|_| ())),
        ),
        (Ok(()), Ok(()), Ok(())),
        "(Mounts, MountView, Probe)"
    );
}

#[test]
fn mount_points_are_cut_only_where_the_kernel_puts_a_space() {
    let mut wrong = Vec::new();
    for c in ['\x0b', '\x0c', '\r', '\u{a0}'] {
        let point = format!("/home/u/a{c}b");
        let text = format!(
            "22 1 253:1 / / rw,relatime shared:1 - ext4 /dev/x rw\n\
             99 22 0:55 / {point} rw,nosuid,nodev - fuse.sshfs h: rw\n"
        );
        if !HangFs::from_mountinfo(&text).is_hang(&Path::new(&point).join("f")) {
            wrong.push(format!("{point:?}"));
        }
    }
    assert!(wrong.is_empty(), "not seen as FUSE: {}", wrong.join(", "));
}

#[test]
fn a_mount_point_that_is_not_utf8_keeps_its_bytes() {
    let point = b"/home/u/a\xffb";
    let text = [
        &b"22 1 253:1 / / rw,relatime shared:1 - ext4 /dev/x rw\n99 22 0:55 / "[..],
        point,
        b" rw,nosuid,nodev - fuse.sshfs h: rw\n",
    ]
    .concat();
    let view = MountView::parse(&text);
    let on = |p: &[u8]| {
        view.hang
            .is_hang(&Path::new(OsStr::from_bytes(p)).join("f"))
    };
    assert!(on(point));
    assert!(!on(b"/home/u/a\xfeb"), "another name is another place");
    assert!(!on("/home/u/a\u{fffd}b".as_bytes()));
}

// ---------------------------------------------------------------------------
// /etc/passwd: chfn lets a user put any byte into some fields of its line

#[test]
fn a_user_name_that_is_not_utf8_stops_no_policy_load() {
    const TEST: &str = "a_user_name_that_is_not_utf8_stops_no_policy_load";
    if std::env::var_os(IN_CHILD).is_none() {
        let t = tempfile::tempdir().unwrap();
        let copy = t.path().join("passwd");
        fs::write(
            &copy,
            b"root:x:0:0:root:/root:/bin/sh\nbob:x:1001:1001:a\xff:/home/bob:/bin/sh\n",
        )
        .unwrap();
        let (from, to) = (c_path(&copy), c"/etc/passwd".to_owned());
        return rerun_in_namespace(TEST, &copy, move || {
            mount(&from, &to, &c"none".to_owned(), libc::MS_BIND)
        });
    }
    let policy = trueroot::policy_maps::compile_source(
        trueroot::policy_maps::SHIPPED,
        &trueroot_policy::SelfPaths::default(),
    );
    assert_eq!(
        (
            policy.map(|_| ()).map_err(|e| e.to_string()),
            trueroot::fim::watch::system_homes()
        ),
        (
            Ok(()),
            vec![PathBuf::from("/root"), PathBuf::from("/home/bob")]
        ),
        "(the shipped policy compiled, the homes file integrity watches)"
    );
}

// ---------------------------------------------------------------------------
// A process that cannot be read is not a process that is gone

/// No descriptor can be opened from here on: reads of `/proc` fail with
/// EMFILE. For a process that runs one test only.
fn no_more_files() {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a valid rlimit.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &none) }, 0);
}

/// `kill_lineage` reports what is left of the members this calls gone, so a
/// failed read must leave the member live or failed.
#[test]
fn a_live_process_whose_stat_cannot_be_read_is_not_gone() {
    const TEST: &str = "a_live_process_whose_stat_cannot_be_read_is_not_gone";
    let Some(when) = std::env::var_os(IN_CHILD) else {
        for when in [
            "before the state",
            "after the pidfd, state",
            "after the pidfd, signal",
        ] {
            assert_passed(&rerun(TEST, Path::new(when)).output().unwrap());
        }
        return;
    };
    let t = tempfile::tempdir().unwrap();
    let child = waiter(t.path(), b"plain");
    let m = MemberRec {
        tgid: child.0.id(),
        start_ns: start_ns(child.0.id()),
        threads: 1,
    };
    let mut s = PidfdSignaller::with_lineage(
        TARGET,
        Box::new(|_| {
            // The pidfd is open; `/proc/<pid>/stat` is read next.
            no_more_files();
            Ok(Some(in_target()))
        }),
    );
    match when.to_str().unwrap() {
        "before the state" => {
            no_more_files();
            assert_eq!(s.state(&m), Some('?'));
        }
        "after the pidfd, state" => assert_eq!(s.state(&m), Some('?')),
        _ => {
            let got = s.signal(&m, 0);
            assert!(matches!(got, SignalResult::Failed(_)), "{got:?}");
        }
    }
}
