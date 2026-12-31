//! W2 Task 15: holder search and pidfd kill.
//!
//! The kill tests signal only children this test spawned (owner ruling,
//! 2026-12-09), and `kill_candidates` checks each one through a pidfd
//! before it signals.

use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use trueroot::av::holders::{
    FileId, Mapping, Never, Target, holders, kill_candidates, parse_maps, still_holds,
};
use trueroot_common::InodeKey;
use trueroot_common::fsid::{Mounts, encode_kernel_dev};

fn tmp() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("avh")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

fn key_of(p: &Path) -> InodeKey {
    Mounts::read().unwrap().inode_key_for(p).unwrap()
}

fn target(p: &Path) -> Target {
    let f = fs::File::open(p).unwrap();
    Target::new(f.as_fd(), key_of(p)).unwrap()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn file(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, name).unwrap();
    p
}

/// A fake `/proc/<pid>` with an `exe` link to `exe` (none when `None`), a
/// `maps` file, and the `stat` of a process that started at 1.
fn fake_pid(root: &Path, pid: u32, exe: Option<&Path>, maps: &str) {
    let d = root.join(pid.to_string());
    fs::create_dir_all(&d).unwrap();
    if let Some(e) = exe {
        symlink(e, d.join("exe")).unwrap();
    }
    fs::write(d.join("maps"), maps).unwrap();
    let stat = format!("{pid} (a) S {}1 0\n", "0 ".repeat(18));
    fs::write(d.join("stat"), stat).unwrap();
}

/// The link of [`map_line`]'s mapping, to `file`.
fn map_file(root: &Path, pid: u32, file: &Path) {
    let d = root.join(pid.to_string()).join("map_files");
    fs::create_dir(&d).unwrap();
    symlink(file, d.join("7f0000000000-7f0000001000")).unwrap();
}

/// A maps line mapping `key`'s file, executable or not.
fn map_line(key: InodeKey, exec: bool) -> String {
    let (maj, min) = (key.dev >> 20, key.dev & 0xfffff);
    let perms = if exec { "r-xp" } else { "r--p" };
    format!(
        "7f0000000000-7f0000001000 {perms} 00000000 {maj:x}:{min:02x} {} /x\n",
        key.ino
    )
}

#[test]
fn maps_line_parsing() {
    let text = "\
55d0c0a00000-55d0c0a02000 r--p 00000000 fd:01 1311 /usr/bin/cat
55d0c0a02000-55d0c0a07000 r-xp 00002000 fd:01 1311 /usr/bin/cat
7ffd1c3e0000-7ffd1c401000 rw-p 00000000 00:00 0                          [stack]
7f1e2c000000-7f1e2c021000 rw-p 00000000 00:00 0
7f1e2d000000-7f1e2d100000 r-xp 00000000 08:12 99 /tmp/gone (deleted)
";
    assert_eq!(
        parse_maps(text),
        [
            (0x55d0_c0a0_0000, 0x2000, false, 0, (0xfd, 1), 1311),
            (0x55d0_c0a0_2000, 0x5000, true, 0x2000, (0xfd, 1), 1311),
            (0x7f1e_2d00_0000, 0x10_0000, true, 0, (0x08, 0x12), 99),
        ]
        .map(|(start, len, exec, offset, (maj, min), ino)| Mapping {
            start,
            end: start + len,
            exec,
            offset,
            key: InodeKey {
                dev: encode_kernel_dev(maj, min),
                ino,
            },
        })
    );
    assert!(parse_maps("garbage\n\n").is_empty());
}

#[test]
fn holder_by_exe_and_by_exec_mapping() {
    let t = tmp();
    let bad = file(t.path(), "bad");
    let other = file(t.path(), "other");
    let key = key_of(&bad);
    let root = t.path().join("proc");
    fake_pid(&root, 100, Some(&bad), "");
    fake_pid(&root, 101, Some(&other), &map_line(key, true));
    map_file(&root, 101, &bad);
    fake_pid(&root, 102, Some(&other), &map_line(key, false));
    fake_pid(&root, 103, Some(&other), "");
    fs::create_dir_all(root.join("self")).unwrap();
    let t = target(&bad);
    let mut got = holders(&root, &t, &Never::default()).unwrap();
    got.holders.sort_unstable();
    assert_eq!(
        got.holders,
        vec![100, 101],
        "a non-exec mapping does not hold"
    );
    assert_eq!(got.undecided(), None);
    assert!(still_holds(&root, 101, &t));
    assert!(!still_holds(&root, 102, &t));
    assert!(!still_holds(&root, 999, &t), "absent pid");
}

/// Pid 1 is found and named, and never signalled.
#[test]
fn pid_1_is_never_killed() {
    let t = tmp();
    let bad = file(t.path(), "bad");
    let root = t.path().join("proc");
    fake_pid(&root, 1, Some(&bad), "");
    let found = holders(&root, &target(&bad), &Never::default()).unwrap();
    assert_eq!(found.holders, Vec::<u32>::new());
    let text = "process(es) that hold the file, not killed: 1 (it is the init process)";
    assert_eq!(found.undecided().as_deref(), Some(text));
    let (killed, late) = kill_candidates(&root, &[1], &target(&bad), soon());
    assert!(killed.is_empty() && late.is_empty());
}

/// A process that has `file` open, and runs `exe`.
fn fake_reader(root: &Path, pid: u32, exe: &Path, file: &Path) {
    fake_pid(root, pid, Some(exe), "");
    let fds = root.join(pid.to_string()).join("fd");
    fs::create_dir(&fds).unwrap();
    symlink(file, fds.join("3")).unwrap();
}

/// Those that are never killed are named when they hold the file, except this
/// command and the daemon itself. A worker has a file open to scan it.
#[test]
fn a_holder_that_is_never_killed_is_named() {
    let t = tmp();
    let ours = file(t.path(), "trueroot");
    let other = file(t.path(), "another program");
    let bad = file(t.path(), "a script");
    let key = key_of(&bad);
    let root = t.path().join("proc");
    let holder = |pid, exe| {
        fake_pid(&root, pid, Some(exe), &map_line(key, true));
        map_file(&root, pid, &bad);
    };
    for pid in [10, 11, 12] {
        holder(pid, &ours);
    }
    fake_reader(&root, 13, &ours, &bad);
    fake_pid(&root, 14, None, "");
    holder(20, &other);
    let find = |daemon| Never::find(&root, FileId::of(&ours), 10, daemon);

    let mut never = find(Some(11));
    never.own.sort_unstable();
    never.skip.sort_unstable();
    let want = Never {
        skip: vec![10, 11],
        own: vec![12, 13],
        claimed: None,
    };
    assert_eq!(never, want);
    let found = holders(&root, &target(&bad), &never).unwrap();
    assert_eq!(found.holders, vec![20]);
    let text = "process(es) that hold the file, not killed: 12 (it runs trueroot)";
    assert_eq!(found.undecided().as_deref(), Some(text));

    // The pid in `status.json` belongs to another program.
    let never = find(Some(20));
    assert_eq!((&never.skip, never.claimed), (&vec![10], Some(20)));
    let found = holders(&root, &target(&bad), &never).unwrap();
    assert!(found.holders.is_empty());
    let mut spared: Vec<u32> = found.spared.iter().map(|(pid, _)| *pid).collect();
    spared.sort_unstable();
    assert_eq!(spared, vec![11, 12, 20]);

    // The same process, when it only has the file open.
    fs::remove_dir_all(root.join("20")).unwrap();
    fake_reader(&root, 20, &other, &bad);
    let found = holders(&root, &target(&bad), &never).unwrap();
    assert_eq!(found.maybe, vec![(20, "has the file open")]);
    assert_eq!(find(Some(10)).claimed, None);
    assert_eq!(find(None).skip, vec![10]);
}

/// No answer is not the answer "none".
#[test]
fn a_proc_that_cannot_be_listed_is_an_error() {
    let t = tmp();
    let bad = file(t.path(), "bad");
    assert!(holders(&t.path().join("none"), &target(&bad), &Never::default()).is_err());
}

#[test]
fn kernel_thread_without_exe_is_skipped() {
    let t = tmp();
    let bad = file(t.path(), "bad");
    let key = key_of(&bad);
    let root = t.path().join("proc");
    // A maps line naming the file, but no `exe`: not a process to kill.
    fake_pid(&root, 2, None, &map_line(key, true));
    fake_pid(&root, 300, None, &map_line(key, true));
    let found = holders(&root, &target(&bad), &Never::default()).unwrap();
    assert_eq!((found.holders.len(), found.undecided()), (0, None));
}

/// `sleep` from `PATH`, copied to `dir/sleep` so its inode is the test's
/// own (coreutils may be multi-call: the copy keeps the name `sleep`).
fn sleep_copy(dir: &Path) -> PathBuf {
    let path = std::env::var_os("PATH").unwrap();
    let src = std::env::split_paths(&path)
        .map(|d| d.join("sleep"))
        .find(|p| p.is_file())
        .expect("sleep on PATH");
    let dst = dir.join("sleep");
    fs::copy(fs::canonicalize(src).unwrap(), &dst).unwrap();
    dst
}

/// Spawns `exe 30`, retrying while exec says ETXTBSY: a child another test
/// thread forked while `fs::copy` held `exe` open for writing keeps that
/// descriptor until its own exec, and until then `exe` cannot be exec'd.
fn spawn_sleep(exe: &Path) -> Child {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match Command::new(exe).arg("30").spawn() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            r => return r.unwrap(),
        }
    }
}

/// Waits until `child` has exec'd `exe` (its `/proc/<pid>/exe` names it).
fn wait_exec(child: &Child, exe: &Path) {
    let link = format!("/proc/{}/exe", child.id());
    let deadline = Instant::now() + Duration::from_secs(5);
    while fs::read_link(&link).ok().as_deref() != Some(exe) {
        assert!(Instant::now() < deadline, "{link} never named {exe:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Reaps `child` within 5 s; `Some(signal)` when it was killed by one.
fn exit_signal(child: &mut Child) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return st.signal();
        }
        assert!(
            Instant::now() < deadline,
            "child {} still running",
            child.id()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct Reap(Child);

impl Drop for Reap {
    fn drop(&mut self) {
        // Only our own child: kill and reap it so no sleeper outlives the test.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn kill_spares_a_candidate_that_no_longer_holds() {
    let t = tmp();
    let sleep = sleep_copy(t.path());
    let mut child = Reap(spawn_sleep(&sleep));
    wait_exec(&child.0, &sleep);
    // In this fake /proc the child's exe is another file: the re-check
    // after the pidfd is held says it no longer holds.
    let other = file(t.path(), "other");
    let root = t.path().join("proc");
    fake_pid(&root, child.0.id(), Some(&other), "");
    let (killed, late) = kill_candidates(&root, &[child.0.id()], &target(&sleep), soon());
    assert!(killed.is_empty() && late.is_empty());
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "spared child must be alive"
    );
}

#[test]
fn kill_takes_a_candidate_that_still_holds() {
    let t = tmp();
    let sleep = sleep_copy(t.path());
    let mut holder = Reap(spawn_sleep(&sleep));
    let mut unrelated = Reap(Command::new("sleep").arg("30").spawn().unwrap());
    wait_exec(&holder.0, &sleep);
    let both = [holder.0.id(), unrelated.0.id()];
    let (killed, late) = kill_candidates(Path::new("/proc"), &both, &target(&sleep), soon());
    assert_eq!((killed, late.len()), (vec![holder.0.id()], 0));
    assert_eq!(exit_signal(&mut holder.0), Some(libc::SIGKILL));
    assert!(
        unrelated.0.try_wait().unwrap().is_none(),
        "unrelated child must be alive"
    );
}

/// The signal is sent whatever the time is, so the process is given back also
/// when there is none left to wait for its end.
#[test]
fn a_candidate_that_is_killed_without_time_to_wait_is_given_back() {
    let t = tmp();
    let sleep = sleep_copy(t.path());
    let mut holder = Reap(spawn_sleep(&sleep));
    wait_exec(&holder.0, &sleep);
    let pid = holder.0.id();
    let now = Instant::now();
    let (killed, late) = kill_candidates(Path::new("/proc"), &[pid], &target(&sleep), now);
    assert_eq!(exit_signal(&mut holder.0), Some(libc::SIGKILL));
    let late = late.iter().map(|(pid, _)| *pid);
    let given: Vec<u32> = killed.into_iter().chain(late).collect();
    assert_eq!(given, [pid]);
}
