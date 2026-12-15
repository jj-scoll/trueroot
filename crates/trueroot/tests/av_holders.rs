//! W2 Task 15: holder search and pidfd kill.
//!
//! The kill tests signal only children this test spawned (owner ruling,
//! 2026-12-09), and `kill_candidates` checks each one through a pidfd
//! before it signals.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use trueroot::av::holders::{holders, kill_candidates, never_list_in, parse_maps, still_holds};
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

fn file(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, name).unwrap();
    p
}

/// A fake `/proc/<pid>` with an `exe` link to `exe` (none when `None`)
/// and a `maps` file.
fn fake_pid(root: &Path, pid: u32, exe: Option<&Path>, maps: &str) {
    let d = root.join(pid.to_string());
    fs::create_dir_all(&d).unwrap();
    if let Some(e) = exe {
        symlink(e, d.join("exe")).unwrap();
    }
    fs::write(d.join("maps"), maps).unwrap();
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
        vec![
            (encode_kernel_dev(0xfd, 1), 1311, false),
            (encode_kernel_dev(0xfd, 1), 1311, true),
            (encode_kernel_dev(0x08, 0x12), 99, true),
        ]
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
    fake_pid(&root, 102, Some(&other), &map_line(key, false));
    fake_pid(&root, 103, Some(&other), "");
    fs::create_dir_all(root.join("self")).unwrap();
    let mut got = holders(&root, key, &[]);
    got.sort_unstable();
    assert_eq!(got, vec![100, 101], "a non-exec mapping does not hold");
    assert!(still_holds(&root, 101, key));
    assert!(!still_holds(&root, 102, key));
    assert!(!still_holds(&root, 999, key), "absent pid");
}

#[test]
fn pid_1_and_never_list_are_skipped() {
    let t = tmp();
    let bad = file(t.path(), "bad");
    let key = key_of(&bad);
    let root = t.path().join("proc");
    for pid in [1, 200, 201] {
        fake_pid(&root, pid, Some(&bad), "");
    }
    assert_eq!(holders(&root, key, &[200]), vec![201]);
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
    assert!(holders(&root, key, &[]).is_empty());
}

#[test]
fn never_list_holds_every_process_running_our_binary() {
    let t = tmp();
    let ours = file(t.path(), "trueroot");
    let other = file(t.path(), "other");
    let root = t.path().join("proc");
    fake_pid(&root, 10, Some(&ours), "");
    fake_pid(&root, 11, Some(&ours), "");
    fake_pid(&root, 12, Some(&other), "");
    fake_pid(&root, 13, None, "");
    let mut got = never_list_in(&root, key_of(&ours), &[77]);
    got.sort_unstable();
    assert_eq!(got, vec![10, 11, 77]);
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
    let key = key_of(&sleep);
    let mut child = Reap(spawn_sleep(&sleep));
    wait_exec(&child.0, &sleep);
    // In this fake /proc the child's exe is another file: the re-check
    // after the pidfd is held says it no longer holds.
    let other = file(t.path(), "other");
    let root = t.path().join("proc");
    fake_pid(&root, child.0.id(), Some(&other), "");
    assert!(kill_candidates(&root, &[child.0.id()], key).is_empty());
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
    let key = key_of(&sleep);
    let mut holder = Reap(spawn_sleep(&sleep));
    let mut unrelated = Reap(Command::new("sleep").arg("30").spawn().unwrap());
    wait_exec(&holder.0, &sleep);
    let killed = kill_candidates(Path::new("/proc"), &[holder.0.id(), unrelated.0.id()], key);
    assert_eq!(killed, vec![holder.0.id()]);
    assert_eq!(exit_signal(&mut holder.0), Some(libc::SIGKILL));
    assert!(
        unrelated.0.try_wait().unwrap().is_none(),
        "unrelated child must be alive"
    );
}
