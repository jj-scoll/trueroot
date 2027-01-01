//! Which deny entries belong to a file that is gone: the saved file
//! handles, the pass over the table, and the probe that opens a handle.
//!
//! Opening a handle needs `CAP_DAC_READ_SEARCH`. Without it the probe must
//! answer "unknown" for everything (an entry is never dropped on a guess);
//! `probe_tells_a_live_file_from_a_dead_one` checks that answer then, and
//! the real ones where the capability is there (the VM scenarios run as
//! root).

use std::fs::{self, File};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use trueroot::av::cache::Cookie;
use trueroot::av::deny_gc::{Fate, Handles, Probe, dead, handle_of};
use trueroot::helper;
use trueroot_common::InodeKey;
use trueroot_common::fsid::Mounts;

fn tmp() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("avgc")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn key(ino: u64) -> InodeKey {
    InodeKey { dev: 7, ino }
}

fn cookie(n: u64) -> Cookie {
    Cookie {
        ctime_sec: n,
        ctime_nsec: 0,
        size: n,
    }
}

/// A file in `dir` and the handle the kernel gives for it.
fn file_in(dir: &tempfile::TempDir, name: &str) -> (PathBuf, File) {
    let path = dir.path().join(name);
    fs::write(&path, name).unwrap();
    let f = File::open(&path).unwrap();
    (path, f)
}

#[test]
fn a_saved_handle_is_read_back_and_forgotten() {
    let t = tmp();
    let (_, f) = file_in(&t, "a");
    let h = handle_of(f.as_fd()).unwrap();
    let handles = Handles::open(&t.path().join("handles"), euid()).unwrap();
    assert_eq!(handles.get(key(1)), None);
    handles.set(key(1), Some(&h)).unwrap();
    assert_eq!(handles.get(key(1)), Some(h.clone()));
    assert_eq!(handles.keys(), [key(1)]);
    // Read by another instance: it is on disk, as the pinned table's
    // entries outlive the daemon.
    let again = Handles::open(&t.path().join("handles"), euid()).unwrap();
    assert_eq!(again.get(key(1)), Some(h));
    handles.forget(key(1));
    assert_eq!(handles.get(key(1)), None);
    assert!(handles.keys().is_empty());
}

/// Two files have two handles: the handle names the file, not the path.
#[test]
fn handles_differ_between_files_and_agree_between_names() {
    let t = tmp();
    let (a, fa) = file_in(&t, "a");
    let (_, fb) = file_in(&t, "b");
    let link = t.path().join("a-again");
    fs::hard_link(&a, &link).unwrap();
    let ha = handle_of(fa.as_fd()).unwrap();
    assert_ne!(ha, handle_of(fb.as_fd()).unwrap());
    assert_eq!(ha, handle_of(File::open(&link).unwrap().as_fd()).unwrap());
}

/// An entry written for a file with no handle must not inherit the handle
/// of an earlier file with the same inode number: that one is stale, and
/// a stale handle reads as "the file is gone".
#[test]
fn setting_no_handle_forgets_the_old_one() {
    let t = tmp();
    let (_, f) = file_in(&t, "a");
    let handles = Handles::open(&t.path().join("handles"), euid()).unwrap();
    handles
        .set(key(1), Some(&handle_of(f.as_fd()).unwrap()))
        .unwrap();
    handles.set(key(1), None).unwrap();
    assert_eq!(handles.get(key(1)), None);
}

/// The directory is the daemon's alone. A symlink in its place, or a
/// directory another user owns, is refused: the handles in it decide
/// which deny entries are dropped.
#[test]
fn a_handles_dir_that_is_not_the_owners_is_refused() {
    let t = tmp();
    let real = t.path().join("elsewhere");
    fs::create_dir(&real).unwrap();
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(Handles::open(&link, euid()).is_err(), "a symlink");
    let dir = t.path().join("handles");
    fs::create_dir(&dir).unwrap();
    assert!(Handles::open(&dir, euid() + 1).is_err(), "another owner");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(Handles::open(&dir, euid()).is_err(), "writable by others");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(Handles::open(&dir, euid()).is_ok());
}

#[test]
fn a_torn_handle_file_is_no_handle() {
    let t = tmp();
    let (_, f) = file_in(&t, "a");
    let dir = t.path().join("handles");
    let handles = Handles::open(&dir, euid()).unwrap();
    handles
        .set(key(1), Some(&handle_of(f.as_fd()).unwrap()))
        .unwrap();
    let saved = dir.join("7-1");
    let whole = fs::read(&saved).unwrap();
    fs::write(&saved, &whole[..whole.len() - 1]).unwrap();
    assert_eq!(handles.get(key(1)), None);
    fs::write(&saved, b"").unwrap();
    assert_eq!(handles.get(key(1)), None);
}

/// Only what is found dead goes; live and unknown entries stay, and an
/// entry with no saved handle is asked about with none.
#[test]
fn only_dead_entries_are_returned() {
    let t = tmp();
    let (_, f) = file_in(&t, "a");
    let h = handle_of(f.as_fd()).unwrap();
    let handles = Handles::open(&t.path().join("handles"), euid()).unwrap();
    for ino in [1, 2, 3] {
        handles.set(key(ino), Some(&h)).unwrap();
    }
    let entries = [
        (key(1), cookie(1)),
        (key(2), cookie(2)),
        (key(3), cookie(3)),
        (key(4), cookie(4)),
    ];
    let mut asked = Vec::new();
    let gone = dead(&entries, &handles, &mut |k, c, h| {
        asked.push((k, c, h.is_some()));
        match k.ino {
            1 => Fate::Live,
            2 => Fate::Dead,
            _ => Fate::Unknown,
        }
    });
    assert_eq!(gone, [key(2)]);
    assert_eq!(
        asked,
        [
            (key(1), cookie(1), true),
            (key(2), cookie(2), true),
            (key(3), cookie(3), true),
            (key(4), cookie(4), false),
        ]
    );
}

/// After a reboot the pinned table is empty and the handles are still on
/// disk: a handle no entry has is forgotten, so it cannot be taken for the
/// handle of a later entry with the same key.
#[test]
fn handles_without_an_entry_are_forgotten() {
    let t = tmp();
    let (_, f) = file_in(&t, "a");
    let h = handle_of(f.as_fd()).unwrap();
    let handles = Handles::open(&t.path().join("handles"), euid()).unwrap();
    handles.set(key(1), Some(&h)).unwrap();
    handles.set(key(2), Some(&h)).unwrap();
    let gone = dead(&[(key(2), cookie(2))], &handles, &mut |_, _, _| Fate::Live);
    assert!(gone.is_empty());
    assert_eq!(handles.keys(), [key(2)]);
}

#[test]
fn probe_tells_a_live_file_from_a_dead_one() {
    let t = tmp();
    let (path, f) = file_in(&t, "a");
    let other = t.path().join("other-name");
    fs::hard_link(&path, &other).unwrap();
    let key = Mounts::read().unwrap().inode_key_for(&path).unwrap();
    let h = handle_of(f.as_fd()).unwrap();
    let scanned = Cookie::of(&f.metadata().unwrap());
    drop(f);
    helper::set_exe(Path::new(env!("CARGO_BIN_EXE_trueroot")));
    let mut probe = Probe::read().unwrap();

    // No saved handle, or a file system that is not mounted: not known.
    assert_eq!(probe.fate(key, scanned, None), Fate::Unknown);
    let nowhere = InodeKey {
        dev: u64::MAX,
        ino: key.ino,
    };
    assert_eq!(probe.fate(nowhere, scanned, Some(&h)), Fate::Unknown);

    let first = probe.fate(key, scanned, Some(&h));
    if first == Fate::Unknown {
        // No CAP_DAC_READ_SEARCH here: nothing may be called dead.
        eprintln!("open_by_handle_at is not permitted; only the unprivileged answer is checked");
        fs::remove_file(&path).unwrap();
        fs::remove_file(&other).unwrap();
        assert_eq!(probe.fate(key, scanned, Some(&h)), Fate::Unknown);
        return;
    }
    assert_eq!(first, Fate::Live);

    // One name removed: the file lives on, with a new change time. The
    // entry as the scan wrote it can never match; written again with the
    // new change time it is live.
    std::thread::sleep(std::time::Duration::from_millis(50));
    fs::remove_file(&path).unwrap();
    let now = Cookie::of(&fs::metadata(&other).unwrap());
    assert_ne!(now, scanned);
    assert_eq!(probe.fate(key, scanned, Some(&h)), Fate::Dead);
    assert_eq!(probe.fate(key, now, Some(&h)), Fate::Live);

    // Changed since (the documented lapse): dead weight.
    std::thread::sleep(std::time::Duration::from_millis(50));
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(probe.fate(key, now, Some(&h)), Fate::Dead);

    // The last name removed: the inode is gone and the handle is stale,
    // whatever file gets its number next.
    let last = Cookie::of(&fs::metadata(&other).unwrap());
    fs::remove_file(&other).unwrap();
    assert_eq!(probe.fate(key, last, Some(&h)), Fate::Dead);
    let _next = file_in(&t, "b");
    assert_eq!(probe.fate(key, last, Some(&h)), Fate::Dead);
}
