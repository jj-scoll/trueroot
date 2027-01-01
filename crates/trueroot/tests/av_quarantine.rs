//! W2 Task 14: quarantine store, safe name removal, restore.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use sha2::{Digest, Sha256};
use trueroot::av::quarantine::{
    AllowList, KnownBad, QError, QuarantineStore, RemoveError, RestoreError, Sidecar, remove_name,
    restore,
};
use trueroot_common::InodeKey;
use trueroot_common::fsid::Mounts;
use trueroot_events::Rule;

fn tmp() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("avq")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn key_of(p: &Path) -> InodeKey {
    Mounts::read().unwrap().inode_key_for(p).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn sidecar(path: &Path, at: Timestamp) -> Sidecar {
    Sidecar {
        id: String::new(),
        path: path.to_path_buf(),
        key: key_of(path),
        uid: 0,
        gid: 0,
        mode: 0,
        mtime_ns: 0,
        size: 0,
        sha256: String::new(),
        nlink: 0,
        rules: vec![Rule {
            id: "r1".into(),
            name: "marker".into(),
            ruleset: None,
            license: None,
            author: None,
        }],
        rules_epoch: 3,
        chain: Vec::new(),
        killed_pids: vec![],
        holders_remaining: 0,
        action: "quarantined".into(),
        at,
    }
}

fn write_file(p: &Path, bytes: &[u8], mode: u32) {
    fs::write(p, bytes).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

/// Quarantines `p`: copy from its fd, then remove the name.
fn quarantine(store: &QuarantineStore, p: &Path, at: Timestamp) -> String {
    let f = File::open(p).unwrap();
    let id = store.put(f.as_fd(), sidecar(p, at)).unwrap();
    remove_name(p, f.as_fd()).unwrap();
    id
}

fn read_fd(fd: std::os::fd::OwnedFd) -> Vec<u8> {
    let mut f = File::from(fd);
    let mut v = Vec::new();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_to_end(&mut v).unwrap();
    v
}

fn open_store(d: &Path) -> QuarantineStore {
    QuarantineStore::open(&d.join("q"), 1 << 30).unwrap()
}

const AT: &str = "2026-12-09T10:00:00Z";

#[test]
fn sidecar_roundtrips() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"payload", 0o644);
    let f = File::open(&p).unwrap();
    let id = store.put(f.as_fd(), sidecar(&p, ts(AT))).unwrap();
    let sc = store.get(&id).expect("sidecar");
    assert_eq!(sc.id, id);
    assert_eq!(sc.path, p);
    assert_eq!(sc.key, key_of(&p));
    assert_eq!(sc.size, 7);
    assert_eq!(sc.sha256, sha(b"payload"));
    assert_eq!(sc.rules[0].name, "marker");
    assert_eq!(sc.at, ts(AT));
    let text = fs::read_to_string(d.path().join("q").join(format!("{id}.json"))).unwrap();
    let back: Sidecar = serde_json::from_str(&text).unwrap();
    assert_eq!(back, sc);
    assert_eq!(store.list().unwrap(), vec![sc]);
}

/// A file name is bytes: one that is not UTF-8 is stored, found and put back
/// under the name it had.
#[test]
fn a_name_that_is_not_utf8_is_quarantined_and_restored() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join(OsStr::from_bytes(b"evil\xff"));
    write_file(&p, b"payload", 0o644);
    let id = quarantine(&store, &p, ts(AT));
    assert!(!p.exists());
    let sc = store.get(&id).expect("sidecar");
    assert_eq!(sc.path, p);
    assert_eq!(store.find(&sc.sha256, &p), Some(id.clone()));
    // A reader of the file still finds a `path` to show.
    let text = fs::read(d.path().join("q").join(format!("{id}.json"))).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&text).unwrap();
    assert_eq!(json["path"], p.to_string_lossy().as_ref());
    let mut a = allow(d.path());
    let to = restore(&store, &mut a, &id, None, false, |_| Ok(false)).unwrap();
    assert_eq!(to, p);
    assert_eq!(fs::read(&p).unwrap(), b"payload");
}

#[test]
fn payload_is_not_the_original_bytes_and_decodes_back() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    let body = b"#!/bin/sh\necho owned\n".repeat(10);
    write_file(&p, &body, 0o755);
    let f = File::open(&p).unwrap();
    let id = store.put(f.as_fd(), sidecar(&p, ts(AT))).unwrap();
    let stored = fs::read(d.path().join("q").join(format!("{id}.bin"))).unwrap();
    assert_eq!(stored.len(), body.len());
    assert_ne!(stored, body);
    assert!(!stored.starts_with(b"#!"));
    assert_eq!(read_fd(store.decoded(&id).unwrap()), body);
}

#[test]
fn payload_mode_is_0400_and_dir_0700() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"x", 0o755);
    let f = File::open(&p).unwrap();
    let id = store.put(f.as_fd(), sidecar(&p, ts(AT))).unwrap();
    let q = d.path().join("q");
    assert_eq!(fs::metadata(&q).unwrap().mode() & 0o7777, 0o700);
    let bin = q.join(format!("{id}.bin"));
    assert_eq!(fs::metadata(&bin).unwrap().mode() & 0o7777, 0o400);
    assert_eq!(
        fs::metadata(q.join(format!("{id}.json"))).unwrap().mode() & 0o7777,
        0o400
    );
    assert_eq!(fs::metadata(q.join("key")).unwrap().mode() & 0o7777, 0o400);
    assert_eq!(fs::metadata(q.join("key")).unwrap().len(), 32);
}

#[test]
fn copy_is_from_the_fd_not_the_path() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"the bytes that were scanned", 0o644);
    let f = File::open(&p).unwrap();
    // The name now holds other bytes; the open fd still holds the scanned
    // file.
    fs::remove_file(&p).unwrap();
    write_file(&p, b"innocent", 0o644);
    let id = store.put(f.as_fd(), sidecar(&p, ts(AT))).unwrap();
    let sc = store.get(&id).unwrap();
    assert_eq!(sc.sha256, sha(b"the bytes that were scanned"));
    assert_eq!(
        read_fd(store.decoded(&id).unwrap()),
        b"the bytes that were scanned"
    );
}

#[test]
fn only_the_scanned_name_is_removed() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    let link = d.path().join("evil-link");
    write_file(&p, b"x", 0o644);
    fs::hard_link(&p, &link).unwrap();
    let id = quarantine(&store, &p, ts(AT));
    assert!(!p.exists());
    assert!(link.exists());
    assert_eq!(store.get(&id).unwrap().nlink, 2);
}

#[test]
fn remove_name_refuses_a_swapped_file() {
    let d = tmp();
    let p = d.path().join("evil");
    write_file(&p, b"bad", 0o644);
    let scanned = File::open(&p).unwrap();
    let keep = d.path().join("keep-inode-alive");
    fs::rename(&p, &keep).unwrap();
    write_file(&p, b"someone else's file", 0o644);
    let r = remove_name(&p, scanned.as_fd());
    assert!(matches!(r, Err(RemoveError::Swapped)));
    assert_eq!(fs::read(&p).unwrap(), b"someone else's file");
    let strays: Vec<_> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".trueroot-q"))
        .collect();
    assert!(strays.is_empty(), "{strays:?}");
}

/// The name of another file is not even renamed and put back: both would
/// change the directory.
#[test]
fn remove_name_leaves_the_directory_of_another_file_alone() {
    let d = tmp();
    let p = d.path().join("other");
    let evil = d.path().join("evil");
    write_file(&p, b"someone else's file", 0o644);
    write_file(&evil, b"bad", 0o644);
    let scanned = File::open(&evil).unwrap();
    let changed = || {
        let md = fs::metadata(d.path()).unwrap();
        (md.mtime(), md.mtime_nsec())
    };
    let before = changed();
    // Longer than the clock of a file system takes for one step.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let r = remove_name(&p, scanned.as_fd());
    assert!(matches!(r, Err(RemoveError::Swapped)));
    assert_eq!(changed(), before);
    assert_eq!(fs::read(&p).unwrap(), b"someone else's file");
}

#[test]
fn copy_failure_leaves_original_and_reports() {
    let d = tmp();
    let store = QuarantineStore::open(&d.path().join("q"), 4).unwrap();
    let p = d.path().join("evil");
    write_file(&p, b"longer than four", 0o644);
    let f = File::open(&p).unwrap();
    assert!(matches!(
        store.put(f.as_fd(), sidecar(&p, ts(AT))),
        Err(QError::OverCap)
    ));
    assert_eq!(fs::read(&p).unwrap(), b"longer than four");
    let bins: Vec<_> = fs::read_dir(d.path().join("q"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains(".bin"))
        .collect();
    assert!(bins.is_empty(), "{bins:?}");
}

#[test]
fn crash_between_fsync_and_unlink_is_resumed() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"bad", 0o644);
    let f = File::open(&p).unwrap();
    let id = store.put(f.as_fd(), sidecar(&p, ts(AT))).unwrap();
    // "Crash": the name was never removed. A new store finds the item.
    drop(store);
    let store = open_store(d.path());
    assert_eq!(store.find(&sha(b"bad"), &p), Some(id));
    remove_name(&p, File::open(&p).unwrap().as_fd()).unwrap();
    assert!(!p.exists());
}

#[test]
fn open_removes_tmp_files() {
    let d = tmp();
    let q = d.path().join("q");
    drop(open_store(d.path()));
    File::create(q.join("0001.bin.tmp")).unwrap();
    File::create(q.join("0001.json.tmp")).unwrap();
    drop(open_store(d.path()));
    assert!(!q.join("0001.bin.tmp").exists());
    assert!(!q.join("0001.json.tmp").exists());
    assert!(q.join("key").exists());
}

#[test]
fn key_survives_reopen() {
    let d = tmp();
    let p = d.path().join("evil");
    write_file(&p, b"same bytes", 0o644);
    let id = {
        let store = open_store(d.path());
        let f = File::open(&p).unwrap();
        store.put(f.as_fd(), sidecar(&p, ts(AT))).unwrap()
    };
    let store = open_store(d.path());
    assert_eq!(read_fd(store.decoded(&id).unwrap()), b"same bytes");
}

#[test]
fn expired_lists_only_items_older_than_days() {
    let d = tmp();
    let store = open_store(d.path());
    let old = d.path().join("old");
    let new = d.path().join("new");
    write_file(&old, b"o", 0o644);
    write_file(&new, b"n", 0o644);
    let id_old = quarantine(&store, &old, ts("2026-11-01T00:00:00Z"));
    let _id_new = quarantine(&store, &new, ts("2026-12-08T00:00:00Z"));
    assert_eq!(store.expired(ts(AT), 30), vec![id_old.clone()]);
    assert_eq!(store.usage(), (2, 2));
    store.purge(&id_old).unwrap();
    assert_eq!(store.usage(), (1, 1));
    assert!(store.expired(ts(AT), 30).is_empty());
}

#[test]
fn ids_that_are_not_event_ids_name_nothing() {
    let d = tmp();
    let store = open_store(d.path());
    for bad in ["../key", "key", "", "/etc/passwd", "x.json"] {
        assert!(store.get(bad).is_none(), "{bad}");
        assert!(store.decoded(bad).is_err(), "{bad}");
        assert!(store.purge(bad).is_err(), "{bad}");
    }
    assert!(d.path().join("q").join("key").exists());
}

fn allow(d: &Path) -> AllowList {
    AllowList::open(&d.join("allow.json")).unwrap()
}

#[test]
fn restore_refuses_overwrite() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"bad", 0o644);
    let id = quarantine(&store, &p, ts(AT));
    write_file(&p, b"a new file took the name", 0o644);
    let mut a = allow(d.path());
    let r = restore(&store, &mut a, &id, None, false, |_| Ok(false));
    assert!(matches!(r, Err(RestoreError::Exists)), "{r:?}");
    assert_eq!(fs::read(&p).unwrap(), b"a new file took the name");
    assert!(!a.contains(&sha(b"bad")));
    let strays: Vec<_> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(strays.is_empty(), "{strays:?}");
}

#[test]
fn restore_strips_setuid_and_setgid() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"bad", 0o755);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o6755)).unwrap();
    let had = fs::metadata(&p).unwrap().mode() & 0o7777;
    let id = quarantine(&store, &p, ts(AT));
    let mut a = allow(d.path());
    let out = restore(&store, &mut a, &id, None, false, |_| Ok(false)).unwrap();
    assert_eq!(out, p);
    assert_eq!(fs::metadata(&p).unwrap().mode() & 0o7777, had & 0o1777);
    assert_eq!(fs::metadata(&p).unwrap().mode() & 0o7777, 0o755);
}

#[test]
fn restore_refuses_if_still_matching_without_force() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"bad", 0o644);
    let id = quarantine(&store, &p, ts(AT));
    let mut a = allow(d.path());
    let r = restore(&store, &mut a, &id, None, false, |_| Ok(true));
    assert!(matches!(r, Err(RestoreError::StillMatches)), "{r:?}");
    assert!(!p.exists());
    let out = restore(&store, &mut a, &id, None, true, |_| Ok(true)).unwrap();
    assert_eq!(fs::read(out).unwrap(), b"bad");
}

#[test]
fn restore_refuses_when_rescan_fails_without_force() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"bad", 0o644);
    let id = quarantine(&store, &p, ts(AT));
    let mut a = allow(d.path());
    let r = restore(&store, &mut a, &id, None, false, |_| {
        Err("worker timed out".into())
    });
    assert!(
        matches!(r, Err(RestoreError::RescanFailed(ref e)) if e == "worker timed out"),
        "{r:?}"
    );
    assert!(!p.exists());
}

#[test]
fn restore_of_an_unknown_id_is_not_found() {
    let d = tmp();
    let store = open_store(d.path());
    let mut a = allow(d.path());
    let r = restore(
        &store,
        &mut a,
        "0193a000-0000-7000-8000-000000000000",
        None,
        false,
        |_| Ok(false),
    );
    assert!(matches!(r, Err(RestoreError::NotFound)), "{r:?}");
}

#[test]
fn restore_to_another_directory_keeps_the_name() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"bad", 0o644);
    let id = quarantine(&store, &p, ts(AT));
    let to = d.path().join("elsewhere");
    fs::create_dir(&to).unwrap();
    let mut a = allow(d.path());
    let out = restore(&store, &mut a, &id, Some(&to), false, |_| Ok(false)).unwrap();
    assert_eq!(out, to.join("evil"));
    assert_eq!(fs::read(&out).unwrap(), b"bad");
    assert!(!p.exists());
}

#[test]
fn restore_adds_sha256_to_allow_list() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"bad", 0o644);
    let id = quarantine(&store, &p, ts(AT));
    let mut a = allow(d.path());
    restore(&store, &mut a, &id, None, false, |_| Ok(false)).unwrap();
    assert!(a.contains(&sha(b"bad")));
    assert!(allow(d.path()).contains(&sha(b"bad")));
}

#[test]
fn rescan_receives_the_decoded_bytes() {
    let d = tmp();
    let store = open_store(d.path());
    let p = d.path().join("evil");
    write_file(&p, b"original bytes", 0o644);
    let id = quarantine(&store, &p, ts(AT));
    let mut a = allow(d.path());
    let mut seen = Vec::new();
    restore(&store, &mut a, &id, None, false, |fd| {
        let mut f = File::from(fd.try_clone_to_owned().unwrap());
        f.read_to_end(&mut seen).unwrap();
        Ok(false)
    })
    .unwrap();
    assert_eq!(seen, b"original bytes");
}

#[test]
fn known_bad_round_trips() {
    let d = tmp();
    let path = d.path().join("known-bad.json");
    let mut kb = KnownBad::open(&path).unwrap();
    kb.add(Path::new("/tmp/a"), "aa").unwrap();
    kb.add(Path::new("/tmp/b"), "bb").unwrap();
    kb.add(Path::new("/tmp/a"), "aa").unwrap();
    kb.remove(Path::new("/tmp/b")).unwrap();
    let kb = KnownBad::open(&path).unwrap();
    let all: Vec<_> = kb.all().iter().map(|i| i.path.clone()).collect();
    assert_eq!(all, vec![PathBuf::from("/tmp/a")]);
}

#[test]
fn known_bad_keeps_a_path_that_is_not_utf8() {
    let d = tmp();
    let path = d.path().join("known-bad.json");
    let odd = Path::new(OsStr::from_bytes(b"/tmp/\xff"));
    // What an entry looks like without such a path, and always did.
    fs::write(&path, r#"[{"path": "/srv/one", "sha256": "aa"}]"#).unwrap();
    let mut kb = KnownBad::open(&path).unwrap();
    kb.add(odd, "bb").unwrap();
    kb.add(Path::new("/srv/two"), "cc").unwrap();
    let mut kb = KnownBad::open(&path).unwrap();
    let all: Vec<_> = kb.all().iter().map(|i| i.path.as_path()).collect();
    assert_eq!(all, [Path::new("/srv/one"), odd, Path::new("/srv/two")]);
    kb.remove(odd).unwrap();
    assert_eq!(KnownBad::open(&path).unwrap().all().len(), 2);
}

/// A small deterministic generator (xorshift64*), so the round trip covers
/// many shapes without a `rand` dependency.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[test]
fn k_resp_3_roundtrip_on_this_filesystem() {
    let d = tmp();
    let store = open_store(d.path());
    let files = d.path().join("files");
    fs::create_dir(&files).unwrap();
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let mut a = allow(d.path());
    for i in 0..200 {
        let len = (g.next() % (64 * 1024 + 1)) as usize;
        let body: Vec<u8> = (0..len).map(|_| g.next() as u8).collect();
        // Owner read always set so the test can open it; any other bits,
        // setuid and setgid included.
        let mode = 0o400 | (g.next() as u32 & 0o6377);
        let mtime = 1_600_000_000 + (g.next() % 100_000_000) as i64;
        let p = files.join(format!("f{i}"));
        let mut f = File::create(&p).unwrap();
        f.write_all(&body).unwrap();
        drop(f);
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        let times = [
            libc::timespec {
                tv_sec: mtime,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: mtime,
                tv_nsec: 123_456_789,
            },
        ];
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        // SAFETY: `c` is NUL-terminated and `times` holds two timespecs.
        assert_eq!(
            unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) },
            0
        );
        let before = fs::metadata(&p).unwrap();
        let id = quarantine(&store, &p, ts(AT));
        assert!(!p.exists());
        restore(&store, &mut a, &id, None, true, |_| Ok(false)).unwrap();
        let after = fs::metadata(&p).unwrap();
        assert_eq!(fs::read(&p).unwrap(), body, "{p:?}");
        assert_eq!(after.mode() & 0o7777, before.mode() & 0o1777, "{p:?}");
        assert_eq!(after.uid(), before.uid());
        assert_eq!(after.gid(), before.gid());
        assert_eq!(
            (after.mtime(), after.mtime_nsec()),
            (before.mtime(), before.mtime_nsec()),
            "{p:?}"
        );
    }
}

/// W2 Task 16: the purge event reports the sidecar's file and first rule.
#[test]
fn purge_event_reports_the_sidecar() {
    use trueroot::av::report::{PurgeTrigger, purge_event};
    use trueroot_events::EventId;
    let t = tmp();
    let p = t.path().join("f");
    fs::write(&p, b"x").unwrap();
    let mut sc = sidecar(&p, ts("2026-11-01T00:00:00Z"));
    sc.id = "q-1".into();
    sc.size = 1;
    sc.sha256 = "ab".repeat(32);
    let now = ts("2026-12-09T00:00:00Z");
    let id = EventId::new_at(now);
    let v = serde_json::to_value(purge_event(now, id, &sc, PurgeTrigger::Retention, None)).unwrap();
    assert_eq!(v["event"]["action"], "av_purge");
    assert_eq!(v["event"]["id"], id.to_string());
    assert_eq!(v["event"]["type"], serde_json::json!(["info"]));
    assert_eq!(v["event"]["outcome"], "success");
    assert_eq!(v["file"]["path"], p.display().to_string());
    assert_eq!(v["file"]["inode"], sc.key.ino.to_string());
    assert_eq!(v["file"]["device"], sc.key.dev.to_string());
    assert_eq!(v["file"]["size"], 1);
    assert_eq!(v["file"]["hash"]["sha256"], sc.sha256);
    assert_eq!(v["rule"]["id"], "r1");
    assert_eq!(v["lineage"]["scan"]["quarantine_id"], "q-1");
    assert_eq!(v["lineage"]["scan"]["trigger"], "retention");
    assert!(v["lineage"]["scan"].get("quarantine_error").is_none());
    assert!(v.get("user").is_none());

    let user = trueroot_events::User::new("1000", "0");
    let v = serde_json::to_value(purge_event(
        now,
        id,
        &sc,
        PurgeTrigger::Operator,
        Some(user),
    ))
    .unwrap();
    assert_eq!(v["lineage"]["scan"]["trigger"], "operator");
    assert_eq!(v["user"]["id"], "1000");
}
