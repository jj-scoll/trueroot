//! W2 Task 16: the CLI event outbox. `owner` is the test's own euid, so
//! these run unprivileged.

use std::fs::{self, File, FileTimes};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use jiff::Timestamp;
use trueroot::av::outbox::{Drained, drain, write};
use trueroot_events::{AvAction, Effective, Event, EventId, File as EcsFile, Lineage, Scan};

fn tmp() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("avo")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

fn me() -> u32 {
    // SAFETY: geteuid has no failure mode.
    unsafe { libc::geteuid() }
}

fn event_at(secs: i64, action: AvAction) -> Event {
    let now = Timestamp::from_second(1_765_000_000 + secs).unwrap();
    let mut l = Lineage::new(vec![]);
    l.tags = None;
    l.scan = Some(Scan {
        quarantine_id: Some("q-1".into()),
        trigger: Some("operator".into()),
        ..Scan::default()
    });
    Event::av(
        now,
        EventId::new_at(now),
        action,
        None,
        None,
        EcsFile {
            path: "/x".into(),
            ..EcsFile::default()
        },
        None,
        Effective::Audit,
        l,
    )
}

fn purge(secs: i64) -> Event {
    event_at(secs, AvAction::Purge)
}

fn outbox(t: &tempfile::TempDir) -> PathBuf {
    t.path().join("outbox")
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn collect(dir: &Path) -> (Drained, Vec<Event>) {
    let mut got = Vec::new();
    let d = drain(dir, me(), &mut |e| {
        got.push(e);
        true
    });
    (d, got)
}

/// Places a file directly in the outbox as `<id>.json` holding `body`.
fn plant(dir: &Path, name: &str, body: &[u8], mode: u32) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    let p = dir.join(name);
    fs::write(&p, body).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    p
}

fn refused_one(dir: &Path) {
    let (d, got) = collect(dir);
    assert_eq!(d.refused, 1, "{d:?}");
    assert!(got.is_empty(), "send must not be called");
    assert_eq!(names(&dir.join("refused")).len(), 1);
}

#[test]
fn write_then_drain_sends_the_same_event_and_removes_the_file() {
    let t = tmp();
    let dir = outbox(&t);
    let e = purge(0);
    write(&dir, me(), &e).unwrap();
    assert_eq!(names(&dir), vec![format!("{}.json", e.event.id)]);
    let md = fs::metadata(dir.join(format!("{}.json", e.event.id))).unwrap();
    assert_eq!(md.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let (d, got) = collect(&dir);
    assert_eq!(
        d,
        Drained {
            sent: 1,
            refused: 0,
            pending: 0
        }
    );
    assert_eq!(got, vec![e]);
    assert!(names(&dir).is_empty());
}

#[test]
fn events_drain_in_id_order() {
    let t = tmp();
    let dir = outbox(&t);
    let es = [purge(30), purge(10), purge(20)];
    for e in &es {
        write(&dir, me(), e).unwrap();
    }
    let (_, got) = collect(&dir);
    let ids: Vec<String> = got.iter().map(|e| e.event.id.to_string()).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    assert_eq!(got.len(), 3);
}

#[test]
fn full_channel_leaves_the_file_for_the_next_tick() {
    let t = tmp();
    let dir = outbox(&t);
    write(&dir, me(), &purge(0)).unwrap();
    let d = drain(&dir, me(), &mut |_| false);
    assert_eq!(
        d,
        Drained {
            sent: 0,
            refused: 0,
            pending: 1
        }
    );
    assert_eq!(names(&dir).len(), 1, "nothing lost");
    let (d, got) = collect(&dir);
    assert_eq!((d.sent, got.len()), (1, 1));
}

#[test]
fn malformed_json_is_refused_and_counted() {
    let t = tmp();
    let dir = outbox(&t);
    let id = EventId::new_at(Timestamp::now());
    plant(&dir, &format!("{id}.json"), b"{not json", 0o600);
    refused_one(&dir);
}

#[test]
fn wrong_action_is_refused() {
    let t = tmp();
    let dir = outbox(&t);
    // A well-formed event whose action is not one the CLI emits.
    let mut e = purge(0);
    e.event.action = "exec".into();
    let body = serde_json::to_vec(&e).unwrap();
    plant(&dir, &format!("{}.json", e.event.id), &body, 0o600);
    refused_one(&dir);
}

#[test]
fn match_action_is_refused() {
    // Only av_restore, av_purge and av_quarantine come from the CLI.
    let t = tmp();
    let dir = outbox(&t);
    let e = event_at(0, AvAction::Match);
    let body = serde_json::to_vec(&e).unwrap();
    plant(&dir, &format!("{}.json", e.event.id), &body, 0o600);
    refused_one(&dir);
}

#[test]
fn id_not_matching_the_name_is_refused() {
    let t = tmp();
    let dir = outbox(&t);
    let e = purge(0);
    let other = EventId::new_at(Timestamp::now());
    plant(
        &dir,
        &format!("{other}.json"),
        &serde_json::to_vec(&e).unwrap(),
        0o600,
    );
    refused_one(&dir);
}

#[test]
fn group_or_other_readable_file_is_refused() {
    let t = tmp();
    let dir = outbox(&t);
    let e = purge(0);
    plant(
        &dir,
        &format!("{}.json", e.event.id),
        &serde_json::to_vec(&e).unwrap(),
        0o644,
    );
    refused_one(&dir);
}

#[test]
fn symlink_is_refused() {
    let t = tmp();
    let dir = outbox(&t);
    let e = purge(0);
    let real = t.path().join("elsewhere.json");
    fs::write(&real, serde_json::to_vec(&e).unwrap()).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(&dir).unwrap();
    symlink(&real, dir.join(format!("{}.json", e.event.id))).unwrap();
    refused_one(&dir);
    assert!(real.exists(), "the target is never touched");
}

#[test]
fn hard_linked_file_is_refused() {
    let t = tmp();
    let dir = outbox(&t);
    let e = purge(0);
    let p = plant(
        &dir,
        &format!("{}.json", e.event.id),
        &serde_json::to_vec(&e).unwrap(),
        0o600,
    );
    fs::hard_link(&p, t.path().join("second-name")).unwrap();
    refused_one(&dir);
}

#[test]
fn oversized_file_is_refused() {
    let t = tmp();
    let dir = outbox(&t);
    let e = purge(0);
    let mut body = serde_json::to_vec(&e).unwrap();
    body.resize(64 * 1024 + 1, b' ');
    plant(&dir, &format!("{}.json", e.event.id), &body, 0o600);
    refused_one(&dir);
}

#[test]
fn tmp_files_are_skipped_then_removed_after_60s() {
    let t = tmp();
    let dir = outbox(&t);
    let fresh = plant(&dir, "a.json.tmp", b"partial", 0o600);
    let old = plant(&dir, "b.json.tmp", b"partial", 0o600);
    let past = SystemTime::now() - Duration::from_secs(120);
    File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_times(FileTimes::new().set_modified(past))
        .unwrap();
    let (d, got) = collect(&dir);
    assert_eq!(d, Drained::default());
    assert!(got.is_empty());
    assert!(fresh.exists(), "a fresh tmp may still be written");
    assert!(!old.exists(), "an abandoned tmp is removed");
}

#[test]
fn refused_directory_is_capped_at_100() {
    let t = tmp();
    let dir = outbox(&t);
    for n in 0..105 {
        let id = EventId::new_at(Timestamp::from_second(1_765_000_000 + n).unwrap());
        plant(&dir, &format!("{id}.json"), b"bad", 0o600);
    }
    let (d, _) = collect(&dir);
    assert_eq!(d.refused, 105);
    assert_eq!(names(&dir.join("refused")).len(), 100);
    assert_eq!(
        names(&dir),
        vec!["refused".to_owned()],
        "all were moved or unlinked"
    );
}

#[test]
fn file_owned_by_another_uid_is_refused() {
    if me() != 0 {
        eprintln!("skipped: needs root to chown");
        return;
    }
    let t = tmp();
    let dir = outbox(&t);
    let e = purge(0);
    let p = plant(
        &dir,
        &format!("{}.json", e.event.id),
        &serde_json::to_vec(&e).unwrap(),
        0o600,
    );
    std::os::unix::fs::chown(&p, Some(65534), Some(65534)).unwrap();
    refused_one(&dir);
}

#[test]
fn missing_outbox_drains_nothing() {
    let t = tmp();
    let (d, got) = collect(&outbox(&t));
    assert_eq!(d, Drained::default());
    assert!(got.is_empty());
}

#[test]
fn outbox_is_under_the_av_dir() {
    let cfg = trueroot::config::Config::default();
    assert_eq!(cfg.outbox_dir(), cfg.av_dir().join("outbox"));
    assert_eq!(
        cfg.outbox_dir(),
        std::path::Path::new("/var/lib/trueroot/av/outbox")
    );
}
