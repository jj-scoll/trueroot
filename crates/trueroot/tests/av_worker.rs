//! The scan worker as a real process: `trueroot scan-worker` with one end of
//! a socketpair as fd 3. Rule text and scanned bytes live in memfds only.

use std::fs::File;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Child;
use std::time::Duration;

use trueroot::av::memfd;
use trueroot::av::proto::{self, FromWorker, ToWorker, WireResult};
use trueroot::av::worker::{self, Hello};

const RULES: &str = r#"
rule first {
  meta:
    author = "author one"
    license = "MIT"
  strings:
    $m = "TRUEROOT-AV-TEST-MARKER"
  condition:
    $m
}
rule second {
  meta:
    author = "author two"
    license = "Apache-2.0"
  strings:
    $m = "TRUEROOT-AV-TEST-OTHER"
  condition:
    $m
}
"#;

struct Worker {
    child: Child,
    sock: OwnedFd,
    hello: Hello,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start() -> Worker {
    // SAFETY: no arguments, no side effects.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let (child, sock) = worker::spawn(Path::new(env!("CARGO_BIN_EXE_trueroot")), uid, gid).unwrap();
    proto::set_recv_timeout(sock.as_fd(), Duration::from_secs(60)).unwrap();
    let rules = vec![("testset".to_owned(), memfd(RULES.as_bytes()).unwrap())];
    let hello = worker::hello(sock.as_fd(), &rules).unwrap();
    Worker { child, sock, hello }
}

fn send_scan(w: &Worker, id: u64, file: &File, size: u64) {
    let msg = ToWorker::Scan {
        id,
        size,
        deadline_ms: 10_000,
    };
    proto::send(w.sock.as_fd(), &msg.encode(), &[file.as_fd()]).unwrap();
}

fn reply(w: &Worker) -> FromWorker {
    let mut buf = vec![0; proto::MAX_FRAME];
    let (n, fds) = proto::recv(w.sock.as_fd(), &mut buf).unwrap();
    assert!(n > 0, "worker closed the socket");
    assert!(fds.is_empty());
    proto::decode_from_worker(&buf[..n], w.hello.rules.len() as u32).unwrap()
}

fn scan(w: &Worker, id: u64, bytes: &[u8]) -> (WireResult, Vec<u32>) {
    let file = memfd(bytes).unwrap();
    send_scan(w, id, &file, bytes.len() as u64);
    match reply(w) {
        FromWorker::Result {
            id: got,
            result,
            rule_indices,
            ..
        } => {
            assert_eq!(got, id);
            (result, rule_indices)
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn worker_reports_ready_with_rule_table() {
    let w = start();
    let r = &w.hello.rules;
    assert_eq!(r.len(), 2);
    assert_eq!(
        (r[0].identifier.as_str(), r[0].namespace.as_str()),
        ("first", "testset")
    );
    assert_eq!(r[0].author.as_deref(), Some("author one"));
    assert_eq!(r[0].license.as_deref(), Some("MIT"));
    assert_eq!(r[1].identifier, "second");
    assert_eq!(r[1].author.as_deref(), Some("author two"));
    assert_eq!(r[1].license.as_deref(), Some("Apache-2.0"));
    // SAFETY: no arguments, no side effects.
    assert_eq!(w.hello.uid, unsafe { libc::geteuid() });
}

#[test]
fn clean_and_match_results() {
    let w = start();
    assert_eq!(
        scan(&w, 1, b"xx TRUEROOT-AV-TEST-MARKER xx"),
        (WireResult::Match, vec![0])
    );
    assert_eq!(scan(&w, 2, b"nothing here"), (WireResult::Clean, vec![]));
    assert_eq!(
        scan(&w, 3, b"TRUEROOT-AV-TEST-OTHER"),
        (WireResult::Match, vec![1])
    );
    assert_eq!(scan(&w, 4, b""), (WireResult::Clean, vec![]));
    // A megabyte with the marker at the very end: the whole file is read.
    let mut big = vec![b'a'; 1 << 20];
    big.extend_from_slice(b"TRUEROOT-AV-TEST-MARKER");
    assert_eq!(scan(&w, 5, &big), (WireResult::Match, vec![0]));
}

#[test]
fn worker_never_opens_a_path() {
    let w = start();
    assert!(w.hello.seccomp);
    let status = std::fs::read_to_string(format!("/proc/{}/status", w.child.id())).unwrap();
    assert!(status.contains("Seccomp:\t2\n"), "{status}");
    assert!(status.contains("NoNewPrivs:\t1\n"), "{status}");
    // And it still works in there.
    assert_eq!(scan(&w, 1, b"nothing here").0, WireResult::Clean);
}

#[test]
fn denied_syscall_kills_the_worker() {
    let mut w = start();
    let file = memfd(b"x").unwrap();
    send_scan(&w, worker::TEST_OPEN_ID, &file, 1);
    // A worker that survived answers; one that was killed closes the socket.
    let mut buf = vec![0; proto::MAX_FRAME];
    let (n, _) = proto::recv(w.sock.as_fd(), &mut buf).unwrap();
    assert_eq!(n, 0, "the worker answered after opening a path");
    let status = w.child.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGSYS), "{status:?}");
}

#[test]
fn non_regular_fd_is_io_error() {
    let w = start();
    let (rd, _wr) = std::io::pipe().unwrap();
    let msg = ToWorker::Scan {
        id: 9,
        size: 0,
        deadline_ms: 10_000,
    };
    proto::send(w.sock.as_fd(), &msg.encode(), &[rd.as_fd()]).unwrap();
    match reply(&w) {
        FromWorker::Result { id, result, .. } => {
            assert_eq!((id, result), (9, WireResult::IoError));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(scan(&w, 10, b"nothing here").0, WireResult::Clean);
}

#[test]
fn truncated_file_is_not_a_crash() {
    let w = start();
    let bytes = vec![b'a'; 1 << 20];
    let file = memfd(&bytes).unwrap();
    send_scan(&w, 1, &file, bytes.len() as u64);
    file.set_len(16).unwrap();
    match reply(&w) {
        FromWorker::Result { id, result, .. } => {
            assert_eq!(id, 1);
            assert!(
                matches!(result, WireResult::Clean | WireResult::IoError),
                "{result:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        scan(&w, 2, b"TRUEROOT-AV-TEST-MARKER"),
        (WireResult::Match, vec![0])
    );
}

#[test]
fn file_longer_than_announced_is_too_large_not_clean() {
    let w = start();
    let file = memfd(b"aaaa TRUEROOT-AV-TEST-MARKER").unwrap();
    send_scan(&w, 1, &file, 4);
    match reply(&w) {
        FromWorker::Result { result, .. } => assert_eq!(result, WireResult::TooLarge),
        other => panic!("{other:?}"),
    }
}

#[test]
fn rules_that_do_not_compile_are_fatal_without_their_text() {
    // SAFETY: no arguments, no side effects.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let (mut child, sock) =
        worker::spawn(Path::new(env!("CARGO_BIN_EXE_trueroot")), uid, gid).unwrap();
    proto::set_recv_timeout(sock.as_fd(), Duration::from_secs(60)).unwrap();
    let rules = vec![(
        "bad".to_owned(),
        memfd(b"rule secret_words_in_source { condition: nonsense_identifier }").unwrap(),
    )];
    let e = worker::hello(sock.as_fd(), &rules).unwrap_err().to_string();
    assert!(e.contains("rules do not compile"), "{e}");
    assert!(!e.contains("nonsense_identifier"), "{e}");
    assert_eq!(child.wait().unwrap().code(), Some(1));
}

/// The unit protects the daemon from the OOM killer, and a child inherits
/// that. A worker is the one to end first.
#[test]
fn the_worker_does_not_inherit_the_daemons_oom_score() {
    let own = "/proc/self/oom_score_adj";
    let before = std::fs::read_to_string(own).unwrap();
    // An ordinary user may not go below 0; any other value shows it too.
    std::fs::write(own, "100").unwrap();
    let w = start();
    let theirs = std::fs::read_to_string(format!("/proc/{}/oom_score_adj", w.child.id()));
    std::fs::write(own, before.trim()).unwrap();
    assert_eq!(theirs.unwrap().trim(), "0");
}
