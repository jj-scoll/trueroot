//! The response control socket: `run_dir/response.sock`.
//!
//! One request per connection, one JSON line. The daemon answers with zero
//! or more progress lines and one final line, then closes:
//!
//! ```text
//! -> {"v":1,"cmd":"kill_lineage","session":"…","pid":null,"lease_s":null,"dry_run":false}
//! <- {"v":1,"progress":"…"}
//! <- {"v":1,"done":true,"action":"kill_lineage","response":{…}}
//! ```

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use trueroot_events::{EventId, Mode, Phase, Requester, Response, ResponseAction};

/// The wire version this build speaks.
pub const VERSION: u32 = 1;
/// The socket's file name under `run_dir`.
pub const SOCKET: &str = "response.sock";
/// A request line longer than this is refused unread.
const MAX_REQUEST: usize = 4096;
/// How long the daemon waits for a connected client to send its request.
pub(super) const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the client waits for the next reply line. A kill runs up to
/// `kill_deadline_s`; only what keeps the daemon waiting takes this long.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(900);

/// A command on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    KillLineage,
    FreezeLineage,
    ThawLineage,
    IsolateHost,
    RenewHost,
    ReleaseHost,
}

impl Command {
    pub const ALL: [Self; 6] = [
        Self::KillLineage,
        Self::FreezeLineage,
        Self::ThawLineage,
        Self::IsolateHost,
        Self::RenewHost,
        Self::ReleaseHost,
    ];

    /// The event action. A renewal is an `isolate_host` with a new lease.
    pub fn action(self) -> ResponseAction {
        match self {
            Self::KillLineage => ResponseAction::KillLineage,
            Self::FreezeLineage => ResponseAction::FreezeLineage,
            Self::ThawLineage => ResponseAction::ThawLineage,
            Self::IsolateHost | Self::RenewHost => ResponseAction::IsolateHost,
            Self::ReleaseHost => ResponseAction::ReleaseHost,
        }
    }

    /// Whether the command acts on a session (and needs a target).
    pub fn on_session(self) -> bool {
        matches!(
            self,
            Self::KillLineage | Self::FreezeLineage | Self::ThawLineage
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub v: u32,
    pub cmd: Command,
    pub session: Option<String>,
    pub pid: Option<u32>,
    pub lease_s: Option<u64>,
    pub dry_run: bool,
}

/// One reply line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Reply {
    Done {
        v: u32,
        done: bool,
        action: String,
        response: Box<Response>,
    },
    Progress {
        v: u32,
        progress: String,
    },
}

/// The connected client, from `SO_PEERCRED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub pid: u32,
    pub uid: u32,
}

/// What the response thread does with a request, and between requests.
pub trait Handler {
    /// Answers one request. `progress` sends a progress line.
    fn handle(&mut self, req: &Request, peer: Peer, progress: &mut dyn FnMut(&str)) -> Response;
    /// How long `peer` may take to send its request. No other client is
    /// served meanwhile.
    fn patience(&self, _peer: Peer) -> Duration {
        READ_TIMEOUT
    }
    /// Periodic work; called at least every `tick` while idle.
    fn tick(&mut self);
}

/// `SO_PEERCRED` of a connected stream: `(pid, uid)`.
pub fn peer(stream: &UnixStream) -> io::Result<(u32, u32)> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for writes of the sizes given.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((cred.pid as u32, cred.uid))
}

/// Reads a request line. A line that is not a request, or a request of
/// another version, is the reason it is refused.
pub fn parse_request(line: &str) -> Result<Request, String> {
    let req: Request =
        serde_json::from_str(line.trim_end()).map_err(|e| format!("not a request: {e}"))?;
    if req.v != VERSION {
        return Err(format!(
            "unsupported request version {} (this daemon speaks {VERSION})",
            req.v
        ));
    }
    Ok(req)
}

/// A refusal made before any handler saw the request: no event, no
/// status change. The daemon logs it.
pub fn refused_unread(peer: Peer, reason: String) -> Response {
    Response {
        id: EventId::new_at(jiff::Timestamp::now()).to_string(),
        phase: Phase::Refused,
        mode: Mode::Audit,
        requester: Requester {
            pid: peer.pid,
            uid: peer.uid,
        },
        session: None,
        outcome: None,
        members: None,
        member_sample: Vec::new(),
        killed: None,
        survivors: Vec::new(),
        reused: None,
        counters: None,
        closure: None,
        enumeration: None,
        lease_until: None,
        freezer: None,
        isolation: None,
        gaps: Vec::new(),
        reason: Some(reason),
    }
}

fn write_line(w: &mut impl Write, reply: &Reply) -> io::Result<()> {
    let mut line = serde_json::to_vec(reply).map_err(io::Error::other)?;
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()
}

/// The request line, or what came before the client closed its side. All of
/// it has to arrive within `wait`: a timeout per read would let a client that
/// sends one byte at a time keep the thread for as long as it likes.
fn read_request(mut stream: &UnixStream, wait: Duration) -> io::Result<String> {
    let began = Instant::now();
    let mut line = Vec::new();
    let mut buf = [0u8; MAX_REQUEST];
    while line.len() < MAX_REQUEST && !line.contains(&b'\n') {
        let left = wait.saturating_sub(began.elapsed());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left))?;
        let room = MAX_REQUEST - line.len();
        match stream.read(&mut buf[..room]) {
            Ok(0) => break,
            Ok(n) => line.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(e) => return Err(e),
        }
    }
    if let Some(end) = line.iter().position(|&b| b == b'\n') {
        line.truncate(end + 1);
    }
    String::from_utf8(line).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Serves one connection: reads the request, calls `handler`, writes the
/// replies. A client that hangs up early loses its replies; the action
/// still ran.
pub fn handle_conn(stream: UnixStream, peer: Peer, handler: &mut dyn Handler) -> io::Result<()> {
    let line = read_request(&stream, handler.patience(peer))?;
    let mut out = &stream;
    let (action, response) = match parse_request(&line) {
        Ok(req) => {
            let mut progress = |text: &str| {
                let _ = write_line(
                    &mut out,
                    &Reply::Progress {
                        v: VERSION,
                        progress: text.to_owned(),
                    },
                );
            };
            let r = handler.handle(&req, peer, &mut progress);
            (req.cmd.action().as_str().to_owned(), r)
        }
        Err(reason) => {
            log::warn!(
                "response: request from pid {} uid {} refused: {reason}",
                peer.pid,
                peer.uid
            );
            ("invalid".to_owned(), refused_unread(peer, reason))
        }
    };
    write_line(
        &mut out,
        &Reply::Done {
            v: VERSION,
            done: true,
            action,
            response: Box::new(response),
        },
    )
}

/// Accepts one connection at a time until `stop`, calling `handler.tick()`
/// at least every `tick` between connections.
pub fn serve(listener: UnixListener, handler: &mut dyn Handler, tick: Duration, stop: &AtomicBool) {
    if let Err(e) = listener.set_nonblocking(true) {
        log::error!("response: socket not served: {e}");
        return;
    }
    let mut last_tick = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let served = stream.set_nonblocking(false).and_then(|()| {
                    let (pid, uid) = peer(&stream)?;
                    handle_conn(stream, Peer { pid, uid }, handler)
                });
                if let Err(e) = served {
                    log::warn!("response: connection: {e}");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                log::warn!("response: accept: {e}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        if last_tick.elapsed() >= tick {
            handler.tick();
            last_tick = Instant::now();
        }
    }
}

/// Binds `path` with mode 0600, replacing a stale socket left by an earlier
/// daemon. Anything else at `path` is left alone and is an error.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

/// The client: sends `req` to the daemon at `path`, passes each progress
/// line to `progress`, and returns the final `(action, response)`.
pub fn request(
    path: &Path,
    req: &Request,
    progress: &mut dyn FnMut(&str),
) -> io::Result<(String, Response)> {
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    let mut line = serde_json::to_vec(req).map_err(io::Error::other)?;
    line.push(b'\n');
    (&stream).write_all(&line)?;
    for l in BufReader::new(&stream).lines() {
        let l = l?;
        let reply: Reply = serde_json::from_str(&l).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("unreadable reply: {e}"))
        })?;
        match reply {
            Reply::Progress { progress: p, .. } => progress(&p),
            Reply::Done {
                action, response, ..
            } => return Ok((action, *response)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the daemon closed the connection without a reply",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo {
        seen: Vec<Request>,
    }

    impl Handler for Echo {
        fn handle(
            &mut self,
            req: &Request,
            peer: Peer,
            progress: &mut dyn FnMut(&str),
        ) -> Response {
            self.seen.push(req.clone());
            progress("listing members");
            let mut r = refused_unread(peer, String::new());
            r.phase = Phase::Completed;
            r.reason = None;
            r.members = Some(3);
            r
        }
        fn tick(&mut self) {}
    }

    fn kill_req(v: u32) -> Request {
        Request {
            v,
            cmd: Command::KillLineage,
            session: Some("0a1b2c3d-4200-900".into()),
            pid: None,
            lease_s: None,
            dry_run: true,
        }
    }

    /// Serves one connection on a fresh socket in another thread and
    /// returns what the client got and what the handler saw.
    fn exchange(req: &Request) -> (Vec<String>, String, Response, Vec<Request>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SOCKET);
        let l = bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let (pid, uid) = peer(&s).unwrap();
            let mut h = Echo { seen: Vec::new() };
            handle_conn(s, Peer { pid, uid }, &mut h).unwrap();
            h.seen
        });
        let mut lines = Vec::new();
        let (action, r) = request(&path, req, &mut |t: &str| lines.push(t.to_owned())).unwrap();
        (lines, action, r, server.join().unwrap())
    }

    #[test]
    fn request_and_reply_round_trip_as_json_lines() {
        let req = kill_req(VERSION);
        let (progress, action, r, seen) = exchange(&req);
        assert_eq!(seen, vec![req.clone()]);
        assert_eq!(progress, vec!["listing members".to_owned()]);
        assert_eq!(action, "kill_lineage");
        assert_eq!(r.phase, Phase::Completed);
        assert_eq!(r.members, Some(3));
        assert_eq!(r.requester.pid, std::process::id());
        // The wire shapes, as the plan gives them.
        let line = serde_json::to_string(&req).unwrap();
        assert_eq!(
            line,
            r#"{"v":1,"cmd":"kill_lineage","session":"0a1b2c3d-4200-900","pid":null,"lease_s":null,"dry_run":true}"#
        );
        let p = serde_json::to_string(&Reply::Progress {
            v: 1,
            progress: "x".into(),
        })
        .unwrap();
        assert_eq!(p, r#"{"v":1,"progress":"x"}"#);
    }

    #[test]
    fn unknown_version_is_refused() {
        let (progress, action, r, seen) = exchange(&kill_req(2));
        assert!(seen.is_empty(), "the handler saw {seen:?}");
        assert!(progress.is_empty());
        assert_eq!(action, "invalid");
        assert_eq!(r.phase, Phase::Refused);
        let why = r.reason.unwrap_or_default();
        assert!(why.contains("version 2"), "{why}");
    }

    /// Waits 300 ms for a request.
    struct Hasty(Echo);

    impl Handler for Hasty {
        fn handle(&mut self, req: &Request, peer: Peer, p: &mut dyn FnMut(&str)) -> Response {
            self.0.handle(req, peer, p)
        }
        fn patience(&self, _: Peer) -> Duration {
            Duration::from_millis(300)
        }
        fn tick(&mut self) {}
    }

    /// The defect: every byte bought the client the whole wait again, and
    /// the one response thread served nobody else.
    #[test]
    fn a_request_sent_a_byte_at_a_time_is_given_up() {
        let (client, server) = UnixStream::pair().unwrap();
        let slow = std::thread::spawn(move || {
            for _ in 0..40 {
                if (&client).write_all(b" ").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let mut h = Hasty(Echo { seen: Vec::new() });
        let began = Instant::now();
        let got = handle_conn(server, Peer { pid: 1, uid: 0 }, &mut h);
        let took = began.elapsed();
        slow.join().unwrap();
        assert!(took < Duration::from_secs(1), "held for {took:?}: {got:?}");
        assert!(got.is_err(), "{got:?}");
        assert!(h.0.seen.is_empty());
    }

    /// A request in two pieces inside the wait is one request.
    #[test]
    fn a_request_in_two_pieces_is_served() {
        let (client, server) = UnixStream::pair().unwrap();
        let mut line = serde_json::to_vec(&kill_req(VERSION)).unwrap();
        line.push(b'\n');
        let sender = std::thread::spawn(move || {
            let (a, b) = line.split_at(10);
            (&client).write_all(a).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            (&client).write_all(b).unwrap();
            client
        });
        let mut h = Hasty(Echo { seen: Vec::new() });
        handle_conn(server, Peer { pid: 1, uid: 0 }, &mut h).unwrap();
        drop(sender.join().unwrap());
        assert_eq!(h.0.seen, vec![kill_req(VERSION)]);
    }

    #[test]
    fn bind_replaces_a_stale_socket_and_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SOCKET);
        drop(bind(&path).unwrap());
        let _l = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let other = dir.path().join("file");
        std::fs::write(&other, "").unwrap();
        assert!(bind(&other).is_err());
    }
}
