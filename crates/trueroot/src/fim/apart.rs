//! The worker in a process of its own ([`Task::Integrity`]).
//!
//! It lists and reads directories of ordinary users, and a directory may never
//! answer. A
//! thread in such a wait cannot be ended, and with it the daemon could not
//! stop. So a thread of the daemon ([`relay`]) hands the worker what the
//! pipeline has for it, and another one takes its events and its status and
//! writes the kernel's watch maps for it, for which it has no capability. A
//! worker that does not end within [`STOP_WAIT`] is killed: what is under
//! `fim_dir()` can be cut off at any moment, and every start scans everything.

use std::collections::BTreeMap;
use std::io;
use std::net::Shutdown;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use trueroot_common::{FimWatch, InodeKey};
use trueroot_events::{EntityId, Event};

use crate::av::{memfd, proto};
use crate::clock::SystemClock;
use crate::config::Config;
use crate::decode;
use crate::fim::journal::Who;
use crate::fim::maps::{FimMaps, PutError, WatchMapIo, Which};
use crate::fim::{
    FIM_QUEUE, FimMsg, FimShared, FimStatus, LossReason, Options, POLL, Worker, channel, lock,
};
use crate::helper::{self, Helper, Task, Wait};

/// How long the worker gets to end when the daemon stops.
pub const STOP_WAIT: Duration = Duration::from_secs(10);
/// How long after a worker ended by itself the next one starts.
const AGAIN: Duration = Duration::from_secs(10);
/// How long a message to the worker may wait for room.
const SEND_WAIT: Duration = Duration::from_secs(1);
/// Events that wait to be sent to the daemon.
const EVENTS: usize = 256;

/// What the worker starts with.
#[derive(Serialize, Deserialize)]
pub(super) struct Setup {
    pub cfg: Config,
    pub opts: Options,
    /// Whether there are kernel maps to fill.
    pub maps: bool,
}

/// To the worker.
#[derive(Serialize, Deserialize)]
enum Down {
    /// [`FimMsg::Change`], with the bytes of the record.
    Change(Vec<u8>, Option<Box<Who>>),
    Exit(EntityId),
    Lost(LossReason),
    /// Something was lost that the daemon has counted.
    Dirty,
    Request,
    Shutdown,
    Mapped(Mapped),
}

/// To the daemon.
#[derive(Serialize, Deserialize)]
enum Up {
    Event(Box<Event>),
    Status(Box<FimStatus>),
    Map(MapCall),
}

/// A call of [`WatchMapIo`]; a [`FimWatch`] is its `set_id` and `flags`.
#[derive(Serialize, Deserialize)]
enum MapCall {
    Put(Which, InodeKey, u32, u32),
    Delete(Which, InodeKey),
    Keys(Which),
    Enable(bool),
}

/// What it returned.
#[derive(Serialize, Deserialize)]
enum Mapped {
    Done,
    Full,
    Failed(String),
    Keys(Vec<InodeKey>),
}

impl From<io::Result<()>> for Mapped {
    fn from(r: io::Result<()>) -> Self {
        r.map_or_else(|e| Self::Failed(e.to_string()), |()| Self::Done)
    }
}

fn send(sock: BorrowedFd, what: &impl Serialize) -> io::Result<()> {
    let text = serde_json::to_vec(what)?;
    if text.len() <= proto::MAX_FRAME {
        return proto::send(sock, &text, &[]);
    }
    proto::send(sock, b"in the file", &[memfd(&text)?.as_fd()])
}

/// `None` when the other end is closed.
fn recv<T: for<'de> Deserialize<'de>>(sock: BorrowedFd, buf: &mut [u8]) -> io::Result<Option<T>> {
    let (n, mut fds) = proto::recv(sock, buf)?;
    match fds.pop() {
        Some(fd) => helper::read_json(fd).map(Some),
        None if n == 0 => Ok(None),
        None => Ok(Some(serde_json::from_slice(&buf[..n])?)),
    }
}

impl From<FimMsg> for Down {
    fn from(msg: FimMsg) -> Self {
        match msg {
            FimMsg::Change { raw, writer } => Self::Change(decode::bytes_of(&*raw).into(), writer),
            FimMsg::Exit(entity) => Self::Exit(entity),
            FimMsg::Lost(why) => Self::Lost(why),
            FimMsg::Request => Self::Request,
            FimMsg::Shutdown => Self::Shutdown,
        }
    }
}

/// Runs the worker and starts another when it ends by itself, until
/// [`FimShared::stop`].
pub(super) fn relay(
    setup: &Setup,
    rx: &Receiver<FimMsg>,
    events: &SyncSender<Event>,
    shared: &FimShared,
    mut maps: Option<Box<dyn WatchMapIo>>,
) {
    let mut asked = false;
    while !shared.stop.load(Ordering::Relaxed) {
        match one(setup, rx, events, shared, &mut maps, asked) {
            Ok(()) => return,
            Err(e) => log::error!(
                "file-integrity worker: {e}; another one starts in {} s and scans everything",
                AGAIN.as_secs()
            ),
        }
        lock(&shared.status).state = "reconciling".to_owned();
        let until = Instant::now() + AGAIN;
        while !shared.stop.load(Ordering::Relaxed) && Instant::now() < until {
            // A change is found by that scan.
            match rx.recv_timeout(POLL) {
                Ok(FimMsg::Request) => asked = true,
                Err(RecvTimeoutError::Disconnected) => return,
                _ => {}
            }
        }
    }
}

/// One worker, until it ends or the daemon stops. `asked`: a request came while
/// there was none.
fn one(
    setup: &Setup,
    rx: &Receiver<FimMsg>,
    events: &SyncSender<Event>,
    shared: &FimShared,
    maps: &mut Option<Box<dyn WatchMapIo>>,
    asked: bool,
) -> io::Result<()> {
    let mut helper = Helper::new(Task::Integrity);
    helper.ready(Wait::only(STOP_WAIT))?;
    let (child, sock) = helper.take().ok_or(io::ErrorKind::NotConnected)?;
    // For its timeout and its shutdown only: the frames keep their ends.
    let sock = UnixStream::from(sock);
    sock.set_write_timeout(Some(SEND_WAIT))?;
    let before = lock(&shared.worker_lost).clone();
    let result = thread::scope(|s| {
        let listener = s.spawn(|| listen(sock.as_fd(), events, shared, maps, &before));
        let start = || {
            send(sock.as_fd(), setup)?;
            if asked {
                send(sock.as_fd(), &Down::Request)?;
            }
            Ok(())
        };
        let fed = start().and_then(|()| feed(sock.as_fd(), rx, shared, || listener.is_finished()));
        // The listener ends with this also when the worker does not.
        let _ = sock.shutdown(Shutdown::Both);
        let heard = listener.join();
        fed.and(heard.unwrap_or_else(|_| Err(io::Error::other("its listener panicked"))))
    });
    helper::end(child, helper::INTEGRITY);
    result
}

/// Hands on what the pipeline has for the worker. `Ok` when the daemon stops.
fn feed(
    sock: BorrowedFd,
    rx: &Receiver<FimMsg>,
    shared: &FimShared,
    ended: impl Fn() -> bool,
) -> io::Result<()> {
    while !shared.stop.load(Ordering::Relaxed) {
        if ended() {
            return Err(io::Error::other("it ended"));
        }
        let msg = if shared.dirty_all.swap(false, Ordering::Relaxed) {
            Down::Dirty
        } else {
            match rx.recv_timeout(POLL) {
                Ok(msg) => msg.into(),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            }
        };
        match send(sock, &msg) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                shared.lose(LossReason::ChannelFull);
            }
            sent => sent?,
        }
    }
    let until = Instant::now() + STOP_WAIT;
    let asked = send(sock, &Down::Shutdown);
    while asked.is_ok() && !ended() {
        if Instant::now() >= until {
            log::warn!(
                "the file-integrity worker does not end within {} s; it is killed, and the \
                 next start scans everything",
                STOP_WAIT.as_secs()
            );
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

/// Takes what the worker says until it ends. `before` is what the workers
/// before it had lost.
fn listen(
    sock: BorrowedFd,
    events: &SyncSender<Event>,
    shared: &FimShared,
    maps: &mut Option<Box<dyn WatchMapIo>>,
    before: &BTreeMap<String, u64>,
) -> io::Result<()> {
    let mut buf = vec![0; proto::MAX_FRAME];
    while let Some(up) = recv(sock, &mut buf)? {
        match up {
            Up::Event(event) => {
                if events.send(*event).is_err() {
                    break;
                }
            }
            Up::Status(mut status) => {
                let mut lost = before.clone();
                for (why, n) in std::mem::take(&mut status.lost) {
                    *lost.entry(why).or_default() += n;
                }
                *lock(&shared.worker_lost) = lost;
                *lock(&shared.status) = *status;
            }
            Up::Map(call) => {
                let none = || Mapped::Failed("there are no maps".to_owned());
                let answer = maps
                    .as_mut()
                    .map_or_else(none, |io| answer(&mut **io, call));
                send(sock, &Down::Mapped(answer))?;
            }
        }
    }
    Ok(())
}

fn answer(io: &mut dyn WatchMapIo, call: MapCall) -> Mapped {
    match call {
        MapCall::Put(which, key, set_id, flags) => {
            match io.put(which, key, FimWatch { set_id, flags }) {
                Err(PutError::Full) => Mapped::Full,
                Err(PutError::Io(e)) => Err(e).into(),
                Ok(()) => Mapped::Done,
            }
        }
        MapCall::Delete(which, key) => io.delete(which, key).into(),
        MapCall::Enable(on) => io.set_enabled(on).into(),
        MapCall::Keys(which) => match io.keys(which) {
            Ok(keys) => Mapped::Keys(keys),
            Err(e) => Err(e).into(),
        },
    }
}

/// The kernel's maps, which the daemon writes.
struct Remote {
    sock: Arc<OwnedFd>,
    answers: Receiver<Mapped>,
}

impl Remote {
    fn call(&self, call: MapCall) -> io::Result<Mapped> {
        send(self.sock.as_fd(), &Up::Map(call))?;
        let gone = |_| io::Error::from(io::ErrorKind::NotConnected);
        match self.answers.recv().map_err(gone)? {
            Mapped::Failed(e) => Err(io::Error::other(e)),
            answer => Ok(answer),
        }
    }
}

impl WatchMapIo for Remote {
    fn put(&mut self, which: Which, key: InodeKey, w: FimWatch) -> Result<(), PutError> {
        match self.call(MapCall::Put(which, key, w.set_id, w.flags)) {
            Ok(Mapped::Full) => Err(PutError::Full),
            Ok(_) => Ok(()),
            Err(e) => Err(PutError::Io(e)),
        }
    }

    fn delete(&mut self, which: Which, key: InodeKey) -> io::Result<()> {
        self.call(MapCall::Delete(which, key)).map(drop)
    }

    fn keys(&mut self, which: Which) -> io::Result<Vec<InodeKey>> {
        match self.call(MapCall::Keys(which))? {
            Mapped::Keys(keys) => Ok(keys),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    fn set_enabled(&mut self, on: bool) -> io::Result<()> {
        self.call(MapCall::Enable(on)).map(drop)
    }
}

/// The worker's process. This thread only reads the socket, so that the daemon
/// need not wait for the worker; when it returns the process ends, whatever the
/// worker is at.
pub(crate) fn run(sock: BorrowedFd) -> io::Result<()> {
    let sock = Arc::new(sock.try_clone_to_owned()?);
    let mut buf = vec![0; proto::MAX_FRAME];
    let Some(Setup { cfg, opts, maps }) = recv(sock.as_fd(), &mut buf)? else {
        return Ok(());
    };
    let (handle, rx) = channel(FIM_QUEUE);
    let (event_tx, event_rx) = sync_channel(EVENTS);
    let (answered, answers) = mpsc::channel();
    let (remote, shared) = (sock.clone(), handle.shared.clone());
    thread::Builder::new()
        .name("trueroot-fim".into())
        .spawn(move || {
            let clock = Arc::new(SystemClock);
            let mut w = Worker::new(&cfg, event_tx, clock, shared, opts, Instant::now());
            if maps {
                let sock = remote;
                w.set_maps(FimMaps::new(Box::new(Remote { sock, answers })));
            }
            w.run(&rx);
        })?;
    let (up, from) = (sock.clone(), handle.clone());
    thread::spawn(move || {
        if let Err(e) = report(up.as_fd(), &event_rx, || from.snapshot()) {
            log::warn!("fim: telling the daemon: {e}");
        }
        // Ends the loop below, and with it the process.
        // SAFETY: a plain system call on a socket that is open here.
        unsafe { libc::shutdown(std::os::fd::AsRawFd::as_raw_fd(&*up), libc::SHUT_RDWR) };
    });
    while let Some(down) = recv(sock.as_fd(), &mut buf)? {
        match down {
            Down::Change(raw, writer) => {
                let raw = decode::from_bytes(&raw).ok_or(io::ErrorKind::InvalidData)?;
                let raw = Box::new(raw);
                handle.try_send(FimMsg::Change { raw, writer });
            }
            Down::Exit(entity) => handle.try_send(FimMsg::Exit(entity)),
            Down::Lost(why) => handle.try_send(FimMsg::Lost(why)),
            Down::Dirty => handle.shared.dirty_all.store(true, Ordering::Relaxed),
            Down::Request => handle.try_send(FimMsg::Request),
            Down::Mapped(answer) => drop(answered.send(answer)),
            Down::Shutdown => {
                handle.shared.stop.store(true, Ordering::Relaxed);
                handle.try_send(FimMsg::Shutdown);
            }
        }
    }
    Ok(())
}

/// Sends the worker's events, and its status when that has changed, until the
/// worker has ended.
fn report(
    sock: BorrowedFd,
    events: &Receiver<Event>,
    status: impl Fn() -> FimStatus,
) -> io::Result<()> {
    let (mut shown, mut next) = (FimStatus::default(), Instant::now());
    loop {
        let event = events.recv_timeout(POLL);
        let ended = event == Err(RecvTimeoutError::Disconnected);
        if let Ok(event) = event {
            send(sock, &Up::Event(Box::new(event)))?;
        }
        if ended || Instant::now() >= next {
            next = Instant::now() + POLL;
            let now = status();
            if now != shown {
                send(sock, &Up::Status(Box::new(now.clone())))?;
                shown = now;
            }
        }
        if ended {
            return Ok(());
        }
    }
}
