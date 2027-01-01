//! The executor: one request in, its events and one final reply out.

use std::collections::HashSet;
use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use trueroot_common::{RESP_MODE_DOOM, SessionMark, SessionRef, TaskLineage};
use trueroot_events::{
    Closure, EntityId, Event, EventId, MarkCounters, Member, Mode, Outcome, Phase, Requester,
    Response, ResponseAction,
};

use super::sock::{self, Command, Handler, Peer, Request, refused_unread};
use super::state::{ActionRecord, Actions};
use super::target::{self, Refusal};
use super::{Enumerator, Marks, MemberRec, Signaller, kill, lease, pidfd};
use crate::loader::{INHERIT_TASK_ALLOC, INHERIT_TWIN, RESP_BPRM, RESP_TASK_ALLOC};
use crate::procfs::Procfs;
use crate::status::{LastAction, MarkStatus, ResponseStatus};
use crate::task_storage::TaskStorageMap;

const ZERO: SessionRef = SessionRef {
    root_tgid: 0,
    _pad: 0,
    root_start_ns: 0,
};

/// At most this many members are listed in a reply or an event.
pub const SAMPLE: usize = 64;

/// What the executor reads about processes: their lineage (through a
/// pidfd) and what a member sample shows.
pub trait Procs: Send {
    /// The `TASK_LINEAGE` value of `pid`, read through a pidfd. An error of
    /// kind `NotFound` means the process is gone.
    fn lineage(&self, pid: u32) -> io::Result<Option<TaskLineage>>;
    /// One member as a reply lists it.
    fn describe(&self, m: &MemberRec) -> Member;
}

const NS: u64 = 1_000_000_000;

/// A pending kill's run on a tick: long enough for a second listing to
/// find the first one's members stopped (stop-the-world settles) and two
/// empty kill rounds, at 5 ms a round.
/// With `Instant::now()` alone a kill that finished on a tick would say
/// `partial`, its set never shown settled.
const TICK_RUN: Duration = Duration::from_millis(100);
/// How long a requester that will be refused may take to send its request.
const REFUSED_PATIENCE: Duration = Duration::from_millis(100);

/// Makes the signaller for one target session.
pub type SignallerFor = Box<dyn FnMut(SessionRef) -> Result<Box<dyn Signaller>, String> + Send>;

/// What enforcing a kill needs beyond listing members.
pub struct KillParts {
    pub marks: Box<dyn Marks + Send>,
    /// A signaller for one target session.
    pub signaller: SignallerFor,
    /// `CLOCK_BOOTTIME` ns, the clock the marks' leases are in.
    pub clock: Box<dyn Fn() -> u64 + Send>,
    pub sleep: Box<dyn Fn(Duration) + Send>,
    /// True when the mirror has lost rows (`drops.tgid_map_full > 0`).
    pub mirror_lossy: Box<dyn Fn() -> bool + Send>,
    /// How often the kernel has skipped the fork program, host-wide, since
    /// it was loaded; `None` when that cannot be read.
    pub fork_skips: Box<dyn Fn() -> Option<u64> + Send>,
    pub lease_s: u64,
    pub lease_max_s: u64,
    pub deadline_s: u64,
    /// `actions.json`; `None` keeps the records in memory only.
    pub actions: Option<PathBuf>,
}

/// A kill whose outcome is `pending`: its mark is kept and renewed, and
/// each tick runs one more round.
struct PendingKill {
    id: String,
    target: SessionRef,
    requester: Requester,
    started_boot_ns: u64,
    killed: u64,
    reused: u64,
    survivors: Vec<Member>,
    /// `KillParts::fork_skips` when the kill began.
    skips_at_start: Option<u64>,
    /// The last run's `KillResult::fork_skipped`.
    fork_skipped: Option<u64>,
    /// Without closure: the rounds the retries may still spend stopping
    /// members instead of killing them (`kill::Stop::rounds`). At 0 a
    /// retry kills what it lists, stopped or not.
    stop_rounds: u32,
    /// The last run's `KillResult::listed`: the next run compares its
    /// first listing with it.
    previous: Option<HashSet<MemberRec>>,
}

/// Adds a finished kill's skipped forks to the status.
fn count_skips(status: &Mutex<ResponseStatus>, skipped: Option<u64>) {
    let mut st = status.lock().unwrap_or_else(|e| e.into_inner());
    st.fork_skipped += skipped.unwrap_or(0);
}

/// The forks skipped since `start`; `None` when either reading failed.
fn skipped_since(start: Option<u64>, now: Option<u64>) -> Option<u64> {
    Some(now?.saturating_sub(start?))
}

/// The response thread's executor.
pub struct Executor {
    enabled: bool,
    boot_id: String,
    closure: Closure,
    events: Option<SyncSender<Event>>,
    status: Arc<Mutex<ResponseStatus>>,
    /// `None` at Tx: there is no sensor to list members with.
    enumerator: Option<Box<dyn Enumerator + Send>>,
    procs: Box<dyn Procs>,
    /// The daemon's own session (zero when it is in none).
    daemon_session: SessionRef,
    /// `None`: enforcing a kill is not implemented here (tests of the
    /// dry run, Tx).
    kill: Option<KillParts>,
    pending: Vec<PendingKill>,
    actions: Actions,
}

impl Executor {
    /// `enumerator` is `None` at Tx, and then every command is refused.
    pub fn new(
        response_enabled: bool,
        boot_id: String,
        closure: Closure,
        events: Option<SyncSender<Event>>,
        status: Arc<Mutex<ResponseStatus>>,
        enumerator: Option<Box<dyn Enumerator + Send>>,
        procs: Box<dyn Procs>,
    ) -> Self {
        let daemon_session = procs
            .lineage(std::process::id())
            .ok()
            .flatten()
            .map_or(ZERO, |l| l.agent_session);
        {
            let mut st = status.lock().unwrap_or_else(|e| e.into_inner());
            st.enabled = response_enabled;
            st.closure = closure_str(closure).into();
        }
        Self {
            enabled: response_enabled,
            boot_id,
            closure,
            events,
            status,
            enumerator,
            procs,
            daemon_session,
            kill: None,
            pending: Vec::new(),
            actions: Actions::default(),
        }
    }

    /// Enables enforcing `kill_lineage` (with `response_enabled`).
    pub fn with_kill(mut self, k: KillParts) -> Self {
        if let Some(path) = &k.actions {
            self.actions = Actions::load(path, &*k.marks).unwrap_or_else(|e| {
                log::warn!(
                    "response: {}: {e}; starting with no records",
                    path.display()
                );
                Actions::default()
            });
        }
        self.kill = Some(k);
        self.publish_marks();
        self
    }

    /// Copies the live marks into the status.
    fn publish_marks(&self) {
        let Some(k) = &self.kill else { return };
        let now = (k.clock)();
        let marks = k
            .marks
            .all()
            .into_iter()
            .filter(|(_, m)| lease::live(m.until_boot_ns, now))
            .map(|(s, m)| MarkStatus {
                session: EntityId::new(&self.boot_id, s.root_tgid, s.root_start_ns).to_string(),
                mode: if m.mode == RESP_MODE_DOOM {
                    "doom"
                } else {
                    "hold"
                }
                .into(),
                until_boot_ns: m.until_boot_ns,
                denied_forks: m.denied_forks,
                denied_execs: m.denied_execs,
                self_kills: m.self_kills,
            })
            .collect();
        let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
        st.marks = marks;
        st.kill_pending = self.pending.len() as u64;
    }

    /// Answers one request, and reports the answer as an event.
    pub fn handle(&mut self, req: &Request, peer: Peer) -> Response {
        let now = Timestamp::now();
        let mut r = refused_unread(peer, String::new());
        r.id = EventId::new_at(now).to_string();
        r.reason = None;
        r.closure = Some(self.closure);
        if let Err(refusal) = self.answer(req, peer, &mut r) {
            r.phase = Phase::Refused;
            r.reason = Some(refusal.to_string());
        }
        self.report(req.cmd.action(), &r, now);
        self.release_if_idle();
        r
    }

    /// Drops what the enumerator loaded for actions, unless a kill is
    /// still pending (it lists again on every tick).
    fn release_if_idle(&mut self) {
        if self.pending.is_empty()
            && let Some(e) = self.enumerator.as_mut()
        {
            e.release();
        }
    }

    /// Refuses a requester inside a tagged session, and one whose lineage
    /// cannot be read.
    fn check_lineage(&self, pid: u32) -> Result<(), Refusal> {
        match self.procs.lineage(pid) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(Refusal::RequesterExited),
            Err(e) => Err(Refusal::Unavailable(format!(
                "reading the requester's lineage: {e}"
            ))),
            Ok(Some(l)) if l.tags | l.child_tags | l.orphan_of != 0 => {
                Err(Refusal::TaggedRequester)
            }
            Ok(_) => Ok(()),
        }
    }

    /// Fills `r` for a dry run, or says why the request is refused.
    fn answer(&mut self, req: &Request, peer: Peer, r: &mut Response) -> Result<(), Refusal> {
        let dry = !self.enabled || req.dry_run;
        r.mode = if dry { Mode::Audit } else { Mode::Enforce };
        if peer.uid != 0 {
            return Err(Refusal::NotRoot);
        }
        if self.enumerator.is_none() {
            return Err(Refusal::Unavailable("no sensor (Tx)".into()));
        }
        self.check_lineage(peer.pid)?;
        if req.cmd.on_session() {
            let s = target_of(&*self.procs, &self.boot_id, req)?;
            // Zero and the daemon's own session are refused before listing.
            target::check(s, self.daemon_session, usize::MAX)?;
            r.session =
                Some(EntityId::new(&self.boot_id, s.root_tgid, s.root_start_ns).to_string());
            if !dry && matches!(req.cmd, Command::KillLineage) && self.kill.is_some() {
                // The mark goes in before the listing. The listing is the
                // expensive step (the iterator is loaded for it), and a
                // session that takes the CPU would hold off, for as long
                // as it slows the daemon, the one write that stops it.
                let now = self.doom(s, r)?;
                let done = self
                    .list(s, r)
                    .and_then(|()| self.enforce_kill(s, peer, r, now));
                if done.is_err() {
                    if let Some(k) = self.kill.as_mut() {
                        k.marks.remove(s);
                    }
                    self.publish_marks();
                }
                return done;
            }
            self.list(s, r)?;
        }
        if !dry {
            return Err(Refusal::NotImplemented);
        }
        r.phase = Phase::Completed;
        Ok(())
    }

    /// Lists `s` into `r`: how it was listed, the count and a sample. A
    /// session with no member is refused.
    fn list(&mut self, s: SessionRef, r: &mut Response) -> Result<(), Refusal> {
        let Some(enumerator) = self.enumerator.as_mut() else {
            return Err(Refusal::Unavailable("no sensor (Tx)".into()));
        };
        let (members, how) = enumerator
            .members(s)
            .map_err(|e| Refusal::Unavailable(format!("listing the members: {e}")))?;
        target::check(s, self.daemon_session, members.len())?;
        r.enumeration = Some(how);
        r.members = Some(members.len() as u64);
        r.member_sample = members
            .iter()
            .take(SAMPLE)
            .map(|m| self.procs.describe(m))
            .collect();
        Ok(())
    }

    /// Marks `s` doomed and returns the clock reading the mark's lease
    /// starts at; refuses a session another kill holds, and leaves that
    /// kill's mark as it is.
    fn doom(&mut self, s: SessionRef, r: &mut Response) -> Result<u64, Refusal> {
        let Some(k) = self.kill.as_mut() else {
            return Err(Refusal::NotImplemented);
        };
        let now = (k.clock)();
        if let Some(m) = k.marks.get(s)
            && m.mode == RESP_MODE_DOOM
            && lease::live(m.until_boot_ns, now)
        {
            let id = self
                .pending
                .iter()
                .find(|p| p.target == s)
                .map(|p| p.id.clone())
                .or_else(|| {
                    self.actions
                        .records
                        .iter()
                        .find(|a| a.session == Some(s))
                        .map(|a| a.id.clone())
                })
                .unwrap_or_else(|| "(unrecorded)".into());
            r.id.clone_from(&id);
            return Err(Refusal::AlreadyRunning(id));
        }
        let until = lease::until(now, None, k.lease_s, k.lease_max_s);
        k.marks
            .put(s, RESP_MODE_DOOM, until)
            .map_err(|e| Refusal::Unavailable(format!("marking the session: {e}")))?;
        Ok(now)
    }

    /// `kill_lineage` with response enabled, on a session [`Self::doom`]
    /// marked at `now`: say `requested` and run the rounds.
    /// `Complete`/`Partial` removes the mark; `Pending` keeps it for
    /// [`Self::tick`]. On a refusal the caller removes the mark.
    fn enforce_kill(
        &mut self,
        s: SessionRef,
        peer: Peer,
        r: &mut Response,
        now: u64,
    ) -> Result<(), Refusal> {
        let (Some(k), Some(e)) = (self.kill.as_mut(), self.enumerator.as_mut()) else {
            return Err(Refusal::NotImplemented);
        };
        let mut sig = (k.signaller)(s).map_err(Refusal::Unavailable)?;
        r.phase = Phase::Requested;
        emit(
            &self.events,
            ResponseAction::KillLineage,
            r,
            Timestamp::now(),
        );
        self.actions.upsert(ActionRecord {
            id: r.id.clone(),
            action: ResponseAction::KillLineage.as_str().into(),
            session: Some(s),
            requester: (peer.pid, peer.uid),
            started_boot_ns: now,
            cgroups: Vec::new(),
            members: Vec::new(),
        });
        save(k, &self.actions);
        let deadline = Instant::now() + Duration::from_secs(k.deadline_s);
        let skips_at_start = (k.fork_skips)();
        let res = kill::run(
            &mut **e,
            &mut *sig,
            s,
            self.closure,
            kill::Stop::FIRST,
            (k.mirror_lossy)(),
            &|| skipped_since(skips_at_start, (k.fork_skips)()),
            deadline,
            &*k.sleep,
        );
        let survivors: Vec<Member> = res
            .survivors
            .iter()
            .map(|(m, _)| self.procs.describe(m))
            .collect();
        r.enumeration = Some(res.enumeration);
        r.killed = Some(res.killed);
        r.reused = Some(res.reused);
        r.survivors.clone_from(&survivors);
        r.outcome = Some(res.outcome);
        if res.outcome == Outcome::Pending {
            r.phase = Phase::Requested;
            self.pending.push(PendingKill {
                id: r.id.clone(),
                target: s,
                requester: r.requester.clone(),
                started_boot_ns: now,
                killed: res.killed,
                reused: res.reused,
                survivors,
                skips_at_start,
                fork_skipped: None,
                stop_rounds: kill::MAX_STOP_ROUNDS,
                previous: res.listed,
            });
        } else {
            count_skips(&self.status, res.fork_skipped);
            r.counters = k.marks.remove(s).map(counters);
            self.actions.remove(&r.id);
            save(k, &self.actions);
            r.phase = Phase::Completed;
        }
        self.publish_marks();
        Ok(())
    }

    /// Counts the answer in the status and sends its event.
    fn report(&self, action: ResponseAction, r: &Response, now: Timestamp) {
        {
            let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
            if r.phase == Phase::Refused {
                st.refused += 1;
            }
            st.last = Some(LastAction {
                id: r.id.clone(),
                action: action.as_str().to_owned(),
                phase: snake(&r.phase),
                outcome: r.outcome.as_ref().map(snake),
                at: now,
            });
        }
        match &r.reason {
            Some(why) if r.phase == Phase::Refused => log::warn!(
                "response: {} refused for pid {} uid {}: {why}",
                action.as_str(),
                r.requester.pid,
                r.requester.uid
            ),
            _ => log::info!(
                "response: {} {} ({}) for pid {}",
                action.as_str(),
                snake(&r.phase),
                snake(&r.mode),
                r.requester.pid
            ),
        }
        emit(&self.events, action, r, now);
    }
}

impl Executor {
    /// Each pending kill: at `started + kill_lease_max_s` its mark is
    /// removed and it is `abandoned` with its survivors; before that its
    /// lease is renewed (`now + kill_lease_s`, never past the maximum) and
    /// one more round runs, and a round that leaves no member completes it.
    pub fn tick(&mut self) {
        let had_pending = !self.pending.is_empty();
        let (Some(k), Some(e)) = (self.kill.as_mut(), self.enumerator.as_mut()) else {
            return;
        };
        let now = (k.clock)();
        let mut done = Vec::new();
        for (i, p) in self.pending.iter_mut().enumerate() {
            let max = p
                .started_boot_ns
                .saturating_add(k.lease_max_s.saturating_mul(NS));
            if now >= max {
                done.push((i, Outcome::Abandoned, k.marks.remove(p.target)));
                continue;
            }
            let until = now.saturating_add(k.lease_s.saturating_mul(NS)).min(max);
            if let Err(err) = k.marks.put(p.target, RESP_MODE_DOOM, until) {
                log::warn!("response: kill_lineage {}: renewing the mark: {err}", p.id);
            }
            let mut sig = match (k.signaller)(p.target) {
                Ok(sig) => sig,
                Err(err) => {
                    log::warn!("response: kill_lineage {}: {err}", p.id);
                    continue;
                }
            };
            let res = kill::run(
                &mut **e,
                &mut *sig,
                p.target,
                self.closure,
                // A tick is too short to stop a large session and kill
                // it. A SIGKILL sent while members still run only frees
                // places for them to fork into, so a tick that ends with
                // one running sends none: the stopped members stay
                // stopped, and the next tick goes on from there.
                kill::Stop {
                    rounds: p.stop_rounds,
                    kill_at_deadline: false,
                    previous: p.previous.take(),
                },
                (k.mirror_lossy)(),
                &|| skipped_since(p.skips_at_start, (k.fork_skips)()),
                Instant::now() + TICK_RUN,
                &*k.sleep,
            );
            p.stop_rounds -= res.stop_rounds;
            p.previous = res.listed;
            // Summed over rounds: a member that outlives one SIGKILL is
            // counted again by the next.
            p.killed += res.killed;
            p.reused += res.reused;
            p.fork_skipped = res.fork_skipped;
            p.survivors = res
                .survivors
                .iter()
                .map(|(m, _)| self.procs.describe(m))
                .collect();
            if res.outcome != Outcome::Pending {
                done.push((i, res.outcome, k.marks.remove(p.target)));
            }
        }
        for (i, outcome, mark) in done.into_iter().rev() {
            let p = self.pending.remove(i);
            self.actions.remove(&p.id);
            count_skips(&self.status, p.fork_skipped);
            let mut r = refused_unread(
                Peer {
                    pid: p.requester.pid,
                    uid: p.requester.uid,
                },
                String::new(),
            );
            r.id = p.id;
            r.reason = None;
            r.phase = Phase::Completed;
            r.mode = Mode::Enforce;
            r.closure = Some(self.closure);
            r.session = Some(
                EntityId::new(&self.boot_id, p.target.root_tgid, p.target.root_start_ns)
                    .to_string(),
            );
            r.outcome = Some(outcome);
            r.killed = Some(p.killed);
            r.reused = Some(p.reused);
            r.survivors = if outcome == Outcome::Abandoned {
                p.survivors
            } else {
                Vec::new()
            };
            r.counters = mark.map(counters);
            self.report(ResponseAction::KillLineage, &r, Timestamp::now());
        }
        if let Some(k) = &self.kill {
            save(k, &self.actions);
        }
        self.publish_marks();
        if had_pending {
            self.release_if_idle();
        }
    }
}

/// Writes `actions.json`, if the executor keeps one. A failure is logged:
/// the file is never the source of a lease.
fn save(k: &KillParts, a: &Actions) {
    if let Some(path) = &k.actions
        && let Err(e) = a.save(path)
    {
        log::warn!("response: writing {}: {e}", path.display());
    }
}

/// Sends `r` as an event of `action`.
fn emit(events: &Option<SyncSender<Event>>, action: ResponseAction, r: &Response, now: Timestamp) {
    let ev = Event::response(now, EventId::new_at(now), action, r.clone());
    match events {
        Some(tx) => {
            if let Err(e) = tx.try_send(ev) {
                log::warn!("response: {} event {} not sent: {e}", action.as_str(), r.id);
            }
        }
        None => log::warn!(
            "response: no event pipeline; {} {} is in the log only",
            action.as_str(),
            r.id
        ),
    }
}

fn counters(m: SessionMark) -> MarkCounters {
    MarkCounters {
        denied_forks: m.denied_forks,
        denied_execs: m.denied_execs,
        self_kills: m.self_kills,
    }
}

/// The session a request names: its id, or the session of `--pid`.
fn target_of(procs: &dyn Procs, boot_id: &str, req: &Request) -> Result<SessionRef, Refusal> {
    match (&req.session, req.pid) {
        (Some(id), _) => target::parse_session(id, boot_id),
        (None, Some(pid)) => match procs.lineage(pid) {
            Ok(Some(l)) => Ok(l.agent_session),
            Ok(None) => Err(Refusal::ZeroSession),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(Refusal::NoLiveMember),
            Err(e) => Err(Refusal::Unavailable(format!(
                "reading the lineage of pid {pid}: {e}"
            ))),
        },
        (None, None) => Err(Refusal::BadSessionId(String::new())),
    }
}

/// A unit enum's serde name (`completed`, `audit`).
fn snake<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The host's processes: lineage through `TASK_LINEAGE`, samples from
/// `/proc`.
pub struct HostProcs {
    /// `None` when the pin could not be opened (Tx): every read fails.
    task: Option<TaskStorageMap>,
    boot_id: String,
}

impl HostProcs {
    pub fn new(task: Option<TaskStorageMap>, boot_id: String) -> Self {
        Self { task, boot_id }
    }
}

impl Procs for HostProcs {
    fn lineage(&self, pid: u32) -> io::Result<Option<TaskLineage>> {
        let task = self
            .task
            .as_ref()
            .ok_or_else(|| io::Error::other("TASK_LINEAGE is not open"))?;
        let fd = match pidfd::pidfd_open(pid) {
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {
                return Err(io::ErrorKind::NotFound.into());
            }
            r => r?,
        };
        task.get(fd.as_raw_fd())
    }

    fn describe(&self, m: &MemberRec) -> Member {
        let stat = crate::entity::read_stat(m.tgid).unwrap_or_default();
        let state = stat
            .rfind(')')
            .and_then(|i| stat[i + 1..].split_ascii_whitespace().next())
            .unwrap_or("?")
            .to_owned();
        // The mirror records no start time; the sample's entity id then
        // takes it from `/proc`, to clock-tick precision, as seeded
        // processes' ids do. It is display only: identity is the pidfd.
        let start = if m.start_ns != 0 {
            m.start_ns
        } else {
            crate::entity::stat_start_ticks(&stat).unwrap_or(0) * crate::seed::ns_per_tick()
        };
        Member {
            pid: m.tgid,
            entity_id: EntityId::new(&self.boot_id, m.tgid, start),
            executable: Procfs::own()
                .and_then(|p| p.exe_path(m.tgid, "exe"))
                .map(|p| String::from_utf8_lossy(&p).into_owned())
                .unwrap_or_else(|_| "?".into()),
            state,
        }
    }
}

impl Handler for Executor {
    fn handle(&mut self, req: &Request, peer: Peer, _progress: &mut dyn FnMut(&str)) -> Response {
        Executor::handle(self, req, peer)
    }

    fn patience(&self, peer: Peer) -> Duration {
        if peer.uid == 0 && self.check_lineage(peer.pid).is_ok() {
            sock::READ_TIMEOUT
        } else {
            REFUSED_PATIENCE
        }
    }

    fn tick(&mut self) {
        Executor::tick(self);
    }
}

/// The fork closure the attached hooks give (W5 plan Decision 4).
///
/// The fork deny is what closes the member set; the exec deny adds to it
/// and is nothing alone.
pub fn closure_of(hooks_attached: &[String]) -> Closure {
    let has = |hook: &str| hooks_attached.iter().any(|h| h == hook);
    match (has(RESP_TASK_ALLOC), has(RESP_BPRM)) {
        (true, true) => Closure::Full,
        (true, false) => Closure::ForkOnly,
        (false, _) => Closure::None,
    }
}

/// The hook of the fork program, which gives a new task its lineage on
/// `sched_process_fork`.
pub const FORK_HOOK: &str = "sched_process_fork";

/// The attached hooks that give a new task its lineage, in the order they
/// run for one fork: the program on `task_alloc` (the fork deny, the
/// inherit-only program, or its fentry twin), then the fork program.
pub fn inheritance_of(hooks_attached: &[String]) -> Vec<String> {
    [RESP_TASK_ALLOC, INHERIT_TASK_ALLOC, INHERIT_TWIN, FORK_HOOK]
        .into_iter()
        .filter(|hook| hooks_attached.iter().any(|h| h == hook))
        .map(str::to_owned)
        .collect()
}

fn closure_str(c: Closure) -> &'static str {
    match c {
        Closure::Full => "full",
        Closure::ForkOnly => "fork_only",
        Closure::None => "none",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, sync_channel};

    use trueroot_events::{Enumeration, Requester};

    use super::*;
    use crate::response::sock::Command;

    const BOOT: &str = "0a1b2c3d-4e5f-6789-abcd-ef0123456789";

    #[test]
    fn a_member_whose_name_is_not_utf8_is_described_with_state_and_start() {
        let c = crate::entity::process_called(b"agent\xff");
        let m = MemberRec {
            tgid: c.0.id(),
            start_ns: 0,
            threads: 1,
        };
        let got = HostProcs::new(None, BOOT.into()).describe(&m);
        assert_ne!(got.state, "?");
        assert_ne!(got.entity_id, EntityId::new(BOOT, c.0.id(), 0));
    }

    const ROOT: Peer = Peer { pid: 5150, uid: 0 };
    const T: SessionRef = SessionRef {
        root_tgid: 4200,
        _pad: 0,
        root_start_ns: 900_000_000,
    };

    fn lineage(tags: u32, child_tags: u32, orphan_of: u32, s: SessionRef) -> TaskLineage {
        TaskLineage {
            tags,
            orphan_of,
            child_tags,
            parent_tgid_at_fork: 1,
            agent_session: s,
            pkg_session: ZERO,
            web_session: ZERO,
        }
    }

    #[derive(Clone)]
    enum L {
        Is(Option<TaskLineage>),
        Gone,
        Err,
    }

    struct FakeProcs(HashMap<u32, L>);

    impl Procs for FakeProcs {
        fn lineage(&self, pid: u32) -> io::Result<Option<TaskLineage>> {
            match self.0.get(&pid).cloned().unwrap_or(L::Is(None)) {
                L::Is(l) => Ok(l),
                L::Gone => Err(io::ErrorKind::NotFound.into()),
                L::Err => Err(io::Error::other("EIO")),
            }
        }
        fn describe(&self, m: &MemberRec) -> Member {
            Member {
                pid: m.tgid,
                entity_id: EntityId::new(BOOT, m.tgid, 1),
                executable: "/usr/bin/sleep".into(),
                state: "S".into(),
            }
        }
    }

    struct FakeEnum {
        members: Vec<MemberRec>,
        calls: Arc<AtomicUsize>,
        releases: Arc<AtomicUsize>,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Enumerator for FakeEnum {
        fn members(&mut self, s: SessionRef) -> Result<(Vec<MemberRec>, Enumeration), String> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.log.lock().unwrap().push("list".into());
            let m = if s == T {
                self.members.clone()
            } else {
                Vec::new()
            };
            Ok((m, Enumeration::Mirror))
        }

        fn release(&mut self) {
            self.releases.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct Rig {
        x: Executor,
        rx: Receiver<Event>,
        status: Arc<Mutex<ResponseStatus>>,
        calls: Arc<AtomicUsize>,
        releases: Arc<AtomicUsize>,
        /// Every listing, and what a [`KillRig`] logs.
        log: Arc<Mutex<Vec<String>>>,
    }

    fn members(n: u32) -> Vec<MemberRec> {
        (0..n)
            .map(|i| MemberRec {
                tgid: 4200 + i,
                start_ns: 0,
                threads: 1,
            })
            .collect()
    }

    fn rig_with(enabled: bool, tx: bool, n: u32, procs: HashMap<u32, L>) -> Rig {
        let (etx, rx) = sync_channel(64);
        let status = Arc::new(Mutex::new(ResponseStatus::default()));
        let calls = Arc::new(AtomicUsize::new(0));
        let releases = Arc::new(AtomicUsize::new(0));
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let e: Option<Box<dyn Enumerator + Send>> = (!tx).then(|| {
            Box::new(FakeEnum {
                members: members(n),
                calls: calls.clone(),
                releases: releases.clone(),
                log: log.clone(),
            }) as Box<dyn Enumerator + Send>
        });
        let x = Executor::new(
            enabled,
            BOOT.into(),
            Closure::None,
            Some(etx),
            status.clone(),
            e,
            Box::new(FakeProcs(procs)),
        );
        Rig {
            x,
            rx,
            status,
            calls,
            releases,
            log,
        }
    }

    fn rig(enabled: bool) -> Rig {
        rig_with(enabled, false, 3, HashMap::new())
    }

    fn session_id(s: SessionRef) -> String {
        EntityId::new(BOOT, s.root_tgid, s.root_start_ns).to_string()
    }

    fn req(cmd: Command, dry_run: bool) -> Request {
        Request {
            v: 1,
            cmd,
            session: cmd.on_session().then(|| session_id(T)),
            pid: None,
            lease_s: None,
            dry_run,
        }
    }

    fn events(r: &Rig) -> Vec<Response> {
        r.rx.try_iter()
            .map(|e| {
                e.lineage
                    .and_then(|l| l.response)
                    .expect("a response event")
            })
            .collect()
    }

    #[test]
    fn non_root_requester_is_refused() {
        let mut r = rig(true);
        let got = r.x.handle(
            &req(Command::KillLineage, true),
            Peer {
                pid: 5150,
                uid: 1000,
            },
        );
        assert_eq!(got.phase, Phase::Refused);
        assert_eq!(got.reason.as_deref(), Some("requester is not root"));
        let ev = events(&r);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].phase, Phase::Refused);
        assert_eq!(r.status.lock().unwrap().refused, 1);
        assert_eq!(r.calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn tagged_requester_is_refused_and_the_event_names_it() {
        let other = SessionRef { root_tgid: 77, ..T };
        for l in [
            lineage(1, 0, 0, other),
            lineage(0, 4, 0, ZERO),
            lineage(0, 0, 9, ZERO),
        ] {
            let mut r = rig_with(true, false, 3, HashMap::from([(5150, L::Is(Some(l)))]));
            let got = r.x.handle(&req(Command::KillLineage, false), ROOT);
            assert_eq!(got.phase, Phase::Refused);
            assert_eq!(
                got.reason.as_deref(),
                Some("requester is inside a tagged session")
            );
            let ev = events(&r);
            assert_eq!(ev.len(), 1, "{ev:?}");
            assert_eq!(ev[0].phase, Phase::Refused);
            assert_eq!(ev[0].requester, Requester { pid: 5150, uid: 0 });
            assert_eq!(r.calls.load(Ordering::Relaxed), 0);
        }
        let mut r = rig_with(true, false, 3, HashMap::from([(5150, L::Gone)]));
        let got = r.x.handle(&req(Command::KillLineage, true), ROOT);
        assert_eq!(got.reason.as_deref(), Some("requester exited"));
        let mut r = rig_with(true, false, 3, HashMap::from([(5150, L::Err)]));
        let got = r.x.handle(&req(Command::KillLineage, true), ROOT);
        assert_eq!(
            got.phase,
            Phase::Refused,
            "an unreadable requester is not trusted"
        );
    }

    /// A tagged requester is refused whatever it asks, so it does not get to
    /// keep the thread from the others; nor does one whose lineage cannot be
    /// read.
    #[test]
    fn a_requester_that_will_be_refused_is_hardly_waited_for() {
        let wait = |uid: u32, l: L| {
            let r = rig_with(true, false, 3, HashMap::from([(5150, l)]));
            Handler::patience(&r.x, Peer { pid: 5150, uid })
        };
        let other = SessionRef { root_tgid: 77, ..T };
        let honest = wait(0, L::Is(None));
        assert!(honest >= Duration::from_secs(1), "{honest:?}");
        for (what, got) in [
            ("tagged", wait(0, L::Is(Some(lineage(1, 0, 0, other))))),
            ("child tags", wait(0, L::Is(Some(lineage(0, 4, 0, ZERO))))),
            ("orphan", wait(0, L::Is(Some(lineage(0, 0, 9, ZERO))))),
            ("gone", wait(0, L::Gone)),
            ("unreadable", wait(0, L::Err)),
            ("not root", wait(1000, L::Is(None))),
        ] {
            assert!(got <= Duration::from_millis(100), "{what}: {got:?}");
        }
    }

    #[test]
    fn disabled_response_is_a_dry_run_in_audit_mode() {
        let mut r = rig(false);
        assert!(!r.status.lock().unwrap().enabled);
        for cmd in Command::ALL {
            let got = r.x.handle(&req(cmd, false), ROOT);
            assert_eq!(got.mode, Mode::Audit, "{cmd:?}");
            assert_eq!(got.phase, Phase::Completed, "{cmd:?}: {:?}", got.reason);
            let ev = events(&r);
            assert_eq!(ev.len(), 1, "{cmd:?}");
            assert_eq!((ev[0].mode, ev[0].phase), (Mode::Audit, Phase::Completed));
            assert_eq!(ev[0].id, got.id);
        }
    }

    #[test]
    fn dry_run_reports_members_and_changes_nothing() {
        let mut procs = HashMap::new();
        procs.insert(4242, L::Is(Some(lineage(1, 0, 0, T))));
        let mut r = rig_with(true, false, 3, procs);
        let mut by_pid = req(Command::FreezeLineage, true);
        by_pid.session = None;
        by_pid.pid = Some(4242);
        for q in [req(Command::KillLineage, true), by_pid] {
            let got = r.x.handle(&q, ROOT);
            assert_eq!((got.phase, got.mode), (Phase::Completed, Mode::Audit));
            assert_eq!(got.members, Some(3));
            assert_eq!(got.member_sample.len(), 3);
            assert_eq!(got.member_sample[0].pid, 4200);
            assert_eq!(got.enumeration, Some(Enumeration::Mirror));
            assert_eq!(got.session.as_deref(), Some(session_id(T).as_str()));
            assert_eq!(got.outcome, None);
            assert_eq!(got.killed, None);
        }
        assert_eq!(r.calls.load(Ordering::Relaxed), 2);
        let st = r.status.lock().unwrap();
        assert!(st.marks.is_empty());
        assert_eq!(st.refused, 0);
        assert_eq!(
            st.last.as_ref().map(|l| l.phase.as_str()),
            Some("completed")
        );
    }

    #[test]
    fn daemon_session_is_refused() {
        let me = std::process::id();
        let procs = HashMap::from([(me, L::Is(Some(lineage(1, 0, 0, T))))]);
        let mut r = rig_with(true, false, 3, procs);
        let got = r.x.handle(&req(Command::KillLineage, true), ROOT);
        assert_eq!(got.phase, Phase::Refused);
        assert_eq!(
            got.reason.as_deref(),
            Some("the target is the daemon's own session")
        );
    }

    #[test]
    fn empty_and_unparsable_targets_are_refused() {
        let mut r = rig_with(true, false, 0, HashMap::new());
        let got = r.x.handle(&req(Command::KillLineage, true), ROOT);
        assert_eq!(
            got.reason.as_deref(),
            Some("the session has no live member")
        );
        let mut q = req(Command::KillLineage, true);
        q.session = Some("junk".into());
        let got = r.x.handle(&q, ROOT);
        assert_eq!(got.phase, Phase::Refused);
        let mut q = req(Command::KillLineage, true);
        q.session = None;
        let got = r.x.handle(&q, ROOT);
        assert_eq!(got.phase, Phase::Refused, "no target");
        let mut q = req(Command::KillLineage, true);
        q.session = None;
        q.pid = Some(1);
        let got = r.x.handle(&q, ROOT);
        assert_eq!(
            got.reason.as_deref(),
            Some("the target is not in an agent session")
        );
    }

    #[test]
    fn sample_is_capped_at_64() {
        let mut r = rig_with(true, false, 100, HashMap::new());
        let got = r.x.handle(&req(Command::KillLineage, true), ROOT);
        assert_eq!(got.members, Some(100));
        assert_eq!(got.member_sample.len(), SAMPLE);
    }

    #[test]
    fn closure_follows_the_attached_hooks() {
        let hooks = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert_eq!(closure_of(&hooks(&[])), Closure::None);
        assert_eq!(
            closure_of(&hooks(&["file_open", "bprm_check_security"])),
            Closure::None
        );
        assert_eq!(
            closure_of(&hooks(&["file_open", "resp_task_alloc"])),
            Closure::ForkOnly
        );
        assert_eq!(
            closure_of(&hooks(&["resp_bprm", "resp_task_alloc"])),
            Closure::Full
        );
        // The exec deny alone closes nothing: members still fork.
        assert_eq!(closure_of(&hooks(&["resp_bprm"])), Closure::None);
    }

    #[test]
    fn inheritance_lists_the_attached_lineage_writers_in_run_order() {
        let hooks = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let of = |names: &[&str]| inheritance_of(&hooks(names));
        // T2: the fork deny writes the lineage before the fork program.
        assert_eq!(
            of(&["sched_process_fork", "file_open", "resp_task_alloc"]),
            ["resp_task_alloc", "sched_process_fork"]
        );
        // T2, the fork deny rejected.
        assert_eq!(
            of(&["sched_process_fork", "file_open", "inherit_task_alloc"]),
            ["inherit_task_alloc", "sched_process_fork"]
        );
        // Below T2.
        assert_eq!(
            of(&[
                "sched_process_fork",
                "security_file_open",
                "security_task_alloc"
            ]),
            ["security_task_alloc", "sched_process_fork"]
        );
        // An old kernel below T2: the fork program alone.
        assert_eq!(
            of(&["sched_process_fork", "security_file_open"]),
            ["sched_process_fork"]
        );
        assert!(of(&["file_open", "security_bprm_check"]).is_empty());
    }

    #[test]
    fn enforce_is_not_implemented_yet() {
        let mut r = rig(true);
        let got = r.x.handle(&req(Command::KillLineage, false), ROOT);
        assert_eq!(got.phase, Phase::Refused);
        assert_eq!(got.reason.as_deref(), Some("not implemented in this build"));
    }

    #[test]
    fn tx_refuses_every_command_and_emits_the_event() {
        let mut r = rig_with(true, true, 3, HashMap::new());
        let mut n = 0;
        for cmd in Command::ALL {
            for dry_run in [true, false] {
                let got = r.x.handle(&req(cmd, dry_run), ROOT);
                assert_eq!(got.phase, Phase::Refused, "{cmd:?} {dry_run}");
                assert_eq!(
                    got.reason.as_deref(),
                    Some("unavailable: no sensor (Tx)"),
                    "{cmd:?} {dry_run}"
                );
                n += 1;
            }
        }
        let ev = events(&r);
        assert_eq!(ev.len(), n);
        assert!(ev.iter().all(|e| e.phase == Phase::Refused));
        assert_eq!(r.status.lock().unwrap().refused, n as u64);
    }

    // ---- kill_lineage enforced (Task 9) ----

    use std::sync::atomic::AtomicU64;

    use crate::response::marks::{MarksOver, MemMaps};
    use crate::response::{SignalResult, Signaller};

    type Log = Arc<Mutex<Vec<String>>>;
    type SharedMarks = Arc<Mutex<MarksOver<MemMaps>>>;

    /// The marks, shared with the test, each call logged.
    struct LoggedMarks(SharedMarks, Log);

    impl Marks for LoggedMarks {
        fn put(&mut self, s: SessionRef, mode: u32, until: u64) -> Result<(), String> {
            self.1.lock().unwrap().push("put".into());
            self.0.lock().unwrap().put(s, mode, until)
        }
        fn remove(&mut self, s: SessionRef) -> Option<SessionMark> {
            self.1.lock().unwrap().push("remove".into());
            self.0.lock().unwrap().remove(s)
        }
        fn get(&self, s: SessionRef) -> Option<SessionMark> {
            self.0.lock().unwrap().get(s)
        }
        fn all(&self) -> Vec<(SessionRef, SessionMark)> {
            self.0.lock().unwrap().all()
        }
    }

    /// Members die at SIGKILL unless `immortal`, and read `T` from their
    /// first SIGSTOP on unless `deaf`.
    struct FakeSig {
        log: Log,
        killed: Arc<Mutex<Vec<u32>>>,
        immortal: Arc<std::sync::atomic::AtomicBool>,
        stopped: Arc<Mutex<Vec<u32>>>,
        deaf: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Signaller for FakeSig {
        fn signal(&mut self, m: &MemberRec, sig: i32) -> SignalResult {
            self.log
                .lock()
                .unwrap()
                .push(format!("signal {sig} {}", m.tgid));
            if sig == libc::SIGKILL && !self.immortal.load(Ordering::Relaxed) {
                self.killed.lock().unwrap().push(m.tgid);
            }
            if sig == libc::SIGSTOP && !self.deaf.load(Ordering::Relaxed) {
                self.stopped.lock().unwrap().push(m.tgid);
            }
            SignalResult::Sent
        }
        fn state(&mut self, m: &MemberRec) -> Option<char> {
            let stopped = self.stopped.lock().unwrap().contains(&m.tgid);
            (!self.killed.lock().unwrap().contains(&m.tgid)).then_some(if stopped {
                'T'
            } else {
                'S'
            })
        }
    }

    struct KillRig {
        r: Rig,
        marks: SharedMarks,
        log: Log,
        clock: Arc<AtomicU64>,
        immortal: Arc<std::sync::atomic::AtomicBool>,
        /// Members ignore SIGSTOP while set.
        deaf: Arc<std::sync::atomic::AtomicBool>,
        /// What the pause between rounds really sleeps, in ms.
        pause_ms: Arc<AtomicU64>,
    }

    const LEASE: u64 = 60;
    const MAX: u64 = 600;
    const START: u64 = 1_000 * NS;

    fn kill_rig(immortal: bool) -> KillRig {
        kill_rig_skipping(immortal, 0)
    }

    /// As [`kill_rig`]; every reading of the fork program's skips is
    /// `step` more than the one before.
    fn kill_rig_skipping(immortal: bool, step: u64) -> KillRig {
        kill_rig_of(3, immortal, step)
    }

    /// As [`kill_rig_skipping`], for a session of `n` members.
    fn kill_rig_of(n: u32, immortal: bool, step: u64) -> KillRig {
        let s2 = AtomicU64::new(100);
        let mut r = rig_with(true, false, n, HashMap::new());
        let marks: SharedMarks = Arc::new(Mutex::new(MarksOver::new(MemMaps::default())));
        let log: Log = r.log.clone();
        let clock = Arc::new(AtomicU64::new(START));
        let killed = Arc::new(Mutex::new(Vec::new()));
        let mortality = Arc::new(std::sync::atomic::AtomicBool::new(immortal));
        let stopped = Arc::new(Mutex::new(Vec::new()));
        let deaf = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pause_ms = Arc::new(AtomicU64::new(0));
        let (l2, c2, i2) = (log.clone(), clock.clone(), mortality.clone());
        let (d2, p2) = (deaf.clone(), pause_ms.clone());
        let parts = KillParts {
            marks: Box::new(LoggedMarks(marks.clone(), log.clone())),
            signaller: Box::new(move |_| {
                Ok(Box::new(FakeSig {
                    log: l2.clone(),
                    killed: killed.clone(),
                    immortal: i2.clone(),
                    stopped: stopped.clone(),
                    deaf: d2.clone(),
                }) as Box<dyn Signaller>)
            }),
            clock: Box::new(move || c2.load(Ordering::Relaxed)),
            sleep: Box::new(move |_| {
                std::thread::sleep(Duration::from_millis(p2.load(Ordering::Relaxed)));
            }),
            mirror_lossy: Box::new(|| false),
            fork_skips: Box::new(move || Some(s2.fetch_add(step, Ordering::Relaxed))),
            lease_s: LEASE,
            lease_max_s: MAX,
            // Immortal members: 0, so the first run ends `pending` at once.
            // Mortal: the run completes in its rounds (the sleep is a no-op).
            deadline_s: if immortal { 0 } else { 5 },
            actions: None,
        };
        r.x = std::mem::replace(&mut r.x, rig(true).x).with_kill(parts);
        KillRig {
            r,
            marks,
            log,
            clock,
            immortal: mortality,
            deaf,
            pause_ms,
        }
    }

    fn kill(k: &mut KillRig) -> Response {
        k.r.x.handle(&req(Command::KillLineage, false), ROOT)
    }

    #[test]
    fn the_enumerator_is_released_after_every_command() {
        let mut r = rig(false);
        r.x.handle(&req(Command::KillLineage, true), ROOT);
        assert!(r.calls.load(Ordering::Relaxed) > 0);
        assert_eq!(r.releases.load(Ordering::Relaxed), 1);
        // A completed kill releases it too.
        let mut k = kill_rig(false);
        let got = kill(&mut k);
        assert_eq!(got.outcome, Some(Outcome::Complete));
        assert_eq!(k.r.releases.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_kill_without_closure_is_partial_when_forks_were_skipped() {
        let mut k = kill_rig(false);
        assert_eq!(kill(&mut k).outcome, Some(Outcome::Complete));
        assert_eq!(k.r.status.lock().unwrap().fork_skipped, 0);
        // The rig has no closure. Two forks skipped between the start of
        // the kill and its last round.
        let mut k = kill_rig_skipping(false, 2);
        assert_eq!(kill(&mut k).outcome, Some(Outcome::Partial));
        assert_eq!(k.r.status.lock().unwrap().fork_skipped, 2);
        assert!(k.marks.lock().unwrap().all().is_empty());
    }

    #[test]
    fn a_pending_kill_counts_the_skips_since_it_began() {
        let mut k = kill_rig_skipping(true, 1);
        assert_eq!(kill(&mut k).outcome, Some(Outcome::Pending));
        k.r.x.tick();
        assert_eq!(k.r.status.lock().unwrap().fork_skipped, 0, "not over yet");
        k.immortal.store(false, Ordering::Relaxed);
        k.r.x.tick();
        k.r.x.tick();
        let st = k.r.status.lock().unwrap();
        assert_eq!(st.kill_pending, 0);
        // Read at the start (100), then once per run that got to its end.
        assert!(st.fork_skipped >= 2, "{}", st.fork_skipped);
        assert_eq!(
            st.last.as_ref().and_then(|l| l.outcome.as_deref()),
            Some("partial")
        );
    }

    fn sigkills(k: &KillRig) -> usize {
        let log = k.log.lock().unwrap();
        log.iter().filter(|l| l.starts_with("signal 9 ")).count()
    }

    /// Without closure a tick sends no SIGKILL while a member still runs
    /// (it would only free a place for that member to fork into), and the
    /// kill stays `pending`. Once the members read stopped a tick kills.
    #[test]
    fn a_tick_holds_its_kill_while_a_member_still_runs() {
        let mut k = kill_rig(true);
        k.deaf.store(true, Ordering::Relaxed);
        // The request kills at its deadline all the same.
        assert_eq!(kill(&mut k).outcome, Some(Outcome::Pending));
        assert_eq!(sigkills(&k), 3);
        k.immortal.store(false, Ordering::Relaxed);
        // 60 ms a round: the tick's 100 ms end before its stop rounds do.
        k.pause_ms.store(60, Ordering::Relaxed);
        k.r.x.tick();
        assert_eq!(sigkills(&k), 3, "{:?}", k.log.lock().unwrap());
        assert_eq!(k.r.status.lock().unwrap().kill_pending, 1);
        k.deaf.store(false, Ordering::Relaxed);
        k.r.x.tick();
        assert_eq!(sigkills(&k), 6, "{:?}", k.log.lock().unwrap());
        k.r.x.tick();
        let st = k.r.status.lock().unwrap();
        assert_eq!(st.kill_pending, 0);
        assert_eq!(
            st.last.as_ref().and_then(|l| l.outcome.as_deref()),
            Some("complete")
        );
    }

    /// Members that never read stopped do not hold a pending kill off for
    /// good: when the retries' stop rounds are spent a tick kills what it
    /// lists, and the outcome says the set never stopped.
    #[test]
    fn ticks_kill_members_that_never_stop_when_the_stop_rounds_run_out() {
        let mut k = kill_rig(true);
        k.deaf.store(true, Ordering::Relaxed);
        assert_eq!(kill(&mut k).outcome, Some(Outcome::Pending));
        k.immortal.store(false, Ordering::Relaxed);
        k.pause_ms.store(60, Ordering::Relaxed);
        let mut ticks = 0;
        while k.r.status.lock().unwrap().kill_pending > 0 {
            ticks += 1;
            // At least two stop rounds a tick, then one tick to kill and
            // one to find nothing left.
            assert!(ticks <= 8, "still pending after {ticks} ticks");
            k.r.x.tick();
        }
        assert!(ticks >= 2, "killed on tick {ticks} with stop rounds left");
        assert_eq!(sigkills(&k), 6);
        let st = k.r.status.lock().unwrap();
        assert_eq!(
            st.last.as_ref().and_then(|l| l.outcome.as_deref()),
            Some("partial")
        );
    }

    #[test]
    fn a_dry_run_never_writes_a_mark() {
        for enabled_cmd in [Command::KillLineage, Command::FreezeLineage] {
            let mut k = kill_rig(false);
            let got = k.r.x.handle(&req(enabled_cmd, true), ROOT);
            assert_eq!(got.mode, Mode::Audit, "{enabled_cmd:?}");
            assert_eq!(*k.log.lock().unwrap(), ["list"]);
            assert!(k.marks.lock().unwrap().all().is_empty());
        }
    }

    /// The mark is what stops the session's forks, and listing is the
    /// expensive step (the iterator is loaded for it): a session that
    /// takes the CPU must not be able to hold the mark off by slowing the
    /// listing.
    #[test]
    fn kill_marks_before_it_lists() {
        let mut k = kill_rig(false);
        assert_eq!(kill(&mut k).outcome, Some(Outcome::Complete));
        let log = k.log.lock().unwrap().clone();
        assert_eq!(log.first().map(String::as_str), Some("put"), "{log:?}");
        assert!(log.contains(&"list".to_string()), "{log:?}");
    }

    #[test]
    fn a_kill_refused_after_the_mark_removes_it() {
        let mut k = kill_rig_of(0, false, 0);
        let got = kill(&mut k);
        assert_eq!(got.phase, Phase::Refused, "{got:?}");
        assert_eq!(*k.log.lock().unwrap(), ["put", "list", "remove"]);
        assert!(k.marks.lock().unwrap().all().is_empty());
        assert!(k.r.status.lock().unwrap().marks.is_empty());
    }

    #[test]
    fn a_pending_kill_holds_the_enumerator_until_it_ends() {
        let mut k = kill_rig(true);
        assert_eq!(kill(&mut k).outcome, Some(Outcome::Pending));
        k.r.x.tick();
        assert_eq!(k.r.releases.load(Ordering::Relaxed), 0, "released mid-kill");
        k.immortal.store(false, Ordering::Relaxed);
        k.r.x.tick();
        k.r.x.tick();
        assert_eq!(k.r.status.lock().unwrap().kill_pending, 0);
        assert_eq!(k.r.releases.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn kill_marks_before_it_signals() {
        let mut k = kill_rig(false);
        kill(&mut k);
        let log = k.log.lock().unwrap().clone();
        let put = log.iter().position(|l| l == "put");
        let signal = log.iter().position(|l| l.starts_with("signal"));
        assert!(put.is_some() && signal.is_some(), "{log:?}");
        assert!(put < signal, "{log:?}");
    }

    #[test]
    fn kill_removes_the_mark_on_completion() {
        let mut k = kill_rig(false);
        let got = kill(&mut k);
        assert_eq!(got.phase, Phase::Completed, "{got:?}");
        assert_eq!(got.outcome, Some(Outcome::Complete));
        assert_eq!(got.killed, Some(3));
        assert!(got.counters.is_some());
        assert!(k.log.lock().unwrap().contains(&"remove".to_string()));
        let m = k.marks.lock().unwrap();
        assert!(m.all().is_empty());
        let ev = events(&k.r);
        let phases: Vec<_> = ev.iter().map(|e| e.phase).collect();
        assert_eq!(phases, [Phase::Requested, Phase::Completed]);
        assert!(ev.iter().all(|e| e.id == got.id));
    }

    #[test]
    fn pending_kill_keeps_the_mark_and_renews_on_tick() {
        let mut k = kill_rig(true);
        let got = kill(&mut k);
        assert_eq!(got.outcome, Some(Outcome::Pending), "{got:?}");
        assert!(!got.survivors.is_empty());
        let until = k.marks.lock().unwrap().get(T).unwrap().until_boot_ns;
        assert_eq!(until, START + LEASE * NS);
        assert_eq!(k.r.status.lock().unwrap().kill_pending, 1);
        assert_eq!(k.r.status.lock().unwrap().marks.len(), 1);
        k.clock.store(START + 10 * NS, Ordering::Relaxed);
        let signals = k.log.lock().unwrap().len();
        k.r.x.tick();
        let until = k.marks.lock().unwrap().get(T).unwrap().until_boot_ns;
        assert_eq!(until, START + 10 * NS + LEASE * NS);
        assert!(k.log.lock().unwrap().len() > signals, "no round on tick");
        assert_eq!(k.r.status.lock().unwrap().kill_pending, 1);
        // The renewal never passes started + max.
        k.clock.store(START + (MAX - 5) * NS, Ordering::Relaxed);
        k.r.x.tick();
        let until = k.marks.lock().unwrap().get(T).unwrap().until_boot_ns;
        assert_eq!(until, START + MAX * NS);
    }

    #[test]
    fn pending_kill_completes_when_the_last_member_dies() {
        let mut k = kill_rig(true);
        let first = kill(&mut k);
        assert_eq!(first.outcome, Some(Outcome::Pending));
        let _ = events(&k.r);
        k.immortal.store(false, Ordering::Relaxed);
        k.clock.store(START + NS, Ordering::Relaxed);
        // The round that kills them, then the round that finds none.
        k.r.x.tick();
        k.r.x.tick();
        let ev = events(&k.r);
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0].id, first.id);
        assert_eq!(ev[0].phase, Phase::Completed);
        assert_eq!(ev[0].outcome, Some(Outcome::Complete), "{ev:?}");
        assert!(k.marks.lock().unwrap().all().is_empty());
        assert_eq!(k.r.status.lock().unwrap().kill_pending, 0);
    }

    #[test]
    fn pending_kill_is_abandoned_at_the_maximum_lease() {
        let mut k = kill_rig(true);
        let first = kill(&mut k);
        let _ = events(&k.r);
        k.clock.store(START + MAX * NS, Ordering::Relaxed);
        k.r.x.tick();
        assert!(k.marks.lock().unwrap().all().is_empty());
        assert_eq!(k.r.status.lock().unwrap().kill_pending, 0);
        let ev = events(&k.r);
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0].id, first.id);
        assert_eq!(ev[0].phase, Phase::Completed);
        assert_eq!(ev[0].outcome, Some(Outcome::Abandoned));
        assert!(!ev[0].survivors.is_empty());
        // Nothing more happens on later ticks.
        k.r.x.tick();
        assert!(events(&k.r).is_empty());
    }

    #[test]
    fn refused_kill_leaves_no_mark() {
        // The daemon's own session.
        let mut k = kill_rig(false);
        k.r.x.daemon_session = T;
        let got = kill(&mut k);
        assert_eq!(got.phase, Phase::Refused);
        // A session with no member.
        let mut k2 = kill_rig(false);
        let mut q = req(Command::KillLineage, false);
        q.session = Some(session_id(SessionRef { root_tgid: 99, ..T }));
        assert_eq!(k2.r.x.handle(&q, ROOT).phase, Phase::Refused);
        assert!(k.log.lock().unwrap().is_empty(), "{:?}", k.log);
        for k in [k, k2] {
            assert!(k.marks.lock().unwrap().all().is_empty());
        }
    }

    #[test]
    fn second_kill_of_a_doomed_session_is_refused_with_the_first_id() {
        let mut k = kill_rig(true);
        let first = kill(&mut k);
        assert_eq!(first.outcome, Some(Outcome::Pending));
        k.marks.lock().unwrap().maps_mut().rows[0].1.denied_forks = 4;
        let before = k.marks.lock().unwrap().get(T).unwrap();
        let log = k.log.lock().unwrap().len();
        k.clock.store(START + NS, Ordering::Relaxed);
        let second = kill(&mut k);
        assert_eq!(second.phase, Phase::Refused);
        assert_eq!(second.id, first.id);
        assert_eq!(
            second.reason,
            Some(format!(
                "kill_lineage {} is already running for this session",
                first.id
            ))
        );
        assert_eq!(k.marks.lock().unwrap().get(T).unwrap(), before);
        assert_eq!(
            k.log.lock().unwrap().len(),
            log,
            "the second request wrote or signalled"
        );
    }
}
