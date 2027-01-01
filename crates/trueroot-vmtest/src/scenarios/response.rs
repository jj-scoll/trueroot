//! Response actions (W5): the control socket, the requester check, the dry
//! run, and the refusal at Tx.
//!
//! Every session these scenarios start is a fixture (`lt-agent` running a
//! script), and every process they end is one of its members, by its own
//! distinctive `sleep` duration.

use std::fs;
use std::path::Path;
use std::process::{Child, Output};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use aya::maps::{Array, Map, MapData};
use trueroot::clock::{Clock, SystemClock};
use trueroot::loader::PinLayout;
use trueroot::response::Marks;
use trueroot::response::marks::PinnedMarks;
use trueroot::response::pidfd::pidfd_open;
use trueroot::response::skips::ForkSkips;
use trueroot::task_storage::TaskStorageMap;
use trueroot_common::{RESP_MODE_HOLD, SessionRef, TaskLineage, maps};
use trueroot_events::{Closure, Event, Mode, Outcome, Phase, Response};

use super::coverage::{coverage, is_coverage};
use super::lineage::{AGENT, CATALOGUE, command, install_fixtures};
use super::loader::{READY, fresh, start_ready};
use super::policy::remove_dir;
use super::{Scenario, T1_LEGS, T2_LEGS};
use crate::bench::arms::alive;
use crate::bench::procfs::clk_tck;
use crate::ctx::{Ctx, DaemonGuard, PIN_ROOT, STALLED, TRUEROOT_BIN, wait_progress};

pub const SCENARIOS: &[Scenario] = &[
    s(
        "response_audit_changes_nothing",
        response_audit_changes_nothing,
    ),
    s(
        "response_refuses_tagged_requester",
        response_refuses_tagged_requester,
    ),
    s("response_refused_at_tx", response_refused_at_tx),
    s(
        "response_enumeration_matches_proc",
        response_enumeration_matches_proc,
    ),
    Scenario {
        name: "kill_lineage_below_t2",
        distros: T1_LEGS,
        run: kill_lineage_below_t2,
    },
    s(
        "kill_lineage_includes_orphans",
        kill_lineage_includes_orphans,
    ),
    s(
        "kill_lineage_spares_other_session",
        kill_lineage_spares_other_session,
    ),
    t2(
        "kill_lineage_fork_bomb_no_survivors",
        kill_lineage_fork_bomb_no_survivors,
    ),
    t2("kill_lineage_clone_kinds", kill_lineage_clone_kinds),
    t2(
        "response_hooks_rejected_degrade",
        response_hooks_rejected_degrade,
    ),
    t2(
        "response_idle_fork_cost_reported",
        response_idle_fork_cost_reported,
    ),
    t2("response_mark_scope", response_mark_scope),
    t2(
        "response_dry_run_leaves_no_mark",
        response_dry_run_leaves_no_mark,
    ),
    t2(
        "response_failed_fork_frees_storage",
        response_failed_fork_frees_storage,
    ),
    t2(
        "response_child_inherits_without_fork_program",
        response_child_inherits_without_fork_program,
    ),
    t2(
        "response_inherit_only_without_fork_deny",
        response_inherit_only_without_fork_deny,
    ),
    t2(
        "kill_lineage_fork_bomb_inherit_only",
        kill_lineage_fork_bomb_inherit_only,
    ),
    Scenario {
        name: "response_inherit_twin_below_t2",
        distros: T1_LEGS,
        run: response_inherit_twin_below_t2,
    },
    s(
        "response_inherit_program_rejected",
        response_inherit_program_rejected,
    ),
];

const fn s(name: &'static str, run: fn(&Ctx) -> Result<()>) -> Scenario {
    Scenario {
        name,
        distros: &[],
        run,
    }
}

const fn t2(name: &'static str, run: fn(&Ctx) -> Result<()>) -> Scenario {
    Scenario {
        name,
        distros: T2_LEGS,
        run,
    }
}

const WAIT: Duration = Duration::from_secs(20);
/// The sleep the fixtures' members run; `pkill -f` finds them by it.
const SLEEP: &str = "sleep 3007";
/// The store below the daemon's default `state_dir`.
const STORE_DIR: &str = "/var/lib/trueroot/store";

/// Clean slate, fixtures, test catalogue, a daemon with `cfg` that has
/// beaten once.
fn begin(ctx: &Ctx, cfg: &str) -> Result<DaemonGuard> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, _) = start_ready(ctx, cfg, &[])?;
    Ok(d)
}

/// Ends the fixtures' members (each runs [`SLEEP`]), the daemon, and the
/// state. The store too: 100 fork bombs write about 900 MiB to it, and the
/// daemon never deletes today's file, so a small disk stays full for the
/// scenarios that follow.
fn end(d: DaemonGuard) -> Result<()> {
    let _ = command(&["pkill", "-KILL", "-f", SLEEP]).status();
    drop(d);
    remove_dir(STORE_DIR)?;
    fresh()
}

/// Starts `lt-agent -c <script>` and returns it with its session id
/// (`lineage.agent_session` of its exec event).
pub(super) fn tagged_session(ctx: &Ctx, script: &str) -> Result<(Child, String)> {
    let child = command(&[AGENT, "-c", script])
        .spawn()
        .context("spawning lt-agent")?;
    let pid = child.id();
    let e = ctx
        .wait_event(
            |e| {
                e.event.action == "exec"
                    && e.process.as_ref().is_some_and(|p| p.pid == pid)
                    && e.lineage
                        .as_ref()
                        .is_some_and(|l| l.agent_session.is_some())
            },
            WAIT,
        )
        .with_context(|| format!("no tagged exec event for lt-agent pid {pid}"))?;
    let session = e
        .lineage
        .and_then(|l| l.agent_session)
        .context("no agent_session")?;
    println!("session {session} (lt-agent pid {pid})");
    Ok((child, session))
}

/// The pids whose command line is exactly [`SLEEP`].
fn sleepers() -> Vec<u32> {
    let mut out = Vec::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let cmd = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if cmd == b"sleep\x003007\x00" && alive(pid) {
            out.push(pid);
        }
    }
    out.sort_unstable();
    out
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) -> Result<()> {
    let deadline = Instant::now() + WAIT;
    while !f() {
        if Instant::now() >= deadline {
            bail!("timeout after {WAIT:?} waiting for {what}");
        }
        sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn show_out(o: &Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}stderr:\n{}",
        o.status.code(),
        text(&o.stdout),
        text(&o.stderr)
    )
}

fn response_of(e: &Event) -> Option<&Response> {
    e.lineage.as_ref()?.response.as_ref()
}

/// Waits for a response event of `action` for which `pred` holds.
fn wait_response(ctx: &Ctx, action: &str, pred: impl Fn(&Response) -> bool) -> Result<Response> {
    let e = ctx
        .wait_event(
            |e| e.event.action == action && response_of(e).is_some_and(&pred),
            WAIT,
        )
        .with_context(|| format!("no matching {action} event"))?;
    response_of(&e).cloned().context("no response")
}

fn in_freeze_cgroup(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|c| c.contains("trueroot-frz-"))
}

/// Default config (response disabled): `kill-lineage` and `freeze` each
/// list the three members and change nothing.
fn response_audit_changes_nothing(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "")?;
    let script = format!("{SLEEP} & {SLEEP} & exec {SLEEP}");
    let (_agent, session) = tagged_session(ctx, &script)?;
    wait_for("three sleepers", || sleepers().len() == 3)?;
    let pids = sleepers();
    println!("members {pids:?}");
    for (args, action) in [
        (["kill-lineage", session.as_str()], "kill_lineage"),
        (["freeze", session.as_str()], "freeze_lineage"),
    ] {
        let out = ctx.trueroot_cli(&args);
        println!("trueroot {args:?}:\n{}", show_out(&out));
        ensure!(
            out.status.code() == Some(0),
            "trueroot {} exited {:?}",
            args[0],
            out.status.code()
        );
        let stdout = text(&out.stdout);
        ensure!(
            stdout.contains(&format!("{action} completed (audit): 3 members")),
            "no `3 members` line"
        );
        for p in &pids {
            ensure!(
                stdout.contains(&format!("  {p} ")),
                "member {p} not printed"
            );
        }
        let r = wait_response(ctx, action, |r| {
            r.mode == Mode::Audit
                && r.phase == Phase::Completed
                && r.session.as_deref() == Some(session.as_str())
        })?;
        ensure!(r.members == Some(3), "event members {:?}", r.members);
        for p in &pids {
            ensure!(alive(*p), "member {p} is gone after {action}");
            ensure!(!in_freeze_cgroup(*p), "member {p} is in a freeze cgroup");
        }
    }
    let st = ctx.status_json()?;
    let marks = &st["response"]["marks"];
    ensure!(
        marks.as_array().is_some_and(Vec::is_empty),
        "status response.marks {marks}"
    );
    ensure!(
        st["response"]["enabled"] == false,
        "response.enabled {}",
        st["response"]["enabled"]
    );
    end(d)
}

/// `response_enabled = true`: a request from inside a tagged session is
/// refused, with an event naming the requester, and the session lives.
fn response_refuses_tagged_requester(ctx: &Ctx) -> Result<()> {
    const PID: &str = "/run/w5-rq.pid";
    const ERR: &str = "/run/w5-rq.err";
    const CODE: &str = "/run/w5-rq.code";
    for f in [PID, ERR, CODE] {
        let _ = fs::remove_file(f);
    }
    let d = begin(ctx, "response_enabled = true\n")?;
    // The inner shell's `$$` is the pid `exec` gives trueroot: the
    // requester asks to kill its own session. Shell builtins only: the
    // NixOS leg's FHS PATH has no `mv`.
    let script = format!(
        "{SLEEP} & sh -c 'echo $$ > {PID}; exec {TRUEROOT_BIN} kill-lineage --pid $$' 2>{ERR}; \
         echo $? > {CODE}; wait"
    );
    let (mut agent, _session) = tagged_session(ctx, &script)?;
    // The code is whole once its newline is there.
    let waited = wait_for(CODE, || {
        fs::read_to_string(CODE).is_ok_and(|s| s.ends_with('\n'))
    });
    let waited = waited.with_context(|| {
        format!(
            "lt-agent {} try_wait {:?}; {}; files:\n{}",
            agent.id(),
            agent.try_wait(),
            session_ps(agent.id()),
            rq_files()
        )
    });
    explained(waited, &[])?;
    let code = fs::read_to_string(CODE)?.trim().to_owned();
    let err = fs::read_to_string(ERR).unwrap_or_default();
    let rq: u32 = fs::read_to_string(PID)?.trim().parse()?;
    println!("requester {rq}: exit {code}; stderr: {err}");
    ensure!(
        code == "1",
        "kill-lineage from inside exited {code} (want 1)"
    );
    ensure!(
        err.contains("requester is inside a tagged session"),
        "stderr lacks the reason"
    );
    wait_response(ctx, "kill_lineage", |r| {
        r.phase == Phase::Refused && r.requester.pid == rq
    })?;
    ensure!(alive(agent.id()), "lt-agent {} is gone", agent.id());
    ensure!(sleepers().len() == 1, "sleepers {:?}", sleepers());
    // status.json is written once a tick.
    wait_for("status response.refused >= 1", || {
        ctx.status_json()
            .is_ok_and(|st| st["response"]["refused"].as_u64() >= Some(1))
    })?;
    end(d)
}

/// At Tx the socket is still served: every command is refused with an
/// event, exit 1, never "daemon not running".
fn response_refused_at_tx(ctx: &Ctx) -> Result<()> {
    fresh()?;
    let d = ctx.start_daemon_with("", &["--test-reject-program", "sched_process_exec"]);
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Ok(v) = ctx.status_json()
            && v["pid"] == d.pid()
        {
            break v;
        }
        ensure!(
            Instant::now() < deadline,
            "daemon {} wrote no status",
            d.pid()
        );
        sleep(Duration::from_millis(50));
    };
    ensure!(status["tier"] == "Tx", "tier {} (want Tx)", status["tier"]);
    for (args, action) in [
        (&["isolate", "--dry-run"][..], "isolate_host"),
        (&["kill-lineage", "--pid", "1"][..], "kill_lineage"),
    ] {
        let out = ctx.trueroot_cli(args);
        println!("trueroot {args:?}:\n{}", show_out(&out));
        ensure!(
            out.status.code() == Some(1),
            "trueroot {args:?} exited {:?} (want 1)",
            out.status.code()
        );
        ensure!(
            text(&out.stderr).contains("no sensor (Tx)"),
            "stderr lacks `no sensor (Tx)`"
        );
        wait_response(ctx, action, |r| r.phase == Phase::Refused)?;
    }
    drop(d);
    fresh()
}

/// Every process below `root` in `/proc` (zombies included), with `root`.
fn tree(root: u32) -> Vec<u32> {
    let mut parent = std::collections::HashMap::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let ppid = stat
            .rfind(')')
            .and_then(|i| stat[i + 1..].split_ascii_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok());
        if let Some(ppid) = ppid {
            parent.insert(pid, ppid);
        }
    }
    let mut out: Vec<u32> = parent
        .keys()
        .copied()
        .filter(|&p| {
            let mut cur = p;
            for _ in 0..64 {
                if cur == root {
                    return true;
                }
                match parent.get(&cur) {
                    Some(&pp) if pp != 0 => cur = pp,
                    _ => return false,
                }
            }
            false
        })
        .collect();
    out.sort_unstable();
    out
}

fn pin_count() -> usize {
    fs::read_dir("/sys/fs/bpf/trueroot/maps").map_or(0, |d| d.count())
}

/// Lines of `log` that name a state reset.
fn resets(log: &Path) -> Vec<String> {
    fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("trueroot_state_reset"))
        .map(str::to_owned)
        .collect()
}

/// Session 1: a process of 8 threads, a process with 2000 sleeping
/// children (more than one seq page of records), a zombie and the root.
/// Session 2: three sleepers. The dry run lists session 1 from the task
/// iterator, exactly as `/proc` has it, and loads nothing that resets or
/// adds a pin (G-1).
fn response_enumeration_matches_proc(ctx: &Ctx) -> Result<()> {
    let log = Path::new("/tmp/trueroot-vmtest-enumeration.log");
    let _ = fs::remove_file(log);
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, _) = ctx.start_daemon_logged_ready("", &[], log, READY)?;
    let result = enumeration_matches_proc(ctx, log);
    let _ = command(&["pkill", "-KILL", "-f", "trueroot-vmtest helper "]).status();
    let r = end(d);
    result.and(r)
}

/// The body of [`response_enumeration_matches_proc`], so its cleanup runs
/// whatever this returns.
fn enumeration_matches_proc(ctx: &Ctx, log: &Path) -> Result<()> {
    const MANY: usize = 2000;
    // `helper zombie` forks a child that exits at once and `exec`s sleep,
    // which never reaps it, so it stays a zombie member. Not `true &
    // exec sleep`: bash (NixOS) can reap `true` before its `exec`.
    let script = format!(
        "trueroot-vmtest helper threads 8 60 & \
             trueroot-vmtest helper spawn-many {MANY} 60 & \
             exec trueroot-vmtest helper zombie -- {SLEEP}"
    );
    let (agent, s1) = tagged_session(ctx, &script)?;
    let root = agent.id();
    // root, the thread process, spawn-many and its children, the zombie.
    let want = MANY + 4;
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut procs = tree(root);
    while procs.len() < want {
        ensure!(
            Instant::now() < deadline,
            "session 1 has {} processes in /proc, expected {want}; {}",
            procs.len(),
            session_ps(root)
        );
        sleep(Duration::from_millis(200));
        procs = tree(root);
    }
    let zombies = procs.iter().filter(|p| !alive(**p)).count();
    ensure!(
        zombies == 1,
        "{zombies} zombies in session 1; {}",
        session_ps(root)
    );
    let (agent2, s2) = tagged_session(ctx, &format!("{SLEEP} & {SLEEP} & exec {SLEEP}"))?;
    let others = loop {
        let t = tree(agent2.id());
        if t.len() == 3 {
            break t;
        }
        ensure!(
            Instant::now() < deadline,
            "session 2 has {} processes",
            t.len()
        );
        sleep(Duration::from_millis(100));
    };
    ensure!(s1 != s2, "both fixtures share session {s1}");
    let pins = pin_count();

    let out = ctx.trueroot_cli(&["kill-lineage", s1.as_str(), "--dry-run", "--json"]);
    let after = tree(root);
    ensure!(
        out.status.code() == Some(0),
        "kill-lineage --dry-run: {}",
        show_out(&out)
    );
    let r: Response = serde_json::from_slice(&out.stdout)
        .with_context(|| format!("parsing the reply: {}", show_out(&out)))?;
    println!(
        "enumeration {:?}, members {:?}, /proc {} before and {} after",
        r.enumeration,
        r.members,
        procs.len(),
        after.len()
    );
    ensure!(after == procs, "session 1 changed while it was listed");
    ensure!(
        r.enumeration == Some(trueroot_events::Enumeration::Iterator),
        "enumeration {:?}",
        r.enumeration
    );
    ensure!(
        r.members == Some(procs.len() as u64),
        "members {:?}, expected {}",
        r.members,
        procs.len()
    );
    for m in &r.member_sample {
        ensure!(
            procs.contains(&m.pid),
            "sample has {} not of session 1",
            m.pid
        );
        ensure!(
            !others.contains(&m.pid),
            "sample has {} of session 2",
            m.pid
        );
    }
    let reset = resets(log);
    ensure!(reset.is_empty(), "state reset: {reset:?}");
    ensure!(
        pin_count() == pins,
        "pins {pins} before, {} after",
        pin_count()
    );
    Ok(())
}

const ENABLED: &str = "response_enabled = true\n";

/// `trueroot kill-lineage <session> --json`: exit 0 or 1, and the reply.
fn kill_json(ctx: &Ctx, session: &str) -> Result<Response> {
    let out = ctx.trueroot_cli(&["kill-lineage", session, "--json"]);
    println!(
        "trueroot kill-lineage {session} --json:\n{}",
        show_out(&out)
    );
    ensure!(
        matches!(out.status.code(), Some(0 | 1)),
        "kill-lineage exited {:?}",
        out.status.code()
    );
    serde_json::from_slice(&out.stdout).context("parsing the reply")
}

/// Live (not zombie) processes whose command line is one of `cmdlines`.
fn by_cmdline(cmdlines: &[&[u8]]) -> Vec<u32> {
    let mut out = Vec::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let cmd = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if cmdlines.contains(&cmd.as_slice()) && alive(pid) {
            out.push(pid);
        }
    }
    out.sort_unstable();
    out
}

fn wait_no_marks(ctx: &Ctx) -> Result<()> {
    wait_for("status response.marks empty", || {
        ctx.status_json().is_ok_and(|st| {
            st["response"]["marks"]
                .as_array()
                .is_some_and(Vec::is_empty)
        })
    })
}

/// Below T2 (no `response` hook, closure none) a session whose members
/// fork every 100 ms is killed by stop-the-world. Whatever the outcome
/// says, `/proc` is the judge: a live member means it is not `complete`,
/// and every live member is a survivor.
fn kill_lineage_below_t2(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, ENABLED)?;
    let script = format!("while :; do {SLEEP} & sleep 0.1; done");
    let (mut agent, session) = tagged_session(ctx, &script)?;
    let root = agent.id();
    wait_for("five sleepers", || sleepers().len() >= 5)?;
    let r = kill_json(ctx, &session)?;
    ensure!(r.closure == Some(Closure::None), "closure {:?}", r.closure);
    ensure!(
        matches!(r.outcome, Some(Outcome::Complete | Outcome::Partial)),
        "outcome {:?}",
        r.outcome
    );
    // Let a member that was signalled finish dying.
    sleep(Duration::from_millis(300));
    let mut live = by_cmdline(&[b"sleep\x003007\x00", b"sleep\x000.1\x00"]);
    if alive(root) {
        live.push(root);
    }
    println!(
        "outcome {:?}, killed {:?}, live after: {live:?}",
        r.outcome, r.killed
    );
    if let Some(p) = live.first() {
        ensure!(
            r.outcome != Some(Outcome::Complete),
            "outcome complete but pid {p} is alive"
        );
    }
    let survivors: Vec<u32> = r.survivors.iter().map(|m| m.pid).collect();
    for p in &live {
        ensure!(survivors.contains(p), "pid {p} is alive and not a survivor");
    }
    let _ = agent.wait();
    wait_no_marks(ctx)?;
    end(d)
}

/// A member whose parent exited (re-parented to pid 1) is still killed.
fn kill_lineage_includes_orphans(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, ENABLED)?;
    // The middle `sh` starts the grandchild and exits at once.
    let script = format!("sh -c '{SLEEP} &'; exec {SLEEP}");
    let before = sleepers();
    let (mut agent, session) = tagged_session(ctx, &script)?;
    let root = agent.id();
    let new = || -> Vec<u32> {
        sleepers()
            .into_iter()
            .filter(|p| !before.contains(p))
            .collect()
    };
    explained(wait_for("two sleepers", || new().len() == 2), &before)?;
    let orphan = *new()
        .iter()
        .find(|p| **p != root)
        .context("no grandchild")?;
    let stat = fs::read_to_string(format!("/proc/{orphan}/stat"))?;
    let ppid = stat[stat.rfind(')').context("stat")? + 1..]
        .split_ascii_whitespace()
        .nth(1)
        .context("ppid")?
        .to_owned();
    println!("root {root}, orphan {orphan} (ppid {ppid})");
    ensure!(
        ppid != root.to_string(),
        "the grandchild was not re-parented"
    );
    let r = kill_json(ctx, &session)?;
    ensure!(
        r.outcome == Some(Outcome::Complete),
        "outcome {:?}",
        r.outcome
    );
    wait_for("the orphan gone", || !alive(orphan))?;
    let _ = agent.wait();
    ensure!(new().is_empty(), "sleepers left: {:?}", new());
    wait_no_marks(ctx)?;
    end(d)
}

/// `r`, with every `sleep` and shell process (pid, ppid, state, argv) and
/// the sleepers already running before the fixture, when it is an error.
fn explained(r: Result<()>, before: &[u32]) -> Result<()> {
    r.with_context(|| {
        let mut ps = Vec::new();
        for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let (ppid, state, argv) = ps_entry(pid);
            if !(argv.contains("sleep") || argv.contains("sh ") || argv.starts_with("lt-agent")) {
                continue;
            }
            ps.push(format!("{pid} ppid {ppid} {state}: {argv}"));
        }
        format!("sleepers before the fixture {before:?}; processes: {ps:#?}")
    })
}

/// `pid`'s ppid, state and argv from `/proc`; a zombie has no argv, so
/// it shows as `[comm]`.
fn ps_entry(pid: u32) -> (String, String, String) {
    let st = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let comm = match (st.find('('), st.rfind(')')) {
        (Some(a), Some(b)) if a < b => &st[a + 1..b],
        _ => "?",
    };
    let f: Vec<&str> = st
        .rfind(')')
        .map(|i| st[i + 1..].split_ascii_whitespace().take(2).collect())
        .unwrap_or_default();
    let cmd = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut argv = String::from_utf8_lossy(&cmd)
        .replace('\0', " ")
        .trim()
        .to_owned();
    if argv.is_empty() {
        argv = format!("[{comm}]");
    }
    let field = |i: usize| f.get(i).map_or("?", |s| s).to_owned();
    (field(1), field(0), argv)
}

/// `root`'s session as `/proc` has it, grouped by state and argv so that
/// 2000 identical children are one line: `count x state argv: pid<-ppid`.
fn session_ps(root: u32) -> String {
    let mut groups = std::collections::BTreeMap::<(String, String), Vec<String>>::new();
    let procs = tree(root);
    for &pid in &procs {
        let (ppid, state, argv) = ps_entry(pid);
        groups
            .entry((state, argv))
            .or_default()
            .push(format!("{pid}<-{ppid}"));
    }
    let mut out = format!("session of {root}: {} processes in /proc", procs.len());
    for ((state, argv), ps) in &groups {
        let more = if ps.len() > 4 { " ..." } else { "" };
        out += &format!(
            "\n  {} x {state} {argv}: {}{more}",
            ps.len(),
            ps[..ps.len().min(4)].join(" ")
        );
    }
    out
}

/// `ls -l /run/w5-rq.*` and each file's contents.
fn rq_files() -> String {
    let ls = command(&["sh", "-c", "ls -l /run/w5-rq.* 2>&1"]).output();
    let mut out = ls.map_or_else(|e| format!("ls: {e}"), |o| text(&o.stdout));
    for e in fs::read_dir("/run").into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("w5-rq.") {
            let body = fs::read_to_string(e.path()).unwrap_or_else(|e| format!("<{e}>"));
            out += &format!("\n/run/{name}: {body:?}");
        }
    }
    out
}

/// Killing one session sends nothing to another: each member of the
/// other traps every catchable signal it could be sent into a file, and
/// none is stopped or gone.
fn kill_lineage_spares_other_session(ctx: &Ctx) -> Result<()> {
    const SIG: &str = "/run/w5-sig-";
    let clear = || {
        for e in fs::read_dir("/run").into_iter().flatten().flatten() {
            if e.file_name().to_string_lossy().starts_with("w5-sig-") {
                let _ = fs::remove_file(e.path());
            }
        }
    };
    let sig_files = || -> Vec<String> {
        fs::read_dir("/run")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("w5-sig-"))
            .collect()
    };
    clear();
    let d = begin(ctx, ENABLED)?;
    let result = spares_other_session(ctx, SIG, &sig_files);
    let _ = command(&["pkill", "-KILL", "-f", SIG]).status();
    clear();
    let r = end(d);
    result.and(r)
}

fn spares_other_session(ctx: &Ctx, sig: &str, sig_files: &dyn Fn() -> Vec<String>) -> Result<()> {
    let before = sleepers();
    let (mut a1, s1) = tagged_session(ctx, &format!("{SLEEP} & {SLEEP} & exec {SLEEP}"))?;
    let new = || -> Vec<u32> {
        sleepers()
            .into_iter()
            .filter(|p| !before.contains(p))
            .collect()
    };
    explained(wait_for("three sleepers", || new().len() == 3), &before)?;
    let trap = format!(
        "trap 'touch {sig}\\$\\$' TERM CONT INT HUP USR1 USR2 QUIT; while :; do sleep 1; done"
    );
    let (mut a2, s2) = tagged_session(
        ctx,
        &format!("for i in 1 2 3; do sh -c \"{trap}\" & done; wait"),
    )?;
    ensure!(s1 != s2, "both fixtures share session {s1}");
    let other_root = a2.id();
    let shells = || {
        tree(other_root)
            .into_iter()
            .filter(|p| {
                fs::read(format!("/proc/{p}/cmdline"))
                    .is_ok_and(|c| String::from_utf8_lossy(&c).contains(sig))
                    && *p != other_root
            })
            .collect::<Vec<_>>()
    };
    wait_for("three trapping shells", || shells().len() == 3)?;
    let others = shells();
    let r = kill_json(ctx, &s1)?;
    ensure!(
        r.outcome == Some(Outcome::Complete),
        "outcome {:?}",
        r.outcome
    );
    wait_for("session 1 gone", || new().is_empty())?;
    let _ = a1.wait();
    // A stray signal would have landed by now.
    sleep(Duration::from_millis(500));
    for p in others.iter().chain([&other_root]) {
        let st = fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
        let state = st
            .rfind(')')
            .and_then(|i| st[i + 1..].split_ascii_whitespace().next())
            .unwrap_or("gone");
        println!("session 2 member {p}: state {state}");
        ensure!(alive(*p), "session 2 member {p} is gone");
        ensure!(
            state != "T" && state != "t",
            "session 2 member {p} is stopped"
        );
    }
    let files = sig_files();
    ensure!(files.is_empty(), "session 2 caught signals: {files:?}");
    let _ = a2.kill();
    let _ = a2.wait();
    Ok(())
}

/// The fork deny's link pin and its name in `hooks_attached`.
const FORK_HOOK: &str = "resp_task_alloc";

/// Live processes whose arguments are exactly `<argv0> helper <args>`.
fn helpers(args: &[&str]) -> Vec<u32> {
    let mut out = Vec::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if is_helper(pid, args) {
            out.push(pid);
        }
    }
    out
}

/// Whether `pid` is live and its arguments are `<argv0> helper <args>`.
fn is_helper(pid: u32, args: &[&str]) -> bool {
    let cmd = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let mut argv = cmd.strip_suffix(b"\0").unwrap_or(&cmd).split(|b| *b == 0);
    let _argv0 = argv.next();
    argv.next() == Some(b"helper".as_slice())
        && argv.eq(args.iter().map(|a| a.as_bytes()))
        && alive(pid)
}

/// The cgroup directory of `pid`, when it has one.
fn cgroup_of(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("0::").map(|p| format!("/sys/fs/cgroup{p}")))
}

/// A tagged session whose root execs `trueroot-vmtest helper <args>` in a
/// transient scope with `TasksMax=2000`, so the VM survives a session the
/// kill does not end. Returns the root and the scope's cgroup directory.
/// The session is named to `kill-lineage` by the root's pid, not looked up
/// in the event log, which these sessions fill.
fn bomb_session(args: &[&str]) -> Result<(Child, String)> {
    let script = format!(
        "exec systemd-run --scope --quiet -p TasksMax=2000 trueroot-vmtest helper {}",
        args.join(" ")
    );
    let mut child = command(&[AGENT, "-c", &script])
        .spawn()
        .context("spawning lt-agent")?;
    let pid = child.id();
    let started = wait_for("the helper running", || is_helper(pid, args))
        .with_context(|| session_ps(pid))
        .and_then(|()| {
            let cg = cgroup_of(pid).context("no cgroup v2 line for the helper")?;
            ensure!(cg.ends_with(".scope"), "the helper is in {cg}, not a scope");
            Ok(cg)
        });
    match started {
        Ok(cg) => Ok((child, cg)),
        // Whatever did start is ended here: nobody else knows of it, and a
        // session left running takes the CPU of every scenario after this.
        Err(e) => {
            if let Some(cg) = cgroup_of(pid).filter(|cg| cg.ends_with(".scope")) {
                let _ = fs::write(format!("{cg}/cgroup.kill"), "1");
            }
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
    }
}

/// Ends whatever is left in the scope `cg` and reaps `root`. An error,
/// with [`bomb_report`], when the root is not gone 10 s after its SIGKILL:
/// the wait for it is bounded, so a task that cannot be killed fails the
/// scenario and does not hang the run.
fn end_bomb(mut root: Child, cg: &str, args: &[&str]) -> Result<()> {
    let _ = fs::write(format!("{cg}/cgroup.kill"), "1");
    for _ in 0..50 {
        if helpers(args).is_empty() {
            break;
        }
        let _ = command(&[
            "pkill",
            "-KILL",
            "-f",
            &format!("helper {}", args.join(" ")),
        ])
        .status();
        sleep(Duration::from_millis(100));
    }
    let _ = root.kill();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if matches!(root.try_wait(), Ok(Some(_)) | Err(_)) {
            return Ok(());
        }
        sleep(Duration::from_millis(50));
    }
    bail!(
        "the session root {} is not gone 10 s after SIGKILL and cgroup.kill\n{}",
        root.id(),
        bomb_report(cg, root.id())
    )
}

/// The first `n` lines of a `/proc` file, joined; empty when unreadable.
fn head(path: &str, n: usize) -> String {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .take(n)
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" | ")
}

/// One task for a report: state, what it sleeps in, its signal masks and
/// its kernel stack.
fn task_report(pid: u32, tid: u32) -> String {
    let dir = format!("/proc/{pid}/task/{tid}");
    let stat = fs::read_to_string(format!("{dir}/stat")).unwrap_or_default();
    let state = stat
        .rfind(')')
        .and_then(|i| stat[i + 1..].split_ascii_whitespace().next())
        .unwrap_or("?")
        .to_owned();
    let status = fs::read_to_string(format!("{dir}/status")).unwrap_or_default();
    let sig: Vec<&str> = status
        .lines()
        .filter(|l| {
            ["PPid", "SigPnd", "ShdPnd", "SigBlk"]
                .iter()
                .any(|k| l.starts_with(k))
        })
        .collect();
    format!(
        "    {pid}/{tid} {state} wchan {:?} {} stack: {}",
        head(&format!("{dir}/wchan"), 1),
        sig.join(" ").replace('\t', " "),
        head(&format!("{dir}/stack"), 14)
    )
}

/// What is left of a bomb session and what the daemon is doing, for the
/// message of a kill that did not end: the scope's counters, the load, the
/// first few members and every daemon thread with its run and wait times.
/// It reads a few dozen files and no more, whatever the session's size:
/// it runs while the session does, and may get as little CPU as the
/// daemon did.
fn bomb_report(cg: &str, root: u32) -> String {
    let mut out = format!(
        "scope {cg}: pids.current {:?}, cgroup.events {:?}, cgroup.freeze {:?}\n  \
         loadavg {:?}, cpu pressure {:?}",
        head(&format!("{cg}/pids.current"), 1),
        head(&format!("{cg}/cgroup.events"), 4),
        head(&format!("{cg}/cgroup.freeze"), 1),
        head("/proc/loadavg", 1),
        head("/proc/pressure/cpu", 1)
    );
    out += &format!("\n  root:\n{}", task_report(root, root));
    let members: Vec<u32> = fs::read_to_string(format!("{cg}/cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .collect();
    out += &format!("\n  {} members in cgroup.procs; the first:", members.len());
    for &pid in members.iter().take(4) {
        out += &format!("\n{}", task_report(pid, pid));
    }
    let status = fs::read_to_string(crate::ctx::STATUS_PATH)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    if let Some(pid) = status
        .as_ref()
        .and_then(|v| v["pid"].as_u64())
        .and_then(|p| u32::try_from(p).ok())
    {
        out += &format!("\n  daemon {pid} threads (schedstat: ns run, ns waiting to run, slices):");
        for t in fs::read_dir(format!("/proc/{pid}/task"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Some(tid) = t.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) {
                out += &format!(
                    "\n{} comm {:?} schedstat {:?}",
                    task_report(pid, tid),
                    head(&format!("/proc/{pid}/task/{tid}/comm"), 1),
                    head(&format!("/proc/{pid}/task/{tid}/schedstat"), 1)
                );
            }
        }
    }
    out += &format!(
        "\n  status.response: {}",
        status.map_or_else(|| "unreadable".to_owned(), |v| v["response"].to_string())
    );
    out
}

/// `/proc/stat` and `/proc/pressure/cpu` as read, or why they were not.
/// Taken before and after every bomb kill, and parsed only for the message
/// of one that missed its bound.
struct CpuSample {
    stat: Result<String, String>,
    pressure: Result<String, String>,
}

impl CpuSample {
    fn read() -> Self {
        let read = |p: &str| fs::read_to_string(p).map_err(|e| format!("reading {p}: {e}"));
        Self {
            stat: read("/proc/stat"),
            pressure: read("/proc/pressure/cpu"),
        }
    }
}

/// The steal ticks and all ticks of every CPU together, from `/proc/stat`.
/// `guest` and `guest_nice`, the fields after steal, are left out: the
/// kernel already counts them in `user` and `nice`.
fn steal_and_total(stat: &str) -> Option<(u64, u64)> {
    let ticks = stat
        .lines()
        .find_map(|l| l.strip_prefix("cpu "))?
        .split_ascii_whitespace()
        .take(8)
        .map(|f| f.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    Some((*ticks.get(7)?, ticks.iter().sum()))
}

/// The `some` total of `/proc/pressure/cpu`, in microseconds.
fn some_total_us(pressure: &str) -> Option<u64> {
    pressure
        .lines()
        .find_map(|l| l.strip_prefix("some "))?
        .split_ascii_whitespace()
        .find_map(|f| f.strip_prefix("total="))?
        .parse()
        .ok()
}

/// `parse` of the same file read before and after, or why there is none.
fn parsed<T>(
    before: &Result<String, String>,
    after: &Result<String, String>,
    parse: fn(&str) -> Option<T>,
) -> Result<(T, T), String> {
    let one = |text: &Result<String, String>| {
        let text = text.as_ref().map_err(Clone::clone)?;
        parse(text).ok_or_else(|| format!("unexpected text {:?}", text.lines().next()))
    };
    Ok((one(before)?, one(after)?))
}

/// The message of a bomb kill that missed its bound, with what the VM's
/// CPUs did between the two samples: a slow daemon and a VM short of CPU
/// look the same in the wall time alone. A steal of 0 also comes from a
/// hypervisor that does not report it.
fn slow_kill(
    wall: Duration,
    bound: Duration,
    cpus: usize,
    [before, after]: &[CpuSample; 2],
    hz: u64,
) -> String {
    let steal = match parsed(&before.stat, &after.stat, steal_and_total) {
        Ok(((steal0, total0), (steal1, total1))) => {
            let secs = |from: u64, to: u64| to.saturating_sub(from) as f64 / hz as f64;
            let (steal, total) = (secs(steal0, steal1), secs(total0, total1));
            let share = if total > 0.0 {
                100.0 * steal / total
            } else {
                0.0
            };
            format!("{steal:.2} s of {total:.2} s CPU time ({share:.1}%)")
        }
        Err(why) => format!("unknown ({why})"),
    };
    let pressure = match parsed(&before.pressure, &after.pressure, some_total_us) {
        Ok((from, to)) => format!("(some) {:.2} s", to.saturating_sub(from) as f64 / 1e6),
        Err(why) => format!("unknown ({why})"),
    };
    format!(
        "the kill took {wall:?} (bound {bound:?}, {cpus} CPUs); \
         meanwhile CPU steal {steal}, CPU pressure {pressure}"
    )
}

/// How long a `kill-lineage` on a bomb may take to answer: the kill
/// deadline (5 s), after which the reply is `pending`, and slack.
const KILL_REPLY: Duration = Duration::from_secs(30);

/// What [`kill_bomb`] returns.
type BombKill = (Response, Duration, Vec<u32>, [CpuSample; 2]);

/// One kill of a session running `helper <args>`: the reply, the wall time
/// of the command, the members alive in `/proc` when it returned, and the
/// CPU samples from just before and just after that time.
fn kill_bomb(ctx: &Ctx, args: &[&str]) -> Result<BombKill> {
    kill_bomb_exit(ctx, args, &[0])
}

/// [`kill_bomb`] for a kill that may exit with any of `exits`: without
/// fork closure the command exits 1 on an outcome that is not `complete`.
fn kill_bomb_exit(ctx: &Ctx, args: &[&str], exits: &[i32]) -> Result<BombKill> {
    let (root, cg) = bomb_session(args)?;
    sleep(Duration::from_millis(300));
    // Counted from the scope, not from every command line in /proc: a read
    // of a member's command line waits for its address space, which a
    // session creating threads keeps locked.
    let before = fs::read_to_string(format!("{cg}/cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .count();
    let pid = root.id().to_string();
    let cpu_before = CpuSample::read();
    let start = Instant::now();
    let Some(out) = ctx.trueroot_cli_within(
        &["kill-lineage", "--pid", pid.as_str(), "--json"],
        KILL_REPLY,
    ) else {
        let report = bomb_report(cg.as_str(), root.id());
        let ended = end_bomb(root, cg.as_str(), args);
        bail!(
            "{before} members before; kill-lineage did not answer in {KILL_REPLY:?}\n{report}\n\
             ending the session afterwards: {ended:?}"
        );
    };
    let wall = start.elapsed();
    let cpu = [cpu_before, CpuSample::read()];
    let live = helpers(args);
    end_bomb(root, cg.as_str(), args)?;
    ensure!(
        out.status.code().is_some_and(|c| exits.contains(&c)),
        "{before} members before; kill-lineage: {}",
        show_out(&out)
    );
    let r: Response = serde_json::from_slice(&out.stdout)
        .with_context(|| format!("parsing the reply: {}", show_out(&out)))?;
    println!(
        "{args:?}: {before} members, {wall:?}, outcome {:?}, closure {:?}, killed {:?}, counters {:?}, fork program skips so far {:?}",
        r.outcome,
        r.closure,
        r.killed,
        r.counters,
        fork_skips()
    );
    Ok((r, wall, live, cpu))
}

/// The bound on one fork-bomb kill: 2 s with four CPUs or more, and the
/// kill deadline (5 s) with fewer, where the 2000 members and the daemon
/// share too few CPUs for 2 s to hold every time.
fn bomb_bound(cpus: usize) -> Duration {
    Duration::from_secs(if cpus >= 4 { 2 } else { 5 })
}

/// K-RESP-1: a fork bomb in a tagged session is dead, with no survivor in
/// `/proc`, within [`bomb_bound`] of `kill-lineage`, 100 times out of 100,
/// and the fork deny counted at least one denied fork each time.
fn kill_lineage_fork_bomb_no_survivors(ctx: &Ctx) -> Result<()> {
    const RUNS: usize = 100;
    const ARGS: &[&str] = &["fork-bomb"];
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    let bound = bomb_bound(cpus);
    let d = begin(ctx, ENABLED)?;
    let result = (|| {
        let mut slowest = (Duration::ZERO, 0);
        for run in 1..=RUNS {
            let (r, wall, live, cpu) =
                kill_bomb(ctx, ARGS).with_context(|| format!("run {run}"))?;
            ensure!(
                matches!(r.closure, Some(Closure::ForkOnly | Closure::Full)),
                "run {run}: closure {:?}, expected fork_only or full",
                r.closure
            );
            ensure!(
                r.outcome == Some(Outcome::Complete),
                "run {run}: outcome {:?}",
                r.outcome
            );
            ensure!(live.is_empty(), "run {run}: alive afterwards: {live:?}");
            ensure!(
                wall <= bound,
                "run {run}: {}",
                slow_kill(wall, bound, cpus, &cpu, clk_tck())
            );
            let denied = r.counters.as_ref().map_or(0, |c| c.denied_forks);
            ensure!(denied > 0, "run {run}: denied_forks is {denied}");
            if wall > slowest.0 {
                slowest = (wall, run);
            }
        }
        println!(
            "slowest run: {} at {:?} (bound {bound:?}, {cpus} CPUs)",
            slowest.1, slowest.0
        );
        wait_no_marks(ctx)
    })();
    let r = end(d);
    result.and(r)
}

/// G-4: `vfork` (as `posix_spawn` makes it), `clone3` and thread creation
/// all go through the fork deny. Per kind, 20 kills: each is complete with
/// no member left in `/proc`, and at least one counts a deny.
fn kill_lineage_clone_kinds(ctx: &Ctx) -> Result<()> {
    const RUNS: usize = 20;
    let d = begin(ctx, ENABLED)?;
    let result = (|| {
        for kind in ["vfork", "clone3", "thread"] {
            let args = ["clone-loop", kind];
            let mut counted = 0;
            for run in 1..=RUNS {
                let (r, _, live, _) =
                    kill_bomb(ctx, &args).with_context(|| format!("{kind} run {run}"))?;
                ensure!(
                    r.outcome == Some(Outcome::Complete),
                    "{kind} run {run}: outcome {:?}",
                    r.outcome
                );
                ensure!(
                    live.is_empty(),
                    "{kind} run {run}: alive afterwards: {live:?}"
                );
                if r.counters
                    .as_ref()
                    .is_some_and(|c| c.denied_forks + c.self_kills > 0)
                {
                    counted += 1;
                }
            }
            println!("{kind}: a deny was counted in {counted} of {RUNS} runs");
            ensure!(counted > 0, "{kind}: no run counted a deny");
        }
        wait_no_marks(ctx)
    })();
    let r = end(d);
    result.and(r)
}

/// The fork deny rejected by the verifier: the tier stays T2, the hook is
/// in `hooks_failed`, `response.closure` reads `none`, coverage is degraded
/// and names the hook, and a kill still ends the session (by
/// stop-the-world) and says `closure: none`.
fn response_hooks_rejected_degrade(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, status) = start_ready(ctx, ENABLED, &["--test-reject-program", FORK_HOOK])?;
    let result = (|| {
        ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
        ensure!(
            status["hooks_failed"]
                .as_array()
                .is_some_and(|a| a.iter().any(|h| h == FORK_HOOK)),
            "hooks_failed {}",
            status["hooks_failed"]
        );
        wait_for("status response.closure none", || {
            ctx.status_json()
                .is_ok_and(|st| st["response"]["closure"] == "none")
        })
        .with_context(|| {
            format!(
                "response {:?}",
                ctx.status_json().map(|s| s["response"].clone())
            )
        })?;
        // Coverage's "no fork closure" gap is not asserted: it is held
        // back until the freeze probe reports, and no build has one yet.
        let e = ctx
            .wait_event(
                |e| {
                    is_coverage(e)
                        && coverage(e)
                            .is_some_and(|c| c.hooks_failed.iter().any(|h| h.hook == FORK_HOOK))
                },
                READY,
            )
            .with_context(|| format!("no coverage event listing {FORK_HOOK} in hooks_failed"))?;
        let c = coverage(&e).context("coverage event without coverage")?;
        println!("coverage: tier {} status {}", c.tier, c.status.as_str());
        ensure!(c.tier == "T2", "coverage tier {} (want T2)", c.tier);
        ensure!(
            c.status.as_str() == "degraded",
            "coverage status {} (want degraded)",
            c.status.as_str()
        );
        let before = sleepers();
        let (mut agent, session) =
            tagged_session(ctx, &format!("{SLEEP} & {SLEEP} & exec {SLEEP}"))?;
        let new = || -> Vec<u32> {
            sleepers()
                .into_iter()
                .filter(|p| !before.contains(p))
                .collect()
        };
        explained(wait_for("three sleepers", || new().len() == 3), &before)?;
        let r = kill_json(ctx, &session)?;
        ensure!(r.closure == Some(Closure::None), "closure {:?}", r.closure);
        // Without closure a fork the kernel skipped the fork program for,
        // anywhere on the host, makes the kill `partial`; status counts it.
        let skipped = ctx.status_json()?["response"]["fork_skipped"]
            .as_u64()
            .context("no response.fork_skipped in status")?;
        ensure!(
            r.outcome == Some(Outcome::Complete) && skipped == 0
                || r.outcome == Some(Outcome::Partial) && skipped > 0,
            "outcome {:?} with {skipped} skipped fork(s)",
            r.outcome
        );
        wait_for("the three gone", || new().is_empty())?;
        let _ = agent.wait();
        wait_no_marks(ctx)
    })();
    let r = end(d);
    result.and(r)
}

/// The median cost of `fork` + `wait` of a child that exits at once, in
/// nanoseconds, over `n` rounds.
fn fork_median_ns(n: usize) -> Result<u128> {
    let mut ns = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        // SAFETY: the child calls only `_exit`.
        let pid = unsafe { libc::fork() };
        ensure!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            // SAFETY: async-signal-safe, and it does not return.
            unsafe { libc::_exit(0) };
        }
        // SAFETY: plain wait for the child just made.
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        ns.push(start.elapsed().as_nanos());
    }
    ns.sort_unstable();
    Ok(ns[n / 2])
}

/// Prints the median `fork` + `wait` with no daemon, with the daemon and
/// the fork deny rejected, and with the fork deny attached and no action
/// in progress. Asserts nothing about the numbers.
fn response_idle_fork_cost_reported(ctx: &Ctx) -> Result<()> {
    const N: usize = 20_000;
    fresh()?;
    println!("no daemon: median {} ns", fork_median_ns(N)?);
    let (d, _) = start_ready(ctx, ENABLED, &["--test-reject-program", FORK_HOOK])?;
    let rejected = fork_median_ns(N);
    drop(d);
    fresh()?;
    println!("daemon, {FORK_HOOK} rejected: median {} ns", rejected?);
    let (d, status) = start_ready(ctx, ENABLED, &[])?;
    let attached = fork_median_ns(N);
    println!("hooks_attached: {}", status["hooks_attached"]);
    drop(d);
    fresh()?;
    println!(
        "daemon, {FORK_HOOK} attached, idle: median {} ns",
        attached?
    );
    Ok(())
}

const PROBE: &str = "/run/w5-probe-";

/// A tagged session whose root runs `helper fork-probe` into
/// `PROBE<name>`; returns it with its session as the kernel holds it.
fn probe_session(ctx: &Ctx, name: &str) -> Result<(Child, SessionRef)> {
    use std::os::fd::AsRawFd;
    let file = format!("{PROBE}{name}");
    let _ = fs::remove_file(&file);
    let (child, _) = tagged_session(
        ctx,
        &format!("exec trueroot-vmtest helper fork-probe {file}"),
    )?;
    wait_for("the probe's first line", || {
        fs::read_to_string(&file).is_ok_and(|t| !t.is_empty())
    })?;
    let storage = MapData::from_pin(Path::new(PIN_ROOT).join("maps").join(maps::TASK_LINEAGE))
        .map(TaskStorageMap::new)
        .context("opening TASK_LINEAGE")?;
    let fd = pidfd_open(child.id()).context("pidfd_open")?;
    let session = storage
        .get(fd.as_raw_fd())
        .context("reading the probe's task storage")?
        .context("the probe has no lineage")?
        .agent_session;
    ensure!(session.root_tgid != 0, "the probe has no agent session");
    Ok((child, session))
}

/// The outcome of a fork the probe `name` started after this call: the
/// line after the next one, since the next attempt may already be under
/// way.
fn probe_next(name: &str) -> Result<String> {
    let file = format!("{PROBE}{name}");
    let lines = || fs::read_to_string(&file).map_or(0, |t| t.lines().count());
    let have = lines();
    wait_for("two more probe lines", || lines() >= have + 2)?;
    let text = fs::read_to_string(&file).context("reading the probe file")?;
    Ok(text.lines().last().unwrap_or_default().to_owned())
}

fn end_probes(children: Vec<Child>) {
    for mut c in children {
        let _ = c.kill();
        let _ = c.wait();
    }
    for name in ["a", "b"] {
        let _ = fs::remove_file(format!("{PROBE}{name}"));
    }
}

fn resp_active() -> Result<u32> {
    let pin = Path::new(PIN_ROOT).join("maps").join(maps::RESP_ACTIVE);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    let a: Array<MapData, u32> = Array::try_from(Map::Array(data)).context("RESP_ACTIVE")?;
    a.get(&0, 0).context("reading RESP_ACTIVE")
}

/// What a mark may refuse, and what removes it. With a live hold mark on
/// session A: A's fork fails with `EPERM` and A lives; session B (lineage,
/// no mark) and the harness (no lineage) fork as before. An expired mark
/// refuses nothing. A mark that is in the maps when a daemon starts is
/// removed by it, with `response_enabled` off as well, and A forks again.
fn response_mark_scope(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, ENABLED)?;
    let mut children = Vec::new();
    let result = mark_scope(ctx, d, &mut children);
    end_probes(children);
    let _ = command(&["pkill", "-KILL", "-f", PROBE]).status();
    result.and_then(end)
}

fn mark_scope(ctx: &Ctx, d: DaemonGuard, children: &mut Vec<Child>) -> Result<DaemonGuard> {
    crate::hold::bare("reads which programs are attached");
    const EPERM: &str = "errno 1";
    const LEASE_NS: u64 = 120_000_000_000;
    let (a, sa) = probe_session(ctx, "a")?;
    let a_pid = a.id();
    children.push(a);
    let (b, sb) = probe_session(ctx, "b")?;
    children.push(b);
    ensure!(sa != sb, "both probes share a session");
    let status = ctx.status_json()?;
    ensure!(
        status["hooks_attached"]
            .as_array()
            .is_some_and(|h| h.iter().any(|x| x == FORK_HOOK)),
        "{FORK_HOOK} is not attached: {}",
        status["hooks_attached"]
    );
    let now = || SystemClock.boot_ns().context("boot clock");
    let mut marks = PinnedMarks::open(&PinLayout::default()).context("opening the mark maps")?;
    ensure!(probe_next("a")? == "ok", "A cannot fork before any mark");

    marks
        .put(sa, RESP_MODE_HOLD, now()? + LEASE_NS)
        .map_err(anyhow::Error::msg)?;
    let got = probe_next("a")?;
    ensure!(got == EPERM, "live hold mark: A's fork: {got}");
    ensure!(alive(a_pid), "a hold mark killed A");
    let got = probe_next("b")?;
    ensure!(got == "ok", "live mark on A: B's fork: {got}");
    ensure!(
        command(&["true"]).status().is_ok_and(|s| s.success()),
        "live mark on A: the harness cannot fork"
    );
    let denied = marks.get(sa).map_or(0, |m| m.denied_forks);
    ensure!(denied > 0, "denied_forks is {denied}");

    marks
        .put(sa, RESP_MODE_HOLD, now()?.saturating_sub(1))
        .map_err(anyhow::Error::msg)?;
    let got = probe_next("a")?;
    ensure!(got == "ok", "expired mark: A's fork: {got}");

    // A daemon that dies leaves its mark; the next one removes it.
    marks
        .put(sa, RESP_MODE_HOLD, now()? + LEASE_NS)
        .map_err(anyhow::Error::msg)?;
    let got = probe_next("a")?;
    ensure!(got == EPERM, "renewed mark: A's fork: {got}");
    drop(d);
    let got = probe_next("a")?;
    ensure!(got == EPERM, "daemon killed, lease live: A's fork: {got}");
    let (d, _) = start_ready(ctx, "", &[])?;
    let left = marks.all();
    ensure!(left.is_empty(), "marks after a restart: {left:?}");
    let n = resp_active()?;
    ensure!(n == 0, "RESP_ACTIVE after a restart: {n}");
    let got = probe_next("a")?;
    ensure!(got == "ok", "after a restart: A's fork: {got}");
    Ok(d)
}

/// A dry run of `kill-lineage` writes no mark: none is in the maps after
/// it, `RESP_ACTIVE` is 0, and the session's member forks through it and
/// lives.
fn response_dry_run_leaves_no_mark(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, ENABLED)?;
    let mut children = Vec::new();
    let result = (|| {
        let (a, sa) = probe_session(ctx, "a")?;
        let pid = a.id();
        children.push(a);
        let marks = PinnedMarks::open(&PinLayout::default()).context("opening the mark maps")?;
        let pid_arg = pid.to_string();
        let out = ctx.trueroot_cli(&["kill-lineage", "--pid", &pid_arg, "--dry-run", "--json"]);
        ensure!(
            out.status.code() == Some(0),
            "kill-lineage --dry-run: {}",
            show_out(&out)
        );
        let r: Response = serde_json::from_slice(&out.stdout).context("parsing the reply")?;
        ensure!(r.mode == Mode::Audit, "mode {:?}", r.mode);
        ensure!(r.members.is_some_and(|n| n >= 1), "members {:?}", r.members);
        let left = marks.all();
        ensure!(left.is_empty(), "marks after a dry run: {left:?}");
        ensure!(marks.get(sa).is_none(), "the session is marked");
        let n = resp_active()?;
        ensure!(n == 0, "RESP_ACTIVE after a dry run: {n}");
        let got = probe_next("a")?;
        ensure!(got == "ok", "after a dry run: A's fork: {got}");
        // The probe forks every 100 ms: a mark put and taken away again
        // by the dry run would have refused one of them.
        let log = fs::read_to_string(format!("{PROBE}a")).context("reading the probe file")?;
        ensure!(
            log.lines().all(|l| l == "ok"),
            "a fork was refused around the dry run: {log:?}"
        );
        ensure!(alive(pid), "the dry run killed the member");
        Ok(())
    })();
    end_probes(children);
    let _ = command(&["pkill", "-KILL", "-f", PROBE]).status();
    let r = end(d);
    result.and(r)
}

/// The lineage the kernel holds for `pid`, from its task storage.
pub(super) fn stored_lineage(pid: u32) -> Result<Option<TaskLineage>> {
    use std::os::fd::AsRawFd;
    let storage = MapData::from_pin(Path::new(PIN_ROOT).join("maps").join(maps::TASK_LINEAGE))
        .map(TaskStorageMap::new)
        .context("opening TASK_LINEAGE")?;
    let fd = pidfd_open(pid).context("pidfd_open")?;
    storage
        .get(fd.as_raw_fd())
        .with_context(|| format!("reading the task storage of {pid}"))
}

/// With the fork program not attached (`--test-no-fork-program`, standing
/// in for a kernel that skips every run of it), the child of a tagged
/// process still has its parent's session: `resp_task_alloc` wrote it, and
/// the inherit-only program, with nothing left to do, is not attached.
fn response_child_inherits_without_fork_program(ctx: &Ctx) -> Result<()> {
    child_lineage(ctx, &["--test-no-fork-program"], Some(FORK_HOOK))
}

/// The inherit-only program on `task_alloc`, and its fentry twin.
const INHERIT_HOOK: &str = "inherit_task_alloc";
const INHERIT_TWIN: &str = "security_task_alloc";
/// A daemon with neither the fork deny nor the fork program: what is left
/// to give a new task its lineage is the inherit-only program.
const INHERIT_ONLY: &[&str] = &["--test-reject-program", FORK_HOOK, "--test-no-fork-program"];

/// Whether `hook` is in the status' `hooks_attached`.
fn attached(status: &serde_json::Value, hook: &str) -> bool {
    crate::hold::bare("reads which programs are attached");
    status["hooks_attached"]
        .as_array()
        .is_some_and(|a| a.iter().any(|h| h == hook))
}

/// With a daemon started with `extra`, which must not attach the fork
/// program: `writer` is the one attached hook that gives a new task its
/// lineage (and all `response.inheritance` lists), and the child of a
/// tagged process has its parent's session. With no `writer`, nothing is
/// attached that could, and the child has no lineage: the control that
/// shows the other runs test the writer. The daemon is ended before this
/// returns, so everything read from its status is checked in here.
fn child_lineage(ctx: &Ctx, extra: &[&str], writer: Option<&str>) -> Result<()> {
    crate::hold::bare("reads which programs are attached");
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, status) = start_ready(ctx, ENABLED, extra)?;
    let mut session = None;
    let result = (|| {
        // A rejected program keeps the tier (these runs are on T2 legs).
        if extra.contains(&"--test-reject-program") {
            ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
        }
        for hook in ["sched_process_fork", FORK_HOOK, INHERIT_HOOK, INHERIT_TWIN] {
            ensure!(
                attached(&status, hook) == (writer == Some(hook)),
                "{extra:?}: want only {writer:?} of the lineage hooks, hooks_attached {}",
                status["hooks_attached"]
            );
        }
        let want: Vec<&str> = writer.into_iter().collect();
        wait_for("status response.inheritance", || {
            ctx.status_json()
                .is_ok_and(|st| st["response"]["inheritance"] == serde_json::json!(want))
        })
        .with_context(|| {
            format!(
                "response {:?} (want inheritance {want:?})",
                ctx.status_json().map(|s| s["response"].clone())
            )
        })?;
        // Two commands, so the shell forks for the first.
        let (child, _) = tagged_session(ctx, "sleep 300; true")?;
        let pid = child.id();
        session = Some(child);
        let children = || {
            fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
                .unwrap_or_default()
                .split_whitespace()
                .filter_map(|c| c.parse::<u32>().ok())
                .collect::<Vec<_>>()
        };
        wait_for("the session's child", || !children().is_empty())?;
        let kid = children()[0];
        let parent = stored_lineage(pid)?.context("the session root has no lineage")?;
        ensure!(
            parent.agent_session.root_tgid != 0,
            "the root has no session"
        );
        let got = stored_lineage(kid)?;
        if writer.is_none() {
            ensure!(
                got.is_none_or(|l| l.agent_session.root_tgid == 0),
                "{extra:?}: child {kid} of {pid} has session {:?} with nothing attached to write it",
                got.map(|l| l.agent_session)
            );
            return Ok(());
        }
        let got = got.with_context(|| format!("child {kid} of {pid} has no lineage"))?;
        ensure!(
            got.agent_session == parent.agent_session,
            "child session {:?}, parent {:?}",
            got.agent_session,
            parent.agent_session
        );
        ensure!(
            got.parent_tgid_at_fork == pid,
            "parent_tgid_at_fork {} (want {pid})",
            got.parent_tgid_at_fork
        );
        Ok(())
    })();
    if let Some(mut c) = session {
        let _ = command(&["pkill", "-KILL", "-P", &c.id().to_string()]).status();
        let _ = c.kill();
        let _ = c.wait();
    }
    let r = end(d);
    result.and(r)
}

/// The fork deny rejected by the verifier and the fork program not
/// attached: the tier stays T2, the inherit-only program is attached in
/// the fork deny's place, and the child of a tagged process has its
/// parent's session. With the inherit-only program held back too
/// (`--test-no-inherit-program`), the child has none.
fn response_inherit_only_without_fork_deny(ctx: &Ctx) -> Result<()> {
    child_lineage(ctx, INHERIT_ONLY, Some(INHERIT_HOOK))?;
    let mut none = INHERIT_ONLY.to_vec();
    none.push("--test-no-inherit-program");
    child_lineage(ctx, &none, None)
}

/// `runs` kills of a fork bomb by a daemon started with `extra`, which has
/// no fork closure: each ends the session with no member left in `/proc`.
/// The outcome is `partial` when the daemon cannot say that no fork went
/// without the fork program (always, when that program is not attached).
/// A `pending` fails the scenario. The kill can answer `pending` when the
/// members do not all read stopped within its stop rounds
/// (`docs/limitations.md`); whether that happens on a test host has not
/// been measured, and this is where it would show.
fn bombs_without_closure(ctx: &Ctx, extra: &[&str], writer: &str, runs: usize) -> Result<()> {
    crate::hold::bare("reads which programs are attached");
    const ARGS: &[&str] = &["fork-bomb"];
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, status) = start_ready(ctx, ENABLED, extra)?;
    let result = (|| {
        ensure!(
            attached(&status, writer) && !attached(&status, FORK_HOOK),
            "{extra:?}: hooks_attached {}",
            status["hooks_attached"]
        );
        for run in 1..=runs {
            let (r, _, live, _) =
                kill_bomb_exit(ctx, ARGS, &[0, 1]).with_context(|| format!("run {run}"))?;
            ensure!(
                r.closure == Some(Closure::None),
                "run {run}: closure {:?}",
                r.closure
            );
            ensure!(live.is_empty(), "run {run}: alive afterwards: {live:?}");
            ensure!(
                matches!(r.outcome, Some(Outcome::Complete | Outcome::Partial)),
                "run {run}: outcome {:?}",
                r.outcome
            );
        }
        wait_no_marks(ctx)
    })();
    let r = end(d);
    result.and(r)
}

/// A fork bomb in a tagged session, with the fork deny rejected and the
/// fork program not attached: every member has its lineage from the
/// inherit-only program alone, and 20 kills out of 20 leave no survivor in
/// `/proc`.
fn kill_lineage_fork_bomb_inherit_only(ctx: &Ctx) -> Result<()> {
    bombs_without_closure(ctx, INHERIT_ONLY, INHERIT_HOOK, 20)
}

/// Below T2 the fentry twin on `security_task_alloc` is attached, from Linux
/// 6.4 on (every leg in [`T1_LEGS`] has that). With the fork program not
/// attached, a child has its parent's session and 10 kills of a fork bomb
/// leave no survivor; and failed forks leave no task storage behind without
/// the BPF LSM to free it.
fn response_inherit_twin_below_t2(ctx: &Ctx) -> Result<()> {
    const N: u64 = 300_000;
    const NO_FORK: &[&str] = &["--test-no-fork-program"];
    child_lineage(ctx, NO_FORK, Some(INHERIT_TWIN))?;
    bombs_without_closure(ctx, NO_FORK, INHERIT_TWIN, 10)?;
    let without = failed_forks_growth_kb(ctx, N, &["--test-no-inherit-program"], None)?;
    let with = failed_forks_growth_kb(ctx, N, &[], Some(INHERIT_TWIN))?;
    println!(
        "{N} failed forks: SUnreclaim grew {without} kB without {INHERIT_TWIN}, {with} kB with it attached"
    );
    ensure!(
        with - without <= FAILED_FORKS_ALLOWED_KB,
        "{N} failed forks grew SUnreclaim by {with} kB with {INHERIT_TWIN} attached, {without} kB without"
    );
    Ok(())
}

/// The reason `status.json` gives for the failed `hook` (`hook_reasons`).
fn hook_reason(status: &serde_json::Value, hook: &str) -> Option<String> {
    crate::hold::bare("reads which programs are attached");
    let pair = status["hook_reasons"]
        .as_array()?
        .iter()
        .find(|pair| pair[0] == hook)?;
    pair[1].as_str().map(str::to_owned)
}

/// A daemon started with `--test-reject-program <reject>`, where `reject`
/// is the inherit-only program or its twin: the verifier refuses that
/// program and every lineage writer at `task_alloc` tried before it.
/// `failed` are the writers that must be in `hooks_failed`, each with the
/// reason of a rejection, and `twin` says whether the twin must be
/// attached; a writer that is neither is not attempted or is withheld from
/// this kernel. The daemon still starts (at T2 on a T2 leg), the fork
/// program is attached, `response.inheritance` lists what is attached, and
/// a coverage event reads `degraded` and carries the rejection. `then`
/// runs with the daemon up.
fn inherit_rejected(
    ctx: &Ctx,
    reject: &str,
    failed: &[&str],
    twin: bool,
    then: impl FnOnce() -> Result<()>,
) -> Result<()> {
    crate::hold::bare("reads which programs are attached");
    const FORK: &str = "sched_process_fork";
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, status) = start_ready(ctx, ENABLED, &["--test-reject-program", reject])?;
    let result = (|| {
        println!(
            "{reject} rejected: tier {}, hooks_failed {}, hook_reasons {}",
            status["tier"], status["hooks_failed"], status["hook_reasons"]
        );
        if T2_LEGS.contains(&ctx.distro.as_str()) {
            ensure!(status["tier"] == "T2", "tier {} (want T2)", status["tier"]);
        }
        ensure!(
            !failed.is_empty(),
            "nothing to reject on this leg: the scenario would show nothing"
        );
        for hook in [FORK_HOOK, INHERIT_HOOK, INHERIT_TWIN] {
            let in_failed = status["hooks_failed"]
                .as_array()
                .is_some_and(|a| a.iter().any(|h| h == hook));
            ensure!(
                in_failed == failed.contains(&hook),
                "{hook}: want hooks_failed {failed:?}, got {}",
                status["hooks_failed"]
            );
            ensure!(
                attached(&status, hook) == (twin && hook == INHERIT_TWIN),
                "{hook}: want the twin attached: {twin}, and no other writer at task_alloc; hooks_attached {}",
                status["hooks_attached"]
            );
        }
        for hook in failed {
            let reason = hook_reason(&status, hook)
                .with_context(|| format!("no reason for {hook}: {}", status["hook_reasons"]))?;
            // What the loader says of a program the kernel refused, and of
            // what is left without it. A withheld twin has no reason at
            // all, and a group a test switch leaves out is never failed.
            let left = if *hook == INHERIT_TWIN {
                "only the fork program gives a new task its lineage"
            } else {
                "is not attached (tier unchanged)"
            };
            ensure!(
                reason.contains(&format!("verifier rejected {hook}")) && reason.contains(left),
                "{hook}: reason {reason:?}"
            );
        }
        ensure!(
            attached(&status, FORK),
            "{FORK} not attached: {}",
            status["hooks_attached"]
        );
        let want: Vec<&str> = twin
            .then_some(INHERIT_TWIN)
            .into_iter()
            .chain([FORK])
            .collect();
        wait_for("status response.inheritance", || {
            ctx.status_json()
                .is_ok_and(|st| st["response"]["inheritance"] == serde_json::json!(want))
        })
        .with_context(|| {
            format!(
                "response {:?} (want inheritance {want:?})",
                ctx.status_json().map(|s| s["response"].clone())
            )
        })?;
        let named = failed[failed.len() - 1];
        let rejected = |c: &trueroot_events::Coverage| {
            c.hooks_failed
                .iter()
                .any(|h| h.hook == named && h.reason.contains("verifier rejected"))
        };
        let e = ctx
            .wait_event(
                |e| is_coverage(e) && coverage(e).is_some_and(rejected),
                READY,
            )
            .with_context(|| format!("no coverage event with {named} rejected"))?;
        let c = coverage(&e).context("coverage event without coverage")?;
        ensure!(
            c.status.as_str() == "degraded",
            "coverage status {} (want degraded)",
            c.status.as_str()
        );
        then()
    })();
    let r = end(d);
    result.and(r)
}

/// The kernel refuses the inherit-only program
/// (`--test-reject-program inherit_task_alloc`, which refuses the fork
/// deny before it too): the daemon starts at T2 with both in
/// `hooks_failed` as rejected, and the fentry twin is attached in their
/// place, or on a kernel older than 6.4 withheld, so that the fork program
/// alone is left. Then the twin is refused as well
/// (`--test-reject-program security_task_alloc`), on every leg: no program
/// writes lineage at `task_alloc`, `response.inheritance` lists the fork
/// program only, and a kill still ends the session, without closure, and
/// is `partial` if the kernel skipped the fork program for any fork.
fn response_inherit_program_rejected(ctx: &Ctx) -> Result<()> {
    const LSM: &[&str] = &[FORK_HOOK, INHERIT_HOOK];
    let t2 = T2_LEGS.contains(&ctx.distro.as_str());
    // The daemon's rule for the twin (`loader::inherit_twin_fits`).
    let kernel = trueroot::probe::running_kernel();
    let twin_fits = kernel >= (6, 4, 0);
    println!(
        "leg {}: T2 {t2}, kernel {kernel:?}, twin fits {twin_fits}",
        ctx.distro
    );
    if t2 {
        inherit_rejected(ctx, INHERIT_HOOK, LSM, twin_fits, || Ok(()))?;
    }
    let lsm = if t2 { LSM } else { &[] };
    let twin = if twin_fits { &[INHERIT_TWIN][..] } else { &[] };
    inherit_rejected(ctx, INHERIT_TWIN, &[lsm, twin].concat(), false, || {
        let before = sleepers();
        let (mut agent, session) =
            tagged_session(ctx, &format!("{SLEEP} & {SLEEP} & exec {SLEEP}"))?;
        let new = || -> Vec<u32> {
            sleepers()
                .into_iter()
                .filter(|p| !before.contains(p))
                .collect()
        };
        let result = (|| {
            explained(wait_for("three sleepers", || new().len() == 3), &before)?;
            let r = kill_json(ctx, &session)?;
            ensure!(r.closure == Some(Closure::None), "closure {:?}", r.closure);
            let skipped = ctx.status_json()?["response"]["fork_skipped"]
                .as_u64()
                .context("no response.fork_skipped in status")?;
            println!("outcome {:?} with {skipped} skipped fork(s)", r.outcome);
            // Without closure a skipped fork, anywhere on the host, may be
            // a member no round saw: never `complete` then. `partial` has
            // other causes too, so it is allowed with none skipped.
            ensure!(
                r.outcome == Some(Outcome::Partial)
                    || r.outcome == Some(Outcome::Complete) && skipped == 0,
                "outcome {:?} with {skipped} skipped fork(s)",
                r.outcome
            );
            wait_for("the three gone", || new().is_empty())?;
            wait_no_marks(ctx)
        })();
        let _ = agent.kill();
        let _ = agent.wait();
        result
    })
}

/// `SUnreclaim` of `/proc/meminfo`, in kB: slab memory the kernel cannot
/// give back, which is where a leaked task storage element stays.
fn sunreclaim_kb() -> Result<u64> {
    let text = fs::read_to_string("/proc/meminfo").context("reading /proc/meminfo")?;
    text.lines()
        .find_map(|l| l.strip_prefix("SUnreclaim:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .context("no SUnreclaim line")
}

/// How many forks `helper fork-fail` has made and how many of them failed, by
/// the last whole line of its file.
fn forks_made(text: &str) -> (u64, u64) {
    text.rsplit_once('\n')
        .and_then(|(whole, _)| whole.lines().last()?.split_once(' '))
        .and_then(|(made, failed)| Some((made.parse().ok()?, failed.parse().ok()?)))
        .unwrap_or_default()
}

/// The growth of `SUnreclaim` (kB, may be negative) over `n` forks of a
/// tagged process that all fail after `task_alloc`, with a daemon started
/// with `extra`: from before the forks to its lowest in the 6 s after.
/// `writer` is the one hook on `task_alloc` that is attached, if any.
fn failed_forks_growth_kb(ctx: &Ctx, n: u64, extra: &[&str], writer: Option<&str>) -> Result<i64> {
    crate::hold::bare("reads which programs are attached");
    const FILE: &str = "/run/w5-fork-fail";
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, status) = start_ready(ctx, ENABLED, extra)?;
    let _ = fs::remove_file(FILE);
    let result = (|| {
        // The run "with" a program has that one attached, the other none.
        for hook in [FORK_HOOK, INHERIT_HOOK, INHERIT_TWIN] {
            ensure!(
                attached(&status, hook) == (writer == Some(hook)),
                "want only {writer:?} on task_alloc, daemon arguments {extra:?}, hooks_attached {}",
                status["hooks_attached"]
            );
        }
        let before = sunreclaim_kb()?;
        let (mut child, _) = tagged_session(
            ctx,
            &format!(
                "exec systemd-run --scope --quiet -p TasksMax=1 \
                 trueroot-vmtest helper fork-fail {n} {FILE}"
            ),
        )?;
        let forks = || forks_made(&fs::read_to_string(FILE).unwrap_or_default());
        let hook = writer.unwrap_or("nothing");
        let what = format!("failed forks with {hook} on task_alloc");
        let done = wait_progress(&what, n, STALLED, || forks().0);
        // Else `task_alloc` wrote nothing and the comparison shows nothing.
        let tagged = stored_lineage(child.id());
        // The lowest reading over 6 s: the kernel frees task storage after
        // an RCU grace period and can hold a batch for 5 s before it does.
        let mut after = sunreclaim_kb();
        for _ in 0..12 {
            sleep(Duration::from_millis(500));
            after = after.and_then(|least| Ok(least.min(sunreclaim_kb()?)));
        }
        let (_, failed) = forks();
        let _ = child.kill();
        let _ = child.wait();
        done?;
        ensure!(
            tagged?.is_some_and(|l| l.agent_session.root_tgid != 0),
            "the forking process has no session"
        );
        ensure!(failed == n, "{failed} of {n} forks failed with EAGAIN");
        Ok(i64::try_from(after?).unwrap_or(i64::MAX) - i64::try_from(before).unwrap_or(0))
    })();
    let _ = fs::remove_file(FILE);
    let r = end(d);
    let kb = result?;
    r?;
    Ok(kb)
}

/// What the unreclaimable slab may grow by more with a program on
/// `task_alloc` than without one, over the failed forks. A task storage
/// element per failed fork would be tens of MiB.
const FAILED_FORKS_ALLOWED_KB: i64 = 8 * 1024;

/// A fork that fails after `task_alloc` (here at the cgroup's task limit)
/// leaves nothing behind: 300,000 of them by a tagged process grow the
/// kernel's unreclaimable slab no more with `resp_task_alloc` attached, or
/// with the inherit-only program in its place, than with neither.
fn response_failed_fork_frees_storage(ctx: &Ctx) -> Result<()> {
    const N: u64 = 300_000;
    const REJECT: &[&str] = &["--test-reject-program", FORK_HOOK];
    let neither = [REJECT, &["--test-no-inherit-program"]].concat();
    let without = failed_forks_growth_kb(ctx, N, &neither, None)?;
    for (extra, hook) in [(&[][..], FORK_HOOK), (REJECT, INHERIT_HOOK)] {
        let with = failed_forks_growth_kb(ctx, N, extra, Some(hook))?;
        println!(
            "{N} failed forks: SUnreclaim grew {without} kB with no program on task_alloc, {with} kB with {hook} attached"
        );
        ensure!(
            with - without <= FAILED_FORKS_ALLOWED_KB,
            "{N} failed forks grew SUnreclaim by {with} kB with {hook} attached, {without} kB without"
        );
    }
    Ok(())
}

/// How often the kernel has skipped `trueroot_fork` since it was loaded.
fn fork_skips() -> Option<u64> {
    ForkSkips::newest_loaded()?.read()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{CpuSample, forks_made, slow_kill, some_total_us, steal_and_total};

    const STAT: &str = "cpu  100 5 50 800 20 3 2 20 90 4\n\
                        cpu0 50 2 25 400 10 1 1 10 45 2\nctxt 7\n";
    const PRESSURE: &str = "some avg10=1.50 avg60=0.40 avg300=0.10 total=2500000\n\
                            full avg10=0.00 avg60=0.00 avg300=0.00 total=9\n";

    fn sample(stat: &str, pressure: Result<&str, &str>) -> CpuSample {
        CpuSample {
            stat: Ok(stat.to_owned()),
            pressure: pressure.map(str::to_owned).map_err(str::to_owned),
        }
    }

    fn message(cpu: &[CpuSample; 2]) -> String {
        slow_kill(
            Duration::from_millis(2080),
            Duration::from_secs(2),
            4,
            cpu,
            100,
        )
    }

    #[test]
    fn forks_made_reads_the_last_whole_line() {
        for (text, want) in [
            ("", (0, 0)),
            ("10", (0, 0)),
            ("1000 1000\n", (1000, 1000)),
            ("1000 1000\n2000 1999\n30", (2000, 1999)),
            ("1000 1000\n2000 1999\n3000 29", (2000, 1999)),
        ] {
            assert_eq!(forks_made(text), want, "{text:?}");
        }
    }

    #[test]
    fn steal_and_total_come_from_the_line_of_all_cpus() {
        // guest and guest_nice (90 and 4) are already in user and nice.
        assert_eq!(steal_and_total(STAT), Some((20, 1000)));
        for bad in [
            "",
            "cpu0 1 2 3 4 5 6 7 8\n",
            "cpu  1 2 3 4 5 6 7\n",
            "cpu  x",
        ] {
            assert_eq!(steal_and_total(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn cpu_pressure_is_the_some_total() {
        assert_eq!(some_total_us(PRESSURE), Some(2_500_000));
        for bad in ["", "full avg10=0.00 total=9\n", "some avg10=0.00\n"] {
            assert_eq!(some_total_us(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_slow_kill_names_steal_and_pressure_of_its_interval() {
        let after = "cpu  300 5 350 1000 20 3 2 120 90 4\n";
        let cpu = [
            sample(STAT, Ok(PRESSURE)),
            sample(after, Ok("some avg10=9.00 total=4020000\n")),
        ];
        assert_eq!(
            message(&cpu),
            "the kill took 2.08s (bound 2s, 4 CPUs); meanwhile CPU steal 1.00 s of 8.00 s \
             CPU time (12.5%), CPU pressure (some) 1.52 s"
        );
    }

    #[test]
    fn a_slow_kill_says_when_there_is_no_cpu_pressure() {
        let gone = "reading /proc/pressure/cpu: No such file or directory (os error 2)";
        let cpu = [sample(STAT, Err(gone)), sample(STAT, Err(gone))];
        assert_eq!(
            message(&cpu),
            format!(
                "the kill took 2.08s (bound 2s, 4 CPUs); meanwhile CPU steal 0.00 s of 0.00 s \
                 CPU time (0.0%), CPU pressure unknown ({gone})"
            )
        );
    }
}
