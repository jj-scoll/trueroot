//! Seeding on a first start (no pinned maps): whatever an agent's process
//! tree does while the daemon starts, its live members end up tagged.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use aya::maps::{Array, Map, MapData};
use trueroot::response::skips::ForkSkips;
use trueroot::seed::{GAP_REASON, SKIPPED};
use trueroot_common::{config_idx, maps, seed_ctl};
use trueroot_events::{MatchKind, Tag};

use super::lineage::{
    AGENT, CATALOGUE, exec_by_pid, install_fixtures, origin_kind, show, spawn_gated, tags,
};
use super::loader::{READY, fresh, print_log, start_ready};
use super::prevention::{Cover, Sleepers};
use super::web::mirror_row;
use super::{Scenario, T2_LEGS};
use crate::ctx::{Ctx, DaemonGuard, PIN_ROOT, losses_text, wait_until};

pub const SCENARIOS: &[Scenario] = &[
    s("seed_follows_a_growing_tree", seed_follows_a_growing_tree),
    s(
        "seed_follows_parents_that_exit",
        seed_follows_parents_that_exit,
    ),
    s(
        "agent_gone_before_ready_tags_its_child",
        agent_gone_before_ready_tags_its_child,
    ),
    s(
        "seed_sees_a_covered_proc_entry",
        seed_sees_a_covered_proc_entry,
    ),
    Scenario {
        name: "restart_protects_the_daemon_while_it_seeds",
        distros: T2_LEGS,
        run: restart_protects_the_daemon_while_it_seeds,
    },
    Scenario {
        name: "daemon_moved_while_it_seeds",
        distros: T2_LEGS,
        run: daemon_moved_while_it_seeds,
    },
];

const fn s(name: &'static str, run: fn(&Ctx) -> Result<()>) -> Scenario {
    Scenario {
        name,
        distros: &[],
        run,
    }
}

const DIR: &str = "/run/trueroot-seed-test";
const STEP_US: u32 = 2000;

/// A new directory in `base` for one chain. The earlier ones stay: a chain
/// whose `stop` is gone before it looked grows on, into the next one's `pids`.
fn own_dir(base: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(base)?;
    for n in 0.. {
        let dir = base.join(n.to_string());
        match fs::create_dir(&dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            made => return made.map(|()| dir),
        }
    }
    unreachable!("the numbers do not end")
}

/// The chain of `fork_chain.rs` under a `lt-agent` that outlives it. Every
/// process ends when this is dropped.
struct Chain {
    agent: Child,
    _gate: ChildStdin,
    dir: PathBuf,
}

impl Chain {
    fn new(mode: &str, max: u32) -> Result<Self> {
        let dir = own_dir(Path::new(DIR))?;
        let exe = std::env::current_exe().context("current_exe")?;
        let script = format!(
            "{} helper fork-chain {} {mode} {STEP_US} {max}; read -r _",
            exe.display(),
            dir.display()
        );
        let (agent, gate) = spawn_gated(&[AGENT, "-c", &script])?;
        // lt-agent has to exec before anything is attached.
        sleep(Duration::from_millis(300));
        Ok(Self {
            agent,
            _gate: gate,
            dir,
        })
    }

    fn start(&self) -> io::Result<()> {
        fs::write(self.dir.join("start"), "")
    }

    fn pids(&self) -> Vec<u32> {
        let log = fs::read_to_string(self.dir.join("pids")).unwrap_or_default();
        log.lines().filter_map(|l| l.parse().ok()).collect()
    }

    /// Ends the growth and has what lives exec; the pids, in fork order.
    fn finish(&self) -> Result<Vec<u32>> {
        fs::write(self.dir.join("stop"), "")?;
        let mut n = 0;
        // Several steps without a new process: the tip saw `stop`.
        wait_until("the end of the chain", Duration::from_secs(10), || {
            let before = std::mem::replace(&mut n, self.pids().len());
            n == before
        })?;
        fs::write(self.dir.join("go"), "")?;
        Ok(self.pids())
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        for name in ["start", "stop", "go"] {
            let _ = fs::write(self.dir.join(name), "");
        }
        let _ = self.agent.kill();
        let _ = self.agent.wait();
    }
}

/// Idle processes that are older than the agent of a later [`Chain`]: the
/// first pass of seeding reads all of them before it gets to that agent. With
/// the few that a test system has it is there within milliseconds. They end
/// when this is dropped.
struct Crowd(Child);

const CROWD: u32 = 1000;

impl Crowd {
    fn new() -> Result<Self> {
        let dir = own_dir(Path::new(DIR))?;
        fs::write(dir.join("start"), "")?;
        let crowd = Self(
            Command::new(std::env::current_exe().context("current_exe")?)
                .args(["helper", "fork-chain"])
                .arg(&dir)
                .args(["stay", "0", &CROWD.to_string()])
                .process_group(0)
                .spawn()?,
        );
        wait_until("the idle processes", Duration::from_secs(30), || {
            let pids = fs::read_to_string(dir.join("pids")).unwrap_or_default();
            pids.lines().count() == CROWD as usize
        })?;
        Ok(crowd)
    }
}

impl Drop for Crowd {
    fn drop(&mut self) {
        // SAFETY: plain kill(2) of the group the child was made the leader of.
        unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
        let _ = self.0.wait();
    }
}

fn gap(status: &serde_json::Value) -> Option<String> {
    let reasons = status["reasons"].as_array()?;
    let mut reasons = reasons.iter().filter_map(|r| r.as_str());
    reasons.find(|r| r.starts_with(GAP_REASON)).map(Into::into)
}

/// Fails on any gap but forks that the kernel skipped the fork program for,
/// by its own count since this daemon loaded it.
fn no_other_gap(status: &serde_json::Value) -> Result<()> {
    let skips = ForkSkips::newest_loaded().and_then(|s| s.read());
    let gap = gap(status);
    println!("fork program skipped {skips:?} times; gap {gap:?}");
    ensure!(
        only_skipped(gap.clone(), skips.unwrap_or(0)),
        "a gap: {gap:?}, with {skips:?} forks skipped"
    );
    Ok(())
}

fn only_skipped(gap: Option<String>, skips: u64) -> bool {
    let Some(gap) = gap else { return true };
    let forks = gap
        .strip_prefix(GAP_REASON)
        .and_then(|g| g.strip_prefix(": "))
        .and_then(|g| g.strip_suffix(SKIPPED)?.strip_suffix(' '))
        .and_then(|n| n.parse::<u64>().ok());
    forks.is_some_and(|n| n <= skips)
}

/// Seeding runs before all but the core programs are loaded, and must leave
/// them the maps they use. At T2 every optional program is attached or in
/// `hooks_failed`.
fn all_loaded(ctx: &Ctx, status: &serde_json::Value) -> Result<()> {
    crate::hold::bare("reads which programs are attached");
    let want = if T2_LEGS.contains(&ctx.distro.as_str()) {
        "T2"
    } else {
        "T1"
    };
    ensure!(
        status["tier"] == want && status["hooks_failed"] == serde_json::json!([]),
        "tier {} (want {want}), hooks_failed {}, reasons {}",
        status["tier"],
        status["hooks_failed"],
        status["reasons"]
    );
    Ok(())
}

/// For each of `pids`, whether its exec of `true` had `AGENT`. `before` is
/// the status from before they were let go. Without those the daemon counts
/// as lost to skipped runs of the exec program; one more missing is an error.
fn execs(ctx: &Ctx, pids: &[u32], before: &serde_json::Value) -> Result<BTreeMap<u32, bool>> {
    let mut found = BTreeMap::new();
    let mut after = before.clone();
    let _ = wait_until("an exec of every process", Duration::from_secs(60), || {
        let events = ctx.events_matching(|e| {
            let p = e.process.as_ref();
            e.event.action == "exec" && p.is_some_and(|p| p.executable.ends_with("/true"))
        });
        found = events
            .iter()
            .filter_map(|e| Some((e.process.as_ref()?.pid, e)))
            .filter(|(pid, _)| pids.contains(pid))
            .map(|(pid, e)| (pid, tags(e).contains(&Tag::Agent)))
            .collect();
        after = ctx.status_json().unwrap_or_else(|_| after.take());
        // A skipped exec is called lost only after some seconds. With more
        // lost than missing, some were other processes' or an exec is still
        // to come: then the full wait.
        let missing = (pids.len() - found.len()) as u64;
        missing == 0 || missing == skipped(before, &after)
    });
    let missing = pids.len() - found.len();
    if missing > 0 {
        let what = unseen(ctx, pids, &found, before, &after);
        ensure!(explained(missing, before, &after), "{what}");
        println!("{what}");
    }
    Ok(found)
}

/// Whether the daemon's count of execs without a record, which rose from
/// `before` to `after`, covers `missing` execs: the kernel skipped the exec
/// program for them and the recovery program did not make up for it
/// (`docs/limitations.md`). A skipped run alone is no excuse.
fn explained(missing: usize, before: &serde_json::Value, after: &serde_json::Value) -> bool {
    missing as u64 <= skipped(before, after)
}

fn skipped(before: &serde_json::Value, after: &serde_json::Value) -> u64 {
    let count = |s: &serde_json::Value| s["drops"]["exec_skipped"].as_u64();
    match (count(before), count(after)) {
        (Some(b), Some(a)) if before["pid"] == after["pid"] => a.saturating_sub(b),
        _ => 0,
    }
}

/// What tells one loss from another when execs are missing: which they are,
/// whether the processes' exits were seen, and what the daemon counted.
fn unseen(
    ctx: &Ctx,
    pids: &[u32],
    found: &BTreeMap<u32, bool>,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> String {
    let missing: Vec<usize> = (0..pids.len())
        .filter(|i| !found.contains_key(&pids[*i]))
        .collect();
    let lost: Vec<u32> = missing.iter().map(|i| pids[*i]).collect();
    let exits = ctx.events_matching(|e| {
        let pid = e.process.as_ref().map(|p| p.pid);
        e.event.action == "exit" && pid.is_some_and(|p| lost.contains(&p))
    });
    format!(
        "{} of {} execs missing, at depths {missing:?}; {} exits of those seen; \
         {} seen execs without AGENT; cross_hook before {}, after {}; {}",
        missing.len(),
        pids.len(),
        exits.len(),
        found.values().filter(|tagged| !**tagged).count(),
        before["cross_hook"],
        after["cross_hook"],
        losses_text(Some(before), Some(after))
    )
}

/// An agent's tree that forks from before the start until after it. Several
/// starts, because where in the start a fork falls is chance.
fn seed_follows_a_growing_tree(ctx: &Ctx) -> Result<()> {
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    for start in 1..=5 {
        fresh()?;
        let chain = Chain::new("stay", 4000)?;
        chain.start()?;
        sleep(Duration::from_millis(200));
        let (d, status) = start_ready(ctx, "", &[])?;
        all_loaded(ctx, &status)?;
        let ready = chain.pids().len();
        let before = ctx.status_json()?;
        let pids = chain.finish()?;
        println!(
            "start {start}: {ready} processes when ready, {} at the end; gap {:?}",
            pids.len(),
            gap(&status)
        );
        ensure!(
            ready < 4000,
            "the chain was complete before the daemon was ready"
        );
        let tagged = execs(ctx, &pids, &before)?;
        let lacks = |i: &usize| tagged.get(&pids[*i]) == Some(&false);
        let bad: Vec<usize> = (0..pids.len()).filter(lacks).collect();
        ensure!(
            bad.is_empty(),
            "start {start}: {} of {} descendants of the agent lack AGENT, from depth {:?}",
            bad.len(),
            pids.len(),
            bad.first()
        );
        no_other_gap(&status)?;
        drop(chain);
        drop(d);
    }
    fresh()
}

/// A chain of processes that each fork the next and exit, begun as soon as
/// forks are recorded and before the agent above it is tagged: when the tip
/// is read, `/proc` names init as its parent, and only the record of the
/// forks leads to the agent.
fn seed_follows_parents_that_exit(ctx: &Ctx) -> Result<()> {
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let _crowd = Crowd::new()?;
    for start in 1..=3 {
        fresh()?;
        let chain = Chain::new("leave", 60_000)?;
        let d = ctx.start_daemon_with("", &[]);
        until_recording()?;
        let recording = Instant::now();
        chain.start()?;
        // The second pid is there once the first process has forked.
        poll("a fork in the chain", || chain.pids().len() > 1)?;
        let forked = recording.elapsed();
        // Seeding tags the agent before the first process of the chain. Had
        // it done so by now, the kernel could have passed the tags on.
        let tagged = || Ok::<_, anyhow::Error>(mirror_row(chain.agent.id())?.is_some());
        if tagged()? {
            println!("start {start}: the agent was tagged before the first fork");
            continue;
        }
        poll("the agent's tags", || tagged().unwrap_or(false))?;
        println!(
            "start {start}: first fork after {forked:?}, agent tagged after {:?}",
            recording.elapsed()
        );
        return tip_has_agent(ctx, chain, d);
    }
    bail!("no chain forked before its agent was tagged")
}

fn tip_has_agent(ctx: &Ctx, chain: Chain, d: DaemonGuard) -> Result<()> {
    let status = ctx.wait_status(d.pid(), Duration::from_secs(60))?;
    all_loaded(ctx, &status)?;
    let ready = chain.pids().len();
    let pids = chain.finish()?;
    println!(
        "{ready} processes when ready, {} at the end; gap {:?}",
        pids.len(),
        gap(&status)
    );
    let tip = pids.last().context("no process in the chain")?;
    let e = exec_by_pid(ctx, *tip, "true")?;
    ensure!(
        tags(&e).contains(&Tag::Agent),
        "the tip lacks AGENT: {}",
        show(&e)
    );
    drop(chain);
    drop(d);
    fresh()
}

/// Agents that start once the core programs run, leave a child behind and
/// exit, all before the daemon is ready: only the kernel ever sees them, so
/// it must have the catalogue by then.
fn agent_gone_before_ready_tags_its_child(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let go = own_dir(Path::new(DIR))?.join("go");
    let script = format!(
        "sh -c 'while [ ! -e {} ]; do sleep 0.2; done; exec /bin/true' \
         </dev/null >/dev/null 2>&1 & echo $!",
        go.display()
    );
    let d = ctx.start_daemon_with("", &[]);
    until_recording()?;
    let mut pids = Vec::<u32>::new();
    for _ in 0..10 {
        let out = Command::new(AGENT).args(["-c", &script]).output()?;
        pids.push(String::from_utf8_lossy(&out.stdout).trim().parse()?);
        sleep(Duration::from_millis(20));
    }
    let status = ctx.wait_status(d.pid(), Duration::from_secs(60));
    fs::write(&go, "")?;
    let status = status?;
    println!("gap {:?}", gap(&status));
    all_loaded(ctx, &status)?;
    let tagged = execs(ctx, &pids, &status)?;
    let bad: Vec<_> = tagged.iter().filter(|(_, tagged)| !**tagged).collect();
    ensure!(
        bad.is_empty(),
        "{} of {} children of agents that exited lack AGENT: {bad:?}",
        bad.len(),
        pids.len()
    );
    drop(d);
    fresh()
}

pub(super) fn until_recording() -> Result<()> {
    poll("the record of forks", recording)
}

/// No `wait_until`: seeding can be over in less than its 50 ms steps.
fn poll(what: &str, pred: impl Fn() -> bool) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !pred() {
        ensure!(Instant::now() < deadline, "timeout waiting for {what}");
        sleep(Duration::from_millis(1));
    }
    Ok(())
}

/// Whether the fork program records forks. A daemon without that record has
/// its core programs attached once `CONFIG` holds the heartbeat timeout.
pub(super) fn recording() -> bool {
    set(maps::SEED_CTL, seed_ctl::ON)
        .or_else(|| set(maps::CONFIG, config_idx::HEARTBEAT_TIMEOUT_NS))
        .unwrap_or(false)
}

/// Whether slot `idx` of a pinned array is not 0; `None` without the map.
fn set(map: &str, idx: u32) -> Option<bool> {
    slot(map, idx).map(|v| v != 0)
}

pub(super) fn slot(map: &str, idx: u32) -> Option<u64> {
    let data = MapData::from_pin(Path::new(PIN_ROOT).join("maps").join(map)).ok()?;
    let slots = Array::<_, u64>::try_from(Map::Array(data)).ok()?;
    slots.get(&idx, 0).ok()
}

/// After a clean stop the links stay attached. The programs behind them
/// protect the next daemon as soon as they know its pid, which must not wait
/// for the end of seeding.
fn restart_protects_the_daemon_while_it_seeds(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (mut d, _) = start_ready(ctx, "", &[])?;
    for start in 1..=10 {
        let st = d.sigterm_and_wait(Duration::from_secs(20))?;
        ensure!(st.success(), "daemon exit after SIGTERM: {st}");
        let tgid = || slot(maps::CONFIG, config_idx::DAEMON_TGID);
        ensure!(tgid() == Some(0), "after a clean stop: {:?}", tgid());
        d = ctx.start_daemon_with("", &[]);
        until_recording()?;
        let named = tgid();
        let seeding = recording();
        let status = ctx.wait_status(d.pid(), Duration::from_secs(60))?;
        if seeding {
            println!("start {start}: daemon {}, tgid {named:?}", d.pid());
            ensure!(
                named == Some(u64::from(d.pid())),
                "while daemon {} seeds, CONFIG[DAEMON_TGID] is {named:?}",
                d.pid()
            );
            all_loaded(ctx, &status)?;
            drop(d);
            return fresh();
        }
        println!("start {start}: seeding was over before the look");
    }
    bail!("no look at CONFIG fell into seeding")
}

/// Removes a cgroup that a daemon ran in. The canary child of a daemon that
/// was killed can outlive it by a moment.
pub(super) fn remove_cgroup(dir: &str) -> Result<()> {
    let mut last = Ok(());
    wait_until("an empty cgroup", Duration::from_secs(10), || {
        last = fs::remove_dir(dir);
        last.is_ok()
    })
    .with_context(|| format!("removing {dir}: {last:?}"))?;
    Ok(())
}

/// On a first start nothing follows the daemon to another cgroup until the
/// programs that load after seeding are attached. A move before that must not
/// leave the guard on the cgroup it came from. The move can take longer than
/// all of an idle VM's seeding, so the daemon has a hundredth of a CPU
/// meanwhile. The limit is on the parent of both cgroups: it holds through the
/// move, and is all that is left to write once the daemon seeds.
fn daemon_moved_while_it_seeds(ctx: &Ctx) -> Result<()> {
    const ROOT: &str = "/sys/fs/cgroup";
    const SLOW: &str = "/sys/fs/cgroup/trueroot-seed";
    let [from, to] = ["from", "to"].map(|name| format!("{SLOW}/{name}"));
    let max = format!("{SLOW}/cpu.max");
    let own = fs::read_to_string("/proc/self/cgroup")?;
    let home = own.lines().find_map(|l| l.strip_prefix("0::"));
    let home = format!("{ROOT}{}", home.context("no cgroup v2")?);
    let enter = |cgroup: &str, pid: u32| {
        fs::write(format!("{cgroup}/cgroup.procs"), pid.to_string())
            .with_context(|| format!("moving {pid} to {cgroup}"))
    };
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    fs::write(format!("{ROOT}/cgroup.subtree_control"), "+cpu")?;
    let sleepers = Sleepers::new(300)?;
    for start in 1..=10 {
        fresh()?;
        fs::create_dir_all(&from)?;
        fs::create_dir_all(&to)?;
        // A run that failed can have left its limit.
        fs::write(&max, "max 100000")?;
        // The daemon starts in the cgroup of its parent, this process.
        enter(&from, std::process::id())?;
        let d = ctx.start_daemon_with("", &[]);
        enter(&home, std::process::id())?;
        until_recording()?;
        fs::write(&max, "1000 100000")?;
        let before = slot(maps::DAEMON_CGROUP, 0);
        let began = Instant::now();
        enter(&to, d.pid())?;
        let took = began.elapsed();
        let seeding = recording();
        fs::write(&max, "max 100000")?;
        let status = ctx.wait_status(d.pid(), Duration::from_secs(60))?;
        let after = slot(maps::DAEMON_CGROUP, 0);
        let (old, want) = (fs::metadata(&from)?.ino(), fs::metadata(&to)?.ino());
        drop(d);
        for cgroup in [from.as_str(), &to, SLOW] {
            remove_cgroup(cgroup)?;
        }
        println!(
            "start {start}: seeding {seeding} after a move of {took:?}, \
             {before:?} -> {after:?}, want {old} -> {want}"
        );
        ensure!(after == Some(want), "the guard is on {after:?}, not {want}");
        if seeding {
            // Else nothing was written before the move that it made wrong.
            ensure!(before == Some(old), "before the move: {before:?}");
            all_loaded(ctx, &status)?;
            drop(sleepers);
            return fresh();
        }
    }
    bail!("no move fell into seeding")
}

/// Whether the daemon's log says that seeding waited for the kernel's
/// programs and then set rows again. The race this closes is not tested.
fn levelled(log: &Path) -> Result<()> {
    let text = print_log(log);
    let rows = text.lines().find_map(|l| {
        let (_, rows) = l.split_once("rows set again after membarrier: ")?;
        rows.parse::<u64>().ok()
    });
    ensure!(
        rows.is_some_and(|n| n > 0),
        "no row was set again after a wait: {rows:?}"
    );
    Ok(())
}

/// A mount over an agent's `/proc/<pid>` hides it from everything that reads
/// `/proc` by path. Seeding still finds it. Where SELinux refuses the mount,
/// [`Cover`] turns its enforcement off for that one call; it is on again
/// before the daemon starts.
fn seed_sees_a_covered_proc_entry(ctx: &Ctx) -> Result<()> {
    const EMPTY: &str = "/run/trueroot-seed-test/empty";
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (mut agent, gate) = spawn_gated(&[AGENT, "-c", "read -r _; exec /bin/true"])?;
    let pid = agent.id();
    sleep(Duration::from_millis(300));
    let started = (|| {
        fs::create_dir_all(EMPTY)?;
        let cover = Cover::new(EMPTY, &format!("/proc/{pid}"))?;
        ensure!(
            !Path::new(&format!("/proc/{pid}/stat")).exists(),
            "/proc/{pid} is not covered"
        );
        let log = Path::new(DIR).join("daemon.log");
        let d = ctx.start_daemon_logged("", &[], &log);
        let status = ctx.wait_status(d.pid(), READY);
        levelled(&log)?;
        let status = status?;
        all_loaded(ctx, &status)?;
        drop(cover);
        drop(gate);
        Ok((d, status, exec_by_pid(ctx, pid, "true")?))
    })();
    let _ = agent.wait();
    let (d, status, e) = started?;
    ensure!(
        tags(&e).contains(&Tag::Agent) && origin_kind(&e, Tag::Agent) == Some(MatchKind::Seed),
        "the covered agent was not seeded: {}",
        show(&e)
    );
    no_other_gap(&status)?;
    drop(d);
    fresh()
}

#[cfg(test)]
mod tests {
    use trueroot::seed::SeedGaps;

    use super::*;

    #[test]
    fn a_later_chain_leaves_an_earlier_one_its_stop() {
        let base = tempfile::tempdir().unwrap();
        let base = base.path().join("seed");
        let first = own_dir(&base).unwrap();
        fs::write(first.join("stop"), "").unwrap();
        let second = own_dir(&base).unwrap();
        assert!(first.join("stop").exists(), "it would grow for ever");
        assert_ne!(first, second, "it would write into the later one's pids");
        assert_eq!(fs::read_dir(&second).unwrap().count(), 0);
    }

    #[test]
    fn a_gap_may_name_no_more_forks_than_the_kernel_skipped() {
        let gap = |forks_lost, forks_skipped| {
            SeedGaps {
                forks_lost,
                forks_skipped,
                ..SeedGaps::default()
            }
            .reason()
        };
        assert!(only_skipped(None, 0) && only_skipped(None, 3));
        assert!(only_skipped(gap(0, 3), 3) && only_skipped(gap(0, 2), 3));
        assert!(!only_skipped(gap(0, 4), 3) && !only_skipped(gap(0, 1), 0));
        assert!(!only_skipped(gap(1, 0), 3), "one was lost otherwise");
        assert!(!only_skipped(gap(1, 2), 3), "one was lost otherwise");
        let other = format!("{GAP_REASON}: 1 could not be read");
        assert!(!only_skipped(Some(other), 3));
    }

    #[test]
    fn only_as_many_execs_may_be_missing_as_are_counted_lost() {
        // More runs were skipped than execs lost: the rest were recovered.
        let status = |pid: u32, lost: u64| {
            serde_json::json!({
                "pid": pid,
                "drops": {"exec_skipped": lost},
                "cross_hook": {"tp_recursion_misses": 3 * lost},
            })
        };
        let (before, after) = (status(7, 2), status(7, 13));
        assert!(explained(0, &before, &before));
        assert!(explained(11, &before, &after));
        assert!(!explained(12, &before, &after), "one is another loss");
        assert!(!explained(1, &after, &after), "all from before");
        assert!(!explained(1, &status(6, 2), &after), "another daemon's");
        let off = serde_json::json!({"pid": 7});
        assert!(!explained(1, &before, &off) && !explained(1, &off, &after));
        assert!(explained(0, &off, &off));
    }
}
