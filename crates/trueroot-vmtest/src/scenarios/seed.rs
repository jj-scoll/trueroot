//! Seeding on a first start (no pinned maps): whatever an agent's process
//! tree does while the daemon starts, its live members end up tagged.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use aya::maps::{Array, Map, MapData};
use trueroot::seed::GAP_REASON;
use trueroot_common::{config_idx, maps, seed_ctl};
use trueroot_events::{MatchKind, Tag};

use super::lineage::{
    AGENT, CATALOGUE, exec_by_pid, install_fixtures, origin_kind, show, spawn_gated, tags,
};
use super::loader::{fresh, start_ready};
use super::{Scenario, T2_LEGS};
use crate::ctx::{Ctx, DaemonGuard, PIN_ROOT, wait_until};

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

fn at(name: &str) -> PathBuf {
    Path::new(DIR).join(name)
}

/// The chain of `fork_chain.rs` under a `lt-agent` that outlives it. Every
/// process ends when this is dropped.
struct Chain {
    agent: Child,
    _gate: ChildStdin,
}

impl Chain {
    fn new(mode: &str, max: u32) -> Result<Self> {
        let _ = fs::remove_dir_all(DIR);
        fs::create_dir_all(DIR)?;
        let exe = std::env::current_exe().context("current_exe")?;
        let script = format!(
            "{} helper fork-chain {DIR} {mode} {STEP_US} {max}; read -r _",
            exe.display()
        );
        let (agent, gate) = spawn_gated(&[AGENT, "-c", &script])?;
        // lt-agent has to exec before anything is attached.
        sleep(Duration::from_millis(300));
        Ok(Self { agent, _gate: gate })
    }

    fn pids(&self) -> Vec<u32> {
        let log = fs::read_to_string(at("pids")).unwrap_or_default();
        log.lines().filter_map(|l| l.parse().ok()).collect()
    }

    /// Ends the growth and has what lives exec; the pids, in fork order.
    fn finish(&self) -> Result<Vec<u32>> {
        fs::write(at("stop"), "")?;
        let mut n = 0;
        // Several steps without a new process: the tip saw `stop`.
        wait_until("the end of the chain", Duration::from_secs(10), || {
            let before = std::mem::replace(&mut n, self.pids().len());
            n == before
        })?;
        fs::write(at("go"), "")?;
        Ok(self.pids())
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        for name in ["start", "stop", "go"] {
            let _ = fs::write(at(name), "");
        }
        let _ = self.agent.kill();
        let _ = self.agent.wait();
    }
}

fn gap(status: &serde_json::Value) -> Option<String> {
    let reasons = status["reasons"].as_array()?;
    let mut reasons = reasons.iter().filter_map(|r| r.as_str());
    reasons.find(|r| r.starts_with(GAP_REASON)).map(Into::into)
}

/// Seeding runs before all but the core programs are loaded, and must leave
/// them the maps they use. At T2 every optional program is attached or in
/// `hooks_failed`.
fn all_loaded(ctx: &Ctx, status: &serde_json::Value) -> Result<()> {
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

/// For each of `pids`, whether its exec of `true` had `AGENT`.
fn execs(ctx: &Ctx, pids: &[u32]) -> Result<BTreeMap<u32, bool>> {
    let mut found = BTreeMap::new();
    wait_until("an exec of every process", Duration::from_secs(60), || {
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
        found.len() == pids.len()
    })?;
    Ok(found)
}

/// An agent's tree that forks from before the start until after it. Several
/// starts, because where in the start a fork falls is chance.
fn seed_follows_a_growing_tree(ctx: &Ctx) -> Result<()> {
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    for start in 1..=5 {
        fresh()?;
        let chain = Chain::new("stay", 4000)?;
        fs::write(at("start"), "")?;
        sleep(Duration::from_millis(200));
        let (d, status) = start_ready(ctx, "", &[])?;
        all_loaded(ctx, &status)?;
        let ready = chain.pids().len();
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
        let tagged = execs(ctx, &pids)?;
        let bad: Vec<usize> = (0..pids.len()).filter(|i| !tagged[&pids[*i]]).collect();
        ensure!(
            bad.is_empty(),
            "start {start}: {} of {} descendants of the agent lack AGENT, from depth {:?}",
            bad.len(),
            pids.len(),
            bad.first()
        );
        ensure!(gap(&status).is_none(), "a gap: {:?}", gap(&status));
        drop(chain);
        drop(d);
    }
    fresh()
}

/// A chain of processes that each fork the next and exit, begun as soon as
/// forks are recorded: when the tip is read, `/proc` names init as its
/// parent, and only the record of the forks leads to the agent.
fn seed_follows_parents_that_exit(ctx: &Ctx) -> Result<()> {
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    for start in 1..=10 {
        fresh()?;
        let chain = Chain::new("leave", 60_000)?;
        let d = ctx.start_daemon_with("", &[]);
        until_recording()?;
        fs::write(at("start"), "")?;
        // The second pid is there once the first process has forked.
        poll("a fork in the chain", || chain.pids().len() > 1)?;
        if recording() {
            return tip_has_agent(ctx, chain, d);
        }
        println!("start {start}: seeding was over before the first fork");
    }
    bail!("no chain forked while forks were recorded")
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
    let _ = fs::remove_dir_all(DIR);
    fs::create_dir_all(DIR)?;
    let script = format!(
        "sh -c 'while [ ! -e {DIR}/go ]; do sleep 0.2; done; exec /bin/true' \
         </dev/null >/dev/null 2>&1 & echo $!"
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
    fs::write(at("go"), "")?;
    let status = status?;
    println!("gap {:?}", gap(&status));
    all_loaded(ctx, &status)?;
    let tagged = execs(ctx, &pids)?;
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

fn until_recording() -> Result<()> {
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
fn recording() -> bool {
    set(maps::SEED_CTL, seed_ctl::ON)
        .or_else(|| set(maps::CONFIG, config_idx::HEARTBEAT_TIMEOUT_NS))
        .unwrap_or(false)
}

/// Whether slot `idx` of a pinned array is not 0; `None` without the map.
fn set(map: &str, idx: u32) -> Option<bool> {
    let data = MapData::from_pin(Path::new(PIN_ROOT).join("maps").join(map)).ok()?;
    let slots = Array::<_, u64>::try_from(Map::Array(data)).ok()?;
    Some(slots.get(&idx, 0).ok()? != 0)
}

/// An empty directory mounted over `/proc/<pid>` until this is dropped.
struct Cover(String);

impl Cover {
    fn new(pid: u32) -> Result<Self> {
        let empty = at("empty");
        fs::create_dir_all(&empty)?;
        let on = format!("/proc/{pid}");
        let st = Command::new("mount")
            .arg("--bind")
            .arg(&empty)
            .arg(&on)
            .status()?;
        ensure!(st.success(), "mounting over {on}: {st}");
        Ok(Self(on))
    }
}

impl Drop for Cover {
    fn drop(&mut self) {
        let _ = Command::new("umount").args(["-l", &self.0]).status();
    }
}

/// A mount over an agent's `/proc/<pid>` hides it from everything that reads
/// `/proc` by path. Seeding still finds it.
fn seed_sees_a_covered_proc_entry(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (mut agent, gate) = spawn_gated(&[AGENT, "-c", "read -r _; exec /bin/true"])?;
    let pid = agent.id();
    sleep(Duration::from_millis(300));
    let started = (|| {
        let cover = Cover::new(pid)?;
        ensure!(
            !Path::new(&format!("/proc/{pid}/stat")).exists(),
            "/proc/{pid} is not covered"
        );
        let (d, status) = start_ready(ctx, "", &[])?;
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
    ensure!(gap(&status).is_none(), "a gap: {:?}", gap(&status));
    drop(d);
    fresh()
}
