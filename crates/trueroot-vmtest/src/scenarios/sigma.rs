//! W6 scenarios: Sigma rules raise alerts with lineage, a bad rule (or a
//! refused directory) is skipped and counted, an overloaded detector counts
//! what it did not evaluate, and the forward feed carries alerts and
//! coverage only, within its rate.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use trueroot_events::{CoverageStatus, Event};

use super::coverage::{coverage, is_coverage};
use super::lineage::{AGENT, EV, command, copy_exe, entity, exec_by_pid, in_chain, show};
use super::policy::{begin, begin_with, end, rule_id};
use super::{LEGS, Scenario};
use crate::ctx::{CONFIG_PATH, Ctx};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "sigma_match_alerts_with_lineage",
        distros: &[],
        run: sigma_match_alerts_with_lineage,
    },
    Scenario {
        name: "sigma_bad_rule_skipped_and_counted",
        distros: &[],
        run: sigma_bad_rule_skipped_and_counted,
    },
    Scenario {
        name: "sigma_overload_counts_unevaluated",
        distros: &[],
        run: sigma_overload_counts_unevaluated,
    },
    Scenario {
        name: "forward_feed_alerts_only_bounded",
        distros: &[],
        run: forward_feed_alerts_only_bounded,
    },
    // Not NixOS: its `cat` may be coreutils' multicall binary (plan §8.4).
    Scenario {
        name: "sigma_linpeas_pack",
        distros: LEGS,
        run: sigma_linpeas_pack,
    },
];

const SIGMA_DIR: &str = "/etc/trueroot/sigma";
const FORWARD_DIR: &str = "/var/log/trueroot/forward";
/// The marker and storm fixtures are copies of `/bin/sh`, run as `-c :`.
/// Not `/bin/true`: on NixOS that is nixpkgs' multicall coreutils, and a
/// renamed copy exits 1 with `coreutils: unknown program`.
const MARKER: &str = "/usr/local/bin/trueroot-sigma-marker";
const MARKER_ARG: &str = "W6MARK";
const MARKER_ID: &str = "6a1d0c8e-5b3f-4e2a-9c71-3c5d7e9f0a06";
/// The exe whose execs make the storms, so they can be
/// counted apart from anything else the guest runs.
const STORM: &str = "/usr/local/bin/trueroot-sigma-storm";
const CANARY: &str = "/var/lib/trueroot/canary";
/// A status change or coverage event must show up this soon.
const WITHIN: Duration = Duration::from_secs(10);

/// ECS feed limits high enough that the feed drops nothing, so it can
/// stand as a reference count beside the store.
const ECS_OPEN: &str = "ecs_rate_bytes_per_s = 1073741824\n\
                        ecs_burst_bytes = 1073741824\n";

fn marker_rule() -> String {
    format!(
        "title: trueroot W6 marker\n\
         id: {MARKER_ID}\n\
         level: high\n\
         logsource:\n  category: process_creation\n  product: linux\n\
         detection:\n  selection:\n    Image|endswith: /trueroot-sigma-marker\n    \
         CommandLine|contains: {MARKER_ARG}\n  condition: selection\n"
    )
}

fn sigma_cfg(extra: &str) -> String {
    format!("sigma_rules_dir = \"{SIGMA_DIR}\"\ncoverage_interval_s = 3600\n{ECS_OPEN}{extra}")
}

fn remove_dir(dir: &str) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {dir}"))
        }
        _ => Ok(()),
    }
}

/// A fresh root-owned 0755 [`SIGMA_DIR`] holding `files` (0644) and a
/// `ruleset.toml` licensing the top-level rule set MIT.
fn install_rules(files: &[(&str, &str)]) -> Result<()> {
    remove_dir(SIGMA_DIR)?;
    fs::create_dir_all(SIGMA_DIR).with_context(|| format!("creating {SIGMA_DIR}"))?;
    fs::set_permissions(SIGMA_DIR, fs::Permissions::from_mode(0o755))?;
    let ruleset = [("ruleset.toml", "license = \"MIT\"\n")];
    for (name, text) in files.iter().chain(&ruleset) {
        let p = format!("{SIGMA_DIR}/{name}");
        fs::write(&p, text).with_context(|| format!("writing {p}"))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644))?;
    }
    copy_exe("/bin/sh", MARKER, 0o755)?;
    copy_exe("/bin/sh", STORM, 0o755)
}

fn finish(d: crate::ctx::DaemonGuard) -> Result<()> {
    let r = end(d);
    remove_dir(SIGMA_DIR)?;
    remove_dir(FORWARD_DIR)?;
    let _ = fs::remove_file(MARKER);
    let _ = fs::remove_file(STORM);
    r
}

/// `status.json` → `pipeline.sigma`.
fn sigma(s: &serde_json::Value) -> &serde_json::Value {
    &s["pipeline"]["sigma"]
}

/// Polls `status.json` until `pred` holds; errors after `timeout` with the
/// last `pipeline` seen.
fn wait_status_where(
    ctx: &Ctx,
    what: &str,
    pred: impl Fn(&serde_json::Value) -> bool,
) -> Result<serde_json::Value> {
    let call_start = Instant::now();
    let deadline = call_start + WITHIN;
    loop {
        let s = ctx.status_json()?;
        if pred(&s) {
            if let Some(pid) = s["pid"].as_u64().and_then(|p| u32::try_from(p).ok()) {
                ctx.note_ready(pid, call_start);
            }
            return Ok(s);
        }
        ensure!(
            Instant::now() < deadline,
            "{what}: not within {WITHIN:?}; pipeline {}",
            s["pipeline"]
        );
        sleep(Duration::from_millis(100));
    }
}

fn is_sigma(e: &Event) -> bool {
    e.event.action == "sigma_match"
}

fn exe_is(e: &Event, path: &str) -> bool {
    e.event.action == "exec" && e.process.as_ref().is_some_and(|p| p.executable == path)
}

/// `lt-agent` (tagged AGENT) runs the marker with [`MARKER_ARG`]; returns
/// the `sigma_match` whose chain holds that `lt-agent`.
fn agent_runs_marker(ctx: &Ctx) -> Result<Event> {
    let script = format!("{MARKER} -c : {MARKER_ARG}; exit $?");
    let mut c = command(&[AGENT, "-c", &script])
        .spawn()
        .context("spawning lt-agent")?;
    let pid = c.id();
    let st = c.wait()?;
    ensure!(st.success(), "lt-agent running the marker exited {st}");
    let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
    ctx.wait_event(|e| is_sigma(e) && in_chain(e, &root), EV)
        .with_context(|| {
            let seen: Vec<String> = ctx.events_matching(is_sigma).iter().map(show).collect();
            format!("no sigma_match event under lt-agent {pid}; sigma_match seen: {seen:?}")
        })
}

/// Runs [`STORM`] `n` times.
fn storm(n: u32) -> Result<()> {
    for _ in 0..n {
        let st = command(&[STORM, "-c", ":"])
            .status()
            .context("running the storm exe")?;
        ensure!(st.success(), "{STORM} exited {st}");
    }
    Ok(())
}

/// `trueroot explain <id>` exits 0 (the store has the event); retried
/// briefly, since the store writes in batches. Returns stdout.
fn explain(ctx: &Ctx, id: &str) -> Result<String> {
    let deadline = Instant::now() + WITHIN;
    loop {
        let out = ctx.trueroot_cli(&["explain", id, "--config", CONFIG_PATH]);
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        ensure!(
            Instant::now() < deadline,
            "explain {id} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        sleep(Duration::from_millis(100));
    }
}

/// The store took everything offered to it.
fn store_whole(ctx: &Ctx) -> Result<()> {
    let s = ctx.status_json()?;
    ensure!(
        s["store"]["degraded"] == false
            && s["store"]["dropped_telemetry"] == 0
            && s["store"]["dropped_alerts"] == 0,
        "the store dropped events: {}",
        s["store"]
    );
    Ok(())
}

// ---------------------------------------------------------------------------

/// A local rule (top of the rules directory, `ruleset.toml` MIT) matches a
/// process run by a tagged agent: the alert names the rule set, licence and
/// id, carries the agent's chain, and `explain` shows its source.
fn sigma_match_alerts_with_lineage(ctx: &Ctx) -> Result<()> {
    install_rules(&[("marker.yml", &marker_rule())])?;
    let d = begin(ctx, &sigma_cfg(""), None)?;
    wait_status_where(ctx, "sigma rules_loaded == 1", |s| {
        sigma(s)["rules_loaded"] == 1
    })?;
    let e = agent_runs_marker(ctx)?;
    println!("{}", show(&e));
    let rule = e.rule.as_ref().context("sigma_match without rule")?;
    ensure!(rule.id == MARKER_ID, "rule.id {:?}", rule.id);
    ensure!(
        rule.ruleset.as_deref() == Some("local"),
        "rule.ruleset {:?}",
        rule.ruleset
    );
    ensure!(
        rule.license.as_deref() == Some("MIT"),
        "rule.license {:?}",
        rule.license
    );
    ensure!(
        e.process.as_ref().is_some_and(|p| p.executable == MARKER),
        "alert process is not the marker: {}",
        show(&e)
    );
    let text = explain(ctx, &e.event.id.to_string())?;
    println!("{text}");
    ensure!(
        text.contains("source:   local (license MIT)"),
        "explain lacks the source line:\n{text}"
    );
    finish(d)
}

/// The linPEAS pack as `nix/package.nix` installs it to
/// `share/trueroot/sigma/linpeas`: (file name, text).
const LINPEAS_PACK: [(&str, &str); 9] = [
    (
        "ruleset.toml",
        include_str!("../../../trueroot/assets/sigma/linpeas/ruleset.toml"),
    ),
    (
        "suid_find.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/suid_find.yml"),
    ),
    (
        "getcap_recursive.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/getcap_recursive.yml"),
    ),
    (
        "shadow_read_tool.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/shadow_read_tool.yml"),
    ),
    (
        "imds_request.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/imds_request.yml"),
    ),
    (
        "known_tool.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/known_tool.yml"),
    ),
    (
        "sudo_list.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/sudo_list.yml"),
    ),
    (
        "private_key_search.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/private_key_search.yml"),
    ),
    (
        "docker_socket_curl.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/docker_socket_curl.yml"),
    ),
];

/// A fresh root-owned 0755 [`SIGMA_DIR`] with a 0755 `linpeas/` holding
/// `files` (0644).
fn install_linpeas(files: &[(&str, &str)]) -> Result<()> {
    remove_dir(SIGMA_DIR)?;
    let dir = format!("{SIGMA_DIR}/linpeas");
    fs::create_dir_all(&dir).with_context(|| format!("creating {dir}"))?;
    for d in [SIGMA_DIR, &dir] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
    }
    for (name, text) in files {
        let p = format!("{dir}/{name}");
        fs::write(&p, text).with_context(|| format!("writing {p}"))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// `cmd` run once by an untagged `/bin/sh` and once by `lt-agent` (AGENT)
/// raises rule `id` once each, from the `linpeas` rule set, licence MIT.
/// `; exit $?` keeps the shell from exec'ing `cmd` in place.
fn linpeas_rule_fires(ctx: &Ctx, cmd: &str, id: &str) -> Result<()> {
    let script = format!("{cmd}; exit $?");
    let is_rule = |e: &Event| is_sigma(e) && e.rule.as_ref().is_some_and(|r| r.id == id);
    let st = command(&["/bin/sh", "-c", &script])
        .status()
        .context("running /bin/sh")?;
    ensure!(st.success(), "/bin/sh -c {script:?} exited {st}");
    let untagged = ctx.wait_event(is_rule, EV).with_context(|| {
        let seen: Vec<String> = ctx.events_matching(is_sigma).iter().map(show).collect();
        format!("no sigma_match for untagged {cmd:?}: rule {id}; sigma_match seen: {seen:?}")
    })?;

    let mut c = command(&[AGENT, "-c", &script])
        .spawn()
        .context("spawning lt-agent")?;
    let pid = c.id();
    let st = c.wait()?;
    ensure!(st.success(), "lt-agent -c {script:?} exited {st}");
    let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
    let tagged = ctx
        .wait_event(|e| is_rule(e) && in_chain(e, &root), EV)
        .with_context(|| format!("no sigma_match under lt-agent {pid} for {cmd:?}: rule {id}"))?;

    for e in [&untagged, &tagged] {
        println!("{}", show(e));
        let rule = e.rule.as_ref().context("sigma_match without rule")?;
        ensure!(
            rule.ruleset.as_deref() == Some("linpeas") && rule.license.as_deref() == Some("MIT"),
            "{id}: ruleset {:?}, license {:?}",
            rule.ruleset,
            rule.license
        );
    }
    ensure!(
        !in_chain(&untagged, &root),
        "{id}: the untagged match is under lt-agent"
    );
    let n = ctx.events_matching(is_rule).len();
    ensure!(n == 2, "{n} sigma_match events for {id}, want 2");
    Ok(())
}

/// linPEAS B1: the pack under `SIGMA_DIR/linpeas/` loads its 8 rules, and
/// three recon commands each raise their rule, untagged and under an agent.
fn sigma_linpeas_pack(ctx: &Ctx) -> Result<()> {
    ensure!(
        ["/usr/sbin/getcap", "/sbin/getcap"]
            .iter()
            .any(|p| Path::new(p).exists()),
        "getcap missing on this leg (libcap2-bin)"
    );
    let files = &LINPEAS_PACK[..];
    let rules = files.iter().filter(|(n, _)| n.ends_with(".yml")).count();
    install_linpeas(files)?;
    let d = begin(ctx, &sigma_cfg(""), None)?;
    let run = (|| {
        wait_status_where(ctx, &format!("sigma rules_loaded == {rules}"), |s| {
            sigma(s)["rules_loaded"] == rules
        })?;
        // `find / -perm -4000 -maxdepth 1` in the design; reordered so find
        // does not warn about option order. The `-perm -4000` match is the same.
        for (cmd, id) in [
            ("find / -maxdepth 1 -perm -4000", "trueroot.recon.suid_find"),
            ("getcap -r /usr/bin", "trueroot.recon.getcap_recursive"),
            ("cat /etc/shadow", "trueroot.cred.shadow_read_tool"),
        ] {
            linpeas_rule_fires(ctx, cmd, id)?;
        }
        Ok(())
    })();
    let r = end(d);
    remove_dir(SIGMA_DIR)?;
    run.and(r)
}

/// One good rule and one that does not parse: the bad one is counted, the
/// good one alerts, `status` exits 1, coverage reports it. A reload that
/// refuses the directory keeps the loaded set.
fn sigma_bad_rule_skipped_and_counted(ctx: &Ctx) -> Result<()> {
    install_rules(&[("marker.yml", &marker_rule()), ("broken.yml", "title: [\n")])?;
    let d = begin(ctx, &sigma_cfg(""), None)?;
    let s = wait_status_where(ctx, "sigma rules_failed == 1", |s| {
        sigma(s)["rules_failed"] == 1
    })?;
    ensure!(sigma(&s)["rules_loaded"] == 1, "rules_loaded {}", sigma(&s));
    agent_runs_marker(ctx).context("the good rule after a bad one")?;

    let out = ctx.trueroot_cli(&["status", "--config", CONFIG_PATH]);
    let text = String::from_utf8_lossy(&out.stdout);
    ensure!(
        out.status.code() == Some(1),
        "trueroot status exited {}, want 1:\n{text}",
        out.status
    );
    ctx.wait_event(
        |e| {
            is_coverage(e)
                && coverage(e)
                    .and_then(|c| c.detection.as_ref())
                    .is_some_and(|d| d.rules_failed == 1)
        },
        WITHIN,
    )
    .context("no coverage event with detection.rules_failed == 1")?;

    fs::set_permissions(SIGMA_DIR, fs::Permissions::from_mode(0o775))?;
    let pid = i32::try_from(d.pid())?;
    // SAFETY: plain kill(2) on our own child.
    ensure!(
        unsafe { libc::kill(pid, libc::SIGHUP) } == 0,
        "SIGHUP failed"
    );
    let s = wait_status_where(ctx, "sigma load_error set", |s| {
        !sigma(s)["load_error"].is_null()
    })?;
    println!("after a refused reload: {}", sigma(&s));
    ensure!(
        sigma(&s)["rules_loaded"] == 1,
        "the refused reload dropped the loaded set: {}",
        sigma(&s)
    );
    let before = ctx.events_matching(is_sigma).len();
    let e = agent_runs_marker(ctx).context("the kept rule after a refused reload")?;
    ensure!(
        ctx.events_matching(is_sigma).len() > before,
        "no new sigma_match after the reload ({})",
        show(&e)
    );
    finish(d)
}

/// Every evaluation slowed to 50 ms: a 5000-exec storm overflows the
/// detection queue. The misses are counted and coverage reads degraded,
/// while the ECS feed and the store keep every exec.
fn sigma_overload_counts_unevaluated(ctx: &Ctx) -> Result<()> {
    const N: u32 = 5000;
    install_rules(&[("marker.yml", &marker_rule())])?;
    let d = begin_with(ctx, &sigma_cfg(""), None, &["--test-sigma-delay-ms", "50"])?;
    wait_status_where(ctx, "sigma rules_loaded == 1", |s| {
        sigma(s)["rules_loaded"] == 1
    })?;
    storm(N)?;
    let s = wait_status_where(ctx, "sigma dropped_input > 0", |s| {
        sigma(s)["dropped_input"].as_u64() > Some(0)
    })?;
    println!("after {N} execs: sigma {}", sigma(&s));
    let e = ctx
        .wait_event(
            |e| {
                is_coverage(e)
                    && coverage(e)
                        .and_then(|c| c.detection.as_ref())
                        .is_some_and(|d| d.unevaluated > 0)
            },
            WITHIN,
        )
        .context("no coverage event with detection.unevaluated > 0")?;
    let c = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        c.status == CoverageStatus::Degraded,
        "unevaluated events must read degraded, got {}",
        c.status.as_str()
    );

    // The ECS feed (limits open) is the reference: every storm exec is in
    // it, and a sample is in the store.
    let deadline = Instant::now() + WITHIN;
    let execs = loop {
        let execs = ctx.events_matching(|e| exe_is(e, STORM));
        if execs.len() >= N as usize || Instant::now() >= deadline {
            break execs;
        }
        sleep(Duration::from_millis(200));
    };
    let s = ctx.status_json()?;
    ensure!(
        execs.len() == N as usize,
        "{} of {N} storm execs in the ECS feed; ecs {} kernel drops {}",
        execs.len(),
        s["pipeline"]["ecs"],
        s["kernel_drops"]
    );
    store_whole(ctx)?;
    for i in [0, execs.len() / 2, execs.len() - 1] {
        explain(ctx, &execs[i].event.id.to_string())
            .with_context(|| format!("storm exec {i} not in the store"))?;
    }
    finish(d)
}

/// The forward feed at 1 KiB/s (burst: the 64 KiB floor) during an exec
/// storm and 600 canary alerts: it carries no exec or exit line, carries
/// coverage, drops alert lines over its rate and counts them; coverage
/// reads degraded; the store has every alert.
fn forward_feed_alerts_only_bounded(ctx: &Ctx) -> Result<()> {
    const ALERTS: u32 = 600;
    install_rules(&[])?;
    remove_dir(FORWARD_DIR)?;
    let cfg = format!(
        "forward_dir = \"{FORWARD_DIR}\"\nforward_rate_bytes_per_s = 1024\n\
         coverage_interval_s = 3600\n{ECS_OPEN}"
    );
    let d = begin(ctx, &cfg, None)?;
    storm(500)?;
    let script = format!(
        "i=0; while [ $i -lt {ALERTS} ]; do cat {CANARY} >/dev/null || exit 1; i=$((i+1)); done; exit 0"
    );
    let st = command(&[AGENT, "-c", &script])
        .status()
        .context("running lt-agent")?;
    ensure!(st.success(), "lt-agent's canary loop exited {st}");
    storm(500)?;

    let s = wait_status_where(ctx, "forward dropped_rate > 0", |s| {
        s["pipeline"]["forward"]["dropped_rate"].as_u64() > Some(0)
    })?;
    println!("forward {}", s["pipeline"]["forward"]);
    let e = ctx
        .wait_event(
            |e| is_coverage(e) && coverage(e).is_some_and(|c| c.userspace_drops.alerts > 0),
            WITHIN,
        )
        .context("no coverage event with userspace_drops.alerts > 0")?;
    let c = coverage(&e).context("coverage event without coverage data")?;
    ensure!(
        c.status == CoverageStatus::Degraded,
        "forward drops must read degraded, got {}",
        c.status.as_str()
    );

    let mut actions: Vec<String> = Vec::new();
    for entry in fs::read_dir(FORWARD_DIR).with_context(|| format!("listing {FORWARD_DIR}"))? {
        let p = entry?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        if !(name.starts_with("events-") && name.ends_with(".jsonl")) {
            continue;
        }
        let text = fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line)
                .with_context(|| format!("parsing a line of {}", p.display()))?;
            for (object, key) in [("host", "name"), ("host", "id"), ("agent", "version")] {
                ensure!(
                    v[object][key].as_str().is_some_and(|s| !s.is_empty()),
                    "a forward line has no {object}.{key}: {line}"
                );
            }
            actions.push(v["event"]["action"].as_str().unwrap_or("?").to_owned());
        }
    }
    let count = |a: &str| actions.iter().filter(|x| *x == a).count();
    println!(
        "forward lines: {} ({} policy_match, {} coverage)",
        actions.len(),
        count("policy_match"),
        count("coverage")
    );
    ensure!(
        count("exec") == 0 && count("exit") == 0,
        "the forward feed has {} exec and {} exit lines",
        count("exec"),
        count("exit")
    );
    ensure!(
        count("coverage") >= 1,
        "no coverage line in the forward feed"
    );
    ensure!(
        count("policy_match") < ALERTS as usize,
        "every alert reached the forward feed: the rate limit never bit"
    );

    // Alerts bypass the ECS limit and the store keeps them all.
    let deadline = Instant::now() + WITHIN;
    let alerts = loop {
        let a = ctx.events_matching(|e| {
            e.event.action == "policy_match"
                && e.file.as_ref().is_some_and(|f| f.path == CANARY)
                && rule_id(e) == Some("audit.canary")
        });
        if a.len() >= ALERTS as usize || Instant::now() >= deadline {
            break a;
        }
        sleep(Duration::from_millis(200));
    };
    ensure!(
        alerts.len() == ALERTS as usize,
        "{} of {ALERTS} canary alerts in the ECS feed; kernel drops {}",
        alerts.len(),
        ctx.status_json()?["kernel_drops"]
    );
    store_whole(ctx)?;
    for i in [0, alerts.len() - 1] {
        explain(ctx, &alerts[i].event.id.to_string())
            .with_context(|| format!("canary alert {i} not in the store"))?;
    }
    finish(d)
}
