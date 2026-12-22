//! `trueroot bundle` as root against a real sensor: with the daemon running,
//! and again after SIGKILL, when it is needed most.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read as _;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use serde_json::Value;

use super::Scenario;
use super::lineage::{AGENT, EV, command, exec_by_pid};
use super::policy::{agent_opens_canary, begin, end, remove_dir};
use crate::ctx::{CONFIG_PATH, Ctx};

pub const SCENARIOS: &[Scenario] = &[Scenario {
    name: "bundle_daemon_running_then_killed",
    distros: &[],
    run: bundle_daemon_running_then_killed,
}];

const WORK: &str = "/var/tmp/trueroot-bundle";
/// Not a token of any service.
const PLANT: &str = "Zq9-planted.Value_77";

/// The archive's files by name below its directory. Not every guest has
/// `tar`; `trueroot`'s own tests read a bundle with it.
fn members(gz: &str) -> Result<BTreeMap<String, String>> {
    let mut tar = Vec::new();
    GzDecoder::new(File::open(gz)?).read_to_end(&mut tar)?;
    let field = |h: &[u8]| -> Result<String> {
        let end = h.iter().position(|b| *b == 0).unwrap_or(h.len());
        Ok(std::str::from_utf8(&h[..end])?.to_owned())
    };
    let mut files = BTreeMap::new();
    let mut rest = &tar[..];
    while let Some((h, body)) = rest.split_first_chunk::<512>() {
        if h[0] == 0 {
            break;
        }
        let name = field(&h[..100])?;
        let size = usize::from_str_radix(&field(&h[124..136])?, 8)?;
        let data = body.get(..size).with_context(|| format!("{name} is cut"))?;
        let name = name
            .strip_prefix("trueroot-bundle/")
            .with_context(|| format!("{name:?} is outside the directory"))?;
        files.insert(name.to_owned(), String::from_utf8(data.to_vec())?);
        rest = body.get(size.next_multiple_of(512)..).unwrap_or_default();
    }
    Ok(files)
}

/// Whether the event `id` is among the rows of `alerts.jsonl`. The store
/// keeps what earlier scenarios matched, so any other alert proves nothing.
fn holds_alert(rows: &[Value], id: &str) -> bool {
    rows.iter().any(|a| a["event"]["id"] == id)
}

/// Makes a bundle, checks what holds with and without a daemon, and returns
/// its `status.json`. `agent` is a live tagged process with [`PLANT`] in
/// its arguments and environment; `port` a listener of this process; `alert`
/// the id of an event in the store.
fn bundle(ctx: &Ctx, name: &str, agent: u32, port: u16, alert: &str) -> Result<Value> {
    let gz = format!("{WORK}/{name}.tar.gz");
    let out = ctx
        .trueroot_cli_within(
            &[
                "bundle",
                "--output",
                &gz,
                "--since",
                "1h",
                "--config",
                CONFIG_PATH,
            ],
            Duration::from_secs(60),
        )
        .context("bundle did not finish in 60 s")?;
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // 1 is a section that failed; which ones may is checked below.
    ensure!(
        matches!(out.status.code(), Some(0 | 1)),
        "bundle: {:?}: {shown}",
        out.status
    );
    let mode = fs::metadata(&gz)?.permissions().mode() & 0o7777;
    ensure!(mode == 0o600, "mode {mode:o}");

    let files = members(&gz)?;
    for (f, text) in &files {
        ensure!(!text.contains("planted"), "{f} holds the planted secret");
    }
    let text = |f: &str| {
        files
            .get(f)
            .with_context(|| format!("no {f} in the bundle"))
    };
    let json = |f: &str| -> Result<Value> {
        serde_json::from_str(text(f)?).with_context(|| format!("parsing {f}"))
    };
    let rows = |f: &str| -> Result<Vec<Value>> {
        text(f)?
            .lines()
            .map(|l| serde_json::from_str(l).with_context(|| format!("parsing {f}: {l}")))
            .collect()
    };

    let manifest = json("manifest.json")?;
    for s in manifest["sections"].as_array().context("no sections")? {
        // Earlier scenarios may leave more alerts than the section holds: it
        // keeps the newest, so ours is still looked for below.
        let full = s["name"] == "alerts"
            && s["status"] == "incomplete"
            && s["truncated"] == true
            && s["error"].is_null()
            && s["notes"].as_array().is_some_and(Vec::is_empty);
        // The daemon under test is not a systemd unit, so what journalctl
        // says about its unit is the guest's business.
        ensure!(
            s["status"] == "ok" || s["name"] == "journal" || full,
            "{s}: {shown}"
        );
    }
    let processes = rows("processes.jsonl")?;
    let p = processes
        .iter()
        .find(|p| p["pid"] == agent)
        .context("the agent is not listed")?;
    ensure!(p["lineage"]["tags"][0] == "AGENT", "no AGENT tag: {p}");
    ensure!(
        p["args"].to_string().contains("[REDACTED]"),
        "the argument was not read: {p}"
    );
    let sockets = rows("sockets.jsonl")?;
    let local = format!("127.0.0.1:{port}");
    let s = sockets
        .iter()
        .find(|s| s["local"] == local.as_str() && s["state"] == "listen")
        .context("our listener is not listed")?;
    ensure!(s["owners"][0]["pid"] == std::process::id(), "owner: {s}");
    let bpf = json("bpf.json")?;
    ensure!(
        bpf["pins"]["maps"]
            .as_array()
            .is_some_and(|m| m.iter().any(|n| n == "TASK_LINEAGE"))
            && bpf["programs"].as_array().is_some_and(|p| !p.is_empty()),
        "pins or programs missing: {bpf}"
    );
    ensure!(
        holds_alert(&rows("alerts.jsonl")?, alert),
        "the canary alert {alert} is not in alerts.jsonl"
    );
    json("status.json")
}

fn bundle_daemon_running_then_killed(ctx: &Ctx) -> Result<()> {
    let mut d = begin(ctx, "", None)?;
    remove_dir(WORK)?;
    fs::create_dir(WORK)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let mut agent = command(&[AGENT, "-c", "read -r _; exit 0", "sh", "--password", PLANT])
        .env("BUNDLE_TEST_ENV", PLANT)
        .stdin(Stdio::piped())
        .spawn()
        .context("spawning the agent")?;
    exec_by_pid(ctx, agent.id(), "lt-agent")?;
    let alert = agent_opens_canary(ctx)?.event.id.to_string();
    // The store is written after the ECS file.
    let deadline = Instant::now() + EV;
    for args in [vec!["explain", &alert], vec!["coverage"]] {
        let args = [&args[..], &["--config", CONFIG_PATH]].concat();
        while !ctx.trueroot_cli(&args).status.success() {
            ensure!(Instant::now() < deadline, "{args:?} still finds nothing");
            sleep(Duration::from_millis(200));
        }
    }

    let st = bundle(ctx, "running", agent.id(), port, &alert)?;
    ensure!(
        st["running"] == true && st["status"]["pid"] == d.pid(),
        "with the daemon up: {st}"
    );
    d.sigkill();
    let st = bundle(ctx, "killed", agent.id(), port, &alert)?;
    ensure!(
        st["running"] == false && st["last_status"]["pid"] == d.pid(),
        "with the daemon dead: {st}"
    );

    drop(agent.stdin.take());
    agent.wait()?;
    remove_dir(WORK)?;
    end(d)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::holds_alert;

    #[test]
    fn only_the_alert_itself_counts() {
        let row = |id: &str| json!({"event": {"id": id, "action": "policy_match"}});
        let (ours, other) = (
            "01a20d6d-0000-7000-8000-000000000001",
            "01a20d6d-0000-7000-8000-000000000002",
        );
        assert!(!holds_alert(&[row(other)], ours));
        assert!(holds_alert(&[row(other), row(ours)], ours));
    }
}
