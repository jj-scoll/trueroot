//! From this build back to the release before it, and up again, over what each
//! of them left in `state_dir`: docs/usage.md, "Go back to the previous
//! version", says that nothing has to be undone. By name only
//! (`super::BY_NAME_ONLY`): both need `TRUEROOT_VMTEST_PREV_BIN`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use jiff::Timestamp;
use trueroot::clock::FakeClock;
use trueroot::store::{Store, StoreConfig};
use trueroot_events::{Event, EventId};

use super::Scenario;
use super::av::{self, is_av};
use super::coverage::{coverage, is_coverage};
use super::failure::exec_true;
use super::fim;
use super::lineage::EV;
use super::loader::{
    BOOT_ASSESS_PATH, earlier_release, fresh, remove_file_if_present, start_ready,
};
use crate::ctx::{CONFIG_PATH, Ctx, DaemonGuard};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "data_over_rollback",
        distros: &[],
        run: data_over_rollback,
    },
    Scenario {
        name: "store_limit_over_rollback",
        distros: &[],
        run: store_limit_over_rollback,
    },
];

const STORE: &str = "/var/lib/trueroot/store";
const SOON: Duration = Duration::from_secs(30);

fn remove_dir(dir: &str) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {dir}"))
        }
        _ => Ok(()),
    }
}

fn stop(mut d: DaemonGuard) -> Result<()> {
    let status = d.sigterm_and_wait(Duration::from_secs(20))?;
    ensure!(status.success(), "the daemon exited {status} on SIGTERM");
    Ok(())
}

/// Until the scanner runs and the start scan of the watched files is over.
fn up(ctx: &Ctx, cfg: &str) -> Result<DaemonGuard> {
    // The starts would count as boots that never confirmed.
    remove_file_if_present(Path::new(BOOT_ASSESS_PATH))?;
    let (d, _) = fim::start(ctx, cfg)?;
    av::wait_scanning(ctx, d.pid())?;
    Ok(d)
}

/// `trueroot <args>`, which must exit 0.
fn cli(ctx: &Ctx, args: &[&str]) -> Result<String> {
    let out = ctx.trueroot_cli(&[args, &["--config", CONFIG_PATH]].concat());
    ensure!(
        out.status.success(),
        "trueroot {args:?} exited {}: {}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// What `trueroot quarantine list` has: the path and the id of each item.
fn items(ctx: &Ctx) -> Result<BTreeMap<PathBuf, String>> {
    let list = cli(ctx, &["quarantine", "list"])?;
    let item = |l: &str| {
        let mut f = l.split("  ");
        let id = f.next()?.to_owned();
        Some((PathBuf::from(f.next()?), id))
    };
    list.lines()
        .map(|l| item(l).with_context(|| format!("not an item: {l}")))
        .collect()
}

/// One id of each kind of event in the log, and that of the report of a crash.
fn one_of_each(ctx: &Ctx) -> BTreeMap<String, String> {
    let name = |e: &Event| match after_crash(e) {
        true => "coverage after a crash".to_owned(),
        false => e.event.action.clone(),
    };
    let all = ctx.events_matching(|_| true);
    all.iter()
        .map(|e| (name(e), e.event.id.to_string()))
        .collect()
}

fn after_crash(e: &Event) -> bool {
    is_coverage(e) && coverage(e).is_some_and(|c| c.after_crash)
}

/// `reader` explains each of `events` as `writer`, whose store it is, does.
fn explains(reader: &Ctx, writer: &Ctx, events: &BTreeMap<String, String>) -> Result<()> {
    for (kind, id) in events {
        let want = cli(writer, &["explain", id])?;
        let got = cli(reader, &["explain", id]).with_context(|| kind.clone())?;
        ensure!(got == want, "{kind} {id}, want:\n{want}\ngot:\n{got}");
    }
    println!("read: {:?}", events.keys().collect::<Vec<_>>());
    Ok(())
}

/// `trueroot plan` could read every record in its window. Returns its
/// `evidence`. The exit code says whether that is complete, which it is not
/// here: the daemon was down in between.
fn plan_reads_all(ctx: &Ctx) -> Result<serde_json::Value> {
    let args = ["plan", "--since", "1h", "--json", "--config", CONFIG_PATH];
    let out = ctx.trueroot_cli(&args);
    let mut v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .with_context(|| format!("plan: {}", String::from_utf8_lossy(&out.stderr)))?;
    println!("plan: exit {}, scan {}", out.status, v["scan"]);
    println!("plan: incomplete: {}", v["incomplete"]);
    ensure!(
        v["scan"]["unparsed"] == 0,
        "plan skipped records: {}",
        v["scan"]
    );
    Ok(v["evidence"].take())
}

/// The start scan found that `path` had changed while no daemon ran, and
/// nothing else: no other file, and no baseline made anew.
fn one_finding(ctx: &Ctx, path: &str) -> Result<()> {
    ctx.wait_event(fim::finding_on(path), SOON)
        .with_context(|| format!("no finding for {path}"))?;
    sleep(fim::quiet_window(fim::SETTLE_MS));
    let all = ctx.events_matching(fim::ours);
    ensure!(
        all.len() == 1,
        "want the change of {path} only: {:?}",
        all.iter().map(super::lineage::show).collect::<Vec<_>>()
    );
    cli(ctx, &["fim", "verify-baseline"])?;
    Ok(())
}

/// A file that the imported rule matches, for the sweep of the next start.
fn marked(name: &str) -> Result<PathBuf> {
    let path = Path::new(av::DIR).join("watch").join(name);
    fs::write(&path, av::MARKER).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

fn wait_taken(ctx: &Ctx, path: &Path) -> Result<()> {
    ctx.wait_event(|e| is_av(e, "av_quarantine", path), SOON)
        .with_context(|| format!("no av_quarantine for {}", path.display()))?;
    ensure!(!path.exists(), "{} is still there", path.display());
    Ok(())
}

/// Events, quarantine, rules and the file integrity baseline: what this build
/// left is read by the earlier release, and what that one left by this build.
///
/// One thing gets lost: a crash of this build that only the earlier release
/// starts after. That one says nothing, and its stop removes the mark.
fn data_over_rollback(ctx: &Ctx) -> Result<()> {
    let (prev, earlier, this) = earlier_release(ctx)?;
    println!("from {this} back to {earlier}, and up again");
    remove_dir(STORE)?;
    fim::clean()?;
    let [a, b] = ["a", "b"].map(|n| fim::put(&format!("etc/{n}"), b"one\n"));
    let (a, b) = (a?, b?);
    fim::put("etc/unchanged", b"one\n")?;
    fs::create_dir_all(fim::FIM_DIR)?;
    fs::write(format!("{}/active.toml", fim::FIM_DIR), fim::watch_toml())?;
    let cfg = av::av_prepare(ctx, "av_mode = \"enforce\"\nenforce_enabled = true\n")?;
    let cfg = fim::settle_cfg(&cfg);

    let by_this = marked("by-this-build")?;
    let d = up(ctx, &cfg)?;
    wait_taken(ctx, &by_this)?;
    stop(d)?;
    let mut events = one_of_each(ctx);
    up(ctx, &cfg)?.sigkill();
    let d = up(ctx, &cfg)?;
    ctx.wait_event(after_crash, SOON)
        .context("this build does not say that it was killed")?;
    exec_true(20)?;
    stop(d)?;
    events.append(&mut one_of_each(ctx));
    // With no daemon, so that the earlier release finds these events too.
    let by_hand = ["kept", "restored", "purged"].map(|n| Path::new(av::DIR).join(n));
    for path in &by_hand {
        fs::write(path, path.to_str().context("path")?)?;
        av::quarantine_add(ctx, path.to_str().context("path")?);
        ensure!(!path.exists(), "{} is still there", path.display());
    }
    let [kept, restored, purged] = &by_hand;
    let stored = items(ctx)?;
    ensure!(stored.len() == 4, "want 4 items: {stored:?}");

    fs::write(&a, "two\n")?;
    let by_earlier = marked("by-the-earlier-release")?;
    let d = up(&prev, &cfg)?;
    one_finding(&prev, &a)?;
    explains(&prev, ctx, &events)?;
    cli(&prev, &["coverage"])?;
    plan_reads_all(&prev)?;
    wait_taken(&prev, &by_earlier).context("with the rules that this build imported")?;
    for path in &by_hand {
        prev.wait_event(|e| is_av(e, "av_quarantine", path), SOON)
            .with_context(|| format!("the event about {}", path.display()))?;
    }
    let mut now = items(&prev)?;
    let new = now.remove(&by_earlier).context("its own item")?;
    ensure!(now == stored, "want {stored:?}, got {now:?}");
    cli(&prev, &["quarantine", "restore", &stored[restored]])?;
    ensure!(
        fs::read(restored)? == restored.to_str().context("path")?.as_bytes(),
        "{} has another content",
        restored.display()
    );
    cli(&prev, &["quarantine", "purge", &stored[purged]])?;
    exec_true(20)?;
    stop(d)?;
    let events = one_of_each(&prev);

    fs::write(&b, "two\n")?;
    let mut d = up(ctx, &cfg)?;
    one_finding(ctx, &b)?;
    explains(ctx, &prev, &events)?;
    let evidence = plan_reads_all(ctx)?;
    ensure!(
        evidence["after_crash_reports"] == 1,
        "its own report of the crash is lost: {evidence}"
    );
    ensure!(
        ctx.events_matching(after_crash).is_empty(),
        "the earlier release stopped in order, and this build says it did not"
    );
    // What was restored stays in the quarantine until it is purged.
    let want: BTreeMap<_, _> = [&by_this, kept, restored]
        .map(|p| (p.clone(), stored[p].clone()))
        .into_iter()
        .chain([(by_earlier.clone(), new.clone())])
        .collect();
    let now = items(ctx)?;
    ensure!(now == want, "want {want:?}, got {now:?}");
    let to = format!("{}/to", av::DIR);
    fs::create_dir_all(&to)?;
    cli(
        ctx,
        &["quarantine", "restore", &new, "--to", &to, "--force"],
    )?;
    ensure!(
        fs::read(Path::new(&to).join("by-the-earlier-release"))? == av::MARKER,
        "what the earlier release put away came back with another content"
    );

    d.sigkill();
    stop(up(&prev, &cfg)?)?;
    let d = up(ctx, &cfg)?;
    ctx.wait_event(is_coverage, SOON)?;
    ensure!(
        ctx.events_matching(after_crash).is_empty(),
        "the crash before the earlier release ran is said after all: correct docs/usage.md"
    );
    stop(d)?;
    fim::clean()
}

const MIB: u64 = 1 << 20;
const LIMIT: u64 = 64 * MIB;

/// The day file of `days_ago`.
fn day_file(now: Timestamp, days_ago: u64) -> PathBuf {
    let at = now - Duration::from_secs(86_400 * days_ago);
    let day = at.strftime("%Y-%m-%d");
    Path::new(STORE).join(format!("events-{day}.db"))
}

/// A store with `mib` MiB or a few more for each day, today last, of copies of
/// `exec`.
fn fill(now: Timestamp, mib: &[u64], exec: &Event) -> Result<()> {
    remove_dir(STORE)?;
    for (days_ago, &mib) in mib.iter().rev().enumerate().rev() {
        let at = now - Duration::from_secs(86_400 * days_ago as u64);
        let store = Store::open(
            StoreConfig {
                dir: STORE.into(),
                retention_days: 30,
                max_bytes: u64::MAX,
            },
            Arc::new(FakeClock::new(at)),
        )?;
        let file = day_file(now, days_ago as u64);
        let mut e = exec.clone();
        e.timestamp = at;
        let args = &mut e.process.as_mut().context("an exec has a process")?.args;
        *args = vec!["x".repeat(16 << 10)];
        while fs::metadata(&file).map_or(0, |m| m.len()) < mib * MIB {
            for _ in 0..64 {
                e.event.id = EventId::new_at(at);
                store.handle().submit(e.clone());
            }
            store.flush();
        }
    }
    Ok(())
}

/// Starts `ctx` on a new store of `days` MiB and waits until `store` in the
/// status is as `done` has it. Which of the days are there then?
fn days_left(
    ctx: &Ctx,
    days: &[u64],
    exec: &Event,
    done: impl Fn(&serde_json::Value) -> bool,
) -> Result<Vec<bool>> {
    let now = Timestamp::now();
    fill(now, days, exec)?;
    remove_file_if_present(Path::new(BOOT_ASSESS_PATH))?;
    let begin = Instant::now();
    let d = ctx.start_daemon(&format!("store_max_bytes = {LIMIT}\n"));
    ctx.wait_status(d.pid(), super::loader::READY)?;
    exec_true(20)?;
    let store = loop {
        let store = ctx.status_json()?["store"].take();
        if done(&store) {
            break store;
        }
        if begin.elapsed() > super::loader::READY {
            bail!("the store did not get there: {store}");
        }
        sleep(Duration::from_millis(100));
    };
    let left: Vec<bool> = (0..days.len() as u64)
        .rev()
        .map(|n| day_file(now, n).exists())
        .collect();
    println!(
        "{days:?} MiB, limit {} MiB: {left:?} left {:?} after the start; {store}",
        LIMIT / MIB,
        begin.elapsed()
    );
    stop(d)?;
    Ok(left)
}

/// When today's file alone is over the limit, this build keeps the older days
/// that fit without it, and the earlier release (0.1.0-rc.5) deletes them as
/// soon as it runs. When it is all days together, both delete the oldest.
fn store_limit_over_rollback(ctx: &Ctx) -> Result<()> {
    let (prev, earlier, this) = earlier_release(ctx)?;
    println!("{this} and {earlier}");
    fresh()?;
    remove_dir(STORE)?;
    let (d, _) = start_ready(ctx, "", &[])?;
    exec_true(5)?;
    let exec = ctx.wait_event(|e| e.event.action == "exec" && e.process.is_some(), EV)?;
    stop(d)?;

    let full = |s: &serde_json::Value| s["degraded"] == true;
    let today_alone = [4, 4, 70];
    let left = days_left(ctx, &today_alone, &exec, full)?;
    ensure!(left == [true, true, true], "this build deleted a day");
    let left = days_left(&prev, &today_alone, &exec, full)?;
    ensure!(left == [false, false, true], "{earlier} kept an older day");
    for (ctx, who) in [(ctx, "this build"), (&prev, "the earlier release")] {
        let left = days_left(ctx, &[24, 24, 16], &exec, |s| s["days_deleted"] == 1)?;
        ensure!(
            left == [false, true, true],
            "{who}: not the oldest day only"
        );
    }
    remove_dir(STORE)?;
    fresh()
}
