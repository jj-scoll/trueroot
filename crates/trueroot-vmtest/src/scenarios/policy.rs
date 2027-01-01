//! Task 13: the `file_open` policy walk, the A/B map swap and
//! `trueroot policy apply`, end to end.
//!
//! Every scenario starts and ends with an empty `state_dir/policy`, so a
//! scenario's `active.toml` never leaks into the next one (the daemon loads
//! `active.toml` at start). Openers get their tags from the lineage test
//! catalogue plus `lt-pmsh` (a `/bin/sh` copy tagged PKG_MANAGER).

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use aya::maps::{Map, MapData, PerCpuArray};
use jiff::Timestamp;
use trueroot::{clock, config::Config, store::StoreReader};
use trueroot_common::{InodeKey, drop_idx, fsid, maps, tags};
use trueroot_events::{Effective, Event, Mode, ObjectState, Tag};
use trueroot_policy::Decision;

use super::coverage::{coverage, fork_and_exit, is_coverage};
use super::lineage::{
    AGENT, CATALOGUE, EV, LT_NPM, command, copy_exe, entity, exec_by_pid, in_chain,
    install_fixtures, show, spawn_gated, tags as lineage_tags,
};
use super::loader::{
    HEARTBEAT_TIMEOUT_S, READY, fresh, heartbeat_cfg, pinned_u64_array, print_log, start_ready,
};
use super::prevention::LT_HEAD;
use super::{Scenario, T2_LEGS};
use crate::ctx::{CONFIG_PATH, Ctx, DaemonGuard, PIN_ROOT, in_time, with_window};

pub const SCENARIOS: &[Scenario] = &[
    s("trivial_audit_rule_fires", &[], trivial_audit_rule_fires),
    s("untagged_open_no_event", &[], untagged_open_no_event),
    s(
        "corrupt_policy_keeps_old_maps",
        &[],
        corrupt_policy_keeps_old_maps,
    ),
    s(
        "policy_loads_past_map_capacity",
        T2_LEGS,
        policy_loads_past_map_capacity,
    ),
    s(
        "first_policy_load_that_hangs_is_in_the_log",
        &[],
        first_policy_load_that_hangs_is_in_the_log,
    ),
    s(
        "links_of_others_change_no_class",
        T2_LEGS,
        links_of_others_change_no_class,
    ),
    s(
        "names_that_are_not_utf8_blind_nothing",
        &[],
        names_that_are_not_utf8_blind_nothing,
    ),
    s("explain_end_to_end", &[], explain_end_to_end),
    s(
        "daemon_has_no_inet_sockets",
        &[],
        daemon_has_no_inet_sockets,
    ),
    s("policy_swap_no_gap", T2_LEGS, policy_swap_no_gap),
    s(
        "kernel_matches_userspace_evaluator",
        T2_LEGS,
        kernel_matches_userspace_evaluator,
    ),
    s(
        "k1_denials_continue_after_sigkill",
        T2_LEGS,
        k1_denials_continue_after_sigkill,
    ),
    s(
        "denials_continue_during_slow_start",
        T2_LEGS,
        denials_continue_during_slow_start,
    ),
    s(
        "denials_continue_during_slow_core_load",
        T2_LEGS,
        denials_continue_during_slow_core_load,
    ),
    s(
        "denials_continue_during_slow_stop",
        T2_LEGS,
        denials_continue_during_slow_stop,
    ),
    s(
        "stop_while_the_decoder_hangs",
        T2_LEGS,
        stop_while_the_decoder_hangs,
    ),
    s(
        "plan_predicts_enforced_denials",
        T2_LEGS,
        plan_predicts_enforced_denials,
    ),
    s(
        "plan_names_a_file_renamed_into_a_class",
        T2_LEGS,
        plan_names_a_file_renamed_into_a_class,
    ),
    s(
        "policy_alert_survives_full_ring_tags_kept",
        &[],
        policy_alert_survives_full_ring_tags_kept,
    ),
    s(
        "policy_deny_holds_in_full_ring",
        T2_LEGS,
        policy_deny_holds_in_full_ring,
    ),
    s("alert_overflow_is_counted", &[], alert_overflow_is_counted),
    s(
        "policy_alert_survives_full_queue",
        &[],
        policy_alert_survives_full_queue,
    ),
    s(
        "alerts_past_the_queue_room_are_counted",
        &[],
        alerts_past_the_queue_room_are_counted,
    ),
];

const fn s(
    name: &'static str,
    distros: &'static [&'static str],
    run: fn(&Ctx) -> Result<()>,
) -> Scenario {
    Scenario { name, distros, run }
}

/// The shipped policy's object; the daemon creates it.
const CANARY: &str = "/var/lib/trueroot/canary";
pub(super) const POLICY_DIR: &str = "/var/lib/trueroot/policy";
const WORK: &str = "/var/tmp/trueroot-policy";
/// On the `/run/lt-pm` tmpfs: the catalogue refuses PKG_MANAGER for an exe
/// on btrfs (Fedora's root), whose inode keys are not unique.
pub(super) const LT_PMSH: &str = "/run/lt-pm/lt-pmsh";
/// Opens the canary in a child `cat` (the trailing `exit` keeps the shell
/// from exec'ing cat in place, so the opener is a descendant).
const CAT_CANARY: &str = "cat /var/lib/trueroot/canary >/dev/null; exit $?";

const CANARY_CLASS: &str = r#"version = 1

[[object_class]]
id = "trueroot-canary"
hook = "file_open"
paths = ["/var/lib/trueroot/canary"]
"#;

pub(super) fn catalogue() -> String {
    format!(
        "{CATALOGUE}\n[[entry]]\nid = \"lt-pmsh\"\ntags = [\"PKG_MANAGER\"]\nexe = [\"lt-pmsh\"]\n"
    )
}

pub(super) fn remove_dir(dir: &str) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {dir}"))
        }
        _ => Ok(()),
    }
}

pub(super) fn write(path: &str, body: &str) -> Result<()> {
    if let Some(dir) = Path::new(path).parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    fs::write(path, body).with_context(|| format!("writing {path}"))
}

/// Clean slate, fixtures, catalogue, `active` as `active.toml` if given,
/// and a daemon that has beaten once with no policy error.
pub(super) fn begin(ctx: &Ctx, cfg: &str, active: Option<&str>) -> Result<DaemonGuard> {
    begin_with(ctx, cfg, active, &[])
}

/// [`begin`], with extra daemon arguments.
pub(super) fn begin_with(
    ctx: &Ctx,
    cfg: &str,
    active: Option<&str>,
    args: &[&str],
) -> Result<DaemonGuard> {
    begin_logged(ctx, cfg, active, args, None)
}

/// [`begin_with`], with the daemon's log in the file `log` if given.
fn begin_logged(
    ctx: &Ctx,
    cfg: &str,
    active: Option<&str>,
    args: &[&str],
    log: Option<&Path>,
) -> Result<DaemonGuard> {
    fresh()?;
    remove_dir(POLICY_DIR)?;
    remove_dir(WORK)?;
    install_fixtures()?;
    copy_exe("/bin/sh", LT_PMSH, 0o755)?;
    ctx.install_test_catalogue(&catalogue());
    if let Some(src) = active {
        write(&format!("{POLICY_DIR}/active.toml"), src)?;
    }
    let d = match log {
        Some(log) => ctx.start_daemon_logged(cfg, args, log),
        None => ctx.start_daemon_with(cfg, args),
    };
    let status = ctx.wait_status(d.pid(), READY)?;
    ensure!(
        status["policy"]["last_error"].is_null()
            && status["policy"]["generation"].as_u64() > Some(0),
        "policy not loaded at start: {}",
        status["policy"]
    );
    Ok(d)
}

pub(super) fn end(d: DaemonGuard) -> Result<()> {
    drop(d);
    remove_dir(POLICY_DIR)?;
    remove_dir(WORK)?;
    fresh()
}

/// Runs `shell -c script` to completion: (pid, exit code, stderr).
pub(super) fn sh_in(shell: &str, script: &str) -> Result<(u32, i32, String)> {
    let child = command(&[shell, "-c", script])
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {shell} -c {script:?}"))?;
    let pid = child.id();
    let out = child.wait_with_output()?;
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    Ok((pid, out.status.code().unwrap_or(-1), err))
}

pub(super) fn is_policy(e: &Event) -> bool {
    e.event.action == "policy_match"
}

pub(super) fn file_path(e: &Event) -> Option<&str> {
    e.file.as_ref().map(|f| f.path.as_str())
}

pub(super) fn rule_id(e: &Event) -> Option<&str> {
    e.rule.as_ref().map(|r| r.id.as_str())
}

fn generation(e: &Event) -> Option<u64> {
    e.lineage.as_ref()?.policy_generation
}

fn mode(e: &Event) -> Option<Mode> {
    e.lineage.as_ref()?.mode
}

pub(super) fn effective(e: &Event) -> Option<Effective> {
    e.lineage.as_ref()?.effective
}

/// `lt-agent` opens the canary through a child `cat`; returns the policy
/// event whose chain holds that `lt-agent`.
pub(super) fn agent_opens_canary(ctx: &Ctx) -> Result<Event> {
    let (pid, code, err) = sh_in(AGENT, CAT_CANARY)?;
    ensure!(code == 0, "cat of the canary exited {code}: {err}");
    let root = entity(&exec_by_pid(ctx, pid, "lt-agent")?)?;
    ctx.wait_event(
        |e| is_policy(e) && file_path(e) == Some(CANARY) && in_chain(e, &root),
        EV,
    )
    .context("policy event of lt-agent's canary open")
}

pub(super) fn apply(ctx: &Ctx, file: &str) -> Result<u64> {
    let out = ctx.trueroot_cli(&["policy", "apply", file, "--config", CONFIG_PATH]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    ensure!(
        out.status.success(),
        "policy apply {file} exited {}: {}{}",
        out.status,
        stdout,
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
        .trim()
        .strip_prefix("applied generation ")
        .and_then(|g| g.parse().ok())
        .with_context(|| format!("policy apply printed {stdout:?}"))
}

// ---------------------------------------------------------------------------
// Scenarios

/// Shipped policy: an AGENT-tagged `cat` of the canary is reported, in
/// audit mode, and succeeds (on `T1_LEGS` via the fentry hook).
fn trivial_audit_rule_fires(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "", None)?;
    let e = agent_opens_canary(ctx)?;
    ensure!(rule_id(&e) == Some("audit.canary"), "rule: {}", show(&e));
    ensure!(mode(&e) == Some(Mode::Audit), "mode: {}", show(&e));
    ensure!(
        e.event.outcome.as_deref() == Some("success") && effective(&e) == Some(Effective::Audit),
        "outcome/effective: {}",
        show(&e)
    );
    ensure!(
        generation(&e).is_some_and(|g| g > 0),
        "generation: {}",
        show(&e)
    );
    end(d)
}

/// An untagged `cat` of the canary produces no event; a tagged one after
/// it does, so the file is known to be complete up to that point.
fn untagged_open_no_event(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "", None)?;
    let (_, code, err) = sh_in("/bin/sh", CAT_CANARY)?;
    ensure!(code == 0, "untagged cat exited {code}: {err}");
    let sentinel = agent_opens_canary(ctx)?;
    let all = ctx.events_matching(|e| is_policy(e) && file_path(e) == Some(CANARY));
    ensure!(
        all == [sentinel.clone()],
        "want only the tagged open's event, got {} events: {}",
        all.len(),
        all.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    end(d)
}

/// A corrupt file is refused by the CLI before the daemon sees it; one
/// that reaches the daemon anyway (written behind the CLI's back) is
/// rejected there, `last_error` says why, and the old maps stay in force.
fn corrupt_policy_keeps_old_maps(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "", None)?;
    let gen0 = ctx.status_json()?["policy"]["generation"].as_u64();
    const CORRUPT: &str = "[[rule]\nid=";
    let pending = format!("{POLICY_DIR}/pending.toml");

    let bad = format!("{WORK}/bad.toml");
    write(&bad, CORRUPT)?;
    let out = ctx.trueroot_cli(&["policy", "apply", &bad, "--config", CONFIG_PATH]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!("policy apply (corrupt): {}", stderr.trim());
    ensure!(out.status.code() == Some(2), "apply exited {}", out.status);
    ensure!(stderr.contains(":1:"), "no <file>:<line>: in {stderr:?}");
    ensure!(!Path::new(&pending).exists(), "pending.toml written");

    write(&pending, CORRUPT)?;
    let pid = i32::try_from(d.pid())?;
    // SAFETY: plain kill(2) on our own child.
    ensure!(
        unsafe { libc::kill(pid, libc::SIGHUP) } == 0,
        "SIGHUP failed"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        let s = ctx.status_json()?;
        if !s["policy"]["last_error"].is_null() && !Path::new(&pending).exists() {
            break s;
        }
        if Instant::now() >= deadline {
            bail!(
                "daemon did not report the corrupt pending.toml: {}",
                s["policy"]
            );
        }
        sleep(Duration::from_millis(50));
    };
    println!("policy.last_error: {}", status["policy"]["last_error"]);
    ensure!(
        status["policy"]["generation"].as_u64() == gen0,
        "generation moved: {} (was {gen0:?})",
        status["policy"]
    );
    ensure!(
        Path::new(&format!("{POLICY_DIR}/rejected.toml")).exists(),
        "rejected.toml missing"
    );
    let e = agent_opens_canary(ctx)?;
    ensure!(
        rule_id(&e) == Some("audit.canary") && generation(&e) == gen0,
        "old maps not in force: {}",
        show(&e)
    );
    end(d)
}

const ROOM_USER: &str = "trueroot-room";
/// The user's home: on tmpfs, where inode keys are unique (see [`LT_PMSH`]).
const ROOM: &str = "/run/trueroot-room";
const ROOM_HOME: &str = "/run/trueroot-room/home";
/// Root's, and named by the policy.
const ROOM_KEY_DIR: &str = "/opt/trueroot-room";
const ROOM_KEY: &str = "/opt/trueroot-room/key";
/// Files a fill makes, named by number from `ROOM_FIRST` to `ROOM_LAST`:
/// more than the 4096 rows of `OBJ_CLASS`.
const ROOM_FILES: u32 = 4200;
const ROOM_FIRST: u32 = 10_000;
const ROOM_LAST: u32 = ROOM_FIRST + ROOM_FILES - 1;

/// Members by name and by wildcard in one class, a directory with excluded
/// files in the other.
const ROOM_POLICY: &str = r#"version = 2

[[object_class]]
id = "room-found"
hook = "file_open"
paths = ["/opt/trueroot-room/key", "~/found/*"]

[[object_class]]
id = "room-tree"
hook = "file_open"
paths = ["~/tree/"]
exclude = ["*.pub"]

[[rule]]
id = "enforce.room-found"
object_class = "room-found"
tags = ["AGENT"]
action = "deny"
mode = "enforce"

[[rule]]
id = "enforce.room-tree"
object_class = "room-tree"
tags = ["AGENT"]
action = "deny"
mode = "enforce"
"#;

/// A policy that needs more rows than `OBJ_CLASS` holds is in force without
/// the rest, over a policy already loaded, over an earlier daemon's pinned
/// maps and into new ones. Named files keep their rows, excluded files give
/// way first and are then guarded, and `policy check`, `last_error` and
/// coverage say what was left out.
fn policy_loads_past_map_capacity(ctx: &Ctx) -> Result<()> {
    let clean = || -> Result<()> {
        remove_dir(ROOM)?;
        remove_dir(ROOM_KEY_DIR)
    };
    // What an earlier run that was cut short left.
    clean()?;
    let ran = with_users(&[(ROOM_USER, ROOM_HOME)], |ids| room_loads(ctx, ids[0]));
    let cleaned = clean();
    ran?;
    cleaned
}

/// Adds users, each a name and a home that is not created, calls `run` with
/// their uids and gids, and removes them.
fn with_users(users: &[(&str, &str)], run: impl FnOnce(&[(u32, u32)]) -> Result<()>) -> Result<()> {
    let remove = || -> Result<Vec<String>> {
        let mut failed = Vec::new();
        for (user, _) in users {
            let (_, code, err) = sh_in("/bin/sh", &format!("userdel {user}"))?;
            if code != 0 {
                failed.push(format!("userdel {user} exited {code}: {err}"));
            }
        }
        Ok(failed)
    };
    let add = || -> Result<Vec<(u32, u32)>> {
        for (user, home) in users {
            let (_, code, err) = sh_in(
                "/bin/sh",
                &format!("useradd -M -d {home} -s /usr/sbin/nologin {user}"),
            )?;
            ensure!(code == 0, "useradd {user} exited {code}: {err}");
        }
        let passwd = fs::read_to_string("/etc/passwd")?;
        let ids = users.iter().map(|(user, _)| {
            let fields: Vec<&str> = passwd
                .lines()
                .map(|l| l.split(':').collect::<Vec<_>>())
                .find(|f| f[0] == *user)
                .context("no passwd entry for the user just added")?;
            let (uid, gid) = (fields[2].parse()?, fields[3].parse()?);
            ensure!(uid >= 1000, "{user} has uid {uid}, so no home");
            Ok((uid, gid))
        });
        ids.collect()
    };
    // Of an earlier run that was cut short.
    let _ = remove()?;
    let ran = add().and_then(|ids| run(&ids));
    let failed = remove()?;
    ran?;
    ensure!(failed.is_empty(), "{}", failed.join("; "));
    Ok(())
}

fn room_loads(ctx: &Ctx, (uid, gid): (u32, u32)) -> Result<()> {
    const CFG: &str = "enforce_enabled = true\n";
    for dir in ["found", "tree"] {
        let dir = format!("{ROOM_HOME}/{dir}");
        fs::create_dir_all(&dir)?;
        std::os::unix::fs::chown(&dir, Some(uid), Some(gid))?;
    }
    write(ROOM_KEY, "key\n")?;
    let fill = |dir: &str, suffix: &str| -> Result<()> {
        let script = format!(
            "i={ROOM_FIRST}; while [ $i -le {ROOM_LAST} ]; do \
             : > $i{suffix} || exit 1; i=$((i+1)); done"
        );
        let status = command(&["/bin/sh", "-c", &script])
            .current_dir(format!("{ROOM_HOME}/{dir}"))
            .uid(uid)
            .gid(gid)
            .status()?;
        ensure!(status.success(), "filling {dir} exited {status}");
        let n = fs::read_dir(format!("{ROOM_HOME}/{dir}"))?.count();
        ensure!(n == ROOM_FILES as usize, "{dir} holds {n} files");
        Ok(())
    };

    // Everything fits: both classes read enforce, or the rest says nothing.
    let mut d = begin(ctx, CFG, Some(ROOM_POLICY))?;
    let g = policy_generation(ctx, "start")?;
    room_guarded(ctx, "start", g, &[])?;
    let file = format!("{WORK}/room.toml");
    write(&file, ROOM_POLICY)?;

    // Over the policy in force: excluded files alone are too many.
    fill("tree", ".pub")?;
    let g = apply(ctx, &file)?;
    room_guarded(ctx, "excluded files", g, &["room-tree"])?;

    // Then members as well. The second load refills a set that was full.
    fill("found", "")?;
    for when in ["members", "members again"] {
        let g = apply(ctx, &file)?;
        room_guarded(ctx, when, g, &["room-found", "room-tree"])?;
    }
    let out = ctx.trueroot_cli(&["policy", "check", &file]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure!(
        out.status.success()
            && stderr.contains("object(s) did not fit")
            && stderr.contains("excluded file(s) did not fit"),
        "policy check exited {}: {stderr}",
        out.status
    );

    // At start: over the maps the last daemon left pinned, then without
    // them, as after a reboot.
    for (when, pinned) in [("restart", true), ("first load", false)] {
        d.sigterm_and_wait(Duration::from_secs(20))?;
        if !pinned {
            fresh()?;
        }
        d = start_ready(ctx, CFG, &[])?.0;
        let g = policy_generation(ctx, when)?;
        room_guarded(ctx, when, g, &["room-found", "room-tree"])?;
    }
    end(d)
}

fn policy_generation(ctx: &Ctx, when: &str) -> Result<u64> {
    let policy = ctx.status_json()?["policy"].take();
    println!("{when}: policy {policy}");
    policy["generation"]
        .as_u64()
        .filter(|g| *g > 0)
        .with_context(|| format!("{when}: no policy in force: {policy}"))
}

/// Checks generation `g`, which left out rows of the classes `cut`, by what
/// is reported and by what an agent can read.
fn room_guarded(ctx: &Ctx, when: &str, g: u64, cut: &[&str]) -> Result<()> {
    let policy = ctx.status_json()?["policy"].take();
    let error = policy["last_error"].as_str().unwrap_or_default();
    ensure!(
        policy["generation"].as_u64() == Some(g),
        "{when}: want generation {g}: {policy}"
    );
    let e = ctx
        .wait_event(
            |e| is_coverage(e) && coverage(e).is_some_and(|c| c.policy_generation == g),
            EV,
        )
        .with_context(|| format!("{when}: coverage of generation {g}"))?;
    let c = coverage(&e).context("coverage event without coverage")?;
    let left_out = |class: &str| cut.contains(&class);
    // Without their rows members may be unguarded; excluded files are not.
    let members = (
        "room-found",
        "object(s) did not fit and may be unguarded",
        if left_out("room-found") {
            ObjectState::Audit
        } else {
            ObjectState::Enforce
        },
    );
    let excluded = (
        "room-tree",
        "excluded file(s) did not fit and are guarded as members",
        ObjectState::Enforce,
    );
    for (class, what, state) in [members, excluded] {
        let o = c.objects.iter().find(|o| o.class == class);
        println!("{when}: {o:?}");
        ensure!(
            o.is_some_and(|o| o.state == state && o.reason.contains(what) == left_out(class)),
            "{when}: want {class} {state:?} in coverage: {o:?}"
        );
        ensure!(
            error.contains(what) == left_out(class) && error.contains(class) == left_out(class),
            "{when}: {class} in last_error: {error:?}"
        );
    }

    let read = |path: &str, denied: bool| -> Result<()> {
        let (_, code, err) = sh_in(AGENT, &format!("cat {path} >/dev/null; exit $?"))?;
        let as_wanted = if denied {
            code != 0 && err.contains("Permission denied")
        } else {
            code == 0
        };
        ensure!(
            as_wanted,
            "{when}: cat {path} exited {code}, want denied {denied}: {err}"
        );
        Ok(())
    };
    read(ROOM_KEY, true)?;
    ctx.wait_event(
        |e| {
            is_policy(e)
                && file_path(e) == Some(ROOM_KEY)
                && rule_id(e) == Some("enforce.room-found")
                && effective(e) == Some(Effective::Denied)
                && generation(e) == Some(g)
        },
        EV,
    )
    .with_context(|| format!("{when}: denial of {ROOM_KEY} under generation {g}"))?;
    // Rows go by path: the first file has one, the last does not.
    if left_out("room-tree") {
        // With the members in, no excluded file has a row left.
        read(
            &format!("{ROOM_HOME}/tree/{ROOM_FIRST}.pub"),
            left_out("room-found"),
        )?;
        read(&format!("{ROOM_HOME}/tree/{ROOM_LAST}.pub"), true)?;
    }
    if left_out("room-found") {
        read(&format!("{ROOM_HOME}/found/{ROOM_FIRST}"), true)?;
        read(&format!("{ROOM_HOME}/found/{ROOM_LAST}"), false)?;
    }
    Ok(())
}

/// A first policy load that hangs, here on a policy file that is a pipe
/// nobody has written to yet: the log says so after 90 s, and the kernel gets
/// its beats for longer than it waits for one. The daemon is ready once the
/// load ends.
fn first_policy_load_that_hangs_is_in_the_log(ctx: &Ctx) -> Result<()> {
    let result = policy_load_that_hangs(ctx);
    // Also after a failure: a pipe that stays hangs every later daemon, and
    // the directory outlives the VM's boot.
    remove_dir(POLICY_DIR)?;
    result
}

fn policy_load_that_hangs(ctx: &Ctx) -> Result<()> {
    const SAYS: &str = "the first policy load has not ended after ";
    let log = Path::new("/tmp/trueroot-vmtest-load-hangs.log");
    fresh()?;
    remove_dir(POLICY_DIR)?;
    fs::create_dir_all(POLICY_DIR)?;
    let active = format!("{POLICY_DIR}/active.toml");
    let c = std::ffi::CString::new(active.as_str())?;
    // SAFETY: `c` is NUL-terminated and outlives the call.
    ensure!(
        unsafe { libc::mkfifo(c.as_ptr(), 0o600) } == 0,
        "mkfifo {active}"
    );

    let begun = Instant::now();
    let d = ctx.start_daemon_logged(&heartbeat_cfg(), &[], log);
    let said = || fs::read_to_string(log).is_ok_and(|text| text.contains(SAYS));
    while !said() && begun.elapsed() < Duration::from_secs(150) {
        sleep(Duration::from_millis(200));
    }
    let took = begun.elapsed();
    let text = fs::read_to_string(log)?;
    println!("after {took:?}: {text}");
    ensure!(said(), "nothing about the load in the log");
    ensure!(took >= Duration::from_secs(90), "said after {took:?}");
    let ready = ctx.status_json().is_ok_and(|s| s["pid"] == d.pid());
    ensure!(!ready, "ready without a policy");
    let beat = || {
        pinned_u64_array("HEARTBEAT")?
            .get(&0, 0)
            .context("HEARTBEAT")
    };
    let first = beat()?;
    sleep(Duration::from_secs(HEARTBEAT_TIMEOUT_S + 1));
    let later = beat()?;
    let age = clock::boottime_ns()?.saturating_sub(later);
    println!("HEARTBEAT {first} -> {later}, {age} ns old");
    ensure!(
        later > first && age < HEARTBEAT_TIMEOUT_S * 1_000_000_000,
        "no beats while the load hangs"
    );

    fs::write(&active, format!("{CANARY_CLASS}{POLICY_X}"))?;
    let status = ctx.wait_status(d.pid(), READY)?;
    ensure!(
        status["policy"]["generation"] == 1 && status["policy"]["last_error"].is_null(),
        "{}",
        status["policy"]
    );
    end(d)
}

/// Homes of two users and a directory of root's, all on the `/run` tmpfs, as
/// a hard link needs one filesystem (and see [`LT_PMSH`]).
const LINKS: &str = "/run/trueroot-links";
const LINKS_OWNER: &str = "trueroot-owner";
const LINKS_OTHER: &str = "trueroot-other";
const PROTECTED_HARDLINKS: &str = "/proc/sys/fs/protected_hardlinks";

/// One class with files by name and by directory, less what it excludes, two
/// over directories that each user fills, and one that guards only changes.
const LINKS_POLICY: &str = r#"version = 2

[[object_class]]
id = "links-drop"
hook = "file_open"
paths = ["/run/trueroot-links/*/drop/*"]

[[object_class]]
id = "links-mounts"
hook = "file_open"
paths = ["/run/trueroot-links/*/mounts/*/"]
exclude = ["twice"]

[[object_class]]
id = "links-private"
hook = "file_open"
paths = [
    "/run/trueroot-links/held/key",
    "/run/trueroot-links/owner/named",
    "/run/trueroot-links/*/private/",
    "/run/trueroot-links/owner/keys/",
    "/run/trueroot-links/*/.env",
    "~/notes/*",
]
exclude = ["*.pub"]

[[object_class]]
id = "links-site"
hooks = ["write", "namespace"]
paths = ["/run/trueroot-links/site/**"]

[[rule]]
id = "audit.links-drop"
object_class = "links-drop"
tags = ["AGENT"]
action = "deny"

[[rule]]
id = "audit.links-mounts"
object_class = "links-mounts"
tags = ["AGENT"]
action = "deny"

[[rule]]
id = "audit.links-site"
object_class = "links-site"
tags = ["AGENT"]
action = "deny"

[[rule]]
id = "enforce.links-private"
object_class = "links-private"
tags = ["AGENT"]
action = "deny"
mode = "enforce"
"#;

/// The owner's files below [`LINKS`], and whether an agent is denied them.
const LINKS_FILES: &[(&str, bool)] = &[
    // In a directory of root's, by name.
    ("held/key", true),
    // In the owner's home: by name, and by the directory alone.
    ("owner/named", true),
    ("owner/private/note", true),
    // The same, with a second name in a directory of no class.
    ("owner/private/twice", true),
    // In no home, by a link of the owner's.
    ("site/shared/.env", true),
    // In no directory of a class, by a link of the owner's.
    ("owner/linked", true),
    // In a directory that the class has by a link of the owner's.
    ("owner/dotfiles/keys/id", true),
    // Excluded, and in no class.
    ("owner/private/list.pub", false),
    ("owner/plain", false),
];

/// The owner's links, below [`LINKS`], and what they lead to.
const LINKS_OWN: &[(&str, &str)] = &[
    ("site/.env", "site/shared/.env"),
    ("owner/notes/linked", "owner/linked"),
    ("owner/keys", "owner/dotfiles/keys"),
];

/// The owner's second name for a file, below [`LINKS`], and the first.
const LINKS_TWICE: (&str, &str) = ("owner/spare/twice", "owner/private/twice");

/// Links the other user makes, below [`LINKS`], and what they lead to.
const LINKS_SYMBOLIC: &[(&str, &str)] = &[
    ("other/drop/named", "owner/named"),
    ("other/drop/note", "owner/private/note"),
    ("other/private/list", "owner/private/list.pub"),
    ("other/notes/plain", "owner/plain"),
    // In no home either, and before the owner's link.
    ("attic/.env", "site/shared/.env"),
];
/// The directory of the second name, for a class that excludes that name.
const LINKS_DIRECTORY: (&str, &str) = ("other/mounts/spare", "owner/spare");
/// For another class, to a file that the owner's link leads to as well.
const LINKS_SECOND: (&str, &str) = ("other/drop/linked", "owner/linked");
/// The same, into the directory that the owner's link leads to.
const LINKS_INTO: (&str, &str) = ("other/drop/id", "owner/dotfiles/keys/id");
const LINKS_HARD: (&str, &str) = ("other/drop/key", "held/key");

/// `fs.protected_hardlinks`, off until this is dropped.
struct HardlinksToAll(String);

impl HardlinksToAll {
    fn allow() -> Result<Self> {
        let old = fs::read_to_string(PROTECTED_HARDLINKS)
            .with_context(|| format!("reading {PROTECTED_HARDLINKS}"))?;
        let old = Self(old);
        fs::write(PROTECTED_HARDLINKS, "0")
            .with_context(|| format!("writing {PROTECTED_HARDLINKS}"))?;
        Ok(old)
    }
}

impl Drop for HardlinksToAll {
    fn drop(&mut self) {
        let _ = fs::write(PROTECTED_HARDLINKS, self.0.trim());
    }
}

/// Which files a class holds does not change with the links another user
/// makes to them: guarded files stay so, and the others stay readable. The
/// class that listed the links says what it left to the other one.
fn links_of_others_change_no_class(ctx: &Ctx) -> Result<()> {
    // What an earlier run that was cut short left.
    remove_dir(LINKS)?;
    let homes = [format!("{LINKS}/owner"), format!("{LINKS}/other")];
    let users = [
        (LINKS_OWNER, homes[0].as_str()),
        (LINKS_OTHER, homes[1].as_str()),
    ];
    let ran = with_users(&users, |ids| links_loads(ctx, ids[0], ids[1]));
    let cleaned = remove_dir(LINKS);
    ran?;
    cleaned
}

fn links_loads(ctx: &Ctx, owner: (u32, u32), other: (u32, u32)) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, lchown, symlink};
    const CFG: &str = "enforce_enabled = true\n";
    let at = |file: &str| format!("{LINKS}/{file}");
    fs::create_dir_all(at("held"))?;
    let mut dirs = vec![
        ("site".to_owned(), owner),
        ("site/shared".to_owned(), owner),
        ("attic".to_owned(), other),
    ];
    for (home, ids) in [("owner", owner), ("other", other)] {
        let below = [
            "",
            "/private",
            "/drop",
            "/notes",
            "/mounts",
            "/spare",
            "/dotfiles",
            "/dotfiles/keys",
        ];
        dirs.extend(below.map(|dir| (format!("{home}{dir}"), ids)));
    }
    for (dir, (uid, gid)) in &dirs {
        fs::create_dir_all(at(dir))?;
        chown(at(dir), Some(*uid), Some(*gid))?;
    }
    for (file, _) in LINKS_FILES {
        write(&at(file), "x\n")?;
        fs::set_permissions(at(file), fs::Permissions::from_mode(0o600))?;
        chown(at(file), Some(owner.0), Some(owner.1))?;
    }
    for (own, to) in LINKS_OWN {
        symlink(at(to), at(own))?;
        lchown(at(own), Some(owner.0), Some(owner.1))?;
    }
    let (second, first) = LINKS_TWICE;
    fs::hard_link(at(first), at(second))?;

    let mut d = begin(ctx, CFG, Some(LINKS_POLICY))?;
    let g = policy_generation(ctx, "before the links")?;
    links_guarded(ctx, "before the links", g, false)?;

    let mut script = "set -e".to_owned();
    let symbolic = || {
        LINKS_SYMBOLIC
            .iter()
            .chain([&LINKS_DIRECTORY, &LINKS_SECOND, &LINKS_INTO])
    };
    for (link, to) in symbolic() {
        script += &format!("; ln -s {} {}", at(to), at(link));
    }
    let (hard, to) = LINKS_HARD;
    script += &format!("; ln {} {}", at(to), at(hard));
    let all = HardlinksToAll::allow()?;
    let out = command(&["/bin/sh", "-c", &script])
        .uid(other.0)
        .gid(other.1)
        .stderr(Stdio::piped())
        .output()?;
    drop(all);
    ensure!(out.status.success(), "making the links: {out:?}");
    for (link, _) in symbolic() {
        let uid = fs::symlink_metadata(at(link))?.uid();
        ensure!(uid == other.0, "{link} is by uid {uid}");
    }
    let (link, file) = (fs::metadata(at(hard))?, fs::metadata(at(to))?);
    ensure!(
        (link.dev(), link.ino(), link.uid()) == (file.dev(), file.ino(), owner.0),
        "{hard} is not the owner's {to}"
    );

    // Over the policy in force, then into new maps, as after a reboot.
    let file = format!("{WORK}/links.toml");
    write(&file, LINKS_POLICY)?;
    let g = apply(ctx, &file)?;
    links_guarded(ctx, "with the links", g, true)?;
    d.sigterm_and_wait(Duration::from_secs(20))?;
    fresh()?;
    let d = start_ready(ctx, CFG, &[])?.0;
    let g = policy_generation(ctx, "first load")?;
    links_guarded(ctx, "first load", g, true)?;
    end(d)
}

/// Checks under generation `g` what an agent can read and what is reported,
/// all of it before failing.
fn links_guarded(ctx: &Ctx, when: &str, g: u64, linked: bool) -> Result<()> {
    let mut wrong = Vec::new();
    for (file, denied) in LINKS_FILES {
        let path = format!("{LINKS}/{file}");
        let (_, code, err) = sh_in(AGENT, &format!("cat {path} >/dev/null; exit $?"))?;
        let refused = code != 0 && err.contains("Permission denied");
        println!("{when}: cat {file} exited {code}, want denied {denied}");
        if refused != *denied || (code == 0) == *denied {
            wrong.push(format!(
                "cat {file} exited {code}, want denied {denied}: {err}"
            ));
        } else if *denied {
            let name = Path::new(file).file_name();
            let event = ctx.wait_event(
                |e| {
                    is_policy(e)
                        && file_path(e).is_some_and(|p| Path::new(p).file_name() == name)
                        && rule_id(e) == Some("enforce.links-private")
                        && effective(e) == Some(Effective::Denied)
                        && generation(e) == Some(g)
                },
                EV,
            );
            if let Err(e) = event {
                wrong.push(format!("denial of {file} under generation {g}: {e:#}"));
            }
        }
    }

    let policy = ctx.status_json()?["policy"].take();
    let error = policy["last_error"].as_str().unwrap_or_default();
    println!("{when}: policy {policy}");
    let kept = "object_class \"links-drop\": 5 path(s) that not only root can change lead to \
                what object_class \"links-private\" guards";
    let reported = if linked {
        error.contains(kept)
    } else {
        !error.contains("what object_class")
    };
    if policy["generation"].as_u64() != Some(g) || !reported {
        wrong.push(format!("policy status: {policy}"));
    }
    let e = ctx
        .wait_event(
            |e| is_coverage(e) && coverage(e).is_some_and(|c| c.policy_generation == g),
            EV,
        )
        .with_context(|| format!("{when}: coverage of generation {g}"))?;
    let c = coverage(&e).context("coverage event without coverage")?;
    let class = c.objects.iter().find(|o| o.class == "links-private");
    if class.is_none_or(|o| o.state != ObjectState::Enforce) {
        wrong.push(format!("coverage: {class:?}"));
    }
    ensure!(wrong.is_empty(), "{when}: {}", wrong.join("\n"));
    Ok(())
}

const SWAP_OTHER: &str = "/var/tmp/trueroot-policy/other";

/// `audit.canary` alone: rule index 0, class id 1.
const POLICY_X: &str = r#"
[[rule]]
id = "audit.canary"
object_class = "trueroot-canary"
tags = ["AGENT"]
action = "deny"
"#;

/// `audit.canary2` sorts after `audit.a-other` (index 1), and
/// `swap-other` before `trueroot-canary` (class 2): a record read against
/// the other generation's names would get the wrong rule and class.
const POLICY_Y: &str = r#"
[[object_class]]
id = "swap-other"
hook = "file_open"
paths = ["/var/tmp/trueroot-policy/other"]

[[rule]]
id = "audit.a-other"
object_class = "swap-other"
tags = ["AGENT"]
action = "deny"

[[rule]]
id = "audit.canary2"
object_class = "trueroot-canary"
tags = ["AGENT"]
action = "deny"
"#;

/// A mount point and a line of `/etc/passwd` with a byte that is not UTF-8.
/// Both are undone on drop.
struct OddNames {
    mount: PathBuf,
    passwd: Vec<u8>,
}

impl OddNames {
    fn put() -> Result<Self> {
        let passwd = fs::read("/etc/passwd")?;
        let mount = PathBuf::from(OsStr::from_bytes(b"/var/tmp/trueroot-odd-\xff"));
        fs::create_dir_all(&mount)?;
        let odd = Self { mount, passwd };
        let out = Command::new("mount")
            .args(["-t", "tmpfs", "tmpfs"])
            .arg(&odd.mount)
            .output()?;
        ensure!(out.status.success(), "mount: {out:?}");
        let mut with = odd.passwd.clone();
        with.extend_from_slice(b"lt-odd:x:64999:64999:\xff:/nonexistent:/bin/false\n");
        fs::write("/etc/passwd", with)?;
        for (file, name) in [
            ("/proc/self/mountinfo", &b"trueroot-odd-\xff "[..]),
            ("/etc/passwd", b":\xff:"),
        ] {
            ensure!(
                fs::read(file)?.windows(name.len()).any(|w| w == name),
                "{file} does not hold the byte"
            );
        }
        Ok(odd)
    }
}

impl Drop for OddNames {
    fn drop(&mut self) {
        let _ = fs::write("/etc/passwd", &self.passwd);
        let _ = Command::new("umount").arg("-l").arg(&self.mount).status();
        let _ = fs::remove_dir(&self.mount);
    }
}

/// The names of mounts, users and processes are chosen by others and can
/// hold any byte. With such a name in each place the daemon still loads its
/// policy at a first start, tags an agent that ran before it and one that
/// starts later, and applies a new policy.
fn names_that_are_not_utf8_blind_nothing(ctx: &Ctx) -> Result<()> {
    fresh()?;
    remove_dir(POLICY_DIR)?;
    remove_dir(WORK)?;
    install_fixtures()?;
    ctx.install_test_catalogue(&catalogue());
    let odd = OddNames::put()?;

    let (mut old, gate) = spawn_gated(&[
        AGENT,
        "-c",
        r"printf '\377' >/proc/$$/comm; read -r _; exec /bin/true",
    ])?;
    let pid = old.id();
    let ran = (|| -> Result<DaemonGuard> {
        let end = Instant::now() + Duration::from_secs(5);
        while fs::read(format!("/proc/{pid}/comm"))? != b"\xff\n" {
            ensure!(Instant::now() < end, "the agent did not rename itself");
            sleep(Duration::from_millis(20));
        }
        let (d, status) = start_ready(ctx, "", &[])?;
        ensure!(
            status["policy"]["last_error"].is_null()
                && status["policy"]["generation"].as_u64() > Some(0),
            "policy not loaded at start: {}",
            status["policy"]
        );
        drop(gate);
        let e = exec_by_pid(ctx, pid, "true")?;
        ensure!(
            lineage_tags(&e).contains(&Tag::Agent),
            "the agent that ran before the daemon is not tagged: {}",
            show(&e)
        );
        Ok(d)
    })();
    // On a failed start the gate drops with the closure, so `wait` returns.
    let _ = old.wait();
    let d = ran?;

    agent_opens_canary(ctx)?;
    let file = format!("{WORK}/odd.toml");
    write(&file, SHIPPED_POLICY)?;
    apply(ctx, &file)?;
    agent_opens_canary(ctx)?;
    drop(odd);
    end(d)
}

/// ~1000 opens/s by one AGENT shell (`: < canary`, no fork per open) while
/// 20 applies alternate X and Y. Every open has exactly one event, and each
/// event's rule is the one its stamped generation had.
fn policy_swap_no_gap(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "", None)?;
    write(SWAP_OTHER, "")?;
    let (x, y) = (format!("{WORK}/x.toml"), format!("{WORK}/y.toml"));
    write(&x, &format!("{CANARY_CLASS}{POLICY_X}"))?;
    write(&y, &format!("{CANARY_CLASS}{POLICY_Y}"))?;
    let gen0 = ctx.status_json()?["policy"]["generation"]
        .as_u64()
        .context("no generation")?;
    let mut want: BTreeMap<u64, &str> = BTreeMap::from([(gen0, "audit.canary")]);

    let stop = format!("{WORK}/stop");
    let count = format!("{WORK}/count");
    let ten = ": < /var/lib/trueroot/canary; ".repeat(10);
    let script = format!(
        "n=0; while [ ! -e {stop} ]; do {ten}n=$((n+10)); sleep 0.01; done; echo $n > {count}"
    );
    let mut opener = command(&[AGENT, "-c", &script])
        .spawn()
        .context("spawning the opener")?;
    let opener_pid = opener.id();
    sleep(Duration::from_millis(500));
    for i in 0..20 {
        let (file, id) = if i % 2 == 0 {
            (&y, "audit.canary2")
        } else {
            (&x, "audit.canary")
        };
        let g = apply(ctx, file)?;
        ensure!(
            want.insert(g, id).is_none(),
            "generation {g} reported twice"
        );
    }
    sleep(Duration::from_millis(500));
    write(&stop, "")?;
    opener.wait()?;
    let opens: usize = fs::read_to_string(&count)?
        .trim()
        .parse()
        .context("opener count")?;

    let deadline = Instant::now() + Duration::from_secs(60);
    let events = loop {
        let ev = ctx.events_matching(|e| {
            is_policy(e)
                && file_path(e) == Some(CANARY)
                && e.process.as_ref().is_some_and(|p| p.pid == opener_pid)
        });
        if ev.len() >= opens || Instant::now() >= deadline {
            break ev;
        }
        sleep(Duration::from_millis(500));
    };
    let drops = ctx.status_json()?["drops"].clone();
    println!(
        "opens {opens}, events {}, generations {:?}, drops {drops}",
        events.len(),
        want.keys().collect::<Vec<_>>()
    );
    ensure!(
        events.len() == opens,
        "{opens} opens, {} events",
        events.len()
    );
    let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
    for e in &events {
        let g = generation(e).context("event without policy_generation")?;
        ensure!(
            want.get(&g).copied() == rule_id(e),
            "generation {g} had {:?}, event says {:?}: {}",
            want.get(&g),
            rule_id(e),
            show(e)
        );
        *seen.entry(g).or_default() += 1;
    }
    println!("events per generation: {seen:?}");
    ensure!(
        seen.len() >= 15,
        "events under only {} of 21 generations",
        seen.len()
    );
    end(d)
}

const PARITY_POLICY: &str = r#"
[[rule]]
id = "audit.canary"
object_class = "trueroot-canary"
tags = ["AGENT"]
action = "deny"

[[object_class]]
id = "pa"
hook = "file_open"
paths = ["/var/tmp/trueroot-policy/pa/*"]

[[object_class]]
id = "pb"
hook = "file_open"
paths = ["/var/tmp/trueroot-policy/pb/*"]

[[object_class]]
id = "pc"
hook = "file_open"
paths = ["/var/tmp/trueroot-policy/pc/*"]

[[rule]]
id = "pa.deny"
object_class = "pa"
tags = ["AGENT"]
action = "deny"
except_openers = ["/run/lt-pm/opener/head"]

[[rule]]
id = "pa.allow"
object_class = "pa"
tags = ["PKG_MANAGER"]
action = "allow"

[[rule]]
id = "pb.audit"
object_class = "pb"
tags = ["AGENT", "PKG_INSTALL"]
action = "deny"

[[rule]]
id = "pb.enforce"
object_class = "pb"
tags = ["AGENT"]
action = "deny"
mode = "enforce"

[[rule]]
id = "pc.allow"
object_class = "pc"
tags = ["AGENT"]
action = "allow"
"#;

/// The opener [`PARITY_POLICY`] does not except. The one it does is
/// [`LT_HEAD`], a copy: openers are told apart by inode, and on Ubuntu 26.04
/// `/usr/bin/cat` and `/usr/bin/head` are the same inode.
const CAT: &str = "/usr/bin/cat";

struct Combo {
    /// Shell that gives the opener its tags (`plain`: untagged `/bin/sh`).
    shell: &'static str,
    /// The tags the opener gets from `shell`.
    tags: u32,
    /// The opener's executable.
    tool: &'static str,
    class: &'static str,
    /// The rule `evaluate` must pick (`None`: no match), and what the
    /// kernel does. Enforcement is not armed here.
    want: Option<(&'static str, Mode, Effective)>,
}

const COMBOS: &[Combo] = &[
    Combo {
        shell: "agent",
        tags: tags::AGENT,
        tool: CAT,
        class: "pa",
        want: Some(("pa.deny", Mode::Audit, Effective::Audit)),
    },
    Combo {
        shell: "agent",
        tags: tags::AGENT,
        tool: LT_HEAD,
        class: "pa",
        want: Some(("pa.deny", Mode::Audit, Effective::Excepted)),
    },
    Combo {
        shell: "pmsh",
        tags: tags::PKG_MANAGER,
        tool: CAT,
        class: "pa",
        want: Some(("pa.allow", Mode::Audit, Effective::Audit)),
    },
    Combo {
        shell: "agent+pmsh",
        tags: tags::AGENT | tags::PKG_MANAGER,
        tool: LT_HEAD,
        class: "pa",
        want: Some(("pa.allow", Mode::Audit, Effective::Audit)),
    },
    Combo {
        shell: "plain",
        tags: 0,
        tool: CAT,
        class: "pa",
        want: None,
    },
    Combo {
        shell: "agent",
        tags: tags::AGENT,
        tool: CAT,
        class: "pb",
        want: Some(("pb.enforce", Mode::Enforce, Effective::Audit)),
    },
    Combo {
        shell: "npm",
        tags: tags::PKG_INSTALL,
        tool: CAT,
        class: "pb",
        want: Some(("pb.audit", Mode::Audit, Effective::Audit)),
    },
    Combo {
        shell: "pmsh",
        tags: tags::PKG_MANAGER,
        tool: CAT,
        class: "pb",
        want: None,
    },
    Combo {
        shell: "agent",
        tags: tags::AGENT,
        tool: CAT,
        class: "pc",
        want: Some(("pc.allow", Mode::Audit, Effective::Audit)),
    },
    Combo {
        shell: "plain",
        tags: 0,
        tool: LT_HEAD,
        class: "pc",
        want: None,
    },
];

/// Ten (tags, opener, class) combinations, each opening its own file: the
/// kernel's decision (event or none, rule, mode) equals
/// `trueroot_policy::evaluate` on the same policy compiled in the VM.
fn kernel_matches_userspace_evaluator(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "", None)?;
    copy_exe("/usr/bin/head", LT_HEAD, 0o755)?;
    let mut files = Vec::new();
    for (i, c) in COMBOS.iter().enumerate() {
        let f = format!("{WORK}/{}/{i}", c.class);
        write(&f, "x\n")?;
        files.push(f);
    }
    let src = format!("{CANARY_CLASS}{PARITY_POLICY}");
    let pfile = format!("{WORK}/parity.toml");
    write(&pfile, &src)?;
    apply(ctx, &pfile)?;
    let (_, compiled) = trueroot::policy_maps::compile_source(&src, &Default::default())
        .context("compiling in the VM")?;

    for (c, f) in COMBOS.iter().zip(&files) {
        let open = format!("{} {f} >/dev/null; exit $?", c.tool);
        let (shell, script) = match c.shell {
            "agent" => (AGENT, open),
            "pmsh" => (LT_PMSH, open),
            "npm" => (LT_NPM, open),
            "agent+pmsh" => (AGENT, format!("{LT_PMSH} -c '{open}'; exit $?")),
            _ => ("/bin/sh", open),
        };
        let (_, code, err) = sh_in(shell, &script)?;
        ensure!(
            code == 0,
            "{} {f} under {} exited {code}: {err}",
            c.tool,
            c.shell
        );
    }
    agent_opens_canary(ctx)?; // everything before it is in the file now

    for (i, (c, f)) in COMBOS.iter().zip(&files).enumerate() {
        let object = fsid::inode_key_for(Path::new(f))?;
        let opener: InodeKey = fsid::inode_key_for(Path::new(c.tool))?;
        let class_id = compiled
            .obj_class
            .iter()
            .find(|(k, _)| *k == object)
            .map(|(_, id)| *id)
            .with_context(|| format!("{f} not in the compiled policy"))?;
        let expected = match trueroot_policy::evaluate(&compiled, class_id, c.tags, opener) {
            Decision::NoMatch => None,
            Decision::Allow { rule } => Some((rule, Mode::Audit, Effective::Audit)),
            Decision::Deny { rule, mode } => Some((rule, mode, Effective::Audit)),
            Decision::Excepted { rule, mode } => Some((rule, mode, Effective::Excepted)),
        }
        .map(|(rule, mode, did)| (compiled.rule_ids[rule as usize].clone(), mode, did));
        // Guard the table itself, so a drifted evaluator is noticed too.
        ensure!(
            expected.as_ref().map(|(r, m, d)| (r.as_str(), *m, *d)) == c.want,
            "combo {i}: evaluate says {expected:?}, the table {:?}",
            c.want
        );
        let got: Vec<Event> = ctx.events_matching(|e| is_policy(e) && file_path(e) == Some(f));
        let kernel = match got.as_slice() {
            [] => None,
            [e] => Some((
                rule_id(e).unwrap_or_default().to_owned(),
                mode(e).context("no mode")?,
                effective(e).context("no effect")?,
            )),
            many => bail!("combo {i}: {} events for one open", many.len()),
        };
        println!(
            "combo {i} ({} {} {}): evaluate {expected:?}, kernel {kernel:?}",
            c.shell, c.tool, c.class
        );
        ensure!(
            kernel == expected,
            "combo {i}: kernel {kernel:?}, evaluate {expected:?}"
        );
    }
    end(d)
}

const ENFORCE_POLICY: &str = r#"
[[rule]]
id = "enforce.canary"
object_class = "trueroot-canary"
tags = ["AGENT", "PKG_INSTALL", "ORPHAN_OF"]
action = "deny"
mode = "enforce"
"#;

/// The shipped default policy, `crates/trueroot/assets/policy.toml`, and
/// its canary rule: [`ENFORCE_POLICY`] but for the id and the mode.
const SHIPPED_POLICY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../trueroot/assets/policy.toml"
));
const SHIPPED_CANARY_RULE: &str = r#"
[[rule]]
id = "audit.canary"
object_class = "trueroot-canary"
tags = ["AGENT", "PKG_INSTALL", "ORPHAN_OF"]
action = "deny"
mode = "audit"
"#;

/// K1: denial needs no live daemon until the heartbeat goes stale, then
/// fails open; the watchdog then removes the programs.
fn k1_denials_continue_after_sigkill(ctx: &Ctx) -> Result<()> {
    let mut d = begin(
        ctx,
        "enforce_enabled = true\nheartbeat_timeout_s = 5\n",
        Some(&format!("{CANARY_CLASS}{ENFORCE_POLICY}")),
    )?;
    let denied = |when: &str| -> Result<()> {
        let (_, code, err) = sh_in(AGENT, CAT_CANARY)?;
        println!("{when}: cat exited {code}: {}", err.trim());
        ensure!(
            code != 0 && err.contains("Permission denied"),
            "{when}: want EACCES, cat exited {code}: {err}"
        );
        Ok(())
    };
    denied("daemon up")?;
    let e = ctx.wait_event(|e| is_policy(e) && file_path(e) == Some(CANARY), EV)?;
    ensure!(
        rule_id(&e) == Some("enforce.canary")
            && effective(&e) == Some(Effective::Denied)
            && e.event.outcome.as_deref() == Some("failure"),
        "denial event: {}",
        show(&e)
    );

    d.sigkill();
    let killed = Instant::now();
    sleep(Duration::from_secs(1));
    denied("+1 s after SIGKILL")?;
    sleep((killed + Duration::from_secs(7)).saturating_duration_since(Instant::now()));
    let (_, code, err) = sh_in(AGENT, CAT_CANARY)?;
    ensure!(
        code == 0,
        "+7 s: heartbeat stale, want success; cat exited {code}: {err}"
    );

    let out = ctx.trueroot_cli(&["watchdog", "--once"]);
    ensure!(
        out.status.success(),
        "watchdog --once exited {}",
        out.status
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while ctx.trueroot_prog_count() > 0 && Instant::now() < deadline {
        sleep(Duration::from_millis(50));
    }
    let n = ctx.trueroot_prog_count();
    ensure!(n == 0, "{n} trueroot programs loaded after the watchdog");
    end(d)
}

/// What a daemon that is slow to start leaves open, from the kill of the last
/// one until it has written its status.
struct SlowStart {
    /// The oldest beat, and how often the agent could open the canary.
    oldest: Duration,
    opened: u32,
    asked: u32,
}

/// Ends `last` with SIGKILL and starts a daemon that takes `each` for every
/// program it attaches.
fn slow_restart(
    ctx: &Ctx,
    mut last: DaemonGuard,
    cfg: &str,
    each: Duration,
) -> Result<(DaemonGuard, SlowStart)> {
    let beats = pinned_u64_array("HEARTBEAT")?;
    last.sigkill();
    let begun = Instant::now();
    let each = each.as_millis().to_string();
    let d = ctx.start_daemon_with(cfg, &["--test-slow-attach-ms", &each]);
    let mut seen = SlowStart {
        oldest: Duration::ZERO,
        opened: 0,
        asked: 0,
    };
    let mut first = None;
    loop {
        let (_, code, err) = sh_in(AGENT, CAT_CANARY)?;
        ensure!(
            code == 0 || err.contains("Permission denied"),
            "neither opened nor refused: cat exited {code}: {err}"
        );
        let last = beats.get(&0, 0)?;
        let age = Duration::from_nanos(clock::boottime_ns()?.saturating_sub(last));
        seen.oldest = seen.oldest.max(age);
        seen.asked += 1;
        if code == 0 {
            seen.opened += 1;
            first.get_or_insert(begun.elapsed());
        }
        let ready = ctx
            .status_json()
            .is_ok_and(|s| s["pid"] == d.pid() && s["heartbeat_ns"].as_u64() > Some(0));
        if ready {
            break;
        }
        ensure!(
            begun.elapsed() < Duration::from_secs(300),
            "the daemon does not finish its start"
        );
        sleep(Duration::from_millis(200));
    }
    println!(
        "the start took {:.1?}: oldest heartbeat {:.1?}, the agent opened the canary {} of {} \
         times, first after {first:.1?}",
        begun.elapsed(),
        seen.oldest,
        seen.opened,
        seen.asked
    );
    Ok((d, seen))
}

/// A daemon takes longer than `heartbeat_timeout_s` to attach its programs, as
/// on a host without free memory. What the last one left attached goes on
/// refusing until then. The core group is attached well within the timeout.
fn denials_continue_during_slow_start(ctx: &Ctx) -> Result<()> {
    const CFG: &str = "enforce_enabled = true\nheartbeat_timeout_s = 15\n";
    let policy = format!("{CANARY_CLASS}{ENFORCE_POLICY}");
    let d = begin(ctx, CFG, Some(&policy))?;
    let begun = Instant::now();
    let (d, seen) = slow_restart(ctx, d, CFG, Duration::from_secs(1))?;
    ensure!(
        begun.elapsed() > Duration::from_secs(25),
        "the start was not slow: {:?}",
        begun.elapsed()
    );
    ensure!(
        seen.opened == 0 && seen.oldest < Duration::from_secs(15),
        "enforcement stopped while the daemon started: opened {} of {} times, oldest \
         heartbeat {:.1?}",
        seen.opened,
        seen.asked,
        seen.oldest
    );
    end(d)
}

/// The same while the core group is attached, before which the daemon has no
/// programs of its own to beat for. Only the first daemon after one that ran
/// does so: when that one dies before its main loop, the next one lets the
/// heartbeat get too old, and the host fails open.
/// That next one beats as soon as its own core programs run, and goes on while
/// it attaches the others, for longer than one step may take.
fn denials_continue_during_slow_core_load(ctx: &Ctx) -> Result<()> {
    const CFG: &str = "enforce_enabled = true\nheartbeat_timeout_s = 4\n";
    const TIMEOUT: Duration = Duration::from_secs(4);
    // Five programs.
    const EACH: Duration = Duration::from_millis(1200);
    let policy = format!("{CANARY_CLASS}{ENFORCE_POLICY}");
    let d = begin(ctx, CFG, Some(&policy))?;
    let (mut d, seen) = slow_restart(ctx, d, CFG, EACH)?;
    ensure!(
        seen.opened == 0 && seen.oldest < TIMEOUT,
        "enforcement stopped while the daemon started: opened {} of {} times, oldest \
         heartbeat {:.1?}",
        seen.opened,
        seen.asked,
        seen.oldest
    );

    d.sigkill();
    let each = EACH.as_millis().to_string();
    let dies = ctx.start_daemon_with(CFG, &["--test-slow-attach-ms", &each]);
    sleep(Duration::from_secs(3));
    // Each program has to count as a step. Without that the beats end 90 s
    // (`STEP_MAX`) after the five core programs, and one is 35 s old after 145 s.
    let begun = Instant::now();
    let (d, seen) = slow_restart(ctx, dies, CFG, Duration::from_secs(4))?;
    ensure!(
        begun.elapsed() > Duration::from_secs(145),
        "the start was too short to tell: {:?}",
        begun.elapsed()
    );
    ensure!(
        seen.oldest < Duration::from_secs(35),
        "no beat for {:.1?}, though its core programs ran long before",
        seen.oldest
    );
    ensure!(
        seen.oldest > TIMEOUT && seen.opened > 0,
        "after a daemon that died while it loaded, the next one beat for the links of the one \
         before: oldest heartbeat {:.1?}, opened {} of {} times",
        seen.oldest,
        seen.opened,
        seen.asked
    );
    end(d)
}

/// A ring small enough to fill in a few hundred execs.
pub(super) const SMALL_RING: &str = "ringbuf_bytes = 65536\ncoverage_interval_s = 3600\n";
/// How long the ring is not read in the full-ring scenarios. The flood and
/// the opens that must meet a full ring happen within it.
pub(super) const RING_PAUSE: Duration = Duration::from_secs(20);
pub(super) const RING_PAUSE_ARGS: &[&str] = &["--test-pause-consumer-ms", "20000"];

fn dropped(status: &serde_json::Value, kind: &str) -> u64 {
    status["drops"][kind].as_u64().unwrap_or(0)
}

/// Floods execs into the unread ring until it refuses an exit record too.
/// Nothing leaves the ring while it is not read, so from then on it has no
/// room for an exit record (120 bytes), nor for a policy match (960).
pub(super) fn fill_ring(ctx: &Ctx) -> Result<()> {
    let full = |s: &serde_json::Value| dropped(s, "exec") > 0 && dropped(s, "exit") > 0;
    let ran = super::coverage::flood(|| ctx.status_json().is_ok_and(|s| full(&s)))?;
    let s = ctx.status_json()?;
    println!("ran {ran} execs of /bin/true; drops {}", s["drops"]);
    ensure!(full(&s), "the ring did not fill: drops {}", s["drops"]);
    ensure!(
        dropped(&s, "policy_match") == 0,
        "a policy match was dropped before any open: drops {}",
        s["drops"]
    );
    Ok(())
}

/// `pid`'s own exec was refused, so `EVENTS` was full when it started. Call
/// it once a later record has arrived.
pub(super) fn exec_was_refused(ctx: &Ctx, pid: u32) -> Result<()> {
    let execs = ctx.events_matching(|e| {
        e.event.action == "exec" && e.process.as_ref().is_some_and(|p| p.pid == pid)
    });
    ensure!(
        execs.is_empty(),
        "the exec of {pid} was recorded, so the ring was not full: {}",
        show(&execs[0])
    );
    Ok(())
}

/// Neither an alert nor a sequence was lost.
fn no_alert_lost(ctx: &Ctx) -> Result<()> {
    let s = ctx.status_json()?;
    ensure!(
        s["drops"]["policy_match"].as_u64() == Some(0) && s["drops"]["seq_gap"].as_u64() == Some(0),
        "want no lost alert and no gap: drops {}",
        s["drops"]
    );
    Ok(())
}

/// An alert raised while the ring is full is still delivered, through the
/// overflow ring; what is lost is telemetry. The tags are not lost with the
/// records either: an agent whose own exec was refused is still `AGENT` once
/// the ring is read again, and its next open is reported too.
fn policy_alert_survives_full_ring_tags_kept(ctx: &Ctx) -> Result<()> {
    use std::io::{BufRead, BufReader, Write};
    let d = begin_with(ctx, SMALL_RING, None, RING_PAUSE_ARGS)?;
    let ready = Instant::now();
    fill_ring(ctx)?;

    // One agent across the overflow: it opens the canary now, and again when
    // told to.
    let script = format!(
        "cat {CANARY} >/dev/null && echo opened; read go; cat {CANARY} >/dev/null; exit $?"
    );
    let mut agent = command(&[AGENT, "-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("spawning lt-agent")?;
    let agent_pid = agent.id();
    let mut line = String::new();
    BufReader::new(agent.stdout.take().context("no stdout")?).read_line(&mut line)?;
    ensure!(line.trim() == "opened", "the first open failed: {line:?}");
    in_pause(ready, RING_PAUSE)?;

    // An exec that arrives after the pause: the ring is being read again.
    sleep((RING_PAUSE + Duration::from_secs(2)).saturating_sub(ready.elapsed()));
    let mut marker = command(&["/bin/sh", "-c", "exit 0"]).spawn()?;
    let marker_pid = marker.id();
    marker.wait()?;
    ctx.wait_event(
        |e| e.event.action == "exec" && e.process.as_ref().is_some_and(|p| p.pid == marker_pid),
        EV,
    )
    .context("no exec record after the pause")?;
    exec_was_refused(ctx, agent_pid)?;

    agent.stdin.take().context("no stdin")?.write_all(b"go\n")?;
    let st = agent.wait()?;
    ensure!(st.success(), "the second open failed: {st}");
    let deadline = Instant::now() + EV;
    let all = loop {
        let all = ctx.events_matching(on_canary);
        if all.len() >= 2 || Instant::now() >= deadline {
            break all;
        }
        sleep(Duration::from_millis(100));
    };
    ensure!(
        all.len() == 2
            && all.iter().all(|e| {
                rule_id(e) == Some("audit.canary")
                    && super::lineage::tags(e).contains(&trueroot_events::Tag::Agent)
            }),
        "want both opens reported by audit.canary with AGENT, got {}: {}",
        all.len(),
        all.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    no_alert_lost(ctx)?;
    ctx.wait_event(
        |e| {
            super::coverage::is_coverage(e)
                && super::coverage::coverage(e).is_some_and(|c| {
                    c.kernel_drops.exec > 0
                        && c.kernel_drops.policy_match == 0
                        && c.status == trueroot_events::CoverageStatus::Degraded
                })
        },
        EV,
    )
    .context("no degraded coverage event that counts lost execs and no lost alert")?;
    end(d)
}

/// A full ring loses neither a denial nor its record, and past the room of
/// both rings a denial still holds: only its record is lost, and counted.
fn policy_deny_holds_in_full_ring(ctx: &Ctx) -> Result<()> {
    load_socket_diag();
    let d = begin_with(
        ctx,
        &format!("{SMALL_RING}enforce_enabled = true\n"),
        Some(&format!("{CANARY_CLASS}{ENFORCE_POLICY}")),
        RING_PAUSE_ARGS,
    )?;
    let ready = Instant::now();
    fill_ring(ctx)?;
    let (pid, code, err) = sh_in(AGENT, CAT_CANARY)?;
    println!("ring full: cat exited {code}: {}", err.trim());
    ensure!(
        code != 0 && err.contains("Permission denied"),
        "want EACCES with the ring full, cat exited {code}: {err}"
    );
    // One `cat` of the canary many times over, not redirections: some shells
    // open a refused file twice. The list is made here: NixOS has no `yes` in
    // the scenario PATH.
    let list = [CANARY; OPENS_PAST_ROOM].join(" ");
    let before = alerts_refused()?;
    let (_, code, err) = sh_in(AGENT, &format!("cat {list} >/dev/null; exit $?"))?;
    let lost = alerts_refused()? - before;
    let denied = err.matches("Permission denied").count();
    ensure!(
        denied == OPENS_PAST_ROOM,
        "want each of {OPENS_PAST_ROOM} opens past the room of both rings denied, got {denied}; \
         cat exited {code}: {}",
        err.lines().take(3).collect::<Vec<_>>().join(" | ")
    );
    in_pause(ready, RING_PAUSE)?;
    let e = ctx
        .wait_event(on_canary, RING_PAUSE.saturating_sub(ready.elapsed()) + EV)
        .context("no record of the denial that met a full ring")?;
    println!("after the pause: {}", show(&e));
    ensure!(
        e.event.outcome.as_deref() == Some("failure"),
        "want the denial's record: {}",
        show(&e)
    );
    exec_was_refused(ctx, pid)?;
    let opens = 1 + OPENS_PAST_ROOM;
    let (reported, _) = reported_and_counted(ctx, opens, lost, ready + RING_PAUSE + EV)?;
    ensure!(
        lost > 0 && reported + lost as usize == opens,
        "want some denials past the room of both rings, and every one reported or counted: \
         {reported} reported, {lost} counted of {opens}"
    );
    end(d)
}

/// Loads what the kernel would load by itself, each with an alert, when a
/// program first asks it for the open sockets. Lima's guest agent does that
/// once, some seconds after a boot, maybe in the middle of a full ring. Where
/// they are built in, nothing asks for them later either.
pub(super) fn load_socket_diag() {
    let mods = ["inet_diag", "tcp_diag", "udp_diag"];
    match Command::new("modprobe").arg("-a").args(mods).output() {
        Ok(o) if o.status.success() => {}
        Ok(o) => println!(
            "modprobe: {}: {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => println!("modprobe: {e}"),
    }
}

/// How many alerts both rings have refused: the kernel's own count, which
/// `status.json` follows a heartbeat later. It is of every kind of alert, and
/// any program that loads a module or a kernel program raises one. So a
/// scenario takes the difference over its own opens: only another alert
/// between the two readings can still spoil it.
fn alerts_refused() -> Result<u64> {
    let pin = Path::new(PIN_ROOT).join("maps").join(maps::DROPS);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    let drops: PerCpuArray<MapData, u64> =
        PerCpuArray::try_from(Map::PerCpuArray(data)).context("DROPS as PerCpuArray<u64>")?;
    let n = drops
        .get(&drop_idx::POLICY_MATCH, 0)
        .context("reading DROPS")?;
    Ok(n.iter().sum())
}

/// How many opens of the canary were reported, once they and the `lost` ones
/// add up to `opens` or at `deadline`, and how many alerts of every kind
/// `status.json` counts as lost: as many as the kernel.
fn reported_and_counted(
    ctx: &Ctx,
    opens: usize,
    lost: u64,
    deadline: Instant,
) -> Result<(usize, u64)> {
    loop {
        let counted = dropped(&ctx.status_json()?, "policy_match");
        let refused = alerts_refused()?;
        let reported = ctx.events_matching(on_canary).len();
        let done = reported + lost as usize >= opens && counted == refused;
        if done || Instant::now() >= deadline {
            println!(
                "{opens} opens: {reported} reported, {lost} refused by both rings; \
                 {refused} alerts refused in all"
            );
            ensure!(
                counted == refused,
                "status.json counts {counted} lost alerts, the kernel {refused}"
            );
            return Ok((reported, counted));
        }
        sleep(Duration::from_millis(500));
    }
}

/// Alerts past the room of both rings are lost, and each one is counted as a
/// lost alert: every open is either delivered or counted.
fn alert_overflow_is_counted(ctx: &Ctx) -> Result<()> {
    load_socket_diag();
    let d = begin_with(ctx, SMALL_RING, None, RING_PAUSE_ARGS)?;
    let ready = Instant::now();
    fill_ring(ctx)?;
    let before = alerts_refused()?;
    open_in_pause(ready, RING_PAUSE, &opens_past_room())?;
    let lost = alerts_refused()? - before;

    let deadline = ready + RING_PAUSE + EV;
    let (reported, counted) = reported_and_counted(ctx, OPENS_PAST_ROOM, lost, deadline)?;
    let s = ctx.status_json()?;
    ensure!(
        reported >= DELIVERED_AT_LEAST && lost > 0 && reported + lost as usize == OPENS_PAST_ROOM,
        "want every open reported or counted, at least {DELIVERED_AT_LEAST} reported and some \
         counted: {reported} reported, {lost} counted of {OPENS_PAST_ROOM}; drops {}",
        s["drops"]
    );
    ensure!(
        s["pipeline"]["queue_dropped_alerts"].as_u64() == Some(0)
            && s["pipeline"]["ecs"]["dropped_rate"].as_u64() == Some(0)
            && s["drops"]["seq_gap"].as_u64() == Some(0),
        "want no loss after the rings and no gap: pipeline {}, drops {}",
        s["pipeline"],
        s["drops"]
    );
    ctx.wait_event(
        |e| {
            super::coverage::is_coverage(e)
                && super::coverage::coverage(e).is_some_and(|c| {
                    c.kernel_drops.policy_match == counted
                        && c.status == trueroot_events::CoverageStatus::Degraded
                })
        },
        EV,
    )
    .with_context(|| format!("no degraded coverage event that counts {counted} lost alerts"))?;
    end(d)
}

/// How long the decoder takes no record in the full-queue scenarios, in the
/// first attempt ([`with_window`]). The flood and the opens that must meet a
/// full queue happen within it.
const QUEUE_PAUSE: Duration = Duration::from_secs(20);

/// A daemon whose decoder takes no record for `pause`, and when it was ready.
/// Its log is in the file `log` if given.
fn begin_queue_pause(
    ctx: &Ctx,
    pause: Duration,
    log: Option<&Path>,
) -> Result<(DaemonGuard, Instant)> {
    let ms = pause.as_millis().to_string();
    let args = ["--test-pause-decoder-ms", &ms];
    let d = begin_logged(ctx, "coverage_interval_s = 3600\n", None, &args, log)?;
    Ok((d, Instant::now()))
}

/// Floods execs until the pipeline queue, which the decoder does not empty
/// for `pause` from `ready` on, refuses a record. The reader keeps emptying
/// the ring, so the ring is not what is full.
fn fill_queue(ctx: &Ctx, ready: Instant, pause: Duration) -> Result<()> {
    let full = |s: &serde_json::Value| s["pipeline"]["queue_drops"].as_u64() > Some(0);
    let start = Instant::now();
    let ran = super::coverage::flood(|| {
        ready.elapsed() >= pause || ctx.status_json().is_ok_and(|s| full(&s))
    })?;
    let took = start.elapsed();
    let s = ctx.status_json()?;
    println!(
        "ran {ran} execs of /bin/true in {took:?}; queue_drops {}; drops {}",
        s["pipeline"]["queue_drops"], s["drops"]
    );
    // Past the pause the queue is emptied again, and the flood ends after
    // FLOOD_BUDGET: then the queue is not full because the host is slow.
    in_pause(ready, pause.min(super::coverage::FLOOD_BUDGET))?;
    ensure!(
        full(&s),
        "{ran} execs did not fill the queue: pipeline {}",
        s["pipeline"]
    );
    ensure!(
        dropped(&s, "policy_match") == 0,
        "the ring refused a policy match, so it was full too: drops {}",
        s["drops"]
    );
    Ok(())
}

/// Runs `script`, which opens the canary, in lt-agent while a daemon that
/// was ready at `ready` still pauses. Its pid.
fn open_in_pause(ready: Instant, pause: Duration, script: &str) -> Result<u32> {
    let (pid, code, err) = sh_in(AGENT, script)?;
    ensure!(code == 0, "opening the canary exited {code}: {err}");
    in_pause(ready, pause)?;
    Ok(pid)
}

/// The pause of a daemon that was ready at `ready` is not over: what was
/// done so far met a full ring or queue.
pub(super) fn in_pause(ready: Instant, pause: Duration) -> Result<()> {
    println!("done {:?} after the daemon was ready", ready.elapsed());
    // The pause began up to a second before `ready`.
    in_time(ready, pause.saturating_sub(Duration::from_secs(1)))
}

fn on_canary(e: &Event) -> bool {
    is_policy(e) && file_path(e) == Some(CANARY)
}

/// Exit records made before the slow stop. With as many forks they fit the
/// pipeline queue (4096), so none may be missing afterwards.
const QUEUED_EXITS: usize = 1000;
/// How long after SIGTERM the slow stop is probed: three times the heartbeat
/// timeout.
const STOP_PROBED: Duration = Duration::from_secs(3 * HEARTBEAT_TIMEOUT_S);

/// The canary is refused to a new tagged process and open to an untagged
/// one. The pid of the tagged shell, whose `cat` was refused.
fn refused_to_agent_only(when: &str) -> Result<u32> {
    let (pid, code, err) = sh_in(AGENT, CAT_CANARY)?;
    ensure!(
        code != 0 && err.contains("Permission denied"),
        "{when}: want EACCES for the tagged open, cat exited {code}: {err}"
    );
    let (_, code, err) = sh_in("/bin/sh", CAT_CANARY)?;
    ensure!(
        code == 0,
        "{when}: want success for the untagged open, cat exited {code}: {err}"
    );
    Ok(pid)
}

/// Age of the last heartbeat the daemon's main loop wrote to `status.json`.
fn main_loop_beat_age(ctx: &Ctx) -> Result<Duration> {
    let beat = ctx.status_json()?["heartbeat_ns"]
        .as_u64()
        .context("status.json has no heartbeat_ns")?;
    Ok(Duration::from_nanos(
        clock::boottime_ns()?.saturating_sub(beat),
    ))
}

/// The exits and policy matches in the event store since `since`.
fn stored(since: Timestamp) -> Result<Vec<Event>> {
    let (cfg, _) = Config::load(Path::new(CONFIG_PATH))?;
    let store = StoreReader::from_config(&cfg).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let mut rows = Vec::new();
    let scan = store
        .scan(
            since,
            Timestamp::now(),
            &["exit", "policy_match"],
            &mut |json| rows.push(serde_json::from_str(json)),
        )
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    for day in &scan.days {
        ensure!(day.error.is_none(), "reading the store: {day:?}");
    }
    rows.into_iter()
        .collect::<Result<_, _>>()
        .context("a stored event does not parse")
}

/// A stop that waits for its queue for longer than `heartbeat_timeout_s`
/// keeps enforcing meanwhile, and what was queued is stored before the
/// daemon exits.
///
/// The paused decoder keeps the records in the queue, and the stop waits
/// until they are written. Three things are checked with each open, or it
/// would prove nothing: the daemon still runs, its main loop (which writes
/// `status.json`) beats no more, and the queue is still not written.
fn denials_continue_during_slow_stop(ctx: &Ctx) -> Result<()> {
    let timeout = Duration::from_secs(HEARTBEAT_TIMEOUT_S);
    let since = Timestamp::now();
    let mut d = begin_with(
        ctx,
        &format!("enforce_enabled = true\n{}", heartbeat_cfg()),
        Some(&format!("{CANARY_CLASS}{ENFORCE_POLICY}")),
        &[
            "--test-pause-decoder-ms",
            &QUEUE_PAUSE.as_millis().to_string(),
        ],
    )?;
    let ready = Instant::now();
    let refused = refused_to_agent_only("daemon up")?;
    let exits = (0..QUEUED_EXITS)
        .map(|_| fork_and_exit())
        .collect::<Result<HashSet<u32>>>()?;
    let queued = |events: &[Event]| {
        events
            .iter()
            .filter(|e| e.event.action == "exit")
            .filter_map(|e| e.process.as_ref())
            .filter(|p| exits.contains(&p.pid))
            .map(|p| p.pid)
            .collect::<HashSet<u32>>()
            .len()
    };
    // The pause must last until the probes are over.
    in_pause(
        ready,
        QUEUE_PAUSE.saturating_sub(STOP_PROBED + Duration::from_secs(1)),
    )?;

    d.sigterm()?;
    let stop = Instant::now();
    let mut past_timeout = 0;
    while stop.elapsed() < STOP_PROBED {
        let age = main_loop_beat_age(ctx)?;
        let when = format!("{:?} after SIGTERM", stop.elapsed());
        let opened = refused_to_agent_only(&when);
        ensure!(
            d.is_running()?,
            "{when}: the daemon has exited, so the stop was not slow: nothing is tested"
        );
        opened?;
        let written = queued(&stored(since)?);
        ensure!(
            written == 0,
            "{when}: {written} queued exits are stored, so the stop no longer waits for them: \
             nothing is tested"
        );
        if age > timeout {
            past_timeout += 1;
        }
        sleep(Duration::from_millis(250));
    }
    let age = main_loop_beat_age(ctx)?;
    println!(
        "{past_timeout} probes past the timeout; the main loop's last beat is {age:?} old, \
         {:?} after SIGTERM",
        stop.elapsed()
    );
    ensure!(
        past_timeout > 0 && age > 2 * timeout,
        "the main loop beat {age:?} ago, so the daemon was not stopping: nothing is tested"
    );

    let st = d.wait_exit(Duration::from_secs(60))?;
    println!("the stop took {:?}", stop.elapsed());
    ensure!(st.success(), "the daemon exited {st} on SIGTERM");
    let events = stored(since)?;
    let written = queued(&events);
    ensure!(
        written == QUEUED_EXITS,
        "{written} of {QUEUED_EXITS} queued exits are stored"
    );
    ensure!(
        events.iter().any(|e| {
            on_canary(e)
                && effective(e) == Some(Effective::Denied)
                && e.process
                    .as_ref()
                    .and_then(|p| p.parent.as_ref())
                    .is_some_and(|p| p.pid == refused)
        }),
        "the denial from before the stop is not stored"
    );
    end(d)
}

/// How long the decoder takes nothing in [`stop_while_the_decoder_hangs`]: to
/// a stop that is for ever.
const HANG: Duration = Duration::from_secs(3600);
/// How long that stop may take: 30 s for the decoder, and the rest.
const HUNG_STOP: Duration = Duration::from_secs(45);

/// A decoder that hangs, with its queue full, does not keep the daemon from
/// stopping. Meanwhile the policy is enforced, and what the rings still have
/// comes with the next daemon.
fn stop_while_the_decoder_hangs(ctx: &Ctx) -> Result<()> {
    let cfg = format!(
        "enforce_enabled = true\ncoverage_interval_s = 3600\n{}",
        heartbeat_cfg()
    );
    let mut d = begin_with(
        ctx,
        &cfg,
        Some(&format!("{CANARY_CLASS}{ENFORCE_POLICY}")),
        &["--test-pause-decoder-ms", &HANG.as_millis().to_string()],
    )?;
    fill_queue(ctx, Instant::now(), HANG)?;
    // Its alert is held behind the queue, out of the ring.
    refused_to_agent_only("the queue is full")?;

    d.sigterm()?;
    let stop = Instant::now();
    let mut refused = Vec::new();
    while d.is_running()? {
        let at = stop.elapsed();
        let when = format!("{at:?} after SIGTERM");
        ensure!(at < HUNG_STOP, "{when}: still no stop");
        refused.push((at, refused_to_agent_only(&when)?));
        sleep(Duration::from_millis(250));
    }
    println!("the stop took {:?}", stop.elapsed());
    // What the reader had taken before it saw the stop is lost, and in the log.
    refused.retain(|(at, _)| *at > Duration::from_secs(1));
    ensure!(
        !refused.is_empty(),
        "the daemon stopped at once: nothing is tested"
    );
    let st = d.wait_exit(Duration::from_secs(1))?;
    ensure!(st.success(), "the daemon exited {st} on SIGTERM");

    let (d, _) = start_ready(ctx, &cfg, &[])?;
    // Not by the path: this daemon does not know the names of the policy that
    // was in force then.
    let of_the_stop = |e: &Event| {
        is_policy(e)
            && effective(e) == Some(Effective::Denied)
            && e.process
                .as_ref()
                .and_then(|p| p.parent.as_ref())
                .is_some_and(|p| refused.iter().any(|(_, pid)| p.pid == *pid))
    };
    let come = ctx.wait_events("denials of the stop", refused.len(), EV, of_the_stop);
    println!(
        "{} of {} denials came, the last: {}",
        come.len(),
        refused.len(),
        come.last().map_or_else(String::new, show)
    );
    if come.len() != refused.len() {
        println!("refused (after SIGTERM, shell): {refused:?}");
        for e in ctx.events_matching(is_policy) {
            println!("came: {}", show(&e));
        }
    }
    ensure!(
        come.len() == refused.len(),
        "{} of {} denials of the stop came with the next daemon",
        come.len(),
        refused.len()
    );
    end(d)
}

/// An alert raised while the pipeline queue is full is still delivered. What
/// the queue refuses is telemetry, and coverage reports it as that, and
/// `trueroot status` in its last line. After a stop the daemon's log has named
/// all of it.
fn policy_alert_survives_full_queue(ctx: &Ctx) -> Result<()> {
    let log = Path::new("/tmp/trueroot-vmtest-full-queue.log");
    with_window(QUEUE_PAUSE, |pause| {
        let result = alert_survives_full_queue(ctx, pause, log);
        print_log(log);
        result
    })
}

fn alert_survives_full_queue(ctx: &Ctx, pause: Duration, log: &Path) -> Result<()> {
    let (mut d, ready) = begin_queue_pause(ctx, pause, Some(log))?;
    fill_queue(ctx, ready, pause)?;
    let agent_pid = open_in_pause(ready, pause, CAT_CANARY)?;

    let e = ctx
        .wait_event(on_canary, pause.saturating_sub(ready.elapsed()) + EV)
        .context("no policy event for the open that met a full queue")?;
    println!("after the pause: {}", show(&e));
    ensure!(
        rule_id(&e) == Some("audit.canary")
            && super::lineage::tags(&e).contains(&trueroot_events::Tag::Agent),
        "want audit.canary with AGENT: {}",
        show(&e)
    );
    // The agent's exec record came before its alert, so had the queue taken
    // it, it would be here by now.
    let of_agent = ctx.events_matching(|e| {
        e.event.action == "exec" && e.process.as_ref().is_some_and(|p| p.pid == agent_pid)
    });
    ensure!(
        of_agent.is_empty(),
        "lt-agent's exec was recorded, so the queue was not full at the open: {}",
        show(&of_agent[0])
    );

    ctx.wait_event(
        |e| {
            super::coverage::is_coverage(e)
                && super::coverage::coverage(e).is_some_and(|c| {
                    c.userspace_drops.telemetry > 0
                        && c.userspace_drops.alerts == 0
                        && c.status == trueroot_events::CoverageStatus::Degraded
                })
        },
        EV,
    )
    .context("no degraded coverage event that counts lost telemetry and no lost alert")?;
    let s = ctx.status_json()?;
    ensure!(
        s["pipeline"]["queue_dropped_alerts"].as_u64() == Some(0),
        "want no alert dropped at the queue: pipeline {}",
        s["pipeline"]
    );
    // The feed's rate limit could have dropped the agent's exec as well, and
    // then its absence above says nothing about the queue.
    ensure!(
        s["pipeline"]["ecs"]["dropped_rate"].as_u64() == Some(0),
        "the ECS file's rate limit dropped events: pipeline {}",
        s["pipeline"]
    );
    let (_, text) = super::ecs::status_cli(ctx);
    let last = text.lines().next_back().unwrap_or_default();
    println!("the last line of trueroot status: {last}");
    // `s` can be a second older than the text.
    let counted = s["pipeline"]["queue_drops"].as_u64();
    let said = last
        .strip_prefix("LOST since the daemon started (")
        .and_then(|l| l.split_once("): ")?.1.split_once(" records of "))
        .and_then(|(n, _)| n.parse().ok());
    ensure!(
        said > Some(0) && said >= counted,
        "want LOST with a time and {counted:?} records in the last line of:\n{text}"
    );
    let all = ctx.events_matching(on_canary);
    ensure!(
        all.len() == 1,
        "want one policy event for the one open, got {}: {}",
        all.len(),
        all.iter().map(show).collect::<Vec<_>>().join("\n")
    );

    // The first line comes at once and the next a minute later, so what was
    // lost in between, the agent's exec at least, is for the stop to log.
    let before = lost_in_log(log)?;
    let stop = Instant::now();
    let st = d.sigterm_and_wait(Duration::from_secs(60))?;
    let after = lost_in_log(log)?;
    println!(
        "records lost: {said:?} in trueroot status, {before} in the log before the stop, {after} \
         after it; the stop took {:?}",
        stop.elapsed()
    );
    ensure!(st.success(), "the daemon exited {st} on SIGTERM");
    ensure!(
        Some(after) >= said,
        "the log names {after} lost records after the stop, trueroot status {said:?} before it"
    );
    end(d)
}

/// The records that the "LOST between" lines of the daemon's log add up to.
fn lost_in_log(log: &Path) -> Result<u64> {
    let text = fs::read_to_string(log).with_context(|| format!("reading {}", log.display()))?;
    let new = |l: &str| {
        let (_, rest) = l.split_once("LOST between ")?.1.split_once(": ")?;
        rest.split_once(" record")?.0.parse::<u64>().ok()
    };
    Ok(text.lines().filter_map(new).sum())
}

/// More opens than there is room for behind a full queue, or in `ALERTS`
/// behind a full `EVENTS`: 1 MiB each, or 1,092 and 1,083 policy matches of
/// 960 bytes.
const OPENS_PAST_ROOM: usize = 1500;
/// How many of them must be delivered at least: a little under those, in
/// case the record grows.
const DELIVERED_AT_LEAST: usize = 1000;

/// The opens in one process, without a fork: nothing but alerts.
fn opens_past_room() -> String {
    format!("i=0; while [ $i -lt {OPENS_PAST_ROOM} ]; do : <{CANARY} || exit 1; i=$((i+1)); done")
}

/// Alerts past the room behind a full queue are lost, and reported as lost
/// alerts, not as telemetry: every open is either delivered or counted.
fn alerts_past_the_queue_room_are_counted(ctx: &Ctx) -> Result<()> {
    with_window(QUEUE_PAUSE, |pause| {
        alerts_past_room_are_counted(ctx, pause)
    })
}

fn alerts_past_room_are_counted(ctx: &Ctx, pause: Duration) -> Result<()> {
    let (d, ready) = begin_queue_pause(ctx, pause, None)?;
    fill_queue(ctx, ready, pause)?;
    open_in_pause(ready, pause, &opens_past_room())?;

    let deadline = ready + pause + EV;
    let (reported, lost, s) = loop {
        let s = ctx.status_json()?;
        let lost = s["pipeline"]["queue_dropped_alerts"].as_u64().unwrap_or(0);
        let reported = ctx.events_matching(on_canary).len();
        if reported + lost as usize >= OPENS_PAST_ROOM || Instant::now() >= deadline {
            break (reported, lost, s);
        }
        sleep(Duration::from_millis(500));
    };
    println!("{OPENS_PAST_ROOM} opens: {reported} reported, {lost} dropped at the queue");
    ensure!(
        reported >= DELIVERED_AT_LEAST && lost > 0 && reported + lost as usize == OPENS_PAST_ROOM,
        "want every open reported or counted, at least {DELIVERED_AT_LEAST} reported and some \
         counted: {reported} reported, {lost} counted of {OPENS_PAST_ROOM}; pipeline {}",
        s["pipeline"]
    );
    ensure!(
        dropped(&s, "policy_match") == 0,
        "the ring refused a policy match: drops {}",
        s["drops"]
    );
    ctx.wait_event(
        |e| {
            super::coverage::is_coverage(e)
                && super::coverage::coverage(e).is_some_and(|c| {
                    c.userspace_drops.alerts == lost
                        && c.status == trueroot_events::CoverageStatus::Degraded
                })
        },
        EV,
    )
    .with_context(|| format!("no degraded coverage event that counts {lost} lost alerts"))?;
    end(d)
}

// ---------------------------------------------------------------------------
// Task 14 Steps 4-5

/// `Config::store_dir` with the default `state_dir`.
const STORE_DIR: &str = "/var/lib/trueroot/store";

/// `trueroot explain <id>` of the canary audit event names the rule, the
/// object class and the `lt-agent` that opened it. The store is written by
/// the daemon, so the read is retried briefly.
fn explain_end_to_end(ctx: &Ctx) -> Result<()> {
    // An earlier scenario can leave it at its size limit, and then it takes no
    // rows of processes.
    remove_dir(STORE_DIR)?;
    let d = begin(ctx, "", None)?;
    let e = agent_opens_canary(ctx)?;
    let id = e.event.id.to_string();
    let deadline = Instant::now() + Duration::from_secs(10);
    let out = loop {
        let out = ctx.trueroot_cli(&["explain", &id, "--config", CONFIG_PATH]);
        if out.status.success() || Instant::now() >= deadline {
            break out;
        }
        sleep(Duration::from_millis(100));
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("{stdout}");
    ensure!(
        out.status.success(),
        "explain {id} exited {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    for want in ["audit.canary", "trueroot-canary", "/usr/local/bin/lt-agent"] {
        ensure!(stdout.contains(want), "explain stdout lacks {want:?}");
    }
    end(d)
}

/// `trueroot plan` end to end: an audited open is recorded with its
/// opener, `plan` with an enforcing candidate lists it under the candidate's
/// rule without touching the policy directory, and applying that candidate
/// then denies the same open. The canary is replaced in between: `plan`
/// names it as not watched until the apply (issue 1).
fn plan_predicts_enforced_denials(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx, "enforce_enabled = true\n", None)?;
    let e = agent_opens_canary(ctx)?;
    ensure!(
        effective(&e) == Some(Effective::Audit),
        "the shipped rule audits: {}",
        show(&e)
    );
    // The shipped policy with its canary rule in enforce mode. Every class
    // stays as it is: a rule's signature covers all of them.
    let candidate = format!("{WORK}/candidate.toml");
    ensure!(
        SHIPPED_POLICY.contains(SHIPPED_CANARY_RULE),
        "the shipped policy's canary rule changed"
    );
    write(
        &candidate,
        &SHIPPED_POLICY.replacen(SHIPPED_CANARY_RULE, ENFORCE_POLICY, 1),
    )?;

    // The store is written by the daemon, so the read is retried briefly.
    let args = [
        "plan",
        "--since",
        "10m",
        "--policy",
        candidate.as_str(),
        "--json",
        "--config",
        CONFIG_PATH,
    ];
    // The candidate's canary rule in a list of the report.
    let canary = |list: &serde_json::Value| {
        list.as_array()
            .and_then(|rules| rules.iter().find(|r| r["rule"] == "enforce.canary"))
            .cloned()
            .unwrap_or_default()
    };
    let records = |v: &serde_json::Value| canary(&v["rules"])["records"].as_u64().unwrap_or(0);
    let recorded = |v: &serde_json::Value| {
        canary(&v["evidence"]["rules"])["recorded_reports"]
            .as_u64()
            .unwrap_or(0)
    };
    // The group that ends at this scenario's open. The store outlives the
    // daemon, so the window also holds the canary opens of scenarios that
    // ran earlier in the same VM, and the largest group may be theirs.
    let own = |v: &serde_json::Value| {
        canary(&v["rules"])["groups"]
            .as_array()
            .and_then(|groups| {
                groups
                    .iter()
                    .find(|g| g["last"].as_str().and_then(|t| t.parse().ok()) == Some(e.timestamp))
            })
            .cloned()
            .unwrap_or_default()
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    let (out, report) = loop {
        let out = ctx.trueroot_cli(&args);
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        if (!own(&report).is_null() && recorded(&report) > 0) || Instant::now() >= deadline {
            break (out, report);
        }
        sleep(Duration::from_millis(100));
    };
    println!("{report:#}");
    // 1: the daemon has just started, so the record does not cover the
    // ten minutes asked for.
    ensure!(
        matches!(out.status.code(), Some(0 | 1)),
        "plan exited {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let rule = &canary(&report["rules"]);
    ensure!(
        rule["rule"] == "enforce.canary" && rule["mode"] == "enforce" && records(&report) > 0,
        "plan does not list the open under the candidate's rule: {rule}"
    );
    let group = &own(&report);
    ensure!(
        !group.is_null(),
        "no group ends at the open of {}: {rule}",
        e.timestamp
    );
    ensure!(
        group["path"] == CANARY
            && group["hook"] == "file_open"
            && group["recorded"]["audit"].as_u64() > Some(0)
            && group["executable"]
                .as_str()
                .is_some_and(|x| x.ends_with("/cat")),
        "group: {group}"
    );
    // This daemon records the opener, so nothing is assumed.
    ensure!(
        group["opener_assumed"] == false && report["opener_assumed"] == 0,
        "the opener was not recorded: {group}"
    );
    // The candidate differs from the shipped policy in the canary rule's
    // id and mode only, which no signature covers: the daemon's coverage
    // reports list the rule's signature, so `plan` reads it as recorded.
    let watch = &canary(&report["evidence"]["rules"]);
    ensure!(
        watch["rule"] == "enforce.canary" && recorded(&report) > 0,
        "no coverage report lists the rule as recorded: {}",
        report["evidence"]
    );
    // `plan` reads: nothing was handed to the daemon.
    for name in ["active.toml", "pending.toml"] {
        ensure!(
            !Path::new(&format!("{POLICY_DIR}/{name}")).exists(),
            "plan left {POLICY_DIR}/{name}"
        );
    }

    // Another file at the canary's path: the kernel watches the old one.
    let entry = |v: &serde_json::Value| {
        v["unwatched"]
            .as_array()
            .and_then(|files| files.iter().find(|f| f["path"] == CANARY))
            .cloned()
    };
    let plan = || -> Result<(Option<i32>, serde_json::Value)> {
        let out = ctx.trueroot_cli(&args);
        let v = serde_json::from_slice(&out.stdout).context("the plan's JSON")?;
        Ok((out.status.code(), v))
    };
    ensure!(
        entry(&report).is_none(),
        "the canary is watched: {}",
        report["unwatched"]
    );
    let new = format!("{CANARY}.new");
    fs::write(&new, "new\n").with_context(|| format!("writing {new}"))?;
    fs::rename(&new, CANARY).with_context(|| format!("replacing {CANARY}"))?;
    let (code, v) = plan()?;
    println!("replaced: {:#} {:#}", v["unwatched"], v["incomplete"]);
    ensure!(
        code == Some(1) && entry(&v).is_some_and(|f| f["to"].is_null()),
        "plan exited {code:?} and does not name the replaced canary: {}",
        v["unwatched"]
    );

    // What `plan` predicted happens once the candidate is in force, to the
    // new file too.
    apply(ctx, &candidate)?;
    let (code, v) = plan()?;
    ensure!(
        code == Some(1) && entry(&v).is_some_and(|f| f["to"].is_string()),
        "plan exited {code:?}; the canary was not watched until the apply: {}",
        v["unwatched"]
    );
    let (_, code, err) = sh_in(AGENT, CAT_CANARY)?;
    ensure!(
        code != 0 && err.contains("Permission denied"),
        "the candidate is enforced, want EACCES; cat exited {code}: {err}"
    );
    end(d)
}

/// A file that an exclusion left out keeps that in the kernel when it is
/// renamed to a guarded name, until the next apply: `plan` names it, with
/// exit code 1. One that was guarded stays so under its new name, and is not
/// named. The next apply guards the file and loses its name, as it searches
/// no directory: `plan` then says that it does not know what was watched
/// before, and exits 1 until that time has left its window.
fn plan_names_a_file_renamed_into_a_class(ctx: &Ctx) -> Result<()> {
    // Reports every second, so that a few seconds are complete evidence.
    let cfg = "enforce_enabled = true\ncoverage_interval_s = 1\n";
    let d = begin(ctx, cfg, None)?;
    let keys = format!("{WORK}/keys");
    let file = |name: &str| format!("{keys}/{name}");
    for name in ["id_a", "note.pub"] {
        write(&file(name), "x\n")?;
    }
    let policy = format!("{WORK}/keys.toml");
    write(
        &policy,
        &format!(
            r#"version = 2

[[object_class]]
id = "keys"
hook = "file_open"
paths = ["{keys}/"]
exclude = ["*.pub"]

[[rule]]
id = "enforce.keys"
object_class = "keys"
tags = ["AGENT"]
action = "deny"
mode = "enforce"
"#
        ),
    )?;
    apply(ctx, &policy)?;
    let denied = |name: &str| -> Result<bool> {
        let (_, code, err) = sh_in(AGENT, &format!("cat {} >/dev/null; exit $?", file(name)))?;
        let denied = err.contains("Permission denied");
        ensure!((code != 0) == denied, "cat of {name} exited {code}: {err}");
        Ok(denied)
    };
    ensure!(denied("id_a")?, "id_a is not guarded");
    ensure!(!denied("note.pub")?, "note.pub is excluded");

    let args = [
        "plan",
        "--since",
        "5s",
        "--policy",
        policy.as_str(),
        "--json",
        "--config",
        CONFIG_PATH,
    ];
    let plan = || -> Result<(Option<i32>, serde_json::Value)> {
        let out = ctx.trueroot_cli(&args);
        let v = serde_json::from_slice(&out.stdout).context("the plan's JSON")?;
        Ok((out.status.code(), v))
    };
    let named = |v: &serde_json::Value| -> Vec<String> {
        let files = v["unwatched"].as_array().into_iter().flatten();
        files
            .filter_map(|f| f["path"].as_str().map(String::from))
            .collect()
    };
    let wait_complete = |when: &str| -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let (code, v) = plan()?;
            if code == Some(0) {
                ensure!(named(&v).is_empty(), "exit 0 with {}", v["unwatched"]);
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "plan exits {code:?} {when}: {:#}",
                v["incomplete"]
            );
            sleep(Duration::from_millis(500));
        }
    };
    // Complete before the rename, so that its exit code is about the rename.
    wait_complete("before the rename")?;

    for (from, to) in [("id_a", "id_b"), ("note.pub", "id_c")] {
        fs::rename(file(from), file(to)).with_context(|| format!("renaming {from}"))?;
    }
    let (code, v) = plan()?;
    println!(
        "renamed: exit {code:?} {:#} {:#}",
        v["unwatched"], v["incomplete"]
    );
    ensure!(
        code == Some(1) && named(&v) == [file("id_c")] && v["unwatched"][0]["to"].is_null(),
        "plan exited {code:?}, want 1 and {} alone: {:#}",
        file("id_c"),
        v["unwatched"]
    );
    // What it says is so.
    ensure!(denied("id_b")?, "id_b is not guarded after its rename");
    ensure!(
        !denied("id_c")?,
        "id_c is guarded: plan names it for nothing"
    );

    apply(ctx, &policy)?;
    let (code, v) = plan()?;
    println!(
        "applied: exit {code:?} {:#} {:#}",
        v["unwatched"], v["incomplete"]
    );
    ensure!(denied("id_c")?, "id_c is not guarded after the apply");
    let list = format!("{POLICY_DIR}/watched-files.json");
    let list = fs::read(&list).with_context(|| format!("reading {list}"))?;
    let list: serde_json::Value = serde_json::from_slice(&list).context("the daemon's list")?;
    let at = list["applied_at"].as_str().context("no applied_at")?;
    let unknown = format!("which files were watched is not known before {at}");
    let mut whys = v["incomplete"].as_array().into_iter().flatten();
    ensure!(
        code == Some(1) && named(&v).is_empty() && whys.any(|w| w == unknown.as_str()),
        "plan exited {code:?}, want 1, no file and {unknown:?}: {:#} {:#}",
        v["unwatched"],
        v["incomplete"]
    );
    wait_complete("long after the apply")?;
    end(d)
}

/// Socket inodes of `/proc/<pid>/fd` (links read `socket:[<inode>]`).
fn socket_inodes(pid: u32) -> Result<Vec<u64>> {
    let dir = format!("/proc/{pid}/fd");
    let mut v = Vec::new();
    for ent in fs::read_dir(&dir).with_context(|| format!("reading {dir}"))? {
        let Ok(target) = fs::read_link(ent?.path()) else {
            continue; // fd closed meanwhile
        };
        if let Some(n) = target
            .to_str()
            .and_then(|t| t.strip_prefix("socket:["))
            .and_then(|t| t.strip_suffix(']'))
        {
            v.push(n.parse()?);
        }
    }
    Ok(v)
}

/// Inodes listed in a `/proc/net/{tcp,tcp6,udp,udp6}` table (column 10).
fn net_inodes(table: &str) -> Result<Vec<u64>> {
    let path = format!("/proc/net/{table}");
    let body = fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    body.lines()
        .skip(1)
        .map(|l| {
            l.split_whitespace()
                .nth(9)
                .and_then(|f| f.parse().ok())
                .with_context(|| format!("{path}: no inode in {l:?}"))
        })
        .collect()
}

/// Spec P6: the daemon holds no inet socket.
fn daemon_has_no_inet_sockets(ctx: &Ctx) -> Result<()> {
    // Detector self-check: our own TCP listener must show up in /proc/net/tcp.
    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let mine = socket_inodes(std::process::id())?;
    ensure!(
        net_inodes("tcp")?.iter().any(|i| mine.contains(i)),
        "detector blind: own listener {probe:?} not found in /proc/net/tcp"
    );
    let d = begin(ctx, "", None)?;
    let socks = socket_inodes(d.pid())?;
    println!("daemon {} socket inodes: {socks:?}", d.pid());
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let net = net_inodes(table)?;
        let hit: Vec<_> = socks.iter().filter(|i| net.contains(i)).collect();
        ensure!(
            hit.is_empty(),
            "daemon socket inode(s) {hit:?} in /proc/net/{table}"
        );
    }
    end(d)
}

#[cfg(test)]
mod tests {
    use trueroot_common::CLASS_EXCLUDED;
    use trueroot_policy::{FsResolver, compile, parse};

    use super::*;

    /// What `links_of_others_change_no_class` expects, without the kernel, a
    /// second user, and four of the links: the hard link needs a directory of
    /// root's, and for the links to a directory, to `owner/linked` and into
    /// `owner/keys` it matters whose they are.
    #[test]
    fn links_policy_holds_the_same_files_with_and_without_links() {
        let t = tempfile::tempdir().unwrap();
        let at = |file: &str| t.path().join(file);
        for dir in [
            "private",
            "drop",
            "notes",
            "mounts",
            "spare",
            "dotfiles/keys",
        ] {
            for home in ["owner", "other"] {
                fs::create_dir_all(at(home).join(dir)).unwrap();
            }
        }
        for dir in ["held", "site/shared", "attic"] {
            fs::create_dir_all(at(dir)).unwrap();
        }
        for (file, _) in LINKS_FILES {
            fs::write(at(file), "").unwrap();
        }
        for (link, to) in LINKS_OWN {
            std::os::unix::fs::symlink(at(to), at(link)).unwrap();
        }
        fs::hard_link(at(LINKS_TWICE.1), at(LINKS_TWICE.0)).unwrap();
        let src = LINKS_POLICY.replace(LINKS, t.path().to_str().unwrap());
        let key = |path: &Path| fsid::inode_key_for(path).unwrap();
        for linked in [false, true] {
            if linked {
                for (link, to) in LINKS_SYMBOLIC {
                    std::os::unix::fs::symlink(at(to), at(link)).unwrap();
                }
            }
            let r = FsResolver::new(vec![at("owner"), at("other")]).unwrap();
            let c = compile(&parse(&src).unwrap(), &r).unwrap();
            // As the kernel looks: the file's own row, then its directory's.
            let class = |path: &Path| {
                let own = c.obj_class.iter().find(|r| r.0 == key(path)).map(|r| r.1);
                let dir = key(path.parent().unwrap());
                let dir = c.dir_class.iter().find(|r| r.0 == dir);
                own.or(dir.map(|r| r.1.class_id))
                    .filter(|id| *id != CLASS_EXCLUDED)
            };
            for (file, denied) in LINKS_FILES {
                let class = class(&at(file)).and_then(|id| c.class_name(id));
                let want = denied.then_some("links-private");
                assert_eq!(class, want, "{file}, linked {linked}: {:?}", c.warnings);
            }
        }
    }

    /// What `policy_loads_past_map_capacity` expects of each fill, without
    /// the kernel.
    #[test]
    fn room_policy_leaves_out_the_last_files_of_a_fill() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home");
        let fill = |dir: &str, suffix: &str| {
            fs::create_dir_all(home.join(dir)).unwrap();
            for i in ROOM_FIRST..=ROOM_LAST {
                fs::write(home.join(format!("{dir}/{i}{suffix}")), "").unwrap();
            }
        };
        let load = || {
            let r = FsResolver::new(vec![home.clone()]).unwrap();
            let c = compile(&parse(ROOM_POLICY).unwrap(), &r).unwrap();
            let warnings: Vec<String> = c.warnings.iter().map(ToString::to_string).collect();
            let row = |file: String| {
                let path = home.join(file);
                let key = c.obj_paths.iter().find(|(_, p)| *p == path)?.0;
                c.obj_class.iter().find(|(k, _)| *k == key).map(|r| r.1)
            };
            let rows = [
                row(format!("tree/{ROOM_FIRST}.pub")),
                row(format!("tree/{ROOM_LAST}.pub")),
                row(format!("found/{ROOM_FIRST}")),
                row(format!("found/{ROOM_LAST}")),
            ];
            (warnings.join("\n"), rows)
        };

        fill("tree", ".pub");
        let (warnings, rows) = load();
        assert_eq!(rows, [Some(CLASS_EXCLUDED), None, None, None]);
        assert!(!warnings.contains("object(s) did not fit"), "{warnings}");
        assert!(warnings.contains("excluded file(s) did not fit"));

        fill("found", "");
        let (warnings, rows) = load();
        assert_eq!(rows, [None, None, Some(1), None]);
        assert!(warnings.contains("object(s) did not fit"), "{warnings}");
        assert!(warnings.contains(&format!("{ROOM_FILES} excluded file(s) did not fit")));
    }
}
