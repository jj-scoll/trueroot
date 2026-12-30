//! Task 9 scenarios: lineage tags set at exec, inherited across fork,
//! thread creation and setuid exec, orphan detection, unsafe launches,
//! seeding of processes that predate the daemon, and survival across a
//! daemon restart.
//!
//! Every scenario installs the same test catalogue and fixture binaries,
//! starts a fresh daemon, runs its commands and asserts on the ECS exec
//! events. A scenario's own processes are told apart from the rest of the
//! guest by pid (the process it spawned) or by `lineage.chain` (its
//! descendants), never by executable name alone.
//!
//! Shells exec the last simple command of `sh -c` in place (bash, and dash
//! since 0.5.11), so a command that must run in a *child* process is
//! followed by `; exit 0`.

use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use trueroot::catalogue;
use trueroot_common::interp;
use trueroot_events::{AuditUser, EntityId, Event, MatchKind, Tag};

use super::Scenario;
use super::loader::{fresh, start_ready};
use crate::ctx::{Ctx, DaemonGuard};

pub const SCENARIOS: &[Scenario] = &[
    s("untagged_baseline", untagged_baseline),
    s("exec_names_login_user", exec_names_login_user),
    s("inherit_fork_exec", inherit_fork_exec),
    s("setuid_exec_keeps_tags", setuid_exec_keeps_tags),
    s("thread_inherits", thread_inherits),
    s("shebang_script_tagged", shebang_script_tagged),
    s("shebang_user_args_not_tagged", shebang_user_args_not_tagged),
    s("argv_interp_tagged", argv_interp_tagged),
    s("npx_and_pnpm_dlx_tagged", npx_and_pnpm_dlx_tagged),
    s("argv_matching_parity", argv_matching_parity),
    s("pkg_install_children_tagged", pkg_install_children_tagged),
    s("env_shebang_keeps_child_tags", env_shebang_keeps_child_tags),
    s("pkg_install_gate_kernel", pkg_install_gate_kernel),
    s("build_script_basename_tagged", build_script_basename_tagged),
    s(
        "pkg_manager_from_agent_keeps_agent",
        pkg_manager_from_agent_keeps_agent,
    ),
    s("orphan_reparent_to_init", orphan_reparent_to_init),
    s("orphan_reparent_to_subreaper", orphan_reparent_to_subreaper),
    s(
        "unsafe_launch_without_tty_tagged",
        unsafe_launch_without_tty_tagged,
    ),
    s(
        "renamed_agent_copy_not_tagged",
        renamed_agent_copy_not_tagged,
    ),
    s("root_home_agent_tagged", root_home_agent_tagged),
    s("tags_survive_daemon_restart", tags_survive_daemon_restart),
    s("preexisting_tree_seeded", preexisting_tree_seeded),
    s(
        "stale_mirror_row_not_inherited",
        stale_mirror_row_not_inherited,
    ),
    s(
        "stale_mirror_row_removed_by_fork",
        stale_mirror_row_removed_by_fork,
    ),
];

const fn s(name: &'static str, run: fn(&Ctx) -> Result<()>) -> Scenario {
    Scenario {
        name,
        distros: &[],
        run,
    }
}

/// How long an exec takes to reach the ECS file.
pub(super) const EV: Duration = Duration::from_secs(20);

/// Explicit, so the result does not depend on sudo's `secure_path`.
/// `/run/lt-pm` holds the PKG_MANAGER fixture (see [`PM_DIR`]).
pub(super) const PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/run/lt-pm";

pub(super) const AGENT: &str = "/usr/local/bin/lt-agent";
pub(super) const LT_NODE: &str = "/usr/local/bin/lt-node";
pub(super) const LT_NPX: &str = "/usr/local/bin/lt-npx";
const LT_PNPM: &str = "/usr/local/bin/lt-pnpm";
pub(super) const LT_NPM: &str = "/usr/local/bin/lt-npm";
pub(super) const LT_PM: &str = "/usr/local/bin/lt-pm";
const SUID_ID: &str = "/usr/local/bin/suid-id";
/// PKG_MANAGER is never granted on btrfs (Fedora's root) and only on
/// root-controlled paths, so its fixture lives on a tmpfs of its own under
/// `/run` (see [`mount_pm_dir`]).
pub(super) const PM_DIR: &str = "/run/lt-pm";
const OPT: &str = "/opt/lt";
pub(super) const WORK: &str = "/var/tmp/trueroot-lt";

/// Argv values the test catalogue tags AGENT, per interpreter class.
const ARGV_VALUES: &[(u32, &str)] = &[
    (interp::NODE, "/opt/lt/cli.js"),
    (interp::PYTHON, "lt_agent"),
    (interp::NPX, "@lt/agent"),
    (interp::PNPM, "@lt/agent"),
];

pub(super) const CATALOGUE: &str = r#"
search_paths = ["/usr/local/bin", "/usr/bin", "/run/lt-pm"]

[[interpreter]]
class = "node"
exe = ["lt-node"]

[[interpreter]]
class = "python"
exe = ["python3"]

[[interpreter]]
class = "npx"
exe = ["lt-npx"]

[[interpreter]]
class = "pnpm"
exe = ["lt-pnpm"]

[[entry]]
id = "lt-agent"
tags = ["AGENT"]
exe = ["lt-agent"]
scripts = ["/opt/lt/agent.sh", "/opt/lt/agent-child.sh", "/opt/lt/agent-text"]
unsafe_flags = ["--yolo", "--lt-flag-of-exactly-flag-max-bytes-48-long-xyzw"]
argv = [
    { interp = "node", value = "/opt/lt/cli.js" },
    { interp = "python", value = "lt_agent" },
    { interp = "npx", value = "@lt/agent" },
    { interp = "pnpm", value = "@lt/agent" },
]

[[entry]]
id = "lt-npm"
child_tags = ["PKG_INSTALL"]
exe = ["lt-npm"]

[[entry]]
id = "lt-npm-env"
child_tags = ["PKG_INSTALL"]
scripts = ["/opt/lt/npm-env"]

[[entry]]
id = "lt-pm"
child_tags = ["PKG_INSTALL"]
child_tags_when = ["install"]
exe = ["lt-pm"]

[[entry]]
id = "lt-dpkg"
tags = ["PKG_MANAGER"]
exe = ["lt-dpkg"]

[[entry]]
id = "cargo-build-script"
tags = ["PKG_INSTALL"]
basename = ["build-script-build"]
"#;

// ---------------------------------------------------------------------------
// Fixtures and helpers

pub(super) fn copy_exe(from: &str, to: &str, mode: u32) -> Result<()> {
    if let Some(dir) = Path::new(to).parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // Replace rather than overwrite: a running copy would give ETXTBSY.
    let _ = fs::remove_file(to);
    fs::copy(from, to).with_context(|| format!("copying {from} to {to}"))?;
    fs::set_permissions(to, fs::Permissions::from_mode(mode)).with_context(|| format!("chmod {to}"))
}

pub(super) fn write_exe(path: &str, text: &str) -> Result<()> {
    if let Some(dir) = Path::new(path).parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    fs::write(path, text).with_context(|| format!("writing {path}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("chmod {path}"))
}

/// Mounts a tmpfs on [`PM_DIR`] unless one is already there. `/run`
/// itself will not do: initramfs-tools (Debian, Ubuntu) mounts it
/// `noexec`, so exec of the fixture fails with EACCES.
fn mount_pm_dir() -> Result<()> {
    fs::create_dir_all(PM_DIR).with_context(|| format!("creating {PM_DIR}"))?;
    let own_mount = fs::metadata(PM_DIR)?.dev() != fs::metadata("/run")?.dev();
    if !own_mount {
        let c = |s: &str| CString::new(s).expect("no NUL");
        let (src, dst, fstype, opts) = (c("tmpfs"), c(PM_DIR), c("tmpfs"), c("mode=0755"));
        // SAFETY: all pointers are NUL-terminated strings that outlive the
        // call.
        let r = unsafe {
            libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                fstype.as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                opts.as_ptr().cast(),
            )
        };
        ensure!(
            r == 0,
            "mounting tmpfs on {PM_DIR}: {}",
            std::io::Error::last_os_error()
        );
    }
    fs::set_permissions(PM_DIR, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

pub(super) fn install_fixtures() -> Result<()> {
    for (to, from) in [
        (AGENT, "/bin/sh"),
        (LT_NODE, "/bin/sh"),
        (LT_NPM, "/bin/sh"),
        (LT_PM, "/bin/sh"),
        (LT_NPX, "/bin/true"),
        (LT_PNPM, "/bin/true"),
    ] {
        copy_exe(from, to, 0o755)?;
    }
    copy_exe("/usr/bin/id", SUID_ID, 0o4755)?;
    mount_pm_dir()?;
    copy_exe("/bin/true", &format!("{PM_DIR}/lt-dpkg"), 0o755)?;

    write_exe(&format!("{OPT}/agent.sh"), "#!/bin/sh\nexit 0\n")?;
    for script in ["agent-child.sh", "plain.sh"] {
        let text = "#!/bin/sh\n/opt/lt/pkg-child\nexit 0\n";
        write_exe(&format!("{OPT}/{script}"), text)?;
    }
    // In the catalogue, and no binary handler takes it.
    write_exe(&format!("{OPT}/agent-text"), "exit 0\n")?;
    write_exe(&format!("{OPT}/tool.py"), "#!/usr/bin/python3\npass\n")?;
    write_exe(
        &format!("{OPT}/tool-node"),
        &format!("#!{LT_NODE}\nexit 0\n"),
    )?;
    write_exe(&format!("{OPT}/cli.js"), "exit 0\n")?;
    write_exe(
        &format!("{OPT}/npm-env"),
        "#!/usr/bin/env lt-node\n/opt/lt/pkg-child\nexit 0\n",
    )?;
    copy_exe("/bin/true", &format!("{OPT}/pkg-child"), 0o755)?;
    copy_exe("/bin/true", &format!("{OPT}/gate-child"), 0o755)?;

    write_exe(
        &format!("{WORK}/gate/install"),
        "/opt/lt/gate-child\nexit 0\n",
    )?;
    write_exe(&format!("{WORK}/gate/test"), "/opt/lt/gate-child\nexit 0\n")?;
    let build = format!("{WORK}/target/debug/build/x-1");
    copy_exe("/bin/true", &format!("{build}/build-script-build"), 0o755)?;
    copy_exe("/bin/true", &format!("{build}/build-script-other"), 0o755)?;
    Ok(())
}

/// Clean slate, fixtures, test catalogue, and a daemon that has beaten
/// once (the catalogue is applied before the first heartbeat).
fn begin(ctx: &Ctx) -> Result<DaemonGuard> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    let (d, _) = start_ready(ctx, "", &[])?;
    Ok(d)
}

fn end(d: DaemonGuard) -> Result<()> {
    drop(d);
    fresh()
}

pub(super) fn command(argv: &[&str]) -> Command {
    let mut c = Command::new(argv[0]);
    c.args(&argv[1..])
        .env("PATH", PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

fn spawn(argv: &[&str]) -> Result<Child> {
    command(argv)
        .spawn()
        .with_context(|| format!("spawning {argv:?}"))
}

/// [`spawn`] with stdin a pipe, for a script that waits on `read -r _`
/// until the scenario drops the returned gate (EOF). A fixed `sleep` raced
/// the daemon's start, which grew by seconds when W4 added the net programs.
pub(super) fn spawn_gated(argv: &[&str]) -> Result<(Child, std::process::ChildStdin)> {
    let mut child = command(argv)
        .stdin(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {argv:?}"))?;
    let gate = child.stdin.take().context("child stdin not piped")?;
    Ok((child, gate))
}

/// Runs `argv` to completion (any exit status) and returns its pid.
pub(super) fn run(argv: &[&str]) -> Result<u32> {
    let mut c = spawn(argv)?;
    let pid = c.id();
    c.wait().with_context(|| format!("waiting for {argv:?}"))?;
    Ok(pid)
}

fn sh(script: &str) -> Result<u32> {
    run(&["/bin/sh", "-c", script])
}

pub(super) fn is_exec(e: &Event) -> bool {
    e.event.action == "exec"
}

fn exe_name(e: &Event) -> Option<&str> {
    let p = e.process.as_ref()?;
    Path::new(&p.executable).file_name()?.to_str()
}

pub(super) fn pid(e: &Event) -> Option<u32> {
    e.process.as_ref().map(|p| p.pid)
}

pub(super) fn entity(e: &Event) -> Result<EntityId> {
    e.process
        .as_ref()
        .map(|p| p.entity_id.clone())
        .context("exec event without process")
}

pub(super) fn tags(e: &Event) -> Vec<Tag> {
    e.lineage
        .as_ref()
        .and_then(|l| l.tags.clone())
        .unwrap_or_default()
}

fn has_tag(e: &Event, t: Tag) -> bool {
    tags(e).contains(&t)
}

pub(super) fn in_chain(e: &Event, root: &EntityId) -> bool {
    e.lineage.as_ref().is_some_and(|l| l.chain.contains(root))
}

pub(super) fn origin_kind(e: &Event, t: Tag) -> Option<MatchKind> {
    e.lineage
        .as_ref()?
        .tag_origin
        .iter()
        .find(|o| o.tag == t)
        .map(|o| o.match_kind)
}

pub(super) fn show(e: &Event) -> String {
    serde_json::to_string(e).unwrap_or_else(|err| format!("<unserializable: {err}>"))
}

/// The exec of `name` by process `pid` (an exec in place keeps the pid).
pub(super) fn exec_by_pid(ctx: &Ctx, pid_: u32, name: &str) -> Result<Event> {
    ctx.wait_event(
        |e| is_exec(e) && pid(e) == Some(pid_) && exe_name(e) == Some(name),
        EV,
    )
    .with_context(|| format!("exec of {name} by pid {pid_}"))
}

/// The exec of `name` by `root` or one of its descendants.
fn exec_under(ctx: &Ctx, root: &EntityId, name: &str) -> Result<Event> {
    ctx.wait_event(
        |e| is_exec(e) && exe_name(e) == Some(name) && in_chain(e, root),
        EV,
    )
    .with_context(|| format!("exec of {name} under {root}"))
}

fn expect_tags(e: &Event, want: &[Tag]) -> Result<()> {
    ensure!(
        tags(e) == want,
        "tags {:?}, want {want:?}; event: {}",
        tags(e),
        show(e)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Scenarios

/// A root process in the login of uid 4242 (what `sudo -i` leaves behind)
/// names it on its exec; one in no login names none, and neither does any on
/// a kernel without the field. The shell sets its own login uid, as
/// `pam_loginuid` does, and reports the session the kernel gave it.
fn exec_names_login_user(ctx: &Ctx) -> Result<()> {
    const UNSET: &str = "4294967295";
    let login = |uid: &str| -> Result<(Option<String>, Option<AuditUser>)> {
        let script = format!(
            "echo {uid} > /proc/self/loginuid || exit 9; read s < /proc/self/sessionid; \
             echo $s; exec sleep 0"
        );
        let child = command(&["/bin/sh", "-c", &script])
            .stdout(Stdio::piped())
            .spawn()?;
        let pid_ = child.id();
        let out = child.wait_with_output()?;
        ensure!(out.status.success(), "loginuid {uid}: {}", out.status);
        let session = String::from_utf8_lossy(&out.stdout).trim().to_string();
        // Busybox and uutils run `sleep` from a binary of another name.
        let e = ctx
            .wait_event(
                |e| {
                    is_exec(e)
                        && pid(e) == Some(pid_)
                        && e.process.as_ref().is_some_and(|p| p.args == ["sleep", "0"])
                },
                EV,
            )
            .with_context(|| format!("exec of sleep by pid {pid_}"))?;
        println!("loginuid {uid}: session {session}: {:?}", e.user);
        let user = e.user.context("exec without a user")?;
        ensure!(user.id == "0", "uid {} (want 0)", user.id);
        Ok(((session != UNSET).then_some(session), user.audit))
    };
    let d = begin(ctx)?;
    let (session, audit) = login("4242")?;
    let audit = audit.context("no user.audit in a login")?;
    ensure!(
        audit.id == "4242" && session.is_some() && audit.session_id == session,
        "{audit:?}, kernel session {session:?}"
    );
    let (_, audit) = login(UNSET)?;
    ensure!(audit.is_none(), "user.audit outside a login: {audit:?}");
    end(d)?;

    let (d, _) = start_ready(ctx, "", &["--test-unresolve-offset", "OFF_TASK_LOGINUID"])?;
    let (_, audit) = login("4242")?;
    ensure!(audit.is_none(), "user.audit without the offset: {audit:?}");
    end(d)
}

fn untagged_baseline(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&["/bin/sh", "-c", "true"])?;
    let e = exec_by_pid(ctx, p, "sh")?;
    expect_tags(&e, &[])?;
    end(d)
}

/// The exec of `name` whose argv contains `marker`.
pub(super) fn exec_with_arg(ctx: &Ctx, name: &str, marker: &str) -> Result<Event> {
    ctx.wait_event(
        |e| {
            is_exec(e)
                && exe_name(e) == Some(name)
                && e.process
                    .as_ref()
                    .is_some_and(|p| p.args.iter().any(|a| a == marker))
        },
        EV,
    )
    .with_context(|| format!("exec of {name} with argument {marker}"))
}

/// Context RULING 10 (review I2): lt-agent forks a subshell that never
/// execs, and the subshell forks `true`. `true`'s parent is the subshell
/// (a distinct process, known only from its fork record), its chain runs
/// lt-agent -> subshell -> true, and its inherited AGENT names lt-agent.
/// A subshell with two commands forks for the first in bash and dash; the
/// trailing `exit 0` keeps lt-agent from exec'ing the subshell in place.
fn inherit_fork_exec(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let marker = format!("lt-fork-{}", std::process::id());
    let p = run(&[AGENT, "-c", &format!("(/bin/true {marker}; :); exit 0")])?;
    let agent_id = entity(&exec_by_pid(ctx, p, "lt-agent")?)?;
    let e = exec_with_arg(ctx, "true", &marker)?;
    let me = entity(&e)?;
    ensure!(has_tag(&e, Tag::Agent), "true lacks AGENT: {}", show(&e));
    let parent = e
        .process
        .as_ref()
        .and_then(|p| p.parent.clone())
        .with_context(|| format!("true has no process.parent: {}", show(&e)))?;
    ensure!(
        parent.entity_id != agent_id && parent.pid != p,
        "true's parent {} should be the subshell, not lt-agent {agent_id}: {}",
        parent.entity_id,
        show(&e)
    );
    let chain = e
        .lineage
        .as_ref()
        .map(|l| l.chain.clone())
        .unwrap_or_default();
    ensure!(
        chain.len() >= 3
            && chain.ends_with(&[agent_id.clone(), parent.entity_id.clone(), me.clone()]),
        "chain {chain:?}, want [.., {agent_id}, {}, {me}]: {}",
        parent.entity_id,
        show(&e)
    );
    let first = e
        .lineage
        .as_ref()
        .and_then(|l| l.tag_origin.first())
        .with_context(|| format!("true has no tag_origin: {}", show(&e)))?;
    ensure!(
        first.tag == Tag::Agent && first.entity == agent_id && first.entity != me,
        "tag_origin[0] {} {:?} is not lt-agent {agent_id}: {}",
        first.entity,
        first.tag,
        show(&e)
    );
    end(d)
}

fn setuid_exec_keeps_tags(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&[AGENT, "-c", "sudo -n /usr/bin/id; /usr/local/bin/suid-id"])?;
    let root = entity(&exec_by_pid(ctx, p, "lt-agent")?)?;
    for name in ["id", "suid-id"] {
        let e = exec_under(ctx, &root, name)?;
        let euid = e
            .user
            .as_ref()
            .and_then(|u| u.effective.as_ref())
            .map(|u| u.id.as_str());
        ensure!(euid == Some("0"), "{name}: euid {euid:?}: {}", show(&e));
        ensure!(has_tag(&e, Tag::Agent), "{name} lacks AGENT: {}", show(&e));
    }
    end(d)
}

fn thread_inherits(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&[AGENT, "-c", "trueroot-vmtest helper thread-exec /bin/true"])?;
    let root = entity(&exec_by_pid(ctx, p, "lt-agent")?)?;
    let e = exec_under(ctx, &root, "true")?;
    ensure!(has_tag(&e, Tag::Agent), "true lacks AGENT: {}", show(&e));
    end(d)
}

fn shebang_script_tagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&["/opt/lt/agent.sh"])?;
    let e = exec_by_pid(ctx, p, "agent.sh")?;
    ensure!(
        has_tag(&e, Tag::Agent),
        "agent.sh lacks AGENT: {}",
        show(&e)
    );
    let k = origin_kind(&e, Tag::Agent);
    ensure!(
        k == Some(MatchKind::Script),
        "match_kind {k:?}: {}",
        show(&e)
    );
    end(d)
}

/// Review I3 (RULING 2: the class comes from m1): a script that is not in
/// the catalogue, run through a direct `#!` line naming a catalogued
/// interpreter, is not matched on its user arguments, even when one of
/// them is an argv value of that interpreter's class. The seed computes
/// the same from `/proc/<pid>/cmdline`: the token is the script path.
fn shebang_user_args_not_tagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    for (argv, cmdline, class) in [
        (
            &["/opt/lt/tool.py", "lt_agent"][..],
            &["/usr/bin/python3", "/opt/lt/tool.py", "lt_agent"][..],
            interp::PYTHON,
        ),
        (
            &["/opt/lt/tool-node", "/opt/lt/cli.js"][..],
            &[LT_NODE, "/opt/lt/tool-node", "/opt/lt/cli.js"][..],
            interp::NODE,
        ),
    ] {
        let raw: Vec<&[u8]> = cmdline.iter().map(|a| a.as_bytes()).collect();
        let tok = catalogue::argv_token(class, &raw);
        ensure!(
            tok.as_deref() != Some(argv[1].as_bytes()),
            "the seed would match {argv:?} on {:?}",
            argv[1]
        );
        let p = run(argv)?;
        let name = Path::new(argv[0]).file_name().unwrap().to_str().unwrap();
        let e = exec_by_pid(ctx, p, name)?;
        expect_tags(&e, &[]).with_context(|| format!("{argv:?}"))?;
    }
    end(d)
}

fn argv_interp_tagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    for (argv, name) in [
        (&[LT_NODE, "/opt/lt/cli.js"][..], "lt-node"),
        (&["/usr/bin/python3", "-m", "lt_agent"][..], ""),
    ] {
        let p = run(argv)?;
        let e = ctx
            .wait_event(
                |e| {
                    is_exec(e)
                        && pid(e) == Some(p)
                        && (name.is_empty() || exe_name(e) == Some(name))
                },
                EV,
            )
            .with_context(|| format!("exec of {argv:?}"))?;
        ensure!(
            has_tag(&e, Tag::Agent),
            "{argv:?} lacks AGENT: {}",
            show(&e)
        );
        let k = origin_kind(&e, Tag::Agent);
        ensure!(k == Some(MatchKind::Argv), "{argv:?}: match_kind {k:?}");
    }
    end(d)
}

fn npx_and_pnpm_dlx_tagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    for (argv, want) in [
        (&[LT_NPX, "-y", "@lt/agent@1.2.3"][..], &[Tag::Agent][..]),
        (&[LT_PNPM, "dlx", "@lt/agent"][..], &[Tag::Agent][..]),
        (&[LT_PNPM, "install"][..], &[][..]),
    ] {
        let p = run(argv)?;
        let name = Path::new(argv[0]).file_name().unwrap().to_str().unwrap();
        let e = exec_by_pid(ctx, p, name)?;
        expect_tags(&e, want).with_context(|| format!("{argv:?}"))?;
    }
    end(d)
}

fn argv_matching_parity(ctx: &Ctx) -> Result<()> {
    let long = format!("@lt/agent@{}", "x".repeat(130));
    let vectors: Vec<(u32, Vec<&str>)> = vec![
        (interp::NODE, vec![LT_NODE, "/opt/lt/cli.js"]),
        (interp::NODE, vec![LT_NODE, "--inspect", "/opt/lt/cli.js"]),
        (interp::NODE, vec![LT_NODE, "run", "/opt/lt/cli.js"]),
        (interp::NODE, vec![LT_NODE, "/opt/lt/other.js"]),
        (
            interp::NODE,
            vec![LT_NODE, "-a", "-b", "-c", "-d", "/opt/lt/cli.js"],
        ),
        (interp::NPX, vec![LT_NPX, "-y", "@lt/agent@1.2.3"]),
        (interp::NPX, vec![LT_NPX, "@lt/agentx"]),
        (interp::NPX, vec![LT_NPX, &long]),
        (interp::PNPM, vec![LT_PNPM, "dlx", "@lt/agent@latest"]),
        (interp::PNPM, vec![LT_PNPM, "install", "@lt/agent"]),
        (interp::PYTHON, vec!["/usr/bin/python3", "-m", "lt_agent"]),
        (interp::PYTHON, vec!["/usr/bin/python3", "-c", "pass"]),
    ];
    let d = begin(ctx)?;
    let mut pids = Vec::new();
    for (class, argv) in &vectors {
        let raw: Vec<&[u8]> = argv.iter().map(|a| a.as_bytes()).collect();
        let want = catalogue::argv_token(*class, &raw).is_some_and(|t| {
            ARGV_VALUES
                .iter()
                .any(|(c, v)| c == class && v.as_bytes() == t.as_slice())
        });
        pids.push((run(argv)?, want));
    }
    let (mut tagged, mut untagged, mut wrong) = (0, 0, Vec::new());
    for ((p, want), (_, argv)) in pids.iter().zip(&vectors) {
        let e = ctx
            .wait_event(|e| is_exec(e) && pid(e) == Some(*p), EV)
            .with_context(|| format!("exec of {argv:?}"))?;
        let got = has_tag(&e, Tag::Agent);
        println!("parity: {argv:?}: kernel {got}, catalogue::argv_token {want}");
        if got != *want {
            wrong.push(format!("{argv:?}: kernel {got}, userspace {want}"));
        }
        if *want {
            tagged += 1;
        } else {
            untagged += 1;
        }
    }
    ensure!(wrong.is_empty(), "kernel/userspace mismatch: {wrong:?}");
    ensure!(
        tagged > 0 && untagged > 0,
        "vectors must cover both outcomes ({tagged} tagged, {untagged} not)"
    );
    end(d)
}

fn pkg_install_children_tagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&[LT_NPM, "-c", "sh -c true; exit 0"])?;
    let npm = exec_by_pid(ctx, p, "lt-npm")?;
    ensure!(
        !has_tag(&npm, Tag::PkgInstall),
        "lt-npm itself has PKG_INSTALL: {}",
        show(&npm)
    );
    let e = exec_under(ctx, &entity(&npm)?, "sh")?;
    ensure!(
        has_tag(&e, Tag::PkgInstall),
        "sh lacks PKG_INSTALL: {}",
        show(&e)
    );
    end(d)
}

/// RULING 1: `#!/usr/bin/env node` scripts exec env and then the
/// interpreter; the interpreter's exec (no catalogue hit) must keep the
/// script's `child_tags`.
fn env_shebang_keeps_child_tags(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&["/opt/lt/npm-env"])?;
    let root = entity(&exec_by_pid(ctx, p, "npm-env")?)?;
    let e = exec_under(ctx, &root, "pkg-child")?;
    ensure!(
        has_tag(&e, Tag::PkgInstall),
        "pkg-child lacks PKG_INSTALL: {}",
        show(&e)
    );
    end(d)
}

fn pkg_install_gate_kernel(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    for (sub, want) in [("install", &[Tag::PkgInstall][..]), ("test", &[][..])] {
        let mut c = command(&[LT_PM, sub]);
        c.current_dir(format!("{WORK}/gate"));
        let mut child = c.spawn().context("spawning lt-pm")?;
        let p = child.id();
        child.wait()?;
        let root = entity(&exec_by_pid(ctx, p, "lt-pm")?)?;
        let e = exec_under(ctx, &root, "gate-child")?;
        expect_tags(&e, want).with_context(|| format!("lt-pm {sub}"))?;
    }
    end(d)
}

fn build_script_basename_tagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let build = format!("{WORK}/target/debug/build/x-1");
    let p = run(&[&format!("{build}/build-script-build")])?;
    let e = exec_by_pid(ctx, p, "build-script-build")?;
    expect_tags(&e, &[Tag::PkgInstall])?;
    let k = origin_kind(&e, Tag::PkgInstall);
    ensure!(
        k == Some(MatchKind::Basename),
        "match_kind {k:?}: {}",
        show(&e)
    );
    let p = run(&[&format!("{build}/build-script-other")])?;
    let e = exec_by_pid(ctx, p, "build-script-other")?;
    expect_tags(&e, &[])?;
    end(d)
}

fn pkg_manager_from_agent_keeps_agent(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&[AGENT, "-c", "lt-dpkg"])?;
    let root = entity(&exec_by_pid(ctx, p, "lt-agent")?)?;
    let e = exec_under(ctx, &root, "lt-dpkg")?;
    expect_tags(&e, &[Tag::Agent, Tag::PkgManager])?;
    end(d)
}

const ORPHAN_CMD: &str = "(sleep 0.5; exec /bin/true) & exit 0";

/// `true` was forked by lt-agent's subshell and exec'd after lt-agent
/// exited: AGENT and ORPHAN_OF, and `orphan_of` names lt-agent.
fn check_orphan(ctx: &Ctx, root: &EntityId) -> Result<()> {
    let agent = ctx
        .wait_event(
            |e| is_exec(e) && exe_name(e) == Some("lt-agent") && in_chain(e, root),
            EV,
        )
        .context("exec of lt-agent")?;
    let agent_id = entity(&agent)?;
    let e = exec_under(ctx, &agent_id, "true")?;
    ensure!(
        has_tag(&e, Tag::Agent) && has_tag(&e, Tag::OrphanOf),
        "true tags {:?}, want AGENT and ORPHAN_OF: {}",
        tags(&e),
        show(&e)
    );
    let orphan_of = e.lineage.as_ref().map(|l| l.orphan_of.clone());
    ensure!(
        orphan_of == Some(vec![agent_id.clone()]),
        "orphan_of {orphan_of:?}, want [{agent_id}] (the AGENT origin): {}",
        show(&e)
    );
    Ok(())
}

fn orphan_reparent_to_init(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&[AGENT, "-c", ORPHAN_CMD])?;
    let root = entity(&exec_by_pid(ctx, p, "lt-agent")?)?;
    check_orphan(ctx, &root)?;
    end(d)
}

fn orphan_reparent_to_subreaper(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let p = run(&[
        "/usr/local/bin/trueroot-vmtest",
        "helper",
        "subreaper",
        "--",
        AGENT,
        "-c",
        ORPHAN_CMD,
    ])?;
    let root = entity(&exec_by_pid(ctx, p, "trueroot-vmtest")?)?;
    check_orphan(ctx, &root)?;
    end(d)
}

fn unsafe_launch_without_tty_tagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    // No terminal on the agent or any ancestor: a transient unit, whose
    // parent is PID 1. Not `setsid` from here: the harness itself may run
    // under a terminal (the NixOS test driver's shell holds /dev/hvc0 as
    // its controlling terminal), and a terminal on an ancestor counts.
    run(&[
        "systemd-run",
        "--wait",
        "--pipe",
        "--quiet",
        "--collect",
        AGENT,
        "--yolo",
        "-c",
        "true",
        "notty-case",
    ])?;
    let e = exec_with_arg(ctx, "lt-agent", "notty-case")?;
    expect_tags(&e, &[Tag::Agent, Tag::AgentUnsafeLaunch]).context("no terminal")?;

    let p = run(&[
        "/usr/local/bin/trueroot-vmtest",
        "helper",
        "pty",
        "--",
        AGENT,
        "--yolo",
        "-c",
        "true",
    ])?;
    let root = entity(&exec_by_pid(ctx, p, "trueroot-vmtest")?)?;
    let e = exec_under(ctx, &root, "lt-agent")?;
    expect_tags(&e, &[Tag::Agent]).context("pty")?;

    // A terminal on an ancestor counts: `setsid` under an interactive
    // shell leaves the agent without one of its own, and is not unattended.
    let p = run(&[
        "/usr/local/bin/trueroot-vmtest",
        "helper",
        "pty",
        "--",
        "/bin/sh",
        "-c",
        "setsid -w lt-agent --yolo -c true; exit $?",
    ])?;
    let root = entity(&exec_by_pid(ctx, p, "trueroot-vmtest")?)?;
    let e = exec_under(ctx, &root, "lt-agent")?;
    expect_tags(&e, &[Tag::Agent]).context("setsid under a pty")?;

    // A daemonised launcher is not interactive: it left the terminal's
    // session, and by the time it execs the agent the shell that started
    // it has exited, so its ancestors are PID 1's. The shell stays half a
    // second, so the launcher has left its session before it exits.
    run(&[
        "/usr/local/bin/trueroot-vmtest",
        "helper",
        "pty",
        "--",
        "/bin/sh",
        "-c",
        "setsid -f /bin/sh -c 'sleep 2; exec lt-agent --yolo -c true orphan-case'; sleep 0.5",
    ])?;
    // Found by its last argument, not through the helper's chain: the
    // processes between the helper and the agent have exited by now.
    let e = ctx
        .wait_event(
            |e| {
                is_exec(e)
                    && exe_name(e) == Some("lt-agent")
                    && e.process
                        .as_ref()
                        .is_some_and(|p| p.args.iter().any(|a| a == "orphan-case"))
            },
            EV,
        )
        .context("exec of lt-agent by the orphaned launcher")?;
    ensure!(
        has_tag(&e, Tag::Agent) && has_tag(&e, Tag::AgentUnsafeLaunch),
        "orphaned launcher: tags {:?}, want AGENT and AGENT_UNSAFE_LAUNCH: {}",
        tags(&e),
        show(&e)
    );

    // Review I4: a 6000-byte argument (a long prompt) ahead of the flag,
    // which stays inside the argv[1..=8] window, does not hide it. The
    // marker goes before the prompt: the event's args are cut at 512 bytes.
    let prompt = "x".repeat(6000);
    run(&[
        "systemd-run",
        "--wait",
        "--pipe",
        "--quiet",
        "--collect",
        AGENT,
        "-c",
        "true",
        "long-case",
        &prompt,
        "--yolo",
    ])?;
    let e = exec_with_arg(ctx, "lt-agent", "long-case")?;
    expect_tags(&e, &[Tag::Agent, Tag::AgentUnsafeLaunch]).context("6000-byte argument")?;

    // A walk that cannot reach the flag at all (two arguments near
    // MAX_ARG_STRLEN) is counted, not silent.
    let big = "y".repeat(120_000);
    run(&["setsid", "-w", AGENT, "-c", "true", &big, &big, "--yolo"])?;
    let deadline = std::time::Instant::now() + EV;
    loop {
        let n = ctx.status_json()?["drops"]["argv_truncated"]
            .as_u64()
            .unwrap_or(0);
        if n >= 1 {
            println!("drops.argv_truncated = {n}");
            break;
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "drops.argv_truncated still {n} after an exec with 240 KB of argv"
        );
        sleep(Duration::from_millis(200));
    }
    end(d)
}

fn renamed_agent_copy_not_tagged(ctx: &Ctx) -> Result<()> {
    let d = begin(ctx)?;
    let _ = fs::remove_file("/usr/local/sbin/renamed");
    let p = sh("cp /usr/local/bin/lt-agent /usr/local/sbin/renamed && renamed -c true")?;
    let root = entity(&exec_by_pid(ctx, p, "sh")?)?;
    let e = exec_under(ctx, &root, "renamed")?;
    expect_tags(&e, &[])?;
    end(d)
}

/// The shipped catalogue finds an agent root installed for itself, directly
/// and through a Node version manager. A file named `dpkg` beside it is
/// root-controlled but gets no PKG_MANAGER.
fn root_home_agent_tagged(ctx: &Ctx) -> Result<()> {
    const CLAUDE: &str = "/root/.local/bin/claude";
    const CODEX: &str = "/root/.nvm/versions/node/v0.0.1/bin/codex";
    const DPKG: &str = "/root/.local/bin/dpkg";
    fresh()?;
    for exe in [CLAUDE, CODEX, DPKG] {
        copy_exe("/bin/true", exe, 0o755)?;
    }
    ctx.install_test_catalogue(catalogue::SHIPPED);
    let (d, _) = start_ready(ctx, "", &[])?;
    for (exe, name, want) in [
        (CLAUDE, "claude", &[Tag::Agent][..]),
        (CODEX, "codex", &[Tag::Agent]),
        (DPKG, "dpkg", &[]),
    ] {
        let p = run(&[exe])?;
        expect_tags(&exec_by_pid(ctx, p, name)?, want)?;
    }
    for exe in [CLAUDE, CODEX, DPKG] {
        fs::remove_file(exe).with_context(|| format!("removing {exe}"))?;
    }
    ctx.install_test_catalogue(CATALOGUE);
    end(d)
}

fn tags_survive_daemon_restart(ctx: &Ctx) -> Result<()> {
    let mut a = begin(ctx)?;
    let (mut child, gate) = spawn_gated(&[AGENT, "-c", "read -r _; exec /bin/true"])?;
    let p = child.id();
    let first = (|| -> Result<DaemonGuard> {
        let agent = exec_by_pid(ctx, p, "lt-agent")?;
        ensure!(
            has_tag(&agent, Tag::Agent),
            "lt-agent untagged: {}",
            show(&agent)
        );
        let st = a.sigterm_and_wait(Duration::from_secs(10))?;
        println!("first daemon exited: {st}");
        let (b, _) = start_ready(ctx, "", &[])?;
        drop(gate);
        Ok(b)
    })();
    let b = match first {
        Ok(b) => b,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let e = exec_by_pid(ctx, p, "true");
    let _ = child.wait();
    let e = e?;
    ensure!(
        has_tag(&e, Tag::Agent),
        "true lacks AGENT after restart: {}",
        show(&e)
    );
    end(b)
}

fn preexisting_tree_seeded(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install_fixtures()?;
    ctx.install_test_catalogue(CATALOGUE);
    // The agent waits on the gate, not a fixed time: the daemon takes about
    // 3 s to be ready since the inode hooks (2,962 ms on fedora) and longer
    // with the net programs, and an agent that had already exited by the
    // seed made this a race.
    let (mut child, gate) = spawn_gated(&[AGENT, "-c", "read -r _; exec /bin/true"])?;
    let p = child.id();
    // Let lt-agent exec before anything is attached.
    sleep(Duration::from_millis(300));
    let started = (|| -> Result<(DaemonGuard, Event)> {
        let t0 = std::time::Instant::now();
        let (d, _) = start_ready(ctx, "", &[])?;
        println!("daemon ready after {} ms", t0.elapsed().as_millis());
        drop(gate);
        let e = exec_by_pid(ctx, p, "true")?;
        Ok((d, e))
    })();
    // On a failed start the gate drops with the closure, so `wait` returns.
    let _ = child.wait();
    let (d, e) = started?;
    ensure!(has_tag(&e, Tag::Agent), "true lacks AGENT: {}", show(&e));
    let k = origin_kind(&e, Tag::Agent);
    ensure!(
        k == Some(MatchKind::Seed),
        "AGENT origin {k:?}, want Seed: {}",
        show(&e)
    );
    // Review I1: lt-agent's parent (this harness) predates the daemon too
    // and is still the parent, as a seeded cache entry.
    let me = std::process::id();
    let parent = e.process.as_ref().and_then(|p| p.parent.clone());
    ensure!(
        parent.as_ref().is_some_and(|p| p.pid == me),
        "process.parent {parent:?}, want the harness (pid {me}): {}",
        show(&e)
    );
    let chain = e
        .lineage
        .as_ref()
        .map(|l| l.chain.clone())
        .unwrap_or_default();
    ensure!(
        chain.len() >= 2 && parent.is_some_and(|p| chain[chain.len() - 2] == p.entity_id),
        "chain {chain:?} does not run through the seeded parent: {}",
        show(&e)
    );
    end(d)
}

type Mirror = aya::maps::HashMap<aya::maps::MapData, u32, trueroot_common::TaskLineage>;

/// The pinned `LINEAGE_BY_TGID`.
fn mirror() -> Result<Mirror> {
    use aya::maps::{Map, MapData};
    let pin = Path::new(crate::ctx::PIN_ROOT).join("maps/LINEAGE_BY_TGID");
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    Ok(Mirror::try_from(Map::from_map_data(data)?)?)
}

/// What an agent with this pid leaves behind when its exit is not seen.
fn plant_stale_row(m: &mut Mirror, pid: u32) -> Result<()> {
    // SAFETY: TaskLineage is plain integers; all-zero is valid.
    let mut stale: trueroot_common::TaskLineage = unsafe { std::mem::zeroed() };
    stale.tags = trueroot_common::tags::AGENT;
    stale.agent_session.root_tgid = pid;
    stale.agent_session.root_start_ns = 1;
    m.insert(&pid, &stale, 0).context("planting the stale row")
}

/// The same row while the programs run: a new process of an untagged parent
/// gets the pid, and the fork removes the row. Rows are planted for the next
/// pids the kernel gives out, and some processes started.
fn stale_mirror_row_removed_by_fork(ctx: &Ctx) -> Result<()> {
    const AHEAD: u32 = 400;
    const PROCS: usize = 10;

    let d = begin(ctx)?;
    let mut m = mirror()?;
    let last = run(&["/bin/true"])?;
    let planted: Vec<u32> = (last + 1..=last + AHEAD)
        .filter(|pid| !Path::new(&format!("/proc/{pid}")).exists())
        .collect();
    let started = (|| -> Result<Vec<u32>> {
        for pid in &planted {
            plant_stale_row(&mut m, *pid)?;
        }
        (0..PROCS).map(|_| run(&["/bin/true"])).collect()
    })();
    let left = planted.iter().filter(|pid| m.remove(pid).is_ok()).count();
    let reused: Vec<u32> = started?
        .into_iter()
        .filter(|pid| planted.contains(pid))
        .collect();
    println!(
        "{} rows planted, {left} left; pids that had one: {reused:?}",
        planted.len()
    );
    ensure!(!reused.is_empty(), "no process got a pid with a row");
    for pid in reused {
        expect_tags(&exec_by_pid(ctx, pid, "true")?, &[])?;
    }
    end(d)
}

/// Review I5: a `LINEAGE_BY_TGID` row left by a process that died while no
/// program was attached (the watchdog or a Tx daemon unpins only links)
/// must not tag the next process with that pid. The row is planted for a
/// live untagged process, which is what a reused pid looks like; the
/// daemon starting into that gap must drop it before attaching.
fn stale_mirror_row_not_inherited(ctx: &Ctx) -> Result<()> {
    let mut a = begin(ctx)?;
    let go = format!("{WORK}/go");
    let _ = fs::remove_file(&go);
    let script = format!("while [ ! -e {go} ]; do sleep 0.1; done; exec /bin/true");
    let mut victim = spawn(&["/bin/sh", "-c", &script])?;
    let vp = victim.id();
    let res = (|| -> Result<DaemonGuard> {
        a.sigterm_and_wait(Duration::from_secs(10))?;
        // The gap: no program attached.
        let links = Path::new(crate::ctx::PIN_ROOT).join("links");
        if links.exists() {
            fs::remove_dir_all(&links).context("removing the link pins")?;
        }
        plant_stale_row(&mut mirror()?, vp)?;
        let (b, _) = start_ready(ctx, "", &[])?;
        Ok(b)
    })();
    let _ = fs::write(&go, b"");
    let b = match res {
        Ok(b) => b,
        Err(e) => {
            let _ = victim.kill();
            let _ = victim.wait();
            return Err(e);
        }
    };
    let e = exec_by_pid(ctx, vp, "true");
    let _ = victim.wait();
    let _ = fs::remove_file(&go);
    expect_tags(&e?, &[])?;
    end(b)
}
