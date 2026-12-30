//! Whom an opener exception is for: the program a rule names, running its
//! own code. A process that only looks like that program must have the rule
//! applied to it, and one the sensor knows nothing about too; a program that
//! forks, maps the user's files as data, takes memory or was running before
//! the daemon keeps its exception.
//!
//! All of them act on the tree of the W1 scenarios. The change of exe is in
//! `exe_swap.rs`, the libraries and the mount in `fakes.rs`.

use std::os::unix::fs::chown;
use std::os::unix::process::CommandExt;
use std::process::{Child, Stdio};
use std::time::Duration;

use aya::maps::{HashMap as BpfHashMap, Map, MapData, MapError};
use trueroot_common::TaskLineage;
use trueroot_common::foreign::{StartRow, start_flag};
use trueroot_events::EntityId;

use super::super::loader::{earlier_release, print_log};
use super::fakes::{Owned, Segments, fork_library, overlay};
use super::*;

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "opener_that_changed_its_exe",
        distros: &[],
        run: opener_that_changed_its_exe,
    },
    Scenario {
        name: "opener_that_asks_whether_a_file_would_run",
        // The legs with Linux 6.14 or later.
        distros: &["fedora", "ubuntu2604"],
        run: opener_that_asks_whether_a_file_would_run,
    },
    Scenario {
        name: "opener_that_started_as_inode_0",
        distros: &[],
        run: opener_that_started_as_inode_0,
    },
    Scenario {
        name: "opener_that_forked",
        distros: &[],
        run: opener_that_forked,
    },
    Scenario {
        name: "opener_the_sensor_does_not_know",
        distros: &[],
        run: opener_the_sensor_does_not_know,
    },
    Scenario {
        name: "opener_from_before_the_daemon",
        distros: &[],
        run: opener_from_before_the_daemon,
    },
    Scenario {
        name: "opener_across_a_restart",
        distros: &[],
        run: |ctx| opener_across_a_restart(ctx, Links::Kept),
    },
    Scenario {
        name: "opener_across_a_restart_without_links",
        distros: &[],
        run: |ctx| opener_across_a_restart(ctx, Links::Removed),
    },
    Scenario {
        name: "opener_after_a_start_that_ended_early",
        distros: &[],
        run: opener_after_a_start_that_ended_early,
    },
    Scenario {
        name: "opener_while_the_daemon_starts",
        distros: &[],
        run: opener_while_the_daemon_starts,
    },
    // By name only (`BY_NAME_ONLY`): needs TRUEROOT_VMTEST_PREV_BIN.
    Scenario {
        name: "opener_across_an_upgrade",
        distros: &[],
        run: opener_across_an_upgrade,
    },
    // By name only too: it needs the same binary.
    Scenario {
        name: "opener_exec_cost_reported",
        distros: &[],
        run: opener_exec_cost_reported,
    },
    Scenario {
        name: "opener_after_a_skipped_exec",
        distros: &[],
        run: opener_after_a_skipped_exec,
    },
    Scenario {
        name: "opener_that_maps_memory",
        distros: &[],
        run: opener_that_maps_memory,
    },
    Scenario {
        name: "opener_with_a_library_on_an_overlay",
        distros: &[],
        run: opener_with_a_library_on_an_overlay,
    },
    Scenario {
        name: "opener_with_a_library_on_fuse",
        distros: &[],
        run: opener_with_a_library_on_fuse,
    },
    Scenario {
        name: "opener_with_a_library_without_code",
        distros: &[],
        run: opener_with_a_library_without_code,
    },
    Scenario {
        name: "opener_that_maps_its_data",
        // The legs whose image has git.
        distros: &["ubuntu2404", "ubuntu2404-nolsm", "ubuntu2604"],
        run: opener_that_maps_its_data,
    },
];

/// The ordinary user of these scenarios; no account needs to exist.
const USER: u32 = 1000;
/// `exe_swap.rs`: the exe was not changed.
const SETUP: i32 = 250;
/// [`W1_POLICY`] and what [`on_w1`] and a restart start the daemon with.
const ENFORCE: &str = "enforce_enabled = true\n";
/// [`AGENT`] on the tmpfs that has the other excepted programs: a rule that
/// enforces refuses an exception for a program on btrfs.
const TMPFS_AGENT: &str = "/run/lt-pm/lt-agent";

/// One command under `lt-agent`, and what came of it.
struct Ran {
    root: EntityId,
    code: i32,
    out: String,
    err: String,
}

fn run_as(ctx: &Ctx, uid: u32, script: &str) -> Result<Ran> {
    ended(ctx, uid, script, spawn_as(uid, script)?)
}

fn spawn_as(uid: u32, script: &str) -> Result<Child> {
    command(&[AGENT, "-c", &format!("{script}; exit $?")])
        .uid(uid)
        .gid(uid)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {script:?}"))
}

/// Waits for `child`, which [`spawn_as`] gave for `uid` and `script`.
fn ended(ctx: &Ctx, uid: u32, script: &str, child: Child) -> Result<Ran> {
    let pid = child.id();
    let got = child.wait_with_output()?;
    let ran = Ran {
        root: entity(&exec_by_pid(ctx, pid, "lt-agent")?)?,
        code: got.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&got.stdout).trim().into(),
        err: String::from_utf8_lossy(&got.stderr).trim().into(),
    };
    println!(
        "uid {uid}: {script}: exit {} {:?} {:?}",
        ran.code, ran.out, ran.err
    );
    Ok(ran)
}

/// The policy record of what `ran` opened: what came of the rule, and
/// whether an exception was void.
fn record(ctx: &Ctx, ran: &Ran) -> Result<(Option<Effective>, bool)> {
    record_of(ctx, |e| in_chain(e, &ran.root))
}

fn record_of(ctx: &Ctx, who: impl Fn(&Event) -> bool) -> Result<(Option<Effective>, bool)> {
    let e = ctx
        .wait_event(|e| is_policy(e) && who(e), EV)
        .context("no policy record of the open")?;
    println!("  record: {}", show(&e));
    let opener = e.lineage.as_ref().and_then(|l| l.opener.as_ref());
    Ok((effective(&e), opener.is_some_and(|o| o.foreign_code)))
}

/// Runs `body` against the W1 tree with `policy` and cleans up after it,
/// whatever it returned. `body` gets what an enforce rule comes to on this
/// leg where nothing exempts the process, and gives what did not hold.
fn on_w1(
    ctx: &Ctx,
    policy: &str,
    body: impl FnOnce(&Ctx, Effective) -> Result<Vec<String>>,
) -> Result<()> {
    let policy = policy.replace("MODE", "enforce");
    let d = w1_begin_with(ctx, ENFORCE, &policy, &[])?;
    let failed = ruled(ctx).and_then(|r| body(ctx, r));
    w1_end(d)?;
    let failed = failed?;
    ensure!(failed.is_empty(), "did not hold: {}", failed.join("; "));
    Ok(())
}

/// What an enforce rule comes to on this leg where nothing exempts the
/// process.
fn ruled(ctx: &Ctx) -> Result<Effective> {
    Ok(if ctx.status_json()?["tier"] == "T2" {
        Effective::Denied
    } else {
        Effective::Audit
    })
}

/// [`W1_POLICY`] with `openers` in place of [`LT_HEAD`].
fn excepting(openers: &[&str]) -> String {
    W1_POLICY.replace(&format!("[\"{LT_HEAD}\"]"), &format!("{openers:?}"))
}

/// A process can point `/proc/self/exe` at another program, as an ordinary
/// user too. The exception goes by the program it was started as: the rule
/// applies to a process that took on the excepted program's name.
fn opener_that_changed_its_exe(ctx: &Ctx) -> Result<()> {
    on_w1(ctx, W1_POLICY, |ctx, ruled| {
        let mine = w("out/mine");
        copy_exe(VMTEST, &mine, 0o755)?;
        chown(&mine, Some(USER), Some(USER))?;
        let mut failed = Vec::new();
        for uid in [0, USER] {
            failed.extend(swapped(ctx, ruled, uid, &mine, "exe-swap")?);
        }
        Ok(failed)
    })
}

/// Runs `mine`, a copy of this program, as `uid`: once as itself, and once
/// with its exe changed to [`LT_HEAD`] by the helper `how`. A guest may refuse
/// a user that change, and there is nothing to judge then; Fedora allows it.
fn swapped(ctx: &Ctx, ruled: Effective, uid: u32, mine: &str, how: &str) -> Result<Vec<String>> {
    let key = w("cred/key");
    let plain = run_as(ctx, uid, &format!("{mine} helper fsop read {key}"))?;
    let got = record(ctx, &plain)?;
    ensure!(got == (Some(ruled), false), "as itself: {got:?}");

    let ran = run_as(ctx, uid, &format!("{mine} helper {how} {key} {LT_HEAD}"))?;
    if ran.code == SETUP && uid == USER {
        ensure!(ctx.distro != "fedora", "uid {uid}, {how}: {}", ran.err);
        println!(
            "uid {uid}, {how}: not applicable: the kernel refuses the exe change ({})",
            ran.err
        );
        return Ok(Vec::new());
    }
    ensure!(
        ran.out.contains(&format!("exe: {LT_HEAD}")),
        "uid {uid} did not change its exe"
    );
    ensure!(
        how != "exe-swap-check" || ran.out.ends_with("check: 0"),
        "uid {uid}: the kernel did not answer 0"
    );
    let got = record(ctx, &ran)?;
    if got == (Some(ruled), true) {
        return Ok(Vec::new());
    }
    Ok(vec![format!(
        "uid {uid} passes for another program ({how}): {got:?}"
    )])
}

/// The kernel answers the question whether it would run a file as it answers
/// an exec that succeeded. That starts no program: a process that changed its
/// exe before stays what it was started as, and a real exec of the excepted
/// program still gives the exception.
fn opener_that_asks_whether_a_file_would_run(ctx: &Ctx) -> Result<()> {
    install_fixtures()?;
    on_w1(ctx, W1_POLICY, |ctx, ruled| {
        let (key, mine) = (w("cred/key"), w("out/mine"));
        copy_exe(VMTEST, &mine, 0o755)?;
        chown(&mine, Some(USER), Some(USER))?;
        let mut failed = Vec::new();
        for uid in [0, USER] {
            failed.extend(swapped(ctx, ruled, uid, &mine, "exe-swap-check")?);
            let real = run_as(ctx, uid, &format!("{LT_HEAD} -c1 {key}"))?;
            let got = record(ctx, &real)?;
            if got != (Some(Effective::Excepted), false) {
                failed.push(format!("uid {uid}, the excepted program itself: {got:?}"));
            }
        }
        Ok(failed)
    })
}

/// The server of a FUSE mount picks the inode numbers, and 0 is what a file
/// without an inode has. A program that was started from such a file was
/// started as another one than the excepted all the same.
fn opener_that_started_as_inode_0(ctx: &Ctx) -> Result<()> {
    on_w1(ctx, W1_POLICY, |ctx, ruled| {
        let mut failed = Vec::new();
        for uid in [0, USER] {
            let program = fs::read(VMTEST)?;
            let mount = Owned::mount(&w(&format!("out/fuse-{uid}")), uid, program)?;
            let mine = mount.path(Owned::NUMBER_0);
            failed.extend(swapped(ctx, ruled, uid, &mine, "exe-swap")?);
        }
        Ok(failed)
    })
}

/// A child was started as its parent was: the excepted program keeps its
/// exception in a fork, and a process that changed its exe gets none by one.
fn opener_that_forked(ctx: &Ctx) -> Result<()> {
    install_fixtures()?;
    copy_exe("/bin/sh", LT_SH, 0o755)?;
    on_w1(ctx, &excepting(&[LT_HEAD, LT_SH]), |ctx, ruled| {
        let (key, mine) = (w("cred/key"), w("out/mine"));
        copy_exe(VMTEST, &mine, 0o755)?;
        chown(&mine, Some(USER), Some(USER))?;
        let mut failed = swapped(ctx, ruled, 0, &mine, "exe-swap-fork")?;
        let ran = run_as(ctx, 0, &format!("{LT_SH} -c '(read x <{key}); exit $?'"))?;
        let got = record(ctx, &ran)?;
        if got != (Some(Effective::Excepted), false) {
            failed.push(format!("a fork of the excepted program: {got:?}"));
        }
        Ok(failed)
    })
}

/// An excepted program under `lt-agent` that reads the key once told to.
struct Waiting {
    child: Child,
    script: String,
    go: String,
}

impl Waiting {
    fn start(ctx: &Ctx, name: &str) -> Result<Self> {
        Self::start_by(ctx, name, "exec")
    }

    /// `exec` is the command that runs the program in the place of the shell
    /// it is in, so that the reader has the pid of the child.
    fn start_by(ctx: &Ctx, name: &str, exec: &str) -> Result<Self> {
        Self::start_in(ctx, name, exec, LT_SH)
    }

    /// `shell` is the program that waits and reads.
    fn start_in(ctx: &Ctx, name: &str, exec: &str, shell: &str) -> Result<Self> {
        let (key, go) = (w("cred/key"), w(&format!("out/go-{name}")));
        let wait = format!("while [ ! -e {go} ]; do sleep 0.1; done; read x <{key}");
        let script = format!("{exec} {shell} -c '{wait}'");
        let child = spawn_as(0, &script)?;
        exec_by_pid(ctx, child.id(), "sh")?;
        Ok(Self { child, script, go })
    }

    /// [`Self::start_by`], and the program runs itself again when it is told to.
    fn start_twice(ctx: &Ctx, name: &str, exec: &str) -> Result<(Again, Self)> {
        let again = Again {
            told: w(&format!("out/again-{name}")),
        };
        let first = format!(
            "{exec} {LT_SH} -c 'while [ ! -e {} ]; do sleep 0.1; done; unset LD_PRELOAD; \
             exec \"$@\"' sh",
            again.told
        );
        let one = Self::start_by(ctx, name, &first)?;
        Ok((again, one))
    }

    /// `mine`, a copy of this program, which has made [`LT_HEAD`] its exe.
    fn start_swapped(name: &str, mine: &str) -> Result<Self> {
        let (key, go) = (w("cred/key"), w(&format!("out/go-{name}")));
        let script = format!("exec {mine} helper exe-swap-wait {key} {LT_HEAD} {go}");
        let child = spawn_as(0, &script)?;
        let exe = format!("/proc/{}/exe", child.id());
        until("the change of the exe", || {
            Ok(fs::read_link(&exe)? == std::path::Path::new(LT_HEAD))
        })?;
        Ok(Self { child, script, go })
    }

    fn read(self, ctx: &Ctx) -> Result<(Option<Effective>, bool)> {
        let reader = self.child.id();
        write(&self.go, "")?;
        // Not `ended`: a start of the daemon removes the events of before, and
        // with them the one of its exec.
        let got = self.child.wait_with_output()?;
        println!("{}: {}", self.script, got.status);
        record_of_pid(ctx, reader)
    }
}

/// Tells one of [`Waiting::start_twice`] to run its program again.
struct Again {
    told: String,
}

impl Again {
    /// Returns when it has.
    fn now(self, one: &Waiting) -> Result<()> {
        write(&self.told, "")?;
        let cmdline = format!("/proc/{}/cmdline", one.child.id());
        until("the second program", || {
            Ok(!String::from_utf8_lossy(&fs::read(&cmdline)?).contains(&self.told))
        })
    }
}

/// By pid: a daemon that found the process running may put its start, which
/// is in the entity id, at another time than one that saw it.
fn record_of_pid(ctx: &Ctx, pid: u32) -> Result<(Option<Effective>, bool)> {
    record_of(ctx, |e| e.process.as_ref().is_some_and(|p| p.pid == pid))
}

/// Waits up to [`EV`] for `done`.
fn until(what: &str, done: impl Fn() -> Result<bool>) -> Result<()> {
    let end = std::time::Instant::now() + EV;
    while !done()? {
        ensure!(std::time::Instant::now() < end, "waited for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn map_pin(name: &str) -> std::path::PathBuf {
    std::path::Path::new(crate::ctx::PIN_ROOT).join(format!("maps/{name}"))
}

/// A pinned map with a row for each process.
fn pinned<V: aya::Pod>(name: &str) -> Result<BpfHashMap<MapData, u32, V>> {
    let pin = map_pin(name);
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    Ok(BpfHashMap::try_from(Map::from_map_data(data)?)?)
}

/// The pinned `FOREIGN_CODE`.
fn starts() -> Result<BpfHashMap<MapData, u32, StartRow>> {
    pinned("FOREIGN_CODE")
}

/// Whether the programs stay attached while the daemon is down.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Links {
    Kept,
    Removed,
}

/// Stops the daemon `d`, runs `meanwhile`, and puts a new one in its place.
fn restart(
    ctx: &Ctx,
    d: &mut DaemonGuard,
    links: Links,
    meanwhile: impl FnOnce() -> Result<()>,
) -> Result<()> {
    restart_with(ctx, d, links, &[], meanwhile)
}

/// [`restart`], the new one with `args`.
fn restart_with(
    ctx: &Ctx,
    d: &mut DaemonGuard,
    links: Links,
    args: &[&str],
    meanwhile: impl FnOnce() -> Result<()>,
) -> Result<()> {
    d.sigterm_and_wait(Duration::from_secs(10))?;
    let pins = std::path::Path::new(crate::ctx::PIN_ROOT).join("links");
    if links == Links::Removed && pins.exists() {
        fs::remove_dir_all(&pins).context("removing the link pins")?;
    }
    meanwhile()?;
    *d = start_ready(ctx, ENFORCE, args)?.0;
    Ok(())
}

/// Without a row of its own a process has no exception: the map was full,
/// or a program that writes it did not run. A row about another address
/// space, from before an exec that nobody saw, is not its own.
fn opener_the_sensor_does_not_know(ctx: &Ctx) -> Result<()> {
    install_fixtures()?;
    copy_exe("/bin/sh", LT_SH, 0o755)?;
    on_w1(ctx, &excepting(&[LT_SH]), |ctx, ruled| {
        let mut rows = starts()?;
        let mut failed = Vec::new();
        for name in ["known", "no-row", "another-mm"] {
            let waiting = Waiting::start(ctx, name)?;
            let pid = waiting.child.id();
            let row = rows.get(&pid, 0).context("the row of a running program")?;
            match name {
                "no-row" => rows.remove(&pid)?,
                "another-mm" => {
                    let mm = row.mm ^ 0x1000;
                    rows.insert(&pid, &StartRow { mm, ..row }, 0)?;
                }
                _ => {}
            }
            let want = if name == "known" {
                (Some(Effective::Excepted), false)
            } else {
                (Some(ruled), true)
            };
            let got = waiting.read(ctx)?;
            if got != want {
                failed.push(format!("{name}: {got:?}, want {want:?}"));
            }
        }
        Ok(failed)
    })
}

/// A program that got its lineage from a version whose records this one does
/// not have, as after an upgrade, has no exception, for nobody knows what it
/// loaded. It has one again when it is started again.
fn opener_from_before_the_daemon(ctx: &Ctx) -> Result<()> {
    with_waiting(ctx, |ctx, d, waiting| {
        waiting.push(("before", true, Waiting::start(ctx, "before")?));
        let (again, one) = Waiting::start_twice(ctx, "started-again", "exec")?;
        waiting.push(("started-again", false, one));
        restart(ctx, d, Links::Removed, || {
            fs::remove_file(map_pin("FOREIGN_CODE")).context("removing the map")
        })?;
        let mut failed = without_rows(waiting)?;
        again.now(&waiting[1].2)?;
        failed.extend(vouched_for(&waiting[1])?);
        Ok(failed)
    })
}

/// Which of those that wait have a row, though this version saw none start.
fn without_rows(waiting: &Waits) -> Result<Vec<String>> {
    let rows = starts()?;
    let row = |one: &Waiting| rows.get(&one.child.id(), 0).ok();
    let with = waiting
        .iter()
        .filter_map(|(name, _, one)| Some((name, row(one)?)));
    Ok(with.map(|(name, r)| format!("{name}: {r:?}")).collect())
}

/// What is wrong with the row of one whose exec the sensor saw.
fn vouched_for((name, _, one): &(&str, bool, Waiting)) -> Result<Option<String>> {
    let row = starts()?.get(&one.child.id(), 0).ok();
    println!("{name}: {row:?}");
    let known = row.is_some_and(|r| r.mm != 0 && r.flags == start_flag::KNOWN);
    Ok((!known).then(|| format!("{name} has no record of its start: {row:?}")))
}

/// What waits in a scenario: its name and whether its exception must be void.
type Waits = Vec<(&'static str, bool, Waiting)>;

/// Runs `body`, which starts programs and restarts the daemon, and then has
/// each of them read the key. `body` gives what did not hold.
fn with_waiting(
    ctx: &Ctx,
    body: impl FnOnce(&Ctx, &mut DaemonGuard, &mut Waits) -> Result<Vec<String>>,
) -> Result<()> {
    with_waiting_from(ctx, &[LT_HEAD, LT_SH], ctx, body)
}

/// [`with_waiting`], where `first` starts the daemon and `openers` are
/// excepted.
fn with_waiting_from(
    first: &Ctx,
    openers: &[&str],
    ctx: &Ctx,
    body: impl FnOnce(&Ctx, &mut DaemonGuard, &mut Waits) -> Result<Vec<String>>,
) -> Result<()> {
    install_fixtures()?;
    copy_exe("/bin/sh", LT_SH, 0o755)?;
    let policy = excepting(openers).replace("MODE", "enforce");
    let mut d = w1_begin_with(first, ENFORCE, &policy, &[])?;
    let mut waiting = Vec::new();
    let held = ruled(ctx).and_then(|ruled| {
        let mut failed = body(ctx, &mut d, &mut waiting)?;
        while let Some((name, void, one)) = waiting.pop() {
            let want = if void { ruled } else { Effective::Excepted };
            let got = one.read(ctx)?;
            if got != (Some(want), void) {
                failed.push(format!("{name}: {got:?}, want {want:?}"));
            }
        }
        Ok(failed)
    });
    for (_, _, one) in &mut waiting {
        let _ = one.child.kill();
        let _ = one.child.wait();
    }
    let failed = held?;
    w1_end(d)?;
    ensure!(failed.is_empty(), "did not hold: {}", failed.join("; "));
    Ok(())
}

/// A daemon start must not forget what the kernel recorded: a process that
/// loaded a user's library or changed its exe before it stays without an
/// exception, and so does what it forks meanwhile. So does one with lineage
/// that the kernel has no start of. The rows of processes that ended while no
/// program was attached go.
fn opener_across_a_restart(ctx: &Ctx, links: Links) -> Result<()> {
    install_fixtures()?;
    copy_exe("/bin/sh", TMPFS_AGENT, 0o755)?;
    with_waiting_from(
        ctx,
        &[LT_HEAD, LT_SH, TMPFS_AGENT],
        ctx,
        |ctx, d, waiting| across_a_restart(ctx, d, links, waiting),
    )
}

/// The body of [`opener_across_a_restart`].
fn across_a_restart(
    ctx: &Ctx,
    d: &mut DaemonGuard,
    links: Links,
    waiting: &mut Waits,
) -> Result<Vec<String>> {
    let (users, mine) = (w("out/users.so"), w("out/mine"));
    fs::copy(libm()?, &users)?;
    chown(&users, Some(USER), Some(USER))?;
    copy_exe(VMTEST, &mine, 0o755)?;

    // A process without its row gets no new one, whatever it did before.
    let preload = format!("export LD_PRELOAD={users}; exec");
    for (name, exec) in [
        ("known", "exec"),
        ("no-row", "exec"),
        ("no-row-no-mirror", "exec"),
        ("marked-no-mirror", &*preload),
        ("marked", &*preload),
        ("marked-no-row", &*preload),
    ] {
        let one = Waiting::start_by(ctx, name, exec)?;
        let pid = one.child.id();
        waiting.push((name, name != "known", one));
        if name.starts_with("marked") {
            until("the mark", || {
                let row = starts()?.get(&pid, 0)?;
                Ok(row.flags & start_flag::FOREIGN != 0)
            })?;
        }
    }
    waiting.push(("changed", true, Waiting::start_swapped("changed", &mine)?));
    // It forks a reader once there is a file `fork`, and waits for it. An
    // agent, so that the next start gives the reader lineage.
    let (fork, forked) = (w("out/fork"), w("out/forked"));
    let (key, go) = (w("cred/key"), w("out/go-forks"));
    let script = format!(
        "{preload} {TMPFS_AGENT} -c 'while [ ! -e {fork} ]; do sleep 0.1; done; \
         (while [ ! -e {go} ]; do sleep 0.1; done; read x <{key}) & \
         echo $! >{forked}.part; mv {forked}.part {forked}; wait'"
    );
    let mut forks = spawn_as(0, &script)?;
    until("the mark", || {
        let row = starts()?.get(&forks.id(), 0);
        Ok(row.is_ok_and(|r| r.flags & start_flag::FOREIGN != 0))
    })?;

    let mut gone = command(&["/bin/true"]).spawn()?;
    gone.wait()?;
    restart(ctx, d, links, || {
        let mut mirror = pinned::<TaskLineage>("LINEAGE_BY_TGID")?;
        let mut rows = starts()?;
        if links == Links::Removed {
            rows.insert(&gone.id(), &rows.get(&waiting[0].2.child.id(), 0)?, 0)?;
        }
        for (name, void, one) in &*waiting {
            let pid = one.child.id();
            if name.ends_with("no-mirror") {
                mirror.remove(&pid)?;
            }
            if name.contains("no-row") {
                rows.remove(&pid)?;
            }
            println!("{name}: pid {pid}, void {void}");
        }
        if links == Links::Removed {
            no_programs(ctx)?;
        }
        write(&fork, "")?;
        until("the fork", || Ok(fs::exists(&forked)?))
    })?;
    let mut failed = Vec::new();
    let left = starts()?.get(&gone.id(), 0);
    if !matches!(left, Err(MapError::KeyNotFound)) {
        failed.push(format!("the row of an ended process stayed: {left:?}"));
    }
    // It has the code of the one that forked it, seen or not.
    let reader: u32 = fs::read_to_string(&forked)?.trim().parse()?;
    println!("forked: pid {reader}, {:?}", starts()?.get(&reader, 0));
    write(&go, "")?;
    forks.wait()?;
    let got = record_of_pid(ctx, reader)?;
    if !got.1 {
        failed.push(format!("forked while the daemon was down: {got:?}"));
    }
    Ok(failed)
}

/// A start that makes the map of the records, as the first one after an upgrade
/// does, and ends before its programs are pinned: they go with it, and what a
/// process loads from then on is on no record. The next start finds the map.
fn opener_after_a_start_that_ended_early(ctx: &Ctx) -> Result<()> {
    const MAPPER: &str = "/run/lt-pm/opener/mapper";
    install_fixtures()?;
    copy_exe(VMTEST, MAPPER, 0o755)?;
    with_waiting_from(ctx, &[LT_SH, MAPPER], ctx, |ctx, d, waiting| {
        let file = |name: &str| w(&format!("out/{name}"));
        let (users, key, go) = (file("users.so"), w("cred/key"), file("go-early"));
        let (run, load, ready) = (file("run"), file("load"), file("ready"));
        fs::copy(libm()?, &users)?;
        chown(&users, Some(USER), Some(USER))?;
        let script = format!(
            "while [ ! -e {run} ]; do sleep 0.1; done; \
             exec {MAPPER} helper map-tracked {key} {users} {ready} {go} {load}"
        );
        let child = spawn_as(0, &script)?;
        let pid = child.id();
        waiting.push(("early", true, Waiting { child, script, go }));
        exec_by_pid(ctx, pid, "lt-agent")?;

        let links = std::path::Path::new(crate::ctx::PIN_ROOT).join("links");
        d.sigterm_and_wait(Duration::from_secs(10))?;
        fs::remove_dir_all(&links).context("removing the link pins")?;
        fs::remove_file(map_pin("FOREIGN_CODE")).context("removing the map")?;
        no_programs(ctx)?;
        *d = ctx.start_daemon_with(ENFORCE, &[]);
        // The exec program is the last of those that make a record. A program
        // it sees gets one.
        until("the programs of the start", || {
            let mut probe = command(&[AGENT, "-c", "sleep 0.2; exit"]).spawn()?;
            std::thread::sleep(Duration::from_millis(100));
            let seen = starts().is_ok_and(|rows| rows.get(&probe.id(), 0).is_ok());
            probe.wait()?;
            Ok(seen)
        })?;
        write(&run, "")?;
        until("the record of the program", || {
            let row = starts()?.get(&pid, 0);
            Ok(row.is_ok_and(|r| r.mm != 0 && r.flags == start_flag::KNOWN))
        })?;
        d.sigkill();
        ensure!(!links.exists(), "the start was over: this run says nothing");
        no_programs(ctx)?;
        write(&load, "")?;
        until("the library", || Ok(fs::exists(&ready)?))?;
        println!("early: pid {pid}, {:?}", starts()?.get(&pid, 0));
        *d = start_ready(ctx, ENFORCE, &[])?.0;
        println!("early: pid {pid}, {:?}", starts()?.get(&pid, 0));
        Ok(Vec::new())
    })
}

/// Waits until the kernel has removed the programs of the last run, which it
/// does a while after their links.
fn no_programs(ctx: &Ctx) -> Result<()> {
    let left = settle(ctx, |n| n == 0);
    ensure!(
        left == 0,
        "{left} programs of the last run are still loaded"
    );
    Ok(())
}

/// The daemon gives a running process its lineage early in its start. From
/// then on what the process loads must count, whether it maps a library itself
/// or runs a program with one: both do so here at once, while the daemon still
/// attaches programs.
fn opener_while_the_daemon_starts(ctx: &Ctx) -> Result<()> {
    const MAPPER: &str = "/run/lt-pm/opener/mapper";
    install_fixtures()?;
    copy_exe("/bin/sh", LT_SH, 0o755)?;
    copy_exe(VMTEST, MAPPER, 0o755)?;
    let policy = excepting(&[LT_SH, MAPPER]).replace("MODE", "enforce");
    let mut d = w1_begin_with(ctx, ENFORCE, &policy, &[])?;
    let mut children = Vec::new();
    let failed =
        ruled(ctx).and_then(|ruled| while_it_starts(ctx, &mut d, ruled, MAPPER, &mut children));
    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
    let failed = failed?;
    w1_end(d)?;
    ensure!(failed.is_empty(), "did not hold: {}", failed.join("; "));
    Ok(())
}

/// The body of [`opener_while_the_daemon_starts`]. What it started is in
/// `children`.
fn while_it_starts(
    ctx: &Ctx,
    d: &mut DaemonGuard,
    ruled: Effective,
    mapper: &str,
    children: &mut Vec<Child>,
) -> Result<Vec<String>> {
    let (key, go) = (w("cred/key"), w("out/go"));
    let library = |name: &str, uid: u32| -> Result<String> {
        let to = w(&format!("out/{name}.so"));
        fs::copy(libm()?, &to)?;
        chown(&to, Some(uid), Some(uid))?;
        Ok(to)
    };
    let (users, roots) = (library("users", USER)?, library("roots", 0)?);
    let wait = format!("while [ ! -e {go} ]; do sleep 0.1; done; read x <{key}");
    let ready = |name: &str| w(&format!("out/ready-{name}"));
    let maps = |name: &str, library: &str| {
        let ready = ready(name);
        format!("{mapper} helper map-tracked {key} {library} {ready} {go}")
    };
    let runs = |name: &str, library: &str| {
        let ready = ready(name);
        format!(
            "{mapper} helper when-tracked {ready} -- \
             /usr/bin/env LD_PRELOAD={library} {LT_SH} -c '{wait}'"
        )
    };
    let cases = [
        ("maps-roots", maps("maps-roots", &roots), false),
        ("maps-users", maps("maps-users", &users), true),
        // The daemon's mount table does not have its mounts.
        (
            "own-mounts",
            format!("unshare -m {}", maps("own-mounts", &roots)),
            false,
        ),
        ("runs-roots", runs("runs-roots", &roots), false),
        ("runs-users", runs("runs-users", &users), true),
    ];
    // Without the programs of the last run nothing gives them lineage before
    // the daemon does.
    restart(ctx, d, Links::Removed, || {
        no_programs(ctx)?;
        for (_, script, _) in &cases {
            children.push(spawn_as(0, script)?);
        }
        std::thread::sleep(Duration::from_secs(1));
        ensure!(
            cases
                .iter()
                .all(|(name, ..)| !fs::exists(ready(name)).unwrap_or(true)),
            "one had lineage before the daemon started"
        );
        Ok(())
    })?;
    let mut pids = Vec::new();
    for (name, ..) in &cases {
        // Later than this it proves nothing about the start.
        let pid = fs::read_to_string(ready(name))
            .with_context(|| format!("{name} did not get to it while the daemon started"))?;
        let pid: u32 = pid.parse()?;
        println!("{name}: pid {pid}, {:?}", starts()?.get(&pid, 0));
        pids.push(pid);
    }
    write(&go, "")?;
    let mut failed = Vec::new();
    for ((name, _, void), pid) in cases.iter().zip(pids) {
        let want = if *void { ruled } else { Effective::Excepted };
        let got = record_of_pid(ctx, pid)?;
        if got != (Some(want), *void) {
            failed.push(format!("{name}: {got:?}, want {want:?}"));
        }
    }
    Ok(failed)
}

/// The version before had marks in a map of another layout, which this one
/// replaces with an empty one. No program that was running has an exception,
/// whether it was marked or not, and the log says so. Each has one again when
/// it is started again.
///
/// Then the earlier version is put back. It starts with an empty map too: an
/// exception that was void counts again, as docs/usage.md says. After another
/// upgrade no program from before has one.
fn opener_across_an_upgrade(ctx: &Ctx) -> Result<()> {
    let (prev, from, to) = earlier_release(ctx)?;
    println!("upgrade from {from} to {to}");
    with_waiting_from(&prev, &[LT_HEAD, LT_SH], ctx, |ctx, d, waiting| {
        let users = w("out/users.so");
        fs::copy(libm()?, &users)?;
        chown(&users, Some(USER), Some(USER))?;
        let preload = format!("export LD_PRELOAD={users}; exec");
        waiting.push(("known", true, Waiting::start(ctx, "known")?));
        let marked = Waiting::start_by(ctx, "marked", &preload)?;
        waiting.push(("marked", true, marked));
        let (again, one) = Waiting::start_twice(ctx, "started-again", &preload)?;
        waiting.push(("started-again", false, one));
        until("the marks of the earlier version", || {
            let rows = pinned::<u64>("FOREIGN_CODE")
                .context("the earlier version is not one with marks in 8 bytes")?;
            let marked = |(_, _, one): &(_, _, Waiting)| rows.get(&one.child.id(), 0).is_ok();
            Ok(waiting[1..].iter().all(marked))
        })?;
        let log = w("out/daemon.log");
        let log = std::path::Path::new(&log);
        d.sigterm_and_wait(Duration::from_secs(10))?;
        *d = ctx.start_daemon_logged(ENFORCE, &[], log);
        ctx.wait_status(d.pid(), READY)?;
        let mut failed = without_rows(waiting)?;
        if !print_log(log).contains("as after an upgrade") {
            failed.push("the log does not say it".into());
        }
        again.now(&waiting[2].2)?;
        failed.extend(vouched_for(&waiting[2])?);
        let excepted = (Some(Effective::Excepted), false);
        let got = waiting.remove(2).2.read(ctx)?;
        if got != excepted {
            failed.push(format!("started-again: {got:?}"));
        }

        let one = Waiting::start_by(ctx, "marked-here", &preload)?;
        let pid = one.child.id();
        waiting.push(("marked-here", true, one));
        until("the mark", || {
            Ok(starts()?.get(&pid, 0)?.flags & start_flag::FOREIGN != 0)
        })?;
        d.sigterm_and_wait(Duration::from_secs(10))?;
        *d = start_ready(&prev, ENFORCE, &[])?.0;
        let got = waiting.remove(2).2.read(&prev)?;
        println!("marked-here under {from}: {got:?}");
        if got != excepted {
            failed.push(format!("marked-here under {from}: {got:?}"));
        }

        d.sigterm_and_wait(Duration::from_secs(10))?;
        *d = start_ready(ctx, ENFORCE, &[])?.0;
        failed.extend(without_rows(waiting)?);
        Ok(failed)
    })
}

/// Prints what an exec costs under the earlier release and under this build, in
/// turn: the mean time of the programs that keep the records, by the kernel's
/// count (`BPF_ENABLE_STATS`), and the wall time of the loop that execs. It
/// asserts only that the programs ran.
fn opener_exec_cost_reported(ctx: &Ctx) -> Result<()> {
    use crate::bench::workloads::net_storm::{ns_per_run, read_stats_of};
    const EXECS: u32 = 10_000;
    const WATCHED: [&str; 3] = ["trueroot_bprm", "trueroot_exec", "trueroot_fcode"];
    let (prev, from, to) = earlier_release(ctx)?;
    install_fixtures()?;
    let policy = excepting(&[LT_HEAD]).replace("MODE", "enforce");
    let script = format!("i=0; while [ $i -lt {EXECS} ]; do /bin/true; i=$((i+1)); done");
    for round in 1..=3 {
        for (version, ctx) in [(&from, &prev), (&to, ctx)] {
            let d = w1_begin_with(ctx, ENFORCE, &policy, &[])?;
            // The programs of the daemon before are gone by then.
            std::thread::sleep(Duration::from_secs(3));
            let _on = enable_stats(Stats::RunTime).context("BPF_ENABLE_STATS")?;
            for shell in [AGENT, "/bin/sh"] {
                let before = read_stats_of(&WATCHED)?;
                let begun = std::time::Instant::now();
                let status = command(&[shell, "-c", &script]).status()?;
                let took = begun.elapsed();
                ensure!(status.success(), "{shell}: {status}");
                let after = read_stats_of(&WATCHED)?;
                let mut line = String::new();
                for name in WATCHED {
                    let of = |stats: &std::collections::BTreeMap<&str, _>| stats.get(name).copied();
                    let (b, a) = (of(&before), of(&after));
                    let (Some(b), Some(a)) = (b, a) else {
                        line += &format!(", {name} is not loaded");
                        continue;
                    };
                    let ns = ns_per_run(b, a).with_context(|| format!("{name} did not run"))?;
                    line += &format!(", {name} {ns:.0} ns x {}", a.runs - b.runs);
                }
                println!(
                    "cost {round} {version} {shell}: {:.1} us an exec{line}",
                    took.as_secs_f64() * 1e6 / f64::from(EXECS)
                );
            }
            w1_end(d)?;
        }
    }
    Ok(())
}

/// The kernel can skip the program that sees an exec. Where another one makes
/// up for it, the process gets its row from that, with the mark the kernel's
/// own mapping of the ELF interpreter made before. Where none does, the row the
/// daemon wrote for the process says nothing about the program it runs now.
fn opener_after_a_skipped_exec(ctx: &Ctx) -> Result<()> {
    const NO_EXEC: &[&str] = &["--test-no-exec-program"];
    /// `sh` with an ELF interpreter that is a user's.
    const WITH_LD: &str = "/run/lt-pm/opener/with-ld/sh";
    let recovers = recovers()?;
    install_fixtures()?;
    let loader = w("out/ld");
    let (program, interpreter) = with_interpreter("/bin/sh", &loader)?;
    copy_exe("/bin/sh", WITH_LD, 0o755)?;
    fs::write(WITH_LD, program)?;
    with_waiting_from(ctx, &[LT_SH, WITH_LD], ctx, |ctx, d, waiting| {
        let mut failed = Vec::new();
        if !recovers {
            // It has a row as the daemon writes it when it runs its program
            // again.
            let (again, one) = Waiting::start_twice(ctx, "seeded", "exec")?;
            let pid = one.child.id();
            restart_with(ctx, d, Links::Removed, NO_EXEC, || Ok(()))?;
            let mut rows = starts()?;
            let row = rows.get(&pid, 0).context("the row of a running program")?;
            rows.insert(&pid, &StartRow { mm: 0, ..row }, 0)?;
            again.now(&one)?;
            println!("seeded: {:?}", rows.get(&pid, 0));
            waiting.push(("seeded", true, one));
            return Ok(failed);
        }
        restart_with(ctx, d, Links::Removed, NO_EXEC, || Ok(()))?;
        fs::copy(&interpreter, &loader).with_context(|| format!("copying {interpreter}"))?;
        chown(&loader, Some(USER), Some(USER))?;
        for (name, program) in [("recovered", LT_SH), ("recovered-marked", WITH_LD)] {
            let marked = program == WITH_LD;
            let one = Waiting::start_in(ctx, name, "exec", program)?;
            let row = starts()?.get(&one.child.id(), 0);
            println!("{name}: {row:?}");
            let flags = start_flag::KNOWN | if marked { start_flag::FOREIGN } else { 0 };
            if !row.as_ref().is_ok_and(|r| r.mm != 0 && r.flags == flags) {
                failed.push(format!("{name}: {row:?}, want the flags {flags}"));
            }
            waiting.push((name, marked, one));
        }
        Ok(failed)
    })
}

/// The ELF program `path` with `interpreter` in place of its own, and what
/// that was.
fn with_interpreter(path: &str, interpreter: &str) -> Result<(Vec<u8>, String)> {
    const PT_INTERP: u32 = 3;
    let mut elf = fs::read(path)?;
    let number = |at: usize, len: usize| -> Result<usize> {
        let mut bytes = [0; 8];
        bytes[..len].copy_from_slice(elf.get(at..at + len).context("a short ELF file")?);
        Ok(u64::from_le_bytes(bytes) as usize)
    };
    let (table, size, count) = (number(32, 8)?, number(54, 2)?, number(56, 2)?);
    for header in (0..count).map(|i| table + i * size) {
        if number(header, 4)? != PT_INTERP as usize {
            continue;
        }
        let (at, len) = (number(header + 8, 8)?, number(header + 32, 8)?);
        let place = elf.get_mut(at..at + len).context("a short ELF file")?;
        let own = String::from_utf8_lossy(place).trim_end_matches('\0').into();
        ensure!(
            interpreter.len() < len,
            "no room for {interpreter} in {own}"
        );
        place.fill(0);
        place[..interpreter.len()].copy_from_slice(interpreter.as_bytes());
        return Ok((elf, own));
    }
    anyhow::bail!("{path} has no ELF interpreter")
}

/// Memory is not somebody's code, although the kernel has a file for it that
/// everyone can write (`/dev/zero`) or that is the user's (huge pages).
fn opener_that_maps_memory(ctx: &Ctx) -> Result<()> {
    const MAPPER: &str = "/run/lt-pm/opener/mapper";
    const HUGE: &str = "/proc/sys/vm/nr_hugepages";
    install_fixtures()?;
    copy_exe(VMTEST, MAPPER, 0o755)?;
    on_w1(ctx, &excepting(&[MAPPER]), |ctx, _| {
        let before = fs::read_to_string(HUGE)?;
        fs::write(HUGE, "4").context("reserving huge pages")?;
        let ran = run_as(
            ctx,
            USER,
            &format!("{MAPPER} helper map-memory {}", w("cred/key")),
        );
        fs::write(HUGE, before.trim())?;
        let ran = ran?;
        ensure!(ran.out.contains("mapped: huge pages"), "nothing was mapped");
        let got = record(ctx, &ran)?;
        if got == (Some(Effective::Excepted), false) {
            return Ok(Vec::new());
        }
        Ok(vec![format!("memory voided the exception: {got:?}")])
    })
}

/// A user can mount an overlay in a user namespace, over a mount whose
/// owners they pick. The overlay shows root as the owner, and its file
/// system type is an ordinary one: it is the namespace that tells.
fn opener_with_a_library_on_an_overlay(ctx: &Ctx) -> Result<()> {
    // Ubuntu's switch against mounts in such a namespace; off for the run.
    const RESTRICT: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
    on_w1(ctx, W1_POLICY, |ctx, ruled| {
        let library = fork_library(Segments::Code);
        let mount = Owned::mount(&w("out/fuse"), USER, library)?;
        let at = w("out/over");
        fs::create_dir(&at)?;
        chown(&at, Some(USER), Some(USER))?;
        let mounted = overlay(&at, &mount);
        let library = format!("{at}/all/{}", Owned::ROOT);
        let read = format!("LD_PRELOAD={library} {LT_HEAD} -c1 {}", w("cred/key"));
        let before = fs::read_to_string(RESTRICT).ok();
        if before.is_some() {
            fs::write(RESTRICT, "0")?;
        }
        let ran = run_as(
            ctx,
            USER,
            &format!("unshare -Urm /bin/sh -c \"{mounted} && {read}\""),
        );
        if let Some(b) = before {
            fs::write(RESTRICT, b.trim())?;
        }
        let ran = ran?;
        let seen = fs::read_to_string(format!("{at}/seen")).unwrap_or_default();
        // Root is nobody in there: only the user has a number.
        ensure!(
            seen.split_whitespace().eq(["65534", "794c7630"]),
            "no overlay with root's file: {seen:?} {}",
            ran.err
        );
        let got = record(ctx, &ran)?;
        ensure!(
            ruled == Effective::Denied || ran.out == "ss",
            "the library was not loaded"
        );
        if got == (Some(ruled), true) {
            return Ok(Vec::new());
        }
        Ok(vec![format!("a library on the user's overlay: {got:?}")])
    })
}

/// Loads each library into the excepted opener as a user, and compares what
/// came of its read of the key. The second value of a case is whether the
/// library must void the exception.
fn preload(ctx: &Ctx, ruled: Effective, cases: &[(&str, bool)]) -> Result<Vec<String>> {
    let key = w("cred/key");
    let mut failed = Vec::new();
    for &(library, void) in cases {
        let script = format!("LD_PRELOAD={library} {LT_HEAD} -c1 {key}");
        let ran = run_as(ctx, USER, &script)?;
        let got = record(ctx, &ran)?;
        let want = if void { ruled } else { Effective::Excepted };
        // The library makes the program run on twice. One the loader skipped
        // proves nothing.
        ensure!(
            want == Effective::Denied || ran.out == "ss",
            "{library} was not loaded"
        );
        if got != (Some(want), void) {
            failed.push(format!("{library}: {got:?}, want {want:?}"));
        }
    }
    Ok(failed)
}

/// Whose a file is on a FUSE mount is what the server says, and a user can
/// run one: no file there counts as root's.
fn opener_with_a_library_on_fuse(ctx: &Ctx) -> Result<()> {
    on_w1(ctx, W1_POLICY, |ctx, ruled| {
        let library = fork_library(Segments::Code);
        let mount = Owned::mount(&w("out/fuse"), USER, library)?;
        let (users, roots) = (mount.path(Owned::USER), mount.path(Owned::ROOT));
        preload(ctx, ruled, &[(&*users, true), (&*roots, true)])
    })
}

/// A library runs code without having any: an initializer can be a function
/// of another library. A user's library voids the exception whatever its
/// segments are; root's does not.
fn opener_with_a_library_without_code(ctx: &Ctx) -> Result<()> {
    on_w1(ctx, W1_POLICY, |ctx, ruled| {
        let library = |name: &str, kind: Segments, uid: u32| -> Result<String> {
            let path = w(&format!("out/{name}.so"));
            fs::write(&path, fork_library(kind))?;
            chown(&path, Some(uid), Some(uid))?;
            Ok(path)
        };
        let code = library("code", Segments::Code, USER)?;
        let data = library("data", Segments::Data, USER)?;
        let roots = library("roots", Segments::Data, 0)?;
        let read_only = library("read-only", Segments::ReadOnly, USER)?;
        let mut cases = vec![(&*code, true), (&*data, true), (&*roots, false)];
        // glibc 2.34 cannot load it.
        if !["alma9", "al2023"].contains(&&*ctx.distro) {
            cases.push((&*read_only, true));
        }
        preload(ctx, ruled, &cases)
    })
}

/// git maps its index, its packs and the files it compares, all the user's.
/// That is data to it, and its exception holds.
fn opener_that_maps_its_data(ctx: &Ctx) -> Result<()> {
    const GIT: &str = "/run/lt-pm/opener/git";
    install_fixtures()?;
    copy_exe("/usr/bin/git", GIT, 0o755)?;
    let policy = W1_POLICY.replace(LT_HEAD, GIT);
    on_w1(ctx, &policy, |ctx, _| {
        let (repo, tree) = (w("out/repo"), w("cred"));
        fs::create_dir(&repo)?;
        chown(&repo, Some(USER), Some(USER))?;
        let args = format!("--git-dir={repo} --work-tree={tree} -C {tree}");
        for step in [
            "init -q",
            "add key",
            "-c user.name=u -c user.email=u@example.org commit -qm one",
            "gc -q",
        ] {
            let got = command(&["/bin/sh", "-c", &format!("git {args} {step}")])
                .env("HOME", &repo)
                .uid(USER)
                .gid(USER)
                .stderr(Stdio::piped())
                .output()?;
            let err = String::from_utf8_lossy(&got.stderr);
            ensure!(got.status.success(), "git {step}: {err}");
        }
        write(&w("cred/key"), "changed\n")?;
        let ran = run_as(ctx, USER, &format!("HOME={repo} {GIT} {args} diff HEAD"))?;
        let got = record(ctx, &ran)?;
        ensure!(ran.out.contains("+changed"), "git did not read the key");
        if got == (Some(Effective::Excepted), false) {
            return Ok(Vec::new());
        }
        Ok(vec![format!("git's own mappings voided it: {got:?}")])
    })
}
