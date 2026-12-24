//! Web-runtime kill tests (design 2026-12-04, §6 and §7) against `lt-webd`,
//! a copy of this binary in its `webd` mode (`webd.rs`) catalogued
//! `WEB_RUNTIME`. Slice 1: K-W1 (tags) and K-W2 (marker batches, audit
//! only). Slice 2: K-W7 and the config half of K-W3 (the shipped policy's
//! web rules, audit only). Slice 3: K-W5 (the burst detector, audit only).
//! Slice 4: the kernel `web_session` (in K-W1) and `WEB_UNITS`
//! (`web_unit_runtime`, against `lt-webj`, the same binary catalogued by
//! its systemd unit).
//!
//! Every sub-check is collected rather than returned at the first failure,
//! so one run reports each part of the kill test that holds or does not.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Child;
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use aya::maps::{HashMap, Map, MapData, MapError};
use trueroot_common::{TaskLineage, tags};
use trueroot_events::{BurstTrigger, Effective, EntityId, Event, MatchKind, Tag};

use super::Scenario;
use super::lineage::{
    CATALOGUE, EV, PM_DIR, command, copy_exe, entity, exec_by_pid, exec_with_arg, in_chain,
    install_fixtures, origin_kind, show, tags as tags_of,
};
use super::loader::{fresh, start_ready};
use super::policy::{POLICY_DIR, effective, file_path, is_policy, rule_id, write};
use crate::ctx::{Ctx, DaemonGuard, PIN_ROOT};
use crate::webd::{encode, get, pids};

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "web_runtime_tags",
        distros: &[],
        run: web_runtime_tags,
    },
    Scenario {
        name: "web_marker_batch",
        distros: &[],
        run: web_marker_batch,
    },
    Scenario {
        name: "web_burst",
        distros: &[],
        run: web_burst,
    },
    Scenario {
        name: "web_app_credentials",
        distros: &[],
        run: web_app_credentials,
    },
    Scenario {
        name: "web_unit_runtime",
        distros: &[],
        run: web_unit_runtime,
    },
    // NixOS keeps no tool in /usr/bin and no /bin/echo.
    Scenario {
        name: "web_file_exec",
        distros: super::LEGS,
        run: web_file_exec,
    },
    Scenario {
        name: "web_exec_deny",
        distros: super::LEGS,
        run: web_exec_deny,
    },
    Scenario {
        name: "web_docroot",
        distros: &[],
        run: web_docroot,
    },
];

const WEBD: &str = "/usr/local/bin/lt-webd";
const VMTEST: &str = "/usr/local/bin/trueroot-vmtest";
const WORK: &str = "/var/tmp/trueroot-web";
const SIGMA_DIR: &str = "/etc/trueroot/sigma";
const MARKER_RULE: &str = "trueroot.web.marker_batch";

/// The lineage scenarios' catalogue, plus `lt-webd` (WEB_RUNTIME) and a
/// shell catalogued PKG_MANAGER (for the orphan pin). Appended, so the
/// lineage entries keep their ids.
pub(super) fn catalogue() -> String {
    format!(
        "{CATALOGUE}\n\
         [[entry]]\nid = \"lt-webd\"\ntags = [\"WEB_RUNTIME\"]\nexe = [\"lt-webd\"]\n\n\
         [[entry]]\nid = \"lt-dpkgsh\"\ntags = [\"PKG_MANAGER\"]\nexe = [\"lt-dpkgsh\"]\n"
    )
}

pub(super) fn install() -> Result<()> {
    install_fixtures()?;
    copy_exe(VMTEST, WEBD, 0o755)?;
    copy_exe("/bin/sh", &format!("{PM_DIR}/lt-dpkgsh"), 0o755)?;
    let _ = fs::remove_dir_all(WORK);
    fs::create_dir_all(WORK).with_context(|| format!("creating {WORK}"))
}

/// Failed sub-checks of one kill test.
#[derive(Default)]
struct Fails(Vec<String>);

impl Fails {
    fn check(&mut self, ok: bool, what: impl FnOnce() -> String) {
        let w = what();
        println!("{} {w}", if ok { "  pass" } else { "  FAIL" });
        if !ok {
            self.0.push(w);
        }
    }

    fn result(&mut self, what: &str, r: Result<()>) {
        if let Err(e) = r {
            self.check(false, || format!("{what}: {e:#}"));
        }
    }

    fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        bail!(
            "{} sub-check(s) failed:\n- {}",
            self.0.len(),
            self.0.join("\n- ")
        )
    }
}

/// A running `lt-webd`: the master's pid and, when it did not daemonise,
/// the process this harness spawned (which is the master).
pub(super) struct Server {
    port: u16,
    spawned: u32,
    master: u32,
    child: Option<Child>,
}

impl Server {
    pub(super) fn start(port: u16, daemonize: bool) -> Result<Server> {
        Self::start_as(&[], WEBD, port, daemonize)
    }

    /// `exe webd ...`, run through the words of `wrap` when there are any.
    fn start_as(wrap: &[&str], exe: &str, port: u16, daemonize: bool) -> Result<Server> {
        let pidfile = format!("{WORK}/webd-{port}.pid");
        let _ = fs::remove_file(&pidfile);
        let port_s = port.to_string();
        let mut argv = wrap.to_vec();
        argv.extend([exe, "webd", "--port", &port_s, "--pidfile", &pidfile]);
        if daemonize {
            argv.push("--daemonize");
        }
        let mut child = command(&argv)
            .spawn()
            .with_context(|| format!("spawning {argv:?}"))?;
        let spawned = child.id();
        let child = if daemonize {
            let st = child.wait()?;
            ensure!(st.success(), "lt-webd --daemonize exited {st}");
            None
        } else {
            Some(child)
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let master = loop {
            if let Ok(t) = fs::read_to_string(&pidfile)
                && let Ok(p) = t.trim().parse::<u32>()
            {
                break p;
            }
            ensure!(Instant::now() < deadline, "lt-webd wrote no {pidfile}");
            sleep(Duration::from_millis(50));
        };
        Ok(Server {
            port,
            spawned,
            master,
            child,
        })
    }

    pub(super) fn run(&self, cmd: &str) -> Result<String> {
        get(self.port, &format!("/run?cmd={}", encode(cmd)))
            .with_context(|| format!("GET /run {cmd:?} on port {}", self.port))
    }

    /// The worker execs `cmd`'s words itself, with no shell.
    fn exec(&self, cmd: &str) -> Result<String> {
        get(self.port, &format!("/exec?cmd={}", encode(cmd)))
            .with_context(|| format!("GET /exec {cmd:?} on port {}", self.port))
    }

    /// `(worker, master)` as a worker reports them.
    fn pids(&self) -> Result<(u32, u32)> {
        let body = get(self.port, "/pid").context("GET /pid")?;
        pids(&body).with_context(|| format!("/pid answered {body:?}"))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // The workers follow the master (PR_SET_PDEATHSIG).
        // SAFETY: plain kill(2).
        unsafe { libc::kill(self.master as libc::pid_t, libc::SIGKILL) };
        if let Some(c) = &mut self.child {
            let _ = c.wait();
        }
    }
}

/// `LINEAGE_BY_TGID[pid]` from the pinned map.
pub(super) fn mirror_row(pid: u32) -> Result<Option<TaskLineage>> {
    let pin = Path::new(PIN_ROOT).join("maps/LINEAGE_BY_TGID");
    let data = MapData::from_pin(&pin).with_context(|| format!("opening {}", pin.display()))?;
    let m: HashMap<MapData, u32, TaskLineage> = HashMap::try_from(Map::from_map_data(data)?)?;
    match m.get(&pid, 0) {
        Ok(l) => Ok(Some(l)),
        Err(MapError::KeyNotFound) => Ok(None),
        Err(e) => Err(e).context("reading LINEAGE_BY_TGID"),
    }
}

/// `max_entries` and `memlock` of the map pinned as `name`, from its fd's
/// fdinfo (`BPF_OBJ_GET` on the pin). `memlock` is what the kernel charges
/// for the map: on 6.4 and later the map's own memory estimate, before that
/// the pages it charged.
fn map_memory(name: &str) -> Result<String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let pin = Path::new(PIN_ROOT).join("maps").join(name);
    let c = std::ffi::CString::new(pin.as_os_str().as_bytes())?;
    let mut a = [0u8; 128];
    a[0..8].copy_from_slice(&(c.as_ptr() as u64).to_ne_bytes());
    // SAFETY: BPF_OBJ_GET (7) reads the path through `a`, both valid for
    // the call; a non-negative result is a new fd.
    let r = unsafe { libc::syscall(libc::SYS_bpf, 7, a.as_mut_ptr(), a.len()) };
    ensure!(
        r >= 0,
        "BPF_OBJ_GET {}: {}",
        pin.display(),
        io::Error::last_os_error()
    );
    // SAFETY: see above.
    let fd = unsafe { OwnedFd::from_raw_fd(r as i32) };
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    let field = |k: &str| {
        info.lines()
            .find_map(|l| l.strip_prefix(k))
            .map_or_else(|| "?".to_owned(), |v| v.trim().to_owned())
    };
    Ok(format!(
        "max_entries {} memlock {}",
        field("max_entries:"),
        field("memlock:")
    ))
}

/// Prints [`map_memory`] for `NAMED_A` and `NAMED_B` (slice 5 measures the
/// cap raise with it).
fn print_named_memory() {
    for m in [
        trueroot_common::maps::NAMED_A,
        trueroot_common::maps::NAMED_B,
    ] {
        match map_memory(m) {
            Ok(s) => println!("  map {m}: {s}"),
            Err(e) => println!("  map {m}: {e:#}"),
        }
    }
}

/// `(tags, orphan_of)` of `pid`'s mirror row; `(0, 0)` without a row.
fn row_bits(pid: u32) -> Result<(u32, u32)> {
    Ok(mirror_row(pid)?.map_or((0, 0), |l| (l.tags, l.orphan_of)))
}

/// `(tags, web_session.root_tgid)` of `pid`'s mirror row; `(0, 0)` without
/// a row.
fn row_session(pid: u32) -> Result<(u32, u32)> {
    Ok(mirror_row(pid)?.map_or((0, 0), |l| (l.tags, l.web_session.root_tgid)))
}

/// `e`'s `lineage.web_session`.
fn web_session(e: &Event) -> Option<EntityId> {
    e.lineage.as_ref()?.web_session.clone()
}

fn is_exec(e: &Event) -> bool {
    e.event.action == "exec"
}

fn exe_name(e: &Event) -> Option<&str> {
    let p = e.process.as_ref()?;
    Path::new(&p.executable).file_name()?.to_str()
}

fn has_arg(e: &Event, a: &str) -> bool {
    e.process
        .as_ref()
        .is_some_and(|p| p.args.iter().any(|x| x == a))
}

/// The exec of `name` under `root` (its chain), optionally with argument `arg`.
fn exec_under(ctx: &Ctx, root: &EntityId, name: &str, arg: Option<&str>) -> Result<Event> {
    ctx.wait_event(
        |e| {
            is_exec(e)
                && exe_name(e) == Some(name)
                && in_chain(e, root)
                && arg.is_none_or(|a| has_arg(e, a))
        },
        EV,
    )
    .with_context(|| format!("exec of {name} {arg:?} under {root}"))
}

fn wait_file(path: &str) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(t) = fs::read_to_string(path)
            && !t.trim().is_empty()
        {
            return Ok(t.trim().to_owned());
        }
        ensure!(Instant::now() < deadline, "{path} not written");
        sleep(Duration::from_millis(50));
    }
}

fn names(bits: u32) -> Vec<Tag> {
    Tag::from_bits(bits)
}

// ---------------------------------------------------------------------------
// K-W1

/// K-W1: master and workers hold WEB_RUNTIME only; what a worker runs holds
/// WEB_RUNTIME and WEB_SPAWN; a daemonised master is not ORPHAN_OF; a
/// detached payload is ORPHAN_OF with WEB_SPAWN in `orphan_of`; a server
/// and its shell started before the daemon are seeded the same; a process
/// holding only PKG_MANAGER still becomes ORPHAN_OF when reparented.
fn web_runtime_tags(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install()?;
    ctx.install_test_catalogue(&catalogue());
    let mut f = Fails::default();

    // Seeded: a server and the shell one of its workers runs, both started
    // before the daemon. The shell waits on a file, so it is still running
    // when the daemon seeds.
    let seeded = Server::start(18471, false)?;
    let sh_pid_file = format!("{WORK}/seeded-sh.pid");
    let go = format!("{WORK}/go");
    let cmd = format!(
        "echo $$ > {sh_pid_file}; while [ ! -e {go} ]; do sleep 0.1; done; exec /usr/bin/id"
    );
    let port = seeded.port;
    let req = thread::spawn(move || get(port, &format!("/run?cmd={}", encode(&cmd))));
    let sh_pid: u32 = wait_file(&sh_pid_file)?.parse()?;
    let (d, _) = match start_ready(ctx, "", &[]) {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::write(&go, b"");
            let _ = req.join();
            return Err(e);
        }
    };
    let r = (|| -> Result<()> {
        let (worker, master) = seeded.pids()?;
        for (what, pid, want) in [
            ("seeded master", master, tags::WEB_RUNTIME),
            ("seeded worker", worker, tags::WEB_RUNTIME),
            ("seeded shell", sh_pid, tags::WEB_RUNTIME | tags::WEB_SPAWN),
        ] {
            let (t, root) = row_session(pid)?;
            f.check(t == want, || {
                format!(
                    "{what} (pid {pid}) tags {:?}, want {:?}",
                    names(t),
                    names(want)
                )
            });
            f.check(root == master, || {
                format!("{what} (pid {pid}) web_session root {root}, want the master {master}")
            });
        }
        Ok(())
    })();
    f.result("seeded rows", r);
    fs::write(&go, b"")?;
    match req.join() {
        Ok(Ok(body)) => f.check(body.contains("uid=0"), || {
            format!("seeded /run answered {body:?}")
        }),
        Ok(Err(e)) => f.check(false, || format!("seeded /run: {e}")),
        Err(_) => f.check(false, || "seeded request thread panicked".into()),
    }
    drop(seeded);

    let r = (|| -> Result<()> {
        // Foreground server, started under the daemon.
        let fg = Server::start(18472, false)?;
        let master_ev = exec_by_pid(ctx, fg.spawned, "lt-webd")?;
        f.check(tags_of(&master_ev) == [Tag::WebRuntime], || {
            format!(
                "lt-webd exec tags {:?}: {}",
                tags_of(&master_ev),
                show(&master_ev)
            )
        });
        let master_id = entity(&master_ev)?;
        let (worker, master) = fg.pids()?;
        f.check(master == fg.master, || {
            format!("worker's master {master}, want {}", fg.master)
        });
        f.check(web_session(&master_ev) == Some(master_id.clone()), || {
            format!("lt-webd web_session, want itself: {}", show(&master_ev))
        });
        for (what, pid) in [("master", master), ("worker", worker)] {
            let (t, root) = row_session(pid)?;
            f.check(t == tags::WEB_RUNTIME, || {
                format!("{what} (pid {pid}) tags {:?}, want [WebRuntime]", names(t))
            });
            f.check(root == fg.master, || {
                format!(
                    "{what} (pid {pid}) web_session root {root}, want {}",
                    fg.master
                )
            });
        }

        fg.run("/usr/bin/id")?;
        let id = exec_under(ctx, &master_id, "id", None)?;
        f.check(tags_of(&id) == [Tag::WebRuntime, Tag::WebSpawn], || {
            format!("id under lt-webd tags {:?}: {}", tags_of(&id), show(&id))
        });
        f.check(web_session(&id) == Some(master_id.clone()), || {
            format!(
                "id under lt-webd web_session, want {master_id}: {}",
                show(&id)
            )
        });

        // A payload detached from the request: reparented, then exec'd.
        fg.run("(sleep 0.5; exec /bin/sleep 30 0) >/dev/null 2>&1 & exit 0")?;
        let det = exec_under(ctx, &master_id, "sleep", Some("30"))?;
        let det_pid = det.process.as_ref().map_or(0, |p| p.pid);
        let t = tags_of(&det);
        f.check(
            t.contains(&Tag::OrphanOf)
                && t.contains(&Tag::WebSpawn)
                && t.contains(&Tag::WebRuntime),
            || {
                format!(
                    "detached sleep tags {t:?}, want ORPHAN_OF, WEB_RUNTIME, WEB_SPAWN: {}",
                    show(&det)
                )
            },
        );
        let (_, orphan_of) = row_bits(det_pid)?;
        f.check(orphan_of & tags::WEB_SPAWN != 0, || {
            format!(
                "detached sleep orphan_of {:?}, want WEB_SPAWN in it",
                names(orphan_of)
            )
        });
        let ecs_orphan_of = det.lineage.as_ref().map(|l| l.orphan_of.clone());
        f.check(ecs_orphan_of == Some(vec![master_id.clone()]), || {
            format!("detached sleep lineage.orphan_of {ecs_orphan_of:?}, want [{master_id}] (the runtime)")
        });
        // SAFETY: plain kill(2) of the detached sleep.
        unsafe { libc::kill(det_pid as libc::pid_t, libc::SIGKILL) };
        drop(fg);

        // Daemonised server: a double fork at start, as apache2 does.
        let dz = Server::start(18473, true)?;
        let first = entity(&exec_by_pid(ctx, dz.spawned, "lt-webd")?)?;
        let (t, root) = row_session(dz.master)?;
        f.check(t == tags::WEB_RUNTIME, || {
            format!(
                "daemonised master (pid {}) tags {:?}, want [WebRuntime]",
                dz.master,
                names(t)
            )
        });
        // The session is the process that exec'd the runtime, before the
        // double fork, as `tag_origin` is.
        f.check(root == dz.spawned, || {
            format!(
                "daemonised master web_session root {root}, want the first lt-webd {}",
                dz.spawned
            )
        });
        dz.run("/usr/bin/id")?;
        let id = exec_under(ctx, &first, "id", None)?;
        f.check(tags_of(&id) == [Tag::WebRuntime, Tag::WebSpawn], || {
            format!(
                "id under the daemonised lt-webd tags {:?}: {}",
                tags_of(&id),
                show(&id)
            )
        });
        f.check(web_session(&id) == Some(first.clone()), || {
            format!(
                "id under the daemonised lt-webd web_session, want {first}: {}",
                show(&id)
            )
        });
        drop(dz);

        // Pin (owner ruling 2026-12-04): PKG_MANAGER alone still triggers.
        let mut c = command(&[
            &format!("{PM_DIR}/lt-dpkgsh"),
            "-c",
            "(sleep 0.5; exec /bin/true lt-pm-orphan) & exit 0",
        ])
        .spawn()
        .context("spawning lt-dpkgsh")?;
        c.wait()?;
        let e = exec_with_arg(ctx, "true", "lt-pm-orphan")?;
        f.check(tags_of(&e) == [Tag::OrphanOf, Tag::PkgManager], || {
            format!(
                "PKG_MANAGER-only orphan tags {:?}, want [OrphanOf, PkgManager]: {}",
                tags_of(&e),
                show(&e)
            )
        });
        Ok(())
    })();
    f.result("live checks", r);
    drop(d);
    let _ = fs::remove_dir_all(WORK);
    fresh()?;
    f.finish()
}

// ---------------------------------------------------------------------------
// WEB_UNITS (slice 4)

const WEBJ: &str = "/usr/local/bin/lt-webj";
const WEB_UNIT: &str = "lt-webapp.service";
/// A cgroup with the unit's leaf name under `user.slice`, which must not
/// match.
const USER_CG: &str = "/sys/fs/cgroup/user.slice/lt-webapp.service";

/// [`catalogue`] plus `lt-webj`, a web runtime in [`WEB_UNIT`] only.
fn unit_catalogue() -> String {
    format!(
        "{}\n[[entry]]\nid = \"lt-webj\"\ntags = [\"WEB_RUNTIME\"]\nexe = [\"lt-webj\"]\n\
         units = [\"{WEB_UNIT}\"]\n",
        catalogue()
    )
}

/// The words that run a command as [`WEB_UNIT`], a transient service whose
/// parent is PID 1.
const IN_UNIT: [&str; 4] = [
    "systemd-run",
    "--unit=lt-webapp.service",
    "--collect",
    "--quiet",
];

/// Stops [`WEB_UNIT`] and removes [`USER_CG`] when dropped.
struct UnitCleanup;

impl UnitCleanup {
    fn stop_unit() {
        let _ = command(&["systemctl", "stop", WEB_UNIT]).status();
        let _ = command(&["systemctl", "reset-failed", WEB_UNIT]).status();
    }
}

impl Drop for UnitCleanup {
    fn drop(&mut self) {
        Self::stop_unit();
        // Workers leave on their master's death, not at once.
        for _ in 0..50 {
            if fs::remove_dir(USER_CG).is_ok() || !Path::new(USER_CG).exists() {
                break;
            }
            sleep(Duration::from_millis(100));
        }
    }
}

/// Slice 4, `WEB_UNITS`: `lt-webj` is a runtime as the main process of
/// [`WEB_UNIT`] (seeded and live, match kind `unit`, `web_session` its
/// master); what it runs is WEB_SPAWN in the same session; the same file
/// outside the unit, or in a cgroup of the unit's name under `user.slice`,
/// is untagged.
fn web_unit_runtime(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install()?;
    copy_exe(VMTEST, WEBJ, 0o755)?;
    ctx.install_test_catalogue(&unit_catalogue());
    let _cleanup = UnitCleanup;
    UnitCleanup::stop_unit();
    let mut f = Fails::default();

    // Seeded: the unit's server started before the daemon.
    let seeded = Server::start_as(&IN_UNIT, WEBJ, 18479, false)?;
    let (d, _) = start_ready(ctx, "", &[])?;
    let r = (|| -> Result<()> {
        let (worker, master) = seeded.pids()?;
        for (what, pid) in [("seeded master", master), ("seeded worker", worker)] {
            let (t, root) = row_session(pid)?;
            f.check(t == tags::WEB_RUNTIME && root == master, || {
                format!(
                    "{what} (pid {pid}) tags {:?} web_session root {root}, want [WebRuntime] and {master}",
                    names(t)
                )
            });
        }
        Ok(())
    })();
    f.result("seeded unit rows", r);
    drop(seeded);
    UnitCleanup::stop_unit();

    let r = (|| -> Result<()> {
        // Live: the unit's server started under the daemon.
        let srv = Server::start_as(&IN_UNIT, WEBJ, 18480, false)?;
        let master_ev = exec_by_pid(ctx, srv.master, "lt-webj")?;
        let master_id = entity(&master_ev)?;
        f.check(tags_of(&master_ev) == [Tag::WebRuntime], || {
            format!(
                "unit lt-webj exec tags {:?}: {}",
                tags_of(&master_ev),
                show(&master_ev)
            )
        });
        f.check(
            origin_kind(&master_ev, Tag::WebRuntime) == Some(MatchKind::Unit),
            || {
                format!(
                    "unit lt-webj WEB_RUNTIME origin kind, want unit: {}",
                    show(&master_ev)
                )
            },
        );
        f.check(web_session(&master_ev) == Some(master_id.clone()), || {
            format!(
                "unit lt-webj web_session, want itself: {}",
                show(&master_ev)
            )
        });
        let (worker, _) = srv.pids()?;
        let (t, root) = row_session(worker)?;
        f.check(t == tags::WEB_RUNTIME && root == srv.master, || {
            format!(
                "unit worker (pid {worker}) tags {:?} web_session root {root}, want [WebRuntime] and {}",
                names(t),
                srv.master
            )
        });
        srv.run("/usr/bin/id")?;
        let id = exec_under(ctx, &master_id, "id", None)?;
        f.check(tags_of(&id) == [Tag::WebRuntime, Tag::WebSpawn], || {
            format!(
                "id under the unit's lt-webj tags {:?}: {}",
                tags_of(&id),
                show(&id)
            )
        });
        f.check(web_session(&id) == Some(master_id.clone()), || {
            format!(
                "id under the unit's lt-webj web_session, want {master_id}: {}",
                show(&id)
            )
        });
        drop(srv);
        UnitCleanup::stop_unit();

        // The same file outside the unit.
        let out = Server::start_as(&[], WEBJ, 18481, false)?;
        let ev = exec_by_pid(ctx, out.spawned, "lt-webj")?;
        f.check(
            tags_of(&ev).is_empty() && row_bits(out.master)?.0 == 0,
            || format!("lt-webj outside its unit untagged: {}", show(&ev)),
        );
        drop(out);

        // The unit's name under user.slice.
        fs::create_dir_all(USER_CG).with_context(|| format!("creating {USER_CG}"))?;
        let script = format!("echo 0 > {USER_CG}/cgroup.procs && exec \"$0\" \"$@\"");
        let us = Server::start_as(&["/bin/sh", "-c", &script], WEBJ, 18482, false)?;
        let cg = fs::read_to_string(format!("/proc/{}/cgroup", us.master)).unwrap_or_default();
        f.check(cg.contains("user.slice/lt-webapp.service"), || {
            format!("lt-webj in {USER_CG}: {cg:?}")
        });
        let ev = exec_by_pid(ctx, us.spawned, "lt-webj")?;
        f.check(
            tags_of(&ev).is_empty() && row_bits(us.master)?.0 == 0,
            || format!("lt-webj under user.slice untagged: {}", show(&ev)),
        );
        drop(us);
        Ok(())
    })();
    f.result("live unit checks", r);
    drop(d);
    let _ = fs::remove_dir_all(WORK);
    fresh()?;
    f.finish()
}

// ---------------------------------------------------------------------------
// K-W2

const LINPEAS: [(&str, &str); 3] = [
    (
        "ruleset.toml",
        include_str!("../../../trueroot/assets/sigma/linpeas/ruleset.toml"),
    ),
    (
        "sudo_list.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/sudo_list.yml"),
    ),
    (
        "suid_find.yml",
        include_str!("../../../trueroot/assets/sigma/linpeas/suid_find.yml"),
    ),
];

const WEB_PACK: [(&str, &str); 2] = [
    (
        "ruleset.toml",
        include_str!("../../../trueroot/assets/sigma/web/ruleset.toml"),
    ),
    (
        "marker_batch.yml",
        include_str!("../../../trueroot/assets/sigma/web/marker_batch.yml"),
    ),
];

fn remove_dir(dir: &str) -> Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {dir}"))
        }
        _ => Ok(()),
    }
}

/// A fresh root-owned 0755 [`SIGMA_DIR`] with `linpeas/` (two of its
/// rules) and `web/`.
fn install_rules() -> Result<()> {
    remove_dir(SIGMA_DIR)?;
    for (sub, files) in [("linpeas", &LINPEAS[..]), ("web", &WEB_PACK[..])] {
        let dir = format!("{SIGMA_DIR}/{sub}");
        fs::create_dir_all(&dir).with_context(|| format!("creating {dir}"))?;
        for d in [SIGMA_DIR, &dir] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
        }
        for (name, text) in files {
            let p = format!("{dir}/{name}");
            fs::write(&p, text).with_context(|| format!("writing {p}"))?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644))?;
        }
    }
    Ok(())
}

fn is_rule(e: &Event, id: &str) -> bool {
    e.event.action == "sigma_match" && e.rule.as_ref().is_some_and(|r| r.id == id)
}

const BATCH: &str = "echo ===; id; echo ===; uname -a; echo ===; sudo -n -l; echo ===; \
                     find / -maxdepth 1 -perm -4000; exit 0";

/// K-W2 (audit half): a marker batch a worker runs raises the marker rule,
/// and the linPEAS `sudo_list` and `suid_find` rules, each alert carrying
/// WEB_SPAWN; the same batch from an untagged shell raises `sudo_list` but
/// not the marker rule.
fn web_marker_batch(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install()?;
    install_rules()?;
    ctx.install_test_catalogue(&catalogue());
    let cfg = format!(
        "sigma_rules_dir = \"{SIGMA_DIR}\"\ncoverage_interval_s = 3600\n\
         ecs_rate_bytes_per_s = 1073741824\necs_burst_bytes = 1073741824\n"
    );
    let (d, _) = start_ready(ctx, &cfg, &[])?;
    let mut f = Fails::default();
    let r = (|| -> Result<()> {
        // Every rule loaded: the marker rule reads `Tags`.
        let deadline = Instant::now() + Duration::from_secs(10);
        let sigma = loop {
            let s = ctx.status_json()?["pipeline"]["sigma"].clone();
            if s["rules_loaded"].as_u64().unwrap_or(0)
                + s["rules_unsupported"].as_u64().unwrap_or(0)
                >= 3
                || Instant::now() >= deadline
            {
                break s;
            }
            sleep(Duration::from_millis(100));
        };
        f.check(sigma["rules_loaded"] == 3, || {
            format!(
                "sigma rules_loaded {}, want 3: {sigma}",
                sigma["rules_loaded"]
            )
        });

        let web = Server::start(18474, false)?;
        let master_id = entity(&exec_by_pid(ctx, web.spawned, "lt-webd")?)?;
        web.run(BATCH)?;
        for id in [
            MARKER_RULE,
            "trueroot.recon.sudo_list",
            "trueroot.recon.suid_find",
        ] {
            match ctx.wait_event(|e| is_rule(e, id) && in_chain(e, &master_id), EV) {
                Ok(e) => f.check(tags_of(&e).contains(&Tag::WebSpawn), || {
                    format!("{id} alert under lt-webd carries WEB_SPAWN: {}", show(&e))
                }),
                Err(_) => f.check(false, || format!("no {id} alert under lt-webd")),
            }
        }
        drop(web);

        // The same batch from an untagged shell.
        let mut c = command(&["/bin/sh", "-c", BATCH])
            .spawn()
            .context("spawning /bin/sh")?;
        let pid = c.id();
        c.wait()?;
        let sh = entity(&exec_by_pid(ctx, pid, "sh")?)?;
        // sudo runs after the shell's exec, so its alert means the shell's
        // exec was evaluated already.
        let control = ctx.wait_event(
            |e| is_rule(e, "trueroot.recon.sudo_list") && in_chain(e, &sh),
            EV,
        );
        f.check(control.is_ok(), || {
            "sudo_list alert for the untagged batch (the control)".into()
        });
        let marker = ctx.events_matching(|e| is_rule(e, MARKER_RULE) && in_chain(e, &sh));
        f.check(marker.is_empty(), || {
            format!(
                "marker alerts for the untagged batch {:?}, want none",
                marker.iter().map(show).collect::<Vec<_>>()
            )
        });
        Ok(())
    })();
    f.result("marker checks", r);
    drop(d);
    let _ = fs::remove_dir_all(WORK);
    remove_dir(SIGMA_DIR)?;
    fresh()?;
    f.finish()
}

// ---------------------------------------------------------------------------
// K-W5

const BURST_RULE: &str = "trueroot.web.burst";
const SENTINEL_RULE: &str = "trueroot.test.burst_sentinel";

/// A `local` rule an untagged shell raises on purpose: detection runs its
/// queue in order, so the sentinel's alert means every exec before it was
/// evaluated, and a burst alert that has not appeared will not.
const SENTINEL: &str = "title: burst test sentinel\n\
id: trueroot.test.burst_sentinel\n\
status: test\n\
logsource:\n  category: process_creation\n  product: linux\n\
detection:\n  selection:\n    CommandLine|contains: lt-burst-sentinel\n  condition: selection\n\
level: low\n";

/// The 25 distinct commands: shell builtins with no digits or paths, so
/// each request is one exec (the shell) and one distinct line.
const WORDS: [&str; 25] = [
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliett",
    "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango",
    "uniform", "victor", "whiskey", "xray", "yankee",
];

fn burst_session(e: &Event) -> Option<&EntityId> {
    e.lineage.as_ref()?.burst.as_ref()?.session.as_ref()
}

/// A `web_burst` alert for the session `master` roots.
fn is_burst(e: &Event, master: &EntityId) -> bool {
    e.event.action == "web_burst"
        && e.rule.as_ref().is_some_and(|r| r.id == BURST_RULE)
        && burst_session(e) == Some(master)
}

fn bursts_of(ctx: &Ctx, master: &EntityId) -> Vec<Event> {
    ctx.events_matching(|e| is_burst(e, master))
}

/// Runs the sentinel and waits for its alert.
fn sentinel(ctx: &Ctx, n: u32) -> Result<()> {
    let tag = format!("lt-burst-sentinel-{n}");
    let st = command(&["/bin/sh", "-c", &format!(": {tag}")])
        .status()
        .context("running the sentinel shell")?;
    ensure!(st.success(), "sentinel shell exited {st}");
    ctx.wait_event(
        |e| {
            is_rule(e, SENTINEL_RULE)
                && e.process
                    .as_ref()
                    .is_some_and(|p| p.args.iter().any(|a| a.contains(&tag)))
        },
        EV,
    )
    .with_context(|| format!("no alert for sentinel {n}"))?;
    Ok(())
}

/// K-W5: 25 requests with distinct commands raise one `web_burst` keyed on
/// the runtime's session, at the 20th and not before; 25 `convert`-style
/// requests that differ only in a file name raise none (normalisation);
/// five marker batches raise the marker half.
fn web_burst(ctx: &Ctx) -> Result<()> {
    fresh()?;
    install()?;
    install_rules()?;
    let sentinel_path = format!("{SIGMA_DIR}/burst_sentinel.yml");
    fs::write(&sentinel_path, SENTINEL).with_context(|| format!("writing {sentinel_path}"))?;
    fs::set_permissions(&sentinel_path, fs::Permissions::from_mode(0o644))?;
    for d in ["up", "th"] {
        fs::create_dir_all(format!("{WORK}/{d}"))?;
    }
    for i in 0..25 {
        fs::write(format!("{WORK}/up/img{i}.jpg"), b"x")?;
    }
    ctx.install_test_catalogue(&catalogue());
    let cfg = format!(
        "sigma_rules_dir = \"{SIGMA_DIR}\"\ncoverage_interval_s = 3600\n\
         ecs_rate_bytes_per_s = 1073741824\necs_burst_bytes = 1073741824\n"
    );
    let (d, _) = start_ready(ctx, &cfg, &[])?;
    let mut f = Fails::default();
    let r = (|| -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let sigma = loop {
            let s = ctx.status_json()?["pipeline"]["sigma"].clone();
            if s["rules_loaded"].as_u64().unwrap_or(0)
                + s["rules_unsupported"].as_u64().unwrap_or(0)
                >= 4
                || Instant::now() >= deadline
            {
                break s;
            }
            sleep(Duration::from_millis(100));
        };
        f.check(sigma["rules_loaded"] == 4, || {
            format!(
                "sigma rules_loaded {}, want 4: {sigma}",
                sigma["rules_loaded"]
            )
        });

        // Distinct commands: quiet at 19, one alert at 20, none after.
        let a = Server::start(18476, false)?;
        let a_id = entity(&exec_by_pid(ctx, a.spawned, "lt-webd")?)?;
        let start = Instant::now();
        for w in &WORDS[..19] {
            a.run(&format!("echo {w}"))?;
        }
        sentinel(ctx, 1)?;
        let early = bursts_of(ctx, &a_id);
        f.check(early.is_empty(), || {
            format!(
                "burst alerts after 19 distinct commands {:?}, want none",
                early.iter().map(show).collect::<Vec<_>>()
            )
        });
        for w in &WORDS[19..] {
            a.run(&format!("echo {w}"))?;
        }
        let took = start.elapsed();
        f.check(took < Duration::from_secs(50), || {
            format!("25 requests took {took:?}, want under 50 s")
        });
        match ctx.wait_event(|e| is_burst(e, &a_id), EV) {
            Ok(e) => {
                let b = e.lineage.as_ref().and_then(|l| l.burst.as_ref());
                f.check(
                    b.is_some_and(|b| {
                        b.count == 20
                            && b.window_s == 60
                            && b.first_command_line.ends_with("echo alpha")
                            && b.last_command_line.ends_with("echo tango")
                            && b.sample.len() == 20
                    }),
                    || {
                        format!(
                            "burst alert: count 20, alpha..tango, 20 samples: {}",
                            show(&e)
                        )
                    },
                );
                f.check(
                    tags_of(&e).contains(&Tag::WebSpawn) && in_chain(&e, &a_id),
                    || format!("burst alert is the spawn's, under lt-webd: {}", show(&e)),
                );
            }
            Err(_) => f.check(false, || format!("no web_burst for session {a_id}")),
        }
        sentinel(ctx, 2)?;
        let all = bursts_of(ctx, &a_id);
        f.check(all.len() == 1, || {
            format!(
                "burst alerts for 25 distinct commands {:?}, want one",
                all.iter().map(show).collect::<Vec<_>>()
            )
        });
        drop(a);

        // `convert`-style: only the file name differs, so it is one line.
        let b = Server::start(18477, false)?;
        let b_id = entity(&exec_by_pid(ctx, b.spawned, "lt-webd")?)?;
        for i in 0..25 {
            b.run(&format!(
                "/usr/bin/cp {WORK}/up/img{i}.jpg {WORK}/th/img{i}.jpg"
            ))?;
        }
        exec_under(ctx, &b_id, "cp", Some(&format!("{WORK}/th/img24.jpg")))?;
        sentinel(ctx, 3)?;
        let quiet = bursts_of(ctx, &b_id);
        f.check(quiet.is_empty(), || {
            format!(
                "burst alerts for 25 per-file copies {:?}, want none",
                quiet.iter().map(show).collect::<Vec<_>>()
            )
        });
        drop(b);

        // Five marker batches: the marker half.
        let c = Server::start(18478, false)?;
        let c_id = entity(&exec_by_pid(ctx, c.spawned, "lt-webd")?)?;
        for w in &WORDS[..5] {
            c.run(&format!("echo ===; echo {w}; echo ==="))?;
        }
        match ctx.wait_event(|e| is_burst(e, &c_id), EV) {
            Ok(e) => f.check(
                e.lineage
                    .as_ref()
                    .and_then(|l| l.burst.as_ref())
                    .is_some_and(|b| b.trigger == BurstTrigger::MarkerBatches && b.count == 5),
                || {
                    format!(
                        "marker burst: trigger marker_batches, count 5: {}",
                        show(&e)
                    )
                },
            ),
            Err(_) => f.check(false, || format!("no marker web_burst for session {c_id}")),
        }
        drop(c);
        Ok(())
    })();
    f.result("burst checks", r);
    drop(d);
    let _ = fs::remove_dir_all(WORK);
    remove_dir(SIGMA_DIR)?;
    fresh()?;
    f.finish()
}

// ---------------------------------------------------------------------------
// K-W7 and K-W3 (config half), slice 2, audit only

const SHIPPED_POLICY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../trueroot/assets/policy.toml"
));
const SHIPPED_ROOTS: &str = "roots = [\"/var/www/html\"]";
/// The `[web] roots` entry of this scenario, under [`WORK`].
const DOCROOT: &str = "/var/tmp/trueroot-web/html";
const SSH_DIR: &str = "/root/.ssh";
const KEY: &str = "/root/.ssh/lt-web-key";
const PHP_DIR: &str = "/etc/php";
const PHP_CONF: &str = "/etc/php/lt-web/conf.d";
const ENV_BODY: &str = "DB_PASSWORD=lt-not-a-secret\n";
const KEY_BODY: &str = "lt-not-a-key\n";
const PGPASS: &str = "/root/.pgpass";
const AWS_DIR: &str = "/root/.aws";
const AWS_CREDS: &str = "/root/.aws/credentials";
const TOKEN_BODY: &str = "lt-not-a-token\n";

/// The policy event for `path` whose opener runs `exe`.
fn policy_by(ctx: &Ctx, path: &str, exe: &str) -> Result<Event> {
    ctx.wait_event(
        |e| is_policy(e) && file_path(e) == Some(path) && exe_name(e) == Some(exe),
        EV,
    )
    .with_context(|| format!("no policy event for {path} opened by {exe}"))
}

/// `what` names `rule` in audit with `tag` among its tags.
fn check_record(f: &mut Fails, what: &str, e: &Event, rule: &str, tag: Tag) {
    f.check(
        rule_id(e) == Some(rule)
            && effective(e) == Some(Effective::Audit)
            && tags_of(e).contains(&tag),
        || {
            format!(
                "{what}: rule {:?} effective {:?} tags {:?}, want {rule} audit with {tag:?}: {}",
                rule_id(e),
                effective(e),
                tags_of(e),
                show(e)
            )
        },
    );
}

/// K-W7 and the config half of K-W3 (design §5.3, §5.7), with the shipped
/// policy and `[web] roots` set to a scratch document root:
/// - the runtime reading its own `.env` (an include) is not recorded; a
///   shell it runs reading it is, by `web.appcfg.spawn`;
/// - the runtime reading root's ssh key is recorded by `cred.ssh.web`;
/// - a shell it runs writing a PHP ini is recorded by `persist.php.web`;
/// - the runtime reading root's `.pgpass` is not recorded, a shell it runs
///   reading it is (`cred.tokens.web` is `WEB_SPAWN` only, owner ruling
///   2026-12-09);
/// - the runtime reading root's `~/.aws/credentials` is recorded by
///   `cred.aws-sso.web`;
/// - a shell it runs reading files the slice 4 globs guard (`.env.local`,
///   Rails `config/master.key` beside the root) is recorded by
///   `web.appcfg.spawn`.
///
/// Audit only: every access succeeds.
fn web_app_credentials(ctx: &Ctx) -> Result<()> {
    ensure!(
        SHIPPED_POLICY.contains(SHIPPED_ROOTS),
        "the shipped [web] roots line changed"
    );
    let active = SHIPPED_POLICY.replace(SHIPPED_ROOTS, &format!("roots = [\"{DOCROOT}\"]"));
    for p in [KEY, PGPASS, AWS_CREDS] {
        ensure!(!Path::new(p).exists(), "{p} exists; not overwriting it");
    }
    ensure!(
        !Path::new(PHP_CONF).exists(),
        "{PHP_CONF} exists; not overwriting it"
    );
    fresh()?;
    install()?;
    ctx.install_test_catalogue(&catalogue());
    remove_dir(POLICY_DIR)?;
    write(&format!("{POLICY_DIR}/active.toml"), &active)?;
    // Seeded before the daemon starts: classes are resolved at apply.
    let env = format!("{DOCROOT}/.env");
    write(&env, ENV_BODY)?;
    // Slice 4 globs: guarded because they exist at apply.
    let globbed = [
        format!("{DOCROOT}/.env.local"),
        format!("{WORK}/config/master.key"),
    ];
    for g in &globbed {
        write(g, ENV_BODY)?;
    }
    let made_ssh = !Path::new(SSH_DIR).exists();
    if made_ssh {
        fs::create_dir(SSH_DIR)?;
        fs::set_permissions(SSH_DIR, fs::Permissions::from_mode(0o700))?;
    }
    write(KEY, KEY_BODY)?;
    write(PGPASS, TOKEN_BODY)?;
    let made_aws = !Path::new(AWS_DIR).exists();
    write(AWS_CREDS, TOKEN_BODY)?;
    let made_php = !Path::new(PHP_DIR).exists();
    fs::create_dir_all(PHP_CONF).with_context(|| format!("creating {PHP_CONF}"))?;

    let mut f = Fails::default();
    let started = start_ready(ctx, "", &[]);
    let r = (|| -> Result<()> {
        let (_, status) = started.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
        ensure!(
            status["policy"]["last_error"].is_null()
                && status["policy"]["generation"].as_u64() > Some(0),
            "policy not loaded at start: {}",
            status["policy"]
        );
        print_named_memory();
        let web = Server::start(18475, false)?;

        // The runtime includes its own config: not matched.
        let body = get(web.port, &format!("/include?path={}", encode(&env)))?;
        let want = format!("read {} bytes", ENV_BODY.len());
        f.check(body.contains(&want), || {
            format!("include of .env answered {body:?}")
        });
        // A shell it runs reads it: web.appcfg.spawn.
        let out = web.run(&format!("cat {env} >/dev/null && echo lt-cat-ok"))?;
        f.check(out.contains("lt-cat-ok"), || {
            format!("cat of .env answered {out:?} (audit must not deny)")
        });
        let cat = policy_by(ctx, &env, "cat")?;
        check_record(
            &mut f,
            "cat of .env",
            &cat,
            "web.appcfg.spawn",
            Tag::WebSpawn,
        );

        // A shell it runs reads the globbed files: web.appcfg.spawn.
        for g in &globbed {
            let out = web.run(&format!("cat {g} >/dev/null && echo lt-cat-ok"))?;
            f.check(out.contains("lt-cat-ok"), || {
                format!("cat of {g} answered {out:?} (audit must not deny)")
            });
            let cat = policy_by(ctx, g, "cat")?;
            check_record(
                &mut f,
                &format!("cat of {g}"),
                &cat,
                "web.appcfg.spawn",
                Tag::WebSpawn,
            );
        }

        // The runtime reads root's ssh key: cred.ssh.web.
        let body = get(web.port, &format!("/include?path={}", encode(KEY)))?;
        let want = format!("read {} bytes", KEY_BODY.len());
        f.check(body.contains(&want), || {
            format!("include of the key answered {body:?} (audit must not deny)")
        });
        let key = policy_by(ctx, KEY, "lt-webd")?;
        check_record(
            &mut f,
            "lt-webd reading the key",
            &key,
            "cred.ssh.web",
            Tag::WebRuntime,
        );

        // The runtime reads a .pgpass: not matched (WEB_SPAWN only).
        let body = get(web.port, &format!("/include?path={}", encode(PGPASS)))?;
        let want = format!("read {} bytes", TOKEN_BODY.len());
        f.check(body.contains(&want), || {
            format!("include of .pgpass answered {body:?}")
        });
        // A shell it runs reads it: cred.tokens.web.
        web.run(&format!("cat {PGPASS} >/dev/null"))?;
        let pg = policy_by(ctx, PGPASS, "cat")?;
        check_record(
            &mut f,
            "cat of .pgpass",
            &pg,
            "cred.tokens.web",
            Tag::WebSpawn,
        );

        // The runtime reads AWS keys: cred.aws-sso.web.
        let body = get(web.port, &format!("/include?path={}", encode(AWS_CREDS)))?;
        f.check(body.contains(&want), || {
            format!("include of the AWS credentials answered {body:?}")
        });
        let aws = policy_by(ctx, AWS_CREDS, "lt-webd")?;
        check_record(
            &mut f,
            "lt-webd reading AWS credentials",
            &aws,
            "cred.aws-sso.web",
            Tag::WebRuntime,
        );

        // A shell it runs writes a PHP ini: persist.php.web.
        let ini = format!("{PHP_CONF}/zz-lt.ini");
        let out = web.run(&format!(
            "echo auto_prepend_file=/usr/lib/php/lt.php > {ini} && echo lt-ini-ok"
        ))?;
        f.check(out.contains("lt-ini-ok"), || {
            format!("write of the ini answered {out:?} (audit must not deny)")
        });
        let php = ctx
            .wait_event(
                |e| {
                    // A name created below a tree class's top directory
                    // is reported by its basename only (limitations.md).
                    is_policy(e)
                        && rule_id(e) == Some("persist.php.web")
                        && file_path(e).is_some_and(|p| p == ini || p == "zz-lt.ini")
                },
                EV,
            )
            .with_context(|| {
                format!(
                    "no persist.php.web event under /etc/php; policy events: {:?}",
                    ctx.events_matching(is_policy)
                        .iter()
                        .map(|e| (
                            rule_id(e).map(str::to_owned),
                            file_path(e).map(str::to_owned),
                            e.lineage.as_ref().and_then(|l| l.hook.clone()),
                            tags_of(e),
                        ))
                        .collect::<Vec<_>>()
                )
            })?;
        println!("  ini write recorded as {:?}", file_path(&php));
        check_record(&mut f, "ini write", &php, "persist.php.web", Tag::WebSpawn);

        // The includes of .env and .pgpass, well before later records,
        // left none.
        let own = ctx.events_matching(|e| {
            is_policy(e)
                && (file_path(e) == Some(env.as_str()) || file_path(e) == Some(PGPASS))
                && exe_name(e) == Some("lt-webd")
        });
        f.check(own.is_empty(), || {
            format!(
                "the runtime's own .env or .pgpass include was recorded: {:?}",
                own.iter().map(show).collect::<Vec<_>>()
            )
        });
        drop(web);
        Ok(())
    })();
    f.result("web policy checks", r);
    drop(started);
    let _ = fs::remove_file(KEY);
    let _ = fs::remove_file(PGPASS);
    if made_aws {
        let _ = fs::remove_dir_all(AWS_DIR);
    } else {
        let _ = fs::remove_file(AWS_CREDS);
    }
    if made_ssh {
        let _ = fs::remove_dir_all(SSH_DIR);
    }
    let _ = fs::remove_dir_all(if made_php { PHP_DIR } else { "/etc/php/lt-web" });
    remove_dir(POLICY_DIR)?;
    let _ = fs::remove_dir_all(WORK);
    fresh()?;
    f.finish()
}

// ---------------------------------------------------------------------------
// S1 (slice 5): the `file_exec` hook bit

/// The executable the S1 class guards: a copy of `echo`, so its output
/// shows whether it ran. The name ends in `-echo`: Ubuntu 26.04's coreutils
/// is one multicall binary that picks the tool from the end of its name.
const S1_TOOL: &str = "/var/tmp/trueroot-web/lt-s1-echo";

/// S1's test policy: a `file_exec`-only class over [`S1_TOOL`] and a
/// `WEB_SPAWN` deny rule in `MODE`.
const S1_POLICY: &str = r#"version = 2

[[object_class]]
id = "s1.exec"
hooks = ["file_exec"]
paths = ["/var/tmp/trueroot-web/lt-s1-echo"]

[[rule]]
id = "s1.exec.spawn"
object_class = "s1.exec"
tags = ["WEB_SPAWN"]
action = "deny"
mode = "MODE"
"#;

/// The hook a policy record reports.
fn hook_of(e: &Event) -> Option<&str> {
    e.lineage.as_ref().and_then(|l| l.hook.as_deref())
}

/// Every policy record for `path`, as (rule, hook, executable) triples.
fn records_for(ctx: &Ctx, path: &str) -> Vec<(Option<String>, Option<String>, Option<String>)> {
    ctx.events_matching(|e| is_policy(e) && file_path(e) == Some(path))
        .iter()
        .map(|e| {
            (
                rule_id(e).map(str::to_owned),
                hook_of(e).map(str::to_owned),
                exe_name(e).map(str::to_owned),
            )
        })
        .collect()
}

/// Installs `lt-webd`, [`S1_TOOL`] and S1's policy in `mode`, then starts
/// the daemon with enforcement armed.
fn s1_begin(ctx: &Ctx, mode: &str) -> Result<(DaemonGuard, serde_json::Value)> {
    fresh()?;
    install()?;
    copy_exe("/bin/echo", S1_TOOL, 0o755)?;
    ctx.install_test_catalogue(&catalogue());
    remove_dir(POLICY_DIR)?;
    write(
        &format!("{POLICY_DIR}/active.toml"),
        &S1_POLICY.replace("MODE", mode),
    )?;
    let (d, status) = start_ready(ctx, "enforce_enabled = true\n", &[])?;
    ensure!(
        status["policy"]["last_error"].is_null()
            && status["policy"]["generation"].as_u64() > Some(0),
        "policy not loaded at start: {}",
        status["policy"]
    );
    Ok((d, status))
}

/// S1 (design §7 item 5): `lsm/file_open` (and its fentry twin on T1) sees
/// the open `execve` makes of the program, with `__FMODE_EXEC`, and a
/// `file_exec`-only class tells it apart from a read:
/// - a shell the runtime runs reading the file (`cat`) is not recorded;
/// - the harness (untagged) running it is not recorded;
/// - that shell running it is recorded by `s1.exec.spawn` with hook
///   `file_exec`, in audit, and it runs;
/// - on a T2 leg, with the rule in enforce: the exec fails (EACCES, the
///   shell prints no output) and the record is `denied`.
fn web_file_exec(ctx: &Ctx) -> Result<()> {
    let mut f = Fails::default();
    let audit = s1_begin(ctx, "audit");
    let r = (|| -> Result<()> {
        audit.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
        let web = Server::start(18483, false)?;
        // A read: not a file_exec.
        let out = web.run(&format!("cat {S1_TOOL} >/dev/null && echo lt-cat-ok"))?;
        f.check(out.contains("lt-cat-ok"), || {
            format!("cat of the tool answered {out:?}")
        });
        // Untagged: no rule applies.
        let st = command(&[S1_TOOL, "lt-untagged"]).status()?;
        f.check(st.success(), || format!("untagged run exited {st}"));
        // The exec by a WEB_SPAWN shell.
        let out = web.run(&format!("{S1_TOOL} lt-s1-ran"))?;
        f.check(out.contains("lt-s1-ran"), || {
            format!("audit exec answered {out:?} (audit must not deny)")
        });
        let e = ctx
            .wait_event(|e| is_policy(e) && rule_id(e) == Some("s1.exec.spawn"), EV)
            .with_context(|| {
                format!(
                    "no s1.exec.spawn record; records for the tool: {:?}",
                    records_for(ctx, S1_TOOL)
                )
            })?;
        println!("  exec record: {}", show(&e));
        f.check(
            hook_of(&e) == Some("file_exec")
                && file_path(&e) == Some(S1_TOOL)
                && effective(&e) == Some(Effective::Audit)
                && tags_of(&e).contains(&Tag::WebSpawn),
            || {
                format!(
                    "exec record: hook {:?} path {:?} effective {:?} tags {:?}, want \
                     file_exec {S1_TOOL} audit with WebSpawn",
                    hook_of(&e),
                    file_path(&e),
                    effective(&e),
                    tags_of(&e)
                )
            },
        );
        // The read and the untagged run, both before it, left one record
        // only (the exec).
        let all = records_for(ctx, S1_TOOL);
        f.check(all.len() == 1, || {
            format!("records for the tool: {all:?}, want the exec's only")
        });
        drop(web);
        Ok(())
    })();
    f.result("audit half", r);
    drop(audit);

    if !super::T2_LEGS.contains(&ctx.distro.as_str()) {
        println!("  skip enforce half: no BPF-LSM on {}", ctx.distro);
    } else {
        let enforce = s1_begin(ctx, "enforce");
        let r = (|| -> Result<()> {
            enforce.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
            let web = Server::start(18484, false)?;
            let out = web.run(&format!("{S1_TOOL} lt-s1-ran; echo lt-rc=$?"))?;
            f.check(
                !out.contains("lt-s1-ran") && out.contains("lt-rc=126"),
                || format!("enforce exec answered {out:?}, want no output and rc 126"),
            );
            let e = ctx
                .wait_event(|e| is_policy(e) && rule_id(e) == Some("s1.exec.spawn"), EV)
                .context("no s1.exec.spawn record in enforce")?;
            f.check(
                hook_of(&e) == Some("file_exec") && effective(&e) == Some(Effective::Denied),
                || {
                    format!(
                        "enforce record: hook {:?} effective {:?}, want file_exec denied: {}",
                        hook_of(&e),
                        effective(&e),
                        show(&e)
                    )
                },
            );
            drop(web);
            Ok(())
        })();
        f.result("enforce half", r);
        drop(enforce);
    }
    remove_dir(POLICY_DIR)?;
    let _ = fs::remove_dir_all(WORK);
    fresh()?;
    f.finish()
}

// ---------------------------------------------------------------------------
// K-W2, deny half (slice 5): exec.web-deny and web.staged

/// A payload tool every Lima leg has, in `exec.web-deny`.
const KW2_TOOLS: &[&str] = &["/usr/bin/curl", "/usr/bin/wget", "/usr/bin/base64"];

/// A native executable staged in a temporary directory: a copy of `echo`,
/// named like [`S1_TOOL`] for the same reason.
const STAGED: &str = "/var/tmp/trueroot-web/lt-staged-echo";

/// The ELF loader at its ABI path (`PT_INTERP`), x86_64 then aarch64: the
/// one `ld.so <payload>` names, and the one the kernel opens with
/// `__FMODE_EXEC` for every dynamically linked exec.
const LOADERS: &[&str] = &["/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux-aarch64.so.1"];

/// `exec.web-deny.spawn`'s tags as the shipped policy writes them, and
/// `exec.web-loader.spawn`'s (issue #86).
const WEB_DENY_TAGS: &str = "\"WEB_SPAWN\", \"WEB_RUNTIME\"";

/// The shipped rule `id`'s block, with its `tags` list as written, in
/// `mode`.
fn rule_block(id: &str, class: &str, tags: &str, mode: &str) -> String {
    format!(
        "id = \"{id}\"\nobject_class = \"{class}\"\ntags = [{tags}]\naction = \"deny\"\nmode = \"{mode}\""
    )
}

/// The shipped policy with `[web] roots` at [`DOCROOT`] and the rules
/// `(id, class, tags)` switched to enforce: a test policy (owner ruling D1
/// ships every `.web` rule in audit).
fn shipped_with_enforced(rules: &[(&str, &str, &str)]) -> Result<String> {
    ensure!(
        SHIPPED_POLICY.contains(SHIPPED_ROOTS),
        "the shipped [web] roots line changed"
    );
    let mut p = SHIPPED_POLICY.replace(SHIPPED_ROOTS, &format!("roots = [\"{DOCROOT}\"]"));
    for (id, class, tags) in rules {
        let audit = rule_block(id, class, tags, "audit");
        ensure!(p.contains(&audit), "the shipped {id} block changed");
        p = p.replace(&audit, &rule_block(id, class, tags, "enforce"));
    }
    Ok(p)
}

/// The shipped policy with `[web] roots` at [`DOCROOT`] and, with
/// `enforce`, `exec.web-deny.spawn`, `exec.web-loader.spawn` and
/// `web.staged.spawn` in enforce (a test policy: owner ruling D1 ships
/// every `.web` rule in audit).
fn kw2_policy(enforce: bool) -> Result<String> {
    shipped_with_enforced(if enforce {
        &[
            ("exec.web-deny.spawn", "exec.web-deny", WEB_DENY_TAGS),
            ("exec.web-loader.spawn", "exec.web-loader", WEB_DENY_TAGS),
            ("web.staged.spawn", "web.staged", "\"WEB_SPAWN\""),
        ]
    } else {
        &[]
    })
}

/// Installs the fixtures and [`kw2_policy`], then starts the daemon with
/// enforcement armed. The tool and [`STAGED`]'s directory exist before the
/// policy is applied.
fn kw2_begin(ctx: &Ctx, enforce: bool) -> Result<(DaemonGuard, serde_json::Value)> {
    fresh()?;
    install()?;
    ctx.install_test_catalogue(&catalogue());
    remove_dir(POLICY_DIR)?;
    write(&format!("{POLICY_DIR}/active.toml"), &kw2_policy(enforce)?)?;
    let (d, status) = start_ready(ctx, "enforce_enabled = true\n", &[])?;
    ensure!(
        status["policy"]["last_error"].is_null()
            && status["policy"]["generation"].as_u64() > Some(0),
        "policy not loaded at start: {}",
        status["policy"]
    );
    // Created after apply: the /var/tmp tree covers it by its directory.
    copy_exe("/bin/echo", STAGED, 0o755)?;
    Ok((d, status))
}

/// Whether `e` was made by `by`: [`Tag::WebSpawn`], what the runtime runs,
/// or [`Tag::WebRuntime`] without `WebSpawn`, the runtime itself.
fn made_by(e: &Event, by: Tag) -> bool {
    let t = tags_of(e);
    t.contains(&by) && (by == Tag::WebSpawn || !t.contains(&Tag::WebSpawn))
}

/// Waits for `rule`'s record of `path` made by `by` ([`made_by`]) and
/// checks it is a `file_exec` with `want` effect.
fn kw2_record(
    ctx: &Ctx,
    f: &mut Fails,
    rule: &str,
    path: &str,
    want: Effective,
    by: Tag,
) -> Result<()> {
    exec_record(ctx, f, rule, &[path], "file_exec", want, by)
}

/// Waits for `rule`'s record of one of `paths` made by `by` ([`made_by`])
/// and checks it is on `hook` with `want` effect.
fn exec_record(
    ctx: &Ctx,
    f: &mut Fails,
    rule: &str,
    paths: &[&str],
    hook: &str,
    want: Effective,
    by: Tag,
) -> Result<()> {
    let e = ctx
        .wait_event(
            |e| {
                is_policy(e)
                    && rule_id(e) == Some(rule)
                    && file_path(e).is_some_and(|p| paths.contains(&p))
                    && made_by(e, by)
            },
            EV,
        )
        .with_context(|| {
            let all: Vec<_> = paths.iter().flat_map(|p| records_for(ctx, p)).collect();
            format!("no {rule} record by {by:?}; records for {paths:?}: {all:?}")
        })?;
    println!("  {rule}: {}", show(&e));
    f.check(
        hook_of(&e) == Some(hook) && effective(&e) == Some(want),
        || {
            format!(
                "{rule}: hook {:?} effective {:?} tags {:?}, want {hook} {paths:?} {want:?} by \
                 {by:?}",
                hook_of(&e),
                effective(&e),
                tags_of(&e)
            )
        },
    );
    Ok(())
}

/// K-W2's deny half (design §8, slice 5), on the shipped policy:
/// - audit: a shell the runtime runs reading a payload tool (`cat`) is not
///   recorded; its exec of the tool is `exec.web-deny.spawn` (`file_exec`,
///   audit) and the tool runs; the runtime's own exec of the tool, with no
///   shell, is `exec.web-deny.spawn` too, with `WebRuntime` and no
///   `WebSpawn` (slice 5b); its exec of an `echo` copied into /var/tmp is
///   `web.staged.spawn` and runs; its `ld.so <program>` is
///   `exec.web-loader.spawn` (`exec_target`, audit; issue #86) and runs,
///   and that is the loader's only record: the kernel also opens the
///   loader with `__FMODE_EXEC` as every dynamic exec's `PT_INTERP`, which
///   `exec_target` (the bprm check of the program `execve` names) does not
///   see (a `file_exec` class holding it matched every exec in slice 5b);
/// - enforce (a test policy, T2 legs): those execs fail (sh exits 126, the
///   runtime's spawn fails) and their records are `denied`; the untagged
///   harness still runs the tool and the loader.
fn web_exec_deny(ctx: &Ctx) -> Result<()> {
    let tool = KW2_TOOLS
        .iter()
        .find(|t| Path::new(t).exists())
        .with_context(|| format!("none of {KW2_TOOLS:?} on this leg"))?;
    // The record names the file opened, after symlinks.
    let tool_path = fs::canonicalize(tool)?.to_string_lossy().into_owned();
    println!("  tool: {tool} ({tool_path})");
    let loader = LOADERS
        .iter()
        .find(|l| Path::new(l).exists())
        .with_context(|| format!("none of {LOADERS:?} on this leg"))?;
    let loader_path = fs::canonicalize(loader)?.to_string_lossy().into_owned();
    println!("  loader: {loader} ({loader_path})");
    let mut f = Fails::default();

    let audit = kw2_begin(ctx, false);
    let r = (|| -> Result<()> {
        audit.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
        let web = Server::start(18485, false)?;
        let out = web.run(&format!("cat {tool} >/dev/null && echo lt-cat-ok"))?;
        f.check(out.contains("lt-cat-ok"), || {
            format!("cat answered {out:?}")
        });
        let out = web.run(&format!("{tool} --version >/dev/null; echo lt-rc=$?"))?;
        f.check(out.contains("lt-rc=0"), || {
            format!("audit exec of {tool} answered {out:?}")
        });
        kw2_record(
            ctx,
            &mut f,
            "exec.web-deny.spawn",
            &tool_path,
            Effective::Audit,
            Tag::WebSpawn,
        )?;
        let all = records_for(ctx, &tool_path);
        f.check(all.len() == 1, || {
            format!("records for {tool_path}: {all:?}, want the exec's only")
        });
        // The runtime execs the tool itself (`proc_open` with an array).
        let out = web.exec(&format!("{tool} --version"))?;
        f.check(out.contains("lt-rc=0"), || {
            format!("audit direct exec of {tool} answered {out:?}")
        });
        kw2_record(
            ctx,
            &mut f,
            "exec.web-deny.spawn",
            &tool_path,
            Effective::Audit,
            Tag::WebRuntime,
        )
        .unwrap_or_else(|e| f.check(false, || format!("direct exec: {e:#}")));
        // `ld.so <program>`: the program is mapped, not exec-opened; the
        // loader is the program `execve` names (issue #86).
        let out = web.run(&format!("{loader} /bin/true; echo lt-rc=$?"))?;
        f.check(out.contains("lt-rc=0"), || {
            format!("audit exec of {loader} answered {out:?}")
        });
        exec_record(
            ctx,
            &mut f,
            "exec.web-loader.spawn",
            &[loader, &loader_path],
            "exec_target",
            Effective::Audit,
            Tag::WebSpawn,
        )
        .unwrap_or_else(|e| f.check(false, || format!("ld.so exec: {e:#}")));
        let out = web.run(&format!("{STAGED} lt-staged-ran"))?;
        f.check(out.contains("lt-staged-ran"), || {
            format!("audit staged exec answered {out:?}")
        });
        kw2_record(
            ctx,
            &mut f,
            "web.staged.spawn",
            STAGED,
            Effective::Audit,
            Tag::WebSpawn,
        )?;
        // Every dynamic exec above opened the loader with `open_exec` as
        // its `PT_INTERP`; only the `ld.so` run named it as the program.
        let mut all = records_for(ctx, &loader_path);
        if *loader != loader_path {
            all.extend(records_for(ctx, loader));
        }
        f.check(all.len() == 1, || {
            format!(
                "{} records for {loader_path}: {all:?}, want the ld.so exec's only",
                all.len()
            )
        });
        drop(web);
        Ok(())
    })();
    f.result("audit", r);
    drop(audit);

    if !super::T2_LEGS.contains(&ctx.distro.as_str()) {
        println!("  skip enforce: no BPF-LSM on {}", ctx.distro);
    } else {
        let enforce = kw2_begin(ctx, true);
        let r = (|| -> Result<()> {
            enforce.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
            let web = Server::start(18486, false)?;
            let out = web.run(&format!("{tool} --version; echo lt-rc=$?"))?;
            f.check(out.contains("lt-rc=126"), || {
                format!("enforce exec of {tool} answered {out:?}, want rc 126")
            });
            kw2_record(
                ctx,
                &mut f,
                "exec.web-deny.spawn",
                &tool_path,
                Effective::Denied,
                Tag::WebSpawn,
            )?;
            let out = web.exec(&format!("{tool} --version"))?;
            f.check(out.contains("spawn failed"), || {
                format!("enforce direct exec of {tool} answered {out:?}, want spawn failed")
            });
            kw2_record(
                ctx,
                &mut f,
                "exec.web-deny.spawn",
                &tool_path,
                Effective::Denied,
                Tag::WebRuntime,
            )
            .unwrap_or_else(|e| f.check(false, || format!("enforce direct exec: {e:#}")));
            let out = web.run(&format!("{STAGED} lt-staged-ran; echo lt-rc=$?"))?;
            f.check(
                !out.contains("lt-staged-ran") && out.contains("lt-rc=126"),
                || format!("enforce staged exec answered {out:?}, want no output and rc 126"),
            );
            kw2_record(
                ctx,
                &mut f,
                "web.staged.spawn",
                STAGED,
                Effective::Denied,
                Tag::WebSpawn,
            )?;
            // `ld.so <program>` is refused at the loader's bprm check; the
            // shell above started, so its own `PT_INTERP` open was not.
            let out = web.run(&format!("{loader} /bin/true; echo lt-rc=$?"))?;
            f.check(out.contains("lt-rc=126"), || {
                format!("enforce exec of {loader} answered {out:?}, want rc 126")
            });
            exec_record(
                ctx,
                &mut f,
                "exec.web-loader.spawn",
                &[loader, &loader_path],
                "exec_target",
                Effective::Denied,
                Tag::WebSpawn,
            )
            .unwrap_or_else(|e| f.check(false, || format!("enforce ld.so exec: {e:#}")));
            // The harness is untagged: the tool and the loader still run
            // for it.
            let st = command(&[tool, "--version"]).output()?.status;
            f.check(st.success(), || format!("untagged {tool} exited {st}"));
            let st = command(&[loader, "/bin/true"]).output()?.status;
            f.check(st.success(), || format!("untagged {loader} exited {st}"));
            drop(web);
            Ok(())
        })();
        f.result("enforce", r);
        drop(enforce);
    }
    remove_dir(POLICY_DIR)?;
    let _ = fs::remove_dir_all(WORK);
    fresh()?;
    f.finish()
}

// ---------------------------------------------------------------------------
// K-W3 (slice 5): web.docroot, web.uploads and the PHP ini drop

/// The upload tree [`web_docroot`] uses: a root of `web.uploads`.
const UPLOADS: &str = "/var/tmp/trueroot-web/html/uploads";

/// What a shell the runtime runs drops into PHP's configuration.
const INI_DROP: &str = "echo auto_prepend_file=/var/tmp/lt-x.php";

/// The test policy's enforced rules for K-W3's deny half.
const KW3_ENFORCED: &[(&str, &str, &str)] = &[
    ("web.uploads.runtime", "web.uploads", "\"WEB_RUNTIME\""),
    ("web.docroot.spawn", "web.docroot", "\"WEB_SPAWN\""),
    (
        "persist.php.web",
        "persist.php",
        "\"WEB_RUNTIME\", \"WEB_SPAWN\"",
    ),
];

/// The first record of one of `rules` for `path`, within [`EV`]; a miss
/// is a failure in `f`. A name below a tree class's top directory is
/// recorded by its basename (docs/limitations.md), so that matches too.
fn record_of(f: &mut Fails, ctx: &Ctx, rules: &[&str], path: &str) -> Option<Event> {
    let base = path.rsplit('/').next().unwrap_or(path);
    let r = ctx.wait_event(
        |e| {
            is_policy(e)
                && rule_id(e).is_some_and(|r| rules.contains(&r))
                && (file_path(e) == Some(path) || file_path(e) == Some(base))
        },
        EV,
    );
    if let Err(e) = &r {
        f.check(false, || {
            format!(
                "no {rules:?} record for {path}; its records: {:?}: {e:#}",
                records_for(ctx, path)
            )
        });
    }
    r.ok()
}

/// Checks that `e` is `want`, carrying `tag`.
fn check_effect(f: &mut Fails, what: &str, e: &Event, want: Effective, tag: Tag) {
    f.check(
        effective(e) == Some(want) && tags_of(e).contains(&tag),
        || {
            format!(
                "{what}: effective {:?} tags {:?} hook {:?}, want {want:?} with {tag:?}: {}",
                effective(e),
                tags_of(e),
                hook_of(e),
                show(e)
            )
        },
    );
}

/// Installs the fixtures, [`DOCROOT`], [`UPLOADS`] and [`PHP_CONF`] (all
/// before apply: they are tree roots), and `policy`, then starts the
/// daemon with enforcement armed.
fn kw3_begin(ctx: &Ctx, policy: &str) -> Result<(DaemonGuard, serde_json::Value)> {
    fresh()?;
    install()?;
    ctx.install_test_catalogue(&catalogue());
    remove_dir(POLICY_DIR)?;
    let _ = fs::remove_dir_all(WORK);
    let _ = fs::remove_file(format!("{PHP_CONF}/zz.ini"));
    fs::create_dir_all(UPLOADS).with_context(|| format!("creating {UPLOADS}"))?;
    fs::create_dir_all(PHP_CONF).with_context(|| format!("creating {PHP_CONF}"))?;
    write(&format!("{WORK}/x.txt"), "lt-copy\n")?;
    write(&format!("{POLICY_DIR}/active.toml"), policy)?;
    let (d, status) = start_ready(ctx, "enforce_enabled = true\n", &[])?;
    ensure!(
        status["policy"]["last_error"].is_null()
            && status["policy"]["generation"].as_u64() > Some(0),
        "policy not loaded at start: {}",
        status["policy"]
    );
    Ok((d, status))
}

/// K-W3 (design §8, slice 5), on the shipped policy with `[web] roots` at
/// [`DOCROOT`]:
/// - audit: the runtime uploading `uploads/zz.php` and `uploads/.user.ini`
///   is recorded by `web.uploads.runtime`, `top.php` in the root by
///   `web.docroot.runtime`; its `uploads/a.jpg` and `cache.html` are not
///   recorded; a shell it runs copying a file to `zz.php` in the root is
///   `web.docroot.spawn`; that shell dropping an ini into PHP's conf.d is
///   `persist.php.web`;
/// - enforce (a test policy, T2 legs): the runtime's `.php` upload, the
///   copy and the ini drop fail and are `denied`; its `.jpg` upload still
///   works.
fn web_docroot(ctx: &Ctx) -> Result<()> {
    ensure!(
        !Path::new(PHP_CONF).exists(),
        "{PHP_CONF} exists; not overwriting it"
    );
    let made_php = !Path::new(PHP_DIR).exists();
    let ini = format!("{PHP_CONF}/zz.ini");
    let copied = format!("{DOCROOT}/zz.php");
    let mut f = Fails::default();

    let audit = shipped_with_enforced(&[]).and_then(|p| kw3_begin(ctx, &p));
    let r = (|| -> Result<()> {
        audit.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
        let web = Server::start(18487, false)?;
        for (name, rule) in [
            ("uploads/zz.php", Some("web.uploads.runtime")),
            ("uploads/.user.ini", Some("web.uploads.runtime")),
            ("uploads/a.jpg", None),
            ("top.php", Some("web.docroot.runtime")),
            ("cache.html", None),
        ] {
            let path = format!("{DOCROOT}/{name}");
            let body = get(web.port, &format!("/upload?path={}", encode(&path)))?;
            f.check(body.contains("wrote 10 bytes"), || {
                format!("audit upload of {name} answered {body:?}")
            });
            if let Some(rule) = rule
                && let Some(e) = record_of(&mut f, ctx, &[rule], &path)
            {
                println!("  {name}: {}", show(&e));
                check_effect(&mut f, name, &e, Effective::Audit, Tag::WebRuntime);
            }
        }
        let out = web.run(&format!("cp {WORK}/x.txt {copied} && echo lt-cp-ok"))?;
        f.check(out.contains("lt-cp-ok"), || {
            format!("audit cp answered {out:?}")
        });
        // `cp` holds `WEB_RUNTIME` too, so `web.docroot.runtime` matches
        // its `.php` as well; with both audit, the record names the first
        // by id.
        let docroot = ["web.docroot.spawn", "web.docroot.runtime"];
        if let Some(e) = record_of(&mut f, ctx, &docroot, &copied) {
            check_effect(&mut f, "cp", &e, Effective::Audit, Tag::WebSpawn);
        }
        let out = web.run(&format!("{INI_DROP} > {ini} && echo lt-ini-ok"))?;
        f.check(out.contains("lt-ini-ok"), || {
            format!("audit ini drop answered {out:?}")
        });
        if let Some(e) = record_of(&mut f, ctx, &["persist.php.web"], &ini) {
            check_effect(&mut f, "ini drop", &e, Effective::Audit, Tag::WebSpawn);
        }
        // Written before the cp and the ini drop, so all in the log by now.
        for name in ["uploads/a.jpg", "cache.html"] {
            let path = format!("{DOCROOT}/{name}");
            let recs = records_for(ctx, &path);
            f.check(recs.is_empty(), || {
                format!("the runtime's {name} was recorded: {recs:?}")
            });
        }
        drop(web);
        Ok(())
    })();
    f.result("audit", r);
    drop(audit);

    if !super::T2_LEGS.contains(&ctx.distro.as_str()) {
        println!("  skip enforce: no BPF-LSM on {}", ctx.distro);
    } else {
        let enforce = shipped_with_enforced(KW3_ENFORCED).and_then(|p| kw3_begin(ctx, &p));
        let r = (|| -> Result<()> {
            enforce.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
            let web = Server::start(18488, false)?;
            let php = format!("{UPLOADS}/zz.php");
            let body = get(web.port, &format!("/upload?path={}", encode(&php)))?;
            f.check(body.contains("write failed"), || {
                format!("enforce .php upload answered {body:?}")
            });
            if let Some(e) = record_of(&mut f, ctx, &["web.uploads.runtime"], &php) {
                check_effect(
                    &mut f,
                    "enforce .php upload",
                    &e,
                    Effective::Denied,
                    Tag::WebRuntime,
                );
            }
            let jpg = format!("{UPLOADS}/b.jpg");
            let body = get(web.port, &format!("/upload?path={}", encode(&jpg)))?;
            f.check(body.contains("wrote 10 bytes"), || {
                format!("enforce .jpg upload answered {body:?} (the runtime must still upload)")
            });
            let out = web.run(&format!("cp {WORK}/x.txt {copied}; echo lt-rc=$?"))?;
            f.check(
                !out.contains("lt-rc=0") && !Path::new(&copied).exists(),
                || format!("enforce cp answered {out:?}"),
            );
            // Enforce over audit: `.spawn` wins over the audit `.runtime`.
            if let Some(e) = record_of(&mut f, ctx, &["web.docroot.spawn"], &copied) {
                check_effect(&mut f, "enforce cp", &e, Effective::Denied, Tag::WebSpawn);
            }
            let out = web.run(&format!("{INI_DROP} > {ini}; echo lt-rc=$?"))?;
            f.check(
                !out.contains("lt-rc=0") && !Path::new(&ini).exists(),
                || format!("enforce ini drop answered {out:?}"),
            );
            if let Some(e) = record_of(&mut f, ctx, &["persist.php.web"], &ini) {
                check_effect(
                    &mut f,
                    "enforce ini drop",
                    &e,
                    Effective::Denied,
                    Tag::WebSpawn,
                );
            }
            drop(web);
            Ok(())
        })();
        f.result("enforce", r);
        drop(enforce);
    }
    let _ = fs::remove_dir_all(if made_php { PHP_DIR } else { "/etc/php/lt-web" });
    remove_dir(POLICY_DIR)?;
    let _ = fs::remove_dir_all(WORK);
    fresh()?;
    f.finish()
}
