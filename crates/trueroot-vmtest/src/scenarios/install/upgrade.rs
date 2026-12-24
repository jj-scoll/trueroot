//! `install.sh` from an earlier release to this one, on a real host: both as
//! release archives, systemd runs the units, the kernel holds the pins, and
//! the server profile is on with enforcement. By name only
//! (`super::super::BY_NAME_ONLY`): `cargo xtask vmtest` stages the archives
//! that `TRUEROOT_VMTEST_PREV_ARCHIVE` and `TRUEROOT_VMTEST_NEW_ARCHIVE`
//! name. Written for v0.1.0-rc.3 as the earlier one.
//!
//! Every fault comes from outside trueroot: a file system that is frozen for
//! a snapshot, a limit in a drop-in of the operator's, a SIGKILL as the OOM
//! killer sends it. Neither installer is changed.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use trueroot_events::{Effective, Event};

use super::super::lineage::{
    AGENT, CATALOGUE, command, exec_by_pid, install_fixtures, is_exec, pid,
};
use super::super::loader::{
    TaggedShell, UPGRADE_DECOY, UPGRADE_DIR, UPGRADE_POLICY, UPGRADE_SECRET,
};
use super::super::policy::{POLICY_DIR, effective, file_path, is_policy, remove_dir};
use super::super::prevention::{helper_in, opened_by_id, own_ids};
use super::super::server_profile::{LEGS, clean};
use super::{
    Harness, LEFT_BY_PROFILE, SIGMA_DIR, TREE, UNITS, USER_RULE, WORK, ensure_rules, ensure_running,
};
use crate::ctx::{
    CATALOGUE_PATH, CONFIG_PATH, Ctx, ECS_DIR, PIN_ROOT, PROG_PREFIX, TRUEROOT_BIN, wait_until,
    write_file,
};
use crate::scenarios::Scenario;

/// Where `cargo xtask vmtest` puts the two archives.
const ARCHIVES: &str = "/usr/local/share/trueroot-vmtest";
/// The tier asked of `install.sh`: every leg here enforces.
const TIER: &str = "T2";
const STATE: &str = "/var/lib/trueroot-install";
const DROP_IN_DIR: &str = "/etc/systemd/system/trueroot.service.d";
const FEED_IMAGE: &str = "/root/trueroot-vmtest-feed.img";
/// The longest `install.sh` can take: each of two versions 60 s to come up
/// and up to 75 s more, and two stops of 90 s.
const INSTALL_MAX: Duration = Duration::from_secs(480);
/// The new version is up for this long when a fault starts: in the 15 s in
/// which the installer watches it.
const INTO_THE_WATCH: Duration = Duration::from_secs(3);
/// Longer than the 2 s after which a feed counts as stuck, by enough for
/// several of the installer's looks.
const SPELL: Duration = Duration::from_secs(8);

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "install_upgrade_from_release",
        distros: LEGS,
        run: install_upgrade_from_release,
    },
    Scenario {
        name: "install_upgrade_short_stall",
        distros: LEGS,
        run: install_upgrade_short_stall,
    },
    Scenario {
        name: "install_upgrade_lasting_fault",
        distros: LEGS,
        run: install_upgrade_lasting_fault,
    },
    Scenario {
        name: "install_upgrade_crash",
        distros: LEGS,
        run: install_upgrade_crash,
    },
];

/// One release archive, unpacked.
struct Release {
    dir: PathBuf,
    bin: Vec<u8>,
    version: String,
}

fn unpack(which: &str) -> Result<Release> {
    let tar = format!("{ARCHIVES}/{which}.tar.gz");
    ensure!(
        Path::new(&tar).exists(),
        "{tar} is missing: run with TRUEROOT_VMTEST_{}_ARCHIVE=<a release archive>",
        which.to_uppercase()
    );
    let to = Path::new(WORK).join(which);
    fs::create_dir_all(&to)?;
    let to_arg = to.to_str().context("path is not UTF-8")?;
    out_of("tar", &["-C", to_arg, "-xzf", &tar])?;
    let dir = fs::read_dir(&to)?
        .next()
        .context("the archive is empty")??
        .path();
    let bin = dir.join("trueroot");
    let r = Release {
        version: out_of(bin.to_str().context("path is not UTF-8")?, &["--version"])?,
        bin: fs::read(&bin)?,
        dir,
    };
    println!(
        "{which}: {} from {}",
        r.version,
        out_of("sha256sum", &[&tar])?
    );
    Ok(r)
}

/// Whether `pred` holds within `limit`.
fn within(limit: Duration, pred: impl FnMut() -> bool) -> bool {
    wait_until("", limit, pred).is_ok()
}

/// The trimmed stdout of a command that must succeed.
fn out_of(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("running {cmd}"))?;
    ensure!(
        out.status.success(),
        "{cmd} {args:?}: {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn property(name: &str) -> Result<String> {
    out_of(
        "systemctl",
        &["show", "-p", name, "--value", "trueroot.service"],
    )
}

fn main_pid() -> Result<u32> {
    Ok(property("MainPID")?.parse()?)
}

/// What `install.sh` asks.
fn healthy() -> bool {
    Command::new(TRUEROOT_BIN)
        .args(["status", "--expect-tier", TIER])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// A run of `install.sh`. Dropped, it is waited for: nothing else may touch
/// the host meanwhile.
struct Install {
    child: Child,
    log: PathBuf,
    begun: Instant,
}

/// How a run ended.
struct Ended {
    code: Option<i32>,
    /// What `install.sh` itself said, without what it ran.
    said: String,
    took: Duration,
}

impl Install {
    fn start(dir: &Path, args: &[&str]) -> Result<Self> {
        let log = Path::new(WORK).join("install.log");
        let child = Command::new("sh")
            .arg(dir.join("install.sh"))
            .args(["--expect-tier", TIER])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log)?)
            .spawn()
            .context("starting install.sh")?;
        Ok(Self {
            child,
            log,
            begun: Instant::now(),
        })
    }

    fn end(mut self) -> Result<Ended> {
        let mut code = None;
        within(INSTALL_MAX, || {
            code = self.child.try_wait().ok().flatten();
            code.is_some()
        });
        let log = String::from_utf8_lossy(&fs::read(&self.log)?).into_owned();
        print!("{log}");
        let code = code.context("install.sh did not end")?.code();
        let took = self.begun.elapsed();
        println!(
            "install.sh exited {code:?} after {:.1} s",
            took.as_secs_f64()
        );
        let said = log
            .lines()
            .filter(|l| l.starts_with("install: "))
            .collect::<Vec<_>>()
            .join("\n");
        Ok(Ended { code, said, took })
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        let child = &mut self.child;
        within(INSTALL_MAX, || !matches!(child.try_wait(), Ok(None)));
    }
}

impl Ended {
    fn says(&self, parts: &[&str]) -> Result<()> {
        for p in parts {
            ensure!(self.said.contains(p), "no {p:?} in:\n{}", self.said);
        }
        // For who was not at the terminal.
        let last = self.said.lines().last().unwrap_or_default();
        let last = last.trim_start_matches("install: ");
        ensure!(
            within(Duration::from_secs(5), || {
                out_of("journalctl", &["-t", "trueroot-install", "--no-pager"])
                    .is_ok_and(|log| log.contains(last))
            }),
            "not in the system log: {last}"
        );
        Ok(())
    }
}

/// The ECS directory on an ext4 file system of its own, which can be frozen
/// as for a snapshot.
struct FeedDisk;

impl FeedDisk {
    fn mount() -> Result<Self> {
        fs::create_dir_all(ECS_DIR)?;
        fs::File::create(FEED_IMAGE)?.set_len(256 << 20)?;
        let disk = Self;
        out_of("mkfs.ext4", &["-q", "-F", FEED_IMAGE])?;
        out_of("mount", &["-o", "loop", FEED_IMAGE, ECS_DIR])?;
        Ok(disk)
    }
}

impl Drop for FeedDisk {
    fn drop(&mut self) {
        if out_of("umount", &[ECS_DIR]).is_err() {
            let _ = out_of("umount", &["-l", ECS_DIR]);
        }
        let _ = fs::remove_file(FEED_IMAGE);
    }
}

/// Thawed when dropped.
struct Frozen;

impl Frozen {
    fn feed() -> Result<Self> {
        out_of("fsfreeze", &["-f", ECS_DIR])?;
        Ok(Self)
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        if let Err(e) = out_of("fsfreeze", &["-u", ECS_DIR]) {
            eprintln!("thawing {ECS_DIR}: {e:#}");
        }
    }
}

/// A drop-in of the operator's, removed when dropped.
struct DropIn;

impl DropIn {
    fn tasks_max(n: u64) -> Result<Self> {
        write_file(
            &Path::new(DROP_IN_DIR).join("limits.conf"),
            &format!("[Service]\nTasksMax={n}\n"),
        )?;
        let d = Self;
        out_of("systemctl", &["daemon-reload"])?;
        Ok(d)
    }
}

impl Drop for DropIn {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(DROP_IN_DIR);
        let _ = out_of("systemctl", &["daemon-reload"]);
    }
}

/// A host on which the earlier release was installed by its own `install.sh`
/// and is in use.
struct Host<'a> {
    ctx: &'a Ctx,
    /// Tagged under the earlier release's daemon, and a plain shell since.
    agent: TaggedShell,
    prev: Release,
    new: Release,
    /// The earlier version's pinned maps, by name.
    prev_maps: BTreeSet<String>,
    /// What the user has under `/etc/trueroot`.
    files: Vec<(PathBuf, Vec<u8>)>,
    // Dropped in this order: uninstall.sh stops the daemon first.
    _harness: Harness,
    _feed: Option<FeedDisk>,
}

impl Drop for Host<'_> {
    fn drop(&mut self) {
        for dir in [POLICY_DIR, UPGRADE_DIR] {
            let _ = remove_dir(dir);
        }
        let _ = fs::remove_file(CATALOGUE_PATH);
    }
}

impl<'a> Host<'a> {
    fn with_prev(ctx: &'a Ctx, feed_disk: bool) -> Result<Self> {
        clean()?;
        for dir in LEFT_BY_PROFILE.iter().chain(&[STATE, POLICY_DIR, ECS_DIR]) {
            remove_dir(dir)?;
        }
        let harness = Harness::set_aside()?;
        for (path, text) in TREE {
            write_file(&Path::new(WORK).join(path), text)?;
        }
        let feed = feed_disk.then(FeedDisk::mount).transpose()?;
        let (prev, new) = (unpack("prev")?, unpack("new")?);
        ensure!(prev.version != new.version, "both are {}", new.version);

        install_fixtures()?;
        ctx.install_test_catalogue(CATALOGUE);
        for f in [UPGRADE_DECOY, UPGRADE_SECRET] {
            write_file(Path::new(f), "x\n")?;
        }
        let active = Path::new(POLICY_DIR).join("active.toml");
        write_file(&active, UPGRADE_POLICY)?;
        let user_rule = Path::new(SIGMA_DIR).join("user.yml");
        write_file(&user_rule, USER_RULE)?;
        for (path, mode) in [(Path::new(SIGMA_DIR), 0o755), (&user_rule, 0o644)] {
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
        let _ = fs::remove_file(CONFIG_PATH);
        let profile = fs::read_to_string(prev.dir.join("profiles/server.toml"))?;
        let config = profile.replacen("enforce_enabled = false", "enforce_enabled = true", 1);
        ensure!(
            config != profile,
            "the profile sets no enforce_enabled = false"
        );
        let mine = Path::new(WORK).join("config.toml");
        write_file(&mine, &config)?;

        let mine = mine.to_str().context("path is not UTF-8")?;
        let ended = Install::start(&prev.dir, &["--config", mine])?.end()?;
        ensure!(ended.code == Some(0), "installing {}", prev.version);
        let files = [CONFIG_PATH, CATALOGUE_PATH]
            .map(PathBuf::from)
            .into_iter()
            .chain([active, user_rule])
            .map(|p| Ok((p.clone(), fs::read(&p)?)))
            .collect::<Result<_>>()?;
        let mut host = Self {
            ctx,
            agent: TaggedShell::start()?,
            prev,
            new,
            prev_maps: names(&maps_dir())?,
            files,
            _harness: harness,
            _feed: feed,
        };
        host.runs(false)?;
        Ok(host)
    }

    /// The new (or the earlier) version is what is installed and runs. It is
    /// healthy at T2 with its own units, the user's files are as they were,
    /// and it refuses the shell that was tagged before all this its secret.
    fn runs(&mut self, new: bool) -> Result<()> {
        let rel = if new { &self.new } else { &self.prev };
        let what = &rel.version;
        ensure_running(self.ctx, &rel.bin).with_context(|| what.clone())?;
        ensure!(healthy(), "{what} is not healthy");
        let daemon = main_pid()?;
        let exe = fs::read_link(format!("/proc/{daemon}/exe"))?;
        ensure!(exe == Path::new(TRUEROOT_BIN), "{what} runs as {exe:?}");
        for unit in UNITS {
            let name = Path::new(unit).file_name().context("a unit has a name")?;
            ensure!(
                fs::read(unit)? == fs::read(rel.dir.join("systemd").join(name))?,
                "{unit} is not that of {what}"
            );
        }
        ensure!(
            property("NeedDaemonReload")? == "no",
            "systemd has old units"
        );
        for (path, was) in &self.files {
            ensure!(fs::read(path)? == *was, "{} has changed", path.display());
        }
        let status = self.ctx.status_json()?;
        println!(
            "{what}: pid {daemon}, tier {}, self-protection {}, tasks {}: {}",
            status["tier"],
            status["self_protection"]["state"],
            property("TasksCurrent")?,
            threads(daemon)
        );
        ensure!(status["pid"] == daemon, "a status of another daemon");
        ensure!(status["tier"] == TIER, "{what}: tier {}", status["tier"]);
        ensure!(
            status["self_protection"]["state"] == "enforce",
            "{what}: {}",
            status["self_protection"]
        );
        ensure!(
            status["policy"]["last_error"].is_null(),
            "{what}: {}",
            status["policy"]
        );
        ensure_rules(self.ctx)?;

        let agent = self.agent.pid();
        let denied = |e: &Event| {
            is_policy(e)
                && file_path(e) == Some(UPGRADE_SECRET)
                && effective(e) == Some(Effective::Denied)
                && pid(e) == Some(agent)
        };
        let before = self.ctx.events_matching(denied).len();
        fs::read(UPGRADE_SECRET).context("an untagged read of the secret")?;
        ensure!(
            !self.agent.opens_the_secret()?,
            "{what}: the tagged shell opened the secret"
        );
        ensure!(
            within(Duration::from_secs(20), || {
                self.ctx.events_matching(denied).len() > before
            }),
            "{what}: no record of the refused open"
        );
        Ok(())
    }

    /// The programs, links and maps of the running daemon, the new version's
    /// or the earlier one's, that a tagged process got an fd of by id. An
    /// untagged one gets every one of them.
    fn own_objects_in_reach(&self, new: bool) -> Result<Vec<String>> {
        let what = if new { &self.new } else { &self.prev };
        let what = &what.version;
        let mut reached = Vec::new();
        for kind in ["prog", "link"] {
            let (_, open, n) = opened_by_id("/bin/sh", kind)?;
            ensure!(open.len() == n && n > 0, "untagged: {} of {n}", open.len());
            let (_, open, _) = opened_by_id(AGENT, kind)?;
            println!("{what}: tagged got {} of {n} {kind} ids", open.len());
            reached.extend(open.iter().map(|o| format!("{kind} {o}")));
        }
        let mut maps = 0;
        for name in names(&maps_dir())? {
            let pin = maps_dir().join(&name);
            let id = trueroot::loader::pinned_id(&pin, "map_id:")
                .with_context(|| format!("no id of {name}"))?;
            let ask = format!("bpf-map-fd-by-id {id}");
            let (_, got) = helper_in("/bin/sh", &ask)?;
            ensure!(got == "ok", "untagged: map {name}: {got}");
            let (_, got) = helper_in(AGENT, &ask)?;
            if !new && !self.prev_maps.contains(&name) {
                // The earlier version does not know this map, so it neither
                // uses, protects nor removes it. A reboot does remove it.
                let (_, by_path) = helper_in(AGENT, &format!("bpf-obj-get {}", pin.display()))?;
                println!(
                    "{what}: map {name} of the new version is left; \
                     tagged by id: {got}, by path: {by_path}"
                );
                continue;
            }
            maps += 1;
            if got == "ok" {
                reached.push(format!("map {name}"));
            }
        }
        println!("{what}: tagged got {reached:?} of these and {maps} map ids");
        ensure!(maps > 0, "no pinned maps");
        Ok(reached)
    }

    fn protects_itself(&self, new: bool) -> Result<()> {
        let reached = self.own_objects_in_reach(new)?;
        ensure!(
            reached.is_empty(),
            "a tagged process got the daemon's own {reached:?}"
        );
        Ok(())
    }

    /// The service's own daemon, and not `but`, is healthy. `trueroot status`
    /// alone could speak of the one before it.
    fn is_up(&self, but: Option<u32>) -> bool {
        main_pid().is_ok_and(|p| {
            p != 0 && Some(p) != but && self.ctx.status_json().is_ok_and(|s| s["pid"] == p)
        }) && healthy()
    }

    /// Starts the upgrade with the `install.sh` in `dir` and returns once the
    /// new version is up and has been healthy for [`INTO_THE_WATCH`].
    fn upgrade_until_watched(&self, dir: &Path) -> Result<Install> {
        let old = main_pid()?;
        let run = Install::start(dir, &[])?;
        ensure!(
            within(Duration::from_secs(90), || self.is_up(Some(old))),
            "the new version did not come up"
        );
        ensure!(
            fs::read(TRUEROOT_BIN)? == self.new.bin,
            "another binary is installed"
        );
        println!("the new version is up after {:?}", run.begun.elapsed());
        sleep(INTO_THE_WATCH);
        ensure!(healthy(), "the new version was healthy only for a moment");
        Ok(run)
    }

    /// The installer went back, and said so.
    fn rolled_back(&mut self, ended: &Ended) -> Result<()> {
        ensure!(
            ended.code == Some(1),
            "want exit 1, a version put back: {:?}",
            ended.code
        );
        ended.says(&[
            &format!("{} is not healthy at {TIER}", self.new.version),
            "putting the previous version back",
            &format!(
                "the previous version is back and healthy: {}",
                self.prev.version
            ),
        ])?;
        no_leftovers()?;
        self.runs(false)
    }
}

fn maps_dir() -> PathBuf {
    Path::new(PIN_ROOT).join("maps")
}

/// What is in directory `dir`.
fn names(dir: &Path) -> Result<BTreeSet<String>> {
    fs::read_dir(dir)
        .with_context(|| format!("listing {}", dir.display()))?
        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
        .collect()
}

/// The names of `pid`'s threads.
fn threads(pid: u32) -> String {
    let mut names: Vec<_> = fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
        .filter_map(|t| fs::read_to_string(t.ok()?.path().join("comm")).ok())
        .map(|n| n.trim().to_owned())
        .collect();
    names.sort();
    names.join(" ")
}

/// Nothing says that a run is unfinished, no half-written file is left, and
/// one daemon runs, with one set of links.
fn no_leftovers() -> Result<()> {
    let state = names(Path::new(STATE))?;
    ensure!(
        state.iter().eq(["previous", "uninstall.sh"]),
        "{STATE} holds {state:?}"
    );
    for dir in ["/usr/local/bin", "/etc/systemd/system", "/etc/trueroot"] {
        let odd: Vec<_> = names(Path::new(dir))?
            .into_iter()
            .filter(|n| n.contains("trueroot-install") || n == "sigma.replaced")
            .collect();
        ensure!(odd.is_empty(), "left in {dir}: {odd:?}");
    }
    let pins = names(Path::new(PIN_ROOT))?;
    ensure!(
        !pins.contains("links_new") && !pins.contains("links_old"),
        "left in {PIN_ROOT}: {pins:?}"
    );
    // The daemon and its scan workers are one tree; nothing else is trueroot.
    let daemon = main_pid()?;
    for entry in fs::read_dir("/proc")? {
        let p = entry?.path();
        let Some(pid) = p.file_name().and_then(|n| n.to_str()?.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(exe) = fs::read_link(p.join("exe")) else {
            continue;
        };
        let cmd = fs::read(p.join("cmdline")).unwrap_or_default();
        let cmd = String::from_utf8_lossy(&cmd).replace('\0', " ");
        if exe.starts_with("/usr/local/bin/trueroot (deleted)")
            || (exe == Path::new(TRUEROOT_BIN) && cmd.contains(" daemon ") && pid != daemon)
        {
            bail!("another trueroot runs beside {daemon}: {pid} {exe:?} {cmd}");
        }
    }
    Ok(())
}

/// The ids of the loaded trueroot programs.
fn loaded_programs() -> BTreeSet<u32> {
    aya::programs::loaded_programs()
        .filter_map(|p| p.ok())
        .filter(|p| p.name().starts_with(PROG_PREFIX))
        .map(|p| p.id())
        .collect()
}

fn install_upgrade_from_release(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, false)?;
    host.protects_itself(false)?;
    let old_programs = loaded_programs();
    let old_links = own_ids("link_id:")?;
    ensure!(!old_programs.is_empty(), "no program is loaded");
    let marker = exec_by_pid(ctx, host.agent.pid(), "lt-agent")?.event.id;
    let marker = marker.to_string();
    let explain = || ctx.trueroot_cli(&["explain", &marker, "--config", CONFIG_PATH]);
    ensure!(
        within(Duration::from_secs(20), || explain().status.success()),
        "the store has no {marker}"
    );
    let baseline = first_baseline()?;

    let ended = Install::start(&host.new.dir, &[])?.end()?;
    ensure!(ended.code == Some(0), "upgrade: {:?}", ended.code);
    ended.says(&[
        &format!("installing {}", host.new.version),
        &format!("{} is healthy", host.new.version),
    ])?;
    host.runs(true)?;
    host.protects_itself(true)?;

    // Kept: the old version's events, in the store and in the feed, and what
    // file integrity had learnt.
    let out = explain();
    ensure!(
        out.status.success(),
        "the store lost {marker}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(
        !ctx.events_matching(|e| is_exec(e) && e.event.id.to_string() == marker)
            .is_empty(),
        "the feed lost {marker}"
    );
    ensure!(
        first_baseline()? == baseline,
        "the baseline was started anew"
    );

    // Gone: the old version's programs and links, wherever something could
    // hold them, and its process.
    no_leftovers()?;
    ensure!(
        fs::read(Path::new(STATE).join("previous/trueroot"))? == host.prev.bin,
        "the backup is not the earlier version"
    );
    let mut left = BTreeSet::new();
    within(Duration::from_secs(10), || {
        left = loaded_programs()
            .intersection(&old_programs)
            .copied()
            .collect();
        left.is_empty()
    });
    ensure!(left.is_empty(), "programs of the old version: {left:?}");
    let ids: Vec<_> = old_links.iter().map(|(id, _)| id.to_string()).collect();
    let (_, got) = helper_in("/bin/sh", &format!("bpf-fds-by-id link {}", ids.join(" ")))?;
    let open: Vec<_> = got.split(' ').filter(|w| w.ends_with("=ok")).collect();
    ensure!(open.is_empty(), "links of the old version: {open:?}");
    println!(
        "gone: {} programs and {} links of {}",
        old_programs.len(),
        old_links.len(),
        host.prev.version
    );
    Ok(())
}

/// The name and the first bytes of the oldest file-integrity baseline
/// segment: a new baseline would start with other ones.
fn first_baseline() -> Result<(PathBuf, Vec<u8>)> {
    let first = fs::read_dir("/var/lib/trueroot/fim")?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("baseline-"))
        })
        .min()
        .context("no baseline")?;
    let mut head = fs::read(&first)?;
    head.truncate(4096);
    ensure!(!head.is_empty(), "{} is empty", first.display());
    Ok((first, head))
}

/// Freezes the feed's file system for [`SPELL`] and returns how long the
/// daemon was not healthy.
fn stall_the_feed() -> Result<Duration> {
    let frozen = Frozen::feed()?;
    let begun = Instant::now();
    let mut sick = None;
    while begun.elapsed() < SPELL {
        // Something to write, though the installer's looks are that too.
        command(&["/bin/true"]).status()?;
        if !healthy() {
            sick.get_or_insert_with(Instant::now);
        }
        sleep(Duration::from_millis(200));
    }
    drop(frozen);
    Ok(sick.map_or(Duration::ZERO, |t| t.elapsed()))
}

/// The disk under the ECS feed stalls for some seconds while the installer
/// watches the new version. The earlier release's `install.sh` goes back for
/// that; the new one waits and keeps the new version.
fn install_upgrade_short_stall(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, true)?;

    // The same archive and the same stall, but the installer of the earlier
    // release: this is what shows that the stall matters.
    let control = Path::new(WORK).join("control");
    let from = host.new.dir.to_str().context("path is not UTF-8")?;
    let to = control.to_str().context("path is not UTF-8")?;
    out_of("cp", &["-a", from, to])?;
    fs::copy(host.prev.dir.join("install.sh"), control.join("install.sh"))?;
    let sums = fs::read_to_string(control.join("SHA256SUMS"))?;
    let script = control.join("install.sh");
    let sum = out_of("sha256sum", &[script.to_str().context("not UTF-8")?])?;
    let sum = sum.split(' ').next().unwrap_or_default();
    let sums: String = sums
        .lines()
        .map(|l| match l.strip_suffix("  ./install.sh") {
            Some(_) => format!("{sum}  ./install.sh\n"),
            None => format!("{l}\n"),
        })
        .collect();
    fs::write(control.join("SHA256SUMS"), sums)?;
    let run = host.upgrade_until_watched(&control)?;
    stall_the_feed()?;
    let ended = run.end()?;
    println!("the earlier install.sh: exit {:?}", ended.code);
    host.rolled_back(&ended)
        .context("the earlier install.sh does not go back for this stall")?;

    let run = host.upgrade_until_watched(&host.new.dir)?;
    let sick = stall_the_feed()?;
    println!("not healthy for {sick:?}");
    ensure!(
        sick > Duration::from_secs(3),
        "the installer can have missed it"
    );
    let ended = run.end()?;
    ensure!(ended.code == Some(0), "upgrade: {:?}", ended.code);
    ended.says(&[&format!("{} is healthy", host.new.version)])?;
    println!("kept after {:?}", ended.took);
    ensure!(main_pid()? != 0 && property("NRestarts")? == "0");
    no_leftovers()?;
    host.runs(true)
}

/// A limit in a drop-in that the operator fitted to the earlier version: it
/// is enough for that one and not for the new one, which has a thread more
/// for each file feed. The installer goes back by itself.
fn install_upgrade_lasting_fault(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, false)?;
    let steady: u64 = property("TasksCurrent")?.parse()?;
    let mut fitted = None;
    for n in steady..steady + 3 {
        let limit = DropIn::tasks_max(n)?;
        out_of("systemctl", &["restart", "trueroot.service"])?;
        let up = within(Duration::from_secs(60), || host.is_up(None));
        println!("{} with TasksMax={n}: up {up}", host.prev.version);
        if up {
            fitted = Some(limit);
            break;
        }
    }
    let _limit = fitted.context("no limit fits the earlier version")?;
    // By the measure of its own installer too, 15 s without a restart.
    let ended = Install::start(&host.prev.dir, &[])?.end()?;
    ensure!(
        ended.code == Some(0),
        "the limit is too low for {} too",
        host.prev.version
    );
    host.runs(false)?;

    let ended = Install::start(&host.new.dir, &[])?.end()?;
    host.rolled_back(&ended)?;
    host.protects_itself(false)
}

/// The new daemon is killed, as by the OOM killer, while the installer
/// watches it. systemd starts it again and it gets healthy, but the installer
/// goes back.
fn install_upgrade_crash(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, false)?;
    let run = host.upgrade_until_watched(&host.new.dir)?;
    let daemon = main_pid()?;
    out_of("kill", &["-KILL", &daemon.to_string()])?;
    println!("killed {daemon}");
    let ended = run.end()?;
    host.rolled_back(&ended)?;
    // Not checked: docs/limitations.md asks for a reboot after a rollback to
    // v0.1.0-rc.3, and says why.
    let reached = host.own_objects_in_reach(false)?;
    println!("in reach of a tagged process: {reached:?}");
    Ok(())
}
