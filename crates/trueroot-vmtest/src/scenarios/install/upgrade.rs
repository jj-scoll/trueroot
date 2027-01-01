//! `install.sh` from an earlier release to this one, on a real host: both as
//! release archives, systemd runs the units, the kernel holds the pins, and
//! the server profile is on with enforcement. By name only
//! (`super::super::BY_NAME_ONLY`): `cargo xtask vmtest` stages the archives
//! that `TRUEROOT_VMTEST_PREV_ARCHIVE` and `TRUEROOT_VMTEST_NEW_ARCHIVE`
//! name. The earlier one is v0.1.0-rc.4 or v0.1.0-rc.3; going back is promised
//! only to the first ([`Host::makes_room`]).
//!
//! Every fault comes from outside trueroot: a file system that is frozen for
//! a snapshot, a directory that belongs to another user, a SIGKILL as the OOM
//! killer sends it. Neither installer is changed.

mod release_check;

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle, sleep};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail, ensure};
use trueroot_common::config_idx;
use trueroot_events::{Effective, Event};

use super::super::ecs::{Owner, beating};
use super::super::lineage::{
    AGENT, CATALOGUE, command, exec_by_pid, install_fixtures, is_exec, pid,
};
use super::super::loader::{
    TaggedShell, UPGRADE_DECOY, UPGRADE_DIR, UPGRADE_POLICY, UPGRADE_SECRET, fresh, pinned_config,
};
use super::super::policy::{POLICY_DIR, effective, file_path, is_policy, remove_dir};
use super::super::prevention::{helper_in, opened_by_id, own_ids};
use super::super::server_profile::{LEGS, NOBODY, clean};
use super::{
    Harness, LEFT_BY_PROFILE, PID_1, SIGMA_DIR, TREE, UNITS, USER_RULE, WORK, ensure_memory_kept,
    ensure_pid_1_kept, ensure_removed, ensure_rules, ensure_running,
};
use crate::bench::arms::boottime_ns;
use crate::ctx::{
    CATALOGUE_PATH, CONFIG_PATH, Ctx, ECS_DIR, PIN_ROOT, PROG_PREFIX, RUN_DIR, STATUS_PATH,
    TRUEROOT_BIN, wait_until, write_file,
};
use crate::scenarios::Scenario;

/// Where `cargo xtask vmtest` puts the two archives.
const ARCHIVES: &str = "/usr/local/share/trueroot-vmtest";
/// The tier asked of `install.sh`: every leg here enforces.
const TIER: &str = "T2";
const STATE: &str = "/var/lib/trueroot-install";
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
/// The policy that this trueroot ships. 0.1.0-rc.4 reads it too.
const SHIPPED_POLICY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../trueroot/assets/policy.toml"
));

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
    Scenario {
        name: "install_back_to_release",
        distros: LEGS,
        run: install_back_to_release,
    },
    Scenario {
        name: "release_check_roundtrip",
        distros: LEGS,
        run: release_check::roundtrip,
    },
    Scenario {
        name: "release_check_cut_off",
        distros: LEGS,
        run: release_check::cut_off,
    },
    Scenario {
        name: "release_check_fresh_purge",
        distros: LEGS,
        run: release_check::fresh_purge,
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

pub(super) fn property(name: &str) -> Result<String> {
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

/// The user's policy: the shipped one, and the rules that these tests ask for.
fn active_policy() -> Result<String> {
    let tests = UPGRADE_POLICY
        .strip_prefix("version = 1\n")
        .context("the test policy has another first line")?;
    Ok(format!("{SHIPPED_POLICY}{tests}"))
}

/// Prints for every start of the service, those by an installer too, how long
/// it took until the daemon was healthy, and what its version reads in the
/// policy.
struct Starts {
    over: Arc<AtomicBool>,
    watch: Option<JoinHandle<()>>,
}

impl Starts {
    fn watch() -> Self {
        let over = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&over);
        let watch = thread::spawn(move || {
            let mut last = 0;
            while !stop.load(Ordering::Relaxed) {
                sleep(Duration::from_millis(50));
                let status = fs::read_to_string(STATUS_PATH).unwrap_or_default();
                let status: serde_json::Value = serde_json::from_str(&status).unwrap_or_default();
                let pid = status["pid"].as_u64().unwrap_or_default();
                if pid == 0 || pid == last || !healthy() {
                    continue;
                }
                last = pid;
                match Self::describe(pid, boottime_ns()) {
                    Ok(start) => println!("{start}"),
                    Err(e) => println!("the start of {pid}: {e:#}"),
                }
            }
        });
        Self {
            over,
            watch: Some(watch),
        }
    }

    /// The start of `pid`, which was found healthy at `now`.
    fn describe(pid: u64, now: u64) -> Result<String> {
        // systemd's clock stands still in suspend, which no test VM does.
        let begun: u64 = property("ExecMainStartTimestampMonotonic")?.parse()?;
        ensure!(u64::from(main_pid()?) == pid, "it has ended already");
        let took = Duration::from_nanos(now.saturating_sub(begun * 1000));
        let policy = format!("{POLICY_DIR}/active.toml");
        let check = out_of(TRUEROOT_BIN, &["policy", "check", &policy])?;
        Ok(format!(
            "{}: pid {pid} was healthy {took:.2?} after its start, with {}",
            out_of(TRUEROOT_BIN, &["--version"])?,
            check
                .lines()
                .find(|l| l.starts_with("policy OK"))
                .context("policy check does not say OK")?
        ))
    }
}

impl Drop for Starts {
    fn drop(&mut self) {
        self.over.store(true, Ordering::Relaxed);
        if let Some(watch) = self.watch.take() {
            let _ = watch.join();
        }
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
    /// The last daemon seen, and the generation of its policy.
    policy: (u32, u64),
    _starts: Starts,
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
        write_file(&active, &active_policy()?)?;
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

        let starts = Starts::watch();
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
            policy: (0, 0),
            _starts: starts,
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
        let unit = fs::read_to_string(rel.dir.join("systemd/trueroot.service"))?;
        let wanted = unit.lines().find_map(|l| l.strip_prefix("OOMScoreAdjust="));
        let adj = fs::read_to_string(format!("/proc/{daemon}/oom_score_adj"))?;
        println!("{what}: oom_score_adj {}", adj.trim());
        ensure!(
            adj.trim() == wanted.unwrap_or("0"),
            "{what} runs with oom_score_adj {}, its unit says {wanted:?}",
            adj.trim()
        );
        ensure_memory_kept(&unit).with_context(|| what.clone())?;
        for unit in UNITS {
            let name = Path::new(unit).strip_prefix("/etc/systemd/system")?;
            let shipped = rel.dir.join("systemd").join(name);
            if !shipped.exists() {
                // 0.1.0-rc.4 has no slice and 0.1.0-rc.5 no settings for PID 1,
                // and so they do not remove them.
                println!("{what} has no {name:?}; left: {}", Path::new(unit).exists());
                continue;
            }
            ensure!(
                fs::read(unit)? == fs::read(shipped)?,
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
        ensure!(
            !new || status["after_crash"].is_null(),
            "{what} takes an ordinary stop for a crash"
        );
        ensure_rules(self.ctx)?;
        // Alerts name their rule by it: with new maps it starts again at 1.
        let (last, was) = self.policy;
        let generation = pinned_config(config_idx::POLICY_GEN)?;
        println!("{what}: policy generation {was} -> {generation}");
        ensure!(
            generation > was || (daemon == last && generation == was),
            "{what} has policy generation {generation} after {was}"
        );
        self.policy = (daemon, generation);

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

    /// Whether the earlier version removes rows of `SELF_IDS` before it adds
    /// its own. 0.1.0-rc.3 does not, and can lack some of them until a reboot
    /// when it is put back (docs/limitations.md).
    fn makes_room(&self) -> bool {
        !self.prev.version.contains("0.1.0-rc.3")
    }

    /// The earlier version is back in place of the new one: it protects itself
    /// at once, or is only asked what is in reach if it makes no room.
    fn went_back(&self) -> Result<()> {
        if self.makes_room() {
            return self.protects_itself(false);
        }
        let reached = self.own_objects_in_reach(false)?;
        println!(
            "{}: in reach of a tagged process until a reboot: {reached:?}",
            self.prev.version
        );
        Ok(())
    }

    /// What a reboot does to trueroot: no map or link is left, and the
    /// earlier version loads the policy from its file.
    fn as_after_a_reboot(&mut self) -> Result<()> {
        out_of("systemctl", &["stop", "trueroot.service"])?;
        fresh()?;
        out_of("systemctl", &["start", "trueroot.service"])?;
        ensure!(
            within(Duration::from_secs(60), || self.is_up(None)),
            "the earlier version did not come up in new maps"
        );
        // The tag of the first shell went with the maps, and no process
        // outlives a reboot.
        self.agent = TaggedShell::start()?;
        self.policy = (0, 0);
        self.runs(false)?;
        self.protects_itself(false)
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
        let last = ended.said.lines().last().unwrap_or_default();
        ensure!(
            last.contains("now check the policy, then reboot"),
            "the last line does not ask for a reboot: {last}"
        );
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
    // A store that is behind drops telemetry and counts it, as the earlier
    // versions did on a busy machine: take an event that it has.
    let explain = |id: &str| ctx.trueroot_cli(&["explain", id, "--config", CONFIG_PATH]);
    let mut marker = String::new();
    let mut stored = false;
    for _ in 0..5 {
        let mut child = command(&[AGENT, "-c", ":"]).spawn()?;
        child.wait()?;
        marker = exec_by_pid(ctx, child.id(), "lt-agent")?
            .event
            .id
            .to_string();
        stored = within(Duration::from_secs(10), || {
            explain(&marker).status.success()
        });
        if stored {
            break;
        }
        println!("not stored: {marker}; {}", ctx.status_json()?["store"]);
    }
    ensure!(stored, "the store has none of 5 events");
    let baseline = first_baseline()?;
    writes_everywhere("the old version")?;
    let were_open = listable();
    println!("others can list, before: {were_open:?}");
    let old = main_pid()?;

    // Another user has one of them open: the old version stays, and goes on.
    {
        let other = Holder::of(RUN_DIR, 0)?;
        let ended = Install::start(&host.new.dir, &[])?.end()?;
        ensure!(ended.code == Some(2), "with it open: {:?}", ended.code);
        ended.says(&[
            &format!(
                "process {} of nobody (uid {NOBODY}) has {RUN_DIR} open",
                other.0.id()
            ),
            "nothing was installed. End them, then run install.sh again",
        ])?;
        host.runs(false)?;
        host.protects_itself(false)?;
        ensure!(listable().is_empty(), "others can list {:?}", listable());
        ensure!(main_pid()? == old, "the refused upgrade restarted {old}");
        beating(ctx, old)?;
        println!("after the refusal: still pid {old}, its heartbeat goes on");
        writes_everywhere("the old version, after the refusal")?;
    }

    // One that cannot list it does not stop the upgrade.
    let other = Holder::of(RUN_DIR, libc::O_PATH)?;
    let ended = Install::start(&host.new.dir, &[])?.end()?;
    drop(other);
    ensure!(ended.code == Some(0), "upgrade: {:?}", ended.code);
    ended.says(&[
        &format!("installing {}", host.new.version),
        &format!("{} is healthy", host.new.version),
    ])?;
    // An earlier version that has them closed gives no reason for it.
    if !were_open.is_empty() {
        ended.says(&["restart the host once"])?;
    }
    host.runs(true)?;
    host.protects_itself(true)?;
    let new = main_pid()?;
    ensure!(new != old, "still pid {old}");
    beating(ctx, new)?;
    println!("after the upgrade: pid {old} -> {new}, its heartbeat goes on");
    writes_everywhere("the new version")?;
    ensure!(listable().is_empty(), "others can list {:?}", listable());

    // Kept: the old version's events, in the store and in the feed, and what
    // file integrity had learnt.
    let out = explain(&marker);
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

/// The directories in which the daemon makes files.
const DAEMON_DIRS: [&str; 10] = [
    RUN_DIR,
    "/run/trueroot/fim",
    "/var/lib/trueroot",
    POLICY_DIR,
    "/var/lib/trueroot/av",
    "/var/lib/trueroot/sigs",
    "/var/lib/trueroot/sigs/staging",
    "/var/log/trueroot",
    ECS_DIR,
    "/var/log/trueroot/forward",
];

/// Those that others than root can list.
fn listable() -> Vec<&'static str> {
    DAEMON_DIRS
        .into_iter()
        .filter(|d| fs::metadata(d).is_ok_and(|m| m.permissions().mode() & 0o044 != 0))
        .collect()
}

/// The newest file directly in `dir`, and when it was written.
fn newest(dir: &str) -> Option<(SystemTime, PathBuf)> {
    fs::read_dir(dir)
        .ok()?
        .filter_map(|e| {
            let e = e.ok()?;
            let meta = e.metadata().ok().filter(fs::Metadata::is_file)?;
            Some((meta.modified().ok()?, e.path()))
        })
        .max()
}

/// The running daemon writes in each of [`DAEMON_DIRS`] that gets a file from
/// it without an import or a new policy, after a change that file integrity
/// alerts on. Prints the mode and the newest file of them all.
fn writes_everywhere(what: &str) -> Result<()> {
    const WATCHED: &str = "/etc/udev/rules.d/99-trueroot-vmtest.rules";
    let begun = SystemTime::now();
    write_file(Path::new(WATCHED), &format!("# {begun:?}\n"))?;
    let mut silent = vec![
        RUN_DIR,
        "/run/trueroot/fim",
        ECS_DIR,
        "/var/log/trueroot/forward",
    ];
    let written = within(Duration::from_secs(60), || {
        silent.retain(|d| newest(d).is_none_or(|(at, _)| at <= begun));
        silent.is_empty()
    });
    for dir in DAEMON_DIRS {
        let mode = fs::metadata(dir).map(|m| format!("{:o}", m.permissions().mode() & 0o7777));
        let file = newest(dir).map(|(at, path)| match at.duration_since(begun) {
            Ok(after) => format!("{} written {after:?} after the change", path.display()),
            Err(e) => format!("{} written {:?} before it", path.display(), e.duration()),
        });
        println!("{what}: {dir}: mode {mode:?}, {file:?}");
    }
    fs::remove_file(WATCHED)?;
    ensure!(written, "{what} wrote nothing in {silent:?}");
    let journal = out_of(
        "journalctl",
        &["-b", "-o", "cat", &format!("_PID={}", main_pid()?)],
    )?;
    let refused: Vec<_> = journal
        .lines()
        .filter(|l| l.to_lowercase().contains("permission denied"))
        .collect();
    ensure!(refused.is_empty(), "{what}: {refused:?}");
    println!(
        "{what}: none of its {} log lines says \"permission denied\"",
        journal.lines().count()
    );
    Ok(())
}

/// A process of `nobody` that has a directory open, which root opened for it.
struct Holder(Child);

impl Holder {
    fn of(dir: &str, flags: i32) -> Result<Self> {
        let c = CString::new(dir)?;
        // Not `OpenOptions`: with musl, `custom_flags` drops `O_PATH`.
        // SAFETY: a NUL-terminated path that outlives the call.
        let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
        ensure!(fd >= 0, "{dir}: {}", std::io::Error::last_os_error());
        // SAFETY: the open above returned it, and nothing else has it.
        let open = unsafe { OwnedFd::from_raw_fd(fd) };
        // The process gets this same open file. Whether it can list with it:
        let mut names = [0_u8; 4096];
        // SAFETY: getdents64 writes at most the length it is given.
        let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, names.as_mut_ptr(), names.len()) };
        let error = std::io::Error::last_os_error().raw_os_error();
        let as_asked = match flags & libc::O_PATH {
            0 => n > 0,
            _ => n == -1 && error == Some(libc::EBADF),
        };
        ensure!(as_asked, "INVALID: listing {dir} gave {n}, {error:?}");
        let holder = Self(
            Command::new("sleep")
                .arg("600")
                .stdin(open)
                .uid(NOBODY)
                .gid(NOBODY)
                .spawn()?,
        );
        let fd = format!("/proc/{}/fd/0", holder.0.id());
        ensure!(fs::read_link(&fd)? == Path::new(dir), "{fd} is not {dir}");
        Ok(holder)
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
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

/// Freezes the feed's file system for [`SPELL`]. Returns for how long, up to
/// the thaw, the daemon said that the feed is stuck and was not healthy. The
/// daemon itself has to go on beating.
fn stall_the_feed(ctx: &Ctx) -> Result<Duration> {
    let frozen = Frozen::feed()?;
    let (begun, written) = (Instant::now(), newest(ECS_DIR));
    let mut sick = None;
    while begun.elapsed() < SPELL {
        // Something to write, though the installer's looks are that too.
        command(&["/bin/true"]).status()?;
        if ctx.status_json()?["pipeline"]["ecs"]["stalled"] == true && !healthy() {
            sick.get_or_insert_with(Instant::now);
        } else {
            sick = None;
        }
        sleep(Duration::from_millis(200));
    }
    let beat = ctx.status_json()?["heartbeat_ns"].as_u64().unwrap_or(0);
    let age = Duration::from_nanos(boottime_ns().saturating_sub(beat));
    ensure!(
        newest(ECS_DIR) == written,
        "INVALID: the feed did not stall, it was written to"
    );
    drop(frozen);
    println!("the feed stalled; the daemon's last beat was {age:.1?} before the thaw");
    ensure!(
        age < SPELL / 2,
        "the daemon does not beat while a feed stalls"
    );
    Ok(sick.map_or(Duration::ZERO, |t| t.elapsed()))
}

/// The disk under the ECS feed stalls for some seconds while the installer
/// watches the new version. `trueroot status` exits 1 for most of it, and the
/// installer waits for it and keeps the new version.
///
/// This had a control: the earlier release's `install.sh` goes back for the
/// same stall. That was true of 0.1.0-rc.3 only. The one of 0.1.0-rc.4 waits
/// too, so now the time that the installer takes shows that it saw the stall.
fn install_upgrade_short_stall(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, true)?;
    let run = host.upgrade_until_watched(&host.new.dir)?;
    let daemon = main_pid()?;
    let sick = stall_the_feed(ctx)?;
    let thawed = Instant::now();
    println!("not healthy for {sick:?}");
    ensure!(
        sick > Duration::from_secs(3),
        "the installer can have missed it"
    );
    let ended = run.end()?;
    let after = thawed.elapsed();
    ensure!(ended.code == Some(0), "upgrade: {:?}", ended.code);
    ended.says(&[&format!("{} is healthy", host.new.version)])?;
    println!("kept after {:?}, {after:?} after the thaw", ended.took);
    // It wants 15 good looks in a row, one a second. Those from before the
    // stall do not count any more: with them it would end some 5 s after it.
    ensure!(
        after > Duration::from_secs(12),
        "the installer did not begin again after the stall"
    );
    ensure!(main_pid()? == daemon && property("NRestarts")? == "0");
    no_leftovers()?;
    host.runs(true)
}

/// Watches the new daemon until the installer gives it up, which it does with
/// the words `verdict`. From the first look at which that daemon beats, has its
/// feed closed and is not healthy, all of this must stay so, in one process.
/// Returns for how long it did.
fn stays_sick(ctx: &Ctx, run: &Install, old: u32, verdict: &str) -> Result<Duration> {
    let begun = Instant::now();
    let mut since = None;
    loop {
        let (pid, well) = (main_pid()?, healthy());
        let status = ctx.status_json().unwrap_or_default();
        let beat = status["heartbeat_ns"].as_u64().unwrap_or(0);
        let age = Duration::from_nanos(boottime_ns().saturating_sub(beat));
        // Later the daemon may have been stopped.
        if fs::read_to_string(&run.log)?.contains(verdict) {
            break;
        }
        let sick = pid != old
            && status["pid"] == pid
            && age < Duration::from_secs(10)
            && status["pipeline"]["ecs"]["open"] == false
            && !well;
        match since {
            None if sick => since = Some((pid, Instant::now())),
            Some((first, _)) => ensure!(
                sick && pid == first,
                "INVALID: {first} did not stay as it was: now {pid}, healthy {well}, \
                 last beat {age:.1?} ago, ecs {}",
                status["pipeline"]["ecs"]
            ),
            None => {}
        }
        ensure!(
            begun.elapsed() < Duration::from_secs(150),
            "the installer does not give up"
        );
        sleep(Duration::from_millis(200));
    }
    let (_, from) = since.context("INVALID: the new daemon was never seen unhealthy")?;
    Ok(from.elapsed())
}

/// The directory of the ECS feed belongs to another user when the new version
/// starts: its daemon runs and beats, but it refuses that directory, so it is
/// never healthy. The installer gives it as long as one that is only slow, and
/// then goes back by itself. The earlier version would refuse the directory
/// too, so by then it is root's again.
fn install_upgrade_lasting_fault(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, false)?;
    let old = main_pid()?;
    let fault = Owner::refuse(ECS_DIR)?;
    let run = Install::start(&host.new.dir, &[])?;
    let verdict = format!("{} is not healthy at {TIER}", host.new.version);
    let sick = stays_sick(ctx, &run, old, &verdict);
    fault.restore()?;
    let sick = sick?;
    println!("ran without getting healthy for {sick:.1?}");
    // A version that crashes has 10 s.
    ensure!(
        sick > Duration::from_secs(30),
        "the installer did not give it the time of a slow one"
    );
    let ended = run.end()?;
    host.rolled_back(&ended)?;
    host.went_back()?;
    // The installer asks for it.
    host.as_after_a_reboot()
}

/// The new daemon is killed, as by the OOM killer, while the installer
/// watches it. systemd starts it again and it gets healthy, but the installer
/// goes back. The policy is in force before and after the reboot it asks for.
fn install_upgrade_crash(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, false)?;
    let run = host.upgrade_until_watched(&host.new.dir)?;
    let daemon = main_pid()?;
    out_of("kill", &["-KILL", &daemon.to_string()])?;
    println!("killed {daemon}");
    let ended = run.end()?;
    host.rolled_back(&ended)?;
    host.went_back()?;
    // The installer asks for it.
    host.as_after_a_reboot()
}

/// Going back as docs/usage.md says: the earlier release's `install.sh` over
/// the new version, nothing uninstalled. The shell that was tagged before all
/// this keeps its tag, the policy its rules and a growing generation, and the
/// earlier version protects its own objects, without a reboot. Then the new
/// version once more, and `uninstall.sh --purge`, which leaves nothing.
///
/// With 0.1.0-rc.3 as the earlier one this shows what is not promised, and then
/// the way that is: the new version uninstalled first.
fn install_back_to_release(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, false)?;
    let install = |dir: &Path, version: &str| -> Result<()> {
        let ended = Install::start(dir, &[])?.end()?;
        ensure!(ended.code == Some(0), "{version}: {:?}", ended.code);
        ended.says(&[&format!("{version} is healthy")])?;
        no_leftovers()
    };
    install(&host.new.dir, &host.new.version)?;
    host.runs(true)?;
    host.protects_itself(true)?;

    install(&host.prev.dir, &host.prev.version)?;
    host.runs(false)?;
    host.went_back()?;
    // An earlier version that does not know the file leaves it: docs/usage.md.
    ensure!(Path::new(PID_1).exists(), "no {PID_1} after the way back");
    ensure_pid_1_kept()?;
    if !host.makes_room() {
        // Not a matter of the first start only.
        let old = main_pid()?;
        out_of("systemctl", &["restart", "trueroot.service"])?;
        ensure!(
            within(Duration::from_secs(60), || host.is_up(Some(old))),
            "the earlier version did not come up again"
        );
        host.runs(false)?;
        host.went_back()?;
        host.as_after_a_reboot()?;

        // The way that docs/usage.md gives: uninstall the new version first.
        install(&host.new.dir, &host.new.version)?;
        let script = host.new.dir.join("uninstall.sh");
        out_of("sh", &[&script.to_string_lossy(), "--keep-lsm"])?;
        install(&host.prev.dir, &host.prev.version)?;
        host.agent = TaggedShell::start()?;
        host.policy = (0, 0);
        host.runs(false)?;
        return host.protects_itself(false);
    }

    install(&host.new.dir, &host.new.version)?;
    host.runs(true)?;
    host.protects_itself(true)?;

    let script = host.new.dir.join("uninstall.sh");
    out_of("sh", &[&script.to_string_lossy(), "--purge", "--keep-lsm"])?;
    ensure_removed()?;
    for dir in ["/etc/trueroot", "/var/lib/trueroot", "/var/log/trueroot"] {
        ensure!(!Path::new(dir).exists(), "--purge left {dir}");
    }
    Ok(())
}
