//! The check of a release before it is made: `install.sh` as a user types
//! it, without `--expect-tier`, and what `trueroot status` then prints.
//! `TRUEROOT_VMTEST_PREV_ARCHIVE` is the published release that going back
//! is supported to.

use super::super::super::av::remove_sigs;
use super::*;

const RULES: &str = include_str!("../../../../fixtures/av/marker.yar");
const KEPT_BY_PLAIN_UNINSTALL: &[&str] =
    &["/etc/trueroot", "/var/lib/trueroot", "/var/log/trueroot"];

/// `sh install.sh <args>` and nothing else.
fn typed(dir: &Path, args: &[&str]) -> Result<Ended> {
    let log = Path::new(WORK).join("install.log");
    println!("$ sh {}/install.sh {}", dir.display(), args.join(" "));
    let child = Command::new("sh")
        .arg(dir.join("install.sh"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log)?)
        .spawn()
        .context("starting install.sh")?;
    Install {
        child,
        log,
        begun: Instant::now(),
    }
    .end()
}

/// Prints `trueroot status` as a user sees it; it must exit 0.
fn show_status(ctx: &Ctx, when: &str) -> Result<()> {
    let out = ctx.trueroot_cli(&["status"]);
    println!("$ trueroot status   # {when}: exit {:?}", out.status.code());
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        println!("  | {line}");
    }
    ensure!(
        out.status.code() == Some(0),
        "{when}: status {}",
        out.status
    );
    Ok(())
}

/// An exec by an agent that the store has.
fn stored_event(ctx: &Ctx) -> Result<String> {
    for _ in 0..5 {
        let mut child = command(&[AGENT, "-c", ":"]).spawn()?;
        child.wait()?;
        let id = exec_by_pid(ctx, child.id(), "lt-agent")?
            .event
            .id
            .to_string();
        if within(Duration::from_secs(10), || explained(ctx, &id)) {
            return Ok(id);
        }
        println!("not stored: {id}; {}", ctx.status_json()?["store"]);
    }
    bail!("the store has none of 5 events")
}

fn explained(ctx: &Ctx, id: &str) -> bool {
    ctx.trueroot_cli(&["explain", id]).status.success()
}

fn events_kept(ctx: &Ctx, ids: &[&String], when: &str) -> Result<()> {
    for id in ids {
        ensure!(explained(ctx, id), "{when}: the store lost {id}");
        ensure!(
            !ctx.events_matching(|e| is_exec(e) && e.event.id.to_string() == **id)
                .is_empty(),
            "{when}: the feed lost {id}"
        );
    }
    println!("{when}: {} events of before are kept", ids.len());
    Ok(())
}

/// The imported antivirus rule is listed and the scanner runs with it.
fn av_rule_kept(ctx: &Ctx, when: &str) -> Result<()> {
    let out = ctx.trueroot_cli(&["sigs", "list"]);
    let list = String::from_utf8_lossy(&out.stdout).into_owned();
    ensure!(
        out.status.success() && list.contains("marker"),
        "{when}: sigs list: {} {list}",
        out.status
    );
    let up = within(Duration::from_secs(30), || {
        ctx.status_json()
            .is_ok_and(|s| s["scanner"]["state"] == "running")
    });
    let scanner = ctx.status_json()?["scanner"].clone();
    println!("{when}: scanner {scanner}");
    ensure!(up, "{when}: scanner {scanner}");
    Ok(())
}

/// The programs and links of the version before are not held anywhere.
fn before_is_gone(programs: &BTreeSet<u32>, links: &[u32], when: &str) -> Result<()> {
    let mut left = BTreeSet::new();
    within(Duration::from_secs(10), || {
        left = loaded_programs().intersection(programs).copied().collect();
        left.is_empty()
    });
    ensure!(left.is_empty(), "{when}: programs left: {left:?}");
    let ids: Vec<_> = links.iter().map(u32::to_string).collect();
    let (_, got) = helper_in("/bin/sh", &format!("bpf-fds-by-id link {}", ids.join(" ")))?;
    let open: Vec<_> = got.split(' ').filter(|w| w.ends_with("=ok")).collect();
    ensure!(open.is_empty(), "{when}: links left: {open:?}");
    println!(
        "{when}: {} programs and {} links of the version before are gone",
        programs.len(),
        links.len()
    );
    Ok(())
}

fn loaded_now() -> Result<(BTreeSet<u32>, Vec<u32>)> {
    let links = own_ids("link_id:")?.iter().map(|(id, _)| *id).collect();
    Ok((loaded_programs(), links))
}

/// The rule store must not stay for the next scenario.
struct Sigs;
impl Drop for Sigs {
    fn drop(&mut self) {
        let _ = remove_sigs();
    }
}

/// The published version in use, this one over it, back as docs/usage.md
/// says, a restart, and this one again.
pub(super) fn roundtrip(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, false)?;
    let _sigs = Sigs;
    let rules = Path::new(WORK).join("marker.yar");
    write_file(&rules, RULES)?;
    let rules = rules.to_str().context("path is not UTF-8")?;
    let out = ctx.trueroot_cli(&["sigs", "add", rules, "--licence", "MIT"]);
    ensure!(
        out.status.success(),
        "sigs add: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    av_rule_kept(ctx, "before")?;
    let first = stored_event(ctx)?;
    let baseline = first_baseline()?;
    show_status(ctx, "before the upgrade")?;

    let (programs, links) = loaded_now()?;
    let ended = typed(&host.new.dir, &[])?;
    ensure!(ended.code == Some(0), "upgrade: {:?}", ended.code);
    ended.says(&[&format!("{} is healthy", host.new.version)])?;
    show_status(ctx, "after the upgrade")?;
    host.runs(true)?;
    host.protects_itself(true)?;
    no_leftovers()?;
    before_is_gone(&programs, &links, "upgrade")?;
    events_kept(ctx, &[&first], "upgrade")?;
    av_rule_kept(ctx, "upgrade")?;
    ensure!(
        first_baseline()? == baseline,
        "upgrade: another file-integrity baseline"
    );
    let second = stored_event(ctx)?;

    // Step 3 of "From v0.1.0-rc.5 to v0.1.0-rc.4".
    let active = Path::new(POLICY_DIR).join("active.toml");
    let active = active.to_str().context("path is not UTF-8")?;
    let old = host.prev.dir.join("trueroot");
    out_of(
        old.to_str().context("path is not UTF-8")?,
        &["policy", "check", active],
    )?;
    let (programs, links) = loaded_now()?;
    let ended = typed(&host.prev.dir, &[])?;
    ensure!(ended.code == Some(0), "going back: {:?}", ended.code);
    ended.says(&[&format!("{} is healthy", host.prev.version)])?;
    show_status(ctx, "after going back")?;
    host.runs(false)?;
    host.went_back()?;
    no_leftovers()?;
    before_is_gone(&programs, &links, "going back")?;
    events_kept(ctx, &[&first, &second], "going back")?;
    av_rule_kept(ctx, "going back")?;
    ensure!(
        first_baseline()? == baseline,
        "going back: another file-integrity baseline"
    );
    let left: Vec<_> = names(&maps_dir())?
        .difference(&host.prev_maps)
        .cloned()
        .collect();
    println!("going back: maps that the earlier version did not have: {left:?}");

    // Without a reboot, a later start of the earlier version works too.
    let daemon = main_pid()?;
    out_of("systemctl", &["restart", "trueroot.service"])?;
    ensure!(
        within(Duration::from_secs(60), || host.is_up(Some(daemon))),
        "the earlier version did not come up again"
    );
    show_status(ctx, "after a restart")?;
    host.runs(false)?;
    host.went_back()?;

    let ended = typed(&host.new.dir, &[])?;
    ensure!(ended.code == Some(0), "second upgrade: {:?}", ended.code);
    show_status(ctx, "after the second upgrade")?;
    host.runs(true)?;
    host.protects_itself(true)?;
    events_kept(ctx, &[&first, &second], "second upgrade")?;
    av_rule_kept(ctx, "second upgrade")
}

/// `install.sh` killed with SIGKILL, and its file system full, with the real
/// programs. packaging/test-install.sh has both with a stand-in for trueroot.
pub(super) fn cut_off(ctx: &Ctx) -> Result<()> {
    let mut host = Host::with_prev(ctx, false)?;
    let pending = Path::new(STATE).join("pending");

    // Full: the copy of the installed version does not fit.
    out_of("mount", &["-t", "tmpfs", "-o", "size=4m", "tmpfs", STATE])?;
    let ended = typed(&host.new.dir, &[]);
    out_of("umount", &[STATE])?;
    let ended = ended?;
    ensure!(ended.code == Some(2), "full disk: {:?}", ended.code);
    ended.says(&["cannot back up", "nothing was installed"])?;
    no_leftovers()?;
    host.runs(false)?;
    show_status(ctx, "after an upgrade on a full disk")?;

    // Killed while the new version is being watched, then the earlier
    // release's script.
    let run = host.upgrade_until_watched(&host.new.dir)?;
    out_of("kill", &["-KILL", &run.child.id().to_string()])?;
    drop(run);
    ensure!(pending.exists(), "the kill came too late");
    println!("killed during the watch");
    sleep(Duration::from_secs(12)); // what it ran last lets go of the lock
    let ended = typed(&host.prev.dir, &[])?;
    ensure!(ended.code == Some(0), "after the kill: {:?}", ended.code);
    ended.says(&["an earlier install did not finish"])?;
    no_leftovers()?;
    host.runs(false)?;
    host.went_back()?;

    // Killed as soon as it has begun to change something, then the new
    // release's script again.
    let run = Install::start(&host.new.dir, &[])?;
    let id = run.child.id().to_string();
    let begun = wait_until("", Duration::from_secs(60), || pending.exists()).is_ok();
    out_of("kill", &["-KILL", &id])?;
    drop(run);
    ensure!(begun && pending.exists(), "it did not begin");
    let new_in_place = fs::read(TRUEROOT_BIN).is_ok_and(|b| b == host.new.bin);
    println!("killed at the start; new binary in place: {new_in_place}");
    sleep(Duration::from_secs(12));
    let ended = typed(&host.new.dir, &[])?;
    ensure!(ended.code == Some(0), "second run: {:?}", ended.code);
    ended.says(&["an earlier install did not finish"])?;
    no_leftovers()?;
    host.runs(true)?;
    host.protects_itself(true)?;
    show_status(ctx, "after the second run")
}

/// A first install without any argument, and `uninstall.sh --purge`.
pub(super) fn fresh_purge(ctx: &Ctx) -> Result<()> {
    clean()?;
    for dir in KEPT_BY_PLAIN_UNINSTALL.iter().chain(&[STATE]) {
        remove_dir(dir)?;
    }
    let _harness = Harness::set_aside()?;
    for (path, text) in TREE {
        write_file(&Path::new(WORK).join(path), text)?;
    }
    let new = unpack("new")?;
    let ended = typed(&new.dir, &[])?;
    ensure!(ended.code == Some(0), "install: {:?}", ended.code);
    ended.says(&[&format!("{} is healthy", new.version)])?;
    ensure_running(ctx, &new.bin)?;
    show_status(ctx, "after a first install")?;
    ensure!(!Path::new(CONFIG_PATH).exists(), "it wrote a config");
    command(&["/bin/true"]).status()?;
    ensure!(
        within(Duration::from_secs(20), || !ctx
            .events_matching(is_exec)
            .is_empty()),
        "no exec event"
    );

    let script = new.dir.join("uninstall.sh");
    println!("$ sh uninstall.sh --purge");
    let out = Command::new("sh").arg(&script).arg("--purge").output()?;
    print!("{}", String::from_utf8_lossy(&out.stderr));
    ensure!(out.status.success(), "uninstall.sh: {}", out.status);
    let fixed = [TRUEROOT_BIN, PIN_ROOT, STATE, "/run/trueroot"];
    for path in UNITS.iter().chain(&fixed).chain(KEPT_BY_PLAIN_UNINSTALL) {
        ensure!(!Path::new(path).exists(), "{path} is left");
    }
    ensure!(
        within(Duration::from_secs(20), || loaded_programs().is_empty()),
        "programs are left"
    );
    let units = out_of(
        "systemctl",
        &["list-units", "--all", "--plain", "--no-legend", "trueroot*"],
    )?;
    ensure!(units.is_empty(), "units are left: {units}");
    let ps = out_of("ps", &["-eo", "args"])?;
    let running: Vec<_> = ps
        .lines()
        .filter(|l| l.starts_with("/usr/local/bin/trueroot "))
        .collect();
    ensure!(running.is_empty(), "still running: {running:?}");
    let found = out_of(
        "sh",
        &[
            "-c",
            "find /etc /usr /var /run /sys/fs/bpf /sys/fs/cgroup /root /tmp /dev/shm -name '*trueroot*' \
             ! -path '/var/tmp/trueroot-install-test*' ! -path '/usr/local/share/trueroot-vmtest*' \
             ! -path '/usr/local/bin/trueroot-*' 2>/dev/null || :",
        ],
    )?;
    println!("names with trueroot after --purge (the test's own left out):\n{found}");
    Ok(())
}
