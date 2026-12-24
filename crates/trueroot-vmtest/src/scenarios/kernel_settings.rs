//! Writes to kernel settings that make the kernel run a program, or that
//! turn SELinux or AppArmor off: the shipped `kernel.helper` and
//! `kernel.mac` classes, and what is on record of the program the kernel
//! then starts.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use trueroot_events::{Effective, Event, Tag};

use super::Scenario;
use super::lineage::{AGENT, EV, LT_NPM, copy_exe, show, tags};
use super::policy::{
    LT_PMSH, agent_opens_canary, begin_with, effective, end, file_path, is_policy, rule_id, sh_in,
};
use crate::ctx::Ctx;

pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "kernel_setting_writes_recorded",
        distros: &[],
        run: kernel_setting_writes_recorded,
    },
    Scenario {
        name: "kernel_started_helper_recorded",
        distros: &[],
        run: kernel_started_helper_recorded,
    },
];

const WORK: &str = "/run/trueroot-settings";
const CORE_PATTERN: &str = "/proc/sys/kernel/core_pattern";
const ENFORCE: &str = "/sys/fs/selinux/enforce";
const APPARMOR: &str = "/sys/kernel/security/apparmor/.replace";
const BINFMT: &str = "/run/trueroot-settings/binfmt_misc/register";
const CGROUP: &str = "/run/trueroot-settings/cgroup/release_agent";
/// What the kernel starts: a copy of `/bin/sh`, run as `-c : <mark>`.
const HELPER: &str = "/usr/local/bin/trueroot-umh";
const HELPER_MARK: &str = "lt-umh-mark";

/// (file, class, its directory on its own filesystem). Whatever of these the
/// leg has is opened for writing.
const SETTINGS: &[(&str, &str, &str)] = &[
    (CORE_PATTERN, "helper", "sys/kernel"),
    ("/proc/sys/kernel/modprobe", "helper", "sys/kernel"),
    ("/proc/sys/kernel/hotplug", "helper", "sys/kernel"),
    ("/proc/sys/kernel/poweroff_cmd", "helper", "sys/kernel"),
    ("/sys/kernel/uevent_helper", "helper", "kernel"),
    // Mounted here, after the policy was applied.
    (
        "/run/trueroot-settings/proc/sys/kernel/core_pattern",
        "helper",
        "sys/kernel",
    ),
    (BINFMT, "helper", "."),
    (CGROUP, "helper", "."),
    (ENFORCE, "mac", "."),
    ("/sys/fs/selinux/disable", "mac", "."),
    ("/sys/fs/selinux/load", "mac", "."),
    (APPARMOR, "mac", "apparmor"),
    ("/sys/kernel/security/apparmor/.remove", "mac", "apparmor"),
    (
        "/sys/kernel/security/apparmor/policy/.replace",
        "mac",
        ".policy",
    ),
    (
        "/sys/kernel/security/apparmor/policy/.remove",
        "mac",
        ".policy",
    ),
    (
        "/sys/module/apparmor/parameters/mode",
        "mac",
        "module/apparmor/parameters",
    ),
];

/// Opened for writing as well, and in no class.
const OTHERS: &[&str] = &[
    "/proc/sys/kernel/core_uses_pid",
    "/proc/sys/vm/swappiness",
    "/run/trueroot-settings/dir/enforce",
    "/run/trueroot-settings/dir/register",
];

/// Legs whose image runs SELinux, and those of them where it enforces.
const SELINUX_LEGS: &[&str] = &["fedora", "alma9", "al2023"];
const ENFORCING_LEGS: &[&str] = &["fedora", "alma9"];
/// Legs whose image runs AppArmor.
const APPARMOR_LEGS: &[&str] = &[
    "debian12",
    "debian13",
    "ubuntu2404",
    "ubuntu2404-nolsm",
    "ubuntu2604",
];

/// What `leg` leaves untested, given the settings it has and whether SELinux
/// enforces there. An error where the leg should have it.
fn untested(leg: &str, have: &[&str], enforcing: bool) -> Result<Vec<&'static str>> {
    let mut out = Vec::new();
    for (file, what, legs) in [
        (ENFORCE, "SELinux settings", SELINUX_LEGS),
        (APPARMOR, "AppArmor settings", APPARMOR_LEGS),
        (BINFMT, "binfmt_misc register", &[]),
        (CGROUP, "cgroup v1 release_agent", &[]),
    ] {
        if !have.contains(&file) {
            ensure!(!legs.contains(&leg), "{leg} should have {what}: no {file}");
            out.push(what);
        }
    }
    if !enforcing {
        ensure!(
            !ENFORCING_LEGS.contains(&leg),
            "SELinux should enforce on {leg}"
        );
        out.push("turning SELinux off");
    }
    Ok(out)
}

/// Filesystems mounted under [`WORK`], unmounted on every way out.
struct Mounts(Vec<String>);

impl Mounts {
    /// `(directory, type, options)`; a kernel without the type is left out
    /// and named.
    fn new(list: &[(&str, &str, &str)]) -> Result<Self> {
        let mut m = Self(Vec::new());
        for (dir, kind, opts) in list {
            let at = format!("{WORK}/{dir}");
            fs::create_dir_all(&at).with_context(|| format!("creating {at}"))?;
            let out = Command::new("mount")
                .args(["-t", kind, "-o", opts, "none", &at])
                .output()
                .context("running mount")?;
            if out.status.success() {
                m.0.push(at);
            } else {
                let err = String::from_utf8_lossy(&out.stderr);
                println!("no {kind} on this leg: {}", err.trim());
            }
        }
        Ok(m)
    }
}

impl Drop for Mounts {
    fn drop(&mut self) {
        for at in self.0.iter().rev() {
            if !Command::new("umount")
                .arg(at)
                .status()
                .is_ok_and(|s| s.success())
            {
                eprintln!("could not unmount {at}");
            }
        }
    }
}

/// Puts a setting back to what it was on every way out.
struct Restore(&'static str, String);

impl Restore {
    fn of(path: &'static str) -> Result<Self> {
        let old = fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
        Ok(Self(path, old.trim_end().to_owned()))
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        if let Err(e) = fs::write(self.0, &self.1) {
            eprintln!("could not put {} back to {:?}: {e}", self.0, self.1);
        }
    }
}

/// The records of the two classes so far, once everything run before this
/// is in the file.
fn records(ctx: &Ctx) -> Result<Vec<Event>> {
    agent_opens_canary(ctx)?;
    let all = ctx
        .events_matching(|e| is_policy(e) && rule_id(e).is_some_and(|r| r.starts_with("kernel.")));
    for e in &all {
        ensure!(
            effective(e) == Some(Effective::Audit),
            "want audit: {}",
            show(e)
        );
    }
    Ok(all)
}

fn pid(e: &Event) -> Option<u32> {
    e.process.as_ref().map(|p| p.pid)
}

/// (rule, name, directory on the file's filesystem), sorted.
type Row = (String, String, String);

fn rows<'a>(events: impl Iterator<Item = &'a Event>) -> Vec<Row> {
    let mut v: Vec<Row> = events
        .map(|e| {
            let dir = e.lineage.as_ref().and_then(|l| l.fs_directory.as_ref());
            (
                rule_id(e).unwrap_or_default().to_owned(),
                file_path(e).unwrap_or_default().to_owned(),
                dir.map(|d| d.path.clone()).unwrap_or_default(),
            )
        })
        .collect();
    v.sort();
    v
}

/// An agent and a package install that open a setting for writing leave one
/// record each, which names the process, on the host's mounts and on ones
/// made after the policy was applied. An untagged shell and a package
/// manager's that open the same files leave none, and neither does anyone
/// for a file that is not listed. Nothing is written here, but for the last
/// step: where SELinux enforces, the agent turns that off by hand. What the
/// leg does not have is printed as not tested, and is a failure where the leg
/// should have it ([`untested`]).
fn kernel_setting_writes_recorded(ctx: &Ctx) -> Result<()> {
    let d = begin_with(ctx, "", None, &[])?;
    let mounts = Mounts::new(&[
        ("proc", "proc", "rw"),
        ("binfmt_misc", "binfmt_misc", "rw"),
        // A version 1 hierarchy with no controller, which a host that uses
        // version 2 for everything can still make.
        ("cgroup", "cgroup", "none,name=trueroot-vmtest"),
    ])?;
    fs::create_dir_all(format!("{WORK}/dir"))?;
    for f in OTHERS.iter().filter(|f| f.starts_with(WORK)) {
        fs::write(f, "")?;
    }
    let have: Vec<_> = SETTINGS
        .iter()
        .filter(|(f, ..)| Path::new(f).exists())
        .collect();
    println!(
        "settings on this leg: {:?}",
        have.iter().map(|s| s.0).collect::<Vec<_>>()
    );
    for must in [
        CORE_PATTERN,
        "/run/trueroot-settings/proc/sys/kernel/core_pattern",
    ] {
        ensure!(have.iter().any(|s| s.0 == must), "no {must}");
    }
    let enforcing = fs::read_to_string(ENFORCE).is_ok_and(|s| s.trim() == "1");
    let names: Vec<&str> = have.iter().map(|s| s.0).collect();
    for what in untested(&ctx.distro, &names, enforcing)? {
        println!("NOT TESTED on {}: {what}", ctx.distro);
    }

    // An open for appending with nothing written: no setting changes.
    let files: Vec<&str> = have.iter().map(|s| s.0).chain(OTHERS.to_vec()).collect();
    let opens = format!("for f in {}; do : >> $f || exit 9; done", files.join(" "));
    let run = |shell: &str, script: &str| -> Result<u32> {
        let (pid, code, err) = sh_in(shell, script)?;
        ensure!(code == 0, "{shell} -c {script:?}: exited {code}: {err}");
        Ok(pid)
    };
    run("/bin/sh", &opens)?;
    run(LT_PMSH, &opens)?;
    let got = records(ctx)?;
    ensure!(
        got.is_empty(),
        "records with no agent or install: {:#?}",
        rows(got.iter())
    );

    let agent = run(AGENT, &opens)?;
    // PKG_INSTALL is on the children of `lt-npm`.
    run(LT_NPM, &format!("sh -c '{opens}' & wait $!"))?;
    let got = records(ctx)?;
    for (who, tag) in [("agent", Tag::Agent), ("install", Tag::PkgInstall)] {
        let theirs: Vec<_> = got.iter().filter(|e| tags(e).contains(&tag)).collect();
        let mut want: Vec<Row> = have
            .iter()
            .map(|(file, class, dir)| {
                let name = file.rsplit('/').next().unwrap_or_default();
                (
                    format!("kernel.{class}.{who}"),
                    name.to_owned(),
                    (*dir).to_owned(),
                )
            })
            .collect();
        want.sort();
        let rows = rows(theirs.iter().copied());
        ensure!(rows == want, "{who}: want {want:#?}\ngot {rows:#?}");
        if who == "agent" {
            ensure!(
                theirs.iter().all(|e| pid(e) == Some(agent)),
                "a record that does not name the writer, pid {agent}"
            );
        }
    }

    if enforcing {
        let was = Restore::of(ENFORCE)?;
        let writer = run(AGENT, &format!("echo 0 > {ENFORCE}"))?;
        let now = fs::read_to_string(ENFORCE)?;
        drop(was);
        println!("SELinux turned off by a tagged shell: enforce is {now:?}");
        let got = records(ctx)?;
        let theirs: Vec<_> = got.iter().filter(|e| pid(e) == Some(writer)).collect();
        for e in &theirs {
            println!("{}", show(e));
        }
        ensure!(
            now.trim() == "0",
            "the tagged shell could not turn SELinux off, so this step shows nothing"
        );
        ensure!(
            theirs.len() == 1 && rule_id(theirs[0]) == Some("kernel.mac.agent"),
            "want one kernel.mac.agent record of pid {writer}, got {}",
            theirs.len()
        );
    }
    drop(mounts);
    fs::remove_dir_all(WORK).with_context(|| format!("removing {WORK}"))?;
    end(d)
}

/// A tagged shell names a program in `core_pattern` and has the kernel run
/// it. The write is on record with its writer. The program is on record with
/// its arguments, kthreadd as its parent and no lineage: nothing links it to
/// the write.
fn kernel_started_helper_recorded(ctx: &Ctx) -> Result<()> {
    copy_exe("/bin/sh", HELPER, 0o755)?;
    let d = begin_with(ctx, "", None, &[])?;
    let was = Restore::of(CORE_PATTERN)?;
    let (writer, _, err) = sh_in(
        AGENT,
        &format!(
            "echo '|{HELPER} -c : {HELPER_MARK}' > {CORE_PATTERN} || exit 9; \
             /bin/sh -c 'kill -SEGV $$'; exit 0"
        ),
    )?;
    let now = fs::read_to_string(CORE_PATTERN)?;
    let helper = ctx.wait_event(
        |e| {
            e.event.action == "exec"
                && e.process
                    .as_ref()
                    .is_some_and(|p| p.args.last().is_some_and(|a| a == HELPER_MARK))
        },
        EV,
    );
    drop(was);
    fs::remove_file(HELPER)?;
    let helper = helper.with_context(|| format!("core_pattern was {now:?}; stderr {err:?}"))?;
    println!("helper: {}", show(&helper));

    let got = records(ctx)?;
    ensure!(
        rows(got.iter())
            == [(
                "kernel.helper.agent".to_owned(),
                "core_pattern".to_owned(),
                "sys/kernel".to_owned()
            )]
            && pid(&got[0]) == Some(writer),
        "want one record of the write by pid {writer}: {}",
        got.iter().map(show).collect::<Vec<_>>().join("\n")
    );
    let p = helper.process.as_ref().context("exec without a process")?;
    ensure!(
        p.parent.as_ref().map(|p| p.pid) == Some(2),
        "the helper's parent is not kthreadd: {}",
        show(&helper)
    );
    ensure!(
        tags(&helper).is_empty(),
        "the helper has a tag: {}",
        show(&helper)
    );
    end(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenarios::{LEGS, NIXOS};

    #[test]
    fn a_leg_names_what_it_does_not_test() {
        let all = [ENFORCE, APPARMOR, BINFMT, CGROUP];
        assert!(untested("fedora", &all, true).unwrap().is_empty());
        assert_eq!(
            untested(NIXOS, &[], false).unwrap(),
            [
                "SELinux settings",
                "AppArmor settings",
                "binfmt_misc register",
                "cgroup v1 release_agent",
                "turning SELinux off",
            ]
        );
        assert_eq!(
            untested("al2023", &[ENFORCE, BINFMT, CGROUP], false).unwrap(),
            ["AppArmor settings", "turning SELinux off"]
        );
    }

    /// Every Lima image has one of the two, so a leg without it is broken.
    #[test]
    fn a_leg_without_its_own_mac_fails() {
        for leg in LEGS {
            let (has, other) = if SELINUX_LEGS.contains(leg) {
                (ENFORCE, APPARMOR)
            } else {
                (APPARMOR, ENFORCE)
            };
            let enforcing = ENFORCING_LEGS.contains(leg);
            assert!(untested(leg, &[has], enforcing).is_ok(), "{leg}");
            assert!(untested(leg, &[], enforcing).is_err(), "{leg}");
            assert!(untested(leg, &[other], enforcing).is_err(), "{leg}");
        }
        for leg in ENFORCING_LEGS {
            assert!(untested(leg, &[ENFORCE], false).is_err(), "{leg}");
        }
    }
}
