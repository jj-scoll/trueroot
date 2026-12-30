//! `trueroot enable-bpf-lsm` (W1 Task 13): adds `bpf` to the LSM list on
//! the kernel command line. Dry run by default. Writes only the Ubuntu GRUB
//! drop-in (owner ruling, third round, item 3); every other bootloader, and
//! an `lsm=` that something else sets or may set, is refused with the
//! parameter to add by hand.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use trueroot_common::fsid;

use crate::probe::{self, ProbeEnv, ProbeResult};
use crate::secure;

/// The drop-in, as an absolute path on the host.
pub const DROP_IN: &str = "/etc/default/grub.d/99-trueroot-lsm.cfg";
/// The drop-in's first line; the rest is what
/// `vm/provision/ubuntu-enable-bpf-lsm.sh` wrote (removed once the command
/// replaced it in provisioning).
pub const MARKER: &str = "# written by trueroot enable-bpf-lsm";

const GRUB: &str = "etc/default/grub";
const GRUB_D: &str = "etc/default/grub.d";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bootloader {
    /// Ubuntu with `/etc/default/grub.d` and `update-grub`.
    UbuntuGrub,
    NixOs,
    /// systemd-boot, GRUB elsewhere, `grubby` hosts, anything else.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsmPlan {
    pub current: Vec<String>,
    pub new: Vec<String>,
    /// Absolute on the host; joined to `root` when written.
    pub file: PathBuf,
    pub content: String,
    pub command: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    AlreadyActive,
    NotBuilt,
    Plan(LsmPlan),
    Refuse { parameter: String, hint: String },
}

fn under(root: &Path, abs: &str) -> PathBuf {
    root.join(abs.trim_start_matches('/'))
}

fn os_id(root: &Path) -> Option<String> {
    let text = fs::read_to_string(root.join("etc/os-release")).ok()?;
    text.lines().find_map(|l| {
        l.strip_prefix("ID=")
            .map(|v| v.trim().trim_matches('"').to_owned())
    })
}

/// `update-grub` in one of the standard `PATH` directories under `root`.
fn has_update_grub(root: &Path) -> bool {
    ["usr/sbin", "sbin", "usr/bin", "bin"]
        .iter()
        .any(|d| root.join(d).join("update-grub").is_file())
}

pub fn detect(root: &Path) -> Bootloader {
    match os_id(root).as_deref() {
        Some("nixos") => Bootloader::NixOs,
        Some("ubuntu") if root.join(GRUB_D).is_dir() && has_update_grub(root) => {
            Bootloader::UbuntuGrub
        }
        _ => Bootloader::Other,
    }
}

/// The files in `dir` under `root` that the shell pattern `*<ext>` matches,
/// sorted; none when there is no such directory.
fn listed(root: &Path, dir: &str, ext: &str) -> io::Result<Vec<PathBuf>> {
    let dir = root.join(dir);
    let mut out = Vec::new();
    match fs::read_dir(&dir) {
        Ok(rd) => {
            for e in rd {
                out.push(e?.path());
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", dir.display()))),
    }
    out.retain(|p| {
        let name = p.file_name().unwrap_or_default().to_string_lossy();
        name.ends_with(ext) && !name.starts_with('.')
    });
    out.sort();
    Ok(out)
}

/// The value of every `lsm=` in `text`, whatever is around it: quotes, an
/// assignment to any variable, other parameters. Lines that are a comment do
/// not count.
fn lsm_values(text: &str) -> Vec<&str> {
    let in_name = |c: char| c.is_ascii_alphanumeric() || "_.-".contains(c);
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| {
            l.match_indices("lsm=")
                .filter(move |(at, _)| !l[..*at].ends_with(in_name))
                .map(move |(at, w)| {
                    let v = &l[at + w.len()..];
                    let end = v.find(|c| !in_name(c) && c != ',').unwrap_or(v.len());
                    &v[..end]
                })
        })
        .collect()
}

/// Whether a shell file reads another one, which can set anything.
/// `os-release` does not: Ubuntu's own settings read it for the menu's title.
fn sources_a_file(text: &str) -> bool {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .any(|l| {
            let mut words = l
                .split(|c: char| c.is_whitespace() || ";&|(){}`".contains(c))
                .filter(|w| !w.is_empty());
            while let Some(w) = words.next() {
                if (w == "." || w == "source") && words.next() != Some("/etc/os-release") {
                    return true;
                }
            }
            false
        })
}

/// Why the drop-in must not be written: something else sets `lsm=`, or may.
/// Of several `lsm=` the kernel takes the last, so a second one could switch
/// off what the first one names.
fn other_lsm(root: &Path, parameter: &str) -> io::Result<Option<String>> {
    let shown = |f: &Path| {
        let abs = Path::new("/").join(f.strip_prefix(root).unwrap_or(f));
        abs.display().to_string()
    };
    // What `update-grub` reads, as shell.
    let mut grub = vec![root.join(GRUB)];
    grub.extend(listed(root, GRUB_D, ".cfg")?);
    grub.retain(|p| *p != under(root, DROP_IN));
    // Command lines that GRUB's settings do not make.
    let mut entries = vec![root.join("etc/kernel/cmdline")];
    for d in ["boot", "boot/efi", "efi"] {
        entries.extend(listed(root, &format!("{d}/loader/entries"), ".conf")?);
    }
    let files = grub.iter().map(|f| (f, true));
    let mut with_bpf = None;
    for (f, shell) in files.chain(entries.iter().map(|f| (f, false))) {
        let name = shown(f);
        let text = match fsid::read_lossy(f) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Ok(Some(format!(
                    "{name} cannot be read ({e}) and may set lsm=; add {parameter} by hand"
                )));
            }
        };
        for v in lsm_values(&text) {
            if !v.split(',').any(|l| l == "bpf") {
                return Ok(Some(format!(
                    "{name} already sets lsm=; edit it to {parameter} by hand \
                     (trueroot does not rewrite another file's lsm=)"
                )));
            }
            with_bpf = with_bpf.or_else(|| Some(name.clone()));
        }
        if shell && sources_a_file(&text) {
            return Ok(Some(format!(
                "{name} reads another file, which may set lsm=; add {parameter} by hand"
            )));
        }
    }
    if let Some(f) = with_bpf {
        return Ok(Some(format!(
            "{f} already sets lsm= with bpf in it, which is not active yet: \
             update the boot loader's configuration if that was not done, then reboot"
        )));
    }
    let running = fsid::read_lossy(root.join("proc/cmdline")).unwrap_or_default();
    Ok((!lsm_values(&running).is_empty()).then(|| {
        format!(
            "the running kernel was started with an lsm= (see /proc/cmdline) that GRUB's settings \
             do not show; find where it is set and make it {parameter} by hand"
        )
    }))
}

/// What the command would do on this host. Writes nothing.
pub fn plan(root: &Path, facts: &ProbeResult) -> Outcome {
    if facts.lsm_list.iter().any(|l| l == "bpf") {
        return Outcome::AlreadyActive;
    }
    if !facts.bpf_lsm_built {
        return Outcome::NotBuilt;
    }
    let current = facts.lsm_list.clone();
    let mut new = current.clone();
    new.push("bpf".to_owned());
    let parameter = format!("lsm={}", new.join(","));
    if current.is_empty() {
        return Outcome::Refuse {
            parameter,
            hint: "the active LSM list (/sys/kernel/security/lsm) could not be read; \
                   lsm= must name every LSM to keep, so nothing is proposed"
                .to_owned(),
        };
    }
    match detect(root) {
        Bootloader::NixOs => {
            let quoted: Vec<String> = new.iter().map(|l| format!("\"{l}\"")).collect();
            Outcome::Refuse {
                hint: format!(
                    "NixOS: set it in the configuration and rebuild: security.lsm = [ {} ];",
                    quoted.join(" ")
                ),
                parameter,
            }
        }
        Bootloader::Other => Outcome::Refuse {
            hint: format!(
                "only Ubuntu's GRUB drop-in is written; add {parameter} to the kernel \
                 command line with this host's bootloader tool, then reboot"
            ),
            parameter,
        },
        Bootloader::UbuntuGrub => {
            let hint = other_lsm(root, &parameter).unwrap_or_else(|e| {
                Some(format!(
                    "{e}; an lsm= may be set there, so nothing is proposed"
                ))
            });
            if let Some(hint) = hint {
                return Outcome::Refuse { parameter, hint };
            }
            let content = format!(
                "{MARKER}\nGRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT lsm={},bpf\"\n",
                current.join(",")
            );
            Outcome::Plan(LsmPlan {
                current,
                new,
                file: PathBuf::from(DROP_IN),
                content,
                command: Some(vec!["update-grub".to_owned()]),
            })
        }
    }
}

/// Writes the drop-in (unless it already holds `p.content`) and runs the
/// plan's command.
pub fn apply(
    root: &Path,
    p: &LsmPlan,
    run: &dyn Fn(&[String]) -> io::Result<()>,
) -> io::Result<()> {
    let path = under(root, &p.file.to_string_lossy());
    if fs::read_to_string(&path).ok().as_deref() != Some(p.content.as_str()) {
        secure::write_atomic(&path, p.content.as_bytes())?;
    }
    if let Some(c) = &p.command {
        run(c)?;
    }
    Ok(())
}

/// Removes the drop-in and runs `update-grub`; `false` when there was none.
pub fn revert(root: &Path, run: &dyn Fn(&[String]) -> io::Result<()>) -> io::Result<bool> {
    match fs::remove_file(under(root, DROP_IN)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    run(&["update-grub".to_owned()])?;
    Ok(true)
}

fn run_command(c: &[String]) -> io::Result<()> {
    let (prog, args) = c
        .split_first()
        .ok_or_else(|| io::Error::other("empty command"))?;
    let st = Command::new(prog).args(args).status()?;
    if st.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{} exited {st}", c.join(" "))))
    }
}

fn io_exit(what: &str, e: &io::Error) -> u8 {
    eprintln!("trueroot: {what}: {e}");
    if e.kind() == io::ErrorKind::PermissionDenied {
        super::EXIT_PERMISSION
    } else {
        super::EXIT_ERROR
    }
}

/// The command. Exit 0: already active, dry run, applied or reverted;
/// 1: not built in or refused.
pub fn run(apply_it: bool, revert_it: bool) -> u8 {
    let root = Path::new("/");
    if revert_it {
        return match revert(root, &run_command) {
            Ok(true) => {
                println!("removed {DROP_IN} and ran update-grub; reboot to apply");
                0
            }
            Ok(false) => {
                println!("{DROP_IN} not present; nothing to revert");
                0
            }
            Err(e) => io_exit("revert", &e),
        };
    }
    let facts = probe::read_facts(&ProbeEnv {
        root: root.to_owned(),
    });
    match plan(root, &facts) {
        Outcome::AlreadyActive => {
            println!("bpf is already active: {}", facts.lsm_list.join(","));
            0
        }
        Outcome::NotBuilt => {
            eprintln!(
                "trueroot: this kernel is built without BPF-LSM (CONFIG_BPF_LSM); nothing to do"
            );
            1
        }
        Outcome::Refuse { parameter, hint } => {
            eprintln!("trueroot: not written. Parameter: {parameter}\n{hint}");
            1
        }
        Outcome::Plan(p) => {
            println!("current: {}", p.current.join(","));
            println!("new:     {}", p.new.join(","));
            println!("file:    {}", p.file.display());
            print!("{}", p.content);
            if !apply_it {
                println!(
                    "dry run: nothing written; run with --apply to write it and run update-grub"
                );
                return 0;
            }
            match apply(root, &p, &run_command) {
                Ok(()) => {
                    println!("written; reboot to apply lsm={}", p.new.join(","));
                    0
                }
                Err(e) => io_exit("apply", &e),
            }
        }
    }
}
