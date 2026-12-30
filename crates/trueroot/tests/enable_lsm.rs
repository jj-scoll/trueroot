//! W1 Task 13: `trueroot enable-bpf-lsm` decides from fixture trees; only
//! the Ubuntu GRUB drop-in is ever written.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use trueroot::cli::enable_lsm::{
    Bootloader, DROP_IN, MARKER, Outcome, apply, detect, plan, revert,
};
use trueroot::probe::ProbeResult;

const UBUNTU_LIST: &str = "lockdown,capability,landlock,yama,apparmor,ima,evm";

fn facts(list: &str, built: bool) -> ProbeResult {
    ProbeResult {
        lsm_list: list
            .split(',')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        bpf_lsm_built: built,
        ..ProbeResult::default()
    }
}

fn put(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

/// An Ubuntu host with GRUB drop-ins and `update-grub`.
fn ubuntu() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    put(
        r,
        "etc/os-release",
        "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n",
    );
    put(
        r,
        "etc/default/grub",
        "GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\nGRUB_CMDLINE_LINUX=\"\"\n",
    );
    put(
        r,
        "etc/default/grub.d/50-cloudimg-settings.cfg",
        "GRUB_CMDLINE_LINUX_DEFAULT=\"console=tty1 console=ttyS0\"\n",
    );
    put(r, "usr/sbin/update-grub", "#!/bin/sh\n");
    put(r, "boot/grub/grub.cfg", "menuentry 'Ubuntu' {}\n");
    d
}

/// Every file under `root`, with its bytes.
fn tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                out.insert(
                    p.strip_prefix(root).unwrap().to_owned(),
                    fs::read(&p).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn the_plan(root: &Path, list: &str) -> trueroot::cli::enable_lsm::LsmPlan {
    match plan(root, &facts(list, true)) {
        Outcome::Plan(p) => p,
        other => panic!("want a plan, got {other:?}"),
    }
}

fn refused(o: Outcome) -> (String, String) {
    match o {
        Outcome::Refuse { parameter, hint } => (parameter, hint),
        other => panic!("want Refuse, got {other:?}"),
    }
}

#[test]
fn already_active_changes_nothing() {
    let d = ubuntu();
    let before = tree(d.path());
    let o = plan(d.path(), &facts(&format!("{UBUNTU_LIST},bpf"), true));
    assert!(matches!(o, Outcome::AlreadyActive), "{o:?}");
    assert_eq!(tree(d.path()), before);
}

#[test]
fn not_built_refuses() {
    let d = ubuntu();
    let o = plan(d.path(), &facts(UBUNTU_LIST, false));
    assert!(matches!(o, Outcome::NotBuilt), "{o:?}");
}

#[test]
fn unreadable_lsm_list_is_refused() {
    // An empty list would make `lsm=bpf` and drop every other LSM.
    let d = ubuntu();
    let (_, hint) = refused(plan(d.path(), &facts("", true)));
    assert!(hint.contains("/sys/kernel/security/lsm"), "{hint}");
}

#[test]
fn order_is_kept_and_bpf_is_last() {
    let d = ubuntu();
    let p = the_plan(d.path(), UBUNTU_LIST);
    assert_eq!(p.current.join(","), UBUNTU_LIST);
    assert_eq!(p.new.join(","), format!("{UBUNTU_LIST},bpf"));
    assert_eq!(p.file, PathBuf::from(DROP_IN));
    assert_eq!(p.command, Some(vec!["update-grub".to_owned()]));
}

#[test]
fn existing_lsm_parameter_is_refused_and_names_the_file() {
    for (rel, body) in [
        (
            "etc/default/grub",
            "GRUB_CMDLINE_LINUX=\"lsm=landlock,yama,apparmor\"\n",
        ),
        (
            "etc/default/grub.d/60-local.cfg",
            "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT lsm=apparmor\"\n",
        ),
    ] {
        let d = ubuntu();
        put(d.path(), rel, body);
        let before = tree(d.path());
        let (_, hint) = refused(plan(d.path(), &facts(UBUNTU_LIST, true)));
        assert!(hint.contains(&format!("/{rel}")), "{rel}: {hint}");
        assert_eq!(tree(d.path()), before);
    }
}

/// Every way a file that `update-grub` reads can set `lsm=`: refused, with
/// the file named and nothing written.
#[test]
fn an_lsm_parameter_is_seen_however_it_is_written() {
    let grub = "etc/default/grub";
    let local = "etc/default/grub.d/60-local.cfg";
    let cases: [(&str, &[u8]); 16] = [
        (grub, b"GRUB_CMDLINE_LINUX=\"lsm=apparmor\"\n"),
        (grub, b"GRUB_CMDLINE_LINUX='lsm=apparmor'\n"),
        (grub, b"GRUB_CMDLINE_LINUX=lsm=apparmor\n"),
        (grub, b"GRUB_CMDLINE_LINUX=\"quiet \\\"lsm=apparmor\\\"\"\n"),
        (grub, b"  export GRUB_CMDLINE_LINUX=\"lsm=apparmor\"\n"),
        (grub, b"GRUB_CMDLINE_LINUX+=\" lsm=apparmor\"\n"),
        (grub, b"GRUB_CMDLINE_LINUX=\"quiet \\\n  lsm=apparmor\"\n"),
        (grub, b"GRUB_CMDLINE_LINUX=\"quiet\nlsm=apparmor\"\n"),
        (grub, b"MORE='lsm=apparmor'\nGRUB_CMDLINE_LINUX=\"$MORE\"\n"),
        (
            grub,
            b"GRUB_CMDLINE_LINUX_RECOVERY=\"single lsm=apparmor\"\n",
        ),
        (grub, b"# caf\xe9\nGRUB_CMDLINE_LINUX=\"lsm=apparmor\"\n"),
        (grub, b"GRUB_CMDLINE_LINUX=\"lsm=apparmor\"\r\n"),
        (grub, b"GRUB_CMDLINE_LINUX=\"lsm=yama lsm=apparmor\"\n"),
        (local, b"GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX lsm=\"\n"),
        (local, b"GRUB_CMDLINE_LINUX='lsm=apparmor'"),
        (local, b"[ -e /x ] && GRUB_CMDLINE_LINUX='lsm=apparmor'\n"),
    ];
    let mut missed = Vec::new();
    for (rel, body) in cases {
        let d = ubuntu();
        fs::write(d.path().join(rel), body).unwrap();
        let before = tree(d.path());
        match plan(d.path(), &facts(UBUNTU_LIST, true)) {
            Outcome::Refuse { hint, .. } if hint.contains(&format!("/{rel} ")) => {}
            _ => missed.push(String::from_utf8_lossy(body)),
        }
        assert_eq!(tree(d.path()), before);
    }
    assert!(missed.is_empty(), "not seen: {missed:#?}");
}

/// Neither a comment nor another parameter is an `lsm=`.
#[test]
fn what_is_no_lsm_parameter_does_not_refuse() {
    for body in [
        "# GRUB_CMDLINE_LINUX=\"lsm=apparmor\"\n",
        "   #lsm=apparmor\n",
        "GRUB_CMDLINE_LINUX=\"security=apparmor lsm.debug foo.lsm=1 xlsm=y no-lsm=z\"\n",
        "GRUB_DISTRIBUTOR=`( . /etc/os-release; echo ${NAME:-Ubuntu} ) 2>/dev/null || echo Ubuntu`\n",
        "",
    ] {
        let d = ubuntu();
        put(d.path(), "etc/default/grub", body);
        the_plan(d.path(), UBUNTU_LIST);
    }
}

/// `lsm=` with `bpf` in it that is not active yet waits for a reboot, not
/// for an edit. Of several, any without `bpf` may be the one that counts.
#[test]
fn an_lsm_parameter_that_has_bpf_needs_a_reboot_only() {
    for (words, reboot) in [
        ("lsm=yama,apparmor,bpf", true),
        ("lsm=yama,bpf lsm=apparmor,bpf", true),
        ("lsm=yama,bpf lsm=apparmor", false),
        ("lsm=apparmor lsm=yama,bpf", false),
        ("lsm=yama,bpfx", false),
        ("lsm=", false),
    ] {
        let d = ubuntu();
        put(
            d.path(),
            "etc/default/grub",
            &format!("GRUB_CMDLINE_LINUX=\"{words}\"\n"),
        );
        let (_, hint) = refused(plan(d.path(), &facts(UBUNTU_LIST, true)));
        assert_eq!(hint.contains("reboot"), reboot, "{words}: {hint}");
    }
}

/// The running kernel was started with an `lsm=` that none of the files
/// shows: a menu entry of its own, another boot loader, a file read by one of
/// these. Where it comes from is not known, so nothing is written.
#[test]
fn an_lsm_parameter_of_the_running_kernel_is_refused() {
    for (cmdline, refuse) in [
        (
            "BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro lsm=yama,apparmor\n",
            true,
        ),
        ("root=/dev/vda1 \"lsm=yama,apparmor\"\n", true),
        ("BOOT_IMAGE=/vmlinuz root=/dev/vda1 ro quiet\n", false),
    ] {
        let d = ubuntu();
        put(d.path(), "proc/cmdline", cmdline);
        let before = tree(d.path());
        match plan(d.path(), &facts(UBUNTU_LIST, true)) {
            Outcome::Refuse { hint, .. } if refuse => {
                assert!(hint.contains("/proc/cmdline"), "{hint}");
            }
            Outcome::Plan(_) if !refuse => {}
            other => panic!("{cmdline}: {other:?}"),
        }
        assert_eq!(tree(d.path()), before);
    }
}

/// Boot entries that GRUB's settings do not write (`kernel-install`,
/// systemd-boot) on a host that has `update-grub` too.
#[test]
fn an_lsm_parameter_of_a_boot_entry_is_refused() {
    for rel in [
        "boot/loader/entries/6.8.0.conf",
        "boot/efi/loader/entries/6.8.0.conf",
        "efi/loader/entries/6.8.0.conf",
        "etc/kernel/cmdline",
    ] {
        let d = ubuntu();
        put(
            d.path(),
            rel,
            "options root=/dev/vda1 ro lsm=yama,apparmor\n",
        );
        let (_, hint) = refused(plan(d.path(), &facts(UBUNTU_LIST, true)));
        assert!(hint.contains(&format!("/{rel}")), "{rel}: {hint}");
    }
}

/// A settings file that cannot be read, or that reads another file, may set
/// `lsm=` without showing it.
#[test]
fn a_settings_file_that_does_not_show_all_is_refused() {
    let rel = "etc/default/grub.d/70-more.cfg";
    for body in [
        ". /etc/more\n",
        "  source /etc/more\n",
        "x=1; . /etc/more\n",
    ] {
        let d = ubuntu();
        put(d.path(), rel, body);
        let (_, hint) = refused(plan(d.path(), &facts(UBUNTU_LIST, true)));
        assert!(hint.contains(&format!("/{rel}")), "{body}: {hint}");
    }
    let d = ubuntu();
    // Read as a file, this is an error for root too.
    fs::create_dir(d.path().join(rel)).unwrap();
    let (_, hint) = refused(plan(d.path(), &facts(UBUNTU_LIST, true)));
    assert!(hint.contains(&format!("/{rel}")), "{hint}");
}

/// `update-grub` reads `*.cfg` only: a leftover of an editor or of the
/// package manager sets nothing.
#[test]
fn a_file_grub_does_not_read_is_no_reason_to_refuse() {
    for name in ["60-local.cfg.dpkg-old", ".60-local.cfg.swp", ".hidden.cfg"] {
        let d = ubuntu();
        put(
            d.path(),
            &format!("etc/default/grub.d/{name}"),
            "GRUB_CMDLINE_LINUX=\"lsm=apparmor\"\n",
        );
        the_plan(d.path(), UBUNTU_LIST);
    }
}

#[test]
fn systemd_boot_is_refused_and_writes_nothing() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "etc/os-release", "ID=fedora\n");
    put(d.path(), "etc/kernel/cmdline", "root=UUID=x rw\n");
    put(d.path(), "boot/loader/loader.conf", "timeout 3\n");
    let before = tree(d.path());
    assert_eq!(detect(d.path()), Bootloader::Other);
    let (parameter, _) = refused(plan(d.path(), &facts("capability,selinux", true)));
    assert_eq!(parameter, "lsm=capability,selinux,bpf");
    assert_eq!(tree(d.path()), before);
}

#[test]
fn debian_grub_is_refused_and_writes_nothing() {
    let d = ubuntu();
    put(d.path(), "etc/os-release", "ID=debian\n");
    let before = tree(d.path());
    assert_eq!(detect(d.path()), Bootloader::Other);
    refused(plan(d.path(), &facts(UBUNTU_LIST, true)));
    assert_eq!(tree(d.path()), before);
}

/// The bytes `vm/provision/ubuntu-enable-bpf-lsm.sh` wrote (its printf
/// format, kept here since the command replaced the script in
/// provisioning, w1t13b).
const SCRIPT_FORMAT: &str =
    r#"GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT lsm=%s,bpf"\n"#;

#[test]
fn content_matches_the_provisioning_script() {
    let want = SCRIPT_FORMAT
        .replace("%s", UBUNTU_LIST)
        .replace("\\n", "\n");
    let d = ubuntu();
    let p = the_plan(d.path(), UBUNTU_LIST);
    // The marker line first, then the script's bytes.
    assert_eq!(p.content, format!("{MARKER}\n{want}"));
}

#[test]
fn apply_is_idempotent() {
    let d = ubuntu();
    let p = the_plan(d.path(), UBUNTU_LIST);
    let runs: RefCell<Vec<Vec<String>>> = RefCell::new(Vec::new());
    let run = |c: &[String]| -> io::Result<()> {
        runs.borrow_mut().push(c.to_vec());
        Ok(())
    };
    apply(d.path(), &p, &run).unwrap();
    let once = tree(d.path());
    apply(d.path(), &p, &run).unwrap();
    assert_eq!(tree(d.path()), once);
    let written = fs::read_to_string(d.path().join(DROP_IN.trim_start_matches('/'))).unwrap();
    assert_eq!(written, p.content);
    assert_eq!(runs.borrow().len(), 2);
    assert_eq!(runs.borrow()[0], vec!["update-grub".to_owned()]);
}

#[test]
fn revert_restores_the_tree_byte_for_byte() {
    let d = ubuntu();
    let before = tree(d.path());
    let p = the_plan(d.path(), UBUNTU_LIST);
    let run = |_: &[String]| -> io::Result<()> { Ok(()) };
    apply(d.path(), &p, &run).unwrap();
    assert_ne!(tree(d.path()), before);
    assert!(revert(d.path(), &run).unwrap());
    assert_eq!(tree(d.path()), before);
}

#[test]
fn revert_without_our_file_is_a_no_op() {
    let d = ubuntu();
    let before = tree(d.path());
    let runs: RefCell<Vec<Vec<String>>> = RefCell::new(Vec::new());
    let run = |c: &[String]| -> io::Result<()> {
        runs.borrow_mut().push(c.to_vec());
        Ok(())
    };
    assert!(!revert(d.path(), &run).unwrap());
    assert!(runs.borrow().is_empty());
    assert_eq!(tree(d.path()), before);
}

#[test]
fn nixos_is_refused_with_the_option_line() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "etc/os-release", "ID=nixos\n");
    assert_eq!(detect(d.path()), Bootloader::NixOs);
    let (_, hint) = refused(plan(d.path(), &facts("landlock,yama,bpf_x", true)));
    assert!(
        hint.contains(r#"security.lsm = [ "landlock" "yama" "bpf_x" "bpf" ];"#),
        "{hint}"
    );
}

#[test]
fn unknown_bootloader_prints_the_parameter() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "etc/os-release", "ID=arch\n");
    assert_eq!(detect(d.path()), Bootloader::Other);
    let (parameter, hint) = refused(plan(d.path(), &facts("landlock,yama", true)));
    assert_eq!(parameter, "lsm=landlock,yama,bpf");
    assert!(hint.contains(&parameter), "{hint}");
}

#[test]
fn ubuntu_without_update_grub_is_other() {
    let d = ubuntu();
    fs::remove_file(d.path().join("usr/sbin/update-grub")).unwrap();
    assert_eq!(detect(d.path()), Bootloader::Other);
}

#[test]
fn dry_run_writes_nothing() {
    // `plan` alone is the dry run.
    let d = ubuntu();
    let before = tree(d.path());
    let _ = the_plan(d.path(), UBUNTU_LIST);
    assert_eq!(tree(d.path()), before);
}
