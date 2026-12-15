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
