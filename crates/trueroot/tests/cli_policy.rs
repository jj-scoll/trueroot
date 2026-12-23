//! `trueroot policy check | apply`, run as the real binary.
//!
//! The brief names assert_cmd; these use `std::process::Command` like
//! `tests/cli.rs`, so no new dev-dependency is needed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SHIPPED: &str = include_str!("../assets/policy.toml");
/// The Phase 1 default (the canary alone, version 1): a small base policy.
const CANARY: &str = "version = 1\n\
    [[object_class]]\nid = \"trueroot-canary\"\nhook = \"file_open\"\npaths = [\"/var/lib/trueroot/canary\"]\n\
    [[rule]]\nid = \"audit.canary\"\nobject_class = \"trueroot-canary\"\ntags = [\"AGENT\", \"PKG_INSTALL\", \"ORPHAN_OF\"]\naction = \"deny\"\nmode = \"audit\"\n";

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("state")).unwrap();
        fs::create_dir(dir.path().join("run")).unwrap();
        let cfg = format!(
            "state_dir = {:?}\nrun_dir = {:?}\n",
            dir.path().join("state"),
            dir.path().join("run"),
        );
        fs::write(dir.path().join("config.toml"), cfg).unwrap();
        Self { dir }
    }

    fn file(&self, name: &str, body: &str) -> PathBuf {
        let p = self.dir.path().join(name);
        fs::write(&p, body).unwrap();
        p
    }

    fn trueroot(&self, args: &[&str], file: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .args(args)
            .arg(file)
            .arg("--config")
            .arg(self.dir.path().join("config.toml"))
            .output()
            .unwrap()
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn policy_check_rejects_corrupt_file_exit_2() {
    let env = Env::new();
    let bad = env.file("bad.toml", "[[rule]\nid=");
    let out = env.trueroot(&["policy", "check"], &bad);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "stderr: {stderr}");
    assert!(stderr.contains(":1:"), "{stderr}");
    assert!(
        stderr.starts_with(&format!("{}:1:", bad.display())),
        "<file>:<line>:<col>: <error>: {stderr}"
    );
}

#[test]
fn policy_check_ok_summary() {
    let env = Env::new();
    let src = format!(
        "{CANARY}\n[[object_class]]\nid = \"keys\"\nhook = \"file_open\"\npaths = [\"~/.ssh/id_*\"]\n\
         [[rule]]\nid = \"enforce.keys\"\nobject_class = \"keys\"\ntags = [\"AGENT\"]\naction = \"deny\"\nmode = \"enforce\"\n\
         [[rule]]\nid = \"allow.keys\"\nobject_class = \"keys\"\ntags = [\"PKG_MANAGER\"]\naction = \"allow\"\n"
    );
    let good = env.file("good.toml", &src);
    let out = env.trueroot(&["policy", "check"], &good);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert!(
        stdout.starts_with("policy OK: 2 classes, 3 rules (2 audit, 1 enforce)\n"),
        "{stdout}"
    );
    // Carry-over 8: a class using `~/` gets the home-expansion note.
    assert!(stdout.contains("keys") && stdout.contains("~/"), "{stdout}");
}

#[test]
fn policy_check_explains_absolute_home_glob() {
    let env = Env::new();
    let src = "version = 1\n[[object_class]]\nid = \"h\"\nhook = \"file_open\"\npaths = [\"/home/*/.aws/credentials\"]\n";
    let out = env.trueroot(&["policy", "check"], &env.file("h.toml", src));
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout.contains("/home/*"), "{stdout}");
}

/// Issue #83 (B2), owner decision 4: `policy check` says that trueroot's
/// own executable is excepted from an untagged rule, and that a missing
/// decoy is a warning.
#[test]
fn policy_check_notes_untagged_rules() {
    let env = Env::new();
    let dir = env.dir.path().join("decoy");
    fs::create_dir(&dir).unwrap();
    let decoy = dir.join("a");
    fs::write(&decoy, "x\n").unwrap();
    let src = format!(
        "version = 2\n[[object_class]]\nid = \"d\"\nhooks = [\"file_open\"]\npaths = [\"{}/\"]\n\
         [[rule]]\nid = \"decoy\"\nobject_class = \"d\"\nuntagged_paths = [{:?}, {:?}]\naction = \"deny\"\n",
        dir.display(),
        decoy.display().to_string(),
        dir.join("gone").display().to_string(),
    );
    let out = env.trueroot(&["policy", "check"], &env.file("u.toml", &src));
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stdout.contains("rule \"decoy\"") && stdout.contains("trueroot's own executable"),
        "{stdout}"
    );
    assert!(
        stderr.contains("warning") && stderr.contains("gone") && stderr.contains("does not exist"),
        "{stderr}"
    );
}

#[test]
fn policy_check_reports_semantic_errors_exit_2() {
    let env = Env::new();
    let src = "version = 1\n[[rule]]\nid = \"r\"\nobject_class = \"nope\"\ntags = [\"AGENT\"]\naction = \"deny\"\n";
    let f = env.file("sem.toml", src);
    let out = env.trueroot(&["policy", "check"], &f);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("nope"), "{stderr}");
}

/// More `parent_allow` units than `LAUNCH_UNITS_*` holds is refused by
/// `policy check` and by `policy apply` before the daemon is asked.
#[test]
fn policy_over_the_launch_units_bound_is_refused_exit_2() {
    let env = Env::new();
    let units: Vec<String> = (0..1025)
        .map(|i| format!("{{ unit = \"u{i}.service\" }}"))
        .collect();
    let src = format!(
        "version = 2\n[launch_guard]\nparent_allow = [{}]\n",
        units.join(", ")
    );
    let f = env.file("units.toml", &src);
    for cmd in ["check", "apply"] {
        let out = env.trueroot(&["policy", cmd], &f);
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{cmd}: {stderr}");
        assert!(
            stderr.contains("parent_allow names 1025 units; the kernel holds at most 1024"),
            "{cmd}: {stderr}"
        );
    }
    assert!(!env.dir.path().join("state/policy/pending.toml").exists());
}

#[test]
fn policy_apply_without_daemon_exits_3_and_writes_nothing() {
    let env = Env::new();
    let f = env.file("p.toml", SHIPPED);
    let out = env.trueroot(&["policy", "apply"], &f);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert!(!env.dir.path().join("state/policy/pending.toml").exists());
}

#[test]
fn policy_apply_rejects_corrupt_file_before_the_daemon() {
    let env = Env::new();
    let f = env.file("bad.toml", "[[rule]\nid=");
    let out = env.trueroot(&["policy", "apply"], &f);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains(":1:"), "{stderr}");
    assert!(!env.dir.path().join("state/policy/pending.toml").exists());
}

// W4 Task 13b: the shipped `PKG_INSTALL` egress audit rule.
#[test]
fn shipped_policy_has_the_pkg_install_egress_rule() {
    let env = Env::new();
    let f = env.file("p.toml", SHIPPED);
    let out = env.trueroot(&["policy", "check"], &f);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    let p = trueroot_policy::parse(SHIPPED).unwrap();
    // Beside it, `handoff-egress` (HANDOFF, loopback only, audit).
    assert_eq!(p.egress.len(), 2, "{:?}", p.egress);
    assert_eq!(p.egress[1].id, "handoff-egress");
    let r = &p.egress[0];
    assert_eq!(r.id, "pkg-install-egress");
    assert_eq!(r.tags, vec![trueroot_events::Tag::PkgInstall]);
    assert_eq!(r.mode, trueroot_events::Mode::Audit);
    assert_eq!(r.allow, vec!["registries", "loopback"]);

    let set = |id: &str| {
        p.dest_set
            .iter()
            .find(|s| s.id == id)
            .unwrap_or_else(|| panic!("no dest_set {id}"))
    };
    let lo = set("loopback");
    assert!(lo.any_port);
    assert!(lo.names.is_empty(), "{:?}", lo.names);
    let reg = set("registries");
    assert_eq!(reg.ports, vec![443]);
    assert!(reg.cidrs.is_empty(), "{:?}", reg.cidrs);
}

// W4 Task 13a: `check` needs no key and no daemon for egress tables, and
// still refuses an enforce-mode egress rule.
const EGRESS_AUDIT: &str = "version = 2\n\
    [[dest_set]]\nid = \"named\"\nnames = [\"allowed.example.test\"]\nports = [443]\n\
    [[egress]]\nid = \"pkg-test-egress\"\ntags = [\"PKG_INSTALL\"]\nallow = [\"named\"]\nmode = \"audit\"\n";

#[test]
fn policy_check_accepts_egress_tables_without_a_daemon() {
    let env = Env::new();
    let f = env.file("p.toml", EGRESS_AUDIT);
    let out = env.trueroot(&["policy", "check"], &f);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

#[test]
fn policy_check_rejects_egress_enforce() {
    let env = Env::new();
    let f = env.file("p.toml", &EGRESS_AUDIT.replace("\"audit\"", "\"enforce\""));
    let out = env.trueroot(&["policy", "check"], &f);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("K-EG-1") && stderr.contains("K-EG-2"),
        "{stderr}"
    );
}
