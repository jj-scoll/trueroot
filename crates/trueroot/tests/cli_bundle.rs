//! `trueroot bundle` as the real binary: this host's `/proc`, no daemon, and
//! `tar` reading the result.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new(config_extra: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir(d.join("state")).unwrap();
        fs::create_dir(d.join("run")).unwrap();
        fs::write(
            d.join("config.toml"),
            format!(
                "state_dir = {:?}\nrun_dir = {:?}\n{config_extra}",
                d.join("state"),
                d.join("run")
            ),
        )
        .unwrap();
        Self { dir }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn bundle(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trueroot"))
            .arg("bundle")
            .args(args)
            .arg("--config")
            .arg(self.path("config.toml"))
            .current_dir(self.dir.path())
            .output()
            .unwrap()
    }

    /// Unpacks `gz` with tar and returns the directory it made.
    fn unpack(&self, gz: &Path) -> PathBuf {
        let into = self.path("unpacked");
        fs::create_dir(&into).unwrap();
        let out = Command::new("tar")
            .arg("-xzf")
            .arg(gz)
            .arg("-C")
            .arg(&into)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(out.stderr.is_empty(), "tar complains: {out:?}");
        into.join("trueroot-bundle")
    }
}

/// A word no other process has: the bundle lists every process on the host.
fn marker() -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    format!("Zq{}x{}", std::process::id(), t.as_nanos())
}

fn json(p: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}

#[test]
fn a_bundle_is_made_without_a_daemon_and_holds_no_planted_secret() {
    let mark = marker();
    // The mark is in every part, so a part that leaks is found too.
    let secret = format!("{mark}-{mark}.{mark}_{mark}");
    let env = Env::new(&format!("av_watch_dirs = [\"https://u:{secret}@h/\"]\n"));
    let mut child = Command::new("sh")
        .args(["-c", "read -r _", "sh", "--password", &secret])
        .env("BUNDLE_TEST_ENV", &secret)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let out = env.bundle(&["--output", "b.tar.gz", "--since", "1h"]);
    let pid = child.id();
    drop(child.stdin.take());
    child.wait().unwrap();

    // 1: there is no store here, so the alert sections fail.
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let shown = String::from_utf8(out.stdout).unwrap();
    assert!(shown.contains("wrote b.tar.gz"), "{shown}");
    assert!(shown.contains("before sharing"), "{shown}");

    let gz = env.path("b.tar.gz");
    let mode = fs::metadata(&gz).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
    let dir = env.unpack(&gz);
    for f in fs::read_dir(&dir).unwrap() {
        let f = f.unwrap().path();
        let s = String::from_utf8(fs::read(&f).unwrap()).unwrap();
        assert!(!s.contains(&mark), "{} holds the secret", f.display());
    }
    let status = json(&dir.join("status.json"));
    assert_eq!(status["running"], false);
    let rows = fs::read_to_string(dir.join("processes.jsonl")).unwrap();
    let ours = rows
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|p| p["pid"] == pid);
    // It is one of the last of all this host's processes. A busy host may not
    // get to it in time, and then the bundle says so.
    match ours.map(|p| p["args"].clone()) {
        Some(args) if !args.is_null() => {
            assert_eq!(args[4], "--password");
            assert_eq!(args[5], "[REDACTED]");
        }
        Some(_) => assert!(shown.contains("without arguments (null)"), "{shown}"),
        None => assert!(shown.contains("processes  timeout"), "{shown}"),
    }
}

#[test]
fn a_config_that_does_not_parse_does_not_stop_it() {
    let env = Env::new("retention_days = \"planted\"\n");
    let out = env.bundle(&["--output", "b.tar.gz"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let dir = env.unpack(&env.path("b.tar.gz"));
    let c = json(&dir.join("config.json"));
    let e = c["error"].as_str().unwrap();
    assert!(e.contains("does not parse at line 3"), "{e}");
    assert!(!c.to_string().contains("planted"));
}

#[test]
fn an_existing_file_or_a_symlink_is_refused() {
    let env = Env::new("");
    fs::write(env.path("b.tar.gz"), "keep").unwrap();
    symlink(env.path("target"), env.path("link")).unwrap();
    for name in ["b.tar.gz", "link"] {
        let out = env.bundle(&["--output", name]);
        assert_eq!(out.status.code(), Some(70), "{out:?}");
        assert!(out.stdout.is_empty());
    }
    assert_eq!(fs::read(env.path("b.tar.gz")).unwrap(), b"keep");
    assert!(!env.path("target").exists());
}

#[test]
fn a_bad_window_is_refused_before_anything_is_created() {
    let env = Env::new("");
    let out = env.bundle(&["--output", "b.tar.gz", "--since", "yesterday"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(!env.path("b.tar.gz").exists());
}

#[test]
fn a_hostile_output_name_is_escaped_on_screen() {
    let env = Env::new("");
    let out = env.bundle(&["--output", "a\u{1b}[31m.tar.gz"]);
    assert!(env.path("a\u{1b}[31m.tar.gz").exists());
    assert!(!out.stdout.contains(&0x1b), "{out:?}");
}
