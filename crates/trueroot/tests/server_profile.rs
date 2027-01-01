//! The server profile (`packaging/profiles/server.toml`) turns on what it
//! says and nothing else, and the shipped Sigma packs load from the layout
//! it names. `Config::parse` ignores unknown keys, so a misspelled key would
//! otherwise silently keep the default.

use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use trueroot::av::files::{Entry, list};
use trueroot::av::sweep::{expand_watch_dirs, walk};
use trueroot::config::{AvMode, AvStrict, Config};
use trueroot_events::FimMode;

const PROFILE: &str = include_str!("../../../packaging/profiles/server.toml");
const PACKS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/sigma");

/// Every key the profile sets. Whatever is not here keeps its default.
fn expected() -> Config {
    Config {
        fim_enabled: true,
        fim_mode: FimMode::Alert,
        av_enabled: true,
        av_mode: AvMode::Audit,
        av_strict: AvStrict::Off,
        av_workers: 1,
        av_watch_dirs: [
            "/var/www",
            "/srv",
            "/usr/share/nginx/html",
            "~/public_html",
            "/tmp",
            "/var/tmp",
            "/dev/shm",
        ]
        .map(String::from)
        .to_vec(),
        sigma_rules_dir: Some("/etc/trueroot/sigma".into()),
        forward_dir: Some("/var/log/trueroot/forward".into()),
        forward_max_bytes: 32 << 20,
        forward_rate_bytes_per_s: 32 << 10,
        store_max_bytes: 1 << 30,
        ecs_max_bytes: 256 << 20,
        enforce_enabled: false,
        response_enabled: false,
        ..Config::default()
    }
}

#[test]
fn profile_enables_exactly_what_it_claims() {
    let c = Config::parse(PROFILE).expect("the profile parses");
    assert_eq!(c, expected());
    c.check().expect("the profile is accepted at start");
    // The four features really are off without it.
    let d = Config::default();
    assert!(!d.fim_enabled && !d.av_enabled);
    assert!(d.sigma_rules_dir.is_none() && d.forward_dir.is_none());
}

/// A key set to its default (`enforce_enabled = false`) would pass the test
/// above misspelled, so the names are checked too.
#[test]
fn every_key_in_the_profile_is_one_the_config_reads() {
    let table: toml::Table = PROFILE.parse().expect("TOML");
    let named: BTreeSet<&str> = table.keys().map(String::as_str).collect();
    let known = BTreeSet::from([
        "av_enabled",
        "av_mode",
        "av_strict",
        "av_watch_dirs",
        "av_workers",
        "ecs_max_bytes",
        "enforce_enabled",
        "fim_enabled",
        "fim_mode",
        "forward_dir",
        "forward_max_bytes",
        "forward_rate_bytes_per_s",
        "response_enabled",
        "sigma_rules_dir",
        "store_max_bytes",
    ]);
    assert_eq!(named, known);
    for line in [
        "enforce_enabled = true",
        "response_enabled = true",
        "av_mode = \"enforce\"",
        "av_strict = \"enforce\"",
    ] {
        let c = Config::parse(line).unwrap_or_else(|e| panic!("{line}: {e}"));
        assert_ne!(c, Config::default(), "{line} is not a key the config reads");
    }
}

/// Few servers have every web root: a directory that is not there is
/// passed over by the sweep.
#[test]
fn a_missing_watch_dir_is_no_error() {
    let home = tempfile::tempdir().unwrap();
    let c = Config::parse(PROFILE).unwrap();
    let roots = expand_watch_dirs(&c.av_watch_dirs, &[home.path().to_owned()]);
    assert_eq!(roots.len(), c.av_watch_dirs.len(), "{roots:?}");
    let missing = home.path().join("public_html");
    assert!(roots.contains(&missing));
    let list = |dir: &Path, f: &mut dyn FnMut(Entry)| {
        let e = list(dir, f).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        true
    };
    walk(&missing, &[], &Default::default(), list, |p, _| {
        panic!("{} in a missing directory", p.display())
    });
}

/// Copies `assets/sigma` as an installer must: real files 0644 in
/// directories 0755.
fn install(from: &Path, to: &Path) -> usize {
    fs::create_dir(to).unwrap();
    fs::set_permissions(to, Permissions::from_mode(0o755)).unwrap();
    let mut rules = 0;
    for e in fs::read_dir(from).unwrap() {
        let src: PathBuf = e.unwrap().path();
        let dst = to.join(src.file_name().unwrap());
        if src.is_dir() {
            rules += install(&src, &dst);
        } else {
            fs::write(&dst, fs::read(&src).unwrap()).unwrap();
            fs::set_permissions(&dst, Permissions::from_mode(0o644)).unwrap();
            rules += usize::from(src.extension().is_some_and(|x| x == "yml"));
        }
    }
    rules
}

#[test]
fn sigma_check_is_clean_on_the_shipped_packs() {
    let dir = tempfile::tempdir().unwrap();
    let sigma = dir.path().join("sigma");
    let rules = install(Path::new(PACKS), &sigma);
    let out = Command::new(env!("CARGO_BIN_EXE_trueroot"))
        .args(["sigma", "check", "--json"])
        .arg(&sigma)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{}\n{text}\n{err}", out.status);
    assert_eq!(err, "");
    let r: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(r["totals"]["loaded"], rules, "{text}");
    assert!(!text.contains("\"warning\""), "{text}");
}
