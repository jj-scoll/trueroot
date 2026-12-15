//! The rule store on a real directory. Every file lives under the build's
//! own temporary directory, never `/tmp`; the only rule text is the test
//! marker.

use std::fs;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use trueroot::av::engine::Engine;
use trueroot::av::rules::{self, RuleError, RuleStore};
use trueroot::config::Config;

const MARKER_RULE: &str = "rule marker { meta: author = \"tests\" license = \"MIT\" \
     strings: $m = \"TRUEROOT-AV-TEST-MARKER\" condition: $m }";

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap(),
        }
    }
    fn sigs(&self) -> PathBuf {
        self.dir.path().join("state/sigs")
    }
    fn rule_file(&self, name: &str, text: &str) -> PathBuf {
        let d = self.dir.path().join("incoming");
        fs::create_dir_all(&d).unwrap();
        let p = d.join(name);
        fs::write(&p, text).unwrap();
        p
    }
}

/// Every path under `root`, relative to it, sorted.
fn tree(root: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            out.push(p.strip_prefix(root).unwrap().display().to_string());
            if p.is_dir() {
                walk(root, &p, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn add_bumps_epoch_and_records_sha256_and_licence() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    assert_eq!((store.epoch(), store.list().len()), (0, 0));
    let file = env.rule_file("marker-set.yar", MARKER_RULE);
    let src = store.add(&file, "MIT").unwrap();
    assert_eq!(src.name, "marker-set");
    assert_eq!(src.license, "MIT");
    assert_eq!(src.origin, file.display().to_string());
    assert_eq!(src.sha256, rules::sha256_hex(MARKER_RULE.as_bytes()));
    assert_eq!(src.sha256.len(), 64);
    assert_eq!(store.epoch(), 1);

    // It is on disk: a second reader sees the same thing.
    let again = RuleStore::load(&env.sigs()).unwrap();
    assert_eq!(again.epoch(), 1);
    assert_eq!(again.list(), [src]);

    // Importing the same name again replaces it and is a new epoch.
    store.add(&file, "Apache-2.0").unwrap();
    assert_eq!(store.epoch(), 2);
    assert_eq!(store.list().len(), 1);
    assert_eq!(store.list()[0].license, "Apache-2.0");
}

#[test]
fn add_refuses_a_file_that_does_not_compile() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    let file = env.rule_file("broken.yar", "rule broken { condition: no_such_thing }");
    let before = tree(&env.sigs());
    match store.add(&file, "MIT") {
        Err(RuleError::Compile(msg)) => assert!(!msg.is_empty()),
        other => panic!("{other:?}"),
    }
    assert_eq!(store.epoch(), 0);
    assert!(store.list().is_empty());
    assert_eq!(tree(&env.sigs()), before, "something was left behind");
    assert_eq!(before, ["staging"]);
    assert_eq!(RuleStore::load(&env.sigs()).unwrap().epoch(), 0);
}

#[test]
fn add_without_licence_is_refused() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    let file = env.rule_file("marker.yar", MARKER_RULE);
    for licence in ["", "   "] {
        assert!(matches!(
            store.add(&file, licence),
            Err(RuleError::NoLicence)
        ));
    }
    assert_eq!(store.epoch(), 0);
}

#[test]
fn names_that_could_leave_the_store_are_refused() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    for name in ["trueroot.yar", ".hidden.yar", "a b.yar", "-x.yar"] {
        let file = env.rule_file(name, MARKER_RULE);
        assert!(
            matches!(store.add(&file, "MIT"), Err(RuleError::BadName(_))),
            "{name}"
        );
    }
    assert_eq!(store.epoch(), 0);
    // A manifest naming a path is refused whole.
    fs::write(
        RuleStore::manifest_path(&env.sigs()),
        r#"{"epoch":3,"sources":[{"name":"../../etc/x","license":"MIT","origin":"o",
            "sha256":"00","imported_at":"2026-01-01T00:00:00Z"}]}"#,
    )
    .unwrap();
    assert!(RuleStore::load(&env.sigs()).is_err());
}

#[test]
fn remove_bumps_epoch() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    store
        .add(&env.rule_file("marker.yar", MARKER_RULE), "MIT")
        .unwrap();
    assert!(matches!(store.remove("other"), Err(RuleError::NotFound(_))));
    assert_eq!(store.epoch(), 1);
    store.remove("marker").unwrap();
    assert_eq!(store.epoch(), 2);
    assert!(store.list().is_empty());
    assert_eq!(tree(&env.sigs()), ["manifest.json", "staging"]);
}

#[test]
fn staging_is_inside_the_store() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    store
        .add(&env.rule_file("marker.yar", MARKER_RULE), "MIT")
        .unwrap();
    // Everything the store made is under its own directory.
    assert_eq!(
        tree(env.dir.path()),
        [
            "incoming",
            "incoming/marker.yar",
            "state",
            "state/sigs",
            "state/sigs/manifest.json",
            "state/sigs/marker.yar",
            "state/sigs/staging",
        ]
    );
}

#[test]
fn open_all_gives_the_bundled_rules_first_and_they_compile() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    store
        .add(&env.rule_file("marker.yar", MARKER_RULE), "MIT")
        .unwrap();
    let files = store.open_all().unwrap();
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["trueroot", "marker"]);
    let sources: Vec<(String, String)> = files
        .into_iter()
        .map(|(n, f)| (n, std::io::read_to_string(f).unwrap()))
        .collect();
    assert_eq!(sources[0].1, rules::bundled_text());
    let engine = Engine::compile(&sources).unwrap();
    assert_eq!(engine.rules()[0].namespace, "trueroot");
    assert_eq!(engine.rules().last().unwrap().identifier, "marker");
}

/// K-AV-4, second half: the binary does not hold its own rules as text a
/// scanner would match.
#[test]
fn bundled_rules_are_not_plain_text_in_the_binary() {
    let blob = rules::bundled_encoded();
    let has = |needle: &[u8]| blob.windows(needle.len()).any(|w| w == needle);
    assert!(!blob.is_empty());
    assert!(!has(b"rule "));
    assert!(!has(b"TRUEROOT-AV-TEST-MARKER"));
    assert!(!has(b"TRUEROOT-AV"));
    let text = rules::bundled_text();
    assert!(text.contains("rule trueroot_self_check"), "{text}");
    assert!(!text.contains("TRUEROOT-AV-TEST-MARKER"));
}

#[test]
fn excluded_roots_match_by_component() {
    let cfg = Config::parse("state_dir = \"/var/lib/trueroot\"\n").unwrap();
    let roots = rules::excluded_roots(&cfg);
    for p in [
        "/var/lib/trueroot/sigs",
        "/var/lib/trueroot/sigs/x",
        "/var/lib/trueroot/quarantine/a/b",
        "/var/lib/trueroot/store/2026.db",
    ] {
        assert!(rules::path_is_excluded(Path::new(p), &roots), "{p}");
    }
    assert!(rules::path_is_excluded(&cfg.ecs_dir.join("x"), &roots));
    for p in [
        "/var/lib/trueroot/sigs-old/x",
        "/var/lib/trueroot",
        "/var/lib/trueroot-avtest/x",
        "/home/u/sigs",
    ] {
        assert!(!rules::path_is_excluded(Path::new(p), &roots), "{p}");
    }

    // By descriptor: the kernel's path for the open file decides.
    let env = Env::new();
    let inside = env.rule_file("in.yar", "x");
    let f = fs::File::open(&inside).unwrap();
    let dir = inside.parent().unwrap().to_owned();
    assert!(rules::is_excluded(f.as_fd(), &[dir.clone()]));
    let sibling = PathBuf::from(format!("{}-old", dir.display()));
    assert!(!rules::is_excluded(f.as_fd(), &[sibling]));
}
