//! The rule store on a real directory. Every file lives under the build's
//! own temporary directory, never `/tmp`; the only rule text is the test
//! marker.

use std::fs;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use trueroot::av::engine::Engine;
use trueroot::av::rules::{self, Opened, RuleError, RuleStore};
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
    assert_eq!(before, [".lock", "staging"]);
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
    // No path that a manifest names is opened: it is no manifest then.
    fs::write(
        RuleStore::manifest_path(&env.sigs()),
        r#"{"epoch":3,"sources":[{"name":"../../etc/x","license":"MIT","origin":"o",
            "sha256":"00","imported_at":"2026-01-01T00:00:00Z"}]}"#,
    )
    .unwrap();
    let store = RuleStore::load(&env.sigs()).unwrap();
    let why = store.lost().unwrap();
    assert!(why.contains("unusable rule set name"), "{why}");
    assert_eq!(store.open_all().unwrap().missing, ["manifest.json"]);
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
    assert_eq!(tree(&env.sigs()), [".lock", "manifest.json", "staging"]);
}

/// A removal cut off half-way leaves a store that names no missing file: the
/// manifest goes first. Here it cannot be written, as on a full disk.
#[test]
fn a_remove_that_cannot_save_the_manifest_keeps_the_rule_file() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    store
        .add(&env.rule_file("marker.yar", MARKER_RULE), "MIT")
        .unwrap();
    std::os::unix::fs::symlink("nowhere", env.sigs().join(".manifest.json.tmp")).unwrap();
    assert!(store.remove("marker").is_err());
    let again = RuleStore::load(&env.sigs()).unwrap();
    assert_eq!((again.epoch(), again.list().len()), (1, 1));
    let opened = again.open_all().unwrap();
    assert_eq!((opened.files.len(), opened.complete()), (2, true));
}

/// The other half: once the manifest is saved, a file that stays behind is
/// not used and does not fail the removal.
#[test]
fn a_rule_file_left_behind_does_no_harm() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    let file = env.rule_file("marker.yar", MARKER_RULE);
    store.add(&file, "MIT").unwrap();
    // A directory cannot be unlinked, not even by root.
    let kept = env.sigs().join("marker.yar");
    fs::remove_file(&kept).unwrap();
    fs::create_dir(&kept).unwrap();
    store.remove("marker").unwrap();
    assert!(kept.exists());
    let again = RuleStore::load(&env.sigs()).unwrap();
    assert_eq!((again.epoch(), again.list().len()), (2, 0));
    let opened = again.open_all().unwrap();
    assert_eq!((opened.files.len(), opened.complete()), (1, true));

    // An import of that name replaces what stayed.
    fs::remove_dir(&kept).unwrap();
    fs::write(&kept, "not a rule").unwrap();
    store.add(&file, "MIT").unwrap();
    assert_eq!(fs::read_to_string(&kept).unwrap(), MARKER_RULE);
}

/// Whoever changes the store reads it, compiles and writes it back: a second
/// one in between would write back a store without the first one's set.
#[test]
fn the_store_has_one_writer_at_a_time() {
    let env = Env::new();
    let sigs = env.sigs();
    let mut first = RuleStore::open(&sigs).unwrap();
    let refused = RuleStore::open_within(&sigs, Duration::from_millis(100))
        .err()
        .expect("a second writer was let in");
    assert_eq!(refused.kind(), std::io::ErrorKind::TimedOut);
    let text = refused.to_string();
    assert!(text.contains("nothing was changed, try again"), "{text}");
    // Reading needs no turn.
    assert_eq!(RuleStore::load(&sigs).unwrap().epoch(), 0);

    let two = env.rule_file("two.yar", MARKER_RULE);
    let waiting = std::thread::spawn(move || {
        let mut store = RuleStore::open(&sigs).unwrap();
        store.add(&two, "MIT").unwrap();
    });
    std::thread::sleep(Duration::from_millis(100));
    first
        .add(&env.rule_file("one.yar", MARKER_RULE), "MIT")
        .unwrap();
    drop(first);
    waiting.join().unwrap();
    let after = RuleStore::load(&env.sigs()).unwrap();
    let names: Vec<&str> = after.list().iter().map(|s| s.name.as_str()).collect();
    assert_eq!((after.epoch(), names), (2, vec!["one", "two"]));
}

#[test]
fn staging_is_inside_the_store() {
    let env = Env::new();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    store
        .add(&env.rule_file("marker.yar", MARKER_RULE), "MIT")
        .unwrap();
    // Everything the store made is under its own directory, but for the copy of
    // its manifest.
    assert_eq!(
        tree(env.dir.path()),
        [
            "incoming",
            "incoming/marker.yar",
            "state",
            "state/sigs",
            "state/sigs.json",
            "state/sigs/.lock",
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
    let opened = store.open_all().unwrap();
    assert_eq!(names(&opened), ["trueroot", "marker"]);
    assert!(opened.complete());
    let sources: Vec<(String, String)> = opened
        .files
        .into_iter()
        .map(|(n, f)| (n, std::io::read_to_string(f).unwrap()))
        .collect();
    assert_eq!(sources[0].1, rules::bundled_text());
    let engine = Engine::compile(&sources).unwrap();
    assert_eq!(engine.rules()[0].namespace, "trueroot");
    assert_eq!(engine.rules().last().unwrap().identifier, "marker");
}

fn names(opened: &Opened) -> Vec<&str> {
    opened.files.iter().map(|(n, _)| n.as_str()).collect()
}

/// A store with the sets `one` and `two`.
fn two_sets(env: &Env) -> RuleStore {
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    for name in ["one.yar", "two.yar"] {
        store.add(&env.rule_file(name, MARKER_RULE), "MIT").unwrap();
    }
    store
}

/// A rule file somebody deleted is named, and the others still open.
#[test]
fn open_all_names_the_rule_files_that_are_gone() {
    let env = Env::new();
    let store = two_sets(&env);
    fs::remove_file(env.sigs().join("one.yar")).unwrap();
    let opened = store.open_all().unwrap();
    assert_eq!(names(&opened), ["trueroot", "two"]);
    assert_eq!(opened.missing, ["one"]);
    assert!(opened.damaged.is_empty() && !opened.complete());
}

/// So is one that does not hold what was imported, whatever it is now: rules
/// that compile and find nothing would pass for the set otherwise.
#[test]
fn open_all_names_the_rule_files_that_are_damaged() {
    let env = Env::new();
    let store = two_sets(&env);
    let one = env.sigs().join("one.yar");
    let damaged = |what: &str| {
        let opened = store.open_all().unwrap();
        assert_eq!(names(&opened), ["trueroot", "two"], "{what}");
        assert_eq!(opened.damaged, ["one"], "{what}");
        assert!(opened.missing.is_empty() && !opened.complete(), "{what}");
    };
    for (what, text) in [
        ("empty", ""),
        ("cut", &MARKER_RULE[..20]),
        ("replaced", "rule other { condition: false }"),
        ("longer", &format!("{MARKER_RULE}\n")),
    ] {
        fs::write(&one, text).unwrap();
        damaged(what);
    }
    fs::remove_file(&one).unwrap();
    // The same content, but not a file of the store.
    std::os::unix::fs::symlink("two.yar", &one).unwrap();
    damaged("symlink");
    fs::remove_file(&one).unwrap();
    fs::create_dir(&one).unwrap();
    damaged("directory");
    fs::remove_dir(&one).unwrap();
    let fifo = std::ffi::CString::new(one.to_str().unwrap()).unwrap();
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    damaged("fifo");
    fs::remove_file(&one).unwrap();

    fs::write(&one, MARKER_RULE).unwrap();
    let opened = store.open_all().unwrap();
    assert_eq!(names(&opened), ["trueroot", "one", "two"]);
    assert!(opened.complete());
}

/// An operator who edited a rule file in the store accepts it with one
/// `sigs add` of that very file.
#[test]
fn a_rule_file_edited_by_hand_can_be_imported_from_where_it_is() {
    let env = Env::new();
    let mut store = two_sets(&env);
    let one = env.sigs().join("one.yar");
    let edited = format!("{MARKER_RULE}\nrule more {{ condition: false }}");
    fs::write(&one, &edited).unwrap();
    assert_eq!(store.open_all().unwrap().damaged, ["one"]);
    store.add(&one, "MIT").unwrap();
    assert!(store.open_all().unwrap().complete());
    assert_eq!(fs::read_to_string(&one).unwrap(), edited);
    assert_eq!((store.epoch(), store.list().len()), (3, 2));
}

/// Without its manifest a store goes by the copy beside it.
#[test]
fn a_store_without_its_manifest_goes_by_the_copy() {
    let env = Env::new();
    let before = two_sets(&env).list().to_vec();
    let manifest = RuleStore::manifest_path(&env.sigs());
    fs::remove_file(&manifest).unwrap();
    let store = RuleStore::load(&env.sigs()).unwrap();
    assert!(store.lost().is_some_and(|w| w.contains("manifest.json")));
    assert_eq!((store.epoch(), store.list()), (2, &before[..]));
    assert!(store.open_all().unwrap().complete());
    assert!(!manifest.exists(), "reading changed the store");

    // Any change writes the manifest anew.
    RuleStore::open(&env.sigs()).unwrap().remove("one").unwrap();
    assert!(manifest.exists());
    let store = RuleStore::load(&env.sigs()).unwrap();
    assert!(store.lost().is_none() && store.open_all().unwrap().complete());
    assert_eq!((store.epoch(), store.list()), (3, &before[1..]));

    // With the directory gone the copy still names what it held.
    fs::remove_dir_all(env.sigs()).unwrap();
    let opened = RuleStore::load(&env.sigs()).unwrap().open_all().unwrap();
    assert_eq!(opened.missing, ["two"]);
}

/// A power cut can leave the manifest of an older version empty, and it can be
/// damaged like any file. That is no worse than a manifest that is gone.
#[test]
fn an_unreadable_manifest_is_like_one_that_is_gone() {
    for text in ["", "{", "[]", "\0\0\0\0", "{\"epoch\": 1}"] {
        let env = Env::new();
        let before = two_sets(&env).list().to_vec();
        let manifest = RuleStore::manifest_path(&env.sigs());
        fs::write(&manifest, text).unwrap();
        let store = RuleStore::load(&env.sigs()).unwrap();
        let why = store.lost().unwrap();
        assert!(why.contains("manifest.json: not a manifest: "), "{why}");
        assert_eq!((store.epoch(), store.list()), (2, &before[..]));
        assert!(store.open_all().unwrap().complete());

        // Without the copy the rule files are named, and `sigs` can go on.
        fs::remove_file(RuleStore::copy_path(&env.sigs())).unwrap();
        let mut store = RuleStore::open(&env.sigs()).unwrap();
        assert_eq!(store.open_all().unwrap().damaged, ["one", "two"]);
        store.remove("one").unwrap();
        store
            .add(&env.rule_file("two.yar", MARKER_RULE), "MIT")
            .unwrap();
        drop(store);
        let store = RuleStore::load(&env.sigs()).unwrap();
        assert!(store.lost().is_none() && store.open_all().unwrap().complete());
    }
}

/// Nothing tells which sets there were, but there were some: that is said
/// until an operator has seen it, also after the daemon wrote a new manifest.
#[test]
fn an_unreadable_manifest_alone_is_not_an_empty_store() {
    let env = Env::new();
    drop(RuleStore::open(&env.sigs()).unwrap());
    fs::write(RuleStore::manifest_path(&env.sigs()), "").unwrap();
    for _ in 0..2 {
        let store = RuleStore::load(&env.sigs()).unwrap();
        assert_eq!(store.open_all().unwrap().missing, ["manifest.json"]);
        RuleStore::mend(&env.sigs()).unwrap();
    }
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    store.remove("manifest.json").unwrap();
    assert!(store.open_all().unwrap().complete());
    assert!(RuleStore::load(&env.sigs()).unwrap().list().is_empty());
}

/// On a full disk an import that would replace a set changes nothing: the
/// manifest is written before the rule file is replaced.
#[test]
fn an_add_that_cannot_write_the_manifest_keeps_the_set() {
    let env = Env::new();
    let mut store = two_sets(&env);
    std::os::unix::fs::symlink("nowhere", env.sigs().join(".manifest.json.tmp")).unwrap();
    let other = env.rule_file("one.yar", "rule other { condition: false }");
    let err = store.add(&other, "MIT").unwrap_err().to_string();
    assert!(err.contains("manifest.json: "), "{err}");
    assert_eq!(store.epoch(), 2);
    let store = RuleStore::load(&env.sigs()).unwrap();
    assert!(store.epoch() == 2 && store.open_all().unwrap().complete());
}

/// Without the copy too, which a store from an older version does not have,
/// nothing tells what the rule files should hold: each is named, none is used.
#[test]
fn rule_files_that_no_manifest_names_are_damaged() {
    let env = Env::new();
    drop(two_sets(&env));
    fs::remove_file(RuleStore::manifest_path(&env.sigs())).unwrap();
    fs::remove_file(RuleStore::copy_path(&env.sigs())).unwrap();
    let mut store = RuleStore::open(&env.sigs()).unwrap();
    let opened = store.open_all().unwrap();
    assert_eq!(names(&opened), ["trueroot"]);
    assert_eq!(opened.damaged, ["one", "two"]);
    // One command for each puts it right.
    store.add(&env.sigs().join("one.yar"), "MIT").unwrap();
    assert_eq!(store.open_all().unwrap().damaged, ["two"]);
    store.remove("two").unwrap();
    assert!(store.open_all().unwrap().complete());
    assert_eq!(names(&store.open_all().unwrap()), ["trueroot", "one"]);
}

/// A store that never had a rule set is whole, and the daemon's start leaves
/// nothing in it.
#[test]
fn a_store_that_never_had_rules_is_whole() {
    let env = Env::new();
    let whole = || {
        let store = RuleStore::load(&env.sigs()).unwrap();
        assert!(store.lost().is_none());
        assert_eq!((store.epoch(), store.list().len()), (0, 0));
        assert!(store.open_all().unwrap().complete());
    };
    whole();
    fs::create_dir_all(&env.sigs()).unwrap();
    whole();
    RuleStore::mend(&env.sigs()).unwrap();
    whole();
    assert_eq!(tree(&env.sigs()), [".lock", "staging"]);
    assert!(!RuleStore::copy_path(&env.sigs()).exists());
}

/// What the daemon does at its start.
#[test]
fn mend_writes_the_copy_or_the_manifest_that_is_gone() {
    let env = Env::new();
    drop(two_sets(&env));
    let (manifest, copy) = (
        RuleStore::manifest_path(&env.sigs()),
        RuleStore::copy_path(&env.sigs()),
    );
    let text = fs::read_to_string(&manifest).unwrap();
    let id = fs::metadata(&manifest).unwrap().ino();
    // A store from an older version, then one that such a version changed.
    fs::remove_file(&copy).unwrap();
    RuleStore::mend(&env.sigs()).unwrap();
    assert_eq!(fs::read_to_string(&copy).unwrap(), text);
    fs::write(&copy, text.replace("\"epoch\": 2", "\"epoch\": 1")).unwrap();
    RuleStore::mend(&env.sigs()).unwrap();
    assert_eq!(fs::read_to_string(&copy).unwrap(), text);
    assert_eq!(fs::metadata(&manifest).unwrap().ino(), id, "rewritten");

    fs::remove_file(&manifest).unwrap();
    RuleStore::mend(&env.sigs()).unwrap();
    assert_eq!(fs::read_to_string(&manifest).unwrap(), text);

    // While a `sigs` command is at work it does nothing, and does not wait.
    let busy = RuleStore::open(&env.sigs()).unwrap();
    fs::remove_file(&copy).unwrap();
    RuleStore::mend(&env.sigs()).unwrap();
    assert!(!copy.exists());
    drop(busy);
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
fn a_path_with_parent_components_is_not_excluded_by_name() {
    let roots = [PathBuf::from("/a/sigs")];
    for p in ["/a/sigs", "/a/sigs/", "/a/sigs/x", "/a//sigs/./x"] {
        assert!(rules::path_is_excluded(Path::new(p), &roots), "{p}");
    }
    for p in ["/a/sigs/../x", "/a/sigs/../../b/x", "/a/sigs/.."] {
        assert!(!rules::path_is_excluded(Path::new(p), &roots), "{p}");
    }
    // A root is taken as it is configured.
    let roots = [PathBuf::from("/a/x/../sigs")];
    assert!(rules::path_is_excluded(Path::new("/a/x/../sigs/f"), &roots));
    assert!(!rules::path_is_excluded(
        Path::new("/a/x/../sigs/../f"),
        &roots
    ));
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
